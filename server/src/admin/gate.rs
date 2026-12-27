//! Signing in to the panel, by [`passgate`]: email codes, passkeys, sessions, sessions bound
//! to the device (DBSC) and the confirmation of sensitive changes (step-up).
//!
//! passgate keeps no data of its own here. [`PanelStore`] gives it the panel's users,
//! passkeys and sessions from `core/store`; what lasts minutes (codes, ceremonies) stays in
//! memory and is lost on a restart. Who may sign in and do what is still decided by
//! `deploymatic-policy`.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deploymatic_config::Config;
use deploymatic_policy::{authorize_admin_login, normalize_email};
use deploymatic_store::{
    AdminPasskeyRecord, AdminUser, NextToken, SESSION_TTL_SETTING, SessionDevice, Store, StoreError,
};
use passgate::store::DBSC_ROTATION_GRACE_SECS;
use passgate::{
    ApiKeyRecord, AuthConfig, AuthError, CodePurpose, CredentialStore, EmailCode, Factor, Limit,
    NewApiKey, PassGate, PasskeyRecord, Session, SessionStore, StartedSession, TotpRecord, User,
    UserStore,
};
use rand::RngExt as _;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

use super::{
    OTP_TTL_SECS, PanelSession, json_error, json_error_response, random_token_b64url,
    request_device, sha256_hex, smtp_settings,
};
use crate::mailer::{CodeUse, Mailer};
use crate::{App, Backends};

pub(crate) type Gate = PassGate<PanelStore, PanelMailer>;
type SharedConfig = Arc<RwLock<Arc<Config>>>;

const COOKIE_NAME: &str = "deploymatic_session";
/// A browser that binds the session to the device renews its cookie this often.
const BOUND_COOKIE_TTL: Duration = Duration::from_secs(600);
/// No session lasts longer: `admin.session_ttl_secs` allows no more. The real lifetime is
/// decided in [`PanelStore`], from Settings or the config.
const MAX_SESSION: Duration = Duration::from_secs(30 * 86_400);

/// Session lifetimes an owner can choose in Settings, besides the configured one.
pub(super) const SESSION_TTL_CHOICES: [u32; 5] =
    [3_600, 8 * 3_600, 24 * 3_600, 7 * 86_400, 30 * 86_400];

/// The lifetime of new sessions: the one chosen in Settings, or else `configured`
/// (`admin.session_ttl_secs`).
pub(super) fn session_ttl_secs(store: &Store, configured: u64) -> Result<u64, StoreError> {
    let Some(raw) = store.get_admin_setting(SESSION_TTL_SETTING)? else {
        return Ok(configured);
    };
    // Never trust a stored value that could not have been chosen.
    match raw.parse::<u32>() {
        Ok(secs) if SESSION_TTL_CHOICES.contains(&secs) => Ok(u64::from(secs)),
        _ => {
            tracing::warn!("ignoring an invalid stored session lifetime");
            Ok(configured)
        }
    }
}

pub(crate) fn build<M: Mailer + 'static>(
    public_url: &str,
    config: &SharedConfig,
    store: &Arc<Store>,
    mailer: &Arc<M>,
) -> Result<Gate, String> {
    let mut secret = vec![0u8; 32];
    rand::rng().fill(&mut secret[..]);
    // It signs only what lasts minutes, so a new one on every start is enough.
    let mut cfg = AuthConfig::new(public_url, "DeployMatic", secret).map_err(|e| e.to_string())?;
    cfg.cookie_base_name = COOKIE_NAME.to_owned();
    cfg.session_cookie_ttl = BOUND_COOKIE_TTL;
    cfg.session_idle_ttl = MAX_SESSION;
    cfg.session_max_ttl = MAX_SESSION;
    cfg.email_code_ttl = Duration::from_secs(OTP_TTL_SECS);
    cfg.primary_factors = vec![Factor::EmailOtp, Factor::Passkey];
    cfg.step_up_factors = vec![Factor::Passkey, Factor::EmailOtp];
    cfg.auto_create_users = false;
    // `RateLimits` counts codes by address and in all, and answers when to try again. There
    // is no trusted client IP to count by, so passgate gets none.
    cfg.rate_limits.codes_per_email = Limit::new(1_000, Duration::from_secs(600));
    cfg.rate_limits.codes_per_ip = Limit::new(10_000, Duration::from_secs(600));

    let panel_store = PanelStore {
        store: Arc::clone(store),
        config: Arc::clone(config),
    };
    let panel_mailer = PanelMailer::new(Arc::clone(config), Arc::clone(store), Arc::clone(mailer));
    PassGate::new(cfg, Arc::new(panel_store), Arc::new(panel_mailer)).map_err(|e| e.to_string())
}

// --- Email ------------------------------------------------------------------

type Sending = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// Sends passgate's codes with the panel's SMTP settings as they are at that moment.
pub(crate) struct PanelMailer(Box<dyn Fn(EmailCode) -> Sending + Send + Sync>);

impl PanelMailer {
    fn new<M: Mailer + 'static>(config: SharedConfig, store: Arc<Store>, mailer: Arc<M>) -> Self {
        Self(Box::new(move |msg| {
            let config = Arc::clone(&config.read().unwrap_or_else(|e| e.into_inner()));
            let (store, mailer) = (Arc::clone(&store), Arc::clone(&mailer));
            Box::pin(async move {
                let smtp = blocking(move || smtp_settings(&store, &config))
                    .await?
                    .ok_or_else(|| "SMTP is not configured".to_owned())?;
                let purpose = match msg.purpose {
                    CodePurpose::StepUp => CodeUse::Confirm,
                    _ => CodeUse::SignIn,
                };
                let minutes = msg.ttl.as_secs() / 60;
                mailer
                    .send_otp(&smtp, &msg.to, &msg.code, purpose, minutes)
                    .await
            })
        }))
    }
}

#[async_trait]
impl passgate::Mailer for PanelMailer {
    async fn send_code(&self, msg: EmailCode) -> passgate::Result<()> {
        (self.0)(msg).await.map_err(AuthError::Mailer)
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
}

// --- Store ------------------------------------------------------------------

pub(crate) struct PanelStore {
    store: Arc<Store>,
    config: SharedConfig,
}

/// Passwords, authenticator apps and API keys are not part of the panel.
fn unused<T>() -> passgate::Result<T> {
    Err(AuthError::Forbidden("not available here".into()))
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

impl PanelStore {
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
    ) -> passgate::Result<T> {
        let store = Arc::clone(&self.store);
        blocking(move || f(&store))
            .await
            .map_err(|e| AuthError::Store(e.to_string()))
    }

    fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// The panel's user, who cannot sign in unless the policy lets them.
    fn user(&self, found: Option<AdminUser>) -> passgate::Result<User> {
        let user = found.ok_or(AuthError::NotFound)?;
        let allowed = authorize_admin_login(&self.config(), &user.email, Some(user.role)).is_ok();
        Ok(User {
            id: user.id,
            email: user.email,
            username: None,
            disabled: !allowed,
            // Added by someone who already manages users; the owner proved theirs in setup.
            email_verified_at: user.created_at.max(1),
        })
    }

    async fn email_of(&self, user_id: i64) -> passgate::Result<String> {
        self.run(move |s| s.get_admin_user_by_id(user_id))
            .await?
            .map(|u| u.email)
            .ok_or(AuthError::NotFound)
    }
}

#[async_trait]
impl UserStore for PanelStore {
    async fn user_by_id(&self, id: i64) -> passgate::Result<User> {
        self.user(self.run(move |s| s.get_admin_user_by_id(id)).await?)
    }

    async fn user_by_email(&self, email: &str) -> passgate::Result<User> {
        let email = normalize_email(email);
        self.user(self.run(move |s| s.get_admin_user(&email)).await?)
    }

    async fn user_by_username(&self, _username: &str) -> passgate::Result<User> {
        Err(AuthError::NotFound)
    }

    async fn create_user(
        &self,
        _email: Option<&str>,
        _username: Option<&str>,
        _email_verified_at: i64,
        _now: i64,
    ) -> passgate::Result<User> {
        unused()
    }

    async fn mark_email_verified(&self, user_id: i64, _now: i64) -> passgate::Result<User> {
        self.user_by_id(user_id).await
    }

    async fn set_user_email(&self, _id: i64, _email: &str, _at: i64) -> passgate::Result<User> {
        unused()
    }
}

/// `None`, with a warning, for a row that no longer reads as a passkey: it must not lock the
/// account out of its other ones.
fn passkey_record(user_id: i64, row: AdminPasskeyRecord) -> Option<PasskeyRecord> {
    if let Err(e) = serde_json::from_str::<Passkey>(&row.passkey_json) {
        tracing::warn!(passkey_id = row.id, error = %e, "skipping corrupt stored passkey");
        return None;
    }
    Some(PasskeyRecord {
        id: row.id,
        user_id,
        credential_id: URL_SAFE_NO_PAD.decode(&row.credential_id).ok()?,
        name: row.name,
        credential_json: row.passkey_json,
        created_at: row.created_at,
        last_used_at: row.last_used_at.unwrap_or(0),
    })
}

#[async_trait]
impl CredentialStore for PanelStore {
    async fn webauthn_handle(&self, user_id: i64) -> passgate::Result<Option<Uuid>> {
        let handle = self.run(move |s| s.webauthn_handle(user_id)).await?;
        handle
            .map(|h| Uuid::parse_str(&h).map_err(|e| AuthError::Store(e.to_string())))
            .transpose()
    }

    async fn set_webauthn_handle(&self, user_id: i64, handle: Uuid) -> passgate::Result<()> {
        self.run(move |s| s.set_webauthn_handle(user_id, &handle.to_string()))
            .await
    }

    async fn user_id_by_webauthn_handle(&self, handle: Uuid) -> passgate::Result<i64> {
        self.run(move |s| s.user_id_by_webauthn_handle(&handle.to_string()))
            .await?
            .ok_or(AuthError::NotFound)
    }

    async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> passgate::Result<PasskeyRecord> {
        let email = self.email_of(user_id).await?;
        let handle = self
            .webauthn_handle(user_id)
            .await?
            .ok_or(AuthError::NotFound)?
            .to_string();
        let id_b64 = URL_SAFE_NO_PAD.encode(credential_id);
        let (row_name, json) = (name.to_owned(), credential_json.to_owned());
        let id = self
            .run(move |s| {
                // Kept with the user as well, so deleting every passkey does not change it.
                s.set_webauthn_handle(user_id, &handle)?;
                s.insert_admin_passkey(&email, &handle, &id_b64, &row_name, &json, now_unix)
            })
            .await?;
        Ok(PasskeyRecord {
            id,
            user_id,
            credential_id: credential_id.to_vec(),
            name: name.to_owned(),
            credential_json: credential_json.to_owned(),
            created_at: now_unix,
            last_used_at: 0,
        })
    }

    async fn passkeys_by_user(&self, user_id: i64) -> passgate::Result<Vec<PasskeyRecord>> {
        let email = self.email_of(user_id).await?;
        let rows = self.run(move |s| s.list_admin_passkeys(&email)).await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| passkey_record(user_id, row))
            .collect())
    }

    async fn update_passkey(
        &self,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> passgate::Result<()> {
        let (id, json) = (
            URL_SAFE_NO_PAD.encode(credential_id),
            credential_json.to_owned(),
        );
        let found = self
            .run(move |s| {
                let Some(row) = s.find_admin_passkey_by_credential_id(&id)? else {
                    return Ok(false);
                };
                s.update_admin_passkey_auth(row.id, &json, now_unix, None)?;
                Ok(true)
            })
            .await?;
        if found {
            Ok(())
        } else {
            Err(AuthError::NotFound)
        }
    }

    async fn delete_passkey(&self, user_id: i64, passkey_id: i64) -> passgate::Result<()> {
        let email = self.email_of(user_id).await?;
        if self
            .run(move |s| s.delete_admin_passkey(passkey_id, &email))
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::NotFound)
        }
    }

    async fn delete_user_credentials(&self, _user_id: i64) -> passgate::Result<()> {
        // `Store::delete_admin_user` removes everything at once.
        Ok(())
    }

    async fn password_hash(&self, _user_id: i64) -> passgate::Result<Option<String>> {
        Ok(None)
    }
    async fn set_password_hash(&self, _user_id: i64, _hash: &str) -> passgate::Result<()> {
        unused()
    }
    async fn set_totp_pending(&self, _user_id: i64, _secret: &[u8]) -> passgate::Result<()> {
        unused()
    }
    async fn confirm_totp(
        &self,
        _user_id: i64,
        _confirmed_at: i64,
        _last_step: i64,
        _recovery_hashes: &[String],
    ) -> passgate::Result<()> {
        unused()
    }
    async fn totp_by_user(&self, _user_id: i64) -> passgate::Result<Option<TotpRecord>> {
        Ok(None)
    }
    async fn list_confirmed_totps(&self) -> passgate::Result<Vec<TotpRecord>> {
        Ok(Vec::new())
    }
    async fn update_totp_step(&self, _user_id: i64, _step: i64) -> passgate::Result<()> {
        unused()
    }
    async fn consume_totp_recovery(&self, _user_id: i64, _hash: &str) -> passgate::Result<bool> {
        Ok(false)
    }
    async fn delete_totp(&self, _user_id: i64) -> passgate::Result<()> {
        unused()
    }
    async fn add_api_key(&self, _key: NewApiKey<'_>) -> passgate::Result<ApiKeyRecord> {
        unused()
    }
    async fn api_key_by_hash(&self, _hash: &[u8; 32]) -> passgate::Result<ApiKeyRecord> {
        Err(AuthError::NotFound)
    }
    async fn api_keys_by_user(&self, _user_id: i64) -> passgate::Result<Vec<ApiKeyRecord>> {
        Ok(Vec::new())
    }
    async fn touch_api_key(&self, _id: i64, _now: i64) -> passgate::Result<()> {
        unused()
    }
    async fn delete_api_key(&self, _user_id: i64, _id: i64) -> passgate::Result<()> {
        Err(AuthError::NotFound)
    }
}

fn to_session(s: deploymatic_store::AdminSession) -> Session {
    let (dbsc_id, dbsc_public_key, dbsc_alg) = match s.device {
        Some(d) => (Some(d.dbsc_id), Some(d.key), Some(d.alg)),
        None => (None, None, None),
    };
    Session {
        id: s.id,
        user_id: s.user_id,
        csrf_token: s.csrf_token,
        created_at: s.created_at,
        expires_at: s.expires_at,
        // The panel has no inactivity limit: the time counts from sign-in.
        idle_expires_at: s.ends_at,
        absolute_expires_at: s.ends_at,
        dbsc_id,
        dbsc_public_key,
        dbsc_alg,
        bearer: false,
        last_used_at: s.created_at,
        client_ip: None,
        user_agent: None,
        prev_token_used: false,
        cookie_extended: false,
    }
}

/// How long a session's next cookie works. passgate would give every cookie minutes, and end
/// the session of a browser that cannot bind it to the device as soon as it sat idle for
/// them; here that cookie lasts as the session does, as the chosen duration promises.
fn cookie_expiry(bound: bool, ends_at: i64, now_unix: i64, cookie_ttl: Duration) -> i64 {
    if bound {
        (now_unix + secs(cookie_ttl)).min(ends_at)
    } else {
        ends_at
    }
}

#[async_trait]
impl SessionStore for PanelStore {
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        _cookie_ttl: Duration,
        _idle_ttl: Duration,
        _max_ttl: Duration,
        bearer: bool,
    ) -> passgate::Result<(String, Session)> {
        if bearer {
            return unused();
        }
        let config = self.config();
        let Some(configured) = config.admin.as_ref().map(|a| a.session_ttl_secs) else {
            return unused();
        };
        let token = random_token_b64url(32);
        let token_hash = sha256_hex(token.as_bytes());
        let created = self
            .run(move |s| {
                let ttl = session_ttl_secs(s, configured)?;
                let ends_at = now_unix.saturating_add(i64::try_from(ttl).unwrap_or(0));
                let session = deploymatic_store::AdminSession {
                    id: random_token_b64url(16),
                    token_hash,
                    user_id,
                    csrf_token: random_token_b64url(32),
                    created_at: now_unix,
                    expires_at: ends_at,
                    ends_at,
                    device: None,
                };
                s.create_admin_session(&session)?;
                Ok(session)
            })
            .await?;
        Ok((token, to_session(created)))
    }

    async fn session_by_token(&self, token: &str, now_unix: i64) -> passgate::Result<Session> {
        let hash = sha256_hex(token.as_bytes());
        self.run(move |s| {
            if let Some(found) = s.get_admin_session(&hash)? {
                return Ok(Some((found, false)));
            }
            let previous = s.admin_session_by_previous_token(&hash, now_unix)?;
            Ok(previous.map(|found| (found, true)))
        })
        .await?
        .filter(|(s, previous)| s.ends_at > now_unix && (*previous || s.expires_at > now_unix))
        .map(|(s, previous)| Session {
            prev_token_used: previous,
            ..to_session(s)
        })
        .ok_or(AuthError::NotFound)
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> passgate::Result<Session> {
        let id = id.to_owned();
        self.run(move |s| s.admin_session_by_id(&id))
            .await?
            .filter(|s| s.ends_at > now_unix)
            .map(to_session)
            .ok_or(AuthError::NotFound)
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> passgate::Result<Session> {
        let id = dbsc_id.to_owned();
        self.run(move |s| s.admin_session_by_dbsc_id(&id))
            .await?
            .filter(|s| s.ends_at > now_unix)
            .map(to_session)
            .ok_or(AuthError::NotFound)
    }

    async fn bind_session_dbsc(
        &self,
        session_id: &str,
        alg: &str,
        pub_key_jwk: &[u8],
        now_unix: i64,
        cookie_ttl: Duration,
        _idle_ttl: Duration,
    ) -> passgate::Result<(String, Session)> {
        let mut session = self.session_by_id(session_id, now_unix).await?;
        let device = SessionDevice {
            dbsc_id: random_token_b64url(16),
            key: pub_key_jwk.to_vec(),
            alg: alg.to_owned(),
        };
        session.dbsc_id = Some(device.dbsc_id.clone());
        session.dbsc_public_key = Some(device.key.clone());
        session.dbsc_alg = Some(device.alg.clone());
        self.next_cookie(session, now_unix, cookie_ttl, move |s, id, next| {
            s.bind_admin_session(id, &device, next)
        })
        .await
    }

    async fn refresh_session_dbsc(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        _idle_ttl: Duration,
    ) -> passgate::Result<(String, Session)> {
        let session = self.session_by_id(session_id, now_unix).await?;
        self.next_cookie(session, now_unix, cookie_ttl, |s, id, next| {
            s.renew_admin_session(id, next)
        })
        .await
    }

    async fn rotate_session(
        &self,
        old_session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        _idle_ttl: Duration,
    ) -> passgate::Result<(String, Session)> {
        let mut session = self.session_by_id(old_session_id, now_unix).await?;
        let token = random_token_b64url(32);
        let token_hash = sha256_hex(token.as_bytes());
        session.id = random_token_b64url(16);
        session.csrf_token = random_token_b64url(32);
        session.expires_at = cookie_expiry(
            session.is_device_bound(),
            session.absolute_expires_at,
            now_unix,
            cookie_ttl,
        );
        let old = old_session_id.to_owned();
        let (id, csrf, expires_at) = (
            session.id.clone(),
            session.csrf_token.clone(),
            session.expires_at,
        );
        if !self
            .run(move |s| s.rotate_admin_session(&old, &id, &token_hash, &csrf, expires_at))
            .await?
        {
            return Err(AuthError::NotFound);
        }
        Ok((token, session))
    }

    async fn extend_unbound_session(
        &self,
        _session_id: &str,
        _now: i64,
        _cookie_ttl: Duration,
        _idle_ttl: Duration,
    ) -> passgate::Result<Option<i64>> {
        Ok(None)
    }

    async fn touch_session_idle(
        &self,
        _session_id: &str,
        _now: i64,
        _idle_ttl: Duration,
    ) -> passgate::Result<()> {
        Ok(())
    }

    async fn delete_session(&self, session_id: &str) -> passgate::Result<()> {
        let id = session_id.to_owned();
        self.run(move |s| s.delete_admin_session(&id)).await
    }

    async fn delete_expired_sessions(&self, now_unix: i64) -> passgate::Result<usize> {
        self.run(move |s| s.purge_admin_sessions(now_unix)).await
    }

    async fn delete_user_sessions(&self, user_id: i64) -> passgate::Result<usize> {
        self.run(move |s| s.delete_admin_sessions_of(user_id)).await
    }

    async fn sessions_by_user(
        &self,
        user_id: i64,
        now_unix: i64,
    ) -> passgate::Result<Vec<Session>> {
        let found = self
            .run(move |s| s.admin_sessions_of(user_id, now_unix))
            .await?;
        Ok(found.into_iter().map(to_session).collect())
    }

    async fn set_session_client(
        &self,
        _session_id: &str,
        _client_ip: &str,
        _user_agent: &str,
    ) -> passgate::Result<()> {
        Ok(())
    }
}

impl PanelStore {
    /// Gives a device-bound `session` its next cookie with `save`.
    async fn next_cookie(
        &self,
        mut session: Session,
        now_unix: i64,
        cookie_ttl: Duration,
        save: impl FnOnce(&Store, &str, NextToken<'_>) -> Result<bool, StoreError> + Send + 'static,
    ) -> passgate::Result<(String, Session)> {
        let token = random_token_b64url(32);
        let token_hash = sha256_hex(token.as_bytes());
        // Never past the moment the current cookie would have stopped working anyway.
        let previous_until = (now_unix + DBSC_ROTATION_GRACE_SECS).min(session.expires_at);
        session.expires_at = cookie_expiry(true, session.absolute_expires_at, now_unix, cookie_ttl);
        let (id, expires_at) = (session.id.clone(), session.expires_at);
        let saved = self
            .run(move |s| {
                let next = NextToken {
                    token_hash: &token_hash,
                    expires_at,
                    previous_until,
                };
                save(s, &id, next)
            })
            .await?;
        if !saved {
            return Err(AuthError::Conflict);
        }
        Ok((token, session))
    }
}

// --- HTTP -------------------------------------------------------------------

pub(super) fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v.to_owned())
}

/// Sets a cookie, or deletes it with `max_age` 0. The attributes are the ones passgate names
/// to browsers that renew the session's cookie: they must match.
pub(super) fn set_cookie(res: &mut Response, gate: &Gate, name: &str, value: &str, max_age: i64) {
    let secure = if gate.config().secure() {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{secure}",
        max_age.max(0)
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().append(SET_COOKIE, val);
    }
}

/// Keeps a flow's signed state in this browser for as long as it can be finished.
pub(super) fn set_ceremony_cookie(res: &mut Response, gate: &Gate, name: &str, value: &str) {
    set_cookie(
        res,
        gate,
        name,
        value,
        i64::try_from(OTP_TTL_SECS).unwrap_or(0),
    );
}

fn set_session_cookie(res: &mut Response, gate: &Gate, token: &str, session: &Session) {
    let max_age = session.expires_at - gate.now_unix();
    set_cookie(
        res,
        gate,
        &gate.config().cookie_names().session,
        token,
        max_age,
    );
}

/// Gives the browser the session it just signed in to, and offers to bind it to the device.
pub(super) fn signed_in(mut res: Response, gate: &Gate, started: &StartedSession) -> Response {
    set_session_cookie(&mut res, gate, &started.cookie_token, &started.session);
    if let Some(val) = started
        .dbsc_registration_header
        .as_deref()
        .and_then(|v| HeaderValue::from_str(v).ok())
    {
        res.headers_mut()
            .insert(HeaderName::from_static("secure-session-registration"), val);
    }
    res
}

/// Gives the browser its session after a rotation; the page learns the new CSRF token from
/// a header, whatever the answer is.
pub(super) fn rotated(mut res: Response, gate: &Gate, token: &str, session: &Session) -> Response {
    set_session_cookie(&mut res, gate, token, session);
    if let Ok(val) = HeaderValue::from_str(&session.csrf_token) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-csrf-token"), val);
    }
    res
}

/// Why a sign-in step was refused, for the JSON API and the forms to word their own way.
pub(super) enum Refusal {
    TooMany(Duration),
    Because(StatusCode, &'static str),
}

impl Refusal {
    pub(super) fn json(self) -> Response {
        match self {
            Self::TooMany(retry) => super::too_many_requests_json(retry),
            Self::Because(status, msg) => json_error(status, msg),
        }
    }
}

const CODE_SENT: &str = "If that email is authorized, a 6-digit sign-in code has been sent.";
const WRONG_CODE: Refusal =
    Refusal::Because(StatusCode::UNAUTHORIZED, "Invalid or expired sign-in code.");
const INTERNAL: Refusal = Refusal::Because(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");

/// A code asked for: what to tell, the same whether or not the address has an account.
pub(super) struct CodeRequested {
    pub email: String,
    pub message: &'static str,
    flow: Option<String>,
}

impl CodeRequested {
    /// Ties the code to this browser: another one cannot use it.
    pub(super) fn with_cookie(&self, mut res: Response, gate: &Gate) -> Response {
        if let Some(flow) = &self.flow {
            let name = gate.config().cookie_names().email_login;
            set_ceremony_cookie(&mut res, gate, &name, flow);
        }
        res
    }
}

fn limit_codes<B: Backends>(app: &App<B>, email: &str) -> Result<(), Refusal> {
    let limited = |retry| {
        tracing::warn!(email, "email code rate limit exceeded");
        Refusal::TooMany(retry)
    };
    app.rate_limiter
        .check("otp:req:all", app.rate_limits.otp_request_global)
        .map_err(limited)?;
    if !email.is_empty() {
        app.rate_limiter
            .check(
                &format!("otp:req:{email}"),
                app.rate_limits.otp_request_per_email,
            )
            .map_err(limited)?;
    }
    Ok(())
}

fn mail_refusal(e: AuthError) -> Refusal {
    match e {
        AuthError::Mailer(e) => {
            tracing::error!(error = %e, "cannot send the email code");
            Refusal::Because(StatusCode::BAD_GATEWAY, "Unable to deliver the email.")
        }
        AuthError::RateLimited => Refusal::TooMany(Duration::from_secs(600)),
        e => {
            tracing::error!(error = %e, "cannot prepare the email code");
            INTERNAL
        }
    }
}

pub(super) async fn request_code<B: Backends>(
    app: &App<B>,
    gate: &Gate,
    email: &str,
) -> Result<CodeRequested, Refusal> {
    let email = normalize_email(email);
    limit_codes(app, &email)?;
    let flow = match gate.start_email_login(&email, "", None).await {
        Ok((_, flow)) => Some(flow),
        Err(AuthError::InvalidInput(_)) => None,
        Err(e) => return Err(mail_refusal(e)),
    };
    Ok(CodeRequested {
        email,
        message: CODE_SENT,
        flow,
    })
}

pub(super) async fn sign_in_with_code<B: Backends>(
    app: &App<B>,
    gate: &Gate,
    headers: &HeaderMap,
    email: &str,
    code: &str,
) -> Result<StartedSession, Refusal> {
    let email = normalize_email(email);
    if !email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("otp:ver:{email}"),
            app.rate_limits.otp_verify_per_email,
        )
    {
        tracing::warn!(%email, "per-email OTP verify rate limit exceeded");
        return Err(Refusal::TooMany(retry));
    }
    let names = gate.config().cookie_names();
    let flow = read_cookie(headers, &names.email_login).ok_or(WRONG_CODE)?;
    let previous = read_cookie(headers, &names.session);
    let started = gate
        .finish_email_login(&flow, code.trim(), previous.as_deref())
        .await
        .map_err(|e| match e {
            AuthError::Store(e) => {
                tracing::error!(error = %e, "cannot check the sign-in code");
                INTERNAL
            }
            _ => WRONG_CODE,
        })?;
    tracing::info!(email = %started.user.email, method = "otp", "admin signed in");
    Ok(started)
}

/// Signs in with a passkey, whether or not the email was typed first.
pub(super) async fn sign_in_with_passkey<B: Backends>(
    app: &App<B>,
    gate: &Gate,
    headers: &HeaderMap,
    mut credential: PublicKeyCredential,
) -> Result<StartedSession, Refusal> {
    let names = gate.config().cookie_names();
    let ceremony = read_cookie(headers, &names.passkey).ok_or(Refusal::Because(
        StatusCode::BAD_REQUEST,
        "challenge expired or invalid",
    ))?;
    let credential_id = URL_SAFE_NO_PAD.encode(&credential.raw_id);
    if credential.response.user_handle.is_none() {
        // A security key that did not save the passkey does not say whose it is. It is only
        // a hint: the signature is checked against that account's registered keys.
        let id = credential_id.clone();
        credential.response.user_handle = app
            .with_store(move |s| s.find_admin_passkey_by_credential_id(&id))
            .await
            .ok()
            .flatten()
            .and_then(|row| Uuid::parse_str(&row.user_uuid).ok())
            .map(|uuid| uuid.as_bytes().to_vec());
    }
    let previous = read_cookie(headers, &names.session);
    let started = gate
        .finish_passkey_login(&ceremony, &credential, previous.as_deref())
        .await
        .map_err(|e| {
            tracing::info!(error = %e, "passkey sign-in rejected");
            Refusal::Because(StatusCode::UNAUTHORIZED, "passkey verification failed")
        })?;
    note_passkey_device(app, headers, credential_id).await;
    tracing::info!(email = %started.user.email, method = "passkey", "admin signed in");
    Ok(started)
}

/// Records the browser a passkey was just used from, as its details show.
pub(super) async fn note_passkey_device<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    credential_id: String,
) {
    if let Some(device) = request_device(headers) {
        let saved = app
            .with_store(move |s| s.set_admin_passkey_used_from(&credential_id, &device))
            .await;
        if let Err(e) = saved {
            tracing::warn!(error = %e, "cannot record where the passkey was used");
        }
    }
}

// --- Confirming sensitive changes -------------------------------------------

/// How strictly a change must be confirmed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Confirm {
    /// Always, by passkey or email code.
    Always,
    /// Not for an account with no passkey, whose only way to confirm is the email that the
    /// change may be there to repair.
    UnlessOnlyEmail,
}

/// Lets a sensitive change through only with the single-use token of a fresh confirmation
/// (`X-Step-Up-Token`). Without it, the answer says how the account can confirm.
pub(super) async fn require_confirmation(
    gate: &Gate,
    headers: &HeaderMap,
    session: &PanelSession,
    confirm: Confirm,
) -> Result<(), Response> {
    let internal = |e: AuthError| {
        tracing::error!(error = %e, "cannot check the confirmation");
        json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
    };
    let ways = gate
        .available_step_up_factors(&session.user)
        .await
        .map_err(internal)?;
    if confirm == Confirm::UnlessOnlyEmail && !ways.contains(&Factor::Passkey) {
        return Ok(());
    }
    let token = headers
        .get(passgate::STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok());
    match gate
        .verify_step_up(&session.inner, &session.user, token)
        .await
    {
        Ok(()) => Ok(()),
        Err(AuthError::StepUpRequired) => {
            let ways: Vec<&str> = ways.iter().map(Factor::as_str).collect();
            Err(json_error_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "error": "Confirm it is you to make this change.",
                    "confirm": ways,
                }),
            ))
        }
        Err(e) => Err(internal(e)),
    }
}

/// Emails the code that confirms a change. Returns the flow, tied to this session.
pub(super) async fn send_confirmation_code<B: Backends>(
    app: &App<B>,
    gate: &Gate,
    session: &PanelSession,
) -> Result<String, Refusal> {
    limit_codes(app, &session.email)?;
    gate.start_step_up_email(&session.inner, &session.user, "", None)
        .await
        .map(|(_, flow)| flow)
        .map_err(mail_refusal)
}
