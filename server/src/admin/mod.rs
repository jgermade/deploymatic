//! Embedded admin panel mounted at `/` when `admin:` is configured.
//!
//! When SQLite has no `owner` user yet, the panel starts in interactive setup
//! mode (`/setup`), guarded by a one-time setup token printed in the terminal.
//! Once an owner and SMTP relay are verified via email OTP, normal login
//! supports email OTP and WebAuthn passkeys with three roles (`owner`, `admin`,
//! `member`). Every authorization decision goes through `deploymatic-policy`.

mod api;
mod cluster_api;
mod config_api;
mod gate;
mod passkey_confirm;
mod passkey_info;
mod spa;
mod ui;
mod update_api;

pub(crate) use config_api::{
    github_deployment_reporter, github_release_api_auth, lookup_custom_webhook_secret,
    ui_channels_from_setting,
};

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deploymatic_artifact::Digest;
use deploymatic_config::{AdminConfig, AdminRole, Config, SmtpTls, is_valid_email};
use deploymatic_policy::{
    AdminAction, AdminDenial, authorize_admin, authorize_admin_login, normalize_email,
};
use deploymatic_store::{DeployFilter, NewDeploy, Status, Store, StoreError};
use passgate::AuthError;
use passgate::UserStore as _;
use passgate::axum::{handle_dbsc_refresh, handle_dbsc_register};
use rand::RngExt as _;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
};

use crate::admin::gate::Confirm;
use crate::admin::ui::{EnvironmentSummary, SetupView};
use crate::mailer::{CodeUse, Mailer, SmtpSettings};
use crate::pipeline::{self, Accepted};
use crate::{App, Backends, db_time, now};

const OTP_TTL_SECS: u64 = 600;
const MAX_OTP_ATTEMPTS: i64 = 5;
/// Sign-ins without an email are open to anyone, so only this many may start in the time
/// their ceremonies are kept in memory.
const ANONYMOUS_PASSKEY_STARTS: (u32, Duration) = (256, Duration::from_secs(300));
const DASHBOARD_DEPLOY_LIMIT: u32 = 50;
const DASHBOARD_DENIAL_LIMIT: u32 = 30;
const MAX_PASSKEY_NAME_LEN: usize = 64;

/// `img-src 'self'` only allows same-origin images: the favicon under `/assets/`.
const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                          img-src 'self'; connect-src 'self'; form-action 'self' https://github.com; \
                          frame-ancestors 'none'; base-uri 'none'";

/// Runtime state for the admin panel (only constructed when `config.admin` is `Some`).
pub(crate) struct AdminState {
    gate: Arc<gate::Gate>,
    setup: Mutex<SetupState>,
}

struct SetupState {
    /// `true` while the server is in first-boot setup mode (no `owner` in SQLite).
    /// The setup token itself lives in SQLite (see [`crate::setup`]).
    active: bool,
    /// Pending SMTP + owner email waiting for 6-digit OTP verification.
    pending: Option<PendingSetup>,
}

struct PendingSetup {
    owner_email: String,
    smtp: SmtpSettings,
    code_salt: String,
    code_hash: String,
    attempts: i64,
    expires_at: u64,
}

/// User name and display name stored in a new passkey: `DeployMatic:<email>`.
pub(crate) fn passkey_user_label(email: &str) -> String {
    format!("DeployMatic:{email}")
}

impl AdminState {
    pub(crate) fn new<M: Mailer + 'static>(
        admin: &AdminConfig,
        has_owner: bool,
        config: &Arc<RwLock<Arc<Config>>>,
        store: &Arc<Store>,
        mailer: &Arc<M>,
    ) -> Result<Self, String> {
        Ok(Self {
            gate: Arc::new(gate::build(&admin.public_url, config, store, mailer)?),
            setup: Mutex::new(SetupState {
                active: !has_owner,
                pending: None,
            }),
        })
    }

    pub(crate) fn is_setup_mode(&self) -> bool {
        self.setup.lock().unwrap_or_else(|e| e.into_inner()).active
    }
}

/// Mounts the admin panel routes at `/`.
pub(crate) fn router<B: Backends>(admin: &AdminState) -> Router<Arc<App<B>>> {
    // Called by the browser itself, not by the page, to bind the session to the device and
    // to renew its cookie.
    let dbsc = Router::new()
        .route("/auth/dbsc/register", post(handle_dbsc_register))
        .route("/auth/dbsc/refresh", post(handle_dbsc_refresh))
        .with_state(Arc::clone(&admin.gate));
    let base = Router::new()
        .merge(dbsc)
        .route("/assets/{*path}", get(spa::asset))
        .route("/setup/start", post(setup_start::<B>))
        .route("/setup/verify", post(setup_verify::<B>))
        .route("/auth/otp/request", post(otp_request::<B>))
        .route("/auth/otp/verify", post(otp_verify::<B>))
        .route("/auth/passkey/start", post(passkey_login_start::<B>))
        .route("/auth/passkey/finish", post(passkey_login_finish::<B>))
        .route("/auth/logout", post(logout::<B>))
        .route(
            "/passkeys/register/start",
            post(passkey_register_start::<B>),
        )
        .route(
            "/passkeys/register/finish",
            post(passkey_register_finish::<B>),
        )
        .route("/passkeys/{id}/rename", post(passkey_rename::<B>))
        .route("/passkeys/{id}/delete", post(passkey_delete::<B>))
        .route("/deploys/{id}/cancel", post(cancel_deploy::<B>))
        .route("/deploys/{id}/rollback", post(rollback_deploy::<B>))
        .route("/users/add", post(users_add::<B>))
        .route("/users/role", post(users_role::<B>))
        .route("/users/delete", post(users_delete::<B>))
        .route("/settings/smtp", post(settings_smtp_post::<B>))
        .merge(api::router::<B>())
        .merge(config_api::router::<B>())
        .merge(update_api::router::<B>())
        .merge(cluster_api::router::<B>());

    if spa::HAS_SPA {
        // SPA pages use canonical trailing-slash URLs (`/targets/`, `/deploys/7/`),
        // which map cleanly onto static hosting rewrites. The slash-less form
        // permanently redirects to the canonical one, query string included.
        let mut router = base.route("/", get(spa::index));
        for page in SPA_PAGES {
            router = router
                .route(page, get(spa::redirect_to_slash))
                .route(&format!("{page}/"), get(spa::index));
        }
        router
    } else {
        base.route("/assets/admin.css", get(asset_css))
            .route("/assets/admin.js", get(asset_js))
            .route("/", get(dashboard::<B>))
            .route("/setup", get(setup_get::<B>))
            .route("/login", get(login_get::<B>))
            .route("/passkeys", get(passkeys_get::<B>))
            .route("/deploys/{id}", get(deploy_detail::<B>))
            .route("/users", get(users_get::<B>))
            .route("/settings", get(settings_get::<B>))
            .route("/styleguide", get(styleguide_get::<B>))
    }
}

/// SPA page routes, without their canonical trailing slash.
const SPA_PAGES: &[&str] = &[
    "/setup",
    "/login",
    "/passkeys",
    "/deploys",
    "/deploys/{id}",
    "/users",
    "/settings",
    "/keys",
    // Old address of the Keys page, kept so bookmarks still open it.
    "/targets",
    "/integrations",
    "/projects",
    "/audit",
    "/admin",
    "/account",
    "/styleguide",
    "/version",
];

// --- Security headers & response helpers -----------------------------------

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_HEADER),
    );
    response
}

fn html_response(body: String) -> Response {
    with_security_headers(Html(body).into_response())
}

fn json_error(status: StatusCode, message: &str) -> Response {
    json_error_response(status, json!({ "error": message }))
}

fn json_error_response(status: StatusCode, body: serde_json::Value) -> Response {
    with_security_headers((status, Json(body)).into_response())
}

fn forbidden_response(message: &str) -> Response {
    with_security_headers((StatusCode::FORBIDDEN, message.to_owned()).into_response())
}

fn too_many_requests_response(retry_after: std::time::Duration) -> Response {
    let secs = crate::ratelimit::retry_after_secs(retry_after);
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        format!("Too many requests. Try again in {secs} seconds."),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        res.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    with_security_headers(res)
}

fn too_many_requests_json(retry_after: std::time::Duration) -> Response {
    let secs = crate::ratelimit::retry_after_secs(retry_after);
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "error": "too many requests", "retry_after_secs": secs })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        res.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    with_security_headers(res)
}

fn redirect_with_query(path: &str, key: &str, value: &str) -> Response {
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    with_security_headers(Redirect::to(&format!("{path}?{encoded}")).into_response())
}

fn redirect_login_with_email(email: &str, key: &str, value: &str) -> Response {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if !email.is_empty() {
        ser.append_pair("email", email);
    }
    ser.append_pair(key, value);
    let encoded = ser.finish();
    with_security_headers(Redirect::to(&format!("/login?{encoded}")).into_response())
}

async fn asset_css() -> Response {
    let mut res = ([(CONTENT_TYPE, "text/css; charset=utf-8")], ui::ADMIN_CSS).into_response();
    res.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    res
}

async fn asset_js() -> Response {
    let mut res = (
        [(CONTENT_TYPE, "application/javascript; charset=utf-8")],
        ui::ADMIN_JS,
    )
        .into_response();
    res.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    res
}

// --- Crypto, cookie, SMTP & session helpers --------------------------------

fn random_token_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill(&mut buf[..]);
    hex::encode(buf)
}

fn generate_otp_code() -> String {
    let n: u32 = rand::rng().random_range(0..1_000_000);
    format!("{n:06}")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hash_otp(salt: &str, email: &str, code: &str) -> String {
    sha256_hex(format!("{salt}:{email}:{code}").as_bytes())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub(crate) const INVALID_SETUP_TOKEN: &str = "Invalid or expired setup token. Generate a new one \
     in a terminal on the server with `deploymatic setup-token <config.yaml>`.";

/// Whether `candidate` is the current setup token stored in SQLite.
pub(crate) async fn setup_token_ok<B: Backends>(app: &App<B>, candidate: String) -> bool {
    let now_secs = now();
    match app
        .with_store(move |s| crate::setup::verify_setup_token(s, &candidate, now_secs))
        .await
    {
        Ok(ok) => ok,
        Err(e) => {
            tracing::error!(error = %e, "cannot read the setup token");
            false
        }
    }
}

fn is_setup_mode<B: Backends>(app: &App<B>) -> bool {
    app.admin.as_ref().is_some_and(AdminState::is_setup_mode)
}

/// The session of a request, already checked.
struct PanelSession {
    email: String,
    csrf_token: String,
    expires_at: i64,
    inner: passgate::Session,
    user: passgate::User,
}

struct AuthSession {
    session: Box<PanelSession>,
    role: AdminRole,
}

enum SessionAuth {
    Ok(AuthSession),
    Unauthenticated,
    Forbidden,
}

async fn lookup_user_role<B: Backends>(app: &App<B>, email: &str) -> Option<AdminRole> {
    let normalized = normalize_email(email);
    if normalized.is_empty() {
        return None;
    }
    app.with_store(move |s| s.get_admin_user(&normalized))
        .await
        .ok()
        .flatten()
        .map(|u| u.role)
}

/// The live session of the request's cookie, whatever its user may do.
async fn open_session<B: Backends>(app: &App<B>, headers: &HeaderMap) -> Option<PanelSession> {
    let gate = &app.admin.as_ref()?.gate;
    let token = gate::read_cookie(headers, &gate.config().cookie_names().session)?;
    let (inner, user) = match gate.authenticate_cookie(&token).await {
        Ok(pair) => pair,
        Err(AuthError::Unauthenticated) => return None,
        Err(e) => {
            tracing::error!(error = %e, "cannot read the session");
            return None;
        }
    };
    Some(PanelSession {
        email: user.email.clone(),
        csrf_token: inner.csrf_token.clone(),
        expires_at: inner.expires_at,
        inner,
        user,
    })
}

async fn load_session_for<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    action: AdminAction<'_>,
) -> SessionAuth {
    let Some(session) = open_session(app, headers).await else {
        return SessionAuth::Unauthenticated;
    };
    let role = lookup_user_role(app, &session.email).await;
    let expires_at = u64::try_from(session.expires_at).unwrap_or(0);
    let config = app.config();
    match authorize_admin(&config, &session.email, role, expires_at, action, now()) {
        Ok(grant) => SessionAuth::Ok(AuthSession {
            session: Box::new(session),
            role: grant.role,
        }),
        Err(AdminDenial::InsufficientRole { .. }) => SessionAuth::Forbidden,
        Err(_) => SessionAuth::Unauthenticated,
    }
}

fn smtp_settings(store: &Store, config: &Config) -> Result<Option<SmtpSettings>, String> {
    if let Some(raw) = store.get_admin_setting("smtp").map_err(|e| e.to_string())? {
        let settings: SmtpSettings =
            serde_json::from_str(&raw).map_err(|e| format!("corrupt SMTP settings in DB: {e}"))?;
        return Ok(Some(settings));
    }
    if let Some(cfg) = config.admin.as_ref().and_then(|a| a.smtp.as_ref()) {
        return Ok(Some(SmtpSettings::from_config(cfg)?));
    }
    Ok(None)
}

async fn load_smtp_settings<B: Backends>(app: &App<B>) -> Result<Option<SmtpSettings>, String> {
    let config = app.config();
    app.with_store(move |s| Ok(smtp_settings(s, &config)))
        .await
        .map_err(|e| e.to_string())?
}

/// Signs in the owner who just finished the setup, and answers with `res`.
async fn start_owner_session(
    gate: &gate::Gate,
    email: &str,
    res: Response,
) -> Result<Response, String> {
    let user = gate
        .store()
        .user_by_email(email)
        .await
        .map_err(|e| e.to_string())?;
    let started = gate
        .start_session(&user, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(gate::signed_in(res, gate, &started))
}

/// "Browser on OS" for the request's User-Agent, if recognisable.
fn request_device(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .and_then(passkey_info::describe_user_agent)
}

fn validate_passkey_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PASSKEY_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err("passkey name must be 1..64 printable characters");
    }
    Ok(trimmed.to_owned())
}

fn parse_smtp_tls(raw: &str) -> Result<SmtpTls, &'static str> {
    match raw.trim() {
        "starttls" => Ok(SmtpTls::Starttls),
        "tls" => Ok(SmtpTls::Tls),
        "none" => Ok(SmtpTls::None),
        _ => Err("Invalid SMTP TLS mode."),
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

// --- Query & form types ----------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct FlashQuery {
    msg: Option<String>,
    err: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetupStartForm {
    setup_token: String,
    owner_email: String,
    smtp_host: String,
    smtp_port: String,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Debug, Deserialize)]
struct SetupVerifyForm {
    code: String,
}

#[derive(Debug, Deserialize)]
struct OtpRequestForm {
    email: String,
}

#[derive(Debug, Deserialize)]
struct OtpVerifyForm {
    email: String,
    code: String,
}

#[derive(Debug, Deserialize)]
struct CsrfForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct RenamePasskeyForm {
    csrf_token: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct UserRoleForm {
    csrf_token: String,
    email: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct UserDeleteForm {
    csrf_token: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct SmtpSettingsForm {
    csrf_token: String,
    smtp_host: String,
    smtp_port: String,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Debug, Deserialize)]
struct PasskeyStartRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
struct PasskeyAuthFinishRequest {
    credential: PublicKeyCredential,
}

/// Registration options asking for a discoverable ("resident") passkey, so the
/// account can sign in later without typing its email. `preferred` still lets
/// a security key without free slots register a non-resident one; the server
/// does not require either kind. Password managers list a passkey by its user
/// name, so it carries the product name.
fn registration_options(options: &CreationChallengeResponse, email: &str) -> serde_json::Value {
    let mut value = serde_json::to_value(options).unwrap_or(serde_json::Value::Null);
    let label = passkey_user_label(email);
    if let Some(public_key) = value.get_mut("publicKey").and_then(|v| v.as_object_mut()) {
        if let Some(user) = public_key.get_mut("user").and_then(|v| v.as_object_mut()) {
            user.insert("name".to_owned(), json!(label));
            user.insert("displayName".to_owned(), json!(label));
        }
        let selection = public_key
            .entry("authenticatorSelection")
            .or_insert_with(|| json!({}));
        if let Some(sel) = selection.as_object_mut() {
            sel.insert("residentKey".to_owned(), json!("preferred"));
        }
    }
    value
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterFinishRequest {
    name: String,
    credential: RegisterPublicKeyCredential,
}

// --- Handlers: initial setup -----------------------------------------------

async fn setup_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    if !admin_state.is_setup_mode() {
        return with_security_headers(Redirect::to("/").into_response());
    }

    let now_secs = now();
    let (pending_email, pending_smtp) = {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &guard.pending
            && p.expires_at <= now_secs
        {
            guard.pending = None;
        }
        match &guard.pending {
            Some(p) => (Some(p.owner_email.clone()), Some(p.smtp.clone())),
            None => (None, None),
        }
    };

    let config = app.config();
    let yaml_smtp = config.admin.as_ref().and_then(|a| a.smtp.as_ref());
    let smtp_host = pending_smtp
        .as_ref()
        .map(|s| s.host.clone())
        .or_else(|| yaml_smtp.map(|s| s.host.clone()))
        .unwrap_or_default();
    let smtp_port = pending_smtp
        .as_ref()
        .map(|s| s.port)
        .or_else(|| yaml_smtp.map(|s| s.port))
        .unwrap_or(587);
    let smtp_from = pending_smtp
        .as_ref()
        .map(|s| s.from.clone())
        .or_else(|| yaml_smtp.map(|s| s.from.clone()))
        .unwrap_or_default();
    let smtp_username = pending_smtp
        .as_ref()
        .and_then(|s| s.username.clone())
        .or_else(|| yaml_smtp.and_then(|s| s.username.clone()))
        .unwrap_or_default();
    let smtp_tls = pending_smtp
        .as_ref()
        .map(|s| s.tls)
        .or_else(|| yaml_smtp.map(|s| s.tls))
        .unwrap_or(SmtpTls::Starttls);
    let owner_email = pending_email.as_deref().unwrap_or("");

    html_response(ui::setup_page(&SetupView {
        pending_email: pending_email.as_deref(),
        owner_email,
        smtp_host: &smtp_host,
        smtp_port,
        smtp_from: &smtp_from,
        smtp_username: &smtp_username,
        smtp_tls,
        msg: query.msg.as_deref(),
        err: query.err.as_deref(),
    }))
}

async fn setup_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<SetupStartForm>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    if !admin_state.is_setup_mode() {
        return with_security_headers(Redirect::to("/").into_response());
    }
    if let Err(retry) = app
        .rate_limiter
        .check("setup:start", app.rate_limits.setup_start)
    {
        tracing::warn!("setup_start rate limit exceeded");
        return too_many_requests_response(retry);
    }
    if !setup_token_ok(&app, form.setup_token.clone()).await {
        tracing::warn!("invalid setup token submitted");
        return redirect_with_query("/setup", "err", INVALID_SETUP_TOKEN);
    }

    let owner_email = normalize_email(&form.owner_email);
    if !is_valid_email(&owner_email) {
        return redirect_with_query(
            "/setup",
            "err",
            "Owner email must be a valid email address.",
        );
    }

    let port: u16 = match form.smtp_port.trim().parse() {
        Ok(p) if p > 0 => p,
        _ => return redirect_with_query("/setup", "err", "SMTP port must be between 1 and 65535."),
    };
    let tls = match parse_smtp_tls(&form.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return redirect_with_query("/setup", "err", msg),
    };
    let smtp = SmtpSettings {
        host: form.smtp_host.trim().to_owned(),
        port,
        from: form.smtp_from.trim().to_owned(),
        username: non_empty_trimmed(&form.smtp_username),
        password: if form.smtp_password.is_empty() {
            None
        } else {
            Some(form.smtp_password)
        },
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return redirect_with_query("/setup", "err", &msg);
    }

    let code = generate_otp_code();
    let salt = random_hex(16);
    let code_hash = hash_otp(&salt, &owner_email, &code);
    if let Err(e) = app
        .mailer
        .send_otp(
            &smtp,
            &owner_email,
            &code,
            CodeUse::SignIn,
            OTP_TTL_SECS / 60,
        )
        .await
    {
        tracing::warn!(error = %e, email = %owner_email, "setup SMTP test delivery failed");
        return redirect_with_query("/setup", "err", &format!("SMTP delivery failed: {e}"));
    }

    let now_secs = now();
    {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.active {
            return with_security_headers(Redirect::to("/").into_response());
        }
        guard.pending = Some(PendingSetup {
            owner_email: owner_email.clone(),
            smtp,
            code_salt: salt,
            code_hash,
            attempts: 0,
            expires_at: now_secs.saturating_add(OTP_TTL_SECS),
        });
    }

    tracing::info!(email = %owner_email, "setup verification OTP sent");
    redirect_with_query(
        "/setup",
        "msg",
        "Verification code sent. Enter the 6-digit code above to complete setup.",
    )
}

async fn setup_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<SetupVerifyForm>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    if !admin_state.is_setup_mode() {
        return with_security_headers(Redirect::to("/").into_response());
    }
    if let Err(retry) = app
        .rate_limiter
        .check("setup:verify", app.rate_limits.setup_verify)
    {
        tracing::warn!("setup_verify rate limit exceeded");
        return too_many_requests_response(retry);
    }

    let invalid = "Invalid or expired verification code.";
    let code = form.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return redirect_with_query("/setup", "err", invalid);
    }

    let now_secs = now();
    let verified = {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.active {
            return with_security_headers(Redirect::to("/").into_response());
        }
        let Some(pending) = guard.pending.as_mut() else {
            return redirect_with_query(
                "/setup",
                "err",
                "Start setup first to receive a verification code.",
            );
        };
        if pending.expires_at <= now_secs || pending.attempts >= MAX_OTP_ATTEMPTS {
            guard.pending = None;
            return redirect_with_query("/setup", "err", invalid);
        }
        let candidate_hash = hash_otp(&pending.code_salt, &pending.owner_email, code);
        if !constant_time_eq(&candidate_hash, &pending.code_hash) {
            pending.attempts += 1;
            if pending.attempts >= MAX_OTP_ATTEMPTS {
                guard.pending = None;
            }
            return redirect_with_query("/setup", "err", invalid);
        }
        (pending.owner_email.clone(), pending.smtp.clone())
    };

    let (owner_email, smtp) = verified;
    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return redirect_with_query("/setup", "err", "Internal error.");
        }
    };
    let owner_for_store = owner_email.clone();
    match app
        .with_store(move |s| {
            s.complete_initial_setup(&owner_for_store, &smtp_json, db_time(now_secs))
        })
        .await
    {
        Ok(()) => {}
        Err(StoreError::SetupAlreadyCompleted) => {
            let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
            guard.active = false;
            guard.pending = None;
            return with_security_headers(Redirect::to("/login").into_response());
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot persist initial setup");
            return redirect_with_query("/setup", "err", "Internal error.");
        }
    }

    {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        guard.active = false;
        guard.pending = None;
    }

    tracing::info!(email = %owner_email, "initial setup completed; owner created");
    let res = (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/?msg=Setup+completed.")],
    )
        .into_response();
    match start_owner_session(&admin_state.gate, &owner_email, res).await {
        Ok(res) => with_security_headers(res),
        Err(e) => {
            tracing::error!(error = %e, "cannot create owner session after setup");
            with_security_headers(Redirect::to("/login").into_response())
        }
    }
}

// --- Handlers: login & OTP -------------------------------------------------

async fn login_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    if matches!(
        load_session_for(&app, &headers, AdminAction::ViewDashboard).await,
        SessionAuth::Ok(_)
    ) {
        return with_security_headers(Redirect::to("/").into_response());
    }
    html_response(ui::login_page(
        query.email.as_deref(),
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

/// A refused sign-in step, as the login form shows it.
fn login_refusal(refusal: gate::Refusal, email: &str) -> Response {
    match refusal {
        gate::Refusal::TooMany(retry) => too_many_requests_response(retry),
        gate::Refusal::Because(_, msg) => {
            redirect_login_with_email(&normalize_email(email), "err", msg)
        }
    }
}

async fn otp_request<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<OtpRequestForm>,
) -> Response {
    let Some(admin) = app.admin.as_ref().filter(|a| !a.is_setup_mode()) else {
        return with_security_headers(Redirect::to("/setup").into_response());
    };
    match gate::request_code(&app, &admin.gate, &form.email).await {
        Ok(sent) => sent.with_cookie(
            redirect_login_with_email(&sent.email, "msg", sent.message),
            &admin.gate,
        ),
        Err(refusal) => login_refusal(refusal, &form.email),
    }
}

async fn otp_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<OtpVerifyForm>,
) -> Response {
    let Some(admin) = app.admin.as_ref().filter(|a| !a.is_setup_mode()) else {
        return with_security_headers(Redirect::to("/setup").into_response());
    };
    match gate::sign_in_with_code(&app, &admin.gate, &headers, &form.email, &form.code).await {
        Ok(started) => {
            let res = (StatusCode::SEE_OTHER, [(LOCATION, "/")]).into_response();
            with_security_headers(gate::signed_in(res, &admin.gate, &started))
        }
        Err(refusal) => login_refusal(refusal, &form.email),
    }
}

/// Ends the request's session, if there is one and `csrf_ok` accepts its token.
async fn end_session<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    csrf_ok: impl FnOnce(&str) -> bool,
    mut res: Response,
) -> Option<Response> {
    let Some(admin) = app.admin.as_ref() else {
        return Some(res);
    };
    if let Some(session) = open_session(app, headers).await {
        if !csrf_ok(&session.csrf_token) {
            return None;
        }
        if let Err(e) = admin.gate.revoke_session(&session.inner).await {
            tracing::error!(error = %e, "cannot end the session");
        }
    }
    let name = admin.gate.config().cookie_names().session;
    gate::set_cookie(&mut res, &admin.gate, &name, "", 0);
    Some(res)
}

async fn logout<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let res = (StatusCode::SEE_OTHER, [(LOCATION, "/login")]).into_response();
    let csrf_ok = |expected: &str| constant_time_eq(&form.csrf_token, expected);
    match end_session(&app, &headers, csrf_ok, res).await {
        Some(res) => with_security_headers(res),
        None => forbidden_response("invalid CSRF token"),
    }
}

// --- Handlers: WebAuthn passkey login --------------------------------------

async fn passkey_login_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(req): Json<PasskeyStartRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    if admin_state.is_setup_mode() {
        return json_error(StatusCode::CONFLICT, "initial setup is required");
    }
    let gate = &admin_state.gate;
    let internal = |e: AuthError| {
        tracing::error!(error = %e, "cannot start passkey authentication");
        json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    };

    // No email: the browser offers the passkeys it holds for this site and the
    // chosen one names the account. With it, the browser is told which ones the
    // account has, as some security keys need.
    let email = normalize_email(&req.email);
    let (key, limit) = if email.is_empty() {
        ("passkey:start".to_owned(), ANONYMOUS_PASSKEY_STARTS)
    } else {
        (
            format!("passkey:start:{email}"),
            app.rate_limits.passkey_start_per_email,
        )
    };
    if let Err(retry) = app.rate_limiter.check(&key, limit) {
        tracing::warn!(%email, "passkey login start rate limit exceeded");
        return too_many_requests_json(retry);
    }
    let mut allowed = Vec::new();
    if !email.is_empty() {
        let role = lookup_user_role(&app, &email).await;
        if authorize_admin_login(&app.config(), &email, role).is_err() {
            return json_error(StatusCode::UNAUTHORIZED, "passkey sign-in unavailable");
        }
        let passkeys = match gate.store().user_by_email(&email).await {
            Ok(user) => gate.list_passkeys(&user).await,
            Err(e) => Err(e),
        };
        allowed = match passkeys {
            Ok(list) => list
                .iter()
                .map(|p| json!({ "type": "public-key", "id": URL_SAFE_NO_PAD.encode(&p.credential_id) }))
                .collect(),
            Err(e) => return internal(e),
        };
        if allowed.is_empty() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "No passkey is registered for this account yet. Sign in with an email code first.",
            );
        }
    }

    let (options, ceremony) = match gate.begin_passkey_login().await {
        Ok(pair) => pair,
        Err(e) => return internal(e),
    };
    let mut options = match serde_json::to_value(&options) {
        Ok(v) => v,
        Err(e) => return internal(AuthError::WebAuthn(e.to_string())),
    };
    if !allowed.is_empty() {
        options["publicKey"]["allowCredentials"] = json!(allowed);
    }
    let mut res = Json(json!({ "options": options })).into_response();
    let cfg = gate.config();
    gate::set_ceremony_cookie(&mut res, gate, &cfg.cookie_names().passkey, &ceremony);
    with_security_headers(res)
}

async fn passkey_login_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAuthFinishRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    let gate = &admin_state.gate;
    let mut res = match gate::sign_in_with_passkey(&app, gate, &headers, req.credential).await {
        Ok(started) => gate::signed_in(
            Json(json!({ "ok": true, "redirect": "/" })).into_response(),
            gate,
            &started,
        ),
        Err(refusal) => refusal.json(),
    };
    // One try per ceremony.
    gate::set_cookie(&mut res, gate, &gate.config().cookie_names().passkey, "", 0);
    with_security_headers(res)
}

// --- Handlers: dashboard, detail, cancel, rollback -------------------------

#[derive(Debug, Default, Deserialize)]
struct DashboardQuery {
    msg: Option<String>,
    err: Option<String>,
    project: Option<String>,
    env: Option<String>,
    status: Option<String>,
}

async fn dashboard<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<DashboardQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let config = app.config();
    let env_keys: Vec<(String, String)> = config
        .projects
        .iter()
        .flat_map(|(project, pcfg)| {
            pcfg.environments
                .keys()
                .map(move |env| (project.to_string(), env.to_string()))
        })
        .collect();
    let projects: Vec<String> = config.projects.keys().map(ToString::to_string).collect();
    let env_names: Vec<String> = config
        .projects
        .values()
        .flat_map(|p| p.environments.keys().map(ToString::to_string))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let filter_project = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let filter_env = query
        .env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let filter_status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(Status::parse_opt);

    let email = auth.session.email.clone();
    let fp_store = filter_project.clone();
    let fe_store = filter_env.clone();

    let data = app
        .with_store(move |s| {
            let mut environments = Vec::with_capacity(env_keys.len());
            for (project, environment) in env_keys {
                let current = s.current(&project, &environment)?;
                environments.push(EnvironmentSummary {
                    project,
                    environment,
                    current,
                });
            }
            let deploys = s.filtered_deploys(
                &DeployFilter {
                    project: fp_store.as_deref(),
                    environment: fe_store.as_deref(),
                    status: filter_status,
                },
                DASHBOARD_DEPLOY_LIMIT,
            )?;
            let denials = s.recent_denials(DASHBOARD_DENIAL_LIMIT)?;
            let passkeys = s.list_admin_passkeys(&email)?;
            Ok((environments, deploys, denials, passkeys.len()))
        })
        .await;

    let (environments, deploys, denials, passkey_count) = match data {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "cannot load admin dashboard");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::dashboard_page(&ui::DashboardView {
        email: &auth.session.email,
        role: auth.role,
        csrf_token: &auth.session.csrf_token,
        environments: &environments,
        deploys: &deploys,
        denials: &denials,
        passkey_count,
        projects: &projects,
        env_names: &env_names,
        filter_project: filter_project.as_deref(),
        filter_env: filter_env.as_deref(),
        filter_status,
        msg: query.msg.as_deref(),
        err: query.err.as_deref(),
    }))
}

async fn deploy_detail<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let data = app
        .with_store(move |s| {
            let Some(deploy) = s.get(id)? else {
                return Ok(None);
            };
            let history = s.history(&deploy.project, &deploy.environment, 20)?;
            Ok(Some((deploy, history)))
        })
        .await;

    let (deploy, history) = match data {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return with_security_headers(
                (StatusCode::NOT_FOUND, "deploy not found").into_response(),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, deploy = id, "cannot load deploy detail");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::deploy_detail_page(&ui::DeployDetailView {
        email: &auth.session.email,
        role: auth.role,
        csrf_token: &auth.session.csrf_token,
        deploy: &deploy,
        history: &history,
    }))
}

async fn cancel_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let deploy = match app.with_store(move |s| s.get(id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return redirect_with_query("/", "err", "Deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for cancel");
            return redirect_with_query("/", "err", "Internal error.");
        }
    };

    let expires_at = u64::try_from(auth.session.expires_at).unwrap_or(0);
    if let Err(denial) = authorize_admin(
        &app.config(),
        &auth.session.email,
        Some(auth.role),
        expires_at,
        AdminAction::CancelQueuedDeploy {
            project: &deploy.project,
            environment: &deploy.environment,
        },
        now(),
    ) {
        tracing::warn!(email = %auth.session.email, deploy = id, reason = %denial, "admin cancel denied");
        return match denial {
            AdminDenial::InsufficientRole { .. } => forbidden_response("insufficient role"),
            _ => redirect_with_query("/", "err", "Action not permitted."),
        };
    }

    let reason = format!("canceled by {}", auth.session.email);
    let now_secs = now();
    match app
        .with_store(move |s| s.cancel_queued(id, &reason, db_time(now_secs)))
        .await
    {
        Ok(true) => {
            tracing::info!(deploy = id, email = %auth.session.email, "queued deploy canceled by admin");
            redirect_with_query("/", "msg", &format!("Deploy #{id} canceled."))
        }
        Ok(false) => redirect_with_query(
            "/",
            "err",
            &format!("Deploy #{id} is no longer queued and cannot be canceled."),
        ),
        Err(e) => {
            tracing::error!(error = %e, deploy = id, "cannot cancel deploy");
            redirect_with_query("/", "err", "Internal error.")
        }
    }
}

async fn rollback_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let source = match app.with_store(move |s| s.get(source_id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return redirect_with_query("/", "err", "Source deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for rollback");
            return redirect_with_query("/", "err", "Internal error.");
        }
    };

    if source.status != Status::Succeeded {
        return redirect_with_query(
            "/",
            "err",
            "Rollback is only allowed from a previously succeeded deploy.",
        );
    }
    let Some(digest_raw) = source.digest.as_deref() else {
        return redirect_with_query("/", "err", "Source deploy has no recorded digest.");
    };
    let Ok(digest) = Digest::parse(digest_raw) else {
        return redirect_with_query("/", "err", "Source deploy digest is invalid.");
    };

    let now_secs = now();
    let expires_at = u64::try_from(auth.session.expires_at).unwrap_or(0);
    let grant = match authorize_admin(
        &app.config(),
        &auth.session.email,
        Some(auth.role),
        expires_at,
        AdminAction::Rollback {
            project: &source.project,
            environment: &source.environment,
        },
        now_secs,
    ) {
        Ok(grant) => grant,
        Err(denial) => {
            tracing::warn!(email = %auth.session.email, source_deploy = source_id, reason = %denial, "admin rollback denied");
            return match denial {
                AdminDenial::InsufficientRole { .. } => forbidden_response("insufficient role"),
                _ => redirect_with_query("/", "err", "Action not permitted."),
            };
        }
    };

    let (Some(project_name), Some(env_name)) = (grant.project, grant.environment) else {
        return redirect_with_query("/", "err", "Action not permitted.");
    };
    let project = project_name.to_string();
    let environment = env_name.to_string();
    let version = source.version.clone();
    let digest_str = digest.to_string();
    let admin_email = grant.email;
    let audit_claims = json!({
        "admin_email": admin_email,
        "rollback_from_deploy_id": source_id,
    });

    let new_id = {
        let (project, environment, version, digest_str, admin_email) = (
            project.clone(),
            environment.clone(),
            version.clone(),
            digest_str.clone(),
            admin_email.clone(),
        );
        match app
            .with_store(move |s| {
                let id = s.create_deploy(&NewDeploy {
                    project: &project,
                    environment: &environment,
                    version: &version,
                    issuer: "admin",
                    subject: Some(&admin_email),
                    claims: &audit_claims,
                    requested_at: db_time(now_secs),
                })?;
                s.set_digest(id, &digest_str)?;
                Ok(id)
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create rollback deploy");
                return redirect_with_query("/", "err", "Internal error.");
            }
        }
    };

    tracing::info!(
        deploy = new_id,
        rollback_from = source_id,
        %project,
        %environment,
        %version,
        %digest,
        email = %admin_email,
        "admin rollback accepted"
    );

    tokio::spawn(pipeline::run(
        Arc::clone(&app),
        Accepted {
            id: new_id,
            project,
            environment,
            version,
            actor: admin_email,
            trigger: crate::TriggerContext {
                kind: "rollback".into(),
                ..Default::default()
            },
            pinned_digest: Some(digest),
            rollback_of: Some(source_id),
            registries: Default::default(),
            github_deployment_id: None,
        },
    ));

    redirect_with_query(
        "/",
        "msg",
        &format!("Rollback queued as deploy #{new_id} (from #{source_id})."),
    )
}

// --- Handlers: user management (Owner only) --------------------------------

async fn users_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };

    let users = match app
        .with_store(deploymatic_store::Store::list_admin_users)
        .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list admin users");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::users_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        &users,
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

async fn users_add<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserRoleForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    if let Err(resp) = confirmed_form(&app, &headers, &auth, Confirm::Always, "/users").await {
        return resp;
    }

    let email = normalize_email(&form.email);
    if !is_valid_email(&email) {
        return redirect_with_query("/users", "err", "Enter a valid email address.");
    }
    let Some(role) = AdminRole::parse(form.role.trim()) else {
        return redirect_with_query("/users", "err", "Invalid role.");
    };

    let actor = auth.session.email.clone();
    let email_for_store = email.clone();
    let now_secs = now();
    match app
        .with_store(move |s| {
            s.upsert_admin_user(&email_for_store, role, Some(&actor), db_time(now_secs))
        })
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, role = role.as_str(), "admin user added/updated");
            redirect_with_query(
                "/users",
                "msg",
                &format!("Saved {email} as {}.", role.as_str()),
            )
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot demote the last remaining owner.")
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot upsert admin user");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

async fn users_role<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserRoleForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    if let Err(resp) = confirmed_form(&app, &headers, &auth, Confirm::Always, "/users").await {
        return resp;
    }

    let email = normalize_email(&form.email);
    let Some(role) = AdminRole::parse(form.role.trim()) else {
        return redirect_with_query("/users", "err", "Invalid role.");
    };

    let email_for_store = email.clone();
    match app
        .with_store(move |s| s.set_admin_user_role(&email_for_store, role))
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, role = role.as_str(), "admin user role updated");
            redirect_with_query(
                "/users",
                "msg",
                &format!("Updated {email} to {}.", role.as_str()),
            )
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot demote the last remaining owner.")
        }
        Err(StoreError::UserNotFound(_)) => redirect_with_query("/users", "err", "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot update admin user role");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

async fn users_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserDeleteForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    if let Err(resp) = confirmed_form(&app, &headers, &auth, Confirm::Always, "/users").await {
        return resp;
    }

    let email = normalize_email(&form.email);
    let email_for_store = email.clone();
    match app
        .with_store(move |s| s.delete_admin_user(&email_for_store))
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, "admin user removed");
            redirect_with_query("/users", "msg", &format!("Removed {email}."))
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot remove the last remaining owner.")
        }
        Err(StoreError::UserNotFound(_)) => redirect_with_query("/users", "err", "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot remove admin user");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

// --- Handlers: SMTP settings (Owner only) ----------------------------------

async fn settings_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };

    let smtp = match load_smtp_settings(&app).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot load SMTP settings");
            None
        }
    };

    html_response(ui::settings_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        smtp.as_ref(),
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

async fn settings_smtp_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<SmtpSettingsForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    if let Err(resp) =
        confirmed_form(&app, &headers, &auth, Confirm::UnlessOnlyEmail, "/settings").await
    {
        return resp;
    }

    let port: u16 = match form.smtp_port.trim().parse() {
        Ok(p) if p > 0 => p,
        _ => {
            return redirect_with_query(
                "/settings",
                "err",
                "SMTP port must be between 1 and 65535.",
            );
        }
    };
    let tls = match parse_smtp_tls(&form.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return redirect_with_query("/settings", "err", msg),
    };
    let username = non_empty_trimmed(&form.smtp_username);
    let password = if !form.smtp_password.is_empty() {
        Some(form.smtp_password)
    } else if username.is_some() {
        load_smtp_settings(&app)
            .await
            .ok()
            .flatten()
            .and_then(|existing| existing.password)
    } else {
        None
    };

    let smtp = SmtpSettings {
        host: form.smtp_host.trim().to_owned(),
        port,
        from: form.smtp_from.trim().to_owned(),
        username,
        password,
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return redirect_with_query("/settings", "err", &msg);
    }

    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return redirect_with_query("/settings", "err", "Internal error.");
        }
    };
    let now_secs = now();
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("smtp", &smtp_json, db_time(now_secs)))
        .await
    {
        tracing::error!(error = %e, "cannot persist SMTP settings");
        return redirect_with_query("/settings", "err", "Internal error.");
    }

    tracing::info!(actor = %auth.session.email, host = %smtp.host, port = smtp.port, "SMTP settings updated");
    redirect_with_query("/settings", "msg", "SMTP settings saved.")
}

// --- Handlers: passkey management ------------------------------------------

async fn passkeys_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let email = auth.session.email.clone();
    let passkeys = match app.with_store(move |s| s.list_admin_passkeys(&email)).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list admin passkeys");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::passkeys_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        &passkeys,
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

/// [`gate::require_confirmation`] for the forms of the page without JavaScript modules, which
/// have no way to ask: they send whoever must confirm to the panel.
async fn confirmed_form<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    auth: &AuthSession,
    confirm: Confirm,
    page: &str,
) -> Result<(), Response> {
    let Some(admin_state) = app.admin.as_ref() else {
        return Err(forbidden_response("admin panel is disabled"));
    };
    gate::require_confirmation(&admin_state.gate, headers, &auth.session, confirm)
        .await
        .map_err(|_| {
            redirect_with_query(
                page,
                "err",
                "This change needs a passkey or an email code. Make it from the web panel.",
            )
        })
}

fn check_csrf_header(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|actual| constant_time_eq(actual, expected))
}

/// The session allowed to manage its own passkeys, with the CSRF header checked.
async fn passkey_owner<'a, B: Backends>(
    app: &'a App<B>,
    headers: &HeaderMap,
) -> Result<(&'a gate::Gate, PanelSession), Response> {
    let Some(admin_state) = app.admin.as_ref() else {
        return Err(json_error(StatusCode::NOT_FOUND, "admin panel is disabled"));
    };
    let auth = match load_session_for(app, headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        SessionAuth::Forbidden => return Err(json_error(StatusCode::FORBIDDEN, "forbidden")),
    };
    if !check_csrf_header(headers, &auth.session.csrf_token) {
        return Err(json_error(StatusCode::FORBIDDEN, "invalid CSRF token"));
    }
    Ok((&admin_state.gate, *auth.session))
}

async fn passkey_register_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    let (gate, session) = match passkey_owner(&app, &headers).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if let Err(resp) = gate::require_confirmation(gate, &headers, &session, Confirm::Always).await {
        return resp;
    }
    match gate.begin_passkey_register(&session.user).await {
        Ok((options, ceremony)) => {
            let options = registration_options(&options, &session.email);
            let mut res = Json(json!({ "options": options })).into_response();
            let name = gate.config().cookie_names().passkey;
            gate::set_ceremony_cookie(&mut res, gate, &name, &ceremony);
            with_security_headers(res)
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot start passkey registration");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

async fn passkey_register_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> Response {
    // Confirmed when it started: only that session's browser has the ceremony.
    let (gate, session) = match passkey_owner(&app, &headers).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let name = match validate_passkey_name(&req.name) {
        Ok(name) => name,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let cookie_name = gate.config().cookie_names().passkey;
    let Some(ceremony) = gate::read_cookie(&headers, &cookie_name) else {
        return json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid");
    };
    let registered = gate
        .finish_passkey_register(
            &session.inner,
            &session.user,
            &ceremony,
            &name,
            &req.credential,
        )
        .await;
    let (record, token, new_session) = match registered {
        Ok(done) => done,
        Err(e @ AuthError::Store(_)) => {
            tracing::error!(error = %e, "cannot store passkey");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
        Err(e) => {
            tracing::info!(error = %e, email = %session.email, "passkey registration rejected");
            return json_error(StatusCode::BAD_REQUEST, "passkey registration failed");
        }
    };

    // Labels only: the attestation object was verified above, and nothing here
    // takes part in authentication.
    let aaguid =
        passkey_info::aaguid_from_attestation_object(&req.credential.response.attestation_object);
    let device = request_device(&headers);
    if let Err(e) = app
        .with_store(move |s| {
            s.set_admin_passkey_details(record.id, aaguid.as_deref(), device.as_deref())
        })
        .await
    {
        tracing::warn!(error = %e, "cannot store the passkey's details");
    }
    tracing::info!(email = %session.email, "admin passkey registered");
    let mut res = Json(json!({ "ok": true })).into_response();
    gate::set_cookie(&mut res, gate, &cookie_name, "", 0);
    with_security_headers(gate::rotated(res, gate, &token, &new_session))
}

async fn passkey_rename<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<RenamePasskeyForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    let name = match validate_passkey_name(&form.name) {
        Ok(n) => n,
        Err(msg) => return redirect_with_query("/passkeys", "err", msg),
    };
    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.rename_admin_passkey(id, &email, &name))
        .await
    {
        Ok(true) => redirect_with_query("/passkeys", "msg", "Passkey renamed."),
        Ok(false) => redirect_with_query("/passkeys", "err", "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot rename passkey");
            redirect_with_query("/passkeys", "err", "Internal error.")
        }
    }
}

async fn passkey_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    if let Err(resp) = confirmed_form(&app, &headers, &auth, Confirm::Always, "/passkeys").await {
        return resp;
    }
    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.delete_admin_passkey(id, &email))
        .await
    {
        Ok(true) => {
            tracing::info!(passkey = id, email = %auth.session.email, "admin passkey deleted");
            redirect_with_query("/passkeys", "msg", "Passkey deleted.")
        }
        Ok(false) => redirect_with_query("/passkeys", "err", "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete passkey");
            redirect_with_query("/passkeys", "err", "Internal error.")
        }
    }
}

async fn styleguide_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    html_response(ui::styleguide_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
    ))
}
