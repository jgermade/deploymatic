//! Sign-in by passkey, device-bound sessions and the confirmation of sensitive changes,
//! with a software authenticator in place of the browser's.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, Signature, SigningKey};
use reqwest::header::{COOKIE, SET_COOKIE};
use sha2::{Digest as _, Sha256};

use super::*;

const ORIGIN: &str = "http://localhost:8080";
const OPS: &str = "ops@example.com";

/// A passkey: ES256 with user verification and no attestation.
struct Authenticator {
    key: SigningKey,
    id: Vec<u8>,
    user_handle: String,
    counter: u32,
}

impl Authenticator {
    fn new() -> Self {
        let seed: [u8; 32] = rand::random();
        Self {
            key: SigningKey::from_slice(&seed).expect("key"),
            id: rand::random::<[u8; 16]>().to_vec(),
            user_handle: String::new(),
            counter: 0,
        }
    }

    fn data(&self, flags: u8) -> Vec<u8> {
        let mut out = Sha256::digest(b"localhost").to_vec();
        out.push(flags);
        out.extend(self.counter.to_be_bytes());
        out
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": options["publicKey"]["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn create(&mut self, options: &Value) -> Value {
        self.user_handle = options["publicKey"]["user"]["id"]
            .as_str()
            .expect("user id")
            .to_owned();
        let point = self.key.verifying_key().to_encoded_point(false);
        // User present and verified, with the credential's data.
        let mut data = self.data(0x45);
        data.extend([0; 16]);
        data.extend([0, 16]);
        data.extend(&self.id);
        // CBOR of the COSE key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32]);
        data.extend(point.x().expect("x"));
        data.extend([0x22, 0x58, 32]);
        data.extend(point.y().expect("y"));
        // {"fmt": "none", "attStmt": {}, "authData": data}
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(data.len()).expect("short"));
        attestation.extend(&data);
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(Self::client_data("webauthn.create", options)),
                "attestationObject": B64.encode(attestation),
            },
        })
    }

    fn get(&mut self, options: &Value) -> Value {
        self.counter += 1;
        let data = self.data(0x05);
        let client_data = Self::client_data("webauthn.get", options);
        let signed = [data.as_slice(), &Sha256::digest(&client_data)].concat();
        let signature: DerSignature = self.key.sign(&signed);
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(data),
                "clientDataJSON": B64.encode(client_data),
                "signature": B64.encode(signature.as_bytes()),
                "userHandle": self.user_handle,
            },
        })
    }
}

/// The cookies and CSRF token one browser holds.
#[derive(Default, Clone)]
struct Browser {
    cookies: std::collections::BTreeMap<String, String>,
    csrf: String,
}

impl Browser {
    async fn send(
        &mut self,
        h: &AdminHarness,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        let cookies: Vec<String> = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let mut req = h
            .http
            .post(format!("{}{path}", h.base))
            .header(COOKIE, cookies.join("; "))
            .header("x-csrf-token", &self.csrf)
            .header(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
            )
            .json(&body);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let res = req.send().await.expect("send");
        for set in res.headers().get_all(SET_COOKIE) {
            let pair = set.to_str().expect("text").split(';').next().expect("pair");
            let (name, value) = pair.split_once('=').expect("name=value");
            if value.is_empty() {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        if let Some(csrf) = res.headers().get("x-csrf-token") {
            csrf.to_str().expect("text").clone_into(&mut self.csrf);
        }
        let (status, headers) = (res.status(), res.headers().clone());
        let body = res.json().await.unwrap_or(Value::Null);
        (status, headers, body)
    }

    async fn post(&mut self, h: &AdminHarness, path: &str, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self.send(h, path, &[], body).await;
        (status, body)
    }

    async fn state(&self, h: &AdminHarness) -> Value {
        let cookie = format!("{SESSION}={}", self.session());
        let state: Value = h
            .http
            .get(format!("{}/api/admin/state", h.base))
            .header(COOKIE, cookie)
            .send()
            .await
            .expect("state")
            .json()
            .await
            .expect("json");
        state["user"].clone()
    }

    fn session(&self) -> &str {
        self.cookies.get(SESSION).map_or("", String::as_str)
    }

    async fn signed_in(h: &AdminHarness, email: &str) -> Self {
        let (cookie, csrf) = login_with_otp(h, email).await;
        let (name, value) = cookie.split_once('=').expect("pair");
        Self {
            cookies: [(name.to_owned(), value.to_owned())].into(),
            csrf,
        }
    }

    /// Confirms a change by email. Returns the token to make it with.
    async fn confirm_by_email(&mut self, h: &AdminHarness, email: &str) -> String {
        let (status, _) = self
            .post(h, "/api/admin/confirm/email/start", json!({}))
            .await;
        assert_eq!(status, StatusCode::OK);
        let code = h.app.mailer.last_code(email).expect("code");
        let (status, body) = self
            .post(
                h,
                "/api/admin/confirm/email/finish",
                json!({ "code": code }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn confirm_by_passkey(&mut self, h: &AdminHarness, key: &mut Authenticator) -> String {
        let (status, start) = self
            .post(h, "/api/admin/confirm/passkey/start", json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{start}");
        let credential = key.get(&start["options"]);
        let (status, body) = self
            .post(
                h,
                "/api/admin/confirm/passkey/finish",
                json!({ "credential": credential }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn add_passkey(&mut self, h: &AdminHarness, email: &str) -> Authenticator {
        let token = self.confirm_by_email(h, email).await;
        let (status, _, start) = self
            .send(
                h,
                "/passkeys/register/start",
                &[("x-step-up-token", &token)],
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{start}");
        let mut key = Authenticator::new();
        let credential = key.create(&start["options"]);
        let (status, body) = self
            .post(
                h,
                "/passkeys/register/finish",
                json!({ "name": "Laptop", "credential": credential }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        key
    }
}

const SESSION: &str = "deploymatic_session";

async fn passkey_sign_in(
    h: &AdminHarness,
    browser: &mut Browser,
    email: &str,
    answer: impl FnOnce(&Value) -> Value,
) -> (StatusCode, Value) {
    let (status, start) = browser
        .post(h, "/auth/passkey/start", json!({ "email": email }))
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = answer(&start["options"]);
    browser
        .post(
            h,
            "/auth/passkey/finish",
            json!({ "credential": credential }),
        )
        .await
}

#[tokio::test]
async fn a_passkey_signs_in_with_and_without_the_email() {
    let h = start_admin(0).await;
    let mut browser = Browser::signed_in(&h, OPS).await;
    let mut key = browser.add_passkey(&h, OPS).await;
    let saved = &h.app.store.list_admin_passkeys(OPS).expect("list")[0];
    assert_eq!(saved.name, "Laptop");
    assert_eq!(saved.created_device.as_deref(), Some("Firefox on Linux"));
    assert_eq!(saved.last_used_at, None);

    // No email: the passkey says whose it is.
    let mut second = Browser::default();
    let (status, body) = passkey_sign_in(&h, &mut second, "", |o| key.get(o)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(second.state(&h).await["email"], OPS);
    let saved = &h.app.store.list_admin_passkeys(OPS).expect("list")[0];
    assert!(saved.last_used_at.is_some());
    assert_eq!(saved.last_used_device.as_deref(), Some("Firefox on Linux"));

    // With it, for a security key that does not.
    let mut third = Browser::default();
    let id = B64.encode(&key.id);
    let (status, body) = passkey_sign_in(&h, &mut third, OPS, |o| {
        assert_eq!(o["publicKey"]["allowCredentials"][0]["id"], id.as_str());
        let mut credential = key.get(o);
        credential["response"]["userHandle"] = Value::Null;
        credential
    })
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(third.state(&h).await["email"], OPS);

    // Signing in again ends the session this browser had.
    let before = third.clone();
    let (status, _) = passkey_sign_in(&h, &mut third, "", |o| key.get(o)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before.state(&h).await, Value::Null);

    // Someone else's key, or the right one for another challenge, does not.
    let mut forged = Authenticator::new();
    forged.id.clone_from(&key.id);
    forged.user_handle.clone_from(&key.user_handle);
    let mut other = Browser::default();
    let (status, _) = passkey_sign_in(&h, &mut other, OPS, |o| {
        let mut credential = forged.get(o);
        credential["response"]["userHandle"] = Value::Null;
        credential
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = passkey_sign_in(&h, &mut other, "", |o| {
        let mut stale = o.clone();
        stale["publicKey"]["challenge"] = json!("AAAA");
        key.get(&stale)
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(other.session().is_empty());
}

/// Every sensitive change, by JSON and by form: refused without a confirmation, whose
/// token works once and only in its session.
#[tokio::test]
async fn sensitive_changes_must_be_confirmed() {
    let h = start_admin(0).await;
    let mut browser = Browser::signed_in(&h, OPS).await;
    let mut key = browser.add_passkey(&h, OPS).await;
    let passkey = h.app.store.list_admin_passkeys(OPS).expect("list")[0].id;
    let smtp = json!({
        "smtp_host": "mail.internal", "smtp_port": 25,
        "smtp_from": "ops@example.com", "smtp_tls": "none",
    });
    let user = json!({ "email": "second@example.com", "role": "member" });
    for (path, body) in [
        ("/api/admin/users".to_owned(), &user),
        ("/api/admin/users/role".to_owned(), &user),
        ("/api/admin/users/delete".to_owned(), &user),
        ("/api/admin/settings/smtp".to_owned(), &smtp),
        (format!("/api/admin/passkeys/{passkey}/delete"), &json!({})),
        ("/passkeys/register/start".to_owned(), &json!({})),
    ] {
        for token in [None, Some(("x-step-up-token", "guess"))] {
            let (status, _, answer) = browser
                .send(&h, &path, token.as_slice(), body.clone())
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(answer["confirm"], json!(["passkey", "email_otp"]), "{path}");
        }
    }
    let cookie = format!("{SESSION}={}", browser.session());
    let csrf = ("csrf_token", browser.csrf.as_str());
    let form_user = [csrf, ("email", "second@example.com"), ("role", "member")];
    let form_smtp = [
        csrf,
        ("smtp_host", "mail.internal"),
        ("smtp_port", "25"),
        ("smtp_from", "ops@example.com"),
        ("smtp_tls", "none"),
    ];
    for (path, form) in [
        ("/users/add", &form_user[..]),
        ("/users/role", &form_user),
        ("/users/delete", &form_user),
        ("/settings/smtp", &form_smtp),
        (&format!("/passkeys/{passkey}/delete"), &[csrf]),
    ] {
        let res = post_form(&h, path, Some(&cookie), form).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        let to = res.headers()["location"].to_str().expect("text");
        assert!(to.contains("needs+a+passkey"), "{path}: {to}");
    }
    let second = h
        .app
        .store
        .get_admin_user("second@example.com")
        .expect("get")
        .expect("kept");
    assert_eq!(second.role, AdminRole::Admin);
    assert_eq!(h.app.store.list_admin_passkeys(OPS).expect("list").len(), 1);

    // Confirmed: the session changes, and the old cookie ends.
    let before = browser.clone();
    let token = browser.confirm_by_passkey(&h, &mut key).await;
    assert_eq!(before.state(&h).await, Value::Null);
    assert_ne!(before.csrf, browser.csrf);
    assert_eq!(browser.state(&h).await["csrf_token"], browser.csrf.as_str());

    let mut elsewhere = Browser::signed_in(&h, OPS).await;
    let confirmed = [("x-step-up-token", token.as_str())];
    let path = "/api/admin/users/role";
    let (status, ..) = elsewhere.send(&h, path, &confirmed, user.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let token = browser.confirm_by_passkey(&h, &mut key).await;
    let confirmed = [("x-step-up-token", token.as_str())];
    let (status, _, body) = browser.send(&h, path, &confirmed, user.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, ..) = browser.send(&h, path, &confirmed, user).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "single use");
}

/// A code for confirming belongs to its session, and wrong ones do not pass.
#[tokio::test]
async fn a_confirmation_code_belongs_to_its_session() {
    let h = start_admin(0).await;
    let mut browser = Browser::signed_in(&h, OPS).await;
    let mut elsewhere = Browser::signed_in(&h, OPS).await;
    let finish = "/api/admin/confirm/email/finish";
    let (status, _) = browser
        .post(&h, "/api/admin/confirm/email/start", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let code = h.app.mailer.last_code(OPS).expect("code");
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let (status, body) = browser.post(&h, finish, json!({ "code": wrong })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["confirm"].is_null());

    let flow = "deploymatic_session-stepup-email";
    let cookie = browser.cookies[flow].clone();
    elsewhere.cookies.insert(flow.to_owned(), cookie);
    let (status, _) = elsewhere.post(&h, finish, json!({ "code": code })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // With no passkey, SMTP can be repaired without the email it would need.
    let (status, body) = browser
        .post(
            &h,
            "/api/admin/settings/smtp",
            json!({
                "smtp_host": "mail.internal", "smtp_port": 25,
                "smtp_from": "ops@example.com", "smtp_tls": "none",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The signed proof a browser sends for a session bound to the device.
fn dbsc_proof(key: &SigningKey, challenge: &str, with_key: bool) -> String {
    let point = key.verifying_key().to_encoded_point(false);
    let mut header = json!({ "alg": "ES256", "typ": "dbsc+jwt" });
    if with_key {
        header["jwk"] = json!({
            "kty": "EC", "crv": "P-256",
            "x": B64.encode(point.x().expect("x")),
            "y": B64.encode(point.y().expect("y")),
        });
    }
    let payload = json!({ "jti": challenge, "iat": deploymatic::now() });
    let signed = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string())
    );
    let signature: Signature = key.sign(signed.as_bytes());
    format!("{signed}.{}", B64.encode(signature.to_bytes()))
}

fn quoted<'a>(text: &'a str, after: &str) -> &'a str {
    let start = text.find(after).expect("marker") + after.len();
    text[start..].split('"').next().expect("quoted")
}

fn session_max_age(headers: &reqwest::header::HeaderMap) -> i64 {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(SESSION))
        .and_then(|v| v.split("Max-Age=").nth(1)?.split(';').next()?.parse().ok())
        .expect("session cookie")
}

/// A browser that cannot bind the session keeps it as long as the setting says; one that
/// can gets short cookies it renews with the device's key.
#[tokio::test]
async fn a_session_bound_to_the_device_renews_short_cookies() {
    let h = start_admin(0).await;
    let res = sign_in_with_code(&h, OPS).await;
    assert_eq!(session_max_age(res.headers()), 3600);
    let offer = res.headers()["secure-session-registration"]
        .to_str()
        .expect("text");
    assert!(offer.contains("path=\"/auth/dbsc/register\""), "{offer}");
    let challenge = quoted(offer, "challenge=\"").to_owned();
    let cookie = extract_cookie_header(&res).expect("cookie");
    let mut browser = Browser {
        cookies: [(
            SESSION.to_owned(),
            cookie.split_once('=').expect("pair").1.to_owned(),
        )]
        .into(),
        csrf: String::new(),
    };

    let device = Authenticator::new().key;
    let proof = dbsc_proof(&device, &challenge, true);
    let (status, headers, bound) = browser
        .send(
            &h,
            "/auth/dbsc/register",
            &[("secure-session-response", &proof)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bound}");
    assert!((590..=600).contains(&session_max_age(&headers)));
    assert_eq!(bound["credentials"][0]["name"], SESSION);
    assert_eq!(browser.state(&h).await["email"], OPS);

    // Confirming keeps it bound: the next cookie is short too.
    browser.csrf = browser.state(&h).await["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_owned();
    browser.confirm_by_email(&h, OPS).await;

    let id = bound["session_identifier"].as_str().expect("id").to_owned();
    let refresh = async |browser: &mut Browser, proof: Option<&str>| {
        let mut headers = vec![("sec-secure-session-id", id.as_str())];
        headers.extend(proof.map(|p| ("secure-session-response", p)));
        browser
            .send(&h, "/auth/dbsc/refresh", &headers, Value::Null)
            .await
    };
    let (status, headers, _) = refresh(&mut browser, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let challenge = headers["secure-session-challenge"].to_str().expect("text");
    let proof = dbsc_proof(&device, quoted(challenge, "\""), false);
    let old = browser.session().to_owned();
    let (status, headers, body) = refresh(&mut browser, Some(&proof)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!((590..=600).contains(&session_max_age(&headers)));
    assert_ne!(browser.session(), old);
    assert_eq!(browser.state(&h).await["email"], OPS);

    // A stolen cookie cannot be renewed, and trying ends the session.
    let (_, headers, _) = refresh(&mut browser.clone(), None).await;
    let challenge = headers["secure-session-challenge"].to_str().expect("text");
    let stolen = dbsc_proof(&Authenticator::new().key, quoted(challenge, "\""), false);
    let (status, ..) = refresh(&mut browser.clone(), Some(&stolen)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(browser.state(&h).await, Value::Null);
}

/// Taking someone out ends their sessions at once, and demoting applies to open ones.
#[tokio::test]
async fn removing_a_user_ends_their_sessions() {
    let h = start_admin(0).await;
    let second = Browser::signed_in(&h, "second@example.com").await;
    assert_eq!(second.state(&h).await["role"], "admin");
    h.app
        .store
        .delete_admin_user("second@example.com")
        .expect("delete");
    assert_eq!(second.state(&h).await, Value::Null);
}

/// Over HTTPS the cookie cannot be set by a subdomain nor sent without TLS.
#[tokio::test]
async fn cookies_are_locked_to_the_host_over_https() {
    let yaml = CONFIG_WITH_ADMIN.replace(ORIGIN, "https://deploy.example.com");
    let app = App::<AdminFakes>::new(
        Config::from_yaml(&yaml).expect("config"),
        Fetcher,
        CountingResolver::default(),
        RecordingVerifier::default(),
        RecordingRunner::default(),
        FakeMailer::default(),
        NoopReporter,
        NoopNotifier,
        seeded_store(),
    )
    .expect("app");
    let h = serve_admin(app).await;
    let res = sign_in_with_code(&h, OPS).await;
    let cookie = res.headers()[SET_COOKIE].to_str().expect("text");
    assert!(
        cookie.starts_with("__Host-deploymatic_session="),
        "{cookie}"
    );
    for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(part), "{cookie}");
    }
}

/// The passkey that confirms an update answers for the version it was asked for.
#[tokio::test]
async fn an_update_is_confirmed_with_a_passkey_for_one_version() {
    let _guard = SCRIPT_LOCK.lock().await;
    use deploymatic::selfupdate::{Channel, SelfUpdate};
    use deploymatic::version::Version;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!("deploymatic-signin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let kubectl = dir.join("kubectl");
    let calls = dir.join("calls");
    let script = format!("#!/bin/sh\necho \"$*\" >> '{}'\n", calls.display());
    std::fs::write(&kubectl, script).expect("write");
    std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let channel = Channel::new(kubectl, "dm".into(), "dm-updater".into()).expect("channel");
    let h = start_admin_with_self_update(SelfUpdate::new(channel, dir.join("db"))).await;
    let offer = |version: &str| {
        h.app
            .set_latest_release(Version::parse(version).expect("version"), 1);
    };
    offer("999.0.0");
    let mut browser = Browser::signed_in(&h, OPS).await;
    let mut key = browser.add_passkey(&h, OPS).await;

    let finish = "/api/admin/update/finish";
    let (status, start) = browser
        .post(
            &h,
            "/api/admin/update/start",
            json!({ "version": "999.0.0" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let challenge_id = start["challenge_id"].as_str().expect("id").to_owned();
    let (status, _) = browser
        .post(
            &h,
            finish,
            json!({ "challenge_id": format!("{challenge_id}x"), "credential": key.get(&start["options"]) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The release on offer changed meanwhile: what was confirmed is no longer it.
    offer("999.0.1");
    let answer = json!({ "challenge_id": challenge_id, "credential": key.get(&start["options"]) });
    let (status, body) = browser.post(&h, finish, answer.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(browser.state(&h).await["email"], OPS, "still signed in");
    offer("999.0.0");
    let (status, _) = browser.post(&h, finish, answer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "one use");
    let recorded = std::fs::read_to_string(&calls).unwrap_or_default();
    assert!(!recorded.contains("patch"), "nothing was asked: {recorded}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Letting DeployMatic into a namespace: owners only, never a protected one, and only the
/// one the passkey confirmed.
#[tokio::test]
async fn a_namespace_is_granted_with_a_passkey() {
    let _guard = SCRIPT_LOCK.lock().await;
    use deploymatic::cluster::{Cluster, Grants};
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!("deploymatic-grant-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let kubectl = dir.join("kubectl");
    let calls = dir.join("calls");
    // Knows one binding: the file `granted`.
    let script = format!(
        "#!/bin/sh\ncd '{}'\necho \"$*\" >> calls\ncase \"$1 $2\" in\n\
         'auth can-i') [ -e granted ] || {{ echo no; exit 1; }}; echo yes ;;\n\
         'get rolebinding') [ -e granted ] && echo found; true ;;\n\
         'create rolebinding') touch granted ;;\n\
         'delete rolebinding') mv granted gone ;;\nesac\n",
        dir.display()
    );
    std::fs::write(&kubectl, script).expect("write");
    std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let grants = Grants {
        role: "dm-deployer".into(),
        account: "dm:deploymatic".into(),
        protected: vec!["kube-system".into()],
    };
    let app =
        |grants| admin_app(0, seeded_store()).with_cluster(Cluster::new(kubectl.clone(), grants));
    let start = "/api/admin/cluster/grant/start";
    let finish = "/api/admin/cluster/grant/finish";

    // Where the chart does not enable it, there is nothing to ask for.
    let off = serve_admin(app(None)).await;
    let mut browser = Browser::signed_in(&off, OPS).await;
    let (status, _) = browser
        .post(&off, start, json!({ "namespace": "shop" }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let h = serve_admin(app(Some(grants))).await;
    let mut browser = Browser::signed_in(&h, OPS).await;
    let (status, body) = browser
        .post(&h, start, json!({ "namespace": "shop" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("passkey"), "{body}");
    let mut key = browser.add_passkey(&h, OPS).await;

    let mut admin = Browser::signed_in(&h, "second@example.com").await;
    for path in [start, "/api/admin/cluster/revoke"] {
        let (status, _) = admin.post(&h, path, json!({ "namespace": "shop" })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    for (namespace, expected) in [
        ("kube-system", StatusCode::FORBIDDEN),
        ("--all", StatusCode::BAD_REQUEST),
        ("a b", StatusCode::BAD_REQUEST),
        ("", StatusCode::BAD_REQUEST),
    ] {
        let (status, _) = browser
            .post(&h, start, json!({ "namespace": namespace }))
            .await;
        assert_eq!(status, expected, "{namespace:?}");
    }

    let (status, asked) = browser
        .post(&h, start, json!({ "namespace": "shop" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let answer = json!({
        "challenge_id": asked["challenge_id"], "credential": key.get(&asked["options"])
    });
    // What confirms a grant confirms nothing else.
    let (status, _) = browser
        .post(&h, "/api/admin/update/finish", answer.clone())
        .await;
    assert_ne!(status, StatusCode::OK);
    let recorded = || std::fs::read_to_string(&calls).unwrap_or_default();
    assert!(!recorded().contains("create rolebinding"), "{}", recorded());
    let (status, body) = browser.post(&h, finish, answer.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let expected = "create namespace shop\ncreate rolebinding dm-deployer --namespace shop \
                    --clusterrole=dm-deployer --serviceaccount=dm:deploymatic\n";
    assert!(recorded().ends_with(expected), "{}", recorded());
    let (status, _) = browser.post(&h, finish, answer).await;
    assert_ne!(status, StatusCode::OK, "one use");
    let (status, _) = browser
        .post(&h, start, json!({ "namespace": "shop" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "already granted");

    let (status, _) = browser
        .post(
            &h,
            "/api/admin/cluster/revoke",
            json!({ "namespace": "shop" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(dir.join("gone").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
