//! Updating DeployMatic from the admin panel: owners only, each update confirmed with
//! a passkey. The work happens outside this process (see [`crate::selfupdate`]).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deploymatic_policy::AdminAction;
use passgate::AuthError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use super::config_api::record_audit_event;
use super::gate::{note_passkey_device, read_cookie, rotated, set_ceremony_cookie};
use super::{
    AdminState, AuthSession, SessionAuth, check_csrf_header, json_error, load_session_for,
    with_security_headers,
};
use crate::selfupdate::SelfUpdate;
use crate::version::Version;
use crate::{App, Backends, now};

pub(super) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    Router::new()
        .route("/api/admin/update", get(update_get::<B>))
        .route("/api/admin/update/check", post(update_check::<B>))
        .route("/api/admin/update/start", post(update_start::<B>))
        .route("/api/admin/update/finish", post(update_finish::<B>))
}

/// A check this recent answers for the next ones, so clicking does not flood GitHub.
const RECENT_CHECK_SECS: u64 = 10;

async fn owner<B: Backends>(app: &App<B>, headers: &HeaderMap) -> Result<AuthSession, Response> {
    match load_session_for(app, headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(auth) => Ok(auth),
        SessionAuth::Unauthenticated => Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized")),
        SessionAuth::Forbidden => Err(json_error(StatusCode::FORBIDDEN, "owner role required")),
    }
}

async fn update_get<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if let Err(resp) = owner(&app, &headers).await {
        return resp;
    }
    let Some(self_update) = &app.self_update else {
        return with_security_headers(Json(json!({ "enabled": false })).into_response());
    };
    match self_update.channel.progress().await {
        Ok(progress) => with_security_headers(
            Json(json!({ "enabled": true, "progress": progress })).into_response(),
        ),
        Err(e) => {
            tracing::error!(error = %e, "cannot read the update status");
            json_error(StatusCode::BAD_GATEWAY, "Cannot read the update status.")
        }
    }
}

async fn owner_with_csrf<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
) -> Result<AuthSession, Response> {
    let auth = owner(app, headers).await?;
    if !check_csrf_header(headers, &auth.session.csrf_token) {
        return Err(json_error(StatusCode::FORBIDDEN, "invalid CSRF token"));
    }
    Ok(auth)
}

/// Looks for a newer release now, instead of waiting for the next background check.
/// Works in every install, also where the panel cannot apply the update.
async fn update_check<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if let Err(resp) = owner_with_csrf(&app, &headers).await {
        return resp;
    }
    let info = app.version_info();
    if !info.check_enabled {
        return json_error(
            StatusCode::CONFLICT,
            "The update check is off in this install.",
        );
    }
    let recent = info
        .checked_at
        .is_some_and(|at| now().saturating_sub(at) < RECENT_CHECK_SECS);
    if !recent {
        let checked = match crate::version::http_client() {
            Ok(client) => app.check_latest_release(&client).await,
            Err(e) => Err(e),
        };
        if let Err(e) = checked {
            tracing::warn!(error = %e, "update check requested from the panel failed");
            return json_error(
                StatusCode::BAD_GATEWAY,
                "Could not check for updates on GitHub. Try again later.",
            );
        }
    }
    with_security_headers(Json(app.version_info()).into_response())
}

/// Everything that must hold to ask for an update, except the passkey.
struct Ready<'a> {
    auth: AuthSession,
    admin: &'a AdminState,
    self_update: &'a SelfUpdate,
}

async fn ready<'a, B: Backends>(
    app: &'a App<B>,
    headers: &HeaderMap,
) -> Result<Ready<'a>, Response> {
    let auth = owner_with_csrf(app, headers).await?;
    let (Some(admin), Some(self_update)) = (app.admin.as_ref(), app.self_update.as_ref()) else {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "Updates from the panel are not enabled in this install.",
        ));
    };
    Ok(Ready {
        auth,
        admin,
        self_update,
    })
}

/// The version on offer, which must be the one the owner saw.
fn offered<B: Backends>(app: &App<B>, version: Version) -> Result<(), Response> {
    if app.available_update() == Some(version) {
        return Ok(());
    }
    Err(json_error(
        StatusCode::CONFLICT,
        "That version is no longer the available update. Reload the page.",
    ))
}

/// Refuses while an update or a deploy is running: the restart would cut it off.
async fn idle<B: Backends>(app: &App<B>, self_update: &SelfUpdate) -> Result<(), Response> {
    match self_update.channel.progress().await {
        Ok(p) if p.is_active() => {
            return Err(json_error(
                StatusCode::CONFLICT,
                "An update is already running.",
            ));
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "cannot read the update status");
            return Err(json_error(
                StatusCode::BAD_GATEWAY,
                "Cannot read the update status.",
            ));
        }
    }
    match app.with_store(|s| s.active_deploys()).await {
        Ok(0) => Ok(()),
        Ok(_) => Err(json_error(
            StatusCode::CONFLICT,
            "A deploy is running. Update when it finishes.",
        )),
        Err(e) => {
            tracing::error!(error = %e, "cannot count running deploys");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error.",
            ))
        }
    }
}

const UPDATE_TOKEN: &str = "server-update";

#[derive(Serialize, Deserialize)]
struct Asked {
    user_id: i64,
    version: String,
}

#[derive(Deserialize)]
struct UpdateFinishBody {
    challenge_id: String,
    credential: PublicKeyCredential,
}

#[derive(Deserialize)]
struct UpdateStartBody {
    version: String,
}

async fn update_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpdateStartBody>,
) -> Response {
    match start(&app, &headers, &body.version).await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn start<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    version: &str,
) -> Result<Response, Response> {
    let ready = ready(app, headers).await?;
    let version = Version::parse(version)
        .ok_or_else(|| json_error(StatusCode::BAD_REQUEST, "Not a release version."))?;
    offered(app, version)?;
    idle(app, ready.self_update).await?;

    let session = &ready.auth.session;
    let gate = &ready.admin.gate;
    let internal = |e: AuthError| {
        tracing::error!(error = %e, "cannot start the update confirmation");
        json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    };
    // By passkey, always: an email code is not enough to replace the server.
    if gate
        .list_passkeys(&session.user)
        .await
        .map_err(internal)?
        .is_empty()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "Updates are confirmed with a passkey. Add one to your account first.",
        ));
    }
    let (options, ceremony) = gate.begin_step_up(&session.user).await.map_err(internal)?;
    // What the passkey confirms: this version, asked for by this user.
    let asked = Asked {
        user_id: session.user.id,
        version: version.to_string(),
    };
    let challenge_id = gate.sign_token(UPDATE_TOKEN, &asked, gate.config().passkey_ceremony_ttl);
    let mut res = Json(json!({ "challenge_id": challenge_id, "options": options })).into_response();
    let name = gate.config().cookie_names().step_up;
    set_ceremony_cookie(&mut res, gate, &name, &ceremony);
    Ok(with_security_headers(res))
}

async fn update_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpdateFinishBody>,
) -> Response {
    match finish(&app, &headers, &body).await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn finish<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    body: &UpdateFinishBody,
) -> Result<Response, Response> {
    let ready = ready(app, headers).await?;
    let session = &ready.auth.session;
    let gate = &ready.admin.gate;
    let expired = || json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid");
    let asked: Asked = gate
        .verify_token(UPDATE_TOKEN, &body.challenge_id)
        .map_err(|_| expired())?;
    let version = Version::parse(&asked.version).ok_or_else(expired)?;
    if asked.user_id != session.user.id {
        return Err(json_error(StatusCode::FORBIDDEN, "forbidden"));
    }
    let ceremony =
        read_cookie(headers, &gate.config().cookie_names().step_up).ok_or_else(expired)?;
    let done = gate
        .finish_step_up(&session.inner, &session.user, &ceremony, &body.credential)
        .await
        .map_err(|e| {
            tracing::info!(error = %e, email = %session.email, "update confirmation rejected");
            json_error(StatusCode::FORBIDDEN, "passkey verification failed")
        })?;
    note_passkey_device(
        app,
        headers,
        URL_SAFE_NO_PAD.encode(&body.credential.raw_id),
    )
    .await;
    // Spent here: the token this confirmation gives must not open anything else.
    let spent = gate
        .verify_step_up(&done.session, &session.user, Some(&done.step_up_token))
        .await;
    let res = match spent {
        Ok(()) => update(app, &ready, version).await,
        Err(_) => Err(json_error(StatusCode::FORBIDDEN, "forbidden")),
    };
    // The confirmation changed the session, whatever came of the update.
    let (Ok(res) | Err(res)) = res;
    Ok(rotated(res, gate, &done.cookie_token, &done.session))
}

async fn update<B: Backends>(
    app: &App<B>,
    ready: &Ready<'_>,
    version: Version,
) -> Result<Response, Response> {
    let email = &ready.auth.session.email;
    let _one_at_a_time = ready.self_update.lock.lock().await;
    offered(app, version)?;
    idle(app, ready.self_update).await?;
    // Before the backup, so the entry is still there if the backup is restored.
    record_audit_event(
        app,
        email,
        ready.auth.role.as_str(),
        "server.update",
        "server",
        "deploymatic",
        json!({ "from": crate::version::VERSION, "to": version.to_string() }),
    )
    .await;
    let request = ready.self_update.request(app, version).await.map_err(|e| {
        tracing::error!(error = %e, "cannot request the update");
        json_error(StatusCode::BAD_GATEWAY, "Cannot request the update.")
    })?;
    tracing::info!(%email, %version, id = %request.id, "update requested");
    Ok(with_security_headers(
        Json(json!({ "ok": true, "message": format!("Updating to v{version}.") })).into_response(),
    ))
}
