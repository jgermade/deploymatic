//! An action confirmed with a passkey, and only with one: an email code is not enough for
//! what reaches beyond the panel. The passkey confirms that very action, for that user.

use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passgate::AuthError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use super::gate::{Gate, note_passkey_device, read_cookie, rotated, set_ceremony_cookie};
use super::{PanelSession, json_error, with_security_headers};
use crate::{App, Backends};

#[derive(Serialize, Deserialize)]
struct Asked<T> {
    user_id: i64,
    what: T,
}

#[derive(Deserialize)]
pub(super) struct FinishBody {
    challenge_id: String,
    credential: PublicKeyCredential,
}

/// Asks for a passkey to confirm `what`. `kind` separates the actions, so that one
/// confirmation cannot be used for another.
pub(super) async fn start<T: Serialize>(
    gate: &Gate,
    session: &PanelSession,
    kind: &str,
    what: T,
) -> Result<Response, Response> {
    let internal = |e: AuthError| {
        tracing::error!(error = %e, kind, "cannot start the confirmation");
        json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    };
    if gate
        .list_passkeys(&session.user)
        .await
        .map_err(internal)?
        .is_empty()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "This is confirmed with a passkey. Add one to your account first.",
        ));
    }
    let (options, ceremony) = gate.begin_step_up(&session.user).await.map_err(internal)?;
    let asked = Asked {
        user_id: session.user.id,
        what,
    };
    let challenge_id = gate.sign_token(kind, &asked, gate.config().passkey_ceremony_ttl);
    let mut res = Json(json!({ "challenge_id": challenge_id, "options": options })).into_response();
    let name = gate.config().cookie_names().step_up;
    set_ceremony_cookie(&mut res, gate, &name, &ceremony);
    Ok(with_security_headers(res))
}

/// Checks the passkey and then runs `act` with what it confirmed.
pub(super) async fn finish<B: Backends, T: DeserializeOwned>(
    app: &App<B>,
    gate: &Gate,
    session: &PanelSession,
    headers: &HeaderMap,
    kind: &str,
    body: &FinishBody,
    act: impl AsyncFnOnce(T) -> Result<Response, Response>,
) -> Result<Response, Response> {
    let expired = || json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid");
    let asked: Asked<T> = gate
        .verify_token(kind, &body.challenge_id)
        .map_err(|_| expired())?;
    if asked.user_id != session.user.id {
        return Err(json_error(StatusCode::FORBIDDEN, "forbidden"));
    }
    let ceremony =
        read_cookie(headers, &gate.config().cookie_names().step_up).ok_or_else(expired)?;
    let done = gate
        .finish_step_up(&session.inner, &session.user, &ceremony, &body.credential)
        .await
        .map_err(|e| {
            tracing::info!(error = %e, email = %session.email, kind, "confirmation rejected");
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
        Ok(()) => act(asked.what).await,
        Err(_) => Err(json_error(StatusCode::FORBIDDEN, "forbidden")),
    };
    // The confirmation changed the session, whatever came of the action.
    let (Ok(res) | Err(res)) = res;
    Ok(rotated(res, gate, &done.cookie_token, &done.session))
}
