//! Letting DeployMatic into a namespace of its cluster from the panel: owners only, each
//! one confirmed with a passkey (see [`crate::cluster`]).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use super::config_api::record_audit_event;
use super::passkey_confirm::{self, FinishBody};
use super::update_api::{owner, owner_with_csrf};
use super::{AuthSession, json_error, with_security_headers};
use crate::cluster::{Cluster, Need, is_namespace};
use crate::{App, Backends};

pub(super) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    Router::new()
        .route(
            "/api/admin/cluster/namespaces/{namespace}",
            get(access::<B>),
        )
        .route("/api/admin/cluster/grant/start", post(grant_start::<B>))
        .route("/api/admin/cluster/grant/finish", post(grant_finish::<B>))
        .route("/api/admin/cluster/revoke", post(revoke::<B>))
}

const GRANT_TOKEN: &str = "namespace-grant";

fn ok(body: Value) -> Response {
    with_security_headers(Json(body).into_response())
}

fn checked(namespace: &str) -> Result<&str, Response> {
    let namespace = namespace.trim();
    if is_namespace(namespace) {
        return Ok(namespace);
    }
    Err(json_error(
        StatusCode::BAD_REQUEST,
        "Not a namespace name: lowercase letters, digits and '-'.",
    ))
}

#[derive(Deserialize)]
struct AccessQuery {
    #[serde(default)]
    kind: String,
}

async fn access<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Query(query): Query<AccessQuery>,
) -> Response {
    if let Err(resp) = owner(&app, &headers).await {
        return resp;
    }
    let namespace = match checked(&namespace) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let Some(cluster) = &app.cluster else {
        return ok(json!({ "in_cluster": false }));
    };
    let need = if query.kind == "kubernetes" {
        Need::Kubernetes
    } else {
        Need::Helm
    };
    match cluster.access(namespace, need).await {
        Ok(access) => ok(json!({ "in_cluster": true, "access": access })),
        Err(e) => {
            tracing::error!(error = %e, %namespace, "cannot check the access to a namespace");
            json_error(
                StatusCode::BAD_GATEWAY,
                "Cannot check the permissions in the cluster.",
            )
        }
    }
}

#[derive(Deserialize)]
struct NamespaceBody {
    namespace: String,
}

async fn ready<'a, B: Backends>(
    app: &'a App<B>,
    headers: &HeaderMap,
) -> Result<(AuthSession, &'a super::AdminState, &'a Cluster), Response> {
    let auth = owner_with_csrf(app, headers).await?;
    match (&app.admin, &app.cluster) {
        (Some(admin), Some(cluster)) if cluster.grants_enabled() => Ok((auth, admin, cluster)),
        _ => Err(json_error(
            StatusCode::NOT_FOUND,
            "Granting namespaces from the panel is not enabled in this install.",
        )),
    }
}

async fn grantable(cluster: &Cluster, namespace: &str) -> Result<(), Response> {
    let access = cluster.access(namespace, Need::Helm).await.map_err(|e| {
        tracing::error!(error = %e, %namespace, "cannot check the access to a namespace");
        json_error(
            StatusCode::BAD_GATEWAY,
            "Cannot check the permissions in the cluster.",
        )
    })?;
    if access.protected {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "That namespace is protected: it can't be granted from the panel.",
        ));
    }
    if access.granted {
        return Err(json_error(
            StatusCode::CONFLICT,
            "That namespace is already granted.",
        ));
    }
    Ok(())
}

async fn grant_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<NamespaceBody>,
) -> Response {
    let start = async {
        let (auth, admin, cluster) = ready(&app, &headers).await?;
        let namespace = checked(&body.namespace)?;
        grantable(cluster, namespace).await?;
        passkey_confirm::start(&admin.gate, &auth.session, GRANT_TOKEN, namespace).await
    };
    match start.await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn grant_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<FinishBody>,
) -> Response {
    let finish = async {
        let (auth, admin, cluster) = ready(&app, &headers).await?;
        passkey_confirm::finish(
            &app,
            &admin.gate,
            &auth.session,
            &headers,
            GRANT_TOKEN,
            &body,
            async |namespace: String| {
                grantable(cluster, &namespace).await?;
                cluster.grant(&namespace).await.map_err(|e| {
                    tracing::error!(error = %e, %namespace, "cannot grant a namespace");
                    json_error(
                        StatusCode::BAD_GATEWAY,
                        "The cluster refused it. The reason is in DeployMatic's log.",
                    )
                })?;
                audit(&app, &auth, "namespace.grant", &namespace).await;
                Ok(ok(json!({
                    "ok": true,
                    "message": format!("DeployMatic can now deploy to {namespace}."),
                })))
            },
        )
        .await
    };
    match finish.await {
        Ok(resp) | Err(resp) => resp,
    }
}

/// No passkey: it only takes rights away.
async fn revoke<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<NamespaceBody>,
) -> Response {
    let revoke = async {
        let (auth, _, cluster) = ready(&app, &headers).await?;
        let namespace = checked(&body.namespace)?;
        cluster.revoke(namespace).await.map_err(|e| {
            tracing::error!(error = %e, %namespace, "cannot revoke a namespace");
            json_error(
                StatusCode::BAD_GATEWAY,
                "The cluster refused it. The reason is in DeployMatic's log.",
            )
        })?;
        audit(&app, &auth, "namespace.revoke", namespace).await;
        Ok::<_, Response>(ok(json!({
            "ok": true,
            "message": format!("DeployMatic can no longer deploy to {namespace} with this grant."),
        })))
    };
    match revoke.await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn audit<B: Backends>(app: &Arc<App<B>>, auth: &AuthSession, action: &str, namespace: &str) {
    record_audit_event(
        app,
        &auth.session.email,
        auth.role.as_str(),
        action,
        "namespace",
        namespace,
        json!({}),
    )
    .await;
}
