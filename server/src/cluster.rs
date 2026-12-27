//! What DeployMatic may do in the Kubernetes cluster it runs in, and letting it into another
//! namespace from the panel (the chart's `rbac.panelGrants`).
//!
//! The chart gives this server's service account the right to bind one fixed ClusterRole,
//! in one namespace at a time, and an admission policy keeps it out of the protected
//! ones. The API server enforces both: the checks here only explain a refusal sooner.

use std::path::{Path, PathBuf};
use std::time::Duration;

use deploymatic_targets::process::{self, Spec};
use serde::Serialize;

const ENV_ROLE: &str = "DEPLOYMATIC_PANEL_GRANTS_ROLE";
const ENV_ACCOUNT: &str = "DEPLOYMATIC_PANEL_GRANTS_ACCOUNT";
const ENV_PROTECTED: &str = "DEPLOYMATIC_PANEL_GRANTS_PROTECTED";
const TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const KUBECTL_TIMEOUT: Duration = Duration::from_secs(15);

/// How the panel lets this server into a namespace.
#[derive(Debug, Clone)]
pub struct Grants {
    /// The ClusterRole it binds, and the name of the RoleBinding.
    pub role: String,
    /// `<namespace>:<name>` of this server's service account.
    pub account: String,
    pub protected: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Cluster {
    kubectl: PathBuf,
    grants: Option<Grants>,
}

/// What deploying to a namespace needs, by target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Helm,
    Kubernetes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Access {
    /// The service account can deploy there.
    pub allowed: bool,
    /// It was let in from the panel.
    pub granted: bool,
    /// It can be let in from the panel.
    pub can_grant: bool,
    pub protected: bool,
}

/// A namespace name (RFC 1123 label).
pub fn is_namespace(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

impl Cluster {
    pub fn new(kubectl: PathBuf, grants: Option<Grants>) -> Self {
        Self { kubectl, grants }
    }

    /// `None` when this server does not run in a cluster, or has no service account there.
    pub fn from_env(kubectl: Option<&Path>) -> Option<Self> {
        std::env::var_os("KUBERNETES_SERVICE_HOST")?;
        if !Path::new(TOKEN).exists() {
            return None;
        }
        let grants = match (std::env::var(ENV_ROLE), std::env::var(ENV_ACCOUNT)) {
            (Ok(role), Ok(account)) => Some(Grants {
                role,
                account,
                protected: std::env::var(ENV_PROTECTED)
                    .unwrap_or_default()
                    .split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
                    .collect(),
            }),
            _ => None,
        };
        Some(Self::new(kubectl?.to_owned(), grants))
    }

    pub fn grants_enabled(&self) -> bool {
        self.grants.is_some()
    }

    async fn kubectl(&self, args: &[&str]) -> Result<String, String> {
        let spec = Spec::new(&self.kubectl, KUBECTL_TIMEOUT).args(args.iter().copied());
        process::run(spec).await.map(|o| o.stdout)
    }

    pub async fn access(&self, namespace: &str, need: Need) -> Result<Access, String> {
        let (verb, resource) = match need {
            // Helm keeps its releases in Secrets.
            Need::Helm => ("create", "secrets"),
            Need::Kubernetes => ("patch", "deployments.apps"),
        };
        let asked = self
            .kubectl(&["auth", "can-i", verb, resource, "--namespace", namespace])
            .await;
        let allowed = match asked {
            Ok(_) => true,
            // Its way of saying no: that word, and a status that is not 0.
            Err(e) if e.ends_with(": no") => false,
            Err(e) => return Err(e),
        };
        let (mut granted, mut protected) = (false, false);
        if let Some(grants) = &self.grants {
            protected = grants.protected.iter().any(|p| p == namespace);
            granted = !self
                .kubectl(&[
                    "get",
                    "rolebinding",
                    &grants.role,
                    "--namespace",
                    namespace,
                    "--ignore-not-found",
                    "--output=name",
                ])
                .await?
                .is_empty();
        }
        Ok(Access {
            allowed,
            granted,
            can_grant: self.grants.is_some() && !granted && !protected,
            protected,
        })
    }

    /// Lets this server deploy into `namespace`, creating it if there is none.
    pub async fn grant(&self, namespace: &str) -> Result<(), String> {
        let grants = self.grants.as_ref().ok_or("not enabled in this install")?;
        if !is_namespace(namespace) {
            return Err("not a namespace name".into());
        }
        if grants.protected.iter().any(|p| p == namespace) {
            return Err("the namespace is protected".into());
        }
        let found = self
            .kubectl(&[
                "get",
                "namespace",
                namespace,
                "--ignore-not-found",
                "--output=name",
            ])
            .await?;
        if found.is_empty() {
            self.kubectl(&["create", "namespace", namespace]).await?;
        }
        self.kubectl(&[
            "create",
            "rolebinding",
            &grants.role,
            "--namespace",
            namespace,
            &format!("--clusterrole={}", grants.role),
            &format!("--serviceaccount={}", grants.account),
        ])
        .await
        .map(drop)
    }

    /// Takes back what [`Self::grant`] gave. What was deployed keeps running.
    pub async fn revoke(&self, namespace: &str) -> Result<(), String> {
        let grants = self.grants.as_ref().ok_or("not enabled in this install")?;
        if !is_namespace(namespace) {
            return Err("not a namespace name".into());
        }
        self.kubectl(&[
            "delete",
            "rolebinding",
            &grants.role,
            "--namespace",
            namespace,
            "--ignore-not-found",
        ])
        .await
        .map(drop)
    }
}
