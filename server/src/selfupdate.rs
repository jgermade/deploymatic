//! One-click updates for installs made with the Helm chart (`selfUpdate.enabled`).
//!
//! The web process never updates itself. Three parties, each with its own rights,
//! talk through one ConfigMap:
//!
//! 1. The **server** backs up its database and writes a `request` (a version). That
//!    ConfigMap is the only thing this lets it change in the cluster.
//! 2. The **updater** (`deploymatic updater`, its own Deployment and service account)
//!    checks the request and starts a Job.
//! 3. The **Job** (`deploymatic update-release`) verifies the chart's signature, runs
//!    `helm upgrade` and writes the `status`. It is not part of the release, so
//!    replacing the other pods does not interrupt it.
//!
//! When the new version fails to start, Helm puts the old one back. If the new one had
//! already migrated the database, the old one restores the backup ([`open_store`]).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use deploymatic_artifact::{
    CosignIdentity, CosignVerifier, OciResolver, Resolver, SignatureVerifier,
};
use deploymatic_store::{Store, StoreError};
use deploymatic_targets::process::{self, Spec};
use rand::RngExt as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::version::{VERSION, Version};
use crate::{App, Backends, now};

/// Set by the chart. The first two on every pod involved, the rest on the updater
/// (`JOB`) and its Job.
pub const ENV_NAMESPACE: &str = "DEPLOYMATIC_SELF_UPDATE_NAMESPACE";
pub const ENV_CONFIG_MAP: &str = "DEPLOYMATIC_SELF_UPDATE_CONFIGMAP";
const ENV_JOB: &str = "DEPLOYMATIC_SELF_UPDATE_JOB";
const ENV_RELEASE: &str = "DEPLOYMATIC_SELF_UPDATE_RELEASE";
const ENV_CHART: &str = "DEPLOYMATIC_SELF_UPDATE_CHART";
const ENV_ID: &str = "DEPLOYMATIC_SELF_UPDATE_ID";
const ENV_VERSION: &str = "DEPLOYMATIC_SELF_UPDATE_VERSION";

const KUBECTL_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// How long Helm waits for the new version before going back to the old one.
const HELM_WAIT: Duration = Duration::from_secs(5 * 60);
/// The wait, twice (upgrade and rollback), and some margin.
const HELM_TIMEOUT: Duration = Duration::from_secs(11 * 60);
/// `helm get values` prints the whole configuration.
const VALUES_LIMIT: usize = 4 * 1024 * 1024;

/// A request nobody picked up for this long is dead, and is not run later.
const REQUEST_TTL_SECS: u64 = 2 * 60;
/// Longer than the Job may live (`activeDeadlineSeconds` in the chart).
const RUN_TTL_SECS: u64 = 20 * 60;
/// The backup is only restored on its own this soon after the request. Later, going
/// back would silently drop everything recorded since.
const RESTORE_TTL_SECS: u64 = 60 * 60;

const MAX_MESSAGE_CHARS: usize = 600;

const SIGNER_ISSUER: &str = "https://token.actions.githubusercontent.com";
const SIGNER_WORKFLOW: &str =
    "https://github.com/jgermade/deploymatic/.github/workflows/release.yml";

/// What the server asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub version: String,
    pub requested_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// No update was ever requested.
    Idle,
    /// Requested, not picked up yet.
    Pending,
    Running,
    Succeeded,
    Failed,
}

/// What the updater and its Job report about the request with the same `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub id: String,
    pub phase: Phase,
    pub message: String,
    pub at: u64,
}

/// The state shown in the admin panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Progress {
    pub phase: Phase,
    pub version: Option<String>,
    pub message: String,
    pub at: Option<u64>,
}

impl Progress {
    pub fn is_active(&self) -> bool {
        matches!(self.phase, Phase::Pending | Phase::Running)
    }
}

/// Combines a request and the last status. Silence for too long counts as a failure,
/// so a lost updater or Job never blocks the next try.
pub fn progress(request: Option<&Request>, status: Option<&Status>, now: u64) -> Progress {
    let Some(request) = request else {
        return Progress {
            phase: Phase::Idle,
            version: None,
            message: String::new(),
            at: None,
        };
    };
    let state = |phase, message: &str, at| Progress {
        phase,
        version: Some(request.version.clone()),
        message: message.to_owned(),
        at: Some(at),
    };
    let age = now.saturating_sub(request.requested_at);
    match status.filter(|s| s.id == request.id) {
        None if age > REQUEST_TTL_SECS => state(
            Phase::Failed,
            "The updater did not pick up the request. Check that its pod is running.",
            request.requested_at,
        ),
        None => state(
            Phase::Pending,
            "Waiting for the updater.",
            request.requested_at,
        ),
        Some(s) if s.phase == Phase::Running && age > RUN_TTL_SECS => state(
            Phase::Failed,
            "The update did not report a result. Check the update Job and the Helm release.",
            s.at,
        ),
        Some(s) => state(s.phase, &s.message, s.at),
    }
}

fn is_request_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A Kubernetes object name.
fn is_kube_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// Parses `version` and requires it to be newer than this binary: an update never
/// goes back, not even to an older signed release.
pub fn newer_version(version: &str) -> Result<Version, String> {
    let parsed = Version::parse(version)
        .filter(|v| v.to_string() == version)
        .ok_or_else(|| format!("{version:?} is not a release version"))?;
    if parsed <= Version::current() {
        return Err(format!(
            "v{parsed} is not newer than the running v{VERSION}"
        ));
    }
    Ok(parsed)
}

fn shorten(message: &str) -> String {
    let count = message.chars().count();
    if count <= MAX_MESSAGE_CHARS {
        return message.to_owned();
    }
    // The end of a tool's output says what went wrong.
    let tail: String = message.chars().skip(count - MAX_MESSAGE_CHARS).collect();
    format!("…{tail}")
}

/// The ConfigMap the three parties share.
#[derive(Debug, Clone)]
pub struct Channel {
    kubectl: PathBuf,
    namespace: String,
    config_map: String,
}

impl Channel {
    pub fn new(kubectl: PathBuf, namespace: String, config_map: String) -> Result<Self, String> {
        if !is_kube_name(&namespace) || !is_kube_name(&config_map) {
            return Err("self-update: invalid namespace or ConfigMap name".into());
        }
        Ok(Self {
            kubectl,
            namespace,
            config_map,
        })
    }

    /// The channel set up by the chart, or `None` when self-update is off.
    pub fn from_env(kubectl: Option<&Path>) -> Result<Option<Self>, String> {
        let (Ok(namespace), Ok(config_map)) =
            (std::env::var(ENV_NAMESPACE), std::env::var(ENV_CONFIG_MAP))
        else {
            return Ok(None);
        };
        let kubectl = kubectl.ok_or("self-update: kubectl not found")?;
        Self::new(kubectl.to_owned(), namespace, config_map).map(Some)
    }

    async fn kubectl(&self, args: Vec<String>) -> Result<String, String> {
        // No other global flag: with some (`--request-timeout`), kubectl stops using the
        // in-cluster configuration.
        let base = ["--namespace".to_owned(), self.namespace.clone()];
        let spec = Spec::new(&self.kubectl, KUBECTL_TIMEOUT).args(base.into_iter().chain(args));
        process::run(spec).await.map(|o| o.stdout)
    }

    /// The request and the last status. Entries that do not parse count as absent.
    pub async fn read(&self) -> Result<(Option<Request>, Option<Status>), String> {
        let out = self
            .kubectl(vec![
                "get".into(),
                "configmap".into(),
                self.config_map.clone(),
                "--output=jsonpath={.data}".into(),
            ])
            .await?;
        let data: BTreeMap<String, String> = if out.is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_str(&out).map_err(|e| format!("unexpected ConfigMap data: {e}"))?
        };
        fn entry<T: DeserializeOwned>(data: &BTreeMap<String, String>, key: &str) -> Option<T> {
            serde_json::from_str(data.get(key)?).ok()
        }
        let request = entry::<Request>(&data, "request").filter(|r| is_request_id(&r.id));
        Ok((request, entry(&data, "status")))
    }

    async fn write<T: Serialize>(&self, key: &str, value: &T) -> Result<(), String> {
        let value = serde_json::to_string(value).map_err(|e| e.to_string())?;
        self.kubectl(vec![
            "patch".into(),
            "configmap".into(),
            self.config_map.clone(),
            "--type=merge".into(),
            "--patch".into(),
            json!({ "data": { key: value } }).to_string(),
        ])
        .await
        .map(drop)
    }

    pub async fn progress(&self) -> Result<Progress, String> {
        let (request, status) = self.read().await?;
        Ok(progress(request.as_ref(), status.as_ref(), now()))
    }

    async fn report(&self, id: &str, phase: Phase, message: &str) -> Result<(), String> {
        let status = Status {
            id: id.to_owned(),
            phase,
            message: shorten(message),
            at: now(),
        };
        self.write("status", &status).await
    }

    /// Reports the final result, insisting: the API server may be busy or restarting.
    async fn report_result(&self, id: &str, phase: Phase, message: &str) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..6 {
            match self.report(id, phase, message).await {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_secs(2 << attempt)).await;
        }
        Err(last)
    }
}

// --- Database backup ---------------------------------------------------------

/// Left next to the database while an update is under way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    id: String,
    /// The version that made the backup, and the only one that may restore it.
    from: String,
    at: u64,
}

fn beside(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn marker_path(database: &Path) -> PathBuf {
    beside(database, ".update.json")
}

/// The copy made before the last update.
pub fn backup_path(database: &Path) -> PathBuf {
    beside(database, ".pre-update")
}

fn read_marker(database: &Path) -> Option<Marker> {
    serde_json::from_slice(&fs::read(marker_path(database)).ok()?).ok()
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn create_private(path: &Path) -> std::io::Result<fs::File> {
    remove_if_exists(path)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn back_up(store: &Store, database: &Path, id: &str) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("cannot back up the database: {e}");
    let partial = beside(database, ".pre-update.tmp");
    drop(create_private(&partial).map_err(|e| failed(&e))?);
    store.backup_into(&partial).map_err(|e| failed(&e))?;
    fs::rename(&partial, backup_path(database)).map_err(|e| failed(&e))?;
    let marker = Marker {
        id: id.to_owned(),
        from: VERSION.to_owned(),
        at: now(),
    };
    let bytes = serde_json::to_vec(&marker).map_err(|e| failed(&e))?;
    let mut file = create_private(&marker_path(database)).map_err(|e| failed(&e))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| failed(&e))
}

/// Opens the database. After an update that was rolled back, the version that asked
/// for it finds a schema it cannot read, and restores the backup it had made. The
/// other database is kept next to it with the suffix `.failed-update`.
pub fn open_store(database: &Path) -> Result<Store, StoreError> {
    let error = match Store::open(database) {
        Err(e @ StoreError::UnsupportedSchema(_)) => e,
        other => return other,
    };
    let usable = read_marker(database).filter(|m| {
        m.from == VERSION
            && now().saturating_sub(m.at) < RESTORE_TTL_SECS
            && backup_path(database).is_file()
    });
    let Some(marker) = usable else {
        return Err(error);
    };
    tracing::warn!(
        update = %marker.id,
        reason = %error,
        "the update was rolled back; restoring the database backup made before it"
    );
    let failed = beside(database, ".failed-update");
    if let Err(e) = restore(database, &failed) {
        tracing::error!(error = %e, "cannot restore the database backup");
        return Err(error);
    }
    let store = Store::open(database)?;
    // Tokens used meanwhile must stay used: they are single-use.
    if let Err(e) = store.adopt_used_tokens(&failed) {
        tracing::warn!(error = %e, "cannot carry over the tokens used during the update");
    }
    clear_marker(database);
    Ok(store)
}

fn restore(database: &Path, failed: &Path) -> std::io::Result<()> {
    // Copied first, so a full disk leaves everything as it was.
    let partial = beside(database, ".restore.tmp");
    let mut copy = create_private(&partial)?;
    std::io::copy(&mut fs::File::open(backup_path(database))?, &mut copy)?;
    copy.sync_all()?;
    // The write-ahead log belongs to its database: they move together.
    for suffix in ["", "-wal", "-shm"] {
        let to = beside(failed, suffix);
        remove_if_exists(&to)?;
        match fs::rename(beside(database, suffix), to) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    fs::rename(&partial, database)
}

fn clear_marker(database: &Path) {
    if let Err(e) = remove_if_exists(&marker_path(database)) {
        tracing::warn!(error = %e, "cannot remove the update marker");
    }
}

/// Drops the marker once the update has a result (or is too old to matter), so the
/// backup is never restored by a later, unrelated downgrade.
pub fn spawn_marker_cleanup(channel: Channel, database: PathBuf) {
    tokio::spawn(async move {
        while let Some(marker) = read_marker(&database) {
            let expired = now().saturating_sub(marker.at) >= RESTORE_TTL_SECS;
            let finished = match channel.read().await {
                Ok((request, status)) => {
                    let current = request.as_ref().is_some_and(|r| r.id == marker.id);
                    current && !progress(request.as_ref(), status.as_ref(), now()).is_active()
                }
                Err(_) => false,
            };
            // Still the same one: a new request may have replaced it meanwhile.
            if (finished || expired) && read_marker(&database).as_ref() == Some(&marker) {
                clear_marker(&database);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    });
}

// --- Server side -------------------------------------------------------------

/// Self-update as the admin panel uses it.
pub struct SelfUpdate {
    pub channel: Channel,
    pub database: PathBuf,
    /// One request at a time.
    pub(crate) lock: tokio::sync::Mutex<()>,
}

impl SelfUpdate {
    pub fn new(channel: Channel, database: PathBuf) -> Self {
        Self {
            channel,
            database,
            lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Backs up the database and asks the updater for `version`.
    pub async fn request<B: Backends>(
        &self,
        app: &App<B>,
        version: Version,
    ) -> Result<Request, String> {
        let request = Request {
            id: hex::encode(rand::rng().random::<[u8; 8]>()),
            version: version.to_string(),
            requested_at: now(),
        };
        let store = Arc::clone(&app.store);
        let (database, id) = (self.database.clone(), request.id.clone());
        tokio::task::spawn_blocking(move || back_up(&store, &database, &id))
            .await
            .map_err(|e| e.to_string())??;
        if let Err(e) = self.channel.write("request", &request).await {
            clear_marker(&self.database);
            return Err(e);
        }
        spawn_marker_cleanup(self.channel.clone(), self.database.clone());
        Ok(request)
    }
}

// --- Updater -----------------------------------------------------------------

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{name} is not set"))
}

fn channel_from_env() -> Result<Channel, String> {
    let tools = deploymatic_targets::Tools::discover();
    Channel::from_env(tools.kubectl.as_deref())?
        .ok_or_else(|| format!("{ENV_NAMESPACE} and {ENV_CONFIG_MAP} are not set"))
}

/// The Job for a request: the chart's template with a name and what to install. A
/// request can only decide those two values, both checked.
fn job_manifest(template: &Value, request: &Request) -> Result<Value, String> {
    let mut job = template.clone();
    let prefix = job["metadata"]["name"]
        .as_str()
        .ok_or("the Job template has no name")?;
    let name = format!("{prefix}-{}", request.id);
    job["metadata"]["name"] = json!(name);
    job["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array_mut()
        .ok_or("the Job template has no environment")?
        .extend([
            json!({ "name": ENV_ID, "value": request.id }),
            json!({ "name": ENV_VERSION, "value": request.version }),
        ]);
    Ok(job)
}

async fn start_job(channel: &Channel, template: &Value, request: &Request) -> Result<(), String> {
    newer_version(&request.version)?;
    let job = job_manifest(template, request)?;
    let path = std::env::temp_dir().join(format!("deploymatic-update-{}.json", request.id));
    let mut file = create_private(&path).map_err(|e| e.to_string())?;
    file.write_all(job.to_string().as_bytes())
        .map_err(|e| e.to_string())?;
    let created = channel
        .kubectl(vec![
            "create".into(),
            "--filename".into(),
            path.display().to_string(),
        ])
        .await;
    let _ = fs::remove_file(&path);
    created.map(drop)
}

/// Handles a request that has no status yet. The status is written before the Job is
/// created, so a request is run at most once.
pub async fn updater_tick(channel: &Channel, template: &Value) -> Result<(), String> {
    let (Some(request), status) = channel.read().await? else {
        return Ok(());
    };
    if progress(Some(&request), status.as_ref(), now()).phase != Phase::Pending {
        return Ok(());
    }
    tracing::info!(id = %request.id, version = %request.version, "update requested");
    channel
        .report(&request.id, Phase::Running, "Starting the update.")
        .await?;
    if let Err(e) = start_job(channel, template, &request).await {
        tracing::error!(error = %e, "cannot start the update");
        channel
            .report_result(
                &request.id,
                Phase::Failed,
                &format!("Cannot start the update: {e}"),
            )
            .await?;
    }
    Ok(())
}

/// `deploymatic updater`: waits for requests until it is stopped.
pub async fn run_updater() -> Result<(), String> {
    let channel = channel_from_env()?;
    let template: Value = serde_json::from_str(&required_env(ENV_JOB)?)
        .map_err(|e| format!("{ENV_JOB} is not valid JSON: {e}"))?;
    tracing::info!(version = VERSION, "updater ready");
    loop {
        if let Err(e) = updater_tick(&channel, &template).await {
            tracing::warn!(error = %e, "cannot check for update requests");
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

// --- Job ---------------------------------------------------------------------

/// What the Job upgrades.
pub struct Release<'a> {
    pub helm: &'a Path,
    pub namespace: &'a str,
    pub name: &'a str,
    /// Chart repository without scheme or tag.
    pub chart: &'a str,
}

/// Who may have signed release `version`: this repository's release workflow, run
/// from `main` or from the version's own tag.
pub fn signer_identities(version: Version) -> [CosignIdentity; 2] {
    [
        "refs/heads/main".to_owned(),
        format!("refs/tags/v{version}"),
    ]
    .map(|git_ref| CosignIdentity {
        identity: format!("{SIGNER_WORKFLOW}@{git_ref}"),
        issuer: SIGNER_ISSUER.to_owned(),
    })
}

/// The `version` of a `Chart.yaml`.
fn chart_version(chart_yaml: &str) -> Option<&str> {
    chart_yaml
        .lines()
        .find_map(|l| l.strip_prefix("version:"))
        .map(|v| v.trim().trim_matches(['"', '\'']))
}

impl Release<'_> {
    async fn helm(&self, args: &[&str], limit: usize, timeout: Duration) -> Result<String, String> {
        let base = ["--namespace", self.namespace];
        let spec = Spec::new(self.helm, timeout)
            .args(base.iter().chain(args).copied())
            .output_limit(limit);
        process::run(spec).await.map(|o| o.stdout)
    }

    /// Values set by hand survive the upgrade. A pinned image would too, and the
    /// "updated" release would keep running the old version.
    async fn check_values(&self) -> Result<(), String> {
        let out = self
            .helm(
                &["get", "values", self.name, "--output", "json"],
                VALUES_LIMIT,
                Duration::from_secs(60),
            )
            .await?;
        // Never quoted in an error: values may hold credentials.
        let values: Value =
            serde_json::from_str(&out).map_err(|_| "cannot read the release's values")?;
        for key in ["tag", "digest"] {
            if values["image"][key].as_str().is_some_and(|v| !v.is_empty()) {
                return Err(format!(
                    "the release sets image.{key} by hand, which would keep the old version; \
                     remove it with a manual helm upgrade first"
                ));
            }
        }
        Ok(())
    }

    /// Verifies and installs `version`. Everything after resolving the tag works on
    /// the digest whose signature was checked.
    pub async fn upgrade<R: Resolver, V: SignatureVerifier>(
        &self,
        resolver: &R,
        verifier: &V,
        version: &str,
        progress: impl AsyncFn(&str),
    ) -> Result<(), String> {
        let version = newer_version(version)?;
        self.check_values().await?;

        progress("Verifying the signature of the new version.").await;
        let digest = resolver
            .resolve(self.chart, &version.to_string(), &Default::default())
            .await
            .map_err(|e| e.to_string())?;
        let mut verified = Err("no signer".to_owned());
        for identity in signer_identities(version) {
            verified = verifier
                .verify(self.chart, &digest, &identity, &Default::default())
                .await
                .map_err(|e| e.to_string());
            if verified.is_ok() {
                break;
            }
        }
        verified?;

        let reference = format!("oci://{}@{}", self.chart, digest.as_str());
        let chart = self
            .helm(
                &["show", "chart", &reference],
                process::MAX_OUTPUT_BYTES,
                Duration::from_secs(60),
            )
            .await?;
        // An older signed chart behind a moved tag would verify too.
        if chart_version(&chart) != Some(version.to_string().as_str()) {
            return Err(format!("the chart tagged {version} is another version"));
        }

        progress("Installing. The panel stops responding while the server restarts.").await;
        self.helm(
            &[
                "upgrade",
                self.name,
                &reference,
                "--reset-then-reuse-values",
                "--rollback-on-failure",
                "--wait=legacy",
                "--timeout",
                &format!("{}s", HELM_WAIT.as_secs()),
            ],
            process::MAX_OUTPUT_BYTES,
            HELM_TIMEOUT,
        )
        .await
        .map(drop)
    }
}

/// `deploymatic update-release`: runs one update and reports its result.
pub async fn run_update() -> Result<(), String> {
    let channel = channel_from_env()?;
    let id = required_env(ENV_ID)?;
    let result = upgrade_from_env(&channel, &id).await;
    let (phase, message) = match &result {
        Ok(version) => (Phase::Succeeded, format!("Updated to v{version}.")),
        Err(e) => (Phase::Failed, format!("The update failed: {e}")),
    };
    channel.report_result(&id, phase, &message).await?;
    result.map(drop)
}

async fn upgrade_from_env(channel: &Channel, id: &str) -> Result<String, String> {
    let tools = deploymatic_targets::Tools::discover();
    let helm = tools.helm.ok_or("helm not found")?;
    let cosign = PathBuf::from("/usr/local/bin/cosign");
    let version = required_env(ENV_VERSION)?;
    let (name, chart) = (required_env(ENV_RELEASE)?, required_env(ENV_CHART)?);
    let release = Release {
        helm: &helm,
        namespace: &channel.namespace,
        name: &name,
        chart: &chart,
    };
    release
        .upgrade(
            &OciResolver::new(),
            &CosignVerifier::new(cosign, Duration::from_secs(120)),
            &version,
            async |message| {
                if let Err(e) = channel.report(id, Phase::Running, message).await {
                    tracing::warn!(error = %e, "cannot report progress");
                }
            },
        )
        .await?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(at: u64) -> Request {
        Request {
            id: "0123456789abcdef".into(),
            version: "9.0.0".into(),
            requested_at: at,
        }
    }

    fn status(id: &str, phase: Phase) -> Status {
        Status {
            id: id.into(),
            phase,
            message: "m".into(),
            at: 1005,
        }
    }

    #[test]
    fn progress_follows_the_request_and_gives_up_on_silence() {
        let r = request(1000);
        let phase = |s: Option<&Status>, now| progress(Some(&r), s, now).phase;
        assert_eq!(progress(None, None, 1).phase, Phase::Idle);
        assert_eq!(phase(None, 1010), Phase::Pending);
        assert_eq!(phase(None, 1000 + REQUEST_TTL_SECS + 1), Phase::Failed);
        // The status of an earlier update says nothing about this one.
        let old = status("ffffffffffffffff", Phase::Succeeded);
        assert_eq!(phase(Some(&old), 1010), Phase::Pending);
        let running = status(&r.id, Phase::Running);
        assert_eq!(phase(Some(&running), 1010), Phase::Running);
        assert_eq!(
            phase(Some(&running), 1000 + RUN_TTL_SECS + 1),
            Phase::Failed
        );
        let done = status(&r.id, Phase::Succeeded);
        assert_eq!(phase(Some(&done), 999_999), Phase::Succeeded);
    }

    #[test]
    fn only_newer_plain_releases_are_accepted() {
        assert!(newer_version("999.0.0").is_ok());
        for bad in [
            VERSION,
            "0.0.1",
            "v999.0.0",
            "999.0.0-rc.1",
            "latest",
            "",
            "--set",
        ] {
            assert!(newer_version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_job_takes_only_its_name_and_version_from_the_request() {
        let template = json!({
            "metadata": { "name": "dm-update" },
            "spec": { "template": { "spec": { "containers": [
                { "args": ["update-release"], "env": [{ "name": "HOME", "value": "/tmp" }] }
            ] } } }
        });
        let job = job_manifest(&template, &request(1)).expect("job");
        assert_eq!(job["metadata"]["name"], "dm-update-0123456789abcdef");
        let container = &job["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(container["args"], json!(["update-release"]));
        assert_eq!(
            container["env"],
            json!([
                { "name": "HOME", "value": "/tmp" },
                { "name": ENV_ID, "value": "0123456789abcdef" },
                { "name": ENV_VERSION, "value": "9.0.0" },
            ])
        );
        assert!(job_manifest(&json!({}), &request(1)).is_err());
    }

    #[test]
    fn reads_the_version_of_a_chart() {
        assert_eq!(
            chart_version("name: x\nappVersion: v2\nversion: 1.2.3\n"),
            Some("1.2.3")
        );
        assert_eq!(chart_version("version: \"1.2.3\""), Some("1.2.3"));
        assert_eq!(chart_version("name: x"), None);
    }

    #[test]
    fn long_messages_keep_their_end() {
        let long = format!("{}the reason", "x".repeat(5000));
        let short = shorten(&long);
        assert_eq!(short.chars().count(), MAX_MESSAGE_CHARS + 1);
        assert!(short.ends_with("the reason"));
        assert_eq!(shorten("short"), "short");
    }

    /// Makes the database look like one a newer version has migrated.
    fn migrate_to_the_future(database: &Path) {
        let mut bytes = fs::read(database).expect("read");
        // SQLite keeps `user_version` big-endian at offset 60 of the file header.
        bytes[60..64].copy_from_slice(&9999u32.to_be_bytes());
        fs::write(database, bytes).expect("write");
    }

    fn database(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "deploymatic-selfupdate-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir.join("deploymatic.db")
    }

    #[test]
    fn a_rolled_back_update_restores_the_backup_once() {
        use std::os::unix::fs::PermissionsExt as _;
        let db = database("restore");
        let store = open_store(&db).expect("new");
        store.set_admin_setting("k", "before", 1).expect("set");
        back_up(&store, &db, "0123456789abcdef").expect("backup");
        let mode = fs::metadata(backup_path(&db))
            .expect("backup")
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        store.set_admin_setting("k", "after", 2).expect("set");
        assert!(store.consume_token("iss", "jti", 9_999, 1).expect("token"));
        drop(store);

        // Rolled back before the new version touched the database: nothing is lost.
        let store = open_store(&db).expect("same schema");
        let value = |s: &Store| s.get_admin_setting("k").expect("get");
        assert_eq!(value(&store).as_deref(), Some("after"));
        drop(store);

        migrate_to_the_future(&db);
        let store = open_store(&db).expect("restored");
        assert_eq!(value(&store).as_deref(), Some("before"));
        assert!(
            !store.consume_token("iss", "jti", 9_999, 1).expect("token"),
            "a token used during the update cannot be replayed"
        );
        assert!(beside(&db, ".failed-update").is_file());
        drop(store);

        // Without a recent update, a newer database is refused as always.
        migrate_to_the_future(&db);
        assert!(matches!(
            open_store(&db),
            Err(StoreError::UnsupportedSchema(9999))
        ));
    }

    #[test]
    fn an_old_or_foreign_backup_is_not_restored() {
        for (name, from, at) in [
            ("old", VERSION, now() - RESTORE_TTL_SECS),
            ("foreign", "0.0.1", now()),
        ] {
            let db = database(name);
            let store = open_store(&db).expect("new");
            back_up(&store, &db, "0123456789abcdef").expect("backup");
            drop(store);
            let marker = Marker {
                id: "0123456789abcdef".into(),
                from: from.into(),
                at,
            };
            fs::write(marker_path(&db), serde_json::to_vec(&marker).expect("json"))
                .expect("marker");
            migrate_to_the_future(&db);
            assert!(open_store(&db).is_err(), "{name}");
        }
    }
}
