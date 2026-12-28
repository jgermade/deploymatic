//! The updater and the upgrade Job against fake `kubectl` and `helm` programs.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use deploymatic::now;
use deploymatic::selfupdate::{Channel, Phase, Release, updater_tick};
use deploymatic_artifact::{
    ArtifactError, CosignIdentity, Digest, RegistryCredentials, Resolver, SignatureVerifier,
};
use serde_json::{Value, json};

const ID: &str = "0123456789abcdef";

/// Serializes the tests that write and run programs: another thread's `fork()` while a
/// program is still open for writing makes running it fail (`ETXTBSY`), and these
/// share the request ID, which names a temporary file.
static SCRIPT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "deploymatic-updater-test-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    dir
}

fn program(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\ncd '{}'\n{body}", dir.display())).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// `get` prints `data.json`; every `patch` body is appended to `patches`, and the
/// file of every `create` to `created`.
const KUBECTL: &str = r#"
shift 2
case "$1" in
  get) cat data.json ;;
  patch) for a in "$@"; do last="$a"; done; printf '%s\n' "$last" >> patches ;;
  create) [ -e refuse ] && { echo 'jobs is forbidden' >&2; exit 1; }; cat "$3" >> created; echo >> created ;;
esac
"#;

fn channel(dir: &Path) -> Channel {
    let kubectl = program(dir, "kubectl", KUBECTL);
    Channel::new(kubectl, "deploymatic".into(), "dm-updater".into()).expect("channel")
}

fn set_data(dir: &Path, request: Option<Value>, status: Option<Value>) {
    let mut data = serde_json::Map::new();
    for (key, value) in [("request", request), ("status", status)] {
        if let Some(v) = value {
            data.insert(key.into(), json!(v.to_string()));
        }
    }
    let text = if data.is_empty() {
        String::new() // what jsonpath prints for a ConfigMap without data
    } else {
        Value::Object(data).to_string()
    };
    fs::write(dir.join("data.json"), text).expect("data");
}

fn request(version: &str, at: u64) -> Value {
    json!({ "id": ID, "version": version, "requested_at": at })
}

fn lines(dir: &Path, file: &str) -> Vec<Value> {
    fs::read_to_string(dir.join(file))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect()
}

/// The statuses written, as (phase, message).
fn statuses(dir: &Path) -> Vec<(String, String)> {
    lines(dir, "patches")
        .iter()
        .map(|p| {
            let status: Value =
                serde_json::from_str(p["data"]["status"].as_str().expect("status")).expect("json");
            assert_eq!(status["id"], ID);
            (
                status["phase"].as_str().expect("phase").to_owned(),
                status["message"].as_str().expect("message").to_owned(),
            )
        })
        .collect()
}

fn template() -> Value {
    json!({
        "kind": "Job",
        "metadata": { "name": "dm-updater" },
        "spec": { "template": { "spec": { "containers": [{ "env": [] }] } } }
    })
}

#[tokio::test]
async fn the_updater_starts_one_job_per_request() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("tick");
    let channel = channel(&dir);

    set_data(&dir, None, None);
    updater_tick(&channel, &template())
        .await
        .expect("no request");
    // Too old: the updater was down when it was made.
    set_data(&dir, Some(request("999.0.0", now() - 3600)), None);
    updater_tick(&channel, &template()).await.expect("stale");
    // Already taken.
    let running = json!({ "id": ID, "phase": "running", "message": "", "at": now() });
    set_data(&dir, Some(request("999.0.0", now())), Some(running));
    updater_tick(&channel, &template()).await.expect("taken");
    // Not an id this server makes.
    let mut odd = request("999.0.0", now());
    odd["id"] = json!("../../x");
    set_data(&dir, Some(odd), None);
    updater_tick(&channel, &template()).await.expect("odd id");
    assert!(lines(&dir, "patches").is_empty());
    assert!(lines(&dir, "created").is_empty());

    set_data(&dir, Some(request("999.0.0", now())), None);
    assert_eq!(
        channel.progress().await.expect("progress").phase,
        Phase::Pending
    );
    updater_tick(&channel, &template()).await.expect("request");
    assert_eq!(statuses(&dir)[0].0, "running");
    let jobs = lines(&dir, "created");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0]["metadata"]["name"], format!("dm-updater-{ID}"));
    let env = &jobs[0]["spec"]["template"]["spec"]["containers"][0]["env"];
    assert_eq!(env[1]["value"], "999.0.0");
}

#[tokio::test]
async fn the_updater_reports_what_it_cannot_start() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("refused");
    let channel = channel(&dir);
    // The updater does not trust the server: no downgrades.
    set_data(&dir, Some(request("0.0.1", now())), None);
    updater_tick(&channel, &template())
        .await
        .expect("downgrade");
    assert!(statuses(&dir)[1].1.contains("not newer"));
    assert!(lines(&dir, "created").is_empty());

    fs::write(dir.join("refuse"), "").expect("flag");
    set_data(&dir, Some(request("999.0.0", now())), None);
    updater_tick(&channel, &template())
        .await
        .expect("forbidden");
    let last = statuses(&dir).pop().expect("status");
    assert_eq!(last.0, "failed");
    assert!(last.1.contains("jobs is forbidden"), "{}", last.1);
}

struct Tag;

impl Resolver for Tag {
    async fn resolve(
        &self,
        image: &str,
        tag: &str,
        _: &RegistryCredentials,
    ) -> Result<Digest, ArtifactError> {
        assert_eq!((image, tag), ("ghcr.io/owner/chart", "999.0.0"));
        Digest::parse(&format!("sha256:{}", "c".repeat(64)))
    }
}

/// Accepts one signer, recording who was asked for.
struct SignedBy(&'static str, Mutex<Vec<String>>);

impl SignatureVerifier for SignedBy {
    async fn verify(
        &self,
        image: &str,
        digest: &Digest,
        identity: &CosignIdentity,
        _: &RegistryCredentials,
    ) -> Result<(), ArtifactError> {
        self.1.lock().expect("lock").push(identity.identity.clone());
        if identity.identity.ends_with(self.0) {
            return Ok(());
        }
        Err(ArtifactError::Verification {
            reference: format!("{image}@{}", digest.as_str()),
            message: "no matching signatures".into(),
        })
    }
}

const HELM: &str = r#"
shift 2
echo "$*" >> calls
case "$1" in
  get) cat values.json ;;
  show) cat Chart.yaml ;;
  upgrade) [ -e broken ] && { echo 'UPGRADE FAILED: timed out' >&2; exit 1; }; true ;;
esac
"#;

async fn upgrade(dir: &Path, signer: &'static str) -> Result<(), String> {
    let helm = program(dir, "helm", HELM);
    let _ = fs::remove_file(dir.join("calls"));
    let release = Release {
        helm: &helm,
        namespace: "deploymatic",
        name: "dm",
        chart: "ghcr.io/owner/chart",
    };
    let verifier = SignedBy(signer, Mutex::default());
    release
        .upgrade(&Tag, &verifier, "999.0.0", async |_| {})
        .await
}

fn calls(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("calls"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn upgrades_by_the_digest_whose_signature_was_verified() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("upgrade");
    // More than the usual output limit: values hold the whole configuration.
    let filler = "x".repeat(20_000);
    fs::write(
        dir.join("values.json"),
        json!({ "config": filler, "image": { "pullPolicy": "Always" } }).to_string(),
    )
    .expect("values");
    fs::write(dir.join("Chart.yaml"), "name: x\nversion: 999.0.0\n").expect("chart");

    let chart = format!("oci://ghcr.io/owner/chart@sha256:{}", "c".repeat(64));
    for signer in ["@refs/heads/main", "@refs/tags/v999.0.0"] {
        upgrade(&dir, signer).await.expect("upgrade");
        assert_eq!(
            calls(&dir).last().expect("call"),
            &format!(
                "upgrade dm {chart} --reset-then-reuse-values --rollback-on-failure \
                 --wait=legacy --timeout 300s"
            )
        );
    }

    fs::write(dir.join("broken"), "").expect("flag");
    let e = upgrade(&dir, "@refs/heads/main").await.expect_err("helm");
    assert!(e.contains("UPGRADE FAILED: timed out"), "{e}");
}

#[tokio::test]
async fn refuses_before_upgrading() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("refuse");
    fs::write(dir.join("values.json"), "null").expect("values");
    fs::write(dir.join("Chart.yaml"), "version: 999.0.0\n").expect("chart");
    let refused = async |signer, expected: &str| {
        let e = upgrade(&dir, signer).await.expect_err(expected);
        assert!(e.contains(expected), "{e}");
        assert!(!calls(&dir).iter().any(|c| c.starts_with("upgrade")));
    };

    refused("@refs/heads/feature", "signature verification failed").await;
    refused("@refs/tags/v1.0.0", "signature verification failed").await;

    // An older release, properly signed, behind the new tag.
    fs::write(dir.join("Chart.yaml"), "version: 0.2.0\n").expect("chart");
    refused("@refs/heads/main", "is another version").await;

    // The upgrade would "succeed" and keep running the pinned image.
    let pinned = json!({ "image": { "tag": "v0.2.0" }, "password": "hunter2" });
    fs::write(dir.join("values.json"), pinned.to_string()).expect("values");
    refused("@refs/heads/main", "image.tag").await;
}
