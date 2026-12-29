//! Deploy targets for deploymatic.
//!
//! A target receives a [`Job`] whose every field has already been validated
//! (names by the config, the version by policy, the digest by the resolver) and
//! the target's own configuration. Targets only run external programs through
//! [`process`], with an argument list and a scrubbed environment, never a shell.

pub mod cloudflare_pages;
mod compose;
pub mod fetch;
mod helm;
pub mod js_transform;
mod kubernetes;
pub mod process;
pub mod s3;
mod script;
mod ssh;
pub mod transform;
pub mod webhook;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deploymatic_artifact::RegistryCredentials;
use deploymatic_config::Target;

pub use fetch::FetchSource;
pub use s3::{ArtifactSource, AwsObjectStore, ObjectStore, OciArtifactSource, Unavailable};
pub use transform::TransformStep;

/// Validated trigger metadata captured in Stage 01 (Trigger) and propagated
/// through Stage 02 (Fetch), Stage 03 (Transform), and Stage 04 (Delivery).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggerContext {
    /// Trigger kind (`oidc`, `github_deployment`, `github_release`, `github_push`,
    /// `custom_webhook`, `manual`, `rollback`).
    pub kind: String,
    /// Git tag name without `refs/tags/` prefix, when triggered by a tag or release.
    pub tag: Option<String>,
    /// Git branch name without `refs/heads/` prefix, when triggered by a branch push.
    pub branch: Option<String>,
    /// Git commit SHA (hex), when supplied by the trigger event.
    pub sha: Option<String>,
    /// Source repository (`owner/repo`), when known.
    pub repo: Option<String>,
}

impl TriggerContext {
    /// Serializes the trigger context to a compact JSON object (omitting unset fields).
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("kind".into(), serde_json::Value::String(self.kind.clone()));
        if let Some(ref tag) = self.tag {
            map.insert("tag".into(), serde_json::Value::String(tag.clone()));
        }
        if let Some(ref branch) = self.branch {
            map.insert("branch".into(), serde_json::Value::String(branch.clone()));
        }
        if let Some(ref sha) = self.sha {
            map.insert("sha".into(), serde_json::Value::String(sha.clone()));
        }
        if let Some(ref repo) = self.repo {
            map.insert("repo".into(), serde_json::Value::String(repo.clone()));
        }
        serde_json::Value::Object(map)
    }

    /// Returns `true` if `value` is a safe, non-empty ref/tag/branch/sha token
    /// (no control chars, whitespace, path traversal `..`, or shell metacharacters).
    pub fn is_safe_value(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && !value.contains("..")
            && !value.starts_with('/')
            && !value.ends_with('/')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    }

    /// Sanitizes an optional trigger metadata string, returning `None` if empty
    /// or unsafe.
    pub fn clean(value: Option<&str>) -> Option<String> {
        value
            .map(str::trim)
            .filter(|v| Self::is_safe_value(v))
            .map(str::to_owned)
    }

    /// `version` without a leading `v`/`V` when a digit follows it
    /// (`v1.2.3` → `1.2.3`); any other version is returned as is.
    pub fn version_number(version: &str) -> &str {
        match version.strip_prefix(['v', 'V']) {
            Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
            _ => version,
        }
    }

    /// Renders a safe template string by substituting only explicit allowlisted
    /// placeholders (`{{version}}`, `{{version_number}}`, `{{tag}}`, `{{branch}}`,
    /// `{{sha}}`, `{{short_sha}}`, `{{repo}}`). Never evaluates expressions or
    /// invokes a shell.
    pub fn render_template(&self, template: &str, version: &str) -> String {
        let short_sha = self
            .sha
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("");
        template
            .replace("{{version_number}}", Self::version_number(version))
            .replace("{{version}}", version)
            .replace("{{tag}}", self.tag.as_deref().unwrap_or(""))
            .replace("{{branch}}", self.branch.as_deref().unwrap_or(""))
            .replace("{{sha}}", self.sha.as_deref().unwrap_or(""))
            .replace("{{short_sha}}", short_sha)
            .replace("{{repo}}", self.repo.as_deref().unwrap_or(""))
    }
}

/// What a deploy did, for its log in the panel. Everybody who can see the deploy reads it:
/// no credentials, and no raw output of the programs that targets run.
#[derive(Debug, Clone, Default)]
pub struct JobLog(Arc<Mutex<LogState>>);

#[derive(Debug, Default)]
struct LogState {
    stage: String,
    lines: Vec<LogLine>,
}

/// A line of a [`JobLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Seconds since the Unix epoch.
    pub at: i64,
    pub stage: String,
    /// `start`, `done` or `fail`; empty for a line that does not change the stage's state.
    pub event: &'static str,
    pub message: String,
}

impl JobLog {
    const MAX_CHARS: usize = 1000;

    /// The part of the deploy the next lines belong to.
    pub fn enter(&self, stage: impl Into<String>) {
        self.state().stage = stage.into();
    }

    /// Adds a line to the current stage, with the current time.
    pub fn note(&self, message: impl AsRef<str>) {
        self.event("", message);
    }

    /// Adds a line that says that the current stage starts (`start`), is done (`done`) or
    /// failed (`fail`).
    pub fn event(&self, event: &'static str, message: impl AsRef<str>) {
        let stage = self.state().stage.clone();
        self.push(stage, event, message.as_ref());
    }

    /// The same for the transforms, which run inside the stage of a target.
    pub(crate) fn transform(&self, event: &'static str, message: &str) {
        self.push("transform".to_owned(), event, message);
    }

    fn push(&self, stage: String, event: &'static str, message: &str) {
        let message = message
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(Self::MAX_CHARS)
            .collect();
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.state().lines.push(LogLine {
            at,
            stage,
            event,
            message,
        });
    }

    /// Takes out the lines noted since the last time.
    pub fn take(&self) -> Vec<LogLine> {
        std::mem::take(&mut self.state().lines)
    }

    fn state(&self) -> MutexGuard<'_, LogState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One artifact to deploy to one project/environment.
#[derive(Debug, Clone)]
pub struct Job {
    pub deploy_id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    /// OCI repository, without tag or digest.
    pub image: String,
    /// `sha256:<hex>`.
    pub digest: String,
    /// Structured metadata from Stage 01 (Trigger) for downstream stages.
    pub trigger: TriggerContext,
    /// Ordered Stage 03 (Transform) steps to run before file delivery.
    pub transforms: Vec<TransformStep>,
    /// Optional absolute path to a dedicated SSH private key (`-i <path> -o IdentitiesOnly=yes`).
    pub ssh_identity_file: Option<PathBuf>,
    /// Optional Stage 02 (Fetch) source override (HTTPS archive or GitHub Release asset).
    pub fetch: Option<FetchSource>,
    /// Registry credentials that came with the deploy; they win over the configured ones.
    pub registries: RegistryCredentials,
    pub log: JobLog,
}

impl Job {
    /// `image@digest`: the only form of the artifact handed to targets.
    pub fn reference(&self) -> String {
        format!("{}@{}", self.image, self.digest)
    }

    /// Environment variables describing the job, for local programs.
    pub fn env(&self) -> Vec<(String, String)> {
        let mut vars = vec![
            ("DEPLOYMATIC_DEPLOY_ID".into(), self.deploy_id.to_string()),
            ("DEPLOYMATIC_PROJECT".into(), self.project.clone()),
            ("DEPLOYMATIC_ENVIRONMENT".into(), self.environment.clone()),
            ("DEPLOYMATIC_VERSION".into(), self.version.clone()),
            ("DEPLOYMATIC_IMAGE".into(), self.reference()),
            ("DEPLOYMATIC_DIGEST".into(), self.digest.clone()),
        ];
        if !self.trigger.kind.is_empty() {
            vars.push(("DEPLOYMATIC_TRIGGER_KIND".into(), self.trigger.kind.clone()));
        }
        if let Some(ref tag) = self.trigger.tag {
            vars.push(("DEPLOYMATIC_TAG".into(), tag.clone()));
        }
        if let Some(ref branch) = self.trigger.branch {
            vars.push(("DEPLOYMATIC_BRANCH".into(), branch.clone()));
        }
        if let Some(ref sha) = self.trigger.sha {
            vars.push(("DEPLOYMATIC_SHA".into(), sha.clone()));
        }
        if let Some(ref repo) = self.trigger.repo {
            vars.push(("DEPLOYMATIC_REPO".into(), repo.clone()));
        }
        vars
    }
}

/// Executes a configured target.
pub trait TargetRunner: Send + Sync {
    fn run(&self, target: &Target, job: &Job) -> impl Future<Output = Result<(), String>> + Send;
}

/// Directories searched for helper programs. `PATH` is deliberately not used.
const TRUSTED_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

/// Absolute paths of the helper programs targets run.
#[derive(Debug, Clone, Default)]
pub struct Tools {
    pub docker: Option<PathBuf>,
    pub ssh: Option<PathBuf>,
    pub kubectl: Option<PathBuf>,
    pub helm: Option<PathBuf>,
}

impl Tools {
    /// Looks for each tool in [`TRUSTED_DIRS`].
    pub fn discover() -> Self {
        Self {
            docker: find_tool("docker"),
            ssh: find_tool("ssh"),
            kubectl: find_tool("kubectl"),
            helm: find_tool("helm"),
        }
    }
}

fn find_tool(name: &str) -> Option<PathBuf> {
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

fn require<'a>(tool: &'a Option<PathBuf>, name: &str) -> Result<&'a Path, String> {
    tool.as_deref()
        .ok_or_else(|| format!("{name} not found in {}", TRUSTED_DIRS.join(", ")))
}

/// Time limits per target type.
#[derive(Debug, Clone)]
pub struct Timeouts {
    pub compose: Duration,
    pub ssh: Duration,
    pub script: Duration,
    pub webhook: Duration,
    pub cloudflare_pages: Duration,
    pub kubernetes: Duration,
    pub helm: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            compose: Duration::from_secs(15 * 60),
            ssh: Duration::from_secs(30 * 60),
            script: Duration::from_secs(30 * 60),
            webhook: Duration::from_secs(60),
            cloudflare_pages: Duration::from_secs(10 * 60),
            kubernetes: Duration::from_secs(5 * 60),
            helm: Duration::from_secs(5 * 60),
        }
    }
}

/// Dispatches each target type to its implementation.
pub struct Runner<A = Unavailable, S = Unavailable> {
    pub tools: Tools,
    pub timeouts: Timeouts,
    /// Source of artifact files for the `s3` and `cloudflare_pages` targets.
    pub artifacts: A,
    /// S3/CloudFront access for the `s3` target.
    pub objects: S,
    /// Credentials of private registries, for the `helm` target's `oci://` charts.
    pub registries: RegistryCredentials,
}

impl Runner {
    /// A runner without S3 support.
    pub fn new(tools: Tools) -> Self {
        Self::with_s3(tools, Unavailable, Unavailable)
    }
}

impl<A: ArtifactSource, S: ObjectStore> Runner<A, S> {
    pub fn with_s3(tools: Tools, artifacts: A, objects: S) -> Self {
        Self {
            tools,
            timeouts: Timeouts::default(),
            artifacts,
            objects,
            registries: RegistryCredentials::default(),
        }
    }

    pub fn with_registries(mut self, registries: RegistryCredentials) -> Self {
        self.registries = registries;
        self
    }
}

impl<A: ArtifactSource, S: ObjectStore> TargetRunner for Runner<A, S> {
    async fn run(&self, target: &Target, job: &Job) -> Result<(), String> {
        match target {
            Target::Compose { project_dir } => {
                let docker = require(&self.tools.docker, "docker")?;
                compose::run(docker, project_dir, job, self.timeouts.compose).await
            }
            Target::Ssh {
                host,
                user,
                port,
                command,
            } => {
                let ssh = require(&self.tools.ssh, "ssh")?;
                let remote = ssh::Remote {
                    host,
                    user,
                    port: *port,
                    command,
                };
                ssh::run(ssh, &remote, job, self.timeouts.ssh).await
            }
            Target::Script { command } => script::run(command, job, self.timeouts.script).await,
            Target::S3 {
                bucket,
                prefix,
                region,
                cloudfront_distribution_id,
                cache_control,
                no_cache,
                acl,
            } => {
                let bucket = s3::Bucket {
                    bucket,
                    prefix: prefix.as_deref(),
                    region: region.as_deref(),
                    cloudfront_distribution_id: cloudfront_distribution_id.as_deref(),
                    cache_control: cache_control.as_deref(),
                    no_cache,
                    acl: *acl,
                };
                let report = s3::sync(&self.artifacts, &self.objects, bucket, job).await?;
                job.log
                    .note(format!("s3: {} files uploaded", report.uploaded.len()));
                Ok(())
            }
            Target::Webhook {
                url,
                secret_env,
                signing_secret,
                timeout_secs,
            } => {
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.webhook);
                let secret = match signing_secret {
                    Some(stored) => webhook::Secret::Stored(
                        stored
                            .resolve()
                            .map_err(|e| format!("webhook target {e}"))?,
                    ),
                    None => match secret_env.as_deref() {
                        Some(var) => webhook::Secret::Env(var),
                        None => webhook::Secret::None,
                    },
                };
                webhook::run(url, secret, job, timeout).await
            }
            Target::CloudflarePages {
                account_id,
                project,
                branch,
                api_token_env,
                api_token_secret: _,
                api_token,
                timeout_secs,
            } => {
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.cloudflare_pages);
                let token = match (api_token, api_token_env) {
                    (Some(stored), _) => stored
                        .resolve()
                        .map_err(|e| format!("cloudflare_pages target {e}"))?
                        .to_owned(),
                    (None, Some(var)) => std::env::var(var)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            format!("cloudflare_pages target env var {var:?} is not set")
                        })?,
                    (None, None) => return Err("cloudflare_pages target has no API token".into()),
                };
                let destination = cloudflare_pages::Project {
                    account_id,
                    project,
                    branch: branch.as_deref(),
                    api_token: &token,
                };
                let files = s3::prepare_files(&self.artifacts, job).await?;
                let report = cloudflare_pages::deploy(
                    cloudflare_pages::API_BASE,
                    destination,
                    &files,
                    job,
                    timeout,
                    cloudflare_pages::Pace::default(),
                )
                .await?;
                job.log.note(format!(
                    "cloudflare pages: project {project}, {}: deployment {} is live at {}, {} files, {} new",
                    branch
                        .as_deref()
                        .map_or("production".into(), |b| format!("branch {b}")),
                    report.deployment_id,
                    report.url.as_deref().unwrap_or("an unknown address"),
                    report.files,
                    report.uploaded,
                ));
                Ok(())
            }
            Target::Kubernetes {
                namespace,
                workload,
                container,
                kubeconfig,
                context,
                timeout_secs,
            } => {
                let kubectl = require(&self.tools.kubectl, "kubectl")?;
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.kubernetes);
                let spec = kubernetes::TargetSpec {
                    namespace,
                    workload,
                    container,
                    kubeconfig: kubeconfig.as_deref(),
                    context: context.as_deref(),
                };
                kubernetes::run(kubectl, &spec, job, timeout).await
            }
            Target::Helm {
                release,
                namespace,
                chart,
                chart_version,
                reuse_values,
                values_files,
                set_image,
                set_digest,
                set_version,
                kubeconfig,
                context,
                timeout_secs,
            } => {
                let helm_bin = require(&self.tools.helm, "helm")?;
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.helm);
                let spec = helm::TargetSpec {
                    release,
                    namespace,
                    chart,
                    chart_version: chart_version.as_deref(),
                    reuse_values: *reuse_values,
                    values_files,
                    set_image: set_image.as_deref(),
                    set_digest: set_digest.as_deref(),
                    set_version: set_version.as_deref(),
                    kubeconfig: kubeconfig.as_deref(),
                    context: context.as_deref(),
                };
                let registries = self.registries.with(&job.registries);
                helm::run(helm_bin, &spec, job, timeout, &registries).await
            }
        }
    }
}
