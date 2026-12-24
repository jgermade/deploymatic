//! `cloudflare_pages`: publish the artifact's files to a Cloudflare Pages project
//! with a direct upload, without Wrangler or Node.
//!
//! The files are the same ones the `s3` target would sync (OCI layers or a Fetch
//! source, after the Transform steps). Steps, as Wrangler does them:
//!
//! 1. Exchange the API token for a short-lived upload token of the project.
//! 2. Ask which files Cloudflare does not have yet and upload only those.
//! 3. Create the deployment from a manifest (path → key) and wait until it is live.
//!    Until then visitors keep getting the previous deployment.
//!
//! `_headers` and `_redirects` are sent as the deployment's rules, not as pages.
//! Pages Functions (`_worker.js`, `functions/`) need a JavaScript bundler and are
//! refused instead of being left out silently.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use deploymatic_config::{
    is_valid_cloudflare_account_id, is_valid_cloudflare_branch, is_valid_cloudflare_project,
};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::Job;
use crate::s3::{ArtifactFile, content_type, validate_files};

/// Cloudflare's REST API.
pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Limits of Pages and of one upload request (the same ones Wrangler uses).
const MAX_FILE_BYTES: usize = 25 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 40 * 1024 * 1024;
const MAX_BATCH_FILES: usize = 2000;

const ATTEMPTS: u32 = 5;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_ERROR_CHARS: usize = 300;
/// API error codes: expired upload token, and a transient deployment failure.
const CODE_TOKEN_EXPIRED: i64 = 8_000_013;
const CODE_DEPLOYMENT_RETRY: i64 = 8_000_000;

/// The target's configuration.
#[derive(Clone, Copy)]
pub struct Project<'a> {
    pub account_id: &'a str,
    pub project: &'a str,
    /// Unset: the project's production branch.
    pub branch: Option<&'a str>,
    pub api_token: &'a str,
}

/// What a deployment did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployReport {
    pub deployment_id: String,
    pub url: Option<String>,
    /// Files in the deployment, and how many of them had to be uploaded.
    pub files: usize,
    pub uploaded: usize,
}

/// How long to wait between retries and between status checks.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    pub retry: Duration,
    pub poll: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            retry: Duration::from_secs(1),
            poll: Duration::from_secs(2),
        }
    }
}

struct ApiError {
    status: Option<StatusCode>,
    code: Option<i64>,
    message: String,
}

impl ApiError {
    fn token_expired(&self) -> bool {
        self.code == Some(CODE_TOKEN_EXPIRED) || self.status == Some(StatusCode::UNAUTHORIZED)
    }

    /// Worth another attempt: no answer, rate limited, or a server-side error.
    fn transient(&self) -> bool {
        self.status
            .is_none_or(|s| s == StatusCode::TOO_MANY_REQUESTS || s.is_server_error())
    }
}

/// One file as Pages stores it.
struct Asset<'a> {
    key: String,
    content_type: &'static str,
    bytes: &'a [u8],
}

/// The files of a deployment, sorted out by how Pages takes them.
struct Site<'a> {
    /// Manifest path (`/css/site.css`) → asset.
    assets: BTreeMap<String, Asset<'a>>,
    /// `_headers` and `_redirects`.
    rules: Vec<(&'static str, &'a [u8])>,
}

/// The content type without parameters: Pages adds the charset itself.
fn mime(path: &str) -> &'static str {
    let full = content_type(path);
    full.split_once(';').map_or(full, |(mime, _)| mime)
}

/// The key a file is stored under: 32 hex characters that Pages treats as opaque.
/// Wrangler uses BLAKE3; SHA-256 identifies the content just as well, and only means
/// that files Wrangler uploaded before are uploaded once more. The content type is
/// part of it because Pages stores it with the file.
fn asset_key(content_type: &str, bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(content_type.as_bytes());
    hash.update([0]);
    hash.update(bytes);
    let mut key = hex::encode(hash.finalize());
    key.truncate(32);
    key
}

fn is_commit(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sort_files(files: &[ArtifactFile]) -> Result<Site<'_>, String> {
    let mut site = Site {
        assets: BTreeMap::new(),
        rules: Vec::new(),
    };
    for file in files {
        let path = file.path.as_str();
        match path.split('/').next().unwrap_or_default() {
            "_worker.js" | "functions" => {
                return Err(format!(
                    "{path:?}: Pages Functions are not supported by the cloudflare_pages target"
                ));
            }
            _ => {}
        }
        match path {
            "_headers" => site.rules.push(("_headers", &file.bytes)),
            "_redirects" => site.rules.push(("_redirects", &file.bytes)),
            // Only means something next to Functions.
            "_routes.json" => {}
            _ => {
                if file.bytes.len() > MAX_FILE_BYTES {
                    return Err(format!(
                        "{path:?} is larger than the {} MiB Pages allows per file",
                        MAX_FILE_BYTES / 1024 / 1024
                    ));
                }
                let content_type = mime(path);
                site.assets.insert(
                    format!("/{path}"),
                    Asset {
                        key: asset_key(content_type, &file.bytes),
                        content_type,
                        bytes: &file.bytes,
                    },
                );
            }
        }
    }
    if site.assets.is_empty() {
        return Err("artifact has no pages to deploy".into());
    }
    Ok(site)
}

/// Splits assets into upload requests within the size and count limits.
fn batches<'s, 'a>(assets: Vec<&'s Asset<'a>>) -> Vec<Vec<&'s Asset<'a>>> {
    let mut out: Vec<Vec<&Asset<'_>>> = Vec::new();
    let mut size = 0;
    for asset in assets {
        match out.last_mut() {
            Some(batch)
                if batch.len() < MAX_BATCH_FILES && size + asset.bytes.len() <= MAX_BATCH_BYTES =>
            {
                size += asset.bytes.len();
                batch.push(asset);
            }
            _ => {
                size = asset.bytes.len();
                out.push(vec![asset]);
            }
        }
    }
    out
}

/// A `multipart/form-data` body. Field names are fixed by this module; file parts
/// are the ones whose `file` flag is set.
struct Form {
    boundary: String,
    body: Vec<u8>,
}

impl Form {
    fn new(parts: &[(&str, bool, &[u8])]) -> Self {
        // Derived from the contents, so no content can contain it.
        let mut hash = Sha256::new();
        for (name, _, value) in parts {
            hash.update(name.as_bytes());
            hash.update(value);
        }
        let boundary = format!("deploymatic-{}", hex::encode(hash.finalize()));
        let mut body = Vec::new();
        for (name, file, value) in parts {
            body.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"")
                    .as_bytes(),
            );
            if *file {
                body.extend_from_slice(
                    format!("; filename=\"{name}\"\r\nContent-Type: application/octet-stream")
                        .as_bytes(),
                );
            }
            body.extend_from_slice(b"\r\n\r\n");
            body.extend_from_slice(value);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Self { boundary, body }
    }
}

struct Api<'a> {
    http: reqwest::Client,
    base: &'a str,
    project: Project<'a>,
    pace: Pace,
}

impl Api<'_> {
    fn project_url(&self, rest: &str) -> String {
        format!(
            "{}/accounts/{}/pages/projects/{}{rest}",
            self.base, self.project.account_id, self.project.project
        )
    }

    /// Sends one request and unwraps Cloudflare's `{success, errors, result}`.
    async fn send(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<(String, Vec<u8>)>,
    ) -> Result<Value, ApiError> {
        let mut request = self.http.request(method, url).bearer_auth(token);
        if let Some((content_type, bytes)) = body {
            request = request
                .header(header::CONTENT_TYPE, content_type)
                .body(bytes);
        }
        let failed = |e: reqwest::Error| ApiError {
            status: None,
            code: None,
            message: format!("request failed: {}", e.without_url()),
        };
        let response = request.send().await.map_err(failed)?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(failed)?;
        let mut parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status.is_success() && parsed["success"] == Value::Bool(true) {
            return Ok(parsed["result"].take());
        }
        let error = &parsed["errors"][0];
        let detail = error["message"].as_str().unwrap_or("no details");
        Err(ApiError {
            status: Some(status),
            code: error["code"].as_i64(),
            message: format!(
                "HTTP {}: {}",
                status.as_u16(),
                detail.chars().take(MAX_ERROR_CHARS).collect::<String>()
            ),
        })
    }

    async fn backoff(&self, attempt: u32) {
        tokio::time::sleep(self.pace.retry * 2u32.pow(attempt)).await;
    }

    /// A request to the account's API with the configured token, retried only when
    /// repeating it is harmless.
    async fn get(&self, url: &str) -> Result<Value, String> {
        let mut attempt = 0;
        loop {
            match self
                .send(Method::GET, url, self.project.api_token, None)
                .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.transient() && attempt + 1 < ATTEMPTS => {
                    self.backoff(attempt).await;
                    attempt += 1;
                }
                Err(e) => return Err(e.message),
            }
        }
    }

    async fn upload_token(&self) -> Result<String, String> {
        let result = self
            .get(&self.project_url("/upload-token"))
            .await
            .map_err(|e| {
                format!(
                    "cannot get an upload token for project {:?}: {e}",
                    self.project.project
                )
            })?;
        result["jwt"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Cloudflare returned no upload token".into())
    }

    /// POSTs to the asset store with the upload token, renewing it if it expires.
    /// Every call there can be repeated safely: files are stored by content.
    async fn assets(&self, jwt: &mut String, call: &str, body: &Value) -> Result<Value, String> {
        let url = format!("{}/pages/assets/{call}", self.base);
        let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let mut attempt = 0;
        loop {
            let body = Some(("application/json".to_owned(), bytes.clone()));
            match self.send(Method::POST, &url, jwt, body).await {
                Ok(result) => return Ok(result),
                Err(e) if attempt + 1 < ATTEMPTS && (e.token_expired() || e.transient()) => {
                    self.backoff(attempt).await;
                    if e.token_expired() {
                        *jwt = self.upload_token().await?;
                    }
                    attempt += 1;
                }
                Err(e) => return Err(format!("{call}: {}", e.message)),
            }
        }
    }

    /// Uploads the files Cloudflare does not have; returns how many.
    async fn upload(&self, site: &Site<'_>) -> Result<usize, String> {
        // Equal files are stored once.
        let by_key: BTreeMap<&str, &Asset<'_>> =
            site.assets.values().map(|a| (a.key.as_str(), a)).collect();
        let hashes = json!({ "hashes": by_key.keys().collect::<Vec<_>>() });
        let mut jwt = self.upload_token().await?;

        let missing = self.assets(&mut jwt, "check-missing", &hashes).await?;
        let missing: BTreeSet<&str> = missing
            .as_array()
            .ok_or("check-missing: unexpected answer from Cloudflare")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let pending: Vec<&Asset<'_>> = by_key
            .iter()
            .filter(|(key, _)| missing.contains(*key))
            .map(|(_, asset)| *asset)
            .collect();
        let uploaded = pending.len();
        for batch in batches(pending) {
            let payload: Vec<Value> = batch
                .iter()
                .map(|asset| {
                    json!({
                        "key": asset.key,
                        "value": BASE64.encode(asset.bytes),
                        "metadata": { "contentType": asset.content_type },
                        "base64": true,
                    })
                })
                .collect();
            self.assets(&mut jwt, "upload", &Value::Array(payload))
                .await?;
        }
        // Only makes the next deploy faster, so failing here does not matter.
        if let Err(error) = self.assets(&mut jwt, "upsert-hashes", &hashes).await {
            tracing::warn!(%error, "cannot refresh the Pages file cache");
        }
        Ok(uploaded)
    }

    async fn create(&self, site: &Site<'_>, job: &Job) -> Result<Value, String> {
        let manifest: BTreeMap<&str, &str> = site
            .assets
            .iter()
            .map(|(path, asset)| (path.as_str(), asset.key.as_str()))
            .collect();
        let manifest = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        let message = format!("{} (DeployMatic #{})", job.version, job.deploy_id);
        let mut parts: Vec<(&str, bool, &[u8])> = vec![
            ("manifest", false, &manifest),
            ("commit_message", false, message.as_bytes()),
            ("commit_dirty", false, b"false"),
        ];
        if let Some(branch) = self.project.branch {
            parts.push(("branch", false, branch.as_bytes()));
        }
        if let Some(sha) = job.trigger.sha.as_ref().filter(|s| is_commit(s)) {
            parts.push(("commit_hash", false, sha.as_bytes()));
        }
        for (name, bytes) in &site.rules {
            parts.push((name, true, bytes));
        }
        let form = Form::new(&parts);
        let content_type = format!("multipart/form-data; boundary={}", form.boundary);
        let url = self.project_url("/deployments");
        let mut attempt = 0;
        loop {
            let body = Some((content_type.clone(), form.body.clone()));
            match self
                .send(Method::POST, &url, self.project.api_token, body)
                .await
            {
                Ok(result) => return Ok(result),
                // Creating is not repeatable in general; this code says it is.
                Err(e) if e.code == Some(CODE_DEPLOYMENT_RETRY) && attempt + 1 < ATTEMPTS => {
                    self.backoff(attempt).await;
                    attempt += 1;
                }
                Err(e) => return Err(format!("cannot create the deployment: {}", e.message)),
            }
        }
    }

    /// Waits until the deployment is live, or fails with the stage that stopped it.
    async fn wait(&self, mut deployment: Value, id: &str) -> Result<Value, String> {
        let url = self.project_url(&format!("/deployments/{id}"));
        loop {
            let stage = &deployment["latest_stage"];
            let name = stage["name"].as_str().unwrap_or_default();
            match stage["status"].as_str().unwrap_or_default() {
                "success" if name == "deploy" => return Ok(deployment),
                status @ ("failure" | "canceled") => {
                    return Err(format!(
                        "deployment {id} ended with {status} in stage {name:?}"
                    ));
                }
                _ => {}
            }
            tokio::time::sleep(self.pace.poll).await;
            deployment = self
                .get(&url)
                .await
                .map_err(|e| format!("cannot read deployment {id}: {e}"))?;
        }
    }
}

/// Publishes `files` and waits for the deployment to be live. `base` is the API's
/// address ([`API_BASE`]).
pub async fn deploy(
    base: &str,
    project: Project<'_>,
    files: &[ArtifactFile],
    job: &Job,
    timeout: Duration,
    pace: Pace,
) -> Result<DeployReport, String> {
    // Checked again here: these end up in URLs, and targets saved from the admin
    // panel do not go through the YAML validation.
    if !is_valid_cloudflare_account_id(project.account_id) {
        return Err("account_id must be 32 lowercase hexadecimal characters".into());
    }
    if !is_valid_cloudflare_project(project.project) {
        return Err("project must be a Pages project name".into());
    }
    if project
        .branch
        .is_some_and(|b| !is_valid_cloudflare_branch(b))
    {
        return Err("branch must be a branch name".into());
    }
    validate_files(files)?;
    let site = sort_files(files)?;

    let http = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(Policy::none())
        .user_agent("deploymatic")
        .build()
        .map_err(|e| format!("cannot build the Cloudflare HTTP client: {e}"))?;
    let api = Api {
        http,
        base,
        project,
        pace,
    };
    let publish = async {
        let uploaded = api.upload(&site).await?;
        let created = api.create(&site, job).await?;
        let id = created["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            .ok_or("Cloudflare returned no deployment id")?
            .to_owned();
        let live = api.wait(created, &id).await?;
        Ok::<_, String>(DeployReport {
            deployment_id: id,
            url: live["url"].as_str().map(str::to_owned),
            files: site.assets.len(),
            uploaded,
        })
    };
    let report = tokio::time::timeout(timeout, publish)
        .await
        .map_err(|_| format!("timed out after {}s", timeout.as_secs()))
        .flatten()
        .map_err(|e| format!("Cloudflare Pages: {e}"))?;
    tracing::info!(
        project = project.project,
        deployment = %report.deployment_id,
        url = ?report.url,
        files = report.files,
        uploaded = report.uploaded,
        "Cloudflare Pages deployment live"
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_depend_on_the_content_and_its_type() {
        let key = asset_key("text/html", b"hi");
        assert_eq!(key.len(), 32);
        assert!(key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(key, asset_key("text/html", b"hi"));
        assert_ne!(key, asset_key("text/plain", b"hi"));
        assert_ne!(key, asset_key("text/html", b"ho"));
    }

    #[test]
    fn batches_respect_both_limits() {
        let asset = |bytes| Asset {
            key: String::new(),
            content_type: "text/plain",
            bytes,
        };
        let big = vec![0u8; 15 * 1024 * 1024];
        let assets: Vec<Asset<'_>> = (0..5).map(|_| asset(&big)).collect();
        let sizes: Vec<usize> = batches(assets.iter().collect())
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(sizes, [2, 2, 1]);
        let small: Vec<Asset<'_>> = (0..MAX_BATCH_FILES + 1).map(|_| asset(b"x")).collect();
        let sizes: Vec<usize> = batches(small.iter().collect())
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(sizes, [MAX_BATCH_FILES, 1]);
        assert!(batches(Vec::new()).is_empty());
    }
}
