//! Stage 2 (`fetch`): download release archives over HTTPS or from GitHub
//! Releases using Stage 1 [`TriggerContext`] placeholders, with streaming size
//! caps and SHA-256 digest verification.

use std::time::Duration;

use deploymatic_config::SecretRef;
use sha2::{Digest as _, Sha256};

use crate::TriggerContext;
use crate::s3::ArtifactFile;
use crate::transform::{MAX_TRANSFORM_BYTES, sanitize_rel_path};

/// Maximum bytes downloaded for a single archive fetch (128 MiB).
pub const MAX_FETCH_BYTES: usize = MAX_TRANSFORM_BYTES;
/// Default HTTP timeout for archive fetches.
const FETCH_TIMEOUT: Duration = Duration::from_secs(120);

/// Stage 2 artifact fetch source configured on a deploy pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchSource {
    /// Download a file or archive from an HTTPS URL template (supporting
    /// `{{version}}`, `{{tag}}`, `{{branch}}`, `{{sha}}`, `{{short_sha}}`, `{{repo}}`).
    Https {
        url_template: String,
        /// Optional expected `sha256:<64-hex>` (or bare 64-hex) digest.
        expected_sha256: Option<String>,
        /// Optional stored secret sent as `Authorization: Bearer <value>`.
        /// Only the configured origin gets it: redirects are followed here,
        /// and a hop to another scheme, host or port goes without it.
        auth_token: Option<SecretRef>,
        /// Extra request headers, sent like `auth_token`: to the configured
        /// origin only.
        headers: Vec<FetchHeader>,
    },
    /// Download a GitHub Release asset (`<base>/<repo>/releases/download/<tag>/<asset>`).
    GitHubRelease {
        /// `owner/repo`
        repo: String,
        /// Asset filename template (e.g. `app-{{version}}.tar.gz`).
        asset_template: String,
        /// Optional base URL override (defaults to `https://github.com`).
        base_url: Option<String>,
        /// Optional expected `sha256:<64-hex>` (or bare 64-hex) digest.
        expected_sha256: Option<String>,
        /// How long a missing asset (HTTP 404) is retried, in seconds; 0 fails
        /// at once. A `release: published` webhook can arrive before CI has
        /// uploaded the release's assets.
        asset_wait_secs: u64,
    },
}

/// One extra request header of an HTTPS fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchHeader {
    pub name: String,
    pub value: FetchHeaderValue,
}

/// Where a fetch header's value comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchHeaderValue {
    /// Literal text; Stage 1 placeholders (`{{version}}`, …) are substituted.
    Text(String),
    /// A stored secret, sent as is and never logged.
    Secret(SecretRef),
}

/// Most extra headers one fetch may set.
pub const MAX_FETCH_HEADERS: usize = 20;
/// Longest literal header value accepted.
pub const MAX_FETCH_HEADER_VALUE: usize = 2048;
/// Redirect hops followed before a fetch gives up.
const MAX_REDIRECTS: usize = 10;

/// Headers a fetch must not set: the HTTP client owns them (framing,
/// connection, host), or they would carry state no fetch should send.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "cookie",
    "proxy-authorization",
    "proxy-connection",
];

/// Checks a fetch header name: an HTTP token of at most 64 characters, not
/// one of the reserved ones. Case is ignored.
pub fn check_fetch_header_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        });
    if !valid {
        return Err(format!(
            "header name {name:?} is not a valid HTTP header name"
        ));
    }
    let lower = name.to_ascii_lowercase();
    if RESERVED_HEADERS.contains(&lower.as_str()) || lower.starts_with("proxy-") {
        return Err(format!("header {name:?} cannot be set on a fetch"));
    }
    Ok(())
}

/// Checks a literal fetch header value: printable, without line breaks, at
/// most [`MAX_FETCH_HEADER_VALUE`] bytes.
pub fn check_fetch_header_text(value: &str) -> Result<(), String> {
    if value.len() > MAX_FETCH_HEADER_VALUE {
        return Err(format!(
            "header value is longer than {MAX_FETCH_HEADER_VALUE} bytes"
        ));
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err("header value contains a line break or control character".into());
    }
    Ok(())
}

/// Builds the request headers of an HTTPS fetch: the bearer token and the
/// extra headers, with secrets resolved and marked sensitive.
fn request_headers(
    auth_token: Option<&SecretRef>,
    headers: &[FetchHeader],
    ctx: &TriggerContext,
    version: &str,
) -> Result<reqwest::header::HeaderMap, String> {
    use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
    let mut map = HeaderMap::new();
    if let Some(secret) = auth_token {
        let token = secret
            .resolve()
            .map_err(|e| format!("fetch access token: {e}"))?;
        let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            format!(
                "fetch access token: secret {:?} is not a valid header value",
                secret.name
            )
        })?;
        value.set_sensitive(true);
        map.insert(AUTHORIZATION, value);
    }
    if headers.len() > MAX_FETCH_HEADERS {
        return Err(format!("a fetch takes at most {MAX_FETCH_HEADERS} headers"));
    }
    for h in headers {
        check_fetch_header_name(&h.name)?;
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|_| format!("header name {:?} is not valid", h.name))?;
        let value = match &h.value {
            FetchHeaderValue::Text(template) => {
                let text = ctx.render_template(template, version);
                check_fetch_header_text(&text).map_err(|e| format!("header {}: {e}", h.name))?;
                HeaderValue::from_str(&text)
                    .map_err(|_| format!("header {}: value is not a valid header value", h.name))?
            }
            FetchHeaderValue::Secret(secret) => {
                let raw = secret
                    .resolve()
                    .map_err(|e| format!("header {}: {e}", h.name))?;
                let mut value = HeaderValue::from_str(raw).map_err(|_| {
                    format!(
                        "header {}: secret {:?} is not a valid header value",
                        h.name, secret.name
                    )
                })?;
                value.set_sensitive(true);
                value
            }
        };
        map.insert(name, value);
    }
    Ok(map)
}

/// GETs `url`, following up to [`MAX_REDIRECTS`] redirects itself so that
/// `headers` only go to the origin of `url`: a hop to another scheme, host or
/// port is requested without them. Every hop must pass [`validate_fetch_url`].
async fn get_following_redirects(
    client: &reqwest::Client,
    url: &str,
    headers: &reqwest::header::HeaderMap,
) -> Result<reqwest::Response, String> {
    let start = reqwest::Url::parse(url).map_err(|e| format!("invalid fetch URL {url:?}: {e}"))?;
    let origin = start.origin();
    let mut current = start;
    for _ in 0..=MAX_REDIRECTS {
        let mut req = client.get(current.clone());
        if current.origin() == origin {
            req = req.headers(headers.clone());
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("fetch request to {url:?} failed: {e}"))?;
        if !res.status().is_redirection() {
            return Ok(res);
        }
        let Some(location) = res
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Ok(res);
        };
        let next = current
            .join(location)
            .map_err(|e| format!("fetch from {url:?}: invalid redirect: {e}"))?;
        validate_fetch_url(next.as_str())
            .map_err(|e| format!("fetch from {url:?} redirected: {e}"))?;
        current = next;
    }
    Err(format!(
        "fetch from {url:?} redirected more than {MAX_REDIRECTS} times"
    ))
}

/// Upper bound for [`FetchSource::GitHubRelease::asset_wait_secs`].
pub const MAX_ASSET_WAIT_SECS: u64 = 1800;
/// First retry delay while waiting for a release asset; doubles up to [`ASSET_RETRY_MAX`].
const ASSET_RETRY_START: Duration = Duration::from_secs(1);
const ASSET_RETRY_MAX: Duration = Duration::from_secs(30);

/// Result of a verified Stage 2 archive fetch.
#[derive(Debug, Clone)]
pub struct FetchedArchive {
    pub files: Vec<ArtifactFile>,
    /// Computed `sha256:<hex>` digest of the downloaded payload.
    pub sha256: String,
}

/// Validates that `url` uses `https://` (or `http://127.0.0.1` / `http://localhost`
/// for local development and tests).
pub fn validate_fetch_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://127.0.0.1/")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://localhost/")
    {
        return Ok(());
    }
    Err(format!(
        "fetch URL {url:?} must use https:// (http:// is only allowed for localhost/127.0.0.1)"
    ))
}

/// Resolves the concrete URL and archive filename for `source` given `ctx` and `version`.
pub fn resolve_fetch_target(
    source: &FetchSource,
    ctx: &TriggerContext,
    version: &str,
) -> Result<(String, String, Option<String>), String> {
    match source {
        FetchSource::Https {
            url_template,
            expected_sha256,
            ..
        } => {
            let url = ctx.render_template(url_template, version);
            validate_fetch_url(&url)?;
            let raw_name = url
                .split('?')
                .next()
                .unwrap_or(&url)
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("artifact.bin");
            let filename = sanitize_rel_path(raw_name)?;
            Ok((url, filename, expected_sha256.clone()))
        }
        FetchSource::GitHubRelease {
            repo,
            asset_template,
            base_url,
            expected_sha256,
            ..
        } => {
            let clean_repo = TriggerContext::clean(Some(repo))
                .ok_or_else(|| format!("invalid GitHub repository {repo:?}"))?;
            let asset = ctx.render_template(asset_template, version);
            let filename = sanitize_rel_path(&asset)?;
            let tag = ctx.tag.as_deref().unwrap_or(version);
            let base = base_url
                .as_deref()
                .map(|b| b.trim_end_matches('/'))
                .filter(|b| !b.is_empty())
                .unwrap_or("https://github.com");
            let url = format!("{base}/{clean_repo}/releases/download/{tag}/{filename}");
            validate_fetch_url(&url)?;
            Ok((url, filename, expected_sha256.clone()))
        }
    }
}

/// Downloads the archive described by `source`, enforces [`MAX_FETCH_BYTES`],
/// computes its SHA-256 digest, and verifies `expected_sha256` if set.
pub async fn fetch_archive(
    source: &FetchSource,
    ctx: &TriggerContext,
    version: &str,
) -> Result<FetchedArchive, String> {
    let (url, filename, expected_sha256) = resolve_fetch_target(source, ctx, version)?;

    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent("deploymatic")
        // Redirects are followed by get_following_redirects, which keeps the
        // configured headers on the configured origin.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("cannot build fetch HTTP client: {e}"))?;

    let wait = match source {
        FetchSource::GitHubRelease {
            asset_wait_secs, ..
        } => Duration::from_secs((*asset_wait_secs).min(MAX_ASSET_WAIT_SECS)),
        FetchSource::Https { .. } => Duration::ZERO,
    };
    let headers = match source {
        FetchSource::Https {
            auth_token,
            headers,
            ..
        } => request_headers(auth_token.as_ref(), headers, ctx, version)?,
        FetchSource::GitHubRelease { .. } => reqwest::header::HeaderMap::new(),
    };
    let started = tokio::time::Instant::now();
    let mut delay = ASSET_RETRY_START;
    let mut res = loop {
        let res = get_following_redirects(&client, &url, &headers).await?;
        let status = res.status();
        if status.is_success() {
            break res;
        }
        let waited = started.elapsed();
        if status != reqwest::StatusCode::NOT_FOUND || waited >= wait {
            return Err(
                if status == reqwest::StatusCode::NOT_FOUND && !wait.is_zero() {
                    format!(
                        "fetch from {url:?} still returned HTTP {status} after waiting {}s for the release asset",
                        waited.as_secs()
                    )
                } else {
                    format!("fetch from {url:?} returned HTTP {status}")
                },
            );
        }
        let pause = delay.min(wait - waited);
        tracing::info!(%url, retry_in_ms = pause.as_millis() as u64, "release asset not there yet; waiting");
        tokio::time::sleep(pause).await;
        delay = (delay * 2).min(ASSET_RETRY_MAX);
    };

    let mut bytes = Vec::new();
    let mut hasher = Sha256::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| format!("fetch stream error from {url:?}: {e}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_FETCH_BYTES {
            return Err(format!(
                "fetched archive from {url:?} exceeded {MAX_FETCH_BYTES} bytes limit"
            ));
        }
        hasher.update(&chunk);
        bytes.extend_from_slice(&chunk);
    }

    let actual_hex = hex::encode(hasher.finalize());
    let actual_digest = format!("sha256:{actual_hex}");

    if let Some(expected_raw) = expected_sha256 {
        let expected_hex = expected_raw
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(expected_raw.trim())
            .to_ascii_lowercase();
        if expected_hex != actual_hex {
            return Err(format!(
                "fetched archive SHA-256 mismatch: expected sha256:{expected_hex}, got {actual_digest}"
            ));
        }
    }

    Ok(FetchedArchive {
        files: vec![ArtifactFile {
            path: filename,
            bytes,
        }],
        sha256: actual_digest,
    })
}
