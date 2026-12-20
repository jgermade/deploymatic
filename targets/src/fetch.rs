//! Stage 2 (`fetch`): download release archives over HTTPS or from GitHub
//! Releases using Stage 1 [`TriggerContext`] placeholders, with streaming size
//! caps and SHA-256 digest verification.

use std::time::Duration;

use deploymatic_config::{SecretRef, SecretValue};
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
    /// `{{version}}`, `{{version_number}}`, `{{tag}}`, `{{branch}}`, `{{sha}}`,
    /// `{{short_sha}}`, `{{repo}}`).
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
    /// Download GitHub Release assets: from
    /// `<base>/<repo>/releases/download/<tag>/<asset>`, or through the REST API
    /// with a GitHub App token when `api` is set (private repositories).
    GitHubRelease {
        /// `owner/repo`
        repo: String,
        /// Asset filename templates (e.g. `app-{{version_number}}.zip`); every
        /// one is downloaded, at most [`MAX_RELEASE_ASSETS`].
        assets: Vec<String>,
        /// Optional base URL override (defaults to `https://github.com`).
        base_url: Option<String>,
        /// Optional expected `sha256:<64-hex>` (or bare 64-hex) digest.
        expected_sha256: Option<String>,
        /// How long a missing asset (HTTP 404) is retried, in seconds; 0 fails
        /// at once. A `release: published` webhook can arrive before CI has
        /// uploaded the release's assets.
        asset_wait_secs: u64,
        /// Set by the server for the run, not stored: a token of the GitHub App
        /// installed on the repository's owner.
        api: Option<GitHubApiAuth>,
    },
}

/// A short-lived GitHub App installation token and the REST API it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubApiAuth {
    /// e.g. `https://api.github.com`
    pub api_base: String,
    pub token: SecretValue,
}

/// Most assets one GitHub Release fetch downloads.
pub const MAX_RELEASE_ASSETS: usize = 10;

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

/// Resolves the concrete URL and archive filename of an HTTPS fetch.
fn resolve_https_target(
    url_template: &str,
    ctx: &TriggerContext,
    version: &str,
) -> Result<(String, String), String> {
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
    Ok((url, filename))
}

/// The asset file names of a GitHub Release fetch, rendered and checked: at
/// least one, at most [`MAX_RELEASE_ASSETS`], each a plain file name, no two
/// alike.
pub fn release_asset_names(
    assets: &[String],
    ctx: &TriggerContext,
    version: &str,
) -> Result<Vec<String>, String> {
    if assets.is_empty() {
        return Err("a GitHub Release fetch needs at least one asset name".into());
    }
    if assets.len() > MAX_RELEASE_ASSETS {
        return Err(format!(
            "a GitHub Release fetch takes at most {MAX_RELEASE_ASSETS} assets"
        ));
    }
    let mut names: Vec<String> = Vec::with_capacity(assets.len());
    for template in assets {
        let name = sanitize_rel_path(&ctx.render_template(template, version))?;
        if name.contains('/') {
            return Err(format!("release asset name {name:?} must not contain '/'"));
        }
        if names.contains(&name) {
            return Err(format!("release asset {name:?} is listed twice"));
        }
        names.push(name);
    }
    Ok(names)
}

/// What one download attempt found.
enum Attempt {
    Found(reqwest::Response),
    /// Not there (yet): the release or asset returned 404 or is not listed.
    Missing(String),
}

/// GETs `url` (see [`get_following_redirects`]): success is `Found`, 404 is
/// `Missing`, any other status an error.
async fn attempt_get(
    client: &reqwest::Client,
    url: &str,
    headers: &reqwest::header::HeaderMap,
) -> Result<Attempt, String> {
    let res = get_following_redirects(client, url, headers).await?;
    let status = res.status();
    if status.is_success() {
        Ok(Attempt::Found(res))
    } else if status == reqwest::StatusCode::NOT_FOUND {
        Ok(Attempt::Missing(format!("{url:?} returned HTTP {status}")))
    } else {
        Err(format!("fetch from {url:?} returned HTTP {status}"))
    }
}

/// Retries `attempt` while it reports `Missing`, backing off, until `deadline`.
async fn until_found<F, Fut, T>(
    deadline: tokio::time::Instant,
    waits: bool,
    mut attempt: F,
) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Result<T, String>, String>>,
{
    let mut delay = ASSET_RETRY_START;
    loop {
        let missing = match attempt().await? {
            Ok(found) => return Ok(found),
            Err(missing) => missing,
        };
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(if waits {
                format!("fetch: {missing}, still missing after waiting for the release asset")
            } else {
                format!("fetch: {missing}")
            });
        }
        let pause = delay.min(deadline - now);
        tracing::info!(%missing, retry_in_ms = pause.as_millis() as u64, "release asset not there yet; waiting");
        tokio::time::sleep(pause).await;
        delay = (delay * 2).min(ASSET_RETRY_MAX);
    }
}

/// Reads a response body, failing once the total read by this fetch would pass
/// [`MAX_FETCH_BYTES`]. Returns the bytes and their SHA-256 hex digest.
async fn read_body(
    mut res: reqwest::Response,
    what: &str,
    used: &mut usize,
) -> Result<(Vec<u8>, String), String> {
    let mut bytes = Vec::new();
    let mut hasher = Sha256::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| format!("fetch stream error from {what}: {e}"))?
    {
        if used.saturating_add(chunk.len()) > MAX_FETCH_BYTES {
            return Err(format!(
                "fetched files from {what} exceeded the {MAX_FETCH_BYTES} bytes limit"
            ));
        }
        *used += chunk.len();
        hasher.update(&chunk);
        bytes.extend_from_slice(&chunk);
    }
    Ok((bytes, hex::encode(hasher.finalize())))
}

/// The API URL of each named asset of the release `tag`, or `Missing` while
/// the release or one of the assets is not there.
async fn release_asset_urls(
    client: &reqwest::Client,
    api: &GitHubApiAuth,
    repo: &str,
    tag: &str,
    names: &[String],
) -> Result<Result<Vec<String>, String>, String> {
    use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
    let base = api.api_base.trim_end_matches('/');
    validate_fetch_url(&format!("{base}/"))?;
    let mut url = reqwest::Url::parse(base).map_err(|e| format!("invalid GitHub API URL: {e}"))?;
    {
        let (owner, name) = repo
            .split_once('/')
            .ok_or_else(|| format!("invalid GitHub repository {repo:?}"))?;
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| "invalid GitHub API URL".to_owned())?;
        segments.pop_if_empty();
        segments.extend(["repos", owner, name, "releases", "tags", tag]);
    }
    let mut headers = HeaderMap::new();
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", api.token.expose()))
        .map_err(|_| "the GitHub App token is not a valid header value".to_owned())?;
    auth.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth);
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    headers.insert(
        "x-github-api-version",
        HeaderValue::from_static("2022-11-28"),
    );
    let res = match attempt_get(client, url.as_str(), &headers).await? {
        Attempt::Found(res) => res,
        Attempt::Missing(_) => return Ok(Err(format!("release {tag:?} of {repo} not found"))),
    };
    let mut used = 0usize;
    let (body, _) = read_body(res, "the GitHub releases API", &mut used).await?;
    let release: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
    let listed = release
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let api_origin = url.origin();
    let mut urls = Vec::with_capacity(names.len());
    for name in names {
        let Some(asset_url) = listed
            .iter()
            .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(name))
            .and_then(|a| a.get("url"))
            .and_then(serde_json::Value::as_str)
        else {
            return Ok(Err(format!(
                "release {tag:?} of {repo} has no asset {name:?}"
            )));
        };
        // The token goes with the request: only to the API it was issued for.
        let parsed = reqwest::Url::parse(asset_url)
            .map_err(|e| format!("invalid GitHub asset URL {asset_url:?}: {e}"))?;
        if parsed.origin() != api_origin {
            return Err(format!(
                "GitHub asset URL {asset_url:?} is not on the API host"
            ));
        }
        urls.push(asset_url.to_owned());
    }
    Ok(Ok(urls))
}

/// Checks `expected` (`sha256:<hex>` or bare hex) against the computed hex digest.
fn check_sha256(expected: Option<&String>, actual_hex: &str) -> Result<(), String> {
    let Some(expected_raw) = expected else {
        return Ok(());
    };
    let expected_hex = expected_raw
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_raw.trim())
        .to_ascii_lowercase();
    if expected_hex != actual_hex {
        return Err(format!(
            "fetched archive SHA-256 mismatch: expected sha256:{expected_hex}, got sha256:{actual_hex}"
        ));
    }
    Ok(())
}

/// Downloads what `source` describes, enforces [`MAX_FETCH_BYTES`] over all of
/// it, computes SHA-256 digests, and verifies `expected_sha256` if set (a
/// GitHub Release fetch takes it only with a single asset).
///
/// `FetchedArchive::sha256` is the file's digest; with several release assets
/// it is the SHA-256 of their `"<name> sha256:<hex>\n"` lines, in order.
pub async fn fetch_archive(
    source: &FetchSource,
    ctx: &TriggerContext,
    version: &str,
) -> Result<FetchedArchive, String> {
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent("deploymatic")
        // Redirects are followed by get_following_redirects, which keeps the
        // configured headers on the configured origin.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("cannot build fetch HTTP client: {e}"))?;
    let mut used = 0usize;

    match source {
        FetchSource::Https {
            url_template,
            expected_sha256,
            auth_token,
            headers,
        } => {
            let (url, filename) = resolve_https_target(url_template, ctx, version)?;
            let headers = request_headers(auth_token.as_ref(), headers, ctx, version)?;
            let res = match attempt_get(&client, &url, &headers).await? {
                Attempt::Found(res) => res,
                Attempt::Missing(m) => return Err(format!("fetch: {m}")),
            };
            let (bytes, hex) = read_body(res, &format!("{url:?}"), &mut used).await?;
            check_sha256(expected_sha256.as_ref(), &hex)?;
            Ok(FetchedArchive {
                files: vec![ArtifactFile {
                    path: filename,
                    bytes,
                }],
                sha256: format!("sha256:{hex}"),
            })
        }
        FetchSource::GitHubRelease {
            repo,
            assets,
            base_url,
            expected_sha256,
            asset_wait_secs,
            api,
        } => {
            let clean_repo = TriggerContext::clean(Some(repo))
                .filter(|r| r.matches('/').count() == 1)
                .ok_or_else(|| format!("invalid GitHub repository {repo:?}"))?;
            let names = release_asset_names(assets, ctx, version)?;
            if expected_sha256.is_some() && names.len() > 1 {
                return Err("a SHA-256 checksum only applies to a single release asset".into());
            }
            let tag = ctx.tag.as_deref().unwrap_or(version);
            let wait = Duration::from_secs((*asset_wait_secs).min(MAX_ASSET_WAIT_SECS));
            let deadline = tokio::time::Instant::now() + wait;
            let waits = !wait.is_zero();

            // Per asset: the URL to GET and the headers it takes.
            let downloads: Vec<(String, reqwest::header::HeaderMap)> = match api {
                Some(api) => {
                    let urls = until_found(deadline, waits, || {
                        release_asset_urls(&client, api, &clean_repo, tag, &names)
                    })
                    .await?;
                    let mut headers = reqwest::header::HeaderMap::new();
                    let mut auth = reqwest::header::HeaderValue::from_str(&format!(
                        "Bearer {}",
                        api.token.expose()
                    ))
                    .map_err(|_| "the GitHub App token is not a valid header value".to_owned())?;
                    auth.set_sensitive(true);
                    headers.insert(reqwest::header::AUTHORIZATION, auth);
                    headers.insert(
                        reqwest::header::ACCEPT,
                        reqwest::header::HeaderValue::from_static("application/octet-stream"),
                    );
                    urls.into_iter().map(|u| (u, headers.clone())).collect()
                }
                None => {
                    let base = base_url
                        .as_deref()
                        .map(|b| b.trim_end_matches('/'))
                        .filter(|b| !b.is_empty())
                        .unwrap_or("https://github.com");
                    let mut out = Vec::with_capacity(names.len());
                    for name in &names {
                        let url = format!("{base}/{clean_repo}/releases/download/{tag}/{name}");
                        validate_fetch_url(&url)?;
                        out.push((url, reqwest::header::HeaderMap::new()));
                    }
                    out
                }
            };

            let mut files = Vec::with_capacity(names.len());
            let mut lines = String::new();
            let mut single_hex = String::new();
            for ((url, headers), name) in downloads.iter().zip(&names) {
                let res = until_found(deadline, waits, || async {
                    Ok(match attempt_get(&client, url, headers).await? {
                        Attempt::Found(res) => Ok(res),
                        Attempt::Missing(m) => Err(m),
                    })
                })
                .await?;
                let (bytes, hex) =
                    read_body(res, &format!("release asset {name:?}"), &mut used).await?;
                lines.push_str(&format!("{name} sha256:{hex}\n"));
                single_hex.clone_from(&hex);
                files.push(ArtifactFile {
                    path: name.clone(),
                    bytes,
                });
            }
            check_sha256(expected_sha256.as_ref(), &single_hex)?;
            let sha256 = if files.len() == 1 {
                format!("sha256:{single_hex}")
            } else {
                format!("sha256:{}", hex::encode(Sha256::digest(lines.as_bytes())))
            };
            Ok(FetchedArchive { files, sha256 })
        }
    }
}
