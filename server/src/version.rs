//! Running version and the "update available" check.
//!
//! The check only reads public information: it asks GitHub where
//! `releases/latest` redirects to and takes the tag from that `Location`
//! header (no API call, so no rate limit and no token). Nothing is downloaded
//! or installed; the admin panel only tells owners that a newer release exists.
//!
//! Set `DEPLOYMATIC_UPDATE_CHECK=off` to disable it (air-gapped installs).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::{App, Backends};

/// Version of this binary, from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where GitHub redirects to the latest release's tag page.
pub const LATEST_RELEASE_URL: &str = "https://github.com/jgermade/deploymatic/releases/latest";

/// Release notes for a tag.
const RELEASE_TAG_URL: &str = "https://github.com/jgermade/deploymatic/releases/tag/";

/// Environment variable that disables the check (`off`, `false`, `0` or `no`).
pub const UPDATE_CHECK_ENV: &str = "DEPLOYMATIC_UPDATE_CHECK";

const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const USER_AGENT: &str = concat!("deploymatic/", env!("CARGO_PKG_VERSION"));

/// A release version `MAJOR.MINOR.PATCH`. Pre-release tags are not offered as updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    /// Parses `1.2.3` or `v1.2.3`. Anything else (pre-releases, build metadata,
    /// leading zeros, signs, more or fewer parts) is rejected.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let mut parts = text.split('.');
        let major = parse_part(parts.next()?)?;
        let minor = parse_part(parts.next()?)?;
        let patch = parse_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    /// The version this binary was built as.
    pub fn current() -> Self {
        Self::parse(VERSION).unwrap_or(Self {
            major: 0,
            minor: 0,
            patch: 0,
        })
    }
}

fn parse_part(part: &str) -> Option<u64> {
    if part.is_empty()
        || part.len() > 9
        || !part.bytes().all(|b| b.is_ascii_digit())
        || (part.len() > 1 && part.starts_with('0'))
    {
        return None;
    }
    part.parse().ok()
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Takes the release tag from the `Location` of the `releases/latest` redirect,
/// e.g. `https://github.com/owner/repo/releases/tag/v1.2.3`.
pub fn tag_from_location(location: &str) -> Option<Version> {
    let path = location.split(['?', '#']).next()?;
    let (rest, tag) = path.trim_end_matches('/').rsplit_once('/')?;
    if !rest.ends_with("/releases/tag") {
        return None;
    }
    Version::parse(tag)
}

/// What the admin panel shows about versions.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VersionInfo {
    /// Version of the running binary.
    pub current: String,
    /// Latest published release, once a check has succeeded.
    pub latest: Option<String>,
    /// True when `latest` is newer than `current`.
    pub update_available: bool,
    /// Release notes of `latest`.
    pub release_url: Option<String>,
    /// Unix time of the last successful check.
    pub checked_at: Option<u64>,
    /// False when the check is disabled with `DEPLOYMATIC_UPDATE_CHECK=off`.
    pub check_enabled: bool,
}

/// Result of the background check, kept in memory.
#[derive(Debug, Clone, Default)]
pub struct UpdateStatus {
    pub latest: Option<Version>,
    pub checked_at: Option<u64>,
    pub check_enabled: bool,
}

impl UpdateStatus {
    /// The latest release, when it is newer than this binary.
    pub fn available(&self) -> Option<Version> {
        self.latest.filter(|latest| *latest > Version::current())
    }

    pub fn info(&self) -> VersionInfo {
        let current = Version::current();
        let update_available = self.available().is_some();
        VersionInfo {
            current: current.to_string(),
            latest: self.latest.map(|v| v.to_string()),
            update_available,
            release_url: self.latest.map(|v| format!("{RELEASE_TAG_URL}v{v}")),
            checked_at: self.checked_at,
            check_enabled: self.check_enabled,
        }
    }
}

/// True unless `DEPLOYMATIC_UPDATE_CHECK` is `off`, `false`, `0` or `no`.
pub fn check_enabled_from_env() -> bool {
    match std::env::var(UPDATE_CHECK_ENV) {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "off" | "false" | "0" | "no"
        ),
        Err(_) => true,
    }
}

/// Builds the client for the check: no redirects followed, short timeout.
pub fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("cannot build update-check HTTP client: {e}"))
}

/// Asks `url` (normally [`LATEST_RELEASE_URL`]) where it redirects and returns
/// the release version in that location.
pub async fn fetch_latest(client: &reqwest::Client, url: &str) -> Result<Version, String> {
    let res = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("update check failed: {e}"))?;
    if !res.status().is_redirection() {
        return Err(format!(
            "update check failed: expected a redirect, got {}",
            res.status()
        ));
    }
    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or("update check failed: redirect without a usable Location")?;
    tag_from_location(location)
        .ok_or_else(|| "update check failed: the latest release tag is not vX.Y.Z".to_string())
}

/// Checks for a newer release now and then every 12 hours (every hour after a
/// failure). Does nothing when the check is disabled.
pub fn spawn_update_checker<B: Backends>(app: Arc<App<B>>) {
    if !check_enabled_from_env() {
        tracing::info!("update check disabled ({UPDATE_CHECK_ENV}=off)");
        return;
    }
    let client = match http_client() {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!(error = %e, "update check disabled");
            return;
        }
    };
    tokio::spawn(async move {
        loop {
            let wait = match fetch_latest(&client, LATEST_RELEASE_URL).await {
                Ok(latest) => {
                    if latest > Version::current() {
                        tracing::info!(current = VERSION, latest = %latest, "a newer deploymatic release is available");
                    }
                    app.set_latest_release(latest, crate::now());
                    CHECK_INTERVAL
                }
                Err(e) => {
                    tracing::debug!(error = %e, "update check failed; retrying later");
                    RETRY_INTERVAL
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(major: u64, minor: u64, patch: u64) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    #[test]
    fn parses_plain_and_prefixed_versions() {
        assert_eq!(Version::parse("1.2.3"), Some(v(1, 2, 3)));
        assert_eq!(Version::parse("v0.2.10"), Some(v(0, 2, 10)));
        assert!(
            Version::parse(VERSION).is_some(),
            "Cargo version must parse"
        );
    }

    #[test]
    fn rejects_anything_that_is_not_a_plain_release() {
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc.1",
            "1.2.3+build",
            "01.2.3",
            "1.02.3",
            "-1.2.3",
            "+1.2.3",
            "1.2.x",
            " 1.2.3",
            "1.2.3 ",
            "vv1.2.3",
            "1234567890.0.0",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?} must be rejected");
        }
    }

    #[test]
    fn orders_numerically_not_lexically() {
        assert!(v(0, 2, 10) > v(0, 2, 9));
        assert!(v(0, 10, 0) > v(0, 9, 99));
        assert!(v(1, 0, 0) > v(0, 99, 99));
        assert_eq!(v(1, 2, 3), v(1, 2, 3));
    }

    #[test]
    fn reads_tag_from_release_redirect() {
        assert_eq!(
            tag_from_location("https://github.com/jgermade/deploymatic/releases/tag/v0.2.3"),
            Some(v(0, 2, 3))
        );
        assert_eq!(
            tag_from_location("/jgermade/deploymatic/releases/tag/v1.0.0/?x=1"),
            Some(v(1, 0, 0))
        );
        for bad in [
            "https://github.com/jgermade/deploymatic/releases",
            "https://github.com/jgermade/deploymatic/releases/tag/latest",
            "https://github.com/jgermade/deploymatic/releases/tag/v1.0.0-rc.1",
            "https://github.com/jgermade/deploymatic/tree/v1.0.0",
            "v1.0.0",
        ] {
            assert_eq!(tag_from_location(bad), None, "{bad:?} must be rejected");
        }
    }

    #[test]
    fn info_reports_update_only_for_newer_releases() {
        let current = Version::current();
        let newer = Version {
            major: current.major + 1,
            ..current
        };

        let unknown = UpdateStatus {
            check_enabled: true,
            ..UpdateStatus::default()
        }
        .info();
        assert_eq!(unknown.current, VERSION);
        assert_eq!(unknown.latest, None);
        assert!(!unknown.update_available);
        assert_eq!(unknown.release_url, None);

        let same = UpdateStatus {
            latest: Some(current),
            checked_at: Some(10),
            check_enabled: true,
        }
        .info();
        assert!(!same.update_available);

        let available = UpdateStatus {
            latest: Some(newer),
            checked_at: Some(10),
            check_enabled: true,
        }
        .info();
        assert!(available.update_available);
        assert_eq!(
            available.latest.as_deref(),
            Some(newer.to_string().as_str())
        );
        assert_eq!(
            available.release_url,
            Some(format!("{RELEASE_TAG_URL}v{newer}"))
        );
        assert_eq!(available.checked_at, Some(10));
    }
}
