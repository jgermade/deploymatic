//! GitHub Release fetches: several assets, and downloads through the REST API
//! with a GitHub App token that never leaves the API host.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use deploymatic_config::SecretValue;
use deploymatic_targets::fetch::{GitHubApiAuth, fetch_archive};
use deploymatic_targets::{FetchSource, TriggerContext};
use serde_json::json;

type Seen = Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>;

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

fn record(seen: &Seen, what: &str, headers: &HeaderMap) {
    let get = |h: header::HeaderName| {
        headers
            .get(h)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    seen.lock().expect("lock").push((
        what.to_owned(),
        get(header::AUTHORIZATION),
        get(header::ACCEPT),
    ));
}

fn ctx() -> TriggerContext {
    TriggerContext {
        kind: "github_release".into(),
        tag: Some("v1.2.3".into()),
        branch: None,
        sha: None,
        repo: Some("acme/site".into()),
    }
}

fn release(
    assets: &[&str],
    api: Option<GitHubApiAuth>,
    base_url: Option<String>,
    wait: u64,
) -> FetchSource {
    FetchSource::GitHubRelease {
        repo: "acme/site".into(),
        assets: assets.iter().map(|a| (*a).to_owned()).collect(),
        base_url,
        expected_sha256: None,
        asset_wait_secs: wait,
        api,
    }
}

/// A CDN on another origin, like GitHub's signed asset storage.
async fn cdn(seen: Seen) -> String {
    serve(Router::new().route(
        "/blob/{name}",
        get(move |Path(name): Path<String>, headers: HeaderMap| {
            record(&seen, &format!("cdn {name}"), &headers);
            async move { format!("bytes of {name}").into_bytes() }
        }),
    ))
    .await
}

/// The GitHub API: release `v1.2.3` lists `listed` after `missing_polls`
/// requests (before that, the release has no assets yet); each asset endpoint
/// redirects to `cdn`.
async fn api(seen: Seen, cdn: String, listed: Vec<&'static str>, missing_polls: usize) -> String {
    let base: Arc<Mutex<String>> = Arc::default();
    let polls = Arc::new(AtomicUsize::new(0));
    let (seen_a, seen_b, base_a) = (seen.clone(), seen, base.clone());
    let app = Router::new()
        .route(
            "/repos/acme/site/releases/tags/{tag}",
            get(move |Path(tag): Path<String>, headers: HeaderMap| {
                record(&seen_a, &format!("release {tag}"), &headers);
                let n = polls.fetch_add(1, Ordering::SeqCst);
                let base = base_a.lock().expect("lock").clone();
                let listed = listed.clone();
                async move {
                    if tag != "v1.2.3" {
                        return (StatusCode::NOT_FOUND, axum::Json(json!({}))).into_response();
                    }
                    let assets: Vec<_> = if n < missing_polls {
                        Vec::new()
                    } else {
                        listed
                            .iter()
                            .enumerate()
                            .map(|(i, name)| json!({ "name": name, "url": format!("{base}/repos/acme/site/releases/assets/{i}") }))
                            .collect()
                    };
                    axum::Json(json!({ "tag_name": tag, "assets": assets })).into_response()
                }
            }),
        )
        .route(
            "/repos/acme/site/releases/assets/{id}",
            get(move |Path(id): Path<usize>, headers: HeaderMap| {
                record(&seen_b, &format!("asset {id}"), &headers);
                let cdn = cdn.clone();
                async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, format!("{cdn}/blob/file{id}"))],
                    )
                }
            }),
        );
    let url = serve(app).await;
    *base.lock().expect("lock") = url.clone();
    url
}

fn auth(api_base: String) -> Option<GitHubApiAuth> {
    Some(GitHubApiAuth {
        api_base,
        token: SecretValue::new("ghs_app_token"),
    })
}

#[tokio::test]
async fn private_assets_download_through_the_api_and_the_token_stays_on_it() {
    let seen: Seen = Arc::default();
    let cdn_url = cdn(seen.clone()).await;
    let api_url = api(seen.clone(), cdn_url, vec!["docs.zip", "app-1.2.3.zip"], 0).await;

    let fetched = fetch_archive(
        &release(
            &["app-{{version_number}}.zip", "docs.zip"],
            auth(api_url),
            None,
            0,
        ),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect("fetched");
    let files: Vec<(&str, &[u8])> = fetched
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.bytes.as_slice()))
        .collect();
    assert_eq!(
        files,
        [
            ("app-1.2.3.zip", b"bytes of file1".as_slice()),
            ("docs.zip", b"bytes of file0".as_slice())
        ]
    );
    assert!(fetched.sha256.starts_with("sha256:"));

    let seen = seen.lock().expect("lock");
    let bearer = Some("Bearer ghs_app_token".to_owned());
    for (what, authz, accept) in seen.iter() {
        if what.starts_with("cdn") {
            assert_eq!(authz, &None, "{what} must not get the token");
        } else {
            assert_eq!(authz, &bearer, "{what}");
        }
        if what.starts_with("asset") {
            assert_eq!(accept.as_deref(), Some("application/octet-stream"));
        }
    }
    assert_eq!(seen.iter().filter(|s| s.0.starts_with("cdn")).count(), 2);
}

#[tokio::test]
async fn the_api_waits_for_assets_not_uploaded_yet() {
    let seen: Seen = Arc::default();
    let cdn_url = cdn(seen.clone()).await;
    let api_url = api(seen.clone(), cdn_url, vec!["site.zip"], 1).await;

    let fetched = fetch_archive(
        &release(&["site.zip"], auth(api_url.clone()), None, 10),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect("appears on the second poll");
    assert_eq!(fetched.files[0].bytes, b"bytes of file0");

    let err = fetch_archive(
        &release(&["other.zip"], auth(api_url), None, 0),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect_err("not in the release");
    assert!(err.contains("has no asset \"other.zip\""), "{err}");
}

#[tokio::test]
async fn an_asset_url_off_the_api_host_is_refused() {
    let seen: Seen = Arc::default();
    let elsewhere = cdn(seen.clone()).await;
    let app = Router::new().route(
        "/repos/acme/site/releases/tags/{tag}",
        get(move || {
            let elsewhere = elsewhere.clone();
            async move { axum::Json(json!({ "assets": [{ "name": "site.zip", "url": format!("{elsewhere}/blob/x") }] })) }
        }),
    );
    let api_url = serve(app).await;
    let err = fetch_archive(
        &release(&["site.zip"], auth(api_url), None, 0),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect_err("must refuse");
    assert!(err.contains("not on the API host"), "{err}");
    assert!(
        seen.lock().expect("lock").is_empty(),
        "the token went nowhere"
    );
}

#[tokio::test]
async fn several_public_assets_download_from_the_release_url() {
    let app = Router::new().route(
        "/acme/site/releases/download/v1.2.3/{name}",
        get(|Path(name): Path<String>| async move { format!("public {name}").into_bytes() }),
    );
    let base = serve(app).await;
    let fetched = fetch_archive(
        &release(
            &["site-{{version_number}}.tar.gz", "extra.zip"],
            None,
            Some(base),
            0,
        ),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect("fetched");
    assert_eq!(fetched.files.len(), 2);
    assert_eq!(fetched.files[0].path, "site-1.2.3.tar.gz");
    assert_eq!(fetched.files[1].bytes, b"public extra.zip");
}

#[tokio::test]
async fn asset_lists_are_checked_before_any_request() {
    let base = "http://127.0.0.1:9".to_owned();
    for (assets, want) in [
        (vec![], "at least one"),
        (vec!["a.zip", "a.zip"], "twice"),
        (vec!["../a.zip"], ".."),
        (vec!["dir/a.zip"], "must not contain"),
    ] {
        let err = fetch_archive(
            &release(&assets, None, Some(base.clone()), 0),
            &ctx(),
            "v1.2.3",
        )
        .await
        .expect_err("must fail");
        assert!(err.contains(want), "{assets:?}: {err}");
    }
    let mut src = release(&["a.zip", "b.zip"], None, Some(base), 0);
    if let FetchSource::GitHubRelease {
        expected_sha256, ..
    } = &mut src
    {
        *expected_sha256 = Some("sha256:00".into());
    }
    let err = fetch_archive(&src, &ctx(), "v1.2.3")
        .await
        .expect_err("must fail");
    assert!(err.contains("single release asset"), "{err}");
}
