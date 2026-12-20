//! HTTPS fetch with a stored access token and extra headers: sent to the
//! configured origin, never to another origin a redirect leads to.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use deploymatic_config::{SecretRef, SecretValue};
use deploymatic_targets::fetch::{FetchHeader, FetchHeaderValue, fetch_archive};
use deploymatic_targets::{FetchSource, TriggerContext};

type Seen = Arc<Mutex<Vec<Option<String>>>>;
type SeenHeaders = Arc<Mutex<Vec<HeaderMap>>>;

fn auth(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Serves `/a.tgz` (or redirects it to `redirect_to`), recording the
/// Authorization header of every request.
async fn server(redirect_to: Option<String>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/a.tgz",
        get(move |headers: HeaderMap| {
            log.lock().expect("lock").push(auth(&headers));
            let redirect_to = redirect_to.clone();
            async move {
                match redirect_to {
                    Some(to) => (StatusCode::FOUND, [(header::LOCATION, to)]).into_response(),
                    None => (StatusCode::OK, b"archive".to_vec()).into_response(),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), seen)
}

fn source(url: String, token: Option<&str>) -> FetchSource {
    FetchSource::Https {
        url_template: url,
        expected_sha256: None,
        auth_token: Some(SecretRef {
            name: "artifact-token".into(),
            value: token.map(SecretValue::new),
        }),
        headers: Vec::new(),
    }
}

fn ctx() -> TriggerContext {
    TriggerContext {
        kind: "manual".into(),
        tag: None,
        branch: None,
        sha: None,
        repo: None,
    }
}

#[tokio::test]
async fn token_reaches_the_origin_but_not_a_redirect_to_another_origin() {
    let (other, other_seen) = server(None).await;
    let (origin, origin_seen) = server(Some(format!("{other}/a.tgz"))).await;

    let fetched = fetch_archive(
        &source(format!("{origin}/a.tgz"), Some("tok-123")),
        &ctx(),
        "v1",
    )
    .await
    .expect("fetched through the redirect");
    assert_eq!(fetched.files[0].bytes, b"archive");
    assert_eq!(
        origin_seen.lock().expect("lock").as_slice(),
        [Some("Bearer tok-123".to_owned())]
    );
    assert_eq!(other_seen.lock().expect("lock").as_slice(), [None]);
}

#[tokio::test]
async fn a_missing_secret_fails_before_any_request() {
    let (origin, seen) = server(None).await;
    let err = fetch_archive(&source(format!("{origin}/a.tgz"), None), &ctx(), "v1")
        .await
        .expect_err("must fail");
    assert!(err.contains("\"artifact-token\" does not exist"), "{err}");
    assert!(seen.lock().expect("lock").is_empty());
}

/// Serves `/a.tgz` (or redirects it to `redirect_to`), recording every
/// request's headers.
async fn header_server(redirect_to: Option<String>) -> (String, SeenHeaders) {
    let seen: SeenHeaders = Arc::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/a.tgz",
        get(move |headers: HeaderMap| {
            log.lock().expect("lock").push(headers);
            let redirect_to = redirect_to.clone();
            async move {
                match redirect_to {
                    Some(to) => (StatusCode::FOUND, [(header::LOCATION, to)]).into_response(),
                    None => (StatusCode::OK, b"archive".to_vec()).into_response(),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), seen)
}

fn with_headers(url: String, headers: Vec<FetchHeader>) -> FetchSource {
    FetchSource::Https {
        url_template: url,
        expected_sha256: None,
        auth_token: None,
        headers,
    }
}

fn text(name: &str, value: &str) -> FetchHeader {
    FetchHeader {
        name: name.into(),
        value: FetchHeaderValue::Text(value.into()),
    }
}

fn secret(name: &str, secret: &str, value: Option<&str>) -> FetchHeader {
    FetchHeader {
        name: name.into(),
        value: FetchHeaderValue::Secret(SecretRef {
            name: secret.into(),
            value: value.map(SecretValue::new),
        }),
    }
}

fn get_header(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

#[tokio::test]
async fn headers_reach_the_origin_but_not_a_redirect_to_another_origin() {
    let (other, other_seen) = header_server(None).await;
    let (origin, origin_seen) = header_server(Some(format!("{other}/a.tgz"))).await;

    let fetched = fetch_archive(
        &with_headers(
            format!("{origin}/a.tgz"),
            vec![
                secret("PRIVATE-TOKEN", "gl-token", Some("glpat-xyz")),
                text("X-Release", "{{version}}"),
            ],
        ),
        &ctx(),
        "v1.2.3",
    )
    .await
    .expect("fetched through the redirect");
    assert_eq!(fetched.files[0].bytes, b"archive");

    let origin_seen = origin_seen.lock().expect("lock");
    assert_eq!(origin_seen.len(), 1);
    assert_eq!(
        get_header(&origin_seen[0], "private-token").as_deref(),
        Some("glpat-xyz")
    );
    assert_eq!(
        get_header(&origin_seen[0], "x-release").as_deref(),
        Some("v1.2.3")
    );

    let other_seen = other_seen.lock().expect("lock");
    assert_eq!(other_seen.len(), 1);
    assert_eq!(get_header(&other_seen[0], "private-token"), None);
    assert_eq!(get_header(&other_seen[0], "x-release"), None);
}

#[tokio::test]
async fn headers_follow_a_redirect_on_the_same_origin() {
    let (origin, seen) = header_server(Some("/a.tgz?step=2".into())).await;
    // The second request hits the same route, which redirects again: the
    // fetch gives up after its redirect limit, having sent the header each time.
    let err = fetch_archive(
        &with_headers(
            format!("{origin}/a.tgz"),
            vec![text("Accept", "application/octet-stream")],
        ),
        &ctx(),
        "v1",
    )
    .await
    .expect_err("endless redirect");
    assert!(err.contains("redirected more than"), "{err}");
    let seen = seen.lock().expect("lock");
    assert!(seen.len() > 1);
    assert!(
        seen.iter()
            .all(|h| get_header(h, "accept").as_deref() == Some("application/octet-stream"))
    );
}

#[tokio::test]
async fn a_missing_header_secret_or_reserved_header_fails_before_any_request() {
    let (origin, seen) = header_server(None).await;
    let err = fetch_archive(
        &with_headers(
            format!("{origin}/a.tgz"),
            vec![secret("X-Api-Key", "gone", None)],
        ),
        &ctx(),
        "v1",
    )
    .await
    .expect_err("must fail");
    assert!(err.contains("\"gone\" does not exist"), "{err}");

    for name in ["Host", "Cookie", "Proxy-Authorization", "Bad Header"] {
        let err = fetch_archive(
            &with_headers(format!("{origin}/a.tgz"), vec![text(name, "x")]),
            &ctx(),
            "v1",
        )
        .await
        .expect_err("must fail");
        assert!(err.contains(name), "{name}: {err}");
    }
    let err = fetch_archive(
        &with_headers(
            format!("{origin}/a.tgz"),
            vec![text("X-Bad", "a\r\nInjected: 1")],
        ),
        &ctx(),
        "v1",
    )
    .await
    .expect_err("must fail");
    assert!(err.contains("line break"), "{err}");
    assert!(seen.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_redirect_to_plain_http_elsewhere_is_refused() {
    let (origin, _seen) = header_server(Some("http://example.com/a.tgz".into())).await;
    let err = fetch_archive(
        &with_headers(format!("{origin}/a.tgz"), vec![text("Accept", "*/*")]),
        &ctx(),
        "v1",
    )
    .await
    .expect_err("must fail");
    assert!(err.contains("must use https://"), "{err}");
}
