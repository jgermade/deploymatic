//! Update check against a local stand-in for GitHub's `releases/latest` redirect.

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header::LOCATION};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use deploymatic::version::{Version, fetch_latest, http_client};

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

fn redirect(location: &'static str) -> Response {
    let mut res = StatusCode::FOUND.into_response();
    res.headers_mut()
        .insert(LOCATION, HeaderValue::from_static(location));
    res
}

#[tokio::test]
async fn reads_the_latest_tag_from_the_redirect_without_following_it() {
    let base = serve(
        Router::new()
            .route(
                "/releases/latest",
                get(|| async {
                    redirect("https://github.com/jgermade/deploymatic/releases/tag/v3.4.5")
                }),
            )
            .route(
                "/prerelease",
                get(|| async {
                    redirect("https://github.com/jgermade/deploymatic/releases/tag/v3.4.5-rc.1")
                }),
            )
            .route(
                "/elsewhere",
                get(|| async { redirect("https://example.com/download/v9.9.9") }),
            )
            .route("/no-redirect", get(|| async { "v9.9.9" }))
            .route(
                "/no-location",
                get(|| async { StatusCode::FOUND.into_response() }),
            ),
    )
    .await;
    let client = http_client().expect("client");

    let latest = fetch_latest(&client, &format!("{base}/releases/latest"))
        .await
        .expect("latest");
    assert_eq!(
        latest,
        Version {
            major: 3,
            minor: 4,
            patch: 5
        }
    );

    for path in ["/prerelease", "/elsewhere", "/no-redirect", "/no-location"] {
        let err = fetch_latest(&client, &format!("{base}{path}"))
            .await
            .expect_err(path);
        assert!(err.starts_with("update check failed"), "{path}: {err}");
    }
}
