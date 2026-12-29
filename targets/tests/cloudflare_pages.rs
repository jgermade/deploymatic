//! Direct uploads to Cloudflare Pages against a fake API.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use deploymatic_config::Target;
use deploymatic_targets::cloudflare_pages::{DeployReport, Pace, Project, deploy};
use deploymatic_targets::s3::{ArtifactFile, ArtifactSource};
use deploymatic_targets::{Job, Runner, TargetRunner, Tools, TriggerContext};
use serde_json::{Value, json};

const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
const TOKEN: &str = "cf-api-token";

#[derive(Default)]
struct Cloud {
    /// Files stored, key → (content type, base64).
    stored: BTreeMap<String, (String, String)>,
    /// Bodies of the deployments created.
    deployments: Vec<String>,
    tokens_issued: usize,
    upserts: usize,
    /// Upload tokens that no longer work.
    expired: HashSet<String>,
    /// Answers left to fail with a 503, by call.
    failures: BTreeMap<&'static str, usize>,
    /// Status checks left before the deployment is live, and how it ends.
    checks_left: usize,
    ends_with: Option<&'static str>,
}

type Shared = Arc<Mutex<Cloud>>;

fn ok(result: Value) -> Response {
    Json(json!({ "success": true, "errors": [], "messages": [], "result": result })).into_response()
}

fn error(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        Json(json!({ "success": false, "errors": [{ "code": code, "message": message }], "result": null })),
    )
        .into_response()
}

fn bearer(headers: &HeaderMap) -> String {
    headers["authorization"]
        .to_str()
        .expect("ascii")
        .trim_start_matches("Bearer ")
        .to_owned()
}

fn flaky(cloud: &mut Cloud, call: &'static str) -> bool {
    match cloud.failures.get_mut(call) {
        Some(left) if *left > 0 => {
            *left -= 1;
            true
        }
        _ => false,
    }
}

async fn upload_token(State(cloud): State<Shared>, headers: HeaderMap) -> Response {
    if bearer(&headers) != TOKEN {
        return error(StatusCode::FORBIDDEN, 10000, "Authentication error");
    }
    let mut cloud = cloud.lock().expect("lock");
    cloud.tokens_issued += 1;
    ok(json!({ "jwt": format!("jwt-{}", cloud.tokens_issued) }))
}

async fn assets(
    State(cloud): State<Shared>,
    Path(call): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let mut cloud = cloud.lock().expect("lock");
    let jwt = bearer(&headers);
    if !jwt.starts_with("jwt-") || cloud.expired.contains(&jwt) {
        return error(StatusCode::UNAUTHORIZED, 8_000_013, "Authorization failed");
    }
    match call.as_str() {
        "check-missing" => {
            let missing: Vec<Value> = body["hashes"]
                .as_array()
                .expect("hashes")
                .iter()
                .filter(|h| !cloud.stored.contains_key(h.as_str().expect("hash")))
                .cloned()
                .collect();
            ok(json!(missing))
        }
        "upload" => {
            if flaky(&mut cloud, "upload") {
                return (StatusCode::SERVICE_UNAVAILABLE, "upstream error").into_response();
            }
            for file in body.as_array().expect("files") {
                assert_eq!(file["base64"], true);
                let text = |v: &Value| v.as_str().expect("text").to_owned();
                cloud.stored.insert(
                    text(&file["key"]),
                    (text(&file["metadata"]["contentType"]), text(&file["value"])),
                );
            }
            ok(Value::Null)
        }
        "upsert-hashes" => {
            if flaky(&mut cloud, "upsert") {
                return error(StatusCode::BAD_REQUEST, 1, "no");
            }
            cloud.upserts += 1;
            ok(Value::Null)
        }
        other => panic!("unexpected call {other}"),
    }
}

fn stage(name: &str, status: &str) -> Value {
    json!({ "id": "dep-1", "url": "https://abc.my-site.pages.dev", "latest_stage": { "name": name, "status": status } })
}

async fn create(State(cloud): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    assert_eq!(bearer(&headers), TOKEN);
    let content_type = headers["content-type"].to_str().expect("ascii").to_owned();
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .expect("multipart");
    let body = String::from_utf8(body.to_vec()).expect("utf-8");
    assert!(body.starts_with(&format!("--{boundary}\r\n")));
    assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    cloud.lock().expect("lock").deployments.push(body);
    ok(stage("queued", "active"))
}

async fn status(State(cloud): State<Shared>) -> Response {
    let mut cloud = cloud.lock().expect("lock");
    if cloud.checks_left > 0 {
        cloud.checks_left -= 1;
        return ok(stage("deploy", "active"));
    }
    ok(stage("deploy", cloud.ends_with.unwrap_or("success")))
}

async fn fake_api(cloud: Cloud) -> (String, Shared) {
    let shared = Arc::new(Mutex::new(cloud));
    let project = format!("/accounts/{ACCOUNT}/pages/projects/my-site");
    let app = Router::new()
        .route(&format!("{project}/upload-token"), get(upload_token))
        .route("/pages/assets/{call}", post(assets))
        .route(&format!("{project}/deployments"), post(create))
        .route(&format!("{project}/deployments/dep-1"), get(status))
        .layer(DefaultBodyLimit::disable())
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    (base, shared)
}

fn job() -> Job {
    Job {
        deploy_id: 9,
        project: "website".into(),
        environment: "production".into(),
        version: "v1.4.0".into(),
        image: "ghcr.io/owner/website".into(),
        digest: format!("sha256:{}", "b".repeat(64)),
        trigger: TriggerContext {
            sha: Some("deadbeef1234567".into()),
            ..TriggerContext::default()
        },
        transforms: Vec::new(),
        ssh_identity_file: None,
        fetch: None,
        registries: Default::default(),
        log: Default::default(),
    }
}

fn file(path: &str, content: &str) -> ArtifactFile {
    ArtifactFile {
        path: path.into(),
        bytes: content.as_bytes().to_vec(),
    }
}

fn site() -> Vec<ArtifactFile> {
    vec![
        file("index.html", "<h1>hi</h1>"),
        file("assets/app.js", "go()"),
        file("assets/copy.js", "go()"),
        file("_headers", "/*\n  X-Frame-Options: DENY\n"),
        file("_redirects", "/old /new 301\n"),
    ]
}

fn target(branch: Option<&str>) -> Project<'_> {
    Project {
        account_id: ACCOUNT,
        project: "my-site",
        branch,
        api_token: TOKEN,
    }
}

async fn run(
    base: &str,
    project: Project<'_>,
    files: &[ArtifactFile],
) -> Result<DeployReport, String> {
    let pace = Pace {
        retry: Duration::from_millis(1),
        poll: Duration::from_millis(1),
    };
    deploy(base, project, files, &job(), Duration::from_secs(10), pace).await
}

/// The value of a multipart field.
fn field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let start = body.find(&format!("form-data; name=\"{name}\""))?;
    let rest = &body[start..];
    let value = &rest[rest.find("\r\n\r\n")? + 4..];
    Some(&value[..value.find("\r\n--deploymatic-")?])
}

#[tokio::test]
async fn publishes_the_site_and_waits_until_it_is_live() {
    let (base, cloud) = fake_api(Cloud {
        checks_left: 2,
        ..Cloud::default()
    })
    .await;
    let report = run(&base, target(None), &site()).await.expect("deploy");
    assert_eq!(
        report,
        DeployReport {
            deployment_id: "dep-1".into(),
            url: Some("https://abc.my-site.pages.dev".into()),
            files: 3,
            uploaded: 2, // the two equal scripts are stored once
        }
    );

    let cloud = cloud.lock().expect("lock");
    assert_eq!(cloud.checks_left, 0);
    assert_eq!(cloud.upserts, 1);
    let body = &cloud.deployments[0];
    let manifest: BTreeMap<String, String> =
        serde_json::from_str(field(body, "manifest").expect("manifest")).expect("json");
    assert_eq!(
        manifest.keys().collect::<Vec<_>>(),
        ["/assets/app.js", "/assets/copy.js", "/index.html"]
    );
    let index = &cloud.stored[&manifest["/index.html"]];
    assert_eq!(index, &("text/html".into(), "PGgxPmhpPC9oMT4=".into()));
    assert_eq!(
        field(body, "_headers"),
        Some("/*\n  X-Frame-Options: DENY\n")
    );
    assert_eq!(field(body, "_redirects"), Some("/old /new 301\n"));
    assert_eq!(field(body, "commit_hash"), Some("deadbeef1234567"));
    assert_eq!(
        field(body, "commit_message"),
        Some("v1.4.0 (DeployMatic #9)")
    );
    assert_eq!(field(body, "branch"), None, "unset means production");
}

#[tokio::test]
async fn a_second_deploy_uploads_only_what_changed() {
    let (base, cloud) = fake_api(Cloud::default()).await;
    run(&base, target(None), &site()).await.expect("first");
    let mut files = site();
    files[0] = file("index.html", "<h1>new</h1>");
    let report = run(&base, target(Some("preview")), &files)
        .await
        .expect("second");
    assert_eq!((report.files, report.uploaded), (3, 1));
    let cloud = cloud.lock().expect("lock");
    assert_eq!(field(&cloud.deployments[1], "branch"), Some("preview"));
}

#[tokio::test]
async fn retries_errors_and_renews_an_expired_upload_token() {
    let (base, cloud) = fake_api(Cloud {
        expired: HashSet::from(["jwt-1".to_owned()]),
        failures: BTreeMap::from([("upload", 2), ("upsert", 1)]),
        ..Cloud::default()
    })
    .await;
    // The failed cache refresh at the end does not fail the deploy either.
    run(&base, target(None), &site()).await.expect("deploy");
    let cloud = cloud.lock().expect("lock");
    assert_eq!(cloud.tokens_issued, 2);
    assert_eq!(cloud.upserts, 0);
    assert_eq!(cloud.deployments.len(), 1);
}

#[tokio::test]
async fn failures_are_reported_without_the_token() {
    let (base, _) = fake_api(Cloud::default()).await;
    let wrong = Project {
        api_token: "very-secret-value",
        ..target(None)
    };
    let e = run(&base, wrong, &site()).await.expect_err("bad token");
    assert!(e.contains("HTTP 403: Authentication error"), "{e}");
    assert!(!e.contains("very-secret-value"), "{e}");

    let (base, cloud) = fake_api(Cloud {
        ends_with: Some("failure"),
        ..Cloud::default()
    })
    .await;
    let e = run(&base, target(None), &site()).await.expect_err("failed");
    assert!(e.contains("failure in stage \"deploy\""), "{e}");
    assert_eq!(cloud.lock().expect("lock").deployments.len(), 1);
}

#[tokio::test]
async fn a_deployment_that_never_goes_live_times_out() {
    let (base, _) = fake_api(Cloud {
        checks_left: usize::MAX,
        ..Cloud::default()
    })
    .await;
    let pace = Pace {
        retry: Duration::from_millis(1),
        poll: Duration::from_millis(5),
    };
    let limit = Duration::from_secs(1);
    let e = deploy(&base, target(None), &site(), &job(), limit, pace)
        .await
        .expect_err("timeout");
    assert!(e.contains("timed out after 1s"), "{e}");
}

#[tokio::test]
async fn refuses_what_pages_cannot_take_before_calling_the_api() {
    let base = "http://127.0.0.1:1";
    for (files, expected) in [
        (vec![], "no files"),
        (vec![file("_headers", "x")], "no pages"),
        (vec![file("../up.html", "x")], "up.html"),
        (vec![file("_worker.js", "x")], "Functions are not supported"),
        (
            vec![file("functions/api.js", "x")],
            "Functions are not supported",
        ),
        (
            vec![ArtifactFile {
                path: "big.bin".into(),
                bytes: vec![0; 25 * 1024 * 1024 + 1],
            }],
            "25 MiB",
        ),
    ] {
        let e = run(base, target(None), &files).await.expect_err(expected);
        assert!(e.contains(expected), "{e}");
    }
    let bad = Project {
        project: "../other",
        ..target(None)
    };
    let e = run(base, bad, &site()).await.expect_err("bad project");
    assert!(e.contains("project"), "{e}");
}

struct NoFiles;

impl ArtifactSource for NoFiles {
    async fn files(
        &self,
        _: &str,
        _: &str,
        _: &deploymatic_artifact::RegistryCredentials,
    ) -> Result<Vec<ArtifactFile>, String> {
        panic!("no artifact is fetched without a token")
    }
}

#[tokio::test]
async fn a_missing_token_fails_before_fetching() {
    let target = Target::CloudflarePages {
        account_id: ACCOUNT.into(),
        project: "my-site".into(),
        branch: None,
        api_token_env: Some("DEPLOYMATIC_TEST_UNSET_CF_TOKEN".into()),
        api_token_secret: None,
        api_token: None,
        timeout_secs: None,
    };
    let runner: Runner<_, Option<deploymatic_targets::AwsObjectStore>> =
        Runner::with_s3(Tools::default(), NoFiles, None);
    let e = runner.run(&target, &job()).await.expect_err("no token");
    assert!(e.contains("DEPLOYMATIC_TEST_UNSET_CF_TOKEN"), "{e}");
}
