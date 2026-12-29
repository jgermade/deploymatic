//! The background part of a deploy: resolve, verify, run, record.

use std::sync::Arc;

use deploymatic_artifact::{Digest, RegistryCredentials, Resolver, SignatureVerifier};
use deploymatic_config::{CosignIdentity, Environment, NotificationEvent, Project, Target};
use deploymatic_store::{LogLine, Status};
use serde_json::json;

use crate::github::{DeploymentReporter, DeploymentState, DeploymentTarget, GitHubReporter};
use crate::notify::{DeployEvent, Notifier};
use crate::{App, Backends, Job, JobLog, TargetRunner, TriggerContext, db_time, now};

/// A deploy accepted by the API or admin rollback, waiting to run.
pub(crate) struct Accepted {
    pub id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    pub actor: String,
    /// Structured trigger metadata (tag, branch, sha, repo, kind) for downstream stages.
    pub trigger: TriggerContext,
    /// When set (admin rollback), skips tag resolution and verifies/deploys this exact digest.
    pub pinned_digest: Option<Digest>,
    /// The deploy a rollback repeats: its steps' digests are deployed again too.
    pub rollback_of: Option<i64>,
    /// Registry credentials that came with the request. Never stored.
    pub registries: RegistryCredentials,
    /// Optional existing GitHub Deployment ID supplied by the caller.
    pub github_deployment_id: Option<u64>,
}

/// Runs one accepted deploy to completion and records the outcome.
pub(crate) async fn run<B: Backends>(app: Arc<App<B>>, deploy: Accepted) {
    let id = deploy.id;
    let log = JobLog::default();
    log.enter("trigger");
    log.event(
        "done",
        format!(
            "deploymatic {}: deploy #{id} of {} to {}, version {}, requested by {} ({}{})",
            crate::version::VERSION,
            deploy.project,
            deploy.environment,
            deploy.version,
            deploy.actor,
            match deploy.trigger.kind.as_str() {
                "" => "manual",
                kind => kind,
            },
            deploy
                .rollback_of
                .map_or(String::new(), |source| format!(", repeats #{source}")),
        ),
    );
    if let Some(plan) = plan(&app, &deploy) {
        // Only the panel uses it.
        if let Err(e) = app.with_store(move |s| s.set_plan(id, &plan)).await {
            tracing::error!(deploy = id, error = %e, "cannot record the deploy's plan");
        }
    }
    flush(&app, id, &log).await;
    let gh_context = resolve_github_context(&app, &deploy);
    let github = match &gh_context {
        Some((repo, _)) => github_reporter(&app, id, repo).await,
        None => Reporter::Configured(&app.reporter),
    };
    let gh_deployment_id = match (&gh_context, deploy.github_deployment_id) {
        (Some((repo, gh_env)), None) => {
            let target = DeploymentTarget {
                repo,
                environment: gh_env,
                git_ref: &deploy.version,
                deploy_id: id,
            };
            let desc = format!("Deploy #{id} ({})", deploy.version);
            match github.create_deployment(&target, &desc).await {
                Ok(created_id) => created_id,
                Err(e) => {
                    tracing::warn!(deploy = id, repo = %repo, error = %e, "GitHub create deployment failed");
                    log.note(format!("cannot create a GitHub deployment of {repo}: {e}"));
                    None
                }
            }
        }
        (Some(_), Some(existing)) => Some(existing),
        (None, _) => None,
    };

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        let _ = report_best_effort(
            &github,
            id,
            repo,
            gh_id,
            DeploymentState::Queued,
            &format!("Deploy #{id} queued"),
        )
        .await;
    }

    let lock = app.target_lock(&deploy.project, &deploy.environment);
    let _guard = lock.lock().await;

    let first_status = if deploy.pinned_digest.is_some() {
        Status::Verifying
    } else {
        Status::Resolving
    };
    match app
        .with_store(move |s| s.claim_queued(id, first_status))
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(deploy = id, "queued deploy was canceled before starting");
            log.note("canceled before starting");
            flush(&app, id, &log).await;
            if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
                let _ = report_best_effort(
                    &github,
                    id,
                    repo,
                    gh_id,
                    DeploymentState::Inactive,
                    &format!("Deploy #{id} canceled"),
                )
                .await;
            }
            app.notifier
                .notify(&DeployEvent {
                    deploy_id: id,
                    project: &deploy.project,
                    environment: &deploy.environment,
                    version: &deploy.version,
                    digest: deploy.pinned_digest.as_ref().map(Digest::as_str),
                    event: NotificationEvent::Canceled,
                    actor: &deploy.actor,
                    error: Some("canceled before starting"),
                })
                .await;
            return;
        }
        Err(e) => {
            tracing::error!(deploy = id, error = %e, "cannot claim queued deploy");
            return;
        }
    }

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        let _ = report_best_effort(
            &github,
            id,
            repo,
            gh_id,
            DeploymentState::InProgress,
            &format!("Deploy #{id} in progress"),
        )
        .await;
    }

    let result = execute(&app, &deploy, &log).await;
    let error = result.err();
    match &error {
        None => tracing::info!(deploy = id, "deploy succeeded"),
        Some(e) => tracing::warn!(deploy = id, error = %e, "deploy failed"),
    }
    // In the stage that failed.
    if let Some(e) = &error {
        log.event("fail", format!("failed: {e}"));
    }
    log.enter("finish");
    log.note(if error.is_none() {
        "succeeded"
    } else {
        "failed"
    });
    // Before the result, so that a finished deploy has its log.
    flush(&app, id, &log).await;
    let finished_at = db_time(now());
    let store_error = error.clone();
    if let Err(e) = app
        .with_store(move |s| s.finish(id, store_error.as_deref(), finished_at))
        .await
    {
        tracing::error!(deploy = id, error = %e, "cannot record deploy result");
    }

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        let (state, desc) = match &error {
            None => (
                DeploymentState::Success,
                format!("Deploy #{id} ({}) succeeded", deploy.version),
            ),
            Some(e) => (
                DeploymentState::Failure,
                format!("Deploy #{id} failed: {e}"),
            ),
        };
        let word = state.as_str();
        log.note(
            match report_best_effort(&github, id, repo, gh_id, state, &desc).await {
                Ok(()) if github.is_enabled() => {
                    format!("GitHub deployment {gh_id} of {repo} marked as {word}")
                }
                Ok(()) => format!(
                    "GitHub deployment {gh_id} of {repo} not marked: no GitHub App reaches it"
                ),
                Err(e) => format!("cannot mark GitHub deployment {gh_id} of {repo}: {e}"),
            },
        );
        flush(&app, id, &log).await;
    }

    let stored_digest = app
        .with_store(move |s| s.get(id))
        .await
        .ok()
        .flatten()
        .and_then(|r| r.digest);
    let event = if error.is_some() {
        NotificationEvent::Failed
    } else {
        NotificationEvent::Succeeded
    };
    app.notifier
        .notify(&DeployEvent {
            deploy_id: id,
            project: &deploy.project,
            environment: &deploy.environment,
            version: &deploy.version,
            digest: stored_digest.as_deref(),
            event,
            actor: &deploy.actor,
            error: error.as_deref(),
        })
        .await;
}

fn resolve_github_context<B: Backends>(
    app: &App<B>,
    deploy: &Accepted,
) -> Option<(String, String)> {
    let config = app.config();
    let project = config.projects.get(deploy.project.as_str())?;
    let repo = project.github_repo.as_ref()?;
    let env = project.environments.get(deploy.environment.as_str())?;
    let gh_env = env
        .github_environment
        .clone()
        .unwrap_or_else(|| deploy.environment.clone());
    Some((repo.clone(), gh_env))
}

/// Who tells GitHub about a deploy: the App of the config file, or one connected in the
/// panel and installed on the repository's owner.
enum Reporter<'a, R> {
    Configured(&'a R),
    Panel(Box<GitHubReporter>),
}

impl<R: DeploymentReporter> DeploymentReporter for Reporter<'_, R> {
    fn is_enabled(&self) -> bool {
        match self {
            Self::Configured(r) => r.is_enabled(),
            Self::Panel(r) => r.is_enabled(),
        }
    }

    async fn create_deployment(
        &self,
        target: &DeploymentTarget<'_>,
        description: &str,
    ) -> Result<Option<u64>, String> {
        match self {
            Self::Configured(r) => r.create_deployment(target, description).await,
            Self::Panel(r) => r.create_deployment(target, description).await,
        }
    }

    async fn report_status(
        &self,
        repo: &str,
        github_deployment_id: u64,
        state: DeploymentState,
        description: &str,
    ) -> Result<(), String> {
        match self {
            Self::Configured(r) => {
                r.report_status(repo, github_deployment_id, state, description)
                    .await
            }
            Self::Panel(r) => {
                r.report_status(repo, github_deployment_id, state, description)
                    .await
            }
        }
    }
}

async fn github_reporter<'a, B: Backends>(
    app: &'a App<B>,
    deploy_id: i64,
    repo: &str,
) -> Reporter<'a, B::Reporter> {
    if app.reporter.is_enabled() {
        return Reporter::Configured(&app.reporter);
    }
    match crate::admin::github_deployment_reporter(app, repo).await {
        Ok(Some(reporter)) => Reporter::Panel(Box::new(reporter)),
        Ok(None) => Reporter::Configured(&app.reporter),
        Err(e) => {
            tracing::warn!(deploy = deploy_id, %repo, error = %e, "cannot report to GitHub");
            Reporter::Configured(&app.reporter)
        }
    }
}

async fn report_best_effort<R: DeploymentReporter>(
    reporter: &R,
    deploy_id: i64,
    repo: &str,
    gh_id: u64,
    state: DeploymentState,
    description: &str,
) -> Result<(), String> {
    let result = reporter
        .report_status(repo, gh_id, state, description)
        .await;
    if let Err(e) = &result {
        tracing::warn!(
            deploy = deploy_id,
            github_deployment = gh_id,
            state = state.as_str(),
            error = %e,
            "GitHub deployment status report failed"
        );
    }
    result
}

/// Saves the lines noted since the last time. A deploy goes on without its log.
async fn flush<B: Backends>(app: &App<B>, id: i64, log: &JobLog) {
    let lines: Vec<_> = log
        .take()
        .into_iter()
        .map(|line| LogLine {
            at: line.at,
            stage: line.stage,
            event: line.event.to_owned(),
            message: line.message,
        })
        .collect();
    if let Err(e) = app.with_store(move |s| s.add_log(id, &lines)).await {
        tracing::error!(deploy = id, error = %e, "cannot record the deploy's log");
    }
}

/// A target's type, as the configuration writes it.
fn kind(target: &Target) -> &'static str {
    match target {
        Target::Ssh { .. } => "ssh",
        Target::Compose { .. } => "compose",
        Target::S3 { .. } => "s3",
        Target::Script { .. } => "script",
        Target::Webhook { .. } => "webhook",
        Target::CloudflarePages { .. } => "cloudflare_pages",
        Target::Kubernetes { .. } => "kubernetes",
        Target::Helm { .. } => "helm",
    }
}

/// The artifacts an environment delivers (image and tag, each once), and which one each of
/// its targets takes: the main one, then the ones of its steps.
fn artifacts(
    project: &Project,
    environment: &Environment,
    version: &str,
) -> (Vec<(String, String)>, Vec<usize>) {
    let main = &project.artifact;
    let mut found = vec![(main.image.clone(), image_tag(main.tag.as_deref(), version))];
    let mut taken = vec![0];
    for step in &environment.then {
        taken.push(match &step.artifact {
            None => 0,
            Some(own) => {
                let tag = own.tag.as_ref().or(main.tag.as_ref());
                let artifact = (
                    own.image.clone(),
                    image_tag(tag.map(String::as_str), version),
                );
                let known = found.iter().position(|a| *a == artifact);
                known.unwrap_or_else(|| {
                    found.push(artifact);
                    found.len() - 1
                })
            }
        });
    }
    (found, taken)
}

/// What the deploy is made of, for the panel to draw: its trigger, artifacts, transforms and
/// targets, and what goes where. Whoever can see the deploy reads it: no addresses of
/// webhooks or hosts.
fn plan<B: Backends>(app: &App<B>, deploy: &Accepted) -> Option<serde_json::Value> {
    let config = app.config();
    let project = config.projects.get(deploy.project.as_str())?;
    let environment = project.environments.get(deploy.environment.as_str())?;
    let (found, taken) = artifacts(project, environment, &deploy.version);
    let transforms: Vec<_> = app
        .transforms_for(&deploy.project)
        .iter()
        .map(deploymatic_targets::TransformStep::label)
        .collect();
    let trigger = &deploy.trigger;
    let steps = environment.then.iter();
    let targets: Vec<_> = std::iter::once((None, &environment.target, false))
        .chain(steps.map(|s| (Some(s.name.as_str()), &s.target, s.artifact.is_some())))
        .zip(taken)
        .map(|((name, target, own_artifact), artifact)| {
            // Only what delivers files transforms them, and only the project's artifact.
            let files = matches!(target, Target::S3 { .. } | Target::CloudflarePages { .. });
            json!({
                "name": name,
                "type": kind(target),
                "fetch": artifact,
                "transformed": files && !own_artifact && !transforms.is_empty(),
                "info": info(target),
            })
        })
        .collect();
    let fetches: Vec<_> = found
        .iter()
        .map(|(image, tag)| json!({ "image": image, "tag": tag }))
        .collect();
    Some(json!({
        "trigger": {
            "type": trigger.kind,
            "actor": deploy.actor,
            "repo": trigger.repo,
            "branch": trigger.branch,
            "tag": trigger.tag,
            "sha": trigger.sha,
            "repeats": deploy.rollback_of,
        },
        "fetches": fetches,
        "transforms": transforms,
        "targets": targets,
    }))
}

/// Where a target delivers, as pairs of a name and a value.
fn info(target: &Target) -> Vec<(&'static str, String)> {
    match target {
        Target::Helm {
            release,
            namespace,
            chart,
            ..
        } => vec![
            ("Release", release.clone()),
            ("Namespace", namespace.clone()),
            ("Chart", chart.clone()),
        ],
        Target::Kubernetes {
            namespace,
            workload,
            container,
            ..
        } => vec![
            ("Workload", workload.clone()),
            ("Namespace", namespace.clone()),
            ("Container", container.clone()),
        ],
        Target::CloudflarePages {
            project, branch, ..
        } => vec![
            ("Project", project.clone()),
            (
                "Branch",
                branch.clone().unwrap_or_else(|| "production".into()),
            ),
        ],
        Target::S3 { bucket, prefix, .. } => {
            let mut info = vec![("Bucket", bucket.clone())];
            info.extend(prefix.clone().map(|p| ("Prefix", p)));
            info
        }
        Target::Ssh { .. }
        | Target::Compose { .. }
        | Target::Script { .. }
        | Target::Webhook { .. } => Vec::new(),
    }
}

/// Runs one target and notes how it went. `position` is 0 for the main one.
async fn deliver<B: Backends>(
    app: &App<B>,
    position: usize,
    target: &Target,
    job: &Job,
) -> Result<(), String> {
    let kind = kind(target);
    job.log.enter(format!("target:{position}"));
    job.log.event("start", format!("{kind} starts"));
    flush(app, job.deploy_id, &job.log).await;
    let started = std::time::Instant::now();
    let result = app.runner.run(target, job).await;
    let secs = started.elapsed().as_secs();
    let (event, end) = match &result {
        Ok(()) => ("done", "done"),
        Err(_) => ("fail", "failed"),
    };
    job.log.event(event, format!("{kind} {end} after {secs} s"));
    flush(app, job.deploy_id, &job.log).await;
    result
}

async fn execute<B: Backends>(app: &App<B>, deploy: &Accepted, log: &JobLog) -> Result<(), String> {
    let id = deploy.id;
    log.enter("fetch:0");
    let config = app.config();
    let project = config
        .projects
        .get(deploy.project.as_str())
        .ok_or("project disappeared from configuration")?;
    let environment = project
        .environments
        .get(deploy.environment.as_str())
        .ok_or("environment disappeared from configuration")?;
    let image = &project.artifact.image;
    let tag = image_tag(project.artifact.tag.as_deref(), &deploy.version);
    let (_, taken) = artifacts(project, environment, &deploy.version);

    log.event("start", format!("looking for {image}:{tag}"));
    let digest = match &deploy.pinned_digest {
        Some(pinned) => {
            // Already claimed into `Status::Verifying`; digest is fixed and never re-resolved.
            log.note(format!("{image}@{pinned}, pinned"));
            pinned.clone()
        }
        None => {
            // Already claimed into `Status::Resolving`.
            let digest = app
                .resolver
                .resolve(image, &tag, &deploy.registries)
                .await
                .map_err(|e| e.to_string())?;
            let digest_str = digest.to_string();
            app.with_store(move |s| s.set_digest(id, &digest_str))
                .await
                .map_err(|e| e.to_string())?;
            tracing::info!(deploy = id, %image, version = %deploy.version, %digest, "tag resolved");
            log.note(format!("{image}:{tag} is {digest}"));
            digest
        }
    };
    let steps = resolve_steps(app, deploy, project, environment, &digest, &taken, log).await?;
    log.enter("fetch:0");
    flush(app, id, log).await;
    if deploy.pinned_digest.is_none() {
        set_status(app, id, Status::Verifying).await?;
    }

    app.signatures
        .verify(image, &digest, &project.artifact.cosign, &deploy.registries)
        .await
        .map_err(|e| e.to_string())?;
    let signed = |image: &str, digest: &Digest, by: &CosignIdentity| {
        log.event(
            "done",
            format!("{image}@{digest} signed by {} ({})", by.identity, by.issuer),
        );
    };
    signed(image, &digest, &project.artifact.cosign);
    // Every artifact is checked before anything is delivered.
    for (step, artifact) in steps.iter().zip(&taken[1..]) {
        log.enter(format!("fetch:{artifact}"));
        app.signatures
            .verify(step.image, &step.digest, step.cosign, &deploy.registries)
            .await
            .map_err(|e| format!("step {}: {e}", step.name))?;
        if step.own_artifact {
            signed(step.image, &step.digest, step.cosign);
        }
    }

    set_status(app, id, Status::Deploying).await?;
    let mut fetch = app.fetch_for(&deploy.project);
    // Release assets of a repository a connected GitHub App is installed on
    // are downloaded through the API with a short-lived read-only token, so
    // private repositories work too.
    if let Some(deploymatic_targets::FetchSource::GitHubRelease { repo, api, .. }) = fetch.as_mut()
    {
        *api = crate::admin::github_release_api_auth(app, repo).await?;
    }
    let job = Job {
        deploy_id: id,
        project: deploy.project.clone(),
        environment: deploy.environment.clone(),
        version: deploy.version.clone(),
        image: image.clone(),
        digest: digest.to_string(),
        trigger: deploy.trigger.clone(),
        transforms: app.transforms_for(&deploy.project),
        ssh_identity_file: app.ssh_identity_for(&deploy.project, &deploy.environment, None),
        fetch,
        registries: deploy.registries.clone(),
        log: log.clone(),
    };
    deliver(app, 0, &environment.target, &job).await?;

    for (position, step) in (1..).zip(&steps) {
        let job = Job {
            image: step.image.to_owned(),
            digest: step.digest.to_string(),
            // The project's fetch and transforms are those of its own artifact.
            transforms: if step.own_artifact {
                Vec::new()
            } else {
                job.transforms.clone()
            },
            ssh_identity_file: app.ssh_identity_for(
                &deploy.project,
                &deploy.environment,
                Some(step.name),
            ),
            fetch: if step.own_artifact {
                None
            } else {
                job.fetch.clone()
            },
            ..job.clone()
        };
        let result = deliver(app, position, step.target, &job).await;
        let (name, succeeded) = (step.name.to_owned(), result.is_ok());
        if let Err(e) = app
            .with_store(move |s| s.finish_step(id, &name, succeeded))
            .await
        {
            tracing::error!(deploy = id, step = step.name, error = %e, "cannot record step");
        }
        result.map_err(|e| {
            format!(
                "step {} failed, and what ran before it stays deployed: {e}",
                step.name
            )
        })?;
        tracing::info!(deploy = id, step = step.name, "step succeeded");
    }
    Ok(())
}

/// The image tag of a version (see `Artifact::tag`).
fn image_tag(template: Option<&str>, version: &str) -> String {
    TriggerContext::default().render_template(template.unwrap_or("{{version}}"), version)
}

/// A step ready to verify and run.
struct ResolvedStep<'a> {
    name: &'a str,
    image: &'a str,
    digest: Digest,
    cosign: &'a CosignIdentity,
    target: &'a Target,
    /// Delivers its own artifact, not the project's.
    own_artifact: bool,
}

/// Pins the digest of every step and records them. A rollback takes the ones of the
/// deploy it repeats; a step that deploy did not have is resolved by its tag.
async fn resolve_steps<'a, B: Backends>(
    app: &App<B>,
    deploy: &Accepted,
    project: &'a Project,
    environment: &'a Environment,
    main_digest: &Digest,
    taken: &[usize],
    log: &JobLog,
) -> Result<Vec<ResolvedStep<'a>>, String> {
    if environment.then.is_empty() {
        return Ok(Vec::new());
    }
    let recorded = match deploy.rollback_of {
        Some(source) => app
            .with_store(move |s| s.steps(source))
            .await
            .map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let mut steps = Vec::with_capacity(environment.then.len());
    for (step, artifact_id) in environment.then.iter().zip(&taken[1..]) {
        let name = step.name.as_str();
        let (image, digest, cosign) = match &step.artifact {
            None => (
                project.artifact.image.as_str(),
                main_digest.clone(),
                &project.artifact.cosign,
            ),
            Some(artifact) => {
                log.enter(format!("fetch:{artifact_id}"));
                log.event(
                    "start",
                    format!("looking for {} for {name}", artifact.image),
                );
                let digest = match recorded.iter().find(|r| r.name == name) {
                    Some(r) => Digest::parse(&r.digest),
                    None => {
                        let template = artifact.tag.as_ref().or(project.artifact.tag.as_ref());
                        let tag = image_tag(template.map(String::as_str), &deploy.version);
                        app.resolver
                            .resolve(&artifact.image, &tag, &deploy.registries)
                            .await
                    }
                }
                .map_err(|e| format!("step {name}: {e}"))?;
                log.note(format!("{} is {digest}", artifact.image));
                let cosign = artifact.cosign.as_ref().unwrap_or(&project.artifact.cosign);
                (artifact.image.as_str(), digest, cosign)
            }
        };
        steps.push(ResolvedStep {
            name,
            image,
            digest,
            cosign,
            target: &step.target,
            own_artifact: step.artifact.is_some(),
        });
    }
    let id = deploy.id;
    let rows: Vec<_> = steps
        .iter()
        .map(|s| (s.name.to_owned(), s.digest.to_string()))
        .collect();
    app.with_store(move |s| s.set_steps(id, &rows))
        .await
        .map_err(|e| e.to_string())?;
    Ok(steps)
}

async fn set_status<B: Backends>(app: &App<B>, id: i64, status: Status) -> Result<(), String> {
    app.with_store(move |s| s.set_status(id, status))
        .await
        .map_err(|e| e.to_string())
}
