//! Overlays UI-managed configuration stored in SQLite (`managed_projects`,
//! `managed_targets`, and `integration:github`) on top of the base YAML
//! [`Config`], so changes made in the admin SPA take effect immediately
//! without editing `config.yaml` or restarting the server.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use deploymatic_config::{
    AdminRole, AllowRule, Artifact, Config, CosignIdentity, Environment, GitHubAppConfig,
    GitHubDeploymentRule, Name, Project, SecretRef, SecretValue, Step, StepArtifact, Target,
    VersionPattern, claim_error, is_valid_image, is_valid_tag_template,
};
use deploymatic_store::{ManagedProjectRecord, ManagedTargetRecord, Store};
use deploymatic_targets::{FetchSource, TransformStep};
use serde_json::Value;

const DEFAULT_VERSION_PATTERN: &str = r"^v\d+\.\d+\.\d+$";
const DEFAULT_COSIGN_ISSUER: &str = "https://token.actions.githubusercontent.com";
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

/// SSH key files by project, environment and step (`None`: its first target).
pub(crate) type SshIdentities = HashMap<(String, String, Option<String>), PathBuf>;

/// Result of applying the SQLite UI-managed overlay on top of a base YAML config.
pub(crate) struct EffectiveOverlay {
    pub config: Config,
    pub github_webhook_secrets: Vec<Vec<u8>>,
    pub gitlab_webhook_secrets: Vec<Vec<u8>>,
    pub gitlab_triggers: Vec<crate::gitlab::GitLabTriggerRule>,
    pub transforms: HashMap<String, Vec<TransformStep>>,
    pub ssh_identities: SshIdentities,
    pub fetches: HashMap<String, FetchSource>,
}

/// Builds the effective runtime [`Config`] and UI-configured GitHub/GitLab
/// webhook secrets from `base` + current SQLite state.
///
/// Invalid or incomplete UI drafts are logged and skipped rather than failing
/// startup or reload, preserving the base YAML configuration.
pub(crate) fn build_effective_config(base: &Config, store: &Store) -> EffectiveOverlay {
    let mut cfg = base.clone();

    // 1. GitHub & GitLab integration overlays (webhook secrets + metadata).
    let github_webhook_secrets = apply_github_overlay(&mut cfg, store);
    let gitlab_webhook_secrets = load_gitlab_webhook_secrets(store);

    // 2. Stored secrets (Keys → Secrets), resolved here so values reach the
    //    pipeline without going through the admin API.
    let secrets = store.managed_secret_values().unwrap_or_else(|e| {
        tracing::error!(error = %e, "cannot load managed secrets");
        HashMap::new()
    });

    for target in config_targets_mut(&mut cfg) {
        if let Target::CloudflarePages {
            api_token_secret: Some(name),
            api_token,
            ..
        } = target
        {
            *api_token = Some(secret_ref(name, &secrets));
        }
    }

    // 3. Managed targets lookup map (including optional SSH private key paths).
    let (targets, target_ssh_keys) = load_managed_targets(store, &secrets);

    // 4. Managed projects overlay (4-stage JSON -> typed deploymatic_config::Project + transforms + fetches + SSH keys + GitLab triggers).
    let mut transforms = HashMap::new();
    let mut ssh_identities = HashMap::new();
    let mut fetches = HashMap::new();
    let mut gitlab_triggers = Vec::new();
    if let Ok(managed_projects) = store.list_managed_projects() {
        let default_aud = default_oidc_audience(&cfg);
        let mut oidc_repos = Vec::new();

        for rec in managed_projects {
            if let Ok(val) = serde_json::from_str::<Value>(&rec.config_json) {
                let steps = extract_transforms(&val);
                if !steps.is_empty() {
                    transforms.insert(rec.name.clone(), steps);
                }
                if let Some(fetch_src) = extract_fetch_source(&val, &secrets) {
                    fetches.insert(rec.name.clone(), fetch_src);
                }
                let deliveries = extract_deliveries(&val);
                for d in &deliveries {
                    if let Some(key_path) = target_ssh_keys.get(&d.target) {
                        ssh_identities.insert(
                            (rec.name.clone(), d.environment.clone(), d.step.clone()),
                            key_path.clone(),
                        );
                    }
                }
                let default_env = val
                    .get("default_environment")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| deliveries.first().map(|d| d.environment.as_str()))
                    .unwrap_or("production");
                gitlab_triggers.extend(extract_gitlab_triggers(&rec.name, default_env, &val));
            }
            if let Some((name, project)) =
                convert_managed_project(&rec, &cfg, &targets, &default_aud)
            {
                if project.github_repo.is_none()
                    && let Some(repo) = serde_json::from_str(&rec.config_json)
                        .ok()
                        .as_ref()
                        .and_then(oidc_github_repo)
                {
                    oidc_repos.push((name.clone(), repo));
                }
                cfg.projects.insert(name, project);
            }
        }
        // Only where no other project has the repository: GitHub's webhooks look a
        // project up by it, and must keep finding the one with rules for them.
        for (name, repo) in oidc_repos {
            let taken = cfg.projects.values().any(|p| {
                p.github_repo
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case(&repo))
            });
            if !taken && let Some(project) = cfg.projects.get_mut(&name) {
                project.github_repo = Some(repo);
            }
        }
    }

    EffectiveOverlay {
        config: cfg,
        github_webhook_secrets,
        gitlab_webhook_secrets,
        gitlab_triggers,
        transforms,
        ssh_identities,
        fetches,
    }
}

fn config_targets_mut(cfg: &mut Config) -> impl Iterator<Item = &mut Target> {
    cfg.projects
        .values_mut()
        .flat_map(|p| p.environments.values_mut())
        .flat_map(|e| {
            std::iter::once(&mut e.target).chain(e.then.iter_mut().map(|s| &mut s.target))
        })
}

/// Names of the stored secrets the YAML configuration uses, with the environment that does.
pub(crate) fn config_secrets(cfg: &Config) -> Vec<(String, String)> {
    let mut used = Vec::new();
    for (project, p) in &cfg.projects {
        for (environment, e) in &p.environments {
            for target in e.targets() {
                if let Target::CloudflarePages {
                    api_token_secret: Some(name),
                    ..
                } = target
                {
                    used.push((name.clone(), format!("{project}/{environment}")));
                }
            }
        }
    }
    used
}

/// A reference to the stored secret `name`, with its value when it exists.
fn secret_ref(name: &str, secrets: &HashMap<String, String>) -> SecretRef {
    SecretRef {
        name: name.to_owned(),
        value: secrets.get(name).cloned().map(SecretValue::new),
    }
}

/// Extra headers of an HTTPS fetch: `[{ "name", "value" }]` for literal text,
/// `[{ "name", "secret" }]` for a stored secret. Names and values were checked
/// when the deploy was saved; the fetch checks them again before sending.
fn fetch_headers(
    fetch: &Value,
    secrets: &HashMap<String, String>,
) -> Vec<deploymatic_targets::fetch::FetchHeader> {
    use deploymatic_targets::fetch::{FetchHeader, FetchHeaderValue};
    fetch
        .get("headers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| {
            let name = h.get("name").and_then(Value::as_str)?.trim().to_owned();
            if name.is_empty() {
                return None;
            }
            let secret = h
                .get("secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let value = match secret {
                Some(secret) => FetchHeaderValue::Secret(secret_ref(secret, secrets)),
                None => FetchHeaderValue::Text(h.get("value").and_then(Value::as_str)?.to_owned()),
            };
            Some(FetchHeader { name, value })
        })
        .collect()
}

fn extract_fetch_source(val: &Value, secrets: &HashMap<String, String>) -> Option<FetchSource> {
    let primary = val
        .get("fetches")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .or_else(|| val.get("fetch"))?;
    let source = primary
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("oci");
    let expected_sha256 = primary
        .get("sha256")
        .or_else(|| primary.get("expected_sha256"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    match source {
        "https" => {
            let url_template = primary
                .get("url")
                .or_else(|| primary.get("image"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let auth_token = primary
                .get("auth_secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|name| secret_ref(name, secrets));
            Some(FetchSource::Https {
                url_template,
                expected_sha256,
                auth_token,
                headers: fetch_headers(primary, secrets),
            })
        }
        "github_release" => {
            let repo = primary
                .get("repo")
                .or_else(|| primary.get("image"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            // `assets: [..]`, else the older single `asset` / `asset_template`.
            let mut assets: Vec<String> = primary
                .get("assets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if assets.is_empty() {
                assets.push(
                    primary
                        .get("asset")
                        .or_else(|| primary.get("asset_template"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("release-{{version}}.tar.gz")
                        .to_owned(),
                );
            }
            let base_url = primary
                .get("base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            // Seconds a missing asset (HTTP 404) is retried; capped, 0 or absent fails at once.
            let asset_wait_secs = primary
                .get("asset_wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(deploymatic_targets::fetch::MAX_ASSET_WAIT_SECS);
            Some(FetchSource::GitHubRelease {
                repo,
                assets,
                base_url,
                expected_sha256,
                asset_wait_secs,
                api: None,
            })
        }
        _ => None,
    }
}

/// A trimmed, non-empty string field.
fn opt_str(item: &Value, key: &str) -> Option<String> {
    item.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_transforms(val: &Value) -> Vec<TransformStep> {
    let list = val
        .get("transforms")
        .and_then(Value::as_array)
        .or_else(|| val.get("transform").and_then(Value::as_array));
    let Some(arr) = list else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    for item in arr {
        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "subdir" => {
                if let Some(path) = item.get("path").and_then(Value::as_str)
                    && !path.trim().is_empty()
                {
                    steps.push(TransformStep::Subdir {
                        path: path.trim().to_owned(),
                    });
                }
            }
            "strip_prefix" => {
                if let Some(prefix) = item.get("prefix").and_then(Value::as_str)
                    && !prefix.trim().is_empty()
                {
                    steps.push(TransformStep::StripPrefix {
                        prefix: prefix.trim().to_owned(),
                    });
                }
            }
            "rename" => {
                if let (Some(from), Some(to)) = (
                    item.get("from").and_then(Value::as_str),
                    item.get("to").and_then(Value::as_str),
                ) && !from.trim().is_empty()
                    && !to.trim().is_empty()
                {
                    steps.push(TransformStep::Rename {
                        from: from.trim().to_owned(),
                        to: to.trim().to_owned(),
                    });
                }
            }
            "extract_tar" => {
                let strip = item
                    .get("strip_components")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(0);
                steps.push(TransformStep::ExtractTar {
                    strip_components: strip,
                    file: opt_str(item, "file"),
                    dest: opt_str(item, "dest"),
                });
            }
            "extract_zip" => {
                let strip = item
                    .get("strip_components")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(0);
                steps.push(TransformStep::ExtractZip {
                    strip_components: strip,
                    file: opt_str(item, "file"),
                    dest: opt_str(item, "dest"),
                });
            }
            "js" => {
                if let Some(script) = item.get("script").and_then(Value::as_str)
                    && !script.trim().is_empty()
                {
                    let timeout_ms = item.get("timeout_ms").and_then(Value::as_u64);
                    steps.push(TransformStep::Js {
                        script: script.to_owned(),
                        timeout_ms,
                    });
                }
            }
            _ => {}
        }
    }
    steps
}

fn apply_github_overlay(cfg: &mut Config, store: &Store) -> Vec<Vec<u8>> {
    let Some(raw) = store.get_admin_setting("github").ok().flatten() else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut secrets = Vec::new();
    let mut primary: Option<&Value> = None;
    for item in items {
        if let Some(secret) = item
            .get("webhook_secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            secrets.push(secret.as_bytes().to_vec());
            if primary.is_none() {
                primary = Some(item);
            }
        }
    }

    if let Some(first) = primary {
        match cfg.github.as_mut() {
            Some(gh) => {
                if gh.webhook_secret_env.is_none() {
                    gh.webhook_secret_env = Some("__UI_MANAGED__".to_owned());
                }
            }
            None => {
                let app_id = first.get("app_id").and_then(Value::as_u64).unwrap_or(0);
                let installation_id = first
                    .get("installation_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let api_base = first
                    .get("api_base")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_GITHUB_API_BASE)
                    .to_owned();
                cfg.github = Some(GitHubAppConfig {
                    app_id,
                    installation_id,
                    private_key_path: PathBuf::from("/unused-ui-github.pem"),
                    api_base,
                    webhook_secret_env: Some("__UI_MANAGED__".to_owned()),
                });
            }
        }
    }

    secrets
}

fn load_managed_targets(
    store: &Store,
    secrets: &HashMap<String, String>,
) -> (HashMap<String, Target>, HashMap<String, PathBuf>) {
    let mut map = HashMap::new();
    let mut ssh_keys = HashMap::new();
    let Ok(records) = store.list_managed_targets() else {
        return (map, ssh_keys);
    };
    for rec in records {
        if let Some(target) = convert_managed_target(&rec, secrets) {
            if rec.kind == "ssh"
                && let Some(ref key_name) = rec.ssh_key_name
                && let Ok(Some(key_rec)) = store.get_ssh_key(key_name)
            {
                let path = PathBuf::from(&key_rec.private_key_path);
                if path.is_absolute() {
                    ssh_keys.insert(rec.name.clone(), path);
                }
            }
            map.insert(rec.name, target);
        }
    }
    (map, ssh_keys)
}

fn convert_managed_target(
    rec: &ManagedTargetRecord,
    secrets: &HashMap<String, String>,
) -> Option<Target> {
    let mut val: Value = serde_json::from_str(&rec.config_json).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert("type".to_owned(), Value::String(rec.kind.clone()));
    // A stored secret (webhook signing, Cloudflare API token) is not part of the YAML schema: taken out here
    // and set on the parsed target below.
    let stored_secret = obj
        .remove("secret_ref")
        .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty());

    // Normalize string command into argv array if the UI saved a whitespace-split string.
    if matches!(rec.kind.as_str(), "ssh" | "script")
        && let Some(cmd_str) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned)
    {
        let argv: Vec<Value> = cmd_str
            .split_whitespace()
            .map(|w| Value::String(w.to_owned()))
            .collect();
        obj.insert("command".to_owned(), Value::Array(argv));
    }

    match serde_json::from_value::<Target>(val) {
        Ok(mut target) => {
            if let (
                Target::Webhook {
                    signing_secret: slot,
                    ..
                }
                | Target::CloudflarePages {
                    api_token: slot, ..
                },
                Some(name),
            ) = (&mut target, stored_secret)
            {
                *slot = Some(secret_ref(&name, secrets));
            }
            Some(target)
        }
        Err(e) => {
            tracing::warn!(
                target = %rec.name,
                kind = %rec.kind,
                error = %e,
                "skipping UI-managed target that does not match runtime schema"
            );
            None
        }
    }
}

fn convert_managed_project(
    rec: &ManagedProjectRecord,
    cfg: &Config,
    targets: &HashMap<String, Target>,
    default_aud: &str,
) -> Option<(Name, Project)> {
    let project_name = match Name::try_from(rec.name.clone()) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(project = %rec.name, error = %e, "skipping UI-managed project with invalid name");
            return None;
        }
    };
    let val: Value = serde_json::from_str(&rec.config_json).ok()?;

    // 1. Primary Fetch -> Artifact.
    let fetch = val
        .get("fetches")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .or_else(|| val.get("fetch"))
        .unwrap_or(&val);

    let image = fetch
        .get("image")
        .or_else(|| val.get("image"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();

    let pat_str = fetch
        .get("version_pattern")
        .or_else(|| val.get("version_pattern"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_VERSION_PATTERN);
    let version_pattern = match VersionPattern::try_from(pat_str.to_owned()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(project = %rec.name, error = %e, "skipping UI-managed project with invalid version_pattern");
            return None;
        }
    };

    let tag = match fetch_tag(fetch) {
        Ok(tag) => tag,
        Err(e) => {
            tracing::warn!(project = %rec.name, error = %e, "skipping UI-managed project with invalid tag");
            return None;
        }
    };

    let cosign_val = fetch.get("cosign").or_else(|| val.get("cosign"));
    let cosign_identity = cosign_val
        .and_then(|c| c.get("identity"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let cosign_issuer = cosign_val
        .and_then(|c| c.get("issuer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_COSIGN_ISSUER)
        .to_owned();

    // 2. Triggers -> OIDC AllowRules + GitHubDeploymentRules + github_repo.
    let trigger_list = extract_triggers(&val);
    let mut allow_rules = Vec::new();
    let mut gh_rules = Vec::new();
    let mut github_repo: Option<String> = None;
    // No manual trigger, no manual dispatch.
    let mut manual_dispatch: Option<AdminRole> = None;

    for t in &trigger_list {
        let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "manual" => {
                let role = manual_trigger_min_role(t);
                // Several manual triggers: the most permissive one applies.
                manual_dispatch = Some(manual_dispatch.map_or(role, |r| r.min(role)));
            }
            "oidc" | "github_oidc" | "gitlab_oidc" => {
                let default_issuer = if kind == "gitlab_oidc" {
                    "gitlab"
                } else {
                    "github"
                };
                let issuer_raw = t
                    .get("issuer")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_issuer);
                // A pattern that would widen trust never becomes a rule, even
                // if it was stored before the API started rejecting it.
                let sub = t
                    .get("sub")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .filter(|s| {
                        let problem = deploymatic_config::sub_pattern_error(s);
                        if let Some(problem) = problem {
                            tracing::warn!(project = %rec.name, problem, "skipping OIDC trigger");
                        }
                        problem.is_none()
                    });
                if let (Ok(issuer_name), Some(sub_val)) =
                    (Name::try_from(issuer_raw.to_owned()), sub)
                    && cfg.issuers.contains_key(&issuer_name)
                {
                    let audience = t
                        .get("audience")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(default_aud)
                        .to_owned();
                    // Fail closed: a trigger never loses a restriction it was saved with.
                    let mut claims = match trigger_claims(t) {
                        Ok(claims) => claims,
                        Err(e) => {
                            tracing::warn!(project = %rec.name, error = %e, "skipping OIDC trigger");
                            continue;
                        }
                    };
                    claims.insert("sub".to_owned(), sub_val.to_owned());
                    allow_rules.push(AllowRule {
                        issuer: issuer_name,
                        audience,
                        claims,
                    });
                }
            }
            "github_release" | "github_tag" | "github_branch" | "github_deployment" => {
                if let Some(repo) = t
                    .get("github_repo")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    github_repo = Some(repo.to_owned());
                }
                let creators: Vec<String> = t
                    .get("creators")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let raw_pattern = t
                    .get("ref_pattern")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        if kind == "github_branch" {
                            t.get("branch")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|b| format!("^{}$", escape_regex_literal(b)))
                        } else {
                            None
                        }
                    });
                // Fail closed: a pattern that does not compile drops the rule
                // instead of leaving it without a ref filter.
                let ref_pattern = match raw_pattern.map(VersionPattern::try_from).transpose() {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(project = %rec.name, error = %e, "skipping GitHub trigger with invalid ref_pattern");
                        continue;
                    }
                };
                gh_rules.push(GitHubDeploymentRule {
                    creators,
                    ref_pattern,
                });
            }
            _ => {}
        }
    }

    // 3. Deliveries -> Environments.
    let mut environments = BTreeMap::new();
    let deliveries = extract_deliveries(&val);
    for first in deliveries.iter().filter(|d| d.step.is_none()) {
        let Ok(env_name) = Name::try_from(first.environment.clone()) else {
            continue;
        };
        // One delivery that cannot run leaves the environment out: half of what was
        // configured is never deployed.
        let resolved: Result<Vec<Step>, String> = deliveries
            .iter()
            .filter(|d| d.environment == first.environment)
            .map(|d| {
                Ok(Step {
                    name: d
                        .step
                        .as_ref()
                        .map_or_else(|| Ok(env_name.clone()), |s| Name::try_from(s.clone()))
                        .map_err(|e| e.to_string())?,
                    artifact: delivery_artifact(&val, d)?,
                    target: targets
                        .get(&d.target)
                        .cloned()
                        .ok_or_else(|| format!("unknown or invalid target {}", d.target))?,
                })
            })
            .collect();
        let mut then = match resolved {
            Ok(steps) => steps,
            Err(e) => {
                tracing::warn!(
                    project = %rec.name,
                    environment = %first.environment,
                    error = %e,
                    "skipping environment of a UI-managed deploy"
                );
                continue;
            }
        };
        let target = then.remove(0).target;
        environments.insert(
            env_name,
            Environment {
                allow: allow_rules.clone(),
                github_environment: None,
                allow_github_deployments: gh_rules.clone(),
                target,
                then,
            },
        );
    }

    if environments.is_empty() {
        return None;
    }

    Some((
        project_name,
        Project {
            artifact: Artifact {
                image,
                tag,
                version_pattern,
                cosign: CosignIdentity {
                    identity: cosign_identity,
                    issuer: cosign_issuer,
                },
            },
            github_repo,
            environments,
            manual_dispatch,
        },
    ))
}

/// Minimum role of a manual trigger. A trigger saved before roles existed means
/// "admin and above", as manual dispatch always did; an unreadable value fails
/// closed to owners only.
fn manual_trigger_min_role(t: &Value) -> AdminRole {
    match t.get("min_role").and_then(Value::as_str).map(str::trim) {
        None | Some("") => AdminRole::Admin,
        Some(v) => AdminRole::parse(v).unwrap_or_else(|| {
            tracing::warn!(min_role = %v, "unknown manual trigger role; owners only");
            AdminRole::Owner
        }),
    }
}

fn extract_triggers(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.get("triggers").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(single) = val.get("trigger") {
        return vec![single.clone()];
    }
    if let Some(envs) = val.get("environments").and_then(Value::as_array) {
        return envs
            .iter()
            .filter_map(|e| e.get("trigger_sub").and_then(Value::as_str))
            .map(|sub| {
                serde_json::json!({
                    "kind": "oidc",
                    "issuer": "github",
                    "sub": sub,
                })
            })
            .collect();
    }
    Vec::new()
}

/// One delivery of a UI-managed deploy.
pub(crate) struct Delivery {
    pub environment: String,
    pub target: String,
    /// Image of the OCI fetch it delivers. Unset: the first fetch.
    pub artifact: Option<String>,
    /// `None` for the first delivery of its environment; the name of the step for the
    /// ones that follow it, which run after it in the order they are listed.
    pub step: Option<String>,
}

pub(crate) fn extract_deliveries(val: &Value) -> Vec<Delivery> {
    let array = |key: &str| val.get(key).and_then(Value::as_array).cloned();
    let (items, env_key) = if let Some(list) = array("deliveries") {
        (list, "environment")
    } else if let Some(single) = val
        .get("delivery")
        .filter(|d| d.get("environment").is_some() && d.get("target").is_some())
    {
        (vec![single.clone()], "environment")
    } else {
        (array("environments").unwrap_or_default(), "name")
    };
    let mut out: Vec<Delivery> = Vec::new();
    for item in &items {
        let (Some(environment), Some(target)) = (
            item.get(env_key).and_then(Value::as_str),
            item.get("target").and_then(Value::as_str),
        ) else {
            continue;
        };
        let (environment, target) = (environment.trim().to_owned(), target.trim().to_owned());
        let step = out
            .iter()
            .any(|d| d.environment == environment)
            .then(|| step_name(&target, &environment, &out));
        out.push(Delivery {
            environment,
            target,
            artifact: opt_str(item, "artifact"),
            step,
        });
    }
    out
}

/// A step is named after its target, whose name may hold what a [`Name`] may not.
fn step_name(target: &str, environment: &str, before: &[Delivery]) -> String {
    let base = target
        .split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let base = if base.is_empty() {
        "step".to_owned()
    } else {
        base
    };
    let taken = |name: &str| {
        before
            .iter()
            .any(|d| d.environment == environment && d.step.as_deref() == Some(name))
    };
    let mut name = base.clone();
    let mut n = 2;
    while taken(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// What a delivery delivers, `None` being the first fetch. An error names the problem:
/// only the deliveries after the first of an environment may bring their own image.
pub(crate) fn delivery_artifact(
    val: &Value,
    delivery: &Delivery,
) -> Result<Option<StepArtifact>, String> {
    let Some(image) = delivery.artifact.as_deref() else {
        return Ok(None);
    };
    let fetches = val
        .get("fetches")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let named = |f: &Value| opt_str(f, "image").as_deref() == Some(image);
    if fetches.first().is_some_and(named) {
        return Ok(None);
    }
    if delivery.step.is_none() {
        return Err(format!(
            "the first target of {} delivers the first fetch, not {image}",
            delivery.environment
        ));
    }
    let fetch = fetches
        .iter()
        .find(|f| named(f) && opt_str(f, "source").is_none_or(|s| s == "oci"))
        .ok_or_else(|| format!("{image} is not one of the OCI registry fetches"))?;
    if !is_valid_image(image) {
        return Err(format!(
            "{image} must be a repository like registry/owner/name, without tag or digest"
        ));
    }
    let cosign = fetch.get("cosign");
    Ok(Some(StepArtifact {
        image: image.to_owned(),
        tag: Some(fetch_tag(fetch)?.unwrap_or_else(|| "{{version}}".to_owned())),
        cosign: cosign
            .and_then(|c| opt_str(c, "identity"))
            .map(|identity| CosignIdentity {
                identity,
                issuer: cosign
                    .and_then(|c| opt_str(c, "issuer"))
                    .unwrap_or_else(|| DEFAULT_COSIGN_ISSUER.to_owned()),
            }),
    }))
}

/// The image tag of a fetch (see `Artifact::tag`), if it sets one.
pub(crate) fn fetch_tag(fetch: &Value) -> Result<Option<String>, String> {
    match fetch.get("tag") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(tag)) if tag.trim().is_empty() => Ok(None),
        Some(Value::String(tag)) if is_valid_tag_template(tag.trim()) => {
            Ok(Some(tag.trim().to_owned()))
        }
        Some(_) => Err(
            "image tag must be {{version}} or {{version_number}}, optionally with letters, \
             digits, '.', '_' or '-' around it"
                .to_owned(),
        ),
    }
}

/// The claims an OIDC trigger requires besides `sub`, each with its exact value.
pub(crate) fn trigger_claims(trigger: &Value) -> Result<BTreeMap<String, String>, String> {
    let claims = match trigger.get("claims") {
        None | Some(Value::Null) => return Ok(BTreeMap::new()),
        Some(Value::Object(claims)) => claims,
        Some(_) => return Err("claims must be an object".to_owned()),
    };
    claims
        .iter()
        .map(|(claim, value)| {
            let Some(value) = value.as_str() else {
                return Err(format!("claim {claim}: must be text"));
            };
            if claim == "sub" {
                return Err("claim sub: is the OIDC subject; remove it".to_owned());
            }
            match claim_error(claim, value) {
                Some(problem) => Err(format!("claim {claim}: {problem}")),
                None => Ok((claim.clone(), value.to_owned())),
            }
        })
        .collect()
}

/// The repository an OIDC trigger of a project comes from, to report its deploys to.
fn oidc_github_repo(val: &Value) -> Option<String> {
    extract_triggers(val)
        .iter()
        .find(|t| t.get("kind").and_then(Value::as_str) == Some("github_oidc"))
        .and_then(|t| opt_str(t, "github_repo"))
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn load_gitlab_webhook_secrets(store: &Store) -> Vec<Vec<u8>> {
    let Some(raw) = store.get_admin_setting("gitlab").ok().flatten() else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| {
            item.get("webhook_secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
        })
        .collect()
}

fn extract_gitlab_triggers(
    deploy_name: &str,
    default_env: &str,
    val: &Value,
) -> Vec<crate::gitlab::GitLabTriggerRule> {
    let mut out = Vec::new();
    for t in extract_triggers(val) {
        let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "gitlab_release" | "gitlab_tag" | "gitlab_branch") {
            continue;
        }
        let Some(project_path) = t
            .get("gitlab_project")
            .or_else(|| t.get("repo"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let raw_pattern = t
            .get("ref_pattern")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                if kind == "gitlab_branch" {
                    t.get("branch")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|b| format!("^{}$", escape_regex_literal(b)))
                } else {
                    None
                }
            });
        // Fail closed: an invalid pattern must not turn into "any ref".
        let ref_pattern = match raw_pattern.map(VersionPattern::try_from).transpose() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(deploy = %deploy_name, error = %e, "skipping GitLab trigger with invalid ref_pattern");
                continue;
            }
        };
        out.push(crate::gitlab::GitLabTriggerRule {
            deploy_name: deploy_name.to_owned(),
            environment: default_env.to_owned(),
            kind: kind.to_owned(),
            project_path: project_path.to_owned(),
            ref_pattern,
        });
    }
    out
}

/// The `aud` an OIDC trigger made in the UI expects when it sets none: the
/// server's public URL. The deploy builder shows it in the workflow snippet.
pub(crate) fn default_oidc_audience(cfg: &Config) -> String {
    cfg.admin
        .as_ref()
        .map(|a| a.public_url.clone())
        .unwrap_or_else(|| "https://deploymatic.local".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  yaml-app:
    artifact:
      image: ghcr.io/acme/yaml-app
      version_pattern: '^v\d+$'
      cosign:
        identity: https://github.com/acme/yaml-app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          - issuer: github
            audience: aud
            claims:
              sub: repo:acme/yaml-app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#;

    fn script_target() -> Target {
        serde_json::from_value(json!({
            "type": "script",
            "command": ["/usr/local/bin/deploy", "production"]
        }))
        .expect("script target")
    }

    fn project(config: Value) -> ManagedProjectRecord {
        ManagedProjectRecord {
            name: "web-api".to_owned(),
            config_json: config.to_string(),
            updated_at: 0,
            updated_by: "ops@example.com".to_owned(),
        }
    }

    fn github_rules(trigger: Value) -> Vec<GitHubDeploymentRule> {
        let cfg = Config::from_yaml(BASE).expect("config");
        let targets = HashMap::from([("runner".to_owned(), script_target())]);
        let rec = project(json!({
            "triggers": [trigger],
            "fetches": [{ "source": "oci", "image": "ghcr.io/acme/web-api" }],
            "deliveries": [{ "environment": "production", "target": "runner" }]
        }));
        let (_, project) =
            convert_managed_project(&rec, &cfg, &targets, "aud").expect("project converts");
        project
            .environments
            .values()
            .next()
            .expect("one environment")
            .allow_github_deployments
            .clone()
    }

    fn manual_dispatch(triggers: Value) -> Option<AdminRole> {
        let cfg = Config::from_yaml(BASE).expect("config");
        let targets = HashMap::from([("runner".to_owned(), script_target())]);
        let rec = project(json!({
            "triggers": triggers,
            "fetches": [{ "source": "oci", "image": "ghcr.io/acme/web-api" }],
            "deliveries": [{ "environment": "production", "target": "runner" }]
        }));
        let (_, project) =
            convert_managed_project(&rec, &cfg, &targets, "aud").expect("project converts");
        project.manual_dispatch
    }

    #[test]
    fn manual_trigger_sets_the_minimum_dispatch_role() {
        let manual =
            |role: &str| json!({ "kind": "manual", "provider": "manual", "min_role": role });
        // No manual trigger: no manual dispatch.
        assert_eq!(
            manual_dispatch(json!([{ "kind": "github_release", "github_repo": "acme/web-api" }])),
            None
        );
        assert_eq!(manual_dispatch(json!([])), None);
        assert_eq!(
            manual_dispatch(json!([manual("member")])),
            Some(AdminRole::Member)
        );
        assert_eq!(
            manual_dispatch(json!([manual("admin")])),
            Some(AdminRole::Admin)
        );
        assert_eq!(
            manual_dispatch(json!([manual("owner")])),
            Some(AdminRole::Owner)
        );
        // Saved before roles existed: admin and above, as before.
        assert_eq!(
            manual_dispatch(json!([{ "kind": "manual", "provider": "manual" }])),
            Some(AdminRole::Admin)
        );
        // Unreadable role fails closed to owners only.
        assert_eq!(
            manual_dispatch(json!([manual("root")])),
            Some(AdminRole::Owner)
        );
        // Several manual triggers: the most permissive applies.
        assert_eq!(
            manual_dispatch(json!([manual("owner"), manual("member")])),
            Some(AdminRole::Member)
        );
    }

    #[test]
    fn github_trigger_with_valid_ref_pattern_keeps_the_filter() {
        let rules = github_rules(json!({
            "kind": "github_release",
            "github_repo": "acme/web-api",
            "ref_pattern": "^v\\d+\\.\\d+\\.\\d+$"
        }));
        assert_eq!(rules.len(), 1);
        assert!(rules[0].ref_pattern.is_some());
    }

    #[test]
    fn github_trigger_with_invalid_ref_pattern_is_dropped_not_widened() {
        // Look-around is valid in JavaScript but not in Rust's regex crate.
        for bad in ["^v(?=1)\\d+$", "v\\d+", "^v(\\d+$"] {
            let rules = github_rules(json!({
                "kind": "github_release",
                "github_repo": "acme/web-api",
                "ref_pattern": bad
            }));
            assert!(rules.is_empty(), "{bad} must drop the rule, got {rules:?}");
        }
    }

    #[test]
    fn gitlab_trigger_with_invalid_ref_pattern_is_dropped_not_widened() {
        let cfg = json!({
            "triggers": [
                { "kind": "gitlab_tag", "gitlab_project": "acme/web", "ref_pattern": "^v(?=1)\\d+$" },
                { "kind": "gitlab_tag", "gitlab_project": "acme/web", "ref_pattern": "^v\\d+$" },
                { "kind": "gitlab_branch", "gitlab_project": "acme/web", "branch": "main" }
            ]
        });
        let rules = extract_gitlab_triggers("web-api", "production", &cfg);
        assert_eq!(rules.len(), 2, "only the two valid rules survive");
        assert!(rules.iter().all(|r| r.ref_pattern.is_some()));
        let tag = rules
            .iter()
            .find(|r| r.kind == "gitlab_tag")
            .expect("tag rule");
        let pat = tag.ref_pattern.as_ref().expect("pattern");
        assert!(pat.is_match("v1"));
        assert!(!pat.is_match("main"));
    }

    #[test]
    fn github_release_fetch_carries_a_capped_asset_wait() {
        let fetch = |extra: Value| {
            let mut f = json!({ "source": "github_release", "image": "acme/site" });
            f.as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            match extract_fetch_source(&json!({ "fetches": [f] }), &HashMap::new()) {
                Some(FetchSource::GitHubRelease {
                    asset_wait_secs, ..
                }) => asset_wait_secs,
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(fetch(json!({})), 0);
        assert_eq!(fetch(json!({ "asset_wait_secs": 600 })), 600);
        assert_eq!(
            fetch(json!({ "asset_wait_secs": 999_999 })),
            deploymatic_targets::fetch::MAX_ASSET_WAIT_SECS
        );
        assert_eq!(fetch(json!({ "asset_wait_secs": "10" })), 0);
    }

    #[test]
    fn https_fetch_headers_take_text_or_a_stored_secret() {
        use deploymatic_targets::fetch::{FetchHeader, FetchHeaderValue};
        let secrets = HashMap::from([("gl-token".to_owned(), "glpat-1".to_owned())]);
        let val = json!({ "fetches": [{
            "source": "https",
            "url": "https://dl.example.com/a.tgz",
            "headers": [
                { "name": "PRIVATE-TOKEN", "secret": "gl-token" },
                { "name": "Accept", "value": "application/octet-stream" },
                { "name": "X-Gone", "secret": "deleted" },
                { "name": "", "value": "ignored" }
            ]
        }] });
        let Some(FetchSource::Https { headers, .. }) = extract_fetch_source(&val, &secrets) else {
            panic!("expected an HTTPS fetch");
        };
        assert_eq!(headers.len(), 3);
        match &headers[0] {
            FetchHeader {
                name,
                value: FetchHeaderValue::Secret(s),
            } if name == "PRIVATE-TOKEN" => assert_eq!(s.resolve(), Ok("glpat-1")),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            headers[1],
            FetchHeader {
                name: "Accept".into(),
                value: FetchHeaderValue::Text("application/octet-stream".into()),
            }
        );
        // A deleted secret stays referenced, so the fetch fails instead of
        // going out without it.
        match &headers[2].value {
            FetchHeaderValue::Secret(s) => assert!(s.resolve().is_err()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_configuration_file_can_use_a_stored_secret() {
        let yaml = r#"
server: {listen: 127.0.0.1:1, database: /tmp/x.db, cosign_binary: /usr/bin/cosign}
issuers: {github: {url: "https://token.actions.githubusercontent.com"}}
projects:
  app:
    artifact:
      image: ghcr.io/o/app
      version_pattern: '^v\d+$'
      cosign: {identity: https://x.example/i, issuer: https://token.actions.githubusercontent.com}
    environments:
      prod:
        allow:
          - {issuer: github, audience: a, claims: {sub: s}}
        target: {type: script, command: [/bin/true]}
        then:
          - name: web
            target: {type: cloudflare_pages, account_id: 0123456789abcdef0123456789abcdef, project: site, api_token_secret: cf}
"#;
        let base = Config::from_yaml(yaml).expect("config");
        assert_eq!(
            config_secrets(&base),
            [("cf".to_owned(), "app/prod".to_owned())]
        );
        let store = Store::open_in_memory().expect("store");
        let token = || {
            let mut cfg = build_effective_config(&base, &store).config;
            let found = config_targets_mut(&mut cfg).find_map(|t| match t {
                Target::CloudflarePages { api_token, .. } => api_token.clone(),
                _ => None,
            });
            found.expect("reference")
        };
        // Not saved yet: the deploy will fail and say which one is missing.
        assert!(token().resolve().is_err());
        store
            .upsert_managed_secret("cf", "tok", 1, "a@example.com")
            .expect("save");
        assert_eq!(token().resolve(), Ok("tok"));
    }

    #[test]
    fn stored_secrets_resolve_for_https_fetch_and_webhook_targets() {
        let secrets = HashMap::from([("artifact-token".to_owned(), "tok-123".to_owned())]);
        let token = |name: &str| {
            let val = json!({ "fetches": [{ "source": "https", "url": "https://dl.example.com/a.tgz", "auth_secret": name }] });
            match extract_fetch_source(&val, &secrets) {
                Some(FetchSource::Https { auth_token, .. }) => auth_token,
                other => panic!("unexpected {other:?}"),
            }
        };
        let found = token("artifact-token").expect("reference");
        assert_eq!(found.resolve(), Ok("tok-123"));
        // A reference to a secret that is gone stays, so the deploy fails
        // instead of downloading without credentials.
        let gone = token("deleted").expect("reference");
        assert!(
            gone.resolve()
                .expect_err("secret is gone")
                .contains("does not exist")
        );
        assert!(token("").is_none());

        let hook = |config: Value| {
            convert_managed_target(
                &ManagedTargetRecord {
                    name: "hook".into(),
                    kind: "webhook".into(),
                    config_json: config.to_string(),
                    ssh_key_name: None,
                    updated_at: 0,
                    updated_by: "t".into(),
                },
                &HashMap::from([("hook-key".to_owned(), "k".to_owned())]),
            )
        };
        match hook(json!({ "url": "https://hooks.example.com/d", "secret_ref": "hook-key" })) {
            Some(Target::Webhook {
                signing_secret: Some(s),
                secret_env: None,
                ..
            }) => {
                assert_eq!(s.resolve(), Ok("k"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match hook(json!({ "url": "https://hooks.example.com/d" })) {
            Some(Target::Webhook {
                signing_secret: None,
                ..
            }) => {}
            other => panic!("unexpected {other:?}"),
        }

        let pages = convert_managed_target(
            &ManagedTargetRecord {
                name: "site".into(),
                kind: "cloudflare_pages".into(),
                config_json: json!({
                    "account_id": "0123456789abcdef0123456789abcdef",
                    "project": "my-site",
                    "branch": null,
                    "secret_ref": "cf",
                })
                .to_string(),
                ssh_key_name: None,
                updated_at: 0,
                updated_by: "t".into(),
            },
            &HashMap::from([("cf".to_owned(), "cf-token".to_owned())]),
        );
        match pages {
            Some(Target::CloudflarePages {
                api_token: Some(token),
                branch: None,
                ..
            }) => assert_eq!(token.resolve(), Ok("cf-token")),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Backend with Helm and then frontend, each with its image, as doomus deploys.
    fn joint(edit: impl FnOnce(&mut Value)) -> Option<Project> {
        let cfg = Config::from_yaml(BASE).expect("config");
        let mut config = json!({
            "triggers": [{
                "kind": "github_oidc", "issuer": "github", "github_repo": "acme/web-api",
                "sub": "repo:acme/web-api:ref:refs/heads/main",
                "claims": { "repository_id": "42" }
            }],
            "fetches": [
                { "source": "oci", "image": "ghcr.io/acme/web-api", "tag": "{{version_number}}",
                  "cosign": { "identity": "https://github.com/acme/web-api/.github/workflows/build.yml@refs/heads/main" } },
                { "source": "oci", "image": "ghcr.io/acme/web-api-site", "cosign": { "identity": "" } }
            ],
            "deliveries": [
                { "environment": "production", "target": "api" },
                { "environment": "staging", "target": "other" },
                { "environment": "production", "target": "my_site", "artifact": "ghcr.io/acme/web-api-site" },
                { "environment": "production", "target": "my-site" }
            ]
        });
        edit(&mut config);
        let targets = ["api", "other", "my_site", "my-site"]
            .map(|n| (n.to_owned(), script_target()))
            .into();
        convert_managed_project(&project(config), &cfg, &targets, "aud").map(|(_, p)| p)
    }

    #[test]
    fn deliveries_to_one_environment_run_in_order() {
        let p = joint(|_| ()).expect("converts");
        assert_eq!(p.artifact.tag.as_deref(), Some("{{version_number}}"));
        assert!(p.environments["staging"].then.is_empty());
        let env = &p.environments["production"];
        let names: Vec<_> = env.then.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["my-site", "my-site-2"]);
        let site = env.then[0].artifact.as_ref().expect("own artifact");
        assert_eq!(site.image, "ghcr.io/acme/web-api-site");
        assert_eq!(site.tag.as_deref(), Some("{{version}}"));
        assert!(site.cosign.is_none(), "signed as the project's artifact");
        assert!(env.then[1].artifact.is_none());
        assert_eq!(
            env.allow[0].claims,
            BTreeMap::from([
                ("repository_id".to_owned(), "42".to_owned()),
                (
                    "sub".to_owned(),
                    "repo:acme/web-api:ref:refs/heads/main".to_owned()
                ),
            ])
        );
    }

    #[test]
    fn a_step_that_cannot_run_leaves_its_environment_out() {
        for broken in [
            json!({ "environment": "production", "target": "gone" }),
            json!({ "environment": "production", "target": "my-site", "artifact": "ghcr.io/acme/unlisted" }),
        ] {
            let p = joint(|c| c["deliveries"][3] = broken).expect("converts");
            assert!(!p.environments.contains_key("production"));
            assert!(p.environments.contains_key("staging"));
        }
        // The first target delivers what the project is: its first fetch.
        let p = joint(|c| c["deliveries"][0]["artifact"] = json!("ghcr.io/acme/web-api-site"))
            .expect("converts");
        assert!(!p.environments.contains_key("production"));
    }

    #[test]
    fn an_oidc_trigger_with_unusable_claims_authorizes_nobody() {
        for claims in [
            json!({ "repository_id": 42 }),
            json!({ "repository_id": "" }),
            json!({ "aud": "other" }),
            json!({ "sub": "repo:acme/other:ref:refs/heads/main" }),
            json!("repository_id"),
        ] {
            let p = joint(|c| c["triggers"][0]["claims"] = claims.clone()).expect("converts");
            assert!(p.environments["production"].allow.is_empty(), "{claims}");
        }
    }

    #[test]
    fn a_fixed_or_malformed_tag_drops_the_project() {
        for tag in [json!("latest"), json!("{{version}}/x"), json!(1)] {
            assert!(joint(|c| c["fetches"][0]["tag"] = tag).is_none());
        }
    }
}
