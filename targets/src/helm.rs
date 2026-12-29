//! Helm deploy target (`helm upgrade --install --atomic --wait`).
//!
//! Pins the release to the verified digest using `--set-string` so Helm never
//! coerces versions or digests into YAML scalars.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deploymatic_artifact::RegistryCredentials;

use crate::Job;
use crate::process::{self, Spec};

pub struct TargetSpec<'a> {
    pub release: &'a str,
    pub namespace: &'a str,
    pub chart: &'a str,
    pub chart_version: Option<&'a str>,
    pub reuse_values: bool,
    pub values_files: &'a [PathBuf],
    pub set_image: Option<&'a str>,
    pub set_digest: Option<&'a str>,
    pub set_version: Option<&'a str>,
    pub kubeconfig: Option<&'a Path>,
    pub context: Option<&'a str>,
}

pub async fn run(
    helm: &Path,
    spec: &TargetSpec<'_>,
    job: &Job,
    timeout: Duration,
    registries: &RegistryCredentials,
) -> Result<(), String> {
    // Lives until helm is done: deleted when dropped.
    let registry_config = match spec.chart.strip_prefix("oci://") {
        Some(chart) => registries
            .docker_config_for_image(chart)
            .map_err(|e| format!("cannot write the chart registry credentials: {e}"))?,
        None => None,
    };
    let timeout_secs = timeout.as_secs().max(1);
    let mut args: Vec<OsString> = vec![
        OsString::from("upgrade"),
        // With `reuse_values` a release that is not there is a mistake (a typo in its
        // name or namespace), not something to install with the chart's defaults.
        OsString::from(if spec.reuse_values {
            "--reset-then-reuse-values"
        } else {
            "--install"
        }),
        OsString::from("--atomic"),
        OsString::from("--wait"),
        OsString::from("--timeout"),
        OsString::from(format!("{timeout_secs}s")),
        OsString::from("--namespace"),
        OsString::from(spec.namespace),
    ];

    if let Some(kc) = spec.kubeconfig {
        args.push(OsString::from("--kubeconfig"));
        args.push(kc.as_os_str().to_owned());
    }
    if let Some(ctx) = spec.context {
        args.push(OsString::from("--kube-context"));
        args.push(OsString::from(ctx));
    }
    if let Some(auth) = &registry_config {
        args.push(OsString::from("--registry-config"));
        args.push(auth.file().into_os_string());
    }
    if let Some(version) = spec.chart_version {
        args.push(OsString::from("--version"));
        args.push(OsString::from(
            job.trigger.render_template(version, &job.version),
        ));
    }
    for vf in spec.values_files {
        args.push(OsString::from("-f"));
        args.push(vf.as_os_str().to_owned());
    }
    if let Some(key) = spec.set_image {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.reference())));
    }
    if let Some(key) = spec.set_digest {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.digest)));
    }
    if let Some(key) = spec.set_version {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.version)));
    }
    args.push(OsString::from(spec.release));
    args.push(OsString::from(spec.chart));

    let proc_timeout = timeout.saturating_add(Duration::from_secs(15));
    job.log.note(describe(spec, job));
    let output = process::run(Spec::new(helm, proc_timeout).args(args))
        .await
        .map_err(|e| format!("helm upgrade failed: {e}"))?;
    job.log.note(match revision(&output.stdout) {
        Some(n) => format!("helm: deployed and ready, revision {n}"),
        None => "helm: deployed and ready".to_owned(),
    });
    Ok(())
}

/// What is about to change, for the deploy's log.
fn describe(spec: &TargetSpec<'_>, job: &Job) -> String {
    let version = spec.chart_version.map_or(String::new(), |v| {
        format!(" {}", job.trigger.render_template(v, &job.version))
    });
    let values = if spec.reuse_values {
        "keeping the installed values"
    } else {
        "with the values configured here"
    };
    let sets: Vec<String> = [
        (spec.set_image, job.reference()),
        (spec.set_digest, job.digest.clone()),
        (spec.set_version, job.version.clone()),
    ]
    .into_iter()
    .filter_map(|(key, value)| key.map(|k| format!(", {k}={value}")))
    .collect();
    format!(
        "helm: release {} in {}, chart {}{version}, {values}{}",
        spec.release,
        spec.namespace,
        spec.chart,
        sets.concat()
    )
}

/// The revision in helm's summary. What comes after `NOTES:` is the chart's text.
fn revision(stdout: &str) -> Option<u64> {
    stdout
        .lines()
        .take_while(|line| !line.starts_with("NOTES:"))
        .find_map(|line| line.strip_prefix("REVISION:")?.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::revision;

    #[test]
    fn the_revision_comes_from_the_summary_not_from_the_chart() {
        let out = "Release \"app\" has been upgraded.\nSTATUS: deployed\nREVISION: 14\nNOTES:\nREVISION: 99\n";
        assert_eq!(revision(out), Some(14));
        assert_eq!(revision("STATUS: deployed\nNOTES:\nREVISION: 99"), None);
    }
}
