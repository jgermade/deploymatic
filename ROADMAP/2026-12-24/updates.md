# Updating DeployMatic from the admin panel

Goal: an owner can see that a newer release exists and, where it is safe, apply it from
the admin panel, without giving the web process the right to replace its own binary.

## Constraints

- The service runs as the unprivileged `deployer` user under `ProtectSystem=strict`
  (`deploy/deployer.service`), so it cannot rewrite `/usr/local/bin/deployer`. This is
  intended: a compromised web process must not be able to swap the binary.
- An "Update" button is equivalent to running code as root, so the web process may only
  *request* an update; a separate privileged unit performs it.
- In containers (Docker, Kubernetes, Helm) the binary is part of the image. An instance
  must never deploy its own release: the deploy would stop the process running it and
  leave a Helm release in `pending-upgrade`.
- `SHA256SUMS.txt` comes from the same release as the archive: it detects corruption,
  not a tampered release. Automatic updates need signed releases first.

## Phase 1: version and update notice (done, 2026-12-12)

- `deployer --version`, and the running version in `/api/admin/state` (signed-in users
  only).
- Background check every 12 hours (1 hour after a failure) of where
  `github.com/jgermade/deploymatic/releases/latest` redirects. No API, no token, nothing
  downloaded. Disabled with `DEPLOYER_UPDATE_CHECK=off`.
- Owner banner (dismissable per version) and Admin → Version with the running and latest
  versions, the last check and the `setup.sh update` command.
- `setup.sh` reads the installed version from `deployer --version` when available.

## Phase 2: signed releases (done, 2026-12-12; first exercised by the next release)

- `release.yml` signs `SHA256SUMS.txt` keylessly with cosign v3.1.6 (built with
  `go install` from the pinned module, no third-party action) and publishes
  `SHA256SUMS.txt.sigstore.json`. Signer identity: this repository's
  `release.yml` at `refs/heads/main` (dispatched release) or `refs/tags/vX.Y.Z`.
- `setup.sh` verifies the bundle when `cosign` is installed and refuses an invalid one.
  Releases newer than v0.2.4 without a bundle are refused (no silent downgrade to
  checksum-only); `--require-signature` also refuses when `cosign` is missing.
- The release also publishes a multi-arch image (`linux/amd64`, `linux/arm64`, native
  builds pushed by digest) to `ghcr.io/jgermade/deploymatic`, tagged with the release
  and `latest`, signed by digest, with the digest in the release asset `IMAGE.txt`.
- Open: the GHCR package is private when first created; make it public once, in the
  package settings.

## Phase 3: one-click update for systemd installs

- The web process (owner role, fresh passkey confirmation, audited) writes an update
  request with the target version to `/var/lib/deployer/update-request`.
- `deployer-update.path` watches that file and starts `deployer-update.service` (root,
  oneshot), which: downloads the archive, verifies checksum and signature, keeps the
  current binary as `deployer.prev`, swaps atomically, restarts `deployer`, checks
  `/healthz`, and rolls back to `deployer.prev` if the check fails.
- The result is written to a status file the panel shows after the restart.
- `setup.sh --service` installs both units; installs without them keep the phase 1
  notice.
- Docker: notice only, optionally a button that triggers an external pipeline
  (e.g. a GitHub `workflow_dispatch`) instead of updating in place.

## Phase 4: update button for Helm installs (done, 2026-12-24)

- Off by default (`selfUpdate.enabled`). The web process may only patch one ConfigMap; an
  updater Deployment with its own service account starts a Job that verifies the signed
  chart and runs `helm upgrade`.
- Owner role, passkey confirmation, audit entry, refused while a deploy runs.
- The database is backed up first and restored by the previous version when a rolled back
  update had migrated it.
- Releases that change the chart's Roles stay manual: the updater cannot escalate.
- Open: an update between two published releases (the first two that carry this).

## Schedule

```mermaid
gantt
    title Updating DeployMatic from the admin panel
    dateFormat YYYY-MM-DD
    section Phase 1
    Version, update check, notice, Version page   :done, u1, 2026-12-12, 1d
    section Phase 2
    Keyless-signed SHA256SUMS in release.yml      :done, u2, 2026-12-12, 1d
    Signature check in setup.sh                   :done, u2b, 2026-12-12, 1d
    Signed container image by digest              :done, u2c, 2026-12-12, 1d
    First signed release (validates the workflow) :u2d, 2026-12-15, 1d
    section Phase 3
    Update request API (owner, passkey, audit)    :u3, after u2d, 2d
    deployer-update.path/.service with rollback   :u3b, after u3, 2d
    Status in the panel, setup.sh --service       :u3c, after u3b, 1d
    section Phase 4
    Helm self-update (chart, updater, panel)      :done, u4, 2026-12-24, 1d
    Update between two published releases         :u4b, 2026-12-25, 2d
```

## Risks

- The Helm updater can write Secrets in its namespace: keep DeployMatic in its own.

- GitHub changes the `releases/latest` redirect: the check fails quietly and retries; the
  panel shows "Not checked yet" and the last successful check.
- A root helper is a new privileged surface: keep it a fixed oneshot with no input but a
  validated `vX.Y.Z` version, and no shell interpolation.
