# deployer — overview (2026-12-24)

A self-hosted deploy server, branded **DeployMatic** in the admin UI. It is built around
an explicit **4-stage pipeline**:

```
01 TRIGGER ──► 02 FETCH ──► 03 TRANSFORM ──► 04 TARGETS (delivery)
```

1. **Trigger**: an external event or an operator action requests a deploy. Sources:
   - An OIDC JWT on `POST /v1/deploys`.
   - HMAC-verified GitHub `deployment`/release webhooks, GitLab webhooks or custom
     HMAC webhooks.
   - A manual dispatch from the admin UI.

   `core/policy` is the sole authority deciding whether an identity may deploy that
   project to that environment.
2. **Fetch**: validates `version` against `version_pattern` and resolves the artifact
   once, to an immutable digest or checksum. It verifies provenance (`cosign` or a
   checksum) and retrieves one of:
   - An OCI image.
   - ORAS layers.
   - GitHub Release assets, with an optional wait for assets uploaded after `published`.
   - A verified HTTPS archive.
3. **Transform**: optional, sandboxed, shell-free preparation of the fetched files:
   - `extract_tar` (including `.tar.gz`) and `extract_zip`.
   - `subdir`, `strip_prefix` and `rename`.
   - Sandboxed QuickJS `js`.

   Strict bounds apply: no path traversal, no links or devices, and limits on file count
   and size.
4. **Targets**: hand the digest-pinned reference or the transformed tree to the
   destination: `ssh`, `compose`, `s3` + CloudFront, `kubernetes`, `helm`, `webhook` or
   `script`. S3 supports Cache-Control, no-cache globs and object ACLs.

## Security & Architecture Invariants

- Authorization by declarative policy in `core/policy` (pure, zero I/O).
- Deploy by immutable digest or checksum, never by a mutable tag.
- Zero shell execution anywhere. Commands use explicit argument lists and scrubbed
  environments.
- A serialized queue per `(project, environment)`, so deploys never overlap.
- A single-binary embedded SPA (Vite+ / jq79) under a strict CSP
  (`script-src 'self'; style-src 'self'`).
- Every configuration mutation is recorded in the append-only `admin_audit_log`. This
  includes targets that are deleted automatically.
- Managed secrets (Keys → Secrets) live in the SQLite store (file mode `0600`). Their
  values are never returned by the API, shown in the UI, logged or audited; config only
  holds references, resolved at runtime sync.

## Status (2026-12-24)

- **Phases 0–3 (done)**:
  - Core, all 7 targets, RBAC, notifications, rate limiting, metrics, `SIGHUP` reload
    and release CI.
  - Local smoke tests.
- **Phase 4: 4-stage pipeline (done)**:
  - The Transform stage, including tar.gz and zip extraction.
  - The GitHub Release and HTTPS archive fetchers.
  - Live runtime sync of UI-managed deploys and targets (`server/src/runtime_overlay.rs`).
  - The GitHub App manifest flow and the GitLab integration.
- **Phase 5: admin UI redesign (done, 2026-12-10 → 2026-12-11)**:
  - DeployMatic identity and a mobile-first design system.
  - Passkeys and the new sign-in.
  - Messaging notifications.
  - The four-step deploy builder: cards, sub-modals, a header with name and environment,
    and template variable suggestions.
- **Target ownership (done, 2026-12-11)**:
  - Targets belong to their deploy and are created and edited in step 4.
  - Targets no deploy uses are deleted, and shared targets are flagged.
  - The Targets page became Keys (SSH keypairs).
- **Secrets (done, 2026-12-11)**:
  - Keys → Secrets: named values stored server-side, write-only from the UI.
  - Used as the bearer access token of an HTTPS fetch and as the signing secret of a
    webhook target. A secret in use cannot be deleted.
- **Passkey sign-in without email (done, 2026-12-11)**:
  - Discoverable (resident) passkeys: the browser offers the saved passkeys and the
    server finds the account from the credential.
  - Older passkeys and security keys without resident credentials still work by typing
    the email first.
  - A corrupt stored passkey is skipped instead of blocking the account.
- **One-line setup (done, 2026-12-11)**:
  - `docs/setup.sh`, served from GitHub Pages: install, reinstall, update or uninstall,
    checked against `SHA256SUMS.txt`, with optional systemd setup. Linked from the landing.
- **Updates, phase 1: version and update notice (done, 2026-12-12)**:
  - `deployer --version`; the running version in the admin panel.
  - A background check of the latest GitHub release (every 12 h, off with
    `DEPLOYER_UPDATE_CHECK=off`), an owner banner and an Admin → Version page with the
    update command. Nothing is downloaded or installed by the server.
  - Phases 2 and 3 are planned in [updates.md](updates.md).
- **Updates, phase 2: signed releases (done, 2026-12-12)**:
  - Keyless Sigstore signature of `SHA256SUMS.txt`, verified by `setup.sh`.
  - A signed multi-arch container image on GHCR, by digest.
  - First exercised by the next release.
- **Helm chart (done, 2026-12-12)**:
  - `deploy/helm/deploymatic`, published signed to
    `oci://ghcr.io/jgermade/charts/deploymatic` by each release, pinned to the release
    image by digest. Per-namespace RBAC for the `kubernetes` and `helm` targets; the
    release namespace is refused unless explicitly allowed.
  - The image now includes `cosign`, `kubectl` and `helm` (Helm 4) and runs as UID 10001.
- **Rename `deployer` → `deploymatic` (done, 2026-12-12; ships in the release after
  v0.2.7)**: binary, crates, service, user, paths, `DEPLOYMATIC_*` variables,
  `X-Deploymatic-*` headers, metrics. `setup.sh update` migrates systemd installs;
  Docker and chart upgrade notes in the README.
- **Landing**: the pipeline section cycles through coherent combinations of the
  supported types per stage.
- **Install methods and setup mode (done, 2026-12-14; ships in the release after
  v0.2.9)**:
  - `setup.sh` installs as a binary (optional systemd service), as a Docker container
    (signed image by digest) or with Helm (signed chart), asks for the domain and
    writes a configuration with no projects.
  - `issuers` and `projects` are optional in the config schema, so a fresh install
    boots straight into setup mode.
  - The setup token is generated in a terminal (`deploymatic setup-token`), stored
    hashed in SQLite with a 1-hour expiry, and consumed when setup completes; the
    server no longer prints it in its log.
  - The Helm chart takes `domain` and no longer requires `issuers`/`projects`.
- **Cloudflare Pages target (done, 2026-12-24; ships in the release after v0.2.14)**:
  - `cloudflare_pages` publishes an artifact's files with a direct upload, from YAML or
    the admin panel. The store schema goes to v7.
- **Updates from the panel for Helm installs (done, 2026-12-24; ships in the next
  release, off by default)**:
  - `selfUpdate.enabled` in the chart; see [updates.md](updates.md).
- **Next**:
  - Try the `cloudflare_pages` target against a real Cloudflare project (so far only a
    fake API).
  - Try a Helm self-update between two published releases on a test cluster before
    enabling it in production.
  - Webhook target options (headers, method, payload template). Pending user approval,
    because they change the config schema.
  - Deciding whether the server should reject shared targets.
  - External smoke tests: `cosign`, a live Kubernetes/Helm cluster, AWS S3/CloudFront,
    and a live GitHub App with the Release asset wait.
  - Cut a release to validate the signing, image and chart jobs, and make the GHCR
    packages (`deploymatic`, `charts/deploymatic`) public.
  - A Docker build in CI, so the Dockerfile breaks before a release (pending approval:
    it changes `.github/workflows/`).
  - Move the `helm` target from `--atomic` to `--rollback-on-failure` once Helm 3
    support is dropped (Helm 4 warns that `--atomic` is deprecated).
  - The one-click update for systemd installs (see [updates.md](updates.md)).
  - Exercise `setup.sh --method docker` and `--method helm` against the first release
    that has `setup-token` (no Docker daemon or cluster in the dev container).
  - Lint `deploy/helm/deploymatic/ci/minimal-values.yaml` in the release workflow too
    (pending approval: it changes `.github/workflows/`).

## Schedule

```mermaid
gantt
    title deployer plan (2026-12-24)
    dateFormat YYYY-MM-DD
    section Done
    Core, 7 targets, RBAC, metrics, release CI      :done, p0, 2026-12-04, 1d
    4-stage pipeline, fetchers, runtime sync        :done, p4, 2026-12-05, 5d
    Admin UI redesign (DeployMatic)                 :done, p5, 2026-12-10, 2d
    Target ownership in deploys, Keys page          :done, p5b, 2026-12-11, 1d
    Secrets in Keys (fetch token, webhook signing)  :done, p5c, 2026-12-11, 1d
    Passkey sign-in without email                   :done, p5d, 2026-12-11, 1d
    One-line setup script and landing               :done, p5e, 2026-12-11, 1d
    Version and update notice (updates phase 1)     :done, u1, 2026-12-12, 1d
    Cloudflare Pages target                         :done, cf, 2026-12-24, 1d
    Self-update for Helm installs                   :done, u4, 2026-12-24, 1d
    section Next
    Cloudflare Pages against a real project         :cf2, after cf, 1d
    Helm self-update between published releases     :u4b, 2026-12-25, 2d
    Webhook target options (needs approval)         :p6a, 2026-12-15, 2d
    Shared-target policy decision                   :p6b, 2026-12-15, 1d
    External smoke tests (cosign/k8s/S3/GH App)     :p6c, after p6a, 3d
    Signed releases and container image             :done, u2, 2026-12-12, 1d
    Helm chart on GHCR, kubectl and helm in image   :done, hc, 2026-12-12, 1d
    Rename deployer to deploymatic, migration       :done, rn, 2026-12-12, 1d
    First release under the new name                :rn2, 2026-12-15, 1d
    Install methods (binary/docker/helm), setup mode :done, sm, 2026-12-14, 1d
    First signed release                            :u2d, 2026-12-15, 1d
    Release validating docker/helm installs         :sm2, after u2d, 1d
    One-click update for systemd installs           :u3, after u2d, 4d
```
