# DeployMatic

DeployMatic (binary and crates: `deployer`) is a small deploy server: deploy requests are authenticated with OIDC tokens (e.g.
GitHub Actions), authorized by a declarative policy, the artifact is verified with
cosign and deployed **by digest** to the target declared in the server's own
configuration (SSH, docker compose, S3, script).

Status: phases 0–2 done (OIDC, policy, digest resolution, cosign, audit, HTTP
API, and the compose, ssh, s3 and script targets). See the
[current plan](ROADMAP/2026-12-04/overview.md).

```bash
cargo run -- check-config examples/deployer.yaml
```

```bash
cargo run -- serve examples/deployer.yaml
```

Requesting a deploy from CI:

```bash
curl -X POST https://deploy.example.com/v1/deploys \
  -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"project":"my-app","environment":"production","version":"v1.2.3"}'
```

The server speaks plain HTTP; put it behind a TLS-terminating reverse proxy.

## Local development

Run the server together with [Mailpit](https://mailpit.axllent.org/) (no Docker
required) to test the admin panel, email OTP codes, and WebAuthn passkeys on
`localhost`:

```bash
make i up   # alias for `make install up`: checks Rust/tools, installs Mailpit if needed, and starts Mailpit + deployer
```

On first boot (when `.tmp/deployer.db` has no `owner` yet), deployer starts in
**setup mode** and prints a one-time setup token in the terminal. Open
`http://localhost:8787` (redirects to `/setup`), paste the token, enter your
owner email (SMTP is pre-filled for Mailpit), and confirm with the 6-digit OTP
code captured in the Mailpit web UI at `http://127.0.0.1:8025`. Use
`make clean-tmp` to reset `.tmp/deployer.db` and re-run setup.

## Targets

Every target receives the artifact pinned by digest (`image@sha256:…`), never a tag.
Helper programs (`docker`, `ssh`) are looked up in `/usr/local/bin`, `/usr/bin`
and `/bin`, not `PATH`.

- **script** — runs `command… <image@digest> <version>` with `DEPLOYER_*`
  environment variables (`DEPLOYER_IMAGE`, `DEPLOYER_VERSION`, `DEPLOYER_DIGEST`,
  `DEPLOYER_PROJECT`, `DEPLOYER_ENVIRONMENT`, `DEPLOYER_DEPLOY_ID`).
- **compose** — the compose file must use `image: ${DEPLOYER_IMAGE}`; deployer checks
  `docker compose config --images` contains the pinned image, then runs `pull` and
  `up --detach --wait`.
- **ssh** — `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -l <user> -- <host>
  command… <image@digest> <version>` with the server's own key. Pin the key on the
  destination with `command="/usr/local/bin/deploy-wrapper"` in `authorized_keys`;
  the wrapper reads `SSH_ORIGINAL_COMMAND`. Remote words must be shell-safe.
- **s3** — the artifact is an OCI artifact with one layer per file, e.g.
  `oras push ghcr.io/owner/site:v1 index.html css/site.css` followed by
  `cosign sign`. Files are uploaded under `prefix`, objects under `prefix` that are
  not in the artifact are deleted, and CloudFront is invalidated if configured.
  AWS credentials come from the host (instance role, environment or profile).

- **webhook** — sends a JSON `POST` carrying `image@digest` and `digest` to an
  `https://` URL, optionally signed with HMAC-SHA256 (`X-Deployer-Signature`)
  via `secret_env`, with redirects disabled.
- **kubernetes** — runs `kubectl set image <workload> <container>=<image@digest>`
  and waits for `kubectl rollout status`.
- **helm** — runs `helm upgrade --install --atomic --wait` pinning `<image@digest>`
  and/or `<digest>` via `--set-string`.

## Install

```bash
curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh
```

[`docs/setup.sh`](docs/setup.sh) offers to install, reinstall, update or uninstall
`/usr/local/bin/deployer` (Linux x86_64/arm64, macOS Apple silicon). Every archive is
checked against the release's `SHA256SUMS.txt`. Pass the action to skip the menu, e.g.
`… | sh -s -- update`; see `sh setup.sh --help` for `--version`, `--prefix`,
`--service` (systemd unit, user and `/etc/deployer`), `--purge`, `--require-signature`
and `--yes`.

`deployer --version` prints the running version. The admin panel shows it too, and
checks the latest GitHub release every 12 hours (only the public `releases/latest`
redirect; nothing is downloaded). Owners see a notice and the update command under
Admin → Version. Set `DEPLOYER_UPDATE_CHECK=off` to disable the check.

### Verifying a release

Releases after v0.2.4 are signed with [Sigstore](https://www.sigstore.dev/) by the
release workflow itself (keyless: no signing key exists to leak). `SHA256SUMS.txt` comes
with `SHA256SUMS.txt.sigstore.json`; `setup.sh` verifies it when `cosign` is installed
and refuses a newer release without a signature. By hand:

```bash
cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Deployment

- **systemd**: copy the release binary to `/usr/local/bin/deployer`, place your
  config at `/etc/deployer/deployer.yaml` (and optional secrets in
  `/etc/deployer/env`), and install [`deploy/deployer.service`](deploy/deployer.service).
- **Docker**: from the first release after v0.2.4, each release publishes a signed multi-arch image
  (`linux/amd64`, `linux/arm64`) to `ghcr.io/jgermade/deploymatic`, tagged with the
  release and `latest`. Its digest is in the release's `IMAGE.txt`; run it by digest and
  verify it first:

  ```bash
  cosign verify ghcr.io/jgermade/deploymatic@sha256:<digest> \
    --certificate-identity-regexp '^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  Or build it yourself with `docker build -t deployer .`. The image includes `cosign`
  (`/usr/local/bin/cosign`), `kubectl` and `helm`, and runs as UID/GID 10001. Mount
  `/etc/deployer` (read-only config) and `/var/lib/deployer` (SQLite database, owned
  by 10001; volumes from older self-built images need a `chown`).
- **Kubernetes**: from the next release, each release also publishes a signed Helm
  chart that runs the release image by digest:

  ```bash
  helm install deploymatic oci://ghcr.io/jgermade/charts/deploymatic \
    --version <version> --namespace deploymatic --create-namespace -f values.yaml
  ```

  See [`deploy/helm/deploymatic`](deploy/helm/deploymatic/README.md) for values and
  for granting deploy rights in other namespaces.

Repository conventions:

- [`AGENTS.md`](AGENTS.md) and [`STACK.md`](STACK.md) — rules for agents and humans.
- [`ROADMAP/`](ROADMAP/) — project plan by date, with Mermaid Gantt diagrams.
- [`RECORD/`](RECORD/) — project memory (`.WIP` append-only, `.completed` read-only).
