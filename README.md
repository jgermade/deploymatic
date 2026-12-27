# DeployMatic

DeployMatic (binary `deploymatic`) is a small deploy server: deploy requests are authenticated with OIDC tokens (e.g.
GitHub Actions), authorized by a declarative policy, the artifact is verified with
cosign and deployed **by digest** to the target declared in the server's own
configuration (SSH, docker compose, S3, script).

Status: phases 0–2 done (OIDC, policy, digest resolution, cosign, audit, HTTP
API, and the compose, ssh, s3 and script targets). See the
[current plan](ROADMAP/2026-12-04/overview.md).

```bash
cargo run -- check-config examples/deploymatic.yaml
```

```bash
cargo run -- serve examples/deploymatic.yaml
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
make i up   # alias for `make install up`: checks Rust/tools, installs Mailpit if needed, and starts Mailpit + deploymatic
```

On first boot (when `.tmp/deploymatic.db` has no `owner` yet), deploymatic starts in
**setup mode** and `make up` prints a one-time setup token (valid for one hour; run
`make setup-token` for a new one). Open `http://localhost:8787` (redirects to
`/setup`) and paste the token: the owner email (`owner@example.com`) and the SMTP
settings for Mailpit (`127.0.0.1:1025`, no TLS) are pre-filled from
`examples/local.yaml`. Confirm with the 6-digit code captured in the Mailpit web UI at
`http://127.0.0.1:8025`. Use `make clean-tmp` to reset `.tmp/deploymatic.db` and re-run
setup.

## Targets

Every target receives the artifact pinned by digest (`image@sha256:…`), never a tag.
Helper programs (`docker`, `ssh`) are looked up in `/usr/local/bin`, `/usr/bin`
and `/bin`, not `PATH`.

- **script** — runs `command… <image@digest> <version>` with `DEPLOYMATIC_*`
  environment variables (`DEPLOYMATIC_IMAGE`, `DEPLOYMATIC_VERSION`, `DEPLOYMATIC_DIGEST`,
  `DEPLOYMATIC_PROJECT`, `DEPLOYMATIC_ENVIRONMENT`, `DEPLOYMATIC_DEPLOY_ID`).
- **compose** — the compose file must use `image: ${DEPLOYMATIC_IMAGE}`; deploymatic checks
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
- **cloudflare_pages** — publishes the same kind of files as `s3` to an existing
  Cloudflare Pages project with a direct upload (no Wrangler or Node), then waits until
  the deployment is live. Only files Cloudflare does not have are uploaded. Without
  `branch` it goes to production; any branch other than the project's production one
  makes a preview. `_headers` and `_redirects` are applied; Pages Functions
  (`_worker.js`, `functions/`) are refused. It needs an API token with the
  "Cloudflare Pages: Edit" permission: a secret stored in Keys → Secrets in the admin
  panel (`api_token_secret: <name>` in YAML), or an environment variable
  (`api_token_env`).
- **webhook** — sends a JSON `POST` carrying `image@digest` and `digest` to an
  `https://` URL, optionally signed with HMAC-SHA256 (`X-Deploymatic-Signature`)
  via `secret_env`, with redirects disabled.
- **kubernetes** — runs `kubectl set image <workload> <container>=<image@digest>`
  and waits for `kubectl rollout status`.
- **helm** — runs `helm upgrade --install --atomic --wait` pinning `<image@digest>`
  and/or `<digest>` via `--set-string`. For an `oci://` chart, `chart_version` pins its
  version (`{{version}}`, `{{version_number}}` or a fixed one; unset, the newest is used)
  and the `registries` credentials log in to a private one. `reuse_values: true` upgrades
  an existing release keeping the values it was installed with (without it, only
  `values_files` and the chart's defaults apply) and never installs a new one.

### Several deliveries in one deploy

`then` lists what follows an environment's `target`, in order, each with its own artifact
if it has one:

```yaml
artifact:
  image: ghcr.io/owner/app
  tag: '{{version_number}}' # image tag of version v1.2.3: 1.2.3 (default: {{version}})
environments:
  production:
    allow_github_deployments:
      - creators: ['github-actions[bot]']
    target: { type: helm, … } # the API
    then:
      - name: frontend
        artifact:
          image: ghcr.io/owner/app-web # same version; signed by the project's identity
        target: { type: cloudflare_pages, … }
```

In the panel, targets of the same environment run in the order they are listed: the first
delivers the first fetch, and each of the others that one or another image added in the
Fetches step. Its GitHub Actions trigger can also be limited to one workflow, and is to the
repository's ID when a connected GitHub App lists it (the `job_workflow_ref` and
`repository_id` claims).

Every artifact is resolved and its signature checked before the first delivery. A delivery
that fails stops the rest and fails the deploy; what already ran stays deployed. A rollback
from the panel repeats the digests of all of them.

## GitHub Deployments

A project with `github_repo` and `allow_github_deployments` deploys when a
[deployment](https://docs.github.com/en/rest/deployments/deployments) is created in that
repository for the environment (its `ref` is the version), and reports to it: queued, in
progress, and success or failure. It takes a GitHub App with the `deployment` event and
`deployments: write`: the one connected in the panel (Integrations), installed on the
repository's owner, or `github:` in YAML, which wins.

Deploys started in any other way create a deployment of their own to report to. DeployMatic
ignores the event of those, so they do not deploy twice.

A workflow can also create the deployment and ask for the deploy itself, with its OIDC
identity, so that `allow` decides which workflow may:

```json
{
  "project": "app", "environment": "production", "version": "v1.2.3",
  "github_deployment_id": 123, "github_token": "<GITHUB_TOKEN of the job>"
}
```

`POST /v1/deploys` with this reports to that deployment. `github_token` (optional) reads
private packages of `ghcr.io` during this deploy, instead of a credential in `registries`.
It needs `packages: read` and nothing else, and it stops working when the job ends, so the
job has to wait. It is sent to `ghcr.io` only, kept in memory (and in the temporary `0600`
file that cosign and Helm read) and never stored; a later rollback from the panel does not
have it. Create the deployment with the payload `{"deploymatic": "api"}`, so that its event
is not taken as a second request. Never put a token in that payload: anyone who can read the
repository can read it.

Whoever may create deployments in the repository can ask for any version that
`version_pattern` accepts and that is signed, older ones included. `creators` narrows it:
`github-actions[bot]` is any of its workflows with `deployments: write`.

## Install

```bash
curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh
```

[`docs/setup.sh`](docs/setup.sh) offers to install, reinstall, update or uninstall
DeployMatic in one of three ways (`--method`):

- **binary** (default): `/usr/local/bin/deploymatic` (Linux x86_64/arm64, macOS Apple
  silicon), optionally with a systemd service (`--service`: unit, user,
  `/etc/deploymatic`, `/var/lib/deploymatic`). Every archive is checked against the
  release's `SHA256SUMS.txt`.
- **docker**: the release's signed image, by digest, as the `deploymatic` container
  (`--restart unless-stopped`, port `127.0.0.1:8080` or `--port`), with the
  configuration in `/etc/deploymatic` and the data in the `deploymatic-data` volume.
- **helm**: the release's signed chart in the current `kubectl` context
  (`--namespace`, default `deploymatic`). It offers an ingress for the domain (the
  cluster's default IngressClass is detected) and finds its certificate: a TLS Secret
  in the namespace that covers the domain (wildcards included), else Traefik's default
  TLSStore certificate when it covers the domain, else a cert-manager ClusterIssuer,
  else a Traefik ACME resolver (Deployment or DaemonSet arguments); or pass `--tls-secret`, `--tls-issuer`,
  `--tls-certresolver` or `--no-tls`. When the cluster has none of them, it offers
  `--letsencrypt`: it installs cert-manager (pinned version) and a Let's Encrypt
  ClusterIssuer that answers HTTP-01 through the ingress class (the domain must point to
  the cluster and port 80 be reachable). Without a certificate, the ingress controller
  serves its self-signed default one.

A new install asks for the **domain** the admin panel is reached at
(`--domain deploy.example.com`; `localhost` for a local trial), writes a configuration
with the admin panel at `https://<domain>` and no projects yet, starts DeployMatic in
setup mode and prints a one-time setup token (see below). Pass the action to skip the
menu, e.g. `… | sh -s -- update`; see `sh setup.sh --help` for every option
(`--version`, `--prefix`, `--purge`, `--require-signature`, `--yes`…). Docker and Helm
installs need a release newer than v0.2.9.

### First start: setup mode

While no owner account exists, the admin panel only serves the setup page
(`https://<domain>/setup`). It asks for:

1. a **setup token** generated in a terminal on the server, valid for one hour (a new
   one replaces the previous one; only its hash is stored in the database):

   ```bash
   sudo -u deploymatic deploymatic setup-token /etc/deploymatic/deploymatic.yaml    # binary + systemd
   docker exec deploymatic deploymatic setup-token /etc/deploymatic/deploymatic.yaml # docker
   kubectl exec -n deploymatic deploy/deploymatic -- deploymatic setup-token /etc/deploymatic/deploymatic.yaml # helm
   ```

   `setup.sh setup-token` runs the right one for the installed method.
2. the **owner email** and the **SMTP settings**.

DeployMatic then emails a 6-digit code to the owner using those SMTP settings. Entering
it proves both the owner address and the SMTP configuration; only then are the owner
and the SMTP settings saved, and the owner is signed in.

Sessions last 8 hours from sign-in, or `admin.session_ttl_secs`. An owner can choose
another duration under Admin → Settings (1, 8 or 24 hours, 7 or 30 days), which takes
precedence over the file; choosing the "server default" goes back to it. A shorter
duration also applies to sessions already open.

Signing in is by email code or passkey, handled by
[passgate](https://github.com/jgermade/passgate). A code only works in the browser that
asked for it. In browsers with Device Bound Session Credentials (Chrome, on devices that
support them), the session is tied to the device: its cookie lasts 10 minutes, the
browser renews it with a key that does not leave the device, and a copied cookie soon
stops working. In the others the cookie lasts as long as the session.

Adding or removing a passkey and adding, changing or removing users ask to confirm it is
you, with a passkey or an emailed code, just before the change. So do the email settings,
once the account has a passkey. Updating the server needs a passkey.

`deploymatic --version` prints the running version. The admin panel shows it too, and
checks the latest GitHub release every 12 hours (only the public `releases/latest`
redirect; nothing is downloaded). Owners see a notice and the update command under
Admin → Version, where **Check for updates** looks again right away. Set `DEPLOYMATIC_UPDATE_CHECK=off` to disable the check. With the Helm
chart, `selfUpdate.enabled=true` lets owners install the update from there; see
[the chart's README](deploy/helm/deploymatic/README.md#updating-from-the-panel).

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

- **systemd**: copy the release binary to `/usr/local/bin/deploymatic`, place your
  config at `/etc/deploymatic/deploymatic.yaml` (and optional secrets in
  `/etc/deploymatic/env`), and install [`deploy/deploymatic.service`](deploy/deploymatic.service).
- **Docker**: from the first release after v0.2.4, each release publishes a signed multi-arch image
  (`linux/amd64`, `linux/arm64`) to `ghcr.io/jgermade/deploymatic`, tagged with the
  release and `latest`. Its digest is in the release's `IMAGE.txt`; run it by digest and
  verify it first:

  ```bash
  cosign verify ghcr.io/jgermade/deploymatic@sha256:<digest> \
    --certificate-identity-regexp '^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  Or build it yourself with `docker build -t deploymatic .`. The image includes `cosign`
  (`/usr/local/bin/cosign`), `kubectl` and `helm`, and runs as UID/GID 10001. Mount
  `/etc/deploymatic` (read-only config) and `/var/lib/deploymatic` (SQLite database, owned
  by 10001; volumes from older self-built images need a `chown`).
- **Kubernetes**: from the next release, each release also publishes a signed Helm
  chart that runs the release image by digest:

  ```bash
  helm install deploymatic oci://ghcr.io/jgermade/charts/deploymatic \
    --version <version> --namespace deploymatic --create-namespace -f values.yaml
  ```

  See [`deploy/helm/deploymatic`](deploy/helm/deploymatic/README.md) for values and
  for granting deploy rights in other namespaces, from the panel if you enable it.

## Encrypted credentials

What is saved in the admin panel (secrets, the GitHub App's key, GitLab and registry
tokens, webhook secrets, the SMTP password) is encrypted in the database with AES-256-GCM.
The key is a file outside the database, so a stolen copy or backup of the database does not
give the credentials away. Whoever controls the running server can still use them: it needs
the key to work. SSH keys made in the panel are separate files, and are not encrypted.

`setup.sh` and the Helm chart make the key, on install and on the first update after
v0.2.21, and what was already saved is encrypted on the next start:

| | Where the key is | Who can read it |
| --- | --- | --- |
| **Helm** | the Secret `<release>-secrets-key`, mounted in the pod | whoever can read Secrets in the namespace; see [the chart's README](deploy/helm/deploymatic/README.md#encrypted-credentials) |
| **Docker** | `/etc/deploymatic/secrets.key`, mounted with the configuration | root, and UID 10001 (the container's user) |
| **systemd** | `/etc/deploymatic/secrets.key`, given to the service as a [credential](https://systemd.io/CREDENTIALS/) | root; the service gets a copy in memory (systemd 247 or newer) |

**Back the key up, apart from the database.** Without it, DeployMatic refuses to start, and
the credentials have to be entered again. Copies of the database made before the first start
with the key still have them unencrypted, `<database>.pre-update` included.

By hand (a binary without systemd, Docker Compose, rootless Docker), make one and point
`DEPLOYMATIC_SECRETS_KEY_FILE` to it. Only the user DeployMatic runs as should read it, and
it should not be next to the database:

```bash
(umask 077; head -c 32 /dev/urandom | base64 > secrets.key)
```

With systemd 250 or newer the file can be encrypted for that machine, with its TPM when it
has one, so that it is of no use elsewhere:

```bash
sudo systemd-creds encrypt --name=deploymatic-secrets-key /etc/deploymatic/secrets.key /etc/deploymatic/secrets.key.cred
```

Then, in `/etc/systemd/system/deploymatic.service.d/secrets-key.conf`, use
`LoadCredentialEncrypted=deploymatic-secrets-key:/etc/deploymatic/secrets.key.cred` instead
of `LoadCredential=`, and move `secrets.key` to your backup.

To change the key, put the new one in the first line of the file, leave the old one in the
second and restart. Once it has started, everything is encrypted with the new one and the
second line can go.

## Upgrading from v0.2.7 or earlier (`deployer` → `deploymatic`)

Up to v0.2.7 the binary, service, user, paths and integration names were `deployer`.
Everything is now `deploymatic`:

| Before | Now |
| --- | --- |
| `/usr/local/bin/deployer`, `deployer.service`, user `deployer` | `/usr/local/bin/deploymatic`, `deploymatic.service`, user `deploymatic` |
| `/etc/deployer/deployer.yaml`, `/var/lib/deployer` | `/etc/deploymatic/deploymatic.yaml`, `/var/lib/deploymatic` |
| `DEPLOYER_*` variables (script and ssh targets, `DEPLOYER_UPDATE_CHECK`) | `DEPLOYMATIC_*` |
| `X-Deployer-Signature`, `X-Deployer-Signature-256`, `X-Deployer-Delivery`, `X-Deployer-Event` | `X-Deploymatic-…` |
| `deployer_*` Prometheus metrics, `deployer_session` cookie | `deploymatic_*`, `deploymatic_session` |

- **systemd installs**: `setup.sh update` migrates them: it stops and removes
  `deployer.service`, renames the system user (same UID), moves `/etc/deployer` and
  `/var/lib/deployer`, rewrites the paths in `deploymatic.yaml` (keeping
  `*.pre-rename` copies), renames `DEPLOYER_UPDATE_CHECK` in `env`, leaves
  `/var/lib/deployer` as a link (the database records generated SSH key paths), installs
  `deploymatic.service` and starts it if the old one was running. The database file
  keeps its name; variables you named yourself in `*_env` keys are not touched.
- **Docker**: mount the configuration as `/etc/deploymatic/deploymatic.yaml` and the
  data volume at `/var/lib/deploymatic`, and keep `server.database` pointing at the
  existing file (e.g. `/var/lib/deploymatic/deployer.db`).
- **Helm chart 0.2.7**: the volume is mounted at `/var/lib/deploymatic` and the default
  database is `deploymatic.db`. To keep the existing database, set
  `config.server.database: /var/lib/deploymatic/deployer.db`; an
  `existingConfigSecret` needs the key `deploymatic.yaml`.
- Update scripts that read `DEPLOYER_*`, webhook receivers that check `X-Deployer-*`,
  and dashboards or alerts on `deployer_*` metrics. Admin sessions sign in again.
- To install a release up to v0.2.7, use that release's own script:
  `curl -fsSL https://raw.githubusercontent.com/jgermade/deploymatic/v0.2.7/docs/setup.sh | sh`.

Repository conventions:

- [`AGENTS.md`](AGENTS.md) and [`STACK.md`](STACK.md) — rules for agents and humans.
- [`ROADMAP/`](ROADMAP/) — project plan by date, with Mermaid Gantt diagrams.
- [`RECORD/`](RECORD/) — project memory (`.WIP` append-only, `.completed` read-only).
