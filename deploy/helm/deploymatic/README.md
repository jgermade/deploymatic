# DeployMatic Helm chart

Runs DeployMatic in Kubernetes: one pod (SQLite allows one writer), a
persistent volume for the database and audit log, and an optional ingress. The image
includes `cosign`, `kubectl` and `helm`, so the `kubernetes` and `helm` targets can
deploy into other namespaces with DeployMatic's own service account.

## Install

Each release publishes the chart, signed with cosign, to
`oci://ghcr.io/jgermade/charts/deploymatic`. It runs the release's signed image by
digest.

```bash
helm install deploymatic oci://ghcr.io/jgermade/charts/deploymatic \
  --namespace deploymatic --create-namespace -f values.yaml
```

Or let the setup script ask for the domain and run it for you:

```bash
curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- install --method helm
```

A minimal `values.yaml`: only the domain is required. Projects can be added later,
here or in the admin panel.

```yaml
domain: deploy.example.com     # admin.public_url becomes https://deploy.example.com
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: deploy.example.com
      paths: [{path: /, pathType: Prefix}]
  tls:
    - secretName: deploy-example-com-tls
      hosts: [deploy.example.com]
```

The chart fills in `server` (listen on `0.0.0.0:8080`, database on the volume, cosign
from the image) and, when `config.issuers` is empty, the GitHub Actions issuer as
`github`.

### First start: setup mode

With no owner yet, DeployMatic starts in setup mode. Generate a one-time setup token
(valid for 1 hour) in the pod:

```bash
kubectl exec -n deploymatic deploy/deploymatic -- deploymatic setup-token /etc/deploymatic/deploymatic.yaml
```

Open `https://<domain>/setup` and enter the token, the owner email and the SMTP
settings. A verification code is emailed to the owner: entering it confirms the owner
address and the SMTP settings, and creates the owner account.

Verify the chart and image before installing:

```bash
IDENTITY='^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$'
cosign verify ghcr.io/jgermade/charts/deploymatic@sha256:<digest from CHART.txt> \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Deploying into the cluster

List the namespaces DeployMatic may deploy into; the chart creates a Role and
RoleBinding in each one and mounts the service account token. In those targets leave
`kubeconfig` unset.

```yaml
rbac:
  namespaces:
    - name: apps          # kubernetes target: `rbac.defaultRules`
    - name: web           # helm target: whatever the chart creates, plus Secrets
      rules:
        - apiGroups: ["*"]
          resources: ["*"]
          verbs: ["*"]
```

The namespace DeployMatic runs in is refused unless the entry sets
`allowOwnNamespace: true`. Never let DeployMatic deploy its own release: the deploy
would stop the pod running it and leave the release half upgraded. Upgrade DeployMatic
with `helm upgrade` from CI or by hand, or from its own panel:

### Granting namespaces from the panel

```sh
helm upgrade deploymatic oci://ghcr.io/jgermade/charts/deploymatic --version <version> \
  --namespace deploymatic --reset-then-reuse-values --set rbac.panelGrants.enabled=true
```

From then on, a Helm or Kubernetes target shows whether DeployMatic can deploy to its
namespace, and owners get an **Allow** button when it can't. It is confirmed with a
passkey, audited, creates the namespace if there is none, and can be taken back.

- DeployMatic gets the right to bind one role (`rbac.panelGrants.rules`, everything inside
  the namespace by default) to itself, in one namespace at a time.
- An admission policy, enforced by the API server, refuses `kube-system`, `kube-public`,
  `kube-node-lease`, DeployMatic's own namespace and `rbac.panelGrants.protectedNamespaces`.
  Add those of the cluster's operators, such as cert-manager.
- **It widens what the panel is worth to an attacker**: from the namespaces in
  `rbac.namespaces` to every application in the cluster and its Secrets. A granted
  namespace can also run privileged pods, unless Pod Security forbids them there.
- With `selfUpdate`, the updater may re-apply that policy on each upgrade, so whoever
  controls the updater's service account could also change it.

- Taking a grant back removes DeployMatic's own binding only. A chart deployed there may
  have created others; the panel shows the access it still has.

It needs Kubernetes 1.30 or newer.

## Updating from the panel

```sh
helm upgrade deploymatic oci://ghcr.io/jgermade/charts/deploymatic --version <version> \
  --namespace deploymatic --reset-then-reuse-values --set selfUpdate.enabled=true
```

From then on, owners get an **Update** button in Admin → Version. Each update is confirmed
with a passkey and audited, and is refused while a deploy is running.

- The server backs up its database and writes the requested version to one ConfigMap. That
  is the only right it gets.
- A separate updater pod accepts only a release newer than its own and starts a Job. The
  Job verifies that DeployMatic's release workflow signed the chart, then runs
  `helm upgrade` by digest with your values.
- The panel is down while the pod is replaced. If the new version is not ready in five
  minutes, Helm rolls back and the previous version restores the backup if the database
  had been migrated. Changes made after the backup are then lost; the replaced database
  stays next to it as `*.failed-update`.

Know before enabling it:

- The updater's service account can write Secrets, Deployments and Services in the release
  namespace, so whoever controls it controls that namespace. Give DeployMatic a namespace
  of its own.
- It cannot widen its own rights: a release that changes the chart's Roles fails, is rolled
  back, and must be applied by hand.
- It needs `persistence.enabled`, `updateCheck` and no `image.tag` or `image.digest` of
  your own (the update would keep running that image).
- If an update is interrupted and leaves the release in `pending-upgrade`, run
  `helm rollback` by hand.

## Secrets

Keep secrets out of `config`. Config keys ending in `_env` name environment variables;
provide them from a Secret:

```yaml
envFrom:
  - secretRef:
      name: deploymatic-secrets
```

Or keep the whole configuration in a Secret (key `deploymatic.yaml`) with
`existingConfigSecret`.

## Encrypted credentials

What is saved in the admin panel (secrets, the GitHub App's key, GitLab and registry
tokens, the SMTP password) is encrypted in the database with a key the chart makes in the
Secret `<fullname>-secrets-key`. A copy of the volume does not give those credentials away
without that Secret. SSH keys made in the panel are files on the volume and are not
encrypted.

Back the key up, apart from the volume. If it is lost, the credentials have to be entered
again:

```bash
kubectl get secret -n deploymatic deploymatic-secrets-key -o jsonpath='{.data.secrets\.key}' | base64 -d
```

- Kubernetes itself does not encrypt Secrets unless it is told to; in k3s, with
  `--secrets-encryption` (`k3s secrets-encrypt status` tells).
- Argo CD and other tools that render the chart without the cluster would make a new key on
  every sync, and DeployMatic would refuse to start with it: create the Secret yourself and
  set `secretsKey.existingSecret`.
- To change the key, put the new one in the first line of `secrets.key`, leave the old one
  in the second and restart the pod. Once it has started, remove the second line.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/jgermade/deploymatic` | Image repository. |
| `image.digest` | release image digest | Runs the image by digest; wins over `image.tag`. |
| `image.tag` | chart `appVersion` | Used only when `image.digest` is empty. |
| `config` | `{}` | `deploymatic.yaml`; `issuers` and `projects` are required. |
| `existingConfigSecret` | `""` | Secret with `deploymatic.yaml`, instead of `config`. |
| `containerPort` | `8080` | Port the server listens on. |
| `updateCheck` | `true` | Check GitHub for newer releases (notice in the admin panel). |
| `secretsKey.create` | `true` | Makes the key that encrypts the credentials saved in the panel. |
| `secretsKey.existingSecret` | `""` | Uses the key `secrets.key` of this Secret instead. |
| `selfUpdate.enabled` | `false` | Update button in the panel; see [above](#updating-from-the-panel). |
| `selfUpdate.chart` | `ghcr.io/jgermade/charts/deploymatic` | Chart repository, or a mirror of it; the signature must be the same. |
| `selfUpdate.env`, `selfUpdate.resources` | empty | Extra environment (e.g. `HTTPS_PROXY`) and resources of the updater. |
| `env`, `envFrom` | `[]` | Extra environment, e.g. secrets for `*_env` keys. |
| `service.type`, `service.port` | `ClusterIP`, `80` | Service. |
| `ingress.*` | disabled | Ingress; terminate TLS there. |
| `persistence.*` | enabled, `1Gi` | Volume for `/var/lib/deploymatic`; kept on uninstall. |
| `serviceAccount.*` | created | Service account; token mounted only with `rbac.namespaces`, `rbac.panelGrants.enabled` or `selfUpdate.enabled`. |
| `rbac.namespaces` | `[]` | Namespaces DeployMatic may deploy into. |
| `rbac.panelGrants.enabled` | `false` | Owners grant namespaces in the panel; see [above](#granting-namespaces-from-the-panel). |
| `rbac.panelGrants.protectedNamespaces` | `[]` | Namespaces that can't be granted, besides the system's and DeployMatic's. |
| `rbac.panelGrants.rules` | everything | What it can do in a granted namespace. |
| `rbac.defaultRules` | kubernetes target | Rules for entries without their own `rules`. |
| `podSecurityContext`, `securityContext` | non-root, read-only root | Pod and container security. |
| `resources`, `nodeSelector`, `tolerations`, `affinity` | empty | Scheduling. |
