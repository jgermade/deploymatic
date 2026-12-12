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
  --version 0.2.7 --namespace deploymatic --create-namespace -f values.yaml
```

A minimal `values.yaml`:

```yaml
config:
  issuers:
    github:
      url: https://token.actions.githubusercontent.com
  admin:
    public_url: https://deploy.example.com
    emails: [ops@example.com]
  projects:
    my-app:
      # see examples/deploymatic.yaml in the repository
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
from the image). On first start DeployMatic prints a one-time setup token in its log;
`helm install` prints the command to read it.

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
with `helm upgrade` from CI or by hand.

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
| `env`, `envFrom` | `[]` | Extra environment, e.g. secrets for `*_env` keys. |
| `service.type`, `service.port` | `ClusterIP`, `80` | Service. |
| `ingress.*` | disabled | Ingress; terminate TLS there. |
| `persistence.*` | enabled, `1Gi` | Volume for `/var/lib/deploymatic`; kept on uninstall. |
| `serviceAccount.*` | created | Service account; token mounted only with `rbac.namespaces`. |
| `rbac.namespaces` | `[]` | Namespaces DeployMatic may deploy into. |
| `rbac.defaultRules` | kubernetes target | Rules for entries without their own `rules`. |
| `podSecurityContext`, `securityContext` | non-root, read-only root | Pod and container security. |
| `resources`, `nodeSelector`, `tolerations`, `affinity` | empty | Scheduling. |
