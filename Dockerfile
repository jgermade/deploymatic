# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS web-builder
WORKDIR /web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web ./
RUN pnpm run build

# Latest stable Rust 1.x, like CI and the release binaries (`rustup default stable`):
# the release workflow runs `cargo update`, and a pinned old compiler falls behind
# the dependencies' minimum Rust version (1.89 broke on aws-* requiring 1.94.1).
FROM rust:1-bookworm AS builder
WORKDIR /src

# Build the release binary from the workspace (embedding web/dist/).
COPY Cargo.toml Cargo.lock ./
COPY core ./core
COPY targets ./targets
COPY server ./server
COPY --from=web-builder /web/dist ./web/dist
RUN cargo build --release --locked --bin deploymatic

# cosign verifies artifact signatures (`server.cosign_binary`). Built from the pinned
# module version, as in the release workflow: go.sum and the Go checksum database
# verify the source.
FROM golang:1-bookworm AS cosign
ARG COSIGN_VERSION=v3.1.6
RUN CGO_ENABLED=0 GOBIN=/out go install "github.com/sigstore/cosign/v3/cmd/cosign@${COSIGN_VERSION}"

# kubectl and helm for the `kubernetes` and `helm` targets, pinned by version and
# checked against SHA-256 sums recorded here.
FROM debian:bookworm-slim AS k8s-tools
ARG TARGETARCH
ARG KUBECTL_VERSION=v1.37.4
ARG KUBECTL_SHA256_AMD64=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8
ARG KUBECTL_SHA256_ARM64=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871
ARG HELM_VERSION=v4.3.3
ARG HELM_SHA256_AMD64=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
ARG HELM_SHA256_ARM64=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
      amd64) kubectl_sha="$KUBECTL_SHA256_AMD64"; helm_sha="$HELM_SHA256_AMD64" ;; \
      arm64) kubectl_sha="$KUBECTL_SHA256_ARM64"; helm_sha="$HELM_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out /tmp/helm; \
    curl -fsSL --proto '=https' -o /out/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl"; \
    echo "${kubectl_sha}  /out/kubectl" | sha256sum -c -; \
    curl -fsSL --proto '=https' -o /tmp/helm.tar.gz "https://get.helm.sh/helm-${HELM_VERSION}-linux-${arch}.tar.gz"; \
    echo "${helm_sha}  /tmp/helm.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/helm.tar.gz -C /tmp/helm "linux-${arch}/helm"; \
    mv "/tmp/helm/linux-${arch}/helm" /out/helm; \
    chmod 0755 /out/kubectl /out/helm

FROM debian:bookworm-slim AS runtime
# A fixed numeric UID/GID, so Kubernetes can enforce `runAsNonRoot` and a volume can
# be prepared for it (`fsGroup: 10001` in the Helm chart).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 deploymatic \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/deploymatic --create-home --shell /usr/sbin/nologin deploymatic \
    && mkdir -p /etc/deploymatic /var/lib/deploymatic \
    && chown deploymatic:deploymatic /var/lib/deploymatic

COPY --from=builder /src/target/release/deploymatic /usr/local/bin/deploymatic
COPY --from=cosign /out/cosign /usr/local/bin/cosign
COPY --from=k8s-tools /out/kubectl /out/helm /usr/local/bin/

# helm and kubectl keep their cache and configuration under HOME, which is the volume.
ENV HOME=/var/lib/deploymatic
USER 10001:10001
WORKDIR /var/lib/deploymatic
VOLUME ["/var/lib/deploymatic"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/deploymatic"]
CMD ["serve", "/etc/deploymatic/deploymatic.yaml"]
