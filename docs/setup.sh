#!/bin/sh
# DeployMatic setup: install, reinstall, update or uninstall DeployMatic as a binary
# (optionally a systemd service), as a Docker container, or in Kubernetes with Helm.
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh
#
# Non-interactive:
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- install --yes
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- install --method docker --domain deploy.example.com
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- update
#
# Actions: install, reinstall, update, uninstall, setup-token.
# Options:
#   --method M         binary (default), docker or helm
#   --domain DOMAIN    domain the admin panel is reached at (https://DOMAIN)
#   --version vX.Y.Z   install that release instead of the latest
#   --prefix DIR       binary: install under DIR (default /usr/local; binary in DIR/bin)
#   --service          binary: on Linux with systemd, also set up the deploymatic service
#   --no-service       binary: never touch the systemd service
#   --port PORT        docker: host port, bound to 127.0.0.1 (default 8080)
#   --namespace NS     helm: namespace (default deploymatic)
#   --ingress-class C  helm: create an ingress for DOMAIN with this class ("-" for the default)
#   --tls-issuer NAME  helm ingress: certificate from this cert-manager ClusterIssuer
#   --tls-secret NAME  helm ingress: certificate from this existing TLS Secret
#   --tls-certresolver NAME  helm ingress: certificate from this Traefik ACME resolver
#   --letsencrypt      helm ingress: install cert-manager and a Let's Encrypt ClusterIssuer
#   --acme-email EMAIL with --letsencrypt: email for Let's Encrypt expiry notices (optional)
#   --no-tls           helm ingress: no certificate (TLS terminated in front of the cluster)
#   --purge            on uninstall, also delete the configuration and data
#   --require-signature  refuse to install unless cosign verified the release signature
#   -y, --yes          assume "yes" to every question
#
# A fresh install starts in setup mode: the script generates a one-time setup token
# (`deploymatic setup-token`) to enter at https://DOMAIN/setup, with the owner email
# and the SMTP settings; a code emailed to the owner confirms both.
#
# Every archive is checked against the release's SHA256SUMS.txt before it is installed.
# Releases after v0.2.4 also sign SHA256SUMS.txt with Sigstore (keyless, from the
# release workflow); when cosign is installed the signature is verified first, and
# so are the container image and the Helm chart.

set -eu

REPO="jgermade/deploymatic"
BIN_NAME="deploymatic"
SERVICE_NAME="deploymatic"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
UNIT_KEY_CONF="${UNIT_PATH}.d/secrets-key.conf"
CONFIG_DIR="/etc/deploymatic"
DATA_DIR="/var/lib/deploymatic"

IMAGE_REPO="ghcr.io/jgermade/deploymatic"
CHART_REF="oci://ghcr.io/jgermade/charts/deploymatic"
CHART_REPO="ghcr.io/jgermade/charts/deploymatic"
CONTAINER_NAME="deploymatic"
VOLUME_NAME="deploymatic-data"
RELEASE_NAME="deploymatic"
CONFIG_FILE="${CONFIG_DIR}/deploymatic.yaml"
KEY_FILE="${CONFIG_DIR}/secrets.key"
CONTAINER_CONFIG="/etc/deploymatic/deploymatic.yaml"
CONTAINER_KEY="/etc/deploymatic/secrets.key"
KEY_ENV=""

PREFIX="${DEPLOYMATIC_PREFIX:-/usr/local}"
VERSION="${DEPLOYMATIC_VERSION:-}"
METHOD="${DEPLOYMATIC_METHOD:-}"
DOMAIN="${DEPLOYMATIC_DOMAIN:-}"
HOST_PORT="${DEPLOYMATIC_PORT:-8080}"
NAMESPACE="${DEPLOYMATIC_NAMESPACE:-deploymatic}"
INGRESS_CLASS=""
# How the ingress gets its certificate: issuer (cert-manager), secret, certresolver
# (Traefik ACME), traefikdefault (detected only: Traefik's default TLSStore certificate)
# or none; TLS_VALUE names the issuer, Secret or resolver.
TLS_MODE=""
TLS_VALUE=""
ACME_EMAIL=""
# cert-manager installed by --letsencrypt (pinned version).
CERT_MANAGER_CHART="oci://quay.io/jetstack/charts/cert-manager"
CERT_MANAGER_VERSION="v1.21.3"
LETSENCRYPT_ISSUER="letsencrypt-prod"
ACTION=""
ASSUME_YES=0
SERVICE_MODE="ask"
PURGE=0
REQUIRE_SIGNATURE="${DEPLOYMATIC_REQUIRE_SIGNATURE:-0}"
TMP_DIR=""

# The last release published without a signature. Anything newer must be signed:
# a missing signature on it is treated as tampering, not as an old release.
LAST_UNSIGNED="0.2.4"
# Releases up to this one ship the binary as `deployer`, with /etc/deployer,
# /var/lib/deployer and deployer.service. Installs of them are migrated on update.
LAST_LEGACY="0.2.7"
LEGACY_NAME="deployer"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
# The last release without `deploymatic setup-token` and without setup mode for a
# configuration with no projects. Docker and Helm installs need a newer one.
LAST_WITHOUT_SETUP_TOKEN="0.2.9"

# ---------------------------------------------------------------------------
# Output helpers

if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  C_BOLD="$(printf '\033[1m')"; C_DIM="$(printf '\033[2m')"; C_RED="$(printf '\033[31m')"
  C_GREEN="$(printf '\033[32m')"; C_YELLOW="$(printf '\033[33m')"; C_RESET="$(printf '\033[0m')"
else
  C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_RESET=""
fi

info() { printf '%s\n' "$*" >&2; }
step() { printf '%s==>%s %s\n' "$C_BOLD" "$C_RESET" "$*" >&2; }
ok() { printf '%s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*" >&2; }
warn() { printf '%swarning:%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die() { printf '%serror:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF_USAGE'
usage: setup.sh [install|reinstall|update|uninstall|setup-token] [options]

With no action, an interactive menu is shown (or, without a terminal,
deploymatic is installed, or updated if it is already installed).

Options:
  --method M         binary (default), docker or helm
  --domain DOMAIN    domain the admin panel is reached at (https://DOMAIN)
  --version vX.Y.Z   install that release instead of the latest
  --prefix DIR       binary: install under DIR (default /usr/local; binary in DIR/bin)
  --service          binary: on Linux with systemd, also set up the deploymatic service
  --no-service       binary: never touch the systemd service
  --port PORT        docker: host port, bound to 127.0.0.1 (default 8080)
  --namespace NS     helm: namespace (default deploymatic)
  --ingress-class C  helm: create an ingress for DOMAIN with this class ("-" for the default)
  --tls-issuer NAME  helm ingress: certificate from this cert-manager ClusterIssuer
  --tls-secret NAME  helm ingress: certificate from this existing TLS Secret
  --tls-certresolver NAME  helm ingress: certificate from this Traefik ACME resolver
  --letsencrypt      helm ingress: install cert-manager and a Let's Encrypt ClusterIssuer
  --acme-email EMAIL with --letsencrypt: email for Let's Encrypt expiry notices (optional)
  --no-tls           helm ingress: no certificate (TLS terminated in front of the cluster)
  --purge            on uninstall, also delete the configuration and data
  --require-signature  refuse to install unless cosign verified the release signature
  -y, --yes          assume "yes" to every question
EOF_USAGE
}

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Questions are read from the terminal, so they work with `curl … | sh`.
has_tty() { [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; }

ask() {
  # ask "question" default(y|n) -> returns 0 for yes
  _q="$1"; _def="$2"
  if [ "$ASSUME_YES" -eq 1 ]; then return 0; fi
  if ! has_tty; then [ "$_def" = "y" ]; return; fi
  if [ "$_def" = "y" ]; then _hint="[Y/n]"; else _hint="[y/N]"; fi
  printf '%s %s ' "$_q" "$_hint" >&2
  read -r _ans </dev/tty || _ans=""
  case "$_ans" in
    [yY]|[yY][eE][sS]) return 0 ;;
    [nN]|[nN][oO]) return 1 ;;
    "") [ "$_def" = "y" ] ;;
    *) [ "$_def" = "y" ] ;;
  esac
}

# ask_value "question" default -> prints the answer (the default without a terminal)
ask_value() {
  if [ "$ASSUME_YES" -eq 1 ] || ! has_tty; then printf '%s' "$2"; return; fi
  if [ -n "$2" ]; then printf '%s [%s]: ' "$1" "$2" >&2; else printf '%s: ' "$1" >&2; fi
  read -r _val </dev/tty || _val=""
  [ -n "$_val" ] || _val="$2"
  printf '%s' "$_val"
}

# ---------------------------------------------------------------------------
# Arguments

while [ $# -gt 0 ]; do
  case "$1" in
    install|reinstall|update|upgrade|uninstall|remove|setup-token|token)
      [ -z "$ACTION" ] || die "only one action at a time"
      case "$1" in
        upgrade) ACTION="update" ;; remove) ACTION="uninstall" ;; token) ACTION="setup-token" ;;
        *) ACTION="$1" ;;
      esac ;;
    --method) [ $# -ge 2 ] || die "--method needs a value"; METHOD="$2"; shift ;;
    --method=*) METHOD="${1#*=}" ;;
    --domain) [ $# -ge 2 ] || die "--domain needs a value"; DOMAIN="$2"; shift ;;
    --domain=*) DOMAIN="${1#*=}" ;;
    --port) [ $# -ge 2 ] || die "--port needs a value"; HOST_PORT="$2"; shift ;;
    --port=*) HOST_PORT="${1#*=}" ;;
    --namespace|-n) [ $# -ge 2 ] || die "--namespace needs a value"; NAMESPACE="$2"; shift ;;
    --namespace=*) NAMESPACE="${1#*=}" ;;
    --ingress-class) [ $# -ge 2 ] || die "--ingress-class needs a value"; INGRESS_CLASS="$2"; shift ;;
    --ingress-class=*) INGRESS_CLASS="${1#*=}" ;;
    --tls-issuer|--tls-secret|--tls-certresolver)
      [ $# -ge 2 ] || die "$1 needs a value"
      [ -z "$TLS_MODE" ] || die "only one of --tls-issuer, --tls-secret, --tls-certresolver, --letsencrypt, --no-tls"
      TLS_MODE="${1#--tls-}"; TLS_MODE="${TLS_MODE%-name}"; TLS_VALUE="$2"; shift ;;
    --no-tls)
      [ -z "$TLS_MODE" ] || die "only one of --tls-issuer, --tls-secret, --tls-certresolver, --letsencrypt, --no-tls"
      TLS_MODE="none" ;;
    --letsencrypt)
      [ -z "$TLS_MODE" ] || die "only one of --tls-issuer, --tls-secret, --tls-certresolver, --letsencrypt, --no-tls"
      TLS_MODE="letsencrypt" ;;
    --acme-email) [ $# -ge 2 ] || die "--acme-email needs a value"; ACME_EMAIL="$2"; shift ;;
    --acme-email=*) ACME_EMAIL="${1#*=}" ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift ;;
    --version=*) VERSION="${1#*=}" ;;
    --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX="$2"; shift ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --service) SERVICE_MODE="yes" ;;
    --no-service) SERVICE_MODE="no" ;;
    --purge) PURGE=1 ;;
    --require-signature) REQUIRE_SIGNATURE=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
  shift
done

if [ -n "$VERSION" ]; then
  case "$VERSION" in v*) ;; *) VERSION="v${VERSION}" ;; esac
  printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' \
    || die "invalid version: $VERSION (expected vX.Y.Z)"
fi
case "$PREFIX" in /*) ;; *) die "--prefix must be an absolute path" ;; esac
case "$METHOD" in
  ""|binary|docker|helm) ;;
  bin) METHOD="binary" ;; container) METHOD="docker" ;; kubernetes|k8s) METHOD="helm" ;;
  *) die "unknown method: ${METHOD} (binary, docker or helm)" ;;
esac
printf '%s' "$HOST_PORT" | grep -Eq '^[0-9]{1,5}$' && [ "$HOST_PORT" -ge 1 ] && [ "$HOST_PORT" -le 65535 ] \
  || die "invalid --port: ${HOST_PORT}"
# A Kubernetes namespace name (RFC 1123 label).
printf '%s' "$NAMESPACE" | grep -Eq '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$' \
  || die "invalid --namespace: ${NAMESPACE}"
if [ -n "$ACME_EMAIL" ]; then
  printf '%s' "$ACME_EMAIL" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' \
    || die "invalid --acme-email: ${ACME_EMAIL}"
fi
if [ -n "$TLS_VALUE" ]; then
  printf '%s' "$TLS_VALUE" | grep -Eq '^[A-Za-z0-9]([-A-Za-z0-9_.]{0,251}[A-Za-z0-9])?$' \
    || die "invalid TLS name: ${TLS_VALUE}"
fi
if [ -n "$INGRESS_CLASS" ] && [ "$INGRESS_CLASS" != "-" ]; then
  printf '%s' "$INGRESS_CLASS" | grep -Eq '^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$' \
    || die "invalid --ingress-class: ${INGRESS_CLASS}"
fi
PREFIX="${PREFIX%/}"
BIN_DIR="${PREFIX}/bin"
BIN_PATH="${BIN_DIR}/${BIN_NAME}"
# Older releases have no --version flag, so the installed release
# is also recorded here.
STATE_DIR="${PREFIX}/share/deploymatic"
VERSION_FILE="${STATE_DIR}/VERSION"
LEGACY_BIN="${BIN_DIR}/${LEGACY_NAME}"
LEGACY_STATE_DIR="${PREFIX}/share/${LEGACY_NAME}"
LEGACY_UNIT="/etc/systemd/system/${LEGACY_NAME}.service"
LEGACY_CONFIG_DIR="/etc/${LEGACY_NAME}"
LEGACY_DATA_DIR="/var/lib/${LEGACY_NAME}"

# ---------------------------------------------------------------------------
# Environment

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but was not found"; }

SUDO=""
as_root() {
  # Run a command as root when we are not root; the argument list is passed through as is.
  if [ -n "$SUDO" ]; then "$SUDO" "$@"; else "$@"; fi
}

setup_privileges() {
  # $1: a directory that must be writable
  _dir="$1"
  while [ ! -d "$_dir" ]; do _dir="$(dirname "$_dir")"; done
  if [ "$(id -u)" -eq 0 ] || [ -w "$_dir" ]; then SUDO=""; return; fi
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
    info "${C_DIM}Root privileges are needed for ${1}; you may be asked for your password.${C_RESET}"
  elif command -v doas >/dev/null 2>&1; then
    SUDO="doas"
  else
    die "cannot write to ${1}: run as root or pass --prefix to a writable directory"
  fi
}

# Sets OS, and TARGET for the binary (empty, with TARGET_ERROR, where no binary is
# published: Docker and Helm installs still work there).
TARGET=""
TARGET_ERROR=""
detect_target() {
  _os="$(uname -s)"; _arch="$(uname -m)"
  case "$_os" in
    Linux)
      case "$_arch" in
        x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
        *) TARGET_ERROR="unsupported architecture: $_arch (Linux x86_64 and arm64 are published)" ;;
      esac ;;
    Darwin)
      case "$_arch" in
        arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
        *) TARGET_ERROR="unsupported Mac: $_arch (only Apple silicon builds are published)" ;;
      esac ;;
    *) TARGET_ERROR="unsupported system: $_os (Linux and macOS are published)" ;;
  esac
  OS="$_os"
}

DOWNLOADER=""
detect_downloader() {
  if command -v curl >/dev/null 2>&1; then DOWNLOADER="curl"
  elif command -v wget >/dev/null 2>&1; then DOWNLOADER="wget"
  else die "curl or wget is required"; fi
}

download() {
  # download URL FILE
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
  else
    wget -q --https-only -O "$2" "$1"
  fi
}

latest_version() {
  # Follow the /releases/latest redirect instead of the API, which is rate-limited.
  _url="https://github.com/${REPO}/releases/latest"
  if [ "$DOWNLOADER" = "curl" ]; then
    _final="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$_url")" || return 1
  else
    _final="$(wget -q --https-only --max-redirect=5 -S --spider "$_url" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')" || return 1
  fi
  _tag="${_final##*/}"
  printf '%s' "$_tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+' || return 1
  printf '%s' "$_tag"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "sha256sum or shasum is required to verify the download"; fi
}

# version_of BINARY NAME VERSION_FILE: the release a binary reports ("NAME X.Y.Z"),
# else the recorded VERSION file (older releases have no --version flag).
version_of() {
  if [ -x "$1" ]; then
    _out="$("$1" --version 2>/dev/null)" || _out=""
    case "$_out" in
      "$2 "[0-9]*)
        printf 'v%s' "${_out#"$2" }" | tr -d '[:space:]'
        return 0 ;;
    esac
  fi
  if [ -f "$3" ]; then
    head -n 1 "$3" | tr -d '[:space:]'
  elif [ -x "$1" ]; then
    printf 'unknown'
  fi
}

legacy_installed() { [ -e "$LEGACY_BIN" ] || [ -f "$LEGACY_UNIT" ]; }

# The installed release; an install under the old name counts, so that `update`
# migrates it.
installed_version() {
  _v="$(version_of "$BIN_PATH" "$BIN_NAME" "$VERSION_FILE")"
  if [ -z "$_v" ] && legacy_installed; then
    _v="$(version_of "$LEGACY_BIN" "$LEGACY_NAME" "${LEGACY_STATE_DIR}/VERSION")"
    [ -n "$_v" ] || _v="unknown"
  fi
  printf '%s' "$_v"
}

# Describes the installed release for messages.
installed_label() {
  if [ ! -x "$BIN_PATH" ] && legacy_installed; then
    printf '%s %s in %s (old name; update migrates it)' "$LEGACY_NAME" "$1" "$LEGACY_BIN"
  else
    printf '%s %s in %s' "$BIN_NAME" "$1" "$BIN_PATH"
  fi
}

has_systemd() {
  [ "$OS" = "Linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

service_installed() { [ -f "$UNIT_PATH" ]; }

service_active() { has_systemd && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; }

# ---------------------------------------------------------------------------
# Steps

resolve_version() {
  if [ -z "$VERSION" ]; then
    step "Looking up the latest release"
    VERSION="$(latest_version)" || die "could not determine the latest release of ${REPO}"
  fi
}

# version_gt A B: true when release A (X.Y.Z, optional leading v) is newer than B.
version_gt() {
  _a="${1#v}"; _b="${2#v}"
  awk -v a="$_a" -v b="$_b" 'BEGIN {
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) {
      if (x[i] + 0 > y[i] + 0) exit 0
      if (x[i] + 0 < y[i] + 0) exit 1
    }
    exit 1
  }'
}

# Verifies the Sigstore signature of SHA256SUMS.txt in $1 for release $VERSION.
verify_signature() {
  _dir="$1"
  _bundle="${_dir}/SHA256SUMS.txt.sigstore.json"
  _url="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt.sigstore.json"

  if ! download "$_url" "$_bundle" 2>/dev/null; then
    rm -f "$_bundle"
    if version_gt "$VERSION" "$LAST_UNSIGNED"; then
      die "${VERSION} has no signature (SHA256SUMS.txt.sigstore.json); refusing to install a release that should be signed"
    fi
    [ "$REQUIRE_SIGNATURE" = "1" ] && die "${VERSION} was published before releases were signed (--require-signature)"
    warn "${VERSION} was published before releases were signed; only the checksum is checked"
    return 0
  fi

  if ! command -v cosign >/dev/null 2>&1; then
    [ "$REQUIRE_SIGNATURE" = "1" ] && die "cosign is not installed; it is needed with --require-signature"
    warn "cosign is not installed: the release signature is not verified, only the checksum"
    info "${C_DIM}Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) to verify it.${C_RESET}"
    return 0
  fi

  step "Verifying the release signature"
  # Signed by this repository's release workflow, from main (dispatched release)
  # or from this release's own tag.
  _escaped="$(printf '%s' "$VERSION" | sed 's/[.+]/\\&/g')"
  _identity="^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/${_escaped})\$"
  if cosign verify-blob \
      --bundle "$_bundle" \
      --certificate-identity-regexp "$_identity" \
      --certificate-oidc-issuer "$OIDC_ISSUER" \
      "${_dir}/SHA256SUMS.txt" >/dev/null 2>"${_dir}/cosign.log"; then
    ok "signed by the ${REPO} release workflow"
    return 0
  fi
  # cosign 2.x needs to be told about the bundle format cosign 3 writes.
  if cosign verify-blob \
      --new-bundle-format \
      --bundle "$_bundle" \
      --certificate-identity-regexp "$_identity" \
      --certificate-oidc-issuer "$OIDC_ISSUER" \
      "${_dir}/SHA256SUMS.txt" >/dev/null 2>>"${_dir}/cosign.log"; then
    ok "signed by the ${REPO} release workflow"
    return 0
  fi
  sed 's/^/  /' "${_dir}/cosign.log" >&2 || true
  die "the signature of SHA256SUMS.txt does not verify; not installing"
}

install_binary() {
  [ -n "$TARGET" ] || die "${TARGET_ERROR}; try --method docker or --method helm"
  resolve_version
  if ! version_gt "$VERSION" "$LAST_LEGACY"; then
    die "${VERSION} predates the rename to '${BIN_NAME}'; install it with that release's script: curl -fsSL https://raw.githubusercontent.com/${REPO}/${VERSION}/docs/setup.sh | sh"
  fi
  _archive="${BIN_NAME}-${VERSION}-${TARGET}.tar.gz"
  _base="https://github.com/${REPO}/releases/download/${VERSION}"
  TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"

  step "Downloading ${_archive}"
  download "${_base}/${_archive}" "${TMP_DIR}/${_archive}" \
    || die "download failed: ${_base}/${_archive}"
  download "${_base}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt" \
    || die "download failed: ${_base}/SHA256SUMS.txt"

  verify_signature "$TMP_DIR"

  step "Verifying the checksum"
  _expected="$(awk -v f="$_archive" '$2 == f || $2 == "*" f { print $1 }' "${TMP_DIR}/SHA256SUMS.txt" | head -n 1)"
  [ -n "$_expected" ] || die "${_archive} is not listed in SHA256SUMS.txt"
  _actual="$(sha256_of "${TMP_DIR}/${_archive}")"
  [ "$_expected" = "$_actual" ] || die "checksum mismatch for ${_archive} (expected ${_expected}, got ${_actual})"
  ok "SHA-256 ${_actual}"

  tar -xzf "${TMP_DIR}/${_archive}" -C "$TMP_DIR" "$BIN_NAME" \
    || die "the archive does not contain '${BIN_NAME}'"
  [ -f "${TMP_DIR}/${BIN_NAME}" ] && [ ! -L "${TMP_DIR}/${BIN_NAME}" ] \
    || die "unexpected archive content"
  printf '%s\n' "$VERSION" >"${TMP_DIR}/VERSION"

  setup_privileges "$PREFIX"
  step "Installing ${BIN_PATH}"
  as_root mkdir -p "$BIN_DIR" "$STATE_DIR"
  # Copy next to the target, then rename: a running service keeps its old inode.
  as_root cp "${TMP_DIR}/${BIN_NAME}" "${BIN_PATH}.new"
  as_root chmod 0755 "${BIN_PATH}.new"
  as_root mv -f "${BIN_PATH}.new" "$BIN_PATH"
  as_root cp "${TMP_DIR}/VERSION" "$VERSION_FILE"
  as_root chmod 0644 "$VERSION_FILE"
  ok "deploymatic ${VERSION} installed in ${BIN_PATH}"
  migrate_legacy

  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) warn "${BIN_DIR} is not in your PATH" ;;
  esac
}

# Moves an install made under the old name (`deployer`, up to v0.2.7) to the new
# one, after the new binary is in place: service, system user, configuration and data.
MIGRATED_UNIT=0
MIGRATED_RUNNING=0
SERVICE_STARTED=0
migrate_legacy() {
  legacy_installed \
    || { [ -d "$LEGACY_CONFIG_DIR" ] && [ ! -L "$LEGACY_CONFIG_DIR" ]; } \
    || { [ -d "$LEGACY_DATA_DIR" ] && [ ! -L "$LEGACY_DATA_DIR" ]; } \
    || return 0
  step "Migrating the '${LEGACY_NAME}' install to '${BIN_NAME}'"
  setup_privileges /etc

  if [ -f "$LEGACY_UNIT" ]; then
    MIGRATED_UNIT=1
    if has_systemd; then
      systemctl is-active --quiet "$LEGACY_NAME" 2>/dev/null && MIGRATED_RUNNING=1
      as_root systemctl disable --now "$LEGACY_NAME" >/dev/null 2>&1 || true
    fi
    as_root rm -f "$LEGACY_UNIT"
    if has_systemd; then as_root systemctl daemon-reload || true; fi
    ok "removed ${LEGACY_NAME}.service"
  fi

  if id "$LEGACY_NAME" >/dev/null 2>&1 && ! id "$SERVICE_NAME" >/dev/null 2>&1; then
    # Same UID and GID, so the files keep their owner.
    as_root usermod -l "$SERVICE_NAME" -d "$DATA_DIR" "$LEGACY_NAME" \
      || die "could not rename the '${LEGACY_NAME}' user"
    if getent group "$LEGACY_NAME" >/dev/null 2>&1; then
      as_root groupmod -n "$SERVICE_NAME" "$LEGACY_NAME" || warn "could not rename the '${LEGACY_NAME}' group"
    fi
    ok "renamed the system user '${LEGACY_NAME}' to '${SERVICE_NAME}'"
  fi

  if [ -d "$LEGACY_CONFIG_DIR" ] && [ ! -L "$LEGACY_CONFIG_DIR" ]; then
    if [ -e "$CONFIG_DIR" ]; then
      warn "${CONFIG_DIR} already exists; ${LEGACY_CONFIG_DIR} was left as it is"
    else
      as_root mv "$LEGACY_CONFIG_DIR" "$CONFIG_DIR"
      if [ -f "${CONFIG_DIR}/${LEGACY_NAME}.yaml" ]; then
        as_root mv "${CONFIG_DIR}/${LEGACY_NAME}.yaml" "${CONFIG_DIR}/${BIN_NAME}.yaml"
      fi
      # Point the configuration at the new directories; the originals are kept as *.pre-rename.
      if [ -f "${CONFIG_DIR}/${BIN_NAME}.yaml" ]; then
        as_root sed -i.pre-rename \
          -e "s#${LEGACY_DATA_DIR}/#${DATA_DIR}/#g" -e "s#${LEGACY_DATA_DIR}\$#${DATA_DIR}#" \
          -e "s#${LEGACY_CONFIG_DIR}/#${CONFIG_DIR}/#g" \
          "${CONFIG_DIR}/${BIN_NAME}.yaml"
      fi
      if [ -f "${CONFIG_DIR}/env" ]; then
        as_root sed -i.pre-rename -e 's/^DEPLOYER_UPDATE_CHECK=/DEPLOYMATIC_UPDATE_CHECK=/' "${CONFIG_DIR}/env"
      fi
      ok "moved ${LEGACY_CONFIG_DIR} to ${CONFIG_DIR} (originals kept as *.pre-rename)"
    fi
  fi

  if [ -d "$LEGACY_DATA_DIR" ] && [ ! -L "$LEGACY_DATA_DIR" ]; then
    if [ -e "$DATA_DIR" ]; then
      warn "${DATA_DIR} already exists; ${LEGACY_DATA_DIR} was left as it is"
    else
      as_root mv "$LEGACY_DATA_DIR" "$DATA_DIR"
      # The database records absolute paths (generated SSH keys) under the old directory.
      as_root ln -s "$DATA_DIR" "$LEGACY_DATA_DIR"
      ok "moved ${LEGACY_DATA_DIR} to ${DATA_DIR} (the old path is a link to it)"
    fi
  fi

  if [ -e "$LEGACY_BIN" ] || [ -d "$LEGACY_STATE_DIR" ]; then
    setup_privileges "$PREFIX"
    as_root rm -f "$LEGACY_BIN"
    as_root rm -rf "$LEGACY_STATE_DIR"
    ok "removed ${LEGACY_BIN}"
  fi

  warn "renamed for scripts and integrations: DEPLOYER_* variables are now DEPLOYMATIC_*, the X-Deployer-* webhook headers are now X-Deploymatic-*, and the deployer_* metrics are now deploymatic_*"
}

# Recreates the service a migration removed, and starts it if it was running.
finish_migration() {
  [ "$MIGRATED_UNIT" -eq 1 ] || return 0
  SERVICE_MODE="yes"
  setup_service
  if [ "$MIGRATED_RUNNING" -eq 1 ] && has_systemd; then
    step "Starting ${SERVICE_NAME}.service"
    as_root systemctl start "$SERVICE_NAME" || warn "start failed; check: journalctl -u ${SERVICE_NAME}"
    SERVICE_STARTED=1
    ok "${SERVICE_NAME}.service started"
  fi
}

setup_service() {
  [ "$SERVICE_MODE" = "no" ] && return 0
  has_systemd || { [ "$SERVICE_MODE" = "yes" ] && warn "systemd not found; skipping the service"; return 0; }
  if [ "$BIN_PATH" != "/usr/local/bin/${BIN_NAME}" ]; then
    [ "$SERVICE_MODE" = "yes" ] && warn "the service unit expects /usr/local/bin/${BIN_NAME}; skipping it for --prefix ${PREFIX}"
    return 0
  fi
  if [ "$SERVICE_MODE" = "ask" ]; then
    ask "Set up the systemd service (user '${SERVICE_NAME}', ${CONFIG_DIR}, ${DATA_DIR})?" n || return 0
  fi

  setup_privileges /etc
  _raw="https://raw.githubusercontent.com/${REPO}/${VERSION}"
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"

  step "Setting up the systemd service"
  if ! id "$SERVICE_NAME" >/dev/null 2>&1; then
    _nologin="/usr/sbin/nologin"; [ -x "$_nologin" ] || _nologin="/bin/false"
    as_root useradd --system --home-dir "$DATA_DIR" --shell "$_nologin" "$SERVICE_NAME" \
      || die "could not create the '${SERVICE_NAME}' user"
    ok "created system user '${SERVICE_NAME}'"
  fi

  as_root mkdir -p "$CONFIG_DIR" "$DATA_DIR"
  as_root chown "${SERVICE_NAME}:${SERVICE_NAME}" "$DATA_DIR"
  as_root chmod 0700 "$DATA_DIR"

  if [ -f "$CONFIG_FILE" ]; then
    info "${C_DIM}Keeping the existing ${CONFIG_FILE}${C_RESET}"
    check_admin_config "$CONFIG_FILE"
  elif supports_setup_token; then
    write_fresh_config "127.0.0.1:8080" "$(command -v cosign 2>/dev/null || printf '/usr/local/bin/cosign')"
    FRESH_CONFIG=1
  else
    download "${_raw}/examples/deploymatic.yaml" "${TMP_DIR}/deploymatic.yaml" \
      || die "could not download the example configuration"
    as_root cp "${TMP_DIR}/deploymatic.yaml" "$CONFIG_FILE"
    as_root chmod 0644 "$CONFIG_FILE"
    ok "example configuration written to ${CONFIG_FILE}"
  fi

  download "${_raw}/deploy/deploymatic.service" "${TMP_DIR}/deploymatic.service" \
    || die "could not download the systemd unit"
  as_root cp "${TMP_DIR}/deploymatic.service" "$UNIT_PATH"
  as_root chmod 0644 "$UNIT_PATH"
  as_root systemctl daemon-reload
  as_root systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || warn "could not enable ${SERVICE_NAME}.service"
  ok "installed ${UNIT_PATH} (enabled)"
  setup_service_key
}

# Makes the key that encrypts the credentials saved in the admin panel, if there is none.
# It stays out of the data directory: a copy of the database is of no use without it.
# make_secrets_key OWNER
make_secrets_key() {
  as_root test -e "$KEY_FILE" && return 0
  as_root sh -c 'umask 077; head -c 32 /dev/urandom | base64 >"$1.new" && chown "$2" "$1.new" && chmod 0400 "$1.new" && mv "$1.new" "$1"' \
    sh "$KEY_FILE" "$1" || die "could not create ${KEY_FILE}"
  ok "secrets key written to ${KEY_FILE}"
  warn "back up ${KEY_FILE} apart from the database: without it, the credentials saved in the panel have to be entered again"
}

# Gives the service its key as a systemd credential: only root can read the file.
setup_service_key() {
  service_installed && has_systemd || return 0
  setup_privileges /etc
  # Another way to provide it was set up by hand.
  if as_root grep -rqs "deploymatic-secrets-key\|DEPLOYMATIC_SECRETS_KEY_FILE" "$UNIT_PATH" "${UNIT_PATH}.d" "${CONFIG_DIR}/env"; then return 0; fi
  _systemd="$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9]*\).*/\1/p')"
  if [ "${_systemd:-0}" -lt 247 ]; then
    warn "systemd is older than 247: the credentials saved in the panel are stored unencrypted"
    return 0
  fi
  make_secrets_key root:root
  as_root mkdir -p "${UNIT_PATH}.d"
  as_root sh -c 'printf "[Service]\nLoadCredential=deploymatic-secrets-key:%s\n" "$1" >"$2" && chmod 0644 "$2"' \
    sh "$KEY_FILE" "$UNIT_KEY_CONF" || die "could not write ${UNIT_KEY_CONF}"
  as_root systemctl daemon-reload
}

restart_service_if_running() {
  [ "$SERVICE_STARTED" -eq 1 ] && return 0
  if service_active; then
    setup_privileges /etc
    step "Restarting ${SERVICE_NAME}.service"
    as_root systemctl restart "$SERVICE_NAME" || warn "restart failed; check: journalctl -u ${SERVICE_NAME}"
    ok "${SERVICE_NAME}.service restarted"
  fi
}

# Offers to start a service whose configuration was just written, and to generate the
# first setup token.
start_fresh_service() {
  [ "$FRESH_CONFIG" -eq 1 ] && service_installed && has_systemd || return 0
  service_active && return 0
  ask "Start ${SERVICE_NAME} now and generate a setup token?" y || return 0
  setup_privileges /etc
  step "Starting ${SERVICE_NAME}.service"
  as_root systemctl start "$SERVICE_NAME" || { warn "start failed; check: journalctl -u ${SERVICE_NAME}"; return 0; }
  ok "${SERVICE_NAME}.service started"
  wait_for "the server" binary_healthy || warn "${SERVICE_NAME} is not answering yet; check: journalctl -u ${SERVICE_NAME}"
  print_setup_token binary
}

binary_healthy() { curl -fsS -o /dev/null http://127.0.0.1:8080/healthz 2>/dev/null; }

next_steps() {
  info ""
  info "${C_BOLD}Next steps${C_RESET}"
  if service_installed; then
    if service_active && [ "$FRESH_CONFIG" -eq 1 ]; then
      info "  Put it behind a TLS-terminating reverse proxy for ${PUBLIC_URL} -> http://127.0.0.1:8080"
      info "  New setup token:  sh setup.sh setup-token"
      info "  Logs:             journalctl -u ${SERVICE_NAME} -f"
      return 0
    elif service_active; then
      info "  Logs:     journalctl -u ${SERVICE_NAME} -f"
    else
      info "  1. Edit ${CONFIG_DIR}/deploymatic.yaml (issuers, projects, environments)."
      info "  2. Check it:  ${BIN_NAME} check-config ${CONFIG_DIR}/deploymatic.yaml"
      info "  3. Start it:  sudo systemctl start ${SERVICE_NAME}"
    fi
  else
    info "  1. Start from the example: https://github.com/${REPO}/blob/main/examples/deploymatic.yaml"
    info "  2. Check it:  ${BIN_NAME} check-config deploymatic.yaml"
    info "  3. Serve it:  ${BIN_NAME} serve deploymatic.yaml"
  fi
  info "  Put it behind a TLS-terminating reverse proxy, then open the admin panel to finish setup."
  if supports_setup_token; then
    info "  On first start, get the setup token with:  sudo -u ${SERVICE_NAME} ${BIN_NAME} setup-token ${CONFIG_FILE}"
  fi
}

# ---------------------------------------------------------------------------
# Configuration and setup mode

FRESH_CONFIG=0
PUBLIC_URL=""

# supports_setup_token: true when $VERSION has `deploymatic setup-token` and starts in
# setup mode without projects.
supports_setup_token() { [ -n "$VERSION" ] && version_gt "$VERSION" "$LAST_WITHOUT_SETUP_TOKEN"; }

require_setup_token_release() {
  supports_setup_token \
    || die "installing with ${METHOD} needs a release newer than v${LAST_WITHOUT_SETUP_TOKEN} (asked for ${VERSION})"
}

# Asks for the domain (once) and sets DOMAIN and PUBLIC_URL. Accepts a bare domain
# (deploy.example.com -> https://deploy.example.com), localhost[:port] for a local
# trial (-> http://localhost:<port>), or a full https:// origin.
resolve_domain() {
  [ -n "$PUBLIC_URL" ] && return 0
  if [ -z "$DOMAIN" ]; then
    has_tty && [ "$ASSUME_YES" -eq 0 ] \
      || die "--domain is required (the domain the admin panel is reached at, e.g. deploy.example.com)"
    info ""
    info "DeployMatic needs the domain its admin panel will be reached at, e.g. deploy.example.com"
    info "${C_DIM}(the first-boot setup page will be https://<domain>/setup; use 'localhost' to try it locally)${C_RESET}"
    DOMAIN="$(ask_value "Domain" "")"
    [ -n "$DOMAIN" ] || die "a domain is required"
  fi
  _d="$DOMAIN"
  case "$_d" in
    https://*) _d="${_d#https://}"; _d="${_d%/}" ;;
    http://*) _d="${_d#http://}"; _d="${_d%/}"
      case "$_d" in localhost|localhost:*|127.0.0.1|127.0.0.1:*) ;;
        *) die "use https:// for ${DOMAIN} (plain http:// is only for localhost)" ;; esac ;;
  esac
  printf '%s' "$_d" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$' \
    || die "invalid domain: ${DOMAIN}"
  DOMAIN="$(printf '%s' "${_d%%:*}" | tr '[:upper:]' '[:lower:]')"
  _port="${_d#"${_d%%:*}"}"
  case "$DOMAIN" in
    localhost|127.0.0.1)
      if [ -z "$_port" ]; then
        if [ "$METHOD" = "docker" ]; then _port=":${HOST_PORT}"; else _port=":8080"; fi
      fi
      PUBLIC_URL="http://${DOMAIN}${_port}" ;;
    *) PUBLIC_URL="https://${DOMAIN}${_port}" ;;
  esac
}

# write_fresh_config LISTEN COSIGN [as_root]: writes $CONFIG_FILE for a new install:
# the admin panel at $PUBLIC_URL, the GitHub Actions issuer and no projects yet, so
# the server starts in setup mode.
write_fresh_config() {
  resolve_domain
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"
  cat >"${TMP_DIR}/deploymatic.yaml" <<EOF_CONFIG
# DeployMatic configuration, written by setup.sh.
# Projects can be added here or in the admin panel. Reference:
# https://github.com/${REPO}/blob/${VERSION}/examples/deploymatic.yaml
server:
  listen: $1
  database: /var/lib/deploymatic/deploymatic.db
  cosign_binary: $2

# The admin panel. With no owner yet it starts in setup mode at ${PUBLIC_URL}/setup.
admin:
  public_url: ${PUBLIC_URL}

issuers:
  github:
    url: ${OIDC_ISSUER}
    max_token_age_secs: 300
EOF_CONFIG
  setup_privileges /etc
  as_root mkdir -p "$CONFIG_DIR"
  as_root cp "${TMP_DIR}/deploymatic.yaml" "$CONFIG_FILE"
  as_root chmod 0644 "$CONFIG_FILE"
  ok "configuration written to ${CONFIG_FILE} (admin panel at ${PUBLIC_URL})"
}

# Warns when an existing configuration has no admin panel: there is no setup mode then.
check_admin_config() {
  grep -Eq '^admin:' "$1" 2>/dev/null && return 0
  warn "$1 has no 'admin:' section: add 'admin: {public_url: https://<domain>}' to enable the admin panel and its setup page"
}

# wait_for "what" COMMAND...: retries COMMAND for up to a minute.
wait_for() {
  _what="$1"; shift
  _i=0
  while [ "$_i" -lt 30 ]; do
    if "$@"; then return 0; fi
    _i=$((_i + 1))
    sleep 2
  done
  return 1
}

# print_setup_token METHOD: generates a one-time setup token on the server and shows
# where to use it.
print_setup_token() {
  step "Generating a one-time setup token"
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"
  _err="${TMP_DIR}/setup-token.log"
  case "$1" in
    binary) _token="$(run_as_service_user "$BIN_PATH" setup-token "$CONFIG_FILE" 2>"$_err")" || _token="" ;;
    docker) _token="$(docker_cmd exec "$CONTAINER_NAME" deploymatic setup-token "$CONTAINER_CONFIG" 2>"$_err")" || _token="" ;;
    helm) _token="$(kubectl exec -n "$NAMESPACE" "deploy/${RELEASE_NAME}" -- deploymatic setup-token "$CONTAINER_CONFIG" 2>"$_err")" || _token="" ;;
  esac
  if [ -z "$_token" ]; then
    if grep -q "already complete" "$_err" 2>/dev/null; then
      ok "setup is already complete (an owner exists); sign in at ${PUBLIC_URL:-the admin panel}"
    else
      sed 's/^/  /' "$_err" >&2 2>/dev/null || true
      warn "could not generate a setup token; retry later with: sh setup.sh setup-token --method $1"
    fi
    return 0
  fi
  printf '%s' "$_token" | grep -Eq '^[A-Za-z0-9_-]{16,}$' || { warn "unexpected setup-token output"; return 0; }
  [ -n "$PUBLIC_URL" ] || PUBLIC_URL="$(current_public_url "$1")"
  info ""
  info "${C_BOLD}Finish setup in the browser${C_RESET}"
  info "  Open:   ${PUBLIC_URL:-https://<domain>}/setup"
  info "  Token:  ${C_BOLD}${_token}${C_RESET}   ${C_DIM}(valid for 1 hour; a new one replaces it)${C_RESET}"
  info "  Then enter the owner email and the SMTP settings. A verification code is emailed"
  info "  to the owner: it confirms both the owner address and the SMTP settings."
  info ""
}

# The public URL recorded in an installed configuration, if any.
current_public_url() {
  case "$1" in
    binary|docker) sed -n 's/^  public_url: *//p' "$CONFIG_FILE" 2>/dev/null | head -n 1 | tr -d "\"'" ;;
    helm) kubectl get configmap -n "$NAMESPACE" "$RELEASE_NAME" -o jsonpath='{.data.deploymatic\.yaml}' 2>/dev/null \
            | sed -n 's/^  public_url: *//p' | head -n 1 | tr -d "\"'" ;;
  esac
}

# Runs a command as the service user (it owns the database).
run_as_service_user() {
  if [ "$(id -u)" -eq 0 ]; then
    if command -v runuser >/dev/null 2>&1; then runuser -u "$SERVICE_NAME" -- "$@"
    else setpriv --reuid="$SERVICE_NAME" --regid="$SERVICE_NAME" --init-groups "$@"; fi
  elif [ "$(id -un)" = "$SERVICE_NAME" ]; then "$@"
  elif command -v sudo >/dev/null 2>&1; then sudo -u "$SERVICE_NAME" "$@"
  elif command -v doas >/dev/null 2>&1; then doas -u "$SERVICE_NAME" "$@"
  else die "run this as root to generate the setup token"; fi
}

# ---------------------------------------------------------------------------
# Signed container image and chart

# Verifies a signed OCI artifact (image or chart) with cosign when it is installed.
verify_oci_signature() {
  # verify_oci_signature REF WHAT
  if ! command -v cosign >/dev/null 2>&1; then
    [ "$REQUIRE_SIGNATURE" = "1" ] && die "cosign is not installed; it is needed with --require-signature"
    warn "cosign is not installed: the signature of the $2 is not verified"
    return 0
  fi
  step "Verifying the signature of the $2"
  _escaped="$(printf '%s' "$VERSION" | sed 's/[.+]/\\&/g')"
  _identity="^https://github\.com/jgermade/deploymatic/\.github/workflows/release\.yml@refs/(heads/main|tags/${_escaped})\$"
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"
  if cosign verify "$1" \
      --certificate-identity-regexp "$_identity" \
      --certificate-oidc-issuer "$OIDC_ISSUER" >/dev/null 2>"${TMP_DIR}/cosign.log"; then
    ok "signed by the ${REPO} release workflow"
    return 0
  fi
  sed 's/^/  /' "${TMP_DIR}/cosign.log" >&2 || true
  die "the signature of $1 does not verify; not installing"
}

# Sets IMAGE_REF to the release's signed image, by digest (from the release's IMAGE.txt).
resolve_image() {
  resolve_version
  require_setup_token_release
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"
  download "https://github.com/${REPO}/releases/download/${VERSION}/IMAGE.txt" "${TMP_DIR}/IMAGE.txt" \
    || die "${VERSION} has no container image (IMAGE.txt)"
  IMAGE_REF="$(head -n 1 "${TMP_DIR}/IMAGE.txt" | tr -d '[:space:]')"
  printf '%s' "$IMAGE_REF" | grep -Eq "^${IMAGE_REPO}@sha256:[0-9a-f]{64}\$" \
    || die "unexpected image reference in IMAGE.txt: ${IMAGE_REF}"
  verify_oci_signature "$IMAGE_REF" "container image"
}

# ---------------------------------------------------------------------------
# Docker

DOCKER_SUDO=""
docker_cmd() { if [ -n "$DOCKER_SUDO" ]; then "$DOCKER_SUDO" docker "$@"; else docker "$@"; fi; }

setup_docker() {
  need docker
  if docker info >/dev/null 2>&1; then DOCKER_SUDO=""; return 0; fi
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo docker info >/dev/null 2>&1; then
    DOCKER_SUDO="sudo"
    return 0
  fi
  die "cannot reach the Docker daemon (is it running, and may this user use it?)"
}

docker_installed() {
  command -v docker >/dev/null 2>&1 || return 1
  docker_cmd container inspect "$CONTAINER_NAME" >/dev/null 2>&1
}

docker_version() {
  docker_cmd container inspect -f '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$CONTAINER_NAME" 2>/dev/null \
    | tr -d '[:space:]'
}

docker_port() {
  _p="$(docker_cmd container inspect -f '{{ (index (index .HostConfig.PortBindings "8080/tcp") 0).HostPort }}' "$CONTAINER_NAME" 2>/dev/null | tr -d '[:space:]')"
  printf '%s' "${_p:-$HOST_PORT}"
}

docker_healthy() { docker_cmd exec "$CONTAINER_NAME" curl -fsS -o /dev/null http://127.0.0.1:8080/healthz 2>/dev/null; }

# Sets KEY_ENV to the key's path in the container, making the key if there is none.
setup_container_key() {
  # Set up by hand; an argument would win over the file.
  KEY_ENV="$(as_root sed -n 's/^DEPLOYMATIC_SECRETS_KEY_FILE=//p' "${CONFIG_DIR}/env" 2>/dev/null | tail -n 1)"
  [ -z "$KEY_ENV" ] || return 0
  KEY_ENV="$CONTAINER_KEY"
  # Not ours to replace: DeployMatic refuses to start when it cannot read it.
  as_root test -e "$KEY_FILE" && return 0
  # The user DeployMatic runs as in the image.
  make_secrets_key 10001:10001
  docker_cmd run --rm --entrypoint cat -v "${CONFIG_DIR}:/etc/deploymatic:ro" "$IMAGE_REF" "$CONTAINER_KEY" >/dev/null 2>&1 && return 0
  # Rootless Docker and user namespaces map the user to another one.
  as_root rm -f "$KEY_FILE"
  KEY_ENV=""
  warn "the container cannot read ${KEY_FILE} (rootless Docker?), so it was removed: the credentials saved in the panel are stored unencrypted. See https://github.com/${REPO}#encrypted-credentials"
}

# Creates (or recreates) the container from IMAGE_REF with the configuration in
# $CONFIG_DIR (read-only) and the data in the $VOLUME_NAME volume.
run_container() {
  docker_cmd pull -q "$IMAGE_REF" >/dev/null || die "could not pull ${IMAGE_REF}"
  setup_privileges /etc
  setup_container_key
  if docker_installed; then
    docker_cmd rm -f "$CONTAINER_NAME" >/dev/null
  fi
  _envfile=""
  [ -f "${CONFIG_DIR}/env" ] && _envfile="${CONFIG_DIR}/env"
  step "Starting the ${CONTAINER_NAME} container"
  if [ -n "$_envfile" ]; then
    docker_cmd run -d --name "$CONTAINER_NAME" --restart unless-stopped \
      -p "127.0.0.1:${HOST_PORT}:8080" \
      -v "${VOLUME_NAME}:/var/lib/deploymatic" \
      -v "${CONFIG_DIR}:/etc/deploymatic:ro" \
      -e "DEPLOYMATIC_SECRETS_KEY_FILE=${KEY_ENV}" \
      --env-file "$_envfile" \
      --label "org.opencontainers.image.version=${VERSION}" \
      "$IMAGE_REF" >/dev/null || die "could not start the container"
  else
    docker_cmd run -d --name "$CONTAINER_NAME" --restart unless-stopped \
      -p "127.0.0.1:${HOST_PORT}:8080" \
      -v "${VOLUME_NAME}:/var/lib/deploymatic" \
      -v "${CONFIG_DIR}:/etc/deploymatic:ro" \
      -e "DEPLOYMATIC_SECRETS_KEY_FILE=${KEY_ENV}" \
      --label "org.opencontainers.image.version=${VERSION}" \
      "$IMAGE_REF" >/dev/null || die "could not start the container"
  fi
  ok "${CONTAINER_NAME} running ${VERSION} on 127.0.0.1:${HOST_PORT}"
  wait_for "the container" docker_healthy || warn "the container is not answering yet; check: docker logs ${CONTAINER_NAME}"
}

docker_install() {
  setup_docker
  resolve_image
  if [ -f "$CONFIG_FILE" ]; then
    info "${C_DIM}Keeping the existing ${CONFIG_FILE}${C_RESET}"
    check_admin_config "$CONFIG_FILE"
    if ! grep -Eq '^  listen: *"?0\.0\.0\.0:8080"?' "$CONFIG_FILE"; then
      warn "${CONFIG_FILE} must listen on 0.0.0.0:8080 for the container"
    fi
  else
    write_fresh_config "0.0.0.0:8080" "/usr/local/bin/cosign"
    FRESH_CONFIG=1
  fi
  run_container
  print_setup_token docker
  info "${C_BOLD}Next steps${C_RESET}"
  info "  Put it behind a TLS-terminating reverse proxy for ${PUBLIC_URL:-https://<domain>} -> http://127.0.0.1:${HOST_PORT}"
  info "  Configuration: ${CONFIG_FILE} (restart with: docker restart ${CONTAINER_NAME})"
  info "  Logs:          docker logs -f ${CONTAINER_NAME}"
}

docker_update() {
  setup_docker
  _current="$(docker_version)"
  resolve_image
  if [ "$_current" = "$VERSION" ]; then
    ok "the ${CONTAINER_NAME} container already runs ${VERSION}"
    return 0
  fi
  info "Updating the ${CONTAINER_NAME} container ${_current:-unknown} -> ${VERSION}"
  HOST_PORT="$(docker_port)"
  run_container
}

docker_uninstall() {
  setup_docker
  ask "Remove the ${CONTAINER_NAME} container?" n || { info "Aborted."; return 0; }
  docker_cmd rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  ok "container removed"
  if [ "$PURGE" -eq 1 ] || { [ "$ASSUME_YES" -eq 0 ] && ask "Also delete the ${VOLUME_NAME} volume and ${CONFIG_DIR} (database, audit log, configuration)?" n; }; then
    docker_cmd volume rm "$VOLUME_NAME" >/dev/null 2>&1 || true
    setup_privileges /etc
    as_root rm -rf "$CONFIG_DIR"
    ok "volume and configuration deleted"
  else
    info "${C_DIM}Kept the ${VOLUME_NAME} volume and ${CONFIG_DIR}; pass --purge to delete them.${C_RESET}"
  fi
}

# ---------------------------------------------------------------------------
# Helm (Kubernetes)

setup_helm() {
  need helm
  need kubectl
  kubectl version --request-timeout=10s >/dev/null 2>&1 \
    || die "kubectl cannot reach a cluster (check the current context: kubectl config current-context)"
  info "${C_DIM}Kubernetes context: $(kubectl config current-context 2>/dev/null || printf 'unknown'), namespace: ${NAMESPACE}${C_RESET}"
}

helm_installed() {
  command -v helm >/dev/null 2>&1 || return 1
  [ -n "$(helm list -n "$NAMESPACE" --filter "^${RELEASE_NAME}\$" --short 2>/dev/null)" ]
}

helm_version() {
  helm list -n "$NAMESPACE" --filter "^${RELEASE_NAME}\$" 2>/dev/null \
    | awk 'NR > 1 { print $NF }' | head -n 1 | tr -d '[:space:]'
}

helm_healthy() {
  kubectl exec -n "$NAMESPACE" "deploy/${RELEASE_NAME}" -- curl -fsS -o /dev/null http://127.0.0.1:8080/healthz >/dev/null 2>&1
}

resolve_chart() {
  resolve_version
  require_setup_token_release
  CHART_VERSION="${VERSION#v}"
  verify_oci_signature "${CHART_REPO}:${CHART_VERSION}" "Helm chart"
}

# Detection of what the cluster already has, so the ingress gets a real certificate.
# Without one, the controller serves its own self-signed default certificate (Traefik:
# "TRAEFIK DEFAULT CERT"), which browsers and TLS-inspecting proxies reject.

# The default IngressClass, else the only one.
detect_ingress_class() {
  _classes="$(kubectl get ingressclass -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.annotations.ingressclass\.kubernetes\.io/is-default-class}{"\n"}{end}' 2>/dev/null || true)"
  _default="$(printf '%s\n' "$_classes" | awk '$2 == "true" { print $1; exit }')"
  if [ -n "$_default" ]; then printf '%s' "$_default"; return 0; fi
  [ "$(printf '%s\n' "$_classes" | awk 'NF' | wc -l)" -eq 1 ] && printf '%s\n' "$_classes" | awk 'NF { print $1 }'
}

# covers_domain SAN_LIST: true when a DNS name of the certificate (one per line, or
# comma-separated, with or without "DNS:") matches $DOMAIN exactly, or as a wildcard
# one level up.
covers_domain() {
  _parent="${DOMAIN#*.}"
  printf '%s\n' "$1" | tr ',' '\n' | sed 's/^ *DNS://; s/ *$//' | while read -r _san; do
    if [ "$_san" = "$DOMAIN" ] || [ "$_san" = "*.${_parent}" ]; then echo yes; break; fi
  done | grep -q yes
}

# secret_covers_domain NAMESPACE NAME: true when the TLS Secret's certificate covers
# $DOMAIN. Reads the SANs from `openssl x509 -text`, which LibreSSL (macOS) also has,
# unlike `-ext`.
secret_covers_domain() {
  _sans="$(kubectl get secret -n "$1" "$2" -o jsonpath='{.data.tls\.crt}' 2>/dev/null \
    | base64 -d 2>/dev/null | openssl x509 -noout -text 2>/dev/null \
    | grep -o 'DNS:[^,[:space:]]*' || true)"
  [ -n "$_sans" ] && covers_domain "$_sans"
}

# A TLS Secret in $NAMESPACE whose certificate covers $DOMAIN (ingresses only use
# Secrets from their own namespace).
detect_tls_secret() {
  for _name in $(kubectl get secrets -n "$NAMESPACE" --field-selector type=kubernetes.io/tls -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
    if secret_covers_domain "$NAMESPACE" "$_name"; then printf '%s' "$_name"; return 0; fi
  done
}

# A TLS Secret in another namespace that covers $DOMAIN, as NAMESPACE/NAME: an ingress
# in $NAMESPACE cannot use it, but the user should know it is there.
detect_foreign_tls_secret() {
  kubectl get secrets -A --field-selector type=kubernetes.io/tls -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}' 2>/dev/null \
    | while read -r _ns _name; do
        [ -n "$_name" ] && [ "$_ns" != "$NAMESPACE" ] || continue
        if secret_covers_domain "$_ns" "$_name"; then printf '%s/%s' "$_ns" "$_name"; break; fi
      done
}

# The Secret of Traefik's default TLSStore, as NAMESPACE/NAME, when its certificate
# covers $DOMAIN: Traefik then serves it for any TLS router without its own certificate.
detect_traefik_default_cert() {
  for _crd in tlsstores.traefik.io tlsstores.traefik.containo.us; do
    kubectl get "$_crd" -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.defaultCertificate.secretName}{"\n"}{end}' 2>/dev/null \
      | while read -r _ns _store _secret; do
          [ "$_store" = "default" ] && [ -n "$_secret" ] || continue
          if secret_covers_domain "$_ns" "$_secret"; then printf '%s/%s' "$_ns" "$_secret"; break; fi
        done
  done | head -n 1
}

# A cert-manager ClusterIssuer: the only one, else the first with "prod" in its name,
# else the first that is not a staging one.
detect_cluster_issuer() {
  _issuers="$(kubectl get clusterissuers.cert-manager.io -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)"
  [ -n "$_issuers" ] || return 0
  if [ "$(printf '%s\n' "$_issuers" | awk 'NF' | wc -l)" -eq 1 ]; then printf '%s' "$_issuers" | awk 'NF { print; exit }'; return 0; fi
  _issuer="$(printf '%s\n' "$_issuers" | grep -i prod | grep -iv staging | head -n 1)"
  [ -n "$_issuer" ] || _issuer="$(printf '%s\n' "$_issuers" | awk 'NF' | grep -iv staging | head -n 1)"
  printf '%s' "$_issuer"
}

# A Traefik ACME resolver, from the arguments of the Traefik Deployment or DaemonSet
# (--certificatesresolvers.<name>.acme...; Helm values and k3s HelmChartConfig end
# up there too).
detect_traefik_resolver() {
  for _kind in deployments daemonsets; do
    kubectl get "$_kind" -A -o jsonpath='{range .items[*].spec.template.spec.containers[*]}{.args}{"\n"}{end}' 2>/dev/null || true
  done | tr ',' '\n' | sed -n 's/.*--certificatesresolvers\.\([A-Za-z0-9_-]*\)\..*/\1/p' | head -n 1
}

# Installs cert-manager (unless it is there) and a Let's Encrypt ClusterIssuer that
# answers HTTP-01 challenges through the ingress class in use, then switches the
# ingress to that issuer. Needs $DOMAIN to resolve to the cluster and port 80 to be
# reachable from the Internet.
setup_letsencrypt() {
  _class="$INGRESS_CLASS"
  [ "$_class" = "-" ] && _class="$(detect_ingress_class)"
  [ -n "$_class" ] || die "Let's Encrypt needs an ingress class: pass --ingress-class"
  if [ -z "$ACME_EMAIL" ] && has_tty && [ "$ASSUME_YES" -eq 0 ]; then
    ACME_EMAIL="$(ask_value "Email for Let's Encrypt expiry notices (optional)" "")"
    if [ -n "$ACME_EMAIL" ]; then
      printf '%s' "$ACME_EMAIL" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' \
        || die "invalid email: ${ACME_EMAIL}"
    fi
  fi
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deploymatic-setup)"

  if kubectl get crd clusterissuers.cert-manager.io >/dev/null 2>&1; then
    info "${C_DIM}cert-manager is already installed${C_RESET}"
  else
    ask "Install cert-manager ${CERT_MANAGER_VERSION} in the cluster (namespace cert-manager)?" y \
      || die "no certificate source; rerun with --tls-issuer, --tls-secret, --tls-certresolver or --no-tls"
    step "Installing cert-manager ${CERT_MANAGER_VERSION}"
    helm upgrade --install cert-manager "$CERT_MANAGER_CHART" --version "$CERT_MANAGER_VERSION" \
      --namespace cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m \
      || die "cert-manager install failed"
    ok "cert-manager installed"
  fi

  if kubectl get "clusterissuer/${LETSENCRYPT_ISSUER}" >/dev/null 2>&1; then
    ok "using the existing ClusterIssuer ${LETSENCRYPT_ISSUER}"
    TLS_MODE="issuer"
    TLS_VALUE="$LETSENCRYPT_ISSUER"
    return 0
  fi
  step "Creating the ClusterIssuer ${LETSENCRYPT_ISSUER} (HTTP-01 through ${_class})"
  _email_line=""
  [ -n "$ACME_EMAIL" ] && _email_line="    email: ${ACME_EMAIL}"
  # The cert-manager webhook may take a moment to accept resources after the install.
  _i=0
  until kubectl apply -f - >/dev/null 2>"${TMP_DIR}/issuer.log" <<EOF_ISSUER
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: ${LETSENCRYPT_ISSUER}
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
${_email_line}
    privateKeySecretRef:
      name: ${LETSENCRYPT_ISSUER}-account
    solvers:
      - http01:
          ingress:
            ingressClassName: ${_class}
EOF_ISSUER
  do
    _i=$((_i + 1))
    if [ "$_i" -ge 12 ]; then
      sed 's/^/  /' "${TMP_DIR}/issuer.log" >&2 || true
      die "could not create the ClusterIssuer ${LETSENCRYPT_ISSUER}"
    fi
    sleep 5
  done
  if kubectl wait --for=condition=Ready "clusterissuer/${LETSENCRYPT_ISSUER}" --timeout=120s >/dev/null 2>&1; then
    ok "ClusterIssuer ${LETSENCRYPT_ISSUER} ready"
  else
    warn "the ClusterIssuer ${LETSENCRYPT_ISSUER} is not ready yet; check: kubectl describe clusterissuer ${LETSENCRYPT_ISSUER}"
  fi
  TLS_MODE="issuer"
  TLS_VALUE="$LETSENCRYPT_ISSUER"
}

# Picks how the ingress gets its certificate, unless --tls-* / --no-tls said it:
# an existing Secret for the domain, else Traefik's default certificate when it covers
# the domain, else cert-manager, else a Traefik resolver.
choose_ingress_tls() {
  [ -n "$TLS_MODE" ] && return 0
  step "Looking for a certificate source for ${DOMAIN}"
  command -v openssl >/dev/null 2>&1 \
    || warn "'openssl' was not found: existing certificates cannot be checked for ${DOMAIN}"
  _found_mode=""; _found_value=""
  if _v="$(detect_tls_secret)" && [ -n "$_v" ]; then
    _found_mode="secret"; _found_value="$_v"; _what="the TLS Secret ${_v} (covers ${DOMAIN})"
  elif _v="$(detect_traefik_default_cert)" && [ -n "$_v" ]; then
    _found_mode="traefikdefault"; _found_value="$_v"; _what="Traefik's default certificate, the Secret ${_v} (covers ${DOMAIN})"
  elif _v="$(detect_cluster_issuer)" && [ -n "$_v" ]; then
    _found_mode="issuer"; _found_value="$_v"; _what="the cert-manager ClusterIssuer ${_v}"
  elif _v="$(detect_traefik_resolver)" && [ -n "$_v" ]; then
    _found_mode="certresolver"; _found_value="$_v"; _what="the Traefik certificate resolver ${_v}"
  fi
  if [ -n "$_found_mode" ]; then
    ok "found ${_what}"
    if ask "Use it for ${DOMAIN}?" y; then TLS_MODE="$_found_mode"; TLS_VALUE="$_found_value"; return 0; fi
  else
    warn "found no certificate source for ${DOMAIN}: checked TLS Secrets in ${NAMESPACE}, Traefik's default TLSStore, cert-manager ClusterIssuers and Traefik ACME resolvers"
    if _v="$(detect_foreign_tls_secret)" && [ -n "$_v" ]; then
      info "  The TLS Secret ${_v} covers ${DOMAIN}, but an ingress only uses Secrets from its own"
      info "  namespace: copy it into ${NAMESPACE} (or issue one there) and choose option 2."
    fi
  fi
  if ! has_tty || [ "$ASSUME_YES" -eq 1 ]; then
    die "the ingress needs a certificate: pass --letsencrypt, --tls-issuer, --tls-secret, --tls-certresolver or --no-tls"
  fi
  info "Where does the certificate for ${DOMAIN} come from?"
  info "  1) A cert-manager ClusterIssuer"
  info "  2) An existing TLS Secret in ${NAMESPACE}"
  info "  3) A Traefik ACME certificate resolver"
  info "  4) None: TLS is terminated in front of the cluster"
  info "  5) I have none: get one from Let's Encrypt (installs cert-manager in the cluster)"
  printf 'Choose an option [5]: ' >&2
  read -r _t </dev/tty || _t=""
  case "${_t:-5}" in
    1) TLS_MODE="issuer"; TLS_VALUE="$(ask_value "ClusterIssuer" "")" ;;
    2) TLS_MODE="secret"; TLS_VALUE="$(ask_value "TLS Secret name" "")" ;;
    3) TLS_MODE="certresolver"; TLS_VALUE="$(ask_value "Traefik certificate resolver" "")" ;;
    4) TLS_MODE="none"; return 0 ;;
    5) TLS_MODE="letsencrypt"; return 0 ;;
    *) die "unknown option: ${_t}" ;;
  esac
  printf '%s' "$TLS_VALUE" | grep -Eq '^[A-Za-z0-9]([-A-Za-z0-9_.]{0,251}[A-Za-z0-9])?$' \
    || die "invalid name: ${TLS_VALUE}"
}

helm_install() {
  setup_helm
  resolve_chart
  resolve_domain
  case "$DOMAIN" in localhost|127.0.0.1) die "use the domain the cluster is reached at, not ${DOMAIN}" ;; esac
  [ -n "$TLS_MODE" ] && [ -z "$INGRESS_CLASS" ] && INGRESS_CLASS="-"
  if [ -z "$INGRESS_CLASS" ] && has_tty && [ "$ASSUME_YES" -eq 0 ]; then
    _detected_class="$(detect_ingress_class)"
    if [ -n "$_detected_class" ]; then _want_def="y"; else _want_def="n"; fi
    if ask "Create an ingress for ${DOMAIN}?" "$_want_def"; then
      INGRESS_CLASS="$(ask_value "Ingress class (empty for the cluster default)" "$_detected_class")"
      [ -n "$INGRESS_CLASS" ] || INGRESS_CLASS="-"
      [ "$INGRESS_CLASS" = "-" ] || printf '%s' "$INGRESS_CLASS" | grep -Eq '^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$' \
        || die "invalid ingress class: ${INGRESS_CLASS}"
    fi
  fi
  [ -n "$INGRESS_CLASS" ] && choose_ingress_tls
  [ "$TLS_MODE" = "letsencrypt" ] && setup_letsencrypt

  set -- upgrade --install "$RELEASE_NAME" "$CHART_REF" --version "$CHART_VERSION" \
    --namespace "$NAMESPACE" --create-namespace --wait --timeout 5m \
    --set-string "domain=${DOMAIN}"
  if [ -n "$INGRESS_CLASS" ]; then
    _class=""
    [ "$INGRESS_CLASS" != "-" ] && _class="$INGRESS_CLASS"
    set -- "$@" --set ingress.enabled=true \
      --set-string "ingress.className=${_class}" \
      --set-string "ingress.hosts[0].host=${DOMAIN}" \
      --set-string "ingress.hosts[0].paths[0].path=/" \
      --set-string "ingress.hosts[0].paths[0].pathType=Prefix"
    case "$TLS_MODE" in
      issuer)
        set -- "$@" \
          --set-string 'ingress.annotations.cert-manager\.io/cluster-issuer='"$TLS_VALUE" \
          --set-string "ingress.tls[0].secretName=${RELEASE_NAME}-tls" \
          --set-string "ingress.tls[0].hosts[0]=${DOMAIN}" ;;
      secret)
        set -- "$@" \
          --set-string "ingress.tls[0].secretName=${TLS_VALUE}" \
          --set-string "ingress.tls[0].hosts[0]=${DOMAIN}" ;;
      certresolver)
        set -- "$@" \
          --set-string 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.entrypoints=websecure' \
          --set-string 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.tls=true' \
          --set-string 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.tls\.certresolver='"$TLS_VALUE" \
          --set-string "ingress.tls[0].hosts[0]=${DOMAIN}" ;;
      traefikdefault)
        set -- "$@" \
          --set-string 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.entrypoints=websecure' \
          --set-string 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.tls=true' \
          --set-string "ingress.tls[0].hosts[0]=${DOMAIN}" ;;
    esac
  fi
  step "Installing the ${RELEASE_NAME} release in ${NAMESPACE}"
  helm "$@" || die "helm install failed"
  ok "${RELEASE_NAME} ${VERSION} installed in ${NAMESPACE}"
  wait_for "the pod" helm_healthy || warn "the pod is not answering yet; check: kubectl logs -n ${NAMESPACE} deploy/${RELEASE_NAME}"
  print_setup_token helm
  info "${C_BOLD}Next steps${C_RESET}"
  if [ -z "$INGRESS_CLASS" ]; then
    info "  Route ${PUBLIC_URL} (with TLS) to the service ${RELEASE_NAME}.${NAMESPACE}, or try it with:"
    info "    kubectl port-forward -n ${NAMESPACE} svc/${RELEASE_NAME} 8080:80"
  else
    case "$TLS_MODE" in
      issuer) info "  cert-manager issues ${RELEASE_NAME}-tls (usually within a minute); check READY with:"
              info "    kubectl get certificate -n ${NAMESPACE}" ;;
      traefikdefault) info "  Traefik serves its default certificate (${TLS_VALUE}) for ${DOMAIN}." ;;
      certresolver) info "  Traefik requests the certificate on the first HTTPS request (resolver ${TLS_VALUE})." ;;
      none) info "  The ingress has no certificate: terminate TLS for ${DOMAIN} in front of the cluster." ;;
    esac
  fi
  info "  Change values with: helm upgrade ${RELEASE_NAME} ${CHART_REF} -n ${NAMESPACE} --reuse-values --set ..."
}

helm_update() {
  setup_helm
  _current="$(helm_version)"
  resolve_chart
  if [ "$_current" = "$VERSION" ]; then
    ok "the ${RELEASE_NAME} release already runs ${VERSION}"
    return 0
  fi
  info "Updating the ${RELEASE_NAME} release ${_current:-unknown} -> ${VERSION}"
  # New chart defaults (the image digest above all) and the values set at install.
  helm upgrade "$RELEASE_NAME" "$CHART_REF" --version "$CHART_VERSION" \
    --namespace "$NAMESPACE" --reset-then-reuse-values --wait --timeout 5m \
    || die "helm upgrade failed (it needs Helm 3.14 or newer for --reset-then-reuse-values)"
  ok "${RELEASE_NAME} updated to ${VERSION}"
}

helm_uninstall() {
  setup_helm
  ask "Uninstall the ${RELEASE_NAME} release from ${NAMESPACE}?" n || { info "Aborted."; return 0; }
  helm uninstall "$RELEASE_NAME" --namespace "$NAMESPACE" --wait || die "helm uninstall failed"
  ok "release removed"
  if [ "$PURGE" -eq 1 ] || { [ "$ASSUME_YES" -eq 0 ] && ask "Also delete its volume (database, audit log)?" n; }; then
    kubectl delete pvc -n "$NAMESPACE" "$RELEASE_NAME" --ignore-not-found >/dev/null
    kubectl delete secret -n "$NAMESPACE" "${RELEASE_NAME}-secrets-key" --ignore-not-found >/dev/null
    ok "volume and its secrets key deleted"
  else
    info "${C_DIM}Kept the ${RELEASE_NAME} volume and its secrets key in ${NAMESPACE}; pass --purge to delete it.${C_RESET}"
  fi
}

# ---------------------------------------------------------------------------
# Actions

do_install() {
  case "$METHOD" in
    docker)
      if [ "${1:-}" != "force" ] && docker_installed; then
        info "Installed: the ${CONTAINER_NAME} container ($(docker_version))."
        info "Use 'update' to move to the latest release or 'reinstall' to recreate it."
        return 0
      fi
      docker_install
      return ;;
    helm)
      if [ "${1:-}" != "force" ] && helm_installed; then
        info "Installed: the ${RELEASE_NAME} release in ${NAMESPACE} ($(helm_version))."
        info "Use 'update' to move to the latest release or 'reinstall' to install it again."
        return 0
      fi
      helm_install
      return ;;
  esac
  _current="$(installed_version)"
  if [ -n "$_current" ] && [ "${1:-}" != "force" ]; then
    info "Installed: $(installed_label "$_current")."
    info "Use 'update' to move to the latest release or 'reinstall' to install again."
    return 0
  fi
  install_binary
  finish_migration
  setup_service
  restart_service_if_running
  start_fresh_service
  next_steps
}

do_update() {
  case "$METHOD" in
    docker) docker_installed || { info "No ${CONTAINER_NAME} container; installing it."; docker_install; return; }
      docker_update; return ;;
    helm) helm_installed || { info "No ${RELEASE_NAME} release in ${NAMESPACE}; installing it."; helm_install; return; }
      helm_update; return ;;
  esac
  _current="$(installed_version)"
  if [ -z "$_current" ]; then
    info "deploymatic is not installed in ${BIN_PATH}; installing it."
    do_install
    return
  fi
  resolve_version
  if [ "$_current" = "$VERSION" ] && ! legacy_installed; then
    ok "deploymatic ${_current} is already the latest release"
    return 0
  fi
  info "Updating $(installed_label "$_current") -> ${VERSION}"
  install_binary
  finish_migration
  setup_service_key
  restart_service_if_running
}

do_setup_token() {
  case "$METHOD" in
    docker) setup_docker; docker_installed || die "no ${CONTAINER_NAME} container" ;;
    helm) setup_helm; helm_installed || die "no ${RELEASE_NAME} release in ${NAMESPACE}" ;;
    *) [ -x "$BIN_PATH" ] || die "deploymatic is not installed in ${BIN_PATH}"
       [ -f "$CONFIG_FILE" ] || die "no ${CONFIG_FILE}; run: ${BIN_NAME} setup-token <config.yaml>" ;;
  esac
  print_setup_token "$METHOD"
}

do_uninstall() {
  case "$METHOD" in
    docker) docker_installed || { info "No ${CONTAINER_NAME} container; nothing to do."; return 0; }
      docker_uninstall; return ;;
    helm) helm_installed || { info "No ${RELEASE_NAME} release in ${NAMESPACE}; nothing to do."; return 0; }
      helm_uninstall; return ;;
  esac
  _current="$(installed_version)"
  if [ -z "$_current" ] && ! service_installed; then
    info "deploymatic is not installed in ${BIN_PATH}; nothing to do."
    return 0
  fi
  ask "Uninstall deploymatic ${_current:+${_current} }from ${BIN_PATH}?" n || { info "Aborted."; return 0; }

  if service_installed; then
    setup_privileges /etc
    step "Removing ${SERVICE_NAME}.service"
    if has_systemd; then
      as_root systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    as_root rm -f "$UNIT_PATH" "$UNIT_KEY_CONF"
    as_root rmdir "${UNIT_PATH}.d" 2>/dev/null || true
    if has_systemd; then as_root systemctl daemon-reload || true; fi
    ok "service removed"
  fi

  if [ -f "$LEGACY_UNIT" ]; then
    setup_privileges /etc
    if has_systemd; then
      as_root systemctl disable --now "$LEGACY_NAME" >/dev/null 2>&1 || true
    fi
    as_root rm -f "$LEGACY_UNIT"
    if has_systemd; then as_root systemctl daemon-reload || true; fi
    ok "${LEGACY_NAME}.service removed"
  fi

  setup_privileges "$PREFIX"
  step "Removing ${BIN_PATH}"
  as_root rm -f "$BIN_PATH" "$VERSION_FILE" "$LEGACY_BIN"
  as_root rmdir "$STATE_DIR" 2>/dev/null || true
  as_root rm -rf "$LEGACY_STATE_DIR"
  ok "binary removed"

  _have_data=0
  [ -d "$CONFIG_DIR" ] && _have_data=1
  [ -d "$DATA_DIR" ] && _have_data=1
  { [ -e "$LEGACY_CONFIG_DIR" ] || [ -e "$LEGACY_DATA_DIR" ]; } && _have_data=1
  if [ "$_have_data" -eq 1 ]; then
    if [ "$PURGE" -eq 1 ] || { [ "$ASSUME_YES" -eq 0 ] && ask "Also delete ${CONFIG_DIR} and ${DATA_DIR} (configuration, database, audit log)?" n; }; then
      setup_privileges /etc
      as_root rm -rf "$CONFIG_DIR" "$DATA_DIR" "$LEGACY_CONFIG_DIR" "$LEGACY_DATA_DIR"
      ok "configuration and data deleted"
    else
      info "${C_DIM}Kept ${CONFIG_DIR} and ${DATA_DIR}; pass --purge to delete them.${C_RESET}"
    fi
  fi
  if [ "$PURGE" -eq 1 ]; then
    for _user in "$SERVICE_NAME" "$LEGACY_NAME"; do
      if id "$_user" >/dev/null 2>&1; then as_root userdel "$_user" >/dev/null 2>&1 || true; fi
    done
  fi
  ok "deploymatic uninstalled"
}

# Picks the install method: the one given, else the one already installed, else
# asks (binary without a terminal).
choose_method() {
  [ -n "$METHOD" ] && return 0
  if [ -n "$(installed_version)" ]; then METHOD="binary"
  elif docker_installed; then METHOD="docker"
  elif helm_installed; then METHOD="helm"
  elif [ "${1:-}" = "ask" ] && [ "$ASSUME_YES" -eq 0 ] && has_tty; then
    info ""
    info "Install DeployMatic as:"
    info "  1) Binary (optionally a systemd service)"
    info "  2) Docker container"
    info "  3) Kubernetes, with Helm"
    printf 'Choose an option [1]: ' >&2
    read -r _m </dev/tty || _m=""
    case "${_m:-1}" in
      1|b|binary) METHOD="binary" ;;
      2|d|docker) METHOD="docker" ;;
      3|h|helm|k|kubernetes) METHOD="helm" ;;
      *) die "unknown option: ${_m}" ;;
    esac
  else
    METHOD="binary"
  fi
}

describe_install() {
  if [ -n "$(installed_version)" ]; then
    info "Installed: $(installed_label "$(installed_version)")"
  elif docker_installed; then
    info "Installed: the ${CONTAINER_NAME} Docker container ($(docker_version))"
  elif [ "$METHOD" = "helm" ] && helm_installed; then
    info "Installed: the ${RELEASE_NAME} Helm release in ${NAMESPACE} ($(helm_version))"
  else
    info "DeployMatic is not installed"
    return 1
  fi
}

menu() {
  info ""
  info "${C_BOLD}DeployMatic setup${C_RESET}"
  if describe_install; then _def="3"; else _def="1"; fi
  info ""
  info "  1) Install"
  info "  2) Reinstall"
  info "  3) Update to the latest release"
  info "  4) Uninstall"
  info "  5) Generate a setup token (first-boot setup page)"
  info "  q) Quit"
  info ""
  printf 'Choose an option [%s]: ' "$_def" >&2
  read -r _choice </dev/tty || _choice="q"
  [ -n "$_choice" ] || _choice="$_def"
  case "$_choice" in
    1|i|install) ACTION="install" ;;
    2|r|reinstall) ACTION="reinstall" ;;
    3|u|update) ACTION="update" ;;
    4|uninstall) ACTION="uninstall" ;;
    5|t|token|setup-token) ACTION="setup-token" ;;
    q|Q|quit|exit) info "Bye."; exit 0 ;;
    *) die "unknown option: ${_choice}" ;;
  esac
}

# ---------------------------------------------------------------------------
# Main

detect_target
detect_downloader
need tar
need uname
need mktemp

if [ -z "$ACTION" ]; then
  if [ "$ASSUME_YES" -eq 0 ] && has_tty; then
    menu
  elif describe_install 2>/dev/null; then
    ACTION="update"
  else
    ACTION="install"
  fi
fi

case "$ACTION" in
  install|reinstall) choose_method ask ;;
  *) choose_method ;;
esac

case "$ACTION" in
  install) do_install ;;
  reinstall) do_install force ;;
  update) do_update ;;
  uninstall) do_uninstall ;;
  setup-token) do_setup_token ;;
esac
