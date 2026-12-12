#!/bin/sh
# DeployMatic setup: install, reinstall, update or uninstall the `deploymatic` binary.
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh
#
# Non-interactive:
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- install --yes
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- update
#
# Actions: install, reinstall, update, uninstall.
# Options:
#   --version vX.Y.Z   install that release instead of the latest
#   --prefix DIR       install under DIR (default /usr/local; binary in DIR/bin)
#   --service          on Linux with systemd, also set up the deploymatic service
#   --no-service       never touch the systemd service
#   --purge            on uninstall, also delete /etc/deploymatic and /var/lib/deploymatic
#   --require-signature  refuse to install unless cosign verified the release signature
#   -y, --yes          assume "yes" to every question
#
# Every archive is checked against the release's SHA256SUMS.txt before it is installed.
# Releases after v0.2.4 also sign SHA256SUMS.txt with Sigstore (keyless, from the
# release workflow); when cosign is installed the signature is verified first.

set -eu

REPO="jgermade/deploymatic"
BIN_NAME="deploymatic"
SERVICE_NAME="deploymatic"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
CONFIG_DIR="/etc/deploymatic"
DATA_DIR="/var/lib/deploymatic"

PREFIX="${DEPLOYMATIC_PREFIX:-/usr/local}"
VERSION="${DEPLOYMATIC_VERSION:-}"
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
usage: setup.sh [install|reinstall|update|uninstall] [options]

With no action, an interactive menu is shown (or, without a terminal,
deploymatic is installed, or updated if it is already installed).

Options:
  --version vX.Y.Z   install that release instead of the latest
  --prefix DIR       install under DIR (default /usr/local; binary in DIR/bin)
  --service          on Linux with systemd, also set up the deploymatic service
  --no-service       never touch the systemd service
  --purge            on uninstall, also delete /etc/deploymatic and /var/lib/deploymatic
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

# ---------------------------------------------------------------------------
# Arguments

while [ $# -gt 0 ]; do
  case "$1" in
    install|reinstall|update|upgrade|uninstall|remove)
      [ -z "$ACTION" ] || die "only one action at a time"
      case "$1" in upgrade) ACTION="update" ;; remove) ACTION="uninstall" ;; *) ACTION="$1" ;; esac ;;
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

detect_target() {
  _os="$(uname -s)"; _arch="$(uname -m)"
  case "$_os" in
    Linux)
      case "$_arch" in
        x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
        *) die "unsupported architecture: $_arch (Linux x86_64 and arm64 are published)" ;;
      esac ;;
    Darwin)
      case "$_arch" in
        arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
        *) die "unsupported Mac: $_arch (only Apple silicon builds are published)" ;;
      esac ;;
    *) die "unsupported system: $_os (Linux and macOS are published)" ;;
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

  if [ ! -f "${CONFIG_DIR}/deploymatic.yaml" ]; then
    download "${_raw}/examples/deploymatic.yaml" "${TMP_DIR}/deploymatic.yaml" \
      || die "could not download the example configuration"
    as_root cp "${TMP_DIR}/deploymatic.yaml" "${CONFIG_DIR}/deploymatic.yaml"
    as_root chmod 0644 "${CONFIG_DIR}/deploymatic.yaml"
    ok "example configuration written to ${CONFIG_DIR}/deploymatic.yaml"
  else
    info "${C_DIM}Keeping the existing ${CONFIG_DIR}/deploymatic.yaml${C_RESET}"
  fi

  download "${_raw}/deploy/deploymatic.service" "${TMP_DIR}/deploymatic.service" \
    || die "could not download the systemd unit"
  as_root cp "${TMP_DIR}/deploymatic.service" "$UNIT_PATH"
  as_root chmod 0644 "$UNIT_PATH"
  as_root systemctl daemon-reload
  as_root systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || warn "could not enable ${SERVICE_NAME}.service"
  ok "installed ${UNIT_PATH} (enabled)"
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

next_steps() {
  info ""
  info "${C_BOLD}Next steps${C_RESET}"
  if service_installed; then
    if service_active; then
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
}

# ---------------------------------------------------------------------------
# Actions

do_install() {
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
  next_steps
}

do_update() {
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
  restart_service_if_running
}

do_uninstall() {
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
    as_root rm -f "$UNIT_PATH"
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

menu() {
  _current="$(installed_version)"
  info ""
  info "${C_BOLD}DeployMatic setup${C_RESET}"
  if [ -n "$_current" ]; then
    info "Installed: $(installed_label "$_current")"
  else
    info "deploymatic is not installed (target: ${BIN_PATH})"
  fi
  info ""
  info "  1) Install"
  info "  2) Reinstall"
  info "  3) Update to the latest release"
  info "  4) Uninstall"
  info "  q) Quit"
  info ""
  if [ -n "$_current" ]; then _def="3"; else _def="1"; fi
  printf 'Choose an option [%s]: ' "$_def" >&2
  read -r _choice </dev/tty || _choice="q"
  [ -n "$_choice" ] || _choice="$_def"
  case "$_choice" in
    1|i|install) ACTION="install" ;;
    2|r|reinstall) ACTION="reinstall" ;;
    3|u|update) ACTION="update" ;;
    4|uninstall) ACTION="uninstall" ;;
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
  elif [ -n "$(installed_version)" ]; then
    ACTION="update"
  else
    ACTION="install"
  fi
fi

case "$ACTION" in
  install) do_install ;;
  reinstall) do_install force ;;
  update) do_update ;;
  uninstall) do_uninstall ;;
esac
