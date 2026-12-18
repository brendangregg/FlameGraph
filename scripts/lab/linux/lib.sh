#!/usr/bin/env bash
# scripts/lab/linux/lib.sh
#
# Shared helpers for the Linux lab guest provisioning scripts. Source it, do not
# run it. It sets no shell options of its own: the caller runs with
# `set -euo pipefail`. Messages go to stderr; only the engine scripts print
# `UNIT=<name>` on stdout. Nothing here prints a password.

# shellcheck disable=SC2034  # variables below are read by the scripts that source this file
LAB_LINUX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

log() { echo "[lab-linux] $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

# detect_os: sets OS_ID (ubuntu, debian, rocky, fedora, ...), OS_VERSION_ID,
# OS_CODENAME (apt systems) and PKG (apt or dnf).
detect_os() {
  [ -r /etc/os-release ] || die "/etc/os-release not found"
  # Read os-release in a subshell: sourcing it here would overwrite the caller's VERSION, NAME and ID variables
  # (provision.sh keeps --version in VERSION).
  local ID="" VERSION_ID="" VERSION_CODENAME="" ID_LIKE=""
  eval "$( # shellcheck disable=SC1091
    . /etc/os-release; printf 'ID=%q VERSION_ID=%q VERSION_CODENAME=%q ID_LIKE=%q\n' \
      "${ID:-}" "${VERSION_ID:-}" "${VERSION_CODENAME:-}" "${ID_LIKE:-}")"
  OS_ID="${ID:-unknown}"
  OS_VERSION_ID="${VERSION_ID:-}"
  OS_CODENAME="${VERSION_CODENAME:-}"
  OS_MAJOR="${OS_VERSION_ID%%.*}"
  case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) PKG=apt ;;
    *" rhel "*|*" fedora "*|*" centos "*) PKG=dnf ;;
    *) die "unsupported distribution: ${ID:-unknown} (need apt or dnf)" ;;
  esac
  case "$OS_ID" in
    ubuntu|debian|rocky|almalinux|rhel|centos|fedora) ;;
    *) log "warning: $OS_ID is not a tested lab distribution (ubuntu, debian, rocky, fedora)" ;;
  esac
}

pkg_update() {
  case "$PKG" in
    apt) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq ;;
    dnf) $SUDO dnf -y -q makecache ;;
  esac
}

pkg_install() {
  case "$PKG" in
    apt) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) $SUDO dnf -y install "$@" ;;
  esac
}

# pkg_try: install each package on its own; a missing one is a warning, not an error.
pkg_try() {
  local p
  for p in "$@"; do
    pkg_install "$p" >&2 || log "warning: package $p is not available on $OS_ID $OS_VERSION_ID, skipped"
  done
}

ensure_prereqs() {
  pkg_update >&2
  case "$PKG" in
    apt) pkg_install ca-certificates curl gnupg >&2 ;;
    dnf) pkg_install ca-certificates curl gnupg2 >&2 ;;
  esac
}

# fetch_https URL DEST: HTTPS only (no redirect to another scheme).
fetch_https() {
  case "$1" in https://*) ;; *) die "refusing non-HTTPS download: $1" ;; esac
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$2" "$1" \
    || die "download failed: $1"
}

# key_fingerprint FILE: primary key fingerprint (first fpr record) of an armored or binary key.
key_fingerprint() {
  gpg --batch --show-keys --with-colons "$1" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}'
}

# verify_key FILE EXPECTED_FINGERPRINT: the vendor documents the fingerprint; refuse any other key.
verify_key() {
  local got
  got="$(key_fingerprint "$1")"
  [ -n "$got" ] || die "cannot read a key from $1"
  [ "$got" = "$2" ] || die "GPG key fingerprint mismatch for $1 (expected $2, got $got)"
}

# install_apt_key KEYURL EXPECTED_FPR DEST: download, verify the fingerprint, store dearmored.
install_apt_key() {
  local url="$1" fpr="$2" dest="$3" tmp
  tmp="$(mktemp)"
  fetch_https "$url" "$tmp"
  verify_key "$tmp" "$fpr"
  gpg --batch --dearmor < "$tmp" | $SUDO tee "$dest" > /dev/null
  $SUDO chmod 0644 "$dest"
  rm -f "$tmp"
}

# install_rpm_key KEYURL EXPECTED_FPR DEST: download, verify the fingerprint, store armored.
install_rpm_key() {
  local url="$1" fpr="$2" dest="$3" tmp
  tmp="$(mktemp)"
  fetch_https "$url" "$tmp"
  verify_key "$tmp" "$fpr"
  $SUDO install -m 0644 -o root -g root "$tmp" "$dest"
  rm -f "$tmp"
}

# write_root_file MODE DEST: stdin to DEST (root:root), atomically.
write_root_file() {
  local mode="$1" dest="$2" tmp
  tmp="$(mktemp)"
  cat > "$tmp"
  $SUDO install -m "$mode" -o root -g root "$tmp" "$dest"
  rm -f "$tmp"
}

# read_secret_file FILE: sets SECRET_VALUE from the first line. The value is only
# checked for a safe character set (it is placed inside SQL); it is never printed.
read_secret_file() {
  local f="$1" v=""
  [ -f "$f" ] && [ -r "$f" ] || die "cannot read secret file: $f"
  IFS= read -r v < "$f" || true
  case "$v" in
    '') die "secret file is empty: $f" ;;
    *[!A-Za-z0-9_.@%+=:,/-]*) die "secret file $f has characters outside A-Za-z0-9 _ . @ % + = : , / -" ;;
  esac
  SECRET_VALUE="$v"
}

# lab_authorized_keys: path of the key file new lab accounts copy (the key of user lab).
lab_authorized_keys() {
  local home
  home="$(getent passwd "${LAB_KEY_USER:-lab}" | cut -d: -f6)"
  [ -n "$home" ] && $SUDO test -s "$home/.ssh/authorized_keys" || return 1
  echo "$home/.ssh/authorized_keys"
}
