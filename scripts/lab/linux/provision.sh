#!/usr/bin/env bash
# scripts/lab/linux/provision.sh
#
# Turns a fresh cloud-image guest (booted with cloud-init/user-data.tmpl, so the
# user "lab" exists with the lab SSH key) into a myflames test host. Run it
# inside the guest as that sudo user, over SSH, on any hypervisor or cloud.
# apt (Ubuntu, Debian) or dnf (Rocky, Fedora) is detected from /etc/os-release.
#
# Usage:
#   provision.sh --role db --engine mysql|percona|mariadb --version X.Y|distro
#                [--pfs on|off] [--monitor-password-file F] [--root-password-file F]
#   provision.sh --role desktop
#   provision.sh --role runner
#
# Every role runs tools.sh (bpftrace, sysbench, perf, jq, python3) and accounts.sh
# (ops, nosudo; plus tester for the desktop role). The db role installs the engine
# through engines/<engine>.sh and ends with the line UNIT=<systemd unit> on stdout.
# Password files are read by the engine script only; passwords are never printed.
# Rerun safe.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

ROLE=""
ENGINE=""
ENGINE_ARGS=()
VERSION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --role) [ $# -ge 2 ] || die "--role needs a value"; ROLE="$2"; shift 2 ;;
    --engine) [ $# -ge 2 ] || die "--engine needs a value"; ENGINE="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
    --pfs|--monitor-password-file|--root-password-file)
      [ $# -ge 2 ] || die "$1 needs a value"; ENGINE_ARGS+=("$1" "$2"); shift 2 ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

case "$ROLE" in
  db)
    case "$ENGINE" in mysql|percona|mariadb) ;; *) die "--role db needs --engine mysql|percona|mariadb" ;; esac
    [ -n "$VERSION" ] || die "--role db needs --version X.Y"
    ;;
  desktop|runner)
    [ -z "$ENGINE" ] && [ -z "$VERSION" ] && [ ${#ENGINE_ARGS[@]} -eq 0 ] \
      || die "--engine, --version and the database options apply to --role db only"
    ;;
  *) die "--role must be db, desktop or runner" ;;
esac

detect_os
ensure_prereqs
log "provisioning role=$ROLE on $OS_ID $OS_VERSION_ID ($PKG)"

install_desktop() {
  local gdm_conf=""
  case "$OS_ID" in
    ubuntu)
      pkg_install ubuntu-desktop-minimal >&2
      pkg_try zenity libsecret-tools gnome-keyring
      gdm_conf=/etc/gdm3/custom.conf
      DM=gdm3
      ;;
    debian)
      pkg_install gnome-core gdm3 >&2
      pkg_try zenity libsecret-tools gnome-keyring
      gdm_conf=/etc/gdm3/custom.conf
      DM=gdm3
      ;;
    rocky|almalinux|rhel|centos)
      $SUDO dnf -y groupinstall "Server with GUI" >&2
      # secret-tool ships in libsecret on the EL family.
      pkg_try zenity libsecret gnome-keyring
      gdm_conf=/etc/gdm/custom.conf
      DM=gdm
      ;;
    fedora)
      pkg_install plasma-desktop sddm >&2
      pkg_try kdialog kwallet kwalletmanager kwallet-pam libsecret
      DM=sddm
      ;;
    *) die "no desktop recipe for $OS_ID" ;;
  esac
  if [ "$DM" = sddm ]; then
    $SUDO install -d -m 0755 /etc/sddm.conf.d
    printf '[Autologin]\nUser=tester\nSession=plasma\n' | write_root_file 0644 /etc/sddm.conf.d/10-lab-autologin.conf
  else
    printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=tester\n' | write_root_file 0644 "$gdm_conf"
  fi
  install_desktop_node
  $SUDO systemctl enable "$DM" >&2
  $SUDO systemctl set-default graphical.target >&2
  log "desktop installed ($DM, auto-login user tester); reboot the guest to start the session"
}

# Node.js from the distribution, for scenarios/linux-app.sh (it runs
# apps/desktop/scripts/smoke.cjs, which needs only node's standard modules).
# Ubuntu 24.04 packages nodejs 18; Debian 12 nodejs 18; Fedora nodejs (current
# release stream). Rocky 9 ships Node.js as AppStream module streams: enable
# nodejs:20 first so dnf does not pick the older default stream.
install_desktop_node() {
  case "$OS_ID" in
    rocky|almalinux|rhel|centos)
      $SUDO dnf -y module reset nodejs > /dev/null 2>&1 || true
      $SUDO dnf -y module enable nodejs:20 >&2 || log "warning: could not enable the nodejs:20 module stream"
      ;;
  esac
  pkg_install nodejs >&2
  log "node ready: $(node --version 2>/dev/null || echo missing)"
}

install_runner() {
  case "$PKG" in
    apt) pkg_install git python3 python3-venv xvfb >&2; pkg_try nodejs npm ;;
    dnf) pkg_install git python3 xorg-x11-server-Xvfb >&2; pkg_try nodejs npm ;;
  esac
}

"$HERE/tools.sh"

UNIT_LINE=""
ACCOUNT_ARGS=()
case "$ROLE" in
  db)
    UNIT_LINE="$("$HERE/engines/$ENGINE.sh" --version "$VERSION" ${ENGINE_ARGS[@]+"${ENGINE_ARGS[@]}"} | grep '^UNIT=' | tail -1)"
    [ -n "$UNIT_LINE" ] || die "engine script did not report a UNIT"
    ACCOUNT_ARGS=(--unit "${UNIT_LINE#UNIT=}")
    ;;
  desktop)
    install_desktop
    ACCOUNT_ARGS=(--tester)
    ;;
  runner)
    install_runner
    ;;
esac

# accounts.sh runs last: the ops sudoers rule needs the database unit and the bpftrace path.
"$HERE/accounts.sh" ${ACCOUNT_ARGS[@]+"${ACCOUNT_ARGS[@]}"}

log "role $ROLE ready"
if [ -n "$UNIT_LINE" ]; then echo "$UNIT_LINE"; fi
