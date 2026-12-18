#!/usr/bin/env bash
# scripts/lab/linux/engines/percona.sh
#
# Percona Server for MySQL on a lab guest (systemd) through percona-release, as
# Percona documents: install percona-release over HTTPS, then
# `percona-release setup <product>` (ps-80, ps-84-lts, ps-9x-innovation).
#
# Usage: percona.sh --version 8.0|8.4|9.x [--pfs on|off]
#                   [--monitor-password-file F] [--root-password-file F]
# Prints UNIT=<systemd unit> on stdout when done. Rerun safe.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

parse_engine_args "$@"
detect_os
ensure_prereqs

case "$ENGINE_VERSION" in
  8.0) PRODUCT=ps-80 ;;
  8.4) PRODUCT=ps-84-lts ;;
  9.*) PRODUCT=ps-9x-innovation ;;
  *) die "unsupported Percona Server version $ENGINE_VERSION (8.0, 8.4, 9.x)" ;;
esac

case "$PKG" in
  apt)
    TMP_DEB="$(mktemp --suffix=.deb)"
    fetch_https https://repo.percona.com/apt/percona-release_latest.generic_all.deb "$TMP_DEB"
    pkg_install lsb-release "$TMP_DEB" >&2
    rm -f "$TMP_DEB"
    $SUDO percona-release setup "$PRODUCT" --scheme https >&2
    pkg_update
    ;;
  dnf)
    rpm_disable_distro_module
    pkg_install https://repo.percona.com/yum/percona-release-latest.noarch.rpm >&2
    $SUDO percona-release setup "$PRODUCT" >&2
    ;;
esac
pkg_install percona-server-server >&2

setup_conf_paths /etc/mysql/percona-server.conf.d /etc/my.cnf.d
UNIT_NAME="$(find_unit mysql mysqld)" || die "no mysql systemd unit found after install"
finish_engine "$UNIT_NAME" on \
  "ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '${ROOT_PW}';" no
