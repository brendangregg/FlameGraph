#!/usr/bin/env bash
# scripts/lab/linux/engines/mariadb.sh
#
# MariaDB on a lab guest (systemd) from the MariaDB Foundation repositories
# (deb.mariadb.org, rpm.mariadb.org), 10.11, 11.4 or 11.8. The signing key is
# checked against the fingerprint MariaDB publishes. performance_schema keeps
# the MariaDB default (OFF) unless --pfs on, so the lab can exercise the
# "performance_schema is off" path.
#
# Usage: mariadb.sh --version 10.11|11.4|11.8 [--pfs on|off]
#                   [--monitor-password-file F] [--root-password-file F]
# Prints UNIT=<systemd unit> on stdout when done. Rerun safe.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

MARIADB_KEY_URL="https://mariadb.org/mariadb_release_signing_key.pgp"
MARIADB_KEY_FPR="177F4010FE56CA3336300305F1656F24C74CD1D8"

parse_engine_args "$@"
detect_os
ensure_prereqs
case "$ENGINE_VERSION" in
  10.11|11.4|11.8) ;;
  *) log "warning: $ENGINE_VERSION is not a tested MariaDB series (10.11, 11.4, 11.8)" ;;
esac

case "$PKG" in
  apt)
    case "$OS_ID" in ubuntu|debian) ;; *) die "deb.mariadb.org supports ubuntu and debian, not $OS_ID" ;; esac
    install_apt_key "$MARIADB_KEY_URL" "$MARIADB_KEY_FPR" /usr/share/keyrings/mariadb-lab.gpg
    printf 'deb [signed-by=/usr/share/keyrings/mariadb-lab.gpg] https://deb.mariadb.org/%s/%s %s main\n' \
      "$ENGINE_VERSION" "$OS_ID" "$OS_CODENAME" | write_root_file 0644 /etc/apt/sources.list.d/mariadb-lab.list
    pkg_update
    pkg_install mariadb-server mariadb-client >&2
    ;;
  dnf)
    case "$OS_ID" in
      fedora)
        n="$(first_fedora_release "https://rpm.mariadb.org/$ENGINE_VERSION/fedora/@@N@@/x86_64/repodata/repomd.xml")" \
          || die "rpm.mariadb.org has no Fedora repository for MariaDB $ENGINE_VERSION"
        platform="fedora/$n" ;;
      *) platform="rhel/$OS_MAJOR" ;;
    esac
    url_ok "https://rpm.mariadb.org/$ENGINE_VERSION/$platform/x86_64/repodata/repomd.xml" \
      || die "rpm.mariadb.org has no MariaDB $ENGINE_VERSION for $platform"
    install_rpm_key "$MARIADB_KEY_URL" "$MARIADB_KEY_FPR" /etc/pki/rpm-gpg/RPM-GPG-KEY-MariaDB-lab
    cat <<REPO | write_root_file 0644 /etc/yum.repos.d/mariadb-lab.repo
[mariadb-lab]
name=MariaDB $ENGINE_VERSION (myflames lab)
baseurl=https://rpm.mariadb.org/$ENGINE_VERSION/$platform/\$basearch
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-MariaDB-lab
module_hotfixes=1
REPO
    pkg_install MariaDB-server MariaDB-client >&2
    ;;
esac

setup_conf_paths /etc/mysql/mariadb.conf.d /etc/my.cnf.d
UNIT_NAME="$(find_unit mariadb mysql mysqld)" || die "no mariadb systemd unit found after install"
# MariaDB keeps performance_schema at its default (OFF) unless --pfs on.
case "${ENGINE_PFS:-}" in off) ENGINE_PFS="" ;; esac
finish_engine "$UNIT_NAME" "" \
  "ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('${ROOT_PW}');" yes
