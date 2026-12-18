#!/usr/bin/env bash
# scripts/lab/linux/engines/mysql.sh
#
# Oracle MySQL on a lab guest (systemd). Vendor repository for 8.0, 8.4 and 9.x
# (the key is verified against the fingerprint Oracle documents), or the
# distribution package with --version distro (Ubuntu mysql-server, Rocky
# mysql-server, Fedora community-mysql-server).
#
# Usage: mysql.sh --version 8.0|8.4|9.7|9.x|distro [--pfs on|off]
#                 [--monitor-password-file F] [--root-password-file F]
# Prints UNIT=<systemd unit> on stdout when done. Rerun safe.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

# MySQL Release Engineering key (RPM-GPG-KEY-mysql-2025 carries the extended expiry of the 2023 key).
MYSQL_KEY_URL="https://repo.mysql.com/RPM-GPG-KEY-mysql-2025"
MYSQL_KEY_FPR="BCA43417C3B485DD128EC6D4B7B3B788A8D3785C"

parse_engine_args "$@"
detect_os
ensure_prereqs

# check_vendor_version: an LTS request must install that series (the innovation repository once gave 26.10 for "9.x").
check_vendor_version() {
  local got
  case "$ENGINE_VERSION" in 8.0|8.4|9.7) ;; *) return 0 ;; esac
  got="$($SUDO /usr/sbin/mysqld --version 2>/dev/null | grep -oE 'Ver [0-9]+\.[0-9]+' | cut -d' ' -f2)"
  [ "$got" = "$ENGINE_VERSION" ] || die "installed MySQL ${got:-unknown}, expected $ENGINE_VERSION"
}

install_vendor_apt() {
  local component
  case "$OS_ID" in ubuntu|debian) ;; *) die "the MySQL APT repository supports ubuntu and debian, not $OS_ID" ;; esac
  case "$ENGINE_VERSION" in
    8.0) component=mysql-8.0 ;;
    8.4) component=mysql-8.4-lts ;;
    9.7) component=mysql-9.7-lts ;;
    9.*) component=mysql-innovation ;;
    *) die "unsupported MySQL version $ENGINE_VERSION (8.0, 8.4, 9.x)" ;;
  esac
  install_apt_key "$MYSQL_KEY_URL" "$MYSQL_KEY_FPR" /usr/share/keyrings/mysql-lab.gpg
  printf 'deb [signed-by=/usr/share/keyrings/mysql-lab.gpg] https://repo.mysql.com/apt/%s %s %s\n' \
    "$OS_ID" "$OS_CODENAME" "$component" | write_root_file 0644 /etc/apt/sources.list.d/mysql-lab.list
  pkg_update
  pkg_install mysql-community-server mysql-community-client >&2
  check_vendor_version
}

install_vendor_dnf() {
  local dir platform n
  case "$ENGINE_VERSION" in
    8.0) dir=mysql-8.0-community ;;
    8.4) dir=mysql-8.4-community ;;
    9.7) dir=mysql-9.7-community ;;
    9.*) dir=mysql-innovation-community ;;
    *) die "unsupported MySQL version $ENGINE_VERSION (8.0, 8.4, 9.x)" ;;
  esac
  case "$OS_ID" in
    fedora)
      n="$(first_fedora_release "https://repo.mysql.com/yum/$dir/fc/@@N@@/x86_64/repodata/repomd.xml")" \
        || die "no Fedora repository for $dir at repo.mysql.com"
      platform="fc/$n" ;;
    *) platform="el/$OS_MAJOR" ;;
  esac
  url_ok "https://repo.mysql.com/yum/$dir/$platform/x86_64/repodata/repomd.xml" \
    || die "repo.mysql.com has no $dir for $platform"
  install_rpm_key "$MYSQL_KEY_URL" "$MYSQL_KEY_FPR" /etc/pki/rpm-gpg/RPM-GPG-KEY-mysql-lab
  cat <<REPO | write_root_file 0644 /etc/yum.repos.d/mysql-lab.repo
[mysql-lab]
name=MySQL $ENGINE_VERSION community (myflames lab)
baseurl=https://repo.mysql.com/yum/$dir/$platform/\$basearch/
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-mysql-lab
REPO
  rpm_disable_distro_module
  pkg_install mysql-community-server mysql-community-client >&2
  check_vendor_version
}

install_distro() {
  case "$PKG:$OS_ID" in
    apt:ubuntu) pkg_install mysql-server >&2 ;;
    apt:*) die "$OS_ID has no MySQL package (it ships MariaDB); use --version 8.0 or 8.4 for the vendor repository" ;;
    dnf:fedora) pkg_install community-mysql-server >&2 ;;
    dnf:*) pkg_install mysql-server >&2 ;;
  esac
}

if [ "$ENGINE_VERSION" = distro ]; then
  install_distro
else
  case "$PKG" in apt) install_vendor_apt ;; dnf) install_vendor_dnf ;; esac
fi

setup_conf_paths /etc/mysql/mysql.conf.d /etc/my.cnf.d
UNIT_NAME="$(find_unit mysql mysqld)" || die "no mysql systemd unit found after install"
finish_engine "$UNIT_NAME" on \
  "ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '${ROOT_PW}';" no
