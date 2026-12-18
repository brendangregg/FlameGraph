#!/usr/bin/env bash
# scripts/lab/linux/engines/common.sh
#
# Shared by mysql.sh, percona.sh and mariadb.sh (source it, do not run it):
# argument parsing, the small-memory config drop-in, service handling, the root
# password and the monitor user. Passwords come from files only. They are never
# printed, never put on a command line (SQL goes through stdin, client logins
# through a private option file) and are kept out of shell tracing.
# shellcheck disable=SC2034  # variables below are read by the engine scripts

# shellcheck source=../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

{ set +x; } 2>/dev/null

ENGINE_VERSION=""
ENGINE_PFS=""            # "", on or off
ROOT_PW_FILE=""
MONITOR_PW_FILE=""
MONITOR_USER="monitor"
ROOT_PW=""
MONITOR_PW=""
DB_AUTH=""               # socket, password or temp
TEMP_PW=""
OPT_FILE=""

engine_usage() {
  cat >&2 <<U
Usage: $1 --version X.Y [--pfs on|off] [--monitor-password-file F] [--root-password-file F]
U
}

parse_engine_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || die "--version needs a value"; ENGINE_VERSION="$2"; shift 2 ;;
      --pfs) [ $# -ge 2 ] || die "--pfs needs on or off"; ENGINE_PFS="$2"; shift 2 ;;
      --root-password-file) [ $# -ge 2 ] || die "--root-password-file needs a path"; ROOT_PW_FILE="$2"; shift 2 ;;
      --monitor-password-file) [ $# -ge 2 ] || die "--monitor-password-file needs a path"; MONITOR_PW_FILE="$2"; shift 2 ;;
      -h|--help) engine_usage "$0"; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  case "$ENGINE_PFS" in ''|on|off) ;; *) die "--pfs must be on or off" ;; esac
  case "$ENGINE_VERSION" in
    '') die "--version is required" ;;
    distro|[0-9]*.[0-9]*) ;;
    *) die "--version must look like X.Y (or distro)" ;;
  esac
  if [ -n "$ROOT_PW_FILE" ]; then read_secret_file "$ROOT_PW_FILE"; ROOT_PW="$SECRET_VALUE"; fi
  if [ -n "$MONITOR_PW_FILE" ]; then read_secret_file "$MONITOR_PW_FILE"; MONITOR_PW="$SECRET_VALUE"; fi
  check_password_policy root "$ROOT_PW"
  check_password_policy monitor "$MONITOR_PW"
  [ -n "$ROOT_PW" ] || log "warning: no --root-password-file, root keeps socket authentication only"
  [ -n "$MONITOR_PW" ] || log "warning: no --monitor-password-file, the monitor user is not created"
  SECRET_VALUE=""
}

# check_password_policy NAME VALUE: Oracle's MySQL RPMs enable validate_password (policy MEDIUM: at least 8
# characters with a lowercase and an uppercase letter, a digit and a special character), so a lab password
# must pass it on every engine. Fails before anything is installed; never prints the value.
check_password_policy() {
  local name="$1" value="$2"
  [ -n "$value" ] || return 0
  case "$value" in *[\'\"\\\`\$]*) die "the $name password file holds a quote, backslash, backtick or dollar sign; use letters, digits and - _ . +" ;; esac
  if [ "${#value}" -lt 8 ] || ! printf '%s' "$value" | grep -q '[a-z]' || ! printf '%s' "$value" | grep -q '[A-Z]' ||
     ! printf '%s' "$value" | grep -q '[0-9]' || ! printf '%s' "$value" | grep -q '[^A-Za-z0-9]'; then
    die "the $name password does not meet MySQL's validate_password MEDIUM policy (8+ characters, lower, upper, digit, special)"
  fi
}

cleanup_opt_file() { [ -z "$OPT_FILE" ] || rm -f "$OPT_FILE"; }
trap cleanup_opt_file EXIT

# write_opt_file PASSWORD: private client option file (mode 0600) for one login.
write_opt_file() {
  local esc
  cleanup_opt_file
  OPT_FILE="$(mktemp)"
  chmod 600 "$OPT_FILE"
  esc="$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"
  printf '[client]\nuser=root\npassword="%s"\n' "$esc" > "$OPT_FILE"
}

# select_clients: sets DB_CLI and DB_ADMIN_CLI (mysql or mariadb flavours).
select_clients() {
  DB_CLI="$(command -v mysql || command -v mariadb || true)"
  DB_ADMIN_CLI="$(command -v mysqladmin || command -v mariadb-admin || true)"
  [ -n "$DB_CLI" ] && [ -n "$DB_ADMIN_CLI" ] || die "database client programs not found after install"
}

# find_unit NAME...: first systemd service that exists.
find_unit() {
  local u
  for u in "$@"; do
    if $SUDO systemctl cat "$u.service" > /dev/null 2>&1; then echo "$u"; return 0; fi
  done
  return 1
}

# lab_conf_dir / lab_conf_main: where the drop-in goes for this engine on this family.
# $1 = apt conf dir, $2 = dnf conf dir.
setup_conf_paths() {
  case "$PKG" in
    apt) CONF_DIR="$1"; CONF_MAIN=/etc/mysql/my.cnf ;;
    dnf) CONF_DIR="$2"; CONF_MAIN=/etc/my.cnf ;;
  esac
}

# write_lab_conf: small-memory drop-in. MariaDB leaves performance_schema at its default (OFF)
# unless --pfs on; MySQL and Percona default to ON.
write_lab_conf() {
  local pfs="$1" body
  body="[mysqld]
bind-address = 0.0.0.0
innodb_buffer_pool_size = 256M"
  case "$pfs" in
    on) body="$body
performance_schema = ON" ;;
    off) body="$body
performance_schema = OFF" ;;
  esac
  $SUDO install -d -m 0755 "$CONF_DIR"
  printf '%s\n' "$body" | write_root_file 0644 "$CONF_DIR/zz-lab.cnf"
  # Some vendor main files do not include the drop-in directory; add it when missing.
  if [ -f "$CONF_MAIN" ] && ! $SUDO grep -Eq "^[[:space:]]*!includedir[[:space:]]+$CONF_DIR/?[[:space:]]*$" "$CONF_MAIN"; then
    printf '\n!includedir %s\n' "$CONF_DIR" | $SUDO tee -a "$CONF_MAIN" > /dev/null
  fi
}

open_firewall() {
  if command -v firewall-cmd > /dev/null 2>&1 && $SUDO firewall-cmd --state > /dev/null 2>&1; then
    $SUDO firewall-cmd --permanent --add-port=3306/tcp > /dev/null && $SUDO firewall-cmd --reload > /dev/null
  fi
}

wait_db() {
  local i
  for i in $(seq 1 90); do
    if $SUDO "$DB_ADMIN_CLI" --protocol=socket ping --silent > /dev/null 2>&1; then return 0; fi
    sleep 1
  done
  die "database did not answer within 90s (journalctl -u ${UNIT:-the service})"
}

# temp_password: Oracle and Percona RPMs initialise the data directory with a temporary
# root password written to the error log.
find_temp_password() {
  local f line
  for f in /var/log/mysqld.log /var/log/mysql/mysqld.log /var/log/mysql/error.log; do
    [ -r "$f" ] || $SUDO test -r "$f" 2>/dev/null || continue
    line="$($SUDO grep 'temporary password' "$f" 2>/dev/null | tail -1 || true)"
    [ -n "$line" ] || continue
    printf '%s' "${line##*root@localhost: }"
    return 0
  done
  return 1
}

# run_sql MODE: SQL on stdin as root with the given auth mode.
run_sql() {
  local mode="$1"
  case "$mode" in
    socket) $SUDO "$DB_CLI" --protocol=socket -uroot ;;
    password) write_opt_file "$ROOT_PW"; $SUDO "$DB_CLI" "--defaults-extra-file=$OPT_FILE" --protocol=socket ;;
    temp) write_opt_file "$TEMP_PW"; $SUDO "$DB_CLI" "--defaults-extra-file=$OPT_FILE" --protocol=socket --connect-expired-password ;;
    *) die "internal: unknown auth mode $mode" ;;
  esac
}

# probe_auth: pick how root can log in right now (socket, the file password, or the RPM temporary password).
probe_auth() {
  if echo 'SELECT 1' | run_sql socket > /dev/null 2>&1; then DB_AUTH=socket; return 0; fi
  if [ -n "$ROOT_PW" ] && echo 'SELECT 1' | run_sql password > /dev/null 2>&1; then DB_AUTH=password; return 0; fi
  # With the RPM's expired temporary password only ALTER USER runs: SELECT 1 then fails with ERROR 1820, which still
  # proves the login works (MySQL 26.10 on Rocky 9, 2026-12-18).
  if TEMP_PW="$(find_temp_password)" && [ -n "$TEMP_PW" ]; then
    local out
    if out="$(echo 'SELECT 1' | run_sql temp 2>&1)" || printf '%s' "$out" | grep -q 'ERROR 1820'; then DB_AUTH=temp; return 0; fi
  fi
  TEMP_PW=""
  die "cannot log in as root (no socket login, the root password file does not match, no temporary password found)"
}

# admin_sql: SQL on stdin with the probed mode.
admin_sql() { run_sql "$DB_AUTH"; }

# set_root_password ALTER_SQL KEEP_SOCKET: MySQL and Percona replace the socket login with the
# password; MariaDB keeps unix_socket next to it (KEEP_SOCKET=yes).
set_root_password() {
  local alter="$1" keep_socket="$2"
  [ -n "$ROOT_PW" ] || return 0
  printf '%s\n' "$alter" | admin_sql
  TEMP_PW=""
  # The password must really log in: ALTER USER ... IDENTIFIED BY without WITH keeps the current plugin, so a
  # root left on auth_socket (Oracle and Percona .deb packages) would silently ignore it (lab, 2026-12-18).
  echo 'SELECT 1' | run_sql password > /dev/null 2>&1 || die "root cannot log in with the password file after ALTER USER"
  if [ "$keep_socket" = yes ]; then DB_AUTH=socket; else DB_AUTH=password; fi
}

# create_monitor_user: PROCESS plus SELECT on performance_schema.*, for 'monitor'@'%' and 'monitor'@'localhost'.
create_monitor_user() {
  [ -n "$MONITOR_PW" ] || return 0
  local host
  for host in '%' localhost; do
    admin_sql <<SQL
CREATE USER IF NOT EXISTS '${MONITOR_USER}'@'${host}' IDENTIFIED BY '${MONITOR_PW}';
ALTER USER '${MONITOR_USER}'@'${host}' IDENTIFIED BY '${MONITOR_PW}';
GRANT PROCESS ON *.* TO '${MONITOR_USER}'@'${host}';
GRANT SELECT ON performance_schema.* TO '${MONITOR_USER}'@'${host}';
SQL
  done
}

# verify_lab_conf: the drop-in must have taken effect (catches a main file that skips it).
verify_lab_conf() {
  local got
  got="$(echo 'SELECT @@innodb_buffer_pool_size' | admin_sql | tail -1)"
  [ "$got" = 268435456 ] || die "config drop-in $CONF_DIR/zz-lab.cnf was not applied (innodb_buffer_pool_size=$got)"
}

# finish_engine UNIT: apply the config, secure the install, print the unit.
finish_engine() {
  local unit="$1" pfs_default="$2" alter="$3" keep_socket="$4" pfs="${ENGINE_PFS:-}"
  UNIT="$unit"
  [ -n "$pfs" ] || pfs="$pfs_default"
  write_lab_conf "$pfs"
  $SUDO systemctl enable "$unit" > /dev/null 2>&1 || true
  $SUDO systemctl restart "$unit"
  select_clients
  wait_db
  probe_auth
  set_root_password "$alter" "$keep_socket"
  create_monitor_user
  verify_lab_conf
  open_firewall
  log "$unit is running (bind 0.0.0.0, innodb_buffer_pool_size=256M, performance_schema=${pfs:-default})"
  echo "UNIT=$unit"
}

# url_ok URL: HTTPS HEAD succeeds after redirects (HTTPS only). Without -L a vendor's redirect to a mirror counted as
# success even when the mirror had no such path (rpm.mariadb.org 11.8 fedora/45: 301, then 404; 2026-12-18).
url_ok() { curl -fsIL --proto '=https' --proto-redir '=https' --tlsv1.2 -m 30 -o /dev/null "$1"; }

# first_fedora_release URL_TEMPLATE: the first of this release, 44, 43 for which the template
# (with @@N@@ replaced) answers; vendors lag behind a new Fedora release.
first_fedora_release() {
  local n
  for n in "$OS_VERSION_ID" 44 43; do
    if url_ok "${1//@@N@@/$n}"; then echo "$n"; return 0; fi
  done
  return 1
}

# rpm_disable_distro_module: EL ships MySQL as a module that hides vendor packages.
rpm_disable_distro_module() {
  case "$OS_ID" in
    rocky|almalinux|rhel|centos) $SUDO dnf -y module disable mysql > /dev/null 2>&1 || true ;;
  esac
}
