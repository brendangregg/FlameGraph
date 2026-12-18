#!/usr/bin/env bash
# scripts/lab/linux/accounts.sh
#
# Lab accounts for a Linux guest, in the style of scripts/remote-lab.sh:
#   ops      key-only SSH; passwordless sudo ONLY for `systemctl restart|start|stop
#            <unit>` (and `start --no-block <unit>`) of the units given with --unit,
#            and for `<bpftrace path> -f json -` (the line the product runs) when bpftrace
#            is installed; below bpftrace 0.20 also the sudoers line
#            `Defaults!<bpftrace path> env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"`
#            so the variables the product sets with /usr/bin/env before sudo reach
#            bpftrace (never a sudo rule for /usr/bin/env itself); ops joins the group
#            "mysql" when it exists, so it can read the server pid file (0660) when
#            Performance Schema is off
#   nosudo   key-only SSH; no sudo at all
#   tester   (only with --tester) desktop user for the auto-login session; key-only
#            SSH, no sudo
# All of them get the authorized key of the user "lab" (the cloud-init user).
# Password logins stay off for every account. Rerun safe.
#
# Usage: accounts.sh [--unit NAME]... [--tester] [--no-env-keep] [--no-mysql-group]
#   --no-env-keep     leave out the Defaults line (tests the "missing" readiness path)
#   --no-mysql-group  keep ops out of the mysql group (tests the unproved pid path)
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

UNITS=()
WITH_TESTER=0
WITH_ENV_KEEP=1
WITH_MYSQL_GROUP=1
while [ $# -gt 0 ]; do
  case "$1" in
    --unit) [ $# -ge 2 ] || die "--unit needs a value"; UNITS+=("$2"); shift 2 ;;
    --tester) WITH_TESTER=1; shift ;;
    --no-env-keep) WITH_ENV_KEEP=0; shift ;;
    --no-mysql-group) WITH_MYSQL_GROUP=0; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
for u in ${UNITS[@]+"${UNITS[@]}"}; do
  case "$u" in ''|*[!A-Za-z0-9_.@-]*) die "invalid unit name: $u" ;; esac
done

detect_os
AUTH_KEYS="$(lab_authorized_keys)" || die "no authorized_keys for user ${LAB_KEY_USER:-lab}; boot the guest with cloud-init/user-data.tmpl first"

ensure_user() {
  local name="$1"
  if ! id "$name" > /dev/null 2>&1; then
    $SUDO useradd -m -s /bin/bash "$name"
  fi
  # "*" blocks password logins but, unlike "!", does not make sshd treat the account as locked.
  $SUDO usermod -p '*' "$name"
  # Neither account may sit in a group that grants sudo.
  local g
  for g in sudo wheel admin; do
    if getent group "$g" > /dev/null 2>&1 && id -nG "$name" | tr ' ' '\n' | grep -Fxq "$g"; then
      $SUDO gpasswd -d "$name" "$g" > /dev/null
    fi
  done
  local home
  home="$(getent passwd "$name" | cut -d: -f6)"
  $SUDO install -d -m 0700 -o "$name" -g "$name" "$home/.ssh"
  $SUDO install -m 0600 -o "$name" -g "$name" "$AUTH_KEYS" "$home/.ssh/authorized_keys"
}

ensure_ssh_key_only() {
  local sshd_bin
  sshd_bin="$(command -v sshd || true)"; [ -n "$sshd_bin" ] || sshd_bin=/usr/sbin/sshd
  $SUDO install -d -m 0755 /etc/ssh/sshd_config.d
  if ! $SUDO grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    # Older images do not include the drop-in directory; put the include first so our values win.
    $SUDO sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  fi
  printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' \
    | write_root_file 0644 /etc/ssh/sshd_config.d/10-lab.conf
  $SUDO "$sshd_bin" -t || die "sshd configuration is invalid after the lab drop-in"
  $SUDO systemctl reload sshd 2>/dev/null || $SUDO systemctl reload ssh 2>/dev/null || log "warning: could not reload sshd"
}

# Prints 1 when the installed bpftrace is older than 0.20 (no config block, so the
# product passes BPFTRACE_* variables through env_keep), else nothing.
bpftrace_needs_env_keep() {
  local ver major minor
  ver="$("$1" --version 2>/dev/null | sed -n 's/^bpftrace v\{0,1\}\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1)"
  [ -n "$ver" ] || return 0
  major="${ver% *}"; minor="${ver#* }"
  if [ "$major" -eq 0 ] && [ "$minor" -lt 20 ]; then echo 1; fi
}

install_sudoers() {
  local file=/etc/sudoers.d/ops systemctl_bin bpf_bin rules="" defaults="" u tmp
  systemctl_bin="$(command -v systemctl)" || die "systemctl not found"
  systemctl_bin="$(readlink -f "$systemctl_bin")"
  for u in ${UNITS[@]+"${UNITS[@]}"}; do
    rules+="${rules:+, }$systemctl_bin restart $u, $systemctl_bin start $u, $systemctl_bin stop $u, $systemctl_bin start --no-block $u"
  done
  if bpf_bin="$(command -v bpftrace 2>/dev/null)"; then
    bpf_bin="$(readlink -f "$bpf_bin")"
    rules+="${rules:+, }$bpf_bin -f json -"
    if [ "$WITH_ENV_KEEP" -eq 1 ] && [ -n "$(bpftrace_needs_env_keep "$bpf_bin")" ]; then
      defaults="Defaults!$bpf_bin env_keep += \"BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS\""
    fi
  else
    log "warning: bpftrace is not installed, ops gets no bpftrace rule (run tools.sh first)"
  fi
  if [ -z "$rules" ]; then
    $SUDO rm -f "$file"
    log "ops has no sudo rules (no --unit and no bpftrace)"
    return 0
  fi
  tmp="$(mktemp)"
  { [ -z "$defaults" ] || printf '%s\n' "$defaults"; printf 'ops ALL=(root) NOPASSWD: %s\n' "$rules"; } > "$tmp"
  $SUDO visudo -cf "$tmp" > /dev/null || { rm -f "$tmp"; die "generated sudoers failed visudo"; }
  $SUDO install -m 0440 -o root -g root "$tmp" "$file"
  rm -f "$tmp"
  $SUDO visudo -cf "$file" > /dev/null || die "$file failed visudo after install"
}

ensure_user ops
ensure_user nosudo
if [ "$WITH_TESTER" -eq 1 ]; then ensure_user tester; fi
ensure_ssh_key_only
install_sudoers

# With Performance Schema off the product proves mysqld from the server pid file (0660 mysql:mysql).
if [ "$WITH_MYSQL_GROUP" -eq 1 ] && getent group mysql > /dev/null; then
  $SUDO usermod -a -G mysql ops
elif getent group mysql > /dev/null && id -nG ops | tr ' ' '\n' | grep -qx mysql; then
  $SUDO gpasswd -d ops mysql > /dev/null
fi

# A nosudo account must stay unable to use sudo (it has no sudoers entry and no sudo group).
if $SUDO su -s /bin/sh -c 'sudo -n true' nosudo < /dev/null > /dev/null 2>&1; then
  die "nosudo unexpectedly has sudo access"
fi
log "accounts ready: ops (sudo for ${UNITS[*]:-no units} and bpftrace), nosudo (no sudo)$([ "$WITH_TESTER" -eq 1 ] && echo ', tester')"
