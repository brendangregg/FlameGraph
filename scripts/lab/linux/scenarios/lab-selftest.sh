#!/usr/bin/env bash
# lab-selftest: does this provisioned guest answer as the lab expects?
#
# Runs inside a guest as user lab (bin/lx scenario lab-selftest VM...). Writes
# ONE JSON document to stdout and progress to stderr. Failed checks are data:
# exit 0 when every check ran, 1 when a required check failed, 2 when the test
# itself cannot run. Never prints a password: the monitor login reads its file
# through a 0600 option file.
set -euo pipefail

say() { printf '[lab-selftest] %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }
have python3 || { say "python3 is missing"; exit 2; }

ROLE=""
if [ -r /etc/myflames-lab ]; then
  # vm=NAME role=ROLE, written by the lab seed.
  ROLE="$(sed -n 's/.*role=\([a-z]*\).*/\1/p' /etc/myflames-lab | head -1)"
fi
# shellcheck source=/dev/null
OS_ID="$( . /etc/os-release; printf '%s' "${ID:-}")"
# shellcheck source=/dev/null
OS_VERSION="$( . /etc/os-release; printf '%s' "${VERSION_ID:-}")"
KERNEL="$(uname -r)"
BTF=false; [ -r /sys/kernel/btf/vmlinux ] && BTF=true

BPFTRACE_VERSION=""
if have bpftrace; then BPFTRACE_VERSION="$(bpftrace --version 2>/dev/null | head -1 || true)"; fi

# ops may run bpftrace through sudo without a password; nosudo may not use sudo at all.
OPS_BPFTRACE=false
if sudo -n -u ops sudo -n -l 2>/dev/null | grep -q 'bpftrace'; then OPS_BPFTRACE=true; fi
NOSUDO_REFUSED=false
if ! sudo -n -u nosudo sudo -n true >/dev/null 2>&1; then NOSUDO_REFUSED=true; fi

UNIT="" UNIT_ACTIVE=false CLIENT="" SERVER_VERSION="" PFS="" MONITOR_LOGIN=false ROOT_LOGIN=false
DM="" DM_ACTIVE=false SESSION_TYPE="" SESSION_STATE=""

if [ "$ROLE" = db ]; then
  for u in mysql mysqld mariadb; do
    if systemctl list-unit-files "$u.service" --no-legend 2>/dev/null | grep -q "^$u.service"; then UNIT="$u"; break; fi
  done
  if [ -n "$UNIT" ] && systemctl is-active --quiet "$UNIT"; then UNIT_ACTIVE=true; fi
  for c in mysql mariadb; do if have "$c"; then CLIENT="$c"; break; fi; done
  if [ -n "$CLIENT" ] && [ -r "$HOME/.lab-secrets/monitor.pw" ]; then
    opt="$(mktemp)"; chmod 600 "$opt"
    trap 'rm -f "$opt"' EXIT
    printf '[client]\nuser=monitor\npassword=%s\n' "$(head -1 "$HOME/.lab-secrets/monitor.pw")" > "$opt"
    # Over TCP, as myflames connects (the monitor account exists for '%' and localhost).
    if out="$("$CLIENT" "--defaults-extra-file=$opt" --protocol=tcp -h 127.0.0.1 -N -B \
                -e 'SELECT VERSION(), @@performance_schema' 2>/dev/null)"; then
      MONITOR_LOGIN=true
      SERVER_VERSION="$(printf '%s' "$out" | cut -f1)"
      PFS="$(printf '%s' "$out" | cut -f2)"
    fi
    # root with the password file, as the lab user (no sudo): catches a root left on auth_socket.
    if [ -r "$HOME/.lab-secrets/root.pw" ]; then
      printf '[client]\nuser=root\npassword=%s\n' "$(head -1 "$HOME/.lab-secrets/root.pw")" > "$opt"
      if "$CLIENT" "--defaults-extra-file=$opt" --protocol=socket -N -B -e 'SELECT 1' >/dev/null 2>&1; then ROOT_LOGIN=true; fi
    fi
    rm -f "$opt"
  fi
  say "db: unit=${UNIT:-none} active=$UNIT_ACTIVE monitor_login=$MONITOR_LOGIN root_login=$ROOT_LOGIN version=${SERVER_VERSION:-?}"
elif [ "$ROLE" = desktop ]; then
  for d in gdm gdm3 sddm; do
    if systemctl list-unit-files "$d.service" --no-legend 2>/dev/null | grep -q "^$d.service"; then DM="$d"; break; fi
  done
  if [ -n "$DM" ] && systemctl is-active --quiet "$DM"; then DM_ACTIVE=true; fi
  s="$(loginctl list-sessions --no-legend 2>/dev/null | awk '$3=="tester"{print $1; exit}')"
  if [ -n "$s" ]; then
    SESSION_TYPE="$(loginctl show-session "$s" -p Type --value 2>/dev/null || true)"
    SESSION_STATE="$(loginctl show-session "$s" -p State --value 2>/dev/null || true)"
  fi
  say "desktop: dm=${DM:-none} active=$DM_ACTIVE session=${SESSION_TYPE:-none}/${SESSION_STATE:-none}"
fi

export ROLE OS_ID OS_VERSION KERNEL BTF BPFTRACE_VERSION OPS_BPFTRACE NOSUDO_REFUSED UNIT UNIT_ACTIVE CLIENT \
  SERVER_VERSION PFS MONITOR_LOGIN ROOT_LOGIN DM DM_ACTIVE SESSION_TYPE SESSION_STATE
python3 - <<'PY'
import json, os, sys
e = os.environ
b = lambda k: e.get(k) == 'true'
s = lambda k: e.get(k) or None
role = s('ROLE')
doc = {
    'scenario': 'lab-selftest', 'role': role,
    'os': {'id': s('OS_ID'), 'version': s('OS_VERSION'), 'kernel': s('KERNEL'), 'btf': b('BTF')},
    'bpftrace': s('BPFTRACE_VERSION'),
    'accounts': {'ops_sudo_bpftrace': b('OPS_BPFTRACE'), 'nosudo_refused': b('NOSUDO_REFUSED')},
}
required = [doc['accounts']['ops_sudo_bpftrace'], doc['accounts']['nosudo_refused'], role in ('db', 'desktop', 'runner')]
if role == 'db':
    doc['db'] = {'unit': s('UNIT'), 'active': b('UNIT_ACTIVE'), 'client': s('CLIENT'), 'monitor_login_tcp': b('MONITOR_LOGIN'), 'root_password_login': b('ROOT_LOGIN'),
                 'version': s('SERVER_VERSION'), 'performance_schema': s('PFS')}
    required += [doc['db']['active'], doc['db']['monitor_login_tcp'], doc['db']['root_password_login']]
elif role == 'desktop':
    doc['desktop'] = {'display_manager': s('DM'), 'active': b('DM_ACTIVE'), 'tester_session': s('SESSION_TYPE'),
                      'session_state': s('SESSION_STATE')}
    required += [doc['desktop']['active'], doc['desktop']['session_state'] in ('active', 'online')]
doc['pass'] = all(required)
json.dump(doc, sys.stdout, indent=2)
sys.stdout.write('\n')
sys.exit(0 if doc['pass'] else 1)
PY
