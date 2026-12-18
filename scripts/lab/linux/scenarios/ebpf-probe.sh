#!/usr/bin/env bash
# scripts/lab/linux/scenarios/ebpf-probe.sh
#
# Collect an eBPF capability and observability snapshot on a provisioned DB guest.
# Run as lab. Probe failures are data; only missing core tooling prevents a report.
set -euo pipefail

log() { printf '[ebpf-probe] %s\n' "$*" >&2; }

for required in timeout jq python3; do
  if ! command -v "$required" >/dev/null 2>&1; then
    log "required command missing: $required"
    exit 2
  fi
done

ERRORS='{}'
HOST='{}'
BPFTRACE='{}'
KERNEL_SECURITY='{}'
PROBES='{}'
SUDO_RELAY='{}'
DB='{}'
FRAME_POINTERS='{"samples":null,"distinct_stacks":null,"median_user_stack_depth":null,"share_depth_le_3":null,"share_outermost_mysqld_mariadbd_symbol":null,"share_outermost_unresolved_address":null,"sysbench_user":false}'
NON_ROOT='{"proc_task":{"readable":false,"thread_count":null},"proc_task_tid_stat":{"readable":false},"proc_status":{"readable":false},"proc_limits":{"readable":false},"proc_io":{"readable":false},"pressure_cpu":{"readable":false},"pressure_memory":{"readable":false},"pressure_io":{"readable":false},"cgroup_v2_path":null,"cgroup_cpu_stat":{"readable":false},"cgroup_cpu_max":{"readable":false},"cgroup_memory_current":{"readable":false},"cgroup_memory_max":{"readable":false},"cgroup_memory_events":{"readable":false},"proc_net_snmp":{"readable":false},"proc_net_netstat":{"readable":false},"proc_diskstats":{"readable":false},"proc_self_mountinfo":{"readable":false},"proc_hidepid":null,"proc_stat_size_bytes":null}'
BPF_PATH="$(command -v bpftrace 2>/dev/null || true)"
WORK_DIR="${TMPDIR:-/tmp}"
OPTION_FILE=""
SYSBENCH_PID=""
SYSBENCH_LOG=""
SYSBENCH_CONFIG=""
RUN_LOG=""
FRAME_OUTPUT=""
BPF_TEST_OUT=""
BPF_TEST_ERR=""
BPF_BEGIN_OUT=""
BPF_BEGIN_ERR=""
TEMP_FILES=()
SCHEMA_CREATED=0
SB_USER_CREATED=0
SYSBENCH_USER_DROPPED=false
SYSBENCH_PASSWORD=""
DB_SOCKET=""
DB_CLI="$(command -v mysql 2>/dev/null || command -v mariadb 2>/dev/null || true)"
DB_LOGIN=""
DB_AUTH_CMD=()
DB_PID=""
DB_UNIT=""

set_json() {
  local variable="$1" key="$2" value="$3" current
  current="${!variable}"
  current="$(jq -c --arg key "$key" --argjson value "$value" '.[$key] = $value' <<<"$current")"
  printf -v "$variable" '%s' "$current"
}

set_string() {
  local variable="$1" key="$2" value="$3" current
  current="${!variable}"
  current="$(jq -c --arg key "$key" --arg value "$value" '.[$key] = $value' <<<"$current")"
  printf -v "$variable" '%s' "$current"
}

set_error() {
  local key="$1" message="$2"
  [[ -n "$message" ]] || message='check failed without diagnostic output'
  message="${message:0:200}"
  ERRORS="$(jq -c --arg key "$key" --arg message "$message" '.[$key] = $message' <<<"$ERRORS")"
}

make_temp() {
  local variable="$1" prefix="$2" path
  if path="$(umask 077; timeout 2 mktemp "$WORK_DIR/$prefix.XXXXXX")"; then
    TEMP_FILES+=("$path")
    printf -v "$variable" '%s' "$path"
    return 0
  fi
  return 1
}

capture() {
  local output_name="$1" status_name="$2" seconds="$3" output status
  shift 3
  if output="$(timeout "${seconds}s" "$@" 2>&1)"; then status=0; else status=$?; fi
  printf -v "$output_name" '%s' "$output"
  printf -v "$status_name" '%s' "$status"
}

capture_stdout() {
  local output_name="$1" status_name="$2" seconds="$3" output status
  shift 3
  if output="$(timeout "${seconds}s" "$@" 2>/dev/null)"; then status=0; else status=$?; fi
  printf -v "$output_name" '%s' "$output"
  printf -v "$status_name" '%s' "$status"
}

parse_bool() {
  python3 -c 'import json,sys
try:
    lines=sys.stdin.read().splitlines()
    print("true" if any(json.loads(line).get("type")=="printf" for line in lines if line.lstrip().startswith("{")) else "false")
except Exception:
    print("false")'
}

if [[ -n "$BPF_PATH" ]]; then
  resolved_bpf_path=""
  if resolved_bpf_path="$(timeout 2 readlink -f -- "$BPF_PATH" 2>/dev/null)" && [[ -n "$resolved_bpf_path" ]]; then
    BPF_PATH="$resolved_bpf_path"
  else
    set_error bpftrace.path 'could not resolve bpftrace executable path'
  fi
fi

drop_probe_resources() {
  local report_errors="${1:-0}" drop_output
  if [[ ${#DB_AUTH_CMD[@]} -gt 0 ]]; then
    if [[ "$SB_USER_CREATED" -eq 1 ]]; then
      if drop_output="$(timeout 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names \
          -e "DROP USER IF EXISTS 'lab_probe_sb'@'localhost'" 2>&1)"; then
        SB_USER_CREATED=0
        SYSBENCH_USER_DROPPED=true
      elif [[ "$report_errors" == 1 ]]; then
        set_error frame_pointers.sysbench_user_cleanup "$drop_output"
      fi
    fi
    if [[ "$SCHEMA_CREATED" -eq 1 ]]; then
      if drop_output="$(timeout 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names \
          -e 'DROP DATABASE IF EXISTS lab_probe' 2>&1)"; then
        SCHEMA_CREATED=0
      elif [[ "$report_errors" == 1 ]]; then
        set_error frame_pointers.cleanup "$drop_output"
      fi
    fi
  fi
}

cleanup() {
  if [[ -n "$SYSBENCH_PID" ]] && kill -0 "$SYSBENCH_PID" >/dev/null 2>&1; then
    kill "$SYSBENCH_PID" >/dev/null 2>&1 || true
    wait "$SYSBENCH_PID" >/dev/null 2>&1 || true
  fi
  drop_probe_resources 0 || true
  if [[ ${#TEMP_FILES[@]} -gt 0 ]]; then
    python3 -c 'import os,sys
for path in sys.argv[1:]:
    try: os.unlink(path)
    except FileNotFoundError: pass' "${TEMP_FILES[@]}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log 'collecting host metadata'
os_info=""
# shellcheck disable=SC2016
capture os_info rc 2 bash -c '. /etc/os-release; printf "%s\t%s" "${ID:-}" "${VERSION_ID:-}"'
if [[ "$rc" -eq 0 ]]; then
  IFS=$'\t' read -r os_id os_version <<<"$os_info"
else
  os_id=""
  os_version=""
  set_error host.os "$os_info"
fi
capture kernel_release rc 2 uname -r
if [[ "$rc" -ne 0 ]]; then set_error host.kernel_release "$kernel_release"; kernel_release=""; fi
capture processor_count rc 2 nproc
if [[ "$rc" -ne 0 ]]; then set_error host.nproc "$processor_count"; processor_count=""; fi
# shellcheck disable=SC2016
capture memory_mb rc 2 awk '/^MemTotal:/ {printf "%.0f", $2 / 1024; found=1; exit} END {if (!found) exit 1}' /proc/meminfo
if [[ "$rc" -ne 0 ]]; then set_error host.memory_mb "$memory_mb"; memory_mb=""; fi
HOST="$(jq -n --arg id "$os_id" --arg version_id "$os_version" \
  --arg kernel_release "$kernel_release" --argjson nproc "${processor_count:-null}" \
  --argjson memory_mb "${memory_mb:-null}" \
  '{os:{id:(if $id=="" then null else $id end),version_id:(if $version_id=="" then null else $version_id end)},kernel_release:(if $kernel_release=="" then null else $kernel_release end),nproc:$nproc,memory_mb:$memory_mb}')"

log 'checking bpftrace runtime and kernel security settings'
if [[ -z "$BPF_PATH" ]]; then
  set_error bpftrace.path 'bpftrace is not installed or not on PATH'
  set_json BPFTRACE path null
  set_json BPFTRACE version null
  set_json BPFTRACE json_output false
  set_json BPFTRACE stdin_program false
  set_json BPFTRACE begin_probe false
  set_json BPFTRACE dry_run_flag false
  set_json BPFTRACE btf false
  set_error bpftrace.begin_probe 'bpftrace is unavailable'
else
  set_string BPFTRACE path "$BPF_PATH"
  bpf_version=""
  capture bpf_version rc 3 "$BPF_PATH" --version
  if [[ "$rc" -eq 0 ]]; then set_string BPFTRACE version "$bpf_version"; else
    set_json BPFTRACE version null
    set_error bpftrace.version "$bpf_version"
  fi
  bpf_help=""
  capture bpf_help rc 3 "$BPF_PATH" --help
  if [[ "$rc" -eq 0 ]] && grep -Fq -- '--dry-run' <<<"$bpf_help"; then
    set_json BPFTRACE dry_run_flag true
  else
    set_json BPFTRACE dry_run_flag false
    if [[ "$rc" -ne 0 ]]; then set_error bpftrace.dry_run_flag "$bpf_help"; fi
  fi
  capture btf rc 2 test -r /sys/kernel/btf/vmlinux
  set_json BPFTRACE btf "$([[ "$rc" -eq 0 ]] && echo true || echo false)"
  if [[ "$rc" -ne 0 ]]; then set_error bpftrace.btf 'vmlinux BTF is not readable'; fi
  if make_temp BPF_TEST_OUT ebpf-probe-bpftrace-stdout && make_temp BPF_TEST_ERR ebpf-probe-bpftrace-stderr \
      && make_temp BPF_BEGIN_OUT ebpf-probe-bpftrace-begin-stdout \
      && make_temp BPF_BEGIN_ERR ebpf-probe-bpftrace-begin-stderr; then
    rc=0
    printf 'interval:ms:200 { printf("ok\\n"); exit(); }\n' | timeout 6 sudo -n -- "$BPF_PATH" -f json - >"$BPF_TEST_OUT" 2>"$BPF_TEST_ERR" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
      set_json BPFTRACE stdin_program true
      if parse_bool <"$BPF_TEST_OUT" | grep -qx true; then
        set_json BPFTRACE json_output true
      else
        set_json BPFTRACE json_output false
        set_error bpftrace.json_output 'bpftrace stdin test did not print a JSON type=printf record'
      fi
    else
      set_json BPFTRACE stdin_program false
      set_json BPFTRACE json_output false
      test_error="$(head -c 200 "$BPF_TEST_ERR" 2>/dev/null || true)"
      set_error bpftrace.stdin_program "${test_error:-bpftrace stdin test exited $rc}"
    fi
    rc=0
    printf 'BEGIN { printf("ok\\n"); exit(); }\n' | timeout 6 sudo -n -- "$BPF_PATH" -f json - >"$BPF_BEGIN_OUT" 2>"$BPF_BEGIN_ERR" || rc=$?
    if [[ "$rc" -eq 0 ]] && parse_bool <"$BPF_BEGIN_OUT" | grep -qx true; then
      set_json BPFTRACE begin_probe true
    else
      set_json BPFTRACE begin_probe false
      begin_error="$(head -c 200 "$BPF_BEGIN_ERR" 2>/dev/null || true)"
      set_error bpftrace.begin_probe "${begin_error:-bpftrace BEGIN test exited $rc or emitted no JSON printf record}"
    fi
  else
    set_json BPFTRACE stdin_program false
    set_json BPFTRACE json_output false
    set_json BPFTRACE begin_probe false
    set_error bpftrace.stdin_program 'could not create temporary files for stdin test'
    set_error bpftrace.begin_probe 'could not create temporary files for BEGIN test'
  fi
fi

for entry in \
  'lockdown:/sys/kernel/security/lockdown' \
  'kernel.unprivileged_bpf_disabled:/proc/sys/kernel/unprivileged_bpf_disabled' \
  'kernel.perf_event_paranoid:/proc/sys/kernel/perf_event_paranoid' \
  'kernel.kptr_restrict:/proc/sys/kernel/kptr_restrict' \
  'apparmor_restrict_unprivileged_userns:/proc/sys/kernel/apparmor_restrict_unprivileged_userns'; do
  key="${entry%%:*}"
  path="${entry#*:}"
  capture setting rc 2 cat -- "$path"
  if [[ "$rc" -eq 0 ]]; then
    setting="${setting//$'\n'/ }"
    set_string KERNEL_SECURITY "$key" "$setting"
  elif [[ "$key" == apparmor_restrict_unprivileged_userns ]]; then
    set_json KERNEL_SECURITY "$key" null
  else
    set_json KERNEL_SECURITY "$key" null
    set_error "kernel_security.$key" "$setting"
  fi
done

log 'listing tracepoints and function probes'
TRACEPOINT_OUTPUT=""
if [[ -n "$BPF_PATH" ]]; then
  capture TRACEPOINT_OUTPUT rc 4 sudo -n -- "$BPF_PATH" -l 'tracepoint:*'
else
  rc=127
  TRACEPOINT_OUTPUT='bpftrace is unavailable'
fi
TRACEPOINT_COMMAND="sudo -n -- $BPF_PATH -l 'tracepoint:*'"
tracepoints=(
  block:block_rq_issue block:block_rq_complete block:block_io_start block:block_io_done
  sched:sched_switch sched:sched_wakeup sched:sched_wakeup_new
  sock:inet_sock_set_state tcp:tcp_retransmit_skb skb:kfree_skb
  syscalls:sys_enter_fsync syscalls:sys_enter_fdatasync raw_syscalls:sys_enter
  exceptions:page_fault_user oom:mark_victim
)
for probe in "${tracepoints[@]}"; do
  if [[ "$rc" -eq 0 ]] && grep -Fxq "tracepoint:$probe" <<<"$TRACEPOINT_OUTPUT"; then
    available=true
  else
    available=false
    if [[ "$rc" -ne 0 ]]; then set_error "probes.$probe" "$TRACEPOINT_OUTPUT"; fi
  fi
  probe_obj="$(jq -n --argjson available "$available" --arg command "$TRACEPOINT_COMMAND" \
    '{available:$available,listing_command:$command}')"
  if [[ "$probe" == skb:kfree_skb ]]; then
    format_text=""
    if [[ -n "$BPF_PATH" ]]; then
      capture format_text rc 4 sudo -n -- "$BPF_PATH" -lv tracepoint:skb:kfree_skb
    else
      rc=127
      format_text='bpftrace is unavailable'
    fi
    if [[ "$rc" -eq 0 ]] && awk '$NF == "reason" {found=1} END {exit !found}' <<<"$format_text"; then
      reason_field=true
    else
      reason_field=false
      if [[ "$rc" -ne 0 ]]; then set_error probes.skb:kfree_skb.reason_field "$format_text"; fi
    fi
    probe_obj="$(jq -c --argjson reason "$reason_field" '. + {reason_field:$reason}' <<<"$probe_obj")"
  fi
  set_json PROBES "$probe" "$probe_obj"
done

FUNC_SYNTAX=""
FUNC_RELAY_PROBE=""
for function_name in vfs_fsync_range vfs_read; do
  function_available=false
  listed_as=""
  function_syntax=""
  listing_command=""
  FUNC_OUTPUT=""
  FUNC_COMMANDS=()
  listing_errors=""
  all_listings_failed=true
  if [[ -n "$BPF_PATH" ]]; then
    for probe_syntax in kfunc fentry; do
      query_command="sudo -n -- $BPF_PATH -l '$probe_syntax:*$function_name'"
      FUNC_COMMANDS+=("$query_command")
      capture FUNC_OUTPUT rc 4 sudo -n -- "$BPF_PATH" -l "$probe_syntax:*$function_name"
      if [[ "$rc" -ne 0 ]]; then
        listing_errors+="${listing_errors:+; }$probe_syntax: $FUNC_OUTPUT"
        continue
      fi
      all_listings_failed=false
      listed_as="$(awk -v syntax="$probe_syntax" -v name="$function_name" \
        '$0 == syntax ":" name || $0 == syntax ":vmlinux:" name {print; exit}' <<<"$FUNC_OUTPUT")"
      if [[ -n "$listed_as" ]]; then
        function_available=true
        function_syntax="$probe_syntax"
        listing_command="$query_command"
        break
      fi
    done
  else
    all_listings_failed=false
    listing_errors='bpftrace is unavailable'
  fi
  if [[ "$all_listings_failed" == true ]]; then
    set_error "probes.$function_name" "$listing_errors"
  fi
  if [[ "$function_name" == vfs_read && "$function_available" == true ]]; then
    FUNC_SYNTAX="$function_syntax"
    FUNC_RELAY_PROBE="$listed_as"
  fi
  commands_json='[]'
  if [[ ${#FUNC_COMMANDS[@]} -gt 0 ]]; then
    commands_json="$(printf '%s\n' "${FUNC_COMMANDS[@]}" | jq -R . | jq -s .)"
  fi
  func_obj="$(jq -n --argjson available "$function_available" --arg syntax "$function_syntax" \
    --arg command "$listing_command" --arg listed_as "$listed_as" --argjson commands "$commands_json" \
    '{available:$available,syntax:(if $syntax=="" then null else $syntax end),listing_command:(if $command=="" then null else $command end),commands_tried:$commands,listed_as:(if $listed_as=="" then null else $listed_as end)}')"
  set_json PROBES "$function_name" "$func_obj"
done

log 'checking sudo relay behavior'
if [[ -n "$BPF_PATH" ]]; then
  relay_start="$(python3 -c 'import time; print(time.monotonic())')"
  relay_program="${FUNC_RELAY_PROBE:-${FUNC_SYNTAX:-kfunc}:vfs_read} { @reads[comm] = count(); } interval:s:30 { exit(); }"
  if relay_output="$(printf '%s\n' "$relay_program" | timeout 50 sudo -n -u ops -- timeout -s INT -k 10 8 sudo -n -- "$BPF_PATH" -f json - 2>&1)"; then relay_rc=0; else relay_rc=$?; fi
  relay_end="$(python3 -c 'import time; print(time.monotonic())')"
  relay_elapsed="$(python3 -c 'import sys; print(round(float(sys.argv[2])-float(sys.argv[1]),3))' "$relay_start" "$relay_end")"
  relay_map=false
  if python3 -c 'import json,sys
for line in sys.stdin:
    try:
        if json.loads(line).get("type")=="map": raise SystemExit(0)
    except (json.JSONDecodeError, AttributeError): pass
raise SystemExit(1)' <<<"$relay_output"; then relay_map=true; fi
  set_json SUDO_RELAY map_json "$relay_map"
  set_json SUDO_RELAY exit_code "$relay_rc"
  set_json SUDO_RELAY elapsed_seconds "$relay_elapsed"
  if [[ "$relay_rc" -eq 137 ]]; then
    relay_ended_by='kill'
  elif python3 -c 'import sys; elapsed=float(sys.argv[1]); raise SystemExit(0 if 29.5 <= elapsed < 45 else 1)' "$relay_elapsed"; then
    relay_ended_by='program'
  else
    relay_ended_by='sigint'
  fi
  set_string SUDO_RELAY ended_by "$relay_ended_by"
  if [[ "$relay_rc" -ne 0 && "$relay_map" == false ]]; then set_error sudo_relay.bpftrace "${relay_output:0:200}"; fi
else
  set_json SUDO_RELAY map_json false
  set_json SUDO_RELAY exit_code null
  set_json SUDO_RELAY elapsed_seconds null
  set_json SUDO_RELAY ended_by null
  set_error sudo_relay.bpftrace 'bpftrace is unavailable'
fi
if [[ -n "$BPF_PATH" ]]; then
  ops_sudo_list=""
  capture ops_sudo_list rc 2 sudo -n -u ops -- sudo -n -l
  if [[ "$rc" -eq 0 ]] && grep -Fq "$BPF_PATH" <<<"$ops_sudo_list"; then ops_lists_bpftrace=true; else ops_lists_bpftrace=false; fi
  if [[ "$rc" -ne 0 ]]; then set_error sudo_relay.ops_sudo_list "$ops_sudo_list"; fi
  capture nosudo_test rc 2 sudo -n -u nosudo -- sudo -n -- "$BPF_PATH" --version
  if [[ "$rc" -ne 0 ]]; then nosudo_blocked=true; else nosudo_blocked=false; fi
  if [[ "$nosudo_blocked" == false ]]; then set_error sudo_relay.nosudo 'nosudo unexpectedly ran bpftrace through sudo'; fi
else
  ops_lists_bpftrace=false
  nosudo_blocked=false
fi
set_json SUDO_RELAY ops_sudo_lists_bpftrace "$ops_lists_bpftrace"
set_json SUDO_RELAY nosudo_sudo_fails "$nosudo_blocked"

log 'identifying the running database'
for unit in mysql mysqld mariadb; do
  if timeout 2 systemctl is-active --quiet "$unit.service"; then DB_UNIT="$unit"; break; fi
done
if [[ -n "$DB_UNIT" ]]; then
  set_string DB unit "$DB_UNIT"
  main_pid=""
  capture_stdout main_pid rc 2 systemctl show --property=MainPID --value "$DB_UNIT.service"
  if [[ "$rc" -eq 0 && "$main_pid" =~ ^[1-9][0-9]*$ ]]; then
    DB_PID="$main_pid"
    set_json DB pid "$DB_PID"
  else
    set_json DB pid null
    set_error db.pid "${main_pid:-systemctl did not return a running PID}"
  fi
else
  set_json DB unit null
  set_json DB pid null
  set_error db.unit 'none of mysql, mysqld or mariadb is active'
fi

if [[ -n "$DB_PID" ]]; then
  comm=""
  capture comm rc 2 cat -- "/proc/$DB_PID/comm"
  binary_name="${comm:-}"
  if [[ "$rc" -ne 0 ]]; then set_error db.binary_name "$comm"; fi
  thread_info=""
  capture thread_info rc 3 ps -T -p "$DB_PID" -o tid=,comm=
  if [[ "$rc" -eq 0 ]]; then
    thread_json="$(python3 -c 'import json,sys
rows=[line.split(None,1) for line in sys.stdin.read().splitlines() if line.split()]
names=sorted({row[1] for row in rows if len(row)>1})
binary=sys.argv[1]
print(json.dumps({"thread_count":len(rows),"distinct_thread_names":names,"names_beyond_binary_name":any(n != binary for n in names)}))' "$binary_name" <<<"$thread_info")"
    DB="$(jq -c --argjson thread_info "$thread_json" '. + $thread_info' <<<"$DB")"
  else
    set_json DB thread_count null
    set_json DB distinct_thread_names '[]'
    set_json DB names_beyond_binary_name false
    set_error db.threads "$thread_info"
  fi
else
  set_json DB thread_count null
  set_json DB distinct_thread_names '[]'
  set_json DB names_beyond_binary_name false
fi

DB_PASSWORD_ERROR=""
if [[ -n "$DB_CLI" ]]; then
  if [[ -f "$HOME/.lab-secrets/root.pw" ]]; then
    make_temp OPTION_FILE ebpf-probe-client || OPTION_FILE=""
    if [[ -n "$OPTION_FILE" ]] && python3 -c 'import os,stat,sys
source,dest=sys.argv[1:]
mode=stat.S_IMODE(os.stat(source).st_mode)
if mode != 0o600: raise SystemExit("root password file mode is not 0600")
with open(source, "r", encoding="utf-8") as f: password=f.readline().rstrip("\r\n")
if not password: raise SystemExit("root password file is empty")
escaped=password.replace("\\", "\\\\").replace("\"", "\\\"")
fd=os.open(dest, os.O_WRONLY|os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f: f.write("[client]\nuser=root\npassword=\""+escaped+"\"\n")' "$HOME/.lab-secrets/root.pw" "$OPTION_FILE"; then
      capture_stdout db_version rc 5 "$DB_CLI" --defaults-extra-file="$OPTION_FILE" --batch --skip-column-names -e 'SELECT VERSION()'
      if [[ "$rc" -eq 0 && -n "$db_version" ]]; then
        DB_LOGIN=password
        DB_AUTH_CMD=("$DB_CLI" "--defaults-extra-file=$OPTION_FILE")
        set_string DB version "$db_version"
      else
        DB_PASSWORD_ERROR="$db_version"
      fi
    else
      DB_PASSWORD_ERROR='root password option file is unreadable, empty, not mode 0600, or unavailable'
    fi
  else
    DB_PASSWORD_ERROR='could not create temporary database option file'
  fi
  if [[ -z "$DB_LOGIN" ]]; then
    capture_stdout db_version rc 5 sudo -n -- "$DB_CLI" --protocol=socket -uroot --batch --skip-column-names -e 'SELECT VERSION()'
    if [[ "$rc" -eq 0 && -n "$db_version" ]]; then
      DB_LOGIN=sudo_socket
      DB_AUTH_CMD=(sudo -n -- "$DB_CLI" --protocol=socket -uroot)
      set_string DB version "$db_version"
    else
      set_json DB version null
      set_json DB login null
      set_error db.credentials "password login failed (${DB_PASSWORD_ERROR}); sudo socket login failed (${db_version})"
    fi
  fi
  if [[ -n "$DB_LOGIN" ]]; then set_string DB login "$DB_LOGIN"; fi
else
  set_json DB version null
  set_json DB login null
  set_error db.credentials 'database client is unavailable'
fi

if [[ -n "$DB_PID" && ${#DB_AUTH_CMD[@]} -gt 0 ]]; then
  if schema_exists="$(timeout 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names \
      -e "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME='lab_probe'" 2>/dev/null)"; then
  if grep -Fxq 'lab_probe' <<<"$schema_exists"; then
    set_error frame_pointers.schema 'lab_probe already exists; left it untouched'
  elif [[ -n "$BPF_PATH" && -n "$(command -v sysbench 2>/dev/null || true)" ]]; then
    log 'preparing a disposable sysbench schema for a 10-second stack sample'
    sysbench_bin="$(command -v sysbench)"
    create_output=""
    if create_output="$(timeout 5 "${DB_AUTH_CMD[@]}" -e 'CREATE DATABASE lab_probe' 2>&1)"; then
      SCHEMA_CREATED=1
      if make_temp SYSBENCH_LOG ebpf-probe-sysbench && make_temp RUN_LOG ebpf-probe-sysbench-run \
         && make_temp SYSBENCH_CONFIG ebpf-probe-sysbench-config; then
        sysbench_args=()
        sysbench_run_args=()
        capture_stdout DB_SOCKET rc 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names -e 'SELECT @@socket'
        if [[ "$rc" -eq 0 && -n "$DB_SOCKET" ]]; then
          SYSBENCH_PASSWORD="$(python3 -c 'import secrets,string
lower=secrets.choice(string.ascii_lowercase)
upper=secrets.choice(string.ascii_uppercase)
digit=secrets.choice(string.digits)
special=secrets.choice("-_.+")
rest="".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(20))
password=list(lower+upper+digit+special+rest)
secrets.SystemRandom().shuffle(password)
print("".join(password))')"
          # make_temp uses umask 077 and registers this config for cleanup.
          printf 'mysql-password=%s\n' "$SYSBENCH_PASSWORD" > "$SYSBENCH_CONFIG"
          sb_create_sql="DROP USER IF EXISTS 'lab_probe_sb'@'localhost';
CREATE USER 'lab_probe_sb'@'localhost' IDENTIFIED BY '$SYSBENCH_PASSWORD';"
          # A timeout can occur after CREATE succeeds, so arm cleanup first.
          SB_USER_CREATED=1
          if create_user_output="$(timeout 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names <<<"$sb_create_sql" 2>&1)"; then
            sb_grant_sql="GRANT ALL ON lab_probe.* TO 'lab_probe_sb'@'localhost'"
            if grant_output="$(timeout 5 "${DB_AUTH_CMD[@]}" --batch --skip-column-names <<<"$sb_grant_sql" 2>&1)"; then
              sysbench_args=("$sysbench_bin" "--config-file=$SYSBENCH_CONFIG" "--mysql-socket=$DB_SOCKET" --mysql-user=lab_probe_sb --mysql-db=lab_probe --tables=1 --table-size=10000)
              sysbench_run_args=("$sysbench_bin" "--config-file=$SYSBENCH_CONFIG" "--mysql-socket=$DB_SOCKET" --mysql-user=lab_probe_sb --mysql-db=lab_probe --tables=1 --time=15 --threads=4)
            else
              grant_output="${grant_output//"$SYSBENCH_PASSWORD"/[redacted]}"
              set_error frame_pointers.sysbench_user "$grant_output"
            fi
          else
            create_user_output="${create_user_output//"$SYSBENCH_PASSWORD"/[redacted]}"
            set_error frame_pointers.sysbench_user "$create_user_output"
          fi
        else
          set_error frame_pointers.socket "${DB_SOCKET:-could not read @@socket}"
        fi
        if [[ ${#sysbench_args[@]} -gt 0 ]] && timeout 30 "${sysbench_args[@]}" oltp_read_only prepare >"$SYSBENCH_LOG" 2>&1; then
          timeout 18 "${sysbench_run_args[@]}" oltp_read_only run >"$RUN_LOG" 2>&1 &
          SYSBENCH_PID=$!
          sleep 1
          # The program ends itself after 10 s with exit(): on Ubuntu 22.04 (sudo 1.9.9) the SIGINT that timeout sends
          # never reached bpftrace through sudo, so a signal-ended sample never printed its map there.
          profile_program="profile:hz:49 /pid == $DB_PID/ { @[ustack(perf, 64)] = count(); } interval:s:10 { exit(); }"
          if make_temp FRAME_OUTPUT ebpf-probe-frame; then
            # bpftrace prints the map, and resolves every user address, only when it exits. On a stripped server
            # binary and 1 vCPU that took 35 s (0.17) to 115 s (0.14) for a 10-second sample, so the outer timeout
            # allows LAB_BPF_GRACE seconds (default 240) after the 10 s before SIGKILL instead of the old 5.
            frame_grace="${LAB_BPF_GRACE:-240}"
            [[ "$frame_grace" =~ ^[0-9]{1,4}$ ]] || frame_grace=240
            frame_start=$SECONDS
            if timeout -s INT -k 5 "$((10 + frame_grace))" sudo -n -- "$BPF_PATH" -f json -e "$profile_program" >"$FRAME_OUTPUT" 2>&1; then frame_rc=0; else frame_rc=$?; fi
            frame_secs=$((SECONDS - frame_start))
            log "bpftrace sample ended after ${frame_secs}s (exit $frame_rc)"
          else
            FRAME_OUTPUT=""
            frame_rc=1
            set_error frame_pointers.sample 'could not create temporary bpftrace output file'
          fi
          wait "$SYSBENCH_PID" || sysbench_rc=$?
          SYSBENCH_PID=""
          if [[ ${sysbench_rc:-0} -ne 0 ]]; then
            run_error="$(cat -- "$RUN_LOG" 2>/dev/null || true)"
            run_error="${run_error//"$SYSBENCH_PASSWORD"/[redacted]}"
            set_error frame_pointers.sysbench_run "${run_error:-sysbench run exited ${sysbench_rc:-1}}"
          fi
          if [[ -n "$FRAME_OUTPUT" && ( "$frame_rc" -eq 0 || -s "$FRAME_OUTPUT" ) ]]; then
            if frame_stats="$(python3 -c 'import json,re,sys
path=sys.argv[1]
records=[]
def count_value(value,default=1):
    if isinstance(value,dict): value=value.get("value",default)
    try: return max(1,int(value))
    except (TypeError,ValueError): return default
def stack_frames(value,string_key=False):
    if isinstance(value,list): return value
    if isinstance(value,str) and string_key:
        return [line.strip() for line in value.splitlines() if line.strip()]
    return None
def visit(value,inherited=1,stack_map=False):
    if isinstance(value,dict):
        stack=value.get("stack")
        if isinstance(stack,list):
            count=count_value(value.get("count",value.get("value",inherited)),inherited)
            records.append((stack,count))
        elif stack_map:
            for key,child in value.items():
                frames=stack_frames(key,string_key=True)
                count=count_value(child,inherited)
                if frames: records.append((frames,count))
                else: visit(child,count)
        else:
            count=count_value(value.get("count",value.get("value",inherited)),inherited)
        for key,child in value.items():
            if key != "stack" and not stack_map: visit(child,count,key.startswith("@") and isinstance(child,dict))
    elif isinstance(value,list):
        if len(value)==2 and isinstance(value[1],(int,float)):
            frames=stack_frames(value[0])
            if frames: records.append((frames,count_value(value[1])))
            else:
                for child in value: visit(child,inherited)
        else:
            for child in value: visit(child,inherited)
for line in open(path,encoding="utf-8",errors="replace"):
    try: visit(json.loads(line))
    except (json.JSONDecodeError,TypeError): pass
unique={json.dumps(stack,sort_keys=True,ensure_ascii=False) for stack,_ in records}
samples=sum(count for _,count in records)
depth_weights=[]
mysqld=unresolved=0
for stack,count in records:
    depth=len(stack)
    depth_weights.append((depth,count))
    outer=stack[-1] if stack else None
    if isinstance(outer,dict):
        symbol=str(outer.get("symbol", ""))
        module=str(outer.get("module", outer.get("binary", "")))
        address=str(outer.get("address", ""))
        resolved=bool(symbol) and not any(x in symbol.lower() for x in ("unknown","0x","??"))
        binary=("mysqld" in (symbol+" "+module).lower() or "mariadbd" in (symbol+" "+module).lower())
        is_unresolved=bool(address) and not resolved
    else:
        text=str(outer).lower()
        has_address=("0x" in text or "address" in text)
        unknown=any(x in text for x in ("unknown","??"))
        binary=("mysqld" in text or "mariadbd" in text) and not unknown
        match=re.match(r"^(?:0x)?[0-9a-f]+(?:\s+|$)",text)
        remainder=text[match.end():].strip() if match else ""
        resolved=bool(text) and not unknown and (not has_address or bool(remainder))
        is_unresolved=unknown or (has_address and not resolved)
    if binary and resolved:
        mysqld+=count
    elif is_unresolved:
        unresolved+=count
depth_weights.sort()
middle=((samples-1)//2,samples//2)
positions=[]
total=0
for depth,count in depth_weights:
    positions.append((total,total+count-1,depth))
    total+=count
middle_values=[next(depth for start,end,depth in positions if start<=index<=end) for index in middle] if samples else []
median=sum(middle_values)/len(middle_values) if middle_values else None
early=sum(count for stack,count in records if len(stack)<=3)
print(json.dumps({"samples":samples,"distinct_stacks":len(unique),"median_user_stack_depth":median,
 "share_depth_le_3":early/samples if samples else None,
 "share_outermost_mysqld_mariadbd_symbol":mysqld/samples if samples else None,
 "share_outermost_unresolved_address":unresolved/samples if samples else None}))' "$FRAME_OUTPUT")"; then
            FRAME_POINTERS="$frame_stats"
            if [[ "$(jq -r '.samples // 0' <<<"$frame_stats")" -eq 0 ]]; then
              if [[ "$frame_rc" -eq 137 ]]; then
                set_error frame_pointers.sample "bpftrace profile produced no stack samples: killed after ${frame_secs}s, it did not finish within 10s plus ${frame_grace}s (exit $frame_rc)"
              else
                set_error frame_pointers.sample "bpftrace profile produced no stack samples (exit $frame_rc after ${frame_secs}s); output starts: $(head -c 300 -- "$FRAME_OUTPUT" 2>/dev/null | tr '\n' ' ')"
              fi
            fi
            else
              set_error frame_pointers.sample "${frame_stats:-frame stack JSON parser failed}"
            fi
          elif [[ -n "$FRAME_OUTPUT" ]]; then
            sample_error="$(head -c 200 "$FRAME_OUTPUT" 2>/dev/null || true)"
            set_error frame_pointers.sample "${sample_error:-bpftrace profile exited $frame_rc}"
          fi
        else
          if [[ ${#sysbench_args[@]} -gt 0 ]]; then
            prepare_error="$(cat -- "$SYSBENCH_LOG" 2>/dev/null || true)"
            prepare_error="${prepare_error//"$SYSBENCH_PASSWORD"/[redacted]}"
            set_error frame_pointers.prepare "${prepare_error:-sysbench prepare failed}"
          fi
        fi
      else
        set_error frame_pointers.prepare 'could not create sysbench log file'
      fi
    else
      set_error frame_pointers.schema "$create_output"
    fi
  else
    if [[ -z "$BPF_PATH" ]]; then
      set_error frame_pointers.bpftrace 'bpftrace is unavailable'
    else
      set_error frame_pointers.sysbench 'sysbench is not installed'
    fi
  fi
  else
    set_error frame_pointers.schema_check "$schema_exists"
  fi
else
  set_error frame_pointers.db 'database PID or usable root login is unavailable'
fi

drop_probe_resources 1
set_json FRAME_POINTERS sysbench_user "$SYSBENCH_USER_DROPPED"

log 'checking /proc and cgroup visibility as nosudo'
if [[ -n "$DB_PID" ]]; then
if nonroot_result="$(timeout 5 sudo -n -u nosudo -- python3 - "$DB_PID" <<'PY'
import json, os, re, sys
pid=sys.argv[1]
result={}
def read_test(name,path):
    try:
        with open(path,"rb") as f: f.read(1)
        result[name]={"readable":True,"error":None}
    except Exception as exc:
        result[name]={"readable":False,"error":str(exc)[:200]}
try:
    task_dir=f"/proc/{pid}/task"
    tids=os.listdir(task_dir)
    result["proc_task"]={"readable":True,"thread_count":len(tids),"error":None}
except Exception as exc:
    tids=[]
    result["proc_task"]={"readable":False,"thread_count":None,"error":str(exc)[:200]}
read_test("proc_task_tid_stat",f"/proc/{pid}/task/{tids[0]}/stat" if tids else f"/proc/{pid}/task/0/stat")
for key,path in {
 "proc_status":f"/proc/{pid}/status", "proc_limits":f"/proc/{pid}/limits", "proc_io":f"/proc/{pid}/io",
 "pressure_cpu":"/proc/pressure/cpu", "pressure_memory":"/proc/pressure/memory", "pressure_io":"/proc/pressure/io",
 "proc_net_snmp":"/proc/net/snmp", "proc_net_netstat":"/proc/net/netstat", "proc_diskstats":"/proc/diskstats",
 "proc_self_mountinfo":"/proc/self/mountinfo"}.items(): read_test(key,path)
try:
    mountinfo=open("/proc/self/mountinfo",encoding="utf-8").read().splitlines()
    proc_line=next(line for line in mountinfo if line.split(" - ",1)[0].split()[4]=="/proc")
    fields=proc_line.split(" - ",1)[0].split()
    opts=fields[5].split(",")
    result["proc_hidepid"]=next((v.split("=",1)[1] if "=" in v else "1" for v in opts if v.startswith("hidepid")),None)
except Exception as exc: result["proc_hidepid_error"]=str(exc)[:200]
try: result["proc_stat_size_bytes"]=os.stat("/proc/stat").st_size
except Exception as exc: result["proc_stat_size_bytes_error"]=str(exc)[:200]
try:
    cgroup=open(f"/proc/{pid}/cgroup",encoding="utf-8").read().splitlines()
    line=next((line for line in cgroup if line.startswith("0::")),None)
    if line is None: raise RuntimeError("cgroup v2 path unavailable")
    relative=line.split("::",1)[1].lstrip("/")
    base=os.path.normpath(os.path.join("/sys/fs/cgroup",relative))
    if base != "/sys/fs/cgroup" and not base.startswith("/sys/fs/cgroup/"): raise RuntimeError("invalid cgroup path")
    result["cgroup_v2_path"]=base
    for key in ("cpu.stat","cpu.max","memory.current","memory.max","memory.events"):
        read_test("cgroup_"+key.replace(".","_"),os.path.join(base,key))
except Exception as exc:
    result["cgroup_v2_path"]=None
    for key in ("cpu.stat","cpu.max","memory.current","memory.max","memory.events"):
        result["cgroup_"+key.replace(".","_")]={"readable":False,"error":str(exc)[:200]}
print(json.dumps(result))
PY
  )"; then
    if jq -e 'type=="object"' >/dev/null <<<"$nonroot_result"; then NON_ROOT="$nonroot_result"; else
      set_error non_root.result 'nosudo check returned invalid JSON'
    fi
  else
    set_error non_root.result "${nonroot_result:0:200}"
  fi
else
  set_error non_root.pid 'database PID is unavailable'
fi

jq -n \
  --argjson host "$HOST" \
  --argjson bpftrace "$BPFTRACE" \
  --argjson kernel_security "$KERNEL_SECURITY" \
  --argjson probes "$PROBES" \
  --argjson sudo_relay "$SUDO_RELAY" \
  --argjson db "$DB" \
  --argjson frame_pointers "$FRAME_POINTERS" \
  --argjson non_root "$NON_ROOT" \
  --argjson errors "$ERRORS" \
  '{host:$host,bpftrace:$bpftrace,kernel_security:$kernel_security,probes:$probes,sudo_relay:$sudo_relay,db:$db,frame_pointers:$frame_pointers,non_root:$non_root,errors:$errors}'
