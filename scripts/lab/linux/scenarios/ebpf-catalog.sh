#!/usr/bin/env bash
# scripts/lab/linux/scenarios/ebpf-catalog.sh
#
# Run every pre-rendered catalog program (myflames/ebpf_catalog.py) on this DB guest while sysbench loads the server,
# exactly as the product runs a recording: as user ops, `timeout -s INT -k KB (N+KB) sudo -n -- bpftrace -f json -`,
# program on stdin, stdout and stderr merged.
#
# Input: $EBPF_CATALOG_DIR (default ~/ebpf-catalog) holding, per entry ID: ID.bt (the program), ID.budget (kill budget
# seconds), ID.seconds (recording seconds) and ID.argv (the exact `sudo -n -- ...` argv of this bpftrace version, one token
# per line, from galera_host.trace_argv: bpftrace older than 0.20 runs behind /usr/bin/env with its BPFTRACE_* assignments),
# plus pid (the server PID read on this guest). The Mac driver
# (local/ebpf-1218/lab/run_catalog.py) renders and pushes them.
# Output: ID.out (merged output) and ID.meta.json (entry, exit code, elapsed seconds) in $EBPF_CATALOG_DIR/out, and one
# JSON summary on stdout. Progress goes to stderr; no password is ever printed.
set -uo pipefail

log() { printf '[ebpf-catalog] %s\n' "$*" >&2; }

DIR="${EBPF_CATALOG_DIR:-$HOME/ebpf-catalog}"
OUT="$DIR/out"
[[ -d "$DIR" && -f "$DIR/pid" ]] || { log "no programs in $DIR"; exit 2; }
for required in timeout python3 sysbench; do
  command -v "$required" >/dev/null 2>&1 || { log "required command missing: $required"; exit 2; }
done
DB_CLI="$(command -v mysql 2>/dev/null || command -v mariadb 2>/dev/null || true)"
[[ -n "$DB_CLI" ]] || { log 'no mysql or mariadb client'; exit 2; }
mkdir -p "$OUT"; rm -f "$OUT"/*

WORK="$(umask 077; mktemp -d)"
OPTION_FILE="$WORK/root.cnf"
SB_CONFIG="$WORK/sb.cnf"
SB_USER=lab_cat_sb
SB_DB=lab_cat
SB_PID=""
CHURN_PID=""
SB_PASSWORD=""

python3 - "$HOME/.lab-secrets/root.pw" "$OPTION_FILE" <<'PY' || { log 'cannot build the root option file'; exit 2; }
import os, stat, sys
src, dest = sys.argv[1:]
if stat.S_IMODE(os.stat(src).st_mode) != 0o600:
    raise SystemExit("root password file is not mode 0600")
password = open(src, encoding="utf-8").readline().rstrip("\r\n")
if not password:
    raise SystemExit("root password file is empty")
escaped = password.replace("\\", "\\\\").replace('"', '\\"')
fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write('[client]\nuser=root\npassword="%s"\n' % escaped)
PY
DBROOT=("$DB_CLI" "--defaults-extra-file=$OPTION_FILE" --batch --skip-column-names)

cleanup() {
  [[ -n "$SB_PID" ]] && kill "$SB_PID" >/dev/null 2>&1
  [[ -n "$CHURN_PID" ]] && kill "$CHURN_PID" >/dev/null 2>&1
  wait >/dev/null 2>&1
  "${DBROOT[@]}" -e "DROP DATABASE IF EXISTS $SB_DB; DROP USER IF EXISTS '$SB_USER'@'localhost'; DROP USER IF EXISTS '$SB_USER'@'127.0.0.1';" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

SERVER_VERSION="$("${DBROOT[@]}" -e 'SELECT VERSION()' 2>/dev/null || true)"
[[ -n "$SERVER_VERSION" ]] || { log 'root login failed'; exit 2; }
PORT="$("${DBROOT[@]}" -e 'SELECT @@port' 2>/dev/null)"
PID="$(cat "$DIR/pid")"
BPF_VERSION="$(bpftrace --version 2>/dev/null | awk '{print $2}')"
KERNEL="$(uname -r)"
log "server $SERVER_VERSION pid $PID port $PORT bpftrace $BPF_VERSION kernel $KERNEL"

SB_PASSWORD="$(python3 -c 'import secrets,string
rest="".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(20))
print("Aa1-"+rest)')"
printf 'mysql-password=%s\n' "$SB_PASSWORD" > "$SB_CONFIG"
"${DBROOT[@]}" -e "DROP DATABASE IF EXISTS $SB_DB; CREATE DATABASE $SB_DB;
DROP USER IF EXISTS '$SB_USER'@'localhost'; DROP USER IF EXISTS '$SB_USER'@'127.0.0.1';
CREATE USER '$SB_USER'@'localhost' IDENTIFIED BY '$SB_PASSWORD'; CREATE USER '$SB_USER'@'127.0.0.1' IDENTIFIED BY '$SB_PASSWORD';
GRANT ALL ON $SB_DB.* TO '$SB_USER'@'localhost'; GRANT ALL ON $SB_DB.* TO '$SB_USER'@'127.0.0.1';" >/dev/null 2>&1 \
  || { log 'could not create the sysbench user'; exit 2; }
SB=(sysbench "--config-file=$SB_CONFIG" --mysql-host=127.0.0.1 "--mysql-port=$PORT" "--mysql-user=$SB_USER" "--mysql-db=$SB_DB" --tables=1 --table-size=10000)
timeout 120 "${SB[@]}" oltp_read_write prepare >"$WORK/prepare.log" 2>&1 || { log "sysbench prepare failed: $(tail -3 "$WORK/prepare.log")"; exit 2; }

TOTAL=0
for f in "$DIR"/*.budget; do
  id="$(basename "$f" .budget)"
  TOTAL=$((TOTAL + $(cat "$DIR/$id.seconds") + $(cat "$f") + 5))
done
log "sysbench oltp_read_write, 4 threads, for up to ${TOTAL}s"
# Connection churn on the TCP port, so the TCP recordings have sessions to show.
( while :; do "$DB_CLI" --protocol=tcp -h127.0.0.1 "-P$PORT" "-u$SB_USER" "-p$SB_PASSWORD" -e 'SELECT 1' >/dev/null 2>&1; sleep 0.3; done ) &
CHURN_PID=$!
( while :; do timeout 300 "${SB[@]}" --time=240 --threads=4 oltp_read_write run >"$WORK/run.log" 2>&1; done ) &
SB_PID=$!
sleep 3

for f in "$DIR"/*.bt; do
  id="$(basename "$f" .bt)"
  secs="$(cat "$DIR/$id.seconds")"
  budget="$(cat "$DIR/$id.budget")"
  log "$id: ${secs}s, kill budget ${budget}s"
  if [[ -f "$DIR/$id.argv" ]]; then
    mapfile -t TRACE_ARGV < "$DIR/$id.argv"
  else
    TRACE_ARGV=(sudo -n -- "$(readlink -f "$(command -v bpftrace)")" -f json -)
  fi
  start="$(date +%s)"
  sudo -n -u ops -- timeout -s INT -k "$budget" "$((secs + budget))" "${TRACE_ARGV[@]}" < "$f" >"$OUT/$id.out" 2>&1
  rc=$?
  elapsed=$(( $(date +%s) - start ))
  log "$id: exit $rc after ${elapsed}s, $(wc -c <"$OUT/$id.out") bytes"
  python3 - "$id" "$rc" "$elapsed" "$secs" "$budget" "$KERNEL" "$SERVER_VERSION" "$BPF_VERSION" "$PID" "${TRACE_ARGV[*]}" >"$OUT/$id.meta.json" <<'PY'
import json, sys
i, rc, el, secs, budget, kernel, server, bpf, pid, argv = sys.argv[1:]
print(json.dumps({"entry": i, "exit_code": int(rc), "seconds": int(el), "requested_seconds": int(secs),
                  "kill_budget_s": int(budget), "kernel": kernel, "server_version": server,
                  "bpftrace_version": bpf, "pid": int(pid), "argv": argv}, indent=2))
PY
done

python3 - "$OUT" "$KERNEL" "$SERVER_VERSION" "$BPF_VERSION" <<'PY'
import glob, json, os, sys
out, kernel, server, bpf = sys.argv[1:]
runs = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(out, "*.meta.json")))]
print(json.dumps({"kernel": kernel, "server_version": server, "bpftrace_version": bpf, "runs": runs}, indent=2))
PY
exit 0
