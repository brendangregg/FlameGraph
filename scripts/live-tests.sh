#!/usr/bin/env bash
# scripts/live-tests.sh
#
# Run the live lab suites (test/live/) against the Docker cluster labs, the
# way mtr runs its suites: repeatable, one line per test, a summary with
# durations, non-zero on any failure.
#
# Usage:
#   scripts/live-tests.sh [ic|galera|pxc|codership|proxysql|shell|writes|topology|ga|kill|remote|galera-systemd|remote-galera|remote-ic|remote-clusters|charset|clusterset|all] [--record]
#
# Brings up only the labs the chosen suites need (idempotent
# cluster-matrix.sh up, then check, remote-lab.sh up for remote,
# remote-cluster-lab.sh up for remote-galera/remote-ic/remote-clusters,
# galera-systemd-lab.sh up for galera-systemd, or clusterset-matrix.sh up
# for clusterset) and leaves them running for the next run.
# The ga selection brings up nothing: it checks scripts/ga-matrix.sh status
# and runs live_writes_ga (reviewed writes on every GA server) against the GA
# matrix servers that are already running, in its own lane with its own
# throwaway home (the profiles ga-matrix.sh profiles saves there). In all,
# the ga and clusterset lanes are included only when those labs are already up.
# For the standalone InnoDB ClusterSet lab (domain mfcs, clusters csa and
# csb, spare instance mf-cs-c1, Router on 34606/34607), use `clusterset` or
# scripts/clusterset-matrix.sh (up | status | shell '<js>' | down | reset).
# Different clusters run in parallel lanes; the scenarios on one cluster run
# in order. Every run writes an evidence record to
# local/live-evidence/<commit>.json (full commit SHA, a -dirty suffix when the
# checkout is dirty, "worktree" when it is not a git checkout; inside: commit,
# dirty flag, date, the run's wall time, lab server and MySQL Shell versions,
# each test with outcome and duration) for the release verification record.
# That evidence file is the only file a run writes under the repository: the
# lanes work against a throwaway shadow of CLUSTER_LAB, so the profiles smoke
# output lands in the run's tmp dir, not in local/cluster-matrix/state.
#
# --record saves the normalized JSON of the read-only Cluster, Replication and
# ProxySQL reports per server version under test/live/expected/ (volatile
# fields masked); a normal run compares against them when they exist
# (mtr's .result idea, for JSON). The check covers the selected labs that have
# recorded reports (ic, galera, proxysql); ga and pxc have none, and kill (which
# needs galera only for live_kill) skips it, so kill --record writes nothing
# under test/live/expected/.
#
# Labs and credentials come from CLUSTER_LAB (default local/cluster-matrix;
# credentials.env there stays 0600 and is never printed). The ga lane's
# servers and credentials come from the GA matrix in GA_LAB (default
# local/ga-matrix), with credentials from GA_CREDS_FILE (default
# $GA_LAB/credentials.env, also 0600 and never printed). The GA credentials
# variable is GA-only: cluster-matrix.sh reads CREDS_FILE too, so the ga
# lane hands its file to ga-matrix.sh as CREDS_FILE in the ga-matrix.sh
# environment only. Suites always use a throwaway HOME with
# MYFLAMES_SECRET_BACKEND=vault, never the real ~/.myflames. Requires
# MYFLAMES_LIVE_LABS=1 semantics: this script sets it for the suites it
# starts.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$REPO"

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

selection="all"
record=0
for arg in "$@"; do
  case "$arg" in
    ic|galera|galera-systemd|pxc|codership|proxysql|shell|writes|topology|ga|kill|remote|remote-galera|remote-ic|remote-clusters|charset|clusterset|all) selection="$arg" ;;
    --record) record=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

export CLUSTER_LAB="${CLUSTER_LAB:-$REPO/local/cluster-matrix}"
CREDS="$CLUSTER_LAB/credentials.env"
# The GA matrix lives in GA_LAB; its credentials file has its own variable
# so a value exported for the ga lane never reaches cluster-matrix.sh.
export GA_LAB="${GA_LAB:-$REPO/local/ga-matrix}"
export GA_CREDS_FILE="${GA_CREDS_FILE:-$GA_LAB/credentials.env}"
export REMOTE_LAB="${REMOTE_LAB:-$REPO/local/remote-lab}"
export REMOTE_CREDS_FILE="${REMOTE_CREDS_FILE:-$REMOTE_LAB/credentials.env}"
export REMOTE_CLUSTER_LAB="${REMOTE_CLUSTER_LAB:-$REPO/local/remote-cluster-lab}"
export REMOTE_CLUSTER_CREDS_FILE="${REMOTE_CLUSTER_CREDS_FILE:-$REMOTE_CLUSTER_LAB/credentials.env}"
export GALERA_SYSTEMD_LAB="${GALERA_SYSTEMD_LAB:-$REPO/local/galera-systemd-lab}"
export GALERA_SYSTEMD_CREDS_FILE="${GALERA_SYSTEMD_CREDS_FILE:-$GALERA_SYSTEMD_LAB/credentials.env}"
export CLUSTERSET_LAB="${CLUSTERSET_LAB:-$REPO/local/clusterset-matrix}"
CLUSTERSET_CREDS="$CLUSTERSET_LAB/credentials.env"
export MYFLAMES_LIVE_LABS=1

# The ClusterSet lab check for `clusterset` and optional inclusion in `all`.
clusterset_up() {
  [ -r "$CLUSTERSET_CREDS" ] || return 1
  docker ps --format '{{.Names}}' 2>/dev/null | grep -Fxq mf-cs-a1
}

# The GA matrix check for the ga lane: any live_writes_ga server running.
# Read-only: without the matrix credentials file it reports "not up" so
# ga-matrix.sh status never gets the chance to create a fresh one. The file
# goes to ga-matrix.sh as its own CREDS_FILE in its environment only.
ga_up() {
  [ -r "$GA_CREDS_FILE" ] || return 1
  CREDS_FILE="$GA_CREDS_FILE" bash scripts/ga-matrix.sh status 2>/dev/null | \
    awk '$3 == "running" && $1 ~ /^(mysql-5.7|mysql-8.0|mysql-8.4|mysql-9.7|mysql-26.7|percona-8.0|percona-8.4|villagesql-8.4|villagesql-percona-8.4|villagesql-9.7|mariadb-10.6|mariadb-10.11|mariadb-11.4|mariadb-11.8|mariadb-12.3|mariadb-13.0)$/ { found=1 } END { exit !found }'
}

# Labs and lanes per selection, with the labs each lane may rely on (the lane's
# profile smoke checks are restricted to them through MYFLAMES_LIVE_LABS_ONLY).
# The ic lane also carries the suites that share
# the InnoDB Cluster (MySQL Shell rejoin, Query editor through ProxySQL);
# the galera lane mutates only mf-galera-*, the pxc lane only mf-pxc-*. Lanes
# run in parallel, suites in a lane in order. The writes suite (reviewed writes
# on one member of each cluster) runs only after every lane is done, so it
# never runs while another suite changes the same cluster's membership. The
# ga lane (reviewed writes on the GA matrix servers) brings up nothing:
# ga-matrix.sh manages those servers, so `all` includes it only when the
# matrix is already up. The kill lane (Locks and Sessions Kill on the GA
# matrix servers and the galera/pxc nodes) runs last of all: it flips
# wsrep_on on one Galera node and holds locks on other servers, so it never
# overlaps another suite; its GA tests skip when the matrix is down.
labs=""
ic_lane=""
galera_lane=""
pxc_lane=""
codership_lane=""
writes_lane=""
ga_lane=""
kill_lane=""
remote_lane=""
remote_need=0
remote_cluster_labs=""
remote_cluster_lane=""
galera_systemd_lane=""
galera_systemd_need=0
clusterset_lane=""
clusterset_need=0
proxysql_lane=""
proxysql_labs=""
ic_labs=""
galera_labs=""
pxc_labs=""
codership_labs=""
writes_labs=""
kill_labs=""
case "$selection" in
  ic)       labs="ic";                  ic_lane="live_ic_group_routing live_topology_ic"; ic_labs="ic" ;;
  galera)   labs="galera";              galera_lane="live_galera live_galera_peers live_galera_recovery live_topology_galera live_recovery_quit"; galera_labs="galera" ;;
  galera-systemd) labs="";              galera_systemd_need=1; galera_systemd_lane="live_galera_systemd_recovery" ;;
  pxc)      labs="pxc";                 pxc_lane="live_pxc live_pxc_actions live_pxc_bootstrap live_pxc_peers live_topology_pxc"; pxc_labs="pxc" ;;
  codership) labs="codership";          codership_lane="live_codership"; codership_labs="codership" ;;
  proxysql) labs="ic galera proxysql";  ic_lane="live_editor_proxysql live_charset_guard"; ic_labs="ic proxysql" ;;
  shell)    labs="ic";                  ic_lane="live_shell"; ic_labs="ic" ;;
  writes)   labs="ic galera";           writes_lane="live_writes"; writes_labs="ic galera" ;;
  topology) labs="ic galera pxc proxysql"
            ic_lane="live_topology_ic"; ic_labs="ic"
            galera_lane="live_topology_galera"; galera_labs="galera"
            pxc_lane="live_topology_pxc"; pxc_labs="pxc" ;;
  ga)       labs="";                    ga_lane="live_writes_ga live_charset_guard live_slow_log_ga" ;;
  charset)  if [ -r "$CREDS" ]; then
              labs="ic galera proxysql"
              proxysql_lane="live_charset_guard"; proxysql_labs="ic galera proxysql"
            fi
            ga_lane="live_charset_guard" ;;
  kill)     labs="galera pxc";          kill_lane="live_kill"; kill_labs="galera pxc" ;;
  remote)          labs="";             remote_need=1; remote_lane="live_remote_service live_remote_service_actions" ;;
  remote-galera)   labs="";             remote_cluster_labs="galera"; remote_cluster_lane="live_remote_cluster_lab live_remote_cluster_actions" ;;
  remote-ic)       labs="";             remote_cluster_labs="ic"; remote_cluster_lane="live_remote_cluster_lab live_remote_cluster_actions" ;;
  remote-clusters) labs="";             remote_cluster_labs="galera ic"; remote_cluster_lane="live_remote_cluster_lab live_remote_cluster_actions" ;;
  clusterset) labs="";                    clusterset_need=1; clusterset_lane="live_clusterset_guideline" ;;
  all)        labs="ic galera pxc proxysql"
              ic_lane="live_ic_group_routing live_topology_ic live_shell"
              ic_labs="ic proxysql"
              # ProxySQL fronts Galera: its health gate needs the Galera nodes the
              # galera lane crashes and recovers, so it runs after that lane (B1).
              proxysql_lane="live_editor_proxysql live_charset_guard"; proxysql_labs="ic galera proxysql"
              galera_lane="live_galera live_galera_peers live_galera_recovery live_topology_galera live_recovery_quit"; galera_labs="galera"
              pxc_lane="live_pxc live_pxc_actions live_pxc_bootstrap live_pxc_peers live_topology_pxc"; pxc_labs="pxc"
              writes_lane="live_writes"; writes_labs="ic galera"
              kill_lane="live_kill"; kill_labs="galera pxc"
              remote_need=1; remote_lane="live_remote_service live_remote_service_actions"
              ga_up && ga_lane="live_writes_ga live_charset_guard"
              clusterset_up && clusterset_lane="live_clusterset_guideline" ;;
esac

[ -z "$labs" ] || [ -r "$CREDS" ] || { echo "no lab credentials at $CREDS (set CLUSTER_LAB)"; exit 2; }
if [ -n "$ga_lane" ] && ! ga_up; then
  echo "note: ga-matrix.sh status shows no GA server running; live_writes_ga will skip every server" >&2
fi

started=$(python3 -c 'import time; print(time.time())')

# Bring up only the labs the chosen suites need; labs already healthy stay
# untouched, so a second run never restarts them. The ga selection has no
# cluster labs, so nothing is brought up or checked.
need_up=""
for lab in $labs; do
  bash scripts/cluster-matrix.sh check "$lab" > /dev/null 2>&1 || need_up="$need_up $lab"
done
for lab in $need_up; do
  bash scripts/cluster-matrix.sh up "$lab"
done
if [ -n "$labs" ]; then
  bash scripts/cluster-matrix.sh check $labs
fi
if [ "$remote_need" = 1 ]; then
  bash scripts/remote-lab.sh check > /dev/null 2>&1 || bash scripts/remote-lab.sh up
  bash scripts/remote-lab.sh check
fi
if [ -n "$remote_cluster_labs" ]; then
  for rlab in $remote_cluster_labs; do
    bash scripts/remote-cluster-lab.sh check "$rlab" > /dev/null 2>&1 || bash scripts/remote-cluster-lab.sh up "$rlab"
    bash scripts/remote-cluster-lab.sh check "$rlab"
  done
fi
if [ "$galera_systemd_need" = 1 ]; then
  bash scripts/galera-systemd-lab.sh check > /dev/null 2>&1 || bash scripts/galera-systemd-lab.sh up
  bash scripts/galera-systemd-lab.sh check
fi
if [ "$clusterset_need" = 1 ]; then
  clusterset_up || bash scripts/clusterset-matrix.sh up
fi

tmp=$(mktemp -d)
trap 'rm -r "$tmp" 2>/dev/null || true' EXIT

# The evidence record is the only file a run writes under the repository.
# cluster-matrix.sh profiles smokes each saved connection into
# $CLUSTER_LAB/state/smoke, so each lane and the evidence env read work against
# its own shadow lab dir in the throwaway tmp: a symlink to the real
# credentials, symlinks to the real lab's recorded up-option markers (the
# state/*.ssh, *.sshexec, *.arbitrator, *.segments and *.version files
# cluster-matrix.sh reads; only their existence and the version text are read)
# and a symlink to the real lab home's ssh directory (the lab key profiles
# copies into each throwaway home, so the shadow saves the SSH and exec
# connections with a key the sidecars authorize). No credentials value is
# copied; the labs themselves live in docker, so check and the suites read the
# same servers through the shadow. Per-lane shadows keep one lane's smoke
# results from being rewritten by another lane running profiles at the same
# time. The ga selection has no cluster lab, so no shadow.
shadow="$tmp/cluster-lab"
shadow_dir() {  # DIR: a shadow lab dir with the credentials, option markers and lab key symlinks
  local dir="$1" real f
  real="$(dirname "$CREDS")"
  mkdir -p "$dir/state" "$dir/home"
  ln -s "$CREDS" "$dir/credentials.env"
  for f in "$real"/state/*.ssh "$real"/state/*.sshexec "$real"/state/*.arbitrator \
           "$real"/state/*.segments "$real"/state/*.version; do
    [ -e "$f" ] || continue
    ln -s "$f" "$dir/state/$(basename "$f")"
  done
  [ ! -d "$real/home/ssh" ] || ln -s "$real/home/ssh" "$dir/home/ssh"
}
make_shadow() {  # NAME: a shadow lab dir for one lane
  shadow_dir "$tmp/cluster-lab-$1"
}
if [ -n "$labs" ]; then
  shadow_dir "$shadow"
  export CLUSTER_LAB="$shadow"
fi

run_lane() {  # NAME LABS MODULES...
  local name="$1" lane_labs="$2"; shift 2
  local lane_rc=0
  [ -z "$lane_labs" ] || make_shadow "$name"
  (
    # The lane gets its own shadow state dir and the labs it may rely on, so a
    # sick lab outside the selection never fails this lane's profile smoke.
    if [ -n "$lane_labs" ]; then
      export CLUSTER_LAB="$tmp/cluster-lab-$name" MYFLAMES_LIVE_LABS_ONLY="$lane_labs"
    fi
    if [ "$name" = ga ]; then
      export MYFLAMES_LIVE_CHARSET_SCOPE="ga"
    elif [ "$name" = proxysql ] || [ "$selection" = proxysql ]; then
      export MYFLAMES_LIVE_CHARSET_SCOPE="proxysql"
    fi
    MYFLAMES_LIVE_HOME="$tmp/home-$name" \
      python3 test/live/_runner.py --json-out "$tmp/$name.json" "$@"
  ) > "$tmp/$name.log" 2>&1 || lane_rc=$?
  echo "$lane_rc" > "$tmp/$name.rc"
}

pids=""
[ -n "$ic_lane" ]     && { run_lane ic "$ic_labs" $ic_lane &         pids="$pids $!"; }
[ -n "$galera_lane" ] && { run_lane galera "$galera_labs" $galera_lane & pids="$pids $!"; }
# The pxc lane touches only mf-pxc-*, so it runs in parallel with the others.
[ -n "$pxc_lane" ]    && { run_lane pxc "$pxc_labs" $pxc_lane &       pids="$pids $!"; }
[ -n "$codership_lane" ] && { run_lane codership "$codership_labs" $codership_lane & pids="$pids $!"; }
# The ga lane writes only to GA matrix servers, which no cluster suite
# touches, so it can run in parallel with the cluster lanes.
[ -n "$ga_lane" ]     && { run_lane ga "" $ga_lane &                  pids="$pids $!"; }
# The remote lane talks only to mf-remote-mysql80 and mf-remote-mariadb1011.
[ -n "$remote_lane" ] && { run_lane remote "" $remote_lane &          pids="$pids $!"; }
# The remote_cluster lane talks only to mf-rgal-1..3 and/or mf-ric-1..3.
[ -n "$remote_cluster_lane" ] && { MYFLAMES_REMOTE_CLUSTER_ONLY="$remote_cluster_labs" run_lane remote_cluster "" $remote_cluster_lane & pids="$pids $!"; }
# The galera-systemd lane talks only to mf-galera-sd-1..3.
[ -n "$galera_systemd_lane" ] && { run_lane galera_systemd "" $galera_systemd_lane & pids="$pids $!"; }
# The clusterset lane talks only to mf-cs-* containers on mf-cs-net.
[ -n "$clusterset_lane" ] && { run_lane clusterset "" $clusterset_lane & pids="$pids $!"; }
rc=0
for pid in $pids; do wait "$pid" || rc=1; done

# The ProxySQL editor suite needs every Galera and InnoDB Cluster node back,
# so it starts once the membership-changing lanes are done.
[ -n "$proxysql_lane" ] && run_lane proxysql "$proxysql_labs" $proxysql_lane

# Writes to one member of each cluster run only once the membership-changing
# suites on both clusters are done.
[ -n "$writes_lane" ] && run_lane writes "$writes_labs" $writes_lane

# The kill lane runs last of all: its galera test flips wsrep_on on one node
# and its lock-wait tests hold locks, so it never overlaps another suite.
[ -n "$kill_lane" ] && run_lane kill "$kill_labs" $kill_lane

for lane in ic galera pxc codership proxysql writes kill ga remote remote_cluster galera_systemd clusterset; do
  [ -f "$tmp/$lane.log" ] || continue
  grep -E '^(PASS|FAIL|ERROR|SKIP) ' "$tmp/$lane.log" || true
  [ "$(cat "$tmp/$lane.rc" 2>/dev/null || echo 1)" = "0" ] || {
    rc=1
    echo "--- lane $lane output ---"
    cat "$tmp/$lane.log"
  }
done

# The recorded read-only reports (mtr's .result idea). Record after the lanes
# so the clusters are back at rest; compare likewise, once both lanes are done.
# Only ic, galera and proxysql have recorded reports. A selection without any
# of them (ga, pxc) never runs this lane: the recorded reports need those labs
# (an empty record list would record the defaults). The kill selection brings
# up galera only as a dependency of live_kill, so it never runs this lane
# either (kill --record writes nothing under test/live/expected/). The lane
# gets its own shadow state dir and only compares the reports of the selected
# labs (MYFLAMES_LIVE_LABS_ONLY): a run that selected galera alone never
# checks the ic or proxysql reports.
record_labs=""
if [ "$selection" != kill ]; then
  for lab in $labs; do
    case "$lab" in ic|galera|proxysql) record_labs="$record_labs $lab" ;; esac
  done
fi
record_labs="${record_labs# }"
if [ -n "$record_labs" ]; then
  make_shadow expected
  if [ "$record" = 1 ]; then
    CLUSTER_LAB="$tmp/cluster-lab-expected" MYFLAMES_LIVE_LABS_ONLY="$record_labs" \
      MYFLAMES_LIVE_HOME="$tmp/home-expected" \
      python3 test/live/_expected.py record $record_labs || rc=1
  elif ls test/live/expected/*.json > /dev/null 2>&1; then
    CLUSTER_LAB="$tmp/cluster-lab-expected" MYFLAMES_LIVE_LABS_ONLY="$record_labs" \
      MYFLAMES_LIVE_HOME="$tmp/home-expected" \
      python3 test/live/_runner.py --json-out "$tmp/expected.json" \
      live_expected > "$tmp/expected.log" 2>&1 || rc=1
    grep -E '^(PASS|FAIL|ERROR|SKIP) ' "$tmp/expected.log" || true
    [ -f "$tmp/expected.log" ] && [ "$rc" != 0 ] && { echo "--- expected output ---"; cat "$tmp/expected.log"; }
  fi
fi

# Evidence record for the release verification.
mkdir -p local/live-evidence
if [ -n "$labs" ]; then
  bash scripts/cluster-matrix.sh env --home "$tmp/home-env" > "$tmp/env.json" 2>/dev/null || echo '{}' > "$tmp/env.json"
else
  echo '{}' > "$tmp/env.json"
fi
shell_version=""
case " $labs " in *" ic "*)
  if docker image inspect myflames-lab-runner:8.4 > /dev/null 2>&1; then
    shell_version=$(docker run --rm myflames-lab-runner:8.4 mysqlsh --version 2>/dev/null | head -1 || true)
  fi ;;
esac
EVIDENCE_TMP="$tmp" SHELL_VERSION="$shell_version" STARTED="$started" python3 - <<'PY'
import datetime
import glob
import json
import os
import subprocess
import time

tmp = os.environ["EVIDENCE_TMP"]
repo = os.getcwd()
try:
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True, cwd=repo).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain"], capture_output=True,
                                text=True, check=True, cwd=repo).stdout.strip())
except (subprocess.CalledProcessError, OSError):
    commit, dirty = "worktree", True
name = commit if commit == "worktree" else commit + ("-dirty" if dirty else "")
with open(os.path.join(tmp, "env.json"), encoding="utf-8") as handle:
    try:
        env = json.load(handle)
    except ValueError:
        env = {}
labs = {}
for cluster, data in (env.get("clusters") or {}).items():
    labs[cluster] = [{"node": n.get("name"), "version": n.get("version")}
                     for n in data.get("nodes") or ()]
if env.get("proxysql"):
    labs["proxysql"] = {"version": env["proxysql"].get("version")}
if os.environ.get("SHELL_VERSION"):
    labs["mysql_shell"] = {"version": os.environ["SHELL_VERSION"]}
tests = []
for path in sorted(glob.glob(os.path.join(tmp, "*.json"))):
    if os.path.basename(path) == "env.json":
        continue
    try:
        with open(path, encoding="utf-8") as handle:
            summary = json.load(handle)
    except ValueError:
        continue
    for module, data in sorted((summary.get("modules") or {}).items()):
        for test in data.get("tests") or []:
            tests.append({"module": module, "id": test.get("id"),
                          "outcome": test.get("outcome"), "seconds": test.get("seconds")})
started = float(os.environ.get("STARTED") or 0)
record = {"commit": commit, "dirty": dirty,
          "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "wall_seconds": round(time.time() - started, 1) if started else None,
          "labs": labs, "tests": tests}
target = os.path.join(repo, "local", "live-evidence", "%s.json" % name)
temporary = target + ".part"
with open(temporary, "w", encoding="utf-8") as handle:
    json.dump(record, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.replace(temporary, target)
print("evidence: %s" % os.path.relpath(target, repo))
PY

ended=$(python3 -c 'import time; print(time.time())')
python3 - "$started" "$ended" "$rc" <<'PY'
import sys
started, ended, rc = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
print("live-tests: %s in %.1fs" % ("FAILED" if rc else "OK", ended - started))
PY
exit "$rc"
