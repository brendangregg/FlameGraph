#!/usr/bin/env bash
# DuckDB engine lab: MariaDB 11.8 / 11.4 (ha_duckdb plugin) and AliSQL 8.0.44-3 (primary + DuckDB replica).
# Usage: lab.sh up | down | seed | record | status
# Lab-only credentials: a random password made on first use and kept in
# local/duckdb-lab/creds (mode 600; DUCK_LAB_PASSWORD overrides it). Ports bind to 127.0.0.1.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
WORK="${DUCK_LAB_WORK:-$ROOT/local/duckdb-lab}"
CREDS_FILE="$WORK/creds"
load_password() {
  if [ -n "${DUCK_LAB_PASSWORD:-}" ]; then PW="$DUCK_LAB_PASSWORD"; return; fi
  if [ ! -f "$CREDS_FILE" ]; then
    mkdir -p "$WORK"; chmod 700 "$WORK"
    (umask 077; printf '%s\n' "$(openssl rand -hex 12)" > "$CREDS_FILE")
  fi
  PW="$(head -1 "$CREDS_FILE")"
}
load_password
NET=duck-lab-net
ALI_TAG=8.0.44-3
ALI_TAR_NAME="alisql-8.0.44-3-linux-glibc2.17-aarch64.tar.xz"
NODES="duck-mdb118:3418:mariadb duck-mdb114:3411:mariadb duck-ali-primary:3444:alisql duck-ali-replica:3445:alisql"

log() { echo "[lab] $*" >&2; }
cli_of() { if [[ "$1" == duck-ali-* ]]; then echo mysql; else echo mariadb; fi; }

q() { # q <container> <client args...>
  local c="$1"; shift
  MYSQL_PWD="$PW" docker exec -i -e MYSQL_PWD "$c" "$(cli_of "$c")" -uroot --batch --raw --default-character-set=utf8mb4 "$@" 2>&1 | grep -v 'Using a password on the command line' || true
}
qs() { # qs <container> [db]: SQL on stdin, keeps going after errors
  local c="$1" db="${2:-}"
  MYSQL_PWD="$PW" docker exec -i -e MYSQL_PWD "$c" "$(cli_of "$c")" -uroot --batch --raw --default-character-set=utf8mb4 --force $db 2>&1 | grep -v 'Using a password on the command line' || true
}

wait_ready() {
  local c="$1"
  for i in $(seq 1 90); do
    MYSQL_PWD="$PW" docker exec -e MYSQL_PWD "$c" "$(cli_of "$c")" -uroot -e 'select 1' >/dev/null 2>&1 && return 0; sleep 2
  done
  log "$c did not become ready"; return 1
}

up_one() { local name="$1"; shift
  if docker ps -a --format '{{.Names}}' | grep -qx "$name"; then docker start "$name" >/dev/null; else docker run -d "$@" >/dev/null; fi; }

cmd_up() {
  mkdir -p "$WORK/cache" "$WORK/ali-ctx"
  docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
  docker image inspect myflames-duck-mdb:11.8 >/dev/null 2>&1 || docker build -q -t myflames-duck-mdb:11.8 -f "$HERE/Dockerfile.mariadb" --build-arg MARIADB_TAG=11.8 "$HERE"
  docker image inspect myflames-duck-mdb:11.4 >/dev/null 2>&1 || docker build -q -t myflames-duck-mdb:11.4 -f "$HERE/Dockerfile.mariadb" --build-arg MARIADB_TAG=11.4 "$HERE"
  if ! docker image inspect myflames-duck-ali:$ALI_TAG >/dev/null 2>&1; then
    [ -f "$WORK/cache/$ALI_TAR_NAME" ] || gh release download AliSQL-8.0.44-3 -R alibaba/AliSQL -p '*aarch64*' -D "$WORK/cache"
    cp -c "$WORK/cache/$ALI_TAR_NAME" "$WORK/ali-ctx/alisql.tar.xz" 2>/dev/null || cp "$WORK/cache/$ALI_TAR_NAME" "$WORK/ali-ctx/alisql.tar.xz"
    cp "$HERE/alisql-entrypoint.sh" "$WORK/ali-ctx/"
    docker build -t myflames-duck-ali:$ALI_TAG -f "$HERE/Dockerfile.alisql" "$WORK/ali-ctx"
  fi
  up_one duck-mdb118 --name duck-mdb118 --network $NET -p 127.0.0.1:3418:3306 -e MARIADB_ROOT_PASSWORD="$PW" myflames-duck-mdb:11.8
  up_one duck-mdb114 --name duck-mdb114 --network $NET -p 127.0.0.1:3411:3306 -e MARIADB_ROOT_PASSWORD="$PW" myflames-duck-mdb:11.4
  up_one duck-ali-primary --name duck-ali-primary --network $NET -p 127.0.0.1:3444:3306 -e ALISQL_ROOT_PASSWORD="$PW" \
    -v duck-ali-primary-data:/var/lib/mysql -v "$HERE/alisql-primary.cnf:/etc/alisql/alisql.cnf:ro" myflames-duck-ali:$ALI_TAG
  up_one duck-ali-replica --name duck-ali-replica --network $NET -p 127.0.0.1:3445:3306 -e ALISQL_ROOT_PASSWORD="$PW" \
    -v duck-ali-replica-data:/var/lib/mysql -v "$HERE/alisql-replica.cnf:/etc/alisql/alisql.cnf:ro" myflames-duck-ali:$ALI_TAG
  for n in $NODES; do wait_ready "${n%%:*}"; done
  if ! q duck-ali-replica -e 'SHOW REPLICA STATUS\G' | grep -q Source_Host; then
    q duck-ali-replica -e "CHANGE REPLICATION SOURCE TO SOURCE_HOST='duck-ali-primary', SOURCE_PORT=3306, SOURCE_USER='repl', SOURCE_PASSWORD='$PW', SOURCE_AUTO_POSITION=1, GET_SOURCE_PUBLIC_KEY=1; START REPLICA;"
  fi
  log "up: mdb118 :3418, mdb114 :3411, ali primary :3444, ali replica :3445 (user root; password in $CREDS_FILE)"
}

cmd_down() {
  for n in $NODES; do docker rm -f "${n%%:*}" >/dev/null 2>&1 || true; done
  docker volume rm duck-ali-primary-data duck-ali-replica-data >/dev/null 2>&1 || true
  docker network rm $NET >/dev/null 2>&1 || true
  log "down: containers, volumes and network removed (images kept)"
}

cmd_status() {
  for n in $NODES; do
    c="${n%%:*}"; printf '%-18s ' "$c"
    docker ps --format '{{.Names}} {{.Status}}' | grep "^$c " | cut -d' ' -f2- || echo "not running"
  done
  q duck-ali-replica -e 'SHOW REPLICA STATUS\G' | grep -E 'Replica_(IO|SQL)_Running:|Last_(IO|SQL)_Error:|Seconds_Behind' || true
}

SCHEMA_SQL="
DROP DATABASE IF EXISTS duck_lab; CREATE DATABASE duck_lab CHARACTER SET utf8mb4; USE duck_lab;
CREATE TABLE customers (id INT PRIMARY KEY, name VARCHAR(60), country CHAR(2)) ENGINE=InnoDB;
CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT, amount DECIMAL(12,2), created_at DATETIME, KEY(customer_id)) ENGINE=InnoDB;
CREATE TABLE events (id INT PRIMARY KEY, customer_id INT, kind VARCHAR(16), ts DATETIME, value DOUBLE) ENGINE=@DUCK@;
CREATE TABLE sales_fact (id INT PRIMARY KEY, customer_id INT, product INT, qty INT, price DECIMAL(10,2), sold_at DATETIME) ENGINE=InnoDB;
"
ROWS_SQL="
INSERT INTO customers SELECT n, CONCAT('customer-', n), ELT(1 + n % 5, 'US','BR','DE','JP','FR') FROM (@NUMS 5000 ) x;
INSERT INTO orders SELECT n, 1 + (n * 7) % 5000, ROUND(5 + (n * 13) % 49500 / 100, 2), '2026-01-01 00:00:00' + INTERVAL (n % 100000) MINUTE FROM (@NUMS 50000 ) x;
INSERT INTO events SELECT n, 1 + (n * 11) % 5000, ELT(1 + n % 4, 'view','click','buy','refund'), '2026-02-01 00:00:00' + INTERVAL (n % 200000) SECOND, (n % 1000) / 10 FROM (@NUMS 200000 ) x;
INSERT INTO sales_fact SELECT n, 1 + (n * 3) % 5000, 1 + n % 200, 1 + n % 7, ROUND(1 + (n % 9999) / 100, 2), '2026-03-01 00:00:00' + INTERVAL (n % 50000) MINUTE FROM (@NUMS 50000 ) x;
"
CONVERT_SQL="ALTER TABLE sales_fact ENGINE=DuckDB;"
# Tables that cannot convert. On AliSQL they are created with sql_log_bin=0: a CREATE TABLE of a table
# without a primary key stops the DuckDB replica (duckdb_require_primary_key=ON, force_innodb_to_duckdb=ON).
TAIL_SQL="
CREATE TABLE no_pk_events (a INT, b INT) ENGINE=InnoDB;
ALTER TABLE no_pk_events ENGINE=DuckDB;
CREATE TABLE gen_col (id INT PRIMARY KEY, a INT, b INT AS (a * 2) VIRTUAL) ENGINE=InnoDB;
ALTER TABLE gen_col ENGINE=DuckDB;
"

numsrc() { # numsrc <style> <max>
  if [ "$1" = seq ]; then echo "SELECT seq AS n FROM seq_1_to_$2"
  else echo "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < $2) SELECT n FROM r"; fi
}
rows_for() { # rows_for <style>
  local style="$1" out="$ROWS_SQL" m
  for m in 5000 50000 200000; do out="${out//@NUMS $m /$(numsrc "$style" $m)}"; done
  echo "$out"
}

cmd_seed() {
  local c
  for c in duck-mdb118 duck-mdb114; do
    log "seed $c"
    { echo "${SCHEMA_SQL//@DUCK@/DuckDB}"; rows_for seq; echo "$CONVERT_SQL"; echo "$TAIL_SQL"; } | qs $c > "$WORK/seed-$c.log"
    grep -i error "$WORK/seed-$c.log" || true
  done
  log "seed duck-ali-primary (InnoDB source of truth; events and sales_fact converted)"
  {
    echo "SET GLOBAL force_innodb_to_duckdb=OFF; SET SESSION cte_max_recursion_depth=300000;"
    echo "${SCHEMA_SQL//@DUCK@/InnoDB}"; rows_for cte
    echo "ALTER TABLE events ENGINE=DuckDB;"; echo "$CONVERT_SQL"; echo "SET sql_log_bin=0;"; echo "$TAIL_SQL"; echo "SET sql_log_bin=1;"
    echo "SET GLOBAL force_innodb_to_duckdb=ON;"
  } | qs duck-ali-primary > "$WORK/seed-ali-primary.log"
  grep -i error "$WORK/seed-ali-primary.log" || true
  log "waiting for the replica to catch up"
  local n=""
  for i in $(seq 1 60); do
    n=$(q duck-ali-replica -N -e "select count(*) from duck_lab.events" | tail -1)
    [ "$n" = "200000" ] && break; sleep 5
  done
  log "replica events rows: ${n:-?}"
}

cmd_record() { python3 -I "$HERE/record.py"; }

case "${1:-}" in
  up) cmd_up;; down) cmd_down;; seed) cmd_seed;; record) cmd_record;; status) cmd_status;;
  *) echo "usage: $0 up|down|seed|record|status" >&2; exit 2;;
esac
