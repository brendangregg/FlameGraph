# DuckDB engine lab

Local Docker lab for the DuckDB storage engine in MariaDB (`ha_duckdb` plugin) and AliSQL (`ENGINE=DuckDB`). Apple Silicon (aarch64) images. Credentials are lab-only: user `root` and a random password that `lab.sh` makes on first use in `local/duckdb-lab/creds` (mode 600; set `DUCK_LAB_PASSWORD` before `up` to choose one). Ports bind to 127.0.0.1.

| Container | Server | Port | Role |
| --- | --- | --- | --- |
| duck-mdb118 | MariaDB 11.8.10 + mariadb-plugin-duckdb | 3418 | DuckDB plugin loaded by the shipped `duckdb.cnf` |
| duck-mdb114 | MariaDB 11.4.14 + mariadb-plugin-duckdb | 3411 | same |
| duck-ali-primary | AliSQL 8.0.44-3 | 3444 | InnoDB default, binlog ROW, GTID on, `duckdb_mode=ON` |
| duck-ali-replica | AliSQL 8.0.44-3 | 3445 | DuckDB replica (HTAP), replicates from the primary on `duck-lab-net` |

```
./lab.sh up       # build images (AliSQL tarball cached in local/duckdb-lab/cache), start, wire replication
./lab.sh seed     # schema duck_lab on each server (the AliSQL replica gets it by replication)
./lab.sh record   # raw outputs into test/fixtures/duckdb/<server>-<version>/ (record.py)
./lab.sh status
./lab.sh down     # removes the four containers, the two AliSQL volumes and the network (images stay)
```

Images: `Dockerfile.mariadb` (official `mariadb:<tag>` plus the plugin package of the same server version, no repo setup needed); `Dockerfile.alisql` (Amazon Linux 2 base because the release binary links OpenSSL 1.0 and ncurses 5, plus the release tarball). Configs: `alisql-primary.cnf`, `alisql-replica.cnf` (per `wiki/duckdb/how-to-setup-duckdb-node-en.md`).

Seed: `customers` (5k) and `orders` (50k) InnoDB; `events` (200k) DuckDB; `sales_fact` (50k) InnoDB converted with `ALTER TABLE ... ENGINE=DuckDB`; `no_pk_events` (no primary key) and `gen_col` (generated column) show the conversion failures. On AliSQL, `no_pk_events` is created with `sql_log_bin=0`, because creating a primary-key-less table on the primary stops the DuckDB replica (`duckdb_require_primary_key=ON`, `force_innodb_to_duckdb=ON`).
