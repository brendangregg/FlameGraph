#!/usr/bin/env python3
"""Record raw server output for the DuckDB engine lab into test/fixtures/duckdb/<server>-<version>/.

Python 3.7+, stdlib only. Talks to the lab containers through `docker exec` and the server's own
client (`mariadb` / `mysql`) with --batch --raw, so files hold what the server returned.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))


def _lab_password():
    """DUCK_LAB_PASSWORD, else the password lab.sh made in local/duckdb-lab/creds."""
    if os.environ.get("DUCK_LAB_PASSWORD"):
        return os.environ["DUCK_LAB_PASSWORD"]
    work = os.environ.get("DUCK_LAB_WORK") or os.path.join(ROOT, "local", "duckdb-lab")
    with open(os.path.join(work, "creds")) as handle:
        return handle.readline().strip()


PW = _lab_password()
FIX = os.path.join(ROOT, "test", "fixtures", "duckdb")

Q1 = "SELECT kind, COUNT(*) AS n, AVG(value) AS avg_value FROM events GROUP BY kind"
Q2 = ("SELECT c.country, COUNT(*) AS n, SUM(e.value) AS total FROM events e "
      "JOIN customers c ON c.id = e.customer_id GROUP BY c.country")
Q2B = ("SELECT s.product, COUNT(*) AS n, SUM(e.value) AS total FROM events e "
       "JOIN sales_fact s ON s.customer_id = e.customer_id GROUP BY s.product")
# MariaDB documents DATE_FORMAT as not pushdown-compatible ("such queries fall back to MariaDB execution").
Q3 = "SELECT DATE_FORMAT(ts, '%Y-%m-%d') AS day, COUNT(*) AS n FROM events GROUP BY day"
Q4 = ("SELECT c.country, COUNT(*) AS n, SUM(o.amount) AS total FROM orders o "
      "JOIN customers c ON c.id = o.customer_id GROUP BY c.country")
BIG = ("SELECT s.product, COUNT(*) AS n, SUM(e.value) AS sv, AVG(e.value) AS av, MIN(s.price) AS mn, MAX(s.price) AS mx, "
       "SUM(s.qty * s.price) AS rev, RANK() OVER (ORDER BY SUM(e.value) DESC) AS rk "
       "FROM {ev} e JOIN {sf} s ON s.customer_id = e.customer_id GROUP BY s.product")


BIG_SMALL = ("SELECT s.product, COUNT(*) AS n, SUM(e.value) AS sv, RANK() OVER (ORDER BY SUM(e.value) DESC) AS rk "
             "FROM {ev} e JOIN {sf} s ON s.customer_id = e.customer_id GROUP BY s.product")


def _parses(out):
    i = out.find("\nanalyzed_plan\t")
    if i < 0:
        return False
    try:
        json.JSONDecoder().raw_decode(out[i + len("\nanalyzed_plan\t"):])
        return True
    except ValueError:
        return False


def cli_of(c):
    return "mysql" if c.startswith("duck-ali-") else "mariadb"


def run(c, sql, db="duck_lab", vertical=False):
    # The password travels in MYSQL_PWD, never on a command line.
    cmd = ["docker", "exec", "-i", "-e", "MYSQL_PWD", c, cli_of(c), "-uroot", "--batch", "--raw",
           "--default-character-set=utf8mb4", "--force"]
    if db:
        cmd.append(db)
    t0 = time.time()
    p = subprocess.run(cmd, input=sql.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       env=dict(os.environ, MYSQL_PWD=PW))
    out = p.stdout.decode("utf8", "replace")
    out = "".join(l for l in out.splitlines(True) if "Using a password on the command line" not in l)
    return out, time.time() - t0


def sh(c, args):
    p = subprocess.run(["docker", "exec", c] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode()


class Rec:
    def __init__(self, c, name):
        self.c, self.dir, self.manifest = c, os.path.join(FIX, name), {"files": {}}
        os.makedirs(self.dir, exist_ok=True)

    def save(self, fname, text, how):
        with open(os.path.join(self.dir, fname), "w", encoding="utf8") as f:
            f.write(text)
        self.manifest["files"][fname] = how

    def sql(self, fname, sql, db="duck_lab", pre="", json_out=False, note=""):
        """Run SQL; save raw. With json_out: drop the header line, keep only the JSON as .json when it parses."""
        out, dt = run(self.c, pre + sql, db)
        how = "%s %s: %s%s" % (cli_of(self.c), "--batch --raw", (pre + sql).strip().replace("\n", " "), note)
        if json_out:
            body = out.split("\n", 1)[1] if "\n" in out else out
            try:
                json.loads(body)
                self.save(fname + ".json", body.strip() + "\n", how)
                return out, dt
            except ValueError:
                self.save(fname + ".txt", out, how + " (not JSON, raw output kept)")
                return out, dt
        self.save(fname, out, how)
        return out, dt

    def duck_json(self, fname, out, key, how):
        """Extract the JSON document that follows `<key>\\t` in a ToString() result."""
        marker = "\n" + key + "\t"
        i = out.find(marker)
        if i < 0:
            return
        s = out[i + len(marker):]
        try:
            obj, _ = json.JSONDecoder().raw_decode(s)
        except ValueError:
            self.save(fname + ".txt", "# could not parse as JSON, tail of raw output:\n" + s[-2000:], how)
            return
        self.save(fname, json.dumps(obj, indent=2) + "\n", how + " (JSON part extracted with json.JSONDecoder.raw_decode)")


def common(r, ali):
    c = r.c
    r.sql("identity.tsv", "SELECT @@version, @@version_comment" + (", @@duckdb_mode" if ali else "") + ";\n", db="")
    r.sql("engines.tsv", "SHOW ENGINES;\n", db="")
    r.sql("plugins.tsv", "SELECT * FROM information_schema.PLUGINS WHERE PLUGIN_NAME LIKE '%duck%' ORDER BY PLUGIN_NAME;\n", db="")
    like = "SHOW GLOBAL VARIABLES LIKE 'duckdb%';\n" + ("SHOW GLOBAL VARIABLES LIKE 'force_innodb_to_duckdb';\n" if ali else "")
    r.sql("variables.tsv", like, db="")
    r.sql("status.tsv", "SHOW GLOBAL STATUS LIKE 'duckdb%';\n", db="")
    r.sql("tables.tsv", "SELECT TABLE_NAME, ENGINE, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES "
          "WHERE TABLE_SCHEMA='duck_lab' ORDER BY TABLE_NAME;\n", db="")
    names, _ = run(c, "SHOW TABLES;\n")
    tabs = [t for t in names.splitlines()[1:] if t.strip()]
    text = ""
    for t in tabs:
        o, _ = run(c, "SHOW CREATE TABLE `%s`;\n" % t)
        text += "-- SHOW CREATE TABLE %s\n%s\n" % (t, o)
    r.save("create_tables.sql", text, "SHOW CREATE TABLE for every duck_lab table (raw client output)")


def record_mariadb(c, name, image, installed):
    r = Rec(c, name)
    common(r, False)
    # the failed ALTERs, replayed on throwaway tables (seed already ran them once)
    r.sql("failed_alter.txt",
          "DROP TABLE IF EXISTS no_pk_events; DROP TABLE IF EXISTS gen_col;\n"
          "CREATE TABLE no_pk_events (a INT, b INT) ENGINE=InnoDB;\nALTER TABLE no_pk_events ENGINE=DuckDB;\n"
          "CREATE TABLE gen_col (id INT PRIMARY KEY, a INT, b INT AS (a * 2) VIRTUAL) ENGINE=InnoDB;\nALTER TABLE gen_col ENGINE=DuckDB;\n"
          "SHOW CREATE TABLE no_pk_events;\n")
    qs = {"q1": Q1, "q2": Q2, "q3": Q3, "q4": Q4}
    for q, sql in qs.items():
        r.sql("%s.explain" % q, "EXPLAIN FORMAT=JSON " + sql + ";\n", json_out=True)
        out, dt = r.sql("%s.analyze" % q, "ANALYZE FORMAT=JSON " + sql + ";\n", json_out=True)
        r.manifest.setdefault("timing_seconds", {})[q + ".analyze client call"] = round(dt, 3)
    # DuckDB's own plan through run_in_duckdb
    ev = '"duck_lab"."events"'
    q1d = 'SELECT kind, COUNT(*) AS n, AVG(value) AS avg_value FROM %s GROUP BY kind' % ev
    q2d = ('SELECT c.country, COUNT(*) AS n, SUM(e.value) AS total FROM "duck_lab"."events" e '
           'JOIN "duck_lab"."customers" c ON c.id = e.customer_id GROUP BY c.country')
    q2bd = ('SELECT s.product, COUNT(*) AS n, SUM(e.value) AS total FROM "duck_lab"."events" e '
            'JOIN "duck_lab"."sales_fact" s ON s.customer_id = e.customer_id GROUP BY s.product')
    def rid(sql):
        return "SELECT run_in_duckdb('%s');\n" % sql.replace("'", "''")
    for tag, qsql in (("q1", q1d), ("q2", q2d), ("q2b", q2bd)):
        for kind, pre in (("analyze", "EXPLAIN (ANALYZE, FORMAT JSON) "), ("explain", "EXPLAIN (FORMAT JSON) ")):
            stmt = rid(pre + qsql)
            out, dt = run(c, stmt)
            fn = "duckdb_%s.%s" % (tag, kind)
            r.save(fn + ".txt", out, "%s: %s (client call %.3fs; %s)" % (cli_of(c), stmt.strip(), dt,
                   "q2 reads InnoDB customers: expected to fail" if tag == "q2" else "ok"))
            r.duck_json(fn + ".json", out, "analyzed_plan" if kind == "analyze" else "physical_plan", "run_in_duckdb " + fn)
    out, _ = run(c, rid("SET schema='duck_lab'; EXPLAIN (FORMAT JSON) SELECT kind, COUNT(*) FROM events GROUP BY kind"))
    r.save("duckdb_q1.set_schema.txt", out, "run_in_duckdb with 'SET schema=''duck_lab''; ' prefix and unqualified table")
    # big plan: truncation check against the declared 65535-byte limit
    big = BIG.format(ev='"duck_lab"."events"', sf='"duck_lab"."sales_fact"')
    out, dt = run(c, "SELECT LENGTH(run_in_duckdb('EXPLAIN (ANALYZE, FORMAT JSON) %s')) AS bytes;\n" % big.replace("'", "''"))
    r.save("duckdb_big.length.txt", out, "LENGTH of run_in_duckdb(EXPLAIN (ANALYZE, FORMAT JSON) <big query>)")
    out, dt = run(c, rid("EXPLAIN (ANALYZE, FORMAT JSON) " + big))
    r.save("duckdb_big.analyze.txt", out, "run_in_duckdb big query raw output (%d chars)" % len(out))
    r.duck_json("duckdb_big.analyze.json", out, "analyzed_plan", "big query JSON part (empty/absent when truncated)")
    # a plan well past 65535 bytes: is the returned string cut?
    one = BIG_SMALL.format(ev='"duck_lab"."events"', sf='"duck_lab"."sales_fact"')
    huge = " UNION ALL ".join([one] * 60)
    hs = "EXPLAIN (ANALYZE, FORMAT JSON) " + huge
    out, dt = run(c, "SELECT LENGTH(run_in_duckdb('%s')) AS bytes;\n" % hs.replace("'", "''"))
    r.save("duckdb_huge.length.txt", out, "LENGTH of run_in_duckdb(EXPLAIN (ANALYZE, FORMAT JSON) <60 x UNION ALL of the same join+window query>); declared max length is 65535")
    out, dt = run(c, rid(hs))
    verdict = "complete JSON" if _parses(out) else "NOT parseable (truncated or error)"
    r.save("duckdb_huge.tail.txt", "chars=%d; %s\n--- last 400 chars ---\n%s\n" % (len(out), verdict, out[-400:]),
           "tail of the raw run_in_duckdb output for the huge query (full 70+ KB string not kept)")
    # the flag as shipped
    r.sql("run_in_duckdb_flag.tsv", "SELECT @@duckdb_allow_run_in_duckdb;\n", db="")
    r.manifest.update({"server": "mariadb", "container": c, "image": image, "plugin_install": installed,
                       "queries": {"q1": Q1, "q2": Q2, "q3": Q3, "q4": Q4, "duckdb_big": BIG}})
    return r


def record_ali(c, name, replica=False):
    r = Rec(c, name if not replica else name + "/replica")
    common(r, True)
    if replica:
        out, _ = run(c, "SHOW REPLICA STATUS\\G\n", db="")
        r.save("replica_status.txt", out, "mysql --batch --raw: SHOW REPLICA STATUS\\G")
        r.sql("replica_table_engines.tsv", "SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA='duck_lab' ORDER BY TABLE_NAME;\n", db="")
        r.sql("replica_variables_extra.tsv",
              "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('replica_parallel_workers','gtid_mode','read_only','super_read_only','server_id');\n", db="")
        return r
    out, _ = run(c, "CREATE TABLE no_pk_try (a INT, b INT) ENGINE=InnoDB;\n"
                 "SET sql_log_bin=0;\nSET GLOBAL force_innodb_to_duckdb=OFF;\n"
                 "CREATE TABLE no_pk_try (a INT, b INT) ENGINE=InnoDB;\nALTER TABLE no_pk_try ENGINE=DuckDB;\n"
                 "DROP TABLE no_pk_try;\nSET GLOBAL force_innodb_to_duckdb=ON;\n"
                 "CREATE TABLE gen_col2 (id INT PRIMARY KEY, a INT, b INT AS (a * 2) VIRTUAL) ENGINE=InnoDB;\n"
                 "SHOW CREATE TABLE gen_col2;\nDROP TABLE gen_col2;\n")
    r.save("failed_alter.txt", out, "line 1: CREATE of a no-PK InnoDB table while force_innodb_to_duckdb=ON; then (sql_log_bin=0, force off) the ALTER to DuckDB of a no-PK table; "
           "a generated column table created under force_innodb_to_duckdb=ON converts without error on AliSQL")
    qs = [("q1", Q1), ("q2", Q2), ("q2b", Q2B), ("q3", Q3), ("q4", Q4)]
    for q, sql in qs:
        for mode in ("PHYSICAL_ONLY", "ALL"):
            pre = "SET SESSION duckdb_explain_output='%s';\n" % mode
            tag = mode.lower()
            r.sql("%s.explain.%s.txt" % (q, tag), pre + "EXPLAIN " + sql + ";\n", pre="")
            r.sql("%s.explain_json.%s" % (q, tag), pre + "EXPLAIN FORMAT=JSON " + sql + ";\n", json_out=True)
            r.sql("%s.explain_tree.%s.txt" % (q, tag), pre + "EXPLAIN FORMAT=TREE " + sql + ";\n")
            r.sql("%s.explain_analyze.%s.txt" % (q, tag), pre + "EXPLAIN ANALYZE " + sql + ";\n")
    # direct DuckDB access: CALL dbms_duckdb.query
    def cq(s):
        return "CALL dbms_duckdb.query('%s');\n" % s.replace("'", "''")
    d = {"q1": "SELECT kind, COUNT(*) AS n, AVG(value) AS avg_value FROM duckdb.duck_lab.events GROUP BY kind",
         "q2": ("SELECT c.country, COUNT(*) AS n, SUM(e.value) AS total FROM duckdb.duck_lab.events e "
                "JOIN duckdb.duck_lab.customers c ON c.id = e.customer_id GROUP BY c.country"),
         "q2b": ("SELECT s.product, COUNT(*) AS n, SUM(e.value) AS total FROM duckdb.duck_lab.events e "
                 "JOIN duckdb.duck_lab.sales_fact s ON s.customer_id = e.customer_id GROUP BY s.product")}
    for tag, sql in d.items():
        for kind, pre in (("analyze", "EXPLAIN (ANALYZE, FORMAT JSON) "), ("explain", "EXPLAIN (FORMAT JSON) ")):
            stmt = cq(pre + sql)
            out, dt = run(c, stmt, db="")
            fn = "duckdb_%s.%s" % (tag, kind)
            r.save(fn + ".txt", out, "mysql --batch --raw: " + stmt.strip())
            r.duck_json(fn + ".json", out, "analyzed_plan" if kind == "analyze" else "physical_plan", "dbms_duckdb.query " + fn)
    big = BIG.format(ev="duckdb.duck_lab.events", sf="duckdb.duck_lab.sales_fact")
    out, _ = run(c, cq("EXPLAIN (ANALYZE, FORMAT JSON) " + big), db="")
    r.save("duckdb_big.analyze.txt", out, "dbms_duckdb.query big query raw output (%d chars)" % len(out))
    r.duck_json("duckdb_big.analyze.json", out, "analyzed_plan", "big query JSON part")
    r.manifest.update({"server": "alisql", "container": c, "image": "myflames-duck-ali:8.0.44-3",
                       "plugin_install": "DuckDB built into the release binary; enabled with duckdb_mode=ON in the lab cnf",
                       "queries": {"q1": Q1, "q2": Q2, "q2b": Q2B, "q3": Q3, "q4": Q4}})
    return r


def finish(r, version_line):
    r.manifest["version"] = version_line
    r.manifest["recorded_by"] = "scripts/lab/duckdb/lab.sh record (record.py)"
    with open(os.path.join(r.dir, "manifest.json"), "w") as f:
        json.dump(r.manifest, f, indent=2, sort_keys=True)
        f.write("\n")


def main():
    for c, img, tag in (("duck-mdb118", "myflames-duck-mdb:11.8", "11.8"), ("duck-mdb114", "myflames-duck-mdb:11.4", "11.4")):
        v = run(c, "SELECT @@version;\n", db="")[0].splitlines()[1]
        r = record_mariadb(c, "mariadb-" + v.split("-")[0], "%s (FROM mariadb:%s)" % (img, tag),
                           "apt-get install mariadb-plugin-duckdb in the official mariadb:%s image (package of the same server version from the image's own MariaDB archive repo); package ships /etc/mysql/mariadb.conf.d/duckdb.cnf" % tag)
        finish(r, v)
        print("recorded", r.dir)
    v = run("duck-ali-primary", "SELECT @@version;\n", db="")[0].splitlines()[1]
    r = record_ali("duck-ali-primary", "alisql-" + v.replace("-alisql-dev", ""))
    finish(r, v)
    rr = record_ali("duck-ali-replica", "alisql-" + v.replace("-alisql-dev", ""), replica=True)
    rr.manifest.update({"server": "alisql replica", "container": "duck-ali-replica", "image": "myflames-duck-ali:8.0.44-3"})
    finish(rr, v)
    print("recorded", r.dir)


if __name__ == "__main__":
    main()
