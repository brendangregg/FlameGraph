"""DuckDB storage-engine handling for Index health, Table health, and their views."""
import json
import os
import re
import unittest
from unittest import mock

from _perf_replay import ReplayConn, batch
from myflames import indexes, perf_common, schema_health
from myflames.connector import ConnectorError
from myflames.perf_common import Server
import test_indexes
import test_schema_health

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_ROOT = os.path.join(ROOT, "test", "fixtures", "duckdb")
MARIADB_VERSION = "11.8.10-MariaDB-ubu2404"
ALISQL_VERSION = "8.0.44-3-alisql-dev"
MIB = 1 << 20


def _load_tsv(fixture_name, filename):
    path = os.path.join(FIXTURE_ROOT, fixture_name, filename)
    with open(path, encoding="utf-8") as fh:
        lines = [line.rstrip("\n") for line in fh if line.strip()]
    headers = lines[0].split("\t")
    rows = []
    for line in lines[1:]:
        parts = line.split("\t")
        rows.append(dict(zip(headers, parts)))
    return rows


def _mariadb_server(version=MARIADB_VERSION, ps="ON", userstat="OFF", **extra):
    values = {"version": version, "performance_schema": ps, "userstat": userstat,
              "lower_case_table_names": "0"}
    values.update(extra)
    return Server(values, {"Uptime": "86400"})


def _alisql_server(version=ALISQL_VERSION, ps="ON", userstat="OFF", expiry="86400",
                   show_gipk="ON", **extra):
    values = {
        "version": version,
        "version_comment": "Source distribution",
        "performance_schema": ps,
        "userstat": userstat,
        "information_schema_stats_expiry": expiry,
        "show_gipk_in_create_table_and_information_schema": show_gipk,
        "lower_case_table_names": "0",
    }
    values.update(extra)
    return Server(values, {"Uptime": "86400"})


def _stat_row(table, index, seq, column, non_unique=1, sub_part=None, collation="A",
              itype="BTREE", visible="YES", expression=None, schema="duck_lab",
              sql_flavor="mariadb", table_engine="InnoDB"):
    row = test_indexes.stat(table, index, seq, column, non_unique=non_unique,
                            sub_part=sub_part, collation=collation, itype=itype,
                            visible=visible, expression=expression, schema=schema,
                            engine="mariadb" if sql_flavor == "mariadb" else "mysql")
    if sql_flavor in ("mariadb", "alisql"):
        # Synthetic engine metadata; stripped before returning STATISTICS rows.
        return row + [table_engine if seq == 1 else None]
    return row


def _usage_row(schema, table, index, fetch, count=None):
    total = str(fetch if count is None else count)
    return [schema, table, index, total, str(fetch), str(int(fetch) * 100)]


def _fixture_table_rows(fixture_name, schema="duck_lab", free_map=None, engine_overrides=None):
    free_map = free_map or {}
    engine_overrides = engine_overrides or {}
    rows = []
    for item in _load_tsv(fixture_name, "tables.tsv"):
        name = item["TABLE_NAME"]
        engine = engine_overrides.get(name, item["ENGINE"])
        rows.append([
            schema,
            name,
            engine,
            item["TABLE_ROWS"],
            item["DATA_LENGTH"],
            item["INDEX_LENGTH"],
            str(free_map.get(name, 0)),
            "",
        ])
    return rows


def _index_raw(stats, **kwargs):
    """Split synthetic engine annotations into the separately read metadata."""
    engines = {}
    rows = []
    for row in stats:
        if len(row) > 10 and row[-1] in ("InnoDB", "DUCKDB", "DuckDB"):
            engines[(row[0], row[1])] = row[-1]
            row = row[:-1]
        rows.append(row)
    result = test_indexes.raw(rows, **kwargs)
    result["engines"] = engines
    return result


def _make_live_index_conn(server, stats_rows, usage_rows, fks=(), table_options=None):
    table_options = table_options or {}
    stat_width = 10 if server.engine == "mariadb" else 11
    duckdb_names = sorted({(r[0], r[1]) for r in stats_rows
                           if len(r) > stat_width and str(r[stat_width]).upper() == "DUCKDB"})
    table_count = len({(r[0], r[1]) for r in stats_rows})
    variables = [["version", server.var("version")], ["performance_schema", server.var("performance_schema")]]
    if server.var("version_comment"):
        variables.append(["version_comment", server.var("version_comment")])
    if server.userstat:
        variables.append(["userstat", "ON"])

    for name in ("duckdb_dml_in_batch", "duckdb_mode"):
        if server.var(name) is not None:
            variables.append([name, server.var(name)])

    class Conn(ReplayConn):
        def run(self, sql, extra_flags=None, timeout=None):
            self.calls.append((sql, list(extra_flags or [])))
            if "SHOW GLOBAL VARIABLES" in sql:
                return batch([r for r in variables if "'%s'" % r[0] in sql])
            if "SHOW GLOBAL STATUS" in sql:
                return batch([["Uptime", "86400"]])
            if "COUNT(*)" in sql:
                return batch([[str(table_count)]])
            if "setup_instruments" in sql:
                return batch([["wait/io/table/sql/handler", "YES"]])
            if "setup_consumers" in sql:
                return batch([["global_instrumentation", "YES"]])
            if "setup_actors" in sql:
                return batch([["%", "%", "%", "YES"]])
            if "setup_objects" in sql:
                return batch([["%", "%", "YES"]])
            if "table_io_waits_summary_by_index_usage" in sql:
                return batch(usage_rows)
            if "FROM information_schema.STATISTICS" in sql:
                return batch([r[:stat_width] for r in stats_rows])
            if "WHERE ENGINE = 'DUCKDB'" in sql:
                return batch(duckdb_names)
            if "KEY_COLUMN_USAGE" in sql:
                return batch(fks)
            if "CREATE_OPTIONS FROM information_schema.TABLES" in sql:
                seen = []
                for s, t in sorted({(r[0], r[1]) for r in stats_rows}):
                    if ("'%s'" % t in sql or t in sql) and (s, t) not in seen:
                        seen.append((s, t))
                return batch([[s, t, table_options.get((s, t), "")] for s, t in seen])
            return ""

    return Conn([])


def _make_live_table_conn(server, table_rows, key_rows, col_rows=(), space_rows=()):
    variables = [["version", server.var("version")], ["performance_schema", server.var("performance_schema")]]
    if server.var("version_comment"):
        variables.append(["version_comment", server.var("version_comment")])
    if server.engine == "mysql":
        variables.append(["information_schema_stats_expiry", server.var("information_schema_stats_expiry") or "86400"])
        variables.append(["show_gipk_in_create_table_and_information_schema",
                          server.var("show_gipk_in_create_table_and_information_schema") or "ON"])

    class Conn(ReplayConn):
        def run(self, sql, extra_flags=None, timeout=None):
            self.calls.append((sql, list(extra_flags or [])))
            if "SHOW GLOBAL VARIABLES" in sql:
                return batch([r for r in variables if "'%s'" % r[0] in sql])
            if "SHOW GLOBAL STATUS" in sql:
                return batch([["Uptime", "86400"]])
            if "COUNT(*)" in sql:
                return batch([[str(len(table_rows))]])
            if "FROM information_schema.TABLES" in sql:
                return batch(table_rows)
            if "FROM information_schema.STATISTICS" in sql:
                return batch(key_rows)
            if "FROM information_schema.COLUMNS" in sql:
                return batch(col_rows)
            if "INNODB_TABLESPACES" in sql or "INNODB_SYS_TABLES" in sql:
                return batch(space_rows)
            return ""

    return Conn([])


class TestIndexHealthDuckDB(unittest.TestCase):
    """Index health excludes DuckDB tables from actions and reports cleanly."""

    def test_mariadb_mixed_schema_excludes_duckdb_with_secondary_keys_and_preserves_innodb(self):
        srv = _mariadb_server()
        # Mixed schema: InnoDB customers + orders (from mariadb-11.8.10 fixture
        # + unused/redundant/FK keys) alongside DUCKDB events (metadata-only
        # PRIMARY, UNIQUE, redundant secondary, FK-backing key, zero usage) and
        # mixed-case "DuckDB" sales_fact (PK + unused secondary + full scans).
        inno_stats = [
            _stat_row("customers", "PRIMARY", 1, "id", non_unique=0, sql_flavor="mariadb", table_engine="InnoDB"),
            _stat_row("orders", "PRIMARY", 1, "id", non_unique=0, sql_flavor="mariadb", table_engine="InnoDB"),
            _stat_row("orders", "k_customer", 1, "customer_id", sql_flavor="mariadb", table_engine="InnoDB"),
            _stat_row("orders", "k_customer_dup", 1, "customer_id", sql_flavor="mariadb", table_engine="InnoDB"),
            _stat_row("orders", "k_unused", 1, "amount", sql_flavor="mariadb", table_engine="InnoDB"),
        ]
        duck_stats = [
            _stat_row("events", "PRIMARY", 1, "id", non_unique=0, sql_flavor="mariadb", table_engine="DUCKDB"),
            _stat_row("events", "u_kind", 1, "kind", non_unique=0, sql_flavor="mariadb", table_engine="DUCKDB"),
            _stat_row("events", "k_cust", 1, "customer_id", sql_flavor="mariadb", table_engine="DUCKDB"),
            _stat_row("events", "k_cust_dup", 1, "customer_id", sql_flavor="mariadb", table_engine="DUCKDB"),
            _stat_row("events", "k_ts", 1, "ts", sql_flavor="mariadb", table_engine="DUCKDB"),
            _stat_row("sales_fact", "PRIMARY", 1, "id", non_unique=0, sql_flavor="mariadb", table_engine="DuckDB"),
            _stat_row("sales_fact", "k_prod", 1, "product", sql_flavor="mariadb", table_engine="DuckDB"),
        ]
        inno_usage = [
            _usage_row("duck_lab", "customers", "PRIMARY", 50),
            _usage_row("duck_lab", "customers", None, 60),
            _usage_row("duck_lab", "orders", "PRIMARY", 20),
            _usage_row("duck_lab", "orders", "k_customer", 0),
            _usage_row("duck_lab", "orders", "k_customer_dup", 0),
            _usage_row("duck_lab", "orders", "k_unused", 0),
            _usage_row("duck_lab", "orders", None, 500),
        ]
        duck_usage = [
            _usage_row("duck_lab", "events", "PRIMARY", 0),
            _usage_row("duck_lab", "events", "u_kind", 0),
            _usage_row("duck_lab", "events", "k_cust", 0),
            _usage_row("duck_lab", "events", "k_cust_dup", 0),
            _usage_row("duck_lab", "events", "k_ts", 0),
            _usage_row("duck_lab", "events", None, 4000),
            _usage_row("duck_lab", "sales_fact", "PRIMARY", 0),
            _usage_row("duck_lab", "sales_fact", "k_prod", 0),
            _usage_row("duck_lab", "sales_fact", None, 9000),
        ]
        inno_fks = [["duck_lab", "orders", "fk_orders_cust", "customer_id", "1", "duck_lab", "customers", "id"]]
        duck_fks = [["duck_lab", "events", "fk_events_cust", "customer_id", "1", "duck_lab", "customers", "id"]]

        inno_only = indexes.compute_indexes(
            srv,
            _index_raw(inno_stats, usage=inno_usage, fks=inno_fks),
            schema="duck_lab",
        )
        mixed = indexes.compute_indexes(
            srv,
            _index_raw(inno_stats + duck_stats, usage=inno_usage + duck_usage, fks=inno_fks + duck_fks),
            schema="duck_lab",
        )

        # Action lists never contain DuckDB tables and match InnoDB-only findings.
        self.assertEqual(mixed["unused"], inno_only["unused"])
        self.assertEqual(mixed["redundant"], inno_only["redundant"])
        self.assertEqual(mixed["full_scans"], inno_only["full_scans"])
        self.assertEqual(mixed["no_data"], inno_only["no_data"])
        for key in ("unused", "unused_candidates", "keep_foreign_key", "redundant",
                    "full_scans", "mostly_full_scans", "no_data"):
            self.assertEqual(mixed["summary"][key], inno_only["summary"][key], key)

        # Inventory retains DuckDB rows with engine + action_blocked_reason and no DROP SQL in actions.
        duck_inv = [r for r in mixed["indexes"] if r["table"] in ("events", "sales_fact")]
        self.assertEqual(len(duck_inv), 7)
        expected_reason = ("DuckDB does not build secondary indexes (metadata only), and full scans are its "
                           "normal access")
        self.assertEqual({r.get("engine") for r in duck_inv}, {"DUCKDB", "DuckDB"})
        self.assertEqual({r.get("action_blocked_reason") for r in duck_inv}, {expected_reason})
        for r in mixed["indexes"]:
            if r["table"] in ("customers", "orders"):
                self.assertNotIn("engine", r)
                self.assertNotIn("action_blocked_reason", r)

        expected_note = ("2 DuckDB tables are shown without index advice (duck_lab.events, duck_lab.sales_fact): DuckDB does not "
                         "build their secondary indexes, and full scans are its normal access.")
        self.assertIn(expected_note, mixed["notes"])

    def test_alisql_pk_only_duckdb_omits_secondary_index_clause_and_keeps_innodb(self):
        srv = _alisql_server()
        # AliSQL 8.0.44-3: PK-only DUCKDB/DuckDB tables + InnoDB tables with customer_id index.
        stats = [
            _stat_row("customers", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="InnoDB"),
            _stat_row("orders", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="InnoDB"),
            _stat_row("orders", "customer_id", 1, "customer_id", sql_flavor="alisql", table_engine="InnoDB"),
            _stat_row("events", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="DUCKDB"),
            _stat_row("gen_col", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="DuckDB"),
            _stat_row("sales_fact", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="DUCKDB"),
        ]
        usage = [
            _usage_row("duck_lab", "customers", "PRIMARY", 10),
            _usage_row("duck_lab", "customers", None, 0),
            _usage_row("duck_lab", "orders", "PRIMARY", 5),
            _usage_row("duck_lab", "orders", "customer_id", 0),
            _usage_row("duck_lab", "orders", None, 200),
            _usage_row("duck_lab", "events", "PRIMARY", 0),
            _usage_row("duck_lab", "events", None, 5000),
            _usage_row("duck_lab", "gen_col", "PRIMARY", 0),
            _usage_row("duck_lab", "gen_col", None, 100),
            _usage_row("duck_lab", "sales_fact", "PRIMARY", 0),
            _usage_row("duck_lab", "sales_fact", None, 9000),
        ]
        report = indexes.compute_indexes(srv, _index_raw(stats, usage=usage), schema="duck_lab")
        self.assertEqual([u["table"] for u in report["unused"]], ["orders"])
        self.assertEqual([f["table"] for f in report["full_scans"]], ["orders"])
        self.assertEqual(report["redundant"], [])
        self.assertEqual(report["no_data"], [])
        expected_note = ("3 DuckDB tables are shown without index advice (duck_lab.events, duck_lab.gen_col, duck_lab.sales_fact): "
                         "full scans are its normal access.")
        self.assertIn(expected_note, report["notes"])
        self.assertNotIn("secondary indexes", expected_note)

        # Single PK-only DuckDB table uses singular wording.
        single = indexes.compute_indexes(
            srv,
            _index_raw(
                [_stat_row("events", "PRIMARY", 1, "id", non_unique=0, sql_flavor="alisql", table_engine="DUCKDB")],
                usage=[_usage_row("duck_lab", "events", "PRIMARY", 0), _usage_row("duck_lab", "events", None, 5000)],
            ),
            schema="duck_lab",
        )
        self.assertIn("1 DuckDB table is shown without index advice (duck_lab.events): full scans are its normal access.",
                      single["notes"])

    def test_note_is_bounded_to_five_names(self):
        srv = _mariadb_server()
        names = ["d%02d" % i for i in range(7)]
        stats = [_stat_row(t, "PRIMARY", 1, "id", non_unique=0, sql_flavor="mariadb", table_engine="DUCKDB")
                 for t in names]
        usage = [_usage_row("duck_lab", t, None, 100) for t in names]
        report = indexes.compute_indexes(srv, _index_raw(stats, usage=usage), schema="duck_lab")
        note = next(n for n in report["notes"] if "DuckDB" in n)
        self.assertEqual(
            note,
            "7 DuckDB tables are shown without index advice (duck_lab.d00, duck_lab.d01, duck_lab.d02, duck_lab.d03, "
            "duck_lab.d04 and 2 more): DuckDB does not build their secondary indexes, and full scans are "
            "its normal access.",
        )

    def test_one_bounded_engine_read_only_when_duckdb_present(self):
        # The fake returns the original STATISTICS width, so only the separate
        # scoped TABLES read can supply DuckDB evidence to index_report.
        for label, srv, sql_flavor in (
            ("mariadb", _mariadb_server(duckdb_dml_in_batch="OFF"), "mariadb"),
            ("alisql", _alisql_server(duckdb_mode="ON"), "alisql"),
        ):
            with self.subTest(label=label):
                stats = [
                    _stat_row("customers", "PRIMARY", 1, "id", non_unique=0, sql_flavor=sql_flavor, table_engine="InnoDB"),
                    _stat_row("events", "PRIMARY", 1, "id", non_unique=0, sql_flavor=sql_flavor, table_engine="DUCKDB"),
                    _stat_row("events", "k_kind", 1, "kind", sql_flavor=sql_flavor, table_engine="DUCKDB"),
                ]
                usage = [
                    _usage_row("duck_lab", "customers", "PRIMARY", 5),
                    _usage_row("duck_lab", "customers", None, 0),
                    _usage_row("duck_lab", "events", "PRIMARY", 0),
                    _usage_row("duck_lab", "events", "k_kind", 0),
                    _usage_row("duck_lab", "events", None, 500),
                ]
                conn = _make_live_index_conn(srv, stats, usage)
                report = indexes.index_report(conn, schemas=["duck_lab"])
                sqls = [sql for sql, _ in conn.calls]
                stat_queries = [s for s in sqls if "FROM information_schema.STATISTICS" in s]
                self.assertEqual(len(stat_queries), 1)
                self.assertNotIn("TABLE_ENGINE", stat_queries[0])
                self.assertNotIn("STATISTICS AS s", stat_queries[0])
                table_reads = [s for s in sqls if "CREATE_OPTIONS FROM information_schema.TABLES" in s
                               or ("information_schema.TABLES" in s and "COUNT(*)" not in s
                                   and "FROM information_schema.STATISTICS" not in s)]
                self.assertEqual(table_reads, [indexes.INDEXES_TAG +
                    "SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES "
                    "WHERE ENGINE = 'DUCKDB' AND " + indexes._scope_sql("TABLE_SCHEMA", ["duck_lab"], srv.flavor) +
                    " LIMIT %d" % (indexes.MAX_BROWSE_ROWS + 1)])
                self.assertEqual(len(sqls), 11)
                self.assertEqual(report["unused"], [])
                self.assertEqual(report["full_scans"], [])
                self.assertTrue(any("duck_lab.events" in n for n in report["notes"]))

        # 2. MySQL, Percona Server, and VillageSQL never include TABLE_ENGINE or TABLES probe.
        mysql_srv = Server({"version": "8.4.11", "performance_schema": "ON"}, {"Uptime": "86400"})
        percona_srv = Server({"version": "8.4.7-7", "version_comment": "Percona Server (GPL)",
                              "performance_schema": "ON"}, {"Uptime": "86400"})
        vsql_srv = Server({"version": "8.4.11-villagesql", "version_comment": "VillageSQL",
                           "performance_schema": "ON"}, {"Uptime": "86400"})
        for srv in (mysql_srv, percona_srv, vsql_srv):
            sql = indexes._statistics_sql(srv, ["shop"])
            self.assertNotIn("TABLE_ENGINE", sql)
            self.assertNotIn("information_schema.TABLES", sql)

    def test_plain_servers_keep_statement_counts_and_never_read_engines(self):
        for srv in (_mariadb_server(), test_indexes.server("mysql"),
                    _alisql_server(duckdb_mode="NONE")):
            with self.subTest(flavor=srv.flavor):
                conn = _make_live_index_conn(srv, [], [])
                indexes.index_report(conn, schemas=["duck_lab"])
                self.assertEqual(len(conn.calls), 10)
                self.assertFalse(any("WHERE ENGINE" in sql for sql, _ in conn.calls))
                self.assertEqual(sum("SHOW GLOBAL VARIABLES" in sql for sql, _ in conn.calls), 1)

    def test_duckdb_scope_and_ps_off_detection(self):
        for schemas in (None, ["duck_lab", "quoted' schema"]):
            with self.subTest(schemas=schemas):
                srv = _mariadb_server(duckdb_dml_in_batch="OFF", ps="OFF")
                rows = [_stat_row("events", "PRIMARY", 1, "id", non_unique=0, table_engine="DUCKDB")]
                conn = _make_live_index_conn(srv, rows, [])
                report = indexes.index_report(conn, schemas=schemas)
                engine_sql = [sql for sql, _ in conn.calls if "WHERE ENGINE = 'DUCKDB'" in sql]
                self.assertEqual(len(engine_sql), 1)
                scope = indexes._scope_sql("TABLE_SCHEMA", schemas, srv.flavor)
                self.assertIn("AND " + scope + " LIMIT ", engine_sql[0])
                self.assertEqual(len(conn.calls), 6)
                self.assertIn("action_blocked_reason", report["indexes"][0])

    def test_duckdb_metadata_failure_and_overflow_refuse_report(self):
        srv = _mariadb_server(duckdb_dml_in_batch="ON", ps="OFF")
        rows = [_stat_row("events", "PRIMARY", 1, "id", non_unique=0, table_engine="DUCKDB")]
        for failure in ("denied", "overflow"):
            with self.subTest(failure=failure):
                conn = _make_live_index_conn(srv, rows, [])
                run = conn.run
                def read(sql, **kwargs):
                    if "WHERE ENGINE = 'DUCKDB'" in sql and failure == "denied":
                        raise ConnectorError("SELECT command denied")
                    return run(sql, **kwargs)
                with mock.patch.object(conn, "run", side_effect=read), \
                        mock.patch.object(indexes, "MAX_BROWSE_ROWS", 0):
                    with self.assertRaises(ValueError):
                        indexes.index_report(conn, schemas=["duck_lab"])

    def test_non_duckdb_compute_indexes_output_is_byte_identical(self):
        for sql_flavor, srv in (("mariadb", _mariadb_server()), ("mysql", test_indexes.server("mysql"))):
            with self.subTest(sql_flavor=sql_flavor):
                base_rows = [
                    test_indexes.stat("orders", "PRIMARY", 1, "id", 0, schema="shop", engine=sql_flavor),
                    test_indexes.stat("orders", "k_a", 1, "a", schema="shop", engine=sql_flavor),
                    test_indexes.stat("orders", "k_a_dup", 1, "a", schema="shop", engine=sql_flavor),
                ]
                with_engine = ([r + ["InnoDB"] for r in base_rows] if sql_flavor == "mariadb" else base_rows)
                usage = [
                    _usage_row("shop", "orders", "PRIMARY", 10),
                    _usage_row("shop", "orders", "k_a", 0),
                    _usage_row("shop", "orders", "k_a_dup", 0),
                    _usage_row("shop", "orders", None, 200),
                ]
                r_plain = indexes.compute_indexes(srv, _index_raw(base_rows, usage=usage), "shop")
                r_tagged = indexes.compute_indexes(srv, _index_raw(with_engine, usage=usage), "shop")
                r_plain["taken_at"] = r_tagged["taken_at"] = "fixed"
                self.assertEqual(json.dumps(r_plain, sort_keys=True), json.dumps(r_tagged, sort_keys=True))


class TestTableHealthDuckDB(unittest.TestCase):
    """Table health reports null stats with reasons and skips maintenance advice for DuckDB."""

    def test_mariadb_and_alisql_fixtures_null_stats_visible_engine_and_no_rebuild(self):
        cases = (
            ("mariadb-11.8.10", _mariadb_server(), {"events", "sales_fact"},
             "MariaDB reports placeholder values (10 rows, 0 bytes)"),
            ("alisql-8.0.44-3", _alisql_server(), {"events", "gen_col", "sales_fact"},
             "AliSQL reports placeholder zeros (0 rows, 0 bytes)"),
        )
        for fixture_name, srv, duckdb_names, reason_fragment in cases:
            with self.subTest(fixture=fixture_name):
                # Give every table large DATA_FREE and override sales_fact spelling to "DuckDB"
                # to confirm case-insensitive matching AND fragmentation/rebuild suppression.
                free_map = {"orders": 50 * MIB, "events": 500 * MIB, "sales_fact": 200 * MIB, "gen_col": 100 * MIB}
                rows = _fixture_table_rows(
                    fixture_name,
                    schema="duck_lab",
                    free_map=free_map,
                    engine_overrides={"sales_fact": "DuckDB"},
                )
                keys = [
                    test_schema_health.key("customers", "PRIMARY", 1, "id", schema="duck_lab"),
                    test_schema_health.key("orders", "PRIMARY", 1, "id", schema="duck_lab"),
                    test_schema_health.key("events", "PRIMARY", 1, "id", schema="duck_lab"),
                    test_schema_health.key("gen_col", "PRIMARY", 1, "id", schema="duck_lab"),
                    test_schema_health.key("sales_fact", "PRIMARY", 1, "id", schema="duck_lab"),
                ]
                spaces = [["duck_lab/customers", "Single"], ["duck_lab/orders", "Single"]]
                report = schema_health.compute_tables(srv, test_schema_health.raw(rows, keys=keys, spaces=spaces),
                                                      schemas=["duck_lab"], fresh=False)

                by_name = {r["table"]: r for r in report["tables"]}
                for name in duckdb_names:
                    row = by_name[name]
                    self.assertIn(row["engine"], ("DUCKDB", "DuckDB"))
                    for stat_key in ("rows", "data_bytes", "index_bytes", "size_bytes", "free_bytes"):
                        self.assertIsNone(row[stat_key], "%s.%s" % (name, stat_key))
                    self.assertIn(reason_fragment, row["stats_reason"])

                # JSON encoding produces actual null values, never 10 or 0.
                decoded = {r["table"]: r for r in json.loads(json.dumps(report))["tables"]}
                for name in duckdb_names:
                    for stat_key in ("rows", "data_bytes", "index_bytes", "size_bytes", "free_bytes"):
                        self.assertIsNone(decoded[name][stat_key])

                # InnoDB tables retain normal stats and fragmentation.
                self.assertEqual(by_name["orders"]["rows"], 50432)
                self.assertEqual(by_name["orders"]["data_bytes"], 2637824)
                self.assertEqual(by_name["orders"]["index_bytes"], 1589248)
                self.assertNotIn("free_bytes", by_name["orders"])
                self.assertNotIn("stats_reason", by_name["orders"])

                # Fragmentation / Rebuild list never includes DuckDB tables (not even with huge DATA_FREE).
                frag_tables = {f["table"] for f in report["fragmentation"]}
                self.assertTrue(frag_tables.isdisjoint(duckdb_names))
                self.assertEqual({f["table"] for f in report["fragmentation"] if f["status"] == "info"}, {"orders"})

                # Summary keeps DuckDB in engine inventory with unknown (None) bytes and no "not InnoDB" noise.
                engines = {e["engine"]: e for e in report["summary"]["engines"]}
                self.assertIn("InnoDB", engines)
                self.assertGreater(engines["InnoDB"]["bytes"], 0)
                duckdb_engine_entries = [e for name, e in engines.items() if name.upper() == "DUCKDB"]
                self.assertEqual(sum(e["tables"] for e in duckdb_engine_entries), len(duckdb_names))
                for e in duckdb_engine_entries:
                    self.assertIsNone(e["bytes"], e)
                self.assertFalse(any("not InnoDB" in n for n in report["notes"]))

                duck_notes = [n for n in report["notes"] if "DuckDB" in n]
                self.assertEqual(len(duck_notes), 1)
                self.assertIn("TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH and DATA_FREE are not reported by DuckDB",
                              duck_notes[0])
                self.assertIn("fragmentation, OPTIMIZE/ANALYZE, stale statistics and rebuild advice are skipped.",
                              duck_notes[0])

    def test_duckdb_only_schema_skips_innodb_statistics_notes_and_formats_text(self):
        srv = _mariadb_server()
        rows = [
            test_schema_health.table("events", engine="DUCKDB", rows=10, data=0, index=0, free=0, schema="duck_lab"),
            test_schema_health.table("no_pk_duck", engine="DuckDB", rows=10, data=0, index=0, free=0, schema="duck_lab"),
        ]
        keys = [test_schema_health.key("events", "PRIMARY", 1, "id", schema="duck_lab")]
        report = schema_health.compute_tables(srv, test_schema_health.raw(rows, keys=keys),
                                              schemas=["duck_lab"], fresh=True)
        # No InnoDB tables -> no InnoDB statistics / stale-cache notes.
        self.assertFalse(any("InnoDB estimates" in n for n in report["notes"]))
        self.assertFalse(any("every read asks InnoDB" in n for n in report["notes"]))
        self.assertEqual(len(report["fragmentation"]), 0)

        # Missing PK DuckDB table carries null rows/size and stats_reason without AUTO_INCREMENT surrogate SQL.
        self.assertEqual(len(report["missing_primary_keys"]), 1)
        mpk = report["missing_primary_keys"][0]
        self.assertIsNone(mpk["rows"])
        self.assertIsNone(mpk["size_bytes"])
        self.assertIn("Not reported by DuckDB", mpk["stats_reason"])
        self.assertFalse(any("AUTO_INCREMENT" in f["sql"] for f in mpk["fixes"]))
        self.assertEqual(mpk["caveat"], "DuckDB keeps the primary key as table metadata and does not enforce "
                         "uniqueness, so check the key columns for duplicate values first. "
                         "Try it on a copy or a replica first.")

        # CLI text formatter handles None rows and sizes cleanly.
        text = schema_health.format_text(report)
        self.assertIn("duck_lab.no_pk_duck", text)

    def test_duckdb_unique_key_without_pk_does_not_claim_uniqueness_or_row_identification(self):
        srv = _mariadb_server()
        rows = [
            test_schema_health.table("events_uk", engine="DUCKDB", rows=10, data=0, index=0, free=0, schema="duck_lab"),
        ]
        # Metadata-only NOT NULL UNIQUE key, no PRIMARY KEY.
        keys = [test_schema_health.key("events_uk", "uk_event_id", 1, "event_id", schema="duck_lab")]
        report = schema_health.compute_tables(srv, test_schema_health.raw(rows, keys=keys), schemas=["duck_lab"])
        self.assertEqual(len(report["missing_primary_keys"]), 1)
        mpk = report["missing_primary_keys"][0]
        self.assertEqual(mpk["kind"], "not_null_unique")
        self.assertEqual(mpk["status"], "watch")
        self.assertIsNone(mpk["clustered_on"])
        self.assertNotIn("identifies each row", mpk["why"])
        self.assertNotIn("replicas can find rows by it", mpk["why"])
        self.assertIn("table metadata", mpk["why"])
        self.assertIn("does not enforce uniqueness", mpk["why"])
        self.assertIn("check the key columns for duplicate values before declaring", mpk["why"])
        self.assertIn("uk_event_id (event_id)", mpk["why"])
        self.assertIn("does not enforce uniqueness", mpk["caveat"])

    def test_engine_summary_marks_unknown_bytes_null_and_preserves_known_totals(self):
        srv = _mariadb_server()
        rows = [
            test_schema_health.table("inno_a", engine="InnoDB", rows=10, data=16384, index=0, schema="duck_lab"),
            test_schema_health.table("inno_b", engine="InnoDB", rows=20, data=32768, index=16384, schema="duck_lab"),
            test_schema_health.table("duck_a", engine="DUCKDB", rows=10, data=0, index=0, schema="duck_lab"),
            test_schema_health.table("duck_b", engine="DUCKDB", rows=10, data=0, index=0, schema="duck_lab"),
            test_schema_health.table("mem_empty", engine="MEMORY", rows=0, data=0, index=0, schema="duck_lab"),
        ]
        report = schema_health.compute_tables(srv, test_schema_health.raw(rows), schemas=["duck_lab"])
        by_engine = {e["engine"]: e for e in report["summary"]["engines"]}
        self.assertEqual(by_engine["InnoDB"], {"engine": "InnoDB", "tables": 2, "bytes": 65536})
        self.assertEqual(by_engine["DUCKDB"], {"engine": "DUCKDB", "tables": 2, "bytes": None})
        self.assertEqual(by_engine["MEMORY"], {"engine": "MEMORY", "tables": 1, "bytes": 0})
        # JSON serialization emits null for DuckDB bytes, never 0.
        decoded = {e["engine"]: e for e in json.loads(json.dumps(report))["summary"]["engines"]}
        self.assertIsNone(decoded["DUCKDB"]["bytes"])

    def test_duckdb_never_outranks_innodb_and_live_table_report_sends_no_extra_query(self):
        srv = _alisql_server()
        rows = [
            test_schema_health.table("no_pk_inno", engine="InnoDB", rows=100, data=65536, index=0, free=0, schema="duck_lab"),
            test_schema_health.table("no_pk_duck", engine="DUCKDB", rows=0, data=0, index=0, free=0, schema="duck_lab"),
        ]
        conn = _make_live_table_conn(srv, rows, [])
        report = schema_health.table_report(conn, schemas=["duck_lab"])
        tables_queries = [sql for sql, _ in conn.calls
                          if "FROM information_schema.TABLES" in sql and "COUNT(*)" not in sql]
        self.assertEqual(len(tables_queries), 1)
        self.assertEqual([m["table"] for m in report["missing_primary_keys"]], ["no_pk_inno", "no_pk_duck"])
        self.assertIsNone(report["tables"][0]["rows"])  # no_pk_duck sorts alphabetically first in tables
        self.assertEqual(report["tables"][1]["rows"], 100)

    def test_non_duckdb_tables_output_remains_byte_identical(self):
        srv = test_schema_health.server("mariadb")
        rows = [
            test_schema_health.table("customers", engine="InnoDB", rows=5000, data=245760, index=0, free=0, schema="shop"),
            test_schema_health.table("orders", engine="InnoDB", rows=50432, data=2637824, index=1589248, free=20 * MIB, schema="shop"),
            test_schema_health.table("audit_log", engine="MyISAM", rows=100, data=16384, index=4096, free=1024, schema="shop"),
        ]
        keys = [
            test_schema_health.key("customers", "PRIMARY", 1, "id", schema="shop"),
            test_schema_health.key("orders", "PRIMARY", 1, "id", schema="shop"),
            test_schema_health.key("audit_log", "PRIMARY", 1, "id", schema="shop"),
        ]
        spaces = [["shop/customers", "Single"], ["shop/orders", "Single"]]
        report = schema_health.compute_tables(srv, test_schema_health.raw(rows, keys=keys, spaces=spaces),
                                              schemas=["shop"])
        for row in report["tables"]:
            self.assertNotIn("free_bytes", row)
            self.assertNotIn("stats_reason", row)
        self.assertIn("1 table is not InnoDB: listed under missing primary keys when they lack one, "
                      "never under free space (DATA_FREE means something else for other engines).", report["notes"])
        self.assertFalse(any("DuckDB" in n for n in report["notes"]))

    def test_table_health_note_is_bounded(self):
        srv = _mariadb_server()
        rows = [test_schema_health.table("d%02d" % i, engine="DUCKDB", rows=10, data=0, index=0, schema="duck_lab")
                for i in range(6)]
        keys = [test_schema_health.key("d%02d" % i, "PRIMARY", 1, "id", schema="duck_lab") for i in range(6)]
        report = schema_health.compute_tables(srv, test_schema_health.raw(rows, keys=keys), schemas=["duck_lab"])
        note = next(n for n in report["notes"] if "DuckDB" in n)
        self.assertEqual(
            note,
            "6 DuckDB tables are in scope (duck_lab.d00, duck_lab.d01, duck_lab.d02, duck_lab.d03, duck_lab.d04 "
            "and 1 more): TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH and DATA_FREE are not reported by DuckDB "
            "(placeholder values are omitted); fragmentation, OPTIMIZE/ANALYZE, stale statistics and rebuild "
            "advice are skipped.",
        )


class TestDuckDBWorkspaceViews(unittest.TestCase):
    """Tables.tsx and Indexes.tsx keep Rebuild, Optimize/Analyze, notes and null labels safe."""

    def _read_ui(self, name):
        path = os.path.join(ROOT, "apps", "workspace", "src", name)
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_tables_view_never_offers_rebuild_or_maintenance_and_renders_not_reported(self):
        src = self._read_ui("Tables.tsx")
        rebuild_match = re.search(r"function Rebuild\([\s\S]*?\n\}\n", src)
        self.assertIsNotNone(rebuild_match)
        rebuild_src = rebuild_match.group(0)
        # Rebuild itself guards on DUCKDB before offering OPTIMIZE TABLE or ALTER TABLE ... ENGINE=InnoDB.
        guard_pos = rebuild_src.index('"DUCKDB") return null;')
        self.assertLess(guard_pos, rebuild_src.index("OPTIMIZE"))
        self.assertLess(guard_pos, rebuild_src.index("ENGINE=InnoDB"))
        self.assertIn("!rowIsDuckdb(f, report) && <Rebuild", src)

        self.assertIn("Not reported by DuckDB", src)
        self.assertIn("title={row.stats_reason || DUCKDB_NOT_REPORTED_REASON}", src)
        self.assertIn('className="cell-muted"', src)
        self.assertIn("{report.notes.filter(n => /DuckDB/i.test(n)).map", src)
        # Optimize / Analyze controls check DuckDB before offering maintenance statements.
        self.assertGreaterEqual(src.count("...(!duckdb"), 2)
        self.assertIn("{!duckdb && (", src)

    def test_indexes_view_renders_duckdb_note_and_gates_analyze_optimize(self):
        src = self._read_ui("Indexes.tsx")
        self.assertIn("const isDuckdb = (rowEngine || \"\").trim().toUpperCase() === \"DUCKDB\";", src)
        self.assertIn("...(!isDuckdb", src)
        self.assertIn("...(!actionBlockedReason", src)
        self.assertIn(".filter(n => /DuckDB/i.test(n)).map", src)


if __name__ == "__main__":
    unittest.main()
