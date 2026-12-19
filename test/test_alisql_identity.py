"""AliSQL is a named product (MySQL rules) and a server can report its DuckDB engine.

Inputs are the values recorded from the lab servers in test/fixtures/duckdb
(identity.tsv, status.tsv, variables.tsv); nothing connects to a server.
Lab facts: AliSQL reports ``8.0.44-3-alisql-dev`` with the comment "Source
distribution" and a READ_ONLY ``duckdb_mode`` variable (NONE or ON); MariaDB
with the ha_duckdb plugin reports ``Duckdb_version v2.0.1`` in SHOW GLOBAL
STATUS and has no such row without the plugin.
"""
import csv
import os
import sys
import unittest
from unittest import mock

# Support both the module command and the repository's isolated test runner.
sys.path.insert(0, os.path.dirname(__file__))

from myflames import perf_common, server_info, ui, upgrade_targets
from myflames.connector import ConnectorError, MySQLConnection

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "duckdb")


def tsv(*parts):
    with open(os.path.join(FIXTURES, *parts), newline="") as handle:
        return [row for row in csv.reader(handle, delimiter="\t") if row]


def identity_of(release):
    header, values = tsv(release, "identity.tsv")[:2]
    return dict(zip(header, values))


ALISQL = identity_of("alisql-8.0.44-3")
MARIADB_118 = identity_of("mariadb-11.8.10")
MARIADB_114 = identity_of("mariadb-11.4.14")
ALISQL_VERSION = ALISQL["@@version"]
ALISQL_COMMENT = ALISQL["@@version_comment"]
OTHER_PRODUCTS = (
    ("8.4.11", "MySQL Community Server - GPL", "mysql", "MySQL"),
    ("8.4.11-11", "Percona Server (GPL), Release 11, Revision 57878ff8", "percona", "Percona Server"),
    ("8.4.11-villagesql-0.0.8", "VillageSQL Server - GPL", "villagesql", "VillageSQL"),
    ("11.8.10-MariaDB-ubu2404", "mariadb.org binary distribution", "mariadb", "MariaDB"),
)
STATUS_SQL = "SHOW GLOBAL STATUS LIKE 'Duckdb_version'"
MODE_SQL = "SHOW GLOBAL VARIABLES LIKE 'duckdb_mode'"


def recorded(release, name, file):
    return [row for row in tsv(release, file) if row[0].lower() == name.lower()]


class TestAliSQLIdentity(unittest.TestCase):
    def test_gate_bounded_build_suffixes(self):
        for suffix in ('', '-dev', '-dev-debug', '-dev-asan', '-dev-valgrind-tsan-asan-debug'):
            with self.subTest(suffix=suffix):
                version = '8.0.44-3-alisql' + suffix
                self.assertEqual(server_info.alisql_version(version), '8.0.44-3')
                self.assertEqual(server_info.server_label({'server_version': version}), 'AliSQL 8.0.44-3')
        for suffix in ('-', '-dev-', '-' + 'a' * 41, '-a-b-c-d-e-f', '-dev_debug', '-dev/asan'):
            with self.subTest(malformed=suffix):
                self.assertIsNone(server_info.alisql_version('8.0.44-3-alisql' + suffix))


    def test_recorded_alisql_is_a_named_mysql_product(self):
        self.assertEqual(ALISQL_VERSION, "8.0.44-3-alisql-dev")
        self.assertEqual(ALISQL_COMMENT, "Source distribution")
        self.assertEqual(server_info.PRODUCT_NAMES["alisql"], "AliSQL")
        self.assertEqual(server_info.product_identity(ALISQL_VERSION, ALISQL_COMMENT),
                         {"engine": "mysql", "flavor": "alisql", "product": "AliSQL"})
        self.assertEqual(server_info.product_identity(ALISQL_VERSION.upper(), ""),
                         {"engine": "mysql", "flavor": "alisql", "product": "AliSQL"})

    def test_version_only_identity_is_not_percona(self):
        self.assertIsNone(server_info._PERCONA_RELEASE.match(ALISQL_VERSION))
        identity = server_info.identity_from_version(ALISQL_VERSION)
        self.assertEqual((identity["engine"], identity["flavor"], identity["product"]),
                         ("mysql", "alisql", "AliSQL"))
        self.assertEqual(server_info.identity_from_version("8.0.44-3")["flavor"], "percona")

    def test_release_bounds(self):
        self.assertEqual(server_info.alisql_version(ALISQL_VERSION), "8.0.44-3")
        self.assertEqual(server_info.alisql_version("8.0.44-alisql"), "8.0.44")
        self.assertEqual(server_info.alisql_version(" 8.0.44-3-ALISQL-dev "), "8.0.44-3")
        for bad in (None, "", "8.0.44", "8.0.44-3", "8.4.11-11", "alisql", "8.0.44-3-alisql-dev;x",
                    "8.0.44-3-alisql-dev\x1b[31m", "8.0.44-3-alisql-" + "a" * 41,
                    "8.0.44-3-alisql-" + "a" * 500, "x" * 500 + "-alisql", "8.0.44-3-alisqlx",
                    "8.0.44-3-alisql-dev-extra\u00e9", "8.0.44-1234567-alisql"):
            with self.subTest(version=bad):
                self.assertIsNone(server_info.alisql_version(bad))

    def test_labels(self):
        report = {"flavor": "alisql", "server_product": "AliSQL", "server_version": ALISQL_VERSION}
        self.assertEqual(server_info.product_name(report), "AliSQL")
        self.assertEqual(server_info.server_label(report), "AliSQL 8.0.44-3")
        self.assertEqual(server_info.server_label({"server_version": ALISQL_VERSION}), "AliSQL 8.0.44-3")
        self.assertEqual(server_info.server_label(
            {"flavor": "alisql", "server_product": "AliSQL", "server_version": "8.0.44-3-alisql-" + "a" * 41}),
            "AliSQL ?")
        self.assertEqual(server_info.server_label({"flavor": "alisql", "server_version": None}), "AliSQL ?")

    def test_unsupported_version_note_follows_the_mysql_floor(self):
        note = server_info.unsupported_version_note("5.6.30-3-alisql-dev", ALISQL_COMMENT)
        self.assertIn("MySQL 5.7 or later, including AliSQL 5.7", note)
        self.assertIn("this server is AliSQL 5.6.30-3-alisql-dev", note)
        self.assertIsNone(server_info.unsupported_version_note(ALISQL_VERSION, ALISQL_COMMENT))

    def test_other_products_are_unchanged(self):
        for version, comment, flavor, product in OTHER_PRODUCTS:
            with self.subTest(product=product):
                identity = server_info.product_identity(version, comment)
                self.assertEqual((identity["flavor"], identity["product"]), (flavor, product))
        self.assertEqual(server_info.product_identity("8.4.11", "Readyset")["flavor"], "readyset")
        self.assertEqual(server_info.product_identity("8.4.11-11", "Percona XtraDB Cluster (GPL)")["product"],
                         "Percona XtraDB Cluster")
        self.assertEqual(server_info.product_identity(MARIADB_118["@@version"],
                                                      MARIADB_118["@@version_comment"])["flavor"], "mariadb")
        # A MariaDB version text never becomes AliSQL, whatever else it says.
        self.assertEqual(server_info.product_identity("11.8.10-MariaDB-alisql", "")["flavor"], "mariadb")
        self.assertEqual(server_info.server_label({"server_product": "MariaDB", "server_version": "11.8.10"}),
                         "MariaDB 11.8.10")

    def test_reports_carry_alisql_through_unchanged(self):
        fields = perf_common.identity_fields("mysql", ALISQL_VERSION, ALISQL_COMMENT)
        self.assertEqual(fields, {"flavor": "alisql", "server_product": "AliSQL"})
        self.assertNotIn("server_base", fields)
        server = perf_common.Server({"version": ALISQL_VERSION, "version_comment": ALISQL_COMMENT,
                                     "performance_schema": "ON"}, {})
        self.assertEqual((server.engine, server.flavor, server.product), ("mysql", "alisql", "AliSQL"))
        report = perf_common.base_report("test-1.0", server)
        self.assertEqual((report["flavor"], report["server_product"], report["server_version"]),
                         ("alisql", "AliSQL", ALISQL_VERSION))
        self.assertNotIn("server_base", report)
        self.assertNotIn("duckdb", report)


class TestDuckDBFacetFrom(unittest.TestCase):
    def test_routes(self):
        mariadb = server_info.product_identity(MARIADB_118["@@version"], MARIADB_118["@@version_comment"])
        alisql = server_info.product_identity(ALISQL_VERSION, ALISQL_COMMENT)
        self.assertEqual(server_info.duckdb_route(mariadb), "mariadb-plugin")
        self.assertEqual(server_info.duckdb_route(alisql), "alisql")
        for version, comment, flavor, _product in OTHER_PRODUCTS:
            if flavor != "mariadb":
                self.assertIsNone(server_info.duckdb_route(server_info.product_identity(version, comment)))
        self.assertIsNone(server_info.duckdb_route(None))

    def test_mariadb_plugin_reads_the_recorded_status_row(self):
        for release in ("mariadb-11.8.10", "mariadb-11.4.14"):
            rows = recorded(release, "Duckdb_version", "status.tsv")
            self.assertEqual(rows, [["Duckdb_version", "v2.0.1"]])
            self.assertEqual(server_info.duckdb_facet_from("mariadb-plugin", rows),
                             {"route": "mariadb-plugin", "enabled": True, "duckdb_version": "2.0.1"})
        self.assertEqual(server_info.duckdb_facet_from("mariadb-plugin", []),
                         {"route": "mariadb-plugin", "enabled": False, "duckdb_version": None})
        self.assertEqual(server_info.duckdb_facet_from("mariadb-plugin", [["Duckdb_version", "2.0.1"]])
                         ["duckdb_version"], "2.0.1")
        for odd in ("", "v2.0", "v2.0.1-dev", "v2.0.1\x1b[31m", "v" + "1" * 100 + ".0.1", "latest"):
            with self.subTest(value=odd):
                facet = server_info.duckdb_facet_from("mariadb-plugin", [["Duckdb_version", odd]])
                self.assertEqual((facet["enabled"], facet["duckdb_version"]), (True, None))

    def test_alisql_reads_duckdb_mode(self):
        rows = recorded("alisql-8.0.44-3", "duckdb_mode", "variables.tsv")
        self.assertEqual(rows, [["duckdb_mode", "ON"]])
        self.assertEqual(server_info.duckdb_facet_from("alisql", rows),
                         {"route": "alisql", "enabled": True, "duckdb_version": None})
        # duckdb_mode is an enum of NONE and ON; other values are unknown (review r-b1).
        for value, enabled in (("on", True), (" ON ", True), ("NONE", False), ("none", False), ("OFF", None),
                               ("AUTO", None), ("", None)):
            with self.subTest(value=value):
                self.assertIs(server_info.duckdb_facet_from("alisql", [["duckdb_mode", value]])["enabled"], enabled)

    def test_unknown_shapes_never_guess(self):
        unknown = {"route": "alisql", "enabled": None, "duckdb_version": None}
        self.assertEqual(server_info.duckdb_facet_from("alisql", []), unknown)
        self.assertEqual(server_info.duckdb_facet_from("alisql", [["duckdb_mode"]]), unknown)
        self.assertEqual(server_info.duckdb_facet_from("alisql", [["other", "ON"]]), unknown)
        self.assertEqual(server_info.duckdb_facet_from("alisql", [["duckdb_mode", None]]), unknown)
        self.assertEqual(server_info.duckdb_facet_from("alisql", None), unknown)
        self.assertEqual(server_info.duckdb_facet_from("other", [["Duckdb_version", "v2.0.1"]]),
                         {"route": "other", "enabled": None, "duckdb_version": None})
        self.assertEqual(server_info.duckdb_facet_from(None, [["duckdb_mode", "ON"]])["enabled"], None)


class FakeServer(object):
    """Patches MySQLConnection.run: identity reads, then the recorded answers."""

    def __init__(self, version, comment, answers=None, failure=None):
        self.answers = {"SELECT @@version": version + "\n", "SELECT @@version_comment": comment + "\n",
                        "SHOW DATABASES": "shop\n"}
        self.answers.update(answers or {})
        self.failure = failure
        self.sent = []
        self.timeouts = []

    def run(self, sql, **kwargs):
        self.sent.append(sql)
        self.timeouts.append(kwargs.get("timeout"))
        if sql in (STATUS_SQL, MODE_SQL) and self.failure:
            raise ConnectorError(self.failure)
        return self.answers[sql]

    def connection(self):
        return MySQLConnection(host="identity.invalid", user="test")

    def patched(self):
        return mock.patch.object(MySQLConnection, "run", side_effect=self.run)

    def facet_sent(self):
        return [sql for sql in self.sent if sql in (STATUS_SQL, MODE_SQL)]


MARIADB_ANSWER = {STATUS_SQL: "Duckdb_version\tv2.0.1\n"}
ALISQL_ANSWER = {MODE_SQL: "duckdb_mode\tON\n"}


class TestDuckDBFacetConnection(unittest.TestCase):
    def test_no_query_for_mysql_percona_and_villagesql(self):
        for version, comment, flavor, product in OTHER_PRODUCTS:
            if flavor == "mariadb":
                continue
            with self.subTest(product=product):
                fake = FakeServer(version, comment)
                with fake.patched():
                    self.assertIsNone(fake.connection().duckdb_facet())
                self.assertEqual(fake.facet_sent(), [])

    def test_mariadb_runs_the_exact_status_statement_and_caches(self):
        for identity in (MARIADB_118, MARIADB_114):
            with self.subTest(version=identity["@@version"]):
                fake = FakeServer(identity["@@version"], identity["@@version_comment"], MARIADB_ANSWER)
                conn = fake.connection()
                with fake.patched():
                    facet = conn.duckdb_facet()
                    self.assertEqual(facet, {"route": "mariadb-plugin", "enabled": True, "duckdb_version": "2.0.1"})
                    sent = len(fake.sent)
                    self.assertEqual(conn.duckdb_facet(), facet)
                self.assertEqual(fake.facet_sent(), [STATUS_SQL])
                self.assertEqual(len(fake.sent), sent, "the second call sends nothing")

    def test_mariadb_without_the_plugin_has_no_row(self):
        fake = FakeServer(MARIADB_118["@@version"], MARIADB_118["@@version_comment"], {STATUS_SQL: ""})
        with fake.patched():
            self.assertEqual(fake.connection().duckdb_facet(),
                             {"route": "mariadb-plugin", "enabled": False, "duckdb_version": None})

    def test_alisql_runs_the_exact_variable_statement_and_caches(self):
        fake = FakeServer(ALISQL_VERSION, ALISQL_COMMENT, ALISQL_ANSWER)
        conn = fake.connection()
        with fake.patched():
            facet = conn.duckdb_facet()
            sent = len(fake.sent)
            self.assertEqual(conn.duckdb_facet(), facet)
        self.assertEqual(facet, {"route": "alisql", "enabled": True, "duckdb_version": None})
        self.assertEqual(fake.facet_sent(), [MODE_SQL])
        self.assertEqual(len(fake.sent), sent)

    def test_identity_arguments_avoid_metadata_reads(self):
        fake = FakeServer(ALISQL_VERSION, ALISQL_COMMENT, ALISQL_ANSWER)
        with fake.patched():
            facet = fake.connection().duckdb_facet(ALISQL_VERSION, ALISQL_COMMENT)
        self.assertTrue(facet["enabled"])
        self.assertEqual(fake.sent, [MODE_SQL])

    def test_no_answer_is_unknown_on_every_route(self):
        # Review rr-b1: None (no answer) differs from [] (no Duckdb_version row).
        for route in ("mariadb-plugin", "alisql"):
            with self.subTest(route=route):
                self.assertIsNone(server_info.duckdb_facet_from(route, None)["enabled"])
        self.assertFalse(server_info.duckdb_facet_from("mariadb-plugin", [])["enabled"])

    def test_malformed_mariadb_rows_are_unknown(self):
        # Review r-b1: rows that are not (name, value) pairs are no evidence either way.
        for answer in ("Duckdb_version\n", "Something\telse\n", "a\tb\tc\n"):
            with self.subTest(answer=answer):
                fake = FakeServer(MARIADB_118["@@version"], MARIADB_118["@@version_comment"], {STATUS_SQL: answer})
                with fake.patched():
                    self.assertIsNone(fake.connection().duckdb_facet()["enabled"])

    def test_cache_is_kept_per_route_and_version(self):
        # Review r-b1: a facet cached for one identity is never returned for another.
        fake = FakeServer(ALISQL_VERSION, ALISQL_COMMENT, dict(ALISQL_ANSWER, **MARIADB_ANSWER))
        conn = fake.connection()
        with fake.patched():
            first = conn.duckdb_facet(ALISQL_VERSION, ALISQL_COMMENT)
            second = conn.duckdb_facet(MARIADB_118["@@version"], MARIADB_118["@@version_comment"])
            again = conn.duckdb_facet(MARIADB_118["@@version"], MARIADB_118["@@version_comment"])
        self.assertEqual(first["route"], "alisql")
        self.assertEqual(second, {"route": "mariadb-plugin", "enabled": True, "duckdb_version": "2.0.1"})
        self.assertEqual(again, second)
        self.assertEqual(fake.facet_sent(), [MODE_SQL, STATUS_SQL])

    def test_timeout_reaches_the_client(self):
        fake = FakeServer(ALISQL_VERSION, ALISQL_COMMENT, ALISQL_ANSWER)
        with fake.patched():
            fake.connection().duckdb_facet(ALISQL_VERSION, ALISQL_COMMENT, timeout=5)
        self.assertEqual([t for sql, t in zip(fake.sent, fake.timeouts) if sql == MODE_SQL], [5])

    def test_connector_error_gives_unknown_and_is_cached(self):
        for version, comment, route, sql in (
                (ALISQL_VERSION, ALISQL_COMMENT, "alisql", MODE_SQL),
                (MARIADB_118["@@version"], MARIADB_118["@@version_comment"], "mariadb-plugin", STATUS_SQL)):
            with self.subTest(route=route):
                fake = FakeServer(version, comment, failure="ERROR 1227 (42000): Access denied")
                conn = fake.connection()
                with fake.patched():
                    expected = {"route": route, "enabled": None, "duckdb_version": None}
                    self.assertEqual(conn.duckdb_facet(), expected)
                    self.assertEqual(conn.duckdb_facet(), expected)
                self.assertEqual(fake.facet_sent(), [sql])


class TestUpgradeTargetsWithholdForAliSQL(unittest.TestCase):
    LAYOUT = {"version": ALISQL_VERSION, "version_comment": ALISQL_COMMENT,
              "basedir": "/usr/local/alisql", "plugin_dir": "/usr/local/alisql/lib/plugin"}

    def test_report_withholds_targets_like_villagesql(self):
        report = upgrade_targets.build_report(dict(self.LAYOUT))
        self.assertEqual((report["server"]["flavor"], report["server"]["product"]), ("alisql", "AliSQL"))
        self.assertEqual(report["targets"], [])
        self.assertEqual(report["source"]["kind"], "none")
        self.assertEqual(report["source"]["label"],
                         "AliSQL publishes its own releases; upgrade targets are not listed here.")
        self.assertEqual(report["guidance"],
                         {"text": "Use AliSQL release and upgrade guidance for this server.",
                          "command": None, "url": None})

    def test_packaging_is_not_identified(self):
        method = upgrade_targets.install_method(dict(self.LAYOUT))
        self.assertEqual(method["label"], "AliSQL packaging (not identified)")
        self.assertEqual(method["method"], "unknown")

    def test_upgrade_targets_reads_no_mysql_release_page(self):
        fetched = []

        def fetch(url, *args, **kwargs):
            fetched.append(url)
            raise AssertionError("AliSQL must not read MySQL release pages")

        conn = mock.Mock()
        with mock.patch.object(upgrade_targets, "read_layout", return_value=dict(self.LAYOUT)):
            report = upgrade_targets.upgrade_targets(conn, fetch=fetch)
        self.assertEqual(fetched, [])
        self.assertEqual(report["targets"], [])


class TestConnectionTestCarriesDuckDB(unittest.TestCase):
    def connection_test(self, version, comment, answers=None, failure=None):
        fake = FakeServer(version, comment, answers, failure)
        with fake.patched():
            return ui._connection_test_report(fake.connection(), {}, None), fake

    def test_alisql(self):
        result, fake = self.connection_test(ALISQL_VERSION, ALISQL_COMMENT, ALISQL_ANSWER)
        self.assertEqual((result["engine"], result["flavor"], result["product"]), ("mysql", "alisql", "AliSQL"))
        self.assertNotIn("server_base", result)
        self.assertEqual(result["duckdb"], {"route": "alisql", "enabled": True, "duckdb_version": None})
        self.assertEqual(fake.facet_sent(), [MODE_SQL])

    def test_mariadb_plugin_version(self):
        result, fake = self.connection_test(MARIADB_118["@@version"], MARIADB_118["@@version_comment"],
                                            MARIADB_ANSWER)
        self.assertEqual(result["duckdb"], {"route": "mariadb-plugin", "enabled": True, "duckdb_version": "2.0.1"})
        self.assertEqual(fake.facet_sent(), [STATUS_SQL])

    def test_unreadable_facet_is_unknown_not_a_failed_test(self):
        result, _fake = self.connection_test(ALISQL_VERSION, ALISQL_COMMENT, failure="ERROR 1227 (42000): denied")
        self.assertEqual(result["duckdb"], {"route": "alisql", "enabled": None, "duckdb_version": None})
        self.assertEqual(result["databases"], ["shop"])

    def test_other_products_carry_no_duckdb_key_and_send_no_facet_query(self):
        for version, comment, flavor, product in OTHER_PRODUCTS:
            if flavor == "mariadb":
                continue
            with self.subTest(product=product):
                answers = {"SELECT @@villagesql_server_version": "mysql-8.4_0.0.8\n"}
                result, fake = self.connection_test(version, comment, answers)
                self.assertEqual(result["flavor"], flavor)
                self.assertNotIn("duckdb", result)
                self.assertEqual(fake.facet_sent(), [])


if __name__ == "__main__":
    unittest.main()
