"""Engine-specific host comparisons: MR W1-W4 and RV-E2 CPU snapshot."""
import copy
import unittest

from myflames import host_rules


BASE_HOST = {
    "host": {"cpus": 4},
    "mysqld": {"pid": 1234, "limits": {"open_files": {"soft": 10000, "hard": 10000}}},
    "cpu": {"procs_running": 3},
    "kernel": {"net.core.somaxconn": 4096},
    "network": {"listen_overflows": 0},
    "unreadable": [],
}


def make_host(**edits):
    h = copy.deepcopy(BASE_HOST)
    for k, v in edits.items():
        if isinstance(v, dict) and isinstance(h.get(k), dict):
            h[k].update(v)
        else:
            h[k] = v
    return h


def by_key(diagnostics):
    return dict((d["key"], d) for d in diagnostics)


def make_sql(version="8.4.13", **variables):
    maria = "MariaDB" in version
    result = {
        "variables": {
            "version": version,
            "version_comment": "MariaDB Server" if maria else "MySQL Community Server - GPL",
            "max_connections": "151",
            "table_open_cache": "2000" if maria else "4000",
            "open_files_limit": "10000",
            "back_log": "80" if maria else "151",
        },
        "status": {"Threads_running": "2"},
    }
    if maria:
        result["variables"].update({
            "extra_max_connections": "1", "table_open_cache_instances": "8", "slave_parallel_threads": "4",
        })
        result["status"]["Slaves_running"] = "0"
    result["variables"].update(variables)
    return result


def check(key, sql, host=None):
    return by_key(host_rules.cross_checks(make_host() if host is None else host, sql))[key]


class OpenFilesTests(unittest.TestCase):
    KEY = "open_files_limit_vs_os"

    def test_mariadb_instances_extra_connections_and_constant(self):
        # 30 + 151 + 1 + 2000 * 2 * 8 = 32182, not MySQL's 4161.
        d = check(self.KEY, make_sql("11.4.11-MariaDB"))
        self.assertEqual(d["status"], "watch")
        self.assertEqual(by_key(d["numbers"])["server_target"]["value"], 32182)
        settings = {s["name"] for s in d["settings"]}
        self.assertTrue({"extra_max_connections", "table_open_cache_instances"} <= settings)

    def test_mariadb_connection_term_and_explicit_limit(self):
        for limit, expected in (("0", 10000), ("20000", 20000)):
            with self.subTest(limit=limit):
                sql = make_sql("10.11.17-MariaDB", max_connections="1000", extra_max_connections="1000",
                               table_open_cache="400", table_open_cache_instances="1", open_files_limit=limit)
                host = make_host(mysqld={"limits": {"open_files": {"soft": 20000, "hard": 20000}}})
                d = check(self.KEY, sql, host)
                self.assertEqual(by_key(d["numbers"])["server_target"]["value"], expected)

    def test_mysql_zero_default_and_explicit_limit(self):
        for limit, expected in (("0", 5000), ("1024", 1024), ("9000", 9000)):
            with self.subTest(limit=limit):
                d = check(self.KEY, make_sql(max_connections="151", table_open_cache="400", open_files_limit=limit))
                self.assertEqual(by_key(d["numbers"])["server_target"]["value"], expected)
        self.assertIn("or 5000 when open_files_limit is 0", host_rules.RULES[self.KEY]["why"])

    def test_mysql_does_not_multiply_cache_instances(self):
        d = check(self.KEY, make_sql(open_files_limit="4096", table_open_cache_instances="8", extra_max_connections="1000"))
        self.assertEqual(by_key(d["numbers"])["server_target"]["value"], 8161)

    def test_soft_below_hard_and_target_is_not_ok(self):
        # Regression W2: the failed request leaves the original soft limit, not 4096.
        host = make_host(mysqld={"limits": {"open_files": {"soft": 1024, "hard": 4096}}})
        sql = make_sql(max_connections="1000", table_open_cache="400", open_files_limit="1024")
        d = check(self.KEY, sql, host)
        self.assertEqual(by_key(d["numbers"])["server_target"]["value"], 5000)
        self.assertEqual(d["status"], "watch")
        self.assertIn("original soft limit", d["verdict"])
        self.assertNotIn("Capped at OS hard", d["headline"])

    def test_target_comparison_does_not_require_hard_limit_exhaustion(self):
        host = make_host(mysqld={"limits": {"open_files": {"soft": 2048, "hard": 10000}}})
        d = check(self.KEY, make_sql(open_files_limit="2048"), host)
        self.assertEqual(d["status"], "watch")
        self.assertNotIn("hard limit fails", d["verdict"])

    def test_missing_formula_inputs_are_unknown_not_partial_targets(self):
        for version, names in (
            ("8.4.13", ("max_connections", "table_open_cache", "open_files_limit")),
            ("11.4.11-MariaDB", ("max_connections", "table_open_cache", "open_files_limit",
                                 "extra_max_connections", "table_open_cache_instances")),
        ):
            for name in names:
                for value in (None, "unreadable"):
                    with self.subTest(version=version, missing=name, value=value):
                        sql = make_sql(version, **{name: value})
                        d = check(self.KEY, sql)
                        self.assertEqual(d["status"], "unknown")
                        self.assertIn(name, d["verdict"])
                        self.assertNotIn("server_target", by_key(d["numbers"]))

    def test_unknown_identity_or_version_never_uses_mysql_fallback(self):
        for edits in ({"version": ""}, {"version": "unreadable"}):
            with self.subTest(edits=edits):
                d = check(self.KEY, make_sql(**edits))
                self.assertEqual(d["status"], "unknown")
                self.assertIn("Target unknown", d["verdict"])

    def test_known_soft_limit_mismatch_survives_unknown_target(self):
        host = make_host(mysqld={"limits": {"open_files": {"soft": 1024, "hard": 4096}}})
        d = check(self.KEY, make_sql(table_open_cache=None), host)
        self.assertEqual(d["status"], "problem")
        self.assertIn("Target unknown", d["verdict"])


class BacklogTests(unittest.TestCase):
    KEY = "back_log_vs_somaxconn"

    def test_default_boundaries_and_integer_division(self):
        cases = (
            ("5.7.9", 80), ("5.7.44", 80),
            ("8.0.0", 80), ("8.0.2", 80), ("8.0.3", 151), ("8.0.11", 151),
            ("8.0.46", 151), ("8.4.0", 151), ("9.0.0", 151),
            ("9.1.0", 151), ("9.2.0", 151), ("9.3.2", 151), ("9.4.0", 10000), ("9.7.0", 10000),
            ("10.11.17-MariaDB", 80), ("11.4.11-MariaDB", 80),
            ("11.8.7-MariaDB", 80), ("13.0.1-MariaDB", 80),
        )
        for version, default in cases:
            with self.subTest(version=version):
                d = check(self.KEY, make_sql(version, back_log=str(default)))
                self.assertEqual(by_key(d["numbers"])["default_back_log"]["value"], default)
                self.assertIn("matches", d["verdict"])
                self.assertIn("default", d["verdict"])
                self.assertEqual(d["settings"][0]["default"], str(default))

    def test_autosize_caps_and_zero_resolution(self):
        for version, expected in (("5.7.44", 900), ("8.0.2", 900), ("8.0.3", 65535),
                                  ("9.3.2", 65535), ("9.4.0", 65535), ("11.4.11-MariaDB", 900)):
            with self.subTest(version=version):
                host = make_host(kernel={"net.core.somaxconn": 100000})
                d = check(self.KEY, make_sql(version, back_log="0", max_connections="100000"), host)
                self.assertEqual(d["value"], expected)
                self.assertEqual(by_key(d["numbers"])["back_log"]["value"], 0)
                self.assertEqual(by_key(d["numbers"])["autosized_back_log"]["value"], expected)
                self.assertIn("autosizes", d["verdict"])

    def test_94_default_cap_is_configuration_fact(self):
        sql = make_sql("9.4.0", back_log="10000", max_connections=None)
        d = check(self.KEY, sql)
        self.assertEqual(d["status"], "watch")
        self.assertEqual(d["value"], 4096)
        self.assertIn("matches the MySQL 9.4.0 default", d["verdict"])
        self.assertIn("configuration fact", d["verdict"])
        self.assertIn("Raise net.core.somaxconn", d["recommendation"]["text"])

    def test_overflows_still_reported_with_default_context(self):
        d = check(self.KEY, make_sql("9.4.0", back_log="10000"), make_host(network={"listen_overflows": 3}))
        self.assertEqual(d["status"], "problem")
        self.assertIn("default", d["verdict"])

    def test_nondefault_value_is_not_presented_as_default(self):
        d = check(self.KEY, make_sql("9.3.2", back_log="10000"))
        self.assertIn("this value differs", d["verdict"])
        self.assertNotIn("matches", d["verdict"])

    def test_missing_default_inputs_are_explicit_and_zero_is_unknown(self):
        for edits in ({"version": ""}, {"max_connections": None}):
            with self.subTest(edits=edits):
                sql = make_sql(**edits)
                d = check(self.KEY, sql)
                self.assertIn("default is unknown", d["verdict"])
                self.assertIsNone(d["settings"][0]["default"])
                sql["variables"]["back_log"] = "0"
                d = check(self.KEY, sql)
                self.assertEqual(d["status"], "unknown")
                self.assertIn("Cannot resolve back_log=0", d["verdict"])

    def test_missing_host_or_sql_comparison_inputs_are_unknown(self):
        for host, sql in (
            (make_host(kernel={"net.core.somaxconn": None}), make_sql()),
            (make_host(network={"listen_overflows": None}), make_sql()),
            (make_host(), make_sql(back_log=None)),
        ):
            with self.subTest(host=host, sql=sql):
                self.assertEqual(check(self.KEY, sql, host)["status"], "unknown")


class ThreadsRunningTests(unittest.TestCase):
    KEY = "threads_running_vs_cpus"

    def test_snapshot_matrix_never_claims_cpu_problem(self):
        for threads, runnable, expected in ((2, 3, "ok"), (4, 4, "ok"), (12, 3, "watch"),
                                             (2, 9, "watch"), (12, 9, "watch"), (10000, 10000, "watch")):
            with self.subTest(threads=threads, runnable=runnable):
                sql = make_sql()
                sql["status"]["Threads_running"] = str(threads)
                d = check(self.KEY, sql, make_host(cpu={"procs_running": runnable}))
                self.assertEqual(d["status"], expected)
                self.assertIn("Single-sample", d["verdict"])
                self.assertIn("waiting sessions", d["verdict"])
                self.assertIn("other processes", d["verdict"])
                self.assertNotIn("contending", d["verdict"])
                self.assertNotIn("mostly waiting", d["verdict"])

    def test_mariadb_primary_and_stopped_replica_do_not_subtract(self):
        sql = make_sql("11.4.11-MariaDB")
        sql["status"].update({"Threads_running": "6", "Slaves_running": "0"})
        d = check(self.KEY, sql)
        self.assertEqual(d["status"], "watch")
        self.assertEqual(d["value"], 6)
        self.assertIn("no parallel workers were subtracted", d["verdict"])

    def test_mariadb_running_replica_subtracts_pool_once(self):
        for slaves in (1, 2):
            with self.subTest(slaves=slaves):
                sql = make_sql("11.4.11-MariaDB")
                sql["status"].update({"Threads_running": "6", "Slaves_running": str(slaves)})
                d = check(self.KEY, sql)
                self.assertEqual(d["status"], "ok")
                self.assertEqual(d["value"], 2)
                self.assertIn("replica I/O and SQL threads remain counted", d["verdict"])
                self.assertNotIn("always counted", str(d))

    def test_unknown_worker_inputs_never_silently_subtract(self):
        for missing in ("Slaves_running", "slave_parallel_threads"):
            with self.subTest(missing=missing):
                sql = make_sql("11.4.11-MariaDB")
                sql["status"].update({"Threads_running": "6", "Slaves_running": "1"})
                del sql["status" if missing == "Slaves_running" else "variables"][missing]
                d = check(self.KEY, sql)
                self.assertEqual(d["status"], "unknown")
                self.assertIn(missing, d["verdict"])

    def test_zero_workers_needs_no_replication_adjustment(self):
        sql = make_sql("11.4.11-MariaDB", slave_parallel_threads="0")
        sql["status"].pop("Slaves_running")
        sql["status"]["Threads_running"] = "6"
        self.assertEqual(check(self.KEY, sql)["value"], 6)

    def test_inconsistent_worker_count_is_unknown(self):
        sql = make_sql("11.4.11-MariaDB")
        sql["status"].update({"Threads_running": "2", "Slaves_running": "1"})
        self.assertEqual(check(self.KEY, sql)["status"], "unknown")

    def test_mysql_does_not_subtract_mariadb_workers(self):
        sql = make_sql(slave_parallel_threads="4")
        sql["status"].update({"Threads_running": "6", "Slaves_running": "1"})
        d = check(self.KEY, sql)
        self.assertEqual(d["value"], 6)
        self.assertEqual(d["status"], "watch")

    def test_missing_engine_or_version_does_not_guess_thread_accounting(self):
        for edits in ({"version": ""},):
            with self.subTest(edits=edits):
                self.assertEqual(check(self.KEY, make_sql(**edits))["status"], "unknown")


if __name__ == "__main__":
    unittest.main()


class DistributionBuildIdentityTests(unittest.TestCase):
    def test_distribution_builds_are_identified(self):
        for version, comment, engine in (("8.0.40-0ubuntu0.24.04.1", "(Ubuntu)", "mysql"),
                                         ("8.0.41", "Source distribution", "mysql"),
                                         ("10.11.6-MariaDB-0+deb12u1", "Debian 12", "mariadb")):
            with self.subTest(version=version):
                got = host_rules._f1_engine_identity({"version": version, "version_comment": comment})
                self.assertEqual(got[0], engine)
        self.assertIsNone(host_rules._f1_engine_identity({})[0])
