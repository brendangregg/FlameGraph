"""Focused regression tests for the F3 host memory sizing estimate."""
import unittest

from myflames import host_rules


def make_host():
    return {
        "memory": {"total_bytes": 8 * (1 << 30)},
        "cgroup": {
            "memory": {
                "max_bytes": None,
                "max_state": "unlimited",
                "high_bytes": None,
                "high_state": "unlimited",
            }
        },
        "mysqld": {"rss_anon_bytes": None, "rss_file_bytes": None},
        "unreadable": [],
    }


def make_mysql_sql(version="8.4.13"):
    return {
        "variables": {
            "version": version,
            "version_comment": "MySQL Community Server - GPL",
            "innodb_buffer_pool_size": str(4 * (1 << 30)),
            "innodb_log_buffer_size": str(16 * (1 << 20)),
            "key_buffer_size": str(8 * (1 << 20)),
            "internal_tmp_mem_storage_engine": "TempTable",
            "temptable_max_ram": str(256 * (1 << 20)),
            "sort_buffer_size": str(256 * 1024),
            "join_buffer_size": str(256 * 1024),
            "read_buffer_size": str(128 * 1024),
            "read_rnd_buffer_size": str(256 * 1024),
            "thread_stack": str(1024 * 1024),
            "net_buffer_length": str(16 * 1024),
            "log_bin": "OFF",
            "max_connections": "151",
        },
        "status": {},
    }


def by_key(diagnostics):
    return {item["key"]: item for item in diagnostics}


class MemoryBudgetF3Tests(unittest.TestCase):
    def diagnose(self, host=None, sql=None):
        return by_key(host_rules.cross_checks(host or make_host(), sql or make_mysql_sql()))[
            "memory_budget_vs_host"
        ]

    def test_memory_budget_is_described_as_a_sizing_estimate(self):
        d = self.diagnose()
        self.assertEqual(d["status"], "ok")
        self.assertIn("sizing estimate", d["headline"].lower())
        self.assertNotIn("upper bound", d["verdict"].lower())
        self.assertIn("not an upper bound", d["why"].lower())
        self.assertIn("several join or sort buffers per query", d["why"].lower())
        self.assertIn("temptable mmap", d["why"].lower())
        self.assertIn("other server memory", d["why"].lower())

    def test_over_ceiling_sizing_estimate_is_watch_not_oom_prediction(self):
        sql = make_mysql_sql()
        sql["variables"]["max_connections"] = "3000"
        d = self.diagnose(sql=sql)
        self.assertEqual(d["status"], "watch")
        self.assertNotIn("run out of memory", d["verdict"].lower())
        self.assertIn("not an upper bound", d["recommendation"]["caveat"].lower())

    def test_global_buffers_above_ram_are_watch(self):
        sql = make_mysql_sql()
        sql["variables"]["innodb_buffer_pool_size"] = str(12 * (1 << 30))
        d = self.diagnose(sql=sql)
        self.assertEqual(d["status"], "watch")

    def test_mysql_8011_temptable_ram_is_counted_when_present(self):
        sql = make_mysql_sql("8.0.11")
        d = self.diagnose(sql=sql)
        self.assertEqual(d["status"], "ok")
        global_number = next(n for n in d["numbers"] if n["key"] == "global_bytes")
        self.assertGreaterEqual(global_number["value"], 256 * (1 << 20))


if __name__ == "__main__":
    unittest.main()
