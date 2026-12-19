"""The host metrics summary reports mysqld's whole resident set (VmRSS), not anon plus file only."""
import unittest

from myflames import host_rules


def _rss(mysqld):
    metrics = host_rules._host_metrics_list({"mysqld": mysqld}, [])
    return [m for m in metrics if m.get("key") == "host_mysqld_rss"]


class SummaryRssTest(unittest.TestCase):
    def test_vmrss_is_the_total(self):
        rows = _rss({"vm_rss_bytes": 900, "rss_anon_bytes": 500, "rss_file_bytes": 100, "rss_shmem_bytes": 300})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], 900)

    def test_parts_add_shmem_when_vmrss_is_missing(self):
        rows = _rss({"rss_anon_bytes": 500, "rss_file_bytes": 100, "rss_shmem_bytes": 300})
        self.assertEqual(rows[0]["value"], 900)

    def test_unknown_when_a_part_is_missing(self):
        rows = _rss({"rss_anon_bytes": 500, "rss_file_bytes": 100})
        self.assertTrue(not rows or rows[0]["value"] is None)


if __name__ == "__main__":
    unittest.main()
