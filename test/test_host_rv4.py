"""Review RV4 fixes: root cgroup only unlimited when read, quota wording, unknown swap-out, rate guards."""
import unittest

from myflames import host_metrics as hm
from myflames import host_rules


def _throttle(cg):
    return host_rules._check_cgroup_cpu_throttling({"cgroup": cg})


class RootCgroupTest(unittest.TestCase):
    def test_collector_root_is_unlimited_only_when_cgroup_v2_was_read(self):
        base = {'t': 0.0, 'times': {}}
        for levels, version, expected in (([], 2, 'unlimited'), (None, 2, 'unknown'), (None, 1, 'unknown'),
                                          ([], None, 'unknown')):
            with self.subTest(levels=levels, version=version):
                cg = {'path': '/', 'version': version, 'levels': levels}
                out = hm._cgroup(dict(base, cgroup=cg), dict(base, cgroup=cg), 10.0)
                self.assertEqual(out['cpu']['leaf_max_state'], expected)

    def test_rule_root_path_needs_a_read_root(self):
        ok = _throttle({"path": "/", "cpu": {"leaf_max_state": "unlimited", "max_state": "unlimited", "ancestors": []}})
        self.assertEqual(ok["status"], "ok")
        for leaf in ("unknown", None):
            with self.subTest(leaf=leaf):
                cpu = {"max_state": "unknown", "ancestors": []}
                if leaf is not None:
                    cpu["leaf_max_state"] = leaf
                self.assertEqual(_throttle({"path": "/", "cpu": cpu})["status"], "unknown")

    def test_quota_note_not_claimed_with_missing_levels(self):
        cg = {"path": "/a/b/mysql.service",
              "cpu": {"leaf_max_state": "unlimited", "max_state": "unlimited", "throttled_periods": None,
                      "throttled_usec": None, "ancestors": [{"path": "/a/b", "max_state": "unlimited"}]}}
        diag = _throttle(cg)
        self.assertEqual(diag["status"], "unknown")  # /a is missing from ancestors
        self.assertNotIn("No CPU quota (cpu.max) is active", diag["verdict"])
        self.assertIn("could not be checked", diag["verdict"])


class SwapTest(unittest.TestCase):
    def test_swap_in_with_unknown_swap_out_is_unknown(self):
        diag = host_rules._check_swap_activity({"memory": {"swap_in_pages": 5, "swap_out_pages": None,
                                                           "swap_in_per_s": 0.1, "swap_out_per_s": None}})
        self.assertEqual(diag["status"], "unknown")
        self.assertIn("5 pages in", diag["verdict"])


class RateGuardTest(unittest.TestCase):
    def test_rejected_interval_suppresses_per_source_rates(self):
        first = {'times': {'/proc/vmstat': 100.0}}
        second = {'times': {'/proc/vmstat': 101.0}}
        self.assertIsNone(hm._fxm2_elapsed(first, second, '/proc/vmstat', None))
        self.assertIsNone(hm._fxm2_elapsed(first, second, '/proc/vmstat', 0))
        self.assertEqual(hm._fxm2_elapsed(first, second, '/proc/vmstat', 10.0), 1.0)

    def test_process_io_needs_the_same_process_in_both_samples(self):
        io = {'read_bytes': 0, 'write_bytes': 0, 'syscr': 0, 'syscw': 0}
        io2 = {'read_bytes': 1000, 'write_bytes': 1000, 'syscr': 10, 'syscw': 10}
        for p1, p2, has_rates in (({'starttime': 5}, {'starttime': 5}, True), (None, {'starttime': 5}, False),
                                  ({'starttime': 5}, None, False)):
            with self.subTest(p1=p1, p2=p2):
                first = {'pid': 7, 'io': io, 'proc': p1, 'times': {}}
                second = {'pid': 7, 'io': io2, 'proc': p2, 'times': {}}
                out = hm._mysqld(first, second, 10.0, False)
                self.assertEqual(out['io'] is not None, has_rates)


if __name__ == "__main__":
    unittest.main()
