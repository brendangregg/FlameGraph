"""Raw swap and per-level cgroup CPU diagnostics."""
import unittest

from myflames import host_rules


def cpu_host(leaf_state="unlimited", ancestors=None, path="/system.slice/mysql.service"):
    return {"cgroup": {"path": path, "cpu": {"leaf_max_state": leaf_state, "ancestors": ancestors}}}


def level(path, state, periods=None, usec=None):
    return {"path": path, "max_state": state, "throttled_periods": periods, "throttled_usec": usec}


def cpu_diag(host):
    return host_rules._check_cgroup_cpu_throttling(host)


class RawCountersTest(unittest.TestCase):
    def test_lab_unlimited_levels_without_counters(self):
        d = cpu_diag(cpu_host(ancestors=[level('/system.slice', 'unlimited')]))
        self.assertEqual(d['status'], 'ok')
        self.assertIn('cannot be CPU-throttled', d['verdict'])

    def test_parent_throttled_and_leaf_unknown(self):
        d = cpu_diag(cpu_host(ancestors=[level('/system.slice', 'limit', 3)]))
        self.assertEqual(d['status'], 'watch')
        self.assertIn('/system.slice', d['verdict'])
        self.assertIn('3 period', d['verdict'])
        self.assertIn('leaf', d['verdict'].lower())
        self.assertIn('unknown', d['verdict'].lower())

    def test_parent_missing_counters(self):
        d = cpu_diag(cpu_host(ancestors=[level('/system.slice', 'limit')]))
        self.assertEqual(d['status'], 'unknown')
        self.assertIn('/system.slice', d['verdict'])

    def test_absent_ancestor(self):
        d = cpu_diag(cpu_host())
        self.assertEqual(d['status'], 'unknown')
        self.assertIn('/system.slice', d['verdict'])

    def test_unknown_leaf(self):
        d = cpu_diag(cpu_host('unknown', [level('/system.slice', 'unlimited')]))
        self.assertEqual(d['status'], 'unknown')
        self.assertIn('cpu.max', d['verdict'])

    def test_swap_missing_raw_despite_zero_rates(self):
        d = host_rules._check_swap_activity({'memory': {'swap_in_per_s': 0.0, 'swap_out_per_s': 0.0}})
        self.assertEqual(d['status'], 'unknown')
        self.assertIn('swap_in_pages', d['verdict'])
        self.assertIn('swap_out_pages', d['verdict'])

    def test_swap_positive_raw_despite_zero_rates(self):
        d = host_rules._check_swap_activity({'memory': {'swap_in_pages': 0, 'swap_out_pages': 1, 'swap_in_per_s': 0.0, 'swap_out_per_s': 0.0}})
        self.assertEqual(d['status'], 'watch')

    def test_swap_in_with_missing_out(self):
        d = host_rules._check_swap_activity({'memory': {'swap_in_pages': 1}})
        self.assertEqual(d['status'], 'unknown')  # swap-out decides watch, so it cannot be ignored
        self.assertIn('swap-out count was not reported', d['verdict'])

    def test_root_and_missing_path(self):
        self.assertEqual(cpu_diag(cpu_host(path='/'))['status'], 'ok')
        self.assertEqual(cpu_diag(cpu_host(path=None))['status'], 'unknown')

    def test_unknown_path_does_not_hide_throttled_ancestor(self):
        h = cpu_host('unlimited', [level('/parent', 'limit', 3, 4)], None)
        d = cpu_diag(h)
        self.assertEqual(d['status'], 'watch')
        self.assertIn('/parent', d['verdict'])
        self.assertIn('cgroup.path', d['verdict'])

    def test_known_zero_leaf_is_described_accurately(self):
        h = cpu_host('limit', [level('/system.slice', 'limit', 3, 5)])
        h['cgroup']['cpu'].update(throttled_periods=0, throttled_usec=0)
        self.assertIn('reports 0', cpu_diag(h)['verdict'])

    def test_missing_intermediate_and_rates_cannot_decide(self):
        h = cpu_host('limit', [level('/a', 'limit', 0, 0)], '/a/b/c')
        h['cgroup']['cpu'].update(throttled_periods=0, throttled_usec=0, throttled_ms_per_s=7)
        d = cpu_diag(h)
        self.assertEqual(d['status'], 'unknown')
        self.assertIn('/a/b', d['verdict'])

    def test_unknown_state_with_zero_counters_and_missing_rate(self):
        h = cpu_host('unknown', [level('/system.slice', 'unlimited')])
        h['cgroup']['cpu'].update(throttled_periods=0, throttled_usec=0)
        self.assertEqual(cpu_diag(h)['status'], 'ok')
