"""Lane F4 tests for swap_activity, listen_overflows, oom_kills, and disk_free_space."""
import copy
import unittest

from myflames import host_rules

BASE_HOST = {
    "schema": "host-1.0",
    "read_at": "2026-12-18T18:00:10+00:00",
    "interval_s": 10.0,
    "host": {"hostname": "db1", "cpus": 4, "mem_total_bytes": 8323002368},
    "mysqld": {
        "pid": 1234,
        "rss_anon_bytes": 4294967296,
        "rss_file_bytes": 52428800,
        "swap_bytes": 0,
        "oom_score_adj": 0,
    },
    "cpu": {"steal_pct": 0.3, "iowait_pct": 6.9, "user_pct": 31.2, "system_pct": 6.1, "procs_running": 3},
    "pressure": {
        "cpu": {"some_avg10": 4.2, "some_pct": 3.9, "full_pct": None},
        "memory": {"some_avg10": 0.0, "some_pct": 0.0, "full_avg10": 0.0, "full_pct": 0.0},
        "io": {"some_avg10": 12.5, "some_pct": 11.8, "full_avg10": 8.1, "full_pct": 7.6},
    },
    "memory": {
        "total_bytes": 8323002368,
        "available_bytes": 2147483648,
        "swap_total_bytes": 2147479552,
        "swap_free_bytes": 2147479552,
        "swap_in_per_s": 0.0,
        "swap_out_per_s": 0.0,
        "major_faults_per_s": 0.2,
    },
    "cgroup": {
        "path": "/system.slice/mysql.service",
        "version": 2,
        "cpu": {"periods_per_s": 10.0, "throttled_periods_per_s": 0.0, "throttled_ms_per_s": 0.0, "max": None},
        "memory": {
            "current_bytes": 4400000000,
            "max_bytes": None,
            "high_bytes": None,
            "events": {"oom": 0, "oom_kill": 0, "max": 0, "high": 0},
        },
    },
    "disks": [
        {
            "device": "sda",
            "partition": "sda2",
            "mount": "/",
            "filesystem_view": "same",
            "fs_type": "ext4",
            "roles": ["datadir", "redo", "binlog", "tmpdir"],
            "read_await_ms": 0.8,
            "write_await_ms": 2.4,
            "util_pct": 37.0,
            "queue_depth": 0.9,
            "total_bytes": 107374182400,
            "free_bytes": 32212254720,
            "free_inodes": 6000000,
        }
    ],
    "network": {
        "listen_overflows": 0,
        "listen_drops": 0,
        "retrans_segs_per_s": 0.3,
        "out_segs_per_s": 2400.0,
        "retrans_pct": 0.0125,
        "listen": {"port": 3306, "queue": 0, "backlog_limit": None},
    },
    "kernel": {"vm.swappiness": 60, "net.core.somaxconn": 4096},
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


class HostRulesF4Tests(unittest.TestCase):
    def test_swap_activity_bidirectional_never_problem_or_thrashing(self):
        for swap_in, swap_out in ((0.2, 0.3), (12.0, 8.0), (500.0, 500.0)):
            h = make_host()
            h["memory"]["swap_in_pages"] = int(swap_in * 10)
            h["memory"]["swap_out_pages"] = int(swap_out * 10)
            h["memory"]["swap_in_per_s"] = swap_in
            h["memory"]["swap_out_per_s"] = swap_out
            d = by_key(host_rules.host_family(h)["diagnostics"])["swap_activity"]
            self.assertEqual(d["status"], "watch")
            self.assertIn("swapping in and out during the window", d["verdict"].lower())
            self.assertNotIn("thrashing", d["verdict"].lower())
            self.assertNotIn("thrashing", d["why"].lower())
            self.assertNotIn("thrashing", d["rule"].lower())
            self.assertIn("short bursts", d["recommendation"]["caveat"].lower())
            self.assertIn("harmless", d["recommendation"]["caveat"].lower())
            nums = dict((n["key"], n["value"]) for n in d["numbers"])
            self.assertEqual(nums["swap_in_per_s"], swap_in)
            self.assertEqual(nums["swap_out_per_s"], swap_out)

    def test_swap_activity_swap_in_alone_is_context_and_swap_out_alone_is_watch(self):
        h_in = make_host()
        h_in["memory"]["swap_in_pages"] = 35
        h_in["memory"]["swap_out_pages"] = 0
        h_in["memory"]["swap_in_per_s"] = 3.5
        h_in["memory"]["swap_out_per_s"] = 0.0
        d_in = by_key(host_rules.host_family(h_in)["diagnostics"])["swap_activity"]
        self.assertEqual(d_in["status"], "info")
        self.assertIsNone(d_in["recommendation"])
        nums = dict((n["key"], n["value"]) for n in d_in["numbers"])
        self.assertEqual(nums["swap_in_per_s"], 3.5)
        self.assertEqual(nums["swap_out_per_s"], 0.0)

        h_out = make_host()
        h_out["memory"]["swap_in_pages"] = 0
        h_out["memory"]["swap_out_pages"] = 45
        h_out["memory"]["swap_in_per_s"] = 0.0
        h_out["memory"]["swap_out_per_s"] = 4.5
        d_out = by_key(host_rules.host_family(h_out)["diagnostics"])["swap_activity"]
        self.assertEqual(d_out["status"], "watch")

    def test_listen_overflows_partial_missing_counter(self):
        h_no_drops = make_host()
        h_no_drops["network"]["listen_overflows"] = 0
        h_no_drops["network"]["listen_drops"] = None
        d_no_drops = by_key(host_rules.host_family(h_no_drops)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_no_drops["status"], "unknown")
        self.assertIn("listen_drops", d_no_drops["verdict"])
        self.assertIn("unknown", d_no_drops["verdict"].lower())
        nums = dict((n["key"], n["value"]) for n in d_no_drops["numbers"])
        self.assertEqual(nums["listen_overflows"], 0)
        self.assertNotIn("listen_drops", nums)

        h_no_ovf = make_host()
        h_no_ovf["network"]["listen_overflows"] = None
        h_no_ovf["network"]["listen_drops"] = 2
        d_no_ovf = by_key(host_rules.host_family(h_no_ovf)["diagnostics"])["listen_overflows"]
        # Known drops are judged; the missing overflow counter is named, never read as zero.
        self.assertEqual(d_no_ovf["status"], "watch")
        self.assertIn("ListenOverflows unknown", d_no_ovf["verdict"])
        nums2 = dict((n["key"], n["value"]) for n in d_no_ovf["numbers"])
        self.assertEqual(nums2["listen_drops"], 2)
        self.assertNotIn("listen_overflows", nums2)

        h_prob = make_host()
        h_prob["network"]["listen_overflows"] = 3
        h_prob["network"]["listen_drops"] = None
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_prob["status"], "problem")

    def test_oom_kills_partial_missing_counter(self):
        h_no_kill = make_host()
        h_no_kill["cgroup"]["memory"]["events"]["oom"] = 2
        h_no_kill["cgroup"]["memory"]["events"]["oom_kill"] = None
        d_no_kill = by_key(host_rules.host_family(h_no_kill)["diagnostics"])["oom_kills"]
        # A known OOM count is judged; the missing kill counter is named, never read as zero.
        self.assertEqual(d_no_kill["status"], "watch")
        self.assertIn("oom_kill=unknown", d_no_kill["verdict"])
        self.assertNotIn("oom_kill=0", d_no_kill["verdict"])
        nums = dict((n["key"], n["value"]) for n in d_no_kill["numbers"])
        self.assertEqual(nums["oom"], 2)
        self.assertNotIn("oom_kill", nums)

        h_zero_oom = make_host()
        h_zero_oom["cgroup"]["memory"]["events"]["oom"] = 0
        h_zero_oom["cgroup"]["memory"]["events"]["oom_kill"] = None
        d_zero_oom = by_key(host_rules.host_family(h_zero_oom)["diagnostics"])["oom_kills"]
        self.assertEqual(d_zero_oom["status"], "unknown")
        self.assertIn("oom_kill", d_zero_oom["verdict"])

        h_no_oom = make_host()
        h_no_oom["cgroup"]["memory"]["events"]["oom"] = None
        h_no_oom["cgroup"]["memory"]["events"]["oom_kill"] = 0
        d_no_oom = by_key(host_rules.host_family(h_no_oom)["diagnostics"])["oom_kills"]
        self.assertEqual(d_no_oom["status"], "unknown")
        self.assertIn("oom", d_no_oom["verdict"])
        nums2 = dict((n["key"], n["value"]) for n in d_no_oom["numbers"])
        self.assertEqual(nums2["oom_kill"], 0)

        h_prob = make_host()
        h_prob["cgroup"]["memory"]["events"]["oom"] = None
        h_prob["cgroup"]["memory"]["events"]["oom_kill"] = 1
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["oom_kills"]
        self.assertEqual(d_prob["status"], "problem")

    def test_disk_free_space_partial_missing_counter(self):
        h_no_inodes = make_host()
        h_no_inodes["disks"][0]["free_inodes"] = None
        d_no_inodes = by_key(host_rules.host_family(h_no_inodes)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_no_inodes["status"], "unknown")
        self.assertIn("free_inodes", d_no_inodes["verdict"])
        self.assertIn("unknown", d_no_inodes["verdict"].lower())
        self.assertEqual(len(d_no_inodes["numbers"]), 1)
        self.assertAlmostEqual(d_no_inodes["numbers"][0]["value"], 30.0, places=1)
        self.assertIn("free_inodes unknown", d_no_inodes["numbers"][0]["text"])

        h_no_bytes = make_host()
        h_no_bytes["disks"][0]["free_bytes"] = None
        d_no_bytes = by_key(host_rules.host_family(h_no_bytes)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_no_bytes["status"], "unknown")
        self.assertIn("free_bytes", d_no_bytes["verdict"])
        nums = dict((n["key"], n["value"]) for n in d_no_bytes["numbers"])
        self.assertEqual(nums["free_inodes_datadir_redo_binlog_tmpdir"], 6000000)

    def test_disk_free_space_rule_text_and_sources(self):
        rule = host_rules.RULES["disk_free_space"]
        self.assertNotIn("checkpoint", rule["why"].lower())
        self.assertIn("binary logging", rule["why"].lower())
        self.assertIn("MY_WAIT_IF_FULL", rule["source"])
        self.assertIn("mysql-server 9.7.0 sql/binlog.cc:3800", rule["source"])


if __name__ == "__main__":
    unittest.main()


class HostRulesInodeTableTests(unittest.TestCase):
    def test_btrfs_zero_inode_counts_are_no_limit_not_full(self):
        # btrfs leaves f_files and f_ffree at 0 (statfs(2): undefined fields are 0).
        host = make_host()
        for d in host["disks"]:
            d["free_inodes"], d["total_inodes"] = 0, 0
        diag = by_key(host_rules.host_family(host)["diagnostics"])["disk_free_space"]
        self.assertEqual(diag["status"], "ok", diag["verdict"])
        self.assertTrue(any("no fixed inode limit" in (n.get("text") or "") for n in diag["numbers"]))

    def test_zero_free_inodes_with_an_inode_table_is_still_full(self):
        host = make_host()
        host["disks"][0]["free_inodes"], host["disks"][0]["total_inodes"] = 0, 655360
        diag = by_key(host_rules.host_family(host)["diagnostics"])["disk_free_space"]
        self.assertEqual(diag["status"], "problem")
