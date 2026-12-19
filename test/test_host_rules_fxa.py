"""Lane FX-Ra tests for memory, swap, RSS, and cgroup checks (A2, A4, A6, A7, A8)."""
import copy
import unittest

from myflames import host_rules

BASE_HOST = {
    "schema": "host-1.0",
    "read_at": "2026-12-18T18:00:10+00:00",
    "interval_s": 60.0,
    "host": {"hostname": "db1", "cpus": 4, "mem_total_bytes": 16 * (1 << 30)},
    "mysqld": {
        "pid": 1234,
        "rss_anon_bytes": 4 * (1 << 30),
        "rss_file_bytes": 64 * (1 << 20),
        "rss_shmem_bytes": 0,
        "vm_rss_bytes": 4 * (1 << 30) + 64 * (1 << 20),
        "swap_bytes": 0,
        "oom_score_adj": 0,
    },
    "cpu": {"steal_pct": 0.0, "iowait_pct": 0.0, "user_pct": 10.0, "system_pct": 2.0, "procs_running": 1},
    "pressure": {
        "cpu": {"some_pct": 0.0, "full_pct": None},
        "memory": {"some_pct": 0.0, "full_pct": 0.0},
        "io": {"some_pct": 0.0, "full_pct": 0.0},
    },
    "memory": {
        "total_bytes": 16 * (1 << 30),
        "available_bytes": 8 * (1 << 30),
        "swap_total_bytes": 2 * (1 << 30),
        "swap_free_bytes": 2 * (1 << 30),
        "swap_in_pages": 0,
        "swap_out_pages": 0,
        "swap_in_per_s": 0.0,
        "swap_out_per_s": 0.0,
        "major_faults_per_s": 0.0,
    },
    "cgroup": {
        "path": "/system.slice/mysql.service",
        "version": 2,
        "cpu": {
            "periods_per_s": 10.0,
            "throttled_periods": 0,
            "throttled_usec": 0,
            "throttled_periods_per_s": 0.0,
            "throttled_ms_per_s": 0.0,
            "max": None,
            "max_state": "unlimited",
            "max_source": None,
            "unknown_levels": [],
            "leaf_max_state": "unlimited", "ancestors": [{"path": "/system.slice", "max_state": "unlimited"}],
        },
        "memory": {
            "current_bytes": 4 * (1 << 30),
            "max_bytes": None,
            "max_state": "unlimited",
            "max_source": None,
            "max_unknown_levels": [],
            "high_bytes": None,
            "high_state": "unlimited",
            "high_source": None,
            "high_unknown_levels": [],
            "events": {"oom": 0, "oom_kill": 0, "max": 0, "high": 0},
        },
    },
    "disks": [
        {
            "device": "sda",
            "partition": "sda2",
            "mount": "/",
            "fs_type": "ext4",
            "roles": ["datadir", "redo", "binlog", "tmpdir"],
            "read_await_ms": 0.5,
            "write_await_ms": 1.0,
            "util_pct": 10.0,
            "queue_depth": 0.2,
            "total_bytes": 100 * (1 << 30),
            "free_bytes": 50 * (1 << 30),
            "free_inodes": 1000000,
        }
    ],
    "network": {"listen_overflows": 0, "listen_drops": 0, "retrans_segs_per_s": 0.0, "out_segs_per_s": 100.0},
    "kernel": {"vm.swappiness": 1, "net.core.somaxconn": 4096},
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


def make_mysql_sql(max_connections="151"):
    return {
        "variables": {
            "version": "8.4.13",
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
            "max_connections": max_connections,
        },
        "status": {},
    }


def by_key(diagnostics):
    return dict((d["key"], d) for d in diagnostics)


class HostRulesFxaTests(unittest.TestCase):
    def test_rules_sources_cite_cgroup_v2_and_proc_without_em_dashes(self):
        for key in (
            "swap_activity",
            "mysqld_rss",
            "cgroup_cpu_throttling",
            "cgroup_memory_limit",
            "oom_kills",
            "memory_budget_vs_host",
        ):
            entry = host_rules.RULES[key]
            for field in ("title", "rule", "why", "caveat", "source"):
                self.assertNotIn("\u2014", entry[field], msg="%s.%s" % (key, field))
        for key in ("cgroup_cpu_throttling", "cgroup_memory_limit", "oom_kills", "memory_budget_vs_host"):
            src = host_rules.RULES[key]["source"]
            self.assertIn("refs/linux/Documentation_admin-guide_cgroup-v2.rst:", src, msg=key)
        self.assertIn("refs/linux/Documentation_filesystems_proc.rst:257-270", host_rules.RULES["mysqld_rss"]["source"])

    def test_a2_a8_ancestor_only_cpu_quota_and_unknown_quota(self):
        # Ancestor-only CPU quota: leaf has no quota, /system.slice sets 2.0 CPUs.
        h = make_host()
        h["cgroup"]["cpu"] = {
            "periods_per_s": 10.0,
            "throttled_periods": 0,
            "throttled_usec": 0,
            "throttled_periods_per_s": 0.0,
            "throttled_ms_per_s": 0.0,
            "max": {"quota_us": 200000, "period_us": 100000, "cpus": 2.0},
            "max_state": "limit",
            "max_source": "/system.slice",
            "unknown_levels": [],
            "ancestors": [
                {
                    "path": "/system.slice",
                    "max": {"quota_us": 200000, "period_us": 100000, "cpus": 2.0},
                    "max_state": "limit",
                    "throttled_periods": 0,
                    "throttled_usec": 0,
                    "throttled_periods_per_s": 0.0,
                    "throttled_ms_per_s": 0.0,
                }
            ],
        }
        d = by_key(host_rules.host_family(h)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d["status"], "ok")
        self.assertIn("/system.slice", d["verdict"])
        self.assertIn("ancestor", d["verdict"].lower())
        quota = [n for n in d["numbers"] if n["key"] == "cpu_max"][0]
        self.assertEqual(quota["value"], 2.0)

        # A8: unreadable cpu.max (max_state == "unknown") never claims "no CPU quota".
        h_unk = make_host()
        h_unk["cgroup"]["cpu"]["max"] = None
        h_unk["cgroup"]["cpu"]["max_state"] = "unknown"
        h_unk["cgroup"]["cpu"]["unknown_levels"] = ["/system.slice"]
        h_unk["cgroup"]["cpu"]["ancestors"][0]["max_state"] = "unknown"
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/cpu.max", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertNotIn("no cpu quota", d_unk["verdict"].lower())
        self.assertNotIn("no cpu.max quota", d_unk["verdict"].lower())
        self.assertIn("could not be read", d_unk["verdict"].lower())
        self.assertIn("/system.slice", d_unk["verdict"])

        # A8: only max_state == "unlimited" asserts no CPU quota.
        d_unlim = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_unlim["status"], "ok")
        self.assertIn("no cpu quota", d_unlim["verdict"].lower())

    def test_a2_a6_ancestor_throttling_with_quiet_leaf_and_single_raw_period(self):
        # Ancestor throttling with a completely quiet leaf (even 1 period in 60s rounding to 0.0/s).
        h = make_host()
        h["cgroup"]["cpu"]["ancestors"] = [
            {
                "path": "/kubepods.slice/pod1",
                "max": {"quota_us": 200000, "period_us": 100000, "cpus": 2.0},
                "max_state": "limit",
                "throttled_periods": 1,
                "throttled_usec": 250,
                "throttled_periods_per_s": 0.0,
                "throttled_ms_per_s": 0.0,
            }
        ]
        h["cgroup"]["cpu"]["max"] = {"quota_us": 200000, "period_us": 100000, "cpus": 2.0}
        h["cgroup"]["cpu"]["max_state"] = "limit"
        h["cgroup"]["cpu"]["max_source"] = "/kubepods.slice/pod1"
        d = by_key(host_rules.host_family(h)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d["status"], "watch")
        self.assertIn("/kubepods.slice/pod1", d["verdict"])
        self.assertIn("leaf counters do not include", d["verdict"].lower())
        nums = dict((n["key"], n["value"]) for n in d["numbers"])
        self.assertEqual(nums["throttled_periods_per_s"], 0.0)
        self.assertEqual(nums["throttled_ms_per_s"], 0.0)

        # A6: single leaf throttled period in 60s with rounded 0.0/s rates still triggers watch.
        h_leaf = make_host()
        h_leaf["cgroup"]["cpu"]["throttled_periods"] = 1
        h_leaf["cgroup"]["cpu"]["throttled_usec"] = 400
        h_leaf["cgroup"]["cpu"]["throttled_periods_per_s"] = 0.0
        h_leaf["cgroup"]["cpu"]["throttled_ms_per_s"] = 0.0
        d_leaf = by_key(host_rules.host_family(h_leaf)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_leaf["status"], "watch")
        nums_leaf = dict((n["key"], n["value"]) for n in d_leaf["numbers"])
        self.assertEqual(nums_leaf["throttled_periods_per_s"], 0.0)
        self.assertEqual(nums_leaf["throttled_ms_per_s"], 0.0)

        # An ancestor with no CPU quota and no throttle counters cannot throttle: ok.
        h_anc_unk = make_host()
        h_anc_unk["cgroup"]["cpu"]["ancestors"] = [
            {
                "path": "/system.slice",
                "max": None,
                "max_state": "unlimited",
                "throttled_periods": None,
                "throttled_usec": None,
                "throttled_periods_per_s": None,
                "throttled_ms_per_s": None,
            }
        ]
        d_anc_unk = by_key(host_rules.host_family(h_anc_unk)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_anc_unk["status"], "ok")
        self.assertIn("no cpu quota", d_anc_unk["verdict"].lower())

        # The same ancestor with a quota (or an unknown quota) and no counters cannot claim ok.
        for state in ("limit", "unknown"):
            h_anc_lim = make_host()
            h_anc_lim["cgroup"]["cpu"]["ancestors"] = [dict(h_anc_unk["cgroup"]["cpu"]["ancestors"][0], max_state=state)]
            d_anc_lim = by_key(host_rules.host_family(h_anc_lim)["diagnostics"])["cgroup_cpu_throttling"]
            self.assertEqual(d_anc_lim["status"], "unknown", state)
            self.assertIn("/system.slice", d_anc_lim["verdict"])
            self.assertNotIn("No CPU quota (cpu.max) is active", d_anc_lim["verdict"])

    def test_a6_one_swapped_page_in_60s_keeps_rounded_rates(self):
        # One swapped page out in 60s -> rounded 0.0/s, raw swap_out_pages=1 -> watch.
        h_out = make_host()
        h_out["memory"]["swap_in_pages"] = 0
        h_out["memory"]["swap_out_pages"] = 1
        h_out["memory"]["swap_in_per_s"] = 0.0
        h_out["memory"]["swap_out_per_s"] = 0.0
        d_out = by_key(host_rules.host_family(h_out)["diagnostics"])["swap_activity"]
        self.assertEqual(d_out["status"], "watch")
        nums = dict((n["key"], n["value"]) for n in d_out["numbers"])
        self.assertEqual(nums["swap_in_per_s"], 0.0)
        self.assertEqual(nums["swap_out_per_s"], 0.0)
        self.assertIn("1 page out", d_out["verdict"])

        # One swapped page in in 60s -> info (context), keeps 0.0/s rates.
        h_in = make_host()
        h_in["memory"]["swap_in_pages"] = 1
        h_in["memory"]["swap_out_pages"] = 0
        h_in["memory"]["swap_in_per_s"] = 0.0
        h_in["memory"]["swap_out_per_s"] = 0.0
        d_in = by_key(host_rules.host_family(h_in)["diagnostics"])["swap_activity"]
        self.assertEqual(d_in["status"], "info")
        nums_in = dict((n["key"], n["value"]) for n in d_in["numbers"])
        self.assertEqual(nums_in["swap_in_per_s"], 0.0)
        self.assertEqual(nums_in["swap_out_per_s"], 0.0)

        # Null raw swap delta with 0.0/s rate -> unknown (never ok).
        h_null = make_host()
        h_null["memory"]["swap_in_pages"] = 0
        h_null["memory"]["swap_out_pages"] = None
        d_null = by_key(host_rules.host_family(h_null)["diagnostics"])["swap_activity"]
        self.assertEqual(d_null["status"], "unknown")
        self.assertIn("swap_out_pages", d_null["verdict"])

    def test_a2_a7_cgroup_memory_ancestor_unreadable_high_and_null_events(self):
        # Ancestor memory limit names the ancestor cgroup.
        h_anc = make_host()
        h_anc["cgroup"]["memory"]["max_bytes"] = 8 * (1 << 30)
        h_anc["cgroup"]["memory"]["max_state"] = "limit"
        h_anc["cgroup"]["memory"]["max_source"] = "/kubepods.slice"
        d_anc = by_key(host_rules.host_family(h_anc)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_anc["status"], "ok")
        self.assertIn("/kubepods.slice", d_anc["verdict"])

        # Unreadable memory.high -> unknown, lists unknown levels, never says "no memory limit".
        h_high_unk = make_host()
        h_high_unk["cgroup"]["memory"]["high_state"] = "unknown"
        h_high_unk["cgroup"]["memory"]["high_unknown_levels"] = ["/system.slice/mysql.service"]
        h_high_unk["unreadable"].append(
            {"path": "/sys/fs/cgroup/system.slice/mysql.service/memory.high", "reason": "permission"}
        )
        d_high_unk = by_key(host_rules.host_family(h_high_unk)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_high_unk["status"], "unknown")
        self.assertNotIn("no cgroup memory", d_high_unk["verdict"].lower())
        self.assertNotIn("no memory limit", d_high_unk["verdict"].lower())
        self.assertIn("memory.high", d_high_unk["verdict"])
        self.assertIn("/system.slice/mysql.service", d_high_unk["verdict"])

        # Null memory.events with finite limit -> unknown, never says "zero limit events" or "no OOM kills".
        h_null_ev = make_host()
        h_null_ev["cgroup"]["memory"]["max_bytes"] = 8 * (1 << 30)
        h_null_ev["cgroup"]["memory"]["max_state"] = "limit"
        h_null_ev["cgroup"]["memory"]["max_source"] = "/system.slice/mysql.service"
        h_null_ev["cgroup"]["memory"]["events"] = {"oom": None, "oom_kill": None, "max": None, "high": None}
        h_null_ev["unreadable"].append(
            {"path": "/sys/fs/cgroup/system.slice/mysql.service/memory.events", "reason": "permission"}
        )
        diags = by_key(host_rules.host_family(h_null_ev)["diagnostics"])
        d_mem = diags["cgroup_memory_limit"]
        d_oom = diags["oom_kills"]
        self.assertEqual(d_mem["status"], "unknown")
        self.assertNotIn("zero limit events", d_mem["verdict"].lower())
        self.assertIn("memory.events", d_mem["verdict"])
        self.assertEqual(d_oom["status"], "unknown")
        self.assertNotIn("no oom kills", d_oom["verdict"].lower())
        self.assertNotIn("zero oom", d_oom["verdict"].lower())

        # Null memory.events dict itself -> both unknown.
        h_none_ev = make_host()
        h_none_ev["cgroup"]["memory"]["events"] = None
        diags2 = by_key(host_rules.host_family(h_none_ev)["diagnostics"])
        self.assertEqual(diags2["cgroup_memory_limit"]["status"], "unknown")
        self.assertEqual(diags2["oom_kills"]["status"], "unknown")

    def test_a2_memory_budget_vs_host_effective_limit_and_unknown_no_fallback(self):
        sql = make_mysql_sql()

        # Effective memory.high tighter than memory.max and host RAM -> used as ceiling, names source.
        h_high = make_host()
        h_high["cgroup"]["memory"]["max_bytes"] = 8 * (1 << 30)
        h_high["cgroup"]["memory"]["max_state"] = "limit"
        h_high["cgroup"]["memory"]["max_source"] = "/system.slice"
        h_high["cgroup"]["memory"]["high_bytes"] = 3 * (1 << 30)
        h_high["cgroup"]["memory"]["high_state"] = "limit"
        h_high["cgroup"]["memory"]["high_source"] = "/system.slice/mysql.service"
        d_high = by_key(host_rules.cross_checks(h_high, sql))["memory_budget_vs_host"]
        self.assertEqual(d_high["status"], "watch")
        self.assertIn("cgroup memory.high", d_high["verdict"])
        self.assertIn("/system.slice/mysql.service", d_high["verdict"])
        ceil_num = [n for n in d_high["numbers"] if n["key"] == "ceiling_bytes"][0]
        self.assertEqual(ceil_num["value"], 3 * (1 << 30))

        # Unknown cgroup limit -> never returns ok using host RAM; compares with host RAM and states unreadable.
        h_unk = make_host()
        h_unk["cgroup"]["memory"]["max_state"] = "unknown"
        h_unk["cgroup"]["memory"]["max_unknown_levels"] = ["/system.slice"]
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/memory.max", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["memory_budget_vs_host"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("host ram", d_unk["verdict"].lower())
        self.assertIn("could not be read", d_unk["verdict"].lower())
        self.assertIn("/system.slice", d_unk["verdict"])

        # Unknown cgroup limit with budget exceeding host RAM -> watch, still notes cgroup limit could not be read.
        d_watch = by_key(host_rules.cross_checks(h_unk, make_mysql_sql(max_connections="50000")))[
            "memory_budget_vs_host"
        ]
        self.assertEqual(d_watch["status"], "watch")
        self.assertIn("could not be read", d_watch["verdict"].lower())

    def test_a4_mysqld_rss_vmrss_with_large_shmem_and_partial_unknown(self):
        # VmRSS with large RssShmem uses VmRSS as total and displays anon, file, and shmem.
        h_shm = make_host()
        h_shm["mysqld"]["rss_anon_bytes"] = 1 * (1 << 30)
        h_shm["mysqld"]["rss_file_bytes"] = 128 * (1 << 20)
        h_shm["mysqld"]["rss_shmem_bytes"] = 5 * (1 << 30)
        h_shm["mysqld"]["vm_rss_bytes"] = 6 * (1 << 30) + 128 * (1 << 20)
        d_shm = by_key(host_rules.host_family(h_shm)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_shm["status"], "ok")
        self.assertEqual(d_shm["value"], 6 * (1 << 30) + 128 * (1 << 20))
        nums = dict((n["key"], n["value"]) for n in d_shm["numbers"])
        self.assertEqual(nums["rss_shmem_bytes"], 5 * (1 << 30))
        self.assertEqual(nums["rss_total_bytes"], 6 * (1 << 30) + 128 * (1 << 20))
        self.assertIn("shared memory", d_shm["verdict"].lower())

        # VmRSS null + all three components known -> sums all three.
        h_sum = make_host()
        h_sum["mysqld"]["vm_rss_bytes"] = None
        h_sum["mysqld"]["rss_anon_bytes"] = 2 * (1 << 30)
        h_sum["mysqld"]["rss_file_bytes"] = 512 * (1 << 20)
        h_sum["mysqld"]["rss_shmem_bytes"] = 1 * (1 << 30)
        d_sum = by_key(host_rules.host_family(h_sum)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_sum["status"], "ok")
        self.assertEqual(d_sum["value"], 3 * (1 << 30) + 512 * (1 << 20))

        # VmRSS null + RssShmem null -> total is unknown (never anon + file).
        h_miss = make_host()
        h_miss["mysqld"]["vm_rss_bytes"] = None
        h_miss["mysqld"]["rss_shmem_bytes"] = None
        d_miss = by_key(host_rules.host_family(h_miss)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_miss["status"], "unknown")
        self.assertIsNone(d_miss["value"])
        self.assertNotIn("rss_total_bytes", [n["key"] for n in d_miss["numbers"]])
        self.assertIn("unknown", d_miss["verdict"].lower())

        # VmRSS null + RssShmem null + VmSwap > 0 -> watch, while total remains unknown.
        h_miss_swap = copy.deepcopy(h_miss)
        h_miss_swap["mysqld"]["swap_bytes"] = 32 * (1 << 20)
        d_miss_swap = by_key(host_rules.host_family(h_miss_swap)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_miss_swap["status"], "watch")
        self.assertIsNone(d_miss_swap["value"])
        self.assertNotIn("rss_total_bytes", [n["key"] for n in d_miss_swap["numbers"]])

    def test_untrusted_cgroup_paths_strip_control_characters(self):
        h = make_host()
        h["cgroup"]["cpu"]["ancestors"] = [
            {
                "path": "/evil\x1b[31m\nslice",
                "max": None,
                "max_state": "unlimited",
                "throttled_periods": 2,
                "throttled_usec": 1000,
                "throttled_periods_per_s": 0.1,
                "throttled_ms_per_s": 0.05,
            }
        ]
        d = by_key(host_rules.host_family(h)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d["status"], "watch")
        self.assertNotIn("\x1b", d["verdict"])
        self.assertNotIn("\n", d["verdict"])
        self.assertNotIn("\x1b", d["headline"])


if __name__ == "__main__":
    unittest.main()
