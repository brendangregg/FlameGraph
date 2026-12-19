"""Tests for myflames.host_rules (Host family, rules, and SQL cross-checks).

Base fixture is copied verbatim from ``contract/host-report.example.json``
(schema ``host-1.0``) with targeted edits per test case.
"""
import copy
import json
import unittest
from unittest import mock

from myflames import health, host_rules

DIAGNOSTIC_KEYS = {
    "key",
    "title",
    "status",
    "state",
    "headline",
    "value",
    "unit",
    "verdict",
    "why",
    "rule",
    "numbers",
    "settings",
    "recommendation",
    "sources",
    "learn",
    "link",
    "trend",
}

METRIC_KEYS = {
    "key",
    "group",
    "label",
    "explain",
    "unit",
    "value",
    "delta",
    "rate",
    "max",
    "status",
    "why",
    "rule",
    "detail",
    "link",
    "learn",
    "sources",
    "inputs",
    "sparkline",
}

# Verbatim copy of contract/host-report.example.json (host-1.0).
BASE_HOST_JSON = """
{
 "schema": "host-1.0",
 "read_at": "2026-12-18T18:00:10+00:00",
 "interval_s": 10.0,
 "host": {
  "hostname": "db1",
  "kernel": "6.8.0-51-generic",
  "os": {
   "id": "ubuntu",
   "version_id": "24.04",
   "pretty_name": "Ubuntu 24.04.1 LTS"
  },
  "cpus": 4,
  "mem_total_bytes": 8323002368,
  "uptime_s": 86400.5,
  "clock_ticks_per_s": 100
 },
 "mysqld": {
  "pid": 1234,
  "start_ticks": 5678901,
  "comm": "mysqld",
  "threads": 52,
  "threads_truncated": false,
  "rss_anon_bytes": 4294967296,
  "rss_file_bytes": 52428800,
  "rss_shmem_bytes": 0,
  "vm_rss_bytes": 4347396096,
  "swap_bytes": 0,
  "oom_score_adj": 0,
  "cgroup": "/system.slice/mysql.service",
  "limits": {
   "open_files": {
    "soft": 10000,
    "hard": 10000
   },
   "processes": {
    "soft": 31452,
    "hard": 31452
   }
  }
 },
 "cpu": {
  "user_pct": 31.2,
  "nice_pct": 0.0,
  "system_pct": 6.1,
  "idle_pct": 55.0,
  "iowait_pct": 6.9,
  "irq_pct": 0.1,
  "softirq_pct": 0.4,
  "steal_pct": 0.3,
  "context_switches_per_s": 15230.0,
  "procs_running": 3,
  "procs_blocked": 1,
  "loadavg": [
   2.1,
   1.8,
   1.5
  ]
 },
 "pressure": {
  "cpu": {
   "some_avg10": 4.2,
   "some_pct": 3.9,
   "full_pct": null
  },
  "memory": {
   "some_avg10": 0.0,
   "some_pct": 0.0,
   "full_avg10": 0.0,
   "full_pct": 0.0
  },
  "io": {
   "some_avg10": 12.5,
   "some_pct": 11.8,
   "full_avg10": 8.1,
   "full_pct": 7.6
  }
 },
 "memory": {
  "total_bytes": 8323002368,
  "available_bytes": 2147483648,
  "swap_total_bytes": 2147479552,
  "swap_free_bytes": 2147479552,
  "swap_in_pages": 0,
  "swap_out_pages": 0,
  "swap_in_per_s": 0.0,
  "swap_out_per_s": 0.0,
  "major_faults_per_s": 0.2,
  "thp": {
   "enabled": "madvise",
   "defrag": "madvise"
  }
 },
 "threads": [
  {
   "tid": 1301,
   "name": "connection",
   "cpu_pct": 42.0,
   "voluntary_switches_per_s": 120.0,
   "involuntary_switches_per_s": 8.0,
   "major_faults": 0
  },
  {
   "tid": 1250,
   "name": "ib_pg_flush_co",
   "cpu_pct": 3.1,
   "voluntary_switches_per_s": 40.0,
   "involuntary_switches_per_s": 0.5,
   "major_faults": 0
  }
 ],
 "threads_by_name": [
  {
   "name": "connection",
   "threads": 12,
   "cpu_pct": 88.0
  },
  {
   "name": "ib_pg_flush_co",
   "threads": 1,
   "cpu_pct": 3.1
  }
 ],
 "cgroup": {
  "path": "/system.slice/mysql.service",
  "version": 2,
  "cpu": {
   "periods_per_s": 10.0,
   "throttled_periods": 0,
   "throttled_usec": 0,
   "throttled_periods_per_s": 0.0,
   "throttled_ms_per_s": 0.0,
   "max": null,
   "max_state": "unlimited",
   "max_source": null,
   "unknown_levels": [],
   "leaf_max_state": "unlimited", "ancestors": [{"path": "/system.slice", "max_state": "unlimited"}]
  },
  "memory": {
   "current_bytes": 4400000000,
   "max_bytes": null,
   "max_state": "unlimited",
   "max_source": null,
   "max_unknown_levels": [],
   "high_bytes": null,
   "high_state": "unlimited",
   "high_source": null,
   "high_unknown_levels": [],
   "events": {
    "oom": 0,
    "oom_kill": 0,
    "max": 0,
    "high": 0
   }
  }
 },
 "disks": [
  {
   "device": "sda",
   "partition": "sda2",
   "mount": "/",
   "filesystem_view": "same",
   "fs_type": "ext4",
   "mount_options": "rw,relatime",
   "roles": [
    "datadir",
    "redo",
    "binlog",
    "tmpdir"
   ],
   "reads_per_s": 12.0,
   "writes_per_s": 410.0,
   "read_kib_per_s": 192.0,
   "write_kib_per_s": 9800.0,
   "read_await_ms": 0.8,
   "write_await_ms": 2.4,
   "util_pct": 37.0,
   "queue_depth": 0.9,
   "scheduler": "mq-deadline",
   "rotational": false,
   "read_ahead_kb": 128,
   "write_cache": "write back",
   "total_bytes": 107374182400,
   "free_bytes": 32212254720,
   "free_inodes": 6000000
  }
 ],
 "network": {
  "listen_overflows": 0,
  "listen_drops": 0,
  "retrans_segs_per_s": 0.3,
  "out_segs_per_s": 2400.0,
  "retrans_pct": 0.0125,
  "listen": {
   "port": 3306,
   "queue": 0,
   "backlog_limit": null
  }
 },
 "kernel": {
  "vm.swappiness": 60,
  "vm.dirty_ratio": 20,
  "vm.dirty_background_ratio": 10,
  "vm.dirty_bytes": 0,
  "vm.dirty_background_bytes": 0,
  "vm.overcommit_memory": 0,
  "vm.overcommit_ratio": 50,
  "net.core.somaxconn": 4096,
  "net.ipv4.tcp_keepalive_time": 7200
 },
 "ebpf": {
  "bpftrace": {
   "path": "/usr/bin/bpftrace",
   "version": "0.20.2"
  },
  "btf": true,
  "lockdown": "none",
  "unprivileged_bpf_disabled": 2,
  "perf_event_paranoid": 4,
  "kptr_restrict": 1,
  "sudo": {
   "status": "allowed",
   "detail": "sudo -n allows bpftrace for this user.",
   "sudoers_line": null
  },
  "root_login": false,
  "install_command": "sudo apt install bpftrace"
 },
 "unreadable": [
  {
   "path": "/proc/1234/io",
   "reason": "permission"
  }
 ],
 "notes": []
}
"""

BASE_HOST = json.loads(BASE_HOST_JSON)


def make_host(**edits):
    h = copy.deepcopy(BASE_HOST)
    for k, v in edits.items():
        if isinstance(v, dict) and isinstance(h.get(k), dict):
            h[k].update(v)
        else:
            h[k] = v
    return h


def make_mysql_sql():
    return {
        "variables": {
            "version": "8.4.13",
            "version_comment": "MySQL Community Server - GPL",
            "innodb_buffer_pool_size": str(4 * (1 << 30)),
            "innodb_log_buffer_size": str(16 * (1 << 20)),
            "key_buffer_size": str(8 * (1 << 20)),
            "internal_tmp_mem_storage_engine": "TempTable",
            "temptable_max_ram": str(256 * (1 << 20)),
            "temptable_max_mmap": "0",
            "sort_buffer_size": str(256 * 1024),
            "join_buffer_size": str(256 * 1024),
            "read_buffer_size": str(128 * 1024),
            "read_rnd_buffer_size": str(256 * 1024),
            "thread_stack": str(1024 * 1024),
            "net_buffer_length": str(16 * 1024),
            "log_bin": "ON",
            "binlog_cache_size": str(32 * 1024),
            "binlog_stmt_cache_size": str(32 * 1024),
            "tmp_table_size": str(16 * (1 << 20)),
            "max_heap_table_size": str(16 * (1 << 20)),
            "max_connections": "151",
            "table_open_cache": "4000",
            "open_files_limit": "10000",
            "back_log": "151",
            "innodb_flush_method": "O_DIRECT",
        },
        "status": {
            "Threads_running": "2",
            "Threads_connected": "20",
            "Max_used_connections": "35",
            "Open_files": "42",
            "Innodb_num_open_files": "120",
            "Innodb_os_log_pending_fsyncs": "0",
            "Innodb_data_pending_fsyncs": "0",
        },
        "status_rates": {
            "Innodb_os_log_fsyncs": 45.0,
            "Innodb_data_fsyncs": 60.0,
            "Innodb_log_writes": 48.0,
            "Created_tmp_disk_tables": 0.0,
        },
    }


def make_mariadb_sql(version="11.4.14-MariaDB"):
    return {
        "variables": {
            "version": version,
            "version_comment": "mariadb.org binary distribution",
            "innodb_buffer_pool_size": str(2 * (1 << 30)),
            "innodb_log_buffer_size": str(16 * (1 << 20)),
            "key_buffer_size": str(128 * (1 << 20)),
            "query_cache_size": str(1 << 20),
            "aria_pagecache_buffer_size": str(128 * (1 << 20)),
            "sort_buffer_size": str(2 * (1 << 20)),
            "join_buffer_size": str(256 * 1024),
            "read_buffer_size": str(128 * 1024),
            "read_rnd_buffer_size": str(256 * 1024),
            "thread_stack": str(299008),
            "net_buffer_length": str(16 * 1024),
            "log_bin": "OFF",
            "tmp_table_size": str(16 * (1 << 20)),
            "max_heap_table_size": str(16 * (1 << 20)),
            "max_connections": "151",
            "table_open_cache": "2000",
            "open_files_limit": "10000",
            "back_log": "80",
            "slave_parallel_threads": "4",
            "innodb_flush_method": "O_DIRECT",
            "innodb_data_file_buffering": "OFF",
            "innodb_log_file_buffering": "OFF",
        },
        "status": {
            "Threads_running": "6",
            "Threads_connected": "15",
            "Max_used_connections": "20",
            "Open_files": "30",
            "Innodb_num_open_files": "80",
            "Innodb_data_pending_fsyncs": "0",
        },
        "status_rates": {
            "Innodb_data_fsyncs": 30.0,
            "Innodb_log_writes": 25.0,
            "Created_tmp_disk_tables": 0.2,
        },
    }


def by_key(diagnostics):
    return dict((d["key"], d) for d in diagnostics)


class HostRulesContractTests(unittest.TestCase):
    def test_schema_and_rules_contract(self):
        self.assertEqual(host_rules.SCHEMA_VERSION, "host-rules-1.0")
        required = {"title", "rule", "why", "caveat", "source", "settings"}
        for key, entry in host_rules.RULES.items():
            self.assertEqual(set(entry.keys()), required, msg=key)
            for field in ("title", "rule", "why", "caveat", "source"):
                self.assertIsInstance(entry[field], str, msg="%s.%s" % (key, field))
                self.assertTrue(entry[field].strip(), msg="%s.%s" % (key, field))
                self.assertNotIn("\u2014", entry[field], msg="no em dash in %s.%s" % (key, field))
            self.assertIsInstance(entry["settings"], list, msg=key)

        with mock.patch.object(health, "_diagnostic", wraps=health._diagnostic) as spy:
            fam = host_rules.host_family(BASE_HOST, sql=make_mysql_sql())
            self.assertEqual(spy.call_count, 24)

        self.assertEqual(fam["family"], "host")
        self.assertEqual(fam["status"], "ok")
        self.assertEqual(len(fam["diagnostics"]), 24)
        self.assertEqual(set(d["key"] for d in fam["diagnostics"]), set(host_rules.RULES.keys()))
        for d in fam["diagnostics"]:
            self.assertEqual(set(d.keys()), DIAGNOSTIC_KEYS, msg=d["key"])
            self.assertIn(d["status"], health.STATUSES)
            self.assertNotIn("\u2014", d["verdict"], msg=d["key"])
            self.assertNotIn("\u2014", d["why"], msg=d["key"])
        for m in fam["metrics"]:
            self.assertEqual(set(m.keys()), METRIC_KEYS, msg=m["key"])
            self.assertEqual(m["group"], "host")

    def test_host_family_host_only_and_status_precedence(self):
        fam_host_only = host_rules.host_family(BASE_HOST, sql=None)
        self.assertEqual(len(fam_host_only["diagnostics"]), 17)
        self.assertEqual(fam_host_only["status"], "ok")

        # Unknown beats ok (while info never raises above ok).
        h_unk = make_host()
        h_unk["cpu"]["procs_running"] = None
        h_unk["unreadable"].append({"path": "/proc/stat", "reason": "permission"})
        self.assertEqual(host_rules.host_family(h_unk)["status"], "unknown")

        # Watch beats unknown.
        h_watch = make_host()
        h_watch["cpu"]["procs_running"] = 8
        h_watch["memory"]["swap_in_per_s"] = None
        self.assertEqual(host_rules.host_family(h_watch)["status"], "watch")

        # Problem beats watch.
        h_prob = make_host()
        h_prob["cpu"]["procs_running"] = 8
        h_prob["network"]["listen_overflows"] = 3
        self.assertEqual(host_rules.host_family(h_prob)["status"], "problem")

    def test_empty_or_none_host_and_untrusted_text(self):
        fam = host_rules.host_family(None, sql=None)
        self.assertEqual(fam["status"], "unknown")
        self.assertEqual(len(fam["diagnostics"]), 17)
        for d in fam["diagnostics"]:
            self.assertEqual(d["status"], "unknown")

        h_evil = make_host()
        h_evil["cpu"]["steal_pct"] = None
        h_evil["unreadable"].append({"path": "/proc/stat\x1b[31m\nFAKE", "reason": "permission\x07"})
        d = by_key(host_rules.host_family(h_evil)["diagnostics"])["cpu_steal"]
        self.assertEqual(d["status"], "unknown")
        self.assertNotIn("\x1b", d["verdict"])
        self.assertNotIn("\n", d["verdict"])
        self.assertIn("permission", d["verdict"])

    # ---- Individual host rule tests (one per rule) ---------------------------

    def test_rule_cpu_steal(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cpu_steal"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")
        self.assertEqual(host_rules.RULES["cpu_steal"]["rule"], health.RULES["none"])

        h_unk = make_host()
        h_unk["cpu"]["steal_pct"] = None
        h_unk["unreadable"].append({"path": "/proc/stat", "reason": "timeout"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cpu_steal"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("timeout", d_unk["verdict"])

    def test_rule_cpu_iowait(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cpu_iowait"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")
        self.assertIn("not reliable", d_good["why"])

        h_unk = make_host()
        h_unk["cpu"]["iowait_pct"] = None
        h_unk["unreadable"].append({"path": "/proc/stat", "reason": "parse"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cpu_iowait"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("parse", d_unk["verdict"])

    def test_rule_cpu_pressure(self):
        # full_pct is null in BASE_HOST because /proc/pressure/cpu only exports 'some'.
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cpu_pressure"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["pressure"]["cpu"]["some_pct"] = None
        h_unk["unreadable"].append({"path": "/proc/pressure/cpu", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cpu_pressure"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_memory_pressure(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["memory_pressure"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["pressure"]["memory"] = None
        h_unk["unreadable"].append({"path": "/proc/pressure/memory", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["memory_pressure"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_io_pressure(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["io_pressure"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["pressure"]["io"]["some_pct"] = None
        h_unk["unreadable"].append({"path": "/proc/pressure/io", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["io_pressure"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_run_queue(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["run_queue"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["cpu"]["procs_running"] = 7
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["run_queue"]
        self.assertEqual(d_watch["status"], "watch")
        self.assertIsNotNone(d_watch["recommendation"])

        h_unk = make_host()
        h_unk["cpu"]["procs_running"] = None
        h_unk["unreadable"].append({"path": "/proc/stat", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["run_queue"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_memory_available(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["memory_available"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["memory"]["available_bytes"] = None
        h_unk["unreadable"].append({"path": "/proc/meminfo", "reason": "timeout"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["memory_available"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("timeout", d_unk["verdict"])

    def test_rule_swap_activity(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["swap_activity"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["memory"]["swap_out_pages"] = 45
        h_watch["memory"]["swap_out_per_s"] = 4.5
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["swap_activity"]
        self.assertEqual(d_watch["status"], "watch")

        h_bidi = make_host()
        h_bidi["memory"]["swap_in_pages"] = 120
        h_bidi["memory"]["swap_out_pages"] = 80
        h_bidi["memory"]["swap_in_per_s"] = 12.0
        h_bidi["memory"]["swap_out_per_s"] = 8.0
        d_bidi = by_key(host_rules.host_family(h_bidi)["diagnostics"])["swap_activity"]
        self.assertEqual(d_bidi["status"], "watch")

        h_unk = make_host()
        h_unk["memory"]["swap_in_pages"] = None
        h_unk["memory"]["swap_in_per_s"] = None
        h_unk["unreadable"].append({"path": "/proc/vmstat", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["swap_activity"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_mysqld_rss(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["mysqld"]["swap_bytes"] = 64 * (1 << 20)
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_watch["status"], "watch")

        h_unk = make_host()
        h_unk["mysqld"]["vm_rss_bytes"] = None
        h_unk["mysqld"]["rss_anon_bytes"] = None
        h_unk["mysqld"]["rss_file_bytes"] = None
        h_unk["mysqld"]["rss_shmem_bytes"] = None
        h_unk["unreadable"].append({"path": "/proc/1234/status", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["mysqld_rss"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_cgroup_cpu_throttling(self):
        # cpu.max is null/missing in BASE_HOST, while cpu.stat is readable with 0 throttling.
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["cgroup"]["cpu"]["throttled_periods"] = 30
        h_watch["cgroup"]["cpu"]["throttled_usec"] = 1200000
        h_watch["cgroup"]["cpu"]["throttled_periods_per_s"] = 3.0
        h_watch["cgroup"]["cpu"]["throttled_ms_per_s"] = 120.0
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_watch["status"], "watch")
        self.assertNotIn("cpu_max", [n["key"] for n in d_watch["numbers"]])

        # host_metrics' cpu.max shape is stated as CPUs, never as a raw dict.
        h_quota = make_host()
        h_quota["cgroup"]["cpu"]["max"] = {"quota_us": 150000, "period_us": 100000, "cpus": 1.5}
        h_quota["cgroup"]["cpu"]["max_state"] = "limit"
        h_quota["cgroup"]["cpu"]["max_source"] = "/system.slice/mysql.service"
        d_quota = by_key(host_rules.host_family(h_quota)["diagnostics"])["cgroup_cpu_throttling"]
        quota = [n for n in d_quota["numbers"] if n["key"] == "cpu_max"][0]
        self.assertEqual((quota["value"], quota["unit"]), (1.5, "CPUs"))
        self.assertEqual(quota["text"], "1.50 CPUs (150,000 of every 100,000 microseconds)")
        self.assertNotIn("{", json.dumps(d_quota["verdict"]))

        h_unk = make_host()
        h_unk["cgroup"]["cpu"]["leaf_max_state"] = "unknown"
        h_unk["cgroup"]["cpu"]["throttled_periods"] = None
        h_unk["cgroup"]["cpu"]["throttled_usec"] = None
        h_unk["cgroup"]["cpu"]["throttled_periods_per_s"] = None
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/mysql.service/cpu.stat", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cgroup_cpu_throttling"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("cpu.stat", d_unk["verdict"])

    def test_rule_cgroup_memory_limit(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["cgroup"]["memory"]["high_bytes"] = 4 * (1 << 30)
        h_watch["cgroup"]["memory"]["high_state"] = "limit"
        h_watch["cgroup"]["memory"]["high_source"] = "/system.slice/mysql.service"
        h_watch["cgroup"]["memory"]["events"]["high"] = 5
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_watch["status"], "watch")

        h_prob = make_host()
        h_prob["cgroup"]["memory"]["max_bytes"] = 4 * (1 << 30)
        h_prob["cgroup"]["memory"]["max_state"] = "limit"
        h_prob["cgroup"]["memory"]["max_source"] = "/system.slice/mysql.service"
        h_prob["cgroup"]["memory"]["events"]["max"] = 2
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_prob["status"], "problem")

        h_unk = make_host()
        h_unk["cgroup"]["memory"]["current_bytes"] = None
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/mysql.service/memory.current", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["cgroup_memory_limit"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_oom_kills(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["oom_kills"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["cgroup"]["memory"]["events"]["oom"] = 1
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["oom_kills"]
        self.assertEqual(d_watch["status"], "watch")

        h_prob = make_host()
        h_prob["cgroup"]["memory"]["events"]["oom"] = 1
        h_prob["cgroup"]["memory"]["events"]["oom_kill"] = 1
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["oom_kills"]
        self.assertEqual(d_prob["status"], "problem")

        h_unk = make_host()
        h_unk["cgroup"]["memory"]["events"] = None
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/mysql.service/memory.events", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["oom_kills"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_disk_free_space(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_ok["status"], "ok")

        h_prob = make_host()
        h_prob["disks"][0]["free_bytes"] = 0
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_prob["status"], "problem")

        h_inode = make_host()
        h_inode["disks"][0]["free_inodes"] = 0
        d_inode = by_key(host_rules.host_family(h_inode)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_inode["status"], "problem")

        h_unk = make_host()
        h_unk["disks"][0]["free_bytes"] = None
        h_unk["unreadable"].append({"path": "/", "reason": "unsupported"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["disk_free_space"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("unsupported", d_unk["verdict"])

    def test_rule_disk_latency(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["disk_latency"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["disks"][0]["read_await_ms"] = None
        h_unk["disks"][0]["write_await_ms"] = None
        h_unk["unreadable"].append({"path": "/proc/diskstats", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["disk_latency"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_disk_utilization(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["disk_utilization"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["disks"][0]["util_pct"] = None
        h_unk["unreadable"].append({"path": "/proc/diskstats", "reason": "missing"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["disk_utilization"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_listen_overflows(self):
        d_ok = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_ok["status"], "ok")

        h_watch = make_host()
        h_watch["network"]["listen_drops"] = 2
        d_watch = by_key(host_rules.host_family(h_watch)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_watch["status"], "watch")

        h_prob = make_host()
        h_prob["network"]["listen_overflows"] = 5
        h_prob["network"]["listen_drops"] = 5
        d_prob = by_key(host_rules.host_family(h_prob)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_prob["status"], "problem")

        h_unk = make_host()
        h_unk["network"]["listen_overflows"] = None
        h_unk["unreadable"].append({"path": "/proc/net/netstat", "reason": "permission"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["listen_overflows"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_tcp_retransmits(self):
        d_good = by_key(host_rules.host_family(BASE_HOST)["diagnostics"])["tcp_retransmits"]
        self.assertEqual(d_good["status"], "info")
        self.assertEqual(d_good["rule"], "No threshold: compare with this server's usual values")

        h_unk = make_host()
        h_unk["network"]["retrans_segs_per_s"] = None
        h_unk["unreadable"].append({"path": "/proc/net/snmp", "reason": "timeout"})
        d_unk = by_key(host_rules.host_family(h_unk)["diagnostics"])["tcp_retransmits"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("timeout", d_unk["verdict"])

    # ---- Cross-check rule tests (one per rule + engine differences) --------

    def test_rule_memory_budget_vs_host(self):
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["memory_budget_vs_host"]
        self.assertEqual(d_ok["status"], "ok")
        self.assertIn("sizing estimate", d_ok["verdict"].lower())

        # High max_connections pushes pessimistic upper bound above RAM -> watch (never OOM verdict).
        sql_watch = make_mysql_sql()
        sql_watch["variables"]["max_connections"] = "3000"
        d_watch = by_key(host_rules.cross_checks(BASE_HOST, sql_watch))["memory_budget_vs_host"]
        self.assertEqual(d_watch["status"], "watch")
        self.assertIn("does not prove", d_watch["recommendation"]["caveat"].lower())

        # Global buffers alone exceed cgroup memory.max -> watch, not an OOM prediction.
        h_cg = make_host()
        h_cg["cgroup"]["memory"]["max_bytes"] = 3 * (1 << 30)
        h_cg["cgroup"]["memory"]["max_state"] = "limit"
        h_cg["cgroup"]["memory"]["max_source"] = "/system.slice/mysql.service"
        d_prob = by_key(host_rules.cross_checks(h_cg, sql))["memory_budget_vs_host"]
        self.assertEqual(d_prob["status"], "watch")
        self.assertIn("cgroup memory.max", d_prob["verdict"])

        # MariaDB memory model (two redo buffers + aria/query cache + min(tmp, heap) per connection) + MySQL 5.7.
        d_ma = by_key(host_rules.cross_checks(BASE_HOST, make_mariadb_sql()))["memory_budget_vs_host"]
        self.assertEqual(d_ma["status"], "ok")
        sql_57 = make_mysql_sql()
        sql_57["variables"]["version"] = "5.7.44"
        del sql_57["variables"]["internal_tmp_mem_storage_engine"]
        del sql_57["variables"]["temptable_max_ram"]
        d_57 = by_key(host_rules.cross_checks(BASE_HOST, sql_57))["memory_budget_vs_host"]
        self.assertEqual(d_57["status"], "ok")

        # Unknown when memory.max is unreadable.
        h_unk = make_host()
        h_unk["cgroup"]["memory"]["max_state"] = "unknown"
        h_unk["cgroup"]["memory"]["max_unknown_levels"] = ["/system.slice/mysql.service"]
        h_unk["unreadable"].append({"path": "/sys/fs/cgroup/system.slice/mysql.service/memory.max", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["memory_budget_vs_host"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_duckdb_memory_budget(self):
        sql = make_mariadb_sql()
        baseline = by_key(host_rules.cross_checks(BASE_HOST, sql))["memory_budget_vs_host"]
        self.assertEqual(baseline["status"], "ok")
        sql["variables"]["duckdb_memory_limit"] = str(64 * (1 << 30))
        large = by_key(host_rules.cross_checks(BASE_HOST, sql))["memory_budget_vs_host"]
        self.assertEqual(large["status"], "watch")
        self.assertIn("duckdb_memory_limit", str(large))
        self.assertTrue(any(n.get("key") == "duckdb_memory_limit" and n["value"] == 64 * (1 << 30)
                            for n in large["numbers"]))
        sql["variables"]["duckdb_memory_limit"] = "0"
        auto = by_key(host_rules.cross_checks(BASE_HOST, sql))["memory_budget_vs_host"]
        self.assertEqual(auto["status"], "unknown")
        self.assertIn("duckdb_memory_limit", auto["verdict"])
        self.assertIn("automatic", auto["verdict"])
        ali = make_mysql_sql()
        ali["variables"].update(version="8.0.44-alisql-3", duckdb_mode="ON", duckdb_memory_limit=str(64 * (1 << 30)))
        self.assertEqual(by_key(host_rules.cross_checks(BASE_HOST, ali))["memory_budget_vs_host"]["status"], "watch")
        ali["variables"]["duckdb_mode"] = "NONE"
        self.assertEqual(by_key(host_rules.cross_checks(BASE_HOST, ali))["memory_budget_vs_host"]["status"], "ok")
        ali["variables"]["duckdb_mode"] = "ON"
        del ali["variables"]["duckdb_memory_limit"]
        self.assertEqual(by_key(host_rules.cross_checks(BASE_HOST, ali))["memory_budget_vs_host"]["status"], "unknown")

    def test_duckdb_memory_limit_label_only_when_nonzero_counted(self):
        # Limit 0 (automatic) and unreadable limit are not added to global_bytes.
        sql_auto = make_mariadb_sql()
        sql_auto["variables"]["duckdb_memory_limit"] = "0"
        auto_unk = by_key(host_rules.cross_checks(BASE_HOST, sql_auto))["memory_budget_vs_host"]
        auto_global = next(n for n in auto_unk["numbers"] if n["key"] == "global_bytes")
        self.assertEqual(auto_global["label"], "Configured global buffers")
        self.assertTrue(any(n.get("key") == "duckdb_memory_limit" and n["text"] == "0 (automatic)"
                            for n in auto_unk["numbers"]))
        self.assertIn("duckdb_memory_limit (automatic limit is unknown)", auto_unk["verdict"])

        # When innodb_buffer_pool_size alone exceeds ceiling, watch still omits 'and DuckDB limit'.
        sql_auto_watch = make_mariadb_sql()
        sql_auto_watch["variables"]["innodb_buffer_pool_size"] = str(16 * (1 << 30))
        sql_auto_watch["variables"]["duckdb_memory_limit"] = "0"
        watch_auto = by_key(host_rules.cross_checks(BASE_HOST, sql_auto_watch))["memory_budget_vs_host"]
        self.assertEqual(watch_auto["status"], "watch")
        self.assertEqual(next(n for n in watch_auto["numbers"] if n["key"] == "global_bytes")["label"],
                         "Configured global buffers")
        self.assertTrue(watch_auto["headline"].startswith("Global-buffer sizing estimate"))
        self.assertNotIn("DuckDB limit", watch_auto["headline"])
        self.assertTrue(watch_auto["verdict"].startswith("Configured global buffers ("))
        self.assertIn("partial inputs: duckdb_memory_limit (automatic limit is unknown)", watch_auto["verdict"])
        self.assertTrue(any(n.get("key") == "duckdb_memory_limit" and n["text"] == "0 (automatic)"
                            for n in watch_auto["numbers"]))

        # Unreadable duckdb_memory_limit on active AliSQL DuckDB also omits 'and DuckDB limit'.
        ali_missing = make_mysql_sql()
        ali_missing["variables"].update(version="8.0.44-alisql-3", duckdb_mode="ON",
                                         innodb_buffer_pool_size=str(16 * (1 << 30)))
        watch_missing = by_key(host_rules.cross_checks(BASE_HOST, ali_missing))["memory_budget_vs_host"]
        self.assertEqual(watch_missing["status"], "watch")
        self.assertEqual(next(n for n in watch_missing["numbers"] if n["key"] == "global_bytes")["label"],
                         "Configured global buffers")
        self.assertNotIn("DuckDB limit", watch_missing["headline"])
        self.assertIn("partial inputs: duckdb_memory_limit", watch_missing["verdict"])

        # Nonzero duckdb_memory_limit is added to global_bytes, so 'and DuckDB limit' appears.
        sql_nz = make_mariadb_sql()
        sql_nz["variables"]["duckdb_memory_limit"] = str(64 * (1 << 30))
        watch_nz = by_key(host_rules.cross_checks(BASE_HOST, sql_nz))["memory_budget_vs_host"]
        self.assertEqual(watch_nz["status"], "watch")
        self.assertEqual(next(n for n in watch_nz["numbers"] if n["key"] == "global_bytes")["label"],
                         "Configured global buffers and DuckDB limit")
        self.assertTrue(watch_nz["headline"].startswith("Global buffers and DuckDB limit sizing estimate"))
        self.assertTrue(watch_nz["verdict"].startswith("Configured global buffers and DuckDB limit ("))

    def test_rule_open_files_limit_vs_os(self):
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["open_files_limit_vs_os"]
        self.assertEqual(d_ok["status"], "ok")

        # OS hard limit capped open_files_limit below server target (8,161) -> watch.
        h_watch = make_host()
        h_watch["mysqld"]["limits"]["open_files"] = {"soft": 4096, "hard": 4096}
        sql_watch = make_mysql_sql()
        sql_watch["variables"]["open_files_limit"] = "4096"
        d_watch = by_key(host_rules.cross_checks(h_watch, sql_watch))["open_files_limit_vs_os"]
        self.assertEqual(d_watch["status"], "watch")

        # open_files_limit exceeds soft RLIMIT_NOFILE -> problem.
        h_prob = make_host()
        h_prob["mysqld"]["limits"]["open_files"] = {"soft": 2048, "hard": 10000}
        d_prob = by_key(host_rules.cross_checks(h_prob, sql))["open_files_limit_vs_os"]
        self.assertEqual(d_prob["status"], "problem")

        # Unknown when /proc/<pid>/limits is unreadable.
        h_unk = make_host()
        h_unk["mysqld"]["limits"] = None
        h_unk["unreadable"].append({"path": "/proc/1234/limits", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["open_files_limit_vs_os"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_back_log_vs_somaxconn(self):
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["back_log_vs_somaxconn"]
        self.assertEqual(d_ok["status"], "ok")

        # back_log > somaxconn without overflows -> watch.
        sql_watch = make_mysql_sql()
        sql_watch["variables"]["back_log"] = "10000"
        d_watch = by_key(host_rules.cross_checks(BASE_HOST, sql_watch))["back_log_vs_somaxconn"]
        self.assertEqual(d_watch["status"], "watch")
        self.assertIn("truncates", d_watch["verdict"])

        # listen_overflows > 0 -> problem.
        h_prob = make_host()
        h_prob["network"]["listen_overflows"] = 4
        d_prob = by_key(host_rules.cross_checks(h_prob, sql_watch))["back_log_vs_somaxconn"]
        self.assertEqual(d_prob["status"], "problem")

        # Unknown when somaxconn is missing.
        h_unk = make_host()
        del h_unk["kernel"]["net.core.somaxconn"]
        h_unk["unreadable"].append({"path": "/proc/sys/net/core/somaxconn", "reason": "missing"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["back_log_vs_somaxconn"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("missing", d_unk["verdict"])

    def test_rule_threads_running_vs_cpus(self):
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["threads_running_vs_cpus"]
        self.assertEqual(d_ok["status"], "ok")

        # MariaDB subtracts workers only with a running replica SQL thread.
        sql_ma = make_mariadb_sql()
        sql_ma["status"]["Slaves_running"] = "1"
        d_ma = by_key(host_rules.cross_checks(BASE_HOST, sql_ma))["threads_running_vs_cpus"]
        self.assertEqual(d_ma["status"], "ok")

        # High Threads_running with low procs_running is contextual evidence.
        sql_watch = make_mysql_sql()
        sql_watch["status"]["Threads_running"] = "12"
        d_watch = by_key(host_rules.cross_checks(BASE_HOST, sql_watch))["threads_running_vs_cpus"]
        self.assertEqual(d_watch["status"], "watch")
        self.assertIn("waiting", d_watch["verdict"])

        # A single sample above both CPU comparisons is at most watch.
        h_prob = make_host()
        h_prob["cpu"]["procs_running"] = 9
        d_prob = by_key(host_rules.cross_checks(h_prob, sql_watch))["threads_running_vs_cpus"]
        self.assertEqual(d_prob["status"], "watch")

        # Unknown when procs_running missing.
        h_unk = make_host()
        h_unk["cpu"]["procs_running"] = None
        h_unk["unreadable"].append({"path": "/proc/stat", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["threads_running_vs_cpus"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_fsyncs_vs_device_latency(self):
        d_my = by_key(host_rules.cross_checks(BASE_HOST, make_mysql_sql()))["fsyncs_vs_device_latency"]
        self.assertEqual(d_my["status"], "info")
        self.assertEqual(d_my["rule"], "No threshold: compare with this server's usual values")
        self.assertIn("redo fsyncs/s", d_my["verdict"])

        # MariaDB lacks Innodb_os_log_fsyncs; must NOT return unknown and must state so.
        d_ma = by_key(host_rules.cross_checks(BASE_HOST, make_mariadb_sql()))["fsyncs_vs_device_latency"]
        self.assertEqual(d_ma["status"], "info")
        self.assertIn("MariaDB lacks a separate Innodb_os_log_fsyncs", d_ma["verdict"])

        h_unk = make_host()
        h_unk["disks"][0]["write_await_ms"] = None
        h_unk["unreadable"].append({"path": "/proc/diskstats", "reason": "timeout"})
        d_unk = by_key(host_rules.cross_checks(h_unk, make_mysql_sql()))["fsyncs_vs_device_latency"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("timeout", d_unk["verdict"])

    def test_rule_tmp_disk_tables_vs_tmpdir(self):
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_ok["status"], "ok")
        self.assertIn("#innodb_temp", d_ok["verdict"])

        # tmpdir on tmpfs with active spills -> watch.
        h_watch = make_host()
        h_watch["disks"][0]["fs_type"] = "tmpfs"
        sql_ma = make_mariadb_sql()
        d_watch = by_key(host_rules.cross_checks(h_watch, sql_ma))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_watch["status"], "watch")

        # tmpdir out of space -> problem.
        h_prob = make_host()
        h_prob["disks"][0]["free_bytes"] = 0
        d_prob = by_key(host_rules.cross_checks(h_prob, sql_ma))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_prob["status"], "problem")

        # Unknown when statvfs for tmpdir fails.
        h_unk = make_host()
        h_unk["disks"][0]["free_bytes"] = None
        h_unk["unreadable"].append({"path": "/", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])

    def test_rule_flush_method_vs_filesystem(self):
        # MySQL O_DIRECT on ext4 -> ok.
        sql = make_mysql_sql()
        d_ok = by_key(host_rules.cross_checks(BASE_HOST, sql))["flush_method_vs_filesystem"]
        self.assertEqual(d_ok["status"], "ok")

        # MariaDB 11.4+ with innodb_data_file_buffering=OFF -> ok.
        d_ma_ok = by_key(host_rules.cross_checks(BASE_HOST, make_mariadb_sql()))["flush_method_vs_filesystem"]
        self.assertEqual(d_ma_ok["status"], "ok")

        # MariaDB 11.4+ with innodb_data_file_buffering=ON on ext4 -> watch (double buffering).
        sql_ma_buf = make_mariadb_sql()
        sql_ma_buf["variables"]["innodb_data_file_buffering"] = "ON"
        d_ma_watch = by_key(host_rules.cross_checks(BASE_HOST, sql_ma_buf))["flush_method_vs_filesystem"]
        self.assertEqual(d_ma_watch["status"], "watch")

        # MySQL 5.7 empty innodb_flush_method defaults to fsync -> watch on ext4.
        sql_57 = make_mysql_sql()
        sql_57["variables"]["version"] = "5.7.44"
        sql_57["variables"]["innodb_flush_method"] = ""
        d_57_watch = by_key(host_rules.cross_checks(BASE_HOST, sql_57))["flush_method_vs_filesystem"]
        self.assertEqual(d_57_watch["status"], "watch")

        # MariaDB 10.11 fsync -> watch; O_DIRECT -> ok.
        sql_1011 = make_mariadb_sql(version="10.11.20-MariaDB")
        del sql_1011["variables"]["innodb_data_file_buffering"]
        d_1011_ok = by_key(host_rules.cross_checks(BASE_HOST, sql_1011))["flush_method_vs_filesystem"]
        self.assertEqual(d_1011_ok["status"], "ok")

        # nosync or datadir on tmpfs -> problem.
        sql_nosync = make_mysql_sql()
        sql_nosync["variables"]["innodb_flush_method"] = "nosync"
        d_prob_nosync = by_key(host_rules.cross_checks(BASE_HOST, sql_nosync))["flush_method_vs_filesystem"]
        self.assertEqual(d_prob_nosync["status"], "problem")

        h_tmpfs = make_host()
        h_tmpfs["disks"][0]["fs_type"] = "tmpfs"
        d_prob_tmpfs = by_key(host_rules.cross_checks(h_tmpfs, sql))["flush_method_vs_filesystem"]
        self.assertEqual(d_prob_tmpfs["status"], "problem")

        # NFS with O_DIRECT -> watch; vboxsf with fsync -> ok.
        h_nfs = make_host()
        h_nfs["disks"][0]["fs_type"] = "nfs4"
        d_nfs = by_key(host_rules.cross_checks(h_nfs, sql))["flush_method_vs_filesystem"]
        self.assertEqual(d_nfs["status"], "watch")

        h_vbox = make_host()
        h_vbox["disks"][0]["fs_type"] = "vboxsf"
        sql_fsync = make_mysql_sql()
        sql_fsync["variables"]["innodb_flush_method"] = "fsync"
        d_vbox = by_key(host_rules.cross_checks(h_vbox, sql_fsync))["flush_method_vs_filesystem"]
        self.assertEqual(d_vbox["status"], "ok")

        # cross_checks with sql=None yields all 7 unknown cleanly.
        for d in host_rules.cross_checks(BASE_HOST, None):
            self.assertEqual(d["status"], "unknown")

        # Unknown when datadir fs_type is missing.
        h_unk = make_host()
        h_unk["disks"][0]["fs_type"] = ""
        h_unk["unreadable"].append({"path": "/proc/self/mountinfo", "reason": "permission"})
        d_unk = by_key(host_rules.cross_checks(h_unk, sql))["flush_method_vs_filesystem"]
        self.assertEqual(d_unk["status"], "unknown")
        self.assertIn("permission", d_unk["verdict"])


if __name__ == "__main__":
    unittest.main()
