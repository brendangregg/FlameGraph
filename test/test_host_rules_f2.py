"""Tests for host_rules lane F2: tmp_disk_tables_vs_tmpdir and flush_method_vs_filesystem."""
import copy
import json
import unittest

from myflames import health, host_rules

# Copied from contract/host-report.example.json (host-1.0) via test_host_rules.py.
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
  "loadavg": [2.1, 1.8, 1.5]
 },
 "pressure": {
  "cpu": {"some_avg10": 4.2, "some_pct": 3.9, "full_pct": null},
  "memory": {"some_avg10": 0.0, "some_pct": 0.0, "full_avg10": 0.0, "full_pct": 0.0},
  "io": {"some_avg10": 12.5, "some_pct": 11.8, "full_avg10": 8.1, "full_pct": 7.6}
 },
 "memory": {
  "total_bytes": 8323002368,
  "available_bytes": 2147483648,
  "swap_total_bytes": 2147479552,
  "swap_free_bytes": 2147479552,
  "swap_in_per_s": 0.0,
  "swap_out_per_s": 0.0,
  "major_faults_per_s": 0.2,
  "thp": {"enabled": "madvise", "defrag": "madvise"}
 },
 "threads": [],
 "threads_by_name": [],
 "cgroup": {
  "path": "/system.slice/mysql.service",
  "version": 2,
  "cpu": {"periods_per_s": 10.0, "throttled_periods_per_s": 0.0, "throttled_ms_per_s": 0.0, "max": null},
  "memory": {
   "current_bytes": 4400000000,
   "max_bytes": null,
   "high_bytes": null,
   "events": {"oom": 0, "oom_kill": 0, "max": 0, "high": 0}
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
   "roles": ["datadir", "redo", "binlog", "tmpdir"],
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
  "listen": {"port": 3306, "queue": 0, "backlog_limit": null}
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
 "ebpf": null,
 "unreadable": [],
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


def make_split_host(datadir_fs="ext4", tmpdir_fs="tmpfs", datadir_free=30 * (1 << 30), tmpdir_free=1 << 30):
    h = make_host()
    base = h["disks"][0]
    d_data = copy.deepcopy(base)
    d_data["mount"] = "/var/lib/mysql"
    d_data["fs_type"] = datadir_fs
    d_data["roles"] = ["datadir", "redo", "binlog"]
    d_data["free_bytes"] = datadir_free
    d_tmp = copy.deepcopy(base)
    d_tmp["device"] = "tmpfs" if tmpdir_fs == "tmpfs" else "sdb"
    d_tmp["partition"] = None
    d_tmp["mount"] = "/tmp"
    d_tmp["fs_type"] = tmpdir_fs
    d_tmp["roles"] = ["tmpdir"]
    d_tmp["total_bytes"] = 2 * (1 << 30)
    d_tmp["free_bytes"] = tmpdir_free
    h["disks"] = [d_data, d_tmp]
    return h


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


class HostRulesF2Tests(unittest.TestCase):
    def test_rules_metadata_contract_and_facts(self):
        for key in ("tmp_disk_tables_vs_tmpdir", "flush_method_vs_filesystem"):
            entry = host_rules.RULES[key]
            for field in ("title", "rule", "why", "caveat", "source"):
                self.assertNotIn("\u2014", entry[field], msg="%s.%s" % (key, field))
                self.assertTrue(entry[field].strip())

        tmp_rule = host_rules.RULES["tmp_disk_tables_vs_tmpdir"]
        self.assertIn("11.7.1+", tmp_rule["caveat"])
        self.assertIn("#binlog_cache_files", tmp_rule["caveat"])
        self.assertIn("11.6", tmp_rule["caveat"])
        self.assertIn("8.4", tmp_rule["caveat"])
        self.assertIn("9.4", tmp_rule["caveat"])
        self.assertIn("temptable_use_mmap", tmp_rule["caveat"])

        flush_rule = host_rules.RULES["flush_method_vs_filesystem"]
        self.assertIn("8.4.0", flush_rule["caveat"])
        self.assertIn("innodb_dedicated_server=ON", flush_rule["caveat"])
        self.assertIn("O_DIRECT_NO_FSYNC", flush_rule["caveat"])
        self.assertIn("10.8.4", flush_rule["caveat"])
        self.assertIn("physical_block_size", flush_rule["caveat"])
        self.assertIn("innodb_flush_log_at_trx_commit=2", flush_rule["caveat"])

    def test_mysql_8_tmp_disk_tables_compares_datadir_not_tmpdir(self):
        h = make_split_host(datadir_fs="ext4", tmpdir_fs="tmpfs")
        sql = make_mysql_sql("8.4.13")
        sql["status_rates"]["Created_tmp_disk_tables"] = 5.0
        d = by_key(host_rules.cross_checks(h, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d["status"], "ok")
        self.assertIn("datadir", d["verdict"])
        self.assertIn("#innodb_temp", d["verdict"])
        self.assertNotIn("RAM", d["verdict"])
        self.assertNotIn("swap", d["verdict"])
        num_keys = dict((n["key"], n) for n in d["numbers"])
        self.assertIn("datadir_free_bytes", num_keys)
        self.assertEqual(num_keys["datadir_fs_type"]["text"], "ext4")

        # Even if tmpdir is completely full, MySQL 8.4 Created_tmp_disk_tables judges datadir.
        h_tmpdir_full = make_split_host(datadir_fs="ext4", tmpdir_fs="tmpfs", tmpdir_free=0)
        d_ok = by_key(host_rules.cross_checks(h_tmpdir_full, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_ok["status"], "ok")

        # Datadir full on MySQL 8.4 -> problem.
        h_data_full = make_split_host(datadir_fs="ext4", tmpdir_fs="ext4", datadir_free=0)
        d_prob = by_key(host_rules.cross_checks(h_data_full, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_prob["status"], "problem")
        self.assertIn("datadir", d_prob["headline"])

        # Shared tmpfs disk on MySQL 8.4 never claims tmpfs RAM/swap from Created_tmp_disk_tables.
        h_shared_tmpfs = make_host()
        h_shared_tmpfs["disks"][0]["fs_type"] = "tmpfs"
        d_shared = by_key(host_rules.cross_checks(h_shared_tmpfs, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_shared["status"], "watch")
        self.assertNotIn("RAM", d_shared["verdict"])
        self.assertNotIn("swap", d_shared["verdict"])

    def test_mysql_innodb_temp_tablespaces_dir_and_57_variants(self):
        # Custom innodb_temp_tablespaces_dir matching a reported mount.
        h = make_split_host(datadir_fs="ext4", tmpdir_fs="xfs", datadir_free=1 << 30, tmpdir_free=0)
        sql = make_mysql_sql("8.4.13")
        sql["status_rates"]["Created_tmp_disk_tables"] = 2.0
        sql["variables"]["innodb_temp_tablespaces_dir"] = "/tmp/ibtmp"
        d = by_key(host_rules.cross_checks(h, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d["status"], "problem")
        self.assertIn("innodb_temp_tablespaces_dir", d["verdict"])

        # Custom innodb_temp_tablespaces_dir on an unmapped path -> unknown.
        sql_unmapped = make_mysql_sql("8.4.13")
        sql_unmapped["status_rates"]["Created_tmp_disk_tables"] = 2.0
        sql_unmapped["variables"]["innodb_temp_tablespaces_dir"] = "/mnt/unmapped/ibtmp"
        d_unk = by_key(host_rules.cross_checks(h, sql_unmapped))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_unk["status"], "unknown")

        # Default ./#innodb_temp/ maps to datadir.
        sql_def = make_mysql_sql("8.4.13")
        sql_def["status_rates"]["Created_tmp_disk_tables"] = 2.0
        sql_def["variables"]["innodb_temp_tablespaces_dir"] = "./#innodb_temp/"
        d_def = by_key(host_rules.cross_checks(h, sql_def))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_def["status"], "ok")

        # Explicit innodb_temp_tablespaces_dir matching datadir path maps to datadir.
        sql_dd_sub = make_mysql_sql("8.4.13")
        sql_dd_sub["status_rates"]["Created_tmp_disk_tables"] = 2.0
        sql_dd_sub["variables"]["datadir"] = "/var/lib/mysql/"
        sql_dd_sub["variables"]["innodb_temp_tablespaces_dir"] = "/var/lib/mysql/ibtmp"
        d_dd_sub = by_key(host_rules.cross_checks(h, sql_dd_sub))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_dd_sub["status"], "ok")
        self.assertIn("datadir", d_dd_sub["verdict"])

        # MySQL 8.0.12 uses ibtmp1 under datadir (before 8.0.13 #innodb_temp).
        sql_8012 = make_mysql_sql("8.0.12")
        sql_8012["variables"].update(datadir="/var/lib/mysql", internal_tmp_disk_storage_engine="INNODB",
                                      innodb_data_home_dir="", innodb_temp_data_file_path="ibtmp1:12M:autoextend")
        sql_8012["status_rates"]["Created_tmp_disk_tables"] = 1.0
        d_8012 = by_key(host_rules.cross_checks(h, sql_8012))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_8012["status"], "ok")
        self.assertIn("ibtmp1", d_8012["verdict"])

        # MySQL 5.7 with InnoDB (ibtmp1 under datadir): tmpdir on tmpfs stays ok.
        h_split = make_split_host(datadir_fs="ext4", tmpdir_fs="tmpfs")
        sql_57 = make_mysql_sql("5.7.44")
        sql_57["variables"].update(datadir="/var/lib/mysql", internal_tmp_disk_storage_engine="INNODB",
                                   innodb_data_home_dir="", innodb_temp_data_file_path="ibtmp1:12M:autoextend")
        sql_57["status_rates"]["Created_tmp_disk_tables"] = 3.0
        d_57_inno = by_key(host_rules.cross_checks(h_split, sql_57))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_57_inno["status"], "ok")
        self.assertIn("ibtmp1", d_57_inno["verdict"])
        self.assertNotIn("RAM", d_57_inno["verdict"])

        # MySQL 5.7 with internal_tmp_disk_storage_engine=MYISAM keeps tmpdir check (and never claims RAM).
        sql_57_myisam = copy.deepcopy(sql_57)
        sql_57_myisam["variables"]["internal_tmp_disk_storage_engine"] = "MYISAM"
        d_57_myisam = by_key(host_rules.cross_checks(h_split, sql_57_myisam))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_57_myisam["status"], "watch")
        self.assertIn("tmpdir", d_57_myisam["verdict"])
        self.assertNotIn("RAM", d_57_myisam["verdict"])

    def test_mariadb_tmpdir_and_binlog_version_notes(self):
        h_split = make_split_host(datadir_fs="ext4", tmpdir_fs="tmpfs")
        sql_114 = make_mariadb_sql("11.4.14-MariaDB")
        sql_114["status_rates"]["Created_tmp_disk_tables"] = 1.5
        d_114 = by_key(host_rules.cross_checks(h_split, sql_114))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_114["status"], "watch")
        self.assertIn("RAM and swap", d_114["verdict"])
        self.assertIn("up to 11.6", d_114["verdict"])

        sql_117 = make_mariadb_sql("11.7.1-MariaDB")
        sql_117["status_rates"]["Created_tmp_disk_tables"] = 1.5
        d_117 = by_key(host_rules.cross_checks(h_split, sql_117))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_117["status"], "watch")
        self.assertIn("#binlog_cache_files", d_117["verdict"])

    def test_unknown_engine_version_and_missing_inputs(self):
        sql_no_ver = make_mysql_sql("8.4.13")
        sql_no_ver["variables"]["version"] = ""
        sql_no_ver["status_rates"]["Created_tmp_disk_tables"] = 1.0
        d_tmp_unk = by_key(host_rules.cross_checks(BASE_HOST, sql_no_ver))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d_tmp_unk["status"], "unknown")
        d_flush_unk = by_key(host_rules.cross_checks(BASE_HOST, sql_no_ver))["flush_method_vs_filesystem"]
        self.assertEqual(d_flush_unk["status"], "unknown")

    def test_flush_method_mysql_versions_and_odsync(self):
        # MySQL 8.0.x with fsync -> watch (double buffering).
        sql_80 = make_mysql_sql("8.0.46")
        sql_80["variables"]["innodb_flush_method"] = "fsync"
        d_80 = by_key(host_rules.cross_checks(BASE_HOST, sql_80))["flush_method_vs_filesystem"]
        self.assertEqual(d_80["status"], "watch")

        # MySQL 8.0.x empty flush method with dedicated_server=OFF -> fsync -> watch; ON -> unknown.
        sql_80_empty = make_mysql_sql("8.0.46")
        sql_80_empty["variables"]["innodb_flush_method"] = ""
        sql_80_empty["variables"]["innodb_dedicated_server"] = "OFF"
        d_80_off = by_key(host_rules.cross_checks(BASE_HOST, sql_80_empty))["flush_method_vs_filesystem"]
        self.assertEqual(d_80_off["status"], "watch")

        sql_80_ded = make_mysql_sql("8.0.46")
        sql_80_ded["variables"]["innodb_flush_method"] = ""
        sql_80_ded["variables"]["innodb_dedicated_server"] = "ON"
        d_80_on = by_key(host_rules.cross_checks(BASE_HOST, sql_80_ded))["flush_method_vs_filesystem"]
        self.assertEqual(d_80_on["status"], "unknown")

        # MySQL 8.4+ with empty innodb_flush_method cannot tell probe result -> unknown.
        sql_84_empty = make_mysql_sql("8.4.13")
        sql_84_empty["variables"]["innodb_flush_method"] = ""
        d_84_empty = by_key(host_rules.cross_checks(BASE_HOST, sql_84_empty))["flush_method_vs_filesystem"]
        self.assertEqual(d_84_empty["status"], "unknown")

        # MySQL O_DSYNC does NOT open data files with O_DIRECT -> double buffering watch on ext4.
        sql_odsync = make_mysql_sql("8.4.13")
        sql_odsync["variables"]["innodb_flush_method"] = "O_DSYNC"
        d_my_odsync = by_key(host_rules.cross_checks(BASE_HOST, sql_odsync))["flush_method_vs_filesystem"]
        self.assertEqual(d_my_odsync["status"], "watch")

        # MySQL O_DIRECT_NO_FSYNC keeps the fsync caveat; unrecognized value -> unknown.
        sql_odnf = make_mysql_sql("8.4.13")
        sql_odnf["variables"]["innodb_flush_method"] = "O_DIRECT_NO_FSYNC"
        d_odnf = by_key(host_rules.cross_checks(BASE_HOST, sql_odnf))["flush_method_vs_filesystem"]
        self.assertEqual(d_odnf["status"], "ok")
        self.assertIn("O_DIRECT_NO_FSYNC skips fsync", d_odnf["verdict"])

        sql_bad = make_mysql_sql("8.4.13")
        sql_bad["variables"]["innodb_flush_method"] = "BOGUS"
        d_bad = by_key(host_rules.cross_checks(BASE_HOST, sql_bad))["flush_method_vs_filesystem"]
        self.assertEqual(d_bad["status"], "unknown")

    def test_flush_method_mariadb_1011_vs_11_plus(self):
        # MariaDB 10.11 O_DSYNC opens data files with O_DIRECT -> ok (no double buffering), watch on NFS.
        sql_1011_odsync = make_mariadb_sql("10.11.20-MariaDB")
        del sql_1011_odsync["variables"]["innodb_data_file_buffering"]
        sql_1011_odsync["variables"]["innodb_flush_method"] = "O_DSYNC"
        d_1011_odsync = by_key(host_rules.cross_checks(BASE_HOST, sql_1011_odsync))["flush_method_vs_filesystem"]
        self.assertEqual(d_1011_odsync["status"], "ok")

        h_nfs = make_host()
        h_nfs["disks"][0]["fs_type"] = "nfs4"
        d_1011_nfs = by_key(host_rules.cross_checks(h_nfs, sql_1011_odsync))["flush_method_vs_filesystem"]
        self.assertEqual(d_1011_nfs["status"], "watch")

        # MariaDB 10.11 nosync and littlesync stay problem (unsafe).
        for mode in ("nosync", "littlesync"):
            sql_1011_unsafe = make_mariadb_sql("10.11.20-MariaDB")
            del sql_1011_unsafe["variables"]["innodb_data_file_buffering"]
            sql_1011_unsafe["variables"]["innodb_flush_method"] = mode
            d_unsafe = by_key(host_rules.cross_checks(BASE_HOST, sql_1011_unsafe))["flush_method_vs_filesystem"]
            self.assertEqual(d_unsafe["status"], "problem", msg=mode)
            self.assertIn("unsafe", d_unsafe["headline"])

        # MariaDB 11.0.1+ nosync and littlesync are buffered fsync, NOT unsafe.
        for ver in ("11.0.1-MariaDB", "11.4.14-MariaDB"):
            for mode in ("nosync", "littlesync"):
                sql_11_buf = make_mariadb_sql(ver)
                sql_11_buf["variables"]["innodb_flush_method"] = mode
                sql_11_buf["variables"]["innodb_data_file_buffering"] = "ON"
                d_buf = by_key(host_rules.cross_checks(BASE_HOST, sql_11_buf))["flush_method_vs_filesystem"]
                self.assertEqual(d_buf["status"], "watch", msg="%s %s" % (ver, mode))
                self.assertNotIn("unsafe", d_buf["headline"])
                self.assertIn("buffered fsync", d_buf["verdict"])

        # MariaDB 11.0.1+ ignores deprecated read-only innodb_flush_method when live buffering=OFF.
        for legacy in ("fsync", "nosync", "littlesync", "O_DIRECT_NO_FSYNC"):
            sql_11_live = make_mariadb_sql("11.4.14-MariaDB")
            sql_11_live["variables"]["innodb_flush_method"] = legacy
            sql_11_live["variables"]["innodb_data_file_buffering"] = "OFF"
            d_live = by_key(host_rules.cross_checks(BASE_HOST, sql_11_live))["flush_method_vs_filesystem"]
            self.assertEqual(d_live["status"], "ok", msg=legacy)
            self.assertNotIn("O_DIRECT_NO_FSYNC skips fsync", d_live["verdict"])

        # MariaDB 11.0.1+ write-through reflected alongside O_DIRECT; buffered+write-through stays watch.
        sql_11_wt = make_mariadb_sql("11.4.14-MariaDB")
        sql_11_wt["variables"]["innodb_flush_method"] = "fsync"
        sql_11_wt["variables"]["innodb_data_file_buffering"] = "OFF"
        sql_11_wt["variables"]["innodb_data_file_write_through"] = "ON"
        sql_11_wt["variables"]["innodb_log_file_write_through"] = "ON"
        d_wt = by_key(host_rules.cross_checks(BASE_HOST, sql_11_wt))["flush_method_vs_filesystem"]
        self.assertEqual(d_wt["status"], "ok")
        self.assertIn("write-through", d_wt["headline"])

        sql_11_bwt = copy.deepcopy(sql_11_wt)
        sql_11_bwt["variables"]["innodb_flush_method"] = "O_DSYNC"
        sql_11_bwt["variables"]["innodb_data_file_buffering"] = "ON"
        d_bwt = by_key(host_rules.cross_checks(BASE_HOST, sql_11_bwt))["flush_method_vs_filesystem"]
        self.assertEqual(d_bwt["status"], "watch")

        # MariaDB 11.0.1+ with missing innodb_data_file_buffering -> unknown even if innodb_flush_method is set.
        sql_11_missing = make_mariadb_sql("11.4.14-MariaDB")
        del sql_11_missing["variables"]["innodb_data_file_buffering"]
        d_miss = by_key(host_rules.cross_checks(BASE_HOST, sql_11_missing))["flush_method_vs_filesystem"]
        self.assertEqual(d_miss["status"], "unknown")

        # MariaDB redo log stays buffered with innodb_flush_log_at_trx_commit=2.
        sql_trx2 = make_mariadb_sql("11.4.14-MariaDB")
        sql_trx2["variables"]["innodb_log_file_buffering"] = "ON"
        sql_trx2["variables"]["innodb_flush_log_at_trx_commit"] = "2"
        d_trx2 = by_key(host_rules.cross_checks(BASE_HOST, sql_trx2))["flush_method_vs_filesystem"]
        self.assertEqual(d_trx2["status"], "ok")
        self.assertIn("innodb_flush_log_at_trx_commit=2", d_trx2["verdict"])

        # All emitted diagnostics pass the no-em-dash contract.
        for diag in host_rules.cross_checks(BASE_HOST, sql_trx2):
            self.assertEqual(set(diag.keys()), set(health._diagnostic(
                "k", "t", "ok", "h", "v", "w", "r"
            ).keys()))
            self.assertNotIn("\u2014", diag["verdict"])
            self.assertNotIn("\u2014", diag["why"])


if __name__ == "__main__":
    unittest.main()


class TmpInodeTableTests(unittest.TestCase):
    def test_btrfs_zero_inodes_are_not_a_full_tmpdir(self):
        h = make_split_host(datadir_fs="ext4", tmpdir_fs="btrfs")
        h["disks"][1]["free_inodes"], h["disks"][1]["total_inodes"] = 0, 0
        sql = make_mariadb_sql("11.4.14-MariaDB")
        sql["status_rates"]["Created_tmp_disk_tables"] = 1.5
        d = by_key(host_rules.cross_checks(h, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertNotEqual(d["status"], "problem", d["verdict"])
        h["disks"][1]["total_inodes"] = 131072
        d = by_key(host_rules.cross_checks(h, sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d["status"], "problem")


class TmpdirSeveralMountsTests(unittest.TestCase):
    """A colon-separated tmpdir maps to several mounts: every one is judged."""

    @staticmethod
    def _two_tmp_mounts(second_free):
        h = make_split_host(datadir_fs="ext4", tmpdir_fs="ext4", tmpdir_free=1 << 30)
        second = copy.deepcopy(h["disks"][1])
        second["device"], second["mount"], second["free_bytes"] = "sdc", "/z-spill", second_free
        h["disks"].append(second)
        return h

    def test_mariadb_full_second_tmpdir_mount_is_a_problem(self):
        sql = make_mariadb_sql("11.4.14-MariaDB")
        sql["status_rates"]["Created_tmp_disk_tables"] = 1.5
        d = by_key(host_rules.cross_checks(self._two_tmp_mounts(0), sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d["status"], "problem", d["verdict"])
        self.assertIn("/z-spill", json.dumps(d["numbers"]))
        d = by_key(host_rules.cross_checks(self._two_tmp_mounts(1 << 30), sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertNotEqual(d["status"], "problem", d["verdict"])

    def test_mysql_57_myisam_full_second_tmpdir_mount_is_a_problem(self):
        sql = make_mysql_sql("5.7.44")
        sql["variables"].update(datadir="/var/lib/mysql", internal_tmp_disk_storage_engine="MYISAM")
        sql["status_rates"]["Created_tmp_disk_tables"] = 3.0
        d = by_key(host_rules.cross_checks(self._two_tmp_mounts(0), sql))["tmp_disk_tables_vs_tmpdir"]
        self.assertEqual(d["status"], "problem", d["verdict"])
