"""RV3G regressions for host collector and rules findings R1 to R7."""
import unittest

from myflames import host_metrics as hm, host_rules as rules


class Reader(object):
    def __init__(self, files):
        self.files = files
        self.reads = []
        self.unreadable = []
        self._seen = set()
        self.notes = []

    def read(self, path):
        self.reads.append(path)
        if path in self.files:
            return self.files[path]
        self.fail(path, "missing")
        return None

    def fail(self, path, reason):
        item = {"path": path, "reason": reason}
        if item not in self.unreadable:
            self.unreadable.append(item)
        self._seen.add((path, reason))

    def note(self, text):
        self.notes.append(text)


def cgroup_files(cpu_stat=True):
    files = {}
    leaf = "/sys/fs/cgroup/system.slice/mysql.service"
    parent = "/sys/fs/cgroup/system.slice"
    if cpu_stat:
        files[leaf + "/cpu.stat"] = "usage_usec 10\nnr_periods 2\n"
    files.update({
        leaf + "/cpu.max": "max 100000\n",
        leaf + "/memory.max": "max\n",
        leaf + "/memory.high": "max\n",
        leaf + "/memory.current": "99\n",
        leaf + "/memory.events": "oom 0\noom_kill 0\nmax 0\nhigh 0\n",
        parent + "/cpu.stat": "usage_usec 10\n",
        parent + "/cpu.max": "max 100000\n",
        parent + "/memory.max": "max\n",
        parent + "/memory.high": "max\n",
    })
    return files


def rule_disk(mount, roles, free_bytes=50, fs_type="ext4"):
    return {"device": "sda", "partition": None, "mount": mount, "roles": roles,
            "filesystem_view": "same", "free_bytes": free_bytes, "total_bytes": 100,
            "free_inodes": 10, "total_inodes": 100, "fs_type": fs_type,
            "read_await_ms": 1, "write_await_ms": 1, "reads": 1, "writes": 1,
            "reads_per_s": 1, "writes_per_s": 1, "in_flight": 0, "util_pct": 0}


def mysql57(spec, home=""):
    return {"variables": {"version": "5.7.44", "version_comment": "MySQL Community Server",
                           "datadir": "/data", "internal_tmp_disk_storage_engine": "INNODB",
                           "innodb_data_home_dir": home, "innodb_temp_data_file_path": spec},
            "status_rates": {"Created_tmp_disk_tables": 1}}


class HostRV3G(unittest.TestCase):
    def test_r1_missing_cpu_stat_keeps_unreadable_and_makes_all_level_limits_unknown(self):
        reader = Reader(cgroup_files(cpu_stat=False))
        mounts = [{"fs_type": "cgroup2", "mount": "/sys/fs/cgroup", "root": "/"}]
        report = hm._read_cgroup(reader, "/system.slice/mysql.service", 2, mounts)
        leaf = report["levels"][0]
        self.assertIsNone(leaf["cpu_stat"])
        for key in ("cpu_max", "memory_max", "memory_high"):
            self.assertEqual(leaf[key]["state"], "unknown", key)
        self.assertIn({"path": "/sys/fs/cgroup/system.slice/mysql.service/cpu.stat", "reason": "missing"},
                      reader.unreadable)

    def test_r1_subrooted_cgroup_mount_is_not_walked(self):
        reader = Reader(cgroup_files())
        mounts = [{"fs_type": "cgroup2", "mount": "/sys/fs/cgroup", "root": "/delegated"}]
        report = hm._read_cgroup(reader, "/system.slice/mysql.service", 2, mounts)
        self.assertIsNone(report["levels"])
        self.assertFalse(any(path.startswith("/sys/fs/cgroup/") for path in reader.reads))
        self.assertTrue(any("root /" in note for note in reader.notes))

    def test_r2_every_legacy_temp_file_mount_is_judged(self):
        host = {"disks": [rule_disk("/data", ["datadir"]), rule_disk("/other", [], free_bytes=0)]}
        sql = mysql57("ibtmp1:12M;../other/ibtmp2:12M:autoextend")
        result = rules._check_tmp_disk_tables_vs_tmpdir(host, sql)
        self.assertEqual(result["status"], "problem")
        self.assertIn("/other", result["verdict"])
        self.assertNotIn("named first", rules.RULES["tmp_disk_tables_vs_tmpdir"]["caveat"])

    def test_r2_unparsed_or_unmapped_entry_is_unknown(self):
        host = {"disks": [rule_disk("/data", ["datadir"])]}
        for spec in ("ibtmp1:12M;broken", "ibtmp1:12M;ibtmp2:1",
                     "ibtmp1:12M:autoextend:max:1M",
                     "ibtmp1:12M;../other/ibtmp2:12M:autoextend"):
            with self.subTest(spec=spec):
                self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(host, mysql57(spec))["status"], "unknown")

    def test_r3_retransmit_setting_and_namespace_caveat(self):
        host = {"network": {"namespace": "other", "retrans_segs_per_s": 1.0,
                            "out_segs_per_s": 100.0, "retrans_pct": 1.0},
                "kernel": {"net.ipv4.tcp_keepalive_time": 7200}}
        result = rules._check_tcp_retransmits(host)
        self.assertFalse(any(setting and setting.get("name") == "net.ipv4.tcp_keepalive_time"
                             for setting in result.get("settings", [])))
        self.assertIn("mysqld's network namespace", result["verdict"])
        host["network"]["namespace"] = None
        self.assertIn("could not be confirmed", rules._check_tcp_retransmits(host)["verdict"])

    def test_r5_backlog_matches_pid_netstat_unreadable_entry(self):
        host = {"network": {"namespace": "same", "listen_overflows": None},
                "kernel": {"net.core.somaxconn": 128},
                "unreadable": [{"path": "/proc/1234/net/netstat", "reason": "permission"}]}
        sql = {"variables": {"version": "8.4.0", "version_comment": "MySQL Community Server",
                              "back_log": "100", "max_connections": "200"}}
        result = rules._check_back_log_vs_somaxconn(host, sql)
        self.assertIn("Unreadable host source: /proc/1234/net/netstat (permission)", result["verdict"])
        self.assertIn("/proc/<pid>/net/netstat", result["sources"])
        self.assertNotIn("host-wide", rules.RULES["tcp_retransmits"]["caveat"])
        host["network"]["listen_overflows"] = 1
        host["unreadable"] = []
        caveat = rules._check_back_log_vs_somaxconn(host, sql)["recommendation"]["caveat"]
        self.assertIn("mysqld's network namespace", caveat)
        self.assertNotIn("host-wide", caveat)
        self.assertNotIn("host-wide", rules.RULES["back_log_vs_somaxconn"]["caveat"])

    def test_r4_datadir_and_joined_role_paths_are_validated(self):
        self.assertEqual(hm._role_paths({"datadir": "/" + "a" * 5000, "redo": "redo"}), {})
        self.assertEqual(hm._role_paths({"datadir": "/data\x00", "redo": "redo"}), {})
        self.assertNotIn("redo", hm._role_paths({"datadir": "/data", "redo": "x" * 4091}))
        self.assertNotIn("redo", hm._role_paths({"datadir": "/data", "redo": "/data/line\nfeed"}))
        self.assertNotIn("redo", hm._role_paths({"datadir": "/data", "redo": "/data/line\x85feed"}))
        self.assertEqual(hm._role_paths({"datadir": "/data", "redo": "redo"})["redo"], "/data/redo")

    def test_r6_readable_positive_inode_match_proves_same_with_missing_tcp6(self):
        view = "header\n0: 00000000:0CEA 00000000:0000 0A 0:0 00:00000000 0 0 0 12345\n"
        self.assertEqual(hm._fxm1_network_namespace({"inode": 12345}, [view, None], [view, None]), "same")
        self.assertIsNone(hm._fxm1_network_namespace({"inode": 12345}, [view, None], ["header\n", None]))
        self.assertEqual(hm._fxm1_network_namespace({"inode": 12345}, [view, view], ["header\n", "header\n"]),
                         "other")

    def test_r7_raw_completion_counts_prevent_rounded_zero_from_claiming_no_io(self):
        first_row = {"device": "sda", "partition": None, "name": "sda", "mount": "/data", "fs_type": "ext4",
                     "mount_options": "rw", "roles": ["datadir"], "queue": {}, "vfs": {},
                     "filesystem_view": "same", "identity": {"major_minor": "8:0", "name": "sda"},
                     "stats": [10, 0, 10, 4294967290, 20, 0, 20, 4294967290, 0, 0, 0]}
        second_row = dict(first_row)
        second_row["stats"] = [11, 0, 10, 5, 22, 0, 20, 5, 0, 0, 0]
        first, second = {"disks": [first_row]}, {"disks": [second_row]}
        disk, = hm._disks(first, second, 60, [])
        self.assertEqual((disk["reads"], disk["writes"]), (1, 2))
        self.assertEqual((disk["reads_per_s"], disk["writes_per_s"]), (0.0, 0.0))
        self.assertIsNone(disk["read_await_ms"])
        self.assertIsNone(disk["write_await_ms"])
        host = {"disks": [dict(disk, roles=["datadir"])]}
        self.assertEqual(rules._check_disk_latency(host)["status"], "unknown")
        self.assertEqual(rules._fxb_await_state({"read_await_ms": None, "reads": 0, "reads_per_s": 0.0},
                                                "read_await_ms", "reads_per_s")[0], "none")


if __name__ == "__main__":
    unittest.main()
