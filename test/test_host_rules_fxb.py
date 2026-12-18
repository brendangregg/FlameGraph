"""Disk, network and temporary-table verdicts for the host report contract."""
import copy
import unittest

from myflames import host_rules as rules


def disk(mount, roles, **extra):
    result = {"mount": mount, "device": "sda", "roles": roles, "filesystem_view": "same",
              "free_bytes": 50, "total_bytes": 100, "free_inodes": 10, "total_inodes": 100,
              "fs_type": "ext4", "read_await_ms": 1, "write_await_ms": 2,
              "reads": 1, "writes": 1, "reads_per_s": 1, "writes_per_s": 1,
              "in_flight": 0, "util_pct": 25}
    result.update(extra)
    return result


def host():
    return {"mount_namespace": "other", "disks": [disk("/data", ["datadir", "redo"]),
            disk("/tmp", ["tmpdir"])], "network": {"namespace": "same", "listen_overflows": 0,
            "listen_drops": 0}, "kernel": {"net.core.somaxconn": 128}}


def sql(version="8.4.0"):
    return {"variables": {"version": version, "version_comment": "MySQL Community Server",
            "datadir": "/data", "back_log": "100", "max_connections": "200"},
            "status_rates": {"Created_tmp_disk_tables": 1, "Innodb_data_fsyncs": 10,
                             "Innodb_os_log_fsyncs": 5}}


class HostRulesFXB(unittest.TestCase):
    def test_a1_views_are_per_disk(self):
        h = host()
        self.assertEqual(rules._check_disk_free_space(h)["status"], "ok")
        self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, sql())["status"], "ok")
        for view in ("other", None):
            h["disks"][0]["filesystem_view"] = view
            self.assertEqual(rules._check_disk_free_space(h)["status"], "unknown")
            self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, sql())["status"], "unknown")
        h = host()
        h["disks"][1]["filesystem_view"] = "other"
        result = rules._check_disk_free_space(h)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("50.0% free on /data", result["verdict"])  # the datadir disk is still judged
        self.assertIn("different filesystem at", result["verdict"])
        h["disks"][0]["free_bytes"] = 0  # a full datadir is a problem even beside a private /tmp
        self.assertEqual(rules._check_disk_free_space(h)["status"], "problem")
        h["disks"][0]["free_bytes"] = 50
        self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, sql())["status"], "ok")
        h["disks"][1]["filesystem_view"] = None
        maria = sql("11.4.0-MariaDB")
        maria["variables"]["version_comment"] = "MariaDB Server"
        self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, maria)["status"], "unknown")

    def test_a3_network_namespace(self):
        h = host()
        self.assertEqual(rules._check_back_log_vs_somaxconn(h, sql())["status"], "ok")
        h["network"]["namespace"] = "other"
        d = rules._check_back_log_vs_somaxconn(h, sql())
        self.assertEqual(d["status"], "unknown")
        self.assertIn("cannot read", d["verdict"])
        d = rules._check_listen_overflows(h)
        self.assertIn("cannot read", d["verdict"])
        self.assertFalse(any(x and x.get("name") == "net.core.somaxconn" for x in d.get("settings", [])))
        h["network"]["namespace"] = None
        for d in (rules._check_back_log_vs_somaxconn(h, sql()), rules._check_listen_overflows(h)):
            self.assertIn("could not be confirmed", d["verdict"])

    def test_a9_no_completions_and_fsync(self):
        h = host()
        d = h["disks"][0]
        d.update(read_await_ms=None, write_await_ms=None, reads=0, writes=0,
                 reads_per_s=0, writes_per_s=0, in_flight=2)
        self.assertEqual(rules._check_disk_latency(h)["status"], "watch")
        self.assertEqual(rules._check_fsyncs_vs_device_latency(h, sql())["status"], "unknown")
        d["in_flight"] = 0
        result = rules._check_disk_latency(h)
        self.assertEqual(result["status"], "ok")
        self.assertIn("no I/O completed", result["verdict"])
        d["reads_per_s"] = None
        d["reads"] = None
        self.assertEqual(rules._check_disk_latency(h)["status"], "unknown")
        h["disks"][0]["roles"] = ["datadir"]
        h["disks"].append(disk("/redo", ["redo"], write_await_ms=4))
        partial = rules._check_fsyncs_vs_device_latency(h, sql())
        self.assertIn("Datadir device write latency was not measured", partial["verdict"])

    def test_a10_approximate_busy_time(self):
        result = rules._check_disk_utilization(host())
        self.assertIn("about 25.0%", result["verdict"])
        self.assertIn("undercount", result["explanation"] if "explanation" in result else str(result))

    def test_a14_missing_engine_is_unknown(self):
        for version in ("5.7.44", "8.0.12", "8.0.15"):
            result = rules._check_tmp_disk_tables_vs_tmpdir(host(), sql(version))
            self.assertEqual(result["status"], "unknown")
            self.assertIn("internal_tmp_disk_storage_engine", result["verdict"])

    def test_a15_legacy_temp_location_and_boundary(self):
        h = host()
        h["disks"].append(disk("/fast", ["other"], free_bytes=0))
        for version in ("5.7.44", "8.0.12"):
            s = sql(version)
            s["variables"].update(internal_tmp_disk_storage_engine="INNODB", innodb_data_home_dir="/fast",
                                  innodb_temp_data_file_path="ibtmp1:12M:autoextend")
            result = rules._check_tmp_disk_tables_vs_tmpdir(h, s)
            self.assertEqual(result["status"], "problem")
            s["variables"]["innodb_temp_data_file_path"] = "ibtmp1:12M;second:12M:autoextend"
            self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, s)["status"], "problem")
            s["variables"]["innodb_data_home_dir"] = ""
            self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, s)["status"], "ok")
            s["variables"]["innodb_data_home_dir"] = "subdir"
            self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, s)["status"], "ok")
            for key in ("innodb_data_home_dir", "innodb_temp_data_file_path"):
                broken = copy.deepcopy(s)
                del broken["variables"][key]
                self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, broken)["status"], "unknown")
            s["variables"]["innodb_temp_data_file_path"] = "/tmp/ibtmp1:12M:autoextend"
            # MySQL appends even a leading slash to innodb_data_home_dir.
            self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, s)["status"], "ok")
            # An empty innodb_data_home_dir is unset ("./", under the datadir) or
            # explicitly empty (the absolute name as is): SHOW VARIABLES cannot tell.
            for spec in ("/tmp/ibtmp1:12M:autoextend", "ibtmp1:12M;/tmp/second:12M:autoextend"):
                s["variables"].update(innodb_data_home_dir="", innodb_temp_data_file_path=spec)
                result = rules._check_tmp_disk_tables_vs_tmpdir(h, s)
                self.assertEqual(result["status"], "unknown", spec)
                self.assertIn("innodb_data_home_dir is empty", result["verdict"])
        s = sql("8.0.13")
        s["variables"]["internal_tmp_disk_storage_engine"] = "INNODB"
        self.assertEqual(rules._check_tmp_disk_tables_vs_tmpdir(h, s)["status"], "ok")

    def test_a16_overflow_verdict(self):
        h = host()
        h["network"].update(listen_overflows=3, listen_drops=3)
        d = rules._check_listen_overflows(h)
        self.assertEqual(d["status"], "problem")
        self.assertIn("refused or delayed", d["verdict"])
        self.assertNotIn("SYN", d["verdict"])


if __name__ == "__main__":
    unittest.main()
