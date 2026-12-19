"""Live recordings captured on the Linux VM lab (lane L, rerecorded by LIVE2 and LIVE3, 2026-12-18) through ebpf_catalog.parse.

Every fixture under test/fixtures/ebpf/live/<bpftrace version>/ is the raw merged stdout and stderr of
`timeout -s INT -k KB (N+KB) sudo -n -- bpftrace -f json -` run as user ops with sysbench oltp_read_write loading the
server (scripts/lab/linux/scenarios/ebpf-catalog.sh), next to a JSON header (vm, kernel, server version, entry, exit
code, seconds). bpftrace before 0.20 ran behind the exact `/usr/bin/env BPFTRACE_*` prefix of galera_host.trace_argv (the
header's argv field). KNOWN_ERRORS lists the recordings whose parse is an error today (none after LIVE3; raw evidence in
local/ebpf-1218/lab/live3/). When a fix lands, the entry moves out of KNOWN_ERRORS and the generic assertions
apply to it.
"""
import glob
import gzip
import json
import os
import unittest

from myflames import ebpf_catalog

LIVE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "ebpf", "live")

# LIVE3 (2026-12-18): with the run queue, TCP, off-CPU, fsync and page-fault changes, the decoder fixes and the
# /usr/bin/env prefix for bpftrace before 0.20, all 70 recordings parse. A recording that fails again goes here with
# its message and retryable flag.
KNOWN_ERRORS = {}


def _fixtures():
    for header in sorted(glob.glob(os.path.join(LIVE, "*", "*.json"))):
        version = os.path.basename(os.path.dirname(header))
        stem = os.path.basename(header)[:-5]
        with open(header, encoding="utf-8") as handle:
            meta = json.load(handle)
        base = header[:-5] + ".txt"
        if os.path.exists(base + ".gz"):  # recordings over 100 KB are stored compressed
            with gzip.open(base + ".gz", "rt", encoding="utf-8") as handle:
                text = handle.read()
        else:
            with open(base, encoding="utf-8") as handle:
                text = handle.read()
        yield stem, version, meta, text


class LiveFixtureParseTest(unittest.TestCase):
    def test_fixtures_exist_for_every_vm_and_entry(self):
        stems = {stem for stem, _v, _m, _t in _fixtures()}
        vms = ("u2204-ma1011", "deb12-ps84", "u2404-my84", "u2404-my80d", "r9-my97", "r9-ma114", "fed-ma118")
        for entry in ebpf_catalog.CATALOG:
            for vm in vms:
                self.assertIn("%s-%s" % (entry.id, vm), stems)

    def test_headers(self):
        for stem, version, meta, _text in _fixtures():
            with self.subTest(stem):
                self.assertEqual(stem, "%s-%s" % (meta["entry"], meta["vm"]))
                self.assertEqual(meta["bpftrace_version"].lstrip("v"), version)
                for key in ("kernel", "server_version", "exit_code", "seconds"):
                    self.assertIn(key, meta)

    def test_parse_no_error_or_the_recorded_error(self):
        for stem, version, meta, text in _fixtures():
            with self.subTest(stem):
                result = ebpf_catalog.parse(meta["entry"], text, version)
                if stem in KNOWN_ERRORS:
                    message, retryable = KNOWN_ERRORS[stem]
                    self.assertEqual(result.get("error"), message)
                    self.assertEqual(result.get("retryable"), retryable)
                else:
                    self.assertNotIn("error", result, result.get("error"))
                    self.assertIn("kind", result)

    def test_cpu_profile_has_stacks_with_server_frames_and_a_ratio(self):
        seen = 0
        # No supplied thread list: completeness uses server function names, including demangled arguments.
        # 0.26 now records address-free stacks, so its ratio is a float like every other version.
        expected = {
            "u2204-ma1011": (385, 0.0), "deb12-ps84": (250, 0.48),
            "u2404-my80d": (206, 0.3592), "u2404-my84": (200, 0.42),
            "fed-ma118": (333, 0.039), "r9-ma114": (350, 0.06), "r9-my97": (298, 0.094),
        }
        for stem, version, meta, text in _fixtures():
            if meta["entry"] != "cpu_profile":
                continue
            seen += 1
            with self.subTest(stem):
                result = ebpf_catalog.parse("cpu_profile", text, version)
                self.assertEqual(result["kind"], "stacks")
                self.assertGreater(result["total"], 0)
                self.assertTrue(result["stacks"])
                self.assertTrue(any(
                    any(("mysqld" in f) or ("mariadbd" in f) or ("(" in f) or ("::" in f) or f.endswith("_thread")
                        or f in ("handle_one_connection", "handle_connection", "log_flusher(log_t*)")
                        for f in stack["frames"])
                    for stack in result["stacks"]))
                ratio = result["early_stop_ratio"]
                self.assertEqual((result["total"], ratio), expected[meta["vm"]])
                self.assertIsInstance(ratio, float)
                self.assertTrue(0.0 <= ratio <= 1.0)
        self.assertEqual(seen, 7)

    def test_off_cpu_and_fsync_where_the_parse_works(self):
        for stem, version, meta, text in _fixtures():
            if meta["entry"] not in ("off_cpu", "fsync_by_file") or stem in KNOWN_ERRORS:
                continue
            with self.subTest(stem):
                result = ebpf_catalog.parse(meta["entry"], text, version)
                if meta["entry"] == "off_cpu":
                    self.assertGreater(result["total"], 0)
                    self.assertTrue(result["stacks"])
                    self.assertIsInstance(result["early_stop_ratio"], float)
                else:
                    # finding: vfs_fsync_range is largely inlined, so several VMs record few or no fsyncs
                    self.assertEqual(result["kind"], "histogram")
                    labels = [series["label"] for series in result["series"]]
                    if version == "0.14.0":
                        # 0.14 prints a multi-key map under the key ",", so the file name is not recorded.
                        self.assertEqual(labels, ["other"])
                    else:
                        self.assertIn("redo log", labels)
                        if meta["vm"] in ("deb12-ps84", "u2404-my80d", "u2404-my84", "r9-my97"):
                            self.assertIn("binary log", labels)


if __name__ == "__main__":
    unittest.main()
