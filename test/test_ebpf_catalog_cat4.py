"""Regression tests for CAT4 eBPF program warning and fsync compatibility fixes."""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from myflames import ebpf_catalog, ebpf_output


VERSIONS = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")


class TestCat4DeleteDiscard(unittest.TestCase):
    """Task 1: bpftrace 0.25+ wraps delete() in `_ = delete(...)`."""

    DELETE_CASES = (
        ("off_cpu", {"seconds": 10}, "    _ = delete(@off_ts, $t);", "    delete(@off_ts, $t);", "    delete(@off_ts[$t]);"),
        ("off_cpu", {"seconds": 10}, "    _ = delete(@off_k, $tid);", "    delete(@off_k, $tid);", "    delete(@off_k[$tid]);"),
        (
            "run_queue_latency",
            {"seconds": 10},
            "    if (@qtime[$tid] > 0) { _ = delete(@qtime, $tid); }",
            "    if (@qtime[$tid] > 0) { delete(@qtime, $tid); }",
            "    if (@qtime[$tid] > 0) { delete(@qtime[$tid]); }",
        ),
        ("run_queue_latency", {"seconds": 10}, "    _ = delete(@qtime, $next_t);", "    delete(@qtime, $next_t);", "    delete(@qtime[$next_t]);"),
        ("block_io_latency", {"seconds": 10}, "    _ = delete(@rq_ts, ($dev, $sec));", "    delete(@rq_ts, ($dev, $sec));", "    delete(@rq_ts[$dev, $sec]);"),
        ("block_io_latency", {"seconds": 10}, "    _ = delete(@rq_comm, ($dev, $sec));", "    delete(@rq_comm, ($dev, $sec));", "    delete(@rq_comm[$dev, $sec]);"),
        ("fsync_by_file", {"seconds": 10}, "  _ = delete(@file, tid);", "  delete(@file, tid);", "  delete(@file[tid]);"),
        ("slow_fs_ops", {"seconds": 10, "min_ms": 10}, "  _ = delete(@ts_r, tid);", "  delete(@ts_r, tid);", "  delete(@ts_r[tid]);"),
        ("slow_fs_ops", {"seconds": 10, "min_ms": 10}, "  _ = delete(@ts_f, tid);", "  delete(@ts_f, tid);", "  delete(@ts_f[tid]);"),
        ("tcp_sessions", {"seconds": 10, "port": 3306}, "      _ = delete(@owned, args.skaddr);", "      delete(@owned, args.skaddr);", None),
        ("tcp_retransmits_drops", {"seconds": 10, "port": 3306}, "      _ = delete(@mysock, args.skaddr);", "      delete(@mysock, args.skaddr);", None),
        ("syscalls", {"seconds": 10, "acknowledge_overhead": True}, "  _ = delete(@ts, tid);", "  delete(@ts, tid);", "  delete(@ts[tid]);"),
        (
            "page_faults_oom",
            {"seconds": 10},
            "    _ = delete(@target_threads, $tid);",
            "    delete(@target_threads, $tid);",
            "    delete(@target_threads[$tid]);",
        ),
        (
            "page_faults_oom",
            {"seconds": 10},
            "  if (@target_threads[$tid] > 0) { _ = delete(@target_threads, $tid); }",
            "  if (@target_threads[$tid] > 0) { delete(@target_threads, $tid); }",
            "  if (@target_threads[$tid] > 0) { delete(@target_threads[$tid]); }",
        ),
    )

    def test_025_plus_uses_discard_expr_and_has_no_bare_delete(self):
        for ver in ("0.25.0", "0.26.0"):
            for entry_id, opts, expected_line, _pre25_line, _old_line in self.DELETE_CASES:
                with self.subTest(ver=ver, entry_id=entry_id, line=expected_line):
                    prog = ebpf_catalog.program(entry_id, opts, ver, 4242)
                    lines = prog.splitlines()
                    self.assertIn(expected_line, lines)
                    # Every standalone delete() statement on 0.25+ must be discarded.
                    self.assertIsNone(re.search(r"(?m)(?<!_ = )\bdelete\(", prog))

    def test_pre_025_variants_keep_prior_delete_syntax(self):
        for entry_id, opts, _line_025, line_022_024, line_old in self.DELETE_CASES:
            for ver in ("0.22.0", "0.24.0"):
                with self.subTest(ver=ver, entry_id=entry_id, line=line_022_024):
                    prog = ebpf_catalog.program(entry_id, opts, ver, 4242)
                    self.assertNotIn("_ = delete(", prog)
                    self.assertIn(line_022_024, prog.splitlines())
            for ver in ("0.14.0", "0.17.0", "0.20.2", "0.21.0"):
                expected = line_old
                if expected is None:
                    arg = "args->" if ver in ("0.14.0", "0.17.0") else "args."
                    if entry_id == "tcp_sessions":
                        expected = "      delete(@owned[%sskaddr]);" % arg
                    else:
                        expected = "      delete(@mysock[%sskaddr]);" % arg
                with self.subTest(ver=ver, entry_id=entry_id, line=expected):
                    prog = ebpf_catalog.program(entry_id, opts, ver, 4242)
                    self.assertNotIn("_ = delete(", prog)
                    self.assertIn(expected, prog.splitlines())


class TestCat4SyscallsUnsignedMath(unittest.TestCase):
    """Task 2: syscalls avoids uint64->int64 implicit cast and signed division warnings."""

    def test_syscalls_uses_explicit_unsigned_latency_math_across_versions(self):
        for ver in ("0.14.0", "0.17.0", "0.20.2", "0.24.0", "0.25.0", "0.26.0"):
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program(
                    "syscalls", {"seconds": 10, "acknowledge_overhead": True}, ver, 4242
                )
                lines = prog.splitlines()
                expected_del = (
                    "  _ = delete(@ts, tid);"
                    if tuple(int(p) for p in ver.split(".")[:2]) >= (0, 25)
                    else ("  delete(@ts, tid);" if tuple(int(p) for p in ver.split(".")[:2]) >= (0, 22) else "  delete(@ts[tid]);")
                )
                expected_block = [
                    "tracepoint:raw_syscalls:sys_exit /pid == 4242 && @ts[tid] > 0/ {",
                    "  $ts = @ts[tid];",
                    expected_del,
                    "  $now = nsecs;",
                    "  $us = $now > $ts ? (uint64)((int64)$now - (int64)$ts) / (uint64)1000 : (uint64)0;",
                ]
                start = lines.index(expected_block[0])
                self.assertEqual(lines[start : start + len(expected_block)], expected_block)
                self.assertNotIn("(nsecs - @ts[tid]) / 1000", prog)


class TestCat4FsyncAddrspaceAndShape(unittest.TestCase):
    """Tasks 3 & 4: fsync_by_file keeps fd arithmetic in kernel addrspace and consistent shape."""

    def test_fsync_by_file_wraps_fd_with_kptr_across_all_versions(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("fsync_by_file", {"seconds": 10}, ver, 9001)
                lines = prog.splitlines()
                arg = "args->" if ver in ("0.14.0", "0.17.0") else "args."
                ptr = "." if ver == "0.26.0" else "->"

                self.assertEqual(lines.count("  $fd = (uint64)%sfd;" % arg), 2)
                self.assertEqual(lines.count("  $kfd = kptr($fd);"), 2)
                self.assertEqual(lines.count("      if ($kfd < (uint64)$fdt%smax_fds) {" % ptr), 2)
                if ver == "0.14.0":
                    # Lab, 0.14.0 on 5.15: a `uint64 *` cast read 0, so every
                    # key was empty; typed arithmetic on struct file ** reads it.
                    self.assertEqual(lines.count("        $farr = $fdt->fd;"), 2)
                    self.assertEqual(lines.count("          $faddr = (uint64)*($farr + $kfd);"), 2)
                    self.assertNotIn("(uint64 *)", prog)
                else:
                    self.assertEqual(
                        lines.count("          $fp = kptr((uint64 *)($farr + $kfd * (uint64)8));"),
                        2,
                    )

                # Old unannotated $fd comparisons/arithmetic triggered Addrspace mismatch on every version.
                self.assertNotIn("if ($fd < (uint64)$fdt%smax_fds)" % ptr, prog)
                self.assertNotIn("$farr + $fd * (uint64)8", prog)

    def test_fsync_typed_fd_lookup_only_below_017(self):
        for ver, typed in (("0.14.0", True), ("0.16.1", True), ("0.17.0", False), ("0.26.0", False)):
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("fsync_by_file", {"seconds": 10}, ver, 9001)
                self.assertEqual("$faddr = (uint64)*($farr + $kfd);" in prog, typed)
                self.assertEqual("$fp = kptr((uint64 *)($farr + $kfd * (uint64)8));" in prog, not typed)

    def test_live_014_fsync_recording_names_the_redo_log(self):
        # Lab, u2204-ma1011 (bpftrace 0.14.0, MariaDB 10.11) under sysbench,
        # after the typed lookup: the key carries the parent and file names.
        raw = "\n".join([
            '{"type": "attached_probes", "data": {"probes": 5}}',
            json.dumps({"type": "hist", "data": {"@fsync_us": {
                "mysql,ib_logfile0": [{"min": 256, "max": 511, "count": 7}],
            }}}),
        ]) + "\n"
        result = ebpf_catalog.parse("fsync_by_file", raw, "0.14.0")
        self.assertEqual([(s["label"], s["count"]) for s in result["series"]], [("redo log", 7)])

    def test_ebpf_output_and_catalog_normalize_tuple_and_single_string_fsync_keys(self):
        tuple_raw = "\n".join(
            [
                '{"type": "attached_probes", "data": {"probes": 5}}',
                json.dumps(
                    {
                        "type": "hist",
                        "data": {
                            "@fsync_us": {
                                "#innodb_redo,#ib_redo0": [{"min": 256, "max": 511, "count": 4}],
                                "mysql,binlog.000008": [{"min": 512, "max": 1023, "count": 3}],
                                ",": [{"min": 128, "max": 255, "count": 2}],
                            }
                        },
                    }
                ),
            ]
        ) + "\n"
        single_raw = "\n".join(
            [
                '{"type": "attached_probes", "data": {"probes": 5}}',
                json.dumps(
                    {
                        "type": "hist",
                        "data": {
                            "@fsync_us": {
                                "#ib_redo0": [{"min": 256, "max": 511, "count": 4}],
                                "binlog.000008": [{"min": 512, "max": 1023, "count": 3}],
                                "": [{"min": 128, "max": 255, "count": 2}],
                            }
                        },
                    }
                ),
            ]
        ) + "\n"

        # Output layer returns uniform decoded hist events for both key shapes.
        tuple_evs = [e for e in ebpf_output.read_events(tuple_raw, "0.14.0") if e.get("type") == "hist"]
        single_evs = [e for e in ebpf_output.read_events(single_raw, "0.14.0") if e.get("type") == "hist"]
        self.assertEqual(len(tuple_evs), 1)
        self.assertEqual(len(single_evs), 1)

        parsed_tuple = ebpf_catalog.parse("fsync_by_file", tuple_raw, "0.14.0")
        parsed_single = ebpf_catalog.parse("fsync_by_file", single_raw, "0.14.0")
        self.assertEqual(parsed_tuple["kind"], "histogram")
        self.assertEqual(parsed_tuple["unit"], "us")
        self.assertEqual(parsed_single["kind"], parsed_tuple["kind"])
        self.assertEqual(parsed_single["unit"], parsed_tuple["unit"])
        self.assertEqual(parsed_single["series"], parsed_tuple["series"])


if __name__ == "__main__":
    unittest.main()
