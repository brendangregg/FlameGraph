"""Regression tests for CAT1 eBPF catalog fixes (L1, L2, L4, L5, B1, B9, B14)."""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from myflames import ebpf_catalog


VERSIONS = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")


class TestCat1BlockIoLatency(unittest.TestCase):
    """L1: block_io_latency copies dev and sector into locals before map indexing."""

    def test_copies_dev_and_sector_to_locals_across_all_versions(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("block_io_latency", {"seconds": 10}, ver, 4242)
                arg_prefix = "args->" if ver in ("0.14.0", "0.17.0") else "args."
                # Each of the three block tracepoints must bind dev and sector into locals.
                self.assertEqual(prog.count("$dev = %sdev;" % arg_prefix), 3)
                self.assertEqual(prog.count("$sec = %ssector;" % arg_prefix), 3)
                # Map keys must use the locals, never dereference ctx fields directly in keys.
                self.assertNotIn("@rq_ts[%sdev" % arg_prefix, prog)
                self.assertNotIn("@rq_tid[%sdev" % arg_prefix, prog)
                self.assertNotIn("@rq_comm[%sdev" % arg_prefix, prog)
                self.assertIn("@rq_ts[$dev, $sec]", prog)
                self.assertIn("@io_us[$dev >> 20, $dev & 1048575, %srwbs, @rq_tid[$dev, $sec], @rq_comm[$dev, $sec]] = hist($us);" % arg_prefix, prog)
                if ver == "0.26.0":
                    self.assertIn("delete(@rq_ts, ($dev, $sec));", prog)
                else:
                    self.assertIn("delete(@rq_ts[$dev, $sec]);", prog)

    def test_block_io_latency_uses_unsigned_division(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("block_io_latency", {"seconds": 10}, ver, 4242)
                self.assertNotIn("(nsecs - $ts) / 1000", prog)
                self.assertIn("/ (uint64)1000", prog)


class TestCat1FsyncByFile(unittest.TestCase):
    """L4: fsync_by_file uses fsync/fdatasync syscall tracepoints and fd BTF walk."""

    def test_uses_fsync_and_fdatasync_syscall_tracepoints_not_vfs_fsync_range(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("fsync_by_file", {"seconds": 15}, ver, 9001)
                self.assertNotIn("vfs_fsync_range", prog)
                self.assertIn("tracepoint:syscalls:sys_enter_fsync /pid == 9001/", prog)
                self.assertIn("tracepoint:syscalls:sys_enter_fdatasync /pid == 9001/", prog)
                self.assertIn("tracepoint:syscalls:sys_exit_fsync /pid == 9001 && @ts[tid] > 0/", prog)
                self.assertIn("tracepoint:syscalls:sys_exit_fdatasync /pid == 9001 && @ts[tid] > 0/", prog)

    def test_walks_curtask_fdtable_with_version_syntax_and_no_string_scratch_maps(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("fsync_by_file", {"seconds": 15}, ver, 9001)
                arg_prefix = "args->" if ver in ("0.14.0", "0.17.0") else "args."
                ptr = "." if ver == "0.26.0" else "->"
                self.assertIn("$fd = (uint64)%sfd;" % arg_prefix, prog)
                # RV5 K2: the file is found on entry, before the descriptor can
                # be closed and reused; exit reads names from that file address.
                enter, _, exit_part = prog.partition("tracepoint:syscalls:sys_exit_fsync")
                self.assertIn("$fdt%sfd" % ptr, enter)
                self.assertIn("@file[tid] = $faddr;", enter)
                self.assertNotIn("$fdt", exit_part)
                self.assertIn("$faddr = @file[tid];", exit_part)
                self.assertIn("clear(@file);", exit_part)
                self.assertNotIn("@fd[", prog)
                self.assertIn("(struct task_struct *)curtask", prog)
                self.assertIn("$task%sfiles" % ptr, prog)
                self.assertIn("$files%sfdt" % ptr, prog)
                self.assertIn("$fdt%smax_fds" % ptr, prog)
                self.assertIn("$fdt%sfd" % ptr, prog)
                self.assertIn("$file%sf_path.dentry" % ptr, prog)
                self.assertIn("$d%sd_parent" % ptr, prog)
                self.assertIn("$dp%sd_name.name" % ptr, prog)
                self.assertIn("$d%sd_name.name" % ptr, prog)
                # No string scratch maps that could fail JSON parsing at exit.
                self.assertNotIn("@fname", prog)
                self.assertNotIn("@dname", prog)
                # Unresolved fd still records into @fsync_us under empty name ("other").
                self.assertIn('@fsync_us["", ""] = hist($us);', prog)
                # Unsigned division avoids 0.26 signed '/' warning.
                self.assertNotIn("(nsecs - @ts[tid]) / 1000", prog)
                self.assertIn("/ (uint64)1000", prog)

    def test_entry_text_documents_fallback_and_classifier_handles_empty_and_redo_dir(self):
        entry = ebpf_catalog.get_entry("fsync_by_file")
        self.assertIn("fdatasync", entry.question.lower())
        self.assertIn("other", entry.question.lower())
        self.assertIn("btf", entry.needs)
        self.assertEqual(ebpf_catalog._classify_mysql_file("", ""), "other")
        self.assertEqual(ebpf_catalog._classify_mysql_file("mysql", "#innodb_redo"), "redo log")

        raw = "\n".join(
            [
                '{"type":"attached_probes","data":{"probes":5}}',
                json.dumps(
                    {
                        "type": "hist",
                        "data": {
                            "@fsync_us": {
                                "#innodb_redo,#ib_redo0": [{"min": 256, "max": 511, "count": 4}],
                                ",": [{"min": 128, "max": 255, "count": 2}],
                            }
                        },
                    }
                ),
            ]
        ) + "\n"
        res = ebpf_catalog.parse("fsync_by_file", raw, "0.26.0")
        labels = {s["label"]: s["count"] for s in res["series"]}
        self.assertEqual(labels["redo log"], 4)
        self.assertEqual(labels["other"], 2)


class TestCat1SlowFsOps(unittest.TestCase):
    """L2 & B9: slow_fs_ops removes string scratch maps, deletes on all exit paths, states scope."""

    def test_no_string_scratch_maps_and_unconditional_ts_delete_before_threshold(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("slow_fs_ops", {"seconds": 15, "min_ms": 20}, ver, 77)
                # No string scratch maps at all (cannot leak non-integer maps at exit).
                for bad_map in ("@fn_r", "@dn_r", "@fn_w", "@dn_w", "@fn_f", "@dn_f"):
                    self.assertNotIn(bad_map, prog)
                # Each timestamp map entry is deleted on exit before the $us >= threshold check.
                for tag in ("r", "w", "f"):
                    del_stmt = (
                        "delete(@ts_%s, tid);" % tag
                        if ver == "0.26.0"
                        else "delete(@ts_%s[tid]);" % tag
                    )
                    self.assertIn(del_stmt, prog)
                    del_pos = prog.index(del_stmt)
                    thresh_pos = prog.index("if ($us >= 20000)", del_pos)
                    self.assertLess(del_pos, thresh_pos)
                # Unsigned division avoids 0.26 signed '/' warning.
                self.assertNotIn("(nsecs - @ts_r[tid]) / 1000", prog)
                self.assertIn("/ (uint64)1000", prog)

    def test_entry_text_states_vfs_scope_and_aio_io_uring_exclusion(self):
        entry = ebpf_catalog.get_entry("slow_fs_ops")
        q = entry.question.lower()
        self.assertIn("vfs_read", q)
        self.assertIn("vfs_write", q)
        self.assertIn("vfs_fsync_range", q)
        self.assertIn("io_submit", q)
        self.assertIn("io_uring", q)


class TestCat1PageFaultsOom(unittest.TestCase):
    """L5, B1, B14: page_faults_oom uses portable mark_victim pid only and map-counts major faults."""

    def test_program_uses_only_pid_on_mark_victim_and_no_per_fault_printf(self):
        for ver in VERSIONS:
            with self.subTest(ver=ver):
                prog = ebpf_catalog.program("page_faults_oom", {"seconds": 15}, ver, 555)
                arg_prefix = "args->" if ver in ("0.14.0", "0.17.0") else "args."
                # B1 / L5: no Linux 6.9-only mark_victim fields.
                for field in ("total_vm", "anon_rss", "file_rss", "oom_score_adj"):
                    self.assertNotIn(field, prog)
                self.assertIn("if (%spid == 555 || @target_threads[(uint64)%spid] > 0)" % (arg_prefix, arg_prefix), prog)
                self.assertIn(
                    'printf("oom_kill\\t%%llu\\t%%d\\n", elapsed / (uint64)1000000, %spid);' % arg_prefix,
                    prog,
                )
                # B14: major faults counted in kernel map only, never printed per fault.
                self.assertIn("@major_faults[tid, comm] = count();", prog)
                self.assertNotIn('printf("major_fault', prog)

    def test_parser_accepts_portable_oom_line_and_major_fault_map_counts(self):
        parsed_oom = ebpf_catalog._parse_fault_oom_line("oom_kill\t4250\t555", None)
        self.assertEqual(
            parsed_oom,
            {
                "at_s": 4.25,
                "fields": {
                    "event": "oom_kill",
                    "victim_pid": 555,
                },
            },
        )
        # Truncated oom_kill line is ignored.
        self.assertIsNone(ebpf_catalog._parse_fault_oom_line("oom_kill\t4250", None))

        # Full parse combines OOM printf event with kernel-aggregated major fault counts.
        raw = "\n".join(
            [
                '{"type":"attached_probes","data":{"probes":3}}',
                '{"type":"printf","data":"oom_kill\\t4250\\t555\\n"}',
                json.dumps(
                    {
                        "type": "map",
                        "data": {
                            "@major_faults": {
                                "401,connection": 50000,
                                "402,ib_io_rd-1": 1200,
                            }
                        },
                    }
                ),
            ]
        ) + "\n"
        res = ebpf_catalog.parse("page_faults_oom", raw, "0.26.0")
        self.assertEqual(res["kind"], "events")
        self.assertEqual(res["dropped"], 0)
        self.assertEqual(len(res["events"]), 1)
        self.assertEqual(
            res["events"][0],
            {"at_s": 4.25, "fields": {"event": "oom_kill", "victim_pid": 555}},
        )
        fault_by_tid = {
            row["tid"]: row
            for row in res["fault_summary"]
        }
        self.assertEqual(fault_by_tid[401]["event"], "major_fault")
        self.assertEqual(fault_by_tid[401]["thread"], "connection")
        self.assertEqual(fault_by_tid[401]["count"], 50000)
        self.assertEqual(fault_by_tid[402]["thread"], "InnoDB I/O")
        self.assertEqual(fault_by_tid[402]["count"], 1200)


if __name__ == "__main__":
    unittest.main()
