"""Tests for myflames.ebpf_catalog (Tier B recordings, programs, budgets, threads, parse)."""

import json
import inspect
import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from myflames import ebpf_catalog


class _MockEbpfOutputError(ValueError):
    """Test double matching SPEC 4b ebpf_output.EbpfOutputError."""

    def __init__(self, message, retryable=False):
        super().__init__(message)
        self.retryable = bool(retryable)


def _mock_stack_frames(stack_text):
    """SPEC 4b stack_frames(stack_text) -> [frame, ...] root-first."""
    assert isinstance(stack_text, str)
    lines = [ln.strip() for ln in stack_text.splitlines() if ln.strip()]
    frames = []
    for ln in reversed(lines):
        # Strip leading hex address if present.
        parts = ln.split(None, 1)
        sym = parts[1] if len(parts) == 2 and all(c in "0123456789abcdefABCDEF" for c in parts[0]) else ln
        # Strip trailing module suffix "(...)" except "([unknown])" or "(inlined)".
        if sym.endswith(")") and " (" in sym:
            base, mod = sym.rsplit(" (", 1)
            if mod == "[unknown])":
                sym = "[unknown]"
            else:
                sym = base
        elif "([unknown])" in sym:
            sym = "[unknown]"
        # Strip "+offset".
        if "+" in sym and sym != "[unknown]":
            sym = sym.rsplit("+", 1)[0]
        frames.append(sym)
    return frames


def _mock_histogram(buckets, unit):
    """SPEC 4b histogram(buckets, unit) -> summary dict with estimated percentiles."""
    assert isinstance(buckets, list)
    assert isinstance(unit, str) and unit
    norm = []
    total = 0
    for b in buckets:
        low = b.get("min")
        high = b.get("max")
        cnt = int(b.get("count", 0))
        if low is None and high is not None:
            low = 0
            high_out = high + 1
        elif high is None and low is not None:
            high_out = low * 2 if low > 0 else 1
        else:
            low = int(low) if low is not None else 0
            high_out = int(high) + 1 if high is not None else low + 1
        norm.append({"low": low, "high": high_out, "count": cnt})
        total += cnt

    def _pct(q):
        if total <= 0:
            return 0
        target = total * q
        seen = 0
        for b in norm:
            seen += b["count"]
            if seen >= target:
                return b["high"]
        return norm[-1]["high"] if norm else 0

    return {
        "count": total,
        "buckets": norm,
        "p50": _pct(0.50),
        "p95": _pct(0.95),
        "p99": _pct(0.99),
        "estimated": True,
    }


def _mock_early_stop_ratio(stacks, thread_entries):
    """SPEC 4b early_stop_ratio(stacks, thread_entries) -> 0..1."""
    entry_set = set(thread_entries)
    libc_entries = {"start_thread", "clone3", "__clone"}
    total = 0
    early = 0
    for item in stacks:
        cnt = int(item["count"])
        total += cnt
        frames = [f for f in item["frames"] if f not in libc_entries]
        if not any(f in entry_set for f in frames):
            early += cnt
    return (early / total) if total > 0 else 0.0


def _make_mock_output(events_or_exc):
    """Build a mock ebpf_output module obeying SPEC 4b exact signatures."""

    def read_events(text, version, cap=32 << 20):
        assert isinstance(text, str)
        assert isinstance(version, str)
        assert isinstance(cap, int)
        if isinstance(events_or_exc, Exception):
            raise events_or_exc
        if callable(events_or_exc):
            return events_or_exc(text, version, cap)
        return list(events_or_exc)

    mod = SimpleNamespace(
        EbpfOutputError=_MockEbpfOutputError,
        read_events=mock.MagicMock(side_effect=read_events),
        stack_frames=mock.MagicMock(side_effect=_mock_stack_frames),
        histogram=mock.MagicMock(side_effect=_mock_histogram),
        early_stop_ratio=mock.MagicMock(side_effect=_mock_early_stop_ratio),
    )
    return mod


class TestEbpfCatalogMetadata(unittest.TestCase):
    """Verify CATALOG structure, Tier B completeness, and entries() readiness logic."""

    def test_catalog_has_ten_tier_b_entries_and_valid_schema(self):
        self.assertEqual(len(ebpf_catalog.CATALOG), 10)
        ids = [e.id for e in ebpf_catalog.CATALOG]
        self.assertEqual(len(set(ids)), 10)
        self.assertEqual(
            ids,
            [
                "cpu_profile",
                "off_cpu",
                "run_queue_latency",
                "block_io_latency",
                "fsync_by_file",
                "slow_fs_ops",
                "tcp_sessions",
                "tcp_retransmits_drops",
                "syscalls",
                "page_faults_oom",
            ],
        )
        for entry in ebpf_catalog.CATALOG:
            self.assertIn(entry.kind, ("stacks", "histogram", "table", "events"))
            self.assertIn(entry.overhead, ("low", "medium", "high"))
            self.assertIsInstance(entry.options, dict)
            for opt_name, bounds in entry.options.items():
                self.assertEqual(len(bounds), 3, opt_name)
                mn, mx, df = bounds
                self.assertTrue(all(isinstance(x, int) and not isinstance(x, bool) for x in bounds))
                self.assertLessEqual(mn, df)
                self.assertLessEqual(df, mx)
        syscalls = ebpf_catalog.get_entry("syscalls")
        self.assertEqual(syscalls.overhead, "high")
        self.assertIn("acknowledge_overhead", syscalls.needs)
        self.assertEqual(syscalls.options["seconds"], (5, 30, 10))

    def test_entries_matches_readiness_contract_and_gates_btf_sudo_version(self):
        readiness = {
            "state": "ready",
            "proof": {"status": "proved", "pid": 1234, "unit": "mysql.service"},
            "ssh": {"connection_id": "ssh-abc", "user": "ops", "root": False},
            "ebpf": {
                "bpftrace": {"path": "/usr/bin/bpftrace", "version": "0.20.2"},
                "btf": True,
                "sudo": {"status": "allowed"},
                "root_login": False,
            },
        }
        items = ebpf_catalog.entries(None, readiness)
        self.assertEqual(len(items), 10)
        by_id = {item["id"]: item for item in items}
        self.assertTrue(all(item["enabled"] and item["why_not"] is None for item in items))
        self.assertEqual(
            by_id["cpu_profile"]["options"],
            {"seconds": {"min": 5, "max": 120, "default": 30}},
        )
        self.assertEqual(
            by_id["syscalls"]["options"],
            {
                "seconds": {"min": 5, "max": 30, "default": 10},
                "acknowledge_overhead": {"type": "bool", "required": True},
            },
        )

        # Missing BTF disables BTF-dependent kfunc entries on 0.20, and also tracepoint args on 0.26.
        no_btf_020 = ebpf_catalog.entries("0.20.2", {"btf": False, "sudo": {"status": "allowed"}})
        no_btf_020_map = {item["id"]: item for item in no_btf_020}
        self.assertTrue(no_btf_020_map["cpu_profile"]["enabled"])
        self.assertFalse(no_btf_020_map["fsync_by_file"]["enabled"])
        self.assertIn("BTF", no_btf_020_map["fsync_by_file"]["why_not"])
        self.assertFalse(no_btf_020_map["slow_fs_ops"]["enabled"])

        no_btf_026 = ebpf_catalog.entries("0.26.0", {"btf": False, "root_login": True})
        no_btf_026_map = {item["id"]: item for item in no_btf_026}
        self.assertTrue(no_btf_026_map["cpu_profile"]["enabled"])
        self.assertFalse(no_btf_026_map["off_cpu"]["enabled"])
        self.assertIn("BTF", no_btf_026_map["off_cpu"]["why_not"])

        # Sudo denied disables everything unless root_login is True.
        no_sudo = ebpf_catalog.entries("0.20.2", {"btf": True, "sudo": {"status": "denied"}})
        self.assertTrue(all(not item["enabled"] and item["why_not"] for item in no_sudo))

        # bpftrace too old or missing disables all entries with plain sentence.
        too_old = ebpf_catalog.entries("0.13.0", {"btf": True})
        self.assertTrue(all(not item["enabled"] and "0.14" in item["why_not"] for item in too_old))
        missing = ebpf_catalog.entries(None, {"btf": True})
        self.assertTrue(all(not item["enabled"] and item["why_not"] for item in missing))


class TestEbpfProgramGeneration(unittest.TestCase):
    """Verify version-specific probe spelling, PID filtering, self-exit, and validation."""

    VERSIONS = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")

    def test_every_entry_renders_for_all_versions_with_pid_and_self_exit(self):
        pid = 4242
        for ver in self.VERSIONS:
            for entry in ebpf_catalog.CATALOG:
                opts = {"seconds": 15}
                if entry.id == "syscalls":
                    opts["acknowledge_overhead"] = True
                prog = ebpf_catalog.program(entry.id, opts, ver, pid)
                self.assertIn("pid == %d" % pid, prog, (entry.id, ver))
                self.assertIn("interval:s:15 {", prog, (entry.id, ver))
                self.assertIn("exit();", prog, (entry.id, ver))
                # SPEC 4: never rely on BEGIN or END on 0.14 (or anywhere).
                self.assertIsNone(
                    re.search(r"^\s*(BEGIN|END)\b", prog, re.MULTILINE),
                    (entry.id, ver),
                )
                # Ensure no Python format placeholder leakage.
                self.assertNotIn("%%", prog, (entry.id, ver))

    def test_probe_spelling_and_syntax_per_version(self):
        # 0.14: kfunc:NAME / kretfunc:NAME, args->, delete(@m[k])
        p_014 = ebpf_catalog.program("slow_fs_ops", None, "0.14.0", 9001)
        self.assertIn("kfunc:vfs_read", p_014)
        self.assertIn("kretfunc:vfs_read", p_014)
        self.assertNotIn("vmlinux:", p_014)
        self.assertNotIn("fentry:", p_014)
        self.assertIn("$file = args->file;", p_014)
        self.assertIn("$d = $file->f_path.dentry;", p_014)
        self.assertIn("delete(@ts_r[tid]);", p_014)

        # 0.17: kfunc:vmlinux:NAME / kretfunc:vmlinux:NAME, args->, delete(@m[k])
        p_017 = ebpf_catalog.program("slow_fs_ops", None, "0.17.0", 9001)
        self.assertIn("kfunc:vmlinux:vfs_read", p_017)
        self.assertIn("kretfunc:vmlinux:vfs_read", p_017)
        self.assertIn("$file = args->file;", p_017)
        self.assertIn("delete(@ts_r[tid]);", p_017)

        # 0.20: kfunc:vmlinux:NAME, args., delete(@m[k])
        p_020 = ebpf_catalog.program("slow_fs_ops", None, "0.20.2", 9001)
        self.assertIn("kfunc:vmlinux:vfs_read", p_020)
        self.assertIn("kretfunc:vmlinux:vfs_read", p_020)
        self.assertIn("$file = args.file;", p_020)
        self.assertIn("$d = $file->f_path.dentry;", p_020)
        self.assertIn("delete(@ts_r[tid]);", p_020)

        # 0.26: fentry:vmlinux:NAME / fexit:vmlinux:NAME, args., '.', delete(@m, k)
        p_026 = ebpf_catalog.program("slow_fs_ops", None, "0.26.0", 9001)
        self.assertIn("fentry:vmlinux:vfs_read", p_026)
        self.assertIn("fexit:vmlinux:vfs_read", p_026)
        self.assertNotIn("kfunc:", p_026)
        self.assertIn("$file = args.file;", p_026)
        self.assertIn("$d = $file.f_path.dentry;", p_026)
        self.assertIn("delete(@ts_r, tid);", p_026)

        # fsync_by_file uses fsync/fdatasync syscall tracepoints and fd BTF walk.
        f_014 = ebpf_catalog.program("fsync_by_file", None, "0.14.0", 9001)
        self.assertIn("tracepoint:syscalls:sys_enter_fsync", f_014)
        self.assertIn("tracepoint:syscalls:sys_enter_fdatasync", f_014)
        self.assertIn("args->fd", f_014)
        self.assertIn("delete(@ts[tid]);", f_014)
        f_026 = ebpf_catalog.program("fsync_by_file", None, "0.26.0", 9001)
        self.assertIn("args.fd", f_026)
        self.assertIn("delete(@ts, tid);", f_026)

        # Multi-key delete on 0.26 wraps tuple key in parens.
        b_026 = ebpf_catalog.program("block_io_latency", None, "0.26.0", 9001)
        self.assertIn("delete(@rq_ts, ($dev, $sec));", b_026)
        b_014 = ebpf_catalog.program("block_io_latency", None, "0.14.0", 9001)
        self.assertIn("delete(@rq_ts[$dev, $sec]);", b_014)

        # slow_fs_ops embeds validated min_ms * 1000 and kfunc/fentry.
        s_026 = ebpf_catalog.program("slow_fs_ops", {"seconds": 20, "min_ms": 25}, "0.26.0", 77)
        self.assertIn("fentry:vmlinux:vfs_read", s_026)
        self.assertIn("fexit:vmlinux:vfs_write", s_026)
        self.assertIn("$us >= 25000", s_026)
        self.assertIn("interval:s:20", s_026)

        # tcp_sessions embeds validated port.
        t_020 = ebpf_catalog.program("tcp_sessions", {"port": 3307}, "0.20.2", 77)
        self.assertIn("args.sport == 3307", t_020)
        self.assertIn("@owned[args.skaddr] > 0", t_020)
        self.assertIn("@duration_count", t_020)
        self.assertIn("$now > $st", t_020)

        # run_queue_latency excludes non-runnable state bits and does not save zero-us pending rows.
        rq_026 = ebpf_catalog.program("run_queue_latency", None, "0.26.0", 77)
        self.assertIn("config = {\n  max_map_keys=4096", rq_026)
        self.assertIn("args.prev_state & 255", rq_026)
        self.assertIn("$now > $qt", rq_026)
        self.assertNotIn("@pending", rq_026)

        # TCP retransmits track server-owned sockets and avoid optional kfree_skb fields.
        tr_014 = ebpf_catalog.program("tcp_retransmits_drops", None, "0.14.0", 77)
        tr_026 = ebpf_catalog.program("tcp_retransmits_drops", None, "0.26.0", 77)
        self.assertIn("delete(@mysock[args->skaddr]);", tr_014)
        self.assertIn("delete(@mysock, args.skaddr);", tr_026)
        self.assertIn("@mysock[args.skaddr] > 0", tr_026)
        self.assertNotIn("reason", tr_014)
        self.assertNotIn("reason", tr_026)

    def test_validation_refuses_bad_options_non_integers_and_unacked_syscalls(self):
        # Out-of-range integer options refused.
        for bad_opts in (
            {"seconds": 4},
            {"seconds": 121},
            {"seconds": -10},
        ):
            with self.assertRaises(ValueError):
                ebpf_catalog.program("cpu_profile", bad_opts, "0.20.2", 100)

        with self.assertRaises(ValueError):
            ebpf_catalog.program("slow_fs_ops", {"min_ms": 0}, "0.20.2", 100)
        with self.assertRaises(ValueError):
            ebpf_catalog.program("slow_fs_ops", {"min_ms": 5001}, "0.20.2", 100)
        with self.assertRaises(ValueError):
            ebpf_catalog.program("tcp_sessions", {"port": 0}, "0.20.2", 100)
        with self.assertRaises(ValueError):
            ebpf_catalog.program("tcp_sessions", {"port": 65536}, "0.20.2", 100)

        # Non-integers (including bool, float, str, None) refused.
        for non_int in ("30", 30.5, True, False, None, "30; system(\"id\")"):
            with self.assertRaises(ValueError):
                ebpf_catalog.program("cpu_profile", {"seconds": non_int}, "0.20.2", 100)
            with self.assertRaises(ValueError):
                ebpf_catalog.program("cpu_profile", None, "0.20.2", non_int)

        # Bad PIDs refused.
        for bad_pid in (0, -5, 4194305):
            with self.assertRaises(ValueError):
                ebpf_catalog.program("cpu_profile", None, "0.20.2", bad_pid)

        # Unknown options refused.
        with self.assertRaises(ValueError):
            ebpf_catalog.program("cpu_profile", {"seconds": 10, "extra": 1}, "0.20.2", 100)

        # Syscall entry requires explicit acknowledge_overhead=True and enforces max 30 s.
        for unacked in (None, {}, {"seconds": 10}, {"acknowledge_overhead": False}, {"acknowledge_overhead": 1}, {"acknowledge_overhead": "true"}):
            with self.assertRaises(ValueError):
                ebpf_catalog.program("syscalls", unacked, "0.20.2", 100)
        with self.assertRaises(ValueError):
            ebpf_catalog.program(
                "syscalls", {"seconds": 31, "acknowledge_overhead": True}, "0.20.2", 100
            )
        ok_sys = ebpf_catalog.program(
            "syscalls", {"seconds": 10, "acknowledge_overhead": True}, "0.20.2", 100
        )
        self.assertIn("tracepoint:raw_syscalls:sys_enter /pid == 100/", ok_sys)

        # Unknown entry id or unsupported bpftrace version refused.
        with self.assertRaises(ValueError):
            ebpf_catalog.program("nope", None, "0.20.2", 100)
        with self.assertRaises(ValueError):
            ebpf_catalog.program("cpu_profile", None, "0.13.0", 100)


class TestEbpfKillBudgetAndThreads(unittest.TestCase):
    """Verify kill_budget resolution margins and MySQL/MariaDB thread mapping."""

    def test_thread_kind_looks_up_integer_and_string_ids_without_reindexing(self):
        class DirectMap(dict):
            def items(self):
                raise AssertionError('thread maps must not be scanned')

            def __iter__(self):
                raise AssertionError('thread maps must not be scanned')

        for key in (105, '105'):
            for tid in (105, '105'):
                with self.subTest(key=key, tid=tid), \
                        mock.patch.object(ebpf_catalog, '_index_threads', side_effect=AssertionError('reindexed')):
                    threads = DirectMap({key: {'NAME': 'thread/sql/one_connection'}})
                    self.assertEqual(ebpf_catalog.thread_kind('mariadbd', tid, threads), 'connection')
                    self.assertEqual(ebpf_catalog.thread_kind('mariadbd', 106, threads), 'server')
                    self.assertEqual(ebpf_catalog.thread_kind('mariadbd', 'unknown', threads), 'server')

    def test_kill_budget_covers_symbol_resolution_for_stack_entries(self):
        b_014 = ebpf_catalog.kill_budget("cpu_profile", {"seconds": 30}, "0.14.0")
        b_017 = ebpf_catalog.kill_budget("off_cpu", {"seconds": 30}, "0.17.0")
        b_020 = ebpf_catalog.kill_budget("cpu_profile", {"seconds": 30}, "0.20.2")
        b_026 = ebpf_catalog.kill_budget("cpu_profile", {"seconds": 30}, "0.26.0")
        # Phase 0 measured ~115s on 0.14 and ~35s on 0.17 for 64-frame stripped binaries.
        self.assertGreaterEqual(b_014, 30 + 120)
        self.assertGreaterEqual(b_017, 30 + 45)
        self.assertGreaterEqual(b_020, 30 + 45)
        self.assertGreater(b_026, 30 + 15)
        # Non-stack entries need only attach/exit margin.
        self.assertEqual(ebpf_catalog.kill_budget("fsync_by_file", {"seconds": 30}, "0.14.0"), 45)
        self.assertEqual(ebpf_catalog.kill_budget("syscalls", {"seconds": 10}, "0.20.2"), 25)
        with self.assertRaises(ValueError):
            ebpf_catalog.kill_budget("cpu_profile", {"seconds": "30"}, "0.20.2")

    def test_thread_kind_mapping_mysql_mariadb_and_pfs_fallback(self):
        # MySQL 8.0.27+ OS thread names (with sequence numbers and upstream typos).
        self.assertEqual(ebpf_catalog.thread_kind("connection"), "connection")
        self.assertEqual(ebpf_catalog.thread_kind("xpl_worker-2"), "connection")
        self.assertEqual(ebpf_catalog.thread_kind("ib_io_rd-1"), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("ib_io_wr-4"), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("ib_log_flush"), "InnoDB log")
        self.assertEqual(ebpf_catalog.thread_kind("ib_pg_flush-1"), "InnoDB buffer pool")
        self.assertEqual(ebpf_catalog.thread_kind("ib_srv_purge"), "InnoDB purge")
        self.assertEqual(ebpf_catalog.thread_kind("ib_srv_wkr-3"), "InnoDB purge")
        self.assertEqual(ebpf_catalog.thread_kind("ib_src_main"), "InnoDB background")
        self.assertEqual(ebpf_catalog.thread_kind("rpl_rca_sql"), "replication")
        self.assertEqual(ebpf_catalog.thread_kind("gr_apply"), "replication")
        self.assertEqual(ebpf_catalog.thread_kind("evt_sched"), "event scheduler")
        self.assertEqual(ebpf_catalog.thread_kind("clone_client-1"), "clone")

        # MariaDB 11.6.1+ OS thread names.
        self.assertEqual(ebpf_catalog.thread_kind("one_connection"), "connection")
        self.assertEqual(ebpf_catalog.thread_kind("worker_thread"), "connection")
        self.assertEqual(ebpf_catalog.thread_kind("ib_tpool_worker"), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("io_uring_wait"), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("iou-wrk-2729"), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("page_cleaner"), "InnoDB buffer pool")
        self.assertEqual(ebpf_catalog.thread_kind("checkpoint_bg"), "InnoDB background")
        self.assertEqual(ebpf_catalog.thread_kind("binlog_bg"), "replication")
        self.assertEqual(ebpf_catalog.thread_kind("Ack_receiver"), "replication")
        self.assertEqual(ebpf_catalog.thread_kind("wsrep_sst_joine"), "replication")
        self.assertEqual(ebpf_catalog.thread_kind("statement_timer"), "server")

        # MariaDB 10.11 / 11.4 and MySQL 5.7 fallback via Performance Schema THREAD_OS_ID.
        self.assertEqual(ebpf_catalog.thread_kind("mariadbd"), "server")
        pfs_rows = [
            {"THREAD_OS_ID": 555, "NAME": "thread/sql/one_connection", "TYPE": "FOREGROUND"},
            {"THREAD_OS_ID": 556, "NAME": "thread/innodb/io_write_thread", "TYPE": "BACKGROUND"},
        ]
        self.assertEqual(ebpf_catalog.thread_kind("mariadbd", tid=555, threads=pfs_rows), "connection")
        self.assertEqual(ebpf_catalog.thread_kind("mysqld", tid=556, threads=pfs_rows), "InnoDB I/O")
        self.assertEqual(ebpf_catalog.thread_kind("unknown_worker"), "other")


class TestEbpfParse(unittest.TestCase):
    """Verify parse() across all 4 result shapes, error handling, and mocked ebpf_output."""

    def test_parse_cpu_profile_stacks_and_early_stop(self):
        # Verify our mock enforces exact SPEC 4b parameter names on stack_frames & early_stop_ratio.
        events = [
            {"type": "attached_probes", "name": None, "data": {"probes": 2}},
            {
                "type": "map",
                "name": "@samples",
                "data": {
                    "101,connection,\n\t55aa row_search_mvcc+10 (/usr/sbin/mysqld)\n\t55ab handle_connection+20 (/usr/sbin/mysqld)\n\t55ac pfs_spawn_thread+5 (/usr/sbin/mysqld)\n\t7f01 start_thread+8 (/lib/libc.so.6)\n,\n": 10,
                    "102,mariadbd,\n\t55ad log_write+4 (/usr/sbin/mariadbd)\n\t7f02 0x7f02 ([unknown])\n,\n\tffff vfs_fsync_range+1\n": 2,
                },
            },
        ]
        threads = {102: {"name": "thread/innodb/log_flusher_thread"}}
        mock_out = _make_mock_output(events)
        with mock.patch.object(ebpf_catalog, "ebpf_output", mock_out):
            res = ebpf_catalog.parse("cpu_profile", '{"raw": 1}\n', "0.20.2", threads=threads)

        mock_out.read_events.assert_called_once_with('{"raw": 1}\n', "0.20.2")
        self.assertEqual(mock_out.stack_frames.call_count, 3)
        mock_out.early_stop_ratio.assert_called_once()
        args, _ = mock_out.early_stop_ratio.call_args
        self.assertEqual(args[1], ebpf_catalog.THREAD_ENTRIES)

        self.assertEqual(res["kind"], "stacks")
        self.assertEqual(res["total"], 12)
        self.assertFalse(res["truncated"])
        self.assertAlmostEqual(res["early_stop_ratio"], 2 / 12, places=4)
        self.assertIn("stop before reaching the thread entry", res["early_stop_note"])
        self.assertEqual(
            res["stacks"][0],
            {
                "thread": "connection",
                "count": 10,
                "frames": ["start_thread", "pfs_spawn_thread", "handle_connection", "row_search_mvcc"],
            },
        )
        self.assertEqual(
            res["stacks"][1],
            {
                "thread": "InnoDB log",
                "count": 2,
                "frames": ["[unknown]", "log_write", "vfs_fsync_range"],
            },
        )

    def test_parse_off_cpu_and_single_key_fallback(self):
        events = [
            {
                "type": "map",
                "name": "@offcpu",
                "data": {
                    "\n\t55aa fsync+4 (/lib/libc.so.6)\n\t55ab log_flusher+12 (/usr/sbin/mysqld)\n": 45000,
                },
            }
        ]
        mock_out = _make_mock_output(events)
        with mock.patch.object(ebpf_catalog, "ebpf_output", mock_out):
            res = ebpf_catalog.parse("off_cpu", "dummy", "0.26.0")
        self.assertEqual(res["kind"], "stacks")
        self.assertEqual(res["total"], 45000)
        self.assertEqual(res["stacks"][0]["frames"], ["log_flusher", "fsync"])

    def test_parse_histograms_fsync_runq_and_block_io(self):
        fsync_events = [
            {
                "type": "hist",
                "name": "@fsync_us",
                "data": {
                    "#innodb_redo,#ib_redo0": [{"min": 256, "max": 511, "count": 10}],
                    "#innodb_redo,#ib_redo1": [{"min": 256, "max": 511, "count": 5}],
                    "mysql,binlog.000001": [{"min": 512, "max": 1023, "count": 4}],
                    "mysql,#ib_16384_0.dblwr": [{"min": 128, "max": 255, "count": 3}],
                    "sbtest,sbtest1.ibd": [{"min": 1024, "max": 2047, "count": 2}],
                },
            }
        ]
        mock_out = _make_mock_output(fsync_events)
        with mock.patch.object(ebpf_catalog, "ebpf_output", mock_out):
            res = ebpf_catalog.parse("fsync_by_file", "dummy", "0.20.2")

        self.assertEqual(res["kind"], "histogram")
        self.assertEqual(res["unit"], "us")
        labels = {s["label"]: s for s in res["series"]}
        self.assertEqual(labels["redo log"]["count"], 15)
        self.assertEqual(labels["binary log"]["count"], 4)
        self.assertEqual(labels["doublewrite"]["count"], 3)
        self.assertEqual(labels["data"]["count"], 2)
        self.assertTrue(labels["redo log"]["estimated"])
        mock_out.histogram.assert_called()
        for call in mock_out.histogram.call_args_list:
            self.assertEqual(call.args[1], "us")

        runq_events = [
            {
                "type": "hist",
                "name": "@runq_us",
                "data": {"201,connection": [{"min": 16, "max": 31, "count": 8}]},
            }
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(runq_events)):
            res_runq = ebpf_catalog.parse("run_queue_latency", "dummy", "0.17.0")
        self.assertEqual(res_runq["series"][0]["label"], "connection")

        blk_events = [
            {
                "type": "hist",
                "name": "@io_us",
                "data": {"259,0,WS,301,ib_log_flush": [{"min": 64, "max": 127, "count": 6}]},
            }
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(blk_events)):
            res_blk = ebpf_catalog.parse("block_io_latency", "dummy", "0.14.0")
        self.assertEqual(res_blk["series"][0]["label"], "259:0 write (InnoDB log)")

    def test_parse_tables_sessions_retransmits_and_syscalls(self):
        sess_events = [
            {"type": "map", "name": "@opens", "data": {"10.0.0.5,inbound": 12}},
            {"type": "map", "name": "@closes", "data": {"10.0.0.5,inbound": 10}},
            {"type": "map", "name": "@duration_ms", "data": {"10.0.0.5,inbound": 250}},
            {"type": "map", "name": "@duration_count", "data": {"10.0.0.5,inbound": 10}},
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(sess_events)):
            res_sess = ebpf_catalog.parse("tcp_sessions", "dummy", "0.20.2")
        self.assertEqual(res_sess["kind"], "table")
        self.assertEqual(res_sess["rows"][0]["opens"], 12)
        self.assertEqual(res_sess["rows"][0]["closes"], 10)
        self.assertEqual(res_sess["rows"][0]["avg_duration_ms"], 25.0)

        ret_events = [
            {"type": "map", "name": "@retransmits", "data": {"10.0.0.9,3306": 4}},
            {"type": "map", "name": "@drops", "data": {"3,tcp_v4_rcv+120": 2}},
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(ret_events)):
            res_ret = ebpf_catalog.parse("tcp_retransmits_drops", "dummy", "0.20.2")
        self.assertEqual(len(res_ret["rows"]), 2)
        self.assertEqual(res_ret["rows"][0]["event"], "retransmit")
        self.assertEqual(res_ret["rows"][1]["reason"], "NO_SOCKET")
        self.assertEqual(res_ret["notes"], [])

        sys_events = [
            {"type": "map", "name": "@calls", "data": {"101,connection,74": 5}},
            {"type": "map", "name": "@total_us", "data": {"101,connection,74": 2500}},
            {"type": "map", "name": "@errors", "data": {"101,connection,74": 1}},
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(sys_events)):
            res_sys = ebpf_catalog.parse("syscalls", "dummy", "0.26.0")
        self.assertEqual(
            res_sys["rows"][0],
            {
                "thread": "connection",
                "syscall": "syscall 74",
                "calls": 5,
                "total_ms": 2.5,
                "avg_us": 500.0,
                "errors": 1,
            },
        )
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(sys_events)):
            res_sys_x86 = ebpf_catalog.parse(
                "syscalls", "dummy", "0.26.0", arch="x86_64"
            )
        self.assertEqual(res_sys_x86["rows"][0]["syscall"], "fsync")

    def test_parse_events_slow_fs_and_page_faults_oom(self):
        fs_events = [
            {"type": "lost_events", "name": None, "data": {"events": 2}},
            {
                "type": "printf",
                "name": None,
                "data": "fs\t1250\t401\tib_log_flush\tfsync\t14500\t#innodb_redo/#ib_redo0\x07\n",
            },
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(fs_events)):
            res_fs = ebpf_catalog.parse("slow_fs_ops", "dummy", "0.20.2")
        self.assertEqual(res_fs["kind"], "events")
        self.assertEqual(res_fs["dropped"], 2)
        self.assertEqual(res_fs["events"][0]["at_s"], 1.25)
        self.assertEqual(res_fs["events"][0]["fields"]["file_kind"], "redo log")
        # Control character stripped from untrusted host text.
        self.assertNotIn("\x07", res_fs["events"][0]["fields"]["file"])

        oom_events = [
            {
                "type": "printf",
                "name": None,
                "data": "oom_kill\t4000\t1234\n",
            },
            {"type": "map", "name": "@major_faults", "data": {"401,connection": 3}},
        ]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(oom_events)):
            res_oom = ebpf_catalog.parse("page_faults_oom", "dummy", "0.14.0")
        self.assertEqual(len(res_oom["events"]), 1)
        self.assertEqual(res_oom["events"][0]["fields"], {"event": "oom_kill", "victim_pid": 1234})
        self.assertEqual(res_oom["fault_summary"][0]["count"], 3)

    def test_parse_retryable_stack_id_error_and_malformed_failures(self):
        # Retryable error from EbpfOutputError.
        err = _MockEbpfOutputError(
            "failed to look up stack id -17; rerun the recording.", retryable=True
        )
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(err)):
            res = ebpf_catalog.parse("cpu_profile", "bad", "0.20.2")
        self.assertEqual(res["retryable"], True)
        self.assertIn("stack id -17", res["error"])

        # The output parser normalizes recoverable stack diagnostics to notes.
        ev_err = [{"type": "warning", "name": "stack", "data": "Stack lookup failed (-17): 1 diagnostic; samples were lost."}]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(ev_err)):
            res2 = ebpf_catalog.parse("cpu_profile", "bad", "0.20.2")
        self.assertEqual(res2["total"], 0)
        self.assertIn("lost", res2["notes"][0])

        # Non-retryable malformed/truncated output never escapes as an exception.
        bad = _MockEbpfOutputError("bpftrace output was truncated.", retryable=False)
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(bad)):
            res3 = ebpf_catalog.parse("cpu_profile", "{truncated", "0.14.0")
        self.assertEqual(res3, {"error": "bpftrace output was truncated.", "retryable": False})

        # Idle server (only attached_probes, zero samples) returns empty valid result.
        idle = [{"type": "attached_probes", "name": None, "data": {"probes": 1}}]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(idle)):
            res_idle = ebpf_catalog.parse("cpu_profile", "idle", "0.20.2")
        self.assertEqual(res_idle["total"], 0)
        self.assertEqual(res_idle["stacks"], [])

    def test_parse_v026_spaceless_tuple_keys_empty_stacks_and_truncation(self):
        # In bpftrace 0.26, JsonEmitter strips spaces from tuple map keys.
        events = [
            {
                "type": "map",
                "name": "@samples",
                "data": {
                    "101,connection,\n\t55aarow_search_mvcc+10(/usr/sbin/mysqld)\n\t7f01start_thread+8(/lib/libc.so.6)\n,\n\tffffentry_SYSCALL_64+0\n": 5,
                    "102,mariadbd,,": 1,
                },
            }
        ]
        threads = {"102": "thread/sql/one_connection"}
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(events)):
            res = ebpf_catalog.parse("cpu_profile", "dummy", "0.26.0", threads=threads)
        self.assertEqual(res["total"], 6)
        self.assertEqual(res["stacks"][0]["thread"], "connection")
        self.assertEqual(res["stacks"][1]["frames"], ["[unknown]"])
        self.assertEqual(res["stacks"][1]["thread"], "connection")

        # Truncation when distinct stacks exceed _MAX_STACK_ROWS (500).
        many = {
            ("101,connection,\n\t%04x fn_%d+0 (/usr/sbin/mysqld)\n\t7f01 pfs_spawn_thread+0 (/usr/sbin/mysqld)\n," % (i, i)): 1
            for i in range(520)
        }
        many_events = [{"type": "map", "name": "@samples", "data": many}]
        with mock.patch.object(ebpf_catalog, "ebpf_output", _make_mock_output(many_events)):
            res_trunc = ebpf_catalog.parse("cpu_profile", "dummy", "0.20.2")
        self.assertTrue(res_trunc["truncated"])
        self.assertEqual(res_trunc["total"], 520)
        self.assertEqual(len(res_trunc["stacks"]), 500)
        self.assertEqual(res_trunc["early_stop_ratio"], 0.0)


if __name__ == "__main__":
    unittest.main()


class RealOutputIntegrationTests(unittest.TestCase):
    """parse() through the real ebpf_output module (no mocks)."""

    STACKS = {
        "101,connection,\n\t55aa row_search_mvcc+10 (/usr/sbin/mysqld)\n\t55ab handle_connection+20 (/usr/sbin/mysqld)"
        "\n\t55ac pfs_spawn_thread+5 (/usr/sbin/mysqld)\n\t7f01 start_thread+8 (/lib/libc.so.6)\n,\n": 10,
        "102,mariadbd,\n\t55ad log_write+4 (/usr/sbin/mariadbd)\n\t7f02 0x7f02 ([unknown])\n,\n\tffff vfs_fsync_range+1\n": 2,
    }

    def _output(self, *lines):
        return "\n".join(lines) + "\n"

    def test_stack_recording_folds_with_the_real_parser(self):
        text = self._output('{"type":"attached_probes","data":{"probes":2}}',
                            json.dumps({"type": "map", "data": {"@samples": self.STACKS}}))
        res = ebpf_catalog.parse("cpu_profile", text, "0.20.2",
                                 threads={102: {"name": "thread/innodb/log_flusher_thread"}})
        self.assertEqual(res["kind"], "stacks", res)
        self.assertEqual(res["total"], 12)
        self.assertEqual(res["stacks"][0]["frames"],
                         ["start_thread (/lib/libc.so.6)", "pfs_spawn_thread (/usr/sbin/mysqld)",
                          "handle_connection (/usr/sbin/mysqld)", "row_search_mvcc (/usr/sbin/mysqld)"])
        self.assertAlmostEqual(res["early_stop_ratio"], 2 / 12, places=4)
        self.assertNotIn("notes", res)

    def test_bpftrace_stderr_alone_is_the_error_shown(self):
        text = self._output("stdin:1:1-12: ERROR: tracepoint not found: sched:sched_nothing",
                            "Attaching 0 probes...")
        res = ebpf_catalog.parse("run_queue_latency", text, "0.20.2")
        self.assertEqual(res["retryable"], False)
        self.assertTrue(res["error"].startswith("bpftrace stopped: stdin:1:1-12: ERROR: tracepoint not found"))

    def test_warnings_ride_along_as_notes(self):
        text = self._output("WARNING: Addrspace is not set",
                            json.dumps({"type": "map", "data": {"@samples": self.STACKS}}))
        res = ebpf_catalog.parse("cpu_profile", text, "0.26.0")
        self.assertEqual(res["kind"], "stacks")
        self.assertEqual(res["notes"], ["WARNING: Addrspace is not set"])

    def test_no_stacks_leaves_the_early_stop_ratio_unknown(self):
        res = ebpf_catalog.parse("cpu_profile", self._output('{"type":"map","data":{"@samples":{}}}'), "0.20.2")
        self.assertEqual(res["total"], 0)
        self.assertIsNone(res["early_stop_ratio"])
        self.assertEqual(res["early_stop_note"], "No stack samples captured.")
