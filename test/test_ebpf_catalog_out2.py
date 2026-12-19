"""Tests for OUT2 fixes: PSI_THREAD_KINDS, THREAD_ENTRIES, syscall arch, kill_budget."""

import glob
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from myflames import ebpf_catalog, ebpf_output

LIVE_FIXTURES_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "ebpf", "live"
)


class Out2ThreadNamesTests(unittest.TestCase):
    """Verify B13 (PSI_THREAD_KINDS) and B16 (THREAD_ENTRIES and _THREAD_DEFAULTS)."""

    def test_psi_thread_kinds_verified_names_and_bad_names_removed(self):
        for bad_name in (
            "thread/innodb/thread_pool_thread",
            "thread/innodb/buf_create_thread",
            "thread/sql/worker_thread",
            "thread/sql/timer_thread",
            "thread/maria/checkpoint_bg",
            "thread/sql/binlog",
        ):
            self.assertNotIn(bad_name, ebpf_catalog.PSI_THREAD_KINDS)

        expected = {
            "thread/innodb/ib_tpool_worker": "InnoDB I/O",
            "thread/innodb/buf_pool_create_thread": "InnoDB buffer pool",
            "thread/threadpool/worker_thread": "connection",
            "thread/threadpool/timer_thread": "server",
            "thread/mysys/statement_timer": "server",
            "thread/mysys/thread_timer_notifier": "server",
            "thread/aria/checkpoint_bg": "InnoDB background",
            "thread/sql/binlog_bg": "replication",
            "thread/sql/slave_deadlock_handler": "replication",
        }
        for psi_name, kind in expected.items():
            self.assertEqual(ebpf_catalog.PSI_THREAD_KINDS.get(psi_name), kind)
            self.assertEqual(
                ebpf_catalog.thread_kind("mariadbd", tid=42, threads={42: {"name": psi_name}}),
                kind,
            )

    def test_thread_entries_only_real_symbols_and_clone3_default(self):
        for bogus in (
            "buf_flush_page_cleaner_coordinator",
            "buf_flush_page_cleaner_worker",
            "handle_replica_io",
            "handle_replica_sql",
        ):
            self.assertNotIn(bogus, ebpf_catalog.THREAD_ENTRIES)

        for real_sym in (
            "buf_flush_page_coordinator_thread",
            "buf_flush_page_cleaner_thread",
            "buf_flush_page_cleaner",
            "handle_slave_io",
            "handle_slave_sql",
            "log_write_notifier",
            "log_flush_notifier",
            "log_files_governor",
            "tpool::thread_pool_generic::worker_main",
        ):
            self.assertIn(real_sym, ebpf_catalog.THREAD_ENTRIES)

        for libc_default in ("start_thread", "clone", "__clone", "clone3", "__clone3"):
            self.assertIn(libc_default, ebpf_output._THREAD_DEFAULTS)

        stacks = [
            {"frames": ["__clone3", "start_thread", "buf_flush_page_coordinator_thread", "pc_flush_slot"], "count": 5},
            {"frames": ["__clone", "start_thread", "buf_flush_page_cleaner", "buf_flush_LRU_list"], "count": 3},
            {"frames": ["start_thread", "handle_slave_io", "read_event"], "count": 2},
            {"frames": ["start_thread", "handle_slave_sql", "exec_relay_log_event"], "count": 2},
        ]
        self.assertEqual(ebpf_output.early_stop_ratio(stacks, ebpf_catalog.THREAD_ENTRIES), 0.0)


class Out2SyscallsArchTests(unittest.TestCase):
    """Verify B12: syscalls only use x86_64 table when host architecture is x86_64."""

    def test_syscall_label_and_table_respect_architecture(self):
        # Unknown or non-x86_64 architecture never mislabels syscall numbers.
        for arch in (None, "", "aarch64", "arm64", "riscv64"):
            self.assertEqual(ebpf_catalog._syscall_label("2", arch=arch), "syscall 2")
            self.assertEqual(ebpf_catalog._syscall_label("74", arch=arch), "syscall 74")
            self.assertEqual(ebpf_catalog._syscall_label("202", arch=arch), "syscall 202")
            self.assertEqual(ebpf_catalog._syscall_label("233", arch=arch), "syscall 233")

        # x86_64 / amd64 maps known IDs (including 208=io_getevents, 279=move_pages).
        for arch in ("x86_64", "amd64", "X86_64"):
            self.assertEqual(ebpf_catalog._syscall_label("74", arch=arch), "fsync")
            self.assertEqual(ebpf_catalog._syscall_label("208", arch=arch), "io_getevents")
            self.assertEqual(ebpf_catalog._syscall_label("209", arch=arch), "io_submit")
            self.assertEqual(ebpf_catalog._syscall_label("279", arch=arch), "move_pages")
            self.assertEqual(ebpf_catalog._syscall_label("999", arch=arch), "syscall 999")

        events = [
            {"type": "map", "name": "@calls", "data": {"101,connection,2": 4, "101,connection,202": 3}},
            {"type": "map", "name": "@total_us", "data": {"101,connection,2": 400, "101,connection,202": 900}},
        ]
        # Default (unknown arch) and aarch64 both avoid x86_64 guesses.
        table_unknown = ebpf_catalog._parse_syscalls_table(events, None)
        self.assertEqual({r["syscall"] for r in table_unknown["rows"]}, {"syscall 2", "syscall 202"})

        table_arm = ebpf_catalog._parse_syscalls_table(events, None, arch="aarch64")
        self.assertEqual({r["syscall"] for r in table_arm["rows"]}, {"syscall 2", "syscall 202"})

        table_x86 = ebpf_catalog._parse_syscalls_table(events, None, arch="x86_64")
        self.assertEqual({r["syscall"] for r in table_x86["rows"]}, {"open", "futex"})


class Out2KillBudgetTests(unittest.TestCase):
    """Verify kill_budget covers all live fixture runtimes with margin and stays bounded."""

    def test_kill_budget_covers_all_live_fixture_runtimes_and_deb12_off_cpu(self):
        # Regression: deb12-ps84 (0.17.0) off_cpu timed out at 86s with the old 75s budget.
        self.assertGreater(ebpf_catalog.kill_budget("off_cpu", {"seconds": 10}, "0.17.0"), 86)

        headers = sorted(glob.glob(os.path.join(LIVE_FIXTURES_DIR, "*", "*.json")))
        self.assertEqual(len(headers), 70)
        timed_out = []
        for path in headers:
            with open(path, encoding="utf-8") as handle:
                meta = json.load(handle)
            if meta["exit_code"] == 124:
                # Ended by the capture's own timeout, so its runtime is that budget,
                # not a completion time; it must be a recorded known error.
                timed_out.append(os.path.relpath(path, LIVE_FIXTURES_DIR))
                continue
            version = meta["bpftrace_version"].lstrip("v")
            budget = ebpf_catalog.kill_budget(
                meta["entry"], {"seconds": meta["requested_seconds"]}, version
            )
            self.assertGreater(budget, meta["seconds"], path)
            self.assertLessEqual(budget, 600, path)
        from test_ebpf_live_fixtures import KNOWN_ERRORS
        stems = {os.path.basename(path)[:-5] for path in timed_out}
        self.assertLessEqual(stems, set(KNOWN_ERRORS), timed_out)

    def test_kill_budget_covers_lab_120_second_runs(self):
        # Elapsed seconds of 120 s recordings with the sudoers env_keep line
        # (local lab, 2026-12-18): LIVE3 below 0.20 with seven VMs recording at
        # once, LIVE4 for 0.20.2 and 0.26.0. Each budget keeps 10 % headroom.
        observed = {
            ("0.14.0", "off_cpu"): 188, ("0.14.0", "cpu_profile"): 205,
            ("0.17.0", "off_cpu"): 290, ("0.17.0", "cpu_profile"): 224,
            ("0.20.2", "off_cpu"): 127, ("0.20.2", "cpu_profile"): 124,
            ("0.26.0", "off_cpu"): 135, ("0.26.0", "cpu_profile"): 127,
        }
        for (ver, entry_id), elapsed in observed.items():
            with self.subTest(version=ver, entry=entry_id):
                budget = ebpf_catalog.kill_budget(entry_id, {"seconds": 120}, ver)
                self.assertGreater(budget, elapsed * 1.1)
                self.assertLessEqual(budget, 600)

    def test_kill_budget_is_bounded_at_max_duration_across_versions(self):
        for ver in ("0.14.0", "0.17.0", "0.20.2", "0.26.0"):
            for entry in ebpf_catalog.CATALOG:
                max_sec = entry.options["seconds"][1]
                budget = ebpf_catalog.kill_budget(entry.id, {"seconds": max_sec}, ver)
                self.assertGreaterEqual(budget, max_sec)
                self.assertLessEqual(budget, 600)


if __name__ == "__main__":
    unittest.main()
