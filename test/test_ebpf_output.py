import json
import pathlib
import unittest

from myflames.ebpf_output import (EbpfOutputError, early_stop_ratio, histogram,
                                  read_events, stack_frames)


FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "ebpf"


class EbpfOutputTests(unittest.TestCase):
    def test_synthetic_fixtures_parse(self):
        versions = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")
        required = {"attached_probes", "map", "hist", "stats", "printf",
                    "lost_events", "error", "time"}
        for version in versions:
            seen = set()
            for path in (FIXTURES / version).glob("*.json"):
                wrapper = json.loads(path.read_text())
                self.assertTrue(wrapper["synthetic"])
                if path.stem == "truncated_last_line":
                    with self.assertRaises(EbpfOutputError):
                        read_events(wrapper["output"], version)
                    continue
                if path.stem == "error":
                    events = read_events('{"type":"error","data":"synthetic warning"}', version)
                else:
                    events = read_events(wrapper["output"], version)
                seen.update(e["type"] for e in events)
            self.assertTrue(required <= seen, version)

    def test_keyed_maps_and_histograms_and_empty_hist(self):
        parsed = read_events('\n'.join([
            '{"type":"map","data":{"@ustack":{"worker,libc":2}}}',
            '{"type":"hist","data":{"@lat":{"worker":[{"min":1,"max":2,"count":3}]}}}',
            '{"type":"hist","data":{"@empty":""}}']), "0.14.0")
        self.assertEqual(parsed[0]["data"], {"worker,libc": 2})
        self.assertEqual(parsed[1]["data"]["worker"][0]["count"], 3)
        self.assertEqual(parsed[2]["data"], [])

    def test_big_integer_and_stack_diagnostic(self):
        events = read_events('{"type":"map","data":{"@n":"9007199254740993"}}', "0.26.0")
        self.assertEqual(events[0]["data"][""], 9007199254740993)
        diagnostic = read_events('{"type":"error","data":"failed to look up stack id -17"}', "0.20.2")[0]
        self.assertEqual(diagnostic["type"], "warning")
        self.assertEqual(diagnostic["count"], 1)
        self.assertIn("lost", diagnostic["data"])

    def test_plain_stderr_lines_and_message_events_are_kept_as_text(self):
        # stderr is merged into stdout: bpftrace's plain-text warnings must
        # not fail a recording, and stay capped in length and count.
        text = ("WARNING: Addrspace is not set\n"
                '{"type":"attached_probes","data":{"probes":1}}\n'
                '{"type":"runtime_error","msg":"map full","filename":"stdin","line":1,"col":1}\n'
                '{"type":"helper_error","helper":"map_update_elem","retcode":-7,"line":1,"col":1}\n'
                '{"type":"warnf","msg":"slow","filename":"stdin","line":1,"col":1}\n'
                + "x" * 900 + "\n" + "line\n" * 80)
        events = read_events(text, "0.26.0")
        self.assertEqual(events[0], {"type": "warning", "name": None, "data": "WARNING: Addrspace is not set"})
        self.assertEqual(events[1]["type"], "attached_probes")
        self.assertEqual([e["type"] for e in events[2:5]], ["error", "error", "warning"])
        self.assertEqual(events[2]["data"], "map full")
        self.assertEqual(events[3]["data"], "bpftrace reported map_update_elem.")
        stderr = [e for e in events if e["type"] == "stderr"]
        self.assertEqual(len(stderr), 49)
        self.assertEqual(len(stderr[0]["data"]), 500)

    def test_bad_truncated_and_oversized(self):
        for text, cap in (("{bad}\n", 99), ('{"type":"map"', 99), ("12345", 4),
                          ('{"type":"mystery","data":1}', 99)):
            with self.assertRaises(EbpfOutputError) as caught:
                read_events(text, "0.20.2", cap=cap)
            self.assertTrue(caught.exception.args[0].endswith("."))

    def test_frames_histogram_estimates_and_early_stop(self):
        # ustack(perf, N) as bpftrace prints it: leading newline, leaf first,
        # "\t<hex address> <name>+<decimal offset> (<module>)".
        perf = ("\n\t55d1c2a0b1f0 row_search_mvcc+1840 (/usr/sbin/mysqld)\n"
                "\t55d1c2a0a000 do_command+252 (/usr/sbin/mysqld)\n"
                "\t7f3a1b2c3d4e 0x7f3a1b2c3d4e ([unknown])\n")
        self.assertEqual(stack_frames(perf), ["[unknown]", "do_command (/usr/sbin/mysqld)", "row_search_mvcc (/usr/sbin/mysqld)"])
        # The same function at another address folds into the same frame.
        other = "\n\t55d1c2a0b2aa row_search_mvcc+2026 (/usr/sbin/mysqld)\n\t55d1c2a0a0ff do_command+7 (/usr/sbin/mysqld)\n"
        self.assertEqual(stack_frames(other)[-2:], ["do_command (/usr/sbin/mysqld)", "row_search_mvcc (/usr/sbin/mysqld)"])
        # 0.26: inlined frames and an unwind failure that ends the stack.
        newer = ("\n\t55d1c2a0b1f0 ut_lock (inlined)\n\t55d1c2a0b1f0 lock_rec_lock+12 (/usr/sbin/mariadbd)\n"
                 "        <unwind failure>\n\t55d1c2a0a000 ignored+1 (/usr/sbin/mariadbd)\n")
        self.assertEqual(stack_frames(newer), ["[unwind failure]", "lock_rec_lock (/usr/sbin/mariadbd)", "ut_lock"])
        # Kernel stacks and hexadecimal offsets.
        self.assertEqual(stack_frames("\n\tffffffff81000000 vfs_fsync_range+0x4d ([kernel.kallsyms])\n"),
                         ["vfs_fsync_range ([kernel.kallsyms])"])

    def test_histogram_percentiles_are_estimates_from_buckets(self):
        h = histogram([{"min": 1, "max": 2, "count": 2},
                       {"min": 3, "max": 4, "count": 2}], "us")
        self.assertTrue(h["estimated"])
        self.assertEqual(h["count"], 4)
        self.assertEqual((h["p50"], h["p95"], h["p99"]), (1, 3, 3))
        self.assertIsNone(histogram([], "us")["p99"])

    def test_early_stop_ratio_needs_entries_and_looks_past_libc(self):
        entries = ["pfs_spawn_thread", "handle_connection"]
        reached = {"count": 3, "frames": ["[unknown]", "start_thread", "pfs_spawn_thread", "handle_connection", "do_command"]}
        stopped = {"count": 1, "frames": ["[unknown]", "row_search_mvcc"]}
        self.assertEqual(early_stop_ratio([reached, stopped], entries), 0.25)
        self.assertEqual(early_stop_ratio([reached], entries), 0.0)
        # libc's thread start alone is not a thread entry of the server.
        self.assertEqual(early_stop_ratio([{"count": 2, "frames": ["start_thread", "clone3"]}], entries), 1.0)
        # Without entries or stacks the ratio is unknown, never 1.0 by default.
        self.assertIsNone(early_stop_ratio([reached], None))
        self.assertIsNone(early_stop_ratio([], entries))


if __name__ == "__main__":
    unittest.main()
