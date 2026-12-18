"""Regression tests for catalog programs covering scheduler and TCP state."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from myflames import ebpf_catalog


class TestCat2Programs(unittest.TestCase):
    versions = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")

    def test_run_queue_state_filter_pending_cleanup_and_bounds(self):
        for version in self.versions:
            with self.subTest(version=version):
                program = ebpf_catalog.program(
                    "run_queue_latency", {"seconds": 15}, version, 4242
                )
                args = "args." if version >= "0.20.0" else "args->"
                self.assertIn("%sprev_state & 255" % args, program)
                self.assertNotIn("prev_state & 127", program)
                self.assertIn("(uint64)(nsecs - $qt) / 1000", program)
                self.assertIn("hist($pend - 1)", program)
                self.assertIn("@pending[$next_t] = $us + 1;", program)
                self.assertIn("interval:s:15 {", program)
                self.assertIn("clear(@qtime);", program)
                self.assertIn("clear(@pending);", program)
                self.assertIn("sched_process_exit", program)
                self.assertIn("@qtime[$tid]", program)
                self.assertIn("@pending[$tid]", program)
                if version >= "0.20.0":
                    self.assertIn("max_map_keys=4096", program)
                else:
                    self.assertNotIn("config =", program)

    def test_tcp_sessions_remember_outbound_socket_and_count_measured_durations(self):
        for version in self.versions:
            with self.subTest(version=version):
                program = ebpf_catalog.program(
                    "tcp_sessions", {"seconds": 15, "port": 3307}, version, 4242
                )
                args = "args." if version >= "0.20.0" else "args->"
                self.assertIn("@owned[%sskaddr] > 0" % args, program)
                self.assertIn("@duration_count", program)
                self.assertIn("(uint64)(nsecs - $st) / 1000000", program)
                self.assertIn("delete(@conn_ts", program)
                self.assertIn("delete(@owned", program)
                self.assertIn("%ssport == 3307" % args, program)

    def test_tcp_sessions_average_uses_only_close_events_with_duration(self):
        events = [
            {"type": "map", "name": "@opens", "data": {"10.0.0.1,outbound": 3}},
            {"type": "map", "name": "@closes", "data": {"10.0.0.1,outbound": 10}},
            {"type": "map", "name": "@duration_ms", "data": {"10.0.0.1,outbound": 250}},
            {"type": "map", "name": "@duration_count", "data": {"10.0.0.1,outbound": 2}},
            {"type": "map", "name": "@closes", "data": {"10.0.0.2,outbound": 7}},
        ]
        result = ebpf_catalog._parse_tcp_sessions_table(events)
        rows = {row["peer"]: row for row in result["rows"]}
        self.assertEqual(rows["10.0.0.1"]["closes"], 10)
        self.assertEqual(rows["10.0.0.1"]["avg_duration_ms"], 125.0)
        self.assertIsNone(rows["10.0.0.2"]["avg_duration_ms"])

    def test_tcp_retransmits_cleanup_scope_and_unsupported_drop_reasons(self):
        for version in self.versions:
            with self.subTest(version=version):
                program = ebpf_catalog.program(
                    "tcp_retransmits_drops", {"seconds": 15, "port": 3307}, version, 4242
                )
                args = "args." if version >= "0.20.0" else "args->"
                self.assertIn("@mysock[%sskaddr] > 0" % args, program)
                self.assertIn("delete(@mysock", program)
                self.assertIn("@drops[ksym(%slocation)]" % args, program)
                self.assertIn("kfree_skb /pid == 4242", program)
                self.assertNotIn("reason", program)
                if version >= "0.20.0":
                    self.assertIn("max_map_keys=4096", program)

        result = ebpf_catalog._parse_tcp_retransmits_table(
            [{"type": "map", "name": "@drops", "data": {"tcp_v4_rcv+120": 4}}]
        )
        self.assertEqual(result["rows"][0]["reason"], "unavailable")
        self.assertEqual(result["rows"][0]["peer"], "tcp_v4_rcv+120")
        self.assertIn("Drop reason labels are unavailable", result["notes"][0])
        self.assertEqual(
            ebpf_catalog._drop_reason_label("SKB_DROP_REASON_TCP_OLD_DATA"),
            "TCP_OLD_DATA",
        )


if __name__ == "__main__":
    unittest.main()
