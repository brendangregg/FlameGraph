"""Repeated histogram keys merge in linear time and keep exact counts."""
import time
import unittest
from unittest import mock

from myflames import ebpf_output as output


def _hist_line(entries):
    return '{"type":"hist","data":{"@lat":{%s}}}' % ",".join(entries)


class HistMergeScaleTests(unittest.TestCase):
    def test_hostile_repeated_key_with_distinct_buckets_is_linear(self):
        # Before the fix every repeat re-sorted all buckets gathered so far:
        # 8,000 repeats took about 9 s and 20,000 about a minute.
        n = 20000
        entries = ['"k":[{"min":%d,"max":%d,"count":1}]' % (i * 2, i * 2 + 1) for i in range(n)]
        line = _hist_line(entries)
        real_sort = output._sorted_hist_buckets
        with mock.patch.object(output, "_sorted_hist_buckets", side_effect=real_sort) as sort_once:
            started = time.monotonic()
            events = output.read_events(line, "0.26.0")
            elapsed = time.monotonic() - started
        # One sort per repeated key, after all of its entries were added.
        self.assertEqual(sort_once.call_count, 1)
        hist = [e for e in events if e["type"] == "hist"][0]
        buckets = hist["data"]["k"]
        self.assertEqual(len(buckets), n)
        self.assertEqual(sum(b["count"] for b in buckets), n)
        self.assertEqual([b["min"] for b in buckets], sorted(b["min"] for b in buckets))
        self.assertLess(elapsed, 20.0, "repeated histogram keys must merge in linear time")

    def test_redaction_collisions_merge_like_repeats(self):
        line = _hist_line([
            '"a-SECRET":[{"min":4,"max":8,"count":2},{"min":0,"max":1,"count":1}]',
            '"a-hunter2":[{"min":4,"max":8,"count":3},{"max":0,"count":7}]',
            '"plain":[{"min":4,"max":8,"count":1},{"min":0,"max":1,"count":1}]',
        ])
        events = output.read_events(line, "0.26.0", hide=("SECRET", "hunter2"))
        data = [e for e in events if e["type"] == "hist"][0]["data"]
        self.assertEqual(len(data), 2)
        merged = [v for k, v in data.items() if k != "plain"][0]
        self.assertEqual(merged, [{"min": None, "max": 0, "count": 7},
                                  {"min": 0, "max": 1, "count": 1},
                                  {"min": 4, "max": 8, "count": 5}])
        # A key that never repeats keeps bpftrace's own bucket order.
        self.assertEqual(data["plain"], [{"min": 4, "max": 8, "count": 1},
                                         {"min": 0, "max": 1, "count": 1}])
        for key in data:
            self.assertNotIn("SECRET", key)
            self.assertNotIn("hunter2", key)

    def test_three_way_repeat_sums_identical_bounds(self):
        line = _hist_line(['"k":[{"min":1,"max":2,"count":%d}]' % c for c in (1, 2, 4)])
        data = [e for e in output.read_events(line, "0.26.0") if e["type"] == "hist"][0]["data"]
        self.assertEqual(data["k"], [{"min": 1, "max": 2, "count": 7}])

    def test_repeated_key_with_empty_strings_is_linear(self):
        n_buckets = 2000
        n_empty = 20000
        initial = ",".join('{"min":%d,"max":%d,"count":1}' % (i * 2, i * 2 + 1) for i in range(n_buckets))
        entries = ['"k":[%s]' % initial] + ['"k":""'] * n_empty + ['"empty_only":""'] * 5000
        line = _hist_line(entries)
        real_sort = output._sorted_hist_buckets
        with mock.patch.object(output, "_sorted_hist_buckets", side_effect=real_sort) as sort_once:
            started = time.monotonic()
            events = output.read_events(line, "0.26.0")
            elapsed = time.monotonic() - started
        self.assertEqual(sort_once.call_count, 2)
        data = [e for e in events if e["type"] == "hist"][0]["data"]
        self.assertEqual(len(data["k"]), n_buckets)
        self.assertEqual(sum(b["count"] for b in data["k"]), n_buckets)
        self.assertEqual(data["empty_only"], [])
        self.assertLess(elapsed, 20.0, "empty-value histogram repeats must stay linear")


if __name__ == "__main__":
    unittest.main()
