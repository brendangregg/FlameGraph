"""OUT3 regressions: duplicate JSON keys, warning context and stack diagnostics."""
import gzip
import json
import pathlib
import unittest

from myflames import ebpf_catalog as catalog
from myflames import ebpf_output as output


FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "ebpf"


def _event(typ, data):
    return json.dumps({"type": typ, "data": data})


class OutputOut3Tests(unittest.TestCase):
    def test_duplicate_map_keys_add_counts_and_sums_including_big_ints(self):
        raw_line = (
            '{"type":"map","data":{"@counts":{'
            '"k":1,"k":2,"k":3,'
            '"big":"9007199254740993","big":2,'
            '"neg":-5,"neg":8,"zero":0,"zero":0}}}'
        )
        events = output.read_events(raw_line, "0.26.0")
        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["data"],
            {"k": 6, "big": 9007199254740995, "neg": 3, "zero": 0},
        )
        self.assertIs(type(events[0]["data"]["big"]), int)

    def test_duplicate_hist_keys_merge_buckets(self):
        raw_line = (
            '{"type":"hist","data":{"@lat":{'
            '"worker":[{"max":-1,"count":1},{"min":2,"max":3,"count":2},{"min":1024,"count":1}],'
            '"worker":[{"min":2,"max":3,"count":5},{"min":4,"max":7,"count":3}],'
            '"empty_then_full":"",'
            '"empty_then_full":[{"min":0,"max":0,"count":4}]}}}'
        )
        events = output.read_events(raw_line, "0.26.0")
        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["data"]["worker"],
            [
                {"min": None, "max": -1, "count": 1},
                {"min": 2, "max": 3, "count": 7},
                {"min": 4, "max": 7, "count": 3},
                {"min": 1024, "max": None, "count": 1},
            ],
        )
        self.assertEqual(
            events[0]["data"]["empty_then_full"],
            [{"min": 0, "max": 0, "count": 4}],
        )
        summary = output.histogram(events[0]["data"]["worker"], "us")
        self.assertEqual(summary["count"], 12)

        # The earlier live 0.26.0 run_queue_latency recording (LIVE2) has two "1644,mysqld" entries.
        r9_path = FIXTURES / "r9-run-queue-duplicate-keys.txt"
        r9_events = output.read_events(r9_path.read_text(encoding="utf-8"), "0.26.0")
        hist_ev = [ev for ev in r9_events if ev.get("type") == "hist"][0]
        buckets_1644 = hist_ev["data"]["1644,mysqld"]
        self.assertEqual(sum(b["count"] for b in buckets_1644), 27)
        self.assertEqual(buckets_1644[0], {"min": 2, "max": 3, "count": 20})

        # LIVE3 recording of the same program: one entry per thread, same decoder.
        live_path = FIXTURES / "live" / "0.26.0" / "run_queue_latency-r9-my97.txt"
        live_events = output.read_events(live_path.read_text(encoding="utf-8"), "0.26.0")
        live_hist = [ev for ev in live_events if ev.get("type") == "hist"][0]
        self.assertEqual(sum(b["count"] for b in live_hist["data"]["1644,mysqld"]), 26)
        self.assertEqual(live_hist["data"]["1644,mysqld"][0], {"min": 2, "max": 3, "count": 20})

    def test_duplicate_other_value_kinds_keep_last_with_counted_note(self):
        # Entry tables (map, hist and stats keys) merge or keep the last value;
        # duplicates inside an event's own structure fail closed (SECFIX5-OUT).
        lines = [
            '{"type":"map","data":{"@off_comm":{"7":"mysqld","7":"ib_log"}}}',
            '{"type":"map","data":{"@mixed":{"7":5,"7":"final_str"}}}',
            '{"type":"stats","data":{"@st":{"7,mysqld":{"count":1,"average":2,"total":2},"7,mysqld":{"count":4,"average":5,"total":20}}}}',
        ]
        events = output.read_events("\n".join(lines) + "\n", "0.26.0")
        self.assertEqual(events[0]["data"], {"7": "ib_log"})
        self.assertEqual(events[1]["data"], {"7": "final_str"})
        # Stats records of one printed key combine (SEC-RR2): counts and totals
        # add, and the average follows them.
        self.assertEqual(events[2]["data"], {"7,mysqld": {"count": 5, "average": 4, "total": 22}})

        dup_notes = [ev for ev in events if ev.get("type") == "warning" and ev.get("name") == "duplicate_key"]
        self.assertEqual(len(dup_notes), 1)
        self.assertEqual(dup_notes[0]["count"], 3)
        self.assertIn("3", dup_notes[0]["data"])
        self.assertIn("last", dup_notes[0]["data"])

        for structural in (
            '{"type":"stats","data":{"@st":{"7,mysqld":{"count":3,"count":4,"average":5,"total":20}}}}',
            '{"type":"printf","data":{"a":1,"a":2}}',
            '{"type":"hist","data":{"@h":{"k":[{"min":1,"min":2,"max":3,"count":4}]}}}',
        ):
            with self.subTest(structural=structural):
                with self.assertRaises(output.EbpfOutputError):
                    output.read_events(structural + "\n", "0.26.0")

        # Counted note surfaces through ebpf_catalog.parse().
        parsed = catalog.parse(
            "cpu_profile",
            '{"type":"map","data":{"@off_comm":{"7":"mysqld","7":"ib_log"}}}\n'
            + _event("map", {"@samples": {"7,mysqld,,": 3}}) + "\n",
            "0.26.0",
        )
        self.assertEqual(parsed["total"], 3)
        self.assertTrue(any("Duplicate JSON" in n and "last" in n for n in parsed.get("notes", [])))

    def test_duplicate_keys_preserve_hide_redaction(self):
        secrets = ("SecretPass99", "OtherSec88")
        raw_line = "\n".join([
            '{"type":"map","data":{"@counts":{"k_SecretPass99":2,"k_SecretPass99":5,"k_OtherSec88":3}}}',
            '{"type":"map","data":{"@comm":{"k_SecretPass99":"SecretPass99_a","k_SecretPass99":"OtherSec88_b"}}}',
        ])
        events = output.read_events(raw_line, "0.26.0", hide=secrets)
        # Same-secret duplicate keys summed and redacted; distinct secrets collided cleanly.
        self.assertEqual(events[0]["data"], {"k_[redacted]": 10})
        self.assertEqual(events[1]["data"], {"k_[redacted]": "[redacted]_b"})
        dup_notes = [ev for ev in events if ev.get("name") == "duplicate_key"]
        self.assertEqual(len(dup_notes), 1)
        self.assertEqual(dup_notes[0]["count"], 1)
        serialized = json.dumps(events)
        self.assertNotIn("SecretPass99", serialized)
        self.assertNotIn("OtherSec88", serialized)

    def test_live_tcp_sessions_fixtures_preserve_closes_and_durations(self):
        path_017 = FIXTURES / "live" / "0.17.0" / "tcp_sessions-deb12-ps84.txt"
        res_017 = catalog.parse("tcp_sessions", path_017.read_text(encoding="utf-8"), "0.17.0")
        self.assertNotIn("error", res_017)
        by_dir_017 = {(r["peer"], r["direction"]): r for r in res_017["rows"]}
        self.assertEqual(by_dir_017[("127.0.0.1", "inbound")]["opens"], 24)
        self.assertEqual(by_dir_017[("127.0.0.1", "inbound")]["closes"], 24)
        self.assertEqual(by_dir_017[("127.0.0.1", "inbound")]["avg_duration_ms"], 88.75)
        self.assertNotIn(("127.0.0.1", "outbound"), by_dir_017)
        self.assertNotIn("notes", res_017)

        path_020 = FIXTURES / "live" / "0.20.2" / "tcp_sessions-u2404-my84.txt"
        res_020 = catalog.parse("tcp_sessions", path_020.read_text(encoding="utf-8"), "0.20.2")
        self.assertNotIn("error", res_020)
        by_dir_020 = {(r["peer"], r["direction"]): r for r in res_020["rows"]}
        self.assertEqual(by_dir_020[("127.0.0.1", "inbound")]["opens"], 24)
        self.assertEqual(by_dir_020[("127.0.0.1", "inbound")]["closes"], 24)
        self.assertEqual(by_dir_020[("127.0.0.1", "inbound")]["avg_duration_ms"], 67.96)
        self.assertNotIn(("127.0.0.1", "outbound"), by_dir_020)
        self.assertNotIn("notes", res_020)

    def test_compiler_warning_attaches_at_most_two_indented_context_lines(self):
        text = "\n".join([
            "stdin:22:15-16: WARNING: Addrspace mismatch",
            "      if ($fd < (uint64)$fdt->max_fds) {",
            "              ~",
            "    extra third indented line",
            "stdin:25:1: WARNING: Return value discarded.",
            "  delete(@m, 1);",
            "libbpf: prog 'foo': BPF program load failed: Permission denied",
            "  indented after non-context line",
        ])
        events = output.read_events(text, "0.26.0")
        self.assertEqual(
            [ev["type"] for ev in events],
            ["warning", "warning", "warning", "stderr", "warning", "warning", "stderr", "stderr"],
        )

        # Standalone compiler warning + >2 indented lines must fail when unattached.
        extra_indented = "\n".join([
            "stdin:1:5: WARNING: Return value discarded.",
            "    line1;",
            "    ~~~~~",
            "    Failed to attach probe",
        ])
        failed = catalog.parse("cpu_profile", extra_indented, "0.26.0")
        self.assertIn("error", failed)
        self.assertIn("Failed to attach probe", failed["error"])

    def test_standalone_warning_does_not_swallow_subsequent_failures(self):
        kernel_warn = (
            "WARNING: Kernel version (5.14.0-741.22.1.el9_9.x86_64) is lower than the "
            "minimum supported kernel version (5.15.0). Some features/scripts may not work as expected."
        )
        for failure in (
            "libbpf: prog 'kprobe/do_sys_openat2': BPF program load failed: Permission denied",
            "Failed to attach probe",
            "sudo: a password is required",
        ):
            with self.subTest(failure=failure):
                events = output.read_events(kernel_warn + "\n" + failure + "\n", "0.26.0")
                self.assertEqual([ev["type"] for ev in events], ["warning", "stderr"])
                result = catalog.parse("cpu_profile", kernel_warn + "\n" + failure + "\n", "0.26.0")
                self.assertIn("error", result)
                self.assertFalse(result["retryable"])
                self.assertIn(failure[:20], result["error"])

        # Indented line immediately after standalone WARNING stays stderr, not warning.
        events = output.read_events(kernel_warn + "\n  unexpected indented error\n", "0.26.0")
        self.assertEqual([ev["type"] for ev in events], ["warning", "stderr"])

        # Even past _TEXT_LINES_MAX warning lines, a fatal libbpf/attach/sudo stderr still fails.
        many_warnings = (
            "stdin:1:1-5: WARNING: Return value discarded.\n"
            "  delete(@m, 1);\n"
            "  ~~~~~~~~~~~~~~\n"
        ) * 20
        flooded = catalog.parse(
            "cpu_profile",
            many_warnings + kernel_warn + "\nlibbpf: prog 'x': failed to load: SecretToken123\n",
            "0.26.0",
            hide=("SecretToken123",),
        )
        self.assertIn("error", flooded)
        self.assertIn("libbpf:", flooded["error"])
        self.assertNotIn("SecretToken123", flooded["error"])

    def test_arbitrary_stack_id_and_pid_diagnostic_rejoins_and_counts(self):
        clean = _event("map", {"@samples": {"7,mysqld,\n\t1234 pfs_spawn_thread+4 (/sbin/mysqld)\n,": 4}})
        split = clean.index("pfs_spawn")
        interrupted = (
            clean[:split]
            + "ERROR: failed to look up stack id 129634 (pid 517): -9\n"
            + "ERROR: failed to look up stack id 0 (pid -1): -2\n"
            + clean[split:]
            + "\n"
        )
        events = output.read_events(interrupted, "0.17.0")
        self.assertEqual([ev["type"] for ev in events], ["map", "warning"])
        self.assertEqual(events[1]["name"], "stack")
        self.assertEqual(events[1]["count"], 2)

        parsed = catalog.parse("cpu_profile", interrupted, "0.17.0")
        self.assertEqual(parsed["total"], 4)
        self.assertTrue(any("2 diagnostics" in n and "lost" in n for n in parsed["notes"]))

        # Unrelated or malformed stack id text without exact format still fails.
        bad = clean[:20] + "failed to look up stack id -170\n" + clean[20:]
        self.assertIn("error", catalog.parse("cpu_profile", bad, "0.17.0"))

    def test_truncated_captures_stay_error_with_consistent_retryable_flag(self):
        # Shape 1: cut off at diagnostic line (pending non-empty at EOF).
        trunc_at_diag_v17 = (
            '{"type": "attached_probes", "data": {"probes": 3}}\n'
            '{"type": "map", "data": {"@offcpu": {ERROR: failed to look up stack id -17 (pid -1): -2\n'
        )
        trunc_at_diag_n = (
            '{"type": "attached_probes", "data": {"probes": 3}}\n'
            '{"type": "map", "data": {"@offcpu": {ERROR: failed to look up stack id 129634 (pid 517): -9\n'
        )
        # Shape 2: rejoined across diagnostic(s) then cut off before closing brace.
        trunc_after_diag_v17 = (
            '{"type": "attached_probes", "data": {"probes": 3}}\n'
            '{"type": "map", "data": {"@offcpu": {ERROR: failed to look up stack id -17 (pid -1): -2\n'
            '"518,ib_log_writer,\\n\\t1234 fn+0\\n,\\n": 99'
        )
        trunc_after_diag_n = (
            '{"type": "attached_probes", "data": {"probes": 3}}\n'
            '{"type": "map", "data": {"@offcpu": {ERROR: failed to look up stack id 129634 (pid 517): -9\n'
            '"518,ib_log_writer,\\n\\t1234 fn+0\\n,\\n": 99'
        )
        for sample in (trunc_at_diag_v17, trunc_at_diag_n, trunc_after_diag_v17, trunc_after_diag_n):
            with self.subTest(sample=sample[:90]):
                with self.assertRaises(output.EbpfOutputError) as caught:
                    output.read_events(sample, "0.17.0")
                self.assertTrue(caught.exception.retryable)
                res = catalog.parse("off_cpu", sample, "0.17.0")
                self.assertEqual(res["error"], "bpftrace output contains a malformed or truncated event.")
                self.assertTrue(res["retryable"])

        # Plain truncation without stack diagnostics stays non-retryable.
        for plain_trunc in (
            '{"type": "map", "data": {"@offcpu": {"k": 1',
            '{"type": "map", "data": {"@offcpu": {Opening /proc/123/root failed: Too many open files\n',
        ):
            with self.subTest(plain_trunc=plain_trunc):
                res = catalog.parse("off_cpu", plain_trunc, "0.17.0")
                self.assertIn("malformed or truncated", res["error"])
                self.assertFalse(res["retryable"])

    def test_deb12_offcpu_rerun_fixture_parses_and_original_stays_known_error(self):
        rerun_path = FIXTURES / "deb12-offcpu-rerun.txt.gz"
        with gzip.open(rerun_path, "rt", encoding="utf-8") as handle:
            rerun_text = handle.read()

        events = output.read_events(rerun_text, "0.17.0")
        stack_notes = [ev for ev in events if ev.get("type") == "warning" and ev.get("name") == "stack"]
        self.assertEqual(len(stack_notes), 1)
        self.assertEqual(stack_notes[0]["count"], 842)

        parsed = catalog.parse("off_cpu", rerun_text, "0.17.0")
        self.assertNotIn("error", parsed)
        self.assertEqual(parsed["kind"], "stacks")
        self.assertEqual(parsed["total"], 280932777)
        self.assertEqual(len(parsed["stacks"]), 148)
        self.assertTrue(any("842 diagnostics" in n and "lost" in n for n in parsed["notes"]))

        # Original truncated fixture stays a known error.
        orig_path = FIXTURES / "deb12-offcpu-truncated.txt"
        orig_res = catalog.parse("off_cpu", orig_path.read_text(encoding="utf-8"), "0.17.0")
        self.assertEqual(orig_res, {"error": "bpftrace output contains a malformed or truncated event.", "retryable": True})


if __name__ == "__main__":
    unittest.main()
