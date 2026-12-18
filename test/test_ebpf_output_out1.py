"""OUT1 regressions: real emitter shapes, merged diagnostics and stack safety."""
import json
import re
import time
import unittest

from myflames import ebpf_catalog as catalog
from myflames import ebpf_output as output


def event(typ, data):
    return json.dumps({"type": typ, "data": data})


def samples(value=3):
    return event("map", {"@samples": {"7,mysqld,\n\t1234 pfs_spawn_thread+4 (/sbin/mysqld)\n,": value}})


class OutputOut1Tests(unittest.TestCase):
    def test_merged_diagnostics_recover_only_known_messages(self):
        clean = samples()
        diagnostics = ("ERROR: failed to look up stack id -17 (pid -1): -2\n"
                       "Opening /proc/879/root failed: Too many open files\n")
        # A write can interrupt any position, including a quoted map key.
        for offset in (clean.index('7,mysqld'), clean.index('pfs_spawn') + 3, len(clean) - 2):
            with self.subTest(offset=offset):
                result = catalog.parse("cpu_profile", clean[:offset] + diagnostics + clean[offset:], "0.20.2")
                self.assertEqual(result.get("total"), 3, result)
                self.assertTrue(any("lost" in n and "1" in n for n in result["notes"]))
                self.assertTrue(any("Too many open files" in n and "1" in n for n in result["notes"]))
        for bad in ("ERROR: arbitrary text\n", "failed to look up stack id -170\n",
                    "Opening /proc/879/root failed: Permission denied\n"):
            result = catalog.parse("cpu_profile", clean[:20] + bad + clean[20:], "0.20.2")
            self.assertIn("error", result)

    def test_diagnostics_count_is_not_capped_with_display_lines(self):
        text = "ERROR: failed to look up stack id -17 (pid 42): -2\n" * 75 + samples()
        result = catalog.parse("cpu_profile", text, "0.20.2")
        self.assertEqual(result["total"], 3)
        self.assertTrue(any("75" in n and "lost" in n for n in result["notes"]))

    def test_diagnostic_text_in_valid_json_is_not_removed(self):
        text = "Opening /proc/1/root failed: Too many open files"
        self.assertEqual(output.read_events(event("printf", text), "0.20.2")[0]["data"], text)

    def test_diagnostic_after_complete_json_preserves_record_boundary(self):
        text = samples() + "ERROR: failed to look up stack id -17 (pid 7): -2\n\n" + samples(2)
        self.assertEqual(catalog.parse("cpu_profile", text, "0.20.2").get("total"), 5)

    def test_plain_error_severity_survives_text_truncation(self):
        text = samples() + "\n" + "x" * 600 + ": ERROR: failed to attach\n"
        self.assertIn("error", catalog.parse("cpu_profile", text, "0.26.0"))

    def test_unfinished_interrupted_json_stays_an_error(self):
        result = catalog.parse("off_cpu", '{"type":"map","data":{"@offcpu":{'
                               'ERROR: failed to look up stack id -17 (pid -1): -2\n', "0.17.0")
        self.assertIn("malformed or truncated", result["error"])
        self.assertTrue(result["retryable"])

    def test_stack_lookup_json_and_helper_diagnostics_are_notes(self):
        for diagnostic in (event("error", "failed to look up stack id -17"),
                           '{"type":"helper_error","helper":"get_stackid","retcode":-17}',
                           '{"type":"helper_error","helper":"get_stackid","retcode":-17,"msg":"collision"}'):
            with self.subTest(diagnostic=diagnostic):
                result = catalog.parse("cpu_profile", diagnostic, "0.26.0")
                self.assertEqual(result.get("total"), 0, result)
                self.assertTrue(any("lost" in n and "1" in n for n in result["notes"]))
        events = output.read_events('{"type":"helper_error","helper":"map_update_elem","retcode":-7}', "0.26.0")
        self.assertEqual((events[0]["helper"], events[0]["retcode"]), ("map_update_elem", -7))
        self.assertEqual(events[0]["type"], "error")

    def test_empty_warnings_are_empty_recordings(self):
        warning = ("stdin:7:10-34: WARNING: signed operands for '/' can lead to undefined behavior\n"
                   "  $us = (nsecs - @ts[tid]) / 1000;\n"
                   "         ~~~~~~~~~~~~~~~~~~~~~~~~\n")
        for entry in ("cpu_profile", "fsync_by_file", "slow_fs_ops", "tcp_sessions"):
            for attached in ("", event("attached_probes", {"probes": 3})):
                with self.subTest(entry=entry, attached=bool(attached)):
                    result = catalog.parse(entry, warning + attached, "0.26.0")
                    self.assertNotIn("error", result)
                    self.assertIn("WARNING", result["notes"][0])

    def test_errors_stay_errors_even_with_data_or_many_warnings(self):
        # A plain bpftrace ERROR line means bpftrace stopped: always an error.
        for prefix in ("", "WARNING: warning\n" * 60 + samples() + "\n"):
            with self.subTest(prefix=bool(prefix)):
                self.assertIn("error", catalog.parse("cpu_profile", prefix + "ERROR: failed to attach probe\n", "0.26.0"))
        for message in (event("error", "fatal"), '{"type":"runtime_error","msg":"fatal"}',
                        '{"type":"helper_error","helper":"get_stackid","retcode":-12}'):
            with self.subTest(message=message, data=False):
                self.assertIn("error", catalog.parse("cpu_profile", message, "0.26.0"))
            with self.subTest(message=message, data=True):
                # Events dropped after data arrived (a full map): the samples stay, with a note.
                result = catalog.parse("cpu_profile", "WARNING: warning\n" * 60 + samples() + "\n" + message, "0.26.0")
                self.assertNotIn("error", result)
                self.assertTrue(result["stacks"])
                self.assertIn("may be incomplete", result["notes"][0])

    def test_late_helper_maps_do_not_become_stack_samples(self):
        for name, value in (("@off_comm", "mysqld"), ("@off_u", "\nfunction+1\n"),
                            ("@off_k", "\nschedule+1\n"), ("@off_ts", 9007199254740993),
                            ("@rq_comm", "mysqld"), ("@fname", "binlog.000001"),
                            ("@dname", "mysql"), ("@fn_r", "TCP"), ("@dn_w", "mysql")):
            with self.subTest(name=name):
                extra = event("map", {name: {"7": value}})
                parsed = output.read_events(extra, "0.26.0")
                self.assertEqual(parsed[0]["data"]["7"], value)
                result = catalog.parse("cpu_profile", samples() + "\n" + extra, "0.26.0")
                self.assertEqual(result.get("total"), 3, result)
                self.assertEqual(len(result["stacks"]), 1)
                self.assertEqual(catalog.parse("off_cpu", extra, "0.26.0")["total"], 0)
        self.assertIn("error", catalog.parse("cpu_profile", samples("not a count"), "0.26.0"))

    def test_stats_normalize_large_integers_at_each_supported_level(self):
        stat = {"count": "9007199254740993", "average": 1.5, "total": "-9007199254740995"}
        for raw in (stat, {"7,mysqld": stat}):
            parsed = output.read_events(event("stats", {"@s": raw}), "0.26.0")[0]["data"]
            values = parsed if "count" in parsed else parsed["7,mysqld"]
            self.assertEqual(values, {"count": 9007199254740993, "average": 1.5, "total": -9007199254740995})
            self.assertIs(type(values["count"]), int)

    def test_stack_modes_are_selected_by_version(self):
        for entry in ("cpu_profile", "off_cpu"):
            for version in ("0.14.0", "0.17.0", "0.20.2", "0.26.0"):
                with self.subTest(entry=entry, version=version):
                    program = catalog.program(entry, None, version, 7)
                    mode = "bpftrace" if version == "0.26.0" else "perf"
                    self.assertIn("ustack(%s, 64)" % mode, program)
                    self.assertIn("kstack(%s, 32)" % mode, program)

    def test_stack_frames_keep_cpp_names_and_available_modules(self):
        self.assertEqual(output.stack_frames("\n\t1234 foo::bar(unsigned long, void (*)())+42 (/bin/mysqld)\n"),
                         ["foo::bar(unsigned long, void (*)()) (/bin/mysqld)"])
        self.assertEqual(output.stack_frames("\nfoo::bar(unsignedlong,void(*)())+42\n"),
                         ["foo::bar(unsignedlong,void(*)())"])
        self.assertEqual(output.stack_frames("\n[inlined]foo::bar()+0@/src/foo.cc:12\n<unwindfailure>\nignored+0"),
                         ["[unwind failure]", "foo::bar()"])
        self.assertEqual(output.stack_frames("\n\t1234 operator()(int)+0 (/bin/mysqld)\n"),
                         ["operator()(int) (/bin/mysqld)"])

    def test_legacy_spaceless_perf_is_not_guessed(self):
        key = "7,mysqld,\n\t7f672df75a1c__clone3+44(/usr/lib64/libc.so.6)\n,"
        result = catalog.parse("cpu_profile", event("map", {"@samples": {key: 2}}), "0.26.0")
        self.assertIsNone(result["early_stop_ratio"])
        self.assertIn("ambiguous", result["early_stop_note"])
        self.assertIn("7f672df75a1c__clone3", result["stacks"][0]["frames"][0])

    def test_address_free_stacks_and_empty_tuple_halves(self):
        keys = {"7,mysqld,\nfdatasync+4\nlog_flusher(log_t*)+12\n,\nvfs_fsync+1\n": 3,
                "8,mysqld,,\nschedule+5\n": 2, "9,mysqld,,": 1}
        result = catalog.parse("cpu_profile", event("map", {"@samples": keys}), "0.26.0")
        self.assertEqual(result["total"], 6)
        self.assertEqual(result["stacks"][0]["frames"], ["log_flusher(log_t*)", "fdatasync", "vfs_fsync"])
        self.assertEqual(result["early_stop_ratio"], 0.5)

    def test_demangled_entries_match_without_prefix_false_positives(self):
        entries = ["log_flusher", "Detached_thread::operator()"]
        for frame in ("log_flusher(log_t*) (/bin/mysqld)", "Detached_thread::operator()<void (*)(int)>(int)"):
            self.assertEqual(output.early_stop_ratio([{"frames": [frame], "count": 3}], entries), 0)
        for frame in ("not_log_flusher(log_t*)", "log_flusher_extra()", "x::log_flusher()"):
            self.assertEqual(output.early_stop_ratio([{"frames": [frame], "count": 3}], entries), 1)

    def test_long_stack_line_is_bounded_and_linear(self):
        # Exercise the public parser with a valid event, safely below its cap.
        key = "7,mysqld,\n\t1234 a" + " " * 100000 + "b\n,"
        start = time.monotonic()
        result = catalog.parse("cpu_profile", event("map", {"@samples": {key: 1}}), "0.20.2")
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertEqual(result["stacks"][0]["frames"], ["[frame too long]"])
        self.assertIsNone(result["early_stop_ratio"])

    def test_offcpu_does_not_capture_terminal_switch_or_use_one_switch_exit_flag(self):
        for version in ("0.14.0", "0.17.0", "0.20.2", "0.26.0"):
            program = catalog.program("off_cpu", None, version, 7)
            self.assertNotIn("@exiting", program)
            self.assertRegex(program, r"if \(pid == 7 && \(args(?:->|\.)prev_state & 48\) == 0\)")
            self.assertIn("sched_process_exit /pid == 7/", program)
            # The tracepoint reports EXIT_DEAD/EXIT_ZOMBIE, not raw TASK_DEAD.
            # Intermediate exit sleeps/preemptions can be measured; a final
            # switch never creates an entry for a subsequently reused TID.
            mask = int(re.search(r"prev_state & (\d+)", program).group(1))
            pending = False
            for state in (1, 2, 256, 1, 16, 32):
                pending = (state & mask) == 0
                if state in (16, 32):
                    self.assertFalse(pending)


if __name__ == "__main__":
    unittest.main()
