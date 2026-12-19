"""Regressions for scheduler, TCP and OOM recording contracts."""
import json
import unittest

from myflames import ebpf_catalog, ebpf_output


VERSIONS = ("0.14.0", "0.17.0", "0.20.2", "0.26.0")


def raw_map(name, data):
    return json.dumps({"type": "map", "data": {name: data}})


class Cat3Tests(unittest.TestCase):
    def test_socket_ownership_and_parser(self):
        for version in VERSIONS:
            arg = "args->" if version in VERSIONS[:2] else "args."
            for entry, scratch in (("tcp_sessions", "owned"),
                                   ("tcp_retransmits_drops", "mysock")):
                with self.subTest(version=version, entry=entry):
                    prog = ebpf_catalog.program(entry, {"seconds": 10, "port": 3306}, version, 4242)
                    self.assertIn("%soldstate == 7 && %snewstate == 2" % (arg, arg), prog)
                    self.assertIn("if (@%s[%sskaddr] > 0)" % (scratch, arg), prog)
                    if entry == "tcp_sessions":
                        self.assertIn("if ($st > 0)", prog)
                        # Timed closes (IPv4, IPv6) plus closes of sessions open
                        # before the recording; never failed connects or listeners.
                        self.assertEqual(prog.count("@closes["), 4)
                        self.assertIn("} else if (%soldstate != 2 && %soldstate != 3 && %soldstate != 10) {"
                                      % (arg, arg, arg), prog)
                        output = raw_map("@closes", {"10.0.0.1,outbound": 1})
                    else:
                        output = raw_map("@drops", {"tcp_v4_rcv+1": 2})
                    self.assertEqual(len(ebpf_catalog.parse(entry, output, version)["rows"]), 1)

    def test_scheduler_and_unsigned_arithmetic(self):
        for version in VERSIONS:
            arg = "args->" if version in VERSIONS[:2] else "args."
            prog = ebpf_catalog.program("run_queue_latency", {"seconds": 10}, version, 4242)
            self.assertIn("@mysqld[$wp] > 0 && @qtime[$wp] == 0", prog)
            self.assertIn("%sprev_state & 48" % arg, prog)
            self.assertNotIn("@exiting", prog)
            self.assertNotIn("@pending", prog)
            for entry, var, divisor in (("run_queue_latency", "$qt", 1000),
                                         ("off_cpu", "$st", 1000),
                                         ("tcp_sessions", "$st", 1000000)):
                program = ebpf_catalog.program(entry, {"seconds": 10}, version, 4242)
                self.assertIn("$now > " + var, program)
                self.assertIn("/ (uint64)%d" % divisor, program)
            raw = json.dumps({"type": "hist", "data": {"@runq_us": {
                "4242,mysqld": [{"min": 1, "max": 2, "count": 3}]}}})
            self.assertEqual(ebpf_catalog.parse("run_queue_latency", raw, version)["series"][0]["count"], 3)

    def test_notes_preserved_before_warning_flood_and_reason_labels(self):
        warnings = "\n".join("WARNING: sample %d" % i for i in range(15))
        result = ebpf_catalog.parse("tcp_retransmits_drops", warnings + "\n" + raw_map("@drops", {"tcp_drop+1": 2}), "0.26.0")
        self.assertIn("Drop reason labels are unavailable", result["notes"][0])
        labelled = ebpf_catalog.parse("tcp_retransmits_drops", raw_map("@drops", {"SKB_DROP_REASON_TCP_OLD_DATA,tcp_drop+1": 2}), "0.26.0")
        self.assertEqual(labelled["notes"], [])
        self.assertEqual(labelled["rows"][0]["reason"], "TCP_OLD_DATA")

    def test_oom_and_fault_summary(self):
        for version in VERSIONS:
            arg = "args->" if version in VERSIONS[:2] else "args."
            prog = ebpf_catalog.program("page_faults_oom", {"seconds": 10}, version, 4242)
            self.assertIn("@target_threads[(uint64)%spid]" % arg, prog)
            self.assertIn("oom_unclassified", prog)
            output = '\n'.join([json.dumps({"type": "printf", "data": "oom_kill\t1400\t4243\noom_unclassified\t1500\n"}), raw_map("@major_faults", {"4243,connection": 7})])
            result = ebpf_catalog.parse("page_faults_oom", output, version)
            self.assertEqual(result["events"][0]["fields"]["victim_pid"], 4243)
            self.assertEqual(result["events"][1]["fields"], {"event": "oom_unclassified"})
            self.assertEqual(result["fault_summary"][0]["count"], 7)
            self.assertNotIn("at_s", result["fault_summary"][0])

    def test_null_stack_frame(self):
        self.assertEqual(ebpf_output.stack_frames("0\nworker+0"), ["worker", "[unknown]"])


if __name__ == "__main__":
    unittest.main()
