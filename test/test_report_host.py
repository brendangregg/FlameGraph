"""Host-family projections in the Full analysis report."""
import datetime
import unittest
from unittest import mock

from _perf_replay import PASSWORD, FakeTime, replay as raw_replay
from myflames import report


def _epoch(text):
    return datetime.datetime.fromisoformat(text).timestamp()


def _report(host):
    """A full report from a replayed live recording, with *host* passed in."""
    clock = FakeTime()
    conn, data = raw_replay('report', 'mysql-8.4-replica', clock=clock)
    conn.password = PASSWORD
    return report.analysis_report(conn, data['args']['interval'], workers=1, sleep=clock.sleep,
                                  clock=clock.monotonic, host=host)

DIAGNOSTIC = {"key": "memory_pressure", "title": "Memory pressure", "status": "watch",
              "headline": "Elevated", "verdict": "Memory pressure is elevated", "why": "Pressure",
              "rule": "Rule", "numbers": [{"label": "Available", "text": "2 GiB"}],
              "settings": [{"name": "vm.swappiness", "value": 60}], "sources": ["/proc/pressure/memory"]}


class TestHostReport(unittest.TestCase):
    def test_host_diagnostics_keep_fields_and_link_to_host(self):
        family = {"family": "host", "status": "watch", "diagnostics": [DIAGNOSTIC], "metrics": []}
        finding = report._host_findings({"host": {"schema": "host-1.0"}, "family": family, "recordings": []})[0]
        self.assertEqual(finding["id"], "host.memory_pressure")
        self.assertEqual(finding["family"], "host")
        self.assertEqual(finding["status"], "watch")
        self.assertEqual(finding["title"], "Memory pressure")
        self.assertEqual(finding["headline"], "Elevated")
        self.assertEqual(finding["rule"], "Rule")
        self.assertEqual(finding["numbers"], DIAGNOSTIC["numbers"])
        self.assertEqual(finding["settings"], DIAGNOSTIC["settings"])
        self.assertEqual(finding["links"][0]["view"], "host")

    def test_a_host_reader_is_called_once_after_the_views(self):
        family = {"family": "host", "status": "watch", "diagnostics": [DIAGNOSTIC], "metrics": []}
        calls = []

        def reader(runs):
            calls.append(sorted(runs))
            return {"family": family}
        result = _report(reader)
        self.assertEqual(len(calls), 1)
        self.assertIn("health", calls[0])
        self.assertIn("host.memory_pressure", [f["id"] for f in result["findings"]])

    def test_no_session_is_unknown_with_the_link_step(self):
        unknown = report._host_findings({"state": "no_session", "reason": "Link an SSH host."})[0]
        self.assertEqual(unknown["status"], "unknown")
        self.assertIn("Link SSH host", unknown["links"][0]["label"])
        self.assertEqual(report._host_findings(None), [])

    def test_recording_findings_name_when_they_were_taken_and_their_age(self):
        recording = {"taken_at": "2026-12-18T18:00:00Z",
                     "result": {"diagnostics": [{"key": "fsync", "title": "Redo fsync p99", "status": "info",
                                                 "verdict": "Recorded", "why": "Historical sample", "rule": ""}]}}
        with mock.patch.object(report.time, "time", return_value=_epoch("2026-12-18T20:05:00+00:00")):
            finding = report._host_findings({"family": {"diagnostics": []}, "recordings": [recording]})[0]
        self.assertIn("2026-12-18T18:00:00Z", finding["title"])
        self.assertIn("(2 hours old)", finding["title"])
        self.assertEqual(finding["links"][0]["view"], "recordings")

    def test_age_text(self):
        now = _epoch("2026-12-18T20:00:00+00:00")
        for taken, expected in (("2026-12-18T19:59:30Z", "less than a minute"),
                                ("2026-12-18T19:58:59.250+00:00", "1 minute"),
                                ("2026-12-16T20:00:00Z", "2 days"),
                                ("2026-12-18T21:00:00Z", None),       # in the future
                                ("2026-12-18T19:00:00", None),        # no time zone
                                ("yesterday", None), (None, None)):
            with self.subTest(taken=taken):
                self.assertEqual(report._age_text(taken, now=now), expected)

    def test_checklist_keeps_the_os_line_until_host_data_was_read(self):
        def not_checked(host):
            return [i["label"] for i in _report(host)["checklist"]["not_checked"]]
        line = "OS memory, swap, CPU and disk"
        self.assertIn(line, not_checked(None))
        self.assertIn(line, not_checked({"state": "no_session", "reason": "No session."}))
        self.assertNotIn(line, not_checked({"host": {}, "family": {"diagnostics": [DIAGNOSTIC]}, "recordings": []}))

    def test_digest_lists_host_findings_once(self):
        rep = _report({"host": {}, "family": {"diagnostics": [DIAGNOSTIC]}})
        self.assertIn("host", [section["key"] for section in rep["sections"]])
        digest = report.format_digest(rep)
        self.assertEqual(digest.count("Memory pressure"), 1, digest)
        self.assertNotIn("\nhost:", digest)


if __name__ == "__main__":
    unittest.main()
