"""Host-family projections in the Full analysis report."""
import datetime
import json
from pathlib import Path
import unittest
from unittest import mock

from _perf_replay import PASSWORD, FakeTime, replay as raw_replay
from myflames import report, health
from myflames.perf_common import Server
from test_chart_data import validate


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

    def test_schema_generated_reports(self):
        schema = json.loads((Path(__file__).resolve().parent.parent / "docs/schemas/report-1.0.json").read_text())
        server = Server({"version": "8.0.44-alisql-3", "performance_schema": "ON"}, {})
        ali = report.compose_report(server, {}, _report(None)["attribution"])
        self.assertEqual(ali["flavor"], "alisql")
        real_number = health._number_item("available", "Available", 123, "B", estimate=True)
        diagnostic = dict(DIAGNOSTIC, numbers=[real_number])
        for result in (ali, _report({"family": {"diagnostics": [diagnostic]}}),
                       _report({"state": "no_session"}),
                       _report({"family": {"diagnostics": []}, "recordings": [{"result": {"diagnostics": [diagnostic]}}]})):
            validate(json.loads(report.export(result, "json")), schema)

    def test_malformed_saved_numbers_do_not_break_the_report(self):
        # Saved recordings are read back from disk: a number without a label
        # or text, or one that is not an object, must not fail the report.
        diagnostic = dict(DIAGNOSTIC, numbers=[{"value": 1}, "x", {"key": "k", "value": 2}])
        findings = report._host_findings({"family": {"diagnostics": []},
                                          "recordings": [{"result": {"diagnostics": [diagnostic]}}]})
        self.assertEqual(findings[0]["numbers"], [{"label": "k", "text": "?", "value": 2}])

    def test_recommendation_in_every_export_and_redacted(self):
        diagnostic = dict(DIAGNOSTIC, recommendation={"text": "Inspect memory pressure",
                                                       "caveat": "Check the observation window"})
        result = _report({"family": {"diagnostics": [diagnostic]}})
        finding = next(f for f in result["findings"] if f["id"] == "host.memory_pressure")
        self.assertEqual(finding["action"], {"text": "Inspect memory pressure"})
        self.assertEqual(finding["caveat"], "Check the observation window")
        for fmt in ("text", "markdown", "html", "digest", "json"):
            with self.subTest(fmt=fmt):
                output = report.export(result, fmt)
                self.assertIn("Inspect memory pressure", output)
                self.assertIn("Check the observation window", output)
        sensitive = dict(DIAGNOSTIC, recommendation={"text": "SET PASSWORD = 'hostsecret'",
                                                     "caveat": "SET PASSWORD = 'hostsecret'"})
        finding = report._host_findings({"family": {"diagnostics": [sensitive]}})[0]
        self.assertNotIn("hostsecret", json.dumps(finding))

    def test_export_redacts_action_text_across_formats_and_families(self):
        # Export boundary: non-host and host findings must redact action['text'] in every format.
        for host in (None, {"family": {"diagnostics": [DIAGNOSTIC]}}):
            result = _report(host)
            target = (next(f for f in result["findings"] if f["id"] == "host.memory_pressure")
                      if host is not None else
                      next(f for f in result["findings"] if f["status"] in ("problem", "watch")))
            target["action"] = {"text": "SET PASSWORD = 'leaksecret99'"}
            for fmt in ("text", "markdown", "html", "digest", "json"):
                with self.subTest(host=bool(host), fmt=fmt):
                    output = report.export(result, fmt)
                    self.assertNotIn("leaksecret99", output)
                    if fmt != "digest" or target["family"] == "host":
                        self.assertIn("[redacted]", output)
        # Compose boundary: _finding redacts action['text'] for any family.
        composed = report._finding("checks.test", "security", "watch", "Title",
                                   action={"text": "SET PASSWORD = 'leaksecret99'"})
        self.assertNotIn("leaksecret99", composed["action"]["text"])
        self.assertIn("[redacted]", composed["action"]["text"])
        # Plain advice texts across a full report suffer no false redaction.
        baseline = _report(None)
        texts = [f["action"]["text"] for f in baseline["findings"]
                 if isinstance(f.get("action"), dict) and isinstance(f["action"].get("text"), str)]
        self.assertTrue(texts)
        for text in texts:
            self.assertNotIn("[redacted]", text)

    def test_quoted_plain_advice_survives_compose_and_export(self):
        advice = "Investigate queries using 'temporary tables'."
        composed = report._finding("checks.test", "security", "watch", "Title", action={"text": advice})
        self.assertEqual(composed["action"]["text"], advice)
        result = _report({"family": {"diagnostics": [DIAGNOSTIC]}})
        target = next(f for f in result["findings"] if f["id"] == "host.memory_pressure")
        target["action"] = {"text": advice}
        for fmt in ("text", "markdown", "html", "json"):
            with self.subTest(fmt=fmt):
                output = report.export(result, fmt)
                self.assertNotIn("temporary tables'[redacted]", output)
                self.assertNotIn("using '[redacted]'", output)
                if fmt in ("html", "markdown"):
                    import html as html_mod
                    self.assertIn(html_mod.escape(advice), output)
                elif fmt == "json":
                    self.assertIn(json.dumps(advice)[1:-1], output)
                else:
                    self.assertIn(advice, output)

    def test_unquoted_credentials_in_advice_hidden_in_compose_and_export(self):
        result = _report({"family": {"diagnostics": [DIAGNOSTIC]}})
        target = next(f for f in result["findings"] if f["id"] == "host.memory_pressure")
        for advice in ("Set source_password=Unq7secret on the replica.",
                       "CREATE USER u IDENTIFIED BY Unq7secret",
                       "ALTER USER u IDENTIFIED WITH caching_sha2_password BY Unq7secret",
                       "SET GLOBAL wsrep_sst_auth=Unq7secret",
                       "wsrep_sst_auth = user:Unq7secret"):
            with self.subTest(advice=advice):
                composed = report._finding("checks.test", "security", "watch", "Title", action={"text": advice})
                self.assertNotIn("Unq7secret", composed["action"]["text"])
                self.assertIn("[redacted]", composed["action"]["text"])
                target["action"] = {"text": advice}
                for fmt in ("text", "markdown", "html", "digest", "json"):
                    self.assertNotIn("Unq7secret", report.export(result, fmt), fmt)

    def test_falsy_malformed_setting_names_hide_values(self):
        for bad in (0, False, [], {}):
            for key in ("name", "alias"):
                with self.subTest(bad=bad, key=key):
                    setting = {"name": "innodb_flush_method", "value": "Falsy7value", "display": "Falsy7value",
                               "default": "Falsy7value"}
                    setting[key] = bad
                    out = report._redact_setting(setting)
                    self.assertEqual([out.get(k) for k in ("value", "display", "default")], ["[redacted]"] * 3)
                    self.assertTrue(out.get("sensitive"))
        diagnostic = dict(DIAGNOSTIC, key="fsync_latency",
                          settings=[{"name": 0, "value": "Falsy7value"}, {"name": "x", "alias": False,
                                                                           "value": "Falsy7value"}])
        result = _report({"family": {"diagnostics": []},
                          "recordings": [{"taken_at": "2026-12-18T18:00:00Z",
                                          "result": {"diagnostics": [diagnostic]}}]})
        for fmt in ("text", "markdown", "html", "digest", "json"):
            self.assertNotIn("Falsy7value", report.export(result, fmt), fmt)
        # A missing name or alias is not malformed: plain settings keep their values.
        self.assertEqual(report._redact_setting({"name": "innodb_flush_method", "alias": None,
                                                 "value": "O_DIRECT"})["value"], "O_DIRECT")
        self.assertEqual(report._redact_setting({"value": "O_DIRECT"})["value"], "O_DIRECT")

    def test_option_file_spellings_and_tuple_settings_hide_secret_values(self):
        for setting in ({"name": "wsrep-sst-auth", "value": "HyphenLeak99"},
                        {"name": " wsrep_sst_auth ", "value": "HyphenLeak99"},
                        {"name": "x", "alias": "WSREP-SST-AUTH", "value": "HyphenLeak99"},
                        {"name": "loose-wsrep-sst-auth", "value": "HyphenLeak99"},
                        {"name": "--loose_maximum-wsrep_sst_auth", "value": "HyphenLeak99"},
                        {"name": "x", "alias": "persisted-wsrep-sst-auth", "value": "HyphenLeak99"}):
            with self.subTest(setting=setting):
                self.assertEqual(report._redact_setting(setting)["value"], "[redacted]")
        # A plain setting whose name only contains a prefix word keeps its value.
        self.assertEqual(report._redact_setting({"name": "skip_name_resolve", "value": "ON"})["value"], "ON")
        result = _report({"family": {"diagnostics": [DIAGNOSTIC]}})
        target = next(f for f in result["findings"] if f["id"] == "host.memory_pressure")
        target["settings"] = ({"name": "wsrep_sst_auth", "value": "TupleLeak99"},
                              {"name": "loose-wsrep-sst-auth", "value": "TupleLeak99"},
                              {"name": 0, "value": "TupleLeak99"},
                              {"name": "wsrep-sst-auth", "value": "TupleLeak99"})
        result["findings"] = tuple(result["findings"])
        for fmt in ("text", "markdown", "html", "digest", "json"):
            self.assertNotIn("TupleLeak99", report.export(result, fmt), fmt)

    def test_saved_recording_with_malformed_setting_names_does_not_fail(self):
        diagnostic = dict(DIAGNOSTIC, key="fsync_latency",
                          settings=[{"name": ["x"], "value": "s3cret-value"},
                                    {"name": "innodb_flush_method", "alias": {"a": 1}, "value": "O_DIRECT"}])
        host = {"family": {"diagnostics": []},
                "recordings": [{"taken_at": "2026-12-18T18:00:00Z", "result": {"diagnostics": [diagnostic]}}]}
        result = _report(host)
        finding = next(f for f in result["findings"] if f["id"] == "host.recording.0.fsync_latency")
        self.assertEqual([s.get("value") for s in finding["settings"]], ["[redacted]", "[redacted]"])
        for fmt in ("text", "markdown", "html", "digest", "json"):
            self.assertNotIn("s3cret-value", report.export(result, fmt))

    def test_malformed_saved_recording_validates_against_schema(self):
        schema = json.loads((Path(__file__).resolve().parent.parent / "docs/schemas/report-1.0.json").read_text())
        recording = {
            "taken_at": "2026-12-18T18:00:00Z",
            "result": {
                "diagnostics": [
                    "not-a-dict",
                    {
                        # missing key, non-dict recommendation, numeric text/unit, dict/bool/nan value
                        "status": ["invalid-unhashable"],
                        "title": None,
                        "headline": 42,
                        "verdict": 99,
                        "why": 100,
                        "rule": 5,
                        "recommendation": "Check memory",
                        "numbers": [
                            {"label": "Numeric text", "text": 123, "value": {"nested": 1}, "unit": 99},
                            {"label": "Bool value", "text": 0, "value": True, "unit": None},
                            {"label": "NaN value", "text": "nan", "value": float("nan")},
                        ],
                        "settings": ["not-a-dict", {"name": "vm.swappiness", "value": 60}],
                    },
                    {
                        "key": "bad-key-1",
                        "status": "watch",
                        "recommendation": {"text": "SET PASSWORD = 'recsecret'"},
                        "numbers": [{"label": "Valid", "text": "1", "value": 1}],
                    },
                ]
            },
        }
        host = {
            "family": {"diagnostics": ["bad-diag", dict(DIAGNOSTIC, recommendation="string-rec")]},
            "recordings": [recording, "not-a-dict"],
        }
        result = _report(host)
        exported = json.loads(report.export(result, "json"))
        validate(exported, schema)
        rec_findings = [f for f in exported["findings"] if f["id"].startswith("host.recording.")]
        self.assertEqual(len(rec_findings), 2)
        self.assertTrue(all(f["id"] == "host.recording.0.item" for f in rec_findings))
        unk_rec = next(f for f in rec_findings if f["status"] == "unknown")
        watch_rec = next(f for f in rec_findings if f["status"] == "watch")
        self.assertIsNone(unk_rec["action"])
        self.assertEqual(unk_rec["numbers"][0], {"label": "Numeric text", "text": "123", "unit": "99"})
        self.assertEqual(unk_rec["numbers"][1], {"label": "Bool value", "text": "0"})
        self.assertEqual(unk_rec["numbers"][2], {"label": "NaN value", "text": "nan"})
        self.assertEqual(watch_rec["action"], {"text": "SET PASSWORD = '[redacted]'"})
        self.assertNotIn("recsecret", json.dumps(exported))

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
