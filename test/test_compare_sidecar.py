"""
Tests for myflames.output_compare_sidecar (Slice 6 / S4).
"""
import ast
import json
import os
from pathlib import Path
import re
import sys
import unittest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
for _path in (REPO_DIR, TEST_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from myflames.output_compare_sidecar import (
    build_compare_sidecar,
    COMPARE_SCHEMA_VERSION,
    COMPARE_SCHEMA_URL,
)
from test_chart_data import validate

COMPARE_SCHEMA = json.loads(
    (Path(REPO_DIR) / "docs/schemas/compare-v1.json").read_text(encoding="utf-8")
)


def _load_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class TestCompareSidecar(unittest.TestCase):

    def setUp(self):
        self.before = _load_text(os.path.join(
            TEST_DIR, "fixtures",
            "explain-001-table-scan-users-no-filter.json"))
        self.after = _load_text(os.path.join(
            TEST_DIR, "fixtures",
            "explain-008-index-scan-users-by-country.json"))

    def test_payload_shape(self):
        self.assertEqual(COMPARE_SCHEMA_VERSION, "compare-1.1")
        self.assertEqual(
            COMPARE_SCHEMA["properties"]["schema_version"]["enum"],
            ["compare-1.1"],
        )
        p = build_compare_sidecar(self.before, self.after)
        self.assertEqual(p["schema_version"], "compare-1.1")
        self.assertEqual(p["$schema"], COMPARE_SCHEMA_URL)
        validate(p, COMPARE_SCHEMA)
        self.assertIn("before", p)
        self.assertIn("after", p)
        self.assertIn("summary", p)
        self.assertIn("deltas", p)
        for key in ("time_delta_ms", "regressions", "improvements",
                    "unchanged"):
            self.assertIn(key, p["summary"])

    def test_deltas_carry_classification_enum(self):
        schema_enum = set(
            COMPARE_SCHEMA["$defs"]["delta"]["properties"]["classification"]["enum"]
        )
        # Every string assigned to classification or returned by _classify_delta in
        # output_compare_sidecar.py must be present in docs/schemas/compare-v1.json.
        src = Path(REPO_DIR, "myflames/output_compare_sidecar.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        code_values = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_classify_delta":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str):
                        code_values.add(sub.value.value)
            elif isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == "classification" for t in node.targets):
                    for sub in ast.walk(node.value):
                        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                            code_values.add(sub.value)
        self.assertEqual(code_values, schema_enum)

        p = build_compare_sidecar(self.before, self.after)
        for d in p["deltas"]:
            self.assertIn(d["classification"], schema_enum)

    def test_real_outputs_validate_and_cover_every_classification(self):
        mysql_a = self.before
        mysql_b = self.after
        duck_analyze = _load_text(os.path.join(
            TEST_DIR, "fixtures", "duckdb", "mariadb-11.8.10", "duckdb_q2b.analyze.json"))
        duck_estimate = _load_text(os.path.join(
            TEST_DIR, "fixtures", "duckdb", "mariadb-11.8.10", "duckdb_q1.explain.json"))
        maria_estimate = _load_text(os.path.join(
            TEST_DIR, "fixtures", "mariadb-13.0-explain-join-3t.json"))
        maria_analyze = _load_text(os.path.join(
            TEST_DIR, "fixtures", "mariadb-13.0-analyze-join-3t.json"))

        # Ambiguous repeated operators exercise "uncertain", and fast vs slow
        # MySQL scans exercise "improved" / "regressed" / "unchanged" / "new_or_removed".
        mysql_dup = json.dumps({
            "operation": "Append",
            "actual_last_row_ms": 20.0,
            "actual_rows": 2,
            "actual_loops": 1,
            "inputs": [
                {"operation": "Table scan on t", "table_name": "t",
                 "actual_last_row_ms": 10.0, "actual_rows": 1, "actual_loops": 1},
                {"operation": "Table scan on t", "table_name": "t",
                 "actual_last_row_ms": 10.0, "actual_rows": 1, "actual_loops": 1},
            ],
        })
        mysql_slow = json.dumps({
            "operation": "Table scan on users",
            "table_name": "users",
            "actual_last_row_ms": 10.0,
            "actual_rows": 10,
            "actual_loops": 1,
        })
        mysql_fast = json.dumps({
            "operation": "Table scan on users",
            "table_name": "users",
            "actual_last_row_ms": 1.0,
            "actual_rows": 10,
            "actual_loops": 1,
        })
        mysql_events = json.dumps({
            "operation": "Table scan on duck_lab.events",
            "schema_name": "duck_lab",
            "table_name": "events",
            "actual_last_row_ms": 100.0,
            "actual_rows": 200000,
            "actual_loops": 1,
        })

        samples = [
            build_compare_sidecar(mysql_a, mysql_b),
            build_compare_sidecar(mysql_a, mysql_a),
            build_compare_sidecar(mysql_a, duck_analyze),
            build_compare_sidecar(mysql_a, duck_analyze, hide_literals=True),
            build_compare_sidecar(mysql_events, duck_analyze),
            build_compare_sidecar(maria_estimate, maria_analyze),
            build_compare_sidecar(duck_estimate, duck_estimate),
            build_compare_sidecar(duck_estimate, mysql_a),
            build_compare_sidecar(mysql_dup, mysql_dup),
            build_compare_sidecar(mysql_slow, mysql_fast),
            build_compare_sidecar(mysql_fast, mysql_slow),
        ]
        schema_enum = set(
            COMPARE_SCHEMA["$defs"]["delta"]["properties"]["classification"]["enum"]
        )
        seen = set()
        for payload in samples:
            validate(payload, COMPARE_SCHEMA)
            self.assertEqual(payload["schema_version"], "compare-1.1")
            for delta in payload["deltas"]:
                self.assertIn(delta["classification"], schema_enum)
                seen.add(delta["classification"])
        self.assertEqual(seen, schema_enum)

    def test_summary_counts_sum_to_delta_count(self):
        p = build_compare_sidecar(self.before, self.after)
        # new_or_removed deltas aren't counted in the 3 summary buckets;
        # so the sum is <= len(deltas), never more.
        summed = (
            p["summary"]["regressions"]
            + p["summary"]["improvements"]
            + p["summary"]["unchanged"]
        )
        self.assertLessEqual(summed, len(p["deltas"]))

    def test_before_after_node_ids_are_valid(self):
        p = build_compare_sidecar(self.before, self.after)
        pat = re.compile(r"^n:[0-9a-f]{12}$")
        # Root ids always present.
        self.assertTrue(pat.match(p["before"]["root_node_id"]))
        self.assertTrue(pat.match(p["after"]["root_node_id"]))
        # Per-delta ids are either empty (label only on one side) or valid.
        for d in p["deltas"]:
            for k in ("before_node_id", "after_node_id"):
                v = d.get(k, "")
                self.assertTrue(v == "" or pat.match(v), k + "=" + v)

    def test_identical_plans_yield_all_unchanged(self):
        p = build_compare_sidecar(self.before, self.before)
        self.assertEqual(p["summary"]["regressions"], 0)
        self.assertEqual(p["summary"]["improvements"], 0)
        # All deltas should be classified unchanged.
        self.assertTrue(all(
            d["classification"] == "unchanged" for d in p["deltas"]))


if __name__ == "__main__":
    unittest.main()
