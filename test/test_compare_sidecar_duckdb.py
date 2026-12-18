"""Tests for mixed timing bases in myflames.output_compare_sidecar."""
import copy
import json
from pathlib import Path
import sys
import unittest

TEST_DIR = Path(__file__).resolve().parent
REPO_DIR = TEST_DIR.parent
for _path in (str(REPO_DIR), str(TEST_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from myflames.output_compare_sidecar import build_compare_sidecar
from myflames.ui import api_response
from test_chart_data import validate

COMPARE_SCHEMA = json.loads((REPO_DIR / "docs/schemas/compare-v1.json").read_text(encoding="utf-8"))
MYSQL_SCAN = (TEST_DIR / "fixtures/explain-001-table-scan-users-no-filter.json").read_text(encoding="utf-8")
MYSQL_INDEX = (TEST_DIR / "fixtures/explain-008-index-scan-users-by-country.json").read_text(encoding="utf-8")
DUCKDB_ALISQL = (TEST_DIR / "fixtures/duckdb/alisql-8.0.44-3/duckdb_q2b.analyze.json").read_text(encoding="utf-8")
DUCKDB_MARIADB = (TEST_DIR / "fixtures/duckdb/mariadb-11.8.10/duckdb_q2b.analyze.json").read_text(encoding="utf-8")


class DuckDBCompareSidecarTests(unittest.TestCase):
    def test_cross_engine_fixtures_mark_timing_not_comparable(self):
        for before, after in ((MYSQL_SCAN, DUCKDB_ALISQL), (DUCKDB_MARIADB, MYSQL_SCAN)):
            duck_before = before in (DUCKDB_ALISQL, DUCKDB_MARIADB)
            with self.subTest(duck_before=duck_before):
                sidecar = build_compare_sidecar(before, after)
                validate(sidecar, COMPARE_SCHEMA)

                self.assertEqual(
                    sidecar["before"]["timing_basis"],
                    "cpu_summed_over_threads" if duck_before else "wall",
                )
                self.assertEqual(
                    sidecar["after"]["timing_basis"],
                    "wall" if duck_before else "cpu_summed_over_threads",
                )
                self.assertTrue(sidecar["before"]["timing_available"])
                self.assertTrue(sidecar["after"]["timing_available"])
                self.assertGreater(sidecar["before"]["total_time_ms"], 0)
                self.assertGreater(sidecar["after"]["total_time_ms"], 0)

                summary = sidecar["summary"]
                self.assertFalse(summary["timing_comparable"])
                self.assertFalse(summary["timing_available"])
                self.assertEqual(summary["time_delta_ms"], 0)
                self.assertIsNone(summary["time_delta_pct"])
                self.assertEqual(summary["regressions"], 0)
                self.assertEqual(summary["improvements"], 0)
                self.assertEqual(summary["unchanged"], 0)
                self.assertEqual(summary["unmeasured"], 0)

                for delta in sidecar["deltas"]:
                    self.assertFalse(delta["measured"])
                    self.assertIsNone(delta["self_time_ms"]["change_pct"])
                    self.assertNotIn(delta["classification"], ("improved", "regressed", "unchanged"))

    def test_matched_operators_across_timing_bases_never_classify_improved_or_regressed(self):
        # Abuse case: matched scan on the same table with 100 ms wall vs 0.01 ms CPU
        # must never emit a timing percentage change or improved/regressed verdict.
        duck = json.dumps({
            "latency": 1,
            "cpu_time": 0.00001,
            "children": [{
                "operator_name": "SEQ_SCAN",
                "operator_timing": 0.00001,
                "operator_cardinality": 7,
                "extra_info": {"Table": "events"},
                "children": [],
            }],
        })
        mysql = json.dumps({
            "operation": "Table scan on events",
            "table_name": "events",
            "actual_last_row_ms": 100,
            "actual_rows": 14,
            "actual_loops": 1,
        })
        for before, after, b_basis, a_basis in (
            (mysql, duck, "wall", "cpu_summed_over_threads"),
            (duck, mysql, "cpu_summed_over_threads", "wall"),
        ):
            with self.subTest(before_basis=b_basis):
                sidecar = build_compare_sidecar(before, after)
                validate(sidecar, COMPARE_SCHEMA)
                self.assertEqual(sidecar["before"]["timing_basis"], b_basis)
                self.assertEqual(sidecar["after"]["timing_basis"], a_basis)
                self.assertFalse(sidecar["summary"]["timing_comparable"])
                self.assertFalse(sidecar["summary"]["timing_available"])
                self.assertEqual(sidecar["summary"]["time_delta_ms"], 0)
                self.assertIsNone(sidecar["summary"]["time_delta_pct"])
                self.assertEqual(sidecar["summary"]["regressions"], 0)
                self.assertEqual(sidecar["summary"]["improvements"], 0)
                self.assertEqual(sidecar["summary"]["unchanged"], 0)

                matched_scans = [
                    d for d in sidecar["deltas"]
                    if d["before_node_id"] and d["after_node_id"]
                ]
                self.assertEqual(len(matched_scans), 1)
                scan = matched_scans[0]
                self.assertEqual(scan["matching"]["method"], "unique_table")
                self.assertEqual(scan["classification"], "not_comparable")
                self.assertFalse(scan["measured"])
                self.assertTrue(scan["self_time_ms"]["before_measured"])
                self.assertTrue(scan["self_time_ms"]["after_measured"])
                self.assertIsNotNone(scan["self_time_ms"]["before"])
                self.assertIsNotNone(scan["self_time_ms"]["after"])
                self.assertIsNone(scan["self_time_ms"]["change_pct"])
                # Row and structural comparisons remain intact.
                expected_rows_b, expected_rows_a = (14, 7) if b_basis == "wall" else (7, 14)
                expected_row_pct = -50.0 if b_basis == "wall" else 100.0
                self.assertEqual(scan["rows"]["before"], expected_rows_b)
                self.assertEqual(scan["rows"]["after"], expected_rows_a)
                self.assertEqual(scan["rows"]["change_pct"], expected_row_pct)
                self.assertEqual(sidecar["summary"]["not_comparable"], 1)

    def test_mixed_basis_api_compare_and_hide_literals(self):
        result = api_response("/api/compare", {
            "before": MYSQL_SCAN,
            "after": DUCKDB_ALISQL,
            "hide_literals": True,
        })
        analysis = result["analysis"]
        validate(analysis, COMPARE_SCHEMA)
        self.assertFalse(analysis["summary"]["timing_comparable"])
        self.assertFalse(analysis["summary"]["timing_available"])
        self.assertEqual(analysis["before"]["timing_basis"], "wall")
        self.assertEqual(analysis["after"]["timing_basis"], "cpu_summed_over_threads")
        self.assertIsNone(analysis["summary"]["time_delta_pct"])
        self.assertEqual(analysis["summary"]["regressions"], 0)
        self.assertEqual(analysis["summary"]["improvements"], 0)
        self.assertIn("not comparable", result["html"])

    def test_uncertain_repeats_and_estimated_duckdb_vs_mysql(self):
        duck_estimates = json.dumps([{
            "name": "SEQ_SCAN",
            "children": [],
            "extra_info": {"Table": "events", "Estimated Cardinality": "10"},
        }])
        mysql = json.dumps({
            "operation": "Table scan on events",
            "table_name": "events",
            "actual_last_row_ms": 12.0,
            "actual_rows": 10,
            "actual_loops": 1,
        })
        sidecar = build_compare_sidecar(duck_estimates, mysql)
        validate(sidecar, COMPARE_SCHEMA)
        self.assertEqual(sidecar["schema_version"], "compare-1.1")
        self.assertNotIn("timing_basis", sidecar["before"])
        self.assertFalse(sidecar["before"]["timing_available"])
        self.assertEqual(sidecar["after"]["timing_basis"], "wall")
        self.assertTrue(sidecar["after"]["timing_available"])
        self.assertTrue(sidecar["summary"]["timing_comparable"])
        self.assertFalse(sidecar["summary"]["timing_available"])
        self.assertEqual(sidecar["summary"]["not_comparable"], 0)
        self.assertEqual(sidecar["summary"]["unmeasured"], 1)
        self.assertEqual(sidecar["summary"]["regressions"], 0)
        self.assertEqual(sidecar["summary"]["improvements"], 0)

        # Repeated indistinguishable operators remain uncertain with no time delta.
        duck_dup = json.dumps({
            "latency": 1,
            "cpu_time": 0.01,
            "children": [
                {"operator_name": "SEQ_SCAN", "operator_timing": 0.005,
                 "operator_cardinality": 5, "extra_info": {"Table": "events"}, "children": []},
                {"operator_name": "SEQ_SCAN", "operator_timing": 0.005,
                 "operator_cardinality": 5, "extra_info": {"Table": "events"}, "children": []},
            ],
        })
        mysql_dup = json.dumps({
            "operation": "Nested loop inner join",
            "actual_last_row_ms": 20,
            "actual_rows": 5,
            "actual_loops": 1,
            "inputs": [
                {"operation": "Table scan on events", "table_name": "events",
                 "actual_last_row_ms": 10, "actual_rows": 5, "actual_loops": 1},
                {"operation": "Table scan on events", "table_name": "events",
                 "actual_last_row_ms": 10, "actual_rows": 5, "actual_loops": 1},
            ],
        })
        dup_sidecar = build_compare_sidecar(duck_dup, mysql_dup)
        validate(dup_sidecar, COMPARE_SCHEMA)
        self.assertFalse(dup_sidecar["summary"]["timing_comparable"])
        self.assertEqual(dup_sidecar["summary"]["regressions"], 0)
        self.assertEqual(dup_sidecar["summary"]["improvements"], 0)
        self.assertTrue(all(not d["measured"] and d["self_time_ms"]["change_pct"] is None
                            for d in dup_sidecar["deltas"]))

    def test_duckdb_vs_duckdb_stays_comparable(self):
        before = json.loads(DUCKDB_MARIADB)
        after = copy.deepcopy(before)
        after["query"]["cpu_time"] = before["query"]["cpu_time"] * 2.0
        for op in after["operator"]:
            if "timing" in op:
                op["timing"] = op["timing"] * 2.0
                for child in op.get("children", []):
                    if "timing" in child:
                        child["timing"] = child["timing"] * 2.0

        sidecar = build_compare_sidecar(json.dumps(before), json.dumps(after))
        validate(sidecar, COMPARE_SCHEMA)
        self.assertEqual(sidecar["before"]["timing_basis"], "cpu_summed_over_threads")
        self.assertEqual(sidecar["after"]["timing_basis"], "cpu_summed_over_threads")
        self.assertTrue(sidecar["summary"]["timing_comparable"])
        self.assertTrue(sidecar["summary"]["timing_available"])
        self.assertEqual(sidecar["summary"]["not_comparable"], 0)
        self.assertGreater(sidecar["summary"]["time_delta_ms"], 0)
        self.assertIsNotNone(sidecar["summary"]["time_delta_pct"])
        self.assertGreater(sidecar["summary"]["regressions"], 0)
        self.assertTrue(any(d["measured"] and d["classification"] == "regressed"
                            for d in sidecar["deltas"]))

        # Cross-dialect DuckDB (MariaDB 2.0 vs AliSQL 1.5) is also comparable.
        cross = build_compare_sidecar(DUCKDB_MARIADB, DUCKDB_ALISQL)
        validate(cross, COMPARE_SCHEMA)
        self.assertEqual(cross["before"]["timing_basis"], "cpu_summed_over_threads")
        self.assertEqual(cross["after"]["timing_basis"], "cpu_summed_over_threads")
        self.assertTrue(cross["summary"]["timing_comparable"])
        self.assertTrue(cross["summary"]["timing_available"])

    def test_mysql_vs_mysql_unchanged(self):
        sidecar = build_compare_sidecar(MYSQL_SCAN, MYSQL_INDEX)
        validate(sidecar, COMPARE_SCHEMA)
        self.assertEqual(sidecar["before"]["timing_basis"], "wall")
        self.assertEqual(sidecar["after"]["timing_basis"], "wall")
        self.assertTrue(sidecar["summary"]["timing_comparable"])
        self.assertTrue(sidecar["summary"]["timing_available"])
        self.assertEqual(sidecar["summary"]["not_comparable"], 0)
        self.assertIsNotNone(sidecar["summary"]["time_delta_pct"])
        self.assertGreater(
            sidecar["summary"]["improvements"] + sidecar["summary"]["regressions"] + sidecar["summary"]["unchanged"],
            0,
        )
        self.assertTrue(any(d["measured"] and d["self_time_ms"]["change_pct"] is not None
                            for d in sidecar["deltas"]))

    def test_estimate_only_duckdb_fixture_omits_timing_basis_and_stays_unmeasured(self):
        duck_est = (TEST_DIR / "fixtures/duckdb/mariadb-11.8.10/duckdb_q1.explain.json").read_text(encoding="utf-8")

        same = build_compare_sidecar(duck_est, duck_est)
        validate(same, COMPARE_SCHEMA)
        self.assertEqual(same["schema_version"], "compare-1.1")
        self.assertFalse(same["before"]["timing_available"])
        self.assertFalse(same["after"]["timing_available"])
        self.assertNotIn("timing_basis", same["before"])
        self.assertNotIn("timing_basis", same["after"])
        self.assertTrue(same["summary"]["timing_comparable"])
        self.assertFalse(same["summary"]["timing_available"])
        self.assertEqual(same["summary"]["not_comparable"], 0)
        self.assertTrue(same["deltas"])
        self.assertTrue(all(d["classification"] == "unmeasured" for d in same["deltas"]))

        for before, after, duck_side, mysql_side in (
            (duck_est, MYSQL_SCAN, "before", "after"),
            (MYSQL_SCAN, duck_est, "after", "before"),
        ):
            with self.subTest(duck_side=duck_side):
                cross = build_compare_sidecar(before, after)
                validate(cross, COMPARE_SCHEMA)
                self.assertFalse(cross[duck_side]["timing_available"])
                self.assertNotIn("timing_basis", cross[duck_side])
                self.assertTrue(cross[mysql_side]["timing_available"])
                self.assertEqual(cross[mysql_side]["timing_basis"], "wall")
                self.assertTrue(cross["summary"]["timing_comparable"])
                self.assertFalse(cross["summary"]["timing_available"])
                self.assertEqual(cross["summary"]["not_comparable"], 0)
                for delta in cross["deltas"]:
                    self.assertNotEqual(delta["classification"], "not_comparable")
                    if delta["before_node_id"] and delta["after_node_id"]:
                        self.assertEqual(delta["classification"], "unmeasured")


if __name__ == "__main__":
    unittest.main()
