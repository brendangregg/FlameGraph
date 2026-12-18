"""Tests for DuckDB query profile normalization, detection, and rendering."""
import glob
import json
import os
import sys
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
sys.path.insert(0, REPO_DIR)

from myflames.chart_data import build_chart_data
from myflames.digest import build_digest
from myflames.findings import _docs_for
from myflames.flamegraph import folded_to_svg, plan_folded
from myflames.output_bargraph import render_bargraph
from myflames.output_diagram import render_diagram
from myflames.output_html_report import render_html_report
from myflames.output_sidecar import build_sidecar, validate_sidecar
from myflames.output_tree import render_tree
from myflames.parser import (
    _suggest_indexes,
    analyze_plan,
    build_flame_entries,
    enhance_flame_titles,
    flatten_nodes,
    misestimate_marks,
    operator_family,
    parse_explain,
)
from myflames import plan_duckdb
from myflames.plan_duckdb import (
    is_duckdb_profile,
    normalize,
    profile_from_run_in_duckdb,
)
from myflames.plan_input import MAX_PLAN, _plan
from myflames.plan_matching import timing_available
from myflames.render import render_explain

DUCKDB_FIXTURES = os.path.join(TEST_DIR, "fixtures", "duckdb")
MDB_118 = os.path.join(DUCKDB_FIXTURES, "mariadb-11.8.10")
MDB_114 = os.path.join(DUCKDB_FIXTURES, "mariadb-11.4.14")
ALISQL = os.path.join(DUCKDB_FIXTURES, "alisql-8.0.44-3")


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _is_valid_svg(text):
    stripped = text.strip()
    return (
        stripped.startswith("<?xml") or stripped.startswith("<svg")
    ) and "</svg>" in stripped


class TestDuckDBFixtures(unittest.TestCase):
    def test_mariadb_2_0_dialects_q1_q2b_big(self):
        for folder in (MDB_118, MDB_114):
            for name in ("duckdb_q1.analyze.json", "duckdb_q2b.analyze.json", "duckdb_big.analyze.json"):
                path = os.path.join(folder, name)
                with self.subTest(path=path):
                    raw_text = _load(path)
                    raw_data = json.loads(raw_text)
                    self.assertTrue(is_duckdb_profile(raw_data))
                    root = parse_explain(raw_text)
                    self.assertEqual(root["engine"], "duckdb")
                    self.assertEqual(root["duckdb_dialect"], "2.0")
                    self.assertEqual(root["details"]["operation"], "DuckDB query")
                    self.assertNotIn("duckdb_sql", root)
                    self.assertNotIn("duckdb_sql", root["details"])

                    cpu_s = raw_data["query"]["cpu_time"]
                    wall_s = raw_data["query"]["total_time"]
                    self.assertAlmostEqual(root["total_time"] / 1000.0, cpu_s, delta=1e-6)
                    self.assertAlmostEqual(root["duckdb_cpu_ms"], cpu_s * 1000.0, places=6)
                    self.assertAlmostEqual(root["duckdb_wall_ms"], wall_s * 1000.0, places=6)

                    nodes = list(flatten_nodes(root))
                    ops = [n["details"]["operation"] for n in nodes]
                    self.assertFalse(any("RESULT_COLLECTOR" in op or "EXPLAIN_ANALYZE" in op for op in ops))
                    self.assertTrue(all(op.endswith(" (DuckDB)") for op in ops[1:]))
                    for n in nodes:
                        self.assertIn("duckdb_self_ms", n["details"])
                        self.assertGreaterEqual(n["self_time"], 0.0)
                        self.assertGreaterEqual(n["total_time"], n["self_time"])
                    self.assertAlmostEqual(sum(n["self_time"] for n in nodes), root["total_time"], places=6)

    def test_alisql_1_5_dialects_q1_q2b_big(self):
        for name in ("duckdb_q1.analyze.json", "duckdb_q2b.analyze.json", "duckdb_big.analyze.json"):
            path = os.path.join(ALISQL, name)
            with self.subTest(name=name):
                raw_text = _load(path)
                raw_data = json.loads(raw_text)
                self.assertTrue(is_duckdb_profile(raw_data))
                root = parse_explain(raw_text)
                self.assertEqual(root["engine"], "duckdb")
                self.assertEqual(root["duckdb_dialect"], "1.5")
                self.assertEqual(root["details"]["operation"], "DuckDB query")
                self.assertNotIn("duckdb_sql", root)

                cpu_s = raw_data["cpu_time"]
                wall_s = raw_data["latency"]
                self.assertAlmostEqual(root["total_time"] / 1000.0, cpu_s, delta=1e-6)
                self.assertAlmostEqual(root["duckdb_cpu_ms"], cpu_s * 1000.0, places=6)
                self.assertAlmostEqual(root["duckdb_wall_ms"], wall_s * 1000.0, places=6)

                nodes = list(flatten_nodes(root))
                ops = [n["details"]["operation"] for n in nodes]
                self.assertFalse(any("EXPLAIN_ANALYZE" in op or "RESULT_COLLECTOR" in op for op in ops))
                self.assertAlmostEqual(sum(n["self_time"] for n in nodes), root["total_time"], places=6)

    def test_q2b_join_order_table_names_estimates_and_scan_counters(self):
        root_20 = parse_explain(_load(os.path.join(MDB_118, "duckdb_q2b.analyze.json")))
        root_15 = parse_explain(_load(os.path.join(ALISQL, "duckdb_q2b.analyze.json")))
        for dialect, root in (("2.0", root_20), ("1.5", root_15)):
            with self.subTest(dialect=dialect):
                nodes = list(flatten_nodes(root))
                joins = [n for n in nodes if operator_family(n["details"]) == "hash_join"]
                self.assertEqual(len(joins), 1)
                join = joins[0]
                self.assertEqual(join["details"]["operation"],
                                 "Inner hash join (customer_id = customer_id) (DuckDB)")
                self.assertEqual(join["details"]["join_algorithm"], "hash")
                self.assertEqual(join["details"]["join_type"], "inner")
                self.assertEqual(join["details"]["hash_condition"], ["customer_id = customer_id"])
                self.assertEqual(join["details"]["actual_rows"], 2000000)
                self.assertEqual(join["details"]["actual_loops"], 1)
                self.assertEqual([c["details"]["table_name"] for c in join["children"]],
                                 ["events", "sales_fact"])

                scans = [n for n in nodes if operator_family(n["details"]) == "table_scan"]
                self.assertEqual([s["details"]["table_name"] for s in scans], ["events", "sales_fact"])
                self.assertEqual([s["details"]["schema_name"] for s in scans], ["duck_lab", "duck_lab"])
                self.assertEqual(scans[0]["details"]["operation"], "Table scan on events (DuckDB)")
                self.assertEqual(scans[0]["details"]["estimated_rows"], 200000.0)
                self.assertEqual(scans[0]["details"]["actual_rows"], 200000)
                self.assertEqual(scans[0]["details"]["rows_scanned"], 200000)
                if dialect == "2.0":
                    self.assertEqual(scans[0]["details"]["row_groups_scanned"], 2)
                    self.assertEqual(scans[0]["details"]["total_row_groups_to_scan"], 2)

                aggs = [n for n in nodes if operator_family(n["details"]) == "aggregate"]
                self.assertEqual(len(aggs), 1)
                self.assertEqual(aggs[0]["details"]["operation"], "Perfect hash group by (DuckDB)")

    def test_big_keeps_window_as_other(self):
        for path in (os.path.join(MDB_118, "duckdb_big.analyze.json"),
                     os.path.join(ALISQL, "duckdb_big.analyze.json")):
            root = parse_explain(_load(path))
            windows = [n for n in flatten_nodes(root) if n["details"]["operation"] == "WINDOW (DuckDB)"]
            self.assertEqual(len(windows), 1)
            self.assertEqual(operator_family(windows[0]["details"]), "other")

    def test_alisql_scan_counts_and_query_wrapper(self):
        for name in ("duckdb_q1.analyze.json", "duckdb_q2b.analyze.json"):
            with self.subTest(name=name):
                raw = json.loads(_load(os.path.join(ALISQL, name)))
                original = parse_explain(json.dumps(raw))
                scans = [n for n in flatten_nodes(original)
                         if operator_family(n["details"]) == "table_scan"]
                self.assertEqual(scans[0]["details"]["rows_scanned"], 200000)
                # QUERY is a 1.5 presentation wrapper. Its own CPU work
                # belongs to the synthetic query root after it is dropped.
                raw["children"] = [{"operator_name": "QUERY", "operator_type": "QUERY",
                                    "operator_timing": 0.001, "children": raw["children"]}]
                raw["cpu_time"] += 0.001
                wrapped = parse_explain(json.dumps(raw))
                before = list(flatten_nodes(original))
                after = list(flatten_nodes(wrapped))
                self.assertEqual(len(before), len(after))
                self.assertEqual([n["details"] for n in before[1:]],
                                 [n["details"] for n in after[1:]])
                self.assertAlmostEqual(wrapped["total_time"], raw["cpu_time"] * 1000)
                self.assertAlmostEqual(wrapped["self_time"], original["self_time"] + 1)
                self.assertAlmostEqual(sum(n["self_time"] for n in after), wrapped["total_time"])

    def test_plain_explain_arrays_estimates_only(self):
        for folder in (MDB_118, MDB_114, ALISQL):
            for name in ("duckdb_q1.explain.json", "duckdb_q2b.explain.json"):
                path = os.path.join(folder, name)
                with self.subTest(path=path):
                    raw_text = _load(path)
                    raw_data = json.loads(raw_text)
                    self.assertIsInstance(raw_data, list)
                    self.assertTrue(is_duckdb_profile(raw_data))
                    root = parse_explain(raw_text)
                    self.assertEqual(root["engine"], "duckdb")
                    self.assertTrue(root["duckdb_estimates_only"])
                    self.assertEqual(root["total_time"], 0.0)
                    for n in flatten_nodes(root):
                        d = n["details"]
                        self.assertIsNone(d["actual_last_row_ms"])
                        self.assertIsNone(d["actual_rows"])
                        self.assertFalse(d["rows_measured"])
                        self.assertNotIn("duckdb_self_ms", d)
                    scans = [n for n in flatten_nodes(root) if operator_family(n["details"]) == "table_scan"]
                    self.assertGreaterEqual(len(scans), 1)
                    self.assertEqual(scans[0]["details"]["table_name"], "events")
                    self.assertEqual(scans[0]["details"]["estimated_rows"], 200000.0)

    def test_run_in_duckdb_text_extraction_and_errors(self):
        for folder in (MDB_118, MDB_114, ALISQL):
            for stem in ("duckdb_q1.analyze", "duckdb_q2b.analyze", "duckdb_big.analyze",
                         "duckdb_q1.explain", "duckdb_q2b.explain"):
                txt_path = os.path.join(folder, stem + ".txt")
                json_path = os.path.join(folder, stem + ".json")
                with self.subTest(path=txt_path):
                    extracted = profile_from_run_in_duckdb(_load(txt_path))
                    self.assertEqual(json.loads(extracted), json.loads(_load(json_path)))
                    root = parse_explain(extracted)
                    self.assertEqual(root["engine"], "duckdb")

        set_schema_txt = os.path.join(MDB_118, "duckdb_q1.set_schema.txt")
        extracted = profile_from_run_in_duckdb(_load(set_schema_txt))
        self.assertTrue(parse_explain(extracted)["duckdb_estimates_only"])

        for folder in (MDB_118, MDB_114, ALISQL):
            for err_name in ("duckdb_q2.analyze.txt", "duckdb_q2.explain.txt"):
                err_path = os.path.join(folder, err_name)
                with self.subTest(path=err_path):
                    with self.assertRaises(ValueError) as caught:
                        profile_from_run_in_duckdb(_load(err_path))
                    self.assertIn("Catalog Error: Table with name customers does not exist!",
                                  str(caught.exception))
                    self.assertLessEqual(len(str(caught.exception)), 300)

        long_err = "Catalog Error: " + ("x" * 500) + "\nLINE 1: foo"
        with self.assertRaises(ValueError) as caught:
            profile_from_run_in_duckdb(long_err)
        self.assertLessEqual(len(str(caught.exception)), 300)
        self.assertTrue(str(caught.exception).startswith("Catalog Error: "))


class TestOperatorFamiliesAndNoCrossMatch(unittest.TestCase):
    def test_every_non_duckdb_json_has_no_false_match(self):
        fixtures = [path for path in glob.glob(os.path.join(TEST_DIR, "**", "*.json"), recursive=True)
                    if not (path.startswith(DUCKDB_FIXTURES + os.sep) and
                            os.path.basename(path).startswith("duckdb_"))]
        self.assertGreaterEqual(len(fixtures), 584)
        for path in sorted(fixtures):
            with self.subTest(path=os.path.relpath(path, TEST_DIR)):
                self.assertFalse(is_duckdb_profile(json.loads(_load(path))))

    def test_detection_requires_dialect_markers(self):
        for data in ({"operator": [{"name": "foo"}]},
                     [{"name": "foo", "children": []}],
                     [{"name": "foo", "extra_info": None}],
                     [{"name": "foo", "extra_info": {}}, {"name": "bar"}]):
            with self.subTest(data=data):
                self.assertFalse(is_duckdb_profile(data))
                with self.assertRaises(ValueError):
                    parse_explain(json.dumps(data))
        for phase in ("query", "system", "optimizer", "planner", "physical_planner", "parser", "io"):
            self.assertTrue(is_duckdb_profile({phase: {}, "operator": [{"name": "foo"}]}))
        for key, value in (("timing", 0), ("intermediate_rows", 0), ("extra_info", {}), ("type", "FILTER")):
            for nested in (False, True):
                op = {"name": "FILTER", key: value}
                if nested:
                    op = {"name": "PROJECTION", "children": [op]}
                self.assertTrue(is_duckdb_profile({"operator": [op]}))
        self.assertTrue(is_duckdb_profile([{"name": "SEQ_SCAN", "extra_info": {}}]))

    def test_all_operator_families_mapped(self):
        plan = [
            {
                "name": "STREAMING_LIMIT",
                "extra_info": {"Estimated Cardinality": "10"},
                "children": [
                    {
                        "name": "ORDER_BY",
                        "extra_info": {"Order By": "id DESC", "Estimated Cardinality": "50"},
                        "children": [
                            {
                                "name": "TOP_N",
                                "extra_info": {"Top": "5", "Estimated Cardinality": "5"},
                                "children": [
                                    {
                                        "name": "HASH_GROUP_BY",
                                        "extra_info": {"Estimated Cardinality": "50"},
                                        "children": [
                                            {
                                                "name": "UNGROUPED_AGGREGATE",
                                                "extra_info": {},
                                                "children": [
                                                    {
                                                        "name": "SIMPLE_AGGREGATE",
                                                        "extra_info": {},
                                                        "children": [
                                                            {
                                                                "name": "FILTER",
                                                                "extra_info": {"Filters": "v > 10"},
                                                                "children": [
                                                                    {
                                                                        "name": "NESTED_LOOP_JOIN",
                                                                        "extra_info": {"Join Type": "LEFT", "Conditions": "a.id < b.id"},
                                                                        "children": [
                                                                            {
                                                                                "name": "PIECEWISE_MERGE_JOIN",
                                                                                "extra_info": {"Join Type": "INNER"},
                                                                                "children": [
                                                                                    {"name": "SEQ_SCAN", "extra_info": {"Table": "__duckdb.db.t1"}, "children": []},
                                                                                    {"name": "SEQ_SCAN", "extra_info": {"Table": "duckdb.db.t2"}, "children": []},
                                                                                ],
                                                                            },
                                                                            {
                                                                                "name": "BLOCKWISE_NL_JOIN",
                                                                                "extra_info": {"Join Type": "INNER"},
                                                                                "children": [
                                                                                    {"name": "SEQ_SCAN", "extra_info": {"Table": "db.t3"}, "children": []},
                                                                                    {
                                                                                        "name": "CROSS_PRODUCT",
                                                                                        "extra_info": {},
                                                                                        "children": [
                                                                                            {"name": "SEQ_SCAN", "extra_info": {"Table": "t4"}, "children": []},
                                                                                            {"name": "LIMIT", "extra_info": {}, "children": []},
                                                                                        ],
                                                                                    },
                                                                                ],
                                                                            },
                                                                        ],
                                                                    }
                                                                ],
                                                            }
                                                        ],
                                                    }
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
        root = parse_explain(json.dumps(plan))
        by_op = {n["details"]["operation"]: n["details"] for n in flatten_nodes(root)}
        self.assertEqual(operator_family(by_op["Streaming limit (DuckDB)"]), "limit")
        self.assertEqual(operator_family(by_op["Limit (DuckDB)"]), "limit")
        self.assertEqual(operator_family(by_op["Order by: id DESC (DuckDB)"]), "sort")
        self.assertEqual(operator_family(by_op["Top 5 (DuckDB)"]), "sort")
        self.assertEqual(operator_family(by_op["Hash group by (DuckDB)"]), "aggregate")
        self.assertEqual(operator_family(by_op["Ungrouped aggregate (DuckDB)"]), "aggregate")
        self.assertEqual(operator_family(by_op["Simple aggregate (DuckDB)"]), "aggregate")
        self.assertEqual(operator_family(by_op["Filter: v > 10 (DuckDB)"]), "filter")
        self.assertEqual(by_op["Filter: v > 10 (DuckDB)"]["condition"], "v > 10")
        self.assertEqual(operator_family(by_op["Nested loop left join (a.id < b.id) (DuckDB)"]), "nested_loop_join")
        self.assertEqual(operator_family(by_op["Inner piecewise merge join (DuckDB)"]), "nested_loop_join")
        self.assertEqual(operator_family(by_op["Inner blockwise nested loop join (DuckDB)"]), "nested_loop_join")
        self.assertEqual(operator_family(by_op["Cross join (DuckDB)"]), "nested_loop_join")
        self.assertEqual(by_op["Cross join (DuckDB)"]["join_type"], "cross")
        self.assertEqual((by_op["Table scan on t1 (DuckDB)"]["schema_name"], by_op["Table scan on t1 (DuckDB)"]["table_name"]), ("db", "t1"))
        self.assertEqual((by_op["Table scan on t2 (DuckDB)"]["schema_name"], by_op["Table scan on t2 (DuckDB)"]["table_name"]), ("db", "t2"))
        self.assertEqual((by_op["Table scan on t3 (DuckDB)"]["schema_name"], by_op["Table scan on t3 (DuckDB)"]["table_name"]), ("db", "t3"))
        self.assertEqual((by_op["Table scan on t4 (DuckDB)"]["schema_name"], by_op["Table scan on t4 (DuckDB)"]["table_name"]), ("", "t4"))

    def test_existing_mysql_and_mariadb_fixtures_never_detected_as_duckdb(self):
        fixtures = sorted(
            glob.glob(os.path.join(TEST_DIR, "*.json"))
            + glob.glob(os.path.join(TEST_DIR, "fixtures", "*.json"))
            + glob.glob(os.path.join(MDB_118, "q*.json"))
            + glob.glob(os.path.join(MDB_114, "q*.json"))
            + glob.glob(os.path.join(ALISQL, "q*.json"))
        )
        self.assertGreater(len(fixtures), 200)
        for path in fixtures:
            with self.subTest(fixture=os.path.basename(path)):
                text = _load(path)
                data = json.loads(text)
                self.assertFalse(is_duckdb_profile(data))
                root = parse_explain(text)
                self.assertIn(root["engine"], ("mysql", "mariadb"))

    def test_plain_explain_array_with_mysql_keys_is_rejected(self):
        for bad in (
            [{"name": "X", "children": [], "query_block": {}}],
            [{"name": "X", "children": [], "operation": "Table scan on t"}],
            [{"name": "X", "children": [{"name": "Y", "children": [], "access_type": "ALL"}]}],
        ):
            self.assertFalse(is_duckdb_profile(bad))
            with self.assertRaises(ValueError):
                parse_explain(json.dumps(bad))


class TestHostileInputsAndBounds(unittest.TestCase):
    def test_profiles_without_operator_timings_are_estimates_only(self):
        for folder, time_field, ops_key in ((MDB_118, "timing", "operator"),
                                            (ALISQL, "operator_timing", "children")):
            for use_null in (False, True):
                with self.subTest(folder=folder, use_null=use_null):
                    data = json.loads(_load(os.path.join(folder, "duckdb_q1.analyze.json")))
                    original = parse_explain(json.dumps(data))
                    (data["query"] if ops_key == "operator" else data).pop("cpu_time")
                    stack = list(data[ops_key])
                    while stack:
                        node = stack.pop()
                        node.pop(time_field)
                        node.pop("cpu_time", None)
                        if use_null:
                            node[time_field] = None
                        stack.extend(node.get("children", []))
                    raw_root = normalize(data)
                    self.assertNotIn("actual_last_row_ms", raw_root)
                    root = parse_explain(json.dumps(data))
                    self.assertTrue(root["duckdb_estimates_only"])
                    before, after = list(flatten_nodes(original)), list(flatten_nodes(root))
                    self.assertEqual(len(before), len(after))
                    self.assertEqual([n["details"]["estimated_rows"] for n in before],
                                     [n["details"]["estimated_rows"] for n in after])
                    for node in after:
                        self.assertFalse(timing_available(node))
                        self.assertIsNone(node["details"]["actual_last_row_ms"])
                        self.assertNotIn("duckdb_self_ms", node["details"])

    def test_partial_timings_are_rejected(self):
        for folder, time_field, ops_key in ((MDB_118, "timing", "operator"),
                                            (ALISQL, "operator_timing", "children")):
            for use_null in (False, True):
                with self.subTest(folder=folder, use_null=use_null):
                    data = json.loads(_load(os.path.join(folder, "duckdb_q2b.analyze.json")))
                    node = data[ops_key][0]
                    while node.get("children"):
                        node = node["children"][0]
                    node.pop(time_field)
                    if use_null:
                        node[time_field] = None
                    with self.assertRaisesRegex(ValueError, "^DuckDB profile has timing for some operators but not others$"):
                        parse_explain(json.dumps(data))

    def test_query_cpu_alone_does_not_invent_operator_measurements(self):
        for data in (
            {"query": {"cpu_time": 0.01}, "operator": [{"name": "SEQ_SCAN", "extra_info": {}}]},
            {"cpu_time": 0.01, "children": [{"operator_name": "SEQ_SCAN", "extra_info": {}}]},
        ):
            root = parse_explain(json.dumps(data))
            self.assertTrue(timing_available(root))
            self.assertAlmostEqual(root["total_time"], 10)
            self.assertFalse(timing_available(root["children"][0]))

    def test_zero_timings_are_measurements(self):
        for data in (
            {"operator": [{"name": "SEQ_SCAN", "timing": 0}]},
            {"latency": 0, "children": [{"operator_name": "SEQ_SCAN", "operator_timing": 0}]},
        ):
            root = parse_explain(json.dumps(data))
            self.assertTrue(all(timing_available(n) for n in flatten_nodes(root)))

    def test_text_extraction_skips_earlier_non_json_matches(self):
        for filename, key in (("duckdb_q1.analyze.json", "analyzed_plan"),
                              ("duckdb_q1.explain.json", "physical_plan")):
            plan = _load(os.path.join(MDB_118, filename))
            for prefix in ("physical_plan\t┌───────┐\n│ table │\n",
                           "run_in_duckdb('SELECT\nanalyzed_plan AS x\nFROM t')\n",
                           "physical_plan\t\nnot JSON {also not a plan}\n"):
                text = prefix + "explain_key\texplain_value\n" + key + "\t" + plan
                self.assertEqual(json.loads(profile_from_run_in_duckdb(text)), json.loads(plan))

    def test_text_extraction_enforces_byte_limit_before_scanning(self):
        for text in (" " * (MAX_PLAN + 1), "é" * (MAX_PLAN // 2 + 1)):
            with mock.patch.object(plan_duckdb, "_PLAN_KEY_RE") as pattern:
                with mock.patch.object(plan_duckdb, "_first_error_line") as error:
                    with self.assertRaisesRegex(ValueError, "plan size limit"):
                        profile_from_run_in_duckdb(text)
                    pattern.finditer.assert_not_called()
                    error.assert_not_called()
        plan = _load(os.path.join(MDB_118, "duckdb_q1.analyze.json"))
        text = "analyzed_plan\t" + plan
        text += " " * (MAX_PLAN - len(text.encode("utf-8")))
        self.assertEqual(json.loads(profile_from_run_in_duckdb(text)), json.loads(plan))

    def test_error_search_is_bounded_to_first_64_lines(self):
        for newline in ("\n", "\r\n", "\r"):
            prefix = "RESULT" + newline + ("header" + newline) * 62
            self.assertEqual(plan_duckdb._first_error_line(prefix + "Catalog Error: at limit"),
                             "Catalog Error: at limit")
            self.assertEqual(plan_duckdb._first_error_line(prefix + newline + "Catalog Error: too late"),
                             "No DuckDB plan found: header")

    def test_deep_nesting_raises_value_error(self):
        node = {"name": "SEQ_SCAN", "children": []}
        for _ in range(85):
            node = {"name": "PROJECTION", "children": [node]}
        text = json.dumps([node])
        with self.assertRaisesRegex(ValueError, "maximum 80 levels"):
            parse_explain(text)
        with self.assertRaisesRegex(ValueError, "maximum 80 levels"):
            normalize(json.loads(text))
        with self.assertRaisesRegex(ValueError, "maximum 80 levels"):
            _plan({"plan": text})

    def test_nan_inf_huge_and_negative_numbers_raise_value_error(self):
        base = {
            "query": {"cpu_time": 0.01, "total_time": 0.01},
            "operator": [{"name": "SEQ_SCAN", "type": "TABLE_SCAN", "timing": 0.01,
                          "intermediate_rows": 10, "extra_info": {"Table": "__duckdb.db.t"}, "children": []}],
        }
        cases = [
            ("timing", float("nan")),
            ("timing", float("inf")),
            ("timing", 1e13),
            ("timing", -1.0),
            ("timing", "fast"),
            ("timing", True),
            ("intermediate_rows", 2 ** 65),
            ("intermediate_rows", -1),
            ("intermediate_rows", "10"),
            ("rows_scanned", 2 ** 65),
            ("rows_scanned", True),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                variant = json.loads(json.dumps(base, allow_nan=True)) if not isinstance(value, float) or value == value else json.loads(json.dumps(base))
                variant["operator"][0][key] = value
                with self.assertRaises(ValueError):
                    normalize(variant)
                if not isinstance(value, float) or (value != float("nan") and abs(value) != float("inf")):
                    with self.assertRaises(ValueError):
                        parse_explain(json.dumps(variant))

        for bad_root in (
            {"query": {"cpu_time": 1e13}, "operator": base["operator"]},
            {"query": "not-a-dict", "operator": base["operator"]},
            {"cpu_time": -0.5, "children": [{"operator_name": "SEQ_SCAN", "operator_timing": 0.1, "children": []}]},
            {"cpu_time": 1e13, "children": [{"operator_name": "SEQ_SCAN", "operator_timing": 0.1, "children": []}]},
        ):
            with self.subTest(bad_root=bad_root):
                with self.assertRaises(ValueError):
                    parse_explain(json.dumps(bad_root))

    def test_non_dict_children_and_wrong_types_raise_value_error(self):
        bad_payloads = [
            {"operator": [{"name": "PROJECTION", "children": ["not-a-dict"]}]},
            {"operator": [{"name": "PROJECTION", "children": "not-a-list"}]},
            {"operator": [{"name": 123, "children": []}]},
            {"operator": [{"name": "SEQ_SCAN", "extra_info": "not-a-dict", "children": []}]},
            {"operator": [{"name": "SEQ_SCAN", "extra_info": {"Table": 123}, "children": []}]},
            {"operator": [{"name": "FILTER", "extra_info": {"Filters": {"a": 1}}, "children": []}]},
            {"operator": [{"name": "HASH_JOIN", "extra_info": {"Conditions": [123]}, "children": []}]},
            {"operator": [{"name": "SEQ_SCAN", "extra_info": {"Estimated Cardinality": True}, "children": []}]},
            {"operator": [{"name": "RESULT_COLLECTOR", "children": []}]},
            {"cpu_time": 0.1, "children": [{"operator_name": "SEQ_SCAN", "children": [123]}]},
            [{"name": "SEQ_SCAN", "children": "not-a-list"}],
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    parse_explain(json.dumps(payload))

    def test_huge_100kb_extra_info_strings_and_lists_are_bounded(self):
        huge = "x" * 102400
        many_conds = ["c%d = c%d" % (i, i) for i in range(100)]
        plan = [
            {
                "name": "FILTER",
                "extra_info": {"Filters": huge},
                "children": [
                    {
                        "name": "HASH_JOIN",
                        "extra_info": {"Join Type": "INNER", "Conditions": many_conds},
                        "children": [
                            {"name": "SEQ_SCAN", "extra_info": {"Table": "__duckdb.db." + huge}, "children": []},
                            {"name": huge, "extra_info": {}, "children": []},
                        ],
                    }
                ],
            }
        ]
        root = parse_explain(json.dumps(plan))
        nodes = list(flatten_nodes(root))
        for n in nodes:
            d = n["details"]
            self.assertLess(len(d["operation"]), 600)
            self.assertLess(len(d["condition"]), 600)
            self.assertLess(len(d["table_name"]), 600)
            self.assertLessEqual(len(d["hash_condition"]), 16)
        self.assertTrue(nodes[1]["details"]["condition"].endswith("\u2026"))
        self.assertTrue(nodes[3]["details"]["table_name"].endswith("\u2026"))

    def test_plan_input_accepts_duckdb_and_names_duckdb_on_errors(self):
        for path in (
            os.path.join(MDB_118, "duckdb_q2b.analyze.json"),
            os.path.join(ALISQL, "duckdb_q1.analyze.json"),
            os.path.join(MDB_118, "duckdb_q1.explain.json"),
        ):
            with self.subTest(path=path):
                text, root, query, engine = _plan({"plan": _load(path)})
                self.assertEqual(engine, "duckdb")
                self.assertEqual(root["engine"], "duckdb")
                self.assertEqual(query, "")
                self.assertTrue(text)

        with self.assertRaisesRegex(ValueError, "DuckDB"):
            _plan({"plan": '{"foo": 1}'})
        with self.assertRaisesRegex(ValueError, "DuckDB"):
            _plan({"plan": "[1, 2]"})


class TestDuckDBAnalysisAndRenderers(unittest.TestCase):
    def test_no_index_suggestions_or_full_scan_or_filesort_warnings(self):
        plan = {
            "query": {"cpu_time": 0.02, "total_time": 0.015},
            "operator": [
                {
                    "name": "ORDER_BY",
                    "type": "ORDER_BY",
                    "timing": 0.005,
                    "intermediate_rows": 50000,
                    "extra_info": {"Order By": "value DESC"},
                    "children": [
                        {
                            "name": "HASH_JOIN",
                            "type": "HASH_JOIN",
                            "timing": 0.01,
                            "intermediate_rows": 50000,
                            "extra_info": {"Join Type": "INNER", "Conditions": "CAST(e.id AS VARCHAR) = CAST(s.id AS VARCHAR)"},
                            "children": [
                                {
                                    "name": "FILTER",
                                    "type": "FILTER",
                                    "timing": 0.002,
                                    "intermediate_rows": 50000,
                                    "extra_info": {"Filters": "kind = 'a'", "Estimated Cardinality": "50000"},
                                    "children": [
                                        {
                                            "name": "SEQ_SCAN",
                                            "type": "TABLE_SCAN",
                                            "timing": 0.002,
                                            "intermediate_rows": 200000,
                                            "rows_scanned": 200000,
                                            "extra_info": {"Table": "__duckdb.duck_lab.events", "Estimated Cardinality": "200000"},
                                            "children": [],
                                        }
                                    ],
                                },
                                {
                                    "name": "SEQ_SCAN",
                                    "type": "TABLE_SCAN",
                                    "timing": 0.001,
                                    "intermediate_rows": 50000,
                                    "rows_scanned": 50000,
                                    "extra_info": {"Table": "__duckdb.duck_lab.sales_fact", "Estimated Cardinality": "50000"},
                                    "children": [],
                                },
                            ],
                        }
                    ],
                }
            ],
        }
        root = parse_explain(json.dumps(plan))
        self.assertEqual(_suggest_indexes(root), [])
        analysis = analyze_plan(root)
        for key in ("full_scans", "filesorts", "hash_joins", "temp_tables",
                    "range_scans", "bnl_nodes", "nonsargable_joins",
                    "optimizer_switches", "optimizer_features",
                    "index_suggestions", "warnings", "suggestions"):
            self.assertEqual(analysis[key], [], key)
        for n in flatten_nodes(root):
            self.assertNotIn("complexity", n["details"])

    def test_misestimate_marks_still_work_without_mysql_advice(self):
        plan = {
            "query": {"cpu_time": 0.01, "total_time": 0.01},
            "operator": [
                {
                    "name": "SEQ_SCAN",
                    "type": "TABLE_SCAN",
                    "timing": 0.01,
                    "intermediate_rows": 20000,
                    "extra_info": {"Table": "__duckdb.duck_lab.events", "Estimated Cardinality": "100"},
                    "children": [],
                }
            ],
        }
        root = parse_explain(json.dumps(plan))
        marks = misestimate_marks(root)
        self.assertEqual(len(marks), 1)
        scan = root["children"][0]
        self.assertEqual(scan["details"]["misestimate"]["direction"], "under")
        self.assertEqual(scan["details"]["misestimate"]["table"], "duck_lab.events")
        analysis = analyze_plan(root)
        self.assertEqual(len(analysis["misestimates"]), 1)
        self.assertEqual(len(analysis["warnings"]), 1)
        self.assertEqual(analysis["suggestions"], [])

        # Below LIMIT, overestimate is suppressed while underestimate stays flagged.
        over_under_limit = {
            "query": {"cpu_time": 0.01, "total_time": 0.01},
            "operator": [
                {
                    "name": "STREAMING_LIMIT",
                    "type": "STREAMING_LIMIT",
                    "timing": 0.001,
                    "intermediate_rows": 10,
                    "children": [
                        {
                            "name": "SEQ_SCAN",
                            "type": "TABLE_SCAN",
                            "timing": 0.009,
                            "intermediate_rows": 10,
                            "extra_info": {"Table": "__duckdb.duck_lab.events", "Estimated Cardinality": "50000"},
                            "children": [],
                        }
                    ],
                }
            ],
        }
        self.assertEqual(misestimate_marks(parse_explain(json.dumps(over_under_limit))), set())

    def test_renderers_and_consumers_on_duckdb_roots(self):
        for path in (
            os.path.join(MDB_118, "duckdb_q1.analyze.json"),
            os.path.join(MDB_118, "duckdb_q2b.analyze.json"),
            os.path.join(MDB_118, "duckdb_big.analyze.json"),
            os.path.join(ALISQL, "duckdb_q2b.analyze.json"),
        ):
            with self.subTest(path=path):
                raw_text = _load(path)
                root = parse_explain(raw_text)

                entries = list(build_flame_entries(root, node_identity=True))
                folded_text, flame_unit = plan_folded(entries, root["total_time"], keep_root=True)
                flame_svg = folded_to_svg(
                    folded_text,
                    title="DuckDB Test",
                    countname=flame_unit,
                    frame_labels={"operator:" + n["node_id"]: n["folded_label"] for n in flatten_nodes(root)},
                    frame_ids={"operator:" + n["node_id"]: n["node_id"] for n in flatten_nodes(root)},
                    marks=misestimate_marks(root),
                )
                flame_svg = enhance_flame_titles(flame_svg, root)
                self.assertTrue(_is_valid_svg(flame_svg))
                ET.fromstring(flame_svg.encode("utf-8"))

                bar_svg = render_bargraph(root)
                tree_svg = render_tree(root)
                diag_svg = render_diagram(root)
                for svg in (bar_svg, tree_svg, diag_svg):
                    self.assertTrue(_is_valid_svg(svg))
                    self.assertIn("DuckDB", svg)
                    self.assertNotIn("MySQL Query", svg)
                    ET.fromstring(svg.encode("utf-8"))

                for view in ("flamegraph", "bargraph", "tree", "diagram", "workbench"):
                    svg = render_explain(raw_text, view)
                    self.assertTrue(_is_valid_svg(svg))
                    self.assertNotIn("MySQL Query Plan", svg)

                analysis = analyze_plan(root)
                sidecar = build_sidecar(root, analysis, engine="duckdb")
                validate_sidecar(sidecar)
                self.assertEqual(sidecar["source"]["engine"], "duckdb")
                self.assertEqual(sidecar.get("teach_hooks"), None)
                self.assertIn("engine duckdb |", build_digest(sidecar))
                self.assertIsNone(_docs_for({"category": "misestimate"}, sidecar))

                chart = build_chart_data(root)
                self.assertEqual(chart["engine"], "duckdb")
                self.assertTrue(chart["timing_available"])

                html = render_html_report(raw_text, view_type="flamegraph")
                self.assertIn("<!DOCTYPE html>", html)
                self.assertIn("DuckDB", html)
                self.assertNotIn("Duckdb", html)
                self.assertNotIn("MySQL Query Plan", html)


class TestDuckDbErrorProfile(unittest.TestCase):
    """DuckDB 2.0.1 writes {"result": "error"} for a plain COUNT(*) (recorded fixture)."""

    def test_run_in_duckdb_error_profile_is_explained(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "duckdb",
                            "mariadb-11.8.10", "duckdb_count_star.analyze.txt")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        with self.assertRaises(ValueError) as caught:
            plan_duckdb.profile_from_run_in_duckdb(text)
        self.assertEqual(str(caught.exception), plan_duckdb.ERROR_PROFILE_TEXT)

    def test_parse_explain_explains_error_profile(self):
        with self.assertRaises(ValueError) as caught:
            parse_explain('{"result": "error"}')
        self.assertIn("COUNT(*)", str(caught.exception))
        for other in ('{"result": "ok"}', '{"result": "error", "operator": []}'):
            with self.assertRaises(ValueError) as caught:
                parse_explain(other)
            self.assertNotIn("COUNT(*)", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
