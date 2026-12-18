"""
Unit tests for :mod:`myflames.advisor`.

Each rule is exercised with a minimal synthetic context (no real plan
needed) so failures point at the specific rule that regressed.  The ``advise``
entry point is also tested end-to-end.
"""
import os
import sys
import unittest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(TEST_DIR))

from myflames.advisor import (
    advise,
    _to_int,
    _human_bytes,
    _rule_buffer_pool_vs_data_size,
    _rule_sort_buffer_vs_filesort,
    _rule_join_buffer_vs_hash_or_bnl,
    _rule_tmp_table_size_vs_materialize,
    _rule_optimizer_switch_disables,
    _rule_missing_indexes,
    _rule_engine_innodb,
    _rule_flush_log_durability,
    _rule_redundant_indexes,
    _rule_stale_statistics,
    _is_duckdb_table,
    DUCKDB_INDEX_SENTENCE,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class TestHelpers(unittest.TestCase):

    def test_to_int_basic(self):
        self.assertEqual(_to_int("42"), 42)
        self.assertEqual(_to_int(42), 42)
        self.assertEqual(_to_int("  1048576\n"), 1048576)

    def test_to_int_empty(self):
        self.assertEqual(_to_int(""), 0)
        self.assertEqual(_to_int(None), 0)
        self.assertEqual(_to_int("NULL"), 0)

    def test_to_int_with_default(self):
        self.assertEqual(_to_int("bad", default=99), 99)

    def test_to_int_float_string(self):
        self.assertEqual(_to_int("3.14"), 3)

    def test_human_bytes(self):
        self.assertEqual(_human_bytes(512), "512 B")
        self.assertIn("KB", _human_bytes(2048))
        self.assertIn("MB", _human_bytes(2 * 1024 * 1024))
        self.assertIn("GB", _human_bytes(2 * 1024 ** 3))


# ---------------------------------------------------------------------------
# Buffer pool rule
# ---------------------------------------------------------------------------

class TestBufferPoolRule(unittest.TestCase):

    def test_fires_when_much_smaller(self):
        variables = {"innodb_buffer_pool_size": str(128 * 1024 * 1024)}  # 128MB
        stats = {"t1": {"data_length": 2 * 1024 ** 3, "index_length": 0}}  # 2GB
        w, s = _rule_buffer_pool_vs_data_size({}, {}, stats, variables)
        self.assertIsNotNone(w)
        self.assertIn("innodb_buffer_pool_size", w)
        self.assertIn("working set", w)
        self.assertIn("innodb_buffer_pool_size", s)

    def test_silent_when_fits(self):
        variables = {"innodb_buffer_pool_size": str(4 * 1024 ** 3)}
        stats = {"t1": {"data_length": 100 * 1024 * 1024, "index_length": 0}}
        self.assertEqual(
            _rule_buffer_pool_vs_data_size({}, {}, stats, variables),
            (None, None),
        )

    def test_silent_when_no_variables(self):
        self.assertEqual(
            _rule_buffer_pool_vs_data_size({}, {}, {"t": {}}, None),
            (None, None),
        )

    def test_silent_when_no_stats(self):
        self.assertEqual(
            _rule_buffer_pool_vs_data_size({}, {}, None, {"innodb_buffer_pool_size": "1"}),
            (None, None),
        )


# ---------------------------------------------------------------------------
# Sort buffer rule
# ---------------------------------------------------------------------------

class TestSortBufferRule(unittest.TestCase):

    def test_fires_on_small_buffer_with_filesort(self):
        analysis = {"filesorts": [{"rows": 1000, "short_label": "Sort"}]}
        variables = {"sort_buffer_size": "262144"}  # default
        w, s = _rule_sort_buffer_vs_filesort(analysis, None, None, variables)
        self.assertIsNotNone(w)
        self.assertIn("sort_buffer_size", w)
        self.assertIn("spill", w.lower())

    def test_silent_without_filesort(self):
        analysis = {"filesorts": []}
        variables = {"sort_buffer_size": "262144"}
        self.assertEqual(
            _rule_sort_buffer_vs_filesort(analysis, None, None, variables),
            (None, None),
        )

    def test_silent_with_large_buffer(self):
        analysis = {"filesorts": [{"rows": 1000, "short_label": "Sort"}]}
        variables = {"sort_buffer_size": str(8 * 1024 * 1024)}
        self.assertEqual(
            _rule_sort_buffer_vs_filesort(analysis, None, None, variables),
            (None, None),
        )


# ---------------------------------------------------------------------------
# Join buffer rule
# ---------------------------------------------------------------------------

class TestJoinBufferRule(unittest.TestCase):

    def test_fires_on_hash_join(self):
        analysis = {"hash_joins": [{"rows": 9999}]}
        variables = {"join_buffer_size": "262144"}
        w, s = _rule_join_buffer_vs_hash_or_bnl(analysis, None, None, variables)
        self.assertIsNotNone(w)
        self.assertIn("Hash join", w)

    def test_fires_on_bnl(self):
        analysis = {"bnl_nodes": [{"short_label": "Table scan"}]}
        variables = {"join_buffer_size": "262144"}
        w, _ = _rule_join_buffer_vs_hash_or_bnl(analysis, None, None, variables)
        self.assertIsNotNone(w)
        self.assertIn("Block Nested-Loop", w)

    def test_silent_without_join(self):
        analysis = {"hash_joins": [], "bnl_nodes": []}
        variables = {"join_buffer_size": "262144"}
        self.assertEqual(
            _rule_join_buffer_vs_hash_or_bnl(analysis, None, None, variables),
            (None, None),
        )


# ---------------------------------------------------------------------------
# Tmp table rule
# ---------------------------------------------------------------------------

class TestTmpTableRule(unittest.TestCase):

    def test_fires_when_both_small(self):
        analysis = {"temp_tables": [{"rows": 10000, "short_label": "Materialize"}]}
        variables = {"tmp_table_size": "16777216", "max_heap_table_size": "16777216",
                     "internal_tmp_mem_storage_engine": "MEMORY"}
        w, s = _rule_tmp_table_size_vs_materialize(analysis, None, None, variables)
        self.assertIsNotNone(w)
        self.assertIn("tmp_table_size", w)
        self.assertIn("same value", s)  # key nuance: both must be raised

    def test_silent_without_materialize(self):
        variables = {"tmp_table_size": "16777216", "max_heap_table_size": "16777216"}
        self.assertEqual(
            _rule_tmp_table_size_vs_materialize({"temp_tables": []}, None, None, variables),
            (None, None),
        )


# ---------------------------------------------------------------------------
# optimizer_switch rule
# ---------------------------------------------------------------------------

class TestOptimizerSwitchRule(unittest.TestCase):

    # ---- BNL / hash_join (M1) --------------------------------------------
    # MySQL 8.0.20+: hash_join switch is a no-op (defined in sql/sql_const.h
    # but never checked by planner/executor). BNL is rewritten to hash join
    # at execution time. Setting block_nested_loop=off disables BOTH the
    # planner's BNL path and the rewrite — never recommend it.

    def test_mysql_bnl_label_misleading_fires_on_plain_bnl(self):
        """MySQL plan (no join_cache_hashed key) with BNL: tell the user
        the label is misleading and do NOT recommend optimizer_switch."""
        analysis = {"bnl_nodes": [{"short_label": "x"}]}
        # A real MySQL optimizer_switch string — note NO join_cache_hashed.
        variables = {"optimizer_switch": "hash_join=on,block_nested_loop=on,mrr=on"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        rule_ids = [r[0] for r in results]
        self.assertIn("MYSQL_BNL_LABEL_MISLEADING", rule_ids)
        # The suggestion may MENTION those knobs (to explain why touching
        # them is wrong), but must not actually issue a SET for them.
        for rid, _, _, sug in results:
            if rid == "MYSQL_BNL_LABEL_MISLEADING":
                self.assertNotIn("SET SESSION optimizer_switch", sug)
                self.assertNotIn("SET GLOBAL optimizer_switch", sug)

    def test_mariadb_join_cache_hashed_off_with_bnl_fires(self):
        """MariaDB plan with BNL + join_cache_hashed=off: flip the hashed
        cache on. join_cache_hashed is the MariaDB-only key we detect on."""
        analysis = {"bnl_nodes": [{"short_label": "x"}]}
        variables = {"optimizer_switch":
                     "mrr=on,join_cache_hashed=off,join_cache_bka=off"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        rule_ids = [r[0] for r in results]
        self.assertIn("MARIADB_JOIN_CACHE_HASHED_OFF_WITH_BNL", rule_ids)
        # And MUST NOT fire the MySQL-flavored rule on a MariaDB plan.
        self.assertNotIn("MYSQL_BNL_LABEL_MISLEADING", rule_ids)

    def test_silent_without_bnl(self):
        """No BNL in the plan → no BNL-related rule fires, regardless of
        optimizer_switch contents."""
        analysis = {"bnl_nodes": []}
        variables = {"optimizer_switch": "hash_join=on,block_nested_loop=on"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        rule_ids = [r[0] for r in results]
        self.assertNotIn("MYSQL_BNL_LABEL_MISLEADING", rule_ids)
        self.assertNotIn("MARIADB_JOIN_CACHE_HASHED_OFF_WITH_BNL", rule_ids)

    # ---- MRR (M2) --------------------------------------------------------

    def test_mrr_off_with_range_scan_fires(self):
        """MRR rule fires only when a secondary-index range scan is present."""
        analysis = {"range_scans": [{"table": "t1", "key": "idx_ts"}]}
        variables = {"optimizer_switch": "mrr=off,mrr_cost_based=off"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        rule_ids = [r[0] for r in results]
        self.assertIn("MRR_OFF_WITH_RANGE_SCAN", rule_ids)
        # With mrr=off, mrr_cost_based has no effect — mrr=on is the only switch
        # that re-enables MRR, so the suggestion must recommend mrr=on (and not
        # the old no-op mrr_cost_based=on wording).
        for rid, _, _, sug in results:
            if rid == "MRR_OFF_WITH_RANGE_SCAN":
                self.assertIn("mrr=on", sug)
                self.assertNotIn("mrr_cost_based=on", sug)

    def test_mrr_silent_on_filesort_only_plan(self):
        """Counter-example: a plan with a filesort but no range scan must
        NOT fire the MRR rule (the old rule over-fired here)."""
        analysis = {"filesorts": [{"rows": 100}], "range_scans": []}
        variables = {"optimizer_switch": "mrr=off"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        rule_ids = [r[0] for r in results]
        self.assertNotIn("MRR_OFF_WITH_RANGE_SCAN", rule_ids)

    def test_silent_when_all_enabled(self):
        analysis = {"bnl_nodes": [], "range_scans": [], "temp_tables": []}
        variables = {"optimizer_switch": "hash_join=on,mrr=on"}
        results = _rule_optimizer_switch_disables(analysis, None, None, variables)
        self.assertEqual(results, [])


# ---------------------------------------------------------------------------
# Missing indexes rule
# ---------------------------------------------------------------------------

class TestMissingIndexesRule(unittest.TestCase):

    def _schema(self, table, indexes):
        return {table: {
            "table_name": table,
            "columns": [],
            "indexes": [{"name": n, "columns": cols} for n, cols in indexes],
            "engine": "InnoDB",
        }}

    def test_flags_truly_missing_index(self):
        analysis = {
            "index_suggestions": [{
                "table": "users", "columns": ["email"],
                "ddl": "CREATE INDEX idx_users_email ON users (email);",
                "reason": "Full scan on users with filter on email",
            }]
        }
        schema = self._schema("users", [("PRIMARY", ["id"])])
        results = _rule_missing_indexes(analysis, schema, None, None)
        self.assertEqual(len(results), 1)
        self.assertIn("users", results[0][0])
        self.assertIn("CREATE INDEX", results[0][1])

    def test_silent_when_index_already_exists(self):
        analysis = {
            "index_suggestions": [{
                "table": "users", "columns": ["email"],
                "ddl": "CREATE INDEX idx_users_email ON users (email);",
                "reason": "Full scan on users with filter on email",
            }]
        }
        schema = self._schema("users", [
            ("PRIMARY", ["id"]),
            ("idx_email", ["email"]),  # already covers the suggestion
        ])
        results = _rule_missing_indexes(analysis, schema, None, None)
        self.assertEqual(results, [])

    def test_silent_when_no_schema_for_table(self):
        analysis = {
            "index_suggestions": [{
                "table": "unknown", "columns": ["x"],
                "ddl": "CREATE INDEX ...;", "reason": "...",
            }]
        }
        self.assertEqual(
            _rule_missing_indexes(analysis, {}, None, None),
            [],
        )

    def test_matches_schema_qualified(self):
        analysis = {
            "index_suggestions": [{
                "table": "orders", "columns": ["status"],
                "ddl": "CREATE INDEX ...;", "reason": "...",
            }]
        }
        schema = {"shop.orders": {
            "indexes": [{"name": "PRIMARY", "columns": ["id"]}],
        }}
        results = _rule_missing_indexes(analysis, schema, None, None)
        self.assertEqual(len(results), 1)


# ---------------------------------------------------------------------------
# Engine rule
# ---------------------------------------------------------------------------

class TestEngineRule(unittest.TestCase):

    def test_flags_myisam(self):
        schema = {"t1": {"engine": "MyISAM", "indexes": []}}
        results = _rule_engine_innodb({}, schema, None, None)
        self.assertEqual(len(results), 1)
        self.assertIn("MYISAM", results[0][0].upper())
        self.assertIn("ALTER TABLE", results[0][1])

    def test_silent_for_innodb(self):
        schema = {"t1": {"engine": "InnoDB", "indexes": []}}
        self.assertEqual(
            _rule_engine_innodb({}, schema, None, None),
            [],
        )

    def test_aria_not_flagged(self):
        """MariaDB's Aria engine is fine — skip the warning."""
        schema = {"t1": {"engine": "Aria", "indexes": []}}
        self.assertEqual(
            _rule_engine_innodb({}, schema, None, None),
            [],
        )


# ---------------------------------------------------------------------------
# Flush log rule
# ---------------------------------------------------------------------------

class TestFlushLogRule(unittest.TestCase):

    def test_fires_for_update_with_flush_2_names_os_crash_only(self):
        """=2 is safe across mysqld crash; only OS/power loss drops last-second
        commits (storage/innobase/handler/ha_innodb.cc:5896)."""
        analysis = {"query_text_lines": ["UPDATE t1 SET x = 1 WHERE id = 2"]}
        variables = {"innodb_flush_log_at_trx_commit": "2"}
        rule_id, severity, w, s = _rule_flush_log_durability(
            analysis, None, None, variables)
        self.assertEqual(rule_id, "FLUSH_LOG_COMMIT_2")
        self.assertEqual(severity, "high")
        self.assertIn("OS crash", w)
        self.assertIn("mysqld crash is survivable", w)

    def test_fires_for_insert_with_flush_0_names_any_crash(self):
        """=0 drops commits on ANY crash including mysqld (trx/trx0trx.cc)."""
        analysis = {"query_text_lines": ["INSERT INTO t1 VALUES (1)"]}
        variables = {"innodb_flush_log_at_trx_commit": "0"}
        rule_id, severity, w, s = _rule_flush_log_durability(
            analysis, None, None, variables)
        self.assertEqual(rule_id, "FLUSH_LOG_COMMIT_0")
        self.assertIn("ANY crash", w)

    def test_silent_for_select(self):
        analysis = {"query_text_lines": ["SELECT * FROM t1"]}
        variables = {"innodb_flush_log_at_trx_commit": "2"}
        self.assertEqual(
            _rule_flush_log_durability(analysis, None, None, variables),
            (None, None),
        )

    def test_silent_when_flush_is_1(self):
        analysis = {"query_text_lines": ["INSERT INTO t1 VALUES (1)"]}
        variables = {"innodb_flush_log_at_trx_commit": "1"}
        self.assertEqual(
            _rule_flush_log_durability(analysis, None, None, variables),
            (None, None),
        )


# ---------------------------------------------------------------------------
# advise() end-to-end
# ---------------------------------------------------------------------------

class TestAdviseEndToEnd(unittest.TestCase):

    def test_populates_environment_keys(self):
        analysis = {
            "full_scans": [], "hash_joins": [], "temp_tables": [], "filesorts": [],
            "bnl_nodes": [], "index_suggestions": [], "optimizer_features": [],
            "warnings": [], "suggestions": [], "query_text_lines": [],
        }
        advise(analysis, schema={}, stats={}, variables={})
        self.assertIn("environment_warnings", analysis)
        self.assertIn("environment_suggestions", analysis)
        self.assertIn("collected_variables", analysis)
        self.assertIn("collected_schema", analysis)
        self.assertIn("collected_stats", analysis)

    def test_multiple_rules_fire_together(self):
        analysis = {
            "full_scans": [], "hash_joins": [{"rows": 100}],
            "temp_tables": [{"rows": 100, "short_label": "Materialize"}],
            "filesorts": [{"rows": 100, "short_label": "Sort"}],
            "bnl_nodes": [], "index_suggestions": [],
            "optimizer_features": [], "warnings": [], "suggestions": [],
            "query_text_lines": ["SELECT * FROM t1"],
        }
        variables = {
            "innodb_buffer_pool_size": str(128 * 1024 * 1024),
            "sort_buffer_size": "262144",
            "join_buffer_size": "262144",
            "tmp_table_size": "16777216",
            "max_heap_table_size": "16777216",
            "optimizer_switch": "hash_join=on,mrr=on",
        }
        stats = {"t1": {"data_length": 2 * 1024 ** 3, "index_length": 0}}
        advise(analysis, schema={}, stats=stats, variables=variables)
        # Expect at least 4 warnings: buffer pool, sort buffer, join buffer, tmp table
        self.assertGreaterEqual(len(analysis["environment_warnings"]), 3)

    def test_never_raises_on_empty_inputs(self):
        analysis = {}
        advise(analysis)
        self.assertEqual(analysis["environment_warnings"], [])
        self.assertEqual(analysis["environment_suggestions"], [])

    def test_every_suggestion_explains_why(self):
        """Contract: every environment_suggestion must contain an explicit
        reason starting with the word 'Why:' — so users aren't told *what*
        to do without being told *why*. This protects the rules from
        regressing to terse one-liners in future refactors.
        """
        analysis = {
            "full_scans": [],
            "hash_joins": [{"rows": 100}],
            "temp_tables": [{"rows": 100, "short_label": "Materialize"}],
            "filesorts": [{"rows": 100, "short_label": "Sort"}],
            "bnl_nodes": [{"short_label": "Table scan"}],
            "index_suggestions": [{
                "table": "users", "columns": ["email"],
                "ddl": "CREATE INDEX idx_users_email ON users (email);",
                "reason": "Full scan on users with filter on email",
            }],
            "optimizer_features": [],
            "warnings": [],
            "suggestions": [],
            "query_text_lines": ["UPDATE users SET x=1 WHERE id=2"],
        }
        variables = {
            "innodb_buffer_pool_size": str(128 * 1024 * 1024),
            "sort_buffer_size": "262144",
            "join_buffer_size": "262144",
            "tmp_table_size": "16777216",
            "max_heap_table_size": "16777216",
            # Everything off so every optimizer_switch sub-rule fires.
            "optimizer_switch": "hash_join=off,mrr=off,derived_condition_pushdown=off",
            "innodb_flush_log_at_trx_commit": "2",
        }
        stats = {"users": {"data_length": 2 * 1024 ** 3, "index_length": 0}}
        # Include a schema entry with no covering index so the missing-index
        # rule fires and we can exercise its suggestion format too.
        schema = {"users": {
            "engine": "MyISAM",   # exercises the engine rule
            "indexes": [{"name": "PRIMARY", "columns": ["id"]}],
        }}
        advise(analysis, schema=schema, stats=stats, variables=variables)
        suggestions = analysis["environment_suggestions"]
        self.assertGreater(len(suggestions), 4, "expected several rules to fire")
        # The missing-index rule emits the DDL as its suggestion text and is
        # self-explanatory via its warning, so exempt suggestions whose text
        # is a single SQL statement starting with CREATE.
        for s in suggestions:
            if s.strip().upper().startswith("CREATE "):
                continue
            self.assertIn(
                "Why:", s,
                "suggestion missing 'Why:' explanation: " + s[:120],
            )

    def test_sort_buffer_suggestion_mentions_in_memory_sort(self):
        analysis = {"filesorts": [{"rows": 1000, "short_label": "Sort"}]}
        variables = {"sort_buffer_size": "262144"}
        _, s = _rule_sort_buffer_vs_filesort(analysis, None, None, variables)
        self.assertIn("Why:", s)
        # The reason should mention the in-memory sort vs disk spill trade-off.
        self.assertTrue("disk" in s.lower() or "memory" in s.lower())

    def test_join_buffer_suggestion_differentiates_hash_vs_bnl(self):
        hash_analysis = {"hash_joins": [{"rows": 100}]}
        bnl_analysis = {"bnl_nodes": [{"short_label": "Table scan"}]}
        variables = {"join_buffer_size": "262144"}
        _, s_hash = _rule_join_buffer_vs_hash_or_bnl(hash_analysis, None, None, variables)
        _, s_bnl  = _rule_join_buffer_vs_hash_or_bnl(bnl_analysis, None, None, variables)
        # The hash-join suggestion should mention hash-specific terminology.
        self.assertIn("hash", s_hash.lower())
        # The BNL suggestion should mention the inner-scan-per-batch behaviour.
        self.assertIn("batch", s_bnl.lower())
        # Both must still include a Why: prefix.
        self.assertIn("Why:", s_hash)
        self.assertIn("Why:", s_bnl)


# ---------------------------------------------------------------------------
# Ordered-index-removes-filesort suggestion (ROADMAP "Next" #5)
#
# The suggestion is produced at parse time by parser._suggest_indexes /
# _suggest_sort_indexes and lands in analysis["index_suggestions"]; the
# advisor's _rule_missing_indexes then cross-checks it against the collected
# schema. These tests exercise both the parse-time generation (via real
# fixtures) and the advisor cross-check.
# ---------------------------------------------------------------------------

from myflames.parser import parse_explain, analyze_plan

FIXTURE_DIR = os.path.join(TEST_DIR, "fixtures")


def _load_analysis(fixture_name):
    with open(os.path.join(FIXTURE_DIR, fixture_name)) as f:
        root = parse_explain(f.read())
    return analyze_plan(root)


class TestSortIndexSuggestion(unittest.TestCase):

    def _sort_hint(self, suggestions):
        """Return the first index suggestion whose reason is the ORDER-BY /
        filesort rule (as opposed to the filter-on-full-scan rule)."""
        for s in suggestions:
            if "ORDER BY" in (s.get("reason") or ""):
                return s
        return None

    def test_single_table_asc_names_the_index(self):
        analysis = _load_analysis("explain-023-sort-users-by-name.json")
        hint = self._sort_hint(analysis.get("index_suggestions") or [])
        self.assertIsNotNone(hint, "expected an ORDER-BY index suggestion")
        self.assertEqual(hint["table"], "users")
        self.assertEqual(hint["columns"], ["name"])
        self.assertEqual(hint["ddl"], "CREATE INDEX idx_users_name ON users (name);")
        self.assertIn("filesort", hint["reason"])

    def test_single_table_desc_preserves_direction(self):
        analysis = _load_analysis("explain-024-sort-products-by-price-desc.json")
        hint = self._sort_hint(analysis.get("index_suggestions") or [])
        self.assertIsNotNone(hint)
        self.assertEqual(hint["table"], "products")
        self.assertEqual(hint["columns"], ["price"])
        # DESC must be preserved in the DDL so the index order matches the sort.
        self.assertEqual(
            hint["ddl"], "CREATE INDEX idx_products_price ON products (price DESC);"
        )

    def test_sort_over_join_and_aggregation_names_no_index(self):
        # A filesort over a joined + grouped result: a naive single-table
        # composite would NOT remove the sort, so the rule must stay silent
        # (and fall back to the generic sort-buffer hint elsewhere).
        analysis = _load_analysis("explain-065-complex-join-agg-sort.json")
        hint = self._sort_hint(analysis.get("index_suggestions") or [])
        self.assertIsNone(
            hint,
            "must not name a bogus composite index for a post-join/post-group sort",
        )

    def test_limit_over_single_table_still_names_index(self):
        # ORDER BY ... LIMIT over one base table: LIMIT is order-preserving,
        # so the ordered index still removes the filesort.
        analysis = _load_analysis(
            "explain-026-sort-limit-top10-expensive-products.json"
        )
        hint = self._sort_hint(analysis.get("index_suggestions") or [])
        self.assertIsNotNone(hint)
        self.assertEqual(hint["table"], "products")
        self.assertIn("price", hint["columns"])

    def test_mariadb_sort_key_names_index(self):
        # MariaDB's sort_key string is threaded into the same sort_fields list.
        analysis = _load_analysis("mariadb-11.4-011-sort-simple.json")
        hint = self._sort_hint(analysis.get("index_suggestions") or [])
        self.assertIsNotNone(hint)
        self.assertEqual(hint["table"], "users")
        self.assertEqual(hint["columns"], ["name"])

    def test_advisor_surfaces_sort_index_when_absent(self):
        # End-to-end: parse a single-table sort, then run the missing-index
        # advisor rule against a schema that lacks the index. It should fire.
        analysis = _load_analysis("explain-023-sort-users-by-name.json")
        schema = {"users": {
            "engine": "InnoDB",
            "indexes": [{"name": "PRIMARY", "columns": ["id"]}],
        }}
        results = _rule_missing_indexes(analysis, schema, None, None)
        self.assertTrue(
            any("users" in warn and "name" in ddl for (warn, ddl) in results),
            "advisor should surface the ORDER BY index when it is missing",
        )

    def test_advisor_silent_when_sort_index_exists(self):
        analysis = _load_analysis("explain-023-sort-users-by-name.json")
        schema = {"users": {
            "engine": "InnoDB",
            "indexes": [
                {"name": "PRIMARY", "columns": ["id"]},
                {"name": "idx_name", "columns": ["name"]},  # already covers ORDER BY
            ],
        }}
        results = _rule_missing_indexes(analysis, schema, None, None)
        # No result should reference the (name) index — it already exists.
        self.assertFalse(
            any("name" in ddl for (_w, ddl) in results),
            "advisor must not nag about an ORDER BY index that already exists",
        )


# ---------------------------------------------------------------------------
# DuckDB tables: no InnoDB or index advice
# ---------------------------------------------------------------------------

DUCKDB_SPELLINGS = ("DuckDB", "duckdb", "DUCKDB")


def _duck(engine="DUCKDB", indexes=None):
    return {"engine": engine, "columns": [],
            "indexes": indexes if indexes is not None else [{"name": "PRIMARY", "columns": ["id"]}]}


class TestDuckDbHelper(unittest.TestCase):

    def test_spellings_and_others(self):
        for engine in DUCKDB_SPELLINGS + (" duckdb ",):
            self.assertTrue(_is_duckdb_table({"engine": engine}), engine)
        for entry in ({"engine": "InnoDB"}, {"engine": None}, {"engine": ""}, {}, None, "DUCKDB"):
            self.assertFalse(_is_duckdb_table(entry), entry)


class TestDuckDbEngineRule(unittest.TestCase):

    def test_duckdb_gets_one_plain_statement(self):
        for engine in DUCKDB_SPELLINGS:
            results = _rule_engine_innodb({}, {"db.d": _duck(engine)}, None, None)
            self.assertEqual(results, [(
                "DUCKDB_TABLE", "low",
                "Table db.d uses the DuckDB storage engine: queries that read "
                "it normally run inside DuckDB, and InnoDB advice (buffer "
                "pool, row locks, indexes) does not apply to it.", "")])

    def test_innodb_unchanged_and_mixed_schema(self):
        schema = {"a": _duck(), "b": {"engine": "InnoDB"}, "c": {"engine": "MyISAM"}}
        results = _rule_engine_innodb({}, schema, None, None)
        self.assertEqual(len(results), 2)
        duck = [r for r in results if len(r) == 4]
        self.assertEqual(len(duck), 1)
        self.assertEqual(duck[0][0], "DUCKDB_TABLE")
        legacy = [r for r in results if len(r) == 2]
        self.assertEqual(len(legacy), 1)
        self.assertIn("MYISAM", legacy[0][0])
        self.assertIn("ALTER TABLE c ENGINE=InnoDB", legacy[0][1])
        self.assertNotIn("assumes InnoDB", duck[0][2])

    def test_advise_has_no_alter_engine_for_duckdb(self):
        analysis = {}
        advise(analysis, schema={"db.d": _duck("DuckDB")})
        self.assertFalse(any("ENGINE=InnoDB" in s for s in analysis["environment_suggestions"]))
        self.assertFalse(any("assumes InnoDB" in w for w in analysis["environment_warnings"]))
        found = [f for f in analysis["environment_findings"] if f["rule_id"] == "DUCKDB_TABLE"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["suggestion"], "")


class TestDuckDbIndexRules(unittest.TestCase):

    HINT = {"table": "d", "columns": ["email"],
            "ddl": "CREATE INDEX `idx_d_email` ON `d` (`email`);", "reason": "Full scan on d"}

    def test_missing_index_skips_duckdb_only(self):
        for engine in DUCKDB_SPELLINGS:
            analysis = {"index_suggestions": [self.HINT]}
            self.assertEqual(_rule_missing_indexes(analysis, {"db.d": _duck(engine)}, None, None), [])
        analysis = {"index_suggestions": [self.HINT]}
        schema = {"db.d": _duck("InnoDB")}
        self.assertEqual(len(_rule_missing_indexes(analysis, schema, None, None)), 1)

    def test_redundant_index_skips_duckdb(self):
        indexes = [{"kind": "KEY", "name": "k_a", "columns": ["a"]},
                   {"kind": "KEY", "name": "k_ab", "columns": ["a", "b"]}]
        hint = {"table": "t", "columns": ["a", "b"]}
        for engine, expected in (("DuckDB", 0), ("InnoDB", 2)):
            schema = {"db.t": _duck(engine, indexes)}
            out = _rule_redundant_indexes({"index_suggestions": [hint]}, schema, None, None, {})
            self.assertEqual(len(out), expected, engine)

    def test_redundant_index_mixed_schema(self):
        indexes = [{"kind": "KEY", "name": "k_a", "columns": ["a"]},
                   {"kind": "KEY", "name": "k_ab", "columns": ["a", "b"]}]
        schema = {"db.d": _duck("duckdb", indexes), "db.i": _duck("InnoDB", indexes)}
        out = _rule_redundant_indexes({}, schema, None, None, {})
        self.assertEqual(len(out), 1)
        self.assertIn("db.i", out[0][2])

    def test_advise_drops_plan_index_suggestions_for_duckdb(self):
        duck_hint = dict(self.HINT)
        inno_hint = {"table": "o", "columns": ["x"],
                     "ddl": "CREATE INDEX `idx_o_x` ON `o` (`x`);", "reason": "Full scan on o"}
        analysis = {"index_suggestions": [duck_hint, inno_hint], "suggestions": ["Keep me"]}
        schema = {"db.d": _duck("DUCKDB"), "db.o": {"engine": "InnoDB", "indexes": []}}
        advise(analysis, schema=schema)
        self.assertEqual(analysis["index_suggestions"], [inno_hint])
        self.assertEqual(analysis["suggestions"], ["Keep me", DUCKDB_INDEX_SENTENCE])
        self.assertEqual(DUCKDB_INDEX_SENTENCE,
                         "No index suggestions for DuckDB tables: the server cannot use indexes on them.")
        self.assertFalse(any("idx_d_email" in s for s in analysis["environment_suggestions"]))
        self.assertTrue(any("idx_o_x" in s for s in analysis["environment_suggestions"]))

    def test_advise_only_duckdb_suggestions_dropped_once(self):
        analysis = {"index_suggestions": [self.HINT]}
        schema = {"d": _duck("duckdb")}
        advise(analysis, schema=schema)
        advise(analysis, schema=schema)
        self.assertEqual(analysis["index_suggestions"], [])
        self.assertEqual(analysis["suggestions"], [DUCKDB_INDEX_SENTENCE])

    def test_advise_innodb_keeps_suggestions_and_adds_no_sentence(self):
        analysis = {"index_suggestions": [self.HINT], "suggestions": ["Keep me"]}
        advise(analysis, schema={"d": {"engine": "InnoDB", "indexes": []}})
        self.assertEqual(analysis["index_suggestions"], [self.HINT])
        self.assertEqual(analysis["suggestions"], ["Keep me"])


class TestDuckDbSizeAndStatistics(unittest.TestCase):

    BP = {"innodb_buffer_pool_size": str(128 * 1024 * 1024)}
    BIG = {"data_length": 2 * 1024 ** 3, "index_length": 0}

    def test_buffer_pool_ignores_duckdb_schema_engine(self):
        for engine in DUCKDB_SPELLINGS:
            stats = {"db.d": dict(self.BIG)}
            self.assertEqual(
                _rule_buffer_pool_vs_data_size({}, {"db.d": _duck(engine)}, stats, self.BP),
                (None, None))

    def test_buffer_pool_ignores_duckdb_stats_engine(self):
        stats = {"db.d": dict(self.BIG, engine="DUCKDB")}
        self.assertEqual(_rule_buffer_pool_vs_data_size({}, {}, stats, self.BP), (None, None))

    def test_buffer_pool_mixed_counts_only_innodb(self):
        stats = {"db.d": dict(self.BIG, engine="DuckDB"),
                 "db.i": dict(self.BIG, engine="InnoDB")}
        schema = {"db.d": _duck(), "db.i": {"engine": "InnoDB"}}
        w, s = _rule_buffer_pool_vs_data_size({}, schema, stats, self.BP)
        self.assertIn("(2.0 GB)", w)
        self.assertIsNotNone(s)

    def test_buffer_pool_innodb_unchanged(self):
        stats = {"db.i": dict(self.BIG)}
        w, _s = _rule_buffer_pool_vs_data_size({}, {"db.i": {"engine": "InnoDB"}}, stats, self.BP)
        self.assertIn("much smaller than", w)

    def test_stale_statistics_skip_duckdb(self):
        analysis = {"misestimates": [{"table": "db.d", "schema": "db"},
                                     {"table": "db.i", "schema": "db"}]}
        freshness = {"db.d": {"last_update": "2026-01-02 03:04:05", "n_rows": 10, "histograms": []},
                     "db.i": {"last_update": "2026-01-02 03:04:05", "n_rows": 10, "histograms": []}}
        for engine in DUCKDB_SPELLINGS:
            schema = {"db.d": _duck(engine), "db.i": {"engine": "InnoDB"}}
            out = _rule_stale_statistics(analysis, schema, None, None, {"freshness": freshness})
            self.assertEqual(len(out), 1, engine)
            self.assertIn("db.i", out[0][2])
        # InnoDB only: unchanged.
        out = _rule_stale_statistics(analysis, {"db.d": {"engine": "InnoDB"}}, None, None,
                                     {"freshness": freshness})
        self.assertEqual(len(out), 2)

    def test_advise_statistics_evidence_skips_duckdb(self):
        analysis = {"misestimates": [{"table": "db.d", "schema": "db"}]}
        freshness = {"db.d": {"last_update": "2026-01-02 03:04:05", "n_rows": 10, "histograms": []}}
        advise(analysis, schema={"db.d": _duck()}, freshness=freshness)
        self.assertEqual(analysis["statistics_evidence"], {})
        self.assertFalse([f for f in analysis["environment_findings"] if f["rule_id"] == "STALE_STATS"])


class TestDuckDbNameMatching(unittest.TestCase):
    """Review findings: bare plan names shared across schemas, and maps keyed
    bare on one side and schema.table on the other."""

    HINT = {"table": "t", "columns": ["email"],
            "ddl": "CREATE INDEX `idx_t_email` ON `t` (`email`);", "reason": "Full scan on t"}
    BP = {"innodb_buffer_pool_size": str(128 * 1024 * 1024)}
    BIG = {"data_length": 2 * 1024 ** 3, "index_length": 0}

    def test_shared_bare_name_keeps_the_innodb_suggestion(self):
        for order in (("duck.t", "inno.t"), ("inno.t", "duck.t")):
            schema = {name: (_duck() if name.startswith("duck") else {"engine": "InnoDB", "indexes": []})
                      for name in order}
            analysis = {"index_suggestions": [dict(self.HINT)], "suggestions": []}
            advise(analysis, schema=schema)
            self.assertEqual(len(analysis["index_suggestions"]), 1, order)
            self.assertNotIn(DUCKDB_INDEX_SENTENCE, analysis["suggestions"])

    def test_missing_index_shared_bare_name_skips_duckdb_entry(self):
        idx_email = [{"name": "idx_email", "columns": ["email"]}]
        for order in (("duck.t", "inno.t"), ("inno.t", "duck.t")):
            # DuckDB metadata lists idx_email while InnoDB lacks it: InnoDB must be judged.
            schema = {
                name: (_duck("DUCKDB", indexes=idx_email) if name.startswith("duck")
                       else {"engine": "InnoDB", "indexes": []})
                for name in order
            }
            missing = _rule_missing_indexes({"index_suggestions": [dict(self.HINT)]}, schema, None, None)
            self.assertEqual(len(missing), 1, order)
            self.assertIn("no index covering (email)", missing[0][0])
            analysis = {"index_suggestions": [dict(self.HINT)], "suggestions": []}
            advise(analysis, schema=schema)
            self.assertTrue(any("no index covering (email)" in w for w in analysis["environment_warnings"]), order)

            # InnoDB has idx_email while DuckDB lacks it: no false missing-index warning.
            covered_schema = {
                name: (_duck("DUCKDB", indexes=[]) if name.startswith("duck")
                       else {"engine": "InnoDB", "indexes": idx_email})
                for name in order
            }
            self.assertEqual(_rule_missing_indexes({"index_suggestions": [dict(self.HINT)]},
                                                   covered_schema, None, None), [], order)

        # Stats-only DuckDB engine marker also excludes the DuckDB schema entry.
        stats = {"duck.t": {"engine": "DUCKDB"}, "inno.t": {"engine": "InnoDB"}}
        schema_no_engine = {"duck.t": {"indexes": idx_email}, "inno.t": {"indexes": []}}
        missing = _rule_missing_indexes({"index_suggestions": [dict(self.HINT)]},
                                        schema_no_engine, stats, None)
        self.assertEqual(len(missing), 1)

    def test_qualified_hint_with_bare_schema_key_is_dropped(self):
        analysis = {"index_suggestions": [dict(self.HINT, table="db.t")], "suggestions": []}
        advise(analysis, schema={"t": _duck()})
        self.assertEqual(analysis["index_suggestions"], [])
        self.assertIn(DUCKDB_INDEX_SENTENCE, analysis["suggestions"])

    def test_engine_only_in_stats_drops_the_suggestion(self):
        analysis = {"index_suggestions": [dict(self.HINT)], "suggestions": []}
        advise(analysis, schema={}, stats={"db.t": {"engine": "DUCKDB"}})
        self.assertEqual(analysis["index_suggestions"], [])

    def test_buffer_pool_matches_across_key_qualification(self):
        self.assertEqual(_rule_buffer_pool_vs_data_size({}, {"d": _duck()}, {"db.d": dict(self.BIG)}, self.BP),
                         (None, None))
        self.assertEqual(_rule_buffer_pool_vs_data_size({}, {"db.d": _duck()}, {"d": dict(self.BIG)}, self.BP),
                         (None, None))

    def test_buffer_pool_counts_a_shared_name_innodb_table(self):
        schema = {"duck.t": _duck(), "inno.t": {"engine": "InnoDB"}}
        warn, _ = _rule_buffer_pool_vs_data_size({}, schema, {"t": dict(self.BIG)}, self.BP)
        self.assertTrue(warn)

    def test_redundant_index_needs_one_target(self):
        indexes = [{"kind": "KEY", "name": "k_email", "columns": ["email"]}]
        hint = {"table": "t", "columns": ["email", "id"]}
        for engines in (("DUCKDB", "InnoDB"), ("InnoDB", "DUCKDB"), ("InnoDB", "InnoDB")):
            schema = {}
            for name, engine in zip(("one.t", "two.t"), engines):
                schema[name] = {"engine": engine, "indexes": [dict(i) for i in indexes]}
            out = _rule_redundant_indexes({"index_suggestions": [dict(hint)]}, schema, None, None, {})
            self.assertEqual(out, [], engines)
            for order in (list(schema.items()), list(reversed(list(schema.items())))):
                analysis = {"index_suggestions": [dict(hint)], "suggestions": []}
                advise(analysis, schema=dict(order))
                emitted = (analysis["environment_warnings"] + analysis["environment_suggestions"]
                           + [str(item) for item in analysis["environment_findings"]])
                self.assertFalse(any("DROP INDEX" in text for text in emitted), engines)
        schema = {"one.t": {"engine": "InnoDB", "indexes": [dict(i) for i in indexes]}}
        self.assertEqual(len(_rule_redundant_indexes({"index_suggestions": [dict(hint)]}, schema, None, None, {})), 1)

    def test_stale_statistics_skips_duckdb_across_key_qualification(self):
        analysis = {"misestimates": [{"table": "db.d", "schema": "db"}]}
        freshness = {"db.d": {"last_update": "2026-01-02 03:04:05", "n_rows": 10, "histograms": []}}
        advise(analysis, schema={"d": _duck()}, freshness=freshness)
        self.assertEqual(analysis["statistics_evidence"], {})


if __name__ == "__main__":
    unittest.main()
