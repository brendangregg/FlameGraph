"""The reviewed-plan verdict: only the exact check_clusterset call is read.

reviewed_writes.plan_verdict is the one place every reviewed action plan is
classified. A forged plan (any deviation from the exact read-only AdminAPI
status expression) must keep worst_kind's risky floor, so it can never skip
the normal confirmation.
"""
import unittest

from myflames import cluster, reviewed_writes

# The one read-only MySQL Shell statement, pinned as text: computing it with
# the function under test would let a change to it pass unnoticed.
EXACT = ('print(__import__("json").dumps(myflames_cluster_set.status({"extended": 1}), indent=2, '
         'allow_nan=False, default=lambda v: dict(v.items()) if hasattr(v, "items") else list(v)))')


class PlanVerdictTest(unittest.TestCase):
    def test_the_pinned_statement_is_what_the_check_builds(self):
        self.assertEqual(cluster._shell_check_clusterset(cluster.SHELL_MIN_VERSION), EXACT)

    def test_the_exact_check_clusterset_plan_is_read(self):
        plan = {"action": "check_clusterset", "statements": [EXACT]}
        out = reviewed_writes.plan_verdict("cluster", plan)
        self.assertEqual(out, {"kind": "read", "category": "read", "reasons": [], "statements": [EXACT]})

    def assert_worst_kind(self, plan, kind="cluster"):
        calls = plan.get("statements") or []
        out = reviewed_writes.plan_verdict(kind, plan)
        self.assertNotEqual(out["kind"], "read", (kind, plan))
        self.assertEqual(out, reviewed_writes.worst_kind(calls))

    def test_the_right_action_with_a_different_statement_is_not_read(self):
        other = 'myflames_cluster_set.dissolve()'
        self.assert_worst_kind({"action": "check_clusterset", "statements": [other]})

    def test_the_right_statement_plus_one_extra_statement_is_not_read(self):
        self.assert_worst_kind({"action": "check_clusterset", "statements": [EXACT, EXACT]})
        self.assert_worst_kind({"action": "check_clusterset",
                                "statements": [EXACT, "myflames_cluster_set.dissolve()"]})

    def test_the_statement_for_another_shell_version_is_not_read(self):
        # _shell_check_clusterset's text does not vary with the Shell version,
        # so a status call built any other way (here extended level 2) is a
        # forgery, never the reviewed read-only call.
        call = cluster._clusterset_call("status", [], {"extended": 2})
        other = EXACT.replace(cluster._clusterset_call("status", [], {"extended": 1}), call)
        self.assertNotEqual(other, EXACT)
        self.assert_worst_kind({"action": "check_clusterset", "statements": [other]})

    def test_added_whitespace_or_a_comment_is_not_read(self):
        for statement in (" " + EXACT, EXACT + " ", EXACT + "\n", "/* forged */ " + EXACT,
                          EXACT + " -- forged"):
            with self.subTest(statement=statement):
                self.assert_worst_kind({"action": "check_clusterset", "statements": [statement]})

    def test_a_different_kind_with_the_same_action_name_is_not_read(self):
        plan = {"action": "check_clusterset", "statements": [EXACT]}
        for kind in ("proxysql", "readyset", "replication", "cluster-set"):
            with self.subTest(kind=kind):
                self.assert_worst_kind(plan, kind=kind)

    def test_the_action_name_with_different_case_is_not_read(self):
        for action in ("Check_Clusterset", "CHECK_CLUSTERSET", "check_Clusterset"):
            with self.subTest(action=action):
                self.assert_worst_kind({"action": action, "statements": [EXACT]})

    def test_missing_or_null_statements_are_not_read(self):
        self.assert_worst_kind({"action": "check_clusterset"})
        self.assert_worst_kind({"action": "check_clusterset", "statements": None})

    def test_a_string_instead_of_a_statement_list_is_not_read(self):
        self.assert_worst_kind({"action": "check_clusterset", "statements": EXACT})

    def test_a_non_string_statement_cannot_be_read(self):
        # worst_kind refuses non-SQL input outright; the forgery gets no verdict.
        for statements in ([42], [EXACT, None]):
            with self.subTest(statements=statements):
                with self.assertRaises(ValueError):
                    reviewed_writes.plan_verdict("cluster", {"action": "check_clusterset",
                                                             "statements": statements})


if __name__ == "__main__":
    unittest.main()
