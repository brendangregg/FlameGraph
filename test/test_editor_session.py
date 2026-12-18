"""Query editor sessions (myflames/editor_session.py).

Three layers:

* Replay: output captured from the real MySQL 8.4 and MariaDB 11.4 clients
  (test/fixtures/editor/, recorded from throwaway containers with the
  module's own framing) is fed to the session's stdout and stderr parsers in
  uneven chunks: typed values, summary and info lines, errors attributed by
  line number, the MariaDB client's late echo, and a KILL QUERY mid-result.
* Process: a fake client (test/_fake_mysql_client.py, copied as ``mysql``
  onto PATH) runs the real session code end to end: session affinity, row
  limit kill, Stop, transactions, the confirmation policy and audit rows,
  identity, idle timeout, history.
* Pure functions: statement planning, offsets, error positions, exports.

Every test that reaches the workspace database runs with a temporary HOME
and MYFLAMES_SECRET_BACKEND=vault.
"""
import datetime
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import random
import re
import shutil
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from _client_tools_fixture import private_client_dir

from myflames import dbops, editor_session as ed
from myflames.parser import load_explain_json
from myflames.workspace_store import WorkspaceStore, validate_session_state

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "editor"
FAKE = Path(__file__).resolve().parent / "_fake_mysql_client.py"

#: Upper bound of lexer calls over a >64 KB statement in one full run:
#: measured at 54 (the run plans the same text more than once, a few passes
#: each). A per-literal re-scanning regression would push this into the
#: thousands.
_LARGE_LEX_CALL_BUDGET = 120


def _budget(seconds):
    """Return the absolute timing bound unchanged.

    Python 3.14 is the only supported interpreter, so no scaling for older,
    slower interpreters is needed; quadratic paths still exceed the budget by
    a wide margin.
    """
    return seconds


def packet_client(source):
    """Teach a disposable fake about private tags and multi-statement packets.

    Keep logical statement logs for the older session assertions, and retain
    every actual wire packet separately. Routing controls describe synthetic
    backend answers; classification, guard construction and framing are real.
    """
    source = source.replace("import os\n", "import os\nimport json\n", 1)
    source = source.replace('        upper = text.upper()\n', '''        upper = text.upper()
        if upper == "SHOW SESSION VARIABLES WHERE VARIABLE_NAME IN ('TRANSACTION_READ_ONLY', 'TX_READ_ONLY')":
            name = "tx_read_only" if ENGINE == "mariadb" else "transaction_read_only"
            self.result(statement, ["Variable_name", "Value"], [[name, "ON" if self.read_only else "OFF"]])
            return
''')
    source = source.replace('        self.write("--------------\\n%s\\n--------------\\n\\n" % statement)\n', r'''
        wire = statement
        self.write("--------------\n%s\n--------------\n\n" % wire)
        with open(os.path.join(STATE, "packets.log"), "a") as handle:
            handle.write(json.dumps([self.conn_id, line, wire]) + "\n")
        route_path = os.path.join(STATE, "packet-routes.json")
        routes = json.load(open(route_path)) if os.path.exists(route_path) else []
        count = getattr(self, "route_count", 0)
        route = routes[count % len(routes)] if routes else {}
        if routes:
            self.route_count = count + 1
        self.route_uuid = route.get("server_uuid", "11111111-2222-3333-4444-555555555555")
        self.route_connection_id = route.get("connection_id", self.conn_id)
        self.route_sql_mode = route.get("sql_mode", self.sql_mode)
        self.route_client_charset = route.get("client_charset", self.client_charset)
        statement = re.sub(r"/\*myflames:editor:[0-9a-f]{32}\*/ ", "", wire)
        if statement.startswith("SET @myflames_target = "):
            guard, separator, statement = statement.partition("; ")
            if not separator:
                raise AssertionError("guard and write did not share a packet")
            mismatch = (self.route_uuid not in guard if ENGINE == "mysql" else route.get("mismatch", False))
            expected_id = re.search(r"CONNECTION_ID\(\) <> (\d+)", guard)
            mismatch = mismatch or bool(expected_id and int(expected_id.group(1)) != self.route_connection_id)
            expected_mode = re.search(r"FIND_IN_SET\('NO_BACKSLASH_ESCAPES', @@SESSION.sql_mode\) > 0\) <=> ([01])", guard)
            no_backslash = "NO_BACKSLASH_ESCAPES" in self.route_sql_mode.upper().split(",")
            mismatch = mismatch or bool(expected_mode and int(expected_mode.group(1)) != int(no_backslash))
            # The UTF-8 client character set check of a non-ASCII packet.
            mismatch = mismatch or ("@@SESSION.character_set_client" in guard and
                                    self.route_client_charset not in ("utf8mb4", "utf8mb3", "utf8"))
            if mismatch:
                self.error(line, 1242, "21000", "Subquery returns more than 1 row")
                return
            self.ok()
            marker = re.match(r"SELECT '(myflames_guard_ok_[0-9a-f]{32}_[0-9]+)'; ", statement)
            if not marker:
                raise AssertionError("guard acknowledgement missing from packet")
            self.result(statement[:marker.end() - 2], [marker.group(1)], [[marker.group(1)]])
            statement = statement[marker.end():]
            # The generated lock-wait SET and its ALTER share this packet.
            # Model only that fixed prefix, not an arbitrary SQL parser.
            if statement.startswith("/*myflames:editor*/ SET SESSION lock_wait_timeout = 5\n;\n"):
                setup, statement = statement.split("\n;\n", 1)
                self.statement_error = False
                self._statement(setup, line)
                if self.statement_error:
                    return
''')
    # Backend session routing is independent of the persistent client id.
    source = source.replace('"connection_id": str(self.conn_id),',
                            '"connection_id": str(getattr(self, "route_connection_id", self.conn_id)),')
    source = source.replace('"server_uuid": "11111111-2222-3333-4444-555555555555",',
                            '"server_uuid": getattr(self, "route_uuid", "11111111-2222-3333-4444-555555555555"),')
    source = source.replace('"sql_mode": self.sql_mode,',
                            '"sql_mode": getattr(self, "route_sql_mode", self.sql_mode),')
    source = source.replace('                client.run(statement, start_line)\n', r'''
                active = os.path.join(STATE, "active-%d" % client.conn_id)
                with open(active, "w") as handle:
                    handle.write(statement)
                try:
                    client.run(statement, start_line)
                finally:
                    if os.path.exists(active):
                        os.remove(active)
''')
    source = source.replace('def one_shot(sql):\n', r'''
def one_shot(sql):
    if "SET @myflames_target = " in sql:
        if os.environ.get("FAKE_HELPER_MISMATCH") == "1":
            with open(os.path.join(STATE, "helper-batches.log"), "a") as handle:
                handle.write(repr(sql) + "\n")
            sys.stderr.write("ERROR 1242 (21000) at line 2: Subquery returns more than 1 row\n")
            return 1
        target = re.search(r"WHERE ID = (\d+)", sql)
        token = re.search(r"= BINARY '(/\*myflames:editor:[0-9a-f]{32}\*/)'", sql)
        own_id = os.environ.get("FAKE_KILL_CONTROL_ID")
        if target and own_id == target.group(1) and "AND ID <> CONNECTION_ID()" in sql:
            sys.stderr.write("ERROR 1242 (21000) at line 2: Subquery returns more than 1 row\n")
            return 1
        active = os.path.join(STATE, "active-%s" % target.group(1)) if target else ""
        current = open(active).read() if active and os.path.exists(active) else ""
        if not token or not current.startswith(token.group(1)):
            sys.stderr.write("ERROR 1242 (21000) at line 2: Subquery returns more than 1 row\n")
            return 1
        if os.environ.get("FAKE_PS") == "off" and "FROM performance_schema.processlist" in sql:
            sys.stderr.write("ERROR 1242 (21000) at line 2: Subquery returns more than 1 row\n")
            return 1
        marker = re.search(r"SELECT '(myflames_guard_ok_[0-9a-f]{32}_[0-9]+)'; ", sql)
        if marker:
            print(marker.group(1), flush=True)
        code = os.environ.get("FAKE_KILL_ERROR")
        if code:
            sys.stderr.write("ERROR %s (HY000) at line 2: KILL rejected\n" % code)
            return 1
''')
    return source

# Extend only this module's disposable fake binary. The shared client fixture
# remains unchanged, and all commands still cross the real framed XML pipes.
PLAN_FAKE = r'''
        self.insight_seq = getattr(self, "insight_seq", 0) + 1
        self.insight_events = getattr(self, "insight_events", [])
        if not statement.startswith("/*myflames:editor*/ "):
            self.insight_events.append((self.insight_seq, text))
        if upper.startswith("SELECT @@PERFORMANCE_SCHEMA AS PERFORMANCE_SCHEMA"):
            on = "NO" if os.environ.get("FAKE_PS") == "off" else "YES"
            self.result(statement, ["performance_schema", "current_consumer", "history_consumer", "instrumented", "event_id"],
                        [["0" if on == "NO" else "1", on, on, on, str(self.insight_seq - 1)]])
            return
        if upper.startswith("SELECT EVENT_ID, LEFT(SQL_TEXT, 4096) AS SQL_TEXT, NESTING_EVENT_TYPE"):
            boundary = int(re.search(r"EVENT_ID > (\d+)", text).group(1))
            names = ["event_id", "sql_text", "nesting_event_type", "nesting_event_level", "rows_examined", "rows_sent", "rows_affected",
                     "no_index_used", "no_good_index_used", "created_tmp_tables", "created_tmp_disk_tables",
                     "sort_merge_passes", "select_full_join", "select_scan", "lock_time", "timer_wait", "errors", "warnings"]
            events = [[str(event), sql, None, "0", "1", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", None, "0", "0"]
                      for event, sql in reversed(self.insight_events[-1000:]) if event > boundary]
            self.result(statement, names, events)
            return
        failure = re.search(r"/\*fail:(\d+)\*/", text)
        if failure:
            # A user statement the server rejects without changing the session.
            code = int(failure.group(1))
            self.error(line, code, "42000" if code == 1064 else "XAE07", "fake failure %d" % code)
            return
        if "FROM INFORMATION_SCHEMA.INNODB_TRX" in upper:
            # gate-meter-<id> holds this read until release-<id> (a slow meter poll).
            held = os.path.join(STATE, "gate-meter-%d" % self.conn_id)
            if os.path.exists(held):
                os.remove(held)
                self.flush()
                self.gate(honor_kill=False)
            if os.environ.get("FAKE_NO_PROCESS") == "1":
                self.error(line, 1227, "42000", "Access denied; you need (at least one of) the PROCESS "
                                                "privilege(s) for this operation")
                return
            if os.environ.get("FAKE_TRX_ROW") == "1":
                self.result(statement, ["trx_id", "age_seconds", "rows_modified", "rows_locked", "lock_structs"],
                            [["77", "240", "1", "1", "2"]] if self.in_trx else [])
                return
        if upper == "SELECT @@SESSION.EXPLAIN_JSON_FORMAT_VERSION AS PLAN_VERSION":
            self.result(statement, ["plan_version"], [[str(getattr(self, "plan_version", 1))]])
            return
        version_set = re.match(r"SET SESSION explain_json_format_version=(\d+)$", text)
        if version_set:
            if version_set.group(1) == "1" and os.environ.get("FAKE_PLAN_RESTORE_FAIL"):
                self.error(line, 1231, "42000", "restore failed")
                return
            self.plan_version = int(version_set.group(1))
            self.ok()
            return
        if upper == "START TRANSACTION READ ONLY":
            self.plan_read_only_before = self.read_only
            self.read_only = True
            self.begin()
            self.ok()
            return
        if upper == "ROLLBACK" and hasattr(self, "plan_read_only_before"):
            self.read_only = self.plan_read_only_before
            del self.plan_read_only_before
        native = re.match(r"EXPLAIN(?: FORMAT=(TRADITIONAL|TREE))? (.*)$", text, re.S)
        if native and not upper.startswith(("EXPLAIN FORMAT=JSON ", "EXPLAIN ANALYZE ")):
            inner = native.group(2)
            if "FROM tt" in inner and "tt" not in self.tables:
                self.error(line, 1146, "42S02", "Table 'test.tt' doesn't exist")
                return
            if inner.startswith("CREATE "):
                self.error(line, 1064, "42000", "Syntax error near 'CREATE' at line 1")
                return
            self.result(statement, ["id", "select_type", "session_value"], [["1", "SIMPLE", self.vars.get("v")]])
            return
        plan = re.match(r"(?:EXPLAIN(?: ANALYZE)?|ANALYZE) FORMAT=JSON (.*)$", text, re.S)
        if plan:
            inner = plan.group(1)
            if "PLAN_DIE()" in inner:
                self.error(line, 2013, "HY000", "Lost connection during plan")
                self.flush()
                sys.exit(1)
            if "PLAN_ERROR()" in inner:
                self.error(line, 1146, "42S02", "Table 's3cret-pw.missing' doesn't exist")
                return
            if "FROM tt" in inner and "tt" not in self.tables:
                self.error(line, 1146, "42S02", "Table 'test.tt' doesn't exist")
                return
            if "PLAN_INVALID()" in inner:
                raw = "this is not JSON"
            elif "PLAN_NULL()" in inner:
                raw = None
            elif "PLAN_MARIADB_QUOTES()" in inner:
                # MariaDB's Json_writer writes SQL text without JSON escaping.
                raw = '{\n  "query_block": {\n    "select_id": 1,\n    "table": {\n      "table_name": "tt",\n      "access_type": "ALL",\n      "rows": 1,\n      "attached_condition": "tt.kind = \'a"b\'"\n    }\n  }\n}'
            elif ENGINE == "mariadb":
                raw = '{"query_block":{"select_id":1,"table":{"table_name":"tt","access_type":"ALL","rows":1}}}'
            else:
                raw = '{"query_plan":{"operation":"Table scan on tt","estimated_rows":1,"inputs":[]}}'
            self.result(statement, ["ANALYZE" if upper.startswith("ANALYZE ") else "EXPLAIN"], [[raw]])
            return
'''


class ReaperShutdownTests(unittest.TestCase):
    def test_close_wakes_and_joins_sleeping_reaper_under_200ms(self):
        registry = ed.EditorSessions(reap_every=15.0)
        self.addCleanup(registry.close)
        waiting = threading.Event()
        wait = registry._reaper_stop.wait

        def observed_wait(timeout):
            waiting.set()
            return wait(timeout)

        with mock.patch.object(registry._reaper_stop, 'wait', side_effect=observed_wait), \
                mock.patch.object(registry, 'reap') as reap:
            registry._start_reaper()
            self.assertTrue(waiting.wait(1))
            began = time.monotonic()
            registry.close()
            self.assertLess(time.monotonic() - began, 0.2)
            self.assertFalse(registry._reaper.is_alive())
            reap.assert_not_called()
        registry._start_reaper()
        self.assertFalse(registry._reaper.is_alive(), 'shutdown must not restart the reaper')

    def test_close_drains_runs_from_removed_and_replaced_sessions(self):
        registry = ed.EditorSessions(reap_every=0)
        self.addCleanup(registry.close)
        done_early = threading.Event()
        done_early.set()
        early = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=done_early),
                                      _readers=[], end=lambda *a, **kw: None)
        removed_done = threading.Event()
        replaced_done = threading.Event()
        reader_release = threading.Event()
        reader = threading.Thread(target=reader_release.wait, args=(5,), daemon=True)
        reader.start()
        removed = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=removed_done),
                                        _readers=[reader], end=lambda *a, **kw: None)
        replaced = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=replaced_done),
                                         _readers=[], end=lambda *a, **kw: None)
        fresh = types.SimpleNamespace(identity="id", ended=False, run=None, _readers=[], end=lambda *a, **kw: None)

        registry.open("tab-early", lambda: early, "id")
        registry.remove("tab-early", early)
        self.assertEqual(registry._draining, [], "already-finished sessions are not retained")

        registry.open("tab-removed", lambda: removed, "id")
        registry.remove("tab-removed", removed)
        self.assertIsNone(registry.get("tab-removed"))

        registry.open("tab-replaced", lambda: replaced, "id")
        registry.open("tab-replaced", lambda: fresh, "id")
        self.assertIs(registry.get("tab-replaced"), fresh)

        finished = threading.Event()

        def finish_later():
            time.sleep(0.05)
            finished.set()
            removed_done.set()
            replaced_done.set()
            reader_release.set()

        worker = threading.Thread(target=finish_later, daemon=True)
        worker.start()
        registry.close()
        self.assertTrue(finished.is_set(), "registry.close returned before removed/replaced runs finished")
        self.assertTrue(removed_done.is_set())
        self.assertTrue(replaced_done.is_set())
        self.assertFalse(reader.is_alive(), "registry.close returned before removed session's reader exited")
        worker.join(2)

    def test_close_waits_for_inflight_start_run_and_never_publishes_after_end(self):
        # Events establish the ordering. Allow slow runners time to schedule
        # each participant and write the real SQLite audit record; the tests
        # below check close()'s production shutdown budget separately.
        wait_timeout = 30

        def finish_case(registry, session, release, workers):
            try:
                session.end("closed")
            finally:
                release.set()
                for worker in workers:
                    if worker.ident is not None:
                        worker.join(wait_timeout)
                registry.close(timeout=wait_timeout)
            for worker in workers:
                self.assertFalse(worker.is_alive(), "%s did not exit during cleanup" % worker.name)

        class ObservedLock(object):
            def __init__(self, inner, on_wait, on_release):
                self._inner = inner
                self._on_wait = on_wait
                self._on_release = on_release

            def acquire(self, blocking=True, timeout=-1):
                if timeout != -1:
                    self._on_wait()
                    return self._inner.acquire(blocking, timeout)
                return self._inner.acquire(blocking)

            def release(self):
                self._on_release()
                self._inner.release()

            def locked(self):
                return self._inner.locked()

        def make_session(tab_id):
            session = ed.EditorSession(tab_id, "id", {"host": "127.0.0.1", "port": 3306, "user": "u"})
            session.state = "ready"
            session.engine = "mysql"
            session.server_version = "8.4.0"
            session.sql_mode = ""
            session.delimiter = "__mf0123456789_"
            session.connection_id = 42
            session.server_identity = {
                "version": "8.4.0",
                "hostname": "h",
                "port": "3306",
                "server_id": "1",
                "server_uuid": "11111111-2222-3333-4444-555555555555",
                "connection_id": "42",
            }
            session._kill_identity = dict(session.server_identity)
            return session

        # Case 1: write run paused inside audit.attempt() (after ended check,
        # before publishing self.run).
        with self.subTest(case="write_audit"), ExitStack() as cleanup:
            directory = cleanup.enter_context(tempfile.TemporaryDirectory())
            registry = ed.EditorSessions(reap_every=0)
            store = WorkspaceStore(Path(directory) / "workspace.sqlite3")
            session = make_session("tab-write")
            entered_attempt = threading.Event()
            release_attempt = threading.Event()
            workers = []
            # Join all audit users before TemporaryDirectory removes SQLite,
            # including when an assertion fails before the paused start resumes.
            cleanup.callback(finish_case, registry, session, release_attempt, workers)
            drain_waiting = threading.Event()
            close_returned = threading.Event()
            history_called = threading.Event()
            order = []
            order_lock = threading.Lock()
            starter_errors = []

            def record(event):
                with order_lock:
                    order.append(event)

            raw_lock = session.run_lock
            session.run_lock = ObservedLock(raw_lock, drain_waiting.set, lambda: None)
            registry.open("tab-write", lambda: session, "id")

            plan = ed._plan_run({"sql": "SET @x = 1"}, session)
            audit = dbops.AuditTrail(store, "editor_run", "ui", password="s3cret-pw")
            real_attempt = audit.attempt
            real_complete = audit.complete

            def paused_attempt(*args, **kwargs):
                result = real_attempt(*args, **kwargs)
                entered_attempt.set()
                release_attempt.wait()
                return result

            def observed_complete(*args, **kwargs):
                result = real_complete(*args, **kwargs)
                record("audit_finalized")
                return result

            audit.attempt = paused_attempt
            audit.complete = observed_complete
            run = ed.Run(plan["units"], ed.DEFAULT_LIMIT, {"host": "127.0.0.1", "port": 3306, "user": "u"},
                         plan["text"], plan["offsets"], plan["scope"], audit=audit,
                         history={"record": lambda r, s: history_called.set()})

            def run_start():
                try:
                    with mock.patch.object(session, "_verify_identity", return_value=None):
                        session.start_run(run)
                except BaseException as exc:
                    starter_errors.append(exc)

            def run_close():
                registry.close(timeout=wait_timeout)
                record("close_returned")
                close_returned.set()

            starter = threading.Thread(target=run_start, daemon=True)
            workers.append(starter)
            starter.start()
            self.assertTrue(entered_attempt.wait(wait_timeout), starter_errors)
            self.assertIsNone(session.run)
            self.assertTrue(session.run_lock.locked())
            self.assertTrue(audit.pending)

            session.end("closed")
            registry.remove("tab-write", session)
            self.assertIn(session, registry._draining,
                          "held run_lock must retain removed session while start_run is in flight")

            closer = threading.Thread(target=run_close, daemon=True)
            workers.append(closer)
            closer.start()
            self.assertTrue(drain_waiting.wait(wait_timeout), "close() did not wait on held run_lock")
            self.assertFalse(close_returned.is_set(), "close() returned while start_run was still in flight")

            release_attempt.set()
            self.assertTrue(close_returned.wait(wait_timeout), "close() did not finish after start_run unwound")
            starter.join(wait_timeout)
            closer.join(wait_timeout)
            self.assertFalse(starter.is_alive())
            self.assertFalse(closer.is_alive())
            self.assertEqual(len(starter_errors), 1)
            self.assertIsInstance(starter_errors[0], ed.EditorError)
            self.assertEqual(starter_errors[0].code, "session_ended")
            self.assertIsNone(session.run, "ended session must never publish a new run")
            self.assertFalse(history_called.is_set(), "no daemon run or history callback may start after end")
            self.assertFalse(session.run_lock.locked())
            self.assertFalse(audit.pending)
            self.assertEqual(order, ["audit_finalized", "close_returned"])
            record_row = store.audit_records()[0]
            self.assertEqual(record_row["status"], "refused")
            self.assertEqual(record_row["outcome"], "session_ended")
            self.assertTrue(record_row["finished_at"])

        # Case 2: read run paused during SQL re-validation (no audit), plus
        # verifying _draining prunes once run_lock is released.
        with self.subTest(case="read_validation"), ExitStack() as cleanup:
            registry = ed.EditorSessions(reap_every=0)
            session = make_session("tab-read")
            entered_validate = threading.Event()
            release_validate = threading.Event()
            drain_waiting = threading.Event()
            close_returned = threading.Event()
            history_called = threading.Event()
            order = []
            order_lock = threading.Lock()
            starter_errors = []

            def record(event):
                with order_lock:
                    order.append(event)

            starter = None

            def on_release():
                if threading.current_thread() is starter:
                    record("starter_released")

            session.run_lock = ObservedLock(session.run_lock, drain_waiting.set, on_release)
            registry.open("tab-read", lambda: session, "id")
            plan = ed._plan_run({"sql": "SELECT 1"}, session)
            run = ed.Run(plan["units"], ed.DEFAULT_LIMIT, {"host": "127.0.0.1", "port": 3306, "user": "u"},
                         plan["text"], plan["offsets"], plan["scope"],
                         history={"record": lambda r, s: history_called.set()})

            real_plan_statements = ed.plan_statements

            def paused_plan_statements(*args, **kwargs):
                entered_validate.set()
                release_validate.wait()
                return real_plan_statements(*args, **kwargs)

            def run_start():
                try:
                    session.start_run(run)
                except BaseException as exc:
                    starter_errors.append(exc)

            def run_close():
                registry.close(timeout=wait_timeout)
                record("close_returned")
                close_returned.set()

            cleanup.enter_context(mock.patch.object(ed, "plan_statements", side_effect=paused_plan_statements))
            workers = []
            cleanup.callback(finish_case, registry, session, release_validate, workers)
            starter = threading.Thread(target=run_start, daemon=True)
            workers.append(starter)
            starter.start()
            self.assertTrue(entered_validate.wait(wait_timeout), starter_errors)
            self.assertIsNone(session.run)
            self.assertTrue(session.run_lock.locked())

            session.end("closed")
            registry.remove("tab-read", session)
            self.assertIn(session, registry._draining)

            closer = threading.Thread(target=run_close, daemon=True)
            workers.append(closer)
            closer.start()
            self.assertTrue(drain_waiting.wait(wait_timeout))
            self.assertFalse(close_returned.is_set())

            release_validate.set()
            self.assertTrue(close_returned.wait(wait_timeout))
            starter.join(wait_timeout)
            closer.join(wait_timeout)

            self.assertFalse(starter.is_alive())
            self.assertFalse(closer.is_alive())
            self.assertEqual(len(starter_errors), 1)
            self.assertIsInstance(starter_errors[0], ed.EditorError)
            self.assertEqual(starter_errors[0].code, "session_ended")
            self.assertIsNone(session.run)
            self.assertFalse(history_called.is_set())
            self.assertFalse(session.run_lock.locked())
            self.assertEqual(order, ["starter_released", "close_returned"])

        # Once a held run_lock is released, _remember_draining prunes the session.
        registry = ed.EditorSessions(reap_every=0)
        self.addCleanup(registry.close)
        lock = threading.Lock()
        lock.acquire()
        self.addCleanup(lambda: lock.locked() and lock.release())
        pending = types.SimpleNamespace(identity="id", ended=True, run=None, run_lock=lock,
                                        _readers=[], end=lambda *a, **kw: None)
        registry.open("tab-prune", lambda: pending, "id")
        registry.remove("tab-prune", pending)
        self.assertEqual(registry._draining, [pending])
        lock.release()
        registry.remove("tab-prune")
        self.assertEqual(registry._draining, [])

    def test_close_drains_multiple_blocked_sessions_within_shared_budget(self):
        # Desktop supervisor grace is 5000 ms (apps/desktop/backend.cjs:258);
        # EditorSessions.SHUTDOWN_DRAIN_TIMEOUT must leave margin inside it.
        budget = ed.EditorSessions.SHUTDOWN_DRAIN_TIMEOUT
        self.assertGreater(budget, 0)
        self.assertLessEqual(budget, 3.0)

        registry = ed.EditorSessions(max_sessions=1, reap_every=0)
        release = threading.Event()
        blocked_lock = threading.Lock()
        blocked_lock.acquire()
        readers = []

        def cleanup():
            release.set()
            if blocked_lock.locked():
                blocked_lock.release()
            for thread in readers:
                thread.join(2)

        self.addCleanup(cleanup)

        def make_reader():
            thread = threading.Thread(target=release.wait, args=(10,), daemon=True)
            thread.start()
            readers.append(thread)
            return thread

        done_early = threading.Event()
        done_early.set()
        # Three removed sessions (outside max_sessions=1) plus one registered
        # session, all blocked: previously 4 runs + 7 readers would accumulate
        # to > 30 s.
        s1 = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=threading.Event()),
                                   run_lock=blocked_lock, _readers=[make_reader(), make_reader()],
                                   end=lambda *a, **kw: None)
        s2 = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=threading.Event()),
                                   _readers=[make_reader(), make_reader()], end=lambda *a, **kw: None)
        s3 = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=done_early),
                                   _readers=[make_reader(), make_reader()], end=lambda *a, **kw: None)
        s4 = types.SimpleNamespace(identity="id", ended=False, run=types.SimpleNamespace(done=threading.Event()),
                                   _readers=[make_reader()], end=lambda *a, **kw: None)

        for idx, session in enumerate((s1, s2, s3)):
            tab = "tab-removed-%d" % idx
            registry.open(tab, lambda s=session: s, "id")
            registry.remove(tab, session)
        registry.open("tab-live", lambda: s4, "id")
        self.assertEqual(len(registry._draining), 3)

        began = time.monotonic()
        registry.close()
        elapsed = time.monotonic() - began
        self.assertGreaterEqual(elapsed, budget - 0.05)
        self.assertLess(elapsed, budget + 1.0,
                        "close() took %.3fs across 4 blocked sessions; expected one shared %.1fs budget"
                        % (elapsed, budget))
        self.assertLess(elapsed, 4.0, "close() must finish with margin inside the desktop supervisor's 5 s grace")

    def test_close_passes_only_remaining_budget_to_waits_and_joins(self):
        clock = [100.0]
        calls = []

        def fake_monotonic():
            return clock[0]

        class FakeLock(object):
            def __init__(self, cost):
                self._cost = cost
                self._locked = True

            def locked(self):
                return self._locked

            def acquire(self, blocking=True, timeout=-1):
                calls.append(("run_lock", round(timeout, 3)))
                clock[0] += self._cost
                self._locked = False
                return True

            def release(self):
                self._locked = False

        class FakeEvent(object):
            def __init__(self, cost):
                self._cost = cost
                self._set = False

            def is_set(self):
                return self._set

            def wait(self, timeout=None):
                calls.append(("run_done", round(timeout, 3)))
                clock[0] += self._cost
                self._set = True
                return True

        class FakeReader(object):
            def __init__(self, cost):
                self._cost = cost
                self._alive = True

            def is_alive(self):
                return self._alive

            def join(self, timeout=None):
                calls.append(("reader", round(timeout, 3)))
                clock[0] += self._cost
                self._alive = False

        registry = ed.EditorSessions(max_sessions=1, reap_every=0)
        s1 = types.SimpleNamespace(identity="id", ended=True, run_lock=FakeLock(0.6),
                                   run=types.SimpleNamespace(done=FakeEvent(0.5)),
                                   _readers=[FakeReader(0.4)], end=lambda *a, **kw: None)
        s2 = types.SimpleNamespace(identity="id", ended=True, run=types.SimpleNamespace(done=FakeEvent(0.5)),
                                   _readers=[FakeReader(0.5)], end=lambda *a, **kw: None)
        s3 = types.SimpleNamespace(identity="id", ended=False, run=types.SimpleNamespace(done=FakeEvent(0.5)),
                                   _readers=[FakeReader(0.5)], end=lambda *a, **kw: None)

        registry.open("tab-1", lambda: s1, "id")
        registry.remove("tab-1", s1)
        registry.open("tab-2", lambda: s2, "id")
        registry.remove("tab-2", s2)
        registry.open("tab-3", lambda: s3, "id")

        with mock.patch.object(ed.time, "monotonic", side_effect=fake_monotonic):
            registry.close(timeout=2.0)

        # s3 is visited first (registered sessions + draining): 0.5 (run) + 0.5 (reader) = 1.0 spent,
        # then s1: 0.6 (run_lock) + 0.4 remaining (run_done consumes 0.5 -> deadline passed),
        # so s1's reader and s2 are never waited on.
        self.assertEqual(calls, [
            ("run_done", 2.0),
            ("reader", 1.5),
            ("run_lock", 1.0),
            ("run_done", 0.4),
        ])


class InsightTests(unittest.TestCase):
    """History attribution and transaction reads, with hand-authored engine
    shapes. No sockets, user's workspace, keychain or real database writes.
    """

    def session(self, engine="mysql"):
        data = json.loads((FIXTURES / ("insights-" + engine + ".json")).read_text())
        session = ed.EditorSession("t", "k", {"host": "h", "port": 1, "user": "u"})
        session.engine, session.server_version = engine, data["server_version"]
        session.in_transaction = True
        return session, data

    @staticmethod
    def step(rows=(), errors=()):
        names = list(rows[0]) if rows else []
        entry = {"type": "rows", "columns": [{"name": name} for name in names],
                 "rows": [[row.get(name) for name in names] for row in rows]}
        return types.SimpleNamespace(marker=True, entries=[entry], real_errors=lambda: list(errors))

    def run_for(self, sql="SELECT * FROM t"):
        units = ed.plan_statements(sql)
        for unit in units:
            unit.update(status="ok", server_stats={"available": False, "reason": "not read"})
        return types.SimpleNamespace(units=units)

    def test_statement_analysis_eligibility_uses_converter_including_failed_select(self):
        from myflames import analysis_query
        session, fixture = self.session()
        cases = [('SET @x=1', False, 'ok'), ('SHOW TABLES', False, 'ok'),
                 ('SELECT 1', True, 'ok'), ('SELECT * FROM missing', True, 'error'),
                 ('UPDATE t SET x=1 WHERE id=2', True, 'ok'),
                 ('UPDATE t JOIN other USING (id) SET t.x=1', False, 'ok')]
        for sql, allowed, status in cases:
            with self.subTest(sql=sql, status=status):
                run = self.run_for(sql)
                run.units[0]['status'] = status
                row = dict(fixture['history'][0], sql_text=run.units[0]['send'],
                           errors='1' if status == 'error' else '0')
                with mock.patch.object(session, '_helper', side_effect=AssertionError('eligibility is local')):
                    session._attribute_history(run, [row], 40)
                stats = run.units[0]['server_stats']
                self.assertTrue(stats['available'])
                self.assertIs(stats['analyzable'], allowed)
                self.assertEqual(stats['analyze_reason'], analysis_query.prepare(sql)['problem'])
                self.assertEqual(bool(stats['analyze_reason']), not allowed)

    def test_analysis_eligibility_survives_missing_history(self):
        session, fixture = self.session()
        run = self.run_for('SET @x=1; SELECT 1')
        with mock.patch.object(session, '_helper', return_value=self.step()):
            self.assertIsNone(session._history_boundary(run))
        self.assertEqual([u['server_stats']['analyzable'] for u in run.units], [False, True])
        session._attribute_history(run, [], 40)
        self.assertEqual([u['server_stats']['analyzable'] for u in run.units], [False, True])
        self.assertFalse(any(u['server_stats']['available'] for u in run.units))

    def test_both_engines_preserve_counters_null_timer_and_bigint(self):
        for engine in ("mysql", "mariadb"):
            with self.subTest(engine=engine):
                session, fixture = self.session(engine)
                run = self.run_for()
                fixture["history"][0]["rows_affected"] = "18446744073709551615"
                session._attribute_history(run, fixture["history"], 40)
                stats = run.units[0]["server_stats"]
                self.assertTrue(stats["available"])
                self.assertEqual(stats["rows_affected"], "18446744073709551615")
                self.assertEqual(stats["rows_sent"], "50")
                self.assertEqual(stats["timer_wait"], None if engine == "mariadb" else "15000000000")
                self.assertEqual(stats["select_full_join"], "1" if engine == "mariadb" else "0")

    def test_helpers_old_events_nested_statements_and_foreign_sql_never_match(self):
        session, fixture = self.session()
        good = fixture["history"][0]
        for change in ({"sql_text": ed.TAG + good["sql_text"]}, {"event_id": "39"},
                       {"nesting_event_type": "STATEMENT"}, {"nesting_event_type": "TRANSACTION", "nesting_event_level": "1"},
                       {"sql_text": "SELECT * FROM other"},
                       {"rows_examined": "-1"}, {"rows_examined": "²"}, {"rows_examined": None}):
            with self.subTest(change=change):
                run = self.run_for()
                session._attribute_history(run, [dict(good, **change)], 40)
                self.assertFalse(run.units[0]["server_stats"]["available"])

    def test_history_orders_event_ids_and_does_not_guess_lost_duplicates(self):
        session, fixture = self.session()
        row = fixture["history"][0]
        run = self.run_for("SELECT * FROM t; SELECT * FROM t")
        session._attribute_history(run, [dict(row, event_id="43", rows_examined="2"), row], 40)
        self.assertEqual([u["server_stats"]["rows_examined"] for u in run.units], ["15000", "2"])
        run = self.run_for("SELECT * FROM t; SELECT * FROM t")
        session._attribute_history(run, [row], 40)
        self.assertFalse(any(u["server_stats"]["available"] for u in run.units))
        run = self.run_for("SELECT * FROM gone; SELECT * FROM t")
        session._attribute_history(run, [row], 40)
        self.assertFalse(run.units[0]["server_stats"]["available"])
        self.assertTrue(run.units[1]["server_stats"]["available"])

    def test_truncated_sql_and_multiple_statements_in_a_unit_are_unavailable(self):
        session, fixture = self.session()
        run = self.run_for()
        session._attribute_history(run, [dict(fixture["history"][0], sql_text="SELECT * F")], 40)
        self.assertFalse(run.units[0]["server_stats"]["available"])
        run.units[0]["single"] = False
        session._attribute_history(run, fixture["history"], 40)
        self.assertFalse(run.units[0]["server_stats"]["available"])

    def test_history_boundary_and_57_projection_are_read_only_bounded_and_own_thread(self):
        for engine in ("mysql", "mariadb"):
            session, fixture = self.session(engine)
            run = self.run_for()
            guard = {"performance_schema": "1", "current_consumer": "YES", "history_consumer": "YES",
                     "instrumented": "YES", "event_id": "40"}
            with mock.patch.object(session, "_helper", side_effect=[self.step([guard]), self.step(fixture["history"])]) as read:
                boundary = session._history_boundary(run)
                session._collect_statement_history(run, boundary)
            self.assertEqual(boundary, 40)
            self.assertTrue(run.units[0]["server_stats"]["available"])
            for call in read.call_args_list:
                self.assertTrue(call[0][0].startswith(ed.TAG + "SELECT "))
                self.assertIn("PROCESSLIST_ID = CONNECTION_ID() LIMIT 1", call[0][0])
                self.assertNotIn("PS_CURRENT_THREAD_ID", call[0][0])
            query = read.call_args_list[1][0][0]
            self.assertIn("ORDER BY EVENT_ID DESC LIMIT 1000", query)
            self.assertIn("NESTING_EVENT_TYPE <> 'STATEMENT'", query)
            self.assertIn("NESTING_EVENT_LEVEL = 0", query)
            self.assertIn("LEFT(SQL_TEXT, 20)", query)
            for column in ("ROWS_EXAMINED", "ROWS_SENT", "ROWS_AFFECTED", "NO_INDEX_USED", "NO_GOOD_INDEX_USED",
                           "CREATED_TMP_TABLES", "CREATED_TMP_DISK_TABLES", "SORT_MERGE_PASSES", "SELECT_FULL_JOIN",
                           "SELECT_SCAN", "LOCK_TIME", "TIMER_WAIT", "ERRORS", "WARNINGS"):
                self.assertIn(column, query)

    def test_consumers_off_ps_off_and_denial_have_one_reason(self):
        for engine in ("mysql", "mariadb"):
            session, _ = self.session(engine)
            good = {"performance_schema": "1", "current_consumer": "YES", "history_consumer": "YES",
                    "instrumented": "YES", "event_id": "40"}
            for step, reason in ((self.step([dict(good, performance_schema="0")]), "Performance Schema is off"),
                                 (self.step([dict(good, history_consumer="NO")]), "collection"),
                                 (self.step(errors=[{"code": 1142, "message": "secret"}]), "could not be read")):
                run = self.run_for()
                with mock.patch.object(session, "_helper", return_value=step):
                    self.assertIsNone(session._history_boundary(run))
                stats = run.units[0]["server_stats"]
                self.assertFalse(stats["available"])
                self.assertIn(reason, stats["reason"])
                self.assertIn("Server > Instruments", stats["reason"])
                self.assertNotIn("secret", json.dumps(stats))

    def test_meter_uses_innodb_age_and_counts_distinct_waiters_on_both_engines(self):
        for engine in ("mysql", "mariadb"):
            with self.subTest(engine=engine):
                session, fixture = self.session(engine)
                with mock.patch.object(session, "_helper", side_effect=[self.step([fixture["transaction"]]), self.step(fixture["waits"])]) as read:
                    session._refresh_transaction_meter()
                meter = session.status()["transaction_meter"]
                self.assertEqual((meter["age_source"], meter["age_seconds"], meter["rows_modified"], meter["blocking"]),
                                 ("innodb", 240, "1240", 3))
                self.assertEqual((meter["rows_locked"], meter["lock_structs"]), ("1243", "5"))
                self.assertIn("WHERE trx_mysql_thread_id = CONNECTION_ID() LIMIT 1", read.call_args_list[0][0][0])
                query = read.call_args_list[1][0][0]
                self.assertIn("INNODB_LOCK_WAITS", query)  # MySQL fixture is 5.7.
                self.assertIn("DISTINCT requesting_trx_id", query)
                self.assertIn("blocking_trx_id = 123 LIMIT 501", query)
        session.server_version, session.engine = "8.4.11", "mysql"
        with mock.patch.object(session, "_helper", side_effect=[self.step([fixture["transaction"]]), self.step(fixture["waits"])]) as read:
            session._refresh_transaction_meter()
        self.assertIn("BLOCKING_THREAD_ID = PS_CURRENT_THREAD_ID() LIMIT 501", read.call_args_list[1][0][0])
        self.assertNotIn("data_locks ", read.call_args_list[1][0][0])

    def test_meter_process_denied_retains_only_observed_age_and_does_not_leak_error(self):
        session, _ = self.session()
        with mock.patch("myflames.editor_insights.time.monotonic", return_value=100):
            session._transaction_seen_at = 70
            with mock.patch.object(session, "_helper", return_value=self.step(errors=[{"code": 1227, "message": "password=secret"}])) as read:
                session._refresh_transaction_meter()
            meter = session.status()["transaction_meter"]
        self.assertEqual(read.call_count, 1)
        self.assertEqual((meter["age_seconds"], meter["age_source"]), (30, "observed"))
        self.assertIsNone(meter["rows_modified"])
        self.assertIsNone(meter["blocking"])
        self.assertIn("PROCESS", meter["note"])
        self.assertNotIn("secret", json.dumps(meter))

    def test_meter_poll_is_single_flight_throttled_and_does_not_extend_idle(self):
        session, _ = self.session()
        last_used = session.last_used
        with mock.patch.object(session, "_refresh_transaction_meter") as read:
            with mock.patch("myflames.editor_insights.time.monotonic", return_value=100):
                session.run_lock.acquire()
                session.refresh_transaction_meter()
                session.run_lock.release()
                read.assert_not_called()
                session.refresh_transaction_meter()
                session.refresh_transaction_meter()
                self.assertEqual(read.call_count, 1)
            with mock.patch("myflames.editor_insights.time.monotonic", return_value=110):
                session.refresh_transaction_meter()
                self.assertEqual(read.call_count, 2)
        self.assertEqual(session.last_used, last_used)

    def test_meter_age_compares_both_operands_in_the_os_zone_whatever_the_session_zone(self):
        """trx_started is OS-local time (field_store_time_t's localtime_r:
        M/storage/innobase/handler/i_s.cc:339, Ma i_s.cc:226) while NOW() is
        in the session time_zone (M/sql/item_timefunc.cc:2462, Ma :2241). On
        a UTC host a -03:00 session read a 4-minute transaction as 0 s
        (GREATEST clamped -10560) and a +05:30 one as 5 h 34 min.
        CONVERT_TZ(UTC_TIMESTAMP(), '+00:00', 'SYSTEM') is OS-local in any
        session zone. The meter must not change the session's time_zone."""
        utc_now = datetime.datetime(2026, 11, 8, 15, 0, 0)
        # Each clock expression the meter could send, as the server evaluates it.
        clocks = {"NOW()": lambda os_zone, session_zone: utc_now + session_zone,
                  "CONVERT_TZ(UTC_TIMESTAMP(), '+00:00', 'SYSTEM')": lambda os_zone, session_zone: utc_now + os_zone}
        hours = lambda h: datetime.timedelta(hours=h)
        for engine in ("mysql", "mariadb"):
            for os_zone in (hours(0), hours(9)):
                for session_zone in (hours(-3), hours(5.5), os_zone):
                    session, fixture = self.session(engine)
                    started = utc_now + os_zone - datetime.timedelta(seconds=240)  # what INNODB_TRX prints
                    sent = []

                    def answer(sql, *args, **kwargs):
                        sent.append(sql)
                        if "INNODB_TRX" not in sql:
                            return self.step(fixture["waits"])
                        clock = re.search(r"TIMESTAMPDIFF\(SECOND, trx_started, (.+?)\)\) AS age_seconds", sql)
                        self.assertIsNotNone(clock, sql)
                        now = clocks[clock.group(1)](os_zone, session_zone)
                        age = max(0, int((now - started).total_seconds()))
                        return self.step([dict(fixture["transaction"], age_seconds=str(age))])
                    with mock.patch.object(session, "_helper", side_effect=answer):
                        session._refresh_transaction_meter()
                    with self.subTest(engine=engine, os_zone=os_zone, session_zone=session_zone):
                        self.assertEqual((session.transaction_meter["age_source"], session.transaction_meter["age_seconds"]),
                                         ("innodb", 240), "the age depends on the session's time_zone")
                        self.assertFalse([s for s in sent if "TIME_ZONE" in s.upper() or s.upper().startswith(ed.TAG.upper() + "SET")],
                                         "the meter changed the session's time_zone")

    def test_user_operations_wait_only_for_an_observation_and_never_hang(self):
        """run_lock held by a user operation still answers busy at once; a
        meter poll is waited for (ProcessTests covers that race through the
        real pipes), never started while a user operation waits, and a poll
        that outlives the bound ends in busy rather than a hung request."""
        from myflames import editor_insights
        self.assertGreater(editor_insights.OBSERVATION_WAIT, ed.HELPER_TIMEOUT,
                           "a user operation must outwait the poll's one read in flight")
        session, _ = self.session()
        session.run_lock.acquire()
        started = time.monotonic()
        self.assertFalse(session._acquire_run_lock(timeout=5))
        self.assertLess(time.monotonic() - started, 1, "a user operation's hold is not an observation")
        session.run_lock.release()
        with session.lock:
            session._users_waiting = 1
        with mock.patch.object(session, "_refresh_transaction_meter") as read:
            session.refresh_transaction_meter()
        read.assert_not_called()
        self.assertFalse(session.run_lock.locked())
        with session.lock:
            session._users_waiting = 0
            session.run_lock.acquire()
            session._observing = True
        self.assertFalse(session._acquire_run_lock(timeout=0.2))
        self.assertEqual(session._users_waiting, 0)
        with session.lock:
            session._observing = False
            session.run_lock.release()
        self.assertTrue(session._acquire_run_lock(timeout=0.2))
        session.run_lock.release()

    def test_only_statements_that_may_end_the_transaction_restart_its_observed_age(self):
        """The observed age (no PROCESS) is a lower bound, so a statement that
        may have ended the transaction restarts it and one that cannot keeps
        it. ROLLBACK TO SAVEPOINT is classified ROLLBACK but keeps the
        transaction (SQLCOM_ROLLBACK_TO_SAVEPOINT); a failed COMMIT or
        ROLLBACK either changed nothing or left no transaction open, which the
        state read after the run shows; a parse error ran nothing."""
        cases = (
            ("COMMIT", "ok", (), True), ("ROLLBACK", "ok", (), True), ("ROLLBACK AND CHAIN", "ok", (), True),
            ("COMMIT", "stopped", (1317,), True), ("BEGIN", "ok", (), True), ("SET autocommit = 1", "ok", (), True),
            ("ROLLBACK TO SAVEPOINT keep", "ok", (), False), ("ROLLBACK WORK TO keep", "ok", (), False),
            ("rollback /* back */ to savepoint `keep`", "ok", (), False),
            ("ROLLBACK TO SAVEPOINT gone", "error", (1305,), False),
            ("SAVEPOINT keep", "ok", (), False), ("RELEASE SAVEPOINT keep", "ok", (), False),
            ("COMMIT", "error", (1399,), False), ("ROLLBACK", "error", (1399,), False),
            ("COMMIT WORK RELEASE NOW", "error", (1064,), False),
            ("CREATE TABLEE t (id INT)", "error", (1064,), False),
            # A failed BEGIN may have committed, and on MariaDB opened a new one.
            ("START TRANSACTION READ WRITE", "error", (1290,), True),
            # DDL commits before it can fail.
            ("CREATE TABLE t (id INT)", "error", (1050,), True),
            ("SELECT 1", "ok", (), False), ("UPDATE t SET v = 1 WHERE id = 1", "error", (1205,), False),
            ("COMMIT", "not_run", (), False), ("COMMIT", "session_ended", (), False),
            # Several server statements in one client statement: each part counts,
            # and an error cannot say which part ran.
            ("DELIMITER $$\nCOMMIT; START TRANSACTION $$", "error", (1064,), True),
            ("DELIMITER $$\nROLLBACK TO SAVEPOINT a; COMMIT $$", "ok", (), True),
            ("DELIMITER $$\nSAVEPOINT a; ROLLBACK WORK TO a $$", "ok", (), False),
        )
        for sql, status, codes, expected in cases:
            with self.subTest(sql=sql, status=status, codes=codes):
                units = ed.plan_statements(sql)
                ed.classify_units(units, True, sql)
                self.assertEqual(len(units), 1)
                units[0]["status"] = status
                errors = [{"code": code, "message": "x"} for code in codes]
                self.assertIs(ed.may_replace_transaction(units[0], errors), expected)

    def test_commit_clears_age_and_meter_and_wait_cap_is_explicit(self):
        session, fixture = self.session()
        waits = [{"waiting_id": str(n)} for n in range(501)]
        with mock.patch.object(session, "_helper", side_effect=[self.step([fixture["transaction"]]), self.step(waits)]):
            session._refresh_transaction_meter()
        self.assertEqual(session.transaction_meter["blocking"], 500)
        self.assertTrue(session.transaction_meter["blocking_truncated"])
        session.in_transaction = False
        with mock.patch.object(session, "_helper") as read:
            session._refresh_transaction_meter()
            read.assert_not_called()
        self.assertIsNone(session.status()["transaction_meter"])
        self.assertIsNone(session._transaction_seen_at)


class _Stdin(object):
    def __init__(self):
        self.stdin = io.BytesIO()


def replay_session(name, chunk_seed=7, crlf=False, chunk_sizes=None):
    """A session whose steps are rebuilt with the module's framing, fed the
    recorded stdout and stderr of fixture *name* in random-size chunks."""
    data = json.loads((FIXTURES / (name + ".json")).read_text(encoding="utf-8"))
    session = ed.EditorSession("t", "k", {"host": "h", "port": 1, "user": "u"})
    session.proc = _Stdin()
    session.delimiter = "__mfcafe0123_"
    session._write("DELIMITER %s\n" % session.delimiter)
    steps = []
    for item in data["steps"]:
        # Replay historical client stdout/stderr captures with their original unguarded framing.
        steps.append(session._send(item["kind"], item["send"], limit=item["limit"], results=item["results"],
                                   kill_ok=item["kind"] == "user" and item["limit"] is not None,
                                   charset_guard=False))
    rng = random.Random(chunk_seed)

    def chunks(text):
        at = 0
        while at < len(text):
            size = rng.choice(chunk_sizes or (1, 3, 17, 64, 500, 4096))
            yield text[at:at + size]
            at += size
    stdout, stderr = data["stdout"], data["stderr"]
    if crlf:
        stdout, stderr = stdout.replace("\n", "\r\n"), stderr.replace("\n", "\r\n")
    from collections import deque
    out = deque(chunks(stdout))
    err = deque(chunks(stderr))
    # Interleave the two pipes the way two reader threads might.
    while out or err:
        with session.lock:
            if out and (not err or rng.random() < 0.7):
                session._feed_stdout(out.popleft())
            else:
                session._feed_stderr(err.popleft())
    return session, steps, data


def rows_of(step, index=0):
    return [e for e in step.entries if e["type"] == "rows"][index]


class ReplayTests(unittest.TestCase):
    """Parsing real client output (both clients)."""

    def test_framing_matches_the_recorded_stdin(self):
        for name in ("mysql-8.4-client-session", "mariadb-11.4-client-session", "mysql-8.4-client-kill"):
            with self.subTest(name=name):
                session, steps, data = replay_session(name)
                sent = session.proc.stdin.getvalue().decode("utf-8")
                sent = sent.replace("; " + session.statement_tag, ";").replace(session.statement_tag, "")
                self.assertEqual(sent, data["stdin"])

    def test_session_capture(self):
        for name in ("mysql-8.4-client-session", "mariadb-11.4-client-session"):
            for seed in (1, 7, 42):
                with self.subTest(name=name, seed=seed):
                    self._check_session(name, seed)

    def _check_session(self, name, seed):
        session, steps, data = replay_session(name, seed)
        mariadb = "mariadb" in name
        self.assertTrue(all(s.marker for s in steps), [s.send for s in steps if not s.marker])
        # Every block but the last is closed by the next echo; the last helper by its summary.
        self.assertTrue(all(s.closed for s in steps))
        self.assertEqual(session.notes, [])
        hello = session._helper_row(steps[0])
        self.assertEqual(hello["myflames_editor"], "f00d")
        self.assertTrue(int(hello["connection_id"]) > 0)
        self.assertEqual("MariaDB" in hello["version"], mariadb)
        self.assertEqual(steps[1].entries, [{"type": "ok", "affected_rows": 0, "warnings": 0, "info": None}])
        values = rows_of(steps[2])
        names = [c["name"] for c in values["columns"]]
        row = dict(zip(names, values["rows"][0]))
        self.assertEqual(names.count("dup"), 2)
        self.assertEqual(values["rows"][0][names.index("dup")], "")
        self.assertEqual(values["rows"][0][len(names) - 1 - names[::-1].index("dup")], "second")
        self.assertIsNone(row["n"])                     # SQL NULL
        self.assertEqual(row["e"], "")                  # empty string
        self.assertEqual(row["s"], "NULL")              # the string 'NULL'
        self.assertEqual(row["b"], "0x00FF41")          # binary as hex
        self.assertEqual(row["emptybin"], "0x")
        self.assertEqual(row["big"], "18446744073709551615")
        self.assertEqual(row["dt"], "2024-01-02 03:04:05")
        self.assertEqual(row["esc"], 'x<y&"z">')
        self.assertEqual(row["ml"], "multi\nline")
        self.assertEqual(row["tb"], "tab\there")
        self.assertEqual(row["uni"], "café \U0001F600")
        self.assertEqual(values["server_rows"], 1)
        self.assertEqual(steps[3].entries[0]["type"], "ok")
        self.assertEqual(rows_of(steps[4])["rows"], [["5"]])        # SET @x persisted
        insert = steps[7].entries[0]
        self.assertEqual((insert["affected_rows"], insert["info"]), (2, "Records: 2  Duplicates: 0  Warnings: 0"))
        update = steps[8].entries[0]
        self.assertEqual((update["affected_rows"], update["info"]), (2, "Rows matched: 2  Changed: 2  Warnings: 0"))
        self.assertEqual(rows_of(steps[9])["rows"], [["2"]])        # ROW_COUNT() of the UPDATE
        empty = rows_of(steps[10])
        self.assertEqual((empty["columns"], empty["rows"], empty["server_rows"]), ([], [], 0))
        division = rows_of(steps[11])
        self.assertEqual((division["rows"], division["warnings"]), ([[None]], 1))
        self.assertEqual(rows_of(steps[12])["rows"][0][1:], ["1365", "Division by 0"])  # SHOW WARNINGS still sees it
        self.assertEqual([(e["code"], e["sqlstate"]) for e in steps[13].errors], [(1146, "42S02")])
        self.assertEqual(steps[13].entries, [])
        syntax = steps[14].errors[0]
        self.assertEqual(syntax["code"], 1064)
        self.assertTrue(syntax["message"].endswith("near '' at line 2"))
        call = steps[17]
        self.assertEqual([e["type"] for e in call.entries], ["rows", "rows", "ok"])
        self.assertEqual([rows_of(call, 0)["rows"], rows_of(call, 1)["rows"]], [[["1"]], [["2"]]])
        self.assertEqual(rows_of(steps[18])["rows"], [["3"]])
        probe = steps[19]
        if mariadb:
            self.assertEqual(probe.errors[0]["code"], 1305)
        else:
            self.assertEqual(session._helper_row(probe)["consumer"], "YES")
        status = session._helper_row(steps[20])
        self.assertEqual(status["myflames_editor"], "a1b2c3")
        self.assertEqual(status["connection_id"], hello["connection_id"])
        self.assertEqual("in_transaction" in status, mariadb)
        # Errors carry the line of their statement, so no error lands on another step.
        for step in steps:
            for error in step.errors:
                self.assertTrue(step.first_line <= error["line"] <= step.marker_line)

    def test_kill_while_rows_stream(self):
        for name in ("mysql-8.4-client-kill", "mariadb-11.4-client-kill"):
            with self.subTest(name=name):
                session, steps, data = replay_session(name)
                big = rows_of(steps[1])
                self.assertEqual(len(big["rows"]), 100)
                self.assertTrue(big["truncated"])
                self.assertEqual(big["stopped"], "row_limit")
                self.assertTrue(steps[1].kill_requested)
                self.assertGreater(big["server_rows"], 100)
                self.assertEqual([e["code"] for e in steps[1].errors], [1317])
                self.assertEqual(rows_of(steps[2])["rows"], [["0"]])
                self.assertTrue(all(s.marker and s.closed for s in steps))

    def test_crlf_recordings_including_split_crlf_pairs(self):
        """Converted recordings, not native Windows captures; raw value LF
        also becomes CRLF in this conversion and must stay that way."""
        for name in ("mysql-8.4-client-session", "mariadb-11.4-client-session",
                     "mysql-8.4-client-kill", "mariadb-11.4-client-kill"):
            _, original, _ = replay_session(name)
            for sizes in (None, (1,)):
                with self.subTest(name=name, sizes=sizes):
                    session, steps, _ = replay_session(name, crlf=True, chunk_sizes=sizes)
                    self.assertFalse(session.ended, session.notes)
                    self.assertEqual(session.notes, [])
                    self.assertTrue(all(s.marker and s.closed for s in steps))
                    for expected, actual in zip(original, steps):
                        entries = json.loads(json.dumps(expected.entries))
                        for entry in entries:
                            if entry["type"] == "rows":
                                entry["rows"] = [[v.replace("\n", "\r\n") if v is not None else None
                                                  for v in row] for row in entry["rows"]]
                        self.assertEqual(actual.entries, entries)
                        self.assertEqual(actual.errors, expected.errors)
                        self.assertEqual(actual.kill_requested, expected.kill_requested)

    def test_mariadb_late_echo_after_an_error(self):
        """The MariaDB client writes an error before flushing the failed
        statement's echo; on separate pipes the echo just arrives later."""
        session = ed.EditorSession("t", "k", {"host": "h", "port": 1, "user": "u"})
        session.proc = _Stdin()
        session.delimiter = "__d_"
        session._write("DELIMITER __d_\n")
        bad = session._send("user", "SELECT * FROM nope")
        good = session._send("user", "SELECT 2")
        with session.lock:
            session._feed_stderr("ERROR 1146 (42S02) at line %d: Table 'test.nope' doesn't exist\n" % bad.first_line)
            session._feed_stderr("ERROR at line %d: %s\n" % (bad.marker_line, "DELIMITER must be followed by x"))
        self.assertTrue(bad.marker)
        self.assertEqual(bad.errors[0]["code"], 1146)
        self.assertFalse(bad.closed)
        with session.lock:
            session._feed_stdout("--------------\nSELECT * FROM nope\n--------------\n\n"
                                 "--------------\nSELECT 2\n--------------\n\n<?xml version=\"1.0\"?>\n\n"
                                 "<resultset statement=\"SELECT 2\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-"
                                 "instance\">\n  <row>\n\t<field name=\"2\">2</field>\n  </row>\n</resultset>\n"
                                 "1 row in set\n\n")
        self.assertTrue(bad.closed)
        self.assertEqual(bad.entries, [])
        self.assertEqual(rows_of(good)["rows"], [["2"]])

    def test_multi_line_error_message(self):
        session = ed.EditorSession("t", "k", {"host": "h", "port": 1, "user": "u"})
        session.proc = _Stdin()
        session.delimiter = "__d_"
        session._write("DELIMITER __d_\n")
        step = session._send("user", "SELECT 'a\nb' FRM t")
        with session.lock:
            session._feed_stderr("ERROR 1064 (42000) at line %d: You have an error near 'FRM t\nmore' at line 2\n"
                                 "ERROR at line %d: DELIMITER must be followed by" % (step.first_line,
                                                                                      step.marker_line))
            self.assertFalse(step.marker)
            session._feed_stderr(" a 'delimiter' character or string\n")
        self.assertTrue(step.marker)
        self.assertEqual(step.errors[0]["message"], "You have an error near 'FRM t\nmore' at line 2")


class ResultBudgetTests(unittest.TestCase):
    """Exercise real streaming parsing and exported snapshots, without a server."""

    def setUp(self):
        self.session = ed.EditorSession("t", "k", {"host": "h", "port": 1, "user": "u"})
        self.session.proc = _Stdin()
        self.session.delimiter = "__d_"
        sql = "SELECT 1; SELECT 2"
        self.units = ed.plan_statements(sql)
        self.run = ed.Run(self.units, ed.MAX_LIMIT, None, sql, ed.Offsets(sql), "all")
        self.session.run = self.run

    def send(self, index=0, kill_ok=False):
        step = self.session._send("user", self.units[index]["send"], unit=index,
                                  limit=ed.MAX_LIMIT, kill_ok=kill_ok)
        self.feed("--------------\n" + step.send + "\n--------------\n\n")
        return step

    def feed(self, text, chunk_size=4096):
        with self.session.lock:
            for start in range(0, len(text), chunk_size):
                self.session._feed_stdout(text[start:start + chunk_size])
        self.assertFalse(self.session.ended, self.session.notes)

    def result(self, rows, names=None, newline="\n", chunk_size=4096):
        def escape(value):
            return value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
        fields = []
        for row in rows:
            names = names if names is not None else ["c%d" % i for i in range(len(row))]
            fields.append(newline + "  <row>" + newline)
            for name, value in zip(names, row):
                field = '\t<field name="%s"' % escape(name)
                field += ' xsi:nil="true" />' if value is None else ">%s</field>" % escape(value)
                fields.append(field + newline)
            fields.append("  </row>" + newline)
        self.feed(ed.XML_HEAD.replace("\n", newline) + "SELECT 1" + ed.XML_HEAD_END +
                  "".join(fields) + "</resultset>" + newline +
                  ("%d rows in set" % len(rows)) + newline * 2, chunk_size)

    def test_explain_duckdb_error_mapping_preserves_server_detail(self):
        from myflames.live import ALISQL_DUCKDB_PLAN_ERROR
        raw = '[DuckDB] Parser Error: syntax error at or near "FORMAT"'
        for engine, version, code, message, mapped in (
                ("mysql", "8.0.44-3-alisql-dev", 7501, raw, True),
                ("mariadb", "11.8.10-MariaDB", 7501, raw, False),
                ("mysql", "8.4.0", 1064, "syntax error", False)):
            with self.subTest(engine=engine, version=version):
                self.setUp()
                self.session.engine, self.session.server_version = engine, version
                plan = ed._plan_run({"sql": "SELECT 1", "explain_format": "json"}, self.session)
                self.units = plan["units"]
                self.run = ed.Run(self.units, ed.MAX_LIMIT, None, plan["text"], plan["offsets"], plan["scope"])
                self.session.run = self.run
                unit = self.units[0]
                unit["status"] = "error"
                step = self.send()
                with self.session.lock:
                    self.session._feed_stderr("ERROR %d (HY000) at line %d: %s\n" % (code, step.first_line, message))
                result = self.session._snapshot(self.run)["results"][0]
                self.assertEqual(result["message"], ALISQL_DUCKDB_PLAN_ERROR if mapped else message)
                self.assertEqual(result.get("detail"), "ERROR 7501 (HY000): " + message if mapped else None)
                unit.pop("explain_prefix")
                self.assertEqual(self.session._snapshot(self.run)["results"][0]["message"], message)

    def test_null_and_empty_cells_are_bounded_across_sets_and_statements(self):
        for value in (None, ""):
            with self.subTest(value=value):
                self.setUp()
                first = self.send()
                self.result([[value] * 1000] * 60)
                second = self.send(1)
                self.result([[value] * 1000] * 60)
                self.result([[value] * 1000] * 60)
                self.assertEqual(len(rows_of(first)["rows"]), 60)
                limited = rows_of(second)
                self.assertEqual(len(limited["rows"]), 40)
                self.assertEqual(len(second.entries), 1)
                self.assertEqual(self.run.cells, ed.RESULT_CELL_CAP)
                self.assertGreater(self.run.retained, self.run.cells * 64)
                self.assertLessEqual(self.run.retained, ed.RESULT_MEMORY_CAP)
                self.assertTrue(limited["truncated"])
                self.assertEqual(limited["stopped"], "size_limit_read")
                self.assertEqual(limited["budget_reason"], "cell_limit")
                snap = self.session._snapshot(self.run)
                self.assertIn("cell limit", snap["results"][1]["label"])
                self.assert_exportable(snap)

    def assert_exportable(self, snapshot):
        from myflames import ui
        for result in snapshot["results"]:
            if result["type"] != "rows":
                continue
            for ascii_only in (True, False):
                body = json.dumps({"format": "json", "result": result}, ensure_ascii=ascii_only).encode("utf-8")
                self.assertLess(len(body), ui.MAX_BODY)
            ed.export_result("json", result)

    def test_serialized_budget_counts_json_escaping_unicode_and_column_names(self):
        for value in ("\x01" * 120000, "\\\"" * 120000, "\U0001f600" * 60000):
            with self.subTest(kind=repr(value[:2])):
                self.setUp()
                step = self.send()
                self.result([[value]] * 4, names=["\x01\U0001f600" * 1000])
                self.result([[value]] * 12, names=["\x01\U0001f600" * 1000])
                self.assertFalse(rows_of(step)["truncated"])
                entry = rows_of(step, 1)
                self.assertTrue(entry["truncated"])
                self.assertEqual(entry["stopped"], "size_limit_read")
                self.assertEqual(entry["budget_reason"], "byte_limit")
                self.assertLessEqual(self.run.serialized, ed.RESULT_BYTE_CAP)
                self.assertLess(len(entry["rows"]), 12)
                self.assert_exportable(self.session._snapshot(self.run))

    def test_column_metadata_alone_can_exhaust_serialized_budget(self):
        step = self.send()
        self.result([[""]], names=["\x01\U0001f600" * 400000])
        entry = rows_of(step)
        self.assertEqual(entry["rows"], [])
        self.assertEqual(entry["columns"], [])
        self.assertEqual(entry["budget_reason"], "byte_limit")
        self.assert_exportable(self.session._snapshot(self.run))

    def test_container_overhead_can_exhaust_memory_before_text_bytes(self):
        step = self.send(kill_ok=True)
        with mock.patch.object(ed, "RESULT_MEMORY_CAP", 3000):
            self.result([[None, ""]] * 20)
        entry = rows_of(step)
        self.assertTrue(entry["truncated"])
        self.assertEqual(entry["stopped"], "size_limit")
        self.assertEqual(entry["budget_reason"], "memory_limit")
        self.assertTrue(step.kill_requested)
        self.assertGreater(len(entry["rows"]), 0)
        self.assertLess(self.run.retained, 3000)

    def test_result_set_budget_includes_empty_sets_and_ok_packets(self):
        for kind in ("empty", "ok", "rows"):
            with self.subTest(kind=kind):
                self.setUp()
                step = self.send()
                for _ in range(ed.RESULT_SET_CAP + 10):
                    if kind == "ok":
                        self.feed("Query OK, 0 rows affected\n\n")
                    else:
                        self.result([] if kind == "empty" else [[None]])
                self.assertEqual(len(step.entries), ed.RESULT_SET_CAP)
                notice = step.entries[-1]
                self.assertTrue(notice["truncated"])
                self.assertEqual(notice["stopped"], "size_limit_read")
                self.assertEqual(notice["budget_reason"], "result_limit")
                self.assertIn("result-set limit", self.session._snapshot(self.run)["results"][-1]["label"])
                # A budget does not poison the state helper, even in this run.
                helper = self.session._send("helper", "SELECT 2", results=1)
                self.feed("--------------\nSELECT 2\n--------------\n\n")
                self.result([["2"]])
                self.assertTrue(helper.closed)
                self.assertEqual(rows_of(helper)["rows"], [["2"]])

    def test_crlf_framing_preserves_raw_cr_lf_in_values_and_names(self):
        self.send()
        value = "a\rb\r\nc\n\r<>&\""
        name = "column\r\nname"
        self.result([[value, None, ""]], names=[name, "n", "e"], newline="\r\n", chunk_size=1)
        entry = rows_of(self.run.steps[0])
        self.assertEqual(entry["rows"], [[value, None, ""]])
        self.assertEqual(entry["columns"][0]["name"], name)

    def test_oversized_complete_row_is_dropped_even_in_one_chunk(self):
        step = self.send()
        with mock.patch.object(ed, "ROW_CHAR_CAP", 100):
            self.result([["a" * 150]], chunk_size=4096)
        entry = rows_of(step)
        self.assertEqual(entry["rows"], [])
        self.assertEqual(entry["columns"], [])
        self.assertTrue(entry["truncated"])
        self.assertEqual(entry["stopped"], "size_limit_read")


class PlanTests(unittest.TestCase):
    def test_index_audit_target_comes_from_one_parsed_clause(self):
        cases = [
            ("ALTER TABLE `s`.`t` ALTER INDEX `i``x` INVISIBLE", 'i`x'),
            ("ALTER TABLE s.t ALTER INDEX i VISIBLE", 'i'),
            ("ALTER TABLE s.t ALTER INDEX i IGNORED", 'i'),
            ("ALTER TABLE s.t ALTER INDEX i NOT IGNORED", 'i'),
            ("ALTER TABLE s.t DROP INDEX i", 'i'),
            ("ALTER TABLE s.t DROP PRIMARY KEY", 'PRIMARY'),
            ("ALTER TABLE s.t /* DROP INDEX wrong */ DROP INDEX `right`", 'right'),
            ("ALTER TABLE s.t ADD COLUMN n INT COMMENT 'DROP INDEX fake'", None),
            ("ALTER TABLE s.t DROP INDEX i, DROP INDEX j", None),
            ("ALTER TABLE s.t ALTER INDEX i INVISIBLE, ADD COLUMN c INT", None),
        ]
        for sql, expected in cases:
            with self.subTest(sql=sql):
                units = ed.plan_statements(sql)
                self.assertEqual(ed._alter_index_name(ed._alter_unit({'units': units})), expected)
        self.assertIsNone(ed._alter_index_name(None))

    def test_splitting_and_what_is_sent(self):
        units = ed.plan_statements("-- note\nSELECT 1;  \n/* keep */ SELECT 2 -- tail\n;\n"
                                   "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END//\n"
                                   "DELIMITER ;\nCALL p()")
        self.assertEqual([u["send"] for u in units],
                         ["SELECT 1", "/* keep */ SELECT 2 -- tail",
                          "CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END", "CALL p()"])
        self.assertEqual(units[0]["lead"], len("-- note\n"))
        self.assertEqual(units[0]["text"], "-- note\nSELECT 1")

    def test_refusals(self):
        cases = {
            "SELECT 'unclosed": "invalid_statement",
            "SELECT 1 \\! ls": "invalid_statement",
            "/* c */ delimiter $$": "invalid_statement",
            "SELECT $tag$ x $tag$": "invalid_statement",
            "SELECT 'a\x00b'": "invalid_statement",
            "SELECT /*+ \\C latin1 */ 1": "invalid_statement",
            "SELECT /*+ \\d */ 1": "invalid_statement",
            "SET sql_mode = 'NO_BACKSLASH_ESCAPES';\nSELECT 'a\\'b'": "invalid_statement",
            "   ": "empty",
            "-- only a comment": "empty",
        }
        for sql, code in cases.items():
            with self.subTest(sql=sql):
                with self.assertRaises(ed.EditorError) as caught:
                    ed.plan_statements(sql)
                self.assertEqual(caught.exception.code, code)

    def test_delimiter_command_prefix_cannot_reach_the_client(self):
        # The shared splitter recognizes the client's nine-character command
        # prefix on a fresh line. The editor must also reject it after ';'.
        for command in ("delimiterfoo", "DELIMITER_", "delimiter//"):
            with self.subTest(command=command):
                with self.assertRaises(ed.EditorError) as caught:
                    ed.plan_statements("SELECT 0; " + command + " //\nSELECT 1//")
                self.assertEqual(caught.exception.code, "invalid_statement")

    def test_custom_delimiter_cannot_hide_a_mode_change_in_one_unit(self):
        for change in ("SET sql_mode = 'NO_BACKSLASH_ESCAPES'", "CALL change_mode()",
                       "SET `sql_mode` = 'NO_BACKSLASH_ESCAPES'"):
            with self.subTest(change=change):
                # Both token readings are closed, but disagree about whether
                # the DELETE is SQL or part of the quoted value.
                sql = "DELIMITER //\nSELECT 0; " + change + "; SELECT 'a\\'; DELETE FROM t; -- '//"
                with self.assertRaises(ed.EditorError) as caught:
                    ed.plan_statements(sql)
                self.assertEqual(caught.exception.code, "invalid_statement")
        # A single statement is parsed entirely with the known current mode;
        # reading sql_mode beside an escaped quote must remain valid.
        sql = "SELECT @@sql_mode, 'a\\'b'"
        unit = ed.plan_statements(sql, engine="mysql", server_version="8.4.0",
                                  identity_bound=True, sql_mode="", client_engine="mysql")[0]
        self.assertEqual(unit["send"], sql)
        self.assertTrue(unit["client_status_sync"])

    def test_backslash_reading(self):
        # NBE on the server does not establish the client's status bit.
        for escaping in (False, True):
            with self.assertRaises(ed.EditorError):
                ed.plan_statements("SELECT 'a\\'; SELECT 2", escaping)
        self.assertEqual([u["send"] for u in ed.plan_statements(r"SELECT 'C:\logs'; SELECT 2", False)],
                         [r"SELECT 'C:\logs'", "SELECT 2"])

    def test_offsets_are_utf16_for_the_ui(self):
        text = "SELECT '\U0001F600'; SELECT 2"
        offsets = ed.Offsets(text)
        second = text.index("SELECT 2")
        self.assertEqual(offsets.to_js(second), second + 1)
        self.assertEqual(offsets.to_py(second + 1), second)
        self.assertEqual(offsets.to_py(9), 8)       # inside the surrogate pair: the character itself
        units = ed.plan_statements(text)
        self.assertEqual(offsets.to_js(units[1]["start"]), second + 1)

    def test_error_position(self):
        sql = "SELECT 1;\nSELECT x FROM\n  t WHERE"
        units = ed.plan_statements(sql)
        offsets = ed.Offsets(sql)
        pos = ed.error_position("... near '' at line 2", units[1], offsets)
        self.assertEqual((pos["offset"], pos["line"], pos["exact"]), (len(sql), 3, True))
        pos = ed.error_position("... near 'WHERE' at line 2", units[1], offsets)
        self.assertEqual((pos["offset"], pos["line"], pos["column"]), (sql.index("WHERE"), 3, 5))
        pos = ed.error_position("Table 't' doesn't exist", units[1], offsets)
        self.assertEqual((pos["offset"], pos["exact"]), (units[1]["start"], False))

    def test_planning_reuses_one_scanner_cache_for_the_big_statement(self):
        # Work-count proof of the shared planning cache: every lexer call
        # during one plan must receive the caller's cache, equal scans are
        # shared (the big statement is scanned once per pass, not once per
        # phase), and planning the same text again adds no cache entry.
        # Dropping the cache anywhere would rescan the big statement.
        row = "(1, '" + "v" * 22000 + "')"
        sql = ("INSERT INTO t (id, v) VALUES\n%s;\nALTER USER u IDENTIFIED BY 'pw'"
               % ",\n".join([row] * 10))
        context = dict(engine="mysql", server_version="8.4.11", identity_bound=True,
                       sql_mode="STRICT_ALL_TABLES", client_engine="mysql")
        real_lex = dbops.lex_sql
        seen_caches, big_results = [], []

        def checking(sql_text, *args, **kwargs):
            result = real_lex(sql_text, *args, **kwargs)
            seen_caches.append(kwargs.get("_cache"))
            if len(sql_text) > 1024:
                big_results.append(result)
            return result

        cache = {}
        with mock.patch.object(dbops, "lex_sql", checking):
            units = ed.plan_statements(sql, _cache=cache, **context)
            ed.classify_units(units, True, sql, engine="mysql",
                              server_version="8.4.11", _cache=cache)
        self.assertTrue(seen_caches)
        self.assertTrue(all(entry is cache for entry in seen_caches))
        # Only the framing pass, its server pass and the executable-comment
        # check scan the big statement; equal scans share one result.
        self.assertLessEqual(len({id(result) for result in big_results}), 4)
        entries = len(cache)
        with mock.patch.object(dbops, "lex_sql", checking):
            units2 = ed.plan_statements(sql, _cache=cache, **context)
        self.assertEqual([unit["send"] for unit in units2], [unit["send"] for unit in units])
        self.assertEqual(len(cache), entries)

    def test_conditional_sql_flag_reads_the_unit_tokens_without_a_rescan(self):
        # conditional_sql comes from the unit's own token spans: planning a
        # comment-free big statement costs exactly one unframed server scan
        # (the executable-comment check), never a second one for the flag.
        row = "(1, '" + "v" * 22000 + "')"
        sql = ("INSERT INTO t (id, v) VALUES\n%s;\n/*! SELECT 1 */"
               % ",\n".join([row] * 10))
        context = dict(engine="mysql", server_version="8.4.11", identity_bound=True,
                       sql_mode="STRICT_ALL_TABLES", client_engine="mysql")
        real_lex = dbops.lex_sql
        unframed_server = []

        def checking(sql_text, *args, **kwargs):
            client = args[4] if len(args) > 4 else kwargs.get("client", False)
            if len(sql_text) > 1024 and not client and not kwargs.get("framing"):
                unframed_server.append(len(sql_text))
            return real_lex(sql_text, *args, **kwargs)

        with mock.patch.object(dbops, "lex_sql", checking):
            units = ed.plan_statements(sql, **context)
        self.assertEqual([unit["conditional_sql"] for unit in units], [False, True])
        self.assertLessEqual(len(unframed_server), 1)

    def test_mode_tracking_shortcuts_skip_the_token_walk_for_plain_dml(self):
        # A large plain INSERT has no assignment, variable, call or routine
        # word in its masked code: _unit_changes_mode and _next_sql_mode must
        # answer without the masked-token walk. A removed shortcut would call
        # finditer here and raise.
        rows = ",\n".join("(%d, 'v%d')" % (i, i) for i in range(3000))
        sql = "INSERT INTO t (a, b) VALUES\n%s" % rows
        unit = ed.plan_statements(sql, engine="mysql", server_version="8.4.11",
                                  identity_bound=True, sql_mode="", client_engine="mysql")[0]

        class _NoTokenWalk(object):
            def finditer(self, *args, **kwargs):
                raise AssertionError("token walk on a plain DML unit")

        with mock.patch.object(ed, "_MASKED_TOKEN", _NoTokenWalk()):
            self.assertFalse(ed._unit_changes_mode(unit, "mysql"))
            saved = {"saved_mode": "NO_BACKSLASH_ESCAPES"}
            self.assertEqual(ed._next_sql_mode(unit, saved, "mysql", True), unit["sql_mode"])
            self.assertEqual(saved, {})


class ModeChangeGuardTests(unittest.TestCase):
    def test_backtick_quoted_sql_mode_is_seen_as_a_mode_change(self):
        # Found live: a backtick-quoted `sql_mode` was masked in the guard's
        # code, so a later statement whose backslash quote reads differently
        # under NO_BACKSLASH_ESCAPES ran without the split/confirm guard.
        for first in ("SET SESSION `sql_mode` = 'NO_BACKSLASH_ESCAPES'",
                      "SET @@SESSION.`sql_mode` = 'NO_BACKSLASH_ESCAPES'",
                      "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'"):
            with self.subTest(first=first):
                with self.assertRaises(ed.EditorError) as caught:
                    ed.plan_statements(first + ";\nSELECT 'x\\'; DROP TABLE d.t; -- ';\n")
                self.assertEqual(caught.exception.code, "invalid_statement")


class ExportTests(unittest.TestCase):
    COLUMNS = [{"name": "id"}, {"name": "v"}, {"name": "b", "hex": True, "binary": True}]
    ROWS = [["1", None, "0x00FF"], ["2", "", "0x"], ["3", "NULL", None], ["4", 'a,"b"\r\nc\td \U0001F600', "0x41"],
            ["9223372036854775807", "=SUM(A1)", None], ["6", "back\\slash 'q'", None], ["7", "x|y\nz <b>*", None]]

    def export(self, fmt, **kw):
        return ed.export_result(fmt, {"columns": self.COLUMNS, "rows": self.ROWS}, **kw)["content"]

    def test_csv(self):
        text = self.export("csv")
        lines = text.split("\r\n")
        self.assertEqual(lines[0], "id,v,b")
        self.assertEqual(lines[1], "1,,0x00FF")          # NULL: empty, unquoted
        self.assertEqual(lines[2], '2,"",0x')            # empty string: ""
        self.assertEqual(lines[3], "3,NULL,")            # the string 'NULL'
        self.assertIn('4,"a,""b""\r\nc\td \U0001F600",0x41', text)
        self.assertTrue(text.endswith("\r\n"))
        guarded = self.export("csv", options={"formula_guard": True, "bom": True})
        self.assertTrue(guarded.startswith("﻿"))
        self.assertIn("'=SUM(A1)", guarded)
        import csv as csvmod
        parsed = list(csvmod.reader(io.StringIO(text, newline="")))
        self.assertEqual(parsed[4][1], 'a,"b"\r\nc\td \U0001F600')

    def test_tsv(self):
        text = self.export("tsv")
        self.assertIn('4\t"a,""b""\r\nc\td \U0001F600"\t0x41', text)

    def test_json(self):
        body = json.loads(self.export("json"))
        self.assertEqual(body["rows"][0], ["1", None, "0x00FF"])
        self.assertEqual(body["rows"][4][0], "9223372036854775807")
        self.assertEqual(body["columns"][2]["hex"], True)
        dup = ed.export_result("json", {"columns": ["a", "a"], "rows": [["1", "2"]]}, options={"objects": True})
        self.assertEqual(json.loads(dup["content"])["rows"], [{"a": "1", "a (2)": "2"}])

    def test_sql(self):
        text = ed.export_result("sql", {"columns": [{"name": "i`d", "type": "bigint"}, {"name": "v"},
                                                    {"name": "b", "hex": True, "binary": True}], "rows": self.ROWS},
                                table="t`x", schema="s", options={"rows_per_insert": 4})["content"]
        self.assertTrue(text.startswith("INSERT INTO `s`.`t``x` (`i``d`, `v`, `b`) VALUES\n  (1, NULL, X'00FF'),\n"))
        self.assertIn("(2, '', X'')", text)
        self.assertIn("(3, 'NULL', NULL)", text)
        self.assertIn("(4, _utf8mb4 X'%s', X'41')" % 'a,"b"\r\nc\td \U0001F600'.encode("utf-8").hex().upper(), text)
        self.assertIn("(9223372036854775807, '=SUM(A1)', NULL)", text)
        self.assertIn("_utf8mb4 X'%s'" % "back\\slash 'q'".encode("utf-8").hex().upper(), text)
        self.assertEqual(text.count("INSERT INTO"), 2)
        # Typed numeric, a value is unquoted only when it reads back as the same
        # text in any column: leading zeros, exponents and negative zero stay
        # quoted (the type may come from another table than the result's).
        typed = ed.export_result("sql", {"columns": [{"name": "n", "type": "int"}],
                                         "rows": [["7"], ["-12"], ["1.50"], ["0"], ["-0.5"], ["001"], ["1e3"], ["1."],
                                                  [".5"], ["-0"], ["-0.0"], ["+5"]]}, table="t", options={"rows_per_insert": 20})["content"]
        for kept in ("(7)", "(-12)", "(1.50)", "(0)", "(-0.5)"):
            self.assertIn(kept, typed)
        for quoted in ("('001')", "('1e3')", "('1.')", "('.5')", "('-0')", "('-0.0')", "('+5')"):
            self.assertIn(quoted, typed)
        # Without a numeric type, numbers are quoted (safe for any column).
        plain = ed.export_result("sql", {"columns": ["n"], "rows": [["5"]]}, table="t")["content"]
        self.assertIn("('5')", plain)
        with self.assertRaises(ValueError):
            ed.export_result("sql", {"columns": ["n"], "rows": [["5"]]})
        with self.assertRaises(ValueError):
            ed.export_result("sql", {"columns": ["n"], "rows": [["5"]]}, table="t", engine="oracle")

    def test_gate_11_hex_is_only_a_guess(self):
        """A text column holding '0xFF00FF' looks like binary; SQL export writes
        X'..' only for columns the caller marks binary."""
        result = {"columns": [{"name": "v", "hex": True}], "rows": [["0xFF00FF"], ["0x"]]}
        text = ed.export_result("sql", result, table="t")["content"]
        self.assertIn("('0xFF00FF')", text)
        self.assertIn("('0x')", text)
        result["columns"][0]["binary"] = True
        self.assertIn("(X'FF00FF')", ed.export_result("sql", result, table="t")["content"])

    def test_gate_12_results_fit_an_export_request(self):
        from myflames import ui
        self.assertLess(ed.RESULT_BYTE_CAP + 1024 * 1024, ui.MAX_BODY)
        self.assertLess(ed.ROW_CHAR_CAP, ed.RESULT_BYTE_CAP)

    def test_markdown(self):
        text = self.export("markdown")
        lines = text.splitlines()
        self.assertEqual(lines[0], "| id | v | b |")
        self.assertEqual(lines[2], "| 1 | *NULL* | 0x00FF |")
        self.assertEqual(lines[3], "| 2 |  | 0x |")
        self.assertIn("x\\|y<br>z &lt;b&gt;\\*", text)
        self.assertIn("back\\\\slash", text)

    def test_no_connection_details(self):
        for fmt in ed.EXPORT_FORMATS:
            out = ed.export_result(fmt, {"columns": ["a"], "rows": [["1"]]}, table="t")
            self.assertNotIn("password", json.dumps(out).lower())

    def test_bad_input(self):
        for bad in ({"columns": ["a"], "rows": [["1", "2"]]}, {"columns": [{"x": 1}], "rows": []},
                    {"columns": ["a"], "rows": [[{"x": 1}]]}, None):
            with self.assertRaises(ValueError):
                ed.export_result("csv", bad)
        with self.assertRaises(ValueError):
            ed.export_result("xml", {"columns": [], "rows": []})


class RedactionPersistenceTests(unittest.TestCase):
    """Persist the real history, saved-query and audit records without a client."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                              'MYFLAMES_SECRET_BACKEND': 'vault'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = WorkspaceStore(Path(self.temp.name) / 'workspace.sqlite3')

    def assert_stored_sql(self, sql, expected=None, secrets=()):
        run = types.SimpleNamespace(sql_text=sql, started_at='2026-11-23T00:00:00+00:00',
                                    kind='sql', scope='all')
        session = types.SimpleNamespace(tab_id='redaction', profile_id=None, name='Local',
                                        host='localhost', port=3306, engine='mysql')
        snapshot = {'counts': {'statements': 1, 'run': 0, 'rows': 0, 'affected_rows': 0},
                    'duration_ms': 0, 'state': 'error'}
        entry = ed.history_entry(run, snapshot, session)
        self.store.history_add(entry, ed.HISTORY_MAX_ENTRIES, ed.HISTORY_MAX_BYTES)
        saved = ed.saved_query_entry('Regression', '', sql, '', None)
        self.store.saved_query_save(saved, ed.SAVED_QUERY_MAX_ENTRIES, ed.SAVED_QUERY_MAX_BYTES)
        audit_id = dbops.record_outcome(self.store, 'editor_run', [sql], 'ui', 'refused',
                                       message=sql)
        audit = next(row for row in self.store.audit_records() if row['id'] == audit_id)
        actual = {'history': self.store.history_list()[0]['sql'],
                  'saved query': self.store.saved_query_list()[0]['sql'],
                  'audit statement': audit['statements'][0], 'audit message': audit['message']}
        for sink, value in actual.items():
            with self.subTest(sink=sink):
                if expected is not None:
                    self.assertEqual(value, expected)
                else:
                    self.assertIn('[redacted]', value)
                    for secret in secrets:
                        self.assertNotIn(secret, value)

    def test_gate65_adjacent_and_numeric_slash_urls_in_persisted_editor_text(self):
        cases = (
            ("SELECT 'mysql://app:pw1@db1,mysql://app:pw2@db2'",
             "SELECT 'mysql://app:[redacted]@db1,mysql://app:[redacted]@db2'"),
            ("SELECT 'mysql://reader@h1,mysql://admin:PW@h2'",
             "SELECT 'mysql://reader@h1,mysql://admin:[redacted]@h2'"),
            ("SELECT 'https://user@host?next=mysql://dbuser:secret@db'",
             "SELECT 'https://user@host?next=mysql://dbuser:[redacted]@db'"),
            ("SELECT 'mysql://app:2024/secret@db1:3306/shop'",
             "SELECT 'mysql://app:[redacted]@db1:3306/shop'"),
            ("SELECT 'https://[2001:db8::1]/users/alice@example.com'",
             "SELECT 'https://[2001:db8::1]/users/alice@example.com'"),
        )
        for sql, expected in cases:
            with self.subTest(sql=sql):
                self.assert_stored_sql(sql, expected)

    def test_gate65_secret_assignments_preserve_persisted_sql_clauses(self):
        cases = (
            ("UPDATE cfg SET s3_secret_key = 'abc' WHERE id = 1",
             "UPDATE cfg SET s3_secret_key = '[redacted]' WHERE id = 1"),
            ("INSERT INTO cfg SET s3_secret_key = 'abc' ON DUPLICATE KEY UPDATE is_admin = 1",
             "INSERT INTO cfg SET s3_secret_key = '[redacted]' ON DUPLICATE KEY UPDATE is_admin = 1"),
            ("SET GLOBAL wsrep_sst_auth = CONCAT('a', 'b')",
             "SET GLOBAL wsrep_sst_auth = [redacted]"),
        )
        for sql, expected in cases:
            with self.subTest(sql=sql):
                self.assert_stored_sql(sql, expected)

    def test_gate65_new_set_without_semicolon_in_persisted_editor_text(self):
        for prefix in ('SET GLOBAL max_connections = 500\n',
                       'DELIMITER //\nSET GLOBAL max_connections = 500//\n',
                       "SET GLOBAL s3_secret_key = 'first-secret'\n"):
            sql = prefix + "SET GLOBAL wsrep_sst_auth = CONCAT('second-secret', 'tail')"
            expected_prefix = prefix.replace("'first-secret'", "'[redacted]'")
            with self.subTest(prefix=prefix):
                self.assert_stored_sql(sql, expected_prefix + 'SET GLOBAL wsrep_sst_auth = [redacted]')

    def test_gate65_quoted_names_echoes_and_comment_markers_in_persisted_editor_text(self):
        cases = (
            ('SET GLOBAL "wsrep_sst_auth" = CONCAT(\'ansi-secret\', \'tail\')',
             'SET GLOBAL "wsrep_sst_auth" = [redacted]'),
            ('EXECUTE IMMEDIATE "SET GLOBAL wsrep_sst_auth = \'echo-secret\'"',
             'EXECUTE IMMEDIATE "SET GLOBAL wsrep_sst_auth = \'[redacted]\'"'),
            ('SET GLOBAL wsrep_sst_auth = /*!80000987654321*/',
             'SET GLOBAL wsrep_sst_auth = /*!80000[redacted]*/'),
            ("SELECT 2 */* it's */ 3; SET GLOBAL wsrep_sst_auth = CONCAT('marker-secret', 'tail')",
             "SELECT 2 */* it's */ 3; SET GLOBAL wsrep_sst_auth = [redacted]"),
        )
        for sql, expected in cases:
            with self.subTest(sql=sql):
                self.assert_stored_sql(sql, expected)
        # Diagnostic quote doubling is ambiguous: an unfinished literal may
        # include the suffix, but its secret must never survive in any sink.
        self.assert_stored_sql("near 'SET GLOBAL wsrep_sst_auth = 'echo-secret'' at line 1",
                               secrets=('echo-secret',))

    def test_comment_between_credential_tokens_never_persists_the_secret(self):
        secret = 'Zk9SecretOne'
        cases = (
            "CREATE USER 'app'@'%%'\n  IDENTIFIED WITH caching_sha2_password  -- default on 8.x\n  BY '%s';",
            "ALTER USER 'app'@'%%' IDENTIFIED BY  -- new password, ticket OPS-123\n  '%s';",
            "ALTER USER 'app'@'%%' IDENTIFIED BY /* rotated */ '%s'",
            "CHANGE REPLICATION SOURCE TO\n  SOURCE_HOST = 'db1',\n  SOURCE_PASSWORD = /* repl */ '%s',\n  SOURCE_SSL = 1",
            "CHANGE MASTER TO MASTER_HOST='db1',\n  MASTER_PASSWORD= -- repl account\n  '%s'",
            "SET PASSWORD FOR 'app'@'%%' = /* new */ '%s'",
            "CREATE USER u IDENTIFIED /*!80000 WITH caching_sha2_password */ BY '%s'",
            "ALTER USER u IDENTIFIED BY 'n3w' REPLACE /* old */ '%s'",
        )
        for template in cases:
            sql = template % secret
            with self.subTest(sql=sql):
                self.assert_stored_sql(sql, secrets=(secret,))

    def test_failed_credential_statement_stores_no_server_echo_text(self):
        # E1: the server's syntax-error echo can quote the credential in any
        # lc_messages language. The audit record keeps the error code prefix
        # plus a fixed sentence, never the server text.
        secret = 'Zk9SecretEcho'
        statement = "CREATE USER u IDENTIFIED WITH p BY '%s' REQUIRE SSL" % secret
        messages = (
            ("German",
             "Fehler in der SQL-Syntax. Bitte die korrekte Syntax im Handbuch nachschlagen "
             "bei 'BY '" + secret + " REQUIRE SSL' in Zeile 1"),
            ("Spanish",
             "Algo está equivocado en su sintax cerca 'BY '" + secret + " REQUIRE SSL' en la linea 1"),
            ("Japanese",
             "SQL構文エラーです。バージョンに対応するマニュアルを参照して正しい構文を確認してください。 : "
             "'BY '" + secret + " REQUIRE SSL' 付近 1 行目"),
            ("English with the client prefix",
             "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; check the manual that "
             "corresponds to your MySQL server version for the right syntax to use near 'BY '" + secret +
             " REQUIRE SSL' at line 1"),
        )
        for language, message in messages:
            with self.subTest(language=language):
                audit = dbops.AuditTrail(self.store, 'editor_run', 'ui',
                                         connection={"host": "db1", "port": 3306, "user": "admin"},
                                         password='the-connection-password')
                audit_id = audit.attempt([statement])
                audit.complete("error", outcome="error", error=1064, message=message)
                record = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                prefix = ("ERROR 1064 (42000) at line 1:" if language.startswith("English")
                          else "ERROR 1064:")
                self.assertEqual(record['message'], prefix + ' ' + dbops.CREDENTIAL_MESSAGE_OMITTED)
                for name, text in (("record", json.dumps(record)),
                                   ("audit_report", json.dumps(dbops.audit_report(self.store))),
                                   ("export json", json.dumps(dbops.audit_export(self.store, "json"))),
                                   ("export csv", json.dumps(dbops.audit_export(self.store, "csv")))):
                    self.assertNotIn(secret, text, name)
        # Controls: a statement without a credential keeps the server text,
        # and a successful run stores no transformed message.
        plain = "SELEC 1 FROM t WHERE a = 'x'"
        plain_message = ("You have an error in your SQL syntax; check the manual that corresponds to your "
                         "MySQL server version for the right syntax to use near 'SELEC 1' at line 1")
        audit = dbops.AuditTrail(self.store, 'editor_run', 'ui')
        plain_id = audit.attempt([plain])
        audit.complete("error", outcome="error", error=1064, message=plain_message)
        record = next(row for row in self.store.audit_records() if row['id'] == plain_id)
        self.assertEqual(record['message'], plain_message)
        audit = dbops.AuditTrail(self.store, 'editor_run', 'ui')
        ok_id = audit.attempt([statement])
        audit.complete("ok", outcome="completed")
        record = next(row for row in self.store.audit_records() if row['id'] == ok_id)
        self.assertEqual(record['status'], 'ok')
        self.assertIsNone(record['message'])
        self.assertNotIn(secret, json.dumps(record))

    def test_autosave_redaction_of_adjacent_comment_keywords_stays_linear(self):
        # P1: a shared 250 KB tab of adjacent keyword-holding comments (the
        # re-check's adj_block_set shape) is redacted by the session autosave
        # within budget, where per-keyword comment rescans took over 30 s.
        body = "SET/*" * 250
        unit = "/*" + body + "*/"
        sql = unit * ((250 * 1024) // len(unit)) + " password="
        state = {"tabs": [{"tab_id": "autosave", "sql": sql}]}
        began = time.monotonic()
        clean = validate_session_state(state)
        elapsed = time.monotonic() - began
        print('AUTOSAVE_TIMING adj_block_set %.6fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(2.0))
        self.assertEqual(clean["tabs"][0]["sql"], sql)


    def test_comment_marker_shapes_stay_within_redact_and_autosave_budgets(self):
        # P1b: the second security re-check timed these 250 KB shapes: the
        # line-comment scan searched for '\n' and '\r' separately (the search
        # for the missing kind scanned to the end of the text), and the
        # in-literal '*/' search ran past the literal's end. One '[\r\n]'
        # search per line comment and a literal-bounded '*/' search keep
        # dbops.redact and the autosave validation within budget.
        size = 250 * 1024
        unit = "'/*',"
        block_open_bs = "password \\ " + unit * (size // len(unit))
        rows, total, index = [], 0, 0
        while total < size:
            row = "(%d,'/var/log/app%d/*.log')" % (index, index)
            rows.append(row)
            total += len(row) + 2
            index += 1
        glob_paths = ("-- password rotation log paths\nINSERT INTO paths VALUES\n"
                      + ",\n".join(rows) + ";")
        head = ("/*!50530 SET @@SESSION.PSEUDO_SLAVE_MODE=1*/;\n"
                "/*!50003 SET @OLD_COMPLETION_TYPE=@@COMPLETION_TYPE,COMPLETION_TYPE=0*/;\n"
                "DELIMITER /*!*/;\n# at 4\n")
        parts, total, index = [head], len(head), 0
        while total < size:
            block = ("# at %d\n#261129 12:00:%02d server id 1  end_log_pos %d CRC32 0x%08x \t"
                     "Update_rows: table id 108 flags: STMT_END\n"
                     "### UPDATE `app`.`user_password_history`\n### WHERE\n###   @1=%d\n"
                     "###   @2='user%d'\n###   @3='$2y$10$abcdefghijklmnopqrstuv%d'\n"
                     "### SET\n###   @1=%d\n###   @2='user%d'\n###   @3='$2y$10$zyxwvutsrqponmlkjihgfe%d'\n"
                     % (200 + index * 310, index % 60, 500 + index * 310,
                        index * 2654435761 % 2 ** 32, index, index, index, index, index, index))
            parts.append(block)
            total += len(block)
            index += 1
        binlog_like = "".join(parts)
        shapes = {'block_open_bs': block_open_bs, 'glob_paths': glob_paths, 'binlog_like': binlog_like}
        for name, text in shapes.items():
            with self.subTest(shape=name):
                began = time.monotonic()
                dbops.redact(text)
                elapsed = time.monotonic() - began
                print('REDACT_TIMING %s %.6fs' % (name, elapsed), flush=True)
                self.assertLess(elapsed, _budget(2.0))
        began = time.monotonic()
        clean = validate_session_state({"tabs": [{"tab_id": "autosave", "sql": binlog_like}]})
        elapsed = time.monotonic() - began
        print('AUTOSAVE_TIMING binlog_like %.6fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(2.0))
        self.assertEqual(clean["tabs"][0]["sql"], binlog_like)

    def test_comment_marker_larger_shapes_stay_within_autosave_budget(self):
        # P1c: the shapes above at larger sizes through the autosave
        # validation: glob_paths at 1 MB and the binlog-like dump at 5 MB.
        size = 1024 * 1024
        rows, total, index = [], 0, 0
        while total < size:
            row = "(%d,'/var/log/app%d/*.log')" % (index, index)
            rows.append(row)
            total += len(row) + 2
            index += 1
        glob_paths = ("-- password rotation log paths\nINSERT INTO paths VALUES\n"
                      + ",\n".join(rows) + ";")
        size = 5 * 1024 * 1024
        head = ("/*!50530 SET @@SESSION.PSEUDO_SLAVE_MODE=1*/;\n"
                "/*!50003 SET @OLD_COMPLETION_TYPE=@@COMPLETION_TYPE,COMPLETION_TYPE=0*/;\n"
                "DELIMITER /*!*/;\n# at 4\n")
        parts, total, index = [head], len(head), 0
        while total < size:
            block = ("# at %d\n#261129 12:00:%02d server id 1  end_log_pos %d CRC32 0x%08x \t"
                     "Update_rows: table id 108 flags: STMT_END\n"
                     "### UPDATE `app`.`user_password_history`\n### WHERE\n###   @1=%d\n"
                     "###   @2='user%d'\n###   @3='$2y$10$abcdefghijklmnopqrstuv%d'\n"
                     "### SET\n###   @1=%d\n###   @2='user%d'\n###   @3='$2y$10$zyxwvutsrqponmlkjihgfe%d'\n"
                     % (200 + index * 310, index % 60, 500 + index * 310,
                        index * 2654435761 % 2 ** 32, index, index, index, index, index, index))
            parts.append(block)
            total += len(block)
            index += 1
        binlog_like = "".join(parts)
        for name, text in (("glob_paths", glob_paths), ("binlog_like", binlog_like)):
            with self.subTest(shape=name):
                began = time.monotonic()
                clean = validate_session_state({"tabs": [{"tab_id": "autosave", "sql": text}]})
                elapsed = time.monotonic() - began
                print('AUTOSAVE_TIMING %s %d chars %.6fs' % (name, len(text), elapsed), flush=True)
                # Wall clock on shared CI runners swings widely (binlog_like took
                # 3.6 s and 5.9 s in two runs of the same code; 1.9 s locally). A
                # quadratic path over 5 MB takes minutes, so 10 s still catches it.
                self.assertLess(elapsed, _budget(10.0))
                self.assertEqual(clean["tabs"][0]["sql"], text)


@unittest.skipIf(os.name == "nt", "the fake client is a POSIX script")
class ProcessTests(unittest.TestCase):
    """The real session code against the fake client."""

    engine = "mysql"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        bindir = root / "bin"
        private_client_dir(bindir)
        self.state = root / "state"
        self.state.mkdir()
        script = bindir / "mysql"
        # Add identity fields to this test's client without changing the shared fixture.
        client = FAKE.read_text(encoding="utf-8").replace(
            '"connection_id": str(self.conn_id),',
            '"connection_id": str(self.conn_id), "hostname": "fake-db", "port": "3306", "server_id": "1", '
            '"server_uuid": "11111111-2222-3333-4444-555555555555",')
        # Model batch abort on the first guarded packet, before any KILL.
        # The persistent editor stays on its original server; only the helper
        # can be routed elsewhere by this synthetic test control.
        client = client.replace('def one_shot(sql):\n', '''def one_shot(sql):
    with open(os.path.join(STATE, "helper-batches.log"), "a") as handle:
        handle.write(repr(sql) + "\\n")
    if sql.startswith("DELIMITER ") and "SET @myflames_target = " in sql and os.environ.get("FAKE_HELPER_MISMATCH") == "1":
        sys.stderr.write("ERROR 1242 (21000) at line 2: Subquery returns more than 1 row\\n")
        return 1
    if sql.startswith("DELIMITER "):
        header, body = sql.split("\\n", 1)
        sql = body.replace(header.split(" ", 1)[1], "")
''')
        client = client.replace('arg.startswith("--defaults-extra-file=")',
                                'arg.startswith(("--defaults-file=", "--defaults-extra-file="))')
        client = client.replace('        upper = text.upper()\n', '        upper = text.upper()\n' + PLAN_FAKE)
        # Server syntax-error echoes that begin at or after a credential
        # keyword: the secret must not survive in the audit record (F1).
        client = client.replace('        upper = text.upper()\n', '''        upper = text.upper()
        if "x9secret" in text:
            cut = text.find("MASTER_PASSWORD") if "MASTER_PASSWORD" in upper else upper.find("BY 'x9secret'")
            self.error(line, 1064, "42000", "You have an error in your SQL syntax; check the manual that "
                                          "corresponds to your MySQL server version for the right syntax to use "
                                          "near '%s' at line 1" % text[cut:cut + 80])
            return
''')
        client = packet_client(client)
        script.write_text("#!%s\n%s" % (sys.executable, client), encoding="utf-8")
        script.chmod(0o755)
        env = {"HOME": self.temp.name, "USERPROFILE": self.temp.name, "MYFLAMES_SECRET_BACKEND": "vault",
               "PATH": str(bindir), "MYFLAMES_BUNDLED_CLIENT_DIR": "", "FAKE_STATE": str(self.state),
               "FAKE_ENGINE": self.engine}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("MYFLAMES_VAULT_PASSPHRASE", None)
        os.environ.pop("FAKE_PS", None)
        os.environ.pop("FAKE_DENY", None)
        # Test controls are injected at the process boundary, never allowlisted
        # in production. The mock retains the original env for assertions.
        popen = ed.subprocess.Popen

        def spawn(*args, **kwargs):
            env = dict(kwargs.get("env") or os.environ)
            env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_")})
            return popen(*args, **dict(kwargs, env=env))
        process_patch = mock.patch.object(ed.subprocess, "Popen", side_effect=spawn)
        self.processes = process_patch.start()
        self.addCleanup(process_patch.stop)
        from myflames import client_tools, connector
        patcher = mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ())
        patcher.start()
        self.addCleanup(patcher.stop)
        previous = connector.client_choices()
        connector.set_client_choices({})
        self.addCleanup(connector.set_client_choices, previous)
        client_tools._FACTS.clear()
        ed._FEATURES.clear()
        self.store = WorkspaceStore()
        self.registry = ed.EditorSessions(reap_every=0)
        self.addCleanup(self.registry.close)
        self.workspace = types.SimpleNamespace(store=self.store, editor=self.registry)
        self.connection = {"host": "127.0.0.1", "port": 3306, "user": "app", "password": "s3cret-pw"}

    def call(self, path, tab="tab1", **payload):
        payload.setdefault("tab_id", tab)
        if path not in ("/api/editor/export", "/api/editor/history"):
            payload.setdefault("connection", dict(self.connection))
        payload.setdefault("wait", 15)
        return ed.api_response(path, payload, self.workspace)

    def run_sql(self, sql, tab="tab1", confirm=True, **payload):
        result = self.call("/api/editor/run", tab=tab, sql=sql, **payload)
        if confirm and result["status"] == "needs_confirmation":
            result = self.call("/api/editor/run", tab=tab, sql=sql, confirmed=True,
                               confirm_token=result["confirmation"]["token"], **payload)
        return result

    def test_statement_insights_cross_the_real_framed_client_without_helpers_in_script(self):
        result = self.run_sql("SELECT 1; SELECT 2")
        self.assertEqual(result["status"], "complete")
        statements = result["run"]["statements"]
        self.assertTrue(all(s.get("server_stats", {}).get("available") for s in statements),
                        "each completed statement must carry its own history stats")
        self.assertEqual([s["server_stats"]["rows_examined"] for s in statements], ["1", "1"])
        self.assertTrue(all(s["server_stats"]["analyzable"] for s in statements))
        self.assertEqual([s["server_stats"]["analyze_reason"] for s in statements], ["", ""])
        log = self.session_log()
        start = log.index("SELECT 1")
        self.assertEqual(log[start:start + 2], ["SELECT 1", "SELECT 2"])
        self.assertIn("events_statements_history", log[start + 2])
        self.assertEqual([r["rows"] for r in result["run"]["results"] if r["type"] == "rows"], [[["1"]], [["2"]]])

    def test_meter_poll_makes_no_run_commit_or_rollback_busy(self):
        """A meter poll holds run_lock while its INNODB_TRX read is out, and
        busy() stays false. Run, Commit and Roll back wait for that read, and
        the poll then skips its blocking-session read. Before, start_run
        refused them with "A statement is already running in this tab"
        (aborting the poll's browser request does not end its read here)."""
        os.environ["FAKE_TRX_ROW"] = "1"
        self.dev()
        for path in ("/api/editor/run", "/api/editor/commit", "/api/editor/rollback"):
            with self.subTest(path=path):
                self.assertIs(self.run_sql("BEGIN")["session"]["in_transaction"], True)
                session = self.registry.get("tab1")
                session._meter_last_poll = None
                reads = len(self.log_lines("INNODB_TRX"))
                (self.state / ("gate-meter-%d" % session.connection_id)).write_text("1")
                outcome = {}

                def call(name, path, **payload):
                    try:
                        outcome[name] = self.call(path, **payload)
                    except Exception as exc:  # recorded for the assertion below
                        outcome[name] = exc
                poll = threading.Thread(target=call, args=("poll", "/api/editor/status"),
                                        kwargs={"refresh_insights": True, "wait": 0}, daemon=True)
                user = threading.Thread(target=call, args=("user", path),
                                        kwargs={"sql": "SELECT 1"} if path.endswith("/run") else {}, daemon=True)
                try:
                    poll.start()
                    self.until(lambda: len(self.log_lines("INNODB_TRX")) > reads, "the poll's INNODB_TRX read")
                    self.assertFalse(session.busy())
                    self.assertTrue(session.run_lock.locked(), "the poll holds the session pipe")
                    user.start()
                    self.until(lambda: "user" in outcome or getattr(session, "_users_waiting", 0) == 1,
                               "the user operation to wait for the poll")
                    self.assertNotIn("user", outcome, "refused while the poll was reading: %r" % (outcome.get("user"),))
                finally:
                    self.release()
                poll.join(15)
                user.join(15)
                self.assertFalse(poll.is_alive() or user.is_alive())
                self.assertNotIsInstance(outcome["poll"], Exception)
                self.assertNotIsInstance(outcome["user"], Exception)
                self.assertEqual(outcome["user"]["status"], "complete")
                if not path.endswith("/run"):
                    self.assertIs(outcome["user"]["session"]["in_transaction"], False)
                lines = self.log_lines()
                polled = [n for n, line in enumerate(lines) if "INNODB_TRX" in line][reads]
                sent = "SELECT 1" if path.endswith("/run") else path.rsplit("/", 1)[1].upper()
                user_at = next(n for n in range(polled + 1, len(lines)) if lines[n].endswith(sent))
                self.assertFalse([line for line in lines[polled + 1:user_at] if "LOCK_WAITS" in line.upper()],
                                 "the poll read blocking sessions while a user operation waited")
                if path.endswith("/run"):
                    self.run_sql("ROLLBACK")

    def test_observed_age_survives_savepoint_rollback_and_failed_control_without_process(self):
        """Without PROCESS the age is this tab's observation, a lower bound.
        ROLLBACK TO SAVEPOINT (classified ROLLBACK) keeps the transaction, and
        a COMMIT or ROLLBACK the server rejects while the transaction stays
        open changed nothing: neither may restart the age. A failed BEGIN,
        and a COMMIT that ran, must."""
        os.environ["FAKE_NO_PROCESS"] = "1"
        self.dev()
        self.assertIs(self.run_sql("BEGIN")["session"]["in_transaction"], True)
        session = self.registry.get("tab1")
        for sql in ("SAVEPOINT keep", "ROLLBACK TO SAVEPOINT keep", "ROLLBACK WORK TO keep",
                    "COMMIT /*fail:1399*/", "ROLLBACK /*fail:1399*/", "COMMIT WORK RELEASE NOW /*fail:1064*/"):
            with self.subTest(sql=sql):
                session._transaction_seen_at = time.monotonic() - 240
                status = self.run_sql(sql)["session"]
                self.assertIs(status["in_transaction"], True)
                meter = status["transaction_meter"]
                self.assertEqual(meter["age_source"], "observed")
                self.assertIn("PROCESS is required", meter["note"])
                self.assertGreaterEqual(meter["age_seconds"], 240, sql + " restarted the transaction's age")
        for sql in ("BEGIN /*fail:1399*/", "COMMIT; BEGIN"):
            with self.subTest(sql=sql):
                session._transaction_seen_at = time.monotonic() - 240
                status = self.run_sql(sql)["session"]
                self.assertIs(status["in_transaction"], True)
                self.assertLess(status["transaction_meter"]["age_seconds"], 5, sql + " kept an age from before it")

    def test_observed_transaction_age_does_not_survive_replacement_inside_script(self):
        self.dev()
        self.run_sql("BEGIN")
        session = self.registry.get("tab1")
        session._transaction_seen_at = time.monotonic() - 240
        same = self.run_sql("SELECT 1")["session"]["transaction_meter"]
        self.assertGreaterEqual(same["age_seconds"], 240)
        replaced = self.run_sql("COMMIT; BEGIN")["session"]["transaction_meter"]
        self.assertEqual(replaced["age_source"], "observed")
        self.assertLess(replaced["age_seconds"], 5)

    def test_native_explain_uses_tab_state_without_transaction_or_projection(self):
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        self.run_sql("SET @v = 'kept'")
        self.run_sql("SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'")
        self.run_sql("BEGIN")
        session = self.registry.get("tab1")
        before = (session.connection_id, session.in_transaction, session.sql_mode, session.safe_updates)
        result = self.call("/api/editor/run", sql="SELECT * FROM tt", explain_format="table")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.rows(result), [["1", "SIMPLE", "kept"]])
        prefix = "EXPLAIN " if self.engine == "mariadb" else "EXPLAIN FORMAT=TRADITIONAL "
        self.assertTrue(self.logged("tab1", prefix + "SELECT * FROM tt"))
        statement = result["run"]["statements"][0]
        self.assertEqual(statement["text"], "SELECT * FROM tt")
        self.assertEqual(statement["sent"], prefix + "SELECT * FROM tt")
        self.assertEqual(statement["kind"], "read")
        self.assertEqual((session.connection_id, session.in_transaction, session.sql_mode, session.safe_updates), before)
        # Another tab cannot see the temporary table; its server error is kept.
        other = self.call("/api/editor/run", tab="fresh", sql="SELECT * FROM tt", explain_format="table")
        self.assertEqual(other["run"]["error"]["code"], 1146)
        self.assertEqual(other["run"]["statements"][0]["sent"], prefix + "SELECT * FROM tt")
        # Safe updates does not reject the read in the application layer.
        dml = self.call("/api/editor/run", sql="UPDATE tt SET v = 2", explain_format="table")
        self.assertEqual(dml["status"], "complete")
        self.assertTrue(self.logged("tab1", prefix + "UPDATE tt SET v = 2"))
        self.assertEqual(self.call("/api/editor/history")["items"][0]["sql"], prefix + "UPDATE tt SET v = 2")
        # Unsupported statements reach the server, preserving code and SQLSTATE.
        failed = self.call("/api/editor/run", sql="CREATE TABLE nope (id INT)", explain_format="table")
        self.assertEqual(failed["run"]["error"]["code"], 1064)
        self.assertEqual(failed["run"]["error"]["sqlstate"], "42000")
        self.assertNotIn("CREATE TABLE nope (id INT)", self.session_log())

    def test_native_explain_read_only_is_sent_and_analyze_never_slips_in(self):
        self.connection["read_only"] = True
        result = self.call("/api/editor/run", sql="DELETE FROM t", explain_format="table")
        self.assertEqual(result["status"], "complete")
        prefix = "EXPLAIN " if self.engine == "mariadb" else "EXPLAIN FORMAT=TRADITIONAL "
        self.assertEqual(result["run"]["statements"][0]["sent"], prefix + "DELETE FROM t")
        self.assertTrue(result["session"]["read_only_transactions"])
        for sql in ("ANALYZE SELECT 1", "/* note */ ANALYZE DELETE FROM t",
                    "/*!50000 ANALYZE */ SELECT 1", "SELECT 1; DELETE FROM t",
                    "DELIMITER $$\nSELECT 1; DELETE FROM t$$"):
            with self.subTest(sql=sql):
                reply = self.call("/api/editor/run", sql=sql, explain_format="table")
                self.assertEqual(reply["status"], "invalid")
        self.assertNotIn("DELETE FROM t", self.session_log())
        if self.engine == "mariadb":
            # MariaDB skips this MySQL-only ANALYZE token; EXPLAIN SELECT
            # is a read under the bound server's own interpretation.
            skipped = "/*!80000 ANALYZE */ SELECT 1"
            reply = self.call("/api/editor/run", sql=skipped, explain_format="table")
            self.assertEqual(reply["status"], "complete", reply)
            self.assertTrue(self.logged("tab1", "EXPLAIN " + skipped))

    def test_native_explain_with_planning_side_effects_is_reviewed(self):
        # Planning materializes (SELECT GET_LOCK(...)): verified on MySQL 9.7,
        # the explaining session holds the lock afterwards.
        sql = "SELECT * FROM (SELECT GET_LOCK('myflames_probe', 0)) AS a"
        self.save_profile(read_only=True)
        refused = self.call("/api/editor/run", sql=sql, explain_format="table")
        self.assertEqual(refused["status"], "refused")
        session = self.registry.get("tab1")
        if session is not None:
            self.assertFalse(any("GET_LOCK" in line for line in self.session_log()))
        self.call("/api/editor/close", discard=True)
        self.save_profile(type="production")
        asked = self.call("/api/editor/run", tab="tab2", sql=sql, explain_format="table")
        self.assertEqual(asked["status"], "needs_confirmation")
        # Reviewed before the tab's session exists (engine unknown, so MySQL's
        # prefix); the run plans again with the session and asks again if the
        # statement it would send differs (MariaDB's plain EXPLAIN).
        [reviewed] = asked["confirmation"]["statements"]
        self.assertTrue(reviewed.startswith("EXPLAIN ") and reviewed.endswith(sql), reviewed)
        # Startup may change a plain read's prefix without requiring consent.
        first = self.call("/api/editor/run", tab="tab2", sql="SELECT 1", explain_format="table")
        self.assertEqual(first["status"], "complete", first)
        prefix = "EXPLAIN " if self.engine == "mariadb" else "EXPLAIN FORMAT=TRADITIONAL "
        self.assertEqual(first["run"]["statements"][0]["sent"], prefix + "SELECT 1")
        # The unused provisional write token cannot authorize this started session.
        stale = self.call("/api/editor/run", tab="tab2", sql=sql, explain_format="table",
                          confirmed=True, confirm_token=asked["confirmation"]["token"])
        self.assertEqual(stale["status"], "needs_confirmation", stale)
        self.assertFalse(self.logged("tab2", prefix + sql))
        # A plain Explain in the bound Production tab runs without asking.
        self.assertEqual(self.call("/api/editor/run", tab="tab2", sql="SELECT 1", explain_format="table")["status"],
                         "complete")

    def test_native_explain_binds_digest_parameters_as_literals_only(self):
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        prefix = "EXPLAIN " if self.engine == "mariadb" else "EXPLAIN FORMAT=TRADITIONAL "
        value = "x' OR 1=1; DELETE FROM t -- "
        result = self.call("/api/editor/run", sql="SELECT * FROM tt WHERE id = :id AND v = :v",
                           explain_format="table", parameters={"id": 3, "v": value})
        self.assertEqual(result["status"], "complete")
        bound = "SELECT * FROM tt WHERE id = 3 AND v = CONVERT(X'%s' USING utf8mb4)" % value.encode("utf-8").hex()
        self.assertTrue(self.logged("tab1", prefix + bound))
        self.assertEqual(result["run"]["statements"][0]["sent"], prefix + bound)
        self.assertEqual(result["run"]["statements"][0]["kind"], "read")
        missing = self.call("/api/editor/run", sql="SELECT * FROM tt WHERE id = :id",
                            explain_format="table", parameters={"v": 1})
        self.assertEqual((missing["status"], missing["message"]), ("invalid", "Missing parameter: id"))
        self.assertNotIn("DELETE FROM t", self.session_log())

    def test_session_start_remembers_endpoint_facts(self):
        from myflames import client_tools
        self.call('/api/editor/open')
        session = self.registry.get('tab1')
        self.assertEqual(client_tools.server_facts(client_tools.endpoint_key(self.connection)),
                         dict(engine=session.engine, version=session.server_version))

    def test_pinned_client_permissions_are_rechecked_after_session_start(self):
        self.call('/api/editor/open')
        session = self.registry.get('tab1')
        binary = Path(session._resolved_binary)
        binary.chmod(0o777)
        count = self.processes.call_count
        step = types.SimpleNamespace(marker=False, unfinished=False)
        status, text = session._kill_query(self.connection, step)
        self.assertEqual(status, 'failed')
        self.assertIn('changed by other users', text)
        self.assertEqual(self.processes.call_count, count)

    def test_plan_and_kill_keep_the_sessions_client_after_settings_change(self):
        from myflames import connector
        self.call('/api/editor/open')
        session = self.registry.get('tab1')
        binary = session._resolved_binary
        connector.set_client_choices({'mysql': '/missing/new/mysql', 'mariadb': '/missing/new/mariadb'})
        with mock.patch.object(ed, 'Run', wraps=ed.Run) as run:
            session.run_plan('SELECT 1', 'explain')
        self.assertEqual(run.call_args[0][2]['binary'], binary)
        # The real timeout sends KILL through a second client process. If it
        # re-resolved, the changed Settings would fail before sending KILL.
        with self.assertRaisesRegex(ed.EditorError, '1317'):
            session.run_plan('SELECT 1 /*gate*/', 'analyze', timeout=0.1)
        self.assertTrue((self.state / 'kills.log').exists())
        self.assertFalse(session.ended)

    def test_plan_json_uses_the_tab_and_restores_settings_in_order(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        before = (session.autocommit, session.in_transaction, session.sql_mode, session.safe_updates)
        offset = len(self.session_log())
        raw = session.run_plan("SELECT 1;", "explain")
        self.assertIsInstance(json.loads(raw), dict)
        from myflames.plan_input import _plan
        _plan({"plan": raw})
        log = self.session_log()[offset:]
        if self.engine == "mysql":
            expected = [ed.TAG + "SELECT @@SESSION.explain_json_format_version AS plan_version",
                        ed.TAG + "SET SESSION explain_json_format_version=2",
                        ed.TAG + "START TRANSACTION READ ONLY", "EXPLAIN FORMAT=JSON SELECT 1",
                        ed.TAG + "ROLLBACK", ed.TAG + "SET SESSION explain_json_format_version=1"]
            self.assertEqual(log[-6:], expected)
            self.assertEqual(session._helper_row(session._helper(
                ed.TAG + "SELECT @@SESSION.explain_json_format_version AS plan_version"))["plan_version"], "1")
        else:
            self.assertEqual(log[-1], "EXPLAIN FORMAT=JSON SELECT 1")
            self.assertFalse(any("explain_json_format_version" in line or "START TRANSACTION" in line for line in log))
        self.assertTrue(session.refresh_state())
        self.assertEqual((session.autocommit, session.in_transaction, session.sql_mode, session.safe_updates), before)
        self.assertFalse(session.busy())
        self.assertFalse(session.run_lock.locked())
        self.assertEqual(self.rows(self.run_sql("SELECT 2")), [["2"]])

    def test_plan_temporary_table_endpoint_returns_an_importable_capture(self):
        from myflames import live, ui
        self.workspace.jobs = live.LiveJobs()
        self.addCleanup(self.workspace.jobs.close)
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        self.run_sql("INSERT INTO tt VALUES (1, 'kept')")
        self.call("/api/editor/open", tab="fresh")
        with self.assertRaisesRegex(ed.EditorError, "1146"):
            self.registry.get("fresh").run_plan("SELECT * FROM tt", "explain")
        # Request passwords do not authenticate an existing session. No new
        # connection or saved-password lookup may hide the session-affinity bug.
        payload = {"connection": dict(self.connection, password="wrong"), "session_tab": "tab1",
                   "query": "SELECT * FROM tt", "mode": "explain"}
        with mock.patch.object(ui, "_with_saved_password", side_effect=AssertionError("fresh lookup")):
            started = ui.api_response("/api/live/start", payload, self.workspace)
        self.assertEqual(set(started), {"id", "state"})
        result = ui.api_response("/api/live/status", dict(connection=self.connection, id=started["id"]), self.workspace)
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["progress"], 1)
        capture = result["result"]
        self.assertEqual(capture["query"], "SELECT * FROM tt")
        self.assertIsNone(capture["runs"][0]["statistics"])
        imported = ui.api_response("/api/analyze", {"plan": capture["raw"], "capture": capture}, self.workspace)
        self.assertEqual(imported["query"], "SELECT * FROM tt")
        self.assertTrue(imported["chart_data"]["nodes"])
        self.assertEqual(self.rows(self.run_sql("SELECT * FROM tt")), [["1", "kept"]])
        self.assertEqual(len(list(self.state.glob("session-*.log"))), 2)
        with self.assertRaises(ValueError):
            ui.api_response("/api/live/status", dict(connection=dict(self.connection, user="other"),
                                                   id=started["id"]), self.workspace)

    def test_session_alisql_error_carries_current_bound_query(self):
        from myflames import live, ui
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        payload = {"connection": self.connection, "session_tab": "tab1",
                   "query": "SELECT * FROM events WHERE id = :id", "parameters": {"id": 42}, "mode": "explain"}
        with mock.patch.object(session, "run_plan", side_effect=ed.EditorError(live.ALISQL_DUCKDB_PLAN_ERROR, "plan_failed")) as run:
            with self.assertRaises(ed.EditorError) as caught:
                ui.api_response("/api/live/start", payload, self.workspace)
        self.assertEqual(caught.exception.capture_query, "SELECT * FROM events WHERE id = 42")
        self.assertEqual(run.call_args.args[0], caught.exception.capture_query)

    def test_plan_read_only_analyze_refuses_delete_but_explain_allows_it(self):
        self.connection["read_only"] = True
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        before = self.session_log()
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("DELETE FROM t", "analyze")
        self.assertEqual(caught.exception.code, "refused")
        self.assertEqual(self.session_log(), before)
        self.assertIsInstance(json.loads(session.run_plan("DELETE FROM t", "explain")), dict)
        self.assertTrue(self.logged("tab1", "EXPLAIN FORMAT=JSON DELETE FROM t"))

    def test_plan_analyze_cannot_bypass_review_on_a_writable_connection(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        before = self.session_log()
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("DELETE FROM t", "analyze")
        self.assertEqual(caught.exception.code, "needs_confirmation")
        self.assertEqual(self.session_log(), before)

    def test_plan_rejects_multiple_statements_and_client_commands(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        for sql in ("SELECT 1; SELECT 2", "SELECT 1\\g SELECT 2", "DELIMITER $$\nSELECT 1; SELECT 2$$",
                    "SELECT 1\\! touch /tmp/should-never-exist", "SELECT 'unclosed"):
            with self.subTest(sql=sql):
                before = self.session_log()
                with self.assertRaises(ed.EditorError):
                    session.run_plan(sql, "explain")
                self.assertEqual(self.session_log(), before)

    def test_plan_server_error_rolls_back_restores_and_redacts_the_session_password(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("SELECT 'PLAN_ERROR()'", "explain")
        self.assertIn("1146", str(caught.exception))
        self.assertIn("[redacted]", str(caught.exception))
        self.assertNotIn(self.connection["password"], str(caught.exception))
        if self.engine == "mysql":
            self.assertEqual(self.session_log()[-2:], [ed.TAG + "ROLLBACK",
                                                      ed.TAG + "SET SESSION explain_json_format_version=1"])
        self.assertFalse(session.ended)
        self.assertFalse(session.run_lock.locked())
        self.assertEqual(self.rows(self.run_sql("SELECT 3")), [["3"]])

    def test_plan_client_death_ends_cleanly_and_releases_tab(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaises(ed.EditorError):
            session.run_plan("SELECT 'PLAN_DIE()'", "explain")
        self.assertTrue(session.ended)
        self.assertFalse(session.run_lock.locked())
        # The session sees the client's output end before the OS has its exit
        # status; under load the two are not simultaneous.
        self.until(lambda: session.proc.poll() is not None, "the dead plan client to exit", timeout=5.0)

    def test_plan_invalid_json_also_restores_state(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaisesRegex(ed.EditorError, "valid JSON"):
            session.run_plan("SELECT 'PLAN_INVALID()'", "explain")
        if self.engine == "mysql":
            self.assertEqual(self.session_log()[-2:], [ed.TAG + "ROLLBACK",
                                                      ed.TAG + "SET SESSION explain_json_format_version=1"])
        self.assertFalse(session.ended)

    def test_plan_null_cell_is_a_plan_error(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("SELECT 'PLAN_NULL()'", "explain")
        self.assertEqual(caught.exception.code, "plan_failed")
        self.assertFalse(session.ended)
        self.assertFalse(session.run_lock.locked())

    def test_plan_accepts_mariadb_json_with_unescaped_sql_text(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        raw = session.run_plan("SELECT 'PLAN_MARIADB_QUOTES()'", "explain")
        self.assertIn('= \'a"b\'', raw)
        with self.assertRaises(ValueError):
            json.loads(raw)
        table = load_explain_json(raw)["query_block"]["table"]
        self.assertEqual(table["attached_condition"], "tt.kind = 'a\"b'")
        self.assertFalse(session.ended)

    def test_plan_timeout_kills_the_statement_and_restores_state(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaisesRegex(ed.EditorError, "1317"):
            session.run_plan("SELECT 1 /*gate*/", "analyze", timeout=0.1)
        self.assertFalse(session.ended)
        self.assertFalse(session.busy())
        self.assertFalse(session.run_lock.locked())
        self.assertTrue((self.state / "kills.log").exists())
        self.assertEqual(self.rows(self.run_sql("SELECT 4")), [["4"]])

    def test_plan_version_gate_original_value_and_failed_restore(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        if self.engine == "mariadb":
            # MariaDB never reads or writes this MySQL-only system variable.
            session.run_plan("SELECT 1", "analyze")
            self.assertFalse(any("plan_version" in line or "explain_json_format_version" in line
                                 for line in self.session_log()))
            return
        session._helper(ed.TAG + "SET SESSION explain_json_format_version=2", results=0)
        session.run_plan("SELECT 1", "explain")
        self.assertEqual(self.session_log()[-1], ed.TAG + "SET SESSION explain_json_format_version=2")
        # The fake version is startup metadata. Changing the cached version
        # exercises feature selection, not an assertion about a live 8.0 server.
        session.server_version = "8.0.36"
        start = len(self.session_log())
        session.run_plan("SELECT 1", "explain")
        self.assertFalse(any("explain_json_format_version" in line for line in self.session_log()[start:]))
        before = self.session_log()
        with self.assertRaises(ed.EditorError):
            session.run_plan("SELECT 1", "analyze")
        self.assertEqual(self.session_log(), before)
        os.environ["FAKE_PLAN_RESTORE_FAIL"] = "1"
        self.call("/api/editor/open", tab="restore-fails")
        failed = self.registry.get("restore-fails")
        with self.assertRaisesRegex(ed.EditorError, "restore failed"):
            failed.run_plan("SELECT 1", "explain")
        self.assertTrue(failed.ended)
        self.assertEqual(failed.ended_reason, "plan_cleanup_failed")
        self.assertFalse(failed.run_lock.locked())
        self.assertIsNotNone(failed.proc.poll())

    def test_plan_endpoint_refuses_another_connections_tab_or_a_missing_tab(self):
        from myflames import live, ui
        self.workspace.jobs = live.LiveJobs()
        self.addCleanup(self.workspace.jobs.close)
        self.call("/api/editor/open")
        before = self.session_log()
        for connection, tab in ((dict(self.connection, user="other"), "tab1"), (self.connection, "missing"),
                                (dict(self.connection, read_only=True), "tab1")):
            with self.subTest(connection=connection, tab=tab):
                with self.assertRaises(ed.EditorError):
                    ui.api_response("/api/live/start", {"connection": connection, "session_tab": tab,
                                                       "query": "SELECT 1"}, self.workspace)
        self.assertEqual(self.session_log(), before)
        self.assertFalse(self.workspace.jobs.jobs)

    def test_plan_endpoint_keeps_legacy_captures_and_refuses_unsupported_options(self):
        from myflames import live, ui
        self.workspace.jobs = live.LiveJobs()
        self.addCleanup(self.workspace.jobs.close)
        with mock.patch.object(self.workspace.jobs, "start", return_value={"id": "legacy"}) as start:
            result = ui.api_response("/api/live/start", {"connection": self.connection, "query": "SELECT 1"},
                                     self.workspace)
            self.assertEqual(result, {"id": "legacy"})
            start.assert_called_once()
        self.call("/api/editor/open")
        before = self.session_log()
        for extra in ({"mode": "analyze", "repeat": 2}, {"trace": True}, {"session_tab": None}):
            payload = dict(connection=self.connection, session_tab="tab1", query="SELECT 1")
            payload.update(extra)
            with self.assertRaises(ValueError):
                ui.api_response("/api/live/start", payload, self.workspace)
        self.assertEqual(self.session_log(), before)
        self.assertFalse(self.workspace.jobs.jobs)

    def test_plan_analyze_uses_the_engine_specific_syntax(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        self.assertIsInstance(json.loads(session.run_plan("SELECT 1", "analyze")), dict)
        expected = "ANALYZE FORMAT=JSON SELECT 1" if self.engine == "mariadb" else "EXPLAIN ANALYZE FORMAT=JSON SELECT 1"
        self.assertIn(expected, self.session_log())
        if self.engine == "mariadb":
            self.assertFalse(any("explain_json_format_version" in line for line in self.session_log()))

    def test_plan_busy_ended_and_invalid_mode_refusals(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        with self.assertRaises(ed.EditorError):
            session.run_plan("SELECT 1", "other")
        session.run_lock.acquire()
        try:
            with self.assertRaises(ed.EditorError) as caught:
                session.run_plan("SELECT 1", "explain")
            self.assertEqual(caught.exception.code, "busy")
        finally:
            session.run_lock.release()
        session.end()
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("SELECT 1", "explain")
        self.assertEqual(caught.exception.code, "session_ended")

    def test_plan_stop_uses_the_existing_kill_path_and_cleans_up(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        errors = []

        def plan():
            try:
                session.run_plan("SELECT 1 /*gate*/", "analyze")
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=plan)
        worker.start()
        try:
            self.until(lambda: self.logged("tab1", "FORMAT=JSON SELECT 1 /*gate*/"), "plan running")
            with self.assertRaises(ed.EditorError) as caught:
                session.run_plan("SELECT 2", "explain")
            self.assertEqual(caught.exception.code, "busy")
            stopped = self.call("/api/editor/stop")
            self.assertTrue(stopped["stopped"])
            worker.join(10)
        finally:
            if worker.is_alive():
                self.release()
                worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ed.EditorError)
        self.assertIn("1317", str(errors[0]))
        self.assertFalse(session.ended)
        self.assertFalse(session.busy())
        if self.engine == "mysql":
            self.assertEqual(self.session_log()[-2:], [ed.TAG + "ROLLBACK",
                                                      ed.TAG + "SET SESSION explain_json_format_version=1"])

    def test_plan_mysql_refuses_to_commit_an_open_or_unknown_transaction(self):
        # MariaDB does not start the private transaction and can safely explain
        # within the user's transaction. MySQL must never commit it implicitly.
        self.run_sql("START TRANSACTION")
        session = self.registry.get("tab1")
        if self.engine == "mysql":
            with self.assertRaises(ed.EditorError) as caught:
                session.run_plan("SELECT 1", "explain")
            self.assertEqual(caught.exception.code, "transaction_open")
            self.assertTrue(session.in_transaction)
            self.assertNotIn(ed.TAG + "START TRANSACTION READ ONLY", self.session_log())
            self.assertNotIn(ed.TAG + "ROLLBACK", self.session_log())
            self.call("/api/editor/rollback")
            os.environ["FAKE_PS"] = "off"
            self.call("/api/editor/open", tab="unknown")
            with self.assertRaises(ed.EditorError) as caught:
                self.registry.get("unknown").run_plan("SELECT 1", "explain")
            self.assertEqual(caught.exception.code, "transaction_open")
        else:
            session.run_plan("SELECT 1", "explain")
            self.assertTrue(session.in_transaction)
            self.assertNotIn(ed.TAG + "ROLLBACK", self.session_log())

    def rows(self, result, index=0):
        return [r for r in result["run"]["results"] if r["type"] == "rows"][index]["rows"]

    def session_log(self, tab="tab1"):
        session = self.registry.get(tab)
        return (self.state / ("session-%d.log" % session.connection_id)).read_text(encoding="utf-8").splitlines()

    # -- helpers for barrier tests --------------------------------------------------------
    def until(self, predicate, what, timeout=10.0):
        """Wait for a condition (not a fixed time); fail with *what* if it never holds."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        self.fail("timed out waiting for " + what)

    def logged(self, tab, text):
        session = self.registry.get(tab)
        path = self.state / ("session-%d.log" % session.connection_id)
        return path.exists() and any(text in line for line in path.read_text(encoding="utf-8").splitlines())

    def log_lines(self, text=None, tab="tab1"):
        """Every statement tab's client received, in order (optionally those containing *text*)."""
        session = self.registry.get(tab)
        path = self.state / ("session-%d.log" % session.connection_id)
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        return [line for line in lines if text is None or text in line]

    def release(self, tab="tab1"):
        session = self.registry.get(tab)
        (self.state / ("release-%d" % session.connection_id)).write_text("1")

    def dev(self):
        return self.save_profile(type="development")

    # -- review gate regressions ------------------------------------------------------------
    def test_preview_stays_unknown_after_set_role_and_later_run(self):
        from myflames import privileges
        ticket = ed.begin_privileges_read(self.workspace, {'connection': self.connection})
        model = privileges.parse_grants([])
        model['schema_version'] = 'privileges-1.0'
        ed.finish_privileges_read(self.workspace, ticket, model)
        sql = 'SET GLOBAL max_connections=123'
        self.assertEqual(self.call('/api/editor/preview', sql=sql)['aggregate']['state'], 'denied')
        self.assertEqual(self.run_sql('SET ROLE NONE')['status'], 'complete')
        self.assertEqual(self.run_sql('SELECT 1')['status'], 'complete')
        self.assertTrue(self.registry.get('tab1').privileges_changed)
        reply = self.call('/api/editor/preview', sql=sql)
        self.assertEqual(reply['aggregate']['state'], 'unknown')
        self.assertIn('SET ROLE', reply['aggregate']['reason'])

    def test_gate_1_racing_requests_cannot_share_a_session(self):
        """A run for tab X waits in the password fill while another request opens
        tab X on a different connection: the run must not reach that session."""
        other = dict(self.connection, port=3307)

        def fill(payload):
            ed.api_response("/api/editor/open", {"tab_id": "tab1", "connection": other}, self.workspace)
            return payload
        with self.assertRaises(ed.EditorError) as caught:
            ed.api_response("/api/editor/run", {"tab_id": "tab1", "connection": dict(self.connection),
                                                "sql": "SELECT 5", "wait": 5}, self.workspace, fill)
        self.assertEqual(caught.exception.code, "identity_mismatch")
        session = self.registry.get("tab1")
        self.assertEqual(session.port, 3307)
        self.assertFalse(self.logged("tab1", "SELECT 5"))

    def test_group_removal_refuses_run_on_existing_session_before_sending(self):
        profile = self.save_profile(type="development")
        self.store.assign_profile_group([profile["id"]], "G")
        self.connection["group_name"] = "G"
        self.assertEqual(self.run_sql("SELECT 1")["status"], "complete")
        session = self.registry.get("tab1")
        self.assertIsNotNone(session)
        self.store.assign_profile_group([profile["id"]], "")
        before = self.session_log()
        with mock.patch.object(session, "start_run", wraps=session.start_run) as send, \
                self.assertRaisesRegex(ValueError, "^This saved connection is outside the current topology\\.$"):
            self.run_sql("SELECT 5")
        send.assert_not_called()
        self.assertEqual(self.session_log(), before)
        self.assertFalse(self.logged("tab1", "SELECT 5"))
        # Cleanup does not require the revoked group route.
        self.connection.pop("group_name")

    def test_group_removal_allows_rollback_stop_status_and_close_on_existing_session(self):
        profile = self.save_profile(type="development")
        self.store.assign_profile_group([profile["id"]], "G")
        self.connection["group_name"] = "G"
        self.run_sql("START TRANSACTION")
        session = self.registry.get("tab1")
        self.assertTrue(session.in_transaction)
        self.store.assign_profile_group([profile["id"]], "")
        # Cleanup reaches the tab's own session despite the lost membership.
        status = self.call("/api/editor/status")
        self.assertIsNotNone(status["session"])
        stopped = self.call("/api/editor/stop")
        self.assertFalse(stopped["stopped"])
        self.assertIn("Nothing is running", stopped["message"])
        self.assertEqual(self.call("/api/editor/rollback")["status"], "complete")
        self.assertTrue(self.logged("tab1", "ROLLBACK"))
        # A new statement on the removed member is still refused before sending.
        with self.assertRaisesRegex(ValueError, "outside the current topology"):
            self.run_sql("SELECT 5")
        self.assertFalse(self.logged("tab1", "SELECT 5"))
        self.assertTrue(self.call("/api/editor/close")["closed"])
        self.assertIsNone(self.registry.get("tab1"))

    def test_gate_2_row_limit_never_kills_a_call(self):
        result = self.run_sql("CALL rows_then_write()", limit=100, wait=0)
        self.assertEqual(result["status"], "running")
        session = self.registry.get("tab1")
        self.until(lambda: session.run.current and session.run.current.kind == "user", "the user CALL after the history boundary")
        step = session.run.current
        self.until(lambda: step.entries and step.entries[0]["truncated"], "the 101st row")
        self.assertFalse(step.kill_requested)
        self.assertEqual(session.run.kill_threads, [])
        self.release()
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["state"], "complete")
        rows = final["run"]["results"][0]
        self.assertEqual((rows["row_count"], rows["stopped"]), (100, "row_limit_read"))
        self.assertIn("ran to its end", rows["label"])
        self.assertFalse((self.state / "kills.log").exists())
        self.assertEqual(self.rows(self.run_sql("SELECT * FROM written")), [["1", "by the procedure"]])
        self.assertEqual(self.store.audit_records()[0]["status"], "ok")

    def test_gate_3_read_only_cannot_lift_the_guard_for_one_statement(self):
        self.save_profile(read_only=True)
        for sql in ("SET STATEMENT `transaction_read_only`=0 FOR SELECT 1",
                    "SET STATEMENT `tx_read_only`=0 FOR SELECT 1",
                    "SET STATEMENT transaction_read_only=0 FOR SELECT 1"):
            with self.subTest(sql=sql):
                self.assertEqual(self.call("/api/editor/run", sql=sql)["status"], "refused")
        self.assertIsNone(self.registry.get("tab1"))

    def test_gate_4_stop_after_the_statement_finished_is_not_a_stop(self):
        self.dev()
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        started = self.run_sql("INSERT INTO tt VALUES (5, 'e') /*gate*/", wait=0)
        self.assertEqual(started["status"], "running")
        session = self.registry.get("tab1")
        self.until(lambda: self.logged("tab1", "INSERT INTO tt VALUES (5, 'e')"), "the INSERT to start")
        step = session.run.current
        original = session._kill_query

        def late(options, target):
            # The KILL arrives after the statement ended (slow network).
            self.release()
            self.until(lambda: target.marker, "the INSERT to finish")
            return original(options, target)
        session._kill_query = late
        stop = self.call("/api/editor/stop")
        self.assertFalse(stop["stopped"])
        self.assertIn("already finished", stop["message"])
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["statements"][0]["status"], "ok")
        self.assertEqual(final["run"]["state"], "complete")
        self.assertIsNone(final["run"]["stopped"])
        record = [r for r in self.store.audit_records() if r["id"] == final["run"]["audit_id"]][0]
        self.assertEqual((record["status"], record["outcome"]), ("ok", "completed"))
        self.assertEqual(step.stop_sent, False)

    def test_gate_5_client_dies_mid_write(self):
        import signal
        self.dev()
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        self.run_sql("INSERT INTO tt VALUES (6, 'f') /*gate:nokill*/", wait=0)
        session = self.registry.get("tab1")
        self.until(lambda: self.logged("tab1", "INSERT INTO tt VALUES (6, 'f')"), "the INSERT to start")
        os.kill(session.proc.pid, signal.SIGKILL)
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["state"], "session_ended")
        self.assertEqual(final["run"]["statements"][0]["status"], "session_ended")
        record = [r for r in self.store.audit_records() if r["id"] == final["run"]["audit_id"]][0]
        self.assertEqual((record["status"], record["outcome"]), ("unknown", "session_ended"))

    def test_gate_6_table_data_in_an_error_cannot_end_the_session(self):
        self.run_sql("START TRANSACTION")
        result = self.run_sql("SELECT spoof_error();\nSELECT 2")
        self.assertEqual(result["status"], "error")
        error = result["run"]["error"]
        self.assertEqual(error["code"], 1292)
        self.assertIn("ERROR 2013", error["message"])
        self.assertFalse(result["session"]["ended"])
        self.assertIs(result["session"]["in_transaction"], True)
        self.assertEqual(self.rows(self.run_sql("SELECT 3")), [["3"]])

    def test_gate_7_audit_failure_sends_nothing_and_frees_the_tab(self):
        self.run_sql("SELECT 1")

        def broken(row):
            raise RuntimeError("database is locked")
        with mock.patch.object(self.store, "audit_insert", broken):
            with self.assertRaises(ed.EditorError) as caught:
                self.run_sql("CREATE TEMPORARY TABLE tt (id INT)")
        self.assertEqual(caught.exception.code, "audit_failed")
        self.assertFalse(self.logged("tab1", "CREATE TEMPORARY TABLE tt"))
        self.assertEqual(self.rows(self.run_sql("SELECT 2")), [["2"]])

    def test_gate_8_turning_safe_updates_off_follows_the_policy(self):
        asked = self.call("/api/editor/open", safe_updates=False)
        self.assertEqual(asked["status"], "needs_confirmation")
        self.assertEqual(asked["confirmation"]["statements"], [ed.SAFE_UPDATES_OFF])
        self.assertIsNone(self.registry.get("tab1"))
        done = self.call("/api/editor/open", safe_updates=False, confirmed=True,
                         confirm_token=asked["confirmation"]["token"])
        self.assertIs(done["session"]["safe_updates"], False)
        record = self.store.audit_records()[0]
        self.assertEqual((record["operation"], record["status"], record["statements"]),
                         ("editor_safe_updates", "ok", [ed.SAFE_UPDATES_OFF]))
        with self.assertRaises(ed.EditorError):
            self.call("/api/editor/run", sql="SELECT 1", safe_updates=False)
        # Turning it back on needs nothing.
        self.assertIs(self.call("/api/editor/open", safe_updates=True)["session"]["safe_updates"], True)

    def test_gate_9_implicit_commit_and_unknown_state(self):
        self.dev()
        self.run_sql("START TRANSACTION")
        asked = self.call("/api/editor/run", sql="SET autocommit = 1")
        self.assertEqual(asked["status"], "needs_confirmation")
        self.assertIs(asked["confirmation"]["in_transaction"], True)
        self.assertIn("commits the open transaction", asked["confirmation"]["warnings"][0])
        ddl = self.call("/api/editor/run", sql="DROP TABLE x")
        self.assertTrue(ddl["confirmation"]["warnings"])
        temporary = self.call("/api/editor/run", sql="DROP TEMPORARY TABLE x")
        self.assertEqual(temporary["status"], "needs_confirmation")  # DDL needs its own review, including temporary tables
        self.assertEqual(temporary["confirmation"]["warnings"], [])  # still no implicit commit
        self.call("/api/editor/rollback")
        self.assertEqual(self.call("/api/editor/run", sql="SET autocommit = 1")["status"], "complete")

    def test_gate_9_close_asks_when_the_state_is_unknown(self):
        if self.engine != "mysql":
            self.skipTest("MariaDB always reports @@in_transaction")
        os.environ["FAKE_PS"] = "off"
        try:
            self.run_sql("SELECT 1")
        finally:
            os.environ.pop("FAKE_PS", None)
        result = self.call("/api/editor/close")
        self.assertEqual((result["closed"], result["reason"]), (False, "transaction_unknown"))
        self.assertTrue(self.call("/api/editor/close", discard=True)["closed"])

    def test_review_new_session_regates_implicit_commit(self):
        self.dev()
        open_session = ed._open_session
        for state in (None, True):
            for sql in ("START TRANSACTION", "SET autocommit = 1"):
                with self.subTest(state=state, sql=sql):
                    tab = "%s-%s" % (state, sql.split()[0])

                    def opened(*args, **kwargs):
                        session = open_session(*args, **kwargs)
                        # Unknown tracking, or a concurrently opened session
                        # whose transaction is already active.
                        session.in_transaction = state
                        return session

                    with mock.patch.object(ed, "_open_session", side_effect=opened):
                        asked = self.call("/api/editor/run", tab=tab, sql=sql)
                    self.assertEqual(asked["status"], "needs_confirmation")
                    self.assertIs(asked["confirmation"]["in_transaction"], state)
                    self.assertTrue(asked["confirmation"]["warnings"])
                    self.assertFalse(self.logged(tab, sql))
                    done = self.call("/api/editor/run", tab=tab, sql=sql, confirmed=True,
                                     confirm_token=asked["confirmation"]["token"])
                    self.assertEqual(done["status"], "complete")
                    self.assertTrue(self.logged(tab, sql))

    def test_review_new_session_preserves_consent_when_only_warnings_change(self):
        sql = "CREATE TABLE reviewed (id INT)"
        asked = self.call("/api/editor/run", sql=sql)
        self.assertEqual(asked["confirmation"]["warnings"], [])
        open_session = ed._open_session
        warnings = []

        def opened(*args, **kwargs):
            session = open_session(*args, **kwargs)
            session.in_transaction = None
            warnings.extend(ed._decision(ed._plan_run({"sql": sql}, session),
                                         {"type": "production", "read_only": False}, session)["warnings"])
            return session

        with mock.patch.object(ed, "_open_session", side_effect=opened):
            again = self.call("/api/editor/run", sql=sql, confirmed=True,
                              confirm_token=asked["confirmation"]["token"])
        self.assertTrue(warnings, 'startup still warns about the unknown transaction state')
        self.assertEqual(again["status"], "complete", again)
        self.assertEqual(again["run"]["counts"]["run"], 1)
        self.assertEqual(self.session_log().count(sql), 1)

    def test_gate_12_running_status_sends_no_rows(self):
        self.run_sql("SELECT 1;\nSELECT 2 /*gate*/", wait=0)
        session = self.registry.get("tab1")
        self.until(lambda: self.logged("tab1", "SELECT 2"), "the second statement")
        status = self.call("/api/editor/status", wait=0.01)
        self.assertEqual(status["run"]["state"], "running")
        first = status["run"]["results"][0]
        self.assertEqual((first["rows"], first["row_count"]), ([], 1))
        self.release()
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["results"][0]["rows"], [["1"]])

    def test_gate_13_a_statement_that_ignores_kill_ends_the_session(self):
        with mock.patch.object(ed, "STOP_GRACE", 0.3):
            self.run_sql("SELECT 3 /*gate:nokill*/", wait=0)
            self.until(lambda: self.logged("tab1", "SELECT 3"), "the statement to start")
            self.assertTrue(self.call("/api/editor/stop")["stopped"])
            final = self.call("/api/editor/status", wait=5)
        self.assertEqual(final["run"]["state"], "session_ended")
        self.assertEqual(final["session"]["ended_reason"], "unresponsive")

    def test_gate_14_confirmation_tokens_are_used_once_and_expire(self):
        sql = "CREATE TEMPORARY TABLE tt (id INT)"
        asked = self.call("/api/editor/run", sql=sql)
        token = asked["confirmation"]["token"]
        self.assertEqual(asked["confirmation"]["expires_in"], int(ed.TOKEN_TTL))
        self.assertEqual(self.call("/api/editor/run", sql=sql, confirmed=True, confirm_token=token)["status"],
                         "complete")
        again = self.call("/api/editor/run", sql=sql, confirmed=True, confirm_token=token)
        self.assertEqual(again["status"], "needs_confirmation")
        with mock.patch.object(ed, "TOKEN_TTL", -1):
            stale = self.call("/api/editor/run", sql=sql)["confirmation"]["token"]
        self.assertEqual(self.call("/api/editor/run", sql=sql, confirmed=True, confirm_token=stale)["status"],
                         "needs_confirmation")

    def test_session_affinity(self):
        first = self.run_sql("SET @x = 1")
        self.assertEqual(first["status"], "complete")
        self.assertEqual(self.rows(self.run_sql("SELECT @x AS x")), [["1"]])
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        self.run_sql("INSERT INTO tt VALUES (1, 'a'), (2, NULL)")
        self.assertEqual(self.rows(self.run_sql("SELECT * FROM tt")), [["1", "a"], ["2", None]])
        started = self.run_sql("START TRANSACTION;\nINSERT INTO tt VALUES (3, 'c')")
        self.assertIs(started["session"]["in_transaction"], True)
        self.assertEqual(self.rows(self.run_sql("SELECT * FROM tt"))[-1], ["3", "c"])
        self.assertIs(self.call("/api/editor/status")["session"]["in_transaction"], True)
        committed = self.call("/api/editor/commit", confirmed=False)
        self.assertEqual(committed["status"], "needs_confirmation")       # Production asks before COMMIT
        committed = self.call("/api/editor/commit", confirmed=True,
                              confirm_token=committed["confirmation"]["token"])
        self.assertEqual(committed["status"], "complete")
        self.assertIs(committed["session"]["in_transaction"], False)
        self.run_sql("START TRANSACTION;\nINSERT INTO tt VALUES (4, 'd')")
        rolled = self.call("/api/editor/rollback")
        self.assertEqual(rolled["status"], "complete")
        self.assertEqual(len(self.rows(self.run_sql("SELECT * FROM tt"))), 3)
        # One client process, one connection id throughout.
        argv = (self.state / "argv.log").read_text(encoding="utf-8")
        self.assertEqual(argv.count("--xml"), 1)
        ids = {r["session"]["connection_id"] for r in (first, committed, rolled)}
        self.assertEqual(len(ids), 1)
        # Helpers are tagged; user statements are sent as written.
        log = self.session_log()
        self.assertIn("SET @x = 1", log)
        self.assertTrue(all(line.startswith(("/*myflames:editor*/", "SET @x", "SELECT", "CREATE", "INSERT",
                                             "START")) for line in log), log)

    def test_flags_and_password_handling(self):
        result = self.run_sql("SELECT 1")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.rows(result), [["1"]])
        self.assertEqual(len(result["run"]["results"]), 1)
        self.assertEqual(result["run"]["counts"]["statements"], 1)
        self.assertNotIn("SET NAMES", self.session_log())  # init stays outside the framed stdin protocol
        argv = (self.state / "argv.log").read_text(encoding="utf-8")
        for flag in ("--xml", "--binary-as-hex", "--binary-mode", "--comments", "--force", "--quick", "--unbuffered",
                     "-vv", "--skip-reconnect", "--default-character-set=utf8mb4",
                     "--init-command=SET NAMES utf8mb4", "--local-infile=0"):
            self.assertIn(repr(flag), argv)
        self.assertNotIn("s3cret-pw", argv)
        self.assertIn("defaults-exists=True", argv)
        child_argv = next(call[0][0] for call in self.processes.call_args_list if "--xml" in call[0][0])
        self.assertTrue(child_argv[1].startswith("--defaults-file="), child_argv)
        # --local-infile=0 must come right after the defaults file so a
        # hostile server cannot make the editor client send it a local file.
        self.assertEqual(child_argv[2], "--local-infile=0", child_argv)
        self.assertNotIn("--defaults-extra-file=", argv)
        session = self.registry.get("tab1")
        self.assertIsNone(session._conn._defaults_file_path)      # removed once the client connected
        self.assertNotIn("--skip-commands", argv)

    def test_mariadb_version_comment_selects_transaction_helpers_for_masked_version(self):
        script = Path(os.environ['PATH'].split(os.pathsep)[0]) / 'mysql'
        client = script.read_text(encoding='utf-8')
        client = client.replace('ENGINE = os.environ.get("FAKE_ENGINE", "mysql")', 'ENGINE = "mariadb"')
        client = client.replace('"11.4.13-MariaDB-fake" if ENGINE == "mariadb" else "8.4.11-fake"',
                                '"11.4.13", "version_comment": "MariaDB Server"')
        script.write_text(client, encoding='utf-8')
        result = self.run_sql('SELECT 1')
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['session']['engine'], 'mariadb')
        log = '\n'.join(self.session_log())
        self.assertIn('@@version_comment AS version_comment', log)
        self.assertIn('@@in_transaction AS in_transaction', log)
        self.assertNotIn('PS_CURRENT_THREAD_ID()', log)

    def test_skip_commands_when_the_client_has_it(self):
        os.environ["FAKE_COMMANDS"] = "1"
        try:
            self.run_sql("SELECT 1")
        finally:
            os.environ.pop("FAKE_COMMANDS", None)
        self.assertIn("'--skip-commands'", (self.state / "argv.log").read_text(encoding="utf-8"))

    def test_values_and_result_sets(self):
        result = self.run_sql("SELECT special;\nSELECT 1/0;\nSELECT empty;\nCALL two()")
        self.assertEqual(result["status"], "complete")
        results = result["run"]["results"]
        first = results[0]
        self.assertEqual(first["rows"][0], [None, "", "NULL", "0x00FF41", "18446744073709551615",
                                            "2024-01-02 03:04:05", 'a<b>&"c"', "line1\nline2", "1", "2"])
        self.assertEqual([c["hex"] for c in first["columns"]][:4], [False, False, False, True])
        self.assertEqual([c["name"] for c in first["columns"]][-2:], ["dup", "dup"])
        self.assertEqual(results[1]["warnings"], 1)
        self.assertEqual((results[2]["columns"], results[2]["columns_known"], results[2]["row_count"]), ([], False, 0))
        self.assertEqual([r["type"] for r in results[3:]], ["rows", "rows", "ok"])
        self.assertEqual([r["statement"] for r in results], [0, 1, 2, 3, 3, 3])
        self.assertEqual(result["run"]["counts"]["statements"], 4)

    def test_error_stops_the_script_and_the_session_survives(self):
        sql = "SELECT 1;\nSELECT * FROM nope;\nSELECT 3"
        result = self.run_sql(sql)
        self.assertEqual(result["status"], "error")
        statuses = [s["status"] for s in result["run"]["statements"]]
        self.assertEqual(statuses, ["ok", "error", "not_run"])
        error = result["run"]["error"]
        self.assertEqual((error["statement"], error["code"], error["sqlstate"]), (1, 1146, "42S02"))
        self.assertEqual(error["position"]["offset"], sql.index("SELECT * FROM nope"))
        self.assertEqual(error["position"]["line"], 2)
        again = self.run_sql("SELECT 4")
        self.assertEqual(self.rows(again), [["4"]])
        self.assertEqual(again["session"]["connection_id"], result["session"]["connection_id"])

    def test_syntax_error_position(self):
        sql = "SELECT 1;\n  SELEC 2 FROM t"
        result = self.run_sql(sql)
        self.assertEqual(result["run"]["error"]["code"], 1064)
        self.assertEqual(result["run"]["error"]["position"]["offset"], sql.index("SELEC 2"))

    def test_selection_runs_only_the_selection(self):
        sql = "SELECT 1;\nSELECT 2;\nSELECT 3"
        start = sql.index("SELECT 2")
        result = self.run_sql(sql, selection={"start": start, "end": start + len("SELECT 2")})
        self.assertEqual(result["run"]["scope"], "selection")
        self.assertEqual([s["start"] for s in result["run"]["statements"]], [start])
        self.assertEqual(self.rows(result), [["2"]])

    def test_row_limit_kills_the_statement(self):
        result = self.run_sql("SELECT n FROM big_table;\nSELECT 5", limit=120)
        self.assertEqual(result["status"], "complete")
        big = result["run"]["results"][0]
        self.assertEqual((big["row_count"], big["truncated"], big["stopped"]), (120, True, "row_limit"))
        self.assertEqual(big["label"], "stopped after 120 rows")
        self.assertLess(big["server_rows"], 200000)
        self.assertEqual(self.rows(result, 1), [["5"]])
        session = self.registry.get("tab1")
        kills = (self.state / "kills.log").read_text(encoding="utf-8")
        self.assertIn("/*myflames:editor*/ KILL QUERY %d" % session.connection_id, kills)
        self.assertNotIn("1317", json.dumps(result["run"]["error"]))
        # Load more: the same statement again with a larger limit.
        more = self.run_sql("SELECT n FROM big_table LIMIT 300", limit=1000)
        self.assertEqual((more["run"]["results"][0]["row_count"], more["run"]["results"][0]["truncated"]),
                         (300, False))

    def test_stop_keeps_the_session(self):
        started = self.run_sql("SELECT SLEEP(20);\nSELECT 2", wait=0)
        self.assertEqual(started["status"], "running")
        deadline = time.time() + 10
        while time.time() < deadline:
            session = self.registry.get("tab1")
            if session.run and session.run.current and session.run.current.kind == "user":
                break
            time.sleep(0.02)
        stopped = self.call("/api/editor/stop")
        self.assertTrue(stopped["stopped"], stopped)
        self.assertIn("KILL QUERY", stopped["message"])
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["state"], "stopped")
        # KILL QUERY makes SLEEP() return 1 without an error: the statement ended
        # normally, the next one was not run.
        self.assertEqual([s["status"] for s in final["run"]["statements"]], ["ok", "not_run"])
        self.assertEqual(self.rows(final), [["1"]])
        self.assertEqual(final["run"]["stopped"]["by"], "user")
        self.assertEqual(self.rows(self.run_sql("SELECT 7")), [["7"]])
        self.assertFalse(final["session"]["ended"])

    def test_consent_stop_helper_on_another_server_sends_no_kill(self):
        self.run_sql("SELECT 1 /*gate*/", wait=0)
        self.until(lambda: self.logged("tab1", "SELECT 1 /*gate*/"), "the statement to start")
        try:
            with mock.patch.dict(os.environ, FAKE_HELPER_MISMATCH="1"):
                stopped = self.call("/api/editor/stop")
            self.assertFalse(stopped["stopped"], stopped)
            self.assertIn("server could not be confirmed", stopped["message"].lower())
            self.assertFalse((self.state / "kills.log").exists(), "the wrong server received a KILL")
            script = (self.state / "helper-batches.log").read_text()
            self.assertIn("SET @myflames_target = ", script)
        finally:
            self.release()
            self.assertTrue(self.registry.get("tab1").run.done.wait(5))

    def test_consent_close_helper_on_another_server_sends_no_kill(self):
        self.run_sql("SELECT 1 /*gate*/", wait=0)
        self.until(lambda: self.logged("tab1", "SELECT 1 /*gate*/"), "the statement to start")
        with mock.patch.dict(os.environ, FAKE_HELPER_MISMATCH="1"):
            closed = self.call("/api/editor/close", discard=True)
        self.assertTrue(closed["closed"])
        self.assertFalse((self.state / "kills.log").exists(), "Close killed an unrelated server's statement")

    def test_consent_stop_completed_run_after_group_removal_is_an_unsent_refusal(self):
        profile = self.save_profile(type="development")
        self.store.assign_profile_group([profile["id"]], "G")
        self.connection["group_name"] = "G"
        self.assertEqual(self.run_sql("SELECT 1")["status"], "complete")
        self.store.assign_profile_group([profile["id"]], "")
        from myflames import ui
        stopped = ui.api_response("/api/editor/stop", {"connection": self.connection, "tab_id": "tab1"},
                                  self.workspace)
        self.assertFalse(stopped["stopped"])
        self.assertIn("Nothing is running", stopped["message"])
        self.assertFalse((self.state / "kills.log").exists())

    def test_stop_control_connection_scrubs_environment_and_errors(self):
        self.run_sql("SELECT 1 /*gate*/", wait=0)
        self.until(lambda: self.logged("tab1", "SELECT 1 /*gate*/"), "the statement to start")
        session = self.registry.get("tab1")
        # A connector failure may quote a credential; neither the Stop reply
        # nor the notes returned by status may retain it.
        with mock.patch.object(ed.MySQLConnection, "run_write", side_effect=ed.ConnectorError("denied s3cret-pw")):
            failed = self.call("/api/editor/stop")
        self.assertFalse(failed["stopped"])
        self.assertIn("whether KILL QUERY ran is unknown", failed["message"])
        self.assertNotIn("s3cret-pw", json.dumps(failed))
        self.assertNotIn("s3cret-pw", json.dumps(session.status()))
        secrets = {"MYSQL_PWD": "env-secret", "MYSQL_HOST": "wrong-server",
                   "MYSQL_TEST_LOGIN_FILE": "/private/login-file", "ARBITRARY_API_TOKEN": "api-secret"}
        self.processes.reset_mock()
        with mock.patch.dict(os.environ, secrets):
            self.assertTrue(self.call("/api/editor/stop")["stopped"])
        self.assertTrue(session.run.done.wait(5))
        controls = [call for call in self.processes.call_args_list
                    if "--batch" in call[0][0] and "--xml" not in call[0][0]]
        self.assertEqual(len(controls), 1)
        argv = controls[0][0][0]
        env = controls[0][1]["env"]
        self.assertNotIn("s3cret-pw", " ".join(argv))
        self.assertIn("--binary-mode", argv)
        self.assertIn("--comments", argv)
        self.assertEqual(env["USERPROFILE"], env["HOME"])
        self.assertNotEqual(env["HOME"], self.temp.name)
        self.assertFalse(os.path.exists(env["HOME"]))
        for name, secret in secrets.items():
            self.assertNotEqual(env.get(name), secret, name)

    def test_session_ending_mid_write_is_audited_as_unknown(self):
        sql = "CREATE TEMPORARY TABLE tt (id INT); SELECT SLEEP(20)"
        started = self.call("/api/editor/run", sql=sql)
        self.call("/api/editor/run", sql=sql, confirmed=True, confirm_token=started["confirmation"]["token"], wait=0)
        deadline = time.time() + 10
        while time.time() < deadline:
            run = self.registry.get("tab1").run
            if run and run.current and run.current.send.startswith("SELECT SLEEP"):
                break
            time.sleep(0.02)
        self.call("/api/editor/stop", force=True)
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual(final["run"]["state"], "session_ended")
        record = self.store.audit_records()[0]
        self.assertEqual((record["status"], record["outcome"]), ("unknown", "session_ended"))

    def test_stop_interrupting_a_statement(self):
        self.dev()
        self.run_sql("CREATE TEMPORARY TABLE tt (id INT, v TEXT)")
        self.run_sql("INSERT INTO tt VALUES (7, 'g') /*gate*/;\nSELECT 2", wait=0)
        self.until(lambda: self.logged("tab1", "INSERT INTO tt VALUES (7, 'g')"), "the INSERT to start")
        self.assertTrue(self.call("/api/editor/stop")["stopped"])
        final = self.call("/api/editor/status", wait=10)
        self.assertEqual([s["status"] for s in final["run"]["statements"]], ["stopped", "not_run"])
        self.assertEqual(final["run"]["stopped"]["message"], ed.STOPPED_TEXT)
        self.assertTrue(final["run"]["results"][0]["interrupted"])
        self.assertEqual(self.rows(self.run_sql("SELECT * FROM tt")), [])     # the INSERT was not applied
        record = [r for r in self.store.audit_records() if r["id"] == final["run"]["audit_id"]][0]
        self.assertEqual((record["status"], record["outcome"], record["error_code"]), ("error", "stopped", 1317))

    def test_force_stop_ends_and_never_reconnects(self):
        self.run_sql("SELECT SLEEP(20)", wait=0)
        time.sleep(0.3)
        result = self.call("/api/editor/stop", force=True)
        self.assertTrue(result["session"]["ended"])
        ended = self.run_sql("SELECT 1")
        self.assertEqual(ended["status"], "session_ended")
        self.assertEqual(ended["message"], "Stopped by ending the session. " + ed.SESSION_ENDED_TEXT)
        self.assertEqual((self.state / "argv.log").read_text(encoding="utf-8").count("--xml"), 1)   # no new client
        self.call("/api/editor/close")
        fresh = self.run_sql("SELECT 1")
        self.assertEqual(fresh["status"], "complete")
        self.assertNotEqual(fresh["session"]["connection_id"], result["session"]["connection_id"])

    def test_lost_connection_ends_the_session(self):
        result = self.run_sql("SELECT lose_connection();\nSELECT 2")
        self.assertEqual(result["status"], "session_ended")
        self.assertEqual([s["status"] for s in result["run"]["statements"]], ["session_ended", "not_run"])
        record = next(r for r in self.store.audit_records() if r['id'] == result['run']['audit_id'])
        self.assertEqual((record['status'], record['outcome']), ('unknown', 'session_ended'))
        self.assertEqual(result["session"]["message"], ed.SESSION_ENDED_TEXT)
        self.assertEqual(self.run_sql("SELECT 1")["status"], "session_ended")

    def test_refused_connection(self):
        os.environ["FAKE_DENY"] = "1"
        with self.assertRaises(ed.ConnectorError) as caught:
            self.run_sql("SELECT 1")
        self.assertIn("Access denied", str(caught.exception))
        self.assertNotIn("s3cret-pw", str(caught.exception))
        self.assertIsNone(self.registry.get("tab1"))

    def test_busy_and_identity(self):
        self.run_sql("SELECT SLEEP(3)", wait=0)
        with self.assertRaises(ed.EditorError) as caught:
            self.run_sql("SELECT 1")
        self.assertEqual(caught.exception.code, "busy")
        other = dict(self.connection, port=3307)
        with self.assertRaises(ed.EditorError) as caught:
            self.call("/api/editor/run", sql="SELECT 1", connection=other)
        self.assertEqual(caught.exception.code, "identity_mismatch")
        with self.assertRaises(ed.EditorError):
            self.call("/api/editor/stop", connection=dict(self.connection, user="root"))
        self.call("/api/editor/stop")

    def test_too_many_sessions(self):
        self.registry.max_sessions = 2
        self.run_sql("SELECT 1", tab="a")
        self.run_sql("SELECT 1", tab="b")
        with self.assertRaises(ed.EditorError) as caught:
            self.run_sql("SELECT 1", tab="c")
        self.assertEqual(caught.exception.code, "too_many_sessions")
        self.call("/api/editor/close", tab="a")
        self.assertEqual(self.run_sql("SELECT 1", tab="c")["status"], "complete")

    def test_idle_timeout(self):
        opened = self.call("/api/editor/open", idle_minutes=1)
        self.assertEqual(opened["session"]["idle_timeout_seconds"], 60)
        session = self.registry.get("tab1")
        session.last_used -= 61
        self.registry.reap()
        status = self.call("/api/editor/status")["session"]
        self.assertTrue(status["ended"])
        self.assertEqual(status["ended_reason"], "idle")
        self.assertIn("rolled back", status["message"])
        self.assertIsNotNone(session.proc.poll())

    def test_server_exit_ends_every_client(self):
        self.run_sql("SELECT 1", tab="a")
        self.run_sql("SELECT 1", tab="b")
        procs = [self.registry.get(t).proc for t in ("a", "b")]
        self.registry.close()
        for proc in procs:
            self.assertIsNotNone(proc.poll())

    def test_close_with_open_transaction_asks(self):
        self.run_sql("START TRANSACTION")
        result = self.call("/api/editor/close")
        self.assertEqual((result["closed"], result["reason"]), (False, "transaction_open"))
        self.assertTrue(self.call("/api/editor/close", discard=True)["closed"])
        self.assertIsNone(self.registry.get("tab1"))

    def test_status_and_close_require_the_session_connection(self):
        self.run_sql("START TRANSACTION")
        session = self.registry.get("tab1")
        strangers = [None, dict(self.connection, host="other"), dict(self.connection, port=3307),
                     dict(self.connection, user="other"), dict(self.connection, profile_id="other"),
                     dict(self.connection, ssl_mode="REQUIRED"), dict(self.connection, ssl_ca="other.pem")]
        for action in ("status", "close"):
            path = "/api/editor/" + action
            unknown = self.call(path, tab="missing", discard=True)
            for connection in strangers:
                with self.subTest(action=action, connection=connection):
                    request = {"tab_id": "tab1", "discard": True}
                    if connection is not None:
                        request["connection"] = connection
                    with mock.patch.object(session, "end", wraps=session.end) as end:
                        self.assertEqual(ed.api_response(path, request, self.workspace), unknown)
                        end.assert_not_called()
                    self.assertIs(self.registry.get("tab1"), session)
                    self.assertFalse(session.ended)
                    self.assertTrue(session.in_transaction)
                    self.assertIsNone(session.proc.poll())
        # Password and schema changes do not transfer ownership to another endpoint.
        same = dict(self.connection, password="changed", database="another_schema")
        self.assertEqual(self.call("/api/editor/status", connection=same)["session"]["connection_id"],
                         session.connection_id)
        self.assertFalse(self.call("/api/editor/close", connection=same)["closed"])
        self.assertTrue(self.call("/api/editor/close", connection=same, discard=True)["closed"])
        self.assertIsNone(self.registry.get("tab1"))
        self.assertIsNotNone(session.proc.poll())

    def test_close_stop_and_rollback_survive_a_policy_change(self):
        profile = self.save_profile(type="production")
        self.run_sql("START TRANSACTION")
        session = self.registry.get("tab1")
        self.store.save("profile", dict(profile, type="development", read_only=True), profile["id"])
        self.assertEqual(self.call("/api/editor/status")["session"]["connection_id"], session.connection_id)
        self.assertTrue(self.call("/api/editor/stop")["session"] is not None)
        self.assertEqual(self.call("/api/editor/rollback")["status"], "complete")
        self.assertFalse(session.in_transaction)
        closed = self.call("/api/editor/close")
        self.assertTrue(closed["closed"])
        self.assertTrue(closed["session"]["ended"])
        self.assertIsNone(self.registry.get("tab1"))
        self.assertIsNotNone(session.proc.poll())
        # A different endpoint still gets the unknown-tab answer.
        self.store.save("profile", dict(profile, type="production", read_only=False), profile["id"])
        self.run_sql("SELECT 1")
        other = dict(self.connection, user="other")
        self.assertEqual(self.call("/api/editor/close", connection=other),
                         self.call("/api/editor/close", tab="missing"))
        self.assertIsNotNone(self.registry.get("tab1"))
        with self.assertRaises(ed.EditorError):
            self.call("/api/editor/stop", connection=other)

    def test_ended_session_results_keep_their_connection_owner(self):
        self.run_sql("SELECT 42")
        session = self.registry.get("tab1")
        session.end("closed", ed.SESSION_ENDED_TEXT)
        other = dict(self.connection, user="other")
        for action in ("status", "close"):
            path = "/api/editor/" + action
            self.assertEqual(self.call(path, connection=other), self.call(path, tab="missing"))
            self.assertIs(self.registry.get("tab1"), session)
        owned = self.call("/api/editor/status")
        self.assertTrue(owned["session"]["ended"])
        self.assertIsNotNone(owned["run"])
        self.assertTrue(self.call("/api/editor/close")["closed"])
        self.assertIsNone(self.registry.get("tab1"))

    def test_security_session_endpoints_reject_other_owners_without_disclosure(self):
        for ended in (False, True):
            tab = "ended" if ended else "live"
            self.run_sql("SELECT 42", tab=tab)
            session = self.registry.get(tab)
            session.name = "private-production-account"
            if ended:
                session.end("closed", "Private disconnect details")
            other = dict(self.connection, user="other")
            for action in ("run", "commit", "rollback", "stop", "preview", "open"):
                with self.subTest(ended=ended, action=action):
                    with mock.patch.object(session, "status") as status, \
                            mock.patch.object(session, "start_run") as start, \
                            mock.patch.object(session, "stop") as stop, \
                            mock.patch.object(ed, "EditorSession") as create:
                        with self.assertRaises(ed.EditorError) as caught:
                            self.call("/api/editor/" + action, tab=tab, connection=other, sql="SELECT 9")
                        self.assertEqual(caught.exception.code, "identity_mismatch")
                        self.assertNotIn(session.name, str(caught.exception))
                        self.assertNotIn(self.connection["host"], str(caught.exception))
                        self.assertIn("another connection", str(caught.exception))
                        self.assertIn("Close it", str(caught.exception))
                        self.assertNotIn("Private disconnect", str(caught.exception))
                        status.assert_not_called()
                        start.assert_not_called()
                        stop.assert_not_called()
                        create.assert_not_called()
                    self.assertIs(self.registry.get(tab), session)

    def test_security_racing_open_cannot_replace_another_owners_ended_session(self):
        other = dict(self.connection, user="other")
        captured = []

        def fill(payload):
            self.call("/api/editor/open", connection=other)
            session = self.registry.get("tab1")
            session.name = "private-production-account"
            session.end("closed", "Private disconnect details")
            captured.append(session)
            return payload

        with self.assertRaises(ed.EditorError) as caught:
            ed.api_response("/api/editor/run", {"tab_id": "tab1", "connection": self.connection,
                                               "sql": "SELECT 9", "wait": 5}, self.workspace, fill)
        self.assertEqual(caught.exception.code, "identity_mismatch")
        self.assertNotIn(captured[0].name, str(caught.exception))
        self.assertIs(self.registry.get("tab1"), captured[0])
        self.assertFalse(self.logged("tab1", "SELECT 9"))

    def test_security_racing_run_uses_the_authenticated_password_for_history(self):
        def fill(payload):
            self.call("/api/editor/open", connection=dict(self.connection, password="racing-session-secret"))
            return payload

        result = ed.api_response("/api/editor/run", {
            "tab_id": "tab1", "connection": self.connection,
            "sql": "SELECT 'racing-session-secret'", "wait": 5,
        }, self.workspace, fill)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.call("/api/editor/history")["items"][0]["sql"], "SELECT '[redacted]'")

    def test_security_ended_owner_can_explicitly_reconnect(self):
        self.run_sql("SELECT 42")
        previous = self.registry.get("tab1")
        previous.end("closed", ed.SESSION_ENDED_TEXT)
        self.assertEqual(self.run_sql("SELECT 1")["status"], "session_ended")
        same = dict(self.connection, password="replacement-password", database="another_schema")
        opened = self.call("/api/editor/open", connection=same)
        self.assertFalse(opened["session"]["ended"])
        self.assertIsNot(self.registry.get("tab1"), previous)
        self.assertEqual(self.registry.get("tab1").identity, previous.identity)

    def test_security_ended_session_requires_exact_identity_after_policy_change(self):
        profile = self.save_profile(type="production")
        for read_only in (False, True):
            with self.subTest(read_only=read_only):
                self.store.save("profile", dict(profile, type="production", read_only=False), profile["id"])
                self.call("/api/editor/open")
                previous = self.registry.get("tab1")
                previous.end("closed", ed.SESSION_ENDED_TEXT)
                self.store.save("profile", dict(profile, type="development", read_only=read_only), profile["id"])
                for action in ("run", "commit", "open"):
                    with self.subTest(action=action):
                        with self.assertRaises(ed.EditorError) as caught:
                            self.call("/api/editor/" + action, sql="SELECT 1")
                        self.assertEqual(caught.exception.code, "identity_mismatch")
                        self.assertIs(self.registry.get("tab1"), previous)
                # Status, Stop, Rollback and Close follow endpoint ownership, not the policy.
                self.assertEqual(self.call("/api/editor/status")["session"]["connection_id"],
                                 previous.connection_id)
                self.assertFalse(self.call("/api/editor/stop")["session"] is None)
                self.assertEqual(self.call("/api/editor/rollback")["status"], "session_ended")
                self.assertTrue(self.call("/api/editor/close")["closed"])
                self.assertIsNone(self.registry.get("tab1"))
                opened = self.call("/api/editor/open")
                self.assertFalse(opened["session"]["ended"])
                self.assertEqual(opened["session"]["read_only_transactions"], read_only)
                self.assertIsNot(self.registry.get("tab1"), previous)
                result = self.call("/api/editor/run", sql="SET @x = 1")
                self.assertEqual(result["status"], "refused" if read_only else "complete")
                self.call("/api/editor/close", discard=True)

    def test_security_ended_owner_still_requires_profile_host_and_tls(self):
        self.save_profile(type="production")
        self.run_sql("SELECT 42")
        session = self.registry.get("tab1")
        session.end("closed", ed.SESSION_ENDED_TEXT)
        other_profile = self.store.save("profile", {"name": "other", "host": "127.0.0.1", "port": 3306,
                                                     "user": "app"})
        strangers = [dict(self.connection, profile_id=other_profile["id"]),
                     dict(self.connection, host="other"), dict(self.connection, ssl_mode="REQUIRED"),
                     dict(self.connection, ssl_ca="other.pem")]
        for connection in strangers:
            with self.subTest(connection=connection):
                with self.assertRaises(ed.EditorError) as caught:
                    self.call("/api/editor/open", connection=connection)
                self.assertEqual(caught.exception.code, "identity_mismatch")
                self.assertIs(self.registry.get("tab1"), session)
                self.assertIsNone(self.call("/api/editor/status", connection=connection)["session"])
                self.assertIsNone(self.call("/api/editor/close", connection=connection)["session"])
                self.assertIs(self.registry.get("tab1"), session)

    def test_security_export_does_not_look_up_a_session(self):
        with mock.patch.object(self.registry, "get", side_effect=AssertionError("session lookup")):
            exported = self.call("/api/editor/export", format="json",
                                 result={"columns": ["value"], "rows": [["caller-owned"]]})
        self.assertEqual(json.loads(exported["content"])["rows"], [["caller-owned"]])

    def test_security_reused_session_redacts_password_from_history_and_audit(self):
        self.run_sql("SELECT 1")
        request = dict(self.connection)
        password = request.pop("password")
        session = self.registry.get("tab1")
        self.assertNotIn("profile_id", request)
        result = self.run_sql("SELECT 's3cret-pw'", connection=request)
        self.assertEqual(result["status"], "complete")
        self.assertIs(self.registry.get("tab1"), session)
        history = self.call("/api/editor/history")["items"][0]
        self.assertEqual(history["sql"], "SELECT '[redacted]'")
        # Refused and declined writes are audited before credential lookup.
        for decline in (False, True):
            result = self.call("/api/editor/run", connection=request,
                               sql="SET @x = 's3cret-pw'", decline=decline)
            self.assertEqual(result["status"], "declined" if decline else "needs_confirmation")
            self.assertNotIn(password, json.dumps(self.store.audit_records()[0]))
        # Exercise the allowed run too: its audit and history are persisted
        # after credential lookup, with no password/profile in this request.
        executed = self.run_sql("SET @x = 's3cret-pw'", connection=request)
        self.assertEqual(executed["status"], "complete")
        record = next(r for r in self.store.audit_records() if r["id"] == executed["run"]["audit_id"])
        self.assertEqual(record["status"], "ok")
        self.assertEqual(record["statements"], ["SET @x = '[redacted]'"])
        self.assertEqual(self.call("/api/editor/history")["items"][0]["sql"], "SET @x = '[redacted]'")
        self.assertNotIn(password.encode(), self.store.path.read_bytes())

    def test_error_echo_of_a_credential_keyword_never_reaches_the_audit(self):
        secret = "x9secret"
        # A failed statement that carried a credential always stores the error
        # code prefix plus the fixed sentence, never the server's echo text
        # (any lc_messages language). Either way the secret never persists.
        for sql in ("CHANGE REPLICATION SOURCE TO SOURCE_HOST='h', MASTER_PASSWORD='%s'" % secret,
                    "CREATE USER u IDENTIFIED WITH p BY '%s'" % secret):
            with self.subTest(sql=sql):
                result = self.run_sql(sql)
                self.assertEqual(result["status"], "error")
                record = next(r for r in self.store.audit_records()
                              if r["id"] == result["run"]["audit_id"])
                self.assertEqual(record["error_code"], 1064)
                self.assertEqual(record["statements"][0], sql.replace(secret, "[redacted]"))
                self.assertNotIn(secret, record["message"])
                for name, text in (("record", json.dumps(record)),
                                   ("audit_report", json.dumps(dbops.audit_report(self.store))),
                                   ("export json", json.dumps(dbops.audit_export(self.store, "json"))),
                                   ("export csv", json.dumps(dbops.audit_export(self.store, "csv")))):
                    self.assertNotIn(secret, text, name)

    def test_failed_large_credential_statement_stays_within_budget(self):
        # A failed ~230 KB credential statement finishes the error path in
        # linear time and stores no secret (no diff scan over the statement).
        # Wide rows keep the byte count up without per-literal planning cost.
        secret = "x9secret"
        row = "(1, '" + "v" * 22000 + "')"
        sql = ("INSERT INTO t (id, v) VALUES\n%s;\nALTER USER u IDENTIFIED BY '%s'"
               % (",\n".join([row] * 10), secret))
        self.assertGreater(len(sql), 210 * 1024)
        # Count lexer calls over large text instead of asserting wall time:
        # a planning regression that rescans per literal multiplies this
        # count, and a loaded CI runner cannot flake it. The generous
        # absolute bound below still catches a quadratic error path, which
        # takes minutes at this size.
        real_lex = dbops.lex_sql
        large_scans = []

        def counting(sql_text, *args, **kwargs):
            if isinstance(sql_text, str) and len(sql_text) > 64 * 1024:
                large_scans.append(len(sql_text))
            return real_lex(sql_text, *args, **kwargs)

        began = time.monotonic()
        with mock.patch.object(dbops, "lex_sql", counting):
            result = self.run_sql(sql)
        elapsed = time.monotonic() - began
        print('LARGE_CREDENTIAL_TIMING %.6fs large_lex_calls=%d' % (elapsed, len(large_scans)),
              flush=True)
        self.assertLessEqual(len(large_scans), _LARGE_LEX_CALL_BUDGET)
        self.assertLess(elapsed, _budget(60.0))
        self.assertEqual(result["status"], "error")
        record = next(r for r in self.store.audit_records() if r["id"] == result["run"]["audit_id"])
        self.assertEqual(record["error_code"], 1064)
        self.assertEqual(record["statements"][-1], "ALTER USER u IDENTIFIED BY '[redacted]'")
        for name, text in (("record", json.dumps(record)),
                           ("audit_report", json.dumps(dbops.audit_report(self.store))),
                           ("export json", json.dumps(dbops.audit_export(self.store, "json"))),
                           ("export csv", json.dumps(dbops.audit_export(self.store, "csv")))):
            self.assertNotIn(secret, text, name)

    def test_unknown_transaction_state(self):
        os.environ["FAKE_PS"] = "off"
        try:
            status = self.call("/api/editor/open")["session"]
        finally:
            os.environ.pop("FAKE_PS", None)
        self.assertIsNone(status["in_transaction"])
        self.assertIn("unknown", status["transaction_note"])

    # -- safety -------------------------------------------------------------------------
    def test_review_binds_on_error_before_any_statement_is_sent(self):
        sql = 'SET @sf_review = 1; SELECT * FROM nope; SET @sf_review = 2'
        for reviewed, executed in (('stop', 'continue'), ('continue', 'stop')):
            for opened in (False, True):
                with self.subTest(reviewed=reviewed, opened=opened):
                    tab = 'sf-%s-%s' % (reviewed, opened)
                    if opened:
                        self.call('/api/editor/open', tab=tab)
                    asked = self.call('/api/editor/run', tab=tab, sql=sql, on_error=reviewed)
                    self.assertEqual(asked['status'], 'needs_confirmation')
                    refused = self.call('/api/editor/run', tab=tab, sql=sql, on_error=executed,
                                        confirmed=True, confirm_token=asked['confirmation']['token'])
                    self.assertEqual(refused['status'], 'needs_confirmation')
                    session = self.registry.get(tab)
                    self.assertTrue(session is None or session.run is None, 'mismatched mode started a run')
                    record = next(r for r in self.store.audit_records() if r['id'] == refused['audit_id'])
                    self.assertEqual(record['status'], 'refused')

    def test_review_accepts_same_on_error_mode_and_preserves_execution(self):
        sql = 'SET @sf_review = 1; SELECT * FROM nope; SET @sf_review = 2'
        for mode in ('stop', 'continue'):
            with self.subTest(mode=mode):
                result = self.run_sql(sql, tab='sf-same-' + mode, on_error=mode)
                self.assertEqual(result['status'], 'error')
                self.assertEqual(result['run']['on_error'], mode)
                self.assertEqual([s['status'] for s in result['run']['statements']],
                                 ['ok', 'error', 'not_run' if mode == 'stop' else 'ok'])

    def save_profile(self, **safety):
        profile = self.store.save("profile", dict({"name": "dev", "host": "127.0.0.1", "port": 3306, "user": "app"},
                                                  **safety))
        self.connection = {"host": "127.0.0.1", "port": 3306, "user": "app", "password": "s3cret-pw",
                           "profile_id": profile["id"]}
        return profile

    def test_review_policy_race_during_password_lookup(self):
        for field, value in (("read_only", True), ("type", "production")):
            for existing in (False, True):
                with self.subTest(field=field, existing=existing):
                    profile = self.save_profile(type="development")
                    tab = "race-%s-%s" % (field, existing)
                    if existing:
                        self.call("/api/editor/open", tab=tab)
                    def fill(payload):
                        self.store.save("profile", dict(profile, **{field: value}), profile["id"])
                        return payload
                    reply = ed.api_response("/api/editor/run", {
                        "tab_id": tab, "connection": self.connection,
                        "sql": "INSERT INTO tt VALUES (1, 'x')", "wait": 15,
                    }, self.workspace, fill)
                    self.assertEqual(reply["status"], "refused")
                    self.assertIn("nothing was sent", reply["message"].lower())
                    session = self.registry.get(tab)
                    if session:
                        self.assertFalse(self.logged(tab, "INSERT INTO tt"))

    def test_open_lowering_safe_updates_rereads_policy_after_password_lookup(self):
        for field, value in (("read_only", True), ("type", "production")):
            for existing in (False, True):
                with self.subTest(field=field, existing=existing):
                    profile = self.save_profile(type="development")
                    tab = "open-%s-%s" % (field, existing)
                    if existing:
                        self.call("/api/editor/open", tab=tab)

                    def fill(payload):
                        self.store.save("profile", dict(profile, **{field: value}), profile["id"])
                        return payload
                    reply = ed.api_response("/api/editor/open", {
                        "tab_id": tab, "connection": self.connection, "safe_updates": False, "wait": 15,
                    }, self.workspace, fill)
                    self.assertEqual(reply["status"], "refused")
                    self.assertIn("nothing was sent", reply["message"].lower())
                    if existing:
                        self.assertFalse(self.logged(tab, ed.SAFE_UPDATES_OFF))
                    else:
                        self.assertIsNone(self.registry.get(tab))

    def test_open_lowering_safe_updates_rereads_policy_after_connecting(self):
        """Security review: the policy can change while the client connects
        (after the password-lookup re-read); SET sql_safe_updates = 0 must not
        be sent then. A session this request started is ended, not left open
        with safe updates deferred under the old policy."""
        original = ed._open_session
        for field, value in (("read_only", True), ("type", "production")):
            for existing in (False, True):
                with self.subTest(field=field, existing=existing):
                    profile = self.save_profile(type="development")
                    tab = "connect-%s-%s" % (field, existing)
                    if existing:
                        self.call("/api/editor/open", tab=tab)
                    opened = []

                    def connect(*args, **kwargs):
                        session = original(*args, **kwargs)
                        opened.append(session)
                        self.store.save("profile", dict(profile, **{field: value}), profile["id"])
                        return session
                    audits = len(self.store.audit_records())
                    with mock.patch.object(ed, "_open_session", side_effect=connect):
                        reply = self.call("/api/editor/open", tab=tab, safe_updates=False)
                    self.assertEqual(reply["status"], "refused")
                    self.assertIn("nothing was sent", reply["message"].lower())
                    session = opened[0]
                    log = self.state / ("session-%d.log" % session.connection_id)
                    self.assertFalse(log.exists() and ed.SAFE_UPDATES_OFF in log.read_text(encoding="utf-8"))
                    records = self.store.audit_records()
                    self.assertEqual(len(records), audits + 1)
                    self.assertEqual((records[0]["operation"], records[0]["status"], records[0]["statements"]),
                                     ("editor_safe_updates", "refused", [ed.SAFE_UPDATES_OFF]))
                    if existing:
                        self.assertIs(self.registry.get(tab), session)
                        self.assertFalse(session.ended)
                        self.assertEqual(reply["session"]["state"], "idle")
                    else:
                        self.assertIsNone(self.registry.get(tab))
                        self.assertTrue(session.ended)
                        self.assertIsNone(reply["session"])

    def test_review_drop_database_requires_exact_typed_target(self):
        for ctype in ("production", "development"):
            self.save_profile(type=ctype)
            for sql, target in (("DROP DATABASE Camel", "Camel"),
                                ("DROP SCHEMA IF EXISTS `a``b`", "a`b"),
                                ("/*!80000 DROP DATABASE `Mixed` */", "Mixed")):
                with self.subTest(type=ctype, sql=sql):
                    asked = self.call("/api/editor/run", sql=sql)
                    self.assertEqual(asked["confirmation"]["typed_target"], target)
                    for typed in (None, target.lower(), target + " "):
                        if typed == target:
                            continue
                        answer = self.call("/api/editor/run", sql=sql, confirmed=True,
                                           confirm_token=asked["confirmation"]["token"], typed_target=typed)
                        self.assertEqual(answer["status"], "needs_confirmation")
                        asked = answer
                    answer = self.call("/api/editor/run", sql=sql, confirmed=True,
                                       confirm_token=asked["confirmation"]["token"], typed_target=target)
                    if self.engine == "mariadb" and sql.startswith("/*!80000"):
                        # The bound MariaDB skips this DROP, so the allowed
                        # no-op runs without asking for another confirmation.
                        self.assertEqual(answer["run"]["statements"][0]["kind"], "read")
                        self.assertIsNone(answer["run"]["audit_id"])
                    self.assertEqual(answer["status"], "complete", answer)
                    self.assertEqual(self.session_log().count(sql), 1)
                    self.registry.close()
                    self.registry = ed.EditorSessions(reap_every=0)
                    self.workspace.editor = self.registry
                    self.addCleanup(self.registry.close)

    def test_review_multiple_ddl_refused_before_password(self):
        for sql in ("DROP TABLE a; DROP TABLE b", "CREATE TABLE a (n int); ALTER TABLE a ADD b int",
                    "DELIMITER $$\nDROP TABLE a; DROP TABLE b$$"):
            fill = mock.Mock(side_effect=AssertionError("must refuse before password lookup"))
            reply = ed.api_response("/api/editor/run", {"tab_id": "ddl", "connection": self.connection,
                                    "sql": sql, "scope": "all", "confirmed": True}, self.workspace, fill)
            self.assertEqual(reply["status"], "refused")
            self.assertIn("one at a time", reply["message"])
            fill.assert_not_called()

    def test_review_alter_context_rechecked_under_run_lock(self):
        sql = "ALTER TABLE tt ADD COLUMN c INT"
        review = {"schema": "reviewed", "table": "tt", "warnings": []}
        original = ed.EditorSession._helper_row
        def row(session, step):
            # Only the ALTER context re-check (refresh_state's combined state
            # read also selects DATABASE() AS database_name since the default
            # database picker).
            if "SELECT DATABASE() AS database_name" in step.send:
                self.assertTrue(session.run_lock.locked())
                return {"database_name": "changed"}
            return original(session, step)
        with mock.patch.object(ed, "_alter_review", return_value=review), \
                mock.patch.object(ed.EditorSession, "_helper_row", row):
            asked = self.call("/api/editor/run", sql=sql)
            with self.assertRaisesRegex(ed.EditorError, "context changed"):
                self.call("/api/editor/run", sql=sql, confirmed=True,
                          confirm_token=asked["confirmation"]["token"])
        self.assertFalse(self.logged("tab1", sql))
        self.assertFalse(self.logged("tab1", ed.ALTER_LOCK_WAIT))
        self.assertEqual(self.store.audit_records()[0]["outcome"], "target_changed")

    def test_review_index_actions_audit_exact_index_after_confirmation(self):
        visibility = 'IGNORED' if self.engine == 'mariadb' else 'INVISIBLE'
        for clause, index in (('ALTER INDEX `i``x` ' + visibility, 'i`x'), ('DROP INDEX i', 'i'),
                              ('DROP PRIMARY KEY', 'PRIMARY')):
            with self.subTest(engine=self.engine, clause=clause):
                sql = 'ALTER TABLE test.tt ' + clause
                with mock.patch.object(ed, '_alter_review', return_value={'schema': 'test', 'table': 'tt', 'warnings': []}):
                    done = self.run_sql(sql)
                self.assertNotEqual(done['status'], 'needs_confirmation')
                records = self.store.audit_records()
                self.assertEqual(records[0]['target']['alter_table'], {'schema': 'test', 'table': 'tt', 'index': index})
                self.assertEqual(records[0]['operation'], 'editor_run')
                self.assertIn('alter_context', records[0]['verified'])
                self.assertIn(sql, records[0]['statements'])

    def test_review_alter_guard_error_stops_before_ddl(self):
        # Change this test's fake binary only, leaving the shared fixture intact.
        client = Path(self.temp.name) / "bin" / "mysql"
        text = client.read_text(encoding="utf-8")
        text = text.replace("        upper = text.upper()\n", "        upper = text.upper()\n"
                            "        if upper == 'SET SESSION LOCK_WAIT_TIMEOUT = 5':\n"
                            "            self.error(line, 1227, '42000', 'Guard denied')\n"
                            "            return\n")
        client.write_text(text)
        sql = "ALTER TABLE test.tt ADD COLUMN c INT"
        with mock.patch.object(ed, "_alter_review", return_value={"schema": "test", "table": "tt", "warnings": []}):
            done = self.run_sql(sql)
        self.assertEqual(done["status"], "error")
        self.assertEqual(done["run"]["error"]["code"], 1227)
        self.assertFalse(self.logged("tab1", sql))
        self.assertEqual(done["run"]["statements"][1]["status"], "not_run")

    def test_review_policy_changes_after_session_start(self):
        profile = self.save_profile(type="development")
        original = ed._open_session
        opened = []
        def opening(*args, **kwargs):
            session = original(*args, **kwargs)
            opened.append(session)
            self.store.save("profile", dict(profile, read_only=True), profile["id"])
            return session
        with mock.patch.object(ed, "_open_session", side_effect=opening):
            result = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (1, 'x')")
        self.assertEqual(result["status"], "refused")
        # The session this run started is ended, and nothing reached it.
        self.assertIsNone(self.registry.get("tab1"))
        log = self.state / ("session-%d.log" % opened[0].connection_id)
        self.assertFalse(log.exists() and "INSERT INTO tt" in log.read_text(encoding="utf-8"))

    def test_review_policy_refusal_ends_only_a_session_the_run_started(self):
        """The final policy re-read refuses the run. A session this request
        started is ended and removed (not left open until Close); a session
        the tab already had is kept."""
        original = ed._open_session
        for existing in (False, True):
            with self.subTest(existing=existing):
                profile = self.save_profile(type="development")
                tab = "final-%s" % existing
                if existing:
                    self.call("/api/editor/open", tab=tab)
                before = self.registry.get(tab)
                opened = []

                def opening(*args, **kwargs):
                    session = original(*args, **kwargs)
                    opened.append(session)
                    return session

                def drift(*args, **kwargs):
                    # The last re-read before start_run sees the new policy.
                    self.store.save("profile", dict(profile, read_only=True), profile["id"])
                    return real_run(*args, **kwargs)
                real_run = ed.Run
                with mock.patch.object(ed, "_open_session", side_effect=opening), \
                        mock.patch.object(ed, "Run", side_effect=drift):
                    result = self.call("/api/editor/run", tab=tab, sql="INSERT INTO tt VALUES (1, 'x')")
                self.assertEqual(result["status"], "refused")
                self.assertIn("nothing was sent", result["message"].lower())
                if existing:
                    self.assertEqual(opened, [])
                    self.assertIs(self.registry.get(tab), before)
                    self.assertFalse(before.ended)
                    self.assertEqual(result["session"]["state"], "idle")
                    self.assertFalse(self.logged(tab, "INSERT INTO tt"))
                else:
                    self.assertEqual(len(opened), 1)
                    self.assertTrue(opened[0].ended)
                    self.assertIsNone(self.registry.get(tab))
                    self.assertIsNone(result["session"])
                    log = self.state / ("session-%d.log" % opened[0].connection_id)
                    self.assertFalse(log.exists() and "INSERT INTO tt" in log.read_text(encoding="utf-8"))

    def test_review_policy_refusal_keeps_a_new_session_another_request_holds(self):
        """Review gate: between creating the session and the final re-read,
        another request can take the session for its own run (run_lock is held
        for the whole run). The refused request must not end it."""
        profile = self.save_profile(type="development")
        original = ed._open_session
        real_run = ed.Run
        opened = []

        def opening(*args, **kwargs):
            session = original(*args, **kwargs)
            opened.append(session)
            return session

        def drift(*args, **kwargs):
            self.store.save("profile", dict(profile, read_only=True), profile["id"])
            self.assertTrue(opened[0].run_lock.acquire(False))  # another request's run
            return real_run(*args, **kwargs)
        with mock.patch.object(ed, "_open_session", side_effect=opening), \
                mock.patch.object(ed, "Run", side_effect=drift):
            result = self.call("/api/editor/run", tab="held", sql="INSERT INTO tt VALUES (1, 'x')")
        try:
            self.assertEqual(result["status"], "refused")
            self.assertFalse(opened[0].ended)
            self.assertIs(self.registry.get("held"), opened[0])
            self.assertIsNotNone(result["session"])
        finally:
            opened[0].run_lock.release()

    def test_review_alter_guard_is_shown_and_sent_in_same_session(self):
        sql = "ALTER TABLE test.tt ADD COLUMN c INT"
        with mock.patch.object(ed, "_alter_review", return_value={
                "schema": "test", "table": "tt", "approx_bytes": 1234,
                "metadata_locks": [], "transactions": [], "warnings": [],
                "suggestion": sql + ", ALGORITHM=INPLACE, LOCK=NONE"}):
            asked = self.call("/api/editor/run", sql=sql)
            self.assertEqual(asked["confirmation"]["alter_preflight"]["approx_bytes"], 1234)
            self.assertEqual(asked["confirmation"]["statements"],
                             [ed.ALTER_LOCK_WAIT, sql])
            done = self.call("/api/editor/run", sql=sql, confirmed=True,
                             confirm_token=asked["confirmation"]["token"])
            self.assertIn(done["status"], ("complete", "error"))
            log = self.session_log()
            self.assertLess(log.index(ed.ALTER_LOCK_WAIT), log.index(sql))
            self.assertNotIn(sql + ", ALGORITHM=INPLACE, LOCK=NONE", log)
            records = self.store.audit_records()
            self.assertTrue(any(r["statements"] == [ed.ALTER_LOCK_WAIT, sql] for r in records))

    def test_production_confirms_writes_and_audits(self):
        asked = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (1, 'x'); SELECT 1")
        self.assertEqual(asked["status"], "needs_confirmation")
        confirmation = asked["confirmation"]
        self.assertEqual(confirmation["statements"], ["INSERT INTO tt VALUES (1, 'x')", "SELECT 1"])
        self.assertEqual(confirmation["title"], "Production connection")
        self.assertIsNone(self.registry.get("tab1"))         # nothing opened before the confirmation
        again = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (1, 'x'); SELECT 1", confirmed=True)
        self.assertEqual(again["status"], "needs_confirmation")   # confirmed needs the token of what was shown
        changed = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (2, 'x'); SELECT 1", confirmed=True,
                            confirm_token=confirmation["token"])
        self.assertEqual(changed["status"], "needs_confirmation")
        blocked = self.store.audit_records()
        self.assertEqual(len(blocked), 3)
        self.assertTrue(all((r["status"], r["outcome"]) == ("refused", "needs_confirmation") for r in blocked))
        run = self.call("/api/editor/run", sql="CREATE TEMPORARY TABLE tt (id INT); INSERT INTO tt VALUES (1, 'x')",
                        confirmed=True, confirm_token=self.call(
                            "/api/editor/run", sql="CREATE TEMPORARY TABLE tt (id INT); INSERT INTO tt VALUES (1, 'x')"
                        )["confirmation"]["token"])
        self.assertEqual(run["status"], "complete")
        records = self.store.audit_records()
        self.assertEqual(len(records), 5)  # four unconfirmed requests and the completed run
        self.assertEqual((records[0]["status"], records[0]["operation"], records[0]["surface"]),
                         ("ok", "editor_run", "ui"))
        self.assertEqual(records[0]["statements"], ["CREATE TEMPORARY TABLE tt (id INT)",
                                                    "INSERT INTO tt VALUES (1, 'x')"])
        self.assertEqual(run["run"]["audit_id"], records[0]["id"])
        # Reads are not audited.
        self.run_sql("SELECT 1")
        self.assertEqual(len(self.store.audit_records()), 5)
        # Production starts with sql_safe_updates on.
        self.assertIs(run["session"]["safe_updates"], True)
        self.assertIn("/*myflames:editor*/ SET SESSION sql_safe_updates = 1", self.session_log())

    def test_secrets_are_redacted_in_audit_and_history(self):
        sql = "CREATE USER u IDENTIFIED BY 'hunter2'; SELECT 's3cret-pw'"
        self.run_sql(sql)
        record = self.store.audit_records()[0]
        self.assertEqual(record["statements"], ["CREATE USER u IDENTIFIED BY '[redacted]'", "SELECT '[redacted]'"])
        history = self.call("/api/editor/history")["items"][0]
        self.assertNotIn("hunter2", history["sql"])
        self.assertNotIn("s3cret-pw", json.dumps(history))
        self.assertNotIn("s3cret-pw", json.dumps(record))

    def test_gate351_secret_variables_and_slash_urls_leave_no_editor_secrets(self):
        for sql, secret in (("SET GLOBAL wsrep_sst_auth = 'sst:gate351-secret'", 'sst:gate351-secret'),
                            ("CREATE TABLE t (a int) ENGINE=FEDERATED "
                             "CONNECTION='mysql://fed:Zq9/S3cr3t@remote:3306/db/t'", 'Zq9/S3cr3t')):
            with self.subTest(sql=sql):
                result = self.run_sql(sql)
                self.assertEqual(result['status'], 'complete')
                record = self.store.audit_records()[0]
                self.assertEqual(record['operation'], 'editor_run')
                history = self.call('/api/editor/history')['items'][0]
                saved = ed.saved_query_entry('redaction regression', '', sql, '', None)
                for sink, value in (('audit', record), ('history', history), ('saved', saved)):
                    with self.subTest(sink=sink):
                        self.assertNotIn(secret, json.dumps(value))
                        self.assertIn('[redacted]', json.dumps(value))

    def test_gate351_rejected_secret_variable_is_redacted_in_editor_errors(self):
        # Reject the user SET through the real framed stderr parser. The
        # session's password is different, so only inventory-based redaction
        # can remove this value from the error audit and plan-helper errors.
        client = Path(self.temp.name) / 'bin' / 'mysql'
        source = client.read_text(encoding='utf-8')
        source = source.replace('        upper = text.upper()\n',
                                '        upper = text.upper()\n'
                                '        if (upper.startswith("SET GLOBAL WSREP_SST_AUTH = ") or\n'
                                '                "REJECT_SECRET()" in text):\n'
                                '            self.error(line, 1231, "42000", '
                                '"Variable \'wsrep_sst_auth\' can\'t be set to the value of \'sst:private\'")\n'
                                '            return\n')
        client.write_text(source, encoding='utf-8')
        result = self.run_sql("SET GLOBAL wsrep_sst_auth = 'sst:private'")
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['run']['error']['code'], 1231)
        expected = "Variable 'wsrep_sst_auth' can't be set to the value of '[redacted]'"
        # The failed statement carried a credential: the audit record keeps
        # the error code prefix plus the fixed sentence, never the server text.
        record = self.store.audit_records()[0]
        self.assertEqual(record['error_code'], 1231)
        self.assertEqual(record['message'], "ERROR 1231: " + dbops.CREDENTIAL_MESSAGE_OMITTED)
        for sink, value in (('audit', self.store.audit_records()[0]),
                            ('history', self.call('/api/editor/history')['items'][0])):
            with self.subTest(sink=sink):
                self.assertNotIn('sst:private', json.dumps(value))
                self.assertIn('[redacted]', json.dumps(value))
        session = self.registry.get('tab1')
        with self.assertRaises(ed.EditorError) as caught:
            session.run_plan("SELECT 'REJECT_SECRET()'", 'explain')
        self.assertIn(expected, str(caught.exception))
        self.assertNotIn('sst:private', str(caught.exception))

    def test_decline_and_refuse_are_audited(self):
        declined = self.call("/api/editor/run", sql="INSERT INTO t VALUES (1)", decline=True)
        self.assertEqual(declined["status"], "declined")
        self.save_profile(read_only=True)
        refused = self.call("/api/editor/run", sql="INSERT INTO t VALUES (1)")
        self.assertEqual(refused["status"], "refused")
        self.assertIsNone(self.registry.get("tab1"))
        statuses = sorted(r["status"] for r in self.store.audit_records())
        self.assertEqual(statuses, ["declined", "refused"])
        # Reads run, inside a read-only session.
        read = self.run_sql("SELECT 1")
        self.assertEqual(read["status"], "complete")
        self.assertIn("/*myflames:editor*/ SET SESSION TRANSACTION READ ONLY", self.session_log())
        self.assertTrue(read["session"]["read_only_transactions"])
        lifted = self.call("/api/editor/run", sql="START TRANSACTION READ WRITE")
        self.assertEqual(lifted["status"], "refused")

    def test_explicit_review_tightens_development_policy(self):
        self.save_profile(type="development")
        sql = "UPDATE t SET v = 'enabled' WHERE id = 1"
        asked = self.call("/api/editor/run", sql=sql, require_confirmation=True)
        self.assertEqual(asked["status"], "needs_confirmation")
        self.assertIsNone(self.registry.get("tab1"))
        self.assertEqual(asked["confirmation"]["statements"], [sql])
        changed = self.call("/api/editor/run", sql=sql + " AND 1=1", require_confirmation=True,
                            confirmed=True, confirm_token=asked["confirmation"]["token"])
        self.assertEqual(changed["status"], "needs_confirmation")
        asked = self.call("/api/editor/run", sql=sql, require_confirmation=True)
        done = self.call("/api/editor/run", sql=sql, require_confirmation=True,
                         confirmed=True, confirm_token=asked["confirmation"]["token"])
        self.assertEqual(done["status"], "complete")
        self.assertIn(sql, self.session_log())
        self.assertEqual(self.store.audit_records()[0]["status"], "ok")

    def test_explicit_review_preserves_read_only_refusal(self):
        self.save_profile(type="development", read_only=True)
        answer = self.call("/api/editor/run", sql="UPDATE t SET a=1", require_confirmation=True)
        self.assertEqual(answer["status"], "refused")
        self.assertIsNone(self.registry.get("tab1"))

    def test_development_runs_plain_writes(self):
        self.save_profile(type="development")
        result = self.run_sql("CREATE TEMPORARY TABLE tt (id INT); INSERT INTO tt VALUES (1, 'a')")
        self.assertEqual(result["status"], "complete")
        self.assertIs(result["session"]["safe_updates"], False)
        self.assertEqual([r["status"] for r in self.store.audit_records()], ["ok", "refused"])
        risky = self.call("/api/editor/run", sql="DROP TABLE t")
        self.assertEqual(risky["status"], "needs_confirmation")
        self.assertEqual(risky["confirmation"]["title"], "Risky write")

    def test_safe_updates_override(self):
        self.save_profile(type="development")
        result = self.call("/api/editor/open", safe_updates=True)
        self.assertIs(result["session"]["safe_updates"], True)
        result = self.call("/api/editor/open", safe_updates=False)
        self.assertIs(result["session"]["safe_updates"], False)

    def test_safety_read_only_development_cannot_disable_safe_updates(self):
        self.save_profile(type="development", read_only=True)
        fill = mock.Mock(side_effect=AssertionError("password lookup before refusal"))
        result = ed.api_response("/api/editor/open", {
            "tab_id": "tab1", "connection": self.connection, "safe_updates": False,
        }, self.workspace, fill)
        self.assertEqual(result["status"], "refused")
        self.assertIsNone(self.registry.get("tab1"))
        fill.assert_not_called()
        self.assertEqual(self.store.audit_records()[0]["status"], "refused")
        # An already-open read-only Development session defaults to off, but
        # an explicit request to disable protection must still be refused.
        self.call("/api/editor/open")
        self.assertEqual(self.call("/api/editor/open", safe_updates=False)["status"], "refused")

    def test_safety_development_disable_is_audited_even_on_new_session(self):
        self.dev()
        result = self.call("/api/editor/open", safe_updates=False)
        self.assertIs(result["session"]["safe_updates"], False)
        record = self.store.audit_records()[0]
        self.assertEqual((record["operation"], record["status"], record["statements"]),
                         ("editor_safe_updates", "ok", [ed.SAFE_UPDATES_OFF]))
        self.assertIn(record["statements"][0], self.session_log())

    def test_safety_enabling_safe_updates_is_audited_on_new_and_existing_sessions(self):
        self.dev()
        for tab in ("new", "existing"):
            with self.subTest(tab=tab):
                if tab == "existing":
                    self.call("/api/editor/open", tab=tab)
                result = self.call("/api/editor/open", tab=tab, safe_updates=True)
                self.assertIs(result["session"]["safe_updates"], True)
                record = self.store.audit_records()[0]
                self.assertEqual((record["status"], record["statements"]), ("ok", [ed.SAFE_UPDATES_ON]))
        self.assertEqual(len(self.store.audit_records()), 2)

    def test_safety_safe_updates_missing_completion_is_unknown(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        for marker, ended in ((False, False), (False, True), (True, True)):
            with self.subTest(marker=marker, ended=ended):
                step = mock.Mock(marker=marker, real_errors=lambda: [])
                audit = dbops.AuditTrail(self.store, "editor_safe_updates", "ui")
                with mock.patch.object(session, "_helper", return_value=step), \
                        mock.patch.object(session, "ended", ended), \
                        mock.patch.object(session, "refresh_state") as refresh:
                    # Stub only the identity read when the implementation has
                    # one, so this regression also executes on the old code.
                    with mock.patch.object(session, "_verify_identity", create=True):
                        with self.assertRaises(ed.EditorError):
                            ed._set_safe_updates(session, ed.SAFE_UPDATES_OFF, audit)
                record = self.store.audit_records()[0]
                self.assertEqual((record["status"], record["outcome"]), ("unknown", "unknown"))
                self.assertTrue(session.safe_updates_wanted)
                refresh.assert_not_called()
                self.assertFalse(session.run_lock.locked())

    def test_safety_helper_error_is_not_reported_as_success(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        step = mock.Mock(marker=True, real_errors=lambda: [{"code": 1227, "message": "denied"}])
        audit = dbops.AuditTrail(self.store, "editor_safe_updates", "ui")
        with mock.patch.object(session, "_helper", return_value=step), \
                mock.patch.object(session, "_verify_identity", create=True), \
                mock.patch.object(session, "refresh_state"):
            with self.assertRaises(ed.EditorError):
                ed._set_safe_updates(session, ed.SAFE_UPDATES_OFF, audit)
        self.assertTrue(session.safe_updates_wanted)
        self.assertEqual(self.store.audit_records()[0]["status"], "error")

    def test_review_safe_updates_exceptions_finish_audit(self):
        self.call("/api/editor/open")
        session = self.registry.get("tab1")
        for phase in ("_helper", "refresh_state"):
            for error, status in ((RuntimeError("failed s3cret-pw"), "error"),
                                  (KeyboardInterrupt(), "unknown")):
                with self.subTest(phase=phase, error=type(error).__name__):
                    audit = dbops.AuditTrail(self.store, "editor_safe_updates", "ui", password="s3cret-pw")
                    step = mock.Mock(marker=True, real_errors=lambda: [])
                    with mock.patch.object(session, "_verify_identity"), \
                            mock.patch.object(session, "_helper", return_value=step) as helper, \
                            mock.patch.object(session, "refresh_state") as refresh:
                        (helper if phase == "_helper" else refresh).side_effect = error
                        with self.assertRaises(type(error)) as caught:
                            ed._set_safe_updates(session, ed.SAFE_UPDATES_OFF, audit)
                    self.assertIs(caught.exception, error)
                    record = self.store.audit_records()[0]
                    self.assertEqual(record["status"], status)
                    self.assertTrue(record["finished_at"])
                    self.assertNotIn("s3cret-pw", json.dumps(record))
                    self.assertFalse(audit.pending)
                    self.assertFalse(session.run_lock.locked())

    def test_review_thread_start_failure_finishes_audit_and_frees_tab(self):
        for error, status in ((RuntimeError("cannot start s3cret-pw"), "error"),
                              (KeyboardInterrupt(), "unknown")):
            with self.subTest(error=type(error).__name__):
                tab = type(error).__name__
                self.call("/api/editor/open", tab=tab)
                session = self.registry.get(tab)
                plan = ed._plan_run({"sql": "SET @unsent = 1"}, session)
                audit = dbops.AuditTrail(self.store, "editor_run", "ui", password="s3cret-pw")
                run = ed.Run(plan["units"], ed.DEFAULT_LIMIT, dict(self.connection), plan["text"],
                             plan["offsets"], plan["scope"], audit=audit)
                with mock.patch.object(ed.threading.Thread, "start", side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        session.start_run(run)
                self.assertIs(caught.exception, error)
                record = self.store.audit_records()[0]
                self.assertEqual(record["status"], status)
                self.assertTrue(record["finished_at"])
                self.assertNotIn("s3cret-pw", json.dumps(record))
                self.assertFalse(audit.pending)
                self.assertIsNone(audit.password)
                self.assertIsNone(run.options)
                self.assertFalse(session.run_lock.locked())
                self.assertFalse(session.busy())
                self.assertFalse(self.logged(tab, "SET @unsent"))
                self.assertEqual(self.rows(self.run_sql("SELECT 2", tab=tab)), [["2"]])

    def test_safety_confirmation_attempts_and_full_script_are_audited(self):
        sql = "SELECT 1; SET @x = 2; SELECT 3"
        asked = self.call("/api/editor/run", sql=sql)
        shown = asked["confirmation"]["statements"]
        record = self.store.audit_records()[0]
        self.assertEqual((record["status"], record["outcome"]), ("refused", "needs_confirmation"))
        self.assertEqual(record["statements"], shown)
        self.assertEqual(asked["audit_id"], record["id"])
        result = self.call("/api/editor/run", sql=sql, confirmed=True,
                           confirm_token=asked["confirmation"]["token"])
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.store.audit_records()[0]["statements"], shown)
        self.assertEqual([line for line in self.session_log() if not line.startswith(ed.TAG)], shown)

    def test_safety_development_commit_policy_and_password_redaction(self):
        self.dev()
        # COMMIT remains an ordinary write: its button is already the user's
        # explicit action. Production confirms it; Development allows/audits it.
        self.connection["password"] = "COMMIT"
        self.run_sql("START TRANSACTION; SET @x = 1")
        request = dict(self.connection)
        request.pop("password")  # use the password of the existing session
        result = self.call("/api/editor/commit", connection=request)
        self.assertEqual(result["status"], "complete")
        record = self.store.audit_records()[0]
        self.assertEqual((record["operation"], record["status"]), ("editor_commit", "ok"))
        self.assertNotIn("COMMIT", json.dumps(record))
        self.assertNotIn("COMMIT", json.dumps(self.call("/api/editor/history")["items"][0]))

    def _review_blocked_action(self, action, tab):
        self.run_sql("START TRANSACTION", tab=tab)
        session = self.registry.get(tab)
        send = session._send

        def gated(kind, sql, **kwargs):
            return send(kind, sql + " /*gate*/" if kind == "action" else sql, **kwargs)

        request = dict(self.connection)
        request.pop("password")  # actions must use the authenticated session
        with mock.patch.object(session, "_send", side_effect=gated):
            result = self.call("/api/editor/" + action.lower(), tab=tab, connection=request, wait=0)
            self.until(lambda: self.logged(tab, action + " /*gate*/"), "the blocked action")
        self.assertNotIn("s3cret-pw", json.dumps(result))
        self.assertEqual(session.run.current.kind, "action")
        return session, session.run

    def test_review_stop_kills_transaction_actions(self):
        self.dev()
        for action in ("COMMIT", "ROLLBACK"):
            with self.subTest(action=action):
                tab = action.lower()
                session, run = self._review_blocked_action(action, tab)
                result = self.call("/api/editor/stop", tab=tab)
                self.assertTrue(result["stopped"], result)
                self.assertTrue(run.done.wait(5))
                self.assertEqual(run.state, "stopped")
                self.assertFalse(session.ended)
                self.assertIsNone(run.options)
                self.assertNotIn("s3cret-pw", json.dumps(self.call("/api/editor/status", tab=tab)))
                self.assertNotIn("s3cret-pw", json.dumps(self.store.audit_records()))

    def test_review_close_kills_transaction_actions_with_session_credentials(self):
        self.dev()
        for action in ("COMMIT", "ROLLBACK"):
            with self.subTest(action=action):
                tab = action.lower()
                session, run = self._review_blocked_action(action, tab)
                request = dict(self.connection)
                request.pop("password")
                with mock.patch.object(ed, "MySQLConnection", wraps=ed.MySQLConnection) as control:
                    result = self.call("/api/editor/close", tab=tab, connection=request, discard=True)
                self.assertTrue(result["closed"])
                control.assert_called_once()
                self.assertEqual(control.call_args[1]["password"], "s3cret-pw")
                self.assertEqual(control.call_args[1]["host"], self.connection["host"])
                self.assertIn("KILL QUERY %d" % session.connection_id, (self.state / "kills.log").read_text(encoding="utf-8"))
                self.assertTrue(run.done.wait(5))
                self.assertIsNone(run.options)
                self.assertNotIn("s3cret-pw", json.dumps(result))
                self.assertNotIn("s3cret-pw", json.dumps(self.store.audit_records()))

    def test_safety_client_environment_is_scrubbed(self):
        secrets = {"MYSQL_PWD": "env-secret", "MYSQL_HOST": "wrong-server", "MYSQL_TCP_PORT": "9999",
                   "MYSQL_TEST_LOGIN_FILE": "/private/login-file", "AWS_SECRET_ACCESS_KEY": "aws-secret",
                   "MYFLAMES_VAULT_PASSPHRASE": "vault-secret", "ARBITRARY_API_TOKEN": "api-secret"}
        with mock.patch.dict(os.environ, secrets):
            self.call("/api/editor/open")
        for call in self.processes.call_args_list:
            env = call[1].get("env")
            self.assertIsInstance(env, dict)
            for name, secret in secrets.items():
                self.assertNotEqual(env.get(name), secret, name)
            self.assertNotEqual(env["HOME"], self.temp.name)
            self.assertEqual(env["USERPROFILE"], env["HOME"])
        home = self.processes.call_args_list[-1][1]["env"]["HOME"]
        self.call("/api/editor/close", discard=True)
        self.assertFalse(os.path.exists(home))

    def test_safety_live_identity_is_checked_before_every_write_path(self):
        self.dev()
        for path, payload in (("run", {"sql": "SET @x = 99"}), ("commit", {}),
                              ("open", {"safe_updates": True})):
            with self.subTest(path=path):
                self.call("/api/editor/open", tab=path)
                session = self.registry.get(path)
                original = session._helper_row

                def changed(step):
                    row = original(step)
                    if row and "hostname" in row:
                        row["hostname"] = "another-server"
                    return row
                with mock.patch.object(session, "_helper_row", side_effect=changed):
                    with self.assertRaises(ed.EditorError) as caught:
                        self.call("/api/editor/" + path, tab=path, **payload)
                self.assertEqual(caught.exception.code, "identity_mismatch")
                log = (self.state / ("session-%d.log" % session.connection_id)).read_text(encoding="utf-8")
                self.assertNotIn("SET @x = 99", log)
                self.assertNotIn(ed.TAG + "COMMIT", log)
                self.assertNotIn("SET SESSION sql_safe_updates = 1", log)
                self.assertIn("@@hostname AS hostname", log)
                self.assertEqual(self.store.audit_records()[0]["status"], "refused")

    def test_history(self):
        self.run_sql("SELECT 1")
        self.run_sql("SELECT * FROM nope")
        items = self.call("/api/editor/history")["items"]
        self.assertEqual([i["status"] for i in items], ["error", "complete"])
        self.assertEqual(items[0]["error_code"], 1146)
        self.assertEqual(items[0]["connection"]["name"], "127.0.0.1:3306")
        self.assertEqual(self.call("/api/editor/history", action="clear")["cleared"], 2)
        self.assertEqual(self.call("/api/editor/history")["items"], [])

    def test_history_caps(self):
        for i in range(12):
            self.store.history_add({"sql": "SELECT %d" % i + " " * 200, "connection": {"profile_id": None}}, 10,
                                   100000)
        self.assertEqual(len(self.store.history_list(100)), 10)
        self.assertEqual(self.store.history_list(1)[0]["sql"].strip(), "SELECT 11")
        self.store.history_add({"sql": "x" * 1000}, 100, 1500)
        items = self.store.history_list(100)
        self.assertLessEqual(sum(len(json.dumps(i)) for i in items), 1500 + 200)
        self.assertEqual(items[0]["sql"], "x" * 1000)


    # -- Query editor UI review gate (2026-10-15) ------------------------------------------
    def test_ui_gate_decline_never_runs_after_the_policy_relaxed(self):
        """A sheet answered with Cancel after the connection became Development:
        the decline must send nothing, although Development would allow it."""
        profile = self.save_profile(type="production")
        asked = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (1, 'x')")
        self.assertEqual(asked["status"], "needs_confirmation")
        self.store.save("profile", {"name": "dev", "host": "127.0.0.1", "port": 3306, "user": "app",
                                    "type": "development"}, profile["id"])
        declined = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (1, 'x')", decline=True)
        self.assertEqual(declined["status"], "declined")
        self.assertIsNone(self.registry.get("tab1"), "a decline opens no session")
        records = self.store.audit_records()
        self.assertEqual(records[0]["status"], "declined")
        self.assertEqual(records[0]["statements"], ["INSERT INTO tt VALUES (1, 'x')"])
        # With a session open, a declined write that Development allows is not sent either.
        self.assertEqual(self.call("/api/editor/run", sql="SELECT 1")["status"], "complete")
        again = self.call("/api/editor/run", sql="INSERT INTO tt VALUES (2, 'y')", decline=True)
        self.assertEqual(again["status"], "declined")
        self.assertFalse(self.logged("tab1", "INSERT INTO tt VALUES (2"))
        # A decline of reads, a rollback or an open that lowers nothing sends nothing too.
        self.assertEqual(self.call("/api/editor/run", sql="SELECT 7", decline=True)["status"], "declined")
        self.assertFalse(self.logged("tab1", "SELECT 7"))
        self.assertEqual(self.call("/api/editor/rollback", decline=True)["status"], "declined")
        self.assertEqual(self.call("/api/editor/open", tab="tab2", safe_updates=False, decline=True)["status"],
                         "declined")
        self.assertIsNone(self.registry.get("tab2"))

    def test_ui_gate_the_server_chooses_the_statement_at_the_cursor(self):
        sql = "SELECT 1;\nSELECT 2;\nSELECT 3"
        result = self.call("/api/editor/run", sql=sql, cursor=sql.index("2"))
        self.assertEqual(result["status"], "complete")
        self.assertEqual([s["text"] for s in result["run"]["statements"]], ["SELECT 2"])
        self.assertEqual(result["run"]["scope"], "statement")
        self.assertEqual(result["run"]["statements"][0]["start"], sql.index("SELECT 2"))
        self.assertTrue(self.logged("tab1", "SELECT 2"))
        self.assertFalse(self.logged("tab1", "SELECT 3"))


class RunScopeTests(unittest.TestCase):
    """What runs is decided on the server, with the session's reading of
    backslashes, the client's \\g terminator, executable comments and DELIMITER."""

    @staticmethod
    def session(backslash=True, engine="mysql", version="8.4.11"):
        from test_sql_lexer import session as bound_session
        return bound_session(engine, version, mode="" if backslash else "NO_BACKSLASH_ESCAPES")

    def sends(self, payload, backslash=True):
        return [u["send"] for u in ed._plan_run(payload, self.session(backslash))["units"]]

    def test_native_explain_scoping_formats_and_error_offsets(self):
        sql = "SELECT 1;\nUPDATE t SET name = '😀';\nDELETE FROM t"
        for engine, version in (("mysql", "8.0.16"), ("mariadb", "11.4.13")):
            session = self.session(False, engine, version)
            for fmt in ("table", "json", "tree"):
                payload = {"sql": sql, "cursor": sql.index("UPDATE") + 2, "explain_format": fmt}
                if fmt == "tree" and engine == "mariadb":
                    with self.assertRaisesRegex(ed.EditorError, "MySQL 8.0.16"):
                        ed._plan_run(payload, session)
                    continue
                plan = ed._plan_run(payload, session)
                unit = plan["units"][0]
                prefix = "EXPLAIN " if engine == "mariadb" and fmt == "table" else "EXPLAIN FORMAT=%s " % {"table": "TRADITIONAL", "tree": "TREE", "json": "JSON"}[fmt]
                self.assertEqual(unit["send"], prefix + "UPDATE t SET name = '😀'")
                self.assertEqual(plan["verdict"]["kind"], "read")
                position = ed.error_position("Syntax error near 'name' at line 1", unit, plan["offsets"])
                self.assertEqual(position["offset"], sql.index("name"))
                self.assertEqual((position["line"], position["column"]), (2, 14))
        session = self.session(version="8.0.15")
        with self.assertRaisesRegex(ed.EditorError, "MySQL 8.0.16"):
            ed._plan_run({"sql": "SELECT 1", "explain_format": "tree"}, session)
        with self.assertRaisesRegex(ed.EditorError, "Choose Table"):
            ed._plan_run({"sql": "SELECT 1", "explain_format": "invalid"}, session)

    def test_native_explain_preserves_selection_and_existing_wrappers(self):
        sql = "SELECT 1;\nSELECT REPLACE(name, 'a', 'b') FROM t;"
        start = sql.index("SELECT REPLACE")
        plan = ed._plan_run({"sql": sql, "selection": {"start": start, "end": len(sql)},
                             "explain_format": "table"}, self.session())
        self.assertEqual(plan["units"][0]["send"], "EXPLAIN FORMAT=TRADITIONAL " + sql[start:-1])
        for inner in ("EXPLAIN ANALYZE SELECT 1", "EXPLAIN FORMAT=JSON SELECT 1", "DESCRIBE SELECT 1",
                      "UPDATE a JOIN b USING(id) SET a.v = 2", "SELECT * FROM t FOR UPDATE"):
            plan = ed._plan_run({"sql": inner, "explain_format": "table"}, self.session())
            self.assertEqual(plan["units"][0]["send"], "EXPLAIN FORMAT=TRADITIONAL " + inner)

    def test_native_explain_parameters_fill_placeholders_outside_literals(self):
        explain = lambda sql, parameters, backslash=True: self.sends(
            {"sql": sql, "explain_format": "table", "parameters": parameters}, backslash)
        self.assertEqual(explain("SELECT * FROM t WHERE a = :a AND b IN (:b) AND c = ':a' /* :a */ AND d = @x",
                                 {"a": -7, "b": [1, None, True, "é"]}),
                         ["EXPLAIN FORMAT=TRADITIONAL SELECT * FROM t WHERE a = -7 AND b IN (1, NULL, 1, "
                          "CONVERT(X'c3a9' USING utf8mb4)) AND c = ':a' /* :a */ AND d = @x"])
        # A statement without placeholders is sent as written, and Run never binds.
        self.assertEqual(explain("SELECT 1", {"a": 1}), ["EXPLAIN FORMAT=TRADITIONAL SELECT 1"])
        self.assertEqual(self.sends({"sql": "SELECT :a", "parameters": {"a": 1}}), ["SELECT :a"])
        for parameters, message in (([1], "JSON object"), ({"a": []}, "empty list"),
                                    ({"a": {"b": 1}}, "finite number"), ({"a": float("nan")}, "finite number"),
                                    ({}, "Missing parameter: a")):
            with self.subTest(parameters=parameters), self.assertRaisesRegex(ed.EditorError, message):
                explain("SELECT :a", parameters)
        # On a bound session with a known mode, parameter binding uses that
        # mode (including NO_BACKSLASH_ESCAPES and double-quoted tokens).
        self.assertEqual(explain("SELECT 'it\\'s', :a", {"a": 1}),
                         ["EXPLAIN FORMAT=TRADITIONAL SELECT 'it\\'s', 1"])
        self.assertEqual(explain("SELECT 'a\\', ':a', :b", {"b": 1}, backslash=False),
                         ["EXPLAIN FORMAT=TRADITIONAL SELECT 'a\\', ':a', 1"])
        self.assertEqual(explain('SELECT "alice", :a', {"a": 1}),
                         ['EXPLAIN FORMAT=TRADITIONAL SELECT "alice", 1'])
        self.assertEqual(explain("SELECT 'it''s', :a", {"a": 1}, backslash=False),
                         ["EXPLAIN FORMAT=TRADITIONAL SELECT 'it''s', 1"])
        # When the mode is genuinely unknown, disagreeing readings still refuse.
        unbound = self.session()
        unbound._routed_startup = True
        mode_unknown = self.session()
        mode_unknown.sql_mode = None
        for unknown in (None, unbound, mode_unknown):
            for sql in ("SELECT 'it\\'s', :a", 'SELECT "col", :a'):
                with self.subTest(unknown=unknown, sql=sql), self.assertRaisesRegex(
                        ed.EditorError, "NO_BACKSLASH_ESCAPES"):
                    ed._plan_run({"sql": sql, "explain_format": "table", "parameters": {"a": 1}}, unknown)

    def test_bound_cursor_uses_mode_and_resynchronizes_selected_unit(self):
        sql = "SELECT 'a\\'; INSERT INTO t VALUES (1); SELECT 'c';"
        self.assertEqual(self.sends({"sql": sql, "cursor": 3}, backslash=False), ["SELECT 'a\\'"])
        self.assertEqual(self.sends({"sql": sql, "cursor": sql.index("INSERT") + 3}, backslash=False),
                         ["INSERT INTO t VALUES (1)"])
        sql = r"SELECT 'C:\logs'; INSERT INTO t VALUES (1); SELECT 'c';"
        self.assertEqual(self.sends({"sql": sql, "cursor": 3}, backslash=False), [r"SELECT 'C:\logs'"])
        self.assertEqual(self.sends({"sql": sql, "cursor": sql.index("INSERT") + 3}, backslash=False),
                         ["INSERT INTO t VALUES (1)"])

    def test_cursor_and_the_client_terminator(self):
        sql = "SELECT 1\\g SELECT 2"
        self.assertEqual(self.sends({"sql": sql, "cursor": 0}), ["SELECT 1"])
        self.assertEqual(self.sends({"sql": sql, "cursor": len(sql)}), ["SELECT 2"])

    def test_executable_comments_are_code(self):
        sql = "/*! SELECT 1 */; SELECT 2"
        self.assertEqual(self.sends({"sql": sql, "cursor": 2}), ["/*! SELECT 1 */"])

    def test_delimiter_blocks_for_the_cursor_and_a_selection(self):
        body = "CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END"
        sql = "SELECT 0;\nDELIMITER //\n" + body + "//\nDELIMITER ;\nCALL p();"
        self.assertEqual(self.sends({"sql": sql, "cursor": sql.index("SELECT 2")}), [body])
        start = sql.index(body)
        self.assertEqual(self.sends({"sql": sql, "selection": {"start": start, "end": start + len(body)}}), [body])
        self.assertEqual(self.sends({"sql": sql, "cursor": len(sql)}), ["CALL p()"])

    def test_a_selection_is_split_on_the_server(self):
        sql = "SELECT 1;\nUPDATE t SET a = 1 WHERE id = 2;\nSELECT 3"
        self.assertEqual(self.sends({"sql": sql, "selection": {"start": 0, "end": sql.index("SELECT 3")}}),
                         ["SELECT 1", "UPDATE t SET a = 1 WHERE id = 2"])

    def test_bad_offsets(self):
        with self.assertRaises(ValueError):
            ed._plan_run({"sql": "SELECT 1", "cursor": 99}, self.session())
        with self.assertRaises(ed.EditorError):
            ed._plan_run({"sql": "-- only a note", "cursor": 0}, self.session())


class MariaDBProcessTests(ProcessTests):
    """The same tests with the fake client in MariaDB mode: @@in_transaction,
    no Performance Schema probe, and errors written before the echo is flushed."""

    engine = "mariadb"

    def test_unknown_transaction_state(self):
        status = self.call("/api/editor/open")["session"]
        self.assertIs(status["in_transaction"], False)
        self.assertEqual(status["transaction_source"], "in_transaction")


class UiWiringTests(unittest.TestCase):
    def test_paths_and_policy_lists(self):
        from myflames import ui
        for path in ed.WRITE_PATHS:
            self.assertIn(path, ui._WRITE_PATHS)
        for path in ed.CONNECTION_PATHS:
            self.assertIn(path, ui._CONNECTION_PATHS)
            self.assertNotIn(path, ui._SERVER_VIEW_PATHS)
        result = ui.api_response("/api/editor/export", {"format": "csv", "result": {"columns": ["a"], "rows": [[None]]}},
                                 types.SimpleNamespace(store=None))
        self.assertEqual(result["content"], "a\r\n\r\n")

    def test_endpoints_are_allowlisted(self):
        import inspect
        from myflames import ui
        source = inspect.getsource(ui.WorkspaceHandler.do_POST)
        for path in ed.PATHS:
            self.assertIn('"%s"' % path, source)


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                              'MYFLAMES_SECRET_BACKEND': 'vault'})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.workspace = types.SimpleNamespace(store=WorkspaceStore(), editor=ed.EditorSessions(reap_every=0))
        self.addCleanup(self.workspace.editor.close)
        self.connection = {'host': 'db', 'port': 3306, 'user': 'app', 'database': 'shop'}

    def cache(self, grants=(), connection=None, **extra):
        from myflames import privileges
        model = privileges.parse_grants(list(grants))
        model.update(schema_version='privileges-1.0', account='app@%', **extra)
        ticket = ed.begin_privileges_read(self.workspace, {'connection': connection or self.connection})
        ed.finish_privileges_read(self.workspace, ticket, model)
        return model

    def preview(self, sql, **extra):
        from myflames import ui
        payload = dict(connection=self.connection, tab_id='preview', sql=sql, **extra)
        # No password resolution, client, session start, or SQL is allowed,
        # even when a caller supplies confirmation flags to this read path.
        with mock.patch.object(ed, 'MySQLConnection') as conn, \
                mock.patch.object(ed.subprocess, 'Popen') as process, \
                mock.patch.object(ed.EditorSession, 'start') as start, \
                mock.patch.object(ed.EditorSession, '_send') as send, \
                mock.patch.object(ui, '_with_saved_password') as password:
            result = ui.api_response('/api/editor/preview', payload, self.workspace)
            for blocked in (conn, process, start, send, password):
                blocked.assert_not_called()
        return result

    def test_allowed_denied_unknown_and_mixed_without_io(self):
        sql = 'SET GLOBAL max_connections=100'
        self.assertEqual(self.preview(sql)['aggregate']['state'], 'unknown')
        self.cache()
        denied = self.preview(sql, confirmed=True, decline=True)
        self.assertEqual(denied['aggregate']['state'], 'denied')
        self.assertEqual(denied['statements'][0]['action_keys'], ['set_global'])
        self.assertIn('SYSTEM_VARIABLES_ADMIN', denied['aggregate']['reason'])
        self.cache(['GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO app@%'])
        self.assertEqual(self.preview(sql)['aggregate']['state'], 'allowed')
        self.assertEqual(self.preview('UPDATE shop.t SET n=1')['aggregate']['state'], 'unknown')
        self.cache(['GRANT INSERT ON shop.t TO app@%'])
        mixed = self.preview(sql + '; INSERT INTO shop.t VALUES(1)')
        self.assertEqual([s['state'] for s in mixed['statements']], ['denied', 'allowed'])
        self.assertEqual(mixed['aggregate']['state'], 'unknown')
        self.assertIn('Statement 1', mixed['aggregate']['warning'])
        self.assertEqual(self.preview(sql + '; SET PERSIST max_connections=100')['aggregate']['state'], 'denied')
        self.assertEqual(self.workspace.editor.sessions, {})
        self.assertEqual(self.workspace.store.history_list(), [])

    def test_planning_cursor_selection_delimiter_and_utf16(self):
        self.cache()
        sql = "SELECT '\U0001F600';\nSET GLOBAL max_connections=100;"
        start = ed.Offsets(sql).to_js(sql.index('SET'))
        end = ed.Offsets(sql).to_js(len(sql))
        for extra in ({'cursor': start}, {'selection': {'start': start, 'end': end}}):
            reply = self.preview(sql, **extra)
            self.assertEqual(len(reply['statements']), 1)
            self.assertEqual(reply['aggregate']['state'], 'denied')
        self.assertEqual(self.preview(sql, cursor=0)['aggregate']['state'], 'unknown')
        sql = 'DELIMITER $$\nSET GLOBAL max_connections=100$$\nSELECT 1$$'
        self.assertEqual(self.preview(sql, cursor=sql.index('SET'))['aggregate']['state'], 'denied')
        self.assertEqual(self.preview('SELECT \'unfinished')['status'], 'invalid')

    def test_identity_and_refresh_failure_cannot_reuse_denial(self):
        self.cache(connection=dict(self.connection, user='other'))
        self.assertEqual(self.preview('SET GLOBAL max_connections=100')['aggregate']['state'], 'unknown')
        self.cache()
        from myflames import accounts_api, ui
        with mock.patch.object(accounts_api, 'response', side_effect=ValueError('failed')):
            with self.assertRaises(ValueError):
                ui.api_response('/api/live/privileges', {'connection': self.connection}, self.workspace)
        self.assertEqual(self.preview('SET GLOBAL max_connections=100')['aggregate']['state'], 'unknown')

    def test_existing_privileges_read_populates_cache_and_latest_read_wins(self):
        from myflames import accounts_api, ui
        model = self.cache()
        ed.invalidate_privileges(self.workspace)
        with mock.patch.object(accounts_api, 'response', return_value=model):
            ui.api_response('/api/live/privileges', {'connection': self.connection}, self.workspace)
        self.assertEqual(self.preview('SET GLOBAL max_connections=100')['aggregate']['state'], 'denied')
        old = ed.begin_privileges_read(self.workspace, {'connection': self.connection})
        self.cache(['GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO app@%'])
        ed.finish_privileges_read(self.workspace, old, model)
        self.assertEqual(self.preview('SET GLOBAL max_connections=100')['aggregate']['state'], 'allowed')

    def test_role_changed_session_and_role_changes_inside_script(self):
        self.cache()
        payload = {'connection': self.connection}
        options, identity = ed._connection_facts(payload, self.workspace.store)[:2]
        session = ed.EditorSession('preview', identity, options)
        session.sql_mode, session.engine = '', 'mysql'
        session.privileges_changed = True
        self.workspace.editor.sessions['preview'] = session
        reply = self.preview('SET GLOBAL max_connections=100; CREATE ROLE r')
        self.assertEqual([s['state'] for s in reply['statements']], ['unknown', 'unknown'])
        self.assertIn('SET ROLE', reply['aggregate']['reason'])
        session.privileges_changed = False
        reply = self.preview('SET ROLE ALL; SET GLOBAL max_connections=100')
        self.assertEqual([s['state'] for s in reply['statements']], ['unknown', 'unknown'])
        self.assertFalse(session.privileges_changed, 'preview must not mutate the session')

    def test_read_only_policy_is_independent(self):
        self.connection['read_only'] = True
        self.cache(['GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO app@%'])
        reply = self.preview('SET GLOBAL max_connections=100')
        self.assertEqual(reply['aggregate']['state'], 'allowed')
        self.assertEqual(reply['policy']['action'], 'refuse')

    def test_no_statement_secrets_echoed(self):
        self.cache()
        reply = self.preview("CREATE USER a IDENTIFIED BY 'keep-this-secret'")
        self.assertNotIn('keep-this-secret', json.dumps(reply))
        self.assertEqual(set(reply['policy']), {'action', 'text'})

    def test_preview_is_not_a_connection_or_write_path(self):
        from myflames import ui
        self.assertNotIn('/api/editor/preview', ui._CONNECTION_PATHS)
        self.assertNotIn('/api/editor/preview', ui._WRITE_PATHS)


if __name__ == "__main__":
    unittest.main()


class AlterPreflightTests(unittest.TestCase):
    """Deterministic MySQL/MariaDB metadata replays, not a live-server gate."""

    def test_review_readers_scope_locks_and_attribute_transactions(self):
        from myflames import locks
        for engine, version in (("mysql", "8.4.11"), ("mariadb", "10.11.13")):
            for ps_on in (True, False):
                seen = []
                class Reader(object):
                    def query_lock_rows(self, sql):
                        seen.append(sql)
                        if "information_schema.TABLES" in sql:
                            return [["InnoDB", "4096", "2048"]]
                        if "information_schema.INNODB_TRX" in sql:
                            return [["1", "RUNNING", "2026-01-01", "60", None, None, None, "42",
                                     "SELECT * FROM d.t", None, "1", "1", "1", "1", "0", "REPEATABLE READ", "1"],
                                    ["2", "RUNNING", "2026-01-01", "30", None, None, None, "43"]]
                        if "setup_instruments" in sql:
                            return [["instrument", "YES"], ["global_instrumentation", "YES"]]
                        if "metadata_locks m" in sql:
                            return [["TABLE", "d", "t", "SHARED_READ", "TRANSACTION", "GRANTED", None, "100", "42"]]
                        if "performance_schema.threads WHERE" in sql or "information_schema.PROCESSLIST" in sql:
                            return [["100", "42", "u", "h", "d", "Query", "60", "executing", "SELECT * FROM d.t"]]
                        raise AssertionError(sql)
                with self.subTest(engine=engine, ps_on=ps_on):
                    result = locks.alter_table_preflight(Reader(), "d", "t", engine, version, ps_on)
                    self.assertEqual(result["approx_bytes"], 6144)
                    self.assertEqual(result["metadata_known"], ps_on)
                    self.assertEqual([t["connection_id"] for t in result["transactions"]], [42] if ps_on else [])
                    self.assertEqual(len(result["unattributed_transactions"]), 1 if ps_on else 2)
                    self.assertTrue(all(s.startswith("/*myflames:locks*/ SELECT") for s in seen))
                    if ps_on:
                        sql = next(s for s in seen if "metadata_locks m" in s)
                        self.assertIn("m.OBJECT_SCHEMA = CONVERT(X'64'", sql)
                        self.assertIn("m.OBJECT_NAME = CONVERT(X'74'", sql)
                    else:
                        self.assertTrue(any("does not prove" in s for s in result["warnings"]))

    def test_review_unknown_and_denied_preflight_never_claim_clear(self):
        from myflames import locks
        from myflames.connector import ConnectorError
        class Reader(object):
            def query_lock_rows(self, sql):
                raise ConnectorError("ERROR 1142 (42000): SELECT command denied")
        result = locks.alter_table_preflight(Reader(), "d", "t", "mysql", "8.4.0", True)
        self.assertIsNone(result["approx_bytes"])
        self.assertFalse(result["metadata_known"])
        self.assertFalse(result["transactions_known"])
        self.assertTrue(any("does not prove" in s for s in result["warnings"]))

    def test_review_routine_ddl_cannot_authorize_trailing_ddl(self):
        session = RunScopeTests.session()  # K2 requires a known non-ORACLE context.
        safety = {"type": "development", "read_only": False}
        routine = "CREATE PROCEDURE p() BEGIN SELECT CASE WHEN 1 THEN 2 ELSE 3 END; BEGIN SELECT 1; END; END"
        plan = ed._plan_run({"sql": "DELIMITER $$\n" + routine + "$$"}, session)
        self.assertEqual(ed._decision(plan, safety)["action"], "confirm")
        for tail in ("DROP DATABASE d", "CREATE PROCEDURE q() BEGIN SELECT 1; END",
                     "BEGIN NOT ATOMIC DROP DATABASE d; END"):
            plan = ed._plan_run({"sql": "DELIMITER $$\n" + routine + "; " + tail + "$$"}, session)
            self.assertEqual(ed._decision(plan, safety)["action"], "refuse")

    def test_review_package_definitions_keep_bodies_together_and_refuse_trailing_sql(self):
        session = RunScopeTests.session()  # These fixtures isolate boundary/review checks.
        safety = {"type": "development", "read_only": False}
        packages = (
            'CREATE PACKAGE p AS FUNCTION f RETURN INT; PROCEDURE p1; END p',
            'CREATE OR REPLACE PACKAGE BODY p AS FUNCTION f RETURN INT IS BEGIN RETURN 1; END; END p',
            'CREATE PACKAGE BODY p AS PROCEDURE p1 IS BEGIN SELECT 1; END; BEGIN CALL p1; END p',
            'CREATE PACKAGE BODY p FUNCTION f() RETURNS INT RETURN 1; END',
        )
        for package in packages:
            with self.subTest(package=package):
                plan = ed._plan_run({'sql': 'DELIMITER //\n' + package + '//'}, session)
                self.assertEqual(ed._decision(plan, safety)['action'], 'confirm')
                for tail in ('DROP DATABASE d', 'SELECT 1',
                             'CREATE PROCEDURE q() BEGIN SELECT 1; END',
                             'BEGIN NOT ATOMIC DROP DATABASE d; END'):
                    plan = ed._plan_run({'sql': 'DELIMITER //\n' + package + '; ' + tail + '//'}, session)
                    self.assertEqual(ed._decision(plan, safety)['action'], 'refuse', tail)

    def test_review_timeout_override_and_wrapped_ddl_refuse(self):
        safety = {"type": "development", "read_only": False}
        for sql in ("ALTER TABLE t WAIT 100 ADD COLUMN c INT",
                    "ALTER /*+ SET_VAR(lock_wait_timeout=100) */ TABLE t ADD COLUMN c INT",
                    "DELIMITER $$\nSELECT 1; ALTER TABLE t ADD COLUMN c INT$$",
                    "CREATE TABLE a AS SELECT function(); DROP TABLE b",
                    "SET STATEMENT lock_wait_timeout=100 FOR ALTER TABLE t ADD COLUMN c INT"):
            with self.subTest(sql=sql):
                plan = ed._plan_run({"sql": sql}, None)
                self.assertEqual(ed._decision(plan, safety)["action"], "refuse")
        # Before a session exists, defer only the ORACLE-mode decision.
        # Embedded DDL must still refuse at the provisional policy gate.
        plan = ed._plan_run({"sql": "DELIMITER $$\nBEGIN NOT ATOMIC DROP DATABASE d; END$$"}, None)
        decision = ed._decision(plan, safety)
        self.assertEqual(decision["action"], "refuse")
        self.assertIn("standalone", decision["text"])

    def test_review_suggestion_is_version_gated_and_never_instant_none(self):
        for engine, version in (("mysql", "8.4.0"), ("mysql", "9.7.0"), ("mariadb", "10.11.1"), ("mariadb", "13.0.0")):
            sql = "ALTER TABLE d.t ADD COLUMN c INT"
            unit = ed._alter_unit(ed._plan_run({"sql": sql}, None))
            self.assertEqual(ed._alter_suggestion(unit, {"table_engine": "InnoDB"}, engine, version),
                             sql + ", ALGORITHM=INPLACE, LOCK=NONE")
        for sql, engine, version, storage in (
                ("ALTER TABLE t ADD COLUMN c INT", "mysql", "5.7.44", "InnoDB"),
                ("ALTER TABLE t ADD COLUMN c INT", "mariadb", "10.5.0", "InnoDB"),
                ("ALTER TABLE t ADD COLUMN c INT", "unknown", "26.7.0", "InnoDB"),
                ("ALTER TABLE t ADD COLUMN c INT", "mysql", "8.4.0", "MyISAM"),
                ("ALTER TABLE t ADD COLUMN c INT", "mysql", "8.4.0", None),
                ("ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INSTANT", "mysql", "8.4.0", "InnoDB"),
                ("ALTER TABLE t DROP PARTITION p", "mysql", "8.4.0", "InnoDB"),
                ("ALTER TABLE t ADD COLUMN c INT -- trailing comment", "mysql", "8.4.0", "InnoDB")):
            with self.subTest(sql=sql, engine=engine, version=version):
                unit = ed._alter_unit(ed._plan_run({"sql": sql}, None))
                self.assertIsNone(ed._alter_suggestion(unit, {"table_engine": storage}, engine, version))


class ContinueOnErrorTests(ProcessTests):
    """Run all with the tab's On error: Continue option runs every statement
    and counts the failures (editor_session Run.continue_on_error)."""

    def test_continue_runs_every_statement(self):
        result = self.run_sql("SELECT 1; SELECT * FROM nope; SELECT 2", on_error="continue")
        self.assertEqual(result["status"], "error")
        run = result["run"]
        self.assertEqual(run["on_error"], "continue")
        self.assertEqual([s["status"] for s in run["statements"]], ["ok", "error", "ok"])
        self.assertEqual(run["counts"]["statements"], 3)
        self.assertEqual(run["counts"]["run"], 3)
        self.assertEqual(run["counts"]["errors"], 1)
        rows = [r for r in run["results"] if r["type"] == "rows"]
        self.assertEqual([r["rows"] for r in rows], [[["1"]], [["2"]]])
        errors = [r for r in run["results"] if r["type"] == "error"]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["statement"], 1)

    def test_stop_at_the_first_error_is_the_default(self):
        result = self.run_sql("SELECT 1; SELECT * FROM nope; SELECT 2")
        self.assertEqual(result["run"]["on_error"], "stop")
        self.assertEqual([s["status"] for s in result["run"]["statements"]], ["ok", "error", "not_run"])
        self.assertEqual(result["run"]["counts"]["run"], 2)

    def test_continue_applies_to_run_all_only(self):
        # A single statement at the cursor has nothing to continue past.
        result = self.run_sql("SELECT 1; SELECT 2", cursor=0, on_error="continue")
        self.assertEqual(result["run"]["on_error"], "stop")

    def test_on_error_is_validated(self):
        with self.assertRaisesRegex(ValueError, "on_error"):
            self.run_sql("SELECT 1", on_error="maybe")


class UseDatabaseProcessTests(ProcessTests):
    """The editor's default database: USE in the tab's session, verified by
    reading DATABASE() in the refresh_state pass (status database_name)."""

    def test_status_reports_no_database_at_first(self):
        reply = self.run_sql("SELECT 1")
        self.assertIsNone(reply["session"]["database_name"])

    def test_use_changes_the_database_and_is_verified(self):
        self.run_sql("SELECT 1")
        reply = self.call("/api/editor/use", database="mydb")
        self.assertEqual(reply["database"], "mydb")
        self.assertEqual(reply["session"]["database_name"], "mydb")
        self.assertTrue(self.logged("tab1", "USE `mydb`"))

    def test_use_escapes_backquotes(self):
        self.run_sql("SELECT 1")
        reply = self.call("/api/editor/use", database="we`ird")
        self.assertEqual(reply["database"], "we`ird")
        self.assertTrue(self.logged("tab1", "USE `we``ird`"))

    def test_use_without_a_session_keeps_the_choice(self):
        reply = self.call("/api/editor/use", database="mydb")
        self.assertEqual(reply["status"], "none")
        self.assertIsNone(reply["session"])


@unittest.skipIf(os.name == 'nt', 'POSIX chmod trust check')
class PinnedClientTrustTests(unittest.TestCase):
    def test_next_kill_helper_refuses_a_newly_writable_pinned_client(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory).resolve() / 'mysql'
            marker = binary.parent / 'ran'
            binary.write_text('#!/bin/sh\ntouch ' + str(marker) + '\n')
            binary.chmod(0o700)
            session = ed.EditorSession('pin', {}, {})
            session._resolved_binary = str(binary)
            session.connection_id = 123
            self.assertEqual(session._checked_helper_binary(), str(binary))
            binary.chmod(0o777)
            step = types.SimpleNamespace(marker=False, unfinished=False)
            status, text = session._kill_query({'host': 'h'}, step)
            self.assertEqual(status, 'failed')
            self.assertIn('changed by other users', text)
            self.assertFalse(marker.exists())
