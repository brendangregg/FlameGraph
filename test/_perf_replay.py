"""Replay helpers for the Performance workspace view tests (waits, indexes,
io, config).

fixtures/perf/<view>-<server>.json hold every statement one live run sent and
the ``mysql --batch`` text it got back, recorded from throwaway Docker
containers (MySQL 8.4.11, 9.7.2 and 26.7.0; MariaDB 11.4.13 and 13.0.2 with
Performance Schema on, and with the defaults; one MariaDB 11.4 with
``userstat=ON``) while a query loop and a metadata lock wait ran, over a
schema with an unused index, a redundant index, a foreign key and full scans.
:class:`ReplayConn` answers the same statements in the same order, so the
reports can be recomputed without a server.
"""
import contextlib
import io
import json
import os
import re
import sys
from unittest import mock

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'perf')
MYSQL = ('mysql-8.4', 'mysql-9.7', 'mysql-26.7')
MARIADB_PS = ('mariadb-11.4', 'mariadb-13.0')
MARIADB_OFF = ('mariadb-11.4-userstat', 'mariadb-13.0-default')
SERVERS = MYSQL + MARIADB_PS + MARIADB_OFF
PASSWORD = 'hunter2-not-real'
WRITE_WORDS = re.compile(r'\b(UPDATE|SET|INSERT|DELETE|REPLACE|KILL|GRANT|FLUSH|ALTER|CREATE|DROP|TRUNCATE)\b', re.I)
HEALTH_DUCKDB_VARIABLES = ('duckdb_memory_limit', 'duckdb_max_threads', 'duckdb_threads', 'duckdb_mode')
INDEXES_DUCKDB_VARIABLES = ('duckdb_dml_in_batch', 'duckdb_mode')
REPLICATION_DUCKDB_VARIABLES = ('duckdb_dml_in_batch', 'duckdb_mode', 'duckdb_multi_trx_in_batch')


def fixture(view, server):
    with open(os.path.join(FIXTURES, '%s-%s.json' % (view, server)), encoding='utf-8') as handle:
        return json.load(handle)


def batch(rows):
    """Render rows like ``mysql --batch --skip-column-names``."""
    def cell(value):
        if value is None:
            return 'NULL'
        return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('\t', '\\t')
    return ''.join('\t'.join(cell(v) for v in row) + '\n' for row in rows)


class FakeTime(object):
    """Stands in for the time module: sleep() advances monotonic()."""

    def __init__(self, query_s=0.05):
        self.now = 1000.0
        self.query_s = query_s
        self.slept = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class _Refused(str):
    """A recorded server error (replayed as ConnectorError)."""


def expanded_preflight_sql(sql, response='', version=''):
    """Alias an old non-VillageSQL preflight without changing its recording.

    SHOW omits unknown names, so adding this optional name preserves the
    captured response. Accept only the exact preflight form, including all
    four identity names; every other SQL difference remains significant.
    """
    if 'villagesql' in (str(response or '') + ' ' + version).lower():
        return sql
    # Lifecycle's established SHOW uses ordered hex literals without spaces.
    # Match that whole historical statement, never normalize its name list.
    if sql.startswith('/*myflames:lifecycle*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN '):
        from myflames.lifecycle import TAG, _SERVER_VARS
        from myflames.perf_common import literal
        names = [name for name in _SERVER_VARS if name != 'villagesql_server_version']
        original = TAG + 'SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)' % ','.join(
            literal(name) for name in names)
        return (original[:-1] + ',' + literal('villagesql_server_version') + ')'
                if sql == original else sql)
    # Schema capture has its own smaller sorted variable inventory.
    if sql.startswith('/*myflames:schema-versions*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN '):
        from myflames.schema_versions import TAG, _VARIABLES
        names = sorted(name for name in _VARIABLES if name != 'villagesql_server_version')
        prefix = TAG + 'SHOW GLOBAL VARIABLES WHERE Variable_name IN '
        original = prefix + '(' + ', '.join("'%s'" % name for name in names) + ')'
        return (prefix + '(' + ', '.join("'%s'" % name for name in
                                       sorted(names + ['villagesql_server_version'])) + ')'
                if sql == original else sql)
    # The Full analysis reads the Galera configuration variables in the same
    # SHOW as the Galera membership variables since checks.galera_config.
    # SHOW omits unknown names, so the recorded response answers the expanded
    # request unchanged; accept only that exact statement.
    checks_galera = '/*myflames:checks*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)'
    from myflames import cluster, server_checks
    original = checks_galera % ', '.join("'%s'" % n for n in sorted(set(cluster.GALERA_VARIABLES)))
    if sql == original:
        return checks_galera % ', '.join(
            "'%s'" % n for n in sorted(set(cluster.GALERA_VARIABLES + server_checks.GALERA_CONFIG_VARIABLES)))
    match = re.fullmatch(
        r"(/\*myflames:[^\r\n]*?\*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN )\(([^)]+)\)", sql)
    if not match:
        return sql
    names = re.findall(r"'([a-z0-9_.]+)'", match.group(2))
    # Health keeps its established variable order rather than the sorted
    # preflight list. Alias only that exact old request and this one optional
    # addition; the original recording and response remain unchanged.
    from myflames.health import VARIABLES as health_variables
    health_names = [name for name in health_variables
                    if name not in ('villagesql_server_version',) + HEALTH_DUCKDB_VARIABLES]
    if (match.group(1) == '/*myflames:health*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN '
            and names == health_names
            and match.group(2) == ', '.join("'%s'" % name for name in names)):
        return match.group(1) + '(' + match.group(2) + ", 'villagesql_server_version')"
    if (not {'version', 'version_comment', 'performance_schema', 'userstat'}.issubset(names)
            or 'villagesql_server_version' in names
            or names != sorted(set(names))
            or match.group(2) != ', '.join("'%s'" % name for name in names)):
        return sql
    names = sorted(names + ['villagesql_server_version'])
    return match.group(1) + '(' + ', '.join("'%s'" % name for name in names) + ')'


def _show_in_sql(prefix, names):
    return prefix + '(' + ', '.join("'%s'" % name for name in names) + ')'


def expand_replication_variables_sql(sql):
    """Add replication's optional DuckDB variables to a recorded preflight SHOW."""
    if ('SHOW GLOBAL VARIABLES' in sql and "'enforce_gtid_consistency'" in sql
            and 'duckdb_mode' not in sql):
        added = ', '.join("'%s'" % name for name in REPLICATION_DUCKDB_VARIABLES)
        return sql.replace("'enforce_gtid_consistency'", added + ", 'enforce_gtid_consistency'")
    return sql


def _duckdb_preflight_alias(sql, answers, version=''):
    """Return the current statement when *sql* is a pre-DuckDB Health, Indexes or Checks read."""
    from myflames.health import HEALTH_TAG, VARIABLES as health_variables
    health_prefix = HEALTH_TAG + 'SHOW GLOBAL VARIABLES WHERE Variable_name IN '
    is_vsql = any('villagesql' in (str(answer or '') + ' ' + version).lower() for answer in answers)
    if sql.startswith(health_prefix):
        pre_duckdb = [name for name in health_variables if name not in HEALTH_DUCKDB_VARIABLES]
        pre_vsql = [name for name in pre_duckdb if name != 'villagesql_server_version']
        if sql == _show_in_sql(health_prefix, pre_duckdb) or (
                sql == _show_in_sql(health_prefix, pre_vsql) and not is_vsql):
            return _show_in_sql(health_prefix, health_variables)
        return None
    from myflames.perf_common import PREFLIGHT_VARIABLES
    # Checks now reads optional DuckDB memory settings. Preserve recorded
    # absence with an exact old-list alias, including pre-VillageSQL captures.
    from myflames.server_checks import VARIABLES as checks_variables
    checks_prefix = '/*myflames:checks*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN '
    if sql.startswith(checks_prefix):
        names = sorted(set(PREFLIGHT_VARIABLES + checks_variables))
        old_names = [n for n in names if n not in ('duckdb_mode', 'duckdb_memory_limit')]
        old_pre_vsql = [n for n in old_names if n != 'villagesql_server_version']
        if sql == _show_in_sql(checks_prefix, old_names) or (
                sql == _show_in_sql(checks_prefix, old_pre_vsql) and not is_vsql):
            return _show_in_sql(checks_prefix, names)
        return None
    indexes_prefix = '/*myflames:indexes*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN '
    if sql.startswith(indexes_prefix):
        names = sorted(set(PREFLIGHT_VARIABLES))
        pre_vsql = [name for name in names if name != 'villagesql_server_version']
        if sql == _show_in_sql(indexes_prefix, names) or (
                sql == _show_in_sql(indexes_prefix, pre_vsql) and not is_vsql):
            return _show_in_sql(indexes_prefix, sorted(names + list(INDEXES_DUCKDB_VARIABLES)))
    return None


class ReplayConn(object):
    """Answers recorded statements in order; *edit(sql, text, n)* may change
    the n-th answer to a statement. Unknown SQL fails the test."""

    def __init__(self, calls, clock=None, error=None, edit=None, version='', simulated_partitioning=None):
        # Explicit test-only metadata supplement, never a recorded live response.
        self.simulated_partitioning = simulated_partitioning
        self.answers = {}
        self.aliases = {}
        for call in calls:
            # [sql, text], or [sql, None, error] for a statement the server refused.
            sql, text = call[0], call[1]
            if len(call) > 2 and call[2] is not None:
                text = _Refused(call[2])
            self.answers.setdefault(sql, []).append(text)
        # Collect real streams first. A synthetic alias must never replace or
        # merge with an expanded statement that was itself recorded live.
        recorded_sql = set(self.answers)
        for sql in tuple(self.answers):
            # Synthetic aliases only for exact pre-DuckDB Health, Indexes and Checks
            # variable lists. Unknown SHOW names are omitted; no other alias is
            # permitted, and no unseen intermediate alias is left behind.
            expanded = _duckdb_preflight_alias(sql, self.answers[sql], version)
            if expanded is not None:
                if expanded not in recorded_sql:
                    self.aliases[expanded] = sql
                    self.answers[expanded] = self.answers[sql]
                continue
            # Older non-VillageSQL recordings predate the optional codebase
            # name in preflight's existing SHOW. SHOW omits unknown names, so
            # this exact expanded request has the same recorded response.
            # This is a synthetic request alias, never new live evidence; keep
            # both the captured SQL and its response intact, and reject every
            # other SQL difference as before.
            if any(expanded_preflight_sql(sql, answer, version) == sql
                   for answer in self.answers[sql]):
                continue
            expanded = expanded_preflight_sql(sql, self.answers[sql][0], version)
            if expanded != sql and expanded not in recorded_sql:
                self.aliases[expanded] = sql
                self.answers[expanded] = self.answers[sql]
        self.seen = {}
        self.clock = clock
        self.error = error
        self.edit = edit
        self.version = version
        self.calls = []

    def run(self, sql, extra_flags=None, timeout=None):
        self.calls.append((sql, list(extra_flags or [])))
        if self.error is not None:
            raise self.error
        if self.clock is not None:
            self.clock.now += self.clock.query_s
        answers = self.answers.get(sql)
        if not answers and self.simulated_partitioning is not None:
            keys = index_partition_keys(sql)
            if keys is not None:
                answers = [batch([[s, t, self.simulated_partitioning[(s, t)]]
                                  for s, t in keys if (s, t) in self.simulated_partitioning])]
        if not answers:
            raise AssertionError('unexpected SQL: ' + sql)
        original = self.aliases.get(sql, sql)
        n = self.seen.get(original, 0)
        self.seen[sql] = n + 1
        self.seen[original] = n + 1
        text = answers[min(n, len(answers) - 1)]
        if self.edit is not None:
            text = self.edit(sql, text, n)
        if isinstance(text, _Refused):
            from myflames.connector import ConnectorError
            raise ConnectorError(str(text))
        return text

    def server_version(self):
        return self.version

    def is_mariadb(self):
        return 'mariadb' in self.version.lower()

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeFactory(object):
    def __init__(self, conn):
        self.conn = conn
        self.options = None

    def __call__(self, **options):
        self.options = options
        return self.conn


def index_partition_keys(sql):
    """Decode only the exact table predicates of the new bounded metadata read."""
    head = ("/*myflames:indexes*/ SELECT TABLE_SCHEMA, TABLE_NAME, CREATE_OPTIONS "
            "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' AND ")
    if not sql.startswith(head):
        return None
    match = re.fullmatch(r"TABLE_SCHEMA = CONVERT\(X'([0-9a-f]+)' USING utf8mb4\) AND \((.+)\)", sql[len(head):])
    if not match:
        raise AssertionError('partition metadata must use exact schema and table predicates: ' + sql)
    schema = bytes.fromhex(match.group(1)).decode('utf-8')
    keys = []
    for predicate in match.group(2).split(' OR '):
        table = re.fullmatch(r"TABLE_NAME = CONVERT\(X'([0-9a-f]+)' USING utf8mb4\)", predicate)
        if not table:
            raise AssertionError('partition metadata has an unbounded table predicate: ' + sql)
        keys.append((schema, bytes.fromhex(table.group(1)).decode('utf-8')))
    return keys


def simulated_index_partitioning(data):
    """Supplement old index replays with explicitly simulated CREATE_OPTIONS.

    Full analysis captures already contain CREATE_OPTIONS from the Tables
    read; project those values when present. Otherwise the fixture's captured
    STATISTICS definitions describe plain tables except the names in its
    historical partition-list query. The new three-column query itself was
    not recorded live; neither its response nor the old capture is rewritten.
    Missing/refused-response tests override this supplement through ``edit``.
    """
    from myflames.connector import unescape_mysql
    tables, partitioned, captured_options = set(), set(), {}
    for call in data['calls']:
        sql, text = call[:2]
        if not text:
            continue
        if ('SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH, '
                'DATA_FREE, CREATE_OPTIONS FROM information_schema.TABLES ') in sql:
            for line in text.split('\n'):
                row = line.split('\t')
                if len(row) >= 8:
                    key = tuple(unescape_mysql(cell) for cell in row[:2])
                    captured_options[key] = None if row[7] == 'NULL' else unescape_mysql(row[7])
            continue
        if 'FROM information_schema.STATISTICS ' in sql:
            target = tables
        elif "CREATE_OPTIONS LIKE '%partitioned%'" in sql:
            target = partitioned
        else:
            continue
        target.update(tuple(unescape_mysql(cell) for cell in line.split('\t')[:2])
                      for line in text.split('\n') if line)
    options = {key: 'partitioned' if key in partitioned else '' for key in tables}
    options.update(captured_options)
    return options


def replay(view, server, clock=None, edit=None, error=None):
    data = fixture(view, server)
    metadata = simulated_index_partitioning(data) if view in ('indexes', 'report') else None
    return ReplayConn(data['calls'], clock=clock, edit=edit, error=error,
                      simulated_partitioning=metadata), data


def deny_blocker_read(conn):
    """For recordings that predate Processlist's optional blocker read
    (locks.session_wait_edges): its lock queries answer as a privilege denial
    and the requested-lock list as empty, the way test_sessions.replay does."""
    from myflames.connector import ConnectorError
    recorded_run = conn.run

    def run(sql, extra_flags=None, timeout=None):
        if 'data_lock_waits' in sql or 'INNODB_LOCK_WAITS' in sql or "SELECT 'instrument', ENABLED" in sql:
            conn.calls.append((sql, list(extra_flags or [])))
            raise ConnectorError('ERROR 1142: SELECT command denied')
        if 'SELECT trx_requested_lock_id' in sql:
            conn.calls.append((sql, list(extra_flags or [])))
            return ''
        return recorded_run(sql, extra_flags=extra_flags, timeout=timeout)
    conn.run = run
    return conn


def assert_read_only(case, conn, tag):
    """Only SELECT and SHOW statements, each tagged and kept with --comments."""
    case.assertTrue(conn.calls, 'no SQL was sent')
    for sql, flags in conn.calls:
        case.assertTrue(sql.startswith(tag), sql)
        body = sql[len(tag):]
        case.assertRegex(body, r'^(SELECT|SHOW GLOBAL) ', sql)
        case.assertIn('--comments', flags, sql)
        case.assertNotRegex(body.replace('SHOW GLOBAL', ''), WRITE_WORDS)
        case.assertNotIn('@@', body, 'read variables with SHOW GLOBAL VARIABLES, never SELECT @@')


def run_cli(command, argv, conn, patches=()):
    """Run a workspace_cli command with a fake connection: (code, out, err, factory)."""
    from myflames import workspace_cli
    factory = FakeFactory(conn)
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch('myflames.connector.MySQLConnection', factory))
        for patch in patches:
            stack.enter_context(patch)
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        try:
            getattr(workspace_cli, 'cmd_' + command)(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue(), factory


def run_main(argv, conn=None, patches=()):
    """Run ``myflames ...`` through cli.main: (code, out, err)."""
    from myflames import cli
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(sys, 'argv', argv))
        if conn is not None:
            stack.enter_context(mock.patch('myflames.connector.MySQLConnection', FakeFactory(conn)))
        for patch in patches:
            stack.enter_context(patch)
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        try:
            cli.main()
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def no_nan(case, report):
    json.dumps(report, allow_nan=False)
