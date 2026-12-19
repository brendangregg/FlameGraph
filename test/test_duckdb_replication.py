"""DuckDB replication checks and skip-plan notes (myflames/replication.py).

Replays recorded lab outputs under test/fixtures/duckdb/ for:
- MariaDB 11.8.10 + mariadb-plugin-duckdb 2.0.1 (replica_minimal_image)
- AliSQL 8.0.44-3 DuckDB replica (replica_status, variables, replica_variables_extra)
plus existing non-DuckDB captures in test/fixtures/perf/ to verify no DuckDB
notes leak and no extra SQL statement is sent.
"""
import copy
import os
import re
import unittest
from xml.sax.saxutils import escape

from _reviewed_replay import ReplayConn
from myflames import replication as rp
from test_replication import ReplicationCase, fixture as perf_fixture


FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'duckdb')
MARIADB_DIR = os.path.join(FIXTURES_DIR, 'mariadb-11.8.10')
ALISQL_REPLICA_DIR = os.path.join(FIXTURES_DIR, 'alisql-8.0.44-3', 'replica')

NOTE_2A = (
    'START REPLICA fails with error 7525 on this AliSQL DuckDB replica: batch replay of several '
    'transactions (duckdb_multi_trx_in_batch) needs replica_parallel_workers=0. Stop replication, '
    'then set one of them.'
)
NOTE_2B_RT = "The source writes partial row images (binlog_row_image is not FULL), and DuckDB tables on this replica need the full row for every UPDATE. Set binlog_row_image=FULL on the source; it applies to new sessions, so reconnect the applications that write this table, then note the source's current binary log position or GTID. To apply the stuck transaction: stop replication, convert table r.t to InnoDB on this replica with binary logging off for the session, and start replication. Events written before every writer used FULL can still leave columns out, so let the replica apply past the position you noted before you stop replication, convert the table back to DuckDB and start replication. Each conversion copies the whole table."
NOTE_2B_GENERIC = "The source writes partial row images (binlog_row_image is not FULL), and DuckDB tables on this replica need the full row for every UPDATE. Set binlog_row_image=FULL on the source; it applies to new sessions, so reconnect the applications that write this table, then note the source's current binary log position or GTID. To apply the stuck transaction: stop replication, convert the table named in the error to InnoDB on this replica with binary logging off for the session, and start replication. Events written before every writer used FULL can still leave columns out, so let the replica apply past the position you noted before you stop replication, convert the table back to DuckDB and start replication. Each conversion copies the whole table."
NOTE_2C = (
    'A replicated table has no primary key and no NOT NULL unique key that AliSQL can use as one, and '
    'DuckDB tables on this replica require one (duckdb_require_primary_key). Add a primary key on the '
    'source.'
)
NOTE_2D = "AliSQL's DuckDB replica guide requires ROW binary logging and GTID on the source."
NOTE_2E = 'Replicated UPDATEs into DuckDB tables need the full row: use binlog_row_image=FULL on the source. With MINIMAL, NOBLOB or FULL_NODUP, the replica stops on any UPDATE whose row image leaves a column out (MINIMAL logs only the columns the statement sets; NOBLOB leaves out unchanged BLOB and TEXT columns; FULL_NODUP leaves unchanged columns out of the after-image).'

DUCKDB_NOTES = (NOTE_2A, NOTE_2B_RT, NOTE_2B_GENERIC, NOTE_2C, NOTE_2D, NOTE_2E)


def _read_text(path):
    with open(path, encoding='utf-8') as handle:
        return handle.read()


def _read_tsv_pairs(path, has_header=False):
    values = {}
    lines = _read_text(path).splitlines()
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        parts = line.split('\t', 1)
        key = parts[0]
        val = parts[1] if len(parts) > 1 else ''
        if index == 0 and has_header and key == 'Variable_name':
            continue
        if key == 'Variable_name' and val == 'Value':
            continue
        values[key] = val
    return values


def _read_identity(path):
    lines = [line for line in _read_text(path).splitlines() if line.strip()]
    headers = lines[0].split('\t')
    cells = lines[1].split('\t')
    out = {}
    for key, value in zip(headers, cells):
        out[key.lstrip('@')] = value
    return out


def _vertical_to_xml(text):
    """Convert mysql/mariadb \\G output into --xml <resultset> output."""
    rows = []
    current = None
    for line in text.splitlines():
        if line.startswith('*************************** '):
            if current is not None:
                rows.append(current)
            current = []
            continue
        if current is None or ':' not in line:
            continue
        name, raw = line.split(':', 1)
        current.append((name.strip(), raw.lstrip(' ')))
    if current is not None:
        rows.append(current)
    xml_rows = []
    for row in rows:
        fields = []
        for name, val in row:
            if val == 'NULL':
                fields.append('  <field name="%s" xsi:nil="true" />' % escape(name))
            else:
                fields.append('  <field name="%s">%s</field>' % (escape(name), escape(val)))
        xml_rows.append('<row>\n%s\n</row>' % '\n'.join(fields))
    return ('<?xml version="1.0"?>\n<resultset xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n%s\n</resultset>\n'
            % '\n'.join(xml_rows))


def _rows_to_xml(rows):
    xml_rows = []
    for row in rows:
        fields = []
        for key, val in row.items():
            if val is None:
                fields.append('  <field name="%s" xsi:nil="true" />' % escape(key))
            else:
                fields.append('  <field name="%s">%s</field>' % (escape(key), escape(str(val))))
        xml_rows.append('<row>\n%s\n</row>' % '\n'.join(fields))
    return ('<?xml version="1.0"?>\n<resultset xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n%s\n</resultset>\n'
            % '\n'.join(xml_rows))


def _preflight_sql():
    from myflames.perf_common import PREFLIGHT_VARIABLES
    names = sorted(set(PREFLIGHT_VARIABLES + rp.EXTRA_VARIABLES))
    return (rp.REPLICATION_TAG + 'SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)'
            % ', '.join("'%s'" % name for name in names))


def _status_sql():
    return (rp.REPLICATION_TAG + "SHOW GLOBAL STATUS WHERE Variable_name = 'Uptime' "
            "OR Variable_name LIKE 'Performance\\_schema\\_%\\_lost'")


def _variables_response(variables):
    from myflames.perf_common import PREFLIGHT_VARIABLES
    requested = sorted(set(PREFLIGHT_VARIABLES + rp.EXTRA_VARIABLES))
    return ''.join('%s\t%s\n' % (name, variables[name]) for name in requested if name in variables)


def _mariadb_calls(status_text, var_overrides=None, relay_rows=None):
    ident = _read_identity(os.path.join(MARIADB_DIR, 'identity.tsv'))
    variables = _read_tsv_pairs(os.path.join(MARIADB_DIR, 'variables.tsv'), has_header=True)
    variables.update(_read_tsv_pairs(os.path.join(MARIADB_DIR, 'replica_minimal_image.variables.tsv')))
    variables.setdefault('performance_schema', 'OFF')
    variables.setdefault('server_id', '12')
    variables.setdefault('hostname', 'duck-mdb-rep')
    variables.setdefault('port', '3306')
    variables.update(ident)
    if var_overrides:
        variables.update(var_overrides)
    calls = [
        [_preflight_sql(), _variables_response(variables)],
        [_status_sql(), 'Uptime\t120\n'],
        [rp.REPLICATION_TAG + 'SHOW ALL SLAVES STATUS', _vertical_to_xml(status_text)],
    ]
    if relay_rows is not None:
        calls.append([
            rp.REPLICATION_TAG + "SHOW RELAYLOG '' EVENTS IN 'mysqld-relay-bin.000002' FROM 1494 LIMIT 100",
            _rows_to_xml(relay_rows),
        ])
    else:
        calls.append([
            rp.REPLICATION_TAG + "SHOW RELAYLOG '' EVENTS IN 'mysqld-relay-bin.000002' FROM 1494 LIMIT 100",
            '',
        ])
    return calls


def _alisql_calls(status_text, var_overrides=None, relay_sql=None, relay_rows=None):
    ident = _read_identity(os.path.join(ALISQL_REPLICA_DIR, 'identity.tsv'))
    variables = _read_tsv_pairs(os.path.join(ALISQL_REPLICA_DIR, 'variables.tsv'), has_header=True)
    variables.update(_read_tsv_pairs(os.path.join(ALISQL_REPLICA_DIR, 'replica_variables_extra.tsv'), has_header=True))
    variables.setdefault('performance_schema', 'OFF')
    variables.setdefault('server_uuid', '22222222-3333-4444-5555-666666666666')
    variables.setdefault('hostname', 'duck-ali-replica')
    variables.setdefault('port', '3306')
    variables.update(ident)
    if var_overrides:
        variables.update(var_overrides)
    calls = [
        [_preflight_sql(), _variables_response(variables)],
        [_status_sql(), 'Uptime\t120\n'],
        [rp.REPLICATION_TAG + 'SHOW REPLICA STATUS', _vertical_to_xml(status_text)],
    ]
    if relay_sql is not None:
        calls.append([rp.REPLICATION_TAG + relay_sql, _rows_to_xml(relay_rows or [])])
    return calls


def _edit_vertical_fields(text, updates):
    out = []
    for line in text.splitlines():
        replaced = line
        if ':' in line and not line.startswith('***************************'):
            key, _ = line.split(':', 1)
            stripped = key.strip()
            if stripped in updates:
                replaced = '%s: %s' % (key, updates[stripped])
        out.append(replaced)
    return '\n'.join(out) + '\n'


class TestDuckDBReplicationNotes(ReplicationCase):
    def test_gate_full_nodup_guidance_and_error_detection(self):
        status_text = _read_text(os.path.join(MARIADB_DIR, 'replica_minimal_image.slave_status.txt'))
        for has_error in (False, True):
            with self.subTest(has_error=has_error):
                text = status_text if has_error else _edit_vertical_fields(status_text, {
                    'Slave_SQL_Running': 'Yes', 'Last_Errno': '0', 'Last_Error': '',
                    'Last_SQL_Errno': '0', 'Last_SQL_Error': '', 'Seconds_Behind_Master': '0'})
                result = rp.read_status(ReplayConn(_mariadb_calls(
                    text, var_overrides={'binlog_row_image': 'FULL_NODUP'})))
                if has_error:
                    self.assertIn(NOTE_2B_RT, result['notes'])
                else:
                    self.assertTrue(any('FULL_NODUP' in n and 'unchanged columns' in n
                                        for n in result['notes']))



    def test_2a_alisql_multi_trx_with_parallel_workers(self):
        # Lab fixture: start_replica_parallel_error.txt records ERROR 7525 with
        # replica_parallel_workers=4 and duckdb_multi_trx_in_batch=1.
        parallel_err = _read_text(os.path.join(ALISQL_REPLICA_DIR, 'start_replica_parallel_error.txt'))
        self.assertIn('ERROR 7525', parallel_err)
        status_text = _read_text(os.path.join(ALISQL_REPLICA_DIR, 'replica_status.txt'))
        calls = _alisql_calls(
            status_text,
            var_overrides={'replica_parallel_workers': '4', 'duckdb_multi_trx_in_batch': '1'},
        )
        conn = ReplayConn(calls)
        report = rp.read_status(conn)
        self.assertEqual(report['settings']['parallel_workers'], 4)
        self.assertIn(NOTE_2A, report['notes'])
        self.assertIn(NOTE_2D, report['notes'])
        self.assertNotIn(NOTE_2E, report['notes'])

    def test_2b_mariadb_minimal_row_image_error_names_table(self):
        status_text = _read_text(os.path.join(MARIADB_DIR, 'replica_minimal_image.slave_status.txt'))
        conn = ReplayConn(_mariadb_calls(status_text))
        report = rp.read_status(conn)
        self.assertEqual(report['engine'], 'mariadb')
        self.assertEqual(report['channels'][0]['sql']['error']['table'], 'r.t')
        self.assertIn(NOTE_2B_RT, report['notes'])
        self.assertNotIn(NOTE_2E, report['notes'])
        self.assertNotIn(NOTE_2A, report['notes'])
        self.assertNotIn(NOTE_2C, report['notes'])
        self.assertNotIn(NOTE_2D, report['notes'])

    def test_2b_without_table_uses_generic_table_phrase(self):
        status_text = _read_text(os.path.join(MARIADB_DIR, 'replica_minimal_image.slave_status.txt'))
        status_text = _edit_vertical_fields(status_text, {
            'Last_Error': "Got error 168 'Replicated UPDATE lacks columns in the after-image; DuckDB tables require binlog_row_image=FULL on the master' from DuckDB",
            'Last_SQL_Error': "Got error 168 'Replicated UPDATE lacks columns in the after-image; DuckDB tables require binlog_row_image=FULL on the master' from DuckDB",
        })
        conn = ReplayConn(_mariadb_calls(status_text))
        report = rp.read_status(conn)
        self.assertIsNone(report['channels'][0]['sql']['error']['table'])
        self.assertIn(NOTE_2B_GENERIC, report['notes'])
        self.assertNotIn(NOTE_2E, report['notes'])

    def test_2c_alisql_missing_primary_key_error(self):
        status_text = _read_text(os.path.join(ALISQL_REPLICA_DIR, 'replica_status.txt'))
        err = (
            "Worker 1 failed executing transaction '0cefc0d4-fb00-11f1-b471-ea9721426254:14' at "
            "source log mysql-bin.000003, end_log_pos 800; Could not execute Write_rows event on "
            "table r.no_pk; This table type requires a primary key, Error_code: 1173"
        )
        status_text = _edit_vertical_fields(status_text, {
            'Replica_SQL_Running': 'No',
            'Last_Errno': '1173',
            'Last_Error': err,
            'Last_SQL_Errno': '1173',
            'Last_SQL_Error': err,
        })
        relay_sql = "SHOW RELAYLOG EVENTS IN 'f6e35cd29c7c-relay-bin.000002' FROM 7996727 LIMIT 100 FOR CHANNEL ''"
        conn = ReplayConn(_alisql_calls(status_text, relay_sql=relay_sql))
        report = rp.read_status(conn)
        self.assertIn(NOTE_2C, report['notes'])
        self.assertIn(NOTE_2D, report['notes'])
        self.assertNotIn(NOTE_2A, report['notes'])
        self.assertNotIn(NOTE_2E, report['notes'])

    def test_2d_alisql_healthy_replica_has_row_gtid_guide_note_only(self):
        status_text = _read_text(os.path.join(ALISQL_REPLICA_DIR, 'replica_status.txt'))
        conn = ReplayConn(_alisql_calls(status_text))
        report = rp.read_status(conn)
        self.assertEqual(report['settings']['parallel_workers'], 0)
        self.assertIn(NOTE_2D, report['notes'])
        self.assertNotIn(NOTE_2A, report['notes'])
        self.assertNotIn(NOTE_2B_RT, report['notes'])
        self.assertNotIn(NOTE_2C, report['notes'])
        self.assertNotIn(NOTE_2E, report['notes'])

    def test_2e_mariadb_plugin_without_row_image_error(self):
        status_text = _read_text(os.path.join(MARIADB_DIR, 'replica_minimal_image.slave_status.txt'))
        status_text = _edit_vertical_fields(status_text, {
            'Slave_SQL_Running': 'Yes',
            'Seconds_Behind_Master': '0',
            'Last_Errno': '0',
            'Last_Error': '',
            'Last_SQL_Errno': '0',
            'Last_SQL_Error': '',
        })
        conn = ReplayConn(_mariadb_calls(status_text, var_overrides={'binlog_row_image': 'FULL'}))
        report = rp.read_status(conn)
        self.assertIn(NOTE_2E, report['notes'])
        self.assertNotIn(NOTE_2B_RT, report['notes'])
        self.assertNotIn(NOTE_2B_GENERIC, report['notes'])
        self.assertNotIn(NOTE_2A, report['notes'])
        self.assertNotIn(NOTE_2C, report['notes'])
        self.assertNotIn(NOTE_2D, report['notes'])

    def test_skip_plan_note_for_row_image_error_does_not_block_skip(self):
        status_text = _read_text(os.path.join(MARIADB_DIR, 'replica_minimal_image.slave_status.txt'))
        relay_rows = [
            {'Log_name': 'mysqld-relay-bin.000002', 'Pos': 1494, 'Event_type': 'Gtid',
             'Server_id': 11, 'End_log_pos': 1237, 'Info': 'BEGIN GTID 0-11-6'},
            {'Log_name': 'mysqld-relay-bin.000002', 'Pos': 1536, 'Event_type': 'Table_map',
             'Server_id': 11, 'End_log_pos': 1280, 'Info': 'table_id: 100 (r.t)'},
            {'Log_name': 'mysqld-relay-bin.000002', 'Pos': 1580, 'Event_type': 'Update_rows_v1',
             'Server_id': 11, 'End_log_pos': 1379, 'Info': 'table_id: 100 flags: STMT_END_F'},
            {'Log_name': 'mysqld-relay-bin.000002', 'Pos': 1679, 'Event_type': 'Xid',
             'Server_id': 11, 'End_log_pos': 1410, 'Info': 'COMMIT /* xid=12 */'},
        ]
        conn = ReplayConn(_mariadb_calls(status_text, relay_rows=relay_rows))
        report = rp.read_status(conn)
        plan = report['channels'][0]['skip_plan']
        self.assertIsNotNone(plan)
        self.assertTrue(plan['available'])
        self.assertEqual(plan['method'], 'skip_counter')
        matching = [n for n in plan['notes'] if 'out of date' in n and 'DuckDB' in n and 'r.t' in n]
        self.assertEqual(len(matching), 1, plan['notes'])
        expected_skip = "Skipping leaves that row out of date in the DuckDB table (r.t): to apply it instead, set binlog_row_image=FULL on the source; it applies to new sessions, so reconnect the applications that write this table, then note the source's current binary log position or GTID. To apply the stuck transaction: stop replication, convert table r.t to InnoDB on this replica with binary logging off for the session, and start replication. Events written before every writer used FULL can still leave columns out, so let the replica apply past the position you noted before you stop replication, convert the table back to DuckDB and start replication. Each conversion copies the whole table."
        self.assertEqual(matching[0], expected_skip)

        # Also verify plan_skip directly on a copy of the report.
        direct_plan = rp.plan_skip(copy.deepcopy(report), '')
        self.assertTrue(direct_plan['available'])
        self.assertIn(matching[0], direct_plan['notes'])

    def test_no_duckdb_notes_and_no_extra_statements_on_mysql_percona_mariadb(self):
        # 1. MySQL 8.4 (healthy and error)
        for name in ('mysql-8.4-healthy', 'mysql-8.4-gtid-error'):
            with self.subTest(fixture=name):
                data = perf_fixture('replication', name)
                conn = ReplayConn(data['calls'])
                report = rp.read_status(conn)
                self.assertEqual(report['flavor'], 'mysql')
                for note in DUCKDB_NOTES:
                    self.assertNotIn(note, report['notes'])
                # Preflight (2) + SHOW REPLICA STATUS (1) + 4 P_S reads (+ RELAYLOG on error).
                self.assertEqual(len(conn.calls), 8 if 'error' in name else 7)

        # 2. Percona Server 8.4 (synthetic version_comment edit on mysql-8.4-healthy)
        percona_data = perf_fixture('replication', 'mysql-8.4-healthy')
        def as_percona(sql, text, n):
            if 'SHOW GLOBAL VARIABLES' in sql and text:
                return text.replace('MySQL Community Server - GPL',
                                    'Percona Server (GPL), Release 11, Revision 57878ff8')
            return text
        percona_conn = ReplayConn(percona_data['calls'], edit=as_percona)
        percona_report = rp.read_status(percona_conn)
        self.assertEqual(percona_report['flavor'], 'percona')
        for note in DUCKDB_NOTES:
            self.assertNotIn(note, percona_report['notes'])

        # 3. MariaDB 11.4 without DuckDB plugin (healthy and error)
        for name in ('mariadb-11.4-healthy', 'mariadb-11.4-error'):
            with self.subTest(fixture=name):
                data = perf_fixture('replication', name)
                conn = ReplayConn(data['calls'])
                report = rp.read_status(conn)
                self.assertEqual(report['engine'], 'mariadb')
                for note in DUCKDB_NOTES:
                    self.assertNotIn(note, report['notes'])
                # Preflight variables + Uptime/lost + SHOW ALL SLAVES STATUS (+ RELAYLOG on error).
                self.assertEqual(len(conn.calls), 4 if 'error' in name else 3)

        # 4. Exact statement count on MySQL 8.4 healthy: preflight (2) + status (1) + 4 PS reads (4) = 7.
        mysql_healthy = ReplayConn(perf_fixture('replication', 'mysql-8.4-healthy')['calls'])
        mysql_report = rp.read_status(mysql_healthy)
        self.assertEqual(len(mysql_healthy.calls), 7)
        self.assertEqual(len(mysql_report['notes']), 1)

        # 5. Exact statement count on AliSQL DuckDB healthy (PS off): preflight (2) + SHOW REPLICA STATUS (1) = 3.
        ali_conn = ReplayConn(_alisql_calls(_read_text(os.path.join(ALISQL_REPLICA_DIR, 'replica_status.txt'))))
        rp.read_status(ali_conn)
        self.assertEqual(len(ali_conn.calls), 3)

        # 6. AliSQL with duckdb_mode=NONE is not treated as DuckDB even though duckdb_dml_in_batch is present.
        ali_off = ReplayConn(_alisql_calls(
            _read_text(os.path.join(ALISQL_REPLICA_DIR, 'replica_status.txt')),
            var_overrides={'duckdb_mode': 'NONE', 'replica_parallel_workers': '4'},
        ))
        ali_off_report = rp.read_status(ali_off)
        for note in DUCKDB_NOTES:
            self.assertNotIn(note, ali_off_report['notes'])


if __name__ == '__main__':
    unittest.main()
