"""Replication status, skipping one failed transaction, and the skip loop
(myflames/replication.py, /api/live/replication*).

Replays live captures in fixtures/perf/replication-*.json, recorded on
2026-10-15 from throwaway Docker replicas: MySQL 8.4.11 with gtid_mode ON
(four workers, a second channel ``ch80`` from a MySQL 8.0 source), MySQL
8.4.11 with gtid_mode OFF (file and position), MySQL 8.0.46 with GTID, and
MariaDB 11.4.13 with GTID (a named connection ``src1``, then the default
one). Each ``*-error`` fixture is the status after a duplicate key conflict
(a row inserted on the replica, then the same key on the source); the
matching ``*-skip`` fixture is skip_one's re-read, script and read after.
``mysql-8.0.21-slave-*`` is the 8.0.46 replica answering SHOW SLAVE STATUS
with the version rewritten to 8.0.21, for the naming before 8.0.22.
"""
import contextlib
import copy
import json
import os
import re
import tempfile
import types
import unittest
from unittest import mock

from _perf_replay import FakeFactory, FakeTime, ReplayConn, expand_replication_variables_sql, fixture as recorded_fixture
from _reviewed_replay import ReplayConn
from myflames import dbops, replication as rp, ui
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore
from _reviewed_replay import evidence_options

TAG = rp.REPLICATION_TAG
REAL_RECEIVER_READER = rp.read_receiver_identity
STATUS_FIXTURES = ('mysql-8.4-healthy', 'mysql-8.4-gtid-error', 'mysql-8.4-filepos-error', 'mysql-8.4-filepos-healthy',
                   'mysql-8.4-multi-error', 'mysql-8.4-on-permissive-error', 'mysql-8.4-io-stopped',
                   'mysql-8.4-sql-stopped', 'mysql-8.4-delayed', 'mysql-8.4-source', 'mysql-8.4-denied',
                   'mysql-8.4-skip-denied-error', 'mysql-8.0-healthy', 'mysql-8.0-error', 'mysql-8.0.21-slave-error',
                   'mariadb-11.4-healthy', 'mariadb-11.4-error', 'mariadb-11.4-default-error',
                   'mariadb-11.4-parallel-domains-error', 'mariadb-11.4-io-stopped', 'mariadb-11.4-source',
                   'mariadb-11.4-denied')
#: (status fixture, skip fixture, channel, method)
SKIPS = (('mysql-8.4-gtid-error', 'mysql-8.4-gtid-skip', '', 'empty_gtid_transaction'),
         ('mysql-8.4-filepos-error', 'mysql-8.4-filepos-skip', '', 'skip_counter'),
         ('mysql-8.4-on-permissive-error', 'mysql-8.4-on-permissive-skip', '', 'empty_gtid_transaction'),
         ('mysql-8.4-multi-error', 'mysql-8.4-multi-skip', 'ch80', 'empty_gtid_transaction'),
         ('mysql-8.0-error', 'mysql-8.0-skip', '', 'empty_gtid_transaction'),
         ('mysql-8.0.21-slave-error', 'mysql-8.0.21-slave-skip', '', 'empty_gtid_transaction'),
         ('mariadb-11.4-error', 'mariadb-11.4-skip', 'src1', 'skip_counter'),
         ('mariadb-11.4-default-error', 'mariadb-11.4-default-skip', '', 'skip_counter'))
WRITE_WORDS = re.compile(r'\b(UPDATE|SET|INSERT|DELETE|REPLACE|KILL|GRANT|FLUSH|ALTER|CREATE|DROP|TRUNCATE|START|'
                         r'STOP|CHANGE|RESET|PURGE|BEGIN|COMMIT)\b', re.I)


def fixture(view, name):
    """Extend captured reads with explicitly synthetic safety-preflight evidence.

    The original recordings predate the global-counter read and the extra
    identity reads. Duplicate the stopped snapshot, not a later healthy one.
    Grants and receiver epochs are separately injected by ReplicationCase.
    Recordings made before source versions (2026-10-20) have no answer for
    the relay log head the status endpoint and CLI now read: they get an
    explicitly synthetic refusal, so those channels show "Version unknown".
    """
    data = recorded_fixture(view, name)
    # Explicit synthetic receiver identity: the original capture predates it.
    report = data.get('report')
    if isinstance(report, dict):
        report['server_identity'] = ({'server_id': '1', 'hostname': 'fixture-db', 'port': '3306',
                                      'server_uid': 'AQEBAQEBAQEBAQEBAQEBAQEBAQE=',
                                      'version': report.get('server_version') or '11.4.13-MariaDB'}
                                     if report.get('engine') == 'mariadb' else
                                     {'server_uuid': '11111111-2222-3333-4444-555555555555'})
    calls, block = [], []
    for original in data['calls']:
        call = list(original)
        if 'SHOW GLOBAL VARIABLES' in call[0] and 'sql_replica_skip_counter' not in call[0]:
            call[0] = call[0].replace("'super_read_only'", "'sql_replica_skip_counter', 'sql_slave_skip_counter', 'super_read_only'")
            if call[1] is not None:
                call[1] += 'sql_replica_skip_counter\t0\nsql_slave_skip_counter\t0\n'
        call[0] = expand_replication_variables_sql(call[0])
        if call[0].startswith(rp.SKIP_TAG):
            calls.extend(block * (2 if '-loop-' in name else 1))
            calls.append(call)
            block = []
        else:
            if 'SHOW GLOBAL VARIABLES' in call[0]:
                block = []
            block.append(call)
            calls.append(call)
    data['calls'] = calls
    from myflames import topology_links as tl
    # Synthetic denials for optional local topology reads added after capture.
    data['calls'] += [[TAG + tl._DB_VARS_SQL, None, 'ERROR 1142: SELECT command denied'],
                      [tl.TOPOLOGY_TAG + tl._LIVE_ATTRS_SQL, None, 'ERROR 1142: SELECT command denied'],
                      [tl.TOPOLOGY_TAG + tl._HEARTBEAT_TABLE_SQL, '']]
    _synthetic_relay_heads(data)
    # Recordings predate the cluster hint a server that is not a replica now
    # reads: an explicitly synthetic empty answer (no Galera provider, no
    # Group Replication configured).
    if not any(call[0] == TAG + rp.CLUSTER_HINT_SQL for call in data['calls']):
        data['calls'].append([TAG + rp.CLUSTER_HINT_SQL, ''])
    return data


SYNTHETIC_RELAY_HEAD = ('mysql client exited 1: ERROR 1220 (HY000) at line 1: synthetic: this recording predates '
                        'the relay log head read')


def _synthetic_relay_heads(data):
    if any('LIMIT %d' % n in call[0] and 'RELAYLOG' in call[0] for call in data['calls']
           for n in rp.SOURCE_VERSION_EVENTS.values()):
        return
    try:
        report = rp.read_status(ReplayConn(data['calls']))
    except (AssertionError, ValueError, ConnectorError):
        return
    for item in report.get('channels') or ():
        sql = rp.source_version_statement(report['engine'], item)
        if sql:
            data['calls'].append([TAG + sql, None, SYNTHETIC_RELAY_HEAD])


def replay(view, name, edit=None, error=None):
    data = fixture(view, name)
    return ReplayConn(data['calls'], edit=edit, error=error), data


@contextlib.contextmanager
def private_home():
    """A temporary HOME and the vault backend: audit records go to
    ~/.myflames/workspace.sqlite3, which must never be the real one."""
    with tempfile.TemporaryDirectory() as home, \
            mock.patch.dict(os.environ, {'HOME': home, 'USERPROFILE': home, 'MYFLAMES_SECRET_BACKEND': 'vault'}):
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        yield home


class NoConn(object):
    """A connection that must not be used."""

    @evidence_options
    def run(self, sql, extra_flags=None, timeout=None):
        raise AssertionError('no SQL may be sent: ' + sql)

    def run_write(self, sql, extra_flags=None, timeout=None):
        raise AssertionError('no SQL may be sent: ' + sql)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def _write_mock():
    conn = mock.Mock(spec=NoConn)
    def send(sql, **kwargs):
        from _reviewed_replay import recorded_body, packet_error
        try:
            return conn.run(recorded_body(sql), **kwargs)
        except ConnectorError as exc:
            raise packet_error(exc, sql) from None
    conn.run_write.side_effect = send
    return conn


class StrictReplay(ReplayConn):
    """ReplayConn that fails once a statement's recorded answers run out, so
    a loop test ends with an error instead of polling the last answer forever."""

    @evidence_options
    def run(self, sql, extra_flags=None, timeout=None):
        from _reviewed_replay import evidence_body
        body, _ = evidence_body(sql)
        if self.seen.get(body, 0) >= len(self.answers.get(body, ())):
            raise AssertionError('no recorded answer left for: ' + sql)
        return ReplayConn.run(self, sql, extra_flags, timeout)


def status(name, edit=None):
    conn, _data = replay('replication', name, edit=edit)
    return rp.read_status(conn), conn


def channel(report, name=''):
    return rp.find_channel(report, name)


def sent_scripts(conn):
    return [(sql, flags) for sql, flags in conn.calls if sql.startswith('DELIMITER ')]


def xml_edit(field, old, new, sql_word='STATUS'):
    """Rewrite one field of the SHOW ... STATUS XML answer (every read)."""
    def edit(sql, text, n):
        if sql_word in sql and text and '<resultset' in text:
            return text.replace('<field name="%s">%s</field>' % (field, old), '<field name="%s">%s</field>'
                                % (field, new))
        return text
    return edit


def variables_edit(name, old, new):
    def edit(sql, text, n):
        if 'SHOW GLOBAL VARIABLES' in sql and text:
            return text.replace('%s\t%s\n' % (name, old), '%s\t%s\n' % (name, new))
        return text
    return edit


def chain(*edits):
    def edit(sql, text, n):
        for one in edits:
            text = one(sql, text, n)
        return text
    return edit


class ReplicationCase(unittest.TestCase):
    maxDiff = None

    def run(self, result=None):
        from myflames import privileges
        # These old live recordings did not capture grants or reconnect stages.
        # Inject unknown grants (the server still decides), and a stable synthetic
        # epoch. Dedicated review-gate tests exercise the real readers/decisions.
        with private_home() as home, \
                mock.patch.object(privileges, 'read_privileges', return_value=privileges.parse_grants([], checked=False)), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),)):
            self.home = home
            return super(ReplicationCase, self).run(result)

    def fresh_store(self):
        """A new audit database for this test or subtest."""
        self._stores = getattr(self, '_stores', 0) + 1
        self.store = WorkspaceStore(os.path.join(self.home, 'audit-%d.sqlite3' % self._stores))
        return self.store

    def audit(self, operation=rp.OPERATION_SKIP, read_only=False, surface='cli'):
        safety = dbops.connection_safety(None, {'read_only': True} if read_only else {})
        if getattr(self, 'store', None) is None:
            self.fresh_store()
        return dbops.AuditTrail(self.store, operation, surface, connection={'host': 'db', 'port': 3306, 'user': 'u'},
                                safety=safety, password='hunter2-not-real')

    def records(self):
        return dbops.audit_report(self.store)['records']


# ---- reading ------------------------------------------------------------------------

class TestStatusReplays(ReplicationCase):

    def test_every_fixture_reads_only_and_is_json(self):
        for name in STATUS_FIXTURES:
            with self.subTest(fixture=name):
                report, conn = status(name)
                self.assertEqual(report['schema_version'], 'replication-1.0')
                json.dumps(report, allow_nan=False)
                self.assertTrue(conn.calls)
                for sql, flags in conn.calls:
                    self.assertTrue(sql.startswith(TAG), sql)
                    self.assertIn('--comments', flags)
                    body = sql[len(TAG):]
                    self.assertRegex(body, r'^(SELECT|SHOW) ', sql)
                    self.assertNotRegex(body.replace('SHOW GLOBAL', '').replace('SHOW REPLICA STATUS', '')
                                        .replace('SHOW SLAVE STATUS', '').replace('SHOW ALL SLAVES STATUS', ''),
                                        r'\b(UPDATE|INSERT|DELETE|KILL|STOP|START|CHANGE|RESET)\b')
                    self.assertNotIn('@@', body)
                for c in report['channels']:
                    self.assertIn(c['status'], ('ok', 'watch', 'problem', 'unknown'))

    def test_status_is_read_by_name_from_xml(self):
        report, conn = status('mysql-8.4-healthy')
        show = [flags for sql, flags in conn.calls if sql.endswith('SHOW REPLICA STATUS')]
        self.assertEqual(show, [['--comments', '--xml', '--skip-reconnect']])
        self.assertEqual([c['name'] for c in report['channels']], ['', 'ch80'])
        default, ch80 = report['channels']
        self.assertEqual(default['source']['host'], 'mf-repl-g-src')
        self.assertEqual(ch80['source']['host'], 'mf-repl-80-src')
        self.assertEqual((default['io']['running'], default['sql']['running']), ('Yes', 'Yes'))
        self.assertEqual(report['gtid']['mode'], 'ON')
        self.assertEqual(report['settings']['parallel_workers'], 4)
        self.assertEqual(report['settings']['preserve_commit_order'], 'ON')
        self.assertEqual(default['agat'], 'OFF')
        self.assertEqual(default['lag_signals']['heartbeat_interval_s'], 30.0)
        self.assertEqual(default['worker']['workers'], 4)
        self.assertTrue(report['capabilities']['worker_timestamps'])
        self.assertEqual(report['summary']['judged'], 2)
        self.assertEqual(report['summary']['ok'], 2)
        self.assertNotIn('skip_plan', default)
        # A worker that never applied anything has zero timestamps: shown as None.
        self.assertIsNone(ch80['worker']['last_applied_end_apply'])
        self.assertIsNone(ch80['lag_signals']['last_queued_age_s'])

    def test_mysql_gtid_error(self):
        report, _ = status('mysql-8.4-gtid-error')
        c = channel(report)
        self.assertEqual(c['status'], 'problem')
        self.assertEqual(c['sql']['error']['errno'], 1062)
        self.assertRegex(c['failing_gtid'], r'^7256d98a-c8b1-11f1-be59-aa9276ea306a:\d+$')
        # The coordinator text has no table; the failing worker's does (live 8.4.11).
        self.assertNotIn('on table', c['sql']['error']['message'])
        self.assertEqual(c['sql']['error']['table'], 'shop.t')
        self.assertEqual(c['worker']['failing_applying_transaction'], c['failing_gtid'])
        self.assertTrue(c['relay']['complete'])
        self.assertEqual(c['relay']['gtid'], c['failing_gtid'])
        self.assertIn(c['sql']['error']['end_log_pos'], c['relay']['event_end_positions'])
        self.assertEqual(report['summary']['failed'], 1)
        self.assertIsNone(c['lag_s'])
        self.assertIn('NULL because the SQL thread is not running', c['lag_notes'][0])

    def test_mysql_before_8_0_22_uses_slave_names(self):
        report, conn = status('mysql-8.0.21-slave-error')
        self.assertEqual(report['statement'], 'SHOW SLAVE STATUS')
        self.assertTrue(any(sql.endswith('SHOW SLAVE STATUS') for sql, _ in conn.calls))
        self.assertFalse(any('replication_applier_configuration' in sql for sql, _ in conn.calls),
                         'AGAT exists from 8.0.23 only')
        c = channel(report)
        self.assertEqual((c['io']['running'], c['sql']['running']), ('Yes', 'No'))
        self.assertEqual(c['source']['host'], 'mf-repl-80-src')
        self.assertEqual(c['agat'], 'OFF')
        self.assertEqual(c['position']['exec_file'], 'binlog.000003')
        self.assertIn('Seconds_Behind_Master', ' '.join(report['notes']))

    def test_mariadb_named_connection(self):
        report, conn = status('mariadb-11.4-error')
        self.assertEqual(report['engine'], 'mariadb')
        self.assertEqual(report['statement'], 'SHOW ALL SLAVES STATUS')
        c = channel(report, 'src1')
        self.assertEqual(c['position']['using_gtid'], 'Slave_Pos')
        self.assertEqual(c['sql']['error']['table'], 'shop.t')
        # MariaDB 11.4 names no GTID in the error text and end_log_pos 0 means unknown.
        self.assertNotIn('Gtid', c['sql']['error']['message'])
        self.assertIsNone(c['sql']['error']['end_log_pos'])
        self.assertEqual(c['failing_gtid'], c['relay']['gtid'])
        self.assertRegex(c['failing_gtid'], r'^0-11-\d+$')
        self.assertTrue(any("SHOW RELAYLOG 'src1' EVENTS IN" in sql for sql, _ in conn.calls))
        self.assertEqual(report['gtid']['slave_pos_domains'][0]['domain'], 0)
        # The Gtid_Slave_Pos column is gtid_current_pos, not gtid_slave_pos.
        self.assertIn('gtid_current_pos', c['position'])
        self.assertNotIn('gtid_slave_pos', c['position'])

    def test_not_a_replica(self):
        for name, word in (('mysql-8.4-source', 'channel'), ('mariadb-11.4-source', 'connection')):
            with self.subTest(fixture=name):
                report, _ = status(name)
                self.assertTrue(report['available'])
                self.assertFalse(report['replica'])
                self.assertEqual(report['channels'], [])
                self.assertIn('not a replica', report['message'])
                self.assertIn(word, report['message'])

    def test_privilege_gate(self):
        report, conn = status('mysql-8.4-denied')
        self.assertFalse(report['available'])
        self.assertIn('REPLICATION CLIENT or SUPER', report['message'])
        self.assertIn('1227', report['message'])
        self.assertEqual(len(conn.calls), 3)
        report, _ = status('mariadb-11.4-denied')
        self.assertFalse(report['available'])
        self.assertIn('SLAVE MONITOR privilege', report['message'])

    def test_connection_failure_raises(self):
        conn, _ = replay('replication', 'mysql-8.4-healthy', error=ConnectorError('ERROR 2013 (HY000): Lost connection'))
        with self.assertRaises(ConnectorError):
            rp.read_status(conn)

    def test_other_status_errors_raise_value_error(self):
        def edit(sql, text, n):
            if sql.endswith('SHOW REPLICA STATUS'):
                from _perf_replay import _Refused
                return _Refused('ERROR 1064 (42000): You have an error in your SQL syntax')
            return text
        conn, _ = replay('replication', 'mysql-8.4-healthy', edit=edit)
        with self.assertRaises(ValueError):
            rp.read_status(conn)


class TestLagSemantics(ReplicationCase):

    def test_null_lag_with_receiver_stopped_mysql(self):
        report, _ = status('mysql-8.4-io-stopped')
        c = channel(report)
        self.assertIsNone(c['lag_s'])
        self.assertEqual(c['status'], 'problem')
        self.assertIn('The receiver (IO thread) is not running.', c['status_why'])
        self.assertIn('once the applier has caught up', c['lag_notes'][0])

    def test_null_lag_mariadb(self):
        report, _ = status('mariadb-11.4-io-stopped')
        c = channel(report)
        self.assertIsNone(c['lag_s'])
        self.assertIn('NULL unless the IO thread is connected', c['lag_notes'][0])

    def test_null_lag_while_both_threads_run_is_unknown_not_ok(self):
        report, _ = status('mysql-8.4-filepos-healthy', edit=xml_edit('Seconds_Behind_Source', '0', ''))
        c = channel(report)
        self.assertIsNone(c['lag_s'])
        self.assertEqual(c['status'], 'unknown')
        self.assertIn('lag cannot be told', c['status_why'][0])

    def test_zero_lag_is_not_proof(self):
        report, _ = status('mysql-8.4-filepos-healthy')
        self.assertIn('far behind the source', channel(report)['lag_notes'][0])
        report, _ = status('mariadb-11.4-healthy')
        self.assertIn('while the applier is idle', channel(report)['lag_notes'][0])

    def test_lag_over_the_delay(self):
        report, _ = status('mysql-8.4-delayed')
        c = channel(report)
        self.assertEqual(c['sql']['delay_s'], 30)
        self.assertEqual(c['status'], 'ok')
        self.assertTrue(any('SQL_Delay' in n for n in c['lag_notes']))
        edit = xml_edit('Seconds_Behind_Source', str(c['lag_s']), '200')
        report, _ = status('mysql-8.4-delayed', edit=edit)
        c = channel(report)
        self.assertEqual(c['status'], 'watch')
        self.assertIn('SQL_Delay is 30 s', c['status_why'][0])
        report, _ = status('mysql-8.4-delayed', edit=xml_edit('Seconds_Behind_Source', str(c['lag_s'] or 9), '80'))
        self.assertEqual(channel(report)['status'], 'ok', '80 s minus a 30 s delay is under 60 s')

    def test_idle_link_uses_newer_of_heartbeat_and_last_queued(self):
        """The source sends a heartbeat only after heartbeat_period without
        any event, so an old heartbeat alone does not mean a broken link."""
        report, _ = status('mysql-8.4-delayed')
        signals = channel(report)['lag_signals']
        self.assertGreater(signals['heartbeat_age_s'], 30)
        self.assertEqual(signals['receiver_idle_s'], signals['last_queued_age_s'])
        self.assertEqual(channel(report)['status'], 'ok')

        def ages(heartbeat_us, queued_us):
            def edit(sql, text, n):
                if 'replication_connection_status' in sql and text:
                    cells = text.rstrip('\n').split('\t')
                    cells[6], cells[7] = heartbeat_us, queued_us
                    return '\t'.join(cells) + '\n'
                return text
            return edit
        report, _ = status('mysql-8.4-delayed', edit=ages('500000000', '8000000'))
        self.assertEqual(channel(report)['status'], 'ok')
        report, _ = status('mysql-8.4-delayed', edit=ages('500000000', '400000000'))
        c = channel(report)
        self.assertEqual(c['status'], 'watch')
        self.assertIn('not even a heartbeat', c['status_why'][-1])


class TestGroupReplication(ReplicationCase):

    def edit(self):
        return xml_edit('Channel_Name', '', 'group_replication_applier')

    def test_group_member_is_not_a_replica(self):
        # A group member whose only channel is the group's: not a replica (a
        # neutral state, never unknown), and the message points to Cluster.
        report, _ = status('mysql-8.4-gtid-error', edit=self.edit())
        self.assertTrue(report['available'])
        self.assertFalse(report['replica'])
        self.assertEqual(report['channels'], [])
        self.assertEqual(report['group_replication_channels'], ['group_replication_applier'])
        self.assertIsNone(channel(report, 'group_replication_applier'))
        self.assertEqual(report['summary']['channels'], 0)
        self.assertRegex(report['message'], r'not a replica: SHOW REPLICA STATUS returned no asynchronous channel\. '
                                            r'Its group_replication_applier channel belongs to Group Replication: Topology shows the group\.')
        self.assertEqual(rp.format_text(report), report['message'] + '\n')
        with self.assertRaisesRegex(ValueError, 'no replication channel named'):
            rp.plan_skip(report, 'group_replication_applier')

    def test_group_channels_apart_from_asynchronous_ones(self):
        # A member that also replicates asynchronously: only that channel is
        # listed and judged; the group's channel is named in a note.
        edit = xml_edit('Channel_Name', 'ch80', 'group_replication_recovery')
        report, _ = status('mysql-8.4-multi-error', edit=edit)
        self.assertTrue(report['replica'])
        self.assertEqual([c['name'] for c in report['channels']], [''])
        self.assertEqual(report['group_replication_channels'], ['group_replication_recovery'])
        self.assertEqual(report['summary']['channels'], 1)
        self.assertEqual(report['summary']['judged'], 1)
        self.assertIn(rp.GR_CHANNELS_NOTE % 'group_replication_recovery', report['notes'])

    def test_both_group_channels_are_named(self):
        def edit(sql, text, n):
            if 'STATUS' in sql and text and '<resultset' in text:
                text = text.replace('<field name="Channel_Name">ch80</field>',
                                    '<field name="Channel_Name">group_replication_recovery</field>')
                return text.replace('<field name="Channel_Name"></field>',
                                    '<field name="Channel_Name">group_replication_applier</field>')
            return text
        report, _ = status('mysql-8.4-multi-error', edit=edit)
        self.assertFalse(report['replica'])
        self.assertEqual(report['group_replication_channels'], ['group_replication_applier', 'group_replication_recovery'])
        self.assertIn('Its group_replication_applier and group_replication_recovery channels belong to Group '
                      'Replication', report['message'])

    def test_not_a_replica_hints_at_the_cluster_place(self):
        # A server with no channel: the hint says where its own replication
        # is shown, from two variables; nothing when neither is set.
        report, conn = status('mysql-8.4-source')
        self.assertFalse(report['replica'])
        self.assertIsNone(report['cluster_hint'])
        self.assertEqual(report['message'], 'This server is not a replica: SHOW REPLICA STATUS returned no channel.')
        self.assertIn(TAG + rp.CLUSTER_HINT_SQL, [sql for sql, _flags in conn.calls])

        def answer(text):
            def edit(sql, original, n):
                return text if sql == TAG + rp.CLUSTER_HINT_SQL else original
            return edit
        report, _ = status('mysql-8.4-source', edit=answer('group_replication_group_name\t8a94f357-aab4-11df-86ab-c80aa9429562\n'))
        self.assertEqual(report['cluster_hint'], 'group_replication')
        self.assertTrue(report['message'].endswith(rp.GR_CONFIGURED_NOT_REPLICA))
        report, _ = status('mariadb-11.4-source', edit=answer('wsrep_provider\t/usr/lib/galera/libgalera_smm.so\n'))
        self.assertEqual(report['cluster_hint'], 'galera')
        self.assertTrue(report['message'].endswith(rp.GALERA_NOT_REPLICA))
        report, _ = status('mariadb-11.4-source', edit=answer('wsrep_provider\tnone\n'))
        self.assertIsNone(report['cluster_hint'])
        # A refused hint read is no hint, never a failed status read.
        conn, _data = replay('replication', 'mysql-8.4-source')
        refused = ReplayConn([c if c[0] != TAG + rp.CLUSTER_HINT_SQL else [c[0], None, 'ERROR 1142 (42000): denied']
                              for c in _data['calls']])
        self.assertIsNone(rp.read_status(refused)['cluster_hint'])
        # Group Replication's own channel sets the hint without the read.
        report, conn = status('mysql-8.4-gtid-error', edit=xml_edit('Channel_Name', '', 'group_replication_applier'))
        self.assertEqual(report['cluster_hint'], 'group_replication')
        self.assertNotIn(TAG + rp.CLUSTER_HINT_SQL, [sql for sql, _flags in conn.calls])

    def test_mariadb_names_no_group_channels(self):
        report, _ = status('mariadb-11.4-healthy')
        self.assertEqual(report['group_replication_channels'], [])
        self.assertTrue(report['replica'])


# ---- parsers ------------------------------------------------------------------------

class TestParsers(unittest.TestCase):

    def test_error_time_formats_and_unknown_values(self):
        for value, expected in (
                ('261206 15:18:29', '2026-12-06 15:18:29'),
                ('000101 00:00:00', '2000-01-01 00:00:00'),
                ('991231 23:59:59', '2099-12-31 23:59:59'),
                ('2026-12-06 15:18:29.553679', '2026-12-06 15:18:29'),
                ('2026-12-06 15:18:29', '2026-12-06 15:18:29'),
                ('2026-12-06T15:18:29.553679Z', '2026-12-06T15:18:29.553679Z'),
                ('unknown', 'unknown'), ('', None), (None, None)):
            with self.subTest(value=value):
                self.assertEqual(rp._error_time(value), expected)

    def test_log_file_order_numeric_extension_and_text_fallback(self):
        for left, right, expected in (
                ('binlog.999999', 'binlog.1000000', -1),
                ('binlog.1000000', 'binlog.999999', 1),
                ('binlog.000009', 'binlog.9', 0),
                ('relay.999999', 'relay.1000000', -1),
                ('a.999999', 'b.1000000', -1),
                ('binlog.999999', 'binlog.1000000x', 1),
                ('binlog', 'binlog.1', -1),
                ('binlog.1', 'binlog.1', 0)):
            with self.subTest(left=left, right=right):
                self.assertEqual(rp._compare_log_files(left, right), expected)

    def test_gtid_in_set(self):
        uuid = '7256d98a-c8b1-11f1-be59-aa9276ea306a'
        text = '%s:1-13:15,\n726f0649-c8b1-11f1-a91e-f6c08cc89039:1-9' % uuid.upper()
        self.assertTrue(rp.gtid_in_set(uuid + ':13', text))
        self.assertFalse(rp.gtid_in_set(uuid + ':14', text))
        self.assertTrue(rp.gtid_in_set(uuid + ':15', text))
        self.assertTrue(rp.gtid_in_set(uuid + ':tag1:3', '%s:1-2:tag1:1-4' % uuid))
        self.assertFalse(rp.gtid_in_set(uuid + ':3', '%s:tag1:1-4' % uuid))
        self.assertFalse(rp.gtid_in_set('ANONYMOUS', text))

    def test_mariadb_gtids(self):
        self.assertEqual(rp.parse_mariadb_gtids('0-11-12,1-11-1'),
                         [{'domain': 0, 'server': 11, 'seq': 12}, {'domain': 1, 'server': 11, 'seq': 1}])
        self.assertEqual(rp.parse_mariadb_gtids(''), [])

    def rows(self, *events):
        return [{'Event_type': e, 'End_log_pos': str(p), 'Info': i} for e, p, i in events]

    def test_relay_transaction_mysql(self):
        trx = rp.parse_relay_transaction(self.rows(
            ('Gtid', 1462, "SET @@SESSION.GTID_NEXT= 'u:5'"), ('Query', 1533, 'BEGIN'),
            ('Table_map', 1588, 'table_id: 88 (shop.t)'), ('Write_rows', 1640, 'flags: STMT_END_F'),
            ('Xid', 1671, 'COMMIT /* xid=34 */'), ('Gtid', 1750, "SET @@SESSION.GTID_NEXT= 'u:6'")))
        self.assertEqual((trx['gtid'], trx['end_log_pos'], trx['complete'], trx['tables']),
                         ('u:5', 1671, True, ['shop.t']))
        self.assertEqual(trx['event_end_positions'], [1462, 1533, 1588, 1640, 1671])

    def test_relay_transaction_anonymous_ddl_and_meta(self):
        trx = rp.parse_relay_transaction(self.rows(
            ('Format_desc', 126, 'Server ver'), ('Previous_gtids', 157, ''),
            ('Anonymous_Gtid', 236, "SET @@SESSION.GTID_NEXT= 'ANONYMOUS'"), ('Query', 380, 'CREATE TABLE x (a int)'),
            ('Anonymous_Gtid', 459, '')))
        self.assertTrue(trx['anonymous'])
        self.assertIsNone(trx['gtid'])
        self.assertEqual((trx['end_log_pos'], trx['events']), (380, 2))

    def test_relay_transaction_mariadb(self):
        trx = rp.parse_relay_transaction(self.rows(
            ('Gtid', 1225, 'BEGIN GTID 0-11-6'), ('Query', 0, 'INSERT INTO t VALUES (1)'),
            ('Table_map', 0, 'table_id: 18 (shop.t)'), ('Xid', 1419, 'COMMIT /* xid=32 */')))
        self.assertEqual((trx['gtid'], trx['end_log_pos'], trx['complete']), ('0-11-6', 1419, True))
        ddl = rp.parse_relay_transaction(self.rows(('Gtid', 900, 'GTID 0-11-7'), ('Query', 1000, 'CREATE TABLE y (a int)')))
        self.assertEqual((ddl['gtid'], ddl['end_log_pos']), ('0-11-7', 1000))
        partial = rp.parse_relay_transaction(self.rows(('Gtid', 900, 'BEGIN GTID 0-11-8'), ('Write_rows_v1', 0, '')))
        self.assertFalse(partial['complete'])
        self.assertIsNone(partial['end_log_pos'])

    def test_relay_transaction_table_map_with_parentheses(self):
        for info, expected in (
            ('table_id: 88 (shop.t)', ['shop.t']),
            ('table_id: 92 (mysql.user) x)', ['mysql.user) x']),
            ('table_id: 108 (mysql.user) x.t)', ['mysql.user) x.t']),
            ('table_id: 108 (a(b).c)d)', ['a(b).c)d']),
            ('table_id: 108 ()', []),
        ):
            with self.subTest(info=info):
                trx = rp.parse_relay_transaction(self.rows(
                    ('Query', 10, 'BEGIN'), ('Table_map', 20, info), ('Xid', 30, 'COMMIT /* xid=1 */')))
                self.assertEqual(trx['tables'], expected)

    def test_failing_gtid(self):
        uuid = '7256d98a-c8b1-11f1-be59-aa9276ea306a'
        prefix = "Worker 1 failed executing transaction '%s' at source log binlog.000003, end_log_pos 2256"
        summary = rp._COORDINATOR_SUMMARY + (prefix % 'ANONYMOUS') + '. See error log'
        c = {'sql': {'error': {'errno': 1062, 'message': summary}}, 'worker': {}}
        self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'anonymous', 'from': 'summary'})
        self.assertIsNone(rp.failing_gtid(c))
        gtid_summary = rp._COORDINATOR_SUMMARY + (prefix % (uuid + ':9')) + '. See error log'
        c = {'sql': {'error': {'errno': 1062, 'message': gtid_summary}}, 'worker': {}}
        self.assertEqual(rp.failing_transaction(c), {'gtid': uuid + ':9', 'state': 'gtid', 'from': 'summary'})
        self.assertEqual(rp.failing_gtid(c), uuid + ':9')
        c = {'sql': {'error': {'errno': 1062, 'message': 'x'}},
             'worker': {'failed': [{'worker_id': 0, 'errno': 1062, 'message': 'x',
                                    'applying_transaction': uuid + ':3'}]}}
        self.assertEqual(rp.failing_transaction(c), {'gtid': uuid + ':3', 'state': 'gtid', 'from': 'applier'})
        self.assertEqual(rp.failing_gtid(c), uuid + ':3')
        # MariaDB never puts the GTID in Last_SQL_Error; text carrying 'Gtid d-s-n' is ignored.
        c = {'sql': {'error': {'errno': 1062, 'message': 'Could not execute ...; Gtid 0-1-42, Internal MariaDB error'}}}
        self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'unknown', 'from': None})
        self.assertIsNone(rp.failing_gtid(c))

    def test_error_details(self):
        self.assertEqual(
            rp._error_details("Could not execute Write_rows event on table shop.t; Duplicate entry; "
                              "the event's source log binlog.000003, end_log_pos 1640"),
            ('shop.t', 1640, 'binlog.000003'))
        self.assertEqual(
            rp._error_details("Could not execute Write_rows_v1 event on table shop.t; Duplicate entry; "
                              "the event's master log mariadb-bin.000002, end_log_pos 0"),
            ('shop.t', None, 'mariadb-bin.000002'))
        self.assertEqual(
            rp._error_details("event on table shop.t; Duplicate entry; end_log_pos 1640"),
            (None, None, None))
        self.assertEqual(
            rp._error_details("the event's master log x, end_log_pos 0"),
            (None, None, None))

    def test_row_boundary_shared_by_details_and_reason(self):
        reason = "Duplicate entry '1' for key 't; x.PRIMARY'"
        tail = ", Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; the event's source log binlog.000003, end_log_pos 1234"
        for name, relay, expected_table, expected_reason in (
                ('a; b.t; x', ['a', 'a; b.t; x'], 'a; b.t; x', reason),
                ('a; b.t; x', ['a; b.t; x', 'a'], 'a; b.t; x', reason),
                ('a; b.t; x', [], 'a', 'b.t; x; ' + reason),
                ('a; b.t; x', ['other.t'], 'a', 'b.t; x; ' + reason),
                ('my db.t', [], 'my db.t', reason),
                ('db.with.dots.t, x;y', [], 'db.with.dots.t, x;y', reason),
                ('my db.t', ['my db', 'my db.tx'], 'my db.t', reason)):
            for prefix in ('', "Worker 1 failed executing transaction 'ANONYMOUS' at source log binlog.000003, end_log_pos 1234; "):
                with self.subTest(name=name, relay=relay, prefix=prefix):
                    message = prefix + 'Could not execute Write_rows event on table ' + name + '; ' + reason + tail
                    self.assertEqual(rp._error_details(message, relay),
                                     (expected_table, 1234, 'binlog.000003'))
                    parts = rp.error_parts(message, relay)
                    self.assertEqual(parts['table'], expected_table)
                    self.assertEqual(parts['reason'], expected_reason)
                    self.assertEqual(parts['end_log_pos'], 1234)
        bare = 'Could not execute Write_rows event on table a; b.t; x;'
        self.assertEqual(rp.error_parts(bare, ['a; b.t; x'])['table'], 'a; b.t; x')
        self.assertIsNone(rp.error_parts(bare, ['a; b.t; x'])['reason'])
        no_boundary = 'Could not execute Write_rows event on table my db.t;handler error'
        self.assertIsNone(rp.error_parts(no_boundary, ['my db.t'])['table'])
        self.assertEqual(rp.error_parts(no_boundary)['reason'], no_boundary)

    def test_quoting_refuses_odd_names(self):
        self.assertEqual(rp._qtext("it's"), "it''s")
        with self.assertRaises(ValueError):
            rp._qtext('a\\b')


# ---- planning -----------------------------------------------------------------------

class TestErrorParserReplays(ReplicationCase):

    def test_relay_names_refine_failure_table_and_reason_without_new_reads(self):
        for name, table_name, channel_name in (
                ('mysql-8.4-gtid-error', 'shop.t', ''),
                ('mysql-8.4-mta-3030-error', 'shop.t', ''),
                ('mysql-5.7-error', 'review.repl_probe', ''),
                ('mariadb-11.4-error', 'shop.t', 'src1')):
            with self.subTest(fixture=name):
                original, original_conn = status(name)
                old = channel(original, channel_name)
                def edit(sql, text, n):
                    return text.replace(table_name, 'a; b.t; x') if isinstance(text, str) else text
                changed, changed_conn = status(name, edit=edit)
                current = channel(changed, channel_name)
                self.assertIn('a; b.t; x', current['relay']['tables'])
                self.assertEqual(current['sql']['error']['table'], 'a; b.t; x')
                self.assertEqual(current['failure']['table'], 'a; b.t; x')
                self.assertEqual(current['failure']['reason'], old['failure']['reason'])
                self.assertEqual(current['status_why'], old['status_why'])
                self.assertEqual(current['failing_gtid'], old['failing_gtid'])
                self.assertEqual(current['skip_plan']['statements'], old['skip_plan']['statements'])
                self.assertEqual(current['skip_plan']['error']['table'], 'a; b.t; x')
                self.assertEqual(current['skip_plan']['skip']['table'], 'a; b.t; x')
                self.assertEqual(changed_conn.calls, original_conn.calls, 'relay names need no additional SQL')

    def test_status_io_sql_worker_and_failure_times_share_one_format(self):
        def edit(sql, text, n):
            if not isinstance(text, str):
                return text
            if 'STATUS' in sql and '<resultset' in text:
                for key in ('Last_SQL_Error_Timestamp', 'Last_IO_Error_Timestamp'):
                    text = re.sub(r'(<field name="%s">).*?(</field>)' % key,
                                  r'\g<1>261206 15:18:29\g<2>', text)
            if 'replication_applier_status_by_worker' in sql:
                rows = [line.split('\t') for line in text.splitlines()]
                for row in rows:
                    if len(row) > 4 and row[2] != '0':
                        row[4] = '2026-12-06 15:18:29.553679'
                text = '\n'.join('\t'.join(row) for row in rows) + '\n'
            return text
        report, _ = status('mysql-8.4-on-permissive-error', edit=edit)
        current = channel(report)
        expected = '2026-12-06 15:18:29'
        for error in (current['io']['error'], current['failure'], current['skip_plan']['error']):
            self.assertEqual(error['timestamp'], expected)
        self.assertEqual(current['sql']['error']['timestamp'], '261206 15:18:29')
        self.assertEqual(current['worker']['error']['timestamp'], '2026-12-06 15:18:29.553679')
        self.assertTrue(current['worker']['failed'])
        for failed in current['worker']['failed']:
            self.assertEqual(failed['timestamp'], '2026-12-06 15:18:29.553679')
        self.assertEqual(current['skip_plan']['identity']['last_sql_error_timestamp'], '261206 15:18:29')
        self.assertEqual(current['skip_plan']['identity']['worker_error']['timestamp'], '2026-12-06 15:18:29.553679')


class TestPlanSkip(ReplicationCase):

    def plan(self, name, channel_name='', edit=None, change=None):
        report, _ = status(name, edit=edit)
        if change:
            change(report, channel(report, channel_name))
        return rp.plan_skip(report, channel_name), report

    def test_gtid_on_empty_transaction(self):
        plan, report = self.plan('mysql-8.4-gtid-error')
        gtid = channel(report)['failing_gtid']
        self.assertTrue(plan['available'])
        self.assertEqual(plan['method'], 'empty_gtid_transaction')
        self.assertEqual(plan['statements'], ["SET GTID_NEXT = '%s'" % gtid, 'BEGIN', 'COMMIT',
                                              "SET GTID_NEXT = 'AUTOMATIC'", "START REPLICA SQL_THREAD FOR CHANNEL ''"])
        self.assertEqual(plan['identity']['gtid'], gtid)
        self.assertEqual(plan['identity']['method'], 'empty_gtid_transaction')
        self.assertEqual(plan['identity']['source']['host'], 'mf-repl-g-src')
        self.assertEqual(plan['skip']['table'], 'shop.t')
        self.assertIn('REPLICATION_APPLIER', plan['privileges'])
        self.assertEqual(plan['drift_warning'], rp.DRIFT_WARNING)
        self.assertEqual(plan, channel(report)['skip_plan'])

    def test_named_channel(self):
        plan, _ = self.plan('mysql-8.4-multi-error', 'ch80')
        self.assertEqual(plan['statements'][-1], "START REPLICA SQL_THREAD FOR CHANNEL 'ch80'")
        with self.assertRaisesRegex(ValueError, 'no failed transaction'):
            self.plan('mysql-8.4-multi-error', '')

    def test_file_position_counter(self):
        plan, report = self.plan('mysql-8.4-filepos-error')
        c = channel(report)
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertEqual(plan['statements'], ['SET GLOBAL sql_replica_skip_counter = 1',
                                              "START REPLICA SQL_THREAD FOR CHANNEL ''"])
        self.assertIsNone(plan['identity']['gtid'])
        self.assertEqual(plan['skip']['end_log_pos'], c['relay']['end_log_pos'])
        self.assertIn(plan['skip']['error_end_log_pos'], c['relay']['event_end_positions'])
        self.assertIn('SYSTEM_VARIABLES_ADMIN', plan['privileges'])

    def test_counter_names_before_8_0_26_and_8_0_22(self):
        def anonymous(report, c):
            report['gtid']['mode'] = 'OFF'
            c['failing_gtid'] = None
            c['relay'] = None
        plan, _ = self.plan('mysql-8.0.21-slave-error', change=anonymous)
        self.assertEqual(plan['statements'], ['SET GLOBAL sql_slave_skip_counter = 1',
                                              "START SLAVE SQL_THREAD FOR CHANNEL ''"])

        def v8024(report, c):
            anonymous(report, c)
            report['server_version'] = '8.0.24'
        plan, _ = self.plan('mysql-8.0.21-slave-error', change=v8024)
        self.assertEqual(plan['statements'], ['SET GLOBAL sql_slave_skip_counter = 1',
                                              "START REPLICA SQL_THREAD FOR CHANNEL ''"])
        plan, _ = self.plan('mysql-8.0.21-slave-error')
        self.assertEqual(plan['statements'][-1], "START SLAVE SQL_THREAD FOR CHANNEL ''")

    def test_on_permissive_with_a_gtid_uses_the_empty_transaction(self):
        plan, report = self.plan('mysql-8.4-on-permissive-error')
        self.assertEqual(report['gtid']['mode'], 'ON_PERMISSIVE')
        self.assertEqual(plan['method'], 'empty_gtid_transaction')
        self.assertTrue(any('would not enter gtid_executed' in n for n in plan['notes']))

    def test_permissive_anonymous_uses_the_counter(self):
        def edit(sql, text, n):
            if not isinstance(text, str):
                return text
            if 'REPLICA STATUS' in sql or 'replication_applier_status_by_worker' in sql:
                return text.replace(U + ':15', 'ANONYMOUS')
            if 'RELAYLOG EVENTS' in sql:
                return text.replace('<field name="Event_type">Gtid</field>',
                                    '<field name="Event_type">Anonymous_Gtid</field>').replace(
                                        "GTID_NEXT= '%s:15'" % U, "GTID_NEXT= 'ANONYMOUS'")
            return text
        plan, _ = self.plan('mysql-8.4-on-permissive-error', edit=edit)
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertTrue(any('ON_PERMISSIVE honors the counter' in n for n in plan['notes']))

    def test_gtid_on_without_a_gtid_is_unavailable(self):
        def lose(report, c):
            c['sql']['error']['message'] = 'An applier error without a transaction identifier'
            c['worker'] = {}
            c['failing_gtid'] = None
            c['relay'] = None
        plan, _ = self.plan('mysql-8.4-gtid-error', change=lose)
        self.assertFalse(plan['available'])
        self.assertEqual(plan['statements'], [])
        self.assertIn('skip nothing', plan['message'])

    def test_agat_channel_uses_the_counter(self):
        def agat(report, c):
            c['agat'] = 'LOCAL'
        plan, _ = self.plan('mysql-8.4-gtid-error', change=agat)
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertTrue(any('AGAT LOCAL' in n for n in plan['notes']))

    def test_unknown_agat_or_gtid_mode_is_unavailable(self):
        def no_agat(report, c):
            c['agat'] = None
        plan, _ = self.plan('mysql-8.4-gtid-error', change=no_agat)
        self.assertFalse(plan['available'])
        self.assertIn('assigns GTIDs to anonymous', plan['message'])

        def no_mode(report, c):
            report['gtid']['mode'] = None
        plan, _ = self.plan('mysql-8.4-gtid-error', change=no_mode)
        self.assertFalse(plan['available'])

    def test_counter_refused_when_the_relay_log_shows_another_transaction(self):
        def other(report, c):
            c['relay']['event_end_positions'] = [10, 20, 30]
        plan, _ = self.plan('mysql-8.4-filepos-error', change=other)
        self.assertFalse(plan['available'])
        self.assertIn('did not fail', plan['message'])

        def incomplete(report, c):
            c['relay']['event_end_positions'] = [10]
            c['relay']['complete'] = False
        plan, _ = self.plan('mysql-8.4-filepos-error', change=incomplete)
        self.assertFalse(plan['available'])
        self.assertIn('could not confirm', plan['message'])

    def test_multithreaded_without_commit_order_note(self):
        def unordered(report, c):
            report['settings']['preserve_commit_order'] = 'OFF'
        plan, _ = self.plan('mysql-8.4-filepos-error', change=unordered)
        self.assertTrue(any('replica_preserve_commit_order OFF' in n for n in plan['notes']))

    def test_tagged_gtid_privileges(self):
        tagged = '7256d98a-c8b1-11f1-be59-aa9276ea306a:mytag:5'
        def edit(sql, text, n):
            return text.replace(U + ':13', tagged) if isinstance(text, str) else text
        plan, _ = self.plan('mysql-8.4-gtid-error', edit=edit)
        self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s'" % tagged)
        self.assertIn('TRANSACTION_GTID_TAG', plan['privileges'])

    def test_mariadb_statements(self):
        plan, _ = self.plan('mariadb-11.4-error', 'src1')
        self.assertEqual(plan['statements'], ["SET default_master_connection = 'src1'",
                                              'SET GLOBAL sql_slave_skip_counter = 1', "START SLAVE 'src1' SQL_THREAD"])
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertRegex(plan['skip']['gtid'], r'^0-11-\d+$')
        plan, _ = self.plan('mariadb-11.4-default-error')
        self.assertEqual(plan['statements'], ["SET default_master_connection = ''",
                                              'SET GLOBAL sql_slave_skip_counter = 1', "START SLAVE '' SQL_THREAD"])

    def test_mariadb_parallel_with_two_domains_is_unavailable(self):
        """Live: SET GLOBAL sql_slave_skip_counter = 1 failed with 1966 on this replica."""
        plan, report = self.plan('mariadb-11.4-parallel-domains-error')
        self.assertEqual(report['settings']['parallel_threads'], 4)
        self.assertEqual(len(report['gtid']['slave_pos_domains']), 2)
        self.assertFalse(plan['available'])
        self.assertIn('1966', plan['message'])
        self.assertIn('gtid_slave_pos', plan['message'])
        self.assertIsNone(channel(report)['relay'], 'parallel GTID replicas report the relay log start')
        self.assertTrue(any('does not start with the failed transaction' in n for n in report['notes']))

        def one_domain(rep, c):
            rep['gtid']['slave_pos_domains'] = rep['gtid']['slave_pos_domains'][:1]
        plan, _ = self.plan('mariadb-11.4-parallel-domains-error', change=one_domain)
        self.assertFalse(plan['available'], 'One domain does not identify the failed relay transaction.')

    def test_mariadb_counter_allowed_without_parallel_threads(self):
        """Parallel_Mode says optimistic by default, but parallel replication
        is off while slave_parallel_threads is 0, so 1966 cannot happen."""
        def two_domains(report, c):
            report['gtid']['slave_pos_domains'] = [{'domain': 0, 'server': 11, 'seq': 7},
                                                   {'domain': 1, 'server': 11, 'seq': 1}]
        plan, report = self.plan('mariadb-11.4-error', 'src1', change=two_domains)
        self.assertEqual(channel(report, 'src1')['position']['parallel_mode'], 'optimistic')
        self.assertEqual(report['settings']['parallel_threads'], 0)
        self.assertTrue(plan['available'])

    def test_bad_input(self):
        report, _ = status('mysql-8.4-gtid-error')
        with self.assertRaises(ValueError):
            rp.plan_skip({}, '')
        with self.assertRaisesRegex(ValueError, 'no replication channel'):
            rp.plan_skip(report, 'nope')


# ---- skipping one transaction --------------------------------------------------------

class TestSkipOne(ReplicationCase):

    def confirmed(self, error_fixture, channel_name):
        report, _ = status(error_fixture)
        return channel(report, channel_name)['skip_plan']

    def test_skip_replays(self):
        for error_fixture, skip_fixture, name, method in SKIPS:
            with self.subTest(fixture=skip_fixture):
                plan = self.confirmed(error_fixture, name)
                self.fresh_store()
                audit = self.audit()
                conn, _ = replay('replication', skip_fixture)
                result = rp.skip_one(conn, name, plan['identity'], audit=audit, confirmed=True,
                                     statements=plan['statements'], settle_s=0)
                self.assertEqual(result['status'], 'skipped', result['message'])
                self.assertEqual(result['method'], method)
                self.assertTrue(result['after']['passed'])
                self.assertEqual(result['after']['sql_running'], 'Yes')
                scripts = sent_scripts(conn)
                self.assertEqual(len(scripts), 1)
                script, flags = scripts[0]
                from _reviewed_replay import guarded_packets
                self.assertEqual([(g, s) for g, s, _ in guarded_packets(script)],
                                 [(plan['session_guard'][0], '\n;\n'.join(s) if isinstance(s, tuple) else s)
                                  for s in rp._skip_packets(plan)])
                self.assertEqual([u['text'] for _, body, _ in guarded_packets(script)
                                  for u in dbops.split_statements(body)], rp._tagged(plan['statements']))
                self.assertEqual(flags, list(dbops.WRITE_CLIENT_FLAGS))
                if method == 'empty_gtid_transaction':
                    self.assertTrue(result['after']['gtid_executed_has_skipped'])
                if skip_fixture.startswith('mariadb'):
                    domain, _server, seq = (int(p) for p in plan['skip']['gtid'].split('-'))
                    self.assertEqual(result['after']['gtid_slave_pos'], '0-11-%d' % seq)
                if plan['skip'].get('end_log_pos'):
                    self.assertEqual(result['after']['exec_pos'], plan['skip']['end_log_pos'])
                self.assertIn('the error number', result['verified'])
                records = self.records()
                self.assertEqual([(r['status'], r['outcome'], r['operation']) for r in records],
                                 [('ok', 'skipped', rp.OPERATION_SKIP)])
                self.assertEqual(records[0]['statements'], plan['session_guard'] + [rp.SKIP_TAG + s for s in plan['statements']])
                self.assertEqual(records[0]['target']['last_sql_errno'], 1062)
                self.assertNotIn('hunter2', json.dumps(records))

    def test_refuses_a_changed_error(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        for key, value in (('last_sql_errno', 1032), ('last_sql_error_token', rp.error_token('something else')),
                           ('last_sql_error_timestamp', '261015 00:00:00'),
                           ('gtid', '7256d98a-c8b1-11f1-be59-aa9276ea306a:1'), ('method', 'skip_counter')):
            with self.subTest(changed=key):
                self.fresh_store()
                conn, _ = replay('replication', 'mysql-8.4-gtid-skip')
                expect = dict(plan['identity'], **{key: value})
                result = rp.skip_one(conn, '', expect, audit=self.audit(), confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'refused')
                self.assertIn('changed since you confirmed', result['message'])
                self.assertEqual(sent_scripts(conn), [])
                self.assertEqual([(r['status'], r['outcome']) for r in self.records()], [('refused', 'identity')])

    def test_refuses_a_moved_position_or_source(self):
        plan = self.confirmed('mysql-8.4-filepos-error', '')
        for key, change in (('position', {'relay_log_pos': 4}), ('source', {'host': 'elsewhere'})):
            with self.subTest(changed=key):
                conn, _ = replay('replication', 'mysql-8.4-filepos-skip')
                expect = dict(plan['identity'], **{key: dict(plan['identity'][key], **change)})
                result = rp.skip_one(conn, '', expect, confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'refused')
                self.assertEqual(sent_scripts(conn), [])

    def test_refuses_when_the_failure_is_gone(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        conn, _ = replay('replication', 'mysql-8.4-healthy')
        result = rp.skip_one(conn, '', plan['identity'], audit=self.audit(), confirmed=True, settle_s=0)
        self.assertEqual(result['status'], 'refused')
        self.assertIn('no failed transaction', result['message'])
        self.assertEqual(sent_scripts(conn), [])

    def test_refuses_when_the_applier_runs_again(self):
        report, _ = status('mysql-8.4-gtid-error')
        c = channel(report)
        plan = c['skip_plan']
        running = dict(c, sql=dict(c['sql'], running='Yes'))
        verified, problem = rp.verify_identity(running, plan, plan['identity'])
        self.assertIn('the applier is running again', problem)
        verified, problem = rp.verify_identity(c, plan, plan['identity'])
        self.assertIsNone(problem)
        self.assertIn('the source UUID', verified)

    def test_refuses_a_missing_channel(self):
        plan = self.confirmed('mysql-8.4-multi-error', 'ch80')
        conn, _ = replay('replication', 'mysql-8.4-gtid-skip')
        result = rp.skip_one(conn, 'ch80', plan['identity'], audit=self.audit(), confirmed=True, settle_s=0)
        self.assertEqual(result['status'], 'refused')
        self.assertIn('gone', result['message'])
        self.assertEqual(self.records()[0]['outcome'], 'gone')

    def test_refuses_other_statements_than_confirmed(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        conn, _ = replay('replication', 'mysql-8.4-gtid-skip')
        result = rp.skip_one(conn, '', plan['identity'], confirmed=True, settle_s=0,
                             statements=plan['statements'][:-1])
        self.assertEqual(result['status'], 'refused')
        self.assertIn('differ from the ones you confirmed', result['message'])

    def test_read_only_refused_before_any_sql(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        decision = dbops.decide(dbops.classify(';'.join(plan['statements'])), 'production', True)
        result = rp.skip_one(NoConn(), '', plan['identity'], audit=self.audit(read_only=True), decision=decision,
                             confirmed=True, statements=plan['statements'])
        self.assertEqual(result['status'], 'refused')
        self.assertIn('these 5 statements were not sent', result['message'])
        records = self.records()
        self.assertEqual([(r['status'], r['outcome']) for r in records], [('refused', 'read_only')])
        self.assertTrue(records[0]['connection']['read_only'])

    def test_unconfirmed_needs_confirmation_on_both_types(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        for ctype in ('production', 'development'):
            with self.subTest(type=ctype):
                decision = dbops.decide(dbops.classify(';'.join(plan['statements'])), ctype, False)
                result = rp.skip_one(NoConn(), '', plan['identity'], decision=decision, statements=plan['statements'])
                self.assertEqual(result['status'], 'needs_confirmation')

    def test_denied_by_the_server(self):
        plan = self.confirmed('mysql-8.4-skip-denied-error', '')
        conn, _ = replay('replication', 'mysql-8.4-skip-denied-skip')
        result = rp.skip_one(conn, '', plan['identity'], audit=self.audit(), confirmed=True, settle_s=0)
        self.assertEqual(result['status'], 'denied')
        self.assertIn('REPLICATION_APPLIER', result['message'])
        self.assertIn('which of them completed is unknown', result['message'])
        self.assertEqual(result['after']['sql_running'], 'No')
        self.assertEqual([(r['status'], r['outcome'], r['error_code']) for r in self.records()],
                         [('error', 'denied', 1227)])

    def test_server_error_mapping(self):
        statements = ['SET default_master_connection = \'\'', 'SET GLOBAL sql_slave_skip_counter = 1',
                      "START SLAVE '' SQL_THREAD"]
        status_, message = rp._server_error(ConnectorError('mysql client exited 1: ERROR 1198 (HY000) at line 2: '
                                                           'This operation cannot be performed'), statements, 'p')
        self.assertEqual(status_, 'refused_by_server')
        self.assertIn("These statements ran before it: SET default_master_connection = ''", message)
        self.assertEqual(rp._server_error(ConnectorError('ERROR 1966 (HY000) at line 2: x'), statements, 'p')[0],
                         'refused_by_server')
        self.assertEqual(rp._server_error(ConnectorError('ERROR 1105 (HY000) at line 3: x'), statements, 'p')[0],
                         'failed')
        # A tagged GTID without TRANSACTION_GTID_TAG is ER_SPECIFIC_ACCESS_DENIED (6038), not 1227.
        self.assertEqual(rp._server_error(ConnectorError('ERROR 6038 (42000) at line 1: Access denied; you need '
                                                         'the TRANSACTION_GTID_TAG'), statements, 'p')[0], 'denied')

    def test_lost_connection_is_unknown_in_the_audit(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')

        def edit(sql, text, n):
            if sql.startswith(rp.SKIP_TAG):
                from _perf_replay import _Refused
                return _Refused('mysql client exited 1: ERROR 2013 (HY000): Lost connection to server during query')
            return text
        conn, _ = replay('replication', 'mysql-8.4-gtid-skip', edit=edit)
        with self.assertRaisesRegex(ConnectorError, 'outcome is unknown'):
            rp.skip_one(conn, '', plan['identity'], audit=self.audit(), confirmed=True, settle_s=0)
        self.assertEqual([(r['status'], r['outcome']) for r in self.records()], [('unknown', 'unknown')])

    def test_audit_failure_sends_nothing(self):
        plan = self.confirmed('mysql-8.4-gtid-error', '')
        conn, _ = replay('replication', 'mysql-8.4-gtid-skip')
        audit = self.audit()
        with mock.patch.object(audit, 'attempt', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(ValueError, 'nothing was sent'):
                rp.skip_one(conn, '', plan['identity'], audit=audit, confirmed=True, settle_s=0)
        self.assertEqual(sent_scripts(conn), [])

    def test_presend_refusal_removes_guard_from_the_pending_audit(self):
        for failure in ('stop', 'exception', 'exception_without_reviewed_sql', 'redacted_stop'):
            with self.subTest(failure=failure):
                plan = self.confirmed('mysql-8.4-gtid-error', '')
                self.fresh_store()
                audit = self.audit()
                if failure == 'redacted_stop':
                    audit.password = plan['skip']['gtid']
                safe_statements = [dbops.redact(statement, audit.password) for statement in rp._tagged(plan['statements'])]
                conn, _ = replay('replication', 'mysql-8.4-gtid-skip')

                def before_send():
                    (pending,) = self.records()
                    self.assertEqual(pending['status'], 'pending')
                    self.assertEqual(pending['statements'], plan['session_guard'] + safe_statements)
                    if failure.startswith('exception'):
                        raise ValueError('The topology consent changed before sending.')
                    return 'user_stop'

                options = {'audit': audit, 'confirmed': True, 'statements': plan['statements'],
                           'settle_s': 0, 'before_send': before_send}
                if failure == 'exception_without_reviewed_sql':
                    options.pop('statements')
                if failure.startswith('exception'):
                    with self.assertRaisesRegex(ValueError, 'consent changed'):
                        rp.skip_one(conn, '', plan['identity'], **options)
                else:
                    result = rp.skip_one(conn, '', plan['identity'], **options)
                    self.assertEqual(result['status'], 'refused', result)
                    self.assertFalse(result['sent'])
                self.assertEqual(sent_scripts(conn), [])
                (record,) = self.records()
                self.assertEqual((record['id'], record['status'], record['outcome']),
                                 (audit.id, 'refused', 'unsent'))
                self.assertEqual(record['statements'], safe_statements)
                self.assertNotIn(audit.password, json.dumps(record))

    def test_not_passed_when_the_same_transaction_fails_again(self):
        report, _ = status('mysql-8.4-filepos-error')
        plan = channel(report)['skip_plan']
        after = rp._after_view(report, channel(report), plan)
        self.assertFalse(after['passed'])
        self.assertIn('did not pass', rp._skip_message(plan, after))
        self.assertTrue(after['present'])

    def test_expect_validation(self):
        for bad in (None, {}, {'channel': '', 'last_sql_errno': True, 'gtid': 'x'},
                    {'channel': '', 'last_sql_errno': 1062}, {'channel': 3, 'last_sql_errno': 1062, 'gtid': 'x'},
                    {'channel': '', 'last_sql_errno': 1062, 'gtid': 'x', 'position': 'p'}):
            with self.subTest(expect=bad):
                with self.assertRaises(ValueError):
                    rp.check_expect(bad)
        with self.assertRaisesRegex(ValueError, 'for channel'):
            rp.skip_one(NoConn(), 'other', self.confirmed('mysql-8.4-gtid-error', '')['identity'])


# ---- skip until stopped ----------------------------------------------------------------

U = '7256d98a-c8b1-11f1-be59-aa9276ea306a'


def fake_report(errno=0, running='No', gtid=U + ':1', uptime=100, source='src', mode='ON', name='', pos=100, kind=None):
    """A minimal replication-1.0 report for the loop logic."""
    error = {'errno': errno, 'message': ('Error %d on table shop.t' % errno) if errno else None, 'timestamp': None,
             'table': 'shop.t' if errno else None, 'end_log_pos': None}
    relay = {'gtid': gtid, 'anonymous': False, 'events': 2, 'end_log_pos': None, 'complete': True,
             'event_end_positions': [], 'tables': ['shop.t']} if errno and gtid else None
    c = {'name': name, 'kind': kind or 'replication', 'judged': kind != 'group_replication',
         'source': {'host': source, 'port': 3306, 'uuid': None},
         'io': {'running': 'Yes', 'state': None, 'error': {'errno': 0, 'message': None, 'timestamp': None}},
         'sql': {'running': 'Yes' if not errno and running == 'Yes' else running, 'state': None, 'error': error},
         'lag_s': 0, 'position': {'exec_file': 'b.1', 'exec_pos': pos, 'relay_log_file': 'r.1', 'relay_log_pos': pos, 'skip_counter': 0},
         'agat': 'OFF', 'failing_gtid': gtid if errno else None, 'relay': relay, 'status': 'problem' if errno else 'ok',
         'worker': {}}
    return {'schema_version': rp.SCHEMA_VERSION, 'engine': 'mysql', 'server_version': '8.4.11', 'available': True,
            'replica': True, 'uptime_s': uptime, 'global_skip_counter': 0, 'gtid': {'mode': mode}, 'settings': {}, 'channels': [c],
            'notes': [], 'server_identity': {'server_uuid': U}}


def replan(report):
    """A synthetic change to a read: rebuild each channel's skip_plan, as
    read_status builds it for every read (review, send and the loop use that
    plan, never one built again from the projected report). The changed
    fixtures hide no text, so planning the changed report gives the plan the
    raw text would."""
    for c in report.get('channels') or ():
        if 'skip_plan' not in c:
            continue
        if c.get('kind') != 'group_replication' and c['sql']['error'].get('errno') and c['sql'].get('running') != 'Yes':
            c['skip_plan'] = rp.plan_skip(report, c['name'])
        else:
            del c['skip_plan']
    return report


def loop_review(workspace, connection, report, channel_name='', receiver_guard='off', **options):
    """Authorize a synthetic status fixture through the real token registry."""
    plan = rp.plan_skip(report, channel_name)
    details = {'channel': channel_name, 'receiver_guard': receiver_guard, 'codes': [1062], 'max_skips': 2,
               'max_minutes': None, 'poll_s': rp.LOOP_DEFAULT_POLL_S,
               'first_failure': plan['identity'], 'statements': plan['statements'],
               'expect': {'engine': report['engine'],
                          'server_identity': dict(report.get('server_identity') or
                                                  report['settings']['server_identity'])}}
    details.update(options)
    details = ui._replication_review_details(details, loop=True)
    return dict(details, review_token=ui._review_tokens(workspace).issue(
        'replication_skip_loop', ui._review_identity(connection, workspace), details))


class LoopHarness(object):
    """read_status from a scripted list (the last one repeats); skip_one recorded."""

    def __init__(self, reports, skip_status='skipped'):
        self.reports = list(reports)
        self.reads = 0
        self.skips = []
        self.skip_status = skip_status

    def read_status(self, conn):
        report = self.reports[min(self.reads, len(self.reports) - 1)]
        self.reads += 1
        if isinstance(report, Exception):
            raise report
        if hasattr(self, 'clock'):
            report = dict(report, uptime_s=report['uptime_s'] + self.clock.now - 1000.0)
        return report

    def skip_one(self, conn, channel_name, expect, **kwargs):
        self.skips.append((channel_name, expect, kwargs))
        return {'status': self.skip_status, 'message': 'x', 'after': {'passed': True}, 'audit_id': None}

    def run(self, codes=(1062,), max_skips=5, max_duration_s=None, poll_s=1.0, on_event=None, clock=None):
        clock = clock or FakeTime()
        self.clock = clock
        loop = rp.SkipLoop(NoConn(), '', list(codes), max_skips, max_duration_s=max_duration_s, poll_s=poll_s,
                           clock=clock.monotonic, sleep=clock.sleep, on_event=on_event, settle_s=0)
        with mock.patch.object(rp, 'read_status', self.read_status), mock.patch.object(rp, 'skip_one', self.skip_one):
            final = loop.run()
        return final, clock, loop


class TestSkipLoop(unittest.TestCase):

    def setUp(self):
        patch = mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),))
        patch.start()
        self.addCleanup(patch.stop)

    def test_skips_both_then_stops_at_the_cap(self):
        h = LoopHarness([fake_report(1062, gtid=U + ':5', pos=1), fake_report(1062, gtid=U + ':6', pos=2),
                         fake_report(1062, gtid=U + ':7', pos=3)])
        final, clock, _ = h.run(max_skips=2)
        self.assertEqual((final['state'], final['stop_reason'], final['skips_done']), ('stopped', 'max_skips', 2))
        self.assertEqual([s['gtid'] for s in final['skips']], [U + ':5', U + ':6'])
        self.assertFalse(final['needs_attention'])
        self.assertEqual(len(h.skips), 2)
        self.assertTrue(all(k['confirmed'] is True and k['statements'] for _c, _e, k in h.skips))
        self.assertTrue(all(s <= 0.1 or s == 1.0 for s in clock.slept), 'no real sleeps')

    def test_stops_on_an_unselected_error(self):
        h = LoopHarness([fake_report(1062, gtid=U + ':5'), fake_report(1032, gtid=U + ':6')])
        final, _, _ = h.run(codes=[1062])
        self.assertEqual((final['stop_reason'], final['skips_done']), ('unselected_error', 1))
        self.assertTrue(final['needs_attention'])
        self.assertIn('Error 1032', final['error'])

    def test_no_progress(self):
        h = LoopHarness([fake_report(1062, gtid=U + ':5')])
        final, _, _ = h.run()
        self.assertEqual((final['stop_reason'], final['skips_done']), ('no_progress', 1))

    def test_duration(self):
        h = LoopHarness([fake_report(0, running='Yes')])
        final, clock, _ = h.run(max_duration_s=10, poll_s=2)
        self.assertEqual(final['stop_reason'], 'duration')
        self.assertGreaterEqual(clock.now - 1000.0, 10)
        self.assertEqual(h.skips, [])

    def test_stop_takes_effect_before_the_next_skip(self):
        h = LoopHarness([fake_report(1062, gtid=U + ':5', pos=1), fake_report(1062, gtid=U + ':6', pos=2)])
        holder = {}

        def on_event(event):
            if event.get('event') == 'skip':
                holder['loop'].stop()
        clock = FakeTime()
        loop = rp.SkipLoop(NoConn(), '', [1062], 5, clock=clock.monotonic, sleep=clock.sleep, on_event=on_event,
                           settle_s=0)
        holder['loop'] = loop
        with mock.patch.object(rp, 'read_status', h.read_status), mock.patch.object(rp, 'skip_one', h.skip_one):
            final = loop.run()
        self.assertEqual((final['stop_reason'], final['skips_done']), ('user_stop', 1))
        self.assertFalse(final['needs_attention'])

    def test_stop_wakes_a_waiting_loop(self):
        """Without an injected sleep the loop waits on its stop event, so Stop
        ends a long wait at once (the 60 s backoff never blocks a Stop)."""
        h = LoopHarness([fake_report(0, running='Yes')])
        loop = rp.SkipLoop(NoConn(), '', [1062], 5, poll_s=60, settle_s=0)
        with mock.patch.object(rp, 'read_status', h.read_status), mock.patch.object(rp, 'skip_one', h.skip_one):
            loop.start()
            for _ in range(200):
                if h.reads:
                    break
                import time
                time.sleep(0.005)
            loop.stop()
            loop.join(5)
        self.assertEqual(loop.status()['stop_reason'], 'user_stop')

    def test_server_restart_source_mode_channel_changes(self):
        cases = (
            ('server_restarted', [fake_report(0, running='Yes', uptime=100), fake_report(0, running='Yes', uptime=5)]),
            ('config_changed', [fake_report(0, running='Yes'), fake_report(0, running='Yes', source='other')]),
            ('config_changed', [fake_report(0, running='Yes'), fake_report(0, running='Yes', mode='ON_PERMISSIVE')]),
            ('config_changed', [fake_report(0, running='Yes', kind='group_replication')]),
            ('channel_gone', [fake_report(0, running='Yes', name='other')]),
            ('applier_stopped', [fake_report(0, running='No')]),
            ('connection_lost', [ConnectorError('ERROR 2013 (HY000): Lost connection')]),
        )
        for reason_key, reports in cases:
            with self.subTest(reason=reason_key):
                h = LoopHarness(reports)
                final, _, _ = h.run()
                self.assertEqual(final['stop_reason'], reason_key)
                self.assertEqual(h.skips, [])
                self.assertTrue(final['needs_attention'])

    def test_refused_or_denied_skip_stops(self):
        for skip_status, reason_key in (('refused', 'refused'), ('denied', 'denied'), ('failed', 'failed'),
                                        ('refused_by_server', 'refused')):
            with self.subTest(status=skip_status):
                h = LoopHarness([fake_report(1062, gtid=U + ':5')], skip_status=skip_status)
                final, _, _ = h.run()
                self.assertEqual((final['stop_reason'], final['skips_done']), (reason_key, 0))

    def test_backoff_doubles_while_skips_keep_coming(self):
        reports = [fake_report(1062, gtid=U + ':%d' % i, pos=i) for i in range(1, 9)]
        h = LoopHarness(reports)
        final, clock, _ = h.run(max_skips=8, poll_s=5)
        self.assertEqual(final['skips_done'], 8)
        self.assertEqual(clock.slept, [5, 10, 20, 40, 60, 60, 60])

    def test_running_applier_resets_the_backoff(self):
        reports = [fake_report(1062, gtid=U + ':1', pos=1), fake_report(0, running='Yes'),
                   fake_report(1062, gtid=U + ':2', pos=2), fake_report(1032, gtid=U + ':3', pos=3)]
        h = LoopHarness(reports)
        final, clock, _ = h.run(poll_s=3)
        self.assertEqual(clock.slept, [3, 3, 3])
        self.assertEqual(final['stop_reason'], 'unselected_error')

    def test_validation(self):
        for kwargs in ({'codes': []}, {'codes': None}, {'codes': [0]}, {'codes': [True]}, {'max_skips': 0},
                       {'max_skips': None}, {'max_skips': rp.LOOP_MAX_SKIPS + 1}, {'poll_s': 0.5},
                       {'max_duration_s': 0}):
            with self.subTest(kwargs=kwargs):
                args = dict({'codes': [1062], 'max_skips': 2}, **kwargs)
                with self.assertRaises(ValueError):
                    rp.SkipLoop(NoConn(), '', args.pop('codes'), args.pop('max_skips'), **args)
        with self.assertRaisesRegex(ValueError, 'None are preselected'):
            rp.check_codes([])

    def test_status_message(self):
        h = LoopHarness([fake_report(1062, gtid=U + ':5', pos=1), fake_report(1032, gtid=U + ':6', pos=2)])
        final, _, loop = h.run()
        self.assertEqual(final['schema_version'], rp.LOOP_SCHEMA_VERSION)
        self.assertIn('Skipped 1 on channel', final['message'])
        self.assertEqual(final['skips'][0]['table'], 'shop.t')
        self.assertIsNone(final['remaining_s'])
        self.assertEqual(final['drift_warning'], rp.DRIFT_WARNING)


class TestSkipLoopReplays(ReplicationCase):
    """The live loop runs: two conflicts with 1062 selected and a cap of 2,
    then a 1032 conflict with only 1062 selected."""

    def run_loop(self, name, codes, max_skips):
        data = fixture('replication', name)
        conn = StrictReplay(data['calls'])
        self.assertEqual(data['args']['codes'], codes)
        clock = FakeTime()
        self.fresh_store()
        trails = []

        def factory():
            trail = self.audit(rp.OPERATION_LOOP)
            trails.append(trail)
            return trail
        loop = rp.SkipLoop(conn, '', codes, max_skips, clock=clock.monotonic, sleep=clock.sleep, settle_s=1.0,
                           poll_s=1, audit_factory=factory)
        return loop.run(), conn

    def test_loop_skips_both_and_stops_at_the_cap(self):
        for name, pattern in (('mysql-8.4-loop-max', r'^7256d98a-c8b1-11f1-be59-aa9276ea306a:\d+$'),
                              ('mariadb-11.4-loop-max', r'^0-11-\d+$')):
            with self.subTest(fixture=name):
                final, conn = self.run_loop(name, [1062], 2)
                self.assertEqual((final['stop_reason'], final['skips_done']), ('max_skips', 2))
                gtids = [s['gtid'] for s in final['skips']]
                for gtid in gtids:
                    self.assertRegex(gtid, pattern)
                self.assertNotEqual(gtids[0], gtids[1])
                self.assertTrue(all(s['passed'] for s in final['skips']))
                self.assertEqual(len(sent_scripts(conn)), 2)
                records = self.records()
                self.assertEqual([(r['operation'], r['status']) for r in records],
                                 [(rp.OPERATION_LOOP, 'ok'), (rp.OPERATION_LOOP, 'ok')])

    def test_loop_stops_on_an_unselected_error(self):
        for name in ('mysql-8.4-loop-unselected', 'mariadb-11.4-loop-unselected'):
            with self.subTest(fixture=name):
                final, conn = self.run_loop(name, [1062], 5)
                self.assertEqual((final['stop_reason'], final['skips_done']), ('unselected_error', 0))
                self.assertIn('1032', final['error'])
                self.assertEqual(sent_scripts(conn), [])


class TestWorkerStoppedBehindAFailure(unittest.TestCase):
    """Recorded live (MySQL 8.4.11, 4 workers, replica_preserve_commit_order
    ON): worker 1 failed with 1062 on :15, worker 2 then stopped with 3030 on
    :16 (rolled back, not committed), and SHOW REPLICA STATUS reported the 3030
    and :16. The plan must skip :15, never the transaction that stopped."""

    U3 = 'e5572236-c8c2-11f1-b861-9a23772a56c6'

    def test_plan_skips_the_earlier_failure(self):
        report, conn = status('mysql-8.4-mta-3030-error')
        c = channel(report)
        self.assertEqual(c['sql']['error']['errno'], rp.WORKER_STOPPED_BY_EARLIER)
        self.assertIn("'%s:16'" % self.U3, c['sql']['error']['message'])
        self.assertEqual((c['worker']['error']['errno'], c['worker']['failing_worker_id']), (1062, 1))
        self.assertEqual(c['failing_gtid'], self.U3 + ':15')
        self.assertEqual((c['sql']['error']['table'], c['sql']['error']['end_log_pos']), ('shop.t', 2793))
        plan = c['skip_plan']
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'empty_gtid_transaction')
        self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s:15'" % self.U3)
        self.assertNotIn(':16', ' '.join(plan['statements']))
        self.assertEqual(plan['identity']['last_sql_errno'], 3030, 'the re-read compares the status as it is')
        self.assertEqual(plan['identity']['gtid'], self.U3 + ':15')
        self.assertEqual(plan['error']['errno'], 1062)
        self.assertEqual(c['failure']['worker_id'], 1)
        self.assertEqual(c['failure']['status_message'], c['sql']['error']['message'])
        self.assertIn('Duplicate entry', plan['error']['message'])
        self.assertTrue(any('3030' in n for n in plan['notes']))

    def test_3030_keeps_its_note_and_worker_identity_without_summary_note(self):
        report, _ = status('mysql-8.4-mta-3030-error')
        c = channel(report)
        plan = c['skip_plan']
        self.assertTrue(any('The status reports error 3030:' in note for note in plan['notes']))
        self.assertFalse(any("The status shows the coordinator's summary" in note for note in plan['notes']))
        self.assertEqual(plan['identity']['worker_error'], {
            'errno': plan['error']['errno'], 'message_token': rp.error_token(plan['error']['message']),
            'timestamp': c['worker']['error']['timestamp'], 'table': plan['error']['table']})
        self.assertEqual(plan['error']['timestamp'], rp._error_time(c['worker']['error']['timestamp']))

    def test_multiple_real_failures_follow_source_log_order_before_timestamp(self):
        for log_kind, later_file, later_pos in (('source', 'binlog.000003', 10000),
                                                ('master', 'binlog.000003', 10000),
                                                ('source', 'binlog.000004', 100)):
            with self.subTest(log_kind=log_kind, later_file=later_file, later_pos=later_pos):
                def edit(sql, text, n):
                    if 'replication_applier_status_by_worker' not in sql:
                        return text
                    rows = [line.split('\t') for line in text.splitlines()]
                    first = next(row for row in rows if row[1] == '1')
                    later = next(row for row in rows if row[1] == '3')
                    # Worker 3 fails first in wall-clock time, but its :17 is
                    # after worker 1's :15 in the source binary log.
                    later[:] = first[:]
                    later[1] = '3'
                    later[3] = first[3].replace('Worker 1', 'Worker 3').replace(self.U3 + ':15', self.U3 + ':17')
                    later[3] = later[3].replace('binlog.000003', later_file).replace('2793', str(later_pos))
                    later[4] = '2026-10-15 18:12:29.263426'
                    later[5] = self.U3 + ':17'
                    for row in rows:
                        row[3] = row[3].replace('at source log', 'at %s log' % log_kind)
                    return '\n'.join('\t'.join(row) for row in rows) + '\n'

                report, _ = status('mysql-8.4-mta-3030-error', edit=edit)
                c = channel(report)
                plan = c['skip_plan']
                self.assertEqual([row['worker_id'] for row in c['worker']['failed']], [1, 3, 2])
                self.assertEqual(c['worker']['failing_worker_id'], 1)
                self.assertEqual(c['failure']['worker_id'], 1)
                self.assertEqual(c['failure']['end_log_pos'], 2793)
                self.assertEqual(c['failing_gtid'], self.U3 + ':15')
                self.assertTrue(plan['available'], plan['message'])
                self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s:15'" % self.U3)
                self.assertEqual(plan['identity']['gtid'], self.U3 + ':15')
                self.assertEqual(plan['identity']['worker_error']['message_token'],
                                 c['worker']['error']['message_token'])
                self.assertIn("Workers 1 and 3 failed; myflames skips the one earliest in the source's binary log "
                              "(worker 1, %s:15). The other fails again after the restart and needs its own review."
                              % self.U3, plan['notes'])

    def test_workers_without_source_positions_fall_back_to_timestamp(self):
        def edit(sql, text, n):
            if 'replication_applier_status_by_worker' not in sql:
                return text
            rows = [line.split('\t') for line in text.splitlines()]
            first = next(row for row in rows if row[1] == '1')
            later = next(row for row in rows if row[1] == '3')
            later[:] = first[:]
            later[1] = '3'
            later[3] = first[3].replace('Worker 1', 'Worker 3').replace(self.U3 + ':15', self.U3 + ':17')
            later[4] = '2026-10-15 18:12:29.263426'
            later[5] = self.U3 + ':17'
            for row in (first, later):
                row[3] = re.sub(r' at source log [^,]+, end_log_pos \d+;', ';', row[3], count=1)
            return '\n'.join('\t'.join(row) for row in rows) + '\n'

        report, _ = status('mysql-8.4-mta-3030-error', edit=edit)
        c = channel(report)
        self.assertEqual([row['worker_id'] for row in c['worker']['failed']], [3, 1, 2])
        self.assertEqual(c['worker']['failing_worker_id'], 3)
        self.assertEqual(c['failing_gtid'], self.U3 + ':17')

    def test_worker_failures_order_binlogs_past_six_digits(self):
        def edit(sql, text, n):
            if 'replication_applier_status_by_worker' not in sql:
                return text
            rows = [line.split('\t') for line in text.splitlines()]
            first = next(row for row in rows if row[1] == '1')
            later = next(row for row in rows if row[1] == '3')
            later[:] = first[:]
            later[1] = '3'
            later[3] = first[3].replace('Worker 1', 'Worker 3').replace(self.U3 + ':15', self.U3 + ':17')
            later[3] = later[3].replace('binlog.000003', 'binlog.1000000').replace('2793', '100')
            later[4] = '2026-10-15 18:12:29.263426'
            later[5] = self.U3 + ':17'
            first[3] = first[3].replace('binlog.000003', 'binlog.999999')
            return '\n'.join('\t'.join(row) for row in rows) + '\n'
        report, _ = status('mysql-8.4-mta-3030-error', edit=edit)
        current = channel(report)
        self.assertEqual([row['worker_id'] for row in current['worker']['failed']], [1, 3, 2])
        self.assertEqual(current['failure']['worker_id'], 1)
        self.assertEqual(current['failing_gtid'], self.U3 + ':15')
        self.assertEqual(current['skip_plan']['statements'][0], "SET GTID_NEXT = '%s:15'" % self.U3)

    def test_no_plan_when_only_the_stopped_worker_is_visible(self):
        def edit(sql, text, n):
            # Worker 1's row as if it had no error: only the 3030 remains.
            if 'replication_applier_status_by_worker' in sql:
                return '\n'.join(line for line in text.split('\n') if '\t1062\t' not in line)
            return text
        report, conn = status('mysql-8.4-mta-3030-error', edit=edit)
        c = channel(report)
        self.assertIsNone(rp.effective_error(c))
        self.assertEqual(c['failure']['errno'], 3030)
        self.assertEqual(c['failure']['message'], c['sql']['error']['message'])
        self.assertIsNone(c['failure']['worker_id'])
        self.assertIsNone(c['failure']['status_message'])
        self.assertIsNone(c['failing_gtid'])
        self.assertFalse(c['skip_plan']['available'])
        self.assertIn('cannot tell which transaction to skip', c['skip_plan']['message'])
        self.assertEqual(c['skip_plan']['statements'], [])

    def test_loop_skips_the_selected_error_behind_a_3030(self):
        patch = mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),))
        patch.start()
        self.addCleanup(patch.stop)
        report, conn = status('mysql-8.4-mta-3030-error')
        healthy, unused = status('mysql-8.4-healthy')
        h = LoopHarness([report, healthy])
        final, unused_clock, unused_loop = h.run(codes=(1062,), max_skips=1)
        self.assertEqual((final['stop_reason'], final['skips_done']), ('max_skips', 1))
        self.assertEqual(final['skips'][0]['errno'], 1062)
        self.assertEqual(final['skips'][0]['gtid'], self.U3 + ':15')
        self.assertEqual(h.skips[0][1]['gtid'], self.U3 + ':15')
        h = LoopHarness([report])
        final, unused_clock, unused_loop = h.run(codes=(3030,), max_skips=1)
        self.assertEqual(final['stop_reason'], 'unselected_error', 'the error that failed is 1062, not 3030')
        self.assertEqual(h.skips, [])


class CapturedPacketReplay(ReplayConn):
    """Replay the December captures through the existing synthetic adapter.

    These captures include the target-evidence prefix in each SQL packet and
    response. Unwrap both together before ReplayConn supplies its explicitly
    synthetic identity. The status, workers and relay rows stay as captured;
    neither the recording nor its stored report is changed.
    """

    def __init__(self, calls, *args, **kwargs):
        from _reviewed_replay import evidence_body
        unwrapped = []
        for original in calls:
            call = list(original)
            body, marker = evidence_body(call[0])
            if marker and call[1] is not None:
                if call[1].startswith('<?xml'):
                    results = re.findall(r'<resultset\b[^>]*(?:/>|>.*?</resultset>)', call[1], re.S)
                    assert len(results) >= 4 and marker in results[2], 'missing captured XML evidence'
                    call[1] = '\n'.join(results[3:])
                else:
                    _prefix, separator, response = call[1].partition(marker + '\n')
                    assert separator, 'missing captured batch evidence'
                    call[1] = response
            call[0] = body
            unwrapped.append(call)
        super(CapturedPacketReplay, self).__init__(unwrapped, *args, **kwargs)


class TestRecordedPartitionFailure(unittest.TestCase):
    """Live four-worker replicas stopped by a failed DROP PARTITION query."""

    def check_recording(self, name, end_log_pos, timestamp):
        # status() still uses the common fixture supplements, including the
        # optional reads absent from these captures. Only transport framing
        # differs from the older mysql-5.7-error recording.
        with mock.patch(__name__ + '.ReplayConn', CapturedPacketReplay):
            report, _conn = status(name)
        c = channel(report)
        reason = 'Error in list of partitions to DROP'
        expected = {
            'errno': 1507, 'message': c['worker']['error']['message'],
            'timestamp': timestamp, 'worker_id': 1, 'reason': reason,
            'database': None,
            'statement': 'ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION p20261127',
            'statement_cut': False, 'table': None, 'end_log_pos': end_log_pos,
            'status_message': c['sql']['error']['message'], 'redacted': False}
        self.assertEqual(c['failure'], expected)
        self.assertTrue(expected['status_message'].startswith(
            'Coordinator stopped because there were error(s) in the worker(s)'))
        self.assertIn("; Error '" + reason + "' on query.", expected['message'])
        plan = c['skip_plan']
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'empty_gtid_transaction')
        self.assertEqual(plan['error'], {key: value for key, value in expected.items() if key != 'status_message'})
        self.assertEqual(plan['identity']['worker_error'], {
            'errno': expected['errno'], 'message_token': rp.error_token(expected['message']),
            'timestamp': c['worker']['error']['timestamp'], 'table': expected['table']})
        self.assertEqual(rp.check_expect(plan['identity']), plan['identity'])
        self.assertTrue(any('worker 1' in why.lower() and reason in why for why in c['status_why']),
                        c['status_why'])

    def test_mysql_84_partition_error_recording(self):
        self.check_recording('mysql-8.4-mta-partition-error', 2071, '2026-12-06 15:18:29')

    def test_mysql_57_partition_error_recording(self):
        self.check_recording('mysql-5.7-mta-partition-error', 1792, '2026-12-06 15:18:29')


class TestWorkerFailureDetails(unittest.TestCase):
    GTID = '2eb40aff-d363-11ee-abc9-001e1e8f6574:148098871299'
    PREFIX = ("Worker 1 failed executing transaction '%s' at master log mysql-bin.090021, "
              "end_log_pos 163086271" % GTID)
    STATEMENT = 'ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION p20261127'
    MESSAGE = (PREFIX + "; Error 'Error in list of partitions to DROP' on query. "
               "Default database: 'nextbilling'. Query: '" + STATEMENT + "'")
    SUMMARY = ("Coordinator stopped because there were error(s) in the worker(s). "
               "The most recent failure being: " + PREFIX + ". See error log and/or "
               "performance_schema.replication_applier_status_by_worker table for more details "
               "about this failure or others, if any.")

    @classmethod
    def owner_edit(cls, sql, text, n):
        # Keep the GTID the same in status, worker and relay evidence.
        if text is None:
            return text
        text = text.replace(U + ':15', cls.GTID)
        if '<resultset' in text and 'STATUS' in sql:
            for key, value in (('Last_SQL_Errno', '1507'), ('Last_SQL_Error', cls.SUMMARY)):
                text = re.sub(r'(<field name="%s">).*?(</field>)' % key,
                              lambda match: match.group(1) + value + match.group(2), text)
        if 'replication_applier_status_by_worker' in sql:
            rows = []
            for line in text.splitlines():
                row = line.split('\t')
                if len(row) > 4 and row[1] == '1':
                    row[2:5] = ['1507', cls.MESSAGE, '2026-12-06 11:53:25']
                rows.append('\t'.join(row))
            text = '\n'.join(rows) + '\n'
        return text

    def test_error_parts_owner_query(self):
        self.assertEqual(rp.error_parts(self.MESSAGE), {
            'reason': 'Error in list of partitions to DROP', 'database': 'nextbilling',
            'statement': self.STATEMENT, 'statement_cut': False, 'table': None,
            'end_log_pos': 163086271})

    def test_error_parts_recorded_row_event(self):
        report, _ = status('mysql-8.4-on-permissive-error')
        message = channel(report)['worker']['error']['message']
        self.assertEqual(rp.error_parts(message), {
            'reason': "Duplicate entry '31' for key 't.PRIMARY'", 'database': None,
            'statement': None, 'statement_cut': False, 'table': 'shop.t', 'end_log_pos': 2832})

    def test_error_parts_row_event_without_condition_omits_event_location(self):
        for log_kind in ('source', 'master'):
            with self.subTest(log_kind=log_kind):
                message = ("Could not execute Write_rows event on table shop.t; handler error HA_ERR_FOUND_DUPP_KEY; "
                           "the event's %s log binlog.000003, end_log_pos 2832" % log_kind)
                self.assertEqual(rp.error_parts(message), {
                    'reason': 'handler error HA_ERR_FOUND_DUPP_KEY', 'database': None,
                    'statement': None, 'statement_cut': False, 'table': 'shop.t', 'end_log_pos': 2832})

    def test_error_parts_quoted_statement_and_empty_database(self):
        statement = "INSERT INTO t VALUES ('it''s broken', 'Query: quoted')"
        message = "Error 'Duplicate entry '31' for key 't.PRIMARY'' on query. Default database: ''. Query: '%s'" % statement
        self.assertEqual(rp.error_parts(message), {
            'reason': "Duplicate entry '31' for key 't.PRIMARY'", 'database': None,
            'statement': statement, 'statement_cut': False, 'table': None, 'end_log_pos': None})

    def test_error_parts_cut_statement_and_utf8_byte_limit(self):
        cut = self.MESSAGE[:-1]
        self.assertEqual(rp.error_parts(cut)['statement'], self.STATEMENT)
        self.assertTrue(rp.error_parts(cut)['statement_cut'])
        prefix = "Error 'failure' on query. Default database: 'db'. Query: '"
        for size, expected in ((1019, False), (1020, True), (1021, True), (1022, True), (1023, True), (1024, True)):
            with self.subTest(bytes=size):
                statement = 'x' * (size - len(prefix) - 1)
                message = prefix + statement + "'"
                self.assertEqual(len(message.encode('utf-8')), size)
                self.assertEqual(rp.error_parts(message)['statement'], statement)
                self.assertIs(rp.error_parts(message)['statement_cut'], expected)
        message = prefix + ('\u00e9' * 500) + "'"
        self.assertLess(len(message), 1023)
        self.assertGreaterEqual(len(message.encode('utf-8')), 1023)
        self.assertTrue(rp.error_parts(message)['statement_cut'])

    def test_plain_error_cut_warning_includes_well_formed_utf8_prefix(self):
        self.assertFalse(rp.error_parts('x' * 1019)['statement_cut'])
        for message in ('x' * 1020, 'x' * 1021, 'x' * 1022,
                        '\u00e9' * 510, '\u20ac' * 340, '\U0001f600' * 255,
                        'x' * 1019 + '\ufffd'):
            with self.subTest(bytes=len(message.encode('utf-8'))):
                self.assertTrue(rp.error_parts(message)['statement_cut'])
                self.assertEqual(rp.error_parts(message)['reason'], message)

    def test_error_parts_group_replication_prefix(self):
        message = "Worker 3 failed executing transaction '%s'; Error 'bad query' on query. Default database: 'shop'. Query: 'ALTER TABLE t DROP COLUMN c'" % self.GTID
        self.assertEqual(rp.error_parts(message), {
            'reason': 'bad query', 'database': 'shop', 'statement': 'ALTER TABLE t DROP COLUMN c',
            'statement_cut': False, 'table': None, 'end_log_pos': None})

    def test_error_parts_plain_empty_and_summary(self):
        self.assertEqual(rp.error_parts('An applier error'), {
            'reason': 'An applier error', 'database': None, 'statement': None,
            'statement_cut': False, 'table': None, 'end_log_pos': None})
        for message in ('', None, self.SUMMARY):
            with self.subTest(message=message):
                self.assertIsNone(rp.error_parts(message)['reason'])

    def test_summary_uses_matching_workers_own_error(self):
        report, _ = status('mysql-8.4-on-permissive-error')
        c = channel(report)
        failure = c['failure']
        self.assertEqual(failure, {
            'errno': 1062, 'message': c['worker']['error']['message'],
            'timestamp': '2026-10-15 16:12:04', 'worker_id': 1,
            'reason': "Duplicate entry '31' for key 't.PRIMARY'", 'database': None,
            'statement': None, 'statement_cut': False, 'table': 'shop.t', 'end_log_pos': 2832,
            'status_message': c['sql']['error']['message'], 'redacted': False})
        self.assertEqual(c['worker']['failed'], [dict(c['worker']['error'], worker_id=1, applying_transaction=U + ':15')])
        self.assertEqual(c['failing_gtid'], U + ':15')
        self.assertIn("stopped with error 1062 (worker 1): Duplicate entry '31' for key 't.PRIMARY'",
                      c['status_why'][0])
        plan = c['skip_plan']
        for key in failure:
            if key != 'status_message':
                self.assertEqual(plan['error'][key], failure[key], key)
        self.assertEqual(plan['identity']['worker_error'], {
            'errno': failure['errno'], 'message_token': rp.error_token(failure['message']),
            'timestamp': c['worker']['error']['timestamp'], 'table': failure['table']})
        self.assertEqual(c['worker']['error']['timestamp'], '2026-10-15 16:12:04.671133')
        self.assertEqual(rp.check_expect(plan['identity']), plan['identity'])
        self.assertIn("The status shows the coordinator's summary; the error above is worker 1's own, "
                      "from performance_schema.replication_applier_status_by_worker.", plan['notes'])
        incomplete = dict(plan['identity'])
        del incomplete['worker_error']
        _verified, refusal = rp.verify_identity(c, plan, rp.check_expect(incomplete))
        self.assertIn('worker error', refusal)

    def test_owner_drop_partition_failure_and_text(self):
        report, _ = status('mysql-8.4-on-permissive-error', edit=self.owner_edit)
        c = channel(report)
        self.assertEqual(c['failure'], dict(rp.error_parts(self.MESSAGE), errno=1507,
            message=self.MESSAGE, timestamp='2026-12-06 11:53:25', worker_id=1,
            status_message=self.SUMMARY, redacted=False))
        self.assertEqual(c['failing_gtid'], self.GTID)
        self.assertEqual(c['skip_plan']['error']['statement'], self.STATEMENT)
        text = rp.format_text(report)
        self.assertIn('Worker 1', text)
        self.assertIn('Reason: Error in list of partitions to DROP', text)
        self.assertIn('Statement: ' + self.STATEMENT, text)
        def cut_edit(sql, text, n):
            text = self.owner_edit(sql, text, n)
            return text.replace(self.MESSAGE, self.MESSAGE[:-1]) \
                if 'replication_applier_status_by_worker' in sql else text
        cut_report, _ = status('mysql-8.4-on-permissive-error', edit=cut_edit)
        self.assertIn('Statement: ' + self.STATEMENT + ' (The server may have cut the end of this text.)', rp.format_text(cut_report))

    def test_mismatched_worker_does_not_replace_summary(self):
        changes = (("'%s:15'" % U, "'%s:16'" % U), ('\t1062\t', '\t1032\t'),
                   ('Worker 1 failed', 'Worker 2 failed'), ('binlog.000003', 'binlog.000004'),
                   ('end_log_pos 2832', 'end_log_pos 2833'), ('\t1\t1062', '\t2\t1062'))
        for old, new in changes:
            with self.subTest(change=(old, new)):
                def edit(sql, text, n):
                    return text.replace(old, new) if 'replication_applier_status_by_worker' in sql else text
                report, _ = status('mysql-8.4-on-permissive-error', edit=edit)
                c = channel(report)
                self.assertEqual(rp.effective_error(c), c['sql']['error'])
                self.assertEqual(c['failure']['message'], c['sql']['error']['message'])
                self.assertIsNone(c['failure']['worker_id'])
                self.assertIsNone(c['failure']['status_message'])
                self.assertIsNone(c['failure']['reason'])
                self.assertNotIn('worker_error', c['skip_plan']['identity'])

    def test_changed_worker_message_invalidates_identity(self):
        original, _ = status('mysql-8.4-on-permissive-error')
        def edit(sql, text, n):
            return text.replace("Duplicate entry '31'", "Duplicate entry '32'") \
                if 'replication_applier_status_by_worker' in sql else text
        changed, _ = status('mysql-8.4-on-permissive-error', edit=edit)
        c = channel(changed)
        self.assertEqual(c['sql']['error'], channel(original)['sql']['error'])
        _verified, refusal = rp.verify_identity(c, c['skip_plan'], channel(original)['skip_plan']['identity'])
        self.assertIn('worker error message', refusal)

    def test_single_thread_mysql_and_mariadb_use_status_error(self):
        for name, channel_name, reason, table in (
                ('mysql-5.7-error', '', "Duplicate entry '7' for key 'PRIMARY'", 'review.repl_probe'),
                ('mariadb-11.4-error', 'src1', "Duplicate entry '20' for key 'PRIMARY'", 'shop.t')):
            with self.subTest(fixture=name):
                report, _ = status(name)
                c = channel(report, channel_name)
                failure = c['failure']
                self.assertEqual(failure['message'], c['sql']['error']['message'])
                self.assertEqual(failure['timestamp'], rp._error_time(c['sql']['error']['timestamp']))
                self.assertEqual(failure['reason'], reason)
                self.assertEqual(failure['table'], table)
                self.assertIsNone(failure['worker_id'])
                self.assertIsNone(failure['status_message'])

    def test_healthy_channels_have_no_failure(self):
        for name in ('mysql-8.4-healthy', 'mariadb-11.4-healthy'):
            report, _ = status(name)
            self.assertTrue(report['channels'])
            for c in report['channels']:
                self.assertIn('failure', c)
                self.assertIsNone(c['failure'])

    def test_loop_unselected_error_uses_worker_message(self):
        report, _ = status('mysql-8.4-on-permissive-error')
        harness = LoopHarness([report])
        with mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),)):
            final, _clock, _loop = harness.run(codes=(1032,), max_skips=1)
        self.assertEqual(final['stop_reason'], 'unselected_error')
        self.assertIn(channel(report)['worker']['error']['message'], final['error'])
        self.assertEqual(harness.skips, [])


class TestServerWrittenTransactionFields(ReplicationCase):
    """Failing GTID, source position and table come only from server-written fields."""

    SRC84 = '7256d98a-c8b1-11f1-be59-aa9276ea306a'
    SUMMARY84 = (
        "Coordinator stopped because there were error(s) in the worker(s). The most recent failure being: "
        "Worker 1 failed executing transaction '%s:13' at source log binlog.000003, end_log_pos 2256. See error log "
        "and/or performance_schema.replication_applier_status_by_worker table for more details about this failure "
        "or others, if any." % SRC84
    )
    WORKER84 = (
        "Worker 1 failed executing transaction '%s:13' at source log binlog.000003, end_log_pos 2256; Could not execute "
        "Write_rows event on table shop.t; Duplicate entry '20' for key 't.PRIMARY', Error_code: 1062; handler error "
        "HA_ERR_FOUND_DUPP_KEY; the event's source log binlog.000003, end_log_pos 2256" % SRC84
    )

    @classmethod
    def sts84_edit(cls, text, errno='1146', applying=None, relay_gtid=None, executed=None):
        def edit(sql, out, n):
            if not out or not isinstance(out, str):
                return out
            if 'REPLICA STATUS' in sql and '<resultset' in out:
                out = out.replace(cls.SUMMARY84, text.replace('&', '&amp;').replace('<', '&lt;'))
                out = out.replace('<field name="Last_SQL_Errno">1062</field>', '<field name="Last_SQL_Errno">%s</field>' % errno)
                out = out.replace('<field name="Last_Errno">1062</field>', '<field name="Last_Errno">%s</field>' % errno)
                if executed is not None:
                    out = out.replace('%s:1-12,' % cls.SRC84, '%s:%s,' % (cls.SRC84, executed))
            elif 'replication_applier_status_by_worker' in sql:
                first = out.split('\n')[0].replace(cls.WORKER84, text).replace('\t1\t1062\t', '\t0\t%s\t' % errno, 1)
                if applying is not None:
                    first = first.replace('\t%s:13\t2026-10-15 16:11:00.529635' % cls.SRC84,
                                          '\t%s\t2026-10-15 16:11:00.529635' % applying)
                out = first + '\n'
            elif 'SHOW GLOBAL VARIABLES' in sql:
                out = out.replace('replica_parallel_workers\t4', 'replica_parallel_workers\t0').replace(
                    'slave_parallel_workers\t4', 'slave_parallel_workers\t0')
            elif relay_gtid is not None and 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql:
                out = out.replace("GTID_NEXT= '%s:13'" % cls.SRC84, "GTID_NEXT= '%s'" % relay_gtid)
            return out
        return edit

    def test_failing_transaction_states_and_sources(self):
        prefix = "Worker 1 failed executing transaction '%s' at source log binlog.000003, end_log_pos 2256"
        w_gtid = prefix % (self.SRC84 + ':13') + '; Error'
        summary_gtid = rp._COORDINATOR_SUMMARY + (prefix % (self.SRC84 + ':13')) + '. See error log'
        c_worker = {
            'sql': {'error': {'errno': 1062, 'message': summary_gtid}},
            'worker': {'failed': [{'worker_id': 1, 'errno': 1062, 'message': w_gtid,
                                   'applying_transaction': self.SRC84 + ':13'}]},
        }
        self.assertEqual(rp.failing_transaction(c_worker),
                         {'gtid': self.SRC84 + ':13', 'state': 'gtid', 'from': 'worker'})

        w_anon = prefix % 'ANONYMOUS' + '; Error'
        summary_anon = rp._COORDINATOR_SUMMARY + (prefix % 'ANONYMOUS') + '. See error log'
        c_anon = {
            'sql': {'error': {'errno': 1062, 'message': summary_anon}},
            'worker': {'failed': [{'worker_id': 1, 'errno': 1062, 'message': w_anon,
                                   'applying_transaction': 'anonymous'}]},
        }
        self.assertEqual(rp.failing_transaction(c_anon), {'gtid': None, 'state': 'anonymous', 'from': 'worker'})
        self.assertIsNone(rp.failing_gtid(c_anon))

        c_conflict = {
            'sql': {'error': {'errno': 1062, 'message': summary_gtid}},
            'worker': {'failed': [{'worker_id': 1, 'errno': 1062, 'message': w_gtid,
                                   'applying_transaction': self.SRC84 + ':14'}]},
        }
        self.assertEqual(rp.failing_transaction(c_conflict), {'gtid': None, 'state': 'conflict', 'from': 'worker'})
        self.assertIsNone(rp.failing_gtid(c_conflict))

        c_3030_hidden = {
            'sql': {'error': {'errno': 3030, 'message': summary_gtid}},
            'worker': {'failed': [{'worker_id': 2, 'errno': 3030, 'message': w_gtid,
                                   'applying_transaction': self.SRC84 + ':13'}]},
            'relay': {'gtid': self.SRC84 + ':13'},
        }
        self.assertEqual(rp.failing_transaction(c_3030_hidden), {'gtid': None, 'state': 'unknown', 'from': None})
        self.assertEqual(rp._channel_transaction(c_3030_hidden)[0], None)

        c_3030_unknown_worker = {
            'sql': {'error': {'errno': 3030, 'message': summary_gtid}},
            'worker': {'failed': [{'worker_id': 1, 'errno': 1062, 'message': 'plain error without prefix',
                                   'applying_transaction': None}]},
            'relay': {'gtid': self.SRC84 + ':13'},
        }
        self.assertEqual(rp.failing_transaction(c_3030_unknown_worker),
                         {'gtid': None, 'state': 'unknown', 'from': 'worker'})
        self.assertEqual(rp._channel_transaction(c_3030_unknown_worker)[0], None)

    def test_single_threaded_84_ignores_injected_gtid_in_statement_and_row_values(self):
        true_gtid = self.SRC84 + ':13'
        evil_gtid = self.SRC84 + ':999'
        cases = (
            ('honest query', '1146',
             "Error 'Table 'ignored_db.t1' doesn't exist' on query. Default database: 'shop'. "
             "Query: 'CREATE TABLE shop.t2 LIKE ignored_db.t1'"),
            ('crafted comment', '1146',
             "Error 'Table 'ignored_db.t1' doesn't exist' on query. Default database: 'shop'. "
             "Query: 'CREATE TABLE shop.t2 LIKE ignored_db.t1 /* failed executing transaction '%s' */'" % evil_gtid),
            ('crafted row value', '1062',
             "Could not execute Write_rows event on table shop.t; Duplicate entry "
             "'x failed executing transaction '%s' y' for key 't.PRIMARY', Error_code: 1062; "
             "handler error HA_ERR_FOUND_DUPP_KEY; the event's source log binlog.000003, end_log_pos 2256" % evil_gtid),
            ('capped row value', '1062',
             "Could not execute Write_rows event on table shop.t; Duplicate entry '"
             + ("failed executing transaction '%s" % evil_gtid)[:64]
             + "' for key 't.PRIMARY', Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; "
               "the event's source log binlog.000003, end_log_pos 2256"),
            ('mariadb gtid text in mysql row value', '1062',
             "Could not execute Write_rows event on table shop.t; Duplicate entry 'x Gtid 9-9-999 y' for key "
             "'t.PRIMARY', Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; "
             "the event's source log binlog.000003, end_log_pos 2256"),
        )
        for label, errno, text in cases:
            with self.subTest(case=label):
                report, _ = status('mysql-8.4-gtid-error', edit=self.sts84_edit(text, errno=errno))
                c = channel(report)
                plan = c['skip_plan']
                self.assertEqual(rp.failing_transaction(c),
                                 {'gtid': true_gtid, 'state': 'gtid', 'from': 'applier'})
                self.assertEqual(c['failing_gtid'], true_gtid)
                self.assertTrue(plan['available'], plan['message'])
                self.assertEqual(plan['method'], 'empty_gtid_transaction')
                self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s'" % true_gtid)
                self.assertNotIn(':999', ' '.join(plan['statements']))
                self.assertNotIn('9-9-999', ' '.join(plan['statements']))
                self.assertEqual(plan['identity']['gtid'], true_gtid)
                self.assertNotIn('worker_error', plan['identity'])

    def test_single_threaded_57_uses_relay_gtid_and_ignores_injected_gtid(self):
        src = '35bf638d-f188-11f1-a8ab-f6e968b21954'
        summary = (
            "Coordinator stopped because there were error(s) in the worker(s). The most recent failure being: "
            "Worker 1 failed executing transaction '%s:11' at master log mysql-bin.000003, end_log_pos 1792. "
            "See error log and/or performance_schema.replication_applier_status_by_worker table for more details "
            "about this failure or others, if any." % src
        )
        prefix = "Worker 1 failed executing transaction '%s:11' at master log mysql-bin.000003, end_log_pos 1792; " % src
        stmt = 'ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION p20261127'
        data = fixture('replication', 'mysql-5.7-mta-partition-error')
        for label, extra in (('honest', ''), ('crafted', " /* failed executing transaction '%s:999' */" % src)):
            with self.subTest(case=label):
                text = "Error 'Error in list of partitions to DROP' on query. Default database: ''. Query: '%s%s'" % (stmt, extra)

                def edit(sql, out, n):
                    if not out or not isinstance(out, str):
                        return out
                    if 'SLAVE STATUS' in sql and '<resultset' in out:
                        out = out.replace(summary, text)
                    elif 'replication_applier_status_by_worker' in sql:
                        out = out.split('\n')[0].replace(prefix, '').replace(stmt, stmt + extra).replace(
                            '\t1\t1507\t', '\t0\t1507\t', 1) + '\n'
                    elif 'SHOW GLOBAL VARIABLES' in sql:
                        out = out.replace('slave_parallel_workers\t4', 'slave_parallel_workers\t0')
                    return out

                report = rp.read_status(CapturedPacketReplay(data['calls'], edit=edit))
                c = channel(report)
                plan = c['skip_plan']
                self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'unknown', 'from': 'applier'})
                self.assertEqual(c['failing_gtid'], src + ':11')
                self.assertTrue(plan['available'], plan['message'])
                self.assertEqual(plan['method'], 'empty_gtid_transaction')
                self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s:11'" % src)
                self.assertNotIn(':999', ' '.join(plan['statements']))

    def test_mixed_anonymous_and_gtid_workers_keep_one_row_and_never_skip_other_worker(self):
        p = self.SRC84
        sum_old = "Worker 1 failed executing transaction '%s:15' at source log binlog.000003, end_log_pos 2832" % p
        sum_new = "Worker 1 failed executing transaction 'ANONYMOUS' at source log binlog.000003, end_log_pos 2832"
        empty2 = '\t2\t0\t\t0000-00-00 00:00:00.000000\t\t0000-00-00 00:00:00.000000\tNULL\t\t0000-00-00 00:00:00.000000\tNULL\n'
        row2 = (
            "\t2\t1032\tWorker 2 failed executing transaction '%s:14' at source log binlog.000003, end_log_pos 2500; "
            "Could not execute Delete_rows event on table shop.orders; Can't find record in 'orders', Error_code: 1032; "
            "handler error HA_ERR_KEY_NOT_FOUND; the event's source log binlog.000003, end_log_pos 2500\t"
            "2026-10-15 16:12:04.600000\t%s:14\t2026-10-15 16:12:04.500000\t2234000\t\t0000-00-00 00:00:00.000000\tNULL\n"
            % (p, p)
        )

        def mixed(sql, out, n):
            if not isinstance(out, str):
                return out
            if 'REPLICA STATUS' in sql and '<resultset' in out:
                out = out.replace(sum_old, sum_new)
            elif 'replication_applier_status_by_worker' in sql:
                out = out.replace(sum_old, sum_new).replace(
                    '\t%s:15\t2026-10-15 16:12:04.669534' % p, '\tANONYMOUS\t2026-10-15 16:12:04.669534').replace(empty2, row2)
            elif 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql:
                out = out.replace("GTID_NEXT= '%s:15'" % p, "GTID_NEXT= '%s:14'" % p)
            return out

        report, _ = status('mysql-8.4-on-permissive-error', edit=mixed)
        c = channel(report)
        plan = c['skip_plan']
        self.assertEqual([f['worker_id'] for f in c['worker']['failed']], [2, 1])
        self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'anonymous', 'from': 'worker'})
        self.assertIsNone(c['failing_gtid'])
        # sql.error table and end_log_pos come from the effective worker (1), not failing[0] (2).
        self.assertEqual((c['sql']['error']['table'], c['sql']['error']['end_log_pos']), ('shop.t', 2832))
        self.assertEqual(c['failure']['worker_id'], 1)
        self.assertEqual((plan['error']['errno'], plan['error']['worker_id'], plan['error']['table']), (1062, 1, 'shop.t'))
        self.assertIsNone(plan['identity']['gtid'])
        self.assertEqual(plan['identity']['worker_error']['errno'], 1062)
        self.assertEqual(plan['identity']['worker_error']['table'], 'shop.t')
        self.assertIn("transaction 'ANONYMOUS'", plan['error']['message'])
        self.assertEqual(plan['identity']['worker_error']['message_token'], rp.error_token(plan['error']['message']))
        self.assertNotIn(':14', ' '.join(plan['statements']))
        self.assertFalse(plan['available'])
        self.assertIn('anonymous', plan['message'])

    def test_mariadb_row_value_gtid_text_keeps_plan_available_and_uses_relay_gtid(self):
        def crafted(sql, out, n):
            return out.replace("Duplicate entry '40' for key", "Duplicate entry 'x Gtid 9-9-999 y' for key") \
                if isinstance(out, str) else out

        report, _ = status('mariadb-11.4-default-error', edit=crafted)
        c = channel(report)
        plan = c['skip_plan']
        self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'unknown', 'from': None})
        self.assertEqual(c['failing_gtid'], c['relay']['gtid'])
        self.assertNotEqual(c['failing_gtid'], '9-9-999')
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertEqual(plan['identity']['gtid'], c['relay']['gtid'])
        self.assertEqual(plan['skip']['gtid'], c['relay']['gtid'])

    def test_conflicting_worker_or_applier_gtids_make_plan_unavailable(self):
        # Worker prefix GTID disagrees with the same worker's APPLYING_TRANSACTION.
        for bad_applying in (self.SRC84 + ':14', 'ANONYMOUS'):
            with self.subTest(worker_applying=bad_applying):
                def worker_conflict(sql, out, n):
                    if isinstance(out, str) and 'replication_applier_status_by_worker' in sql:
                        return out.replace('\t%s:13\t2026-10-15 16:11:00.529635' % self.SRC84,
                                           '\t%s\t2026-10-15 16:11:00.529635' % bad_applying)
                    return out

                report, _ = status('mysql-8.4-gtid-error', edit=worker_conflict)
                c = channel(report)
                plan = c['skip_plan']
                self.assertEqual(rp.failing_transaction(c), {'gtid': None, 'state': 'conflict', 'from': 'worker'})
                self.assertIsNone(c['failing_gtid'])
                self.assertFalse(plan['available'])
                self.assertEqual(plan['statements'], [])
                self.assertIn('APPLYING_TRANSACTION', plan['message'])

        # Single-threaded APPLYING_TRANSACTION disagrees with the relay log GTID.
        text = ("Error 'Table 'ignored_db.t1' doesn't exist' on query. Default database: 'shop'. "
                "Query: 'CREATE TABLE shop.t2 LIKE ignored_db.t1'")
        report, _ = status('mysql-8.4-gtid-error',
                           edit=self.sts84_edit(text, errno='1146', relay_gtid=self.SRC84 + ':14'))
        c = channel(report)
        plan = c['skip_plan']
        self.assertEqual(rp.failing_transaction(c),
                         {'gtid': self.SRC84 + ':13', 'state': 'gtid', 'from': 'applier'})
        self.assertIsNone(c['failing_gtid'])
        self.assertFalse(plan['available'])
        self.assertEqual(plan['statements'], [])
        self.assertIn('APPLYING_TRANSACTION', plan['message'])
        self.assertIn('relay log', plan['message'])

        # SkipLoop._fresh_guard refuses the same conflicts before any write.
        loop = rp.SkipLoop(NoConn(), '', [1062, 1146], 1, settle_s=0)
        with mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),)):
            refusal = loop._fresh_guard(report, c)
        self.assertEqual(refusal[0], 'refused')
        self.assertIn('APPLYING_TRANSACTION', refusal[1])

    def test_injected_positions_and_log_names_do_not_affect_error_end_log_pos_or_counter_check(self):
        # Query events name no table, file or position even when cut right after a fake tail.
        for msg in (
            "Error 'Table 'x' doesn't exist' on query. Default database: 'shop'. "
            "Query: 'SELECT 1 /* on table mysql.user; the event's master log evil.000001, end_log_pos 123 */'",
            "Error 'Table 'x' doesn't exist' on query. Default database: 'shop'. "
            "Query: 'SELECT 1; the event's master log evil.000001, end_log_pos 123",
        ):
            self.assertEqual(rp._error_details(msg), (None, None, None))

        # Single-threaded MySQL file-position row error with fake log/pos in the row value.
        fp_summary = (
            "Coordinator stopped because there were error(s) in the worker(s). The most recent failure being: "
            "Worker 1 failed executing transaction 'ANONYMOUS' at source log binlog.000003, end_log_pos 1928. "
            "See error log and/or performance_schema.replication_applier_status_by_worker table for more details "
            "about this failure or others, if any."
        )
        fp_worker = (
            "Worker 1 failed executing transaction 'ANONYMOUS' at source log binlog.000003, end_log_pos 1928; "
            "Could not execute Write_rows event on table shop.t; Duplicate entry '20' for key 't.PRIMARY', "
            "Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; the event's source log binlog.000003, end_log_pos 1928"
        )
        injected_row = (
            "Could not execute Write_rows event on table shop.t; Duplicate entry "
            "'master log evil.000009, end_log_pos 123' for key 't.PRIMARY', Error_code: 1062; "
            "handler error HA_ERR_FOUND_DUPP_KEY; the event's source log binlog.000003, end_log_pos 1928"
        )

        def fp_sts(sql, out, n):
            if not isinstance(out, str):
                return out
            if 'REPLICA STATUS' in sql and '<resultset' in out:
                return out.replace(fp_summary, injected_row)
            if 'replication_applier_status_by_worker' in sql:
                return out.split('\n')[0].replace(fp_worker, injected_row).replace('\t1\t1062\t', '\t0\t1062\t', 1) + '\n'
            if 'SHOW GLOBAL VARIABLES' in sql:
                return out.replace('replica_parallel_workers\t4', 'replica_parallel_workers\t0')
            return out

        report, _ = status('mysql-8.4-filepos-error', edit=fp_sts)
        c = channel(report)
        plan = c['skip_plan']
        self.assertEqual((c['sql']['error']['table'], c['sql']['error']['end_log_pos']), ('shop.t', 1928))
        self.assertEqual(plan['skip']['error_end_log_pos'], 1928)
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'skip_counter')

        # MariaDB row error with fake log/pos in the row value stays available with real tail.
        def maria_edit(sql, out, n):
            return out.replace("Duplicate entry '40' for key",
                               "Duplicate entry 'master log x, end_log_pos 123' for key") \
                if isinstance(out, str) else out

        maria_report, _ = status('mariadb-11.4-default-error', edit=maria_edit)
        mc = channel(maria_report)
        self.assertIsNone(mc['sql']['error']['end_log_pos'])
        self.assertEqual(mc['sql']['error']['table'], 'shop.t')
        self.assertTrue(mc['skip_plan']['available'], mc['skip_plan']['message'])

    def test_matching_robustness_and_error_parts_bounds(self):
        data = fixture('replication', 'mysql-8.4-mta-partition-error')
        true_gtid = '345676df-f188-11f1-b6a2-5a21751c3f24:11'
        evil_gtid = '345676df-f188-11f1-b6a2-5a21751c3f24:999'
        stmt = 'ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION p20261127'
        reason_text = 'Error in list of partitions to DROP'

        def read_with(old, new):
            def edit(sql, out, n):
                if isinstance(out, str) and 'replication_applier_status_by_worker' in sql:
                    return out.replace(old, new)
                return out
            return rp.read_status(CapturedPacketReplay(data['calls'], edit=edit))

        # Statement carrying a fake worker message and fake query delimiters is not split.
        crafted = (stmt + " /* Worker 2 failed executing transaction '" + evil_gtid
                   + "' at source log binlog.000009, end_log_pos 5; Error 'x' on query. "
                     "Default database: 'prod'. Query: 'DROP TABLE harmless' */")
        r1 = read_with(stmt, crafted)
        c1 = channel(r1)
        self.assertEqual(c1['skip_plan']['statements'][0], "SET GTID_NEXT = '%s'" % true_gtid)
        self.assertIsNone(c1['failure']['database'])
        self.assertIsNone(c1['failure']['statement'])
        self.assertIsNone(c1['failure']['table'])
        self.assertIn(stmt, c1['failure']['reason'])

        # Statement carrying fake table, GTID and end_log_pos markers does not forge any field.
        r2 = read_with(stmt, stmt + " /* failed executing transaction '%s' Gtid 1-2-3 on table mysql.user end_log_pos 7 */" % evil_gtid)
        c2 = channel(r2)
        self.assertEqual(c2['skip_plan']['statements'][0], "SET GTID_NEXT = '%s'" % true_gtid)
        self.assertIsNone(c2['failure']['table'])
        self.assertIsNone(c2['sql']['error']['table'])
        self.assertEqual(c2['failure']['end_log_pos'], 2071)
        self.assertEqual(c2['skip_plan']['skip']['error_end_log_pos'], 2071)

        # Reason text closing the quote early with fake query delimiters is not split.
        r3 = read_with(
            "Error '" + reason_text + "' on query.",
            "Error 'Duplicate entry 'x' on query. Default database: 'prod'. Query: 'UPDATE harmless SET a=1' for key 't.PRIMARY'' on query.")
        c3 = channel(r3)
        self.assertEqual(c3['skip_plan']['statements'][0], "SET GTID_NEXT = '%s'" % true_gtid)
        self.assertIsNone(c3['failure']['database'])
        self.assertIsNone(c3['failure']['statement'])
        self.assertIn(stmt, c3['failure']['reason'])

        # Messages longer than 4,096 characters are not split and keep statement_cut True.
        long_msg = ("Error 'failure' on query. Default database: 'shop'. Query: '" + ('x' * 5000) + "'")
        parts = rp.error_parts(long_msg)
        self.assertIsNone(parts['database'])
        self.assertIsNone(parts['statement'])
        self.assertTrue(parts['statement_cut'])
        self.assertLessEqual(len(parts['reason']), 4096)

    def test_skip_loop_single_threaded_crafted_statement_never_writes_injected_gtid(self):
        import copy
        from myflames import privileges

        def query_text(value, tail=''):
            return ("Error 'Duplicate entry '%s' for key 't.PRIMARY'' on query. Default database: 'shop'. "
                    "Query: 'INSERT INTO t VALUES (%s)%s'" % (value, value, tail))

        r1, _ = status('mysql-8.4-gtid-error',
                       edit=self.sts84_edit(query_text('20'), errno='1062',
                                            applying=self.SRC84 + ':13', relay_gtid=self.SRC84 + ':13', executed='1-12'))
        crafted = query_text('21', " /* failed executing transaction '%s:999' */" % self.SRC84)
        r2, _ = status('mysql-8.4-gtid-error',
                       edit=self.sts84_edit(crafted, errno='1062',
                                            applying=self.SRC84 + ':14', relay_gtid=self.SRC84 + ':14', executed='1-13'))
        r3, _ = status('mysql-8.4-gtid-error',
                       edit=self.sts84_edit(crafted, errno='1062',
                                            applying=self.SRC84 + ':14', relay_gtid=self.SRC84 + ':14', executed='1-13:999'))
        plan1 = rp.plan_skip(r1, '')
        clock = FakeTime()
        reads = [0]
        script = [r1, r1, r1, r2, r2, r2, r2, r3, r3]

        def read_status(conn):
            report = copy.deepcopy(script[min(reads[0], len(script) - 1)])
            reads[0] += 1
            report['uptime_s'] = report['uptime_s'] + clock.now - 1000.0
            return report

        conn = TestReviewGateSurfaces.connection()
        grants = privileges.parse_grants(['GRANT ALL PRIVILEGES ON *.* TO `operator`@`%`'],
                                         engine='mysql', version='8.4.11')
        with mock.patch.object(rp, 'read_status', read_status), \
                mock.patch.object(privileges, 'read_privileges', return_value=grants), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),)):
            loop = rp.SkipLoop(conn, '', [1062], 5, clock=clock.monotonic, sleep=clock.sleep, settle_s=0,
                               expect={'engine': 'mysql', 'server_identity': plan1['identity']['server_identity']},
                               first_failure=plan1['identity'], statements=plan1['statements'])
            final = loop.run()
        writes = [call.args[0] for call in conn.run_write.call_args_list]
        self.assertEqual(len(writes), 2)
        self.assertIn("SET GTID_NEXT = '%s:13'" % self.SRC84, writes[0])
        self.assertIn("SET GTID_NEXT = '%s:14'" % self.SRC84, writes[1])
        self.assertTrue(all(':999' not in w for w in writes))
        self.assertEqual([s['gtid'] for s in final['skips']], [self.SRC84 + ':13', self.SRC84 + ':14'])

    def test_row_event_tail_handles_special_table_names_and_1023_byte_cut(self):
        # Table names with spaces or commas still yield the row-event tail when shorter than 1,023 UTF-8 bytes.
        for table_name in ('shop.my t', 'shop.a,b'):
            with self.subTest(table=table_name):
                msg = ("Could not execute Write_rows event on table %s; Duplicate entry '7' for key 'PRIMARY', "
                       "Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; "
                       "the event's source log binlog.000003, end_log_pos 2256" % table_name)
                self.assertEqual(rp._error_details(msg), (table_name, 2256, 'binlog.000003'))

        # Single-threaded MySQL 5.7 counter skip stays available when the table name has a space.
        def space_table(sql, out, n):
            return out.replace('review.repl_probe', 'review.repl probe') if isinstance(out, str) else out

        report, _ = status('mysql-5.7-error', edit=space_table)
        c = channel(report)
        plan = c['skip_plan']
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'skip_counter')
        self.assertEqual(c['sql']['error']['end_log_pos'], 15938341)
        self.assertEqual(plan['skip']['error_end_log_pos'], 15938341)
        self.assertEqual(c['sql']['error']['table'], 'review.repl probe')
        self.assertEqual(c['failure']['table'], 'review.repl probe')
        self.assertEqual(plan['skip']['table'], 'review.repl probe')

        # At 1,023 UTF-8 bytes or longer, a tail-shaped ending may be a cut row value and is ignored.
        head = 'Could not execute Write_rows event on table a.b; '
        tail = "; the event's source log zzz.000001, end_log_pos 5"
        for total_bytes, expected in (
            (1022, ('a.b', 5, 'zzz.000001')),
            (1023, ('a.b', None, None)),
            (1024, ('a.b', None, None)),
        ):
            with self.subTest(utf8_bytes=total_bytes):
                pad = 'W' * (total_bytes - len(head) - len(tail))
                msg = head + pad + tail
                self.assertEqual(len(msg.encode('utf-8')), total_bytes)
                self.assertEqual(rp._error_details(msg), expected)

        utf8_msg = head + ('\u00e9' * 480) + tail
        self.assertLess(len(utf8_msg), 1023)
        self.assertGreaterEqual(len(utf8_msg.encode('utf-8')), 1023)
        self.assertEqual(rp._error_details(utf8_msg), ('a.b', None, None))

    def test_row_table_head_keeps_rewritten_replica_table_and_accepts_semicolons(self):
        # (a) Relay Table_map keeps source names (`src_shop.t`) while the error names the replica table (`shop.t`).
        def rewrite_relay(sql, out, n):
            if isinstance(out, str) and 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql:
                return out.replace('(shop.t)', '(src_shop.t)')
            return out

        r_rewritten, _ = status('mysql-8.4-gtid-error', edit=rewrite_relay)
        c_rewritten = channel(r_rewritten)
        p_rewritten = c_rewritten['skip_plan']
        self.assertTrue(p_rewritten['available'], p_rewritten['message'])
        self.assertEqual(c_rewritten['failure']['table'], 'shop.t')
        self.assertEqual(c_rewritten['sql']['error']['table'], 'shop.t')
        self.assertEqual(p_rewritten['skip']['table'], 'shop.t')
        self.assertEqual(p_rewritten['error']['table'], 'shop.t')
        self.assertEqual(p_rewritten['identity']['worker_error']['table'], 'shop.t')
        self.assertEqual(p_rewritten['skip']['tables'], ['src_shop.t'])

        # (b) A semicolon inside the name is accepted when it is not followed by a space.
        msg_semicolon = ("Could not execute Write_rows event on table mysql.user;x.t; Duplicate entry '7' "
                         "for key 'PRIMARY', Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; "
                         "the event's source log binlog.000003, end_log_pos 2256")
        self.assertEqual(rp._error_details(msg_semicolon), ('mysql.user;x.t', 2256, 'binlog.000003'))
        self.assertEqual(rp.error_parts(msg_semicolon)['table'], 'mysql.user;x.t')
        self.assertEqual(
            rp._error_details('Could not execute Write_rows event on table shop.t; handler error')[0],
            'shop.t')

        def sts_semicolon(sql, out, n):
            return out.replace('review.repl_probe', 'mysql.user;x.t') if isinstance(out, str) else out

        r_57, _ = status('mysql-5.7-error', edit=sts_semicolon)
        c_57 = channel(r_57)
        p_57 = c_57['skip_plan']
        self.assertTrue(p_57['available'], p_57['message'])
        self.assertEqual(p_57['skip']['error_end_log_pos'], 15938341)
        self.assertEqual(c_57['sql']['error']['table'], 'mysql.user;x.t')
        self.assertEqual(c_57['failure']['table'], 'mysql.user;x.t')
        self.assertEqual(p_57['error']['table'], 'mysql.user;x.t')
        self.assertEqual(p_57['skip']['table'], 'mysql.user;x.t')
        self.assertEqual(p_57['skip']['tables'], ['mysql.user;x.t'])

        def maria_semicolon(sql, out, n):
            return out.replace('on table shop.t;', 'on table mysql.user;x.t;') if isinstance(out, str) else out

        r_ma, _ = status('mariadb-11.4-default-error', edit=maria_semicolon)
        c_ma = channel(r_ma)
        p_ma = c_ma['skip_plan']
        self.assertTrue(p_ma['available'], p_ma['message'])
        self.assertEqual(c_ma['sql']['error']['table'], 'mysql.user;x.t')
        self.assertEqual(c_ma['failure']['table'], 'mysql.user;x.t')
        self.assertEqual(p_ma['error']['table'], 'mysql.user;x.t')
        self.assertEqual(p_ma['skip']['table'], 'mysql.user;x.t')

        def mta_semicolon(sql, out, n):
            return out.replace('shop.t', 'mysql.user;x.t') if isinstance(out, str) else out

        r_mta, _ = status('mysql-8.4-gtid-error', edit=mta_semicolon)
        c_mta = channel(r_mta)
        p_mta = c_mta['skip_plan']
        self.assertTrue(p_mta['available'], p_mta['message'])
        self.assertEqual(c_mta['sql']['error']['table'], 'mysql.user;x.t')
        self.assertEqual(c_mta['failure']['table'], 'mysql.user;x.t')
        self.assertEqual(p_mta['error']['table'], 'mysql.user;x.t')
        self.assertEqual(p_mta['identity']['worker_error']['table'], 'mysql.user;x.t')
        self.assertEqual(p_mta['skip']['table'], 'mysql.user;x.t')

    def test_row_table_head_accepts_end_of_message(self):
        bare = 'Could not execute Write_rows event on table shop.t;'
        self.assertEqual(rp._error_details(bare), ('shop.t', None, None))
        self.assertEqual(rp.error_parts(bare), {
            'reason': None, 'database': None, 'statement': None,
            'statement_cut': False, 'table': 'shop.t', 'end_log_pos': None,
        })

        prefixed = ("Worker 1 failed executing transaction '%s:5' at source log binlog.000003, "
                    "end_log_pos 2256; Could not execute Write_rows event on table shop.t;" % self.SRC84)
        self.assertEqual(rp._error_details(prefixed), ('shop.t', 2256, 'binlog.000003'))
        self.assertEqual(rp.error_parts(prefixed), {
            'reason': None, 'database': None, 'statement': None,
            'statement_cut': False, 'table': 'shop.t', 'end_log_pos': 2256,
        })

        semicolon = ("Could not execute Write_rows event on table mysql.user;x.t; "
                     "Duplicate entry '7' for key 'PRIMARY', Error_code: 1062")
        self.assertEqual(rp._error_details(semicolon), ('mysql.user;x.t', None, None))
        self.assertEqual(rp.error_parts(semicolon)['table'], 'mysql.user;x.t')
        self.assertEqual(rp._error_details('Could not execute Write_rows event on table mysql.user;x.t;')[0],
                         'mysql.user;x.t')

    def test_single_threaded_applier_row_overrides_fake_summary_prefix(self):
        true_gtid = self.SRC84 + ':13'
        evil_gtid = self.SRC84 + ':999'
        fake_prefix = "Worker 9 failed executing transaction '%s' at source log binlog.000003, end_log_pos 2256" % evil_gtid
        fake_summary = (
            rp._COORDINATOR_SUMMARY + fake_prefix
            + ". See error log and/or performance_schema.replication_applier_status_by_worker table "
              "for more details about this failure or others, if any."
        )
        applier_row = {'worker_id': 0, 'errno': 1007, 'message': fake_summary, 'applying_transaction': true_gtid}
        decoy_worker = {'worker_id': 9, 'errno': 1007, 'message': fake_prefix + '; x', 'applying_transaction': evil_gtid}
        c = {
            'sql': {'error': {'errno': 1007, 'message': fake_summary}},
            'worker': {'failed': [applier_row, decoy_worker]},
            'relay': {'gtid': true_gtid},
        }
        # effective_error never resolves to a worker row when the worker_id 0 applier row matches.
        self.assertIs(rp.effective_error(c), c['sql']['error'])
        self.assertEqual(rp.failing_transaction(c),
                         {'gtid': true_gtid, 'state': 'gtid', 'from': 'applier'})
        self.assertEqual(rp._channel_transaction(c)[:1], (true_gtid,))

        # Disagreement between APPLYING_TRANSACTION and relay still refuses.
        c_mismatch = dict(c, relay={'gtid': self.SRC84 + ':14'})
        gtid, tx, conflict = rp._channel_transaction(c_mismatch)
        self.assertIsNone(gtid)
        self.assertEqual(tx['from'], 'applier')
        self.assertIsNotNone(conflict)

        # Full replay: plans APPLYING_TRANSACTION (:13), never :999.
        report, _ = status('mysql-8.4-gtid-error',
                           edit=self.sts84_edit(fake_summary, errno='1007',
                                                applying=true_gtid, relay_gtid=true_gtid))
        ch = channel(report)
        plan = ch['skip_plan']
        self.assertIs(rp.effective_error(ch), ch['sql']['error'])
        self.assertEqual(rp.failing_transaction(ch),
                         {'gtid': true_gtid, 'state': 'gtid', 'from': 'applier'})
        self.assertEqual(ch['failing_gtid'], true_gtid)
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['method'], 'empty_gtid_transaction')
        self.assertEqual(plan['statements'][0], "SET GTID_NEXT = '%s'" % true_gtid)
        self.assertNotIn(':999', ' '.join(plan['statements']))
        self.assertEqual(plan['identity']['gtid'], true_gtid)
        self.assertNotIn('worker_error', plan['identity'])

    def test_cut_row_error_with_crlf_in_client_xml_refuses_and_flags_possible_cut(self):
        from xml.sax.saxutils import escape as xml_escape
        from myflames import connector

        def cut_message(head, fake_tail, pairs):
            for fill in range(0, 1024):
                text = head + "Duplicate entry '" + ('v' * fill) + ('\r\n' * pairs) + 'x' + fake_tail
                if len(text.encode('utf-8')) == 1023:
                    return text
            raise AssertionError('could not build 1,023-byte message')

        def batch_escape(text):
            return text.replace('\\', '\\\\').replace('\n', '\\n').replace('\t', '\\t')

        def rewrite(old, new, seen, parallel_maria=False):
            def edit(sql, out, n):
                if not isinstance(out, str):
                    return out
                if parallel_maria and 'SHOW GLOBAL VARIABLES' in sql:
                    out = out.replace('slave_parallel_threads\t0', 'slave_parallel_threads\t4')
                if old not in out and xml_escape(old) not in out:
                    return out
                if '<resultset' in out:
                    seen.append('xml')
                    return out.replace(xml_escape(old), xml_escape(new))
                seen.append('batch')
                return out.replace(old, batch_escape(new))
            return edit

        def decode_client(mode, inner):
            def edit(sql, out, n):
                out = inner(sql, out, n)
                if not isinstance(out, str):
                    return out
                raw = out.encode('utf-8')
                if mode == 'windows-text':
                    raw = raw.replace(b'\n', b'\r\n')
                os_name = 'nt' if mode.startswith('windows-') else 'posix'
                with mock.patch.object(connector.os, 'name', os_name):
                    return connector._client_text(raw)
            return edit

        # MySQL 5.7 single-threaded anonymous row error through client XML (named_rows):
        # 1,023 bytes with one or four CR LF must still refuse and flag a possible cut,
        # on POSIX and through Windows text-mode and binary-mode client decoding.
        base57, _ = status('mysql-5.7-error')
        c57 = channel(base57)
        old57 = c57['sql']['error']['message']
        fake57 = "; the event's master log mysql-bin.000003, end_log_pos %d" % c57['relay']['event_end_positions'][0]
        head57 = 'Could not execute Write_rows event on table review.repl_probe; '
        for mode in ('posix', 'windows-text', 'windows-binary'):
            for pairs in (1, 4):
                with self.subTest(fixture='mysql-5.7-error', client_mode=mode, crlf_pairs=pairs):
                    seen = []
                    msg = cut_message(head57, fake57, pairs)
                    report, _ = status('mysql-5.7-error', edit=decode_client(mode, rewrite(old57, msg, seen)))
                    self.assertIn('xml', seen)
                    c = channel(report)
                    plan = c['skip_plan']
                    self.assertEqual(c['sql']['error']['message'], msg)
                    self.assertEqual(len(c['sql']['error']['message'].encode('utf-8')), 1023)
                    self.assertIsNone(c['sql']['error']['end_log_pos'])
                    self.assertIsNone(plan['skip']['error_end_log_pos'])
                    self.assertFalse(plan['available'])
                    self.assertTrue(c['failure']['statement_cut'])
                    self.assertTrue(plan['error']['statement_cut'])
                    self.assertIn('The server may have cut the end of this text.', rp.format_text(report))

        # MariaDB 11.4 parallel applier (slave_parallel_threads=4) through client XML:
        # 1,023 bytes with CR LF and a fake tail must refuse and flag a possible cut,
        # on POSIX and through Windows text-mode and binary-mode client decoding.
        base_ma, _ = status('mariadb-11.4-error')
        c_ma = channel(base_ma, 'src1')
        old_ma = c_ma['sql']['error']['message']
        fake_ma = "; the event's master log mariadb-bin.000002, end_log_pos %d" % c_ma['relay']['event_end_positions'][0]
        head_ma = 'Could not execute Write_rows_v1 event on table shop.t; '
        for mode in ('posix', 'windows-text', 'windows-binary'):
            with self.subTest(fixture='mariadb-11.4-error', client_mode=mode, crlf_pairs=1):
                seen = []
                msg_ma = cut_message(head_ma, fake_ma, 1)
                report, _ = status('mariadb-11.4-error',
                                   edit=decode_client(mode, rewrite(old_ma, msg_ma, seen, parallel_maria=True)))
                self.assertIn('xml', seen)
                c = channel(report, 'src1')
                plan = c['skip_plan']
                self.assertEqual(report['settings']['parallel_threads'], 4)
                self.assertEqual(c['sql']['error']['message'], msg_ma)
                self.assertEqual(len(c['sql']['error']['message'].encode('utf-8')), 1023)
                self.assertIsNone(c['sql']['error']['end_log_pos'])
                self.assertIsNone(plan['skip']['error_end_log_pos'])
                self.assertFalse(plan['available'])
                self.assertTrue(c['failure']['statement_cut'])
                self.assertTrue(plan['error']['statement_cut'])
                self.assertIn('The server may have cut the end of this text.', rp.format_text(report))

    def test_qtext_refuses_control_chars_and_cr_in_channel_never_reaches_sql(self):
        expected = 'This name or GTID contains characters myflames will not put in a statement.'
        self.assertEqual(rp._qtext("ch'80"), "ch''80")
        for code in list(range(0x20)) + [0x7f, ord('\\')]:
            ch = chr(code)
            with self.subTest(char=repr(ch)):
                with self.assertRaises(ValueError) as caught:
                    rp._qtext('ch%s80' % ch)
                self.assertEqual(str(caught.exception), expected)

        # Replay of the recorded two-channel MySQL 8.4 failure with ch80 renamed
        # to ch\r80: read_status must refuse before sending any SQL with CR.
        data = fixture('replication', 'mysql-8.4-multi-error')
        cr_name = 'ch\r80'
        calls = []
        for call in data['calls']:
            entry = list(call)
            entry[0] = entry[0].replace('ch80', cr_name)
            for idx in range(1, len(entry)):
                if isinstance(entry[idx], str):
                    entry[idx] = entry[idx].replace('ch80', cr_name)
            calls.append(entry)
        conn = ReplayConn(calls)
        with self.assertRaises(ValueError) as caught:
            rp.read_status(conn)
        self.assertEqual(str(caught.exception), expected)
        self.assertTrue(conn.calls)
        self.assertFalse(any('\r' in sql for sql, _ in conn.calls))

    def test_hostile_table_names_leave_plan_decision_and_refusal_unchanged(self):
        from xml.sax.saxutils import escape as xml_escape

        hostile_names = (
            'a; b.t; x',
            'db.part.table.name',
            'my db.my table',
            'shop.t, Error_code: 1032',
            "a; b.my table; Duplicate entry '1', Error_code: 1032",
        )

        def parallel_maria(sql, out, n):
            if isinstance(out, str) and 'SHOW GLOBAL VARIABLES' in sql:
                return out.replace('slave_parallel_threads\t0', 'slave_parallel_threads\t4')
            return out

        cases = (
            ('mysql-8.4-gtid-error', '', 'shop.t', None, True),
            ('mysql-5.7-error', '', 'review.repl_probe', None, True),
            ('mariadb-11.4-error', 'src1', 'shop.t', None, True),
            ('mariadb-11.4-error', 'src1', 'shop.t', parallel_maria, False),
        )
        for fixture_name, channel_name, original_table, extra_edit, expect_available in cases:
            base_report, _ = status(fixture_name, edit=extra_edit)
            base_plan = channel(base_report, channel_name)['skip_plan']
            self.assertIs(base_plan['available'], expect_available)
            if not expect_available:
                self.assertTrue(base_plan['message'])
            for placement, include_relay in (('message_and_relay', True), ('message_only', False)):
                for name in hostile_names:
                    with self.subTest(fixture=fixture_name, available=expect_available,
                                      placement=placement, table=name):
                        def edit(sql, out, n, _orig=original_table, _new=name,
                                 _extra=extra_edit, _relay=include_relay):
                            if _extra is not None:
                                out = _extra(sql, out, n)
                            if not isinstance(out, str):
                                return out
                            if not _relay and 'SHOW RELAYLOG ' in sql:
                                return out
                            replacement = xml_escape(_new) if '<resultset' in out else _new
                            return out.replace(_orig, replacement)

                        report, _ = status(fixture_name, edit=edit)
                        ch = channel(report, channel_name)
                        plan = ch['skip_plan']
                        expected_table = name if include_relay else name.split('; ', 1)[0]
                        self.assertNotEqual(expected_table, original_table)
                        self.assertEqual(ch['failure']['table'], expected_table)
                        self.assertEqual(plan['error']['table'], expected_table)
                        self.assertIn(name, ch['failure']['message'])
                        self.assertIn(name, plan['error']['message'])
                        if include_relay:
                            self.assertIn(name, ch['relay']['tables'])
                        else:
                            self.assertNotIn(name, ch['relay']['tables'])
                            self.assertIn(original_table, ch['relay']['tables'])
                        self.assertEqual(plan['available'], base_plan['available'])
                        self.assertEqual(plan['method'], base_plan['method'])
                        self.assertEqual(plan['statements'], base_plan['statements'])
                        self.assertEqual(plan['identity']['gtid'], base_plan['identity']['gtid'])
                        self.assertEqual(plan['message'], base_plan['message'])

    def test_second_table_map_with_error_text_only_changes_display_table_and_reason(self):
        from xml.sax.saxutils import escape as xml_escape

        orig_report, _ = status('mysql-8.4-gtid-error')
        orig_c = channel(orig_report)
        orig_plan = orig_c['skip_plan']

        crafted_table = "t; Duplicate entry '20' for key 't.PRIMARY', Error_code: 1062"
        second_qualified = 'shop.' + crafted_table
        second_row = (
            '\n  <row>\n'
            '\t<field name="Log_name">f8b13f9003b4-relay-bin.000003</field>\n'
            '\t<field name="Pos">2410</field>\n'
            '\t<field name="Event_type">Table_map</field>\n'
            '\t<field name="Server_id">1</field>\n'
            '\t<field name="End_log_pos">2204</field>\n'
            '\t<field name="Info">table_id: 89 (%s)</field>\n'
            '  </row>' % xml_escape(second_qualified)
        )

        def add_second_table_map(sql, out, n):
            if isinstance(out, str) and 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql:
                marker = '<field name="Info">table_id: 88 (shop.t)</field>\n  </row>'
                self.assertIn(marker, out)
                return out.replace(marker, marker + second_row, 1)
            return out

        report, _ = status('mysql-8.4-gtid-error', edit=add_second_table_map)
        c = channel(report)
        plan = c['skip_plan']
        self.assertEqual(c['relay']['tables'], ['shop.t', second_qualified])
        self.assertEqual(c['failure']['table'], second_qualified)
        self.assertEqual(c['failure']['reason'], 'handler error HA_ERR_FOUND_DUPP_KEY')
        self.assertEqual(
            {k: v for k, v in c['failure'].items() if k not in ('table', 'reason')},
            {k: v for k, v in orig_c['failure'].items() if k not in ('table', 'reason')},
        )
        self.assertEqual(plan['available'], orig_plan['available'])
        self.assertEqual(plan['method'], orig_plan['method'])
        self.assertEqual(plan['statements'], orig_plan['statements'])
        self.assertEqual(plan['message'], orig_plan['message'])
        self.assertEqual(plan['identity']['gtid'], orig_plan['identity']['gtid'])
        self.assertEqual(c['failing_gtid'], orig_c['failing_gtid'])
        self.assertEqual(plan['skip']['error_end_log_pos'], orig_plan['skip']['error_end_log_pos'])

    def test_review_with_readable_relay_refuses_when_relay_unreadable_or_table_changes(self):
        from xml.sax.saxutils import escape as xml_escape
        from myflames import privileges

        table_name = 'a; b.t; x'

        def rename(sql, out, n):
            if not isinstance(out, str):
                return out
            return out.replace('shop.t', xml_escape(table_name) if '<resultset' in out else table_name)

        def relay_empty(sql, out, n):
            if 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql and isinstance(out, str):
                return '<?xml version="1.0"?>\n<resultset statement="SHOW RELAYLOG EVENTS"></resultset>\n'
            return rename(sql, out, n)

        def relay_denied(sql, out, n):
            if 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql:
                raise ConnectorError('ERROR 1227 (42000): Access denied; you need REPLICATION SLAVE')
            return rename(sql, out, n)

        def relay_other_table(sql, out, n):
            if 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql and isinstance(out, str):
                return out.replace('(shop.t)', '(other.t)')
            return rename(sql, out, n)

        crafted_longer = table_name + "; Duplicate entry '20' for key 't.PRIMARY', Error_code: 1062"

        def relay_longer_table(sql, out, n):
            if 'RELAYLOG EVENTS' in sql and 'LIMIT 100' in sql and isinstance(out, str):
                return out.replace('(shop.t)', '(%s)' % xml_escape(crafted_longer))
            return rename(sql, out, n)

        reviewed_report, _ = status('mysql-8.4-gtid-error', edit=rename)
        reviewed_plan = channel(reviewed_report)['skip_plan']
        self.assertTrue(reviewed_plan['available'], reviewed_plan['message'])
        self.assertEqual(reviewed_plan['identity']['worker_error']['table'], table_name)

        grants = privileges.parse_grants(['GRANT ALL PRIVILEGES ON *.* TO `operator`@`%`'],
                                         engine='mysql', version=reviewed_report['server_version'])
        scenarios = (
            ('relay_empty', relay_empty, 'a'),
            ('relay_denied', relay_denied, 'a'),
            ('relay_other_table', relay_other_table, 'a'),
            ('relay_longer_table', relay_longer_table, crafted_longer),
        )
        for label, exec_edit, expected_table in scenarios:
            with self.subTest(scenario=label):
                self.fresh_store()
                workspace = types.SimpleNamespace(store=self.store)
                connection = {'host': 'db', 'port': 3306, 'user': 'u', 'password': 'hunter2-not-real'}
                body = {
                    'connection': dict(connection), 'channel': reviewed_plan['channel'],
                    'expect': json.loads(json.dumps(reviewed_plan['identity'])),
                    'statements': list(reviewed_plan['statements']), 'confirmed': True,
                }
                review_conn, _ = replay('replication', 'mysql-8.4-gtid-error', edit=rename)
                with mock.patch('myflames.connector.MySQLConnection', FakeFactory(review_conn)):
                    body.update(ui.api_response('/api/live/replication/skip/review', body, workspace))
                self.assertTrue(body['review_token'])

                exec_conn, _ = replay('replication', 'mysql-8.4-gtid-error', edit=exec_edit)
                changed_report = rp.read_status(exec_conn)
                changed_c = channel(changed_report)
                changed_plan = changed_c['skip_plan']
                self.assertEqual(changed_plan['identity']['worker_error']['table'], expected_table)
                _verified, refusal = rp.verify_identity(changed_c, changed_plan, rp.check_expect(reviewed_plan['identity']))
                self.assertIsNotNone(refusal)
                self.assertIn('the worker error table', refusal)

                exec_conn2, _ = replay('replication', 'mysql-8.4-gtid-error', edit=exec_edit)
                with mock.patch('myflames.connector.MySQLConnection', FakeFactory(exec_conn2)), \
                        mock.patch.object(privileges, 'read_privileges', return_value=grants):
                    result = ui.api_response('/api/live/replication/skip', body, workspace)
                self.assertEqual(result['status'], 'refused')
                self.assertIn('the worker error table', result['message'])
                self.assertEqual(sent_scripts(exec_conn2), [])


class TestRegistry(unittest.TestCase):

    def setUp(self):
        patch = mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),))
        patch.start()
        self.addCleanup(patch.stop)

    def loop(self, name=''):
        h = LoopHarness([fake_report(0, running='Yes')])
        loop = rp.SkipLoop(NoConn(), name, [1062], 2, poll_s=60, settle_s=0)
        return loop, h

    def test_keyed_by_connection_identity(self):
        registry = rp.SkipLoopRegistry()
        loop, h = self.loop()
        with mock.patch.object(rp, 'read_status', h.read_status):
            started = registry.start('server-a', loop)
            self.assertIn(started['state'], ('starting', 'running'))
            with self.assertRaisesRegex(ValueError, 'already running'):
                registry.start('server-a', self.loop()[0])
            with self.assertRaisesRegex(ValueError, 'another connection'):
                registry.status('server-b', loop.job_id)
            with self.assertRaisesRegex(ValueError, 'another connection'):
                registry.stop('server-b', loop.job_id)
            self.assertEqual(registry.status('server-b')['loops'], [])
            self.assertEqual(len(registry.status('server-a')['loops']), 1)
            other, _ = self.loop()
            registry.start('server-b', other)
            registry.stop('server-a', loop.job_id)
            registry.stop_all()
            loop.join(5)
            other.join(5)
        self.assertEqual(loop.status()['stop_reason'], 'user_stop')
        self.assertEqual(registry.stop('server-a', loop.job_id)['state'], 'stopped')

    def test_a_policy_change_keeps_status_and_stop(self):
        """The identity carries the connection's type and read-only flag
        (dbops.connection_identity); changing them while a loop runs must not
        strand it: status and Stop still answer, a second loop on the channel
        is still refused, and another endpoint still sees nothing."""
        from myflames import dbops
        connection = {'host': 'db1', 'port': 3306, 'user': 'dba', 'profile_id': 'p1'}
        development = dbops.connection_identity(connection, {'type': 'development', 'read_only': False})
        read_only = dbops.connection_identity(connection, {'type': 'development', 'read_only': True})
        production = dbops.connection_identity(connection, {'type': 'production', 'read_only': False})
        other = dbops.connection_identity(dict(connection, host='db2'), {'type': 'development'})
        self.assertNotEqual(development, production)
        registry = rp.SkipLoopRegistry()
        loop, h = self.loop()
        with mock.patch.object(rp, 'read_status', h.read_status):
            registry.start(development, loop)
            for identity in (production, read_only):
                self.assertEqual([j['job_id'] for j in registry.status(identity)['loops']], [loop.job_id])
                self.assertEqual(registry.status(identity, loop.job_id)['job_id'], loop.job_id)
            with self.assertRaisesRegex(ValueError, 'already running'):
                registry.start(production, self.loop()[0])
            self.assertEqual(registry.status(other)['loops'], [])
            with self.assertRaisesRegex(ValueError, 'another connection'):
                registry.stop(other, loop.job_id)
            self.assertIn(registry.stop(read_only, loop.job_id)['state'], ('stopping', 'stopped'))
            loop.join(5)
        self.assertEqual(loop.status()['stop_reason'], 'user_stop')

    def test_a_new_registry_never_resumes(self):
        registry = rp.SkipLoopRegistry()
        self.assertEqual(registry.status('server-a')['loops'], [])
        with self.assertRaisesRegex(ValueError, 'never survive a myflames restart'):
            registry.status('server-a', 'f' * 32)


# ---- workspace API ----------------------------------------------------------------------

class TestEndpoints(ReplicationCase):

    def setUp(self):
        self.store = WorkspaceStore()
        self.workspace = types.SimpleNamespace(store=self.store)
        self.connection = {'host': 'db', 'port': 3306, 'user': 'u', 'password': 'hunter2-not-real'}

    def call(self, path, payload, fixture=None, edit=None):
        payload = dict(payload)
        if path == '/api/live/replication/skip' and isinstance(payload.get('expect'), dict):
            payload['review_token'] = ui._review_tokens(self.workspace).issue('replication_skip',
                ui._review_identity(payload.get('connection', self.connection), self.workspace),
                {k: payload.get(k) for k in ('channel', 'expect', 'statements')})
        conn = None
        factory = FakeFactory(NoConn())
        if fixture:
            conn, _ = replay('replication', fixture, edit=edit)
            factory = FakeFactory(conn)
        with mock.patch('myflames.connector.MySQLConnection', factory), \
                mock.patch('myflames.replication.time.sleep'), mock.patch.object(rp, 'SETTLE_S', 0):
            return ui.api_response(path, dict({'connection': self.connection}, **payload), self.workspace), conn, \
                factory

    def test_paths(self):
        for path in ('/api/live/replication', '/api/live/replication/skip/review',
                     '/api/live/replication/skip-loop/review'):
            self.assertIn(path, ui._CONNECTION_PATHS)
            self.assertNotIn(path, ui._WRITE_PATHS)
        for path in ('/api/live/replication/skip', '/api/live/replication/skip-loop/start'):
            self.assertIn(path, ui._WRITE_PATHS)
            self.assertIn(path, ui._CONNECTION_PATHS)
        for path in ('/api/live/replication/skip-loop/status', '/api/live/replication/skip-loop/stop'):
            self.assertNotIn(path, ui._CONNECTION_PATHS)
            self.assertIn(path, ui._REPLICATION_PATHS)
        for path in ui._REPLICATION_PATHS:
            self.assertNotIn(path, ui._SERVER_VIEW_PATHS)

    def test_status(self):
        report, conn, factory = self.call('/api/live/replication', {}, 'mysql-8.4-healthy')
        self.assertEqual(report['schema_version'], 'replication-1.0')
        self.assertEqual(factory.options['query_timeout'], 30)

    def test_loop_confirmation_carries_receiver_guard_coverage(self):
        for fixture_name, instrument in (('mysql-8.4-gtid-error', 'stage/sql/Checking source version'),
                                          ('mariadb-11.4-error', 'stage/sql/Checking master version')):
            for enabled in (True, False):
                with self.subTest(fixture=fixture_name, enabled=enabled), \
                        mock.patch.object(rp, 'read_receiver_identity',
                                          return_value=((7, instrument, 1),) if enabled else None):
                    report, _, _ = self.call('/api/live/replication', {}, fixture_name)
                plan = next(c['skip_plan'] for c in report['channels'] if c.get('skip_plan'))
                self.assertEqual(plan['receiver_guard'], 'on' if enabled else 'off')
                self.assertEqual(plan['receiver_guard_instrument'], instrument)
                self.assertEqual(plan['receiver_guard_note'], report['receiver_guard_note'])
                self.assertNotIn('loop_review_token', plan)
                self.assertNotIn('review_token', plan)
                self.assertFalse(ui._review_tokens(self.workspace).entries)
                if not enabled:
                    self.assertIn('Receiver reconnects are not detected', plan['receiver_guard_note'])
                    self.assertTrue(plan['receiver_guard_reason'])

    def test_loop_keeps_guard_requested_by_confirmation(self):
        body = {'channel': '', 'codes': [1062], 'max_skips': 1, 'confirmed': True, 'receiver_guard': 'on'}
        body.update(loop_review(self.workspace, self.connection, fake_report(1062), receiver_guard='on', max_skips=1))
        with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=None), \
                mock.patch.object(rp, 'skip_one') as skip:
            started, _, _ = self.call('/api/live/replication/skip-loop/start', body)
            self.addCleanup(self.workspace.replication_loops.stop_all, wait=True)
        self.assertEqual((started['state'], started['job_id'], started['stop_reason']),
                         ('refused', None, 'receiver_unverified'))
        self.assertEqual(self.workspace.replication_loops._jobs, [])
        ui._review_tokens(self.workspace).check(body['review_token'], 'replication_skip_loop',
            ui._review_identity(self.connection, self.workspace), ui._replication_review_details(body, loop=True))
        skip.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'receiver_guard'):
            self.call('/api/live/replication/skip-loop/start', dict(body, receiver_guard='maybe'))

    def plan(self):
        report, _ = status('mysql-8.4-gtid-error')
        return channel(report)['skip_plan']

    def test_single_skip_review_is_on_demand_and_checks_displayed_statements(self):
        plan = self.plan()
        body = {'channel': plan['channel'], 'expect': plan['identity'], 'statements': plan['statements']}
        review, conn, _ = self.call('/api/live/replication/skip/review', body, 'mysql-8.4-gtid-error')
        tokens = ui._review_tokens(self.workspace)
        tokens.check(review['review_token'], 'replication_skip',
                     ui._review_identity(self.connection, self.workspace), body)
        self.assertFalse(any(rp.SKIP_TAG in s for s, _flags in conn.calls))
        entries = dict(tokens.entries)
        with self.assertRaisesRegex(ValueError, 'statements changed'):
            self.call('/api/live/replication/skip/review', dict(body, statements=['DROP TABLE unreviewed']),
                      'mysql-8.4-gtid-error')
        self.assertEqual(dict(tokens.entries), entries)

    def test_skip_policy_and_confirmation(self):
        plan = self.plan()
        body = {'channel': '', 'expect': plan['identity'], 'statements': plan['statements']}
        result, _, factory = self.call('/api/live/replication/skip', body)
        self.assertEqual(result['status'], 'needs_confirmation')
        self.assertIsNone(factory.options)
        self.connection['read_only'] = True
        result, _, factory = self.call('/api/live/replication/skip', dict(body, confirmed=True))
        self.assertEqual(result['status'], 'refused')
        self.assertIsNone(factory.options, 'read-only refuses before opening a connection')
        del self.connection['read_only']
        result, conn, factory = self.call('/api/live/replication/skip', dict(body, confirmed=True),
                                          'mysql-8.4-gtid-skip')
        self.assertEqual(result['status'], 'skipped')
        self.assertEqual(len(sent_scripts(conn)), 1)
        records = self.records()
        self.assertEqual([(r['status'], r['outcome'], r['surface']) for r in records],
                         [('ok', 'skipped', 'ui'), ('refused', 'read_only', 'ui'),
                          ('refused', 'needs_confirmation', 'ui')])
        self.assertNotIn('hunter2', json.dumps(records))

    def test_skip_bad_input(self):
        for body in ({'channel': 1}, {'channel': '', 'expect': {}}, {'channel': '', 'expect': self.plan()['identity'],
                                                                     'statements': 'x'}):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    self.call('/api/live/replication/skip', body)

    def test_saved_password_only_after_the_policy(self):
        profile = self.store.save('profile', {'name': 'ro', 'host': 'db', 'port': 3306, 'user': 'u',
                                              'read_only': True})
        self.connection = {'profile_id': profile['id'], 'host': 'db', 'port': 3306, 'user': 'u'}
        plan = self.plan()
        with mock.patch.object(self.store, 'connection_with_saved_password') as saved:
            result, _, factory = self.call('/api/live/replication/skip', {
                'channel': '', 'expect': plan['identity'], 'statements': plan['statements'], 'confirmed': True})
        self.assertEqual(result['status'], 'refused')
        saved.assert_not_called()

    def test_loop_start_status_stop(self):
        body = {'channel': '', 'codes': [1062], 'max_skips': 2, 'poll_s': 60}
        result, _, factory = self.call('/api/live/replication/skip-loop/start', body)
        self.assertEqual(result['state'], 'needs_confirmation')
        self.connection['read_only'] = True
        result, _, factory = self.call('/api/live/replication/skip-loop/start', dict(body, confirmed=True))
        self.assertEqual(result['state'], 'refused')
        self.assertIsNone(factory.options)
        del self.connection['read_only']
        with self.assertRaises(ValueError):
            self.call('/api/live/replication/skip-loop/start', dict(body, codes=[], confirmed=True))
        h = LoopHarness([fake_report(1062)])
        body.update(loop_review(self.workspace, self.connection, h.reports[0], poll_s=60))
        def skip(*args, **kwargs):
            h.reports.append(fake_report(0, running='Yes'))
            return h.skip_one(*args, **kwargs)
        with mock.patch.object(rp, 'read_status', h.read_status), mock.patch.object(rp, 'skip_one', skip):
            started, _, factory = self.call('/api/live/replication/skip-loop/start', dict(body, confirmed=True),
                                            'mysql-8.4-healthy')
            self.assertEqual(factory.options['query_timeout'], 30)
            job = started['job_id']
            listing, _, _ = self.call('/api/live/replication/skip-loop/status', {})
            self.assertEqual([loop['job_id'] for loop in listing['loops']], [job])
            other = dict(self.connection, port=3307)
            with self.assertRaisesRegex(ValueError, 'another connection'):
                ui.api_response('/api/live/replication/skip-loop/stop', {'connection': other, 'job_id': job},
                                self.workspace)
            stopped, _, _ = self.call('/api/live/replication/skip-loop/stop', {'job_id': job})
            self.assertIn(stopped['state'], ('stopping', 'stopped'))
            self.workspace.replication_loops.stop_all()
            for key, loop in self.workspace.replication_loops._jobs:
                loop.join(5)
        final, _, _ = self.call('/api/live/replication/skip-loop/status', {'job_id': job})
        self.assertEqual(final['stop_reason'], 'user_stop', final)
        self.assertEqual([(r['status'], r['outcome']) for r in self.records()],
                         [('refused', 'unsent'), ('refused', 'read_only'), ('refused', 'needs_confirmation')])

    def test_loop_registry_rechecks_current_group_before_status_or_stop(self):
        profile = self.store.save('profile', {'name': 'replica', 'host': 'db', 'port': 3306, 'user': 'u'})
        self.store.save_connection_group('before', [profile['id']])
        plain = dict(self.connection, profile_id=profile['id'])
        grouped = dict(plain, group_name='before')
        registry = ui._replication_loops(self.workspace)
        loop = rp.SkipLoop(NoConn(), '', [1062], 2, poll_s=60)
        # Register the real loop without startup reads or a worker.
        with mock.patch.object(loop, 'prepare', return_value=True), \
                mock.patch.object(loop, 'start'):
            started = registry.start(dbops.connection_identity(plain), loop)
        self.assertEqual(started['job_id'], loop.job_id)

        def call(route, connection, job_id=None):
            body = {'connection': connection}
            if job_id is not None:
                body['job_id'] = job_id
            return ui.api_response('/api/live/replication/skip-loop/' + route, body, self.workspace)

        with mock.patch('myflames.connector.MySQLConnection',
                        side_effect=AssertionError('registry must not connect')), \
                mock.patch.object(self.store, 'connection_with_saved_password',
                                  side_effect=AssertionError('registry must not load credentials')), \
                mock.patch.object(loop, 'stop', wraps=loop.stop) as stop:
            self.assertEqual([j['job_id'] for j in call('status', grouped)['loops']], [loop.job_id])
            # An external store edit leaves the caller's endpoint unchanged.
            # Endpoint equality must not authorize its revoked group claim.
            self.store.save_connection_group('after', [profile['id']])
            for claim in ('before', '', 'unrelated', 17, {}, 'bad\x00group'):
                stale = dict(plain, group_name=claim)
                with self.subTest(claim=claim):
                    listing = call('status', stale)
                    self.assertEqual(listing['schema_version'], 'replication-skip-loop-1.0')
                    self.assertEqual(listing['loops'], [])
                    for route in ('status', 'stop'):
                        with self.assertRaises(ValueError):
                            call(route, stale, loop.job_id)
            stop.assert_not_called()
            self.assertFalse(loop._stop_event.is_set())

            # Both the new group and a plain open still own this endpoint.
            for allowed in (dict(plain, group_name='after'), plain):
                with self.subTest(allowed=allowed):
                    self.assertEqual([j['job_id'] for j in call('status', allowed)['loops']], [loop.job_id])
                    self.assertEqual(call('status', allowed, loop.job_id)['job_id'], loop.job_id)
                    self.assertEqual(call('stop', allowed, loop.job_id)['job_id'], loop.job_id)
            self.assertEqual(stop.call_count, 2)

            # Deletion revokes the group route, but keeps plain cancellation
            # available just as it was before group consent was enforced.
            self.store.delete('profile', profile['id'])
            stop.reset_mock()
            deleted = dict(plain, group_name='after')
            self.assertEqual(call('status', deleted)['loops'], [])
            for route in ('status', 'stop'):
                with self.assertRaises(ValueError):
                    call(route, deleted, loop.job_id)
            stop.assert_not_called()
            self.assertEqual(call('status', plain, loop.job_id)['job_id'], loop.job_id)
            self.assertEqual(call('stop', plain, loop.job_id)['job_id'], loop.job_id)
            stop.assert_called_once_with()


class TestLoopReviewBinding(ReplicationCase):
    """Review tokens bind the replica before startup adopts any baseline."""

    def setUp(self):
        self.fresh_store()
        self.workspace = types.SimpleNamespace(store=self.store)
        self.connection = {'host': 'db', 'port': 3306, 'user': 'u', 'password': 'hunter2-not-real'}

    def reviewed(self, fixture_name='mysql-8.4-gtid-error'):
        conn, _ = replay('replication', fixture_name)
        with mock.patch('myflames.connector.MySQLConnection', FakeFactory(conn)):
            report = ui.api_response('/api/live/replication', {'connection': self.connection}, self.workspace)
        plan = next(c['skip_plan'] for c in report['channels'] if (c.get('skip_plan') or {}).get('available'))
        body = {'connection': dict(self.connection), 'channel': plan['channel'], 'codes': [1062],
                'max_skips': 2, 'max_minutes': 1, 'confirmed': True,
                'expect': {'engine': plan['engine'], 'server_identity': dict(plan['identity']['server_identity'])},
                'first_failure': json.loads(json.dumps(plan['identity'])), 'statements': list(plan['statements']),
                'receiver_guard': plan['receiver_guard']}
        conn, _ = replay('replication', fixture_name)
        with mock.patch('myflames.connector.MySQLConnection', FakeFactory(conn)):
            body.update(ui.api_response('/api/live/replication/skip-loop/review', body, self.workspace))
        return report, plan, body

    def assert_unsent_audit(self):
        records = self.records()
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]['status'], records[0]['outcome']), ('refused', 'unsent'))
        self.assertEqual(records[0]['operation'], rp.OPERATION_LOOP)
        self.assertTrue(records[0]['finished_at'])
        self.assertNotIn('hunter2-not-real', json.dumps(records))

    def test_same_second_worker_error_at_different_fraction_invalidates_review(self):
        def set_times(worker_ts, status_ts='261206 15:18:29'):
            def edit(sql, text, n):
                if not isinstance(text, str):
                    return text
                if 'STATUS' in sql and '<resultset' in text:
                    text = re.sub(r'(<field name="Last_SQL_Error_Timestamp">).*?(</field>)',
                                  r'\g<1>%s\g<2>' % status_ts, text)
                if 'replication_applier_status_by_worker' in sql:
                    rows = [line.split('\t') for line in text.splitlines()]
                    for row in rows:
                        if len(row) > 4 and row[2] not in ('0', 'NULL'):
                            row[4] = worker_ts
                    text = '\n'.join('\t'.join(row) for row in rows) + '\n'
                return text
            return edit

        first_ts = '2026-12-06 15:18:29.123456'
        second_ts = '2026-12-06 15:18:29.654321'
        r1, _ = status('mysql-8.4-gtid-error', edit=set_times(first_ts))
        c1 = channel(r1)
        plan1 = c1['skip_plan']
        self.assertEqual(c1['failure']['timestamp'], '2026-12-06 15:18:29')
        self.assertEqual(plan1['error']['timestamp'], '2026-12-06 15:18:29')
        self.assertEqual(plan1['identity']['last_sql_error_timestamp'], '261206 15:18:29')
        self.assertEqual(plan1['identity']['worker_error']['timestamp'], first_ts)

        body = {'connection': dict(self.connection), 'channel': plan1['channel'], 'codes': [1062],
                'max_skips': 2, 'max_minutes': 1, 'confirmed': True,
                'expect': {'engine': plan1['engine'], 'server_identity': dict(plan1['identity']['server_identity'])},
                'first_failure': json.loads(json.dumps(plan1['identity'])), 'statements': list(plan1['statements']),
                'receiver_guard': 'off'}
        conn1, _ = replay('replication', 'mysql-8.4-gtid-error', edit=set_times(first_ts))
        with mock.patch('myflames.connector.MySQLConnection', FakeFactory(conn1)):
            body.update(ui.api_response('/api/live/replication/skip-loop/review', body, self.workspace))
        self.assertTrue(body['review_token'])

        r2, _ = status('mysql-8.4-gtid-error', edit=set_times(second_ts))
        c2 = channel(r2)
        plan2 = c2['skip_plan']
        self.assertEqual(c2['failure']['timestamp'], '2026-12-06 15:18:29')
        self.assertEqual(plan2['identity']['worker_error']['timestamp'], second_ts)
        _verified, refusal = rp.verify_identity(c2, plan2, rp.check_expect(plan1['identity']))
        self.assertIsNotNone(refusal)
        self.assertIn('the worker error time', refusal)
        self.assertIn(second_ts, refusal)
        loop_refusal = rp.loop_failure_problem(r2, body['channel'], body['first_failure'], body['statements'])
        self.assertIsNotNone(loop_refusal)
        self.assertIn('the worker error time', loop_refusal)

        # Status timestamp spellings are also compared raw without normalization.
        normalized_expect = json.loads(json.dumps(plan1['identity']))
        normalized_expect['last_sql_error_timestamp'] = '2026-12-06 15:18:29'
        _verified, status_refusal = rp.verify_identity(c1, plan1, rp.check_expect(normalized_expect))
        self.assertIsNotNone(status_refusal)
        self.assertIn('the error time', status_refusal)

    def test_loop_target_identity_does_not_coerce_reviewed_json_types(self):
        identity = {'server_id': '1', 'hostname': 'replica', 'port': '3306',
                    'wsrep_on': 'OFF', 'wsrep_disconnected_provider': True}
        for field, reviewed, current in (('wsrep_disconnected_provider', True, 1),
                                         ('wsrep_disconnected_provider', True, 1.0),
                                         ('evidence', [{'value': 1}], [{'value': 1.0}])):
            for fallback in (False, True):
                with self.subTest(field=field, kind=type(current).__name__, fallback=fallback):
                    expect = rp.check_loop_expect({'engine': 'mariadb',
                                                   'server_identity': dict(identity, **{field: reviewed})})
                    report = {'available': True, 'engine': 'mariadb', 'settings': {}}
                    target = report['settings'] if fallback else report
                    target['server_identity'] = json.loads(json.dumps(expect['server_identity']))
                    self.assertIsNone(rp.loop_target_problem(report, expect))
                    target['server_identity'][field] = current
                    problem = rp.loop_target_problem(report, expect)
                    self.assertIsNotNone(problem)
                    self.assertIn('Nothing was sent', problem)

    def test_invalid_review_refuses_before_password_lookup_or_login(self):
        for changed in ('missing_token', 'forged_token', 'skip_token', 'connection', 'channel',
                        'identity', 'engine', 'receiver_guard', 'missing_expect', 'empty_identity'):
            with self.subTest(changed=changed):
                self.fresh_store()
                self.workspace = types.SimpleNamespace(store=self.store)
                _report, plan, body = self.reviewed()
                if changed == 'missing_token':
                    body.pop('review_token')
                elif changed == 'forged_token':
                    body['review_token'] = 'forged'
                elif changed == 'skip_token':
                    body['review_token'] = ui._review_tokens(self.workspace).issue('replication_skip',
                        ui._review_identity(self.connection, self.workspace),
                        {'channel': plan['channel'], 'expect': plan['identity'], 'statements': plan['statements']})
                elif changed == 'connection':
                    body['connection']['port'] = 3307
                elif changed == 'channel':
                    body['channel'] = 'other'
                elif changed == 'identity':
                    body['expect']['server_identity']['server_uuid'] = U
                elif changed == 'engine':
                    body['expect']['engine'] = 'readyset'
                elif changed == 'receiver_guard':
                    body['receiver_guard'] = 'off' if body['receiver_guard'] == 'on' else 'on'
                elif changed == 'missing_expect':
                    body.pop('expect')
                elif changed == 'empty_identity':
                    body['expect']['server_identity'] = {}
                with mock.patch('myflames.connector.MySQLConnection') as connect, \
                        mock.patch.object(ui, '_with_saved_password') as password, \
                        mock.patch.object(rp, 'read_status') as read:
                    with self.assertRaises(ValueError):
                        ui.api_response('/api/live/replication/skip-loop/start', body, self.workspace)
                connect.assert_not_called()
                password.assert_not_called()
                read.assert_not_called()
                self.assert_unsent_audit()

    def test_changed_target_refuses_at_every_startup_read(self):
        for fixture_name in ('mysql-8.4-gtid-error', 'mariadb-11.4-error'):
            for phase in ('preflight', 'start', 'first_iteration'):
                with self.subTest(fixture=fixture_name, phase=phase):
                    self.fresh_store()
                    self.workspace = types.SimpleNamespace(store=self.store)
                    report, _plan, body = self.reviewed(fixture_name)
                    changed = json.loads(json.dumps(report))
                    target = dict(body['expect']['server_identity'])
                    target.update({'server_uuid': U} if report['engine'] == 'mysql' else {'server_id': '17'})
                    changed['server_identity'] = target
                    changed['settings']['server_identity'] = target
                    before = {'preflight': 0, 'start': 1, 'first_iteration': 2}[phase]
                    conn = TestReviewGateSurfaces.connection()
                    with mock.patch('myflames.connector.MySQLConnection', return_value=conn), \
                            mock.patch.object(rp, 'read_status', side_effect=[report] * before + [changed]), \
                            mock.patch.object(rp, 'skip_one') as skip, \
                            mock.patch.object(rp.threading, 'Thread') as thread:
                        # Run a would-be worker immediately so the boundary is
                        # deterministic and no background thread survives a test.
                        thread.return_value.start.side_effect = lambda: thread.call_args[1]['target']()
                        if phase == 'preflight':
                            with self.assertRaisesRegex(ValueError, 'Nothing was sent'):
                                ui.api_response('/api/live/replication/skip-loop/start', body, self.workspace)
                        else:
                            result = ui.api_response('/api/live/replication/skip-loop/start', body, self.workspace)
                            self.assertEqual((result['state'], result['stop_reason'], result['skips_done']),
                                             ('refused' if phase == 'start' else 'stopped', 'config_changed', 0))
                        if phase != 'first_iteration':
                            thread.assert_not_called()
                    skip.assert_not_called()
                    conn.run_write.assert_not_called()
                    conn.run.assert_not_called()
                    conn.close.assert_called_once_with()
                    self.assert_unsent_audit()

    def test_changed_first_failure_preserves_review_and_sends_nothing(self):
        report, _plan, body = self.reviewed()
        # A valid node cannot authorize a replacement for the displayed failure.
        current = json.loads(json.dumps(report))
        current['channels'][0]['sql']['error']['errno'] = 1032
        current['channels'][0]['sql']['error']['message'] = current['channels'][0]['sql']['error']['message'].replace(U + ':13', U + ':999')
        current['channels'][0]['worker'] = {}
        current['channels'][0]['failing_gtid'] = U + ':999'
        replan(current)
        conn = TestReviewGateSurfaces.connection()
        with mock.patch('myflames.connector.MySQLConnection', return_value=conn), \
                mock.patch.object(rp, 'read_status', return_value=current), \
                mock.patch.object(rp, 'skip_one') as skip, \
                mock.patch.object(rp.threading, 'Thread') as thread:
            thread.return_value.start.side_effect = lambda: thread.call_args[1]['target']()
            with self.assertRaisesRegex(ValueError, 'changed since you confirmed'):
                ui.api_response('/api/live/replication/skip-loop/start', body, self.workspace)
            thread.assert_not_called()
        skip.assert_not_called()
        conn.run_write.assert_not_called()
        conn.close.assert_called_once_with()
        ui._review_tokens(self.workspace).check(body['review_token'], 'replication_skip_loop',
            ui._review_identity(self.connection, self.workspace), ui._replication_review_details(body, loop=True))
        self.assertEqual([r['status'] for r in self.records()], ['refused'])


class TestReadOnlyText(unittest.TestCase):

    def test_plural(self):
        self.assertIn('these 2 statements were not sent',
                      dbops.decide(dbops.classify('SET GLOBAL a = 1; START REPLICA'), 'production', True)['text'])
        self.assertIn('this statement was not sent', dbops.decide(dbops.classify('KILL 5'), 'production', True)['text'])


class TestReviewGateRegressions(ReplicationCase):
    """Safety boundaries use real plans/audits and synthetic status transitions.

    Database reads and the clock are injected; no test connects to a server or
    waits for replication. The grants parser and permission decision stay real.
    """

    def setUp(self):
        from myflames import privileges
        self.privileges = privileges
        self.grants = mock.patch.object(privileges, 'read_privileges',
                                        return_value=privileges.parse_grants([], checked=False))
        self.read_grants = self.grants.start()
        self.addCleanup(self.grants.stop)

    @staticmethod
    def copy(value):
        return json.loads(json.dumps(value))

    @staticmethod
    def connection():
        conn = _write_mock()
        conn.run.return_value = ''
        return conn

    def loop(self, conn, clock, **kwargs):
        options = {'clock': clock.monotonic, 'sleep': clock.sleep, 'settle_s': 0,
                   'poll_s': 1, 'max_skips': 1}
        options.update(kwargs)
        return rp.SkipLoop(conn, '', [1062], **options)

    def test_changed_plan_refusal_audits_reviewed_sql_instead_of_fresh_sql(self):
        reviewed = rp.plan_skip(fake_report(1062, gtid=U + ':1'), '')
        current = fake_report(1062, gtid=U + ':2')
        conn = self.connection()
        result = rp.skip_one(conn, '', reviewed['identity'], audit=self.audit(), confirmed=True,
                             statements=reviewed['statements'], settle_s=0, status_reader=lambda _conn: current)
        self.assertEqual(result['status'], 'refused', result)
        conn.run_write.assert_not_called()
        (record,) = self.records()
        self.assertEqual(record['statements'], rp._tagged(reviewed['statements']))

    def test_counter_requires_complete_relay_evidence_on_both_engines(self):
        for fixture_name, name in (('mysql-8.4-filepos-error', ''), ('mariadb-11.4-error', 'src1')):
            report, _ = status(fixture_name)
            confirmed = rp.plan_skip(report, name)['identity']
            for incomplete in (None, {}, dict(channel(report, name)['relay'], complete=False)):
                with self.subTest(engine=report['engine'], relay=incomplete):
                    current = self.copy(report)
                    channel(current, name)['relay'] = incomplete
                    replan(current)
                    plan = rp.plan_skip(current, name)
                    self.assertFalse(plan['available'], 'An unproved counter target must never be planned.')
                    conn = self.connection()
                    with mock.patch.object(rp, 'read_status', return_value=current):
                        result = rp.skip_one(conn, name, confirmed, confirmed=True, settle_s=0)
                    self.assertEqual(result['status'], 'refused')
                    conn.run.assert_not_called()

    def test_expect_requires_every_identity_source_and_position_key(self):
        expect = rp.plan_skip(fake_report(1062), '')['identity']
        self.assertEqual(rp.check_expect(expect), expect)
        cases = [(None, key) for key in expect]
        cases += [('source', key) for key in ('host', 'port', 'uuid')]
        cases += [('position', key) for key in ('relay_log_file', 'relay_log_pos', 'exec_file', 'exec_pos')]
        for group, key in cases:
            with self.subTest(group=group, missing=key):
                truncated = self.copy(expect)
                del (truncated[group] if group else truncated)[key]
                with self.assertRaises(ValueError):
                    rp.check_expect(truncated)

    def test_expect_requires_a_valid_gtid_or_a_complete_file_position_target(self):
        expect = rp.plan_skip(fake_report(1062), '')['identity']
        for gtid in (None, '', 'not-a-gtid', U + ':0', U + ':1-4'):
            with self.subTest(gtid=gtid):
                malformed = self.copy(expect)
                malformed['gtid'] = gtid
                malformed['position'] = dict.fromkeys(expect['position'])
                malformed['position']['exec_pos'] = 4
                with self.assertRaises(ValueError):
                    rp.check_expect(malformed)
        report, _ = status('mysql-8.4-filepos-error')
        file_target = rp.plan_skip(report, '')['identity']
        self.assertEqual(rp.check_expect(file_target), file_target)
        for key in ('relay_log_file', 'relay_log_pos', 'exec_file', 'exec_pos'):
            with self.subTest(null_position=key):
                malformed = self.copy(file_target)
                malformed['position'][key] = None
                with self.assertRaises(ValueError):
                    rp.check_expect(malformed)
        maria, _ = status('mariadb-11.4-error')
        maria_target = rp.plan_skip(maria, 'src1')['identity']
        self.assertEqual(rp.check_expect(maria_target), maria_target)

    def test_explicit_null_identity_values_are_compared(self):
        report = fake_report(1062)
        expect = rp.plan_skip(report, '')['identity']
        for field in ('timestamp', 'source_uuid'):
            with self.subTest(field=field):
                current = self.copy(report)
                if field == 'timestamp':
                    channel(current)['sql']['error']['timestamp'] = '261015 10:00:00'
                else:
                    channel(current)['source']['uuid'] = U
                conn = self.connection()
                with mock.patch.object(rp, 'read_status', return_value=current):
                    result = rp.skip_one(conn, '', expect, confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'refused')
                self.assertIn('changed', result['message'])
                conn.run.assert_not_called()

    def test_verify_identity_preserves_json_field_types(self):
        for group, key in (('server_identity', 'version'), (None, 'last_sql_errno'),
                           ('position', 'exec_pos'), ('source', 'server_id'), ('worker_error', 'errno')):
            for current, reviewed in ((True, 1), (1, '1'), (1, 1.0)):
                with self.subTest(group=group, key=key, kind=type(reviewed).__name__, current=current):
                    report = fake_report(1062)
                    plan = rp.plan_skip(report, '')
                    parent = plan['identity'].setdefault(group, {}) if group else plan['identity']
                    parent[key] = current
                    expect = self.copy(plan['identity'])
                    (expect[group] if group else expect)[key] = reviewed
                    _verified, problem = rp.verify_identity(channel(report), plan, expect)
                    self.assertIsNotNone(problem)
                    self.assertIn('Nothing was sent', problem)
                    _verified, problem = rp.verify_identity(channel(report), plan, self.copy(plan['identity']))
                    self.assertIsNone(problem, 'an unchanged JSON copy still matches')

    def test_unreadable_after_state_is_unverified_in_result_and_audit(self):
        report = fake_report(1062)
        expect = rp.plan_skip(report, '')['identity']
        unavailable = dict(fake_report(0, running='Yes'), available=False, message='Status denied.')
        missing = dict(fake_report(0, running='Yes'), channels=[])
        for after in (ConnectorError('ERROR 2013 (HY000): Lost connection'), unavailable, missing):
            with self.subTest(after=type(after).__name__, available=after.get('available')
                              if isinstance(after, dict) else None):
                self.fresh_store()
                conn = self.connection()

                def read(_conn):
                    if not conn.run.called:
                        return report
                    if isinstance(after, Exception):
                        raise after
                    return after

                with mock.patch.object(rp, 'read_status', side_effect=read):
                    result = rp.skip_one(conn, '', expect, audit=self.audit(), confirmed=True, settle_s=0)
                self.assertEqual(conn.run.call_count, 1)
                self.assertEqual(result['status'], 'unverified')
                self.assertIsNone((result.get('after') or {}).get('passed'))
                self.assertEqual([(r['status'], r['outcome']) for r in self.records()],
                                 [('unknown', 'unverified')])
                self.assertNotIn('The skipped transaction is missing on this replica now', result['message'])

    def test_grants_preflight_requires_whole_script_privileges_before_any_statement(self):
        cases = (('mysql-8.4-gtid-error', '', 'SESSION_VARIABLES_ADMIN'),
                 ('mysql-8.4-filepos-error', '', 'SYSTEM_VARIABLES_ADMIN'),
                 ('mariadb-11.4-error', 'src1', 'REPLICATION SLAVE ADMIN'))
        for fixture_name, name, grant in cases:
            with self.subTest(fixture=fixture_name):
                report, _ = status(fixture_name)
                plan = rp.plan_skip(report, name)
                self.read_grants.return_value = self.privileges.parse_grants(
                    ['GRANT %s ON *.* TO `operator`@`%%`' % grant], engine=report['engine'],
                    version=report['server_version'])
                action = 'skip_gtid' if plan['method'] == 'empty_gtid_transaction' else 'skip_counter'
                self.assertIs(self.privileges.can(self.read_grants.return_value, action)['allowed'], False)
                conn = self.connection()
                with mock.patch.object(rp, 'read_status', return_value=report):
                    result = rp.skip_one(conn, name, plan['identity'], confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'denied')
                self.assertTrue(self.read_grants.called)
                conn.run.assert_not_called()

    def test_mariadb_super_only_is_unknown_and_defers_to_the_server(self):
        """The existing grant model cannot resolve legacy SUPER's split grants."""
        report, _ = status('mariadb-11.4-error')
        plan = rp.plan_skip(report, 'src1')
        self.read_grants.return_value = self.privileges.parse_grants(
            ['GRANT SUPER ON *.* TO `operator`@`%`'], engine='mariadb', version=report['server_version'])
        permission = self.privileges.can(self.read_grants.return_value, 'skip_counter')
        self.assertEqual(permission['state'], 'unknown')
        self.assertIsNone(permission['allowed'])
        conn = self.connection()
        conn.run.side_effect = ConnectorError(
            'ERROR 1227 (42000) at line 3: Access denied; you need the REPLICATION SLAVE ADMIN privilege')
        with mock.patch.object(rp, 'read_status', return_value=report):
            result = rp.skip_one(conn, 'src1', plan['identity'], confirmed=True, settle_s=0)
        self.assertEqual(conn.run.call_count, 1, 'Unknown privileges must defer the decision to the server.')
        self.assertIsNone(result['privilege_check']['allowed'])
        self.assertEqual(result['status'], 'denied')
        self.assertIn('REPLICATION SLAVE ADMIN', result['message'])

    def test_tagged_gtid_requires_the_tag_privilege_before_any_statement(self):
        report = fake_report(1062, gtid=U + ':orders:4')
        plan = rp.plan_skip(report, '')
        self.read_grants.return_value = self.privileges.parse_grants([
            'GRANT SESSION_VARIABLES_ADMIN, REPLICATION_SLAVE_ADMIN ON *.* TO `operator`@`%`'])
        conn = self.connection()
        with mock.patch.object(rp, 'read_status', return_value=report):
            result = rp.skip_one(conn, '', plan['identity'], confirmed=True, settle_s=0)
        self.assertEqual(result['status'], 'denied')
        self.assertIn('TRANSACTION_GTID_TAG', result['message'])
        conn.run.assert_not_called()

    def test_loop_rechecks_read_only_and_connection_type_before_sending(self):
        initial = dbops.decide(dbops.classify('START REPLICA SQL_THREAD'), 'development', False)
        for ctype, read_only in (('development', True), ('production', False)):
            with self.subTest(type=ctype, read_only=read_only):
                conn, clock = self.connection(), FakeTime()
                current = [initial]
                changed = dbops.decide(dbops.classify('START REPLICA SQL_THREAD'), ctype, read_only)

                def read(_conn):
                    current[0] = changed
                    return fake_report(1062)

                loop = self.loop(conn, clock, decision=initial, decision_reader=lambda: current[0])
                with mock.patch.object(rp, 'read_status', side_effect=read):
                    final = loop.run()
                self.assertEqual((final['stop_reason'], final['skips_done']), ('policy_changed', 0))
                conn.run.assert_not_called()

    def test_stop_or_deadline_during_audit_attempt_finishes_record_as_unsent(self):
        for boundary in ('stop', 'deadline'):
            with self.subTest(boundary=boundary):
                self.fresh_store()
                conn, clock = self.connection(), FakeTime()
                audit = self.audit(rp.OPERATION_LOOP)
                loop = self.loop(conn, clock, audit_factory=lambda: audit, max_duration_s=1)
                original_attempt = audit.attempt

                def attempt(*args, **kwargs):
                    audit_id = original_attempt(*args, **kwargs)
                    if boundary == 'stop':
                        loop.stop()
                    else:
                        clock.now += 1
                    return audit_id

                with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)), \
                        mock.patch.object(audit, 'attempt', side_effect=attempt):
                    final = loop.run()
                self.assertEqual(final['stop_reason'], 'user_stop' if boundary == 'stop' else 'duration')
                self.assertEqual(final['skips_done'], 0)
                conn.run.assert_not_called()
                self.assertTrue(audit.finished)
                records = self.records()
                self.assertEqual(len(records), 1)
                self.assertNotEqual(records[0]['status'], 'pending')
                self.assertEqual(records[0]['outcome'], 'unsent')

    def test_stop_or_deadline_during_audit_factory_never_sends(self):
        for boundary in ('stop', 'deadline'):
            with self.subTest(boundary=boundary):
                self.fresh_store()
                conn, clock = self.connection(), FakeTime()
                audit = self.audit(rp.OPERATION_LOOP)
                holder = {}

                def factory():
                    if boundary == 'stop':
                        holder['loop'].stop()
                    else:
                        clock.now += 1
                    return audit

                loop = self.loop(conn, clock, audit_factory=factory, max_duration_s=1)
                holder['loop'] = loop
                with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)):
                    final = loop.run()
                self.assertEqual(final['stop_reason'], 'user_stop' if boundary == 'stop' else 'duration')
                self.assertEqual(final['skips_done'], 0)
                conn.run.assert_not_called()
                self.assertTrue(audit.finished)
                records = self.records()
                self.assertEqual(len(records), 1)
                self.assertNotEqual(records[0]['status'], 'pending')
                self.assertEqual(records[0]['outcome'], 'unsent')

    def test_failed_progress_takes_priority_over_the_one_skip_cap(self):
        conn, clock = self.connection(), FakeTime()
        loop = self.loop(conn, clock)
        with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)):
            final = loop.run()
        self.assertEqual(conn.run.call_count, 1)
        self.assertEqual((final['stop_reason'], final['skips_done']), ('no_progress', 1))
        self.assertTrue(final['needs_attention'])
        self.assertIs(final['skips'][0]['passed'], False)

    def test_connector_error_during_loop_write_is_connection_lost(self):
        conn, clock = self.connection(), FakeTime()
        conn.run.side_effect = ConnectorError('ERROR 2013 (HY000): Lost connection to server during query')
        loop = self.loop(conn, clock, audit_factory=lambda: self.audit(rp.OPERATION_LOOP))
        with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)):
            final = loop.run()
        self.assertEqual(conn.run.call_count, 1)
        self.assertEqual((final['stop_reason'], final['skips_done']), ('connection_lost', 0))
        self.assertEqual(self.records()[0]['status'], 'unknown')

    def test_supplied_report_never_bypasses_a_fresh_identity_read(self):
        confirmed = fake_report(1062)
        plan = rp.plan_skip(confirmed, '')
        for changed in (fake_report(1062, gtid=U + ':2'), fake_report(1062, source='other'), fake_report(1032)):
            with self.subTest(identity=rp.plan_skip(changed, '')['identity']):
                conn = self.connection()
                with mock.patch.object(rp, 'read_status', return_value=changed) as read:
                    result = rp.skip_one(conn, '', plan['identity'], report=confirmed, confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'refused')
                read.assert_called_once()
                self.assertIsInstance(read.call_args[0][0], dbops.TargetEvidenceConnection)
                self.assertIs(read.call_args[0][0].connection, conn)
                conn.run.assert_not_called()

    def test_loop_checks_source_and_selected_error_on_its_final_fresh_read(self):
        initial = fake_report(1062)
        for changed, reason_key in ((fake_report(1062, source='other'), 'config_changed'),
                                    (fake_report(1032), 'unselected_error')):
            with self.subTest(reason=reason_key):
                conn, clock = self.connection(), FakeTime()
                loop = self.loop(conn, clock)
                with mock.patch.object(rp, 'read_status', side_effect=[initial, changed]):
                    final = loop.run()
                self.assertEqual((final['stop_reason'], final['skips_done']), (reason_key, 0))
                conn.run.assert_not_called()

    def test_loop_fresh_guard_skips_root_failure_from_recorded_3030(self):
        # MySQL's preserve-commit-order workers can report 3030 above 1062.
        # Keep skip_one real: the earlier LoopHarness test replaces this guard.
        report, _ = status('mysql-8.4-mta-3030-error')
        after = self.copy(report)
        channel(after)['position']['executed_gtid_set'] = TestWorkerStoppedBehindAFailure.U3 + ':1-15'
        conn, clock = self.connection(), FakeTime()
        loop = self.loop(conn, clock)
        with mock.patch.object(rp, 'read_status', side_effect=[report, report, report, after]), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=None):
            final = loop.run()
        self.assertEqual((final['stop_reason'], final['skips_done']), ('max_skips', 1), final)
        self.assertEqual(final['skips'][0]['errno'], 1062)
        self.assertEqual(final['skips'][0]['gtid'], TestWorkerStoppedBehindAFailure.U3 + ':15')
        sent = '\n'.join(call[0][0] for call in conn.run.call_args_list)
        self.assertIn("SET GTID_NEXT = '%s:15'" % TestWorkerStoppedBehindAFailure.U3, sent)
        self.assertNotIn(':16', sent)

    def test_loop_fresh_guard_stops_when_only_3030_remains(self):
        report, _ = status('mysql-8.4-mta-3030-error')
        fresh = self.copy(report)
        channel(fresh)['worker']['error'] = {'errno': 3030, 'message': 'Earlier worker stopped'}
        channel(fresh)['worker']['failed'] = [{'worker_id': 2, 'errno': 3030, 'message': 'Earlier worker stopped',
                                               'timestamp': None, 'applying_transaction': None}]
        replan(fresh)
        self.assertIsNone(rp.effective_error(channel(fresh)))
        conn, clock = self.connection(), FakeTime()
        loop = self.loop(conn, clock)
        with mock.patch.object(rp, 'read_status', side_effect=[report, fresh]), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=None):
            final = loop.run()
        self.assertEqual((final['stop_reason'], final['skips_done']), ('refused', 0), final)
        self.assertIn('cannot tell which transaction', final['error'])
        conn.run.assert_not_called()

    def test_policy_change_during_audit_attempt_is_checked_at_the_send_boundary(self):
        initial = dbops.decide(dbops.classify('START REPLICA SQL_THREAD'), 'development', False)
        for ctype, read_only in (('development', True), ('production', False)):
            with self.subTest(type=ctype, read_only=read_only):
                self.fresh_store()
                conn, clock = self.connection(), FakeTime()
                current = [initial]
                audit = self.audit(rp.OPERATION_LOOP)
                loop = self.loop(conn, clock, decision=initial, decision_reader=lambda: current[0],
                                 audit_factory=lambda: audit)
                original_attempt = audit.attempt

                def attempt(*args, **kwargs):
                    audit_id = original_attempt(*args, **kwargs)
                    current[0] = dbops.decide(dbops.classify('START REPLICA SQL_THREAD'), ctype, read_only)
                    return audit_id

                with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)), \
                        mock.patch.object(audit, 'attempt', side_effect=attempt):
                    final = loop.run()
                self.assertEqual((final['stop_reason'], final['skips_done']), ('policy_changed', 0))
                conn.run.assert_not_called()
                self.assertTrue(audit.finished)
                self.assertEqual([(r['status'], r['outcome']) for r in self.records()],
                                 [('refused', 'unsent')])


class TestReviewGateSurfaces(ReplicationCase):
    """Write surfaces retain refusals and consume the core's verified result."""

    def setUp(self):
        from myflames import privileges
        grants = privileges.parse_grants([
            'GRANT SESSION_VARIABLES_ADMIN, REPLICATION_SLAVE_ADMIN ON *.* TO `operator`@`%`'],
            engine='mysql', version='8.4.11')
        patch = mock.patch.object(privileges, 'read_privileges', return_value=grants)
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def connection():
        conn = mock.MagicMock(spec=NoConn)
        conn.run_write.side_effect = lambda sql, **kwargs: conn.run(sql, **kwargs)
        conn.__enter__.return_value = conn
        conn.run.return_value = ''
        return conn

    def test_ui_preflight_failures_are_audited_without_sending(self):
        original = status('mysql-8.4-gtid-error')[0]
        plan = channel(original)['skip_plan']
        for operation in ('skip', 'skip-loop'):
            for failure in ('denied', 'missing', 'group', 'connection'):
                with self.subTest(operation=operation, failure=failure), private_home():
                    self.store = WorkspaceStore()
                    workspace = types.SimpleNamespace(store=self.store)
                    conn = self.connection()
                    report = json.loads(json.dumps(original))
                    if failure == 'denied':
                        report.update(available=False, message='Status privilege denied.')
                    elif failure == 'missing':
                        report['channels'] = []
                    elif failure == 'group':
                        channel(report)['kind'] = 'group_replication'
                        replan(report)
                    connection = {'host': 'db', 'port': 3306, 'user': 'u', 'password': 'hunter2-not-real'}
                    body = {'connection': connection, 'channel': '', 'confirmed': True,
                            'expect': plan['identity'], 'statements': plan['statements'],
                            'codes': [1062], 'max_skips': 2}
                    factory = mock.patch('myflames.connector.MySQLConnection', return_value=conn)
                    if failure == 'connection':
                        factory = mock.patch('myflames.connector.MySQLConnection', side_effect=ConnectorError(
                            'ERROR 2003 (HY000): connection failed hunter2-not-real'))
                    with mock.patch.object(rp, 'read_status', return_value=report):
                        if operation == 'skip':
                            body['review_token'] = ui._review_tokens(workspace).issue('replication_skip',
                                ui._review_identity(connection, workspace),
                                {k: body.get(k) for k in ('channel', 'expect', 'statements')})
                        else:
                            body.update(loop_review(workspace, connection, original))
                        path = '/api/live/replication/' + ('skip' if operation == 'skip'
                                                           else 'skip-loop/start')
                        with factory:
                            if operation == 'skip' and failure != 'connection':
                                result = ui._replication_response(path, body, workspace)
                                self.assertEqual(result['status'], 'refused')
                            else:
                                error = ConnectorError if failure == 'connection' else ValueError
                                with self.assertRaises(error):
                                    ui._replication_response(path, body, workspace)
                    conn.run.assert_not_called()
                    records = self.records()
                    self.assertEqual(len(records), 1)
                    self.assertEqual(records[0]['status'], 'refused')
                    self.assertEqual(records[0]['target']['channel'], '')
                    self.assertTrue(records[0]['finished_at'])
                    self.assertNotIn('hunter2-not-real', json.dumps(records))

    def test_ui_validation_and_profile_failures_are_audited_before_connecting(self):
        plan = channel(status('mysql-8.4-gtid-error')[0])['skip_plan']
        cases = (('skip', {'channel': 1}), ('skip', {'expect': {}}),
                 ('skip', {'statements': [42]}), ('skip-loop/start', {'channel': []}),
                 ('skip-loop/start', {'codes': []}), ('skip-loop/start', {'max_skips': 0}),
                 ('skip-loop/start', {'max_minutes': True}), ('skip-loop/start', {'poll_s': 0}),
                 ('skip', {'profile_id': 'missing-profile'}),
                 ('skip-loop/start', {'profile_id': 'missing-profile'}),
                 ('skip', {'profile_id': 42}), ('skip-loop/start', {'profile_id': 42}))
        for path, invalid in cases:
            with self.subTest(path=path, invalid=invalid), private_home():
                self.store = WorkspaceStore()
                workspace = types.SimpleNamespace(store=self.store)
                body = {'connection': {'host': 'db', 'port': 3306, 'user': 'u',
                                       'password': 'hunter2-not-real'},
                        'channel': '', 'expect': plan['identity'], 'statements': plan['statements'],
                        'codes': [1062], 'max_skips': 2, 'confirmed': True}
                if 'profile_id' in invalid:
                    body['connection'].update(invalid)
                else:
                    body.update(invalid)
                with mock.patch('myflames.connector.MySQLConnection') as connect:
                    with self.assertRaises(ValueError):
                        ui._replication_response('/api/live/replication/' + path, body, workspace)
                connect.assert_not_called()
                records = self.records()
                self.assertEqual([(r['status'], r['outcome']) for r in records], [('refused', 'unsent')])
                self.assertTrue(records[0]['finished_at'])
                self.assertNotIn('hunter2-not-real', json.dumps(records))

    def test_duplicate_loop_start_is_an_audited_unsent_refusal(self):
        self.store = WorkspaceStore()
        registry = rp.SkipLoopRegistry()
        workspace = types.SimpleNamespace(store=self.store, replication_loops=registry)
        connection = {'host': 'db', 'port': 3306, 'user': 'u'}
        safety = dbops.connection_safety(None, connection)
        identity = dbops.connection_identity(connection, safety)
        existing = rp.SkipLoop(NoConn(), '', [1062], 2)
        # Register an active job without starting a thread or waiting.
        with mock.patch.object(existing, 'prepare', return_value=True), \
                mock.patch.object(existing, 'start', return_value=existing):
            registry.start(identity, existing)
        conn = self.connection()
        body = {'connection': connection, 'channel': '', 'codes': [1062],
                'max_skips': 2, 'confirmed': True}
        body.update(loop_review(workspace, connection, fake_report(1062)))
        with mock.patch('myflames.connector.MySQLConnection', return_value=conn), \
                mock.patch.object(rp, 'read_status', return_value=fake_report(1062)):
            with self.assertRaisesRegex(ValueError, 'already running'):
                ui._replication_response('/api/live/replication/skip-loop/start',
                                         body, workspace)
        conn.run.assert_not_called()
        conn.close.assert_called_once_with()
        self.assertEqual([(r['status'], r['outcome']) for r in self.records()], [('refused', 'unsent')])
        self.assertEqual(len(registry.status(identity)['loops']), 1)

    def test_surface_callbacks_reload_saved_connection_policy_by_id(self):
        for ctype, read_only in (('development', True), ('production', False)):
            with self.subTest(connection_type=ctype, read_only=read_only), private_home():
                store = WorkspaceStore()
                profile = store.save('profile', {'name': 'replica', 'host': 'db', 'port': 3306, 'user': 'u',
                                                  'type': 'development'})
                connection = {'profile_id': profile['id'], 'host': 'db', 'port': 3306, 'user': 'u'}
                safety = dbops.connection_safety(profile, connection)
                decision = dbops.decide('risky', safety['type'], safety['read_only'])
                _, ui_state = ui._replication_audit(types.SimpleNamespace(store=store), rp.OPERATION_LOOP,
                                                   connection, safety, decision)
                self.assertEqual(ui_state['decision_reader']()['connection_type'], 'development')
                self.assertIs(ui_state['decision_reader']()['read_only'], False)
                store.save('profile', dict(profile, name='renamed', type=ctype, read_only=read_only),
                           key=profile['id'])
                current = ui_state['decision_reader']()
                self.assertEqual(current['connection_type'], ctype)
                self.assertIs(current['read_only'], read_only)

    def test_loop_reloads_policy_between_skips_and_on_profile_deletion(self):
        for change in ('read_only', 'type', 'delete', 'endpoint'):
            with self.subTest(change=change), private_home():
                store = WorkspaceStore()
                workspace = types.SimpleNamespace(store=store)
                profile = store.save('profile', {'name': 'replica', 'host': 'db', 'port': 3306, 'user': 'u',
                                                  'type': 'production'})
                connection = {'profile_id': profile['id'], 'host': 'db', 'port': 3306, 'user': 'u'}
                safety = dbops.connection_safety(profile, connection)
                decision = dbops.decide('risky', safety['type'], False)
                factory, state = ui._replication_audit(workspace, rp.OPERATION_LOOP, connection, safety, decision)
                clock = FakeTime()
                loop = rp.SkipLoop(NoConn(), '', [1062], 2, decision=decision, poll_s=1, settle_s=0,
                                   clock=clock.monotonic, sleep=clock.sleep, audit_factory=factory,
                                   decision_reader=state['decision_reader'],
                                   receiver_reader=lambda conn, report: ((1, 'stage', 1),))
                def skipped(*args, **kwargs):
                    if change == 'delete':
                        store.delete('profile', profile['id'])
                    else:
                        updates = {'read_only': True} if change == 'read_only' else \
                                  {'type': 'development'} if change == 'type' else {'host': 'moved'}
                        store.save('profile', dict(profile, **updates), profile['id'])
                    return {'status': 'skipped', 'after': {'passed': True}}
                with mock.patch.object(rp, 'read_status', return_value=fake_report(1062, gtid=U + ':5')), \
                        mock.patch.object(rp, 'skip_one', side_effect=skipped) as skip, \
                        mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'stage', 1),)):
                    final = loop.run()
                self.assertEqual((final['stop_reason'], final['skips_done']), ('policy_changed', 1))
                self.assertEqual(skip.call_count, 1)


class TestReceiverGuardFallback(ReplicationCase):

    @staticmethod
    def packet_reader(report, answer):
        """Add explicit node evidence to the synthetic receiver transport."""
        from _reviewed_replay import answer_evidence
        identity = dict(report['settings']['server_identity'], version=report['server_version'])
        @evidence_options
        def read(sql, extra_flags=None, timeout=None):
            packet = answer_evidence(sql, extra_flags, timeout,
                                     lambda body, flags, seconds: answer(body), identity)
            return packet if packet is not None else answer(sql)
        return read

    def test_start_snapshot_has_real_receiver_coverage_before_worker_runs(self):
        for fixture_name, instrument in (('mysql-8.4-gtid-error', 'stage/sql/Checking source version'),
                                          ('mariadb-11.4-error', 'stage/sql/Checking master version')):
            for enabled in (True, False):
                for problem in (None, ConnectorError('ERROR 1142 (42000): SELECT denied')):
                    if enabled and problem:
                        continue
                    with self.subTest(engine=fixture_name, enabled=enabled, problem=str(problem)):
                        report, _ = status(fixture_name)
                        report['capabilities']['performance_schema'] = True
                        conn = _write_mock()
                        def answer(sql):
                            if problem:
                                raise problem
                            return self.stage_row(instrument, enabled='YES' if enabled else 'NO')
                        conn.run.side_effect = self.packet_reader(report, answer)
                        loop = rp.SkipLoop(conn, report['channels'][0]['name'], [1062], 1,
                                           receiver_reader=REAL_RECEIVER_READER)

                        def assert_ready():
                            snapshot = loop.status()
                            self.assertEqual(snapshot['receiver_guard'], 'on' if enabled else 'off')
                            self.assertEqual(snapshot['receiver_guard_instrument'], instrument)
                            self.assertEqual(snapshot['receiver_guard_reason'] is None, enabled)
                            self.assertNotIn('not been checked', snapshot['receiver_guard_note'])
                            self.assertNotIn('not been checked', snapshot['receiver_guard_reason'] or '')

                        # Hold the worker entirely: readiness cannot depend on
                        # the scheduler completing its first poll after Start.
                        with mock.patch.object(rp, 'read_status', return_value=report), \
                                mock.patch.object(rp.threading, 'Thread') as thread:
                            thread.return_value.start.side_effect = assert_ready
                            self.assertIs(loop.start(), loop)
                            assert_ready()
                            thread.return_value.start.assert_called_once_with()
                        self.assertEqual(conn.run.call_count, 1)
                        self.assertIn('events_stages_summary_by_thread_by_event_name', conn.run.call_args[0][0])

    def test_start_connection_failure_has_a_real_reason_and_closes_without_worker(self):
        conn = _write_mock()
        loop = rp.SkipLoop(conn, '', [1062], 1, close_conn=True)
        with mock.patch.object(rp, 'read_status', side_effect=ConnectorError('Connection timed out')), \
                mock.patch.object(rp.threading, 'Thread') as thread:
            loop.start()
        snapshot = loop.status()
        self.assertEqual(snapshot['stop_reason'], 'connection_lost')
        self.assertEqual(snapshot['receiver_guard'], 'off')
        self.assertEqual(snapshot['receiver_guard_reason'], 'Connection timed out')
        self.assertEqual(snapshot['receiver_guard_note'], 'Connection timed out')
        thread.assert_not_called()
        conn.close.assert_called_once_with()

    def run_with_stage_rows(self, fixture_name, rows, ps_off=False):
        report, _ = status(fixture_name)
        # Stage responses below are synthetic; the MariaDB status recording
        # used the engine's default of Performance Schema off.
        report['capabilities']['performance_schema'] = not ps_off
        name = report['channels'][0]['name']
        conn = _write_mock()
        answers = iter(rows)

        @evidence_options
        def run(sql, **kwargs):
            if 'events_stages_summary_by_thread_by_event_name' in sql:
                answer = next(answers)
                if isinstance(answer, Exception):
                    raise answer
                return answer
            self.assertTrue(sql.startswith(rp.SKIP_TAG), sql)
            return ''

        conn.run.side_effect = self.packet_reader(report, run)
        clock = FakeTime()
        loop = rp.SkipLoop(conn, name, [1062], 1, clock=clock.monotonic, sleep=clock.sleep,
                           receiver_reader=REAL_RECEIVER_READER, settle_s=0)
        with mock.patch.object(rp, 'read_status', return_value=report), \
                mock.patch.object(rp, '_read_after', return_value={'present': True, 'passed': True,
                                                                 'skip_counter': 0, 'global_skip_counter': 0}):
            result = loop.run()
        writes = [call for call in conn.run.call_args_list if call[0][0].startswith(rp.SKIP_TAG)]
        return result, writes, conn

    def stage_row(self, instrument, enabled='YES', global_on='YES', thread_on='YES', count=1):
        return '7\tYES\tWaiting for source to send event\t%s\t%d\t%s\t%s\t%s\n' % (
            instrument, count, enabled, global_on, thread_on)

    def test_default_disabled_absent_denied_and_ps_off_allow_skip(self):
        for fixture_name, instrument in (('mysql-8.4-gtid-error', 'stage/sql/Checking source version'),
                                          ('mariadb-11.4-error', 'stage/sql/Checking master version')):
            cases = (('stage off', self.stage_row(instrument, enabled='NO')),
                     ('global off', self.stage_row(instrument, global_on='NO')),
                     ('thread off', self.stage_row(instrument, thread_on='NO')),
                     ('absent', ''),
                     ('denied', ConnectorError('ERROR 1142 (42000): SELECT command denied')),
                     ('missing table', ConnectorError('ERROR 1146 (42S02): Table does not exist')))
            for case, answer in cases:
                with self.subTest(engine=fixture_name, case=case):
                    final, writes, _ = self.run_with_stage_rows(fixture_name, [answer])
                    self.assertEqual((final['stop_reason'], final['skips_done']), ('max_skips', 1))
                    self.assertEqual(len(writes), 1)
                    self.assertEqual(final['receiver_guard'], 'off')
                    self.assertTrue(final['receiver_guard_reason'])
                    self.assertIn(instrument, final['receiver_guard_note'])
            with self.subTest(engine=fixture_name, case='ps off'):
                final, writes, conn = self.run_with_stage_rows(fixture_name, [], ps_off=True)
                self.assertEqual((final['stop_reason'], len(writes)), ('max_skips', 1))
                self.assertEqual(final['receiver_guard_reason'], 'Performance Schema is off.')
                self.assertFalse(any('setup_instruments' in call[0][0] for call in conn.run.call_args_list))

    def test_enabled_guard_is_preserved_at_the_send_boundary(self):
        for fixture_name, instrument in (('mysql-8.4-gtid-error', 'stage/sql/Checking source version'),
                                          ('mariadb-11.4-error', 'stage/sql/Checking master version')):
            row = self.stage_row(instrument)
            for answer, expected in ((row, 'max_skips'),
                                     (self.stage_row(instrument, enabled='NO'), 'receiver_unverified'),
                                     ('', 'receiver_unverified'),
                                     (ConnectorError('ERROR 1142 (42000): SELECT denied'), 'receiver_unverified'),
                                     (self.stage_row(instrument, count=2), 'receiver_reconnected'),
                                     (ConnectorError('ERROR 2013 (HY000): Lost connection'), 'connection_lost')):
                with self.subTest(engine=fixture_name, expected=expected, answer=str(answer)):
                    final, writes, _ = self.run_with_stage_rows(fixture_name, [row, answer, answer])
                    self.assertEqual(final['stop_reason'], expected)
                    self.assertEqual(len(writes), 1 if expected == 'max_skips' else 0)
                    if expected == 'max_skips':
                        self.assertEqual(final['receiver_guard'], 'on')

    def test_unavailable_guard_does_not_hide_connection_failure(self):
        final, writes, _ = self.run_with_stage_rows(
            'mysql-8.4-gtid-error', [ConnectorError('ERROR 2013 (HY000): Lost connection')])
        self.assertEqual(final['stop_reason'], 'connection_lost')
        self.assertEqual(writes, [])

    def test_other_loop_guards_remain_active_without_receiver_telemetry(self):
        cases = (('unselected_error', [fake_report(1032)]),
                 ('no_progress', [fake_report(1062), fake_report(1062)]),
                 ('server_restarted', [fake_report(0, running='Yes'), fake_report(1062, uptime=5)]),
                 ('config_changed', [fake_report(0, running='Yes'), fake_report(1062, source='other')]),
                 ('channel_gone', [fake_report(0, running='Yes'), fake_report(1062, name='other')]))
        for expected, reports in cases:
            with self.subTest(expected=expected), mock.patch.object(rp, 'read_receiver_identity', return_value=None):
                result, _, _ = LoopHarness(reports).run()
                self.assertEqual(result['stop_reason'], expected)
                self.assertEqual(result['receiver_guard'], 'off')


class TestReviewGateConcurrencyAndMonitoring(ReplicationCase):
    """Injected concurrency, partial execution, uptime and receiver evidence."""

    def test_both_mysql_counters_must_be_known_zero_for_every_method(self):
        for fixture_name in ('mysql-8.4-filepos-error', 'mysql-8.4-gtid-error'):
            report, _ = status(fixture_name)
            for key in ('global', 'active'):
                for value in (None, 1):
                    with self.subTest(fixture=fixture_name, counter=key, value=value):
                        changed = json.loads(json.dumps(report))
                        if key == 'global':
                            changed['global_skip_counter'] = value
                        else:
                            channel(changed)['position']['skip_counter'] = value
                        plan = rp.plan_skip(changed, '')
                        self.assertFalse(plan['available'])
                        self.assertIn('counter', plan['message'])

    def test_counter_position_must_include_the_source_filename(self):
        report, _ = status('mysql-8.4-filepos-error')
        channel(report)['position']['exec_file'] = 'binlog.000002'
        plan = rp.plan_skip(report, '')
        self.assertFalse(plan['available'])
        self.assertIn('different source log files', plan['message'])

    def test_increasing_uptime_still_detects_restart(self):
        clock = FakeTime()
        reads = [fake_report(0, running='Yes', uptime=1), fake_report(1062, uptime=30)]
        loop = rp.SkipLoop(NoConn(), '', [1062], 1, clock=clock.monotonic, sleep=clock.sleep,
                           poll_s=60, settle_s=0)
        with mock.patch.object(rp, 'read_status', side_effect=reads), mock.patch.object(rp, 'skip_one') as skip:
            final = loop.run()
        self.assertEqual(final['stop_reason'], 'server_restarted')
        skip.assert_not_called()

    def test_receiver_reconnect_and_missing_telemetry_stop_before_write(self):
        for epochs, expected in (([((7, 'check', 1),), ((7, 'check', 2),)], 'receiver_reconnected'),
                                 ([((7, 'check', 1),), None], 'receiver_unverified')):
            with self.subTest(expected=expected):
                clock = FakeTime()
                reader = mock.Mock(side_effect=epochs)
                loop = rp.SkipLoop(NoConn(), '', [1062], 1, clock=clock.monotonic, sleep=clock.sleep,
                                   receiver_reader=reader, settle_s=0)
                with mock.patch.object(rp, 'read_status', return_value=fake_report(1062)), \
                        mock.patch.object(rp.privileges, 'read_privileges', return_value={'checked': False}):
                    final = loop.run()
                self.assertEqual(final['stop_reason'], expected)
                self.assertEqual(final['skips_done'], 0)

    def test_receiver_reader_requires_enabled_stable_covered_threads(self):
        for event in ('stage/sql/Checking source version', 'stage/sql/Checking master version'):
            row = ['7', 'YES', 'Waiting for source to send event', event, '2', 'YES', 'YES', 'YES']
            conn = _write_mock()
            conn.run.return_value = '\t'.join(row) + '\n'
            self.assertEqual(REAL_RECEIVER_READER(conn, fake_report(1062)), (('7', event, 2),))
            self.assertIn('events_stages_summary_by_thread_by_event_name', conn.run.call_args[0][0])
            for col, value in ((1, 'NO'), (2, 'Connecting to source'), (4, 'NULL'),
                               (5, 'NO'), (6, 'NO'), (7, 'NO')):
                with self.subTest(event=event, column=col):
                    changed = list(row)
                    changed[col] = value
                    conn.run.return_value = '\t'.join(changed) + '\n'
                    with self.assertRaises(ValueError):
                        REAL_RECEIVER_READER(conn, fake_report(1062))
            conn.run.return_value = '\t'.join(row) + '\n'
            report = fake_report(1062)
            channel(report)['io']['running'] = 'No'
            with self.assertRaises(ValueError):
                REAL_RECEIVER_READER(conn, report)
            report = fake_report(1062)
            report['channels'].append(fake_report(1062, name='unmonitored')['channels'][0])
            with self.assertRaises(ValueError):
                REAL_RECEIVER_READER(conn, report)

    def test_partial_start_failure_reports_committed_gtid_and_armed_counter(self):
        for fixture_name, error_line, field in (('mysql-8.4-gtid-error', 5, 'gtid_committed'),
                                                ('mysql-8.4-filepos-error', 2, 'counter_armed'),
                                                ('mariadb-11.4-error', 3, 'counter_armed')):
            with self.subTest(fixture=fixture_name):
                self.fresh_store()
                name = 'src1' if fixture_name.startswith('mariadb') else ''
                report, _ = status(fixture_name)
                plan = rp.plan_skip(report, name)
                after = json.loads(json.dumps(report))
                if field == 'counter_armed':
                    if report['engine'] == 'mysql':
                        after['global_skip_counter'] = 1
                    else:
                        channel(after, name)['position']['skip_counter'] = 1
                conn = _write_mock()
                conn.run.side_effect = ConnectorError('ERROR 1227 (42000) at line %d: START denied' % error_line)
                with mock.patch.object(rp, 'read_status', side_effect=lambda _c: after if conn.run.called else report):
                    result = rp.skip_one(conn, name, plan['identity'], audit=self.audit(), confirmed=True, settle_s=0)
                self.assertEqual(result['status'], 'denied')
                self.assertIs(result['residual_state'][field], True)
                self.assertIs(self.records()[0]['after']['residual_state'][field], True)
                self.assertEqual(conn.run.call_count, 1, 'Do not automatically undo residual state.')
        plan = rp.plan_skip(status('mysql-8.4-filepos-error')[0], '')
        state = rp._residual_state(ConnectorError('ERROR 1227 at line 2: denied'), plan,
                                   {'global_skip_counter': 0, 'skip_counter': 1})
        self.assertTrue(state['counter_armed'], 'A consumed global counter can still be active on the channel.')

    def test_unexpected_post_send_exception_never_audits_unsent(self):
        report = fake_report(1062)
        conn = _write_mock()
        with mock.patch.object(rp, 'read_status', return_value=report), \
                mock.patch.object(rp, '_read_after', side_effect=RuntimeError('verification parser failed')):
            with self.assertRaisesRegex(RuntimeError, 'verification parser'):
                rp.skip_one(conn, '', rp.plan_skip(report, '')['identity'], audit=self.audit(), confirmed=True)
        self.assertEqual(conn.run.call_count, 1)
        self.assertEqual([(r['status'], r['outcome']) for r in self.records()], [('unknown', 'unverified')])

    def test_counter_consumption_without_progress_stops_with_attention(self):
        report, _ = status('mysql-8.4-filepos-error')
        clock, conn = FakeTime(), _write_mock()
        loop = rp.SkipLoop(conn, '', [1062], 1, clock=clock.monotonic, sleep=clock.sleep, settle_s=0)
        with mock.patch.object(rp, 'read_status', return_value=report):
            final = loop.run()
        self.assertEqual(final['stop_reason'], 'no_progress')
        self.assertTrue(final['needs_attention'])
        self.assertEqual(conn.run.call_count, 1)

    def test_two_channels_cannot_interleave_counter_scripts(self):
        import threading
        report, _ = status('mysql-8.4-filepos-error')
        first_sent, release, second_at_lock = threading.Event(), threading.Event(), threading.Event()
        real_lock = threading.Lock()
        attempts = [0]

        class ObservedLock(object):
            def __enter__(self):
                attempts[0] += 1
                if attempts[0] == 2:
                    second_at_lock.set()
                real_lock.acquire()

            def __exit__(self, *exc):
                real_lock.release()

        first, second = _write_mock(), _write_mock()
        plans, results, errors = [], [], []
        for conn, name in ((first, ''), (second, 'other')):
            conn.report = json.loads(json.dumps(report))
            channel(conn.report)['name'] = name
            plan = rp.plan_skip(conn.report, name)
            plans.append(plan)
            conn.after = json.loads(json.dumps(conn.report))
            current = channel(conn.after, name)
            current['sql']['running'] = 'Yes'
            current['sql']['error']['errno'] = 0
            current['position']['exec_pos'] = plan['skip']['end_log_pos']

        def send_first(*args, **kwargs):
            first_sent.set()
            if not release.wait(1):
                raise AssertionError('test did not release the first send')
            first.report = first.after

        def send_second(*args, **kwargs):
            second.report = second.after

        first.run.side_effect, second.run.side_effect = send_first, send_second

        def skip(conn, plan):
            try:
                results.append(rp.skip_one(conn, plan['channel'], plan['identity'], confirmed=True, settle_s=0))
            except BaseException as exc:
                errors.append(exc)

        workers = [threading.Thread(target=skip, args=(first, plans[0])),
                   threading.Thread(target=skip, args=(second, plans[1]))]
        with mock.patch.object(rp, '_WRITE_LOCK', ObservedLock()), \
                mock.patch.object(rp, 'read_status', side_effect=lambda conn: conn.report):
            try:
                workers[0].start()
                self.assertTrue(first_sent.wait(5))
                workers[1].start()
                self.assertTrue(second_at_lock.wait(5))
                second.run.assert_not_called()
            finally:
                release.set()
                for worker in workers:
                    if worker.ident is not None:
                        worker.join(1)
            self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertEqual([r['status'] for r in results], ['skipped', 'skipped'])
        self.assertEqual(first.run.call_count, 1)
        self.assertEqual(second.run.call_count, 1)

    def test_lock_is_visible_to_another_cli_process(self):
        import subprocess
        import sys
        probe = '''import os
path = os.path.expanduser('~/.myflames/replication-write.lock')
with open(path, 'a+b') as handle:
    try:
        if os.name == 'nt':
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print('blocked')
    else:
        print('acquired')
'''
        def run_probe():
            return subprocess.check_output([sys.executable, '-c', probe], universal_newlines=True, encoding="utf-8", timeout=5).strip()
        with rp._serialize_skips():
            self.assertEqual(run_probe(), 'blocked')
        self.assertEqual(run_probe(), 'acquired')

    def test_loop_refusal_before_a_plan_still_has_an_unsent_audit(self):
        report = dict(fake_report(1062), available=False, message='Status denied.')
        clock = FakeTime()
        loop = rp.SkipLoop(NoConn(), '', [1062], 1, clock=clock.monotonic, sleep=clock.sleep,
                           audit_factory=lambda: self.audit(rp.OPERATION_LOOP), settle_s=0)
        with mock.patch.object(rp, 'read_status', return_value=report):
            final = loop.run()
        self.assertEqual(final['stop_reason'], 'refused')
        self.assertEqual([(r['status'], r['outcome']) for r in self.records()], [('refused', 'unsent')])

    def test_grants_are_reloaded_after_blocking_audit_preparation(self):
        from myflames import privileges
        initial = privileges.parse_grants(['GRANT SUPER ON *.* TO operator@localhost'])
        revoked = privileges.parse_grants(['GRANT SESSION_VARIABLES_ADMIN ON *.* TO operator@localhost'])
        current = [initial]
        report, conn = fake_report(1062), _write_mock()
        audit = self.audit()
        original = audit.attempt

        def attempt(*args, **kwargs):
            audit_id = original(*args, **kwargs)
            current[0] = revoked
            return audit_id

        with mock.patch.object(rp, 'read_status', return_value=report), \
                mock.patch.object(audit, 'attempt', side_effect=attempt), \
                mock.patch.object(privileges, 'read_privileges', side_effect=lambda _c: current[0]):
            result = rp.skip_one(conn, '', rp.plan_skip(report, '')['identity'], audit=audit, confirmed=True)
        self.assertEqual(result['status'], 'denied')
        conn.run.assert_not_called()
        self.assertEqual(self.records()[0]['outcome'], 'unsent')

    def test_variable_read_latency_is_not_mistaken_for_a_restart(self):
        clock = FakeTime()
        loop = rp.SkipLoop(NoConn(), '', [1062], 1, clock=clock.monotonic, sleep=clock.sleep)
        first = fake_report(0, running='Yes', uptime=100)

        def slow(_conn):
            clock.now += 10  # Uptime was sampled before slow P_S/relay reads.
            return first

        with mock.patch.object(rp, 'read_status', side_effect=slow):
            report = loop._read_status(NoConn())
        self.assertIsNone(loop._changed(report, channel(report)))
        second = fake_report(0, running='Yes', uptime=110)
        with mock.patch.object(rp, 'read_status', return_value=second):
            report = loop._read_status(NoConn())
        self.assertIsNone(loop._changed(report, channel(report)))


class TestReplicationAttachTiers(ReplicationCase):
    """_attach_tiers forwards ssh_host in local_ident without breaking direct local reads."""

    def setUp(self):
        from myflames import topology_links
        topology_links._reset_cache_for_tests()

    def _replica_conn(self, host='127.0.0.1', port=6033, ssh_host=None,
                      source_host='127.0.0.1', source_port=6033, hostname='shared-box'):
        from myflames import topology_links as tl
        data = fixture('replication', 'mysql-8.4-healthy')
        calls = []
        for call in data['calls']:
            if call[0] == TAG + tl._DB_VARS_SQL:
                calls.append([
                    call[0],
                    'hostname\t%s\nport\t%s\nserver_uuid\taaaaaaaa-0000-4000-8000-000000000001\n' % (hostname, port),
                ])
            else:
                calls.append(call)
        edit = chain(
            xml_edit('Source_Host', 'mf-repl-g-src', source_host),
            xml_edit('Source_Port', '3306', str(source_port)),
        )
        conn = ReplayConn(calls, edit=edit)
        conn.host = host
        conn.port = port
        conn.ssh_host = ssh_host
        return conn

    def test_ssh_replication_tier_identity_blocks_local_loopback_and_keeps_local_candidate(self):
        from myflames import topology_links
        from test_topology_links import FakeProbeConn
        current = {
            'id': 'p-cur', 'name': 'SSH Replica', 'host': '127.0.0.1', 'port': 6033,
            'ssh_host': 'bastion.example', 'group': 'lab',
        }
        local_px = {
            'id': 'p-px', 'name': 'Local Proxy', 'host': '127.0.0.1', 'port': 6033,
            'remember_password': True, 'group': 'lab',
        }
        local_rs = {
            'id': 'p-rs', 'name': 'Local Readyset', 'host': '127.0.0.1', 'port': 13307,
            'remember_password': True, 'group': 'lab',
        }
        px_conn = FakeProbeConn('proxysql', servers=[
            {'hostgroup_id': '10', 'hostname': '127.0.0.1', 'port': '6033', 'status': 'ONLINE', 'weight': '100'},
        ])
        rs_conn = FakeProbeConn('readyset', upstreams=[
            {'host': '127.0.0.1', 'port': '6033', 'database': 'shop', 'user': 'rs',
             'weight': '100', 'purpose': 'cdc', 'active_cdc': 'true', 'health': 'up', 'connections': '1'},
        ], cdc_server='127.0.0.1:6033')

        # 1. SSH connection identified via conn.ssh_host.
        opened = []

        def opener(profile):
            opened.append(profile['id'])
            return px_conn if profile['id'] == 'p-px' else rs_conn

        conn = self._replica_conn(host='127.0.0.1', port=6033, ssh_host='bastion.example',
                                  source_host='127.0.0.1', source_port=6033, hostname='shared-box')
        with mock.patch('myflames.topology_links.socket.gethostname', return_value='shared-box.local'):
            report = rp.read_status(
                conn, profiles=[current, local_px, local_rs], open_profile=opener,
                current_profile_id='p-cur', topology_tiers=True,
            )
        with self.subTest('conn_ssh_host_blocks_local_loopback_tiers'):
            self.assertEqual(report['topology_tiers']['proxysql'], [])
            self.assertEqual(report['topology_tiers']['readyset'], [])
        with self.subTest('conn_ssh_host_keeps_local_proxy_candidate'):
            self.assertEqual(opened, ['p-px', 'p-rs'])

        # 2. SSH connection identified only via an "ssh:" replica_host observer value.
        topology_links._reset_cache_for_tests()
        opened_obs = []

        def opener_obs(profile):
            opened_obs.append(profile['id'])
            return px_conn if profile['id'] == 'p-px' else rs_conn

        conn_obs = self._replica_conn(host='127.0.0.1', port=6033, ssh_host=None,
                                      source_host='127.0.0.1', source_port=6033, hostname='shared-box')
        with mock.patch('myflames.topology_links.socket.gethostname', return_value='shared-box.local'):
            report_obs = rp.read_status(
                conn_obs, profiles=[current, local_px, local_rs], open_profile=opener_obs,
                replica_host='ssh:bastion.example', current_profile_id='p-cur', topology_tiers=True,
            )
        with self.subTest('ssh_observer_blocks_local_loopback_tiers'):
            self.assertEqual(report_obs['topology_tiers']['proxysql'], [])
            self.assertEqual(report_obs['topology_tiers']['readyset'], [])
            self.assertEqual(opened_obs, ['p-px', 'p-rs'])

        # 3. Verify local_ident carries ssh_host and observer_host directly in both forms.
        for label, ssh_attr, rep_host in (
            ('conn_ssh_host', 'bastion.example', None),
            ('observer_ssh_prefix', None, 'ssh:bastion.example'),
        ):
            with self.subTest(direct_ident=label):
                check_conn = self._replica_conn(host='127.0.0.1', port=6033, ssh_host=ssh_attr)
                with mock.patch('myflames.topology_links.discover_database_tiers',
                                return_value={'readyset': [], 'proxysql': []}) as disc:
                    rp.read_status(check_conn, profiles=[current], replica_host=rep_host,
                                   current_profile_id='p-cur', topology_tiers=True)
                self.assertEqual(disc.call_args[0][1].get('ssh_host'), 'bastion.example')
                self.assertEqual(disc.call_args[1].get('observer_host'), 'ssh:bastion.example')

    def test_direct_local_replication_tier_discovery_still_matches(self):
        from test_topology_links import FakeProbeConn
        current = {'id': 'p-cur', 'name': 'Direct Local', 'host': '127.0.0.1', 'port': 6033, 'group': 'lab'}
        direct_alias = {
            'id': 'p-alias', 'name': 'Direct Alias', 'host': 'localhost', 'port': 6033,
            'remember_password': True, 'group': 'lab',
        }
        local_px = {
            'id': 'p-px', 'name': 'Local Proxy', 'host': '127.0.0.1', 'port': 6032,
            'remember_password': True, 'group': 'lab',
        }
        local_rs = {
            'id': 'p-rs', 'name': 'Local Readyset', 'host': '127.0.0.1', 'port': 13307,
            'remember_password': True, 'group': 'lab',
        }
        ssh_px = {
            'id': 'p-ssh-px', 'name': 'SSH Proxy', 'host': '127.0.0.1', 'port': 6032,
            'ssh_host': 'bastion.example', 'remember_password': True, 'group': 'lab',
        }
        px_conn = FakeProbeConn('proxysql', servers=[
            {'hostgroup_id': '10', 'hostname': '127.0.0.1', 'port': '6033', 'status': 'ONLINE', 'weight': '100'},
        ])
        rs_conn = FakeProbeConn('readyset', upstreams=[
            {'host': '127.0.0.1', 'port': '6033', 'database': 'shop', 'user': 'rs',
             'weight': '100', 'purpose': 'cdc', 'active_cdc': 'true', 'health': 'up', 'connections': '1'},
        ], cdc_server='127.0.0.1:6033')
        opened = []

        def opener(profile):
            opened.append(profile['id'])
            return rs_conn if profile['id'] == 'p-rs' else px_conn

        conn = self._replica_conn(host='127.0.0.1', port=6033, ssh_host=None,
                                  source_host='10.0.0.10', source_port=3306, hostname='shared-box')
        with mock.patch('myflames.topology_links.socket.gethostname', return_value='shared-box.local'):
            report = rp.read_status(
                conn, profiles=[current, direct_alias, local_px, local_rs, ssh_px],
                open_profile=opener, current_profile_id='p-cur', topology_tiers=True,
            )
        self.assertEqual(opened, ['p-px', 'p-rs', 'p-ssh-px'])
        self.assertEqual([node['profile_id'] for node in report['topology_tiers']['proxysql']], ['p-px'])
        self.assertEqual([node['profile_id'] for node in report['topology_tiers']['readyset']], ['p-rs'])

        check_conn = self._replica_conn(host='127.0.0.1', port=6033, ssh_host=None)
        with mock.patch('myflames.topology_links.discover_database_tiers',
                        return_value={'readyset': [], 'proxysql': []}) as disc:
            rp.read_status(check_conn, profiles=[current], current_profile_id='p-cur', topology_tiers=True)
        self.assertIsNone(disc.call_args[0][1]['ssh_host'])
        self.assertEqual(disc.call_args[1].get('observer_host'), '127.0.0.1')


class TestErrorTextProjection(ReplicationCase):
    """Applier error text goes through dbops.redact before display (release
    gate F4). MariaDB writes CREATE USER, ALTER USER and GRANT to the binary
    log as typed (mariadb-server sql/sql_acl.cc:11373, :11748, :8159), so an
    applier error can quote IDENTIFIED BY 'x'. The reviewed identity binds
    keyed tokens of the raw text, never the redacted display text."""

    SECRET = 'S3cret!'
    REASON = "Operation CREATE USER failed for 'u'@'%'"
    SHOWN = "CREATE USER u IDENTIFIED BY '[redacted]'"

    @classmethod
    def query_error(cls, secret=None, reason=None):
        return ("Error '%s' on query. Default database: 'shop'. Query: 'CREATE USER u IDENTIFIED BY '%s''"
                % (reason or cls.REASON, secret or cls.SECRET))

    def mta(self, secret=None, errno='1396', cause=None, applying=None):
        """MySQL multi-threaded applier: the status holds the coordinator's
        summary and worker 1's row the query error (mysql-8.4-on-permissive-error),
        or *cause* after the worker prefix; *applying* replaces the worker's
        APPLYING_TRANSACTION."""
        owner = TestWorkerFailureDetails
        message = owner.PREFIX + '; ' + (cause if cause is not None else self.query_error(secret))

        def edit(sql, text, n):
            if text is None:
                return text
            text = text.replace(U + ':15', owner.GTID)
            if '<resultset' in text and 'STATUS' in sql:
                for key, value in (('Last_SQL_Errno', errno), ('Last_SQL_Error', owner.SUMMARY)):
                    text = re.sub(r'(<field name="%s">).*?(</field>)' % key,
                                  lambda match: match.group(1) + value + match.group(2), text)
            if 'replication_applier_status_by_worker' in sql:
                rows = []
                for line in text.splitlines():
                    row = line.split('\t')
                    if len(row) > 4 and row[1] == '1':
                        row[2:5] = [errno, message, '2026-12-06 11:53:25']
                        if applying is not None:
                            row[5] = applying
                    rows.append('\t'.join(row))
                text = '\n'.join(rows) + '\n'
            return text
        report, _ = status('mysql-8.4-on-permissive-error', edit=edit)
        return report

    def applier(self, secret=None, reason=None, errno='1396', text=None):
        """MySQL single-threaded applier: the status and the worker 0 row hold
        the query error, or *text*."""
        fields = TestServerWrittenTransactionFields
        message = text if text is not None else self.query_error(secret, reason)
        report, _ = status('mysql-8.4-gtid-error', edit=fields.sts84_edit(message, errno=errno))
        return report

    def mariadb(self, secret=None, errno='1396', text=None):
        message = text if text is not None else self.query_error(secret)
        message = message.replace('&', '&amp;').replace('<', '&lt;')

        def edit(sql, text, n):
            if text and 'SLAVES STATUS' in sql and '<resultset' in text:
                for key, value in (('Last_SQL_Errno', errno), ('Last_Errno', errno),
                                   ('Last_SQL_Error', message), ('Last_Error', message)):
                    text = re.sub(r'(<field name="%s">).*?(</field>)' % key,
                                  lambda match: match.group(1) + value + match.group(2), text)
            return text
        report, _ = status('mariadb-11.4-error', edit=edit)
        return report

    def test_failed_statement_and_message_show_redacted_with_correct_parts(self):
        for label, build, name in (('mysql worker', self.mta, ''), ('mysql applier', self.applier, ''),
                                   ('mariadb', self.mariadb, 'src1')):
            with self.subTest(case=label):
                report = build()
                self.assertNotIn(self.SECRET, json.dumps(report))
                c = channel(report, name)
                failure = c['failure']
                self.assertEqual(failure['errno'], 1396)
                self.assertEqual(failure['statement'], self.SHOWN)
                # The statement carried a credential: the server's text is
                # hidden whatever the error number (the Sessions rule).
                self.assertEqual((failure['reason'], failure['database'], failure['table'], failure['statement_cut']),
                                 (rp.TEXT_HIDDEN, 'shop', None, False))
                self.assertEqual(failure['message'], 'ERROR 1396: ' + rp.TEXT_HIDDEN)
                self.assertTrue(failure['redacted'])
                self.assertIn(rp.TEXT_HIDDEN, ' '.join(c['status_why']))
                self.assertNotIn(self.REASON, json.dumps(report))
                errors = [c['sql']['error']] + ([c['worker']['error']] + c['worker']['failed'] if c['worker'] else [])
                self.assertTrue(any((error['message'] or '') == 'ERROR 1396: ' + rp.TEXT_HIDDEN for error in errors))
                plan = c['skip_plan']
                self.assertEqual(plan['error'], {k: v for k, v in failure.items() if k != 'status_message'})
                self.assertNotIn('last_sql_error', plan['identity'])
                self.assertRegex(plan['identity']['last_sql_error_token'], r'\A[0-9a-f]{32}\Z')
                if label == 'mysql worker':
                    self.assertTrue(plan['available'], plan['message'])
                    self.assertEqual(failure['worker_id'], 1)
                    self.assertEqual(set(plan['identity']['worker_error']),
                                     {'errno', 'message_token', 'timestamp', 'table'})
                    self.assertEqual(plan['identity']['worker_error']['message_token'],
                                     c['worker']['failed'][0]['message_token'])
                if label == 'mysql applier':
                    self.assertTrue(plan['available'], plan['message'])
                    self.assertEqual(plan['identity']['gtid'], TestServerWrittenTransactionFields.SRC84 + ':13')
                self.assertEqual(rp.check_expect(plan['identity']), plan['identity'])

    def test_unredacted_text_keeps_its_parts_and_no_flag(self):
        report, _ = status('mysql-8.4-on-permissive-error')
        failure = channel(report)['failure']
        self.assertFalse(failure['redacted'])
        self.assertEqual(failure['message'], channel(report)['worker']['error']['message'])

    def test_tokens_bind_the_raw_text_so_other_secrets_and_changes_refuse(self):
        for label, build, name, field in (('mysql worker', self.mta, '', 'worker'),
                                          ('mysql applier', self.applier, '', 'status'),
                                          ('mariadb', self.mariadb, 'src1', 'status')):
            with self.subTest(case=label):
                reviewed, again, other = build(), build(), build('0ther!')
                c_reviewed, c_other = channel(reviewed, name), channel(other, name)
                # Two secrets look the same once redacted ...
                self.assertEqual(c_reviewed['failure'], c_other['failure'])
                identity = c_reviewed['skip_plan']['identity']
                # ... but bind different tokens; the same raw text binds the same one.
                self.assertEqual(channel(again, name)['skip_plan']['identity'], identity)
                other_identity = c_other['skip_plan']['identity']
                if field == 'worker':
                    self.assertEqual(other_identity['last_sql_error_token'], identity['last_sql_error_token'])
                    self.assertNotEqual(other_identity['worker_error']['message_token'],
                                        identity['worker_error']['message_token'])
                    label_text = 'the worker error message changed'
                else:
                    self.assertNotEqual(other_identity['last_sql_error_token'], identity['last_sql_error_token'])
                    label_text = 'the error message changed'
                self.assertEqual(identity['last_sql_error_token'], rp.error_token(self.raw_status(build)))
                self.assertEqual(c_reviewed['sql']['error']['message_token'], identity['last_sql_error_token'])
                plan = rp.plan_skip(other, name)
                _verified, refusal = rp.verify_identity(c_other, plan, rp.check_expect(identity))
                self.assertIn(label_text, refusal or '')
                self.assertNotIn(self.SECRET, refusal or '')
                self.assertNotIn('0ther!', refusal or '')
                if plan['available']:
                    problem = rp.loop_failure_problem(other, name, rp.check_expect(identity), plan['statements'])
                    self.assertIn(label_text, problem or '')

    def raw_status(self, build):
        """The status text the server sent for *build* (before projection)."""
        if build == self.mta:
            return TestWorkerFailureDetails.SUMMARY
        return self.query_error()

    def test_identity_from_before_tokens_is_refused_not_rescoped(self):
        report = self.mta()
        identity = channel(report)['skip_plan']['identity']
        raw_worker = TestWorkerFailureDetails.PREFIX + '; ' + self.query_error()
        old = {k: v for k, v in identity.items() if k != 'last_sql_error_token'}
        old['last_sql_error'] = TestWorkerFailureDetails.SUMMARY
        with self.assertRaisesRegex(ValueError, 'complete identity'):
            rp.check_expect(old)
        old = json.loads(json.dumps(identity))
        old['worker_error'] = {'errno': 1396, 'message': raw_worker,
                               'timestamp': identity['worker_error']['timestamp'], 'table': None}
        with self.assertRaisesRegex(ValueError, 'complete identity'):
            rp.check_expect(old)
        for bad in ('x' * 32, raw_worker, 'A' * 32, 7):
            with self.subTest(token=bad):
                malformed = json.loads(json.dumps(identity))
                malformed['last_sql_error_token'] = bad
                with self.assertRaisesRegex(ValueError, 'complete identity'):
                    rp.check_expect(malformed)

    def test_parse_error_echo_of_a_credential_hides_the_server_text(self):
        echo = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                "version for the right syntax to use near '%s'' at line 1" % self.SECRET)
        report = self.applier(reason=echo, errno='1064')
        self.assertNotIn(self.SECRET, json.dumps(report))
        failure = channel(report)['failure']
        self.assertEqual(failure['reason'], rp.TEXT_HIDDEN)
        self.assertEqual(failure['message'], 'ERROR 1064: ' + rp.TEXT_HIDDEN)
        self.assertEqual(failure['statement'], self.SHOWN)
        self.assertTrue(failure['redacted'])
        # A syntax error whose statement holds no credential keeps its text.
        plain = "near 'x' at line 1"
        fields = TestServerWrittenTransactionFields
        text = "Error '%s' on query. Default database: 'shop'. Query: 'CREATE TABLE x'" % plain
        report, _ = status('mysql-8.4-gtid-error', edit=fields.sts84_edit(text, errno='1064'))
        failure = channel(report)['failure']
        self.assertEqual((failure['reason'], failure['message'], failure['redacted']), (plain, text, False))

    def test_skip_result_loop_status_and_refusals_carry_no_secret(self):
        reviewed, other = self.mta(), self.mta('0ther!')
        plan = rp.plan_skip(reviewed, '')
        after = rp._after_view(reviewed, channel(reviewed), plan)
        self.assertNotIn(self.SECRET, json.dumps(after) + rp._skip_message(plan, after))
        h = LoopHarness([other])
        loop = rp.SkipLoop(NoConn(), '', [1062], 5, poll_s=1.0, settle_s=0)
        with mock.patch.object(rp, 'read_status', h.read_status), \
                mock.patch.object(rp, 'read_receiver_identity', return_value=((1, 'version-check', 1),)):
            final = loop.run()
        self.assertEqual(final['stop_reason'], 'unselected_error')
        self.assertNotIn('0ther!', json.dumps(final))
        self.assertIn(rp.TEXT_HIDDEN, final['error'])

    # ---- plans come from the raw text (FXSEC-CE C1) ----------------------------

    ECHO = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
            "version for the right syntax to use near '%s'' at line 1")
    OTHER_GTID = TestWorkerFailureDetails.GTID.rsplit(':', 1)[0] + ':148098871300'

    def echo_of_secret(self):
        """A 1064 echo that starts at the secret of a credential statement."""
        return self.query_error(reason=self.ECHO % self.SECRET)

    def loop_over(self, report, codes, name=''):
        """The real SkipLoop and skip_one over *report* (every read returns it);
        the final loop status and the scripts sent."""
        sent = []
        conn = mock.Mock()
        conn.run_write.side_effect = lambda script, **kwargs: sent.append(script)
        loop = rp.SkipLoop(conn, name, codes, 1, poll_s=1.0, settle_s=0, sleep=lambda seconds: None)
        with mock.patch.object(rp, 'read_status', lambda _conn: copy.deepcopy(report)):
            final = loop.run()
        return final, sent

    def test_review_and_send_use_the_plan_read_status_built_on_raw_text(self):
        cases = [(name, status(name)[0]) for name in STATUS_FIXTURES]
        cases += [('mysql worker 1396', self.mta()), ('mysql applier 1396', self.applier()),
                  ('mariadb 1396', self.mariadb()),
                  ('mysql worker 1064 hidden', self.mta(errno='1064', cause=self.echo_of_secret())),
                  ('mysql applier 1064 hidden', self.applier(reason=self.ECHO % self.SECRET, errno='1064')),
                  ('mariadb 1064 hidden', self.mariadb(errno='1064', text=self.echo_of_secret()))]
        checked = []
        for label, report in cases:
            for c in report.get('channels') or ():
                plan = c.get('skip_plan')
                if not plan or not plan['available']:
                    continue
                with self.subTest(case=label, channel=c['name']):
                    expect = rp.check_expect(plan['identity'])
                    self.assertIsNone(rp.loop_failure_problem(report, c['name'], expect, plan['statements']))
                    conn = mock.Mock()
                    with mock.patch.object(rp, 'read_status', lambda _conn, report=report: copy.deepcopy(report)):
                        result = rp.skip_one(conn, c['name'], expect, confirmed=True, statements=plan['statements'],
                                             settle_s=0)
                    self.assertEqual(conn.run_write.call_count, 1, result['message'])
                    self.assertEqual(result['plan']['identity'], plan['identity'])
                    self.assertEqual(result['plan']['statements'], plan['statements'])
                    checked.append(label)
        self.assertIn('mysql worker 1064 hidden', checked)
        self.assertIn('mariadb-11.4-error', checked)

    def test_loop_sends_nothing_where_the_plan_on_raw_text_refuses(self):
        # The worker's own text names one transaction and its
        # APPLYING_TRANSACTION another: read_status plans nothing. With the
        # text hidden, a plan built again from the report only sees the
        # coordinator summary's GTID.
        for errno in ('1064', '1396'):
            with self.subTest(errno=errno):
                report = self.mta(errno=errno, cause=self.echo_of_secret(), applying=self.OTHER_GTID)
                plan = channel(report)['skip_plan']
                self.assertFalse(plan['available'])
                self.assertIn('APPLYING_TRANSACTION', plan['message'])
                final, sent = self.loop_over(report, [int(errno)])
                self.assertEqual(sent, [])
                self.assertEqual((final['stop_reason'], final['skips_done']), ('refused', 0))
                self.assertIn('APPLYING_TRANSACTION', final['error'])
                self.assertNotIn(self.SECRET, json.dumps(final))

    def test_mariadb_counter_plan_keeps_its_source_log_file_check_for_a_hidden_row_error(self):
        row = ("Could not execute Write_rows_v1 event on table shop.t; Variable 'sql_mode' can't be set to the "
               "value of '%s', Error_code: 1231; handler error HA_ERR_GENERIC; the event's master log %s, "
               "end_log_pos 0")
        probe = channel(self.mariadb(), 'src1')
        relay_file = (probe.get('relay') or {}).get('source_log_file') or probe['position']['exec_file']
        other = self.mariadb(errno='1231', text=row % (self.SECRET, 'other-bin.000009'))
        plan = channel(other, 'src1')['skip_plan']
        self.assertFalse(plan['available'])
        self.assertIn('different source log files', plan['message'])
        final, sent = self.loop_over(other, [1231], name='src1')
        self.assertEqual(sent, [])
        self.assertEqual((final['stop_reason'], final['skips_done']), ('refused', 0))
        self.assertIn('different source log files', final['error'])
        same = self.mariadb(errno='1231', text=row % (self.SECRET, relay_file))
        plan = channel(same, 'src1')['skip_plan']
        self.assertTrue(plan['available'], plan['message'])
        self.assertIsNone(rp.loop_failure_problem(same, 'src1', rp.check_expect(plan['identity']),
                                                  plan['statements']))
        self.assertNotIn(self.SECRET, json.dumps(other) + json.dumps(same))

    def test_a_table_name_that_redaction_changes_reviews_normally(self):
        table = "shop.password='x'"
        cause = ("Could not execute Write_rows event on table %s; Duplicate entry '1' for key 't.PRIMARY', "
                 "Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; the event's master log mysql-bin.090021, "
                 "end_log_pos 163086271" % table)
        report = self.mta(errno='1062', cause=cause)
        plan = channel(report)['skip_plan']
        self.assertTrue(plan['available'], plan['message'])
        self.assertEqual(plan['identity']['worker_error']['table'], table)
        self.assertIsNone(rp.loop_failure_problem(report, '', rp.check_expect(plan['identity']), plan['statements']))

    # ---- the credential rule covers every error number (FXSEC-CE C2) -------------

    def test_any_error_number_hides_the_server_text_once_the_statement_carried_a_credential(self):
        statement = "CREATE USER a IDENTIFIED BY 'first', b IDENTIFIED BY '%s'" % self.SECRET
        echo = self.ECHO % self.SECRET
        # The "different errors" forms carry the replica's own error text
        # under another number: 0 on MariaDB (mariadb-server
        # sql/log_event_server.cc:2247-2256), ER_INCONSISTENT_ERROR on MySQL
        # (mysql-server sql/log_event.cc:4838-4846).
        maria_diff = ("Query caused different errors on master and slave.     Error on master: message (format)='%s' "
                      "error code=%d ; Error on slave: actual message='%s', error code=%d. Default database: '%s'. "
                      "Query: '%s'" % ('Operation %s failed for %.256s', 1396, echo, 1064, 'shop', statement))
        mysql_diff = ("Query caused different errors on source and replica. Error on source: message (format)='%s' "
                      "error code=%d; Error on replica:actual message='%s', error code=%d. Default database:'%s'. "
                      "Query:'%s'" % ('Operation %s failed for %.256s', 1396, echo, 1064, 'shop', statement))
        # Errors 1432 and 1433 quote 64 characters of a FEDERATED connection
        # string (mysql-server share/messages_to_clients.txt:5619-5623).
        url = 'mysql://replication_reader:%s-generated-password-0123456789@db.internal:3306/shop/t' % self.SECRET
        federated = ("Error '%s' on query. Default database: 'shop'. Query: '%s'" % (
            "Can't create federated table. The data source connection string '%s' is not in the correct format"
            % url[:64], "CREATE TABLE f (a INT) ENGINE=FEDERATED CONNECTION='%s'" % url))
        for label, report, name in (
                ('mariadb different errors, number 0', self.mariadb(errno='0', text=maria_diff), 'src1'),
                ('mysql applier different errors', self.applier(errno='13112', text=mysql_diff), ''),
                ('mysql worker different errors', self.mta(errno='13112', cause=mysql_diff), ''),
                ('mysql applier federated 1432', self.applier(errno='1432', text=federated), ''),
                ('mariadb federated 1432', self.mariadb(errno='1432', text=federated), 'src1'),
                ('mysql worker 1396', self.mta(), ''),
                ('mariadb 1396', self.mariadb(), 'src1')):
            with self.subTest(case=label):
                self.assertNotIn(self.SECRET, json.dumps(report))
                c = channel(report, name)
                failure = c['failure']
                if failure is None:
                    self.assertEqual(c['sql']['error']['message'], rp.TEXT_HIDDEN)
                    continue
                self.assertEqual(failure['message'], 'ERROR %d: %s' % (failure['errno'], rp.TEXT_HIDDEN))
                self.assertIn(failure['reason'], (None, rp.TEXT_HIDDEN))
                self.assertTrue(failure['redacted'])


if __name__ == '__main__':
    unittest.main()


class FullAnalysisReplicationErrorTests(unittest.TestCase):
    """Release gate F4 variant: the Full analysis replication check prints
    the applier and receiver errors through the replication projection."""

    def test_applier_and_receiver_errors_hide_the_credential(self):
        from myflames import server_checks
        from myflames.perf_common import Server
        server = Server({'version': '8.4.11', 'performance_schema': 'ON'}, {'Uptime': '500'})
        failed = ("Error 'Operation CREATE USER failed for 'u'@'%' on query. Default database: ''. "
                  "Query: 'CREATE USER 'u'@'%' IDENTIFIED BY 'Fa-S3cret''")
        row = {'Channel_Name': '', 'Replica_IO_Running': 'No', 'Replica_SQL_Running': 'No',
               'Seconds_Behind_Source': None, 'Last_IO_Errno': '1396', 'Last_IO_Error': failed,
               'Last_SQL_Errno': '1396', 'Last_SQL_Error': failed}
        checks = server_checks._replication(server, {'replicas': [row]})
        text = json.dumps(checks)
        self.assertNotIn('Fa-S3cret', text)
        self.assertIn('applier error 1396', text)
        from myflames import replication
        self.assertIn(replication.TEXT_HIDDEN, text)

    def test_echo_error_shows_only_the_error_number_sentence(self):
        from myflames import replication
        echo = ("You have an error in your SQL syntax; check the manual that corresponds to your "
                "MySQL server version for the right syntax to use near 'S3cret!'' at line 1")
        shown = replication.display_error(
            "Error '%s' on query. Default database: ''. Query: 'ALTER USER u IDENTIFIED BY 'S3cret!''" % echo, 1064)
        self.assertNotIn('S3cret!', shown)
        self.assertIsNone(replication.display_error(None, None))

