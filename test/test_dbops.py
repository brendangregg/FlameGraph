"""The shared write safety layer (myflames/dbops.py): classification, the
confirmation policy, privilege hints, redaction, and the audit trail.

Every test that reaches the workspace database uses a temporary HOME and
MYFLAMES_SECRET_BACKEND=vault, never ~/.myflames or the OS keychain.
"""
import ast
import contextlib
import csv
import gc
import html
import io
import json
import os
from pathlib import Path
import random
import re
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from myflames import dbops, ui
from myflames.workspace_store import WorkspaceStore, validate_session_state
from _reviewed_replay import evidence_options


def _budget(seconds):
    """Return the absolute timing bound unchanged.

    Python 3.14 is the only supported interpreter, so no scaling for older,
    slower interpreters is needed; quadratic paths still exceed the budget by
    a wide margin.
    """
    return seconds


class TargetGaleraIdentityTests(unittest.TestCase):
    """A configured but disconnected MariaDB provider has no provider UUID."""

    def test_nil_galera_node_uuid_is_not_a_session_identity(self):
        for engine, identity in (
                ('mariadb', dict(server_id='1', hostname='node', port='3306')),
                ('mysql', dict(server_uuid='11111111-2222-3333-4444-555555555555'))):
            with self.subTest(engine=engine):
                with self.assertRaisesRegex(ValueError, 'Galera node UUID is missing or invalid'):
                    dbops.target_session_guard(engine, dict(identity,
                        wsrep_gcomm_uuid='00000000-0000-0000-0000-000000000000'))

    class Connection(object):
        def __init__(self, status=None, status_error=None, read_error=None):
            self.variables = dict(server_id='1', hostname='maria-standalone', port='3306',
                                  version='13.0.2-MariaDB', version_comment='MariaDB Server',
                                  wsrep_on='OFF', wsrep_provider='/usr/lib/galera/libgalera_smm.so')
            self.status = dict(status or {})
            self.status_error = status_error
            self.read_error = read_error
            self.calls = []

        @evidence_options
        def run(self, sql, extra_flags=None, **kwargs):
            from test_topology_links import answer_evidence
            self.calls.append(sql)
            values = dict(self.variables)
            values.update(self.status)
            if self.status_error:
                from myflames.connector import ConnectorError
                raise ConnectorError(self.status_error)
            return answer_evidence(sql, extra_flags, kwargs.get('timeout'), self._plain, values)

        def _plain(self, sql, extra_flags, timeout):
            from myflames.connector import ConnectorError
            if 'SHOW GLOBAL STATUS' in sql:
                if self.status_error:
                    raise ConnectorError(self.status_error)
                names = re.findall(r"'([^']+)'", sql)
                return ''.join('%s\t%s\n' % (name, self.status[name]) for name in names if name in self.status)
            if self.read_error:
                raise ConnectorError(self.read_error)
            return '1\n'

    def test_disabled_disconnected_provider_binds_status_in_one_packet(self):
        for flags in ([], ['--xml']):
            with self.subTest(flags=flags):
                raw = self.Connection({'wsrep_connected': 'OFF', 'wsrep_cluster_size': '0'})
                conn = dbops.TargetEvidenceConnection(raw)
                self.assertEqual(conn.run('SELECT 1', extra_flags=flags), '1\n')
                identity = dbops.target_galera_identity(conn, 'mariadb',
                    {key: raw.variables[key] for key in ('server_id', 'hostname', 'port', 'version')}, {})
                guard = dbops.target_session_guard('mariadb', identity)
                self.assertIs(identity.get('wsrep_disconnected_provider'), True)
                self.assertIn('@@global.hostname', guard[0])
                self.assertIn('@@global.wsrep_on <=> 0', guard[0])
                self.assertIn("VARIABLE_NAME = 'wsrep_connected') <=> 'OFF'", guard[0])
                self.assertIn(" OR NOT ((SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
                              " WHERE VARIABLE_NAME = 'wsrep_cluster_size') <=> '0')", guard[0])
                self.assertNotIn('wsrep_gcomm_uuid', guard[0])
                self.assertFalse(dbops.target_has_galera(conn.variables, 'mariadb'))
                self.assertEqual(len(raw.calls), 1, 'status and identity must use one login')
                self.assertEqual(sum(sql.count('SELECT 1\n') for sql in raw.calls), 1)
                self.assertEqual(conn.run('SELECT 1'), '1\n')
                self.assertEqual(len(raw.calls), 2)

    def test_editor_style_wsrep_off_identity_does_not_request_a_waiver(self):
        identity = dict(server_id='1', hostname='maria-editor', port='3306', wsrep_on='OFF')
        ordinary = dbops.target_session_guard('mariadb', identity)
        self.assertNotIn('wsrep', ordinary[0])
        for marker in (False, 'true', 'OFF', 1, 1.0, None, [], {}):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, 'disconnected.provider.*invalid.*Nothing was sent'):
                    dbops.target_session_guard('mariadb',
                        dict(identity, wsrep_disconnected_provider=marker))

    def test_disconnected_provider_marker_is_derived_from_current_evidence(self):
        raw = self.Connection()
        identity = {key: raw.variables[key] for key in ('server_id', 'hostname', 'port', 'version')}
        identity['wsrep_disconnected_provider'] = True
        evidence = dict(raw.variables, wsrep_provider='none',
                        wsrep_connected='OFF', wsrep_cluster_size='0')
        ordinary = dbops.target_galera_identity(None, 'mariadb', identity, evidence)
        self.assertNotIn('wsrep_disconnected_provider', ordinary)

    def test_mysql_percona_and_pxc_never_waive_a_loaded_provider(self):
        values = dict(self.Connection().variables, wsrep_connected='OFF', wsrep_cluster_size='0')
        identity = {'server_uuid': '11111111-2222-3333-4444-555555555555'}
        for engine in ('mysql', 'percona', 'percona_server', 'pxc'):
            with self.subTest(engine=engine):
                self.assertTrue(dbops.target_has_galera(values, engine))
                bound = dbops.target_galera_identity(None, engine, identity, values)
                self.assertNotIn('wsrep_disconnected_provider', bound)
                with self.assertRaisesRegex(ValueError, 'Galera node UUID is missing'):
                    dbops.target_session_guard(engine, bound)

    def test_same_node_uuid_allows_volatile_connection_status_between_packets(self):
        node_uuid = '11111111-2222-3333-4444-555555555555'
        for flags in ([], ['--xml']):
            with self.subTest(flags=flags):
                raw = self.Connection({'wsrep_gcomm_uuid': node_uuid,
                                       'wsrep_connected': 'ON', 'wsrep_cluster_size': '3'})
                conn = dbops.TargetEvidenceConnection(raw)
                self.assertEqual(conn.run('SELECT 1', extra_flags=flags), '1\n')
                raw.status['wsrep_cluster_size'] = '2'
                self.assertEqual(conn.run('SELECT 1', extra_flags=flags), '1\n')
                raw.status.update(wsrep_connected='OFF', wsrep_cluster_size='0')
                self.assertEqual(conn.run('SELECT 1', extra_flags=flags), '1\n')
                bound = dbops.target_galera_identity(conn, 'mariadb', raw.variables, {})
                self.assertNotIn('wsrep_disconnected_provider', bound)
                self.assertIn(node_uuid, dbops.target_session_guard('mariadb', bound)[0])
                self.assertEqual(conn.variables['wsrep_cluster_size'], '0')
                self.assertEqual(len(raw.calls), 3)

    def test_waived_packet_then_connected_packet_refuses_the_scope(self):
        from myflames.connector import ConnectorError
        for node_uuid in (None, '11111111-2222-3333-4444-555555555555'):
            with self.subTest(node_uuid=node_uuid):
                raw = self.Connection({'wsrep_connected': 'OFF', 'wsrep_cluster_size': '0'})
                conn = dbops.TargetEvidenceConnection(raw)
                self.assertEqual(conn.run('SELECT 1'), '1\n')
                raw.status.update(wsrep_connected='ON', wsrep_cluster_size='3')
                if node_uuid:
                    raw.status['wsrep_gcomm_uuid'] = node_uuid
                with self.assertRaisesRegex(ConnectorError, 'identity check'):
                    conn.run('SELECT 1')
                with self.assertRaisesRegex(ConnectorError, 'identity check'):
                    conn.run_write('SET GLOBAL max_connections = 200')
                self.assertEqual(len(raw.calls), 2)

    def test_missing_status_snapshot_cannot_bypass_galera_identity(self):
        values = self.Connection().variables
        self.assertTrue(dbops.target_has_galera(values, 'mariadb'))
        self.assertTrue(dbops.target_has_galera(dict(values, wsrep_connected='OFF'), 'mariadb'))
        self.assertTrue(dbops.target_has_galera(dict(values, wsrep_cluster_size='0'), 'mariadb'))

    def test_optional_read_error_keeps_proven_disconnected_identity(self):
        from myflames.connector import ConnectorError
        raw = self.Connection({'wsrep_connected': 'OFF', 'wsrep_cluster_size': '0'}, read_error="ERROR 1146 (42S02): Table 'optional' does not exist")
        conn = dbops.TargetEvidenceConnection(raw)
        with self.assertRaisesRegex(ConnectorError, 'ERROR 1146'):
            conn.run('SELECT 1')
        conn.check()
        self.assertIsNone(conn.problem)
        raw.read_error = None
        self.assertEqual(conn.run('SELECT 1'), '1\n')

    def test_connected_or_unknown_provider_status_requires_uuid(self):
        from myflames.connector import ConnectorError
        statuses = ({}, {'wsrep_connected': 'OFF'}, {'wsrep_cluster_size': '0'},
                    {'wsrep_connected': None, 'wsrep_cluster_size': None},
                    {'wsrep_connected': '0', 'wsrep_cluster_size': '0'},
                    {'wsrep_connected': 'ON'}, {'wsrep_cluster_size': '1'},
                    {'wsrep_connected': 'OFF', 'wsrep_cluster_size': '3'},
                    {'wsrep_connected': 'unknown'}, {'wsrep_cluster_size': 'invalid'},
                    {'wsrep_cluster_size': '-1'})
        for status in statuses:
            with self.subTest(status=status):
                conn = dbops.TargetEvidenceConnection(self.Connection(status))
                with self.assertRaisesRegex(ConnectorError, 'identity check'):
                    conn.run('SELECT 1')

    def test_alternating_equal_identity_backends_cannot_supply_disconnected_waiver(self):
        from myflames.connector import ConnectorError

        class Router(self.Connection):
            def run(self, sql, **kwargs):
                # Ordinary identity fields match. The first login is connected,
                # the next is disconnected, exactly the old nested-read bypass.
                self.status = ({'wsrep_connected': 'ON', 'wsrep_cluster_size': '3'}
                               if len(self.calls) % 2 == 0 else
                               {'wsrep_connected': 'OFF', 'wsrep_cluster_size': '0'})
                return super(Router, self).run(sql, **kwargs)

        raw = Router()
        conn = dbops.TargetEvidenceConnection(raw)
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            conn.run('SELECT 1')
        self.assertEqual(len(raw.calls), 1)
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            conn.run('SELECT 1')
        self.assertEqual(len(raw.calls), 1, 'identity refusals remain sticky')

    def test_disconnected_waiver_refuses_reconnected_write_packet(self):
        from _reviewed_replay import guarded_packets
        from myflames.connector import ConnectorError
        raw = self.Connection({'wsrep_connected': 'OFF', 'wsrep_cluster_size': '0'})
        conn = dbops.TargetEvidenceConnection(raw)
        conn.run('SELECT 1')
        identity = dbops.target_galera_identity(conn, 'mariadb',
            {key: raw.variables[key] for key in ('server_id', 'hostname', 'port', 'version')}, {})
        guard = dbops.target_session_guard('mariadb', identity)
        script, lines = dbops.target_guarded_script(guard, ['SET GLOBAL max_connections = 200'])
        for on, connected, size in (('ON', 'OFF', '0'), ('OFF', 'ON', '0'), ('OFF', None, '0'),
                                    ('OFF', 'OFF', None), ('OFF', 'OFF', '1'), ('OFF', 'OFF', '3'),
                                    ('OFF', 'OFF', '0')):
            with self.subTest(wsrep_on=on, wsrep_connected=connected, wsrep_cluster_size=size):
                sent = []
                failure = None
                # A transport replay evaluates the guard before acknowledging
                # or executing its protected statement. No dbops policy is mocked.
                try:
                    for packet_guard, statement, line in guarded_packets(script):
                        changed = ('@@global.wsrep_on <=> 0' in packet_guard and on != 'OFF')
                        changed |= ("VARIABLE_NAME = 'wsrep_connected') <=> 'OFF'" in packet_guard
                                    and connected != 'OFF')
                        changed |= (" OR NOT ((SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
                                    " WHERE VARIABLE_NAME = 'wsrep_cluster_size') <=> '0')" in packet_guard
                                    and size != '0')
                        if changed:
                            raise ConnectorError('ERROR 1242 (21000) at line %d: Subquery returns more than 1 row' % line)
                        sent.append(statement)
                except ConnectorError as exc:
                    failure = dbops.target_guard_failed(exc, lines)
                if (on, connected, size) == ('OFF', 'OFF', '0'):
                    self.assertIsNone(failure)
                    self.assertEqual(sent, ['SET GLOBAL max_connections = 200'])
                else:
                    self.assertIsNotNone(failure)
                    self.assertEqual(failure['outcome'], 'identity_mismatch')
                    self.assertIn('Nothing was sent.', failure['message'])
                    self.assertEqual(sent, [])

    def test_unreadable_provider_status_is_not_disconnected(self):
        from myflames.connector import ConnectorError
        for problem in ('ERROR 1227 (42000): Access denied', 'Connection timed out'):
            with self.subTest(problem=problem):
                conn = dbops.TargetEvidenceConnection(self.Connection(status_error=problem))
                with self.assertRaisesRegex(ConnectorError, 'identity check'):
                    conn.run('SELECT 1')

    def test_readable_galera_uuid_stays_bound_with_wsrep_off(self):
        node_uuid = '11111111-2222-3333-4444-555555555555'
        raw = self.Connection({'wsrep_gcomm_uuid': node_uuid})
        conn = dbops.TargetEvidenceConnection(raw)
        self.assertEqual(conn.run('SELECT 1'), '1\n')
        identity = dbops.target_galera_identity(conn, 'mariadb', raw.variables, {})
        self.assertIn(node_uuid, dbops.target_session_guard('mariadb', identity)[0])
        self.assertEqual(len(raw.calls), 1)

    def test_mariadb_server_uid_captured_validated_and_guarded(self):
        from myflames.connector import ConnectorError
        uid_a = 'AQEBAQEBAQEBAQEBAQEBAQEBAQE='
        uid_b = 'AgICAgICAgICAgICAgICAgICAgI='
        self.assertIn('server_uid', dbops._EVIDENCE_VARIABLES)

        # Standalone rotating MariaDB backends identical except for server_uid
        # must fail closed inside TargetEvidenceConnection.
        for second_uid in (uid_b, 'unknown'):
            with self.subTest(second_uid=second_uid):
                class RotatingStandalone(self.Connection):
                    def __init__(self):
                        super(RotatingStandalone, self).__init__()
                        self.variables = dict(server_id='1', hostname='maria-rot', port='3306',
                                              version='11.8.9-MariaDB', version_comment='MariaDB Server',
                                              wsrep_on='OFF', wsrep_provider='none', server_uid=uid_a)

                    def run(self, sql, **kwargs):
                        self.variables['server_uid'] = uid_a if len(self.calls) == 0 else second_uid
                        return super(RotatingStandalone, self).run(sql, **kwargs)

                conn = dbops.TargetEvidenceConnection(RotatingStandalone())
                self.assertEqual(conn.run('SELECT 1'), '1\n')
                with self.assertRaisesRegex(ConnectorError, 'identity check'):
                    conn.run('SELECT 2')

        # target_galera_identity carries valid MariaDB server_uid, drops 'unknown',
        # and strips any stale prior server_uid.
        base = {'server_id': '1', 'hostname': 'maria-host', 'port': '3306', 'version': '11.4.13-MariaDB'}
        carried = dbops.target_galera_identity(None, 'mariadb', base,
            dict(base, wsrep_on='OFF', wsrep_provider='none', server_uid=uid_a))
        self.assertEqual(carried['server_uid'], uid_a)
        for omitted in ('unknown', 'UNKNOWN', '', None):
            with self.subTest(omitted=omitted):
                ev = dict(base, wsrep_on='OFF', wsrep_provider='none')
                if omitted is not None:
                    ev['server_uid'] = omitted
                cleaned = dbops.target_galera_identity(None, 'mariadb', dict(base, server_uid=uid_a), ev)
                self.assertNotIn('server_uid', cleaned)
        mysql_out = dbops.target_galera_identity(None, 'mysql',
            {'server_uuid': '11111111-2222-3333-4444-555555555555'}, {'wsrep_on': 'OFF'})
        self.assertNotIn('server_uid', mysql_out)

        # TargetEvidenceConnection refuses if reviewed identity server_uid disagrees.
        raw = self.Connection()
        raw.variables = dict(base, version_comment='MariaDB Server', wsrep_on='OFF', wsrep_provider='none', server_uid=uid_a)
        conn = dbops.TargetEvidenceConnection(raw)
        conn.run('SELECT 1')
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            dbops.target_galera_identity(conn, 'mariadb', dict(base, server_uid=uid_b), {})
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            dbops.target_galera_identity(conn, 'mariadb', dict(base), {'server_uid': uid_b})

        # target_session_guard adds BINARY @@global.server_uid when carried, omits when absent, rejects invalid.
        guard_with = dbops.target_session_guard('mariadb', carried)[0]
        self.assertIn("OR NOT (BINARY @@global.server_uid <=> BINARY '%s')" % uid_a, guard_with)
        guard_without = dbops.target_session_guard('mariadb', base)[0]
        self.assertNotIn('server_uid', guard_without)
        for bad_uid in (None, '', 'unknown', 'UNKNOWN', 123, True, "bad'uid", 'bad\\uid', 'a' * 65):
            with self.subTest(bad_uid=bad_uid):
                with self.assertRaisesRegex(ValueError, 'server UID is missing or invalid'):
                    dbops.target_session_guard('mariadb', dict(base, server_uid=bad_uid))

    def test_evidence_packet_keeps_charset_guard_in_detached_retry(self):
        # The merged evidence packet: non-ASCII statements carry the client
        # character set guard in the first packet and in the detached Galera
        # retry; ASCII statements carry it in neither.
        from myflames.connector import ConnectorError, PartialReadError

        ERR_1047 = "mysql client exited 1: ERROR 1047 (08S01) at line 2: WSREP has not yet prepared node for application use"
        guard = dbops.charset_session_guard()[0]
        for sql, guarded in (("SHOW GLOBAL STATUS LIKE 'wsrep_\u00e9'", True),
                             ("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'", False)):
            with self.subTest(guarded=guarded):
                calls = []

                class Always1047(object):
                    password = None
                    def run(self, packet, extra_flags=None, **kwargs):
                        calls.append(packet)
                        raise PartialReadError(ERR_1047, '')

                ev = dbops.TargetEvidenceConnection(Always1047())
                with self.assertRaises(ConnectorError):
                    ev.run(sql)
                self.assertEqual(len(calls), 2)
                first, retry = calls
                self.assertNotIn(dbops._DETACHED_WSREP_FROM, first)
                self.assertIn(dbops._DETACHED_WSREP_FROM, retry)
                for packet in (first, retry):
                    self.assertEqual(guard in packet, guarded)
                    if guarded:
                        self.assertLess(packet.index(guard), packet.index("SELECT 'myflames_evidence_"))
                    delimiter = packet.split("\n", 1)[0].split(" ", 1)[1]
                    self.assertTrue(packet.endswith(delimiter + "\n"))
                    self.assertEqual(packet.count(delimiter), 2)

    def test_detached_wsrep_1047_retry_rules_and_server_version(self):
        from myflames.connection_groups import ProfileReadError
        from myflames.connector import ConnectorError, PartialReadError

        ERR_1047 = "mysql client exited 1: ERROR 1047 (08S01) at line 2: WSREP has not yet prepared node for application use"
        NODE_A = {
            'server_uuid': '11111111-2222-3333-4444-555555555555',
            'version': '5.7.44-48-57',
            'version_comment': 'Percona XtraDB Cluster (GPL)',
            'wsrep_provider': '/usr/lib64/galera3/libgalera_smm.so',
            'wsrep_gcomm_uuid': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
            'wsrep_connected': 'ON',
            'wsrep_cluster_size': '2',
        }
        NODE_B = dict(NODE_A, wsrep_gcomm_uuid='bbbbbbbb-cccc-dddd-eeee-ffffffffffff')

        def make_prefix(sql, vals):
            marker = re.search(r"SELECT '(myflames_evidence_[0-9a-f]{32})'", sql).group(1)
            return ''.join('%s\t%s\n' % (k, v) for k, v in vals.items()) + marker + '\n'

        # 1. Plain ConnectorError with 1047 + WSREP text NEVER retries (no stdout proof).
        for label, exc_factory in (
            ('plain_connector_1047', lambda sql: ConnectorError(ERR_1047)),
            ('partial_1047_other_text', lambda sql: PartialReadError(
                'mysql client exited 1: ERROR 1047 (08S01) at line 2: Unknown command', '')),
            ('partial_other_code_wsrep_text', lambda sql: PartialReadError(
                'mysql client exited 1: ERROR 1205 (HY000) at line 2: WSREP has not yet prepared node for application use', '')),
            ('partial_1047_after_marker_ran', lambda sql: PartialReadError(ERR_1047, make_prefix(sql, NODE_A))),
        ):
            with self.subTest(case=label):
                calls = []

                class Raw(object):
                    password = None
                    def run(self, sql, extra_flags=None, **kwargs):
                        calls.append(sql)
                        raise exc_factory(sql)

                ev = dbops.TargetEvidenceConnection(Raw())
                with self.assertRaises(ConnectorError):
                    ev.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
                self.assertEqual(len(calls), 1, 'must not retry for %s' % label)
                self.assertFalse(ev._detached_select)

        # 2. Two 1047 failures poison the scope (sticky refusal, no 3rd call).
        two_calls = []

        class Always1047(object):
            password = None
            def run(self, sql, extra_flags=None, **kwargs):
                two_calls.append(sql)
                raise PartialReadError(ERR_1047, '')

        ev_poison = dbops.TargetEvidenceConnection(Always1047())
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            ev_poison.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        self.assertEqual(len(two_calls), 2)
        self.assertTrue(ev_poison._detached_select)
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            ev_poison.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        self.assertEqual(len(two_calls), 2, 'poisoned scope must refuse without another login')

        # 3. Evidence from two different nodes across packets is refused and poisons scope.
        node_calls = [0]

        class FlippingNode(object):
            password = None
            def run(self, sql, extra_flags=None, **kwargs):
                node_calls[0] += 1
                if dbops._DETACHED_WSREP_FROM not in sql:
                    raise PartialReadError(ERR_1047, '')
                vals = NODE_A if node_calls[0] <= 2 else NODE_B
                return make_prefix(sql, vals) + "wsrep_cluster_status\tnon-Primary\n"

        ev_flip = dbops.TargetEvidenceConnection(FlippingNode())
        ev_flip.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            ev_flip.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        before_sticky = node_calls[0]
        with self.assertRaisesRegex(ConnectorError, 'identity check'):
            ev_flip.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        self.assertEqual(node_calls[0], before_sticky)

        # 4. Write is sent exactly once through run_write (never retried on 1047).
        write_calls = []

        class WriteOnce(object):
            password = None
            def run_write(self, sql, **kwargs):
                write_calls.append(sql)
                raise PartialReadError(ERR_1047, '')

        ev_write = dbops.TargetEvidenceConnection(WriteOnce())
        with self.assertRaises(PartialReadError):
            ev_write.run_write("SET GLOBAL wsrep_provider_options = 'pc.bootstrap=YES';")
        self.assertEqual(len(write_calls), 1)

        # 5. Consent recheck on retry: revoking consent before retry raises ProfileReadError and poisons scope.
        consent_calls = []

        class RevokedOnRetry(object):
            password = None
            def run(self, sql, extra_flags=None, **kwargs):
                consent_calls.append(sql)
                if len(consent_calls) == 1:
                    raise PartialReadError(ERR_1047, '')
                raise ProfileReadError('Connection left the topology.')

        ev_consent = dbops.TargetEvidenceConnection(RevokedOnRetry())
        with self.assertRaisesRegex(ProfileReadError, 'left the topology'):
            ev_consent.run("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status'")
        self.assertEqual(len(consent_calls), 2)
        with self.assertRaisesRegex(ProfileReadError, 'left the topology'):
            ev_consent.check()

        # 6. TargetEvidenceConnection.server_version() works on detached PXC 5.7 (retries body with _DETACHED_WSREP_FROM).
        ver_calls = []

        class DetachedVersionNode(object):
            password = None
            def run(self, sql, extra_flags=None, **kwargs):
                ver_calls.append(sql)
                if dbops._DETACHED_WSREP_FROM not in sql:
                    raise PartialReadError(ERR_1047, '')
                if ('SELECT @@version' + dbops._DETACHED_WSREP_FROM) not in sql:
                    raise PartialReadError(ERR_1047, make_prefix(sql, NODE_A))
                return make_prefix(sql, NODE_A) + "5.7.44-48-57\n"

        ev_ver = dbops.TargetEvidenceConnection(DetachedVersionNode())
        self.assertEqual(ev_ver.server_version(), '5.7.44-48-57')
        self.assertEqual(len(ver_calls), 3)
        self.assertIn('SELECT @@version' + dbops._DETACHED_WSREP_FROM, ver_calls[-1])

    def test_mariadb_version_clause_uses_binary_hex_and_rejects_invalid_values(self):
        base = {'server_id': '1', 'hostname': 'maria-host', 'port': '3306'}
        for version in ('11.4.13-MariaDB', "11.4.13-'custom\\v'", 'é' * 32):
            with self.subTest(version=version):
                guard = dbops.target_session_guard('mariadb', dict(base, version=version))
                expected = "OR NOT (BINARY @@global.version <=> BINARY X'%s')" % version.encode('utf-8').hex()
                self.assertIn(expected, guard[0])
                self.assertNotIn("\\", guard[0])
                for backslash_escapes in (True, False):
                    script, lines = dbops.target_guarded_script(
                        guard, ['SET GLOBAL max_connections = 200'],
                        backslash_escapes=backslash_escapes, engine='mariadb')
                    self.assertIn(expected, script)
                    self.assertEqual(len(lines), 1)
        for bad_version in (None, 123, True, False, '', '11.4\x00', '11.4\r', '11.4\n',
                            'a' * 65, 'é' * 32 + 'a', '\ud800'):
            with self.subTest(bad_version=repr(bad_version)):
                with self.assertRaisesRegex(ValueError, 'server version is missing or invalid'):
                    dbops.target_session_guard('mariadb', dict(base, version=bad_version))


class EvidenceReadFailureTests(unittest.TestCase):
    REFUSAL = ("Review evidence did not come from one identified server. Nothing was sent. "
               "Refresh and review again.")

    def assert_read_failure(self, raw, original, detail=""):
        from myflames.connector import ConnectorError
        conn = dbops.TargetEvidenceConnection(raw)
        self.assertIsNone(conn.read_failure)
        message = "The identity check could not run: " + detail + self.REFUSAL
        for read in (lambda: conn.run("SELECT 1"), conn.check, lambda: conn.run("SELECT 2")):
            with self.assertRaises(ConnectorError) as caught:
                read()
            error = caught.exception
            self.assertEqual(error.identity_outcome, "identity_unavailable")
            self.assertIs(conn.read_failure, original)
            self.assertIs(error.read_failure, original)
            # The raw client error stays on the attribute only: chaining it
            # as __cause__ would put client stderr into logged tracebacks.
            self.assertIsNone(error.__cause__)
            self.assertEqual(str(error), message)
            self.assertEqual(error.args, (message,))
            for private in ("private-password", "private stderr", "private_column"):
                self.assertNotIn(private, str(error))
        raw.run.assert_called_once()
        self.assertTrue(raw.run.call_args[1]["retain_partial_stdout"])

    def test_line_less_login_refusals_keep_original_cause_and_safe_message(self):
        from myflames.connector import ConnectorError, PartialReadError
        from myflames.reviewed_writes import failed_read_login
        for code in (1045, 1698, 3118, 3955, 4151):
            for error_type in (ConnectorError, PartialReadError):
                with self.subTest(code=code, error_type=error_type.__name__):
                    diagnostic = "ERROR %s (28000): Access denied for user 'private-password'" % code
                    text = "mysql client exited 1: " + diagnostic + "\nprivate stderr: SELECT private_column"
                    original = error_type(text, "") if error_type is PartialReadError else error_type(text)
                    raw = mock.Mock(password="private-password")
                    raw.run.side_effect = original
                    self.assertTrue(failed_read_login(original))
                    self.assert_read_failure(raw, original,
                        "ERROR %s (28000): Access denied for user '[redacted]'. " % code)

    def test_statement_denial_keeps_partial_error_instead_of_parser_error(self):
        from myflames.connector import PartialReadError
        from myflames.reviewed_writes import failed_read_login
        for line in (2, 7):
            with self.subTest(line=line):
                diagnostic = ("ERROR 1142 (42000) at line %s: SHOW command denied to user "
                              "'private-password'" % line)
                original = PartialReadError("mysql client exited 1: " + diagnostic + "\nprivate stderr",
                                            "incomplete identity output\n")
                raw = mock.Mock(password="private-password")
                raw.run.side_effect = original
                self.assertFalse(failed_read_login(original))
                self.assert_read_failure(raw, original,
                    "ERROR 1142 (42000) at line %s: SHOW command denied to user '[redacted]'. " % line)

    def test_transport_failure_without_a_safe_diagnostic_stays_private(self):
        from myflames.connector import ConnectorError
        for error_type in (ConnectorError, OSError, TimeoutError):
            with self.subTest(error_type=error_type.__name__):
                original = error_type("private stderr: private-password SELECT private_column")
                raw = mock.Mock(password="private-password")
                raw.run.side_effect = original
                self.assert_read_failure(raw, original)

    @staticmethod
    def answer(values):
        def reply(sql, extra_flags=None, **kwargs):
            from _reviewed_replay import evidence_output
            marker = re.search(r"SELECT '(myflames_evidence_[0-9a-f]{32})';\n", sql).group(1)
            return evidence_output("1\n", marker, values, xml="--xml" in (extra_flags or []))
        return reply

    def test_invalid_identity_has_no_read_failure(self):
        from myflames.connector import ConnectorError
        for values in ({}, {"server_uuid": "invalid-uuid"}):
            for flags in ([], ["--xml"]):
                with self.subTest(values=values, flags=flags):
                    raw = mock.Mock(password="private-password")
                    raw.run.side_effect = self.answer(values)
                    conn = dbops.TargetEvidenceConnection(raw)
                    with self.assertRaises(ConnectorError) as caught:
                        conn.run("SELECT 1", extra_flags=flags)
                    self.assertEqual(str(caught.exception), "The identity check could not run: " + self.REFUSAL)
                    self.assertIsNone(conn.read_failure)
                    self.assertIsNone(caught.exception.read_failure)
                    self.assertIsNone(caught.exception.__cause__)

    def test_changed_identity_between_packets_has_no_read_failure(self):
        from myflames.connector import ConnectorError
        for flags in ([], ["--xml"]):
            with self.subTest(flags=flags):
                values = {"server_uuid": "11111111-2222-3333-4444-555555555555"}
                raw = mock.Mock(password="private-password")
                raw.run.side_effect = self.answer(values)
                conn = dbops.TargetEvidenceConnection(raw)
                self.assertEqual(conn.run("SELECT 1", extra_flags=flags), "1\n")
                values["server_uuid"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                with self.assertRaises(ConnectorError) as caught:
                    conn.run("SELECT 1", extra_flags=flags)
                self.assertEqual(str(caught.exception), "The identity check could not run: " + self.REFUSAL)
                self.assertIsNone(conn.read_failure)
                self.assertIsNone(caught.exception.read_failure)
                self.assertEqual(conn.variables["server_uuid"], "11111111-2222-3333-4444-555555555555")
                self.assertEqual(raw.run.call_count, 2)

    def test_profile_refusal_is_rethrown_unchanged_without_a_read_failure(self):
        from myflames.connection_groups import ProfileReadError
        original = ProfileReadError("The saved connection left this group. Nothing was sent.")
        raw = mock.Mock(password="private-password")
        raw.run.side_effect = original
        conn = dbops.TargetEvidenceConnection(raw)
        for read in (lambda: conn.run("SELECT 1"), conn.check, lambda: conn.run("SELECT 2")):
            with self.assertRaises(ProfileReadError) as caught:
                read()
            self.assertIs(caught.exception, original)
            self.assertEqual(conn.problem, str(original))
            self.assertIsNone(conn.read_failure)
            self.assertFalse(hasattr(caught.exception, "read_failure"))
        raw.run.assert_called_once()

    def test_cancellation_propagates_and_keeps_the_scope_unusable(self):
        from myflames.connector import ConnectorError
        for error_type in (KeyboardInterrupt, SystemExit):
            with self.subTest(error_type=error_type.__name__):
                original = error_type()
                raw = mock.Mock(password="private-password")
                raw.run.side_effect = original
                conn = dbops.TargetEvidenceConnection(raw)
                with self.assertRaises(error_type) as caught:
                    conn.run("SELECT 1")
                self.assertIs(caught.exception, original)
                with self.assertRaises(ConnectorError) as sticky:
                    conn.check()
                self.assertEqual(sticky.exception.identity_outcome, "identity_unavailable")
                self.assertEqual(str(sticky.exception), "The identity check could not run: " + self.REFUSAL)
                raw.run.assert_called_once()

    def test_validated_statement_error_keeps_optional_read_fallback(self):
        from myflames.connector import ConnectorError, PartialReadError
        values = {"server_uuid": "11111111-2222-3333-4444-555555555555"}
        answer = self.answer(values)

        def denied(sql, **kwargs):
            raise PartialReadError("mysql client exited 1: ERROR 1142 (42000) at line 2: SHOW command denied\n"
                                   "private stderr", answer(sql, **kwargs))

        raw = mock.Mock(password="private-password")
        raw.run.side_effect = denied
        conn = dbops.TargetEvidenceConnection(raw)
        with self.assertRaises(ConnectorError) as caught:
            conn.run("SHOW GLOBAL STATUS")
        self.assertEqual(str(caught.exception), "ERROR 1142 (42000) at line 2: SHOW command denied")
        self.assertFalse(hasattr(caught.exception, "identity_outcome"))
        self.assertIsNone(conn.read_failure)
        self.assertIsNone(conn.problem)
        self.assertEqual(conn.variables, values)
        conn.check()
        raw.run.assert_called_once()


class EvidenceTransportErrorTests(unittest.TestCase):
    def test_timeout_clause_drops_sql_and_preserves_sticky_refusal(self):
        from myflames.connector import ConnectorError
        for duration in ('15', '0.5'):
            with self.subTest(duration=duration):
                raw = mock.Mock(password='private-password')
                raw.run.side_effect = ConnectorError(
                    "Query timed out after %ss: SELECT 'myflames_evidence_%s'; SELECT private_column" %
                    (duration, 'a' * 32))
                conn = dbops.TargetEvidenceConnection(raw)
                with self.assertRaisesRegex(ConnectorError, 'Query timed out after %ss' % duration) as caught:
                    conn.run('SELECT 1')
                for private in ('myflames_evidence_', 'SELECT', 'private_column'):
                    self.assertNotIn(private, str(caught.exception))
                with self.assertRaises(ConnectorError) as sticky:
                    conn.run('SELECT 2')
                self.assertEqual(str(sticky.exception), str(caught.exception))
                raw.run.assert_called_once()
                self.assertIsNone(conn.variables)

    def test_tunnel_diagnostic_redacts_password(self):
        from myflames.ssh_tunnel import Spec, TunnelError, failure_message
        spec = Spec('bastion.example', 'app', 22, 'database.example', 3306)
        error = TunnelError(failure_message('REMOTE HOST IDENTIFICATION HAS CHANGED', spec))
        detail = dbops._evidence_error_text(error, password='bastion.example')
        self.assertIn('has changed since it was saved in known_hosts', detail)
        self.assertIn('[redacted]', detail)
        self.assertNotIn('bastion.example', detail)

    def test_untrusted_client_text_is_not_an_app_timeout(self):
        from myflames.connector import ConnectorError
        for text in ('mysql client exited 1: Query timed out after 15s: SELECT private_column',
                     'client stopped\nQuery timed out after 15s: SELECT private_column',
                     'Query timed out after unknown seconds: SELECT private_column'):
            with self.subTest(text=text):
                self.assertEqual(dbops._evidence_error_text(ConnectorError(text)), '')

    def test_tunnel_diagnostics_cannot_echo_a_private_packet(self):
        from myflames.ssh_tunnel import TunnelError
        for echo in ("SELECT 'myflames_evidence_%s'; SELECT private_column" % ('a' * 32),
                     "SELECT 'myflames_guard_ok_%s_0'; SELECT private_column" % ('a' * 32),
                     '\n--------------\nSELECT private_column\n--------------\n',
                     '\r\n--------------\r\nSELECT private_column\r\n--------------\r\n',
                     '--------------\r\nSELECT private_column\r\n--------------\r\n'):
            with self.subTest(echo=echo):
                self.assertEqual(dbops._evidence_error_text(TunnelError(
                    'The SSH tunnel did not open: ' + echo)), '')

    def test_echo_stripping_handles_line_free_errors_code_free_exits_and_crlf(self):
        from myflames.connector import ConnectorError
        # Line-free ERROR 2013 after LF and CRLF echoes.
        for nl in ('\n', '\r\n'):
            with self.subTest(kind='2013', nl=repr(nl)):
                raw = ('mysql client exited 1: --------------' + nl +
                       "SELECT 'secret';" + nl +
                       '--------------' + nl + nl +
                       'ERROR 2013 (HY000): Lost connection to MySQL server during query')
                exc = ConnectorError(raw)
                expected = 'ERROR 2013 (HY000): Lost connection to MySQL server during query'
                self.assertEqual(dbops.target_error_text(exc), expected)
                self.assertEqual(dbops._evidence_error_text(exc), expected)
        # Code-free exit after LF and CRLF echoes, even with a fake ERROR line inside the SQL echo.
        for nl in ('\n', '\r\n'):
            with self.subTest(kind='code-free', nl=repr(nl)):
                raw = ('mysql client exited 1:' + nl + '--------------' + nl +
                       "SELECT 'secret" + nl + "ERROR 2013 (HY000): fake';" + nl +
                       '--------------' + nl + 'client stopped')
                exc = ConnectorError(raw)
                cleaned = dbops.target_error_text(exc)
                self.assertEqual(cleaned, 'client stopped')
                self.assertNotIn('SELECT', cleaned)
                self.assertNotIn('secret', cleaned)
                self.assertEqual(dbops._evidence_error_text(exc), '')
        # CRLF echo with a line-located diagnostic, including fake ERROR inside the echo.
        crlf_diag = ('mysql client exited 1:\r\n--------------\r\n'
                     "SELECT 'secret\r\nERROR 1242 (21000) at line 1: fake';\r\n"
                     '--------------\r\n\r\n'
                     'ERROR 1142 (42000) at line 2: SELECT command denied')
        exc = ConnectorError(crlf_diag)
        self.assertEqual(dbops.target_error_text(exc), 'ERROR 1142 (42000) at line 2: SELECT command denied')
        self.assertEqual(dbops._evidence_error_text(exc), 'ERROR 1142 (42000) at line 2: SELECT command denied')
        self.assertIsNone(dbops.target_guard_failed(exc, (2,)))
        shifted = dbops.shift_guard_error(exc, (2,))
        self.assertEqual(str(shifted), 'ERROR 1142 (42000) at line 1: SELECT command denied')
        crlf_mismatch = ('--------------\r\nSET @myflames_target = (...)\r\n--------------\r\n'
                         'ERROR 1242 (21000) at line 2: Subquery returns more than 1 row')
        failed = dbops.target_guard_failed(ConnectorError(crlf_mismatch), (2,))
        self.assertEqual(failed['outcome'], 'identity_mismatch')
        # Existing LF diagnostics without/with echo keep today's exact output.
        plain_lf = 'mysql client exited 1: ERROR 1142 (42000) at line 2: denied'
        self.assertEqual(dbops.target_error_text(ConnectorError(plain_lf)), plain_lf)
        echo_lf = ('mysql client exited 1: --------------\nSELECT 1;\n--------------\n'
                   'ERROR 1142 (42000) at line 2: denied')
        self.assertEqual(dbops.target_error_text(ConnectorError(echo_lf)),
                         'ERROR 1142 (42000) at line 2: denied')

    def test_truncated_echo_drops_partial_sql_and_fake_guard_error(self):
        from myflames.connector import ConnectorError
        for nl in ('\n', '\r\n'):
            for prefix in ('', 'mysql client exited 1: ', 'mysql client exited -9: ', 'mysql client exited 1:' + nl):
                with self.subTest(nl=repr(nl), prefix=repr(prefix)):
                    raw = (prefix + '--------------' + nl +
                           "ALTER USER 'app'@'%' IDENTIFIED BY 'trunc-secret-pw'" + nl +
                           'ERROR 1242 (21000) at line 2: Subquery returns more than 1 row')
                    stripped = dbops._without_echo(raw)
                    cleaned = dbops.target_error_text(ConnectorError(raw))
                    for forbidden in ('trunc-secret-pw', 'ALTER USER', 'IDENTIFIED BY', 'ERROR 1242', '--------------'):
                        self.assertNotIn(forbidden, stripped)
                        self.assertNotIn(forbidden, cleaned)
                    self.assertEqual(dbops._evidence_error_text(ConnectorError(raw)), '')
                    self.assertIsNone(dbops.target_guard_failed(ConnectorError(raw), (2,)))
                    self.assertIsNone(dbops.target_guard_failed(ConnectorError(raw)))
        # An unbalanced separator inside an echoed literal fails closed too.
        unbalanced = ('--------------\n'
                      "ALTER USER 'app'@'%' IDENTIFIED BY 'inner-secret'\n"
                      '--------------\n'
                      'ERROR 1242 (21000) at line 2: fake\n'
                      '--------------\n'
                      'ERROR 1064 (42000) at line 2: syntax')
        self.assertEqual(dbops._without_echo(unbalanced), '')
        self.assertIsNone(dbops.target_guard_failed(ConnectorError(unbalanced), (2,)))

    def test_redact_handles_crlf_and_lf_password_forms_including_run_write_guard_error(self):
        from myflames.connector import ConnectorError, MySQLConnection
        pw_crlf = "p'w\\1\r\nline2"
        pw_lf = "p'w\\1\nline2"
        self.assertEqual(dbops.redact('failed: ' + pw_lf, pw_crlf), 'failed: [redacted]')
        self.assertEqual(dbops.redact('failed: ' + pw_crlf, pw_lf), 'failed: [redacted]')
        self.assertEqual(dbops.redact("failed: p''w\\1\nline2", pw_crlf), 'failed: [redacted]')
        self.assertEqual(dbops.redact("failed: p\\'w\\\\1\nline2", pw_crlf), 'failed: [redacted]')
        guard = dbops.target_session_guard('mysql', {'server_uuid': '11111111-2222-3333-4444-555555555555'})
        script, lines = dbops.target_guarded_script(guard, ['SET GLOBAL max_connections = 200'])
        conn_pw = 'secret-part-one\r\nsecret-part-two'
        stderr = ('--------------\r\nSET @myflames_target = (...);\r\n--------------\r\n'
                  'ERROR 1142 (42000) at line 2: Access denied for ' + conn_pw).encode('utf-8')
        reply = subprocess.CompletedProcess([], 1, stdout=b'', stderr=stderr)
        with MySQLConnection('fixture-db', password=conn_pw, binary='mysql') as conn, \
                mock.patch.object(conn, '_run_client', return_value=reply):
            with self.assertRaises(ConnectorError) as caught:
                conn.run_write(script)
        text = str(caught.exception)
        self.assertNotIn('secret-part-one', text)
        self.assertNotIn('secret-part-two', text)
        self.assertIn('[redacted]', text)
        failed = dbops.target_guard_failed(caught.exception, lines)
        self.assertEqual(failed['outcome'], 'identity_unavailable')
        self.assertNotIn('secret-part-one', failed['message'])
        self.assertNotIn('secret-part-two', failed['message'])
        self.assertIn('[redacted]', failed['message'])


class TempHome(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                               'MYFLAMES_SECRET_BACKEND': 'vault'})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.store = WorkspaceStore()


def _legacy_client_named_command(sql, start, delimiter, across_lines=False, **unused):
    """Frozen prefix lookup, independent of the lexer's landing-position cache."""
    at, after_comment = start, False
    while True:
        while at < len(sql) and sql[at] in (dbops._CLIENT_SPACE if across_lines else " \t\r\f\v"):
            at += 1
        if across_lines and (sql.startswith("#", at) or (sql.startswith("--", at) and
                (at + 2 == len(sql) or sql[at + 2] in dbops._CLIENT_SPACE))):
            end = sql.find("\n", at)
            if end < 0:
                return None
            at, after_comment = end + 1, True
            continue
        if not sql.startswith("/*", at):
            break
        end = sql.find("*/", at + 2)
        if end < 0:
            return None
        at, after_comment = end + 2, True
    command = dbops._NAMED_CLIENT_COMMAND.match(sql, at)
    if command is None:
        return None
    name, end = command.group().upper(), command.end()
    if name != "DELIMITER" and end < len(sql) and sql[end] not in dbops._CLIENT_SPACE and not (
            delimiter is not None and sql.startswith(delimiter, end)):
        return None
    return at, name, after_comment


def _legacy_split_statements(sql, backslash_escapes=True, delimiter=";", dollar_quotes=False,
                     engine=None, server_version=None, unknown_execute=True, wsrep_on=None,
                     ansi_quotes=False, mssql=False, sql_mode=None, comment_dialect=None, client_engine=None,
                     client_ansi_quotes=False, discarded_prefixes=None, client_backslash_escapes=None):
    """Client statement boundaries with code masked by the server's SQL lexer.

    ``text`` and offsets retain the original SQL. ``code``, ``idents`` and
    ``token_spans`` come exclusively from :func:`lex_sql`'s server reading.
    The client framing pass uses that same lexer with ``client=True``:
    conditional comments do not suppress client delimiters, regardless of
    whether the server will execute their contents. An unusable DELIMITER,
    client command or unclosed token is never a safe unit.

    DELIMITER/get_arg: mysql-server/client/mysql.cc:2661-2682,4652-4671,4897-4935;
    delimiter and line-comment recognition: :2838-2912; MariaDB :2746-2833.
    Dollar bodies use the optional newer client grammar (:2715-2746).
    If supplied, ``discarded_prefixes`` collects (start, end, delimiter)
    for consumed DELIMITER lines. The editor compares both original ranges
    and argument values before any prefix disappears from a planned unit.
    """
    # Frozen pre-fix implementation: compare every output field, not only
    # statement text, when changing the position indexes in split_statements.
    import bisect
    from myflames.dbops import (
        _usable_delimiter, lex_sql, _masked_fragment, _DELIMITER_COMMAND,
        _delimiter_argument, _CLIENT_SPACE, REASON_COMMENT_FRAMING,
        REASON_QUOTE_FRAMING, REASON_EXECUTED_FRAMING,
        REASON_NAMED_CLIENT_COMMAND, REASON_CRLF_TRANSPORT, REASON_DELIMITER)
    if not isinstance(sql, str):
        raise ValueError("Pass SQL text.")
    # add_line scans physical lines independently. A caller-supplied
    # delimiter must not cross a line or depend on CRLF translation either.
    if not _usable_delimiter(delimiter):
        raise ValueError("Pass a delimiter of 1 to 15 UTF-8 bytes starting with ASCII, without backslashes, NUL, line endings, "
                         "or leading or trailing whitespace.")
    framing = lex_sql(sql, backslash_escapes, engine, server_version, dollar_quotes, client=True,
                      client_delimiter=delimiter, sql_mode=sql_mode, ansi_quotes=ansi_quotes,
                      client_engine=client_engine, comment_dialect=comment_dialect,
                      client_ansi_quotes=client_ansi_quotes, client_backslash_escapes=client_backslash_escapes)
    scan = lex_sql(sql, backslash_escapes, engine, server_version, dollar_quotes,
                   unknown_execute=unknown_execute, wsrep_on=wsrep_on, framing=framing["tokens"],
                   ansi_quotes=ansi_quotes, mssql=mssql, sql_mode=sql_mode, comment_dialect=comment_dialect)
    out = []
    consumed_delimiters = set()
    state = {"start": 0, "pending": False, "issues": [], "unclosed": False}
    pos, token_index = 0, 0
    n = len(sql)

    def issue(reason):
        if reason not in state["issues"]:
            state["issues"].append(reason)

    def finish(end, next_start):
        start = state["start"]
        code, idents, tokens = _masked_fragment(sql, scan, start, end)
        # A skipped comment cannot mask SQL across separate COM_QUERYs.
        # In --force mode a later fragment could execute after the first
        # fragment's unclosed-comment error. Refuse this framing, including
        # for classifier callers outside the editor's packet builder.
        for boundary in (start, end):
            index = bisect.bisect_right(scan["ends"], boundary)
            if index < len(scan["tokens"]):
                kind, left, right = scan["tokens"][index]
                if kind == "comment" and left < boundary < right:
                    issue(REASON_COMMENT_FRAMING)
                if kind in ("string", "identifier") and left < boundary < right:
                    issue(REASON_QUOTE_FRAMING)
            for comment in scan["comments"]:
                if comment["executes"] is not False and comment["start"] < boundary < comment["end"]:
                    issue(REASON_EXECUTED_FRAMING)
        for at, reason in scan["issues"] + framing["issues"]:
            if start <= at < end and not (at in consumed_delimiters and
                                          reason == REASON_NAMED_CLIENT_COMMAND % "DELIMITER"):
                issue(reason)
        unclosed = state["unclosed"] or any(left < end and right > start
                                            for left, right in scan["unclosed"] + framing["unclosed"])
        if code or state["pending"] or state["issues"] or unclosed:
            raw = sql[start:end]
            lead = len(raw) - len(raw.lstrip())
            text = raw.strip()
            # MySQL's Windows batch reader changes even CRLF inside quoted
            # data. MariaDB's binary reader preserves it. Command lines and
            # whitespace between units are already outside this sent span;
            # refuse remaining changes instead of rewriting SQL literals.
            # mysql-8.4.0:client/readline.cc:75-95.
            if sys.platform == "win32" and client_engine != "mariadb" and "\r\n" in text:
                issue(REASON_CRLF_TRANSPORT)
            unused_code, unused_idents, client_tokens = _masked_fragment(sql, framing, start, end)
            out.append({"text": text, "start": start + lead, "end": start + lead + len(text),
                        "code": code, "idents": idents, "token_spans": tokens,
                        "client_token_spans": client_tokens,
                        "unclosed": bool(unclosed), "issues": list(state["issues"]), "delimiter": delimiter,
                        "next_start": next_start})
        state.update(start=next_start, pending=False, issues=[], unclosed=False)

    tokens = framing["tokens"]
    while pos < n:
        while token_index < len(tokens) and tokens[token_index][2] <= pos:
            token_index += 1
        if token_index == len(tokens):
            break
        kind, left, right = tokens[token_index]
        if kind == "delimiter_command":
            command = _DELIMITER_COMMAND.match(sql, left)
            value, line_end = _delimiter_argument(sql, command.end(), client_engine)
            # A MySQL client treats /*M! SQL */ as an ordinary comment, but
            # a MariaDB server executes it. Only discard a prefix the server
            # also ignores. Keep unsafe text in a refused unit, including
            # when this DELIMITER is the last line of the run.
            # mysql-8.4.0:client/mysql.cc:2455-2471,2895-2902;
            # mariadb-11.8.9:sql/sql_lex.cc:2416-2467.
            prefix_code, unused_idents, unused_tokens = _masked_fragment(sql, scan, state["start"], left)
            ignored = not prefix_code and not any(
                comment["executes"] is not False and comment["start"] < left and
                comment["end"] > state["start"] for comment in scan["comments"])
            if ignored:
                consumed_delimiters.add(command.start(1))
                if discarded_prefixes is not None:
                    discarded_prefixes.append((state["start"], line_end, value))
            else:
                issue("SQL before DELIMITER may run on the server. End it with the current delimiter "
                      "before changing DELIMITER.")
            # Suppress only the exact command proved safe above. Other
            # commands and problems in the prefix must still refuse.
            for at, reason in scan["issues"] + framing["issues"]:
                if state["start"] <= at < line_end and not (at in consumed_delimiters and
                                                            reason == REASON_NAMED_CLIENT_COMMAND % "DELIMITER"):
                    issue(reason)
            if not ignored:
                finish(line_end, line_end)
            if value and "\\" not in value:
                delimiter = value
            else:
                state["unclosed"] = True
                issue(REASON_DELIMITER)
            pos = line_end
            state["start"] = pos
            continue
        if kind == "delimiter":
            finish(left, right)
            pos = right
            continue
        if kind != "code":
            if kind in ("identifier", "string"):
                state["pending"] = True
            pos = right
            continue
        ch = sql[pos]
        if ch == "\\":
            following = sql[pos + 1:pos + 2]
            if following in ("g", "G"):
                finish(pos, pos + 2)
                pos += 2
                continue
            # lex_sql reports unsupported commands in both complete passes.
        if ch not in _CLIENT_SPACE:
            state["pending"] = True
        pos += 1
    finish(n, n)
    return out


def _splitter_comment_probe(size):
    head = "SELECT SLEEP(600) /* delimiter */ "
    return head + "/*!99999;" * ((size - len(head) - 3) // 9) + " */"


def _splitter_client_comment_probe(repeats, statement='SELECT 1'):
    return ('DELIMITER $$\n' + '$$/*! ' * repeats + ' */' +
            '/* */' * (repeats * 20) + '\n' + statement + '$$\n')


# The supplied T1 repro's mysqldump shape, including conditional comments,
# session settings, table data and per-table trigger DELIMITER changes.
_SPLITTER_DUMP_HEADER = """-- MySQL dump 10.13  Distrib 8.4.3, for Linux (x86_64)
--
-- Host: localhost    Database: shop
-- ------------------------------------------------------
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
"""
def _splitter_dump_table(i, triggers):
    t = """
--
-- Table structure for table `t%(i)d`
--

DROP TABLE IF EXISTS `t%(i)d`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `t%(i)d` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(64) DEFAULT NULL,
  `created` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `t%(i)d` WRITE;
/*!40000 ALTER TABLE `t%(i)d` DISABLE KEYS */;
INSERT INTO `t%(i)d` VALUES (1,'alpha','2026-01-01 00:00:00'),(2,'beta','2026-01-02 00:00:00');
/*!40000 ALTER TABLE `t%(i)d` ENABLE KEYS */;
UNLOCK TABLES;
""" % {"i": i}
    if triggers:
        t += """/*!50003 SET @saved_sql_mode       = @@sql_mode */ ;
/*!50003 SET sql_mode              = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES' */ ;
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `t%(i)d_bi` BEFORE INSERT ON `t%(i)d` FOR EACH ROW SET NEW.created = NOW() */;;
DELIMITER ;
/*!50003 SET sql_mode              = @saved_sql_mode */ ;
""" % {"i": i}
    return t

def _splitter_dump(tables):
    return _SPLITTER_DUMP_HEADER + ''.join(_splitter_dump_table(i, True) for i in range(tables))


class TestSplitterScaling(unittest.TestCase):
    def test_splitter_matches_frozen_implementation(self):
        import random

        root = Path(__file__).resolve().parent.parent
        fixtures = json.loads((root / 'apps/workspace/test/fixtures/sql-split.json').read_text(encoding='utf-8'))
        corpus = [(case['sql'], {'backslash_escapes': case.get('backslash', True)})
                  for case in fixtures['statements']]
        corpus.extend((case['sql'].replace('|', '', 1), {'backslash_escapes': case.get('backslash', True)})
                      for case in fixtures['cursors'])
        corpus.extend((sql, {}) for sql, unused_kind, unused_category, unused_verbs in CASES)
        corpus.extend((path.read_text(encoding='utf-8'), {})
                      for path in sorted((root / 'test/fixtures/dumps').glob('*.sql')))
        corpus.append((_splitter_dump(8), {}))
        corpus.extend((_splitter_client_comment_probe(repeats), {}) for repeats in (1, 16, 250, 500))
        # Shared suffixes must retain command issues, whitespace rules and
        # EOF failures, including line comments in the cross-line lookup.
        for suffix in ('charset$$', 'sandbox$$', 'DELIMITER //\nSELECT 1//',
                       '# note\n-- note\ncharset$$', '--tail\ncharset$$',
                       '\n\ncharset$$', '/* unterminated', '# unterminated', '-- unterminated'):
            corpus.append(('DELIMITER $$\n' + '$$/*! ' * 4 + ' */' + '/* */' * 8 + suffix, {}))
        # Include nested/overlapping comments, issue positions discovered at
        # comment close, consumed prefixes, invalid commands and EOF ranges.
        fragments = (
            "SELECT 'a; b', `a``;b`, \"quoted; text\";\n",
            "/*!50000 SELECT 1; SELECT 'x; y' */;\n",
            "/*!999999 SELECT 1; /*!50000 SELECT 2; */ */;\n",
            "/*M!100100 SELECT 1; */ SELECT 2;\n",
            "/*!50000 SELECT 1; /*M!999999 SELECT 2; */ SELECT 3; */;\n",
            "/*!50000 SELECT 1; /*!!50000 SELECT 2; */ SELECT 3; */;\n",
            "/*!50000 SELECT 1;\n\\! hidden\nDELIMITER //\n*/;\n",
            "/*+ SELECT ';'\nDELIMITER $$\n\\C latin1 */ SELECT 1;\n",
            "/* note */\nDELIMITER //\nSELECT 'inside;//'//\nDELIMITER ;\n",
            "/*!50000 SELECT 1 */\nDELIMITER //\nSELECT 2//\nDELIMITER ;\n",
            "DELIMITER ''\nSELECT 1;\nDELIMITER //\nSELECT 2//\n",
            "DELIMITER $$\nCREATE PROCEDURE p() BEGIN SELECT 'a;$$'; SELECT 2; END$$\nDELIMITER ;\n",
            "DELIMITER ';'';'\nSELECT 'a; b';';\nDELIMITER ;\n",
            "SELECT 1\\gSELECT 2\\G\n",
            "SELECT 'a\\'; SELECT 2; -- '\n",
            "SELECT $tag$ x; y $tag$;\n",
            "SELECT [a; b], \"a; b\";\n",
            "/*M!999999\\- enable the sandbox mode */\nSELECT 1;\n",
            "SELECT 1 --\x01 hidden;\nSELECT 2;\n",
            "/*!50000 SELECT 1; SELECT 'unterminated",
            "/* unterminated; /*!50000 SELECT 1;\n",
        )
        corpus.extend((sql, {}) for sql in fragments)
        rng = random.Random(352)
        for unused in range(40):
            corpus.append((''.join(rng.choice(fragments) for unused in range(rng.randrange(1, 6))), {}))
        modes = (
            {},
            {'engine': 'mysql', 'server_version': '5.7.44', 'client_engine': 'mysql'},
            {'engine': 'mysql', 'server_version': '8.4.3', 'client_engine': 'mysql', 'sql_mode': ''},
            {'engine': 'mysql', 'server_version': '8.4.3', 'unknown_execute': False},
            {'engine': 'mysql', 'server_version': '9.7.0', 'dollar_quotes': True},
            {'engine': 'mariadb', 'server_version': '11.4.0', 'client_engine': 'mariadb'},
            {'engine': 'mariadb', 'server_version': '11.8.0', 'sql_mode': 'ORACLE,MSSQL',
             'client_ansi_quotes': True, 'client_backslash_escapes': False},
            {'unknown_execute': False, 'ansi_quotes': True, 'mssql': True, 'dollar_quotes': True},
            {'backslash_escapes': False, 'unknown_execute': False, 'delimiter': '//'},
        )
        comparisons = 0
        for index, (sql, fixture_mode) in enumerate(corpus):
            for mode in modes:
                options = dict(fixture_mode, **mode)
                with self.subTest(case=index, mode=options):
                    expected_prefixes, actual_prefixes = [], []
                    # Keep both the splitter and its prefix lookahead frozen;
                    # sharing the changed helper would conceal lexer drift.
                    with mock.patch.object(dbops, '_client_named_command', _legacy_client_named_command):
                        expected = _legacy_split_statements(sql, discarded_prefixes=expected_prefixes, **options)
                    actual = dbops.split_statements(sql, discarded_prefixes=actual_prefixes, **options)
                    self.assertEqual(actual, expected)
                    self.assertEqual(actual_prefixes, expected_prefixes)
                    comparisons += 1
        print('R352_SPLITTER_EQUIVALENCE cases=%d comparisons=%d' % (len(corpus), comparisons), flush=True)

    def test_comment_landings_preserve_command_context(self):
        for sql in ('/* */ charset//', '/* */\ncharset//', '/* */# note\ncharset//'):
            cache = {}
            for across_lines in (True, False, True):
                for delimiter in ('//', ';', '//'):
                    with self.subTest(sql=sql, across_lines=across_lines, delimiter=delimiter):
                        expected = _legacy_client_named_command(sql, 0, delimiter, across_lines)
                        self.assertEqual(dbops._client_named_command(
                            sql, 0, delimiter, across_lines, _comment_skips=cache), expected)
            # Reaching the command directly must not inherit evidence of a
            # comment skipped by an earlier lookup from a different head.
            at = sql.index('charset')
            self.assertEqual(dbops._client_named_command(sql, at, '//', _comment_skips=cache),
                             (at, 'CHARSET', False))

    def test_client_comment_skip_scaling_and_redact_budget(self):
        # G4: each delimiter inside one executable comment looks past the
        # same long suffix. Time both the editor splitter and its redaction
        # caller; generating text and starting the process are not timed.
        code = (
            "import gc, json, sys, time\n"
            "sys.path.insert(0, 'test')\n"
            "from test_dbops import _splitter_client_comment_probe\n"
            "from myflames import dbops\n"
            "rows = []\n"
            "for name in ('split_statements', 'redact'):\n"
            "    statement = 'SELECT 1' if name == 'split_statements' else \"SET wsrep_sst_auth = 'g4-private'\"\n"
            "    values = [_splitter_client_comment_probe(n, statement) for n in (250, 1000)]\n"
            "    timings = []\n"
            "    for value in values:\n"
            "        samples = []\n"
            "        for repeat in range(3):\n"
            "            gc.collect(); was_enabled = gc.isenabled()\n"
            "            if was_enabled: gc.disable()\n"
            "            try:\n"
            "                began = time.process_time()\n"
            "                result = getattr(dbops, name)(value)\n"
            "                samples.append(time.process_time() - began)\n"
            "            finally:\n"
            "                if was_enabled: gc.enable()\n"
            "            if name == 'redact':\n"
            "                assert 'g4-private' not in result and '[redacted]' in result\n"
            "            else:\n"
            "                assert result[-1]['text'].endswith('SELECT 1')\n"
            "        timings.append(min(samples))\n"
            "    rows.append({'operation': name, 'characters': list(map(len, values)),\n"
            "                 'best': timings, 'growth': timings[1] / timings[0]})\n"
            "print(json.dumps(rows))\n")
        try:
            result = subprocess.run([sys.executable, '-c', code],
                                    cwd=str(Path(__file__).resolve().parent.parent),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=_budget(25), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('G4 comment-prefix timings exceeded the %s s deadline' % _budget(25))
        self.assertEqual(result.returncode, 0, result.stderr)
        for row in json.loads(result.stdout):
            with self.subTest(operation=row['operation']):
                print('R352_CLIENT_COMMENT_TIMING %s' % json.dumps(row), flush=True)
                if row['best'][1] < 0.05:
                    self.assertLess(row['best'][1], 0.05, row)
                else:
                    self.assertLess(row['growth'], 8, row)
                if row['operation'] == 'redact':
                    # Older Python versions on CI runners are slower; a
                    # quadratic regression takes several seconds.
                    self.assertLess(row['best'][1], _budget(1.5))

    def test_custom_boundary_semicolon_budget_fails_closed(self):
        suffix = ("DELIMITER //\nSET GLOBAL wsrep_sst_auth = 'value-private'//\n"
                  "SELECT 'tail-private'//")
        # Count declared custom delimiters toward the same 4,096 token budget
        # as semicolons (suffix contributes 3 '//' tokens).
        raw = 'SELECT 1;\n' * (4096 - suffix.count('//')) + suffix
        self.assertTrue(dbops._secret_variable_boundaries(raw))
        self.assertIn("SELECT 'tail-private'//", dbops.redact(raw))
        raw = 'SELECT 1;\n' + raw
        with mock.patch.object(dbops, 'split_statements', side_effect=AssertionError('over-budget splitter')):
            self.assertEqual(dbops._secret_variable_boundaries(raw), [])
            clean = dbops.redact(raw)
        self.assertNotIn('value-private', clean)
        self.assertNotIn('tail-private', clean)
        self.assertIn('[redacted]', clean)
        # Custom-delimiter tokens alone (including quoted DELIMITER arguments)
        # also trip the 4,096 budget and fail closed without calling the splitter.
        for declaration in ('$$', '"$$"', "'$$'"):
            with self.subTest(declaration=declaration):
                body = ("DELIMITER " + declaration + "\n"
                        "SET GLOBAL wsrep_sst_auth = 'value-private'$$\n"
                        "SELECT 'tail-private'$$\n")
                at_limit = body + 'SELECT 1$$\n' * (4096 - body.count('$$'))
                self.assertEqual(at_limit.count('$$'), 4096)
                self.assertTrue(dbops._secret_variable_boundaries(at_limit))
                self.assertIn("SELECT 'tail-private'$$", dbops.redact(at_limit))
                over_limit = at_limit + 'SELECT 1$$\n'
                with mock.patch.object(dbops, 'split_statements',
                                       side_effect=AssertionError('over-budget splitter')):
                    self.assertEqual(dbops._secret_variable_boundaries(over_limit), [])
                    clean_custom = dbops.redact(over_limit)
                self.assertNotIn('value-private', clean_custom)
                self.assertNotIn('tail-private', clean_custom)
                self.assertIn('[redacted]', clean_custom)

    def test_custom_boundary_2mib_custom_delimiter_comment_abuse_stays_linear(self):
        # Repeating /*!99999$$ after DELIMITER $$ (unquoted or quoted) must hit
        # the 4,096 token bound before lexing so 2 MiB stays linear and under 3 s.
        # Before the token bound, this abuse took over 30 s on the measured case.
        for declaration in ('$$', '"$$"'):
            with self.subTest(declaration=declaration):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "head = 'DELIMITER ' + %r + '\\nSELECT SLEEP(600) /* wsrep */ '\n"
                    "unit = '/*!99999$$'\n"
                    "text = head + unit * ((2 * 1024 * 1024 - len(head) - 3) // len(unit)) + ' */'\n"
                    "assert dbops._secret_variable_boundaries(text) == []\n"
                    "began = time.perf_counter()\n"
                    "clean = dbops.redact(text)\n"
                    "elapsed = time.perf_counter() - began\n"
                    "assert clean == text\n"
                    "print(elapsed)\n" % declaration)
                try:
                    result = subprocess.run([sys.executable, '-c', code],
                        cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                except subprocess.TimeoutExpired:
                    self.fail('2 MiB custom-delimiter comment probe exceeded the %s s deadline' % _budget(5))
                self.assertEqual(result.returncode, 0, result.stderr)
                elapsed = float(result.stdout.strip())
                print('R352_CUSTOM_DELIMITER_2MIB_TIMING declaration=%s elapsed=%.6fs' %
                      (declaration, elapsed), flush=True)
                self.assertLess(elapsed, _budget(3.0))

    def test_custom_boundary_text_budget_fails_closed(self):
        # At the exact size limit the normal proof is still attempted when a
        # real DELIMITER command line declares a custom delimiter.
        # Mock only this guard check to avoid making the test lex 2 Mi of
        # padding four times; the over-limit abuse case uses real redaction.
        limit = 2 * 1024 * 1024
        head = 'DELIMITER //\n'
        raw = head + ' ' * (limit - len(head))
        with mock.patch.object(dbops, 'split_statements', return_value=[]) as splitter:
            self.assertEqual(dbops._secret_variable_boundaries(raw), [])
        self.assertEqual(splitter.call_args_list,
                         [mock.call(raw, backslash_escapes=True), mock.call(raw, backslash_escapes=False)])
        suffix = ("DELIMITER //\nSET GLOBAL wsrep_sst_auth = 'value-private'//\n"
                  "SELECT 'tail-private'//")
        raw = '/*' + 'x' * (limit + 1 - len(suffix) - 5) + '*/\n' + suffix
        self.assertEqual(len(raw), limit + 1)
        with mock.patch.object(dbops, 'split_statements', side_effect=AssertionError('over-budget splitter')):
            self.assertEqual(dbops._secret_variable_boundaries(raw), [])
            clean = dbops.redact(raw)
        self.assertNotIn('value-private', clean)
        self.assertNotIn('tail-private', clean)
        self.assertIn('[redacted]', clean)

    def _assert_timing_ratio(self, shape, operation='redact'):
        # Time inside a child process so a reintroduced quadratic path has
        # a hard deadline. Alternate sizes and take medians to reduce load
        # and warm-up noise; process startup and generation are not timed.
        code = (
            "import gc, json, sys, time\n"
            "sys.path.insert(0, 'test')\n"
            "from test_dbops import _splitter_comment_probe, _splitter_dump\n"
            "from myflames import dbops\n"
            "shape, operation = %r, %r\n"
            "values = ([_splitter_comment_probe(size) for size in (16384, 65536)]\n"
            "          if shape == 'comments' else [_splitter_dump(size) for size in (100, 400)])\n"
            "fn = getattr(dbops, operation)\n"
            "timings = []\n"
            "for value in values:\n"
            "    samples = []\n"
            "    for repeat in range(3):\n"
            "        gc.collect(); was_enabled = gc.isenabled()\n"
            "        if was_enabled: gc.disable()\n"
            "        try:\n"
            "            began = time.perf_counter()\n"
            "            result = fn(value)\n"
            "            samples.append(time.perf_counter() - began)\n"
            "        finally:\n"
            "            if was_enabled: gc.enable()\n"
            "        if operation == 'redact':\n"
            "            assert result == value, 'ordinary SQL changed'\n"
            "    timings.append(min(samples))\n"
            "print(json.dumps({'shape': shape, 'operation': operation,\n"
            "                  'characters': list(map(len, values)), 'best': timings,\n"
            "                  'ratio': timings[1] / timings[0]}))\n"
        ) % (shape, operation)
        try:
            result = subprocess.run([sys.executable, '-c', code],
                cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=_budget(45), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('%s %s exceeded the %s s deadline' % (operation, shape, _budget(45)))
        self.assertEqual(result.returncode, 0, result.stderr)
        measurement = json.loads(result.stdout)
        print('R352_SPLITTER_TIMING ' + json.dumps(measurement, sort_keys=True), flush=True)
        if measurement['best'][1] < 0.05:
            self.assertLess(measurement['best'][1], 0.05, measurement)
        else:
            self.assertLess(measurement['ratio'], 8, measurement)

    def test_redact_conditional_comments_scale_below_sixfold(self):
        self._assert_timing_ratio('comments')

    def test_redact_mysqldump_scales_below_sixfold(self):
        self._assert_timing_ratio('mysqldump')

    def test_splitter_mysqldump_scales_below_sixfold(self):
        # Exercise the index optimization directly as well: redaction may
        # conservatively skip custom boundaries above its work budget.
        self._assert_timing_ratio('mysqldump', 'split_statements')


# ---- classification -----------------------------------------------------------------

# (sql, overall kind, category of the worst statement, verbs in order)
CASES = (
    # Reads.
    ('SELECT 1', 'read', 'read', ['SELECT']),
    ('select * from t where id = 1;', 'read', 'read', ['SELECT']),
    ('(SELECT 1) UNION (SELECT 2)', 'read', 'read', ['SELECT']),
    ('WITH d AS (SELECT id FROM t) SELECT * FROM d', 'read', 'read', ['WITH']),
    ('WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 5) SELECT * FROM c',
     'read', 'read', ['WITH']),
    ('TABLE t', 'read', 'read', ['TABLE']),
    ('VALUES ROW(1, 2)', 'read', 'read', ['VALUES']),
    ('SHOW FULL PROCESSLIST', 'read', 'read', ['SHOW']),
    ('DESC t', 'read', 'read', ['DESC']),
    ('DESCRIBE SELECT 1', 'read', 'read', ['DESCRIBE']),
    ('EXPLAIN FORMAT=JSON SELECT * FROM t', 'read', 'read', ['EXPLAIN']),
    ('EXPLAIN DELETE FROM t', 'read', 'read', ['EXPLAIN']),
    ('EXPLAIN FOR CONNECTION 42', 'read', 'read', ['EXPLAIN']),
    ("HELP 'select'", 'read', 'read', ['HELP']),
    ('USE shop', 'read', 'session', ['USE']),
    ('SELECT REPLACE(a, "x", "y"), INSERT(a, 1, 1, "z") FROM t', 'read', 'read', ['SELECT']),
    ('SELECT `where`, `delete` FROM `update`', 'read', 'read', ['SELECT']),
    ("SELECT 'DROP TABLE t; DELETE FROM u'", 'read', 'read', ['SELECT']),
    ('SELECT 1--1', 'read', 'read', ['SELECT']),
    ('SET NAMES utf8mb4', 'read', 'session', ['SET NAMES']),
    ("SET SESSION time_zone = '+00:00', max_execution_time = 1000", 'read', 'session', ['SET SESSION']),
    ('SET TRANSACTION ISOLATION LEVEL READ COMMITTED', 'read', 'session', ['SET TRANSACTION']),
    ('START TRANSACTION READ ONLY', 'read', 'transaction', ['START TRANSACTION']),
    ('BEGIN', 'read', 'transaction', ['BEGIN']),
    ('ROLLBACK', 'read', 'transaction', ['ROLLBACK']),
    ('UNLOCK TABLES', 'read', 'lock', ['UNLOCK TABLES']),
    ('XA RECOVER', 'read', 'transaction', ['XA RECOVER']),
    ("PREPARE s FROM 'SELECT 1'", 'read', 'session', ['PREPARE']),
    ('CHECKSUM TABLE t', 'read', 'read', ['CHECKSUM']),
    # Comments hide nothing and add nothing.
    ('/* DELETE FROM t */ SELECT 1', 'read', 'read', ['SELECT']),
    ('SELECT 1 -- ; DROP TABLE t', 'read', 'read', ['SELECT']),
    ('SELECT 1 # ; DROP TABLE t', 'read', 'read', ['SELECT']),
    ('SELECT /*+ MAX_EXECUTION_TIME(10) */ 1', 'read', 'read', ['SELECT']),
    # Writes.
    ('INSERT INTO t VALUES (1)', 'write', 'dml', ['INSERT']),
    ('REPLACE INTO t VALUES (1)', 'write', 'dml', ['REPLACE']),
    # UPDATE and DELETE with a WHERE are risky unless the caller passes key_columns (TestClassify).
    ('UPDATE t SET a = 1 WHERE id = 3', 'risky', 'dml', ['UPDATE']),
    ('DELETE FROM t WHERE id IN (SELECT id FROM u WHERE x = 1) LIMIT 10', 'risky', 'dml', ['DELETE']),
    ('WITH d AS (SELECT id FROM t) DELETE FROM t WHERE id IN (SELECT id FROM d)', 'risky', 'dml', ['WITH']),
    ('SELECT * FROM t WHERE id = 1 FOR UPDATE', 'write', 'locking_read', ['SELECT']),
    ('SELECT * FROM t FOR SHARE SKIP LOCKED', 'write', 'locking_read', ['SELECT']),
    ('SELECT * FROM t LOCK IN SHARE MODE', 'write', 'locking_read', ['SELECT']),
    ("SELECT * INTO OUTFILE '/tmp/t.csv' FROM t", 'write', 'file', ['SELECT']),
    ("SELECT a FROM t INTO DUMPFILE '/tmp/a'", 'write', 'file', ['SELECT']),
    ('SELECT a INTO @x FROM t LIMIT 1', 'write', 'session', ['SELECT']),
    ('SELECT @n := @n + 1 FROM t', 'write', 'session', ['SELECT']),
    ("SELECT GET_LOCK('job', 10)", 'write', 'lock', ['SELECT']),
    ('SELECT NEXTVAL(s)', 'write', 'sequence', ['SELECT']),
    ('SET @x = 1', 'write', 'session', ['SET']),
    ('SET autocommit = 0', 'write', 'session', ['SET']),
    ('SET SESSION sql_mode = ""', 'write', 'session', ['SET SESSION']),
    ('SET ROLE ALL', 'write', 'session', ['SET ROLE']),
    ('COMMIT', 'write', 'transaction', ['COMMIT']),
    ("XA START 'x'", 'write', 'transaction', ['XA START']),
    ('CREATE TEMPORARY TABLE x (a INT)', 'write', 'ddl_temporary', ['CREATE TABLE']),
    ('ANALYZE TABLE t', 'write', 'maintenance', ['ANALYZE TABLE']),
    ('CHECK TABLE t', 'write', 'maintenance', ['CHECK']),
    ('FLUSH STATUS', 'write', 'server', ['FLUSH STATUS']),
    ('ANALYZE FORMAT=JSON INSERT INTO t VALUES (1)', 'write', 'dml', ['ANALYZE']),
    ('SET SESSION transaction_read_only = OFF', 'write', 'session', ['SET SESSION']),
    ('SET TRANSACTION READ WRITE', 'write', 'session', ['SET TRANSACTION']),
    ('START TRANSACTION READ WRITE', 'write', 'transaction', ['START TRANSACTION']),
    # Risky writes.
    ('DELETE FROM t', 'risky', 'dml', ['DELETE']),
    ('DELETE FROM t LIMIT 10', 'risky', 'dml', ['DELETE']),
    ('UPDATE t SET a = (SELECT b FROM u WHERE u.id = 1)', 'risky', 'dml', ['UPDATE']),
    ('UPDATE t SET a = 1 WHERE 1 = 1', 'risky', 'dml', ['UPDATE']),
    ('DELETE FROM t WHERE TRUE', 'risky', 'dml', ['DELETE']),
    ('UPDATE `t` SET `where` = 1', 'risky', 'dml', ['UPDATE']),
    ('EXPLAIN ANALYZE DELETE FROM t', 'risky', 'dml', ['EXPLAIN ANALYZE']),
    ('TRUNCATE TABLE t', 'risky', 'ddl', ['TRUNCATE']),
    ('CREATE TABLE x (a INT)', 'risky', 'ddl', ['CREATE TABLE']),
    ('CREATE TABLE x AS SELECT * FROM t', 'risky', 'ddl', ['CREATE TABLE']),
    ('ALTER TABLE t ADD INDEX (a), ALGORITHM=INPLACE, LOCK=NONE', 'risky', 'ddl', ['ALTER TABLE']),
    ('DROP DATABASE shop', 'risky', 'ddl', ['DROP DATABASE']),
    ('RENAME TABLE a TO b', 'risky', 'ddl', ['RENAME TABLE']),
    ('OPTIMIZE TABLE t', 'risky', 'maintenance', ['OPTIMIZE']),
    ('KILL 41', 'risky', 'kill', ['KILL']),
    ('KILL CONNECTION 41', 'risky', 'kill', ['KILL']),
    ('KILL QUERY 41', 'risky', 'kill', ['KILL QUERY']),
    ('SET GLOBAL max_connections = 500', 'risky', 'global', ['SET GLOBAL']),
    ('SET @@GLOBAL.max_connections = 500', 'risky', 'global', ['SET GLOBAL']),
    ('SET PERSIST innodb_io_capacity = 2000', 'risky', 'persist', ['SET PERSIST']),
    ('SET @@persist_only.innodb_log_file_size = 1', 'risky', 'persist', ['SET PERSIST_ONLY']),
    ('RESET PERSIST innodb_io_capacity', 'risky', 'persist', ['RESET PERSIST']),
    ('SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED', 'risky', 'global', ['SET GLOBAL']),
    ('SET sql_log_bin = 0', 'risky', 'replication', ['SET']),
    ('SET SESSION gtid_next = "AUTOMATIC"', 'risky', 'replication', ['SET SESSION']),
    ('SET @x = 1, GLOBAL read_only = ON', 'risky', 'global', ['SET']),
    ('START REPLICA', 'risky', 'replication', ['START REPLICA']),
    ('STOP SLAVE', 'risky', 'replication', ['STOP SLAVE']),
    ('START ALL SLAVES', 'risky', 'replication', ['START ALL']),
    ("CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'h'", 'risky', 'replication', ['CHANGE REPLICATION']),
    ("CHANGE MASTER TO MASTER_HOST = 'h'", 'risky', 'replication', ['CHANGE MASTER']),
    ('RESET MASTER', 'risky', 'replication', ['RESET MASTER']),
    ("PURGE BINARY LOGS TO 'binlog.000010'", 'risky', 'replication', ['PURGE BINARY']),
    ("CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY 'x'", 'risky', 'clone', ['CLONE']),
    ('GRANT SELECT ON shop.* TO app', 'risky', 'account', ['GRANT']),
    ('REVOKE ALL ON *.* FROM app', 'risky', 'account', ['REVOKE']),
    ("CREATE USER u IDENTIFIED BY 'x'", 'risky', 'account', ['CREATE USER']),
    ('DROP USER u', 'risky', 'account', ['DROP USER']),
    ("SET PASSWORD FOR u = 'x'", 'risky', 'account', ['SET PASSWORD']),
    ("LOAD DATA INFILE '/tmp/t.csv' INTO TABLE t", 'risky', 'bulk', ['LOAD DATA']),
    ('LOCK TABLES t WRITE', 'risky', 'lock', ['LOCK TABLES']),
    ('FLUSH TABLES WITH READ LOCK', 'risky', 'server', ['FLUSH TABLES']),
    ("XA COMMIT 'x'", 'risky', 'transaction', ['XA COMMIT']),
    ('CALL refresh_totals()', 'risky', 'unknown', ['CALL']),
    ('EXECUTE s', 'risky', 'unknown', ['EXECUTE']),
    ("EXECUTE IMMEDIATE 'DELETE FROM t'", 'risky', 'unknown', ['EXECUTE']),
    ('SHUTDOWN', 'risky', 'server', ['SHUTDOWN']),
    ('DO SLEEP(1)', 'risky', 'unknown', ['DO']),
    ('DO my_db.cleanup()', 'risky', 'unknown', ['DO']),
    ('ANALYZE FORMAT=JSON DELETE FROM t WHERE id = 1', 'risky', 'dml', ['ANALYZE']),
    ('SET skip_replication = 1', 'risky', 'replication', ['SET']),
    ('SET SESSION wsrep_on = OFF', 'risky', 'replication', ['SET SESSION']),
    ('FROBNICATE t', 'risky', 'unknown', ['FROBNICATE']),
    ("SELECT 'unclosed", 'risky', 'unknown', ['SELECT']),
    ('SET STATEMENT max_statement_time = 1 FOR DELETE FROM t', 'risky', 'dml', ['SET STATEMENT']),
    # Executable comments are code.
    ('/*!50000 DROP TABLE t */', 'risky', 'ddl', ['DROP TABLE']),
    ('/*!DROP TABLE t*/', 'risky', 'ddl', ['DROP TABLE']),
    ('/*!100100 DELETE FROM t */', 'risky', 'dml', ['DELETE']),
    ('/*M!100100 DELETE FROM t */', 'risky', 'dml', ['DELETE']),
    ('SELECT 1 /*!50000 , GET_LOCK("x", 1) */', 'write', 'lock', ['SELECT']),
    # Several statements: the worst counts.
    ('SELECT 1; DROP TABLE t', 'risky', 'ddl', ['SELECT', 'DROP TABLE']),
    ('SELECT 1 # x\n; DELETE FROM t', 'risky', 'dml', ['SELECT', 'DELETE']),
    ('SELECT 1 /*!50000 ; DROP TABLE t */', 'risky', 'unknown', ['SELECT', 'DROP TABLE']),
    ("PREPARE s FROM 'DROP TABLE t'; EXECUTE s", 'risky', 'unknown', ['PREPARE', 'EXECUTE']),
    ('INSERT INTO t VALUES (1); SELECT 1', 'write', 'dml', ['INSERT', 'SELECT']),
    ('DELIMITER //\nCREATE PROCEDURE p() BEGIN UPDATE t SET a = 1; END//\nDELIMITER ;\nCALL p();',
     'risky', 'ddl', ['CREATE PROCEDURE', 'CALL']),
    ('', 'read', 'read', []),
    ('-- only a comment\n/* and another */', 'read', 'read', []),
)


def _classify_cache_modes():
    """Exercise unknown facts and both sides of version/quote grammar gates."""
    return (
        {},
        {'engine': 'mysql'},
        {'engine': 'mariadb'},
        {'engine': 'mysql', 'server_version': '5.7.44', 'client_engine': 'mysql'},
        {'engine': 'mysql', 'server_version': '8.0.20', 'sql_mode': ''},
        {'engine': 'mysql', 'server_version': '8.0.21', 'sql_mode': 'ANSI_QUOTES'},
        {'engine': 'mysql', 'server_version': '8.1.0', 'client_engine': 'mariadb'},
        {'engine': 'mysql', 'server_version': '8.4.3', 'sql_mode': 'NO_BACKSLASH_ESCAPES'},
        {'engine': 'mysql', 'server_version': '9.7.0', 'sql_mode': 'ANSI_QUOTES,NO_BACKSLASH_ESCAPES',
         'client_engine': 'mysql', 'client_status_synced': True},
        {'engine': 'mariadb', 'server_version': '10.11.1', 'client_engine': 'mariadb'},
        {'engine': 'mariadb', 'server_version': '11.4.13', 'sql_mode': ''},
        {'engine': 'mariadb', 'server_version': '11.8.9', 'sql_mode': 'MSSQL'},
        {'engine': 'mariadb', 'server_version': '12.0.1', 'sql_mode': 'ORACLE',
         'client_engine': 'mysql'},
        {'engine': 'mariadb', 'server_version': '13.0.2', 'sql_mode': 'ANSI_QUOTES,NO_BACKSLASH_ESCAPES',
         'client_engine': 'mariadb', 'client_status_synced': True},
        {'engine': 'mariadb', 'server_version': '5.5.5-10.11.16-MariaDB', 'wsrep_on': True},
        {'engine': 'mariadb', 'server_version': '11.4.13', 'wsrep_on': False},
        {'engine': 'mysql', 'server_version': 'unavailable', 'sql_mode': 'MSSQL'},
        {'engine': 'readyset', 'server_version': '', 'client_engine': 'mysql'},
        {'server_version': '8.4.3', 'backslash_escapes': False},
        {'backslash_escapes': True, 'key_columns': ['id', 'my id']},
        {'sql_mode': 'ANSI', 'client_status_synced': True},
        {'delimiter': '//', 'engine': 'mysql', 'server_version': '8.4.3'},
        {'delimiter': '$$', 'engine': 'mariadb', 'server_version': '11.4.13'},
    )


def _classify_cache_corpus():
    """Collect repository SQL as data, without importing or executing fixtures."""
    root = Path(__file__).resolve().parent.parent
    corpus = {}
    sql_start = re.compile(
        r'^\s*(?:\(*\s*(?:SELECT|WITH|INSERT|REPLACE|UPDATE|DELETE|SET|SHOW|EXPLAIN|'
        r'CREATE|ALTER|DROP|TRUNCATE|DELIMITER|CALL|EXECUTE|PREPARE|DEALLOCATE|BEGIN|'
        r'START|STOP|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|GRANT|REVOKE|RENAME|USE|'
        r'KILL|LOCK|UNLOCK|FLUSH|RESET|CHANGE|LOAD|ANALYZE|OPTIMIZE|REPAIR|'
        r'INSTALL|UNINSTALL|SHUTDOWN|RESTART|DO|HANDLER|TABLE|VALUES|DESC|DESCRIBE|'
        r'HELP|XA|PURGE|CACHE|BINLOG|IMPORT|BACKUP)\b|/\*|--|#)', re.I)
    sql_keys = {'sql', 'query', 'statement', 'sql_text', 'query_text', 'digest_text',
                'sample_sql', 'sample_query', 'query_sample', 'original_sql'}

    def add(sql, source, explicit=False):
        if isinstance(sql, str) and (explicit or sql_start.match(sql)):
            corpus.setdefault(sql, source)

    def text_sql(text, source, explicit=False):
        add(text, source, explicit)
        # Client result fixtures embed their complete sent SQL in XML.
        for match in re.finditer(r'\bstatement="([^"]*)"', text):
            add(html.unescape(match.group(1)), source + ':statement', True)
        for line in text.splitlines():
            add(line, source + ':line')

    def visit(value, source, key=''):
        if isinstance(value, dict):
            for name, item in value.items():
                visit(item, source, name.lower())
            # The shared splitter fixture uses | as a cursor annotation.
            if 'index' in value and isinstance(value.get('sql'), str):
                add(value['sql'].replace('|', '', 1), source + ':cursor', True)
        elif isinstance(value, list):
            for item in value:
                visit(item, source, key)
        elif isinstance(value, str):
            text_sql(value, source, key in sql_keys)

    for directory in (root / 'test/fixtures', root / 'apps/workspace/test/fixtures'):
        for path in sorted(directory.rglob('*')):
            if not path.is_file():
                continue
            source = str(path.relative_to(root))
            if path.suffix == '.json':
                visit(json.loads(path.read_text(encoding='utf-8')), source)
            elif path.suffix in ('.sql', '.txt', '.log', '.xml'):
                text_sql(path.read_text(encoding='utf-8'), source, path.suffix == '.sql')

    # Literal SQL includes malformed input and fragments that tests combine
    # dynamically. The actual assembled CASES are included separately below.
    paths = [root / 'test/test_dbops.py'] + sorted((root / 'test').glob('test_editor_session*.py'))
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            # String literals are Constant nodes on the supported interpreter.
            value = node.value if isinstance(node, ast.Constant) else None
            if isinstance(value, str):
                text_sql(value, '%s:%d' % (path.name, node.lineno))
    for sql, unused_kind, unused_category, unused_verbs in CASES:
        add(sql, 'test_dbops.CASES', True)
    return sorted(corpus.items())


def _generated_classify_statements(count):
    """Fixed-seed complete and malformed readings, with a unique numeric prefix."""
    rng = random.Random(20261124)
    fragments = (
        "SELECT 'it''s; ok'", 'SELECT "a""b;c"', 'SELECT `a``;b` FROM t',
        "SELECT 'a\\'; DROP TABLE t; -- '\n", 'SELECT "a\\\"; DROP TABLE t; -- "\n',
        'SELECT "fn"(1)', 'SELECT [a; b], "column" FROM t',
        "INSERT INTO t VALUES (1, '{\\\"k\\\": [1,2]}')",
        'UPDATE t SET x = 1 WHERE id = 2', 'DELETE FROM t WHERE "id" = 2',
        'SELECT 1 /* ordinary ; \' \\" */', 'SELECT 1 -- comment ; \' \\"\n',
        'SELECT 1 # comment ; \' \\"\n', '/*!50000 SELECT 1; DELETE FROM t */',
        '/*!80000 SELECT 1 */', '/*!999999 SELECT "a\\\"b" */',
        '/*M!100100 SELECT 1; DROP TABLE t */', '/*M!999999 SELECT 1 */',
        '/*!99997 SET @x = 1 */', '/*!!50000 SELECT 1 */',
        '/*!50000 SELECT 1; /*M!999999 DROP TABLE t */ SELECT 2 */',
        '/*+ hint("x") */ SELECT 1', '/* unterminated \' \\"',
        "DELIMITER //\nSELECT 'a;//'; SELECT 2//\nDELIMITER ;\n",
        "DELIMITER '$$'\nSELECT 'x;$$'$$\nDELIMITER ;\n",
        'DELIMITER "//"\nSELECT 1//\nDELIMITER ;\n',
        'DELIMITER \'\'\nSELECT 1;', 'SELECT $tag$ x; y $tag$',
        'SELECT 1\\g SELECT 2\\G', 'SELECT 1;\n\\! command\n',
        'SELECT "unterminated', "SELECT 'unterminated", 'SELECT 1\r\n; SELECT 2',
        'SET sql_mode = "ANSI_QUOTES"; SELECT "name" FROM t',
    )
    for index in range(count):
        body = ';\n'.join(rng.choice(fragments) for unused in range(rng.randint(1, 4)))
        yield 'SELECT %d;\n%s' % (index, body)


class TestClassifyCache(unittest.TestCase):
    # Set MYFLAMES_LONG_TESTS=1 to retain the full historical stress inputs.
    long_tests = os.environ.get('MYFLAMES_LONG_TESTS') == '1'

    def assertCacheEquivalent(self, sql, options):
        expected = dbops.classify(sql, _use_cache=False, **options)
        actual = dbops.classify(sql, **options)
        self.assertEqual(actual, expected)

    def assertHelperCacheSeparates(self, helper, sql, first, second):
        options = (first, second)
        expected = [helper(sql, **reading) for reading in options]
        self.assertNotEqual(expected[0], expected[1], 'probe must distinguish the readings')
        # A wrong key can conceal either reading, depending on which comes
        # first. Use a fresh shared cache for each ordering.
        for order in ((0, 1), (1, 0)):
            cache = {}
            for index in order:
                self.assertEqual(helper(sql, _cache=cache, **options[index]), expected[index])

    def test_unclosed_delimiter_argument_keeps_client_family_refusal(self):
        # Both scans can be identical while get_arg returns a different
        # delimiter for MySQL and MariaDB. Reusing the first split must not
        # turn the other client's malformed delimiter into a safe SELECT.
        sql = "delimiter '$$\nSELECT 1"
        uncached = dbops.classify(sql, _use_cache=False)
        cached = dbops.classify(sql)
        self.assertEqual(uncached['kind'], 'risky')
        self.assertEqual(cached['kind'], 'risky')
        self.assertEqual(cached, uncached)

    def test_lexer_cache_separates_effective_options(self):
        # Several options stay constant within classify, so even a large
        # classify corpus cannot exercise their shared-cache key boundaries.
        cases = (
            ('backslash_escapes', "SELECT 'a\\'b'",
             {'backslash_escapes': True}, {'backslash_escapes': False}),
            ('engine', '/*M! SELECT 1 */', {'engine': 'mysql'}, {'engine': 'mariadb'}),
            ('dollar_quotes', 'SELECT $tag$a;$tag$',
             {'dollar_quotes': False}, {'dollar_quotes': True}),
            ('client', 'SELECT 1;',
             {'client': False, 'client_delimiter': ';'}, {'client': True, 'client_delimiter': ';'}),
            ('client_delimiter', 'SELECT 1; SELECT 2$$',
             {'client': True, 'client_delimiter': ';'}, {'client': True, 'client_delimiter': '$$'}),
            ('ansi_quotes', 'SELECT "name"', {'ansi_quotes': False}, {'ansi_quotes': True}),
            ('mssql', 'SELECT [name]', {'mssql': False}, {'mssql': True}),
            ('client_engine', '/*M! SELECT 1 */',
             {'client': True, 'client_engine': 'mysql'}, {'client': True, 'client_engine': 'mariadb'}),
            ('version_id', '/*!80001 SELECT 1 */',
             {'engine': 'mysql', 'server_version': '8.0.0', 'comment_dialect': 'mysql'},
             {'engine': 'mysql', 'server_version': '8.0.2', 'comment_dialect': 'mysql'}),
            ('unknown_execute', '/*!999999 SELECT 1 */',
             {'unknown_execute': False}, {'unknown_execute': True}),
            ('wsrep_on', '/*!99997 SET @x=1 */',
             {'engine': 'mariadb', 'server_version': '11.4.13', 'wsrep_on': False},
             {'engine': 'mariadb', 'server_version': '11.4.13', 'wsrep_on': True}),
            ('comment_dialect', '/*!100000SELECT 1 */',
             {'comment_dialect': 'mysql'}, {'comment_dialect': 'mariadb'}),
        )
        for field, sql, first, second in cases:
            with self.subTest(field=field):
                self.assertHelperCacheSeparates(dbops.lex_sql, sql, first, second)

    def test_split_cache_separates_delimiters_and_scan_evidence(self):
        cases = (
            ('delimiter', 'SELECT 1', {'delimiter': ';'}, {'delimiter': '$$'}),
            ('client_engine', "delimiter '$$\nSELECT 1",
             {'client_engine': 'mysql'}, {'client_engine': 'mariadb'}),
            ('framing_key', 'SELECT "name"',
             {'client_engine': 'mariadb', 'client_ansi_quotes': False},
             {'client_engine': 'mariadb', 'client_ansi_quotes': True}),
            ('scan_key', 'SELECT "name"', {'ansi_quotes': False}, {'ansi_quotes': True}),
        )
        for field, sql, first, second in cases:
            with self.subTest(field=field):
                self.assertHelperCacheSeparates(dbops.split_statements, sql, first, second)

    def test_client_readings_keep_separate_framing_maps(self):
        # Backslash readings disagree about the quoted comment body and
        # therefore which later DELIMITER lines frame the server scan.
        sql = ('/*!999999 SELECT "a\\"b" */;\n'
               "DELIMITER '$$'\nSELECT 'x;$$'$$\nDELIMITER ;\n")
        self.assertCacheEquivalent(sql, {})

    def test_fixture_and_existing_input_equivalence(self):
        corpus = _classify_cache_corpus()
        if not self.long_tests:
            # Sample evenly so the quick run still covers fixtures from across
            # the repository instead of stopping at the first fixture file.
            corpus = corpus[::max(1, len(corpus) // 125)]
        modes = _classify_cache_modes()
        # Every source runs with unknown facts, known MySQL and MariaDB, and
        # one rotating mode; the generated corpus exercises the full matrix.
        comparisons = 0
        for index, (sql, source) in enumerate(corpus):
            for mode in (modes[0], modes[7], modes[11], modes[index % len(modes)]):
                with self.subTest(source=source, case=index, mode=mode):
                    self.assertCacheEquivalent(sql, mode)
                    comparisons += 1
        self.assertGreater(len(corpus), 100 if not self.long_tests else 500)
        print('CLASSIFY_CACHE_FIXTURES cases=%d comparisons=%d' % (len(corpus), comparisons), flush=True)

    def test_twenty_thousand_generated_statement_equivalence(self):
        modes = _classify_cache_modes()
        seen = set()
        statement_count = 20000 if self.long_tests else 2000
        for index, sql in enumerate(_generated_classify_statements(statement_count)):
            self.assertNotIn(sql, seen)
            seen.add(sql)
            mode = modes[index % len(modes)]
            with self.subTest(case=index, mode=mode, sql=sql):
                self.assertCacheEquivalent(sql, mode)
        self.assertEqual(len(seen), statement_count)
        print('CLASSIFY_CACHE_GENERATED seed=20261124 statements=%d modes=%d' %
              (len(seen), len(modes)), flush=True)

    def test_returned_mutable_values_are_not_shared_between_calls(self):
        sql = 'SELECT "a\\\"; DROP TABLE t; -- "\n; SELECT 1'
        expected = dbops.classify(sql, _use_cache=False)
        result = dbops.classify(sql)
        result['reasons'].append('caller mutation')
        for statement in result['statements']:
            statement['reasons'].append('caller mutation')
            statement['text'] = 'caller mutation'
        result['statements'].append({'text': 'caller mutation'})
        self.assertEqual(dbops.classify(sql), expected)

    def test_shared_helper_results_are_not_mutated_by_consumers(self):
        import copy

        sql = ('SELECT `a`, "q\\\"x" FROM t; /*!99999 DELETE FROM t */; '
               'SELECT $tag$x; y$tag$')
        observed = {}

        def observer(name, original):
            seen, calls = {}, []
            observed[name] = (seen, calls)

            def wrapped(*args, **kwargs):
                result = original(*args, **kwargs)
                if kwargs.get('_cache') is not None:
                    calls.append(id(result))
                    seen.setdefault(id(result), (result, copy.deepcopy(result)))
                return result

            return wrapped

        with contextlib.ExitStack() as patches:
            for name in ('lex_sql', 'split_statements', '_masked_fragment', '_mode_reading'):
                patches.enter_context(mock.patch.object(dbops, name, observer(name, getattr(dbops, name))))
            self.assertCacheEquivalent(sql, {})
        for name, (seen, calls) in observed.items():
            with self.subTest(helper=name):
                self.assertTrue(seen)
                self.assertLess(len(seen), len(calls), 'probe must exercise shared results')
                for result, original in seen.values():
                    self.assertEqual(result, original, '%s result was mutated' % name)

    def test_lexer_cache_copies_mutable_framing_keys(self):
        sql, cache = 'SELECT 1; SELECT 2', {}
        framing = [('delimiter', 8, 9)]
        first = dbops.lex_sql(sql, framing=framing, _cache=cache)
        expected_first = dbops.lex_sql(sql, framing=list(framing))
        framing[0] = ('delimiter', 9, 10)
        second = dbops.lex_sql(sql, framing=framing, _cache=cache)
        self.assertEqual(first, expected_first)
        self.assertEqual(second, dbops.lex_sql(sql, framing=framing))
        self.assertNotEqual(first, second)

    def test_scan_keys_preserve_all_lexical_evidence(self):
        import copy

        sql, cache = '/*!50000 SELECT 1 */', {}
        scan = dbops.lex_sql(sql)
        key = dbops._scan_cache_key(scan, cache)
        self.assertIsInstance(key, int)
        equivalent = copy.deepcopy(scan)
        equivalent['ends'] = [token[2] for token in scan['tokens']]
        # An index or dictionary insertion order cannot change the reading.
        equivalent['comments'] = [dict(reversed(list(comment.items())))
                                  for comment in equivalent['comments']]
        self.assertEqual(dbops._scan_cache_key(equivalent, cache), key)
        self.assertEqual(dbops._scan_cache_key(scan, cache), key)
        variants = {
            'tokens': scan['tokens'] + [('code', len(sql), len(sql) + 1)],
            'comments': [dict(scan['comments'][0], certain=not scan['comments'][0]['certain'])],
            'unclosed': [(0, len(sql))],
            'issues': [(0, dbops.REASON_COMMENT_COMMAND)],
        }
        keys = {key}
        for field, value in variants.items():
            with self.subTest(field=field):
                different = copy.deepcopy(scan)
                different[field] = value
                other = dbops._scan_cache_key(different, cache)
                self.assertIsInstance(other, int)
                self.assertNotIn(other, keys)
                keys.add(other)

        # Equal token counts do not imply equal token roles. In particular,
        # a code span must never reuse a comment's cached safety evidence.
        different = copy.deepcopy(scan)
        kind, start, end = different['tokens'][0]
        different['tokens'][0] = ('code', start, end)
        self.assertNotEqual(kind, 'code')
        self.assertNotIn(dbops._scan_cache_key(different, cache), keys)

    def test_shared_scan_keys_keep_distinct_sql_text(self):
        cache, keys, fragments, units = {}, [], [], []
        for sql in ('SELECT `a` FROM t; SELECT 1', 'SELECT `b` FROM u; SELECT 2'):
            scan = dbops.lex_sql(sql, _cache=cache)
            keys.append(dbops._scan_cache_key(scan, cache))
            # The splitter uses private copies for its derived token index.
            fragment = dbops._masked_fragment(sql, dict(scan), 0, len(sql), _cache=cache)
            self.assertEqual(fragment, dbops._masked_fragment(sql, dict(scan), 0, len(sql)))
            fragments.append(fragment)
            split = dbops.split_statements(sql, _cache=cache)
            self.assertEqual(split, dbops.split_statements(sql))
            units.append(split)
        self.assertEqual(keys[0], keys[1])
        self.assertNotEqual(fragments[0], fragments[1])
        self.assertNotEqual(units[0], units[1])

    def test_concurrent_classifications_have_separate_caches(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading

        queries = ['SELECT %d, "private\\\"value"; SELECT `id` FROM t' % index for index in range(8)]
        expected = [dbops.classify(sql, _use_cache=False) for sql in queries]
        original = dbops._classify_reading
        observed, lock = {}, threading.Lock()

        def capture(sql, *args, **kwargs):
            cache = kwargs.get('_cache')
            with lock:
                # Retain the actual objects so id reuse after a completed
                # request cannot conceal cross-request cache ownership.
                observed.setdefault(sql, []).append(cache)
            return original(sql, *args, **kwargs)

        with mock.patch.object(dbops, '_classify_reading', capture):
            with ThreadPoolExecutor(max_workers=4) as workers:
                actual = list(workers.map(dbops.classify, queries))
        self.assertEqual(actual, expected)
        first_caches = []
        for sql in queries:
            caches = observed[sql]
            self.assertIsNotNone(caches[0])
            self.assertTrue(all(cache is caches[0] for cache in caches))
            first_caches.append(caches[0])
        self.assertEqual(len({id(cache) for cache in first_caches}), len(queries))

    def test_input_refusals_are_identical(self):
        for sql, options in ((None, {}), (b'SELECT 1', {}), (42, {}), ('x' * 1000001, {}),
                             ('SELECT 1', {'delimiter': ''}), ('SELECT 1', {'delimiter': '\\g'}),
                             ('SELECT 1', {'delimiter': 'long_delimiter_16'})):
            errors = []
            for enabled in (False, True):
                with self.assertRaises(ValueError) as raised:
                    dbops.classify(sql, _use_cache=enabled, **options)
                errors.append(str(raised.exception))
            self.assertEqual(errors[0], errors[1])

    def test_unhashable_sql_text_keeps_uncached_acceptance(self):
        class UnhashableSQL(str):
            __hash__ = None

        self.assertCacheEquivalent(UnhashableSQL('SELECT "a\\\"b"; SELECT `id` FROM t'), {})

    def test_many_small_inserts_cache_budget_and_growth(self):
        row = "INSERT INTO t VALUES (1, 'a', \"b\");\n"
        small_rows, large_rows = ((6000, 24000) if self.long_tests else (1000, 4000))
        small, large = row * small_rows, row * large_rows
        self.assertEqual((len(small), len(large)), (len(row) * small_rows, len(row) * large_rows))
        samples = {'small': [], 'large': [], 'uncached': []}
        # Interleave the three workloads so machine load does not favor
        # all samples of either the cached or uncached implementation.
        for unused in range(3):
            for label, sql, enabled in (('small', small, True), ('uncached', large, False),
                                        ('large', large, True)):
                gc.collect()
                was_enabled = gc.isenabled()
                if was_enabled:
                    gc.disable()
                try:
                    # This thread's CPU time: a shared CI runner's wall clock counts other
                    # jobs, and process CPU time counts the suite's other threads too.
                    start = time.thread_time()
                    result = dbops.classify(sql, _use_cache=enabled)
                    samples[label].append(time.thread_time() - start)
                finally:
                    if was_enabled:
                        gc.enable()
                if label == 'uncached':
                    expected = result
                elif label == 'large':
                    self.assertEqual(result, expected)
        small_seconds, large_seconds, uncached_seconds = (
            min(samples[label]) for label in ('small', 'large', 'uncached'))
        print('CLASSIFY_CACHE_MANY_SMALL chars=%d uncached=%.6fs cached=%.6fs ratio=%.2fx '
              'small_chars=%d small_cached=%.6fs growth=%.2fx' %
              (len(large), uncached_seconds, large_seconds, large_seconds / uncached_seconds,
               len(small), small_seconds, large_seconds / small_seconds), flush=True)
        # The cache may cost a little on many small statements, never twice the
        # uncached work; the growth check below catches a cache that turns quadratic.
        self.assertLessEqual(large_seconds, uncached_seconds * 2.0)
        if large_seconds < 0.05:
            self.assertLess(large_seconds, 0.05)
        else:
            self.assertLess(large_seconds, small_seconds * 8)

    def test_many_json_inserts_cache_budget(self):
        row = "INSERT INTO t VALUES (1, '{\\\"a\\\": \\\"b\\\"}', \"q\\\"x\");\n"
        rows = 4000 if self.long_tests else 500
        sql = row * rows
        self.assertEqual(len(sql), len(row) * rows)
        samples = {False: [], True: []}
        for unused in range(3):
            for enabled in (False, True):
                start = time.perf_counter()
                result = dbops.classify(sql, _use_cache=enabled)
                samples[enabled].append(time.perf_counter() - start)
                if enabled:
                    self.assertEqual(result, expected)
                else:
                    expected = result
        before, after = (statistics.median(samples[enabled]) for enabled in (False, True))
        print('CLASSIFY_CACHE_MANY_JSON chars=%d uncached=%.6fs cached=%.6fs speedup=%.2fx' %
              (len(sql), before, after, before / after), flush=True)
        self.assertLess(after, before)

    def test_long_insert_cache_budget(self):
        row = "(1, '{\\\"name\\\": \\\"a\\\", \\\"v\\\": [1,2,3]}', 'it''s', \"q\\\"x\")"

        def elapsed(sql, enabled):
            samples = []
            for unused in range(3):
                start = time.perf_counter()
                dbops.classify(sql, _use_cache=enabled)
                samples.append(time.perf_counter() - start)
            return statistics.median(samples)

        rows = 1000 if self.long_tests else 250
        sql = 'INSERT INTO t VALUES ' + ','.join([row] * rows) + ';'
        self.assertEqual(len(sql), 21 + len(row) * rows + rows)
        before, after = elapsed(sql, False), elapsed(sql, True)
        print('CLASSIFY_CACHE_INSERT chars=%d uncached=%.6fs cached=%.6fs speedup=%.2fx' %
              (len(sql), before, after, before / after), flush=True)
        self.assertLessEqual(after * 5, before)
        if self.long_tests:
            large = 'INSERT INTO t VALUES ' + ','.join([row] * 4000) + ';'
            self.assertEqual(len(large), 21 + len(row) * 4000 + 4000)
            seconds = elapsed(large, True)
            print('CLASSIFY_CACHE_INSERT chars=%d cached=%.6fs' % (len(large), seconds), flush=True)
            self.assertLess(seconds, _budget(2.0))

    def test_long_insert_cache_peak_memory(self):
        import gc
        import tracemalloc

        row = "(1, '{\\\"name\\\": \\\"a\\\", \\\"v\\\": [1,2,3]}', 'it''s', \"q\\\"x\")"
        # Ten rows already separate the fixed cache (about 1.4x peak) from
        # the historical cache (about 2.1x), without tracing a huge INSERT.
        rows = 2000 if self.long_tests else 10
        sql = 'INSERT INTO t VALUES ' + ','.join([row] * rows) + ';'
        self.assertEqual(len(sql), 21 + len(row) * rows + rows)
        results, peaks = {}, {}
        for enabled in (False, True):
            # Trace each call independently: the SQL and the previous result
            # predate tracing, while every temporary allocation in classify
            # counts towards its peak. Collect cycles before either sample.
            gc.collect()
            tracemalloc.start()
            try:
                results[enabled] = dbops.classify(sql, _use_cache=enabled)
                peaks[enabled] = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertEqual(results[True], results[False])
        print('CLASSIFY_CACHE_MEMORY chars=%d uncached=%d cached=%d ratio=%.2fx' %
              (len(sql), peaks[False], peaks[True], peaks[True] / peaks[False]), flush=True)
        self.assertLessEqual(peaks[True], peaks[False] * 1.5)

    def test_classify_reuses_a_caller_owned_cache(self):
        # A caller-owned _cache is shared by every lexer call in that
        # classify pass: the Query editor passes one cache through its whole
        # planning. Dropping it would rescan shared statements, and the
        # caller's verdict must equal the uncached one.
        sql = ('INSERT INTO t (a, b) VALUES\n' +
               ',\n'.join("(%d, 'x')" % i for i in range(500)))
        options = dict(engine="mysql", server_version="8.4.11", sql_mode="",
                       client_engine="mysql")
        real_lex = dbops.lex_sql
        seen = []

        def checking(sql_text, *args, **kwargs):
            seen.append(kwargs.get("_cache"))
            return real_lex(sql_text, *args, **kwargs)

        cache = {}
        with mock.patch.object(dbops, "lex_sql", checking):
            first = dbops.classify(sql, _cache=cache, **options)
        self.assertTrue(seen)
        self.assertTrue(all(entry is cache for entry in seen))
        self.assertEqual(first, dbops.classify(sql, _use_cache=False, **options))
        self.assertEqual(first, dbops.classify(sql, _cache=cache, **options))


class TestSelectFunctionSafety(unittest.TestCase):
    def test_administrative_and_unknown_calls_require_review_in_both_types(self):
        # MySQL administrative UDFs and either engine's stored functions can
        # perform work from SELECT. No connection needs opening to gate them.
        queries = (
            'SELECT group_replication_switch_to_multi_primary_mode()',
            'SELECT asynchronous_connection_failover_reset()',
            "SELECT keyring_key_generate('key', 'AES', 32)",
            "SELECT service_get_write_locks('namespace', 0, 'lock')",
            'SELECT mutate_rows()', 'SELECT mutar_ação()', 'SELECT app.mutate_rows()',
            'SELECT app.COUNT(1)', 'SELECT `app`.`mutate_rows`()',
            'SELECT `COUNT`(1)', 'SELECT "app"."mutate_rows"()',
            'SELECT "mutate_rows"()', 'SELECT mutate_rows /* comment */ ()',
            'SELECT COALESCE(mutate_rows(), 0)',
            'WITH c AS (SELECT mutate_rows()) SELECT * FROM c',
            'SELECT 1 /*!50000 , mutate_rows() */',
            'SELECT 1 /*M! , mutate_rows() */',
            'SELECT JSON_TABLE(doc, "$[*]" COLUMNS (n INT PATH "$")) FROM t',
        )
        for sql in queries:
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual(verdict['kind'], 'risky')
                for connection_type in ('production', 'development'):
                    decision = dbops.decide(verdict, connection_type)
                    self.assertEqual(decision['action'], 'confirm')
                    self.assertEqual(decision['tone'], 'danger')
                    self.assertEqual(dbops.decide(verdict, connection_type, True)['action'], 'refuse')

    def test_waits_and_uuid_generators_are_reads(self):
        # These native functions exist on both supported engines. Duration and
        # nondeterminism do not make a SELECT a write; nested writes still gate.
        for sql in ('SELECT SLEEP(30)', 'SELECT SLEEP(0)', 'SELECT SLEEP(NULL)',
                    'SELECT UUID(), UUID_SHORT()', 'SELECT sleep /* delay */ (0)',
                    'WITH c AS (SELECT UUID()) SELECT * FROM c'):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual(verdict['kind'], 'read')
                for connection_type in ('production', 'development'):
                    for read_only in (False, True):
                        self.assertEqual(dbops.decide(verdict, connection_type, read_only)['action'], 'allow')
        for sql in ("SELECT BENCHMARK(100, ABS(1))", 'SELECT SLEEP(mutate_rows())',
                    'SELECT app.UUID()', 'SELECT `SLEEP`(1)',
                    "SELECT UUID(), GET_LOCK('n',0)", "SELECT UUID_SHORT(), RELEASE_LOCK('n')"):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertNotEqual(verdict['kind'], 'read')
                self.assertEqual(dbops.decide(verdict, 'production')['action'], 'confirm')

    def test_builtin_confirmation_reasons_describe_the_actual_effect(self):
        cases = (
            ('SELECT BENCHMARK(100, ABS(1))', 'risky', 'unknown',
             'BENCHMARK runs an expression many times and can load the server.'),
            ("SELECT GET_LOCK('n', 0)", 'write', 'lock',
             'This built-in takes or releases a named user lock.'),
            ("SELECT RELEASE_LOCK('n')", 'write', 'lock',
             'This built-in takes or releases a named user lock.'),
            ('SELECT RELEASE_ALL_LOCKS()', 'write', 'lock',
             'This built-in takes or releases a named user lock.'),
        )
        for sql, kind, category, reason in cases:
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual((verdict['kind'], verdict['category']), (kind, category))
                self.assertEqual(verdict['reasons'], [reason])
        for sql in ('SELECT app.BENCHMARK(1, 2)', 'SELECT `BENCHMARK`(1, 2)',
                    'SELECT mutate_rows()', 'SELECT BENCHMARK(1, mutate_rows())'):
            with self.subTest(sql=sql):
                self.assertTrue(any('not a verified native reader' in reason
                                    for reason in dbops.classify(sql)['reasons']))

    def test_common_native_readers_and_sql_parentheses_remain_reads(self):
        queries = (
            'SELECT COUNT(*), COALESCE(SUM(x),0), AVG(x), MIN(x), MAX(x) FROM t',
            'SELECT CONCAT(LOWER(name), UPPER(name)), LENGTH(name), ABS(n), ROUND(n,2) FROM t',
            'SELECT ABS /* a native builder accepts spaces */ (1)',
            "SELECT JSON_EXTRACT(doc, '$.name'), JSON_OBJECT('n', 1), JSON_ARRAY(1) FROM t",
            "SELECT DATE_FORMAT(NOW(), '%Y'), YEAR(CURDATE()), DATE_ADD(NOW(), INTERVAL 1 DAY)",
            'SELECT CAST(id AS DECIMAL(10,2)), CONVERT(id, DECIMAL(10,2)) FROM t',
            'SELECT ROW_NUMBER() OVER (PARTITION BY x ORDER BY id), LAG(x) OVER (ORDER BY id) FROM t',
            'SELECT * FROM t WHERE id IN (1,2) AND (x=1 OR (y=2)) AND EXISTS (SELECT 1 FROM u)',
            'WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<5) SELECT * FROM c',
            'WITH c(n) AS (SELECT 1), d(m) AS (SELECT 2) SELECT * FROM c JOIN d USING (n)',
            'SELECT * FROM (SELECT 1) AS t(n)',
            'SELECT * FROM (SELECT 1) `t`(n)',
            'WITH `c`(`n`) AS (SELECT 1) SELECT * FROM `c`',
            'SELECT * FROM t USE INDEX (idx)',
            "SELECT 'mutate_rows()', `mutate_rows`, 'COUNT (1)' /* mutate_rows() */",
            'SELECT CONNECTION_ID(), USER(), CURRENT_USER(), VERSION(), DATABASE()',
            'SELECT LAST_INSERT_ID()',
            'SELECT ROW_COUNT()',
        )
        # Window functions are native from MySQL 8.0; on 5.7 the names reach
        # stored functions (3.7.0 finding ST2). With the server known they are
        # reads; with it unknown the intersection of supported versions holds.
        windowed = 'SELECT ROW_NUMBER() OVER (PARTITION BY x ORDER BY id), LAG(x) OVER (ORDER BY id) FROM t'
        for sql in queries:
            with self.subTest(sql=sql):
                if sql == windowed:
                    for engine, version in (('mysql', '8.4.6'), ('mysql', '8.0.44'), ('mariadb', '11.4.5')):
                        self.assertEqual(dbops.classify(sql, engine=engine, server_version=version)['kind'], 'read')
                    self.assertNotEqual(dbops.classify(sql, engine='mysql', server_version='5.7.44')['kind'], 'read')
                    self.assertNotEqual(dbops.classify(sql)['kind'], 'read')
                    continue
                self.assertEqual(dbops.classify(sql)['kind'], 'read')

    def test_space_sensitive_native_names_are_not_assumed_native(self):
        # Without IGNORE_SPACE these names can resolve differently. Comments
        # also break adjacency. The generic native ABS builder is tested above.
        for sql in ('SELECT COUNT (1)', 'SELECT SUM /* comment */ (x) FROM t',
                    'SELECT NOW\n()', 'SELECT `ABS`(1)'):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql)['kind'], 'risky')

    def test_sequences_and_session_functions_are_writes(self):
        # MariaDB sequences have both function and expression syntax.
        for sql in ('SELECT NEXTVAL(s)', 'SELECT SETVAL(s,42)', 'SELECT NEXT VALUE FOR s',
                    "SELECT GET_LOCK('n',0)", "SELECT RELEASE_LOCK('n')", 'SELECT RELEASE_ALL_LOCKS()',
                    'SELECT LAST_INSERT_ID(42)'):
            with self.subTest(sql=sql):
                result = dbops.classify(sql)
                self.assertEqual(result['kind'], 'write')
                self.assertEqual(dbops.decide(result, 'production', True)['action'], 'refuse')
        for sql in ('SELECT s.NEXTVAL', 'SELECT db.s.nextval', 'SELECT `s`.`NEXTVAL`',
                    'SELECT "s"."NEXTVAL"'):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql)['kind'], 'risky')


class TestWriteFunctionSafety(unittest.TestCase):
    """Expression effects must survive a SET or DML statement's own verdict."""

    EXPRESSIONS = (
        'SET @a = %s',
        'SET SESSION sql_mode = %s',
        'SET @@session.sql_select_limit = %s',
        'SET GLOBAL max_connections = %s',
        'SET PERSIST max_connections = %s',
        'SET PERSIST_ONLY max_connections = %s',
        'SET STATEMENT max_statement_time = %s FOR SELECT 1',
        'INSERT INTO t (a) VALUES (%s)',
        'REPLACE INTO t (a) VALUES (%s)',
        'INSERT INTO t (a) SELECT %s',
        'REPLACE INTO t (a) SELECT %s',
        'INSERT INTO t SET a = %s',
        'INSERT INTO t VALUES (1) ON DUPLICATE KEY UPDATE a = %s',
        'UPDATE t SET a = %s WHERE id = 1',
        'UPDATE t SET a = 1 WHERE id = 1 AND %s',
        'DELETE FROM t WHERE id = 1 AND %s',
        'WITH c(a) AS (SELECT %s) INSERT INTO t SELECT * FROM c',
        'WITH c(a) AS (SELECT %s) REPLACE INTO t SELECT * FROM c',
        'WITH c(a) AS (SELECT %s) UPDATE t SET a = 1 WHERE id = 1',
        'WITH c(a) AS (SELECT %s) DELETE FROM t WHERE id = 1',
        'WITH c(a) AS (SELECT 1) INSERT INTO t (a) VALUES (%s)',
        'WITH c(a) AS (SELECT 1) UPDATE t SET a = %s WHERE id = 1',
        'WITH c(a) AS (SELECT 1) DELETE FROM t WHERE id = 1 AND %s',
        'INSERT INTO t (a) WITH c AS (SELECT %s) SELECT * FROM c',
        'SET STATEMENT max_statement_time = 1 FOR INSERT INTO t (a) SELECT %s',
        'EXPLAIN ANALYZE INSERT INTO t (a) SELECT %s',
        'ANALYZE FORMAT=JSON UPDATE t SET a = %s WHERE id = 1',
    )

    def assert_risky_policy(self, sql, category, reasons):
        verdict = dbops.classify(sql, engine='mariadb', key_columns=['id'])
        self.assertEqual((verdict['kind'], verdict['category']), ('risky', category))
        self.assertTrue(set(reasons).issubset(verdict['reasons']), verdict['reasons'])
        self.assertEqual((verdict['statements'][0]['kind'], verdict['statements'][0]['category']),
                         ('risky', category))
        for connection_type in ('production', 'development'):
            decision = dbops.decide(verdict, connection_type)
            self.assertEqual((decision['action'], decision['tone']), ('confirm', 'danger'))
            self.assertTrue(set(reasons).issubset(decision['reasons']))
            self.assertEqual(dbops.decide(verdict, connection_type, True)['action'], 'refuse')

    def test_reported_duckdb_expressions_keep_warning_and_confirmation(self):
        for sql in (
                "SET @a = run_in_duckdb('COPY t TO ''/tmp/x''')",
                "SET STATEMENT max_statement_time = run_in_duckdb('SELECT 1') FOR SELECT 1",
                "WITH c AS (SELECT run_in_duckdb('SELECT 1')) INSERT INTO t SELECT * FROM c",
                "INSERT INTO t VALUES (run_in_duckdb('SELECT 1'))",
                "UPDATE t SET a = duckdb_export_x('x') WHERE id = 1",
                "DELETE FROM t WHERE run_in_duckdb('SELECT 1')"):
            with self.subTest(sql=sql):
                self.assert_risky_policy(sql, 'server', ['DUCKDB_EXPORT_X reads or writes server files or changes DuckDB state.']
                                         if 'duckdb_export_x' in sql else dbops.classify(
                                             "SELECT run_in_duckdb('SELECT 1')", engine='mariadb')['reasons'])

    def test_duckdb_function_families_in_every_write_expression(self):
        calls = ("run_in_duckdb('SELECT 1')", "duckdb_load_parquet('x')", "duckdb_load_new_format('x')",
                 "duckdb_export_csv('x')", "duckdb_export_new_format('x')", 'duckdb_checkpoint()',
                 'duckdb_analyze()', "app.run_in_duckdb('SELECT 1')", "`run_in_duckdb`('SELECT 1')")
        for call in calls:
            reasons = dbops.classify('SELECT ' + call, engine='mariadb')['reasons']
            for template in self.EXPRESSIONS:
                sql = template % call
                with self.subTest(sql=sql):
                    self.assert_risky_policy(sql, 'server', reasons)

    def test_other_risky_select_functions_in_every_write_expression(self):
        # Administrative functions have a server effect: risky in any write.
        for call in ('group_replication_switch_to_multi_primary_mode()',
                     'asynchronous_connection_failover_reset()', "keyring_key_generate('k', 'AES', 32)",
                     'version_tokens_delete(\'k\')', "service_get_write_locks('n', 0, 'l')",
                     "service_release_locks('n')"):
            select = dbops.classify('SELECT ' + call, engine='mariadb')
            self.assertEqual((select['kind'], select['category']), ('risky', 'server'))
            for template in self.EXPRESSIONS:
                sql = template % call
                with self.subTest(sql=sql):
                    self.assert_risky_policy(sql, 'server', select['reasons'])

    def test_quoted_admin_functions_and_other_writes_keep_server_effects(self):
        # Re-review abuse cases: a backquoted administrative function is
        # still the loadable function, and writes outside the SET/DML verbs
        # (CREATE TEMPORARY TABLE ... SELECT, EXPLAIN ... INTO) execute or
        # carry the same calls.
        copy_call = "run_in_duckdb('COPY t TO ''/tmp/x''')"
        for sql in ("SET @a = `group_replication_switch_to_multi_primary_mode`()",
                    "INSERT INTO t VALUES (`keyring_key_generate`('k', 'AES', 32))",
                    "UPDATE t SET a = `version_tokens_delete`('k') WHERE id = 1",
                    "CREATE TEMPORARY TABLE tmp AS SELECT " + copy_call,
                    "CREATE TEMPORARY TABLE tmp SELECT duckdb_export_parquet('x')",
                    "CREATE TEMPORARY TABLE tmp AS SELECT `keyring_key_generate`('k', 'AES', 32)",
                    "EXPLAIN FORMAT=JSON INTO @a SELECT * FROM (SELECT run_in_duckdb('SELECT 1')) t"):
            for engine, version in (("mysql", "8.4.6"), ("mariadb", "11.8.10")):
                with self.subTest(sql=sql, engine=engine):
                    verdict = dbops.classify(sql, engine=engine, server_version=version, key_columns=['id'])
                    self.assertEqual((verdict['kind'], verdict['category']), ('risky', 'server'), verdict['reasons'])
                    self.assertEqual(dbops.decide(verdict, 'development')['action'], 'confirm')
        # A schema-qualified name is a stored function, not the loadable one.
        verdict = dbops.classify("SET @a = app.keyring_key_generate('k')", engine='mysql', server_version='8.4.6')
        self.assertNotEqual(verdict['category'], 'server')
        # Ordinary temporary tables and EXPLAIN INTO keep their verdicts.
        for sql in ("CREATE TEMPORARY TABLE tmp AS SELECT id FROM t", "EXPLAIN FORMAT=JSON INTO @a SELECT * FROM t"):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql, engine='mysql', server_version='8.4.6')['kind'], 'write')

    def test_temporary_table_names_are_not_calls(self):
        # A temporary table named like a server function declares a table;
        # its column list is not an argument list.
        for version, engine in (("8.4.6", "mysql"), ("11.8.10", "mariadb")):
            for sql in ("CREATE TEMPORARY TABLE keyring_key_generate (id INT)",
                        "CREATE TEMPORARY TABLE `run_in_duckdb` (id INT)",
                        "CREATE TEMPORARY TABLE IF NOT EXISTS `group_replication_set_as_primary` (id INT)",
                        "CREATE TEMPORARY TABLE app.run_in_duckdb (id INT) SELECT 1 AS id"):
                with self.subTest(engine=engine, sql=sql):
                    verdict = dbops.classify(sql, engine=engine, server_version=version)
                    self.assertEqual((verdict["kind"], verdict["category"]), ("write", "ddl_temporary"))
            for sql in ("CREATE TEMPORARY TABLE keyring_key_generate (id INT) SELECT run_in_duckdb('SELECT 1') AS id",
                        "CREATE TEMPORARY TABLE t (id INT) AS SELECT `keyring_key_generate`('k', 'AES', 32) AS id"):
                with self.subTest(engine=engine, sql=sql):
                    verdict = dbops.classify(sql, engine=engine, server_version=version)
                    self.assertEqual((verdict["kind"], verdict["category"]), ("risky", "server"))

    def test_unknown_functions_keep_the_enclosing_write_verdict(self):
        # A stored or unverified function inside a reviewed write keeps the
        # verdict the same write has with a plain value (risky only in SELECT,
        # which otherwise runs freely).
        for call in ('mutate_rows()', 'app.COUNT(1)', '`ABS`(1)', 'BENCHMARK(100, ABS(1))', 's.NEXTVAL'):
            self.assertEqual(dbops.classify('SELECT ' + call, engine='mariadb')['kind'], 'risky')
            for template in self.EXPRESSIONS:
                sql = template % call
                with self.subTest(sql=sql):
                    verdict = dbops.classify(sql, engine='mariadb', key_columns=['id'])
                    baseline = dbops.classify(template % '1', engine='mariadb', key_columns=['id'])
                    # A call makes a read-only SET a write (test_15b); it never adds risk.
                    expected = 'risky' if baseline['kind'] == 'risky' else 'write'
                    self.assertEqual(verdict['kind'], expected, verdict['reasons'])
                    self.assertNotIn('This function is not a verified native reader; it may run a stored routine '
                                     'or a user-defined function with side effects.', verdict['reasons'])

    def test_risky_functions_preserve_existing_write_reasons(self):
        for template, ordinary, reason in (
                ('SET @a = %s', '1', 'Assigns a user variable in this session.'),
                ('INSERT INTO t VALUES (%s)', '1', 'INSERT adds rows.'),
                ('REPLACE INTO t VALUES (%s)', '1', 'REPLACE deletes a row with the same key, then inserts.'),
                ('UPDATE t SET a = %s WHERE id = 1', '1', 'UPDATE changes the rows WHERE selects by key column id.'),
                ('DELETE FROM t WHERE id = 1 AND a = %s', '1', 'DELETE deletes the rows WHERE selects by key column id.')):
            with self.subTest(template=template):
                baseline = dbops.classify(template % ordinary, engine='mariadb', key_columns=['id'])
                self.assertEqual(baseline['kind'], 'write')
                self.assertEqual(baseline['reasons'], [reason])
                self.assert_risky_policy(template % "run_in_duckdb('SELECT 1')", 'server', [reason])

    def test_duckdb_server_reason_survives_other_risky_effects(self):
        for sql in (
                "SET GLOBAL max_connections = run_in_duckdb('SELECT 1')",
                "SET sql_log_bin = 0, @a = run_in_duckdb('SELECT 1')",
                "SET @a = mutate_rows(), @b = run_in_duckdb('SELECT 1')",
                "UPDATE t SET a = mutate_rows(), b = duckdb_checkpoint()",
                "SET STATEMENT max_statement_time = 1 FOR CALL dbms_duckdb.query('SELECT 1')"):
            with self.subTest(sql=sql):
                self.assert_risky_policy(sql, 'server', [])
                self.assertIn('DuckDB', ' '.join(dbops.classify(sql, engine='mariadb')['reasons']))

    def test_ordinary_writes_and_function_named_targets_keep_exact_verdicts(self):
        for sql, category, reasons in (
                ('SET @a = 1', 'session', ['Assigns a user variable in this session.']),
                ("SET @a = 'run_in_duckdb(1)' /* duckdb_checkpoint() */", 'session',
                 ['Assigns a user variable in this session.']),
                ('SET @a = LAST_INSERT_ID(42)', 'session', ['Assigns a user variable in this session.']),
                ("SET SESSION sql_mode = ''", 'session', ['Changes sql_mode for this session only.']),
                ('SET SESSION group_concat_max_len = ABS(1)', 'session',
                 ['The value calls a function, assigns a variable or runs a subquery, which can change data.']),
                ('INSERT INTO t (a) VALUES (ABS(1))', 'dml', ['INSERT adds rows.']),
                ('INSERT INTO run_in_duckdb (a) VALUES (1)', 'dml', ['INSERT adds rows.']),
                ('INSERT IGNORE INTO db.`run_in_duckdb` PARTITION (p0) (`duckdb_checkpoint`) VALUES (1)',
                 'dml', ['INSERT adds rows.']),
                ('REPLACE INTO `db`.`duckdb_checkpoint` (`a`, b) VALUES (1, 2)', 'dml',
                 ['REPLACE deletes a row with the same key, then inserts.']),
                ('WITH c(a) AS (SELECT ABS(1)) INSERT INTO t (a) SELECT * FROM c', 'dml', ['INSERT adds rows.']),
                ('UPDATE t SET a = ABS(1) WHERE id = 1', 'dml',
                 ['UPDATE changes the rows WHERE selects by key column id.']),
                ('DELETE FROM t WHERE id = 1 AND a = ABS(1)', 'dml',
                 ['DELETE deletes the rows WHERE selects by key column id.']),
                ('SET STATEMENT max_statement_time = 1 FOR INSERT INTO t (a) VALUES (1)', 'dml',
                 ['INSERT adds rows.', 'SET STATEMENT changes variables for this one statement.']),
                ("SET STATEMENT max_statement_time = 1 FOR INSERT INTO t (a) SELECT MD5('x')", 'dml',
                 ['INSERT adds rows.', 'SET STATEMENT changes variables for this one statement.'])):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql, engine='mariadb', key_columns=['id'])
                self.assertEqual((verdict['kind'], verdict['category'], verdict['reasons']), ('write', category, reasons))
                self.assertEqual(dbops.decide(verdict, 'development')['action'], 'allow')
        for sql, reasons in (
                ('SET SESSION sql_select_limit = 10', ['Changes sql_select_limit for this session only.']),
                ('SET STATEMENT max_statement_time = 1 FOR SELECT 1',
                 ['SET STATEMENT changes variables for this one statement.'])):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql, engine='mariadb')
                self.assertEqual((verdict['kind'], verdict['reasons']), ('read', reasons))

    def test_write_function_checks_do_not_depend_on_version_facts(self):
        # MD5 is a reader on MariaDB and MySQL before 9.6 and unknown on 9.6+;
        # either way an ordinary write keeps its write verdict.
        for engine, version in (('mariadb', '11.8.10'), ('mysql', '8.4.6'), ('mysql', '9.7.2'), (None, None)):
            for sql in ("SET @a = MD5('x')", "INSERT INTO t (a) VALUES (MD5('x'))",
                        "UPDATE t SET a = MD5('x') WHERE id = 1", "DELETE FROM t WHERE id = 1 AND a = MD5('x')"):
                with self.subTest(engine=engine, version=version, sql=sql):
                    self.assertEqual(dbops.classify(sql, engine=engine, server_version=version,
                                                    key_columns=['id'])['kind'], 'write')

    def test_unresolved_target_column_lists_keep_nested_calls_visible(self):
        # Invalid column declarations must not hide expressions from review.
        for sql in ("INSERT INTO t (run_in_duckdb('SELECT 1')) VALUES (1)",
                    "REPLACE INTO t (duckdb_checkpoint()) SELECT 1"):
            with self.subTest(sql=sql):
                self.assert_risky_policy(sql, 'server', [])


class TestClassify(unittest.TestCase):
    maxDiff = None

    def test_parenthesized_set_is_unreadable_and_never_a_read(self):
        for sql in ('(SET x=1)', '((SET x = 1))', 'EXPLAIN (SET x=1)',
                    'EXPLAIN ANALYZE ((SET x=1))', 'SET1 x=1'):
            for enabled in (False, True):
                with self.subTest(sql=sql, cached=enabled):
                    verdict = dbops.classify(sql, _use_cache=enabled)
                    self.assertEqual((verdict['kind'], verdict['category']), ('risky', 'unknown'))
                    self.assertIn('myflames could not read this SET statement.', verdict['reasons'])
                    self.assertTrue(all(stmt['kind'] == 'risky' for stmt in verdict['statements']))
                    self.assertEqual(dbops.decide(verdict, 'development', read_only=True)['action'], 'refuse')

    def test_native_explain_formats_are_reads_under_both_policies(self):
        statements = (
            "SELECT REPLACE(name, 'a', 'b'), INSERT(name, 1, 1, 'x') FROM t",
            "SELECT CAST(name AS CHAR CHARACTER SET utf8mb4) FROM t",
            "UPDATE t SET v = 2",
            "DELETE FROM t", "INSERT INTO t VALUES (1)", "REPLACE INTO t VALUES (1)",
            "TABLE t", "(SELECT 1)", "CREATE TABLE t (id INT)",
        )
        for prefix in ("EXPLAIN ", "EXPLAIN FORMAT=TRADITIONAL ", "EXPLAIN FORMAT=TREE ", "EXPLAIN FORMAT=JSON "):
            for sql in statements:
                with self.subTest(sql=prefix + sql):
                    verdict = dbops.classify(prefix + sql)
                    self.assertEqual(verdict["kind"], dbops.KINDS[0])
                    self.assertEqual(verdict["kind"], "read")
                    for policy in ("production", "development"):
                        self.assertEqual(dbops.decide(verdict, policy, read_only=True)["action"], "allow")
        # Measured execution retains its inner statement's write classification.
        self.assertEqual(dbops.classify("EXPLAIN ANALYZE DELETE FROM t")["kind"], "risky")

    def test_explain_keeps_the_expression_checks_planning_evaluates(self):
        """Planning materializes a derived table without tables (verified on
        MySQL 9.7: EXPLAIN of (SELECT GET_LOCK(...)) holds the lock after), so
        the SELECT expression checks apply under EXPLAIN and DESCRIBE too."""
        cases = (
            ("EXPLAIN SELECT * FROM (SELECT GET_LOCK('m', 0)) a", "write", "lock"),
            ("EXPLAIN FORMAT=TRADITIONAL SELECT * FROM (SELECT RELEASE_ALL_LOCKS()) a", "write", "lock"),
            ("DESCRIBE SELECT * FROM (SELECT attacker.f()) a", "risky", "unknown"),
            ("EXPLAIN FORMAT=JSON DELETE FROM t WHERE id = db.f()", "risky", "unknown"),
            ("EXPLAIN FORMAT=TREE SELECT @x := 1", "write", "session"),
            ("EXPLAIN SELECT NEXTVAL(s)", "write", "sequence"),
            ("EXPLAIN SELECT * FROM t FOR UPDATE", "write", "locking_read"),
            ("EXPLAIN INSERT INTO t (id) VALUES (f())", "risky", "unknown"),
            ("EXPLAIN INSERT INTO t (id) SELECT GET_LOCK('m', 0)", "write", "lock"),
        )
        for sql, kind, category in cases:
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual((verdict["kind"], verdict["category"]), (kind, category))
                self.assertIn("EXPLAIN evaluates constant expressions", verdict["reasons"][0])
                self.assertNotEqual(dbops.decide(verdict, "development", read_only=True)["action"], "allow")
        # An explained INSERT INTO or SELECT ... INTO writes nothing.
        # A target column list is names, not a call.
        for sql in ("EXPLAIN INSERT INTO t VALUES (1)", "EXPLAIN SELECT a INTO @x FROM t",
                    "EXPLAIN INSERT INTO t (id) VALUES (1)", "EXPLAIN REPLACE INTO db.t (a, `b c`) VALUES (1, 2)",
                    "EXPLAIN INSERT IGNORE INTO t PARTITION (p0) (id) SELECT id FROM u",
                    "EXPLAIN INSERT INTO t (id) VALUES (1) ON DUPLICATE KEY UPDATE v = VALUES(v)",
                    "EXPLAIN SELECT COUNT(*), MAX(id) FROM t WHERE created > NOW()", "DESCRIBE t"):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql)["kind"], "read")

    def test_handler_open_requires_review_and_read_close_stay_available(self):
        """Both engines give HANDLER OPEN's metadata lock explicit duration."""
        reason = ('HANDLER OPEN holds a metadata lock on the table until '
                  'HANDLER CLOSE or the session ends')
        for sql in ('HANDLER t OPEN', 'handler db.t open AS h',
                    'HANDLER `db`.`table name` OPEN AS `h`',
                    'HANDLER `t`OPEN', 'HANDLER `db`.`t`OPEN', 'HANDLER "t"OPEN',
                    'HANDLER "table name" OPEN', 'HANDLER café OPEN',
                    'HANDLER 1table OPEN', 'HANDLER t /* note */ OPEN',
                    '/*!80000 HANDLER t OPEN */', '/*M! HANDLER t OPEN */'):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual((verdict['kind'], verdict['category']), ('risky', 'lock'))
                self.assertIn(reason, verdict['reasons'])
                self.assertEqual(dbops.decide(verdict, 'production')['action'], 'confirm')
                self.assertEqual(dbops.decide(verdict, 'development')['action'], 'confirm')
                self.assertEqual(dbops.decide(verdict, 'development', read_only=True)['action'], 'refuse')
        for sql in ('HANDLER t READ FIRST', 'HANDLER t READ NEXT LIMIT 10',
                    'HANDLER `open` READ FIRST', "HANDLER t READ FIRST WHERE v = 'OPEN'",
                    'HANDLER t CLOSE', 'HANDLER `open` CLOSE', 'HANDLER open_table CLOSE',
                    'HANDLER tOPEN READ FIRST'):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual(verdict['kind'], 'read')
                self.assertEqual(dbops.decide(verdict, read_only=True)['action'], 'allow')
        self.assertEqual(dbops.classify('HANDLER t OPEN; HANDLER t READ FIRST; HANDLER t CLOSE')['kind'],
                         'risky')

    def test_show_and_handler_where_expressions_are_evaluated(self):
        """SHOW and HANDLER READ evaluate their WHERE on the server, so the
        SELECT expression checks (functions, :=, named locks) apply: a
        side-effect call must never classify read (review 2026-11-05)."""
        for sql in ("SHOW TABLES WHERE GET_LOCK('mf', 0)",
                    "SHOW TABLE STATUS WHERE Name = 't' OR RELEASE_LOCK('mf')",
                    "SHOW COLUMNS FROM t WHERE @x := SLEEP(0)",
                    "SHOW TABLES WHERE densify(t) > 1",
                    "HANDLER t READ FIRST WHERE GET_LOCK('mf', 0)",
                    "HANDLER t READ idx = (1) WHERE myfunc(v)"):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertNotEqual(verdict['kind'], 'read', verdict)
                self.assertEqual(dbops.decide(verdict, read_only=True)['action'], 'refuse')
        for sql in ("SHOW TABLES", "SHOW FULL PROCESSLIST", "SHOW TABLES LIKE 'a%'",
                    "SHOW TABLES WHERE Tables_in_db LIKE 't%'",
                    "SHOW TABLE STATUS WHERE Name = 't'",
                    "SHOW GRANTS FOR CURRENT_USER()", "SHOW COUNT(*) WARNINGS",
                    "SHOW VARIABLES WHERE Variable_name = 'x' AND Value IN ('ON', 'OFF')",
                    "HANDLER t READ FIRST", "HANDLER t READ idx = (1, 2)",
                    "HANDLER t READ FIRST WHERE v > 3 LIMIT 5"):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual(verdict['kind'], 'read', verdict)
                self.assertEqual(dbops.decide(verdict, read_only=True)['action'], 'allow')

    def test_get_diagnostics_assigns_variables(self):
        """GET DIAGNOSTICS only assigns variables; it is a session write."""
        for sql in ('GET DIAGNOSTICS CONDITION 1 @p = MESSAGE_TEXT',
                    'GET DIAGNOSTICS @c = NUMBER',
                    'GET CURRENT DIAGNOSTICS CONDITION 1 @s = RETURNED_SQLSTATE'):
            with self.subTest(sql=sql):
                verdict = dbops.classify(sql)
                self.assertEqual((verdict['kind'], verdict['category']), ('write', 'session'))
                self.assertEqual(dbops.decide(verdict, read_only=True)['action'], 'refuse')

    def test_table(self):
        for sql, kind, category, verbs in CASES:
            with self.subTest(sql=sql):
                result = dbops.classify(sql)
                self.assertEqual((result['kind'], result['category'], [s['verb'] for s in result['statements']]),
                                 (kind, category, verbs))
                self.assertEqual(result['count'], len(verbs))
                if kind != 'read':
                    self.assertTrue(result['reasons'], 'a write always says why')
                json.dumps(result, allow_nan=False)

    def test_statement_text_and_offsets(self):
        sql = '  SELECT 1 ;\n/* c */ DELETE FROM t WHERE id = 2;  '
        statements = dbops.classify(sql)['statements']
        self.assertEqual([s['text'] for s in statements], ['SELECT 1', '/* c */ DELETE FROM t WHERE id = 2'])
        for s in statements:
            self.assertEqual(sql[s['start']:s['end']], s['text'])
        self.assertEqual([s['kind'] for s in statements], ['read', 'risky'])

    def test_delimiter_lines_are_not_statements(self):
        sql = 'DELIMITER $$\nCREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.a = 1; END$$\n' \
              'DELIMITER ;\nSELECT 1;'
        parts = dbops.split_statements(sql)
        self.assertEqual([p['text'] for p in parts],
                         ['CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.a = 1; END', 'SELECT 1'])
        self.assertEqual([p['delimiter'] for p in parts], ['$$', ';'])
        # DELIMITER inside a statement or a string is text, not a command.
        self.assertEqual(len(dbops.split_statements("SELECT 'x'\nDELIMITER //")), 1)
        self.assertEqual([p['text'] for p in dbops.split_statements("SELECT 'DELIMITER //'; SELECT 2")],
                         ["SELECT 'DELIMITER //'", 'SELECT 2'])

    def test_quoted_identifiers_are_names_not_keywords(self):
        part = dbops.split_statements('UPDATE `t` SET `where` = 1 WHERE `my id` = 2')[0]
        self.assertEqual(part['idents'], ['t', 'where', 'my id'])
        result = dbops.classify('UPDATE `t` SET `where` = 1 WHERE `my id` = 2', key_columns=['my id'])
        self.assertEqual(result['kind'], 'write')

    def test_both_backslash_readings(self):
        # With backslash escapes this is one SELECT; under NO_BACKSLASH_ESCAPES
        # the string ends at the backslash and DROP TABLE is a statement.
        sql = "SELECT 'a\\'; DROP TABLE t; SELECT \\''"
        result = dbops.classify(sql)
        self.assertTrue(result['ambiguous'])
        self.assertEqual(result['kind'], 'risky')
        self.assertIn(dbops.AMBIGUOUS_REASON, result['reasons'])
        # A server backslash reading alone does not bind the client's status
        # even when sql_mode is known. Only a mode-setting reply permits the
        # synchronized non-NBE reading used by the bound editor.
        self.assertEqual(dbops.classify(sql, backslash_escapes=True)['kind'], 'risky')
        self.assertEqual(dbops.classify(sql, sql_mode='')['kind'], 'risky')
        self.assertEqual(dbops.classify(sql, sql_mode='', client_status_synced=True)['kind'], 'read')
        self.assertEqual(dbops.classify(sql, backslash_escapes=False)['kind'], 'risky')
        self.assertFalse(dbops.classify("SELECT 'it''s'; SELECT 2")['ambiguous'])

    def test_key_columns_decide_whether_where_is_risky(self):
        self.assertEqual(dbops.classify('DELETE FROM t WHERE id = 5', key_columns=['id'])['kind'], 'write')
        self.assertEqual(dbops.classify('DELETE FROM t WHERE t.ID IN (1, 2)', key_columns=['id'])['kind'], 'write')
        self.assertEqual(dbops.classify('UPDATE t SET a = 1 WHERE 5 = id', key_columns=['id'])['kind'], 'write')
        risky = dbops.classify('UPDATE t SET a = 1 WHERE status = "x"', key_columns=['id'])
        self.assertEqual(risky['kind'], 'risky')
        self.assertIn('pins no key column (id) to a value', risky['reasons'][0])
        # Without key information Development must confirm too (it may change many rows).
        unknown = dbops.classify('UPDATE t SET a = 1 WHERE id = 5')
        self.assertEqual(unknown['kind'], 'risky')
        self.assertIn('could not check whether WHERE pins a key column', unknown['reasons'][0])
        self.assertEqual(dbops.decide(unknown, 'development')['action'], 'confirm')

    def test_bad_input(self):
        for value in (None, 5, b'SELECT 1'):
            with self.assertRaises(ValueError):
                dbops.classify(value)
        with self.assertRaises(ValueError):
            dbops.classify('x' * 1000001)


# ---- review gate regressions (2026-10-14) -------------------------------------------------

class TestReviewGate(unittest.TestCase):
    """Probes from the review of the safety foundation, one per finding."""

    def kind(self, sql, **kw):
        return dbops.classify(sql, **kw)['kind']

    def test_1_set_names_is_one_item_of_the_list(self):
        for sql in ('SET NAMES utf8mb4, GLOBAL read_only = 0', 'SET NAMES utf8mb4, sql_log_bin = 0',
                    'SET CHARACTER SET utf8mb4, PERSIST max_connections = 1',
                    'SET NAMES latin1, @@global.super_read_only = OFF', 'SET CHARSET utf8mb4, @@persist_only.x = 1'):
            with self.subTest(sql=sql):
                result = dbops.classify(sql)
                self.assertEqual(result['kind'], 'risky')
                self.assertEqual(dbops.decide(result, 'production', True)['action'], 'refuse')
        self.assertEqual(self.kind("SET NAMES 'utf8mb4' COLLATE 'utf8mb4_bin'"), 'read')
        self.assertEqual(self.kind('SET NAMES utf8mb4, @x = 1'), 'write')

    def test_2_quoted_delimiter_argument(self):
        for sql in ("DELIMITER '//'\nSELECT 1//\nDROP TABLE t//", 'DELIMITER "$$"\nSELECT 1$$\nDROP TABLE t$$',
                    'DELIMITER `;;`\nSELECT 1;;\nDROP TABLE t;;', 'DELIMITER //\tx\nSELECT 1//\tx DROP TABLE t//\tx',
                    'delimiterX //\nSELECT 1//DROP TABLE t//'):
            with self.subTest(sql=sql):
                parts = dbops.split_statements(sql)
                self.assertEqual([p['text'] for p in parts], ['SELECT 1', 'DROP TABLE t'])
                self.assertEqual(self.kind(sql), 'risky')
        # An unquoted argument ends at a space; the client keeps the old
        # delimiter when the parsed value still has a backslash or is
        # missing. get_arg unescapes pairs in unquoted values first.
        self.assertEqual(dbops.split_statements('DELIMITER // ignored\nSELECT 1//')[0]['delimiter'], '//')
        self.assertEqual(dbops.split_statements('DELIMITER /\\/\nSELECT 1//')[0]['delimiter'], '//')
        for sql in ('DELIMITER /\\\\/\nSELECT 1', 'DELIMITER\nSELECT 1', "DELIMITER ''\nSELECT 1"):
            with self.subTest(sql=sql):
                result = dbops.classify(sql)
                self.assertEqual(result['kind'], 'risky')
                self.assertIn(dbops.REASON_DELIMITER, result['reasons'])

    def test_3_semicolons_inside_a_custom_delimiter_statement(self):
        result = dbops.classify('DELIMITER //\nSELECT 1; DROP TABLE t//')
        self.assertEqual((result['kind'], result['count']), ('risky', 1))
        self.assertIn(dbops.REASON_MULTI, result['reasons'])
        self.assertEqual(dbops.decide(result, 'production', True)['action'], 'refuse')
        self.assertEqual(self.kind('DELIMITER //\nSELECT 1; SELECT 2//'), 'read')
        self.assertEqual(self.kind("DELIMITER //\nSELECT ';' ; SHOW TABLES//"), 'read')

    def test_4_dash_comments_need_client_white_space(self):
        for dash in ('\x1c', '\x1d', '\x1e', '\x1f', '\x01', '\x7f'):
            with self.subTest(dash=repr(dash)):
                result = dbops.classify('SELECT 1 --%s; DROP TABLE t' % dash)
                self.assertEqual(result['kind'], 'risky')
                self.assertIn(dbops.REASON_DASH_CONTROL, result['reasons'])
        # NBSP is not white space to the client: '--\xa0' is code and ';' splits.
        result = dbops.classify('SELECT 1 --\xa0; DROP TABLE t')
        self.assertEqual((result['kind'], result['count']), ('risky', 2))
        self.assertEqual(self.kind('SELECT 1 --\t; DROP TABLE t'), 'read')
        self.assertEqual(self.kind('SELECT 1 --\v; DROP TABLE t'), 'read')

    def test_5_client_backslash_commands(self):
        parts = dbops.split_statements('SELECT 1\\gDROP TABLE t\\G')
        self.assertEqual([p['text'] for p in parts], ['SELECT 1', 'DROP TABLE t'])
        self.assertEqual(self.kind('SELECT 1\\gDROP TABLE t'), 'risky')
        for command in ('!', '.', 'r', 'u', 'd', 'C', 'q', 'T', 'P'):
            sql = 'SELECT 1\\%s x' % command
            with self.subTest(sql=sql):
                result = dbops.classify(sql)
                self.assertEqual(result['kind'], 'risky')
                self.assertIn(dbops.REASON_CLIENT_COMMAND % command, result['reasons'])
        # Inside strings and comments a backslash is no command; \N is NULL.
        for sql in ("SELECT 'a\\\\gb'", 'SELECT 1 /* \\! x */', 'SELECT 1 -- \\! x', 'SELECT \\N'):
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'read')
        self.assertEqual(dbops.WRITE_CLIENT_FLAGS, ('--comments', '--binary-mode'))

    def test_6_requests_cannot_lower_the_protection(self):
        self.assertEqual(dbops.connection_safety(None, {'type': 'development'})['type'], 'production')
        dev = {'id': 'p1', 'name': 'dev', 'type': 'development', 'read_only': False, 'host': 'dev.db', 'port': 3306,
               'user': 'app'}
        same = {'profile_id': 'p1', 'host': 'dev.db', 'port': '3306', 'user': 'app', 'password': 'x'}
        self.assertEqual(dbops.connection_safety(dev, same)['type'], 'development')
        for change in ({'host': 'prod.db'}, {'port': 3307}, {'user': 'root'}, {'ssl_mode': 'DISABLED'}, {'port': 'x'}):
            with self.subTest(change=change):
                safety = dbops.connection_safety(dev, dict(same, **change))
                self.assertEqual((safety['type'], safety['endpoint_matches']), ('production', False))
        locked = dbops.connection_safety(dict(dev, read_only=True), dict(same, host='prod.db'))
        self.assertTrue(locked['read_only'])

    def test_7_set_statement_variables_count(self):
        for variable in ('sql_log_bin=0', 'gtid_domain_id=9', 'server_id=7', 'pseudo_thread_id=3'):
            sql = 'SET STATEMENT %s FOR INSERT INTO t VALUES (1)' % variable
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql)['category'], 'replication')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = 1, sql_log_bin = 0 FOR SELECT 1'), 'risky')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = 1 FOR SELECT 1'), 'read')

    def test_8_dml_needs_a_key_pinned_to_a_value(self):
        for where in ('id > 0', '2 > 1', "'1'", 'TRUE OR a = 2', 'a = a', 'id = id', 'NOT id = 5', 'id <> 5',
                      'id = 5 OR id = 6', 'id IN (SELECT id FROM u)', 'id BETWEEN 1 AND 9'):
            for keys in (None, ['id']):
                sql = 'DELETE FROM t WHERE ' + where
                with self.subTest(sql=sql, keys=keys):
                    result = dbops.classify(sql, key_columns=keys)
                    self.assertEqual(result['kind'], 'risky')
                    self.assertEqual(dbops.decide(result, 'development')['action'], 'confirm')
        for where in ('id = 5', 'id = ?', 'id = :id', "id = 'a'", 'id IN (1, 2)', 'id <=> 5', 't.id = 5 AND a > 2',
                      '5 = id', '`id` = 1'):
            sql = 'UPDATE t SET a = 1 WHERE ' + where
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql, key_columns=['id']), 'write')

    def test_9_read_only_is_enforced_by_the_server_too(self):
        self.assertEqual(dbops.decide(dbops.classify('SELECT f()'), 'production', True)['session_guard'],
                         ['SET SESSION TRANSACTION READ ONLY'])
        self.assertEqual(dbops.decide(dbops.classify('SELECT 1'), 'production')['session_guard'], [])
        for sql in ('SET SESSION transaction_read_only = 0', 'SET tx_read_only = OFF', 'SET TRANSACTION READ WRITE',
                    'SET SESSION TRANSACTION READ WRITE', 'START TRANSACTION READ WRITE'):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.decide(dbops.classify(sql), 'development', True)['action'], 'refuse')
        self.assertEqual(self.kind('SET SESSION TRANSACTION READ ONLY'), 'read')
        self.assertEqual(self.kind('DO my_function()'), 'risky')

    def test_11_category_and_tone_do_not_depend_on_order(self):
        for sql in ('SET @a = 1; DELETE FROM t WHERE id = 1', 'DELETE FROM t WHERE id = 1; SET @a = 1'):
            with self.subTest(sql=sql):
                result = dbops.classify(sql, key_columns=['id'])
                self.assertEqual((result['kind'], result['category']), ('write', 'dml'))
                self.assertEqual(dbops.decide(result, 'production')['tone'], 'danger')
        self.assertEqual(dbops.decide(dbops.classify('SET @a = 1; COMMIT'), 'production')['tone'], 'primary')

    def test_12_key_check_is_linear(self):
        import time
        started = time.monotonic()
        for size in (20000, 60000):
            dbops.classify('DELETE FROM t WHERE ' + 'a .' * size, key_columns=['id'])
        self.assertLess(time.monotonic() - started, _budget(5))
        result = dbops.classify('DELETE FROM t WHERE id = 1 AND ' + 'a = 1 AND ' * 3000 + 'b = 2', key_columns=['id'])
        self.assertEqual(result['kind'], 'risky')
        self.assertIn('too long', result['reasons'][0])

    def test_13_mariadb_replication_session_variables(self):
        for variable in ('skip_replication', 'wsrep_on'):
            self.assertIn(variable, dbops.SESSION_RISKY_VARIABLES)
        hint = dbops.privilege_hint('set_session_restricted', 'mariadb', (11, 4, 2), ['GRANT USAGE ON *.* TO u'],
                                    variable='skip_replication')
        self.assertEqual((hint['allowed'], hint['need']), (True, 'no privilege'))
        hint = dbops.privilege_hint('set_session_restricted', 'mariadb', (11, 4, 2), ['GRANT USAGE ON *.* TO u'],
                                    variable='wsrep_on')
        self.assertEqual((hint['allowed'], hint['need']), (False, 'SUPER'))

    def test_14_connection_identity_matches_binding_ts(self):
        base = {'profile_id': 'p1', 'host': 'db', 'port': '3306', 'user': 'app', 'ssl_mode': 'REQUIRED',
                'password': 'never'}
        self.assertEqual(dbops.connection_identity(base), '["p1","db",3306,"app","REQUIRED",""]')
        self.assertEqual(dbops.connection_identity(dict(base, type='production', read_only=False)),
                         dbops.connection_identity(base))
        self.assertEqual(dbops.connection_identity(dict(base, type='development')),
                         '["p1","db",3306,"app","REQUIRED","","development",false]')
        self.assertEqual(dbops.connection_identity(base, {'type': 'production', 'read_only': True}),
                         '["p1","db",3306,"app","REQUIRED","","production",true]')
        self.assertNotIn('never', dbops.connection_identity(base))
        source = (Path(__file__).resolve().parent.parent / 'apps' / 'workspace' / 'src' / 'binding.ts').read_text(encoding="utf-8")
        self.assertIn('key.push(type, c.read_only === true)', source)
        from myflames import report
        options = {'host': 'db', 'port': 3306}
        self.assertNotEqual(report.flight_key(options, 'p1', {'type': 'development'}),
                            report.flight_key(options, 'p1', {'type': 'production'}))
        self.assertEqual(report.flight_key(options, 'p1'), report.flight_key(options, 'p1'))

    def test_15_set_statement_cannot_lift_session_guards(self):
        """Editor review gate item 3: MariaDB SET STATEMENT accepts
        transaction_read_only and tx_read_only (no NO_SET_STMT), so a
        read-only session could write for one statement. Quoted names count."""
        for sql in ('SET STATEMENT transaction_read_only = 0 FOR SELECT f()',
                    'SET STATEMENT `transaction_read_only` = 0 FOR SELECT f()',
                    'SET STATEMENT `tx_read_only`=0 FOR SELECT f()',
                    'SET STATEMENT max_statement_time = 1, sql_safe_updates = 0 FOR SELECT 1'):
            with self.subTest(sql=sql):
                self.assertNotEqual(self.kind(sql), 'read')
                self.assertEqual(dbops.decide(dbops.classify(sql), 'development', True)['action'], 'refuse')
        for sql in ('SET SESSION sql_safe_updates = 0', 'SET `sql_safe_updates` = 0', 'SET tx_read_only = 0'):
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'write')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = 1 FOR SELECT 1'), 'read')

    def test_15b_set_value_with_a_call_is_a_write(self):
        """A read variable assigned from a function call, user variable or
        subquery is a write: the value can run a stored function or take a lock."""
        for sql in ("SET SESSION group_concat_max_len = my_writer()",
                    "SET SESSION group_concat_max_len = GET_LOCK('a', 1)",
                    "SET max_execution_time = (SELECT 1)",
                    "SET SESSION group_concat_max_len = @a := 5",
                    "SET SESSION time_zone = '+00:00', max_execution_time = db.f(1)"):
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'write')
        for sql in ('SET SESSION group_concat_max_len = 1000000', "SET SESSION time_zone = 'a(b'"):
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'read')

    def test_15c_set_values_that_can_write_are_writes(self):
        """Security review: calls named in non-ASCII or with $, quoted names
        (ANSI_QUOTES "f" is masked as a string), MariaDB NEXT VALUE FOR and
        ORACLE-mode seq.NEXTVAL, and every value inside MariaDB SET STATEMENT
        (set_stmt_option takes set_expr_or_default) can change state."""
        for sql in ('SET time_zone = "f"()',
                    "SET time_zone = 'f' ()",
                    'SET sql_select_limit = é()',
                    'SET sql_select_limit = €()',
                    'SET sql_select_limit = ©()',
                    'SET sql_select_limit = 。()',
                    'SET sql_select_limit = 1$()',
                    'SET sql_select_limit = \u00a0()',
                    'SET sql_select_limit = (TABLE v)',
                    'SET sql_select_limit = NEXT VALUE FOR db.s',
                    'SET sql_select_limit = next  value  for s',
                    'SET sql_select_limit = s.NEXTVAL',
                    'SET sql_select_limit = db.s.`nextval`',
                    "SET STATEMENT max_statement_time = GET_LOCK('x',1) FOR SELECT 1",
                    'SET STATEMENT max_statement_time = (@x := 5) FOR SELECT 1',
                    'SET STATEMENT max_statement_time = 1, sql_select_limit = f() FOR SELECT 1',
                    'SET time_zone = CONVERT(f() USING utf8mb4)',
                    "SET time_zone = CONCAT(CONVERT(X'41' USING utf8mb4))",
                    "SET time_zone = CONVERT(X'41' USING utf8mb4), sql_select_limit = f()"):
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'write')
                self.assertEqual(dbops.decide(dbops.classify(sql), 'development', True)['action'], 'refuse')

    def test_15c2_set_statement_splits_at_the_for_that_ends_the_assignments(self):
        """MariaDB SET STATEMENT ... FOR <statement>: NEXT VALUE FOR and
        PREVIOUS VALUE FOR inside a value are not the FOR that starts the
        statement (sql_yacc.yy column_default_non_parenthesized_expr)."""
        split = dbops._set_statement_for
        for sql, statement in (
                ('SET STATEMENT max_statement_time = NEXT VALUE FOR s FOR SELECT 1', 'SELECT 1'),
                ('SET STATEMENT max_statement_time = next  value  for db.s FOR DELETE FROM t', 'DELETE FROM t'),
                ('SET STATEMENT max_statement_time = PREVIOUS VALUE FOR s, sql_select_limit = 5 FOR SELECT 2',
                 'SELECT 2'),
                ('SET STATEMENT max_statement_time = 1 FOR SELECT 3', 'SELECT 3'),
                ('SET STATEMENT max_statement_time = (SUBSTRING(x FROM 1 FOR 2)) FOR SELECT 4', 'SELECT 4')):
            with self.subTest(sql=sql):
                upper = sql.upper()
                found = split(dbops._flat(upper))
                self.assertIsNotNone(found)
                self.assertEqual(upper[found.end():].strip(), statement.upper())
        self.assertIsNone(split('SET STATEMENT MAX_STATEMENT_TIME = NEXT VALUE FOR S'))
        # The split now reads the value (a sequence advance is a write) and
        # the real statement, instead of judging "s FOR SELECT 1" as unknown.
        verdict = dbops.classify('SET STATEMENT max_statement_time = NEXT VALUE FOR s FOR SELECT 1')
        self.assertEqual((verdict['kind'], verdict['category']), ('write', 'session'))
        self.assertEqual(dbops.decide(verdict, 'development', True)['action'], 'refuse')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = NEXT VALUE FOR s FOR DELETE FROM t'), 'risky')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = PREVIOUS VALUE FOR s FOR SELECT 1'), 'read')
        self.assertEqual(self.kind('SET STATEMENT max_statement_time = NEXT VALUE FOR s'), 'risky')

    def test_15d_reads_myflames_sends_stay_reads(self):
        """Plain values, and myflames' own hex text literal (the exact
        CONVERT(X'..' USING utf8mb4) form), stay reads, so Parameters session
        changes keep working on read-only connections."""
        from myflames import perf_common, variables
        reads = ["SET time_zone = '+00:00'", 'SET NAMES utf8mb4', 'SET SESSION sql_select_limit = 10',
                 "SET @@session.optimizer_switch = 'index_merge=off'",
                 "SET SESSION time_zone = 'SYSTEM'", 'SET SESSION explain_json_format_version=2',
                 'SET explain_json_format_version=2', 'SET SESSION lock_wait_timeout = 5',
                 'SET SESSION innodb_lock_wait_timeout = 5', 'SET SESSION information_schema_stats_expiry = 0',
                 "SET SESSION optimizer_trace='enabled=on'", "SET SESSION optimizer_switch='mrr=on'",
                 'SET SESSION TRANSACTION READ ONLY', 'SET time_zone = @@global.time_zone',
                 'SET max_execution_time = 1.5', 'SET sql_select_limit = s.CURRVAL',
                 'SET STATEMENT max_statement_time = 5 FOR SELECT 1',
                 'SET SESSION time_zone = ' + perf_common.literal('Europe/Zürich'),
                 "SET time_zone = CONVERT( X'41'  USING  UTF8MB4 )",
                 variables.statement_for('time_zone', 'session', variables._text_literal('Europe/Zürich')),
                 variables.statement_for('lc_time_names', 'session', variables._text_literal("it's"))]
        for sql in reads:
            with self.subTest(sql=sql):
                self.assertEqual(self.kind(sql), 'read')
                self.assertEqual(dbops.decide(dbops.classify(sql), 'production', True)['action'], 'allow')

    def test_15e_calls_named_with_any_non_ascii_character_are_not_reads(self):
        """Both lexers take any byte that starts a multibyte character as an
        identifier character (MySQL my_ismb1st, MariaDB is_multi_byte_ident),
        so with utf8mb4 €() calls a stored function: capture and the MCP
        explain tool must refuse it. Non-ASCII text in strings, plain column
        names and ASCII white space stay reads."""
        from myflames import live
        # Non-ASCII spaces are identifier characters too: CONCAT\u00a0( calls
        # a function named "CONCAT\u00a0", not CONCAT.
        for sql in ('SELECT €()', 'SELECT ©(1) FROM t', 'SELECT 。()', 'SELECT a FROM t WHERE €x(a) > 0',
                    'SELECT db€.f()', 'SELECT \u3000() FROM t', "SELECT CONCAT\u00a0('a')",
                    "SELECT COUNT\u2007(*) FROM t"):
            with self.subTest(sql=sql):
                self.assertNotEqual(self.kind(sql), 'read')
                with self.assertRaises(ValueError):
                    live.bind_query(sql)
        for sql in ("SELECT '€()' FROM t", 'SELECT €col FROM t', 'SELECT `€`(1) FROM t',
                    "SELECT CONCAT('a', '\u00a0')", 'SELECT 1\tFROM\nt'):
            with self.subTest(sql=sql):
                expected = 'read' if not sql.startswith('SELECT `') else 'risky'
                self.assertEqual(self.kind(sql), expected)

    def test_16_backslash_commands_inside_optimizer_hints(self):
        """Editor review gate item 10: the client runs backslash commands inside
        /*+ */ hints (SSC_HINT is not a comment to add_line), e.g. \\C latin1."""
        for sql in ('SELECT /*+ \\C latin1 */ 1', 'SELECT /*+ \\d */ 1', "SELECT /*+ SET_VAR(a='\\x') */ 1"):
            with self.subTest(sql=sql):
                statement = dbops.split_statements(sql)[0]
                self.assertTrue(statement['issues'])
                self.assertEqual(self.kind(sql), 'risky')
        self.assertEqual(dbops.split_statements('SELECT /*+ MAX_EXECUTION_TIME(10) */ 1')[0]['issues'], [])
        self.assertEqual(dbops.split_statements('SELECT /* \\C latin1 */ 1')[0]['issues'], [])


# ---- the confirmation policy -----------------------------------------------------------

class TestPolicy(unittest.TestCase):
    MATRIX = {
        # kind: (production, development, read-only production, read-only development)
        'read': ('allow', 'allow', 'allow', 'allow'),
        'write': ('confirm', 'allow', 'refuse', 'refuse'),
        'risky': ('confirm', 'confirm', 'refuse', 'refuse'),
    }

    def test_matrix(self):
        sql = {'read': 'SELECT 1', 'write': 'INSERT INTO t VALUES (1)', 'risky': 'KILL 41'}
        for kind, expected in self.MATRIX.items():
            verdict = dbops.classify(sql[kind])
            got = tuple(dbops.decide(verdict, ctype, read_only)['action']
                        for read_only in (False, True) for ctype in ('production', 'development'))
            self.assertEqual(got, expected, kind)

    def test_texts_and_tone(self):
        refuse = dbops.decide(dbops.classify('KILL 41'), 'production', True, name='prod db')
        self.assertEqual(refuse['title'], 'Read-only connection')
        self.assertEqual(refuse['text'], "Connection prod db is read-only in myflames, so this statement was not "
                                         "sent. To allow writes, turn off Read-only in its settings.")
        confirm = dbops.decide(dbops.classify('DELETE FROM t; DELETE FROM u'), 'production')
        self.assertEqual(confirm['text'], 'This is a Production connection, so myflames asks before every write.')
        self.assertEqual((confirm['tone'], confirm['statements']), ('danger', ['DELETE FROM t', 'DELETE FROM u']))
        risky = dbops.decide(dbops.classify('DROP TABLE t'), 'development', name='dev')
        self.assertEqual(risky['text'], 'Connection dev is a Development connection. myflames asks only before '
                                        'risky writes, and this statement is one.')
        light = dbops.decide(dbops.classify('SET @x = 1'), 'production')
        self.assertEqual((light['action'], light['tone']), ('confirm', 'primary'))
        for decision in (refuse, confirm, risky, light):
            self.assertNotIn('—', decision['text'])

    def test_gate(self):
        confirm = dbops.decide('write', 'production')
        self.assertEqual(dbops.gate(confirm)[0], 'needs_confirmation')
        self.assertIsNone(dbops.gate(confirm, confirmed=True))
        self.assertEqual(dbops.gate(dbops.decide('write', 'production', True), confirmed=True)[0], 'refused')
        self.assertIsNone(dbops.gate(dbops.decide('write', 'development')))

    def test_types_and_safety(self):
        self.assertEqual(dbops.normalize_type(None), 'production')
        self.assertEqual(dbops.normalize_type('Development'), 'development')
        for bad in ('staging', 5, True):
            with self.assertRaises(ValueError):
                dbops.normalize_type(bad)
        with self.assertRaises(ValueError):
            dbops.decide({'kind': 'maybe'})
        profile = {'id': 'p1', 'name': 'dev', 'type': 'development', 'read_only': False}
        self.assertEqual(dbops.connection_safety(profile),
                         {'profile_id': 'p1', 'profile_name': 'dev', 'type': 'development', 'read_only': False,
                          'endpoint_matches': True})
        # A request may ask for more protection, never less.
        self.assertTrue(dbops.connection_safety(profile, {'read_only': True})['read_only'])
        self.assertTrue(dbops.connection_safety(dict(profile, read_only=True), {'read_only': False})['read_only'])
        self.assertEqual(dbops.connection_safety(None, {}),
                         {'profile_id': None, 'profile_name': None, 'type': 'production', 'read_only': False,
                          'endpoint_matches': False})
        self.assertEqual(dbops.connection_safety(None, {'type': 'other', 'read_only': 'yes'})['type'], 'production')
        self.assertFalse(dbops.connection_safety(None, {'read_only': 'yes'})['read_only'])


# ---- privileges ----------------------------------------------------------------------

class TestPrivileges(unittest.TestCase):
    def test_parse_grants(self):
        parsed = dbops.parse_grants([
            'GRANT SELECT, PROCESS ON *.* TO `app`@`%`',
            'GRANT CONNECTION_ADMIN,SYSTEM_USER ON *.* TO `app`@`%`',
            'GRANT INSERT, UPDATE ON `shop`.* TO `app`@`%`',
            'GRANT DELETE ON `my\\_db`.* TO `app`@`%`',
            'GRANT ALTER ON `shop`.`t` TO `app`@`%`',
            'GRANT `role1`@`%` TO `app`@`%`',
        ])
        self.assertEqual(parsed['global'], {'SELECT', 'PROCESS', 'CONNECTION_ADMIN', 'SYSTEM_USER'})
        self.assertEqual(parsed['schemas'], {'shop': {'INSERT', 'UPDATE'}, 'my_db': {'DELETE'}})
        self.assertEqual(parsed['unparsed'], [])

    def test_parse_grants_keeps_escaped_and_wildcard_names_apart(self):
        # db\_x is the database db_x; db_x is a pattern that also matches dbAx.
        parsed = dbops.parse_grants(['GRANT SELECT ON `db\\_x`.* TO `u`@`%`', 'GRANT INSERT ON `db_x`.* TO `u`@`%`',
                                     'GRANT DELETE ON `shop%`.* TO `u`@`%`'])
        self.assertEqual(parsed['schemas'], {'db_x': {'SELECT'}})
        self.assertEqual(parsed['patterns'], {'db_x': {'INSERT'}, 'shop%': {'DELETE'}})
        lines = ['GRANT SELECT ON `db\\_x`.* TO u', 'GRANT INSERT ON `db_x`.* TO u']
        self.assertIsNone(self.hint('insert', 'mysql', (8, 4, 6), *lines, schema='db_x')['allowed'])
        self.assertTrue(self.hint('insert', 'mysql', (8, 4, 6), *lines, schema='dbAx')['allowed'])

    def test_parse_grants_keeps_package_library_and_unknown_lines(self):
        parsed = dbops.parse_grants(['GRANT EXECUTE ON PACKAGE BODY `shop`.`pkg` TO `app`@`%`',
                                     'GRANT EXECUTE ON LIBRARY `shop`.`lib` TO `app`@`%`',
                                     'GRANT SOMETHING NEW ON EVERYTHING'], 'mariadb')
        self.assertEqual({r['kind'] for r in parsed['model']['routines']}, {'PACKAGE BODY', 'LIBRARY'})
        self.assertEqual(parsed['unparsed'], ['GRANT SOMETHING NEW ON EVERYTHING'])
        # An unparsed line may grant it: unknown, never denied.
        hint = dbops.privilege_hint('kill', 'mysql', (8, 4, 6), ['GRANT USAGE ON *.* TO u', 'GRANT ??? ON x'])
        self.assertIsNone(hint['allowed'])

    def test_strip_credentials(self):
        cases = {
            "GRANT USAGE ON *.* TO `a`@`%` IDENTIFIED BY PASSWORD '*13C17A9ABF411E6300B51748CB04F59182323686'":
                'GRANT USAGE ON *.* TO `a`@`%`',
            "GRANT USAGE ON *.* TO `e`@`%` IDENTIFIED VIA ed25519 USING 'bikAd6IJ/jBlkOkm' OR unix_socket":
                'GRANT USAGE ON *.* TO `e`@`%`',
            "GRANT SELECT ON *.* TO `a`@`%` IDENTIFIED VIA x USING 'WITH GRANT OPTION' WITH GRANT OPTION":
                'GRANT SELECT ON *.* TO `a`@`%` WITH GRANT OPTION',
            "CREATE USER `a`@`%` IDENTIFIED WITH 'caching_sha2_password' AS 0x2441243030 DEFAULT ROLE `r`@`%` "
            "REQUIRE NONE": 'CREATE USER `a`@`%` DEFAULT ROLE `r`@`%` REQUIRE NONE',
            "CREATE USER `a`@`%` IDENTIFIED WITH 'p1' AS 'x' AND IDENTIFIED WITH 'p2' AS 'y' ACCOUNT LOCK":
                'CREATE USER `a`@`%` ACCOUNT LOCK',
            "CREATE USER `p`@`%` IDENTIFIED BY PASSWORD '*27E2' WITH MAX_USER_CONNECTIONS 3":
                'CREATE USER `p`@`%` WITH MAX_USER_CONNECTIONS 3',
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(dbops.strip_credentials(text), expected)

    def test_gate351_strip_credentials_fails_closed_after_unterminated_quote(self):
        for value in ("CREATE USER 'a'@'%  IDENTIFIED BY 'gate351-secret'",
                      'CREATE USER "a"@"%  IDENTIFIED BY \'gate351-secret\'',
                      "CREATE USER `a`@`%  IDENTIFIED VIA ed25519 USING 'gate351-secret'",
                      "CREATE USER 'a'@'%  PASSWORD 'gate351-secret'"):
            with self.subTest(value=value):
                clean = dbops.strip_credentials(value)
                self.assertNotIn('gate351-secret', clean)
                self.assertNotIn('IDENTIFIED', clean)

    def test_strip_credentials_visits_many_clauses_once(self):
        # Repeated clauses used to re-tokenize the whole remaining text.
        code = (
            "import time\nfrom myflames import dbops\n"
            "clause = \"IDENTIFIED BY 'secret' REQUIRE NONE \"\n"
            "count = 65536 // len(clause)\n"
            "value = clause * count\n"
            "began = time.monotonic()\n"
            "clean = dbops.strip_credentials(value)\n"
            "elapsed = time.monotonic() - began\n"
            "assert clean == ' '.join(['REQUIRE NONE'] * count)\n"
            "print(elapsed)\n")
        result = subprocess.run([sys.executable, '-c', code], cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(float(result.stdout.strip()), _budget(1))

    def test_strip_credentials_does_not_retry_unterminated_escaped_quotes(self):
        code = (
            "import time\nfrom myflames import dbops\n"
            "prefix = \"CREATE USER u IDENTIFIED BY '\"\n"
            "value = prefix + ('a' + chr(92) + chr(39)) * (65536 // 3) + ' WITH GRANT OPTION'\n"
            "began = time.monotonic()\n"
            "clean = dbops.strip_credentials(value)\n"
            "elapsed = time.monotonic() - began\n"
            "assert clean == 'CREATE USER u', clean\n"
            "print(elapsed)\n")
        result = subprocess.run([sys.executable, '-c', code], cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(float(result.stdout.strip()), _budget(1))

    def test_read_grants_returns_no_credentials(self):
        from _grants_fixtures import grants_batch
        class Conn(object):
            def run(self, sql, extra_flags=None):
                return grants_batch([
                    "GRANT USAGE ON *.* TO `app`@`%` IDENTIFIED BY PASSWORD '*13C17A9ABF411E6300B51748CB04F59182323686'",
                    "GRANT SELECT ON `shop`.* TO `app`@`%`"], account='app@%', login='app@localhost',
                    version='11.4.13-MariaDB')
        result = dbops.read_grants(Conn())
        self.assertEqual(result['grants'], ['GRANT USAGE ON *.* TO `app`@`%`', 'GRANT SELECT ON `shop`.* TO `app`@`%`'])
        self.assertNotIn('13C17A9', json.dumps(result))

    def test_mariadb_super_split_ends_at_11_0_1(self):
        from myflames import locks
        line = ['GRANT SUPER ON *.* TO u']
        self.assertTrue(self.hint('kill', 'mariadb', (11, 0, 0), *line)['allowed'])
        self.assertIsNone(self.hint('kill', 'mariadb', (11, 0, 1), *line)['allowed'])
        self.assertTrue(locks.parse_kill_privilege('mariadb', (11, 0, 0), line)['can_kill_others'])
        self.assertFalse(locks.parse_kill_privilege('mariadb', (11, 0, 1), line)['can_kill_others'])
        self.assertTrue(self.hint('write_when_read_only', 'mariadb', (10, 11, 0), *line)['allowed'])
        hint = self.hint('write_when_read_only', 'mariadb', (10, 11, 1), *line)
        self.assertIsNone(hint['allowed'])
        self.assertIn('10.11.1', hint['note'])

    def hint(self, operation, engine, version, *lines, **kw):
        return dbops.privilege_hint(operation, engine, version, list(lines), **kw)

    def test_mysql(self):
        self.assertEqual(self.hint('kill', 'mysql', (8, 4, 6), 'GRANT SUPER ON *.* TO u')['via'], 'SUPER')
        h = self.hint('kill', 'mysql', (8, 4, 6), 'GRANT PROCESS ON *.* TO u')
        self.assertEqual((h['allowed'], h['need']), (False, 'CONNECTION_ADMIN or SUPER'))
        self.assertIn('SYSTEM_USER', h['note'])
        h = self.hint('set_persist_only', 'mysql', (8, 4, 6), 'GRANT SUPER ON *.* TO u')
        self.assertEqual((h['allowed'], h['need']), (False, 'SYSTEM_VARIABLES_ADMIN and PERSIST_RO_VARIABLES_ADMIN'))
        h = self.hint('set_global', 'mysql', (8, 4, 6), 'GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO u',
                      variable='default_table_encryption')
        self.assertFalse(h['allowed'])
        h = self.hint('set_global', 'mysql', (8, 4, 6),
                      'GRANT SYSTEM_VARIABLES_ADMIN,TABLE_ENCRYPTION_ADMIN ON *.* TO u',
                      variable='default_table_encryption')
        self.assertEqual(h['via'], 'SYSTEM_VARIABLES_ADMIN and TABLE_ENCRYPTION_ADMIN')
        h = self.hint('set_global', 'mysql', (8, 4, 6), 'GRANT SUPER ON *.* TO u', variable='mandatory_roles')
        self.assertEqual((h['allowed'], h['need']), (False, 'SYSTEM_VARIABLES_ADMIN and ROLE_ADMIN or SUPER and ROLE_ADMIN'))
        self.assertTrue(self.hint('replication', 'mysql', (8, 4, 6), 'GRANT ALL PRIVILEGES ON *.* TO u')['allowed'])
        self.assertTrue(self.hint('clone_donor', 'mysql', (8, 4, 6), 'GRANT BACKUP_ADMIN ON *.* TO u')['allowed'])

    def test_mariadb(self):
        h = self.hint('kill', 'mariadb', (10, 11, 9), 'GRANT SUPER ON *.* TO u')
        self.assertEqual((h['allowed'], h['via']), (True, 'SUPER'))
        # From 11.0, SUPER counts only for grants stored by an earlier version.
        h = self.hint('kill', 'mariadb', (11, 4, 2), 'GRANT SUPER ON *.* TO u')
        self.assertIsNone(h['allowed'])
        self.assertIn('stored by an earlier version', h['note'])
        self.assertTrue(self.hint('kill', 'mariadb', (11, 4, 2), 'GRANT CONNECTION ADMIN ON *.* TO u')['allowed'])
        self.assertEqual(self.hint('set_session_restricted', 'mariadb', (11, 4, 2), 'GRANT BINLOG ADMIN ON *.* TO u',
                                   variable='sql_log_bin')['via'], 'BINLOG ADMIN')
        self.assertFalse(self.hint('set_persist', 'mariadb', (11, 4, 2), 'GRANT ALL ON *.* TO u')['available'])
        self.assertIsNone(self.hint('write_when_read_only', 'mariadb', (11, 4, 2), 'GRANT SUPER ON *.* TO u')['allowed'])
        self.assertTrue(self.hint('write_when_read_only', 'mariadb', (10, 6, 0), 'GRANT SUPER ON *.* TO u')['allowed'])

    def test_object_privileges_check_global_and_schema_grants(self):
        line = 'GRANT INSERT ON `shop`.* TO u'
        self.assertTrue(self.hint('insert', 'mysql', (8, 4, 6), line, schema='shop')['allowed'])
        self.assertIsNone(self.hint('insert', 'mysql', (8, 4, 6), line, schema='other')['allowed'])
        with self.assertRaises(ValueError):
            dbops.required_privileges('fly', 'mysql')

    def test_kill_hint_shares_the_parser(self):
        from myflames import locks
        lines = ['GRANT PROCESS ON *.* TO `u`@`%`', 'GRANT CONNECTION_ADMIN ON *.* TO `u`@`%`']
        self.assertEqual(locks.parse_kill_privilege('mysql', (8, 4, 6), lines)['via'], 'CONNECTION_ADMIN')
        self.assertEqual(dbops.privilege_hint('kill', 'mysql', (8, 4, 6), lines)['via'], 'CONNECTION_ADMIN')

    def test_read_grants(self):
        from _grants_fixtures import grants_batch
        class Conn(object):
            calls = []

            def run(self, sql, extra_flags=None):
                self.calls.append((sql, extra_flags))
                return grants_batch(['GRANT USAGE ON *.* TO `app`@`%`'], account='app@%', login='app@localhost')
        conn = Conn()
        result = dbops.read_grants(conn)
        self.assertEqual((result['user'], result['account'], result['grants']),
                         ('app', 'app@%', ['GRANT USAGE ON *.* TO `app`@`%`']))
        self.assertEqual(len(conn.calls), 1)
        sql, flags = conn.calls[0]
        self.assertTrue(sql.startswith('/*myflames:dbops*/ '))
        self.assertEqual(flags, ['--comments', '--skip-reconnect'])
        self.assertEqual(sql.count('SHOW GRANTS'), 1)
        self.assertEqual(sql.count('CURRENT_USER()'), 2)
        self.assertEqual(sql.count("'partial_revokes'"), 2)
        self.assertNotIn('wsrep_gcomm_uuid', sql)
        self.assertEqual(result['partial_revokes'], False)

    def test_grants_galera_status_is_an_explicit_opt_in(self):
        from _grants_fixtures import grants_batch, UUID
        conn = mock.Mock()
        conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'],
                                             version='11.4.13-MariaDB', variables={'wsrep_gcomm_uuid': UUID})
        result = dbops.read_grants(conn, galera_identity=True)
        self.assertTrue(result['checked'], result)
        self.assertEqual(conn.run.call_args[0][0].count(
            "SHOW GLOBAL STATUS WHERE Variable_name = 'wsrep_gcomm_uuid'"), 2)
        conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'],
                                             version='11.4.13-MariaDB', variables={'wsrep_gcomm_uuid': UUID},
                                             after_variables={'wsrep_gcomm_uuid': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'})
        self.assertFalse(dbops.read_grants(conn, galera_identity=True)['checked'])

    def test_grants_use_registered_uuid_instead_of_the_version_brand(self):
        from _grants_fixtures import grants_batch
        # MariaDB's --version override can remove its name or impersonate
        # an arbitrary MySQL version. An absent optional variable is valid.
        for version in ('11.8.9-custom', '8.4.11', 'custom-server'):
            with self.subTest(version=version):
                conn = mock.Mock()
                conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'], version=version,
                                                     variables={'server_uuid': None, 'partial_revokes': None})
                self.assertTrue(dbops.read_grants(conn)['checked'])
        # Conversely, a MariaDB-looking VERSION() must not mask a malformed
        # registered UUID on a MySQL server.
        conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'], version='11.8.9-MariaDB',
                                             variables={'server_uuid': 'invalid'})
        self.assertFalse(dbops.read_grants(conn)['checked'])

    def test_grants_refuse_a_server_account_or_session_change(self):
        from _grants_fixtures import grants_batch
        changes = [dict(after_variables={'server_uuid': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'}),
                   dict(after_variables={'wsrep_gcomm_uuid': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'}),
                   dict(after_variables={'partial_revokes': 'ON'})]
        changes += [dict(after_identity={i: value}) for i, value in enumerate(
            ['other@client', 'other@%', '9.7.0', '74', '2', 'other-host', '3307'])]
        for change in changes:
            with self.subTest(change=change):
                conn = mock.Mock()
                conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'], **change)
                result = dbops.read_grants(conn)
                self.assertFalse(result['checked'])
                self.assertIsNone(result['account'])
                self.assertEqual(result['grants'], [])
                self.assertIn('changed while reading grants', result['error'])
                conn.run.assert_called_once()

    def test_grants_optional_variables_across_lifecycle_engines(self):
        from _grants_fixtures import UUID
        from _perf_replay import batch
        grant = 'GRANT SELECT ON *.* TO `operator`@`%`'
        cases = [('5.7.44', None), ('8.0.15', None), ('8.0.16', False), ('8.4.11', True), ('9.7.2', False)]
        cases += [(version + '-MariaDB', None) for version in
                  ('10.11.16', '11.0.6', '11.1.6', '11.2.6', '11.3.2', '11.4.13', '11.8.9')]
        for version, partial in cases:
            with self.subTest(version=version):
                # Handwritten result sets, independent of grants_batch: SHOW
                # filters absent variables out rather than raising error 1193.
                variables = [] if 'MariaDB' in version else [['server_uuid', UUID]]
                if partial is not None:
                    variables.insert(0, ['partial_revokes', 'ON' if partial else 'OFF'])
                identity = ['operator@client', 'operator@%', version, '73', '1', 'fixture-db', '3306']
                result_sets = ([['myflames_grants_begin'] + identity], variables, [],
                               [['myflames_grants_rows']], [[grant]],
                               [['myflames_grants_end'] + identity], variables, [], [['myflames_grants_done']])
                conn = mock.Mock()
                conn.run.return_value = ''.join(batch(rows) for rows in result_sets)
                result = dbops.read_grants(conn)
                self.assertTrue(result['checked'], result)
                self.assertEqual((result['user'], result['account'], result['grants']),
                                 ('operator', 'operator@%', [grant]))
                self.assertIs(result['partial_revokes'], partial)
                conn.run.assert_called_once()
                sql = conn.run.call_args[0][0]
                self.assertNotRegex(sql, r'@@(?:global\.)?partial_revokes')
                self.assertEqual(sql.count("SHOW GLOBAL VARIABLES WHERE Variable_name IN "
                                           "('server_uuid', 'partial_revokes')"), 2)

    def test_grants_partial_revokes_and_invalid_identity_are_explicit(self):
        from _grants_fixtures import grants_batch
        for value, expected in [('ON', True), ('1', True), ('OFF', False), ('0', False),
                                (None, None), ('unknown', None)]:
            with self.subTest(value=value):
                conn = mock.Mock()
                conn.run.return_value = grants_batch(['GRANT USAGE ON *.* TO `app`@`%`'],
                                                     variables={'partial_revokes': value})
                result = dbops.read_grants(conn)
                self.assertTrue(result['checked'])
                self.assertIs(result['partial_revokes'], expected)
        for version in ('5.7.44', '8.4.11'):
            conn = mock.Mock()
            conn.run.return_value = grants_batch(['GRANT USAGE ON *.* TO `app`@`%`'], version=version,
                                                 variables={'server_uuid': 'invalid'})
            self.assertFalse(dbops.read_grants(conn)['checked'])
        conn.run.return_value = grants_batch(['GRANT SUPER ON *.* TO `app`@`%`'], version='11.4.13-MariaDB',
                                             variables={'server_uuid': None, 'partial_revokes': None})
        self.assertTrue(dbops.read_grants(conn)['checked'])

    def test_incomplete_grants_batch_never_exposes_an_account(self):
        from _grants_fixtures import grants_batch
        complete = grants_batch(['GRANT USAGE ON *.* TO `app`@`%`'])
        for text in ('', complete.rsplit('myflames_grants_done', 1)[0], complete + 'unexpected\n',
                     complete + 'myflames_grants_done\n'):
            conn = mock.Mock()
            conn.run.return_value = text
            result = dbops.read_grants(conn)
            self.assertEqual((result['checked'], result['account'], result['grants']), (False, None, []))


# ---- redaction -----------------------------------------------------------------------------

SET_PASSWORD_REDACTION_CASES = (
    ('long_executable_assignment',
     "SET PASSWORD /*!50700 FOR '" + 'u' * 600 + "'@'%' = 'private-value' */",
     ('private-value',)),
    ('long_after_apostrophe',
     "it's; SET PASSWORD FOR '" + 'u' * 600 + "'@'%' = 'private-value'",
     ('private-value',)),
    ('long_unbalanced_account',
     "SET PASSWORD FOR 'app@'%'" + ' ' * 600 + "= 'private-value' REPLACE 'old-value'",
     ('private-value', 'old-value')),
    ('quoted_diagnostic_with_account_separator',
     "ERROR 1064 (42000): near 'SET PASSWORD FOR 'a=b'@'%' = 'private-value'' at line 1",
     ('private-value',)),
    ('prose_apostrophe_with_account_separator',
     "Can't apply: SET PASSWORD FOR 'a=b'@'%' = 'private-value'",
     ('private-value',)),
    ('unbalanced_previous_statement',
     "SELECT 'x;\nSET PASSWORD FOR 'a=b'@'%' = 'private-value'",
     ('private-value',)),
    ('double_quoted_prepare',
     'PREPARE s FROM "SET PASSWORD FOR \'a=b\'@\'%\' = \'private-value\'"',
     ('private-value',)),
    ('executable_statement_with_account_separator',
     "/*!50700 SET PASSWORD FOR 'a=b'@'%' = 'private-value' */",
     ('private-value',)),
    ('unfinished_single_character_single_quote',
     "ERROR near 'SET PASSWORD FOR 'a=b'@'%' = 'Z", ('Z',)),
    ('unfinished_single_character_double_quote',
     'ERROR near "SET PASSWORD FOR \'a=b\'@\'%\' = "Z', ('Z',)),
    ('random_replace_current_user', "SET PASSWORD TO RANDOM REPLACE 'old-value'", ('old-value',)),
    ('random_replace_named_user', "SET PASSWORD FOR u TO RANDOM REPLACE 'old-value'", ('old-value',)),
)


# Each entry exercises a different credential clause, including the keyword
# guards that make ordinary editor text inexpensive to scan.
R352_CREDENTIAL_CLAUSES = (
    ('identified_by', 'CREATE USER u IDENTIFIED BY ', ''),
    ('identified_hash', 'CREATE USER u IDENTIFIED BY PASSWORD ', ''),
    ('identified_as', 'ALTER USER u IDENTIFIED WITH auth_plugin AS ', ''),
    ('via_using', 'ALTER USER u IDENTIFIED VIA auth_plugin USING ', ''),
    ('with_using', 'ALTER USER u IDENTIFIED WITH auth_plugin USING ', ''),
    ('via_password', 'ALTER USER u IDENTIFIED VIA auth_plugin USING PASSWORD(', ')'),
    ('password_function', 'SELECT PASSWORD(', ')'),
    ('old_password_function', 'SELECT OLD_PASSWORD(', ')'),
    ('set_password', 'SET PASSWORD = ', ''),
    ('named_set_password', 'SET PASSWORD FOR u = ', ''),
    ('source_password', 'CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD = ', ''),
    ('master_password', 'CHANGE MASTER TO MASTER_PASSWORD = ', ''),
    ('report_password', 'SET GLOBAL report_password = ', ''),
    ('password_option', 'CREATE SERVER s OPTIONS (PASSWORD ', ')'),
    ('random_replace', 'ALTER USER u IDENTIFIED BY RANDOM PASSWORD REPLACE ', ''),
    ('set_random_replace', 'SET PASSWORD TO RANDOM REPLACE ', ''),
)


class TestCredentialCommentGaps(unittest.TestCase):
    """SQL comments act as token separators in credential clauses (F2): the
    credential patterns also run over a comment-blanked view of the text, so
    any number and length of comments separate tokens while each scan stays
    linear. A ``*_PASSWORD`` keyword directly after a quote counts in a server
    syntax-error echo (``near '...'``) only (F1). Executable comments stay
    transparent: only their markers separate tokens."""

    M = 'Zk9SecretOne'

    def test_comment_between_credential_tokens_hides_the_literal(self):
        cases = (
            "ALTER USER u IDENTIFIED BY /* new */ '%s'",
            "ALTER USER u IDENTIFIED BY/**/'%s'",
            "ALTER USER u IDENTIFIED BY -- rotate quarterly\n  '%s'",
            "ALTER USER u IDENTIFIED BY # rotate quarterly\n  '%s'",
            "ALTER USER u IDENTIFIED /* x */ BY '%s'",
            "CREATE USER u IDENTIFIED -- x\nBY '%s'",
            "CREATE USER u IDENTIFIED /*!80000 WITH caching_sha2_password */ BY '%s'",
            "CREATE USER u IDENTIFIED WITH mysql_native_password /* x */ BY '%s'",
            "SET PASSWORD = PASSWORD( /* x */ '%s')",
            "SET PASSWORD = /* x */ '%s'",
            "SET PASSWORD FOR 'u'@'h' = -- x\n'%s'",
            "SET -- x\nPASSWORD FOR 'u'@'h' = '%s'",
            "CHANGE MASTER TO MASTER_PASSWORD = /* x */ '%s'",
            "CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD /* x */ = '%s'",
            "CHANGE REPLICATION SOURCE TO SOURCE_HOST='h',\n  SOURCE_PASSWORD= -- repl account\n  '%s'",
            "START REPLICA USER='u' PASSWORD=/* x */'%s'",
            "ALTER USER u IDENTIFIED BY 'n' REPLACE /* old */ '%s'",
            "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (PASSWORD /* x */ '%s')",
            "CLONE INSTANCE FROM u@h:3306 IDENTIFIED BY /* x */ '%s'",
        )
        for template in cases:
            with self.subTest(statement=template):
                out = dbops.redact(template % self.M)
                self.assertNotIn(self.M, out)
                self.assertIn('[redacted]', out)

    def test_controls_without_a_comment_keep_exact_output(self):
        cases = (
            ("ALTER USER u IDENTIFIED BY '%s'", "ALTER USER u IDENTIFIED BY '[redacted]'"),
            ("ALTER USER u IDENTIFIED BY\n  '%s'", "ALTER USER u IDENTIFIED BY\n  '[redacted]'"),
            ("CREATE USER u /*!50706 IDENTIFIED BY '%s' */",
             "CREATE USER u /*!50706 IDENTIFIED BY '[redacted]' */"),
            ("CREATE USER u IDENTIFIED VIA ed25519 USING /* x */ PASSWORD('%s')",
             "CREATE USER u IDENTIFIED VIA ed25519 USING /* x */ PASSWORD('[redacted]')"),
            ("SET GLOBAL wsrep_sst_auth = /* x */ '%s'",
             "SET GLOBAL wsrep_sst_auth = /* x */ '[redacted]'"),
            ("SET GLOBAL wsrep_sst_auth = -- x\n'%s'",
             "SET GLOBAL wsrep_sst_auth = -- x\n'[redacted]'"),
        )
        for template, expected in cases:
            with self.subTest(statement=template):
                self.assertEqual(dbops.redact(template % self.M), expected)

    def test_password_keyword_after_quote_in_server_echo(self):
        head = ("ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; check the manual "
                "that corresponds to your %s server version for the right syntax to use near '%s' at line 1")
        echoes = (
            ("MySQL", "MASTER_PASSWORD='%s'"),
            ("MySQL", "MASTER_PASSWORD = '%s', SOURCE_PORT = 3306"),
            ("MySQL", 'MASTER_PASSWORD="%s"'),
            ("MySQL", "SOURCE_PASSWORD='%s'"),
            ("MariaDB", "SOURCE_PASSWORD='%s', MASTER_PORT=3306"),
            ("MySQL", "PASSWORD = '%s'"),
            ("MySQL", "PASSWORD '%s')"),
            ("MySQL", "MASTER_PASSWORD='%s"),
        )
        for product, echo in echoes:
            with self.subTest(echo=echo):
                out = dbops.redact(head % (product, echo % self.M))
                self.assertNotIn(self.M, out)
                self.assertIn('[redacted]', out)

    def test_quoted_plugin_name_is_not_a_password_option(self):
        self.assertEqual(dbops.redact("IDENTIFIED WITH 'caching_sha2_password' BY '%s'" % self.M),
                         "IDENTIFIED WITH 'caching_sha2_password' BY '[redacted]'")
        # No keyword after the quote and no assignment: unchanged, as before.
        self.assertEqual(dbops.redact("SELECT 'caching_sha2_password', w FROM t"),
                         "SELECT 'caching_sha2_password', w FROM t")

    def test_quoted_password_literal_is_not_a_phantom_secret(self):
        # O1: a plain literal such as 'password=' starts no secret; the
        # quote-preceded keyword alternative only applies to server echoes
        # (near '...'), so these statements keep their exact text.
        for sql in (
                "DELETE FROM app_settings WHERE k = 'password=' AND tenant_id = 7",
                "SELECT 'password=' AS k; UPDATE accounts SET locked = 1 WHERE name = 'bob'; SELECT 2",
                "UPDATE c SET v = REPLACE(v, 'password=', 'pwd=') WHERE id = 7",
                "SELECT CONCAT('password=', x) FROM t WHERE k = 'a'",
                "INSERT INTO kv (k, v) VALUES ('db_password =', 'hunter2')",
                'SELECT "password=" AS k, "v" AS v'):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.redact(sql), sql)

    def test_in_literal_comment_keeps_everything_but_the_credential(self):
        # O2: an in-literal comment marker no longer blanks up to the closing
        # quote, and a view match whose quoted value holds a top-level comment
        # of that view is dropped, so every character except the credential
        # literal survives.
        cases = (
            ("INSERT INTO tickets (title, owner) VALUES ('Reset password #4521', 'bob')",
             "INSERT INTO tickets (title, owner) VALUES ('Reset password #4521', 'bob')"),
            ("INSERT INTO notes VALUES ('it\\'s done');\n"
             "ALTER USER app IDENTIFIED BY 'S3cr#t!';\n"
             "SELECT 'keep me', 'and me';",
             "INSERT INTO notes VALUES ('it\\'s done');\n"
             "ALTER USER app IDENTIFIED BY '[redacted]';\n"
             "SELECT 'keep me', 'and me';"),
            ("ALTER USER 'o\\'brien'@'%' IDENTIFIED BY 'S3cr#t!' PASSWORD EXPIRE NEVER ACCOUNT UNLOCK;\n"
             "SELECT 'keep';",
             "ALTER USER 'o\\'brien'@'%' IDENTIFIED BY '[redacted]' PASSWORD EXPIRE NEVER ACCOUNT UNLOCK;\n"
             "SELECT 'keep';"),
        )
        for sql, expected in cases:
            with self.subTest(sql=sql):
                self.assertEqual(dbops.redact(sql), expected)

    def test_comment_gap_abuse_stays_linear(self):
        shapes = {
            # An unterminated block comment must not cause quadratic work.
            # Nothing after it can be a credential value.
            'unterminated_block': "ALTER USER u IDENTIFIED BY /*" + "x" * (2 * 1024 * 1024),
            # Long runs of comments before the literal: the comment-blanked
            # view has no gap limit, so the literal stays hidden and the scan
            # stays linear.
            'line_comment_run': "ALTER USER u IDENTIFIED BY" + " -- rotate\n" * 100000 + "'%s'" % self.M,
            'block_comment_run': "ALTER USER u IDENTIFIED BY" + "/* x */ " * 100000 + "'%s'" % self.M,
        }
        for shape, value in shapes.items():
            with self.subTest(shape=shape):
                began = time.monotonic()
                out = dbops.redact(value)
                elapsed = time.monotonic() - began
                print('COMMENT_GAP_TIMING %s %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(3.0))
                self.assertNotIn(self.M, out)

    def test_comment_gap_is_bounded_under_repeated_keywords(self):
        # Every keyword occurrence pays a constant scan, so runs of credential
        # keywords before unterminated or repeated comments stay linear.
        shapes = {
            'alter_unterminated_block': "ALTER USER u IDENTIFIED BY /* " * 16000,
            'master_password_unterminated': "MASTER_PASSWORD= /* a " * 16000,
            'quoted_password_unterminated': "'X_PASSWORD /*" * 16000,
            'commented_keywords': "/* IDENTIFIED BY */ " * 16000,
            'set_password_dash_one_line': "SET PASSWORD = -- " * 16000,
            'many_empty_comments': "IDENTIFIED BY " + "/**/ " * 100000 + "'%s'" % self.M,
        }
        for shape, value in shapes.items():
            with self.subTest(shape=shape):
                began = time.monotonic()
                out = dbops.redact(value)
                elapsed = time.monotonic() - began
                print('COMMENT_GAP_TIMING %s %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(2.0))
        self.assertNotIn(self.M, out)

    def test_adjacent_comment_keyword_shapes_stay_linear(self):
        # Adjacent ~1,000-character comments each holding a keyword (the
        # security re-check's adj_* shapes): the comment-blanked view keeps
        # redact linear where per-keyword comment rescans took over 30 s.
        def rep(unit, size):
            return unit * max(1, size // len(unit))

        def unit_block(inner, size, tail=""):
            body = inner * max(1, 1000 // len(inner))
            return rep("/*" + body + "*/", size) + tail

        def unit_block_ws(inner, size, tail=""):
            body = inner * max(1, 1000 // len(inner))
            return rep("/*" + body + "*/ ", size) + tail

        def unit_dash(inner, size, tail=""):
            body = inner * max(1, 1000 // len(inner))
            return rep("-- " + body + "\n", size) + tail

        def unit_hash(inner, size, tail=""):
            body = inner * max(1, 1000 // len(inner))
            return rep("#" + body + "\n", size) + tail

        shapes = {
            "adj_block_identified": lambda n: unit_block("IDENTIFIED/*", n),
            "adj_block_identified_ws": lambda n: unit_block_ws("IDENTIFIED /*", n),
            "adj_block_identified_by": lambda n: unit_block("IDENTIFIED BY/*", n),
            "adj_block_identified_with": lambda n: unit_block("IDENTIFIED WITH p BY PASSWORD/*", n),
            "adj_block_password": lambda n: unit_block("PASSWORD/*", n),
            "adj_block_password_eq": lambda n: unit_block("PASSWORD=/*", n),
            "adj_block_qpassword": lambda n: unit_block("'PASSWORD/*", n),
            "adj_block_password_paren": lambda n: unit_block("PASSWORD/*", n, tail="("),
            "adj_block_set": lambda n: unit_block("SET/*", n, tail=" password="),
            "adj_block_set_password": lambda n: unit_block("SET PASSWORD/*", n, tail="="),
            "adj_block_set_password_eq": lambda n: unit_block("SET PASSWORD=/*", n),
            "adj_block_replace": lambda n: unit_block(" REPLACE/*", n, tail=" random [redacted]"),
            "adj_block_random_replace": lambda n: unit_block("RANDOM/*", n, tail=" replace"),
            "adj_block_via_using": lambda n: unit_block("VIA x USING/*", n),
            "adj_block_with": lambda n: unit_block("WITH/*", n, tail=" using"),
            "adj_block_using_password": lambda n: unit_block("VIA x USING PASSWORD/*", n, tail="("),
            "adj_dash_identified": lambda n: unit_dash("IDENTIFIED -- ", n),
            "adj_dash_password": lambda n: unit_dash("PASSWORD -- ", n),
            "adj_dash_password_eq": lambda n: unit_dash("PASSWORD= -- ", n),
            "adj_dash_set_password": lambda n: unit_dash("SET PASSWORD= -- ", n),
            "adj_hash_identified": lambda n: unit_hash("IDENTIFIED#", n),
            "adj_hash_password": lambda n: unit_hash("PASSWORD#", n),
            "adj_hash_password_eq": lambda n: unit_hash("PASSWORD=#", n),
            "adj_hash_set_password": lambda n: unit_hash("SET PASSWORD=#", n),
            "adj_block_password_bs": lambda n: unit_block("PASSWORD/*", n, tail="\\"),
            "adj_block_identified_bs": lambda n: unit_block("IDENTIFIED/*", n, tail="\\"),
            "adj_block_set_password_eq_bs": lambda n: unit_block("SET PASSWORD=/*", n, tail="\\"),
            "adj_hash_password_eq_bs": lambda n: unit_hash("PASSWORD=#", n, tail="\\"),
        }
        size = 250 * 1024
        for shape, build in shapes.items():
            with self.subTest(shape=shape):
                began = time.monotonic()
                dbops.redact(build(size))
                elapsed = time.monotonic() - began
                print('COMMENT_GAP_TIMING %s %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(2.0))

    def test_comment_of_any_length_separates_credential_tokens(self):
        # The comment-blanked view has no comment length limit.
        for size in (1000, 1100, 100000):
            with self.subTest(size=size):
                text = "ALTER USER u IDENTIFIED BY /*" + "x" * size + "*/ '%s'" % self.M
                out = dbops.redact(text)
                self.assertNotIn(self.M, out)
                self.assertIn('[redacted]', out)


class TestRedaction(unittest.TestCase):
    def test_r352_url_database_dialect_components_hide_numeric_slash_passwords(self):
        for scheme in ('mysql+pymysql', 'mysql+mysqlconnector',
                       'mariadb+mariadbconnector', 'postgresql+psycopg2',
                       'postgres+asyncpg', 'mysqlx+srv',
                       'pool+mysql', 'pool+mysql+pymysql',
                       'jdbc:mysql+pymysql', 'MySQL+PyMySQL'):
            for quoted in (True, False):
                with self.subTest(scheme=scheme, quoted=quoted):
                    raw = scheme + '://app:12/ab@db1/shop'
                    expected = scheme + '://app:[redacted]@db1/shop'
                    self.assertEqual(dbops.redact(raw, quoted=quoted), expected)
        for raw in ('https://h:443/path?mail=a@b',
                    'https+transport://h:443/path?mail=a@b',
                    'git+https://h:443/path?mail=a@b',
                    'mysql+pymysql://app@db1/shop',
                    'mysql+pymysql://db1:3306/shop'):
            with self.subTest(unchanged=raw):
                self.assertEqual(dbops.redact(raw), raw)

    def test_r352_url_username_brackets_do_not_hide_slash_passwords(self):
        cases = (
            ('mysql://app[ro:pa/ss@db1/x', 'mysql://app[ro:[redacted]@db1/x'),
            ('mysql://a[b:12/xy@h/db', 'mysql://a[b:[redacted]@h/db'),
            ('mysql+pymysql://a[b:12/xy@h/db', 'mysql+pymysql://a[b:[redacted]@h/db'),
            ('mysql://app[ro]:pa/ss@db1/x', 'mysql://app[ro]:[redacted]@db1/x'),
            ('mysql://[app]:pa/ss@db1/x', 'mysql://[app]:[redacted]@db1/x'),
            ('mysql://[app:pa/ss@db1/x', 'mysql://[app:[redacted]@db1/x'),
            ('mysql://[a:12/xy@h/db', 'mysql://[a:[redacted]@h/db'),
            ('mysql://[a:pa]/ss@db1/x', 'mysql://[a:[redacted]@db1/x'),
            ('mysql://u:p@[::1]:3306/db', 'mysql://u:[redacted]@[::1]:3306/db'),
            ('mysql://u:12/ab@[::1]:3306/db', 'mysql://u:[redacted]@[::1]:3306/db'),
            ('mysql://[::1]:3306/db', 'mysql://[::1]:3306/db'),
            ('mysql://[::1]:3306/db?mail=a@b', 'mysql://[::1]:3306/db?mail=a@b'),
            ('mysql://[fe80::1%25eth0]:3306/db?mail=a@b', 'mysql://[fe80::1%25eth0]:3306/db?mail=a@b'),
            ('mysql://user@[::1]:3306/db', 'mysql://user@[::1]:3306/db'),
            ('mysql://user@[::1]:3306/db?mail=a@b', 'mysql://user@[::1]:3306/db?mail=a@b'),
            ('https://[2001:db8::1]/users/alice@example.com',
             'https://[2001:db8::1]/users/alice@example.com'),
        )
        for raw, expected in cases:
            for quoted in (True, False):
                with self.subTest(raw=raw, quoted=quoted):
                    self.assertEqual(dbops.redact(raw, quoted=quoted), expected)

    def test_r352_secret_literals_cover_both_backslash_readings(self):
        for names in (('wsrep_sst_auth', 's3_secret_key'),
                      ('s3_secret_key', 'wsrep_sst_auth'),
                      ('wsrep_sst_auth', 'wsrep_provider_options')):
            for quote in ("'", '"'):
                with self.subTest(names=names, quote=quote):
                    raw = ('SET GLOBAL ' + names[0] + ' = ' + quote + 'mode-first\\' + quote +
                           ', @@global.' + names[1] + ' = ' + quote + 'mode-second' + quote)
                    clean = dbops.redact(raw)
                    self.assertNotIn('mode-first', clean)
                    self.assertNotIn('mode-second', clean)
                    self.assertIn('[redacted]', clean)
        # With escaping the middle quote closes the string. With literal
        # backslashes the adjacent quotes form an escaped quote instead.
        for lead in ('SET GLOBAL ', 'echo '):
            for quote in ("'", '"'):
                with self.subTest(lead=lead, later_no_backslash_end=quote):
                    raw = (lead + 'wsrep_sst_auth = ' + quote + 'mode-head\\' +
                           quote * 2 + 'mode-tail' + quote + '; SELECT 37')
                    clean = dbops.redact(raw)
                    self.assertNotIn('mode-head', clean)
                    self.assertNotIn('mode-tail', clean)
                    self.assertIn('[redacted]', clean)
        ordinary = "SELECT 'it\\'s', 'ordinary'; SET SESSION max_execution_time = 1000"
        self.assertEqual(dbops.redact(ordinary), ordinary)

    def test_r352_localized_wrong_value_errors_use_error_number(self):
        # MySQL messages_to_clients.txt and MariaDB errmsg-utf8.txt use
        # ASCII apostrophes for German, Italian, Japanese and Chinese
        # ER_WRONG_VALUE_FOR_VAR; Chinese has no space before either quote.
        messages = (
            "Variable 'wsrep_sst_auth' kann nicht auf 'locale-private' gesetzt werden",
            "Alla variabile 'wsrep_sst_auth' non puo' essere assegato il valore 'locale-private'",
            "変数 'wsrep_sst_auth' に値 'locale-private' を設定できません。",
            "变量'wsrep_sst_auth'无法设置为'locale-private'的值",
        )
        prefixes = ('ERROR 1231 (42000): ', 'ERROR 1231 (42000) at line 7: ',
                    'ERROR 1231: ', 'mysql client exited 1: ERROR 1231 (42000): ',
                    'mysqlsh exited 1: ERROR 1231 (42000): ',
                    'Could not change parameter: ERROR 1231 (42000): ')
        for message in messages:
            for prefix in prefixes:
                with self.subTest(message=message, prefix=prefix):
                    raw = prefix + message
                    self.assertEqual(dbops.redact(raw), raw.replace('locale-private', '[redacted]'))
        # Chinese 1231 with a colon/secret value (MariaDB errmsg-utf8.txt) and
        # an embedded apostrophe (odd quote count fails closed).
        chinese = "ERROR 1231 (42000): 变量'wsrep_sst_auth'无法设置为'sst:S3cr3t'的值"
        self.assertEqual(dbops.redact(chinese),
                         "ERROR 1231 (42000): 变量'wsrep_sst_auth'无法设置为'[redacted]'的值")
        chinese_apos = "ERROR 1231 (42000): 变量'wsrep_sst_auth'无法设置为'it's S3cr3t'的值"
        clean_apos = dbops.redact(chinese_apos)
        self.assertNotIn('S3cr3t', clean_apos)
        self.assertIn('[redacted]', clean_apos)
        unrelated = 'ERROR 9999 (42000): ' + messages[0]
        self.assertEqual(dbops.redact(unrelated), unrelated)

    def test_r352_error_1231_keeps_ordinary_variables_readable(self):
        # In every translation in both engine trees the quoted variable name
        # comes first. Ordinary recognizable variable names stay readable;
        # secret or unrecognizable names still fail closed.
        ordinary = (
            "ERROR 1231 (42000) at line 1: Variable 'sql_mode' can't be set to the value of 'BOGUS'",
            "ERROR 1231 (42000): Variable 'max_connections' can't be set to the value of '-1'",
            "ERROR 1231 (42000): Variable 'time_zone' kann nicht auf 'Mars/Phobos' gesetzt werden",
            "ERROR 1231 (42000): Alla variabile 'sql_mode' non puo' essere assegato il valore 'BOGUS'",
            "ERROR 1231 (42000): 变量'sql_mode'无法设置为'BOGUS'的值",
            "ERROR 1231 (42000): Variable 'validate_password.policy' can't be set to the value of 'NOPE'",
        )
        for message in ordinary:
            with self.subTest(ordinary=message):
                self.assertEqual(dbops.redact(message), message)
        # Mixed ordinary and secret 1231 lines preserve only the ordinary one.
        mixed = (
            "ERROR 1231 (42000) at line 1: Variable 'sql_mode' can't be set to the value of 'BOGUS'\n"
            "ERROR 1231 (42000): Variable 'wsrep_sst_auth' kann nicht auf 'S3cr3t' gesetzt werden"
        )
        self.assertEqual(dbops.redact(mixed), mixed.replace('S3cr3t', '[redacted]'))
        # A secret variable or unrecognizable/preceded-by-quote name stays hidden.
        for hidden, secret in (
                ("ERROR 1231 (42000) at line 1: Variable 'wsrep_sst_auth' can't be set to the value of 'S3cr3t'", 'S3cr3t'),
                ("ERROR 1231 (42000): Variable 'telemetry.otel_exporter_otlp_logs_headers' kann nicht auf 'k=S3cr3t' gesetzt werden", 'S3cr3t'),
                ("ERROR 1231 (42000): can't'sql_mode' 'S3cr3t'", 'S3cr3t'),
                ("ERROR 1231 (42000): 'unclosed 'sql_mode' 'S3cr3t'", 'S3cr3t'),
                ("ERROR 1231 (42000): unknown 'bad-name' 'S3cr3t'", 'S3cr3t')):
            with self.subTest(hidden=hidden):
                clean = dbops.redact(hidden)
                self.assertNotIn(secret, clean)
                self.assertIn('[redacted]', clean)

    def test_r352_localized_errors_hide_unknown_names_and_every_value(self):
        for message in (
                "ERROR 1231 (42000): 未知 'opaque-name' と 'locale-first' と \"locale-second\"",
                "ERROR 1231 (42000): 'wsrep_sst_auth': 'locale-first' oder \"locale-second\"",
                "ERROR 1231 (42000): Variable 'wsrep_sst_auth' kann nicht auf 'locale-first'locale-second' gesetzt werden",
                "ERROR 1231 (42000): 変数 'wsrep_sst_auth' に値 'locale-first\nlocale-second' を設定できません。"):
            with self.subTest(message=message):
                clean = dbops.redact(message)
                for secret in ('opaque-name', 'locale-first', 'locale-second'):
                    self.assertNotIn(secret, clean)
                self.assertIn('[redacted]', clean)
        raw = ("ERROR 1231 (42000): Variable 'wsrep_sst_auth' kann nicht auf 'locale-private' gesetzt werden\n"
               "ERROR 9999 (42000): 'ordinary-value'")
        clean = dbops.redact(raw)
        self.assertNotIn('locale-private', clean)
        self.assertTrue(clean.endswith("ERROR 9999 (42000): 'ordinary-value'"))

    def test_r352_all_dynamic_credential_clauses_hide_escaped_values(self):
        suffix = '; SELECT 37'
        for label, prefix, tail in R352_CREDENTIAL_CLAUSES:
            for quote in ("'", '"'):
                for escaped in (quote * 2, '\\' + quote):
                    with self.subTest(clause=label, quote=quote, escape=escaped):
                        raw = ('PREPARE s FROM ' + quote + prefix + escaped +
                               'dynamic-private' + escaped + tail +
                               '; SELECT ' + escaped + 'dynamic-tail' + escaped + quote + suffix)
                        clean = dbops.redact(raw)
                        self.assertNotIn('dynamic-private', clean)
                        self.assertNotIn('dynamic-tail', clean)
                        self.assertIn('[redacted]', clean)
                        self.assertTrue(clean.endswith(suffix), clean)

    def test_r352_dynamic_replace_hides_both_credentials(self):
        for quote in ("'", '"'):
            for escaped in (quote * 2, '\\' + quote):
                with self.subTest(quote=quote, escape=escaped):
                    raw = ('PREPARE s FROM ' + quote + 'ALTER USER u IDENTIFIED BY ' +
                           escaped + 'new-private' + escaped + ' REPLACE ' +
                           escaped + 'old-private' + escaped + quote + '; SELECT 37')
                    clean = dbops.redact(raw)
                    self.assertNotIn('new-private', clean)
                    self.assertNotIn('old-private', clean)
                    self.assertTrue(clean.endswith('; SELECT 37'), clean)

    def test_r352_set_password_replace_stays_redacted_across_quote_readings(self):
        # F1: merging backslash and NO_BACKSLASH_ESCAPES spans must not hide
        # the REPLACE keyword from the current-password redaction pass.
        cases = (
            ("SET PASSWORD FOR 'o\\'brien'@'%' = 'bmV3cGFzc3c=' REPLACE 'S3cr3t'",
             ('bmV3cGFzc3c=', 'S3cr3t')),
            ("SET PASSWORD /* don't */ FOR app = 'x=' REPLACE 'S3cr3t'",
             ('x=', 'S3cr3t')),
            ("SET PASSWORD FOR 'it\\'s'@'h' = 'NEW' REPLACE 'CUR=''S3cr3t'",
             ('NEW', 'CUR', 'S3cr3t')),
            ("don't forget: SET PASSWORD = '' REPLACE 'S3cr3t'",
             ('S3cr3t',)),
        )
        for raw, secrets in cases:
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertIn('[redacted]', clean)
                for secret in secrets:
                    self.assertNotIn(secret, clean)
        self.assertEqual(
            dbops.redact("SET PASSWORD FOR 'it\\'s'@'h' = 'NEW' REPLACE 'CUR=''S3cr3t'"),
            "SET PASSWORD FOR 'it\\'s'@'h' = '[redacted]' REPLACE '[redacted]'")
        # Dynamic SQL REPLACE values must pass through the same enclosing-string
        # rule so doubled or backslash-escaped inner quotes cannot leak tails.
        dynamic_cases = (
            "PREPARE s FROM 'SET PASSWORD = \"new-pw\" REPLACE ''S3cr3t'''; SELECT 37",
            "PREPARE s FROM 'SET PASSWORD = \"new-pw\" REPLACE \\'S3cr3t\\''; SELECT 37",
            'PREPARE s FROM "SET PASSWORD = \'new-pw\' REPLACE ""S3cr3t"""; SELECT 37',
            'PREPARE s FROM "SET PASSWORD = \'new-pw\' REPLACE \\"S3cr3t\\""; SELECT 37',
            "PREPARE s FROM 'ALTER USER u IDENTIFIED BY \"new-pw\" REPLACE ''S3cr3t'''; SELECT 37",
        )
        for raw in dynamic_cases:
            with self.subTest(dynamic=raw):
                clean = dbops.redact(raw)
                self.assertNotIn('new-pw', clean)
                self.assertNotIn('S3cr3t', clean)
                self.assertIn('[redacted]', clean)
                self.assertTrue(clean.endswith('; SELECT 37'), clean)
        # Ordinary SQL REPLACE(...) function calls stay intact.
        ordinary = "SET PASSWORD FOR 'o\\'brien'@'%' = 'new-pw'; SELECT REPLACE(col, 'old', 'new')"
        clean = dbops.redact(ordinary)
        self.assertNotIn('new-pw', clean)
        self.assertTrue(clean.endswith("; SELECT REPLACE(col, 'old', 'new')"), clean)

    def test_r352_comment_and_backtick_apostrophes_preserve_later_secret_assignments(self):
        # F2: an apostrophe in a comment or backtick identifier must not open a
        # false enclosing string that skips a following secret assignment.
        body = ('SET STATEMENT wsrep_sst_auth = "sst:first" FOR SELECT 1;\n'
                "SET STATEMENT s3_secret_key = 'S3cr3t' FOR SELECT 1")
        expected_body = ('SET STATEMENT wsrep_sst_auth = "[redacted]" FOR SELECT 1;\n'
                         "SET STATEMENT s3_secret_key = '[redacted]' FOR SELECT 1")
        for prefix in ("-- it's the SST setup\n",
                       "# it's the SST setup\n",
                       "/* it's the SST setup */\n",
                       "SELECT `it's` FROM t;\n"):
            with self.subTest(prefix=prefix):
                self.assertEqual(dbops.redact(prefix + body), prefix + expected_body)
        # Even when an apostrophe appears in plain prose outside any comment or
        # backtick, resuming at match.end() after an extension still hides the
        # second secret assignment.
        prose = ("don't run: SET STATEMENT wsrep_sst_auth = \"sst:first\" FOR SELECT 1; "
                 "SET STATEMENT s3_secret_key = 'S3cr3t' FOR SELECT 1")
        clean_prose = dbops.redact(prose)
        self.assertNotIn('sst:first', clean_prose)
        self.assertNotIn('S3cr3t', clean_prose)
        # Comment and backtick apostrophes also must not break quote parity for
        # a subsequent PREPARE dynamic SQL literal.
        for prefix in ("-- don't forget\n",
                       "# it's\n",
                       "/* isn't */ ",
                       "SELECT `it's` FROM t; "):
            with self.subTest(prepare_prefix=prefix):
                raw = prefix + "PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t'''; SELECT 37"
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean)
                self.assertTrue(clean.endswith('; SELECT 37'), clean)

    def test_r352_context_scanner_keeps_dynamic_sql_in_comments_fail_closed(self):
        cases = (
            ("-- PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t'''\nSELECT 37", '\nSELECT 37'),
            ("/* PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t''' */ SELECT 37", ' */ SELECT 37'),
            ("/*!50000 PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t''' */ SELECT 37", ' */ SELECT 37'),
            ("/*M!100500 PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t''' */ SELECT 37", ' */ SELECT 37'),
            ("Run `PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''S3cr3t'''`; SELECT 37", '`; SELECT 37'),
            ("SELECT 1 -- note;SET @q = 'CREATE USER u IDENTIFIED\n  BY ''S3cr3t'''; PREPARE s FROM @q",
             '; PREPARE s FROM @q'),
            ("SELECT 2 # note;PREPARE s FROM 'SET GLOBAL wsrep_sst_auth =\n  ''S3cr3t'''; EXECUTE s",
             '; EXECUTE s'),
        )
        for raw, suffix in cases:
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean)
                self.assertIn('[redacted]', clean)
                self.assertTrue(clean.endswith(suffix), clean)

    def test_r352_credential_clauses_hide_encoded_literal_forms(self):
        literals = (("X'616263'", '616263'), ("x'616263'", '616263'),
                    ('0x707731', '707731'), ('0X707731', '707731'),
                    ("B'01110111'", '01110111'), ("b'01110111'", '01110111'),
                    ('0b01110111', '01110111'), ('0B01110111', '01110111'),
                    ("N'encoded-private'", 'encoded-private'),
                    ("n'encoded-private'", 'encoded-private'),
                    ("_utf8mb4'encoded-private'", 'encoded-private'),
                    ("_utf8mb4'encoded-private' COLLATE utf8mb4_bin", 'encoded-private'))
        for label, prefix, tail in R352_CREDENTIAL_CLAUSES:
            for literal, secret in literals:
                with self.subTest(clause=label, literal=literal):
                    raw = prefix + literal + tail + '; SELECT 37'
                    clean = dbops.redact(raw)
                    self.assertNotIn(secret, clean)
                    self.assertIn('[redacted]', clean)
                    self.assertTrue(clean.endswith(tail + '; SELECT 37'), clean)
        ordinary = "SELECT X'616263', 0x707731, B'01110111', 0b01110111, N'public', _utf8mb4'public'"
        self.assertEqual(dbops.redact(ordinary), ordinary)

    def test_r352_encoded_dynamic_credentials_keep_enclosing_boundary(self):
        for label, prefix, tail in R352_CREDENTIAL_CLAUSES:
            for literal, secret in (("X'616263'", '616263'), ('0x707731', '707731'),
                                    ("b'01110111'", '01110111'), ('0b01110111', '01110111'),
                                    ("N'encoded-private'", 'encoded-private'),
                                    ("_utf8mb4'encoded-private' COLLATE utf8mb4_bin", 'encoded-private')):
                for quote in ("'", '"'):
                    for escaped in (quote * 2, '\\' + quote):
                        with self.subTest(clause=label, literal=literal, quote=quote, escape=escaped):
                            inner = (prefix + literal + tail).replace(quote, escaped)
                            raw = 'PREPARE s FROM ' + quote + inner + quote + '; SELECT 37'
                            clean = dbops.redact(raw)
                            self.assertNotIn(secret, clean)
                            self.assertIn('[redacted]', clean)
                            self.assertTrue(clean.endswith('; SELECT 37'), clean)

    def test_r352_every_credential_clause_unions_quote_mode_readings(self):
        # Replacing a short reading before collecting the longer one loses
        # the original quote context and can expose the remainder of a value.
        for label, prefix, tail in R352_CREDENTIAL_CLAUSES:
            for quote in ("'", '"'):
                with self.subTest(clause=label, quote=quote):
                    value = quote + 'mode-head\\' + quote * 2 + 'mode-tail' + quote
                    clean = dbops.redact(prefix + value + tail + '; SELECT 37')
                    self.assertNotIn('mode-head', clean)
                    self.assertNotIn('mode-tail', clean)
                    self.assertIn('[redacted]', clean)

    def test_r352_introduced_set_password_values_preserve_accounts(self):
        long_account = "'" + 'account' * 80 + "=b'@'%'"
        prefixes = (
            "SET PASSWORD FOR 'a=b'@'%' = ",
            'SET PASSWORD FOR ' + long_account + ' = ',
            "SET PASSWORD FOR 'a=b'@'%' /* account policy */ = ",
            'SET PASSWORD /* account policy */ FOR ' + long_account + ' /* assignment */ = ',
        )
        for prefix in prefixes:
            for literal, secret in (("X'616263'", '616263'), ('0x707731', '707731'),
                                    ("B'01110111'", '01110111'), ('0b01110111', '01110111'),
                                    ("N'introduced-private'", 'introduced-private'),
                                    ("_utf8mb4'introduced-private' COLLATE utf8mb4_bin",
                                     'introduced-private')):
                with self.subTest(prefix=prefix, literal=literal):
                    clean = dbops.redact(prefix + literal + '; SELECT 37')
                    self.assertNotIn(secret, clean)
                    self.assertIn('[redacted]', clean)
                    self.assertTrue(clean.startswith(prefix), clean)
                    self.assertTrue(clean.endswith('; SELECT 37'), clean)

    def test_r352_secret_assignments_after_ambiguous_ordinary_strings(self):
        for quote in ("'", '"'):
            for close in (quote, quote * 2):
                for name in ('wsrep_sst_auth', 's3_secret_key'):
                    with self.subTest(quote=quote, close=close, name=name):
                        # One close exposes SET only with literal backslashes;
                        # two closes expose it only with backslash escapes.
                        prefix = 'SELECT ' + quote + 'ordinary\\' + close + '; '
                        raw = prefix + 'SET GLOBAL ' + name + ' = reading_private; SELECT 37'
                        clean = dbops.redact(raw)
                        self.assertNotIn('reading_private', clean)
                        self.assertIn('[redacted]', clean)

    def test_r352_localized_errors_hide_unfinished_values_across_error_lines(self):
        for translated in (
                "Variable 'wsrep_sst_auth' kann nicht auf 'locale-unfinished",
                "変数 'wsrep_sst_auth' に値 'locale-unfinished",
                "不明 'unknown-private' と 'locale-unfinished"):
            with self.subTest(translated=translated):
                raw = 'ERROR 1231 (42000): ' + translated
                clean = dbops.redact(raw)
                self.assertNotIn('locale-unfinished', clean)
                self.assertNotIn('unknown-private', clean)
                self.assertIn('[redacted]', clean)
        raw = ("ERROR 1231 (42000): Variable 'wsrep_sst_auth' kann nicht auf 'locale-first\n"
               "ERROR 9999 (42000): 'ordinary-value'\n"
               "mysql client exited 1: ERROR 1231 (42000): 変数 's3_secret_key' に値 'locale-last'")
        clean = dbops.redact(raw)
        self.assertNotIn('locale-first', clean)
        self.assertNotIn('locale-last', clean)
        self.assertIn("ERROR 9999 (42000): 'ordinary-value'", clean)
        self.assertIn('s3_secret_key', clean)

    def test_set_password_diagnostic_and_random_replace_regressions(self):
        for label, raw, secrets in SET_PASSWORD_REDACTION_CASES:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertIn('[redacted]', clean)
                for secret in secrets:
                    self.assertNotIn(secret, clean)

    def test_added_set_password_scans_leave_empty_literals_alone(self):
        for scan in (dbops._set_password_separator_spans, dbops._set_password_keyword_spans):
            for raw in ("SET PASSWORD = ''", 'SET PASSWORD = ""',
                        "SET PASSWORD = '", 'SET PASSWORD = "',
                        "PREPARE s FROM 'SET PASSWORD FOR ''app''@''%'' = ''private-value'''"):
                with self.subTest(scan=scan.__name__, raw=raw):
                    self.assertEqual(list(scan(raw)), [])

    def test_added_set_password_scans_keep_unfinished_one_character_secrets(self):
        for scan in (dbops._set_password_separator_spans, dbops._set_password_keyword_spans):
            for quote in ("'", '"'):
                with self.subTest(scan=scan.__name__, quote=quote):
                    prefix = 'SET PASSWORD FOR u = '
                    raw = prefix + quote + 'Z'
                    self.assertEqual(list(scan(raw)), [(len(prefix), len(raw))])

    def test_set_password_union_drops_the_whole_overlapping_literal(self):
        # The lexical pass starts at the single quote; the raw-separator pass
        # starts inside it and extends past its end to the final double quote.
        raw = "SET PASSWORD FOR 'a=b'@'%' = 'first SET PASSWORD = \"overlap' tail-secret\""
        self.assertEqual(dbops._redact_set_password_all(raw),
                         "SET PASSWORD FOR 'a=b'@'%' = '[redacted]'")
        self.assertEqual(dbops.redact(raw), "SET PASSWORD FOR 'a=b'@'%' = '[redacted]'")

    def test_megabyte_added_set_password_scans_finish_within_two_seconds(self):
        shapes = {
            'repeated_keywords': ('', 'SET PASSWORD ', ''),
            'long_account': ("SET PASSWORD FOR '", 'u', "'@'%' = 'private-value'"),
            'unfinished_quote': ("SET PASSWORD FOR '", 'SET PASSWORD ', ''),
            'unfinished_comment': ('SET PASSWORD /*', 'SET PASSWORD ', ''),
            'dense_assignments': ('', "SET PASSWORD FOR 'u'@'%' = 'private-value';", ''),
            'dense_overlaps': ('',
                "SET PASSWORD FOR 'a=b'@'%' = 'first SET PASSWORD = \"overlap' tail-secret\";", ''),
        }
        for helper in ('_set_password_separator_spans', '_set_password_keyword_spans',
                       '_redact_set_password_all'):
            for shape, (prefix, repeated, tail) in shapes.items():
                with self.subTest(helper=helper, shape=shape):
                    code = (
                        "import time\nfrom myflames import dbops\n"
                        "n = 1024 * 1024\n"
                        "prefix, repeated, tail = " + repr((prefix, repeated, tail)) + "\n"
                        "value = prefix + (repeated * (n // len(repeated) + 1))[:n - len(prefix) - len(tail)] + tail\n"
                        "assert len(value) == n, len(value)\n"
                        "began = time.monotonic()\n"
                        "result = dbops." + helper + "(value)\n"
                        "if not isinstance(result, str):\n"
                        "    result = list(result)\n"
                        "elapsed = time.monotonic() - began\n"
                        "print('%.6f' % elapsed)\n")
                    try:
                        result = subprocess.run([sys.executable, '-c', code],
                            cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                    except subprocess.TimeoutExpired:
                        self.fail('%s exceeded the %s s subprocess deadline for %s' % (helper, _budget(5), shape))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    elapsed = float(result.stdout.strip())
                    print('REDACTION_TIMING %s %s %.6fs' % (shape, helper, elapsed), flush=True)
                    self.assertLess(elapsed, _budget(2))

    def test_megabyte_hostile_shapes_finish_within_deadline(self):
        # Each helper gets its own process: a super-linear regex must fail
        # within a fixed deadline rather than stall the entire test worker.
        shapes = {
            'password_spaces': "'PASSWORD' + ' ' * (n - 9) + 'x'",
            'set_password': "('SET PASSWORD ' * (n // 13 + 1))[:n]",
            'identified_require': "('IDENTIFIED REQUIRE ' * (n // 19 + 1))[:n]",
        }
        for label, quote in (('single', "'"), ('double', '"'), ('backtick', '`')):
            prefix = repr(quote)
            pair = repr('\\' + quote)
            shapes[label + '_quote_pairs'] = prefix + ' + ' + pair + " * ((n - 2) // 2) + 'x'"
            shapes[label + '_lone_backslash'] = prefix + ' + ' + pair + ' * ((n - 2) // 2) + chr(92)'
            shapes[label + '_backslash_newline'] = prefix + ' + ' + pair + " * ((n - 4) // 2) + chr(92) + '\\nx'"
            shapes[label + '_combined'] = ("('IDENTIFIED REQUIRE ' * (n // 57)) + (" + prefix +
                                           ' + ' + pair + ' * n)[:n - 19 * (n // 57)]')
        for shape, expression in shapes.items():
            for helper in ('redact', 'strip_credentials'):
                with self.subTest(shape=shape, helper=helper):
                    code = (
                        "import time\nfrom myflames import dbops\n"
                        "n = 1024 * 1024\n"
                        "value = " + expression + "\n"
                        "assert len(value) == n, len(value)\n"
                        "began = time.monotonic()\n"
                        "clean = dbops." + helper + "(value)\n"
                        "elapsed = time.monotonic() - began\n"
                        "expected = value\n"
                        "if " + repr(helper) + " == 'strip_credentials':\n"
                        "    if " + repr(shape) + " == 'identified_require':\n"
                        "        expected = ' '.join(value.replace('IDENTIFIED ', '').split())\n"
                        "    elif " + repr(shape) + ".endswith('_combined'):\n"
                        "        count = n // 57\n"
                        "        expected = ' '.join(['REQUIRE'] * count + [value[19 * count:]])\n"
                        "assert clean == expected, (len(clean), len(expected))\n"
                        "print('%.6f' % elapsed)\n")
                    try:
                        result = subprocess.run([sys.executable, '-c', code],
                            cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                    except subprocess.TimeoutExpired:
                        print('REDACTION_TIMING %s %s >%ss' % (shape, helper, _budget(5)), flush=True)
                        self.fail('%s exceeded the %s s subprocess deadline for %s' % (helper, _budget(5), shape))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    elapsed = float(result.stdout.strip())
                    print('REDACTION_TIMING %s %s %.6fs' % (shape, helper, elapsed), flush=True)
                    self.assertLess(elapsed, _budget(4))

    def test_r352_set_password_quoted_accounts_finish_within_one_second(self):
        # The leading assignment makes the full SET PASSWORD matcher run.
        # A failing suffix used to retry every way of splitting doubled
        # quotes into adjacent literals, despite the 512-token limit.
        shapes = (
            ('single_doubled', "'a'", ';'),
            ('double_doubled', '"a"', ';'),
            ('backtick_doubled', '`a`', ';'),
            ('backslashes', "'a\\\\b'", ';'),
            ('unterminated', "'a'", "'unfinished\\"),
        )
        for shape, unit, suffix in shapes:
            with self.subTest(shape=shape):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "size = 400 * 1024\n"
                    "prefix = 'x = 1; SET PASSWORD FOR '\n"
                    "unit, suffix = " + repr((unit, suffix)) + "\n"
                    "copies, padding = divmod(size - len(prefix) - len(suffix), len(unit))\n"
                    "value = prefix + unit * copies + ' ' * padding + suffix\n"
                    "assert len(value) == size\n"
                    "began = time.monotonic()\n"
                    "clean = dbops.redact(value)\n"
                    "elapsed = time.monotonic() - began\n"
                    "assert clean == value, (len(clean), len(value))\n"
                    "print(elapsed)\n")
                try:
                    result = subprocess.run([sys.executable, '-c', code],
                        cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, timeout=_budget(3), universal_newlines=True)
                except subprocess.TimeoutExpired:
                    self.fail('SET PASSWORD %s exceeded the %s s deadline for 400 KB' % (shape, _budget(3)))
                self.assertEqual(result.returncode, 0, result.stderr)
                elapsed = float(result.stdout.strip())
                print('R352_SET_PASSWORD_TIMING %s bytes=409600 elapsed=%.6fs' %
                      (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(1))

    def test_r352_atomic_account_tokens_preserve_credential_values(self):
        # Each account is longer than the diagnostic fallback's 512-byte
        # bound. The token walk must still reach introduced/encoded values
        # after doubled quotes, without mistaking an account's '=' for it.
        for quote in ("'", '"', '`'):
            account = quote + ('a=b' + quote * 2) * 200 + 'z' + quote
            prefix = 'SET PASSWORD FOR ' + account + "@'%' = "
            for value in ("_utf8mb4'atomic-private'", "X'61746f6d6963'", '0x61746f6d6963'):
                with self.subTest(quote=quote, value=value):
                    self.assertEqual(dbops.redact(prefix + value + '; SELECT 1'),
                                     prefix + "'[redacted]'; SELECT 1")

    def test_redaction_clause_outputs_remain_stable(self):
        cases = (
            ("SOURCE_PASSWORD = 'x'", "SOURCE_PASSWORD = '[redacted]'"),
            ("MASTER_PASSWORD='x'", "MASTER_PASSWORD='[redacted]'"),
            ("PASSWORD 'x'", "PASSWORD '[redacted]'"),
            ("OPTIONS (PASSWORD   'x')", "OPTIONS (PASSWORD   '[redacted]')"),
            ("password\t=\n 'x'", "password\t=\n '[redacted]'"),
            ('report_password = "x"', 'report_password = "[redacted]"'),
            ("'caching_sha2_password' AS 'h'", "'caching_sha2_password' AS 'h'"),
            ("PASSWORD == 'x'", "PASSWORD == 'x'"),
            ("SET PASSWORD FOR `a`@`%` = 'x'", "SET PASSWORD FOR `a`@`%` = '[redacted]'"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), expected)

    def test_set_password_for_long_quoted_account_stays_redacted(self):
        from myflames import privileges
        # MySQL accepts up to 255 host bytes; identifier quoting doubles
        # backticks, so valid account SQL can exceed 512 characters.
        account = privileges.quote_account('u' * 32, '`' * 255)
        prefix = 'SET PASSWORD FOR ' + account + ' = '
        self.assertEqual(dbops.redact(prefix + "'private-value'"), prefix + "'[redacted]'")

    def test_set_password_after_a_quoted_command_stays_redacted(self):
        raw = "SELECT 'SET PASSWORD'; SET PASSWORD FOR 'u'@'%' = 'SECRET';"
        self.assertEqual(dbops._redact_set_password(raw), raw.replace("'SECRET'", "'[redacted]'"))
        self.assertNotIn('SECRET', dbops.redact(raw))
        # Delimiters inside the account prevent the bounded fallback from
        # hiding a scanner regression. Every prefix must keep its quote context.
        for before in ("SELECT 'SET PASSWORD'; ", 'SELECT "SET PASSWORD"; ',
                       "SELECT 'SET PASSWORD \\'text'; ",
                       'SELECT "SET PASSWORD \\"text"; ',
                       "SELECT 'SET PASSWORD ''text'; ",
                       'SELECT "SET PASSWORD ""text"; ',
                       'SELECT `SET PASSWORD ``text`; ',
                       '/* SET PASSWORD */ ', '-- SET PASSWORD\n', '# SET PASSWORD\n'):
            with self.subTest(before=before):
                raw = before + "SET PASSWORD FOR 'u=;name'@'%' = 'SECRET';"
                self.assertEqual(dbops._redact_set_password(raw), raw.replace("'SECRET'", "'[redacted]'"))
                self.assertNotIn('SECRET', dbops.redact(raw))

    def test_set_password_redacts_multiple_commands(self):
        raw = ("SET PASSWORD FOR 'a=b'@'%' = 'first-private'; "
               'SET PASSWORD /* x=1; */ FOR `a;b`@`%` = "second-private";')
        self.assertEqual(dbops.redact(raw),
                         raw.replace('first-private', '[redacted]').replace('second-private', '[redacted]'))

    def test_set_password_assignment_in_literal_cannot_hide_real_command(self):
        before = 'SELECT "SET PASSWORD = \'x\'"; '
        # The lexical pass leaves the example literal alone; the public
        # redactor may also redact it as a conservative diagnostic fallback.
        self.assertEqual(dbops._redact_set_password(before), before)
        raw = before + "SET PASSWORD FOR 'u=;name'@'%' = 'SECRET';"
        clean = dbops.redact(raw)
        self.assertNotIn('SECRET', clean)
        self.assertIn("SET PASSWORD FOR 'u=;name'@'%' = '[redacted]';", clean)

    def test_set_password_in_quoted_diagnostic_stays_redacted(self):
        for quote in ("'", '"'):
            with self.subTest(quote=quote):
                raw = ("ERROR 1064 (42000): syntax error near " + quote +
                       "SET PASSWORD FOR `u`@`%` = 'private-value';" + quote + " at line 1")
                self.assertEqual(dbops.redact(raw), raw.replace('private-value', '[redacted]'))

    def test_megabyte_quoted_set_password_runs_finish(self):
        for shape in ('quoted_commands', 'unfinished_single', 'unfinished_double'):
            with self.subTest(shape=shape):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "n = 1024 * 1024\n"
                    "shape = " + repr(shape) + "\n"
                    "if shape == 'quoted_commands':\n"
                    "    tail = \" SET PASSWORD FOR 'u=;name'@'%' = 'private-value';\"\n"
                    "    repeated = \"'SET PASSWORD';\"\n"
                    "    value = (repeated * ((n - len(tail)) // len(repeated))).ljust(n - len(tail)) + tail\n"
                    "else:\n"
                    "    quote = chr(39) if shape == 'unfinished_single' else chr(34)\n"
                    "    value = quote + ('SET PASSWORD ' * (n // 13 + 1))[:n - 2] + chr(92)\n"
                    "assert len(value) == n, len(value)\n"
                    "began = time.monotonic()\n"
                    "clean = dbops.redact(value)\n"
                    "elapsed = time.monotonic() - began\n"
                    "if shape == 'quoted_commands':\n"
                    "    assert 'private-value' not in clean\n"
                    "    assert '[redacted]' in clean\n"
                    "else:\n"
                    "    assert clean == value\n"
                    "print(elapsed)\n")
                result = subprocess.run([sys.executable, '-c', code],
                    cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=_budget(20), universal_newlines=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                elapsed = float(result.stdout.strip())
                print('REDACTION_TIMING %s redact %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(15))

    def test_set_password_skips_quoted_names_and_comments_before_assignment(self):
        for prefix in ("SET PASSWORD FOR 'a=b'@'%' = ",
                       'SET PASSWORD FOR `a;b`@`%` = ',
                       'SET PASSWORD FOR "a=;b"@"%" = ',
                       "SET PASSWORD FOR 'a''=b'@'%' = ",
                       'SET PASSWORD /* x=1; */ = ',
                       'SET PASSWORD -- x=1;\n = ',
                       'SET PASSWORD # x=1;\n = ',
                       "ERROR near 'SET PASSWORD FOR `u`@`%` = "):
            with self.subTest(prefix=prefix):
                self.assertEqual(dbops.redact(prefix + "'private-value'"), prefix + "'[redacted]'")
                self.assertEqual(dbops.redact(prefix + "'private-value' REPLACE 'old-value'"),
                                 prefix + "'[redacted]' REPLACE '[redacted]'")

    def test_long_set_password_scanner_respects_assignment_boundaries(self):
        prefix = 'SET PASSWORD' + ' ' * 513 + 'FOR `u`@`%` = '
        self.assertEqual(dbops.redact(prefix + "'private-value' REPLACE 'old-value'"),
                         prefix + "'[redacted]' REPLACE '[redacted]'")
        repeated = 'SET PASSWORD ' * 100
        self.assertEqual(dbops.redact(repeated + "= 'private-value'"), repeated + "= '[redacted]'")
        # A semicolon ends the candidate, so a later ordinary assignment
        # does not inherit its credential context.
        unrelated = repeated + "; SELECT ordinary = 'public-value'"
        self.assertEqual(dbops.redact(unrelated), unrelated)
        self.assertEqual(dbops.redact(unrelated + '; ' + prefix + "'private-value'"),
                         unrelated + '; ' + prefix + "'[redacted]'")

    def test_megabyte_set_password_prefixes_with_assignment_finish(self):
        code = (
            "import time\nfrom myflames import dbops\n"
            "tail = \"= 'private-value'\"\n"
            "prefix = ('SET PASSWORD ' * (1024 * 1024 // 13 + 1))[:1024 * 1024 - len(tail)]\n"
            "began = time.monotonic()\n"
            "clean = dbops.redact(prefix + tail)\n"
            "elapsed = time.monotonic() - began\n"
            "assert clean == prefix + \"= '[redacted]'\"\n"
            "print(elapsed)\n")
        result = subprocess.run([sys.executable, '-c', code], cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(20), universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(float(result.stdout.strip()), _budget(12))

    def test_strip_grant_outputs_remain_stable(self):
        cases = (
            ("CREATE USER `a`@`%` IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$x''y\\'z' "
             "REQUIRE NONE PASSWORD EXPIRE DEFAULT", "CREATE USER `a`@`%` REQUIRE NONE PASSWORD EXPIRE DEFAULT"),
            ("GRANT USAGE ON *.* TO `a`@`%` IDENTIFIED BY PASSWORD '*HASH' WITH GRANT OPTION",
             "GRANT USAGE ON *.* TO `a`@`%` WITH GRANT OPTION"),
            ("CREATE USER `m`@`%` IDENTIFIED VIA ed25519 USING 'k' OR unix_socket REQUIRE SSL",
             "CREATE USER `m`@`%` REQUIRE SSL"),
            ("CREATE USER `f`@`%` IDENTIFIED WITH 'a' AS 'h1' AND IDENTIFIED WITH 'b' AS 'h2' REQUIRE NONE",
             "CREATE USER `f`@`%` REQUIRE NONE"),
            ("GRANT SELECT ON `db`.* TO `a`@`%`", "GRANT SELECT ON `db`.* TO `a`@`%`"),
            ("GRANT USAGE ON *.* TO `a`@`%` IDENTIFIED BY PASSWORD '*H'", "GRANT USAGE ON *.* TO `a`@`%`"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dbops.strip_credentials(raw), expected)

    def test_unterminated_literal_tails_remain_secret(self):
        for quote in ("'", '"'):
            for tail in ('\\', '\\\n'):
                with self.subTest(quote=quote, tail=tail):
                    raw = 'IDENTIFIED BY ' + quote + 'private-value' + tail
                    self.assertEqual(dbops.redact(raw), 'IDENTIFIED BY ' + quote + '[redacted]' + quote)
        for quote in ("'", '"', '`'):
            for tail in ('\\', '\\\nREQUIRE NONE'):
                with self.subTest(quote=quote, tail=tail):
                    raw = 'CREATE USER u IDENTIFIED BY ' + quote + 'private-value' + tail
                    self.assertEqual(dbops.strip_credentials(raw), 'CREATE USER u')

    def test_unterminated_quoted_runs_are_single_grant_tokens(self):
        for quote in ("'", '"', '`'):
            for tail in ('', '\\', '\\\nREQUIRE NONE'):
                with self.subTest(quote=quote, tail=tail):
                    # Identifier quotes are doubled; backslashes in them
                    # are literal, including immediately before a close.
                    escaped = 'private\\' + quote if quote == "'" else 'private' + quote * 2
                    raw = quote + escaped * 3 + tail
                    self.assertEqual(dbops.GRANT_TOKEN.findall(raw), [raw])

    def test_identifier_final_backslash_does_not_hide_credential_clause(self):
        for quote in ('`', '"'):
            with self.subTest(quote=quote):
                account = quote + 'user\\' + quote + '@' + quote + '%' + quote
                prefix = 'GRANT USAGE ON *.* TO ' + account
                raw = prefix + " IDENTIFIED BY 'private-value' REQUIRE NONE"
                self.assertEqual(dbops.strip_credentials(raw), prefix + ' REQUIRE NONE')

    def test_url_secret_scan_bounds_unfinished_megabyte_credentials(self):
        # Bound the test process as well as the measured regex so a regression
        # cannot monopolize a worker for minutes.
        code = (
            "import time\nfrom myflames import dbops\n"
            "value = ('mysql://a:b,' * (1024 * 1024 // 12 + 1))[:1024 * 1024]\n"
            "began = time.monotonic()\n"
            "assert not list(dbops._URL_SECRET(value))\n"
            "print(time.monotonic() - began)\n")
        result = subprocess.run([sys.executable, '-c', code], cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(10), universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(float(result.stdout.strip()), _budget(5))

    def test_url_secret_scan_bounds_megabyte_digit_dot_scheme_run(self):
        code = (
            "import time\nfrom myflames import dbops\n"
            "n = 1024 * 1024\nvalue = ('1.' * n)[:n - 3] + '://'\n"
            "began = time.monotonic()\n"
            "assert not list(dbops._URL_SECRET(value))\n"
            "assert not list(dbops._URL_SECRET(value, quoted=False))\n"
            "print(time.monotonic() - began)\n")
        result = subprocess.run([sys.executable, '-c', code], cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(10), universal_newlines=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        elapsed = float(result.stdout.strip())
        print('URL_DIGIT_RUN_TIMING %.6fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(5))

    def test_url_redaction_starts_at_the_whole_scheme_character_run(self):
        for prefix in ('-', '+', '1.', '10.0.0.1-'):
            with self.subTest(prefix=prefix):
                self.assertEqual(dbops.redact(prefix + 'mysql://app:SECRET@db1'),
                                 prefix + 'mysql://app:[redacted]@db1')
        for value in ('gcomm://10.0.0.1,10.0.0.2', 'https://user@host/path', '1.2://app:public@host'):
            self.assertEqual(dbops.redact(value), value)

    def test_bounded_url_fields_still_redact_supported_schemes_and_pool_prefixes(self):
        for scheme in ('mysql', 'mariadb', 'postgres', 'postgresql'):
            for prefix in ('', '3*'):
                with self.subTest(scheme=scheme, prefix=prefix):
                    raw = prefix + scheme + '://' + 'u' * 255 + ':' + 'p' * 1024 + '@db'
                    clean = dbops.redact(raw)
                    self.assertEqual(clean, prefix + scheme + '://' + 'u' * 255 + ':[redacted]@db')

    def test_url_secret_scan_has_no_credential_length_limit(self):
        for scheme in ('mysql', 'mariadb', 'postgres', 'postgresql', 'https'):
            for username in ('', 'user', 'u' * 5000):
                with self.subTest(scheme=scheme, username_length=len(username)):
                    raw = '3*' + scheme + '://' + username + ':' + 'p' * 5000 + '@db/path'
                    self.assertEqual(dbops.redact(raw), '3*' + scheme + '://' + username + ':[redacted]@db/path')

    def test_url_secret_scan_does_not_cross_path_or_quote_delimiters(self):
        for boundary in (' ', '\n', "'", '"', '`'):
            with self.subTest(boundary=boundary):
                raw = 'mysql://user:part' + boundary + 'path@host'
                self.assertEqual(dbops.redact(raw), raw)
        self.assertEqual(dbops.redact('mysql://user:part%2Fsecret@host'), 'mysql://user:[redacted]@host')
        self.assertEqual(dbops.redact('mysql://unfinished:mysql://user:secret@host'),
                         'mysql://unfinished:[redacted]@host')

    def test_gate351_url_slash_password_and_noncredential_paths(self):
        for password in ('pa/SECRET', 'Zq9/S3cr3t', 'pa/a@b/c@SECRET', '/SECRET'):
            with self.subTest(password=password):
                value = "mysql://fed:" + password + "@remote:3306/db/t"
                expected = "mysql://fed:[redacted]@remote:3306/db/t"
                self.assertEqual(dbops.redact(value), expected)
                sql = "CREATE TABLE t (a int) ENGINE=FEDERATED CONNECTION='%s'" % value
                self.assertEqual(dbops.redact(sql), sql.replace(value, expected))
        # Database schemes deliberately fail closed: digits before a slash
        # might be a password, even when the URL could also mean a host port.
        self.assertEqual(dbops.redact('mysql://h:3306/db?mail=a@b'),
                         'mysql://h:[redacted]@b')
        for value in ('mysql://u@h:3306/db', 'http://h/a@b', 'https://h:443/db?mail=a@b'):
            with self.subTest(value=value):
                self.assertEqual(dbops.redact(value), value)

    def test_gate351_secret_variable_assignments(self):
        from myflames.param_compare import _SECRET_VARIABLES, sensitive
        self.assertIs(_SECRET_VARIABLES, dbops._SECRET_VARIABLES)
        self.assertIs(sensitive, dbops.sensitive)
        for name in sorted(_SECRET_VARIABLES):
            with self.subTest(name=name):
                self.assertTrue(sensitive(name.upper()))
                for prefix in ('SET ', 'SET GLOBAL ', 'SET SESSION ', 'SET PERSIST ', 'SET PERSIST_ONLY ',
                               'SET @@', 'SET @@global.', 'SET @@session.', 'SET @@persist.',
                               'SET @@persist_only.'):
                    for identifier in (name.upper(), '`' + name + '`'):
                        for literal in ("'gate351-secret'", '"gate351-secret"', 'gate351-secret', '987654321'):
                            statement = prefix + identifier + ' = ' + literal
                            clean = dbops.redact(statement)
                            self.assertNotIn(literal.strip('\'"'), clean)
                            self.assertIn('[redacted]', clean)
                            self.assertTrue(clean.startswith(prefix + identifier + ' = '))
        self.assertEqual(dbops.redact('SET GLOBAL max_connections = 500'), 'SET GLOBAL max_connections = 500')

    def test_gate351_secret_assignments_accept_comments_and_quoted_components(self):
        for assignment in (
                'SET GLOBAL wsrep_sst_auth /* auth */ = ',
                'SET SESSION `wsrep_sst_auth` # auth\n = ',
                'SET PERSIST wsrep_sst_auth -- auth\n = ',
                'SET @@global /* scope */ . /* name */ `wsrep_sst_auth` /* auth */ = /* value */ ',
                'SET GLOBAL `telemetry`.`otel_exporter_otlp_logs_headers` = ',
                'SET GLOBAL telemetry.`otel_exporter_otlp_logs_headers` = ',
                'SET GLOBAL `telemetry`.otel_exporter_otlp_logs_headers = ',
                'SET @@global.`telemetry` /* namespace */ . /* component */ `otel_exporter_otlp_logs_headers` = '):
            with self.subTest(assignment=assignment):
                self.assertEqual(dbops.redact(assignment + "'gate351-comment-secret'"),
                                 assignment + "'[redacted]'")
        nonsecret = 'SET GLOBAL max_connections /* limit */ = 500'
        self.assertEqual(dbops.redact(nonsecret), nonsecret)

    def test_gate351_multiple_secret_assignments_keep_nonsecret_values(self):
        statement = ("SET GLOBAL max_connections = 500, wsrep_sst_auth = 'sst:gate351-secret', "
                     "@@session.`s3_secret_key` = \"key,gate351-tail\", report_password = raw-gate351")
        clean = dbops.redact(statement)
        for secret in ('sst:', 'gate351-secret', 'key,gate351-tail', 'raw-gate351'):
            self.assertNotIn(secret, clean)
        self.assertEqual(clean.count('[redacted]'), 3)
        self.assertIn('max_connections = 500', clean)

    def test_gate351_executable_comments_redact_secret_assignments(self):
        for opener in ('/*!80000 ', '/*! ', '/*!', '/*M!100100 ', '/*M! '):
            for name in sorted(dbops._SECRET_VARIABLES):
                for value in ("'sst:private'", '"sst:private"', "CONCAT('sst:', 'private')"):
                    with self.subTest(opener=opener, name=name, value=value):
                        statement = opener + 'SET GLOBAL `' + name + '` = ' + value + ' */'
                        quote = value[0] if value[0] in ('\'', '"') else ''
                        expected = (opener + 'SET GLOBAL `' + name + '` = ' + quote +
                                    '[redacted]' + quote + ' */')
                        self.assertEqual(dbops.redact(statement), expected)
        statements = (
            "SET /*!80000 GLOBAL */ wsrep_sst_auth = 'sst:private'",
            "SET GLOBAL wsrep_sst_auth /*!80000 = 'sst:private' */; SELECT 1",
            "/*!80000 SET GLOBAL max_connections = 500, wsrep_sst_auth = 'sst:private' */; "
            "/*M!100100 SET GLOBAL s3_secret_key = 'sst:private' */",
        )
        for statement in statements:
            with self.subTest(statement=statement):
                self.assertEqual(dbops.redact(statement), statement.replace('sst:private', '[redacted]'))
        for prefix, name in (('', 'SET GLOBAL wsrep_sst_auth'),
                             ('SET ', 'wsrep_sst_auth'), ('SET GLOBAL ', 'wsrep_sst_auth'),
                             ('SET @@', 'global.wsrep_sst_auth'),
                             ('SET @@global', '.wsrep_sst_auth'),
                             ('SET @@global.', 'wsrep_sst_auth'),
                             ('SET GLOBAL telemetry.', 'otel_exporter_otlp_logs_headers')):
            for marker in ('/*M!100100 ', '/*!800000 ', '/*M!100100'):
                with self.subTest(prefix=prefix, name=name, marker=marker):
                    statement = prefix + marker + name + " = CONCAT('sst:', 'private') */"
                    expected = prefix + marker + name + " = [redacted] */"
                    self.assertEqual(dbops._redact_secret_variables(statement), expected)
                    self.assertEqual(dbops.redact(statement), expected)

        # Ordinary comments and quoted examples stay inert to the lexical
        # scanner. The context-free fallback separately redacts quoted
        # inventory assignments even inside comments and diagnostic text.
        for statement in (
                "/* SET GLOBAL wsrep_sst_auth = 'sst:private' */ SELECT 1",
                "-- SET GLOBAL wsrep_sst_auth = 'sst:private'\nSELECT 1",
                "# SET GLOBAL wsrep_sst_auth = 'sst:private'\nSELECT 1",
                "SELECT '/*!80000 SET GLOBAL wsrep_sst_auth = ''sst:private'' */'",
                "/*!80000 SET GLOBAL max_connections = 500 */"):
            with self.subTest(statement=statement):
                self.assertEqual(dbops._redact_secret_variables(statement), statement)

    def test_gate351_rejected_secret_variable_values_are_redacted(self):
        for name in sorted(dbops._SECRET_VARIABLES):
            for value in ('sst:private', "sst:pa'ss", "sst:pa''ss", 'sst:pa\\ss', ''):
                with self.subTest(name=name, value=value):
                    prefix = "ERROR 1231 (42000): Variable '%s' can't be set to the value of '" % name.upper()
                    self.assertEqual(dbops.redact(prefix + value + "'"), prefix + "[redacted]'")
        for name in ('max_connections', 'password_history', 'require_secure_transport'):
            message = "Variable '%s' can't be set to the value of 'not-a-valid-value'" % name
            with self.subTest(name=name):
                self.assertEqual(dbops.redact(message), message)
        message = ("Variable 'wsrep_sst_auth' can't be set to the value of 'sst:private'\n"
                   "Variable 'max_connections' can't be set to the value of 'invalid'")
        self.assertEqual(dbops.redact(message), message.replace('sst:private', '[redacted]'))
        for separator in ('; ', '\n'):
            for names in (('max_connections', 'wsrep_sst_auth'), ('wsrep_sst_auth', 'max_connections')):
                message = separator.join("Variable '%s' can't be set to the value of '%s'" %
                                         (name, 'sst:private' if dbops.sensitive(name) else 'invalid')
                                         for name in names)
                with self.subTest(separator=separator, names=names):
                    self.assertEqual(dbops.redact(message), message.replace('sst:private', '[redacted]'))
        message = "Variable 'wsrep_sst_auth' can't be set to the value of 'sst:multi\nline'"
        self.assertEqual(dbops.redact(message),
                         "Variable 'wsrep_sst_auth' can't be set to the value of '[redacted]'")
        incomplete = "Variable 'wsrep_sst_auth' can't be set to the value of 'sst:private"
        self.assertEqual(dbops.redact(incomplete),
                         "Variable 'wsrep_sst_auth' can't be set to the value of '[redacted]")

    def test_gate351_slash_url_scan_stays_linear_on_400kb_inputs(self):
        for shape in ('repeated_slash_credentials', 'nested_no_at'):
            with self.subTest(shape=shape):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "shape = " + repr(shape) + "\n"
                    "unit = 'mysql://u:pa/SECRET@h/db ' if shape == 'repeated_slash_credentials' else 'mysql://u:'\n"
                    "value = unit * (400 * 1024 // len(unit))\n"
                    "began = time.monotonic()\n"
                    "clean = dbops.redact(value)\n"
                    "elapsed = time.monotonic() - began\n"
                    "assert 'SECRET' not in clean\n"
                    "assert shape != 'nested_no_at' or clean == value\n"
                    "print(elapsed)\n")
                result = subprocess.run([sys.executable, '-c', code],
                    cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertLess(float(result.stdout.strip()), _budget(1))

    def test_gate65_adjacent_credential_urls_redact_every_authority(self):
        for first, cleaned_first in (
                ('mysql://app:pw1@db1', 'mysql://app:[redacted]@db1'),
                ('mysql://reader@db1', 'mysql://reader@db1'),
                ('mysql://app:pw1@db1:3306', 'mysql://app:[redacted]@db1:3306')):
            second = 'mysql://admin:pw2@db2:3306'
            cleaned_second = 'mysql://admin:[redacted]@db2:3306'
            for separator in (',', ';', '|', '&b=', '","'):
                for quoted in (True, False):
                    with self.subTest(first=first, separator=separator, quoted=quoted):
                        raw = first + separator + second
                        expected = cleaned_first + separator + cleaned_second
                        self.assertEqual(dbops.redact(raw, quoted=quoted), expected)
                        if quoted:
                            self.assertEqual(dbops.redact("SELECT '" + raw + "'"),
                                             "SELECT '" + expected + "'")
        raw = '["mysql://rs:pw1@db1:3306","mysql://rs:pw2@db2:3306"]'
        self.assertEqual(dbops.redact(raw, quoted=False),
                         '["mysql://rs:[redacted]@db1:3306","mysql://rs:[redacted]@db2:3306"]')
        self.assertEqual(dbops.redact('https://user@host?next=mysql://dbuser:secret@db'),
                         'https://user@host?next=mysql://dbuser:[redacted]@db')

    def test_gate65_database_urls_hide_numeric_slash_passwords(self):
        for scheme in ('mysql', 'mariadb', 'mysqlx', 'postgres', 'postgresql', 'MYSQL'):
            for password in ('2024/secret', '2024/x', '2024/one/two'):
                for quoted in (True, False):
                    with self.subTest(scheme=scheme, password=password, quoted=quoted):
                        raw = scheme + '://app:' + password + '@db1:3306/shop'
                        self.assertEqual(dbops.redact(raw, quoted=quoted),
                                         scheme + '://app:[redacted]@db1:3306/shop')
        self.assertEqual(dbops.redact('https://h:2024/secret@db'), 'https://h:2024/secret@db')

    def test_gate65_ipv6_hosts_are_not_passwords(self):
        for raw in ('https://[2001:db8::1]/users/alice@example.com',
                    'https://[::1]:443/users/alice@example.com',
                    'mysql://[2001:db8::1]:3306/db?mail=a@b'):
            for quoted in (True, False):
                with self.subTest(raw=raw, quoted=quoted):
                    self.assertEqual(dbops.redact(raw, quoted=quoted), raw)
        for raw, expected in (
                ('mysql://u:p/w@[::1]:3306/db', 'mysql://u:[redacted]@[::1]:3306/db'),
                ('mysql://u:2024/x@[2001:db8::1]:3306/db',
                 'mysql://u:[redacted]@[2001:db8::1]:3306/db')):
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), expected)

    def test_gate65_secret_assignments_preserve_following_clauses(self):
        for clause in ('WHERE id = 1', 'ORDER BY id', 'LIMIT 1',
                       'ON DUPLICATE KEY UPDATE is_admin = 1', 'RETURNING id', 'FOR UPDATE',
                       'where id = 1'):
            for expression in ("'gate65-secret'", "CONCAT('gate65-', 'secret')"):
                with self.subTest(clause=clause, expression=expression):
                    statement = 'UPDATE cfg SET s3_secret_key = ' + expression + ' ' + clause
                    quote = "'" if expression.startswith("'") else ''
                    expected = ('UPDATE cfg SET s3_secret_key = ' + quote + '[redacted]' + quote +
                                ' ' + clause)
                    self.assertEqual(dbops._redact_secret_variables(statement), expected)
                    self.assertEqual(dbops.redact(statement), expected)
        statement = "INSERT INTO cfg SET s3_secret_key = 'abc' ON DUPLICATE KEY UPDATE is_admin = 1"
        self.assertEqual(dbops.redact(statement), statement.replace("'abc'", "'[redacted]'"))
        for expression in ("CONCAT('a', 'b')", "CONCAT('WHERE', 'ON', 'FOR')",
                           "CONCAT((SELECT value FROM secrets WHERE id = 1), 'tail')"):
            with self.subTest(expression=expression):
                self.assertEqual(dbops.redact('SET GLOBAL wsrep_sst_auth = ' + expression),
                                 'SET GLOBAL wsrep_sst_auth = [redacted]')

    def test_gate65_new_set_restarts_unterminated_assignment_scripts(self):
        cases = (
            ("SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = 'gate65-secret'",
             "SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = CONCAT('gate65', 'secret')",
             "SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = [redacted]"),
            ("SET GLOBAL wsrep_sst_auth = firstsecret\nSET GLOBAL s3_secret_key = secondsecret",
             "SET GLOBAL wsrep_sst_auth = [redacted]\nSET GLOBAL s3_secret_key = [redacted]"),
            ("DELIMITER //\nSET GLOBAL max_connections = 500//\n"
             "SET GLOBAL wsrep_sst_auth = CONCAT('gate65', 'secret')",
             "DELIMITER //\nSET GLOBAL max_connections = 500//\n"
             "SET GLOBAL wsrep_sst_auth = [redacted]"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dbops._redact_secret_variables(raw), expected)
                self.assertEqual(dbops.redact(raw), expected)

    def test_gate65_double_quoted_secret_variable_names(self):
        for name in sorted(dbops._SECRET_VARIABLES):
            for identifier in ('"' + name.upper() + '"',
                               '.'.join('"' + part + '"' for part in name.split('.'))):
                for prefix in ('SET GLOBAL ', 'SET @@global.', 'SET @@"GLOBAL".'):
                    for expression in ("'gate65-secret'", "CONCAT('gate65', 'secret')"):
                        with self.subTest(identifier=identifier, prefix=prefix, expression=expression):
                            raw = prefix + identifier + ' := ' + expression
                            quote = "'" if expression.startswith("'") else ''
                            expected = prefix + identifier + ' := ' + quote + '[redacted]' + quote
                            self.assertEqual(dbops._redact_secret_variables(raw), expected)
                            self.assertEqual(dbops.redact(raw), expected)

    def test_gate65_secret_inventory_literals_redact_in_any_context(self):
        for name in sorted(dbops._SECRET_VARIABLES):
            for identifier in (name.upper(), '`' + name + '`', '"' + name + '"'):
                for prefix in ('', '@@', '@@global.', '@@SESSION.', '@@persist_only.'):
                    for operator in ('=', ':='):
                        with self.subTest(name=name, identifier=identifier, prefix=prefix, operator=operator):
                            assignment = prefix + identifier + ' ' + operator + " 'gate65-secret'"
                            raw = 'arbitrary diagnostic: ' + assignment + '; keep this text'
                            self.assertEqual(dbops.redact(raw), raw.replace('gate65-secret', '[redacted]'))
        for raw in (
                'EXECUTE IMMEDIATE "SET GLOBAL wsrep_sst_auth = \'gate65-secret\'"',
                "/* s3_secret_key = 'gate65-secret' */ SELECT 1",
                'diagnostic: s3_secret_key = "gate65-secret"',
                "-- s3_secret_key = 'gate65-secret'\nSELECT 1"):
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), raw.replace('gate65-secret', '[redacted]'))
        # An echo's closing quotes can also be an escaped quote in the
        # secret. This ambiguous diagnostic must fail closed.
        echoed = "ERROR 1064: near 'SET GLOBAL wsrep_sst_auth = 'gate65-secret'' at line 1"
        cleaned = dbops.redact(echoed)
        self.assertNotIn('gate65-secret', cleaned)
        self.assertIn('[redacted]', cleaned)
        for raw in ("diagnostic: max_connections = 'public'",
                    "diagnostic: my_wsrep_sst_auth = 'public'",
                    "diagnostic: wsrep_sst_auth_suffix = 'public'"):
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), raw)

    def test_gate65_executable_comment_version_digits_do_not_hide_values(self):
        for marker in ('/*!', '/*!-', '/*M!', '/*M!-'):
            with self.subTest(marker=marker):
                raw = 'SET GLOBAL wsrep_sst_auth = ' + marker + '80000987654321*/'
                expected = 'SET GLOBAL wsrep_sst_auth = ' + marker + '80000[redacted]*/'
                self.assertEqual(dbops._redact_secret_variables(raw), expected)
                self.assertEqual(dbops.redact(raw), expected)
        for marker in ('/*!-80000 ', '/*M!-100100 '):
            with self.subTest(marker=marker):
                raw = marker + "SET GLOBAL wsrep_sst_auth = 'gate65-secret' */"
                self.assertEqual(dbops._redact_secret_variables(raw), raw.replace('gate65-secret', '[redacted]'))

    def test_gate65_stray_comment_close_does_not_consume_next_comment_opener(self):
        for prefix in ("SELECT 2 */* it's */ 3; ",
                       "/*!80000 SET GLOBAL max_connections = 500 **/; SELECT 2 */* it's */ 3; "):
            for expression in ("'gate65-secret'", "CONCAT('gate65', 'secret')", 'unquotedsecret'):
                with self.subTest(prefix=prefix, expression=expression):
                    raw = prefix + 'SET GLOBAL wsrep_sst_auth = ' + expression
                    quote = "'" if expression.startswith("'") else ''
                    expected = prefix + 'SET GLOBAL wsrep_sst_auth = ' + quote + '[redacted]' + quote
                    self.assertEqual(dbops._redact_secret_variables(raw), expected)
                    self.assertEqual(dbops.redact(raw), expected)

    def test_gate65_new_paths_stay_linear_on_400kb_inputs(self):
        # Each branch has a hard process timeout as well as a timing bound.
        # Exact output also guards against making a path fast by skipping it.
        shapes = (
            ('adjacent_username_urls', 'a://b@c,', 'a://b@c,'),
            ('adjacent_credentials', 'mysql://u:SECRET@h,mysql://v:SECRET@i ',
             'mysql://u:[redacted]@h,mysql://v:[redacted]@i '),
            ('numeric_slash_password', 'mysql://u:2024/SECRET@h/db ', 'mysql://u:[redacted]@h/db '),
            ('ipv6_host', 'https://[2001:db8::1]/users/alice@example.com ',
             'https://[2001:db8::1]/users/alice@example.com '),
            ('clause_boundaries', "UPDATE cfg SET s3_secret_key = 'SECRET' WHERE id = 1; ",
             "UPDATE cfg SET s3_secret_key = '[redacted]' WHERE id = 1; "),
            ('restart_set', "SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = SECRET\n",
             "SET GLOBAL max_connections = 500\nSET GLOBAL wsrep_sst_auth = [redacted]\n"),
            ('double_quoted_name', 'SET GLOBAL "wsrep_sst_auth" = SECRET; ',
             'SET GLOBAL "wsrep_sst_auth" = [redacted]; '),
            ('context_free_inventory', "echo s3_secret_key := 'SECRET'; ",
             "echo s3_secret_key := '[redacted]'; "),
            ('executable_digits', 'SET GLOBAL wsrep_sst_auth = /*!80000987654321*/; ',
             'SET GLOBAL wsrep_sst_auth = /*!80000[redacted]*/; '),
            ('glued_version_digit', "SET /*M!100100wsrep_sst_auth = CONCAT('SECRET', 'tail') */; "
             "/*M!100100SET GLOBAL s3_secret_key = CONCAT('SECRET', 'tail') */; ",
             'SET /*M!100100wsrep_sst_auth = [redacted] */; '
             '/*M!100100SET GLOBAL s3_secret_key = [redacted] */; '),
            ('stray_comment_close', "SELECT 2 */* it's */ 3; SET GLOBAL wsrep_sst_auth = SECRET; ",
             "SELECT 2 */* it's */ 3; SET GLOBAL wsrep_sst_auth = [redacted]; "),
        )
        for shape, unit, cleaned_unit in shapes:
            with self.subTest(shape=shape):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "n = 400 * 1024\n"
                    "unit, cleaned_unit = " + repr((unit, cleaned_unit)) + "\n"
                    "copies, padding = divmod(n, len(unit))\n"
                    "value = unit * copies + ' ' * padding\n"
                    "expected = cleaned_unit * copies + ' ' * padding\n"
                    "began = time.monotonic()\n"
                    "clean = dbops.redact(value)\n"
                    "elapsed = time.monotonic() - began\n"
                    "assert clean == expected, (len(clean), len(expected), clean[:200])\n"
                    "print(elapsed)\n")
                result = subprocess.run([sys.executable, '-c', code],
                    cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                elapsed = float(result.stdout.strip())
                print('GATE65_TIMING %s %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(1))

    def test_r352_brackets_in_url_usernames_do_not_disable_redaction(self):
        cases = (
            ('mysql://app[ro]:PW@db1/x', 'mysql://app[ro]:[redacted]@db1/x'),
            ('mysql://app[ro]:PW/tail@db1/x', 'mysql://app[ro]:[redacted]@db1/x'),
            ('mysql://app[ro:PW@db1/x', 'mysql://app[ro:[redacted]@db1/x'),
            ('mysql://[::1]:3306/db', 'mysql://[::1]:3306/db'),
            ('mysql://u:p@[::1]:3306/db', 'mysql://u:[redacted]@[::1]:3306/db'),
        )
        for raw, expected in cases:
            for quoted in (True, False):
                with self.subTest(raw=raw, quoted=quoted):
                    self.assertEqual(dbops.redact(raw, quoted=quoted), expected)

    def test_r352_assignment_free_set_restarts_secret_assignments(self):
        for prefix in ('SET NAMES utf8mb4 ', 'SET CHARACTER SET utf8mb4 ',
                       'ALTER TABLE t CHARACTER SET utf8mb4 '):
            for assignment in ('SET GLOBAL wsrep_sst_auth = ',
                               'SET @@global.wsrep_sst_auth = '):
                for value in ("CONCAT('private', 'tail')", '@private_value'):
                    with self.subTest(prefix=prefix, assignment=assignment, value=value):
                        raw = prefix + assignment + value
                        expected = prefix + assignment + '[redacted]'
                        self.assertEqual(dbops._redact_secret_variables(raw), expected)
                        self.assertEqual(dbops.redact(raw), expected)
        # SET in CHARACTER SET and inside an expression must not expose a
        # suffix of the current secret or change the harmless statement.
        for raw in ('SET CHARACTER SET utf8mb4',
                    'ALTER TABLE t CHARACTER SET utf8mb4'):
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), raw)
        raw = "SET GLOBAL wsrep_sst_auth = CONCAT('SET', 'CHARACTER SET', 'private')"
        self.assertEqual(dbops.redact(raw), 'SET GLOBAL wsrep_sst_auth = [redacted]')

    def test_r352_secret_inventory_pass_skips_editor_text_without_names(self):
        raw = ("SELECT id, total FROM orders WHERE status = 'open';\n"
               "SET SESSION max_execution_time = 1000;\n"
               "ALTER USER app IDENTIFIED BY 'private-login';\n"
               "SELECT 'mysql://reader:private-url@db1/shop';")
        expected = raw.replace('private-login', '[redacted]').replace('private-url', '[redacted]')
        inventory_pattern = next(pattern for pattern in dbops._SECRET_PATTERNS
                                 if dbops._SECRET_VARIABLE_NAME in pattern.pattern)
        tracked_pattern = mock.Mock(wraps=inventory_pattern)
        patterns = tuple(tracked_pattern if pattern is inventory_pattern else pattern
                         for pattern in dbops._SECRET_PATTERNS)
        with mock.patch.object(dbops, '_SECRET_PATTERNS', patterns):
            with mock.patch.object(dbops, '_SECRET_VARIABLE_LITERAL', tracked_pattern, create=True):
                with mock.patch.object(dbops, '_redact_secret_variables',
                                       wraps=dbops._redact_secret_variables) as inventory_pass:
                    self.assertEqual(dbops.redact(raw), expected)
                    inventory_pass.assert_not_called()
                    tracked_pattern.sub.assert_not_called()

    def test_r352_secret_inventory_guard_keeps_all_name_spellings(self):
        for name in sorted(dbops._SECRET_VARIABLES):
            for identifier in (name.upper(), '`' + name + '`', '"' + name.upper() + '"',
                               ' . '.join('`' + part.upper() + '`' for part in name.split('.')),
                               ' /* gap */ . '.join('"' + part + '"' for part in name.split('.'))):
                with self.subTest(identifier=identifier):
                    raw = 'SET GLOBAL ' + identifier + " = CONCAT('private', 'tail')"
                    self.assertEqual(dbops.redact(raw), 'SET GLOBAL ' + identifier + ' = [redacted]')
        # The fallback uses Unicode re.I matching. A fast ASCII-name guard
        # must not skip spellings that the existing fallback already hides.
        for name in ('w\u017frep_sst_auth', 'f\u0131le_key_management_filekey',
                     'f\u0130le_key_management_filekey', '\u212aeyring_hashicorp_secret_id'):
            with self.subTest(name=name):
                raw = "diagnostic: " + name + " = 'private-value'"
                self.assertEqual(dbops.redact(raw), raw.replace('private-value', '[redacted]'))

    def test_r352_inventory_guard_keeps_fragmented_names_fail_closed(self):
        # Even malformed names are joined by the existing SET scanner. A
        # fast path must not expose values it previously hid.
        for identifier in ('w srep_sst_auth', 'w/**/srep_sst_auth',
                           'w-- gap\nsrep_sst_auth', 'w# gap\nsrep_sst_auth',
                           '`w`"srep_sst_auth"',
                           '`ws` /* gap */ `rep_sst_auth`',
                           'w/*!80000 */srep_sst_auth',
                           'w/*M!100100 */srep_sst_auth',
                           '/*M!100100w srep_sst_auth */'):
            with self.subTest(identifier=identifier):
                raw = 'SET GLOBAL ' + identifier + " = CONCAT('private', 'tail')"
                self.assertEqual(dbops.redact(raw), 'SET GLOBAL ' + identifier + ' = [redacted]')
        for name in sorted(dbops._SECRET_VARIABLES):
            for split in (1, 2, 3):
                with self.subTest(name=name, split=split):
                    identifier = name[:split] + ' /**/ ' + name[split:]
                    raw = 'SET GLOBAL ' + identifier + ' = @private'
                    self.assertEqual(dbops.redact(raw), 'SET GLOBAL ' + identifier + ' = [redacted]')

    def test_r352_insert_set_row_alias_ends_secret_value(self):
        for expression in ("'private-value'", '"private-value"', '@private_value',
                           "CONCAT('private', 'tail')", "CAST('private-value' AS CHAR)",
                           "(SELECT 'private-value' AS hidden)"):
            for alias in ('AS new', 'as `new`', 'AS new (new_secret)',
                          'AS new (new_secret, c)'):
                with self.subTest(expression=expression, alias=alias):
                    prefix = 'INSERT INTO t SET wsrep_sst_auth = '
                    suffix = ' ' + alias + ' ON DUPLICATE KEY UPDATE c = new.c'
                    quote = expression[0] if expression[0] in ('\"', "'") else ''
                    expected = prefix + quote + '[redacted]' + quote + suffix
                    self.assertEqual(dbops._redact_secret_variables(prefix + expression + suffix), expected)
                    self.assertEqual(dbops.redact(prefix + expression + suffix), expected)
        # VALUES has no SET assignment to parse. Its existing credential
        # redaction still leaves the row alias and duplicate-key clause intact.
        raw = ("INSERT INTO t (c) VALUES ('mysql://u:private-value@h/db') AS new "
               "ON DUPLICATE KEY UPDATE c = new.c")
        self.assertEqual(dbops.redact(raw), raw.replace('private-value', '[redacted]'))

    def test_r352_as_inside_secret_values_stays_hidden(self):
        for prefix in ('SET GLOBAL wsrep_sst_auth = ',
                       'UPDATE t SET wsrep_sst_auth = ',
                       'INSERT INTO t SET wsrep_sst_auth = '):
            for expression in ("'private AS tail'", "CONCAT('private', ' AS tail')",
                               "CAST('private-value' AS CHAR)",
                               "(SELECT 'private-value' AS hidden)",
                               'secrets.AS + private_tail', 'secrets . AS + private_tail',
                               '@AS + private_tail', 'private-AS-tail',
                               'private AS + tail', 'private AS tail + remainder',
                               '@private OR AS tail', '@private AND AS tail',
                               '@private NOT AS tail', '@private COLLATE AS tail',
                               "'private AS unfinished"):
                with self.subTest(prefix=prefix, expression=expression):
                    quote = expression[0] if expression[0] in ('\"', "'") else ''
                    self.assertEqual(dbops.redact(prefix + expression),
                                     prefix + quote + '[redacted]' + quote)
        for prefix in ('SET GLOBAL wsrep_sst_auth = ', 'UPDATE t SET wsrep_sst_auth = '):
            with self.subTest(prefix=prefix):
                self.assertEqual(dbops.redact(prefix + 'private AS tail'), prefix + '[redacted]')
                self.assertEqual(dbops.redact(prefix + "'private' WHERE c = 1"),
                                 prefix + "'[redacted]' WHERE c = 1")
        raw = 'INSERT INTO t VALUES (1) SET GLOBAL wsrep_sst_auth = private AS tail'
        self.assertEqual(dbops.redact(raw),
                         'INSERT INTO t VALUES (1) SET GLOBAL wsrep_sst_auth = [redacted]')

    def test_r352_prefixed_database_schemes_hide_numeric_slash_passwords(self):
        for scheme in ('pool+mysql', 'jdbc:mysql', 'jdbc:pool+mysql',
                       'pool+mariadb', 'pool+mysqlx', 'pool+postgres', 'pool+postgresql',
                       'POOL+MYSQL'):
            for value in ('p', 'p/w', '123/pw', '2024/one/two'):
                for quoted in (True, False):
                    with self.subTest(scheme=scheme, value=value, quoted=quoted):
                        raw = scheme + '://u:' + value + '@h/db'
                        self.assertEqual(dbops.redact(raw, quoted=quoted),
                                         scheme + '://u:[redacted]@h/db')
        for quoted in (True, False):
            with self.subTest(quoted=quoted):
                raw = 'git+https://h:443/path?mail=a@b'
                self.assertEqual(dbops.redact(raw, quoted=quoted), raw)
                self.assertEqual(dbops.redact('git+https://u:p@h/repo', quoted=quoted),
                                 'git+https://u:[redacted]@h/repo')

    def test_r352_reversed_executable_comments_hide_secret_expressions(self):
        # sql_lex.cc accepts a second ! after either /*! or /*M!, then
        # consumes five version digits and a sixth when present.
        for opener in ('/*!!100000 ', '/*M!!100000 ', '/*!!80000 ', '/*M!!80000 ',
                       '/*!! ', '/*M!! ', '/*!!100000', '/*M!!100000'):
            for value in ("'private-value'", "CONCAT('private', 'tail')", '@private_value'):
                with self.subTest(opener=opener, value=value):
                    raw = opener + 'SET GLOBAL wsrep_sst_auth = ' + value + ' */; SELECT 1'
                    quote = "'" if value.startswith("'") else ''
                    expected = (opener + 'SET GLOBAL wsrep_sst_auth = ' + quote +
                                '[redacted]' + quote + ' */; SELECT 1')
                    self.assertEqual(dbops._redact_secret_variables(raw), expected)
                    self.assertEqual(dbops.redact(raw), expected)
        for marker in ('/*!!100000', '/*M!!100000'):
            with self.subTest(marker=marker):
                raw = 'SET ' + marker + "wsrep_sst_auth = CONCAT('private', 'tail') */"
                self.assertEqual(dbops.redact(raw), 'SET ' + marker + 'wsrep_sst_auth = [redacted] */')
        # MariaDB consumes no version digits unless there are at least five.
        # Shorter numeric bodies after '=' must remain secret, as on the base.
        for marker in ('/*!!', '/*M!!'):
            for number in ('7', '73', '731', '7319'):
                with self.subTest(marker=marker, number=number):
                    raw = 'SET GLOBAL wsrep_sst_auth = ' + marker + number + '*/'
                    for redact in (dbops._redact_secret_variables, dbops.redact):
                        clean = redact(raw)
                        self.assertNotIn(number, clean)
                        self.assertIn('[redacted]', clean)

    def test_r352_realistic_editor_megabyte_redaction(self):
        import statistics
        import time

        unit = ("-- Inspect recent orders and the customers who placed them.\n"
                "SELECT o.id, o.created_at, o.total, c.name\n"
                "FROM orders AS o JOIN customers AS c ON c.id = o.customer_id\n"
                "WHERE o.status = 'open' AND o.total > 25\n"
                "ORDER BY o.created_at DESC LIMIT 100;\n"
                "SET SESSION max_execution_time = 1000;\n")
        for shape, suffix in (('without_secret_name', ''),
                              ('with_secret_name', "SET GLOBAL wsrep_sst_auth = 'benchmark-private';\n")):
            with self.subTest(shape=shape):
                size = 1024 * 1024
                copies, padding = divmod(size - len(suffix), len(unit))
                raw = unit * copies + ' ' * padding + suffix
                expected = raw.replace('benchmark-private', '[redacted]')
                self.assertEqual(len(raw.encode('utf-8')), size)
                timings = []
                for _ in range(3):
                    began = time.monotonic()
                    clean = dbops.redact(raw)
                    timings.append(time.monotonic() - began)
                    self.assertEqual(clean, expected)
                print('R352_EDITOR_TIMING %s bytes=%d median=%.6fs samples=%s' %
                      (shape, size, statistics.median(timings),
                       ','.join('%.6f' % elapsed for elapsed in timings)), flush=True)

    def test_r352_dynamic_secret_literals_hide_escaped_quotes_and_tail(self):
        # An escaped quote belongs to the enclosing dynamic SQL literal;
        # treating it as a new empty literal can leave the password visible.
        for quote in ("'", '"'):
            for escaped in (quote * 2, '\\' + quote):
                for command in ('PREPARE s FROM ', 'EXECUTE IMMEDIATE '):
                    with self.subTest(quote=quote, escaped=escaped, command=command):
                        raw = (command + quote + 'SET GLOBAL wsrep_sst_auth = ' +
                               escaped + 'dynamic-private' + escaped +
                               '; SELECT ' + escaped + 'dynamic-tail' + escaped + quote)
                        clean = dbops.redact(raw)
                        self.assertNotIn('dynamic-private', clean)
                        self.assertNotIn('dynamic-tail', clean)
                        self.assertIn('[redacted]', clean)
        # An unfinished enclosing string must hide the same tail.
        raw = "PREPARE s FROM 'SET GLOBAL wsrep_sst_auth = ''dynamic-private'' dynamic-tail"
        clean = dbops.redact(raw)
        self.assertNotIn('dynamic-private', clean)
        self.assertNotIn('dynamic-tail', clean)
        self.assertIn('[redacted]', clean)

    def test_r352_dynamic_assignment_without_literal_stays_unchanged(self):
        for raw in (
                "SET @q = CONCAT('SET GLOBAL wsrep_sst_auth = ', QUOTE(@pw))",
                'SET @q = CONCAT("SET GLOBAL wsrep_sst_auth = ", QUOTE(@pw))',
                "PREPARE s FROM 'SELECT wsrep_sst_auth'",
                "PREPARE s FROM 'SET GLOBAL max_connections = ''public'''"):
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), raw)

    def test_r352_dynamic_literals_preserve_later_statements(self):
        suffix = "; SELECT 37; SET GLOBAL s3_secret_key = 'separate-private'; SELECT 41"
        for quote in ("'", '"'):
            for escaped in (quote * 2, '\\' + quote):
                with self.subTest(quote=quote, escaped=escaped):
                    raw = ('EXECUTE IMMEDIATE ' + quote + 'SET GLOBAL wsrep_sst_auth = ' +
                           escaped + 'dynamic-private' + escaped + quote + suffix)
                    clean = dbops.redact(raw)
                    self.assertNotIn('dynamic-private', clean)
                    self.assertNotIn('separate-private', clean)
                    self.assertTrue(clean.endswith(suffix.replace('separate-private', '[redacted]')), clean)
        prefix = "SET @q = CONCAT('SET GLOBAL wsrep_sst_auth = ', QUOTE(@pw)); "
        for statement in ("SET GLOBAL wsrep_sst_auth = 'separate-private'; SELECT 1",
                          'EXECUTE IMMEDIATE "SET GLOBAL wsrep_sst_auth = \'separate-private\'"; SELECT 1'):
            with self.subTest(statement=statement):
                self.assertEqual(dbops.redact(prefix + statement),
                                 prefix + statement.replace('separate-private', '[redacted]'))

    def test_r352_dynamic_diagnostic_ambiguity_stays_hidden(self):
        for raw in (
                "error near 'wsrep_sst_auth = 'diagnostic-private' at line 1",
                "error near 'wsrep_sst_auth = ',diagnostic-private' at line 1",
                "error CONCAT('wsrep_sst_auth = ',diagnostic-private' at line 1)",
                "error CONCAT('wsrep_sst_auth = ', QUOTE(@pw)) diagnostic-private'",
                "error CONCAT('wsrep_sst_auth = ', QUOTE(@pw)) diagnostic-private",
                "error CONCAT('wsrep_sst_auth = ', QUOTE(@pw)); diagnostic-private'"):
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn('diagnostic-private', clean)
                self.assertIn('[redacted]', clean)

    def test_r352_clause_named_variables_never_end_secret_values(self):
        for name in ('where', 'order', 'limit', 'on', 'returning', 'for', 'as', 'set'):
            for variable in ('@' + name, "@'" + name + "'", '@"' + name + '"',
                             '@`' + name + '`', '@@' + name, '@@GLOBAL.' + name):
                for expression in (variable, variable + " + 'clause-private'",
                                   'CONCAT(' + variable + ", 'clause-private')"):
                    with self.subTest(variable=variable, expression=expression):
                        prefix = 'SET GLOBAL wsrep_sst_auth = '
                        raw = prefix + expression + '; SELECT 1'
                        expected = prefix + '[redacted]; SELECT 1'
                        self.assertEqual(dbops._redact_secret_variables(raw), expected)
                        self.assertEqual(dbops.redact(raw), expected)

    def test_r352_variable_prefix_cannot_hide_later_secret_assignment(self):
        # Outside an active secret value, preserve the old conservative SET
        # recognition even when a malformed prefix includes an @ character.
        for prefix in ('SELECT @\n', 'SELECT @'):
            with self.subTest(prefix=prefix):
                raw = prefix + "SET GLOBAL wsrep_sst_auth = CONCAT('variable-private', 'tail')"
                expected = prefix + 'SET GLOBAL wsrep_sst_auth = [redacted]'
                self.assertEqual(dbops._redact_secret_variables(raw), expected)
                self.assertEqual(dbops.redact(raw), expected)

    def test_r352_custom_delimiters_preserve_following_statements(self):
        for declaration, delimiter in (('$$', '$$'), ('//', '//'), (';;', ';;'),
                                       ("'//'", '//'), ('"$$"', '$$')):
            for expression in ("'delimiter-private'", 'delimiter_private',
                               "CONCAT('delimiter-private', 'tail')"):
                with self.subTest(declaration=declaration, expression=expression):
                    prefix = 'DELIMITER ' + declaration + '\nSET GLOBAL wsrep_sst_auth = '
                    suffix = delimiter + '\nSELECT 1' + delimiter + '\nDELIMITER ;\nSELECT 2;'
                    quote = "'" if expression.startswith("'") else ''
                    expected = prefix + quote + '[redacted]' + quote + suffix
                    self.assertEqual(dbops._redact_secret_variables(prefix + expression + suffix), expected)
                    self.assertEqual(dbops.redact(prefix + expression + suffix), expected)
        raw = ("  delimiter $$ ignored\nSET GLOBAL max_connections = 500$$\n"
               "DELIMITER //\nSET GLOBAL s3_secret_key = 'second-private'//\nSELECT 1//")
        self.assertEqual(dbops.redact(raw), raw.replace('second-private', '[redacted]'))

    def test_r352_custom_delimiter_fails_closed_when_tail_has_credentials(self):
        # When a custom-delimiter boundary would end a hidden value and the
        # remaining text contains a credential keyword or inventory variable
        # name, keep hiding through the end of text (parity with 3.5.1).
        tails = (
            "CREATE USER app IDENTIFIED BY'S3cr3t'$$",
            "CREATE USER app identified/**/by'S3cr3t'$$",
            "START REPLICA USER='r' PASSWORD = /* c */ 'S3cr3t'$$",
            "CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD /* c */ = 'S3cr3t'$$",
            "CHANGE MASTER TO MASTER_PASSWORD = _binary 0x533363723374$$",
            "CREATE USER app IDENTIFIED VIA ed25519 USING/**/'S3cr3t'$$",
            "ALTER USER app IDENTIFIED BY 'new'/**/REPLACE/**/'S3cr3t'$$",
            "DELIMITER //\nSET GLOBAL s3_secret_key = 'S3cr3t'//\nSELECT 1//",
            "PREPARE s FROM 'SET GLOBAL wsrep_sst_auth /**/ = ''S3cr3t'''$$",
            "EXECUTE IMMEDIATE \"INSERT INTO cfg SET telemetry.otel_exporter_otlp_logs_headers = _utf8mb4 0x533363723374\"$$",
        )
        for tail in tails:
            with self.subTest(tail=tail):
                raw = "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = 'first-private'$$\n" + tail
                clean = dbops.redact(raw)
                self.assertEqual(clean, "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = '[redacted]'")
                self.assertNotIn('first-private', clean)
                self.assertNotIn('S3cr3t', clean)
                self.assertNotIn('533363723374', clean)
        # An earlier unclosed quote can flip parity so a custom delimiter
        # lands inside a doubled-quote secret value; fail closed there too.
        flipped = ("DELIMITER go\nSELECT 'unclosed\n"
                   "SET @q = 'SET GLOBAL file_key_management_filekey = ''headgoS3cr3t'', GLOBAL read_only = ON';")
        clean_flipped = dbops.redact(flipped)
        self.assertNotIn('S3cr3t', clean_flipped)
        self.assertIn('[redacted]', clean_flipped)
        # Without credential keywords in the tail, ordinary statements remain visible.
        ordinary = "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = 'first-private'$$\nSELECT 1$$\nSELECT 'plain'$$"
        self.assertEqual(dbops.redact(ordinary), ordinary.replace('first-private', '[redacted]'))
        # Repeated custom delimiters with fragmented names search the tail at most once.
        repeated = ("DELIMITER //\n" +
                    "SET GLOBAL w/**/srep_sst_auth = 'first-private'//\n" * 200 +
                    "SELECT 1//\n")
        with mock.patch.object(dbops, '_DELIMITER_TAIL_CREDENTIAL',
                               wraps=dbops._DELIMITER_TAIL_CREDENTIAL) as tail_search:
            clean_repeated = dbops.redact(repeated)
        self.assertLessEqual(tail_search.search.call_count, 1)
        self.assertNotIn('first-private', clean_repeated)
        self.assertTrue(clean_repeated.endswith('SELECT 1//\n'))

    def test_r352_delimiters_inside_secret_literals_are_not_value_ends(self):
        for expression in ("'before$$delimiter-private'",
                           "CONCAT('before$$delimiter-private', 'tail')",
                           "CONCAT('before', /* $$ */ 'delimiter-private')"):
            with self.subTest(expression=expression):
                prefix = 'DELIMITER $$\nSET GLOBAL wsrep_sst_auth = '
                suffix = '$$\nSELECT 1$$'
                quote = "'" if expression.startswith("'") else ''
                self.assertEqual(dbops.redact(prefix + expression + suffix),
                                 prefix + quote + '[redacted]' + quote + suffix)
        # A DELIMITER-looking line inside a quoted value is secret text.
        raw = "SET GLOBAL wsrep_sst_auth = 'before\nDELIMITER $$\ndelimiter-private'; SELECT 1"
        self.assertEqual(dbops.redact(raw), "SET GLOBAL wsrep_sst_auth = '[redacted]'; SELECT 1")

    def test_r352_ambiguous_delimiter_framing_keeps_secret_tail_hidden(self):
        # With backslash escapes the first $$ follows a closed string. With
        # literal backslashes it is inside a string that includes the tail.
        # Redaction must not newly expose that tail by choosing one reading.
        raw = ("DELIMITER $$\nSET GLOBAL wsrep_sst_auth = 'head\\'middle'$$\n"
               "delimiter-private'$$\nSELECT 1$$")
        clean = dbops.redact(raw)
        self.assertNotIn('delimiter-private', clean)
        self.assertIn('[redacted]', clean)
        for declaration in ('DELIMITER', "DELIMITER ''", "DELIMITER '//'", 'DELIMITER //\\\\'):
            with self.subTest(declaration=declaration):
                # A malformed/ambiguous declaration or unfinished value
                # cannot turn the apparent marker into a trusted boundary.
                raw = declaration + "\nSET GLOBAL wsrep_sst_auth = 'head//delimiter-private"
                clean = dbops.redact(raw)
                self.assertNotIn('delimiter-private', clean)
                self.assertIn('[redacted]', clean)

    def test_r352_swallowed_literal_never_exposes_later_credential(self):
        # An unterminated or mis-framed literal must not advance the scan past
        # a later credential keyword of the same pattern.
        cases = (
            ("N4a cut REPLACE single quote",
             "ALTER USER a IDENTIFIED BY 'n' REPLACE 'cut off here\n"
             "CREATE USER b IDENTIFIED WITH caching_sha2_password BY 'S3cr3t';"),
            ("N4b cut REPLACE double quote",
             'ALTER USER a IDENTIFIED BY \'n\' REPLACE "trunc\n'
             '---TRANSACTION 421\n'
             'ALTER USER b IDENTIFIED BY "S3cr3t"'),
            ("N4g cut REPLACE doubled quote",
             "ALTER USER a IDENTIFIED BY 'n' REPLACE 'it''s\n"
             "ALTER USER b IDENTIFIED BY 'S3cr3t'"),
            ("N3a earlier SET PASSWORD account and REPLACE quote",
             "ALTER USER 'SET PASSWORD'@'h' IDENTIFIED BY 'a' REPLACE \"b' OR '1'='1\";\n"
             "/*!80000 SET PASSWORD FOR app = 'S3cr3t' */"),
            ("introduced N literal cut",
             "ALTER USER a IDENTIFIED WITH p AS N'cut ;\n"
             "GRANT ALL ON *.* TO b IDENTIFIED BY 'S3cr3t'"),
            ("introduced _latin1 literal cut",
             "SELECT PASSWORD(_latin1'cut\nSELECT password('S3cr3t')"),
            ("plain cut IDENTIFIED BY",
             "ALTER USER a IDENTIFIED BY 'cut ;\n"
             "GRANT ALL ON *.* TO b IDENTIFIED BY 'S3cr3t'"),
            ("plain cut SET PASSWORD",
             "SET PASSWORD = 'cut;\nSET PASSWORD = 'S3cr3t'"),
            ("harmless literal ending in IDENTIFIED BY before real credential",
             "SELECT * FROM t WHERE d = 'IDENTIFIED BY ' AND IDENTIFIED BY 'S3cr3t'"),
            ("nested double-quoted REPLACE after cut single-quoted REPLACE",
             "ALTER USER a IDENTIFIED BY 'n' REPLACE 'a\n"
             "ALTER USER b IDENTIFIED BY \"x\" REPLACE \"p' REPLACE 'q' S3cr3t\""),
        )
        for label, raw in cases:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean, (label, clean))
                self.assertIn('[redacted]', clean)

    def test_r352_custom_delimiter_fails_closed_when_later_unit_is_unclosed_or_has_issues(self):
        # A custom boundary is trusted only when every later unit is also
        # issue-free and closed under both backslash readings.
        later_unclosed = (
            ("later unit unclosed under backslash escapes",
             'DELIMITER $$\nINSERT INTO cfg SET report_password = "first"$$\n'
             'SELECT "x\\"$$\n'
             'mysql client exited 1: ERROR 1064 (42000) at line 3: You have an error '
             'in your SQL syntax; check the manual that corresponds to your MariaDB '
             'server version for the right syntax to use near \'")S3cr3t\\\'tail"\' at line 3'),
            ("later unit unclosed single quote under backslash escapes",
             "DELIMITER //\nset\n  s3_secret_key:=\n  ',first$$end'//\n"
             "SELECT 'a\\'//\n"
             "mysql client exited 1: ERROR 1064 (42000) at line 3: You have an error "
             "in your SQL syntax; check the manual that corresponds to your MariaDB "
             "server version for the right syntax to use near '\",S3cr3t ON tail\"' at line 3//\n"),
            ("later unit unclosed under both readings",
             "DELIMITER //\nSET GLOBAL s3_secret_key = 'first'//\nSELECT 'S3cr3t"),
        )
        for label, raw in later_unclosed:
            with self.subTest(case=label):
                self.assertEqual(dbops._secret_variable_boundaries(raw), [])
                clean = dbops.redact(raw)
                self.assertNotIn('first', clean)
                self.assertNotIn('S3cr3t', clean)
                self.assertIn('[redacted]', clean)
        # Clean scripts with closed, issue-free units keep their custom boundaries.
        clean_script = "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = 'first'$$\nSELECT 'keep'$$"
        self.assertTrue(dbops._secret_variable_boundaries(clean_script))
        self.assertEqual(dbops.redact(clean_script),
                         clean_script.replace('first', '[redacted]'))

    def test_r352_custom_delimiter_tail_hides_urls_errors_and_escaped_keywords(self):
        # Cut URL credentials without '@', balanced ERROR 1064 echoes without a
        # credential keyword, and JSON/Python-repr escaped whitespace before
        # keywords (\nIDENTIFIED, \ts3_secret_key) all keep the custom-delimiter
        # tail hidden.
        tails = (
            ("cut table option URL",
             "CREATE TABLE fed (a INT) ENGINE=FEDERATED CONNECTION='mysql://fed:S3cr3t"),
            ("cut URL inside line comment",
             "-- mysql://fed:S3cr3t"),
            ("cut URL in PREPARE",
             "PREPARE s FROM '-- https://:S3cr3t$$"),
            ("balanced ERROR 1064 near without keyword",
             "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
             "check the manual that corresponds to your MySQL server version for the "
             "right syntax to use near ''S3cr3t'' at line 1$$"),
            ("pyrepr newline before IDENTIFIED",
             'ConnectorError("CREATE USER/**/\'app\'@\'%\' -- n\\nIDENTIFIED BY \'S3cr3t\'")$$'),
            ("pyrepr crlf before IDENTIFIED",
             "ConnectorError('CREATE USER\\n  app@localhost\\r\\nIDENTIFIED # h\\nby \"S3cr3t\"')$$"),
            ("pyrepr tab before USING",
             'ConnectorError("ALTER USER u IDENTIFIED VIA p\\tUSING \'S3cr3t\'")$$'),
            ("pyrepr newline before REPLACE",
             'ConnectorError("ALTER USER u IDENTIFIED BY RANDOM PASSWORD\\nREPLACE \'S3cr3t\'")$$'),
            ("pyrepr newline before inventory name",
             'ConnectorError("SET GLOBAL\\ns3_secret_key = \'S3cr3t\'")$$'),
        )
        for label, tail in tails:
            with self.subTest(case=label):
                raw = "DELIMITER $$\nSET GLOBAL report_password = 'first'$$\n" + tail
                clean = dbops.redact(raw)
                self.assertEqual(clean, "DELIMITER $$\nSET GLOBAL report_password = '[redacted]'")
                self.assertNotIn('first', clean)
                self.assertNotIn('S3cr3t', clean)
        # Escaped whitespace before ERROR (\n, \t, \r, \f, \v) in JSON/Python-repr
        # echoes after a custom delimiter must also fail closed.
        for esc in ('\\n', '\\t', '\\r', '\\f', '\\v'):
            with self.subTest(escaped_error=esc):
                raw = ("DELIMITER //\nSET GLOBAL wsrep_sst_auth = 'a'//\n"
                       'ConnectorError("x' + esc +
                       "ERROR 1064 (42000): near ''S3cr3t'' at line 1\")//\n")
                clean = dbops.redact(raw)
                self.assertEqual(clean, "DELIMITER //\nSET GLOBAL wsrep_sst_auth = '[redacted]'")
                self.assertNotIn('S3cr3t', clean)

    def test_r352_overlapping_mispaired_quotes_fail_closed(self):
        # Overlapping credential spans whose quote delimiters disagree or steal
        # a closing quote must fail closed instead of exposing the trailing tail.
        cases = (
            ("SET PASSWORD account with swallowed double quote before =",
             "SELECT 1 ;\n--------------\nCREATE USER 'SET PASSWORD'@'%' Identified\r\n"
             'BY ",first\' OR \'1\'=\'1S3cr3t"\n--------------\n\n'
             "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
             "check the manual that corresponds to your MariaDB server version for "
             "the right syntax to use near ''1'='1S3cr3t\"' at line 1"),
            ("SET PASSWORD account with 3-way overlapping quotes",
             "DELIMITER go\n--------------\nCREATE USER 'SET PASSWORD'@localhost IDENTIFIED\r\n"
             'BY "S3cr3t\' OR \'1\'=\'1tail"\n--------------\n\n'
             "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
             "check the manual that corresponds to your MariaDB server version for "
             "the right syntax to use near '\"S3cr3t' OR '1'='1tail\"' at line 1 go"),
            ("SET PASSWORD account overlapping commented REPLACE",
             "ALTER USER 'SET PASSWORD'@localhost IDENTIFIED BY \"a' OR '1'='1\"/**/REPLACE/**/' S3cr3t';"),
            ("SET PASSWORD TO RANDOM REPLACE with near 1064 echo",
             'SET PASSWORD FOR app TO RANDOM REPLACE "a\' OR \'1\'=\'1S3cr3t"\n'
             "ERROR 1064 (42000): You have an error in your SQL syntax; check the "
             "manual that corresponds to your MySQL server version for the right "
             "syntax to use near 'OR '1'='1S3cr3t\"' at line 1;"),
            ("cut SET variable whose closing quote starts SET PASSWORD (double-quoted REPLACE)",
             "Set\n  @@GLOBAL.WSREP_SST_AUTH\t=')a/*b;SET PASSWORD = ',c' /* c */ REPLACE \" S3cr3t\";\n"
             "SET PASSWORD = ',c' /* c */ REPLACE \" S3cr3t\";"),
            ("cut SET variable whose closing quote starts SET PASSWORD (single-quoted REPLACE)",
             "SET @@GLOBAL.WSREP_SST_AUTH = ')a;SET PASSWORD = ',b' /* c */ REPLACE 'S3cr3t';"),
            ("nested closing-quote theft inside multi-token SET variable",
             "CREATE PROCEDURE p() BEGIN SET GLOBAL keyring_hashicorp_secret_id = 'cut;\n"
             "SET PASSWORD = 'a'' -- b' # h\nREPLACE 'S3cr3t';\n"
             "SET PASSWORD = 'a'' -- b' # h\nREPLACE 'S3cr3t';\nSELECT 1 /*!50000 , 2 */"),
            ("prose apostrophe plus nested SET PASSWORD closing-quote theft",
             "SET -- n\nfile_key_management_filekey ='a IDENTIFIED BY b'\n"
             "It didn't work\nSELECT 'x' AS y\n--------------\n"
             "SET PASSWORD =' S3cr3t'' -- tail'\n--------------\n\n"
             "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
             "check the manual that corresponds to your MariaDB server version for "
             "the right syntax to use near 'S3cr3t'' -- tail'' at line 1\n"),
            ("collapsed semicolon lets SET PASSWORD account reach later assignment",
             "DELIMITER $$\nALTER USER 'SET PASSWORD'@'%' IDENTIFIED WITH mysql_native_password\n"
             "  AS 'cut$$\nERROR 1064 (42000) at line 1: You have an error in your SQL "
             "syntax; check the manual that corresponds to your MySQL server version "
             "for the right syntax to use near '='S3cr3t'' at line 1$$\n"),
            ("prose apostrophe plus embedded double quote before hex inventory assignment",
             "DELIMITER $$\nCouldn't apply: SET PASSWORD = 'a\\\\\"b' REPLACE ';c\\'d'$$\n"
             "SET timestamp=1763892000;\n"
             "INSERT INTO cfg SET report_password = _binary 0x533363723374;$$\n"),
        )
        for label, raw in cases:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean, (label, clean))
                self.assertNotIn('533363723374', clean, (label, clean))
                self.assertIn('[redacted]', clean)
        # Valid nested expressions without quote-parity conflicts keep later SQL intact.
        for valid in (
                "SET GLOBAL wsrep_sst_auth = CONCAT('a', PASSWORD('S3cr3t')); SELECT 1",
                'SET GLOBAL wsrep_sst_auth = "SELECT PASSWORD(\'S3cr3t\')"; SELECT 1',
                "SET GLOBAL wsrep_sst_auth = 'SELECT PASSWORD(''S3cr3t'')'; SELECT 1"):
            with self.subTest(valid=valid):
                clean = dbops.redact(valid)
                self.assertNotIn('S3cr3t', clean)
                self.assertTrue(clean.endswith('; SELECT 1'), clean)

    def test_r352_password_ended_values_preserve_valid_tails(self):
        # Secret values ending in "password", "password=", or "identified by "
        # must keep valid following SQL intact rather than failing closed on
        # their own closing quote.
        cases = (
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'app password';\n"
             "GRANT SELECT ON shop.* TO 'app'@'%';\nSELECT 1;",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]';\n"
             "GRANT SELECT ON shop.* TO 'app'@'%';\nSELECT 1;"),
            ("SET GLOBAL wsrep_sst_auth = 'sstuser:sst_password';\n"
             "SELECT @@wsrep_cluster_status;",
             "SET GLOBAL wsrep_sst_auth = '[redacted]';\n"
             "SELECT @@wsrep_cluster_status;"),
            ("UPDATE cfg SET report_password = 'my-password' WHERE id = 1;",
             "UPDATE cfg SET report_password = '[redacted]' WHERE id = 1;"),
            ("INSERT INTO cfg SET report_password = 'my-password' AS new "
             "ON DUPLICATE KEY UPDATE n = new.n;",
             "INSERT INTO cfg SET report_password = '[redacted]' AS new "
             "ON DUPLICATE KEY UPDATE n = new.n;"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'dev-password'; "
             "GRANT SELECT ON app.* TO 'app'@'%';",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]'; "
             "GRANT SELECT ON app.* TO 'app'@'%';"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'admin.password'; SELECT 1;",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]'; SELECT 1;"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'ops/password'; SELECT 1;",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]'; SELECT 1;"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'my password='; SELECT 1;",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]'; SELECT 1;"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'use identified by '; SELECT 1;",
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]'; SELECT 1;"),
            ("CHANGE MASTER TO MASTER_PASSWORD = 'my-password'; SELECT 1;",
             "CHANGE MASTER TO MASTER_PASSWORD = '[redacted]'; SELECT 1;"),
            ("SET GLOBAL wsrep_sst_auth = CONCAT('u:', 'my password='); SELECT 1;",
             "SET GLOBAL wsrep_sst_auth = [redacted]; SELECT 1;"),
            ("-- lab setup\n"
             "CREATE USER 'app'@'%' IDENTIFIED BY 'app password';\n"
             "GRANT SELECT, INSERT ON shop.* TO 'app'@'%';\n"
             "SET GLOBAL wsrep_sst_auth = 'sstuser:password';\n"
             "CREATE TABLE shop.orders (id INT PRIMARY KEY, status VARCHAR(16));\n"
             "INSERT INTO shop.orders VALUES (1, 'open');\n"
             "SELECT COUNT(*) FROM shop.orders WHERE status = 'open';\n",
             "-- lab setup\n"
             "CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]';\n"
             "GRANT SELECT, INSERT ON shop.* TO 'app'@'%';\n"
             "SET GLOBAL wsrep_sst_auth = '[redacted]';\n"
             "CREATE TABLE shop.orders (id INT PRIMARY KEY, status VARCHAR(16));\n"
             "INSERT INTO shop.orders VALUES (1, 'open');\n"
             "SELECT COUNT(*) FROM shop.orders WHERE status = 'open';\n"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw[:60]):
                self.assertEqual(dbops.redact(raw), expected)

    def test_r352_swallowed_quote_extension_updates_end_quote(self):
        # Extending a swallowed quote must record the quote that produced the
        # new end so a subsequent merged group re-extends the right delimiter.
        cases = (
            "CHANGE MASTER TO MASTER_PASSWORD = 'a IDENTIFIED BY \"b'c\" d IDENTIFIED BY \"e'f\" \"g\" SECRET'",
            "PASSWORD('a IDENTIFIED BY \"b'c\" d IDENTIFIED BY \"e'f\" \"g\" SECRET')",
        )
        for raw in cases:
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn('SECRET', clean, clean)
                self.assertIn('[redacted]', clean)

    def test_r352_charset_introduced_hex_and_bit_literals_redacted(self):
        literals = (
            ("_binary 0x533363723374", "533363723374"),
            ("_utf8mb4 0x533363723374", "533363723374"),
            ("_utf8mb4 X'533363723374'", "533363723374"),
            ("_binary x'533363723374'", "533363723374"),
            ("_binary 0b01110111", "01110111"),
            ("_binary B'01110111'", "01110111"),
        )
        for label, prefix, tail in (
                ('identified_by', 'CREATE USER u IDENTIFIED BY ', ''),
                ('set_password', 'SET PASSWORD = ', ''),
                ('master_password', 'CHANGE MASTER TO MASTER_PASSWORD = ', ''),
                ('report_password', 'INSERT INTO cfg SET report_password = ', ''),
                ('random_replace', 'ALTER USER u IDENTIFIED BY RANDOM PASSWORD REPLACE ', '')):
            for literal, secret in literals:
                with self.subTest(clause=label, literal=literal):
                    raw = prefix + literal + tail + '; SELECT 37'
                    clean = dbops.redact(raw)
                    self.assertNotIn(secret, clean)
                    self.assertIn('[redacted]', clean)
                    self.assertTrue(clean.endswith(tail + '; SELECT 37'), clean)
        ordinary = "SELECT _binary 0x533363723374, _utf8mb4 X'533363723374'"
        self.assertEqual(dbops.redact(ordinary), ordinary)

    def test_r352_followup_pass_closes_parity_and_removed_equals(self):
        # A first-pass replacement that removes an odd quote or '=' must trigger
        # the bounded follow-up pass so later SET PASSWORD and multi-token
        # secret variable assignments are redacted.
        cases = (
            ("parity flip before multi-token secret variable",
             "It didn't work:\nSET PASSWORD FOR app = \"o'brien\";\nwhy can't I\n"
             "SET GLOBAL wsrep_sst_auth = CONCAT('root:', 'S3cr3t');"),
            ("removed '=' inside IDENTIFIED BY unblocks SET PASSWORD",
             "SET PASSWORD FOR `u IDENTIFIED BY 'a=1b' = 'S3cr3t'"),
            ("removed '=' inside PASSWORD() unblocks SET PASSWORD",
             "SET PASSWORD FOR `u PASSWORD('a=1') = 'S3cr3t'"),
            ("broken DELIMITER quote parity after Pass 1 fails closed",
             "DELIMITER $$\nIt didn't work: SET PASSWORD = \"o'brien\" \"$$\n"
             "why can't I SET GLOBAL wsrep_sst_auth = CONCAT('root:', 'S3cr3t')'$$"),
        )
        for label, raw in cases:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean, (label, clean))
                self.assertIn('[redacted]', clean)
        # Valid INSERT ... SET ... AS new stays intact even when an earlier
        # literal triggers the follow-up pass.
        valid_combo = (
            'SET PASSWORD FOR app = "o\'brien";\n'
            "INSERT INTO t SET wsrep_sst_auth = CONCAT('a', 'S3cr3t') AS new "
            "ON DUPLICATE KEY UPDATE c = new.c;"
        )
        clean_combo = dbops.redact(valid_combo)
        self.assertNotIn("o'brien", clean_combo)
        self.assertNotIn('S3cr3t', clean_combo)
        self.assertIn('AS new ON DUPLICATE KEY UPDATE c = new.c;', clean_combo)

    def test_r352_set_password_comment_preceded_introduced_and_hex_values(self):
        # Commented SET PASSWORD with apostrophes plus a later introduced/hex
        # credential must not let the first match skip a real SET PASSWORD value.
        cases = (
            ("N'..' after commented SET PASSWORD",
             "-- SET PASSWORD doesn't work on 5.5\n"
             "SET PASSWORD FOR app = N'S3cr3t';\n"
             "-- replication user's turn\n"
             "CHANGE MASTER TO MASTER_PASSWORD = _binary 0x41424344;",
             "S3cr3t"),
            ("_utf8mb4'..' after commented SET PASSWORD",
             "-- SET PASSWORD doesn't work on 5.5\n"
             "SET PASSWORD FOR app = _utf8mb4'S3cr3t';\n"
             "-- replication user's turn\n"
             "SET PASSWORD FOR repl = _utf8mb4 X'41424344';",
             "S3cr3t"),
            ("0x hex after commented SET PASSWORD",
             "-- SET PASSWORD doesn't work on 5.5\n"
             "SET PASSWORD FOR app = 0x533363723374;\n"
             "-- replication user's turn\n"
             "CHANGE MASTER TO MASTER_PASSWORD = _binary 0x41424344;",
             "533363723374"),
            ("plain later credential control",
             "-- SET PASSWORD doesn't work on 5.5\n"
             "SET PASSWORD FOR app = N'S3cr3t';\n"
             "-- replication user's turn\n"
             "CHANGE MASTER TO MASTER_PASSWORD = 'x';",
             "S3cr3t"),
        )
        for label, raw, secret in cases:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertNotIn(secret, clean, (label, clean))
                self.assertNotIn('41424344', clean, (label, clean))
                self.assertIn('[redacted]', clean)
        # Account-part guard prevents reading '=x\'' inside a literal as a hex
        # introducer and keeps a later secret variable hidden.
        guarded = (
            '{"sql": "\'SET PASSWORD\'SELECT "it\'s"IDENTIFIED BY PASSWORD  '
            "'Zq219254z=x'RANDOM PASSWORD REPLACE ';Zq219255z'SET NAMES utf8mb4, "
            "GLOBAL report_password=FROM_BASE64('S3cr3t' COLLATE utf8mb4_bin)"
        )
        clean_guarded = dbops.redact(guarded)
        self.assertNotIn('S3cr3t', clean_guarded, clean_guarded)
        self.assertNotIn('Zq219254z', clean_guarded, clean_guarded)
        self.assertNotIn('Zq219255z', clean_guarded, clean_guarded)
        # Quoted account containing '=' must not treat b' as a bit introducer.
        acct_eq = "SET PASSWORD FOR 'a=b'@'%' = N'S3cr3t'; SELECT 1;"
        clean_acct_eq = dbops.redact(acct_eq)
        self.assertNotIn('S3cr3t', clean_acct_eq)
        self.assertTrue(clean_acct_eq.endswith('; SELECT 1;'), clean_acct_eq)
        # Introduced hex literal in SET PASSWORD keeps stage 5 so an overlapping
        # earlier-stage PASSWORD(...) span still fails closed through EOF.
        overlap_hex = (
            "SET PASSWORD FOR `u`@`h`= X'5a7134373734337a''PASSWORD('-- SET PASSWORD = '=Zq47744z'"
            "SET s3_secret_key=UNHEX('S3cr3t)"
        )
        clean_overlap_hex = dbops.redact(overlap_hex)
        self.assertNotIn('S3cr3t', clean_overlap_hex, clean_overlap_hex)
        self.assertNotIn('5a7134373734337a', clean_overlap_hex, clean_overlap_hex)

    def test_r352_custom_delimiter_prefix_before_bad_tail_hides_glued_set(self):
        # Clean custom boundaries before the first bad/unclosed unit still
        # separate glued statements like 1$$SET while failing closed on any
        # secret value that reaches a boundary.
        cases = (
            ("glued $$SET with unclosed tail (short)",
             "DELIMITER $$\nSELECT 1$$SET GLOBAL wsrep_sst_auth = CONCAT('root:', 'S3cr3t')$$\nSELECT 'oops"),
            ("glued $$SET with FOR UPDATE and unclosed tail",
             "DELIMITER $$\nSELECT 1$$SET GLOBAL wsrep_sst_auth = CONCAT('root:', 'S3cr3t')$$\n"
             "SELECT 2 FOR UPDATE$$\nSELECT 'oops$$\n"),
            ("escaped newline before IDENTIFIED and later client command",
             "DELIMITER $$\nSET GLOBAL report_password = 'first'$$\nSELECT 1 FOR UPDATE$$\n"
             'ConnectorError("ALTER USER u\\nIDENTIFIED BY \'S3cr3t\'")$$\n\\! echo done\n'),
            ("continuation comma after SET before bad tail still fails closed",
             "DELIMITER $$\nSET @x = 1$$\n, wsrep_sst_auth = CONCAT('root:', 'S3cr3t')$$\nSELECT 'oops"),
        )
        for label, raw in cases:
            with self.subTest(case=label):
                clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean, (label, clean))
                self.assertIn('[redacted]', clean)

    def test_r352_secret_variable_boundaries_skips_splitting_without_delimiter_command(self):
        # The word 'delimiter' inside a comment, string, or reset-to-semicolon
        # command must not invoke split_statements.
        no_split_cases = (
            "-- delimiter\nSET wsrep_sst_auth = 'S3cr3t';",
            "/* delimiter */\nSET wsrep_sst_auth = 'S3cr3t';",
            "SELECT 'delimiter'; SET wsrep_sst_auth = 'S3cr3t';",
            "DELIMITER ;\nSET wsrep_sst_auth = 'S3cr3t';",
            "-- delimiter\n" + ";/*! " * 1000 + " */" + "/* */" * 20000 + "\nSET wsrep_sst_auth = 'S3cr3t';",
        )
        for raw in no_split_cases:
            with self.subTest(raw=raw[:40]):
                with mock.patch.object(dbops, 'split_statements',
                                       side_effect=AssertionError('needless split_statements')):
                    self.assertEqual(dbops._secret_variable_boundaries(raw), [])
                    clean = dbops.redact(raw)
                self.assertNotIn('S3cr3t', clean)
                self.assertIn("'[redacted]'", clean)

    def test_r352_nested_overlap_redaction_stays_linear(self):
        code = (
            "import time\nfrom myflames import dbops\n"
            "text = 'SET GLOBAL wsrep_sst_auth = CONCAT(' + \"PASSWORD('x'), \" * 8000 + \"'z'); SELECT 1\"\n"
            "began = time.perf_counter()\n"
            "clean = dbops.redact(text)\n"
            "elapsed = time.perf_counter() - began\n"
            "assert \"'x'\" not in clean and clean.endswith('; SELECT 1')\n"
            "print(elapsed)\n")
        try:
            result = subprocess.run([sys.executable, '-c', code],
                cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=_budget(10), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('Nested PASSWORD overlap check exceeded the %s s deadline' % _budget(10))
        self.assertEqual(result.returncode, 0, result.stderr)
        elapsed = float(result.stdout.strip())
        print('R352_NESTED_OVERLAP_8K_TIMING elapsed=%.6fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(1.0))

    def test_r352_tracker_introducer_and_absorption_stay_linear(self):
        # Guard against quadratic tracker scans on hex/bit literals, quadratic
        # introducer backtracking on repeated password_ words, and quadratic
        # list-pop absorption when one swallowed-quote group absorbs many.
        code = (
            "import gc, time\nfrom myflames import dbops\n"
            "shapes = {\n"
            "    'tracker_update_hex': (\n"
            "        'UPDATE c SET s3_secret_key = PASSWORD 0x41 WHERE id = 1;\\n' * 1150,\n"
            "        'UPDATE c SET s3_secret_key = PASSWORD 0x41 WHERE id = 1;\\n' * 4600),\n"
            "    'tracker_identified_hex': (\n"
            "        'SET wsrep_sst_auth = IDENTIFIED BY 0x41;\\n' * 465 + 'x' * 46500,\n"
            "        'SET wsrep_sst_auth = IDENTIFIED BY 0x41;\\n' * 1860 + 'x' * 186000),\n"
            "    'introducer_password_run': (\n"
            "        'SELECT 1 /* ' + 'password_' * 7280 + ' */',\n"
            "        'SELECT 1 /* ' + 'password_' * 29120 + ' */'),\n"
            "    'absorption_pop': (\n"
            "        \"IDENTIFIED BY ' PASSWORD(\\\"a'b\\\" \" + \"PASSWORD 'a';\" * 5000,\n"
            "        \"IDENTIFIED BY ' PASSWORD(\\\"a'b\\\" \" + \"PASSWORD 'a';\" * 20000),\n"
            "}\n"
            "for name, (small, large) in shapes.items():\n"
            "    s_times, l_times = [], []\n"
            "    for value, times in ((small, s_times), (large, l_times)):\n"
            "        for _ in range(3):\n"
            "            gc.collect(); was_enabled = gc.isenabled()\n"
            "            if was_enabled: gc.disable()\n"
            "            try:\n"
            "                t0 = time.perf_counter(); out = dbops.redact(value); times.append(time.perf_counter() - t0)\n"
            "            finally:\n"
            "                if was_enabled: gc.enable()\n"
            "            if value is small: out_s = out\n"
            "            else: out_l = out\n"
            "    if name == 'introducer_password_run':\n"
            "        assert out_s == small and out_l == large\n"
            "    else:\n"
            "        assert '[redacted]' in out_s and '[redacted]' in out_l\n"
            "    ms, ml = min(s_times), min(l_times)\n"
            "    ratio = ml / ms if ms else 0.0\n"
            "    print('%s %.6f %.6f %.2f' % (name, ms, ml, ratio))\n"
        )
        try:
            result = subprocess.run([sys.executable, '-c', code],
                cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=_budget(15), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('Linear redaction timing check exceeded the %s s deadline' % _budget(15))
        self.assertEqual(result.returncode, 0, result.stderr)
        for line in result.stdout.strip().splitlines():
            name, ms, ml, ratio = line.split()
            ms, ml, ratio = float(ms), float(ml), float(ratio)
            print('R352_LINEAR_REDACT_TIMING %s 64k=%.6fs 256k=%.6fs ratio=%.2fx' %
                  (name, ms, ml, ratio), flush=True)
            self.assertLess(ms, _budget(1.0), (name, ms))
            self.assertLess(ml, _budget(1.0), (name, ml))
            if ml < 0.05:
                self.assertLess(ml, 0.05, (name, ms, ml, ratio))
            else:
                self.assertLess(ratio, 8.0, (name, ms, ml, ratio))

    def test_r352_replace_chain_scales_linearly(self):
        # Walking a REPLACE chain once keeps both scans linear across 4x growth
        # (25,000 to 100,000 clauses).
        code = (
            "import gc, time\nfrom myflames import dbops\n"
            "timings = []\n"
            "for clauses in (25000, 100000):\n"
            "    text = \"ALTER USER a IDENTIFIED BY 'n'\" + \" REPLACE 'x'\" * clauses\n"
            "    samples = []\n"
            "    for _ in range(3):\n"
            "        gc.collect(); was_enabled = gc.isenabled()\n"
            "        if was_enabled: gc.disable()\n"
            "        try:\n"
            "            began = time.process_time()\n"
            "            clean = dbops.redact(text)\n"
            "            samples.append(time.process_time() - began)\n"
            "        finally:\n"
            "            if was_enabled: gc.enable()\n"
            "    timings.append(min(samples))\n"
            "    assert \"'x'\" not in clean and \"'n'\" not in clean\n"
            "    assert clean.count('[redacted]') == clauses + 1\n"
            "print(timings[0], timings[1])\n")
        try:
            result = subprocess.run([sys.executable, '-c', code],
                cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=_budget(10), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('25,000/100,000-clause REPLACE chain exceeded the %s s deadline' % _budget(10))
        self.assertEqual(result.returncode, 0, result.stderr)
        elapsed_25k, elapsed_100k = (float(value) for value in result.stdout.strip().split())
        self.assertGreater(elapsed_25k, 0.0)
        ratio = elapsed_100k / elapsed_25k
        print('R352_REPLACE_CHAIN_TIMING 25k=%.6fs 100k=%.6fs ratio=%.2fx' %
              (elapsed_25k, elapsed_100k, ratio), flush=True)
        if elapsed_100k < 0.05:
            self.assertLess(elapsed_100k, 0.05, (elapsed_25k, elapsed_100k, ratio))
        else:
            self.assertLess(elapsed_100k, 8.0 * elapsed_25k, (elapsed_25k, elapsed_100k, ratio))
        self.assertLess(elapsed_100k, _budget(5.0), (elapsed_25k, elapsed_100k, ratio))

    def test_r352_nested_insert_alias_scan_stays_linear_on_400kb(self):
        # Each nested AS can match the row-alias suffix, but none can end the
        # outer value. Scanning its ever-growing prefix at each AS is quadratic.
        code = (
            "import time\nfrom unittest import mock\nfrom myflames import dbops\n"
            "size = 400 * 1024\n"
            "prefix = 'INSERT INTO t SET wsrep_sst_auth = ('\n"
            "suffix = '); SELECT 1'\n"
            "unit = 'alias_private AS x ON DUPLICATE KEY UPDATE '\n"
            "copies, padding = divmod(size - len(prefix) - len(suffix), len(unit))\n"
            "value = prefix + unit * copies + ' ' * padding + suffix\n"
            "assert len(value) == size\n"
            "with mock.patch.object(dbops, '_SET_ROW_ALIAS', wraps=dbops._SET_ROW_ALIAS) as row_alias:\n"
            "    with mock.patch.object(dbops, '_SET_ALIAS_VALUE', wraps=dbops._SET_ALIAS_VALUE) as alias_value:\n"
            "        began = time.monotonic()\n"
            "        clean = dbops.redact(value)\n"
            "        elapsed = time.monotonic() - began\n"
            "        assert row_alias.match.call_count == 0, row_alias.match.call_count\n"
            "        assert alias_value.fullmatch.call_count == 0, alias_value.fullmatch.call_count\n"
            "assert clean == 'INSERT INTO t SET wsrep_sst_auth = [redacted]; SELECT 1', clean[:200]\n"
            "print(elapsed)\n")
        try:
            result = subprocess.run([sys.executable, '-c', code],
                cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
        except subprocess.TimeoutExpired:
            self.fail('Nested INSERT aliases exceeded the %s s deadline for 400 KB' % _budget(5))
        self.assertEqual(result.returncode, 0, result.stderr)
        elapsed = float(result.stdout.strip())
        print('R352_NESTED_ALIAS_TIMING bytes=409600 elapsed=%.6fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(1))

    def test_r352_keyword_guards_preserve_mixed_case_and_unicode_redaction(self):
        cases = (
            ("alter user u iDeNtIfIeD by 'guard-private'", "guard-private"),
            ("alter user u IDENT\u0130FIED by 'guard-private'", "guard-private"),
            ("WITH auth_plugin uSiNg 'guard-private'", "guard-private"),
            ("VIA auth_plugin U\u017fING 'guard-private'", "guard-private"),
            ("OLD_pAsSwOrD('guard-private')", "guard-private"),
            ("PA\u017fSWORD('guard-private')", "guard-private"),
            ("set pAsSwOrD for 'u=;name'@'%' = 'guard-private'", "guard-private"),
            ("source_PaSsWoRd = 'guard-private'", "guard-private"),
            ("RANDOM PASSWORD rEpLaCe 'guard-private'", "guard-private"),
            ("IDENTIFIED BY 'new-private' REPLACE 'guard-private'", "guard-private"),
            ("AS 0X41424344", "0X41424344"),
            ("Variable 'wsrep_sst_auth' can't be set to the value of 'guard-private'", "guard-private"),
            ('MYSQL://u:guard-private@db', 'guard-private'),
        )
        for raw, private in cases:
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn(private, clean)
                self.assertIn('[redacted]', clean)
        # The connection password must still be removed even if no syntax
        # keyword occurs, including its SQL-escaped spelling.
        self.assertEqual(dbops.redact("SELECT 'own''private'", password="own'private"),
                         "SELECT '[redacted]'")

    def test_r352_editor_megabyte_redaction_speed_budget(self):
        import statistics
        import time

        unit = ("-- Inspect recent orders and the customers who placed them.\n"
                "SELECT o.id, o.created_at, o.total, c.name\n"
                "FROM orders AS o JOIN customers AS c ON c.id = o.customer_id\n"
                "WHERE o.status = 'open' AND o.total > 25\n"
                "ORDER BY o.created_at DESC LIMIT 100;\n"
                "SET SESSION max_execution_time = 1000;\n")
        medians = {}
        for shape, suffix, budget in (
                ('without_secret_name', '', 1.5),
                ('with_secret_name', "SET GLOBAL wsrep_sst_auth = 'benchmark-private';\n", 4.0)):
            with self.subTest(shape=shape):
                size = 1024 * 1024
                copies, padding = divmod(size - len(suffix), len(unit))
                raw = unit * copies + ' ' * padding + suffix
                expected = raw.replace('benchmark-private', '[redacted]')
                timings = []
                for _ in range(3):
                    began = time.monotonic()
                    clean = dbops.redact(raw)
                    timings.append(time.monotonic() - began)
                    self.assertEqual(clean, expected)
                elapsed = statistics.median(timings)
                medians[shape] = elapsed
                print('R352_EDITOR_BUDGET %s bytes=%d median=%.6fs budget=%.3fs samples=%s' %
                      (shape, size, elapsed, budget,
                       ','.join('%.6f' % value for value in timings)), flush=True)
                self.assertLess(elapsed, _budget(budget))
        with_secret = medians['with_secret_name']
        without_secret = medians['without_secret_name']
        ratio = without_secret / with_secret if with_secret else float('inf')
        print('R352_EDITOR_BUDGET ratio=%.4f limit=0.4000 without=%.6fs with=%.6fs' %
              (ratio, without_secret, with_secret), flush=True)
        self.assertLessEqual(without_secret, 0.40 * with_secret)

    def test_r352_dropped_eof_phantom_never_skips_later_credential_scans(self):
        cases = (
            ("CREATE USER app IDENTIFIED BY \"dev-password\";\n"
             "CHANGE MASTER TO MASTER_USER='repl', MASTER_PASSWORD='S3cr3t';\n",
             ("dev-password", "S3cr3t"),
             "CREATE USER app IDENTIFIED BY \"[redacted]\";\n"
             "CHANGE MASTER TO MASTER_USER='repl', MASTER_PASSWORD='[redacted]';\n"),
            ("ALTER USER 'root'@'localhost' IDENTIFIED BY 'Root-Password';\n"
             "CHANGE REPLICATION SOURCE TO SOURCE_USER=\"repl\", SOURCE_PASSWORD=\"S3cr3t\";\n",
             ("Root-Password", "S3cr3t"),
             "ALTER USER 'root'@'localhost' IDENTIFIED BY '[redacted]';\n"
             "CHANGE REPLICATION SOURCE TO SOURCE_USER=\"repl\", SOURCE_PASSWORD=\"[redacted]\";\n"),
            ("SET PASSWORD = \"a password\"; START REPLICA PASSWORD='S3cr3t'",
             ("a password", "S3cr3t"),
             "SET PASSWORD = \"[redacted]\"; START REPLICA PASSWORD='[redacted]'"),
            ("ALTER USER u IDENTIFIED BY 'x-password';\n"
             "CHANGE MASTER TO MASTER_PASSWORD = _binary 0x533363723374;\n",
             ("x-password", "533363723374"),
             "ALTER USER u IDENTIFIED BY '[redacted]';\n"
             "CHANGE MASTER TO MASTER_PASSWORD = '[redacted]';\n"),
            ("CREATE CACHE FROM SELECT * FROM users WHERE password = \"x password\" AND api_password = 'S3cr3t'",
             ("x password", "S3cr3t"),
             "CREATE CACHE FROM SELECT * FROM users WHERE password = \"[redacted]\" AND api_password = '[redacted]'"),
        )
        for raw, secrets, expected in cases:
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                for secret in secrets:
                    self.assertNotIn(secret, clean)
                self.assertEqual(clean, expected)

    def test_r352_set_password_introduced_value_does_not_skip_inner_assignment(self):
        junk = "x " * 300
        for raw in (
            "SET PASSWORD = N'abc SET PASSWORD FOR " + junk + "= 'S3cr3t'",
            "SET PASSWORD FOR u@h = _utf8mb4'abc SET PASSWORD FOR " + junk + "= 'S3cr3t'",
        ):
            with self.subTest(raw=raw[:50]):
                clean = dbops.redact(raw)
                self.assertNotIn("S3cr3t", clean)
                self.assertIn("[redacted]", clean)
        normal = "SET PASSWORD FOR u@h = N'my-secret'; SELECT 1;"
        self.assertEqual(dbops.redact(normal), "SET PASSWORD FOR u@h = '[redacted]'; SELECT 1;")

    def test_r352_custom_delimiter_inside_parentheses_keeps_hiding(self):
        malformed = "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = CONCAT('a'$$\n, 'S3cr3t')$$\n"
        clean = dbops.redact(malformed)
        self.assertNotIn("S3cr3t", clean)
        self.assertIn("[redacted]", clean)
        valid = "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = CONCAT('a', 'S3cr3t')$$\nSELECT 1$$\n"
        self.assertEqual(
            dbops.redact(valid),
            "DELIMITER $$\nSET GLOBAL wsrep_sst_auth = [redacted]$$\nSELECT 1$$\n",
        )

    def test_r352_set_password_malformed_backslash_quote_stays_linear(self):
        for raw, secret in (
            ("SET PASSWORD FOR 'a=b'@'%' = N'S3cr3t'", "S3cr3t"),
            ("SET PASSWORD\\'x = 'S3cr3t'", "S3cr3t"),
            ("SET PASSWORD\\n = N'S3cr3t'", "S3cr3t"),
            ("SET PASSWORD " + "a" * 500 + " = N'S3cr3t'", "S3cr3t"),
        ):
            with self.subTest(raw=raw[:40]):
                clean = dbops.redact(raw)
                self.assertNotIn(secret, clean)
                self.assertIn("[redacted]", clean)
        for label, unit in (
            ("sq", "SET PASSWORD\\'x "),
            ("dq", 'SET PASSWORD\\"x '),
            ("sq_eq", "SET PASSWORD\\'x = "),
            ("dq_eq", 'SET PASSWORD\\"x = '),
        ):
            with self.subTest(label=label):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "unit = " + repr(unit) + "\n"
                    "s64 = unit * (65536 // len(unit)) + '='\n"
                    "s256 = unit * (262144 // len(unit)) + '='\n"
                    "t0 = time.monotonic(); dbops.redact(s64); d64 = time.monotonic() - t0\n"
                    "t0 = time.monotonic(); dbops.redact(s256); d256 = time.monotonic() - t0\n"
                    "print('%.6f %.6f' % (d64, d256))\n"
                )
                result = subprocess.run(
                    [sys.executable, '-c', code],
                    cwd=str(Path(__file__).resolve().parent.parent),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_budget(10),
                    universal_newlines=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                d64, d256 = (float(x) for x in result.stdout.strip().split())
                self.assertLess(d64, _budget(1.0))
                self.assertLess(d256, _budget(2.0))

    def test_r352_hex_and_bit_literals_require_word_boundary(self):
        for raw in (
            "SOURCE_PASSWORD = 0x533363723374PASSWORD='S3cr3t'",
            "CHANGE MASTER TO MASTER_PASSWORD = 0x4142SOURCE_PASSWORD = 'S3cr3t'",
            "SOURCE_PASSWORD = 0b0101PASSWORD='S3cr3t'",
            "SET PASSWORD = 0x533363723374PASSWORD='S3cr3t'",
        ):
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn("S3cr3t", clean)
                self.assertIn("[redacted]", clean)
        for raw, secret in (
            ("SET PASSWORD = 0x533363723374;", "533363723374"),
            ("SET PASSWORD = 0b01010101;", "01010101"),
            ("ALTER USER u IDENTIFIED BY _binary 0x533363723374;", "533363723374"),
            ("DELIMITER $$\nSET PASSWORD FOR u@h = 0x533363723374$$\n", "533363723374"),
        ):
            with self.subTest(valid=raw):
                clean = dbops.redact(raw)
                self.assertNotIn(secret, clean)
                self.assertIn("[redacted]", clean)

    def test_r352_valid_sql_continuations_and_introducers_preserve_tail(self):
        preserved = (
            ("DELIMITER $$\nALTER USER u IDENTIFIED BY 'dev-password'$$\nSELECT 1$$\n",
             "DELIMITER $$\nALTER USER u IDENTIFIED BY '[redacted]'$$\nSELECT 1$$\n"),
            ("DELIMITER //\nCREATE USER u IDENTIFIED BY 'dev-password' //\nSELECT 1//\n",
             "DELIMITER //\nCREATE USER u IDENTIFIED BY '[redacted]' //\nSELECT 1//\n"),
            ("ALTER USER u IDENTIFIED BY 'dev-password' PASSWORD_LOCK_TIME 3; SELECT 1;",
             "ALTER USER u IDENTIFIED BY '[redacted]' PASSWORD_LOCK_TIME 3; SELECT 1;"),
            ("CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY 'dev-password' DATA DIRECTORY = '/d'; SELECT 1;",
             "CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY '[redacted]' DATA DIRECTORY = '/d'; SELECT 1;"),
            ("CREATE TABLE t (a INT) PASSWORD = 'dev-password' INDEX DIRECTORY = '/i' ENGINE=InnoDB; SELECT 1;",
             "CREATE TABLE t (a INT) PASSWORD = '[redacted]' INDEX DIRECTORY = '/i' ENGINE=InnoDB; SELECT 1;"),
            ("CREATE TABLE t (a INT) DATA DIRECTORY = '/x'; "
             "ALTER USER u IDENTIFIED BY 'dev-password' DISCARD OLD PASSWORD; SELECT 1;",
             "CREATE TABLE t (a INT) DATA DIRECTORY = '/x'; "
             "ALTER USER u IDENTIFIED BY '[redacted]' DISCARD OLD PASSWORD; SELECT 1;"),
            ("START REPLICA USER='r' PASSWORD='dev-password' DEFAULT_AUTH='caching_sha2_password' "
             "PLUGIN_DIR='/p'; SELECT 1;",
             "START REPLICA USER='r' PASSWORD='[redacted]' DEFAULT_AUTH='caching_sha2_password' "
             "PLUGIN_DIR='/p'; SELECT 1;"),
            ("ALTER USER u ADD 2 FACTOR IDENTIFIED BY 'dev-password' ADD 3 FACTOR IDENTIFIED BY 'S3cr3t'; SELECT 1;",
             "ALTER USER u ADD 2 FACTOR IDENTIFIED BY '[redacted]' ADD 3 FACTOR IDENTIFIED BY '[redacted]'; SELECT 1;"),
            ("/*!80000 CREATE USER u IDENTIFIED BY 'dev-password' */; SELECT 1;",
             "/*!80000 CREATE USER u IDENTIFIED BY '[redacted]' */; SELECT 1;"),
            ("SET GLOBAL wsrep_sst_auth = N'sst:password'; SELECT 1;",
             "SET GLOBAL wsrep_sst_auth = [redacted]; SELECT 1;"),
            ("SET GLOBAL wsrep_sst_auth = _utf8mb4'sst:password'; SELECT 1;",
             "SET GLOBAL wsrep_sst_auth = [redacted]; SELECT 1;"),
            ("SET GLOBAL wsrep_sst_auth = _utf8mb4 'sst:password'; SELECT 1;",
             "SET GLOBAL wsrep_sst_auth = [redacted]; SELECT 1;"),
        )
        for raw, expected in preserved:
            with self.subTest(preserved=raw):
                self.assertEqual(dbops.redact(raw), expected)
        # 3.7.0 (PW5): a literal that ends in a credential word, closes under
        # both quote readings and is followed by white space, a comma, a
        # parenthesis, a semicolon or the end opens no value, so the text after
        # it is kept (before, stored copies lost it). The value itself stays
        # hidden. Any other character after the quote ('dev-password'$$) still
        # cuts the tail below: an unproven delimiter fails closed.
        for raw, expected in (
            ("ALTER USER u IDENTIFIED BY 'a' REPLACE 'old-password'; SELECT 1;",
             "ALTER USER u IDENTIFIED BY '[redacted]' REPLACE '[redacted]'; SELECT 1;"),
            ("INSERT INTO notes VALUES (1, 'reset the password'); SELECT 1;",
             "INSERT INTO notes VALUES (1, 'reset the password'); SELECT 1;"),
        ):
            with self.subTest(kept=raw[:60]):
                self.assertEqual(dbops.redact(raw), expected)
        # Fail-closed rules remain intact for unproven delimiters and cut or
        # unbalanced overlaps.
        for raw, forbidden in (
            ("ALTER USER u IDENTIFIED BY 'dev-password'$$ SELECT 'S3cr3t'", "S3cr3t"),
            ("CREATE USER app IDENTIFIED BY X'2c48;ALTER USER u IDENTIFIED BY ',S3cr3t,x;SELECT 1", "S3cr3t"),
            ('DELIMITER $$\nSET CHARACTER SET utf8mb4$$\nSET PERSIST_ONLY report_password :=  "a\\\\$$\n'
             'ALTER USER \'\'@\'localhost\' IDENTIFIED WITH ed25519  AS ";S3cr3t-T', "S3cr3t"),
            ('SELECT `a` FROM `b`;\n\nCREATE USER\n\'SET PASSWORD\'@localhost\nIDENTIFIED  BY\n  ")x ;\n\n'
             '{"action": "run", "sql": "SET\\r\\n@@GLOBAL.WSREP_SST_AUTH\\r\\n= \')S3cr3t;y\'", "ok": false};\n\n',
             "S3cr3t"),
            ("DELIMITER $$\nUPDATE cfg SET s3_secret_key = \"a\" WHERE$$\n"
             "ALTER USER u IDENTIFIED BY 'x' REPLACE/**/'S3cr3t'", "S3cr3t"),
            ("'a\\'IDENTIFIED BY 'SET SET GLOBAL wsrep_sst_auth = 'b';\n"
             "CREATE USER u IDENTIFIED WITH 'p''q' BY 'S3cr3t';\n", "S3cr3t"),
        ):
            with self.subTest(fail_closed=raw[:60]):
                clean = dbops.redact(raw)
                self.assertNotIn(forbidden, clean)

    def test_r352_balanced_backslash_reading_never_drops_credential_under_nobs(self):
        for secret in ("Union-S3cr3t", "Default!S3cr3t", ";S3cr3t"):
            raw = (
                "INSERT INTO notes VALUES (1, 'don\\'t forget');\n"
                "START REPLICA USER='repl-password' PASSWORD='" + secret + "';\n"
                "INSERT INTO notes VALUES (2, 'it\\'s done');"
            )
            with self.subTest(secret=secret):
                clean = dbops.redact(raw)
                self.assertNotIn("S3cr3t", clean)
                self.assertNotIn(secret, clean)
                self.assertIn("[redacted]", clean)

    def test_r352_nested_earlier_stage_in_phantom_fails_closed(self):
        for raw in (
            "CREATE USER 'SET PASSWORD'@localhost IDENTIFIED BY \";\" x = 'S3cr3t'",
            "CREATE USER 'SET PASSWORD'@localhost IDENTIFIED BY \"a=b\" x = 'S3cr3t'",
        ):
            with self.subTest(raw=raw):
                clean = dbops.redact(raw)
                self.assertNotIn("S3cr3t", clean)
                self.assertIn("[redacted]", clean)

    def test_url_password_containing_at_redacts_to_last_authority_at(self):
        scheme = 'mysql:' + '//'

        # Case 1: single "@" inside password.
        url1 = scheme + 'u' + ':' + 'Pr0d' + '@' + 'Tail99' + '@h/db'
        expected1 = scheme + 'u:' + dbops.REDACTED + '@h/db'
        clean1 = dbops.redact(url1)
        self.assertEqual(clean1, expected1)
        for piece in ('Pr0d', 'Tail99'):
            self.assertNotIn(piece, clean1)

        # Case 2: multiple "@" characters inside password, with host port and path.
        url2 = scheme + 'admin' + ':' + 'a' + '@' + 'b' + '@' + 'c' + '@db.internal:3306/app'
        expected2 = scheme + 'admin:' + dbops.REDACTED + '@db.internal:3306/app'
        clean2 = dbops.redact(url2)
        self.assertEqual(clean2, expected2)
        for piece in ('a' + '@' + 'b', 'b' + '@' + 'c', '@' + 'c'):
            self.assertNotIn(piece, clean2)

        # Case 3: two URLs in one string; last-"@" stays inside each URL across whitespace and quotes.
        first = scheme + 'u' + ':' + 'pw' + '@' + 'h1'
        second = scheme + 'v' + ':' + 'p' + '@' + 'q' + '@h2/d'
        expected_first = scheme + 'u:' + dbops.REDACTED + '@h1'
        expected_second = scheme + 'v:' + dbops.REDACTED + '@h2/d'
        clean3 = dbops.redact('x ' + first + ' y ' + second)
        self.assertEqual(clean3, 'x ' + expected_first + ' y ' + expected_second)
        for piece in ('pw', 'p' + '@' + 'q', '@' + 'q', 'p' + '@'):
            self.assertNotIn(piece, clean3)
        self.assertIn('@h1', clean3)
        self.assertIn('@h2/d', clean3)
        for quote in ("'", '"', '`'):
            with self.subTest(quote=quote):
                wrapped = quote + first + quote + ',' + quote + second + quote
                clean_wrapped = dbops.redact(wrapped)
                self.assertEqual(clean_wrapped,
                                 quote + expected_first + quote + ',' + quote + expected_second + quote)
                for piece in ('pw', 'p' + '@' + 'q', '@' + 'q', 'p' + '@'):
                    self.assertNotIn(piece, clean_wrapped)

        # Case 4: "@" in query string after "/" stays outside the authority.
        url4 = scheme + 'u' + ':' + 'pw' + '@h/db?x=a@b'
        clean4 = dbops.redact(url4)
        self.assertEqual(clean4, scheme + 'u:' + dbops.REDACTED + '@h/db?x=a@b')
        self.assertNotIn('pw', clean4)
        self.assertIn('@h/db?x=a@b', clean4)

        # Case 5: case-1 URL in single quotes, with "jdbc:" prefix, and with "2*" prefix.
        for before, after in (("'", "'"), ('jdbc:', ''), ('2*', '')):
            with self.subTest(before=before, after=after):
                clean5 = dbops.redact(before + url1 + after)
                self.assertEqual(clean5, before + expected1 + after)
                for piece in ('Pr0d', 'Tail99'):
                    self.assertNotIn(piece, clean5)
        quoted_no_path = "'" + scheme + 'u' + ':' + 'Pr0d' + '@' + 'Tail99' + "@h'"
        clean_quoted_no_path = dbops.redact(quoted_no_path)
        self.assertEqual(clean_quoted_no_path, "'" + scheme + 'u:' + dbops.REDACTED + "@h'")
        for piece in ('Pr0d', 'Tail99'):
            self.assertNotIn(piece, clean_quoted_no_path)

    def test_url_at_redaction_stays_linear_on_400kb_inputs(self):
        for shape in ('repeated_urls', 'at_run'):
            with self.subTest(shape=shape):
                code = (
                    "import time\nfrom myflames import dbops\n"
                    "n = 400 * 1024\n"
                    "scheme = 'mysql:' + '//'\n"
                    "prefix = scheme + 'a' + ':'\n"
                    "shape = " + repr(shape) + "\n"
                    "if shape == 'repeated_urls':\n"
                    "    unit = prefix + 'b' + '@' + 'h/'\n"
                    "    value = (unit * (n // len(unit) + 1))[:n]\n"
                    "else:\n"
                    "    value = prefix + '@' * (n - len(prefix))\n"
                    "assert len(value) == n, len(value)\n"
                    "began = time.monotonic()\n"
                    "clean = dbops.redact(value)\n"
                    "elapsed = time.monotonic() - began\n"
                    "if shape == 'repeated_urls':\n"
                    "    assert (':' + 'b' + '@') not in clean\n"
                    "    assert clean.startswith(prefix + dbops.REDACTED + '@h/')\n"
                    "else:\n"
                    "    assert clean == prefix + dbops.REDACTED + '@'\n"
                    "print(elapsed)\n")
                result = subprocess.run([sys.executable, '-c', code],
                    cwd=str(Path(__file__).resolve().parent.parent), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=_budget(5), universal_newlines=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                elapsed = float(result.stdout.strip())
                print('URL_AT_TIMING %s %.6fs' % (shape, elapsed), flush=True)
                self.assertLess(elapsed, _budget(1))

    def test_hex_hashes(self):
        text = ("CREATE USER `a`@`%` IDENTIFIED WITH 'caching_sha2_password' AS "
                "0x244124303041242A493F2F2725193549337A REQUIRE NONE")
        self.assertEqual(dbops.redact(text), "CREATE USER `a`@`%` IDENTIFIED WITH 'caching_sha2_password' AS "
                                             "'[redacted]' REQUIRE NONE")
        self.assertNotIn('0x2441', dbops.redact('ERROR near AS 0x2441ABCD'))
        # A quoted plugin name ending in "password" is not a PASSWORD option (it used to swallow the rest).
        text = "CREATE USER `r`@`%` IDENTIFIED WITH 'caching_sha2_password' REQUIRE NONE ACCOUNT LOCK"
        self.assertEqual(dbops.redact(text), text)

    def test_secrets(self):
        cases = {
            "CREATE USER 'u'@'%' IDENTIFIED BY 's3cret'": "CREATE USER 'u'@'%' IDENTIFIED BY '[redacted]'",
            "ALTER USER u IDENTIFIED WITH caching_sha2_password BY 'new' REPLACE 'old'":
                "ALTER USER u IDENTIFIED WITH caching_sha2_password BY '[redacted]' REPLACE '[redacted]'",
            "CREATE USER u IDENTIFIED WITH mysql_native_password AS '*ABCD'":
                "CREATE USER u IDENTIFIED WITH mysql_native_password AS '[redacted]'",
            "CREATE USER u IDENTIFIED BY PASSWORD '*94BD'": "CREATE USER u IDENTIFIED BY PASSWORD '[redacted]'",
            "CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('pw')":
                "CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('[redacted]')",
            "SET PASSWORD FOR 'u'@'h' = PASSWORD('x1')": "SET PASSWORD FOR 'u'@'h' = PASSWORD('[redacted]')",
            "SET PASSWORD = 'plain'": "SET PASSWORD = '[redacted]'",
            "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='p4', SOURCE_HOST='h'":
                "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='[redacted]', SOURCE_HOST='h'",
            'CHANGE MASTER TO MASTER_PASSWORD = "p4"': 'CHANGE MASTER TO MASTER_PASSWORD = "[redacted]"',
            "START REPLICA USER='r' PASSWORD='rp'": "START REPLICA USER='r' PASSWORD='[redacted]'",
            "CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY 'cl'":
                "CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY '[redacted]'",
            "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'r', PASSWORD 'f', HOST 'h')":
                "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'r', PASSWORD '[redacted]', HOST 'h')",
            "ALTER USER u IDENTIFIED BY 'a\\'b' ": "ALTER USER u IDENTIFIED BY '[redacted]' ",
            "IDENTIFIED BY 'never closed": "IDENTIFIED BY '[redacted]'",
            'SELECT 1': 'SELECT 1',
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(dbops.redact(text), expected)

    def test_random_password_replace_redacted_without_explicit_secret(self):
        prefix = 'ALTER USER u IDENTIFIED BY RANDOM PASSWORD REPLACE '
        for literal in ("'old_secret'", "'old''secret'", '"old_secret"', "'unfinished"):
            with self.subTest(literal=literal):
                self.assertEqual(dbops.redact(prefix + literal), prefix + literal[0] + '[redacted]' + literal[0])
        statement = "SELECT REPLACE(value, 'old', 'new') FROM t"
        self.assertEqual(dbops.redact(statement), statement)

    def test_connection_password_anywhere(self):
        self.assertEqual(dbops.redact("Access denied for hunter2 ('hunter2')", 'hunter2'),
                         "Access denied for [redacted] ('[redacted]')")
        self.assertEqual(dbops.redact("x 'it''s' y it\\'s", "it's"), "x '[redacted]' y [redacted]")
        self.assertIsNone(dbops.redact(None))
        self.assertEqual(dbops.redact_value({'a': ['pw is pw1'], 'password': 'pw1', 'n': 3}, 'pw1'),
                         {'a': ['pw is [redacted]'], 'n': 3})

    def test_r352_redaction_speed_guards_preserve_edge_cases(self):
        # Fast outside-SET and anchored inventory-literal scans must stay
        # identical to full token walks on symbol/comment joins, $-prefixed
        # SET words, prefix overlaps and post-pass REPLACE chains.
        cases = (
            ("SELECT $SET GLOBAL wsrep_sst_auth = 'S3cr3t'",
             "SELECT $SET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("SELECT \\$SET GLOBAL wsrep_sst_auth = 'S3cr3t' tail",
             "SELECT \\$SET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("IDENTIFIED BY \\# it's\n\\SET GLOBAL wsrep_sst_auth = 'S3cr3t' */",
             "IDENTIFIED BY \\# it's\n\\SET GLOBAL wsrep_sst_auth = '[redacted]' */"),
            ("SELECT :=# it's\nSET GLOBAL wsrep_sst_auth = 'S3cr3t'",
             "SELECT :=# it's\nSET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("SELECT :# it's\nSET GLOBAL wsrep_sst_auth = 'S3cr3t'",
             "SELECT :# it's\nSET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("SELECT --- it's\nSET GLOBAL wsrep_sst_auth = 'S3cr3t'",
             "SELECT --- it's\nSET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ("DELIMITER END\nSELECT 1ENDSET GLOBAL wsrep_sst_auth = 'S3cr3t'END\nSELECT 'oops",
             "DELIMITER END\nSELECT 1ENDSET GLOBAL wsrep_sst_auth = '[redacted]'"),
            ('x@@GLOBAL."wsrep_sst_auth" = \'S3cr3t\'',
             'x@@GLOBAL."wsrep_sst_auth" = \'[redacted]\''),
            ("myGLOBAL.wsrep_sst_auth = 'S3cr3t'",
             "myGLOBAL.wsrep_sst_auth = '[redacted]'"),
            ('SELECT "foo"wsrep_sst_auth = \'S3cr3t\'',
             'SELECT "foo"wsrep_sst_auth = \'[redacted]\''),
            ('GLOBAL."wsrep_sst_auth = \'S3cr3t\'',
             'GLOBAL."wsrep_sst_auth = \'[redacted]\''),
            ("echo handlersocket_plain_secret_wr := 'S3cr3t'",
             "echo handlersocket_plain_secret_wr := '[redacted]'"),
            ("@@GLOBAL.`telemetry` . `otel_exporter_otlp_logs_headers` = 'S3cr3t'",
             "@@GLOBAL.`telemetry` . `otel_exporter_otlp_logs_headers` = '[redacted]'"),
            ("SET GLOBAL w/**/srep_sst_auth = 'S3cr3t' REPLACE 'OldPw'",
             "SET GLOBAL w/**/srep_sst_auth = '[redacted]'"),
            ("SET PASSWORD = 'S3cr3t' REPLACE 'OldPw'",
             "SET PASSWORD = '[redacted]' REPLACE '[redacted]'"),
            ("SET a = 1\x0cSET GLOBAL wsrep_sst_auth = 'S3cr3t'",
             "SET a = 1\x0cSET GLOBAL wsrep_sst_auth = '[redacted]'"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), expected)

    def test_r352_redaction_speed_security_abuse_cases(self):
        cases = (
            ("SELECT 'ALTER USER u IDENTIFIED WITH caching_sha2_password AS 0x2441' REPLACE 'CurrentPw9'",
             "SELECT 'ALTER USER u IDENTIFIED WITH caching_sha2_password AS [redacted]' REPLACE '[redacted]'"),
            ("'wsrep_sst_auth = 0x41' REPLACE 'OldPw1'",
             "'wsrep_sst_auth = [redacted]' REPLACE '[redacted]'"),
            ("'VIA ed25519 USING 0b0101' REPLACE 'OldPw1'",
             "'VIA ed25519 USING [redacted]' REPLACE '[redacted]'"),
            ("SET GLOBAL s/*!!3*/_secret_key = 'AKIAEXAMPLEKEY'",
             "SET GLOBAL s/*!!3*/_secret_key = '[redacted]'"),
            ("SET GLOBAL s/*!!3*/_secret_key = AKIAEXAMPLEKEY",
             "SET GLOBAL s/*!!3*/_secret_key = [redacted]"),
            ("/*!!12SET GLOBAL wsrep_sst_auth = CONCAT('sst:', 'Hunter2Pw')*/",
             "/*!!12SET GLOBAL wsrep_sst_auth = [redacted]*/"),
            ("/*M!!1SET GLOBAL wsrep_sst_auth = @sst_pw*/",
             "/*M!!1SET GLOBAL wsrep_sst_auth = [redacted]*/"),
            ("SET GLOBAL wsrep_sst_auth = DEFAULT# previous value was sst:Hunter2Pw\n;",
             "SET GLOBAL wsrep_sst_auth = [redacted]\n;"),
            ("SET GLOBAL wsrep_sst_auth = DEFAULT-- note sst:Hunter2Pw",
             "SET GLOBAL wsrep_sst_auth = [redacted]"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dbops.redact(raw), expected)

    def test_error_code(self):
        self.assertEqual(dbops.error_code('mysql client exited 1: ERROR 1095 (HY000) at line 1: x'), 1095)
        self.assertIsNone(dbops.error_code('Lost connection'))

    def test_error_code_reads_only_the_clients_own_error_line(self):
        # The formats the mysql and MariaDB clients print (client/mysql.cc
        # put_info in both families), also behind the myflames wrapper.
        real = (
            ("ERROR 1064 (42000) at line 1: You have an error in your SQL syntax", 1064),
            ("ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/tmp/s' (2)", 2002),
            ("ERROR 1045 (28000): Access denied for user 'u'@'localhost' (using password: YES)", 1045),
            ("ERROR 2003: Cannot connect", 2003),
            ("ERROR 1045: Access denied", 1045),
            ("ERROR 1064 (42000) at line 3 in file: 'load.sql': near 'nope'", 1064),
            ("mysql client exited 1: ERROR 1095 (HY000) at line 1: x", 1095),
            ("mysql client exited 1: ERROR 1045 (28000): Access denied", 1045),
            ("mysqlsh exited 1: ERROR 1045 (28000): Access denied", 1045),
            ("Warning: something\nERROR 3707 (HY000) at line 2: Restart server failed", 3707),
            ("ERROR 1862 (HY000): Your password has expired.", 1862),
            ("The identity check could not run: ERROR 1045 (28000): Access denied for user "
             "'u'@'h' (using password: YES). Review evidence did not come from one identified "
             "server. Nothing was sent. Refresh and review again.", 1045),
            ("Could not complete the sensitive variable change (ERROR 1045) ([redacted]). "
             "Review the variable before retrying.", 1045),
            ("The identity check could not run: ERROR 1045: Access denied for user "
             "'u'@'h' (using password: YES). Review evidence did not come from one "
             "identified server.", 1045),
            # A fake client can drop the colon; the code is still classified,
            # and the text itself is never echoed by the caller.
            ("ERROR 1064 (42000) near 'x' AS 0x414243", 1064),
        )
        for text, expected in real:
            with self.subTest(text=text):
                self.assertEqual(dbops.error_code(text), expected)
        # An error-shaped password or statement text without the client's
        # shape is never a code: the real code wins, and without one there is
        # none.
        fake = (
            ("mysql client exited 1: ERROR 1064 (42000) at line 1: near 'IDENTIFIED BY \"ERROR 1045\"'", 1064),
            ("IDENTIFIED BY 'ERROR 1045'", None),
            ("x ERROR 1045 y", None),
            ("ERROR 1045", None),
            ("ERROR: Access denied for user 'u'@'localhost'", None),
            ("mysql client exited 1: no stderr", None),
            ("Lost connection to MySQL server during query", None),
            ("Query timed out after 30s: SHOW GLOBAL STATUS", None),
            ("mysql client exited 1: ERROR " + "7" * 5000 + ": forged", None),
        )
        for text, expected in fake:
            with self.subTest(text=text[:80]):
                self.assertEqual(dbops.error_code(text), expected)


class OverlappingSpansStayLinear(unittest.TestCase):
    # Bounds: about 0.2 to 0.9 s locally and up to 3.4 s on CI runners for the
    # fixed filter; the quadratic filter took 9.5 to 14.8 s locally.
    """P1c abuse cases: many credential clauses inside one string literal end
    at the same enclosing-string end, so their spans overlap; with a top-level
    comment in the text the span filter (_without_commented_values) must not
    scan each span."""
    SHAPES = {
        # doubled quotes: every clause sits in the first literal and its span runs to the text's end
        'clauses_in_one_literal': "-- c\nIDENTIFIED BY '" + "IDENTIFIED BY ''" * (1000000 // 16),
        # SET PASSWORD matches three patterns per clause; the backslash runs both quote readings
        'set_password_in_one_literal': "-- c\nSET PASSWORD='" + "SET PASSWORD='' " * (500000 // 16) + "\\\\",
        # the two quote readings differ: spans of one reading cross a top-level comment of the other view
        'cross_reading_comment_inside_spans': "'\\' " + "IDENTIFIED BY '' " * (1000000 // 17) + "# c",
        # hex values: the spans hold no quote at all
        'cross_reading_hex_values': "'\\' " + "IDENTIFIED BY 0x41 " * (1000000 // 19) + "# c",
    }

    def test_redact_stays_within_budget(self):
        for name, text in self.SHAPES.items():
            with self.subTest(shape=name):
                began = time.monotonic()
                dbops.redact(text)
                elapsed = time.monotonic() - began
                print('SPAN_FILTER_TIMING %s %d chars %.3fs' % (name, len(text), elapsed), flush=True)
                self.assertLess(elapsed, _budget(6.0))

    def test_autosave_validation_stays_within_budget(self):
        text = self.SHAPES['clauses_in_one_literal']
        began = time.monotonic()
        validate_session_state({"tabs": [{"tab_id": "autosave", "sql": text}]})
        elapsed = time.monotonic() - began
        print('SPAN_FILTER_AUTOSAVE_TIMING %.3fs' % elapsed, flush=True)
        self.assertLess(elapsed, _budget(6.0))

    def test_filter_results_are_unchanged(self):
        # The values the filter keeps and drops, as on fd295314 (O2 cases of the second re-check).
        cases = (
            ("SELECT 'IDENTIFIED BY ' /* c */ , 'abc'; ALTER USER u IDENTIFIED BY /* c */ 'S3cr#t!' -- note",
             None),
            ("INSERT INTO tickets (title, owner) VALUES ('Reset password #4521', 'bob')",
             "INSERT INTO tickets (title, owner) VALUES ('Reset password #4521', 'bob')"),
            ("ALTER USER u IDENTIFIED BY _utf8mb4 /* c */ 'S3cret' /* d */ COLLATE utf8mb4_bin; SELECT 'keep'",
             None),
        )
        for sql, expected in cases:
            with self.subTest(sql=sql):
                out = dbops.redact(sql)
                self.assertNotIn('S3cr', out)
                if expected is not None:
                    self.assertEqual(out, expected)


class TestTargetNotConnected(unittest.TestCase):
    def test_login_refusals_require_no_statement_or_guard_evidence(self):
        from myflames.connector import ConnectorError
        for code in (1045, 1698):
            with self.subTest(code=code):
                text = "ERROR %d (28000): Access denied for user 'app'@'localhost'" % code
                self.assertTrue(dbops.target_not_connected(ConnectorError(text)))
                self.assertFalse(dbops.target_not_connected(ConnectorError(
                    text.replace('(28000):', '(28000) at line 2:'))))
                acknowledged = ConnectorError(text)
                acknowledged.guard_markers = ('myflames_guard_acknowledged',)
                self.assertFalse(dbops.target_not_connected(acknowledged))


class TestConnectionErrorText(unittest.TestCase):
    """Common connection errors lead with plain words and what to check, then
    the client's own error line (libmysql/errmsg.cc and MariaDB
    sql-common/errmsg.c texts)."""

    def test_only_the_client_error_line_counts(self):
        # B31: text shaped like an error (a password, a statement) is not one.
        for text in ("Could not apply: ALTER USER u IDENTIFIED BY 'ERROR 2003 x'",
                     "The note reads ERROR 1045 somewhere", "ERROR 20031 is not a code"):
            with self.subTest(text=text):
                self.assertIsNone(dbops.connection_error_text(text))
        lead = dbops.connection_error_text("mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL "
                                           "server on 'db:3306' (61)")
        self.assertTrue(lead.startswith("Could not connect to the server."), lead)
        self.assertIn("ERROR 2003 (HY000)", lead)

    def test_cannot_connect_mysql_and_mariadb(self):
        mysql = "ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (61)"
        text = dbops.connection_error_text("Could not read the server status: " + mysql)
        self.assertEqual(text, "Could not connect to the server. Check that it is running and that the host "
                               "and port are right. " + mysql)
        # The client wrapper and the reader's context never stack before it.
        self.assertEqual(dbops.connection_error_text("mysql client exited 1: " + mysql), text)
        self.assertNotIn("Could not read", text)
        # MariaDB's client reports a refused TCP connection as 2002.
        maria = "ERROR 2002 (HY000): Can't connect to server on '10.0.0.5' (115)"
        self.assertEqual(dbops.connection_error_text("mysql client exited 1: " + maria),
                         dbops._CANNOT_CONNECT + " " + maria)
        socket = "ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/tmp/mysql.sock' (2)"
        self.assertTrue(dbops.connection_error_text(socket).startswith(
            "Could not connect to the server. Check that it is running and that the socket path is right. ERROR 2002"))

    def test_unknown_host_keeps_the_host_and_a_tunnel_note(self):
        error = "mysql client exited 1: ERROR 2005 (HY000): Unknown MySQL server host 'db.exmaple' (8)\n SSH said: x"
        self.assertEqual(dbops.connection_error_text(error),
                         "Could not find the server's host name. Check the host for a typing error, or use its IP "
                         "address. ERROR 2005 (HY000): Unknown MySQL server host 'db.exmaple' (8) SSH said: x")

    def test_lost_connection_keeps_what_was_being_done(self):
        for code, message in ((2013, "Lost connection to MySQL server during query"),
                              (2006, "MySQL server has gone away"), (2006, "Server has gone away")):
            with self.subTest(code=code, message=message):
                error = "mysql client exited 1: ERROR %d (HY000): %s" % (code, message)
                text = dbops.connection_error_text("Could not end connection 41: " + error[len("mysql client exited 1: "):])
                self.assertTrue(text.startswith("Lost the connection to the server. Check that it is still running"))
                self.assertTrue(text.endswith("Could not end connection 41: ERROR %d (HY000): %s" % (code, message)))
                self.assertEqual(dbops.connection_error_text(error), dbops._LOST + " ERROR %d (HY000): %s" % (code, message))

    def test_password_hint_only_for_access_denied(self):
        denied = "ERROR 1045 (28000): Access denied for user 'app'@'172.17.0.1' (using password: YES)"
        self.assertEqual(dbops.connection_error_text("mysql client exited 1: " + denied),
                         "The server refused the user name or password. Check both, and that the account may "
                         "connect from your address. " + denied)
        no_password = "ERROR 1045 (28000): Access denied for user 'app'@'localhost' (using password: NO)"
        self.assertEqual(dbops.connection_error_text(no_password),
                         "The server refused the login, and no password was sent. Enter the password, or check "
                         "the user name. " + no_password)
        # A 1045 without the server's Access denied words is not called a password error.
        self.assertIsNone(dbops.connection_error_text('ERROR 1045 (28000) at line 1: near "SHOW": syntax error'))

    def test_other_errors_are_left_alone(self):
        for text in ("ERROR 1227 (42000): Access denied; you need (at least one of) the PROCESS privilege(s)",
                     "ERROR 1142 (42000): SELECT command denied to user 'app'@'%' for table 'x'",
                     "ERROR 2026 (HY000): SSL connection error: unknown error number",
                     "Query timed out after 30s: SHOW GLOBAL STATUS", "Lost connection", "", None):
            with self.subTest(text=text):
                self.assertIsNone(dbops.connection_error_text(text))


# ---- secret-argument redaction (PW2) ---------------------------------------------------------

class TestSecretArgumentAndPasswordLiteralRedaction(TempHome):
    """PW2 statement shapes the keyword rules cannot name: hidden in every
    stored copy and in the audit message of a failed run."""

    SECRET_ARGUMENT_CASES = (
        ("rds_set_external_master",
         "CALL mysql.rds_set_external_master('src.example.test', 3306, 'repl', 'ReplS3cret-RDS', "
         "'mysql-bin.000012', 4, 1)", 'ReplS3cret-RDS'),
        ("rds_set_external_source",
         "CALL mysql.rds_set_external_source('src.example.test', 3306, 'repl', 'ReplS3cret-SRC', "
         "'mysql-bin.000012', 4, 1)", 'ReplS3cret-SRC'),
        ("rds_set_external_master_with_auto_position",
         "CALL mysql.rds_set_external_master_with_auto_position('src.example.test', 3306, 'repl', "
         "'ReplS3cret-AP', 1)", 'ReplS3cret-AP'),
        ("rds_set_external_master_with_delay",
         "CALL mysql.rds_set_external_master_with_delay('src.example.test', 3306, 'repl', 'ReplS3cret-DLY', "
         "'mysql-bin.000012', 4, 3600)", 'ReplS3cret-DLY'),
        ("az_replication_change_master",
         "CALL mysql.az_replication_change_master('src.example.test', 'repl', 'ReplS3cret-AZ', 3306, "
         "'mysql-bin.000002', 120, '')", 'ReplS3cret-AZ'),
        ("az_replication_change_master_with_gtid",
         "CALL mysql.az_replication_change_master_with_gtid('src.example.test', 'repl', 'ReplS3cret-GTID', "
         "'aaaaaaaa-0000-0000-0000-aaaaaaaaaaaa:1-3')", 'ReplS3cret-GTID'),
        ("validate_password_strength",
         "SELECT VALIDATE_PASSWORD_STRENGTH('Candidate-Pw-2026!')", 'Candidate-Pw-2026!'),
        ("connect option_list password",
         "CREATE TABLE t ENGINE=CONNECT TABLE_TYPE=MYSQL CONNECTION='mysql://db.example.test/shop' "
         "OPTION_LIST='User=system,Password=Conn3ct-Pw,Dbname=shop'", 'Conn3ct-Pw'),
        ("proxysql insert mysql_users",
         "INSERT INTO mysql_users (username, password) VALUES ('admin', 'AdminPw-1')", 'AdminPw-1'),
        ("proxysql replace mysql_users",
         "REPLACE INTO mysql_users (username, password) VALUES ('admin', 'AdminPw-2')", 'AdminPw-2'),
    )

    def test_secret_argument_shapes_are_hidden_in_every_stored_copy(self):
        import types
        from myflames import editor_session as ed
        session = types.SimpleNamespace(tab_id='t1', profile_id='p1', name='rds-prod',
                                        host='db.example.test', port=3306, engine='mysql')
        snapshot = {'counts': {'statements': 1, 'run': 1, 'rows': 0, 'affected_rows': 0},
                    'duration_ms': 3.2, 'state': 'done', 'error': None}
        for label, sql, secret in self.SECRET_ARGUMENT_CASES:
            with self.subTest(case=label):
                self.assertNotIn(secret, dbops.redact(sql))
                run = types.SimpleNamespace(sql_text=sql, started_at='2026-11-30T00:00:00+00:00',
                                            kind='run', scope='all')
                history = ed.history_entry(run, snapshot, session)
                self.assertNotIn(secret, history['sql'])
                saved = ed.saved_query_entry(label, '', sql, '', None)
                self.assertNotIn(secret, saved['sql'])
                statements = json.loads(dbops._row('editor_run', [sql], 'ui', 'pending')['statements'])
                self.assertNotIn(secret, statements[0])
                state = validate_session_state({'lab': {'tabs': [{'sql': sql}]}})
                self.assertNotIn(secret, state['lab']['tabs'][0]['sql'])
                trail = dbops.AuditTrail(self.store, 'editor_run', 'ui',
                                         {'host': 'db.example.test', 'port': 3306, 'user': 'admin'})
                audit_id = trail.attempt([sql])
                trail.complete('error', outcome='error', error=1064,
                               message="ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
                                       "check the manual ... near '%s' at line 1" % sql[-60:])
                record = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertIn(dbops.CREDENTIAL_MESSAGE_OMITTED, record['message'])
                self.assertNotIn(secret, json.dumps(record))

class TestAudit(TempHome):
    CONNECTION = {'host': 'db.internal', 'port': 3307, 'user': 'app', 'password': 'pw-not-stored'}

    def trail(self, **kw):
        safety = {'profile_id': 'p1', 'profile_name': 'prod', 'type': 'production', 'read_only': False}
        return dbops.AuditTrail(self.store, kw.pop('operation', 'kill'), kw.pop('surface', 'cli'),
                                connection=self.CONNECTION, safety=safety, password='pw-not-stored', **kw)

    def test_set_password_diagnostic_and_random_replace_audit_regressions(self):
        for index, (label, statement, secrets) in enumerate(SET_PASSWORD_REDACTION_CASES, 1):
            with self.subTest(case=label):
                self.trail(operation='accounts.password').outcome(
                    [statement], 'refused', message=statement)
                records = self.store.audit_records()
                self.assertEqual(len(records), index)
                stored = json.dumps(records)
                for secret in secrets:
                    self.assertNotIn(secret, stored)
                self.assertTrue(all('[redacted]' in record['statements'][0] for record in records))
                self.assertTrue(all('[redacted]' in record['message'] for record in records))

    def test_set_password_names_and_comments_cannot_expose_audit_secrets(self):
        for prefix in ("SET PASSWORD FOR 'a=b'@'%' = ", 'SET PASSWORD FOR `a;b`@`%` = ',
                       'SET PASSWORD /* x=1 */ = ',
                       "SELECT 'SET PASSWORD'; SET PASSWORD FOR 'u=;name'@'%' = "):
            with self.subTest(prefix=prefix):
                statement = prefix + "'audit-private-value'"
                self.trail(operation='accounts.password').outcome([statement], 'refused', message=statement)
        records = self.store.audit_records()
        self.assertEqual(len(records), 4)
        self.assertNotIn('audit-private-value', json.dumps(records))
        self.assertTrue(all('[redacted]' in record['statements'][0] for record in records))

    def test_lifecycle_pending_then_ok(self):
        trail = self.trail(policy={'action': 'confirm', 'kind': 'risky'})
        trail.server('mysql', '8.4.6')
        audit_id = trail.attempt(["CREATE USER u IDENTIFIED BY 'secret' -- pw-not-stored"],
                                 target={'user': 'app', 'host': '10.0.0.5'}, verified=['user', 'host'])
        record = self.store.audit_records()[0]
        self.assertEqual((record['id'], record['status'], record['outcome_unknown'], record['finished_at']),
                         (audit_id, 'pending', True, None))
        self.assertEqual(record['statements'], ["CREATE USER u IDENTIFIED BY '[redacted]' -- [redacted]"])
        self.assertEqual(record['connection'], {'profile_id': 'p1', 'profile_name': 'prod', 'type': 'production',
                                                'read_only': False, 'host': 'db.internal', 'port': 3307,
                                                'user': 'app', 'engine': 'mysql', 'server_version': '8.4.6'})
        self.assertEqual((record['target'], record['verified'], record['policy']),
                         ({'user': 'app', 'host': '10.0.0.5'}, ['user', 'host'], {'action': 'confirm', 'kind': 'risky'}))
        trail.complete('ok', outcome='killed', message='done', after={'present': False})
        record = self.store.audit_records()[0]
        self.assertEqual((record['status'], record['outcome'], record['outcome_unknown'], record['after']),
                         ('ok', 'killed', False, {'present': False}))
        self.assertIsNotNone(record['finished_at'])
        self.assertGreaterEqual(record['duration_ms'], 0)
        self.assertEqual((record['surface'], record['operation']), ('cli', 'kill'))
        # A second complete never rewrites a finished record.
        self.assertFalse(dbops.complete(self.store, audit_id, 'error', message='late'))
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')
        self.assertNotIn(b'pw-not-stored', self.store.path.read_bytes())
        self.assertNotIn(b'secret', self.store.path.read_bytes())
        if os.name == 'posix':
            self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.store.path.parent.stat().st_mode & 0o777, 0o700)

    def test_only_client_text_messages_are_replaced_for_a_credential_attempt(self):
        # E2: an error message can carry the server's echo of the failed
        # statement and an unknown message can be built from raw client text
        # (fail() uses str(exc)); both are replaced when a statement carried a
        # credential. ok and refused messages are written by the app and are
        # stored as they are.
        statement = "ALTER USER app IDENTIFIED BY 'audit-secret-echo'"
        for status in ('ok', 'refused'):
            with self.subTest(status=status):
                trail = self.trail()
                audit_id = trail.attempt([statement])
                trail.complete(status, message='app-written %s note' % status)
                record = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertEqual(record['message'], 'app-written %s note' % status)
        echo = ("ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
                "... near 'audit-secret-echo' at line 1")
        for status in ('error', 'unknown'):
            with self.subTest(status=status):
                trail = self.trail()
                audit_id = trail.attempt([statement])
                trail.complete(status, outcome=status, error=1064, message=echo)
                record = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertEqual(record['message'],
                                 "ERROR 1064 (42000) at line 1: " + dbops.CREDENTIAL_MESSAGE_OMITTED)
        self.assertNotIn(b'audit-secret-echo', self.store.path.read_bytes())

    def test_error_shaped_password_in_the_echo_cannot_become_the_prefix(self):
        # H1: the error prefix matches only at the start of the message, so a
        # password shaped like an error code inside the echo is never kept.
        statement = "ALTER USER app IDENTIFIED BY 'audit-secret-echo'"
        cases = (
            ("ERROR 1064 (42000) at line 1: You have an error ... near "
             "'BY 'ERROR 4242 (S3cr3) at line 7:'' at line 1",
             "ERROR 1064 (42000) at line 1: " + dbops.CREDENTIAL_MESSAGE_OMITTED),
            ("You have an error ... near 'BY 'ERROR 4242 (S3cr3) at line 7:'' at line 1",
             "ERROR 1064: " + dbops.CREDENTIAL_MESSAGE_OMITTED),
        )
        for message, expected in cases:
            with self.subTest(message=message):
                trail = self.trail()
                audit_id = trail.attempt([statement])
                trail.complete('error', outcome='error', error=1064, message=message)
                record = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertEqual(record['message'], expected)
                self.assertNotIn('4242', record['message'])
                self.assertNotIn('S3cr3', record['message'])
        self.assertNotIn(b'S3cr3', self.store.path.read_bytes())

    def test_a_crash_leaves_outcome_unknown(self):
        trail = self.trail()
        trail.attempt(['/*myflames:kill*/ KILL CONNECTION 41'])
        # The process dies here: no complete(). A new store sees the pending record.
        record = WorkspaceStore(self.store.path).audit_records()[0]
        self.assertEqual((record['status'], record['outcome_unknown']), ('pending', True))
        workspace = type('Workspace', (), {'store': WorkspaceStore(self.store.path)})()
        listed = ui.api_response('/api/audit/list', {}, workspace)
        self.assertTrue(listed['records'][0]['outcome_unknown'])

    def test_unsent_completion_replaces_guard_and_finishes_atomically_with_redaction(self):
        trail = self.trail()
        reviewed = ["CREATE USER u IDENTIFIED BY 'new-secret' /* pw-not-stored */"]
        audit_id = trail.attempt(['session guard'] + reviewed, target={'user': 'u'}, verified=['policy'])
        original = self.store.audit_complete
        writes = []
        def finish(record_id, fields):
            writes.append((record_id, fields.copy()))
            return original(record_id, fields)
        with mock.patch.object(self.store, 'audit_complete', side_effect=finish):
            self.assertEqual(trail.complete_unsent('refused', reviewed, outcome='changed',
                             message='Consent revoked for pw-not-stored', error='ERROR 1231: refused'), audit_id)
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][0], audit_id)
        self.assertIn('statements', writes[0][1])
        self.assertEqual(writes[0][1]['status'], 'refused')
        records = self.store.audit_records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record['statements'], ["CREATE USER u IDENTIFIED BY '[redacted]' /* [redacted] */"])
        self.assertEqual((record['status'], record['outcome'], record['error_code']), ('refused', 'changed', 1231))
        self.assertEqual(record['message'], 'Consent revoked for [redacted]')
        self.assertEqual((record['target'], record['verified']), ({'user': 'u'}, ['policy']))
        self.assertIsNotNone(record['finished_at'])
        self.assertGreaterEqual(record['duration_ms'], 0)
        self.assertNotIn(b'new-secret', self.store.path.read_bytes())
        self.assertNotIn(b'pw-not-stored', self.store.path.read_bytes())

    def test_unsent_completion_does_not_replace_a_finished_or_absent_row(self):
        fresh = self.trail()
        self.assertIsNone(fresh.complete_unsent('refused', ['unsent']))
        self.assertEqual(self.store.audit_records(), [])
        for completed_elsewhere in (False, True):
            with self.subTest(completed_elsewhere=completed_elsewhere):
                trail = self.trail()
                audit_id = trail.attempt(['session guard', 'KILL 4'])
                if completed_elsewhere:
                    dbops.complete(self.store, audit_id, 'ok', outcome='killed')
                else:
                    trail.complete('ok', outcome='killed')
                before = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertEqual(trail.complete_unsent('refused', ['KILL 4']), audit_id)
                after = next(row for row in self.store.audit_records() if row['id'] == audit_id)
                self.assertEqual(after, before)

    def test_unsent_completion_storage_failure_keeps_pending_guarded_record(self):
        trail = self.trail()
        audit_id = trail.attempt(['session guard', 'KILL 4'])
        with mock.patch.object(self.store, 'audit_complete', side_effect=OSError('storage unavailable')):
            self.assertEqual(trail.complete_unsent('refused', ['KILL 4']), audit_id)
        record = self.store.audit_records()[0]
        self.assertEqual(record['status'], 'pending')
        self.assertEqual(record['statements'], ['session guard', 'KILL 4'])

    def test_error_codes_and_unsent_outcomes(self):
        trail = self.trail()
        trail.attempt(['/*myflames:kill*/ KILL CONNECTION 41'])
        trail.complete('error', outcome='denied', error='ERROR 1095 (HY000): You are not owner of thread 41',
                       message='refused')
        self.assertEqual(self.store.audit_records()[0]['error_code'], 1095)
        for status in ('declined', 'refused'):
            self.trail().outcome(['KILL 7'], status, outcome=status, message='Nothing was ended.')
        failed = self.trail()
        failed.fail(ValueError('connection refused for pw-not-stored'), ['KILL 8'])
        records = self.store.audit_records()
        self.assertEqual([r['status'] for r in records], ['error', 'refused', 'declined', 'error'])
        self.assertEqual(records[0]['message'], 'connection refused for [redacted]')
        self.assertTrue(all(r['finished_at'] for r in records))

    def test_10_interrupt_or_timeout_after_sending_is_unknown(self):
        for exc, outcome in ((KeyboardInterrupt(), 'interrupted'),
                             (ValueError('Query timed out after 12s: KILL 4'), 'timeout'),
                             (ValueError('ERROR 2013 (HY000): Lost connection to server during query'), 'timeout')):
            with self.subTest(exc=repr(exc)):
                trail = self.trail()
                trail.attempt(['KILL 4'])
                self.assertTrue(trail.pending)
                trail.fail(exc)
                record = self.store.audit_records()[0]
                self.assertEqual((record['status'], record['outcome'], record['outcome_unknown']),
                                 ('unknown', outcome, True))
                self.assertIn('its outcome is unknown', record['message'])
        trail = self.trail()
        trail.attempt(['KILL 5'])
        trail.fail(ValueError('ERROR 1045: Access denied'))
        self.assertEqual(self.store.audit_records()[0]['status'], 'error')

    def test_12_unknown_outcome_keeps_no_secret_from_client_text(self):
        # An interrupted attempt finishes as unknown with raw client text in
        # its message; a credential statement's echo must be dropped, and URL
        # or session passwords redacted, in the record and every export.
        secrets = ("x9secret", "mysql://u:x9secret@h", "pw-not-stored")
        text = ("mysql client exited 1: ERROR 2013 (HY000): Lost connection to MySQL server during "
                "query near 'IDENTIFIED BY \"x9secret\"' mysql://u:x9secret@h pw-not-stored")
        trail = self.trail()
        audit_id = trail.attempt(["ALTER USER u IDENTIFIED BY 'x9secret'"])
        trail.fail(ValueError(text))
        record = next(r for r in self.store.audit_records() if r['id'] == audit_id)
        self.assertEqual((record['status'], record['outcome'], record['error_code']),
                         ('unknown', 'timeout', 2013))
        self.assertEqual(record['message'], "ERROR 2013: " + dbops.CREDENTIAL_MESSAGE_OMITTED)
        self.assertEqual(record['statements'], ["ALTER USER u IDENTIFIED BY '[redacted]'"])
        # Without a credential in the statements, the client text stays and
        # ordinary redaction removes the URL and the session password.
        trail = self.trail()
        audit_id = trail.attempt(['KILL 41'])
        trail.fail(ValueError("mysql client exited 1: ERROR 2006 (HY000): gone away "
                              "mysql://u:x9secret@h pw-not-stored"))
        plain = next(r for r in self.store.audit_records() if r['id'] == audit_id)
        self.assertEqual(plain['status'], 'unknown')
        self.assertIn('ERROR 2006 (HY000): gone away', plain['message'])
        self.assertNotIn('x9secret', plain['message'])
        self.assertNotIn('pw-not-stored', plain['message'])
        for name, exported in (("record", json.dumps(self.store.audit_records())),
                               ("audit_report", json.dumps(dbops.audit_report(self.store))),
                               ("export json", json.dumps(dbops.audit_export(self.store, "json"))),
                               ("export csv", json.dumps(dbops.audit_export(self.store, "csv")))):
            for secret in secrets:
                self.assertNotIn(secret, exported, name)

    def test_15_unsent_outcomes_are_written_in_one_transaction(self):
        with mock.patch.object(WorkspaceStore, 'audit_complete', side_effect=AssertionError('second write')):
            dbops.record_outcome(self.store, 'kill', ['KILL 1'], 'cli', 'declined', message='no')
            self.trail().outcome(['KILL 2'], 'refused', message='read-only')
        records = self.store.audit_records()
        self.assertEqual([(r['status'], r['outcome_unknown']) for r in records],
                         [('refused', False), ('declined', False)])
        self.assertTrue(all(r['finished_at'] for r in records))

    def test_validation(self):
        with self.assertRaises(ValueError):
            dbops.record_attempt(self.store, 'kill', ['KILL 1'], 'web')
        with self.assertRaises(ValueError):
            dbops.complete(self.store, 'x', 'pending')

    def test_filters_limit_and_purge(self):
        for name, host in (('prod', 'db.internal'), (None, 'other.host')):
            safety = {'profile_id': None, 'profile_name': name, 'type': 'production', 'read_only': False}
            dbops.record_outcome(self.store, 'kill', ['KILL 1'], 'ui', 'refused', connection={'host': host, 'port': 3306},
                                 safety=safety)
        self.assertEqual(len(self.store.audit_records(server='PROD')), 1)
        self.assertEqual(len(self.store.audit_records(server='other.host:3306')), 1)
        self.assertEqual(len(self.store.audit_records(limit=1)), 1)
        self.assertEqual(len(self.store.audit_records(since_days=1)), 2)
        # Age one record by 200 days: --since and purge leave it out.
        with contextlib.closing(sqlite3.connect(str(self.store.path))) as conn, conn:
            conn.execute("UPDATE audit SET attempted_at = '2020-01-01T00:00:00.000000+00:00' WHERE host = 'other.host'")
        self.assertEqual(len(self.store.audit_records(since_days=30)), 1)
        self.assertEqual(self.store.audit_purge(30), 1)
        self.assertEqual(self.store.audit_purge(0), 1)
        self.assertEqual(self.store.audit_records(), [])
        for bad in ({'since_days': 0}, {'since_days': True}, {'limit': 0}, {'server': 5}):
            with self.assertRaises(ValueError):
                self.store.audit_records(**bad)
        with self.assertRaises(ValueError):
            self.store.audit_purge(-1)

    def test_status_filter_applies_before_the_limit_and_pages_continue(self):
        """An older record beyond the newest page is found by its status, and
        `before` pages through the rest in the list's order (review gate)."""
        from myflames.workspace_store import _cutoff
        dbops.record_outcome(self.store, 'kill', ['KILL 1'], 'ui', 'refused', message='old')
        with contextlib.closing(sqlite3.connect(str(self.store.path))) as conn, conn:
            conn.execute("UPDATE audit SET attempted_at = ?", (_cutoff(10),))
        for n in range(5):
            dbops.record_outcome(self.store, 'kill', ['KILL %d' % (n + 10)], 'ui', 'declined')
        report = dbops.audit_report(self.store, limit=3)
        self.assertEqual((len(report['records']), report['has_more']), (3, True))
        self.assertNotIn('refused', [r['status'] for r in report['records']])
        found = dbops.audit_report(self.store, limit=3, status='refused')
        self.assertEqual(([r['statements'] for r in found['records']], found['has_more']), ([['KILL 1']], False))
        # Paging: every record exactly once, newest first.
        seen, before = [], None
        while True:
            page = dbops.audit_report(self.store, limit=2, before=before)
            seen.extend(r['id'] for r in page['records'])
            if not page['has_more']:
                break
            before = page['records'][-1]['id']
        self.assertEqual(seen, [r['id'] for r in self.store.audit_records()])
        self.assertEqual(len(seen), 6)
        self.assertEqual(dbops.audit_report(self.store, limit=100000)['has_more'], False)
        for bad in ({'status': 'done'}, {'before': ''}, {'before': 5}, {'before': 'missing'}):
            with self.assertRaises(ValueError):
                self.store.audit_records(**bad)
        for limit in (0, 100001, True):
            with self.assertRaises(ValueError):
                dbops.audit_report(self.store, limit=limit)
        exported = json.loads(dbops.audit_export(self.store, 'json', status='refused')['content'])
        self.assertEqual([r['statements'] for r in exported['records']], [['KILL 1']])
        self.assertNotIn('has_more', exported)
        rows = list(csv.reader(io.StringIO(dbops.audit_export(self.store, 'csv', status='declined')['content'])))
        self.assertEqual(len(rows), 6)

    def test_retention_purges_opportunistically(self):
        from myflames.workspace_store import _cutoff
        self.assertEqual(self.store.audit_retention_days(), 90)
        dbops.record_outcome(self.store, 'kill', ['KILL 1'], 'cli', 'refused')
        with contextlib.closing(sqlite3.connect(str(self.store.path))) as conn, conn:
            conn.execute("UPDATE audit SET attempted_at = '2020-01-01T00:00:00.000000+00:00'")
        dbops.record_outcome(self.store, 'kill', ['KILL 2'], 'cli', 'refused')
        self.assertEqual([r['statements'] for r in self.store.audit_records()], [['KILL 2']])
        dbops.record_outcome(self.store, 'kill', ['KILL 3'], 'cli', 'refused')
        with contextlib.closing(sqlite3.connect(str(self.store.path))) as conn, conn:
            conn.execute("UPDATE audit SET attempted_at = ? WHERE statements LIKE '%KILL 3%'", (_cutoff(10),))
        self.assertEqual(self.store.set_audit_retention_days(5), 5)
        self.assertEqual(self.store.audit_retention_days(), 5)
        self.assertEqual([r['statements'] for r in self.store.audit_records()], [['KILL 2']])
        for bad in (0, 3651, '5', True):
            with self.assertRaises(ValueError):
                self.store.set_audit_retention_days(bad)

    def test_reading_never_creates_the_database(self):
        self.assertEqual(self.store.audit_records(), [])
        self.assertEqual(self.store.audit_purge(0), 0)
        self.assertEqual(self.store.audit_retention_days(), 90)
        self.assertFalse(self.store.path.exists())

    def test_export_json_and_csv(self):
        dbops.record_outcome(self.store, 'sql', ['=HYPERLINK("http://x")', "SET PASSWORD = 'p'"], 'ui', 'declined',
                             message='-cmd')
        exported = dbops.audit_export(self.store, 'json')
        self.assertEqual((exported['format'], exported['mime']), ('json', 'application/json'))
        self.assertRegex(exported['filename'], r'^myflames-audit-\d{8}-\d{6}\.json$')
        data = json.loads(exported['content'])
        self.assertEqual((data['schema_version'], data['retention_days']), ('audit-1.0', 90))
        self.assertEqual(data['records'][0]['statements'][1], "SET PASSWORD = '[redacted]'")
        exported = dbops.audit_export(self.store, 'csv')
        rows = list(csv.reader(io.StringIO(exported['content'])))
        self.assertEqual(rows[0], list(dbops.AUDIT_CSV_COLUMNS))
        record = dict(zip(rows[0], rows[1]))
        # Cells a spreadsheet would run as a formula start with a quote.
        self.assertEqual(record['statements'], '\'=HYPERLINK("http://x")\nSET PASSWORD = \'[redacted]\'')
        self.assertEqual((record['message'], record['status']), ("'-cmd", 'declined'))
        with self.assertRaises(ValueError):
            dbops.audit_export(self.store, 'xml')


# ---- profiles: type, read-only, migration ---------------------------------------------------

class TestProfileSafety(TempHome):
    def test_new_profiles_are_production_and_keep_settings_on_save(self):
        saved = self.store.save('profile', {'name': 'prod', 'host': 'db', 'user': 'app'})
        self.assertEqual((saved['type'], saved['read_only']), ('production', False))
        dev = self.store.save('profile', {'name': 'dev', 'host': 'dev', 'type': 'development', 'read_only': True})
        self.assertEqual((dev['type'], dev['read_only']), ('development', True))
        # A save that does not mention them (an older UI form) keeps them on the same endpoint.
        again = self.store.save('profile', {'name': 'dev again', 'host': 'dev'}, dev['id'])
        self.assertEqual((again['name'], again['type'], again['read_only']), ('dev again', 'development', True))
        changed = self.store.save('profile', {'name': 'dev', 'host': 'dev', 'read_only': False}, dev['id'])
        self.assertEqual((changed['type'], changed['read_only']), ('development', False))

    def test_6_a_new_endpoint_without_a_type_is_production_again(self):
        dev = self.store.save('profile', {'name': 'dev', 'host': 'dev', 'user': 'app', 'type': 'development'})
        same = self.store.save('profile', {'name': 'dev renamed', 'host': 'dev', 'user': 'app', 'database': 'x'},
                               dev['id'])
        self.assertEqual(same['type'], 'development')
        moved = self.store.save('profile', {'name': 'dev', 'host': 'prod', 'user': 'app'}, dev['id'])
        self.assertEqual(moved['type'], 'production')
        chosen = self.store.save('profile', {'name': 'dev', 'host': 'other', 'user': 'app', 'type': 'development'},
                                 dev['id'])
        self.assertEqual(chosen['type'], 'development')

    def test_bad_values_do_not_create_the_database(self):
        for value in ({'type': 'staging'}, {'type': 1}, {'read_only': 'yes'}, {'read_only': 1}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.store.save('profile', dict(value, host='db'))
        self.assertFalse(self.store.path.exists())

    def test_set_profile_safety_keeps_the_saved_password(self):
        saved = self.store.save('profile', {'name': 'prod', 'host': 'db', 'user': 'app'}, password='pw',
                                remember=True)
        changed = self.store.set_profile_safety(saved['id'], 'development', True)
        self.assertEqual((changed['type'], changed['read_only'], changed['has_saved_password']),
                         ('development', True, True))
        filled = self.store.connection_with_saved_password({'profile_id': saved['id'], 'host': 'db', 'user': 'app'})
        self.assertEqual(filled['password'], 'pw')
        self.assertEqual(self.store.set_profile_safety(saved['id'], read_only=False)['type'], 'development')
        forgotten = self.store.forget_password(saved['id'])
        self.assertEqual((forgotten['type'], forgotten['read_only']), ('development', False))
        for args in ((saved['id'],), (saved['id'], 'other'), (saved['id'], None, 'no'), ('missing', 'production')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.store.set_profile_safety(*args)

    def test_existing_profiles_migrate_to_production(self):
        path = self.store.path
        path.parent.mkdir(mode=0o700, parents=True)
        with contextlib.closing(sqlite3.connect(str(path))) as conn, conn:
            # The schema and a profile written by myflames before connection types.
            conn.execute('CREATE TABLE records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, updated TEXT NOT NULL, '
                         'payload TEXT NOT NULL)')
            conn.execute("INSERT INTO records VALUES ('p1', 'profile', '2026-01-01', ?)",
                         (json.dumps({'name': 'old', 'host': 'db', 'port': 3306, 'remember_password': False}),))
            conn.execute("INSERT INTO records VALUES ('p2', 'profile', '2026-01-01', 'not json')")
        os.chmod(str(path), 0o600)
        profile = WorkspaceStore(path).get('profile', 'p1')
        self.assertEqual((profile['type'], profile['read_only']), ('production', False))
        with contextlib.closing(sqlite3.connect(str(path))) as conn, conn:
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 1)
            stored = json.loads(conn.execute("SELECT payload FROM records WHERE id = 'p1'").fetchone()[0])
            self.assertEqual((stored['type'], stored['read_only']), ('production', False))
            self.assertEqual(conn.execute("SELECT payload FROM records WHERE id = 'p2'").fetchone()[0], 'not json')
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        self.assertTrue({'audit', 'settings'} <= tables)


# ---- endpoints ---------------------------------------------------------------------------------

class TestEndpoints(TempHome):
    def workspace(self):
        return type('Workspace', (), {'store': self.store})()

    def test_audit_list_export_settings(self):
        dbops.record_outcome(self.store, 'kill', ['KILL 1'], 'ui', 'refused', message='read-only')
        listed = ui.api_response('/api/audit/list', {'since_days': 7}, self.workspace())
        self.assertEqual((listed['schema_version'], len(listed['records'])), ('audit-1.0', 1))
        exported = ui.api_response('/api/audit/export', {'format': 'csv'}, self.workspace())
        self.assertEqual(exported['mime'], 'text/csv')
        self.assertIn('KILL 1', exported['content'])
        self.assertEqual(ui.api_response('/api/audit/settings', {}, self.workspace()), {'retention_days': 90})
        self.assertEqual(ui.api_response('/api/audit/settings', {'retention_days': 30}, self.workspace()),
                         {'retention_days': 30})
        with self.assertRaises(ValueError):
            ui.api_response('/api/audit/settings', {'retention_days': 0}, self.workspace())
        # Status and paging go through the endpoints too.
        dbops.record_outcome(self.store, 'kill', ['KILL 2'], 'ui', 'declined')
        listed = ui.api_response('/api/audit/list', {'status': 'refused', 'limit': 1}, self.workspace())
        self.assertEqual(([r['status'] for r in listed['records']], listed['has_more']), (['refused'], False))
        first = ui.api_response('/api/audit/list', {'limit': 1}, self.workspace())
        self.assertTrue(first['has_more'])
        older = ui.api_response('/api/audit/list', {'limit': 1, 'before': first['records'][0]['id']}, self.workspace())
        self.assertEqual(([r['statements'] for r in older['records']], older['has_more']), ([['KILL 1']], False))
        exported = ui.api_response('/api/audit/export', {'format': 'json', 'status': 'declined'}, self.workspace())
        self.assertEqual([r['status'] for r in json.loads(exported['content'])['records']], ['declined'])
        with self.assertRaisesRegex(ValueError, 'requires a running workspace'):
            ui.api_response('/api/audit/list', {})
        with self.assertRaises(ValueError):
            ui.api_response('/api/audit/other', {}, self.workspace())

    def test_14_ui_declines_are_audited(self):
        saved = self.store.save('profile', {'name': 'dev', 'host': 'db', 'user': 'app', 'type': 'development'})
        result = ui.api_response('/api/audit/declined', {
            'operation': 'kill', 'statements': ["/*myflames:kill*/ KILL CONNECTION 41 -- IDENTIFIED BY 'pw'"],
            'target': {'connection_id': 41}, 'connection': {'profile_id': saved['id'], 'host': 'db', 'user': 'app',
                                                            'password': 'typed-secret'}}, self.workspace())
        record = self.store.audit_records()[0]
        self.assertEqual((record['id'], record['status'], record['surface'], result['status']),
                         (result['audit_id'], 'declined', 'ui', 'declined'))
        self.assertEqual((record['connection']['type'], record['connection']['profile_name']), ('development', 'dev'))
        self.assertNotIn(b'typed-secret', self.store.path.read_bytes())
        self.assertIn("IDENTIFIED BY '[redacted]'", record['statements'][0])
        for bad in ({}, {'operation': 'kill'}, {'operation': 'kill', 'statements': 'KILL 1'},
                    {'operation': 'kill', 'statements': ['KILL 1'], 'target': 'x'}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ui.api_response('/api/audit/declined', bad, self.workspace())

    def test_routes_are_allowlisted_and_not_connection_paths(self):
        import inspect
        source = inspect.getsource(ui.WorkspaceHandler.do_POST)
        for route in ('/api/audit/list', '/api/audit/export', '/api/audit/settings', '/api/audit/declined'):
            self.assertIn('"%s"' % route, source)
            self.assertNotIn(route, ui._CONNECTION_PATHS)
        self.assertIn('/api/live/kill', ui._WRITE_PATHS)

    def test_profiles_accept_and_return_type_and_read_only(self):
        saved = ui.api_response('/api/profiles/save', {'value': {'name': 'dev', 'host': 'db', 'type': 'development',
                                                                 'read_only': True}}, self.workspace())
        self.assertEqual((saved['type'], saved['read_only']), ('development', True))
        items = ui.api_response('/api/profiles/list', {}, self.workspace())['items']
        self.assertEqual([(p['type'], p['read_only']) for p in items], [('development', True)])
        with self.assertRaises(ValueError):
            ui.api_response('/api/profiles/save', {'value': {'host': 'db', 'type': 'qa'}}, self.workspace())


# ---- the audit trail ----------------------------------------------------------------------


class TestAuditSafetyRegressions(TempHome):
    def test_declined_refused_and_unknown_are_once_only_and_redacted(self):
        secret = 'audit-regression-secret'
        statement = "ALTER USER 'app'@'%' IDENTIFIED BY 'new-account-secret' /* " + secret + ' */'
        ids = []
        for status in ('declined', 'refused', 'unknown'):
            with self.subTest(status=status):
                trail = dbops.AuditTrail(self.store, 'accounts.password', 'ui',
                                         connection={'host': 'db', 'password': secret}, password=secret,
                                         policy={'note': secret})
                target = {'password': secret, 'nested': {'detail': secret}}
                if status == 'unknown':
                    audit_id = trail.attempt([statement], target=target, verified=[secret])
                    pending = next(r for r in self.store.audit_records() if r['id'] == audit_id)
                    self.assertEqual((pending['status'], pending['outcome_unknown']), ('pending', True))
                    trail.fail(ValueError('ERROR 2013: Lost connection to server: ' + secret))
                else:
                    audit_id = trail.outcome([statement], status, outcome=status,
                                             message='Nothing sent: ' + secret, target=target, verified=[secret])
                ids.append(audit_id)
                original = next(r for r in self.store.audit_records() if r['id'] == audit_id)
                self.assertEqual((original['status'], original['outcome_unknown']), (status, status == 'unknown'))
                self.assertIsNotNone(original['finished_at'])
                # Handlers can report the same exception at multiple layers.
                # None may duplicate an outcome or overwrite the first result.
                trail.fail(ValueError('late failure: ' + secret), [statement])
                trail.complete('ok', message='late success')
                self.assertEqual(trail.outcome([statement], 'refused'), audit_id)
                self.assertFalse(dbops.complete(self.store, audit_id, 'ok'))
                self.assertEqual(next(r for r in self.store.audit_records() if r['id'] == audit_id), original)
        records = self.store.audit_records()
        self.assertEqual(len(records), 3)
        self.assertEqual({r['id'] for r in records}, set(ids))
        reopened = WorkspaceStore(self.store.path).audit_records()
        self.assertEqual(reopened, records)
        for value in (secret, 'new-account-secret'):
            self.assertNotIn(value, json.dumps(records))
            self.assertNotIn(value.encode('utf-8'), self.store.path.read_bytes())

    def test_failed_audit_insert_prevents_a_real_write_path_sending(self):
        from myflames import locks
        from test_locks import KillScenario, bound_kill_expect
        scenario = KillScenario()
        trail = dbops.AuditTrail(self.store, 'kill', 'ui')
        with mock.patch.object(self.store, 'audit_insert', side_effect=sqlite3.OperationalError('disk full')) as insert:
            with self.assertRaisesRegex(ValueError, 'Could not write the audit record.*nothing was sent'):
                locks.kill_session(scenario.conn, 41, expect=bound_kill_expect(scenario.conn),
                                   settle_s=0, audit=trail, confirmed=True)
        insert.assert_called_once()
        self.assertFalse(trail.pending)
        self.assertIsNone(trail.id)
        # Reads really ran: an empty statement list alone could hide an early
        # validation refusal, which would not test the audit-before-send rule.
        self.assertTrue(scenario.conn.calls)
        self.assertEqual(scenario.kills(), [])
        self.assertEqual(self.store.audit_records(), [])

    def test_retention_preserves_pending_rows_at_and_inside_cutoff(self):
        from myflames import workspace_store
        cutoff = '2026-01-01T00:00:00.000000+00:00'
        # Each deletion entry point must preserve both recent and boundary
        # pending rows. Older pending rows follow the documented retention.
        for purge in ('insert', 'explicit', 'settings'):
            with self.subTest(purge=purge):
                store = WorkspaceStore(Path(self.temp.name) / (purge + '.sqlite3'))
                trails = [dbops.AuditTrail(store, 'kill', 'ui') for _ in range(3)]
                ids = [trail.attempt(['KILL %d' % i]) for i, trail in enumerate(trails, 1)]
                dates = ('2025-12-31T23:59:59.999999+00:00', cutoff,
                         '2026-01-01T00:00:00.000001+00:00')
                with contextlib.closing(sqlite3.connect(str(store.path))) as conn, conn:
                    conn.executemany('UPDATE audit SET attempted_at = ? WHERE id = ?', zip(dates, ids))
                with mock.patch.object(workspace_store, '_cutoff', return_value=cutoff):
                    if purge == 'insert':
                        dbops.record_outcome(store, 'kill', ['KILL 4'], 'ui', 'declined')
                    elif purge == 'explicit':
                        self.assertEqual(store.audit_purge(30), 1)
                    else:
                        self.assertEqual(store.set_audit_retention_days(30), 30)
                pending = store.audit_records(status='pending')
                self.assertEqual({r['id'] for r in pending}, set(ids[1:]))
                self.assertTrue(all(r['outcome_unknown'] and r['finished_at'] is None for r in pending))
                # Retention must not prevent a surviving write from completing.
                trails[2].complete('ok', outcome='killed')
                self.assertEqual([r['id'] for r in store.audit_records(status='pending')], [ids[1]])
                self.assertEqual([r['id'] for r in store.audit_records(status='ok')], [ids[2]])


if __name__ == '__main__':
    unittest.main()


class TestReadysetClassificationAndRedaction(unittest.TestCase):
    """Readyset SQL verbs, inline cache hints, and upstream URL credential redaction."""

    def test_readyset_ddl_and_commands_are_risky_server_operations(self):
        for sql in (
            "ALTER READYSET SET LOG LEVEL 'info'",
            "ALTER READYSET SET EVICTION MEMORY LIMIT 1073741824",
            "ALTER READYSET ENTER MAINTENANCE MODE",
            "ALTER READYSET RESNAPSHOT TABLE `shop`.`orders`",
            "ALTER READYSET SHUTDOWN RESET",
            "CREATE SHALLOW CACHE `c_orders` WITH (ttl = 30s) FROM q_1234abcd",
            "CREATE DEEP CACHE FROM SELECT * FROM orders WHERE customer_id = 1",
            "DROP CACHE `c_orders`",
            "DROP ALL SHALLOW CACHES",
            "DROP ALL PROXIED QUERIES",
            "FLUSH CACHE `c_orders`",
            "FLUSH ALL SHALLOW CACHES",
        ):
            with self.subTest(sql=sql):
                c = dbops.classify(sql)
                self.assertEqual(c['kind'], 'risky')
                self.assertEqual(c['statements'][0]['category'], 'server')
                self.assertEqual(dbops.decide(c, 'production', read_only=True)['action'], 'refuse')

    def test_readyset_explain_and_show_stay_read_only(self):
        for sql in (
            "SHOW READYSET STATUS",
            "SHOW READYSET VERSION",
            "SHOW CACHES",
            "SHOW PROXIED QUERIES",
            "SHOW SHALLOW CACHE ALLOWED FUNCTIONS",
            "EXPLAIN ALL CACHES",
            "EXPLAIN CREATE SHALLOW CACHE FROM SELECT * FROM orders WHERE id = 1",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.classify(sql)['kind'], 'read')

    def test_readyset_inline_create_hint_is_classified_as_risky(self):
        hinted = "SELECT /*rs+ create shallow(ttl=30s) */ * FROM orders WHERE id = 1"
        c = dbops.classify(hinted)
        self.assertEqual(c['kind'], 'risky')
        self.assertEqual(c['statements'][0]['category'], 'server')
        plain_hint = "SELECT /*rs+ nocache */ * FROM orders WHERE id = 1"
        self.assertEqual(dbops.classify(plain_hint)['kind'], 'read')

    def test_url_passwords_are_redacted(self):
        raw = "Upstream failed: mysql://readyset_user:s3cr3t!pw@db-primary.internal:3306/shop?ssl-mode=DISABLED"
        clean = dbops.redact(raw)
        self.assertNotIn("s3cr3t!pw", clean)
        self.assertIn("mysql://readyset_user:[redacted]@db-primary.internal:3306/shop", clean)

    def test_client_status_probe_formats_and_validation(self):
        self.assertEqual(dbops.client_status_probe("$$", True),
                         ("SELECT '\\'$$' /* ' */ AS mf_probe", "'$$"))
        self.assertEqual(dbops.client_status_probe("//", False),
                         ("SELECT '\\''//' /* ' */ AS mf_probe", "\\'//"))
        self.assertEqual(dbops.client_status_probe("$$", True, ansi_quotes=True, client_engine="mariadb"),
                         ('SELECT \'\\\'$$\' /* \' */ AS mf_probe, 1 AS "\\""$$" /* " */', "'$$"))
        self.assertEqual(dbops.client_status_probe("$$", True, ansi_quotes=False, client_engine="mariadb"),
                         ('SELECT \'\\\'$$\' /* \' */ AS mf_probe, 1 AS "\\"$$" /* " */', "'$$"))
        # MySQL clients ignore ANSI_QUOTES; NBE makes all quotes literal.
        self.assertEqual(dbops.client_status_probe("$$", True, ansi_quotes=True, client_engine="mysql"),
                         ("SELECT '\\'$$' /* ' */ AS mf_probe", "'$$"))
        self.assertEqual(dbops.client_status_probe("$$", False, ansi_quotes=True, client_engine="mariadb"),
                         ("SELECT '\\''$$' /* ' */ AS mf_probe", "\\'$$"))
        self.assertEqual(
            dbops.client_status_probe("$$", True, ansi_quotes=False, client_engine="mariadb",
                                      server_ansi_quotes=True),
            ('SELECT \'\\\'$$\' /* \' */ AS mf_probe /*!99999 "\\"$$" */ /* " */', "'$$"))
        self.assertEqual(
            dbops.client_status_probe("$$", True, ansi_quotes=True, client_engine=None,
                                      server_ansi_quotes=True),
            ('SELECT \'\\\'$$\' /* \' */ AS mf_probe /*M!999999 "\\""$$" */ /* " */', "'$$"))
        with self.assertRaises(ValueError):
            dbops.client_status_probe("$$", True, ansi_quotes=True, client_engine="mariadb",
                                      server_ansi_quotes=False)
        for bad in ("", None, "'", '"', "\\", "a b", "/*"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dbops.client_status_probe(bad, True)
