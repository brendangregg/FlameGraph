"""Saved Galera peer reads replay live node answers behind the real login helper.

The fake store never reads the user's profiles or secrets. Only the connector
boundary is replaced; group consent, Reader decoding and SQL classification
remain real. Mutated recordings identify the synthetic failure or drift.
"""
import copy
import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import threading
import types
import unicodedata
import unittest
import uuid
from pathlib import Path
from unittest import mock

from myflames import client_tools, cluster, connection_groups, connector, dbops, galera_peers, group_members, read_cancel, request_secrets, server_info, topology_group, ui
from myflames.perf_common import Server
from myflames.accounts_api import _group_login_guard
from _perf_replay import batch
from _client_tools_fixture import private_client_dir
from _reviewed_replay import SERVER_UID
from test_connection_groups import GroupCase


FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'cluster'
TAG = '/*myflames:cluster*/ '
EVIDENCE_NAMES = (
    'server_uuid', 'server_uid', 'server_id', 'hostname', 'port', 'version', 'version_comment',
    'wsrep_on', 'wsrep_provider', 'wsrep_node_name',
)
EVIDENCE_STATUS = ('wsrep_gcomm_uuid', 'wsrep_connected', 'wsrep_cluster_size')
OTHER_UUID = 'bbbbbbbb-1111-2222-3333-444444444444'
NIL_UUID = '00000000-0000-0000-0000-000000000000'


def packet_response(sql, answer, prefix=None, variables=None, status=None):
    """Replay the one client packet, retaining real binder framing and parsing.

    Independent optional recordings let a test inject contradictory evidence
    without replacing dbops identity checks or statement classification.
    """
    prefix = answer if prefix is None else prefix
    variables = answer['variables'] if variables is None else variables
    status = answer['status'] if status is None else status
    head, packet = sql.split('\n', 1)
    if not head.startswith('DELIMITER '):
        raise AssertionError('The sample must use one DELIMITER packet.')
    delimiter = head[len('DELIMITER '):]
    if not packet.endswith(delimiter + '\n') or packet.count(delimiter) != 1:
        raise AssertionError('The sample contains more than one client packet.')
    marker = re.search(r"SELECT '(myflames_evidence_[0-9a-f]{32})';\n", packet)
    if marker is None:
        raise AssertionError('Missing private evidence marker.')
    body = packet[marker.end():-len(delimiter) - 1].strip()
    statements = [unit['text'].strip().rstrip(';') for unit in dbops.split_statements(body)]
    if len(statements) != 2:
        raise AssertionError('Expected exactly variables and wsrep status in the read body.')
    names = re.findall(r"'([^']*)'", statements[0])
    rows = [(key, prefix['variables'][key]) for key in EVIDENCE_NAMES if key in prefix['variables']]
    rows.extend((key, prefix['status'][key]) for key in EVIDENCE_STATUS if key in prefix['status'])
    rows.append((marker.group(1),))
    rows.extend((key, variables[key]) for key in names if key in variables)
    rows.extend(status.items())
    return batch(rows)



def recording(name):
    """Use only globals from SHOW, never the PXC session's @@wsrep_on."""
    with (FIXTURES / (name + '.json')).open(encoding='utf-8') as handle:
        recorded = json.load(handle)
    queries = recorded['queries']
    identity = dict(zip(queries['identity']['columns'], queries['identity']['rows'][0]))
    variables = {name: identity[name] for name in
                 ('version', 'version_comment', 'hostname', 'port', 'server_id', 'server_uuid')
                 if name in identity}
    variables.update(dict(queries['wsrep_variables']['rows']))
    if 'mariadb' in variables['version'].lower():
        # The older identity SELECT omitted server_uid. Current MariaDB SHOW
        # includes it; use the same explicit synthetic supplement as replay.
        variables['server_uid'] = SERVER_UID
    elif 'server_uuid' not in variables:
        # These per-node identity captures also omitted MySQL's server_uuid.
        # Supply an explicit synthetic, stable UUID unique to each PXC node.
        variables['server_uuid'] = str(uuid.uuid5(uuid.NAMESPACE_DNS,
                                                'myflames-fixture-' + recorded['node']))
    return {
        'variables': variables,
        'status': dict(queries['wsrep_status']['rows']),
        'members': [[row[0], row[2], row[3]]
                    for row in queries['table:mysql.wsrep_cluster_members']['rows']],
        'pxc': queries.get('table:performance_schema.pxc_cluster_view', {}).get('rows'),
    }


def report_from(answer):
    return cluster.galera_status(Server(answer['variables'], {}), answer['status'],
                                 answer['members'], answer['pxc'])


class FakeStore(object):
    """Minimal saved-profile adapter with separately held, per-member secrets."""

    def __init__(self, profiles):
        self.profiles = copy.deepcopy(profiles)
        self.secrets = {p['id']: 'private-password-' + p['id'] for p in profiles}
        self.fills = []
        self.lock = threading.Lock()

    def list(self, kind):
        assert kind == 'profile'
        with self.lock:
            return copy.deepcopy(self.profiles)

    def get(self, kind, profile_id):
        assert kind == 'profile'
        return next((p for p in self.list(kind) if p['id'] == profile_id), None)

    def connection_with_saved_password(self, value):
        with self.lock:
            self.fills.append(copy.deepcopy(value))
        current = self.get('profile', value['profile_id'])
        if current is None or current['group'] != value['group_name']:
            raise ValueError('This saved connection is outside the current topology.')
        out = dict(value)
        if current.get('remember_password'):
            out['password'] = self.secrets[current['id']]
        return out


class FakeClients(object):
    """Own one context per saved peer; run the helper's guards before queries."""

    def __init__(self, answers):
        self.answers = answers
        self.instances = []
        self.calls = []
        self.before_query = None
        self.after_query = None
        self.failures = {}
        self.status_failures = {}
        self.active = 0
        self.peak = 0
        self.lock = threading.Lock()
        self.barrier = None
        self.response = None

    def connect(self, **options):
        conn = FakeConnection(self, options)
        with self.lock:
            self.instances.append(conn)
        return conn


class FakeConnection(object):
    def __init__(self, owner, options):
        self.owner, self.options = owner, options
        self.host = options['host']
        self.query_timeout = options.get('query_timeout')
        self.connect_timeout = options.get('connect_timeout')
        self.closed = False
        self.saved = False
        self._login_guard = lambda: None
        self._group_login_started = False

    def __enter__(self):
        self.saved = True
        with self.owner.lock:
            self.owner.active += 1
            self.owner.peak = max(self.owner.active, self.owner.peak)
        return self

    def __exit__(self, *args):
        self.closed = True
        with self.owner.lock:
            self.owner.active -= 1

    def run(self, sql, extra_flags=None, timeout=None, **kwargs):
        if self.owner.before_query:
            self.owner.before_query(self, sql)
        # This is the connector boundary, not a replacement policy guard.
        read_cancel.check()
        if read_cancel.current_guard() is not None:
            read_cancel.current_guard()()
        self._login_guard()
        self._group_login_started = True
        if self.owner.barrier is not None and self.saved:
            self.owner.barrier.wait(timeout=3)
        with self.owner.lock:
            self.owner.calls.append((self.host, sql, list(extra_flags or []), timeout))
        if self.host in self.owner.failures:
            raise self.owner.failures[self.host]
        answer = self.owner.answers[self.host]
        if self.host in self.owner.status_failures:
            raise self.owner.status_failures[self.host]
        response = (self.owner.response(self, sql, answer) if self.owner.response else
                    packet_response(sql, answer))
        if self.owner.after_query:
            self.owner.after_query(self, sql)
        return response



class GaleraPeerTests(unittest.TestCase):
    def setUp(self):
        self.configure('galera')

    def configure(self, engine):
        self.names = ['%s-%d' % (engine, number) for number in (1, 2, 3)]
        self.answers = {name + '.example': recording('%s-healthy-%s' % (engine, name))
                        for name in self.names}
        self.profiles = [dict(id=name, name=name, host=name + '.example', port=3306,
                              user='observer', group='G', group_generation='generation-one',
                              remember_password=True) for name in self.names]
        self.store = FakeStore(self.profiles)
        self.clients = FakeClients(self.answers)
        self.active = copy.deepcopy(self.profiles[0])
        self.report = report_from(self.answers[self.active['host']])
        self.guard = mock.Mock()
        self.active_conn = FakeConnection(self.clients, dict(self.active, query_timeout=30, connect_timeout=30))

    def read(self, **overrides):
        args = dict(store=self.store, group_name='G', active_member_profile_id=self.active['id'],
                    expected_current=self.active, expected_generation='generation-one',
                    report=self.report, active_guard=self.guard, active_conn=self.active_conn)
        args.update(overrides)
        with mock.patch.object(connector, 'MySQLConnection', side_effect=self.clients.connect), \
                mock.patch.object(galera_peers, 'open_group_member', wraps=group_members.open_group_member):
            result = galera_peers.read_peers(**args)
        self.assertEqual(self.clients.active, 0)
        self.assertTrue(all(c.closed for c in self.clients.instances))
        json.dumps(result, allow_nan=False)
        return result

    def rows(self, result):
        return {peer['profile_id']: peer for peer in result['peers']}

    def finding(self, result, finding_id):
        matches = [f for f in result['findings'] if f['id'] == finding_id]
        self.assertTrue(matches, 'Missing finding ' + finding_id)
        return matches[0]

    @contextlib.contextmanager
    def installed_client_boundary(self, failure=None):
        """Keep discovery, selection, trust and consent real; replace spawning."""
        from myflames import lifecycle
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory).resolve()
            banners = {'mysql': 'mysql Ver 8.4.13', 'mariadb': 'mariadb Ver 11.8.9-MariaDB'}
            binaries = {}
            for name, banner in banners.items():
                folder = private_client_dir(root / name / 'bin')
                binary = folder / name
                binary.write_text('#!/bin/sh\nprintf "%s\\n" "' + banner + '"\n')
                binary.chmod(0o700)
                binaries[name] = str(binary)
            # Seed the probe's own result cache for these trusted scripts, so
            # the version probe cannot lose to fork/exec timing under load.
            # Snapshot, trust, selection and consent still run for real.
            probe_results = {}
            for name, banner in banners.items():
                version = server_info.tool_version_tuple(banner)
                probe_results[client_tools._probe_key(name, binaries[name])] = dict(
                    version=banner, version_tuple=list(version),
                    engine=server_info.detect_flavor(banner), available=True)
            calls = []
            lock = threading.Lock()

            def spawn(argv, **kwargs):
                if argv[1:] == ['--no-defaults', '--version']:
                    banner = ('mariadb Ver 11.8.9-MariaDB' if argv[0] == binaries['mariadb']
                              else 'mysql Ver 8.4.13')
                    return subprocess.CompletedProcess(argv, 0, (banner + '\n').encode(), b'')
                self.assertTrue(argv[1].startswith('--defaults-file='))
                options = Path(argv[1].split('=', 1)[1]).read_text()
                host = re.search(r'^host="([^"]+)"$', options, re.M).group(1)
                profile = next(p for p in self.store.profiles if p['host'] == host)
                self.assertIn('password="' + self.store.secrets[profile['id']] + '"', options)
                sql = argv[argv.index('-e') + 1]
                with lock:
                    calls.append((host, argv[0], sql))
                # This would expose a first-contact login as an extra call.
                if sql == 'SELECT @@version, @@version_comment':
                    answer = self.answers[host]['variables']
                    stdout = answer['version'] + '\t' + answer['version_comment'] + '\n'
                    return subprocess.CompletedProcess(argv, 0, stdout.encode(), b'')
                if failure is not None:
                    return subprocess.CompletedProcess(argv, 1, b'', failure)
                stdout = packet_response(sql, self.answers[host])
                return subprocess.CompletedProcess(argv, 0, stdout.encode(), b'')

            stack.enter_context(mock.patch.dict(os.environ, {
                'PATH': os.pathsep.join(str(Path(binary).parent) for binary in binaries.values()),
                'MYFLAMES_BUNDLED_CLIENT_DIR': ''}))
            stack.enter_context(mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ()))
            stack.enter_context(mock.patch.dict(connector._CLIENT_CHOICES,
                                               {'mysql': None, 'mariadb': None}, clear=True))
            stack.enter_context(mock.patch.dict(connector._CLIENT_RESOLUTIONS, clear=True))
            stack.enter_context(mock.patch.dict(client_tools._FACTS, clear=True))
            stack.enter_context(mock.patch.dict(client_tools._PROBE_CACHE, probe_results))
            stack.enter_context(mock.patch.object(connector, '_run_bounded', side_effect=spawn))
            yield calls, binaries

    @unittest.skipIf(os.name == 'nt', 'POSIX executable trust fixture')
    def test_sixteen_members_use_at_most_fifteen_peer_client_invocations(self):
        for number in range(3, 16):
            name = 'extra-%d' % number
            profile = dict(self.profiles[1], id=name, name=name, host=name + '.example')
            self.store.profiles.append(profile)
            self.store.secrets[name] = 'private-password-' + name
            self.answers[profile['host']] = copy.deepcopy(self.answers[self.profiles[1]['host']])
        self.assertEqual(len(self.store.profiles), 16)
        with self.installed_client_boundary() as (calls, binaries):
            for profile in self.store.profiles[1:]:
                self.assertIsNone(client_tools.server_facts(client_tools.endpoint_key(profile)))
            result = galera_peers.read_peers(
                self.store, 'G', self.active['id'], self.active, 'generation-one',
                self.report, self.guard, self.active_conn)
            self.assertEqual(len(calls), 15)
            self.assertEqual({host for host, _, _ in calls},
                             {profile['host'] for profile in self.store.profiles[1:]})
            for host, binary, sql in calls:
                self.assertEqual(binary, binaries['mariadb'])
                self.assertTrue(sql.startswith('DELIMITER '))
                self.assertEqual(dbops.classify(sql)['kind'], 'read')
            # Hints select a client without publishing presumed peer facts.
            for profile in self.store.profiles[1:]:
                self.assertIsNone(client_tools.server_facts(client_tools.endpoint_key(profile)))
            self.assertEqual(connector._CLIENT_RESOLUTIONS, {})
        self.assertTrue(all(peer['outcome'] in ('read', 'skipped_active', 'duplicate_of')
                            for peer in result['peers']))
        self.assertEqual(len(self.store.fills), 15)

    @unittest.skipIf(os.name == 'nt', 'POSIX executable trust fixture')
    def test_peer_auth_plugin_failure_does_not_spend_another_login(self):
        with self.installed_client_boundary(
                b"ERROR 2059 (HY000): Authentication plugin 'auth_test_plugin' cannot be loaded") as (calls, _):
            # An older ordinary read may have marked these endpoints unknown.
            # A bounded peer read still cannot use an alternate-client login.
            for profile in self.store.profiles[1:]:
                client_tools.remember_unidentified_server(client_tools.endpoint_key(profile))
            result = galera_peers.read_peers(
                self.store, 'G', self.active['id'], self.active, 'generation-one',
                self.report, self.guard, self.active_conn)
        self.assertEqual(len(calls), 2)
        # 2059 is raised only after the server greeting was read: the node
        # answered (R2), even though the plugin negotiation failed.
        self.assertEqual([peer['outcome'] for peer in result['peers']],
                         ['skipped_active', 'refused', 'refused'])

    @unittest.skipIf(os.name == 'nt', 'POSIX executable trust fixture')
    def test_client_hint_preserves_known_endpoint_facts_and_client_settings(self):
        for known_mysql in (False, True):
            with self.subTest(known_mysql=known_mysql), self.installed_client_boundary() as (calls, binaries):
                if known_mysql:
                    client_tools.remember_server(client_tools.endpoint_key(self.profiles[1]),
                                                 'mysql', '8.4.13')
                # Select MariaDB explicitly, so the hint must honor its setting.
                with mock.patch.dict(connector._CLIENT_CHOICES, {'mariadb': binaries['mariadb']}):
                    result = galera_peers.read_peers(
                        self.store, 'G', self.active['id'], self.active, 'generation-one',
                        self.report, self.guard, self.active_conn)
                self.assertEqual(len(calls), 2)
                selected = {host: binary for host, binary, _ in calls}
                self.assertEqual(selected[self.profiles[1]['host']],
                                 binaries['mysql' if known_mysql else 'mariadb'])
                self.assertEqual(selected[self.profiles[2]['host']], binaries['mariadb'])
                self.assertEqual([peer['outcome'] for peer in result['peers']],
                                 ['skipped_active', 'read', 'read'])

    def test_status_sql_does_not_depend_on_backslash_escapes(self):
        self.assertNotIn('\\', galera_peers.STATUS_SQL)
        self.assertIn("LIKE 'wsrep%'", galera_peers.STATUS_SQL)
        # The broader prefix cannot retain an unrelated or invented status.
        _variables, status = galera_peers._split_sample({
            'wsrep_ready': 'ON', 'wsrepExtra': 'hostile', 'wsrep_unknown': 'hostile'})
        self.assertEqual(status, {'wsrep_ready': 'ON'})

    def test_recorded_three_nodes_map_without_reopening_the_active_member(self):
        original = copy.deepcopy(self.report)
        result = self.read()
        self.assertEqual(result['schema'], 'galera-peers-1.0')
        self.assertTrue(result['read_at'])
        self.assertEqual([p['profile_id'] for p in result['peers']], self.names)
        peers = self.rows(result)
        self.assertEqual(peers[self.names[0]]['outcome'], 'skipped_active')
        self.assertEqual({c.host for c in self.clients.instances}, set(self.answers) - {self.active['host']})
        self.assertEqual({fill['profile_id'] for fill in self.store.fills}, set(self.names[1:]))
        for name in self.names[1:]:
            with self.subTest(name=name):
                peer = peers[name]
                status = self.answers[name + '.example']['status']
                self.assertEqual(peer['outcome'], 'read')
                self.assertEqual(peer['member_key'], 'node:' + status['wsrep_gcomm_uuid'])
                self.assertEqual(peer['state'], 'Synced')
                self.assertEqual(peer['cluster_status'], 'Primary')
                self.assertEqual(peer['last_committed'], int(status['wsrep_last_committed']))
                self.assertEqual(peer['metrics']['local_cached_downto'], int(status['wsrep_local_cached_downto']))
                self.assertEqual(peer['metrics']['flow_control_paused_ns'], 0)
                self.assertEqual(peer['metrics']['evs_repl_latency'], status['wsrep_evs_repl_latency'])
                self.assertEqual(peer['metrics']['gcomm_uuid'], status['wsrep_gcomm_uuid'])
                self.assertEqual(peer['metrics']['evs_delayed'], '')
                self.assertEqual(peer['provider_version'], status['wsrep_provider_version'])
                self.assertIs(peer['desync'], False)
                self.assertTrue(peer['read_at'])
        self.assertEqual(result['findings'], [])
        self.assertEqual(self.report, original, 'The supplied report remains owned by the caller.')
        self.guard.assert_called()
        for connection in self.clients.instances:
            self.assertEqual(connection.options['password'], self.store.secrets[connection.host[:-8]])
            self.assertEqual(connection.query_timeout, 30)
            self.assertEqual(connection.connect_timeout, 30)

    def test_every_sample_is_one_bound_read_only_packet(self):
        self.read()
        for name in self.names:
            calls = [(sql, flags, timeout) for host, sql, flags, timeout in self.clients.calls
                     if host == name + '.example']
            self.assertEqual(len(calls), 1)
            sql, flags, timeout = calls[0]
            self.assertTrue(sql.startswith('DELIMITER '))
            self.assertEqual(dbops.classify(sql)['kind'], 'read')
            self.assertEqual(set(flags), {'--comments', '--skip-reconnect'})
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 30)
            self.assertIn(galera_peers.STATUS_SQL, sql)

    def test_mariadb_evidence_uses_server_uid_and_the_complete_status_prefix(self):
        self.assertEqual(EVIDENCE_NAMES, dbops._EVIDENCE_VARIABLES)
        self.assertEqual(EVIDENCE_STATUS, dbops._EVIDENCE_STATUS)
        self.assertIn("'server_uid'", galera_peers.VARIABLES_SQL)
        for variant in ('healthy', 'hidden_uuid_off', 'invalid_identity'):
            with self.subTest(variant=variant):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                self.assertEqual(answer['variables']['server_uid'], SERVER_UID)
                self.assertIn('wsrep_connected', answer['status'])
                self.assertIn('wsrep_cluster_size', answer['status'])
                if variant != 'healthy':
                    answer['variables']['wsrep_on'] = 'OFF'
                    answer['status'].pop('wsrep_gcomm_uuid')
                if variant == 'invalid_identity':
                    answer['variables']['hostname'] = 'unsafe host</script>'
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                if variant == 'healthy':
                    self.assertEqual(peer['outcome'], 'read')
                    self.assertTrue(peer['member_key'])
                elif variant == 'hidden_uuid_off':
                    self.assertEqual(peer['outcome'], 'unproved')
                    self.assertIsNone(peer['member_key'])
                    self.assertNotIn('member', self.finding(result, 'wsrep_off'))
                else:
                    self.assert_invalid_identity(result)

    def test_pxc_recordings_have_no_global_wsrep_on_and_still_read(self):
        self.configure('pxc')
        self.assertTrue(all('wsrep_on' not in answer['variables'] for answer in self.answers.values()))
        self.assertEqual(len({answer['variables']['server_uuid'] for answer in self.answers.values()}), 3)
        result = self.read()
        self.assertEqual([p['outcome'] for p in result['peers']], ['skipped_active', 'read', 'read'])
        self.assertEqual(self.rows(result)['pxc-2']['metrics']['evs_repl_latency'],
                         '9.1e-05/0.000239933/0.000560208/0.000166829/5')
        self.assertEqual(result['findings'], [])

    def test_failed_peer_does_not_prevent_other_peer_and_leaks_no_error(self):
        for error in (connector.ConnectorError('ERROR 1045: password=private-password-galera-2 SELECT secret_payload'),
                      RuntimeError('unexpected secret_payload private-password-galera-2')):
            with self.subTest(error=type(error).__name__):
                self.configure('galera')
                self.clients.status_failures[self.names[1] + '.example'] = error
                with contextlib.redirect_stderr(io.StringIO()):
                    result = self.read()
                failed = self.rows(result)[self.names[1]]
                self.assertEqual(failed['outcome'], 'refused' if isinstance(error, connector.ConnectorError) else 'failed')
                self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
                self.assertIsNone(failed['member_key'])
                self.assertIsNone(failed['state'])
                self.assertIsNone(failed['last_committed'])
                self.assertFalse(any(value is not None for value in failed['metrics'].values()))
                self.assertTrue(failed['message'].endswith('.'))
                self.assertNotIn('\n', failed['message'])
                for secret in ('private-password', 'secret_payload', 'ERROR 1045', 'SELECT'):
                    self.assertNotIn(secret, json.dumps(result))

    def test_wrong_server_identity_does_not_supply_findings_or_metrics(self):
        other = self.answers[self.names[1] + '.example']
        other['status'].update(wsrep_gcomm_uuid='unrelated-server', wsrep_cluster_status='non-Primary',
                               wsrep_flow_control_paused='0.8', wsrep_last_committed='99999')
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'mismatch')
        self.assertIsNone(peer['member_key'])
        self.assertIsNone(peer['state'])
        self.assertIsNone(peer['last_committed'])
        self.assertFalse(any(value is not None for value in peer['metrics'].values()))
        self.assertEqual(result['findings'], [])
        self.assertEqual(self.rows(result)[self.names[2]]['behind'], 0)

    def test_ambiguous_or_invalid_uuid_never_maps_a_report_member(self):
        for variant in ('malformed_peer', 'nil_peer', 'control_tainted_peer', 'malformed_report', 'duplicate_member'):
            with self.subTest(variant=variant):
                self.configure('galera')
                other = self.answers[self.names[1] + '.example']['status']
                target = next(m for m in self.report['members'] if m['uuid'] == other['wsrep_gcomm_uuid'])
                if variant == 'malformed_peer':
                    other['wsrep_gcomm_uuid'] = target['uuid'] = 'not-a-uuid'
                elif variant == 'nil_peer':
                    other['wsrep_gcomm_uuid'] = target['uuid'] = NIL_UUID
                elif variant == 'control_tainted_peer':
                    other['wsrep_gcomm_uuid'] += '\x1b\u202e'
                elif variant == 'malformed_report':
                    target['uuid'] = other['wsrep_gcomm_uuid'] + '\u202e'
                else:
                    self.report['members'].append(copy.deepcopy(target))
                peer = self.rows(self.read())[self.names[1]]
                self.assertNotEqual(peer['outcome'], 'read')
                self.assertIsNone(peer['member_key'])

    def test_no_saved_password_never_opens_or_retrieves_that_member(self):
        self.store.profiles[1]['remember_password'] = False
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'no_password')
        self.assertEqual([c.host for c in self.clients.instances], [self.names[2] + '.example'])
        self.assertEqual([fill['profile_id'] for fill in self.store.fills], [self.names[2]])

    def test_saved_password_removed_before_spawn_refuses_sql(self):
        def forget_password(conn, sql):
            if conn.host == self.names[1] + '.example':
                self.store.profiles[1]['remember_password'] = False
        self.clients.before_query = forget_password
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'no_password')
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
        self.assertFalse(any(host == self.names[1] + '.example' for host, _, _, _ in self.clients.calls))

    def test_non_galera_peer_is_not_used(self):
        self.answers[self.names[1] + '.example']['variables'].update(wsrep_on='OFF', wsrep_provider='none')
        self.answers[self.names[1] + '.example']['status'].update(wsrep_connected='OFF', wsrep_cluster_size='0')
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'not_galera')
        self.assertEqual(result['findings'], [])

    def test_outside_group_and_stale_snapshot_refuse_before_any_open(self):
        cases = ({'group_name': ''}, {'group_name': 'different'}, {'group_name': None},
                 {'active_member_profile_id': 'not-saved'}, {'expected_generation': ''},
                 {'expected_generation': 'recreated'}, {'expected_current': None},
                 {'expected_current': dict(self.active, host='changed.example')})
        for override in cases:
            with self.subTest(override=override):
                with self.assertRaises(ValueError):
                    self.read(**override)
        self.assertEqual(self.clients.instances, [])
        self.assertEqual(self.store.fills, [])

    def test_any_member_generation_mismatch_refuses_before_any_open(self):
        self.store.profiles[2]['group_generation'] = 'other-generation'
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.clients.instances, [])
        self.assertEqual(self.store.fills, [])

    def test_non_galera_active_report_refuses_before_any_open(self):
        self.report['kind'] = 'none'
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.clients.instances, [])
        self.assertEqual(self.store.fills, [])

    def test_profiles_outside_the_group_never_open(self):
        outsider = dict(self.profiles[1], id='outside', host='outside.example', group='Other')
        self.store.profiles.append(outsider)
        result = self.read()
        self.assertEqual([p['profile_id'] for p in result['peers']], self.names)
        self.assertNotIn(outsider['host'], [c.host for c in self.clients.instances])

    def test_group_member_limit_refuses_before_secret_lookup(self):
        for number in range(3, 17):
            self.store.profiles.append(dict(self.active, id='extra-%d' % number, host='extra-%d.example' % number))
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.clients.instances, [])
        self.assertEqual(self.store.fills, [])

    def test_peer_membership_endpoint_and_generation_are_rechecked_at_login(self):
        for field, value in (('group', 'Other'), ('host', 'edited.example'),
                             ('group_generation', 'recreated')):
            with self.subTest(field=field):
                self.configure('galera')
                def change_peer(conn, sql):
                    if conn.host == self.names[1] + '.example':
                        self.store.profiles[1][field] = value
                self.clients.before_query = change_peer
                result = self.read()
                self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'failed')
                self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
                self.assertFalse(any(host == self.names[1] + '.example' for host, _, _, _ in self.clients.calls))

    def test_active_consent_is_rechecked_at_login(self):
        def remove_active(conn, sql):
            if conn.saved:
                self.store.profiles[0]['group'] = 'Other'
        self.clients.before_query = remove_active
        try:
            result = self.read()
        except ValueError:
            pass  # A whole-read refusal also safely discards this request.
        else:
            self.assertFalse(any(p['outcome'] == 'read' for p in result['peers']))
        self.assertEqual([host for host, _, _, _ in self.clients.calls], [self.active['host']])

    def test_active_guard_refuses_before_any_secret_lookup(self):
        self.guard.side_effect = ValueError('The current group changed.')
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.store.fills, [])
        self.assertEqual(self.clients.instances, [])

    def test_lost_active_consent_during_query_refuses_publication(self):
        self.clients.barrier = threading.Barrier(2)
        def remove_active(conn, sql):
            if conn.saved:
                self.store.profiles[0]['group'] = 'Other'
        self.clients.after_query = remove_active
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(len(self.clients.calls), 3)
        self.assertEqual(self.clients.active, 0)

    def test_queued_peers_without_full_query_window_never_open(self):
        clock = [0]
        def use_budget(conn, sql):
            if conn is self.active_conn:
                clock[0] = galera_peers.REQUEST_SECONDS - 20
        self.clients.after_query = use_budget
        with mock.patch.object(galera_peers.time, 'monotonic', side_effect=lambda: clock[0]):
            result = self.read()
        self.assertTrue(all(p['outcome'] == 'failed' for p in result['peers'][1:]))
        self.assertTrue(all('time budget' in p['message'] for p in result['peers'][1:]))
        self.assertEqual(self.store.fills, [])
        self.assertEqual(self.clients.instances, [])

    def test_request_cancellation_reaches_pool_and_closes_member_contexts(self):
        event, request_guard = threading.Event(), mock.Mock()
        observations = []
        def cancel_before_spawn(conn, sql):
            if conn.saved:
                observations.append((read_cancel.current(), read_cancel.current_guard()))
                event.set()
        self.clients.before_query = cancel_before_spawn
        with read_cancel.scope(event, request_guard):
            with self.assertRaises(read_cancel.CancelledRead):
                self.read()
        self.assertTrue(observations)
        self.assertTrue(all(cancel is event and guard is request_guard for cancel, guard in observations))
        self.assertEqual([host for host, _, _, _ in self.clients.calls], [self.active['host']])
        self.assertEqual(self.clients.active, 0)
        self.assertTrue(all(conn.closed for conn in self.clients.instances))

    def test_non_primary_peer_uses_cluster_rule_without_inventing_split(self):
        self.answers[self.names[1] + '.example']['status']['wsrep_cluster_status'] = 'non-Primary'
        result = self.read()
        finding = self.finding(result, 'non_primary')
        self.assertEqual(finding['status'], 'problem')
        self.assertEqual(finding['member'], self.rows(result)[self.names[1]]['member_key'])
        self.assertIn(self.names[1], finding['title'] + ' ' + finding['text'])
        self.assertNotIn('split_component', [f['id'] for f in result['findings']])

    def test_primary_history_disagreement_is_a_split_but_view_change_is_watch(self):
        for variable, value, expected_id, level in (
                ('wsrep_cluster_state_uuid', OTHER_UUID, 'split_component', 'problem'),
                ('wsrep_cluster_conf_id', '99', 'view_changed', 'watch')):
            with self.subTest(variable=variable):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status'][variable] = value
                result = self.read()
                finding = self.finding(result, expected_id)
                self.assertEqual(finding['status'], level)
                if expected_id == 'view_changed':
                    self.assertNotIn('split_component', [f['id'] for f in result['findings']])
                    self.assertIn('Refresh', finding['text'])

    def test_server_or_provider_version_mismatch_names_the_nodes(self):
        for field, variable in (('variables', 'version'), ('status', 'wsrep_provider_version')):
            with self.subTest(variable=variable):
                self.configure('galera')
                self.answers[self.names[1] + '.example'][field][variable] = 'different-version'
                finding = self.finding(self.read(), 'version_mismatch')
                self.assertEqual(finding['status'], 'watch')
                self.assertIn(self.names[1], finding['title'] + ' ' + finding['text'])
                self.assertIn(self.names[0], finding['title'] + ' ' + finding['text'])

    def test_two_donors_include_the_reports_own_node(self):
        for name in self.names[:2]:
            self.answers[name + '.example']['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
            self.answers[name + '.example']['variables']['wsrep_desync'] = 'ON'
        self.report = report_from(self.answers[self.active['host']])
        finding = self.finding(self.read(), 'multiple_desynced')
        self.assertEqual(finding['status'], 'watch')
        self.assertIn(self.names[0], finding['title'] + ' ' + finding['text'])
        self.assertIn(self.names[1], finding['title'] + ' ' + finding['text'])

    def test_two_donor_peers_are_counted_while_the_active_node_is_synced(self):
        for name in self.names[1:]:
            self.answers[name + '.example']['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
            self.answers[name + '.example']['variables']['wsrep_desync'] = 'ON'
        finding = self.finding(self.read(), 'multiple_desynced')
        self.assertEqual(finding['status'], 'watch')
        self.assertIn(self.names[1], finding['text'])
        self.assertIn(self.names[2], finding['text'])
        self.assertNotIn(self.names[0], finding['text'])

    def test_one_donor_or_unread_donor_does_not_reduce_tolerance_twice(self):
        self.answers[self.names[1] + '.example']['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
        # The report's remote row is not evidence of that node's own read.
        self.report['members'][-1]['state'] = 'Donor/Desynced'
        result = self.read()
        self.assertNotIn('multiple_desynced', [f['id'] for f in result['findings']])

    def test_duplicate_saved_connections_to_one_donor_are_one_node(self):
        self.answers[self.names[1] + '.example']['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
        self.answers[self.names[2] + '.example'] = copy.deepcopy(self.answers[self.names[1] + '.example'])
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'read')
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'duplicate_of')
        self.assertEqual(self.rows(result)[self.names[2]]['duplicate_of'], self.names[1])
        self.assertNotIn('multiple_desynced', [f['id'] for f in result['findings']])

    def test_flow_control_threshold_is_inclusive_and_names_the_peer(self):
        for fraction, expected in (('0.09999', False), ('0.1', True), ('0.7', True)):
            with self.subTest(fraction=fraction):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status']['wsrep_flow_control_paused'] = fraction
                result = self.read()
                matches = [f for f in result['findings'] if f['id'] == 'flow_control']
                self.assertEqual(bool(matches), expected)
                if matches:
                    self.assertEqual(matches[0]['status'], 'watch')
                    self.assertEqual(matches[0]['member'], self.rows(result)[self.names[1]]['member_key'])
                    self.assertIn(self.names[1], matches[0]['title'] + ' ' + matches[0]['text'])

    def test_seqno_spread_is_a_note_not_a_finding_and_behind_includes_local(self):
        highest = 9223372036854775000  # Preserve differences beyond float's exact integer range.
        for name, seqno in zip(self.names, (highest, highest - 5, highest - 2)):
            self.answers[name + '.example']['status']['wsrep_last_committed'] = str(seqno)
        self.report = report_from(self.answers[self.active['host']])
        result = self.read()
        peers = self.rows(result)
        self.assertEqual(peers[self.names[1]]['behind'], 5)
        self.assertEqual(peers[self.names[2]]['behind'], 2)
        self.assertEqual(peers[self.names[1]]['last_committed'], highest - 5)
        self.assertEqual(result['findings'], [])
        self.assertRegex(' '.join(result['notes']), r'\b5\b')

    def test_undefined_or_malformed_seqno_is_not_subtracted(self):
        for seqno in ('-1', 'NaN', 'inf', 'not-a-sequence', '12.5', str(2 ** 63), '9' * 4000):
            with self.subTest(seqno=seqno):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status']['wsrep_last_committed'] = seqno
                result = self.read()
                self.assertIsNone(self.rows(result)[self.names[1]]['behind'])
                self.assertIsNone(self.rows(result)[self.names[1]]['last_committed'])
                self.assertEqual(self.rows(result)[self.names[2]]['behind'], 0)
                self.assertEqual(result['findings'], [])

    def test_nonfinite_or_out_of_range_flow_fraction_is_not_a_finding(self):
        for fraction in ('NaN', 'inf', '-inf', '-0.1', '1.1'):
            with self.subTest(fraction=fraction):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status']['wsrep_flow_control_paused'] = fraction
                result = self.read()
                self.assertNotIn('flow_control', [f['id'] for f in result['findings']])
                if fraction in ('NaN', 'inf', '-inf'):
                    self.assertIsNone(self.rows(result)[self.names[1]]['metrics']['flow_control_paused'])

    def test_optional_absent_status_names_are_none_and_do_not_invent_findings(self):
        optional = ('wsrep_provider_version', 'wsrep_local_state_uuid', 'wsrep_cluster_status',
                    'wsrep_flow_control_paused_ns', 'wsrep_local_cached_downto', 'wsrep_gmcast_segment',
                    'wsrep_evs_delayed', 'wsrep_evs_repl_latency', 'wsrep_flow_control_paused',
                    'wsrep_last_committed')
        answer = self.answers[self.names[1] + '.example']
        for variable in optional:
            answer['status'].pop(variable, None)
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'read')
        for variable in optional:
            self.assertIsNone(peer['metrics'][variable[len('wsrep_'):]], variable)
        self.assertIsNone(peer['behind'])
        self.assertEqual(result['findings'], [])

    def test_degraded_recordings_map_only_members_proved_by_the_current_view(self):
        for name in (self.names[0], self.names[2]):
            self.answers[name + '.example'] = recording('galera-degraded-' + name)
        self.report = report_from(self.answers[self.active['host']])
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'outside_view')
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
        self.assertEqual(self.finding(result, 'outside_view')['status'], 'problem')
        self.assertEqual(self.finding(result, 'no_tolerance')['status'], 'watch')

    def test_peer_findings_is_pure_and_ignores_failed_entries(self):
        result = self.read()
        peers = result['peers']
        rejected = copy.deepcopy(peers[1])
        rejected.update(outcome='failed', cluster_status='non-Primary', state='Donor/Desynced',
                        version='another-version', provider_version='another-provider')
        rejected['metrics'].update(flow_control_paused=0.9, cluster_conf_id=999,
                                   cluster_state_uuid='different-state')
        peers[1] = rejected
        before = copy.deepcopy((self.report, peers))
        self.assertEqual(galera_peers.peer_findings(self.report, peers), [])
        self.assertEqual((self.report, peers), before)

    def test_concurrency_is_bounded_and_all_contexts_close(self):
        for number in range(3, 9):
            profile = dict(self.profiles[1], id='extra-%d' % number, host='extra-%d.example' % number)
            self.store.profiles.append(profile)
            self.store.secrets[profile['id']] = 'private-password-' + profile['id']
            self.answers[profile['host']] = copy.deepcopy(self.answers[self.names[1] + '.example'])
        self.clients.barrier = threading.Barrier(4)
        self.read()
        self.assertEqual(len(self.clients.instances), 8)
        self.assertEqual(self.clients.peak, 4)

    def test_mixed_recordings_inside_a_sample_never_produce_a_read_row(self):
        peer_host = self.names[1] + '.example'
        other = self.answers[self.names[2] + '.example']
        def switched_statements(conn, sql, answer):
            if conn.host == peer_host:
                return packet_response(sql, answer, variables=other['variables'], status=other['status'])
            return packet_response(sql, answer)
        self.clients.response = switched_statements
        result = self.read()
        rejected = self.rows(result)[self.names[1]]
        self.assertNotEqual(rejected['outcome'], 'read')
        self.assertIsNone(rejected['member_key'])
        self.assertIsNone(rejected['last_committed'])
        self.assertTrue(all(value is None for value in rejected['metrics'].values()))
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')

    def test_status_switch_after_bound_variables_is_rejected(self):
        peer_host = self.names[1] + '.example'
        other = self.answers[self.names[2] + '.example']
        def switched_status(conn, sql, answer):
            return packet_response(sql, answer, status=other['status']) if conn.host == peer_host else packet_response(sql, answer)
        self.clients.response = switched_status
        peer = self.rows(self.read())[self.names[1]]
        self.assertNotEqual(peer['outcome'], 'read')
        self.assertIsNone(peer['member_key'])
        self.assertIsNone(peer['last_committed'])

    def test_active_comparison_uses_bound_sample_instead_of_old_report_fields(self):
        self.report['server_version'] = 'old-report-version'
        self.report['cluster'].update(uuid=OTHER_UUID, component='non-Primary')
        self.report['galera']['metrics'].update(last_committed=9000000, local_state_comment='Donor/Desynced')
        for member in self.report['members']:
            if member.get('local'):
                member['state'] = 'Donor/Desynced'
                member['metrics'].update(last_committed=9000000, local_state_comment='Donor/Desynced')
        result = self.read()
        active = self.rows(result)[self.names[0]]
        self.assertEqual(active['state'], 'Synced')
        self.assertEqual(active['version'], self.answers[self.active['host']]['variables']['version'])
        self.assertEqual(result['findings'], [])
        self.assertTrue(all(peer['behind'] in (0, None) for peer in result['peers']))
        self.assertEqual(sum(host == self.active['host'] for host, _, _, _ in self.clients.calls), 1)
        self.assertNotIn(self.names[0], [value['profile_id'] for value in self.store.fills])

    def test_active_identity_switch_cannot_borrow_the_reports_local_member(self):
        def switched_active(conn, sql, answer):
            if conn is self.active_conn:
                return packet_response(sql, self.answers[self.names[1] + '.example'])
            return packet_response(sql, answer)
        self.clients.response = switched_active
        active = self.rows(self.read())[self.names[0]]
        self.assertNotEqual(active['outcome'], 'read')
        self.assertIsNone(active['member_key'])
        self.assertIsNone(active['last_committed'])

    def test_peer_state_findings_have_clusters_ids_and_severities(self):
        cases = (
            ({'wsrep_cluster_status': 'non-Primary', 'wsrep_local_state_comment': 'Joining',
              'wsrep_connected': 'ON', 'wsrep_ready': 'OFF'}, 'state_transfer', 'watch'),
            ({'wsrep_ready': 'OFF'}, 'not_ready', 'problem'),
            ({'wsrep_connected': 'OFF'}, 'not_connected', 'problem'),
            ({'wsrep_local_state_comment': 'Donor/Desynced'}, 'local_state', 'watch'),
            ({'wsrep_local_state_comment': 'Joined'}, 'local_state', 'watch'),
            ({'wsrep_local_state_comment': 'Initialized'}, 'local_state', 'problem'),
        )
        for changes, finding_id, level in cases:
            with self.subTest(changes=changes):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                answer['status'].update(changes)
                expected = {item['id']: item['status'] for item in report_from(answer)['findings']}
                result = self.read()
                finding = self.finding(result, finding_id)
                self.assertEqual(finding['status'], expected[finding_id])
                self.assertEqual(finding['status'], level)
                self.assertEqual(finding['member'], self.rows(result)[self.names[1]]['member_key'])
                if finding_id == 'state_transfer':
                    self.assertFalse(any(item['status'] == 'problem' for item in result['findings']))
                    self.assertNotIn('split_component', [item['id'] for item in result['findings']])

    def test_incomplete_peer_has_named_note_and_no_severity_findings(self):
        answer = self.answers[self.names[1] + '.example']
        answer['status'].pop('wsrep_ready')
        answer['status'].update(wsrep_cluster_status='non-Primary', wsrep_cluster_state_uuid=OTHER_UUID,
                                wsrep_flow_control_paused='0.8')
        answer['variables']['version'] = 'different-version'
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'read')
        self.assertEqual(result['findings'], [])
        notes = ' '.join(result['notes'])
        self.assertIn(self.names[1], notes)
        self.assertIn('wsrep_ready', notes)
        self.assertIsNone(peer['behind'])

    def test_wsrep_off_connected_provider_retains_cluster_problem(self):
        for hidden_uuid in (False, True):
            with self.subTest(hidden_uuid=hidden_uuid):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                answer['variables']['wsrep_on'] = 'OFF'
                if hidden_uuid:
                    answer['status'].pop('wsrep_gcomm_uuid')
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                finding = self.finding(result, 'wsrep_off')
                self.assertEqual(finding['status'], 'problem')
                self.assertIn(self.names[1], finding['title'] + ' ' + finding['text'])
                if hidden_uuid:
                    self.assertEqual(peer['outcome'], 'unproved')
                    self.assertIsNone(peer['member_key'])
                    self.assertNotIn('member', finding)
                    self.assertIsNone(peer['behind'])
                else:
                    self.assertEqual(peer['outcome'], 'read')
                    self.assertEqual(finding['member'], peer['member_key'])

    def test_hidden_wsrep_off_identity_never_uses_failed_or_partial_packets(self):
        for partial in (False, True):
            with self.subTest(partial=partial):
                self.configure('galera')
                host = self.names[1] + '.example'
                answer = self.answers[host]
                answer['variables']['wsrep_on'] = 'OFF'
                answer['status'].pop('wsrep_gcomm_uuid')
                def fail_packet(conn, sql, value):
                    if conn.host == host:
                        if partial:
                            raise connector.PartialReadError('ERROR 1142 (42000) at line 2: read denied',
                                                             packet_response(sql, value))
                        raise connector.ConnectorError('ERROR 1045: password=secret access denied')
                    return packet_response(sql, value)
                self.clients.response = fail_packet
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                self.assertEqual(peer['outcome'], 'refused')
                self.assertIsNone(peer['member_key'])
                self.assertIsNone(peer['last_committed'])
                self.assertNotIn('wsrep_off', [item['id'] for item in result['findings']])

    def test_hidden_wsrep_off_fallback_rejects_mismatched_prefix_or_duplicate_marker(self):
        for defect in ('different_prefix', 'duplicate_marker'):
            with self.subTest(defect=defect):
                self.configure('galera')
                host = self.names[1] + '.example'
                answer = self.answers[host]
                answer['variables']['wsrep_on'] = 'OFF'
                answer['status'].pop('wsrep_gcomm_uuid')
                def corrupt_packet(conn, sql, value):
                    if conn.host != host:
                        return packet_response(sql, value)
                    if defect == 'different_prefix':
                        other = copy.deepcopy(self.answers[self.names[2] + '.example']['variables'])
                        other['wsrep_on'] = 'OFF'
                        return packet_response(sql, value, variables=other)
                    response = packet_response(sql, value)
                    marker = re.search(r"SELECT '(myflames_evidence_[0-9a-f]{32})';\n", sql).group(1)
                    return response + marker + '\n'
                self.clients.response = corrupt_packet
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                self.assertEqual(peer['outcome'], 'mismatch')
                self.assertIsNone(peer['member_key'])
                self.assertIsNone(peer['last_committed'])
                self.assertNotIn('wsrep_off', [item['id'] for item in result['findings']])

    def test_missing_uuid_does_not_supply_comparison_metrics(self):
        self.answers[self.names[1] + '.example']['status'].pop('wsrep_gcomm_uuid')
        peer = self.rows(self.read())[self.names[1]]
        self.assertEqual(peer['outcome'], 'unproved')
        self.assertIsNone(peer['member_key'])
        self.assertIsNone(peer['last_committed'])
        self.assertIsNone(peer['behind'])

    def test_non_primary_history_and_nil_or_malformed_primary_history_are_not_splits(self):
        for state, uuid in (('non-Primary', OTHER_UUID), ('Primary', NIL_UUID),
                            ('Primary', 'invalid-history'), ('Primary', None)):
            with self.subTest(state=state, uuid=uuid):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status'].update(
                    wsrep_cluster_status=state, wsrep_cluster_state_uuid=uuid)
                result = self.read()
                self.assertNotIn('split_component', [item['id'] for item in result['findings']])

    def test_sequence_spread_needs_one_valid_local_history(self):
        for uuid in (OTHER_UUID, NIL_UUID, 'invalid-history', None):
            with self.subTest(uuid=uuid):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status'].update(
                    wsrep_local_state_uuid=uuid, wsrep_last_committed='1')
                result = self.read()
                self.assertTrue(all(peer['behind'] is None for peer in result['peers']))
                self.assertIn('unavailable', ' '.join(result['notes']))
                self.assertIn(self.names[1], ' '.join(result['notes']))

    def test_one_committed_position_does_not_invent_a_zero_spread(self):
        for name in self.names[1:]:
            self.answers[name + '.example']['status'].pop('wsrep_last_committed')
        result = self.read()
        self.assertTrue(all(peer['behind'] is None for peer in result['peers']))
        self.assertIn('unavailable', ' '.join(result['notes']))
        self.assertNotRegex(' '.join(result['notes']), r'spread is 0\b')

    def test_sequence_spread_never_subtracts_duplicate_observations_of_one_node(self):
        self.answers[self.active['host']]['status'].pop('wsrep_last_committed')
        self.answers[self.names[2] + '.example'] = copy.deepcopy(self.answers[self.names[1] + '.example'])
        self.answers[self.names[2] + '.example']['status']['wsrep_last_committed'] = '1'
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'duplicate_of')
        self.assertTrue(all(peer['behind'] is None for peer in result['peers']))
        self.assertIn('unavailable', ' '.join(result['notes']))

    def test_uuid_case_is_normalized_and_existing_address_key_is_preserved(self):
        answer = self.answers[self.names[1] + '.example']
        target = next(member for member in self.report['members']
                      if member['uuid'] == answer['status']['wsrep_gcomm_uuid'])
        target['key'] = 'node:galera-2.example:3306'
        target['uuid'] = target['uuid'].upper()
        peer = self.rows(self.read())[self.names[1]]
        self.assertEqual(peer['outcome'], 'read')
        self.assertEqual(peer['member_key'], target['key'])

    def test_long_existing_address_member_key_is_preserved(self):
        answer = self.answers[self.names[1] + '.example']
        target = next(member for member in self.report['members']
                      if member['uuid'] == answer['status']['wsrep_gcomm_uuid'])
        target['key'] = 'node:' + '.'.join(['member' * 8] * 3) + '.example:3306'
        self.assertGreater(len(target['key']), 128)
        peer = self.rows(self.read())[self.names[1]]
        self.assertEqual(peer['outcome'], 'read')
        self.assertEqual(peer['member_key'], target['key'])

    def test_pxc_view_fallback_upgrades_remote_member_keys_to_uuid(self):
        self.configure('pxc')
        answer = self.answers[self.active['host']]
        self.report = cluster.galera_status(Server(answer['variables'], {}), answer['status'], None, answer['pxc'])
        remotes = [member for member in self.report['members'] if not member['local']]
        self.assertTrue(all(member['key'] == 'node:' + member['uuid'] for member in remotes))
        result = self.read()
        for name in self.names[1:]:
            peer = self.rows(result)[name]
            target = next(member for member in remotes if member['uuid'] == self.answers[name + '.example']['status']['wsrep_gcomm_uuid'])
            self.assertEqual(peer['outcome'], 'read')
            self.assertEqual(peer['member_key'], target['key'])

    def test_proved_isolated_node_is_outside_view_and_named_without_member_mapping(self):
        answer = self.answers[self.names[1] + '.example']
        answer['status'].update(wsrep_gcomm_uuid=OTHER_UUID, wsrep_cluster_status='non-Primary')
        answer['variables']['wsrep_node_name'] = 'isolated-node'
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'outside_view')
        self.assertIsNone(peer['member_key'])
        self.assertEqual(peer['metrics']['gcomm_uuid'], OTHER_UUID)
        finding = self.finding(result, 'outside_view')
        self.assertEqual(finding['status'], 'problem')
        self.assertIn('isolated-node', finding['title'] + ' ' + finding['text'])
        self.assertIn('saved connection ' + self.names[1], finding['title'] + ' ' + finding['text'])
        self.assertNotIn('member', finding)

    def test_findings_use_proved_member_name_with_saved_connection_only_as_route(self):
        answer = self.answers[self.names[2] + '.example']
        self.answers[self.names[1] + '.example'] = copy.deepcopy(answer)
        self.store.profiles[2]['remember_password'] = False
        self.answers[self.names[1] + '.example']['status']['wsrep_ready'] = 'OFF'
        result = self.read()
        finding = self.finding(result, 'not_ready')
        text = finding['title'] + ' ' + finding['text']
        self.assertIn(self.names[2], text)
        self.assertIn('read through saved connection ' + self.names[1], text)
        self.assertEqual(finding['member'], 'node:' + answer['status']['wsrep_gcomm_uuid'])

    def test_duplicate_conflicting_observations_keep_the_worse_cluster_verdict(self):
        for worse_first in (False, True):
            with self.subTest(worse_first=worse_first):
                self.configure('galera')
                self.answers[self.names[2] + '.example'] = copy.deepcopy(self.answers[self.names[1] + '.example'])
                name = self.names[1] if worse_first else self.names[2]
                self.answers[name + '.example']['status']['wsrep_cluster_status'] = 'non-Primary'
                result = self.read()
                self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'duplicate_of')
                self.assertEqual(self.rows(result)[self.names[2]]['duplicate_of'], self.names[1])
                self.assertEqual(self.finding(result, 'non_primary')['status'], 'problem')
                self.assertTrue(any('conflict' in (item['title'] + ' ' + item['text']).lower()
                                    for item in result['findings']) or
                                'conflict' in ' '.join(result['notes']).lower())
                self.assertNotIn('split_component', [item['id'] for item in result['findings']])

    def test_active_alias_worse_observation_names_the_proved_active_member(self):
        self.answers[self.names[1] + '.example'] = copy.deepcopy(self.answers[self.active['host']])
        self.answers[self.names[1] + '.example']['status']['wsrep_cluster_status'] = 'non-Primary'
        result = self.read()
        alias = self.rows(result)[self.names[1]]
        self.assertEqual(alias['outcome'], 'duplicate_of')
        self.assertEqual(alias['duplicate_of'], self.names[0])
        self.assertIsNone(alias['member_key'])
        finding = self.finding(result, 'non_primary')
        self.assertEqual(finding['status'], 'problem')
        self.assertEqual(finding['member'], self.report['local'])
        self.assertIn(self.names[0], finding['title'] + ' ' + finding['text'])
        self.assertIn('read through saved connection ' + self.names[1], finding['title'] + ' ' + finding['text'])

    def test_duplicate_non_primary_observation_does_not_erase_an_observed_history_split(self):
        second = self.answers[self.names[1] + '.example']
        second['status']['wsrep_cluster_state_uuid'] = OTHER_UUID
        self.answers[self.names[2] + '.example'] = copy.deepcopy(second)
        self.answers[self.names[2] + '.example']['status']['wsrep_cluster_status'] = 'non-Primary'
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'duplicate_of')
        self.assertEqual(self.finding(result, 'non_primary')['status'], 'problem')
        self.assertEqual(self.finding(result, 'split_component')['status'], 'problem')

    def test_duplicate_worse_readiness_verdict_does_not_erase_observed_donor(self):
        self.answers[self.active['host']]['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
        second = self.answers[self.names[1] + '.example']
        second['status']['wsrep_local_state_comment'] = 'Donor/Desynced'
        self.answers[self.names[2] + '.example'] = copy.deepcopy(second)
        self.answers[self.names[2] + '.example']['status'].update(wsrep_local_state_comment='Synced',
                                                               wsrep_ready='OFF')
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'duplicate_of')
        self.assertEqual(self.finding(result, 'not_ready')['status'], 'problem')
        self.assertEqual(self.finding(result, 'multiple_desynced')['status'], 'watch')

    def test_judgement_exception_discards_the_complete_peer_sample(self):
        original = cluster.galera_status
        def judge(server, status, *args, **kwargs):
            if server.variables.get('wsrep_node_name') == self.names[1]:
                raise RuntimeError('judgement failed password=private-password-galera-2 secret_payload')
            return original(server, status, *args, **kwargs)
        with mock.patch.object(cluster, 'galera_status', side_effect=judge), \
                mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger, \
                contextlib.redirect_stderr(io.StringIO()):
            result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'failed')
        self.assertIsNone(peer['member_key'])
        self.assertIsNone(peer['last_committed'])
        self.assertTrue(all(value is None for value in peer['metrics'].values()))
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
        self.assertEqual(logger.call_count, 1)
        self.assertNotIn('secret_payload', json.dumps(result))

    def test_hostile_text_is_sanitized_bounded_and_seqno_range_is_strict(self):
        answer = self.answers[self.names[1] + '.example']
        target = next(member for member in self.report['members']
                      if member['uuid'] == answer['status']['wsrep_gcomm_uuid'])
        target['name'] = 'member\x1b\u202e\ud800</script>' + 'x' * 1000
        answer['status'].update(wsrep_local_state_comment='\x1b\u202e</script>' + 'x' * 300000,
                                wsrep_evs_state='\x1b\u202e</script>' + 'x' * 300000,
                                wsrep_evs_delayed='\x1b\u202e</script>' + 'x' * 300000,
                                wsrep_evs_repl_latency='\x1b\u202e</script>' + 'x' * 300000,
                                wsrep_last_committed='9' * 4000,
                                wsrep_local_cached_downto='9' * 4000)
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'read')
        self.assertIsNone(peer['last_committed'])
        self.assertIsNone(peer['metrics']['local_cached_downto'])
        def visit(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    visit(key)
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)
            elif isinstance(value, str):
                self.assertFalse(any(unicodedata.category(char) in ('Cc', 'Cf', 'Cs') for char in value))
                self.assertLessEqual(len(value), 4096)
        visit(result)
        for key in ('state', 'cluster_status', 'version', 'provider_version', 'member_name'):
            if peer.get(key) is not None:
                self.assertLessEqual(len(peer[key]), 128, key)
        for key, value in peer['metrics'].items():
            if isinstance(value, str):
                self.assertLessEqual(len(value), 4096 if key in ('evs_delayed', 'evs_repl_latency') else 128, key)
        self.assertIn('</script>', peer['state'])
        self.assertLess(len(json.dumps(result, allow_nan=False)), 50000)

    def assert_invalid_identity(self, result):
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'invalid_identity')
        schema = json.loads((Path(__file__).resolve().parent.parent /
                             'docs/schemas/galera-peers-1.0.json').read_text(encoding='utf-8'))
        self.assertIn(peer['outcome'], schema['$defs']['peer']['properties']['outcome']['enum'])
        self.assertIn(peer['outcome'], schema['$defs']['peer']['oneOf'][1]['properties']['outcome']['enum'])
        self.assertEqual(peer['message'],
                         'This server reported an identity myflames cannot check safely '
                         '(for example an invalid version or an unusual host name), so nothing from it is shown.')
        for key in ('member_key', 'member_name', 'node_uuid', 'state', 'cluster_status',
                    'last_committed', 'version', 'provider_version', 'desync', 'read_at', 'behind'):
            self.assertIsNone(peer[key], key)
        self.assertTrue(all(value is None for value in peer['metrics'].values()))
        self.assertEqual(peer['findings'], [])
        self.assertEqual(peer['notes'], [])
        self.assertNotIn('</script>', json.dumps(result))

    def test_hostile_version_fails_closed_without_retaining_server_text(self):
        versions = ['11.8.9-MariaDB\0</script>' + 'x' * 500000,
                    '11.8.9-MariaDB\r</script>', '11.8.9-MariaDB\n</script>',
                    'x' * 65, '\u00e9' * 33]
        for version in versions:
            with self.subTest(version_length=len(version)):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['variables']['version'] = version
                result = self.read()
                self.assert_invalid_identity(result)
                self.assertNotIn(version, json.dumps(result, ensure_ascii=False))

    def test_unsafe_host_name_fails_closed_with_the_identity_reason(self):
        for hidden_uuid in (False, True):
            with self.subTest(hidden_uuid=hidden_uuid):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                answer['variables']['hostname'] = 'unsafe host</script>'
                if hidden_uuid:
                    answer['variables']['wsrep_on'] = 'OFF'
                    answer['status'].pop('wsrep_gcomm_uuid')
                self.assert_invalid_identity(self.read())

    def test_hidden_uuid_does_not_allow_an_invalid_version_observation(self):
        answer = self.answers[self.names[1] + '.example']
        answer['variables'].update(version='11.8.9-MariaDB\0</script>', wsrep_on='OFF')
        answer['status'].pop('wsrep_gcomm_uuid')
        self.assert_invalid_identity(self.read())

    def test_unreachable_peer_keeps_the_generic_failure_message(self):
        self.clients.failures[self.names[1] + '.example'] = connector.ConnectorError(
            'Unreachable: password=private-password-galera-2 </script>')
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'failed')
        self.assertEqual(peer['message'], 'This saved connection could not be read.')
        self.assertIsNone(peer['member_key'])
        self.assertIsNone(peer['version'])
        self.assertNotIn('</script>', json.dumps(result))
        self.assertNotIn('private-password', json.dumps(result))

    def test_server_login_refusals_are_typed_without_retaining_untrusted_error_text(self):
        # A real server diagnostic is evidence that mysqld answered, even
        # though the binder could not read its identity prefix.
        for recovery in (False, True):
            for code in (1040, 1045, 1129, 1130, 1999, 3000):
                for typed in (False, True):
                    with self.subTest(recovery=recovery, code=code, typed=typed):
                        self.configure('galera')
                        text = 'private-password-galera-2 </script>'
                        error = connector.ConnectorError(text if typed else 'ERROR %d: %s' % (code, text))
                        if typed:
                            error.server_error_code = code
                        self.clients.failures[self.names[1] + '.example'] = error
                        result = self.read(report=None if recovery else self.report, recovery=recovery)
                        peer = self.rows(result)[self.names[1]]
                        self.assertEqual(peer['outcome'], 'refused')
                        self.assertEqual(peer['message'], 'This server answered but refused the read.')
                        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
                        for key in ('member_key', 'node_uuid', 'state', 'cluster_status', 'last_committed'):
                            self.assertIsNone(peer[key], key)
                        self.assertNotIn('recovery', peer)
                        self.assertTrue(all(value is None for value in peer['metrics'].values()))
                        self.assertEqual(peer['findings'], [])
                        for private in ('private-password', '</script>', 'ERROR'):
                            self.assertNotIn(private, json.dumps(result))
                        self.assertEqual(len(self.clients.calls), 3)
        schema = json.loads((Path(__file__).resolve().parent.parent /
                             'docs/schemas/galera-peers-1.0.json').read_text(encoding='utf-8'))
        self.assertIn('refused', schema['$defs']['peer']['properties']['outcome']['enum'])
        self.assertIn('refused', schema['$defs']['peer']['oneOf'][1]['properties']['outcome']['enum'])

    def test_client_errors_and_timeouts_do_not_claim_the_server_answered(self):
        for code in (2000, 2002, 2003, 2005, 2999, None):
            for typed in (False, True):
                with self.subTest(code=code, typed=typed):
                    self.configure('galera')
                    error = connector.ConnectorError('The connection timed out.' if typed or code is None
                                                     else 'ERROR %d: connection unavailable' % code)
                    if typed:
                        error.server_error_code = code
                    self.clients.failures[self.names[1] + '.example'] = error
                    result = self.read(report=None, recovery=True)
                    peer = self.rows(result)[self.names[1]]
                    self.assertEqual(peer['outcome'], 'failed')
                    self.assertEqual(peer['message'], 'This saved connection could not be read.')
                    self.assertNotIn('recovery', peer)
                    self.assertNotIn('running', peer)
                    self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')

    def test_server_answered_follows_binder_failure_without_looping_or_parsing_untyped_exceptions(self):
        wrapper = connector.ConnectorError('The server identity could not be checked.')
        wrapper.read_failure = connector.ConnectorError('ERROR 1045: private-password')
        self.assertTrue(galera_peers._server_answered(wrapper))
        wrapper.read_failure = wrapper
        self.assertFalse(galera_peers._server_answered(wrapper))
        self.assertFalse(galera_peers._server_answered(ValueError('ERROR 1045: invalid local option')))
        wrapper.read_failure = None
        for code in (True, False, 0, -1045, '1045'):
            wrapper.server_error_code = code
            self.assertFalse(galera_peers._server_answered(wrapper))

    def test_handshake_errors_after_the_server_greeting_count_as_answered(self):
        # mysql-server sql-common/client.cc reads the initial packet (:7043)
        # before the client can raise 2007 (:7069), 2026 (:4516-4818), 2059
        # (:5693) or 2061 (client_authentication.cc:526), and before it reads
        # the authorization packet (:6076): each proves the server answered.
        answered = {
            2007: 'ERROR 2007 (HY000): protocol mismatch; server version = 11, client version = 10',
            2026: 'ERROR 2026 (HY000): TLS/SSL error: certificate verify failed',
            2059: "ERROR 2059 (HY000): Authentication plugin 'auth_test_plugin' cannot be loaded",
            2061: 'ERROR 2061 (HY000): Authentication plugin reported an error',
            2013: "ERROR 2013 (HY000): Lost connection to MySQL server at "
                  "'reading authorization packet', system error: 32",
        }
        for typed in (False, True):
            for code, text in answered.items():
                with self.subTest(code=code, typed=typed):
                    error = connector.ConnectorError('The connection timed out.' if typed else text)
                    if typed:
                        error.server_error_code = code
                    # Only the message text can place a 2013 past the greeting.
                    self.assertEqual(galera_peers._server_answered(error), not (typed and code == 2013))
        # 2013 while reading the initial communication packet, the ordinary
        # connect failures and time-outs still do not prove an answer.
        silent = (
            'ERROR 2002 (HY000): connection refused',
            'ERROR 2003 (HY000): no route to host',
            'ERROR 2005 (HY000): unknown host',
            "ERROR 2013 (HY000): Lost connection to MySQL server at "
            "'reading initial communication packet', system error: 32",
            'The connection timed out.',
        )
        for text in silent:
            with self.subTest(text=text):
                self.assertFalse(galera_peers._server_answered(connector.ConnectorError(text)))

    def test_redacted_reraise_keeps_the_classification_attributes(self):
        # A one-character password changes the redacted text, so the group
        # context rebuilds the error (ui._reraise_redacted); the rebuilt
        # error must still classify as answered (hardening 4).
        from myflames import ui
        binder = connector.ConnectorError('The server identity could not be checked for R')
        binder.read_failure = connector.ConnectorError(
            "ERROR 2026 (HY000): TLS/SSL error: the certificate of R expired")
        binder.read_failure.server_error_code = 2026
        with self.assertRaises(connector.ConnectorError) as caught:
            ui._reraise_redacted(binder, 'R')
        rebuilt = caught.exception
        self.assertNotIn(' for R', str(rebuilt))
        self.assertFalse(hasattr(rebuilt, 'server_error_code'))
        self.assertIs(rebuilt.read_failure, binder.read_failure)
        self.assertTrue(galera_peers._server_answered(rebuilt))
        # Without the attribute the same rebuilt error does not classify.
        binder.read_failure = None
        with self.assertRaises(connector.ConnectorError) as caught:
            ui._reraise_redacted(binder, 'R')
        self.assertIsNone(caught.exception.read_failure)
        self.assertFalse(galera_peers._server_answered(caught.exception))

    def test_recovery_reads_active_once_without_a_cluster_report(self):
        result = self.read(report=None, recovery=True)
        self.assertEqual([peer['outcome'] for peer in result['peers']], ['skipped_active', 'read', 'read'])
        self.assertEqual(len(self.clients.calls), 3)
        self.assertEqual(len(self.clients.instances), 2)
        self.assertEqual([fill['profile_id'] for fill in self.store.fills], self.names[1:])
        for peer in result['peers']:
            self.assertIsNone(peer['member_key'])
            facts = peer['recovery']
            self.assertEqual(facts['engine'], 'mariadb')
            self.assertEqual(facts['product'], 'galera')
            own = [member for member in facts['component_members'] if member['local']]
            self.assertEqual(len(own), 1)
            self.assertEqual(own[0]['uuid'], peer['node_uuid'])
            self.assertEqual(own[0]['address'], facts['address'])
            self.assertEqual(len(facts['component_members']), 3)
            self.assertTrue(all(member['uuid'] is None for member in facts['component_members']
                                if not member['local']))
            self.assertFalse(any('member' in item for item in peer['findings']))

    def test_peer_workers_share_only_captured_passwords_with_request_redaction(self):
        active_secret = 'active-request-password'
        self.active_conn.password = active_secret
        peer_secret = self.store.secrets[self.names[1]]
        self.answers[self.names[1] + '.example']['variables']['datadir'] = '/data/' + peer_secret
        contexts = []
        self.clients.before_query = lambda conn, sql: contexts.append(request_secrets.current())
        with request_secrets.scope() as registry:
            result = self.read(report=None, recovery=True)
            expected = {active_secret} | {self.store.secrets[name] for name in self.names[1:]}
            self.assertEqual(request_secrets.values(), expected)
            self.assertEqual(len(contexts), 3)
            self.assertTrue(all(context is registry for context in contexts))
            # This is the endpoint's redaction step, using only the credentials
            # captured during authorized reads, never another secret lookup.
            for password in request_secrets.values():
                result = dbops.redact_value(result, password)
            self.assertNotIn(peer_secret, json.dumps(result))
            self.assertIn('[redacted]', json.dumps(result))
        self.assertEqual(registry.values(), set())

    def test_recovery_can_open_active_saved_route_once_and_keep_failed_inventory(self):
        self.clients.failures[self.names[0] + '.example'] = connector.ConnectorError('server stopped')
        result = self.read(report=None, recovery=True, active_conn=None)
        self.assertEqual([peer['outcome'] for peer in result['peers']], ['failed', 'read', 'read'])
        self.assertEqual(len(self.clients.calls), 3)
        self.assertEqual(len(self.clients.instances), 3)
        self.assertEqual({fill['profile_id'] for fill in self.store.fills}, set(self.names))
        self.assertNotIn('recovery', result['peers'][0])
        self.assertIsNone(result['peers'][0]['node_uuid'])

    def test_recovery_keeps_all_failed_or_unsaved_profiles_without_stopped_inference(self):
        self.store.profiles[1]['remember_password'] = False
        for name in (self.names[0], self.names[2]):
            self.clients.failures[name + '.example'] = connector.ConnectorError('access denied')
        result = self.read(report=None, recovery=True, active_conn=None)
        self.assertEqual([peer['outcome'] for peer in result['peers']], ['failed', 'no_password', 'failed'])
        self.assertEqual(len(result['peers']), 3)
        self.assertEqual(len(self.clients.calls), 2)
        self.assertTrue(all('running' not in peer and 'recovery' not in peer for peer in result['peers']))

    def test_recovery_provider_facts_and_paths_are_read_in_same_packet_without_raw_options(self):
        options = ('base_dir = /srv/provider; pc.ignore_quorum = false; pc.ignore_sb = false; '
                   'pc.recovery = true; zz.private = do-not-return-this-provider-option; ')
        for answer in self.answers.values():
            answer['variables'].update(datadir='/srv/database/', wsrep_data_home_dir='/srv/state/',
                                       wsrep_provider_options=options)
        result = self.read(report=None, recovery=True)
        for peer in result['peers']:
            facts = peer['recovery']
            self.assertEqual(facts['datadir'], '/srv/database')
            self.assertEqual(facts['wsrep_data_home_dir'], '/srv/state')
            self.assertEqual(facts['provider_facts'], {'base_dir': '/srv/provider', 'pc.recovery': True,
                                                     'pc.ignore_sb': False, 'pc.ignore_quorum': False})
        self.assertNotIn(options, json.dumps(result))
        self.assertNotIn('do-not-return-this-provider-option', json.dumps(result))
        self.assertNotIn('wsrep_provider_options', json.dumps(result))
        for unused_host, sql, unused_flags, unused_timeout in self.clients.calls:
            for name in ('datadir', 'wsrep_data_home_dir', 'wsrep_provider_options'):
                self.assertIn("'%s'" % name, sql)

    def test_recovery_rejects_one_members_contradictory_engine_product_without_losing_other_members(self):
        self.answers[self.names[1] + '.example']['variables']['version_comment'] = 'Percona XtraDB Cluster (GPL)'
        result = self.read(report=None, recovery=True)
        self.assertEqual([peer['outcome'] for peer in result['peers']],
                         ['skipped_active', 'invalid_identity', 'read'])
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['message'], 'This server answered, but its install facts could not be used.')
        self.assertNotIn('recovery', peer)
        for key in ('member_key', 'node_uuid', 'state', 'cluster_status', 'last_committed'):
            self.assertIsNone(peer[key], key)
        self.assertTrue(all(value is None for value in peer['metrics'].values()))
        self.assertEqual(peer['findings'], [])
        self.assertEqual(peer['notes'], [])
        self.assertEqual(len(self.clients.calls), 3)
        self.assertNotIn('Percona XtraDB Cluster', json.dumps(result))

    def test_recovery_path_limit_rejects_overlong_facts_without_truncation(self):
        for field in ('datadir', 'wsrep_data_home_dir', 'base_dir'):
            for size in (4095, 4096, 4097, 5001):
                with self.subTest(field=field, size=size):
                    self.configure('galera')
                    path = '/' + 'a' * (size - 1)
                    variables = self.answers[self.names[1] + '.example']['variables']
                    variables.update(datadir='/srv/database', wsrep_data_home_dir='/srv/provider',
                                     wsrep_provider_options='base_dir = /srv/provider; pc.ignore_sb = false;')
                    if field == 'base_dir':
                        variables['wsrep_provider_options'] = 'base_dir = %s; pc.ignore_sb = false;' % path
                    else:
                        variables[field] = path
                    result = self.read(report=None, recovery=True)
                    peer = self.rows(result)[self.names[1]]
                    self.assertEqual(result['peers'][0]['outcome'], 'skipped_active')
                    self.assertEqual(result['peers'][2]['outcome'], 'read')
                    self.assertEqual(len(self.clients.calls), 3)
                    if size > 4096:
                        self.assertEqual(peer['outcome'], 'invalid_identity')
                        self.assertEqual(peer['message'],
                                         'This server answered, but its install facts could not be used.')
                        self.assertNotIn('recovery', peer)
                        for key in ('member_key', 'node_uuid', 'state', 'cluster_status', 'last_committed'):
                            self.assertIsNone(peer[key], key)
                        self.assertTrue(all(value is None for value in peer['metrics'].values()))
                        self.assertEqual(peer['findings'], [])
                        self.assertNotIn(path, json.dumps(result))
                    else:
                        self.assertEqual(peer['outcome'], 'read')
                        facts = peer['recovery']
                        self.assertEqual((facts['provider_facts'] if field == 'base_dir' else facts)[field], path)
                        self.assertIs(facts['provider_facts']['pc.ignore_sb'], False)

    def test_recovery_bootstrap_capability_is_each_nodes_variable_presence(self):
        for answer in self.answers.values():
            answer['variables'].pop('wsrep_provider_pc_bootstrap', None)
        for name, value in zip(self.names[:2], ('OFF', 'ON')):
            self.answers[name + '.example']['variables']['wsrep_provider_pc_bootstrap'] = value
        result = self.read(report=None, recovery=True)
        self.assertEqual([peer['recovery']['provider_bootstrap'] for peer in result['peers']],
                         [True, True, False])
        self.assertEqual(len(self.clients.calls), 3)
        self.assertEqual(len(self.clients.instances), 2)
        for unused_host, sql, flags, unused_timeout in self.clients.calls:
            self.assertIn("'wsrep_provider_pc_bootstrap'", sql)
            self.assertTrue(sql.startswith('DELIMITER '))
            self.assertIn('--skip-reconnect', flags)
        self.assertNotIn('wsrep_provider_pc_bootstrap', json.dumps(result))

    def test_recovery_provider_text_cap_is_16_kib_without_partial_fact_acceptance(self):
        prefix = ('base_dir = /srv/provider; pc.ignore_quorum = false; pc.ignore_sb = false; '
                  'pc.recovery = true; zz.fill = ')
        for extra, fill in ((0, 'x'), (1, 'x'), (0, 'é')):
            with self.subTest(extra=extra, fill=fill):
                self.configure('galera')
                options = prefix + fill * (16384 - len(prefix) - 1 + extra) + ';'
                self.answers[self.active['host']]['variables']['wsrep_provider_options'] = options
                result = self.read(report=None, recovery=True)
                facts = result['peers'][0]['recovery']['provider_facts']
                if extra or fill != 'x':
                    self.assertTrue(all(value is None for value in facts.values()))
                else:
                    self.assertEqual(facts['base_dir'], '/srv/provider')
                    self.assertIs(facts['pc.ignore_sb'], False)
                self.assertNotIn(options, json.dumps(result))

    def test_recovery_show_cut_at_4096_leaves_unterminated_provider_fact_unknown(self):
        # Derived transport responses model SHOW's 4096-character value cap.
        # A complete-looking boolean is still unknown without its delimiter.
        prefix = 'base_dir = /srv/provider; evs.fill = '
        suffix = '; pc.ignore_quorum = false; pc.ignore_sb = false; pc.recovery = true; '
        for omitted_tail in ('e; ', '; '):
            with self.subTest(omitted_tail=omitted_tail):
                self.configure('galera')
                options = prefix + 'x' * (4096 - len(prefix) - len(suffix) + len(omitted_tail)) + suffix
                self.assertGreater(len(options), 4096)
                for answer in self.answers.values():
                    answer['variables']['wsrep_provider_options'] = options[:4096]
                result = self.read(report=None, recovery=True)
                self.assertEqual([peer['outcome'] for peer in result['peers']],
                                 ['skipped_active', 'read', 'read'])
                for peer in result['peers']:
                    self.assertEqual(peer['recovery']['provider_facts'], {
                        'base_dir': '/srv/provider', 'pc.ignore_quorum': False,
                        'pc.ignore_sb': False, 'pc.recovery': None})
                self.assertEqual(len(self.clients.calls), 3, 'One evidence packet per node')
                self.assertEqual(len(self.clients.instances), 2, 'Never reopen the active connection')
                self.assertEqual(len(self.store.fills), 2, 'No extra peer login for provider options')
                self.assertNotIn(options[:4096], json.dumps(result))

    def test_recovery_hostile_paths_are_unknown_without_cleaning(self):
        for path in ('/srv/database;id', '/srv/../database', '/srv/database\n', '/srv/$(id)', '=mysqld'):
            with self.subTest(path=path):
                self.configure('galera')
                self.answers[self.active['host']]['variables'].update(
                    datadir=path, wsrep_data_home_dir=path, wsrep_provider_options='base_dir = %s;' % path)
                facts = self.read(report=None, recovery=True)['peers'][0]['recovery']
                self.assertIsNone(facts['datadir'])
                self.assertIsNone(facts['wsrep_data_home_dir'])
                self.assertIsNone(facts['provider_facts']['base_dir'])

    @unittest.skipIf(os.name == 'nt', 'POSIX executable trust fixture')
    def test_recovery_uses_one_login_per_member_when_no_server_facts_are_cached(self):
        with self.installed_client_boundary() as (calls, unused_binaries):
            result = galera_peers.read_peers(
                self.store, 'G', self.active['id'], self.active, 'generation-one',
                None, self.guard, None, recovery=True)
        self.assertEqual(len(calls), 3)
        self.assertEqual({call[0] for call in calls}, {profile['host'] for profile in self.profiles})
        self.assertTrue(all(call[2].startswith('DELIMITER ') for call in calls))
        self.assertEqual([peer['outcome'] for peer in result['peers']], ['skipped_active', 'read', 'read'])

    def test_unavailable_report_refuses_before_any_open_or_secret_lookup(self):
        self.report['available'] = False
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.clients.calls, [])
        self.assertEqual(self.clients.instances, [])
        self.assertEqual(self.store.fills, [])

    def test_active_consent_is_checked_before_queued_secret_lookup(self):
        def revoke_after_first_peer(conn, sql):
            if conn.host == self.names[1] + '.example':
                self.store.profiles[0]['group'] = 'Other'
        self.clients.after_query = revoke_after_first_peer
        with mock.patch.object(galera_peers, 'MAX_CONCURRENCY', 1):
            with self.assertRaises(ValueError):
                self.read()
        self.assertEqual([fill['profile_id'] for fill in self.store.fills], [self.names[1]])
        self.assertNotIn(self.names[2] + '.example', [conn.host for conn in self.clients.instances])

    def test_active_generation_is_rechecked_by_guard_even_when_endpoint_unchanged(self):
        def recreate_after_first_peer(conn, sql):
            if conn.host == self.names[1] + '.example':
                self.store.profiles[0]['group_generation'] = 'new-generation'
        self.clients.after_query = recreate_after_first_peer
        with mock.patch.object(galera_peers, 'MAX_CONCURRENCY', 1):
            with self.assertRaises(ValueError):
                self.read()
        self.assertEqual([fill['profile_id'] for fill in self.store.fills], [self.names[1]])
        self.assertNotIn(self.names[2] + '.example', [conn.host for conn in self.clients.instances])

    def test_consent_is_rechecked_after_pool_exit(self):
        original = galera_peers.ThreadPoolExecutor
        store = self.store
        class RevokeOnExit(original):
            def __exit__(self, *args):
                result = super(RevokeOnExit, self).__exit__(*args)
                store.profiles[0]['group'] = 'Other'
                return result
        with mock.patch.object(galera_peers, 'ThreadPoolExecutor', RevokeOnExit):
            with self.assertRaises(ValueError):
                self.read()
        self.assertEqual(len(self.clients.calls), 3)

    def test_unexpected_failure_is_logged_with_redacted_logger_and_not_returned(self):
        self.clients.status_failures[self.names[1] + '.example'] = RuntimeError(
            'unexpected password=private-password-galera-2 secret_payload')
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger:
            result = self.read()
        self.assertEqual(logger.call_count, 1)
        self.assertIn('RuntimeError', stderr.getvalue())
        self.assertNotIn('private-password-galera-2', stderr.getvalue())
        self.assertNotIn('secret_payload', json.dumps(result))
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'failed')

    def test_each_client_timeout_is_capped_to_query_and_remaining_request_budget(self):
        clock = [0]
        def advance_after_active(conn, sql):
            if conn is self.active_conn:
                clock[0] = galera_peers.REQUEST_SECONDS - galera_peers.QUERY_SECONDS - 1
        self.clients.after_query = advance_after_active
        def delayed_transport(conn, sql):
            if conn.saved:
                clock[0] = galera_peers.REQUEST_SECONDS - 5
        self.clients.before_query = delayed_transport
        with mock.patch.object(galera_peers.time, 'monotonic', side_effect=lambda: clock[0]), \
                mock.patch.object(galera_peers, 'MAX_CONCURRENCY', 1):
            result = self.read()
        # A queued peer with too little time refuses before its connector call.
        self.assertTrue(all(timeout <= galera_peers.QUERY_SECONDS for _, _, _, timeout in self.clients.calls))
        self.assertTrue(all(peer['outcome'] != 'read' for peer in result['peers'][1:]))
        self.assertEqual(self.clients.active, 0)

    def test_started_connection_recomputes_remaining_timeout_at_transport(self):
        ticks = [0]
        def monotonic():
            ticks[0] += 1
            # The sample first allows a 30 s query. Packet preparation then
            # consumes 25 s before the bounded transport starts its client.
            return 0 if ticks[0] <= 2 else 25
        self.active_conn._group_login_started = True
        logger = mock.Mock()
        with mock.patch.object(galera_peers.time, 'monotonic', side_effect=monotonic):
            variables, status, proved = galera_peers._read_sample(self.active_conn, 30, logger)
        self.assertTrue(proved)
        self.assertEqual(status['wsrep_gcomm_uuid'], self.answers[self.active['host']]['status']['wsrep_gcomm_uuid'])
        self.assertEqual(len(self.clients.calls), 1)
        timeout = self.clients.calls[0][3]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 5)
        logger.assert_not_called()

    def test_cluster_member_limit_names_cluster_and_topology_message_is_unchanged(self):
        for number in range(3, 17):
            self.store.profiles.append(dict(self.active, id='extra-%d' % number, host='extra-%d.example' % number))
        with self.assertRaisesRegex(ValueError, r'^A Cluster read supports at most 16 saved topology members\.$'):
            self.read()
        with self.assertRaisesRegex(ValueError, r'^A topology read supports at most 16 saved topology members\.$'):
            connection_groups.read_group_members(self.store, 'G', self.active['id'], self.active, 'generation-one')
        self.assertEqual(self.store.fills, [])

    def test_flow_control_uses_cluster_replication_and_reset_wording(self):
        self.answers[self.names[1] + '.example']['status']['wsrep_flow_control_paused'] = '0.2'
        finding = self.finding(self.read(), 'flow_control')
        self.assertIn('replication', finding['title'].lower() + ' ' + finding['text'].lower())
        self.assertIn('reset', finding['text'])
        self.assertIn('since start', finding['text'])
        self.assertNotIn('Writes waited', finding['text'])

    def test_error_logging_after_revocation_never_looks_up_another_secret(self):
        secret = self.store.secrets[self.names[1]]

        def revoke_and_fail(conn, sql, answer):
            if conn.host == self.names[1] + '.example':
                self.store.profiles[0]['group'] = 'Other'
                raise RuntimeError('Failed with opaque credential ' + secret)
            return packet_response(sql, answer)

        self.clients.response = revoke_and_fail
        stderr = io.StringIO()
        with mock.patch.object(galera_peers, 'MAX_CONCURRENCY', 1), \
                contextlib.redirect_stderr(stderr), \
                mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger:
            with self.assertRaises(ValueError):
                self.read()
        self.assertEqual(logger.call_count, 1)
        self.assertIn('RuntimeError', stderr.getvalue())
        self.assertNotIn(secret, stderr.getvalue())
        self.assertEqual([fill['profile_id'] for fill in self.store.fills], [self.names[1]])
        self.assertEqual(self.clients.active, 0)

    def test_finished_peer_consent_is_rechecked_before_publication(self):
        for field, value in (('group', 'Other'), ('host', 'edited.example'),
                             ('group_generation', 'recreated'), ('remember_password', False),
                             ('deleted', True)):
            with self.subTest(field=field):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status']['wsrep_ready'] = 'OFF'
                finished = threading.Event()
                original = galera_peers._fill_sample

                def fill(entry, *args, **kwargs):
                    original(entry, *args, **kwargs)
                    if entry['profile_id'] == self.names[1]:
                        finished.set()

                def revoke_finished_peer(conn, sql, answer):
                    if conn.host == self.names[2] + '.example':
                        if not finished.wait(timeout=3):
                            raise AssertionError('The first peer did not finish its consent check and sample.')
                        with self.store.lock:
                            if field == 'deleted':
                                self.store.profiles.pop(1)
                            else:
                                self.store.profiles[1][field] = value
                    return packet_response(sql, answer)

                self.clients.response = revoke_finished_peer
                with mock.patch.object(galera_peers, '_fill_sample', side_effect=fill):
                    result = self.read()
                self.assertTrue(finished.is_set())
                self.assertEqual(len(self.clients.calls), 3)
                peer = self.rows(result)[self.names[1]]
                self.assertEqual(peer['outcome'], 'no_password' if field == 'remember_password' else 'failed')
                self.assertIsNone(peer['node_uuid'])
                self.assertIsNone(peer['member_key'])
                self.assertIsNone(peer['last_committed'])
                self.assertIsNone(peer['read_at'])
                self.assertTrue(all(value is None for value in peer['metrics'].values()))
                self.assertEqual(peer['findings'], [])
                self.assertNotIn('not_ready', [item['id'] for item in result['findings']])
                self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
                self.assertCountEqual([fill['profile_id'] for fill in self.store.fills], self.names[1:])

    def test_incoming_address_membership_cannot_prove_an_outside_node(self):
        answer = self.answers[self.active['host']]
        self.report = cluster.galera_status(Server(answer['variables'], {}), answer['status'])
        self.assertEqual(self.report['galera']['members_source'], 'wsrep_incoming_addresses')
        self.assertTrue(any(not member['uuid'] for member in self.report['members']))
        result = self.read()
        for name in self.names[1:]:
            peer = self.rows(result)[name]
            self.assertEqual(peer['outcome'], 'unproved_membership')
            self.assertIsNone(peer['member_key'])
            self.assertTrue(peer['node_uuid'])
            self.assertIn('membership', ' '.join(peer['notes']).lower())
        self.assertEqual(result['findings'], [])

    def test_node_joining_after_report_does_not_get_an_outside_view_problem(self):
        self.report = report_from(recording('galera-degraded-galera-1'))
        # The old two-node view is followed by a new three-node Primary view.
        for answer in self.answers.values():
            answer['status']['wsrep_cluster_conf_id'] = '5'
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'unproved_membership')
        self.assertIsNone(peer['member_key'])
        self.assertTrue(peer['notes'])
        self.assertNotIn('outside_view', [item['id'] for item in result['findings']])

    def test_outside_view_needs_a_complete_uuid_inventory_and_current_active_read(self):
        for defect in ('missing_uuid', 'nil_uuid', 'invalid_uuid', 'duplicate_uuid',
                       'missing_view_id', 'different_view_id', 'different_size',
                       'different_history', 'active_failed'):
            with self.subTest(defect=defect):
                self.configure('galera')
                self.answers[self.names[1] + '.example']['status']['wsrep_gcomm_uuid'] = OTHER_UUID
                if defect in ('missing_uuid', 'nil_uuid', 'invalid_uuid'):
                    self.report['members'][-1]['uuid'] = {
                        'missing_uuid': None, 'nil_uuid': NIL_UUID, 'invalid_uuid': 'not-a-uuid'}[defect]
                elif defect == 'duplicate_uuid':
                    self.report['members'].append(copy.deepcopy(self.report['members'][0]))
                elif defect == 'missing_view_id':
                    self.report['galera']['metrics'].pop('cluster_conf_id')
                elif defect == 'different_view_id':
                    self.answers[self.active['host']]['status']['wsrep_cluster_conf_id'] = '99'
                elif defect == 'different_size':
                    self.answers[self.active['host']]['status']['wsrep_cluster_size'] = '4'
                elif defect == 'different_history':
                    self.answers[self.active['host']]['status']['wsrep_cluster_state_uuid'] = OTHER_UUID
                else:
                    self.clients.failures[self.active['host']] = connector.ConnectorError('Unavailable')
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                self.assertEqual(peer['outcome'], 'unproved_membership')
                self.assertTrue(peer['notes'])
                self.assertNotIn('outside_view', [item['id'] for item in result['findings']])

    def test_unsafe_original_values_are_unavailable_for_cluster_judgment(self):
        for section, key, value in (
                ('status', 'wsrep_flow_control_paused', '0.1\x1b'),
                ('status', 'wsrep_flow_control_paused', '0.1' + '0' * 128),
                ('status', 'wsrep_cluster_status', 'Primary\x1b'),
                ('status', 'wsrep_ready', 'ON\u202e'),
                ('status', 'wsrep_local_state_comment', 'Joined\x1b'),
                ('variables', 'pxc_maint_mode', 'MAINTENANCE\x1b')):
            with self.subTest(key=key, value=value):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                answer[section][key] = value
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                self.assertTrue(any(key in missing for missing in peer['incomplete']))
                self.assertEqual(peer['findings'], [])
                self.assertEqual(result['findings'], [])
                self.assertIsNone(peer['behind'])
                if key == 'wsrep_flow_control_paused':
                    self.assertIsNone(peer['metrics']['flow_control_paused'])

    def test_two_of_three_recording_keeps_clusters_membership_warning(self):
        self.answers[self.names[2] + '.example'] = recording('galera-degraded-galera-3')
        answer = self.answers[self.names[2] + '.example']
        expected = {item['id']: item for item in report_from(answer)['findings']}
        self.assertIn('size_below_configured', expected)
        result = self.read()
        peer = self.rows(result)[self.names[2]]
        actual = {item['id']: item for item in peer['findings']}
        self.assertEqual(set(actual), set(expected))
        self.assertEqual(actual['size_below_configured']['status'], expected['size_below_configured']['status'])
        self.assertTrue(actual['size_below_configured']['text'].endswith(expected['size_below_configured']['text']))
        required = ('wsrep_cluster_address', 'wsrep_node_address', 'wsrep_node_incoming_address',
                    'wsrep_node_name', 'hostname', 'report_host', 'port')
        for _host, sql, _flags, _timeout in self.clients.calls:
            for name in required:
                self.assertIn("'%s'" % name, sql)

    def test_membership_judge_can_identify_this_node_from_incoming_addresses(self):
        answer = self.answers[self.names[2] + '.example'] = recording('galera-degraded-galera-3')
        answer['variables'].update(hostname='unidentified-host', wsrep_node_name='unidentified-node',
                                   wsrep_node_address='', wsrep_node_incoming_address='AUTO', report_host='',
                                   wsrep_cluster_address='gcomm://192.0.2.1,192.0.2.2,192.0.2.3')
        answer['status'].update(wsrep_incoming_addresses='192.0.2.1:3306,192.0.2.3:3306', wsrep_local_index='1')
        expected = cluster.galera_status(Server(answer['variables'], {}), answer['status'])
        self.assertIn('size_below_configured', [item['id'] for item in expected['findings']])
        peer = self.rows(self.read())[self.names[2]]
        self.assertIn('size_below_configured', [item['id'] for item in peer['findings']])

    def test_profile_ids_with_a_shared_128_character_prefix_remain_distinct(self):
        ids = ['p' * 128 + suffix for suffix in ('a', 'b', 'c' * 72)]
        for profile, profile_id in zip(self.profiles, ids):
            profile['id'] = profile_id
        self.store = FakeStore(self.profiles)
        self.active = copy.deepcopy(self.profiles[0])
        result = self.read()
        self.assertEqual([peer['profile_id'] for peer in result['peers']], ids)
        for peer, profile in zip(result['peers'], self.profiles):
            self.assertEqual(peer['node_uuid'], self.answers[profile['host']]['status']['wsrep_gcomm_uuid'])
        # Duplicate routing must refer to the full ID, including the suffix.
        self.answers[self.profiles[2]['host']] = copy.deepcopy(self.answers[self.profiles[1]['host']])
        duplicate = self.rows(self.read())[ids[2]]
        self.assertEqual(duplicate['outcome'], 'duplicate_of')
        self.assertEqual(duplicate['duplicate_of'], ids[1])

    def test_oversized_or_unsafe_profile_ids_refuse_before_any_secret_lookup(self):
        for profile_id in ('p' * 201, 'profile\x1b', 'profile\u202e'):
            with self.subTest(profile_id=profile_id):
                self.configure('galera')
                self.store.profiles[1]['id'] = profile_id
                with self.assertRaises(ValueError):
                    self.read()
                self.assertEqual(self.clients.calls, [])
                self.assertEqual(self.store.fills, [])

    def test_error_before_password_capture_logs_only_a_fixed_diagnostic(self):
        secret = self.store.secrets[self.names[1]]
        original = self.store.connection_with_saved_password

        def fill(value):
            if value['profile_id'] == self.names[1]:
                raise RuntimeError('vault failure near ' + secret)
            return original(value)
        self.store.connection_with_saved_password = fill
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), \
                mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger:
            result = self.read()
        text = stderr.getvalue()
        self.assertEqual(logger.call_count, 1)
        self.assertNotIn(secret, text)
        self.assertNotIn('vault failure', text)
        self.assertNotIn('Traceback', text)
        self.assertIn('before its password was available', text)
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'failed')
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
        self.assertEqual([item['profile_id'] for item in self.store.fills], [self.names[2]])

    def test_active_password_is_redacted_from_an_unexpected_traceback(self):
        self.active_conn.password = 'active-secret-value'

        def fail_active(conn, sql, answer):
            if conn is self.active_conn:
                raise RuntimeError('boom while using active-secret-value')
            return packet_response(sql, answer)
        self.clients.response = fail_active
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = self.read()
        self.assertIn('RuntimeError', stderr.getvalue())
        self.assertNotIn('active-secret-value', stderr.getvalue())
        self.assertEqual(self.rows(result)[self.names[0]]['outcome'], 'failed')

    def test_uuidless_sample_the_binder_accepts_is_unproved(self):
        answer = self.answers[self.names[1] + '.example']
        answer['variables'].update(wsrep_on='TRUE', wsrep_provider='none')
        answer['status'].pop('wsrep_gcomm_uuid')
        result = self.read()
        peer = self.rows(result)[self.names[1]]
        self.assertEqual(peer['outcome'], 'unproved')
        self.assertIsNone(peer['node_uuid'])
        self.assertIsNone(peer['member_key'])
        self.assertEqual(peer['findings'], [])
        self.assertNotIn('outside_view', [item['id'] for item in result['findings']])

    def test_member_key_changed_by_cleanup_is_a_mismatch(self):
        first = self.answers[self.names[1] + '.example']['status']['wsrep_gcomm_uuid']
        second = self.answers[self.names[2] + '.example']['status']['wsrep_gcomm_uuid']
        for member in self.report['members']:
            if member['uuid'] == first:
                member['key'] = 'node:db\u200b1:3306'
            elif member['uuid'] == second:
                member['key'] = 'node:db1:3306'
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'mismatch')
        self.assertIsNone(self.rows(result)[self.names[1]]['member_key'])
        self.assertEqual(self.rows(result)[self.names[2]]['member_key'], 'node:db1:3306')

    def test_single_alias_is_unproved_when_the_active_read_fails(self):
        self.clients.failures[self.active['host']] = connector.ConnectorError('Unavailable')
        self.answers[self.names[1] + '.example'] = copy.deepcopy(self.answers[self.active['host']])
        alias = self.rows(self.read())[self.names[1]]
        self.assertEqual(alias['outcome'], 'unproved')
        self.assertIsNone(alias['node_uuid'])
        self.assertIsNone(alias['duplicate_of'])

    def test_every_alias_gets_the_same_rule_when_the_active_read_fails(self):
        self.clients.failures[self.active['host']] = connector.ConnectorError('Unavailable')
        for name in self.names[1:]:
            self.answers[name + '.example'] = copy.deepcopy(self.answers[self.active['host']])
        rows = self.rows(self.read())
        self.assertEqual({rows[name]['outcome'] for name in self.names[1:]}, {'unproved'})
        self.assertTrue(all(rows[name]['node_uuid'] is None for name in self.names[1:]))

    def test_no_passwordless_login_when_the_store_returns_no_password(self):
        original = self.store.connection_with_saved_password

        def fill(value):
            out = original(value)
            if value['profile_id'] == self.names[1]:
                out.pop('password', None)
            return out
        self.store.connection_with_saved_password = fill
        result = self.read()
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'no_password')
        self.assertNotIn(self.names[1] + '.example', [host for host, _, _, _ in self.clients.calls])

    def test_spawn_after_the_deadline_is_refused_once_a_login_started(self):
        clock = [0]

        def late(conn, sql):
            if conn.saved and conn.host == self.names[1] + '.example':
                conn._group_login_started = True
                clock[0] = galera_peers.REQUEST_SECONDS + 1
        self.clients.before_query = late
        with mock.patch.object(galera_peers.time, 'monotonic', side_effect=lambda: clock[0]), \
                mock.patch.object(galera_peers, 'MAX_CONCURRENCY', 1):
            result = self.read()
        self.assertNotIn(self.names[1] + '.example', [host for host, _, _, _ in self.clients.calls])
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'failed')

    def test_incomplete_active_sample_cannot_prove_an_outside_node(self):
        self.answers[self.active['host']]['status']['wsrep_evs_state'] = 'OPERATIONAL\x1b'
        self.answers[self.names[1] + '.example']['status']['wsrep_gcomm_uuid'] = OTHER_UUID
        result = self.read()
        self.assertTrue(self.rows(result)[self.names[0]]['incomplete'])
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'unproved_membership')
        self.assertNotIn('outside_view', [item['id'] for item in result['findings']])

    def test_aggregation_failure_after_revocation_uses_only_captured_passwords(self):
        secret = self.store.secrets[self.names[1]]
        fills_before_error = []

        def revoke_and_fail(report, peers):
            with self.store.lock:
                self.store.profiles[1]['group'] = 'Other'
                fills_before_error.extend(copy.deepcopy(self.store.fills))
            raise KeyError('Failed with opaque credential ' + secret)

        stderr = io.StringIO()
        with mock.patch.object(galera_peers, 'peer_findings', side_effect=revoke_and_fail), \
                mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger, \
                contextlib.redirect_stderr(stderr):
            with self.assertRaisesRegex(connector.ConnectorError,
                                        r'^The Galera peer read could not be completed\.$') as error:
                self.read()
        self.assertEqual(self.store.fills, fills_before_error)
        self.assertCountEqual([fill['profile_id'] for fill in self.store.fills], self.names[1:])
        self.assertEqual(logger.call_count, 1)
        # No store argument means redaction cannot retrieve any saved secret.
        self.assertEqual(len(logger.call_args[0]), 3)
        self.assertNotIn('store', logger.call_args[1])
        self.assertIn('KeyError', stderr.getvalue())
        self.assertNotIn(secret, stderr.getvalue())
        self.assertTrue(error.exception.__suppress_context__)
        self.assertEqual(self.clients.active, 0)
        self.assertTrue(all(conn.closed for conn in self.clients.instances))

    def test_expected_aggregation_errors_propagate_without_unexpected_logging(self):
        for error_type in (ValueError, connector.ConnectorError, OSError):
            with self.subTest(error_type=error_type):
                self.configure('galera')
                error = error_type('Expected refusal')
                with mock.patch.object(galera_peers, 'peer_findings', side_effect=error), \
                        mock.patch.object(ui, '_log_unexpected_error') as logger:
                    with self.assertRaises(error_type) as raised:
                        self.read()
                self.assertIs(raised.exception, error)
                logger.assert_not_called()

    def test_unmatched_nodes_cannot_claim_another_report_members_name(self):
        for outcome in ('unproved', 'outside_view', 'unproved_membership'):
            with self.subTest(outcome=outcome):
                self.configure('galera')
                answer = self.answers[self.names[1] + '.example']
                claimed_name = self.names[2]
                answer['variables']['wsrep_node_name'] = claimed_name
                answer['status']['wsrep_ready'] = 'OFF'
                if outcome == 'unproved':
                    answer['variables']['wsrep_on'] = 'OFF'
                    answer['status'].pop('wsrep_gcomm_uuid')
                else:
                    answer['status']['wsrep_gcomm_uuid'] = OTHER_UUID
                    if outcome == 'unproved_membership':
                        self.report['galera']['metrics'].pop('cluster_conf_id')
                result = self.read()
                peer = self.rows(result)[self.names[1]]
                self.assertEqual(peer['outcome'], outcome)
                self.assertIsNone(peer['member_key'])
                self.assertEqual(peer['member_name'], 'node reporting the name ' + claimed_name)
                self.assertTrue(peer['findings'])
                texts = ([item['title'] for item in result['findings']] + result['notes']
                         + [item['title'] for item in peer['findings']] + peer['notes'])
                self.assertTrue(texts)
                for text in texts:
                    self.assertFalse(text.startswith(claimed_name), text)
                self.assertTrue(all(item['title'].startswith('node reporting the name ' + claimed_name)
                                    for item in peer['findings']))

    def test_unmatched_reported_name_is_sanitized_and_bounded(self):
        answer = self.answers[self.names[1] + '.example']
        answer['variables']['wsrep_node_name'] = 'claimed\x1b\u202e\ud800' + 'x' * 300
        answer['status']['wsrep_gcomm_uuid'] = OTHER_UUID
        peer = galera_peers._entry(self.profiles[1])
        # Exercise label sanitation even for a value the identity binder may
        # reject. It remains invalid for Cluster's state judgment.
        galera_peers._fill_sample(peer, answer['variables'], answer['status'], self.report,
                                  current_view=True)
        self.assertEqual(peer['outcome'], 'outside_view')
        self.assertIsNone(peer['member_key'])
        self.assertTrue(peer['member_name'].startswith('node reporting the name claimed'))
        self.assertEqual(len(peer['member_name']), 128)
        self.assertTrue(all(unicodedata.category(char) not in ('Cc', 'Cf', 'Cs')
                            for char in peer['member_name']))
        self.assertIn('wsrep_node_name', peer['incomplete'])
        self.assertEqual(peer['findings'], [])
        self.assertTrue(peer['notes'])
        self.assertTrue(all(note.startswith(peer['member_name']) for note in peer['notes']))

    def test_duplicates_of_active_and_peer_nodes_have_no_member_key(self):
        for target in (self.names[0], self.names[1]):
            with self.subTest(target=target):
                self.configure('galera')
                self.answers[self.names[2] + '.example'] = copy.deepcopy(self.answers[target + '.example'])
                self.answers[self.names[2] + '.example']['status']['wsrep_ready'] = 'OFF'
                result = self.read()
                alias = self.rows(result)[self.names[2]]
                proved_key = self.rows(result)[target]['member_key']
                self.assertTrue(proved_key)
                self.assertEqual(alias['outcome'], 'duplicate_of')
                self.assertEqual(alias['duplicate_of'], target)
                self.assertIsNone(alias['member_key'])
                self.assertEqual(self.finding(result, 'not_ready')['member'], proved_key)
                self.assertTrue(all(item['member'] == proved_key for item in alias['findings']))

    def test_profile_deleted_between_consent_and_password_checks_fails_without_traceback(self):
        original = self.store.get
        target_reads = [0]
        deleted = []

        def delete_after_consent(kind, profile_id):
            current = original(kind, profile_id)
            if profile_id == self.names[1]:
                target_reads[0] += 1
                # The first lookup fills the secret. The second supplies the
                # real consent guard, then deletion races its password check.
                if target_reads[0] == 2:
                    with self.store.lock:
                        self.store.profiles[:] = [profile for profile in self.store.profiles
                                                  if profile['id'] != profile_id]
                    deleted.append(profile_id)
            return current

        self.store.get = delete_after_consent
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), \
                mock.patch.object(ui, '_log_unexpected_error', wraps=ui._log_unexpected_error) as logger:
            result = self.read()
        self.assertEqual(deleted, [self.names[1]])
        self.assertEqual(target_reads[0], 3)
        self.assertEqual(self.rows(result)[self.names[1]]['outcome'], 'failed')
        self.assertNotIn(self.names[1] + '.example', [host for host, _, _, _ in self.clients.calls])
        self.assertEqual(self.rows(result)[self.names[2]]['outcome'], 'read')
        logger.assert_not_called()
        self.assertEqual(stderr.getvalue(), '')

    def test_profile_id_equal_to_a_node_uuid_does_not_merge_findings(self):
        active_uuid = self.answers[self.active['host']]['status']['wsrep_gcomm_uuid']
        peer_id = self.store.profiles[1]['id']
        self.store.profiles[1]['id'] = active_uuid
        self.store.secrets[active_uuid] = self.store.secrets.pop(peer_id)
        self.answers[self.active['host']]['variables']['wsrep_on'] = 'OFF'
        answer = self.answers[self.names[1] + '.example']
        answer['variables']['wsrep_on'] = 'OFF'
        answer['status'].pop('wsrep_gcomm_uuid')
        result = self.read()
        self.assertEqual(self.rows(result)[active_uuid]['outcome'], 'unproved')
        findings = [item for item in result['findings'] if item['id'] == 'wsrep_off']
        self.assertEqual(len(findings), 2)
        self.assertEqual(sum('member' in item for item in findings), 1)
        for name in self.names[:2]:
            self.assertTrue(any('saved connection ' + name in item['title'] for item in findings))


class RealGaleraMemberLoginTests(GroupCase):
    """Use the real saved vault, connector guards and protected option files."""

    def test_one_invocation_per_sample_one_packet_and_no_argv_password(self):
        answers = {'galera-%d.example' % number: recording('galera-healthy-galera-%d' % number)
                   for number in (1, 2, 3)}
        for number in (1, 2, 3):
            self.save('galera-%d' % number, 'G')
        active = self.store.get('profile', 'galera-1')
        route = dict(self.request(active), group_name='G')
        report = report_from(answers[active['host']])
        invocations = []
        defaults_paths = []
        def invoke(argv, **options):
            self.assertEqual(argv[2], '--local-infile=0')
            self.assertFalse(any('password' in arg.lower() for arg in argv))
            self.assertNotIn('test-password', ' '.join(argv))
            defaults = Path(argv[1].split('=', 1)[1])
            defaults_paths.append(defaults)
            contents = defaults.read_text(encoding='utf-8')
            self.assertIn('test-password', contents)
            host = next(host for host in answers if host in contents)
            sql = argv[argv.index('-e') + 1]
            self.assertTrue(sql.startswith('DELIMITER '))
            self.assertIn('--skip-reconnect', argv)
            self.assertEqual(dbops.classify(sql)['kind'], 'read')
            self.assertGreater(options['timeout'], 0)
            self.assertLessEqual(options['timeout'], galera_peers.QUERY_SECONDS)
            invocations.append(host)
            return types.SimpleNamespace(returncode=0, stdout=packet_response(sql, answers[host]).encode('utf-8'), stderr=b'')
        active_conn = connector.MySQLConnection(host=active['host'], port=3306, user=active['user'],
                                                password='test-password', query_timeout=30)
        # The caller owns this connection; peer reads must neither reopen nor
        # close it. The actual connector still checks the request's guard.
        guard = _group_login_guard(self.store, route)
        active_conn._login_guard = guard
        with mock.patch.object(connector.MySQLConnection, '_resolve_binary', return_value='/nonexistent/mysql'), \
                mock.patch.object(connector, '_run_bounded', side_effect=invoke) as spawn:
            with active_conn:
                result = galera_peers.read_peers(
                    self.store, 'G', active['id'], active, active['group_generation'], report, guard,
                    active_conn=active_conn)
        self.assertEqual(spawn.call_count, 3)
        self.assertCountEqual(invocations, answers)
        self.assertTrue(all(not path.exists() for path in defaults_paths))
        self.assertEqual({row['profile_id']: row['outcome'] for row in result['peers']},
                         {'galera-1': 'skipped_active', 'galera-2': 'read', 'galera-3': 'read'})

    def test_unproved_packet_recognizes_detached_wsrep_marker_after_retry(self):
        marker = 'myflames_evidence_' + 'a' * 32
        packet = (
            "DELIMITER __mf__\n"
            "/*myflames:cluster*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_id');\n"
            "/*myflames:cluster*/ SHOW GLOBAL STATUS WHERE Variable_name IN ('wsrep_gcomm_uuid');\n"
            "/*myflames:cluster*/ SELECT '%s'%s;\n"
            "/*myflames:cluster*/ SHOW GLOBAL VARIABLES;\n__mf__\n"
        ) % (marker, dbops._DETACHED_WSREP_FROM)
        # Invalid MariaDB identity (missing server_id/hostname/port) classifies as
        # _InvalidIdentity, never _Mismatch, even after a detached-WSREP retry.
        output = (
            "version\t11.8.9-MariaDB\n"
            "wsrep_on\tOFF\n"
            "wsrep_provider\t/usr/lib/galera/libgalera_smm.so\n"
            "%s\n"
            "version\t11.8.9-MariaDB\n"
            "wsrep_on\tOFF\n"
            "wsrep_provider\t/usr/lib/galera/libgalera_smm.so\n"
            "wsrep_connected\tON\n"
            "wsrep_cluster_size\t2\n"
        ) % marker
        transport = types.SimpleNamespace(packet=packet, output=output)
        with self.assertRaises(galera_peers._InvalidIdentity):
            galera_peers._unproved_packet(transport)


if __name__ == '__main__':
    unittest.main()
