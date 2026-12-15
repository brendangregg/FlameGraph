"""Regression tests for node operations findings R2, R3 and R5 (Lane RMF-D2).

- R2: service_start on a stopped Galera member (detected via saved Galera
  record, topology membership, or saved cluster kind on last_proved or
  topology_identity) refuses and points to Start / Rejoin; when membership
  cannot be known, the review warns and the plan binds what it read.
  Engine ground truth: ../galera/galera/src/saved_state.cpp:28 (safe_to_bootstrap_
  defaults true on missing grastate.dat) and replicator_smm.cpp:337-346
  (gcomm:// bootstraps a new Primary when safe_to_bootstrap_ is true).
- R3: Galera peer checks (Phase 2 Stop/Restart and Phase 3 rolling restart)
  count only topology members reporting wsrep_on=ON and the same
  wsrep_cluster_state_uuid; non-Galera profiles (async replica, ProxySQL admin,
  Readyset, other Galera cluster) are not peers; unreachable members still refuse.
  Engine ground truth: ../mariadb-server/sql/wsrep_mysqld.cc:149-151,285-287,
  886-890,940-941 (non-Galera MariaDB has wsrep_on=OFF and
  wsrep_cluster_status='Disconnected').
- R5: pending host claims and in-process run locks carry the Galera cluster
  UUID or Group Replication group name (../mysql-server/plugin/group_replication/
  src/plugin.cc:3080-3100,4414-4422); a pending claim for any member blocks
  another member of the same cluster across processes under BEGIN IMMEDIATE and
  in-process via the cluster run lock.
"""
import copy
import datetime
import json
import os
import uuid
import sys
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
if _TEST_DIR not in sys.path:
    sys.path.insert(0, _TEST_DIR)

from myflames import (
    cluster_recovery,
    dbops,
    remote_actions,
    remote_cluster_actions,
    remote_service,
    ssh_connections,
)
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore

from test_remote_cluster_actions import (
    ClusterActionsHarness,
    GCOMM_1,
    GCOMM_2,
    GCOMM_3,
    GR_UUID_1,
    GR_UUID_2,
    GR_UUID_3,
    OTHER_STATE_UUID,
    STATE_UUID,
    _galera_sql_state,
    _grastate_bytes,
    _gvwstate_bytes,
    _show_block,
    _sudo_1915,
)
from test_remote_service_actions import RemoteActionsHarness, _fake_ssh_pubkey_line

GR_GROUP_UUID = 'cccccccc-1111-1111-1111-111111111111'
OTHER_GR_GROUP_UUID = 'dddddddd-2222-2222-2222-222222222222'
GCOMM_OTHER = 'aaaaaaa9-9999-9999-0001-999999999999'


def _gr_sql_state(hostname, pid, server_uuid, members, group_name=GR_GROUP_UUID,
                  start_on_boot=1, bootstrap_group=0, single_primary=1,
                  super_read_only=0, version='8.4.7', now='1700000100', uptime='100',
                  persisted_bootstrap=None):
    # The real 7-column SQL_GR_VARS answer: the last column is the persisted
    # group_replication_bootstrap_group (NULL when nothing is persisted).
    return {
        'down': False,
        'identity': [['/run/mysqld/mysqld.pid', hostname, now, version]],
        'uptime': [['Uptime', uptime]],
        'main_pid': [[str(pid)]],
        'galera_vars': [],
        'galera_status': [],
        'gr_vars': [[server_uuid, start_on_boot, bootstrap_group, single_primary, super_read_only, group_name,
                     persisted_bootstrap]],
        'gr_vars_fallback': [],
        'gr_members': list(members),
    }


def _mariadb_async_replica_sql(hostname='replica.example', pid=201):
    # Engine ground truth: mariadb-server/sql/wsrep_mysqld.cc:285-287,886-890.
    return {
        'down': False,
        'identity': [['/run/mysqld/mysqld.pid', hostname, '1700000100', '11.4.4-MariaDB']],
        'uptime': [['Uptime', '100']],
        'main_pid': [[str(pid)]],
        'galera_vars': [
            ['wsrep_on', 'OFF'],
            ['wsrep_cluster_address', ''],
            ['wsrep_desync', 'OFF'],
        ],
        'galera_status': [
            ['wsrep_cluster_status', 'Disconnected'],
            ['wsrep_cluster_size', '0'],
            ['wsrep_cluster_state_uuid', '00000000-0000-0000-0000-000000000000'],
            ['wsrep_local_state', '0'],
            ['wsrep_local_state_comment', 'Initialized'],
            ['wsrep_ready', 'OFF'],
            ['wsrep_connected', 'OFF'],
        ],
        'gr_vars': None,
        'gr_vars_fallback': [],
        'gr_members': [],
    }


def _mysql_async_replica_sql(hostname='replica-mysql.example', pid=202):
    return {
        'down': False,
        'identity': [['/run/mysqld/mysqld.pid', hostname, '1700000100', '8.4.7']],
        'uptime': [['Uptime', '100']],
        'main_pid': [[str(pid)]],
        'galera_vars': [],
        'galera_status': [],
        'gr_vars': None,
        'gr_vars_fallback': [],
        'gr_members': [],
    }


def _proxysql_admin_sql_callable():
    def handler(sql):
        raise ConnectorError(
            'mysql client exited 1: ERROR 1045 (28000) at line 1: '
            'ProxySQL Admin Error: near "WHERE": syntax error'
        )
    return handler


def _readyset_admin_sql_callable():
    def handler(sql):
        raise ConnectorError(
            'mysql client exited 1: ERROR 1064 (42000) at line 1: '
            'syntax error near \'GLOBAL VARIABLES\''
        )
    return handler


# Thread handshakes: an Event wait returns as soon as the other side sets it, so a
# long limit costs nothing when the machine is fast and keeps a loaded CI runner
# from failing the handshake itself.
_HANDSHAKE_S = 30.0
_JOIN_S = 60.0


class R2ServiceStartGaleraMembershipTests(RemoteActionsHarness):
    """R2: service_start refuses Galera members and warns+binds when membership is unknown."""

    def _make_stopped_standalone(self):
        self.show_text = _show_block(unit='mysql.service', active='inactive', sub='dead', pid=0, started='')
        self.default_sql = dict(self.default_sql, down=True)
        self._record_proof('p1')

    def test_r2_service_start_refuses_galera_by_saved_record_including_rebuilt_empty_datadir(self):
        self._make_stopped_standalone()
        self.store.save_connection_group('gal-r2', ['p1'])
        self.profile = self.store.get('profile', 'p1')
        self.store.galera_node_save('p1', {
            'ssh_connection_id': self.ssh['id'],
            'sftp_state_dir': '/var/lib/mysql',
            'sudo': True,
            'install': {
                'kind': 'systemd', 'unit': 'mysql.service',
                'state_dir': '/var/lib/mysql', 'datadir': '/var/lib/mysql',
                'config': {'wsrep_new_cluster': False, 'wsrep_cluster_address': 'gcomm://db1,db2,db3'},
            },
            'install_provenance': {
                'gcomm_uuid': GCOMM_1, 'at': '2026-12-08T10:00:00+00:00', 'sql_at': '2026-12-08T10:00:00+00:00',
            },
        })

        # 1. Valid grastate.dat + matching gvwstate.dat -> still refuses service_start and points to Start / Rejoin.
        self.sftp_files['/var/lib/mysql/grastate.dat'] = _grastate_bytes(STATE_UUID, seqno=100, safe=0)
        self.sftp_files['/var/lib/mysql/gvwstate.dat'] = _gvwstate_bytes(GCOMM_1)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx.exception.code, 'galera_use_rejoin')
        self.assertIn('Start / Rejoin', (str(ctx.exception) + ' ' + (ctx.exception.fix or '')))

        # 2. Rebuilt node with empty datadir (no grastate.dat, no gvwstate.dat) -> refuses galera_use_rejoin.
        self.sftp_files.pop('/var/lib/mysql/grastate.dat', None)
        self.sftp_files.pop('/var/lib/mysql/gvwstate.dat', None)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_empty:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx_empty.exception.code, 'galera_use_rejoin')
        self.assertIn('Start / Rejoin', (str(ctx_empty.exception) + ' ' + (ctx_empty.exception.fix or '')))

        # 3. Saved Galera record without gcomm_uuid or state_dir -> still refuses galera_use_rejoin.
        self.store.galera_node_save('p1', {
            'ssh_connection_id': self.ssh['id'],
            'sftp_state_dir': None,
            'sudo': True,
            'install': {'kind': 'systemd', 'unit': 'mysql.service'},
        })
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_min:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx_min.exception.code, 'galera_use_rejoin')

    def test_r2_service_start_refuses_galera_by_topology_membership_without_saved_galera_record(self):
        self._make_stopped_standalone()
        self.store.save('profile', {
            'name': 'db2', 'host': 'db2.example', 'port': 3306, 'user': 'ops', 'type': 'production',
        }, 'p2', password='peer2-password', remember=True)
        self.store.save_connection_group('gal-topo-r2', ['p1', 'p2'])
        self.profile = self.store.get('profile', 'p1')
        self.host_sql['db1.example'] = {'down': True}
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)

        # 1. Consented topology: live peer reports wsrep_on=ON -> refuses service_start.
        topo_conn = self._conn_dict(group_name='gal-topo-r2')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_live:
            remote_actions.plan(self._plan_payload('service_start', connection=topo_conn), self.workspace)
        self.assertEqual(ctx_live.exception.code, 'galera_use_rejoin')
        self.assertIn('Start / Rejoin', (str(ctx_live.exception) + ' ' + (ctx_live.exception.fix or '')))

        # 2. Standalone invocation (no topology consent): sibling has saved topology_identity cluster_kind='galera'.
        # Must refuse from local metadata alone without logging into db2.example!
        self.store.record_topology_identity('p2', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': STATE_UUID})
        self.sql_opens.clear()
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_local:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx_local.exception.code, 'galera_use_rejoin')
        self.assertFalse(any(opt.get('host') == 'db2.example' for opt in self.sql_opens))

    def test_r2_service_start_refuses_galera_by_saved_cluster_identity_before_any_network_read(self):
        self._make_stopped_standalone()
        # Saved cluster kind (or a saved wsrep UUID) on this server's own topology identity: no
        # Galera record, no topology. Refused before any SQL, SSH or SFTP read.
        for identity in ({'cluster_kind': 'galera'}, {'cluster_kind': 'pxc'},
                         {'wsrep_cluster_uuid': STATE_UUID}, {'wsrep_node_uuid': GCOMM_1}):
            with self.subTest(identity=identity):
                self.store.delete('profile', 'p1')
                self.profile = self.store.save('profile', {
                    'name': 'db1-prod', 'host': 'db1.example', 'port': 3306, 'user': 'ops', 'type': 'production',
                }, 'p1', password='db-secret-value-42', remember=True)
                self.store.remote_access_save('p1', {'ssh_connection_id': self.ssh['id'], 'unit': 'mysql.service'})
                self._record_proof('p1')
                self.store.record_topology_identity('p1', identity)
                self.sql_opens.clear()
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_actions.plan(self._plan_payload('service_start'), self.workspace)
                self.assertEqual(ctx.exception.code, 'galera_use_rejoin')
                self.assertIn('Start / Rejoin', str(ctx.exception) + ' ' + (ctx.exception.fix or ''))
                self.assertEqual(self.sql_opens, [])
                self.assertEqual(self.write_cmds, [])

    def test_r2_saved_galera_member_refuses_a_standalone_open_whatever_the_saved_identity(self):
        self._make_stopped_standalone()
        self.store.save('profile', {
            'name': 'db2', 'host': 'db2.example', 'port': 3306, 'user': 'ops', 'type': 'production',
        }, 'p2', password='peer2-password', remember=True)
        self.store.save_connection_group('mixed-r2', ['p1', 'p2'])
        self.store.record_topology_identity('p2', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': STATE_UUID})
        self.profile = self.store.get('profile', 'p1')
        # No evidence of its own: the Galera member in its topology refuses Service Start.
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx.exception.code, 'galera_use_rejoin')
        # SEC N5 / OPUS N1: an async replica identity is no exemption (a Galera node can also
        # replicate from a source), so the Galera member in its topology still refuses.
        self.store.record_topology_identity('p1', {'source_uuids': ['eeeeeeee-1111-1111-1111-111111111111']})
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_replica:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx_replica.exception.code, 'galera_use_rejoin')
        # RM-SEC2 H4: its own saved identity names a Group Replication group, but a saved claim
        # is never a permission. Opened without its topology, no member is read live, so the
        # saved Galera member still refuses, pointing to opening it through its topology.
        self.store.record_topology_identity('p1', {'cluster_kind': 'group_replication', 'gr_group_name': GR_GROUP_UUID})
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_gr:
            remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(ctx_gr.exception.code, 'galera_use_rejoin')
        self.assertIn('db2', str(ctx_gr.exception))
        self.assertIn('opened without its topology', str(ctx_gr.exception))
        self.assertIn('through its saved topology', ctx_gr.exception.fix)
        self.assertEqual(self.write_cmds, [])

    def test_r2_service_start_unknown_membership_warns_and_binds_plan(self):
        self._make_stopped_standalone()
        planned = remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertEqual(planned['action'], 'service_start')
        self.assertTrue(
            any('galera' in w.lower() and ('start / rejoin' in w.lower() or 'rejoin' in w.lower())
                for w in planned['warnings']),
            'Expected unknown-Galera-membership warning in plan warnings, got: %r' % (planned['warnings'],),
        )

        # If cluster_kind changes between plan() and run() (even to non-Galera group_replication),
        # the token binding catches the drift and refuses with zero SSH writes.
        self.store.record_topology_identity('p1', {'cluster_kind': 'group_replication'})
        res_drift = remote_actions.run(self._run_payload(planned, typed='db1-prod'), self.workspace)
        self.assertEqual(res_drift['status'], 'refused')
        self.assertEqual(res_drift['outcome'], 'review')
        self.assertEqual(self.write_cmds, [])

        # With saved non-Galera cluster_kind ('group_replication'), plan succeeds without the
        # unknown-membership warning; the exempted server keeps a saved-claim warning (SEC N5).
        planned_gr = remote_actions.plan(self._plan_payload('service_start'), self.workspace)
        self.assertFalse(
            any('could not be confirmed' in w.lower() for w in planned_gr['warnings']),
            'Did not expect unknown-membership warning when cluster_kind is saved: %r' % (planned_gr['warnings'],),
        )
        self.assertTrue(any('saved claim' in w for w in planned_gr['warnings']), planned_gr['warnings'])

        # If cluster_kind flips to 'galera' after plan(), run() refuses galera_use_rejoin with zero SSH writes.
        self.store.record_topology_identity('p1', {'cluster_kind': 'galera'})
        res_gal = remote_actions.run(self._run_payload(planned_gr, typed='db1-prod'), self.workspace)
        self.assertEqual(res_gal['status'], 'refused')
        self.assertEqual(res_gal['outcome'], 'galera_use_rejoin')
        self.assertEqual(self.write_cmds, [])


class R3GaleraMixedTopologyPeerTests(ClusterActionsHarness):
    """R3: non-Galera topology members (async replica, ProxySQL, Readyset) are not Galera peers; unreachable refuses."""

    def _add_extra_member(self, pid, name, host, port=3306, password='extra-password', remember=True,
                          conn_type='production', read_only=False):
        self.store.save('profile', {
            'name': name, 'host': host, 'port': port, 'user': 'ops',
            'type': conn_type, 'read_only': read_only,
        }, pid, password=password if remember else None, remember=remember)

    def _set_mixed_topology(self, extra_ids):
        self.store.save_connection_group(self.GROUP_NAME, ['n1', 'n2', 'n3'] + list(extra_ids), previous_name=self.GROUP_NAME)
        for pid in ('n1', 'n2', 'n3'):
            self.nodes[pid]['profile'] = self.store.get('profile', pid)

    def test_r3_phase2_stop_restart_allows_async_replica_proxysql_readyset_and_other_galera_cluster(self):
        self._add_extra_member('rep_maria', 'replica-mariadb', 'rep-m.example')
        self._add_extra_member('rep_mysql', 'replica-mysql', 'rep-my.example')
        self._add_extra_member('proxy', 'proxysql-admin', 'proxy.example', port=6032)
        self._add_extra_member('rs', 'readyset', 'readyset.example', port=6036, remember=False)
        self._add_extra_member('rs_auth', 'readyset-auth', 'readyset-a.example', port=6036)
        self._add_extra_member('other_gal', 'other-galera', 'other-g.example')
        self._set_mixed_topology(['rep_maria', 'rep_mysql', 'proxy', 'rs', 'rs_auth', 'other_gal'])

        self.host_sql['rep-m.example'] = _mariadb_async_replica_sql('rep-m.example')
        self.host_sql['rep-my.example'] = _mysql_async_replica_sql('rep-my.example')
        self.host_sql['proxy.example'] = _proxysql_admin_sql_callable()
        self.host_sql['readyset-a.example'] = _readyset_admin_sql_callable()
        self.host_sql['other-g.example'] = _galera_sql_state(
            'other-g.example', 209, GCOMM_OTHER, state_uuid=OTHER_STATE_UUID, cluster_size=3, cluster_weight=3)

        conn = self._conn_dict('n1', group_name=self.GROUP_NAME)
        for act in ('service_restart', 'service_stop'):
            with self.subTest(action=act):
                planned = remote_actions.plan(
                    {'connection': conn, 'profile_id': 'n1', 'action': act, 'options': {}},
                    self.workspace,
                )
                self.assertEqual(planned['cluster_impact']['kind'], 'galera')
                self.assertEqual(planned['cluster_impact']['peers_checked'], 2)
                self.assertEqual(planned['cluster_impact']['weight_after'], 2)
                self.assertTrue(planned['cluster_impact']['quorum_after'])

        # Unreachable non-Galera member (connection refused or access denied) MUST still refuse.
        for label, err in (
            ('down', {'down': True}),
            ('access_denied', {'down': True, 'down_error': ConnectorError("ERROR 1045 (28000): Access denied for user 'ops'@'proxy.example'")}),
        ):
            with self.subTest(unreachable=label):
                self.host_sql['proxy.example'] = err
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_actions.plan(
                        {'connection': conn, 'profile_id': 'n1', 'action': 'service_restart', 'options': {}},
                        self.workspace,
                    )
                self.assertEqual(ctx.exception.code, 'galera_peer_unhealthy')
        self.host_sql['proxy.example'] = _proxysql_admin_sql_callable()

        # Duplicate gcomm_uuid (e.g. a proxy forwarding SHOW GLOBAL VARIABLES to a Galera peer)
        # must NEVER double-count weight to fake quorum in a 2-node cluster!
        self.store.save_connection_group('gal-two-proxy', ['n1', 'n2', 'proxy'])
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=2, cluster_weight=2)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)
        self.host_sql['proxy.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)
        conn2 = self._conn_dict('n1', group_name='gal-two-proxy')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_dup:
            remote_actions.plan(
                {'connection': conn2, 'profile_id': 'n1', 'action': 'service_restart', 'options': {}},
                self.workspace,
            )
        self.assertEqual(ctx_dup.exception.code, 'galera_quorum_loss')

        # A member reporting this cluster's state UUID with wsrep_on=OFF is still a peer and
        # fails the health check instead of being skipped as a non-Galera server.
        self.host_sql['proxy.example'] = _galera_sql_state(
            'db3.example', 103, GCOMM_3, cluster_size=3, cluster_weight=3)
        self.host_sql['proxy.example']['galera_vars'][0] = ['wsrep_on', 'OFF']
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_off:
            remote_actions.plan(
                {'connection': conn2, 'profile_id': 'n1', 'action': 'service_restart', 'options': {}},
                self.workspace,
            )
        self.assertEqual(ctx_off.exception.code, 'galera_peer_unhealthy')

    def test_r3_rolling_restart_skips_non_galera_members_and_refuses_unreachable_member(self):
        # None of rep_maria, proxy, rs or rs_auth has an SSH link.
        self._add_extra_member('rep_maria', 'replica-mariadb', 'rep-m.example')
        self._add_extra_member('proxy', 'proxysql-admin', 'proxy.example', port=6032)
        self._add_extra_member('rs', 'readyset', 'readyset.example', port=6036, remember=False)
        self._add_extra_member('rs_auth', 'readyset-auth', 'readyset-a.example', port=6036)
        self._set_mixed_topology(['rep_maria', 'proxy', 'rs', 'rs_auth'])

        self.host_sql['rep-m.example'] = _mariadb_async_replica_sql('rep-m.example')
        self.host_sql['proxy.example'] = _proxysql_admin_sql_callable()
        self.host_sql['readyset-a.example'] = _readyset_admin_sql_callable()

        planned = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1'),
            self.workspace,
        )
        self.assertEqual([c['profile_id'] for c in planned['commands']], ['n2', 'n3', 'n1'])
        self.assertEqual(
            sorted(m['profile_id'] for m in planned['cluster_impact']['skipped_members']),
            ['proxy', 'rep_maria', 'rs', 'rs_auth'])
        self.assertEqual(planned['cluster_impact']['order'], ['n2', 'n3', 'n1'])
        self.assertTrue(any('Not part of this rolling restart' in w for w in planned['warnings']))

        res = remote_cluster_actions.run(
            self._run_payload(planned, typed=self.GROUP_NAME),
            self.workspace,
        )
        self.assertEqual(res['status'], 'done')
        self.assertEqual([s['profile_id'] for s in res['steps']], ['n2', 'n3', 'n1'])

        # Unreachable non-Galera member in the topology still refuses rolling restart!
        self.host_sql['rep-m.example'] = {'down': True}
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_down:
            remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1'),
                self.workspace,
            )
        self.assertEqual(ctx_down.exception.code, 'galera_peer_unhealthy')
        self.host_sql['rep-m.example'] = _mariadb_async_replica_sql('rep-m.example')

        # A Readyset or proxy member without an SSH link that forwards SHOW GLOBAL STATUS to n2
        # reports n2's Galera identity: it is an alias, not a fourth node, and is skipped.
        self.host_sql['readyset-a.example'] = _galera_sql_state('db2.example', 102, GCOMM_2)
        planned_alias = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertEqual([c['profile_id'] for c in planned_alias['commands']], ['n2', 'n3', 'n1'])
        self.assertIn({'profile_id': 'rs_auth', 'reason': 'alias_of_member'},
                      planned_alias['cluster_impact']['skipped_members'])
        self.host_sql['readyset-a.example'] = _readyset_admin_sql_callable()

        # ERROR 1105 is skipped only when the member identifies as Readyset or ProxySQL admin.
        def unsupported(sql):
            raise ConnectorError('mysql client exited 1: ERROR 1105 (HY000) at line 1: unsupported statement')
        self.host_sql['readyset-a.example'] = unsupported
        from myflames import proxysql, readyset
        with mock.patch.object(readyset, 'identify', return_value=(True, '1.9.0')):
            planned_1105 = remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertIn({'profile_id': 'rs_auth', 'reason': 'not_galera'}, planned_1105['cluster_impact']['skipped_members'])
        with mock.patch.object(readyset, 'identify', return_value=(False, 'not Readyset')), \
                mock.patch.object(proxysql, 'identify', return_value=(False, 'not ProxySQL')):
            with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_1105:
                remote_cluster_actions.plan(
                    self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertEqual(ctx_1105.exception.code, 'galera_peer_unhealthy')
        self.host_sql['readyset-a.example'] = _readyset_admin_sql_callable()

        # A member saved as a Galera node still refuses: without an SSH link before any network
        # read, and without a saved password once linked.
        self.store.record_topology_identity('rs', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': STATE_UUID})
        self.sql_opens.clear()
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_unl:
            remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertEqual(ctx_unl.exception.code, 'unlinked_member')
        self.assertEqual(self.sql_opens, [])
        self.store.record_topology_identity('rs', {'cluster_kind': None, 'wsrep_cluster_uuid': None})
        self.host_sql['rep-m.example'] = _galera_sql_state('rep-m.example', 201, 'aaaaaaa4-4444-4444-0001-444444444444',
                                                           cluster_size=4, cluster_weight=4)
        for host in ('db1.example', 'db2.example', 'db3.example'):
            self.host_sql[host] = _galera_sql_state(host, self.nodes[self.host_to_pid[host]]['os_pid'],
                                                    self.nodes[self.host_to_pid[host]]['gcomm'],
                                                    cluster_size=5, cluster_weight=5)
        self.host_sql['rep-m.example']['galera_status'][1] = ['wsrep_cluster_size', '5']
        self.host_sql['rep-m.example']['galera_status'][2] = ['wsrep_cluster_weight', '5']
        # rep_maria is now a fourth Galera node of this 5-node cluster and rs (no password) could be the
        # fifth: rep_maria refuses without an SSH link and, once skipped, rs stays unverified.
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_fourth:
            remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertEqual(ctx_fourth.exception.code, 'galera_peer_unverified')


class R5ClusterWideClaimAndLockTests(ClusterActionsHarness):
    """R5: cross-process BEGIN IMMEDIATE cluster claims and in-process cluster run locks."""

    def _standalone_conn(self, store, pid):
        p = store.get('profile', pid)
        return {'host': p['host'], 'port': p['port'], 'user': p['user'], 'profile_id': pid}

    def test_r5_cross_process_galera_cluster_claim_blocks_other_member_and_allows_other_cluster(self):
        # Remove topology grouping so n1 and n2 are standalone profiles in the SAME Galera cluster.
        self.store.delete_connection_group(self.GROUP_NAME)
        for pid in ('n1', 'n2', 'n3'):
            self.nodes[pid]['profile'] = self.store.get('profile', pid)

        # Add an unrelated Galera node n_other in a DIFFERENT Galera cluster (OTHER_STATE_UUID).
        self.store.save('profile', {
            'name': 'other-1', 'host': 'other1.example', 'port': 3306, 'user': 'ops', 'type': 'production',
        }, 'n_other', password='pw-other', remember=True)
        saved_other = ssh_connections.save(self.store, {'connection': {
            'name': 'ssh-other', 'host': 'other1.example', 'port': 22, 'user': 'ops', 'auth': 'password',
        }, 'secret': 'ssh-secret-other'})['connection']
        ssh_other = ssh_connections.get(self.store, saved_other['id'])
        kh_path = Path(ssh_other['_known_hosts'])
        kh_other, fp_other = _fake_ssh_pubkey_line('other1.example', seed=b'key-other')
        kh_path.parent.mkdir(parents=True, exist_ok=True)
        existing = kh_path.read_text(encoding='utf-8') if kh_path.exists() else ''
        kh_path.write_text(existing + kh_other, encoding='utf-8')
        os.chmod(kh_path, 0o600)
        self.store.remote_access_save('n_other', {'ssh_connection_id': ssh_other['id'], 'unit': 'mariadb.service'})
        self.host_sql['other1.example'] = _galera_sql_state(
            'other1.example', 109, GCOMM_OTHER, state_uuid=OTHER_STATE_UUID, cluster_size=3, cluster_weight=3)
        self.host_show['other1.example'] = _show_block(unit='mariadb.service', pid=109, started='@1700000000')
        self.host_sftp['other1.example'] = {'/etc/hostname': b'other1\n'}
        self.host_sudo_ok['other1.example'] = {'restart', 'start', 'stop'}
        self.host_to_pid['other1.example'] = 'n_other'
        self.nodes['n_other'] = {
            'id': 'n_other', 'name': 'other-1', 'host': 'other1.example', 'short_host': 'other1',
            'os_pid': 109, 'gcomm': GCOMM_OTHER, 'db_pw': 'pw-other', 'ssh_pw': 'ssh-secret-other',
            'profile': self.store.get('profile', 'n_other'), 'ssh': ssh_other, 'kh_path': kh_path,
            'kh_line': kh_other, 'fp': fp_other, 'link': self.store.remote_access_get('n_other'),
            'unit': 'mariadb.service',
        }

        # Two separate WorkspaceStore instances sharing one SQLite file (simulating two processes).
        store1 = WorkspaceStore(self.store.path)
        store2 = WorkspaceStore(self.store.path)
        ws1 = types.SimpleNamespace(store=store1)
        ws2 = types.SimpleNamespace(store=store2)

        c1 = self._standalone_conn(store1, 'n1')
        c2 = self._standalone_conn(store2, 'n2')
        c_other = self._standalone_conn(store2, 'n_other')

        # Both processes plan BEFORE either starts: both pass quorum!
        plan1 = remote_actions.plan({'connection': c1, 'profile_id': 'n1', 'action': 'service_restart', 'options': {}}, ws1)
        plan2 = remote_actions.plan({'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {}}, ws2)

        # Process 1 claims n1 via _claim_attempt (BEGIN IMMEDIATE) and clears _RUNS to prove cross-process SQLite block.
        audit1 = dbops.AuditTrail(store1, remote_actions.OPERATION, 'ui', connection=c1)
        remote_actions._claim_attempt(
            audit1, 'n1', self.nodes['n1']['ssh']['id'], 'mariadb.service', ws1,
            plan1['commands'][0]['command'],
            {
                'action': 'service_restart', 'profile_id': 'n1', 'unit': 'mariadb.service',
                'ssh_id': self.nodes['n1']['ssh']['id'], 'spawned_at': None,
                'cluster_kind': 'galera', 'member_uuid': GCOMM_1,
                'galera_cluster_uuid': STATE_UUID,
            },
            {},
            gcomm_uuid=GCOMM_1,
            galera_cluster_uuid=STATE_UUID,
        )
        remote_actions._record_spawn(audit1, remote_actions.OPERATION)
        pending_row = next(r for r in store1.audit_records(status='pending') if r['id'] == audit1.id)
        self.assertEqual(pending_row['target'].get('galera_cluster_uuid'), STATE_UUID)
        self.assertTrue(pending_row['target'].get('cluster_claim'))

        with cluster_recovery._RUN_LOCK:
            cluster_recovery._RUNS.clear()

        # Process 2 plan on n2 (same cluster UUID) -> refused pending_audit!
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_plan:
            remote_actions.plan({'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {}}, ws2)
        self.assertEqual(ctx_plan.exception.code, 'pending_audit')

        # Process 2 run on n2 with pre-existing valid token -> audited refused pending_audit, zero SSH spawns!
        self.write_cmds.clear()
        res2 = remote_actions.run({
            'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {},
            'review_token': plan2['review_token'], 'typed': self.nodes['n2']['name'],
            'progress_id': plan2['progress_id'],
        }, ws2)
        self.assertEqual(res2['status'], 'refused')
        self.assertEqual(res2['outcome'], 'pending_audit')
        self.assertEqual(self.write_cmds, [])

        # Process 2 direct BEGIN IMMEDIATE _claim_attempt on store2 for n2 -> refused pending_audit!
        audit2 = dbops.AuditTrail(store2, remote_actions.OPERATION, 'ui', connection=c2)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_claim:
            remote_actions._claim_attempt(
                audit2, 'n2', self.nodes['n2']['ssh']['id'], 'mariadb.service', ws2,
                plan2['commands'][0]['command'],
                {'action': 'service_restart', 'profile_id': 'n2', 'unit': 'mariadb.service'},
                {},
                gcomm_uuid=GCOMM_2,
                galera_cluster_uuid=STATE_UUID,
            )
        self.assertEqual(ctx_claim.exception.code, 'pending_audit')

        # Unrelated Galera cluster (OTHER_STATE_UUID) is NOT blocked!
        plan_other = remote_actions.plan(
            {'connection': c_other, 'profile_id': 'n_other', 'action': 'service_restart', 'options': {}}, ws2)
        self.assertEqual(plan_other['action'], 'service_restart')

    def test_r5_cross_process_gr_group_claim_blocks_phase2_and_ic_restart_member(self):
        self.store.delete_connection_group(self.GROUP_NAME)
        gr_members = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db1.example'] = _gr_sql_state('db1.example', 101, GR_UUID_1, gr_members, group_name=GR_GROUP_UUID)
        self.host_sql['db2.example'] = _gr_sql_state('db2.example', 102, GR_UUID_2, gr_members, group_name=GR_GROUP_UUID)
        other_members = [
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'PRIMARY'],
            ['eeeeeeee-1111-1111-1111-111111111111', 'db4.example', 3306, 'ONLINE', 'SECONDARY'],
            ['ffffffff-1111-1111-1111-111111111111', 'db5.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db3.example'] = _gr_sql_state('db3.example', 103, GR_UUID_3, other_members, group_name=OTHER_GR_GROUP_UUID)

        store1 = WorkspaceStore(self.store.path)
        store2 = WorkspaceStore(self.store.path)
        ws1 = types.SimpleNamespace(store=store1)
        ws2 = types.SimpleNamespace(store=store2)

        c1 = self._standalone_conn(store1, 'n1')
        c2 = self._standalone_conn(store2, 'n2')
        c3 = self._standalone_conn(store2, 'n3')

        plan_ic2 = remote_cluster_actions.plan(
            {'connection': c2, 'profile_id': 'n2', 'action': 'ic_restart_member', 'options': {}}, ws2)
        plan_svc2 = remote_actions.plan(
            {'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {}}, ws2)

        # Process 1 claims n1 in GR_GROUP_UUID.
        audit1 = dbops.AuditTrail(store1, remote_cluster_actions.OPERATION, 'ui', connection=c1)
        remote_actions._claim_attempt(
            audit1, 'n1', self.nodes['n1']['ssh']['id'], 'mariadb.service', ws1,
            'sudo -n -- systemctl restart mariadb.service',
            {
                'action': 'ic_restart_member', 'profile_id': 'n1', 'unit': 'mariadb.service',
                'ssh_id': self.nodes['n1']['ssh']['id'], 'spawned_at': None,
                'cluster_kind': 'group_replication', 'member_uuid': GR_UUID_1,
                'gr_group_name': GR_GROUP_UUID,
            },
            {},
            gr_group_name=GR_GROUP_UUID,
        )
        remote_actions._record_spawn(audit1, remote_cluster_actions.OPERATION)
        with cluster_recovery._RUN_LOCK:
            cluster_recovery._RUNS.clear()

        # Process 2 ic_restart_member plan + run on n2 -> refused pending_audit!
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_ic_p:
            remote_cluster_actions.plan(
                {'connection': c2, 'profile_id': 'n2', 'action': 'ic_restart_member', 'options': {}}, ws2)
        self.assertEqual(ctx_ic_p.exception.code, 'pending_audit')

        self.write_cmds.clear()
        res_ic2 = remote_cluster_actions.run({
            'connection': c2, 'profile_id': 'n2', 'action': 'ic_restart_member', 'options': {},
            'review_token': plan_ic2['review_token'], 'typed': self.nodes['n2']['name'],
            'progress_id': plan_ic2['progress_id'],
        }, ws2)
        self.assertEqual(res_ic2['status'], 'refused')
        self.assertEqual(res_ic2['outcome'], 'pending_audit')

        # Process 2 Phase 2 service_restart run on n2 -> refused pending_audit!
        res_svc2 = remote_actions.run({
            'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {},
            'review_token': plan_svc2['review_token'], 'typed': self.nodes['n2']['name'],
            'progress_id': plan_svc2['progress_id'],
        }, ws2)
        self.assertEqual(res_svc2['status'], 'refused')
        self.assertEqual(res_svc2['outcome'], 'pending_audit')
        self.assertEqual(self.write_cmds, [])

        # Different GR group (OTHER_GR_GROUP_UUID) is NOT blocked!
        plan_ic3 = remote_cluster_actions.plan(
            {'connection': c3, 'profile_id': 'n3', 'action': 'ic_restart_member', 'options': {}}, ws2)
        self.assertEqual(plan_ic3['action'], 'ic_restart_member')

    def test_r5_phase3_runs_write_cluster_claim_fields_on_audit_target(self):
        # 1. ic_restart_member writes gr_group_name and cluster_claim onto its audit record.
        gr_members = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db2.example'] = _gr_sql_state('db2.example', 102, GR_UUID_2, gr_members, group_name=GR_GROUP_UUID)
        p_ic = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        r_ic = remote_cluster_actions.run(self._run_payload(p_ic, typed='galera-2'), self.workspace)
        self.assertEqual(r_ic['status'], 'done')
        ic_audit = next(r for r in self.store.audit_records() if r['id'] == r_ic['audit_id'])
        self.assertEqual(ic_audit['target'].get('gr_group_name'), GR_GROUP_UUID)
        self.assertTrue(ic_audit['target'].get('cluster_claim'))

        # 2. galera_rolling_restart writes galera_cluster_uuid and cluster_claim onto its step audit records.
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=3, cluster_weight=3)
        self.host_show['db2.example'] = _show_block(unit='mariadb.service', pid=102, started='@1700000000')
        p_roll = remote_cluster_actions.plan(self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        r_roll = remote_cluster_actions.run(self._run_payload(p_roll, typed=self.GROUP_NAME), self.workspace)
        self.assertEqual(r_roll['status'], 'done')
        roll_audit = next(r for r in self.store.audit_records() if r['id'] == r_roll['audit_id'])
        self.assertEqual(roll_audit['target'].get('galera_cluster_uuid'), STATE_UUID)
        self.assertTrue(roll_audit['target'].get('cluster_claim'))

        # 3. galera_rejoin writes galera_cluster_uuid and cluster_claim onto its audit record.
        self._stop_node('n3', seqno=100, safe=0)
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=2, cluster_weight=2)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)
        p_rej = remote_cluster_actions.plan(self._plan_payload('galera_rejoin', pid='n3'), self.workspace)
        r_rej = remote_cluster_actions.run(self._run_payload(p_rej, typed='galera-3'), self.workspace)
        self.assertEqual(r_rej['status'], 'done')
        rej_audit = next(r for r in self.store.audit_records() if r['id'] == r_rej['audit_id'])
        self.assertEqual(rej_audit['target'].get('galera_cluster_uuid'), STATE_UUID)
        self.assertTrue(rej_audit['target'].get('cluster_claim'))

    def test_r5_in_process_cluster_lock_blocks_concurrent_runs_on_different_members(self):
        self.store.delete_connection_group(self.GROUP_NAME)
        c1 = self._standalone_conn(self.store, 'n1')
        c2 = self._standalone_conn(self.store, 'n2')

        # 1. Galera in-process cluster lock blocks n2 when n1 holds the cluster run key (even before SQLite claim).
        p1 = remote_actions.plan({'connection': c1, 'profile_id': 'n1', 'action': 'service_restart', 'options': {}}, self.workspace)
        p2 = remote_actions.plan({'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {}}, self.workspace)

        entered_claim = threading.Event()
        release_claim = threading.Event()
        orig_claim = remote_actions._claim_attempt

        def pause_before_sqlite_claim(*args, **kwargs):
            entered_claim.set()
            release_claim.wait(_HANDSHAKE_S)
            return orig_claim(*args, **kwargs)

        holder = {}

        def worker1():
            with mock.patch.object(remote_actions, '_claim_attempt', side_effect=pause_before_sqlite_claim):
                holder['r1'] = remote_actions.run({
                    'connection': c1, 'profile_id': 'n1', 'action': 'service_restart', 'options': {},
                    'review_token': p1['review_token'], 'typed': self.nodes['n1']['name'],
                    'progress_id': p1['progress_id'],
                }, self.workspace)

        t1 = threading.Thread(target=worker1, daemon=True)
        t1.start()
        try:
            self.assertTrue(entered_claim.wait(_HANDSHAKE_S), 'the first run never reached its claim')
            # At this point n1 holds the in-process cluster lock, while SQLite audit table has NO pending row yet!
            self.assertEqual(self.store.audit_records(status='pending'), [])
            r2 = remote_actions.run({
                'connection': c2, 'profile_id': 'n2', 'action': 'service_restart', 'options': {},
                'review_token': p2['review_token'], 'typed': self.nodes['n2']['name'],
                'progress_id': p2['progress_id'],
            }, self.workspace)
            self.assertEqual(r2['status'], 'refused')
            self.assertEqual(r2['outcome'], 'busy')
        finally:
            release_claim.set()
            t1.join(_JOIN_S)
            self.assertFalse(t1.is_alive(), 'the first run did not finish after the release')
        self.assertIn('r1', holder, 'the first run thread raised')
        self.assertEqual(holder['r1']['status'], 'done')

        # 2. GR in-process cluster lock blocks ic_restart_member on n2 when GR_GROUP_UUID lock is held.
        gr_members = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db2.example'] = _gr_sql_state('db2.example', 102, GR_UUID_2, gr_members, group_name=GR_GROUP_UUID)
        p_ic2 = remote_cluster_actions.plan(
            {'connection': c2, 'profile_id': 'n2', 'action': 'ic_restart_member', 'options': {}}, self.workspace)
        gr_lock_key = remote_actions._cluster_run_key(self.workspace, gr_group_name=GR_GROUP_UUID)
        with cluster_recovery._RUN_LOCK:
            cluster_recovery._RUNS[gr_lock_key] = {'kind': remote_actions.OPERATION, 'event': threading.Event()}
        try:
            r_ic2 = remote_cluster_actions.run({
                'connection': c2, 'profile_id': 'n2', 'action': 'ic_restart_member', 'options': {},
                'review_token': p_ic2['review_token'], 'typed': self.nodes['n2']['name'],
                'progress_id': p_ic2['progress_id'],
            }, self.workspace)
        finally:
            with cluster_recovery._RUN_LOCK:
                cluster_recovery._RUNS.pop(gr_lock_key, None)
        self.assertEqual(r_ic2['status'], 'refused')
        self.assertEqual(r_ic2['outcome'], 'busy')


if __name__ == '__main__':
    unittest.main()


class NonGaleraStatementErrorTests(unittest.TestCase):
    """Which statement errors mean "not a Galera server" (a proxy that answered)."""

    def test_1146_naming_performance_schema_stays_a_peer(self):
        from myflames import remote_actions
        from myflames.connector import ConnectorError
        # A MySQL 5.7-based node (PXC 5.7) reads SHOW GLOBAL VARIABLES/STATUS from
        # performance_schema (show_compatibility_56=OFF) and answers 1146 when the
        # tables are missing after an upgrade without mysql_upgrade: a real peer,
        # so it is never skipped as a non-Galera member.
        pfs = ConnectorError("ERROR 1146 (42S02) at line 1: Table "
                             "'performance_schema.global_variables' doesn't exist")
        self.assertFalse(remote_actions._is_non_galera_statement_error(pfs))
        other = ConnectorError("ERROR 1146 (42S02) at line 1: Table 'main.global_variables' doesn't exist")
        self.assertTrue(remote_actions._is_non_galera_statement_error(other))
        for code in (1064, 1193, 1235):
            with self.subTest(code=code):
                exc = ConnectorError('ERROR %d (42000) at line 1: not supported here' % code)
                self.assertTrue(remote_actions._is_non_galera_statement_error(exc))


class ShutdownUnknownRecoveryBlocksRemoteActionsTests(unittest.TestCase):
    """A Recovery advisor run interrupted by a clean quit blocks remote actions on its node."""

    def setUp(self):
        import tempfile
        from unittest import mock
        from pathlib import Path
        from myflames.workspace_store import WorkspaceStore
        self.tmp = tempfile.TemporaryDirectory(prefix='myflames-shutdown-unknown-')
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, HOME=self.tmp.name, USERPROFILE=self.tmp.name,
                              MYFLAMES_SECRET_BACKEND='vault')
        env.start()
        self.addCleanup(env.stop)
        self.store = WorkspaceStore(Path(self.tmp.name) / 'workspace.sqlite3')
        # A first write creates the schema (audit table included).
        self.store.save('profile', dict(name='n1', host='n1.example', port=3306, user='ops'), 'n1')
        self.workspace = type('W', (), {'store': self.store})()
        self.ids = {}

    def _insert(self, status, after, node='n1'):
        import sqlite3
        conn = sqlite3.connect(str(self.store.path))
        try:
            with conn:
                conn.execute(
                    'INSERT INTO audit (id, attempted_at, status, surface, operation, statements, target, after) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (self.ids.setdefault(node, uuid.uuid4().hex), '2026-12-09T03:00:00+00:00', status, 'ui',
                     cluster_recovery.OPERATION, '[]', json.dumps({'node': node}), json.dumps(after)))
        finally:
            conn.close()

    def test_unconfirmed_shutdown_unknown_recovery_run_refuses_until_confirmed(self):
        after = {'interrupted_by_shutdown': True, 'acknowledged_outcome_unknown': False}
        self._insert('unknown', after)
        for use_connection in (False, True):
            with self.subTest(use_connection=use_connection):
                conn = None
                if use_connection:
                    import sqlite3
                    conn = sqlite3.connect(str(self.store.path))
                    self.addCleanup(conn.close)
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_actions._check_no_pending('n1', 'ssh-1', 'mariadb.service', self.workspace,
                                                     connection=conn)
                self.assertEqual(ctx.exception.code, 'pending_audit')
                self.assertIn('Topology > Cluster actions (Recovery advisor)', str(ctx.exception))
                self.assertIn('Topology > Cluster actions', ctx.exception.fix or '')
        # Another node is not blocked, and a confirmed run no longer blocks.
        remote_actions._check_no_pending('n2', 'ssh-2', 'mariadb.service', self.workspace)
        import sqlite3
        conn = sqlite3.connect(str(self.store.path))
        try:
            with conn:
                conn.execute('UPDATE audit SET after=? WHERE id=?',
                             (json.dumps(dict(after, acknowledged_outcome_unknown=True)), self.ids['n1']))
        finally:
            conn.close()
        remote_actions._check_no_pending('n1', 'ssh-1', 'mariadb.service', self.workspace)
        # An ordinary unknown outcome (not interrupted by quit) never blocks.
        self._insert('unknown', {'exit_code': 1}, node='n3')
        remote_actions._check_no_pending('n3', 'ssh-3', 'mariadb.service', self.workspace)


class RemotePendingBlocksRecoveryRunTests(ShutdownUnknownRecoveryBlocksRemoteActionsTests):
    """The reverse direction: a pending Remote management action blocks a Recovery advisor run."""

    def _insert_remote(self, target):
        import sqlite3
        conn = sqlite3.connect(str(self.store.path))
        try:
            with conn:
                conn.execute(
                    'INSERT INTO audit (id, attempted_at, status, surface, operation, statements, target, after) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (uuid.uuid4().hex, '2026-12-09T06:00:00+00:00', 'pending', 'ui',
                     remote_actions.OPERATION, '[]', json.dumps(target), None))
        finally:
            conn.close()

    def test_unconfirmed_shutdown_unknown_recovery_run_refuses_until_confirmed(self):
        pass  # covered by the parent class; this class tests the reverse direction only

    def test_pending_remote_action_blocks_a_recovery_run_on_that_node_only(self):
        self._insert_remote({'profile_id': 'n1', 'action': 'service_restart'})
        node = {'node': 'n1', 'last_proved_gcomm_uuid': None}
        for use_connection in (False, True):
            with self.subTest(use_connection=use_connection):
                conn = None
                if use_connection:
                    import sqlite3
                    conn = sqlite3.connect(str(self.store.path))
                    self.addCleanup(conn.close)
                with self.assertRaisesRegex(ValueError, 'Remote management action'):
                    cluster_recovery._pending(node, self.workspace, conn)
        cluster_recovery._pending({'node': 'n2', 'last_proved_gcomm_uuid': None}, self.workspace)
        # A rolling restart that lists the node among its members blocks it too.
        self._insert_remote({'member_profile_ids': ['n3', 'n4'], 'action': 'galera_rolling_restart'})
        with self.assertRaisesRegex(ValueError, 'Remote management action'):
            cluster_recovery._pending({'node': 'n4', 'last_proved_gcomm_uuid': None}, self.workspace)
