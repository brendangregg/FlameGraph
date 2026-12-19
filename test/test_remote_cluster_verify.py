"""Regression and abuse-gap tests for cluster verification and rolling restart (RMF-A2).

Covers RMBR-A findings F3, F4, F5, F6 and the F8 test gaps for T7 and T8:
- F3: Galera joining recomputed on every poll, requiring active_state in
  ('active', 'activating'); aborted SST reported as failure, not done/joining.
- F4: Cancel or endpoint change during post-exit-0 verification returns clean
  verification state ('cancelled' or 'failed'), never RunOutcomeUnknown.
- F5: InnoDB Cluster verification compares member/online counts against the
  pre-restart group size; a 1-member split group or minority partition is not
  verified.
- F6: Rolling restart refuses when uninspected cluster members leave majority
  quorum unproved; _recheck_rolling_step fails on cluster_size, weight, or
  member_uuid drift; _make_final_check enforces galera_node_revision before spawn.
- F8: T7 degraded rolling peers (Donor, Joining, wsrep_desync=ON, gcomm://),
  IC states (RECOVERING, ERROR, OFFLINE, gr_no_quorum), pc.ignore_quorum;
  T8 post-spawn cancel, in-process busy lock, mid-poll verify cancel, and
  rolling-restart peer secret redaction.
"""
import contextlib
import json
import os
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
if _TEST_DIR not in sys.path:
    sys.path.insert(0, _TEST_DIR)

from myflames import (
    cluster_recovery,
    galera_host,
    remote_actions,
    remote_cluster_actions,
    ssh_connections,
)
from myflames.connector import ConnectorError

from test_remote_cluster_actions import (
    ClusterActionsHarness,
    GCOMM_1,
    GCOMM_2,
    GCOMM_3,
    GR_UUID_1,
    GR_UUID_2,
    GR_UUID_3,
    STATE_UUID,
    _fake_ssh_pubkey_line,
    _galera_sql_state,
    _grastate_bytes,
    _ic_sql_state,
    _show_block,
)


GCOMM_4 = 'aaaaaaa4-4444-4444-0001-444444444444'
GCOMM_NEW = 'aaaaaaa9-9999-9999-0001-999999999999'
GR_UUID_4 = 'bbbbbbb4-4444-4444-4444-444444444444'
GR_UUID_5 = 'bbbbbbb5-5555-5555-5555-555555555555'
GR_GROUP_NAME = 'cccccccc-cccc-cccc-cccc-cccccccccccc'


def _ic_state(hostname, pid, server_uuid, members, start_on_boot=1, bootstrap_group=0,
              single_primary=1, super_read_only=0, group_name=GR_GROUP_NAME,
              version='8.4.7', now='1700000100', uptime='100'):
    """Build IC SQL fixture matching whichever SQL_GR_VARS width is active."""
    state = _ic_sql_state(
        hostname, pid, server_uuid, members,
        start_on_boot=start_on_boot, bootstrap_group=bootstrap_group,
        single_primary=single_primary, super_read_only=super_read_only,
        version=version, now=now, uptime=uptime,
    )
    if 'group_replication_group_name' in remote_actions.SQL_GR_VARS:
        row = list(state['gr_vars'][0])
        if len(row) == 5:
            row.append(group_name)
        state['gr_vars'] = [row]
    return state


# Thread handshakes: an Event wait returns as soon as the other side sets it, so a
# long limit costs nothing when the machine is fast and keeps a loaded CI runner
# from failing the handshake itself.
_HANDSHAKE_S = 30.0
_JOIN_S = 60.0


class ClusterVerifyAndRollingFixesTests(ClusterActionsHarness):
    """Targeted regression tests for RMBR-A F3, F4, F5, F6 and F8 gaps."""

    @contextlib.contextmanager
    def _verify_window(self, seconds):
        """Widen the Galera and InnoDB Cluster verification windows (the harness
        uses 0.25 s) for a case that needs several polls, or one slow poll,
        before the state settles, so the result does not depend on the runner's
        speed: CI once ran this module three times slower than a laptop and saw
        only the first poll. The poll returns as soon as the state settles, so a
        wide window costs nothing."""
        with mock.patch.object(remote_cluster_actions, 'VERIFY_GALERA_TIMEOUT_S', seconds), \
                mock.patch.object(remote_actions, 'VERIFY_GALERA_TIMEOUT_S', seconds), \
                mock.patch.object(remote_cluster_actions, 'VERIFY_TIMEOUT_S', seconds), \
                mock.patch.object(remote_actions, 'VERIFY_TIMEOUT_S', seconds):
            yield

    def _add_member(self, pid, name, host, short_host, os_pid, gcomm, db_pw, ssh_pw,
                    cluster_size=4, cluster_weight=4, pc_weight=1, group_name=None, group_members=None):
        prof = self.store.save('profile', {
            'name': name, 'host': host, 'port': 3306, 'user': 'ops', 'type': 'production',
        }, pid, password=db_pw, remember=True)
        saved_ssh = ssh_connections.save(self.store, {
            'connection': {'name': name + ' SSH', 'host': host, 'port': 22, 'user': 'ops', 'auth': 'password'},
            'secret': ssh_pw,
        })['connection']
        ssh = ssh_connections.get(self.store, saved_ssh['id'])
        kh_path = Path(ssh['_known_hosts'])
        kh_path.parent.mkdir(parents=True, exist_ok=True)
        kh_line, fp = _fake_ssh_pubkey_line(host, seed=('seed-' + pid).encode('ascii'))
        existing = kh_path.read_text(encoding='utf-8') if kh_path.exists() else ''
        kh_path.write_text(existing + kh_line, encoding='utf-8')
        os.chmod(kh_path, 0o600)
        link = self.store.remote_access_save(pid, {'ssh_connection_id': ssh['id'], 'unit': 'mariadb.service'})
        self.nodes[pid] = {
            'id': pid, 'name': name, 'host': host, 'short_host': short_host,
            'os_pid': os_pid, 'gcomm': gcomm, 'db_pw': db_pw, 'ssh_pw': ssh_pw,
            'profile': prof, 'ssh': ssh, 'kh_path': kh_path, 'kh_line': kh_line,
            'fp': fp, 'link': link, 'unit': 'mariadb.service',
        }
        self.host_to_pid[host] = pid
        self.host_sql[host] = _galera_sql_state(
            host, os_pid, gcomm, cluster_size=cluster_size, cluster_weight=cluster_weight, pc_weight=pc_weight)
        self.host_sftp[host] = {
            '/etc/hostname': (short_host + '\n').encode('utf-8'),
            '/run/mysqld/mysqld.pid': ('%d\n' % os_pid).encode('utf-8'),
            '/var/lib/mysql/grastate.dat': _grastate_bytes(STATE_UUID, 100, safe=0),
        }
        self.host_show[host] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
        self.host_boot_show[host] = _show_block(
            unit='mysql@bootstrap.service', active='inactive', sub='dead', pid=0, started='')
        self.host_sudo_ok[host] = {'restart', 'start', 'stop', 'galera_new_cluster'}
        if group_name and group_members:
            self.store.save_connection_group(group_name, group_members, previous_name=group_name)
            for mpid in group_members:
                self.nodes[mpid]['profile'] = self.store.get('profile', mpid)
                self._save_galera_node(mpid)
                self._record_proof(mpid)
        else:
            self._record_proof(pid)

    # ------------------------------------------------------------------
    # RMBR-A F3: Galera joining recomputation & aborted SST failure
    # ------------------------------------------------------------------

    def test_f3_galera_aborted_sst_recomputes_joining_and_fails_not_done(self):
        # 1. Single-node rejoin: poll 1 sees Joining (activating), poll 2 SST aborts (ActiveState=failed, MainPID=0).
        self._stop_node('n3', seqno=90, safe=0)
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=2, cluster_weight=2)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)

        poll_count = {'db3.example': 0}

        def sst_then_abort_write(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.host_show[host] = _show_block(
                unit='mariadb.service', active='activating', sub='start', pid=701, started='@1700000250')
            self.host_sql[host] = _galera_sql_state(
                host, 701, GCOMM_3, cluster_size=3, cluster_weight=3,
                local_state=1, comment='Joining: receiving State Transfer', ready='OFF',
                now='1700000255', uptime='5',
            )
            self.host_sql[host]['ping_error'] = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        orig_read_sql = remote_cluster_actions._read_sql_state

        def sql_then_crash(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds and route.get('host') == 'db3.example':
                poll_count['db3.example'] += 1
                if poll_count['db3.example'] == 1:
                    # After first poll observed Joining, SST fails and unit enters failed with MainPID=0.
                    self.host_show['db3.example'] = _show_block(
                        unit='mariadb.service', active='failed', sub='failed', pid=0, started='')
                    self.host_sql['db3.example'] = {'down': True}
            return res

        self.write_cmds.clear()
        self.write_handler = sst_then_abort_write
        p1 = remote_cluster_actions.plan(self._plan_payload('galera_rejoin', pid='n3'), self.workspace)
        with self._verify_window(30.0), \
                mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=sql_then_crash):
            r1 = remote_cluster_actions.run(self._run_payload(p1, typed='galera-3'), self.workspace)
        self.assertEqual(r1['steps'][0]['verification']['state'], 'failed')
        self.assertNotEqual(r1['steps'][0]['verification']['state'], 'joining')

        # 2. Single-node rejoin: poll 1 sees Joining, poll 2 SQL reports state 0 "Joining: State Transfer failed".
        self._stop_node('n3', seqno=90, safe=0)
        self.write_cmds.clear()
        poll_count['db3.example'] = 0

        def sql_then_sst_failed_comment(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds and route.get('host') == 'db3.example':
                poll_count['db3.example'] += 1
                if poll_count['db3.example'] == 1:
                    self.host_sql['db3.example'] = _galera_sql_state(
                        'db3.example', 701, GCOMM_3, cluster_size=3, cluster_weight=3,
                        local_state=0, comment='Joining: State Transfer failed', ready='OFF',
                        now='1700000258', uptime='8',
                    )
                    self.host_sql['db3.example']['ping_error'] = ConnectorError(
                        'ERROR 1047 (08S01): WSREP has not yet prepared node')
            return res

        p2 = remote_cluster_actions.plan(self._plan_payload('galera_rejoin', pid='n3'), self.workspace)
        with self._verify_window(30.0), \
                mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=sql_then_sst_failed_comment):
            r2 = remote_cluster_actions.run(self._run_payload(p2, typed='galera-3'), self.workspace)
        self.assertEqual(r2['steps'][0]['verification']['state'], 'failed')

        # 3. Final node of rolling restart enters Joining then aborts on SST failure -> status='partial', NOT 'done'!
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=3, cluster_weight=3)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=3, cluster_weight=3)
        self.host_sql['db3.example'] = _galera_sql_state('db3.example', 103, GCOMM_3, cluster_size=3, cluster_weight=3)
        self.host_show['db3.example'] = _show_block(unit='mariadb.service', pid=103, started='@1700000000')
        final_polls = {'db1.example': 0}

        def rolling_final_sst_abort(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            info = self.nodes[self.host_to_pid[host]]
            if host == 'db1.example':
                self.host_show[host] = _show_block(
                    unit='mariadb.service', active='activating', sub='start', pid=new_pid, started='@1700000300')
                self.host_sql[host] = _galera_sql_state(
                    host, new_pid, info['gcomm'], cluster_size=3, cluster_weight=3,
                    local_state=1, comment='Joining: receiving State Transfer', ready='OFF',
                    now='1700000305', uptime='5',
                )
                self.host_sql[host]['ping_error'] = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            else:
                self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000200')
                self.host_sql[host] = _galera_sql_state(
                    host, new_pid, info['gcomm'], cluster_size=3, cluster_weight=3,
                    now='1700000205', uptime='5')
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        def sql_final_crash(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if route.get('host') == 'db1.example' and self.host_sql['db1.example'].get('ping_error'):
                final_polls['db1.example'] += 1
                if final_polls['db1.example'] == 1:
                    self.host_show['db1.example'] = _show_block(
                        unit='mariadb.service', active='failed', sub='failed', pid=0, started='')
                    self.host_sql['db1.example'] = {'down': True}
            return res

        self.write_handler = rolling_final_sst_abort
        p_roll = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        with self._verify_window(30.0), \
                mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=sql_final_crash):
            r_roll = remote_cluster_actions.run(
                self._run_payload(p_roll, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(r_roll['status'], 'partial')
        self.assertEqual(r_roll['outcome'], 'failed')
        self.assertEqual(r_roll['steps'][2]['verification']['state'], 'failed')

        # 4. Positive check: genuine ongoing SST with ActiveState=activating stays state='joining' at deadline.
        self._stop_node('n3', seqno=90, safe=0)
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=2, cluster_weight=2)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=2, cluster_weight=2)
        self.write_handler = sst_then_abort_write
        p_join = remote_cluster_actions.plan(self._plan_payload('galera_rejoin', pid='n3'), self.workspace)
        r_join = remote_cluster_actions.run(self._run_payload(p_join, typed='galera-3'), self.workspace)
        self.assertEqual(r_join['status'], 'done')
        self.assertEqual(r_join['steps'][0]['verification']['state'], 'joining')

        # 5. Joining followed by ActiveState=inactive (stopped, MainPID=0) clears joining -> timeout, not joining.
        self._stop_node('n3', seqno=90, safe=0)
        self.write_cmds.clear()
        poll_count['db3.example'] = 0

        def sql_then_inactive(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds and route.get('host') == 'db3.example':
                poll_count['db3.example'] += 1
                if poll_count['db3.example'] == 1:
                    self.host_show['db3.example'] = _show_block(
                        unit='mariadb.service', active='inactive', sub='dead', pid=0, started='')
                    self.host_sql['db3.example'] = {'down': True}
            return res

        p_inact = remote_cluster_actions.plan(self._plan_payload('galera_rejoin', pid='n3'), self.workspace)
        # This case ends at the deadline, but only after a second poll has seen
        # the unit inactive: 3 s holds several polls even on a slow runner.
        with self._verify_window(3.0), \
                mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=sql_then_inactive):
            r_inact = remote_cluster_actions.run(self._run_payload(p_inact, typed='galera-3'), self.workspace)
        self.assertEqual(r_inact['steps'][0]['verification']['state'], 'timeout')

    # ------------------------------------------------------------------
    # RMBR-A F4: Mid-poll verify cancel & endpoint change (never RunOutcomeUnknown)
    # ------------------------------------------------------------------

    def test_f4_mid_poll_cancel_and_endpoint_change_during_read_sql_state(self):
        members = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, members)

        def ok_write_no_change(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        # 1. Single-node: cancel fires inside _read_sql_state (via poll_guard) after exit 0.
        self.write_handler = ok_write_no_change
        p_can = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        orig_read_sql = remote_cluster_actions._read_sql_state
        fired = {'done': False}

        def cancel_in_read_sql(ws, route, guard=None, **kwargs):
            if not fired['done'] and self.write_cmds:
                fired['done'] = True
                remote_cluster_actions.cancel(
                    {'connection': self._conn_dict('n1'), 'profile_id': 'n1', 'progress_id': p_can['progress_id']},
                    ws,
                )
            return orig_read_sql(ws, route, guard=guard, **kwargs)

        with mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=cancel_in_read_sql):
            res_can = remote_cluster_actions.run(self._run_payload(p_can, typed='galera-1'), self.workspace)
        self.assertEqual(res_can['status'], 'done')
        self.assertEqual(res_can['outcome'], 'ok')
        self.assertEqual(res_can['steps'][0]['verification']['state'], 'cancelled')
        self.assertIsNone(res_can['after_report'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')

        # 2. Single-node: saved endpoint changes inside _read_sql_state after exit 0 -> state='failed', never RunOutcomeUnknown.
        self.write_cmds.clear()
        # From here on (cases 2-4) a cancel or a changed endpoint ends the poll at
        # once; a wide window keeps a slow first poll on a loaded runner from
        # ending as 'timeout' first.
        window = self._verify_window(30.0)
        window.__enter__()
        self.addCleanup(window.__exit__, None, None, None)
        p_ep = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        ep_fired = {'done': False}

        def mutate_endpoint_in_read_sql(ws, route, guard=None, **kwargs):
            if not ep_fired['done'] and self.write_cmds:
                ep_fired['done'] = True
                ws.store.save('profile', {
                    'name': 'galera-1', 'host': 'db1-changed.example', 'port': 3306, 'user': 'ops',
                    'type': 'production', 'group': self.GROUP_NAME,
                    'group_generation': self.nodes['n1']['profile']['group_generation'],
                }, 'n1', password=self.nodes['n1']['db_pw'], remember=True)
            return orig_read_sql(ws, route, guard=guard, **kwargs)

        with mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=mutate_endpoint_in_read_sql):
            res_ep = remote_cluster_actions.run(self._run_payload(p_ep, typed='galera-1'), self.workspace)
        self.assertEqual(res_ep['status'], 'done')
        self.assertEqual(res_ep['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(res_ep['after_report'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')

        # Restore n1 profile & remote_access link for rolling-restart subtest.
        self.store.save('profile', {
            'name': 'galera-1', 'host': 'db1.example', 'port': 3306, 'user': 'ops',
            'type': 'production', 'group': self.GROUP_NAME,
            'group_generation': self.nodes['n1']['profile']['group_generation'],
        }, 'n1', password=self.nodes['n1']['db_pw'], remember=True)
        cur_l = self.store.remote_access_get('n1')
        self.store.remote_access_save(
            'n1', {'ssh_connection_id': self.nodes['n1']['ssh']['id'], 'unit': 'mariadb.service'},
            expect_revision=cur_l['revision'],
        )
        self._record_proof('n1')
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=3, cluster_weight=3)

        # 3. Rolling restart: cancel inside _read_sql_state on intermediate node -> partial/cancelled, never RunOutcomeUnknown.
        self.write_cmds.clear()
        p_roll = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        roll_fired = {'done': False}

        def cancel_rolling_in_read_sql(ws, route, guard=None, **kwargs):
            if not roll_fired['done'] and self.write_cmds and route.get('host') == 'db2.example':
                roll_fired['done'] = True
                remote_cluster_actions.cancel(
                    {'connection': self._conn_dict('n1'), 'profile_id': 'n1', 'progress_id': p_roll['progress_id']},
                    ws,
                )
            return orig_read_sql(ws, route, guard=guard, **kwargs)

        with mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=cancel_rolling_in_read_sql):
            res_roll = remote_cluster_actions.run(
                self._run_payload(p_roll, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(res_roll['status'], 'partial')
        self.assertEqual(res_roll['outcome'], 'cancelled')
        self.assertEqual(res_roll['steps'][0]['verification']['state'], 'cancelled')
        self.assertEqual([s['outcome'] for s in res_roll['steps']], ['ok', 'not_sent', 'not_sent'])

        # 4. Rolling restart: endpoint changes mid-poll during verification -> partial/failed, never RunOutcomeUnknown.
        self.write_cmds.clear()
        p_roll_ep = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        roll_ep_fired = {'done': False}

        def mutate_n2_ep_in_read_sql(ws, route, guard=None, **kwargs):
            if not roll_ep_fired['done'] and self.write_cmds and route.get('host') == 'db2.example':
                roll_ep_fired['done'] = True
                ws.store.save('profile', {
                    'name': 'galera-2', 'host': 'db2-changed.example', 'port': 3306, 'user': 'ops',
                    'type': 'production', 'group': self.GROUP_NAME,
                    'group_generation': self.nodes['n2']['profile']['group_generation'],
                }, 'n2', password=self.nodes['n2']['db_pw'], remember=True)
            return orig_read_sql(ws, route, guard=guard, **kwargs)

        with mock.patch.object(remote_cluster_actions, '_read_sql_state', side_effect=mutate_n2_ep_in_read_sql):
            res_roll_ep = remote_cluster_actions.run(
                self._run_payload(p_roll_ep, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(res_roll_ep['status'], 'partial')
        self.assertEqual(res_roll_ep['outcome'], 'failed')
        self.assertEqual(res_roll_ep['steps'][0]['verification']['state'], 'failed')
        self.assertEqual([s['outcome'] for s in res_roll_ep['steps']], ['ok', 'not_sent', 'not_sent'])

    # ------------------------------------------------------------------
    # RMBR-A F5: IC verification compares against pre-restart member count
    # ------------------------------------------------------------------

    def test_f5_ic_verify_rejects_one_member_split_group_and_minority_partition(self):
        # 1. 3-node IC restarts and boots into a 1-member split group -> must NOT verify!
        members_3 = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, members_3)

        def boot_split_single(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000200')
            self.host_sql[host] = _ic_state(
                host, new_pid, GR_UUID_1,
                [[GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY']],
                now='1700000205', uptime='5',
            )
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = boot_split_single
        p1 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        r1 = remote_cluster_actions.run(self._run_payload(p1, typed='galera-1'), self.workspace)
        self.assertEqual(r1['steps'][0]['verification']['state'], 'timeout')
        self.assertNotEqual(r1['steps'][0]['verification']['state'], 'verified')

        # 2. 5-node IC restarts and lands in a 2-member minority partition -> must NOT verify!
        members_5 = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_4, 'db4.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_5, 'db5.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_show['db1.example'] = _show_block(unit='mariadb.service', pid=101, started='@1700000000')
        self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, members_5)
        self.host_sftp['db1.example']['/run/mysqld/mysqld.pid'] = b'101\n'

        def boot_split_two_of_five(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000210')
            self.host_sql[host] = _ic_state(
                host, new_pid, GR_UUID_1,
                [
                    [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
                    [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
                ],
                now='1700000215', uptime='5',
            )
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = boot_split_two_of_five
        p2 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        r2 = remote_cluster_actions.run(self._run_payload(p2, typed='galera-1'), self.workspace)
        self.assertEqual(r2['steps'][0]['verification']['state'], 'timeout')

        # 3. 3-node IC restarts and rejoins 2-of-3 majority -> DOES verify!
        self.host_show['db1.example'] = _show_block(unit='mariadb.service', pid=101, started='@1700000000')
        self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, members_3)
        self.host_sftp['db1.example']['/run/mysqld/mysqld.pid'] = b'101\n'

        def rejoin_two_of_three(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000220')
            self.host_sql[host] = _ic_state(
                host, new_pid, GR_UUID_1,
                [
                    [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'SECONDARY'],
                    [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'PRIMARY'],
                    [GR_UUID_3, 'db3.example', 3306, 'UNREACHABLE', 'SECONDARY'],
                ],
                now='1700000225', uptime='5',
            )
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = rejoin_two_of_three
        p3 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        r3 = remote_cluster_actions.run(self._run_payload(p3, typed='galera-1'), self.workspace)
        self.assertEqual(r3['steps'][0]['verification']['state'], 'verified')
        self.assertTrue(r3['steps'][0]['verification']['primary_switched'])

    # ------------------------------------------------------------------
    # RMBR-A F6: Rolling restart uninspected quorum, step drift & final_check
    # ------------------------------------------------------------------

    def test_f6a_rolling_restart_refuses_uninspected_members_when_quorum_unproved(self):
        # 1. 3-node cluster (cluster_size=3, weight=3), topology only contains 2 members -> verified remaining = 1 of 3 -> refuse!
        self.store.save_connection_group('galera-partial-2of3', ['n1', 'n2'])
        self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1, cluster_size=3, cluster_weight=3)
        self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, cluster_size=3, cluster_weight=3)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
            remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1',
                                   connection=self._conn_dict('n1', group_name='galera-partial-2of3')),
                self.workspace,
            )
        self.assertEqual(ctx.exception.code, 'galera_quorum_loss')

        # 2. 1-member topology reporting cluster_size=3 -> len(nodes) < 2 -> refuse!
        self.store.save_connection_group('galera-single', ['n1'])
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
            remote_cluster_actions.plan(
                self._plan_payload('galera_rolling_restart', pid='n1',
                                   connection=self._conn_dict('n1', group_name='galera-single')),
                self.workspace,
            )
        self.assertEqual(ctx.exception.code, 'galera_quorum_loss')

        # 3. 4-node cluster (cluster_size=4, weight=4), topology has 3 members -> verified remaining = 2 of 4 -> refuse!
        self.store.save_connection_group(self.GROUP_NAME, ['n1', 'n2', 'n3'], previous_name=self.GROUP_NAME)
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            self.host_sql[self.nodes[pid]['host']] = _galera_sql_state(
                self.nodes[pid]['host'], os_pid, gcomm, cluster_size=4, cluster_weight=4)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
            remote_cluster_actions.plan(self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
        self.assertEqual(ctx.exception.code, 'galera_quorum_loss')

        # 4. Positive: 5-node cluster (e.g. 4 DB nodes + 1 garbd), 4 verified DB nodes -> remaining 3 of 5 > 2.5 -> allowed!
        self._add_member('n4', 'galera-4', 'db4.example', 'db4', 104, GCOMM_4,
                         'db-pass-n4-secret', 'ssh-pass-n4-secret', cluster_size=5, cluster_weight=5,
                         group_name='galera-4of5', group_members=['n1', 'n2', 'n3', 'n4'])
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3), ('n4', 104, GCOMM_4)):
            self.host_sql[self.nodes[pid]['host']] = _galera_sql_state(
                self.nodes[pid]['host'], os_pid, gcomm, cluster_size=5, cluster_weight=5)
        planned = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1',
                               connection=self._conn_dict('n1', group_name='galera-4of5')),
            self.workspace,
        )
        self.assertEqual(planned['cluster_impact']['weight_before'], 5)
        self.assertEqual(planned['cluster_impact']['weight_after'], 3)
        self.assertEqual(self.write_cmds, [])

    def test_f6b_recheck_rolling_step_fails_on_cluster_size_weight_and_member_uuid_drift(self):
        # 1. cluster_size drift: 5-node cluster (4 DB + 1 garbd); after node 0 finishes, 5th node drops -> size 4 -> fail!
        self._add_member('n4', 'galera-4', 'db4.example', 'db4', 104, GCOMM_4,
                         'db-pass-n4-secret', 'ssh-pass-n4-secret', cluster_size=5, cluster_weight=5,
                         group_name='galera-4of5', group_members=['n1', 'n2', 'n3', 'n4'])
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3), ('n4', 104, GCOMM_4)):
            self.host_sql[self.nodes[pid]['host']] = _galera_sql_state(
                self.nodes[pid]['host'], os_pid, gcomm, cluster_size=5, cluster_weight=5)

        def drop_fifth_after_n2(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            info = self.nodes[self.host_to_pid[host]]
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000200')
            self.host_sql[host] = _galera_sql_state(
                host, new_pid, info['gcomm'], cluster_size=5, cluster_weight=5, now='1700000205', uptime='5')
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        orig_recheck = remote_cluster_actions._recheck_rolling_step

        def shrink_cluster_before_step1(*args, **kwargs):
            for pid, gcomm in (('n1', GCOMM_1), ('n2', GCOMM_2), ('n3', GCOMM_3), ('n4', GCOMM_4)):
                h = self.nodes[pid]['host']
                cur = self.host_sql[h]
                cur_pid = int(cur['main_pid'][0][0])
                cur_now = cur['identity'][0][2]
                cur_up = cur['uptime'][0][1]
                self.host_sql[h] = _galera_sql_state(
                    h, cur_pid, gcomm, cluster_size=4, cluster_weight=4, now=cur_now, uptime=cur_up)
            return orig_recheck(*args, **kwargs)

        self.write_handler = drop_fifth_after_n2
        conn_4of5 = self._conn_dict('n1', group_name='galera-4of5')
        p_size = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', connection=conn_4of5,
                               options={'order': ['n2', 'n3', 'n4', 'n1']}),
            self.workspace,
        )
        with mock.patch.object(remote_cluster_actions, '_recheck_rolling_step', side_effect=shrink_cluster_before_step1):
            r_size = remote_cluster_actions.run(
                self._run_payload(p_size, typed='galera-4of5', connection=conn_4of5,
                                  options={'order': ['n2', 'n3', 'n4', 'n1']}),
                self.workspace,
            )
        self.assertEqual(r_size['status'], 'partial')
        self.assertEqual(r_size['outcome'], 'cluster_changed')
        self.assertEqual([c[0] for c in self.write_cmds], ['db2.example'])
        self.assertEqual([s['outcome'] for s in r_size['steps']], ['ok', 'not_sent', 'not_sent', 'not_sent'])

        # 2. local_weight / total_pc_weight drift between steps (still has quorum on its own) -> cluster_changed!
        self.write_cmds.clear()
        self.store.save_connection_group(self.GROUP_NAME, ['n1', 'n2', 'n3'], previous_name=self.GROUP_NAME)
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            h = self.nodes[pid]['host']
            self.host_show[h] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
            self.host_sql[h] = _galera_sql_state(h, os_pid, gcomm, cluster_size=3, cluster_weight=6, pc_weight=2)
            self.host_sftp[h]['/run/mysqld/mysqld.pid'] = ('%d\n' % os_pid).encode('utf-8')

        def ok_weight2(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            info = self.nodes[self.host_to_pid[host]]
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000200')
            self.host_sql[host] = _galera_sql_state(
                host, new_pid, info['gcomm'], cluster_size=3, cluster_weight=6, pc_weight=2,
                now='1700000205', uptime='5')
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        def drift_weight_before_step1(*args, **kwargs):
            # Weights become 2, 1, 2 (total=5; every remaining >= 3 > 2.5, yet weight drifted!).
            for pid, gcomm, w in (('n1', GCOMM_1, 2), ('n2', GCOMM_2, 1), ('n3', GCOMM_3, 2)):
                h = self.nodes[pid]['host']
                cur = self.host_sql[h]
                cur_pid = int(cur['main_pid'][0][0])
                cur_now = cur['identity'][0][2]
                cur_up = cur['uptime'][0][1]
                self.host_sql[h] = _galera_sql_state(
                    h, cur_pid, gcomm, cluster_size=3, cluster_weight=5, pc_weight=w,
                    now=cur_now, uptime=cur_up)
            return orig_recheck(*args, **kwargs)

        self.write_handler = ok_weight2
        p_w = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        with mock.patch.object(remote_cluster_actions, '_recheck_rolling_step', side_effect=drift_weight_before_step1):
            r_w = remote_cluster_actions.run(
                self._run_payload(p_w, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(r_w['status'], 'partial')
        self.assertEqual(r_w['outcome'], 'cluster_changed')
        self.assertEqual([c[0] for c in self.write_cmds], ['db2.example'])

        # 3. Target member_uuid drift on step 1 -> node_drifted!
        self.write_cmds.clear()
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            h = self.nodes[pid]['host']
            self.host_show[h] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
            self.host_sql[h] = _galera_sql_state(h, os_pid, gcomm, cluster_size=3, cluster_weight=3)
            self.host_sftp[h]['/run/mysqld/mysqld.pid'] = ('%d\n' % os_pid).encode('utf-8')
        self.write_handler = None

        def drift_target_uuid_before_step1(*args, **kwargs):
            # Target n3 keeps same PID/started_at (so binding matches!) but reports a different wsrep_gcomm_uuid.
            self.host_sql['db3.example'] = _galera_sql_state(
                'db3.example', 103, GCOMM_NEW, cluster_size=3, cluster_weight=3)
            return orig_recheck(*args, **kwargs)

        p_u = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        with mock.patch.object(remote_cluster_actions, '_recheck_rolling_step', side_effect=drift_target_uuid_before_step1):
            r_u = remote_cluster_actions.run(
                self._run_payload(p_u, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(r_u['status'], 'partial')
        self.assertEqual(r_u['outcome'], 'node_drifted')
        self.assertEqual([c[0] for c in self.write_cmds], ['db2.example'])

        # 4. Positive: already-restarted node 0 getting a fresh wsrep_gcomm_uuid on restart does NOT break step 1!
        self.write_cmds.clear()
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            h = self.nodes[pid]['host']
            self.host_show[h] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
            self.host_sql[h] = _galera_sql_state(h, os_pid, gcomm, cluster_size=3, cluster_weight=3)
            self.host_sftp[h]['/run/mysqld/mysqld.pid'] = ('%d\n' % os_pid).encode('utf-8')

        new_uuids = {
            'db2.example': 'aaaaaaa2-9999-9999-0001-222222222222',
            'db3.example': 'aaaaaaa3-9999-9999-0001-333333333333',
            'db1.example': 'aaaaaaa1-9999-9999-0001-111111111111',
        }

        def restart_generates_new_gcomm(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            self.next_pid += 1
            new_pid = self.next_pid
            self.host_show[host] = _show_block(unit='mariadb.service', pid=new_pid, started='@1700000200')
            self.host_sql[host] = _galera_sql_state(
                host, new_pid, new_uuids[host], cluster_size=3, cluster_weight=3,
                now='1700000205', uptime='5')
            self.host_sftp[host]['/run/mysqld/mysqld.pid'] = ('%d\n' % new_pid).encode('utf-8')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_generates_new_gcomm
        p_ok = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        r_ok = remote_cluster_actions.run(
            self._run_payload(p_ok, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        self.assertEqual(r_ok['status'], 'done')
        self.assertTrue(all(s['verification']['state'] == 'verified' for s in r_ok['steps']))

    def test_f6c_make_final_check_enforces_galera_node_revision_in_spawn_guard(self):
        # Tamper with n2's galera_node config AFTER _claim_attempt / token consume, inside _SpawnGuard before spawn.
        p1 = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        orig_host_run = self._fake_host_run
        tampered = {'done': False}

        def tamper_in_spawn_guard(argv, record, secret, timeout_s, cancel=None, cap=1 << 20,
                                  host_key_alias=None, on_spawn=None, read_only=False,
                                  before_login=None, remote_action=False):
            if not read_only and not tampered['done']:
                tampered['done'] = True
                # Bump galera_node revision right before _SpawnGuard.is_set() check!
                self._save_galera_node('n2', config_overrides={'wsrep_new_cluster': True})
            return orig_host_run(
                argv, record, secret, timeout_s, cancel=cancel, cap=cap,
                host_key_alias=host_key_alias, on_spawn=on_spawn,
                read_only=read_only, before_login=before_login, remote_action=remote_action,
            )

        with mock.patch.object(galera_host, 'run', side_effect=tamper_in_spawn_guard):
            res = remote_cluster_actions.run(
                self._run_payload(p1, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(res['status'], 'refused')
        self.assertEqual(res['outcome'], 'galera_node_changed')
        self.assertEqual(self.write_cmds, [])
        self.assertEqual(self.store.audit_records()[0]['outcome'], 'galera_node_changed')

        # Step 1 tampering inside _SpawnGuard after step 0 succeeds -> partial/galera_node_changed, step 1 not_sent.
        self._save_galera_node('n2', config_overrides={'wsrep_new_cluster': False})
        p2 = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        tampered_step1 = {'done': False}

        def tamper_step1_in_spawn_guard(argv, record, secret, timeout_s, cancel=None, cap=1 << 20,
                                        host_key_alias=None, on_spawn=None, read_only=False,
                                        before_login=None, remote_action=False):
            if not read_only and record['host'] == 'db3.example' and not tampered_step1['done']:
                tampered_step1['done'] = True
                self._save_galera_node('n3', config_overrides={'wsrep_new_cluster': True})
            return orig_host_run(
                argv, record, secret, timeout_s, cancel=cancel, cap=cap,
                host_key_alias=host_key_alias, on_spawn=on_spawn,
                read_only=read_only, before_login=before_login, remote_action=remote_action,
            )

        with mock.patch.object(galera_host, 'run', side_effect=tamper_step1_in_spawn_guard):
            res2 = remote_cluster_actions.run(
                self._run_payload(p2, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                self.workspace,
            )
        self.assertEqual(res2['status'], 'partial')
        self.assertEqual(res2['outcome'], 'galera_node_changed')
        self.assertEqual([c[0] for c in self.write_cmds], ['db2.example'])
        self.assertEqual([s['outcome'] for s in res2['steps']], ['ok', 'not_sent', 'not_sent'])

    # ------------------------------------------------------------------
    # RMBR-A F8: T7 degraded peers, IC states, pc.ignore_quorum
    # ------------------------------------------------------------------

    def test_f8_t7_degraded_rolling_peers_ic_states_and_pc_ignore_quorum(self):
        # 1. Rolling restart degraded peers: Donor, Joining, wsrep_desync=ON, gcomm://.
        rolling_cases = (
            ('peer_donor', dict(local_state=2, comment='Donor/Desynced', ready='ON', desync='OFF',
                                addr='gcomm://db1.example,db2.example,db3.example'), 'galera_not_synced'),
            ('peer_joining', dict(local_state=1, comment='Joining', ready='OFF', desync='OFF',
                                  addr='gcomm://db1.example,db2.example,db3.example'), 'galera_not_synced'),
            ('peer_desync_on', dict(local_state=4, comment='Synced', ready='ON', desync='ON',
                                    addr='gcomm://db1.example,db2.example,db3.example'), 'galera_peer_unhealthy'),
            ('peer_empty_gcomm', dict(local_state=4, comment='Synced', ready='ON', desync='OFF',
                                      addr='gcomm://'), 'galera_bootstrap_config'),
        )
        for label, overrides, expected_code in rolling_cases:
            with self.subTest(rolling_case=label):
                self.host_sql['db1.example'] = _galera_sql_state('db1.example', 101, GCOMM_1)
                self.host_sql['db2.example'] = _galera_sql_state('db2.example', 102, GCOMM_2, **overrides)
                self.host_sql['db3.example'] = _galera_sql_state('db3.example', 103, GCOMM_3)
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_cluster_actions.plan(self._plan_payload('galera_rolling_restart', pid='n1'), self.workspace)
                self.assertEqual(ctx.exception.code, expected_code)

        # 2. IC degraded/quorum states: RECOVERING, ERROR, OFFLINE, and gr_no_quorum.
        ic_cases = (
            ('ic_recovering', [
                [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
                [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
                [GR_UUID_3, 'db3.example', 3306, 'RECOVERING', 'SECONDARY'],
            ], 'gr_unhealthy_member'),
            ('ic_error', [
                [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
                [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
                [GR_UUID_3, 'db3.example', 3306, 'ERROR', 'SECONDARY'],
            ], 'gr_unhealthy_member'),
            ('ic_offline_peer', [
                [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
                [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
                [GR_UUID_3, 'db3.example', 3306, 'OFFLINE', 'SECONDARY'],
            ], 'gr_unhealthy_member'),
            ('ic_no_quorum', [
                [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
                [GR_UUID_2, 'db2.example', 3306, 'UNREACHABLE', 'SECONDARY'],
                [GR_UUID_3, 'db3.example', 3306, 'OFFLINE', 'SECONDARY'],
            ], 'gr_no_quorum'),
        )
        for label, mems, expected_code in ic_cases:
            with self.subTest(ic_case=label):
                self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, mems)
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
                self.assertEqual(ctx.exception.code, expected_code)

        # 3. galera_bootstrap pc.ignore_quorum (True and None/unconfirmed) -> galera_quorum_override.
        self._stop_node('n1', seqno=240, safe=0)
        self._stop_node('n2', seqno=250, safe=1)
        self._stop_node('n3', seqno=245, safe=0)
        for val in (True, None):
            with self.subTest(pc_ignore_quorum=val):
                self._save_galera_node('n1', config_overrides={'pc.ignore_quorum': val})
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                    remote_cluster_actions.plan(
                        self._plan_payload('galera_bootstrap', pid='n2', options={'ack': True}),
                        self.workspace,
                    )
                self.assertEqual(ctx.exception.code, 'galera_quorum_override')
        self.assertEqual(self.write_cmds, [])

    # ------------------------------------------------------------------
    # RMBR-A F8: T8 post-spawn cancel, in-process busy lock, rolling peer secret redaction
    # ------------------------------------------------------------------

    def test_f8_t8_post_spawn_cancel_in_process_busy_lock_and_peer_secret_redaction(self):
        # 1. Post-spawn cancel on single-node ic_restart_member -> status='unknown', audit='unknown' (never refused).
        members = [
            [GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        self.host_sql['db1.example'] = _ic_state('db1.example', 101, GR_UUID_1, members)
        p_can = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        spawned_ev = threading.Event()
        cancelled_ev = threading.Event()

        def cancel_after_spawn(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            spawned_ev.set()
            cancelled_ev.wait(_HANDSHAKE_S)
            return {
                'exit_code': None, 'output': '', 'truncated': False,
                'outcome': 'unknown', 'reason': 'Cancelled after SSH started; it may have run.',
            }

        self.write_handler = cancel_after_spawn
        out_box = []
        t = threading.Thread(
            target=lambda: out_box.append(
                remote_cluster_actions.run(self._run_payload(p_can, typed='galera-1'), self.workspace)),
            daemon=True,
        )
        t.start()
        try:
            self.assertTrue(spawned_ev.wait(_HANDSHAKE_S), 'the run never spawned the restart')
            self.assertEqual(
                remote_cluster_actions.cancel(
                    {'connection': self._conn_dict('n1'), 'profile_id': 'n1', 'progress_id': p_can['progress_id']},
                    self.workspace,
                ),
                {'cancelled': True},
            )
        finally:
            cancelled_ev.set()
        t.join(_JOIN_S)
        self.assertFalse(t.is_alive(), 'the run did not finish after the cancel')
        self.assertEqual(len(out_box), 1, 'the run thread raised')
        self.assertEqual(out_box[0]['status'], 'unknown')
        self.assertEqual(out_box[0]['outcome'], 'unknown')
        self.assertEqual(self.store.audit_records()[0]['status'], 'unknown')

        # Clear pending/unknown audit isn't pending (it's completed 'unknown'), so next run can proceed.
        # 2. In-process busy lock blocks concurrent single-node run and concurrent rolling restart.
        p_busy1 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        p_busy2 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        entered_run = threading.Event()
        release_run = threading.Event()
        orig_secret = cluster_recovery._secret

        def hold_lock(rec):
            entered_run.set()
            release_run.wait(_HANDSHAKE_S)
            return orig_secret(rec)

        self.write_handler = None
        self.write_cmds.clear()
        box1 = []
        with mock.patch.object(cluster_recovery, '_secret', side_effect=hold_lock):
            t1 = threading.Thread(
                target=lambda: box1.append(
                    remote_cluster_actions.run(self._run_payload(p_busy1, typed='galera-1'), self.workspace)),
                daemon=True,
            )
            t1.start()
            try:
                self.assertTrue(entered_run.wait(_HANDSHAKE_S), 'the first run never took the lock')
                res_busy = remote_cluster_actions.run(self._run_payload(p_busy2, typed='galera-1'), self.workspace)
                self.assertEqual(res_busy['status'], 'refused')
                self.assertEqual(res_busy['outcome'], 'busy')
            finally:
                release_run.set()
            t1.join(_JOIN_S)
            self.assertFalse(t1.is_alive(), 'the first run did not finish after the release')
        self.assertEqual(len(box1), 1, 'the first run thread raised')
        busy_audits = [a for a in self.store.audit_records() if a['outcome'] == 'busy']
        self.assertGreaterEqual(len(busy_audits), 1)
        self.assertEqual(len(self.write_cmds), 1)

        # 2b. Rolling-restart in-process busy lock blocks concurrent run on another member in the same topology.
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            h = self.nodes[pid]['host']
            self.host_show[h] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
            self.host_sql[h] = _galera_sql_state(h, os_pid, gcomm, cluster_size=3, cluster_weight=3)
            self.host_sftp[h]['/run/mysqld/mysqld.pid'] = ('%d\n' % os_pid).encode('utf-8')
        p_rb1 = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        p_rb2 = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n2', connection=self._conn_dict('n2'),
                               options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        rb_entered = threading.Event()
        rb_release = threading.Event()

        def hold_rolling(rec):
            rb_entered.set()
            rb_release.wait(_HANDSHAKE_S)
            return orig_secret(rec)

        self.write_handler = None
        rb_box = []
        with mock.patch.object(cluster_recovery, '_secret', side_effect=hold_rolling):
            t_rb = threading.Thread(
                target=lambda: rb_box.append(remote_cluster_actions.run(
                    self._run_payload(p_rb1, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
                    self.workspace,
                )),
                daemon=True,
            )
            t_rb.start()
            try:
                self.assertTrue(rb_entered.wait(_HANDSHAKE_S), 'the rolling restart never took the lock')
                res_rb_busy = remote_cluster_actions.run(
                    self._run_payload(p_rb2, typed=self.GROUP_NAME, connection=self._conn_dict('n2'),
                                      options={'order': ['n2', 'n3', 'n1']}),
                    self.workspace,
                )
                self.assertEqual(res_rb_busy['status'], 'refused')
                self.assertEqual(res_rb_busy['outcome'], 'busy')
            finally:
                rb_release.set()
            t_rb.join(_JOIN_S)
            self.assertFalse(t_rb.is_alive(), 'the rolling restart did not finish after the release')
        self.assertEqual(len(rb_box), 1, 'the rolling restart thread raised')

        # 3. Rolling-restart peer secret redaction (n2 & n3 SSH + DB secrets, including split across PREVIEW_CAP).
        for pid, os_pid, gcomm in (('n1', 101, GCOMM_1), ('n2', 102, GCOMM_2), ('n3', 103, GCOMM_3)):
            h = self.nodes[pid]['host']
            self.host_show[h] = _show_block(unit='mariadb.service', pid=os_pid, started='@1700000000')
            self.host_sql[h] = _galera_sql_state(h, os_pid, gcomm, cluster_size=3, cluster_weight=3)
            self.host_sftp[h]['/run/mysqld/mysqld.pid'] = ('%d\n' % os_pid).encode('utf-8')

        n2_ssh = self.nodes['n2']['ssh_pw']
        n2_db = self.nodes['n2']['db_pw']
        n3_ssh = self.nodes['n3']['ssh_pw']
        n3_db = self.nodes['n3']['db_pw']

        def leak_peer_secrets(host, argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            if on_spawn:
                on_spawn()
            padding = 'p' * (remote_actions.PREVIEW_CAP - 4)
            return {
                'exit_code': 1,
                'output': padding + n2_ssh + ' ' + n2_db + ' ' + n3_ssh + ' ' + n3_db[:8],
                'truncated': True,
                'outcome': 'error',
                'reason': 'Peer failure carrying %s %s %s %s' % (n2_ssh, n2_db, n3_ssh, n3_db),
            }

        self.write_handler = leak_peer_secrets
        p_sec = remote_cluster_actions.plan(
            self._plan_payload('galera_rolling_restart', pid='n1', options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        r_sec = remote_cluster_actions.run(
            self._run_payload(p_sec, typed=self.GROUP_NAME, options={'order': ['n2', 'n3', 'n1']}),
            self.workspace,
        )
        self.assertEqual(r_sec['status'], 'partial')
        resp_blob = json.dumps(r_sec)
        for sec in (n2_ssh, n2_db, n3_ssh, n3_db):
            self.assertNotIn(sec, resp_blob)
        self.assertNotIn(n3_db[:8], r_sec['steps'][0]['output'])
        audit_blob = json.dumps(self.store.audit_records()[0])
        for sec in (n2_ssh, n2_db, n3_ssh, n3_db):
            self.assertNotIn(sec, audit_blob)


if __name__ == '__main__':
    unittest.main()
