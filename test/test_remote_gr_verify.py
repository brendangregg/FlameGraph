"""Regression tests for RMF-D1 (R1, R4, R6): GR persisted bootstrap, verification classification, and Phase 2 Galera verify.

Engine ground truth:
- ../mysql-server/plugin/group_replication/src/plugin.cc:2628-2631,4471-4479
  (group_replication_bootstrap_group is PLUGIN_VAR_PERSIST_AS_READ_ONLY; boots new group when ON)
- ../mysql-server/sql/persisted_variable.cc:318-321,353-363,523-533
  (persisted static variables stored in mysqld-auto.cnf as 'ON'/'OFF')
- ../mysql-server/storage/perfschema/table_persisted_variables.cc:58-85,
  pfs_variable.cc:505-597, pfs_engine_table.cc:1071-1082, ha_perfschema.cc:112
  (performance_schema.persisted_variables exposes both dynamic and static persisted entries)
- ../mysql-server/storage/perfschema/table_variables_info.cc:49-68 and
  ../mysql-server/sql/set_var.cc:1851-1856
  (variables_info records only current runtime source overwritten to DYNAMIC by SET GLOBAL;
  option files like my.cnf cannot be read over SQL)
- ../mysql-server/plugin/group_replication/src/ps_information.cc:46-78
  (plugin installed but never started emits one local OFFLINE row)
- ../mariadb-server/sql/wsrep_mysqld.cc:287 and ../mariadb-server/sql/mysqld.cc:8074
  (standalone MariaDB compiled WITH_WSREP exposes wsrep_cluster_status='Disconnected' while wsrep_on='OFF')
- ../mariadb-server/wsrep-lib/wsrep-API/v26/wsrep_api.h:306-314 and
  ../galera/galera/src/replicator_smm_stats.cpp:9-65
  (1 = WSREP_MEMBER_JOINER, 2 = WSREP_MEMBER_DONOR, 3 = WSREP_MEMBER_JOINED, 4 = WSREP_MEMBER_SYNCED)
"""
import contextlib
import os
import sys
import unittest
from unittest import mock

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
if _TEST_DIR not in sys.path:
    sys.path.insert(0, _TEST_DIR)

from myflames import remote_actions, remote_cluster_actions, remote_service
from myflames.connector import ConnectorError

import test_remote_proof_binding as pb_base
import test_remote_cluster_actions as cl_base


U1 = 'aaaaaaaa-0000-0000-0000-000000000001'
U2 = 'aaaaaaaa-0000-0000-0000-000000000002'
U3 = 'aaaaaaaa-0000-0000-0000-000000000003'
U4 = 'aaaaaaaa-0000-0000-0000-000000000004'
U5 = 'aaaaaaaa-0000-0000-0000-000000000005'
GR_GROUP = 'bbbbbbbb-0000-0000-0000-00000000000f'
GALERA_STATE_UUID = '11111111-1111-1111-1111-111111111111'
GALERA_GCOMM_UUID = '22222222-2222-2222-2222-222222222222'

_orig_pb_query_rows = pb_base._FakeSqlConn.query_rows


def _extended_pb_query_rows(self, sql):
    owner = self.owner
    ping_err = getattr(owner, 'sql_ping_error', None)
    if sql == remote_actions.SQL_PING and ping_err is not None:
        raise ping_err
    gr = getattr(owner, 'gr', None)
    if gr is not None:
        if sql == remote_actions.SQL_GR_VARS:
            val = gr.get('vars')
            if isinstance(val, Exception):
                raise val
            return [list(val)]
        if sql == remote_actions.SQL_GR_VARS_FALLBACK:
            return [list(r) for r in gr.get('vars_fallback', [])]
        if sql == remote_actions.SQL_GR_MEMBERS:
            val = gr.get('members')
            if isinstance(val, Exception):
                raise val
            return [list(r) for r in val]
    return _orig_pb_query_rows(self, sql)


class Phase2GrAndGaleraVerifyTests(unittest.TestCase):
    """Phase 2 tests for R1 (persisted bootstrap_group & split verify), R4 (standalone GR plugin), R6 (Galera verify)."""

    _clear_runs = pb_base.RemoteProofBindingTests._clear_runs
    _conn_dict = pb_base.RemoteProofBindingTests._conn_dict
    _plan = pb_base.RemoteProofBindingTests._plan
    _run = pb_base.RemoteProofBindingTests._run
    _fake_ssh_options = pb_base.RemoteProofBindingTests._fake_ssh_options
    _fake_local_ssh_tool = pb_base.RemoteProofBindingTests._fake_local_ssh_tool
    _fake_host_run = pb_base.RemoteProofBindingTests._fake_host_run

    def setUp(self):
        pb_base.RemoteProofBindingTests.setUp(self)
        self.gr = None
        self.sql_ping_error = None
        patch_qr = mock.patch.object(pb_base._FakeSqlConn, 'query_rows', _extended_pb_query_rows)
        patch_qr.start()
        self.addCleanup(patch_qr.stop)
        patch_timeout = mock.patch.object(remote_actions, 'VERIFY_TIMEOUT_S', 0.5)
        patch_gtimeout = mock.patch.object(remote_actions, 'VERIFY_GALERA_TIMEOUT_S', 0.5)
        patch_poll = mock.patch.object(remote_actions, 'VERIFY_POLL_S', 0.02)
        patch_timeout.start()
        patch_gtimeout.start()
        patch_poll.start()
        self.addCleanup(patch_timeout.stop)
        self.addCleanup(patch_gtimeout.stop)
        self.addCleanup(patch_poll.stop)

    @contextlib.contextmanager
    def _virtual_verify_clock(self, step_s=0.25):
        """Patch remote_actions.time with a fixed-step monotonic clock (2 polls per 0.5 s window)."""
        real_time = remote_actions.time

        class _ClockShim:
            def __init__(self):
                self._now = 0.0

            def monotonic(self):
                self._now += step_s
                return self._now

            def __getattr__(self, name):
                return getattr(real_time, name)

        # Pre-spawn checks at lines 3130/3175 advance at most 3 * step_s (< PRE_SPAWN_TIMEOUT), unchanged.
        with mock.patch.object(remote_actions, 'time', _ClockShim()):
            yield

    def _restart_handler(self, members_after=None, vars_after=None, pid=208, started='@1700000200',
                         now='1700000210', uptime='10', version='8.4.7', active='active', sub='running'):
        def handler(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = pb_base._show_block(active=active, sub=sub, pid=pid, started=started)
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', now, version]]
            self.sql_uptime = [['Uptime', uptime]]
            self.sql_main_pid = [[str(pid)]]
            self.sftp_files['/run/mysqld/mysqld.pid'] = ('%d\n' % pid).encode('utf-8')
            if members_after is not None and self.gr is not None:
                self.gr['members'] = [list(r) for r in members_after]
            if vars_after is not None and self.gr is not None:
                self.gr['vars'] = list(vars_after) if not isinstance(vars_after, Exception) else vars_after
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}
        return handler

    # ------------------------------------------------------------------
    # R1: persisted group_replication_bootstrap_group & my.cnf note
    # ------------------------------------------------------------------

    def test_r1_sql_gr_vars_reads_persisted_bootstrap_group(self):
        self.assertIn('performance_schema.persisted_variables', remote_actions.SQL_GR_VARS)
        self.assertIn('group_replication_bootstrap_group', remote_actions.SQL_GR_VARS)

    def test_r1_persisted_bootstrap_on_refused_in_phase2_plan_and_run_toctou(self):
        members_3 = [
            [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
            [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
            [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
        ]
        # Runtime @@global is OFF, persisted_variables has ON (SET PERSIST ON then SET GLOBAL OFF).
        for persisted_val in ('ON', '1', 'true', 'MAYBE'):
            with self.subTest(persisted_val=persisted_val):
                self.gr = {
                    'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, persisted_val],
                    'members': members_3,
                }
                for action in ('service_restart', 'service_stop'):
                    with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx:
                        self._plan(action)
                    self.assertEqual(ctx.exception.code, 'gr_bootstrap_on')
                    self.assertIn('persisted_variables', str(ctx.exception))
                    self.assertIn('RESET PERSIST', ctx.exception.fix or '')
                    self.assertNotIn('\u2014', str(ctx.exception))

        # Persisted ON even on an unconfigured OFFLINE GR plugin refuses gr_bootstrap_on.
        self.gr = {
            'vars': [U1, 'OFF', 'OFF', 'ON', 'OFF', '', 'ON'],
            'members': [[U1, 'db1', 3306, 'OFFLINE', '']],
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_off:
            self._plan('service_restart')
        self.assertEqual(ctx_off.exception.code, 'gr_bootstrap_on')

        # Persisted ON when performance_schema.replication_group_members is unreadable still refuses gr_bootstrap_on.
        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'ON'],
            'members': ConnectorError('ERROR 1142 (42000): SELECT command denied'),
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_unr:
            self._plan('service_restart')
        self.assertEqual(ctx_unr.exception.code, 'gr_bootstrap_on')

        # TOCTOU: plan succeeds while persisted is NULL, then SET PERSIST ON runs before run() -> refused, zero writes.
        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'NULL'],
            'members': members_3,
        }
        planned = self._plan('service_restart')
        self.gr['vars'] = [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'ON']
        self.write_cmds.clear()
        res = self._run(planned)
        self.assertEqual(res['status'], 'refused')
        self.assertEqual(res['outcome'], 'gr_bootstrap_on')
        self.assertEqual(self.write_cmds, [])

    def test_r1_persisted_variables_denied_refuses_fail_closed_and_57_fallback_warns_my_cnf(self):
        members_3 = [
            [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
            [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
            [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
        ]
        fallback_off = [
            ['server_uuid', U1],
            ['group_replication_group_name', GR_GROUP],
            ['group_replication_start_on_boot', 'ON'],
            ['group_replication_bootstrap_group', 'OFF'],
            ['group_replication_single_primary_mode', 'ON'],
            ['super_read_only', 'ON'],
        ]
        # 1. MySQL 8.4 where SELECT on persisted_variables is denied -> fail closed (gr_unreadable).
        self.gr = {
            'vars': ConnectorError(
                "ERROR 1142 (42000): SELECT command denied to user 'ops'@'%' for table 'persisted_variables'"
            ),
            'vars_fallback': fallback_off,
            'members': members_3,
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_denied:
            self._plan('service_restart')
        self.assertEqual(ctx_denied.exception.code, 'gr_unreadable')
        self.assertIn('persisted_variables', str(ctx_denied.exception))

        # 2. MySQL 5.7 (ERROR 1146: persisted_variables does not exist) -> allowed when runtime OFF, warns about my.cnf.
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '5.7.44']]
        self.gr = {
            'vars': ConnectorError(
                "ERROR 1146 (42S02): Table 'performance_schema.persisted_variables' doesn't exist"
            ),
            'vars_fallback': fallback_off,
            'members': members_3,
        }
        plan_57 = self._plan('service_restart')
        impact_57 = plan_57['cluster_impact']
        self.assertEqual(impact_57['bootstrap_group_check'], 'runtime_only')
        self.assertIn('my.cnf', impact_57['bootstrap_group_my_cnf_note'])
        self.assertTrue(any('my.cnf' in w and 'cannot be read over SQL' in w for w in plan_57['warnings']))
        for w in plan_57['warnings']:
            self.assertNotIn('\u2014', w)

        # 2b. MySQL 5.7 answers 1142, not 1146, for the missing table to an account
        # without SELECT on performance_schema (mysql-5.7.44
        # storage/perfschema/pfs_engine_table.cc:1058-1077): also 'unsupported'.
        # The same 1142 on 8.0 or later cannot be a missing table and refuses.
        for version, expect in (('5.7.44', 'runtime_only'), ('8.4.7', 'gr_unreadable')):
            with self.subTest(version=version):
                self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', version]]
                self.gr = {
                    'vars': ConnectorError(
                        "ERROR 1142 (42000): SELECT command denied to user 'ops'@'%' for table 'persisted_variables'"
                    ),
                    'vars_fallback': fallback_off,
                    'members': members_3,
                }
                if expect == 'runtime_only':
                    plan_1142 = self._plan('service_restart')
                    self.assertEqual(plan_1142['cluster_impact']['bootstrap_group_check'], 'runtime_only')
                else:
                    with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_1142:
                        self._plan('service_restart')
                    self.assertEqual(ctx_1142.exception.code, expect)
                    self.assertNotIn('Grant SELECT', ctx_1142.exception.fix or '')

        # 3. MySQL 8.4 with persisted OFF or absent -> allowed; the review explains the my.cnf limit when
        # nothing is persisted, and that a persisted OFF overrides option files.
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        for persisted_val, expected_val in (('NULL', None), ('OFF', False)):
            with self.subTest(persisted_val=persisted_val):
                self.gr = {
                    'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, persisted_val],
                    'members': members_3,
                }
                plan_84 = self._plan('service_restart')
                impact_84 = plan_84['cluster_impact']
                self.assertEqual(impact_84['bootstrap_group_check'], 'runtime_and_persisted')
                self.assertIs(impact_84['bootstrap_group_persisted'], expected_val)
                if expected_val is None:
                    # Nothing persisted: an option-file value cannot be read over SQL.
                    self.assertIn('my.cnf', impact_84['bootstrap_group_my_cnf_note'])
                    self.assertTrue(any('my.cnf' in w and 'cannot be read over SQL' in w for w in plan_84['warnings']))
                else:
                    # Persisted OFF overrides option files at startup
                    # (mysql-server sql/persisted_variable.cc:2111, 2124-2160).
                    self.assertIn('overrides option files at startup', impact_84['bootstrap_group_my_cnf_note'])
                    self.assertTrue(any('overrides option files' in w for w in plan_84['warnings']))
                for w in plan_84['warnings']:
                    self.assertNotIn('\u2014', w)

    def test_r1_phase2_verify_rejects_split_group_and_minority_repro_shape(self):
        # Exact repro_gr.py shape (6-column and 7-column): 3-node group restarts into 1-member split -> must NOT verify.
        members_3 = [
            [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
            [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
            [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
        ]
        for gr_vars_row in (
            [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP],
            [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'NULL'],
        ):
            with self.subTest(cols=len(gr_vars_row)):
                self.show_text = pb_base._show_block(pid=104, started='@1700000000')
                self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                self.sql_uptime = [['Uptime', '100']]
                self.sql_main_pid = [['104']]
                self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
                self.gr = {
                    'vars': list(gr_vars_row),
                    'members': members_3,
                }
                if len(gr_vars_row) < 7:
                    # OPUS N9: a real server answers 7 columns; without the persisted
                    # column the bootstrap check did not run, so the plan refuses.
                    with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_short:
                        self._plan('service_restart')
                    self.assertEqual(ctx_short.exception.code, 'gr_unreadable')
                    continue
                planned = self._plan('service_restart')
                self.assertEqual(planned['cluster_impact']['kind'], 'group_replication')
                self.assertEqual(planned['cluster_impact']['total_members'], 3)
                self.write_handler = self._restart_handler(members_after=[[U1, 'db1', 3306, 'ONLINE', 'PRIMARY']])
                res_split = self._run(planned)
                self.assertEqual(res_split['steps'][0]['verification']['state'], 'timeout')
                self.assertNotEqual(res_split['steps'][0]['verification']['state'], 'verified')
                self.assertIsNone(res_split['after_report'])

        # 5-node group restarting into a 2-member minority partition -> must NOT verify.
        self.show_text = pb_base._show_block(pid=104, started='@1700000000')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        self.sql_uptime = [['Uptime', '100']]
        self.sql_main_pid = [['104']]
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'NULL'],
            'members': [
                [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
                [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
                [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
                [U4, 'db4', 3306, 'ONLINE', 'SECONDARY'],
                [U5, 'db5', 3306, 'ONLINE', 'SECONDARY'],
            ],
        }
        planned_5 = self._plan('service_restart')
        self.write_handler = self._restart_handler(
            members_after=[
                [U1, 'db1', 3306, 'ONLINE', 'PRIMARY'],
                [U2, 'db2', 3306, 'ONLINE', 'SECONDARY'],
            ],
            pid=209, started='@1700000220', now='1700000230',
        )
        res_min = self._run(planned_5)
        self.assertEqual(res_min['steps'][0]['verification']['state'], 'timeout')

        # 3-node group restarting and rejoining a 2-of-3 majority -> DOES verify (and reports primary switch).
        self.show_text = pb_base._show_block(pid=104, started='@1700000000')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        self.sql_uptime = [['Uptime', '100']]
        self.sql_main_pid = [['104']]
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'OFF', GR_GROUP, 'OFF'],
            'members': [
                [U1, 'db1', 3306, 'ONLINE', 'PRIMARY'],
                [U2, 'db2', 3306, 'ONLINE', 'SECONDARY'],
                [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
            ],
        }
        planned_ok = self._plan('service_restart')
        self.write_handler = self._restart_handler(
            members_after=[
                [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
                [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
                [U3, 'db3', 3306, 'UNREACHABLE', 'SECONDARY'],
            ],
            pid=210, started='@1700000240', now='1700000250',
        )
        res_ok = self._run(planned_ok)
        self.assertEqual(res_ok['steps'][0]['verification']['state'], 'verified')
        self.assertEqual(res_ok['steps'][0]['verification']['member_role'], 'SECONDARY')
        self.assertTrue(res_ok['steps'][0]['verification']['primary_switched'])

    # ------------------------------------------------------------------
    # R4: verify uses preflight classification (GR plugin installed, never started)
    # ------------------------------------------------------------------

    def test_r4_standalone_with_gr_plugin_verifies_on_restart_and_start_repro_shape(self):
        # 1. service_restart repro_gr.py shape (6-col and 7-col): plugin installed, empty group_name, 1 local OFFLINE row.
        for idx, gr_vars_row in enumerate((
            [U1, 'OFF', 'OFF', 'ON', 'OFF', None],
            [U1, 'OFF', 'OFF', 'ON', 'OFF', '', 'NULL'],
        )):
            with self.subTest(cols=len(gr_vars_row)):
                self.show_text = pb_base._show_block(pid=104, started='@1700000000')
                self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                self.sql_uptime = [['Uptime', '100']]
                self.sql_main_pid = [['104']]
                self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
                self.gr = {
                    'vars': list(gr_vars_row),
                    'members': [[U1, 'db1', 3306, 'OFFLINE', '']],
                }
                if len(gr_vars_row) < 7:
                    # OPUS N9: without the persisted column, SET PERSIST_ONLY of a group
                    # name and bootstrap ON for the next boot cannot be ruled out.
                    with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_short:
                        self._plan('service_restart')
                    self.assertEqual(ctx_short.exception.code, 'gr_unreadable')
                    continue
                planned = self._plan('service_restart')
                self.assertIsNone(planned['cluster_impact'])
                self.write_handler = self._restart_handler(
                    members_after=[[U1, 'db1', 3306, 'OFFLINE', '']],
                    pid=208 + idx, started='@170000020%d' % idx, now='170000021%d' % idx,
                )
                res_restart = self._run(planned)
                self.assertEqual(res_restart['status'], 'done')
                self.assertEqual(res_restart['steps'][0]['verification']['state'], 'verified')

        # 2. service_start on stopped standalone MySQL 8.4 with GR plugin installed (uses last_proved saved above).
        self.sql_down = True
        self.show_text = pb_base._show_block(active='inactive', sub='dead', pid=0, started='')
        planned_start = self._plan('service_start')
        self.assertIsNone(planned_start['cluster_impact'])

        def start_standalone_with_gr(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.sql_down = False
            self.show_text = pb_base._show_block(pid=309, started='@1700000300')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000310', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['309']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'309\n'
            self.gr = {
                'vars': [U1, 'OFF', 'OFF', 'ON', 'OFF', '', 'NULL'],
                'members': [[U1, 'db1', 3306, 'OFFLINE', '']],
            }
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = start_standalone_with_gr
        res_start = self._run(planned_start)
        self.assertEqual(res_start['status'], 'done')
        self.assertEqual(res_start['steps'][0]['verification']['state'], 'verified')

    # ------------------------------------------------------------------
    # R6: Phase 2 Galera verify reuses _is_galera_joining_state, recomputes each poll, Phase 3 failed exits
    # ------------------------------------------------------------------

    def _set_galera_healthy(self, pid=104, local_state='4', comment='Synced', ready='ON',
                            cluster_status='Primary', now='1700000100', uptime='100'):
        self.gr = None
        self.sql_ping_error = None
        self.sql_down = False
        self.show_text = pb_base._show_block(pid=pid, started='@1700000000')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', now, '11.4.4-MariaDB']]
        self.sql_uptime = [['Uptime', uptime]]
        self.sql_main_pid = [[str(pid)]]
        self.sftp_files['/run/mysqld/mysqld.pid'] = ('%d\n' % pid).encode('utf-8')
        self.sql_galera_vars = [
            ['wsrep_on', 'ON'],
            ['wsrep_cluster_address', 'gcomm://db1,db2,db3'],
            ['wsrep_provider_options', 'pc.weight = 1;'],
            ['wsrep_desync', 'OFF'],
        ]
        self.sql_galera_status = [
            ['wsrep_cluster_status', cluster_status],
            ['wsrep_cluster_size', '3'],
            ['wsrep_cluster_weight', '3'],
            ['wsrep_local_state', str(local_state)],
            ['wsrep_local_state_comment', comment],
            ['wsrep_ready', ready],
            ['wsrep_cluster_state_uuid', GALERA_STATE_UUID],
            ['wsrep_gcomm_uuid', GALERA_GCOMM_UUID],
        ]

    def test_r6_phase2_galera_donor_is_not_joining_and_joiner_is_joining(self):
        # 1. State 2 (WSREP_MEMBER_DONOR / Donor/Desynced) is NOT joining -> must time out, not 'joining'.
        self._set_galera_healthy()
        planned_donor = self._plan('service_restart')

        def restart_into_donor(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(pid=208, local_state='2', comment='Donor/Desynced', ready='ON',
                                     now='1700000210', uptime='10')
            self.show_text = pb_base._show_block(pid=208, started='@1700000200')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_into_donor
        res_donor = self._run(planned_donor)
        self.assertEqual(res_donor['steps'][0]['verification']['state'], 'timeout')
        self.assertNotEqual(res_donor['steps'][0]['verification']['state'], 'joining')

        # 2. State 1 (WSREP_MEMBER_JOINER / Joining: receiving State Transfer) while activating and SELECT 1 fails 1047 -> 'joining'.
        self._set_galera_healthy()
        planned_joiner = self._plan('service_restart')

        def restart_into_joiner(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(pid=209, local_state='1', comment='Joining: receiving State Transfer',
                                     ready='OFF', now='1700000225', uptime='5')
            self.show_text = pb_base._show_block(active='activating', sub='start', pid=209, started='@1700000220')
            self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_into_joiner
        res_joiner = self._run(planned_joiner)
        self.assertEqual(res_joiner['steps'][0]['verification']['state'], 'joining')

    def test_r6_phase2_galera_recomputes_joining_and_exits_failed_on_sst_or_unit_failure(self):
        # 1. Poll 1 Joining, Poll 2 service becomes inactive/dead -> joining cleared -> timeout (not joining).
        self._set_galera_healthy()
        planned_inact = self._plan('service_restart')
        polls = [0]

        def restart_joining_then_inactive(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(pid=211, local_state='1', comment='Joining: receiving State Transfer',
                                     ready='OFF', now='1700000225', uptime='5')
            self.show_text = pb_base._show_block(active='activating', sub='start', pid=211, started='@1700000220')
            self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        orig_read_sql = remote_actions._read_sql_state

        def sql_then_inactive(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds:
                polls[0] += 1
                if polls[0] == 1:
                    self.show_text = pb_base._show_block(active='inactive', sub='dead', pid=0, started='')
                    self.sql_down = True
                    self.sql_ping_error = None
            return res

        self.write_cmds.clear()
        self.write_handler = restart_joining_then_inactive
        # Virtual clock (0.25 s/call, 0.5 s timeout): Poll 1 sees Joining, Poll 2 clears it and hits deadline -> timeout.
        with self._virtual_verify_clock(), \
                mock.patch.object(remote_actions, '_read_sql_state', side_effect=sql_then_inactive):
            res_inact = self._run(planned_inact)
        self.assertEqual(res_inact['steps'][0]['verification']['state'], 'timeout')

        # 2. Poll 1 Joining, Poll 2 systemd enters failed -> exits immediately with state='failed'.
        self._set_galera_healthy()
        planned_fail = self._plan('service_restart')
        polls[0] = 0

        def sql_then_unit_failed(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds:
                polls[0] += 1
                if polls[0] == 1:
                    self.show_text = pb_base._show_block(active='failed', sub='failed', pid=0, started='')
                    self.sql_down = True
                    self.sql_ping_error = None
            return res

        self.write_cmds.clear()
        self.write_handler = restart_joining_then_inactive
        # Virtual clock (0.25 s/call, 0.5 s timeout): Poll 1 passes remaining > 0; Poll 2 sees failed unit.
        with self._virtual_verify_clock(), \
                mock.patch.object(remote_actions, '_read_sql_state', side_effect=sql_then_unit_failed):
            res_unit_fail = self._run(planned_fail)
        self.assertEqual(res_unit_fail['steps'][0]['verification']['state'], 'failed')
        self.assertIn('failed state', res_unit_fail['steps'][0]['verification']['detail'])

        # 3. Poll 1 Joining, Poll 2 SQL reports state 0 'Joining: State Transfer failed' -> immediate state='failed'.
        self._set_galera_healthy()
        planned_sst = self._plan('service_restart')
        polls[0] = 0

        def sql_then_sst_failed(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds:
                polls[0] += 1
                if polls[0] == 1:
                    self._set_galera_healthy(
                        pid=211, local_state='0', comment='Joining: State Transfer failed',
                        ready='OFF', now='1700000228', uptime='8',
                    )
                    self.show_text = pb_base._show_block(active='activating', sub='start', pid=211, started='@1700000220')
                    self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return res

        self.write_cmds.clear()
        self.write_handler = restart_joining_then_inactive
        # Virtual clock (0.25 s/call, 0.5 s timeout): Poll 1 passes remaining > 0; Poll 2 sees SST failed.
        with self._virtual_verify_clock(), \
                mock.patch.object(remote_actions, '_read_sql_state', side_effect=sql_then_sst_failed):
            res_sst_fail = self._run(planned_sst)
        self.assertEqual(res_sst_fail['steps'][0]['verification']['state'], 'failed')
        self.assertIn('Joining: State Transfer failed', res_sst_fail['steps'][0]['verification']['detail'])

        # 4. Unrecognized failed comment must be replaced by generic allowlisted message (no raw text leak).
        self._set_galera_healthy()
        planned_hostile = self._plan('service_restart')

        def restart_hostile_fail(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(
                pid=212, local_state='0', comment='SST failed: secret-db-pass-42 \x1b[31m',
                ready='OFF', now='1700000230', uptime='5',
            )
            self.show_text = pb_base._show_block(active='activating', sub='start', pid=212, started='@1700000225')
            self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_cmds.clear()
        self.write_handler = restart_hostile_fail
        res_hostile = self._run(planned_hostile)
        self.assertEqual(res_hostile['steps'][0]['verification']['state'], 'failed')
        detail = res_hostile['steps'][0]['verification']['detail']
        self.assertIn('unrecognized server state comment', detail)
        self.assertNotIn('secret-db-pass-42', detail)
        self.assertNotIn('\x1b', detail)

    def test_r1_unreadable_persisted_1227_offline_plugin_and_truthful_note(self):
        members_3 = [
            [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
            [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
            [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
        ]
        fallback_active = [
            ['server_uuid', U1],
            ['group_replication_group_name', GR_GROUP],
            ['group_replication_start_on_boot', 'ON'],
            ['group_replication_bootstrap_group', 'OFF'],
            ['group_replication_single_primary_mode', 'ON'],
            ['super_read_only', 'ON'],
        ]
        # 1. Generic Access denied (ERROR 1227) on SQL_GR_VARS fails closed with gr_unreadable.
        self.gr = {
            'vars': ConnectorError('ERROR 1227 (42000): Access denied; you need a privilege for this operation'),
            'vars_fallback': fallback_active,
            'members': members_3,
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_1227:
            self._plan('service_restart')
        self.assertEqual(ctx_1227.exception.code, 'gr_unreadable')

        # 1b. Any other failed read of the persisted check (here an unclassified
        # server error) also fails closed on an active member; only a missing
        # table (MySQL 5.7) counts as 'unsupported'.
        for error in ('ERROR 1105 (HY000): Unknown error',
                      'ERROR 2013 (HY000): Lost connection to MySQL server during query'):
            with self.subTest(error=error):
                self.gr = {
                    'vars': ConnectorError(error),
                    'vars_fallback': fallback_active,
                    'members': members_3,
                }
                with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_other:
                    self._plan('service_restart')
                self.assertEqual(ctx_other.exception.code, 'gr_unreadable')

        # 2. GR plugin installed with empty group_name (1 OFFLINE row) still fails closed if persisted_variables is denied.
        self.gr = {
            'vars': ConnectorError(
                "ERROR 1142 (42000): SELECT command denied to user 'ops'@'%' for table 'persisted_variables'"
            ),
            'vars_fallback': [
                ['server_uuid', U1],
                ['group_replication_group_name', ''],
                ['group_replication_start_on_boot', 'OFF'],
                ['group_replication_bootstrap_group', 'OFF'],
                ['group_replication_single_primary_mode', 'ON'],
                ['super_read_only', 'OFF'],
            ],
            'members': [[U1, 'db1', 3306, 'OFFLINE', '']],
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_off_unr:
            self._plan('service_restart')
        self.assertEqual(ctx_off_unr.exception.code, 'gr_unreadable')

        # 3. Review note distinguishes absent persisted row ('not set') from explicit persisted 'OFF'.
        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'Null'],
            'members': members_3,
        }
        plan_null = self._plan('service_restart')
        self.assertIsNone(plan_null['cluster_impact']['bootstrap_group_persisted'])
        self.assertIn('not set in performance_schema.persisted_variables',
                      plan_null['cluster_impact']['bootstrap_group_my_cnf_note'])

        self.gr = {
            'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'OFF'],
            'members': members_3,
        }
        plan_off = self._plan('service_restart')
        self.assertIs(plan_off['cluster_impact']['bootstrap_group_persisted'], False)
        self.assertIn('persisted OFF in performance_schema.persisted_variables',
                      plan_off['cluster_impact']['bootstrap_group_my_cnf_note'])

    def test_r4_standalone_mariadb_wsrep_off_and_active_gr_degraded_to_offline(self):
        # 1. Stopped standalone MariaDB (compiled WITH_WSREP: wsrep_on=OFF, wsrep_cluster_status=Disconnected)
        # verifies as standalone on service_start.
        planned_seed = self._plan('service_restart')
        self.write_handler = self._restart_handler(pid=205, started='@1700000180', now='1700000190',
                                                   version='11.4.4-MariaDB')
        seed_res = self._run(planned_seed)
        self.assertEqual(seed_res['steps'][0]['verification']['state'], 'verified')

        self.sql_down = True
        self.show_text = pb_base._show_block(active='inactive', sub='dead', pid=0, started='')
        planned_start = self._plan('service_start')
        self.assertIsNone(planned_start['cluster_impact'])

        def start_standalone_mariadb(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.sql_down = False
            self.gr = None
            self.show_text = pb_base._show_block(pid=315, started='@1700000300')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000310', '11.4.4-MariaDB']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['315']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'315\n'
            self.sql_galera_vars = [['wsrep_on', 'OFF']]
            self.sql_galera_status = [
                ['wsrep_cluster_status', 'Disconnected'],
                ['wsrep_local_state', '0'],
                ['wsrep_local_state_comment', 'Initialized'],
                ['wsrep_ready', 'OFF'],
            ]
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = start_standalone_mariadb
        res_start = self._run(planned_start)
        self.assertEqual(res_start['status'], 'done')
        self.assertEqual(res_start['steps'][0]['verification']['state'], 'verified')

        # 2. Active GR member (preflight classified as group_replication) that boots OFFLINE or with empty
        # gr_members must NOT fall back to standalone verification.
        self.sql_galera_vars = []
        self.sql_galera_status = []
        members_3 = [
            [U1, 'db1', 3306, 'ONLINE', 'SECONDARY'],
            [U2, 'db2', 3306, 'ONLINE', 'PRIMARY'],
            [U3, 'db3', 3306, 'ONLINE', 'SECONDARY'],
        ]
        for idx, after_members in enumerate(([[U1, 'db1', 3306, 'OFFLINE', '']], [])):
            with self.subTest(after_members=after_members):
                self.show_text = pb_base._show_block(pid=104, started='@1700000000')
                self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                self.sql_uptime = [['Uptime', '100']]
                self.sql_main_pid = [['104']]
                self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
                self.gr = {
                    'vars': [U1, 'ON', 'OFF', 'ON', 'ON', GR_GROUP, 'NULL'],
                    'members': members_3,
                }
                planned_gr = self._plan('service_restart')
                self.write_handler = self._restart_handler(
                    members_after=after_members,
                    pid=410 + idx, started='@170000040%d' % idx, now='170000041%d' % idx,
                )
                res_gr = self._run(planned_gr)
                self.assertEqual(res_gr['steps'][0]['verification']['state'], 'timeout')

    def test_r6_phase2_galera_joined_state_request_failed_and_transitions(self):
        # 1. State 3 (WSREP_MEMBER_JOINED / Joined) at verify deadline -> state='joining'.
        self._set_galera_healthy()
        planned_joined = self._plan('service_restart')

        def restart_into_joined(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(pid=220, local_state='3', comment='Joined', ready='OFF',
                                     now='1700000225', uptime='5')
            self.show_text = pb_base._show_block(active='activating', sub='start', pid=220, started='@1700000220')
            self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_into_joined
        # Virtual clock (0.25 s/call, 0.5 s timeout): 2 polls in Joined before deadline -> joining.
        with self._virtual_verify_clock():
            res_joined = self._run(planned_joined)
        self.assertEqual(res_joined['steps'][0]['verification']['state'], 'joining')

        # 2. 'Joining: State Transfer request failed' (replicator_smm_stats.cpp:41) -> immediate state='failed'.
        self._set_galera_healthy()
        planned_req_fail = self._plan('service_restart')

        def restart_req_failed(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self._set_galera_healthy(pid=221, local_state='0', comment='Joining: State Transfer request failed',
                                     ready='OFF', now='1700000230', uptime='5')
            self.show_text = pb_base._show_block(active='activating', sub='start', pid=221, started='@1700000225')
            self.sql_ping_error = ConnectorError('ERROR 1047 (08S01): WSREP has not yet prepared node')
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_req_failed
        res_req = self._run(planned_req_fail)
        self.assertEqual(res_req['steps'][0]['verification']['state'], 'failed')
        self.assertIn('Joining: State Transfer request failed', res_req['steps'][0]['verification']['detail'])

        # 3. Poll 1 Joining, Poll 2 Initialized (state 0, non-failed) -> joining cleared -> timeout.
        self._set_galera_healthy()
        planned_init = self._plan('service_restart')
        polls = [0]
        orig_read_sql = remote_actions._read_sql_state

        def sql_joining_then_init(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds:
                polls[0] += 1
                if polls[0] == 1:
                    self._set_galera_healthy(pid=222, local_state='0', comment='Initialized',
                                             ready='OFF', cluster_status='Disconnected',
                                             now='1700000235', uptime='10')
                    self.show_text = pb_base._show_block(active='active', sub='running', pid=222, started='@1700000225')
                    self.sql_ping_error = None
            return res

        self.write_cmds.clear()
        self.write_handler = restart_into_joined
        # Virtual clock (0.25 s/call, 0.5 s timeout): Poll 1 sees Joined, Poll 2 clears it and hits deadline -> timeout.
        with self._virtual_verify_clock(), \
                mock.patch.object(remote_actions, '_read_sql_state', side_effect=sql_joining_then_init):
            res_init = self._run(planned_init)
        self.assertEqual(res_init['steps'][0]['verification']['state'], 'timeout')

        # 4. Poll 1 Joining, Poll 2 Synced (Primary, wsrep_ready=ON, state=4) -> verified.
        self._set_galera_healthy()
        planned_sync = self._plan('service_restart')
        polls[0] = 0

        def sql_joining_then_synced(ws, route, *args, **kwargs):
            res = orig_read_sql(ws, route, *args, **kwargs)
            if self.write_cmds:
                polls[0] += 1
                if polls[0] == 1:
                    self._set_galera_healthy(pid=220, local_state='4', comment='Synced',
                                             ready='ON', cluster_status='Primary',
                                             now='1700000230', uptime='10')
                    self.show_text = pb_base._show_block(active='active', sub='running', pid=220, started='@1700000220')
                    self.sql_ping_error = None
            return res

        self.write_cmds.clear()
        self.write_handler = restart_into_joined
        # Virtual clock (0.25 s/call, 0.5 s timeout): Poll 1 passes remaining > 0; Poll 2 sees Synced -> verified.
        with self._virtual_verify_clock(), \
                mock.patch.object(remote_actions, '_read_sql_state', side_effect=sql_joining_then_synced):
            res_sync = self._run(planned_sync)
        self.assertEqual(res_sync['steps'][0]['verification']['state'], 'verified')


class Phase3IcRestartPersistedBootstrapTests(cl_base.ClusterActionsHarness):
    """Phase 3 ic_restart_member preflight tests for R1 persisted bootstrap_group and my.cnf disclosure."""

    def _ic_state_7(self, hostname, pid, server_uuid, members, start_on_boot='ON', bootstrap_group='OFF',
                    single_primary='ON', super_read_only='ON', group_name=GR_GROUP,
                    persisted_bootstrap='NULL', version='8.4.7', now='1700000100', uptime='100'):
        return {
            'down': False,
            'identity': [['/run/mysqld/mysqld.pid', hostname, now, version]],
            'uptime': [['Uptime', uptime]],
            'main_pid': [[str(pid)]],
            'galera_vars': [],
            'galera_status': [],
            'gr_vars': [[
                server_uuid, start_on_boot, bootstrap_group, single_primary,
                super_read_only, group_name, persisted_bootstrap,
            ]],
            'gr_vars_fallback': [],
            'gr_members': [list(r) for r in members],
        }

    def test_r1_ic_restart_member_refuses_persisted_bootstrap_on_and_warns_my_cnf(self):
        members_3 = [
            [cl_base.GR_UUID_1, 'db1.example', 3306, 'ONLINE', 'PRIMARY'],
            [cl_base.GR_UUID_2, 'db2.example', 3306, 'ONLINE', 'SECONDARY'],
            [cl_base.GR_UUID_3, 'db3.example', 3306, 'ONLINE', 'SECONDARY'],
        ]
        # 1. Persisted ON with runtime OFF refuses gr_bootstrap_on in plan.
        self.host_sql['db2.example'] = self._ic_state_7(
            'db2.example', 102, cl_base.GR_UUID_2, members_3,
            bootstrap_group='OFF', persisted_bootstrap='ON',
        )
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_on:
            remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        self.assertEqual(ctx_on.exception.code, 'gr_bootstrap_on')
        self.assertIn('persisted_variables', str(ctx_on.exception))

        # 2. TOCTOU: plan passes with persisted NULL, then persisted turns ON before run -> refused, zero writes.
        self.host_sql['db2.example'] = self._ic_state_7(
            'db2.example', 102, cl_base.GR_UUID_2, members_3,
            bootstrap_group='OFF', persisted_bootstrap='NULL',
        )
        planned = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        self.assertEqual(planned['cluster_impact']['bootstrap_group_check'], 'runtime_and_persisted')
        self.assertIsNone(planned['cluster_impact']['bootstrap_group_persisted'])
        self.assertTrue(any('my.cnf' in w and 'cannot be read over SQL' in w for w in planned['warnings']))

        self.host_sql['db2.example'] = self._ic_state_7(
            'db2.example', 102, cl_base.GR_UUID_2, members_3,
            bootstrap_group='OFF', persisted_bootstrap='ON',
        )
        self.write_cmds.clear()
        res = remote_cluster_actions.run(self._run_payload(planned, typed='galera-2'), self.workspace)
        self.assertEqual(res['status'], 'refused')
        self.assertEqual(res['outcome'], 'gr_bootstrap_on')
        self.assertEqual(self.write_cmds, [])

        # 3. Persisted_variables access denied (ERROR 1142) refuses fail-closed with gr_unreadable.
        self.host_sql['db2.example'] = {
            'down': False,
            'identity': [['/run/mysqld/mysqld.pid', 'db2.example', '1700000100', '8.4.7']],
            'uptime': [['Uptime', '100']],
            'main_pid': [['102']],
            'galera_vars': [],
            'galera_status': [],
            'gr_vars': ConnectorError(
                "ERROR 1142 (42000): SELECT command denied to user 'ops'@'%' for table 'persisted_variables'"
            ),
            'gr_vars_fallback': [
                ['server_uuid', cl_base.GR_UUID_2],
                ['group_replication_group_name', GR_GROUP],
                ['group_replication_start_on_boot', 'ON'],
                ['group_replication_bootstrap_group', 'OFF'],
                ['group_replication_single_primary_mode', 'ON'],
                ['super_read_only', 'ON'],
            ],
            'gr_members': [list(r) for r in members_3],
        }
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_unr:
            remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        self.assertEqual(ctx_unr.exception.code, 'gr_unreadable')

        # 4. MySQL 5.7 (ERROR 1146: persisted_variables absent) allows runtime OFF and warns about my.cnf.
        self.host_sql['db2.example']['identity'] = [['/run/mysqld/mysqld.pid', 'db2.example', '1700000100', '5.7.44']]
        self.host_sql['db2.example']['gr_vars'] = ConnectorError(
            "ERROR 1146 (42S02): Table 'performance_schema.persisted_variables' doesn't exist"
        )
        plan_57 = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        self.assertEqual(plan_57['cluster_impact']['bootstrap_group_check'], 'runtime_only')
        self.assertTrue(any('my.cnf' in w and 'cannot be read over SQL' in w for w in plan_57['warnings']))

        # 5. Generic ERROR 1227 Access denied refuses fail-closed with gr_unreadable.
        self.host_sql['db2.example']['identity'] = [['/run/mysqld/mysqld.pid', 'db2.example', '1700000100', '8.4.7']]
        self.host_sql['db2.example']['gr_vars'] = ConnectorError(
            'ERROR 1227 (42000): Access denied; you need a privilege for this operation'
        )
        with self.assertRaises(remote_actions.RemoteActionRefusal) as ctx_1227:
            remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n2'), self.workspace)
        self.assertEqual(ctx_1227.exception.code, 'gr_unreadable')

        # 6. PRIMARY ic_restart_member emits both failover warning and my.cnf disclosure;
        # persisted drift NULL -> OFF invalidates the bound review token with zero writes.
        self.host_sql['db1.example'] = self._ic_state_7(
            'db1.example', 101, cl_base.GR_UUID_1, members_3,
            bootstrap_group='OFF', persisted_bootstrap='NULL', super_read_only='OFF',
        )
        plan_pri = remote_cluster_actions.plan(self._plan_payload('ic_restart_member', pid='n1'), self.workspace)
        self.assertTrue(any('Make primary' in w for w in plan_pri['warnings']))
        self.assertTrue(any('my.cnf' in w and 'cannot be read over SQL' in w for w in plan_pri['warnings']))

        self.host_sql['db1.example'] = self._ic_state_7(
            'db1.example', 101, cl_base.GR_UUID_1, members_3,
            bootstrap_group='OFF', persisted_bootstrap='OFF', super_read_only='OFF',
        )
        self.write_cmds.clear()
        res_drift = remote_cluster_actions.run(self._run_payload(plan_pri, typed='galera-1'), self.workspace)
        self.assertEqual(res_drift['status'], 'refused')
        self.assertEqual(res_drift['outcome'], 'review')
        self.assertEqual(self.write_cmds, [])


if __name__ == '__main__':
    unittest.main()
