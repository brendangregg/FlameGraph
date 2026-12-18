"""Security gate abuse-case tests for G1, G4 and G5."""
import datetime
import json
import types
import unittest
from pathlib import Path
from unittest import mock

from myflames import (
    cluster_recovery,
    connector,
    dbops,
    ebpf_catalog,
    galera_host,
    health,
    remote_actions,
    remote_cluster_actions,
    remote_trace,
    ssh_connections,
    ui,
)
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore
from test_remote_service_actions import _fake_ssh_pubkey_line, _show_block
from test_remote_trace import TraceHarness

SSH_SECRET = 'ssh-secret-value-99'
SQL_SECRET = 'db-secret-value-42'


def _host_result(output, parse_text=None, outcome='ok', exit_code=0, truncated=False, reason=None):
    res = galera_host.HostResult(
        exit_code=exit_code,
        output=output,
        truncated=truncated,
        outcome=outcome,
        reason=reason,
    )
    if parse_text is not None:
        res._parse_text = parse_text
    return res


class RemoteTraceSecfix2Tests(TraceHarness):
    def _age_audit_row(self, audit_id, age_seconds, spawned=False):
        old_ts = (datetime.datetime.now(datetime.timezone.utc)
                  - datetime.timedelta(seconds=age_seconds)).isoformat()
        conn = self.store._transaction()
        try:
            conn.execute('UPDATE audit SET attempted_at = ? WHERE id = ?', (old_ts, audit_id))
            if spawned:
                target = json.loads(conn.execute('SELECT target FROM audit WHERE id = ?', (audit_id,)).fetchone()[0])
                target['spawned_at'] = old_ts
                conn.execute('UPDATE audit SET target = ? WHERE id = ?', (json.dumps(target), audit_id))
            conn.execute('COMMIT')
        finally:
            conn.close()

    def _run_with_real_catalog(self, handler):
        self.trace_handler = handler
        with mock.patch.object(remote_trace, 'ebpf_catalog', ebpf_catalog, create=True):
            # ebpf_catalog is imported lazily inside _execute via `from . import ebpf_catalog`
            with mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}):
                plan = self.planned()
                return self.finish(self.start(plan)), plan

    def _assert_no_leaks(self, obj, *forbidden):
        blob = json.dumps(obj)
        for item in forbidden:
            self.assertNotIn(item, blob)
            self.assertNotIn(connector.terminal_text(item), blob)

    def _set_ssh_secret(self, name, new_secret):
        saved = ssh_connections.save(self.store, {
            'connection': {'id': self.ssh['id'], 'name': name, 'host': 'db1.example',
                           'port': 22, 'user': 'ops', 'auth': 'password'},
            'secret': new_secret,
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved['id'])

    # --- G1: redaction across parser cuts, terminal escapes, SQL password and alias Id ---

    def test_g1_ascii_ssh_secret_straddling_500_char_stderr_cut_never_leaks(self):
        ascii_secret = 'AsciiSshSecretToken99'
        self._set_ssh_secret('DB1 G1 ASCII', ascii_secret)

        # 490 prefix chars + 21-char secret = 511 chars; 500-char read_events cut lands inside secret.
        raw_stderr = ('E' * 490) + ascii_secret
        cut_prefix = ascii_secret[:10]

        for outcome in ('error', 'ok'):
            with self.subTest(outcome=outcome):
                with remote_trace._LOCK:
                    remote_trace._BUSY.clear()
                if outcome == 'error':
                    # Simulate real galera_host.HostResult: output is SSH-redacted, _parse_text is raw.
                    res = _host_result(
                        output=('E' * 490) + '[redacted]',
                        parse_text=raw_stderr,
                        outcome='error',
                        exit_code=1,
                        reason='The host command exited with status 1.',
                    )
                else:
                    # Also cover plain-dict output carrying unredacted stderr alongside a map event.
                    res = {
                        'exit_code': 0,
                        'outcome': 'ok',
                        'truncated': False,
                        'reason': None,
                        'output': json.dumps({
                            'type': 'map',
                            'name': '@samples',
                            'data': {'@samples': {'104,mysqld\n\t0x10 func (/app/bin)': 3}},
                        }) + '\n' + raw_stderr + '\n',
                    }
                ended, _plan = self._run_with_real_catalog(lambda _kw, r=res: r)
                self._assert_no_leaks(ended, ascii_secret, cut_prefix)
                if outcome == 'ok':
                    saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
                    self._assert_no_leaks(saved, ascii_secret, cut_prefix)
                    saved_text = (self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')).read_text()
                    self.assertNotIn(ascii_secret, saved_text)
                    self.assertNotIn(cut_prefix, saved_text)

        audits_blob = json.dumps(self.store.audit_records())
        self.assertNotIn(ascii_secret, audits_blob)
        self.assertNotIn(cut_prefix, audits_blob)

    def test_g1_esc_ssh_secret_and_json_quoted_cut_never_leak(self):
        esc_secret = 'My\x1bSecret99'
        esc_escaped = connector.terminal_text(esc_secret)
        esc_stripped = 'MySecret99'
        self._set_ssh_secret('DB1 G1 ESC', esc_secret)

        for mode in ('json_error_escaped', 'json_ok_warning_and_stack'):
            with self.subTest(mode=mode):
                with remote_trace._LOCK:
                    remote_trace._BUSY.clear()
                if mode == 'json_error_escaped':
                    # JSON encodes ESC as \u001b so galera_host._safe_output leaves it in result['output'].
                    payload_line = json.dumps({'type': 'error', 'data': 'probe failed for ' + esc_secret})
                    res = _host_result(
                        output=payload_line,
                        parse_text=payload_line,
                        outcome='error',
                        exit_code=1,
                        reason='The host command exited with status 1.',
                    )
                else:
                    lines = [
                        json.dumps({'type': 'warnf', 'msg': 'warning ' + esc_secret}),
                        json.dumps({
                            'type': 'map',
                            'name': '@samples',
                            'data': {'@samples': {'104,mysqld\n\t0x10 fn_' + esc_secret + ' (/app)': 2}},
                        }),
                    ]
                    res = _host_result(output='\n'.join(lines), parse_text='\n'.join(lines), outcome='ok')
                ended, _plan = self._run_with_real_catalog(lambda _kw, r=res: r)
                self._assert_no_leaks(ended, esc_secret, esc_escaped, esc_stripped)
                if mode == 'json_ok_warning_and_stack':
                    saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
                    self._assert_no_leaks(saved, esc_secret, esc_escaped, esc_stripped)
                    saved_text = (self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')).read_text()
                    for forbidden in (esc_secret, esc_escaped, esc_stripped):
                        self.assertNotIn(forbidden, saved_text)

        # End-to-end: a JSON-escaped secret with '"' survives pre-parse text and is cut at _clean_text(400);
        # _safe_result marks truncated parser fields so the cut prefix is scrubbed too.
        quote_secret = 'q"SecretTail42'
        self._set_ssh_secret('DB1 G1 QUOTE', quote_secret)
        truncated_json = json.dumps({'type': 'error', 'data': ('A' * 392) + quote_secret})
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        err_res = _host_result(output=truncated_json, parse_text=truncated_json, outcome='error', exit_code=1)
        ended_quote, _plan = self._run_with_real_catalog(lambda _kw, r=err_res: r)
        self._assert_no_leaks(ended_quote, quote_secret, quote_secret[:8])

        audits_blob = json.dumps(self.store.audit_records())
        for forbidden in (esc_secret, esc_escaped, esc_stripped, quote_secret, quote_secret[:8]):
            self.assertNotIn(forbidden, audits_blob)

    def test_g1_sql_password_echoed_in_bpftrace_output_never_leaks(self):
        sql_esc = 'Db\x1bPassWord-42'
        sql_escaped = connector.terminal_text(sql_esc)
        sql_stripped = 'DbPassWord-42'
        self.profile = self.store.save('profile', {
            'name': 'db1-prod', 'host': 'db1.example', 'port': 3306, 'user': 'ops', 'type': 'production',
        }, 'p1', password=sql_esc, remember=True)

        # Straddle 500-char stderr cut AND echo inside JSON event output.
        stderr_cut = ('S' * 494) + sql_escaped
        lines = [
            json.dumps({'type': 'warnf', 'msg': 'sql leak ' + sql_esc}),
            json.dumps({
                'type': 'map',
                'name': '@samples',
                'data': {'@samples': {'104,mysqld\n\t0x10 sql_' + sql_esc + ' (/app)': 4}},
            }),
            stderr_cut,
        ]
        res = _host_result(output='\n'.join(lines), parse_text='\n'.join(lines), outcome='ok')
        ended, _plan = self._run_with_real_catalog(lambda _kw: res)
        self._assert_no_leaks(ended, sql_esc, sql_escaped, sql_stripped, sql_escaped[:6])
        saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
        self._assert_no_leaks(saved, sql_esc, sql_escaped, sql_stripped)
        saved_text = (self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')).read_text()
        for forbidden in (sql_esc, sql_escaped, sql_stripped):
            self.assertNotIn(forbidden, saved_text)

        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        err_res = _host_result(output=stderr_cut, parse_text=stderr_cut, outcome='error', exit_code=1)
        failed, _plan = self._run_with_real_catalog(lambda _kw: err_res)
        self._assert_no_leaks(failed, sql_esc, sql_escaped, sql_stripped, sql_escaped[:6])

        audits_blob = json.dumps(self.store.audit_records())
        for forbidden in (sql_esc, sql_escaped, sql_stripped):
            self.assertNotIn(forbidden, audits_blob)

    def test_g1_hostile_systemctl_alias_id_containing_secret_is_rejected_and_redacted(self):
        for secret_kind, leaked_id in (('ssh', SSH_SECRET + '.service'), ('sql', SQL_SECRET + '.service')):
            with self.subTest(secret_kind=secret_kind):
                self.show_text = _show_block(unit=leaked_id, pid=104, started='@1700000000')
                ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
                self.assertEqual(ready['state'], 'unproved')
                self._assert_no_leaks(ready, SSH_SECRET, SQL_SECRET)
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    self.planned()
                self.assertEqual(caught.exception.code, 'unproved')
                self._assert_no_leaks(str(caught.exception), SSH_SECRET, SQL_SECRET)
                self.assertNotIn(leaked_id, json.dumps(self.store.audit_records()))

    # --- G4: busy keying by (host, port) + fingerprint, and cross-process pending claim expiry ---

    def test_g4_two_ssh_connections_sharing_host_key_fingerprint_cannot_record_at_once(self):
        # Second profile + second SSH connection with a different name and host,
        # but the exact same SSH host-key fingerprint as db1.example.
        p2 = self.store.save('profile', {
            'name': 'db1-alias-prod', 'host': '10.0.0.10', 'port': 3307, 'user': 'ops', 'type': 'production',
        }, 'p2', password=SQL_SECRET, remember=True)
        ssh2_saved = ssh_connections.save(self.store, {
            'connection': {'name': 'DB1 Alias SSH', 'host': '10.0.0.10', 'port': 22, 'user': 'ops', 'auth': 'password'},
            'secret': SSH_SECRET,
        })['connection']
        ssh2 = ssh_connections.get(self.store, ssh2_saved['id'])
        alias_line, alias_fp = _fake_ssh_pubkey_line('10.0.0.10', seed=b'test-key-1')
        self.assertEqual(alias_fp, self.host_fp)
        kh2_path = Path(ssh2['_known_hosts'])
        kh2_path.parent.mkdir(parents=True, exist_ok=True)
        kh2_path.write_text(self.kh_line + alias_line, encoding='utf-8')
        self.store.remote_access_save('p2', {'ssh_connection_id': ssh2['id'], 'unit': 'mysql.service'})

        plan1 = self.planned(options={'seconds': 5})
        plan2 = self.planned(connection=self._conn_dict(p2), options={'seconds': 5})
        plan2_other = self.planned(connection=self._conn_dict(p2), options={'seconds': 5})

        def block(kwargs):
            kwargs['cancel'].wait(5)
            return {'outcome': 'unknown', 'reason': 'cancelled', 'output': '', 'truncated': False}

        self.trace_handler = block
        started = self.start(plan1)
        self.assertTrue(self.spawned.wait(2))

        # Active recording on ssh1 blocks readiness, plan and pre-planned run on ssh2.
        self.assertEqual(remote_trace.readiness({'connection': self._conn_dict(p2)}, self.workspace)['state'], 'busy')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_plan:
            self.planned(connection=self._conn_dict(p2), options={'seconds': 5})
        self.assertEqual(caught_plan.exception.code, 'busy')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_run:
            self.start(plan2)
        self.assertEqual(caught_run.exception.code, 'busy')

        # Cross-process (distinct WorkspaceStore, fresh in-process _BUSY): pending SQLite claim
        # on ssh1's host_key_fingerprint also blocks ssh2's recording.
        ws2 = types.SimpleNamespace(store=WorkspaceStore(self.store.path))
        saved_busy = dict(remote_trace._BUSY)
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        try:
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_cross:
                remote_trace.run({'token': plan2_other['token']}, self.workspace)
            self.assertEqual(caught_cross.exception.code, 'busy')
            # Second process workspace with ws2.store also sees the pending claim in SQLite.
            plan2_ws2 = remote_trace.plan(
                {'connection': self._conn_dict(p2), 'catalog_id': 'cpu_profile', 'options': {'seconds': 5}},
                ws2,
            )
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_ws2:
                remote_trace.run({'token': plan2_ws2['token']}, ws2)
            self.assertEqual(caught_ws2.exception.code, 'busy')
        finally:
            remote_trace.shutdown(ws2)
            with remote_trace._LOCK:
                remote_trace._BUSY.clear()
                remote_trace._BUSY.update(saved_busy)

        # Cancelling leaves ssh1 cooling until kill_budget_s, still blocking ssh2 until expiry.
        remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
        self.finish(started)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_cool:
            self.planned(connection=self._conn_dict(p2), options={'seconds': 5})
        self.assertEqual(caught_cool.exception.code, 'busy')

        claim = remote_trace._BUSY[('db1.example', 22)]
        with mock.patch.object(remote_trace.time, 'monotonic', return_value=claim['until'] + 1):
            self.assertIsNone(remote_trace._busy_until(('10.0.0.10', 22), alias_fp))
        # The durable spawned lease has its own runtime plus margin. A cleared
        # in-memory cooldown alone must no longer permit another process to run.
        audit_id = self.workspace.remote_traces['jobs'][started['recording_id']]['public']['audit_id']
        self._age_audit_row(audit_id, 20 + cluster_recovery.PENDING_MARGIN + 1, spawned=True)
        self.trace_handler = None
        ok = self.finish(self.start(self.planned(connection=self._conn_dict(p2), options={'seconds': 5})))
        self.assertEqual(ok['state'], 'done', ok)

    def test_g4_cross_process_pending_trace_claim_blocks_service_action_and_expires(self):
        self.assertIn(remote_trace.OPERATION, remote_actions.HOST_CLAIM_OPERATIONS)

        # Simulate a second process opening the same WorkspaceStore while Process 1 has an active
        # (or crashed) pending remote_trace claim with kill_budget_s = 20.
        ws2 = types.SimpleNamespace(store=WorkspaceStore(self.store.path))
        self.addCleanup(self._clear_runs)

        plan = self.planned(options={'seconds': 5})
        pre = self.workspace.remote_traces['plans'][plan['token']]
        target = pre['target']
        audit = dbops.AuditTrail(
            self.store,
            remote_trace.OPERATION,
            'ui',
            connection={k: v for k, v in target['ctx']['route'].items() if k != 'password'},
            safety=target['ctx']['safety'],
        )
        remote_actions._claim_attempt(
            audit,
            target['profile_id'],
            target['ssh']['id'],
            pre['details']['proof']['unit'],
            self.workspace,
            pre['command'],
            dict(
                pre['details'],
                profile_id=target['profile_id'],
                ssh_id=target['ssh']['id'],
                unit=pre['details']['proof']['unit'],
                spawned_at=None,
            ),
            {'proof': pre['details']['proof']},
        )
        self.assertEqual(pre['details']['kill_budget_s'], 20)

        # Fresh pending claim from Process 1 refuses service action in Process 2 (ws2),
        # refuses cluster topology claim check, and refuses acknowledge as too_soon.
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            remote_actions.plan(
                {'connection': self._conn_dict(), 'profile_id': 'p1', 'action': 'service_restart', 'options': {}},
                ws2,
            )
        self.assertEqual(caught.exception.code, 'pending_audit')

        topo_rows = list(remote_cluster_actions._topology_pending_rows(
            ws2, None, member_specs=[('p1', self.ssh['id'], 'mysql.service', None)],
        ))
        self.assertEqual([r['id'] for r in topo_rows], [audit.id])

        # Before the bounded pre-spawn lease ends: still blocks!
        self._age_audit_row(audit.id, remote_actions.TRACE_PRE_SPAWN_TIMEOUT - 1)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_before:
            remote_actions.plan(
                {'connection': self._conn_dict(), 'profile_id': 'p1', 'action': 'service_restart', 'options': {}},
                ws2,
            )
        self.assertEqual(caught_before.exception.code, 'pending_audit')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_ack:
            remote_actions.acknowledge({'connection': self._conn_dict(), 'profile_id': 'p1'}, ws2)
        self.assertEqual(caught_ack.exception.code, 'too_soon')

        # Existing service_action claim aged to 81 s must NOT expire (behavior unchanged).
        svc_audit = dbops.AuditTrail(
            self.store,
            remote_actions.OPERATION,
            'ui',
            connection={k: v for k, v in target['ctx']['route'].items() if k != 'password'},
            safety=target['ctx']['safety'],
        )
        svc_target = {
            'action': 'service_restart', 'profile_id': 'p1', 'unit': 'mysql.service',
            'ssh_id': self.ssh['id'], 'spawned_at': None,
        }
        # Expire the unspawned preparation lease so ws2 can run a service action.
        self._age_audit_row(audit.id, remote_actions.TRACE_PRE_SPAWN_TIMEOUT + 1)
        planned_svc = remote_actions.plan(
            {'connection': self._conn_dict(), 'profile_id': 'p1', 'action': 'service_restart', 'options': {}},
            ws2,
        )
        self.assertEqual(planned_svc['action'], 'service_restart')

        # Verify a pending remote_service_action aged 81 s still blocks (only remote_trace auto-expires).
        remote_actions._claim_attempt(
            svc_audit, 'p1', self.ssh['id'], 'mysql.service', self.workspace,
            'sudo -n -- systemctl restart mysql.service', svc_target, {},
        )
        self._age_audit_row(svc_audit.id, 20 + cluster_recovery.PENDING_MARGIN + 1)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_svc:
            remote_actions.plan(
                {'connection': self._conn_dict(), 'profile_id': 'p1', 'action': 'service_restart', 'options': {}},
                ws2,
            )
        self.assertEqual(caught_svc.exception.code, 'pending_audit')

    # --- G5: Health, Report and Refresh all require in-session proof and never read @@pid_file ---

    def test_g5_files_only_session_with_last_proved_and_hostile_pid_reads_no_proc_or_pid_file(self):
        # Persisted last_proved exists, SFTP session is open (e.g. from Files),
        # but remote_traces['proofs'] has NO in-session proof.
        self._record_proof()
        self.sftp_files['/etc/shadow'] = b'root:*:19000:0:99999:7:::\n'

        conn = mock.Mock()

        def hostile_sql(sql):
            if 'THREAD_OS_ID' in sql:
                return [['1']]
            if '@@pid_file' in sql:
                return [['/etc/shadow', 'db1.example', '1700000100', '8.4.7']]
            if 'SHOW GLOBAL VARIABLES WHERE' in sql:
                return [['datadir', '/var/lib/mysql']]
            raise AssertionError('Unexpected SQL: ' + sql)

        conn.query_rows.side_effect = hostile_sql
        with mock.patch.object(health, 'health_report', return_value={'schema_version': 'health-1.0'}):
            h_res = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5}, self.workspace)
        self.assertEqual(h_res['host']['state'], 'no_session')
        self.assertIn('Read host', h_res['host']['reason'])
        self.assertEqual(self.sftp_reads, [])
        self.metrics.take_sample.assert_not_called()
        self.session_opener.assert_not_called()

        r_res = ui._report_host(conn, self._conn_dict(), self.workspace)
        self.assertEqual(r_res['state'], 'no_session')
        self.assertIn('Read host', r_res['reason'])
        self.assertEqual(self.sftp_reads, [])
        self.metrics.take_sample.assert_not_called()
        self.session_opener.assert_not_called()

    def test_g5_in_session_proof_refuses_hostile_pid_and_never_reads_pid_file_automatically(self):
        # Establish an in-session proof via Check this host (pid=104, start_time=333).
        ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(ready['state'], 'ready')
        self.sftp_reads.clear()
        self.session_opener.reset_mock()

        self.sftp_files['/etc/shadow'] = b'1\n'
        for mode in ('wrong_pid', 'no_thread_os_id'):
            with self.subTest(mode=mode):
                self.sftp_reads.clear()
                self.metrics.take_sample.reset_mock()
                conn = mock.Mock()

                def hostile_sql(sql, m=mode):
                    if 'THREAD_OS_ID' in sql:
                        if m == 'wrong_pid':
                            return [['1']]
                        raise ConnectorError('performance_schema unavailable')
                    if '@@pid_file' in sql:
                        return [['/etc/shadow', 'db1.example', '1700000100', '8.4.7']]
                    if 'SHOW GLOBAL VARIABLES WHERE' in sql:
                        return [['datadir', '/var/lib/mysql']]
                    raise AssertionError('Unexpected SQL: ' + sql)

                conn.query_rows.side_effect = hostile_sql
                with mock.patch.object(health, 'health_report', return_value={'schema_version': 'health-1.0'}):
                    h_res = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5}, self.workspace)
                self.assertEqual(h_res['host']['state'], 'no_session')
                self.assertIn('Read host again', h_res['host']['reason'])
                self.assertEqual(self.sftp_reads, [])
                self.metrics.take_sample.assert_not_called()

                r_res = ui._report_host(conn, self._conn_dict(), self.workspace)
                self.assertEqual(r_res['state'], 'no_session')
                self.assertIn('Read host again', r_res['reason'])
                self.assertEqual(self.sftp_reads, [])
                self.metrics.take_sample.assert_not_called()

                # Refresh all (_cached_readiness) also refuses without reading @@pid_file or /proc/1/*.
                self.default_sql['main_pid'] = [['1']] if mode == 'wrong_pid' else ConnectorError('unavailable')
                self.default_sql['identity'][0][0] = '/etc/shadow'
                with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')), \
                        self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    remote_trace.host({'connection': self._conn_dict(), 'interval': 5, 'open': False}, self.workspace)
                self.assertEqual(caught.exception.code, 'needs_check')
                self.assertEqual(self.sftp_reads, [])

        # Also verify _host_second_sample never falls back to @@pid_file over SFTP.
        self.default_sql['main_pid'] = [['104']]
        self.default_sql['identity'][0][0] = '/run/mysqld/mysqld.pid'
        conn = mock.Mock()
        conn.query_rows.side_effect = [
            [['104']],
            [['datadir', '/var/lib/mysql']],
            ConnectorError('performance_schema unavailable'),
        ]
        attached = ui._host_attach(conn, self._conn_dict(), self.workspace)
        self.assertIsNotNone(attached)
        self.sftp_reads.clear()
        with self.assertRaisesRegex(ValueError, 'changed between host samples'):
            ui._host_second_sample(conn, self.workspace, attached, 'p1')
        self.assertNotIn('/etc/shadow', [p for p, _ in self.sftp_reads])
        self.assertNotIn('/run/mysqld/mysqld.pid', [p for p, _ in self.sftp_reads])


if __name__ == '__main__':
    unittest.main()
