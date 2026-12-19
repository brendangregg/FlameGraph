"""Durable recording exclusion with real SQLite and separate claimant processes.

SSH/SQL transports are the established TraceHarness doubles. No server is
started and no policy, classification or review-token check is replaced.
"""
import datetime
import json
import subprocess
import sys
import tempfile
import time
import os
from pathlib import Path
import types
import unittest
from unittest import mock

from myflames import cluster_recovery, dbops, remote_actions, remote_cluster_actions, remote_trace, ssh_connections
from myflames.workspace_store import WorkspaceStore
from test_remote_service_actions import _fake_ssh_pubkey_line
from test_remote_trace import TraceHarness


def _claim_process(path, profile_id, ssh_id, fingerprint, operation, gate):
    """An independent app process with no inherited _BUSY or review registry."""
    store = WorkspaceStore(path)
    workspace = types.SimpleNamespace(store=store)
    audit = dbops.AuditTrail(store, operation, 'ui')
    target = {'profile_id': profile_id, 'ssh_id': ssh_id, 'unit': 'mysql.service',
              'host_key_fingerprint': fingerprint, 'kill_budget_s': 20, 'spawned_at': None}
    original = WorkspaceStore.audit_insert

    def insert(writer, row):
        if gate is not None:
            # Both processes have prepared their row, but neither has acquired
            # BEGIN IMMEDIATE. Exclusion must happen inside that transaction.
            Path(gate, profile_id).touch()
            deadline = time.monotonic() + 10
            while not Path(gate, 'release').exists():
                if time.monotonic() >= deadline:
                    raise AssertionError('Claim insertion barrier timed out')
                time.sleep(0.01)
        return original(writer, row)

    try:
        with mock.patch.object(WorkspaceStore, 'audit_insert', insert):
            remote_actions._claim_attempt(
                audit, profile_id, ssh_id, 'mysql.service', workspace,
                'sudo -n -- systemctl restart mysql.service' if operation == remote_actions.OPERATION
                else 'sudo -n -- /usr/bin/bpftrace -f json -', target, {})
        print(json.dumps(['claimed', audit.id]))
    except remote_actions.RemoteActionRefusal as exc:
        print(json.dumps(['refused', exc.code]))
    except Exception as exc:
        print(json.dumps(['error', repr(exc)]))


class RemoteTraceSecfix3Tests(TraceHarness):
    def alias(self):
        profile = self.store.save('profile', {
            'name': 'db-alias', 'host': '10.0.0.10', 'port': 3307, 'user': 'ops', 'type': 'production',
        }, 'p2', password='db-secret-value-42', remember=True)
        saved = ssh_connections.save(self.store, {'connection': {
            'name': 'Alias SSH', 'host': '10.0.0.10', 'port': 22, 'user': 'ops', 'auth': 'agent',
        }})['connection']
        ssh = ssh_connections.get(self.store, saved['id'])
        line, fingerprint = _fake_ssh_pubkey_line('10.0.0.10')
        self.assertEqual(fingerprint, self.host_fp)
        path = Path(ssh['_known_hosts'])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.kh_line + line, encoding='utf-8')
        os.chmod(path, 0o600)
        self.store.remote_access_save('p2', {'ssh_connection_id': ssh['id'], 'unit': 'mysql.service'})
        return profile, ssh

    def claim(self, operation=remote_trace.OPERATION, password=None, profile_id='p1', ssh=None,
              unit='mysql.service'):
        ssh = ssh or self.ssh
        audit = dbops.AuditTrail(self.store, operation, 'ui', password=password)
        target = {'profile_id': profile_id, 'ssh_id': ssh['id'], 'unit': unit,
                  'host_key_fingerprint': self.host_fp, 'kill_budget_s': 20, 'spawned_at': None}
        remote_actions._claim_attempt(audit, profile_id, ssh['id'], unit, self.workspace,
                                      'reviewed host command', target, {})
        return audit

    def row(self, audit_id):
        return self.store.audit_records(record_id=audit_id)[0]

    def age(self, audit_id, attempted_age, spawned_age=None):
        now = datetime.datetime.now(datetime.timezone.utc)
        target = self.row(audit_id)['target']
        target['spawned_at'] = ((now - datetime.timedelta(seconds=spawned_age)).isoformat()
                                if spawned_age is not None else None)
        conn = self.store._transaction()
        try:
            conn.execute('UPDATE audit SET attempted_at = ?, target = ? WHERE id = ?', (
                (now - datetime.timedelta(seconds=attempted_age)).isoformat(), json.dumps(target), audit_id))
            conn.execute('COMMIT')
        finally:
            conn.close()

    def process_claims(self, claims, race=False):
        gate = tempfile.mkdtemp(prefix='claim-barrier-', dir=self.temp.name) if race else None
        environment = dict(os.environ)
        environment['PYTHONPATH'] = os.pathsep.join((str(Path(__file__).resolve().parent),
                                                    str(Path(__file__).resolve().parent.parent)))
        code = ('import json,sys; from test_remote_trace_secfix3 import _claim_process; '
                '_claim_process(*json.loads(sys.argv[1]))')
        processes = []
        try:
            for pid, ssh_id, operation in claims:
                args = [str(self.store.path), pid, ssh_id, self.host_fp, operation, gate]
                processes.append(subprocess.Popen([sys.executable, '-c', code, json.dumps(args)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=environment))
            if race:
                deadline = time.monotonic() + 10
                while not all(Path(gate, pid).exists() for pid, _, _ in claims):
                    self.assertLess(time.monotonic(), deadline, 'claim workers did not reach insertion')
                    self.assertTrue(all(process.poll() is None for process in processes))
                    time.sleep(0.01)
                Path(gate, 'release').touch()
            results = []
            for process in processes:
                stdout, stderr = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0, stderr)
                results.append(tuple(json.loads(stdout)))
            return results
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=5)

    def test_q5_alias_race_has_exactly_one_sqlite_claim_winner(self):
        _, alias = self.alias()
        outcomes = self.process_claims([
            ('p1', self.ssh['id'], remote_trace.OPERATION),
            ('p2', alias['id'], remote_trace.OPERATION),
        ], race=True)
        self.assertEqual(sorted(item[0] for item in outcomes), ['claimed', 'refused'], outcomes)
        self.assertEqual(len(self.store.audit_records(status='pending')), 1)
        self.assertEqual([r[1] for r in outcomes if r[0] == 'refused'], ['busy'])

    def test_q4_password_collision_preserves_full_fingerprint_claim(self):
        _, alias = self.alias()
        for secret in ('SHA256', self.host_fp[9:18], 'a'):
            with self.subTest(secret=secret):
                audit = self.claim(password=secret)
                row = self.row(audit.id)
                self.assertEqual(row['target']['host_key_claims'], remote_actions._host_key_claims(self.host_fp))
                if secret != 'a':
                    self.assertNotEqual(row['target']['host_key_fingerprint'], self.host_fp)
                self.assertEqual(self.process_claims([
                    ('p2', alias['id'], remote_trace.OPERATION),
                ]), [('refused', 'busy')])
                audit.complete('ok')

    def test_q4_q5_exclusion_is_symmetric_without_changing_other_actions(self):
        _, alias = self.alias()
        for operation in (remote_actions.OPERATION, remote_actions.CLUSTER_OPERATION):
            with self.subTest(operation=operation):
                service = self.claim(operation=operation, password='SHA256')
                with self.assertRaises(remote_actions.RemoteActionRefusal):
                    self.claim(profile_id='p2', ssh=alias)
                # SECFIX7-C: overlapping host keys block the same unit across
                # alias SSH connections, while distinct units stay independent.
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_same:
                    self.claim(operation=operation, profile_id='p2', ssh=alias)
                self.assertEqual(caught_same.exception.code, 'pending_audit')
                other = self.claim(operation=operation, profile_id='p2', ssh=alias, unit='mysql-other.service')
                other.complete('ok')
                service.complete('ok')
                recording = self.claim(password='SHA256')
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    self.claim(operation=operation, profile_id='p2', ssh=alias)
                self.assertEqual(caught.exception.code, 'pending_audit')
                recording.complete('ok')

    def test_q7_expired_pre_spawn_work_never_starts_ssh(self):
        def slow_preparation():
            pending = self.store.audit_records(status='pending')
            self.assertEqual(len(pending), 1)
            self.age(pending[0]['id'], remote_actions.TRACE_PRE_SPAWN_TIMEOUT + 1)
        self.spawn_change = slow_preparation
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed')
        self.assertIn('preparation lease expired', result['message'])
        self.assertEqual(self.trace_commands, [])
        self.assertEqual(self.row(result['audit_id'])['status'], 'refused')
        self.assertFalse(list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace)))

    def test_q7_late_spawn_keeps_full_runtime_lease(self):
        def late_preparation():
            pending = self.store.audit_records(status='pending')
            self.age(pending[0]['id'], remote_actions.TRACE_PRE_SPAWN_TIMEOUT - 1)
        self.spawn_change = late_preparation
        self.trace_handler = lambda kw: {'outcome': 'unknown', 'reason': 'lost transport', 'output': ''}
        result = self.finish(self.start())
        row = self.row(result['audit_id'])
        self.assertEqual(row['status'], 'unknown')
        self.assertIsNotNone(row['target']['spawned_at'])
        self.assertFalse(remote_actions._trace_claim_expired(row))
        start = datetime.datetime.fromisoformat(row['target']['spawned_at'])
        duration = row['target']['kill_budget_s'] + cluster_recovery.PENDING_MARGIN
        self.assertFalse(remote_actions._trace_claim_expired(row, start + datetime.timedelta(seconds=duration - 0.01)))
        self.assertTrue(remote_actions._trace_claim_expired(row, start + datetime.timedelta(seconds=duration)))
        self.assertEqual(self.process_claims([
            ('p1', self.ssh['id'], remote_actions.OPERATION),
        ]), [('refused', 'pending_audit')])

    def test_q7_post_spawn_context_cannot_send_after_lease_expires(self):
        def slow_context(_conn):
            row = self.store.audit_records(status='pending')[0]
            self.age(row['id'], 300, spawned_age=81)
            raise ValueError('optional context unavailable')
        self.context_reader.side_effect = slow_context
        sent = []
        self.trace_handler = lambda kw: sent.append(kw)
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed')
        self.assertIn('lease expired', result['message'])
        self.assertEqual(sent, [])

    def test_q2_cancel_blocks_service_restart_in_another_process_until_expiry(self):
        self.trace_handler = lambda kw: (kw['cancel'].wait(5) and None) or {
            'outcome': 'unknown', 'reason': 'cancelled', 'output': ''}
        started = self.start()
        self.assertTrue(self.spawned.wait(2))
        cancelled = remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
        self.finish(started)
        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertIsNotNone(cancelled['busy_until'])
        row = self.row(cancelled['audit_id'])
        self.assertEqual(row['status'], 'unknown')
        remote_trace._BUSY.clear()  # A restarted app has no in-memory cooldown.
        ws2 = types.SimpleNamespace(store=WorkspaceStore(self.store.path))
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            remote_actions.plan({'connection': self._conn_dict(), 'profile_id': 'p1',
                                 'action': 'service_restart', 'options': {}}, ws2)
        self.assertEqual(caught.exception.code, 'pending_audit')
        self.assertEqual(self.process_claims([
            ('p1', self.ssh['id'], remote_actions.OPERATION),
        ]), [('refused', 'pending_audit')])
        self.assertEqual(self.process_claims([
            ('p1', self.ssh['id'], remote_trace.OPERATION),
        ]), [('refused', 'busy')])
        self.age(row['id'], 300, spawned_age=81)
        self.assertEqual(self.process_claims([
            ('p1', self.ssh['id'], remote_actions.OPERATION),
        ])[0][0], 'claimed')

    def test_q2_uncertain_ends_keep_claim_confirmed_exit_releases_immediately(self):
        for result, live in (({'outcome': 'unknown', 'output': ''}, True),
                             ({'outcome': 'error', 'output': ''}, True),
                             ({'outcome': 'unknown', 'output': 'partial', 'truncated': True}, True),
                             ({'outcome': 'ok', 'output': '{}'}, False),
                             ({'outcome': 'error', 'output': 'compile failed'}, False)):
            with self.subTest(result=result):
                self.trace_handler = lambda kw: result
                ended = self.finish(self.start())
                rows = list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace))
                self.assertEqual(bool(rows), live)
                if live:
                    self.assertEqual(self.row(ended['audit_id'])['status'], 'unknown')
                    self.age(ended['audit_id'], 300, spawned_age=81)
                remote_trace._BUSY.clear()

    def test_q2_cancel_racing_confirmed_exit_releases_claim(self):
        def ended(kwargs):
            kwargs['cancel'].set()
            return {'outcome': 'ok', 'output': '{}'}
        self.trace_handler = ended
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'cancelled')
        self.assertEqual(self.row(result['audit_id'])['status'], 'error')
        self.assertFalse(list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace)))
        self.assertFalse(remote_trace._BUSY)

    def test_q7_failed_popen_releases_transaction_and_unsent_claim(self):
        def no_spawn(argv, ssh, secret, timeout, **kwargs):
            if not kwargs.get('trace'):
                return self._fake_host_run(argv, ssh, secret, timeout, **kwargs)
            kwargs['before_login']()
            return {'outcome': 'error', 'reason': 'Could not start SSH', 'output': ''}
        from myflames import galera_host
        with mock.patch.object(galera_host, 'run', side_effect=no_spawn):
            result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(self.row(result['audit_id'])['status'], 'refused')
        self.assertFalse(list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace)))

    def test_q3_q6_live_and_expired_claims_agree_in_all_readers_and_need_no_ack(self):
        _, alias = self.alias()
        for status in ('pending', 'unknown'):
            with self.subTest(status=status):
                audit = self.claim()
                self.age(audit.id, 100, spawned_age=10)
                if status == 'unknown':
                    audit.complete('unknown', outcome='cancelled')
                for pid, ssh in (('p1', self.ssh), ('p2', alias)):
                    specs = [(pid, ssh['id'], 'mysql.service', None)]
                    for transactional in (False, True):
                        conn = self.store._transaction() if transactional else None
                        try:
                            with self.assertRaises(remote_actions.RemoteActionRefusal):
                                remote_cluster_actions._check_no_topology_pending(self.workspace, None, specs, conn)
                            with self.assertRaisesRegex(ValueError, 'recording'):
                                cluster_recovery._remote_pending({'node': pid}, self.workspace, conn)
                        finally:
                            if conn is not None:
                                conn.execute('ROLLBACK')
                                conn.close()
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    remote_actions.acknowledge({'connection': self._conn_dict(), 'profile_id': 'p1'}, self.workspace)
                self.assertEqual(caught.exception.code, 'too_soon')
                self.age(audit.id, 300, spawned_age=81)
                for transactional in (False, True):
                    conn = self.store._transaction() if transactional else None
                    try:
                        self.assertEqual(list(remote_actions._pending_rows('p1', self.ssh['id'],
                                         'mysql.service', self.workspace, connection=conn)), [])
                        remote_cluster_actions._check_no_topology_pending(self.workspace, None, specs, conn)
                        cluster_recovery._remote_pending({'node': 'p1'}, self.workspace, conn)
                    finally:
                        if conn is not None:
                            conn.execute('ROLLBACK')
                            conn.close()
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    remote_actions.acknowledge({'connection': self._conn_dict(), 'profile_id': 'p1'}, self.workspace)
                self.assertEqual(caught.exception.code, 'no_pending')

    def test_q3_expired_trace_does_not_block_transactional_topology_claim(self):
        audit = self.claim()
        self.age(audit.id, remote_actions.TRACE_PRE_SPAWN_TIMEOUT + 1)
        cluster = dbops.AuditTrail(self.store, remote_actions.CLUSTER_OPERATION, 'ui', password='SHA256')
        remote_cluster_actions._claim_cluster_attempt(cluster, 'p1', self.ssh['id'], 'mysql.service',
            self.workspace, 'reviewed cluster command',
            {'profile_id': 'p1', 'ssh_id': self.ssh['id'], 'unit': 'mysql.service',
             'host_key_fingerprint': self.host_fp}, {}, group_name='cluster',
            member_specs=[('p1', self.ssh['id'], 'mysql.service', None)], topology_claim=True)
        self.assertIsNotNone(cluster.id)
        self.assertEqual(self.row(cluster.id)['target']['host_key_claims'],
                         remote_actions._host_key_claims(self.host_fp))


if __name__ == '__main__':
    unittest.main()
