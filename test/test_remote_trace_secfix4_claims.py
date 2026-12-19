"""Abuse regressions for SECFIX4-B: per-key host-key claims, all claim kinds, clock-safe expiry.

Covers findings 3 to 7 from SEC-RR2:
- Finding 3: backward wall-clock step between attempted_at and spawned_at.
- Finding 4: Recovery advisor claims persist host-key claims across SSH deletion/retargeting.
- Finding 5: topology claims persist member_host_key_claims so peer aliases are blocked.
- Finding 6: per-key host-key identities match overlapping multi-key known_hosts aliases.
- Finding 7: redacted or malformed legacy fingerprints never become claim identities.
"""
import datetime
import json
import os
from pathlib import Path
import unittest
from unittest import mock

from myflames import (
    cluster_recovery,
    dbops,
    remote_actions,
    remote_cluster_actions,
    remote_trace,
    ssh_connections,
)
import test_cluster_recovery_api
from test_remote_service_actions import _fake_ssh_pubkey_line
from test_remote_trace import TraceHarness


class RemoteTraceSecfix4ClaimsTests(TraceHarness):
    def _save_host(self, profile_id, host, port, kh_lines):
        profile = self.store.save('profile', {
            'name': 'db-' + profile_id, 'host': host, 'port': port,
            'user': 'ops', 'type': 'production',
        }, profile_id, password='db-secret-value-42', remember=True)
        saved = ssh_connections.save(self.store, {'connection': {
            'name': 'SSH ' + profile_id, 'host': host, 'port': 22, 'user': 'ops', 'auth': 'agent',
        }})['connection']
        ssh = ssh_connections.get(self.store, saved['id'])
        path = Path(ssh['_known_hosts'])
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = path.read_text(encoding='utf-8') if path.exists() else ''
        path.write_text(existing + ''.join(kh_lines), encoding='utf-8')
        os.chmod(path, 0o600)
        self.store.remote_access_save(profile_id, {'ssh_connection_id': ssh['id'], 'unit': 'mysql.service'})
        return profile, ssh

    def _claim(self, operation, profile_id, ssh, fingerprint, password=None):
        audit = dbops.AuditTrail(self.store, operation, 'ui', password=password)
        target = {
            'profile_id': profile_id,
            'ssh_id': ssh['id'],
            'unit': 'mysql.service',
            'host_key_fingerprint': fingerprint,
            'kill_budget_s': 20,
            'spawned_at': None,
        }
        remote_actions._claim_attempt(
            audit, profile_id, ssh['id'], 'mysql.service', self.workspace,
            'reviewed host command', target, {},
        )
        return audit

    def _row(self, audit_id):
        return self.store.audit_records(record_id=audit_id)[0]

    def _set_times(self, audit_id, attempted_at, spawned_at):
        target = self._row(audit_id)['target']
        target['spawned_at'] = spawned_at
        conn = self.store._transaction()
        try:
            conn.execute('UPDATE audit SET attempted_at = ?, target = ? WHERE id = ?',
                         (attempted_at, json.dumps(target), audit_id))
            conn.execute('COMMIT')
        finally:
            conn.close()

    def test_older_rows_keep_their_own_identity_after_ssh_retarget_and_delete(self):
        # SEC-RR3: a row without host_key_claims used the saved SSH record
        # first, so retargeting or deleting that record dropped its identity.
        line_a, fp_a = _fake_ssh_pubkey_line('legacy.example', seed=b'legacy-host-a')
        line_alias, fp_alias = _fake_ssh_pubkey_line('10.0.0.20', seed=b'legacy-host-a')
        line_b, _fp_b = _fake_ssh_pubkey_line('retarget.example', seed=b'legacy-host-b')
        self.assertEqual(fp_a, fp_alias)
        _, alias_ssh = self._save_host('p2', '10.0.0.20', 3307, (line_alias, line_b))
        cases = (
            ('stored fingerprint', {'host_key_fingerprint': fp_a}),
            ('single digest, redacted fingerprint',
             {'host_key_claim': cluster_recovery._hash(['remote_host_key', fp_a]),
              'host_key_fingerprint': '[redacted]'}),
        )
        n = 0
        for label, identity in cases:
            for change in ('retarget', 'delete'):
                n += 1
                with self.subTest(label, change=change):
                    pid = 'p%d' % (10 + n)
                    _, legacy_ssh = self._save_host(pid, 'legacy.example', 3300 + n, (line_a,))
                    target = {'profile_id': pid, 'ssh_id': legacy_ssh['id'], 'unit': 'mysql.service',
                              'kill_budget_s': 20, 'spawned_at': None}
                    target.update(identity)
                    older = dbops.AuditTrail(self.store, remote_trace.OPERATION, 'ui')
                    older.attempt(['reviewed host command'], target=target)
                    if change == 'retarget':
                        ssh_connections.save(self.store, {'connection': {
                            'id': legacy_ssh['id'], 'name': legacy_ssh['name'], 'host': 'retarget.example',
                            'port': 22, 'user': legacy_ssh['user'], 'auth': legacy_ssh['auth'],
                        }})
                    else:
                        ssh_connections.delete(self.store, legacy_ssh['id'])
                    try:
                        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                            other = self._claim(remote_trace.OPERATION, 'p2', alias_ssh, fp_alias)
                            other.complete('ok')
                        self.assertEqual(caught.exception.code, 'busy')
                    finally:
                        older.complete('ok')

    def test_finding6_multikey_alias_overlap_blocks_durable_and_inmemory_claims(self):
        line1_a, fp1 = _fake_ssh_pubkey_line('db1.example', seed=b'host-a-key-1')
        line2_a, fp2 = _fake_ssh_pubkey_line('db1.example', seed=b'host-a-key-2')
        line1_alias, fp1_alias = _fake_ssh_pubkey_line('10.0.0.10', seed=b'host-a-key-1')
        _line3, fp3 = _fake_ssh_pubkey_line('10.0.0.99', seed=b'host-other-key')
        self.assertEqual(fp1, fp1_alias)
        self.assertNotEqual(fp1, fp2)

        path = Path(self.ssh['_known_hosts'])
        path.write_text(line1_a + line2_a + line1_alias, encoding='utf-8')
        os.chmod(path, 0o600)
        _, alias_ssh = self._save_host('p2', '10.0.0.10', 3307, ())

        fp_both = cluster_recovery._host_keys(self.ssh)['fingerprint']
        fp_one = cluster_recovery._host_keys(alias_ssh)['fingerprint']
        self.assertIn(', ', fp_both)
        self.assertEqual(fp_one, fp1)

        # Durable recording claim on (k1, k2) blocks recording and service action on (k1).
        rec = self._claim(remote_trace.OPERATION, 'p1', self.ssh, fp_both)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_rec:
            self._claim(remote_trace.OPERATION, 'p2', alias_ssh, fp_one)
        self.assertEqual(caught_rec.exception.code, 'busy')
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_svc:
            self._claim(remote_actions.OPERATION, 'p2', alias_ssh, fp_one)
        self.assertEqual(caught_svc.exception.code, 'pending_audit')
        rec.complete('ok')

        # Durable service claim on (k1, k2) blocks recording on (k1).
        svc = self._claim(remote_actions.OPERATION, 'p1', self.ssh, fp_both)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_svc_rec:
            self._claim(remote_trace.OPERATION, 'p2', alias_ssh, fp_one)
        self.assertEqual(caught_svc_rec.exception.code, 'pending_audit')
        svc.complete('ok')

        # Reverse direction: recording on (k1) blocks recording on (k1, k2).
        rec_one = self._claim(remote_trace.OPERATION, 'p2', alias_ssh, fp_one)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_rev:
            self._claim(remote_trace.OPERATION, 'p1', self.ssh, fp_both)
        self.assertEqual(caught_rev.exception.code, 'busy')
        rec_one.complete('ok')

        # In-memory _busy_until matches by per-key intersection in both directions.
        with remote_trace._LOCK:
            remote_trace._BUSY[('db1.example', 22)] = {
                'active': True, 'until': 0, 'wall_until': 12345.0, 'fingerprint': fp_both,
            }
        try:
            self.assertEqual(remote_trace._busy_until(('10.0.0.10', 22), fp_one), 12345.0)
            self.assertIsNone(remote_trace._busy_until(('10.0.0.99', 22), fp3))
            self.assertIsNone(remote_trace._busy_until(('10.0.0.99', 22), '[redacted]'))
        finally:
            with remote_trace._LOCK:
                remote_trace._BUSY.clear()

    def test_finding7_redacted_legacy_fingerprint_gives_no_identity(self):
        # Legacy audit row with redacted/malformed fingerprint and no saved SSH record.
        for bad in ('[redacted]', '[redacted]:abc123', 'SHA256:short', 'SHA256:' + 'A' * 43 + '=',
                    'not-a-fingerprint', '', None):
            with self.subTest(fingerprint=bad):
                self.assertEqual(remote_actions._host_key_claims(bad), [])
                self.assertEqual(
                    remote_actions._row_host_key_claims(
                        self.workspace, {'ssh_id': 'deleted-ssh', 'host_key_fingerprint': bad},
                    ),
                    set(),
                )
        # Partially redacted legacy string ignores [redacted] and keeps only valid SHA256 keys.
        self.assertEqual(
            remote_actions._host_key_claims('%s, [redacted]' % self.host_fp),
            remote_actions._host_key_claims(self.host_fp),
        )
        # Legacy row with redacted fingerprint still falls back to saved SSH record when present.
        self.assertEqual(
            remote_actions._row_host_key_claims(
                self.workspace, {'ssh_id': self.ssh['id'], 'host_key_fingerprint': '[redacted]'},
            ),
            set(remote_actions._host_key_claims(self.host_fp)),
        )

    def test_finding5_topology_claim_blocks_recording_on_peer_alias(self):
        line_p2_a, fp_p2_a = _fake_ssh_pubkey_line('db2.example', seed=b'peer-2-key-a')
        line_p2_b, fp_p2_b = _fake_ssh_pubkey_line('db2.example', seed=b'peer-2-key-b')
        line_alias, fp_alias = _fake_ssh_pubkey_line('10.0.0.22', seed=b'peer-2-key-a')
        self.assertEqual(fp_p2_a, fp_alias)
        self.assertNotEqual(self.host_fp, fp_p2_a)

        _, ssh_p2 = self._save_host('p2', 'db2.example', 3307, (line_p2_a, line_p2_b))
        _, ssh_p2_alias = self._save_host('p2_alias', '10.0.0.22', 3308, (line_alias,))

        specs = [
            ('p1', self.ssh['id'], 'mysql.service', None),
            ('p2', ssh_p2['id'], 'mysql.service', None),
        ]
        bootstrap = dbops.AuditTrail(self.store, remote_actions.CLUSTER_OPERATION, 'ui', password='SHA256')
        remote_cluster_actions._claim_cluster_attempt(
            bootstrap, 'p1', self.ssh['id'], 'mysql.service', self.workspace,
            'sudo -n -- galera_new_cluster',
            {
                'action': 'galera_bootstrap',
                'profile_id': 'p1',
                'ssh_id': self.ssh['id'],
                'unit': 'mysql.service',
                'host_key_fingerprint': self.host_fp,
            },
            {},
            group_name='galera-topo',
            member_specs=specs,
            topology_claim=True,
        )
        # Recording on p2's alias (overlapping single key) must be refused.
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._claim(remote_trace.OPERATION, 'p2_alias', ssh_p2_alias, fp_alias)
        self.assertEqual(caught.exception.code, 'pending_audit')

        row = self._row(bootstrap.id)
        expected_member_claims = sorted(
            set(remote_actions._host_key_claims(self.host_fp))
            | set(remote_actions._host_key_claims('%s, %s' % (fp_p2_a, fp_p2_b)))
        )
        self.assertEqual(row['target'].get('member_host_key_claims'), expected_member_claims)

        # Still refused even if p2's saved SSH connection is deleted while bootstrap is pending.
        ssh_connections.delete(self.store, ssh_p2['id'])
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_deleted:
            self._claim(remote_trace.OPERATION, 'p2_alias', ssh_p2_alias, fp_alias)
        self.assertEqual(caught_deleted.exception.code, 'pending_audit')
        bootstrap.complete('ok')

        # Symmetric direction: recording on p2_alias blocks topology check on [p1, p2].
        _, ssh_p2_new = self._save_host('p2_new', 'db2.example', 3307, ())
        specs_new = [
            ('p1', self.ssh['id'], 'mysql.service', None),
            ('p2_new', ssh_p2_new['id'], 'mysql.service', None),
        ]
        rec = self._claim(remote_trace.OPERATION, 'p2_alias', ssh_p2_alias, fp_alias)
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_topo:
            remote_cluster_actions._check_no_topology_pending(self.workspace, 'galera-topo', specs_new)
        self.assertEqual(caught_topo.exception.code, 'pending_audit')
        rec.complete('ok')

        # Legacy topology row without member_host_key_claims falls back to member_ssh_units.
        legacy_target = {
            'profile_id': 'p1',
            'ssh_id': self.ssh['id'],
            'unit': 'mysql.service',
            'member_ssh_units': [[self.ssh['id'], 'mysql.service'], [ssh_p2_new['id'], 'mysql.service']],
        }
        self.assertTrue(
            set(remote_actions._host_key_claims(fp_alias)).intersection(
                remote_actions._row_host_key_claims(self.workspace, legacy_target, include_members=True)
            )
        )

    def test_finding3_backward_clock_step_clamps_spawn_and_expires_after_wait(self):
        # 1. _trace_record_spawn never writes a spawned_at earlier than attempted_at.
        clamped = self._claim(remote_trace.OPERATION, 'p1', self.ssh, self.host_fp)
        created_dt = datetime.datetime.fromisoformat(self._row(clamped.id)['attempted_at'].replace('Z', '+00:00'))
        earlier_iso = (created_dt - datetime.timedelta(seconds=5)).isoformat()
        conn = remote_actions._trace_prepare_spawn(clamped)
        try:
            with mock.patch.object(remote_actions, '_now_iso', return_value=earlier_iso):
                remote_actions._trace_record_spawn(clamped, conn)
        finally:
            conn.close()
        spawned_dt = datetime.datetime.fromisoformat(
            self._row(clamped.id)['target']['spawned_at'].replace('Z', '+00:00')
        )
        self.assertGreaterEqual(spawned_dt, created_dt)
        clamped.complete('ok')

        # 2. A stored row with spawned_at = attempted_at - 1 ms expires after wait from max(attempted_at, spawned_at),
        # and acknowledge still returns too_soon while live and no_pending once expired.
        for status in ('pending', 'unknown'):
            with self.subTest(status=status):
                audit = self._claim(remote_trace.OPERATION, 'p1', self.ssh, self.host_fp)
                now = datetime.datetime.now(datetime.timezone.utc)
                created_live = now - datetime.timedelta(seconds=10)
                spawned_live = created_live - datetime.timedelta(milliseconds=1)
                self._set_times(audit.id, created_live.isoformat(), spawned_live.isoformat())
                if status == 'unknown':
                    audit.complete('unknown', outcome='cancelled')

                row = self._row(audit.id)
                wait = row['target']['kill_budget_s'] + cluster_recovery.PENDING_MARGIN
                # Measured from max(attempted_at, spawned_at) == created_live, not spawned_live.
                self.assertFalse(remote_actions._trace_claim_expired(
                    row, now=created_live + datetime.timedelta(seconds=wait) - datetime.timedelta(microseconds=500)))
                self.assertTrue(remote_actions._trace_claim_expired(
                    row, now=created_live + datetime.timedelta(seconds=wait)))

                # Live claim blocks and acknowledge says too_soon.
                self.assertEqual(
                    len(list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace))), 1)
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_live:
                    remote_actions.acknowledge({'connection': self._conn_dict(), 'profile_id': 'p1'}, self.workspace)
                self.assertEqual(caught_live.exception.code, 'too_soon')

                # After wait passes, claim expires and acknowledge says no_pending.
                created_old = now - datetime.timedelta(seconds=wait + 1)
                spawned_old = created_old - datetime.timedelta(milliseconds=1)
                self._set_times(audit.id, created_old.isoformat(), spawned_old.isoformat())
                self.assertEqual(
                    list(remote_actions._pending_rows('p1', self.ssh['id'], 'mysql.service', self.workspace)), [])
                with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_exp:
                    remote_actions.acknowledge({'connection': self._conn_dict(), 'profile_id': 'p1'}, self.workspace)
                self.assertEqual(caught_exp.exception.code, 'no_pending')

        # 3. Malformed or naive timestamps still never release a claim.
        far_future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
        for bad_attempted, bad_spawned in (
            ('2020-01-01T00:00:00', '2020-01-01T00:00:01+00:00'),
            ('2020-01-01T00:00:00+00:00', '2020-01-01T00:00:01'),
            ('not-a-timestamp', '2020-01-01T00:00:01+00:00'),
            ('2020-01-01T00:00:00+00:00', 'not-a-timestamp'),
            ('', None),
            ('2020-01-01T00:00:00+00:00', 123),
        ):
            with self.subTest(attempted=bad_attempted, spawned=bad_spawned):
                bad_row = {
                    'operation': remote_actions.TRACE_OPERATION,
                    'attempted_at': bad_attempted,
                    'target': {'kill_budget_s': 20, 'spawned_at': bad_spawned},
                }
                self.assertFalse(remote_actions._trace_claim_expired(bad_row, now=far_future))


class RecoveryAdvisorHostKeyClaimTests(unittest.TestCase):
    def test_finding4_recovery_advisor_claim_blocks_alias_after_ssh_deleted_or_retargeted(self):
        class _Harness(test_cluster_recovery_api.ClusterRecoveryAPITests):
            def runTest(self):
                pass

        h = _Harness()
        h.setUp()
        self.addCleanup(h.doCleanups)

        report = h.prepare_stopped()
        h.enable_runs()
        node_name = h.names[0]
        ssh1 = ssh_connections.get(h.store, h.ssh_records[node_name]['id'])
        fp1 = cluster_recovery._host_keys(ssh1)['fingerprint']

        # Build an alias saved profile + SSH connection pinning the same host key.
        h.store.save('profile', {
            'name': 'alias-node', 'host': '10.0.0.88', 'port': 3307, 'user': 'ops', 'type': 'development',
        }, 'p_alias', password='db-secret-value-42', remember=True)
        saved_alias = ssh_connections.save(h.store, {'connection': {
            'name': 'Alias SSH', 'host': '10.0.0.88', 'port': 22, 'user': 'ops', 'auth': 'agent',
        }})['connection']
        ssh2 = ssh_connections.get(h.store, saved_alias['id'])
        kh_path = Path(ssh1['_known_hosts'])
        raw_lines = [line for line in kh_path.read_text(encoding='utf-8').splitlines()
                     if line.startswith(ssh1['host'] + ' ')]
        self.assertTrue(raw_lines)
        alias_lines = ['10.0.0.88 ' + line.split(' ', 1)[1] for line in raw_lines]
        other_line, _other_fp = _fake_ssh_pubkey_line('retargeted.example', seed=b'retargeted-host')
        kh_path.write_text(kh_path.read_text(encoding='utf-8') + '\n' + '\n'.join(alias_lines) + '\n' + other_line,
                           encoding='utf-8')
        os.chmod(kh_path, 0o600)
        self.assertEqual(cluster_recovery._host_keys(ssh2)['fingerprint'], fp1)

        checked = {'retargeted': False, 'deleted': False}

        def runner(*args, **kwargs):
            kwargs['on_spawn']()
            # Pending Recovery advisor claim is now in SQLite.
            pending = h.store.audit_records(status='pending')
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]['target'].get('host_key_claims'), remote_actions._host_key_claims(fp1))
            # 1. Retarget ssh1 to a different host key -> recording on ssh2 must still be refused.
            ssh_connections.save(h.store, {'connection': {
                'id': ssh1['id'], 'name': ssh1['name'], 'host': 'retargeted.example',
                'port': 22, 'user': ssh1['user'], 'auth': ssh1['auth'],
            }})
            audit_retarget = dbops.AuditTrail(h.store, remote_trace.OPERATION, 'ui')
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_retarget:
                remote_actions._claim_attempt(
                    audit_retarget, 'p_alias', ssh2['id'], 'mysql.service', h.workspace,
                    'sudo -n -- /usr/bin/bpftrace -f json -',
                    {'profile_id': 'p_alias', 'ssh_id': ssh2['id'], 'unit': 'mysql.service',
                     'host_key_fingerprint': fp1, 'kill_budget_s': 20, 'spawned_at': None},
                    {},
                )
            self.assertEqual(caught_retarget.exception.code, 'pending_audit')
            checked['retargeted'] = True

            # 2. Delete ssh1 completely -> recording on ssh2 must still be refused.
            ssh_connections.delete(h.store, ssh1['id'])
            audit_deleted = dbops.AuditTrail(h.store, remote_trace.OPERATION, 'ui')
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_deleted:
                remote_actions._claim_attempt(
                    audit_deleted, 'p_alias', ssh2['id'], 'mysql.service', h.workspace,
                    'sudo -n -- /usr/bin/bpftrace -f json -',
                    {'profile_id': 'p_alias', 'ssh_id': ssh2['id'], 'unit': 'mysql.service',
                     'host_key_fingerprint': fp1, 'kill_budget_s': 20, 'spawned_at': None},
                    {},
                )
            self.assertEqual(caught_deleted.exception.code, 'pending_audit')
            checked['deleted'] = True
            return dict(exit_code=1, outcome='error', output='', truncated=False, reason=None)

        with h.transport():
            review = h.review(report, node_name)
            with h.host_run(side_effect=runner, spawned=False):
                h.run_review(report, node_name, review)
        self.assertTrue(checked['retargeted'])
        self.assertTrue(checked['deleted'])


if __name__ == '__main__':
    unittest.main()
