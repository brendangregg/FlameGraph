"""Abuse regressions for SECFIX7-C: pending-claim host identity.

Covers findings 3, 4 and 5 from RR-SYSD:
- Finding 1 (RR-SYSD #3): older multi-key rows with host_key_claim and redacted
  host_key_fingerprint match untouched SSH records (expanded per-key claims) and
  claimants whose combined fingerprint hashes to host_key_claim.
- Finding 2 (RR-SYSD #4): retargeted SSH connections keep the fail-closed
  pending block, but acknowledge refuses to clear rows whose durable host keys
  are known and disjoint from the acknowledging target.
- Finding 3 (RR-SYSD #5): non-recording service and cluster claims block across
  alias and deleted-and-recreated SSH connections for the same unit (and for
  unit-less cluster recovery claims) in remote_actions, remote_cluster_actions
  and cluster_recovery._remote_pending.
"""
import datetime
import json
import os
from pathlib import Path
import unittest

from myflames import (
    cluster_recovery,
    dbops,
    remote_actions,
    remote_cluster_actions,
    remote_trace,
    ssh_connections,
)
from test_remote_service_actions import _fake_ssh_pubkey_line
from test_remote_trace import TraceHarness


class RemoteClaimsSecfix7Tests(TraceHarness):
    def _save_host(self, profile_id, host, port, kh_lines, unit='mysql.service', ssh_name=None):
        profile = self.store.save('profile', {
            'name': 'db-' + profile_id, 'host': host, 'port': port,
            'user': 'ops', 'type': 'production',
        }, profile_id, password='db-secret-value-42', remember=True)
        saved = ssh_connections.save(self.store, {'connection': {
            'name': ssh_name or ('SSH ' + profile_id),
            'host': host, 'port': 22, 'user': 'ops', 'auth': 'agent',
        }})['connection']
        ssh = ssh_connections.get(self.store, saved['id'])
        if kh_lines:
            path = Path(ssh['_known_hosts'])
            path.parent.mkdir(parents=True, exist_ok=True)
            existing = path.read_text(encoding='utf-8') if path.exists() else ''
            path.write_text(existing + ''.join(kh_lines), encoding='utf-8')
            os.chmod(path, 0o600)
        self.store.remote_access_save(profile_id, {'ssh_connection_id': ssh['id'], 'unit': unit})
        return profile, ssh

    def _claim(self, operation, profile_id, ssh, fingerprint, unit='mysql.service'):
        audit = dbops.AuditTrail(self.store, operation, 'ui')
        target = {
            'action': 'service_restart' if operation == remote_actions.OPERATION else 'record',
            'profile_id': profile_id,
            'ssh_id': ssh['id'],
            'unit': unit,
            'host_key_fingerprint': fingerprint,
            'kill_budget_s': 20,
            'spawned_at': None,
        }
        remote_actions._claim_attempt(
            audit, profile_id, ssh['id'], unit, self.workspace,
            'reviewed host command', target, {},
        )
        return audit

    def _age_row(self, audit_id, seconds=100000):
        old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds)).isoformat()
        conn = self.store._transaction()
        try:
            raw = conn.execute('SELECT target FROM audit WHERE id = ?', (audit_id,)).fetchone()
            target = json.loads(raw[0])
            target['spawned_at'] = old
            conn.execute('UPDATE audit SET attempted_at = ?, target = ? WHERE id = ?',
                         (old, json.dumps(target), audit_id))
            conn.execute('COMMIT')
        finally:
            conn.close()

    def _conn_for(self, profile_id):
        prof = self.store.get('profile', profile_id)
        return {
            'host': prof['host'],
            'port': prof['port'],
            'user': prof['user'],
            'profile_id': profile_id,
        }

    def test_finding1_legacy_multikey_redacted_row_blocks_untouched_and_deleted_ssh(self):
        line1, fp1 = _fake_ssh_pubkey_line('db1.example', seed=b'sf7-f1-key-1')
        line2, fp2 = _fake_ssh_pubkey_line('db1.example', seed=b'sf7-f1-key-2')
        line1_alias, fp1_alias = _fake_ssh_pubkey_line('10.0.0.11', seed=b'sf7-f1-key-1')
        line1_both, _ = _fake_ssh_pubkey_line('10.0.0.12', seed=b'sf7-f1-key-1')
        line2_both, _ = _fake_ssh_pubkey_line('10.0.0.12', seed=b'sf7-f1-key-2')
        line_other, fp_other = _fake_ssh_pubkey_line('retarget.example', seed=b'sf7-f1-other')
        self.assertEqual(fp1, fp1_alias)
        self.assertNotEqual(fp1, fp2)

        path = Path(self.ssh['_known_hosts'])
        path.write_text(line1 + line2 + line1_alias + line1_both + line2_both + line_other, encoding='utf-8')
        os.chmod(path, 0o600)

        _, ssh_alias_one = self._save_host('p_alias_one', '10.0.0.11', 3307, ())
        _, ssh_alias_both = self._save_host('p_alias_both', '10.0.0.12', 3308, ())

        fp_both = cluster_recovery._host_keys(self.ssh)['fingerprint']
        self.assertIn(', ', fp_both)
        combined_claim = cluster_recovery._hash(['remote_host_key', fp_both])

        # Legacy pre-b5f39653 audit row: single combined host_key_claim, no host_key_claims,
        # redacted host_key_fingerprint, untouched saved SSH record.
        legacy_target = {
            'profile_id': 'p1',
            'ssh_id': self.ssh['id'],
            'unit': 'mysql.service',
            'host_key_claim': combined_claim,
            'host_key_fingerprint': '[redacted]',
            'kill_budget_s': 20,
            'spawned_at': None,
        }
        legacy = dbops.AuditTrail(self.store, remote_trace.OPERATION, 'ui')
        legacy.attempt(['reviewed host command'], target=legacy_target)
        try:
            # 1. Untouched SSH record expands saved per-key claims so single-key alias is blocked.
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_rec:
                other = self._claim(remote_trace.OPERATION, 'p_alias_one', ssh_alias_one, fp1)
                other.complete('ok')
            self.assertEqual(caught_rec.exception.code, 'busy')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_topo:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-topo',
                    [('p_alias_one', ssh_alias_one['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_topo.exception.code, 'pending_audit')

            with self.assertRaises(ValueError):
                cluster_recovery._remote_pending({'node': 'p_alias_one'}, self.workspace)

            # 2. After retargeting original SSH to another host, unrelated host keys must NOT
            # be expanded into the legacy row, while a multi-key claimant whose combined
            # fingerprint hashes to host_key_claim is STILL blocked.
            ssh_connections.save(self.store, {'connection': {
                'id': self.ssh['id'], 'name': self.ssh['name'], 'host': 'retarget.example',
                'port': 22, 'user': self.ssh['user'], 'auth': self.ssh['auth'],
            }})
            row_claims_after_retarget = remote_actions._row_host_key_claims(
                self.workspace, legacy_target,
            )
            self.assertEqual(row_claims_after_retarget, {combined_claim})
            self.assertTrue(row_claims_after_retarget.isdisjoint(set(remote_actions._host_key_claims(fp_other))))

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_both_retarget:
                other = self._claim(remote_trace.OPERATION, 'p_alias_both', ssh_alias_both, fp_both)
                other.complete('ok')
            self.assertEqual(caught_both_retarget.exception.code, 'busy')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_topo_retarget:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-topo',
                    [('p_alias_both', ssh_alias_both['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_topo_retarget.exception.code, 'pending_audit')

            with self.assertRaises(ValueError):
                cluster_recovery._remote_pending({'node': 'p_alias_both'}, self.workspace)

            # 3. Same holds after deleting the original SSH record completely.
            ssh_connections.delete(self.store, self.ssh['id'])
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_both_deleted:
                other = self._claim(remote_trace.OPERATION, 'p_alias_both', ssh_alias_both, fp_both)
                other.complete('ok')
            self.assertEqual(caught_both_deleted.exception.code, 'busy')
        finally:
            legacy.complete('ok')

    def test_finding2_retargeted_ssh_keeps_block_and_refuses_cross_host_acknowledge(self):
        line_b, fp_b = _fake_ssh_pubkey_line('hostb.example', seed=b'sf7-f2-host-b')
        line_a_alias, fp_a_alias = _fake_ssh_pubkey_line('10.0.0.21', seed=b'test-key-1')
        self.assertEqual(self.host_fp, fp_a_alias)
        self.assertNotEqual(self.host_fp, fp_b)

        path = Path(self.ssh['_known_hosts'])
        path.write_text(path.read_text(encoding='utf-8') + line_b + line_a_alias, encoding='utf-8')
        os.chmod(path, 0o600)

        # Create a pending service_restart claim on hostA (p1 / self.ssh), aged past timeout.
        svc = self._claim(remote_actions.OPERATION, 'p1', self.ssh, self.host_fp, unit='mysql.service')
        self._age_row(svc.id)

        # Retarget self.ssh from hostA (db1.example) to hostB (hostb.example) and link pb to it.
        ssh_connections.save(self.store, {'connection': {
            'id': self.ssh['id'], 'name': self.ssh['name'], 'host': 'hostb.example',
            'port': 22, 'user': self.ssh['user'], 'auth': self.ssh['auth'],
        }})
        self.store.save('profile', {
            'name': 'db-hostb', 'host': 'hostb.example', 'port': 3306,
            'user': 'ops', 'type': 'production',
        }, 'pb', password='db-secret-value-42', remember=True)
        self.store.remote_access_save('pb', {'ssh_connection_id': self.ssh['id'], 'unit': 'mysql.service'})

        # 1. Fail-closed block by ssh_id + unit is preserved for both per-host and topology checks.
        pending_ids = [r['id'] for r in remote_actions._pending_rows(
            'pb', self.ssh['id'], 'mysql.service', self.workspace)]
        self.assertEqual(pending_ids, [svc.id])
        topo_ids = [r['id'] for r in remote_cluster_actions._topology_pending_rows(
            self.workspace, 'topo-b', [('pb', self.ssh['id'], 'mysql.service', None)])]
        self.assertEqual(topo_ids, [svc.id])

        # 2. acknowledge from pb (now pinning hostB's key) MUST refuse and leave hostA's row pending.
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_ack:
            remote_actions.acknowledge({'connection': self._conn_for('pb'), 'profile_id': 'pb'}, self.workspace)
        self.assertEqual(caught_ack.exception.code, 'host_key_mismatch')
        self.assertIn('host key', str(caught_ack.exception).lower())
        row = self.store.audit_records(record_id=svc.id)[0]
        self.assertEqual(row['status'], 'pending')

        # 3. Legitimate acknowledge from an alias pinning hostA's key succeeds after timeout.
        _, _ssh_a_alias = self._save_host('p_a_alias', '10.0.0.21', 3309, (), unit='mysql.service')
        acked = remote_actions.acknowledge(
            {'connection': self._conn_for('p_a_alias'), 'profile_id': 'p_a_alias'}, self.workspace,
        )
        self.assertEqual(acked, {'acknowledged': True, 'audit_id': svc.id})
        self.assertEqual(self.store.audit_records(record_id=svc.id)[0]['status'], 'unknown')

        # 4. Legacy row without any durable host-key identity keeps today's acknowledge behavior.
        legacy = dbops.AuditTrail(self.store, remote_actions.OPERATION, 'ui')
        legacy.attempt(['reviewed host command'], target={
            'action': 'service_restart',
            'profile_id': 'pb',
            'ssh_id': self.ssh['id'],
            'unit': 'mysql.service',
            'host_key_fingerprint': '[redacted]',
            'spawned_at': None,
        })
        self._age_row(legacy.id)
        legacy_ack = remote_actions.acknowledge(
            {'connection': self._conn_for('pb'), 'profile_id': 'pb'}, self.workspace,
        )
        self.assertEqual(legacy_ack, {'acknowledged': True, 'audit_id': legacy.id})

    def test_finding2_retargeted_member_ssh_cannot_acknowledge_topology_claim(self):
        line_p2, fp_p2 = _fake_ssh_pubkey_line('db2.example', seed=b'sf7-f2-peer-2')
        line_b, fp_b = _fake_ssh_pubkey_line('hostb.example', seed=b'sf7-f2-host-b2')
        self.assertNotEqual(fp_p2, fp_b)

        _, ssh_p2 = self._save_host('p2', 'db2.example', 3307, (line_p2, line_b), unit='mariadb.service')
        p1_link = self.store.remote_access_get('p1')
        self.store.remote_access_save(
            'p1', {'ssh_connection_id': self.ssh['id'], 'unit': 'mariadb.service'},
            expect_revision=p1_link['revision'],
        )

        specs = [
            ('p1', self.ssh['id'], 'mariadb.service', None),
            ('p2', ssh_p2['id'], 'mariadb.service', None),
        ]
        boot = dbops.AuditTrail(self.store, remote_actions.CLUSTER_OPERATION, 'ui')
        remote_cluster_actions._claim_cluster_attempt(
            boot, 'p1', self.ssh['id'], 'mariadb.service', self.workspace,
            'sudo -n -- galera_new_cluster',
            {
                'action': 'galera_bootstrap',
                'profile_id': 'p1',
                'ssh_id': self.ssh['id'],
                'unit': 'mariadb.service',
                'host_key_fingerprint': self.host_fp,
            },
            {},
            group_name='galera-sf7',
            member_specs=specs,
            topology_claim=True,
        )
        self._age_row(boot.id)

        # Retarget p2's SSH connection to unrelated hostB and link pb to it.
        ssh_connections.save(self.store, {'connection': {
            'id': ssh_p2['id'], 'name': ssh_p2['name'], 'host': 'hostb.example',
            'port': 22, 'user': ssh_p2['user'], 'auth': ssh_p2['auth'],
        }})
        self.store.save('profile', {
            'name': 'db-hostb', 'host': 'hostb.example', 'port': 3308,
            'user': 'ops', 'type': 'production',
        }, 'pb', password='db-secret-value-42', remember=True)
        self.store.remote_access_save('pb', {'ssh_connection_id': ssh_p2['id'], 'unit': 'mariadb.service'})

        try:
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                remote_actions.acknowledge({'connection': self._conn_for('pb'), 'profile_id': 'pb'}, self.workspace)
            self.assertEqual(caught.exception.code, 'host_key_mismatch')
            self.assertEqual(self.store.audit_records(record_id=boot.id)[0]['status'], 'pending')
        finally:
            boot.complete('ok')

    def test_finding3_service_and_cluster_claims_block_alias_and_recreated_ssh(self):
        line_alias, fp_alias = _fake_ssh_pubkey_line('10.0.0.30', seed=b'test-key-1')
        self.assertEqual(self.host_fp, fp_alias)

        _, ssh_alias = self._save_host('p_alias', '10.0.0.30', 3307, (line_alias,), unit='mysql.service')

        # 1. Pending service_restart on p1/self.ssh/mysql.service.
        svc = self._claim(remote_actions.OPERATION, 'p1', self.ssh, self.host_fp, unit='mysql.service')
        try:
            # 1a. Alias SSH connection on same host + same unit is blocked across all three readers.
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_alias:
                other = self._claim(remote_actions.OPERATION, 'p_alias', ssh_alias, fp_alias, unit='mysql.service')
                other.complete('ok')
            self.assertEqual(caught_alias.exception.code, 'pending_audit')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_topo_alias:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-sf7',
                    [('p_alias', ssh_alias['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_topo_alias.exception.code, 'pending_audit')

            with self.assertRaises(ValueError):
                cluster_recovery._remote_pending({'node': 'p_alias'}, self.workspace)

            # 1b. Different unit on the same host is NOT blocked by a service claim.
            other_unit_claim = self._claim(
                remote_actions.OPERATION, 'p_alias', ssh_alias, fp_alias, unit='mysql-other.service',
            )
            other_unit_claim.complete('ok')

            # 1c. Delete original SSH connection and recreate with the same name/host (new id).
            old_name = self.ssh['name']
            ssh_connections.delete(self.store, self.ssh['id'])
            _, ssh_recreated = self._save_host(
                'p_recreated', 'db1.example', 3308, (), unit='mysql.service', ssh_name=old_name,
            )
            self.assertNotEqual(ssh_recreated['id'], self.ssh['id'])

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_recreated:
                other = self._claim(
                    remote_actions.OPERATION, 'p_recreated', ssh_recreated, self.host_fp, unit='mysql.service',
                )
                other.complete('ok')
            self.assertEqual(caught_recreated.exception.code, 'pending_audit')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_topo_rec:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-sf7',
                    [('p_recreated', ssh_recreated['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_topo_rec.exception.code, 'pending_audit')

            with self.assertRaises(ValueError):
                cluster_recovery._remote_pending({'node': 'p_recreated'}, self.workspace)
        finally:
            svc.complete('ok')

        # 2. Unit-less cluster_recovery claim blocks service_restart and topology checks on alias.
        rec_audit = dbops.AuditTrail(self.store, cluster_recovery.OPERATION, 'ui')
        cluster_recovery._claim_attempt(
            rec_audit, {}, {'node': 'p_recreated'}, self.workspace,
            'sudo -n -- galera_new_cluster',
            {'node': 'p_recreated', 'ssh_id': ssh_recreated['id'], 'host_key_fingerprint': self.host_fp},
            {},
        )
        try:
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_rec_svc:
                other = self._claim(remote_actions.OPERATION, 'p_alias', ssh_alias, fp_alias, unit='mysql.service')
                other.complete('ok')
            self.assertEqual(caught_rec_svc.exception.code, 'pending_audit')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_rec_topo:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-sf7',
                    [('p_alias', ssh_alias['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_rec_topo.exception.code, 'pending_audit')
        finally:
            rec_audit.complete('ok')

        # 3. Topology CLUSTER_OPERATION claim blocks service_restart, topology and _remote_pending on peer alias.
        line_p2, fp_p2 = _fake_ssh_pubkey_line('db2.example', seed=b'sf7-f3-peer-2')
        line_p2_alias, fp_p2_alias = _fake_ssh_pubkey_line('10.0.0.32', seed=b'sf7-f3-peer-2')
        self.assertEqual(fp_p2, fp_p2_alias)
        _, ssh_p2 = self._save_host('p2_f3', 'db2.example', 3310, (line_p2, line_p2_alias), unit='mysql.service')
        _, ssh_p2_alias = self._save_host('p2_f3_alias', '10.0.0.32', 3311, (), unit='mysql.service')

        boot = dbops.AuditTrail(self.store, remote_actions.CLUSTER_OPERATION, 'ui')
        remote_cluster_actions._claim_cluster_attempt(
            boot, 'p_recreated', ssh_recreated['id'], 'mysql.service', self.workspace,
            'sudo -n -- galera_new_cluster',
            {
                'action': 'galera_bootstrap',
                'profile_id': 'p_recreated',
                'ssh_id': ssh_recreated['id'],
                'unit': 'mysql.service',
                'host_key_fingerprint': self.host_fp,
            },
            {},
            group_name='galera-sf7-f3',
            member_specs=[
                ('p_recreated', ssh_recreated['id'], 'mysql.service', None),
                ('p2_f3', ssh_p2['id'], 'mysql.service', None),
            ],
            topology_claim=True,
        )
        try:
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_peer_svc:
                other = self._claim(
                    remote_actions.OPERATION, 'p2_f3_alias', ssh_p2_alias, fp_p2_alias, unit='mysql.service',
                )
                other.complete('ok')
            self.assertEqual(caught_peer_svc.exception.code, 'pending_audit')

            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught_peer_topo:
                remote_cluster_actions._check_no_topology_pending(
                    self.workspace, 'galera-sf7-other',
                    [('p2_f3_alias', ssh_p2_alias['id'], 'mysql.service', None)],
                )
            self.assertEqual(caught_peer_topo.exception.code, 'pending_audit')

            with self.assertRaises(ValueError):
                cluster_recovery._remote_pending({'node': 'p2_f3_alias'}, self.workspace)
        finally:
            boot.complete('ok')


if __name__ == '__main__':
    unittest.main()
