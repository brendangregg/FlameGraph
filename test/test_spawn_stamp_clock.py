"""A backward clock step never stores a spawn time before the claim's creation.

Acknowledgement rejects a spawn time earlier than attempted_at as invalid
(fail closed), so such a row could never be acknowledged and would block the
host for good. Every writer clamps the stamp to the claim's own creation time.
"""
import datetime
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from myflames import cluster_recovery, dbops, remote_actions
from myflames.workspace_store import WorkspaceStore


class SpawnStampClockTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        patcher = mock.patch.dict(os.environ, {'HOME': self.root, 'USERPROFILE': self.root,
                                               'MYFLAMES_SECRET_BACKEND': 'vault'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = WorkspaceStore(os.path.join(self.root, 'workspace.sqlite3'))
        # The claim was created "in the future": the wall clock stepped back
        # between the claim and the spawn.
        self.created = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30)

    def _pending(self, operation, target):
        audit = dbops.AuditTrail(self.store, operation, 'ui')
        with mock.patch.object(dbops, '_now', return_value=self.created.isoformat()):
            audit.attempt(['reviewed host command'], target=target)
        return audit

    def _spawned_at(self, audit):
        row = self.store.audit_records(record_id=audit.id)[0]
        return datetime.datetime.fromisoformat(row['target']['spawned_at'])

    def test_helper_clamps_to_creation_and_ignores_bad_input(self):
        self.assertEqual(datetime.datetime.fromisoformat(cluster_recovery._spawn_stamp(self.created.isoformat())),
                         self.created)
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        self.assertGreater(datetime.datetime.fromisoformat(cluster_recovery._spawn_stamp(past.isoformat())), past)
        for bad in (None, '', 'not-a-time', '2026-01-01T00:00:00', 5):
            with self.subTest(attempted_at=bad):
                stamp = datetime.datetime.fromisoformat(cluster_recovery._spawn_stamp(bad))
                self.assertIsNotNone(stamp.utcoffset())

    def test_service_action_spawn_never_precedes_its_claim(self):
        audit = self._pending(remote_actions.OPERATION, {'action': 'service_restart', 'spawned_at': None})
        remote_actions._record_spawn(audit)
        self.assertGreaterEqual(self._spawned_at(audit), self.created)

    def test_recovery_advisor_spawn_never_precedes_its_claim(self):
        audit = self._pending(cluster_recovery.OPERATION, {'node': 'p1'})
        cluster_recovery._record_spawn(audit)
        self.assertGreaterEqual(self._spawned_at(audit), self.created)

    def test_recording_spawn_never_precedes_its_claim(self):
        audit = self._pending(remote_actions.TRACE_OPERATION, {'spawned_at': None, 'kill_budget_s': 20})
        conn = self.store._transaction()
        try:
            remote_actions._trace_record_spawn(audit, conn)
        finally:
            conn.close()
        self.assertGreaterEqual(self._spawned_at(audit), self.created)


if __name__ == '__main__':
    unittest.main()
