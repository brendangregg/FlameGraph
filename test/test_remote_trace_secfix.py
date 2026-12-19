"""Security gate abuse-case tests for myflames.remote_trace (S1, S3, S4)."""
import copy
import datetime
import json
import threading
import unittest
from unittest import mock

from myflames import galera_host, health, remote_actions, remote_trace, waits
from myflames.connector import ConnectorError
from test_remote_service_actions import _fake_ssh_pubkey_line
from test_remote_trace import TraceHarness

SSH_SECRET = 'ssh-secret-value-99'
SQL_SECRET = 'db-secret-value-42'


def _iso_epoch(text):
    return datetime.datetime.fromisoformat(text).timestamp()


class RemoteTraceSecfixTests(TraceHarness):
    def _host_read(self, open_session=True, sql_samples=None):
        sql_samples = sql_samples or [
            {'t': 100.0, 'status': {'Questions': '10'}},
            {'t': 105.0, 'status': {'Questions': '30'}},
        ]
        self.metrics.take_sample.side_effect = [{'t': 10.0}, {'t': 15.0}]
        with mock.patch.object(remote_trace.read_cancel, 'wait'), \
                mock.patch.object(remote_trace, '_paths', return_value={'datadir': '/var/lib/mysql'}), \
                mock.patch.object(remote_trace.time, 'time', return_value=11.0), \
                mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, 'take_sample', side_effect=sql_samples), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]):
            return remote_trace.host(
                {'connection': self._conn_dict(), 'interval': 5, 'open': open_session},
                self.workspace,
            )

    # --- S4: open=False uses cached proof/readiness and never calls galera_host.run ---

    def test_s4_open_false_returns_host_report_without_calling_galera_host_run(self):
        explicit = self._host_read(open_session=True)
        checked_at = explicit['readiness']['checked_at']
        self.assertIsInstance(checked_at, str)
        self.assertTrue(checked_at)
        self.session_opener.reset_mock()

        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden on open=False')):
            cached = self._host_read(open_session=False)

        self.assertEqual(set(cached), {'host', 'family', 'readiness'})
        self.assertEqual(cached['readiness']['ebpf'], explicit['readiness']['ebpf'])
        self.assertEqual(cached['readiness']['checked_at'], checked_at)
        self.assertEqual(cached['host']['ebpf'], explicit['readiness']['ebpf'])
        self.session_opener.assert_not_called()

    def test_s4_open_false_without_cached_proof_refuses_needs_check_without_signin(self):
        self.session_opener.reset_mock()
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')
        self.assertEqual(str(caught.exception), 'Read host to check this host again.')
        self.session_opener.assert_not_called()

    def test_s4_open_false_refuses_when_start_time_pid_or_trust_changed(self):
        self._host_read(open_session=True)
        self.session_opener.reset_mock()

        # Changed start time refuses with needs_check without any SSH sign-in.
        self.proc_start = 999
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')
        self.proc_start = 333

        # Changed PID refuses with needs_check without any SSH sign-in.
        self.proc_pid = 205
        self.default_sql['main_pid'] = [['205']]
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')
        self.proc_pid = 104
        self.default_sql['main_pid'] = [['104']]

        # Changed host key invalidates cached proof and refuses with needs_check.
        self.kh_path.write_text(_fake_ssh_pubkey_line('db1.example', b'rotated-key')[0])
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')
        self.session_opener.assert_not_called()

    def test_s4_open_false_rechecks_pid_file_fallback_over_sftp(self):
        self.default_sql['main_pid'] = ConnectorError('performance_schema unavailable')
        explicit = self._host_read(open_session=True)
        self.assertEqual(explicit['readiness']['proof']['pid'], 104)
        self.session_opener.reset_mock()
        self.sftp_reads.clear()

        # G5: automatic Refresh all (open=False) never reads @@pid_file over SFTP.
        # Without SQL THREAD_OS_ID (LIVE4: MariaDB's default) it re-checks the
        # SQL hostname and start the pid-file proof matched, and the PID's
        # /proc start time; anything else changed refuses needs_check.
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'1\n'  # a pid_file read would now disagree
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            cached = self._host_read(open_session=False)
        self.assertEqual(cached['readiness']['proof']['pid'], 104)
        for change in ('hostname', 'restart'):
            with self.subTest(change=change):
                saved = [list(row) for row in self.default_sql['identity']], [list(r) for r in self.default_sql['uptime']]
                if change == 'hostname':
                    self.default_sql['identity'][0][1] = 'db2.example'
                else:
                    self.default_sql['uptime'] = [['Uptime', '5']]
                with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
                    with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                        self._host_read(open_session=False)
                self.assertEqual(caught.exception.code, 'needs_check')
                self.default_sql['identity'], self.default_sql['uptime'] = saved
        self.assertNotIn('/run/mysqld/mysqld.pid', [path for path, _ in self.sftp_reads])
        self.session_opener.assert_not_called()

    # --- S1: post-spawn busy claim uses kill_budget_s unless bpftrace exit was seen ---

    def test_s1_cancel_after_spawn_keeps_busy_until_kill_budget_and_blocks_plan(self):
        # Catalog mock gives kill_budget_s = seconds + 15 = 20 for seconds = 5.
        planned = self.planned(options={'seconds': 5})
        self.assertEqual(planned['duration_s'], 5)
        self.assertEqual(planned['kill_budget_s'], 20)

        def block(kwargs):
            kwargs['cancel'].wait(5)
            return {'outcome': 'unknown', 'reason': 'cancelled', 'output': '', 'truncated': False}

        self.trace_handler = block
        before_mono = remote_trace.time.monotonic()
        before_wall = remote_trace.time.time()
        started = self.start(planned)
        self.assertTrue(self.spawned.wait(2))
        cancelled = remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
        after_mono = remote_trace.time.monotonic()
        after_wall = remote_trace.time.time()

        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertEqual(cancelled['message'], remote_trace.CANCEL_MESSAGE)
        self.assertIn('symbol-resolution', cancelled['message'])
        self.assertIsNotNone(cancelled.get('busy_until'))

        host = ('db1.example', 22)
        claim = remote_trace._BUSY[host]
        self.assertGreaterEqual(claim['until'], before_mono + 20)
        self.assertLessEqual(claim['until'], after_mono + 20)
        busy_wall = _iso_epoch(cancelled['busy_until'])
        self.assertGreaterEqual(busy_wall, before_wall + 20 - 0.1)
        self.assertLessEqual(busy_wall, after_wall + 20 + 0.1)

        # Past duration_s (5s), still before kill_budget_s (20s): host stays busy and plan refuses.
        mid_mono = before_mono + 10
        with mock.patch.object(remote_trace.time, 'monotonic', return_value=mid_mono):
            self.assertIsNotNone(remote_trace._busy_until(host))
            ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
            self.assertEqual(ready['state'], 'busy')
            self.assertEqual(ready['busy_until'], cancelled['busy_until'])
            with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                self.planned(options={'seconds': 5})
            self.assertEqual(caught.exception.code, 'busy')

        # Past kill_budget_s: claim clears and a second plan succeeds.
        with mock.patch.object(remote_trace.time, 'monotonic', return_value=claim['until'] + 1):
            self.assertIsNone(remote_trace._busy_until(host))
            second = self.planned(options={'seconds': 5})
            self.assertIn('token', second)

    def test_s1_done_and_bpftrace_error_with_output_release_at_once(self):
        host = ('db1.example', 22)

        # "done" run releases the host claim immediately.
        ended = self.finish(self.start())
        self.assertEqual(ended['state'], 'done')
        self.assertIsNone(remote_trace._busy_until(host))
        self.assertNotIn(host, remote_trace._BUSY)
        self.assertIn('token', self.planned())

        # Non-zero bpftrace exit WITH output confirms bpftrace exited: releases immediately.
        self.catalog.parse = mock.Mock(return_value={'error': 'bpftrace attach failed', 'retryable': False})
        self.trace_handler = lambda kw: {
            'exit_code': 1, 'outcome': 'error', 'truncated': False,
            'output': 'ERROR: probe attach failed', 'reason': 'The host command exited with status 1.',
        }
        ended = self.finish(self.start())
        self.assertEqual(ended['state'], 'failed')
        self.assertIsNone(remote_trace._busy_until(host))
        self.assertIn('token', self.planned())

        # outcome == 'error' WITHOUT bpftrace output keeps claim for kill_budget_s.
        self.trace_handler = lambda kw: {
            'exit_code': 1, 'outcome': 'error', 'truncated': False,
            'output': '', 'reason': 'The host command exited with status 1.',
        }
        ended = self.finish(self.start())
        self.assertEqual(ended['state'], 'failed')
        self.assertIsNotNone(remote_trace._busy_until(host))
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self.planned()
        self.assertEqual(caught.exception.code, 'busy')

    # --- S3: both SSH secret and SQL password redacted across all outputs, files and audit ---

    def test_s3_host_readiness_and_refusals_redact_both_secrets_and_keep_types(self):
        tainted_host = {
            'schema': 'host-1.0',
            'host': {'hostname': 'db1-%s-%s' % (SSH_SECRET, SQL_SECRET), 'cpus': 4},
            'threads': [{'tid': 104, 'name': 'thr-%s-%s' % (SSH_SECRET, SQL_SECRET), 'cpu_pct': 12.5}],
            'disks': [{'device': 'sda', 'mount': '/mnt/%s/%s' % (SSH_SECRET, SQL_SECRET), 'rotational': False}],
            'unreadable': [{'path': '/data/%s/%s' % (SSH_SECRET, SQL_SECRET), 'reason': 'permission'}],
        }
        tainted_family = {
            'family': 'host',
            'status': 'watch',
            'diagnostics': [{
                'key': 'disk',
                'verdict': 'Mount /mnt/%s/%s on db1-%s-%s (thr-%s-%s) is busy' % (
                    SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET),
                'count': 7,
                'ok': False,
            }],
        }
        self.ebpf = {
            'bpftrace': {'path': '/usr/bin/bpftrace', 'version': '0.20.2'},
            'btf': True,
            'sudo': {'status': 'allowed', 'detail': 'ok for %s and %s' % (SSH_SECRET, SQL_SECRET)},
            'install_command': 'apt install bpftrace # %s %s' % (SSH_SECRET, SQL_SECRET),
            'root_login': False,
        }
        self.metrics.compare.side_effect = lambda a, b, **kwargs: copy.deepcopy(tainted_host)
        self.rules.host_family.side_effect = lambda rep, sql: copy.deepcopy(tainted_family)

        for open_session in (True, False):
            with self.subTest(open=open_session):
                result = self._host_read(open_session=open_session)
                blob = json.dumps(result)
                self.assertNotIn(SSH_SECRET, blob)
                self.assertNotIn(SQL_SECRET, blob)
                self.assertIs(result['host']['host']['cpus'], 4)
                self.assertEqual(result['host']['threads'][0]['cpu_pct'], 12.5)
                self.assertIs(result['host']['disks'][0]['rotational'], False)
                self.assertIs(result['family']['diagnostics'][0]['count'], 7)
                self.assertIs(result['family']['diagnostics'][0]['ok'], False)

        ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        ready_blob = json.dumps(ready)
        self.assertNotIn(SSH_SECRET, ready_blob)
        self.assertNotIn(SQL_SECRET, ready_blob)
        self.assertIs(ready['ebpf']['btf'], True)

        # Refusal message carrying both markers (hostname mismatch in _prove).
        self.sftp_files['/etc/hostname'] = ('bad-%s-%s\n' % (SSH_SECRET, SQL_SECRET)).encode('utf-8')
        self.default_sql['identity'][0][1] = 'sql-%s-%s' % (SSH_SECRET, SQL_SECRET)
        ready_refused = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(ready_refused['state'], 'unproved')
        self.assertNotIn(SSH_SECRET, ready_refused['reason'])
        self.assertNotIn(SQL_SECRET, ready_refused['reason'])
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._host_read(open_session=True)
        self.assertNotIn(SSH_SECRET, str(caught.exception))
        self.assertNotIn(SQL_SECRET, str(caught.exception))

    def test_s3_recording_result_context_errors_saved_file_and_audit_redact_both_secrets(self):
        # 1. Completed recording with markers in bpftrace output and SQL context.
        self.catalog.parse.return_value = {
            'kind': 'stacks',
            'total': 9,
            'truncated': False,
            'stacks': [{
                'frames': ['fn_' + SSH_SECRET, 'fn_' + SQL_SECRET],
                'count': 9,
                'thread': 'thr-%s-%s' % (SSH_SECRET, SQL_SECRET),
            }],
        }
        identity = {'verified': True, 'server_key': 'mysql:uuid'}
        sample_a = {
            'top': {'reading_server': identity, 'coverage': {'uptime_s': 100}, 'statements': [
                {'schema': 'db_%s_%s' % (SSH_SECRET, SQL_SECRET), 'digest': 'd1', 'count': 1, 'total_ms': 2},
            ]},
            'waits': {}, 'server': object(),
        }
        sample_b = {
            'top': {'reading_server': identity, 'coverage': {'uptime_s': 110}, 'statements': [
                {'schema': 'db_%s_%s' % (SSH_SECRET, SQL_SECRET), 'digest': 'd1', 'count': 4, 'total_ms': 8},
            ]},
            'waits': {}, 'server': object(),
        }
        self.context_reader.side_effect = [sample_a, sample_b]
        with mock.patch.object(waits, 'compute_waits', return_value={
            'window': {'events': [{'name': 'wait/%s/%s' % (SSH_SECRET, SQL_SECRET), 'count': 3}]}
        }):
            done = self.finish(self.start())

        self.assertEqual(done['state'], 'done')
        done_blob = json.dumps(done)
        self.assertNotIn(SSH_SECRET, done_blob)
        self.assertNotIn(SQL_SECRET, done_blob)
        self.assertIs(done['result']['total'], 9)
        self.assertIs(done['result']['truncated'], False)

        saved = remote_trace.save({'recording_id': done['recording_id']}, self.workspace)
        self.assertNotIn(SSH_SECRET, json.dumps(saved))
        self.assertNotIn(SQL_SECRET, json.dumps(saved))
        saved_path = self.store.path.parent / 'recordings' / (done['recording_id'] + '.json')
        saved_text = saved_path.read_text(encoding='utf-8')
        self.assertNotIn(SSH_SECRET, saved_text)
        self.assertNotIn(SQL_SECRET, saved_text)

        # 2. bpftrace error output carrying both secrets -> redacted in result and audit.
        self.context_reader.side_effect = ValueError('unavailable')
        self.catalog.parse = mock.Mock(return_value={
            'error': 'bpftrace failed near %s and %s' % (SSH_SECRET, SQL_SECRET),
            'retryable': False,
        })
        self.trace_handler = lambda kw: {
            'exit_code': 1, 'outcome': 'error', 'truncated': False,
            'output': 'ERROR %s %s' % (SSH_SECRET, SQL_SECRET),
            'reason': 'failed %s %s' % (SSH_SECRET, SQL_SECRET),
        }
        failed = self.finish(self.start())
        self.assertEqual(failed['state'], 'failed')
        self.assertNotIn(SSH_SECRET, json.dumps(failed))
        self.assertNotIn(SQL_SECRET, json.dumps(failed))

        # 3. Refusal raised during worker execution carrying both secrets -> redacted in job and audit.
        self.trace_handler = None
        plan = self.planned()
        self.spawn_change = lambda: self.sftp_files.__setitem__(
            '/etc/hostname', ('refused-%s-%s\n' % (SSH_SECRET, SQL_SECRET)).encode('utf-8'))
        refused = self.finish(self.start(plan))
        self.assertEqual(refused['state'], 'failed')
        self.assertNotIn(SSH_SECRET, json.dumps(refused))
        self.assertNotIn(SQL_SECRET, json.dumps(refused))

        # Every audit record must be free of both markers.
        audits_blob = json.dumps(self.store.audit_records())
        self.assertNotIn(SSH_SECRET, audits_blob)
        self.assertNotIn(SQL_SECRET, audits_blob)


if __name__ == '__main__':
    unittest.main()
