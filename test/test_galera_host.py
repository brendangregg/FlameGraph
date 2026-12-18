"""Galera host transport boundaries with local processes, never SSH logins.

Popen is replaced only at the executable boundary. The POSIX cases retain
real pipes, process groups, output, exit statuses and timeout/cancel cleanup.
All private helpers and credentials live under an isolated temporary home.
"""
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from myflames import galera_host, remote_service, sftp, ssh_tunnel


_POPEN = subprocess.Popen
_KILLPG = getattr(os, 'killpg', None)


class CompletedProcess(object):
    """Portable completed-pipe seam for selecting the Windows code path."""

    def __init__(self, output=b'windows\n'):
        self.pid = 2 ** 22 + 17
        self.returncode = 0
        self.stdin = None
        self.stdout = io.BytesIO(output)
        self.stderr = None
        self.killed = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -1


class HostRunnerTests(unittest.TestCase):
    ALIAS = '[galera.test]:2222'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-host-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = os.path.realpath(self.temp.name)
        self.processes = []
        self.spawns = []
        # Cleanup is registered after the directory cleanup so it runs first,
        # including when an assertion interrupts a cancellation test.
        self.addCleanup(self.reap_processes)
        patches = [
            mock.patch.dict(os.environ, HOME=self.root, USERPROFILE=self.root,
                            MYFLAMES_SSH_HOME=self.root, MYFLAMES_SECRET_BACKEND='vault'),
            mock.patch.object(tempfile, 'tempdir', self.root),
            mock.patch.object(sftp, 'find_ssh', return_value='/test/ssh'),
            mock.patch.object(sftp, 'known_hosts_config', return_value=([], [])),
            mock.patch.object(sftp, '_session_option_keys',
                              return_value=frozenset(('forkafterauthentication', 'sessiontype', 'stdinnull'))),
            mock.patch.object(sftp, '_knows_transport_option', return_value=False),
            mock.patch.object(sftp, '_knows_use_keychain', return_value=True),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.record = dict(id='a' * 32, name='Galera host', host='galera.test', user='operator',
                           port=2222, auth='agent', key_path='',
                           _known_hosts=os.path.join(self.root, 'trusted hosts'))

    def reap_processes(self):
        for process in self.processes:
            if _KILLPG is not None:
                try:
                    _KILLPG(process.pid, signal.SIGKILL)
                except OSError:
                    pass
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    def local_run(self, code, argv=None, record=None, secret=None, timeout_s=3,
                  cancel=None, cap=1 << 20, after_spawn=None, host_key_alias=ALIAS, on_spawn=None, **mode):
        """Capture the actual SSH invocation, but run bounded local Python."""
        def spawn(args, **kwargs):
            self.spawns.append((list(args), dict(kwargs)))
            process = _POPEN([sys.executable, '-u', '-c', code], **kwargs)
            self.processes.append(process)
            if after_spawn:
                after_spawn(process)
            return process

        with mock.patch.object(subprocess, 'Popen', side_effect=spawn):
            result = galera_host.run(argv or ['systemctl', 'start', 'mariadb.service'],
                                     record or self.record, secret, timeout_s,
                                     cancel=cancel, cap=cap, host_key_alias=host_key_alias, on_spawn=on_spawn, **mode)
        self.assertEqual(set(result), {'exit_code', 'output', 'truncated', 'outcome', 'reason'})
        self.assertIsInstance(result['output'], str)
        self.assertIs(type(result['truncated']), bool)
        for process in self.processes:
            self.assertIsNotNone(process.poll(), 'runner must reap every process it starts')
        return result

    def test_public_allowlist_and_pattern(self):
        self.assertEqual(galera_host.ALLOWED_PROGRAMS,
                         ('mysqld', 'mariadbd', 'systemctl', 'galera_new_cluster'))
        self.assertIsNotNone(galera_host.RUNNABLE.fullmatch('aZ09_./=:,@+-'))
        self.assertIsNotNone(galera_host.RUNNABLE.fullmatch('x' * 4096))
        self.assertIsNone(galera_host.RUNNABLE.fullmatch('systemctl\n'))
        self.assertIsNone(galera_host.RUNNABLE.fullmatch('x' * 4097))
        self.assertIsNone(galera_host.RUNNABLE.fullmatch('=mysqld'))
        self.assertIsNotNone(galera_host.RUNNABLE.fullmatch('--datadir=/var/lib/mysql'))

    def test_invalid_argv_is_refused_before_any_spawn(self):
        bad_argv = [None, '', 'systemctl start mariadb.service', b'mysqld', {}, [], (),
                    [None], [True], [1], [b'mysqld'], [''], ['sh', '-c', 'id'],
                    ['/usr/sbin/mysqld'], ['./mysqld'], ['env', 'mysqld'],
                    ['sudo'], ['sudo', '-n'], ['sudo', '-n', '--'],
                    ['sudo', '--', 'mysqld'], ['sudo', '-S', '--', 'mysqld'],
                    ['sudo', '-n', 'mysqld'], ['sudo', '-n', '--', 'sh'],
                    ['sudo', '-n', '--', 'sudo', '-n', '--', 'mysqld'],
                    ['sudo', '-n', '-u', 'root', '--', 'mysqld']]
        bad_elements = ['', None, True, 1, b'argument', 'x' * 4097, 'a b', 'a\tb',
                        'a\nb', 'a\rb', 'a\x00b', 'a;b', 'a&b', 'a|b', 'a>b', 'a<b',
                        '$(id)', '`id`', '"quoted"', "'quoted'", 'a\\x20b', 'a*b',
                        'a?b', '[abc]', '{abc}', '(abc)', '#comment', '~root', 'é',
                        '=', '=mysqld', '=root/bin/program']
        bad_argv += [['mysqld', element] for element in bad_elements]
        with mock.patch.object(subprocess, 'Popen') as spawn, \
                mock.patch.object(subprocess, 'run') as command:
            for argv in bad_argv:
                with self.subTest(argv=repr(argv)), self.assertRaises(ValueError):
                    galera_host.run(argv, self.record, None, 1, host_key_alias=self.ALIAS)
            spawn.assert_not_called()
            command.assert_not_called()

    def test_missing_host_key_alias_is_refused_before_any_spawn_or_read(self):
        with mock.patch.object(subprocess, 'Popen') as spawn, \
                mock.patch.object(subprocess, 'run') as command:
            for alias in (None, '', 123, ['[galera.test]:2222']):
                with self.subTest(alias=repr(alias)), self.assertRaises(ValueError) as caught:
                    galera_host.run(['mysqld'], self.record, None, 1, host_key_alias=alias)
                self.assertIn('host-key alias', str(caught.exception))
            spawn.assert_not_called()
            command.assert_not_called()

    def test_invalid_timeout_and_cap_are_refused_before_spawn(self):
        with mock.patch.object(subprocess, 'Popen') as spawn, \
                mock.patch.object(subprocess, 'run') as command:
            for timeout in (None, True, False, 0, -1, '1', float('nan'), float('inf')):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    galera_host.run(['mysqld'], self.record, None, timeout, host_key_alias=self.ALIAS)
            for cap in (None, True, False, -1, '1', 1.5):
                with self.subTest(cap=cap), self.assertRaises(ValueError):
                    galera_host.run(['mysqld'], self.record, None, 1, cap=cap, host_key_alias=self.ALIAS)
            spawn.assert_not_called()
            command.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_spawn_failure_redacts_secret_and_removes_askpass(self):
        secret = 'private-password-7f9c'
        helpers = []
        signal_spawn = mock.Mock()

        def refuse(argv, **kwargs):
            helpers.append(kwargs['env']['SSH_ASKPASS'])
            self.assertNotIn(secret, json.dumps(argv) + json.dumps(kwargs['env']))
            raise OSError('cannot start: ' + secret)

        with mock.patch.object(subprocess, 'Popen', side_effect=refuse) as spawn:
            result = galera_host.run(['mysqld', '--wsrep-recover'],
                                     dict(self.record, auth='password'), secret, 1,
                                     host_key_alias=self.ALIAS, on_spawn=signal_spawn)
        self.assertEqual(result['outcome'], 'error')
        self.assertIsNone(result['exit_code'])
        self.assertFalse(result['truncated'])
        self.assertNotIn(secret, json.dumps(result))
        self.assertFalse(os.path.exists(os.path.dirname(helpers[0])))
        spawn.assert_called_once()
        signal_spawn.assert_not_called()

    def test_missing_ssh_never_signals_spawn(self):
        signal_spawn = mock.Mock()
        with mock.patch.object(sftp, 'find_ssh', side_effect=sftp.SftpSshMissing('ssh missing')), \
                mock.patch.object(subprocess, 'Popen') as spawn:
            with self.assertRaises(sftp.SftpSshMissing):
                galera_host.run(['mysqld'], self.record, None, 1,
                                host_key_alias=self.ALIAS, on_spawn=signal_spawn)
        signal_spawn.assert_not_called()
        spawn.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_askpass_setup_failure_never_signals_spawn(self):
        signal_spawn = mock.Mock()
        with mock.patch.object(sftp, '_Askpass', side_effect=OSError('private setup detail')), \
                mock.patch.object(subprocess, 'Popen') as spawn:
            with self.assertRaises(sftp.SftpAuthError):
                galera_host.run(['mysqld'], dict(self.record, auth='password'), 'secret', 1,
                                host_key_alias=self.ALIAS, on_spawn=signal_spawn)
        signal_spawn.assert_not_called()
        spawn.assert_not_called()

    def test_cancel_before_spawn_and_invalid_callback_never_start_ssh(self):
        signal_spawn = mock.Mock()
        cancel = threading.Event()
        cancel.set()
        with mock.patch.object(subprocess, 'Popen') as spawn:
            result = galera_host.run(['mysqld'], self.record, None, 1, cancel=cancel,
                                     host_key_alias=self.ALIAS, on_spawn=signal_spawn)
            self.assertEqual(result['outcome'], 'error')
            with self.assertRaises(ValueError):
                galera_host.run(['mysqld'], self.record, None, 1, host_key_alias=self.ALIAS, on_spawn=True)
        signal_spawn.assert_not_called()
        spawn.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'real process groups and askpass require POSIX')
    def test_spawn_signal_precedes_helper_binding_even_when_binding_fails(self):
        events = []

        def signal_spawn():
            self.assertEqual(events, ['spawned'])
            self.assertTrue(self.processes)
            events.append('signalled')

        def bind(helper, pid):
            self.assertEqual(events, ['spawned', 'signalled'])
            events.append('bind')
            raise OSError('cannot bind helper')

        with mock.patch.object(sftp._Askpass, 'bind', bind):
            result = self.local_run('import time; time.sleep(60)', record=dict(self.record, auth='password'),
                                    secret='secret', after_spawn=lambda process: events.append('spawned'),
                                    on_spawn=signal_spawn)
        self.assertEqual(events, ['spawned', 'signalled', 'bind'])
        self.assertEqual(result['outcome'], 'unknown')
        self.assertFalse(os.path.exists(os.path.dirname(self.spawns[-1][1]['env']['SSH_ASKPASS'])))

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_callback_failure_keeps_unknown_outcome_and_reaps_process(self):
        signal_spawn = mock.Mock(side_effect=RuntimeError('cannot record spawn'))
        result = self.local_run('import time; time.sleep(60)', on_spawn=signal_spawn)
        signal_spawn.assert_called_once_with()
        self.assertEqual(result['outcome'], 'unknown')
        self.assertIsNotNone(self.processes[-1].poll())

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_reader_thread_start_failure_still_reaps_process_and_removes_askpass(self):
        secret = 'private-password-7f9c'
        with mock.patch.object(threading.Thread, 'start', side_effect=RuntimeError('cannot start reader')):
            result = self.local_run('import time; time.sleep(60)',
                                    record=dict(self.record, auth='password'), secret=secret)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertIn('it may have run', result['reason'].lower())
        self.assertNotIn(secret, json.dumps(result))
        helper = self.spawns[-1][1]['env']['SSH_ASKPASS']
        self.assertFalse(os.path.exists(os.path.dirname(helper)))
        self.assertIsNotNone(self.processes[-1].poll())

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_tree_and_direct_kill_failures_still_remove_askpass(self):
        from myflames import managed_shell
        secret = 'private-password-7f9c'
        cancel = threading.Event()
        direct_kills = []
        # The child exits on its own, so the simulated OS refusal cannot
        # leave a live process. ExitStack also restores kill before our
        # independent tearDown cleanup, including on a failed assertion.
        with contextlib.ExitStack() as patches:
            def after_spawn(process):
                direct_kills.append(patches.enter_context(
                    mock.patch.object(process, 'kill', side_effect=OSError('direct kill refused'))))
                cancel.set()

            patches.enter_context(mock.patch.object(managed_shell, '_kill_probe',
                                                     side_effect=OSError('group kill refused')))
            result = self.local_run('import time; time.sleep(0.5)',
                                    record=dict(self.record, auth='password'), secret=secret,
                                    cancel=cancel, after_spawn=after_spawn)
        direct_kills[0].assert_called_once()
        self.assertEqual(result['outcome'], 'unknown')
        self.assertNotIn(secret, json.dumps(result))
        helper = self.spawns[-1][1]['env']['SSH_ASKPASS']
        self.assertFalse(os.path.exists(os.path.dirname(helper)))
        self.assertIsNotNone(self.processes[-1].poll())

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_each_allowed_program_and_exact_optional_sudo_prefix(self):
        samples = (
            ['mysqld', 'aZ09_./=:,@+-'],
            ['mariadbd', 'aZ09_./=:,@+-'],
            ['systemctl', 'start', 'mariadb.service'],
            ['systemctl', 'start', '--no-block', 'mariadb.service'],
            ['systemctl', 'stop', 'mariadb.service'],
            ['systemctl', 'restart', 'mariadb.service'],
            ['systemctl', 'start', 'mysql@bootstrap.service'],
            ['systemctl', 'stop', 'mysql@bootstrap.service'],
            ['galera_new_cluster'],
        )
        for sample in samples:
            for prefix in ([], ['sudo', '-n', '--']):
                argv = prefix + sample
                with self.subTest(argv=argv):
                    result = self.local_run('pass', argv=argv)
                    self.assertEqual(result['outcome'], 'ok')
                    self.assertEqual(self.spawns[-1][0][-1], ' '.join(argv))

    def test_remote_action_write_allowlist_and_t2_abuse_cases(self):
        valid = (
            ['sudo', '-n', '--', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'stop', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'restart', 'mysql@main.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mysql@main.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', 'a' * 200 + '.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'a' * 200 + '.service'],
            ['sudo', '-n', '--', 'galera_new_cluster'],
            ['sudo', '-n', '--', 'systemctl', 'start', 'mysql@bootstrap.service'],
            ['sudo', '-n', '--', 'systemctl', 'stop', 'mysql@bootstrap.service'],
        )
        for argv in valid:
            with self.subTest(valid=argv):
                self.assertEqual(galera_host._command(argv, remote_action=True), ' '.join(argv))
                self.assertEqual(galera_host._command(argv), ' '.join(argv))
                check_argv = ['sudo', '-n', '-l', '-l', '--'] + list(argv[3:])
                self.assertEqual(galera_host._command(check_argv, read_only=True), ' '.join(check_argv))

        bad_units = (
            'foo;id.service',
            '-x.service',
            '--now.service',
            '=foo.service',
            r'foo\x2d1.service',
            'a' * 201 + '.service',
            '',
            '.service',
            'mysql',
            'foo bar.service',
            'foo$(id).service',
            'foo`id`.service',
            'foo|id.service',
            'foo\n.service',
            'foo\x00.service',
            'foo:bar.service',
            'é.service',
        )
        # Rejected in BOTH strict remote_action mode and default mode.
        bad_service_commands = [
            ['sudo', '-n', '--', 'systemctl', 'restart', '--', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', '--', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'stop', '--', 'mysql@bootstrap.service'],
            ['systemctl', 'start', '--', 'mariadb.service'],
            ['systemctl', 'start', '--no-block', '--', 'mariadb.service'],
            ['systemctl', 'restart', '--', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'restart', 'mysql.service', 'extra'],
            ['sudo', '-n', '--', 'systemctl', 'restart', 'mysql.service', '--now'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mariadb.service', 'extra'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--now', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'stop', '--no-block', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'restart', '--no-block', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', '--no-block', 'start', 'mariadb.service'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block'],
            ['sudo', '-n', '--', 'systemctl', 'start', 'mysql@bootstrap.service', 'extra'],
            ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mysql@bootstrap.service'],
            ['systemctl', 'start', '--no-block', 'mysql@bootstrap.service'],
            ['sudo', '-n', '--', 'galera_new_cluster', 'extra'],
            ['sudo', '-n', '--', 'galera_new_cluster', '--'],
            ['galera_new_cluster', 'extra'],
            ['sudo', '-n', '--', 'systemctl', 'restart', 'mysql@bootstrap.service'],
            ['systemctl', 'restart', 'mysql@bootstrap.service'],
            ['sudo', '-n', '--', 'systemctl', 'enable', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'disable', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'status', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'mask', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'show', 'mysql.service'],
            ['sudo', '-n', '--', 'systemctl', 'is-enabled', 'mysql@bootstrap.service'],
            ['sudo', '-n', '--', 'systemctl'],
            ['sudo', '-n', '--', 'systemctl', 'restart'],
            ['sudo', '-n', '--', '/usr/bin/systemctl', 'restart', 'mysql.service'],
            ['sudo', '-n', '--', '/usr/bin/systemctl', 'start', '--no-block', 'mariadb.service'],
            ['sudo', '-n', '--', '/usr/bin/galera_new_cluster'],
        ]
        for unit in bad_units:
            for verb in ('restart', 'stop', 'start'):
                bad_service_commands.append(['sudo', '-n', '--', 'systemctl', verb, unit])
            bad_service_commands.append(['sudo', '-n', '--', 'systemctl', 'start', '--no-block', unit])

        # Rejected specifically by strict remote_action=True (no sudo or non-service programs).
        remote_action_only_bad = [
            ['systemctl', 'restart', 'mysql.service'],
            ['systemctl', 'stop', 'mysql.service'],
            ['systemctl', 'start', 'mariadb.service'],
            ['systemctl', 'start', '--no-block', 'mariadb.service'],
            ['systemctl', 'start', 'mysql@bootstrap.service'],
            ['systemctl', 'stop', 'mysql@bootstrap.service'],
            ['galera_new_cluster'],
            ['sudo', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '-n', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '--', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '-S', '--', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '-n', '-u', 'root', '--', 'systemctl', 'restart', 'mysql.service'],
            ['sudo', '-n', '--', 'mysqld', '--wsrep-recover'],
            ['sudo', '-n', '--', 'mariadbd', '--wsrep-recover'],
            ['mysqld', '--wsrep-recover'],
            ['mariadbd', '--wsrep-recover'],
            ['sudo', '-n', '--', 'sh', '-c', 'id'],
        ]

        with mock.patch.object(sftp, 'find_ssh') as find_ssh, \
                mock.patch.object(sftp, 'ssh_options') as ssh_options, \
                mock.patch.object(subprocess, 'Popen') as popen, \
                mock.patch.object(subprocess, 'run') as run_cmd:
            for argv in bad_service_commands:
                for remote_action in (False, True):
                    with self.subTest(argv=argv, remote_action=remote_action), self.assertRaises(ValueError):
                        galera_host.run(argv, self.record, None, 1, host_key_alias=self.ALIAS,
                                        remote_action=remote_action)
            for argv in remote_action_only_bad:
                with self.subTest(remote_only_bad=argv), self.assertRaises(ValueError):
                    galera_host.run(argv, self.record, None, 1, host_key_alias=self.ALIAS, remote_action=True)
            for bad_flag in (None, 1, 'yes', []):
                with self.subTest(bad_flag=bad_flag), self.assertRaises(ValueError):
                    galera_host.run(valid[0], self.record, None, 1, host_key_alias=self.ALIAS,
                                    remote_action=bad_flag)
            with self.assertRaises(ValueError):
                galera_host.run(valid[0], self.record, None, 1, host_key_alias=self.ALIAS,
                                read_only=True, remote_action=True)
            for argv, secret in (
                (['sudo', '-n', '--', 'systemctl', 'restart', 'mysql.service'], 'mysql.service'),
                (['sudo', '-n', '--', 'systemctl', 'restart', 'mysql.service'], 'restart'),
                (['sudo', '-n', '--', 'systemctl', 'start', '--no-block', 'mariadb.service'], '--no-block'),
                (['sudo', '-n', '--', 'galera_new_cluster'], 'galera_new_cluster'),
                (['sudo', '-n', '--', 'systemctl', 'start', 'mysql@bootstrap.service'], 'bootstrap'),
            ):
                for remote_action in (False, True):
                    with self.subTest(argv=argv, secret=secret, remote_action=remote_action), \
                            self.assertRaisesRegex(ValueError, 'secret'):
                        galera_host.run(argv, dict(self.record, auth='password'), secret, 1,
                                        host_key_alias=self.ALIAS, remote_action=remote_action)
            find_ssh.assert_not_called()
            ssh_options.assert_not_called()
            popen.assert_not_called()
            run_cmd.assert_not_called()

    def test_read_only_bootstrap_is_enabled_allowlist(self):
        exact = ['systemctl', 'is-enabled', '--', 'mysql@bootstrap.service']
        self.assertEqual(
            galera_host._command(exact, read_only=True),
            'systemctl is-enabled -- mysql@bootstrap.service',
        )
        # Never accepted outside read_only=True, and never combined with remote_action=True.
        with mock.patch.object(sftp, 'find_ssh') as find_ssh, \
                mock.patch.object(sftp, 'ssh_options') as ssh_options, \
                mock.patch.object(subprocess, 'Popen') as popen, \
                mock.patch.object(subprocess, 'run') as run_cmd:
            for kwargs in (
                {'read_only': False, 'remote_action': False},
                {'read_only': False, 'remote_action': True},
                {'read_only': True, 'remote_action': True},
            ):
                with self.subTest(exact_rejected=kwargs), self.assertRaises(ValueError):
                    galera_host.run(exact, self.record, None, 1, host_key_alias=self.ALIAS, **kwargs)

            bad_read_only = [
                ['sudo', '-n', '--', 'systemctl', 'is-enabled', '--', 'mysql@bootstrap.service'],
                ['sudo', '-n', '-l', '-l', '--', 'systemctl', 'is-enabled', '--', 'mysql@bootstrap.service'],
                ['sudo', '-n', '-l', '-l', '--', 'systemctl', 'is-enabled', 'mysql@bootstrap.service'],
                ['systemctl', 'is-enabled', 'mysql@bootstrap.service'],
                ['systemctl', 'is-enabled', '--', 'mysql.service'],
                ['systemctl', 'is-enabled', '--', 'mariadb.service'],
                ['systemctl', 'is-enabled', '--', 'mysqld.service'],
                ['systemctl', 'is-enabled', '--', 'mysql@other.service'],
                ['systemctl', 'is-enabled', '--', 'mysql@bootstrap.service', 'extra'],
                ['systemctl', 'is-enabled', '--', 'mysql@bootstrap.service', 'mysql.service'],
                ['systemctl', 'is-enabled', '--quiet', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'is-enabled', '--root=/', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'is-enabled', '--'],
                ['systemctl', 'is-enabled'],
                ['systemctl', 'is-active', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'disable', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'enable', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'status', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'cat', '--', 'mysql@bootstrap.service'],
                ['/usr/bin/systemctl', 'is-enabled', '--', 'mysql@bootstrap.service'],
                ['systemctl', 'is-enabled', '--', 'mysql@bootstrap.service;id'],
                ['systemctl', 'is-enabled', '--', '-x.service'],
            ]
            for argv in bad_read_only:
                with self.subTest(bad_read_only=argv), self.assertRaises(ValueError):
                    galera_host.run(argv, self.record, None, 1, host_key_alias=self.ALIAS, read_only=True)
            find_ssh.assert_not_called()
            ssh_options.assert_not_called()
            popen.assert_not_called()
            run_cmd.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_exit_statuses_are_distinct_without_retries(self):
        for code, outcome in ((0, 'ok'), (1, 'error'), (7, 'error'), (255, 'unknown')):
            with self.subTest(code=code):
                before = len(self.spawns)
                result = self.local_run('import sys; print("status"); sys.exit(%d)' % code)
                self.assertEqual(result['exit_code'], code)
                self.assertEqual(result['outcome'], outcome)
                self.assertFalse(result['truncated'])
                self.assertEqual(result['output'], 'status\n')
                self.assertEqual(len(self.spawns), before + 1)
                if code == 0:
                    self.assertIsNone(result['reason'])

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_invocation_uses_shared_strict_options_and_no_subsystem(self):
        signal_spawn = mock.Mock()
        with mock.patch.dict(os.environ, {'MYSQL_PWD': 'db-secret', 'CLOUD_TOKEN': 'cloud-secret',
                                          'SSH_ASKPASS': '/untrusted/helper', 'DISPLAY': 'untrusted'}), \
                mock.patch.object(sftp, 'ssh_options', wraps=sftp.ssh_options) as options:
            self.local_run('pass', host_key_alias='[galera.test]:2222', on_spawn=signal_spawn)
        options.assert_called_once()
        self.assertTrue(options.call_args[1]['pin_known_hosts'])
        self.assertEqual(options.call_args[1]['host_key_alias'], '[galera.test]:2222')
        signal_spawn.assert_called_once_with()
        argv, kwargs = self.spawns[-1]
        self.assertEqual(argv[:2], ['/test/ssh', '-T'])
        self.assertNotIn('-s', argv)
        self.assertEqual(argv[-3:], ['--', 'galera.test', 'systemctl start mariadb.service'])
        for option in ('StrictHostKeyChecking=yes', 'UpdateHostKeys=no', 'PermitLocalCommand=no',
                       'ControlMaster=no', 'ControlPath=none', 'ClearAllForwardings=yes',
                       'ForwardAgent=no', 'ForwardX11=no', 'ConnectTimeout=10',
                       'ServerAliveInterval=15', 'ServerAliveCountMax=2', 'RequestTTY=no', 'BatchMode=yes',
                       'ForkAfterAuthentication=no', 'SessionType=default', 'StdinNull=no',
                       'NoHostAuthenticationForLocalhost=no', 'VerifyHostKeyDNS=no', 'CheckHostIP=no'):
            self.assertIn(option, argv)
        # The capability probe of this fixture knows no newer keyword.
        self.assertNotIn('KnownHostsCommand=none', argv)
        self.assertNotIn('NoHostAuthenticationForProxyCommand=no', argv)
        self.assertIn('HostKeyAlias=[galera.test]:2222', argv)
        self.assertIn('UserKnownHostsFile="%s"' % self.record['_known_hosts'], argv)
        self.assertIn('GlobalKnownHostsFile=/dev/null', argv)
        self.assertEqual(argv[argv.index('-p') + 1], '2222')
        self.assertEqual(argv[argv.index('-l') + 1], 'operator')
        self.assertTrue(kwargs['start_new_session'])
        self.assertEqual(kwargs['stdout'], subprocess.PIPE)
        self.assertEqual(kwargs['stderr'], subprocess.STDOUT)
        self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
        self.assertFalse(kwargs.get('shell', False))
        for key in ('MYSQL_PWD', 'CLOUD_TOKEN', 'SSH_ASKPASS', 'DISPLAY'):
            self.assertNotIn(key, kwargs['env'])

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_password_only_reaches_single_use_pid_bound_askpass(self):
        secret = 'private-password-7f9c'
        record = dict(self.record, auth='password')
        code = ('import os, subprocess, sys\n'
                'helper = os.environ["SSH_ASKPASS"]\n'
                'first = subprocess.run([helper], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n'
                'sys.stdout.buffer.write(first.stdout)\n'
                'second = subprocess.run([helper], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n'
                'print("single-use=%s" % (second.returncode != 0 and not second.stdout))\n'
                'sys.exit(first.returncode)\n')
        result = self.local_run(code, record=record, secret=secret)
        self.assertEqual(result['outcome'], 'ok')
        self.assertIn('[redacted]', result['output'])
        self.assertIn('single-use=True', result['output'])
        self.assertNotIn(secret, json.dumps(result))
        argv, kwargs = self.spawns[-1]
        self.assertNotIn(secret, json.dumps(argv) + json.dumps(kwargs['env']))
        self.assertIn('BatchMode=no', argv)
        self.assertIn('NumberOfPasswordPrompts=1', argv)
        self.assertIn('PreferredAuthentications=password', argv)
        self.assertIn('PubkeyAuthentication=no', argv)
        self.assertEqual(kwargs['env']['SSH_ASKPASS_REQUIRE'], 'force')
        self.assertFalse(os.path.exists(os.path.dirname(kwargs['env']['SSH_ASKPASS'])))

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_saved_key_passphrase_keeps_agent_and_keychain_disabled(self):
        key = os.path.join(self.root, 'private key')
        with open(key, 'wb') as stream:
            stream.write(b'test fixture, not an SSH key')
        result = self.local_run('pass', record=dict(self.record, auth='key', key_path=key), secret='passphrase')
        self.assertEqual(result['outcome'], 'ok')
        argv, kwargs = self.spawns[-1]
        for option in ('IdentityFile="%s"' % key, 'IdentitiesOnly=yes', 'PreferredAuthentications=publickey',
                       'AddKeysToAgent=no', 'UseKeychain=no'):
            self.assertIn(option, argv)
        self.assertNotIn('passphrase', json.dumps(argv) + json.dumps(kwargs['env']))
        self.assertFalse(os.path.exists(os.path.dirname(kwargs['env']['SSH_ASKPASS'])))

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_output_uses_terminal_sanitizer_and_redacts_sql_credentials(self):
        code = ('import os\n'
                'os.write(1, b"safe\\tline\\n\\x1b]52;c;AAAA\\x07\\r\\xc2\\x85")\n'
                'os.write(2, b" IDENTIFIED BY \'db-secret\'")\n')
        result = self.local_run(code)
        self.assertEqual(result['outcome'], 'ok')
        self.assertIn('safe\tline\n', result['output'])
        for control in ('\x1b', '\x07', '\r', '\x85'):
            self.assertNotIn(control, result['output'])
        self.assertIn('\\u001b', result['output'])
        self.assertNotIn('db-secret', result['output'])
        self.assertIn('[redacted]', result['output'])

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_short_secret_inside_a_pid_still_parses_and_is_never_in_the_items(self):
        # Release gate F2 variant: the literal secret replacement made
        # MainPID=4242 unreadable for the secret 42. Typed facts are parsed
        # from parse_text; the items keep the replacement.
        secret = '42'
        block = ('Id=mariadb.service\nLoadState=loaded\nActiveState=active\nSubState=running\n'
                 'MainPID=4242\nExecMainStartTimestamp=@1700000000\nNRestarts=0\n'
                 'FragmentPath=/etc/systemd/system/x42.service\nlogin 42 accepted\n')
        code = 'import os; os.write(1, %r)' % block.encode('utf-8')
        result = self.local_run(code, record=dict(self.record, auth='password'), secret=secret)
        self.assertEqual(result['outcome'], 'ok')
        self.assertNotIn(secret, json.dumps(result))
        self.assertNotIn(secret, json.dumps(dict(result)))
        self.assertIsNone(remote_service.parse_show(result['output'], ('mariadb.service',))[0]['main_pid'])
        services = remote_service.parse_show(galera_host.parse_text(result), ('mariadb.service',))
        self.assertEqual(services[0]['main_pid'], 4242)
        self.assertEqual(services[0]['active_state'], 'active')
        # A copy into a new dict, or a result from another source, falls back to the display text.
        self.assertEqual(galera_host.parse_text(dict(result)), result['output'])
        self.assertEqual(galera_host.parse_text({'output': 'x'}), 'x')
        self.assertEqual(galera_host.parse_text(None), '')

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_output_exactly_at_cap_is_complete(self):
        result = self.local_run('import os; os.write(1, b"x" * 64)', cap=64)
        self.assertEqual(result['outcome'], 'ok')
        self.assertFalse(result['truncated'])
        self.assertEqual(result['output'], 'x' * 64)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_zero_output_budget_allows_empty_output_and_refuses_one_byte(self):
        empty = self.local_run('pass', cap=0)
        self.assertEqual(empty['outcome'], 'ok')
        self.assertFalse(empty['truncated'])
        nonempty = self.local_run('import os; os.write(2, b"x")', cap=0)
        self.assertEqual(nonempty['outcome'], 'unknown')
        self.assertTrue(nonempty['truncated'])
        self.assertEqual(nonempty['output'], '')

    @unittest.skipUnless(os.name == 'posix', 'askpass helper is POSIX only')
    def test_output_cap_cannot_expose_partial_secret_prefix(self):
        secret = 'private-password-7f9c'
        code = ('import os, subprocess\n'
                'secret = subprocess.check_output([os.environ["SSH_ASKPASS"]], stderr=subprocess.DEVNULL)\n'
                'os.write(1, secret)\n')
        result = self.local_run(code, record=dict(self.record, auth='password'), secret=secret, cap=10)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertTrue(result['truncated'])
        self.assertNotIn(secret[:10], result['output'])

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_output_cap_covers_sanitized_terminal_expansion(self):
        # 200,000 control bytes fit inside the byte cap, but terminal_text
        # expands each one to a six-character escape: the returned text must
        # not exceed the same budget or pass as complete and successful.
        result = self.local_run('import os; os.write(1, b"\\x1b" * 200000)')
        self.assertEqual(result['outcome'], 'unknown')
        self.assertTrue(result['truncated'])
        self.assertEqual(len(result['output']), 1 << 20)
        self.assertIsNotNone(result['reason'])
        small = self.local_run('import os; os.write(1, b"\\x1b" * 16)', cap=64)
        self.assertEqual(small['outcome'], 'unknown')
        self.assertTrue(small['truncated'])
        self.assertEqual(len(small['output']), 64)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_output_cap_counts_merged_stdout_and_stderr_and_kills_group(self):
        code = 'import os, time; os.write(1, b"x" * 40); os.write(2, b"y" * 40); time.sleep(60)'
        with mock.patch.object(os, 'killpg', wraps=_KILLPG) as kill_group:
            result = self.local_run(code, cap=64)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertTrue(result['truncated'])
        self.assertEqual(result['output'], 'x' * 40 + 'y' * 24)
        self.assertIn(mock.call(self.processes[-1].pid, signal.SIGKILL), kill_group.call_args_list)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_timeout_kills_group_and_reports_unknown(self):
        started = time.monotonic()
        with mock.patch.object(os, 'killpg', wraps=_KILLPG) as kill_group:
            result = self.local_run('import time; print("started", flush=True); time.sleep(60)', timeout_s=0.3)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertFalse(result['truncated'])
        self.assertLess(time.monotonic() - started, 4)
        self.assertIn(mock.call(self.processes[-1].pid, signal.SIGKILL), kill_group.call_args_list)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_cancel_after_spawn_kills_group_and_says_it_may_have_run(self):
        cancel = threading.Event()
        with mock.patch.object(os, 'killpg', wraps=_KILLPG) as kill_group:
            result = self.local_run('import time; time.sleep(60)', cancel=cancel,
                                    after_spawn=lambda process: cancel.set())
        self.assertEqual(result['outcome'], 'unknown')
        self.assertIn('it may have run', result['reason'].lower())
        self.assertFalse(result['truncated'])
        self.assertIn(mock.call(self.processes[-1].pid, signal.SIGKILL), kill_group.call_args_list)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_early_stdout_close_does_not_bypass_timeout(self):
        code = 'import os, time; os.close(1); os.close(2); time.sleep(60)'
        started = time.monotonic()
        result = self.local_run(code, timeout_s=0.3)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertLess(time.monotonic() - started, 4)

    @unittest.skipUnless(os.name == 'posix', 'real process groups require POSIX')
    def test_exited_leader_with_inherited_pipe_still_has_bounded_cleanup(self):
        # An ssh ProxyCommand can leave a descendant holding the output pipe
        # after ssh itself exits. Killing only the direct child misses it.
        code = ('import subprocess, sys\n'
                'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])\n'
                'print("leader finished", flush=True)\n')
        started = time.monotonic()
        with mock.patch.object(os, 'killpg', wraps=_KILLPG) as kill_group:
            result = self.local_run(code, timeout_s=0.3)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertLess(time.monotonic() - started, 4)
        self.assertIn(mock.call(self.processes[-1].pid, signal.SIGKILL), kill_group.call_args_list)

    def test_windows_agent_starts_suspended_and_joins_existing_job(self):
        from myflames import win_job  # Load ctypes before selecting Windows.
        process = CompletedProcess()
        with mock.patch.object(os, 'name', 'nt'), \
                mock.patch.object(ssh_tunnel, 'ssh_environment', return_value={}), \
                mock.patch.object(ssh_tunnel, '_join_job') as join, \
                mock.patch.object(subprocess, 'run', return_value=mock.Mock(returncode=0)), \
                mock.patch.object(subprocess, 'Popen', return_value=process) as spawn:
            result = galera_host.run(['systemctl', 'start', 'mariadb.service'], self.record, None, 1,
                                     host_key_alias=self.ALIAS)
        self.assertEqual(result['outcome'], 'ok')
        join.assert_called_once_with(process)
        self.assertTrue(spawn.call_args[1]['creationflags'] & win_job.CREATE_SUSPENDED)
        # Only the workspace file: never Windows OpenSSH's machine-wide known_hosts.
        self.assertIn('GlobalKnownHostsFile=NUL', spawn.call_args[0][0])
        self.assertNotIn('start_new_session', spawn.call_args[1])

    def test_windows_password_and_passphrase_fail_before_spawn(self):
        for auth in ('password', 'key'):
            record = dict(self.record, auth=auth, key_path='/private/key' if auth == 'key' else '')
            with self.subTest(auth=auth), mock.patch.object(os, 'name', 'nt'), \
                    mock.patch.object(subprocess, 'Popen') as spawn:
                with self.assertRaises(sftp.SftpAuthError):
                    galera_host.run(['mysqld', '--wsrep-recover'], record, 'secret', 1,
                                    host_key_alias=self.ALIAS)
                spawn.assert_not_called()


class TraceTransportTests(unittest.TestCase):
    setUp = HostRunnerTests.setUp
    reap_processes = HostRunnerTests.reap_processes
    local_run = HostRunnerTests.local_run
    ALIAS = HostRunnerTests.ALIAS

    def test_exact_trace_and_read_shapes(self):
        for binary in ('/usr/bin/bpftrace', '/usr/sbin/bpftrace',
                       '/usr/local/bin/bpftrace', '/usr/local/sbin/bpftrace'):
            for prefix in ([], ['sudo', '-n', '--']):
                args = prefix + [binary, '-f', 'json', '-']
                self.assertEqual(galera_host._command(args, trace=True), ' '.join(args))
                for flags in ({}, {'read_only': True}, {'remote_action': True}):
                    with self.assertRaises(ValueError):
                        galera_host._command(args, **flags)
            for args in ([binary, '--version'], ['sudo', '-n', '-l', '-l', '--', binary, '-f', 'json', '-']):
                self.assertEqual(galera_host._command(args, read_only=True), ' '.join(args))
                with self.assertRaises(ValueError):
                    galera_host._command(args, trace=True)

    def test_all_outside_allowlist_shapes_refused_before_transport(self):
        binaries = ('bpftrace', '/bin/bpftrace', '/tmp/bpftrace', '/usr/bin/../bin/bpftrace',
                    '/usr//bin/bpftrace', './bpftrace', 'bpftrace-old', 'env', 'sh', '=bpftrace')
        cases = [[b, '-f', 'json', '-'] for b in binaries]
        cases += [['/usr/bin/bpftrace', *tail] for tail in ([], ['--version'], ['-e', '1'], ['-f', 'text', '-'],
                  ['-f', 'json', '/tmp/program'], ['-f', 'json', '-', 'extra'], ['-f', 'json'],
                  ['-f', 'json', '-', '-c', 'id'])]
        cases += [prefix + ['/usr/bin/bpftrace', '-f', 'json', '-'] for prefix in
                  (['sudo'], ['sudo', '-n'], ['sudo', '--'], ['sudo', '-S', '--'],
                   ['sudo', '-n', '-u', 'root', '--'], ['sudo', '-n', '--', 'sudo', '-n', '--'])]
        with mock.patch.object(subprocess, 'Popen') as spawn, mock.patch.object(sftp, 'ssh_options') as options:
            for args in cases:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    galera_host.run(args, self.record, None, 1, trace=True, host_key_alias=self.ALIAS)
            for flags in ({'trace': 1}, {'trace': None}, {'trace': True, 'read_only': True},
                          {'trace': True, 'remote_action': True}):
                with self.subTest(flags=flags), self.assertRaises(ValueError):
                    galera_host.run(['/usr/bin/bpftrace', '-f', 'json', '-'], self.record, None, 1,
                                    host_key_alias=self.ALIAS, **flags)
            for value in ('x', bytearray(b'x'), b'x' * 65537, True, 1):
                with self.subTest(value=type(value)), self.assertRaises(ValueError):
                    galera_host.run(['/usr/bin/bpftrace', '-f', 'json', '-'], self.record, None, 1,
                                    trace=True, stdin_bytes=value, host_key_alias=self.ALIAS)
            for flags in ({}, {'read_only': True}, {'remote_action': True}):
                with self.assertRaises(ValueError):
                    galera_host.run(['systemctl', 'start', 'mysql.service'], self.record, None, 1,
                                    stdin_bytes=b'x', host_key_alias=self.ALIAS, **flags)
            spawn.assert_not_called()
            options.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'local process boundary uses POSIX')
    def test_program_on_stdin_never_argv_and_eof_delivered(self):
        program = b'interval:s:5 { exit(); }\n' + b' ' * 65000
        result = self.local_run('import sys; data=sys.stdin.buffer.read(); print(len(data))',
                                argv=['sudo', '-n', '--', '/usr/bin/bpftrace', '-f', 'json', '-'],
                                trace=True, stdin_bytes=program)
        self.assertEqual(result['outcome'], 'ok')
        self.assertEqual(result['output'], str(len(program)) + '\n')
        self.assertNotIn(program[:23].decode(), ' '.join(self.spawns[0][0]))
        self.assertEqual(self.spawns[0][1]['stdin'], subprocess.PIPE)

    @unittest.skipUnless(os.name == 'posix', 'local process boundary uses POSIX')
    def test_trace_output_eight_mib_cap_and_blocked_stdin_cleanup(self):
        result = self.local_run('import sys; sys.stdout.buffer.write(b"x" * (9 << 20))',
                                argv=['/usr/bin/bpftrace', '-f', 'json', '-'], trace=True,
                                stdin_bytes=b'', cap=16 << 20)
        self.assertTrue(result['truncated'])
        self.assertEqual(len(result['output']), 8 << 20)
        result = self.local_run('import time; time.sleep(10)', argv=['/usr/bin/bpftrace', '-f', 'json', '-'],
                                trace=True, stdin_bytes=b'x' * 65536, timeout_s=0.1)
        self.assertEqual(result['outcome'], 'unknown')
        self.assertFalse(any(t.name == 'trace-ssh-input' for t in threading.enumerate()))


if __name__ == '__main__':
    unittest.main()
