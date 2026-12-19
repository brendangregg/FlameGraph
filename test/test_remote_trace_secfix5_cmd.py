# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Regression and abuse tests for SECFIX5-CMD:
never grant sudo on /usr/bin/env, env-before-sudo command shapes,
Defaults!<bpftrace> env_keep detection and readiness/plan fixes.
"""
import subprocess
import unittest
from unittest import mock

from myflames import ebpf_catalog, galera_host, host_metrics, remote_actions, remote_trace, sftp, ssh_connections
from test_remote_trace import TraceHarness


class _ReadinessRemote(object):
    """Minimal SFTP double for host_metrics.readiness."""

    def __init__(self, bpftrace_path='/usr/bin/bpftrace', btf=True):
        self.exists_paths = set()
        if bpftrace_path:
            self.exists_paths.add(bpftrace_path)
        if btf:
            self.exists_paths.add('/sys/kernel/btf/vmlinux')
        self.files = {
            '/sys/kernel/security/lockdown': b'none [integrity] confidentiality\n',
            '/proc/sys/kernel/unprivileged_bpf_disabled': b'2\n',
            '/proc/sys/kernel/perf_event_paranoid': b'4\n',
            '/proc/sys/kernel/kptr_restrict': b'1\n',
            '/etc/os-release': b'ID=debian\nVERSION_ID="12"\n',
        }

    def lstat(self, path):
        if path in self.exists_paths:
            return {'size': 1}
        err = OSError('missing')
        err.reason = 'missing'
        raise err

    def read_pseudo(self, path, limit=65536):
        if path in self.files:
            return self.files[path]
        err = OSError('missing')
        err.reason = 'missing'
        raise err


def _sudo_listing(user='ops', host='db1', matching=None, cmd_defaults=None, commands=None):
    parts = []
    if matching is not None:
        parts.append('Matching Defaults entries for %s on %s:\n%s' % (user, host, matching))
    if cmd_defaults is not None:
        parts.append('Runas and Command-specific defaults for %s:\n%s' % (user, cmd_defaults))
    if commands is not None:
        parts.append('User %s may run the following commands on %s:\n%s' % (user, host, commands))
    return '\n\n'.join(parts) + '\n'


class Secfix5CommandShapeTests(unittest.TestCase):
    """Command shapes accepted and refused by galera_host."""

    RECORD = {'host': 'db1.example', 'port': 22, 'user': 'ops', '_known_hosts': '/tmp/kh'}
    ALIAS = 'db1.example'

    def test_env_before_sudo_accepted_and_sudo_before_env_refused(self):
        kv_map = 'BPFTRACE_MAP_KEYS_MAX=%d' % galera_host.TRACE_MAP_KEYS_MAX
        kv_cache = 'BPFTRACE_CACHE_USER_SYMBOLS=%d' % galera_host.TRACE_CACHE_USER_SYMBOLS

        for path in host_metrics.BPFTRACE_PATHS:
            # trace_argv puts /usr/bin/env BEFORE sudo -n -- for < 0.20, and never after sudo.
            for ver in ('0.14.0', '0.17.0', '0.18.9'):
                argv = galera_host.trace_argv(path, version=ver, sudo=True)
                self.assertEqual(
                    argv,
                    ['/usr/bin/env', kv_map, kv_cache, 'sudo', '-n', '--', path, '-f', 'json', '-'],
                )
                self.assertEqual(galera_host._command(argv, trace=True), ' '.join(argv))
                root_argv = galera_host.trace_argv(path, version=ver, sudo=False)
                self.assertEqual(
                    root_argv,
                    ['/usr/bin/env', kv_map, kv_cache, path, '-f', 'json', '-'],
                )
                self.assertEqual(galera_host._command(root_argv, trace=True), ' '.join(root_argv))

            for ver in ('0.19.0', '0.19.1'):
                argv = galera_host.trace_argv(path, version=ver, sudo=True)
                self.assertEqual(
                    argv,
                    ['/usr/bin/env', kv_map, 'sudo', '-n', '--', path, '-f', 'json', '-'],
                )
                self.assertEqual(galera_host._command(argv, trace=True), ' '.join(argv))
                root_argv = galera_host.trace_argv(path, version=ver, sudo=False)
                self.assertEqual(
                    root_argv,
                    ['/usr/bin/env', kv_map, path, '-f', 'json', '-'],
                )
                self.assertEqual(galera_host._command(root_argv, trace=True), ' '.join(root_argv))

            for ver in ('0.20.0', '0.20.2', '0.26.0'):
                argv = galera_host.trace_argv(path, version=ver, sudo=True)
                self.assertEqual(argv, ['sudo', '-n', '--', path, '-f', 'json', '-'])
                self.assertEqual(galera_host._command(argv, trace=True), ' '.join(argv))
                root_argv = galera_host.trace_argv(path, version=ver, sudo=False)
                self.assertEqual(root_argv, [path, '-f', 'json', '-'])
                self.assertEqual(galera_host._command(root_argv, trace=True), ' '.join(root_argv))

            # sudo BEFORE /usr/bin/env MUST be refused in trace and read_only sudo-listing modes.
            for env_prefix in (
                ['/usr/bin/env', kv_map],
                ['/usr/bin/env', kv_map, kv_cache],
            ):
                bad_trace = ['sudo', '-n', '--'] + env_prefix + [path, '-f', 'json', '-']
                with self.subTest(bad_trace=bad_trace), self.assertRaises(ValueError):
                    galera_host._command(bad_trace, trace=True)
                bad_list = ['sudo', '-n', '-l', '-l', '--'] + env_prefix + [path, '-f', 'json', '-']
                with self.subTest(bad_list=bad_list), self.assertRaises(ValueError):
                    galera_host._command(bad_list, read_only=True)
                bad_env_list = env_prefix + ['sudo', '-n', '-l', '-l', '--', path, '-f', 'json', '-']
                with self.subTest(bad_env_list=bad_env_list), self.assertRaises(ValueError):
                    galera_host._command(bad_env_list, read_only=True)

    def test_bare_bpftrace_refused_in_every_trace_and_read_shape(self):
        kv_map = 'BPFTRACE_MAP_KEYS_MAX=%d' % galera_host.TRACE_MAP_KEYS_MAX
        kv_cache = 'BPFTRACE_CACHE_USER_SYMBOLS=%d' % galera_host.TRACE_CACHE_USER_SYMBOLS

        with self.assertRaises(ValueError):
            galera_host.trace_tail('bpftrace', version='0.20.2')
        with self.assertRaises(ValueError):
            galera_host.trace_argv('bpftrace', version='0.17.0', sudo=True)

        bad_trace = [
            ['bpftrace', '-f', 'json', '-'],
            ['sudo', '-n', '--', 'bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, 'bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, 'sudo', '-n', '--', 'bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, kv_cache, 'bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, kv_cache, 'sudo', '-n', '--', 'bpftrace', '-f', 'json', '-'],
        ]
        for args in bad_trace:
            with self.subTest(trace_args=args), self.assertRaises(ValueError):
                galera_host._command(args, trace=True)

        bad_read = [
            ['bpftrace', '--version'],
            ['sudo', '-n', '-l', '-l', '--', 'bpftrace', '-f', 'json', '-'],
        ]
        for args in bad_read:
            with self.subTest(read_args=args), self.assertRaises(ValueError):
                galera_host._command(args, read_only=True)

    def test_extra_or_changed_assignments_refused_with_env_before_sudo(self):
        kv_map = 'BPFTRACE_MAP_KEYS_MAX=%d' % galera_host.TRACE_MAP_KEYS_MAX
        kv_cache = 'BPFTRACE_CACHE_USER_SYMBOLS=%d' % galera_host.TRACE_CACHE_USER_SYMBOLS
        tail = ['sudo', '-n', '--', '/usr/bin/bpftrace', '-f', 'json', '-']

        # Exact assignments before sudo are accepted; any changed/extra/reordered assignment is refused.
        for good in (
            ['/usr/bin/env', kv_map] + tail,
            ['/usr/bin/env', kv_map, kv_cache] + tail,
        ):
            self.assertEqual(galera_host._command(good, trace=True), ' '.join(good))

        bad_cases = [
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=4096'] + tail,
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=32768'] + tail,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS=0'] + tail,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS=2'] + tail,
            ['/usr/bin/env', kv_map, 'FOO=1'] + tail,
            ['/usr/bin/env', kv_map, kv_cache, 'LD_PRELOAD=/tmp/x.so'] + tail,
            ['/usr/bin/env', kv_cache, kv_map] + tail,
            ['/usr/bin/env', kv_cache] + tail,
            ['/usr/bin/env'] + tail,
            ['/usr/bin/env', '-i', kv_map] + tail,
            ['/usr/bin/env', '--', kv_map] + tail,
            ['env', kv_map] + tail,
            ['/bin/env', kv_map] + tail,
            ['/usr/bin/env', kv_map, 'sudo', '-n', '-E', '--', '/usr/bin/bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, 'sudo', '-n', '--', 'sudo', '-n', '--', '/usr/bin/bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, 'sudo', '-n', '--', '/bin/sh', '-f', 'json', '-'],
        ]
        with mock.patch.object(subprocess, 'Popen') as spawn, mock.patch.object(sftp, 'ssh_options') as options:
            for args in bad_cases:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    galera_host.run(args, self.RECORD, None, 1, trace=True, host_key_alias=self.ALIAS)
            spawn.assert_not_called()
            options.assert_not_called()

    def test_sudo_n_l_exact_read_shape(self):
        # The full listing runs in the C locale (sudo translates its headers).
        listing = list(galera_host.SUDO_LIST_C)
        self.assertEqual(galera_host._command(listing, read_only=True), '/usr/bin/env LC_ALL=C sudo -n -l')
        for flags in ({}, {'trace': True}, {'remote_action': True}):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                galera_host._command(listing, **flags)
        for bad in (
            ['sudo', '-n', '-l'],
            ['/usr/bin/env', 'LC_ALL=C', 'sudo', '-n', '-l', 'extra'],
            ['/usr/bin/env', 'LC_ALL=en_US.UTF-8', 'sudo', '-n', '-l'],
            ['/usr/bin/env', 'LD_PRELOAD=/tmp/x.so', 'sudo', '-n', '-l'],
            ['sudo', '-n', '-l', '--', '/usr/bin/bpftrace', '-f', 'json', '-'],
            ['sudo', '-n', '-l', 'extra'],
            ['sudo', '-l'],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                galera_host._command(bad, read_only=True)


class Secfix5ReadinessTests(unittest.TestCase):
    """Readiness sudoers lines, Defaults env_keep detection, unknown version, secret-safe version."""

    def test_sudoers_line_and_defaults_line_per_version(self):
        path = '/usr/bin/bpftrace'
        expected_rule = 'ops ALL=(root) NOPASSWD: %s -f json -' % path
        cases = (
            ('0.14.0', 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path, True),
            ('0.17.0', 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path, True),
            ('0.19.0', 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX"' % path, True),
            ('0.20.0', None, False),
            ('0.26.0', None, False),
        )
        for ver, expected_defaults, needs_defaults in cases:
            with self.subTest(version=ver):
                calls = []

                def run_denied(argv):
                    calls.append(argv)
                    galera_host._command(argv, read_only=True)
                    if argv == (path, '--version'):
                        return {'exit_code': 0, 'output': 'bpftrace v%s\n' % ver}
                    return {'exit_code': 1, 'output': 'sudo: a password is required'}

                denied = host_metrics.readiness(_ReadinessRemote(path), run_denied, user='ops')
                # Sudo check is ALWAYS sudo -n -l -l -- <bpftrace> -f json - (never /usr/bin/env).
                self.assertEqual(calls, [
                    (path, '--version'),
                    ('sudo', '-n', '-l', '-l', '--', path, '-f', 'json', '-'),
                ])
                self.assertEqual(denied['sudo']['status'], 'password_required')
                self.assertEqual(denied['sudo']['sudoers_line'], expected_rule)
                self.assertNotIn('/usr/bin/env', denied['sudo']['sudoers_line'])
                self.assertEqual(denied['sudo']['defaults_line'], expected_defaults)
                self.assertEqual(denied['sudo']['env_keep'], 'unknown' if needs_defaults else 'not_needed')

                # Allowed with Defaults line present on < 0.20 hides defaults_line and reports present.
                allowed_calls = []

                def run_allowed_present(argv):
                    allowed_calls.append(argv)
                    galera_host._command(argv, read_only=True)
                    if argv == (path, '--version'):
                        return {'exit_code': 0, 'output': 'bpftrace v%s\n' % ver}
                    if argv == ('sudo', '-n', '-l', '-l', '--', path, '-f', 'json', '-'):
                        return {'exit_code': 0, 'output': '%s -f json -\n' % path}
                    if argv == galera_host.SUDO_LIST_C:
                        names = 'BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS' if ver < '0.19' else 'BPFTRACE_MAP_KEYS_MAX'
                        return {
                            'exit_code': 0,
                            'output': _sudo_listing(
                                matching='    env_reset, secure_path=/usr/sbin\\:/usr/bin',
                                cmd_defaults='    Defaults!%s env_keep+="%s"' % (path, names),
                                commands='    (root) NOPASSWD: %s -f json -' % path,
                            ),
                        }
                    raise AssertionError('unexpected argv %r' % (argv,))

                ok = host_metrics.readiness(_ReadinessRemote(path), run_allowed_present, user='ops')
                self.assertEqual(ok['sudo']['status'], 'allowed')
                self.assertIsNone(ok['sudo']['sudoers_line'])
                self.assertIsNone(ok['sudo']['defaults_line'])
                self.assertEqual(ok['sudo']['env_keep'], 'present' if needs_defaults else 'not_needed')
                if needs_defaults:
                    self.assertIn(galera_host.SUDO_LIST_C, allowed_calls)
                else:
                    self.assertNotIn(galera_host.SUDO_LIST_C, allowed_calls)

                # Root login never needs env_keep or Defaults line, and never runs sudo -n -l.
                root_calls = []

                def run_root(argv):
                    root_calls.append(argv)
                    galera_host._command(argv, read_only=True)
                    if argv == (path, '--version'):
                        return {'exit_code': 0, 'output': 'bpftrace v%s\n' % ver}
                    return {'exit_code': 0, 'output': '%s -f json -\n' % path}

                root_res = host_metrics.readiness(_ReadinessRemote(path), run_root, user='root')
                self.assertTrue(root_res['root_login'])
                self.assertEqual(root_res['sudo']['env_keep'], 'not_needed')
                self.assertIsNone(root_res['sudo']['defaults_line'])
                self.assertNotIn(galera_host.SUDO_LIST_C, root_calls)

    def test_env_keep_detection_present_missing_unknown_and_cmnd_alias(self):
        path = '/usr/bin/bpftrace'
        expected_defaults_017 = 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path

        def check_017(list_result):
            def run(argv):
                galera_host._command(argv, read_only=True)
                if argv == (path, '--version'):
                    return {'exit_code': 0, 'output': 'bpftrace v0.17.0\n'}
                if argv == ('sudo', '-n', '-l', '-l', '--', path, '-f', 'json', '-'):
                    return {'exit_code': 0, 'output': '%s -f json -\n' % path}
                if argv == galera_host.SUDO_LIST_C:
                    return list_result
                raise AssertionError('unexpected argv %r' % (argv,))
            return host_metrics.readiness(_ReadinessRemote(path), run, user='ops')

        # Missing: valid sudo -n -l with no Runas/Command-specific defaults section.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                matching='    env_reset, mail_badpass',
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'missing')
        self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

        # Missing: global Matching Defaults has env_keep, NOT command-specific Defaults!.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                matching='    env_reset, env_keep+="BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"',
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'missing')
        self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

        # Missing: only one of the two required vars on 0.17.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                cmd_defaults='    Defaults!/usr/bin/bpftrace env_keep+="BPFTRACE_MAP_KEYS_MAX"',
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'missing')
        self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

        # Missing: different bpftrace path in Defaults!.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                cmd_defaults='    Defaults!/usr/local/bin/bpftrace env_keep+="BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"',
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'missing')

        # Missing: added then removed via env_keep-=.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                cmd_defaults=(
                    '    Defaults!/usr/bin/bpftrace env_keep+="BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"\n'
                    '    Defaults!/usr/bin/bpftrace env_keep-="BPFTRACE_CACHE_USER_SYMBOLS"'
                ),
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'missing')

        # Present: two separate Defaults! lines covering both variables.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                cmd_defaults=(
                    '    Defaults!/usr/bin/bpftrace env_keep+=BPFTRACE_MAP_KEYS_MAX\n'
                    '    Defaults!/usr/bin/bpftrace env_keep+=BPFTRACE_CACHE_USER_SYMBOLS'
                ),
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'present')
        self.assertIsNone(res['sudo']['defaults_line'])

        # Unknown: Cmnd_Alias form.
        res = check_017({
            'exit_code': 0,
            'output': _sudo_listing(
                cmd_defaults='    Defaults!BPFTRACE env_keep+="BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"',
                commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
            ),
        })
        self.assertEqual(res['sudo']['env_keep'], 'unknown')
        self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

        # Unknown: listing failed.
        res = check_017({'exit_code': 1, 'output': 'sudo: a password is required'})
        self.assertEqual(res['sudo']['env_keep'], 'unknown')
        self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

        # Unknown: unparsable output / truncated output.
        for bad in (
            {'exit_code': 0, 'output': 'unexpected text'},
            {
                'exit_code': 0,
                'truncated': True,
                'output': _sudo_listing(
                    cmd_defaults='    Defaults!/usr/bin/bpftrace env_keep+="BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"',
                    commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
                ),
            },
            {
                'exit_code': 0,
                'output': _sudo_listing(
                    cmd_defaults='    Defaults!/usr/bin/bpftrace env_keep+="unclosed',
                    commands='    (root) NOPASSWD: /usr/bin/bpftrace -f json -',
                ),
            },
        ):
            res = check_017(bad)
            self.assertEqual(res['sudo']['env_keep'], 'unknown')
            self.assertEqual(res['sudo']['defaults_line'], expected_defaults_017)

    def test_unknown_version_skips_sudo_check_and_hides_sudoers_line(self):
        path = '/usr/bin/bpftrace'
        for version_reply in (
            {'exit_code': 1, 'output': 'bpftrace: error while loading shared libraries\n'},
            {'exit_code': 0, 'output': 'unexpected banner without version\n'},
            {'exit_code': 0, 'output': 'bpftrace v0.2[redacted].0\n'},
        ):
            with self.subTest(reply=version_reply):
                calls = []

                def run(argv):
                    calls.append(argv)
                    return version_reply

                result = host_metrics.readiness(_ReadinessRemote(path), run, user='ops')
                self.assertEqual(calls, [(path, '--version')])
                self.assertIsNone(result['bpftrace']['version'])
                self.assertEqual(result['sudo']['status'], 'unknown')
                self.assertTrue(result['sudo']['detail'])
                self.assertIsNone(result['sudo']['sudoers_line'])
                self.assertIsNone(result['sudo']['defaults_line'])

    def test_one_char_password_does_not_truncate_bpftrace_0210_version(self):
        path = '/usr/bin/bpftrace'
        calls = []

        def run(argv):
            calls.append(argv)
            if argv == (path, '--version'):
                raw = b'bpftrace v0.21.0\n'
                res = galera_host.HostResult(
                    exit_code=0,
                    output=galera_host._safe_output(raw, '1'),
                    truncated=False,
                    outcome='ok',
                    reason=None,
                )
                res._parse_text = galera_host._safe_output(raw, None)
                return res
            return {'exit_code': 1, 'output': 'sudo: a password is required'}

        result = host_metrics.readiness(_ReadinessRemote(path), run, user='ops')
        self.assertEqual(result['bpftrace']['version'], '0.21.0')
        self.assertEqual(calls, [
            (path, '--version'),
            ('sudo', '-n', '-l', '-l', '--', path, '-f', 'json', '-'),
        ])
        self.assertEqual(result['sudo']['sudoers_line'], 'ops ALL=(root) NOPASSWD: /usr/bin/bpftrace -f json -')
        self.assertEqual(result['sudo']['env_keep'], 'not_needed')
        self.assertIsNone(result['sudo']['defaults_line'])


class Secfix5RemoteTraceTests(TraceHarness):
    """remote_trace._readiness passes SSH user; plan enforces env_keep on stack recordings."""

    def test_readiness_passes_ssh_user_so_sudoers_line_names_it(self):
        # Use real host_metrics.readiness through remote_trace._readiness.
        self.metrics.readiness.side_effect = host_metrics.readiness

        orig_fake = self._fake_host_run

        def fake_run(argv, ssh, secret, timeout, **kwargs):
            if tuple(argv) == ('/usr/bin/bpftrace', '--version'):
                return {'exit_code': 0, 'outcome': 'ok', 'output': 'bpftrace v0.20.2\n', 'truncated': False}
            if tuple(argv) == ('sudo', '-n', '-l', '-l', '--', '/usr/bin/bpftrace', '-f', 'json', '-'):
                return {'exit_code': 1, 'outcome': 'error', 'output': 'sudo: a password is required\n', 'truncated': False}
            return orig_fake(argv, ssh, secret, timeout, **kwargs)

        self._fake_host_run = fake_run
        self.remote.lstat = mock.Mock(side_effect=lambda p: {'size': 1} if p in ('/usr/bin/bpftrace', '/sys/kernel/btf/vmlinux') else (_ for _ in ()).throw(OSError('missing')))
        orig_read_pseudo = self.read_pseudo
        self.remote.read_pseudo = lambda p, limit=65536: (
            b'ID=debian\n' if p == '/etc/os-release'
            else orig_read_pseudo(p, limit) if p.startswith('/proc/') and p.endswith('/stat')
            else (_ for _ in ()).throw(OSError('missing'))
        )

        ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(ready['ssh']['user'], self.ssh['user'])
        self.assertEqual(
            ready['ebpf']['sudo']['sudoers_line'],
            '%s ALL=(root) NOPASSWD: /usr/bin/bpftrace -f json -' % self.ssh['user'],
        )
        self.assertNotIn('<ssh user>', ready['ebpf']['sudo']['sudoers_line'])

    def test_plan_refuses_stack_recordings_below_020_under_sudo_without_env_keep(self):
        path = '/usr/bin/bpftrace'
        self.catalog.CATALOG = (
            mock.Mock(id='cpu_profile', kind='stacks'),
            mock.Mock(id='off_cpu', kind='stacks'),
            mock.Mock(id='syscalls', kind='table'),
        )
        self.entries = [
            {'id': 'cpu_profile', 'kind': 'stacks', 'enabled': True, 'why_not': None, 'overhead': 'low',
             'options': {'seconds': {'min': 5, 'max': 120, 'default': 30}}},
            {'id': 'off_cpu', 'kind': 'stacks', 'enabled': True, 'why_not': None, 'overhead': 'medium',
             'options': {'seconds': {'min': 5, 'max': 120, 'default': 30}}},
            {'id': 'syscalls', 'kind': 'table', 'enabled': True, 'why_not': None, 'overhead': 'high',
             'options': {'seconds': {'min': 5, 'max': 30, 'default': 10},
                         'acknowledge_overhead': {'type': 'bool', 'required': True}}},
        ]

        cases = (
            ('0.17.0', 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path),
            ('0.19.0', 'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX"' % path),
        )
        for ver, expected_defaults in cases:
            for env_keep_state in ('missing', 'unknown'):
                self.ebpf = {
                    'bpftrace': {'path': path, 'version': ver},
                    'btf': True,
                    'sudo': {
                        'status': 'allowed',
                        'env_keep': env_keep_state,
                        'defaults_line': expected_defaults,
                    },
                    'root_login': False,
                }
                for stack_id in ('cpu_profile', 'off_cpu'):
                    with self.subTest(ver=ver, env_keep=env_keep_state, catalog_id=stack_id):
                        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                            self.planned(catalog_id=stack_id, options={'seconds': 5})
                        self.assertIn(expected_defaults, str(caught.exception))
                        self.assertEqual(caught.exception.sudoers_line, expected_defaults)

                # Non-stack recording still plans and runs, carrying a clear note.
                with self.subTest(ver=ver, env_keep=env_keep_state, catalog_id='syscalls'):
                    plan = self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})
                    self.assertIn('4096', plan.get('note', ''))
                    self.assertIn('slowly', plan.get('note', ''))
                    self.assertIn(expected_defaults, plan.get('note', ''))
                    self.assertTrue(plan['command'].startswith('/usr/bin/env '))
                    self.assertIn(' sudo -n -- %s -f json -' % path, plan['command'])

        # With env_keep present, stack recordings plan cleanly without a warning note.
        self.ebpf = {
            'bpftrace': {'path': path, 'version': '0.17.0'},
            'btf': True,
            'sudo': {'status': 'allowed', 'env_keep': 'present', 'defaults_line': None},
            'root_login': False,
        }
        plan = self.planned(catalog_id='cpu_profile', options={'seconds': 5})
        self.assertIsNone(plan.get('note'))
        self.assertEqual(
            plan['command'],
            '/usr/bin/env BPFTRACE_MAP_KEYS_MAX=16384 BPFTRACE_CACHE_USER_SYMBOLS=1 '
            'sudo -n -- /usr/bin/bpftrace -f json -',
        )

        # With root login, stack recordings on 0.17.0 plan without sudo and without env_keep.
        ssh_connections.save(self.store, {
            'connection': {
                'id': self.ssh['id'],
                'name': self.ssh['name'],
                'host': self.ssh['host'],
                'port': self.ssh['port'],
                'user': 'root',
                'auth': 'password',
            },
            'secret': 'ssh-secret-value-99',
        })
        self.ssh = ssh_connections.get(self.store, self.ssh['id'])
        self.ebpf = {
            'bpftrace': {'path': path, 'version': '0.17.0'},
            'btf': True,
            'sudo': {'status': 'not_allowed', 'env_keep': 'not_needed', 'defaults_line': None},
            'root_login': True,
        }
        root_plan = self.planned(catalog_id='cpu_profile', options={'seconds': 5})
        self.assertIsNone(root_plan.get('note'))
        self.assertEqual(
            root_plan['command'],
            '/usr/bin/env BPFTRACE_MAP_KEYS_MAX=16384 BPFTRACE_CACHE_USER_SYMBOLS=1 '
            '/usr/bin/bpftrace -f json -',
        )



class Secfix5CatalogEnvKeepTests(unittest.TestCase):
    """The catalog shows why a stack recording waits for the Defaults line."""

    def _ready(self, env_keep, root=False):
        sudo = {'status': 'allowed', 'detail': '', 'sudoers_line': None}
        if env_keep is not None:
            sudo['env_keep'] = env_keep
        return {'ebpf': {'bpftrace': {'path': '/usr/bin/bpftrace', 'version': None}, 'btf': True,
                         'sudo': sudo, 'root_login': root}}

    def _enabled(self, version, env_keep, root=False):
        return {e['id']: (e['enabled'], e['why_not'])
                for e in ebpf_catalog.entries(version, self._ready(env_keep, root))}

    def test_stack_entries_wait_for_env_keep_below_020(self):
        for version in ('0.14.0', '0.17.0', '0.19.1'):
            for env_keep in ('missing', 'unknown'):
                with self.subTest(version=version, env_keep=env_keep):
                    got = self._enabled(version, env_keep)
                    for stack in ('cpu_profile', 'off_cpu'):
                        self.assertFalse(got[stack][0])
                        self.assertIn('sudoers Defaults line', got[stack][1])
                        self.assertIn(version, got[stack][1])
                    self.assertTrue(got['fsync_by_file'][0], got['fsync_by_file'][1])

    def test_stack_entries_stay_enabled_when_env_keep_is_not_a_question(self):
        cases = (
            ('0.17.0', 'present', False),
            ('0.17.0', 'missing', True),
            ('0.20.2', 'missing', False),
            ('0.26.0', 'unknown', False),
            ('0.17.0', None, False),
        )
        for version, env_keep, root in cases:
            with self.subTest(version=version, env_keep=env_keep, root=root):
                got = self._enabled(version, env_keep, root)
                for stack in ('cpu_profile', 'off_cpu'):
                    self.assertTrue(got[stack][0], got[stack][1])


if __name__ == '__main__':
    unittest.main()
