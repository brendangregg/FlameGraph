# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for the fixed /usr/bin/env prefix on bpftrace < 0.20 and < 0.19.

Covers:
- Item 1: remote_trace.plan argv (sudo and root-login) across 0.14/0.17/0.18,
  0.19, and 0.20+/0.26+, token binding of the exact argv, and map-key constant.
- Item 2: galera_host._trace_tail and _command allowlist and abuse-case refusal
  (other variables, LD_PRELOAD, value changes, wrong order, extra arguments,
  relative/alternate env, non-allowlisted binary, mode confusion).
- Item 3: host_metrics.readiness sudo check argv and sudoers_line matching the
  run command for the detected version, plus root-login env form without sudo.
- Item 4: ebpf_catalog.kill_budget margins preserved below 0.19 and docstring
  note that those margins predate the cache fix.
"""
import subprocess
import unittest
from unittest import mock

from myflames import ebpf_catalog, galera_host, host_metrics, remote_trace, sftp, ssh_connections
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


class EnvPrefixPlanTests(TraceHarness):
    """Item 1 & Item 3 (root login): version-selected argv and token binding."""

    def _set_ssh_user(self, user):
        ssh_connections.save(self.store, {
            'connection': {
                'id': self.ssh['id'],
                'name': self.ssh['name'],
                'host': self.ssh['host'],
                'port': self.ssh['port'],
                'user': user,
                'auth': 'password',
            },
            'secret': 'ssh-secret-value-99',
        })
        self.ssh = ssh_connections.get(self.store, self.ssh['id'])

    def test_constants_and_trace_argv_for_all_version_bands(self):
        n = galera_host.TRACE_MAP_KEYS_MAX
        self.assertEqual(n, 16384)
        self.assertEqual(n & (n - 1), 0)  # power of 2 for BPF stackmap buckets
        self.assertGreater(n, 4096)
        self.assertEqual(galera_host.TRACE_CACHE_USER_SYMBOLS, 1)

        path = '/usr/bin/bpftrace'
        # < 0.19: both BPFTRACE_MAP_KEYS_MAX and BPFTRACE_CACHE_USER_SYMBOLS=1, BEFORE sudo
        for ver in ('0.14.0', '0.17.0', '0.18.9', 'v0.17.0'):
            prefix = [
                '/usr/bin/env',
                'BPFTRACE_MAP_KEYS_MAX=%d' % n,
                'BPFTRACE_CACHE_USER_SYMBOLS=1',
            ]
            tail = [path, '-f', 'json', '-']
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=False), prefix + tail)
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=True),
                             prefix + ['sudo', '-n', '--'] + tail)

        # 0.19.x: only BPFTRACE_MAP_KEYS_MAX (symbol cache fixed in 0.19, #2386), BEFORE sudo
        for ver in ('0.19.0', '0.19.1', 'v0.19.0'):
            prefix = [
                '/usr/bin/env',
                'BPFTRACE_MAP_KEYS_MAX=%d' % n,
            ]
            tail = [path, '-f', 'json', '-']
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=False), prefix + tail)
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=True),
                             prefix + ['sudo', '-n', '--'] + tail)

        # 0.20+: unchanged (config block supported)
        for ver in ('0.20.0', '0.20.2', '0.26.0', '1.0.0', None):
            tail = [path, '-f', 'json', '-']
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=False), tail)
            self.assertEqual(galera_host.trace_argv(path, version=ver, sudo=True),
                             ['sudo', '-n', '--'] + tail)

    def test_plan_and_run_use_env_prefix_by_version_for_sudo_and_root(self):
        n = galera_host.TRACE_MAP_KEYS_MAX
        tail = ['/usr/bin/bpftrace', '-f', 'json', '-']
        cases = (
            ('0.14.0', ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n,
                        'BPFTRACE_CACHE_USER_SYMBOLS=1']),
            ('0.17.0', ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n,
                        'BPFTRACE_CACHE_USER_SYMBOLS=1']),
            ('0.19.0', ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n]),
            ('0.20.2', []),
            ('0.26.0', []),
        )
        for is_root in (False, True):
            self._set_ssh_user('root' if is_root else 'ops')
            for ver, prefix in cases:
                with self.subTest(root=is_root, version=ver):
                    self.trace_commands.clear()
                    needs_keep = bool(prefix) and not is_root
                    self.ebpf = {
                        'bpftrace': {'path': '/usr/bin/bpftrace', 'version': ver},
                        'btf': True,
                        'sudo': {
                            'status': 'not_allowed' if is_root else 'allowed',
                            'env_keep': 'present' if needs_keep else 'not_needed',
                            'defaults_line': None,
                        },
                        'root_login': is_root,
                    }
                    expected = prefix + tail if is_root else prefix + ['sudo', '-n', '--'] + tail
                    plan = self.planned()
                    self.assertEqual(plan['command'], ' '.join(expected))
                    stored = self.workspace.remote_traces['plans'][plan['token']]
                    self.assertEqual(stored['details']['argv'], expected)
                    result = self.finish(self.start(plan))
                    self.assertEqual(result['state'], 'done', result)
                    self.assertEqual(self.trace_commands[0][0], expected)

    def test_review_token_binds_exact_env_argv(self):
        self.ebpf = {
            'bpftrace': {'path': '/usr/bin/bpftrace', 'version': '0.17.0'},
            'btf': True,
            'sudo': {'status': 'allowed', 'env_keep': 'present', 'defaults_line': None},
            'root_login': False,
        }
        plan = self.planned()
        stored = self.workspace.remote_traces['plans'][plan['token']]
        # Tampering with the reviewed argv breaks token verification before spawn.
        stored['details']['argv'] = ['sudo', '-n', '--', '/usr/bin/bpftrace', '-f', 'json', '-']
        with self.assertRaises(ValueError):
            self.start(plan)
        self.assertEqual(self.trace_commands, [])


class GaleraHostEnvAllowlistTests(unittest.TestCase):
    """Item 2: exact allowlist and abuse-case tests for galera_host."""

    RECORD = {'host': 'db1.example', 'port': 22, 'user': 'ops', '_known_hosts': '/tmp/kh'}
    ALIAS = 'db1.example'

    def test_accepts_exact_env_forms_for_trace_and_sudo_listing(self):
        n = galera_host.TRACE_MAP_KEYS_MAX
        env_prefixes = (
            [],
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n],
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n, 'BPFTRACE_CACHE_USER_SYMBOLS=1'],
        )
        for binary in ('/usr/bin/bpftrace', '/usr/sbin/bpftrace',
                       '/usr/local/bin/bpftrace', '/usr/local/sbin/bpftrace'):
            tail = [binary, '-f', 'json', '-']
            for env_prefix in env_prefixes:
                for sudo_prefix in ([], ['sudo', '-n', '--']):
                    args = env_prefix + sudo_prefix + tail
                    with self.subTest(mode='trace', args=args):
                        self.assertEqual(galera_host._command(args, trace=True), ' '.join(args))
                    for flags in ({}, {'read_only': True}, {'remote_action': True}):
                        with self.subTest(mode='wrong_flag', args=args, flags=flags):
                            with self.assertRaises(ValueError):
                                galera_host._command(args, **flags)
            sudo_list = ['sudo', '-n', '-l', '-l', '--'] + tail
            with self.subTest(mode='read_only', args=sudo_list):
                self.assertEqual(galera_host._command(sudo_list, read_only=True), ' '.join(sudo_list))
            with self.subTest(mode='list_in_trace', args=sudo_list):
                with self.assertRaises(ValueError):
                    galera_host._command(sudo_list, trace=True)

    def test_refuses_abuse_cases_before_transport(self):
        n = galera_host.TRACE_MAP_KEYS_MAX
        kv_map = 'BPFTRACE_MAP_KEYS_MAX=%d' % n
        kv_cache = 'BPFTRACE_CACHE_USER_SYMBOLS=1'
        bpf = '/usr/bin/bpftrace'
        end = [bpf, '-f', 'json', '-']

        bad_tails = [
            # Other environment variables
            ['/usr/bin/env', 'FOO=1'] + end,
            ['/usr/bin/env', kv_map, 'FOO=1'] + end,
            ['/usr/bin/env', 'BPFTRACE_STRLEN=200'] + end,
            ['/usr/bin/env', 'BPFTRACE_VMLINUX=/tmp/vmlinux'] + end,
            ['/usr/bin/env', 'BPFTRACE_BTF=/tmp/btf'] + end,
            ['/usr/bin/env', 'BPFTRACE_MAX_MAP_KEYS=%d' % n] + end,
            ['/usr/bin/env', 'PATH=/tmp'] + end,
            # LD_PRELOAD and dynamic linker injection
            ['/usr/bin/env', 'LD_PRELOAD=/tmp/evil.so'] + end,
            ['/usr/bin/env', kv_map, 'LD_PRELOAD=/tmp/evil.so'] + end,
            ['/usr/bin/env', kv_map, kv_cache, 'LD_PRELOAD=/tmp/evil.so'] + end,
            ['/usr/bin/env', 'LD_LIBRARY_PATH=/tmp'] + end,
            # Value changes
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=4096'] + end,
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=65536'] + end,
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=0'] + end,
            ['/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=0%d' % n] + end,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS=0'] + end,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS=2'] + end,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS=PER_PID'] + end,
            ['/usr/bin/env', kv_map, 'BPFTRACE_CACHE_USER_SYMBOLS='] + end,
            # Wrong order, missing first variable, bare env, duplicate variable
            ['/usr/bin/env', kv_cache, kv_map] + end,
            ['/usr/bin/env', kv_cache] + end,
            ['/usr/bin/env'] + end,
            ['/usr/bin/env', kv_map, kv_map] + end,
            ['/usr/bin/env', kv_map, kv_cache, kv_cache] + end,
            # Extra arguments / env options / trailing arguments
            ['/usr/bin/env', '-i', kv_map] + end,
            ['/usr/bin/env', '-S', kv_map] + end,
            ['/usr/bin/env', '-u', 'PATH', kv_map] + end,
            ['/usr/bin/env', '--', kv_map] + end,
            ['/usr/bin/env', kv_map, '--'] + end,
            ['/usr/bin/env', kv_map, kv_cache, '--'] + end,
            ['/usr/bin/env', kv_map, bpf, '-f', 'json', '-', 'extra'],
            ['/usr/bin/env', kv_map, bpf, '-f', 'json', '-', '-c', 'id'],
            ['/usr/bin/env', kv_map, bpf, '-e', 'BEGIN{}'],
            # Relative or alternate env path, or shell assignment without /usr/bin/env
            ['env', kv_map] + end,
            ['env', kv_map, kv_cache] + end,
            ['./env', kv_map] + end,
            ['/bin/env', kv_map] + end,
            ['/usr/local/bin/env', kv_map] + end,
            ['/usr/bin/../bin/env', kv_map] + end,
            ['/usr//bin/env', kv_map] + end,
            [kv_map] + end,
            [kv_map, kv_cache] + end,
            # Non-allowlisted binary after valid env prefix
            ['/usr/bin/env', kv_map, '/bin/sh', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, '/tmp/bpftrace', '-f', 'json', '-'],
            ['/usr/bin/env', kv_map, '/usr/bin/env', '-f', 'json', '-'],
        ]

        cases = []
        for tail in bad_tails:
            cases.append((tail, {'trace': True}))
            cases.append((['sudo', '-n', '--'] + tail, {'trace': True}))
            cases.append((['sudo', '-n', '-l', '-l', '--'] + tail, {'read_only': True}))
        # Env assignment placed before sudo's -- separator
        cases.append((['sudo', '-n', kv_map, '--'] + end, {'trace': True}))
        cases.append((['sudo', '-n', '-E', '--', '/usr/bin/env', kv_map] + end, {'trace': True}))

        with mock.patch.object(subprocess, 'Popen') as spawn, mock.patch.object(sftp, 'ssh_options') as options:
            for args, flags in cases:
                with self.subTest(args=args, flags=flags):
                    with self.assertRaises(ValueError):
                        galera_host.run(args, self.RECORD, None, 1, host_key_alias=self.ALIAS, **flags)
            spawn.assert_not_called()
            options.assert_not_called()


class ReadinessEnvSyncTests(unittest.TestCase):
    """Item 3: readiness sudo check, sudoers_line and Defaults env_keep line per version."""

    def test_readiness_sudo_check_and_sudoers_line_match_version(self):
        n = galera_host.TRACE_MAP_KEYS_MAX
        path = '/usr/bin/bpftrace'
        bpf_tail = (path, '-f', 'json', '-')
        cases = (
            ('0.14.0', ('/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n,
                        'BPFTRACE_CACHE_USER_SYMBOLS=1'),
             'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path),
            ('0.17.0', ('/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n,
                        'BPFTRACE_CACHE_USER_SYMBOLS=1'),
             'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"' % path),
            ('0.19.0', ('/usr/bin/env', 'BPFTRACE_MAP_KEYS_MAX=%d' % n),
             'Defaults!%s env_keep += "BPFTRACE_MAP_KEYS_MAX"' % path),
            ('0.20.2', (), None),
            ('0.26.0', (), None),
        )
        for ver, expected_prefix, expected_defaults in cases:
            with self.subTest(version=ver):
                calls = []

                def run_denied(argv):
                    calls.append(argv)
                    # Every command readiness executes must pass galera_host._command(read_only=True).
                    galera_host._command(argv, read_only=True)
                    if argv == (path, '--version'):
                        return {'exit_code': 0, 'output': 'bpftrace v%s\n' % ver}
                    return {'exit_code': 1, 'output': 'sudo: a password is required'}

                result = host_metrics.readiness(_ReadinessRemote(path), run_denied, user='ops')
                self.assertEqual(calls, [
                    (path, '--version'),
                    ('sudo', '-n', '-l', '-l', '--') + bpf_tail,
                ])
                self.assertEqual(result['sudo']['status'], 'password_required')
                self.assertEqual(
                    result['sudo']['sudoers_line'],
                    'ops ALL=(root) NOPASSWD: ' + ' '.join(bpf_tail),
                )
                self.assertEqual(result['sudo']['defaults_line'], expected_defaults)
                # trace_argv places /usr/bin/env before sudo -n -- (never after sudo).
                self.assertEqual(
                    tuple(galera_host.trace_argv(path, version=ver, sudo=False)),
                    expected_prefix + bpf_tail,
                )
                self.assertEqual(
                    tuple(galera_host.trace_argv(path, version=ver, sudo=True)),
                    expected_prefix + ('sudo', '-n', '--') + bpf_tail,
                )

                # Invalid/reserved user falls back to <ssh user> with the same bpftrace command.
                all_result = host_metrics.readiness(_ReadinessRemote(path), run_denied, user='ALL')
                self.assertEqual(
                    all_result['sudo']['sudoers_line'],
                    '<ssh user> ALL=(root) NOPASSWD: ' + ' '.join(bpf_tail),
                )
                self.assertEqual(all_result['sudo']['defaults_line'], expected_defaults)

                # Allowed case succeeds on the bpftrace sudo check and checks sudo -n -l below 0.20.
                def run_allowed(argv):
                    galera_host._command(argv, read_only=True)
                    if argv == (path, '--version'):
                        return {'exit_code': 0, 'output': 'bpftrace v%s\n' % ver}
                    if argv == galera_host.SUDO_LIST_C:
                        names = ' '.join(galera_host.trace_env_names(ver))
                        return {
                            'exit_code': 0,
                            'output': (
                                'Runas and Command-specific defaults for ops:\n'
                                '    Defaults!%s env_keep+="%s"\n\n'
                                'User ops may run the following commands on db1:\n'
                                '    (root) NOPASSWD: %s -f json -\n'
                            ) % (path, names, path),
                        }
                    return {'exit_code': 0, 'output': ' '.join(bpf_tail)}

                ok = host_metrics.readiness(_ReadinessRemote(path), run_allowed, user='ops')
                self.assertEqual(ok['sudo']['status'], 'allowed')
                self.assertIsNone(ok['sudo']['sudoers_line'])
                self.assertIsNone(ok['sudo']['defaults_line'])
                self.assertEqual(ok['sudo']['env_keep'], 'present' if expected_defaults else 'not_needed')


class KillBudgetDocstringTests(unittest.TestCase):
    """Below-0.20 stack margins: retuned from 120 s lab runs with env_keep (LIVE3, LIVE4)."""

    def test_below_020_margins_retuned_and_documented(self):
        # Short recordings keep their margins; 0.17-0.19 grow with the duration.
        self.assertEqual(ebpf_catalog.kill_budget('off_cpu', {'seconds': 10}, '0.14.0'), 170)
        self.assertEqual(ebpf_catalog.kill_budget('off_cpu', {'seconds': 10}, '0.17.0'), 160)
        self.assertEqual(ebpf_catalog.kill_budget('off_cpu', {'seconds': 10}, '0.18.0'), 160)
        self.assertEqual(ebpf_catalog.kill_budget('cpu_profile', {'seconds': 10}, '0.14.0'), 150)
        self.assertEqual(ebpf_catalog.kill_budget('cpu_profile', {'seconds': 10}, '0.17.0'), 105)
        self.assertEqual(ebpf_catalog.kill_budget('cpu_profile', {'seconds': 10}, '0.18.0'), 105)

        self.assertEqual(ebpf_catalog.kill_budget('off_cpu', {'seconds': 120}, '0.17.0'), 356)
        self.assertEqual(ebpf_catalog.kill_budget('cpu_profile', {'seconds': 120}, '0.17.0'), 303)
        self.assertEqual(ebpf_catalog.kill_budget('off_cpu', {'seconds': 120}, '0.14.0'), 280)

        doc = (ebpf_catalog.kill_budget.__doc__ or '').lower()
        self.assertIn('env_keep', doc)
        self.assertIn('120 s', doc)
        self.assertIn('cache_user_symbols', doc)


if __name__ == '__main__':
    unittest.main()
