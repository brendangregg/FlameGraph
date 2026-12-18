# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Abuse cases for sudo Defaults parsing and readiness capability facts."""
import subprocess
import sys
import unittest
from unittest import mock

from myflames import ebpf_catalog, galera_host, host_metrics, remote_service, remote_trace
from test_remote_trace import TraceHarness
from test_remote_trace_secfix5_cmd import _sudo_listing


PATH = '/usr/bin/bpftrace'
NAMES = ('BPFTRACE_MAP_KEYS_MAX', 'BPFTRACE_CACHE_USER_SYMBOLS')
KEEP = '    Defaults!%s env_keep += "%s"' % (PATH, ' '.join(NAMES))


class SudoDefaultsTests(unittest.TestCase):
    def test_hostile_selectors_complete_quickly(self):
        # A subprocess timeout makes an exponential regression fail without hanging the suite.
        code = '''import sys, time
from myflames.host_metrics import _parse_sudo_env_keep
from myflames import galera_host
entry = "Defaults" + sys.argv[1] + ",".join(["a"] * 40) + ","
listing = "Runas and Command-specific defaults for ops:\\n    " + entry + "\\n"
start = time.monotonic()
result = _parse_sudo_env_keep(listing, "/usr/bin/bpftrace", ("BPFTRACE_MAP_KEYS_MAX",))
print(result, time.monotonic() - start)
'''
        for selector in ('!', '>'):
            with self.subTest(selector=selector):
                try:
                    result = subprocess.run([sys.executable, '-c', code, selector],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            universal_newlines=True, timeout=1)
                except subprocess.TimeoutExpired:
                    self.fail('hostile %s selector exceeded one second' % selector)
                self.assertEqual(result.returncode, 0, result.stderr)
                state, elapsed = result.stdout.split()
                self.assertEqual(state, 'unknown')
                self.assertLess(float(elapsed), 0.1)

    def test_disabling_or_deleting_is_unknown(self):
        for setting in ('!env_reset', 'env_delete += "BPFTRACE_MAP_KEYS_MAX"',
                        'env_delete = "BPFTRACE_CACHE_USER_SYMBOLS"'):
            for scope in ('global', 'command'):
                with self.subTest(setting=setting, scope=scope):
                    matching = '    env_reset, ' + setting if scope == 'global' else '    env_reset'
                    cmd = KEEP + ('\n    Defaults!%s %s' % (PATH, setting) if scope == 'command' else '')
                    listing = _sudo_listing(matching=matching, cmd_defaults=cmd)
                    self.assertEqual(host_metrics._parse_sudo_env_keep(listing, PATH, NAMES), 'unknown')

    def test_ubuntu_env_reset_is_neutral(self):
        listing = _sudo_listing(matching='    env_reset, mail_badpass, secure_path="/usr/bin"',
                                cmd_defaults=KEEP)
        self.assertEqual(host_metrics._parse_sudo_env_keep(listing, PATH, NAMES), 'present')

    def test_real_host_listings_stay_decidable(self):
        # Matching Defaults as Ubuntu 22.04, Debian 12 and Rocky 9 print them (lab, 2026-12-18).
        ubuntu = ('    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:'
                  '/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty')
        rocky = ('    !visiblepw, always_set_home, match_group_by_gid, always_query_group_plugin, env_reset, '
                 'env_keep="COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS", '
                 'env_keep+="MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE", '
                 'env_keep+="LC_TIME LC_ALL LANGUAGE LINGUAS _XKB_CHARSET XAUTHORITY", '
                 'secure_path=/sbin\\:/bin\\:/usr/sbin\\:/usr/bin')
        for name, matching in (('ubuntu', ubuntu), ('rocky', rocky)):
            with self.subTest(host=name):
                self.assertEqual(host_metrics._parse_sudo_env_keep(
                    _sudo_listing(matching=matching, cmd_defaults=KEEP), PATH, NAMES), 'present')
                self.assertEqual(host_metrics._parse_sudo_env_keep(
                    _sudo_listing(matching=matching), PATH, NAMES), 'missing')

    def test_scopes_and_incomplete_listing(self):
        other = '    Defaults!/usr/bin/other !env_reset, env_delete += "X"'
        self.assertEqual(host_metrics._parse_sudo_env_keep(
            _sudo_listing(matching='    env_reset', cmd_defaults=KEEP + '\n' + other), PATH, NAMES), 'present')
        self.assertEqual(host_metrics._parse_sudo_env_keep(
            _sudo_listing(matching='    !env_reset'), PATH, NAMES), 'unknown')
        for selector in ('>root', '!ALIAS'):
            listing = _sudo_listing(cmd_defaults=KEEP + '\n    Defaults%s env_delete += "X"' % selector)
            self.assertEqual(host_metrics._parse_sudo_env_keep(listing, PATH, NAMES), 'unknown')


class ReadinessFactsTests(TraceHarness):
    def test_only_allowlisted_path_and_strict_version_are_restored(self):
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        for path, version in ((PATH, '0.21.0'), ('/tmp/bin/bpftrace', '0.21.0secret'),
                              (PATH, '0.21.0\n')):
            raw = {'bpftrace': {'path': path, 'version': version, 'detail': 'bin 1'}}
            redacted = remote_trace._redact_value(raw, ('bin', '1'))
            remote_trace._restore_bpftrace_facts(redacted, raw)
            self.assertEqual(redacted['bpftrace']['path'], path if path == PATH else '/tmp/[redacted]/bpftrace')
            self.assertEqual(redacted['bpftrace']['version'], version if version == '0.21.0' else version.replace('1', '[redacted]'))
            self.assertEqual(redacted['bpftrace']['detail'], '[redacted] [redacted]')

    def test_one_character_secret_keeps_capabilities_and_redacts_detail(self):
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        self.ebpf['bpftrace']['version'] = '0.21.0'
        self.ebpf['bpftrace']['detail'] = 'private 1 marker'
        self.catalog.entries.side_effect = ebpf_catalog.entries
        with mock.patch.object(remote_service, '_secret', return_value='1'):
            target = remote_trace._target(self.workspace, self._conn_dict())
            with mock.patch.object(remote_trace, '_prove', return_value={'status': 'proved', 'pid': 104, 'start_time': 333}):
                ready = remote_trace._readiness(self.workspace, target, self.remote, None, '1')
            # RR6 finding 4: the shown version is host text, so a secret in it
            # stays redacted; the capability (catalog, planned argv) keeps the
            # validated version internally.
            self.assertEqual(ready['ebpf']['bpftrace']['version'], '0.2[redacted].0')
            self.assertEqual(ready['ebpf']['bpftrace']['path'], PATH)
            self.assertEqual(ready['ebpf']['bpftrace']['detail'], 'private [redacted] marker')
            self.assertTrue(any(entry['enabled'] for entry in ready['catalog']))
            plan = self.planned()
            stored = self.workspace.remote_traces['plans'][plan['token']]['details']
            self.assertEqual(stored['argv'], galera_host.trace_argv(PATH, version='0.21.0', sudo=True))

    def test_public_readiness_keeps_the_validated_version(self):
        # The API wrapper redacts the session password again; it must not undo the restore.
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        self.ebpf['bpftrace']['version'] = '0.21.0'
        self.ebpf['bpftrace']['detail'] = 'private 1 marker'
        self.catalog.entries.side_effect = ebpf_catalog.entries
        conn = dict(self._conn_dict(), password='1')
        with mock.patch.object(remote_trace, '_prove', return_value={'status': 'proved', 'pid': 104, 'start_time': 333}):
            shown = remote_trace.readiness({'connection': conn}, self.workspace)
        self.assertEqual(shown['state'], 'ready')
        self.assertTrue(any(entry['enabled'] for entry in shown['catalog']))
        self.assertEqual(shown['ebpf']['bpftrace']['version'], '0.2[redacted].0')
        self.assertEqual(shown['ebpf']['bpftrace']['detail'], 'private [redacted] marker')
