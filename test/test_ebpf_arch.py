"""Tests for host architecture detection via ELF head, plan binding, and syscalls parsing."""
import copy
import json
import stat
import struct
import unittest
from unittest import mock

from myflames import ebpf_catalog, host_metrics as hm, remote_trace, sftp
from test_remote_trace import TraceHarness
from test_sftp import Isolated


def _elf_header(ei_class=2, ei_data=1, e_machine=62, machine_endian=None):
    endian = '<' if (machine_endian or ei_data) == 1 else '>'
    # 16-byte e_ident + 2-byte e_type + 2-byte e_machine = 20 bytes
    ident = bytearray(16)
    ident[0:4] = b'\x7fELF'
    ident[4] = ei_class
    ident[5] = ei_data
    return bytes(ident) + struct.pack(endian + 'HH', 3, e_machine)


class TestArchReadinessOverSftp(Isolated):
    def _run(self, argv):
        if len(argv) >= 2 and argv[1] == '--version':
            return {'exit_code': 0, 'output': 'bpftrace v0.20.2\n'}
        return {'exit_code': 0, 'output': ''}

    def test_detects_x86_64_and_aarch64_from_bpftrace_elf_head(self):
        for machine, expected in ((62, 'x86_64'), (183, 'aarch64')):
            with self.subTest(expected=expected):
                files = {
                    '/usr/bin/bpftrace': _elf_header(ei_class=2, ei_data=1, e_machine=machine) + b'\x00' * 44,
                    '/sys/kernel/btf/vmlinux': b'',
                }
                session, server = self.session(files=files)
                result = hm.readiness(session, self._run)
                self.assertEqual(result['arch'], expected)
                self.assertEqual(result['bpftrace'], {'path': '/usr/bin/bpftrace', 'version': '0.20.2'})
                self.assertEqual(server.handles, {})

    def test_symlink_bpftrace_falls_back_to_usr_bin_env(self):
        files = {
            '/usr/bin/bpftrace': b'/usr/bin/bpftrace-real',
            '/usr/bin/env': _elf_header(ei_class=2, ei_data=1, e_machine=183) + b'\x00' * 16,
            '/sys/kernel/btf/vmlinux': b'',
        }
        session, server = self.session(files=files)
        server.modes['/usr/bin/bpftrace'] = stat.S_IFLNK | 0o777
        result = hm.readiness(session, self._run)
        self.assertEqual(result['arch'], 'aarch64')
        self.assertNotIn('/usr/bin/bpftrace', [u['path'] for u in result['unreadable']])
        self.assertEqual(server.open_flags, [('/usr/bin/env', 1)])

    def test_missing_bpftrace_falls_back_to_usr_bin_env(self):
        files = {
            '/usr/bin/env': _elf_header(ei_class=2, ei_data=1, e_machine=62),
            '/sys/kernel/btf/vmlinux': b'',
        }
        session, _ = self.session(files=files)
        result = hm.readiness(session, self._run)
        self.assertIsNone(result['bpftrace']['path'])
        self.assertEqual(result['arch'], 'x86_64')

    def test_rejects_32bit_big_endian_non_elf_short_and_unreadable(self):
        cases = (
            ('32bit_x86_64', _elf_header(ei_class=1, ei_data=1, e_machine=62)),
            ('big_endian_aarch64_le_bytes', _elf_header(ei_class=2, ei_data=2, e_machine=183, machine_endian=1)),
            ('big_endian_aarch64_be_bytes', _elf_header(ei_class=2, ei_data=2, e_machine=183, machine_endian=2)),
            ('non_elf', b'#!/bin/sh\nexec bpftrace\n'),
            ('short_header', b'\x7fELF\x02\x01\x01\x00'),
            ('other_machine_riscv', _elf_header(ei_class=2, ei_data=1, e_machine=243)),
        )
        for label, head in cases:
            with self.subTest(label=label):
                files = {'/usr/bin/bpftrace': head, '/usr/bin/env': _elf_header(e_machine=62)}
                session, _ = self.session(files=files)
                result = hm.readiness(session, self._run)
                self.assertIsNone(result['arch'])

        def deny_bpftrace(server, kind, rid, packet):
            if kind == 3:
                server.status(rid, 3, 'permission denied')
                return True
            return False

        files = {'/usr/bin/bpftrace': _elf_header(e_machine=62), '/usr/bin/env': _elf_header(e_machine=62)}
        session, _ = self.session(files=files, request_hook=deny_bpftrace)
        result = hm.readiness(session, self._run)
        self.assertIsNone(result['arch'])
        self.assertIn({'path': '/usr/bin/bpftrace', 'reason': 'permission'}, result['unreadable'])


class TestArchPlanAndSyscallsParse(TraceHarness):
    def test_plan_details_bind_arch_and_pass_arch_to_parse(self):
        for arch in ('x86_64', 'aarch64', None):
            with self.subTest(arch=arch):
                self.ebpf['arch'] = arch
                planned = self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})
                pre = self.workspace.remote_traces['plans'][planned['token']]
                self.assertEqual(pre['details']['arch'], arch)

                modified = copy.deepcopy(pre['details'])
                modified['arch'] = 'other'
                with self.assertRaises(ValueError):
                    self.workspace.remote_traces['tokens'].check(
                        planned['token'], remote_trace.OPERATION, pre['target']['identity'], modified
                    )

                self.catalog.parse.reset_mock()
                result = self.finish(self.start(planned))
                self.assertEqual(result['state'], 'done', result)
                self.catalog.parse.assert_called_once()
                _, kwargs = self.catalog.parse.call_args
                self.assertEqual(kwargs.get('arch'), arch)

    def test_run_error_output_also_passes_arch_to_parse(self):
        self.ebpf['arch'] = 'aarch64'
        self.trace_handler = lambda _kw: {
            'exit_code': 1, 'outcome': 'error', 'output': 'ERROR: attach failed', 'truncated': False, 'reason': None,
        }
        self.catalog.parse.return_value = {'error': 'attach failed', 'retryable': False}
        planned = self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})
        result = self.finish(self.start(planned))
        self.assertEqual(result['state'], 'failed')
        self.catalog.parse.assert_called_once()
        _, kwargs = self.catalog.parse.call_args
        self.assertEqual(kwargs.get('arch'), 'aarch64')

    def test_end_to_end_syscalls_naming_by_arch(self):
        self.catalog.parse = ebpf_catalog.parse
        payload = '\n'.join([
            json.dumps({'type': 'attached_probes', 'data': {'probes': 2}}),
            json.dumps({'type': 'map', 'data': {'@calls': {'101,connection,74': 5}}}),
            json.dumps({'type': 'map', 'data': {'@total_us': {'101,connection,74': 2500}}}),
        ])
        self.trace_handler = lambda _kw: {
            'exit_code': 0, 'outcome': 'ok', 'output': payload, 'truncated': False, 'reason': None,
        }

        self.ebpf['arch'] = 'x86_64'
        p_x86 = self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})
        r_x86 = self.finish(self.start(p_x86))
        self.assertEqual(r_x86['result']['rows'][0]['syscall'], 'fsync')
        self.assertEqual(r_x86['result']['notes'], [
            'Thread kinds come from OS thread names only: Performance Schema is off.'])

        self.ebpf['arch'] = 'aarch64'
        p_arm = self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})
        r_arm = self.finish(self.start(p_arm))
        self.assertEqual(r_arm['result']['rows'][0]['syscall'], 'syscall 74')
        self.assertTrue(any('only for x86_64' in n for n in r_arm['result'].get('notes', [])))


class TestSyscallsCatalogArch(unittest.TestCase):
    def _output(self, extra_lines=()):
        items = [
            {'type': 'attached_probes', 'data': {'probes': 2}},
            {'type': 'map', 'data': {'@calls': {'101,connection,74': 5, '101,connection,202': 3}}},
            {'type': 'map', 'data': {'@total_us': {'101,connection,74': 2500, '101,connection,202': 900}}},
        ]
        lines = [json.dumps(x) for x in items] + list(extra_lines)
        return '\n'.join(lines) + '\n'

    def test_parse_names_syscalls_only_for_x86_64_and_ignores_threads_dict(self):
        out = self._output()
        res_x86 = ebpf_catalog.parse('syscalls', out, '0.20.2', arch='x86_64')
        self.assertEqual({r['syscall'] for r in res_x86['rows']}, {'fsync', 'futex'})
        self.assertNotIn('notes', res_x86)

        for arch in ('aarch64', None, 'riscv64'):
            for threads in (None, {'arch': 'x86_64'}, {'machine': 'x86_64'}):
                with self.subTest(arch=arch, threads=threads):
                    res = ebpf_catalog.parse('syscalls', out, '0.20.2', threads=threads, arch=arch)
                    self.assertEqual({r['syscall'] for r in res['rows']}, {'syscall 74', 'syscall 202'})
                    self.assertTrue(any('only for x86_64' in n for n in res.get('notes', [])))

    def test_warnings_preserve_non_x86_64_syscall_note(self):
        out = self._output(('WARNING: Addrspace is not set',))
        res = ebpf_catalog.parse('syscalls', out, '0.20.2', arch='aarch64')
        notes = res.get('notes', [])
        self.assertTrue(any('Addrspace is not set' in n for n in notes))
        self.assertTrue(any('only for x86_64' in n for n in notes))


if __name__ == '__main__':
    unittest.main()
