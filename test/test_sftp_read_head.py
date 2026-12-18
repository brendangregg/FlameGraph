"""Pipe transport tests for SftpSession.read_head."""
import stat
import unittest

from myflames import sftp
from test_sftp import Isolated, number, string


_SENTINEL = object()


class TestReadHead(Isolated):
    PATH = '/usr/bin/bpftrace'

    def assert_reason(self, session, reason, path=_SENTINEL, size=20):
        with self.assertRaises(sftp.SftpError) as caught:
            session.read_head(self.PATH if path is _SENTINEL else path, size)
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception

    def test_reads_exact_head_with_one_open_read_at_zero_and_close(self):
        data = bytes(range(128))
        seen_reads = []

        def inspect(server, kind, rid, packet):
            if kind == 5:
                pos = packet.data.tell()
                packet.string()
                seen_reads.append((packet.uint64(), packet.uint()))
                packet.data.seek(pos)
            return False

        for size in (1, 20, 64):
            with self.subTest(size=size):
                seen_reads.clear()
                session, server = self.session(files={self.PATH: data}, request_hook=inspect)
                head = session.read_head(self.PATH, size)
                self.assertIsInstance(head, bytes)
                self.assertEqual(head, data[:size])
                self.assertEqual([kind for kind, _ in server.calls], [7, 3, 8, 5, 4])
                self.assertEqual(server.open_flags, [(self.PATH, 1)])
                self.assertEqual(seen_reads, [(0, size)])
                self.assertEqual(server.handles, {})

    def test_reads_short_file_and_empty_file(self):
        session, server = self.session(files={self.PATH: b'short'})
        self.assertEqual(session.read_head(self.PATH, 20), b'short')
        self.assertEqual([kind for kind, _ in server.calls], [7, 3, 8, 5, 4])
        self.assertEqual(server.handles, {})

        empty_session, empty_server = self.session(files={self.PATH: b''})
        self.assertEqual(empty_session.read_head(self.PATH, 20), b'')
        self.assertEqual([kind for kind, _ in empty_server.calls], [7, 3, 8, 5, 4])
        self.assertEqual(empty_server.handles, {})

    def test_fstat_refuses_a_nonregular_file_swapped_in_after_lstat_and_closes(self):
        for mode in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFDIR):
            def replace(server, kind, rid, packet):
                if kind == 8:
                    server.modes[self.PATH] = mode | 0o640
                return False

            with self.subTest(mode=mode):
                session, server = self.session(files={self.PATH: b'x' * 32}, request_hook=replace)
                self.assert_reason(session, 'not_regular')
                self.assertEqual([kind for kind, _ in server.calls], [7, 3, 8, 4])
                self.assertEqual(server.handles, {})

    def test_refuses_symlink_directory_and_nonregular_without_open(self):
        for mode in (stat.S_IFLNK, stat.S_IFDIR, stat.S_IFIFO, stat.S_IFCHR,
                     stat.S_IFBLK, stat.S_IFSOCK):
            with self.subTest(mode=mode):
                session, server = self.session(files={self.PATH: b'x' * 32})
                server.modes[self.PATH] = mode | 0o755
                self.assert_reason(session, 'not_regular')
                self.assertEqual([kind for kind, _ in server.calls], [7])
                self.assertEqual(server.open_flags, [])

    def test_refuses_unsafe_paths_including_dotdot_before_any_request(self):
        session, server = self.session(files={self.PATH: b'x' * 32})
        bad_paths = (
            '/usr/../bin/bpftrace',
            '/usr/bin/..',
            '../bpftrace',
            'usr/bin/bpftrace',
            '',
            '/usr/bin/bpftrace\x00',
            '/usr/bin/bpf trace',
            '/usr/bin/bpf;trace',
            '/' + 'a' * 4096,
            None,
            123,
            b'/usr/bin/bpftrace',
        )
        for path in bad_paths:
            with self.subTest(path=path):
                self.assert_reason(session, 'io', path=path)
                self.assertEqual(server.calls, [])

    def test_refuses_invalid_sizes_before_any_request(self):
        session, server = self.session(files={self.PATH: b'x' * 32})
        for size in (0, 65, -1, True, False, 1.5, '20', None):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    session.read_head(self.PATH, size)
                self.assertEqual(server.calls, [])

    def test_reasons_and_permission_message_match_read_small(self):
        session, server = self.session()
        missing = self.assert_reason(session, 'missing')
        self.assertEqual(missing.code, 2)
        self.assertEqual([kind for kind, _ in server.calls], [7])

        for failed_kind in (7, 3, 5):
            def deny(server, kind, rid, packet, target=failed_kind):
                if kind == target:
                    server.status(rid, 3, 'permission denied')
                    return True
                return False

            with self.subTest(failed_kind=failed_kind):
                session, server = self.session(files={self.PATH: b'x' * 32}, request_hook=deny)
                err = self.assert_reason(session, 'permission')
                self.assertEqual(err.code, 3)
                self.assertEqual(
                    str(err),
                    'The SSH user cannot read %s (permission denied). Add it to the group that owns '
                    'the data directory, often mysql, then read again.' % self.PATH,
                )
                self.assertEqual(server.handles, {})

    def test_close_error_does_not_mask_read_permission_and_oversized_chunk_is_io(self):
        def deny_read_and_close(server, kind, rid, packet):
            if kind in (5, 4):
                server.status(rid, 3 if kind == 5 else 4, 'denied' if kind == 5 else 'close error')
                return True
            return False

        session, server = self.session(files={self.PATH: b'x' * 32}, request_hook=deny_read_and_close)
        err = self.assert_reason(session, 'permission')
        self.assertEqual(err.code, 3)
        self.assertEqual([kind for kind, _ in server.calls], [7, 3, 8, 5, 4])

        def oversized(server, kind, rid, packet):
            if kind == 5:
                server.packet(bytes([103]) + number(rid) + string(b'x' * 21))
                return True
            return False

        session2, server2 = self.session(files={self.PATH: b'x' * 32}, request_hook=oversized)
        self.assert_reason(session2, 'io', size=20)
        self.assertEqual(server2.handles, {})


if __name__ == '__main__':
    unittest.main()
