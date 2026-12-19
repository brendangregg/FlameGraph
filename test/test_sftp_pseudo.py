"""Pipe transport tests for pseudo-file reads and OpenSSH statvfs."""
import stat
import struct

from myflames import sftp
from test_sftp import Isolated, number, string


class TestPseudoFiles(Isolated):
    PATH = '/proc/123/status'

    def zero_size(self, server):
        original = server.attrs

        def attrs(path, extended=False):
            value = original(path, extended)
            return value[:4] + struct.pack('>Q', 0) + value[12:]
        server.attrs = attrs

    def test_size_zero_is_read_through_eof_after_short_chunks(self):
        session, server = self.session(files={self.PATH: b'abcdef'}, short_read=2)
        self.zero_size(server)
        self.assertEqual(session.read_pseudo(self.PATH), b'abcdef')
        self.assertEqual([k for k, _ in server.calls], [7, 3, 8, 5, 5, 5, 5, 4])
        self.assertEqual(server.handles, {})

    def test_limit_is_inclusive_and_checked_with_one_byte_probe(self):
        for data, limit, expected in ((b'abc', 3, b'abc'), (b'', 0, b''), (b'abcd', 3, None), (b'a', 0, None)):
            with self.subTest(data=data, limit=limit):
                session, server = self.session(files={self.PATH: data})
                self.zero_size(server)
                if expected is None:
                    with self.assertRaises(sftp.SftpError) as caught:
                        session.read_pseudo(self.PATH, limit)
                    self.assertEqual(caught.exception.reason, 'too_large')
                else:
                    self.assertEqual(session.read_pseudo(self.PATH, limit), expected)
                self.assertEqual(server.handles, {})

    def test_nonregular_before_and_after_open_is_refused(self):
        for stage in (7, 8):
            def change(server, kind, rid, packet):
                if kind == stage:
                    server.modes[self.PATH] = stat.S_IFIFO | 0o600
                return False
            with self.subTest(stage=stage):
                session, server = self.session(files={self.PATH: b'abc'}, request_hook=change)
                with self.assertRaises(sftp.SftpError) as caught:
                    session.read_pseudo(self.PATH)
                self.assertEqual(caught.exception.reason, 'not_regular')
                self.assertEqual(server.handles, {})

    def test_eof_after_partial_data_returns_data(self):
        def reply(server, kind, rid, packet):
            if kind == 5:
                packet.string()
                offset = packet.uint64()
                if offset:
                    server.status(rid, 1, 'End of file')
                else:
                    server.packet(bytes([103]) + number(rid) + string(b'ab'))
                return True
            return False
        session, server = self.session(files={self.PATH: b'abcd'}, request_hook=reply)
        self.assertEqual(session.read_pseudo(self.PATH), b'ab')
        self.assertEqual(server.handles, {})

    def test_statvfs_requires_advertisement(self):
        session, server = self.session()
        with self.assertRaises(sftp.SftpError) as caught:
            session.statvfs('/')
        self.assertEqual(caught.exception.reason, 'unsupported')
        self.assertEqual(server.calls, [])

    def test_statvfs_decodes_all_fields(self):
        version = bytes([2]) + number(3) + string('statvfs@openssh.com') + string('2')
        def reply(server, kind, rid, packet):
            if kind == 200:
                self.assertEqual(packet.string(), b'statvfs@openssh.com')
                self.assertEqual(packet.string(), b'/data')
                server.packet(bytes([201]) + number(rid) + struct.pack('>11Q', *range(1, 12)))
                return True
            return False
        session, _ = self.session(raw_version=number(len(version)) + version, request_hook=reply)
        self.assertEqual(session.statvfs('/data'), dict(zip(
            ('bsize', 'frsize', 'blocks', 'bfree', 'bavail', 'files', 'ffree',
             'favail', 'fsid', 'flag', 'namemax'), range(1, 12))))
