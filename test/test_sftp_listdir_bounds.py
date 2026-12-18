"""Security gate abuse-case tests for bounded SftpSession.listdir (S2)."""
import time
import unittest

from myflames import sftp
from test_sftp import Isolated, number, string


class TestListdirBounds(Isolated):
    def _paged_hook(self, batches, delay_s=0.0):
        state = {}

        def hook(server, kind, rid, packet):
            if kind != sftp.READDIR:
                return False
            handle = packet.string()
            index = state.get(handle, 0)
            if delay_s:
                time.sleep(delay_s)
            if index >= len(batches):
                server.status(rid, 1, 'End of directory')
                return True
            state[handle] = index + 1
            batch = batches[index]
            data = bytes([sftp.NAME]) + number(rid) + number(len(batch))
            for name in batch:
                data += string(name) + string('long ' + name) + server.attrs(name)
            server.packet(data)
            return True

        return hook

    def test_s2_limit_stops_early_on_100000_names_and_closes_handle(self):
        # 100,000 entries served in 200 packets of 500 names each, with '.' and '..' first.
        total = 100000
        batch_size = 500
        batches = [['.', '..'] + ['t%d' % i for i in range(batch_size - 2)]]
        for start in range(batch_size - 2, total, batch_size):
            end = min(start + batch_size, total)
            batches.append(['t%d' % i for i in range(start, end)])

        session, server = self.session(request_hook=self._paged_hook(batches))
        entries = session.listdir('/proc/123/task', limit=10)
        self.assertEqual([e['name'] for e in entries], ['t%d' % i for i in range(10)])
        readdir_calls = [k for k, _ in server.calls if k == sftp.READDIR]
        self.assertEqual(len(readdir_calls), 1)
        self.assertEqual(server.handles, {})

        # Multi-packet limit (skipping '.' and '..') stops right after reaching limit.
        server.calls.clear()
        entries = session.listdir('/proc/123/task', limit=1000)
        self.assertEqual(len(entries), 1000)
        self.assertEqual(entries[0]['name'], 't0')
        self.assertEqual(entries[-1]['name'], 't999')
        readdir_calls = [k for k, _ in server.calls if k == sftp.READDIR]
        self.assertEqual(len(readdir_calls), 3)
        self.assertEqual(server.handles, {})

        # limit=0 issues no READDIR and still closes the handle.
        server.calls.clear()
        self.assertEqual(session.listdir('/proc/123/task', limit=0), [])
        self.assertEqual([k for k, _ in server.calls if k == sftp.READDIR], [])
        self.assertEqual(server.handles, {})

    def test_s2_slow_server_hits_timeout_s_deadline_and_closes_handle(self):
        batches = [['t%d' % i for i in range(b * 10, (b + 1) * 10)] for b in range(50)]
        session, server = self.session(request_hook=self._paged_hook(batches, delay_s=0.04))
        with self.assertRaises(sftp.SftpError) as caught:
            session.listdir('/slow', timeout_s=0.06)
        self.assertEqual(caught.exception.reason, 'deadline')
        readdir_calls = [k for k, _ in server.calls if k == sftp.READDIR]
        self.assertLess(len(readdir_calls), 5)
        self.assertEqual(server.handles, {})

    def test_s2_total_name_bytes_capped_at_one_mib(self):
        # 1024 names * 1024 bytes = exactly 1 MiB succeeds.
        exact = [['a' * 1020 + ('%04d' % i) for i in range(b * 64, (b + 1) * 64)] for b in range(16)]
        session, server = self.session(request_hook=self._paged_hook(exact))
        self.assertEqual(len(session.listdir('/exact', limit=5000)), 1024)
        self.assertEqual(server.handles, {})

        # Adding one more 1-byte name crosses 1 MiB and raises SftpError.
        over = exact + [['z']]
        session, server = self.session(request_hook=self._paged_hook(over))
        with self.assertRaises(sftp.SftpError) as caught:
            session.listdir('/over', limit=5000)
        self.assertEqual(caught.exception.reason, 'too_large')
        self.assertEqual(server.handles, {})

        # File transfer (no keywords) keeps today's behavior: no byte cap.
        session, server = self.session(request_hook=self._paged_hook(over))
        self.assertEqual(len(session.listdir('/over')), 1025)

    def test_s2_file_transfer_call_without_keywords_still_lists_everything(self):
        batches = [['.', '..'] + ['file%d.txt' % i for i in range(500)]]
        batches.append(['file%d.txt' % i for i in range(500, 1000)])
        batches.append(['file%d.txt' % i for i in range(1000, 1500)])
        session, server = self.session(request_hook=self._paged_hook(batches))
        entries = session.listdir('/data')
        self.assertEqual(len(entries), 1500)
        self.assertEqual(entries[0]['name'], 'file0.txt')
        self.assertEqual(entries[-1]['name'], 'file1499.txt')
        self.assertEqual(server.handles, {})

    def test_s2_invalid_limit_or_timeout_rejected_before_requests(self):
        session, server = self.session()
        for kwargs in (
            {'limit': -1}, {'limit': True}, {'limit': 1.5}, {'limit': '10'},
            {'timeout_s': -0.1}, {'timeout_s': True}, {'timeout_s': float('nan')}, {'timeout_s': float('inf')},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                session.listdir('/data', **kwargs)
        self.assertEqual(server.calls, [])


if __name__ == '__main__':
    unittest.main()
