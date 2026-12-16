"""Security abuse-case tests for the slow log table cache (S4 and S6).

Covers:
- S4 part 1: editing a saved profile's endpoint (host, SSH host, user) clears
  its slow log table cache after commit, while editing only its name keeps it.
- S4 part 2: table cache identity includes user, ssh_host, and ssh_port so
  connections sharing engine/host/port/@@hostname:@@port across different users
  or SSH tunnels never answer from each other's cache.
- S6: table cache redacts SQL credential clauses before writing to disk while
  preserving fresh-vs-cached report parity and keeping ordinary SELECT literals.
"""
import copy
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from myflames import dbops, slow_log_cache, slow_queries, slowlog_api
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore

LOW = '2026-10-31 10:00:00.000000'
HIGH = '2026-10-31 11:30:00.000000'


def _table_row(start, user, query_time, text, db='shop', sent=1, examined=10):
    return (
        start,
        '%s[%s] @ web [10.0.0.1]' % (user, user),
        query_time,
        '00:00:00.000010',
        sent,
        examined,
        db,
        42,
        len(text.encode('utf-8')),
        text,
    )


def _without_cache(report):
    out = copy.deepcopy(report)
    out.pop('cache', None)
    return out


class _TableConn(object):
    """Minimal slow_log table connection double supporting user and SSH attrs."""

    def __init__(self, rows, engine='mariadb', host='127.0.0.1', port=3306,
                 user='dba', ssh_host=None, ssh_port=None,
                 hostname='mariadb', server_port='3306', server_uuid='uuid-1',
                 fail=None, include_optional_attrs=True):
        self.rows = list(rows)
        self.engine = engine
        self.host = host
        self.port = port
        if include_optional_attrs:
            self.user = user
            self.ssh_host = ssh_host
            self.ssh_port = ssh_port
        self.hostname = hostname
        self.server_port = str(server_port)
        self.server_uuid = server_uuid
        self.fail = fail
        self.sent = []
        self.span = ('2026-10-31 09:00:00.000000', '2026-10-31 11:00:00.000000', str(len(rows)))

    def server_version(self):
        return '11.4.13-MariaDB' if self.engine == 'mariadb' else '8.4.13'

    def server_version_comment(self):
        return 'mariadb.org binary distribution' if self.engine == 'mariadb' else 'MySQL Community Server - GPL'

    def run(self, sql, extra_flags=None):
        self.sent.append(sql)
        assert sql.startswith(slow_queries.TAG), sql
        body = sql[len(slow_queries.TAG):]
        if body.startswith('SELECT @@version'):
            return '%s\t1\n' % self.server_version()
        if 'NOW(6)' in body:
            ident = '%s\t%s' % (self.hostname, self.server_port) if self.engine == 'mariadb' else self.server_uuid
            return '2026-10-31 11:30:00.000000\tSYSTEM\t-03\t-180\tTABLE\tON\t0.000000\t%s\n' % ident
        if self.fail:
            raise ConnectorError(self.fail)
        if 'MIN(start_time)' in body:
            return '\t'.join(self.span) + '\n'
        selected = list(self.rows)
        if 'FROM mysql.slow_log WHERE' in body:
            low = re.search(r"start_time >= '([^']+)'", body)
            high = re.search(r"start_time <= '([^']+)'", body)
            limit = int(re.search(r'LIMIT (\d+)', body).group(1))
            selected = sorted(
                [r for r in selected if (not low or r[0] >= low.group(1))
                 and (not high or r[0] <= high.group(1))],
                key=lambda r: r[0],
                reverse=True,
            )[:limit]
        if 'OCTET_LENGTH(' in body:
            return ''.join('%d\n' % len(str(row[-1]).encode('utf-8')) for row in selected)
        escaped = []
        for row in selected:
            escaped.append('\t'.join(
                'NULL' if c is None else str(c).replace('\\', '\\\\').replace('\n', '\\n').replace('\t', '\\t')
                for c in row
            ))
        return '\n'.join(escaped) + ('\n' if escaped else '')


class _SecurityCacheCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = mock.patch.dict(os.environ, {
            'HOME': temp.name,
            'USERPROFILE': temp.name,
            'MYFLAMES_SECRET_BACKEND': 'vault',
        })
        env.start()
        self.addCleanup(env.stop)
        self.base = Path(temp.name)
        self.store = WorkspaceStore(self.base / 'private' / 'workspace.sqlite3')
        self.cache = slow_log_cache.SlowLogCache(self.store)
        self.directory = self.store.path.parent / 'cache' / 'slow-log'
        self.workspace = SimpleNamespace(store=self.store)

    def cache_files(self):
        if not self.directory.exists():
            return []
        return [p for p in self.directory.iterdir() if p.is_file()]

    def status_via_api(self, connection):
        return slowlog_api.response('/api/slow-log/cache', {
            'action': 'status',
            'source': 'table',
            'connection': connection,
            'from': LOW,
            'to': HIGH,
        }, self.workspace)


class TestSlowLogCacheProfileRetargeting(_SecurityCacheCase):
    """S4 part 1: endpoint edits clear a saved profile's slow log table cache."""

    def test_s4_profile_host_edit_clears_table_cache_and_run_reads_server(self):
        profile = self.store.save('profile', {
            'name': 'prod', 'host': 'prod-a.invalid', 'port': 3306, 'user': 'dba',
        }, remember=False)
        pid = profile['id']
        old_conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'FROM_OLD_HOST'")],
            engine='mysql', host='prod-a.invalid', port=3306, user='dba', server_uuid='uuid-old',
        )
        first = slow_queries.slow_log_table_report(old_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')
        self.assertTrue(self.status_via_api({
            'profile_id': pid, 'host': 'prod-a.invalid', 'port': 3306, 'user': 'dba',
        })['covers'])

        self.store.save('profile', {
            'name': 'prod', 'host': 'prod-b.invalid', 'port': 3306, 'user': 'dba',
        }, key=pid, remember=False)

        status = self.cache.table_status(pid, LOW, HIGH)
        self.assertEqual(status['state'], 'empty')
        self.assertEqual(status['rows'], 0)
        self.assertFalse(status['covers'])
        api_status = self.status_via_api({
            'profile_id': pid, 'host': 'prod-b.invalid', 'port': 3306, 'user': 'dba',
        })
        self.assertEqual(api_status['state'], 'empty')
        self.assertFalse(api_status['covers'])

        new_conn = _TableConn(
            [_table_row('2026-10-31 10:20:00.000000', 'app', '00:00:00.040000', "SELECT 'FROM_NEW_HOST'")],
            engine='mysql', host='prod-b.invalid', port=3306, user='dba', server_uuid='uuid-old',
        )
        second = slow_queries.slow_log_table_report(new_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(second['cache']['state'], 'read')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in new_conn.sent))
        self.assertEqual(second['statements'][0]['sample_text'], "SELECT 'FROM_NEW_HOST'")

    def test_s4_profile_ssh_host_edit_clears_table_cache_and_run_reads_server(self):
        profile = self.store.save('profile', {
            'name': 'tunnel', 'host': '127.0.0.1', 'port': 3306, 'user': 'dba',
            'ssh_host': 'prod-bastion.invalid',
        }, remember=False)
        pid = profile['id']
        prod_conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'FROM_PROD_SSH'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host='prod-bastion.invalid', hostname='mariadb', server_port='3306',
        )
        first = slow_queries.slow_log_table_report(prod_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')

        # Retarget SSH host via save('profile', ...)
        self.store.save('profile', {
            'name': 'tunnel', 'host': '127.0.0.1', 'port': 3306, 'user': 'dba',
            'ssh_host': 'staging-bastion.invalid',
        }, key=pid, remember=False)

        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'empty')
        api_status = self.status_via_api({
            'profile_id': pid, 'host': '127.0.0.1', 'port': 3306, 'user': 'dba',
            'ssh_host': 'staging-bastion.invalid',
        })
        self.assertEqual(api_status['state'], 'empty')
        self.assertFalse(api_status['covers'])

        staging_conn = _TableConn(
            [_table_row('2026-10-31 10:20:00.000000', 'app', '00:00:00.040000', "SELECT 'FROM_STAGING_SSH'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host='staging-bastion.invalid', hostname='mariadb', server_port='3306',
        )
        second = slow_queries.slow_log_table_report(staging_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(second['cache']['state'], 'read')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in staging_conn.sent))
        self.assertEqual(second['statements'][0]['sample_text'], "SELECT 'FROM_STAGING_SSH'")

        # Also check set_profile_ssh clears the cache when changing SSH host
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')
        self.store.set_profile_ssh(pid, {'ssh_host': 'qa-bastion.invalid'})
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'empty')

    def test_s4_profile_user_edit_clears_table_cache_and_run_reads_server(self):
        profile = self.store.save('profile', {
            'name': 'db', 'host': 'db.invalid', 'port': 3306, 'user': 'dba',
        }, remember=False)
        pid = profile['id']
        dba_conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'FROM_DBA'")],
            engine='mariadb', host='db.invalid', port=3306, user='dba',
            hostname='mariadb', server_port='3306',
        )
        first = slow_queries.slow_log_table_report(dba_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')

        self.store.save('profile', {
            'name': 'db', 'host': 'db.invalid', 'port': 3306, 'user': 'restricted',
        }, key=pid, remember=False)

        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'empty')
        api_status = self.status_via_api({
            'profile_id': pid, 'host': 'db.invalid', 'port': 3306, 'user': 'restricted',
        })
        self.assertEqual(api_status['state'], 'empty')

        restricted_conn = _TableConn(
            [], engine='mariadb', host='db.invalid', port=3306, user='restricted',
            hostname='mariadb', server_port='3306',
            fail="ERROR 1142 (42000): SELECT command denied to user 'restricted'@'%' for table 'slow_log'",
        )
        with self.assertRaisesRegex(ValueError, 'cannot read mysql.slow_log'):
            slow_queries.slow_log_table_report(restricted_conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertTrue(any('MIN(start_time)' in sql for sql in restricted_conn.sent))

    def test_s4_profile_name_only_edit_keeps_table_cache(self):
        profile = self.store.save('profile', {
            'name': 'original', 'host': 'db.invalid', 'port': 3306, 'user': 'dba',
        }, remember=False)
        pid = profile['id']
        conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'KEPT'")],
            engine='mariadb', host='db.invalid', port=3306, user='dba',
            hostname='mariadb', server_port='3306',
        )
        first = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')

        self.store.save('profile', {
            'name': 'renamed', 'host': 'db.invalid', 'port': 3306, 'user': 'dba',
        }, key=pid, remember=False)

        status = self.cache.table_status(pid, LOW, HIGH)
        self.assertEqual(status['state'], 'ready')
        self.assertEqual(status['rows'], 1)
        self.assertTrue(status['covers'])
        conn.sent.clear()
        hit = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(len(conn.sent), 1)
        self.assertEqual(hit['statements'][0]['sample_text'], "SELECT 'KEPT'")

    def test_s4_failed_profile_edit_before_commit_keeps_table_cache(self):
        profile = self.store.save('profile', {
            'name': 'guarded', 'host': 'prod-a.invalid', 'port': 3306, 'user': 'dba',
        }, password='pw1', remember=True)
        pid = profile['id']
        conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'STILL_CACHED'")],
            engine='mysql', host='prod-a.invalid', port=3306, user='dba', server_uuid='uuid-1',
        )
        slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')

        # Changing host with remember=True and no password rolls back before COMMIT.
        with self.assertRaisesRegex(ValueError, 'previous host'):
            self.store.save('profile', {
                'name': 'guarded', 'host': 'prod-b.invalid', 'port': 3306, 'user': 'dba',
            }, key=pid, remember=True)
        self.assertEqual(self.cache.table_status(pid, LOW, HIGH)['state'], 'ready')


class TestSlowLogCacheIdentity(_SecurityCacheCase):
    """S4 part 2: cache_identity includes user, ssh_host, and ssh_port."""

    def test_s4_mariadb_different_user_never_answers_from_cache(self):
        pid = 'shared-profile'
        conn_dba = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'FROM_DBA_ONLY'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            hostname='mariadb', server_port='3306',
        )
        conn_auditor = _TableConn(
            [_table_row('2026-10-31 10:20:00.000000', 'app', '00:00:00.040000', "SELECT 'FROM_AUDITOR_ONLY'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='auditor',
            hostname='mariadb', server_port='3306',
        )

        first = slow_queries.slow_log_table_report(conn_dba, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')

        second = slow_queries.slow_log_table_report(conn_auditor, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(second['cache']['state'], 'rebuilt')
        self.assertIn('server changed', second['cache']['line'])
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in conn_auditor.sent))
        self.assertEqual(second['statements'][0]['sample_text'], "SELECT 'FROM_AUDITOR_ONLY'")
        snap = self.cache.load('table', pid)
        self.assertEqual(snap.header['identity']['user'], 'auditor')
        self.assertIsNone(snap.header['identity']['ssh_host'])
        self.assertIsNone(snap.header['identity']['ssh_port'])

        # Switching back to dba must also rebuild rather than hit auditor's cache.
        conn_dba.sent.clear()
        third = slow_queries.slow_log_table_report(conn_dba, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(third['cache']['state'], 'rebuilt')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in conn_dba.sent))
        self.assertEqual(third['statements'][0]['sample_text'], "SELECT 'FROM_DBA_ONLY'")

        # A restricted user cannot hit dba's cache even on the same server.
        conn_denied = _TableConn(
            [], engine='mariadb', host='127.0.0.1', port=3306, user='restricted',
            hostname='mariadb', server_port='3306',
            fail="ERROR 1142 (42000): SELECT command denied to user 'restricted'@'%' for table 'slow_log'",
        )
        with self.assertRaisesRegex(ValueError, 'cannot read mysql.slow_log'):
            slow_queries.slow_log_table_report(conn_denied, LOW, HIGH, cache=self.cache, profile_id=pid)

    def test_s4_mariadb_different_ssh_host_or_port_never_answers_from_cache(self):
        pid = 'ssh-profile'
        prod = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'FROM_PROD_SSH'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host='prod-bastion.invalid', ssh_port=22,
            hostname='mariadb', server_port='3306',
        )
        staging = _TableConn(
            [_table_row('2026-10-31 10:20:00.000000', 'app', '00:00:00.040000', "SELECT 'FROM_STAGING_SSH'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host='staging-bastion.invalid', ssh_port=22,
            hostname='mariadb', server_port='3306',
        )
        alt_port = _TableConn(
            [_table_row('2026-10-31 10:25:00.000000', 'app', '00:00:00.030000', "SELECT 'FROM_ALT_PORT_SSH'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host='prod-bastion.invalid', ssh_port=2222,
            hostname='mariadb', server_port='3306',
        )
        direct = _TableConn(
            [_table_row('2026-10-31 10:30:00.000000', 'app', '00:00:00.020000', "SELECT 'FROM_DIRECT'")],
            engine='mariadb', host='127.0.0.1', port=3306, user='dba',
            ssh_host=None, ssh_port=None,
            hostname='mariadb', server_port='3306',
        )

        first = slow_queries.slow_log_table_report(prod, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')

        # Same SSH connection hits.
        prod.sent.clear()
        hit = slow_queries.slow_log_table_report(prod, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(len(prod.sent), 1)

        # Different SSH host rebuilds and never serves prod rows.
        second = slow_queries.slow_log_table_report(staging, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(second['cache']['state'], 'rebuilt')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in staging.sent))
        self.assertEqual(second['statements'][0]['sample_text'], "SELECT 'FROM_STAGING_SSH'")
        ident = self.cache.load('table', pid).header['identity']
        self.assertEqual(ident['ssh_host'], 'staging-bastion.invalid')
        self.assertEqual(ident['ssh_port'], 22)

        # Different SSH port rebuilds.
        third = slow_queries.slow_log_table_report(alt_port, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(third['cache']['state'], 'rebuilt')
        self.assertEqual(third['statements'][0]['sample_text'], "SELECT 'FROM_ALT_PORT_SSH'")
        self.assertEqual(self.cache.load('table', pid).header['identity']['ssh_port'], 2222)

        # Direct (no SSH) rebuilds and records None for ssh_host and ssh_port.
        fourth = slow_queries.slow_log_table_report(direct, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(fourth['cache']['state'], 'rebuilt')
        self.assertEqual(fourth['statements'][0]['sample_text'], "SELECT 'FROM_DIRECT'")
        direct_ident = self.cache.load('table', pid).header['identity']
        self.assertIsNone(direct_ident['ssh_host'])
        self.assertIsNone(direct_ident['ssh_port'])

    def test_s4_absent_user_and_ssh_attrs_default_to_none_and_hit(self):
        pid = 'minimal-conn'
        conn = _TableConn(
            [_table_row('2026-10-31 10:15:00.000000', 'app', '00:00:00.050000', "SELECT 'MINIMAL'")],
            engine='mariadb', host='127.0.0.1', port=3306,
            include_optional_attrs=False, hostname='mariadb', server_port='3306',
        )
        first = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(first['cache']['state'], 'read')
        ident = self.cache.load('table', pid).header['identity']
        self.assertIsNone(ident['user'])
        self.assertIsNone(ident['ssh_host'])
        self.assertIsNone(ident['ssh_port'])
        conn.sent.clear()
        hit = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id=pid)
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(len(conn.sent), 1)


class TestSlowLogCacheCredentialRedaction(_SecurityCacheCase):
    """S6: table cache redacts credential clauses on disk without breaking parity."""

    def test_s6_table_cache_redacts_credentials_on_disk_and_matches_fresh_report(self):
        secret_user = 'S3cret-998877'
        secret_repl = 'S3cret-112233'
        ordinary_sql = "SELECT id, name FROM orders WHERE customer = 'ordinary-literal-keep-me' AND status = 'paid'"
        rows = [
            _table_row('2026-10-31 10:10:00.000000', 'dba', '00:00:00.050000',
                       "ALTER USER 'app'@'%%' IDENTIFIED BY '%s'" % secret_user),
            _table_row('2026-10-31 10:20:00.000000', 'dba', '00:00:00.040000',
                       "CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD='%s'" % secret_repl),
            _table_row('2026-10-31 10:30:00.000000', 'app', '00:00:00.030000', ordinary_sql),
        ]
        conn = _TableConn(rows, engine='mysql', host='cache-test.invalid', port=3306, user='dba',
                          server_uuid='uuid-s6')

        fresh = slow_queries.slow_log_table_report(conn, LOW, HIGH)
        saved = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id='s6-profile')
        self.assertEqual(saved['cache']['state'], 'read')

        files = self.cache_files()
        self.assertEqual(len(files), 1)
        raw_bytes = files[0].read_bytes()
        self.assertNotIn(secret_user.encode('utf-8'), raw_bytes)
        self.assertNotIn(secret_repl.encode('utf-8'), raw_bytes)
        self.assertIn(b'ordinary-literal-keep-me', raw_bytes)
        self.assertIn(ordinary_sql.encode('utf-8'), raw_bytes)

        conn.sent.clear()
        hit = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id='s6-profile')
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(len(conn.sent), 1)
        self.assertEqual(_without_cache(saved), fresh)
        self.assertEqual(_without_cache(hit), fresh)

        # Verify fingerprints, digests, redacted samples, analysis SQL, and counts match.
        self.assertEqual(len(hit['statements']), 3)
        for cached_stmt, fresh_stmt in zip(hit['statements'], fresh['statements']):
            for field in ('fingerprint_id', 'digest_text', 'sample_text', 'analysis_sql', 'capture_problem', 'count'):
                self.assertEqual(cached_stmt[field], fresh_stmt[field])
        rendered = json.dumps(hit)
        self.assertNotIn(secret_user, rendered)
        self.assertNotIn(secret_repl, rendered)

        # Narrow range replay (non-exact stats path) also matches fresh report.
        narrow_low, narrow_high = '2026-10-31 10:05:00.000000', '2026-10-31 10:25:00.000000'
        narrow_fresh = slow_queries.slow_log_table_report(conn, narrow_low, narrow_high)
        conn.sent.clear()
        narrow_hit = slow_queries.slow_log_table_report(conn, narrow_low, narrow_high,
                                                        cache=self.cache, profile_id='s6-profile')
        self.assertEqual(narrow_hit['cache']['state'], 'hit')
        self.assertEqual(len(conn.sent), 1)
        self.assertEqual(_without_cache(narrow_hit), narrow_fresh)

    def test_s6_table_cache_fails_closed_when_redaction_errors(self):
        secret_user = 'S3cret-FailClosed-555'
        rows = [
            _table_row('2026-10-31 10:10:00.000000', 'dba', '00:00:00.050000',
                       "ALTER USER 'app'@'%%' IDENTIFIED BY '%s'" % secret_user),
        ]
        conn = _TableConn(rows, engine='mysql', host='cache-test.invalid', port=3306, user='dba',
                          server_uuid='uuid-s6-err')
        with mock.patch.object(dbops, 'redact', side_effect=RuntimeError('redactor boom')):
            report = slow_queries.slow_log_table_report(conn, LOW, HIGH, cache=self.cache, profile_id='s6-err')
        self.assertEqual(report['cache']['state'], 'unavailable')
        for path in self.cache_files():
            self.assertNotIn(secret_user.encode('utf-8'), path.read_bytes())
        self.assertEqual(self.cache_files(), [])


if __name__ == '__main__':
    unittest.main()
