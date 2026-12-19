"""Lifecycle paired tests: real fake executables, strict replay SQL, no live DB.

All child processes and files belong to a TemporaryDirectory; no real user
workspace, keychain, server or container is contacted. Fake executables record
argv/env and credential file metadata, never its contents or secret stdin.
"""
import ast
import copy
import hashlib
import io
import json
import ntpath
import os
import posixpath
import re
from pathlib import Path
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import uuid

from _client_tools_fixture import private_client_dir
from _grants_fixtures import grants_batch
from _perf_replay import expanded_preflight_sql
from _reviewed_replay import answer_evidence, evidence_options

from myflames import connector, dbops, lifecycle as lc, privileges
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore

FIXTURES = Path(__file__).parent / 'fixtures' / 'lifecycle'
PASSWORD = "secret'with spaces"
DONOR_PASSWORD = "donor'private"

# Public Amazon Root CA 3, used only as deterministic test data.
SHELL_ROOT_PEM = """-----BEGIN CERTIFICATE-----
MIIBtjCCAVugAwIBAgITBmyf1XSXNmY/Owua2eiedgPySjAKBggqhkjOPQQDAjA5
MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6b24g
Um9vdCBDQSAzMB4XDTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTELMAkG
A1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJvb3Qg
Q0EgMzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCmXp8ZBf8ANm+gBG1bG8lKl
ui2yEujSLtf6ycXYqm0fc4E7O5hrOXwzpcVOho6AF2hiRVd9RFgdszflZwjrZt6j
QjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBSr
ttvXBp43rDCGB5Fwx5zEGbF4wDAKBggqhkjOPQQDAgNJADBGAiEA4IWSoxe3jfkr
BqWTrBqYaGFy+uGh0PsceGCmQ5nFuMQCIQCcAu/xlJyzlvnrxir4tiz+OpAUFteM
YyRIHN8wfdVoOw==
-----END CERTIFICATE-----
"""
CONNECTION = {'host': '127.0.0.1', 'port': 3306, 'user': 'operator', 'password': PASSWORD}
CATALOG = [['app', 't', 'BASE TABLE', 'InnoDB', '100', '20'],
           ['app', 'v', 'VIEW', None, '0', '0']]


def server_variables(engine='mysql', identity='donor', version=None):
    return {'version': version or ('11.4.5-MariaDB' if engine == 'mariadb' else '8.4.3'),
            'version_comment': engine, 'hostname': identity, 'server_id': '1' if identity == 'donor' else '2',
            'server_uuid': str(uuid.uuid5(uuid.NAMESPACE_DNS, identity)) if engine == 'mysql' else '', 'port': '3306',
            'datadir': '/server/data/', 'socket': '/server/mysql.sock', 'local_infile': 'ON',
            'version_compile_os': 'Linux', 'version_compile_machine': 'x86_64',
            'character_set_server': 'utf8mb4', 'character_set_filesystem': 'binary',
            'collation_server': 'utf8mb4_0900_ai_ci', 'innodb_page_size': '16384',
            'max_allowed_packet': '4194304', 'clone_valid_donor_list': '127.0.0.1:3306',
            'sql_mode': 'STRICT_TRANS_TABLES,NO_ZERO_DATE', 'gtid_executed': 'a:1-2'}


def _tsv(rows):
    return ''.join('\t'.join('NULL' if cell is None else str(cell) for cell in row) + '\n' for row in rows)


class ReplayConnection(object):
    def __init__(self, variables=None, catalog=None, replay=None, restored_marker=None):
        self.variables = dict(variables or server_variables())
        self.catalog = CATALOG if catalog is None else catalog
        self.replay = replay or []
        self.calls = []
        self.restored_marker = restored_marker
        self.identity_reads = 0
        self.change_identity_at = None
        self.denied = None
        self.row_count = 2
        self.schema_defaults = {'app': {'character_set': 'utf8mb4', 'collation': 'utf8mb4_0900_ai_ci'}}
        self.clone_state = 'Completed'
        self.grants = ['GRANT ALL PRIVILEGES ON *.* TO `operator`@`%`',
                       'GRANT BACKUP_ADMIN, CLONE_ADMIN ON *.* TO `operator`@`%`']
        self.plugins = [['clone', 'ACTIVE', 'mysql_clone.so']]
        self.closed = False
        self.clone_source = '127.0.0.1:3306'
        self.clone_destination = 'LOCAL INSTANCE'
        self.clone_begin = '2026-10-15 10:00:01.000'
        self.clone_gtid = 'a:1-2'
        self.down_reads = 0
        self.down_error = 'ERROR 2003 (HY000): Can\'t connect to MySQL server'

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def guarded_kill(self, sql, extra_flags):
        """The job's KILL QUERY packet (identity guard, acknowledgement, KILL): this server answers it
        like the real one, refusing (ERROR 1242 before the acknowledgement) when the identity differs."""
        uuid_match = re.search(r"@@global.server_uuid <> '([^']*)'", sql)
        id_match = re.search(r'@@global.server_id <> ([0-9]+)', sql)
        if (uuid_match and uuid_match.group(1) != self.variables.get('server_uuid')) or \
                (id_match and id_match.group(1) != str(self.variables.get('server_id'))):
            raise ConnectorError('ERROR 1242 (21000) at line 2: Subquery returns more than 1 row')
        self.calls.append((sql, extra_flags))
        return ''

    @evidence_options
    def run(self, sql, extra_flags=None, timeout=None):
        if sql.startswith('DELIMITER ') and lc.TAG + 'KILL QUERY ' in sql:
            return self.guarded_kill(sql, extra_flags)
        packet = answer_evidence(sql, extra_flags, timeout, self.run, self.variables)
        if packet is not None:
            return packet
        self.calls.append((sql, extra_flags))
        if sql.startswith(privileges.TAG):
            if 'myflames_who' in sql:
                return _tsv([['myflames_who', 'operator@local', 'operator@%',
                              getattr(self, 'current_roles', 'NONE'), self.variables['version']]] +
                            [[g] for g in self.grants])
            if 'APPLICABLE_ROLES' in sql:
                return ''
        if not sql.startswith(lc.TAG):
            raise AssertionError('Missing lifecycle SQL tag: ' + sql)
        body = sql[len(lc.TAG):]
        if self.denied and self.denied in body:
            raise ConnectorError('ERROR 1142 SELECT command denied')
        if sql == dbops._grants_read_sql(lc.TAG):
            return grants_batch(self.grants, login='operator@local', account='operator@%',
                                version=self.variables['version'], server=self.variables,
                                variables={'server_uuid': self.variables.get('server_uuid') or None})
        if body.startswith('SHOW GLOBAL VARIABLES') and '7365727665725f75756964' in body:
            self.identity_reads += 1
            values = dict(self.variables)
            if self.change_identity_at and self.identity_reads >= self.change_identity_at:
                values['server_uuid'] = 'replacement'
            return _tsv(values.items())
        if body == 'SELECT USER(), CURRENT_USER() LIMIT 1':
            return 'operator@local\toperator@%\n'
        if body.startswith('SHOW GRANTS FOR CURRENT_USER() USING '):
            if getattr(self, 'deny_roles', False):
                raise ConnectorError('ERROR 1142: role grants unavailable')
            return _tsv([[g] for g in getattr(self, 'expanded_grants', self.grants)])
        if body == 'SHOW GRANTS':
            return _tsv([[g] for g in self.grants])
        if body.startswith('SET SESSION information_schema_stats_expiry=0;\n' + lc.TAG + 'SELECT TABLE_SCHEMA,TABLE_NAME,'):
            self.fresh_sizes = getattr(self, 'fresh_sizes', 0) + 1
            if getattr(self, 'deny_fresh_sizes', False):
                raise ConnectorError('ERROR 1193 (HY000): Unknown system variable')
            return _tsv([row[:4] + [getattr(self, 'fresh_size', row[4])] for row in self.catalog])
        if body.startswith('SELECT TABLE_SCHEMA,TABLE_NAME,TABLE_TYPE,ENGINE,COALESCE'):
            if self.restored_marker and os.path.exists(self.restored_marker):
                return _tsv(CATALOG)
            return _tsv(self.catalog)
        if body.startswith('SELECT SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME '):
            return _tsv([[name, values['character_set'], values['collation']]
                         for name, values in self.schema_defaults.items()])
        if body.startswith('SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '):
            name = re.search(r"CONVERT\(X'([0-9a-f]+)' USING utf8mb4\)", body).group(1)
            name = bytes.fromhex(name).decode('utf-8')
            return _tsv([[name]]) if name in self.schema_defaults else ''
        if body == 'SELECT @@lower_case_table_names':
            if 'lower_case_table_names' not in self.variables:
                raise ConnectorError('ERROR 1193 (HY000): Unknown system variable')
            return str(self.variables['lower_case_table_names']) + '\n'
        if body.startswith('SELECT COUNT(*) FROM '):
            return str(self.row_count) + '\n'
        if body.startswith('SELECT ID,USER,HOST,TIME,STATE FROM information_schema.PROCESSLIST'):
            return ''
        if body.startswith('SELECT PLUGIN_NAME,PLUGIN_STATUS,PLUGIN_LIBRARY'):
            return _tsv(self.plugins)
        if body == 'SELECT COLLATION_NAME FROM information_schema.COLLATIONS':
            return 'utf8mb4_0900_ai_ci\n'
        if body == 'SELECT NOW(3)':
            return '2026-10-15 10:00:00.000\n'
        if body.startswith(('SELECT STAGE,STATE,ESTIMATE', 'SELECT STATE,ERROR_NO')) and self.down_reads:
            self.down_reads -= 1
            raise ConnectorError(self.down_error)
        if body.startswith('SELECT STAGE,STATE,ESTIMATE,DATA,NETWORK,DATA_SPEED'):
            return 'FILE COPY\tCompleted\t100\t100\t100\t1\n'
        if body.startswith('SELECT STATE,ERROR_NO,ERROR_MESSAGE,BINLOG_FILE,BINLOG_POSITION,GTID_EXECUTED,'
                           'BEGIN_TIME,SOURCE,DESTINATION'):
            return _tsv([[self.clone_state, 0, '', 'binlog.1', 4, self.clone_gtid, self.clone_begin,
                          self.clone_source, self.clone_destination]])
        if body.startswith('KILL QUERY '):
            return ''
        for entry in self.replay:
            if entry['contains'] in body:
                return entry['result']
        raise AssertionError('Unexpected SQL: ' + body)


class GrantsReplayTests(unittest.TestCase):
    def test_lifecycle_grants_use_one_login_on_supported_engines(self):
        for engine, version, partial in (
                ('mysql', '5.7.44', None), ('mysql', '8.0.15', None), ('mysql', '8.4.11', False),
                ('mysql', '9.7.2', False), ('mariadb', '10.11.16-MariaDB', None),
                ('mariadb', '11.4.13-MariaDB', None), ('mariadb', '11.8.9-MariaDB', None)):
            with self.subTest(engine=engine, version=version):
                conn = ReplayConnection(server_variables(engine, version=version))
                result, have = lc._grants(conn)
                self.assertTrue(result['checked'], result)
                self.assertEqual((result['user'], result['account'], result['grants']),
                                 ('operator', 'operator@%', conn.grants))
                self.assertIs(result['partial_revokes'], partial)
                self.assertIn('ALL PRIVILEGES', have)
                self.assertEqual(conn.calls, [(dbops._grants_read_sql(lc.TAG), ['--comments', '--skip-reconnect'])])

    def test_denied_grants_leave_the_lifecycle_hint_unchecked(self):
        conn = ReplayConnection()
        conn.denied = 'SHOW GRANTS'
        check = lc._privileges_check(conn, [('SELECT', 'ALL PRIVILEGES')])
        self.assertEqual(check['status'], 'not_checked')
        self.assertEqual(check['missing_any_of'], [['SELECT', 'ALL PRIVILEGES']])
        self.assertEqual(len(conn.calls), 1)


class StrictReplay(object):
    """Exact recorded SQL replies plus explicitly labelled synthetic supplements."""
    def __init__(self, calls, deny=None):
        self.answers = {call['sql']: call['result'] for call in calls}
        # SHOW omits unknown names on non-VillageSQL servers. Reuse the
        # strict optional-name alias without replacing any recorded reply.
        for call in calls:
            expanded = expanded_preflight_sql(call['sql'], call['result'])
            if expanded != call['sql'] and expanded not in self.answers:
                self.answers[expanded] = call['result']
        self.deny = deny
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def run(self, sql, extra_flags=None, timeout=None):
        self.calls.append((sql, extra_flags))
        if self.deny and self.deny in sql:
            raise ConnectorError('ERROR 1142 (42000): SELECT command denied to user')
        if sql not in self.answers:
            raise AssertionError('unexpected SQL: ' + sql)
        return self.answers[sql]


FAKE_TOOL = r'''
import ast, hashlib, json, os, re, signal, stat, sys
from pathlib import Path
root = Path(__file__).parent
name = Path(sys.argv[0]).name
versions = {'mysqlsh':'mysqlsh Ver 9.6.0', 'mysqldump':'mysqldump Ver 8.4.3',
            'mysqlpump':'mysqlpump Ver 8.0.36', 'mysql':'mysql Ver 8.4.3',
            'mariadb':'mariadb Ver 15.1 Distrib 11.4.5-MariaDB',
            'mariadb-dump':'mariadb-dump Ver 10.19 Distrib 11.4.5-MariaDB',
            'mariadb-backup':'mariadb-backup based on MariaDB server 11.4.5-MariaDB',
            'mariadb-upgrade':'mariadb-upgrade Ver 2.0.0 Distrib 11.4.5-MariaDB'}
if '--version' in sys.argv:
    print(versions[name]); sys.exit(0)
assert sys.argv[1].startswith('--defaults-file=')
cnf = sys.argv[1].split('=',1)[1]
config = Path(cnf).read_text(encoding="utf-8")
stdin = sys.stdin.read()
if name == 'mysqlsh':
    before_sep = sys.argv[1:sys.argv.index('--')] if '--' in sys.argv else sys.argv[1:]
    assert '--py' in before_sep and '--js' not in before_sep, sys.argv
    assert '--no-wizard' in before_sep, sys.argv
    assert re.search(r'^password=".*"$', config, re.M), config
    compile(ast.parse(stdin), '<lifecycle-shell>', 'exec')
record = {'name':name, 'argv':sys.argv, 'env':dict(os.environ), 'cnf':cnf,
          'cnf_mode':stat.S_IMODE(os.stat(cnf).st_mode), 'password_seen':'password=' in config,
          'stdin_hash':hashlib.sha256(stdin.encode()).hexdigest(), 'first_line':stdin.split('\n', 1)[0],
          'create_database_sql':stdin if stdin.startswith('/*myflames:lifecycle*/ CREATE DATABASE ') else None,
          'donor_secret_on_stdin':"donor''private" in stdin,
          'sql_on_argv':any('CLONE ' in arg or 'SELECT ' in arg for arg in sys.argv)}
with (root/'calls.jsonl').open('a') as log:
    log.write(json.dumps(record)+'\n')
mode = (root/'mode').read_text(encoding="utf-8") if (root/'mode').exists() else 'ok'
if mode == 'echo':
    print("secret'with spaces donor'private IDENTIFIED BY 'unknown-secret'", file=sys.stderr, flush=True)
if mode == 'fail':
    print('failure',file=sys.stderr); sys.exit(3)
if name == 'mysqlsh' and 'check-for-server-upgrade' in sys.argv:
    print((root/'upgrade.json').read_text(encoding="utf-8")); sys.exit(0)
if mode == 'cr':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print('42% copied',end='\r',file=sys.stderr,flush=True)
    while True: signal.pause()
if mode == 'long':
    print('x'*8200+"secret'with spaces",file=sys.stderr,flush=True)
if mode == 'tree':
    # A helper in the tool's process group that also ignores SIGTERM.
    import subprocess
    helper = subprocess.Popen([sys.executable, '-c', 'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nwhile True: time.sleep(1)'])
    (root/'grandchild').write_text(str(helper.pid))
    mode = 'slow'
if mode == 'slow':
    marker = re.search(r"(myflames_job_[a-z0-9]+:)", stdin)
    if marker: print(marker.group(1)+'41',flush=True)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print('25% waiting',file=sys.stderr,flush=True)
    (root/'started').touch()
    while True: signal.pause()
if name.endswith('dump') or name == 'mysqldump':
    print('25% dumped',file=sys.stderr,flush=True)
    if '--databases' in sys.argv or '--all-databases' in sys.argv:
        print('CREATE DATABASE IF NOT EXISTS app;\nUSE app;')
    print('CREATE TABLE t(id INT);\nINSERT INTO t VALUES (1),(2);')
    print('100% dumped',file=sys.stderr,flush=True)
elif name == 'mysqlsh':
    class Result:
        def __init__(self, row):
            self._row = row

        def fetch_one(self):
            return self._row

    class Session:
        def run_sql(self, sql):
            # The session marker query (lifecycle._session_marker_query): a job
            # bound to a MySQL server also reads @@global.server_uuid, answered
            # from session_identity when the test wrote one.
            assert sql in ('SELECT CONNECTION_ID()',
                           "SELECT CONCAT(CONNECTION_ID(),':u:',HEX(@@global.server_uuid))"), sql
            identity = root/'session_identity'
            if 'server_uuid' in sql and identity.exists():
                return Result(('41' + identity.read_text(encoding='utf-8'),))
            return Result((41,))

    class Util:
        def _run(self, method, args):
            # Execute the generated Python so a broken literal or method cannot
            # pass by matching source text in a permissive fake interpreter.
            if mode == 'fail_after_marker':
                print('failure after marker',file=sys.stderr); sys.exit(3)
            print('Initializing - done', flush=True)
            print('\x1b[36mNOTE: \x1b[0mProgress information uses estimated values', file=sys.stderr, flush=True)
            options = args[-1]
            with (root/'shell-calls.jsonl').open('a') as log:
                log.write(json.dumps({'method': method, 'dryRun': options['dryRun']})+'\n')
            if not options['dryRun']:
                if method == 'load_dump':
                    (root/'restored').touch()
                    if options.get('progressFile'): Path(options['progressFile']).write_text('{}')
                else:
                    folder = Path(args[-2]); folder.mkdir(exist_ok=True)
                    (folder/'@.done.json').write_text('{}')
                    (folder/'app@t.tsv').write_text('1\n2\n')
            print('100% done',file=sys.stderr,flush=True)

        def dump_instance(self, *args):
            self._run('dump_instance', args)

        def dump_schemas(self, *args):
            self._run('dump_schemas', args)

        def dump_tables(self, *args):
            self._run('dump_tables', args)

        def load_dump(self, *args):
            self._run('load_dump', args)

    exec(compile(stdin, '<lifecycle-shell>', 'exec'), {'session': Session(), 'util': Util()})
elif name == 'mariadb-backup':
    target = Path(next(arg.split('=',1)[1] for arg in sys.argv if arg.startswith('--target-dir=')))
    target.mkdir(exist_ok=True)
    (target/'xtrabackup_checkpoints').write_text('backup_type = '+('full-prepared' if '--prepare' in sys.argv else 'full-backuped'))
    (target/'ibdata1').write_bytes(b'physical bytes')
    print('completed OK!',file=sys.stderr,flush=True)
elif mode in ('restart', 'gone', 'clone_error') and 'CLONE INSTANCE' in stdin:
    print({'restart': 'ERROR 3707 (HY000) at line 2: Restart server failed (mysqld is not managed by supervisor process).',
           'gone': 'ERROR 2013 (HY000) at line 2: Lost connection to MySQL server during query',
           'clone_error': 'ERROR 3862 (HY000) at line 2: Clone transfer failed.'}[mode],
          file=sys.stderr, flush=True)
    sys.exit(1)
else:
    marker = re.search(r"SELECT CONCAT\('(myflames_job_[^']+:)',CONNECTION_ID\(\)",stdin)
    identity = root/'session_identity'
    if marker: print(marker.group(1)+'41'+(identity.read_text(encoding='utf-8') if identity.exists() else ''),flush=True)
    if mode == 'fail_after_marker':
        print('failure after marker',file=sys.stderr); sys.exit(3)
    if marker: (root/'restored').touch()
    print('100% restored',file=sys.stderr,flush=True)
'''


class ControlTransportTests(unittest.TestCase):
    """Real local children exercise control-query caps and option-file lifetime."""

    def child(self, script):
        real_popen = lc.subprocess.Popen
        self.children = []
        self.defaults = []

        def launch(argv, **kwargs):
            self.defaults.append(argv[1].split('=', 1)[1])
            child = real_popen([sys.executable, '-c', script] + argv[1:], **kwargs)
            self.children.append(child)
            return child
        return mock.patch.object(lc.subprocess, 'Popen', side_effect=launch)

    def test_control_queries_bound_each_pipe_and_reap_real_clients(self):
        self.assertEqual(connector.MAX_STDOUT_BYTES, 64 * 1024 * 1024)
        self.assertEqual(connector.MAX_STDERR_BYTES, 1024 * 1024)
        for stream, limit in (('stdout', connector.MAX_STDOUT_BYTES),
                              ('stderr', connector.MAX_STDERR_BYTES)):
            script = ('import sys\n'
                      'sys.stdin.buffer.read()\n'
                      'for i in range(%d):\n'
                      ' sys.%s.buffer.write(b"x" * 65536)\n'
                      'sys.%s.buffer.write(b"x")\n' % (limit // 65536, stream, stream))
            with self.subTest(stream=stream), self.child(script), \
                    lc.LifecycleConnection(host='localhost', binary='mysql') as conn:
                with self.assertRaisesRegex(ConnectorError, stream + ' response exceeds'):
                    conn.run('SELECT 1', timeout=10)
                self.assertIsNotNone(self.children[0].poll())
                self.assertFalse(os.path.exists(self.defaults[0]))

    def test_control_errors_keep_redaction_error_code_and_socket_flags(self):
        script = ('import sys\n'
                  'assert "--protocol=SOCKET" in sys.argv\n'
                  'assert "--socket=/private/mysql.sock" in sys.argv\n'
                  'assert "-e" not in sys.argv\n'
                  'assert sys.stdin.buffer.read() == b"SELECT 1"\n'
                  'sys.stderr.write("ERROR 1045 (28000): connection-secret IDENTIFIED BY \'sql-secret\'")\n'
                  'sys.exit(1)\n')
        with self.child(script), lc.LifecycleConnection(
                host='localhost', socket='/private/mysql.sock', password='connection-secret', binary='mysql') as conn:
            with self.assertRaises(ConnectorError) as caught:
                conn.run('SELECT 1')
            self.assertEqual(caught.exception.server_error_code, 1045)
            self.assertNotIn('connection-secret', str(caught.exception))
            self.assertNotIn('sql-secret', str(caught.exception))
            self.assertFalse(os.path.exists(self.defaults[0]))

    def test_control_expired_password_hint_raises_the_server_1862_message(self):
        # The batch client reports an expired password only on stdout; the
        # lifecycle control path maps it to the server's own 1862 text.
        hint = 'Please use --connect-expired-password option or invoke mysql in interactive mode.\n'
        script = ('import sys\n'
                  'sys.stdin.buffer.read()\n'
                  'sys.stdout.write(%r)\n'
                  'sys.exit(1)\n' % hint)
        with self.child(script), lc.LifecycleConnection(host='localhost', binary='mysql') as conn:
            with self.assertRaises(ConnectorError) as caught:
                conn.run('SELECT 1')
            self.assertEqual(str(caught.exception), connector.EXPIRED_PASSWORD_MESSAGE)
            self.assertEqual(caught.exception.server_error_code, 1862)
            self.assertFalse(os.path.exists(self.defaults[0]))

    def test_control_timeout_reaps_client_and_removes_credentials(self):
        with self.child('import os\nr,w=os.pipe()\nos.read(r,1)'), \
                lc.LifecycleConnection(host='localhost', binary='mysql') as conn:
            with self.assertRaisesRegex(ConnectorError, 'timed out'):
                conn.run('SELECT 1', timeout=0.2)
        self.assertIsNotNone(self.children[0].poll())
        self.assertFalse(os.path.exists(self.defaults[0]))

    def test_lifecycle_option_files_pin_tcp_and_preserve_explicit_sockets(self):
        for name, engine in (('mysql', 'mysql'), ('mysqldump', 'mysql'),
                             ('mariadb', 'mariadb'), ('mariadb-dump', 'mariadb'),
                             ('mysqlsh', 'mysql')):
            tool = {'path': name, 'name': name, 'engine': engine}
            for socket_path in (None, '/private/mysql.sock'):
                connection = dict(CONNECTION, host='localhost', port=3317)
                if socket_path:
                    connection['socket'] = socket_path
                with self.subTest(tool=name, socket=socket_path), \
                        lc._credentials(connection, tool) as (argv, env):
                    content = Path(argv[1].split('=', 1)[1]).read_text(encoding="utf-8")
                    self.assertIn('host="localhost"\n', content)
                    if name == 'mysqlsh':
                        self.assertNotIn('protocol=', content)  # Shell has no such option.
                        if socket_path:
                            self.assertNotIn('port=', content)  # Shell's last transport option wins.
                        else:
                            self.assertIn('port="3317"\n', content)
                    else:
                        self.assertIn('protocol=%s\n' % ('SOCKET' if socket_path else 'TCP'), content)
                    if socket_path:
                        self.assertIn('socket="/private/mysql.sock"\n', content)
        with lc.LifecycleConnection(host='localhost', socket='/private/mysql.sock') as conn:
            content = conn._build_defaults_file_content()
            self.assertIn('protocol=SOCKET\n', content)
            self.assertIn('socket="/private/mysql.sock"\n', content)
            self.assertNotIn('protocol=TCP', content)


class MissingClientToolsTests(unittest.TestCase):
    def setUp(self):
        from myflames import client_tools, connector
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                         'PATH': '', 'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        previous = connector.client_choices()
        connector.set_client_choices({})
        self.addCleanup(connector.set_client_choices, previous)
        folders = mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ())
        folders.start()
        self.addCleanup(folders.stop)
        self.workspace = types.SimpleNamespace(store=WorkspaceStore(Path(self.temp.name) / 'workspace.sqlite3'))

    def test_tools_survive_missing_client_and_keep_official_download_links(self):
        from myflames import ui, tool_updates
        from myflames.connector import ClientMissingError
        report = ui.api_response('/api/lifecycle/tools', {'connection': {'host': 'localhost'}}, self.workspace)
        self.assertEqual(report['schema_version'], 'lifecycle-tools-2.0')
        self.assertEqual(report['default_dump_parent'], lc.default_dump_parent())
        self.assertEqual(report['server'], {})
        self.assertEqual(report['offered'], {})
        self.assertEqual(report['server_error'], {'code': 'client-missing', 'error': ClientMissingError.MESSAGE})
        self.assertEqual(set(report['tools']), set(lc.TOOLS))
        self.assertTrue(all(not entry['available'] for entry in report['tools'].values()))
        self.assertEqual(report['tools']['mysql']['download_url'], tool_updates.MYSQL_DOWNLOAD)
        self.assertEqual(report['tools']['mariadb']['download_url'], tool_updates.MARIA_DOWNLOAD)
        self.assertEqual(report['tools']['mysqlsh']['download_url'], tool_updates.SHELL_DOWNLOAD)

    def test_tools_without_connection_keep_existing_shape(self):
        from myflames import ui
        report = ui.api_response('/api/lifecycle/tools', {}, self.workspace)
        self.assertNotIn('server_error', report)
        self.assertNotIn('server', report)
        self.assertEqual(set(report['tools']), set(lc.TOOLS))

    def test_wrapped_missing_client_preserves_tools_and_redacts_server_error(self):
        from myflames import ui
        from myflames.connector import ClientMissingError
        def wrapped(*args, **kwargs):
            try:
                raise ClientMissingError()
            except ClientMissingError:
                raise ValueError('Could not read status: secret-value') from None
        with mock.patch.object(lc, 'read_server', side_effect=wrapped):
            report = ui.api_response('/api/lifecycle/tools',
                                     {'connection': {'host': 'localhost', 'password': 'secret-value'}}, self.workspace)
        self.assertEqual(report['server_error']['code'], 'client-missing')
        self.assertNotIn('secret-value', report['server_error']['error'])
        self.assertEqual(set(report['tools']), set(lc.TOOLS))

    def test_other_server_errors_still_fail(self):
        from myflames import ui
        from myflames.connector import ConnectorError
        with mock.patch.object(lc.LifecycleConnection, 'run', side_effect=ConnectorError('access denied')):
            with self.assertRaisesRegex(ConnectorError, 'access denied'):
                ui.api_response('/api/lifecycle/tools', {'connection': {'host': 'localhost'}}, self.workspace)


class DefaultDumpParentTests(unittest.TestCase):
    def test_real_home_documents_and_home_fallback_are_read_only(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': home, 'HOME': '/isolated-backend-home'}):
            expected = os.path.join(home, 'myflames dumps')
            self.assertEqual(lc.default_dump_parent(), expected)
            self.assertFalse(os.path.exists(expected))
            documents = os.path.join(home, 'Documents')
            os.mkdir(documents)
            expected = os.path.join(documents, 'myflames dumps')
            self.assertEqual(lc.default_dump_parent(), expected)
            self.assertEqual(os.listdir(documents), [])

    def test_windows_userprofile_with_and_without_documents(self):
        import ntpath
        from myflames import ssh_tunnel
        # Exercise Windows path and environment semantics on every test host.
        for documents_exist in (False, True):
            with self.subTest(documents=documents_exist), \
                    mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': '', 'USERPROFILE': r'C:\Users\DBA',
                                                 'HOME': '/isolated-backend-home'}), \
                    mock.patch.object(ssh_tunnel.os, 'name', 'nt'), \
                    mock.patch.object(lc.os, 'path', ntpath), \
                    mock.patch.object(ntpath, 'isdir', return_value=documents_exist) as isdir:
                expected = r'C:\Users\DBA\Documents\myflames dumps' if documents_exist else r'C:\Users\DBA\myflames dumps'
                self.assertEqual(lc.default_dump_parent(), expected)
                self.assertEqual(isdir.call_args[0], (r'C:\Users\DBA\Documents',))


class ShellPythonScriptTests(unittest.TestCase):
    """Generated scripts accept data literally, on Windows and POSIX alike."""
    HOSTILE = ('single\' double" backslash\\ line\nseparator\u2028 nul\x00 '
               '${not_an_expansion} %s triple\'\'\' triple""" '
               'astral\U0001f525 "); unexpected_code(); #')
    WINDOWS_PATH = r'C:\Users\DBA\Documents\myflames dumps\new\tables'

    def execute(self, expression, method):
        job = lc.LifecycleJob('test', lambda job: None)
        job.marker = self.HOSTILE + ':'
        output = io.StringIO()
        observed, flushed = [], []
        original_flush = output.flush
        def flush():
            flushed.append(output.getvalue())
            original_flush()
        def capture(*args):
            # Cancellation can consume the session marker before work starts.
            self.assertEqual(output.getvalue(), job.marker + '41\n')
            self.assertIn(job.marker + '41\n', flushed)
            observed.append(args)
        script = lc._shell_script(job, expression)
        parsed = ast.parse(script, filename='<lifecycle-shell>')
        compiled = compile(parsed, '<lifecycle-shell>', 'exec')
        seen_sql = []
        def run_sql(sql):
            seen_sql.append(sql)
            return types.SimpleNamespace(fetch_one=lambda: (41,))
        session = types.SimpleNamespace(run_sql=run_sql)
        util = types.SimpleNamespace(**{method: capture})
        with mock.patch('sys.stdout', output), mock.patch.object(output, 'flush', side_effect=flush):
            exec(compiled, {'session': session, 'util': util})
        self.assertEqual(seen_sql, ['SELECT CONNECTION_ID()'])
        self.assertEqual(len(observed), 1)
        return observed[0]

    def assert_data_exact(self, actual, expected):
        self.assertEqual(actual, expected)
        # A non-BMP value must survive as its original UTF-8 bytes, rather
        # than the two surrogate characters of a JSON escape pasted in Python.
        self.assertEqual(json.dumps(actual, ensure_ascii=False, sort_keys=True).encode('utf-8'),
                         json.dumps(expected, ensure_ascii=False, sort_keys=True).encode('utf-8'))

    def test_dump_scripts_compile_and_preserve_hostile_values_and_options(self):
        for schemas, tables, method in (([], [], 'dump_instance'),
                                        ([self.HOSTILE], [], 'dump_schemas'),
                                        ([self.HOSTILE], [self.HOSTILE, self.WINDOWS_PATH], 'dump_tables')):
            for dry_run in (False, True):
                with self.subTest(method=method, dry_run=dry_run):
                    directory = self.WINDOWS_PATH + self.HOSTILE
                    request = {'schemas': schemas, 'tables': tables, 'directory': directory, 'threads': 3,
                               'options': {'structure_only': True, 'triggers': False,
                                           'max_rate': self.HOSTILE, 'bytes_per_chunk': self.WINDOWS_PATH}}
                    options = {'threads': 3, 'consistent': True, 'showProgress': True, 'dryRun': dry_run,
                               'ddlOnly': True, 'triggers': False, 'maxRate': self.HOSTILE,
                               'bytesPerChunk': self.WINDOWS_PATH}
                    if tables:
                        expected = (schemas[0], tables, directory, options)
                    elif schemas:
                        expected = (schemas, directory, options)
                    else:
                        options['users'] = False
                        expected = (directory, options)
                    actual = self.execute(lc._shell_dump_expression(request, dry_run), method)
                    self.assert_data_exact(actual, expected)
                    self.assertIs(actual[-1]['dryRun'], dry_run)
                    self.assertIs(actual[-1]['ddlOnly'], True)

    def test_load_scripts_compile_and_preserve_hostile_values_and_options(self):
        for existing_objects in ('refuse', 'ignore', 'drop'):
            for dry_run in (False, True):
                with self.subTest(existing_objects=existing_objects, dry_run=dry_run):
                    request = {'directory': self.WINDOWS_PATH + self.HOSTILE, 'threads': 7,
                               'existing_objects': existing_objects, 'schema': self.HOSTILE,
                               'progress_file': self.WINDOWS_PATH + self.HOSTILE + '.json'}
                    options = {'threads': 7, 'dryRun': dry_run, 'showProgress': True, 'loadUsers': False,
                               'progressFile': request['progress_file']}
                    if existing_objects != 'refuse':
                        options['ignoreExistingObjects' if existing_objects == 'ignore' else
                                'dropExistingObjects'] = True
                    options['schema'] = self.HOSTILE
                    actual = self.execute(lc._load_expression(request, dry_run), 'load_dump')
                    self.assert_data_exact(actual, (request['directory'], options))
                    self.assertIs(actual[-1]['dryRun'], dry_run)
                    self.assertIs(actual[-1]['loadUsers'], False)

    def test_tracebacks_report_final_exception_instead_of_source_frames(self):
        cases = (
            'mysqlsh.DBError: MySQL Error (1045): Access denied for user sample',
            'mysqlsh.Error: Shell Error (53000): sample shell error',
            'mysqlsh.Error: Shell Error: sample shell error',
            'RuntimeError: An open session is required to perform this operation.',
            'ValueError: Argument #3: Invalid options: unexpectedOption',
            'TypeError: Argument #1 is expected to be a string',
        )
        for summary in cases:
            with self.subTest(summary=summary):
                stderr = ('\x1b[36mNOTE: \x1b[0mdryRun enabled\n'
                          'Traceback (most recent call last):\n'
                          '  File "error-handler.py", line 2, in <module>\n'
                          '    raise RuntimeError("source error text must not win")\n'
                          'RuntimeError: earlier exception\n\n'
                          'During handling of the above exception, another exception occurred:\n\n'
                          'Traceback (most recent call last):\n'
                          '  File "<string>", line 4, in <module>\n' + summary + '\n'
                          'Details: additional text belongs to the same exception\n'
                          'RuntimeError: quoted text within the message must not replace its summary\n\n')
                self.assertEqual(lc.tool_error_line(stderr), summary)

    def test_redaction_covers_python_unicode_and_json_surrogate_escapes(self):
        password = 'private-\U0001f525-"-\\-\n'
        python_text = r'private-\U0001f525-\"-\\-\n'
        json_text = r'private-\ud83d\udd25-\"-\\-\n'
        for echoed in (password, python_text, json_text):
            with self.subTest(echoed=echoed):
                job = lc.LifecycleJob('test', lambda job: None, {'password': password})
                job.emit('ValueError: ' + echoed, 'stderr')
                event = job.snapshot()['events'][-1]['text']
                self.assertNotIn('private-', event)
                self.assertIn('[redacted]', event)


class _FakeLease(object):
    """An SSH tunnel lease (ssh_tunnel.Lease) whose alive() answers *alive*()."""

    host, port = '127.0.0.1', 40001

    def __init__(self, alive):
        from myflames.ssh_tunnel import Spec
        self.spec = Spec('bastion.example', '', 0, '127.0.0.1', 3306)
        self._alive = alive
        self.checks = 0
        self.released = False

    def alive(self):
        self.checks += 1
        return self._alive()

    def release(self):
        self.released = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


class _FakeTunnels(object):
    """ssh_tunnel.TUNNELS for lifecycle._credentials: hands out one lease."""

    def __init__(self, lease):
        self.held, self.specs = lease, []

    def lease(self, spec):
        self.specs.append(spec)
        return self.held


class _KillConnection(object):
    """A LifecycleJob factory's connection for KILL QUERY: records each
    statement in *events* as ('kill', sql), waits *seconds*, then answers
    or raises *error*."""

    def __init__(self, events, seconds=0.0, error=None):
        self.events, self.seconds, self.error = events, seconds, error

    def __call__(self, **options):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def run(self, sql, extra_flags=None, timeout=None):
        self.events.append(('kill', sql))
        time.sleep(self.seconds)
        if callable(self.error):
            raise self.error(sql)
        if self.error is not None:
            raise ConnectorError(self.error)
        return ''


class FullPathTests(unittest.TestCase):
    """The workspace's rule for a typed dump or restore folder (lifecycle.is_full_path,
    full_folder_path), applied with Windows rules through ntpath on any system."""

    WINDOWS_FULL = ('C:\\dumps', 'c:\\Users\\me\\dumps', 'C:/dumps', 'D:\\', '\\\\host\\share\\dumps',
                    '//host/share/dumps', '\\\\?\\C:\\dumps')
    WINDOWS_NOT_FULL = ('dumps', '.\\dumps', '..\\dumps', 'sub\\dumps', 'C:dumps', 'C:', 'c:..\\dumps',
                        '\\dumps', '/dumps', '', 'C')

    def test_windows_needs_a_drive_or_share_before_the_root(self):
        for path in self.WINDOWS_FULL:
            with self.subTest(path=path):
                self.assertTrue(lc.is_full_path(path, ntpath), path)
                self.assertEqual(lc.full_folder_path(path, pathmod=ntpath), path)
        for path in self.WINDOWS_NOT_FULL:
            with self.subTest(path=path):
                self.assertFalse(lc.is_full_path(path, ntpath), path)
                with self.assertRaises(ValueError) as caught:
                    lc.full_folder_path(path, pathmod=ntpath)
                self.assertEqual(str(caught.exception), 'Choose a full folder path, for example with Browse.')

    def test_python_before_3_13_calls_a_rooted_path_without_a_drive_absolute_and_it_is_still_refused(self):
        with mock.patch.object(ntpath, 'isabs', return_value=True):
            self.assertFalse(lc.is_full_path('\\dumps', ntpath))
            self.assertFalse(lc.is_full_path('/dumps', ntpath))
            self.assertTrue(lc.is_full_path('C:\\dumps', ntpath))

    def test_posix_needs_a_leading_slash(self):
        for path in ('/dumps', '/a/b c/d', '/'):
            self.assertTrue(lc.is_full_path(path, posixpath), path)
        for path in ('dumps', './dumps', '../dumps', 'C:\\dumps', '\\dumps', '', 'a/b'):
            with self.subTest(path=path):
                self.assertFalse(lc.is_full_path(path, posixpath), path)
                with self.assertRaises(ValueError):
                    lc.full_folder_path(path, pathmod=posixpath)

    def test_the_tilde_is_the_given_home_and_another_users_home_is_refused(self):
        self.assertEqual(lc.full_folder_path('~/dumps', pathmod=posixpath, home='/Users/me'), '/Users/me/dumps')
        self.assertEqual(lc.full_folder_path('~', pathmod=posixpath, home='/Users/me'), '/Users/me')
        self.assertEqual(lc.full_folder_path('~/', pathmod=posixpath, home='/Users/me'), '/Users/me')
        self.assertEqual(lc.full_folder_path('~\\dumps\\a', pathmod=ntpath, home='C:\\Users\\me'),
                         'C:\\Users\\me\\dumps\\a')
        self.assertEqual(lc.full_folder_path('~/dumps', pathmod=ntpath, home='C:\\Users\\me'),
                         'C:\\Users\\me\\dumps')
        for typed, pathmod in (('~other/dumps', posixpath), ('~other', posixpath), ('~\\dumps', posixpath),
                               ('~other\\dumps', ntpath)):
            with self.subTest(typed=typed), self.assertRaises(ValueError):
                lc.full_folder_path(typed, pathmod=pathmod, home='/Users/me')
        # A home that is itself not a full path cannot make one.
        with self.assertRaises(ValueError):
            lc.full_folder_path('~/dumps', pathmod=posixpath, home='relative-home')

    def test_without_a_given_home_it_is_the_real_one_the_default_dump_folder_uses(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': os.path.realpath(folder), 'HOME': '/isolated',
                                             'USERPROFILE': '/isolated'}):
            self.assertEqual(lc.full_folder_path('~/dumps'), os.path.join(os.path.realpath(folder), 'dumps'))

    def test_the_tilde_is_refused_without_an_absolute_real_home(self):
        """ssh_home falls back to HOME (USERPROFILE on Windows), the desktop backend's isolated
        home: only an absolute MYFLAMES_SSH_HOME stands for the person's own folder."""
        isolated = os.path.realpath(tempfile.gettempdir())
        for real in (None, '', 'relative-home', 'home/me'):
            with self.subTest(real=real):
                env = {'HOME': isolated, 'USERPROFILE': isolated}
                with mock.patch.dict(os.environ, env):
                    if real is None:
                        os.environ.pop('MYFLAMES_SSH_HOME', None)
                    else:
                        os.environ['MYFLAMES_SSH_HOME'] = real
                    for typed in ('~', '~/dumps'):
                        with self.assertRaises(ValueError) as caught:
                            lc.full_folder_path(typed)
                        self.assertEqual(str(caught.exception), lc.FULL_PATH_MESSAGE)
                    # A full path needs no home at all.
                    self.assertEqual(lc.full_folder_path(os.path.join(isolated, 'dumps')),
                                     os.path.join(isolated, 'dumps'))

    def test_an_empty_value_is_refused_or_left_to_the_callers_own_message(self):
        for value in ('', None):
            with self.assertRaises(ValueError):
                lc.full_folder_path(value)
            self.assertEqual(lc.full_folder_path(value, required=False), '')
        for value in (5, ['/x'], {}, b'/x', True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                lc.full_folder_path(value, required=False)


MYSQL_SERVER = {'engine': 'mysql', 'identity': {
    'server_uuid': '3e8a1f0c-5b7d-11ef-9a41-0242ac110002', 'server_id': '1', 'hostname': 'db1', 'port': '3306',
    'version': '8.4.8', 'datadir': '/var/lib/mysql/', 'socket': '/var/run/mysqld/mysqld.sock'}}
MARIADB_SERVER = {'engine': 'mariadb', 'identity': {
    'server_uuid': '', 'server_id': '7', 'hostname': 'maria1', 'port': '3306', 'version': '11.4.13-MariaDB-log',
    'datadir': '/var/lib/mysql/', 'socket': ''}}


def identity_tail(server):
    """What the tool's own session prints after its id on the marker line for *server*, the exact
    form lifecycle._session_marker_select asks the server for (text values as HEX)."""
    identity = server['identity']
    if server['engine'] == 'mariadb':
        return ':m:%s:%s:%s:%s' % (identity['server_id'], identity['hostname'].encode().hex().upper(),
                                   identity['port'], identity['version'].encode().hex().upper())
    return ':u:' + identity['server_uuid'].encode().hex().upper()


def marker_line(job, server=None, connection_id=41):
    """The marker line the tool prints for its own session (with *server*'s identity, or the id
    only)."""
    return job.marker + str(connection_id) + (identity_tail(server) if server else '')


OTHER_MYSQL = {'engine': 'mysql', 'identity': {'server_uuid': '9b0c7a52-5b7d-11ef-9a41-0242ac110003'}}
OTHER_MARIADB = {'engine': 'mariadb', 'identity': {'server_id': '8', 'hostname': 'maria2', 'port': '3306',
                                                    'version': '11.4.13-MariaDB-log'}}


def acknowledged(text):
    """A server error that came after the identity guard passed: the client printed the packet's
    acknowledgement (its marker is private to the script it was given) before the failing KILL."""
    def build(sql):
        error = ConnectorError(text)
        error.guard_markers = dbops.target_script_markers(sql)
        return error
    return build


def unacknowledged(text):
    """A server error with no acknowledgement of the guard (the guard itself failed, or none ran)."""
    return ConnectorError(text)


class _ScriptedKill(object):
    """A LifecycleJob factory whose KILL QUERY connection answers one scripted
    outcome per use: an exception to raise, a function of the SQL sent that
    returns one (acknowledged), or None to succeed. Records every packet."""

    def __init__(self, *answers):
        self.answers, self.sent, self.flags = list(answers), [], []

    def __call__(self, **options):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def run(self, sql, extra_flags=None, timeout=None):
        self.sent.append(sql)
        self.flags.append(list(extra_flags or []))
        answer = self.answers.pop(0)
        if callable(answer):
            answer = answer(sql)
        if answer is not None:
            raise answer
        return ''


class KillQueryAnswerTests(unittest.TestCase):
    """What the job's KILL QUERY sends and what it says when the server answers with an error
    (lifecycle._kill_packet, _kill_query, _session_already_ended). Engine ground truth:
    KILL QUERY <id> on an id no session has is ER_NO_SUCH_THREAD 1094 ("Unknown thread id: %lu",
    mysql-server sql/sql_parse.cc kill_one_thread 6573, mariadb-server sql/sql_parse.cc kill_one_thread
    9131-9136); an account that may not end the session gets ER_KILL_DENIED_ERROR 1095."""

    GONE = 'ERROR 1094 (HY000) at line 2: Unknown thread id: 41'
    MISMATCH = 'ERROR 1242 (21000) at line 2: Subquery returns more than 1 row'

    def kill(self, *answers, **options):
        """KILL QUERY 41 for a job bound to *server*, whose tool printed *session* with its
        marker (default: the same server's identity, as a tool on the reviewed server prints it;
        None: the id only)."""
        server = options.get('server', MYSQL_SERVER)
        session = options.get('session', server)
        factory = _ScriptedKill(*answers)
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, factory)
        if server is not None:
            job.bind_server(server)
        job._tool_shell = options.get('shell', False)
        job.emit(marker_line(job, session if session and lc._session_identity_form(server) else None), 'stdout')
        self.assertEqual(job.connection_id, 41)
        sent = job._kill_query(41)
        return job, sent, factory

    def texts(self, job):
        return [event['text'] for event in job.events]

    # What is sent

    def test_the_kill_goes_in_one_packet_with_the_servers_identity_guard_first(self):
        for server, compared in ((MYSQL_SERVER, ["@@global.server_uuid <> '3e8a1f0c-5b7d-11ef-9a41-0242ac110002'"]),
                                 (MARIADB_SERVER, ['@@global.server_id <> 7', "@@global.hostname <> 'maria1'",
                                                   '@@global.port <> 3306'])):
            with self.subTest(engine=server['engine']):
                job, sent, factory = self.kill(None, server=server)
                self.assertIs(sent, True)
                packet, = factory.sent
                self.assertTrue(packet.startswith('DELIMITER '), packet)
                guard_at, kill_at = packet.index('SET @myflames_target = '), packet.index(lc.TAG + 'KILL QUERY 41')
                self.assertLess(guard_at, packet.index("SELECT 'myflames_guard_ok_"))
                self.assertLess(packet.index("SELECT 'myflames_guard_ok_"), kill_at)
                for text in compared:
                    self.assertIn(text, packet[guard_at:kill_at])
                self.assertEqual(packet.count('KILL QUERY'), 1)
                self.assertEqual(len(dbops.target_script_markers(packet)), 1)
                self.assertEqual(factory.flags, [list(dbops.WRITE_CLIENT_FLAGS)])

    def test_without_a_usable_identity_the_kill_is_sent_bare_and_never_skipped(self):
        unusable = (None,
                    dict(MYSQL_SERVER, identity=dict(MYSQL_SERVER['identity'], server_uuid='')),
                    dict(MYSQL_SERVER, identity=dict(MYSQL_SERVER['identity'], server_uuid='not-a-uuid')),
                    dict(MARIADB_SERVER, identity=dict(MARIADB_SERVER['identity'], hostname='my host!')),
                    dict(MARIADB_SERVER, identity=dict(MARIADB_SERVER['identity'], server_id='')),
                    dict(MYSQL_SERVER, engine='vitess'),
                    {'engine': 'mysql'})
        for server in unusable:
            with self.subTest(server=server):
                job, sent, factory = self.kill(None, server=server)
                self.assertIs(sent, True)
                self.assertEqual(factory.sent, [lc.TAG + 'KILL QUERY 41'])

    def test_any_failure_to_build_the_guard_falls_back_to_the_bare_statement_and_an_unconfirmed_1094(self):
        for target in ('target_session_guard', 'target_guarded_script'):
            with self.subTest(failing=target), \
                    mock.patch.object(lc.dbops, target, side_effect=RuntimeError('unexpected')):
                job, sent, factory = self.kill(ConnectorError('ERROR 1094 (HY000) at line 1: Unknown thread id: 41'))
                self.assertEqual(factory.sent, [lc.TAG + 'KILL QUERY 41'])
                self.assertIs(sent, False)
                self.assertIn('Unknown thread id', job.cancel_error)
                self.assertNotIn(lc.SESSION_ALREADY_ENDED, self.texts(job))

    def test_a_job_never_bound_to_a_server_cancels_with_the_bare_statement(self):
        job, sent, factory = self.kill(None, server=None)
        self.assertIs(sent, True)
        self.assertEqual(factory.sent, [lc.TAG + 'KILL QUERY 41'])
        self.assertIsNone(lc.LifecycleJob('dump', lambda job: None, CONNECTION).target_server)

    # (c) the job's own server says the session is gone

    def test_the_unknown_thread_answer_after_the_guard_passed_means_the_session_is_gone(self):
        for server in (MYSQL_SERVER, MARIADB_SERVER):
            with self.subTest(engine=server['engine']):
                job, sent, factory = self.kill(acknowledged(self.GONE), server=server)
                self.assertIs(sent, True)
                self.assertEqual(len(factory.sent), 1)
                self.assertEqual(job.cancel_error, '')
                self.assertEqual(self.texts(job), ["The job's session on the server had already ended, so its "
                                                   'statement is not running.'])

    def test_the_acknowledged_answer_is_read_the_way_the_query_editor_reads_it(self):
        """The client's own ERROR line, with or without the exited-wrapper, MariaDB's echoed packet
        and a server in another language (the message still carries the id)."""
        for text in (self.GONE,
                     'ERROR 1094 (HY000) at line 2: Onbekend thread id: 41',
                     'mysql client exited 1: ERROR 1094 (HY000) at line 2: Unknown thread id: 41',
                     '--------------\nSET @myflames_target = (...); /*myflames:lifecycle*/ KILL QUERY 41\n'
                     '--------------\n\nERROR 1094 (HY000) at line 2: Unknown thread id: 41'):
            with self.subTest(text=text):
                job, sent, unused = self.kill(acknowledged(text))
                self.assertIs(sent, True)
                self.assertEqual(job.cancel_error, '')

    # (d) anything else

    def test_the_unknown_thread_answer_without_the_guards_acknowledgement_is_not_confirmed(self):
        """No acknowledgement, no proof that the answering server is the job's: a 1094 that the
        packet's guard did not precede (or any 1094 sent bare) is never taken as the session's end."""
        for text in (self.GONE, 'ERROR 1094 (HY000): Unknown thread id: 41'):
            with self.subTest(text=text):
                job, sent, unused = self.kill(unacknowledged(text))
                self.assertIs(sent, False)
                self.assertIn('Unknown thread id', job.cancel_error)
                self.assertIn('Server-side cancellation could not be confirmed: ', self.texts(job)[-1])
        # With only some of the packet's acknowledgements, not all of them, still not confirmed.
        def partial(sql):
            error = ConnectorError(self.GONE)
            error.guard_markers = ('myflames_guard_ok_' + '0' * 32 + '_0',)
            return error
        job, sent, unused = self.kill(partial)
        self.assertIs(sent, False)

    def test_a_bare_kill_that_hears_the_unknown_thread_answer_is_not_confirmed(self):
        for server in (None, dict(MYSQL_SERVER, identity=dict(MYSQL_SERVER['identity'], server_uuid=''))):
            job, sent, factory = self.kill(ConnectorError('ERROR 1094 (HY000) at line 1: Unknown thread id: 41'),
                                           server=server)
            self.assertEqual(factory.sent, [lc.TAG + 'KILL QUERY 41'])
            self.assertIs(sent, False)
            self.assertIn('Unknown thread id', job.cancel_error)

    def test_any_other_acknowledged_answer_is_still_not_confirmed(self):
        for text in ('ERROR 1095 (HY000) at line 2: You are not owner of thread 41',   # denied: it may still run
                     'ERROR 2013 (HY000): Lost connection to MySQL server during query',  # client error
                     'ERROR 2006 (HY000): MySQL server has gone away',
                     'ERROR 1045 (28000): Access denied for user',
                     'Lifecycle control query timed out.',
                     'ERROR 1094 (HY000) at line 2: Unknown thread id: 7',             # another session's id
                     'ERROR 1094 (HY000) at line 2: Unknown thread id: 410',
                     'Unknown thread id: 41'):                                         # no client error line
            with self.subTest(text=text):
                job, sent, unused = self.kill(acknowledged(text))
                self.assertIs(sent, False)
                self.assertIn(text, job.cancel_error)
                self.assertIn('Server-side cancellation could not be confirmed: ', self.texts(job)[-1])

    def test_a_tunnel_failure_that_quotes_the_error_is_not_the_servers_answer(self):
        from myflames.ssh_tunnel import TunnelError
        job, sent, unused = self.kill(TunnelError(self.GONE))
        self.assertIs(sent, False)
        self.assertIn('Unknown thread id', job.cancel_error)

    def test_a_failure_text_never_carries_the_private_acknowledgement_or_the_echoed_packet(self):
        packet_error = acknowledged('--------------\nSET @myflames_target = (SELECT 1 ...) SELECT '
                                    "'myflames_guard_ok_" + 'a' * 32 + "_0'\n--------------\n\n"
                                    'ERROR 2013 (HY000): Lost connection to MySQL server during query')
        job, sent, unused = self.kill(packet_error)
        self.assertIs(sent, False)
        self.assertNotIn('myflames_guard_ok_', job.cancel_error)
        self.assertNotIn('SET @myflames_target', job.cancel_error)
        self.assertIn('Lost connection', job.cancel_error)

    # (b) the new connection reached another server

    def test_a_guard_that_finds_another_server_kills_nothing_and_says_so(self):
        for server in (MYSQL_SERVER, MARIADB_SERVER):
            with self.subTest(engine=server['engine']):
                job, sent, factory = self.kill(unacknowledged(self.MISMATCH), server=server)
                self.assertIs(sent, False)
                self.assertEqual(len(factory.sent), 1)
                self.assertEqual(job.cancel_error, "The new connection reached a different server than the job's, "
                                                   'so no KILL QUERY was sent.')
                self.assertEqual(self.texts(job), [job.cancel_error])
                self.assertNotIn('could not be confirmed', ' '.join(self.texts(job)))

    def test_a_1242_after_the_acknowledgement_belongs_to_the_statement_not_to_the_guard(self):
        job, sent, unused = self.kill(acknowledged('ERROR 1242 (21000) at line 2: Subquery returns more than 1 row'))
        self.assertIs(sent, False)
        self.assertIn('could not be confirmed', self.texts(job)[-1])
        self.assertNotIn('different server', job.cancel_error)

    def test_a_guard_that_could_not_run_is_not_called_another_server(self):
        job, sent, unused = self.kill(unacknowledged("ERROR 1193 (HY000) at line 2: Unknown system variable 'uuid'"))
        self.assertIs(sent, False)
        self.assertIn('could not be confirmed', self.texts(job)[-1])
        self.assertNotIn('different server', job.cancel_error)

    # The retire retry keeps working with the guard

    def test_a_retired_tunnel_is_retried_once_with_the_same_guarded_packet(self):
        from myflames.ssh_tunnel import TunnelError
        def retired():
            error = TunnelError('The SSH tunnel through bastion.example was retired.')
            error.retired = True
            return error
        job, sent, factory = self.kill(retired(), acknowledged(self.GONE))
        self.assertIs(sent, True)
        self.assertEqual(len(factory.sent), 2)
        self.assertEqual(factory.sent[0], factory.sent[1])
        self.assertEqual(job.cancel_error, '')
        job, sent, factory = self.kill(retired(), unacknowledged(self.MISMATCH))
        self.assertIs(sent, False)
        self.assertEqual(job.cancel_error, lc.KILL_OTHER_SERVER)
        job, sent, factory = self.kill(retired(), None)
        self.assertIs(sent, True)
        # The retry stays a single one: a second refusal is the failure.
        job, sent, factory = self.kill(retired(), retired())
        self.assertIs(sent, False)
        self.assertIn('was retired', job.cancel_error)
        self.assertEqual(len(factory.sent), 2)

    def test_a_cancel_by_the_person_gets_the_same_answer(self):
        factory = _ScriptedKill(acknowledged(self.GONE))
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, factory)
        job.bind_server(MYSQL_SERVER)
        job.emit(marker_line(job, MYSQL_SERVER), 'stdout')
        job.cancel()
        self.assertTrue(job.cancelled.is_set())
        self.assertEqual(job.cancel_error, '')
        self.assertEqual([event['text'] for event in job.events], [lc.SESSION_ALREADY_ENDED])
        self.assertIn('@@global.server_uuid', factory.sent[0])

    # Where a job learns its server

    def test_bind_server_keeps_only_the_engine_and_a_copy_of_the_identity(self):
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        server = {'engine': 'mysql', 'flavor': 'oracle', 'variables': {'secret': 'x'},
                  'identity': dict(MYSQL_SERVER['identity'])}
        job.bind_server(server)
        server['identity']['server_uuid'] = 'changed'
        self.assertEqual(job.target_server, MYSQL_SERVER)
        job.bind_server({})  # Nothing usable: keeps what it had.
        self.assertEqual(job.target_server, MYSQL_SERVER)

    def test_the_prepare_and_upgrade_reads_bind_their_job_to_the_server_they_read(self):
        server = {'engine': 'mariadb', 'flavor': 'mariadb', 'version': '11.4.13-MariaDB-log', 'variables': {},
                  'identity': dict(MARIADB_SERVER['identity'])}
        with tempfile.TemporaryDirectory() as occupied:
            Path(occupied, 'keep').write_text('x')
            for name, call, stops in (
                    ('upgrade_check', lambda job: lc.upgrade_check(None, 'bad', CONNECTION, job=job), ValueError),
                    ('prepare_dump', lambda job: lc.prepare_dump(None, CONNECTION, occupied, job=job), lc.Refused),
                    ('prepare_restore', lambda job: lc.prepare_restore(None, CONNECTION, '', job=job), lc.Refused)):
                with self.subTest(read=name), mock.patch.object(lc, 'read_server', return_value=server):
                    runner = lc.LifecycleJob('preflight', lambda job: None, CONNECTION)
                    with self.assertRaises(stops):
                        call(runner)
                    self.assertEqual(runner.target_server, MARIADB_SERVER)


    # The guard is bound to the tool session's own server (the identity it printed)

    def test_the_kill_is_guarded_by_the_identity_the_tools_session_printed(self):
        for bound, other, compared, absent in (
                (MYSQL_SERVER, OTHER_MYSQL, ["@@global.server_uuid <> '9b0c7a52-5b7d-11ef-9a41-0242ac110003'"],
                 '3e8a1f0c-5b7d-11ef-9a41-0242ac110002'),
                (MARIADB_SERVER, OTHER_MARIADB, ['@@global.server_id <> 8', "@@global.hostname <> 'maria2'",
                                                 '@@global.port <> 3306'], "'maria1'")):
            with self.subTest(engine=bound['engine']):
                job, sent, factory = self.kill(None, server=bound, session=other)
                self.assertIs(sent, True)
                packet, = factory.sent
                guard = packet[packet.index('SET @myflames_target = '):packet.index(lc.TAG + 'KILL QUERY 41')]
                for text in compared:
                    self.assertIn(text, guard)
                self.assertNotIn(absent, guard)
                if bound['engine'] == 'mariadb':
                    self.assertIn("BINARY X'%s'" % '11.4.13-MariaDB-log'.encode().hex(), guard)

    def test_a_1094_after_a_guard_on_the_tool_sessions_identity_is_the_sessions_end(self):
        for bound, other in ((MYSQL_SERVER, OTHER_MYSQL), (MARIADB_SERVER, OTHER_MARIADB)):
            with self.subTest(engine=bound['engine']):
                job, sent, factory = self.kill(acknowledged(self.GONE), server=bound, session=other)
                self.assertIs(sent, True)
                self.assertEqual(job.cancel_error, '')
                self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER, lc.SESSION_ALREADY_ENDED])

    def test_a_1094_with_only_the_preflight_identity_stays_unconfirmed(self):
        """The tool printed its id only (old marker form, an identity that did not parse,
        or a job whose server reported no identity form): the KILL keeps the guard of the
        server checked before the job started, and its 1094 never says the session ended."""
        for server in (MYSQL_SERVER, MARIADB_SERVER):
            with self.subTest(engine=server['engine']):
                job, sent, factory = self.kill(acknowledged(self.GONE), server=server, session=None)
                self.assertIs(sent, False)
                packet, = factory.sent
                self.assertTrue(packet.startswith('DELIMITER '), packet)
                self.assertIn('Unknown thread id: 41', job.cancel_error)
                self.assertEqual(self.texts(job), ['Server-side cancellation could not be confirmed: '
                                                   'ERROR 1094 (HY000) at line 2: Unknown thread id: 41'])
                self.assertIsNone(job.session_server)
        # The same when the identity after the id does not parse.
        factory = _ScriptedKill(acknowledged(self.GONE))
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, factory)
        job.bind_server(MYSQL_SERVER)
        job.emit(job.marker + '41:u:NOT-HEX', 'stdout')
        self.assertEqual((job.connection_id, job.session_server), (41, None))
        self.assertIs(job._kill_query(), False)
        self.assertIn('@@global.server_uuid <> \'3e8a1f0c-5b7d-11ef-9a41-0242ac110002\'', factory.sent[0])
        self.assertNotIn(lc.SESSION_ALREADY_ENDED, self.texts(job))

    def test_a_tool_session_on_another_server_is_said_once_and_the_job_goes_on(self):
        for bound, other in ((MYSQL_SERVER, OTHER_MYSQL), (MARIADB_SERVER, OTHER_MARIADB)):
            with self.subTest(engine=bound['engine']):
                job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
                job.bind_server(bound)
                for unused in range(3):
                    job.emit(marker_line(job, other), 'stdout')
                    job._run_marker_seen = False  # Each a new tool run (process_tool resets it).
                self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER])
                self.assertEqual(job.session_server, {'engine': bound['engine'],
                                                      'identity': {k: v for k, v in other['identity'].items()}})
                self.assertFalse(job.cancelled.is_set())
                self.assertEqual(job.state, 'queued')
                # The reviewed server's own identity says nothing.
                same = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
                same.bind_server(bound)
                same.emit(marker_line(same, bound), 'stdout')
                self.assertEqual(self.texts(same), [])
                self.assertIsNotNone(same.session_server)
        # Each MariaDB field the guard compares counts.
        for field, value in (('server_id', '9'), ('hostname', 'maria9'), ('port', '3307'), ('version', '11.4.14-MariaDB')):
            with self.subTest(field=field):
                job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
                job.bind_server(MARIADB_SERVER)
                job.emit(marker_line(job, {'engine': 'mariadb', 'identity': dict(
                    MARIADB_SERVER['identity'], **{field: value})}), 'stdout')
                self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER])

    def test_a_shell_session_that_ended_names_only_its_main_session(self):
        job, sent, factory = self.kill(acknowledged(self.GONE), shell=True)
        self.assertIs(sent, True)
        self.assertEqual(self.texts(job), ["MySQL Shell's main session on the server had already ended; its other "
                                           'sessions may still be finishing their statements.'])
        self.assertTrue(lc.LifecycleJob('dump', lambda job: None)._tool_shell is False)

    def test_the_id_is_read_only_as_the_last_number_of_the_servers_message(self):
        for text, connection_id, ended in (
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 41', 41, True),
                ('ERROR 1094 (HY000) at line 2: Thread id: 41 sconosciuto', 41, True),
                ("ERROR 1094 (HY000) at line 2: 'Id' de 'thread' 41 desconhecido", 41, True),
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 7', 2, False),        # the line number
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 7', 1094, False),     # the code
                ('ERROR 1094 (HY000) at line 41: Unknown thread id: 7', 41, False),
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 41 7', 41, False),
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 41\nERROR 1094 at line 3: 7', 41, True),
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 7\n41', 41, False),
                ('ERROR 1094 (HY000) at line 2: Unknown thread id: 410', 41, False),
                ('ERROR 1094 (HY000): Unknown thread id: 41', 41, False)):              # no client line prefix
            with self.subTest(text=text, connection_id=connection_id):
                script, packet_lines = dbops.target_guarded_script(
                    dbops.target_session_guard('mysql', MYSQL_SERVER['identity']),
                    [lc.TAG + 'KILL QUERY %d' % connection_id], engine='mysql')
                self.assertIs(lc._session_already_ended(acknowledged(text)(script), connection_id, packet_lines),
                              ended)

    def test_cancel_error_is_cleared_when_a_later_kill_succeeds_or_finds_the_session_gone(self):
        for second in (None, acknowledged(self.GONE)):
            with self.subTest(second=second):
                factory = _ScriptedKill(acknowledged('ERROR 2013 (HY000): Lost connection to MySQL server during '
                                                     'query'), second)
                job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, factory)
                job.bind_server(MYSQL_SERVER)
                job.emit(marker_line(job, MYSQL_SERVER), 'stdout')
                self.assertIs(job._kill_query(), False)
                self.assertIn('Lost connection', job.cancel_error)
                self.assertIs(job._kill_query(), True)
                self.assertEqual(job.cancel_error, '')

    def test_a_kill_for_another_id_than_the_marked_session_does_not_use_its_identity(self):
        job, sent, factory = self.kill(None, server=MYSQL_SERVER, session=OTHER_MYSQL)
        factory.answers.append(acknowledged('ERROR 1094 (HY000) at line 2: Unknown thread id: 42'))
        self.assertIs(job._kill_query(42), False)
        self.assertIn("'3e8a1f0c-5b7d-11ef-9a41-0242ac110002'", factory.sent[-1])
        self.assertNotIn('9b0c7a52', factory.sent[-1])


class SessionMarkerTests(unittest.TestCase):
    """The tool's own session prints its id and its server's identity on its marker line
    (lifecycle._session_marker_select); the job reads them strictly (_parse_session_marker)."""

    def job(self, server=MYSQL_SERVER):
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        if server is not None:
            job.bind_server(server)
        return job

    def test_the_marker_asks_for_the_fields_the_identity_guard_compares_on_each_engine(self):
        mysql, maria = self.job(MYSQL_SERVER), self.job(MARIADB_SERVER)
        self.assertEqual(lc._session_marker_statement(mysql),
                         lc.TAG + "SELECT CONCAT('%s',CONNECTION_ID(),':u:',HEX(@@global.server_uuid));\n"
                         % mysql.marker)
        self.assertEqual(lc._session_marker_statement(maria),
                         lc.TAG + "SELECT CONCAT('%s',CONNECTION_ID(),':m:',@@global.server_id,':',"
                         "HEX(@@global.hostname),':',@@global.port,':',HEX(@@global.version));\n" % maria.marker)
        self.assertEqual(lc._session_marker_query(mysql),
                         "SELECT CONCAT(CONNECTION_ID(),':u:',HEX(@@global.server_uuid))")
        # Every compared field is in the guard the same identity builds.
        guard = dbops.target_session_guard('mariadb', OTHER_MARIADB['identity'])[0]
        for field in ('server_id', 'hostname', 'port', 'version'):
            self.assertIn('@@global.' + field, guard)
            self.assertIn('@@global.' + field, lc._session_marker_statement(maria))
        # No bound server, or one that reported no valid UUID (such as Readyset): the id only, so
        # the marker never names a variable that server may lack.
        for server in (None, dict(MYSQL_SERVER, identity=dict(MYSQL_SERVER['identity'], server_uuid='')),
                       dict(MYSQL_SERVER, engine='vitess')):
            with self.subTest(server=server):
                job = self.job(server)
                self.assertEqual(lc._session_marker_statement(job),
                                 lc.TAG + "SELECT CONCAT('%s',CONNECTION_ID());\n" % job.marker)
                # Exactly the text ProxySQL answers itself: the KILL QUERY is then the bare
                # statement, which ProxySQL also handles itself (both name its frontend session).
                self.assertEqual(lc._session_marker_query(job), 'SELECT CONNECTION_ID()')
                self.assertIn('session.run_sql("SELECT CONNECTION_ID()")', lc._shell_script(job, 'pass'))
        # With an identity form, never that text: the id must be the server session's, as the
        # guarded KILL QUERY packet (forwarded to a server) needs.
        for server in (MYSQL_SERVER, MARIADB_SERVER):
            self.assertNotEqual(lc._session_marker_query(self.job(server)).upper(), 'SELECT CONNECTION_ID()')
            self.assertNotIn('SELECT CONNECTION_ID()', lc._shell_script(self.job(server), 'pass').upper())

    def test_a_good_marker_line_gives_the_id_and_the_identity(self):
        for server in (MYSQL_SERVER, MARIADB_SERVER, OTHER_MYSQL, OTHER_MARIADB):
            with self.subTest(server=server):
                job = self.job({'engine': server['engine'], 'identity': dict(server['identity'])})
                job.emit(marker_line(job, server, 9876543210), 'stdout')
                self.assertEqual(job.connection_id, 9876543210)
                fields = ('server_uuid',) if server['engine'] == 'mysql' else ('server_id', 'hostname', 'port',
                                                                                'version')
                self.assertEqual(job.session_server, {'engine': server['engine'],
                                                      'identity': {f: server['identity'][f] for f in fields}})
                self.assertEqual(list(job.events), [])
        # The id only (old form, or a job not bound) still names the session.
        job = self.job(None)
        job.emit(job.marker + '41', 'stdout')
        self.assertEqual((job.connection_id, job.session_server), (41, None))
        job = self.job()
        job.emit(marker_line(job, MARIADB_SERVER), 'stdout')  # Another engine's form.
        self.assertEqual((job.connection_id, job.session_server), (41, None))

    def test_a_malformed_identity_keeps_the_id_and_binds_nothing(self):
        uuid_hex = MYSQL_SERVER['identity']['server_uuid'].encode().hex().upper()
        maria = ':m:7:%s:3306:%s' % ('maria1'.encode().hex().upper(), '11.4.13-MariaDB-log'.encode().hex().upper())
        cases = [(MYSQL_SERVER, tail) for tail in (
            ':u:' + uuid_hex.lower(),                       # lowercase hex is not the exact form
            ':u:' + uuid_hex[:-1],                          # odd length
            ':u:' + 'not-a-uuid'.encode().hex().upper(),   # not a UUID
            ':u:',                                          # nothing after the form
            ':u:' + uuid_hex + ':x',                        # anything after it
            ':x:' + uuid_hex,                               # unknown form
            ':u:' + 'FF' * 36,                              # not UTF-8
            ':' + uuid_hex,
            ':u: ' + uuid_hex)]
        cases += [(MARIADB_SERVER, tail) for tail in (
            maria.replace(':7:', ':-7:'),
            maria.replace(':7:', ':12345678901:'),          # server_id longer than 10 digits
            maria.replace(':3306:', ':123456:'),
            maria.replace(':3306:', ':99999:'),             # a port the guard refuses
            maria + ':x',                                   # anything after a valid identity
            maria + ':',
            ':u:' + uuid_hex,                               # the MySQL form on a MariaDB job
            maria.replace('6D61726961', '6D61722069'),      # host name "mar i1": the guard cannot compare it
            ':m:7:%s:3306' % 'maria1'.encode().hex().upper(),  # version missing
            ':m:7:%s:3306:%s' % ('maria1'.encode().hex().upper(), ('9' * 65).encode().hex().upper()))]
        for server, tail in cases:
            with self.subTest(engine=server['engine'], tail=tail):
                job = self.job(server)
                job.emit(job.marker + '41' + tail, 'stdout')
                self.assertEqual((job.connection_id, job.session_server), (41, None))
                self.assertEqual(list(job.events), [])

    def test_only_the_first_marker_line_of_a_run_counts(self):
        """A second row of the marker query, or a value a server split into lines, is consumed and
        changes nothing: not the id, not the identity, no event. A new tool run reads its own."""
        for second in (lambda job: marker_line(job, OTHER_MYSQL, 99),   # another id and server
                       lambda job: job.marker + '99',                    # an id without identity
                       lambda job: marker_line(job, MYSQL_SERVER, 41)):  # the same line again
            job = self.job()
            job.emit(marker_line(job, MYSQL_SERVER), 'stdout')
            first = job._session()
            with self.subTest(second=second(job)):
                job.emit(second(job), 'stdout')
                self.assertEqual(job._session(), first)
                self.assertEqual(first[0], 41)
                self.assertEqual(first[1][0]['identity']['server_uuid'], MYSQL_SERVER['identity']['server_uuid'])
                self.assertEqual(list(job.events), [])
        job._run_marker_seen = False  # As process_tool does when the next tool starts.
        job.emit(marker_line(job, OTHER_MYSQL, 99), 'stdout')
        self.assertEqual(job._session()[0], 99)
        self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER])

    def test_many_marker_lines_stay_fast_and_bounded(self):
        job = self.job()
        lines = [marker_line(job, {'engine': 'mysql', 'identity': {'server_uuid': str(uuid.UUID(int=n))}}, n + 1)
                 for n in range(20000)]
        started = time.monotonic()
        for line in lines:
            job.emit(line, 'stdout')
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(job.connection_id, 1)
        self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER])
        self.assertEqual(job._noted_server, {'server_uuid': str(uuid.UUID(int=0))})
        self.assertFalse(hasattr(job, '_noted_servers'))

    def test_many_marker_lines_from_a_real_tool_run_keep_the_first(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder, 'many-markers')
            tool.write_text('#!' + sys.executable + '\n'
                            'import sys\nmarker, first, other = sys.argv[1:4]\n'
                            'print(marker + "41" + first)\n'
                            'for n in range(20000):\n    print(marker + str(n + 100) + other)\n', encoding='utf-8')
            tool.chmod(0o700)
            job = self.job()
            started = time.monotonic()
            job.process_tool([str(tool), job.marker, identity_tail(MYSQL_SERVER), identity_tail(OTHER_MYSQL)],
                             dict(os.environ))
            self.assertLess(time.monotonic() - started, 30)
            self.assertEqual(list(job.events), [])
            self.assertTrue(job._run_marker_seen)

    def test_a_marker_line_on_stderr_is_not_the_session_marker(self):
        job = self.job()
        job.emit(marker_line(job, MYSQL_SERVER), 'stderr')
        self.assertEqual(job._session(), (None, (None, False)))
        self.assertFalse(job._run_marker_seen)
        # The stdout line that follows is still the run's first marker line.
        job.emit(marker_line(job, MYSQL_SERVER, 7), 'stdout')
        self.assertEqual(job._session()[0], 7)

    def test_an_identity_is_read_only_in_the_form_the_job_asked_for(self):
        """A job whose server reported no valid UUID asks for no identity: a line carrying one
        is read for its id only, and its KILL QUERY stays bare (a 1094 unconfirmed)."""
        no_uuid = dict(MYSQL_SERVER, identity=dict(MYSQL_SERVER['identity'], server_uuid=''))
        for server, line in ((no_uuid, lambda job: marker_line(job, MYSQL_SERVER)),
                             (MARIADB_SERVER, lambda job: marker_line(job, MYSQL_SERVER)),
                             (MYSQL_SERVER, lambda job: marker_line(job, MARIADB_SERVER))):
            with self.subTest(server=server['engine'], line=line(self.job(None))[-20:]):
                factory = _ScriptedKill(ConnectorError('ERROR 1094 (HY000) at line 1: Unknown thread id: 41'))
                job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, factory)
                job.bind_server(server)
                job.emit(line(job), 'stdout')
                self.assertEqual(job._session(), (41, (None, False)))
                self.assertIs(job._kill_query(), False)
                if server is no_uuid:
                    self.assertEqual(factory.sent, [lc.TAG + 'KILL QUERY 41'])

    def test_an_oversized_identity_is_not_read(self):
        long_host = 'h' * 255
        server = {'engine': 'mariadb', 'identity': dict(MARIADB_SERVER['identity'], hostname=long_host)}
        job = self.job(server)
        job.emit(marker_line(job, server), 'stdout')  # The longest real identity is read...
        self.assertEqual(job.session_server['identity']['hostname'], long_host)
        job = self.job(MARIADB_SERVER)
        job.emit(job.marker + '41:m:7:' + '41' * 400 + ':3306:3131', 'stdout')
        self.assertEqual((job.connection_id, job.session_server), (41, None))
        self.assertEqual(list(job.events), [])

    def test_server_text_can_never_add_a_second_marker_or_an_event(self):
        job = self.job(MARIADB_SERVER)
        # A host name the guard accepts may hold marker-like text: it stays a value, never a line.
        injected = {'engine': 'mariadb', 'identity': dict(MARIADB_SERVER['identity'],
                                                          hostname=job.marker.rstrip(':') + ':99')}
        job.emit(marker_line(job, injected), 'stdout')
        self.assertEqual(job.connection_id, 41)
        self.assertEqual(job.session_server['identity']['hostname'], job.marker + '99')
        self.assertEqual(self.texts(job), [lc.SESSION_OTHER_SERVER])
        # Raw text in place of the hex (a server that ignores HEX) is refused, and the line is
        # never logged.
        for tail in (':u:' + job.marker + '99', ':m:7:' + job.marker + '99:3306:31', ':u:\x1b[31m',
                     '\u2028' + job.marker + '99'):
            with self.subTest(tail=tail):
                job = self.job()
                job.emit(job.marker + '41' + tail, 'stdout')
                self.assertEqual(job.connection_id, 41 if tail.startswith(':') else None)
                self.assertIsNone(job.session_server)
                self.assertEqual(list(job.events), [])
        # A line that starts with the marker but has no id is consumed, not logged.
        job = self.job()
        job.emit(job.marker + 'x41', 'stdout')
        self.assertIsNone(job.connection_id)
        self.assertEqual(list(job.events), [])
        # MySQL Shell prints the value on one line whatever the server sent.
        script = lc._shell_script(job, 'pass')
        output = io.StringIO()
        session = types.SimpleNamespace(run_sql=lambda sql: types.SimpleNamespace(
            fetch_one=lambda: ('41\n' + job.marker + '99\r' + job.marker + '98',)))
        with mock.patch('sys.stdout', output):
            exec(compile(script, '<lifecycle-shell>', 'exec'), {'session': session})
        self.assertEqual(output.getvalue().count('\n'), 1)
        self.assertNotIn('\r', output.getvalue())
        job.emit(output.getvalue().rstrip('\n'), 'stdout')
        self.assertIsNone(job.connection_id)

    def texts(self, job):
        return [event['text'] for event in job.events]

    def test_the_shell_script_prints_the_bound_servers_identity_in_the_exact_form(self):
        for server in (MYSQL_SERVER, OTHER_MYSQL):
            with self.subTest(server=server):
                job = self.job(MYSQL_SERVER)
                script = lc._shell_script(job, 'pass')
                queries, output = [], io.StringIO()
                session = types.SimpleNamespace(run_sql=lambda sql: queries.append(sql) or types.SimpleNamespace(
                    fetch_one=lambda: ('41' + identity_tail(server),)))
                with mock.patch('sys.stdout', output):
                    exec(compile(script, '<lifecycle-shell>', 'exec'), {'session': session})
                self.assertEqual(queries, ["SELECT CONCAT(CONNECTION_ID(),':u:',HEX(@@global.server_uuid))"])
                job.emit(output.getvalue().rstrip('\n'), 'stdout')
                self.assertEqual(job.session_server['identity']['server_uuid'], server['identity']['server_uuid'])


class LifecycleConnectionGuardTests(unittest.TestCase):
    """LifecycleConnection.run keeps the acknowledgements of a guarded packet it was given on a
    failure (what dbops.target_guard_failed and _session_already_ended read), with a fake client."""

    def run_packet(self, stdout, stderr, code):
        script = ('import re, sys\n'
                  'sql = sys.stdin.buffer.read().decode()\n'
                  'marker = re.search(r"SELECT \'(myflames_guard_ok_[0-9a-f]{32}_0)\'", sql).group(1)\n'
                  'sys.stdout.write(%s)\n'
                  'sys.stderr.write(%s)\n'
                  'sys.exit(%d)\n' % (stdout, stderr, code))
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        job.bind_server(MYSQL_SERVER)
        packet, packet_lines, confirms = job._kill_packet(41, MYSQL_SERVER)
        self.assertIs(confirms, True)
        real_popen = lc.subprocess.Popen
        with mock.patch.object(lc.subprocess, 'Popen',
                               side_effect=lambda argv, **kw: real_popen([sys.executable, '-c', script] + argv[1:], **kw)), \
                lc.LifecycleConnection(host='localhost', binary='mysql') as conn:
            try:
                return conn.run(packet, extra_flags=list(dbops.WRITE_CLIENT_FLAGS), timeout=10), None, packet_lines
            except ConnectorError as exc:
                return None, exc, packet_lines

    def test_an_error_after_the_acknowledgement_carries_it(self):
        output, error, packet_lines = self.run_packet(
            'marker + "\\n"', '"ERROR 1094 (HY000) at line 2: Unknown thread id: 41"', 1)
        self.assertEqual(error.guard_markers, packet_lines.markers)
        self.assertEqual(error.server_error_code, 1094)
        self.assertTrue(lc._session_already_ended(error, 41, packet_lines))
        self.assertIsNone(dbops.target_guard_failed(error, packet_lines))

    def test_an_error_before_the_acknowledgement_carries_none_and_is_a_guard_refusal(self):
        output, error, packet_lines = self.run_packet(
            '""', '"ERROR 1242 (21000) at line 2: Subquery returns more than 1 row"', 1)
        self.assertEqual(error.guard_markers, ())
        self.assertFalse(lc._session_already_ended(error, 41, packet_lines))
        self.assertEqual(dbops.target_guard_failed(error, packet_lines)['outcome'], 'identity_mismatch')

    def test_a_marker_the_script_did_not_contain_is_not_an_acknowledgement(self):
        output, error, packet_lines = self.run_packet(
            '"myflames_guard_ok_" + "b" * 32 + "_0\\n"', '"ERROR 1094 (HY000) at line 2: Unknown thread id: 41"', 1)
        self.assertEqual(error.guard_markers, ())
        self.assertFalse(lc._session_already_ended(error, 41, packet_lines))

    def test_a_success_returns_no_acknowledgement_rows(self):
        output, error, packet_lines = self.run_packet('marker + "\\n"', '""', 0)
        self.assertIsNone(error)
        self.assertEqual(output, '')


@unittest.skipIf(os.name == 'nt', 'POSIX executable fixtures; Windows trust tested separately')
class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='lc-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.bin = self.root / 'bin'
        private_client_dir(self.bin)
        self.env = mock.patch.dict(os.environ, {'HOME': str(self.root), 'USERPROFILE': str(self.root),
                         'TMPDIR': str(self.root), 'PATH': str(self.bin), 'MYFLAMES_SECRET_BACKEND': 'vault',
                         'MYSQL_PWD': PASSWORD, 'AWS_SECRET_ACCESS_KEY': 'never-inherit',
                         'MYFLAMES_VAULT_PASSPHRASE': 'never-inherit'})
        self.tempdir = mock.patch.object(tempfile, 'tempdir', str(self.root))
        self.tempdir.start()
        self.addCleanup(self.tempdir.stop)
        self.env.start()
        self.addCleanup(self.env.stop)
        for name in lc.TOOLS:
            tool = self.bin / name
            tool.write_text('#!' + sys.executable + '\n' + FAKE_TOOL)
            tool.chmod(0o700)
        (self.bin / 'upgrade.json').write_text((FIXTURES / 'mysqlsh-upgrade-schema.json').read_text(encoding="utf-8"))
        self.tools = lc.detect_tools(path=str(self.bin), common_dirs=())
        self.detect = mock.patch.object(lc, 'detect_tools', return_value=self.tools)
        self.detect.start()
        self.detecting = True
        self.addCleanup(self.stop_detect)
        self.store = WorkspaceStore(str(self.root / '.myflames' / 'workspace.sqlite3'))
        self.conn = ReplayConnection()
        self.output = str(self.root / 'backup')
        self.jobs = []
        self.addCleanup(self.close_jobs)

    def tool_script(self, source, name='test-tool'):
        # Validate a private fixture, not the CI runner's Python installation:
        # hosted toolcache ancestors may be writable by another group.
        folder = self.bin if name == 'test-tool' else (self.root / 'custom-tools')
        folder.mkdir(mode=0o700, exist_ok=True)
        tool = folder / name
        tool.write_text('#!' + sys.executable + '\n' + source, encoding='utf-8')
        tool.chmod(0o755)
        return str(tool)

    def close_jobs(self):
        for job in self.jobs:
            job.close()

    def audit(self, operation='restore', connection=None):
        c = connection or CONNECTION
        return dbops.AuditTrail(self.store, operation, 'cli', connection=c, password=c.get('password'))

    def native_tools(self, engine='mysql'):
        allowed = ('mariadb-dump', 'mariadb') if engine == 'mariadb' else ('mysqldump', 'mysql')
        return {'tools': {name: value for name, value in self.tools['tools'].items() if name in allowed}}

    def calls(self):
        path = self.bin / 'calls.jsonl'
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def make_dump(self, engine='mysql', shell=False):
        conn = ReplayConnection(server_variables(engine))
        tools = self.tools if shell else self.native_tools(engine)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools)
            job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'],
                              audit=self.audit('dump'), factory=lambda **kw: conn, start=False)
            result = job.run()
        self.assertEqual(result['state'], 'done', result)
        return plan, result

    def target(self):
        return ReplayConnection(server_variables(identity='recipient'), catalog=[], restored_marker=str(self.bin / 'restored'))

    def make_picked_dump(self):
        conn, tools = ReplayConnection(catalog=CATALOG[:1]), self.native_tools()
        plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tables=['t'], tools=tools)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: conn, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        return result['result']['manifest']

    def update_dump(self, sql=None, **fields):
        """Synthetic backup variants, with a manifest matching their bytes."""
        path = Path(self.output, lc.MANIFEST)
        manifest = json.loads(path.read_text(encoding='utf-8'))
        if sql is not None:
            Path(self.output, 'dump.sql').write_text(sql, encoding='utf-8')
            manifest['files'] = lc._file_records(self.output)
        manifest.update(fields)
        path.write_text(json.dumps(manifest), encoding='utf-8')
        return manifest

    def stop_detect(self):
        # patcher.stop() is guarded: a second call raises on older interpreters.
        if self.detecting:
            self.detecting = False
            self.detect.stop()

    def test_tools_used_marks_other_engine_query_client_by_path(self):
        self.stop_detect()
        for name in ('mariadb', 'mariadb-dump', 'mariadb-backup', 'mariadb-upgrade'):
            (self.bin / name).unlink()
        second = self.root / 'second'
        private_client_dir(second)
        (second / 'mysql').write_bytes((self.bin / 'mysql').read_bytes())
        (second / 'mysql').chmod(0o700)
        with mock.patch.object(connector, 'bundled_client_dir', return_value=None), \
                mock.patch.object(connector, 'client_choices', return_value={}):
            report = lc.detect_tools(path=os.pathsep.join((str(self.bin), str(second))), common_dirs=(),
                                     server={'engine': 'mariadb', 'version': '11.4.5-MariaDB'})
        chosen = report['used']['client']
        self.assertEqual(chosen['program'], 'mysql')
        self.assertEqual(chosen['reason'], 'other_engine')
        self.assertIsNone(report['used']['load'])
        clients = [c for c in report['copies'] if c['name'] == 'mysql']
        self.assertEqual(len(clients), 2)
        self.assertEqual([c['path'] for c in clients if c['used']], [chosen['path']])
        selected = next(c for c in clients if c['used'])
        self.assertEqual((selected['reason'], selected['warning']), (chosen['reason'], chosen['warning']))

    def test_tools_used_marks_all_mysql_roles_and_never_mysqlpump(self):
        self.stop_detect()
        report = lc.detect_tools(path=str(self.bin), common_dirs=(), server={'engine': 'mysql', 'version': '8.4.3'})
        for role in ('client', 'dump', 'load', 'shell'):
            selected = report['used'][role]
            matches = [c for c in report['copies'] if c['path'] == selected['path']]
            self.assertEqual(len(matches), 1)
            self.assertTrue(matches[0]['used'], role)
            self.assertEqual((matches[0]['reason'], matches[0]['warning']),
                             (selected['reason'], selected['warning']))
        self.assertFalse(next(c for c in report['copies'] if c['name'] == 'mysqlpump')['used'])

    def test_tool_detection_and_engine_from_banner(self):
        self.assertTrue(all(v['available'] for v in self.tools['tools'].values()))
        self.assertEqual(self.tools['tools']['mariadb-dump']['version_tuple'], [11, 4, 5])
        self.assertTrue(self.tools['tools']['mysqlpump']['deprecated'])
        (self.bin / 'mysqldump').write_text('#!' + sys.executable + '\nprint("mysqldump Ver 10.19 Distrib 11.4.5-MariaDB")\n')
        self.stop_detect()
        tools = lc.detect_tools(path=str(self.bin), common_dirs=())
        self.assertEqual(tools['tools']['mysqldump']['engine'], 'mariadb')
        offers = lc.offered_tools(lc.read_server(self.conn), tools)
        self.assertNotIn('mysqlpump', offers['dump'])
        self.assertNotIn('mysqldump', offers['dump'])

    def test_tool_detection_common_location_failure_and_missing(self):
        self.stop_detect()
        empty = self.root / 'empty'
        empty.mkdir()
        tools = lc.detect_tools(path=str(empty), common_dirs=(str(self.bin),))
        self.assertTrue(tools['tools']['mysqlsh']['available'])
        (self.bin / 'mysqlsh').write_text('#!' + sys.executable + '\nprint("garbage")\n')
        (self.bin / 'mysql').write_text('#!' + sys.executable + '\nraise SystemExit(2)\n')
        tools = lc.detect_tools(path=str(empty), common_dirs=(str(self.bin),))
        self.assertFalse(tools['tools']['mysqlsh']['available'])
        self.assertFalse(tools['tools']['mysql']['available'])
        self.assertFalse(lc.detect_tools(path=str(empty), common_dirs=())['tools']['mysqldump']['available'])

    def test_probe_cache_reuses_completed_probes_and_returns_independent_reports(self):
        self.stop_detect()
        with mock.patch.object(lc.subprocess, 'run', wraps=lc.subprocess.run) as run:
            first = lc.detect_tools(path=str(self.bin), common_dirs=())
            first['tools']['mysqlsh']['version_tuple'][0] = 999
            second = lc.detect_tools(path=str(self.bin), common_dirs=())
        self.assertEqual(run.call_count, 0, 'setUp already probed these unchanged binaries')
        self.assertNotEqual(second['tools']['mysqlsh']['version_tuple'][0], 999)

    def test_probe_cache_identity_and_explicit_refresh_reprobe(self):
        self.stop_detect()
        with mock.patch.object(lc.subprocess, 'run', wraps=lc.subprocess.run) as run:
            lc.detect_tools(path=str(self.bin), common_dirs=())
            self.assertEqual(run.call_count, 0)
            lc.detect_tools(path=str(self.bin), common_dirs=(), refresh=True)
            self.assertEqual(run.call_count, len(lc.TOOLS) - 1, 'mysqlpump is presence-only')
            binary = self.bin / 'mysqlsh'
            info = binary.stat()
            os.utime(str(binary), ns=(info.st_atime_ns, info.st_mtime_ns + 1000000))
            lc.detect_tools(path=str(self.bin), common_dirs=())
            self.assertEqual(run.call_count, len(lc.TOOLS))

    def test_probe_cache_never_remembers_timeouts_or_missing_tools(self):
        self.stop_detect()
        (self.bin / 'mysqlsh').write_text('#!' + sys.executable + '\nprint("mysqlsh 9.6.1")\n')
        with mock.patch('myflames.client_tools.PROGRAMS', ('mysqlsh',)), \
                mock.patch.object(lc, 'TOOLS', ('mysqlsh',)), \
                mock.patch.object(lc.subprocess, 'run', side_effect=subprocess.TimeoutExpired('mysqlsh', 8)) as run:
            for _ in range(2):
                report = lc.detect_tools(path=str(self.bin), common_dirs=())
                self.assertIn('did not answer --version', report['tools']['mysqlsh']['error'])
            # Never cached; each probe tries the longer limit once more (B30).
            from myflames import client_tools
            self.assertEqual(run.call_count, 2 * len(client_tools._PROBE_TIMEOUTS))
        (self.bin / 'mysqlsh').unlink()
        self.assertFalse(lc.detect_tools(path=str(self.bin), common_dirs=())['tools']['mysqlsh']['available'])

    def test_probe_cache_tracks_ctime_when_size_and_mtime_are_preserved(self):
        self.stop_detect()
        binary = self.bin / 'mysqlsh'
        original = binary.stat()
        source = '#!' + sys.executable + '\nprint("mysqlsh 9.6.1")\n'
        binary.write_text(source)
        lc.detect_tools(path=str(self.bin), common_dirs=())
        original = binary.stat()
        binary.write_text(source.replace('9.6.1', '9.6.2'))
        os.utime(str(binary), ns=(original.st_atime_ns, original.st_mtime_ns))
        report = lc.detect_tools(path=str(self.bin), common_dirs=())
        self.assertEqual(report['tools']['mysqlsh']['version_tuple'], [9, 6, 2])

    def test_probe_cache_shares_simultaneous_reads_and_bounds_entries(self):
        from concurrent.futures import ThreadPoolExecutor
        self.stop_detect()
        binary = self.bin / 'mysqlsh'
        binary.write_text('#!' + sys.executable + '\nprint("mysqlsh 9.6.1")\n')
        with mock.patch.object(lc, 'TOOLS', ('mysqlsh',)), \
                mock.patch.object(lc.subprocess, 'run', wraps=lc.subprocess.run) as run:
            with ThreadPoolExecutor(max_workers=4) as pool:
                reports = list(pool.map(lambda _: lc.detect_tools(path=str(self.bin), common_dirs=()), range(4)))
            self.assertEqual(run.call_count, 1, 'concurrent detection must share a cache miss')
            self.assertTrue(all(r['tools']['mysqlsh']['available'] for r in reports))
        from myflames import client_tools
        self.assertLessEqual(len(client_tools._PROBE_CACHE), client_tools._PROBE_LIMIT)

    def version_layout(self):
        """Owner's symlinked Homebrew, keg-only and packaged client layout."""
        self.stop_detect()
        previous = connector.client_choices()
        connector.set_client_choices({})
        self.addCleanup(connector.set_client_choices, previous)
        links = self.root / 'prefix/bin'
        private_client_dir(links)
        folders = [self.root / 'prefix/Cellar/mysql/8.4.8/bin',
                   self.root / 'prefix/Cellar/mysql@8.0/8.0.45/bin', self.root / 'app/bin']
        for folder, version in zip(folders, ('8.4.8', '8.0.45', '8.4.13')):
            private_client_dir(folder)
            for name in ('mysql', 'mysqldump'):
                binary = folder / name
                source = FAKE_TOOL.replace("'mysql':'mysql Ver 8.4.3'", "'mysql':'mysql Ver " + version + "'")
                source = source.replace("'mysqldump':'mysqldump Ver 8.4.3'", "'mysqldump':'mysqldump Ver " + version + "'")
                binary.write_text('#!' + sys.executable + '\n' + source)
                binary.chmod(0o700)
        for name in ('mysql', 'mysqldump'):
            (links / name).symlink_to(folders[0] / name)
        shell = links / 'mysqlsh'
        shell.write_text('#!' + sys.executable + '\nprint("mysqlsh Ver 9.6.0")\n')
        shell.chmod(0o700)
        from myflames import client_tools
        patches = [mock.patch.dict(os.environ, {'PATH': str(links), 'MYFLAMES_BUNDLED_CLIENT_DIR': str(folders[2])}),
                   mock.patch.object(client_tools, 'COMMON_BIN_DIRS', (str(folders[1]),))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return folders

    def test_per_server_tools_rank_versions_and_list_all_copies(self):
        brew, old, bundle = self.version_layout()
        first = lc.detect_tools()
        self.assertEqual(first['schema_version'], 'lifecycle-tools-2.0')
        self.assertNotIn('used', first)
        self.assertEqual(first['tools']['mysqldump']['realpath'], str(brew / 'mysqldump'))
        for version, folder, reason in (('8.4.3', bundle, 'series'), ('8.0.36', old, 'series'),
                                        ('9.7.2', bundle, 'older')):
            with self.subTest(server=version):
                server = lc.read_server(ReplayConnection(server_variables(version=version)))
                report = lc.detect_tools(server=server)
                for name in ('mysqldump', 'mysql'):
                    tool = report['tools'][name]
                    self.assertEqual(tool['path'], str(folder / name))
                    self.assertEqual(tool['reason'], reason)
                    self.assertEqual(tool['origin'], 'bundled' if folder == bundle else 'homebrew')
                self.assertEqual(len(report['copies']), 7)
                self.assertEqual({c['path'] for c in report['copies'] if c['used']},
                                 {str(folder / 'mysql'), str(folder / 'mysqldump'), str(self.root / 'prefix/bin/mysqlsh')})
                self.assertEqual(report['used']['load']['installation'], report['used']['dump']['installation'])
                self.assertIsNone(report['used']['shell']['installation'])
                self.assertNotIn('server', report['used'])
                self.assertNotIn('realpath', report['used']['dump'])
        plan = lc.prepare_dump(ReplayConnection(server_variables(version='9.7.2')), CONNECTION,
                               self.output, schemas=['app'], prefer_shell=False)
        self.assertIn(plan['tool']['warning'], plan['warnings'])
        self.assertEqual(plan['tool']['reason'], 'older')

    def test_explicit_choice_missing_dump_and_stale_choice_never_fall_back(self):
        brew, old, bundle = self.version_layout()
        connector.set_client_choices({'mysql': str(old)})
        (old / 'mysqldump').unlink()
        report = lc.detect_tools(server=lc.read_server(self.conn))
        self.assertFalse(report['tools']['mysqldump']['available'])
        text = 'The installation chosen in Settings > Client tools has no mysqldump.'
        self.assertEqual(report['tools']['mysqldump']['error'], text)
        with self.assertRaisesRegex(lc.Refused, 'chosen in Settings > Client tools has no mysqldump'):
            lc.prepare_dump(self.conn, CONNECTION, self.output, prefer_shell=False)
        connector.set_client_choices({'mysql': str(old / 'gone/mysql')})
        report = lc.detect_tools(server=lc.read_server(self.conn))
        self.assertFalse(report['tools']['mysql']['available'])
        self.assertFalse(report['tools']['mysqldump']['available'])
        self.assertIn('no longer at', report['tools']['mysqldump']['error'])

    def test_per_server_mariadb_refuses_mysql_only_dump(self):
        self.version_layout()
        maria = ReplayConnection(server_variables('mariadb'))
        with self.assertRaisesRegex(lc.Refused, 'Install MariaDB client tools'):
            lc.prepare_dump(maria, CONNECTION, self.output, prefer_shell=False)

    def test_review_binding_stable_despite_update_metadata_and_settings_change_refused(self):
        brew, old, bundle = self.version_layout()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], prefer_shell=False)
        allowed = {'name', 'path', 'realpath', 'version', 'version_tuple', 'engine', 'installation',
                   'origin', 'origin_label', 'reason', 'warning', 'available', 'deprecated'}
        self.assertEqual(set(plan['tool']), allowed)
        # JSON round trips and online metadata never change what the user reviews.
        report = lc.detect_tools(server=lc.read_server(self.conn))
        report['tools']['mysqldump'].update(update={'checked_at': 'different'}, copies=[{}], anything='ignored')
        again = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], prefer_shell=False, tools=report)
        self.assertEqual(plan['binding'], again['binding'])
        self.assertEqual(plan['tool'], json.loads(json.dumps(plan['tool'])))
        connector.set_client_choices({'mysql': str(old)})
        job = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                          factory=lambda **kw: self.conn, start=False)
        result = job.run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertIn('The tool for this server changed since the review', result['error'])
        self.assertIn('Review it again; nothing was run.', result['error'])
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse((old / 'calls.jsonl').exists())
        self.assertFalse((bundle / 'calls.jsonl').exists())

    def test_per_server_dump_rebuild_keeps_binding_and_executes_selected_program(self):
        brew, old, bundle = self.version_layout()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], prefer_shell=False)
        original = lc.prepare_dump
        rebuilt = []
        def prepare(*args, **kwargs):
            value = original(*args, **kwargs)
            rebuilt.append(value)
            return value
        with mock.patch.object(lc, 'prepare_dump', side_effect=prepare):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: self.conn, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(plan['binding'], rebuilt[0]['binding'])
        calls = [json.loads(line) for line in (bundle / 'calls.jsonl').read_text().splitlines()]
        self.assertEqual(calls[-1]['argv'][0], str(bundle / 'mysqldump'))
        self.assertFalse((brew / 'calls.jsonl').exists())

    def test_sql_restore_and_clone_use_load_from_dump_installation(self):
        # Client ranks Homebrew first, while its missing dump forces the bundled
        # dump. The SQL loader and CLONE must follow the latter installation.
        self.make_dump()
        brew, old, bundle = self.version_layout()
        (brew / 'mysqldump').unlink()
        for name in ('mysql', 'mysqldump'):
            binary = brew / name
            if binary.exists():
                binary.write_text(binary.read_text().replace('8.4.8', '8.4.13'))
        target = self.target()
        target.restored_marker = str(bundle / 'restored')
        tools = lc.detect_tools(server=lc.read_server(target))
        self.assertEqual(tools['used']['client']['installation'], 'mysql:' + str(brew))
        self.assertEqual(tools['used']['load']['installation'], 'mysql:' + str(bundle))
        plan = lc.prepare_restore(target, CONNECTION, self.output)
        self.assertEqual(plan['tool']['path'], str(bundle / 'mysql'))
        result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        calls = [json.loads(line) for line in (bundle / 'calls.jsonl').read_text().splitlines()]
        self.assertEqual(calls[-1]['argv'][0], str(bundle / 'mysql'))
        clone = lc.prepare_clone(ReplayConnection(), self.target(), CONNECTION, CONNECTION, tools=tools)
        self.assertEqual(clone['tool']['path'], str(bundle / 'mysql'))
        donor, recipient = ReplayConnection(), self.target()
        clone = lc.prepare_clone(donor, recipient, CONNECTION, CONNECTION)
        connections = iter([recipient, donor])
        result = lc.clone_job(CONNECTION, CONNECTION, clone, True, clone['target'], self.audit('clone'),
                              factory=lambda **kw: next(connections), start=False).run()
        self.assertEqual(result['state'], 'done', result)
        calls = [json.loads(line) for line in (bundle / 'calls.jsonl').read_text().splitlines()]
        self.assertEqual(calls[-1]['argv'][0], str(bundle / 'mysql'))
        older_target = ReplayConnection(server_variables(identity='new', version='9.7.2'), catalog=[])
        older = lc.prepare_restore(older_target, CONNECTION, self.output)
        self.assertEqual(older['tool']['reason'], 'older')
        self.assertIn(older['tool']['warning'], older['warnings'])

    def test_maintenance_preparations_pass_server_facts_and_job_to_detection(self):
        runner = lc.LifecycleJob('preflight', lambda job: None, CONNECTION)
        with mock.patch.object(lc, 'detect_tools', return_value=self.tools) as detect:
            source = ReplayConnection(server_variables(version='8.0.36'))
            lc.upgrade_check(source, '8.4.0', CONNECTION, job=runner)
            self.assertEqual(detect.call_args[1]['server']['version'], '8.0.36')
            self.assertIs(detect.call_args[1]['job'], runner)
            lc.prepare_clone(ReplayConnection(), self.target(), CONNECTION, CONNECTION, job=runner)
            self.assertEqual(detect.call_args[1]['server']['identity']['server_uuid'],
                             str(uuid.uuid5(uuid.NAMESPACE_DNS, 'recipient')))
            self.assertIs(detect.call_args[1]['job'], runner)

    def test_option_file_escaping_and_permissions(self):
        password = 'a"b\\c\nd\r\t#;='
        connection = dict(CONNECTION, password=password)
        path = None
        with lc._credentials(connection, dict(self.tools['tools']['mysql'], name='mysql')) as (argv, env):
            path = argv[1].split('=', 1)[1]
            content = Path(path).read_text(encoding="utf-8")
            self.assertIn('password="a\\"b\\\\c\\nd\\r\\t#;="', content)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertNotIn('MYSQL_PWD', env)
            self.assertNotIn('AWS_SECRET_ACCESS_KEY', env)
            self.assertNotIn(password, repr(argv) + repr(env))
        self.assertFalse(os.path.exists(path))
        for key in ('host', 'user', 'ssl_ca', 'socket'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                lc._options(dict(CONNECTION, **{key: 'a\npassword=evil'}))
        # Pasted spaces: trimmed around the host and paths (and after the
        # database), never in the user name or password.
        options = lc._options(dict(CONNECTION, host=' db.internal ', ssl_ca='/ca.pem ', socket=' /tmp/mysql.sock',
                                   database='shop ', user=' app ', password=' pw '))
        self.assertEqual((options['host'], options['ssl_ca'], options['socket'], options['database']),
                         ('db.internal', '/ca.pem', '/tmp/mysql.sock', 'shop'))
        self.assertEqual((options['user'], options['password']), (' app ', ' pw '))
        with self.assertRaisesRegex(ValueError, 'space'):
            lc._options(dict(CONNECTION, host='db internal'))

    def test_shell_json_exit_zero_with_errors_and_configuration_failure(self):
        conn = ReplayConnection(server_variables(version='8.0.36'))
        report = lc.upgrade_check(conn, '8.4.0', CONNECTION, self.tools)
        self.assertEqual(report['schema_version'], 'upgrade-check-1.0')
        self.assertEqual(report['method'], 'mysqlsh')
        self.assertEqual(report['status'], 'issues_found')
        self.assertEqual(report['counts']['error'], 1)
        self.assertEqual(len(report['checks']), 3)
        self.assertEqual(report['checks'][2]['status'], 'CONFIGURATION_ERROR')
        self.assertEqual(report['checks'][0]['details']['solutions'], ['Review account authentication before upgrading.'])
        self.assertTrue(report['manual_checks'])
        call = self.calls()[0]
        self.assertIn('--output-format=JSON', call['argv'])
        self.assertNotIn('--result-format=json', call['argv'])
        self.assert_secret_transport(call)
        self.assertEqual(report, json.loads(json.dumps(report, allow_nan=False)))

    def test_shell_nonzero_and_malformed_json(self):
        conn = ReplayConnection(server_variables(version='8.0.36'))
        (self.bin / 'mode').write_text('fail')
        with self.assertRaises(lc.LifecycleError):
            lc.upgrade_check(conn, '8.4.0', CONNECTION, self.tools)
        for text in ('bad', '{}', '{"checksPerformed": [], "errorCount": false}', '[]'):
            with self.subTest(text=text), self.assertRaises(lc.LifecycleError):
                lc.parse_upgrade_json(text)

    def test_shell_version_rules(self):
        for source, target in (('9.6.0', '9.7.0'), ('8.0.36', '9.7.0'),
                               ('8.4.0', '8.0.40'), ('5.6.51', '8.0.36')):
            with self.subTest(source=source, target=target), self.assertRaises(lc.Refused):
                lc.upgrade_check(ReplayConnection(server_variables(version=source)), target, CONNECTION, self.tools)
        self.assertFalse(self.calls())

    def native_live(self, name, deny=None):
        data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        conn = StrictReplay(data['calls'] + data.get('synthetic_calls', []), deny)
        return lc.upgrade_check(conn, data['target'], CONNECTION, {'tools': {}}), conn

    def test_native_subset_live_replay_mysql_80_to_84(self):
        """Recorded live on MySQL 8.0.46 seeded with a utf8mb3 table, a column named qualify, a table named
        parallel (not reserved in 8.4), a column named rank (already reserved in 8.0), a zero date default,
        a mysql_native_password account, and --default-authentication-plugin on the command line."""
        report, conn = self.native_live('native-8.0.46-to-8.4.0.json')
        checks = {c['id']: c for c in report['checks']}
        self.assertEqual(checks['removed_variables']['severity'], 'error')
        self.assertEqual(checks['removed_variables']['affected_objects'], ['default_authentication_plugin (COMMAND_LINE)'])
        self.assertEqual(checks['removed_persisted_variables']['status'], 'passed')
        self.assertEqual(checks['reserved_identifiers']['affected_objects'], ['app.parallel.qualify (column)'])
        self.assertIn('QUALIFY, TABLESAMPLE', checks['reserved_identifiers']['description'])
        self.assertNotIn('rank', json.dumps(checks['reserved_identifiers']))
        self.assertEqual(checks['utf8mb3']['affected_objects'], ['app.t3.c'])
        self.assertEqual(checks['utf8mb3']['severity'], 'notice')
        self.assertEqual(checks['zero_date_defaults']['affected_objects'], ['app.z.d'])
        self.assertEqual(checks['native_password_users']['severity'], 'warning')
        self.assertEqual(checks['native_password_users']['affected_objects'],
                         ["'legacy'@'%'", "'root'@'%'", "'root'@'localhost'"])
        self.assertNotIn('partition_engines', checks)  # 8.0 already partitions natively only
        self.assertEqual(checks['old_temporal']['status'], 'not_checked')
        self.assertEqual(report['counts'], {'error': 1, 'warning': 4, 'notice': 2})
        self.assertEqual(report['status'], 'issues_found')
        self.assertTrue(report['partial'])
        self.assertIn('Subset', report['limitations'][0])
        for sql, flags in conn.calls:
            self.assertTrue(sql.startswith(lc.TAG + 'SELECT') or sql.startswith(lc.TAG + 'SHOW'), sql)
            self.assertNotIn('CHECK TABLE', sql)

    def test_native_subset_live_replay_9x_target_and_permission_failure(self):
        report, unused = self.native_live('native-8.0.46-to-9.7.0.json')
        checks = {c['id']: c for c in report['checks']}
        self.assertEqual(checks['native_password_users']['severity'], 'error')
        self.assertIn('LIBRARY', checks['reserved_identifiers']['description'])
        report, unused = self.native_live('native-8.0.46-to-8.4.0.json', deny='FROM mysql.user')
        checks = {c['id']: c for c in report['checks']}
        self.assertEqual(checks['native_password_users']['status'], 'not_checked')

    def test_native_subset_57_source_gates(self):
        """Hand-authored 5.7 replay (no 5.7 server was run): the 5.7-only checks run and 8.0 words count."""
        replay = json.loads((FIXTURES / 'native-replay.json').read_text(encoding="utf-8"))['responses']
        conn = ReplayConnection(server_variables(version='5.7.44'), replay=replay)
        report = lc.upgrade_check(conn, '8.0.40', CONNECTION, {'tools': {}})
        checks = {c['id']: c for c in report['checks']}
        self.assertEqual(checks['partition_engines']['affected_objects'], ['app.partitioned.MyISAM'])
        self.assertEqual(checks['removed_variables']['severity'], 'warning')
        self.assertIn('RANK', checks['reserved_identifiers']['description'])
        self.assertIn('INTERSECT', checks['reserved_identifiers']['description'])
        self.assertEqual(checks['reserved_identifiers']['affected_objects'],
                         ['app.t.rank (column)', 'app.window (base table)'])
        self.assertEqual(checks['utf8mb3']['severity'], 'warning')
        self.assertNotIn('native_password_users', checks)
        self.assertFalse(any('KEYWORDS' in sql for sql, unused in conn.calls))
        self.assertFalse(any('variables_info' in sql for sql, unused in conn.calls))

    def test_reserved_words_match_live_keyword_lists(self):
        """RESERVED_SINCE reproduces the differences between information_schema.KEYWORDS read live."""
        servers = json.loads((FIXTURES / 'keywords-reserved.json').read_text(encoding="utf-8"))['servers']
        versions = sorted(servers, key=lc.version_tuple)
        for i, old in enumerate(versions):
            for new in versions[i + 1:]:
                with self.subTest(source=old, target=new):
                    added = set(servers[new]) - set(servers[old])
                    self.assertEqual(set(lc.reserved_words(lc.version_tuple(old), lc.version_tuple(new),
                                                           set(servers[old]))), added)
        for version, words in lc.RESERVED_SINCE:
            for server in versions:
                if lc.version_tuple(server) >= version:
                    self.assertTrue(set(words) <= set(servers[server]), (version, server))
        self.assertEqual(lc.reserved_words((8, 0, 46), (8, 0, 46)), [])

    def test_shell_json_recorded_live(self):
        """Raw mysqlsh 9.6.0 output for MySQL 8.0.46 -> 8.4.0 (the same seeded server)."""
        report = lc.parse_upgrade_json((FIXTURES / 'shell-upgrade-8.0.46-to-8.4.0.json').read_text(encoding="utf-8"))
        self.assertEqual(report['counts'], {'error': 2, 'warning': 27, 'notice': 2})
        self.assertEqual(report['status'], 'issues_found')
        checks = {c['id']: c for c in report['checks']}
        self.assertEqual(checks['authMethodUsage']['affected_objects'], ['legacy@%', 'root@%', 'root@localhost'])
        self.assertEqual(checks['deprecatedDefaultAuth']['severity'], 'error')
        self.assertIn('default_authentication_plugin', checks['sysVars']['affected_objects'])

    def test_shell_upgrade_check_keeps_variable_names_while_redacting_secrets(self):
        """upgrade_check() runs _report_safe() on descriptions: prose variable names stay intact, secrets do not."""
        raw = json.loads((FIXTURES / 'shell-upgrade-8.0.46-to-8.4.0.json').read_text(encoding='utf-8'))
        (self.bin / 'upgrade.json').write_text(json.dumps(raw), encoding='utf-8')
        report = lc.upgrade_check(ReplayConnection(server_variables(version='8.0.46')), '8.4.0', CONNECTION, self.tools)
        sys_vars = next(c for c in report['checks'] if c['id'] == 'sysVars')
        desc = next(item['description'] for item in sys_vars['problems']
                    if item.get('dbObject') == 'default_authentication_plugin')
        self.assertIn("consider using 'authentication_policy' instead.", desc)
        self.assertNotIn(dbops.REDACTED, desc)
        raw_problem = next(item['description'] for item in sys_vars['details']['detectedProblems']
                           if item.get('dbObject') == 'default_authentication_plugin')
        self.assertIn("consider using 'authentication_policy' instead.", raw_problem)
        self.assertNotIn(dbops.REDACTED, raw_problem)
        # Real secrets (connection password or SQL credentials) in descriptions are still redacted.
        injected = copy.deepcopy(raw)
        injected['checksPerformed'][0]['detectedProblems'].append({
            'level': 'Warning', 'dbObject': 'leak_test', 'dbObjectType': 'SystemVariable',
            'description': ("Echo: " + PASSWORD + " ALTER USER u IDENTIFIED VIA ed25519 USING 'S3cr3t' "
                            "EXECUTE stmt USING 'ExecSec' OPEN c USING 'OpenSec' "
                            "near 'USING 'EchoSec''"),
        })
        (self.bin / 'upgrade.json').write_text(json.dumps(injected), encoding='utf-8')
        redacted_report = lc.upgrade_check(ReplayConnection(server_variables(version='8.0.46')), '8.4.0',
                                           CONNECTION, self.tools)
        dumped = json.dumps(redacted_report)
        self.assertNotIn(PASSWORD, dumped)
        for secret in ('S3cr3t', 'ExecSec', 'OpenSec', 'EchoSec'):
            self.assertNotIn(secret, dumped)
        self.assertIn("consider using 'authentication_policy' instead.", dumped)
        # Outside upgrade_check, default _report_safe and dbops.redact() keep the strict bare-USING rule.
        sentence = "consider using 'authentication_policy' instead."
        self.assertNotIn('authentication_policy', dbops.redact(sentence))
        non_upgrade = lc._report_safe({'description': sentence, 'statement': sentence})
        self.assertNotIn('authentication_policy', non_upgrade['description'])
        self.assertNotIn('authentication_policy', non_upgrade['statement'])
        # Even with prose=True, SQL statement fields never receive the prose exemption.
        scoped = lc._report_safe({'description': sentence, 'statement': sentence}, prose=True)
        self.assertEqual(scoped['description'], sentence)
        self.assertNotIn('authentication_policy', scoped['statement'])

    def test_mariadb_upgrade_guidance_never_invokes_shell(self):
        report = lc.upgrade_check(ReplayConnection(server_variables('mariadb')), '11.8.0', CONNECTION, self.tools)
        self.assertEqual(report['method'], 'mariadb_upgrade_guidance')
        self.assertIn('0 when upgrade IS needed', report['limitations'][-1])
        self.assertFalse(self.calls())

    def test_shell_older_than_server_is_named_and_points_to_no_shell(self):
        # MySQL Shell dumper.cc:5311-5317 refuses a higher server major.
        conn = ReplayConnection(server_variables(version='26.7.0'))
        with self.assertRaises(lc.Refused) as caught:
            lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
        self.assertIn('MySQL Shell 9.6 is older than the server (26.7.0)', str(caught.exception))
        self.assertIn('--no-shell', str(caught.exception))
        self.assertFalse(self.calls())
        # A higher minor only warns (dumper.cc:5319-5334).
        conn = ReplayConnection(server_variables(version='9.7.2'))
        plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
        self.assertTrue(any('may fail on it' in w and '--no-shell' in w for w in plan['warnings']))

    def test_tool_error_text_drops_colour_codes_notes_and_position(self):
        shell = ('\x1b[36mNOTE: \x1b[0mdryRun enabled, no locks will be acquired.\n'
                 'Unsupported MySQL Server 26.7.0 detected, please upgrade the MySQL Shell first '
                 '(RuntimeError)  at STDIN:2\n')
        self.assertEqual(lc.tool_error_line(shell),
                         'Unsupported MySQL Server 26.7.0 detected, please upgrade the MySQL Shell first (RuntimeError)')
        escaped = '\\u001b[36mNOTE: \\u001b[0mdry run\nmysqldump: Got error: 1049: Unknown database'
        self.assertEqual(lc.tool_error_line(escaped), 'mysqldump: Got error: 1049: Unknown database')
        self.assertEqual(lc.strip_ansi('\x1b[1;31mred\x1b[0m'), 'red')
        self.assertEqual(lc.tool_error_line(''), '')

    def test_failed_tool_reports_one_clean_error_line(self):
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        code = ("import sys\nsys.stderr.write('\\x1b[36mNOTE: \\x1b[0mdryRun enabled\\n"
                "Following schemas were not found: nosuch (ArgumentError)  at STDIN:2\\n')\nsys.exit(1)")
        with self.assertRaises(lc.LifecycleError) as caught:
            job.process_tool([self.tool_script(code)], dict(os.environ))
        self.assertEqual(str(caught.exception),
                         'Tool exited 1: Following schemas were not found: nosuch (ArgumentError)')

    def test_python_shell_errors_keep_codes_categories_and_redaction(self):
        # The formats are from an offline MySQL Shell 9.6.0 run. The private
        # executable emits those bytes without importing or connecting a Shell.
        cases = (
            ('mysqlsh.DBError: MySQL Error (1045): Access denied', 1045, 'connection', None),
            ('mysqlsh.DBError: MySQL Error (2003): Cannot connect', 2003, 'connection', None),
            ('mysqlsh.DBError: MySQL Error (1227): Access denied', 1227, 'operation', 'denied'),
            ('mysqlsh.DBError: MySQL Error (1317): Query was interrupted', 1317, 'operation', 'interrupted'),
            ('mysqlsh.Error: Shell Error (53000): Could not dump table', 53000, 'operation', None),
            ('mysqlsh.Error: Shell Error: Could not dump table', None, 'operation', None),
            ('RuntimeError: An open session is required to perform this operation.', None, 'operation', None),
            ('ValueError: Argument #3: Invalid options: unexpectedOption', None, 'operation', None),
        )
        for summary, error_code, category, status in cases:
            with self.subTest(summary=summary):
                stderr = ('Traceback (most recent call last):\n'
                          '  File "<string>", line 2, in <module>\n' + summary + '\n')
                program = self.tool_script('import sys\nsys.stderr.write(%r)\nsys.exit(1)\n' % stderr)
                codes = []
                def work(job):
                    try:
                        return job.process_tool([program], dict(os.environ))
                    except lc.LifecycleError as exc:
                        codes.append(exc.server_error_code)
                        raise
                password = str(error_code) if error_code is not None else PASSWORD
                job = lc.LifecycleJob('dump', work, dict(CONNECTION, password=password))
                result = job.run()
                self.assertEqual(codes, [error_code])
                self.assertEqual(result['state'], 'failed', result)
                self.assertEqual(result['result']['failure_category'], category)
                if status is not None:
                    self.assertEqual(result['result']['status'], status)
                self.assertNotIn('Traceback', result['error'])
                self.assertNotIn('File "<string>"', result['error'])
                if error_code is not None:
                    self.assertNotIn(password, result['error'])
                    self.assertIn('[redacted]', result['error'])
                else:
                    self.assertEqual(result['error'], 'Tool exited 1: ' + summary)

    def test_python_shell_error_redacts_before_normalizing_whitespace(self):
        for password in ('two  spaces', 'two\tspaces', 'Error', 'E', 'Traceback'):
            with self.subTest(password=password):
                summary = 'mysqlsh.DBError: MySQL Error (2003): Connection failed for value ' + password + '.'
                stderr = ('Traceback (most recent call last):\n'
                          '  File "error-handler.py", line 2, in <module>\n' + summary + '\n')
                program = self.tool_script('import sys\nsys.stderr.write(%r)\nsys.exit(1)\n' % stderr)
                codes = []
                def work(job):
                    try:
                        return job.process_tool([program], dict(os.environ))
                    except lc.LifecycleError as exc:
                        codes.append(exc.server_error_code)
                        raise
                job = lc.LifecycleJob('dump', work, dict(CONNECTION, password=password))
                result = job.run()
                self.assertEqual(codes, [2003])
                self.assertEqual(result['state'], 'failed', result)
                self.assertEqual(result['result']['failure_category'], 'connection')
                error = result['error']
                self.assertIn('(2003):', error)
                self.assertTrue(error.endswith('Connection failed for value [redacted].'), error)
                self.assertNotIn('error-handler.py', error)
                self.assertNotIn('most recent call last', error)
                self.assertNotIn(password, error)
                self.assertNotIn('two spaces', error)

    def test_mariadb_upgrade_target_must_be_a_mariadb_version_not_older(self):
        conn = ReplayConnection(server_variables('mariadb', version='13.0.2-MariaDB-ubu2604-log'))
        for target, words in (('12.3.0', 'is older'), ('8.4.0', 'not an upgrade path'),
                              ('5.7.44', 'not an upgrade path')):
            with self.subTest(target=target), self.assertRaises(lc.Refused) as caught:
                lc.upgrade_check(conn, target, CONNECTION, self.tools)
            self.assertIn(words, str(caught.exception))
        report = lc.upgrade_check(conn, '13.1.0', CONNECTION, self.tools)
        self.assertEqual(report['method'], 'mariadb_upgrade_guidance')

    def test_server_below_the_supported_floor_adds_a_note_to_plans_not_upgrade_checks(self):
        # upgrade-check exists to leave old servers, so it adds no floor note.
        report = lc.upgrade_check(ReplayConnection(server_variables('mariadb', version='10.6.28-MariaDB')),
                                  '11.8.0', CONNECTION, self.tools)
        self.assertNotIn('supports MariaDB', ' '.join(report['limitations']))
        conn = ReplayConnection(server_variables(version='5.6.51'))
        plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        self.assertIn('supports MySQL 5.7 or later', plan['warnings'][0])

    def assert_secret_transport(self, call):
        self.assertEqual(call['cnf_mode'], 0o600)
        self.assertTrue(call['password_seen'])
        self.assertFalse(os.path.exists(call['cnf']))
        for secret in (PASSWORD, DONOR_PASSWORD, 'never-inherit'):
            self.assertNotIn(secret, json.dumps(call))
        self.assertNotIn('MYSQL_PWD', call['env'])
        self.assertNotIn('MYFLAMES_VAULT_PASSPHRASE', call['env'])
        self.assertFalse(call['sql_on_argv'])

    def test_native_dump_manifest_progress_checksum_and_no_secret_leaks(self):
        unused, result = self.make_dump()
        self.assertEqual(result['progress'], 100)
        manifest = lc.read_manifest(self.output)
        self.assertTrue(manifest['complete'])
        self.assertEqual(manifest['samples'], [{'schema': 'app', 'table': 't', 'count': 2}])
        self.assertEqual(manifest['files'][0]['size_bytes'], os.path.getsize(os.path.join(self.output, 'dump.sql')))
        self.assertEqual(manifest['files'][0]['sha256'], hashlib.sha256(Path(self.output, 'dump.sql').read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(os.stat(Path(self.output, lc.MANIFEST)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(Path(self.output, 'dump.sql')).st_mode), 0o600)
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')
        self.assert_secret_transport(self.calls()[0])
        self.assertNotIn(PASSWORD, json.dumps(result) + json.dumps(self.store.audit_records()))
        self.assertIn('--set-gtid-purged=OFF', self.calls()[0]['argv'])

    def test_native_dump_commands_quote_every_shell_argument_and_output_path(self):
        schema = 'x$(touch /tmp/p)'
        table = "table 'quoted' `touch p` ; & $HOME"
        output = self.root / "backup 'quoted' $(touch p) `touch p` ; &"
        output.mkdir()
        dump_file = output / 'dump.sql'
        for engine in ('mysql', 'mariadb'):
            for tables in ([], [table]):
                with self.subTest(engine=engine, tables=tables):
                    tools = self.native_tools(engine)
                    conn = ReplayConnection(server_variables(engine))
                    plan = lc.prepare_dump(conn, CONNECTION, str(output), schemas=[schema],
                                           tables=tables, tools=tools)
                    command = plan['commands'][0]
                    name = 'mysqldump' if engine == 'mysql' else 'mariadb-dump'
                    expected = ['--defaults-file=<0600 file>', '--single-transaction', '--quick']
                    expected += ['--routines', '--events', '--triggers', '--hex-blob', '--add-drop-table']
                    if engine == 'mysql':
                        expected.append('--set-gtid-purged=OFF')
                    expected += [schema, table] if tables else ['--databases', schema]
                    self.assertEqual(shlex.split(command), [name] + expected + ['>', str(dump_file)])
                    if os.name == 'nt':
                        continue  # The displayed command uses POSIX shell syntax.
                    # Execute the exact displayed text against an argv recorder.
                    # A local touch function also makes a quoting regression
                    # harmless: it cannot create the reviewer's /tmp/p payload.
                    program = self.bin / name
                    program.write_text('#!' + sys.executable + '\nimport json, sys\n'
                                       'print(json.dumps(sys.argv[1:]))\n', encoding='utf-8')
                    result = subprocess.run(['/bin/sh', '-c', 'touch() { return 97; }\n' + command],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            universal_newlines=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, '')
                    self.assertEqual(json.loads(dump_file.read_text(encoding='utf-8')), expected)
                    # prepare_dump requires an empty destination on each review.
                    dump_file.rename(self.root / ('argv-%s-%s.json' % (engine, bool(tables))))

    def test_sql_dump_and_restore_commands_are_labeled_as_posix_shell(self):
        self.make_dump()
        for platform_name, expect_windows in (('linux', False), ('win32', True)):
            with self.subTest(platform=platform_name), \
                    mock.patch.object(lc, '_on_windows', return_value=expect_windows), \
                    mock.patch.object(lc.sys, 'platform', platform_name):
                dump_out = self.root / ('posix-label-' + platform_name)
                dump_out.mkdir()
                dump_plan = lc.prepare_dump(self.conn, CONNECTION, str(dump_out), schemas=['app'],
                                            tools=self.native_tools())
                restore_plan = lc.prepare_restore(self.target(), CONNECTION, self.output,
                                                  tools=self.native_tools())
                for op, plan in (('dump', dump_plan), ('restore', restore_plan)):
                    joined = ' '.join(plan['warnings'])
                    self.assertIn('POSIX shell syntax', joined, op)
                    if expect_windows:
                        self.assertIn('WSL or Git Bash', joined, op)
                        self.assertIn('not Command Prompt', joined, op)
                    else:
                        self.assertNotIn('WSL or Git Bash', joined, op)
        # MySQL Shell expressions are Python calls, not POSIX shell commands.
        shell_out = self.root / 'posix-label-shell'
        shell_out.mkdir()
        shell_dump = lc.prepare_dump(self.conn, CONNECTION, str(shell_out), schemas=['app'],
                                     tools=self.tools)
        self.assertNotIn('POSIX shell syntax', ' '.join(shell_dump['warnings']))

    def test_dump_creates_only_reviewed_default_parent_at_start(self):
        for documents_exist in (False, True):
            with self.subTest(documents=documents_exist), tempfile.TemporaryDirectory(dir=str(self.root)) as home, \
                    mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': home}):
                anchor = Path(home, 'Documents') if documents_exist else Path(home)
                if documents_exist:
                    anchor.mkdir()
                parent = anchor / 'myflames dumps'
                output = str(parent / 'app-2026-11-10')
                conn, tools = ReplayConnection(), self.native_tools()
                with mock.patch.object(lc, 'detect_tools', return_value=tools):
                    plan = lc.prepare_dump(conn, CONNECTION, output, schemas=['app'], tools=tools)
                    self.assertTrue(plan['ready'])
                    check = next(c for c in plan['checks'] if c['check'] == 'output_parent')
                    self.assertEqual(check['reason'], 'Creates the folder %s.' % parent)
                    self.assertFalse(parent.exists(), 'preflight must create nothing')
                    repeated = lc.prepare_dump(conn, CONNECTION, output, schemas=['app'], tools=tools)
                    self.assertEqual(plan['binding'], repeated['binding'])
                    with mock.patch.object(lc.os, 'mkdir', wraps=os.mkdir) as mkdir:
                        result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                             factory=lambda **kw: conn, start=False).run()
                    self.assertEqual(result['state'], 'done', result)
                    created = [c[0] for c in mkdir.call_args_list if str(c[0][0]).startswith(str(anchor) + os.sep)]
                    self.assertEqual(created, [(str(parent), 0o700), (output, 0o700)])
                self.assertEqual(sorted(p.name for p in anchor.iterdir()), ['myflames dumps'])
                self.assertEqual(sorted(p.name for p in parent.iterdir()), ['app-2026-11-10'])
                self.assertEqual(sorted(p.name for p in Path(output).iterdir()), ['dump.sql', lc.MANIFEST])
                self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)

    def test_dump_refuses_any_other_missing_parent(self):
        output = str(self.root / 'myflames dump typo' / 'app')
        with self.assertRaisesRegex(lc.Refused, '^Output parent directory must exist\\.$'):
            lc.prepare_dump(self.conn, CONNECTION, output, schemas=['app'], tools=self.native_tools())
        self.assertFalse(Path(output).parent.exists())

    def test_dump_refuses_linked_documents_even_after_output_normalization(self):
        real = self.root / 'real-documents'
        real.mkdir()
        (self.root / 'Documents').symlink_to(real, target_is_directory=True)
        with mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': str(self.root)}):
            output = os.path.join(lc.default_dump_parent(), 'app')
            with self.assertRaisesRegex(lc.Refused, 'not a symbolic link'):
                lc.prepare_dump(self.conn, CONNECTION, output, schemas=['app'], tools=self.native_tools())
        self.assertEqual(list(real.iterdir()), [])

    def test_dump_refuses_a_default_folder_that_is_a_dangling_link(self):
        (self.root / 'Documents').mkdir()
        elsewhere = self.root / 'elsewhere' / 'target'
        (self.root / 'elsewhere').mkdir()
        with mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': str(self.root)}):
            default = Path(lc.default_dump_parent())
            default.symlink_to(elsewhere, target_is_directory=True)
            output = os.path.join(str(default), 'app')
            with self.assertRaisesRegex(lc.Refused, 'default dump folder is a symbolic link'):
                lc.prepare_dump(self.conn, CONNECTION, output, schemas=['app'], tools=self.native_tools())
        self.assertFalse(elsewhere.exists(), 'nothing was created at the link target')

    def test_dump_refuses_default_parent_creation_not_in_review(self):
        with mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': str(self.root)}):
            parent = Path(lc.default_dump_parent())
            parent.mkdir()
            output = str(parent / 'app')
            tools = self.native_tools()
            with mock.patch.object(lc, 'detect_tools', return_value=tools):
                plan = lc.prepare_dump(self.conn, CONNECTION, output, schemas=['app'], tools=tools)
                self.assertFalse(any(c['check'] == 'output_parent' for c in plan['checks']))
                parent.rmdir()
                result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                     factory=lambda **kw: self.conn, start=False).run()
            self.assertEqual(result['state'], 'refused', result)
            self.assertFalse(parent.exists(), 'a changed creation intent needs another review')
            self.assertEqual(self.calls(), [])

    def run_dump(self, conn, engine='mysql', shell=False):
        tools = self.tools if shell else self.native_tools(engine)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools)
            job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'],
                              audit=self.audit('dump'), factory=lambda **kw: conn, start=False)
            return job.run()

    def test_sql_dump_reports_steps_bytes_written_and_a_fresh_size_estimate(self):
        conn = ReplayConnection(server_variables('mysql'))
        conn.fresh_size = '4096'
        result = self.run_dump(conn)
        self.assertEqual(result['state'], 'done', result)
        statuses = [e['text'] for e in result['events'] if e['stream'] == 'status']
        self.assertEqual(statuses[:6], ['Repeating the preflight before anything starts.', 'Reading the list of tables.',
                                        'Counting rows of small tables to verify the dump.',
                                        'Dumping with mysqldump into dump.sql.', 'Checksumming the dump files.',
                                        'Counting rows again to compare.'])
        self.assertEqual(result['phase'], 'Writing the manifest.')
        self.assertNotIn('%', ''.join(statuses))
        # The sizes are read fresh (MySQL 8.0+ caches them for a day): the base
        # table's 4096 bytes, never the view's.
        self.assertEqual(conn.fresh_sizes, 1)
        self.assertEqual(result['output'], {'written_bytes': os.path.getsize(os.path.join(self.output, 'dump.sql')),
                                            'estimated_bytes': 4096})
        self.assertIsInstance(result['elapsed_s'], float)
        self.assertGreaterEqual(result['elapsed_s'], 0)

    def test_sql_dump_estimate_falls_back_to_cached_sizes(self):
        for engine, deny in (('mysql', True), ('mariadb', False)):
            with self.subTest(engine=engine):
                self.output = str(self.root / ('estimate-' + engine))
                conn = ReplayConnection(server_variables(engine))
                conn.deny_fresh_sizes = deny
                result = self.run_dump(conn, engine)
                self.assertEqual(result['state'], 'done', result)
                self.assertEqual(result['output']['estimated_bytes'], 100)
                # Both statements carry the tag that keeps them out of myflames' own views.
                sent = [sql for sql, unused in conn.calls if 'information_schema_stats_expiry' in sql]
                self.assertTrue(all(sql.count(lc.TAG) == 2 for sql in sent), sent)
                # MariaDB has no information_schema_stats_expiry: never sent there.
                self.assertEqual(getattr(conn, 'fresh_sizes', 0), 1 if engine == 'mysql' else 0)

    def test_mariadb_system_versioned_tables_count_toward_the_estimate(self):
        catalog = CATALOG + [['app', 'history', 'SYSTEM VERSIONED', 'InnoDB', '300', '0']]
        result = self.run_dump(ReplayConnection(server_variables('mariadb'), catalog=catalog), 'mariadb')
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(result['output']['estimated_bytes'], 400)

    def test_old_mysql_and_shell_dumps_report_no_byte_estimate(self):
        conn = ReplayConnection(server_variables('mysql', version='5.7.44'))
        result = self.run_dump(conn)
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(getattr(conn, 'fresh_sizes', 0), 0, 'MySQL 5.7 reads sizes live; nothing to refresh')
        self.assertEqual(result['output']['estimated_bytes'], 100)
        self.output = str(self.root / 'shell')
        result = self.run_dump(ReplayConnection(server_variables('mysql')), shell=True)
        self.assertEqual(result['state'], 'done', result)
        self.assertIsNone(result['output'], 'MySQL Shell reports its own percent')
        self.assertIn('Dumping with MySQL Shell.', [e['text'] for e in result['events']])

    def test_cancel_during_the_size_estimate_creates_no_dump_file(self):
        conn = ReplayConnection(server_variables('mysql'))
        tools = self.native_tools()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools)
            job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'],
                              audit=self.audit('dump'), factory=lambda **kw: conn, start=False)
            with mock.patch.object(lc, '_dump_size_estimate', side_effect=lambda *a: (job.cancelled.set(), 5)[1]):
                result = job.run()
        self.assertEqual(result['state'], 'cancelled', result)
        self.assertFalse(os.path.exists(os.path.join(self.output, 'dump.sql')))
        self.assertEqual(self.calls(), [], 'the tool never started')

    def test_phase_is_cleaned_like_the_log(self):
        job = lc.LifecycleJob('dump', lambda job: None, {'password': 'pw-xyz'})
        job.step('Dumping \x1b[36mwith pw-xyz\x07.')
        snapshot = job.snapshot()
        self.assertNotIn('pw-xyz', snapshot['phase'])
        self.assertNotIn('\x1b', snapshot['phase'])
        self.assertEqual(snapshot['phase'], snapshot['events'][-1]['text'])

    def test_tool_output_size_is_measured_while_it_runs(self):
        job = lc.LifecycleJob('dump', lambda job: None)
        job.output = {'written_bytes': 0, 'estimated_bytes': None}
        seen = []
        script = 'import sys, time\nsys.stdout.write("x" * 3000); sys.stdout.flush(); time.sleep(1.5)\nsys.stdout.write("y" * 1000)\n'
        def watch():
            for unused in range(60):
                seen.append(job.snapshot()['output']['written_bytes'])
                time.sleep(0.05)
        watcher = threading.Thread(target=watch)
        watcher.start()
        with open(self.root / 'out.sql', 'wb') as handle:
            job.process_tool([self.tool_script(script)], dict(os.environ), output_file=handle)
        watcher.join()
        self.assertIn(3000, seen, 'a partial size was reported before the tool ended')
        self.assertEqual(job.snapshot()['output']['written_bytes'], 4000)

    def test_regression_successful_dump_hashes_files_once(self):
        for engine, shell in (('mysql', False), ('mariadb', False), ('mysql', True)):
            with self.subTest(engine=engine, shell=shell):
                self.output = str(self.root / ('backup-%s-%s' % (engine, shell)))
                with mock.patch.object(lc, '_file_records', wraps=lc._file_records) as hashes:
                    unused, result = self.make_dump(engine, shell)
                self.assertEqual(hashes.call_count, 1)
                manifest = result['result']['manifest']
                self.assertTrue(manifest['complete'])
                self.assertTrue(manifest['files'])
                for record in manifest['files']:
                    content = Path(self.output, record['path']).read_bytes()
                    self.assertEqual(record['size_bytes'], len(content))
                    self.assertEqual(record['sha256'], hashlib.sha256(content).hexdigest())

    def test_mariadb_dump_uses_mariadb_flags(self):
        self.make_dump('mariadb')
        args = self.calls()[0]['argv']
        self.assertIn('mariadb-dump', args[0])
        self.assertIn('--single-transaction', args)
        self.assertNotIn('--source-data', args)
        self.assertFalse(any('gtid-purged' in arg for arg in args))

    def test_structure_only_dump_records_it_and_skips_sampling(self):
        conn, tools = ReplayConnection(), self.native_tools()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools,
                                   options={'structure_only': True})
            self.assertIn('--no-data', plan['commands'][0])
            self.assertIn('Structure only', ' '.join(plan['warnings']))
            job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'],
                              audit=self.audit('dump'), factory=lambda **kw: conn, start=False)
            with mock.patch.object(lc, '_samples', wraps=lc._samples) as samples:
                result = job.run()
        samples.assert_not_called()
        self.assertEqual(result['state'], 'done', result)
        self.assertIn('--no-data', self.calls()[0]['argv'])
        manifest = result['result']['manifest']
        self.assertTrue(manifest['options']['structure_only'])
        self.assertEqual(manifest['samples'], [])
        verification = {v['check']: v for v in result['result']['verification']}
        self.assertIn('Structure-only', verification['dump_rows']['reason'])
        self.assertIn('Structure-only', verification['source_sample_stability']['reason'])

    def make_structure_only_dump(self):
        conn, tools = ReplayConnection(), self.native_tools()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools,
                                   options={'structure_only': True})
            lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'],
                        audit=self.audit('dump'), factory=lambda **kw: conn, start=False).run()

    def test_restore_structure_only_skips_row_counts(self):
        self.make_structure_only_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        self.assertIn('Structure only', ' '.join(plan['warnings']))
        self.assertTrue(plan['ready'])
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        verification = result['result']['verification']
        self.assertEqual(next(v for v in verification if v['check'] == 'object_presence')['status'], 'passed')
        row_counts = [v for v in verification if v['check'] == 'row_count']
        self.assertEqual(len(row_counts), 1)
        self.assertEqual(row_counts[0]['status'], 'not_checked')
        self.assertIn('Structure-only', row_counts[0]['reason'])
        # No COUNT(*) comparison ran against the target at any point.
        self.assertFalse(any('COUNT(*)' in sql for sql, unused in target.calls))
        restores = [r for r in self.store.audit_records() if r['operation'] == 'restore']
        self.assertEqual(restores[0]['status'], 'ok')

    def test_restore_full_dump_still_verifies_row_counts(self):
        # A manifest without structure_only keeps the row-count comparison.
        self.make_dump()
        manifest = lc.read_manifest(self.output)
        self.assertFalse(manifest['options']['structure_only'])
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        self.assertNotIn('Structure only', ' '.join(plan['warnings']))
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['result']['status'], 'completed')
        self.assertEqual(next(v for v in result['result']['verification'] if v['check'] == 'row_count')['status'],
                         'passed')
        self.assertTrue(any('COUNT(*)' in sql for sql, unused in target.calls))

    def test_named_tables_must_exist_in_the_schema(self):
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tables=['t', 'v'], tools=tools)
        check = [c for c in plan['checks'] if c['check'] == 'tables'][0]
        self.assertEqual(check['status'], 'passed')
        self.assertTrue(plan['ready'])
        self.assertTrue(plan['commands'][0].endswith('app t v > ' + os.path.join(self.output, 'dump.sql')))
        tables_check = lambda plan: [c for c in plan['checks'] if c['check'] == 'tables'][0]
        # Names compare without case only when the server does (lower_case_table_names 1 or 2).
        self.assertEqual(tables_check(lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['APP'],
                                                      tables=['T'], tools=tools))['status'], 'failed')
        for setting, expected in (('1', 'passed'), ('2', 'passed'), ('0', 'failed')):
            conn = ReplayConnection(dict(server_variables(), lower_case_table_names=setting))
            self.assertEqual(tables_check(lc.prepare_dump(conn, CONNECTION, self.output, schemas=['APP'], tables=['T'],
                                                          tools=tools))['status'], expected, setting)
        # On a case-sensitive server a missing `orders` is not the existing `Orders`.
        upper = ReplayConnection(dict(server_variables(), lower_case_table_names='0'),
                                 catalog=[['app', 'Orders', 'BASE TABLE', 'InnoDB', '100', '20']])
        check = tables_check(lc.prepare_dump(upper, CONNECTION, self.output, schemas=['app'], tables=['Orders', 'orders'],
                                             tools=tools))
        self.assertEqual((check['status'], check['missing']), ('failed', ['orders']))
        gone = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tables=['t', 'gone'], tools=tools)
        check = [c for c in gone['checks'] if c['check'] == 'tables'][0]
        self.assertEqual((check['status'], check['missing']), ('failed', ['gone']))
        self.assertIn('Not found in app: gone', check['reason'])
        self.assertFalse(gone['ready'])
        # Schema and instance dumps do not add the check.
        self.assertNotIn('tables', [c['check'] for c in lc.prepare_dump(
            self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)['checks']])

    def test_shell_dump_dry_run_and_dump_scope_methods(self):
        plan, result = self.make_dump(shell=True)
        self.assertIn('util.dump_schemas', plan['commands'][0])
        self.assertGreaterEqual(len(self.calls()), 3)  # prepare dryRun, recheck dryRun, real dump
        self.assertTrue(Path(self.output, '@.done.json').exists())
        self.assertEqual(result['result']['manifest']['tool']['name'], 'mysqlsh')
        for schemas, tables, method in (([], [], 'dump_instance'), (['app'], [], 'dump_schemas'), (['app'], ['t'], 'dump_tables')):
            req = {'directory': self.output, 'schemas': schemas, 'tables': tables, 'threads': 4}
            self.assertIn('util.' + method, lc._shell_dump_expression(req))
            self.assertIn('"dryRun": True', lc._shell_dump_expression(req, True))

    def test_every_lifecycle_shell_invocation_uses_python_mode(self):
        report = lc.upgrade_check(ReplayConnection(server_variables(version='8.0.36')),
                                  '8.4.0', CONNECTION, self.tools)
        self.assertEqual(report['method'], 'mysqlsh')
        self.make_dump(shell=True)
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        calls = [call for call in self.calls() if call['name'] == 'mysqlsh']
        scripts = [json.loads(line) for line in (self.bin / 'shell-calls.jsonl').read_text().splitlines()]
        self.assertEqual(len(calls), len(scripts) + 1, 'upgrade uses command-line integration')
        self.assertGreaterEqual(scripts.count({'method': 'dump_schemas', 'dryRun': True}), 2)
        self.assertEqual(scripts.count({'method': 'dump_schemas', 'dryRun': False}), 1)
        self.assertGreaterEqual(scripts.count({'method': 'load_dump', 'dryRun': True}), 2)
        self.assertEqual(scripts.count({'method': 'load_dump', 'dryRun': False}), 1)
        for call in calls:
            with self.subTest(argv=call['argv']):
                self.assertEqual(call['argv'].count('--py'), 1)
                self.assertEqual(call['argv'].count('--no-wizard'), 1)
                self.assertNotIn('--js', call['argv'])
                self.assert_secret_transport(call)
                if '--' in call['argv']:
                    self.assertLess(call['argv'].index('--py'), call['argv'].index('--'))
                    self.assertLess(call['argv'].index('--no-wizard'), call['argv'].index('--'))
                    self.assertEqual(call['argv'][call['argv'].index('--') + 1:],
                                     ['util', 'check-for-server-upgrade', '--target-version=8.4.0',
                                      '--output-format=JSON'])

    def test_refuses_overwrite_symlink_and_bad_scope(self):
        Path(self.output).mkdir()
        Path(self.output, 'keep').write_text('original')
        with self.assertRaises(lc.Refused):
            lc.prepare_dump(self.conn, CONNECTION, self.output, tools=self.native_tools())
        self.assertEqual(Path(self.output, 'keep').read_text(encoding="utf-8"), 'original')
        link = self.root / 'link'
        link.symlink_to(self.output)
        with self.assertRaises(lc.Refused):
            lc.prepare_dump(self.conn, CONNECTION, str(link), tools=self.native_tools())
        with self.assertRaises(ValueError):
            lc.prepare_dump(self.conn, CONNECTION, str(self.root/'other'), schemas=['--all-databases'], tools=self.native_tools())
        with self.assertRaises(ValueError):
            lc.prepare_dump(self.conn, CONNECTION, str(self.root/'other'), tables=['t'], tools=self.native_tools())

    def test_cancel_terminates_process_and_keeps_incomplete_manifest(self):
        tools = self.native_tools()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)
            (self.bin/'mode').write_text('slow')
            event = threading.Event()
            job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'], audit=self.audit('dump'),
                              factory=lambda **kw: self.conn, start=False)
            self.jobs.append(job)
            emit = job.emit
            def saw_progress(text, stream='status'):
                emit(text, stream)
                if '25%' in text:
                    event.set()
            job.emit = saw_progress
            job.start()
            self.assertTrue(event.wait(8), job.snapshot())
            process = job.process
            job.cancel()
            result = job.wait(8)
        self.assertIsNotNone(process.poll())
        self.assertEqual(result['state'], 'cancelled', result)
        self.assertFalse(json.loads(Path(self.output, lc.MANIFEST).read_text(encoding="utf-8"))['complete'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'unknown')
        self.assert_secret_transport(self.calls()[0])
        self.assertFalse(job.thread.is_alive())

    def test_policy_confirmation_and_no_audit_refuse_before_connect(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        for confirmed, target, safety in ((False, plan['target'], None), (True, 'wrong', None),
                                         (True, plan['target'], {'read_only': True, 'type': 'development'})):
            factory = mock.Mock(side_effect=AssertionError('must not connect'))
            job = lc.dump_job(CONNECTION, plan, confirmed=confirmed, typed_target=target, safety=safety,
                              audit=self.audit('dump'), factory=factory, start=False)
            self.assertEqual(job.run()['state'], 'refused')
            factory.assert_not_called()
        factory = mock.Mock()
        job = lc.dump_job(CONNECTION, plan, confirmed=True, typed_target=plan['target'], factory=factory, start=False)
        self.assertEqual(job.run()['state'], 'refused')
        factory.assert_not_called()
        self.assertFalse(os.path.exists(self.output))
        self.assertEqual(len(self.store.audit_records()), 3)

    def test_audit_failure_prevents_process(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        audit = self.audit('dump')
        with mock.patch.object(lc, 'detect_tools', return_value=self.native_tools()), mock.patch.object(audit, 'attempt', side_effect=OSError('disk full')):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], audit, factory=lambda **kw: self.conn, start=False).run()
        self.assertEqual(result['state'], 'failed')
        self.assertFalse(self.calls())
        self.assertFalse(os.path.exists(self.output))

    def test_write_policy_is_recomputed_when_queued_job_runs(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        for callback in (False, True):
            with self.subTest(callback=callback):
                safety = {'type': 'development', 'read_only': False}
                factory = mock.Mock(side_effect=AssertionError('must not connect'))
                job = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                  safety=(lambda: safety) if callback else safety,
                                  factory=factory, start=False)
                safety['read_only'] = True
                result = job.run()
                self.assertEqual(result['state'], 'refused', result)
                self.assertIn('read-only', result['error'])
                factory.assert_not_called()
                self.assertEqual(self.store.audit_records()[0]['status'], 'refused')

    def test_write_policy_is_recomputed_after_preflight(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        safety = {'type': 'development', 'read_only': False}
        action = mock.Mock(side_effect=AssertionError('must not write'))
        def rebuild(conn, job):
            safety['read_only'] = True
            return plan
        job = lc._write_job('dump', CONNECTION, plan, rebuild, action, True, plan['target'],
                            self.audit('dump'), lambda: safety, lambda **kw: self.conn, start=False)
        result = job.run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertIn('read-only', result['error'])
        action.assert_not_called()
        self.assertEqual(self.store.audit_records()[0]['status'], 'refused')

    def test_missing_live_write_policy_refuses_before_connect_and_is_audited(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        current = [{'type': 'development', 'read_only': False}]
        factory = mock.Mock(side_effect=AssertionError('must not connect'))
        job = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                          safety=lambda: current[0], factory=factory, start=False)
        current[0] = None
        result = job.run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertIn('policy is unavailable', result['error'])
        factory.assert_not_called()
        self.assertEqual(self.store.audit_records()[0]['status'], 'refused')

    def test_saved_policy_changes_refuse_at_start_and_after_preflight(self):
        profile = dict(CONNECTION, id='saved', name='Source', type='production', read_only=False)
        options = dict(CONNECTION, profile_id='saved')
        safety = dbops.connection_safety(profile, options)
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, options, self.output, schemas=['app'], tools=tools)
        mutations = ({'read_only': True}, {'type': 'development'}, {'host': 'elsewhere'},
                     {'ssl_mode': 'DISABLED'}, None)
        for during_preflight in (False, True):
            for change in mutations:
                with self.subTest(during_preflight=during_preflight, change=change):
                    current = [dict(profile)]
                    action = mock.Mock(side_effect=AssertionError('must not write'))
                    factory = mock.Mock(return_value=self.conn)
                    def mutate():
                        if change is None:
                            current[0] = None
                        else:
                            current[0].update(change)
                    def rebuild(conn, job):
                        if during_preflight:
                            mutate()
                        return plan
                    job = lc._write_job('dump', options, plan, rebuild, action, True, plan['target'],
                                        self.audit('dump'), safety, factory, start=False)
                    lc.bind_profile_policy(job, options, safety, lambda key: current[0])
                    if not during_preflight:
                        mutate()
                    result = job.run()
                    self.assertEqual(result['state'], 'refused', result)
                    action.assert_not_called()
                    if not during_preflight:
                        factory.assert_not_called()
                    self.assertEqual(self.store.audit_records()[0]['status'], 'refused')
        self.assertFalse(self.calls())

    def test_policy_is_checked_again_before_tool_and_donor_read_only_is_allowed(self):
        profile = dict(CONNECTION, id='saved', type='production', read_only=True)
        options = dict(CONNECTION, profile_id='saved')
        safety = dbops.connection_safety(profile, options)
        job = lc.LifecycleJob('dump', lambda job: None, options)
        lc.bind_profile_policy(job, options, safety, lambda key: profile, write=False)
        lc._check_profile_policy(job)  # A read-only donor is a valid source.
        profile['name'] = 'Renamed'
        lc._check_profile_policy(job)
        profile['port'] = 3307
        with mock.patch.object(job, 'process_tool') as process:
            with self.assertRaises(lc.Refused):
                lc._invoke(job, self.native_tools()['tools']['mysqldump'], options, [])
            process.assert_not_called()

    def test_restore_confirmation_identity_and_same_source(self):
        self.make_dump()
        tools = self.native_tools()
        same = lc.prepare_restore(self.conn, CONNECTION, self.output, tools=tools, existing_objects='drop')
        self.assertFalse(same['ready'])
        same = lc.prepare_restore(self.conn, CONNECTION, self.output, tools=tools, existing_objects='drop', allow_source_restore=True)
        self.assertTrue(same['ready'])
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        target.variables['server_uuid'] = 'different-server'
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'refused')
        self.assertFalse((self.bin/'restored').exists())
        self.assertEqual(self.store.audit_records()[0]['status'], 'refused')

    def test_identity_rechecked_after_preflight_and_typed_target_bound(self):
        self.make_dump()
        tools = self.native_tools()
        for mutate_target in (False, True):
            target = self.target()
            plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
            if mutate_target:
                plan['target'] = 'a different target'
            else:
                target.change_identity_at = target.identity_reads + 2
            with mock.patch.object(lc, 'detect_tools', return_value=tools):
                result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
            self.assertEqual(result['state'], 'refused', result)
        self.assertFalse((self.bin/'restored').exists())

    def test_restore_wrong_target_never_constructs_or_starts_a_job(self):
        self.make_dump()
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.native_tools())
        for start in (False, True):
            with self.subTest(start=start), mock.patch.object(lc, 'LifecycleJob') as job, \
                    mock.patch.object(lc, '_connect') as connect:
                with self.assertRaisesRegex(lc.Refused,
                        'Nothing was restored: the typed target does not match '):
                    lc.restore_job(CONNECTION, plan, confirmed=True, typed_target='wrong',
                                   audit=self.audit(), start=start)
            job.assert_not_called()
            connect.assert_not_called()
        self.assertFalse((self.bin / 'restored').exists())
        records = self.store.audit_records()
        # The first record belongs to make_dump; both refused restores are unsent.
        self.assertEqual([r['status'] for r in records if r['operation'] == 'restore'], ['refused', 'refused'])
        for row in records:
            if row['operation'] == 'restore':
                self.assertEqual(row['outcome'], 'target_mismatch')
                self.assertEqual(row['target'], plan['server']['identity'])
        self.assertNotIn('Partial', json.dumps(records))

    def test_restore_success_rows_objects_and_secret_transport(self):
        self.make_dump()
        tools, target = self.native_tools(), self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        verification = result['result']['verification']
        self.assertEqual(next(v for v in verification if v['check'] == 'row_count')['status'], 'passed')
        self.assertEqual(next(v for v in verification if v['check'] == 'object_presence')['status'], 'passed')
        self.assert_secret_transport(self.calls()[-1])
        self.assertIn('--binary-mode', self.calls()[-1]['argv'])
        self.assertNotIn('-e', self.calls()[-1]['argv'])

    def test_each_marker_site_asks_for_the_identity_and_binds_the_session_to_it(self):
        """Every site that prints the job's session marker asks the tool's own session for its
        server's identity in the same line, in the form for the job's engine, and the job reads
        the answer (a session on another server is said once): MySQL Shell's dump, load and their
        dryRuns (MySQL only: Shell is not offered for MariaDB), the SQL client's restore on MySQL
        and MariaDB, and the clone (MySQL only)."""
        shell_query = 'session.run_sql("SELECT CONCAT(CONNECTION_ID(),\':u:\',HEX(@@global.server_uuid))")'

        def events(result):
            return [event['text'] for event in result['events']].count(lc.SESSION_OTHER_SERVER)

        def statement(line, server):
            return re.fullmatch(re.escape(lc.TAG) + r"SELECT CONCAT\('myflames_job_[0-9a-f]{32}:',"
                                + re.escape(lc._session_marker_select(server)) + r'\);', line)
        (self.bin / 'session_identity').write_text(identity_tail(OTHER_MYSQL))
        # MySQL Shell: dump and its dryRun, then load and its dryRun.
        self.output = str(self.root / 'marker-shell')
        plan, result = self.make_dump(shell=True)
        self.assertEqual(events(result), 1)
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        with mock.patch.object(lc, 'detect_tools', return_value=self.tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(events(result), 1)
        shell_lines = [call['first_line'] for call in self.calls() if call['name'] == 'mysqlsh']
        self.assertGreaterEqual(len(shell_lines), 4)
        for line in shell_lines:
            self.assertIn(shell_query, line)
        # The SQL client's restore, on both engines; the reviewed server's own identity says nothing.
        for engine in ('mysql', 'mariadb'):
            self.output = str(self.root / ('marker-' + engine))
            self.make_dump(engine)
            tools = self.native_tools(engine)
            target = ReplayConnection(server_variables(engine, identity='recipient'), catalog=[],
                                      restored_marker=str(self.bin / 'restored'))
            bound = {'engine': engine, 'identity': lc.read_server(target, CONNECTION)['identity']}
            other = OTHER_MYSQL if engine == 'mysql' else OTHER_MARIADB
            for session, said in ((other, 1), (bound, 0)):
                with self.subTest(engine=engine, said=said):
                    (self.bin / 'session_identity').write_text(identity_tail(session))
                    if (self.bin / 'restored').exists():
                        (self.bin / 'restored').unlink()  # The target is empty again.
                    plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
                    with mock.patch.object(lc, 'detect_tools', return_value=tools):
                        result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                                factory=lambda **kw: target, start=False).run()
                    self.assertEqual(result['state'], 'done', result)
                    self.assertTrue(statement(self.calls()[-1]['first_line'], bound), self.calls()[-1]['first_line'])
                    self.assertEqual(events(result), said)
        # The clone, on the recipient.
        (self.bin / 'session_identity').write_text(identity_tail(OTHER_MYSQL))
        result = self.run_clone()
        self.assertEqual(result['state'], 'done', result)
        recipient = {'engine': 'mysql', 'identity': lc.read_server(self.target(), CONNECTION)['identity']}
        self.assertTrue(statement(self.calls()[-1]['first_line'], recipient), self.calls()[-1]['first_line'])
        self.assertEqual(events(result), 1)

    def test_the_session_marker_records_which_tool_printed_it_until_the_tool_ends(self):
        """MySQL Shell's marker names its main session only (session_shell), a SQL client's names
        its one session; both are forgotten once the tool has ended."""
        (self.bin / 'session_identity').write_text(identity_tail(MYSQL_SERVER))
        for name, args, script in (('mysqlsh', ['--py'], lambda job: lc._shell_script(job, 'pass')),
                                   ('mysql', ['--batch'], lambda job: lc._session_marker_statement(job) + 'SELECT 1;\n')):
            with self.subTest(tool=name):
                job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
                job.bind_server(MYSQL_SERVER)
                seen, emit = [], job.emit

                def recorded(text, stream='status', job=job, emit=emit, seen=seen):
                    emit(text, stream)
                    if job._session()[0]:
                        seen.append(job._session())
                job.emit = recorded
                lc._invoke(job, dict(lc._tool(self.tools, name), name=name), CONNECTION, args, script(job))
                self.assertEqual(seen[0], (41, ({'engine': 'mysql', 'identity': {
                    'server_uuid': MYSQL_SERVER['identity']['server_uuid']}}, name == 'mysqlsh')))
                self.assertEqual(job._session(), (None, (None, False)))

    def test_a_lost_tunnel_for_mysql_shell_names_only_its_main_session(self):
        """KILL QUERY reaches only the main session MySQL Shell's marker names, not its worker
        sessions: the message never says the job's statements stopped (single-session tools keep
        the plain wording)."""
        stopped = ('The SSH tunnel through bastion.example could no longer be used while the job ran, so myflames '
                   'stopped %s. Nothing more was sent through the tunnel.')
        lease = _FakeLease(lambda: False)
        cases = (
            ('mysqlsh', 'dump', None, False, True,
             " MySQL Shell's other sessions on the server may still be finishing their statements. "
             'Check the server before trying again.'),
            ('mysqlsh', 'dump', None, True, True,
             " Cancelling the statement of MySQL Shell's main session on the server could not be confirmed, so it "
             'may still be running, and its other sessions may still be finishing their statements. Check the '
             'server before trying again.'),
            ('mysqlsh', 'restore', 'Part of the dump may be loaded.', False, True,
             " MySQL Shell's other sessions on the server may still be finishing their statements. The server may "
             'hold a partial restore: check it before trying again.'),
            # A Shell run without a session marker (the upgrade check, a
            # dryRun) sent no KILL QUERY: the plain wording.
            ('mysqlsh', 'upgrade', None, False, False, ' Try again.'),
            ('mysqlsh', 'restore', None, False, False, ' Try again.'),
            ('mysql', 'restore', None, False, True, ' Try again.'),
            ('mysql', 'restore', None, True, True,
             " Cancelling the job's statement on the server could not be confirmed, so it may still be running. "
             'Check the server before trying again.'))
        for program, operation, started, unconfirmed, marker_seen, tail in cases:
            with self.subTest(program=program, operation=operation, unconfirmed=unconfirmed, marker_seen=marker_seen):
                job = lc.LifecycleJob(operation, lambda job: None, CONNECTION)
                job.restore_started_state = started
                error = job._tunnel_closed(['/opt/tools/' + program], lease, unconfirmed, marker_seen)
                name = 'MySQL Shell' if program == 'mysqlsh' else program
                self.assertEqual(str(error), stopped % name + tail)

    def test_picked_restore_creates_missing_database_with_reviewed_charset_first(self):
        manifest = self.make_picked_dump()
        self.assertEqual(manifest['schema_defaults'], self.conn.schema_defaults)
        target, tools = self.target(), self.native_tools()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        create = 'CREATE DATABASE `app` DEFAULT CHARACTER SET `utf8mb4` COLLATE `utf8mb4_0900_ai_ci`'
        self.assertEqual(plan['commands'][0], create)
        self.assertEqual(plan['create_database'], create)
        self.assertTrue(plan['ready'])
        self.assertEqual(next(c for c in plan['checks'] if c['check'] == 'target_schema'),
                         {'check': 'target_schema', 'status': 'passed',
                          'reason': 'Creates database app first; it does not exist on this server.'})
        self.assertTrue(plan['remap_allowed'])
        self.assertEqual(len([sql for sql, flags in target.calls if
                              sql.startswith(lc.TAG + 'SELECT SCHEMA_NAME FROM')]), 1)
        self.assertFalse(any('CREATE DATABASE' in sql for sql, flags in target.calls))
        consumed = []
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            job = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                 factory=lambda **kw: target, start=False)
            job.review_consumer = lambda: consumed.append(len(self.calls()))
            result = job.run()
        self.assertEqual(result['state'], 'done', result)
        create_call, load_call = self.calls()[-2:]
        self.assertEqual(consumed, [len(self.calls()) - 2], 'review consumed before either write client')
        self.assertEqual(create_call['create_database_sql'], lc.TAG + create + ';\n')
        self.assertFalse(any(arg.startswith('--database=') for arg in create_call['argv']))
        self.assertIn('--database=app', load_call['argv'])
        self.assertIn('--binary-mode', create_call['argv'])
        self.assertIn('--comments', create_call['argv'])
        self.assert_secret_transport(create_call)
        self.assert_secret_transport(load_call)
        records = self.store.audit_records()
        restore_audit = next(row for row in records if row['operation'] == 'restore')
        self.assertIn(create, json.dumps(restore_audit))

    def test_restore_group_consent_loss_classifies_unsent_and_started_jobs(self):
        from myflames import ui

        self.make_picked_dump()
        tools = self.native_tools()
        for revoke_after in (0, 1, 2):
            with self.subTest(refused_login=('create', 'load', 'verification')[revoke_after]):
                profile = self.store.save('profile', dict(
                    name='recipient', host=CONNECTION['host'], port=CONNECTION['port'],
                    user=CONNECTION['user'], group='G', type='development'), 'recipient')
                connection = dict(CONNECTION, profile_id=profile['id'], group_name='G', type='development')
                safety = dbops.connection_safety(profile, connection, store=self.store)
                target = self.target()
                target.schema_defaults = {}
                plan = lc.prepare_restore(target, connection, self.output, tools=tools)
                self.assertTrue(plan['ready'], plan)
                self.assertIsNotNone(plan.get('create_database'))
                previous_ids = {row['id'] for row in self.store.audit_records()}
                audit = self.audit(connection=connection)
                options = ui._group_guarded_options(connection, connection, self.store,
                    dbops.connection_identity(connection, safety), audit, plan['commands'])
                original_run, original_invoke, original_attempt = target.run, lc._invoke, audit.attempt
                executed, pending_rows = [], []

                def attempt(statements, **kwargs):
                    # A prepared transport can add a guard to its pending
                    # row. An unsent refusal must retain only reviewed work.
                    if revoke_after == 0:
                        statements = list(dbops.READ_ONLY_SESSION_GUARD) + statements
                    return original_attempt(statements, **kwargs)

                def guarded_read(*args, **kwargs):
                    target._login_guard()
                    return original_run(*args, **kwargs)

                def invoke(*args, **kwargs):
                    if revoke_after == 0:
                        pending_rows.append(next(row for row in self.store.audit_records() if row['id'] == audit.id))
                        self.store.delete_connection_group('G')
                    result = original_invoke(*args, **kwargs)
                    executed.append(self.calls()[-1])
                    if len(executed) == revoke_after:
                        pending_rows.append(next(row for row in self.store.audit_records() if row['id'] == audit.id))
                        self.store.delete_connection_group('G')
                    return result

                # Replay only server replies. The tools really spawn, and the
                # production group guard runs before every later read/login.
                calls_before = len(self.calls())
                with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                        mock.patch.object(lc, '_invoke', side_effect=invoke), \
                        mock.patch.object(audit, 'attempt', side_effect=attempt), \
                        mock.patch.object(target, 'run', side_effect=guarded_read):
                    job = lc.restore_job(options, plan, True, plan['target'], audit,
                                         safety=safety, factory=lambda **kw: target, start=False)
                    result = job.run()
                self.assertEqual(len(executed), revoke_after)
                self.assertEqual(len(self.calls()) - calls_before, revoke_after)
                self.assertEqual(job.tool_started, revoke_after > 0)
                if executed:
                    self.assertEqual(executed[0]['create_database_sql'], lc.TAG + plan['create_database'] + ';\n')
                records = self.store.audit_records()
                owner = next(row for row in records if row['id'] == audit.id)
                expected = ('unknown', 'unknown') if revoke_after else ('refused', 'changed')
                self.assertEqual((owner['status'], owner['outcome']), expected, owner)
                self.assertEqual(pending_rows[0]['status'], 'pending')
                if revoke_after:
                    self.assertEqual(owner['statements'], pending_rows[0]['statements'])
                    self.assertEqual(result['state'], 'failed', result)
                    self.assertEqual(result['result']['status'], 'unknown')
                    self.assertEqual(owner['message'], result['error'])
                    for message in (owner['message'], result['error']):
                        self.assertNotIn('nothing was sent', message.lower())
                        self.assertIn('tool had started', message)
                        self.assertIn('unknown', message)
                        self.assertIn('Check the server', message)
                        self.assertIn(result['result']['partial_state'], message)
                else:
                    self.assertEqual(pending_rows[0]['statements'], list(dbops.READ_ONLY_SESSION_GUARD) + plan['commands'])
                self.assertEqual(owner['statements'], plan['commands'])
                refusals = [row for row in records if row['id'] not in previous_ids | {audit.id}
                            and row['status'] == 'refused']
                self.assertTrue(refusals)
                self.assertTrue(all(row['statements'] == [] for row in refusals))
                self.assertIn('partial_state', result['result'])
                self.assertTrue(audit.finished)
                self.assertNotIn(PASSWORD, json.dumps(records) + json.dumps(result))

    def test_restore_group_read_only_after_create_or_load_reports_unknown(self):
        """P6: the real guard's unsent-login text must not describe the whole job."""
        from myflames import ui

        self.make_picked_dump()
        tools = self.native_tools()
        for revoke_after in (1, 2):
            with self.subTest(tools_completed=revoke_after):
                fields = dict(name='recipient', host=CONNECTION['host'], port=CONNECTION['port'],
                              user=CONNECTION['user'], group='G', type='development', read_only=False)
                profile = self.store.save('profile', fields, 'recipient')
                connection = dict(CONNECTION, profile_id=profile['id'], group_name='G', type='development')
                safety = dbops.connection_safety(profile, connection, store=self.store)
                target = self.target()
                target.schema_defaults = {}
                plan = lc.prepare_restore(target, connection, self.output, tools=tools)
                previous = {row['id'] for row in self.store.audit_records()}
                audit = self.audit(connection=connection)
                options = ui._group_guarded_options(connection, connection, self.store,
                    dbops.connection_identity(connection, safety), audit, plan['commands'])
                original_run, original_invoke = target.run, lc._invoke
                executed = []

                def guarded_read(*args, **kwargs):
                    target._login_guard()
                    return original_run(*args, **kwargs)

                def invoke(*args, **kwargs):
                    result = original_invoke(*args, **kwargs)
                    executed.append(self.calls()[-1])
                    if len(executed) == revoke_after:
                        self.store.save('profile', dict(fields, read_only=True), profile['id'])
                    return result

                with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                        mock.patch.object(lc, '_invoke', side_effect=invoke), \
                        mock.patch.object(target, 'run', side_effect=guarded_read):
                    job = lc.restore_job(options, plan, True, plan['target'], audit,
                                         safety=safety, factory=lambda **kw: target, start=False)
                    result = job.run()
                rows = self.store.audit_records()
                owner = next(row for row in rows if row['id'] == audit.id)
                helpers = [row for row in rows if row['id'] not in previous | {audit.id}]
                self.assertEqual(len(executed), revoke_after)
                self.assertEqual(bool((self.bin / 'restored').exists()), revoke_after == 2)
                self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'))
                self.assertEqual(owner['statements'], plan['commands'])
                self.assertEqual((result['state'], result['result']['status']), ('failed', 'unknown'))
                self.assertEqual(owner['message'], result['error'])
                for message in (owner['message'], result['error']):
                    self.assertNotIn('nothing was sent', message.lower())
                    self.assertIn("write policy changed after the review", message)
                    self.assertIn('tool had started', message)
                    self.assertIn('unknown', message)
                    self.assertIn('Check the server', message)
                    self.assertTrue(job.partial_state)
                    self.assertIn(job.partial_state, message)
                self.assertTrue(helpers)
                self.assertTrue(all((row['status'], row['outcome'], row['statements']) ==
                                    ('refused', 'changed', []) for row in helpers))
                self.assertTrue(all('nothing was sent' in row['message'] for row in helpers))
                if (self.bin / 'restored').exists():
                    (self.bin / 'restored').unlink()

    def _shell_consent_refused_before_reviewed_tool(self, operation, before_pending=False):
        from myflames.connection_groups import ProfileReadError

        message = 'The topology changed after the review; nothing was sent. Review the change again.'
        if operation == 'restore':
            self.make_dump(shell=True)
            conn = self.target()
            plan = lc.prepare_restore(conn, CONNECTION, self.output, tools=self.tools)
            make_job = lc.restore_job
            method = 'load_dump'
        else:
            conn = ReplayConnection()
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
            make_job = lc.dump_job
            method = 'dump_schemas'
        self.assertEqual(plan['tool']['name'], 'mysqlsh')
        audit = self.audit(operation)

        def guard():
            dry_run_finished = len(shell_log.read_text(encoding='utf-8').splitlines()) > previous
            if (before_pending and dry_run_finished) or audit.id is not None:
                raise ProfileReadError(message)

        shell_log = self.bin / 'shell-calls.jsonl'
        previous = len(shell_log.read_text(encoding='utf-8').splitlines())
        calls_before = len(self.calls())
        job = make_job(dict(CONNECTION, _login_guard=guard), plan, True, plan['target'], audit,
                       factory=lambda **kw: conn, start=False)
        if before_pending:
            job.policy_check = guard
        with mock.patch.object(audit, 'attempt', wraps=audit.attempt) as attempt:
            result = job.run()
        if before_pending:
            attempt.assert_not_called()
        calls = [json.loads(line) for line in shell_log.read_text(encoding='utf-8').splitlines()][previous:]
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertEqual(calls, [{'method': method, 'dryRun': True}])
        self.assertEqual(len(self.calls()) - calls_before, 1, 'Only the repeated preflight dry run executes.')
        self.assertFalse(job.tool_started)
        self.assertEqual((owner['status'], owner['outcome']), ('refused', 'changed'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertEqual(owner['message'], message)
        self.assertEqual((result['state'], result['result']['status']), ('refused', 'refused'))
        self.assertFalse((self.bin / 'restored').exists())
        self.assertTrue(audit.finished)

    def test_shell_dump_dry_run_does_not_make_lost_consent_unknown(self):
        """P2: a completed dry run does not count as the reviewed dump tool."""
        self._shell_consent_refused_before_reviewed_tool('dump')

    def test_shell_dry_run_startup_failure_keeps_tool_started(self):
        """A reader failure after Popen cannot prove the dry-run child exited."""
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
        audit = self.audit('dump')
        child = mock.Mock(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        for pipe in (child.stdin, child.stdout, child.stderr):
            self.addCleanup(pipe.close)
        child.poll.return_value = None
        with mock.patch.object(lc.subprocess, 'Popen', return_value=child) as spawned, \
                mock.patch.object(lc.threading.Thread, 'start', side_effect=RuntimeError('Cannot start reader thread.')), \
                mock.patch.object(audit, 'attempt', wraps=audit.attempt) as attempt:
            job = lc.dump_job(CONNECTION, plan, True, plan['target'], audit,
                              factory=lambda **kw: self.conn, start=False)
            result = job.run()
        spawned.assert_called_once()
        child.wait.assert_not_called()
        attempt.assert_not_called()
        self.assertTrue(job.tool_started)
        self.assertEqual((result['state'], result['result']['status']), ('failed', 'failed'))
        self.assertEqual(result['error'], 'Cannot start reader thread.')
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertEqual((owner['status'], owner['outcome']), ('error', 'error'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertTrue(audit.finished)

    def test_shell_restore_dry_run_does_not_make_lost_consent_unknown(self):
        """P2b: a completed dry run does not count as the reviewed restore tool."""
        self._shell_consent_refused_before_reviewed_tool('restore')

    def test_shell_consent_lost_after_dry_run_before_pending_row_stays_refused(self):
        for operation in ('dump', 'restore'):
            with self.subTest(operation=operation):
                self._shell_consent_refused_before_reviewed_tool(operation, before_pending=True)

    def test_saved_policy_refusal_before_or_after_create_database(self):
        """P3: the same real saved-policy check is refused only before any tool."""
        self.make_picked_dump()
        tools = self.native_tools()
        for after_create in (False, True):
            with self.subTest(after_create=after_create):
                profile = dict(CONNECTION, id='saved', name='Target', type='production', read_only=False)
                options = dict(CONNECTION, profile_id='saved')
                safety = dbops.connection_safety(profile, options)
                target = self.target()
                target.schema_defaults = {}
                plan = lc.prepare_restore(target, options, self.output, tools=tools)
                self.assertIsNotNone(plan.get('create_database'))
                audit = self.audit(connection=options)
                original_invoke = lc._invoke
                executed = []

                def invoke(*args, **kwargs):
                    if not after_create:
                        profile['read_only'] = True
                    result = original_invoke(*args, **kwargs)
                    executed.append(self.calls()[-1])
                    profile['read_only'] = True
                    return result

                calls_before = len(self.calls())
                with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                        mock.patch.object(lc, '_invoke', side_effect=invoke):
                    job = lc.restore_job(options, plan, True, plan['target'], audit, safety=safety,
                                         factory=lambda **kw: target, start=False)
                    lc.bind_profile_policy(job, options, safety, lambda key: profile)
                    result = job.run()
                owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
                self.assertEqual(len(self.calls()) - calls_before, int(after_create))
                self.assertEqual(job.tool_started, after_create)
                self.assertEqual(owner['statements'], plan['commands'])
                self.assertFalse((self.bin / 'restored').exists())
                if after_create:
                    self.assertEqual(executed[0]['create_database_sql'], lc.TAG + plan['create_database'] + ';\n')
                    self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'))
                    self.assertEqual((result['state'], result['result']['status']), ('failed', 'unknown'))
                    self.assertIn('tool had started', owner['message'])
                    self.assertIn(job.partial_state, owner['message'])
                    self.assertEqual(owner['message'], result['error'])
                else:
                    self.assertEqual((owner['status'], owner['outcome']), ('refused', 'policy_changed'))
                    self.assertEqual((result['state'], result['result']['status']), ('refused', 'refused'))

    def test_profile_read_error_guarded_unknown_overrides_unsent_flag(self):
        from myflames.connection_groups import ProfileReadError

        self.make_dump()
        tools, target = self.native_tools(), self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        audit = self.audit()
        error = ProfileReadError('Guarded packet outcome could not be checked.')
        error.guarded_unknown = True
        calls_before = len(self.calls())
        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(lc, '_invoke', side_effect=error):
            job = lc.restore_job(CONNECTION, plan, True, plan['target'], audit,
                                 factory=lambda **kw: target, start=False)
            result = job.run()
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertFalse(job.tool_started)
        self.assertEqual(len(self.calls()), calls_before)
        self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertEqual((result['state'], result['result']['status']), ('failed', 'unknown'))

    def test_real_lifecycle_connection_preserves_unsent_consent_exception(self):
        """P4: production transport propagates the guard before resolving/spawning a client."""
        from myflames.connection_groups import ProfileReadError

        error = ProfileReadError('The topology changed after the review; nothing was sent.')
        conn = lc.LifecycleConnection(host='127.0.0.1', user='u', password='x', binary=str(self.bin / 'mysql'))
        conn._login_guard = mock.Mock(side_effect=error)
        conn._group_login_started = False
        with mock.patch.object(lc.subprocess, 'Popen') as spawned, \
                mock.patch('myflames.connector._run_bounded') as bounded:
            with self.assertRaises(ProfileReadError) as caught:
                with conn:
                    lc._BoundedConnection(conn).run(lc.TAG + 'SELECT 1')
        self.assertIs(caught.exception, error)
        spawned.assert_not_called()
        bounded.assert_not_called()
        self.assertFalse(conn._group_login_started)

    def test_group_consent_lost_before_pending_row_records_reviewed_refusal(self):
        """P7: the UI policy hook can refuse before audit.attempt exists."""
        from myflames.connection_groups import ProfileReadError

        self.make_dump()
        tools, target = self.native_tools(), self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        audit = self.audit()
        message = 'The topology changed after the review; nothing was sent. Review the change again.'

        def guard():
            raise ProfileReadError(message)

        calls_before = len(self.calls())
        job = lc.restore_job(dict(CONNECTION, _login_guard=guard), plan, True, plan['target'], audit,
                             factory=lambda **kw: target, start=False)
        job.policy_check = guard
        with mock.patch.object(audit, 'attempt', wraps=audit.attempt) as attempt:
            result = job.run()
        attempt.assert_not_called()
        rows = [row for row in self.store.audit_records() if row['operation'] == 'restore']
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['status'], rows[0]['outcome']), ('refused', 'changed'))
        self.assertEqual(rows[0]['statements'], plan['commands'])
        self.assertEqual(rows[0]['message'], message)
        self.assertEqual(result['error'], message)
        self.assertEqual((result['state'], result['result']['status']), ('refused', 'refused'))
        self.assertFalse(job.tool_started)
        self.assertEqual(len(self.calls()), calls_before)
        self.assertTrue(audit.finished)

    def test_restore_row_count_consent_refusal_keeps_unknown_audit(self):
        from myflames.connection_groups import ProfileReadError

        self.make_dump()
        tools, target = self.native_tools(), self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        audit = self.audit()
        original_run, original_invoke = target.run, lc._invoke
        sent, refused = [], []

        def invoke(*args, **kwargs):
            result = original_invoke(*args, **kwargs)
            sent.append(self.calls()[-1])
            return result

        def read(sql, *args, **kwargs):
            if sent and sql.startswith(lc.TAG + 'SELECT COUNT(*) FROM '):
                refused.append(sql)
                raise ProfileReadError('Group consent changed: ' + PASSWORD)
            return original_run(sql, *args, **kwargs)

        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(lc, '_invoke', side_effect=invoke), \
                mock.patch.object(target, 'run', side_effect=read):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], audit,
                                    factory=lambda **kw: target, start=False).run()
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertEqual(len(sent), 1)
        self.assertEqual(len(refused), 1)
        self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'), owner)
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertTrue(audit.finished)
        self.assertNotIn(PASSWORD, json.dumps(owner) + json.dumps(result))

    def test_picked_restore_old_manifest_warns_and_uses_server_defaults(self):
        self.make_picked_dump()
        manifest = self.update_dump()
        del manifest['schema_defaults']
        Path(self.output, lc.MANIFEST).write_text(json.dumps(manifest), encoding='utf-8')
        target = self.target()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.native_tools())
        self.assertEqual(plan['commands'][0], 'CREATE DATABASE `app`')
        self.assertTrue(any('server defaults' in w for w in plan['warnings']))

    def test_dump_records_defaults_for_selected_empty_databases(self):
        conn, tools = ReplayConnection(catalog=[]), self.native_tools()
        conn.schema_defaults['empty'] = {'character_set': 'latin1', 'collation': 'latin1_swedish_ci'}
        plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app', 'empty'], tools=tools)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: conn, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(result['result']['manifest']['schema_defaults'], conn.schema_defaults)
        reads = [sql for sql, flags in conn.calls if 'DEFAULT_CHARACTER_SET_NAME' in sql]
        self.assertEqual(reads, [lc.TAG + 'SELECT SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME '
                                'FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN (' +
                                lc.literal('app') + ',' + lc.literal('empty') + ')'])

    def test_picked_restore_refuses_invalid_charset_and_collation_metadata(self):
        self.make_picked_dump()
        target = self.target()
        target.schema_defaults = {}
        calls = len(self.calls())
        for key, label in (('character_set', 'character set'), ('collation', 'collation')):
            for value in ('utf8mb4`; DROP DATABASE valuable; --', '', 'a' * 65,
                          'utf8-mb4', 'utf8 mb4', 'utf8mb4\n', 'utf8é', None, 123, ['utf8mb4']):
                with self.subTest(key=key, value=value):
                    defaults = {'character_set': 'utf8mb4', 'collation': 'utf8mb4_0900_ai_ci'}
                    defaults[key] = value
                    self.update_dump(schema_defaults={'app': defaults})
                    with self.assertRaisesRegex(lc.Refused, 'invalid database ' + label + ' name'):
                        lc.prepare_restore(target, CONNECTION, self.output, tools=self.native_tools())
                    self.assertEqual(len(self.calls()), calls, 'invalid metadata never starts a write client')

    def test_picked_restore_accepts_charset_and_collation_name_boundaries(self):
        self.make_picked_dump()
        target = self.target()
        target.schema_defaults = {}
        for value in ('a', 'A9_' + 'x' * 61):
            with self.subTest(value=value):
                self.update_dump(schema_defaults={'app': {'character_set': value, 'collation': value}})
                plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.native_tools())
                self.assertEqual(plan['create_database'], 'CREATE DATABASE `app` DEFAULT CHARACTER SET ' +
                                 lc.ident(value) + ' COLLATE ' + lc.ident(value))

    def test_picked_restore_existing_database_needs_no_create(self):
        self.make_picked_dump()
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        self.assertIsNone(plan['create_database'])
        self.assertEqual(len(plan['commands']), 1)
        self.assertEqual(next(c for c in plan['checks'] if c['check'] == 'target_schema')['reason'],
                         'Database app exists on this server.')
        self.assertFalse(any('server defaults' in w for w in plan['warnings']))

    def test_picked_restore_creation_and_scan_are_bound_before_writes(self):
        self.make_picked_dump()
        target, tools = self.target(), self.native_tools()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        extra = {'manifest': plan['manifest_hash'], 'create_database': plan['create_database'],
                 'sql_scan': plan['sql_scan']}
        self.assertEqual(plan['binding'], lc._plan_binding(plan, extra))
        for key in ('create_database', 'sql_scan'):
            changed = dict(extra)
            changed[key] = None
            self.assertNotEqual(plan['binding'], lc._plan_binding(plan, changed))
        # A database appearing after review requires a new review. Never
        # silently skip a reviewed CREATE, or substitute IF NOT EXISTS.
        target.schema_defaults = self.conn.schema_defaults
        calls = len(self.calls())
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertEqual(len(self.calls()), calls)

    def test_picked_restore_review_failure_blocks_database_creation(self):
        self.make_picked_dump()
        target, tools = self.target(), self.native_tools()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        def refuse_review():
            raise lc.Refused('Review expired; nothing was sent.')
        calls = len(self.calls())
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            job = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                 factory=lambda **kw: target, start=False)
            job.review_consumer = refuse_review
            result = job.run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertEqual(len(self.calls()), calls)

    def test_picked_restore_remaps_to_new_database(self):
        self.make_picked_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, schema='new_app', tools=tools)
        self.assertTrue(plan['remap_allowed'])
        self.assertIn('no CREATE DATABASE', plan['remap_reason'])
        self.assertTrue(plan['commands'][0].startswith('CREATE DATABASE `new_app`'))
        self.assertEqual(plan['target'], '127.0.0.1:3306/new_app')
        # Return the actual remapped catalog for verification, rather than
        # treating a successful client exit as proof of restored objects.
        target.restored_marker = None
        invoke = lc._invoke
        def load(*args, **kwargs):
            value = invoke(*args, **kwargs)
            if kwargs.get('input_file'):
                target.catalog = [['new_app'] + CATALOG[0][1:]]
            return value
        with mock.patch.object(lc, 'detect_tools', return_value=tools), mock.patch.object(lc, '_invoke', side_effect=load):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['result']['status'], 'completed', result)
        self.assertIn('--database=new_app', self.calls()[-1]['argv'])

    def test_picked_restore_refuses_content_that_cannot_remap(self):
        self.make_picked_dump()
        for sql, reason in [('USE app;\nCREATE TABLE t(id INT);', 'USE'),
                            ('cReAtE dAtAbAsE app;\n', 'CREATE DATABASE'),
                            ('CREATE SCHEMA app;\n', 'CREATE SCHEMA'),
                            ('CREATE VIEW v AS SELECT * FROM `aPp`.t;', 'names app'),
                            ('CREATE VIEW v AS SELECT * FROM app.t;', 'names app'),
                            ('DELIMITER //\nUSE other//\nDELIMITER ;\nCREATE TABLE t(a int);', 'USE'),
                            ('CREATE TABLE t(a int);\nINSERT INTO other.t VALUES (1);', 'qualified reference'),
                            ('INSERT INTO `other`.`t` VALUES (1);', 'qualified reference'),
                            ('INSERT INTO `123`.`t` VALUES (1);', 'qualified reference')]:
            with self.subTest(reason=reason):
                self.update_dump(sql=sql)
                plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
                self.assertFalse(plan['remap_allowed'])
                self.assertIn(reason, plan['remap_reason'])
                with self.assertRaisesRegex(lc.Refused, re.escape(plan['remap_reason'])):
                    lc.prepare_restore(self.target(), CONNECTION, self.output, schema='new_app', tools=self.native_tools())

    def test_whole_database_restore_keeps_own_databases(self):
        self.make_dump()
        with mock.patch.object(lc, '_sql_schema_scan', wraps=lc._sql_schema_scan) as scan:
            plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        scan.assert_not_called()  # Scope alone refuses remapping; avoid an unnecessary full scan.
        self.assertFalse(plan['remap_allowed'])
        self.assertEqual(plan['remap_reason'], 'This dump creates its own databases (CREATE DATABASE and USE), '
                                              'so it restores into them; choose As in the dump.')
        self.assertIsNone(plan['create_database'])
        with self.assertRaisesRegex(lc.Refused, re.escape(plan['remap_reason'])):
            lc.prepare_restore(self.target(), CONNECTION, self.output, schema='new_app', tools=self.native_tools())

    def test_restore_failure_guidance_follows_load_marker_for_sql_and_shell(self):
        for shell in (False, True):
            self.output = str(self.root / ('failure-shell-' + str(shell)))
            self.make_dump(shell=shell)
            tools = self.tools if shell else self.native_tools()
            for mode, started in (('fail', False), ('fail_after_marker', True)):
                with self.subTest(shell=shell, mode=mode):
                    target = self.target()
                    plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
                    (self.bin / 'mode').write_text(mode)
                    # Set mode after rebuild so Shell dryRun succeeds, and
                    # failure occurs in the actual load client.
                    def set_mode():
                        (self.bin / 'mode').write_text(mode)
                    (self.bin / 'mode').unlink()
                    with mock.patch.object(lc, 'detect_tools', return_value=tools):
                        job = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                             factory=lambda **kw: target, start=False)
                        job.review_consumer = set_mode
                        result = job.run()
                    (self.bin / 'mode').unlink()
                    self.assertEqual(result['state'], 'failed', result)
                    self.assertIn('failure', result['error'])
                    partial = result['result']['partial_state']
                    if started:
                        self.assertTrue(partial.startswith('Part of the dump may be loaded'), partial)
                    else:
                        self.assertEqual(partial, 'Nothing was loaded: the client stopped before running any statement.')

    def dump_info_reply(self):
        from myflames import ui
        self.assertIn('/api/lifecycle/dump-info', ui._LIFECYCLE_PATHS)
        self.assertNotIn('/api/lifecycle/dump-info', ui._LIFECYCLE_READ_PATHS)
        self.assertNotIn('/api/lifecycle/dump-info', ui._CONNECTION_PATHS)
        self.assertNotIn('/api/lifecycle/dump-info', ui._WRITE_PATHS)
        with mock.patch.object(lc, '_connect', side_effect=AssertionError('dump-info must not connect')), \
                mock.patch.object(self.store, 'connection_with_saved_password',
                                  side_effect=AssertionError('folder facts must not read saved passwords')):
            return ui.api_response('/api/lifecycle/dump-info', {'directory': self.output},
                                   types.SimpleNamespace(store=self.store))

    def test_dump_info_whole_database_matches_restore_preflight(self):
        self.make_dump()
        reply = self.dump_info_reply()
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        self.assertEqual(reply['schema_version'], 'lifecycle-dump-info-1.0')
        self.assertEqual(reply['tool']['name'], 'mysqldump')
        self.assertEqual(reply['engine'], 'mysql')
        self.assertEqual(reply['scope'], {'schemas': ['app'], 'tables': []})
        self.assertFalse(reply['structure_only'])
        self.assertFalse(reply['remap_allowed'])
        self.assertIn('creates its own databases', reply['remap_reason'])
        self.assertEqual((reply['remap_allowed'], reply['remap_reason']),
                         (plan['remap_allowed'], plan['remap_reason']))
        with self.assertRaisesRegex(lc.Refused, 'creates its own databases'):
            lc.prepare_restore(self.target(), CONNECTION, self.output, schema='new_app', tools=self.native_tools())

    def test_dump_info_picked_sql_scans_same_bytes_as_restore(self):
        self.make_picked_dump()
        for sql, allowed in [('CREATE TABLE t(id INT);', True), ('USE app; CREATE TABLE t(id INT);', False)]:
            with self.subTest(sql=sql):
                self.update_dump(sql=sql, options={'structure_only': True})
                before = self.calls()
                reply = self.dump_info_reply()
                self.assertEqual(self.calls(), before, 'folder facts launch no client tool')
                plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
                self.assertIs(reply['remap_allowed'], allowed)
                self.assertTrue(reply['structure_only'])
                self.assertEqual((reply['remap_allowed'], reply['remap_reason']),
                                 (plan['remap_allowed'], plan['remap_reason']))
                if allowed:
                    remapped = lc.prepare_restore(self.target(), CONNECTION, self.output,
                                                  schema='new_app', tools=self.native_tools())
                    self.assertTrue(remapped['remap_allowed'])
                else:
                    self.assertIn('USE', reply['remap_reason'])
                    with self.assertRaisesRegex(lc.Refused, 'USE'):
                        lc.prepare_restore(self.target(), CONNECTION, self.output,
                                           schema='new_app', tools=self.native_tools())

    def test_dump_info_shell_single_schema_tables_matches_restore(self):
        self.make_dump(shell=True)
        self.update_dump(scope={'schemas': ['app'], 'tables': ['t']})
        reply = self.dump_info_reply()
        self.assertEqual(reply['tool']['name'], 'mysqlsh')
        self.assertTrue(reply['remap_allowed'])
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, schema='new_app', tools=self.tools)
        self.assertEqual(reply['remap_reason'], plan['remap_reason'])

    def test_dump_info_mariadb_dump(self):
        self.make_dump(engine='mariadb')
        reply = self.dump_info_reply()
        self.assertEqual(reply['tool']['name'], 'mariadb-dump')
        self.assertEqual(reply['engine'], 'mariadb')
        self.assertFalse(reply['remap_allowed'])

    def test_dump_info_missing_manifest_is_typed_refusal(self):
        Path(self.output).mkdir()
        with self.assertRaisesRegex(lc.Refused, 'manifest.*missing.*completed dump folder'):
            self.dump_info_reply()

    def test_dump_info_large_picked_sql_defers_remap_scan_to_restore(self):
        self.make_picked_dump()
        self.update_dump(sql='CREATE TABLE t(id INT);')
        reason = ('This dump is large; whether it can load into another database is decided '
                  'when you review the restore.')
        with mock.patch.object(lc, 'DUMP_INFO_SCAN_BYTES', 8), \
                mock.patch.object(lc, '_sql_schema_scan', side_effect=AssertionError('folder pick scanned large SQL')):
            reply = self.dump_info_reply()
        self.assertIsNone(reply['remap_allowed'])
        self.assertEqual(reply['remap_reason'], reason)
        # The advisory cap does not weaken the authoritative restore review.
        with mock.patch.object(lc, 'DUMP_INFO_SCAN_BYTES', 8):
            plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        self.assertTrue(plan['remap_allowed'])
        with mock.patch.object(lc, 'MAX_RESTORE_BYTES', 8):
            with self.assertRaisesRegex(lc.Refused, 'byte limit'):
                lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())

    def test_dump_info_limits_tool_version_length(self):
        self.make_picked_dump()
        manifest = lc.read_manifest(self.output)
        self.update_dump(tool=dict(manifest['tool'], version='v' * 65))
        self.assertEqual(self.dump_info_reply()['tool']['version'], 'v' * 64)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'mkfifo') and hasattr(os, 'O_NONBLOCK'),
                         'requires POSIX nonblocking FIFOs')
    def test_dump_info_and_restore_refuse_fifo_inputs_without_waiting_for_writer(self):
        self.make_picked_dump()
        for name in ('dump.sql', lc.MANIFEST):
            path = Path(self.output, name)
            original = path.read_bytes()
            path.unlink()
            os.mkfifo(str(path), 0o600)
            try:
                for operation in ('dump_info', 'prepare_restore'):
                    with self.subTest(file=name, operation=operation):
                        errors = []
                        def read_input():
                            try:
                                if operation == 'dump_info':
                                    lc.dump_info(self.output)
                                else:
                                    lc.prepare_restore(self.target(), CONNECTION, self.output,
                                                       tools=self.native_tools())
                            except BaseException as exc:
                                errors.append(exc)
                        worker = threading.Thread(target=read_input)
                        worker.daemon = True
                        worker.start()
                        worker.join(2)
                        blocked = worker.is_alive()
                        if blocked:
                            # Unblock a regressed blocking open before reporting
                            # failure; never leave a reader behind in the suite.
                            writer = os.open(str(path), os.O_WRONLY | os.O_NONBLOCK)
                            os.close(writer)
                            worker.join(2)
                        self.assertFalse(worker.is_alive(), 'FIFO reader did not stop after cleanup')
                        self.assertFalse(blocked, 'Reading a FIFO waited for a writer')
                        self.assertEqual(len(errors), 1, errors)
                        self.assertIsInstance(errors[0], lc.Refused)
            finally:
                path.unlink()
                path.write_bytes(original)

    def test_dump_info_and_restore_refuse_directory_or_missing_sql(self):
        self.make_picked_dump()
        path = Path(self.output, 'dump.sql')
        original = path.read_bytes()
        for kind in ('directory', 'missing'):
            path.unlink()
            if kind == 'directory':
                path.mkdir()
            try:
                with self.subTest(kind=kind), self.assertRaises(lc.Refused):
                    self.dump_info_reply()
                with self.subTest(kind=kind), self.assertRaises(lc.Refused):
                    lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
            finally:
                if kind == 'directory':
                    path.rmdir()
                path.write_bytes(original)

    def test_dump_info_size_mismatch_refuses_before_sql_scan(self):
        self.make_picked_dump()
        path = Path(self.output, 'dump.sql')
        path.write_bytes(path.read_bytes() + b'-- changed size')
        with mock.patch.object(lc, '_sql_schema_scan', side_effect=AssertionError('changed SQL was scanned')):
            with self.assertRaisesRegex(lc.Refused, 'no longer matches the dump manifest'):
                self.dump_info_reply()

    def test_restore_size_mismatch_refuses_before_sql_read_or_scan(self):
        self.make_picked_dump()
        path = Path(self.output, 'dump.sql')
        path.write_bytes(path.read_bytes() + b'-- changed size')
        inode = path.stat().st_ino
        fdopen = lc.os.fdopen
        def checked_fdopen(fd, *args, **kwargs):
            if lc.os.fstat(fd).st_ino == inode:
                raise AssertionError('changed SQL was opened for reading')
            return fdopen(fd, *args, **kwargs)
        with mock.patch.object(lc.os, 'fdopen', side_effect=checked_fdopen), \
                mock.patch.object(lc, '_sql_schema_scan', side_effect=AssertionError('changed SQL was scanned')):
            with self.assertRaises(lc.Refused):
                lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())

    def test_reviewed_copy_size_mismatch_refuses_before_read(self):
        manifest = self.make_picked_dump()
        record = next(record for record in manifest['files'] if record['path'] == 'dump.sql')
        path = Path(self.output, 'dump.sql')
        path.write_bytes(path.read_bytes() + b'-- changed size')
        job = mock.Mock()
        with mock.patch.object(lc.os, 'fdopen', side_effect=AssertionError('changed SQL was read')):
            with self.assertRaises(lc.Refused):
                lc._copy_reviewed_file(self.output, record, io.BytesIO(), job)

    def test_dump_info_scan_oserror_is_typed_refusal(self):
        self.make_picked_dump()
        with mock.patch.object(lc, '_sql_schema_scan', side_effect=PermissionError('permission denied')):
            with self.assertRaisesRegex(lc.Refused, 'completed dump folder'):
                self.dump_info_reply()

    def test_dump_info_refuses_manifest_traversal_without_opening_named_file(self):
        self.make_dump()
        manifest = lc.read_manifest(self.output)
        manifest['files'][0]['path'] = '../outside.sql'
        self.update_dump(files=manifest['files'])
        with mock.patch('builtins.open', wraps=open) as opened:
            with self.assertRaisesRegex(lc.Refused, 'unsafe relative file path'):
                self.dump_info_reply()
        self.assertFalse(any(str(call[0][0]).endswith('outside.sql') for call in opened.call_args_list))
        with self.assertRaisesRegex(lc.Refused, 'unsafe relative file path'):
            lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())

    def test_dump_info_refuses_symlinked_or_changed_sql_and_leaves_limits_to_restore(self):
        self.make_picked_dump()
        sql = Path(self.output, 'dump.sql')
        original = sql.read_bytes()
        outside = self.root / 'outside.sql'
        outside.write_bytes(original)
        sql.unlink()
        sql.symlink_to(outside)
        with self.assertRaisesRegex(lc.Refused, 'no longer matches the dump manifest .*a link'):
            self.dump_info_reply()
        sql.unlink()
        sql.write_bytes(original + b'-- changed')
        with self.assertRaisesRegex(lc.Refused, 'no longer matches the dump manifest'):
            self.dump_info_reply()
        sql.write_bytes(original)
        # A folder pick reads the manifest, not every file's checksum; the
        # preflight checks every file and its limits before any restore.
        with mock.patch.object(lc, '_file_records', side_effect=AssertionError('folder facts hashed every file')):
            self.assertTrue(self.dump_info_reply()['remap_allowed'])
        with mock.patch.object(lc, 'MAX_RESTORE_BYTES', len(original) - 1):
            with self.assertRaisesRegex(lc.Refused, 'byte limit'):
                lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())

    def test_dump_info_and_restore_share_folder_normalization(self):
        self.make_picked_dump()
        alias = self.root / 'dump-alias'
        alias.symlink_to(self.output, target_is_directory=True)
        self.output = str(alias / '..' / 'dump-alias')
        reply = self.dump_info_reply()
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        self.assertEqual(plan['request']['directory'], str(self.root / 'backup'))
        self.assertEqual((reply['remap_allowed'], reply['remap_reason']),
                         (plan['remap_allowed'], plan['remap_reason']))

    def test_dump_info_unreadable_folder_is_typed_refusal(self):
        with mock.patch.object(lc, '_read_manifest_value', side_effect=PermissionError('permission denied')):
            with self.assertRaisesRegex(lc.Refused, 'check folder permissions.*completed dump'):
                self.dump_info_reply()

    def test_dump_info_invalid_metadata_is_typed_refusal(self):
        self.make_dump()
        manifest = lc.read_manifest(self.output)
        for change in ({'scope': None}, {'scope': {'schemas': 'app', 'tables': []}},
                       {'tool': []}, {'source': []}, {'options': {'structure_only': 'false'}}):
            with self.subTest(change=change):
                self.update_dump(**dict(manifest, **change))
                with self.assertRaisesRegex(lc.Refused, 'invalid.*choose a completed dump folder'):
                    self.dump_info_reply()
        self.update_dump(**manifest)
        path = Path(self.output, lc.MANIFEST)
        path.write_text('{bad json')
        with self.assertRaisesRegex(lc.Refused, 'Cannot read.*completed dump'):
            self.dump_info_reply()

    def test_restore_prepare_endpoint_exposes_remap_fields_before_start(self):
        from myflames import ui
        self.make_picked_dump()
        target = self.target()
        workspace = types.SimpleNamespace(store=self.store, lifecycle=lc.LifecycleJobs())
        self.addCleanup(workspace.lifecycle.close)
        payload = {'connection': CONNECTION, 'operation': 'restore', 'directory': self.output}
        with mock.patch.object(lc, 'LifecycleConnection', return_value=target):
            for sql, allowed in [('CREATE TABLE t(id INT);', True), ('USE app;', False)]:
                self.update_dump(sql=sql)
                reply = ui.api_response('/api/lifecycle/prepare', payload, workspace)
                self.assertIs(reply['remap_allowed'], allowed)
                self.assertIsInstance(reply['remap_reason'], str)
                self.assertTrue(reply['review_token'])
        self.assertFalse((self.bin / 'restored').exists(), 'prepare is read-only')

    def test_restore_failure_guidance_records_successful_database_creation(self):
        self.make_picked_dump()
        tools = self.native_tools()
        for create_succeeds in (False, True):
            with self.subTest(create_succeeds=create_succeeds):
                target = self.target()
                target.schema_defaults = {}
                plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
                invoke = lc._invoke
                def fail_load(*args, **kwargs):
                    value = invoke(*args, **kwargs)
                    if create_succeeds and not kwargs.get('input_file'):
                        (self.bin / 'mode').write_text('fail')
                    return value
                calls = len(self.calls())
                with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                        mock.patch.object(lc, '_invoke', side_effect=fail_load):
                    job = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                         factory=lambda **kw: target, start=False)
                    if not create_succeeds:
                        job.review_consumer = lambda: (self.bin / 'mode').write_text('fail')
                    result = job.run()
                (self.bin / 'mode').unlink()
                self.assertEqual(result['state'], 'failed', result)
                self.assertEqual(len(self.calls()) - calls, 2 if create_succeeds else 1)
                if create_succeeds:
                    self.assertEqual(result['result']['partial_state'],
                        'Database app was created, but nothing was loaded into it: '
                        'the load client stopped before running any statement.')
                    self.assertEqual(self.calls()[-2]['create_database_sql'], lc.TAG + plan['create_database'] + ';\n')
                else:
                    self.assertEqual(result['result']['partial_state'],
                                     'Nothing was loaded: the client stopped before running any statement.')
                self.assertFalse((self.bin / 'restored').exists())

    def test_restore_preflight_failure_does_not_claim_partial_data(self):
        self.make_dump(shell=True)
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        (self.bin / 'mode').write_text('fail')
        result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'failed', result)
        self.assertEqual(result['result']['partial_state'],
                         'Nothing was loaded: the client stopped before running any statement.')
        self.assertFalse((self.bin / 'restored').exists())

    def test_picked_restore_scans_chunk_boundaries_against_reviewed_hash(self):
        self.make_picked_dump()
        for suffix, key in [('cReAtE' + ' ' * (2 * 1024 * 1024) + 'DaTaBaSe app;', 'create_database'),
                            (';\nUsE app;', 'use'), ('`aPp`.t;', 'qualified_source')]:
            with self.subTest(key=key):
                sql = 'x' * (1024 * 1024 - 5) + ';\n' + suffix
                self.update_dump(sql=sql)
                plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
                self.assertTrue(plan['sql_scan'][key])
                self.assertFalse(plan['remap_allowed'])
        # A raced input must match the reviewed record during scanning too.
        manifest = lc.read_manifest(self.output)
        Path(self.output, 'dump.sql').write_text('CREATE TABLE different(id INT);')
        with self.assertRaises(lc.Refused):
            lc._sql_schema_scan(self.output, manifest['files'][0], 'app')

    def test_picked_restore_scan_handles_comments_and_data_without_rewriting(self):
        self.make_picked_dump()
        cases = [('-- header\n/* comment */ uSe app;', 'use'),
                 ('CREATE /* ordinary comment */ DATABASE app;', 'create_database'),
                 ('/*!50000 USE app */;', 'use'),
                 ('/*M!100100 USE app */;', 'use'),
                 ('CREATE VIEW v AS SELECT * FROM `app` /* gap */ . `t`;', 'qualified_source')]
        for sql, key in cases:
            with self.subTest(sql=sql):
                self.update_dump(sql=sql)
                plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
                self.assertTrue(plan['sql_scan'][key])
                self.assertFalse(plan['remap_allowed'])
        sql = ("-- USE app; CREATE DATABASE app; `app`.t\n"
               "/* CREATE SCHEMA app; */\n"
               "CREATE TABLE t(note TEXT);\n"
               "INSERT INTO t VALUES ('USE app; CREATE DATABASE app; `app`.t'), ('it\\'s fine');\n")
        self.update_dump(sql=sql)
        target = self.target()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.native_tools())
        self.assertTrue(plan['remap_allowed'])
        self.assertTrue(plan['create_database'])
        self.assertFalse(any(plan['sql_scan'].values()))
        self.assertEqual(Path(self.output, 'dump.sql').read_text(), sql)

    def test_picked_restore_scan_quotes_schema_names_and_handles_unicode_boundaries(self):
        self.make_picked_dump()
        for schema in ('a`pp', 'sãles', 'app space'):
            with self.subTest(schema=schema):
                sql = 'x' * (1024 * 1024 - 3) + ';\nSELECT * FROM ' + lc.ident(schema) + '.t;'
                manifest = self.update_dump(sql=sql, scope={'schemas': [schema], 'tables': ['t']})
                scan = lc._sql_schema_scan(self.output, manifest['files'][0], schema)
                self.assertTrue(scan['qualified_source'])

    def test_picked_restore_scan_tracks_custom_delimiters_and_reset(self):
        self.make_picked_dump()
        for delimiter in ('//', '$$', ';;', 'long_delimiter'):
            with self.subTest(delimiter=delimiter):
                routine = ("DELIMITER %s\nCREATE PROCEDURE p() BEGIN SELECT 'USE other; `other`.`t`'; "
                           "SELECT 1.25; END%s\n" % (delimiter, delimiter))
                for suffix in ('USE other' + delimiter + '\n', 'DELIMITER ;\nUSE other;\n'):
                    manifest = self.update_dump(sql=routine + suffix)
                    scan = lc._sql_schema_scan(self.output, manifest['files'][0], 'app')
                    self.assertTrue(scan['use'], scan)
                    self.assertFalse(scan['qualified_other'], scan)
                manifest = self.update_dump(sql=routine + 'DELIMITER ;\nCREATE TABLE t(a int);')
                scan = lc._sql_schema_scan(self.output, manifest['files'][0], 'app')
                self.assertFalse(any(scan.values()), scan)

    def test_picked_restore_and_folder_facts_refuse_hardcoded_target_qualifiers(self):
        self.make_picked_dump()
        for qualifier in ('new_app', 'NEW_APP'):
            with self.subTest(qualifier=qualifier):
                self.update_dump(sql='INSERT INTO `%s`.`t` VALUES (1);' % qualifier)
                reply = self.dump_info_reply()
                plan = lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
                self.assertFalse(reply['remap_allowed'])
                self.assertEqual(reply['remap_reason'], plan['remap_reason'])
                self.assertFalse(plan['remap_allowed'])
                with self.assertRaisesRegex(lc.Refused, re.escape(reply['remap_reason'])):
                    lc.prepare_restore(self.target(), CONNECTION, self.output,
                                       schema='new_app', tools=self.native_tools())

    def test_picked_restore_scan_handles_quoted_and_same_line_delimiter_commands(self):
        self.make_picked_dump()
        for command in ("DELIMITER '//'", 'DELIMITER "//"', 'DELIMITER `//`'):
            sql = 'SELECT 1;' + command + '\nSELECT 2//\nUSE other//\n'
            with self.subTest(command=command):
                manifest = self.update_dump(sql=sql)
                scan = lc._sql_schema_scan(self.output, manifest['files'][0], 'app')
                self.assertTrue(scan['use'], scan)

    def test_picked_restore_scan_refuses_unsupported_delimiter_arguments(self):
        self.make_picked_dump()
        for delimiter in ('x' * 16, '\\x', "'//", 'two words', 'é'):
            with self.subTest(delimiter=delimiter):
                manifest = self.update_dump(sql='DELIMITER ' + delimiter + '\nSELECT 1;\n')
                with self.assertRaisesRegex(lc.Refused, 'DELIMITER command that cannot be scanned safely'):
                    lc._sql_schema_scan(self.output, manifest['files'][0], 'app')

    def test_picked_shell_restore_remapping_has_no_extra_create(self):
        self.make_dump(shell=True)
        self.update_dump(scope={'schemas': ['app'], 'tables': ['t']})
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, schema='other', tools=self.tools)
        self.assertTrue(plan['remap_allowed'])
        self.assertIn('Shell table dumps', plan['remap_reason'])
        self.assertIsNone(plan['create_database'])
        self.assertEqual(plan['sql_scan'], {})
        self.assertEqual(len(plan['commands']), 1)
        self.assertIn('"schema": "other"', plan['commands'][0])

    def test_picked_restore_scan_keeps_lexer_state_across_every_byte_boundary(self):
        self.make_picked_dump()
        original = lc._copy_reviewed_file
        def fragment_copy(directory, record, output, job):
            class Fragments(object):
                def write(self, chunk):
                    for byte in chunk:
                        output.write(bytes([byte]))
            return original(directory, record, Fragments(), job)
        for sql, source, key in [('CREATE/* comment */DATABASE app;', 'app', 'create_database'),
                                 ('/*M!100100 USE app */;', 'app', 'use'),
                                 ('-- comment\n/*!50000 USE app */;', 'app', 'use'),
                                 ('SELECT * FROM `sãles` /* gap */ . t;', 'sãles', 'qualified_source'),
                                 ('SELECT * FROM `a``pp`.t;', 'a`pp', 'qualified_source'),
                                 ('DELIMITER //\nUSE other//\nDELIMITER ;\n', 'app', 'use'),
                                 ('DELIMITER $$\nSELECT 1$$\nUSE other$$\n', 'app', 'use'),
                                 ('INSERT INTO `other` /* gap */ . `t` VALUES (1);', 'app', 'qualified_other'),
                                 ('INSERT INTO other.t VALUES (1);', 'app', 'qualified_other'),
                                 ('INSERT INTO `123`.`t` VALUES (1);', 'app', 'qualified_other'),
                                 ("INSERT INTO t VALUES ('it\\'s `app`.t; USE app;');", 'app', None)]:
            with self.subTest(sql=sql):
                manifest = self.update_dump(sql=sql)
                with mock.patch.object(lc, '_copy_reviewed_file', side_effect=fragment_copy):
                    scan = lc._sql_schema_scan(self.output, manifest['files'][0], source)
                self.assertTrue(scan[key] if key else not any(scan.values()), scan)

    def test_restore_row_mismatch_is_failed_verification(self):
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        target.row_count = 99
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['result']['status'], 'verification_failed')
        self.assertEqual(self.store.audit_records()[0]['status'], 'error')

    def test_restore_tampered_file_and_partial_manifest_refused(self):
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        with Path(self.output, 'dump.sql').open('a') as handle:
            handle.write('DROP DATABASE unexpected;')
        with self.assertRaises(lc.Refused):
            lc.read_manifest(self.output)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
        self.assertNotEqual(result['state'], 'done')
        self.assertFalse((self.bin/'restored').exists())
        data = json.loads(Path(self.output, lc.MANIFEST).read_text(encoding="utf-8"))
        data['complete'] = False
        Path(self.output, lc.MANIFEST).write_text(json.dumps(data))
        with self.assertRaises(lc.Refused):
            lc.prepare_restore(target, CONNECTION, self.output, tools=tools)

    def test_shell_restore_local_infile_duplicates_cross_engine_and_progress(self):
        self.make_dump(shell=True)
        target = self.target()
        target.variables['local_infile'] = 'OFF'
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        self.assertFalse(plan['ready'])
        target.variables['local_infile'] = 'ON'
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        self.assertIn('progressFile', plan['commands'][0])
        self.assertNotEqual(plan['request']['progress_file'], '')
        result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(), factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertTrue(Path(plan['request']['progress_file']).exists())
        lc.read_manifest(self.output)  # resume state did not invalidate immutable backup
        again = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools, existing_objects='ignore')
        self.assertFalse(again['ready'])
        resumed = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools, existing_objects='ignore', resume=True)
        self.assertTrue(resumed['ready'])
        target.variables = server_variables('mariadb', identity='recipient')
        rejected = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools, existing_objects='drop', resume=True)
        self.assertFalse(rejected['ready'])

    def test_logs_audit_and_snapshot_redact_echoed_secrets(self):
        (self.bin/'mode').write_text('echo')
        unused, result = self.make_dump()
        text = json.dumps(result) + json.dumps(self.store.audit_records())
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn('unknown-secret', text)
        self.assertIn('[redacted]', text)

    def test_job_log_redacts_framed_failing_statement_block_across_lines(self):
        probe_stderr = (
            "--------------\n"
            "CREATE DEFINER=`admin`@`%` PROCEDURE `provision_app`()\n"
            "BEGIN\n"
            "  CREATE OR REPLACE USER 'app'@'10.%'\n"
            "    IDENTIFIED VIA unix_socket\n"
            "    OR mysql_native_password\n"
            "    USING '*h4sh6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9';\n"
            "  CREATE OR REPLACE USER 'report'@'%' IDENTIFIED VIA ed25519\n"
            "    USING 's3cr3tZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY';\n"
            "  ALTER USER 'legacy'@'%' IDENTIFIED BY\n"
            "    'pl41n-control';\n"
            "  ALTER USER 'inline'@'%'\n"
            "    IDENTIFIED BY 's3cr3t-inline';\n"
            "END\n"
            "--------------\n"
            "\n"
            "ERROR 1227 (42000) at line 31: Access denied; you need (at least one of) the SUPER, SET USER privilege(s) for this operation\n"
        )
        script = self.tool_script(
            'import sys\n'
            'sys.stderr.write(%r)\n'
            'sys.stderr.flush()\n'
            'sys.exit(1)\n' % probe_stderr,
            name='mariadb',
        )
        # Exercise real pipe draining (process_tool -> drain -> emit) and confirm one _safe() call covers the whole block.
        safe_inputs = []
        orig_safe = lc._safe
        def spy_safe(value, passwords=(), *, prose=False):
            if isinstance(value, str):
                safe_inputs.append(value)
            return orig_safe(value, passwords, prose=prose)

        job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        with mock.patch.object(lc, '_safe', side_effect=spy_safe):
            with self.assertRaises(lc.LifecycleError):
                job.process_tool([script], lc._clean_env(str(self.root)))
        events = [e['text'] for e in job.snapshot()['events']]
        self.assertEqual(len(events), 16)
        self.assertEqual(events[0], '--------------')
        self.assertEqual(events[14], '--------------')
        self.assertTrue(events[15].startswith('ERROR 1227 (42000) at line 31:'))
        self.assertTrue(any('provision_app' in line for line in events))
        for secret in ('h4sh', 's3cr3t', 'pl41n-control', 'conn-pw'):
            self.assertFalse(any(secret in line for line in events), (secret, events))
        self.assertGreaterEqual(sum(line.count('[redacted]') for line in events), 4)
        self.assertTrue(any(
            text.startswith('--------------\n') and text.endswith('\n--------------')
            for text in safe_inputs
        ), safe_inputs)

        # Also check direct emit() calls matching the probe harness.
        direct = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        for line in probe_stderr.replace('\r\n', '\n').split('\n'):
            if line:
                direct.emit(line, 'stderr')
        direct_events = [e['text'] for e in direct.snapshot()['events']]
        self.assertEqual(len(direct_events), 16)
        for secret in ('h4sh', 's3cr3t', 'pl41n-control', 'conn-pw'):
            self.assertFalse(any(secret in line for line in direct_events), (secret, direct_events))

    def test_job_log_flushes_unclosed_echo_block_redacted_at_stream_end(self):
        unclosed = (
            "--------------\n"
            "CREATE PROCEDURE `p`()\n"
            "BEGIN\n"
            "  CREATE USER 'app'@'%' IDENTIFIED VIA mysql_native_password\n"
            "    USING '*h4shUnclosedBlockValue';\n"
            "  ALTER USER 'legacy'@'%' IDENTIFIED BY\n"
            "    'unclosed-s3cr3t';\n"
        )
        script = self.tool_script(
            'import sys\n'
            'sys.stderr.write(%r)\n'
            'sys.stderr.flush()\n'
            'sys.exit(1)\n' % unclosed,
            name='mariadb',
        )
        job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        with self.assertRaises(lc.LifecycleError):
            job.process_tool([script], lc._clean_env(str(self.root)))
        events = [e['text'] for e in job.snapshot()['events']]
        self.assertEqual(len(events), 7)
        self.assertEqual(events[0], '--------------')
        for secret in ('h4shUnclosedBlockValue', 'unclosed-s3cr3t'):
            self.assertFalse(any(secret in line for line in events), (secret, events))
        self.assertGreaterEqual(sum(line.count('[redacted]') for line in events), 2)

        # While still open before stream/job end, buffered lines are not emitted unredacted;
        # finishing the job flushes them redacted.
        def work(j):
            for line in unclosed.splitlines():
                j.emit(line, 'stderr')
            self.assertEqual(j.snapshot()['events'], [])
            return {'status': 'ok', 'verification': []}

        direct_job = lc.LifecycleJob('restore', work, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        snap = direct_job.run()
        direct_events = [e['text'] for e in snap['events']]
        self.assertEqual(len(direct_events), 7)
        for secret in ('h4shUnclosedBlockValue', 'unclosed-s3cr3t'):
            self.assertFalse(any(secret in line for line in direct_events), (secret, direct_events))
        self.assertGreaterEqual(sum(line.count('[redacted]') for line in direct_events), 2)

    def test_job_log_flushes_huge_echo_block_at_line_and_byte_bounds(self):
        # Line-count bound flushes the buffered prefix redacted, emits one
        # truncation line, drops the rest of the block (including any split
        # credential past the bound), and resumes on closing border + ERROR <n>.
        line_job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        line_job.emit('--------------', 'stderr')
        line_job.emit("ALTER USER 'a'@'%' IDENTIFIED BY", 'stderr')
        line_job.emit("  'bound-line-s3cr3t';", 'stderr')
        for idx in range(lc._ECHO_MAX_LINES - 3):
            line_job.emit('SELECT %d;' % idx, 'stderr')
        self.assertEqual(line_job.snapshot()['events'], [])
        # The 201st line triggers truncation and drops the remainder of the block.
        line_job.emit("ALTER USER 'late'@'%' IDENTIFIED BY", 'stderr')
        line_job.emit("  'dropped-after-bound-s3cr3t';", 'stderr')
        flushed = [e['text'] for e in line_job.snapshot()['events']]
        self.assertEqual(flushed[-1], lc._ECHO_TRUNCATED_LINE)
        self.assertFalse(any('bound-line-s3cr3t' in line for line in flushed))
        self.assertFalse(any('dropped-after-bound-s3cr3t' in line for line in flushed))
        self.assertTrue(any("'[redacted]';" in line for line in flushed))
        # Closing border followed by ERROR <n> closes the truncated block immediately.
        line_job.emit('--------------', 'stderr')
        line_job.emit('ERROR 1227 (42000) at line 205: Access denied', 'stderr')
        after_err = [e['text'] for e in line_job.snapshot()['events']]
        self.assertEqual(after_err[-1], 'ERROR 1227 (42000) at line 205: Access denied')
        self.assertEqual(after_err.count(lc._ECHO_TRUNCATED_LINE), 1)
        line_job.emit('Loading 55%', 'stderr')
        self.assertEqual(line_job.progress, 55.0)
        self.assertEqual(line_job.snapshot()['events'][-1]['text'], 'Loading 55%')

        # Byte-size bound flushes well below the line-count bound and drops the tail.
        byte_job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        byte_job.emit('--------------', 'stderr')
        byte_job.emit("ALTER USER 'b'@'%' IDENTIFIED BY", 'stderr')
        byte_job.emit("  'bound-byte-s3cr3t';", 'stderr')
        chunk = '/* ' + ('x' * 7990) + ' */'
        sent = 3
        while not byte_job.snapshot()['events'] and sent < lc._ECHO_MAX_LINES:
            byte_job.emit(chunk, 'stderr')
            sent += 1
        byte_job.emit("ALTER USER 'late'@'%' IDENTIFIED BY", 'stderr')
        byte_job.emit("  'dropped-byte-s3cr3t';", 'stderr')
        flushed_bytes = [e['text'] for e in byte_job.snapshot()['events']]
        self.assertGreater(len(flushed_bytes), 0)
        self.assertLess(sent, lc._ECHO_MAX_LINES)
        self.assertEqual(flushed_bytes[-1], lc._ECHO_TRUNCATED_LINE)
        self.assertFalse(any('bound-byte-s3cr3t' in line for line in flushed_bytes))
        self.assertFalse(any('dropped-byte-s3cr3t' in line for line in flushed_bytes))
        self.assertTrue(any("'[redacted]';" in line for line in flushed_bytes))
        byte_job.emit('--------------', 'stderr')
        byte_job.emit('ERROR 1227 (42000) at line 12: Access denied', 'stderr')
        self.assertEqual(byte_job.snapshot()['events'][-1]['text'], 'ERROR 1227 (42000) at line 12: Access denied')

    def test_third_gate_n11_inner_border_long_body_and_non_client_progress(self):
        """N11 abuse cases: inner 14-dash line before split credential, 230-line
        body with immediate ERROR line before client exit, lone 14-dash line on
        a non-client tool or stdout never stalls progress, and lone surrogates."""
        border = '-' * 14
        err_line = 'ERROR 1227 (42000) at line 31: Access denied; you need the SUPER privilege'

        # 1. Inner 14-dash line (odd count) before split credentials stays inside
        # one block until the real closing border + ERROR <n> line.
        inner_body = (
            border + '\n'
            "CREATE PROCEDURE `p`()\n"
            "BEGIN\n"
            "  SET @rule = '\n" + border + "\n';\n"
            "  CREATE OR REPLACE USER 'app'@'10.%'\n"
            "    IDENTIFIED VIA unix_socket\n"
            "    OR mysql_native_password\n"
            "    USING '*h4sh-N11-Inner';\n"
            "  ALTER USER 'legacy'@'%' IDENTIFIED BY\n"
            "    'pl41n-N11-Inner';\n"
            "END\n"
            + border + '\n\n'
            + err_line + '\n'
        )
        gate_inner = self.root / 'n11-inner-gate'
        client_inner = self.tool_script(
            'import os, sys, time\n'
            'sys.stderr.write(%r)\n'
            'sys.stderr.flush()\n'
            'deadline = time.monotonic() + 5\n'
            'while not os.path.exists(%r) and time.monotonic() < deadline:\n'
            '    time.sleep(0.01)\n'
            'sys.exit(1)\n' % (inner_body, str(gate_inner)),
            name='mariadb',
        )
        inner_seen_before_exit = []
        job_inner = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        def watch_inner():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                texts = [e['text'] for e in job_inner.snapshot()['events']]
                if any(t.startswith('ERROR 1227') for t in texts):
                    inner_seen_before_exit.append(True)
                    gate_inner.write_text('go', encoding='utf-8')
                    return
                time.sleep(0.01)
            gate_inner.write_text('timeout', encoding='utf-8')
        t1 = threading.Thread(target=watch_inner, daemon=True)
        t1.start()
        try:
            with self.assertRaises(lc.LifecycleError):
                job_inner.process_tool([client_inner], lc._clean_env(str(self.root)))
        finally:
            gate_inner.write_text('done', encoding='utf-8')
            t1.join(5)
        self.assertEqual(inner_seen_before_exit, [True])
        inner_texts = [e['text'] for e in job_inner.snapshot()['events']]
        self.assertFalse(any('h4sh-N11-Inner' in t or 'pl41n-N11-Inner' in t for t in inner_texts), inner_texts)
        self.assertGreaterEqual(sum(t.count('[redacted]') for t in inner_texts), 2)

        # 2. 230-line body with split credentials past the 200-line bound: emits
        # one truncation line, drops the rest of the block, and delivers ERROR <n>
        # before the client exits.
        long_body = (
            border + '\n'
            "CREATE PROCEDURE `big`()\nBEGIN\n"
            + ''.join('  SET @v%d = %d;\n' % (k, k) for k in range(230))
            + "  ALTER USER 'legacy'@'%' IDENTIFIED BY\n"
            + "    'pl41n-N11-Late230';\n"
            + "END\n"
            + border + '\n\n'
            + err_line + '\n'
        )
        gate_long = self.root / 'n11-long-gate'
        client_long = self.tool_script(
            'import os, sys, time\n'
            'sys.stderr.write(%r)\n'
            'sys.stderr.flush()\n'
            'deadline = time.monotonic() + 5\n'
            'while not os.path.exists(%r) and time.monotonic() < deadline:\n'
            '    time.sleep(0.01)\n'
            'sys.exit(1)\n' % (long_body, str(gate_long)),
            name='mariadb',
        )
        long_seen_before_exit = []
        job_long = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        def watch_long():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                texts = [e['text'] for e in job_long.snapshot()['events']]
                if any(t.startswith('ERROR 1227') for t in texts):
                    long_seen_before_exit.append(True)
                    gate_long.write_text('go', encoding='utf-8')
                    return
                time.sleep(0.01)
            gate_long.write_text('timeout', encoding='utf-8')
        t2 = threading.Thread(target=watch_long, daemon=True)
        t2.start()
        try:
            with self.assertRaises(lc.LifecycleError):
                job_long.process_tool([client_long], lc._clean_env(str(self.root)))
        finally:
            gate_long.write_text('done', encoding='utf-8')
            t2.join(5)
        self.assertEqual(long_seen_before_exit, [True])
        long_texts = [e['text'] for e in job_long.snapshot()['events']]
        self.assertFalse(any('pl41n-N11-Late230' in t for t in long_texts), long_texts)
        self.assertEqual(long_texts.count(lc._ECHO_TRUNCATED_LINE), 1)
        self.assertTrue(any(t.startswith('ERROR 1227') for t in long_texts))

        # 3. A lone 14-dash line from a non-client tool (e.g. a table name with
        # newlines during a dump) never buffers or stalls progress updates before
        # the tool exits; stdout of mariadb also never buffers.
        gate_prog = self.root / 'n11-prog-gate'
        tool_prog = self.tool_script(
            'import os, sys, time\n'
            'sys.stderr.write("NOTE: table `app`.`report\\n%s\\n2026`\\n")\n'
            'sys.stderr.write("1 thds dumping - 42%%%% (4200 rows)\\r")\n'
            'sys.stderr.flush()\n'
            'deadline = time.monotonic() + 5\n'
            'while not os.path.exists(%r) and time.monotonic() < deadline:\n'
            '    time.sleep(0.01)\n'
            'sys.stderr.write("Dump finished 100%%%%\\n")\n'
            'sys.stderr.flush()\n' % (border, str(gate_prog)),
            name='mysqldump',
        )
        prog_seen = []
        job_prog = lc.LifecycleJob('dump', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        def watch_prog():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                snap = job_prog.snapshot()
                if any('dumping - 42%' in e['text'] for e in snap['events']):
                    prog_seen.append(snap['progress'])
                    gate_prog.write_text('go', encoding='utf-8')
                    return
                time.sleep(0.01)
            gate_prog.write_text('timeout', encoding='utf-8')
        t3 = threading.Thread(target=watch_prog, daemon=True)
        t3.start()
        try:
            job_prog.process_tool([tool_prog], lc._clean_env(str(self.root)))
        finally:
            gate_prog.write_text('done', encoding='utf-8')
            t3.join(5)
        self.assertEqual(prog_seen, [42.0])
        self.assertEqual(job_prog.progress, 100.0)

        # Stdout never buffers 14-dash lines even on direct emit.
        stdout_job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        stdout_job.emit(border, 'stdout')
        stdout_job.emit('Loading 60%', 'stdout')
        self.assertEqual([e['text'] for e in stdout_job.snapshot()['events']], [border, 'Loading 60%'])
        self.assertEqual(stdout_job.progress, 60.0)

        # Lone surrogates in emit() never raise UnicodeEncodeError.
        stdout_job.emit('bad surrogate \ud800 line', 'stderr')
        self.assertTrue(any('bad surrogate' in e['text'] for e in stdout_job.snapshot()['events']))

    def test_job_log_streams_ordinary_progress_lines_immediately(self):
        # Non-14-dash lines and ordinary progress lines are never held in the echo buffer.
        job = lc.LifecycleJob('restore', lambda j: None, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        for line in ('-------------', '---------------', 'Loading 25%', 'Loading 75%'):
            before = len(job.snapshot()['events'])
            job.emit(line, 'stderr')
            after = job.snapshot()['events']
            self.assertEqual(len(after), before + 1)
            self.assertEqual(after[-1]['text'], line)
        self.assertEqual(job.progress, 75.0)

        # Verify live streaming through process_tool before the child exits.
        gate = self.root / 'progress-gate'
        script = self.tool_script(
            'import os, sys, time\n'
            'sys.stderr.write("Loading 33%%\\r")\n'
            'sys.stderr.flush()\n'
            'deadline = time.monotonic() + 5\n'
            'while not os.path.exists(%r) and time.monotonic() < deadline:\n'
            '    time.sleep(0.01)\n'
            'sys.stderr.write("Loading 100%%\\n")\n'
            'sys.stderr.flush()\n' % str(gate)
        )
        observed_mid_run = []
        def work(j):
            def release():
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    snap = j.snapshot()
                    if any(e['text'] == 'Loading 33%' for e in snap['events']):
                        observed_mid_run.append(snap['progress'])
                        gate.write_text('go', encoding='utf-8')
                        return
                    time.sleep(0.01)
                gate.write_text('timeout', encoding='utf-8')
            watcher = threading.Thread(target=release, daemon=True)
            watcher.start()
            try:
                j.process_tool([script], lc._clean_env(str(self.root)))
            finally:
                gate.write_text('done', encoding='utf-8')
                watcher.join(5)
            return {'status': 'ok', 'verification': []}

        stream_job = lc.LifecycleJob('restore', work, {'host': 'db', 'port': 3306, 'user': 'dba', 'password': 'conn-pw'})
        snap = stream_job.run()
        self.assertEqual(snap['state'], 'done', snap)
        self.assertEqual(observed_mid_run, [33.0])
        self.assertEqual(snap['progress'], 100.0)
        self.assertIn('Loading 33%', [e['text'] for e in snap['events']])
        self.assertIn('Loading 100%', [e['text'] for e in snap['events']])

    def clone_facts(self, identity='donor', version='8.4.3', engine='mysql'):
        conn = ReplayConnection(server_variables(engine, identity, version))
        return lc._clone_facts(conn, CONNECTION)

    def test_clone_matrix_versions_plugins_privileges_platform_configuration(self):
        donor, recipient = self.clone_facts(), self.clone_facts('recipient')
        good = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION)
        self.assertTrue(all(c['status'] == 'passed' for c in good), good)
        cases = [('engine', lambda d, r: r['server'].update(engine='mariadb')),
                 ('donor_plugin', lambda d, r: d.update(plugins=[])),
                 ('recipient_privilege', lambda d, r: r['privileges'].update(dynamic=[], **{'global': []})),
                 ('version_compile_os', lambda d, r: r['server']['variables'].update(version_compile_os='Windows')),
                 ('innodb_page_size', lambda d, r: r['server']['variables'].update(innodb_page_size='8192')),
                 ('valid_donor', lambda d, r: r['server']['variables'].update(clone_valid_donor_list='')),
                 ('recipient_packet', lambda d, r: r['server']['variables'].update(max_allowed_packet='1000')),
                 ('collations', lambda d, r: r.update(collations=[])),
                 ('plugins', lambda d, r: d['plugins'].append(['other', 'ACTIVE', 'other.so']))]
        for key, change in cases:
            d, r = copy.deepcopy(donor), copy.deepcopy(recipient)
            change(d, r)
            checks = lc.clone_preflight(d, r, CONNECTION, CONNECTION)
            self.assertEqual(next(c for c in checks if c['check'] == key)['status'], 'failed', key)
        for source, target, ok in (('8.0.16', '8.0.16', False), ('8.0.36', '8.0.37', False),
                                   ('8.0.37', '8.0.40', True), ('8.4.1', '8.4.3', True),
                                   ('8.4.3', '9.0.0', False)):
            checks = lc.clone_preflight(self.clone_facts(version=source), self.clone_facts('recipient', target), CONNECTION, CONNECTION)
            self.assertEqual(next(c for c in checks if c['check'] == 'version')['status'] == 'passed', ok)

    def test_clone_data_directory_rules_and_directory_privilege(self):
        donor, recipient = self.clone_facts(), self.clone_facts('recipient')
        for path, probe, ok in (('relative', None, False), ('/copy', None, False),
                                ('/copy', lambda p: {'exists': True, 'realpath': p}, False),
                                ('/server/data/copy', lambda p: {'exists': p.rstrip('/') == '/server/data', 'realpath': p}, False),
                                ('/symlink', lambda p: {'exists': p.rstrip('/') == '/server/data', 'realpath': p if p.rstrip('/') == '/server/data' else '/server/data/copy'}, False),
                                ('/copy', lambda p: {'exists': p.rstrip('/') == '/server/data', 'realpath': p}, True)):
            checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, path, probe)
            self.assertEqual(all(c['status'] == 'passed' for c in checks), ok, checks)
        checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, '/mounted/data/copy',
            lambda p: {'exists': p.rstrip('/') == '/server/data',
                       'realpath': '/mounted/data' if p.rstrip('/') == '/server/data' else p})
        self.assertEqual(next(c for c in checks if c['check'] == 'directory_outside_datadir')['status'], 'failed')
        recipient['privileges'] = privileges.parse_grants(['GRANT BACKUP_ADMIN ON *.* TO `op`@`%`'])
        checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, '/copy', lambda p: {'exists': p.rstrip('/') == '/server/data', 'realpath': p})
        self.assertTrue(all(c['status'] == 'passed' for c in checks))

    def test_saved_donor_requires_recipient_tls_before_facts_or_clone(self):
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD, _saved_password=True)
        for mode in (None, 'DISABLED', 'PREFERRED'):
            recipient_options = dict(CONNECTION, ssl_mode=mode)
            with self.subTest(mode=mode), mock.patch.object(lc, '_clone_facts') as facts:
                with self.assertRaisesRegex(lc.Refused, 'saved donor password requires TLS on the recipient'):
                    lc.prepare_clone(ReplayConnection(), self.target(), donor_options,
                                     recipient_options, tools=self.tools)
                facts.assert_not_called()
        for mode in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
            recipient_options = dict(CONNECTION, ssl_mode=mode)
            plan = lc.prepare_clone(ReplayConnection(), self.target(), donor_options,
                                    recipient_options, tools=self.tools)
            self.assertTrue(plan['request']['saved_donor_password'])
            with mock.patch.object(lc, '_invoke') as send:
                result = lc.clone_job(donor_options, dict(recipient_options, ssl_mode='PREFERRED'),
                                      plan, True, plan['target'], self.audit('clone'),
                                      factory=lambda **kw: self.target(), start=False).run()
                self.assertEqual(result['state'], 'refused', result)
                send.assert_not_called()
        # An explicitly entered credential retains the settled override rule.
        lc.require_clone_recipient_tls(dict(CONNECTION, password=DONOR_PASSWORD), CONNECTION)

    def test_clone_recipient_tls_for_saved_profiles_and_tls_required_donors(self):
        donors = [dict(CONNECTION, password=DONOR_PASSWORD, profile_id='saved-donor')]
        donors.extend(dict(CONNECTION, password=DONOR_PASSWORD, ssl_mode=mode)
                      for mode in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'))
        recipients = [dict(CONNECTION, ssl_mode=mode) for mode in ('DISABLED', 'PREFERRED')]
        recipients.extend(dict(CONNECTION, host='recipient.internal', ssl_mode=mode)
                          for mode in (None, 'DISABLED', 'PREFERRED'))
        for donor in donors:
            for recipient in recipients:
                with self.subTest(donor=donor, recipient=recipient), \
                        mock.patch.object(lc, '_clone_facts') as facts:
                    with self.assertRaisesRegex(lc.Refused, 'recipient connection.*TLS'):
                        lc.prepare_clone(ReplayConnection(), self.target(), donor, recipient, tools=self.tools)
                    facts.assert_not_called()
            # Preserve the implicit local transport for legacy loopback callers.
            for host in ('127.0.0.1', '::1', 'localhost'):
                lc.require_clone_recipient_tls(donor, dict(CONNECTION, host=host))
            for mode in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
                lc.require_clone_recipient_tls(donor, dict(CONNECTION, host='recipient.internal', ssl_mode=mode))

    def test_clone_exact_statement_and_stdin_audit(self):
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        self.assertTrue(any('DROPS ALL RECIPIENT USER DATA' in w for w in plan['warnings']))
        self.assertTrue(any("donor's accounts" in w for w in plan['warnings']))
        self.assertIn("IDENTIFIED BY '[redacted]'", plan['commands'][0])
        statement = lc.clone_statement(donor_options, '/copy', redact=False)
        self.assertEqual(statement, lc.TAG + "CLONE INSTANCE FROM 'operator'@'127.0.0.1':3306 IDENTIFIED BY 'donor''private' DATA DIRECTORY = '/copy' REQUIRE SSL")
        connections = iter([recipient, donor])
        result = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], self.audit('clone'),
                              factory=lambda **kw: next(connections), start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertTrue(self.calls()[-1]['donor_secret_on_stdin'])
        self.assert_secret_transport(self.calls()[-1])
        self.assertNotIn(DONOR_PASSWORD, json.dumps(result) + json.dumps(self.store.audit_records()))
        self.assertEqual(result['result']['verification'][0]['status'], 'passed')

    def test_restore_preflight_bounds_file_byte_and_directory_walk(self):
        self.make_dump()
        for limit, maximum, message in (('MAX_RESTORE_FILES', 0, 'file limit'),
                                         ('MAX_RESTORE_BYTES', 1, 'byte limit'),
                                         ('MAX_RESTORE_DIRECTORIES', 0, 'directory limit')):
            with self.subTest(limit=limit), mock.patch.object(lc, limit, maximum):
                with self.assertRaisesRegex(lc.Refused, message):
                    lc.prepare_restore(self.target(), CONNECTION, self.output, tools=self.native_tools())
        total = sum(r['size_bytes'] for r in lc._file_records(self.output))
        with mock.patch.object(lc, 'MAX_RESTORE_FILES', 1), mock.patch.object(lc, 'MAX_RESTORE_BYTES', total):
            self.assertTrue(lc.prepare_restore(self.target(), CONNECTION, self.output,
                                               tools=self.native_tools())['ready'])
        # A file that grows after stat must still consume the read budget.
        with mock.patch.object(lc.os.path, 'getsize', return_value=0):
            with self.assertRaisesRegex(lc.Refused, 'byte limit'):
                lc._file_records(self.output, max_bytes=1)

    def test_dump_dry_run_cannot_create_requested_destination(self):
        destinations = []
        def invoke(job, tool, connection, args, script, **kwargs):
            expression = next(line for line in script.splitlines() if 'util.dump_schemas(' in line)
            call = ast.parse(expression, mode='eval').body
            unused, destination, options = [ast.literal_eval(arg) for arg in call.args]
            self.assertTrue(options['dryRun'])
            self.assertNotEqual(destination, self.output)
            os.makedirs(destination)
            destinations.append(destination)
            return '', ''
        with mock.patch.object(lc, '_invoke', side_effect=invoke):
            plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
        self.assertFalse(os.path.exists(self.output))
        self.assertTrue(destinations)
        self.assertFalse(any(os.path.exists(path) for path in destinations))
        self.assertIn(self.output, plan['commands'][0])

    def test_clone_pair_and_policy_are_bound_even_when_server_identity_matches(self):
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD, type='development', read_only=True)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        for side, field, value in (('donor', 'host', 'alias'), ('recipient', 'port', 3311),
                                    ('donor', 'type', 'production')):
            d, r = dict(donor_options), dict(CONNECTION)
            (d if side == 'donor' else r)[field] = value
            connections = iter([recipient, donor])
            with self.subTest(side=side, field=field), mock.patch.object(lc, '_invoke') as send:
                result = lc.clone_job(d, r, plan, True, plan['target'], self.audit('clone'),
                                      factory=lambda **kw: next(connections), start=False).run()
                self.assertEqual(result['state'], 'refused', result)
                self.assertIn('changed', result['error'])
                send.assert_not_called()
        with self.assertRaisesRegex(lc.Refused, 'requires TLS'):
            lc.prepare_clone(donor, recipient, dict(donor_options, ssl_mode='VERIFY_CA'), CONNECTION,
                             require_ssl=False, tools=self.tools)

    def test_clone_lost_consent_redacts_both_passwords_before_and_after_tool(self):
        from myflames.connection_groups import ProfileReadError

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        message = 'Group consent changed: ' + PASSWORD + ' ' + DONOR_PASSWORD
        for after_tool in (False, True):
            with self.subTest(after_tool=after_tool):
                donor, recipient = ReplayConnection(), self.target()
                plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
                audit = self.audit('clone')
                consent = {'checks': 0, 'sent': False}

                def guard():
                    consent['checks'] += 1
                    # The first check releases credentials; the second is
                    # process_tool's final check immediately before Popen.
                    if consent['sent'] or (not after_tool and consent['checks'] == 2):
                        raise ProfileReadError(message)

                original_run, original_invoke = recipient.run, lc._invoke

                def guarded_read(*args, **kwargs):
                    if consent['sent']:
                        recipient._login_guard()
                    return original_run(*args, **kwargs)

                def invoke(*args, **kwargs):
                    result = original_invoke(*args, **kwargs)
                    consent['sent'] = True
                    return result

                options = dict(CONNECTION, _login_guard=guard)
                connections = iter([recipient, donor])
                calls_before = len(self.calls())
                with mock.patch.object(recipient, 'run', side_effect=guarded_read), \
                        mock.patch.object(lc, '_invoke', side_effect=invoke):
                    # Keep the background monitor asleep so the first login
                    # after CLONE INSTANCE is the deterministic readback.
                    job = lc.clone_job(donor_options, options, plan, True, plan['target'], audit,
                                       factory=lambda **kw: next(connections), start=False, poll_interval=60)
                    result = job.run()
                owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
                expected = ('unknown', 'unknown') if after_tool else ('refused', 'changed')
                self.assertEqual((owner['status'], owner['outcome']), expected, owner)
                self.assertEqual(owner['statements'], plan['commands'])
                if after_tool:
                    self.assertIn('Group consent changed: [redacted] [redacted]', owner['message'])
                    self.assertIn('tool had started', owner['message'])
                    self.assertEqual(owner['message'], result['error'])
                else:
                    self.assertEqual(owner['message'], 'Group consent changed: [redacted] [redacted]')
                self.assertEqual(len(self.calls()) - calls_before, int(after_tool))
                self.assertEqual(job.tool_started, after_tool)
                self.assertEqual(consent['checks'], 3 if after_tool else 2)
                self.assertTrue(audit.finished)
                if after_tool:
                    self.assertTrue(self.calls()[-1]['donor_secret_on_stdin'])
                text = json.dumps(owner) + json.dumps(result)
                for password in (PASSWORD, DONOR_PASSWORD):
                    for form in (password, password.replace("'", "''")):
                        self.assertNotIn(form, text)

    def test_clone_monitor_consent_refusal_keeps_unknown_even_if_next_login_would_pass(self):
        from myflames.connection_groups import ProfileReadError

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        audit = self.audit('clone')
        original_invoke, original_progress = lc._invoke, lc.clone_progress
        sent, refused = threading.Event(), threading.Event()
        owner_thread = threading.current_thread()
        later_reads = []

        def progress(conn):
            if threading.current_thread() is not owner_thread:
                if not sent.wait(5):
                    raise AssertionError('Clone tool did not finish before the monitor login.')
                refused.set()
                raise ProfileReadError('Group consent changed: ' + PASSWORD + ' ' + DONOR_PASSWORD)
            # A later successful login must not erase the monitor's refusal.
            later_reads.append(True)
            return original_progress(conn)

        def invoke(*args, **kwargs):
            result = original_invoke(*args, **kwargs)
            sent.set()
            self.assertTrue(refused.wait(5), 'The background monitor must observe revoked consent.')
            return result

        calls_before = len(self.calls())
        with mock.patch.object(lc, '_invoke', side_effect=invoke), \
                mock.patch.object(lc, 'clone_progress', side_effect=progress):
            job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                               factory=lambda **kw: donor if kw.get('password') == DONOR_PASSWORD else recipient,
                               start=False, poll_interval=0.1)
            result = job.run()
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertTrue(refused.is_set())
        self.assertEqual(len(self.calls()) - calls_before, 1)
        self.assertTrue(self.calls()[-1]['donor_secret_on_stdin'])
        self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'), owner)
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertEqual(later_reads, [])
        self.assertTrue(audit.finished)
        for password in (PASSWORD, DONOR_PASSWORD):
            self.assertNotIn(password, json.dumps(owner) + json.dumps(result))

    def test_clone_monitor_store_read_failure_is_retried_not_lost_consent(self):
        # B25: a saved-connection store that cannot be read for one poll is a
        # transient refusal (no login made); the next poll asks again and the
        # clone's outcome does not turn unknown.
        from myflames.connection_groups import ProfileStoreUnavailable

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        audit = self.audit('clone')
        original_invoke, original_progress = lc._invoke, lc.clone_progress
        owner_thread = threading.current_thread()
        store_failed, polled_after = threading.Event(), threading.Event()

        def progress(conn):
            if threading.current_thread() is not owner_thread:
                if not store_failed.is_set():
                    store_failed.set()
                    raise ProfileStoreUnavailable('store busy')
                polled_after.set()
            return original_progress(conn)

        def invoke(*args, **kwargs):
            self.assertTrue(polled_after.wait(5), 'The monitor must poll again after a store read failure.')
            return original_invoke(*args, **kwargs)

        with mock.patch.object(lc, '_invoke', side_effect=invoke), \
                mock.patch.object(lc, 'clone_progress', side_effect=progress):
            job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                               factory=lambda **kw: donor if kw.get('password') == DONOR_PASSWORD else recipient,
                               start=False, poll_interval=0.1)
            job.run()
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertTrue(store_failed.is_set() and polled_after.is_set())
        self.assertNotEqual(owner['outcome'], 'unknown', owner)

    def test_clone_monitor_and_client_guard_refusals_before_spawn_stay_unsent(self):
        from myflames.connection_groups import ProfileReadError

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        audit = self.audit('clone')
        refused = threading.Event()
        monitors, guards = [], []
        client_error = ProfileReadError('The client group changed; nothing was sent.')

        def progress(conn):
            monitors.append(threading.current_thread())
            refused.set()
            raise ProfileReadError('The monitor group changed; nothing was sent.')

        def guard():
            guards.append(True)
            if len(guards) == 2:
                self.assertTrue(refused.wait(5), 'The monitor must refuse before the final client guard.')
                raise client_error

        options = dict(CONNECTION, _login_guard=guard)
        with mock.patch.object(lc, 'clone_progress', side_effect=progress), \
                mock.patch.object(lc.subprocess, 'Popen') as spawned:
            job = lc.clone_job(donor_options, options, plan, True, plan['target'], audit,
                               factory=lambda **kw: donor if kw.get('password') == DONOR_PASSWORD else recipient,
                               start=False, poll_interval=0.1)
            result = job.run()
        spawned.assert_not_called()
        self.assertEqual(len(guards), 2)
        self.assertEqual(len(monitors), 1)
        self.assertFalse(monitors[0].is_alive())
        self.assertFalse(job.tool_started)
        self.assertEqual((result['state'], result['result']['status']), ('refused', 'refused'))
        self.assertEqual(result['error'], str(client_error))
        self.assertNotIn('restarted', result['result'])
        self.assertNotIn('needs_restart', result['result'])
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertEqual((owner['status'], owner['outcome']), ('refused', 'changed'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertEqual(owner['message'], str(client_error))
        self.assertTrue(audit.finished)

    def test_clone_monitor_refusal_preserves_client_control_flow_exceptions(self):
        from myflames.connection_groups import ProfileReadError

        for error in (SystemExit(7), KeyboardInterrupt()):
            with self.subTest(exception=type(error).__name__):
                donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
                donor, recipient = ReplayConnection(), self.target()
                plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
                audit = self.audit('clone')
                refused, monitors = threading.Event(), []

                def progress(conn):
                    monitors.append(threading.current_thread())
                    refused.set()
                    raise ProfileReadError('The monitor group changed; nothing was sent.')

                def invoke(*args, **kwargs):
                    self.assertTrue(refused.wait(5), 'The monitor must record a refusal before the client raises.')
                    raise error

                with mock.patch.object(lc, 'clone_progress', side_effect=progress), \
                        mock.patch.object(lc, '_invoke', side_effect=invoke):
                    job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                                       factory=lambda **kw: donor if kw.get('password') == DONOR_PASSWORD else recipient,
                                       start=False, poll_interval=0.1)
                    with self.assertRaises(type(error)) as caught:
                        if isinstance(error, KeyboardInterrupt):
                            # LifecycleJob handles interrupts globally; the
                            # clone work must still propagate the original.
                            job.work(job)
                        else:
                            job.run()
                self.assertIs(caught.exception, error)
                self.assertEqual(len(monitors), 1)
                self.assertFalse(monitors[0].is_alive())
                self.assertTrue(audit.finished)

    def test_clone_monitor_refusal_keeps_cancellation_classification(self):
        from myflames.connection_groups import ProfileReadError

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        audit = self.audit('clone')
        refused = threading.Event()

        def progress(conn):
            refused.set()
            raise ProfileReadError('The monitor group changed; nothing was sent.')

        def invoke(job, *args, **kwargs):
            self.assertTrue(refused.wait(5), 'The monitor must record a refusal before cancellation.')
            job.cancelled.set()
            job.check_cancel()

        with mock.patch.object(lc, 'clone_progress', side_effect=progress), \
                mock.patch.object(lc, '_invoke', side_effect=invoke):
            result = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                                  factory=lambda **kw: donor if kw.get('password') == DONOR_PASSWORD else recipient,
                                  start=False, poll_interval=0.1).run()
        self.assertEqual((result['state'], result['result']['status']), ('cancelled', 'unknown'))
        owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
        self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'cancelled'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertTrue(audit.finished)

    def test_clone_monitor_refusal_keeps_client_error_and_restart_guidance(self):
        """P5 and client-error variant: join the monitor before deciding the failure."""
        from myflames.connection_groups import ProfileReadError

        for mode in ('clone_error', 'restart', 'gone'):
            with self.subTest(client_outcome=mode):
                donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
                donor, recipient = ReplayConnection(), self.target()
                plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
                audit = self.audit('clone')
                (self.bin / 'mode').write_text(mode)
                original_invoke, original_progress = lc._invoke, lc.clone_progress
                sent, refused = threading.Event(), threading.Event()
                owner_thread = threading.current_thread()
                later_reads, later_connections = [], []

                def factory(**kwargs):
                    if refused.is_set():
                        later_connections.append(kwargs)
                    return donor if kwargs.get('password') == DONOR_PASSWORD else recipient

                def progress(conn):
                    if threading.current_thread() is not owner_thread:
                        if not sent.wait(5):
                            raise AssertionError('Clone tool did not finish before the monitor login.')
                        refused.set()
                        raise ProfileReadError('The topology changed after the review; nothing was sent. '
                                               'Review the change again.')
                    later_reads.append(True)
                    return original_progress(conn)

                def invoke(*args, **kwargs):
                    try:
                        return original_invoke(*args, **kwargs)
                    finally:
                        sent.set()
                        self.assertTrue(refused.wait(5), 'The monitor must record its refusal before the tool returns.')

                calls_before = len(self.calls())
                with mock.patch.object(lc, '_invoke', side_effect=invoke), \
                        mock.patch.object(lc, 'clone_progress', side_effect=progress):
                    job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                                       factory=factory, start=False, poll_interval=0.1, restart_wait=1)
                    result = job.run()
                owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
                self.assertTrue(refused.is_set())
                self.assertEqual(len(self.calls()) - calls_before, 1)
                self.assertTrue(self.calls()[-1]['donor_secret_on_stdin'])
                self.assertTrue(job.tool_started)
                self.assertEqual(later_reads, [], 'Revoked consent forbids a verification login.')
                self.assertEqual(later_connections, [], 'Do not reconnect after the monitor refusal.')
                self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'))
                self.assertEqual(owner['statements'], plan['commands'])
                self.assertEqual((result['state'], result['result']['status']), ('failed', 'unknown'))
                self.assertEqual(owner['message'], result['error'])
                for message in (owner['message'], result['error']):
                    self.assertIn('topology changed after the review', message)
                    self.assertNotIn('nothing was sent', message.lower())
                    self.assertIn(job.partial_state, message)
                    if mode == 'clone_error':
                        self.assertIn('3862', message)
                        self.assertIn('Clone transfer failed.', message)
                    else:
                        self.assertIn('restarting after the clone', message)
                        self.assertIn('could not log in again', message)
                        self.assertIn('restart it if it is down', message)
                if mode != 'clone_error':
                    self.assertIs(result['result'].get('restarted'), True)
                    self.assertIs(result['result'].get('needs_restart'), True)
                self.assertTrue(audit.finished)
                (self.bin / 'mode').unlink()

    def test_clone_ui_group_helper_refusal_redacts_all_job_passwords(self):
        """A guard diagnostic word used as a donor password is redacted in both rows."""
        from myflames import ui

        donor_password = 'review'
        fields = dict(host=CONNECTION['host'], port=CONNECTION['port'], user=CONNECTION['user'],
                      group='G', type='development', read_only=False)
        donor_profile = self.store.save('profile', dict(fields, name='donor'), 'donor')
        recipient_profile = self.store.save('profile', dict(fields, name='recipient'), 'recipient')
        donor_connection = dict(CONNECTION, password=donor_password, profile_id=donor_profile['id'], group_name='G')
        recipient_connection = dict(CONNECTION, profile_id=recipient_profile['id'], group_name='G')
        donor_safety = dbops.connection_safety(donor_profile, donor_connection, store=self.store)
        recipient_safety = dbops.connection_safety(recipient_profile, recipient_connection, store=self.store)
        donor_options = ui._lifecycle_connection(donor_connection, donor_safety)
        recipient_options = ui._lifecycle_connection(recipient_connection, recipient_safety)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, recipient_options, tools=self.tools)
        workspace = types.SimpleNamespace(store=self.store)
        plan['review_token'] = ui._review_tokens(workspace).issue('lifecycle',
            ui._review_identity(recipient_connection, workspace), ui._lifecycle_review_details(plan))
        payload = {'operation': 'clone', 'connection': recipient_connection, 'donor': donor_connection,
                   'plan': plan, 'confirmed': True, 'typed_target': plan['target']}
        original_invoke, original_run, original_job = lc._invoke, recipient.run, lc.clone_job
        sent = []

        def invoke(*args, **kwargs):
            result = original_invoke(*args, **kwargs)
            sent.append(True)
            self.store.save('profile', dict(fields, name='recipient', read_only=True), recipient_profile['id'])
            return result

        def guarded_read(*args, **kwargs):
            if sent:
                recipient._login_guard()
            return original_run(*args, **kwargs)

        def clone_job(*args, **kwargs):
            kwargs.update(factory=lambda **options: donor if options.get('password') == donor_password else recipient,
                          poll_interval=60)
            return original_job(*args, **kwargs)

        # Exercise production UI password collection and every direct helper
        # call site; only the registry's background start is made synchronous.
        with mock.patch.object(lc, 'clone_job', side_effect=clone_job), \
                mock.patch.object(lc, '_invoke', side_effect=invoke), \
                mock.patch.object(recipient, 'run', side_effect=guarded_read), \
                mock.patch.object(ui, '_lifecycle_add', side_effect=lambda workspace, job, *a, **kw: job.run()):
            result = ui._lifecycle_start(payload, workspace)
        self.assertEqual(sent, [True])
        rows = self.store.audit_records()
        owner = next(row for row in rows if row['id'] == result['result']['audit_id'])
        helpers = [row for row in rows if row['id'] != owner['id']]
        self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'unknown'))
        self.assertEqual(owner['statements'], plan['commands'])
        self.assertTrue(helpers)
        self.assertTrue(all((row['status'], row['outcome'], row['statements']) ==
                            ('refused', 'changed', []) for row in helpers))
        self.assertEqual((result['state'], result['result']['status']), ('failed', 'unknown'))
        self.assertTrue(all('[redacted]' in row['message'] for row in rows))
        for password in (PASSWORD, donor_password):
            self.assertNotIn(password, json.dumps(rows))
            self.assertNotIn(password, result['error'])

    def test_cancelled_profile_read_error_keeps_cancelled_audit_before_and_after_tool(self):
        from myflames.connection_groups import ProfileReadError

        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        for after_tool in (False, True):
            with self.subTest(after_tool=after_tool):
                donor, recipient = ReplayConnection(), self.target()
                plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
                audit = self.audit('clone')
                original_invoke = lc._invoke

                def invoke(job, *args, **kwargs):
                    if after_tool:
                        original_invoke(job, *args, **kwargs)
                    # Cancellation and revoked consent can arrive together.
                    # Raise the exact exception at the owner's action boundary.
                    job.cancelled.set()
                    raise ProfileReadError('Group consent changed: ' + PASSWORD + ' ' + DONOR_PASSWORD)

                connections = iter([recipient, donor])
                calls_before = len(self.calls())
                with mock.patch.object(lc, '_invoke', side_effect=invoke):
                    job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], audit,
                                       factory=lambda **kw: next(connections), start=False, poll_interval=60)
                    result = job.run()
                owner = next(row for row in self.store.audit_records() if row['id'] == audit.id)
                self.assertEqual((owner['status'], owner['outcome']), ('unknown', 'cancelled'), owner)
                self.assertEqual(result['state'], 'cancelled')
                self.assertEqual(owner['statements'], plan['commands'])
                self.assertEqual(len(self.calls()) - calls_before, int(after_tool))
                self.assertTrue(audit.finished)
                for password in (PASSWORD, DONOR_PASSWORD):
                    self.assertNotIn(password, json.dumps(owner) + json.dumps(result))

    def test_clone_early_refusals_redact_both_secrets_in_audit(self):
        self.assertEqual(lc._safe('secret secret-long', ('secret', 'secret-long')), '[redacted] [redacted]')
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        plan = lc.prepare_clone(ReplayConnection(), self.target(), donor_options, CONNECTION, tools=self.tools)
        plan['commands'] = ['echo ' + PASSWORD + ' ' + DONOR_PASSWORD]
        result = lc.clone_job(donor_options, CONNECTION, plan, True, 'wrong target', self.audit('clone'),
                              start=False).run()
        text = json.dumps(result) + json.dumps(self.store.audit_records())
        self.assertEqual(result['state'], 'refused')
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn(DONOR_PASSWORD, text)
        # Both passwords are removed from logs and free-text manifest fields.
        job = lc.LifecycleJob('clone', lambda j: None, CONNECTION, passwords=(DONOR_PASSWORD,))
        job.emit(PASSWORD + ' ' + DONOR_PASSWORD)
        manifest = lc._report_safe({'schema_version': 'lifecycle-manifest-1.0',
                                    'verification': [{'reason': PASSWORD + ' ' + DONOR_PASSWORD}],
                                    'options': {'tool_options': [PASSWORD, DONOR_PASSWORD]}}, job.passwords)
        text = json.dumps(job.snapshot()) + json.dumps(manifest)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn(DONOR_PASSWORD, text)

    def test_clone_progress_nested_rows_redacted_in_snapshots_and_audit(self):
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, tools=self.tools)
        progress = lc.clone_progress(recipient)
        message = PASSWORD + ' ' + DONOR_PASSWORD
        progress['status'][0][2] = message
        progress['progress'] = [['FILE COPY', message, '100', '10', '10', '1']]
        original = copy.deepcopy(progress)
        def invoke(job, *args, **kwargs):
            # Deterministically exercise the monitor's raw table payload.
            job.detail = copy.deepcopy(progress)
        connections = iter([recipient, donor])
        with mock.patch.object(lc, '_invoke', side_effect=invoke), \
                mock.patch.object(lc, 'clone_progress', return_value=progress):
            job = lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], self.audit('clone'),
                               factory=lambda **kw: next(connections), start=False)
            result = job.run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(result['detail']['schema_version'], 'clone-progress-1.0')
        self.assertEqual(result['detail']['status'][0][2], '[redacted] [redacted]')
        records = self.store.audit_records()
        self.assertEqual(records[0]['status'], 'ok')
        text = json.dumps(result) + json.dumps(records)
        for secret in (PASSWORD, DONOR_PASSWORD):
            self.assertNotIn(secret, text)
        self.assertEqual(progress, original)
        # Result tables may be nested more deeply than the monitor detail.
        job.result = {'status': 'completed', 'clone_progress': progress}
        for secret in (PASSWORD, DONOR_PASSWORD):
            self.assertNotIn(secret, json.dumps(job.snapshot()))

    def test_clone_cancel_kills_only_owned_session(self):
        control = ReplayConnection()
        job = lc.LifecycleJob('clone', lambda j: None, CONNECTION, factory=lambda **kw: control)
        job.connection_id = 412
        job.cancel()
        self.assertEqual(control.calls[0][0], lc.TAG + 'KILL QUERY 412')
        self.assertEqual(control.calls[0][1], list(dbops.WRITE_CLIENT_FLAGS))
        no_id = mock.Mock()
        lc.LifecycleJob('clone', lambda j: None, CONNECTION, factory=no_id).cancel()
        no_id.assert_not_called()
        # A job bound to its server sends the same session's KILL behind the identity guard.
        bound = ReplayConnection()
        job = lc.LifecycleJob('clone', lambda j: None, CONNECTION, factory=lambda **kw: bound)
        job.bind_server(lc.read_server(bound, CONNECTION))
        job.connection_id = 412
        job.cancel()
        packet, flags = bound.calls[-1]
        self.assertTrue(packet.startswith('DELIMITER '))
        self.assertLess(packet.index('@@global.server_uuid'), packet.index(lc.TAG + 'KILL QUERY 412'))
        self.assertEqual(flags, list(dbops.WRITE_CLIENT_FLAGS))

    def test_short_password_does_not_corrupt_manifest_hashes_or_schema_ids(self):
        connection = dict(CONNECTION, password='a')
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, connection, self.output, schemas=['app'], tools=tools)
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.dump_job(connection, plan, True, plan['target'], self.audit('dump', connection),
                                 factory=lambda **kw: self.conn, start=False).run()
        self.assertEqual(result['schema_version'], 'lifecycle-job-1.0')
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(lc.read_manifest(self.output)['schema_version'], 'lifecycle-manifest-1.0')
        self.assertEqual(result['result']['manifest']['files'][0]['path'], 'dump.sql')

    def test_process_failure_retains_partial_dump_and_deletes_credentials(self):
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)
        (self.bin/'mode').write_text('fail')
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: self.conn, start=False).run()
        self.assertEqual(result['state'], 'failed')
        self.assertFalse(json.loads(Path(self.output, lc.MANIFEST).read_text(encoding="utf-8"))['complete'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'error')
        self.assert_secret_transport(self.calls()[0])

    def test_credentials_removed_after_spawn_failure(self):
        tool = dict(self.tools['tools']['mysql'], name='mysql')
        runner = lc.LifecycleJob('test', lambda j: None, CONNECTION)
        with mock.patch.object(lc.subprocess, 'Popen', side_effect=OSError('spawn failed')) as spawn:
            with self.assertRaises(OSError):
                lc._invoke(runner, tool, CONNECTION, [])
        cnf = spawn.call_args[0][0][1].split('=', 1)[1]
        self.assertFalse(os.path.exists(cnf))

    def test_progress_from_carriage_returns_is_streamed_before_process_ends(self):
        (self.bin/'mode').write_text('cr')
        ready = threading.Event()
        tool = dict(self.tools['tools']['mysql'], name='mysql')
        job = lc.LifecycleJob('test', lambda j: lc._invoke(j, tool, CONNECTION, []), CONNECTION)
        self.jobs.append(job)
        emit = job.emit
        def received(text, stream='status'):
            emit(text, stream)
            if '42%' in text:
                ready.set()
        job.emit = received
        job.start()
        self.assertTrue(ready.wait(8), job.snapshot())
        self.assertIsNone(job.process.poll())
        self.assertEqual(job.snapshot()['progress'], 42)
        job.cancel()
        self.assertEqual(job.wait(8)['state'], 'cancelled')

    def test_oversized_tool_lines_are_not_logged_in_fragments(self):
        (self.bin/'mode').write_text('long')
        unused, result = self.make_dump()
        text = json.dumps(result)
        self.assertNotIn(PASSWORD, text)
        self.assertIn('longer than 8192 bytes omitted', text)
        self.assertLess(max(len(event['text']) for event in result['events']), 8193)

    def test_restore_cancel_kills_executing_session_and_marks_audit_unknown(self):
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        (self.bin/'mode').write_text('slow')
        ready = threading.Event()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            job = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                 factory=lambda **kw: target, start=False)
            self.jobs.append(job)
            emit = job.emit
            def received(text, stream='status'):
                emit(text, stream)
                if '25%' in text:
                    ready.set()
            job.emit = received
            job.start()
            self.assertTrue(ready.wait(8), job.snapshot())
            with mock.patch.object(lc.os, 'killpg', wraps=os.killpg) as killpg:
                job.cancel()
                result = job.wait(8)
            self.assertTrue(killpg.called)
        self.assertEqual(result['state'], 'cancelled', result)
        self.assertTrue(any('KILL QUERY 41' in sql for sql, unused in target.calls))
        self.assertEqual(self.store.audit_records()[0]['status'], 'unknown')
        self.assertFalse(job.thread.is_alive())

    def test_restore_through_ssh_stops_its_tool_when_the_tunnel_lease_dies(self):
        """A restore's client stops, like Cancel, once its tunnel lease is no
        longer alive; the job fails and nothing else runs after it."""
        from myflames import ssh_tunnel
        via_ssh = dict(CONNECTION, ssh_host='bastion.example')
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, via_ssh, self.output, tools=tools)
        (self.bin/'mode').write_text('slow')  # The fake client ignores SIGTERM.
        ready, dropped = threading.Event(), threading.Event()
        lease = _FakeLease(lambda: not dropped.is_set())
        tunnels = _FakeTunnels(lease)
        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05), \
                mock.patch.object(ssh_tunnel, 'TUNNELS', tunnels):
            job = lc.restore_job(via_ssh, plan, True, plan['target'], self.audit(connection=via_ssh),
                                 factory=lambda **kw: target, start=False)
            self.jobs.append(job)
            emit = job.emit
            def received(text, stream='status'):
                emit(text, stream)
                if '25%' in text:
                    ready.set()
            job.emit = received
            job.start()
            self.assertTrue(ready.wait(8), job.snapshot())
            process = job.process
            time.sleep(0.2)
            checked = lease.checks
            self.assertGreater(checked, 0)  # Asked while the client runs.
            self.assertFalse(lease.released)
            with mock.patch.object(lc.os, 'killpg', wraps=os.killpg) as killpg:
                dropped.set()
                result = job.wait(10)
            self.assertIn(mock.call(process.pid, signal.SIGTERM), killpg.call_args_list)
            self.assertIn(mock.call(process.pid, 9), killpg.call_args_list)  # Ignored SIGTERM: killed.
        self.assertEqual(result['state'], 'failed', result)
        self.assertEqual(result['error'],
                         'The SSH tunnel through bastion.example could no longer be used while the job ran, so '
                         'myflames stopped mysql. Nothing more was sent through the tunnel. The server may hold a '
                         'partial restore: check it before trying again.')
        self.assertEqual(result['result']['status'], 'unknown')
        self.assertEqual(self.store.audit_records()[0]['status'], 'unknown')
        self.assertIsNotNone(process.poll())
        self.assertFalse(job.cancelled.is_set())
        self.assertGreater(lease.checks, checked)
        self.assertTrue(lease.released)
        self.assertEqual(len(tunnels.specs), 1)
        # The job's own statement was cancelled, and nothing was sent after it.
        statements = [sql for sql, unused in target.calls]
        self.assertIn(lc.TAG + 'KILL QUERY 41', statements[-1])
        self.assertIn("@@global.server_uuid <> '%s'" % target.variables['server_uuid'], statements[-1])  # Bound.
        self.assertEqual([call['name'] for call in self.calls()].count('mysql'), 1)
        self.assertFalse(any('Verifying' in event['text'] for event in result['events']))
        self.assertFalse(job.thread.is_alive())

    def test_tool_stops_when_its_tunnel_cannot_be_checked_and_nothing_runs_after(self):
        first, second = self.root / 'first-started', self.root / 'second-started'
        program = self.tool_script('import pathlib, sys, time\npathlib.Path(sys.argv[1]).touch()\n'
                                   'time.sleep(float(sys.argv[2]))\n')
        def alive():
            if first.exists():
                raise OSError('the listener table could not be read')
            return True
        lease = _FakeLease(alive)
        def work(job):
            job.process_tool([program, str(first), '20'], dict(os.environ), tunnel=lease)
            job.process_tool([program, str(second), '0'], dict(os.environ))
            return {'status': 'completed'}
        job = lc.LifecycleJob('dump', work, CONNECTION)
        began = time.monotonic()
        with mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05):
            result = job.run()
        self.assertLess(time.monotonic() - began, 10)
        self.assertEqual(result['state'], 'failed', result)
        self.assertEqual(result['error'],
                         'The SSH tunnel through bastion.example could no longer be used while the job ran, so '
                         'myflames stopped test-tool. Nothing more was sent through the tunnel. Try again.')
        self.assertEqual(result['result']['status'], 'failed')  # A read: nothing on the server is unknown.
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())
        self.assertFalse(job.cancelled.is_set())
        self.assertIsNone(job.process)

    def test_tool_runs_to_its_end_while_its_tunnel_lease_stays_alive(self):
        lease = _FakeLease(lambda: True)
        program = self.tool_script('import time\ntime.sleep(0.4)\nprint("done")\n')
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        with mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05):
            stdout, unused = job.process_tool([program], dict(os.environ), tunnel=lease)
        self.assertEqual(stdout.strip(), 'done')
        self.assertGreater(lease.checks, 0)

    def tunnel_watch_trips(self, kill, ignore_sigterm, operation='dump', server=None, session='bound',
                           marker_after_loss=False):
        """Run a tool through a lease that stops being alive once the tool
        runs (session 41 known, from a marker line with *session*'s identity:
        by default the bound *server*'s, None for the id only), KILL QUERY
        going to *kill*. Returns (job, error text, events, seconds from
        SIGTERM to SIGKILL or None).
        events: ('signal', sig) to the tool's group, ('start kill',) when
        the watch starts KILL QUERY, and the kill connection's own."""
        ready = self.root / ('ready-%s' % uuid.uuid4().hex)
        emitted = self.root / ('emitted-%s' % uuid.uuid4().hex)
        # "hold": a tool that stops on SIGTERM only once the marker line was emitted, as a real
        # tool's output reader only emits while the tool runs. A marker emitted after process_tool
        # took its last look at the KILL QUERY left that KILL QUERY unwaited, and a busy machine
        # read the events before its thread sent anything.
        program = self.tool_script(
            'import os, pathlib, signal, sys, time\n'
            'if sys.argv[2] == "ignore":\n    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'elif sys.argv[2] == "hold":\n'
            '    def held(signum, frame):\n'
            '        deadline = time.monotonic() + 10\n'
            '        while not pathlib.Path(sys.argv[3]).exists() and time.monotonic() < deadline:\n'
            '            time.sleep(0.01)\n'
            '        signal.signal(signal.SIGTERM, signal.SIG_DFL)\n'
            '        os.kill(os.getpid(), signal.SIGTERM)\n'
            '    signal.signal(signal.SIGTERM, held)\n'
            'pathlib.Path(sys.argv[1]).touch()\ntime.sleep(30)\n')
        mode = 'ignore' if ignore_sigterm else 'hold' if marker_after_loss else 'stop'
        events, lost = kill.events, threading.Event()
        job = lc.LifecycleJob(operation, lambda job: None, CONNECTION, kill)
        if server is not None:
            job.bind_server(server)  # As _write_job does once the reviewed identity matched.
        lease = _FakeLease(lambda: not lost.is_set())
        start_kill = job._start_kill_query

        def started_kill():
            events.append(('start kill',))
            return start_kill()
        job._start_kill_query = started_kill
        sent = {}
        real_killpg = os.killpg

        def killpg(pgid, sig):
            process = job.process
            if sig and process is not None and pgid == process.pid:
                events.append(('signal', sig))
                sent.setdefault(sig, time.monotonic())
            return real_killpg(pgid, sig)
        errors = []

        def run():
            try:
                job.process_tool([program, str(ready), mode, str(emitted)],
                                 dict(os.environ), tunnel=lease)
            except lc.LifecycleError as exc:
                errors.append(exc)
        with mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05), \
                mock.patch.object(lc.os, 'killpg', side_effect=killpg):
            thread = threading.Thread(target=run)
            thread.start()
            deadline = time.monotonic() + 10
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            line = marker_line(job, server if session == 'bound' else session)
            if marker_after_loss:
                # The watch finds the tunnel lost before the marker line is read: it has no
                # session to cancel yet.
                lost.set()
                deadline = time.monotonic() + 10
                while not job._run_tunnel_lost and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(job._run_tunnel_lost)
                self.assertEqual([e for e in events if e[0] == 'kill'], [])  # No KILL QUERY yet.
                job.emit(line, 'stdout')
                emitted.touch()
            else:
                job.emit(line, 'stdout')
                self.assertEqual(job.connection_id, 41)
                lost.set()
            thread.join(30)
        self.assertFalse(thread.is_alive())
        error, = errors
        kill_after = sent[9] - sent[signal.SIGTERM] if 9 in sent else None
        return job, error, events, kill_after

    def test_a_marker_read_after_the_tunnel_was_found_lost_still_cancels_and_words_the_failure_by_it(self):
        """The watch found the tunnel lost before the tool's marker line was read (no session id
        yet): the marker handler sends the KILL QUERY, and the job waits for it and says
        "could not be confirmed" only when it failed."""
        stopped = ('The SSH tunnel through bastion.example could no longer be used while the job ran, so myflames '
                   'stopped test-tool. Nothing more was sent through the tunnel. ')
        for answer, tail in (
                (None, 'Try again.'),
                ('ERROR 1095 (HY000) at line 2: You are not owner of thread 41',
                 "Cancelling the job's statement on the server could not be confirmed, so it may still be running. "
                 'Check the server before trying again.')):
            with self.subTest(answer=answer):
                kill = _KillConnection([], error=acknowledged(answer) if answer else None)
                job, error, events, unused = self.tunnel_watch_trips(kill, ignore_sigterm=True, server=MYSQL_SERVER,
                                                                     marker_after_loss=True)
                packets = [event[1] for event in events if event[0] == 'kill']
                self.assertEqual(len(packets), 1)
                self.assertIn(lc.TAG + 'KILL QUERY 41', packets[0])
                self.assertIn('@@global.server_uuid', packets[0])
                self.assertEqual(str(error), stopped + tail)
                self.assertEqual(job.cancel_error, '' if answer is None else answer)

    def _job_with_tool(self, source, kill, tunnel=None, args=()):
        """A started dump job running *source* as its tool (through *tunnel*, a lease), its
        KILL QUERY going to *kill*, bound to MYSQL_SERVER."""
        program = self.tool_script(source)

        def work(job):
            job.process_tool([program] + [str(arg) for arg in args], dict(os.environ), tunnel=tunnel)
        job = lc.LifecycleJob('dump', work, CONNECTION, kill)
        job.bind_server(MYSQL_SERVER)
        return job

    def test_a_cancel_after_the_marker_waits_for_its_kill_query_answer_before_the_job_ends(self):
        """The common order: the session marker is read, then the person clicks Cancel. The job
        ends only after the Cancel's KILL QUERY answered, so its failure is in result.cancel_error."""
        answer = 'ERROR 1095 (HY000) at line 2: You are not owner of thread 41'
        events = []
        kill = _KillConnection(events, seconds=2.0, error=acknowledged(answer))
        go = self.root / ('marker-%s' % uuid.uuid4().hex)
        job = self._job_with_tool(
            'import pathlib, sys, time\n'
            'sys.stdout.write(pathlib.Path(sys.argv[1]).read_text())\nsys.stdout.flush()\ntime.sleep(30)\n',
            kill, args=(go,))
        go.write_text(marker_line(job, MYSQL_SERVER) + '\n', encoding='utf-8')
        job.start()
        deadline = time.monotonic() + 10
        while job.connection_id != 41 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(job.connection_id, 41)
        # A slow start between the cancelled flag and the KILL QUERY itself: the Cancel counts its
        # KILL QUERY before it sets the flag, so the job still waits for it.
        kill_query = job._kill_query

        def slow_kill_query(*args):
            time.sleep(0.5)
            return kill_query(*args)
        job._kill_query = slow_kill_query
        canceller = threading.Thread(target=job.cancel, daemon=True)
        canceller.start()
        snapshot = job.wait(20)
        canceller.join(5)
        self.assertEqual(snapshot['state'], 'cancelled')
        self.assertEqual(snapshot['result']['cancel_error'], answer)
        packets = [event[1] for event in events if event[0] == 'kill']
        self.assertEqual(len(packets), 1)
        self.assertIn('@@global.server_uuid', packets[0])

    def test_a_cancel_between_the_tunnel_loss_and_the_marker_reports_its_kill_query_when_the_job_ends(self):
        """The watch found the tunnel lost, the person clicked Cancel, then the tool printed its
        marker line. One KILL QUERY goes to that session, as for any Cancel, and the job waits for
        its answer even past the tool's reader joins: its failure is in result.cancel_error."""
        answer = 'ERROR 1095 (HY000) at line 2: You are not owner of thread 41'
        events, lost = [], threading.Event()
        # Slower than the tool's stop (SIGKILL 2 s after SIGTERM) and both 3 s reader joins.
        kill = _KillConnection(events, seconds=10.0, error=acknowledged(answer))
        ready = self.root / ('ready-%s' % uuid.uuid4().hex)
        go = self.root / ('go-%s' % uuid.uuid4().hex)
        lease = _FakeLease(lambda: not lost.is_set())
        job = self._job_with_tool(
            'import pathlib, signal, sys, time\n'
            'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'pathlib.Path(sys.argv[1]).touch()\n'
            'go = pathlib.Path(sys.argv[2])\n'
            'while not go.exists():\n    time.sleep(0.01)\n'
            'sys.stdout.write(go.read_text())\nsys.stdout.flush()\ntime.sleep(30)\n',
            kill, tunnel=lease, args=(ready, go))
        with mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05):
            job.start()
            deadline = time.monotonic() + 10
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            lost.set()
            deadline = time.monotonic() + 10
            while not job._run_tunnel_lost and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(job._run_tunnel_lost)
            job.cancel()
            staged = self.root / ('staged-%s' % uuid.uuid4().hex)
            staged.write_text(marker_line(job, MYSQL_SERVER) + '\n', encoding='utf-8')
            os.replace(str(staged), str(go))  # The tool reads the whole line at once.
            snapshot = job.wait(40)
        packets = [event[1] for event in events if event[0] == 'kill']
        self.assertEqual(len(packets), 1)
        self.assertIn(lc.TAG + 'KILL QUERY 41', packets[0])
        self.assertIn('@@global.server_uuid', packets[0])
        self.assertEqual(snapshot['state'], 'cancelled')
        self.assertEqual(snapshot['error'], 'Cancelled; partial files or server changes may remain. Check the '
                                            'target before retrying.')
        self.assertEqual(snapshot['result']['cancel_error'], answer)

    def test_the_wait_for_kill_queries_is_bounded_and_skipped_while_the_workspace_closes(self):
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        with job.lock:
            job._kills_running = 1
        with mock.patch.object(lc, 'TUNNEL_KILL_WAIT_SECONDS', 0.3):
            began = time.monotonic()
            job._wait_for_kills()
            self.assertGreaterEqual(time.monotonic() - began, 0.25)  # Bounded, not forever.
            threading.Timer(0.1, job._kill_done).start()
            began = time.monotonic()
            with mock.patch.object(lc, 'TUNNEL_KILL_WAIT_SECONDS', 5.0):
                job._wait_for_kills()
            self.assertLess(time.monotonic() - began, 2.0)  # Woken when the last one ends.
        with job.lock:
            job._kills_running = 1
        job._shutting_down = True
        began = time.monotonic()
        job._wait_for_kills()
        self.assertLess(time.monotonic() - began, 0.2)

    def test_shutdown_wakes_a_job_that_waits_for_kill_query_answers(self):
        registry = lc.LifecycleJobs()
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        job.state = 'running'
        registry.jobs[job.id] = job
        with job.lock:
            job._kills_running = 1
        with mock.patch.object(lc, 'TUNNEL_KILL_WAIT_SECONDS', 10.0):
            waiter = threading.Thread(target=job._wait_for_kills, daemon=True)
            waiter.start()
            time.sleep(0.2)
            self.assertTrue(waiter.is_alive())
            began = time.monotonic()
            registry.shutdown(term_wait=0.1, kill_wait=0.1, join_wait=0.1)
            waiter.join(5)
        self.assertFalse(waiter.is_alive())
        self.assertLess(time.monotonic() - began, 3.0)

    def test_a_job_waits_once_for_kill_query_answers(self):
        """A lost tunnel's error says its KILL QUERY was already waited for: a Cancel that came
        during that wait does not make the job wait again."""
        for waited, at_least, at_most in ((True, 0.0, 0.8), (False, 0.9, 5.0)):
            with self.subTest(waited=waited):
                def work(job):
                    with job.lock:
                        job._kills_running = 1  # A KILL QUERY that never answers.
                    job.cancelled.set()
                    error = lc.LifecycleError('The SSH tunnel could no longer be used.')
                    if waited:
                        error.kills_waited = True
                    raise error
                job = lc.LifecycleJob('dump', work, CONNECTION)
                with mock.patch.object(lc, 'TUNNEL_KILL_WAIT_SECONDS', 1.0):
                    began = time.monotonic()
                    snapshot = job.start().wait(10)
                    took = time.monotonic() - began
                self.assertEqual(snapshot['state'], 'cancelled')
                self.assertGreaterEqual(took, at_least)
                self.assertLess(took, at_most)

    def test_the_tunnel_watchs_kill_query_is_counted_before_its_thread_starts(self):
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION, _KillConnection([]))
        job.bind_server(MYSQL_SERVER)
        job.emit(marker_line(job, MYSQL_SERVER), 'stdout')
        started = []

        class Held(object):
            def __init__(self, target, name=None, daemon=None):
                self.target = target

            def start(self):
                started.append(self)
        with mock.patch.object(lc.threading, 'Thread', Held):
            thread, outcome = job._start_kill_query()
        self.assertEqual(len(started), 1)
        self.assertEqual(job._kills_running, 1)  # Counted though the thread has not run.
        thread.target()
        self.assertEqual(job._kills_running, 0)
        self.assertIs(outcome['sent'], True)

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_the_time_limit_cancels_once(self):
        program = self.tool_script('import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                                   'time.sleep(30)\n')
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        calls = []
        cancel = job.cancel

        def counted():
            calls.append(time.monotonic())
            cancel()
        job.cancel = counted
        with self.assertRaises(lc.LifecycleError):
            job.process_tool([program], dict(os.environ), timeout=0.2)
        self.assertEqual(len(calls), 1)

    def test_shutdown_sets_the_cancelled_flag_before_it_reads_each_jobs_session(self):
        registry = lc.LifecycleJobs()
        job = lc.LifecycleJob('dump', lambda job: None, CONNECTION)
        job.state = 'running'
        registry.jobs[job.id] = job
        seen = []
        session = job._session

        def read():
            seen.append((job.cancelled.is_set(), job._shutting_down))
            return session()
        job._session = read
        registry.shutdown(term_wait=0.1, kill_wait=0.1, join_wait=0.1)
        self.assertEqual(seen, [(True, True)])

    def test_a_marker_read_after_the_tunnel_was_found_lost_binds_its_one_kill_query_to_an_identity(self):
        """Lead 24's bound on the session id a marker read after the loss names: one KILL QUERY,
        always behind an identity guard (the marker's own identity when it printed one, else the
        server the job was bound to), never a bare statement."""
        for session, guarded_uuid in ((None, MYSQL_SERVER['identity']['server_uuid']),
                                      (OTHER_MYSQL, OTHER_MYSQL['identity']['server_uuid'])):
            with self.subTest(session=session and 'other server'):
                job, error, events, unused = self.tunnel_watch_trips(_KillConnection([]), ignore_sigterm=False,
                                                                     server=MYSQL_SERVER, session=session,
                                                                     marker_after_loss=True)
                packets = [event[1] for event in events if event[0] == 'kill']
                self.assertEqual(len(packets), 1)
                self.assertIn(lc.TAG + 'KILL QUERY 41', packets[0])
                self.assertIn("@@global.server_uuid <> '%s'" % guarded_uuid, packets[0])
                self.assertLess(packets[0].index('@@global.server_uuid'), packets[0].index('KILL QUERY 41'))

    def test_a_kill_query_thread_that_ended_without_a_result_is_not_a_confirmed_cancel(self):
        """Fail closed: the lost-tunnel message says the statement may still be running unless the
        KILL QUERY thread returned True."""
        died = []
        with mock.patch.object(lc.LifecycleJob, '_kill_query_now', side_effect=RuntimeError('unexpected')), \
                mock.patch.object(threading, 'excepthook', side_effect=lambda args: died.append(args.exc_type)):
            job, error, events, unused = self.tunnel_watch_trips(_KillConnection([]), ignore_sigterm=False,
                                                                 server=MYSQL_SERVER)
        self.assertEqual(died, [RuntimeError])
        self.assertIn('could not be confirmed, so it may still be running', str(error))

    def test_a_lost_tunnel_signals_the_tool_before_it_cancels_the_statement(self):
        """SIGTERM first, so the tool opens no new connection to the
        tunnel's port, then KILL QUERY on the job's own session."""
        job, error, events, unused = self.tunnel_watch_trips(_KillConnection([]), ignore_sigterm=False)
        self.assertIs(error.kills_waited, True)  # _run does not wait for it again.
        self.assertEqual(events[0], ('signal', signal.SIGTERM))
        self.assertEqual(events.count(('start kill',)), 1)
        self.assertLess(events.index(('start kill',)), events.index(('kill', lc.TAG + 'KILL QUERY 41')))
        self.assertEqual(str(error), 'The SSH tunnel through bastion.example could no longer be used while the job '
                                     'ran, so myflames stopped test-tool. Nothing more was sent through the tunnel. '
                                     'Try again.')
        self.assertEqual(job.cancel_error, '')

    def test_a_lost_tunnel_kills_the_tool_2_s_after_sigterm_however_long_kill_query_takes(self):
        """KILL QUERY runs on a thread of its own (it may wait for a new SSH
        tunnel): a tool that ignores SIGTERM is killed 2 s after it, and the
        job fails once KILL QUERY has answered."""
        kill = _KillConnection([], seconds=4.0)
        began = time.monotonic()
        job, error, events, kill_after = self.tunnel_watch_trips(kill, ignore_sigterm=True)
        self.assertIsNotNone(kill_after)
        self.assertGreaterEqual(kill_after, 1.9)
        self.assertLess(kill_after, 3.0)  # Not after the 4 s KILL QUERY.
        self.assertGreaterEqual(time.monotonic() - began, 4.0)  # The job waited for its answer.
        self.assertIn(('kill', lc.TAG + 'KILL QUERY 41'), events)
        self.assertNotIn('may still be running', str(error))

    def test_a_lost_tunnel_without_a_confirmed_kill_query_says_the_statement_may_still_run(self):
        expected = ('The SSH tunnel through bastion.example could no longer be used while the job ran, so myflames '
                    "stopped test-tool. Nothing more was sent through the tunnel. Cancelling the job's statement on "
                    'the server could not be confirmed, so it may still be running. ')
        refused = _KillConnection([], error="The SSH tunnel through bastion.example did not open within 15 seconds.")
        job, error, unused, unused = self.tunnel_watch_trips(refused, ignore_sigterm=False)
        self.assertEqual(str(error), expected + 'Check the server before trying again.')
        self.assertIn('did not open within 15 seconds', job.cancel_error)
        # No answer within TUNNEL_KILL_WAIT_SECONDS counts the same.
        with mock.patch.object(lc, 'TUNNEL_KILL_WAIT_SECONDS', 0.2):
            job, error, unused, unused = self.tunnel_watch_trips(_KillConnection([], seconds=4.0),
                                                                 ignore_sigterm=False, operation='restore')
        self.assertIsNone(job.restore_started_state)
        self.assertEqual(str(error), expected + 'Check the server before trying again.')

    def test_a_lost_tunnel_whose_session_the_jobs_own_server_says_is_gone_does_not_say_it_may_still_run(self):
        """The lab case: the tool had already stopped, the server answered the job's KILL QUERY
        with ERROR 1094 (no such session), after the identity guard of the packet passed."""
        gone = _KillConnection([], error=acknowledged('ERROR 1094 (HY000) at line 2: Unknown thread id: 41'))
        job, error, events, unused = self.tunnel_watch_trips(gone, ignore_sigterm=False, server=MYSQL_SERVER)
        packet, = [event[1] for event in events if event[0] == 'kill']
        self.assertIn('@@global.server_uuid', packet)
        self.assertIn(lc.TAG + 'KILL QUERY 41', packet)
        self.assertEqual(str(error), 'The SSH tunnel through bastion.example could no longer be used while the job '
                                     'ran, so myflames stopped test-tool. Nothing more was sent through the tunnel. '
                                     'Try again.')
        self.assertNotIn('may still be running', str(error))
        self.assertEqual(job.cancel_error, '')
        self.assertIn(lc.SESSION_ALREADY_ENDED, [event['text'] for event in job.events])
        # A restore whose load began keeps its own partial-state sentence.
        gone = _KillConnection([], error=acknowledged('ERROR 1094 (HY000) at line 2: Unknown thread id: 41'))
        job, error, unused, unused = self.tunnel_watch_trips(gone, ignore_sigterm=False, operation='restore',
                                                             server=MYSQL_SERVER)
        self.assertNotIn('may still be running', str(error))

    def test_a_lost_tunnel_whose_kill_query_reached_another_server_says_the_statement_may_still_run(self):
        other = _KillConnection([], error=unacknowledged('ERROR 1242 (21000) at line 2: Subquery returns more than 1 row'))
        job, error, unused, unused = self.tunnel_watch_trips(other, ignore_sigterm=False, server=MYSQL_SERVER)
        self.assertIn("Cancelling the job's statement on the server could not be confirmed, so it may still be "
                      'running. Check the server before trying again.', str(error))
        self.assertEqual(job.cancel_error, lc.KILL_OTHER_SERVER)
        self.assertIn(lc.KILL_OTHER_SERVER, [event['text'] for event in job.events])

    def test_a_lost_tunnel_with_no_usable_identity_cancels_bare_and_a_1094_stays_unconfirmed(self):
        gone = _KillConnection([], error='ERROR 1094 (HY000) at line 1: Unknown thread id: 41')
        job, error, events, unused = self.tunnel_watch_trips(gone, ignore_sigterm=False)  # Never bound.
        self.assertIn(('kill', lc.TAG + 'KILL QUERY 41'), events)
        self.assertIn('so it may still be running. Check the server before trying again.', str(error))
        self.assertIn('Unknown thread id', job.cancel_error)

    def test_a_lost_tunnel_with_a_denied_or_lost_kill_query_still_says_the_statement_may_still_run(self):
        for answer in ('ERROR 1095 (HY000) at line 2: You are not owner of thread 41',
                       'ERROR 2013 (HY000): Lost connection to MySQL server during query'):
            with self.subTest(answer=answer):
                job, error, unused, unused = self.tunnel_watch_trips(
                    _KillConnection([], error=acknowledged(answer)), ignore_sigterm=False, server=MYSQL_SERVER)
                self.assertIn("Cancelling the job's statement on the server could not be confirmed, so it may "
                              'still be running. Check the server before trying again.', str(error))
                self.assertIn(answer, job.cancel_error)

    def test_a_write_job_binds_the_server_its_reviewed_identity_matched_before_it_re_plans(self):
        plan = {'operation': 'dump', 'schema_version': 'lifecycle-plan-1.0', 'target': 'x', 'commands': ['c'],
                'server': lc.read_server(self.conn, CONNECTION), 'tool': {}, 'binding': 'b', 'request': {}}
        seen = []

        def rebuild(conn, job):
            seen.append(job.target_server)
            raise lc.Refused('stop after the identity check')
        job = lc._write_job('dump', CONNECTION, plan, rebuild, lambda job, conn, fresh: None, True, 'x',
                            self.audit('dump'), factory=lambda **kw: self.conn, start=False)
        self.assertEqual(job.run()['state'], 'refused')
        self.assertEqual(seen, [{'engine': plan['server']['engine'], 'identity': plan['server']['identity']}])
        # A changed identity refuses first and binds nothing.
        other = dict(plan, server=dict(plan['server'], identity=dict(plan['server']['identity'], hostname='other')))
        seen[:] = []
        job = lc._write_job('dump', CONNECTION, other, rebuild, lambda job, conn, fresh: None, True, 'x',
                            self.audit('dump'), factory=lambda **kw: self.conn, start=False)
        self.assertEqual(job.run()['state'], 'refused')
        self.assertEqual(seen, [])
        self.assertIsNone(job.target_server)

    def test_a_lost_tunnel_says_partial_restore_only_once_the_load_began(self):
        """A restore's preflight runs MySQL Shell's dryRun in the same job:
        a tunnel lost there leaves nothing on the server to check."""
        program = self.tool_script('import time\ntime.sleep(20)\n')
        stopped = ('The SSH tunnel through bastion.example could no longer be used while the job ran, so myflames '
                   'stopped test-tool. Nothing more was sent through the tunnel. ')
        for started, tail in ((None, 'Try again.'),
                              ('Part of the dump may be loaded on recipient.',
                               'The server may hold a partial restore: check it before trying again.')):
            with self.subTest(load_began=bool(started)):
                job = lc.LifecycleJob('restore', lambda job: None, CONNECTION)
                job.restore_started_state = started
                with mock.patch.object(lc, 'TUNNEL_CHECK_SECONDS', 0.05), \
                        self.assertRaises(lc.LifecycleError) as caught:
                    job.process_tool([program], dict(os.environ), tunnel=_FakeLease(lambda: False))
                self.assertEqual(str(caught.exception), stopped + tail)
                self.assertEqual(dbops.may_have_run(caught.exception), bool(started))

    def test_connection_values_are_copied_before_background_start(self):
        tools = self.native_tools()
        connection = dict(CONNECTION)
        plan = lc.prepare_dump(self.conn, connection, self.output, schemas=['app'], tools=tools)
        factory = mock.Mock(return_value=self.conn)
        job = lc.dump_job(connection, plan, True, plan['target'], self.audit('dump'), factory=factory, start=False)
        connection.update(host='unconfirmed-host', password='changed')
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = job.run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(factory.call_args[1]['host'], CONNECTION['host'])
        self.assertEqual(factory.call_args[1]['password'], PASSWORD)

    def test_tool_version_change_invalidates_confirmed_plan(self):
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)
        changed = copy.deepcopy(tools)
        changed['tools']['mysqldump']['version'] = 'mysqldump Ver 9.6.0'
        with mock.patch.object(lc, 'detect_tools', return_value=changed):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: self.conn, start=False).run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertFalse(os.path.exists(self.output))

    def test_clone_progress_report_and_mariadb_same_source_guard(self):
        report = lc.clone_progress(self.conn)
        self.assertEqual(report['schema_version'], 'clone-progress-1.0')
        self.assertEqual(report['status'][0][0], 'Completed')
        old = lc.read_server(ReplayConnection(server_variables('mariadb')))
        new = lc.read_server(ReplayConnection(server_variables('mariadb', version='11.8.0-MariaDB')))
        self.assertTrue(lc._same_server(old, new))

    def test_bounded_events_roundtrip(self):
        job = lc.LifecycleJob('test', lambda j: {'status': 'completed'})
        for index in range(250):
            job.emit('line %d' % index)
        self.assertEqual(len(job.snapshot()['events']), 200)
        self.assertIsNone(job.snapshot()['progress'])
        self.assertEqual(json.loads(json.dumps(job.snapshot())), job.snapshot())
        with self.assertRaises(ValueError):
            lc.clone_statement(dict(CONNECTION, password='a\\b'), redact=False)

    # Synthetic regressions for review findings; no live server claims.

    def replace_sql_backup(self):
        Path(self.output, 'dump.sql').write_text('DROP DATABASE unexpected;\n')
        path = Path(self.output, lc.MANIFEST)
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest['files'] = lc._file_records(self.output)
        path.write_text(json.dumps(manifest))

    def test_review_restore_replacement_after_rebuild_refused(self):
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        audit = self.audit()
        attempt = audit.attempt
        def replace(*args, **kwargs):
            result = attempt(*args, **kwargs)
            self.replace_sql_backup()
            return result
        with mock.patch.object(lc, 'detect_tools', return_value=tools), mock.patch.object(audit, 'attempt', side_effect=replace):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], audit,
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertFalse((self.bin / 'restored').exists())
        self.assertTrue(audit.finished)

    def test_review_sql_copy_uses_reviewed_record(self):
        self.make_dump()
        target, tools = self.target(), self.native_tools()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        original = lc._copy_reviewed_file
        def swapped(directory, record, output, job):
            self.replace_sql_backup()
            return original(directory, record, output, job)
        with mock.patch.object(lc, 'detect_tools', return_value=tools), mock.patch.object(lc, '_copy_reviewed_file', side_effect=swapped):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'refused', result)
        self.assertFalse((self.bin / 'restored').exists())

    def test_review_shell_load_uses_private_checked_snapshot(self):
        self.make_dump(shell=True)
        target = self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=self.tools)
        invoke, staged_paths = lc._invoke, []
        def swapped(job, tool, connection, args, script=None, **kwargs):
            if script and 'util.load_dump' in script and '"dryRun": False' in script:
                expression = next(line for line in script.splitlines() if 'util.load_dump(' in line)
                path = ast.literal_eval(ast.parse(expression, mode='eval').body.args[0])
                staged_paths.append(path)
                self.assertNotEqual(os.path.realpath(path), os.path.realpath(self.output))
                Path(self.output, 'app@t.tsv').write_text('replacement')
                self.assertEqual(Path(path, 'app@t.tsv').read_text(encoding="utf-8"), '1\n2\n')
            return invoke(job, tool, connection, args, script, **kwargs)
        with mock.patch.object(lc, '_invoke', side_effect=swapped):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(len(staged_paths), 1)
        self.assertFalse(os.path.exists(staged_paths[0]))

    def test_review_server_identity_reservation_blocks_alias_and_schema(self):
        """Two independent registries still cannot execute on the same UUID."""
        entered, release = threading.Event(), threading.Event()
        server = lc.read_server(self.target())
        alias = dict(CONNECTION, host='db-alias', database='app')
        def plan(operation, connection, target):
            return lc._plan(operation, server, connection, {}, {}, target, ['TEST'], [], [])
        first_plan = plan('restore', CONNECTION, 'db:3306/app')
        second_plan = plan('clone', alias, 'db-alias:3306:/copy')
        def action(job, conn, fresh):
            entered.set()
            release.wait(5)
            return {'status': 'completed', 'verification': []}
        first = lc._write_job('restore', CONNECTION, first_plan, lambda *a: first_plan, action,
                              True, first_plan['target'], self.audit(), factory=lambda **kw: self.target(), start=False)
        self.jobs.append(first)
        try:
            first.start()
            self.assertTrue(entered.wait(5))
            action2 = mock.Mock(return_value={'status': 'completed', 'verification': []})
            second = lc._write_job('clone', alias, second_plan, lambda *a: second_plan, action2,
                                   True, second_plan['target'], self.audit('clone'), factory=lambda **kw: self.target(), start=False)
            result = second.run()
            self.assertEqual(result['state'], 'refused', result)
            action2.assert_not_called()
        finally:
            release.set()
            first.wait(5)
        self.assertFalse(first.thread.is_alive())

    def test_review_directory_reservation_resolves_aliases(self):
        server = lc.read_server(self.target())
        other = lc.read_server(self.conn)
        (self.root / 'alias').symlink_to(self.root, target_is_directory=True)
        first = lc._plan('dump', server, CONNECTION, {'directory': self.output}, {}, 'a', [], [], [])
        second = lc._plan('dump', other, CONNECTION, {'directory': str(self.root / 'alias' / Path(self.output).name)}, {}, 'b', [], [], [])
        with lc._RESERVATIONS.hold('one', lc._resources(first)):
            with self.assertRaises(lc.Refused):
                with lc._RESERVATIONS.hold('two', lc._resources(second)):
                    self.fail('Aliased directory was not reserved')

    def test_review_instance_sql_requires_mysql_drop_and_acknowledgement(self):
        self.make_dump()
        path = Path(self.output, lc.MANIFEST)
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest['scope'] = {'schemas': [], 'tables': []}
        path.write_text(json.dumps(manifest))
        target, tools = self.target(), self.native_tools()
        original = target.run
        def actual_catalog(sql, **kwargs):
            if 'FROM information_schema.TABLES WHERE' in sql:
                # Match the real server filter, unlike the generic replay.
                return '' if "NOT IN ('mysql'" in sql else _tsv([['mysql', 'user', 'BASE TABLE', 'InnoDB', 0, 0]])
            return original(sql, **kwargs)
        with mock.patch.object(target, 'run', side_effect=actual_catalog):
            plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
            duplicate = next(c for c in plan['checks'] if c['check'] == 'existing_objects')
            self.assertEqual(duplicate['status'], 'failed')
            self.assertIn('mysql.user', duplicate['objects'])
            plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools, existing_objects='drop')
            self.assertTrue(plan['ready'])
            with mock.patch.object(lc, 'detect_tools', return_value=tools):
                for acknowledgement in (None, '', 'wrong', plan['required_acknowledgement'] + ' '):
                    with self.subTest(acknowledgement=acknowledgement):
                        audit = self.audit()
                        job = lc.restore_job(CONNECTION, plan, True, plan['target'], audit,
                                             typed_acknowledgement=acknowledgement,
                                             factory=lambda **kw: target, start=False)
                        consume = mock.Mock()
                        job.review_consumer = consume
                        result = job.run()
                        self.assertEqual(result['state'], 'refused', result)
                        self.assertIn('system-table acknowledgement', result['error'])
                        self.assertFalse((self.bin / 'restored').exists())
                        consume.assert_not_called()
                        record = next(r for r in self.store.audit_records() if r['id'] == audit.id)
                        self.assertEqual(record['status'], 'refused')
                        self.assertIn('nothing was sent', record['message'])
                result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                        typed_acknowledgement=plan['required_acknowledgement'],
                                        factory=lambda **kw: target, start=False).run()
                self.assertEqual(result['state'], 'done', result)

    def test_api_system_table_acknowledgement_refuses_without_consuming_review(self):
        from myflames import ui
        self.make_dump()
        path = Path(self.output, lc.MANIFEST)
        manifest = json.loads(path.read_text(encoding='utf-8'))
        manifest['scope'] = {'schemas': [], 'tables': []}
        path.write_text(json.dumps(manifest))
        target, tools = self.target(), self.native_tools()
        registry = lc.LifecycleJobs()
        self.addCleanup(registry.close)
        workspace = types.SimpleNamespace(store=self.store, lifecycle=registry)
        safety = dbops.connection_safety(None, CONNECTION)
        options = ui._lifecycle_connection(CONNECTION, safety)
        plan = lc.prepare_restore(target, options, self.output, tools=tools, existing_objects='drop')
        self.assertTrue(plan['ready'], plan)
        self.assertTrue(plan['required_acknowledgement'])
        plan['review_token'] = ui._review_tokens(workspace).issue('lifecycle',
            ui._review_identity(CONNECTION, workspace), ui._lifecycle_review_details(plan))
        payload = {'connection': CONNECTION, 'operation': 'restore', 'plan': plan,
                   'confirmed': True, 'typed_target': plan['target']}
        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(lc, '_connect', return_value=target):
            for acknowledgement in (None, 'wrong'):
                with self.subTest(acknowledgement=acknowledgement):
                    request = dict(payload)
                    if acknowledgement is not None:
                        request['typed_acknowledgement'] = acknowledgement
                    started = ui.api_response('/api/lifecycle/start', request, workspace)
                    job = registry.get(started['id'])
                    job.wait(5)
                    result = job.snapshot()
                    self.assertEqual(result['state'], 'refused', result)
                    self.assertFalse((self.bin / 'restored').exists())
                    record = next(r for r in self.store.audit_records()
                                  if r['id'] == result['result']['audit_id'])
                    self.assertEqual((record['surface'], record['status']), ('ui', 'refused'))
            # The very same token still authorizes the unchanged reviewed plan.
            request = dict(payload, typed_acknowledgement=plan['required_acknowledgement'])
            started = ui.api_response('/api/lifecycle/start', request, workspace)
            job = registry.get(started['id'])
            job.wait(5)
            self.assertEqual(job.snapshot()['state'], 'done', job.snapshot())

    def test_active_operations_lists_only_queued_and_running_jobs(self):
        registry = lc.LifecycleJobs()
        self.addCleanup(registry.close)
        self.addCleanup(registry.jobs.clear)  # runs first: close() would stop these stand-ins
        for key, operation, state in (('a', 'dump', 'done'), ('b', 'restore', 'running'),
                                      ('c', 'clone', 'queued'), ('d', 'dump', 'failed')):
            registry.jobs[key] = types.SimpleNamespace(operation=operation, state=state)
        self.assertEqual(registry.active_operations(), ['restore', 'clone'])

    def test_review_marker_redaction_does_not_disable_cancel(self):
        for password in ('a', '41'):
            conn = ReplayConnection()
            job = lc.LifecycleJob('restore', lambda j: None, dict(CONNECTION, password=password),
                                   factory=lambda **kw: conn)
            job.emit(job.marker + '41', 'stdout')
            self.assertEqual(job.connection_id, 41)
            self.assertEqual(job.snapshot()['events'], [])
            job.cancel()
            self.assertTrue(any(lc.TAG + 'KILL QUERY 41' in sql for sql, flags in conn.calls))
            job.emit('secret=' + password)
            self.assertNotIn('secret=' + password, job.snapshot()['events'][-1]['text'])

    def test_review_cancel_rebuilt_shell_preflights_reaps_process(self):
        """Real signal-ignoring fake Shell exercises both nested preflights."""
        for operation in ('dump', 'restore'):
            with self.subTest(operation=operation):
                if operation == 'restore':
                    self.make_dump(shell=True)
                    conn = self.target()
                    plan = lc.prepare_restore(conn, CONNECTION, self.output, tools=self.tools)
                    make = lc.restore_job
                else:
                    conn = self.conn
                    plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
                    make = lc.dump_job
                (self.bin / 'mode').write_text('slow')
                audit, waiting = self.audit(operation), threading.Event()
                job = make(CONNECTION, plan, True, plan['target'], audit, factory=lambda **kw: conn, start=False)
                self.jobs.append(job)
                emit = job.emit
                def observed(text, stream='status'):
                    emit(text, stream)
                    if '25% waiting' in text:
                        waiting.set()
                job.emit = observed
                job.start()
                self.assertTrue(waiting.wait(8), job.snapshot())
                process = job.process
                try:
                    result = job.close()
                    self.assertEqual(result['state'], 'cancelled')
                    self.assertFalse(job.thread.is_alive())
                    self.assertIsNotNone(process.poll())
                    self.assertTrue(audit.finished)
                    self.assertFalse(os.path.exists(self.output) if operation == 'dump' else (self.bin / 'restored').exists())
                finally:
                    (self.bin / 'mode').unlink()

    def test_review_cancel_before_start_is_audited_once(self):
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.native_tools())
        audit = self.audit('dump')
        factory = mock.Mock(side_effect=AssertionError('must not connect'))
        job = lc.dump_job(CONNECTION, plan, True, plan['target'], audit, factory=factory, start=False)
        job.cancel()
        result = job.run()
        self.assertEqual(result['state'], 'cancelled')
        self.assertEqual([(r['status'], r['outcome']) for r in self.store.audit_records()], [('declined', 'cancelled')])
        self.assertTrue(audit.finished)
        self.assertEqual(result['result']['audit_id'], audit.id)
        job.close()
        self.assertEqual(len(self.store.audit_records()), 1)
        factory.assert_not_called()

    def test_review_preflight_runner_observes_owner_cancellation(self):
        """Deterministic counterpart to the real subprocess cleanup test."""
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=self.tools)
        owner = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                            factory=lambda **kw: self.conn, start=False)
        runners = []
        def dry_run(runner, *args, **kwargs):
            runners.append(runner)
            owner.cancelled.set()
            runner.check_cancel()
            return '', ''
        with mock.patch.object(lc, '_invoke', side_effect=dry_run):
            result = owner.run()
        self.assertEqual(result['state'], 'cancelled')
        self.assertEqual(len(runners), 1)
        self.assertTrue(runners[0].cancelled.is_set())

    def test_review_metadata_and_hash_work_observe_cancellation(self):
        self.make_dump()
        job = lc.LifecycleJob('restore', lambda j: None)
        job.cancelled.set()
        with self.assertRaises(lc.LifecycleError):
            lc.read_manifest(self.output, job=job)
        connection = mock.Mock(return_value='')
        bounded = lc._BoundedConnection(connection, job)
        with self.assertRaises(lc.LifecycleError):
            bounded.run('SELECT 1')
        connection.run.assert_not_called()
        job.cancelled.clear()
        def cancelled_during_read(*args, **kwargs):
            job.cancelled.set()
            return ''
        connection.run.side_effect = cancelled_during_read
        with self.assertRaises(lc.LifecycleError):
            bounded.run('SELECT 1')
        self.assertLessEqual(connection.run.call_args[1]['timeout'], 5)

    def test_review_cancel_during_final_hash_keeps_incomplete_manifest(self):
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)
        owner = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                            factory=lambda **kw: self.conn, start=False)
        original = lc._file_records
        def cancel_hash(directory, job=None):
            owner.cancelled.set()
            return original(directory, job=job)
        with mock.patch.object(lc, 'detect_tools', return_value=tools), mock.patch.object(lc, '_file_records', side_effect=cancel_hash):
            result = owner.run()
        self.assertEqual(result['state'], 'cancelled')
        self.assertFalse(json.loads(Path(self.output, lc.MANIFEST).read_text(encoding="utf-8"))['complete'])

    def test_review_windows_force_cancel_has_no_sigkill_and_kills_tree(self):
        job = lc.LifecycleJob('test', lambda j: None)
        job._started = True
        job.process = mock.Mock(pid=4242)
        job.thread = mock.Mock()
        job.thread.is_alive.side_effect = [True, True]
        with mock.patch.object(lc.os, 'name', 'nt'), mock.patch.object(lc, 'signal', types.SimpleNamespace(SIGTERM=15)), \
                mock.patch.object(lc.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as kill:
            job.close()
        commands = [call[0][0] for call in kill.call_args_list]
        self.assertTrue(any('/T' in c and '/F' in c and '4242' in c for c in commands), commands)
        self.assertEqual(job.thread.join.call_args[0], ())

    def test_review_registry_shutdown_joins_and_rejects_new_jobs(self):
        entered = threading.Event()
        def work(job):
            entered.set()
            job.cancelled.wait(5)
            job.check_cancel()
        registry = lc.LifecycleJobs()
        job = lc.LifecycleJob('test', work)
        registry.add(job, 'target')
        self.assertTrue(entered.wait(5))
        registry.close()
        self.assertFalse(job.thread.is_alive())
        with self.assertRaises(ValueError):
            registry.add(lc.LifecycleJob('test', lambda j: None), 'target')

    def private_groups_file(self):
        runtime = self.root / 'runtime'
        runtime.mkdir(mode=0o700, exist_ok=True)
        runtime.chmod(0o700)
        return str(runtime / 'tool-groups-test.json')

    @staticmethod
    def listed_groups(path):
        if not os.path.exists(path):
            return None
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        assert value['schema_version'] == 'tool-groups-1.0', value
        return value['groups']

    def close_workspace_during(self, operation):
        """Close the workspace (WorkspaceServer.server_close) while a tool runs.

        The fake tool ignores SIGTERM and has a helper in its process group
        that ignores it too. Editor cleanup stands in for the slow cleanup that
        used to run first (it can block on KILL QUERY); it records what it sees.
        """
        from myflames.ui import WorkspaceServer
        if operation == 'dump':
            conn, tools = self.conn, self.native_tools()
            plan = lc.prepare_dump(conn, CONNECTION, self.output, schemas=['app'], tools=tools)
            make = lc.dump_job
        else:
            self.make_dump()
            conn, tools = self.target(), self.native_tools()
            plan = lc.prepare_restore(conn, CONNECTION, self.output, tools=tools)
            make = lc.restore_job
        (self.bin / 'mode').write_text('tree')
        groups_file = self.private_groups_file()
        registry = lc.LifecycleJobs(groups_file)
        self.assertEqual(self.listed_groups(groups_file), [])
        ready = threading.Event()
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            job = make(CONNECTION, plan, True, plan['target'], self.audit(operation),
                       factory=lambda **kw: conn, start=False)
            self.jobs.append(job)
            emit = job.emit
            def observed(text, stream='status'):
                emit(text, stream)
                if '25% waiting' in text:
                    ready.set()
            job.emit = observed
            registry.add(job, plan['target'])
            self.assertTrue(ready.wait(8), job.snapshot())
            for unused in range(400):
                if operation == 'dump' or job.connection_id == 41:
                    break
                threading.Event().wait(0.01)
            pgid = job.process.pid
            self.assertEqual(self.listed_groups(groups_file), [pgid])
            self.assertTrue((self.bin / 'grandchild').exists())
            server = object.__new__(WorkspaceServer)
            server.lifecycle, server.jobs = registry, mock.Mock()
            seen = {}
            def editor_close():
                seen['tool_alive'] = lc._group_alive(pgid)
                seen['listed'] = self.listed_groups(groups_file)
                seen['audit'] = [(r['status'], r['outcome']) for r in self.store.audit_records()
                                 if r['operation'] == operation]
            server.editor = mock.Mock(**{'close.side_effect': editor_close})
            with mock.patch('http.server.ThreadingHTTPServer.server_close'):
                server.server_close()
        # The tool group, helper included, was gone before the slower cleanup
        # began, and the job had recorded the cancel exactly like a user's.
        self.assertFalse(seen['tool_alive'])
        self.assertEqual(seen['listed'], [])
        self.assertEqual(seen['audit'], [('unknown', 'cancelled')])
        self.assertFalse(lc._group_alive(pgid))
        self.assertEqual(self.listed_groups(groups_file), [])
        snapshot = job.snapshot()
        self.assertEqual(snapshot['state'], 'cancelled', snapshot)
        self.assertNotEqual(snapshot['result']['status'], 'completed')
        self.assertFalse(job.thread.is_alive())
        with self.assertRaises(ValueError):
            registry.add(lc.LifecycleJob('test', lambda j: None), 'other')
        return conn

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_closing_workspace_mid_dump_stops_tool_group_before_slow_cleanup(self):
        self.close_workspace_during('dump')
        self.assertFalse(json.loads(Path(self.output, lc.MANIFEST).read_text(encoding="utf-8"))['complete'])

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_closing_workspace_mid_restore_stops_tool_and_its_server_session(self):
        target = self.close_workspace_during('restore')
        # Read before the tool stopped, so the server-side statement is cancelled too.
        self.assertTrue(any(lc.TAG + 'KILL QUERY 41' in sql for sql, unused in target.calls))

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_tool_groups_file_is_private_and_lists_only_live_groups(self):
        import subprocess
        path = self.private_groups_file()
        groups = lc.ToolGroups(path)
        self.assertEqual(json.loads(Path(path).read_text(encoding="utf-8")), {'schema_version': 'tool-groups-1.0', 'groups': []})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        child = subprocess.Popen([sys.executable, '-c', 'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                                  'print("ready", flush=True)\ntime.sleep(60)'],
                                 stdout=subprocess.PIPE, start_new_session=True)
        self.addCleanup(child.stdout.close)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        self.assertEqual(child.stdout.readline().strip(), b'ready')
        # The job thread reaps its leader; here a helper thread does.
        threading.Thread(target=child.wait, daemon=True).start()
        groups.add(child.pid)
        self.assertEqual(self.listed_groups(path), [child.pid])
        self.assertEqual(groups.terminate(term_wait=0.2, kill_wait=5), [])
        self.assertEqual(child.wait(5), -9)
        self.assertEqual(self.listed_groups(path), [])
        groups.close()
        self.assertEqual(self.listed_groups(path), [])
        shared = self.root / 'shared'
        shared.mkdir()
        shared.chmod(0o755)
        (self.root / 'alias').symlink_to(self.root / 'runtime')
        for refused in (str(shared / 'groups.json'), str(self.root / 'alias' / 'groups.json'),
                        str(self.root / 'missing' / 'groups.json'), 'relative-groups.json'):
            with self.subTest(path=refused), self.assertRaises(ValueError):
                lc.ToolGroups(refused)
        self.assertEqual(os.listdir(str(shared)), [])

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_tool_that_cannot_be_recorded_is_stopped_at_once(self):
        """If the desktop's record cannot be written, a force-killed workspace would orphan the tool."""
        import subprocess
        path = self.private_groups_file()
        registry = lc.LifecycleJobs(path)
        job = lc.LifecycleJob('dump', lambda j: None, CONNECTION)
        job.groups = registry.groups
        started = []
        real_popen = subprocess.Popen
        def popen(*args, **kwargs):
            started.append(real_popen(*args, **kwargs))
            return started[-1]
        script = 'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)'
        with mock.patch.object(registry.groups, '_write', side_effect=OSError('disk full')), \
                mock.patch.object(lc.subprocess, 'Popen', side_effect=popen):
            with self.assertRaisesRegex(lc.LifecycleError, 'Could not record the tool process'):
                job.process_tool([self.tool_script(script)], dict(os.environ))
        self.assertIsNotNone(started[0].poll())
        self.assertFalse(lc._group_alive(started[0].pid))
        self.assertTrue(job.cancelled.is_set())
        self.assertIsNone(job.process)
        # Removed, not stale: the desktop treats a missing record as unconfirmed.
        self.assertIsNone(self.listed_groups(path))
        self.assertEqual(registry.groups.snapshot(), [])

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_unwritable_record_is_never_left_readable(self):
        path = self.private_groups_file()
        groups = lc.ToolGroups(path)
        groups.add(4242)
        self.assertEqual(self.listed_groups(path), [4242])
        # Neither replace nor unlink works: the list is emptied in place.
        with mock.patch.object(groups, '_write', side_effect=OSError('read-only')), \
                mock.patch.object(lc.os, 'unlink', side_effect=PermissionError('read-only')):
            groups.discard(4242)
        self.assertEqual(Path(path).read_text(encoding="utf-8"), '')

    def test_tool_start_is_serialized_with_shutdown(self):
        """A start in progress is listed before shutdown's snapshot; none starts afterwards."""
        groups = lc.ToolGroups()
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        def slow_spawn():
            entered.set()
            release.wait(5)
            return types.SimpleNamespace(pid=987654)
        starter = threading.Thread(target=groups.start, args=(slow_spawn,), daemon=True)
        starter.start()
        self.assertTrue(entered.wait(5))
        closer = threading.Thread(target=lambda: (groups.close_spawning(timeout=5), closed.set()), daemon=True)
        closer.start()
        self.assertFalse(closed.wait(0.2))
        release.set()
        self.assertTrue(closed.wait(5))
        self.assertEqual(groups.snapshot(), [987654])
        spawn = mock.Mock()
        with self.assertRaisesRegex(lc.LifecycleError, 'closing'):
            groups.start(spawn)
        spawn.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_shutdown_stops_preflight_runner_tools_and_refuses_new_ones(self):
        registry = lc.LifecycleJobs()
        started, errors = threading.Event(), []
        script = ('import signal, sys, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                  'sys.stderr.write("25% waiting\\n"); sys.stderr.flush()\ntime.sleep(60)')
        def preflight():
            with registry.runner('upgrade_check', CONNECTION) as runner:
                emit = runner.emit
                def observed(text, stream='status'):
                    emit(text, stream)
                    if '25% waiting' in text:
                        started.set()
                runner.emit = observed
                try:
                    runner.process_tool([self.tool_script(script)], dict(os.environ))
                except lc.LifecycleError as exc:
                    errors.append(str(exc))
        thread = threading.Thread(target=preflight, daemon=True)
        thread.start()
        self.assertTrue(started.wait(8))
        pgid = next(iter(registry.runners)).process.pid
        self.assertEqual(registry.groups.snapshot(), [pgid])
        self.assertEqual(registry.shutdown(term_wait=0.2), [])
        thread.join(8)
        self.assertFalse(thread.is_alive())
        self.assertFalse(lc._group_alive(pgid))
        self.assertTrue(errors and errors[0].startswith('Cancelled'), errors)
        self.assertEqual(registry.groups.snapshot(), [])
        with self.assertRaises(ValueError):
            with registry.runner('dump_preflight', CONNECTION):
                pass
        registry.close()

    @unittest.skipUnless(os.name == 'posix', 'tool process groups are POSIX')
    def test_workspace_server_keeps_tool_groups_file_only_where_the_desktop_asked(self):
        from myflames import ui
        path = self.private_groups_file()
        server = ui.WorkspaceServer(store_path=str(self.root / 'ws.sqlite3'), tool_groups_file=path)
        try:
            self.assertEqual(self.listed_groups(path), [])
        finally:
            server.server_close()
        self.assertEqual(self.listed_groups(path), [])
        assets = self.root / 'assets'
        assets.mkdir()
        (assets / 'index.html').write_text('<html></html>')
        with mock.patch.object(ui, 'ASSET_DIR', assets), \
                mock.patch.dict(os.environ, {'MYFLAMES_TOOL_GROUPS_FILE': str(self.root / 'missing' / 'g.json')}), \
                mock.patch('sys.stderr'):
            with self.assertRaises(SystemExit) as caught:
                ui.cmd_ui(['--no-browser', '--no-restore'])
        self.assertEqual(caught.exception.code, 2)

    def test_workspace_server_probe_warmup_never_outlives_the_server(self):
        from myflames import client_tools, ui
        started, candidates_probed = threading.Event(), []

        def fake_discover(*args, **kwargs):
            stop = kwargs.get('stop')
            for index in range(3):
                if stop is not None and stop.is_set():
                    break
                candidates_probed.append(index)
                if index == 0:
                    started.set()
                time.sleep(0.3)

        with mock.patch.object(client_tools, 'discover', fake_discover):
            # A construction that fails (bad tool groups file) starts no probe.
            with self.assertRaises((ValueError, OSError)):
                ui.WorkspaceServer(store_path=str(self.root / 'bad.sqlite3'),
                                   tool_groups_file=str(self.root / 'missing' / 'g.json'))
            self.assertFalse(started.is_set())
            server = ui.WorkspaceServer(store_path=str(self.root / 'ws.sqlite3'))
            try:
                self.assertTrue(server._tools_warmup.daemon)
                self.assertTrue(started.wait(5))
                t0 = time.monotonic()
                server.server_close()
                elapsed = time.monotonic() - t0
            finally:
                server.server_close()
            self.assertLess(elapsed, 0.5)
            self.assertFalse(server._tools_warmup.is_alive())
            self.assertEqual(candidates_probed, [0])

        real_server = ui.WorkspaceServer(store_path=str(self.root / 'real-ws.sqlite3'))
        try:
            t0 = time.monotonic()
            real_server.server_close()
            real_elapsed = time.monotonic() - t0
        finally:
            real_server.server_close()
        self.assertLess(real_elapsed, 0.5)
        self.assertFalse(real_server._tools_warmup.is_alive())

    def test_review_tool_connection_failure_category_survives_password_redaction(self):
        # The password overlaps the numeric error; the display is redacted
        # while the failure category remains useful to the CLI.
        tool = self.bin / 'mysql'
        tool.write_text('#!' + sys.executable + '\nimport sys\nsys.stderr.write("ERROR 2003: Cannot connect")\nsys.exit(1)\n')
        connection = dict(CONNECTION, password='2003')
        job = lc.LifecycleJob('restore', lambda j: lc._invoke(j, self.tools['tools']['mysql'], connection, []), connection)
        result = job.run()
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['result']['failure_category'], 'connection')
        self.assertNotIn('2003', result['error'])

    def test_review_samples_bound_attempts_deadline_and_failures(self):
        catalog = [['app', 't%d' % n, 'BASE TABLE', 'InnoDB', '0', '0'] for n in range(5000)]
        conn = mock.Mock()
        conn.run.side_effect = ConnectorError('COUNT timeout')
        samples = lc._samples(conn, catalog)
        self.assertEqual(conn.run.call_count, 3)
        self.assertTrue(all(s['status'] == 'not_checked' for s in samples))
        clock = [0.0]
        conn.reset_mock()
        def timeout(sql, **kwargs):
            clock[0] += kwargs['timeout']
            raise ConnectorError('COUNT timeout')
        conn.run.side_effect = timeout
        with mock.patch.object(lc.time, 'monotonic', side_effect=lambda: clock[0]):
            lc._samples(conn, catalog)
        self.assertEqual(conn.run.call_count, 1)
        self.assertLessEqual(clock[0], 5)

    def test_review_restore_staging_space_checked_and_location_exposed(self):
        self.make_dump()
        tools, target = self.native_tools(), self.target()
        stage = self.root / 'staging'
        stage.mkdir()
        with mock.patch.object(lc.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=0)):
            plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        self.assertFalse(plan['ready'])
        check = next(c for c in plan['checks'] if c['check'] == 'staging_space')
        self.assertGreater(check['required_bytes'], 0)
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools, staging_directory=str(stage))
        self.assertIn(str(stage), next(c for c in plan['checks'] if c['check'] == 'staging_space')['reason'])
        temporary = tempfile.TemporaryFile
        with mock.patch.object(lc, 'detect_tools', return_value=tools), mock.patch.object(lc.tempfile, 'TemporaryFile', wraps=temporary) as create:
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(create.call_args[1]['dir'], str(stage))

    def test_review_manifest_nested_paths_are_portable_and_confined(self):
        self.make_dump()
        nested = Path(self.output, 'app', 'chunk.tsv')
        nested.parent.mkdir()
        nested.write_text('1\n')
        relpath = lc.os.path.relpath
        with mock.patch.object(lc.os, 'sep', '\\'), mock.patch.object(lc.os.path, 'relpath',
                 side_effect=lambda path, directory: relpath(path, directory).replace('/', '\\')):
            records = lc._file_records(self.output)
        self.assertIn('app/chunk.tsv', [r['path'] for r in records])
        path = Path(self.output, lc.MANIFEST)
        data = json.loads(path.read_text(encoding="utf-8"))
        data['files'] = records
        path.write_text(json.dumps(data))
        self.assertEqual(lc.read_manifest(self.output)['files'], records)
        for unsafe in ('../dump.sql', '/absolute.sql', 'C:/file.sql', 'app\\chunk.tsv', 'app//chunk.tsv'):
            data['files'][0]['path'] = unsafe
            path.write_text(json.dumps(data))
            with self.subTest(path=unsafe), self.assertRaises(lc.Refused):
                lc.read_manifest(self.output)

    def test_review_removed_persisted_variables_independent_of_running_source(self):
        for source in ('DYNAMIC', 'COMPILED'):
            data = json.loads((FIXTURES / 'native-8.0.46-to-8.4.0.json').read_text(encoding="utf-8"))
            conn = StrictReplay(data['calls'] + data['synthetic_calls'])
            saved_sql = data['synthetic_calls'][0]['sql']
            conn.answers[saved_sql] = 'default_authentication_plugin\n'
            # SET PERSIST and SET PERSIST_ONLY leave these running sources;
            # the old WHERE source=PERSISTED correctly returns no rows.
            for call in data['calls']:
                if 'performance_schema.variables_info' in call['sql']:
                    # Neither COMPILED nor DYNAMIC matches either original
                    # filter, despite the persisted table containing a row.
                    conn.answers[call['sql']] = ''
            running = ('/*myflames:lifecycle*/ SELECT VARIABLE_NAME,VARIABLE_SOURCE FROM '
                       'performance_schema.variables_info')
            conn.answers[running] = 'default_authentication_plugin\t' + source + '\n'
            report = lc.upgrade_check(conn, '8.4.0', CONNECTION, {'tools': {}})
            check = next(c for c in report['checks'] if c['id'] == 'removed_persisted_variables')
            self.assertEqual(check['affected_objects'], ['default_authentication_plugin'])
            self.assertTrue(any('performance_schema.persisted_variables' in sql for sql, flags in conn.calls))

    def test_review_clone_effective_role_grants_and_unknown(self):
        donor, recipient = ReplayConnection(), self.target()
        for conn in (donor, recipient):
            conn.grants = ["GRANT `maintenance`@`%` TO `operator`@`%`"]
            conn.current_roles = "`maintenance`@`%`"
            conn.expanded_grants = ['GRANT BACKUP_ADMIN, CLONE_ADMIN ON *.* TO `operator`@`%`']
        plan = lc.prepare_clone(donor, recipient, dict(CONNECTION, password=DONOR_PASSWORD), CONNECTION, tools=self.tools)
        for side in ('donor', 'recipient'):
            self.assertEqual(next(c for c in plan['checks'] if c['check'] == side + '_privilege')['status'], 'passed')
        recipient.deny_roles = True
        plan = lc.prepare_clone(donor, recipient, dict(CONNECTION, password=DONOR_PASSWORD), CONNECTION, tools=self.tools)
        self.assertEqual(next(c for c in plan['checks'] if c['check'] == 'recipient_privilege')['status'], 'not_checked')
        self.assertTrue(plan['ready'])

    # ---- regressions found on live servers (2026-10-15, see PROVENANCE.txt) ----

    def test_restore_with_schema_reads_scope_first(self):
        """prepare_restore used the manifest scope before reading it (UnboundLocalError) whenever a schema was given."""
        self.make_dump()
        plan = lc.prepare_restore(self.target(), CONNECTION, self.output, schema='app', tools=self.native_tools())
        self.assertEqual(plan['target'], '127.0.0.1:3306/app')
        with self.assertRaises(lc.Refused):
            lc.prepare_restore(self.target(), CONNECTION, self.output, schema='other', tools=self.native_tools())

    def test_output_path_under_a_symlinked_folder(self):
        """macOS /tmp and /var are links: a dump under them was refused. The parent is resolved and bound."""
        real = self.root / 'real'
        real.mkdir()
        (self.root / 'alias').symlink_to(real)
        plan = lc.prepare_dump(self.conn, CONNECTION, str(self.root / 'alias' / 'out'), schemas=['app'],
                               tools=self.native_tools())
        self.assertEqual(plan['target'], os.path.join(os.path.realpath(str(real)), 'out'))
        (self.root / 'alias' / 'linked').symlink_to(real)
        with self.assertRaises(lc.Refused):
            lc.prepare_dump(self.conn, CONNECTION, str(self.root / 'alias' / 'linked'), tools=self.native_tools())
        # A folder swapped for a link after the preflight refuses before writing.
        swapped = os.path.join(str(self.root), 'alias', 'out')
        with self.assertRaises(lc.Refused):
            lc._empty_directory(swapped)

    def test_cancel_signal_tolerates_eperm_from_zombie_group(self):
        """macOS answers EPERM to killpg while the group holds only an unreaped zombie."""
        job = lc.LifecycleJob('test', lambda j: None, CONNECTION)
        job.process = mock.Mock(pid=4242)
        with mock.patch.object(lc.os, 'killpg', side_effect=PermissionError(1, 'Operation not permitted')):
            job._signal(15)
        with mock.patch.object(lc.os, 'killpg', side_effect=ProcessLookupError()):
            job._signal(15)

    def test_linux_group_runs_counts_a_zombie_with_live_threads(self):
        """/proc/PID/stat shows the main thread's state: Z once it ended while other threads still run, and
        the process cannot be reaped yet. The group counted as stopped then (an SSH tunnel test failed under
        CI load); num_threads, 17 fields after the state, keeps it running."""
        proc = self.root / 'proc'

        def process(pid, state, pgrp, threads, comm='python3 (x) Z 1'):
            fields = [state, '1', str(pgrp), '100', '0', '-1'] + ['0'] * 9 + ['20', '0', str(threads), '0', '12345']
            (proc / str(pid)).mkdir(parents=True)
            (proc / str(pid) / 'stat').write_text('%d (%s) %s' % (pid, comm, ' '.join(fields)))

        process(100, 'Z', 100, 3)
        process(300, 'R', 200, 1)
        (proc / 'self').mkdir()
        self.assertTrue(lc._linux_group_runs(100, proc=str(proc)))
        (proc / '100' / 'stat').unlink()
        (proc / '100').rmdir()
        process(100, 'Z', 100, 1)
        self.assertFalse(lc._linux_group_runs(100, proc=str(proc)))
        process(101, 'S', 100, 1)
        self.assertTrue(lc._linux_group_runs(100, proc=str(proc)))
        self.assertFalse(lc._linux_group_runs(400, proc=str(proc)))
        # An unreadable /proc is never taken for a stopped group.
        self.assertTrue(lc._linux_group_runs(100, proc=str(self.root / 'missing')))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'reads /proc')
    def test_group_alive_until_its_leader_can_be_reaped(self):
        child = ('import threading, time\n'
                 'def spin():\n'
                 '    while True:\n'
                 '        pass\n'
                 'for _ in range(4):\n'
                 '    threading.Thread(target=spin, daemon=True).start()\n'
                 'print("up", flush=True)\n'
                 'time.sleep(60)\n')
        for _ in range(20):
            proc = subprocess.Popen([sys.executable, '-c', child], stdout=subprocess.PIPE, start_new_session=True)
            try:
                proc.stdout.readline()
                os.killpg(proc.pid, signal.SIGTERM)
                deadline = time.monotonic() + 10
                while lc._group_alive(proc.pid) and time.monotonic() < deadline:
                    pass
                self.assertIsNotNone(proc.poll())
            finally:
                if proc.poll() is None:
                    lc._signal_group(proc.pid, signal.SIGKILL)
                proc.wait()
                proc.stdout.close()

    def test_shell_marker_ends_its_line_and_colors_are_stripped(self):
        """The Python marker stays on its own line for cancellation and never reaches the log."""
        plan, result = self.make_dump(shell=True)
        texts = [event['text'] for event in result['events']]
        self.assertFalse(any('myflames_job_' in text for text in texts), texts)
        self.assertIn('Initializing - done', texts)
        self.assertFalse(any('\x1b' in text or '\\u001b' in text for text in texts), texts)
        self.assertIn('NOTE: Progress information uses estimated values', texts)
        job = lc.LifecycleJob('test', lambda j: None, CONNECTION)
        job.emit(job.marker + '73')
        self.assertEqual(job.connection_id, 73)
        output = io.StringIO()
        seen_sql = []
        def run_sql(sql):
            seen_sql.append(sql)
            return types.SimpleNamespace(fetch_one=lambda: (41,))
        with mock.patch('sys.stdout', output):
            exec(compile(lc._shell_script(job, 'print("after marker")'), '<marker>', 'exec'),
                 {'session': types.SimpleNamespace(run_sql=run_sql)})
        self.assertEqual(seen_sql, ['SELECT CONNECTION_ID()'])
        self.assertEqual(output.getvalue(), job.marker + '41\nafter marker\n')

    def test_tools_never_fetch_untrusted_server_public_keys(self):
        for name in ('mysqldump', 'mysqlsh', 'mariadb-dump'):
            tool = dict(self.tools['tools'][name], name=name)
            for mode in (None, 'DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_IDENTITY'):
                with self.subTest(tool=name, mode=mode):
                    with lc._credentials(dict(CONNECTION, ssl_mode=mode), tool) as (argv, env):
                        content = Path(argv[1].split('=', 1)[1]).read_text(encoding="utf-8")
                    self.assertNotIn('get-server-public-key', content)
                    self.assertTrue(argv[1].startswith('--defaults-file='))

    def test_missing_tool_message_names_the_engine(self):
        with self.assertRaises(lc.Refused) as caught:
            lc._pick(self.native_tools('mysql'), ('mariadb-dump',), 'mariadb')
        self.assertIn('Install MariaDB client tools', str(caught.exception))
        tools = {'tools': {'mysql': dict(self.tools['tools']['mysql'])}}
        with self.assertRaises(lc.Refused) as caught:
            lc._pick(tools, ('mariadb', 'mysql'), 'mariadb')
        self.assertIn('mysql here is from MySQL', str(caught.exception))

    def test_clone_donor_address_as_the_recipient_reaches_it(self):
        """Live: myflames reached the donor at 127.0.0.1:33841 while the recipient container reached it as
        mflc7-src:3306; the statement and the clone_valid_donor_list check must use the latter."""
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD, port=33841)
        statement = lc.clone_statement(donor_options, donor_address='donor-host:3306')
        self.assertIn("FROM 'operator'@'donor-host':3306", statement)
        donor, recipient = self.clone_facts(), self.clone_facts('recipient')
        recipient['server']['variables']['clone_valid_donor_list'] = 'donor-host:3306'
        checks = lc.clone_preflight(donor, recipient, donor_options, CONNECTION, donor_address='donor-host:3306')
        self.assertEqual(next(c for c in checks if c['check'] == 'valid_donor')['status'], 'passed')
        checks = lc.clone_preflight(donor, recipient, donor_options, CONNECTION)
        self.assertEqual(next(c for c in checks if c['check'] == 'valid_donor')['status'], 'failed')
        for bad in ('donor-host', "x'y:3306", 'host:0', 'host:port', ' :3306'):
            with self.subTest(address=bad), self.assertRaises(ValueError):
                lc.donor_endpoint(donor_options, bad)
        self.assertEqual(lc.donor_endpoint(donor_options, '[::1]:3307'), ('::1', 3307))

    def test_clone_data_directory_without_host_probe_is_ready(self):
        """The server refuses an existing directory or one inside its datadir before copying (seen live:
        1007 for /tmp), so without a host probe the check is not_checked, not a block."""
        donor, recipient = self.clone_facts(), self.clone_facts('recipient')
        checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, '/backups/copy')
        status = {c['check']: c['status'] for c in checks}
        self.assertEqual(status['directory_checked'], 'not_checked')
        self.assertFalse(any(c['status'] == 'failed' for c in checks), checks)
        checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, '/server/data/copy')
        self.assertEqual({c['check']: c['status'] for c in checks}['directory_outside_datadir_text'], 'failed')
        checks = lc.clone_preflight(donor, recipient, CONNECTION, CONNECTION, 'relative')
        failed = [c['check'] for c in checks if c['status'] == 'failed']
        self.assertEqual(failed, ['directory_absolute'])

    def run_clone(self, mode=None, data_directory=None, **target_changes):
        if mode:
            (self.bin / 'mode').write_text(mode)
        donor_options = dict(CONNECTION, password=DONOR_PASSWORD)
        donor, recipient = ReplayConnection(), self.target()
        recipient.variables['clone_valid_donor_list'] = '127.0.0.1:3306'
        if data_directory:
            recipient.clone_destination = data_directory
        plan = lc.prepare_clone(donor, recipient, donor_options, CONNECTION, data_directory=data_directory,
                                tools=self.tools)
        for key, value in target_changes.items():
            setattr(recipient, key, value)
        connections = iter([recipient, donor])
        def factory(**kw):
            return next(connections, recipient)
        with mock.patch.object(lc, 'RESTART_POLL', 0.01):
            return lc.clone_job(donor_options, CONNECTION, plan, True, plan['target'], self.audit('clone'),
                                factory=factory, start=False, restart_wait=2).run()

    def test_in_place_clone_restart_is_waited_for_and_verified(self):
        """Live on MySQL 8.4.11: the client got ERROR 3707, the server shut down, a supervisor restarted it,
        and clone_status then said Completed with the donor's GTID set."""
        for mode in ('restart', 'gone'):
            with self.subTest(mode=mode):
                result = self.run_clone(mode, down_reads=2)
                self.assertEqual(result['state'], 'done', result)
                self.assertTrue(result['result']['restarted'])
                self.assertEqual(result['result']['status'], 'completed')
                self.assertTrue(any('restarting after the clone' in e['text'] for e in result['events']))

    def test_in_place_clone_without_a_supervisor_needs_a_manual_start(self):
        result = self.run_clone('restart', down_reads=10 ** 6)
        self.assertEqual(result['result']['status'], 'needs_restart')
        self.assertIn('start it by hand', result['result']['verification'][0]['reason'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')

    def test_in_place_clone_recipient_now_has_donor_accounts(self):
        result = self.run_clone('restart', down_reads=10 ** 6,
                                down_error="ERROR 1045 (28000): Access denied for user 'operator'")
        self.assertEqual(result['result']['status'], 'needs_verification')
        self.assertIn("donor's accounts", result['result']['verification'][0]['reason'])

    def test_clone_status_row_from_an_earlier_clone_fails_verification(self):
        """clone_status keeps the previous clone's row; it must match this clone's begin time, source and
        destination, or a stale Completed row would pass."""
        for change in ({'clone_begin': '2026-10-15 09:00:00.000'}, {'clone_source': 'old-donor:3306'},
                       {'clone_destination': '/elsewhere/'}):
            with self.subTest(change=change):
                result = self.run_clone(**change)
                self.assertEqual(result['result']['status'], 'verification_failed', result)

    def test_data_directory_clone_without_gtid_in_clone_status_completes(self):
        """Live: a DATA DIRECTORY clone leaves GTID_EXECUTED empty in clone_status."""
        result = self.run_clone(data_directory='/backups/copy', clone_gtid='')
        self.assertEqual(result['result']['status'], 'completed', result)
        gtid = next(v for v in result['result']['verification'] if v['check'] == 'gtid')
        self.assertEqual(gtid['status'], 'not_checked')
        self.assertIn('DATA DIRECTORY', gtid['reason'])
        self.assertFalse(result['result']['restarted'])

    def test_clone_stage_percent_from_live_progress_rows(self):
        progress = {'progress': [['DROP DATA', 'Completed', '0', '0', '0', '0'],
                                 ['FILE COPY', 'In Progress', '485971560', '148330088', '148346956', '51880068'],
                                 ['PAGE COPY', 'Not Started', '0', '0', '0', '0'],
                                 ['REDO COPY', 'Not Started', '0', '0', '0', '0']]}
        self.assertEqual(lc._clone_stage(progress), ('FILE COPY', 'In Progress', 30.5))
        self.assertIsNone(lc._clone_stage({'progress': []}))
        self.assertEqual(lc._clone_stage({'progress': [['DROP DATA', 'Not Started', '0', '0']]})[2], None)

    def test_partial_state_names_what_remains(self):
        tools = self.native_tools()
        plan = lc.prepare_dump(self.conn, CONNECTION, self.output, schemas=['app'], tools=tools)
        (self.bin / 'mode').write_text('fail')
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.dump_job(CONNECTION, plan, True, plan['target'], self.audit('dump'),
                                 factory=lambda **kw: self.conn, start=False).run()
        self.assertIn(os.path.realpath(self.output), result['result']['partial_state'])
        self.assertIn('marks it incomplete', result['result']['partial_state'])

    def test_registry_limits_running_jobs_and_targets(self):
        gate = threading.Event()
        def slow(job):
            gate.wait(5)
            return {'status': 'completed', 'verification': []}
        jobs = lc.LifecycleJobs()
        self.addCleanup(jobs.close)
        self.addCleanup(gate.set)
        first = jobs.add(lc.LifecycleJob('dump', slow), 'target-a')
        with self.assertRaises(ValueError):
            jobs.add(lc.LifecycleJob('restore', slow), 'target-a')
        jobs.add(lc.LifecycleJob('dump', slow), 'target-b')
        with self.assertRaises(ValueError):
            jobs.add(lc.LifecycleJob('dump', slow), 'target-c')
        gate.set()
        self.assertEqual(jobs.get(first['id']).wait(5)['state'], 'done')
        with self.assertRaises(ValueError):
            jobs.get('missing')

    def test_f2_invoke_adds_charset_flags_only_for_sql_clients(self):
        tools = self.native_tools()['tools']
        shell_tool = self.tools['tools']['mysqlsh']
        mariadb_bin = self.bin / 'mariadb'
        mariadb_dump = self.bin / 'mariadb-dump'
        for path in (mariadb_bin, mariadb_dump):
            path.write_text('#!' + sys.executable + '\n' + FAKE_TOOL)
            path.chmod(0o700)
        tool_cases = [
            ('mysql', tools['mysql'], True),
            ('mariadb', {'name': 'mariadb', 'path': str(mariadb_bin), 'realpath': str(mariadb_bin.resolve()), 'engine': 'mariadb'}, True),
            ('mysqldump', tools['mysqldump'], False),
            ('mariadb-dump', {'name': 'mariadb-dump', 'path': str(mariadb_dump), 'realpath': str(mariadb_dump.resolve()), 'engine': 'mariadb'}, False),
            ('mysqlsh', shell_tool, False),
        ]
        for label, tool, expect_flags in tool_cases:
            with self.subTest(tool=label):
                job = mock.Mock()
                with mock.patch.object(lc, '_check_profile_policy'):
                    lc._invoke(job, tool, CONNECTION, ['--batch'])
                argv = job.process_tool.call_args[0][0]
                for flag in connector.CLIENT_CHARSET_FLAGS:
                    if expect_flags:
                        self.assertIn(flag, argv)
                    else:
                        self.assertNotIn(flag, argv)

    def test_f2_restore_non_ascii_create_database_and_clone_guarded_under_gbk(self):
        self.make_picked_dump()
        abuse_schema = '中`; DROP DATABASE prod; --'
        target, tools = self.target(), self.native_tools()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, schema=abuse_schema, tools=tools)
        self.assertTrue(plan['ready'])
        self.assertIsNotNone(plan['create_database'])
        self.assertIn('DROP DATABASE prod', plan['create_database'])

        log_path = self.root / 'gbk_executed.log'
        gbk_client = self.bin / 'mysql'
        gbk_client.write_text('#!' + sys.executable + '\n' + r'''
import os, re, sys

log_path = os.environ["MF_GBK_LOG"]
argv_log = os.environ["MF_GBK_ARGV"]
with open(argv_log, "a", encoding="utf-8") as fh:
    fh.write("\n".join(sys.argv[1:]) + "\n---\n")
raw = sys.stdin.read()

def split_packets(text):
    delim = ";"
    buf = []
    start_line = None
    packets = []
    for lineno, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if not buf and stripped.upper().startswith("DELIMITER "):
            delim = stripped.split(None, 1)[1].strip()
            continue
        if not buf and not stripped:
            continue
        if start_line is None:
            start_line = lineno
        if delim == ";":
            buf.append(line)
            joined = "\n".join(buf)
            if joined.rstrip().endswith(";"):
                packets.append((start_line, joined.rstrip()[:-1]))
                buf = []
                start_line = None
        else:
            if stripped == delim:
                packets.append((start_line, "\n".join(buf)))
                buf = []
                start_line = None
            elif line.endswith(delim):
                buf.append(line[:-len(delim)])
                packets.append((start_line, "\n".join(buf)))
                buf = []
                start_line = None
            else:
                buf.append(line)
    if buf:
        packets.append((start_line or 1, "\n".join(buf)))
    return packets

for start_line, packet in split_packets(raw):
    rest = packet.lstrip()
    while rest:
        m_guard = re.match(
            r"^(?:/\*myflames:[^*]*\*/\s*)?SET\s+@myflames_target\s*=\s*\([^;]+\);\s*",
            rest,
            re.S,
        )
        if m_guard:
            if "@@SESSION.character_set_client" in m_guard.group(0):
                sys.stderr.write("ERROR 1242 (21000) at line %d: Subquery returns more than 1 row\n" % start_line)
                sys.exit(1)
            rest = rest[m_guard.end():]
            continue
        m_marker = re.match(r"^SELECT\s+'(myflames_guard_ok_[0-9a-f]{32}_[0-9]+)';\s*", rest)
        if m_marker:
            print(m_marker.group(1), flush=True)
            rest = rest[m_marker.end():]
            continue
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(rest.strip().replace("\n", "\\n") + "\n")
        m_job = re.search(r"SELECT CONCAT\('(myflames_job_[a-z0-9]+:)',CONNECTION_ID\(\)\)", rest)
        if m_job:
            print(m_job.group(1) + "42", flush=True)
        rest = ""
sys.exit(0)
''')
        gbk_client.chmod(0o700)
        argv_log = self.root / 'gbk_argv.log'
        real_popen = subprocess.Popen

        def launch(argv, **kwargs):
            env = dict(kwargs.get('env') or os.environ)
            env['MF_GBK_LOG'] = str(log_path)
            env['MF_GBK_ARGV'] = str(argv_log)
            return real_popen(argv, **dict(kwargs, env=env))

        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(subprocess, 'Popen', side_effect=launch):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('character set', (result.get('error') or '').lower())
        executed = log_path.read_text(encoding='utf-8') if log_path.exists() else ''
        self.assertNotIn('DROP DATABASE', executed)
        self.assertNotIn('CREATE DATABASE', executed)
        argv_text = argv_log.read_text(encoding='utf-8')
        for flag in connector.CLIENT_CHARSET_FLAGS:
            self.assertIn(flag, argv_text)

        # Also verify non-ASCII CLONE INSTANCE is guarded under gbk and never executed.
        donor_conn = dict(CONNECTION, user='donor_中', password="donor'private")
        recipient_conn = dict(CONNECTION, host='recipient.local')
        donor = self.conn
        recipient = self.target()
        donor.plugins = [('clone', 'ACTIVE')]
        recipient.plugins = [('clone', 'ACTIVE')]
        donor.grants = ["GRANT BACKUP_ADMIN ON *.* TO 'donor_中'@'%'"]
        recipient.grants = ["GRANT CLONE_ADMIN ON *.* TO 'u'@'%'"]
        recipient.variables['clone_valid_donor_list'] = '127.0.0.1:3306'
        clone_plan = lc.prepare_clone(donor, recipient, donor_conn, recipient_conn, tools=tools)
        self.assertTrue(clone_plan['ready'], clone_plan)
        if log_path.exists():
            log_path.unlink()
        with mock.patch.object(lc, 'detect_tools', return_value=tools), \
                mock.patch.object(subprocess, 'Popen', side_effect=launch):
            clone_res = lc.clone_job(
                donor_conn, recipient_conn, clone_plan, True, clone_plan['target'], self.audit('clone'),
                factory=lambda **kw: donor if kw.get('host') == donor_conn['host'] else recipient,
                start=False,
            ).run()
        self.assertEqual(clone_res['state'], 'failed', clone_res)
        self.assertIn('character set', (clone_res.get('error') or '').lower())
        clone_executed = log_path.read_text(encoding='utf-8') if log_path.exists() else ''
        self.assertNotIn('CLONE INSTANCE', clone_executed)

    def test_restore_sql_load_client_passes_skip_reconnect(self):
        self.assertIn('--skip-reconnect', lc._sql_load_args({}))
        self.assertIn('--skip-reconnect', lc._sql_load_args({'schema': 'app'}))
        self.make_dump()
        tools, target = self.native_tools(), self.target()
        plan = lc.prepare_restore(target, CONNECTION, self.output, tools=tools)
        self.assertIn('--skip-reconnect', plan['commands'][-1])
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        self.assertIn('--skip-reconnect', self.calls()[-1]['argv'])

    def test_review_and_audit_list_guard_and_acknowledgement_for_create_database_and_clone(self):
        guard = dbops.charset_session_guard()[0]
        # Non-ASCII CREATE DATABASE: review and audit list the guard and acknowledgement.
        self.make_picked_dump()
        target, tools = self.target(), self.native_tools()
        target.schema_defaults = {}
        plan = lc.prepare_restore(target, CONNECTION, self.output, schema='app_中', tools=tools)
        self.assertTrue(plan['ready'])
        self.assertIn(guard, plan['commands'][0])
        self.assertIn("[identity acknowledgement]", plan['commands'][0])
        self.assertIn('CREATE DATABASE `app_中`', plan['commands'][0])
        with mock.patch.object(lc, 'detect_tools', return_value=tools):
            result = lc.restore_job(CONNECTION, plan, True, plan['target'], self.audit(),
                                    factory=lambda **kw: target, start=False).run()
        self.assertEqual(result['state'], 'done', result)
        restore_audit = [r for r in self.store.audit_records() if r['operation'] == 'restore'][-1]
        self.assertEqual(restore_audit['statements'], plan['commands'])
        self.assertNotIn('myflames_guard_ok_', json.dumps(restore_audit))

        # CLONE INSTANCE: ASCII and non-ASCII donor passwords produce identical review and audit
        # statements listing the guard, acknowledgement and redacted CLONE INSTANCE.
        captured_scripts = []
        original_invoke = lc._invoke

        def record_invoke(job, tool, conn_opt, args, script=None, **kw):
            captured_scripts.append(script)
            return original_invoke(job, tool, conn_opt, args, script=script, **kw)

        clone_audits = []
        for pw in ('donor-pass', 'donor-päss'):
            donor_opts = dict(CONNECTION, password=pw)
            donor, recipient = ReplayConnection(), self.target()
            cplan = lc.prepare_clone(donor, recipient, donor_opts, CONNECTION, tools=self.tools)
            self.assertEqual(len(cplan['commands']), 1)
            self.assertIn(guard, cplan['commands'][0])
            self.assertIn('[identity acknowledgement]', cplan['commands'][0])
            self.assertIn("IDENTIFIED BY '[redacted]'", cplan['commands'][0])
            audit = self.audit('clone')
            conns = iter([recipient, donor])
            with mock.patch.object(lc, '_invoke', side_effect=record_invoke):
                cres = lc.clone_job(donor_opts, CONNECTION, cplan, True, cplan['target'], audit,
                                    factory=lambda **kw: next(conns), start=False).run()
            self.assertEqual(cres['state'], 'done', cres)
            row = next(r for r in self.store.audit_records() if r['id'] == audit.id)
            self.assertEqual(row['statements'], cplan['commands'])
            self.assertNotIn(pw, json.dumps(row))
            self.assertNotIn('myflames_guard_ok_', json.dumps(row))
            clone_audits.append(row['statements'])
            self.assertIn(guard, captured_scripts[-1])
            self.assertIn('myflames_guard_ok_', captured_scripts[-1])
        self.assertEqual(clone_audits[0], clone_audits[1])


if __name__ == '__main__':
    unittest.main()


class ShellTLSOptionsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.ca = self.root / 'root-ca.pem'
        self.pem = SHELL_ROOT_PEM
        self.ca.write_text(self.pem, encoding='ascii')
        self.tool = dict(name='mysqlsh', path='/unused/mysqlsh', engine='mysql')
        patch = mock.patch.object(lc.ssl, 'get_default_verify_paths',
                                  return_value=types.SimpleNamespace(cafile=str(self.ca)))
        patch.start()
        self.addCleanup(patch.stop)

    def test_shell_option_file_contents_for_each_tls_mode(self):
        for mode in ('DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
            with self.subTest(mode=mode), lc._credentials(dict(
                    host='h', ssl_mode=mode.lower(), ssl_ca='/saved/ca.pem', ssl_cert='cert.pem',
                    ssl_key='key.pem', ssl_cipher='cipher'), self.tool) as (argv, env):
                path = Path(argv[1].split('=', 1)[1])
                content = path.read_text(encoding='utf-8')
                self.assertIn('ssl-mode="%s"' % mode, content)
                self.assertEqual('ssl-ca=' in content, mode.startswith('VERIFY'))
                for name in ('cert', 'key', 'cipher'):
                    self.assertEqual('ssl-' + name + '=' in content, mode != 'DISABLED')
                if mode.startswith('VERIFY'):
                    self.assertIn('ssl-ca="/saved/ca.pem"', content)
                self.assertNotIn('protocol=', content)
                self.assertFalse((path.parent / 'ca-bundle.pem').exists())
                self.assertEqual(env['OPENSSL_CONF'], os.devnull)

    def test_stale_ca_capath_and_revocation_options_never_reach_nonverifying_shell(self):
        for mode in ('DISABLED', 'PREFERRED', 'REQUIRED'):
            options = dict(host='h', ssl_mode=mode, ssl_ca='/old/ca.pem', ssl_capath='/old/certs',
                           ssl_crl='/old/crl.pem', ssl_crlpath='/old/crls')
            with self.subTest(mode=mode), lc._credential_file(options, self.tool, True) as (argv, env):
                text = Path(argv[1].split('=', 1)[1]).read_text()
                self.assertIn('ssl-mode="%s"' % mode, text)
                for name in ('ca', 'capath', 'crl', 'crlpath'):
                    self.assertNotIn('ssl-' + name + '=', text)

    def test_windows_roots_produce_private_pem_bundle_and_filter_non_server_trust(self):
        der = lc.ssl.PEM_cert_to_DER_cert(self.pem)
        roots = [(der, 'x509_asn', True), (der, 'x509_asn', {'1.3.6.1.5.5.7.3.1'}),
                 (der, 'x509_asn', {'1.3.6.1.5.5.7.3.3'}), (b'not a certificate', 'pkcs_7_asn', True)]
        with mock.patch.object(lc.sys, 'platform', 'win32'), \
                mock.patch.object(lc.ssl, 'enum_certificates', return_value=roots, create=True) as enum:
            with lc._credentials({'host': 'h', 'ssl_mode': 'VERIFY_CA'}, self.tool) as (argv, env):
                bundle = Path(argv[1].split('=', 1)[1]).parent / 'ca-bundle.pem'
                pem = bundle.read_text(encoding='ascii')
                self.assertEqual(pem.count('-----BEGIN CERTIFICATE-----'), 2)
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o600)
            enum.assert_called_once_with('ROOT')
            self.assertFalse(bundle.exists())

    def test_empty_or_unreadable_windows_root_store_refuses_before_launch(self):
        for result in ([], OSError('private store error')):
            with self.subTest(result=result), mock.patch.object(lc.sys, 'platform', 'win32'), \
                    mock.patch.object(lc.ssl, 'enum_certificates', create=True) as enum, \
                    mock.patch.object(lc.subprocess, 'Popen') as spawn:
                if isinstance(result, OSError):
                    enum.side_effect = result
                else:
                    enum.return_value = result
                job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
                with self.assertRaisesRegex(ConnectorError, 'no system root CA bundle.*nothing was sent'):
                    lc._invoke(job, self.tool, {'host': 'h', 'ssl_mode': 'VERIFY_CA'}, [])
                spawn.assert_not_called()

    def test_openssl_configuration_is_disabled_even_when_inherited_is_hostile(self):
        with mock.patch.dict(os.environ, {'OPENSSL_CONF': '/untrusted/openssl.cnf'}):
            self.assertEqual(lc._clean_env(str(self.root), shell=True)['OPENSSL_CONF'], os.devnull)
            self.assertNotIn('OPENSSL_CONF', lc._clean_env(str(self.root)))

    def test_verify_ca_system_bundle_is_nonempty_private_and_removed_after_use(self):
        with lc._credentials(dict(host='h', ssl_mode='VERIFY_CA'), self.tool) as (argv, env):
            path = Path(argv[1].split('=', 1)[1])
            ca = path.parent / 'ca-bundle.pem'
            self.assertEqual(ca.read_text(encoding='ascii'), self.pem)
            self.assertIn('-----BEGIN CERTIFICATE-----', ca.read_text(encoding='ascii'))
            content = path.read_text(encoding='utf-8')
            self.assertIn('ssl-mode="VERIFY_CA"', content)
            self.assertIn('ssl-ca=' + connector._option_value(str(ca)), content)
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(ca.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertFalse(ca.exists())
        self.assertFalse(path.parent.exists())

    def test_mac_keychain_roots_are_used_when_no_regular_cafile_exists(self):
        from myflames import tls
        for cafile in (None, str(self.root)):
            with self.subTest(cafile=cafile), mock.patch.object(lc.sys, 'platform', 'darwin'), \
                    mock.patch.object(lc.ssl, 'get_default_verify_paths',
                                      return_value=types.SimpleNamespace(cafile=cafile)), \
                    mock.patch.object(tls, '_system_roots', return_value=self.pem) as roots:
                with lc._credentials(dict(host='h', ssl_mode='VERIFY_CA'), self.tool) as (argv, env):
                    bundle = Path(argv[1].split('=', 1)[1]).parent / 'ca-bundle.pem'
                    self.assertEqual(bundle.read_text(encoding='ascii'), self.pem)
                roots.assert_called_once_with()

    def test_unavailable_or_invalid_system_roots_refuse_before_any_process_starts(self):
        from myflames import tls
        bad = self.root / 'not-a-root.pem'
        bad.write_text('this is not a certificate\n')
        for platform, cafile in (('linux', None), ('darwin', None), ('linux', str(bad))):
            with self.subTest(platform=platform, cafile=cafile), \
                    mock.patch.object(lc.sys, 'platform', platform), \
                    mock.patch.object(lc.ssl, 'get_default_verify_paths',
                                      return_value=types.SimpleNamespace(cafile=cafile)), \
                    mock.patch.object(tls, '_system_roots', return_value=''), \
                    mock.patch.object(lc.subprocess, 'Popen') as spawn:
                job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
                with self.assertRaisesRegex(ConnectorError, 'no system root CA bundle'):
                    lc._invoke(job, self.tool, dict(host='h', ssl_mode='VERIFY_CA'), [])
                spawn.assert_not_called()

    def test_ca_bundle_creation_is_exclusive_and_does_not_overwrite_existing_files(self):
        path = self.root / 'ca-bundle.pem'
        path.write_text('existing file')
        with self.assertRaises(ConnectorError):
            lc._shell_tls_options({'ssl_mode': 'VERIFY_CA'}, str(self.root))
        self.assertEqual(path.read_text(), 'existing file')

    def test_missing_mode_defaults_to_preferred_and_invalid_mode_refuses(self):
        self.assertEqual(lc._shell_tls_options({'ssl_ca': '/stale'}, str(self.root)), ['ssl-mode="PREFERRED"'])
        with self.assertRaisesRegex(ValueError, 'Invalid TLS mode'):
            lc._shell_tls_options({'ssl_mode': 'unknown'}, str(self.root))


@unittest.skipIf(os.name == 'nt', 'POSIX executable trust checks')
class ClientToolTrustTests(unittest.TestCase):
    def test_shell_launch_paths_recheck_startup_tree_before_starting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bin_dir = private_client_dir(root / 'shell/bin')
            binary = bin_dir / 'mysqlsh'
            binary.write_text('#!/bin/sh\necho "should never run"\n')
            binary.chmod(0o755)
            code = private_client_dir(bin_dir.parent / 'share/mysqlsh') / 'mysqlshrc.js'
            code.write_text('/* trusted at review */\n')
            code.chmod(0o600)
            tool = dict(name='mysqlsh', path=str(binary), realpath=str(binary), engine='mysql')
            with mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', str(root / 'etc-mysql')):
                connector.checked_shell_program(str(binary))
                code.chmod(0o777)
                with mock.patch.object(lc.subprocess, 'Popen') as spawn:
                    job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
                    with lc._credentials({'host': 'h'}, tool) as (argv, env):
                        with self.assertRaises(connector.ClientMissingError):
                            job.process_tool(argv, env)
                    with self.assertRaises(connector.ClientMissingError):
                        lc._invoke(job, tool, {'host': 'h'}, [])
                    spawn.assert_not_called()

    def test_lifecycle_shell_plugin_flags_are_version_gated_on_real_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binary = root / 'mysqlsh'
            binary.write_text('#!' + sys.executable + '\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n')
            binary.chmod(0o700)
            for version, flags in (
                    ((8, 0, 40), []), ((8, 4, 6), []), ((9, 0, 0), ['--disable-plugins']),
                    ((9, 5, 0), ['--disable-plugins']),
                    ((9, 6, 0), ['--disable-plugins', '--disable-builtin-plugins']),
                    ((9, 7, 0), ['--disable-plugins', '--disable-builtin-plugins']), (None, [])):
                with self.subTest(version=version), \
                        mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', str(root / 'etc-mysql')):
                    tool = dict(name='mysqlsh', path=str(binary), version_tuple=version, engine='mysql')
                    job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
                    stdout, stderr = lc._invoke(job, tool, {'host': 'h'}, ['--py', '--', 'util', 'check'])
                    argv = json.loads(stdout)
                    self.assertTrue(argv[0].startswith('--defaults-file='))
                    self.assertEqual(argv[1:], flags + ['--no-wizard', '--py', '--', 'util', 'check'])
                    self.assertEqual(stderr, '')
            self.assertEqual(lc._shell_plugin_flags({'version': 'mysqlsh Ver 9.6.0'}),
                             ['--disable-plugins', '--disable-builtin-plugins'])

    def test_direct_shell_process_also_overrides_hostile_openssl_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binary = root / 'mysqlsh'
            binary.write_text('#!' + sys.executable + '\nimport json, os\n'
                              'print(json.dumps({k: os.environ.get(k) for k in '
                              '("OPENSSL_CONF", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE")}))\n')
            binary.chmod(0o700)
            job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
            with mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', str(root / 'etc-mysql')):
                stdout, stderr = job.process_tool(
                    [str(binary), '--py'],
                    dict(os.environ, OPENSSL_CONF='/hostile', PYTHONDONTWRITEBYTECODE='0', PYTHONNOUSERSITE='0'))
            self.assertEqual(json.loads(stdout), {
                'OPENSSL_CONF': os.devnull, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1'})

    def test_upgrade_cli_integration_keeps_shell_plugin_flags_before_separator(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binary = root / 'mysqlsh'
            binary.write_text('#!' + sys.executable + '\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n')
            binary.chmod(0o700)
            job = lc.LifecycleJob('upgrade_check', lambda j: None, {'host': 'h'})
            tool = dict(name='mysqlsh', path=str(binary), version_tuple=[9, 7, 0], engine='mysql')
            args = ['--py', '--', 'util', 'check-for-server-upgrade', '--target-version=9.7.0']
            with mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', str(root / 'etc-mysql')):
                stdout, stderr = lc._invoke(job, tool, {'host': 'h'}, args)
            argv = json.loads(stdout)
            for flag in ('--disable-plugins', '--disable-builtin-plugins', '--no-wizard'):
                self.assertLess(argv.index(flag), argv.index('--'))
            self.assertEqual(argv[argv.index('--') + 1:], args[2:])

    def test_invoke_rechecks_path_and_target_and_runs_realpath(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binary = root / 'mysqldump'
            binary.write_text('#!/bin/sh\necho "mysqldump Ver 8.4.13"\n')
            binary.chmod(0o700)
            link = root / 'link' / 'mysqldump'
            private_client_dir(link.parent)
            link.symlink_to(binary)
            tool = dict(name='mysqldump', path=str(link), realpath=str(binary), engine='mysql')
            job = lc.LifecycleJob('test', lambda j: None, {'host': 'h'})
            with lc._credentials({'host': 'h'}, tool) as (argv, env):
                stdout, stderr = job.process_tool(argv, env)
            self.assertIn('mysqldump Ver 8.4.13', stdout)
            job = mock.Mock()
            with mock.patch.object(lc, '_check_profile_policy'):
                lc._invoke(job, tool, {'host': 'h'}, [])
                self.assertEqual(job.process_tool.call_args[0][0][0], str(binary))
                job.reset_mock()
                binary.chmod(0o777)
                with self.assertRaises(connector.ClientMissingError):
                    lc._invoke(job, tool, {'host': 'h'}, [])
                job.process_tool.assert_not_called()
                binary.chmod(0o700)
                link.parent.chmod(0o777)
                with self.assertRaises(connector.ClientMissingError):
                    lc._invoke(job, tool, {'host': 'h'}, [])
                job.process_tool.assert_not_called()

    def test_mysqlpump_has_no_used_or_probed_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            pump = root / 'mysqlpump'
            marker = root / 'ran'
            pump.write_text('#!/bin/sh\ntouch ' + str(marker) + '\n')
            pump.chmod(0o700)
            report = lc.detect_tools(path=str(root), common_dirs=(), server={'engine': 'mysql', 'version': '8.4.13'})
            self.assertIsNone(report['tools']['mysqlpump']['version'])
            self.assertIsNone(report['tools']['mysqlpump']['version_tuple'])
            self.assertFalse(report['tools']['mysqlpump']['used'])
            copy = next(c for c in report['copies'] if c['name'] == 'mysqlpump')
            self.assertFalse(copy['used'])
            self.assertIsNone(copy['version'])
            self.assertFalse(marker.exists())

    def test_lifecycle_and_connector_share_mariadb_tls_mapping(self):
        for mode in ('DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
            options = dict(host='h', ssl_mode=mode, ssl_ca='ca', ssl_cert='cert', ssl_key='key')
            tool = dict(name='mariadb-dump', path='/unused', engine='mariadb')
            with lc._credentials(options, tool) as (argv, env):
                content = Path(argv[1].split('=', 1)[1]).read_text()
            for line in connector.client_tls_options(options, 'mariadb'):
                self.assertIn(line + '\n', content)
            self.assertNotIn('ssl-mode', content)
            self.assertNotIn('get-server-public-key', content)
