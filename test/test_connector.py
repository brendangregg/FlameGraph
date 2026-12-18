"""
Unit tests for :mod:`myflames.connector`.

These tests never touch the network. Subprocess execution is replaced with
a ``FakeRun`` capture that records the argv and returns canned stdout, and
``shutil.which`` is monkeypatched so ``_resolve_binary`` picks a predictable
path. Both paths (no-password, full TLS) are covered.

Integration tests that hit real MySQL / MariaDB containers live in
``test_connector_integration.py`` and are skipped when Docker is unavailable.
"""
import concurrent.futures
import contextlib
import errno
import json
import ntpath
import os
import re
import signal
import stat
import sys
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
from unittest import mock

from _client_tools_fixture import private_client_dir

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(TEST_DIR))

from myflames import connector
from myflames.connector import MySQLConnection, ConnectorError
# Load before any test runs: these bind connector.MySQLConnection by name, and
# one first imported while another test patches that class keeps the mock
# (lifecycle.LifecycleConnection then becomes a MagicMock).
from myflames import discover, editor_session, health, lifecycle  # noqa: F401


def _require_real_connection_classes(case):
    """Fail clearly, not with StopIteration or mock results, on a leaked patch."""
    for module in (connector, editor_session, lifecycle):
        case.assertIs(vars(module)['MySQLConnection'], MySQLConnection,
                      '%s holds a patched MySQLConnection left by another test' % module.__name__)
    case.assertTrue(isinstance(lifecycle.LifecycleConnection, type) and
                    issubclass(lifecycle.LifecycleConnection, MySQLConnection),
                    'lifecycle.LifecycleConnection is not a MySQLConnection subclass: %r'
                    % (lifecycle.LifecycleConnection,))


def _fake_completed(stdout=b"", stderr=b"", returncode=0):
    """Build a ``subprocess.CompletedProcess``-like stand-in."""
    cp = subprocess.CompletedProcess(args=[], returncode=returncode)
    cp.stdout = stdout
    cp.stderr = stderr
    return cp


@contextlib.contextmanager
def option_file_client(directory, answers=None):
    """A real child process that reads credentials and records only their path.

    Optional SQL answers come from fixtures; no credentials are logged. Each
    child writes a separate record, avoiding a shared append-file race.
    """
    path = os.path.join(directory, 'fake-mysql')
    with open(os.path.join(directory, 'answers.json'), 'w', encoding='utf-8') as handle:
        json.dump(answers, handle)
    script = '''import json, os, stat, sys
directory = os.path.dirname(os.path.abspath(__file__))
assert sys.argv[1].startswith('--defaults-file=')
path = sys.argv[1].split('=', 1)[1]
with open(path, encoding='utf-8') as handle:
    content = handle.read()
assert '[client]' in content and 'password=' in content
if os.name == 'posix':
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
with open(os.path.join(directory, 'record-%d.json' % os.getpid()), 'w') as handle:
    json.dump(path, handle)
sql = sys.argv[sys.argv.index('-e') + 1] if '-e' in sys.argv else sys.stdin.read()
with open(os.path.join(directory, 'answers.json'), encoding='utf-8') as handle:
    answers = json.load(handle)
if answers is None:
    sys.stdout.write('1\\n')
else:
    assert sql in answers, 'unexpected SQL: ' + sql
    answer = answers[sql]
    if 'error' in answer:
        sys.stderr.write(answer['error'])
        sys.exit(1)
    sys.stdout.write(answer['stdout'])
'''
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('#!' + sys.executable + '\n' + script)
    os.chmod(path, 0o700)
    real_popen = subprocess.Popen

    def launch(argv, *args, **kwargs):
        # Use the interpreter explicitly so the fake runs on Windows too.
        # The actual client subprocess, pipes and option-file reads are real.
        if argv[0] == path:
            argv = [sys.executable, path] + argv[1:]
        return real_popen(argv, *args, **kwargs)

    with mock.patch.object(subprocess, 'Popen', side_effect=launch):
        yield path


class TestConcurrentCredentials(unittest.TestCase):
    def setUp(self):
        # Every connection here passes binary=, so client choices, PATH and
        # cached server facts are never read; the classes themselves are.
        _require_real_connection_classes(self)

    def test_twenty_concurrent_reads_have_distinct_ephemeral_files(self):
        self._concurrent_calls(MySQLConnection, 'run')

    def test_twenty_concurrent_writes_have_distinct_ephemeral_files(self):
        self._concurrent_calls(MySQLConnection, 'run_write')

    def test_lifecycle_control_calls_have_distinct_ephemeral_files(self):
        from myflames.lifecycle import LifecycleConnection
        self._concurrent_calls(LifecycleConnection, 'run')

    def test_editor_close_cannot_remove_starting_clients_credentials(self):
        from myflames import editor_session
        paths = []
        options = {'host': 'h', 'password': 'private-secret', 'binary': 'mysql'}
        session = editor_session.EditorSession('tab', {}, options)

        def spawn(argv, **kwargs):
            path = argv[1].split('=', 1)[1]
            paths.append(path)
            # Ending a session can close its connection during startup.
            session._conn.close()
            with open(path, encoding='utf-8') as handle:
                self.assertIn('password="private-secret"', handle.read())
            raise OSError('test spawn failure')

        with mock.patch.object(editor_session, '_client_features', return_value={}), \
                mock.patch.object(editor_session.subprocess, 'Popen', side_effect=spawn):
            with self.assertRaisesRegex(ConnectorError, 'test spawn failure'):
                session.start(options)
        self.assertEqual(len(paths), 1)
        self.assertFalse(os.path.exists(paths[0]))

    def _concurrent_calls(self, connection_class, method):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(tempfile, 'tempdir', directory), \
                option_file_client(directory) as binary:
            conn = connection_class(host='h', password='private-secret', binary=binary)
            barrier = threading.Barrier(20)
            original = conn._create_defaults_file
            paths = []
            lock = threading.Lock()

            def create(*args, **kwargs):
                path = original(*args, **kwargs)
                with lock:
                    paths.append(path)
                # All twenty calls must own a file before any child starts.
                barrier.wait(timeout=30)
                conn.close()  # Must not remove any in-flight call's file.
                return path

            try:
                with mock.patch.object(conn, '_create_defaults_file', side_effect=create), \
                        concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
                    futures = [pool.submit(getattr(conn, method), 'SELECT 1') for _ in range(20)]
                    outputs = [future.result(timeout=40) for future in futures]
                self.assertEqual(outputs, ['1\n'] * 20)
                records = []
                for name in os.listdir(directory):
                    if name.startswith('record-'):
                        with open(os.path.join(directory, name)) as handle:
                            records.append(json.load(handle))
                self.assertEqual(len(records), 20)
                self.assertEqual(len(set(records)), 20)
                self.assertEqual(set(paths), set(records))
                self.assertTrue(all(not os.path.exists(path) for path in records))
                self.assertFalse(any(name.endswith('.cnf') for name in os.listdir(directory)))
            finally:
                conn.close()

    def test_failure_paths_remove_each_invocations_file(self):
        failures = (FileNotFoundError('missing client'), RuntimeError('interrupted'),
                    subprocess.TimeoutExpired('mysql', 1))
        for method in ('run', 'run_write'):
            for failure in failures:
                paths = []
                def fail(argv, **kwargs):
                    paths.append(argv[1].split('=', 1)[1])
                    raise failure
                with self.subTest(method=method, failure=type(failure).__name__), \
                        MySQLConnection('h', password='secret', binary='mysql') as conn, \
                        mock.patch.object(connector, '_run_bounded', side_effect=fail):
                    with self.assertRaises((ConnectorError, RuntimeError)):
                        getattr(conn, method)('SELECT 1')
                self.assertEqual(len(paths), 1)
                self.assertFalse(os.path.exists(paths[0]))


class TestConnectorConstructor(unittest.TestCase):
    """Constructor and config handling."""

    def test_defaults(self):
        c = MySQLConnection(host="localhost")
        self.assertEqual(c.host, "localhost")
        self.assertEqual(c.port, 3306)
        self.assertIsNone(c.user)
        self.assertIsNone(c.password)

    def test_port_coerces_to_int(self):
        c = MySQLConnection(host="x", port="3307")
        self.assertEqual(c.port, 3307)

    def test_port_none_becomes_default(self):
        c = MySQLConnection(host="x", port=None)
        self.assertEqual(c.port, 3306)

    def test_ssl_fields_stored(self):
        c = MySQLConnection(
            host="rds.example.com",
            ssl_mode="VERIFY_IDENTITY",
            ssl_ca="/path/bundle.pem",
            ssl_cert="/path/client.pem",
            ssl_key="/path/client.key",
        )
        self.assertEqual(c.ssl_mode, "VERIFY_IDENTITY")
        self.assertEqual(c.ssl_ca, "/path/bundle.pem")
        self.assertEqual(c.ssl_cert, "/path/client.pem")
        self.assertEqual(c.ssl_key, "/path/client.key")


class TestDefaultsFile(unittest.TestCase):
    """Password and SSL handling go through the defaults-extra-file."""

    def _inspect_file(self, c):
        path = c._ensure_defaults_file()
        try:
            st = os.stat(path)
            mode = stat.S_IMODE(st.st_mode)
            with open(path) as f:
                content = f.read()
            return path, mode, content
        finally:
            c.close()

    @unittest.skipUnless(os.name == "posix", "Windows ignores POSIX file modes")
    def test_defaults_file_is_mode_0600(self):
        c = MySQLConnection(host="h", user="u", password="secret")
        _, mode, _ = self._inspect_file(c)
        self.assertEqual(mode, 0o600, "defaults file must be mode 0600 (got %o)" % mode)

    def test_defaults_file_has_client_section(self):
        c = MySQLConnection(host="h", user="u", password="p")
        _, _, content = self._inspect_file(c)
        self.assertIn("[client]", content)
        self.assertIn('host="h"', content)
        self.assertIn('user="u"', content)

    def test_tcp_transport_is_explicit_for_localhost_and_remote_hosts(self):
        for host in ('localhost', '127.0.0.1', 'db.example', '::1'):
            with self.subTest(host=host), MySQLConnection(host=host, port=3317) as conn:
                content = conn._build_defaults_file_content()
                self.assertIn('protocol=TCP\n', content)
                self.assertIn('port=3317\n', content)
                self.assertNotIn('socket=', content)

    def test_password_is_quoted(self):
        """Passwords with # / ; / = must be quoted so the INI parser in
        the CLI does not interpret them as comment delimiters."""
        c = MySQLConnection(host="h", user="u", password='p#a;s"s=word')
        _, _, content = self._inspect_file(c)
        self.assertIn('password="p#a;s\\"s=word"', content)

    def test_ssl_options_written(self):
        c = MySQLConnection(
            host="h", user="u", password="p",
            ssl_mode="VERIFY_IDENTITY",
            ssl_ca="/ca.pem",
            ssl_cert="/c.pem",
            ssl_key="/k.pem",
            ssl_cipher="AES256",
        )
        _, _, content = self._inspect_file(c)
        self.assertIn('ssl-mode="VERIFY_IDENTITY"', content)
        self.assertIn('ssl-ca="/ca.pem"', content)
        self.assertIn('ssl-cert="/c.pem"', content)
        self.assertIn('ssl-key="/k.pem"', content)
        self.assertIn('ssl-cipher="AES256"', content)

    def test_defaults_file_deleted_on_close(self):
        c = MySQLConnection(host="h", user="u", password="p")
        path = c._ensure_defaults_file()
        self.assertTrue(os.path.exists(path))
        c.close()
        self.assertFalse(os.path.exists(path))

    def test_close_is_idempotent(self):
        c = MySQLConnection(host="h", user="u", password="p")
        c._ensure_defaults_file()
        c.close()
        c.close()  # must not raise

    def test_context_manager_closes(self):
        with MySQLConnection(host="h", user="u", password="p") as c:
            path = c._ensure_defaults_file()
            self.assertTrue(os.path.exists(path))
        self.assertFalse(os.path.exists(path))

    def test_defaults_file_works_without_fchmod(self):
        """Windows has no os.fchmod: the file is still written and removed."""
        class OsWithoutFchmod(object):
            def __getattr__(self, name):
                if name == "fchmod":
                    raise AttributeError(name)
                return getattr(os, name)
        with mock.patch("myflames.connector.os", OsWithoutFchmod()):
            c = MySQLConnection(host="h", user="u", password="p#w")
            path = c._ensure_defaults_file()
            with open(path, encoding="utf-8") as f:
                content = f.read()
            c.close()
        self.assertIn('password="p#w"', content)
        self.assertFalse(os.path.exists(path))

    def test_defaults_file_is_removed_when_writing_fails(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch("tempfile.tempdir", directory), \
                mock.patch.object(MySQLConnection, "_build_defaults_file_content",
                                  side_effect=RuntimeError("boom")):
            c = MySQLConnection(host="h", user="u", password="p")
            with self.assertRaisesRegex(RuntimeError, "boom"):
                c._ensure_defaults_file()
            self.assertEqual(os.listdir(directory), [])
            self.assertIsNone(c._defaults_file_path)


class TestLoginConsentSinks(unittest.TestCase):
    """Direct credential helpers must enforce the saved-peer guard themselves."""

    def test_refused_guard_never_creates_option_file(self):
        from myflames.connection_groups import ProfileReadError
        with MySQLConnection(host='db.example', user='dba', password='secret') as conn:
            conn._login_guard = mock.Mock(side_effect=ProfileReadError('Consent revoked.'))
            with mock.patch.object(connector.tempfile, 'mkstemp', return_value=(123, 'unused.cnf')) as create, \
                    mock.patch.object(connector.os, 'fdopen') as open_file, \
                    mock.patch.object(connector.os, 'fchmod', create=True) as chmod, \
                    mock.patch.object(conn, '_build_defaults_file_content', return_value='[client]\n') as content:
                with self.assertRaises(ProfileReadError):
                    conn._create_defaults_file()
            conn._login_guard.assert_called_once_with()
            create.assert_not_called()
            open_file.assert_not_called()
            chmod.assert_not_called()
            content.assert_not_called()

    def test_refused_guard_never_acquires_tunnel(self):
        from myflames.connection_groups import ProfileReadError
        from myflames import ssh_tunnel
        with MySQLConnection(host='db.example', password='secret', ssh_host='jump.example') as conn:
            conn._login_guard = mock.Mock(side_effect=ProfileReadError('Consent revoked.'))
            with mock.patch.object(ssh_tunnel, 'spec_of') as spec, \
                    mock.patch.object(ssh_tunnel.TUNNELS, 'acquire') as acquire:
                with self.assertRaises(ProfileReadError):
                    conn._acquire_tunnel()
            conn._login_guard.assert_called_once_with()
            spec.assert_not_called()
            acquire.assert_not_called()

    def test_unguarded_connection_keeps_file_and_tunnel_helpers(self):
        from myflames import ssh_tunnel
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(connector.tempfile, 'tempdir', directory), \
                MySQLConnection(host='db.example', user='dba', password='secret', ssh_host='jump.example') as conn:
            path = conn._create_defaults_file(('127.0.0.1', 13306))
            try:
                with open(path) as handle:
                    content = handle.read()
                self.assertIn('password="secret"\n', content)
                self.assertIn('host="127.0.0.1"\n', content)
                self.assertIn('port=13306\n', content)
                with mock.patch.object(ssh_tunnel.TUNNELS, 'acquire', return_value=mock.sentinel.lease) as acquire:
                    self.assertIs(conn._acquire_tunnel(), mock.sentinel.lease)
                acquire.assert_called_once_with(ssh_tunnel.spec_of(conn))
            finally:
                os.unlink(path)


class TestBinaryResolution(unittest.TestCase):
    """Binary lookup order: override → mysql → mariadb."""

    def setUp(self):
        from myflames import client_tools
        patch = mock.patch.object(client_tools, 'snapshot', return_value=[])
        patch.start()
        self.addCleanup(patch.stop)

    def test_explicit_binary_override(self):
        c = MySQLConnection(host="h", binary="/opt/mysql/bin/mysql")
        self.assertEqual(c._resolve_binary(), "/opt/mysql/bin/mysql")

    def test_prefers_mysql_over_mariadb(self):
        c = MySQLConnection(host="h")
        from myflames import client_tools
        candidates = [dict(name='mysql', path='/bin/mysql', realpath='/bin/mysql', bundled=False)]
        with mock.patch.object(client_tools, 'snapshot', return_value=candidates), \
                mock.patch.object(connector, 'checked_program', return_value='/bin/mysql'):
            self.assertEqual(c._resolve_binary(), "/bin/mysql")

    def test_falls_back_to_mariadb(self):
        c = MySQLConnection(host="h")
        from myflames import client_tools
        candidates = [dict(name='mariadb', path='/bin/mariadb', realpath='/bin/mariadb', bundled=False)]
        with mock.patch.object(client_tools, 'snapshot', return_value=candidates), \
                mock.patch.object(connector, 'checked_program', return_value='/bin/mariadb'):
            self.assertEqual(c._resolve_binary(), "/bin/mariadb")

    def test_error_when_binary_missing(self):
        c = MySQLConnection(host="h")
        with mock.patch.object(MySQLConnection, "_which", staticmethod(lambda n: None)), \
                mock.patch.dict(os.environ, {"MYFLAMES_BUNDLED_CLIENT_DIR": ""}):
            with self.assertRaises(ConnectorError):
                c._resolve_binary()


@unittest.skipIf(os.name == 'nt', 'POSIX executable fixtures; Windows names tested separately')
class TestClientSelection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.old_default = connector.client_choices()
        connector.set_client_choices({})
        self.addCleanup(connector.set_client_choices, self.old_default)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                         'PATH': '', 'MYFLAMES_SECRET_BACKEND': 'vault',
                                         'MYFLAMES_BUNDLED_CLIENT_DIR': '', 'MYSQL_PWD': 'must-not-leak', 'AWS_SECRET_ACCESS_KEY': 'must-not-leak'})
        env.start()
        self.addCleanup(env.stop)
        from myflames import client_tools
        patch = mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ())
        patch.start()
        self.addCleanup(patch.stop)
        client_tools._FACTS.clear()
        client_tools._PROBE_CACHE.clear()

    def binary(self, name='mysql', body='print("mysql Ver 8.4.0")', folder='bin'):
        # The real temp path (macOS /var is a link): a chosen client runs by its real path.
        directory = os.path.join(os.path.realpath(self.temp.name), folder)
        private_client_dir(directory)
        path = os.path.join(directory, name)
        with open(path, 'w') as stream:
            stream.write('#!' + sys.executable + '\n' + body + '\n')
        os.chmod(path, 0o700)
        return path

    def test_missing_error_is_typed_and_has_exact_workspace_message(self):
        with self.assertRaises(connector.ClientMissingError) as caught:
            MySQLConnection(host="localhost")._resolve_binary()
        self.assertIsInstance(caught.exception, ConnectorError)
        self.assertEqual(caught.exception.code, 'client-missing')
        self.assertEqual(str(caught.exception),
                         'myflames could not find the MySQL or MariaDB command-line client (mysql or mariadb).')
        self.assertNotIn('--mysql-binary', str(caught.exception))



    def test_probe_checks_argv_and_isolates_credentials_and_login_files(self):
        body = ("import os, sys\n"
                "assert sys.argv[1:] == ['--no-defaults', '--version']\n"
                "assert 'MYSQL_PWD' not in os.environ and 'AWS_SECRET_ACCESS_KEY' not in os.environ\n"
                "assert os.environ['HOME'] == os.environ['USERPROFILE']\n"
                "assert not os.path.exists(os.environ['MYSQL_TEST_LOGIN_FILE'])\n"
                "assert not os.listdir(os.environ['HOME'])\n"
                "print('mysql Ver 8.4.0')")
        path = self.binary(body=body, folder='has spaces')
        self.assertEqual(connector.probe_client(path), {'path': path, 'name': 'mysql', 'version': 'mysql Ver 8.4.0'})

    def test_probe_refuses_relative_missing_directory_wrong_name_and_directory_symlink(self):
        path = self.binary()
        directory = os.path.join(self.temp.name, 'directory', 'mysql')
        os.makedirs(directory)
        link = os.path.join(self.temp.name, 'mariadb')
        os.symlink(directory, link)
        for candidate in ('mysql', os.path.join(self.temp.name, 'mysql'), directory, link,
                          self.binary('other'), None, 42, '', path + '\0'):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                connector.probe_client(candidate)

    def test_probe_refuses_nonzero_unrecognized_and_oversized_output(self):
        for body in ('print("mysql 8.4"); raise SystemExit(2)', 'print("unrelated 8.4.0")',
                     'print("mysql " + "x" * 20000)'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                connector.probe_client(self.binary(body=body))

    def test_file_symlink_and_stderr_banner_are_usable(self):
        path = self.binary(body='import sys; print("MariaDB 11.4", file=sys.stderr)', folder='target')
        link = os.path.join(self.temp.name, 'mariadb')
        os.symlink(path, link)
        self.assertEqual(connector.probe_client(link)['version'], 'MariaDB 11.4')

    def test_non_executable_client_is_refused(self):
        path = self.binary()
        os.chmod(path, 0o600)
        with self.assertRaisesRegex(ValueError, 'Could not run'):
            connector.probe_client(path)

    def test_writable_client_and_nonsticky_folder_are_refused_before_execution(self):
        path = self.binary()
        folder = os.path.dirname(path)
        for file_mode, folder_mode in ((0o777, 0o755), (0o775, 0o755),
                                       (0o755, 0o777), (0o755, 0o775)):
            with self.subTest(file_mode=file_mode, folder_mode=folder_mode):
                os.chmod(path, file_mode)
                os.chmod(folder, folder_mode)
                with mock.patch.object(connector, '_run_bounded') as run, \
                        mock.patch.object(connector, '_private_group', return_value=False):
                    with self.assertRaisesRegex(ValueError, 'can be changed by other users'):
                        connector.probe_client(path)
                    run.assert_not_called()

    def _fake_stat(self, original, uid=None, mode=None):
        fields = list(original)
        if uid is not None:
            fields[4] = uid
        if mode is not None:
            fields[0] = mode
        return os.stat_result(fields)

    def test_writable_sticky_folder_is_accepted_only_when_root_owns_it(self):
        path = self.binary()
        folder = os.path.dirname(path)
        real_lstat = os.lstat
        real_uid = os.geteuid()
        user_uid = real_uid or 501
        for owner, mode, accepted in ((0, 0o1777, True), (0, 0o777, False),
                                      (user_uid, 0o1777, False), (user_uid + 1, 0o1777, False)):
            def lstat(candidate, *args, **kwargs):
                info = real_lstat(candidate, *args, **kwargs)
                return self._fake_stat(info, owner, stat.S_IFDIR | mode) if candidate == folder else info
            with self.subTest(owner=owner, mode=mode), \
                    mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                    mock.patch.object(connector.os, 'lstat', side_effect=lstat):
                if accepted:
                    self.assertEqual(connector.probe_client(path)['path'], path)
                else:
                    with self.assertRaisesRegex(ValueError, 'can be changed by other users'):
                        connector.probe_client(path)

    def test_macos_admin_group_write_is_accepted_but_not_others(self):
        # Homebrew's /opt/homebrew/bin and /Applications are writable by the
        # admin group (gid 80), which can already act as root; other gids and
        # any write for others stay refused, and only on macOS.
        path = self.binary()
        folder = os.path.dirname(path)
        real_lstat = os.lstat
        user_uid = os.geteuid() or 501
        for platform, gid, mode, accepted in (('darwin', 80, 0o775, True), ('darwin', 20, 0o775, False),
                                              ('darwin', 80, 0o777, False), ('linux', 80, 0o775, False)):
            def lstat(candidate, *args, **kwargs):
                info = real_lstat(candidate, *args, **kwargs)
                if candidate != folder:
                    return info
                fields = list(self._fake_stat(info, user_uid, stat.S_IFDIR | mode))
                fields[5] = gid
                return os.stat_result(fields)
            with self.subTest(platform=platform, gid=gid, mode=oct(mode)), \
                    mock.patch.object(connector.sys, 'platform', platform), \
                    mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                    mock.patch.object(connector.os, 'lstat', side_effect=lstat):
                if accepted:
                    self.assertEqual(connector.probe_client(path)['path'], path)
                else:
                    with self.assertRaisesRegex(ValueError, 'can be changed by other users'):
                        connector.probe_client(path)

    def _upg_trust_fixture(self, group_text, passwd_text):
        etc_dir = os.path.join(self.temp.name, 'etc')
        os.makedirs(etc_dir, exist_ok=True)
        group_file = os.path.join(etc_dir, 'group')
        passwd_file = os.path.join(etc_dir, 'passwd')
        with open(group_file, 'w', encoding='utf-8') as handle:
            handle.write(group_text)
        with open(passwd_file, 'w', encoding='utf-8') as handle:
            handle.write(passwd_text)

        def read(etc_path):
            target = {'/etc/group': group_file, '/etc/passwd': passwd_file}[etc_path]
            with open(target, 'r', encoding='utf-8') as handle:
                return handle.read()

        return group_file, passwd_file, read

    def test_linux_user_private_group_trust_rules(self):
        path = self.binary()
        folder = os.path.dirname(path)
        real_lstat = os.lstat
        user_uid = 1003
        user_gid = 1003
        base_passwd = 'root:x:0:0:root:/root:/bin/bash\ntester:x:1003:1003:Tester:/home/tester:/bin/bash\n'
        pw_entry = type('Passwd', (), {'pw_name': 'tester'})()
        expected_error = 'The database client or a folder above it can be changed by other users.'

        cases = [
            ('linux_empty_members', 'linux', 0o775, 0o775, user_gid,
             'root:x:0:\ntester:x:1003:\n', base_passwd, True),
            ('linux_self_member', 'linux', 0o775, 0o775, user_gid,
             'tester:x:1003:tester\n', base_passwd, True),
            ('linux_legacy_platform_prefix', 'linux2', 0o775, 0o755, user_gid,
             'tester:x:1003:\n', base_passwd, True),
            ('linux_second_member', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:tester,other\n', base_passwd, False),
            ('linux_duplicate_gid_second_member', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:\nother:x:1003:bob\n', base_passwd, False),
            ('linux_other_passwd_user_with_primary_gid', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:\n',
             base_passwd + 'other:x:1004:1003:Other:/home/other:/bin/bash\n', False),
            ('linux_gid_missing_from_group', 'linux', 0o775, 0o755, user_gid,
             'root:x:0:\n', base_passwd, False),
            ('linux_group_name_differs', 'linux', 0o775, 0o755, user_gid,
             'developers:x:1003:\n', base_passwd, False),
            ('linux_world_write_with_private_group', 'linux', 0o777, 0o755, user_gid,
             'tester:x:1003:\n', base_passwd, False),
            ('linux_world_write_on_file_with_private_group', 'linux', 0o755, 0o777, user_gid,
             'tester:x:1003:\n', base_passwd, False),
            ('linux_oversized_group', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:\n' + ('#' * (4 * 1024 * 1024)), base_passwd, False),
            ('linux_oversized_passwd', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:\n', base_passwd + ('#' * (4 * 1024 * 1024)), False),
            ('linux_malformed_group_line', 'linux', 0o775, 0o755, user_gid,
             'tester:x:1003:\n+:::\n', base_passwd, False),
            ('darwin_private_group_refused', 'darwin', 0o775, 0o755, user_gid,
             'tester:x:1003:\n', base_passwd, False),
        ]

        for name, platform, folder_mode, file_mode, gid, group_text, passwd_text, accepted in cases:
            _group_file, _passwd_file, read = self._upg_trust_fixture(group_text, passwd_text)

            def lstat(candidate, _folder_mode=folder_mode, _file_mode=file_mode, _gid=gid):
                info = real_lstat(candidate)
                fields = list(info)
                if fields[4] != 0:
                    fields[4] = user_uid
                    fields[5] = user_gid
                if candidate == folder:
                    fields[0] = stat.S_IFDIR | _folder_mode
                    fields[4] = user_uid
                    fields[5] = _gid
                elif candidate == path:
                    fields[0] = stat.S_IFREG | _file_mode
                    fields[4] = user_uid
                    fields[5] = _gid
                return os.stat_result(fields)

            def no_acl(_candidate, _attr, follow_symlinks=False):
                raise OSError(errno.ENODATA, 'no acl')

            with self.subTest(name=name), \
                    mock.patch.object(connector.sys, 'platform', platform), \
                    mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                    mock.patch.object(connector.os, 'getegid', return_value=user_gid), \
                    mock.patch('pwd.getpwuid', return_value=pw_entry):
                if accepted:
                    connector._check_client_trust(path, _lstat=lstat, _read=read, _getxattr=no_acl)
                else:
                    with self.assertRaises(ValueError) as caught:
                        connector._check_client_trust(path, _lstat=lstat, _read=read, _getxattr=no_acl)
                    self.assertEqual(str(caught.exception), expected_error)

    def test_linux_user_private_group_refuses_signed_numbers(self):
        import pwd
        name = pwd.getpwuid(os.geteuid()).pw_name
        uid, gid = os.geteuid(), os.getegid()
        good_group = '%s:x:%d:\n' % (name, gid)
        good_passwd = '%s:x:%d:%d::/h:/bin/sh\n' % (name, uid, gid)
        files = {'/etc/group': good_group, '/etc/passwd': good_passwd}
        self.assertTrue(connector._private_group(gid, _read=files.__getitem__))
        for group, users in (('%s:x:-%d:\n' % (name, gid), good_passwd),
                             (good_group, '%s:x:-%d:%d::/h:/bin/sh\n' % (name, uid, gid)),
                             (good_group, '%s:x:%d:-%d::/h:/bin/sh\n' % (name, uid, gid))):
            files = {'/etc/group': group, '/etc/passwd': users}
            self.assertFalse(connector._private_group(gid, _read=files.__getitem__), (group, users))

    def test_linux_user_private_group_refuses_oversized_numbers_without_raising(self):
        import pwd
        name = pwd.getpwuid(os.geteuid()).pw_name
        gid = os.getegid()
        huge = '9' * 5000
        passwd = '%s:x:%d:%d::/home/u:/bin/sh\n' % (name, os.geteuid(), gid)
        for group, users in (('%s:x:%s:\n' % (name, huge), passwd),
                             ('%s:x:%d:\n' % (name, gid), '%s:x:%s:%d::/h:/bin/sh\n' % (name, huge, gid)),
                             ('%s:x:%d:\n' % (name, gid), '%s:x:%d:%s::/h:/bin/sh\n' % (name, os.geteuid(), huge))):
            files = {'/etc/group': group, '/etc/passwd': users}
            self.assertFalse(connector._private_group(gid, _read=files.__getitem__))

    def test_linux_user_private_group_caching_and_bounded_reads(self):
        target = self.binary(folder='upg-target')
        target_dir = os.path.dirname(target)
        alias_dir = os.path.join(os.path.realpath(self.temp.name), 'upg-alias')
        private_client_dir(alias_dir)
        link = os.path.join(alias_dir, 'mysql')
        os.symlink(target, link)
        real_lstat = os.lstat
        user_uid = 1003
        user_gid = 1003
        pw_entry = type('Passwd', (), {'pw_name': 'tester'})()
        expected_error = 'The database client or a folder above it can be changed by other users.'

        group_file, passwd_file, base_read = self._upg_trust_fixture(
            'tester:x:1003:\n',
            'tester:x:1003:1003:Tester:/home/tester:/bin/bash\n')
        reads = []

        def counting_read(etc_path):
            reads.append(etc_path)
            return base_read(etc_path)

        def lstat(candidate):
            info = real_lstat(candidate)
            fields = list(info)
            if fields[4] != 0:
                fields[4] = user_uid
                fields[5] = user_gid
            if candidate in (alias_dir, target_dir):
                fields[0] = stat.S_IFDIR | 0o775
            elif candidate == target:
                fields[0] = stat.S_IFREG | 0o775
            return os.stat_result(fields)

        def no_acl(_candidate, _attr, follow_symlinks=False):
            raise OSError(errno.ENODATA, 'no acl')

        with mock.patch.object(connector.sys, 'platform', 'linux'), \
                mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                mock.patch.object(connector.os, 'getegid', return_value=user_gid), \
                mock.patch('pwd.getpwuid', return_value=pw_entry):
            # One call caches across alias_dir, target_dir, and target.
            connector._check_client_trust(link, _lstat=lstat, _read=counting_read, _getxattr=no_acl)
            self.assertEqual(reads, ['/etc/group', '/etc/passwd'])

            # Changes between calls take effect immediately (no module cache).
            with open(group_file, 'w', encoding='utf-8') as handle:
                handle.write('tester:x:1003:tester,other\n')
            with self.assertRaises(ValueError) as caught:
                connector._check_client_trust(link, _lstat=lstat, _read=counting_read, _getxattr=no_acl)
            self.assertEqual(str(caught.exception), expected_error)
            self.assertEqual(reads, ['/etc/group', '/etc/passwd', '/etc/group', '/etc/passwd'])

            # Default reader enforces 4 MiB boundary and fails closed on OSError.
            real_open = open
            exact_prefix = 'tester:x:1003:\n'
            exact_pad = '#' * (4 * 1024 * 1024 - len(exact_prefix))
            with open(group_file, 'w', encoding='utf-8') as handle:
                handle.write(exact_prefix + exact_pad)

            def fake_open(path_arg, *args, **kwargs):
                mapped = {'/etc/group': group_file, '/etc/passwd': passwd_file}.get(path_arg, path_arg)
                return real_open(mapped, *args, **kwargs)

            with mock.patch('builtins.open', side_effect=fake_open):
                self.assertTrue(connector._private_group(user_gid))
                with real_open(group_file, 'a', encoding='utf-8') as handle:
                    handle.write('#')
                self.assertFalse(connector._private_group(user_gid))

            def failing_read(_etc_path):
                raise PermissionError('denied')

            with self.assertRaises(ValueError) as caught:
                connector._check_client_trust(link, _lstat=lstat, _read=failing_read, _getxattr=no_acl)
            self.assertEqual(str(caught.exception), expected_error)

    def test_linux_upg_r2_nis_group_and_passwd_rules(self):
        path = self.binary()
        folder = os.path.dirname(path)
        real_lstat = os.lstat
        user_uid = 1003
        user_gid = 1003
        base_group = 'tester:x:1003:\n'
        base_passwd = 'root:x:0:0:root:/root:/bin/bash\ntester:x:1003:1003:Tester:/home/tester:/bin/bash\n'
        pw_entry = type('Passwd', (), {'pw_name': 'tester'})()
        expected_error = 'The database client or a folder above it can be changed by other users.'

        def no_acl(_candidate, _attr, follow_symlinks=False):
            raise OSError(errno.ENODATA, 'no acl')

        def lstat(candidate):
            info = real_lstat(candidate)
            fields = list(info)
            if fields[4] != 0:
                fields[4] = user_uid
                fields[5] = user_gid
            if candidate == folder:
                fields[0] = stat.S_IFDIR | 0o775
                fields[4] = user_uid
                fields[5] = user_gid
            elif candidate == path:
                fields[0] = stat.S_IFREG | 0o755
                fields[4] = user_uid
                fields[5] = user_gid
            return os.stat_result(fields)

        cases = [
            ('nis_plus_in_group', base_group + '+nis:x:2000:\n', base_passwd, False),
            ('nis_minus_in_group', base_group + '-nis:x:2000:\n', base_passwd, False),
            ('nis_plus_bare_in_group', base_group + '+\n', base_passwd, False),
            ('nis_plus_in_passwd', base_group, base_passwd + '+nis:x:2000:2000:::\n', False),
            ('nis_minus_in_passwd', base_group, base_passwd + '-nis:x:2000:2000:::\n', False),
            ('comments_with_nis_chars_allowed', '# +comment\n' + base_group, '# -comment\n' + base_passwd, True),
            ('group_five_fields_for_gid', 'tester:x:1003::extra\n', base_passwd, False),
            ('group_empty_name_for_gid', ':x:1003:\n', base_passwd, False),
            ('group_second_entry_empty_name_for_gid', base_group + ':x:1003:\n', base_passwd, False),
            ('group_duplicate_self_member', 'tester:x:1003:tester,tester\n', base_passwd, False),
            ('passwd_missing_current_user', base_group, 'root:x:0:0:root:/root:/bin/bash\n', False),
            ('passwd_wrong_username_same_uid_gid', base_group,
             'other:x:1003:1003:Other:/home/other:/bin/bash\n', False),
            ('passwd_duplicate_gid_other_username', base_group,
             base_passwd + 'other:x:1003:1003:Other:/home/other:/bin/bash\n', False),
            ('passwd_user_wrong_primary_gid', base_group,
             'tester:x:1003:9999:Tester:/home/tester:/bin/bash\n', False),
        ]

        for name, group_text, passwd_text, accepted in cases:
            _group_file, _passwd_file, read = self._upg_trust_fixture(group_text, passwd_text)
            with self.subTest(name=name), \
                    mock.patch.object(connector.sys, 'platform', 'linux'), \
                    mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                    mock.patch.object(connector.os, 'getegid', return_value=user_gid), \
                    mock.patch('pwd.getpwuid', return_value=pw_entry):
                if accepted:
                    self.assertTrue(connector._private_group(user_gid, _read=read))
                    connector._check_client_trust(path, _lstat=lstat, _read=read, _getxattr=no_acl)
                else:
                    self.assertFalse(connector._private_group(user_gid, _read=read))
                    with self.assertRaises(ValueError) as caught:
                        connector._check_client_trust(path, _lstat=lstat, _read=read, _getxattr=no_acl)
                    self.assertEqual(str(caught.exception), expected_error)

    def test_linux_upg_r2_xattr_acl_rules(self):
        path = self.binary()
        folder = os.path.dirname(path)
        real_lstat = os.lstat
        user_uid = 1003
        user_gid = 1003
        pw_entry = type('Passwd', (), {'pw_name': 'tester'})()
        expected_error = 'The database client or a folder above it can be changed by other users.'
        _group_file, _passwd_file, read = self._upg_trust_fixture(
            'tester:x:1003:\n',
            'tester:x:1003:1003:Tester:/home/tester:/bin/bash\n')

        def make_lstat(folder_mode, file_mode, gid=user_gid):
            def lstat(candidate):
                info = real_lstat(candidate)
                fields = list(info)
                if fields[4] != 0:
                    fields[4] = user_uid
                    fields[5] = user_gid
                if candidate == folder:
                    fields[0] = stat.S_IFDIR | folder_mode
                    fields[4] = user_uid
                    fields[5] = gid
                elif candidate == path:
                    fields[0] = stat.S_IFREG | file_mode
                    fields[4] = user_uid
                    fields[5] = gid
                return os.stat_result(fields)
            return lstat

        seen_calls = []

        def acl_on_folder(candidate, attr, follow_symlinks=False):
            seen_calls.append((candidate, attr, follow_symlinks))
            if candidate == folder and attr == 'system.posix_acl_access':
                return b'\x02\x00\x00\x00'
            raise OSError(errno.ENODATA, 'no acl')

        def nfs4_acl_on_file(candidate, attr, follow_symlinks=False):
            seen_calls.append((candidate, attr, follow_symlinks))
            if candidate == path and attr == 'system.nfs4_acl':
                return b'\x00\x00\x00\x01'
            raise OSError(errno.ENODATA, 'no acl')

        def make_errno_reader(err_posix, err_nfs4):
            def reader(candidate, attr, follow_symlinks=False):
                seen_calls.append((candidate, attr, follow_symlinks))
                code = err_posix if attr == 'system.posix_acl_access' else err_nfs4
                raise OSError(code, os.strerror(code))
            return reader

        with mock.patch.object(connector.sys, 'platform', 'linux'), \
                mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                mock.patch.object(connector.os, 'getegid', return_value=user_gid), \
                mock.patch('pwd.getpwuid', return_value=pw_entry):
            with self.assertRaises(ValueError) as caught:
                connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755),
                                              _read=read, _getxattr=acl_on_folder)
            self.assertEqual(str(caught.exception), expected_error)
            self.assertIn((folder, 'system.posix_acl_access', False), seen_calls)

            seen_calls.clear()
            with self.assertRaises(ValueError) as caught:
                connector._check_client_trust(path, _lstat=make_lstat(0o755, 0o775),
                                              _read=read, _getxattr=nfs4_acl_on_file)
            self.assertEqual(str(caught.exception), expected_error)
            self.assertIn((path, 'system.nfs4_acl', False), seen_calls)

            for err_posix, err_nfs4 in ((errno.ENODATA, errno.ENODATA),
                                        (errno.ENOTSUP, errno.ENOTSUP),
                                        (errno.EOPNOTSUPP, errno.ENODATA)):
                seen_calls.clear()
                connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755),
                                              _read=read,
                                              _getxattr=make_errno_reader(err_posix, err_nfs4))
                self.assertEqual(
                    [(c, a, fl) for c, a, fl in seen_calls if c == folder],
                    [(folder, 'system.posix_acl_access', False),
                     (folder, 'system.nfs4_acl', False)])

            for bad_errno in (errno.EACCES, errno.EIO):
                with self.subTest(bad_errno=bad_errno), self.assertRaises(ValueError) as caught:
                    connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755),
                                                  _read=read,
                                                  _getxattr=make_errno_reader(bad_errno, errno.ENODATA))
                self.assertEqual(str(caught.exception), expected_error)

            with mock.patch.object(connector.os, 'getxattr', None, create=True):
                with self.assertRaises(ValueError) as caught:
                    connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755), _read=read)
                self.assertEqual(str(caught.exception), expected_error)

        def fail_if_called(*_args, **_kwargs):
            raise AssertionError('getxattr must never be called off Linux')

        with mock.patch.object(connector.sys, 'platform', 'darwin'), \
                mock.patch.object(connector.os, 'geteuid', return_value=user_uid), \
                mock.patch.object(connector.os, 'getegid', return_value=user_gid), \
                mock.patch('pwd.getpwuid', return_value=pw_entry):
            connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755, gid=connector._MACOS_ADMIN_GID),
                                          _read=read, _getxattr=fail_if_called)
            with self.assertRaises(ValueError) as caught:
                connector._check_client_trust(path, _lstat=make_lstat(0o775, 0o755, gid=user_gid),
                                              _read=read, _getxattr=fail_if_called)
            self.assertEqual(str(caught.exception), expected_error)

    def test_client_trust_r2_symlink_bounce_and_loop_limit(self):
        expected_error = 'The database client or a folder above it can be changed by other users.'
        real_root = os.path.realpath(self.temp.name)
        trusted_real = self.binary(folder='trusted-real')
        bounce_dir = os.path.join(real_root, 'bounce-0777')
        os.mkdir(bounce_dir)
        os.chmod(bounce_dir, 0o777)
        hop_link = os.path.join(bounce_dir, 'hop')
        os.symlink(trusted_real, hop_link)
        alias_dir = private_client_dir(os.path.join(real_root, 'trusted-alias'))
        client_link = os.path.join(str(alias_dir), 'mysql')
        os.symlink(hop_link, client_link)

        self.assertEqual(os.path.realpath(client_link), trusted_real)
        connector._check_client_trust(trusted_real)
        with self.assertRaises(ValueError) as caught:
            connector._check_client_trust(client_link)
        self.assertEqual(str(caught.exception), expected_error)

        # Intermediate directory bounce whose final realpath is trusted is also refused.
        bounce_sub = os.path.join(bounce_dir, 'sub')
        os.mkdir(bounce_sub, 0o755)
        os.symlink(os.path.dirname(trusted_real), os.path.join(bounce_sub, 'back'))
        dir_link = os.path.join(str(alias_dir), 'dirlink')
        os.symlink(bounce_sub, dir_link)
        bounced_via_dir = os.path.join(dir_link, 'back', 'mysql')
        self.assertEqual(os.path.realpath(bounced_via_dir), trusted_real)
        with self.assertRaises(ValueError) as caught:
            connector._check_client_trust(bounced_via_dir)
        self.assertEqual(str(caught.exception), expected_error)

        # Intermediate symlink owned by another user is refused even if folder is 0755.
        safe_hop_dir = private_client_dir(os.path.join(real_root, 'safe-hop'))
        safe_hop_link = os.path.join(str(safe_hop_dir), 'hop')
        os.symlink(trusted_real, safe_hop_link)
        link_to_other_user_link = os.path.join(str(alias_dir), 'other-owner-hop')
        os.symlink(safe_hop_link, link_to_other_user_link)
        real_lstat = os.lstat

        def other_owner_hop(candidate):
            info = real_lstat(candidate)
            if candidate == safe_hop_link:
                return self._fake_stat(info, uid=os.geteuid() + 1)
            return info

        with self.assertRaises(ValueError) as caught:
            connector._check_client_trust(link_to_other_user_link, _lstat=other_owner_hop)
        self.assertEqual(str(caught.exception), expected_error)

        # Symlink loop stops at 40 hops.
        loop_dir = private_client_dir(os.path.join(real_root, 'loop-dir'))
        loop_a = os.path.join(str(loop_dir), 'a')
        loop_b = os.path.join(str(loop_dir), 'b')
        os.symlink('b', loop_a)
        os.symlink('a', loop_b)
        readlink_calls = []

        def counting_readlink(candidate):
            readlink_calls.append(candidate)
            return os.readlink(candidate)

        with self.assertRaises(ValueError) as caught:
            connector._check_client_trust(loop_a, _readlink=counting_readlink)
        self.assertEqual(str(caught.exception), expected_error)
        self.assertEqual(len(readlink_calls), 40)

        # Exactly 40 chained symlinks pass; 41 chained symlinks fail at 40 readlinks.
        chain_dir = private_client_dir(os.path.join(real_root, 'chain-dir'))
        target_name = 'target'
        chain_target = os.path.join(str(chain_dir), target_name)
        with open(chain_target, 'w', encoding='utf-8') as handle:
            handle.write('binary')
        os.chmod(chain_target, 0o700)
        prev_name = target_name
        for index in range(41):
            link_name = 'link-%02d' % index
            os.symlink(prev_name, os.path.join(str(chain_dir), link_name))
            prev_name = link_name

        readlink_calls.clear()
        connector._check_client_trust(os.path.join(str(chain_dir), 'link-39'), _readlink=counting_readlink)
        self.assertEqual(len(readlink_calls), 40)

        readlink_calls.clear()
        with self.assertRaises(ValueError) as caught:
            connector._check_client_trust(os.path.join(str(chain_dir), 'link-40'), _readlink=counting_readlink)
        self.assertEqual(str(caught.exception), expected_error)
        self.assertEqual(len(readlink_calls), 40)

    def test_a_mysql_link_to_a_versioned_file_is_a_valid_choice(self):
        # Code review D7: the name rule applies to the chosen path; the resolved
        # (versioned) file is probed and run.
        real = self.binary(name='mysql-8.4')
        alias_folder = os.path.join(os.path.realpath(self.temp.name), 'links')
        private_client_dir(alias_folder)
        alias = os.path.join(alias_folder, 'mysql')
        os.symlink(real, alias)
        self.assertEqual(connector.probe_client(alias)['name'], 'mysql')
        connector.set_client_choices({'mysql': alias})
        self.addCleanup(connector.set_client_choices, {})
        self.assertEqual(MySQLConnection(host='localhost')._resolve_binary(), real)
        self.assertEqual(MySQLConnection(host='localhost')._resolve_binary(), real)

    def test_chosen_client_runs_its_resolved_file_not_the_alias_chain(self):
        # Code review D6: /safe/mysql -> /hop/mysql -> real file. The client is
        # run by its real path, so a swapped intermediate link cannot redirect it.
        real = self.binary()
        hop_folder = tempfile.mkdtemp(dir=self.temp.name)
        os.chmod(hop_folder, 0o700)
        hop = os.path.join(hop_folder, 'mysql')
        os.symlink(real, hop)
        alias_folder = tempfile.mkdtemp(dir=self.temp.name)
        os.chmod(alias_folder, 0o700)
        alias = os.path.join(alias_folder, 'mysql')
        os.symlink(hop, alias)
        connector.set_client_choices({'mysql': alias})
        self.addCleanup(connector.set_client_choices, {})
        self.assertEqual(MySQLConnection(host='localhost')._resolve_binary(), os.path.realpath(real))

    def test_other_users_client_is_refused(self):
        path = self.binary()
        real_lstat = os.lstat
        def lstat(candidate, *args, **kwargs):
            info = real_lstat(candidate, *args, **kwargs)
            return self._fake_stat(info, os.geteuid() + 1) if candidate == path else info
        with mock.patch.object(connector.os, 'lstat', side_effect=lstat), \
                mock.patch.object(connector, '_run_bounded') as run:
            with self.assertRaisesRegex(ValueError, 'can be changed by other users'):
                connector.probe_client(path)
            run.assert_not_called()

    def test_cached_selection_rechecks_folder_permissions_before_receiving_secrets(self):
        marker = os.path.join(self.temp.name, 'ran-with-credentials')
        path = self.binary(body=('import sys\n'
                                 'if "--version" in sys.argv:\n'
                                 ' print("mysql Ver 8.4.0")\n'
                                 'else:\n'
                                 ' open(%r, "w").close()' % marker))
        connector.set_client_choices({'mysql': path})
        with MySQLConnection(host='localhost', password='private-secret') as conn:
            self.assertEqual(conn._resolve_binary(), path)
            os.chmod(os.path.dirname(path), 0o777)
            with mock.patch.object(connector, 'probe_client', wraps=connector.probe_client) as probe:
                with self.assertRaises(connector.ClientMissingError):
                    conn.run('SELECT 1')
                probe.assert_not_called()
        self.assertFalse(os.path.exists(marker))

    def test_trust_checks_symlink_owner_and_both_alias_and_target_parents(self):
        path = self.binary(folder='target')
        alias_folder = os.path.join(os.path.realpath(self.temp.name), 'alias')
        private_client_dir(alias_folder)
        link = os.path.join(alias_folder, 'mysql')
        os.symlink(path, link)
        self.assertEqual(connector.probe_client(link)['path'], link)
        for folder in (alias_folder, os.path.dirname(path)):
            os.chmod(folder, 0o777)
            try:
                with self.subTest(folder=folder), self.assertRaisesRegex(ValueError, 'can be changed'):
                    connector.probe_client(link)
            finally:
                os.chmod(folder, 0o755)
        real_lstat = os.lstat
        def lstat(candidate, *args, **kwargs):
            info = real_lstat(candidate, *args, **kwargs)
            return self._fake_stat(info, os.geteuid() + 1) if candidate == link else info
        with mock.patch.object(connector.os, 'lstat', side_effect=lstat):
            with self.assertRaisesRegex(ValueError, 'can be changed by other users'):
                connector.probe_client(link)






    def test_real_probe_timeout_kills_and_reaps_the_process(self):
        import time
        path = self.binary(body='import time; time.sleep(30)')
        children = []
        original = subprocess.Popen
        def start(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child
        before = time.monotonic()
        with mock.patch.object(connector.subprocess, 'Popen', side_effect=start):
            with self.assertRaisesRegex(ValueError, 'timed out after 5 seconds'):
                connector.probe_client(path)
        self.assertLess(time.monotonic() - before, 8)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())

    def test_probe_deadline_kills_background_child_after_leader_exits(self):
        late_marker = os.path.join(self.temp.name, 'background-survived')
        child_code = 'import time\ntime.sleep(30)\nopen(%r, "w").close()' % late_marker
        path = self.binary(body=('import subprocess, sys\n'
                                 'subprocess.Popen([sys.executable, "-c", %r])\n'
                                 'print("mysql 8.4", flush=True)\n' % child_code))
        leaders = []
        original = subprocess.Popen
        def launch(*args, **kwargs):
            self.assertTrue(kwargs.get('start_new_session'))
            process = original(*args, **kwargs)
            leaders.append(process)
            return process
        started = time.monotonic()
        try:
            with mock.patch.object(connector.subprocess, 'Popen', side_effect=launch), \
                    mock.patch.object(connector.os, 'killpg', wraps=os.killpg) as killpg:
                with self.assertRaisesRegex(ValueError, 'timed out after 5 seconds'):
                    connector.probe_client(path)
                killpg.assert_called_once_with(leaders[0].pid, signal.SIGKILL)
            self.assertLess(time.monotonic() - started, 6.2)
            self.assertEqual(len(leaders), 1)
            self.assertEqual(leaders[0].returncode, 0, 'the leader already exited successfully')
            self.assertFalse(os.path.exists(late_marker))
            # Returning also proves the pipe workers joined: the sleeping
            # child inherited both writers and would hold them for 30 s.
        finally:
            for leader in leaders:
                try:
                    os.killpg(leader.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                leader.wait(timeout=2)




    def test_wrapped_missing_errors_are_found_without_matching_text(self):
        try:
            raise connector.ClientMissingError()
        except ConnectorError:
            try:
                raise ValueError('a redacted wrapper')
            except ValueError as wrapped:
                self.assertIsInstance(connector.client_missing_error(wrapped), connector.ClientMissingError)
                wrapped.__context__.__context__ = wrapped
                self.assertIsInstance(connector.client_missing_error(wrapped), connector.ClientMissingError)
        unrelated = ValueError('no client')
        unrelated.__context__ = unrelated
        self.assertIsNone(connector.client_missing_error(unrelated))
        self.assertIsNone(connector.client_missing_error(ValueError(connector.ClientMissingError.MESSAGE)))

    def test_suppressed_context_and_unrelated_cleanup_failures_are_not_client_missing(self):
        for kind in (PermissionError, OSError, RuntimeError):
            try:
                try:
                    raise connector.ClientMissingError()
                finally:
                    raise kind('credential cleanup denied')
            except kind as exc:
                with self.subTest(kind=kind):
                    self.assertIsNone(connector.client_missing_error(exc))
        # A redaction wrapper ("from None", as ui._lifecycle_reraise does) keeps it.
        try:
            raise connector.ClientMissingError()
        except ConnectorError:
            try:
                raise ValueError('redacted') from None
            except ValueError as exc:
                self.assertIsInstance(connector.client_missing_error(exc), connector.ClientMissingError)

    def test_explicit_causes_take_priority_and_preserve_missing_errors(self):
        missing = connector.ClientMissingError()
        wrapper = RuntimeError('explicit wrapper')
        wrapper.__cause__ = missing
        self.assertIs(connector.client_missing_error(wrapper), missing)
        wrapper = ValueError('new failure')
        wrapper.__cause__ = OSError('actual cause')
        wrapper.__context__ = missing
        wrapper.__suppress_context__ = False
        self.assertIsNone(connector.client_missing_error(wrapper))
        wrapper.__cause__.__cause__ = wrapper
        self.assertIsNone(connector.client_missing_error(wrapper))

    def test_health_and_editor_wrappers_preserve_missing_client_type(self):
        from myflames import editor_session, health
        with self.assertRaises(ValueError) as caught:
            health.health_report(MySQLConnection(host='localhost'), interval=1)
        self.assertTrue(str(caught.exception).startswith('Could not read the server status: '))
        self.assertIsInstance(connector.client_missing_error(caught.exception), connector.ClientMissingError)
        registry = mock.Mock()
        registry.open.side_effect = lambda tab, make, identity: make()
        missing = connector.ClientMissingError()
        with mock.patch.object(editor_session.EditorSession, 'start', side_effect=missing):
            with self.assertRaises(ConnectorError) as caught:
                editor_session._open_session(registry, 'tab', {'host': 'localhost'}, {},
                                             {'type': 'development', 'read_only': False}, 'test', {})
        self.assertIs(connector.client_missing_error(caught.exception), missing)
        registry.remove.assert_called_once()


@unittest.skipIf(os.name == 'nt', 'POSIX executable fixtures; Windows names tested separately')
class TestVersionAwareClients(unittest.TestCase):
    binary = TestClientSelection.binary

    def setUp(self):
        # Client choices, PATH, bundled and common folders, facts and probes.
        TestClientSelection.setUp(self)
        _require_real_connection_classes(self)

    def layout(self):
        latest = self.binary(folder='Cellar/mysql/9.7.0/bin', body='print("mysql Ver 9.7.0")')
        old = self.binary(folder='Cellar/mysql@8.0/8.0.45/bin', body='print("mysql Ver 8.0.45")')
        bundle = self.binary(folder='app/mysql-client/bin', body='print("mysql Ver 8.4.13")')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (latest, old, bundle)))
        os.environ['MYFLAMES_BUNDLED_CLIENT_DIR'] = os.path.dirname(bundle)
        return latest, old, bundle

    def test_one_candidate_fast_path_has_no_probe(self):
        from myflames import client_tools as ct
        path = self.binary()
        os.environ['PATH'] = os.path.dirname(path)
        with mock.patch.object(ct, 'probe', side_effect=AssertionError('must not probe')):
            self.assertEqual(MySQLConnection(host='fast')._resolve_binary(), path)

    def test_owner_mac_layout_first_contact_matches_series(self):
        from myflames import client_tools as ct
        latest, old, bundle = self.layout()
        for version, expected in (('8.4.14', bundle), ('8.0.46', old)):
            with self.subTest(version=version), mock.patch.object(connector, '_run_bounded',
                    return_value=_fake_completed((version + '\tMySQL Community Server\n').encode())) as run:
                conn = MySQLConnection(host='server-' + version, port=4444, ssl_mode='REQUIRED')
                self.assertEqual(conn._resolve_binary(), expected)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args[0][0][0], latest)
                self.assertEqual(ct.server_facts(conn._endpoint_key())['version'], version)

    def test_chosen_installation_wins_and_removal_has_no_fallback(self):
        from myflames import client_tools as ct
        latest, old, bundle = self.layout()
        conn = MySQLConnection(host='chosen')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(conn._resolve_binary(), bundle)
        connector.set_client_choices({'mysql': old})
        self.assertEqual(conn._resolve_binary(), old)
        self.binary(folder='Cellar/mysql@8.0/8.0.45/bin', body='raise SystemExit(1)')
        with self.assertRaises(connector.ClientMissingError):
            conn._resolve_binary()
        self.binary(folder='Cellar/mysql@8.0/8.0.45/bin', body='print("mysql Ver 8.0.45")')
        self.assertEqual(conn._resolve_binary(), old)
        os.unlink(old)
        with self.assertRaisesRegex(connector.ClientMissingError, re.escape(
                'The client tools chosen in Settings > Client tools are no longer at ' + old + '.')):
            conn._resolve_binary()
        connector.set_client_choices({})
        self.assertEqual(conn._resolve_binary(), bundle)

    def test_off_path_choice_counts_as_a_first_contact_candidate(self):
        mysql = self.binary(folder='offpath')
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='path')
        os.environ['PATH'] = os.path.dirname(maria)
        connector.set_client_choices({'mysql': mysql})
        with mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(
                b'8.4.14\tMySQL Community Server\n')) as run:
            self.assertEqual(MySQLConnection(host='offpath-choice')._resolve_binary(), mysql)
            self.assertEqual(run.call_count, 1)

    def test_generation_discards_cache_even_without_intervening_resolution(self):
        first = self.binary(folder='first')
        second = self.binary(folder='second')
        os.environ['PATH'] = os.path.dirname(first)
        conn = MySQLConnection(host='generation')
        self.assertEqual(conn._resolve_binary(), first)
        connector.set_client_choices({'mysql': second})
        connector.set_client_choices({})
        os.environ['PATH'] = os.path.dirname(second)
        self.assertEqual(conn._resolve_binary(), second)

    def test_resolution_cache_skips_inventory_but_checks_trust_on_every_use(self):
        from myflames import client_tools as ct
        latest, old, bundle = self.layout()
        for single in (False, True):
            with self.subTest(single=single):
                os.environ['PATH'] = os.path.dirname(old) if single else os.pathsep.join(
                    map(os.path.dirname, (latest, old, bundle)))
                os.environ['MYFLAMES_BUNDLED_CLIENT_DIR'] = '' if single else os.path.dirname(bundle)
                conn = MySQLConnection(host='cached-' + str(single))
                ct.remember_server(conn._endpoint_key(), 'mysql', '8.0.46')
                self.assertEqual(conn._resolve_binary(), old)
                with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot, \
                        mock.patch.object(connector, 'checked_program',
                                          wraps=connector.checked_program) as checked:
                    for _ in range(3):
                        self.assertEqual(conn._resolve_binary(), old)
                    snapshot.assert_not_called()
                    self.assertEqual(checked.call_count, 3)
                    for call in checked.call_args_list:
                        self.assertEqual(os.path.realpath(call[0][0]), old)

    def test_resolution_cache_invalidates_on_path_change_alone(self):
        first = self.binary(folder='path-first')
        second = self.binary(folder='path-second')
        os.environ['PATH'] = os.path.dirname(first)
        conn = MySQLConnection(host='path-change')
        self.assertEqual(conn._resolve_binary(), first)
        os.environ['PATH'] = os.path.dirname(second)
        self.assertEqual(conn._resolve_binary(), second)

    def test_resolution_retries_binary_replaced_after_version_probe(self):
        from myflames import client_tools as ct
        path = self.binary(folder='replace-probed', body='print("mysql Ver 8.4.13")')
        other = self.binary(folder='other-probed', body='print("mysql Ver 8.0.45")')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (path, other)))
        conn = MySQLConnection(host='probe-publication-race')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        probe, replaced = ct.probe, []

        def replace_after_probe(name, binary, **kwargs):
            result = probe(name, binary, **kwargs)
            if binary == path and not replaced:
                replacement = self.binary(folder='replacement', body='print("mysql Ver 9.7.0")')
                os.replace(replacement, path)
                replaced.append(True)
            return result

        with mock.patch.object(ct, 'probe', side_effect=replace_after_probe):
            self.assertEqual(conn._resolve_binary(), path)
        self.assertEqual(conn._client_use['version'], '9.7.0')
        self.assertEqual(conn._binary_identity, ct._probe_key('mysql', path))
        # Another connection must receive metadata for the replacement too.
        shared = MySQLConnection(host=conn.host)
        self.assertEqual(shared._resolve_binary(), path)
        self.assertEqual(shared._client_use['version'], '9.7.0')

    def test_resolution_retries_replacement_after_final_trust_check(self):
        from myflames import client_tools as ct
        path = self.binary(folder='replace-checked', body='print("mysql Ver 8.4.13")')
        os.environ['PATH'] = os.path.dirname(path)
        connector.set_client_choices({'mysql': path})
        conn = MySQLConnection(host='trust-publication-race')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        checked, replaced = conn._checked_client, []

        def replace_after_check(used, keys):
            result = checked(used, keys)
            if not replaced:
                replacement = self.binary(folder='replacement', body='print("mysql Ver 9.7.0")')
                os.replace(replacement, path)
                replaced.append(True)
            return result

        with mock.patch.object(conn, '_checked_client', side_effect=replace_after_check):
            self.assertEqual(conn._resolve_binary(), path)
        self.assertEqual(conn._client_use['version'], '9.7.0')
        self.assertEqual(conn._binary_identity, ct._probe_key('mysql', path))

    def test_resolution_cache_invalidates_after_choices_change_back(self):
        from myflames import client_tools as ct
        path = self.binary()
        os.environ['PATH'] = os.path.dirname(path)
        conn = MySQLConnection(host='generation-only')
        self.assertEqual(conn._resolve_binary(), path)
        connector.set_client_choices({'mysql': path})
        connector.set_client_choices({})
        with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot:
            self.assertEqual(conn._resolve_binary(), path)
            self.assertGreater(snapshot.call_count, 0)

    def test_resolution_cache_follows_updated_and_evicted_endpoint_facts(self):
        from myflames import client_tools as ct
        latest, old, bundle = self.layout()
        conn = MySQLConnection(host='changing-facts')
        key = conn._endpoint_key()
        ct.remember_server(key, 'mysql', '8.4.14')
        self.assertEqual(conn._resolve_binary(), bundle)
        ct.remember_server(key, 'mysql', '8.0.46')
        self.assertEqual(conn._resolve_binary(), old)
        for index in range(256):
            ct.remember_server(('evict', index), 'mysql', '8.4.14')
        self.assertIsNone(ct.server_facts(key))
        with mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(
                b'9.7.1\tMySQL Community Server\n')) as run:
            self.assertEqual(conn._resolve_binary(), latest)
            self.assertEqual(run.call_count, 1)

    def test_cached_trust_failure_cannot_pass_credentials_to_replaced_binary(self):
        from myflames import client_tools as ct
        for replacement in ('mode', 'file'):
            with self.subTest(replacement=replacement):
                marker = os.path.join(self.temp.name, 'untrusted-ran-' + replacement)
                path = self.binary(folder='unsafe-' + replacement,
                                   body='print("mysql Ver 8.4.13")')
                os.environ['PATH'] = os.path.dirname(path)
                connector.set_client_choices({'mysql': path})
                conn = MySQLConnection(host='unsafe-' + replacement, password='private')
                ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
                with mock.patch.object(connector, '_run_bounded',
                                       return_value=_fake_completed(b'1\n')) as run:
                    self.assertEqual(conn.run('SELECT 1').strip(), '1')
                    run.reset_mock()
                    if replacement == 'file':
                        os.rename(path, path + '.previous')
                        self.binary(folder='unsafe-' + replacement,
                                    body='open(%r, "w").close()' % marker)
                    # macOS deliberately trusts admin-group write (gid 80).
                    # Other fixtures exercise group write alone, with no
                    # world-write bit that could hide a missing group check.
                    mode = 0o720 if replacement == 'mode' else 0o702
                    if sys.platform == 'darwin' and os.stat(path).st_gid == 80:
                        mode |= 0o002
                    os.chmod(path, mode)
                    with mock.patch.object(connector, '_private_group', return_value=False):
                        with self.assertRaises(connector.ClientMissingError):
                            conn.run('SELECT 1')
                    run.assert_not_called()
                self.assertFalse(os.path.exists(marker))

    def test_cached_untrusted_automatic_client_can_fall_back_to_trusted_copy(self):
        from myflames import client_tools as ct
        preferred = self.binary(folder='preferred', body='print("mysql Ver 8.4.13")')
        fallback = self.binary(folder='fallback', body='print("mysql Ver 8.0.45")')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (preferred, fallback)))
        conn = MySQLConnection(host='automatic-trust')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(conn._resolve_binary(), preferred)
        os.chmod(preferred, 0o702)
        self.assertEqual(conn._resolve_binary(), fallback)

    def test_cached_symlink_checks_original_spelling_before_credentials(self):
        from myflames import client_tools as ct
        target = self.binary(folder='target')
        alternate = self.binary(folder='alternate')
        link_dir = private_client_dir(os.path.join(self.temp.name, 'stable'))
        link = os.path.join(str(link_dir), 'mysql')
        os.symlink(target, link)
        connector.set_client_choices({'mysql': link})
        conn = MySQLConnection(host='symlink-trust', password='private')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(conn._resolve_binary(), target)
        os.rename(link, link + '.previous')
        os.symlink(alternate, link)
        os.chmod(alternate, 0o702)
        with mock.patch.object(connector, '_run_bounded') as run:
            with self.assertRaises(connector.ClientMissingError):
                conn.run('SELECT 1')
            run.assert_not_called()

    def test_cached_choice_change_during_trust_check_cannot_return_old_client(self):
        from myflames import client_tools as ct
        first = self.binary(folder='race-first')
        second = self.binary(folder='race-second')
        connector.set_client_choices({'mysql': first})
        conn = MySQLConnection(host='cached-choice-race')
        ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(conn._resolve_binary(), first)
        real_checked = connector.checked_program
        switched = []

        def check(path, *args, **kwargs):
            result = real_checked(path, *args, **kwargs)
            if not switched:
                switched.append(True)
                connector.set_client_choices({'mysql': second})
            return result

        with mock.patch.object(connector, 'checked_program', side_effect=check):
            self.assertEqual(conn._resolve_binary(), second)

    def test_resolution_cache_is_safe_for_four_threads(self):
        from myflames import client_tools as ct
        path = self.binary()
        os.environ['PATH'] = os.path.dirname(path)
        conn = MySQLConnection(host='threaded-cache')
        self.assertEqual(conn._resolve_binary(), path)
        barrier = threading.Barrier(4)

        def resolve(_):
            barrier.wait(timeout=5)
            return [conn._resolve_binary() for _ in range(15)]

        with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot, \
                mock.patch.object(connector, 'checked_program',
                                  wraps=connector.checked_program) as checked, \
                concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(resolve, range(4)))
        self.assertEqual(results, [[path] * 15] * 4)
        snapshot.assert_not_called()
        self.assertEqual(checked.call_count, 60)

    def test_explicit_override_remains_pinned_across_settings_and_path_changes(self):
        from myflames import client_tools as ct
        conn = MySQLConnection(host='override', binary='/private/override/mysql')
        with mock.patch.object(ct, 'snapshot', side_effect=AssertionError('override must not discover')):
            self.assertEqual(conn._resolve_binary(), '/private/override/mysql')
            connector.set_client_choices({'mysql': '/changed/mysql'})
            os.environ['PATH'] = '/changed/path'
            self.assertEqual(conn._resolve_binary(), '/private/override/mysql')

    def test_shared_resolution_rechecks_trust_and_keeps_metadata_private(self):
        from myflames import client_tools as ct
        path = self.binary()
        connector.set_client_choices({'mysql': path})
        first = MySQLConnection(host='shared-cache', user='first-user', password='first-private-value')
        ct.remember_server(first._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(first._resolve_binary(), path)
        second = MySQLConnection(host='shared-cache', user='second-user', password='second-private-value')
        with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot, \
                mock.patch.object(connector, 'checked_program',
                                  wraps=connector.checked_program) as checked:
            self.assertEqual(second._resolve_binary(), path)
            snapshot.assert_not_called()
            self.assertEqual(checked.call_count, 1)
        first._client_use['engine'] = 'changed'
        self.assertEqual(second._client_use['engine'], 'mysql')
        third = MySQLConnection(host='shared-cache')
        self.assertEqual(third._resolve_binary(), path)
        self.assertEqual(third._client_use['engine'], 'mysql')
        for private in ('first-user', 'second-user', 'first-private-value', 'second-private-value'):
            self.assertNotIn(private, repr(connector._CLIENT_RESOLUTIONS))
        os.chmod(path, 0o702)
        with mock.patch.object(connector, '_run_bounded') as run:
            with self.assertRaises(connector.ClientMissingError):
                MySQLConnection(host='shared-cache', password='third-private-value').run('SELECT 1')
            run.assert_not_called()

    def test_shared_resolution_invalidates_when_selection_context_changes(self):
        from myflames import client_tools as ct
        latest, old, bundle = self.layout()
        initial_path = os.environ['PATH']
        for change in ('choices', 'generation', 'path', 'facts', 'actual-choices'):
            with self.subTest(change=change), \
                    mock.patch.dict(connector._CLIENT_RESOLUTIONS, clear=True), \
                    contextlib.ExitStack() as stack:
                connector.set_client_choices({})
                os.environ['PATH'] = initial_path
                first = MySQLConnection(host='shared-context-' + change)
                ct.remember_server(first._endpoint_key(), 'mysql', '8.4.14')
                self.assertEqual(first._resolve_binary(), bundle)
                expected = bundle
                if change == 'choices':
                    connector.set_client_choices({'mysql': old})
                    expected = old
                elif change == 'generation':
                    connector.set_client_choices({'mysql': old})
                    connector.set_client_choices({})
                elif change == 'path':
                    os.environ['PATH'] = os.path.dirname(old)
                elif change == 'facts':
                    ct.remember_server(first._endpoint_key(), 'mysql', '8.0.46')
                    expected = old
                else:
                    # Also protect callers that install choices under the lock
                    # without updating a generation (for example isolated tests).
                    stack.enter_context(mock.patch.dict(connector._CLIENT_CHOICES, {'mysql': old}))
                    expected = old
                with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot:
                    self.assertEqual(MySQLConnection(host=first.host)._resolve_binary(), expected)
                    self.assertGreater(snapshot.call_count, 0)

    def test_shared_resolution_has_absolute_age_limit(self):
        from myflames import client_tools as ct
        path = self.binary()
        os.environ['PATH'] = os.path.dirname(path)
        first = MySQLConnection(host='shared-age')
        ct.remember_server(first._endpoint_key(), 'mysql', '8.4.14')
        started = time.monotonic()
        self.assertEqual(first._resolve_binary(), path)
        with mock.patch.object(connector.time, 'monotonic', return_value=started + 2.5), \
                mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot:
            self.assertEqual(MySQLConnection(host='shared-age')._resolve_binary(), path)
            snapshot.assert_not_called()
        # A hit must not extend the five-second age of the original discovery.
        with mock.patch.object(connector.time, 'monotonic', return_value=started + 6.0), \
                mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot:
            self.assertEqual(MySQLConnection(host='shared-age')._resolve_binary(), path)
            self.assertGreater(snapshot.call_count, 0)

    def test_shared_resolution_lru_is_bounded_and_refreshes_read_recency(self):
        from myflames import client_tools as ct
        path = self.binary()
        host = 'shared-lru'
        ct.remember_server(MySQLConnection(host=host)._endpoint_key(), 'mysql', '8.4.14')

        def resolve(index):
            os.environ['PATH'] = os.pathsep.join((os.path.dirname(path),
                                                  os.path.join(self.temp.name, 'absent-' + str(index))))
            return MySQLConnection(host=host)._resolve_binary()

        with mock.patch.dict(connector._CLIENT_RESOLUTIONS, clear=True), \
                mock.patch.object(connector.time, 'monotonic', return_value=time.monotonic()):
            for index in range(256):
                self.assertEqual(resolve(index), path)
            self.assertEqual(len(connector._CLIENT_RESOLUTIONS), 256)
            self.assertEqual(resolve(0), path)
            self.assertEqual(resolve(256), path)
            self.assertEqual(len(connector._CLIENT_RESOLUTIONS), 256)
            with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot:
                self.assertEqual(resolve(0), path)
                snapshot.assert_not_called()
                self.assertEqual(resolve(1), path)
                self.assertGreater(snapshot.call_count, 0)

    def test_shared_resolution_is_safe_for_four_threads_with_separate_connections(self):
        from myflames import client_tools as ct
        path = self.binary()
        os.environ['PATH'] = os.path.dirname(path)
        first = MySQLConnection(host='shared-threads')
        ct.remember_server(first._endpoint_key(), 'mysql', '8.4.14')
        self.assertEqual(first._resolve_binary(), path)
        barrier = threading.Barrier(4)

        def resolve(_):
            barrier.wait(timeout=5)
            return [MySQLConnection(host='shared-threads')._resolve_binary() for _ in range(15)]

        with mock.patch.object(ct, 'snapshot', wraps=ct.snapshot) as snapshot, \
                mock.patch.object(connector, 'checked_program',
                                  wraps=connector.checked_program) as checked, \
                concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(resolve, range(4))), [[path] * 15] * 4)
        snapshot.assert_not_called()
        self.assertEqual(checked.call_count, 60)

    def test_empty_first_contact_and_override_do_not_populate_shared_resolution(self):
        self.layout()
        with mock.patch.dict(connector._CLIENT_RESOLUTIONS, clear=True), \
                mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(b'')) as run:
            for _ in range(2):
                MySQLConnection(host='empty-response')._resolve_binary()
            self.assertEqual(run.call_count, 2)
            MySQLConnection(host='empty-response', binary='/override/mysql')._resolve_binary()
            self.assertEqual(len(connector._CLIENT_RESOLUTIONS), 0)

    def test_first_contact_is_single_flight_and_preserves_transport(self):
        self.layout()
        entered, release = threading.Event(), threading.Event()
        paths = []
        def read(argv, **kwargs):
            paths.append(argv[0])
            with open(argv[1].split('=', 1)[1]) as handle:
                content = handle.read()
            self.assertIn('host="remote"', content)
            self.assertIn('port=4410', content)
            self.assertIn('ssl-mode="REQUIRED"', content)
            entered.set()
            self.assertTrue(release.wait(5))
            return _fake_completed(b'8.4.14\tMySQL\n')
        with mock.patch.object(connector, '_run_bounded', side_effect=read), \
                concurrent.futures.ThreadPoolExecutor(2) as pool:
            first = pool.submit(MySQLConnection(host='remote', port=4410, ssl_mode='REQUIRED')._resolve_binary)
            self.assertTrue(entered.wait(5))
            second = pool.submit(MySQLConnection(host='remote', port=4410, ssl_mode='REQUIRED')._resolve_binary)
            time.sleep(0.1)
            release.set()
            self.assertEqual(first.result(5), second.result(5))
        self.assertEqual(len(paths), 1)

    def test_first_contact_connection_error_is_not_retried(self):
        self.layout()
        with mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(
                stderr=b"ERROR 2003 (HY000): Can't connect", returncode=1)) as run:
            with self.assertRaisesRegex(ConnectorError, 'ERROR 2003'):
                MySQLConnection(host='failed')._resolve_binary()
        self.assertEqual(run.call_count, 1)

    def test_first_contact_server_login_failure_is_not_treated_as_sql_error(self):
        self.layout()
        for error in (b'ERROR 1040 (HY000): Too many connections',
                      b'ERROR 2013 (HY000) at line 1: Lost connection'):
            with mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(
                    stderr=error, returncode=1)) as run:
                with self.assertRaises(ConnectorError):
                    MySQLConnection(host='failed-login')._resolve_binary()
                self.assertEqual(run.call_count, 1)

    def test_sql_error_and_proxysql_version_are_not_cached(self):
        from myflames import client_tools as ct
        latest, _, _ = self.layout()
        for index, response in enumerate((_fake_completed(b'2.7.3\tProxySQL\n'), _fake_completed(
                stderr=b'ERROR 1064 (42000) at line 1: syntax', returncode=1))):
            with mock.patch.object(connector, '_run_bounded', return_value=response) as run:
                conn = MySQLConnection(host='proxy-' + str(index))
                self.assertEqual(conn._resolve_binary(), latest)
                self.assertIsNone(ct.server_facts(conn._endpoint_key()))
                self.assertEqual(run.call_count, 1)

    def test_nonempty_unidentified_answer_is_probed_once_across_queries_and_connections(self):
        from myflames import client_tools as ct
        self.layout()
        for index, response in enumerate((b'3.0.11-797-g7c91137\n', b'2.7.3\tProxySQL\n')):
            with self.subTest(response=response):
                reads = []

                def read(argv, **kwargs):
                    sql = argv[argv.index('-e') + 1]
                    if sql == 'SELECT @@version, @@version_comment':
                        reads.append(sql)
                        return _fake_completed(response)
                    self.assertEqual(sql, 'SELECT 1')
                    return _fake_completed(b'1\n')

                first = MySQLConnection(host='unidentified-' + str(index))
                with mock.patch.object(connector, '_run_bounded', side_effect=read) as run:
                    for conn in (first, first, MySQLConnection(host=first.host)):
                        self.assertEqual(conn.run('SELECT 1').strip(), '1')
                self.assertEqual(len(reads), 1)
                self.assertEqual(run.call_count, 4)
                self.assertIsNone(ct.server_facts(first._endpoint_key()))
                self.assertTrue(ct.first_contact_unidentified(first._endpoint_key()))

    def test_concurrent_valid_facts_win_over_an_unidentified_contact_answer(self):
        from myflames import client_tools as ct
        _, _, bundle = self.layout()
        for index, response in enumerate((b'3.0.11-797-g7c91137\n', b'2.7.3\tProxySQL\n')):
            with self.subTest(response=response):
                conn = MySQLConnection(host='identified-during-contact-' + str(index))

                def read(argv, **kwargs):
                    # A different successful read publishes while this probe
                    # is in flight, before its incomplete response arrives.
                    ct.remember_server(conn._endpoint_key(), 'mysql', '8.4.14')
                    return _fake_completed(response)

                with mock.patch.object(connector, '_run_bounded', side_effect=read) as run:
                    self.assertEqual(conn._resolve_binary(), bundle)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(ct.server_facts(conn._endpoint_key()),
                                 dict(engine='mysql', version='8.4.14'))
                self.assertFalse(ct.first_contact_unidentified(conn._endpoint_key()))
                self.assertIsNone(conn._version_cache)
                self.assertIsNone(conn._version_comment_cache)

    def test_sql_refusal_is_probed_once_across_queries_and_connections(self):
        from myflames import client_tools as ct
        marker = os.path.join(self.temp.name, 'version-probes')
        body = ("import sys\n"
                "if '--version' in sys.argv:\n print('mysql Ver 9.7.0'); sys.exit(0)\n"
                "sql = sys.argv[sys.argv.index('-e') + 1]\n"
                "if sql == 'SELECT @@version, @@version_comment':\n"
                " with open(%r, 'a') as handle: handle.write('probe\\n')\n"
                " sys.stderr.write('ERROR 1064 (42000) at line 1: ProxySQL Admin syntax error')\n"
                " sys.exit(1)\n"
                "print('1')" % marker)
        chosen = self.binary(folder='proxy-client', body=body)
        other = self.binary(folder='other-client')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (chosen, other)))
        first = MySQLConnection(host='proxy-refusal')
        for conn in (first, first, MySQLConnection(host='proxy-refusal')):
            self.assertEqual(conn.run('SELECT 1').strip(), '1')
        with open(marker) as handle:
            self.assertEqual(handle.readlines(), ['probe\n'])
        self.assertIsNone(ct.server_facts(first._endpoint_key()),
                          'a refused identity read must not invent an engine or version')
        # Endpoint eviction also evicts the refusal, so a later contact retries.
        for index in range(256):
            ct.remember_server(('evict-proxy', index), 'mysql', '8.4.14')
        self.assertEqual(first.run('SELECT 1').strip(), '1')
        with open(marker) as handle:
            self.assertEqual(handle.readlines(), ['probe\n', 'probe\n'])

    def test_first_contact_authentication_failure_is_retried_on_later_calls(self):
        from myflames import client_tools as ct
        marker = os.path.join(self.temp.name, 'authentication-attempts')
        body = ("import sys\n"
                "if '--version' in sys.argv:\n print('mysql Ver 9.7.0'); sys.exit(0)\n"
                "with open(%r, 'a') as handle: handle.write('attempt\\n')\n"
                "sys.stderr.write('ERROR 1045 (28000): Access denied')\n"
                "sys.exit(1)" % marker)
        chosen = self.binary(folder='auth-client', body=body)
        other = self.binary(folder='other-client')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (chosen, other)))
        first = MySQLConnection(host='auth-retry')
        for conn in (first, first, MySQLConnection(host='auth-retry')):
            with self.assertRaisesRegex(ConnectorError, 'ERROR 1045'):
                conn.run('SELECT 1')
        with open(marker) as handle:
            self.assertEqual(handle.readlines(), ['attempt\n'] * 3)
        self.assertIsNone(ct.server_facts(first._endpoint_key()))

    def test_first_contact_transport_failure_is_retried_on_later_calls(self):
        self.layout()
        for index, error in enumerate((b"ERROR 2003 (HY000): Can't connect",
                                       b'ERROR 2013 (HY000) at line 1: Lost connection',
                                       b"ERROR 1045 (28000): Access denied for user "
                                       b"'ERROR 1064 (42000) at line 1: syntax'")):
            with self.subTest(error=error), mock.patch.object(connector, '_run_bounded',
                    return_value=_fake_completed(stderr=error, returncode=1)) as run:
                conn = MySQLConnection(host='transport-retry-' + str(index))
                for _ in range(2):
                    with self.assertRaises(ConnectorError):
                        conn.run('SELECT 1')
                self.assertEqual(run.call_count, 2)

    def test_first_contact_transient_session_and_account_errors_are_never_cached(self):
        from myflames import client_tools as ct
        self.layout()
        errors = (
            (1045, 'Access denied'), (1053, 'Server shutdown in progress'),
            (1158, 'Error reading packets'), (1159, 'Timeout reading packets'),
            (1160, 'Error writing packets'), (1161, 'Timeout writing packets'),
            (1317, 'Query interrupted'), (1820, 'Reset your password'),
            (1927, 'Connection killed'), (3169, 'Session killed'),
            (4031, 'Disconnected by server'), (9999, 'Unrecognized server failure'),
            (1045, "Access denied for user 'ProxySQL Admin Error: example'"),
        )
        for index, (code, message) in enumerate(errors):
            with self.subTest(code=code, message=message):
                failure = _fake_completed(stderr=(
                    'ERROR %d (HY000) at line 1: %s' % (code, message)).encode(), returncode=1)
                first = MySQLConnection(host='uncached-statement-' + str(index), user='first')
                second = MySQLConnection(host=first.host, user='second')
                with mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
                    for conn in (first, first, second):
                        with self.assertRaisesRegex(ConnectorError, 'ERROR %d' % code):
                            conn._resolve_binary()
                        self.assertFalse(ct.first_contact_unidentified(conn._endpoint_key()))
                    self.assertEqual(run.call_count, 3)

    def test_first_contact_caches_only_supported_statement_refusals(self):
        from myflames import client_tools as ct
        latest, _, _ = self.layout()
        for index, (code, message) in enumerate((
                (1045, 'ProxySQL Admin Error: near "@version": syntax error'),
                (1045, 'ProxySQL Admin Error: no such table: main.stats_mysql_global'),
                (1064, 'Syntax error'), (1146, 'Table does not exist'),
                (1193, 'Unknown system variable'), (1235, 'Not supported yet'))):
            with self.subTest(code=code, message=message):
                failure = _fake_completed(stderr=(
                    'ERROR %d (HY000) at line 1: %s' % (code, message)).encode(), returncode=1)
                first = MySQLConnection(host='cached-refusal-%d-%d' % (index, code))
                with mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
                    for conn in (first, first, MySQLConnection(host=first.host)):
                        self.assertEqual(conn._resolve_binary(), latest)
                        self.assertTrue(ct.first_contact_unidentified(conn._endpoint_key()))
                    self.assertEqual(run.call_count, 1)

    def test_first_contact_proxysql_admin_access_denied_is_not_cached_or_retried(self):
        from myflames import client_tools as ct
        connector.set_client_choices({})
        mysql = self.binary(folder='admin-denied-mysql')
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")',
                            folder='admin-denied-maria')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (mysql, maria)))
        auth_2059 = _fake_completed(
            stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded",
            returncode=1)
        denied_cases = (
            "ERROR 1045 (28000)  at line 1: ProxySQL Admin Error: Access denied for user 'admin'@'127.0.0.1'",
            "ERROR 1045 (28000) at line 1: ProxySQL Admin Error: ACCESS DENIED",
            "ERROR 1045 (28000)  at line 1: ProxySQL Admin Error: access denied",
        )
        self.assertFalse(connector._unsupported_identity_read(ConnectorError(
            "mysql client exited 1:  ERROR 1045 (28000)  at line 1: ProxySQL Admin Error: Access denied")))
        for index, diagnostic in enumerate(denied_cases):
            with self.subTest(diagnostic=diagnostic):
                self.assertFalse(connector._unsupported_identity_read(ConnectorError(diagnostic)))
                conn = MySQLConnection(host='proxysql-denied-' + str(index))
                with mock.patch.object(connector, '_run_bounded',
                                       side_effect=[_fake_completed(stderr=diagnostic.encode(), returncode=1),
                                                    auth_2059, _fake_completed(b'1\n')]) as run:
                    with self.assertRaisesRegex(ConnectorError, 'ERROR 1045'):
                        conn.run('SELECT 1')
                self.assertFalse(ct.first_contact_unidentified(conn._endpoint_key()))
                self.assertIsNone(ct.server_facts(conn._endpoint_key()))
                self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])
        statement_error = "ERROR 1045 (28000)  at line 1: ProxySQL Admin Error: no such table: main.stats_mysql_global"
        self.assertTrue(connector._unsupported_identity_read(ConnectorError(statement_error)))
        admin_conn = MySQLConnection(host='proxysql-admin-no-such-table')
        with mock.patch.object(connector, '_run_bounded',
                               return_value=_fake_completed(stderr=statement_error.encode(), returncode=1)) as run:
            for conn in (admin_conn, admin_conn, MySQLConnection(host=admin_conn.host)):
                self.assertEqual(conn._resolve_binary(), mysql)
                self.assertTrue(ct.first_contact_unidentified(conn._endpoint_key()))
            self.assertEqual(run.call_count, 1)

    def test_unidentified_endpoint_still_retries_auth_plugin_for_another_account(self):
        from myflames import client_tools as ct
        mysql = self.binary()
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='maria')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (mysql, maria)))
        first = MySQLConnection(host='unknown-auth-retry', user='first')
        second = MySQLConnection(host=first.host, user='second')
        failure = _fake_completed(stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded", returncode=1)
        with mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(b'ProxySQL\n')):
            self.assertEqual(first._resolve_binary(), mysql)
        self.assertTrue(ct.first_contact_unidentified(first._endpoint_key()))
        with mock.patch.object(connector, '_run_bounded', side_effect=[failure, _fake_completed(b'1\n')]) as run:
            self.assertEqual(second.run('SELECT 1').strip(), '1')
        self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql, maria])
        self.assertEqual([call[0][0][-1] for call in run.call_args_list], ['SELECT 1'] * 2)
        # Account-specific authentication success must not overwrite facts
        # or publish the alternate as an endpoint-wide automatic choice.
        self.assertIsNone(ct.server_facts(first._endpoint_key()))
        self.assertEqual(first._resolve_binary(), mysql)

    def _unknown_auth_clients(self, host):
        from myflames import client_tools as ct
        connector.set_client_choices({})
        mysql = self.binary(folder=host + '-mysql')
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")',
                            folder=host + '-maria')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (mysql, maria)))
        conn = MySQLConnection(host=host)
        ct.remember_unidentified_server(conn._endpoint_key())
        self.assertEqual(conn._resolve_binary(), mysql)
        failure = _fake_completed(
            stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded",
            returncode=1)
        return conn, mysql, maria, failure

    def test_unknown_marker_output_and_statement_errors_never_retry_auth(self):
        auth = "ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded"
        statement = 'ERROR 1064 (42000) at line 2: syntax error'
        echoed = '--------------\nSELECT 1;\n' + auth + '\n--------------\n'
        cases = (
            (b'1\n', echoed + statement),
            (b'1\n', auth),
            (b' \n', auth),
            (b'', echoed + 'ERROR 2013 (HY000): Lost connection'),
            (b'', (echoed + 'ERROR 2013 (HY000): Lost connection').replace('\n', '\r\n')),
            (b'', auth + '\n' + statement),
            (b'', echoed + statement),
            (b'', '--------------\n' + statement + '\n--------------\n' + auth),
            (b'', echoed),
            (b'', echoed.rstrip('\n')),
            (b'', '--------------\nSELECT 1;\n' + auth),
            (b'', 'client warning\n--------------\nSELECT 1;\n' + auth),
            (b'', '--------------\nSELECT 1;\n--------------\n' + auth),
            (b'', '--------------\nSELECT \'unfinished literal\n--------------\n' + auth),
        )
        for method in ('run', 'run_script', 'run_write'):
            conn, mysql, unused, failure = self._unknown_auth_clients('auth-output-' + method)
            for stdout, stderr in cases:
                with self.subTest(method=method, stdout=stdout, stderr=stderr), mock.patch.object(
                        connector, '_run_bounded', return_value=_fake_completed(
                            stdout=stdout, stderr=stderr.encode(), returncode=1)) as run:
                    if method == 'run_script' and ' at line ' in stderr:
                        self.assertEqual(conn.run_script('SELECT 1; SELECT 2'),
                                         (stdout.decode(), stderr))
                    else:
                        with self.assertRaises(ConnectorError) as caught:
                            getattr(conn, method)('SELECT 1; SELECT 2')
                        self.assertNotIsInstance(caught.exception, connector.ClientAuthPluginError)
                    self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])

    def test_unknown_marker_connection_phase_2059_retries_reads_once(self):
        diagnostics = (
            "ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded",
            'ERROR 2059 (HY000): Plugin client_ed25519 could not be loaded: missing',
        )
        for method in ('run', 'run_script'):
            conn, mysql, maria, unused = self._unknown_auth_clients('auth-handshake-' + method)
            for stderr in diagnostics:
                failure = _fake_completed(stderr=stderr.encode(), returncode=1)
                with self.subTest(method=method, stderr=stderr), mock.patch.object(
                        connector, '_run_bounded', side_effect=[failure, _fake_completed(b'1\n')]) as run:
                    result = getattr(conn, method)('SELECT 1')
                self.assertEqual(result[0] if method == 'run_script' else result, '1\n')
                self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql, maria])

    def test_unknown_marker_write_auth_failure_never_retries(self):
        conn, mysql, unused, failure = self._unknown_auth_clients('auth-write-once')
        sql = 'UPDATE app.counter SET value = value + 1'
        with mock.patch.object(connector, '_run_bounded', side_effect=[failure, _fake_completed()]) as run, \
                mock.patch.object(conn, '_unidentified_auth_retry', wraps=conn._unidentified_auth_retry) as retry:
            with self.assertRaises(connector.ClientAuthPluginError):
                conn.run_write(sql)
        self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])
        self.assertEqual(run.call_args[1]['input'], sql.encode())
        retry.assert_not_called()

    def test_unknown_marker_auth_retry_rechecks_settings_at_each_selection_boundary(self):
        from myflames import client_tools as ct
        for stage in ('discover', 'select', 'check'):
            for replacement in ('valid', 'broken'):
                with self.subTest(stage=stage, replacement=replacement):
                    label = 'unknown-settings-' + stage + '-' + replacement
                    conn, mysql, old, failure = self._unknown_auth_clients(label)
                    new = (self.binary('mariadb', body='print("mariadb Ver 11.4.9-MariaDB")',
                                       folder=label + '-new') if replacement == 'valid' else
                           os.path.join(self.temp.name, label + '-missing', 'mariadb'))
                    connector.set_client_choices({'mysql': mysql, 'mariadb': old})
                    self.assertEqual(conn._resolve_binary(), mysql)
                    changed = []

                    def change():
                        if not changed:
                            changed.append(True)
                            connector.set_client_choices({'mysql': mysql, 'mariadb': new})

                    if stage == 'discover':
                        original = ct.discover_choices

                        def hook(*args, **kwargs):
                            result = original(*args, **kwargs)
                            change()
                            return result

                        patcher = mock.patch.object(ct, 'discover_choices', side_effect=hook)
                    elif stage == 'select':
                        original = conn._other_auth_client

                        def hook(*args, **kwargs):
                            result = original(*args, **kwargs)
                            change()
                            return result

                        patcher = mock.patch.object(conn, '_other_auth_client', side_effect=hook)
                    else:
                        original = conn._checked_client

                        def hook(used, keys):
                            result = original(used, keys)
                            if used['path'] == old:
                                change()
                            return result

                        patcher = mock.patch.object(conn, '_checked_client', side_effect=hook)
                    caught = None
                    with patcher, mock.patch.object(connector, '_run_bounded', side_effect=[
                            failure, _fake_completed(b'1\n')]) as run:
                        try:
                            result = conn.run('SELECT 1')
                        except ConnectorError as exc:
                            caught = exc
                    self.assertTrue(changed)
                    self.assertEqual([call[0][0][0] for call in run.call_args_list],
                                     [mysql, new] if replacement == 'valid' else [mysql])
                    if replacement == 'valid':
                        self.assertIsNone(caught)
                        self.assertEqual(result, '1\n')
                    else:
                        self.assertIsInstance(caught, connector.ClientMissingError)
                        self.assertIn(new, str(caught))

    def test_unknown_marker_auth_retry_uses_failed_invocations_engine(self):
        from myflames import client_tools as ct
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                conn, mysql, maria, failure = self._unknown_auth_clients('unknown-metadata-' + method)
                inventory = ct.discover(names=ct.QUERY_DISCOVERY_NAMES)
                other_use = ct.select(inventory, dict(engine='mariadb', version='11.4.2'))['client']
                calls = []

                def read(argv, **kwargs):
                    calls.append(argv[0])
                    if len(calls) == 1:
                        # Another invocation can resolve a different client
                        # while this invocation is still awaiting its result.
                        conn._client_use = dict(other_use)
                        return failure
                    return _fake_completed(b'1\n')

                with mock.patch.object(connector, '_run_bounded', side_effect=read):
                    if method == 'run_write':
                        with self.assertRaises(connector.ClientAuthPluginError):
                            conn.run_write('SELECT 1')
                    else:
                        result = getattr(conn, method)('SELECT 1')
                        self.assertEqual(result[0] if method == 'run_script' else result, '1\n')
                self.assertEqual(calls, [mysql] if method == 'run_write' else [mysql, maria])

    def test_unknown_marker_auth_retry_preserves_sql_flags_and_option_file_family(self):
        sql = "SELECT 'snowman \u2603';\nSELECT 2;\n"
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                conn, mysql, maria, failure = self._unknown_auth_clients('unknown-protocol-' + method)
                options = []

                def read(argv, **kwargs):
                    with open(argv[1].split('=', 1)[1], encoding='utf-8') as handle:
                        options.append(handle.read())
                    if len(options) == 1:
                        return failure
                    markers = re.findall(rb"SELECT '(myflames_guard_ok_[0-9a-f_]+)';", kwargs.get('input') or b'')
                    return _fake_completed(b''.join(m + b'\n' for m in markers) + b'1\n')

                with mock.patch.object(connector, '_run_bounded', side_effect=read) as run:
                    if method == 'run_write':
                        with self.assertRaises(connector.ClientAuthPluginError):
                            conn.run_write(sql, extra_flags=['--raw'], timeout=17)
                    else:
                        result = getattr(conn, method)(sql, extra_flags=['--raw'], timeout=17)
                        self.assertEqual(result[0] if method == 'run_script' else result, '1\n')
                self.assertEqual([call[0][0][0] for call in run.call_args_list],
                                 [mysql] if method == 'run_write' else [mysql, maria])
                self.assertIn('get-server-public-key', options[0])
                if method != 'run_write':
                    self.assertNotIn('get-server-public-key', options[1])
                for call in run.call_args_list:
                    argv, kwargs = call[0][0], call[1]
                    self.assertEqual(kwargs['timeout'], 17)
                    self.assertIn('--raw', argv)
                    if method == 'run':
                        self.assertEqual(argv[-2], '-e')
                        self.assertIn(sql, argv[-1])
                        self.assertIn('@@SESSION.character_set_client', argv[-1])
                    else:
                        if method == 'run_script':
                            self.assertIn("SELECT 'snowman \u2603'".encode('utf-8'), kwargs['input'])
                            self.assertIn(b'SELECT 2\n;\n', kwargs['input'])
                        else:
                            self.assertIn(sql.encode('utf-8'), kwargs['input'])
                        self.assertIn(b'@@SESSION.character_set_client', kwargs['input'])
                        self.assertNotIn('-e', argv)
                        self.assertNotIn(sql, argv)
                        self.assertIn('--skip-reconnect', argv)
                        self.assertIn('--binary-mode', argv)
                        self.assertEqual('--force' in argv, method == 'run_script')

    def test_unknown_marker_auth_retry_rechecks_login_consent(self):
        from myflames.connection_groups import ProfileReadError
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                conn, mysql, maria, failure = self._unknown_auth_clients('unknown-consent-' + method)
                revoked = []

                def guard():
                    if revoked:
                        raise ProfileReadError('Consent revoked.')

                def read(argv, **kwargs):
                    revoked.append(True)
                    return failure

                conn._login_guard = guard
                with mock.patch.object(connector, '_run_bounded', side_effect=read) as run:
                    if method == 'run_write':
                        with self.assertRaises(connector.ClientAuthPluginError):
                            conn.run_write('SELECT 1')
                    else:
                        with self.assertRaisesRegex(ProfileReadError, 'Consent revoked'):
                            getattr(conn, method)('SELECT 1')
                self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])

    def test_unknown_marker_auth_retry_is_limited_to_one_alternate(self):
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                conn, mysql, maria, failure = self._unknown_auth_clients('unknown-limit-' + method)
                with mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
                    with self.assertRaises(connector.ClientAuthPluginError):
                        getattr(conn, method)('SELECT 1')
                self.assertEqual([call[0][0][0] for call in run.call_args_list],
                                 [mysql] if method == 'run_write' else [mysql, maria])

    def test_unknown_marker_cannot_enable_fallback_for_explicit_binary(self):
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                automatic, mysql, maria, failure = self._unknown_auth_clients('unknown-override-' + method)
                conn = MySQLConnection(host=automatic.host, binary=mysql)
                with mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
                    with self.assertRaises(connector.ClientAuthPluginError):
                        getattr(conn, method)('SELECT 1')
                self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])

    def test_unknown_marker_never_launches_alternate_that_becomes_untrusted(self):
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method):
                conn, mysql, maria, failure = self._unknown_auth_clients('unknown-untrusted-' + method)
                original = conn._other_auth_client

                def select(*args, **kwargs):
                    alternate = original(*args, **kwargs)
                    os.chmod(os.path.dirname(maria), 0o777)
                    return alternate

                try:
                    with mock.patch.object(conn, '_other_auth_client', side_effect=select), \
                            mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
                        with self.assertRaises(ConnectorError):
                            getattr(conn, method)('SELECT 1')
                    self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])
                finally:
                    os.chmod(os.path.dirname(maria), 0o700)

    def test_unknown_marker_statement_errors_cannot_spoof_an_auth_retry(self):
        cases = (
            "ERROR 2059 (HY000) at line 1: Authentication plugin 'client_ed25519' cannot be loaded",
            "ERROR 1644 (45000) at line 1: SIGNAL\n"
            "ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded",
            "ERROR 1146 (42S02) at line 1: Table 'app.ERROR 2059' does not exist")
        for method in ('run', 'run_script', 'run_write'):
            conn, mysql, maria, _ = self._unknown_auth_clients('unknown-spoof-' + method)
            for stderr in cases:
                with self.subTest(method=method, stderr=stderr), mock.patch.object(
                        connector, '_run_bounded', return_value=_fake_completed(
                            stderr=stderr.encode(), returncode=1)) as run:
                    if method == 'run_script':
                        self.assertEqual(conn.run_script('SELECT 1'), ('', stderr))
                    else:
                        with self.assertRaises(ConnectorError) as caught:
                            getattr(conn, method)('SELECT 1')
                        self.assertNotIsInstance(caught.exception, connector.ClientAuthPluginError)
                    self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql])

    def test_2059_retries_other_engine_only_during_first_contact(self):
        from myflames import client_tools as ct
        mysql = self.binary()
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='maria')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (mysql, maria)))
        failure = _fake_completed(stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded", returncode=1)
        with mock.patch.object(connector, '_run_bounded', side_effect=[failure,
                _fake_completed(b'11.4.2-MariaDB\tMariaDB Server\n')]) as run:
            conn = MySQLConnection(host='maria')
            self.assertEqual(conn._resolve_binary(), maria)
            self.assertEqual([c[0][0][0] for c in run.call_args_list], [mysql, maria])
        with mock.patch.object(connector, '_run_bounded', return_value=failure) as run:
            with self.assertRaises(connector.ClientAuthPluginError) as caught:
                conn.run('SELECT 1')
            self.assertEqual(run.call_count, 1)
            self.assertEqual(caught.exception.code, 'client-auth-plugin')
            self.assertIn('mariadb 11.4.2 (On PATH)', str(caught.exception))
            self.assertIn('client_ed25519 plugin', str(caught.exception))
            self.assertIs(connector.client_missing_error(ValueError('wrapped', caught.exception)), None)

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_chosen_mysql_2059_lazily_discovers_automatic_mariadb(self):
        from myflames import client_tools as ct
        mysql = self.binary(folder='chosen')
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='path')
        os.environ['PATH'] = os.path.dirname(maria)
        connector.set_client_choices({'mysql': mysql})
        failure = _fake_completed(stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded", returncode=1)
        def read(argv, **kwargs):
            if argv[0] == mysql:
                self.assertFalse(any(call[0][1] == maria for call in probe.call_args_list))
                return failure
            self.assertEqual(argv[0], maria)
            return _fake_completed(b'11.4.2-MariaDB\tMariaDB Server\n')
        with mock.patch.object(ct, 'probe', wraps=ct.probe) as probe, \
                mock.patch.object(connector, '_run_bounded', side_effect=read) as run:
            conn = MySQLConnection(host='chosen-mysql-ed25519')
            self.assertEqual(conn._resolve_binary(), maria)
        self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql, maria])
        self.assertEqual(ct.server_facts(conn._endpoint_key())['engine'], 'mariadb')

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_broken_other_engine_choice_is_checked_after_first_contact(self):
        mysql = self.binary(folder='chosen')
        broken = self.binary('mariadb', body='raise SystemExit(1)', folder='broken')
        os.environ['PATH'] = os.path.dirname(mysql)
        connector.set_client_choices({'mysql': mysql, 'mariadb': broken})
        for engine, response in (('mysql', b'8.4.14\tMySQL Community Server\n'),
                                 ('mariadb', b'11.4.2-MariaDB\tMariaDB Server\n')):
            with self.subTest(engine=engine), mock.patch.object(connector, '_run_bounded',
                    return_value=_fake_completed(response)) as run:
                conn = MySQLConnection(host='broken-other-' + engine)
                if engine == 'mysql':
                    self.assertEqual(conn._resolve_binary(), mysql)
                else:
                    with self.assertRaisesRegex(connector.ClientMissingError, re.escape(
                            'The client tools chosen in Settings > Client tools are no longer at ' + broken + '.')):
                        conn._resolve_binary()
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args[0][0][0], mysql)

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_broken_choice_can_use_automatic_first_contact_without_repairing_choice(self):
        mysql = self.binary(folder='automatic')
        marker = os.path.join(self.temp.name, 'untrusted-contact-ran')
        planted = self.binary(body='open(%r, "w").close(); print("mysql Ver 8.4.99")' % marker,
                              folder='untrusted-automatic')
        os.chmod(os.path.dirname(planted), 0o777)
        broken = os.path.join(self.temp.name, 'missing', 'mariadb')
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (planted, mysql)))
        connector.set_client_choices({'mariadb': broken})
        for engine, response in (('mysql', b'8.4.14\tMySQL Community Server\n'),
                                 ('mariadb', b'11.4.2-MariaDB\tMariaDB Server\n')):
            with self.subTest(engine=engine), mock.patch.object(connector, '_run_bounded',
                    return_value=_fake_completed(response)) as run:
                conn = MySQLConnection(host='automatic-contact-' + engine)
                if engine == 'mysql':
                    self.assertEqual(conn._resolve_binary(), mysql)
                else:
                    with self.assertRaisesRegex(connector.ClientMissingError, re.escape(broken)):
                        conn._resolve_binary()
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args[0][0][0], mysql)
                self.assertEqual(connector.client_choices(), {'mysql': None, 'mariadb': broken})
                self.assertFalse(os.path.exists(marker))

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_chosen_mysql_2059_retry_refuses_untrusted_automatic_client(self):
        marker = os.path.join(self.temp.name, 'untrusted-ran')
        mysql = self.binary(folder='chosen')
        trusted = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='trusted')
        planted = self.binary('mariadb', body='open(%r, "w").close(); print("mariadb Ver 11.4.99-MariaDB")' % marker,
                              folder='planted')
        os.chmod(os.path.dirname(planted), 0o777)
        os.environ['PATH'] = os.pathsep.join(map(os.path.dirname, (planted, trusted)))
        connector.set_client_choices({'mysql': mysql})
        failure = _fake_completed(stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded", returncode=1)
        with mock.patch.object(connector, '_run_bounded', side_effect=[failure,
                _fake_completed(b'11.4.2-MariaDB\tMariaDB Server\n')]) as run:
            self.assertEqual(MySQLConnection(host='trusted-auth-retry')._resolve_binary(), trusted)
        self.assertEqual([call[0][0][0] for call in run.call_args_list], [mysql, trusted])
        self.assertFalse(os.path.exists(marker))

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_chosen_mysql_2059_retry_is_once_and_keeps_broken_other_choice(self):
        mysql = self.binary(folder='chosen')
        maria = self.binary('mariadb', body='print("mariadb Ver 11.4.2-MariaDB")', folder='automatic')
        os.environ['PATH'] = os.path.dirname(maria)
        failure = _fake_completed(stderr=b"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded", returncode=1)
        for broken in (None, os.path.join(self.temp.name, 'missing', 'mariadb')):
            connector.set_client_choices({'mysql': mysql, 'mariadb': broken})
            with self.subTest(broken=broken), mock.patch.object(connector, '_run_bounded',
                    return_value=failure) as run:
                expected = connector.ClientMissingError if broken else connector.ClientAuthPluginError
                with self.assertRaises(expected) as caught:
                    MySQLConnection(host='retry-limit-' + str(broken))._resolve_binary()
                if broken:
                    self.assertIn(broken, str(caught.exception))
                self.assertEqual([call[0][0][0] for call in run.call_args_list],
                                 [mysql] if broken else [mysql, maria])

    def test_first_contact_uses_socket_and_ssh_lease(self):
        from myflames.lifecycle import LifecycleConnection
        self.layout()
        for socket_path in ('/tmp/test-client.sock', None):
            conn = LifecycleConnection(host='through-ssh' if socket_path is None else 'socket',
                                       socket=socket_path, ssh_host='jump' if socket_path is None else None,
                                       ssl_mode='REQUIRED')
            lease = mock.Mock(port=45678)
            def read(argv, **kwargs):
                with open(argv[1].split('=', 1)[1]) as handle:
                    content = handle.read()
                self.assertIn('ssl-mode="REQUIRED"', content)
                if socket_path:
                    self.assertIn('protocol=SOCKET', content)
                    self.assertIn('socket="' + socket_path + '"', content)
                else:
                    self.assertIn('host="127.0.0.1"', content)
                    self.assertIn('port=45678', content)
                return _fake_completed(b'8.4.13\tMySQL\n')
            with mock.patch.object(conn, '_acquire_tunnel', return_value=lease), \
                    mock.patch.object(connector, '_run_bounded', side_effect=read):
                conn._resolve_binary()
            if socket_path is None:
                lease.release.assert_called_once()

    def test_fast_path_and_lifecycle_2059_have_full_client_metadata(self):
        from myflames.lifecycle import LifecycleConnection
        path = self.binary(body=("import sys\n"
            "if '--version' in sys.argv:\n print('mysql Ver 8.4.13')\n"
            "else:\n sys.stderr.write(\"ERROR 2059 (HY000): Authentication plugin 'authentication_ldap_sasl_client' cannot be loaded\"); sys.exit(1)"))
        os.environ['PATH'] = os.path.dirname(path)
        for cls in (MySQLConnection, LifecycleConnection):
            with self.subTest(cls=cls), self.assertRaises(connector.ClientAuthPluginError) as caught:
                cls(host='auth').run('SELECT 1')
            self.assertEqual(str(caught.exception), 'mysql 8.4.13 (On PATH) cannot sign in to this server: '
                'the account uses the authentication_ldap_sasl_client plugin, which these client tools do not include. '
                'Choose client tools that include it in Settings > Client tools.')

    def test_fast_path_2059_diagnostic_never_discovers_shell(self):
        from myflames import client_tools as ct
        path = self.binary(body=("import sys\n"
            "if '--version' in sys.argv:\n print('mysql Ver 8.4.13')\n"
            "else:\n sys.stderr.write(\"ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded\"); sys.exit(1)"))
        self.binary(name='mysqlsh', body="print('mysqlsh 9.7.0')")
        os.environ['PATH'] = os.path.dirname(path)
        with mock.patch.object(ct.managed_shell, 'installed_bin_dir',
                               wraps=ct.managed_shell.installed_bin_dir) as installed, \
                mock.patch.object(connector, '_check_shell_tree_trust',
                                  wraps=connector._check_shell_tree_trust) as walk, \
                mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR',
                                  os.path.join(self.temp.name, 'etc-mysql')):
            with self.assertRaises(connector.ClientAuthPluginError) as caught:
                MySQLConnection(host='single-client-auth').run('SELECT 1')
        self.assertIn('mysql 8.4.13 (On PATH)', str(caught.exception))
        self.assertIn('client_ed25519', str(caught.exception))
        installed.assert_not_called()
        walk.assert_not_called()

    def test_choice_replacement_while_discovering_cannot_publish_stale_binary(self):
        from myflames import client_tools as ct
        first = self.binary(folder='first')
        second = self.binary(folder='second')
        connector.set_client_choices({'mysql': first})
        real = ct.discover_choices
        def discover(choices, **kwargs):
            found = real(choices, **kwargs)
            if os.path.exists(first):
                os.unlink(first)
            connector.set_client_choices({'mysql': second})
            return found
        with mock.patch.object(ct, 'discover_choices', side_effect=discover):
            self.assertEqual(MySQLConnection(host='race')._resolve_binary(), second)


@unittest.skipIf(os.name == 'nt', 'POSIX Shell installation permissions')
class TestShellProgramTrust(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = os.path.realpath(self.temp.name)
        self.prefix = os.path.join(self.root, 'shell')
        self.bin = os.path.join(self.prefix, 'bin')
        private_client_dir(self.bin)
        self.program = os.path.join(self.bin, 'mysqlsh')
        with open(self.program, 'w') as handle:
            handle.write('#!/bin/sh\nexit 0\n')
        os.chmod(self.program, 0o755)
        self.system = os.path.join(self.root, 'etc-mysql')
        patch = mock.patch.object(connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', self.system)
        patch.start()
        self.addCleanup(patch.stop)

    def make(self, relative, directory=False):
        path = os.path.join(self.prefix, relative)
        private_client_dir(path if directory else os.path.dirname(path))
        if not directory:
            with open(path, 'w') as handle:
                handle.write('/* startup code */\n')
            os.chmod(path, 0o600)
        return path

    def test_shell_tree_checks_every_code_location_and_bin_rc(self):
        for relative, directory in (
                ('share/mysqlsh', True), ('share/mysqlsh/mysqlshrc.js', False),
                ('share/mysqlsh/mysqlshrc.py', False), ('bin/mysqlshrc.js', False),
                ('bin/mysqlshrc.py', False), ('bin/mysql-secret-store-keychain', False),
                ('bin/mysql-secret-store-login-path', False), ('lib/mysqlsh/plugins/p/init.py', False),
                ('lib/mysqlsh/python-packages/p/code.py', False), ('lib/mysql/plugins/auth.so', False),
                ('libexec/mysqlsh/helper', False), ('share', True), ('lib', True), ('libexec', True)):
            path = self.make(relative, directory)
            with self.subTest(relative=relative):
                self.assertEqual(connector.checked_shell_program(self.program), self.program)
                os.chmod(path, 0o777)
                try:
                    with self.assertRaisesRegex(connector.ClientMissingError, 'changed by other users'):
                        connector.checked_shell_program(self.program)
                finally:
                    os.chmod(path, 0o700)

    def test_bin_credential_helper_link_target_is_checked_before_each_launch(self):
        target = self.make('helper-target')
        os.symlink('../helper-target', os.path.join(self.bin, 'mysql-secret-store-keychain'))
        self.assertEqual(connector.checked_shell_program(self.program, cache=True), self.program)
        os.chmod(target, 0o777)
        with self.assertRaisesRegex(connector.ClientMissingError, 'changed by other users'):
            connector.checked_shell_program(self.program)

    def test_global_config_and_both_rc_languages_are_checked(self):
        for relative in ('', 'mysqlsh', 'mysqlsh/mysqlshrc.js', 'mysqlsh/mysqlshrc.py'):
            path = os.path.join(self.system, relative)
            if relative.endswith(('.js', '.py')):
                private_client_dir(os.path.dirname(path))
                with open(path, 'w') as handle:
                    handle.write('/* global startup */\n')
            else:
                private_client_dir(path)
            with self.subTest(relative=relative):
                os.chmod(path, 0o777)
                try:
                    with self.assertRaises(connector.ClientMissingError):
                        connector.checked_shell_program(self.program)
                finally:
                    os.chmod(path, 0o700)

    def test_root_owned_link_cannot_hide_a_writable_target_or_ancestor(self):
        link = self.make('share/mysqlsh', directory=True)
        os.rmdir(link)
        outside = os.path.join(self.root, 'writable')
        private_client_dir(outside)
        target = os.path.join(outside, 'code')
        private_client_dir(target)
        os.symlink(target, link)
        real_lstat = os.lstat

        def root_owned(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if str(path) == link:
                values = list(info)
                values[4] = 0  # Root ownership of the link does not protect its target.
                return os.stat_result(values)
            return info

        with mock.patch.object(connector.os, 'lstat', side_effect=root_owned):
            self.assertEqual(connector.checked_shell_program(self.program), self.program)
            for writable in (outside, target):
                with self.subTest(writable=writable):
                    os.chmod(writable, 0o777)
                    try:
                        with self.assertRaises(connector.ClientMissingError):
                            connector.checked_shell_program(self.program)
                    finally:
                        os.chmod(writable, 0o700)

    def test_tree_link_cycles_terminate_and_broken_links_fail_closed(self):
        code = self.make('lib/mysqlsh/code.py')
        os.symlink('../mysqlsh', os.path.join(os.path.dirname(code), 'cycle'))
        self.assertEqual(connector.checked_shell_program(self.program), self.program)
        os.symlink('missing', os.path.join(os.path.dirname(code), 'broken'))
        with self.assertRaises(connector.ClientMissingError):
            connector.checked_shell_program(self.program)

    def test_top_level_link_target_is_walked_not_just_its_directory(self):
        link = self.make('share/mysqlsh', directory=True)
        os.rmdir(link)
        target = os.path.join(self.root, 'linked-startup')
        private_client_dir(target)
        code = os.path.join(target, 'mysqlshrc.js')
        with open(code, 'w') as handle:
            handle.write('/* planted startup code */')
        os.chmod(code, 0o777)
        os.symlink(target, link)
        with self.assertRaisesRegex(connector.ClientMissingError, 'changed by other users'):
            connector.checked_shell_program(self.program)
        os.chmod(code, 0o600)
        self.assertEqual(connector.checked_shell_program(self.program), self.program)

    def test_walk_oserrors_fail_closed_with_plain_reason(self):
        directory = self.make('share/mysqlsh', directory=True)
        original_scan, original_stat = os.scandir, os.lstat
        for operation in ('scan', 'stat'):
            def scan(path):
                if path == directory:
                    raise PermissionError('private filesystem detail')
                return original_scan(path)

            def lstat(path):
                if path == directory:
                    raise PermissionError('private filesystem detail')
                return original_stat(path)

            with self.subTest(operation=operation), \
                    mock.patch.object(connector.os, 'scandir', side_effect=scan if operation == 'scan' else original_scan), \
                    mock.patch.object(connector.os, 'lstat', side_effect=lstat if operation == 'stat' else original_stat):
                with self.assertRaisesRegex(connector.ClientMissingError, 'startup files could not be checked safely'):
                    connector.checked_shell_program(self.program)

    def test_discovery_cache_is_bounded_by_prefix_mtime_and_never_authorizes_launch(self):
        code = self.make('lib/mysqlsh/plugin.py')
        with mock.patch.object(connector, '_check_shell_tree_trust', wraps=connector._check_shell_tree_trust) as walk:
            connector.checked_shell_program(self.program, cache=True)
            connector.checked_shell_program(self.program, cache=True)
            self.assertEqual(walk.call_count, 1)
            info = os.stat(self.prefix)
            os.utime(self.prefix, (info.st_atime, info.st_mtime + 1))
            connector.checked_shell_program(self.program, cache=True)
            self.assertEqual(walk.call_count, 2)
            # chmod of a nested file need not change prefix mtime. Actual
            # launches always bypass cached discovery and catch this change.
            os.chmod(code, 0o777)
            with self.assertRaises(connector.ClientMissingError):
                connector.checked_shell_program(self.program)
            self.assertEqual(walk.call_count, 3)

    def test_discovery_cache_expires_even_without_prefix_change(self):
        with mock.patch.object(connector, '_check_shell_tree_trust', wraps=connector._check_shell_tree_trust) as walk, \
                mock.patch.object(connector.time, 'monotonic', return_value=1) as now:
            connector.checked_shell_program(self.program, cache=True)
            now.return_value = 1 + connector._SHELL_TRUST_CACHE_SECONDS
            connector.checked_shell_program(self.program, cache=True)
            self.assertEqual(walk.call_count, 2)

    def test_tree_budget_accepts_real_install_size_and_refuses_over_40000(self):
        directory = self.make('lib/mysqlsh/python-packages', directory=True)
        self.assertEqual(connector.MAX_SHELL_TRUST_ENTRIES, 40000)
        for i in range(40001):
            with open(os.path.join(directory, str(i)), 'w'):
                pass
            if i == 21599:
                self.assertEqual(connector.checked_shell_program(self.program), self.program)
        with self.assertRaisesRegex(connector.ClientMissingError, 'too many files'):
            connector.checked_shell_program(self.program)
        from myflames import client_tools
        with mock.patch.object(client_tools.subprocess, 'run') as probe:
            report = client_tools.discover(path=self.bin, common_dirs=(), bundled=False)
            self.assertFalse(report['shells'])
            self.assertEqual(len(report['skipped']), 1)
            self.assertIn('too many files', report['skipped'][0]['reason'])
            probe.assert_not_called()

    def test_shell_never_gets_the_bundled_client_exemption(self):
        with mock.patch.object(connector, 'checked_program', return_value=self.program) as checked:
            connector.checked_shell_program(self.program, self.program)
        checked.assert_called_once_with(self.program, self.program, bundled=False)

    def test_mac_admin_group_exception_never_allows_world_writes(self):
        directory = self.make('share/mysqlsh', directory=True)
        real_lstat = os.lstat
        for platform, mode, allowed in (('darwin', 0o775, True), ('darwin', 0o777, False),
                                        ('linux', 0o775, False)):
            def admin_group(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if str(path) == directory:
                    values = list(info)
                    values[0], values[5] = stat.S_IFDIR | mode, 80
                    return os.stat_result(values)
                return info
            with self.subTest(platform=platform, mode=mode), \
                    mock.patch.object(connector.sys, 'platform', platform), \
                    mock.patch.object(connector.os, 'lstat', side_effect=admin_group):
                if allowed:
                    connector.checked_shell_program(self.program)
                else:
                    with self.assertRaises(connector.ClientMissingError):
                        connector.checked_shell_program(self.program)


class TestWindowsClientTrust(unittest.TestCase):
    """Check Windows paths without starting a Windows executable on POSIX."""

    def setUp(self):
        windows_os = mock.Mock(wraps=os)
        windows_os.name = 'nt'
        windows_os.path = mock.Mock(wraps=ntpath)
        windows_os.path.realpath.side_effect = ntpath.normpath
        windows_os.path.isfile.return_value = True
        windows_os.environ = {'ProgramFiles': r'C:\Program Files',
                              'USERPROFILE': r'C:\Users\tester'}
        self.windows_os = windows_os
        windows_os.pathsep = ';'
        windows_os.curdir = '.'
        patch = mock.patch.object(connector, 'os', windows_os)
        patch.start()
        self.addCleanup(patch.stop)
        # The mocks recognise ordinary C:\ paths; on a real Windows host the
        # walk would hand them \\?\ forms (connector._NT_HOST is fixed at import).
        nt_host = mock.patch.object(connector, '_NT_HOST', False)
        nt_host.start()
        self.addCleanup(nt_host.stop)
        self.real_run_bounded = connector._run_bounded
        run = mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(b'MySQL 8.4'))
        self.run = run.start()
        self.addCleanup(run.stop)

    def test_only_local_exe_names_under_allowed_roots_are_accepted(self):
        for path in (r'C:\Program Files\MySQL\bin\MYSQL.EXE',
                     r'c:\PROGRAM FILES\MariaDB\mariadb.exe',
                     r'C:\Users\tester\bin\mysql.exe'):
            with self.subTest(path=path):
                self.assertEqual(connector.probe_client(path)['path'], path)
                self.assertEqual(self.run.call_args[0][0], [path, '--no-defaults', '--version'])
                self.assertTrue(self.run.call_args[1]['kill_tree'])
        for path in (r'\\server\share\mysql.exe', r'\\?\C:\Program Files\mysql.exe',
                     r'\\.\C:\Program Files\mysql.exe', '//server/share/mysql.exe',
                     r'C:\Program Files\MySQL\mysql', r'C:\Program Files\mariadb',
                     r'C:\Program Files\mysql.cmd', r'C:\Program FilesOther\mysql.exe',
                     r'C:\Users\tester-other\mysql.exe', r'C:\untrusted\mysql.exe',
                     r'D:\Program Files\mysql.exe', r'C:\Program Files\..\untrusted\mysql.exe'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                connector.probe_client(path)

    def test_network_paths_are_refused_before_filesystem_access(self):
        for path in (r'\\server\share\mysql.exe', r'\\?\C:\Program Files\mysql.exe',
                     r'\\.\pipe\mysql.exe', '//server/share/mysql.exe'):
            self.windows_os.path.realpath.reset_mock()
            self.windows_os.path.isfile.reset_mock()
            with self.subTest(path=path), self.assertRaises(ValueError):
                connector.probe_client(path)
            self.windows_os.path.realpath.assert_not_called()
            self.windows_os.path.isfile.assert_not_called()
        self.run.assert_not_called()

    def test_lifecycle_executable_allowlist_accepts_every_installation_root(self):
        names = ('mysql.exe', 'mariadb.exe', 'mysqldump.exe', 'mariadb-dump.exe',
                 'mariadb-backup.exe', 'mariadb-upgrade.exe', 'mysqlpump.exe', 'mysqlsh.exe')
        for key in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'LOCALAPPDATA',
                    'MYFLAMES_USER_PROFILE', 'USERPROFILE'):
            self.windows_os.environ = {key: r'C:\Allowed'}
            for name in names:
                path = ntpath.join(r'C:\Allowed\bin', name.upper())
                with self.subTest(root=key, name=name):
                    connector._check_client_trust(path)
        # Trust validation itself never starts an executable.
        self.run.assert_not_called()

    def test_lifecycle_executable_allowlist_rejects_other_programs_before_resolution(self):
        for name in ('cmd.exe', 'mysqladmin.exe'):
            self.windows_os.path.realpath.reset_mock()
            with self.subTest(name=name), self.assertRaises(ValueError):
                connector._check_client_trust(ntpath.join(r'C:\Program Files\MySQL\bin', name))
            self.windows_os.path.realpath.assert_not_called()
        self.run.assert_not_called()

    def test_lifecycle_executables_still_require_safe_local_roots(self):
        for name in ('mysqldump.exe', 'mariadb-dump.exe', 'mariadb-backup.exe',
                     'mariadb-upgrade.exe', 'mysqlpump.exe', 'mysqlsh.exe'):
            for root in (r'C:\untrusted', r'C:\Program FilesOther', r'C:\Users\tester-other',
                         r'D:\Program Files', r'C:\Program Files\..\untrusted'):
                with self.subTest(name=name, root=root), self.assertRaises(ValueError):
                    connector._check_client_trust(ntpath.join(root, name))
            for root in (r'\\server\share', r'\\?\C:\Program Files', r'\\.\C:\Program Files', '//server/share'):
                self.windows_os.path.realpath.reset_mock()
                with self.subTest(name=name, root=root), self.assertRaises(ValueError):
                    connector._check_client_trust(ntpath.join(root, name))
                self.windows_os.path.realpath.assert_not_called()
        self.run.assert_not_called()

    def test_lifecycle_executable_resolved_targets_cannot_escape_trusted_roots(self):
        for name in ('mysqldump.exe', 'mariadb-dump.exe', 'mariadb-backup.exe',
                     'mariadb-upgrade.exe', 'mysqlpump.exe', 'mysqlsh.exe'):
            path = ntpath.join(r'C:\Program Files\MySQL\bin', name)
            for root in (r'C:\outside', r'\\server\share'):
                destination = ntpath.join(root, name)
                self.windows_os.path.realpath.side_effect = lambda value: destination if value == path else value
                with self.subTest(name=name, root=root), self.assertRaises(ValueError):
                    connector._check_client_trust(path)
        self.run.assert_not_called()

    def test_choice_skips_network_locations_before_filesystem_access(self):
        from myflames import client_tools
        with mock.patch.object(client_tools, 'os', self.windows_os):
            with self.assertRaises(ValueError):
                client_tools.validate_choice('mysql', r'\\server\share\mysql.exe')
        self.windows_os.path.realpath.assert_not_called()
        self.windows_os.path.isfile.assert_not_called()
        self.run.assert_not_called()

    def test_each_installation_root_is_accepted_and_unset_roots_are_not(self):
        # MYFLAMES_USER_PROFILE: the desktop's real profile (its backend's USERPROFILE is isolated).
        for key in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'LOCALAPPDATA', 'MYFLAMES_USER_PROFILE',
                    'USERPROFILE'):
            self.windows_os.environ = {key: r'C:\Allowed'}
            with self.subTest(key=key):
                self.assertEqual(connector.probe_client(r'C:\Allowed\bin\mysql.exe')['name'], 'mysql.exe')
        self.windows_os.environ = {}
        with self.assertRaises(ValueError):
            connector.probe_client(r'C:\Allowed\bin\mysql.exe')

    def test_resolved_targets_and_roots_determine_containment(self):
        path = r'C:\Program Files\MySQL\mysql.exe'
        for destination in (r'C:\outside\mysql.exe', r'\\server\share\mysql.exe'):
            self.windows_os.path.realpath.side_effect = lambda value: destination if value == path else value
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                connector.probe_client(path)
        self.windows_os.environ = {'ProgramFiles': r'C:\alias'}
        self.windows_os.path.realpath.side_effect = lambda value: (
            r'D:\actual' if value == r'C:\alias' else r'd:\ACTUAL\bin\mysql.exe')
        self.assertEqual(connector.probe_client(r'C:\alias\bin\mysql.exe')['name'], 'mysql.exe')

    def test_shell_tree_stays_in_the_executables_own_allowed_root(self):
        program = r'C:\Program Files\MySQL Shell\bin\mysqlsh.exe'
        prefix = ntpath.dirname(ntpath.dirname(program))
        info = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.windows_os.lstat.return_value = info
        scan = mock.MagicMock()
        scan.__enter__.side_effect = lambda: iter(())
        self.windows_os.scandir.return_value = scan
        connector._check_client_trust(program)
        connector._check_shell_tree_trust(program)
        for relative in ('bin', r'share\mysqlsh', r'lib\mysqlsh', r'lib\mysql', r'libexec\mysqlsh'):
            path = ntpath.join(prefix, relative)
            for target in (r'C:\outside', r'C:\Program FilesOther', r'C:\Users\tester', r'\\server\share'):
                self.windows_os.path.realpath.side_effect = lambda value: target if value == path else value
                with self.subTest(relative=relative, target=target), self.assertRaises(ValueError):
                    connector._check_shell_tree_trust(program)
        self.run.assert_not_called()

    def test_shell_tree_checks_bundled_windows_python_junction(self):
        program = r'C:\Program Files\MySQL Shell\bin\mysqlsh.exe'
        lib = ntpath.join(ntpath.dirname(ntpath.dirname(program)), 'lib')
        python = ntpath.join(lib, 'Python3.13')
        info = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.windows_os.lstat.return_value = info
        self.windows_os.path.isdir.return_value = True
        entry = type('Entry', (), {'name': 'Python3.13', 'path': python})()

        def scan(path):
            context = mock.MagicMock()
            context.__enter__.return_value = iter([entry] if path == lib else [])
            return context

        self.windows_os.scandir.side_effect = scan
        connector._check_shell_tree_trust(program)
        self.windows_os.path.realpath.side_effect = lambda value: r'D:\untrusted' if value == python else value
        with self.assertRaisesRegex(ValueError, 'outside'):
            connector._check_shell_tree_trust(program)
        self.run.assert_not_called()

    def test_shell_tree_checks_windows_bin_dlls_and_sasl_descendants(self):
        program = r'C:\Program Files\MySQL Shell\bin\mysqlsh.exe'
        bin_dir = ntpath.dirname(program)
        sasl = ntpath.join(bin_dir, 'sasl2')
        dlls = [ntpath.join(bin_dir, name) for name in ('python313.dll', 'python3.dll')]
        plugin = ntpath.join(sasl, 'test-auth.dll')
        directory = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        regular = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.windows_os.lstat.side_effect = lambda path: regular if path in dlls + [program, plugin] else directory

        def scan(path):
            children = ([program] + dlls + [sasl] if path == bin_dir else
                        [plugin] if path == sasl else [])
            entries = [type('Entry', (), {'name': ntpath.basename(child), 'path': child})()
                       for child in children]
            context = mock.MagicMock()
            context.__enter__.return_value = iter(entries)
            return context

        self.windows_os.scandir.side_effect = scan
        connector._check_shell_tree_trust(program)
        for path in dlls + [sasl, plugin]:
            self.assertIn(mock.call(path), self.windows_os.lstat.call_args_list)
            for target in (r'D:\untrusted', r'\\server\share\code'):
                self.windows_os.path.realpath.side_effect = lambda value: target if value == path else value
                with self.subTest(path=path, target=target), self.assertRaisesRegex(ValueError, 'local|outside'):
                    connector._check_shell_tree_trust(program)
        self.run.assert_not_called()

    def test_shell_tree_walks_windows_python_home_descendants(self):
        program = r'C:\Program Files\MySQL Shell\bin\mysqlsh.exe'
        lib = ntpath.join(ntpath.dirname(ntpath.dirname(program)), 'lib')
        python = ntpath.join(lib, 'Python3.13')
        package = ntpath.join(python, 'test_package')
        module = ntpath.join(package, '__init__.py')
        directory = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        regular = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.windows_os.lstat.side_effect = lambda path: regular if path == module else directory
        self.windows_os.path.isdir.return_value = True

        def scan(path):
            children = {lib: [python], python: [package], package: [module]}.get(path, [])
            entries = [type('Entry', (), {'name': ntpath.basename(child), 'path': child})()
                       for child in children]
            context = mock.MagicMock()
            context.__enter__.return_value = iter(entries)
            return context

        self.windows_os.scandir.side_effect = scan
        connector._check_shell_tree_trust(program)
        self.assertIn(mock.call(module), self.windows_os.lstat.call_args_list)
        self.windows_os.path.realpath.side_effect = lambda value: r'D:\untrusted' if value == module else value
        with self.assertRaisesRegex(ValueError, 'outside'):
            connector._check_shell_tree_trust(program)
        self.run.assert_not_called()

    def test_windows_junction_target_is_walked_and_escape_refuses(self):
        program = r'C:\Program Files\MySQL Shell\bin\mysqlsh.exe'
        subtree = r'C:\Program Files\MySQL Shell\share\mysqlsh'
        target = r'C:\Program Files\ShellStartup'
        directory = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        junction = type('Junction', (), {'st_mode': stat.S_IFDIR | 0o755,
                                        'st_file_attributes': 0x400})()
        self.windows_os.lstat.side_effect = lambda path: junction if path == subtree else directory
        self.windows_os.path.realpath.side_effect = lambda path: target if path == subtree else path
        scan = mock.MagicMock()
        scan.__enter__.side_effect = lambda: iter(())
        self.windows_os.scandir.return_value = scan
        connector._check_shell_tree_trust(program)
        self.assertIn(mock.call(target), self.windows_os.scandir.call_args_list)
        self.windows_os.path.realpath.side_effect = lambda path: r'C:\Users\tester\outside' if path == subtree else path
        with self.assertRaisesRegex(ValueError, 'outside'):
            connector._check_shell_tree_trust(program)
        from myflames import client_tools
        self.windows_os.path.isfile.side_effect = lambda path: ntpath.basename(path) == 'mysqlsh.exe'
        self.windows_os.access.return_value = True
        self.windows_os.stat.return_value = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(client_tools, 'os', self.windows_os), mock.patch.object(client_tools, 'probe') as probe:
            report = client_tools.discover(path=ntpath.dirname(program), common_dirs=(), bundled=False)
            self.assertFalse(report['shells'])
            self.assertEqual(len(report['skipped']), 1)
            self.assertIn('outside', report['skipped'][0]['reason'])
            probe.assert_not_called()
        self.run.assert_not_called()

    def test_windows_process_group_and_taskkill_argument_list(self):
        # Exercise transport setup/cleanup separately from the mocked probe.
        process = mock.Mock()
        process.pid = 1234
        process.stdin = None
        import io
        process.stdout, process.stderr = io.BytesIO(b''), io.BytesIO(b'')
        process.poll.return_value = None
        with mock.patch.object(connector, '_run_bounded', wraps=self.real_run_bounded), \
                mock.patch.object(connector.subprocess, 'CREATE_NEW_PROCESS_GROUP', 512, create=True), \
                mock.patch.object(connector.subprocess, 'Popen', return_value=process) as popen, \
                mock.patch.object(connector.subprocess, 'run') as taskkill:
            with self.assertRaises(subprocess.TimeoutExpired):
                connector._run_bounded(['mysql.exe', '--version'], timeout=0, kill_tree=True)
        self.assertEqual(popen.call_args[1]['creationflags'], 512)
        self.assertNotIn('start_new_session', popen.call_args[1])
        self.assertEqual(taskkill.call_args[0][0],
                         [r'C:\Windows\System32\taskkill.exe', '/PID', '1234', '/T', '/F'])
        self.assertFalse(taskkill.call_args[1].get('shell', False))
        process.kill.assert_called_once()
        process.wait.assert_called_once()


class TestBundledClientResolution(unittest.TestCase):
    """Bundled stat-only discovery edge cases and unchanged lifecycle jobs."""

    def setUp(self):
        from myflames import client_tools
        patch = mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ())
        patch.start()
        self.addCleanup(patch.stop)
        connector.set_client_choices({})
        client_tools._FACTS.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bundled = os.path.join(self.tmp.name, "resources", "mysql-client", "bin")
        self.installed = os.path.join(self.tmp.name, "usr", "bin")
        private_client_dir(self.installed)
        self.program = self.make(self.bundled, "mysql")
        self.make(self.bundled, "mysqldump")

    @staticmethod
    def make(folder, name):
        private_client_dir(folder)
        path = os.path.join(folder, name + (".exe" if os.name == "nt" else ""))
        with open(path, "w") as handle:
            handle.write("")
        os.chmod(path, 0o755)
        return path

    def resolve(self, *entries, bundled=None):
        env = {"PATH": os.pathsep.join(entries), "MYFLAMES_BUNDLED_CLIENT_DIR": bundled or self.bundled}
        with mock.patch.dict(os.environ, env):
            return MySQLConnection(host="h")._resolve_binary()

    def same(self, a, b):
        self.assertEqual(os.path.normcase(os.path.realpath(a)), os.path.normcase(os.path.realpath(b)))




    def test_bundled_mysql_is_the_last_resort(self):
        self.same(self.resolve(self.installed, self.bundled), self.program)
        # Also when its folder is not on PATH at all.
        self.same(self.resolve(self.installed), self.program)

    def test_a_folder_name_holding_the_path_separator_finds_only_the_bundled_client(self):
        # Abuse case: with the app under /Users/Shared/x:y/, searching that
        # folder as a PATH string would split it and run a mysql planted in
        # /Users/Shared/x. The bundled program is built directly instead.
        planted = self.make(os.path.join(self.tmp.name, "x"), "mysql")
        bundled = os.path.join(self.tmp.name, "x" + os.pathsep + "y", "mysql-client", "bin")
        program = self.make(bundled, "mysql")
        found = self.resolve(self.installed, bundled=bundled)
        self.same(found, program)
        self.assertNotEqual(os.path.normcase(found), os.path.normcase(planted))

    def test_only_an_absolute_bundled_folder_counts(self):
        with mock.patch.dict(os.environ, {"PATH": self.installed, "MYFLAMES_BUNDLED_CLIENT_DIR": "mysql-client/bin"}):
            with self.assertRaises(ConnectorError):
                MySQLConnection(host="h")._resolve_binary()


    def test_lifecycle_tools_find_installed_ones_first_then_the_bundled_ones(self):
        from myflames import lifecycle
        dump = self.make(self.installed, "mysqldump")
        env = {"PATH": os.pathsep.join([self.bundled + os.sep, self.installed]), "MYFLAMES_BUNDLED_CLIENT_DIR": self.bundled}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(lifecycle.subprocess, "run", side_effect=OSError("not probed")):
            tools = lifecycle.detect_tools(common_dirs=())["tools"]
        self.same(tools["mysqldump"]["path"], dump)
        self.same(tools["mysql"]["path"], self.program)
        self.assertNotIn("path", tools["mariadb"])


class TestArgvConstruction(unittest.TestCase):
    """The assembled argv must match the mysql CLI's expected ordering."""

    def _conn(self, **kw):
        kw.setdefault("binary", "/bin/mysql")
        return MySQLConnection(host="h", **kw)

    def test_exclusive_defaults_file_is_first_arg(self):
        c = self._conn(user="u", password="p")
        try:
            argv = c._build_argv("SELECT 1")
            self.assertEqual(argv[0], "/bin/mysql")
            self.assertTrue(argv[1].startswith("--defaults-file="))
        finally:
            c.close()

    def test_batch_flags_present(self):
        """The client runs in ``--batch --skip-column-names --silent`` mode.

        ``--raw`` is intentionally NOT used: without it, the mysql CLI
        escapes embedded newlines/tabs as ``\\n``/``\\t`` so each row stays
        on a single line, which is what query_rows expects. The value-side
        unescape is done by :meth:`MySQLConnection._unescape_mysql`.
        """
        c = self._conn(user="u")
        try:
            argv = c._build_argv("SELECT 1")
            for flag in ("--batch", "--skip-column-names", "--silent"):
                self.assertIn(flag, argv)
            self.assertNotIn("--raw", argv, "--raw must NOT be set (breaks multi-line rows)")
        finally:
            c.close()

    def test_local_infile_disabled_right_after_defaults_file(self):
        """A hostile server can request a readable local file in reply to any
        statement when the client's LOCAL capability stays at its build
        default (MariaDB's is AUTO/ON). Every invocation pins it off; only the
        CSV LOAD DATA session overrides it later in argv (csv_import_api).
        """
        for method in ("run", "run_write", "run_script"):
            with self.subTest(method=method), self._conn(binary="/bin/mariadb") as conn, \
                    mock.patch.object(connector, "_run_bounded", return_value=_fake_completed()) as run:
                getattr(conn, method)("SELECT 1")
                argv = run.call_args[0][0]
                self.assertTrue(argv[1].startswith("--defaults-file="))
                self.assertEqual(argv[2], "--local-infile=0", argv)

    def test_utf8mb4_for_reads_and_writes_before_and_after_engine_detection(self):
        # A MySQL (or unknown) client talking to MariaDB 10.11 needs SET
        # NAMES too: its utf8mb4 handshake collation can be unrecognized.
        # Initial connections must work before is_mariadb() can be called.
        for binary in ("/bin/mysql", "/bin/mariadb", "/bin/unknown-client"):
            for engine in (None, False, True):
                for method in ("run", "run_write"):
                    with self.subTest(binary=binary, mariadb=engine, method=method), \
                            self._conn(binary=binary) as conn, \
                            mock.patch.object(connector, "_run_bounded",
                                              return_value=_fake_completed()) as run:
                        conn._is_mariadb_cache = engine
                        getattr(conn, method)("SELECT 1")
                        run.assert_called_once()
                        argv = run.call_args[0][0]
                        self.assertTrue(argv[1].startswith("--defaults-file="))
                        self.assertIn("--default-character-set=utf8mb4", argv)
                        self.assertIn("--init-command=SET NAMES utf8mb4", argv)
                        self.assertIn("--batch", argv)
                        if method == "run_write":
                            self.assertIn("--skip-reconnect", argv)
                            self.assertEqual(run.call_args[1]["input"], b"SELECT 1")

    def test_unescape_mysql_sequences(self):
        """query_rows values are unescaped — \\n and \\t round-trip."""
        u = MySQLConnection._unescape_mysql
        self.assertEqual(u("line1\\nline2"), "line1\nline2")
        self.assertEqual(u("a\\tb"), "a\tb")
        self.assertEqual(u("back\\\\slash"), "back\\slash")
        self.assertEqual(u(None), None)
        self.assertEqual(u(""), "")

    def test_defaults_file_has_public_key_fetch(self):
        """``get-server-public-key=ON`` lets caching_sha2_password users
        authenticate over plaintext (no TLS required) — it's a no-op for
        MariaDB."""
        c = MySQLConnection(host="h", user="u", password="p")
        path = c._ensure_defaults_file()
        try:
            with open(path) as f:
                content = f.read()
            self.assertIn("get-server-public-key=ON", content)
        finally:
            c.close()

    def test_database_flag(self):
        c = self._conn(user="u", database="shop")
        try:
            argv = c._build_argv("SELECT 1")
            self.assertIn("-D", argv)
            self.assertIn("shop", argv)
        finally:
            c.close()

    def test_sql_passed_via_dash_e(self):
        c = self._conn(user="u")
        try:
            argv = c._build_argv("SELECT now()")
            self.assertEqual(argv[-2], "-e")
            self.assertEqual(argv[-1], "SELECT now()")
        finally:
            c.close()

    def test_password_never_on_argv(self):
        """The defaults-extra-file is the ONLY place the password may live."""
        c = self._conn(user="u", password="hunter2")
        try:
            argv = c._build_argv("SELECT 1")
            for a in argv:
                self.assertNotIn("hunter2", a, "password leaked into argv")
        finally:
            c.close()


class TestRunAndQueries(unittest.TestCase):
    """Subprocess execution is mocked so tests run without any DB."""

    def setUp(self):
        self.conn = MySQLConnection(host="h", user="u", password="p", binary="/bin/mysql")

    def tearDown(self):
        self.conn.close()

    def _patch_run(self, stdout=b"", stderr=b"", returncode=0):
        return mock.patch(
            "myflames.connector._run_bounded",
            return_value=_fake_completed(stdout, stderr, returncode),
        )

    def test_run_returns_stdout_decoded(self):
        with self._patch_run(stdout=b"hello\tworld\n"):
            self.assertEqual(self.conn.run("SELECT 1"), "hello\tworld\n")

    def test_run_raises_on_nonzero_exit(self):
        with self._patch_run(stderr=b"Access denied for user 'u'@'h'", returncode=1):
            with self.assertRaises(ConnectorError) as ctx:
                self.conn.run("SELECT 1")
            self.assertIn("Access denied", str(ctx.exception))

    def test_run_raises_on_timeout(self):
        with mock.patch(
            "myflames.connector._run_bounded",
            side_effect=subprocess.TimeoutExpired(cmd=["mysql"], timeout=5),
        ):
            with self.assertRaises(ConnectorError) as ctx:
                self.conn.run("SELECT sleep(60)", timeout=5)
            self.assertIn("timed out", str(ctx.exception))

    def test_query_rows_parses_tab_separated(self):
        with self._patch_run(stdout=b"1\talpha\n2\tbeta\n3\tgamma\n"):
            rows = self.conn.query_rows("SELECT id, name FROM t")
            self.assertEqual(rows, [["1", "alpha"], ["2", "beta"], ["3", "gamma"]])

    def test_query_rows_skips_empty_lines(self):
        with self._patch_run(stdout=b"1\ta\n\n2\tb\n"):
            self.assertEqual(len(self.conn.query_rows("x")), 2)

    def test_query_kv_parses_two_columns(self):
        with self._patch_run(stdout=b"sort_buffer_size\t262144\ntmp_table_size\t16777216\n"):
            kv = self.conn.query_kv("SHOW SESSION VARIABLES")
            self.assertEqual(kv["sort_buffer_size"], "262144")
            self.assertEqual(kv["tmp_table_size"], "16777216")

    def test_query_dicts_uses_supplied_columns(self):
        with self._patch_run(stdout=b"10\t20\t30\n"):
            rows = self.conn.query_dicts("x", ["a", "b", "c"])
            self.assertEqual(rows, [{"a": "10", "b": "20", "c": "30"}])

    def test_server_version_cached(self):
        with self._patch_run(stdout=b"8.4.8\n") as mocked_run:
            v1 = self.conn.server_version()
            v2 = self.conn.server_version()
            self.assertEqual(v1, "8.4.8")
            self.assertEqual(v2, "8.4.8")
            # Only called once thanks to caching
            self.assertEqual(mocked_run.call_count, 1)

    def test_is_mariadb_true(self):
        with self._patch_run(stdout=b"11.4.10-MariaDB-ubu2404\n"):
            self.assertTrue(self.conn.is_mariadb())

    def test_is_mariadb_false_for_mysql(self):
        with self._patch_run(stdout=b"8.4.8\n"):
            self.assertFalse(self.conn.is_mariadb())


class TestTerminalText(unittest.TestCase):
    """Server text printed on a terminal cannot carry control sequences."""

    def test_c0_c1_and_del_become_visible_escapes(self):
        from myflames.connector import terminal_text
        hostile = "a\x1b]52;c;ZXZpbA==\x07b\rc\x9b2Jd\x7fe\x00f\x9d0;t\x9c"
        safe = terminal_text(hostile)
        self.assertIsNone(re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", safe))
        self.assertEqual(safe, "a\\u001b]52;c;ZXZpbA==\\u0007b\\u000dc\\u009b2Jd\\u007fe\\u0000f"
                               "\\u009d0;t\\u009c")
        self.assertEqual(terminal_text("line 1\n\tline 2 é ☃"), "line 1\n\tline 2 é ☃")
        self.assertEqual(terminal_text(""), "")
        self.assertIsNone(terminal_text(None))
        self.assertEqual(terminal_text(safe), safe, "escaping twice changes nothing")

    def test_json_text_keeps_its_values(self):
        import json
        from myflames.connector import terminal_text
        value = {"sql": "SELECT '\x1b[31m\x07\x9b\x7f'", "n": [1, "\u2028"]}
        text = json.dumps(value, indent=2, ensure_ascii=False)
        safe = terminal_text(text)
        self.assertIsNone(re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", safe))
        self.assertEqual(json.loads(safe), value)

    def test_directional_format_controls_are_visible_and_json_preserves_values(self):
        import json
        from myflames.connector import terminal_text
        controls = '\u061c\u200e\u200f' + ''.join(chr(n) for n in range(0x202a, 0x202f))
        controls += ''.join(chr(n) for n in range(0x2066, 0x206a))
        value = 'start ' + controls + '/srv/database\n\tend é ☃'
        safe = terminal_text(value)
        self.assertEqual(safe, 'start ' + ''.join('\\u%04x' % ord(c) for c in controls) +
                         '/srv/database\n\tend é ☃')
        self.assertEqual(terminal_text(safe), safe)
        self.assertFalse(any(c in safe for c in controls))
        self.assertEqual(json.loads(terminal_text(json.dumps({'output': value}, ensure_ascii=False))),
                         {'output': value})


class TestRowSplitting(unittest.TestCase):
    """Only \\n separates rows in batch output; a raw \\r (CRLF statement
    text) or a Unicode line separator inside a value must not split it."""

    def test_raw_carriage_return_and_line_separator_stay_in_the_value(self):
        conn = MySQLConnection.__new__(MySQLConnection)
        output = "1\tSELECT 1\r\\nFROM t\u2028x\n2\tok\n"
        with mock.patch.object(MySQLConnection, "run", return_value=output):
            self.assertEqual(conn.query_rows("x"),
                             [["1", "SELECT 1\r\nFROM t\u2028x"], ["2", "ok"]])

    def test_discover_rows_use_the_same_rule(self):
        from myflames import discover
        conn = mock.Mock()
        conn.run.return_value = "7\tUPDATE t SET a=1\r\\nWHERE id=2\n"
        self.assertEqual(discover._rows(conn, "SELECT 1"), [["7", "UPDATE t SET a=1\r\nWHERE id=2"]])

    def test_crlf_records_preserve_embedded_carriage_returns(self):
        with MySQLConnection('h') as conn, mock.patch.object(conn, 'run', return_value=
                '1\tbefore\rafter\r\n2\tline\r\\nnext\r\n\r\n3\tlast\r'):
            self.assertEqual(conn.query_rows('x'),
                             [['1', 'before\rafter'], ['2', 'line\r\nnext'], ['3', 'last\r']])


class TestSafetyRegressions(unittest.TestCase):
    def test_client_environment_is_private_and_allowlisted(self):
        poisoned = {key: 'must-not-reach-client' for key in (
            'MYSQL_HOST', 'MYSQL_PWD', 'MYSQL_UNIX_PORT', 'LIBMYSQL_ENABLE_CLEARTEXT_PLUGIN',
            'MYSQL_TEST_LOGIN_FILE', 'MYFLAMES_VAULT_PASSPHRASE', 'UNRELATED_API_SECRET')}
        poisoned.update(LANG='C', LC_ALL='C', TZ='UTC')
        for method in ('run', 'run_write'):
            homes = []
            def inspect_client(argv, **kwargs):
                env = kwargs['env']
                home = env['HOME']
                homes.append(home)
                self.assertTrue(os.path.isdir(home))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(env['USERPROFILE'], home)
                self.assertNotEqual(home, os.environ.get('HOME'))
                self.assertEqual(env['MYSQL_TEST_LOGIN_FILE'], os.path.join(home, 'no-login-file'))
                self.assertFalse(os.path.exists(env['MYSQL_TEST_LOGIN_FILE']))
                self.assertEqual(set(env) - set(MySQLConnection._STDIN_ENV),
                                 {'HOME', 'USERPROFILE', 'MYSQL_TEST_LOGIN_FILE'})
                for key in poisoned:
                    if key not in MySQLConnection._STDIN_ENV and key != 'MYSQL_TEST_LOGIN_FILE':
                        self.assertNotIn(key, env)
                for key in MySQLConnection._STDIN_ENV:
                    if key in os.environ:
                        self.assertEqual(env[key], os.environ[key])
                return _fake_completed(b'ok')
            with self.subTest(method=method), \
                    MySQLConnection('h', password='secret', binary='mysql') as conn, \
                    mock.patch.dict(os.environ, poisoned), \
                    mock.patch.object(connector, '_run_bounded', side_effect=inspect_client):
                for _ in range(2):
                    self.assertEqual(getattr(conn, method)('SELECT 1'), 'ok')
                    self.assertFalse(os.path.exists(homes[-1]))
            self.assertNotEqual(homes[0], homes[1])

    def test_public_key_fetch_is_omitted_only_for_explicit_disabled_tls(self):
        for mode in (None, 'REQUIRED', 'PREFERRED', 'VERIFY_CA', 'VERIFY_IDENTITY', 'DISABLED', 'disabled'):
            with self.subTest(mode=mode), MySQLConnection('h', ssl_mode=mode) as conn:
                content = conn._build_defaults_file_content()
                self.assertEqual('get-server-public-key=ON\n' in content,
                                 (mode or '').upper() != 'DISABLED')

    def test_call_owned_option_files_are_removed_on_success_and_failure(self):
        for method in ('run', 'run_write'):
            for outcome in ('ok', 'exit', 'timeout', 'missing', 'interrupt'):
                paths = []
                def client(argv, **kwargs):
                    path = argv[1].split('=', 1)[1]
                    paths.append(path)
                    self.assertTrue(os.path.isfile(path))
                    with open(path) as handle:
                        self.assertIn('password="secret"', handle.read())
                    if outcome == 'timeout':
                        raise subprocess.TimeoutExpired(argv, 1)
                    if outcome == 'missing':
                        raise FileNotFoundError('missing client')
                    if outcome == 'interrupt':
                        raise KeyboardInterrupt()
                    return _fake_completed(b'ok', b'failure', 1 if outcome == 'exit' else 0)
                with self.subTest(method=method, outcome=outcome), \
                        MySQLConnection('h', password='secret', binary='mysql') as conn, \
                        mock.patch.object(connector, '_run_bounded', side_effect=client):
                    for _ in range(2):
                        if outcome == 'ok':
                            self.assertEqual(getattr(conn, method)('SELECT 1'), 'ok')
                        else:
                            error = KeyboardInterrupt if outcome == 'interrupt' else ConnectorError
                            with self.assertRaises(error):
                                getattr(conn, method)('SELECT 1')
                        self.assertFalse(os.path.exists(paths[-1]))
                        self.assertIsNone(conn._defaults_file_path)

    def test_explicit_option_files_survive_calls_until_close(self):
        for method in ('run', 'run_write'):
            for fails in (False, True):
                with self.subTest(method=method, fails=fails), \
                        MySQLConnection('h', password='secret', binary='mysql') as conn:
                    path = conn._ensure_defaults_file()
                    with mock.patch.object(connector, '_run_bounded',
                                           return_value=_fake_completed(returncode=int(fails))):
                        if fails:
                            with self.assertRaises(ConnectorError):
                                getattr(conn, method)('SELECT 1')
                        else:
                            getattr(conn, method)('SELECT 1')
                    self.assertEqual(conn._defaults_file_path, path)
                    self.assertTrue(os.path.isfile(path))
                self.assertFalse(os.path.exists(path))

    def test_option_file_is_removed_if_binary_resolution_fails(self):
        for method in ('run', 'run_write'):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as directory, \
                    mock.patch('tempfile.tempdir', directory), \
                    MySQLConnection('h', password='secret') as conn, \
                    mock.patch.object(conn, '_resolve_binary', side_effect=ConnectorError('missing')):
                with self.assertRaises(ConnectorError):
                    getattr(conn, method)('SELECT 1')
                self.assertIsNone(conn._defaults_file_path)
                self.assertEqual(os.listdir(directory), [])

    def test_all_option_strings_use_one_escaped_quoted_encoding(self):
        # Literal backslashes (including \n and \t in Windows paths), quotes,
        # comment markers, spaces and actual controls cannot become options.
        value = ' C:\\new dir\\tls\\"cert"#;=\t\r\n\b '
        expected = '" C:\\\\new dir\\\\tls\\\\\\"cert\\"#;=\\t\\r\\n\\b "'
        fields = ('host', 'user', 'password', 'ssl_ca', 'ssl_cert', 'ssl_key', 'ssl_cipher', 'ssl_mode')
        for field in fields:
            with self.subTest(field=field):
                options = {'host': 'h', field: value}
                with MySQLConnection(**options) as conn:
                    content = conn._build_defaults_file_content()
                self.assertIn(field.replace('_', '-') + '=' + expected + '\n', content)
                self.assertEqual(content.count('[client]'), 1)

    def test_read_timeout_redacts_before_truncating_and_suppresses_traceback_secrets(self):
        password = 'connection-secret'
        sql = "ALTER USER app IDENTIFIED BY '" + 'private-' * 30 + "'; SELECT 'connection-secret'"
        # Both old subprocess.run and the bounded transport invoke Popen.
        with MySQLConnection('h', password=password, binary='mysql') as conn, \
                mock.patch.object(subprocess, 'Popen', side_effect=subprocess.TimeoutExpired(
                    ['mysql', '-e', sql], 1, output=b'connection-secret')):
            try:
                conn.run(sql, timeout=1)
            except ConnectorError:
                text = traceback.format_exc()
            else:
                self.fail('timeout must raise')
        self.assertIn('timed out', text)
        self.assertNotIn('private-', text)
        self.assertNotIn(password, text)

    def test_all_client_paths_isolate_ambient_configuration(self):
        import pathlib
        hostile = {'MYSQL_PWD': 'ambient-secret', 'MYSQL_HOST': 'other-host',
                   'MYSQL_HOME': '/other-config', 'MYSQL_UNIX_PORT': '/other.sock',
                   'MYSQL_TEST_LOGIN_FILE': '/other-login',
                   'LIBMYSQL_ENABLE_CLEARTEXT_PLUGIN': '1',
                   'MYFLAMES_VAULT_PASSPHRASE': 'vault-secret'}
        for method in ('run', 'run_write'):
            homes = []
            def execute(argv, **kwargs):
                self.assertTrue(argv[1].startswith('--defaults-file='))
                env = kwargs['env']
                homes.append(env['HOME'])
                self.assertEqual(env['USERPROFILE'], env['HOME'])
                self.assertTrue(pathlib.Path(env['HOME']).is_dir())
                self.assertEqual(list(pathlib.Path(env['HOME']).iterdir()), [])
                self.assertFalse(pathlib.Path(env['MYSQL_TEST_LOGIN_FILE']).exists())
                self.assertEqual(pathlib.Path(env['MYSQL_TEST_LOGIN_FILE']).parent,
                                 pathlib.Path(env['HOME']))
                for key in hostile:
                    if key != 'MYSQL_TEST_LOGIN_FILE':
                        self.assertNotIn(key, env)
                return _fake_completed(b'1\n')
            with self.subTest(method=method), mock.patch.dict(os.environ, hostile), \
                    MySQLConnection('localhost', binary='mysql') as conn, \
                    mock.patch.object(connector, '_run_bounded', side_effect=execute):
                self.assertEqual(getattr(conn, method)('SELECT 1'), '1\n')
                self.assertTrue(all(not pathlib.Path(home).exists() for home in homes))

    def test_password_file_lives_only_for_the_client_invocation(self):
        for method in ('run', 'run_write'):
            paths = []
            def execute(argv, **kwargs):
                path = argv[1].split('=', 1)[1]
                paths.append(path)
                self.assertTrue(os.path.isfile(path))
                return _fake_completed(b'1')
            with self.subTest(method=method), MySQLConnection('localhost', binary='mysql') as conn, \
                    mock.patch.object(connector, '_run_bounded', side_effect=execute):
                getattr(conn, method)('SELECT 1')
                self.assertIsNone(conn._defaults_file_path)
                self.assertFalse(os.path.exists(paths[-1]))
                getattr(conn, method)('SELECT 2')
                self.assertNotEqual(paths[0], paths[1])
                self.assertFalse(os.path.exists(paths[-1]))

    def test_client_environment_is_removed_after_spawn_failure(self):
        homes = []
        def fail(argv, **kwargs):
            homes.append(kwargs['env']['HOME'])
            raise FileNotFoundError('missing client')
        with MySQLConnection('localhost', binary='mysql') as conn, \
                mock.patch.object(connector, '_run_bounded', side_effect=fail):
            with self.assertRaises(ConnectorError):
                conn.run('SELECT 1')
        self.assertTrue(homes)
        self.assertTrue(all(not os.path.exists(home) for home in homes))

    def test_run_write_uses_stdin_scrubs_environment_and_requires_write_flags(self):
        sql = "ALTER USER app IDENTIFIED BY 'new-secret'"
        with MySQLConnection('h', password='connection-secret', binary='mysql') as conn, \
                mock.patch.dict(os.environ, {'MYSQL_PWD': 'bad', 'MYSQL_HOST': 'bad',
                                             'MYFLAMES_VAULT_PASSPHRASE': 'bad'}), \
                mock.patch.object(connector, '_run_bounded', return_value=_fake_completed(b'ok')) as run:
            self.assertEqual(conn.run_write(sql), 'ok')
            argv, kw = run.call_args[0][0], run.call_args[1]
            self.assertEqual(kw['input'], sql.encode('utf-8'))
            self.assertNotIn('-e', argv)
            self.assertNotIn(sql, ' '.join(argv))
            for flag in ('--comments', '--binary-mode', '--skip-reconnect'):
                self.assertIn(flag, argv)
            for key in ('MYSQL_PWD', 'MYSQL_HOST', 'MYFLAMES_VAULT_PASSPHRASE'):
                self.assertNotIn(key, kw['env'])
            self.assertNotEqual(kw['env']['HOME'], os.environ['HOME'])
        self.assertFalse(os.path.exists(kw['env']['HOME']))

    def test_run_write_redacts_client_errors_and_timeout_exception_chains(self):
        sql = "ALTER USER app IDENTIFIED BY 'new-secret'"
        errors = [ConnectorError("connection-secret IDENTIFIED BY 'new-secret' AS 0x414243"),
                  subprocess.TimeoutExpired(['mysql', sql], 1, output=b'new-secret', stderr=b'connection-secret')]
        for error in errors:
            with self.subTest(error=type(error).__name__), \
                    MySQLConnection('h', password='connection-secret', binary='mysql') as conn, \
                    mock.patch.object(subprocess, 'Popen', side_effect=error):
                try:
                    conn.run_write(sql)
                except ConnectorError:
                    text = traceback.format_exc()
                else:
                    self.fail('expected failure')
                for secret in ('connection-secret', 'new-secret', '414243'):
                    self.assertNotIn(secret, text)

    def test_tagged_editor_guard_retains_only_its_acknowledgement_on_error(self):
        from myflames import dbops
        session = editor_session.EditorSession('tab', 'identity', {})
        guard = dbops.target_session_guard('mysql', {'server_uuid': '11111111-2222-3333-4444-555555555555'})
        script, lines = session._guarded_statement(guard, editor_session.TAG + 'KILL QUERY 41')
        unrelated = 'myflames_guard_ok_' + 'f' * 32 + '_0'
        output = ('private-result\n' + lines.markers[0] + '\n' + unrelated + '\n').encode()
        failure = _fake_completed(output, b'ERROR 1094 (HY000) at line 2: Unknown thread id: 41', 1)
        with MySQLConnection('h', binary='mysql') as conn, \
                mock.patch.object(connector, '_run_bounded', return_value=failure):
            with self.assertRaises(ConnectorError) as caught:
                conn.run_write(script)
        self.assertEqual(caught.exception.guard_markers, lines.markers)
        self.assertIsNone(dbops.target_guard_failed(caught.exception, lines))
        self.assertNotIn('private-result', str(caught.exception))

    def test_tagged_editor_guard_timeout_keeps_ack_without_generated_sql(self):
        from myflames import dbops
        session = editor_session.EditorSession('tab', 'identity', {})
        guard = dbops.target_session_guard('mysql', {'server_uuid': '11111111-2222-3333-4444-555555555555'})
        script, lines = session._guarded_statement(guard, editor_session.TAG + 'KILL QUERY 41')
        timeout = subprocess.TimeoutExpired(['mysql'], 1, output=(lines.markers[0] + '\nprivate-result').encode(),
                                            stderr=script.encode())
        with MySQLConnection('h', binary='mysql') as conn, \
                mock.patch.object(connector, '_run_bounded', side_effect=timeout):
            with self.assertRaises(ConnectorError) as caught:
                conn.run_write(script)
        self.assertEqual(caught.exception.guard_markers, lines.markers)
        self.assertIn('outcome is unknown', str(caught.exception))
        for private in (session.statement_tag, 'myflames_guard_ok_', 'private-result', 'SET @myflames_target'):
            self.assertNotIn(private, str(caught.exception))


class TestBoundedTransport(unittest.TestCase):
    """Exercise OS pipes with a local Python child, never a database."""
    def child(self, script):
        real_popen = subprocess.Popen
        self.children = []

        def launch(argv, **kwargs):
            child = real_popen([sys.executable, '-c', script] + argv[1:], **kwargs)
            self.children.append(child)
            return child
        return mock.patch.object(subprocess, 'Popen', side_effect=launch)

    def test_utf8_result_round_trips_under_c_locale(self):
        sql = "SELECT 'é', '中', '😀'"
        # Use byte pipes and argv bytes just as a UTF-8-configured client
        # does; the child's Python text encoding must not mask a locale bug.
        raw_script = (
            'import os, sys\n'
            'assert "--default-character-set=utf8mb4" in sys.argv\n'
            'assert "--init-command=SET NAMES utf8mb4" in sys.argv\n'
            'data = os.fsencode(sys.argv[-1]) if "-e" in sys.argv else sys.stdin.buffer.read()\n'
            'assert data == %r\n'
            'sys.stdout.buffer.write(data)\n' % sql.encode('utf-8'))
        guarded_script = (
            'import os, sys\n'
            'assert "--default-character-set=utf8mb4" in sys.argv\n'
            'assert "--init-command=SET NAMES utf8mb4" in sys.argv\n'
            'data = os.fsencode(sys.argv[-1]) if "-e" in sys.argv else sys.stdin.buffer.read()\n'
            'assert b"@@SESSION.character_set_client" in data\n'
            'assert %r in data\n'
            'sys.stdout.buffer.write(%r)\n' % (sql.encode('utf-8'), sql.encode('utf-8')))
        for method in ('run', 'run_write'):
            with self.subTest(method=method, guarded=False), \
                    mock.patch.dict(os.environ, {'LC_ALL': 'C', 'PYTHONUTF8': '0',
                                                 'PYTHONCOERCECLOCALE': '0'}), \
                    self.child(raw_script), MySQLConnection('h', binary='mysql') as conn:
                self.assertEqual(getattr(conn, method)(sql, charset_guard=False), sql)
                self.assertIsNotNone(self.children[0].poll())
            with self.subTest(method=method, guarded=True), \
                    mock.patch.dict(os.environ, {'LC_ALL': 'C', 'PYTHONUTF8': '0',
                                                 'PYTHONCOERCECLOCALE': '0'}), \
                    self.child(guarded_script), MySQLConnection('h', binary='mysql') as conn:
                self.assertEqual(getattr(conn, method)(sql), sql)
                self.assertIsNotNone(self.children[0].poll())

    def test_oversized_stdout_and_stderr_stop_the_client(self):
        for method in ('run', 'run_stdin'):
            for stream in ('stdout', 'stderr'):
                with self.subTest(method=method, stream=stream), self.child(
                        'import sys\nfor i in range(256):\n sys.%s.buffer.write(b"x" * 8192)\n' % stream), \
                        mock.patch.object(connector, 'MAX_STDOUT_BYTES', 1024, create=True), \
                        mock.patch.object(connector, 'MAX_STDERR_BYTES', 1024, create=True), \
                        MySQLConnection('h', binary='mysql') as conn:
                    with self.assertRaisesRegex(ConnectorError, stream + ' response exceeds'):
                        getattr(conn, method)('SELECT 1')
                    self.assertIsNotNone(self.children[0].poll(), 'oversized client must be reaped')

    def test_stdin_nonzero_exit_redacts_raw_password_and_credential_clauses(self):
        message = "ERROR 1819: connection-secret IDENTIFIED BY 'new-secret' AS 0x414243"
        with self.child('import sys\nsys.stderr.write(%r)\nsys.exit(1)' % message), \
                MySQLConnection('h', binary='mysql', password='connection-secret') as conn:
            with self.assertRaises(ConnectorError) as caught:
                conn.run_stdin("ALTER USER app IDENTIFIED BY 'new-secret'")
        self.assertIn('1819', str(caught.exception))
        for secret in ('connection-secret', 'new-secret', '414243'):
            self.assertNotIn(secret, str(caught.exception))

    def test_byte_limits_accept_exact_boundary_and_count_utf8_bytes(self):
        for method in ('run', 'run_stdin'):
            with self.subTest(method=method), self.child(
                    'import sys\nsys.stdout.buffer.write("é".encode() * 512)\nsys.stderr.buffer.write(b"e" * 1024)'), \
                    mock.patch.object(connector, 'MAX_STDOUT_BYTES', 1024), \
                    mock.patch.object(connector, 'MAX_STDERR_BYTES', 1024), \
                    MySQLConnection('h', binary='mysql') as conn:
                self.assertEqual(getattr(conn, method)('SELECT 1'), 'é' * 512)
        with self.child('import sys\nsys.stdout.buffer.write("é".encode() * 513)'), \
                mock.patch.object(connector, 'MAX_STDOUT_BYTES', 1024), \
                MySQLConnection('h', binary='mysql') as conn:
            with self.assertRaisesRegex(ConnectorError, '1024-byte limit'):
                conn.run('SELECT 1')

    def test_drain_both_pipes_while_writing_large_stdin(self):
        script = ('import sys\n'
                  'for i in range(32):\n'
                  ' sys.stdout.buffer.write(b"o" * 8192)\n'
                  ' sys.stderr.buffer.write(b"e" * 8192)\n'
                  'sys.stdout.buffer.write(str(len(sys.stdin.buffer.read())).encode())\n')
        with self.child(script), MySQLConnection('h', binary='mysql') as conn:
            sql = 'x' * (512 * 1024)
            self.assertEqual(conn.run_write(sql, timeout=10), 'o' * (32 * 8192) + str(len(sql)))
        self.assertIsNotNone(self.children[0].poll())

    def test_timeout_reaps_client_with_open_pipes(self):
        # The child blocks on its own pipe without sleeping or consuming CPU.
        with self.child('import os\nr,w=os.pipe()\nos.read(r,1)'), \
                MySQLConnection('h', binary='mysql') as conn:
            with self.assertRaisesRegex(ConnectorError, 'timed out'):
                conn.run_write('SELECT 1', timeout=0.2)
            self.assertIsNotNone(self.children[0].poll())

    def test_identity_tail_has_its_own_budget_and_retains_output_after_reaping(self):
        for newline in ('\n', '\r\n'):
            output = newline.join(('myflames_reading_0', 'name\tvalue', 'myflames_reading_1', ''))
            script = ('import os,sys\nassert "--unbuffered" in sys.argv\n'
                      'os.write(1, %r)\nr,w=os.pipe()\nos.read(r,1)' % output.encode())
            with self.subTest(newline=newline), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                tail_started = []
                with self.assertRaises(connector.PartialReadError) as caught:
                    conn.run('SELECT 1', timeout=5, tail_timeout=('myflames_reading_1', 0.2),
                             on_tail_start=lambda: tail_started.append(self.children[0].poll()))
                self.assertEqual(tail_started, [None], 'capture completion once, before the tail times out')
                self.assertIn('after 0.2s', str(caught.exception), 'the tail does not inherit the data budget')
                self.assertEqual(caught.exception.stdout.replace('\r\n', '\n'), output.replace('\r\n', '\n'))
                self.assertNotIn('name\tvalue', str(caught.exception), 'partial server data is not an error message')
                self.assertEqual(len(self.children), 1)
                self.assertIsNotNone(self.children[0].poll())

    def test_marker_in_data_or_without_newline_cannot_extend_the_read_budget(self):
        for output in ('name\tmyflames_reading_1\n', 'myflames_reading_1',
                       'name\tmyflames_reading_1\\nspoof\n'):
            script = 'import os\nos.write(1, %r)\nr,w=os.pipe()\nos.read(r,1)' % output.encode()
            with self.subTest(output=output), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                on_tail_start = mock.Mock()
                with self.assertRaises(connector.PartialReadError) as caught:
                    conn.run('SELECT 1', timeout=0.2, tail_timeout=('myflames_reading_1', 5),
                             on_tail_start=on_tail_start)
                on_tail_start.assert_not_called()
                self.assertIn('after 0.2s', str(caught.exception), 'only a complete marker row changes the deadline')
                self.assertIsNotNone(self.children[0].poll())

    def test_identity_sql_error_retains_stdout_only_for_opted_in_read_batches(self):
        output = 'myflames_reading_0\nname\tvalue\nmyflames_reading_1\n'
        script = 'import sys\nsys.stdout.write(%r)\nsys.stderr.write("ERROR 1227: denied")\nsys.exit(1)' % output
        for options in ({}, {'tail_timeout': ('myflames_reading_1', 3)}, {'retain_partial_stdout': True}):
            with self.subTest(options=options), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                with self.assertRaises(ConnectorError) as caught:
                    conn.run('SELECT 1', **options)
                self.assertEqual(isinstance(caught.exception, connector.PartialReadError), bool(options))
                if options:
                    self.assertEqual(caught.exception.stdout, output)
                self.assertIsNotNone(self.children[0].poll())

    def test_framed_tail_timeout_retains_stdout_on_connection_loss(self):
        output = 'myflames_reading_0\nname\tvalue\nmyflames_reading_1\n'
        script = ('import sys\nsys.stdout.write(%r)\n'
                  'sys.stderr.write("ERROR 2013 (HY000): Lost connection to MySQL server during query")\n'
                  'sys.exit(1)' % output)
        for options in ({}, {'tail_timeout': ('myflames_reading_1', 3)}, {'retain_partial_stdout': True}):
            with self.subTest(options=options), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                with self.assertRaises(ConnectorError) as caught:
                    conn.run('SELECT 1', **options)
                if 'tail_timeout' in options:
                    self.assertIs(type(caught.exception), connector.PartialReadError)
                    self.assertEqual(caught.exception.stdout, output)
                else:
                    self.assertIs(type(caught.exception), ConnectorError)
                    self.assertFalse(hasattr(caught.exception, 'stdout'))
                self.assertIsNotNone(self.children[0].poll())

    def test_opted_in_reads_never_attach_stdout_to_client_errors(self):
        for diagnostic in ('ERROR 2003 (HY000): Cannot connect',
                           'ERROR 2013 (HY000) at line 2: Lost connection',
                           'client failed without a server diagnostic'):
            for options in ({}, {'retain_partial_stdout': True}):
                script = ('import sys\nsys.stdout.write("private prefix\\n")\n'
                          'sys.stderr.write(%r)\nsys.exit(1)' % diagnostic)
                with self.subTest(diagnostic=diagnostic, options=options), self.child(script), \
                        MySQLConnection('h', binary='mysql') as conn:
                    with self.assertRaises(ConnectorError) as caught:
                        conn.run('SELECT 1', **options)
                    self.assertIs(type(caught.exception), ConnectorError)
                    self.assertFalse(hasattr(caught.exception, 'stdout'))
                    self.assertNotIn('private prefix', str(caught.exception))
                    self.assertIsNotNone(self.children[0].poll())

    def test_expired_password_stdout_hint_raises_the_server_1862_message(self):
        # The batch client prints only this hint on stdout and exits 1 with an
        # empty stderr; the connector maps it to the server's own 1862 text.
        from myflames import dbops
        hint = 'Please use --connect-expired-password option or invoke mysql in interactive mode.\n'
        script = 'import sys\nsys.stdout.write(%r)\nsys.exit(1)' % hint
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                with self.assertRaises(ConnectorError) as caught:
                    getattr(conn, method)('SELECT 1')
                self.assertEqual(str(caught.exception), connector.EXPIRED_PASSWORD_MESSAGE)
                self.assertEqual(dbops.error_code(str(caught.exception)), 1862)
                self.assertIsNotNone(self.children[0].poll())

    def test_expired_password_hint_with_stderr_keeps_the_client_error(self):
        hint = 'Please use --connect-expired-password option or invoke mysql in interactive mode.\n'
        script = ('import sys\nsys.stdout.write(%r)\n'
                  'sys.stderr.write("ERROR 1045 (28000): Access denied for user")\nsys.exit(1)' % hint)
        for method in ('run', 'run_script', 'run_write'):
            with self.subTest(method=method), self.child(script), MySQLConnection('h', binary='mysql') as conn:
                with self.assertRaisesRegex(ConnectorError, r'mysql client exited 1: ERROR 1045'):
                    getattr(conn, method)('SELECT 1')
                self.assertIsNotNone(self.children[0].poll())


class TestBoundedTransportCleanup(unittest.TestCase):
    @unittest.skipIf(os.name == 'nt', 'POSIX process groups')
    def test_process_group_permission_failure_still_reaps_and_joins(self):
        # Use real pipes and a real child. The finalizer also cleans up the
        # pre-fix failure, so reproducing the bug cannot leak a process.
        real_popen, real_thread = subprocess.Popen, threading.Thread
        errors = [PermissionError('group is not ready'), ProcessLookupError('group exited')]
        for code in (errno.EPERM, errno.ESRCH):
            error = OSError('process group unavailable')
            error.errno = code
            errors.append(error)
        for outcome in ('success', 'failure', 'timeout'):
            for error in errors:
                children, workers = [], []

                def launch(*args, **kwargs):
                    child = real_popen(*args, **kwargs)
                    children.append(child)
                    return child

                def thread(*args, **kwargs):
                    worker = real_thread(*args, **kwargs)
                    worker.join = mock.Mock(wraps=worker.join)
                    workers.append(worker)
                    return worker

                script = ('import os\nr,w=os.pipe()\nos.read(r,1)' if outcome == 'timeout' else
                          'import sys\nsys.stdout.write("result")\nsys.exit(%d)' %
                          (1 if outcome == 'failure' else 0))
                with self.subTest(outcome=outcome, error=repr(error)):
                    try:
                        with mock.patch.object(subprocess, 'Popen', side_effect=launch), \
                                mock.patch.object(threading, 'Thread', side_effect=thread), \
                                mock.patch.object(connector.os, 'killpg', side_effect=error) as killpg:
                            if outcome == 'timeout':
                                with self.assertRaises(subprocess.TimeoutExpired):
                                    connector._run_bounded([sys.executable, '-c', script],
                                                           timeout=0.1, input=b'', kill_tree=True)
                            else:
                                result = connector._run_bounded([sys.executable, '-c', script],
                                                                timeout=3, input=b'', kill_tree=True)
                                self.assertEqual(result.stdout, b'result')
                                self.assertEqual(result.returncode, 1 if outcome == 'failure' else 0)
                        killpg.assert_called_once_with(children[0].pid, signal.SIGKILL)
                        self.assertIsNotNone(children[0].returncode, 'child must already be reaped')
                        self.assertTrue(all(worker.join.called and not worker.is_alive() for worker in workers))
                        self.assertTrue(all(pipe.closed for pipe in
                                            (children[0].stdin, children[0].stdout, children[0].stderr)))
                    finally:
                        for child in children:
                            if child.poll() is None:
                                child.kill()
                            child.wait(timeout=3)
                        for worker in workers:
                            worker.join(timeout=3)

    def test_killed_client_wait_and_blocked_pipe_joins_are_bounded(self):
        # Stand in for descendants retaining the pipe after the client dies.
        # Release every real test thread even if an assertion fails.
        release = threading.Event()

        class Pipe:
            def __init__(self):
                self.closed = False
                self.reader = None

            def read(self, size):
                self.reader = threading.current_thread()
                release.wait(2)
                return b''

            def close(self):
                self.closed = True

        stdout, stderr = Pipe(), Pipe()
        proc = mock.Mock(stdin=None, stdout=stdout, stderr=stderr)
        proc.poll.return_value = None

        def wait(timeout=None):
            self.assertIsNotNone(timeout, 'post-kill wait must have a deadline')
            time.sleep(timeout)
            raise subprocess.TimeoutExpired('client', timeout)

        proc.wait.side_effect = wait
        try:
            with mock.patch.object(subprocess, 'Popen', return_value=proc), \
                    mock.patch.object(connector, 'PROCESS_CLEANUP_TIMEOUT', 0.05):
                started = time.monotonic()
                with self.assertRaises(subprocess.TimeoutExpired):
                    connector._run_bounded(['client'], timeout=0.03, kill_tree=False)
                self.assertLess(time.monotonic() - started, 0.75)
            proc.kill.assert_called_once_with()
            self.assertEqual(proc.wait.call_count, 1)
            self.assertFalse(stdout.closed, 'a live reader owns its pipe')
            self.assertFalse(stderr.closed, 'a live reader owns its pipe')
        finally:
            release.set()
            for pipe in (stdout, stderr):
                if pipe.reader is not None:
                    pipe.reader.join(timeout=2)
                    self.assertFalse(pipe.reader.is_alive())
        self.assertTrue(stdout.closed)
        self.assertTrue(stderr.closed)

    def test_successful_client_cleanup_joins_all_pipe_workers(self):
        import io
        real_thread = threading.Thread
        workers = []

        def thread(*args, **kwargs):
            worker = real_thread(*args, **kwargs)
            worker.join = mock.Mock(wraps=worker.join)
            workers.append(worker)
            return worker

        proc = mock.Mock(stdin=io.BytesIO(), stdout=io.BytesIO(b'result'),
                         stderr=io.BytesIO(), returncode=0)
        proc.poll.return_value = 0
        proc.wait.return_value = 0
        with mock.patch.object(subprocess, 'Popen', return_value=proc), \
                mock.patch.object(threading, 'Thread', side_effect=thread):
            result = connector._run_bounded(['client'], timeout=1, input=b'SELECT 1')
        self.assertEqual(result.stdout, b'result')
        self.assertEqual(len(workers), 3)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertTrue(all(worker.join.called and worker.join.call_args[1].get('timeout') is not None
                            for worker in workers))
        self.assertTrue(all(pipe.closed for pipe in (proc.stdin, proc.stdout, proc.stderr)))
        self.assertTrue(all(call[1].get('timeout') is not None for call in proc.wait.call_args_list))


class TestClientText(unittest.TestCase):
    """Windows text-mode clients write CRLF line ends; binary-mode and POSIX clients keep data as is."""

    def test_windows_line_ends_become_lf(self):
        from myflames import connector
        with mock.patch.object(connector.os, "name", "nt"):
            self.assertEqual(connector._client_text(b"1\r\n2\r\n"), "1\n2\n")

    def test_windows_binary_and_text_mode_xml_both_keep_data_crlf(self):
        from myflames import connector, perf_common
        xml = (
            '<?xml version="1.0"?>\n'
            '<resultset statement="SELECT 1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
            '  <row>\n'
            '\t<field name="v">a\r\nb</field>\n'
            '  </row>\n'
            '</resultset>\n'
        )
        binary_mode = xml.encode("utf-8")
        text_mode = binary_mode.replace(b"\n", b"\r\n")
        with mock.patch.object(connector.os, "name", "nt"):
            for shape, raw in (("binary", binary_mode), ("text", text_mode)):
                with self.subTest(shape=shape):
                    decoded = connector._client_text(raw)
                    self.assertEqual(decoded, xml)
                    self.assertEqual(perf_common.named_rows(decoded), [{"v": "a\r\nb"}])
            self.assertEqual(connector._client_text(b"\na\r\nb"), "\na\r\nb")

    def test_other_systems_keep_crlf_from_data(self):
        from myflames import connector
        with mock.patch.object(connector.os, "name", "posix"):
            self.assertEqual(connector._client_text(b"a\r\nb\n"), "a\r\nb\n")
        self.assertEqual(connector._client_text(None), "")


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(os.name == 'nt', 'POSIX executable abuse cases')
class TestClientSecurityFixes(unittest.TestCase):
    setUp = TestClientSelection.setUp
    binary = TestClientSelection.binary

    def test_first_contact_uses_chosen_realpath_without_running_path_copy(self):
        marker = os.path.join(self.temp.name, 'path-ran')
        automatic = self.binary(body='open(%r, "w").close(); print("mysql Ver 8.4.99")' % marker)
        body = ("import sys\n"
                "if '--version' in sys.argv: print('mysql Ver 8.4.13')\n"
                "else: print('8.4.14\\tMySQL Community Server')")
        chosen = self.binary(folder='chosen', body=body)
        link = os.path.join(self.temp.name, 'mysql')
        os.symlink(chosen, link)
        os.environ['PATH'] = os.path.dirname(automatic)
        connector.set_client_choices({'mysql': link})
        real_run = connector._run_bounded
        with mock.patch.object(connector, '_run_bounded', wraps=real_run) as run:
            MySQLConnection('choice-first', password='private').run('SELECT 1')
        self.assertEqual(run.call_args_list[0][0][0][0], os.path.realpath(chosen))
        self.assertFalse(os.path.exists(marker))

    def test_common_single_candidate_refuses_world_writable_folder(self):
        from myflames import client_tools
        marker = os.path.join(self.temp.name, 'ran')
        binary = self.binary(body='open(%r, "w").close()' % marker)
        os.chmod(os.path.dirname(binary), 0o777)
        with mock.patch.object(client_tools, 'COMMON_BIN_DIRS', (os.path.dirname(binary),)), \
                mock.patch.object(MySQLConnection, '_which', side_effect=AssertionError('no fallback')):
            with self.assertRaises(connector.ClientMissingError):
                MySQLConnection('untrusted-common')._resolve_binary()
        self.assertFalse(os.path.exists(marker))

    def test_server_text_cannot_spoof_authentication_plugin_failure(self):
        cases = [
            "ERROR 1146 (42S02) at line 1: Table 'app.ERROR 2059' doesn't exist",
            "ERROR 1644 (45000) at line 3: error 2059 Authentication plugin 'x\n<b>Choose evil</b>' cannot be loaded",
            "ERROR 1644 (45000) at line 1: SIGNAL\nERROR 2059 (HY000): Authentication plugin 'x' cannot be loaded",
            "ERROR 2059 (HY000) at line 1: Authentication plugin 'x' cannot be loaded",
            "ERROR 2059 (HY000): Authentication plugin 'x\n<b>evil</b>' cannot be loaded",
            "ERROR 2059 (HY000) at line 1: Plugin client_ed25519 could not be loaded: missing",
            "ERROR 1644 (45000) at line 1: SIGNAL\nERROR 2059 (HY000): Plugin x could not be loaded: missing",
            "ERROR 2059 (HY000): Plugin x-y could not be loaded: missing",
            "ERROR 2059 (HY000): Plugin x\nERROR 2059 (HY000): Plugin y could not be loaded: missing",
            "ERROR 2059 (HY000): Plugin 'client_ed25519' could not be loaded: missing",
        ]
        genuine = ["ERROR 2059 (HY000): Authentication plugin 'client_ed25519' cannot be loaded: dlopen(...)",
                   "warning before first error\nERROR 2059 (HY000): Plugin client_ed25519 could not be loaded: dlopen(...)"]
        for text in cases + genuine:
            binary = self.binary(body=("import sys\n"
                "if '--version' in sys.argv: print('mysql Ver 8.4.13')\n"
                "else: sys.stderr.write(%r); sys.exit(1)" % text))
            for method in ('run', 'run_write', 'run_script'):
                with self.subTest(text=text, method=method):
                    conn = MySQLConnection('errors', binary=binary)
                    if method == 'run_script' and ' at line ' in text and text not in genuine:
                        # Script mode intentionally returns server statement errors.
                        self.assertEqual(getattr(conn, method)('SELECT 1')[1], text)
                    else:
                        with self.assertRaises(ConnectorError) as caught:
                            getattr(conn, method)('SELECT 1')
                        self.assertEqual(type(caught.exception), connector.ClientAuthPluginError
                                         if text in genuine else ConnectorError)
                        if text in genuine:
                            self.assertIn('client_ed25519 plugin', str(caught.exception))
                        if method == 'run' and text in genuine:
                            with self.assertRaises(connector.ClientAuthPluginError) as opted:
                                conn.run('SELECT 1', retain_partial_stdout=True)
                            self.assertFalse(hasattr(opted.exception, 'stdout'))

    def test_option_file_keeps_the_client_it_was_built_for(self):
        mysql = self.binary()
        maria = self.binary('mariadb', folder='maria', body='print("mariadb Ver 11.8.2-MariaDB")')
        conn = MySQLConnection('h', binary=mysql, ssl_mode='REQUIRED')
        with conn._invocation_defaults() as path:
            conn._binary_override = maria
            argv = conn._build_argv('SELECT 1', defaults_path=path)
            self.assertEqual(argv[0], mysql)
            with open(path) as handle:
                self.assertIn('ssl-mode="REQUIRED"', handle.read())

    def test_mysql_named_mariadb_client_gets_compatible_options_for_every_mode(self):
        modes = {'DISABLED': ['skip-ssl'], 'PREFERRED': [], 'REQUIRED': ['ssl'],
                 'VERIFY_CA': ['ssl', 'ssl-verify-server-cert'],
                 'VERIFY_IDENTITY': ['ssl', 'ssl-verify-server-cert']}
        self.option_examples = {}
        for engine in ('mysql', 'mariadb'):
            target = self.binary('mariadb' if engine == 'mariadb' else 'mysql', folder=engine,
                body="import sys\nif '--version' in sys.argv: print(%r)\nelse: print('1')" %
                     ('mariadb Ver 11.8.2-MariaDB' if engine == 'mariadb' else 'mysql Ver 8.4.13'))
            alias = os.path.join(self.temp.name, 'alias-' + engine)
            private_client_dir(alias)
            alias = os.path.join(alias, 'mysql')
            os.symlink(target, alias)
            for mode, expected in modes.items():
                with self.subTest(engine=engine, mode=mode):
                    conn = MySQLConnection('h', binary=alias, ssl_mode=mode,
                                           ssl_ca='ca.pem', ssl_cert='cert.pem', ssl_key='key.pem')
                    with conn._invocation_defaults() as path:
                        with open(path) as handle:
                            content = handle.read()
                    if mode == 'VERIFY_IDENTITY':
                        self.option_examples[engine] = content
                    for key in ('ca', 'cert', 'key'):
                        self.assertIn('ssl-' + key + '="' + key + '.pem"', content)
                    if engine == 'mariadb':
                        self.assertNotIn('ssl-mode', content)
                        self.assertNotIn('get-server-public-key', content)
                        self.assertEqual([line for line in content.splitlines() if line in
                                          ('skip-ssl', 'ssl', 'ssl-verify-server-cert')], expected)
                    else:
                        self.assertIn('ssl-mode="' + mode + '"', content)
                        self.assertEqual('get-server-public-key=ON' in content, mode != 'DISABLED')


class TestPasswordOptionFileSafety(unittest.TestCase):
    """PW1/PW6: private option-file folders and the client's line buffer."""
    setUp = TestClientSelection.setUp
    binary = TestClientSelection.binary

    def _versioned_binary(self, banner, answer="print('1')"):
        body = ("import sys\n"
                "if '--version' in sys.argv: print(%r)\n"
                "else:\n"
                "    path = sys.argv[1].split('=', 1)[1]\n"
                "    content = open(path, encoding='utf-8').read()\n"
                "    %s" % (banner, answer))
        return self.binary(body=body)

    def test_invocation_option_file_lives_in_a_private_folder(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(tempfile, 'tempdir', directory):
            conn = MySQLConnection('h', password='secret', binary=self.binary())
            with conn._invocation_defaults() as path:
                parent = os.path.dirname(path)
                self.assertEqual(os.path.realpath(os.path.dirname(parent)),
                                 os.path.realpath(directory))
                self.assertTrue(os.path.basename(parent).startswith('myflames-cnf-'))
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(os.stat(parent).st_mode), 0o700)
                self.assertTrue(os.path.isfile(path))
            self.assertFalse(os.path.exists(parent))
            self.assertEqual(os.listdir(directory), [])

    def test_legacy_option_file_and_its_folder_go_on_close(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(tempfile, 'tempdir', directory):
            with MySQLConnection('h', password='secret') as conn:
                path = conn._ensure_defaults_file()
                parent = os.path.dirname(path)
                self.assertTrue(os.path.basename(parent).startswith('myflames-cnf-'))
                self.assertTrue(os.path.isfile(path))
            self.assertFalse(os.path.exists(path))
            self.assertFalse(os.path.exists(parent))
            self.assertEqual(os.listdir(directory), [])

    def test_mariadb_client_refuses_a_password_line_beyond_its_buffer(self):
        binary = self._versioned_binary('mariadb Ver 11.4.13-MariaDB',
                                        answer="raise AssertionError('the client must never run')")
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(tempfile, 'tempdir', directory):
            conn = MySQLConnection('h', password='x' * 4090, binary=binary)
            with mock.patch.object(connector.tempfile, 'mkstemp',
                                   side_effect=AssertionError('no option file')) as create:
                with self.assertRaisesRegex(ConnectorError,
                                            '4000 bytes per option-file line') as caught:
                    conn.run('SELECT 1')
            self.assertIn('nothing was written', str(caught.exception))
            create.assert_not_called()
            self.assertEqual(os.listdir(directory), [])

    def test_mysql_client_before_8_0_28_refuses_a_long_password_line(self):
        binary = self._versioned_binary('mysql Ver 8.0.27',
                                        answer="raise AssertionError('the client must never run')")
        conn = MySQLConnection('h', password='x' * 4090, binary=binary)
        with self.assertRaisesRegex(ConnectorError, '4000 bytes per option-file line'):
            conn.run('SELECT 1')

    def test_option_line_budget_follows_the_client_version(self):
        from myflames.connector import check_option_lines, OPTION_LINE_BYTES
        long_line = 'password="' + 'y' * 4096 + '"'
        short_line = 'password="' + 'y' * 100 + '"'
        check_option_lines(long_line, 'mysql', (8, 4, 13))
        check_option_lines(long_line, 'mysql', (8, 0, 28))
        for engine, version in (('mysql', (8, 0, 27)), ('mysql', None), ('mariadb', (11, 4, 13))):
            with self.subTest(engine=engine, version=version), self.assertRaises(ConnectorError) as caught:
                check_option_lines(long_line, engine, version)
            self.assertIn('nothing was written', str(caught.exception))
            self.assertIn(str(OPTION_LINE_BYTES), str(caught.exception))
        lookups = []
        check_option_lines(short_line, 'mysql', lambda: lookups.append(1) or (8, 0, 27))
        self.assertEqual(lookups, [], 'a line within the budget never probes the client')
        check_option_lines(long_line, 'mysql', lambda: lookups.append(1) or (8, 4, 13))
        self.assertEqual(lookups, [1])

    @unittest.skipIf(os.name == 'nt', 'POSIX executable fixtures; Windows names tested separately')
    def test_mysql_8_4_client_accepts_a_4096_character_password(self):
        binary = self._versioned_binary(
            'mysql Ver 8.4.13',
            answer=("assert 'password=\"' + 'y' * 4096 + '\"' in content, 'password line missing'\n"
                    "    print('1')"))
        conn = MySQLConnection('h', password='y' * 4096, binary=binary)
        self.assertEqual(conn.run('SELECT 1'), '1\n')

    @unittest.skipUnless(os.name == 'posix', 'SIGINT process-group semantics')
    def test_interrupted_request_thread_leaves_no_option_file(self):
        """A quit that strands a daemon thread inside conn.run() (the client
        ignores SIGINT) still removes the password file at interpreter exit."""
        base = tempfile.mkdtemp(prefix='connector-quit-')
        self.addCleanup(lambda: __import__('shutil').rmtree(base, ignore_errors=True))
        tmp = os.path.join(base, 'tmp')
        os.makedirs(tmp, mode=0o700)
        stub = os.path.join(base, 'mysql')
        with open(stub, 'w') as handle:
            handle.write('#!/bin/sh\n'
                         'case " $* " in *" --version "*) echo "mysql  Ver 8.0.45 (stub)"; exit 0;; esac\n'
                         "trap '' INT\n"
                         'for a in "$@"; do case "$a" in --defaults-file=*) '
                         'echo "${a#--defaults-file=}" > "$TMPDIR/stub-record.txt";; esac; done\n'
                         'i=0; while [ $i -lt 50 ]; do /bin/sleep 0.1; i=$((i+1)); done\n'
                         'exit 1\n')
        os.chmod(stub, 0o700)
        password = 'Interrupted-Thread-Pw-7'
        child = ("import sys, threading, time, faulthandler, signal\n"
                 "faulthandler.register(signal.SIGUSR1, all_threads=True)\n"
                 # A suite started in the background inherits SIGINT ignored,
                 # and Python then installs no Ctrl-C handler; the desktop
                 # starts the backend with the default disposition.
                 "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
                 "sys.path.insert(0, %r)\n"
                 "from myflames.connector import MySQLConnection\n"
                 "conn = MySQLConnection('127.0.0.1', port=9, user='u', password=%r, binary=%r)\n"
                 "threading.Thread(target=lambda: conn.run('SELECT 1'), daemon=True).start()\n"
                 "time.sleep(60)\n" % (os.path.dirname(TEST_DIR), password, stub))
        env = {'HOME': base, 'USERPROFILE': base, 'MYFLAMES_SECRET_BACKEND': 'vault',
               'TMPDIR': tmp, 'PATH': '/usr/bin:/bin', 'LANG': 'en_US.UTF-8'}
        proc = subprocess.Popen([sys.executable, '-c', child], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        record = os.path.join(tmp, 'stub-record.txt')
        deadline = time.time() + 30
        while not os.path.exists(record) and time.time() < deadline:
            if proc.poll() is not None:
                self.fail('child exited before the client ran: %s' % proc.stderr.read().decode()[-400:])
            time.sleep(0.05)
        if not os.path.exists(record):
            self.fail('the stub client never started: %s' % proc.stderr.read().decode()[-400:])
        time.sleep(0.3)
        with open(record) as handle:
            cnf = handle.read().strip()
        self.assertTrue(os.path.isfile(cnf))
        with open(cnf) as handle:
            self.assertIn(password, handle.read())
        os.killpg(proc.pid, signal.SIGINT)  # the desktop's quit (backend.cjs stop())
        # Interpreter shutdown can take several seconds under a loaded
        # parallel suite; the assertion is that it exits and cleans up.
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.kill(proc.pid, signal.SIGUSR1)  # dump every thread's stack to stderr
            time.sleep(1)
            proc.kill()
            proc.wait()
            self.fail('the backend did not exit on SIGINT; its threads:\n%s' % proc.stderr.read().decode()[-6000:])
        self.assertIsNotNone(proc.returncode, 'the backend did not exit on SIGINT')
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.stdout.close()
        proc.stderr.close()
        time.sleep(0.3)
        self.assertEqual(__import__('glob').glob(os.path.join(tmp, 'myflames-*')), [])
        self.assertFalse(os.path.exists(cnf))
