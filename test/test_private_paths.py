"""Abuse-case tests for private-path enforcement across workspace endpoints and helpers.

Every user-chosen local path (dump output, restore input and staging, folder
picker, connection import, SSH key and local folder, client tools path, TLS CA
and socket paths, and local MariaDB error log path) must call
secret_store.check_public_path on the resolved path before reading or writing,
refusing both the vault folder (~/.myflames) and desktop-private roots
(MYFLAMES_PRIVATE_DIRS, MYFLAMES_UPDATES_DIR, MYFLAMES_TOOLS_DIR) with the
neutral refusal message while keeping normal folders and internal backend paths
working.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest import mock

from _client_tools_fixture import private_client_dir
from test_error_log import BANNER, LogConn
from test_lifecycle import CONNECTION, ReplayConnection, server_variables

from myflames import (
    client_tools,
    connection_import as ci,
    error_log,
    folder_picker,
    lifecycle as lc,
    live,
    secret_store,
    sftp,
    ssh_connections,
    ui,
)
from myflames.workspace_store import WorkspaceStore


FIXTURES = Path(__file__).parent / 'fixtures' / 'connection-import'


def _make_valid_dump(folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    done = folder / '@.done.json'
    done.write_text('{}', encoding='utf-8')
    digest = hashlib.sha256(done.read_bytes()).hexdigest()
    manifest = {
        'schema_version': 'lifecycle-manifest-1.0',
        'source': {
            'engine': 'mysql', 'flavor': 'mysql', 'product': 'MySQL', 'version': '8.4.3',
            'identity': {
                'server_uuid': 'source-uuid', 'server_id': '99', 'hostname': 'source',
                'port': '3306', 'version': '8.4.3', 'datadir': '/src/', 'socket': '/src/s.sock',
            },
        },
        'scope': {'schemas': ['app'], 'tables': ['t']},
        'tool': {'name': 'mysqlsh', 'version': 'mysqlsh Ver 9.6.0'},
        'options': {'structure_only': False},
        'files': [{'path': '@.done.json', 'size_bytes': done.stat().st_size, 'sha256': digest}],
        'samples': [],
        'object_catalog': [],
        'verification': [],
        'complete': True,
    }
    (folder / lc.MANIFEST).write_text(json.dumps(manifest), encoding='utf-8')
    return folder


class PrivatePathsAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-priv-audit-')
        self.addCleanup(self.temp.cleanup)
        self.root = os.path.realpath(self.temp.name)
        self.home_dir = os.path.join(self.root, 'home')
        self.vault_dir = os.path.join(self.home_dir, '.myflames')
        self.data_dir = os.path.join(self.root, 'desktop-data')
        self.machine_dir = os.path.join(self.root, 'desktop-machine')
        self.updates_dir = os.path.join(self.machine_dir, 'updates')
        self.tools_dir = os.path.join(self.machine_dir, 'tools')
        self.runtime_dir = os.path.join(self.machine_dir, 'runtime')
        self.temp_dir = os.path.join(self.runtime_dir, 'temp-run')
        self.public_dir = os.path.join(self.root, 'public')
        for directory in (
            self.home_dir, self.vault_dir, self.data_dir, self.updates_dir,
            self.tools_dir, self.runtime_dir, self.temp_dir, self.public_dir,
        ):
            os.makedirs(directory, exist_ok=True)
        self.vault_key = os.path.join(self.vault_dir, 'vault.key')
        with open(self.vault_key, 'wb') as handle:
            handle.write(b'secret-vault-key-material')
        self.updates_file = os.path.join(self.updates_dir, 'staged.bin')
        with open(self.updates_file, 'wb') as handle:
            handle.write(b'staged-update-bytes')
        self.env = {
            'HOME': self.home_dir,
            'USERPROFILE': self.home_dir,
            'MYFLAMES_SSH_HOME': self.root,
            'MYFLAMES_SECRET_BACKEND': 'vault',
            'MYFLAMES_PRIVATE_DIRS': json.dumps([
                self.data_dir, self.machine_dir, self.runtime_dir, self.temp_dir,
            ]),
            'MYFLAMES_UPDATES_DIR': self.updates_dir,
            'MYFLAMES_TOOLS_DIR': self.tools_dir,
        }
        self.env_patch = mock.patch.dict(os.environ, self.env)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.store = WorkspaceStore(os.path.join(self.vault_dir, 'workspace.sqlite3'))
        self.workspace = type('_Workspace', (object,), {
            'store': self.store,
            'lifecycle': lc.LifecycleJobs(),
        })()
        self.addCleanup(self.workspace.lifecycle.close)
        self.tools = {
            'tools': {
                'mysqlsh': {
                    'available': True, 'deprecated': False,
                    'path': os.path.join(self.public_dir, 'mysqlsh'),
                    'realpath': os.path.join(self.public_dir, 'mysqlsh'),
                    'version': 'mysqlsh Ver 9.6.0',
                    'version_tuple': [9, 6, 0], 'engine': 'mysql',
                },
                'mysqldump': {
                    'available': True, 'deprecated': False,
                    'path': os.path.join(self.public_dir, 'mysqldump'),
                    'realpath': os.path.join(self.public_dir, 'mysqldump'),
                    'version': 'mysqldump Ver 8.4.3',
                    'version_tuple': [8, 4, 3], 'engine': 'mysql',
                },
            },
        }
        self.conn = ReplayConnection()

    def _assert_private_refusal(self, exc):
        self.assertEqual(str(exc), secret_store.PRIVATE_PATH_REFUSAL)
        self.assertNotIn('vault', str(exc))
        self.assertNotIn('updates', str(exc))

    # -- lifecycle dump output -------------------------------------------------

    def test_dump_output_vault_folder_refused(self):
        targets = (self.vault_dir, os.path.join(self.vault_dir, 'dump-out'))
        for target in targets:
            with self.subTest(target=target):
                with mock.patch.object(lc, '_invoke', side_effect=AssertionError('tool must not run')):
                    with self.assertRaises(ValueError) as caught:
                        lc.prepare_dump(self.conn, CONNECTION, target, schemas=['app'], tools=self.tools)
                    self._assert_private_refusal(caught.exception)
                with mock.patch.object(lc, '_connect', side_effect=AssertionError('must not connect')):
                    with self.assertRaises(ValueError) as caught:
                        ui.api_response('/api/lifecycle/prepare', {
                            'operation': 'dump', 'connection': CONNECTION, 'directory': target,
                        }, self.workspace)
                    self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    lc._empty_directory(target)
                self._assert_private_refusal(caught.exception)
        self.assertFalse(os.path.exists(os.path.join(self.vault_dir, 'dump-out')))

    def test_dump_output_desktop_updates_and_private_dirs_refused(self):
        link = os.path.join(self.public_dir, 'link-to-updates')
        os.symlink(self.updates_dir, link)
        targets = (
            self.updates_dir,
            os.path.join(self.updates_dir, 'dump-out'),
            os.path.join(self.tools_dir, 'dump-out'),
            os.path.join(self.runtime_dir, 'dump-out'),
            os.path.join(link, 'dump-out'),
        )
        for target in targets:
            with self.subTest(target=target):
                with mock.patch.object(lc, '_invoke', side_effect=AssertionError('tool must not run')):
                    with self.assertRaises(ValueError) as caught:
                        lc.prepare_dump(self.conn, CONNECTION, target, schemas=['app'], tools=self.tools)
                    self._assert_private_refusal(caught.exception)
                with mock.patch.object(lc, '_connect', side_effect=AssertionError('must not connect')):
                    with self.assertRaises(ValueError) as caught:
                        ui.api_response('/api/lifecycle/prepare', {
                            'operation': 'dump', 'connection': CONNECTION, 'directory': target,
                        }, self.workspace)
                    self._assert_private_refusal(caught.exception)
        self.assertFalse(os.path.exists(os.path.join(self.updates_dir, 'dump-out')))

    # -- lifecycle restore input, dump-info, staging, upgrade-check ------------

    def test_restore_input_inside_vault_and_private_dirs_refused(self):
        vault_dump = str(_make_valid_dump(os.path.join(self.vault_dir, 'backup-in-vault')))
        updates_dump = str(_make_valid_dump(os.path.join(self.updates_dir, 'backup-in-updates')))
        link_dump = os.path.join(self.public_dir, 'link-to-vault-dump')
        os.symlink(vault_dump, link_dump)
        for target in (vault_dump, updates_dump, link_dump):
            with self.subTest(target=target):
                with mock.patch.object(lc, '_invoke', side_effect=AssertionError('tool must not run')):
                    with self.assertRaises(ValueError) as caught:
                        lc.prepare_restore(self.conn, CONNECTION, target, tools=self.tools)
                    self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    lc.dump_info(target)
                self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    lc.read_manifest(target)
                self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    ui.api_response('/api/lifecycle/dump-info', {'directory': target}, self.workspace)
                self._assert_private_refusal(caught.exception)
                with mock.patch.object(lc, '_connect', side_effect=AssertionError('must not connect')):
                    with self.assertRaises(ValueError) as caught:
                        ui.api_response('/api/lifecycle/prepare', {
                            'operation': 'restore', 'connection': CONNECTION, 'directory': target,
                        }, self.workspace)
                    self._assert_private_refusal(caught.exception)

    def test_restore_private_staging_refused_and_internal_default_temp_works(self):
        public_dump = str(_make_valid_dump(os.path.join(self.public_dir, 'good-dump')))
        with mock.patch.object(tempfile, 'tempdir', self.temp_dir):
            # User-supplied staging inside vault or updates is refused.
            for bad_stage in (self.vault_dir, self.updates_dir):
                with self.subTest(bad_stage=bad_stage):
                    with self.assertRaises(ValueError) as caught:
                        lc.prepare_restore(self.conn, CONNECTION, public_dump, tools=self.tools,
                                           staging_directory=bad_stage)
                    self._assert_private_refusal(caught.exception)
            # Explicit desktop temp_dir over HTTP is also refused as a user path.
            with mock.patch.object(lc, '_connect', side_effect=AssertionError('must not connect')):
                with self.assertRaises(ValueError) as caught:
                    ui.api_response('/api/lifecycle/prepare', {
                        'operation': 'restore', 'connection': CONNECTION,
                        'directory': public_dump, 'staging_directory': self.temp_dir,
                    }, self.workspace)
                self._assert_private_refusal(caught.exception)
            # Omitted staging_directory uses internal desktop TMPDIR and succeeds,
            # including the rebuild call that passes plan['request']['staging_directory'].
            with mock.patch.object(lc, '_invoke', return_value=('', '')):
                plan = lc.prepare_restore(self.conn, CONNECTION, public_dump, tools=self.tools)
                self.assertEqual(plan['request']['staging_directory'], self.temp_dir)
                rebuilt = lc.prepare_restore(
                    self.conn, CONNECTION, public_dump, tools=self.tools,
                    staging_directory=plan['request']['staging_directory'],
                )
                self.assertEqual(rebuilt['request']['staging_directory'], self.temp_dir)

    def test_upgrade_check_private_config_path_refused(self):
        conn = ReplayConnection(server_variables(version='8.0.36'))
        for bad_cfg in (self.vault_key, self.updates_file):
            with self.subTest(bad_cfg=bad_cfg), \
                    mock.patch.object(lc, '_invoke', side_effect=AssertionError('tool must not run')):
                with self.assertRaises(ValueError) as caught:
                    lc.upgrade_check(conn, '8.4.0', CONNECTION, tools=self.tools, config_path=bad_cfg)
                self._assert_private_refusal(caught.exception)

    def test_normal_dump_and_restore_folders_still_accepted(self):
        normal_out = os.path.join(self.public_dir, 'normal-dump')
        with mock.patch.object(lc, '_invoke', return_value=('', '')):
            plan = lc.prepare_dump(self.conn, CONNECTION, normal_out, schemas=['app'], tools=self.tools)
        self.assertEqual(plan['request']['directory'], normal_out)

        normal_in = str(_make_valid_dump(os.path.join(self.public_dir, 'normal-restore')))
        info = ui.api_response('/api/lifecycle/dump-info', {'directory': normal_in}, self.workspace)
        self.assertEqual(info['schema_version'], 'lifecycle-dump-info-1.0')
        with mock.patch.object(lc, '_invoke', return_value=('', '')):
            restore_plan = lc.prepare_restore(self.conn, CONNECTION, normal_in, tools=self.tools)
        self.assertEqual(restore_plan['request']['directory'], normal_in)

    # -- folder_picker ---------------------------------------------------------

    def test_folder_picker_private_folders_refused_and_normal_accepted(self):
        link_to_vault = os.path.join(self.public_dir, 'link-vault')
        os.symlink(self.vault_dir, link_to_vault)
        vault_sub = os.path.join(self.vault_dir, 'sub')
        os.makedirs(vault_sub)
        missing_in_vault = os.path.join(self.vault_dir, 'does-not-exist')
        for bad in (self.vault_dir, vault_sub, missing_in_vault, self.updates_dir,
                    self.tools_dir, self.runtime_dir, link_to_vault):
            with self.subTest(bad=bad):
                proc = subprocess.CompletedProcess([], 0, stdout=bad + '\n', stderr='')
                with mock.patch('sys.platform', 'darwin'), \
                        mock.patch('myflames.folder_picker.subprocess.run', return_value=proc):
                    with self.assertRaises(ValueError) as caught:
                        folder_picker.choose_directory()
                    self._assert_private_refusal(caught.exception)
        # Normal folder still accepted through folder_picker and /api/lifecycle/choose-directory.
        normal_dir = os.path.join(self.public_dir, 'picked')
        os.makedirs(normal_dir)
        proc = subprocess.CompletedProcess([], 0, stdout=normal_dir + '\n', stderr='')
        with mock.patch('sys.platform', 'darwin'), \
                mock.patch('myflames.folder_picker.subprocess.run', return_value=proc):
            result = ui.api_response('/api/lifecycle/choose-directory', {}, self.workspace)
        self.assertEqual(result, {'path': normal_dir, 'cancelled': False})

    # -- connection_import -----------------------------------------------------

    def test_connection_import_private_paths_refused_and_normal_accepted(self):
        wb_bytes = (FIXTURES / 'workbench.xml').read_bytes()
        vault_wb = os.path.join(self.vault_dir, 'connections.xml')
        updates_wb = os.path.join(self.updates_dir, 'connections.xml')
        normal_wb = os.path.join(self.public_dir, 'connections.xml')
        for dest in (vault_wb, updates_wb, normal_wb):
            with open(dest, 'wb') as handle:
                handle.write(wb_bytes)
        for bad in (vault_wb, updates_wb, self.vault_key):
            with self.subTest(bad=bad), mock.patch.object(ci, 'choose_file', return_value=bad):
                with self.assertRaises(ValueError) as caught:
                    ui.api_response('/api/connections/import', {'tool': 'workbench', 'choose': True}, self.workspace)
                self._assert_private_refusal(caught.exception)
        with mock.patch.object(ci, 'choose_file', return_value=normal_wb):
            ok = ui.api_response('/api/connections/import', {'tool': 'workbench', 'choose': True}, self.workspace)
        self.assertEqual(len(ok['items']), 2)

    # -- ssh_connections & sftp key_path / local_dir ---------------------------

    def test_ssh_key_path_and_local_dir_private_refused_and_normal_accepted(self):
        normal_key = os.path.join(self.public_dir, 'id_ed25519')
        with open(normal_key, 'wb') as handle:
            handle.write(b'not-a-real-key')
        link_key = os.path.join(self.public_dir, 'link-key')
        os.symlink(self.vault_key, link_key)
        base = {'name': 'Host1', 'host': 'db.example', 'port': 22, 'user': 'ops',
                'auth': 'key', 'key_path': normal_key, 'remote_dir': '', 'local_dir': ''}
        for bad_key in (self.vault_key, self.updates_file, link_key):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(ValueError) as caught:
                    ssh_connections.validate(dict(base, key_path=bad_key))
                self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    sftp.ssh_options(
                        {'host': 'db.example', 'user': 'ops', 'port': 22,
                         'auth': 'key', 'key_path': bad_key,
                         '_known_hosts': ssh_connections.known_hosts_file(self.store)},
                        has_secret=False, binary='/usr/bin/ssh',
                    )
                self._assert_private_refusal(caught.exception)
                with self.assertRaises(ValueError) as caught:
                    sftp.SftpSession({'ssh_host': 'db.example'}, auth='key', key_path=bad_key)
                self._assert_private_refusal(caught.exception)
        for bad_local in (self.vault_dir, self.updates_dir):
            with self.subTest(bad_local=bad_local):
                with self.assertRaises(ValueError) as caught:
                    ssh_connections.validate(dict(base, auth='agent', key_path='', local_dir=bad_local))
                self._assert_private_refusal(caught.exception)
        # Normal key and normal local_dir are accepted, and internal known_hosts in vault works.
        validated = ssh_connections.validate(dict(base, local_dir=self.public_dir))
        self.assertEqual(validated['key_path'], normal_key)
        self.assertEqual(validated['local_dir'], self.public_dir)
        opts = sftp.ssh_options(
            {'host': 'db.example', 'user': 'ops', 'port': 22,
             'auth': 'key', 'key_path': normal_key,
             '_known_hosts': ssh_connections.known_hosts_file(self.store)},
            has_secret=False, binary='/usr/bin/ssh',
        )
        self.assertTrue(any('IdentityFile=' in item for item in opts))

    # -- client_tools ----------------------------------------------------------

    @unittest.skipIf(os.name == 'nt', 'POSIX executable scripts')
    def test_client_tools_private_path_refused_and_normal_accepted(self):
        for private_root in (self.vault_dir, self.updates_dir, self.tools_dir):
            fake_bin = os.path.join(private_root, 'mysql')
            with open(fake_bin, 'w', encoding='utf-8') as handle:
                handle.write('#!/bin/sh\necho "mysql Ver 8.4.3"\n')
            os.chmod(fake_bin, 0o700)
            for candidate in (fake_bin, private_root):
                with self.subTest(candidate=candidate), \
                        mock.patch.object(client_tools.connector, 'probe_client',
                                          side_effect=AssertionError('must not execute private binary')):
                    with self.assertRaises(ValueError) as caught:
                        client_tools.validate_choice('mysql', candidate)
                    self._assert_private_refusal(caught.exception)
        # Normal trusted client folder still accepted.
        normal_bin_dir = os.path.join(self.public_dir, 'mysql-bin')
        private_client_dir(Path(normal_bin_dir))
        normal_mysql = os.path.join(normal_bin_dir, 'mysql')
        with open(normal_mysql, 'w', encoding='utf-8') as handle:
            handle.write('#!/bin/sh\necho "mysql Ver 8.4.3"\n')
        os.chmod(normal_mysql, 0o700)
        self.assertEqual(client_tools.validate_choice('mysql', normal_mysql), normal_mysql)

    # -- connection ssl_ca / lifecycle _options --------------------------------

    def test_ssl_ca_and_lifecycle_options_private_paths_refused_and_normal_accepted(self):
        for bad in (self.vault_key, self.updates_file):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as caught:
                    live.connection_options({'host': '127.0.0.1', 'ssl_mode': 'VERIFY_CA', 'ssl_ca': bad})
                self._assert_private_refusal(caught.exception)
                for field in ('ssl_ca', 'ssl_cert', 'ssl_key', 'socket'):
                    with self.assertRaises(ValueError) as caught:
                        lc._options({'host': '127.0.0.1', field: bad})
                    self._assert_private_refusal(caught.exception)
        normal_ca = os.path.join(self.public_dir, 'ca.pem')
        opts = live.connection_options({'host': '127.0.0.1', 'ssl_mode': 'VERIFY_CA', 'ssl_ca': normal_ca})
        self.assertEqual(opts['ssl_ca'], normal_ca)
        lc_opts = lc._options({'host': '127.0.0.1', 'ssl_mode': 'VERIFY_CA', 'ssl_ca': normal_ca})
        self.assertEqual(lc_opts['ssl_ca'], normal_ca)

    # -- local MariaDB error_log -----------------------------------------------

    def test_mariadb_error_log_private_path_refused_and_normal_accepted(self):
        vault_log = os.path.join(self.vault_dir, 'mariadb.err')
        updates_log = os.path.join(self.updates_dir, 'mariadb.err')
        normal_log = os.path.join(self.public_dir, 'mariadb.err')
        for dest in (vault_log, updates_log, normal_log):
            with open(dest, 'w', encoding='utf-8') as handle:
                handle.write(BANNER + '2026-10-19 20:26:15 5 [ERROR] sample\n')
        local_host = socket.gethostname()
        for bad in (vault_log, updates_log):
            with self.subTest(bad=bad):
                conn = LogConn(maria=True, path=bad, datadir=self.public_dir, host='127.0.0.1')
                conn.hostname = local_host
                with mock.patch.object(error_log, '_read_tail', side_effect=AssertionError('must not read private file')):
                    report = error_log.error_log_report(conn)
                self.assertFalse(report['available'])
                self.assertEqual(report['reason'], 'not_readable')
                self.assertEqual(report['reason_text'], secret_store.PRIVATE_PATH_REFUSAL)
        conn = LogConn(maria=True, path=normal_log, datadir=self.public_dir, host='127.0.0.1')
        conn.hostname = local_host
        report = error_log.error_log_report(conn)
        self.assertTrue(report['available'])


if __name__ == '__main__':
    unittest.main()
