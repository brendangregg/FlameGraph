"""Abuse-case tests for Files local operations against desktop private roots
and private-folder ancestors (never touches SSH or the network)."""
import json
import os
import tempfile
import unittest
from unittest import mock

from myflames import sftp_api as api
from myflames import sftp_jobs as jobs
from myflames import ssh_connections as ssh
from myflames.workspace_store import WorkspaceStore


class TestSftpApiPrivateFolders(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = os.path.realpath(temporary.name)
        env = mock.patch.dict(os.environ, {
            'HOME': self.root,
            'USERPROFILE': self.root,
            'MYFLAMES_SECRET_BACKEND': 'vault',
        })
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.data_dir = os.path.join(self.root, '.config', 'myflames-desktop')
        self.machine_dir = os.path.join(self.root, '.local', 'share', 'myflames-desktop')
        self.runtime_dir = os.path.join(self.machine_dir, 'runtime')
        self.temp_dir = os.path.join(self.runtime_dir, 'temp-12345678-1234-1234-1234-123456789abc')
        self.updates_dir = os.path.join(self.machine_dir, 'updates')
        self.tools_dir = os.path.join(self.machine_dir, 'tools')
        self.chromium_dir = os.path.join(self.data_dir, 'chromium')
        self.downloads_dir = os.path.join(self.root, 'Downloads')
        for folder in (self.temp_dir, self.updates_dir, self.tools_dir, self.chromium_dir, self.downloads_dir):
            os.makedirs(folder)
        self.option_file = os.path.join(self.temp_dir, 'myflames-secret.cnf')
        with open(self.option_file, 'wb') as stream:
            stream.write(b'[client]\npassword="db-secret"\n')
        self.groups_file = os.path.join(self.runtime_dir, 'tool-groups-1.json')
        with open(self.groups_file, 'wb') as stream:
            stream.write(b'{"schema_version":"tool-groups-1.0","groups":[]}\n')
        self.store = WorkspaceStore(os.path.join(self.data_dir, 'backend-home', '.myflames', 'workspace.sqlite3'))
        draft = dict(name='Logs', host='example.test', port=2222, user='reader', auth='agent',
                     key_path='', remote_dir='', local_dir='')
        self.key = ssh.save(self.store, {'connection': draft})['connection']['id']
        self.desktop_env = {
            'MYFLAMES_PRIVATE_DIRS': json.dumps([self.data_dir, self.machine_dir, self.runtime_dir, self.temp_dir]),
            'MYFLAMES_UPDATES_DIR': self.updates_dir,
            'MYFLAMES_TOOLS_DIR': self.tools_dir,
            'MYFLAMES_TOOL_GROUPS_FILE': self.groups_file,
        }

    def test_local_list_and_upload_refuse_runtime_and_other_desktop_private_roots(self):
        """Security abuse case (#1): listing and uploading the runtime folder
        (or updates, tools, chromium, temp-*) must be refused while ~/Downloads
        stays usable."""
        with mock.patch.dict(os.environ, self.desktop_env):
            for folder in (self.data_dir, self.machine_dir, self.runtime_dir, self.temp_dir,
                           self.updates_dir, self.tools_dir, self.chromium_dir):
                with self.subTest(list_folder=folder), self.assertRaisesRegex(ValueError, 'private to myflames'):
                    api.api_local_list(folder)
            for source in (self.runtime_dir, self.temp_dir, self.option_file, self.groups_file):
                with self.subTest(upload_source=source), self.assertRaisesRegex(ValueError, 'private to myflames'):
                    api.api_start_upload(self.store, {
                        'ssh': self.key,
                        'local_paths': [source],
                        'remote_dir': '/logs',
                        'on_exists': 'fail',
                    })
            # Downloading staged-update.json and an AppImage into updates must be refused.
            with self.assertRaisesRegex(ValueError, 'private to myflames'):
                api.api_start_download(self.store, {
                    'ssh': self.key,
                    'remote_paths': ['/staged-update.json', '/myflames-99.0.0-linux-x64.AppImage'],
                    'local_dir': self.updates_dir,
                    'on_exists': 'overwrite',
                })
            # Downloading over tool-groups inside runtime must also be refused.
            with self.assertRaisesRegex(ValueError, 'private to myflames'):
                api.api_start_download(self.store, {
                    'ssh': self.key,
                    'remote_paths': ['/tool-groups-1.json'],
                    'local_dir': self.runtime_dir,
                    'on_exists': 'overwrite',
                })
            # Normal ~/Downloads folder remains usable for listing, mkdir, rename.
            listed = api.api_local_list(self.downloads_dir)
            self.assertEqual(listed['path'], self.downloads_dir)
            created = os.path.join(self.downloads_dir, 'work')
            renamed = os.path.join(self.downloads_dir, 'work-renamed')
            self.assertEqual(api.api_local_mkdir(created), {'path': created})
            self.assertEqual(api.api_local_rename(created, renamed), {'path': renamed})
            self.assertTrue(os.path.isdir(renamed))
            # Creating inside a private folder is refused.
            with self.assertRaisesRegex(ValueError, 'private to myflames'):
                api.api_local_mkdir(os.path.join(self.updates_dir, 'sub'))

    def test_local_rename_refuses_private_folder_ancestors_and_planting(self):
        """Security abuse case (#2): renaming an ancestor of a private folder
        (~/.config, ~/.local, ~/.local/share, or $HOME) or renaming a folder
        onto a non-existent private-folder ancestor must be refused."""
        vault_dir = os.path.join(self.root, '.myflames')
        os.makedirs(vault_dir, exist_ok=True)
        config_dir = os.path.join(self.root, '.config')
        local_dir = os.path.join(self.root, '.local')
        share_dir = os.path.join(local_dir, 'share')
        with mock.patch.dict(os.environ, self.desktop_env):
            for ancestor in (config_dir, local_dir, share_dir, self.data_dir, self.machine_dir, vault_dir):
                moved = ancestor + '-moved'
                with self.subTest(ancestor=ancestor), self.assertRaisesRegex(ValueError, 'private to myflames'):
                    api.api_local_rename(ancestor, moved)
                self.assertTrue(os.path.isdir(ancestor))
                self.assertFalse(os.path.exists(moved))
            # Renaming a staged attacker folder onto a non-existent ancestor of a configured private root.
            missing_ancestor = os.path.join(self.root, 'future-xdg')
            future_private = os.path.join(missing_ancestor, 'myflames-desktop')
            decoy = os.path.join(self.root, 'decoy')
            os.mkdir(decoy)
            env_with_future = dict(self.desktop_env,
                                   MYFLAMES_PRIVATE_DIRS=json.dumps([self.data_dir, self.machine_dir, future_private]))
            with mock.patch.dict(os.environ, env_with_future):
                with self.assertRaisesRegex(ValueError, 'private to myflames'):
                    api.api_local_rename(decoy, missing_ancestor)
                self.assertTrue(os.path.isdir(decoy))
                self.assertFalse(os.path.exists(missing_ancestor))


if __name__ == '__main__':
    unittest.main()
