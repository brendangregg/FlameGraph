import hashlib
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import urllib.response
from email.message import Message
from unittest.mock import patch, MagicMock
from myflames import app_update, tls
from myflames.app_update import (
    parse_version_tuple,
    is_newer_version,
    match_asset_for_platform,
    check_for_updates,
    download_binary_update,
)

from _tls_servers import SilentServer, TrickleTLSServer, anonymous_contexts  # noqa: E402

# The real opener factory, for transports built while another patch is active.
_BUILD_OPENER = urllib.request.build_opener


class TestAppUpdate(unittest.TestCase):
    def test_asset_extension_preference_and_update_checksum_fields(self):
        cases = (
            ('darwin', 'arm64', ['macos-arm64.zip', 'macos-arm64.tar.gz', 'macos-arm64.dmg'],
             'macos-arm64.dmg', 'macos-arm64.zip'),
            ('win32', 'AMD64', ['windows-x64.zip', 'windows-x64-setup.exe'],
             'windows-x64-setup.exe', 'windows-x64-setup.exe'),
            ('linux', 'x64', ['linux-x64.zip', 'linux-x64.tar.gz'], 'linux-x64.tar.gz', None),
        )
        for platform, machine, names, manual, update in cases:
            with self.subTest(platform=platform):
                assets = []
                for suffix in names:
                    name = 'myflames-99.0.0-' + suffix
                    url = app_update.GITHUB_RELEASES_URL + '/download/v99.0.0/' + name
                    assets.extend([{'name': name, 'browser_download_url': url, 'size': 42},
                                   {'name': name + '.sha256', 'browser_download_url': url + '.sha256'}])
                with patch.object(app_update, '_read_release', return_value=json.dumps(
                        {'tag_name': 'v99.0.0', 'assets': assets}).encode()), \
                        patch.object(app_update, 'detect_system_target', return_value=(platform, machine)), \
                        patch.dict(app_update._CACHE, clear=True), \
                        patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': ''}):
                    result = check_for_updates(force=True)
                self.assertEqual(result['asset_name'], 'myflames-99.0.0-' + manual)
                self.assertEqual(result['asset_size'], 42)
                self.assertEqual(result['asset_checksum_url'], result['asset_url'] + '.sha256')
                self.assertEqual(result['update_asset_name'], 'myflames-99.0.0-' + update if update else None)
                self.assertEqual(result['update_asset_size'], 42 if update else None)
                self.assertEqual(result['update_checksum_url'],
                                 result['update_asset_url'] + '.sha256' if update else None)

    def test_update_asset_name_version_and_installer_are_strict(self):
        for platform, machine, name in (
                ('darwin', 'arm64', 'myflames-98.0.0-macos-arm64.zip'),
                ('darwin', 'arm64', 'myflames-macos-arm64.zip'),
                ('darwin', 'arm64', '../myflames-99.0.0-macos-arm64.zip'),
                ('darwin', 'arm64', 'myflames-99.0.0-macos-x64.zip'),
                ('win32', 'x64', 'myflames-99.0.0-windows-x64.exe'),
                ('win32', 'x64', 'myflames-99.0.0-windows-x64.zip')):
            with self.subTest(name=name), patch.dict(app_update._CACHE, clear=True), \
                    patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': ''}), \
                    patch.object(app_update, 'detect_system_target', return_value=(platform, machine)), \
                    patch.object(app_update, '_read_release', return_value=json.dumps({
                        'tag_name': 'v99.0.0', 'assets': [{'name': name, 'browser_download_url': 'https://x'}]
                    }).encode()):
                result = check_for_updates(force=True)
                self.assertIsNone(result['update_asset_name'])
                self.assertIsNone(result['update_checksum_url'])
                self.assertIsNone(result['asset_checksum_url'])
        self.assertIsNotNone(app_update._update_asset(
            [{'name': 'MYFLAMES-99.0.0-MACOS-UNIVERSAL.ZIP'}], 'darwin', 'arm64', '99.0.0'))
        # The update file must be served from this release's own tag (security review H2).
        name = 'myflames-99.0.0-macos-arm64.zip'
        here = app_update.GITHUB_RELEASES_URL + '/download/v99.0.0/' + name
        elsewhere = app_update.GITHUB_RELEASES_URL + '/download/v98.0.0/' + name
        self.assertIsNotNone(app_update._update_asset(
            [{'name': name, 'browser_download_url': here}], 'darwin', 'arm64', '99.0.0', 'v99.0.0'))
        self.assertIsNone(app_update._update_asset(
            [{'name': name, 'browser_download_url': elsewhere}], 'darwin', 'arm64', '99.0.0', 'v99.0.0'))

    def test_failed_and_simulated_checks_include_all_new_fields(self):
        keys = ('asset_checksum_url', 'update_asset_name', 'update_asset_url',
                'update_asset_size', 'update_checksum_url')
        failed = app_update._failed_result('offline')
        self.assertTrue(all(key in failed and failed[key] is None for key in keys))
        for platform, name in (('darwin', 'myflames-99.0.0-macos-arm64.zip'),
                               ('win32', 'myflames-99.0.0-windows-x64-setup.exe'),
                               ('linux', 'myflames-99.0.0-linux-x64.AppImage'), ('freebsd', None)):
            with patch.dict(app_update._CACHE, clear=True), \
                    patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': '99.0.0'}), \
                    patch.object(app_update, 'detect_system_target', return_value=(platform, 'arm64')):
                result = check_for_updates(force=True)
            self.assertTrue(all(key in result for key in keys))
            self.assertEqual(result['update_asset_name'], name)
            if name:
                url = 'https://github.com/vgrippa/myflames/releases/download/v99.0.0/' + name
                self.assertEqual(result['update_asset_url'], url)
                self.assertEqual(result['update_checksum_url'], url + '.sha256')

    def test_linux_update_asset_is_the_x64_appimage_only(self):
        names = ('myflames-99.0.0-linux-x64.deb', 'myflames-99.0.0-linux-x64.rpm',
                 'myflames-99.0.0-linux-x64.AppImage', 'myflames-99.0.0-macos-arm64.zip',
                 'myflames-99.0.0-windows-x64-setup.exe')
        for machine in ('x86_64', 'amd64', 'x64', 'AMD64'):
            with self.subTest(machine=machine):
                assets = []
                for name in names:
                    url = app_update.GITHUB_RELEASES_URL + '/download/v99.0.0/' + name
                    assets.extend([{'name': name, 'browser_download_url': url, 'size': 42},
                                   {'name': name + '.sha256', 'browser_download_url': url + '.sha256'}])
                with patch.object(app_update, '_read_release', return_value=json.dumps(
                        {'tag_name': 'v99.0.0', 'assets': assets}).encode()), \
                        patch.object(app_update, 'detect_system_target', return_value=('linux', machine)), \
                        patch.dict(app_update._CACHE, clear=True), \
                        patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': ''}):
                    result = check_for_updates(force=True)
                self.assertEqual(result['update_asset_name'], 'myflames-99.0.0-linux-x64.AppImage')
                self.assertEqual(result['update_checksum_url'], result['update_asset_url'] + '.sha256')
                self.assertEqual(result['asset_name'], 'myflames-99.0.0-linux-x64.AppImage')

    def test_linux_signatures_checksums_and_evidence_are_never_update_assets(self):
        appimage = {'name': 'myflames-99.0.0-linux-x64.AppImage'}
        names = (appimage['name'] + '.asc', appimage['name'] + '.sha256',
                 'myflames-99.0.0-linux-x64-SHA256SUMS',
                 'myflames-99.0.0-linux-x64-SHA256SUMS.asc',
                 'linux-install-evidence.json', 'linux-signing-evidence.json')
        for name in names:
            with self.subTest(name=name):
                auxiliary = {'name': name}
                self.assertFalse(app_update._valid_update_name(name, '99.0.0', 'linux'))
                self.assertIsNone(match_asset_for_platform([auxiliary], 'linux', 'x64'))
                self.assertIsNone(app_update._update_asset([auxiliary], 'linux', 'x64', '99.0.0'))
                self.assertIs(match_asset_for_platform([auxiliary, appimage], 'linux', 'x64'), appimage)
                self.assertIs(app_update._update_asset([auxiliary, appimage], 'linux', 'x64', '99.0.0'), appimage)

    def test_linux_update_asset_refuses_other_architectures_packages_and_versions(self):
        appimage = 'myflames-99.0.0-linux-x64.AppImage'
        self.assertTrue(app_update._valid_update_name(appimage, '99.0.0', 'linux'))
        self.assertTrue(app_update._valid_update_name('MYFLAMES-99.0.0-LINUX-X64.APPIMAGE', '99.0.0', 'linux'))
        for name, version, platform in (
                ('myflames-99.0.0-linux-x64.deb', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-x64.rpm', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-arm64.AppImage', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-universal.AppImage', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-x64-setup.AppImage', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-x64.zip', '99.0.0', 'linux'),
                ('myflames-99.0.0-linux-x64.tar.gz', '99.0.0', 'linux'),
                ('myflames-98.0.0-linux-x64.AppImage', '99.0.0', 'linux'),
                ('myflames-linux-x64.AppImage', '99.0.0', 'linux'),
                ('../myflames-99.0.0-linux-x64.AppImage', '99.0.0', 'linux'),
                ('myflames-99.0.0-macos-arm64.zip', '99.0.0', 'linux'),
                ('myflames-99.0.0-windows-x64-setup.exe', '99.0.0', 'linux'),
                (appimage, '99.0.0', 'darwin'),
                (appimage, '99.0.0', 'win32')):
            with self.subTest(name=name, platform=platform):
                self.assertFalse(app_update._valid_update_name(name, version, platform))
        # An arm64 Linux machine gets no update file: only x64 ships.
        self.assertIsNone(app_update._update_asset([{'name': appimage}], 'linux', 'arm64', '99.0.0'))
        self.assertIsNone(app_update._update_asset([{'name': appimage}], 'linux', 'aarch64', '99.0.0'))
        # A .deb or .rpm is never an in-place update file, and the name is bound to the version.
        self.assertIsNone(app_update._update_asset(
            [{'name': 'myflames-99.0.0-linux-x64.deb'}, {'name': 'myflames-99.0.0-linux-x64.rpm'}],
            'linux', 'x86_64', '99.0.0'))
        self.assertIsNone(app_update._update_asset([{'name': appimage}], 'linux', 'x86_64', '98.0.0'))
        self.assertIsNotNone(app_update._update_asset([{'name': appimage}], 'linux', 'x86_64', '99.0.0'))
        # The staged AppImage is a file the updater owns and cleans up.
        self.assertTrue(app_update._owned_update_file(appimage))

    def test_checksum_line_formats_and_bounds(self):
        name, digest = 'myflames-99.0.0-macos-arm64.zip', 'aBcD' * 16
        for separator in ('  ', ' *'):
            for newline in ('', '\n', '\r\n'):
                self.assertEqual(app_update._parse_checksum((digest + separator + name + newline).encode(), name),
                                 digest.lower())
        for bad in (digest + '  other.zip\n', 'g' * 64 + '  ' + name, digest[:-1] + '  ' + name,
                    digest + ' ' + name, digest + '  ' + name + '\nextra', 'x' * 1025):
            with self.subTest(bad=bad[:80]), self.assertRaises(ValueError):
                app_update._parse_checksum(bad.encode(), name)

    def test_version_parsing(self):
        self.assertEqual(parse_version_tuple("3.0.0"), (3, 0, 0))
        self.assertEqual(parse_version_tuple("v3.0.1"), (3, 0, 1))
        self.assertEqual(parse_version_tuple("v2.10.5-beta1"), (2, 10, 5))
        self.assertEqual(parse_version_tuple("invalid"), (0, 0, 0))

    def test_version_comparison(self):
        self.assertTrue(is_newer_version("3.0.1", "3.0.0"))
        self.assertTrue(is_newer_version("v3.1.0", "3.0.9"))
        self.assertTrue(is_newer_version("4.0.0", "3.9.9"))
        self.assertFalse(is_newer_version("3.0.0", "3.0.0"))
        self.assertFalse(is_newer_version("2.9.9", "3.0.0"))

    def test_asset_matching(self):
        assets = [
            {"name": "myflames-3.1.0.tar.gz", "browser_download_url": "https://example.com/source.tar.gz"},
            {"name": "myflames-mac-arm64.zip", "browser_download_url": "https://example.com/mac-arm64.zip"},
            {"name": "myflames-win-x64.zip", "browser_download_url": "https://example.com/win-x64.zip"},
        ]
        matched = match_asset_for_platform(assets, "darwin", "arm64")
        self.assertIsNotNone(matched)
        self.assertEqual(matched["name"], "myflames-mac-arm64.zip")

        matched_win = match_asset_for_platform(assets, "win32", "x86_64")
        self.assertIsNotNone(matched_win)
        self.assertEqual(matched_win["name"], "myflames-win-x64.zip")

    def test_check_for_updates_simulated(self):
        with patch.dict("os.environ", {"MYFLAMES_TEST_UPDATE": "99.0.0"}), \
                patch.dict("myflames.app_update._CACHE", clear=True):
            res = check_for_updates(force=True)
            self.assertEqual(res["schema_version"], "app-update-1.0")
            self.assertEqual(res["latest_version"], "99.0.0")
            self.assertTrue(res["update_available"])

    def test_check_for_updates_test_hook_is_ignored_by_a_frozen_backend(self):
        # Security audit SA2 hardening: a packaged backend never simulates a
        # release, whatever MYFLAMES_TEST_UPDATE says.
        release = json.dumps({'tag_name': 'v98.0.0', 'assets': []}).encode()
        with patch.dict("os.environ", {"MYFLAMES_TEST_UPDATE": "99.0.0"}), \
                patch.dict("myflames.app_update._CACHE", clear=True), \
                patch.object(app_update.sys, 'frozen', True, create=True), \
                patch.object(app_update, '_read_release', return_value=release):
            res = check_for_updates(force=True)
        self.assertEqual(res["latest_version"], "98.0.0")
        self.assertNotIn("Simulated", res["release_title"])

    def test_download_binary_update_without_asset(self):
        with patch("webbrowser.open") as mock_open:
            res = download_binary_update(asset_url=None, release_url="https://github.com/vgrippa/myflames/releases")
            self.assertEqual(res["status"], "release_page")
            mock_open.assert_called_once()

    def test_regression_asset_requires_os_and_architecture(self):
        cases = [
            ('darwin', 'arm64', 'linux-arm64.tar.gz', 'mac-arm64.zip'),
            ('darwin', 'arm64', 'mac-x64.zip', 'darwin-aarch64.dmg'),
            ('darwin', 'x86_64', 'mac-arm64.zip', 'macos-amd64.zip'),
            ('linux', 'aarch64', 'linux-x86_64.tar.gz', 'linux-arm64.tar.gz'),
            ('linux', 'amd64', 'linux-arm64.tar.gz', 'linux-x64.tar.gz'),
            ('win32', 'ARM64', 'windows-x64.exe', 'win-arm64.zip'),
            ('win32', 'AMD64', 'darwin-x64.zip', 'windows-x86_64.exe'),
            # The names electron-builder.json gives the release DMG and the
            # Windows installer.
            ('win32', 'AMD64', '3.2.0-macos-arm64.dmg', '3.2.0-windows-x64-setup.exe'),
            ('darwin', 'arm64', '3.2.0-windows-x64-setup.exe', '3.2.0-macos-arm64.dmg'),
        ]
        for platform, machine, wrong, right in cases:
            with self.subTest(platform=platform, machine=machine, wrong=wrong):
                assets = [{'name': 'myflames-' + wrong}, {'name': 'myflames-' + right}]
                self.assertIs(match_asset_for_platform(assets, platform, machine), assets[1])

    def test_regression_asset_has_no_incompatible_fallback(self):
        for platform, machine, name in [
                ('darwin', 'arm64', 'mac-x64.zip'),
                ('darwin', 'x86_64', 'linux-x64.tar.gz'),
                ('linux', 'arm64', 'linux-amd64.tar.gz'),
                ('win32', 'x64', 'darwin-x64.zip'),
                ('linux', 'riscv64', 'linux-x64.tar.gz'),
                ('freebsd', 'x64', 'linux-x64.tar.gz'),
                ('darwin', 'arm64', 'myflames.zip'),
                ('linux', 'x64', 'linux-universal.tar.gz')]:
            with self.subTest(platform=platform, machine=machine, name=name):
                self.assertIsNone(match_asset_for_platform([{'name': name}], platform, machine))

    def test_regression_mac_universal_and_architecture_aliases(self):
        for os_name in ('mac', 'macos', 'darwin', 'apple'):
            for machine in ('arm64', 'aarch64', 'x86_64', 'amd64', 'x64'):
                with self.subTest(os_name=os_name, machine=machine):
                    wrong = {'name': 'myflames-linux-arm64.tar.gz'}
                    asset = {'name': 'myflames-' + os_name + '-universal.zip'}
                    self.assertIs(match_asset_for_platform([wrong, asset], 'darwin', machine), asset)


class TestUpdateDownloadRegression(unittest.TestCase):
    URL = 'https://github.com/vgrippa/myflames/releases/download/v3.1.0/myflames-mac-arm64.zip'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.downloads = Path(temp.name) / 'Downloads'
        self.downloads.mkdir()
        env = patch.dict(os.environ, {'HOME': temp.name, 'USERPROFILE': temp.name,
                                     'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        browser = patch('webbrowser.open')
        self.browser = browser.start()
        self.addCleanup(browser.stop)
        # No update check ran in these tests unless one sets the cache itself.
        cache = patch.dict('myflames.app_update._CACHE', clear=True)
        cache.start()
        self.addCleanup(cache.stop)

    def response(self, chunks, final_url=None):
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = final_url or self.URL
        response.read.side_effect = chunks
        # Like http.client without a Content-Length: no declared or remaining length.
        response.length = None
        response.headers = Message()
        # Exercise the same fake transport on the original urlopen path and
        # on a downloader with its own redirect-aware opener.
        for target, kw in [('urlopen', {'return_value': response}),
                           ('build_opener', {})]:
            patcher = patch('myflames.app_update.urllib.request.' + target, **kw)
            patched = patcher.start()
            self.addCleanup(patcher.stop)
            if target == 'build_opener':
                patched.return_value.open.return_value = response
        return response

    def test_regression_download_preserves_existing_files_and_symlinks(self):
        original = self.downloads / 'myflames-mac-arm64.zip'
        original.write_bytes(b'original')
        collision = self.downloads / 'myflames-mac-arm64 (1).zip'
        collision.symlink_to(original)
        self.response([b'new archive', b''])
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'downloaded')
        self.assertEqual(original.read_bytes(), b'original')
        self.assertTrue(collision.is_symlink())
        destination = Path(result['download_path'])
        self.assertEqual(destination.name, 'myflames-mac-arm64 (2).zip')
        self.assertEqual(destination.read_bytes(), b'new archive')
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        self.assertEqual(len(list(self.downloads.iterdir())), 3)

    def test_regression_download_goes_to_the_named_downloads_folder(self):
        """The desktop backend has an isolated HOME: MYFLAMES_DOWNLOADS_DIR
        names the user's real Downloads folder, and a relative or missing
        path falls back to ~/Downloads."""
        named = Path(self.downloads.parent) / 'Real Downloads'
        named.mkdir()
        with patch.dict(os.environ, {'MYFLAMES_DOWNLOADS_DIR': str(named)}):
            self.response([b'archive', b''])
            result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'downloaded')
        self.assertEqual(Path(result['download_path']).parent, named)
        for value in ('relative/Downloads', str(named / 'missing')):
            with patch.dict(os.environ, {'MYFLAMES_DOWNLOADS_DIR': value}):
                self.response([b'archive', b''])
                result = download_binary_update(self.URL)
            self.assertEqual(Path(result['download_path']).parent, self.downloads, value)

    def test_regression_download_failure_removes_partial_without_truncating(self):
        for exists in (False, True):
            with self.subTest(existing=exists):
                destination = self.downloads / 'myflames-mac-arm64.zip'
                if exists:
                    destination.write_bytes(b'original')
                self.response([b'partial', OSError('connection lost')])
                result = download_binary_update(self.URL)
                self.assertEqual(result['status'], 'fallback_browser')
                self.assertEqual(list(self.downloads.iterdir()), [destination] if exists else [])
                if exists:
                    self.assertEqual(destination.read_bytes(), b'original')

    def test_failed_download_opens_and_returns_release_page_never_asset(self):
        for release in (None, '', app_update.GITHUB_RELEASES_URL + '/tag/v3.1.0'):
            with self.subTest(release=release):
                self.browser.reset_mock()
                self.response([b'partial', OSError('connection lost')])
                result = download_binary_update(self.URL, release_url=release)
                expected = release or app_update.GITHUB_RELEASES_URL + '/latest'
                self.assertEqual(result['status'], 'fallback_browser')
                self.assertEqual(result['html_url'], expected)
                self.browser.assert_called_once_with(expected)
                self.assertEqual(list(self.downloads.iterdir()), [])

    def release_pages(self, platform, profile, parent=None, frozen=False):
        """(release_page answer, fallback_browser answer) on *platform* with
        MYFLAMES_USER_PROFILE set to *profile* and MYFLAMES_DESKTOP_PARENT to
        *parent* (None: unset), in a frozen (packaged) backend or not."""
        release = app_update.GITHUB_RELEASES_URL + '/tag/v3.1.0'
        self.browser.reset_mock()
        with patch.dict(os.environ, {}):
            for key, value in (('MYFLAMES_USER_PROFILE', profile), ('MYFLAMES_DESKTOP_PARENT', parent)):
                os.environ.pop(key, None)
                if value is not None:
                    os.environ[key] = value
            frozen_patch = (patch.object(app_update.sys, 'frozen', True, create=True) if frozen
                            else patch.object(app_update.sys, 'frozen', False, create=True))
            with patch.object(app_update.sys, 'platform', platform), frozen_patch:
                page = download_binary_update(None, release_url=release)
                self.response([b'partial', OSError('connection lost')])
                failed = download_binary_update(self.URL, release_url=release)
        for answer in (page, failed):
            self.assertEqual(answer['html_url'], release)
        self.assertEqual((page['status'], failed['status']), ('release_page', 'fallback_browser'))
        return page, failed

    def test_linux_desktop_leaves_the_release_page_to_the_dialog_link(self):
        # Security review secr1: the Linux desktop backend has no DISPLAY or
        # WAYLAND_DISPLAY and an isolated HOME, so webbrowser.open either
        # opens nothing (and the page was reported as opened) or starts a
        # browser with the isolated HOME. The desktop shell opens the link.
        for kwargs in ({'parent': '4242'}, {'frozen': True}):
            with self.subTest(**kwargs):
                page, failed = self.release_pages('linux', None, **kwargs)
                self.browser.assert_not_called()
                self.assertEqual(page['message'], 'Open the release page to download the update.')
                self.assertTrue(failed['message'].endswith('). Open the release page to download it.'), failed['message'])
        # A Linux backend outside the desktop app still opens the browser itself.
        page, _ = self.release_pages('linux', None)
        self.assertEqual(page['message'], 'Opened release page: ' + app_update.GITHUB_RELEASES_URL + '/tag/v3.1.0')
        self.assertTrue(self.browser.called)

    def test_windows_desktop_leaves_the_release_page_to_the_dialog_link(self):
        # A browser started from the backend (os.startfile) would inherit its
        # isolated USERPROFILE; the dialog's link opens through the desktop
        # shell with the real environment.
        page, failed = self.release_pages('win32', 'C:\\Users\\name', parent='4242')
        self.browser.assert_not_called()
        self.assertEqual(page['message'], 'Open the release page to download the update.')
        self.assertTrue(failed['message'].startswith('Could not download directly ('), failed['message'])
        self.assertTrue(failed['message'].endswith('). Open the release page to download it.'), failed['message'])
        # A checked release names its version.
        release = app_update.GITHUB_RELEASES_URL + '/tag/v3.1.0'
        with patch.dict(app_update._CACHE, {'result': {'html_url': release, 'latest_version': '3.1.0'}}):
            page, _ = self.release_pages('win32', 'C:\\Users\\name', parent='4242')
        self.browser.assert_not_called()
        self.assertEqual(page['message'], 'Open the release page to download myflames 3.1.0.')
        # The packaged backend: backend-entry.py pops the marker before main(),
        # and sys.frozen still names the desktop app.
        self.release_pages('win32', 'C:\\Users\\name', frozen=True)
        self.browser.assert_not_called()
        # A desktop copy whose real profile is a network share (which the
        # chooser rule refuses) still leaves the link to the desktop shell.
        for parent, frozen in (('4242', False), (None, True)):
            with self.subTest(parent=parent, frozen=frozen):
                self.release_pages('win32', '\\\\attacker\\share', parent=parent, frozen=frozen)
                self.browser.assert_not_called()

    def test_release_page_opens_in_the_browser_outside_the_desktop_app(self):
        # macOS (even with the desktop marker or a frozen backend), Linux and
        # the Windows CLI (no marker, not frozen, whatever the profile).
        for platform, profile, parent, frozen in (
                ('darwin', 'C:\\Users\\name', '4242', True), ('linux', None, None, False), ('linux', None, '', False),
                ('win32', None, None, False), ('win32', 'C:\\Users\\name', None, False),
                ('win32', '\\\\attacker\\share', None, False), ('win32', 'C:\\Users\\name', '', False)):
            with self.subTest(platform=platform, profile=profile, parent=parent, frozen=frozen):
                page, failed = self.release_pages(platform, profile, parent=parent, frozen=frozen)
                self.assertEqual(self.browser.call_count, 2)
                self.assertTrue(page['message'].startswith('Opened release page: '))
                self.assertTrue(failed['message'].endswith('Opened release page.'))

    def test_download_cut_at_eof_is_not_published(self):
        response = self.response([])
        with patch.object(app_update, 'Watchdog') as watchdog:
            guard = watchdog.return_value
            guard.expired = False
            chunks = iter([b'partial', b''])

            def read(size):
                chunk = next(chunks)
                if not chunk:
                    guard.expired = True
                return chunk

            response.read.side_effect = read
            result = download_binary_update(self.URL)
            self.assertEqual(result['status'], 'fallback_browser')
            self.assertIn('took too long', result['message'])
            guard.stop.assert_called()
        self.assertEqual(list(self.downloads.iterdir()), [])

    @staticmethod
    def socket_pair():
        class Client(socket.socket):
            def setsockopt(self, level, name, *args):
                # HTTPConnection enables this TCP optimization; an AF_UNIX
                # socketpair carries the same TLS bytes but has no TCP layer.
                if level == socket.IPPROTO_TCP and name == socket.TCP_NODELAY:
                    return
                return super().setsockopt(level, name, *args)

        client, peer = socket.socketpair()
        return Client(fileno=client.detach()), peer

    def test_download_deadline_interrupts_stalled_tls_handshake(self):
        client, peer = self.socket_pair()
        self.addCleanup(client.close)
        self.addCleanup(peer.close)

        def connect(*args, **kwargs):
            client.settimeout(3)  # also bounds this regression on the old code
            return client

        with patch('socket.create_connection', connect), \
                patch.object(app_update, 'DOWNLOAD_DEADLINE', 0.5, create=True):
            started = time.monotonic()
            result = download_binary_update(self.URL)
            elapsed = time.monotonic() - started
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('took too long', result['message'])
        self.assertLess(elapsed, 2, 'the handshake outlived the total download deadline')
        self.assertEqual(list(self.downloads.iterdir()), [])

    def trickle_peer(self, context, head, answer):
        """Real TLS over a socketpair, so this test needs no listening port.

        Bytes arrive faster than the per-read timeout, but a whole header
        or 64 KiB body read cannot complete before the overall deadline.
        """
        client, peer = self.socket_pair()
        client.settimeout(3)
        peer.settimeout(3)
        stop = threading.Event()
        sent, disconnected = [], threading.Event()

        def serve():
            wrapped = None
            try:
                wrapped = context.wrap_socket(peer, server_side=True)
                request = b''
                while b'\r\n\r\n' not in request:
                    chunk = wrapped.recv(4096)
                    if not chunk:
                        return
                    request += chunk
                if head:
                    wrapped.sendall(head)
                # The finite peer also bounds this test on the unfixed code.
                for i in range(80):
                    wrapped.sendall(answer[i % len(answer):i % len(answer) + 1])
                    sent.append(i)
                    if stop.wait(0.05):
                        return
            except OSError:
                disconnected.set()
            finally:
                (wrapped or peer).close()

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()

        def cleanup():
            stop.set()
            client.close()
            peer.close()
            worker.join(5)
            self.assertFalse(worker.is_alive(), 'the test TLS peer did not stop')

        self.addCleanup(cleanup)
        return client, worker, sent, disconnected

    def test_download_deadline_interrupts_trickled_headers_and_body(self):
        contexts = anonymous_contexts()
        if contexts is None:
            self.skipTest('this OpenSSL has no anonymous TLS cipher')
        server_context, client_context = contexts
        for part, head, answer in (
                ('headers', b'', b'HTTP/1.1 200 OK\r\n' + b'X-Slow: 1\r\n' * 200),
                ('body', b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n', b'x')):
            with self.subTest(part=part):
                client, worker, sent, disconnected = self.trickle_peer(server_context, head, answer)
                with patch('socket.create_connection', return_value=client), \
                        patch.object(app_update, 'https_context', return_value=client_context), \
                        patch.object(app_update, 'DOWNLOAD_DEADLINE', 0.5, create=True):
                    started = time.monotonic()
                    result = download_binary_update(self.URL)
                    elapsed = time.monotonic() - started
                self.assertEqual(result['status'], 'fallback_browser')
                self.assertIn('took too long', result['message'])
                self.assertLess(elapsed, 2, 'a trickled response outlived the total deadline')
                worker.join(2)
                self.assertFalse(worker.is_alive(), 'the server could still send after the deadline')
                self.assertTrue(disconnected.is_set())
                self.assertGreaterEqual(len(sent), 3)
                self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_download_size_limit_cleans_partial_file(self):
        import itertools
        self.response(itertools.repeat(b'x' * (64 * 1024), app_update.MAX_UPDATE_BYTES // (64 * 1024) + 1))
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('200 MiB', result['message'])
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_download_refuses_untrusted_urls_before_io(self):
        from myflames.ui import api_response
        invalid = ['file:///etc/passwd', 'http://github.com/vgrippa/myflames/releases/download/v1/a.zip',
                   'https://example.com/a.zip', 'https://github.com/other/myflames/releases/download/v1/a.zip',
                   'https://github.com/vgrippa/myflames-other/releases/download/v1/a.zip',
                   'https://github.com.evil.test/vgrippa/myflames/releases/download/v1/a.zip',
                   'https://user@github.com/vgrippa/myflames/releases/download/v1/a.zip',
                   'https://github.com:444/vgrippa/myflames/releases/download/v1/a.zip',
                   'https://github.com/vgrippa/myflames/releases/download/../a.zip',
                   'https://github.com/vgrippa/myflames/releases/download/v1/%2e%2e',
                   'https://github.com/vgrippa/myflames/releases/download/v1/a.zip\n',
                   {'url': self.URL}]
        response = self.response([b'', b''])
        with patch('myflames.app_update.urllib.request.urlopen', return_value=response) as direct, \
                patch('myflames.app_update.urllib.request.build_opener') as opener:
            for url in invalid:
                for through_api in (False, True):
                    with self.subTest(url=url, through_api=through_api), \
                            self.assertRaisesRegex(ValueError, 'official HTTPS'):
                        if through_api:
                            api_response('/api/app/update/download', {'asset_url': url})
                        else:
                            download_binary_update(url)
            direct.assert_not_called()
            opener.assert_not_called()
        self.browser.assert_not_called()
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_download_rejects_unsafe_final_response_url(self):
        response = self.response([b'unsafe', b''], final_url='https://example.com/asset.zip')
        with self.assertRaisesRegex(ValueError, 'official HTTPS'):
            download_binary_update(self.URL)
        response.read.assert_not_called()
        self.browser.assert_not_called()
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_download_redirect_checked_before_following(self):
        for destination in ('file:///etc/passwd', 'https://example.com/asset.zip',
                            'http://objects.githubusercontent.com/asset.zip',
                            'https://github.com/other/repo/releases/download/v1/a.zip'):
            with self.subTest(destination=destination):
                visited = []

                class Transport(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
                    def https_open(self, request):
                        url = request.full_url
                        visited.append(url)
                        headers = Message()
                        if url == TestUpdateDownloadRegression.URL:
                            headers['Location'] = destination
                        response = urllib.response.addinfourl(io.BytesIO(b'archive'), headers, url,
                                                             302 if url == TestUpdateDownloadRegression.URL else 200)
                        response.msg = 'Found' if response.code == 302 else 'OK'
                        return response

                    http_open = https_open

                build = urllib.request.build_opener
                old_opener = build(Transport())
                with patch('myflames.app_update.urllib.request.urlopen', side_effect=old_opener.open), \
                        patch('myflames.app_update.urllib.request.build_opener',
                              side_effect=lambda *handlers: build(Transport(), *handlers)):
                    with self.assertRaisesRegex(ValueError, 'official HTTPS'):
                        download_binary_update(self.URL)
                self.assertEqual(visited, [self.URL])
        self.browser.assert_not_called()
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_download_asset_host_query_is_not_a_filename(self):
        for host in ('objects.githubusercontent.com', 'release-assets.githubusercontent.com'):
            with self.subTest(host=host):
                url = 'https://' + host + '/release/asset.zip?token=secret'
                self.response([b'archive', b''], final_url=url)
                result = download_binary_update(self.URL)
                self.assertEqual(result['status'], 'downloaded')
                path = Path(result['download_path'])
                self.assertNotIn('?', path.name)
                self.assertNotIn('secret', path.name)
                self.assertEqual(path.name[:len('myflames-mac-arm64')], 'myflames-mac-arm64')
                self.assertEqual(path.read_bytes(), b'archive')

    def redirecting_transport(self, location, body=b'archive', redirect_body=None):
        """Patch the downloader's opener: self.URL answers 302 to *location*
        (with *redirect_body*, a file object), which answers 200 with *body*.
        Returns the list of visited URLs."""
        visited = []
        first = self.URL
        redirect_body = io.BytesIO(b'') if redirect_body is None else redirect_body

        class Transport(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
            def https_open(self, request):
                url = request.full_url
                visited.append(url)
                headers = Message()
                if url == first:
                    headers['Location'] = location
                else:
                    headers['Content-Length'] = str(len(body))
                code = 302 if url == first else 200
                response = urllib.response.addinfourl(redirect_body if code == 302 else io.BytesIO(body),
                                                     headers, url, code)
                response.msg = 'Found' if code == 302 else 'OK'
                return response

            http_open = https_open

        patcher = patch('myflames.app_update.urllib.request.build_opener',
                        side_effect=lambda *handlers: _BUILD_OPENER(Transport(), *handlers))
        patcher.start()
        self.addCleanup(patcher.stop)
        return visited

    def test_regression_first_url_must_be_the_project_release_path(self):
        """The asset hosts serve every repository's release files, so a client
        URL on them is refused before any I/O; they stay valid as the redirect
        target of the project's own release download URL."""
        from myflames.ui import api_response
        foreign = ['https://objects.githubusercontent.com/github-production-release-asset/1/other.zip',
                   'https://release-assets.githubusercontent.com/github-production-release-asset/1/other.zip',
                   'https://objects.githubusercontent.com/vgrippa/myflames/releases/download/v1/a.zip',
                   'https://release-assets.githubusercontent.com/release/asset.zip?token=secret']
        with patch('myflames.app_update.urllib.request.urlopen') as direct, \
                patch('myflames.app_update.urllib.request.build_opener') as opener:
            for url in foreign:
                for through_api in (False, True):
                    with self.subTest(url=url, through_api=through_api), \
                            self.assertRaisesRegex(ValueError, 'official HTTPS'):
                        if through_api:
                            api_response('/api/app/update/download', {'asset_url': url})
                        else:
                            download_binary_update(url)
            direct.assert_not_called()
            opener.assert_not_called()
        self.browser.assert_not_called()
        self.assertEqual(list(self.downloads.iterdir()), [])
        for host in ('objects.githubusercontent.com', 'release-assets.githubusercontent.com'):
            with self.subTest(redirect=host):
                target = 'https://' + host + '/github-production-release-asset/1/asset?token=secret'
                visited = self.redirecting_transport(target)
                result = download_binary_update(self.URL)
                self.assertEqual(visited, [self.URL, target])
                self.assertEqual(result['status'], 'downloaded')
                path = Path(result['download_path'])
                self.assertEqual(path.read_bytes(), b'archive')
                path.unlink()

    def test_regression_download_redirect_body_is_closed_unread(self):
        # urllib's own handler reads a redirect's body whole, with no limit.
        reads = []

        class RedirectBody(io.BytesIO):
            def read(self, *args):
                reads.append(args)
                return super().read(*args)
        moved = RedirectBody(b'x' * (4 * 1024 * 1024))
        target = 'https://objects.githubusercontent.com/github-production-release-asset/1/asset'
        visited = self.redirecting_transport(target, redirect_body=moved)
        result = download_binary_update(self.URL)
        self.assertEqual((visited, result['status']), ([self.URL, target], 'downloaded'))
        self.assertEqual(reads, [], 'the redirect body was read')
        self.assertTrue(moved.closed)

    def test_regression_download_must_be_the_checked_release_asset(self):
        """After a check found an asset, another release URL is refused (no
        substitution, no I/O); the checked one downloads."""
        from myflames import app_update
        other = 'https://github.com/vgrippa/myflames/releases/download/v2.0.0/myflames-mac-arm64.zip'
        app_update._CACHE['result'] = {'asset_url': self.URL, 'asset_size': 7}
        app_update._CACHE['timestamp'] = 0
        with patch('myflames.app_update.urllib.request.build_opener') as opener:
            with self.assertRaisesRegex(ValueError, 'last update check'):
                download_binary_update(other)
            opener.assert_not_called()
        self.browser.assert_not_called()
        self.redirecting_transport('https://objects.githubusercontent.com/asset', body=b'archive')
        self.assertEqual(download_binary_update(self.URL)['status'], 'downloaded')

    def serve_loopback(self, declared, body):
        """A 127.0.0.1 HTTP server whose one answer declares *declared* bytes
        and sends *body*, then closes; the downloader's HTTPS requests reach it."""
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', str(declared))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                self.close_connection = True

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.addCleanup(stop)
        port = server.server_address[1]

        class Loopback(urllib.request.HTTPSHandler):
            def https_open(self, request):
                return self.do_open(lambda host, **kw: http.client.HTTPConnection('127.0.0.1', port, **kw),
                                    request)

        patcher = patch('myflames.app_update.urllib.request.build_opener',
                        side_effect=lambda *handlers: _BUILD_OPENER(Loopback(), *handlers))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_regression_download_ended_early_is_not_published(self):
        """http.client returns b'' at an early EOF although Content-Length
        promised more: the partial file must not reach Downloads."""
        self.serve_loopback(200000, b'x' * 1000)
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('ended early', result['message'])
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_complete_loopback_download_is_published(self):
        self.serve_loopback(1000, b'x' * 1000)
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'downloaded')
        self.assertEqual(Path(result['download_path']).read_bytes(), b'x' * 1000)

    def test_regression_download_short_of_checked_asset_size_is_not_published(self):
        """Without a Content-Length (chunked), the size from the update check
        is the only measure of a complete file."""
        from myflames import app_update
        app_update._CACHE['result'] = {'asset_url': self.URL, 'asset_size': 200000}
        app_update._CACHE['timestamp'] = 0
        self.response([b'x' * 1000, b''])
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('ended early', result['message'])
        self.assertEqual(list(self.downloads.iterdir()), [])
        app_update._CACHE['result'] = {'asset_url': self.URL, 'asset_size': 500}
        self.response([b'x' * 1000, b''])
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('does not match', result['message'])
        self.assertEqual(list(self.downloads.iterdir()), [])
        # A complete response whose Content-Length differs from the release
        # asset is a mismatch, not an early end.
        app_update._CACHE['result'] = {'asset_url': self.URL, 'asset_size': 200000}
        self.serve_loopback(1000, b'x' * 1000)
        result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'fallback_browser')
        self.assertIn('does not match', result['message'])
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_regression_content_length_must_be_ascii_digits(self):
        from myflames.app_update import _content_length
        for value, expected in (('1000', 1000), (' 42 ', 42), ('\u00b2', None), ('1e3', None), ('-1', None),
                                ('', None), (None, None)):
            with self.subTest(value=value):
                headers = Message()
                if value is not None:
                    headers['Content-Length'] = value
                self.assertEqual(_content_length(MagicMock(headers=headers)), expected)

    def test_regression_release_page_refuses_untrusted_url(self):
        with self.assertRaisesRegex(ValueError, 'official HTTPS'):
            download_binary_update(release_url='file:///etc/passwd')
        self.browser.assert_not_called()


class TestUpdateCheckOutcome(unittest.TestCase):
    """The Check for updates button: checked_at, plain failure reasons, and
    the record kept in the workspace store (never the network on status)."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {'HOME': temp.name, 'USERPROFILE': temp.name,
                                     'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_TEST_UPDATE', None)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        cache = patch.dict('myflames.app_update._CACHE', clear=True)
        cache.start()
        self.addCleanup(cache.stop)
        from myflames.workspace_store import WorkspaceStore
        self.workspace = MagicMock()
        self.workspace.store = WorkspaceStore(Path(temp.name) / 'store' / 'workspace.sqlite3')

    @staticmethod
    def opener(response=None, error=None):
        """Patch the check's opener: open() answers *response* or raises *error*."""
        opener = MagicMock()
        if error is not None:
            opener.open.side_effect = error
        else:
            opener.open.return_value = response
        return patch('myflames.app_update.urllib.request.build_opener', return_value=opener)

    def release(self, payload):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = app_update.GITHUB_RELEASES_API
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode('utf-8')
        response.read.side_effect = [body, b'']
        return self.opener(response)

    def no_network(self):
        return patch('myflames.app_update.urllib.request.build_opener', side_effect=AssertionError('network'))

    def test_successful_check_carries_checked_at(self):
        with self.release({'tag_name': 'v99.1.0', 'name': 'myflames 99.1.0', 'assets': []}):
            result = check_for_updates(force=True)
        self.assertRegex(result['checked_at'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
        self.assertEqual(result['latest_version'], '99.1.0')
        self.assertTrue(result['update_available'])
        self.assertNotIn('error', result)
        # A cached answer keeps the time its metadata was read.
        with self.no_network():
            self.assertEqual(check_for_updates()['checked_at'], result['checked_at'])

    def test_check_release_page_accepts_only_official_https_urls(self):
        official = 'https://github.com/vgrippa/myflames/releases/tag/v3.5.1'
        for url, expected in (
                ('javascript:alert(1)', app_update.GITHUB_RELEASES_URL),
                ('https://github.com/someone-else/repo/releases/tag/v9', app_update.GITHUB_RELEASES_URL),
                ('http://github.com/vgrippa/myflames/releases/tag/v9', app_update.GITHUB_RELEASES_URL),
                ('', app_update.GITHUB_RELEASES_URL),
                (None, app_update.GITHUB_RELEASES_URL),
                (official, official)):
            with self.subTest(url=url), self.release({
                    'tag_name': 'v3.5.1', 'html_url': url, 'assets': []}):
                result = check_for_updates(force=True)
            self.assertEqual(result['html_url'], expected)

    def test_failures_have_a_plain_reason_and_are_never_cached(self):
        def http_error(code):
            return urllib.error.HTTPError(app_update.GITHUB_RELEASES_API, code, 'x', None, io.BytesIO())
        verify = 'a secure connection to GitHub could not be verified'
        cases = [
            (urllib.error.URLError('nodename nor servname provided'), 'GitHub could not be reached'),
            (urllib.error.URLError(socket.timeout('timed out')), 'did not answer in 5 seconds'),
            (socket.timeout('timed out'), 'did not answer in 5 seconds'),
            (http_error(403), 'GitHub limited requests'),
            (http_error(500), 'status 500'),
            # A certificate failure is not "offline", and (a ValueError too)
            # not unreadable release information either.
            (urllib.error.URLError(ssl.SSLCertVerificationError(
                1, 'certificate verify failed: unable to get local issuer certificate')), verify),
            (ssl.SSLCertVerificationError(1, 'certificate verify failed'), verify),
            (urllib.error.URLError(ssl.SSLEOFError(8, 'EOF occurred in violation of protocol')),
             'GitHub could not be reached'),
            (app_update._InvalidUpdateURL('x'), 'GitHub sent the check to an unexpected address'),
            (app_update._CheckDeadline('slow'), 'GitHub took longer than 10 seconds to answer'),
        ]
        for error, reason in cases:
            with self.subTest(error=error), self.opener(error=error):
                result = check_for_updates(force=True)
            self.assertIn(reason, result['reason'])
            self.assertTrue(result['error'].startswith('Could not check for updates: '))
            self.assertFalse(result['update_available'])
            self.assertIn('checked_at', result)
            self.assertNotIn('result', app_update._CACHE)
        for payload in (b'not json', [], {'name': 'no tag'}, {'tag_name': 'nightly'},
                        b' ' * app_update.MAX_RELEASE_BYTES + b'{}'):
            with self.subTest(payload=repr(payload)[:40]), self.release(payload):
                result = check_for_updates(force=True)
            self.assertIn('unreadable', result['reason'])
            self.assertNotIn('result', app_update._CACHE)

    def test_last_check_record_keeps_only_the_outcome(self):
        from myflames import __version__
        when = '2026-10-20T10:42:00Z'
        record = app_update.last_check_record({'checked_at': when, 'latest_version': '99.0.0',
                                               'release_notes': 'long', 'asset_url': 'https://x'})
        self.assertEqual(record, {'checked_at': when, 'outcome': 'available', 'current_version': __version__,
                                  'latest_version': '99.0.0', 'reason': None})
        self.assertEqual(app_update.last_check_record({'checked_at': when, 'latest_version': __version__})['outcome'],
                         'up_to_date')
        failed = app_update.last_check_record({'checked_at': when, 'error': 'Could not', 'reason': 'offline'})
        self.assertEqual((failed['outcome'], failed['reason'], failed['latest_version']), ('failed', 'offline', None))
        for bad in (None, {}, {'checked_at': 'yesterday', 'latest_version': '1.0.0'},
                    {'checked_at': when, 'latest_version': '<b>'}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                app_update.last_check_record(bad)
        # A record made by another myflames version (before an upgrade) is moot.
        self.assertIsNone(app_update.stored_last_check(dict(record, current_version='0.0.1')))
        self.assertIsNone(app_update.stored_last_check(dict(record, outcome='maybe')))
        for when_bad in ('not a timestamp', '2026-13-45T10:00:00Z', 20261020, None):
            with self.subTest(checked_at=when_bad):
                self.assertIsNone(app_update.stored_last_check(dict(record, checked_at=when_bad)))
        self.assertEqual(app_update.stored_last_check(dict(record, extra='x')), record)

    def test_check_persists_and_status_reads_without_the_network(self):
        from myflames.ui import api_response
        with self.no_network() as net:
            status = api_response('/api/app/update/status', {}, self.workspace)
            net.assert_not_called()
        self.assertEqual(status['schema_version'], 'app-update-status-1.0')
        self.assertIsNone(status['last_check'])
        self.assertFalse(self.workspace.store.path.exists(), 'status never creates the store')
        with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': '99.0.0'}):
            checked = api_response('/api/app/update/check', {'force': True}, self.workspace)
        self.assertEqual(checked['last_check']['outcome'], 'available')
        self.assertEqual(checked['last_check']['checked_at'], checked['checked_at'])
        # A new store object on the same file: the record survives a restart.
        from myflames.workspace_store import WorkspaceStore
        self.workspace.store = WorkspaceStore(self.workspace.store.path)
        with self.no_network():
            status = api_response('/api/app/update/status', {}, self.workspace)
        self.assertEqual(status['last_check'], checked['last_check'])
        with self.opener(error=urllib.error.URLError('offline')):
            failed = api_response('/api/app/update/check', {'force': True}, self.workspace)
        self.assertEqual(failed['last_check']['outcome'], 'failed')
        # A certificate failure is stored and shown with its own reason.
        refused = urllib.error.URLError(ssl.SSLCertVerificationError(1, 'certificate verify failed'))
        with self.opener(error=refused):
            unverified = api_response('/api/app/update/check', {'force': True}, self.workspace)
        self.assertEqual((unverified['last_check']['outcome'], unverified['last_check']['reason']),
                         ('failed', 'a secure connection to GitHub could not be verified'))
        with self.no_network():
            status = api_response('/api/app/update/status', {}, self.workspace)
        self.assertEqual(status['last_check'], unverified['last_check'])
        # A store that cannot be written does not hide the check's answer.
        import sqlite3
        with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': '99.0.0'}), \
                patch.object(self.workspace.store, 'set_app_update_last_check',
                             side_effect=sqlite3.OperationalError('database is locked')):
            unsaved = api_response('/api/app/update/check', {'force': True}, self.workspace)
        self.assertEqual((unsaved['latest_version'], unsaved['last_check']['outcome']), ('99.0.0', 'available'))
        self.assertEqual(api_response('/api/app/update/status', {}, self.workspace)['last_check']['outcome'], 'failed')
        self.assertIsNone(api_response('/api/app/update/status', {}, None)['last_check'])


class TestUpdateCheckTransport(unittest.TestCase):
    """The check's opener: HTTPS only, no proxy from the environment,
    redirects only within the release API, a total deadline. Nothing leaves
    127.0.0.1: socket.create_connection reaches a local server."""

    API = app_update.GITHUB_RELEASES_API

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {'HOME': temp.name, 'USERPROFILE': temp.name,
                                     'MYFLAMES_SECRET_BACKEND': 'vault',
                                     'HTTPS_PROXY': 'http://127.0.0.1:9', 'https_proxy': 'http://127.0.0.1:9'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_TEST_UPDATE', None)
        cache = patch.dict('myflames.app_update._CACHE', clear=True)
        cache.start()
        self.addCleanup(cache.stop)
        worker = patch.object(app_update, '_WORKER', None)
        worker.start()
        self.addCleanup(worker.stop)

    def check_worker(self):
        """The thread of this test's latest check (it outlives a check that ran past its deadline)."""
        self.assertIsNotNone(app_update._WORKER)
        return app_update._WORKER[0]

    def handlers(self, read):
        """The handlers *read* ('check' or 'download') builds its opener from."""
        built = []

        def build(*handlers):
            built.extend(handlers)
            opener = _BUILD_OPENER(*handlers)
            opener.open = MagicMock(side_effect=OSError('offline'))
            return opener
        with patch('myflames.app_update.urllib.request.build_opener', side_effect=build), \
                patch('webbrowser.open'):
            if read == 'check':
                check_for_updates(force=True)
            else:
                with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {'MYFLAMES_DOWNLOADS_DIR': folder}):
                    download_binary_update(TestUpdateDownloadRegression.URL)
        return built

    def test_both_reads_ignore_proxies_from_the_environment(self):
        for read in ('check', 'download'):
            with self.subTest(read=read):
                built = self.handlers(read)
                proxies = [h for h in built if isinstance(h, urllib.request.ProxyHandler)]
                self.assertEqual([h.proxies for h in proxies], [{}])
                self.assertEqual(len([h for h in built if isinstance(h, app_update._ReleaseRedirectHandler)]), 1)
        check = self.handlers('check')
        self.assertTrue(any(isinstance(h, tls.WatchedHTTPSHandler) for h in check), 'the check has a deadline')
        redirect = [h for h in check if isinstance(h, app_update._ReleaseRedirectHandler)][0]
        self.assertIs(redirect._validate, app_update._validate_api_url)

    def redirect(self, location, body=b''):
        """The API answers 301 to *location* with *body*, which answers a
        release. Returns (result, visited, the redirect body's reads, whether it was closed)."""
        visited, reads = [], []
        api = self.API
        release = json.dumps({'tag_name': 'v99.2.0', 'assets': []}).encode('utf-8')

        class RedirectBody(io.BytesIO):
            def read(self, *args):
                reads.append(args)
                return super().read(*args)
        moved = RedirectBody(body)

        class Transport(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
            def https_open(self, request):
                url = request.full_url
                visited.append(url)
                headers = Message()
                if url == api:
                    headers['Location'] = location
                response = urllib.response.addinfourl(moved if url == api else io.BytesIO(release), headers, url,
                                                     301 if url == api else 200)
                response.msg = 'Moved' if url == api else 'OK'
                return response

            http_open = ftp_open = https_open
        with patch('myflames.app_update.urllib.request.build_opener',
                   side_effect=lambda *handlers: _BUILD_OPENER(Transport(), *handlers)):
            return check_for_updates(force=True), visited, reads, moved.closed

    def test_redirects_stay_on_the_release_api(self):
        # GitHub redirects a renamed or transferred repository's API address.
        for target in ('https://api.github.com/repositories/123456/releases/latest',
                       'https://api.github.com/repos/newowner/myflames/releases/latest'):
            with self.subTest(target=target):
                app_update._CACHE.clear()
                result, visited, _, _ = self.redirect(target)
                self.assertEqual(visited, [self.API, target])
                self.assertEqual(result['latest_version'], '99.2.0')
        for target in ('https://evil.example/repos/vgrippa/myflames/releases/latest',
                       'http://api.github.com/repos/vgrippa/myflames/releases/latest',
                       'ftp://api.github.com/repos/vgrippa/myflames/releases/latest',
                       'https://api.github.com:8443/repos/vgrippa/myflames/releases/latest',
                       'https://user@api.github.com/repos/vgrippa/myflames/releases/latest',
                       'https://api.github.com.evil.example/repos/vgrippa/myflames/releases/latest',
                       'https://github.com/vgrippa/myflames/releases/latest',
                       'https://api.github.com/user',
                       'https://api.github.com/repos/vgrippa/releases/latest',
                       'https://api.github.com/repositories/abc/releases/latest',
                       'https://api.github.com/repos/vgrippa/myflames/releases/latest/extra',
                       'https://api.github.com/repos/vgrippa/myflames/releases/../../../user/releases/latest'):
            with self.subTest(target=target):
                result, visited, reads, closed = self.redirect(target)
                self.assertEqual(visited, [self.API])
                self.assertEqual(result['reason'], 'GitHub sent the check to an unexpected address')
                self.assertEqual((reads, closed), ([], True))

    def test_a_redirect_body_is_closed_unread(self):
        # urllib's own handler reads a redirect's body whole, with no limit.
        target = 'https://api.github.com/repositories/123456/releases/latest'
        result, visited, reads, closed = self.redirect(target, body=b'x' * (2 * app_update.MAX_RELEASE_BYTES))
        self.assertEqual((visited, result['latest_version']), ([self.API, target], '99.2.0'))
        self.assertEqual(reads, [], 'the redirect body was read')
        self.assertTrue(closed)

    def test_a_redirect_loop_still_ends(self):
        target = 'https://api.github.com/repositories/1/releases/latest'
        visited = []

        class Transport(urllib.request.HTTPSHandler):
            def https_open(self, request):
                visited.append(request.full_url)
                headers = Message()
                headers['Location'] = target
                response = urllib.response.addinfourl(io.BytesIO(b''), headers, request.full_url, 302)
                response.msg = 'Found'
                return response
        with patch('myflames.app_update.urllib.request.build_opener',
                   side_effect=lambda *handlers: _BUILD_OPENER(Transport(), *handlers)):
            result = check_for_updates(force=True)
        self.assertEqual(result['reason'], 'GitHub answered with status 302')
        handler = app_update._ReleaseRedirectHandler
        self.assertEqual(visited, [self.API] + [target] * handler.max_repeats)

    def deadline_check(self, connect, context=None):
        """Run the check with a 1 s deadline and 30 s socket timeouts, every
        connection made by *connect*: (result, seconds the caller waited)."""
        patches = [patch('socket.create_connection', connect),
                   patch.object(app_update, 'CHECK_DEADLINE', 1.0),
                   patch.object(app_update, 'REQUEST_TIMEOUT', 30.0)]
        if context is not None:
            patches.append(patch.object(app_update, 'https_context', return_value=context))
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        # Before the patches stop: a read left running must end first.
        self.addCleanup(lambda: app_update._WORKER and app_update._WORKER[0].join(10))
        started = time.monotonic()
        result = check_for_updates(force=True)
        return result, time.monotonic() - started

    def assertDeadline(self, result, elapsed):
        self.assertEqual(result['reason'], 'GitHub took longer than 1 seconds to answer')
        self.assertLess(elapsed, 2, 'the check answered after its deadline')
        self.assertNotIn('result', app_update._CACHE)

    def test_the_deadline_ends_a_stalled_tls_handshake(self):
        server = SilentServer()
        self.addCleanup(server.close)
        result, elapsed = self.deadline_check(server.connect)
        self.assertDeadline(result, elapsed)
        worker = self.check_worker()
        worker.join(2)
        self.assertFalse(worker.is_alive(), 'the watchdog did not shut the TLS socket at the deadline')

    def test_the_deadline_ends_an_answer_sent_a_byte_at_a_time(self):
        # Every byte resets the 30 s socket timeout. Headers sent a byte at a
        # time stall the open; a body stalls inside one read of 64 KiB, where
        # the check between reads never runs. Only the watchdog ends either.
        contexts = anonymous_contexts()
        if contexts is None:
            self.skipTest('this OpenSSL has no anonymous TLS cipher')
        server_context, client_context = contexts
        for part, head, answer in (
                ('headers', b'', b'HTTP/1.1 200 OK\r\n' + b'X-Slow: 1\r\n' * 200),
                ('body', b'HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n{"tag_name": "v99.0.0", "body": "', b'x')):
            with self.subTest(part=part):
                app_update._WORKER = None
                server = TrickleTLSServer(server_context, answer, head=head)
                self.addCleanup(server.close)
                result, elapsed = self.deadline_check(server.connect, client_context)
                self.assertDeadline(result, elapsed)
                worker = self.check_worker()
                worker.join(2)
                self.assertFalse(worker.is_alive(), 'the read outlived the deadline')
                gone = server.wait(3)
                self.assertIsNotNone(gone, 'the server could still send after the deadline')
                self.assertLess(gone, 3)
                # The client was reading what the server dripped when it went away.
                self.assertGreaterEqual(server.dripped, 5)

    def hung(self):
        """(a stand in for a step that hangs until released, its calls, release)."""
        release, calls = threading.Event(), []

        def step(*args, **kwargs):
            calls.append(args)
            release.wait(30)
            raise OSError('released')
        # Release before the read's worker is joined (cleanups run last first).
        self.addCleanup(lambda: app_update._WORKER and app_update._WORKER[0].join(10))
        self.addCleanup(release.set)
        return step, calls, release

    def test_the_check_answers_by_its_deadline_whatever_hangs(self):
        # A TCP connect (several addresses, 5 s each) and building the TLS
        # context (the macOS roots, read with /usr/bin/security) happen before
        # the watchdog holds a socket; the caller's wait is bounded anyway.
        for step in ('connect', 'context'):
            with self.subTest(step=step):
                app_update._WORKER = None
                hang, calls, release = self.hung()
                target = 'socket.create_connection' if step == 'connect' else 'myflames.app_update.https_context'
                with patch(target, hang), patch.object(app_update, 'CHECK_DEADLINE', 1.0):
                    started = time.monotonic()
                    result = check_for_updates(force=True)
                    self.assertDeadline(result, time.monotonic() - started)
                    # The read still hangs: another check reports the deadline
                    # at once and starts no second read.
                    started = time.monotonic()
                    again = check_for_updates(force=True)
                    self.assertLess(time.monotonic() - started, 0.5)
                    self.assertEqual(again['reason'], result['reason'])
                    self.assertEqual(len(calls), 1)
                    worker = self.check_worker()
                    release.set()
                    worker.join(5)
                    self.assertFalse(worker.is_alive())

    def test_a_check_started_meanwhile_shares_the_running_read(self):
        hang, calls, release = self.hung()
        answers = []
        with patch('socket.create_connection', hang), patch.object(app_update, 'CHECK_DEADLINE', 5.0):
            first = threading.Thread(target=lambda: answers.append(check_for_updates(force=True)))
            first.start()
            for _ in range(200):
                if calls:
                    break
                time.sleep(0.01)
            second = threading.Thread(target=lambda: answers.append(check_for_updates(force=True)))
            second.start()
            time.sleep(0.2)
            release.set()
            first.join(5)
            second.join(5)
        self.assertEqual(len(calls), 1, 'a second read started')
        self.assertEqual([answer['reason'] for answer in answers], ['GitHub could not be reached'] * 2)
        # Once that read ended, the next check reads again.
        with self.opener_error(urllib.error.URLError('offline')) as opened:
            check_for_updates(force=True)
        opened.assert_called_once()

    @staticmethod
    def opener_error(error):
        opener = MagicMock()
        opener.open.side_effect = error
        return patch('myflames.app_update.urllib.request.build_opener', return_value=opener)


class TestUpdateStaging(unittest.TestCase):
    VERSION = '99.0.0'
    NAME = 'myflames-99.0.0-macos-arm64.zip'
    URL = 'https://github.com/vgrippa/myflames/releases/download/v99.0.0/' + NAME
    BODY = b'verified archive contents'

    class Response(io.BytesIO):
        def __init__(self, body, url, declared=None):
            super().__init__(body)
            self.url, self.length = url, None
            self.headers = Message()
            if declared is not None:
                self.headers['Content-Length'] = str(declared)

        def geturl(self):
            return self.url

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.updates, self.downloads = self.root / 'updates', self.root / 'downloads'
        self.updates.mkdir()
        os.chmod(str(self.updates), 0o700)  # as the desktop app creates it
        self.downloads.mkdir()
        self.start_patch(patch.dict(os.environ, {
            'HOME': temp.name, 'USERPROFILE': temp.name, 'MYFLAMES_SECRET_BACKEND': 'vault',
            'MYFLAMES_UPDATES_DIR': str(self.updates), 'MYFLAMES_DOWNLOADS_DIR': str(self.downloads),
            'MYFLAMES_TEST_UPDATE': '', 'MYFLAMES_TEST_UPDATE_FILE': ''}))
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.start_patch(patch.object(app_update.sys, 'platform', 'darwin'))
        self.start_patch(patch.object(app_update, '_STAGING', None))
        self.start_patch(patch.object(app_update, '_STAGE_WORKER', None))
        self.start_patch(patch.dict(app_update._CACHE, clear=True))
        self.browser = self.start_patch(patch('webbrowser.open'))
        self.opener = self.start_patch(patch.object(app_update, '_opener')).return_value
        self.opener.open.side_effect = AssertionError('unexpected network request')
        self.addCleanup(self.join_stage)
        self.checked = {'latest_version': self.VERSION, 'update_available': True,
                        'update_asset_name': self.NAME, 'update_asset_url': self.URL,
                        'update_asset_size': len(self.BODY), 'update_checksum_url': self.URL + '.sha256',
                        'asset_name': self.NAME, 'asset_url': self.URL, 'asset_size': len(self.BODY),
                        'asset_checksum_url': self.URL + '.sha256'}
        app_update._CACHE['result'] = self.checked

    def start_patch(self, patcher):
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def join_stage(self):
        worker = app_update._STAGE_WORKER
        if worker is not None:
            worker.join(5)
            self.assertFalse(worker.is_alive(), 'staging worker did not stop')

    def replies(self, body=None, digest=None, declared=None, checksum=None):
        body = self.BODY if body is None else body
        digest = hashlib.sha256(body).hexdigest() if digest is None else digest
        checksum = (digest + '  ' + self.NAME + '\n').encode() if checksum is None else checksum
        responses = [self.Response(checksum, self.URL + '.sha256'), self.Response(body, self.URL, declared)]
        self.opener.open.side_effect = responses
        return responses

    def finish(self):
        started = app_update.stage_update()
        self.assertEqual(started['state'], 'running')
        self.join_stage()
        self.browser.assert_not_called()
        return app_update.staging_state()

    def test_stage_success_publishes_manifest_and_cleans_only_regular_files(self):
        older = self.updates / 'myflames-98.0.0-macos-arm64.zip'
        older.write_bytes(b'old')
        partial = self.updates / '.myflames-stage-abc.part'
        partial.write_bytes(b'part')
        # Files the updater did not write stay, whatever their names (security review S2).
        notes, other_zip = self.updates / 'notes.txt', self.updates / 'old.zip'
        notes.write_bytes(b'mine')
        other_zip.write_bytes(b'mine too')
        keep = self.updates / 'directory'
        keep.mkdir()
        target = self.root / 'untouched'
        target.write_bytes(b'original')
        symlink = self.updates / 'link.zip'
        symlink.symlink_to(target)
        self.replies(declared=len(self.BODY))
        state = self.finish()
        self.assertEqual(state, {'schema_version': 'app-update-stage-1.0', 'state': 'done',
                                 'version': self.VERSION, 'received': len(self.BODY),
                                 'total': len(self.BODY), 'reason': None})
        destination = self.updates / self.NAME
        self.assertEqual(destination.read_bytes(), self.BODY)
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        manifest = json.loads((self.updates / 'staged-update.json').read_text())
        self.assertEqual(manifest['schema_version'], 'staged-update-1.0')
        self.assertEqual(manifest['platform'], 'darwin')
        self.assertTrue(app_update._valid_checked_at(manifest['staged_at']))
        self.assertEqual(app_update.staged_update(), {'version': self.VERSION, 'file': self.NAME,
                         'size': len(self.BODY), 'sha256': hashlib.sha256(self.BODY).hexdigest()})
        self.assertFalse(older.exists())
        self.assertFalse(partial.exists())
        self.assertEqual((notes.read_bytes(), other_zip.read_bytes()), (b'mine', b'mine too'))
        self.assertTrue(keep.is_dir())
        self.assertTrue(symlink.is_symlink())
        self.assertEqual(target.read_bytes(), b'original')
        self.assertFalse(list(self.updates.glob('*.part')))
        self.opener.open.reset_mock()
        self.assertEqual(app_update.stage_update(), state)
        self.opener.open.assert_not_called()
        state['state'] = 'changed by caller'
        self.assertEqual(app_update.staging_state()['state'], 'done')

    def test_stage_checksum_mismatch_leaves_no_binary_or_manifest(self):
        self.replies(digest='0' * 64)
        state = self.finish()
        self.assertEqual(state['state'], 'failed')
        self.assertEqual(state['reason'], 'The download does not match its published checksum.')
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_size_mismatch_and_remaining_length_are_rejected(self):
        for declared, expected, remaining in ((100, len(self.BODY), None),
                                               (1, len(self.BODY), None),
                                               (None, 100, None),
                                               (len(self.BODY), 1, None),
                                               (len(self.BODY), len(self.BODY), 1)):
            with self.subTest(declared=declared, expected=expected, remaining=remaining):
                self.checked['update_asset_size'] = expected
                responses = self.replies(declared=declared)
                responses[1].length = remaining
                self.assertEqual(self.finish()['state'], 'failed')
                self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_refuses_a_linked_or_shared_updates_folder(self):
        # Security review S1/S2: another user's folder, or a link to the user's
        # files, is never staged into, listed or emptied.
        self.replies(declared=len(self.BODY))
        app_update._CACHE['result'] = dict(self.checked)
        documents = self.root / 'Documents'
        documents.mkdir(mode=0o700)
        (documents / 'notes.txt').write_bytes(b'mine')
        link = self.root / 'linked-updates'
        link.symlink_to(documents)
        shared = self.root / 'shared-updates'
        shared.mkdir()
        os.chmod(str(shared), 0o777)
        for directory, reason in ((str(link), 'not a plain folder'), (str(shared), 'not private')):
            with self.subTest(directory=directory), patch.dict(os.environ, {'MYFLAMES_UPDATES_DIR': directory}):
                with self.assertRaisesRegex(ValueError, reason):
                    app_update.stage_update()
                self.assertIsNone(app_update.staged_update())
        self.assertEqual([p.name for p in documents.iterdir()], ['notes.txt'])
        self.opener.open.assert_not_called()

    @unittest.skipUnless(hasattr(os, 'geteuid'), 'POSIX owner and mode checks')
    def test_staged_files_must_belong_to_this_user_and_not_be_group_or_world_writable(self):
        # A planted manifest or binary owned by another uid, or writable by
        # others, is never reported as staged, whatever the folder mode says.
        self.replies(declared=len(self.BODY))
        self.assertEqual(self.finish()['state'], 'done')
        self.assertIsNotNone(app_update.staged_update())
        real_fstat = os.fstat
        for name in ('staged-update.json', self.NAME):
            planted = os.stat(str(self.updates / name)).st_ino

            def foreign(fd, planted=planted):
                info = real_fstat(fd)
                if info.st_ino != planted:
                    return info
                fields = list(info)
                fields[4] = info.st_uid + 1  # st_uid
                return os.stat_result(fields)
            with self.subTest(name=name, case='other owner'), patch.object(app_update.os, 'fstat', foreign):
                self.assertIsNone(app_update.staged_update())
            path = self.updates / name
            for mode in (0o664, 0o602):
                with self.subTest(name=name, case=oct(mode)):
                    os.chmod(str(path), mode)
                    self.assertIsNone(app_update.staged_update())
                    os.chmod(str(path), 0o600)
            self.assertIsNotNone(app_update.staged_update())

    @unittest.skipUnless(hasattr(os, 'geteuid'), 'POSIX owner and mode checks')
    def test_staged_files_the_app_writes_pass_under_a_group_writable_umask(self):
        self.replies(declared=len(self.BODY))
        previous = os.umask(0o002)
        try:
            self.assertEqual(self.finish()['state'], 'done')
        finally:
            os.umask(previous)
        for name in ('staged-update.json', self.NAME):
            self.assertEqual(os.stat(str(self.updates / name)).st_mode & 0o777, 0o600, name)
        self.assertEqual(app_update.staged_update()['file'], self.NAME)

    def test_test_hook_is_ignored_by_the_packaged_backend(self):
        local = self.root / 'next.zip'
        local.write_bytes(self.BODY)
        app_update._CACHE['result'] = dict(self.checked)
        self.replies(declared=len(self.BODY))
        with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': self.VERSION, 'MYFLAMES_TEST_UPDATE_FILE': str(local)}), \
                patch.object(app_update.sys, 'frozen', True, create=True):
            self.assertEqual(self.finish()['state'], 'done')
        self.opener.open.assert_called()  # the real download path ran, not the local file

    def test_stage_requires_desktop_directory_and_cached_compatible_update(self):
        self.assertIsNone(app_update.staging_state())
        for directory in ('', 'relative', str(self.updates / 'absent')):
            with patch.dict(os.environ, {'MYFLAMES_UPDATES_DIR': directory}), \
                    self.assertRaisesRegex(ValueError, 'Updating in place is available only in the desktop app.'):
                app_update.stage_update()
        for changes in (None, {'update_available': False}, {'update_asset_url': None},
                        {'update_checksum_url': None}, {'update_asset_name': '../' + self.NAME},
                        {'update_asset_name': 'myflames-98.0.0-macos-arm64.zip'}):
            with self.subTest(changes=changes):
                app_update._CACHE['result'] = dict(self.checked, **changes) if changes is not None else None
                with self.assertRaisesRegex(ValueError, 'Check for updates again.'):
                    app_update.stage_update()
        self.opener.open.assert_not_called()
        self.browser.assert_not_called()

    def test_stage_single_flight_progress_and_cached_snapshot(self):
        entered, release = threading.Event(), threading.Event()
        responses = self.replies()
        binary = responses[1]
        original = binary.read
        calls = [0]

        def read(size):
            calls[0] += 1
            if calls[0] == 1:
                return original(3)
            if calls[0] == 2:
                entered.set()
                if not release.wait(5):
                    raise RuntimeError('test did not release the read')
            return original(size)

        binary.read = read
        try:
            first = app_update.stage_update()
            worker = app_update._STAGE_WORKER
            self.assertEqual(first['state'], 'running')
            self.assertTrue(entered.wait(5))
            self.checked['latest_version'] = '100.0.0'
            state = app_update.stage_update()
            self.assertEqual(state['state'], 'running')
            self.assertEqual(state['received'], 3)
            self.assertEqual(state['total'], len(self.BODY))
            self.assertEqual(state['version'], self.VERSION)
            self.assertIs(app_update._STAGE_WORKER, worker)
            self.assertEqual(self.opener.open.call_count, 2)
        finally:
            release.set()
            self.join_stage()
        self.assertEqual(app_update.staging_state()['state'], 'done')

    def test_test_hook_copies_an_absolute_file_without_network(self):
        source = self.root / 'release-gate.zip'
        source.write_bytes(self.BODY)
        with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': self.VERSION,
                                     'MYFLAMES_TEST_UPDATE_FILE': str(source)}):
            state = self.finish()
        self.assertEqual(state['state'], 'done')
        self.assertEqual((self.updates / self.NAME).read_bytes(), self.BODY)
        self.assertEqual(app_update.staged_update()['sha256'], hashlib.sha256(self.BODY).hexdigest())
        self.opener.open.assert_not_called()

    def test_test_hook_requires_both_variables_and_regular_absolute_file(self):
        source = self.root / 'hook.zip'
        source.write_bytes(self.BODY)
        with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE_FILE': str(source)}):
            self.replies()
            self.assertEqual(self.finish()['state'], 'done')
        self.assertEqual(self.opener.open.call_count, 2)
        (self.updates / self.NAME).unlink()
        (self.updates / 'staged-update.json').unlink()
        link = self.root / 'hook-link.zip'
        link.symlink_to(source)
        for invalid in ('relative.zip', str(self.root), str(link), str(self.root / 'missing')):
            with patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': self.VERSION,
                                         'MYFLAMES_TEST_UPDATE_FILE': invalid}):
                self.assertEqual(self.finish()['state'], 'failed')
            self.assertEqual(list(self.updates.iterdir()), [])

    def test_staged_manifest_is_bounded_and_refuses_unsafe_or_stale_files(self):
        file = self.updates / self.NAME
        file.write_bytes(self.BODY)
        path = self.updates / 'staged-update.json'
        good = {'schema_version': 'staged-update-1.0', 'version': self.VERSION, 'file': self.NAME,
                'platform': 'darwin', 'size': len(self.BODY), 'sha256': hashlib.sha256(self.BODY).hexdigest()}
        for changes in ({'schema_version': 'unknown'}, {'file': '../' + self.NAME},
                        {'file': str(file)}, {'file': 'myflames-99.0.0-macos-universal.zip'},
                        {'size': 1}, {'size': True}, {'sha256': 'g' * 64}, {'platform': 'win32'},
                        {'version': app_update.__version__}, {'version': '0.0.1'}):
            with self.subTest(changes=changes):
                path.write_text(json.dumps(dict(good, **changes)))
                self.assertIsNone(app_update.staged_update())
        for content in ('x' * 4097, json.dumps(dict(good, extra='x' * 4096)), '[]', '{bad'):
            path.write_text(content)
            self.assertIsNone(app_update.staged_update())
        path.write_text(json.dumps(good))
        target = self.root / 'manifest.json'
        path.replace(target)
        path.symlink_to(target)
        self.assertIsNone(app_update.staged_update())
        path.unlink()
        path.write_text(json.dumps(good))
        original = self.root / 'original.zip'
        file.replace(original)
        file.symlink_to(original)
        self.assertIsNone(app_update.staged_update())
        file.unlink()
        self.assertIsNone(app_update.staged_update())

    def test_manual_download_checksum_match_publishes_and_mismatch_falls_back(self):
        for digest, status in ((hashlib.sha256(self.BODY).hexdigest(), 'downloaded'),
                               ('0' * 64, 'fallback_browser')):
            with self.subTest(status=status):
                self.replies(digest=digest)
                result = download_binary_update(self.URL)
                self.assertEqual(result['status'], status)
                if status == 'downloaded':
                    path = Path(result['download_path'])
                    self.assertEqual(path.read_bytes(), self.BODY)
                    path.unlink()
                    self.browser.assert_not_called()
                else:
                    self.assertIn('The download does not match its published checksum.', result['message'])
                    self.browser.assert_called_once_with(app_update.GITHUB_RELEASES_URL + '/latest')
                self.assertEqual(list(self.downloads.iterdir()), [])

    @unittest.skipUnless(os.name == 'posix', 'POSIX descriptors')
    def test_verified_download_stays_open_until_its_name_is_checked(self):
        # Security re-review secr1: once the written descriptor closed, another
        # user of a shared Downloads folder could remove the file and create a
        # new one that reuses its inode, which both identity checks accept.
        # A duplicate descriptor keeps the verified inode alive through the
        # link and the check of the published name, and is closed afterwards.
        name = 'myflames-99.0.0-linux-x64.AppImage'
        url = 'https://github.com/vgrippa/myflames/releases/download/v99.0.0/' + name
        digest = hashlib.sha256(self.BODY).hexdigest()
        real_dup, real_link = os.dup, os.link
        held = []

        def recording_dup(fd):
            copy = real_dup(fd)
            held.append(copy)
            return copy

        def checking_link(source, target, **kwargs):
            self.assertEqual(len(held), 1)
            self.assertEqual(os.fstat(held[0]).st_ino, os.lstat(source).st_ino, 'the verified inode is held')
            return real_link(source, target, **kwargs)

        for broken in (False, True):
            with self.subTest(broken=broken):
                del held[:]
                self.checked.update(asset_name=name, asset_url=url, asset_checksum_url=url + '.sha256')
                body = self.BODY + (b'!' if broken else b'')
                self.opener.open.side_effect = [self.Response((digest + '  ' + name + '\n').encode(), url + '.sha256'),
                                                self.Response(body, url)]
                with patch.object(app_update.sys, 'platform', 'linux'), \
                        patch.object(app_update.os, 'dup', recording_dup), \
                        patch.object(app_update.os, 'link', checking_link):
                    result = download_binary_update(url)
                self.assertEqual(result['status'], 'fallback_browser' if broken else 'downloaded', result)
                self.assertEqual(len(held), 1)
                with self.assertRaises(OSError, msg='the held descriptor is closed'):
                    os.fstat(held[0])
                for item in self.downloads.iterdir():
                    item.unlink()
                self.browser.reset_mock()

    @unittest.skipUnless(os.name == 'posix', 'POSIX file modes')
    def test_manual_appimage_download_is_executable_only_after_its_checksum(self):
        # PR #157 review R1: a saved AppImage could not be started (0600).
        # It is made executable for its owner only when it matched the
        # published checksum; without a checksum it stays 0600.
        name = 'myflames-99.0.0-linux-x64.AppImage'
        url = 'https://github.com/vgrippa/myflames/releases/download/v99.0.0/' + name
        digest = hashlib.sha256(self.BODY).hexdigest()
        for checksum_url, mode in ((url + '.sha256', 0o700), (None, 0o600)):
            with self.subTest(checksum=bool(checksum_url)):
                self.checked.update(asset_name=name, asset_url=url, asset_checksum_url=checksum_url)
                responses = [self.Response(self.BODY, url)]
                if checksum_url:
                    responses.insert(0, self.Response((digest + '  ' + name + '\n').encode(), checksum_url))
                self.opener.open.side_effect = responses
                with patch.object(app_update.sys, 'platform', 'linux'):
                    result = download_binary_update(url)
                self.assertEqual(result['status'], 'downloaded', result)
                path = Path(result['download_path'])
                self.assertEqual(path.name, name)
                self.assertEqual(path.read_bytes(), self.BODY)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                path.unlink()
                self.assertEqual(list(self.downloads.iterdir()), [])
        # Security review secr1: another user of a shared Downloads folder
        # replaces the temporary name with a link to one of this user's files
        # while the body is read. The mode is set on the written descriptor
        # (never through the path), and the swapped name is never published.
        victim = self.root / 'victim.txt'
        victim.write_bytes(b'mine')
        os.chmod(str(victim), 0o644)
        downloads = self.downloads

        class Swapping(self.Response):
            def read(self, size=-1):
                data = super().read(size)
                if not data:
                    for part in downloads.glob('.myflames-update-*.part'):
                        part.rename(part.with_name(part.name + '.moved'))
                        part.symlink_to(victim)
                return data

        self.checked.update(asset_name=name, asset_url=url, asset_checksum_url=url + '.sha256')
        self.opener.open.side_effect = [self.Response((digest + '  ' + name + '\n').encode(), url + '.sha256'),
                                        Swapping(self.BODY, url)]
        with patch.object(app_update.sys, 'platform', 'linux'):
            result = download_binary_update(url)
        self.assertEqual(result['status'], 'fallback_browser', result)
        self.assertIn('The download changed while it was saved.', result['message'])
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644, 'the victim file keeps its mode')
        self.assertEqual(victim.read_bytes(), b'mine')
        self.assertFalse((self.downloads / name).exists(), 'nothing is published under the release name')
        moved = list(self.downloads.glob('.myflames-update-*.part.moved'))
        self.assertEqual(len(moved), 1)
        moved[0].unlink()
        self.browser.reset_mock()
        # The same swap between the identity check and the link: the link
        # never follows it (where the platform can say so), and a published
        # name that is not the verified file is taken back.
        real_link = os.link

        def racing_link(source, target, **kwargs):
            os.rename(source, source + '.moved')
            os.symlink(str(victim), source)
            return real_link(source, target, **kwargs)

        for follow_aware in (True, False):
            with self.subTest(follow_aware=follow_aware):
                supported = set(os.supports_follow_symlinks) | ({racing_link} if follow_aware else set())
                self.opener.open.side_effect = [self.Response((digest + '  ' + name + '\n').encode(), url + '.sha256'),
                                                self.Response(self.BODY, url)]
                with patch.object(app_update.sys, 'platform', 'linux'), \
                        patch.object(app_update.os, 'link', racing_link), \
                        patch.object(app_update.os, 'supports_follow_symlinks', supported):
                    result = download_binary_update(url)
                self.assertEqual(result['status'], 'fallback_browser', result)
                self.assertIn('The download changed while it was saved.', result['message'])
                self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644)
                self.assertEqual(victim.read_bytes(), b'mine')
                self.assertFalse(os.path.lexists(str(self.downloads / name)), 'the published name is taken back')
                for moved in self.downloads.glob('.myflames-update-*.part.moved'):
                    moved.unlink()
                self.assertEqual(list(self.downloads.iterdir()), [])
                self.browser.reset_mock()
        # Other files keep 0600 even with a checksum.
        self.checked.update(asset_name=self.NAME, asset_url=self.URL, asset_checksum_url=self.URL + '.sha256')
        self.replies()
        with patch.object(app_update.subprocess, 'run'):
            result = download_binary_update(self.URL)
        self.assertEqual(stat.S_IMODE(Path(result['download_path']).stat().st_mode), 0o600)
        Path(result['download_path']).unlink()

    def test_manual_download_marks_the_saved_file_for_the_operating_system(self):
        # Security audit SA2-2: the saved file gets the macOS quarantine
        # attribute (this class patches sys.platform to darwin); a marking
        # failure is logged and never fails the download.
        self.replies()
        with patch.object(app_update.subprocess, 'run') as runner:
            result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'downloaded')
        runner.assert_called_once()
        command = runner.call_args[0][0]
        self.assertEqual(command[:3], ['/usr/bin/xattr', '-w', 'com.apple.quarantine'])
        self.assertRegex(command[3], r'^0083;[0-9a-f]+;myflames;[0-9A-F-]{36}$')
        self.assertEqual(command[4], result['download_path'])
        Path(result['download_path']).unlink()
        self.assertEqual(list(self.downloads.iterdir()), [])
        self.replies()
        with patch.object(app_update.subprocess, 'run', side_effect=OSError('read-only volume')), \
                patch('sys.stderr', new_callable=io.StringIO) as err:
            result = download_binary_update(self.URL)
        self.assertEqual(result['status'], 'downloaded', 'a marking failure never fails the download')
        self.assertIn('could not be marked', err.getvalue())
        Path(result['download_path']).unlink()
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_mark_of_the_web_stream_on_windows_and_quarantine_on_macos(self):
        target = self.downloads / 'myflames-99.0.0-windows-x64-setup.exe'
        target.write_bytes(self.BODY)
        app_update._mark_downloaded_from_internet(str(target), self.URL, platform='win32')
        stream = Path(str(target) + ':Zone.Identifier')
        content = stream.read_text()
        self.assertIn('[ZoneTransfer]', content)
        self.assertIn('ZoneId=3', content)
        self.assertIn('HostUrl=' + self.URL, content)
        stream.unlink()
        # A write that fails (no such folder) is logged, never raised.
        with patch('sys.stderr', new_callable=io.StringIO) as err:
            app_update._mark_downloaded_from_internet(
                str(self.downloads / 'absent' / 'update.exe'), self.URL, platform='win32')
        self.assertIn('could not be marked', err.getvalue())
        # Other platforms are left alone.
        app_update._mark_downloaded_from_internet(str(target), self.URL, platform='linux')
        self.assertEqual([p.name for p in self.downloads.iterdir()], [target.name])
        if hasattr(os, 'uname') and os.uname().sysname == 'Darwin':
            # The real attribute on a real file: macOS accepts the value. (This
            # class patches sys.platform, so ask the kernel.)
            app_update._mark_downloaded_from_internet(str(target), self.URL, platform='darwin')
            value = subprocess.check_output(
                ['/usr/bin/xattr', '-p', 'com.apple.quarantine', str(target)]).decode('ascii')
            self.assertRegex(value.strip(), r'^0083;[0-9a-f]+;myflames;[0-9A-F-]{36}$')

    def test_checksum_transport_rejects_oversize_wrong_name_and_unsafe_urls(self):
        for checksum in (b'x' * 1025, ('0' * 64 + '  other.zip\n').encode()):
            with self.subTest(checksum=checksum[:80]):
                self.replies(checksum=checksum)
                self.opener.open.reset_mock()
                self.assertEqual(self.finish()['state'], 'failed')
                self.assertEqual(self.opener.open.call_count, 1)
                self.assertEqual(list(self.updates.iterdir()), [])
        self.checked['update_checksum_url'] = 'https://example.com/digest'
        self.opener.open.reset_mock()
        self.assertEqual(self.finish()['state'], 'failed')
        self.opener.open.assert_not_called()
        self.checked['update_checksum_url'] = self.URL + '.sha256'
        replies = self.replies()
        replies[0].url = 'https://example.com/redirect'
        self.assertEqual(self.finish()['state'], 'failed')
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_deadline_at_eof_never_publishes(self):
        replies = self.replies()
        binary = replies[1]
        original = binary.read
        with patch.object(app_update, 'Watchdog') as factory:
            guard = factory.return_value
            guard.expired = False

            def read(size):
                body = original(size)
                if not body:
                    guard.expired = True
                return body

            binary.read = read
            state = self.finish()
            self.assertEqual(state['state'], 'failed')
            self.assertEqual(state['reason'], 'The update download took too long.')
            guard.stop.assert_called()
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_cap_applies_to_metadata_headers_and_streamed_bytes(self):
        for checked, declared, body in ((26, None, self.BODY), (None, 26, self.BODY),
                                        (None, None, b'x' * 26)):
            with self.subTest(checked=checked, declared=declared):
                self.checked['update_asset_size'] = checked
                self.replies(body=body, declared=declared)
                with patch.object(app_update, 'MAX_UPDATE_BYTES', 25):
                    state = self.finish()
                self.assertEqual(state['state'], 'failed')
                self.assertIn('200 MiB', state['reason'])
                self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_watchdog_start_failure_does_not_leave_the_job_running(self):
        with patch.object(app_update, 'Watchdog', side_effect=RuntimeError('private failure detail')):
            state = self.finish()
        self.assertEqual(state['state'], 'failed')
        self.assertNotIn('private failure detail', state['reason'])
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_retries_when_a_previously_staged_file_is_missing(self):
        self.replies()
        self.assertEqual(self.finish()['state'], 'done')
        (self.updates / self.NAME).unlink()
        self.replies()
        self.assertEqual(self.finish()['state'], 'done')
        self.assertEqual(self.opener.open.call_count, 4)
        self.assertEqual((self.updates / self.NAME).read_bytes(), self.BODY)

    def test_stage_failure_during_manifest_publish_removes_new_binary_and_temps(self):
        self.replies()
        replace = os.replace

        def publish(source, target):
            if Path(target).name == 'staged-update.json':
                raise PermissionError(13, 'private path must not reach the status')
            return replace(source, target)

        with patch.object(app_update.os, 'replace', side_effect=publish):
            state = self.finish()
        self.assertEqual(state['state'], 'failed')
        self.assertEqual(state['reason'], 'Could not save the update. Check the updates folder.')
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_replaces_destination_symlinks_without_touching_their_targets(self):
        target = self.root / 'private-file'
        target.write_bytes(b'private original')
        (self.updates / self.NAME).symlink_to(target)
        (self.updates / 'staged-update.json').symlink_to(target)
        self.replies()
        self.assertEqual(self.finish()['state'], 'done')
        self.assertEqual(target.read_bytes(), b'private original')
        self.assertFalse((self.updates / self.NAME).is_symlink())
        self.assertFalse((self.updates / 'staged-update.json').is_symlink())

    def test_stage_refuses_untrusted_binary_initial_and_final_urls(self):
        self.checked['update_asset_url'] = 'https://example.com/asset.zip'
        self.replies()
        self.assertEqual(self.finish()['state'], 'failed')
        self.assertEqual(self.opener.open.call_count, 1)
        self.checked['update_asset_url'] = self.URL
        replies = self.replies()
        replies[1].url = 'https://example.com/redirect'
        self.assertEqual(self.finish()['state'], 'failed')
        self.assertEqual(list(self.updates.iterdir()), [])

    def test_stage_windows_installer_manifest_uses_win32_platform(self):
        name = 'myflames-99.0.0-windows-x64-setup.exe'
        url = app_update.GITHUB_RELEASES_URL + '/download/v99.0.0/' + name
        self.checked.update(update_asset_name=name, update_asset_url=url, update_checksum_url=url + '.sha256')
        checksum = (hashlib.sha256(self.BODY).hexdigest().upper() + ' *' + name + '\r\n').encode()
        self.opener.open.side_effect = [self.Response(checksum, url + '.sha256'), self.Response(self.BODY, url)]
        with patch.object(app_update.sys, 'platform', 'win32'):
            self.assertEqual(self.finish()['state'], 'done')
            self.assertEqual(app_update.staged_update()['file'], name)
        manifest = json.loads((self.updates / 'staged-update.json').read_text())
        self.assertEqual(manifest['platform'], 'win32')

    def test_cross_tag_checksum_and_manual_asset_urls_are_ignored(self):
        """Security abuse case (#4): a .sha256 or manual download asset pointing
        to another release tag must be ignored by check_for_updates, _checksum_url,
        and match_asset_for_platform."""
        name = 'myflames-99.0.0-linux-x64.AppImage'
        here = app_update.GITHUB_RELEASES_URL + '/download/v99.0.0/' + name
        other_tag = app_update.GITHUB_RELEASES_URL + '/download/v98.0.0/' + name
        assets_cross_checksum = [
            {'name': name, 'browser_download_url': here, 'size': 42},
            {'name': name + '.sha256', 'browser_download_url': other_tag + '.sha256'},
        ]
        with patch.object(app_update, '_read_release', return_value=json.dumps(
                {'tag_name': 'v99.0.0', 'assets': assets_cross_checksum}).encode()), \
                patch.object(app_update, 'detect_system_target', return_value=('linux', 'x86_64')), \
                patch.dict(app_update._CACHE, clear=True), \
                patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': ''}):
            result = check_for_updates(force=True)
        self.assertEqual(result['asset_name'], name)
        self.assertEqual(result['update_asset_name'], name)
        self.assertIsNone(result['asset_checksum_url'])
        self.assertIsNone(result['update_checksum_url'])
        # Cross-tag manual asset itself is also ignored.
        assets_cross_binary = [
            {'name': name, 'browser_download_url': other_tag, 'size': 42},
            {'name': name + '.sha256', 'browser_download_url': here + '.sha256'},
        ]
        with patch.object(app_update, '_read_release', return_value=json.dumps(
                {'tag_name': 'v99.0.0', 'assets': assets_cross_binary}).encode()), \
                patch.object(app_update, 'detect_system_target', return_value=('linux', 'x86_64')), \
                patch.dict(app_update._CACHE, clear=True), \
                patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': ''}):
            result = check_for_updates(force=True)
        self.assertIsNone(result['asset_name'])
        self.assertIsNone(result['asset_url'])
        self.assertIsNone(result['asset_checksum_url'])
        self.assertIsNone(result['update_asset_name'])
        self.assertIsNone(result['update_checksum_url'])
        # Direct helper calls enforce the tag when supplied, and prefer a matching entry over a cross-tag decoy.
        self.assertIsNone(app_update._checksum_url(assets_cross_checksum, assets_cross_checksum[0], 'v99.0.0'))
        self.assertIsNone(match_asset_for_platform(assets_cross_binary, 'linux', 'x64', tag='v99.0.0'))
        mixed = [
            {'name': name + '.sha256', 'browser_download_url': other_tag + '.sha256'},
            {'name': name + '.sha256', 'browser_download_url': here + '.sha256'},
        ]
        self.assertEqual(app_update._checksum_url(mixed, {'name': name}, 'v99.0.0'), here + '.sha256')


if __name__ == "__main__":
    unittest.main()
