'use strict';
// In-place updates (updater.cjs): the staged update is read only from its
// folder, checked again (name, platform, newer version, size, SHA-256), and
// handed to Squirrel.Mac through a one-file loopback feed or to the NSIS
// installer with fixed arguments. The bridge answers only the workspace frame.
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const updater = require('../updater.cjs');

const bytes = Buffer.from('signed update bytes');
const digest = crypto.createHash('sha256').update(bytes).digest('hex');
function folder() { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-updates-')); fs.chmodSync(dir, 0o700); return dir; }
function stage(dir, overrides = {}, platform = 'darwin') {
  const name = platform === 'darwin' ? 'myflames-3.4.0-macos-arm64.zip' : 'myflames-3.4.0-windows-x64-setup.exe';
  const record = { schema_version: 'staged-update-1.0', version: '3.4.0', platform, file: name,
    size: bytes.length, sha256: digest, staged_at: '2026-11-09T12:00:00Z', ...overrides };
  fs.writeFileSync(path.join(dir, name), bytes, { mode: 0o600 });
  fs.writeFileSync(path.join(dir, updater.MANIFEST), JSON.stringify(record), { mode: 0o600 });
  return path.join(dir, name);
}

test('versions compare by major, minor and patch only', () => {
  assert.equal(updater.isNewer('3.4.0', '3.3.3'), true);
  assert.equal(updater.isNewer('3.3.10', '3.3.9'), true);
  assert.equal(updater.isNewer('3.3.3', '3.3.3'), false);
  assert.equal(updater.isNewer('3.3.2', '3.3.3'), false);
  assert.equal(updater.isNewer('not a version', '3.3.3'), false);
});

test('a staged update that matches its record is accepted', () => {
  const dir = folder();
  const file = stage(dir);
  assert.deepEqual(updater.verifyStaged(dir, '3.3.3', 'darwin'), { version: '3.4.0', file, size: bytes.length, sha256: digest });
  const win = folder();
  const installer = stage(win, {}, 'win32');
  assert.equal(updater.verifyStaged(win, '3.3.3', 'win32').file, installer);
});

test('no staged update reads as none, not as an error, until it is verified', () => {
  const dir = folder();
  assert.equal(updater.readManifest(dir, 'darwin'), null);
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /No update has been downloaded/);
});

test('changed, older or mismatched updates are refused', () => {
  let dir = folder(); let file = stage(dir);
  fs.appendFileSync(file, 'x');
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /wrong size/);
  dir = folder(); file = stage(dir); fs.writeFileSync(file, Buffer.from('signed update bytez'));
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /checksum/);
  dir = folder(); stage(dir);
  assert.throws(() => updater.verifyStaged(dir, '3.4.0', 'darwin'), /not newer/);
  assert.throws(() => updater.verifyStaged(dir, '3.5.0', 'darwin'), /not newer/);
});

test('the record must name a plain release file for this platform and version', () => {
  const bad = [
    { file: '../myflames-3.4.0-macos-arm64.zip' }, { file: 'sub/myflames-3.4.0-macos-arm64.zip' },
    { file: 'myflames-3.4.0-macos-arm64.zip.sh' }, { file: 'evil-3.4.0-macos-arm64.zip' },
    { file: 'myflames-3.4.0-windows-x64-setup.exe' }, { version: '3.4.1' }, { platform: 'win32' },
    { sha256: digest.toUpperCase() }, { sha256: 'abc' }, { size: 0 }, { size: '19' }, { schema_version: 'staged-update-2.0' },
  ];
  for (const overrides of bad) {
    const dir = folder(); stage(dir, overrides);
    assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /not valid/, JSON.stringify(overrides));
  }
  const dir = folder(); stage(dir, { file: 'myflames-3.4.0-macos-arm64.zip' }, 'win32');
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'win32'), /not valid/, 'a macOS zip on Windows');
});

test('links in the updates folder are never followed', () => {
  const dir = folder(); const outside = folder();
  const real = stage(outside);
  fs.symlinkSync(path.join(outside, updater.MANIFEST), path.join(dir, updater.MANIFEST));
  assert.throws(() => updater.readManifest(dir, 'darwin'), /not a plain file/);
  const linked = folder();
  fs.writeFileSync(path.join(linked, updater.MANIFEST), fs.readFileSync(path.join(outside, updater.MANIFEST)), { mode: 0o600 });
  fs.symlinkSync(real, path.join(linked, path.basename(real)));
  assert.throws(() => updater.verifyStaged(linked, '3.3.3', 'darwin'), /not a plain file/);
  const big = folder();
  fs.writeFileSync(path.join(big, updater.MANIFEST), ' '.repeat(5000), { mode: 0o600 });
  assert.throws(() => updater.readManifest(big, 'darwin'), /too large/);
});

test('a shared or linked updates folder is never read or emptied', { skip: process.platform === 'win32' }, () => {
  // Security review S1/S2: files another user can plant are never installed,
  // and a link to the user's own files is never emptied.
  const shared = folder(); stage(shared); fs.chmodSync(shared, 0o777);
  assert.throws(() => updater.verifyStaged(shared, '3.3.3', 'darwin'), /not private/);
  assert.equal(updater.removeStale(shared, '3.5.0', 'darwin'), false);
  assert.equal(fs.readdirSync(shared).length, 2);
  const documents = folder(); fs.writeFileSync(path.join(documents, 'notes.txt'), 'mine');
  fs.writeFileSync(path.join(documents, updater.MANIFEST), '{');
  const link = path.join(folder(), 'updates'); fs.symlinkSync(documents, link);
  assert.throws(() => updater.readManifest(link, 'darwin'), /not a plain folder/);
  assert.equal(updater.removeStale(link, '3.3.3', 'darwin'), false);
  assert.deepEqual(fs.readdirSync(documents).sort(), ['notes.txt', updater.MANIFEST].sort());
  assert.equal(updater.readManifest(path.join(folder(), 'absent'), 'darwin'), null);
});

test('cleanup removes only the files the updater writes', () => {
  const dir = folder(); stage(dir);
  fs.writeFileSync(path.join(dir, '.myflames-stage-1.part'), 'x');
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'mine');
  assert.equal(updater.removeStale(dir, '3.4.0', 'darwin'), true);
  assert.deepEqual(fs.readdirSync(dir), ['notes.txt']);
});

test('an installed or unreadable staged update is removed at start; a newer one stays', () => {
  let dir = folder(); stage(dir);
  assert.equal(updater.removeStale(dir, '3.3.3', 'darwin'), false);
  assert.equal(fs.readdirSync(dir).length, 2);
  assert.equal(updater.removeStale(dir, '3.4.0', 'darwin'), true);
  assert.deepEqual(fs.readdirSync(dir), []);
  dir = folder(); fs.writeFileSync(path.join(dir, updater.MANIFEST), '{');
  fs.writeFileSync(path.join(dir, '.myflames-stage-1.part'), 'x');
  updater.removeStale(dir, '3.3.3', 'darwin');
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('only a drive-absolute %LOCALAPPDATA% without .. is machine-local; anything else keeps roaming and stops updates', () => {
  const roaming = 'C:\\Users\\a\\AppData\\Roaming\\myflames-desktop';
  assert.equal(updater.trustedLocalAppData('C:\\Users\\a\\AppData\\Local'), 'C:\\Users\\a\\AppData\\Local');
  for (const value of ['\\\\evil\\share', '//evil/share', '\\Temp', '\\\\?\\C:\\x', 'C:\\Users\\a\\..\\..\\Users\\Public',
    'C:x', '..\\x', '', null, undefined, 7]) {
    assert.equal(updater.trustedLocalAppData(value), null, String(value));
    assert.equal(updater.machineDataRoot({ platform: 'win32', dataDirectory: roaming, localAppData: value, folder: 'myflames-desktop' }), roaming);
  }
  assert.match(updater.unsupportedReason({ platform: 'win32', packaged: true, machineLocal: false }), /LOCALAPPDATA/);
  // machineLocal comes from the machine folder as resolved after creation: a
  // junction to a UNC share resolves to \\server\..., and the roaming
  // fallback is never local.
  const local = 'C:\\Users\\a\\AppData\\Local\\myflames-desktop';
  assert.equal(updater.machineFolderLocal({ platform: 'win32', machineDirectory: local, dataDirectory: roaming }), true);
  for (const resolved of ['\\\\server\\share\\myflames-desktop', '\\\\?\\UNC\\server\\share\\x', roaming, '',
    'C:\\Users\\a\\..\\Public\\myflames-desktop']) {
    assert.equal(updater.machineFolderLocal({ platform: 'win32', machineDirectory: resolved, dataDirectory: roaming }), false, resolved);
  }
  assert.equal(updater.machineFolderLocal({ platform: 'darwin', machineDirectory: '/x', dataDirectory: '/x' }), true);
  assert.equal(updater.unsupportedReason({ platform: 'win32', packaged: true, machineLocal: true }), null);
  // macOS ignores the flag.
  assert.equal(updater.unsupportedReason({ platform: 'darwin', packaged: true, inApplications: true, bundleWritable: true,
    machineLocal: false }), null);
});

test('on Windows the updates and tools folders are machine-local, never the roaming share', () => {
  // Security audit SA2-4: the roaming AppData can be a redirected share, and
  // a staged installer there is run without an owner or ACL check.
  const roaming = 'C:\\Users\\dba\\AppData\\Roaming\\myflames-desktop';
  const local = 'C:\\Users\\dba\\AppData\\Local';
  const root = updater.machineDataRoot({ platform: 'win32', dataDirectory: roaming, localAppData: local, folder: 'myflames-desktop' });
  assert.equal(root, path.join(local, 'myflames-desktop'));
  assert.ok(!root.startsWith(roaming), 'the updates folder is never under the roaming AppData');
  // A custom MYFLAMES_DESKTOP_DATA root keeps everything under itself (in-place updates stay refused there).
  assert.equal(updater.machineDataRoot({ platform: 'win32', dataDirectory: roaming, localAppData: local, folder: 'myflames-desktop', customDataFolder: true }), roaming);
  // Without a machine-local folder the roaming root is the fallback, not a made-up path.
  assert.equal(updater.machineDataRoot({ platform: 'win32', dataDirectory: roaming, localAppData: '', folder: 'myflames-desktop' }), roaming);
  for (const platform of ['darwin']) {
    assert.equal(updater.machineDataRoot({ platform, dataDirectory: '/data/myflames-desktop', localAppData: '/local', folder: 'myflames-desktop' }), '/data/myflames-desktop', platform);
  }
});

test('on Linux the updates and tools folders live in the XDG data folder', { skip: process.platform === 'win32' }, () => {
  const config = '/home/dba/.config/myflames-desktop';
  const fileSystem = { realpathSync: file => file,
    lstatSync: () => ({ uid: 0, mode: 0o755, isSymbolicLink: () => false, isDirectory: () => true }) };
  const base = { platform: 'linux', dataDirectory: config, localAppData: null, folder: 'myflames-desktop', home: '/home/dba', fileSystem };
  assert.equal(updater.machineDataRoot({ ...base, xdgDataHome: '/srv/xdg' }), '/srv/xdg/myflames-desktop');
  // Unset, empty, relative or '..' values fall back to ~/.local/share (XDG Base Directory).
  for (const xdgDataHome of ['', 'relative/share', '/srv/../etc', null]) {
    assert.equal(updater.machineDataRoot({ ...base, xdgDataHome }), '/home/dba/.local/share/myflames-desktop', String(xdgDataHome));
  }
  // A custom MYFLAMES_DESKTOP_DATA root keeps everything under itself, as on macOS.
  assert.equal(updater.machineDataRoot({ ...base, xdgDataHome: '/srv/xdg', customDataFolder: true }), config);
  // No usable home and no XDG folder: the one data root, never a made-up path.
  assert.equal(updater.machineDataRoot({ ...base, xdgDataHome: '', home: '' }), config);
  assert.equal(updater.machineFolderLocal({ platform: 'linux', machineDirectory: '/srv/xdg/myflames-desktop', dataDirectory: config, fileSystem }), true);
});

test('a staged installer left in the old roaming updates folder is deleted, never read or run', () => {
  // Security audit SA2-4: the pre-move Windows location is emptied of the
  // updater's own files at startup, and they are never parsed or launched.
  const dir = folder();
  stage(dir, {}, 'win32'); // a valid, newer staged installer
  fs.writeFileSync(path.join(dir, '.myflames-stage-1.part'), 'x');
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'mine');
  assert.equal(updater.purgeLegacy(dir, 'win32'), true);
  assert.deepEqual(fs.readdirSync(dir), ['notes.txt']);
  // An unreadable record is removed too: the files are never parsed first.
  const broken = folder();
  fs.writeFileSync(path.join(broken, updater.MANIFEST), '{');
  fs.writeFileSync(path.join(broken, 'myflames-3.4.0-windows-x64-setup.exe'), bytes);
  assert.equal(updater.purgeLegacy(broken, 'win32'), true);
  assert.deepEqual(fs.readdirSync(broken), []);
  assert.equal(updater.purgeLegacy(path.join(folder(), 'absent'), 'win32'), false);
  // A link to the user's own files is never emptied (the POSIX check runs for an injected platform).
  const documents = folder();
  fs.writeFileSync(path.join(documents, 'notes.txt'), 'mine');
  fs.writeFileSync(path.join(documents, updater.MANIFEST), '{');
  const link = path.join(folder(), 'updates');
  fs.symlinkSync(documents, link);
  assert.equal(updater.purgeLegacy(link, 'darwin'), false);
  assert.deepEqual(fs.readdirSync(documents).sort(), ['notes.txt', updater.MANIFEST].sort());
});

test('only packaged apps update in place, and on macOS only from Applications', () => {
  const base = { platform: 'darwin', packaged: true, inApplications: true, bundleWritable: true };
  assert.equal(updater.unsupportedReason(base), null);
  assert.match(updater.unsupportedReason({ ...base, packaged: false }), /Development builds/);
  assert.match(updater.unsupportedReason({ ...base, inApplications: false }), /Applications folder/);
  assert.match(updater.unsupportedReason({ ...base, bundleWritable: false }), /cannot replace itself/);
  assert.equal(updater.unsupportedReason({ platform: 'win32', packaged: true }), null);
  // A data folder chosen with MYFLAMES_DESKTOP_DATA may be shared, and Windows owners are not checked.
  assert.match(updater.unsupportedReason({ platform: 'win32', packaged: true, customDataFolder: true }), /MYFLAMES_DESKTOP_DATA/);
  assert.equal(updater.unsupportedReason({ ...base, customDataFolder: true }), null, 'macOS checks the folder owner instead');
  assert.match(updater.unsupportedReason({ platform: 'linux', packaged: true }), /does not update in place/);
});

test('a Microsoft Store copy is updated by the Store, never in place', () => {
  const store = { platform: 'win32', packaged: true, windowsStore: true };
  assert.match(updater.unsupportedReason(store), /Microsoft Store installs updates/);
  // The Store reason wins over a chosen data folder.
  assert.match(updater.unsupportedReason({ ...store, customDataFolder: true }), /Microsoft Store/);
  assert.match(updater.unsupportedReason({ ...store, machineLocal: false }), /Microsoft Store/);
  assert.equal(updater.unsupportedReason({ ...store, windowsStore: false }), null, 'the NSIS install still updates in place');
  // Only a real true counts; anything else is the NSIS install.
  assert.equal(updater.unsupportedReason({ ...store, windowsStore: 'yes' }), null);
  assert.match(updater.unsupportedReason({ ...store, packaged: false }), /Development builds/);
  // macOS never reads the Store flag.
  const mac = { platform: 'darwin', packaged: true, inApplications: true, bundleWritable: true, windowsStore: true };
  assert.equal(updater.unsupportedReason(mac), null);
});

test('the bridge answers only the workspace page in its top frame', () => {
  const origin = 'http://127.0.0.1:54321';
  const mainFrame = { url: origin + '/', origin };
  const contents = { mainFrame };
  assert.equal(updater.isWorkspaceSender({ sender: contents, senderFrame: mainFrame }, contents, origin), true);
  assert.equal(updater.isWorkspaceSender({ sender: contents, senderFrame: { url: origin + '/', origin } }, contents, origin), false, 'a subframe');
  assert.equal(updater.isWorkspaceSender({ sender: {}, senderFrame: mainFrame }, contents, origin), false, 'another page');
  const evilMain = { url: 'https://evil.test/', origin: 'https://evil.test' };
  assert.equal(updater.isWorkspaceSender({ sender: contents, senderFrame: evilMain }, { mainFrame: evilMain }, origin), false);
  const previewMain = { url: origin + '/preview/x', origin: 'null' };
  const previewContents = { mainFrame: previewMain };
  assert.equal(updater.isWorkspaceSender({ sender: previewContents, senderFrame: previewMain }, previewContents, origin), false, 'a sandboxed top-level preview');
  const missingOriginMain = { url: origin + '/' };
  const missingOriginContents = { mainFrame: missingOriginMain };
  assert.equal(updater.isWorkspaceSender({ sender: missingOriginContents, senderFrame: missingOriginMain }, missingOriginContents, origin), false, 'missing frame origin');
  assert.equal(updater.isWorkspaceSender({ sender: contents, senderFrame: null }, contents, origin), false);
  assert.equal(updater.isWorkspaceSender(null, contents, origin), false);
});

test('the loopback feed serves its zip once under an unguessable path, then closes', async () => {
  const dir = folder(); const file = stage(dir);
  const feed = await updater.serveOnce(file, bytes.length);
  try {
    const parsed = new URL(feed.url);
    assert.equal(parsed.hostname, '127.0.0.1');
    assert.match(parsed.pathname, /^\/[0-9a-f]{64}\/feed\.json$/);
    const answer = await (await fetch(feed.url)).json();
    assert.equal(new URL(answer.url).origin, parsed.origin);
    assert.equal(Buffer.compare(Buffer.from(await (await fetch(answer.url)).arrayBuffer()), bytes), 0);
    assert.equal((await fetch(answer.url)).status, 404, 'served once');
    assert.equal((await fetch(parsed.origin + '/feed.json')).status, 404);
    assert.equal((await fetch(answer.url.replace(/[0-9a-f]{64}/, '0'.repeat(64)))).status, 404);
  } finally { feed.close(); }
  await assert.rejects(fetch(feed.url));
});

function raw(port, text) {
  const net = require('node:net');
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.end(text));
    let data = '';
    socket.on('data', (chunk) => { data += chunk; });
    socket.on('close', () => resolve(data));
    socket.on('error', () => resolve(data));
  });
}

test('malformed requests and other Host names get 400, and the zip is still served once', async () => {
  // Security review S3: a request target URL cannot parse must not throw in the main process.
  const dir = folder(); const file = stage(dir);
  const feed = await updater.serveOnce(file, bytes.length);
  const thrown = [];
  const onError = (error) => thrown.push(error);
  process.on('uncaughtException', onError);
  try {
    const port = Number(new URL(feed.url).port);
    for (const target of ['//', 'http://[', 'http://a:99999/']) {
      const answer = await raw(port, `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
      assert.match(answer, /^HTTP\/1\.1 (400|404)/, target);
    }
    const rebound = await raw(port, `GET ${new URL(feed.url).pathname} HTTP/1.1\r\nHost: evil.test:${port}\r\nConnection: close\r\n\r\n`);
    assert.match(rebound, /^HTTP\/1\.1 400/, 'a rebound Host name is refused');
    const answer = await (await fetch(feed.url)).json();
    assert.equal(Buffer.compare(Buffer.from(await (await fetch(answer.url)).arrayBuffer()), bytes), 0);
    assert.deepEqual(thrown, []);
  } finally { process.off('uncaughtException', onError); feed.close(); }
});

function fakeUpdater(behaviour) {
  const emitter = new EventEmitter();
  emitter.setFeedURL = options => { emitter.options = options; };
  emitter.checkForUpdates = () => { setImmediate(() => behaviour(emitter)); };
  return emitter;
}

test('Squirrel.Mac gets the JSON feed and the verified zip, and the feed closes after', async () => {
  const dir = folder(); const staged = updater.verifyStaged((stage(dir), dir), '3.3.3', 'darwin');
  let received;
  const auto = fakeUpdater(async emitter => {
    const answer = await (await fetch(emitter.options.url)).json();
    received = Buffer.from(await (await fetch(answer.url)).arrayBuffer());
    emitter.emit('update-downloaded');
  });
  await updater.prepareMac(auto, staged);
  assert.equal(auto.options.serverType, 'json');
  assert.equal(Buffer.compare(received, bytes), 0);
  assert.equal(auto.listenerCount('error') + auto.listenerCount('update-downloaded') + auto.listenerCount('update-not-available'), 0);
  await assert.rejects(fetch(auto.options.url));
});

test('a refused update (for example a different signature) is reported, not installed', async () => {
  const dir = folder(); const staged = updater.verifyStaged((stage(dir), dir), '3.3.3', 'darwin');
  // Squirrel.Mac's own words, from a zip signed by another identity (seen in the release spike).
  const refused2 = fakeUpdater(emitter => emitter.emit('error', new Error('Code signature at URL file:///Users/x/Library/Caches/com.myflames.desktop.ShipIt/update.oRbwvU1/myflames.app/ did not pass validation: code failed to satisfy specified code requirement(s)')));
  await assert.rejects(updater.prepareMac(refused2, staged), (error) => {
    assert.equal(error.message, 'The update is not signed by the developer of this copy of myflames, so it was not installed.');
    return true;
  });
  // Squirrel.Mac's words for a lower version (ElectronSquirrelPreventDowngrades), seen in the release spike.
  const older = fakeUpdater(emitter => emitter.emit('error', new Error("Cannot update to a bundle with a lower version number. The application has ElectronSquirrelPreventDowngrades enabled and is trying to update from '3.3.95' to '3.3.91' which appears to be a downgrade")));
  await assert.rejects(updater.prepareMac(older, staged), { message: 'The update is older than this copy of myflames, so it was not installed.' });
  const other = fakeUpdater(emitter => emitter.emit('error', new Error('Could not read file:///private/var/x/update.zip: disk full')));
  await assert.rejects(updater.prepareMac(other, staged), (error) => {
    assert.doesNotMatch(error.message, /file:\/\//);
    assert.match(error.message, /^The update could not be installed: /);
    return true;
  });
  const none = fakeUpdater(emitter => emitter.emit('update-not-available'));
  await assert.rejects(updater.prepareMac(none, staged), /could not be installed/);
  const silent = fakeUpdater(() => {});
  await assert.rejects(updater.prepareMac(silent, staged, { lifetime: 50, cap: 200 }), /too long/);
});

test('Windows runs the installer silently with fixed arguments and no shell', () => {
  assert.deepEqual(updater.windowsInstallerArgs(false), ['--updated', '/S']);
  assert.deepEqual(updater.windowsInstallerArgs(true), ['--updated', '/S', '--force-run']);
  const calls = [];
  const child = updater.launchWindowsInstaller('C:\\data\\updates\\myflames-3.4.0-windows-x64-setup.exe', true,
    (...args) => { calls.push(args); return { unref() { calls.push('unref'); } }; });
  assert.ok(child);
  assert.deepEqual(calls[0], ['C:\\data\\updates\\myflames-3.4.0-windows-x64-setup.exe', ['--updated', '/S', '--force-run'],
    { cwd: path.dirname('C:\\data\\updates\\myflames-3.4.0-windows-x64-setup.exe'), detached: true, stdio: 'ignore', windowsHide: true, shell: false }]);
  assert.equal(calls[1], 'unref');
});

test('a result after the page stopped waiting is still followed (Codex review C3)', async () => {
  const dir = folder(); const staged = updater.verifyStaged((stage(dir), dir), '3.3.3', 'darwin');
  // Late success: Squirrel.Mac staged the update after the wait ended; the app records it.
  let late = 0;
  const slow = fakeUpdater(() => {});
  await assert.rejects(updater.prepareMac(slow, staged, { lifetime: 30, cap: 2000, onLate: () => { late += 1; } }), /too long/);
  assert.equal(slow.listenerCount('update-downloaded'), 1, 'still listening after the timeout');
  const answer = await (await fetch(slow.options.url)).json();
  assert.equal((await fetch(answer.url)).status, 200, 'the feed still serves the zip');
  slow.emit('update-downloaded');
  assert.equal(late, 1);
  assert.equal(slow.listenerCount('update-downloaded') + slow.listenerCount('error'), 0);
  await assert.rejects(fetch(slow.options.url), undefined, 'the feed closed once it settled');
  // Late error: absorbed by the listener prepareMac keeps (no throw from emit).
  const failing = fakeUpdater(() => {});
  await assert.rejects(updater.prepareMac(failing, staged, { lifetime: 30, cap: 2000, onLate: () => { late += 1; } }), /too long/);
  assert.doesNotThrow(() => failing.emit('error', new Error('late failure')));
  assert.equal(late, 1, 'a late error never marks the update ready');
});

// Linux: only an AppImage install replaces itself; .deb and .rpm show the release page.
const { installKind } = require('../install-kind.cjs');
const newBytes = Buffer.from('new AppImage bytes');
const newDigest = crypto.createHash('sha256').update(newBytes).digest('hex');
const APPIMAGE_NAME = 'myflames-3.4.0-linux-x64.AppImage';
function stageLinux(dir, overrides = {}, name = APPIMAGE_NAME, content = newBytes) {
  const record = { schema_version: 'staged-update-1.0', version: '3.4.0', platform: 'linux', file: name,
    size: content.length, sha256: crypto.createHash('sha256').update(content).digest('hex'), staged_at: '2026-12-18T12:00:00Z', ...overrides };
  fs.writeFileSync(path.join(dir, name), content, { mode: 0o600 });
  fs.writeFileSync(path.join(dir, updater.MANIFEST), JSON.stringify(record), { mode: 0o600 });
  return path.join(dir, name);
}
// The running AppImage, in a folder of its own.
function installedAppImage() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-appimage-'));
  const file = path.join(dir, 'myflames.AppImage');
  fs.writeFileSync(file, 'old AppImage bytes', { mode: 0o755 });
  return { dir, file, env: { APPIMAGE: file, APPDIR: path.dirname(fs.realpathSync(process.execPath)), HOME: '/home/dba' } };
}
function untouched(target) {
  assert.equal(fs.readFileSync(target.file, 'utf8'), 'old AppImage bytes');
  assert.deepEqual(fs.readdirSync(target.dir), ['myflames.AppImage'], 'no temporary file is left behind');
}

test('a Linux AppImage record is accepted; packages, other architectures and other platforms are not', () => {
  const dir = folder();
  const file = stageLinux(dir);
  assert.deepEqual(updater.verifyStaged(dir, '3.3.3', 'linux'), { version: '3.4.0', file, size: newBytes.length, sha256: newDigest });
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /not valid/);
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'win32'), /not valid/);
  for (const name of ['myflames-3.4.0-linux-x64.deb', 'myflames-3.4.0-linux-x64.rpm', 'myflames-3.4.0-linux-arm64.AppImage',
    'myflames-3.4.0-macos-arm64.zip', 'myflames-3.4.0-windows-x64-setup.exe']) {
    const other = folder();
    stageLinux(other, {}, name);
    assert.throws(() => updater.readManifest(other, 'linux'), /not valid/, name);
  }
  const versionBound = folder();
  stageLinux(versionBound, { version: '3.5.0' });
  assert.throws(() => updater.readManifest(versionBound, 'linux'), /not valid/);
  assert.match(APPIMAGE_NAME, updater.FILE_NAME);
  // The macOS and Windows names keep matching.
  assert.match('myflames-3.4.0-macos-arm64.zip', updater.FILE_NAME);
  assert.match('myflames-3.4.0-windows-x64-setup.exe', updater.FILE_NAME);
});

test('an installed AppImage update is cleaned up at start like the other platforms', () => {
  const dir = folder();
  stageLinux(dir);
  assert.equal(updater.removeStale(dir, '3.4.0', 'linux'), true);
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('the install kind follows APPIMAGE, packaging and the platform', { skip: process.platform === 'win32' }, () => {
  const target = installedAppImage();
  assert.equal(installKind({ platform: 'linux', env: target.env, isPackaged: true, fs }), 'appimage');
  assert.equal(installKind({ platform: 'linux', env: target.env, isPackaged: false, fs }), 'dev');
  assert.equal(installKind({ platform: 'linux', env: {}, isPackaged: true, fs }), 'package');
  assert.equal(installKind({ platform: 'linux', env: { APPIMAGE: 'myflames.AppImage' }, isPackaged: true, fs }), 'package');
  assert.equal(installKind({ platform: 'linux', env: { APPIMAGE: path.join(target.dir, 'missing.AppImage') }, isPackaged: true, fs }), 'package');
  assert.equal(installKind({ platform: 'linux', env: { APPIMAGE: target.dir + '.AppImage' }, isPackaged: true, fs }), 'package');
  const renamed = path.join(target.dir, 'myflames.bin');
  fs.writeFileSync(renamed, 'x');
  assert.equal(installKind({ platform: 'linux', env: { APPIMAGE: renamed }, isPackaged: true, fs }), 'package');
  // Off Linux there is no install kind (install-kind.cjs); main.cjs asks only on Linux.
  assert.equal(installKind({ platform: 'darwin', env: target.env, isPackaged: true, fs }), null);
});

test('on Linux a .deb or .rpm install points to the release page; only an AppImage updates in place', () => {
  const base = { platform: 'linux', packaged: true };
  const pkg = updater.unsupportedReason({ ...base, installKind: 'package' });
  assert.match(pkg, /^Installed from a \.deb or \.rpm package: download the new version from /);
  assert.ok(pkg.endsWith(updater.RELEASES_PAGE));
  assert.equal(updater.RELEASES_PAGE, 'https://github.com/vgrippa/myflames/releases/latest');
  assert.equal(updater.unsupportedReason({ ...base, installKind: 'appimage' }), null);
  assert.equal(updater.unsupportedReason({ ...base, installKind: 'appimage', appImageProblem: 'not writable' }), 'not writable');
  assert.match(updater.unsupportedReason({ ...base, installKind: 'dev' }), /Development builds/);
  assert.match(updater.unsupportedReason({ ...base, packaged: false, installKind: 'appimage' }), /Development builds/);
  assert.match(updater.unsupportedReason(base), /does not update in place/);
  // The install kind never changes macOS or Windows.
  assert.equal(updater.unsupportedReason({ platform: 'win32', packaged: true, installKind: 'package' }), null);
  assert.equal(updater.unsupportedReason({ platform: 'darwin', packaged: true, inApplications: true, bundleWritable: true, installKind: 'package' }), null);
});

test('the AppImage is replaced atomically by the verified update, executable, with nothing left over', { skip: process.platform === 'win32' }, () => {
  const dir = folder();
  stageLinux(dir);
  const target = installedAppImage();
  const before = fs.statSync(target.file).ino;
  const installed = updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: target.env });
  const identity = fs.lstatSync(target.file);
  assert.deepEqual(installed, { file: target.file, version: '3.4.0', dev: identity.dev, ino: identity.ino });
  assert.deepEqual(fs.readFileSync(target.file), newBytes);
  assert.equal(fs.statSync(target.file).mode & 0o777, 0o755);
  assert.notEqual(fs.statSync(target.file).ino, before, 'renamed over, not written in place');
  assert.deepEqual(fs.readdirSync(target.dir), ['myflames.AppImage']);
});

test('the AppImage is never replaced from a folder it cannot write, through a link, or by a changed update', { skip: process.platform === 'win32' }, () => {
  const dir = folder();
  stageLinux(dir);
  // A folder that is not writable (injected fs).
  let target = installedAppImage();
  const readOnly = { ...fs, accessSync(file, mode) { if (file === target.dir) { const e = new Error('EACCES'); e.code = 'EACCES'; throw e; } return fs.accessSync(file, mode); } };
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: target.env, fileSystem: readOnly }), /not writable/);
  untouched(target);
  assert.throws(() => updater.appImageTarget(target.env, readOnly), /not writable/);
  // APPIMAGE names a link to the real file.
  target = installedAppImage();
  const link = path.join(target.dir, 'link.AppImage');
  fs.symlinkSync(target.file, link);
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: { ...target.env, APPIMAGE: link } }), /link/);
  assert.equal(fs.readFileSync(target.file, 'utf8'), 'old AppImage bytes');
  assert.ok(fs.lstatSync(link).isSymbolicLink());
  fs.unlinkSync(link);
  untouched(target);
  // APPIMAGE missing, relative or not an AppImage name.
  for (const APPIMAGE of [undefined, 'myflames.AppImage', path.join(target.dir, 'gone.AppImage'), target.dir]) {
    assert.throws(() => updater.appImageTarget({ APPIMAGE }), /cannot find/, String(APPIMAGE));
  }
  // A version other than the one chosen, an update that is not newer, a bad checksum.
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.5.0', env: target.env }), /changed/);
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.4.0', version: '3.4.0', env: target.env }), /not newer/);
  const bad = folder();
  stageLinux(bad, { sha256: 'f'.repeat(64) });
  assert.throws(() => updater.replaceAppImage({ folder: bad, currentVersion: '3.3.3', version: '3.4.0', env: target.env }), /checksum/);
  untouched(target);
  // Bytes that change after verification fail the second hash (injected fs).
  const tampered = { ...fs, readSync(fd, buffer, offset, length, position) {
    const read = fs.readSync(fd, buffer, offset, length, position); if (read > 0) buffer[offset] ^= 0xff; return read; } };
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: target.env, fileSystem: tampered }), /checksum/);
  untouched(target);
  // A failed rename (another filesystem, a full disk) leaves the old AppImage and no temporary file.
  const noRename = { ...fs, renameSync() { const e = new Error('EXDEV'); e.code = 'EXDEV'; throw e; } };
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: target.env, fileSystem: noRename }), /could not replace its AppImage \(EXDEV\)/);
  untouched(target);
  // The AppImage swapped for another file while the update was written.
  const swapped = { ...fs, fchmodSync(fd, mode) { fs.fchmodSync(fd, mode); fs.renameSync(target.file, target.file + '.moved'); fs.writeFileSync(target.file, 'old AppImage bytes', { mode: 0o755 }); } };
  assert.throws(() => updater.replaceAppImage({ folder: dir, currentVersion: '3.3.3', version: '3.4.0', env: target.env, fileSystem: swapped }), /changed while/);
  fs.unlinkSync(target.file + '.moved');
  untouched(target);
});

test('the new AppImage starts with argv only, no shell and no sandbox switches', async () => {
  const calls = [];
  const env = { APPIMAGE: '/home/dba/Apps/myflames.AppImage', APPDIR: '/tmp/.mount_x', ARGV0: 'x', OWD: '/home/dba', HOME: '/home/dba', PATH: '/usr/bin' };
  const started = new (require('node:events').EventEmitter)();
  started.unref = () => calls.push('unref');
  process.nextTick(() => started.emit('spawn'));
  const child = await updater.launchAppImage('/home/dba/Apps/myflames.AppImage', (...args) => { calls.push(args); return started; }, env);
  assert.equal(child, started);
  assert.deepEqual(calls[0], ['/home/dba/Apps/myflames.AppImage', [],
    { cwd: '/home/dba/Apps', detached: true, stdio: 'ignore', shell: false, env: { HOME: '/home/dba', PATH: '/usr/bin' } }]);
  assert.equal(calls[1], 'unref');
  assert.ok(!JSON.stringify(calls).includes('no-sandbox'));
});

// Staged files are written by this user's backend (mode 0600); the folder mode
// alone does not vouch for a file inside it.
test('a staged manifest or binary owned by another user or writable by others is never read', { skip: process.platform === 'win32' }, () => {
  const dir = folder();
  const file = stage(dir);
  const foreign = (target, change) => ({
    ...fs,
    fstatSync(fd) {
      const info = fs.fstatSync(fd);
      const planted = fs.statSync(target);
      if (info.ino !== planted.ino) return info;
      return Object.assign(Object.create(Object.getPrototypeOf(info)), info, change);
    },
  });
  assert.deepEqual(updater.verifyStaged(dir, '3.3.3', 'darwin').file, file);
  for (const [target, label] of [[path.join(dir, updater.MANIFEST), 'manifest'], [file, 'binary']]) {
    for (const change of [{ uid: process.geteuid() + 1 }, { mode: (fs.statSync(target).mode & ~0o777) | 0o664 }, { mode: (fs.statSync(target).mode & ~0o777) | 0o602 }]) {
      assert.throws(() => updater.openPlain(target, foreign(target, change)), /not private to this user/, label);
    }
    assert.doesNotThrow(() => fs.closeSync(updater.openPlain(target).fd), label);
  }
  fs.chmodSync(file, 0o664);
  assert.throws(() => updater.verifyStaged(dir, '3.3.3', 'darwin'), /not private to this user/);
  fs.chmodSync(file, 0o600);
  fs.chmodSync(path.join(dir, updater.MANIFEST), 0o666);
  assert.throws(() => updater.readManifest(dir, 'darwin'), /not private to this user/);
});

test('a staged AppImage owned by another user is refused before it is installed', { skip: process.platform === 'win32' }, () => {
  const dir = folder();
  const file = stage(dir);
  const fake = { ...fs, fstatSync(fd) { const info = fs.fstatSync(fd); return Object.assign(Object.create(Object.getPrototypeOf(info)), info, { uid: process.geteuid() + 1 }); } };
  assert.throws(() => updater.openPlain(file, fake), /not private to this user/);
});
