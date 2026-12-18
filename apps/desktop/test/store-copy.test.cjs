'use strict';
// A copy installed from the Microsoft Store (Electron's process.windowsStore)
// is updated by the Store and keeps its own data folder. The update functions
// and the two declarations are read from main.cjs and run as written, with a
// spy in place of the updater's file and installer calls, so dropping the flag
// from any of them fails here (security review 2026-12-01).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktop = path.resolve(__dirname, '..');
const main = fs.readFileSync(path.join(desktop, 'main.cjs'), 'utf8');
const realUpdater = require('../updater.cjs');

// The declaration line `const <name> = ...;` from main.cjs, evaluated in a context.
function declared(name, context) {
  const match = new RegExp(`^const ${name} = (.+);$`, 'm').exec(main);
  assert.ok(match, `main.cjs declares ${name}`);
  return vm.runInNewContext(match[1], context);
}

const ROAMING = 'C:\\Users\\u\\AppData\\Roaming\\myflames-desktop';
const LOCAL = 'C:\\Users\\u\\AppData\\Local\\myflames-desktop';

// machineDirectory is the machine-local folder as main.cjs resolved it.
function load({ platform, windowsStore, packaged = true, env = {}, machineDirectory = LOCAL }) {
  const start = main.indexOf('function bundleWritable()');
  const end = main.indexOf('function fail(error)');
  assert.ok(start > 0 && end > start, 'the update functions are in main.cjs');
  const calls = { verifyStaged: 0, launch: [], quitAndInstall: 0 };
  const updater = { ...realUpdater,
    verifyStaged: () => { calls.verifyStaged += 1; return { version: '9.9.9', file: 'C:\\u\\myflames-9.9.9-windows-x64-setup.exe', size: 1, sha256: 'a'.repeat(64) }; },
    launchWindowsInstaller: (file, relaunch) => { calls.launch.push([file, relaunch]); },
    prepareMac: async () => {} };
  const proc = { platform, env, execPath: '/Applications/myflames.app/Contents/MacOS/myflames' };
  if (windowsStore !== undefined) proc.windowsStore = windowsStore;
  const context = { process: proc, path, fs: { accessSync() {}, constants: { W_OK: 2 } },
    app: { isPackaged: packaged, isInApplicationsFolder: () => true, getVersion: () => '3.7.0', quit() {}, exit() {} },
    updater, autoUpdater: { once() {}, quitAndInstall() { calls.quitAndInstall += 1; } }, setTimeout: () => ({ unref() {} }) };
  const windowsStoreValue = declared('windowsStore', { process: proc });
  const api = vm.runInNewContext(
    `let preparedUpdate = null, quitting = false, fatal = false, exiting = false, restartingForUpdate = false;
     const updatesDirectory = 'C:\\\\u';
     const dataDirectory = ${JSON.stringify(platform === 'win32' ? ROAMING : '/Users/u/Library/Application Support/myflames-desktop')};
     const machineDirectory = ${JSON.stringify(platform === 'win32' ? machineDirectory : '/Users/u/Library/Application Support/myflames-desktop')};
     const windowsStore = ${JSON.stringify(windowsStoreValue)};
     const linuxInstall = ${JSON.stringify(platform === 'linux' ? 'package' : null)}; // install-kind.cjs: a packaged copy without APPIMAGE
     async function stopBackend() {}
     ${main.slice(start, end)}
     ({ updateSupport, prepareUpdate, restartToUpdate, installOnQuit, prepared: () => preparedUpdate })`, context);
  return { api, calls };
}

async function scenario(options) {
  const { api, calls } = load(options);
  const support = api.updateSupport();
  const prepared = await api.prepareUpdate();
  const preparedUpdate = !!api.prepared();
  const restart = await api.restartToUpdate();
  api.installOnQuit();
  return { supported: support.supported, store: support.store, reason: support.reason, prepare: prepared.ok,
    verifyStaged: calls.verifyStaged, preparedUpdate, restart: restart.ok ? 'ok' : restart.reason,
    installerRuns: calls.launch.length, quitAndInstall: calls.quitAndInstall };
}

test('a Store copy never stages, prepares or runs the GitHub installer', async () => {
  for (const extra of [{}, { env: { MYFLAMES_DESKTOP_DATA: 'D:\\data' } }, { machineDirectory: '\\\\server\\share\\Local\\myflames-desktop' }, { machineDirectory: ROAMING }]) {
    const store = await scenario({ platform: 'win32', windowsStore: true, ...extra });
    assert.equal(store.supported, false);
    assert.equal(store.store, true);
    assert.match(store.reason, /Microsoft Store installs updates/);
    assert.equal(store.prepare, false);
    assert.equal(store.verifyStaged, 0, 'prepare refuses before reading the updates folder');
    assert.equal(store.preparedUpdate, false);
    assert.equal(store.restart, 'No update is ready to install.');
    assert.equal(store.installerRuns, 0, 'quitting runs no installer');
  }
});

test('the NSIS install still updates in place, and only a real true marks a Store copy', async () => {
  const nsis = await scenario({ platform: 'win32', windowsStore: undefined });
  assert.deepEqual([nsis.supported, nsis.store, nsis.prepare, nsis.installerRuns], [true, false, true, 1]);
  // A machine folder that resolved to a UNC share, or the roaming fallback, never updates in place.
  for (const machineDirectory of ['\\\\server\\share\\Local\\myflames-desktop', ROAMING]) {
    const remote = await scenario({ platform: 'win32', windowsStore: undefined, machineDirectory });
    assert.match(remote.reason, /local %LOCALAPPDATA%/);
    assert.equal(remote.installerRuns, 0);
  }
  for (const value of ['true', 1, {}, 'yes']) {
    const loose = await scenario({ platform: 'win32', windowsStore: value });
    assert.deepEqual([loose.supported, loose.store], [true, false], JSON.stringify(value));
  }
});

test('macOS and Linux ignore the Store flag', async () => {
  const mac = await scenario({ platform: 'darwin', windowsStore: true });
  const macPlain = await scenario({ platform: 'darwin', windowsStore: undefined });
  assert.deepEqual(mac, macPlain);
  assert.deepEqual([mac.supported, mac.store, mac.reason, mac.installerRuns], [true, false, null, 0]);
  const linux = await scenario({ platform: 'linux', windowsStore: true });
  assert.equal(linux.store, false);
  // A packaged Linux copy without APPIMAGE is a .deb or .rpm install: it points to the release page.
  assert.match(linux.reason, /^Installed from a \.deb or \.rpm package: download the new version from /);
});

test('a Store copy keeps its own data folder name; the NSIS install and macOS keep theirs', () => {
  const name = (platform, windowsStore, isPackaged = true) => {
    const proc = { platform };
    if (windowsStore !== undefined) proc.windowsStore = windowsStore;
    const store = declared('windowsStore', { process: proc });
    return declared('dataFolderName', { app: { isPackaged }, windowsStore: store });
  };
  assert.equal(name('win32', true), 'myflames-desktop-store');
  assert.equal(name('win32', undefined), 'myflames-desktop');
  assert.equal(name('darwin', true), 'myflames-desktop');
  assert.equal(name('darwin', undefined), 'myflames-desktop');
  assert.equal(name('win32', true, false), 'myflames-desktop-development');
  // The machine-local folder takes the same name.
  assert.match(main, /folder: dataFolderName, customDataFolder/);
});
