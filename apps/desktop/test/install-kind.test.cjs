'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { installKind } = require('../install-kind.cjs');

const appImage = '/home/jane/Applications/myflames-3.7.2-linux-x64.AppImage';
const noStat = { statSync() { assert.fail('this install must not inspect APPIMAGE'); } };
const appdir = '/tmp/.mount_myflames';
const execPath = appdir + '/myflames';
const options = { platform: 'linux', env: {}, isPackaged: true, fs: noStat, execPath };
const boundFs = {
  statSync(file) { return { isFile: () => file === appImage, isDirectory: () => file === appdir }; },
  realpathSync(file) { return file; },
};

test('a packaged Linux app identifies an existing absolute AppImage file', () => {
  const calls = [];
  const fs = { ...boundFs, statSync(file) { calls.push(file); return boundFs.statSync(file); } };
  assert.equal(installKind({ ...options, env: { APPIMAGE: appImage, APPDIR: appdir }, fs }), 'appimage');
  assert.deepEqual(calls, [appImage, appdir]);
});

test('a packaged Linux app without APPIMAGE is a package installation', () => {
  assert.equal(installKind(options), 'package');
});

test('development stays dev even with an inherited APPIMAGE', () => {
  for (const env of [{}, { APPIMAGE: appImage }]) {
    assert.equal(installKind({ ...options, env, isPackaged: false }), 'dev');
  }
});

test('other platforms ignore APPIMAGE and have no Linux install kind', () => {
  for (const platform of ['darwin', 'win32', 'freebsd']) {
    assert.equal(installKind({ ...options, platform, env: { APPIMAGE: appImage } }), null);
  }
});

test('relative paths, non-AppImage names and non-string values are package installs', () => {
  for (const APPIMAGE of ['myflames.AppImage', './myflames.AppImage', '../myflames.AppImage',
    'C:\\Apps\\myflames.AppImage', '/opt/myflames/myflames', appImage + '.bak',
    appImage + '/', appImage.toLowerCase(), '', null, 123]) {
    assert.equal(installKind({ ...options, env: { APPIMAGE } }), 'package', String(APPIMAGE));
  }
});

test('missing or unreadable AppImages fall back to package update notices', () => {
  for (const code of ['ENOENT', 'EACCES', 'ELOOP']) {
    const fs = { statSync() { throw Object.assign(new Error(code), { code }); } };
    assert.equal(installKind({ ...options, env: { APPIMAGE: appImage }, fs }), 'package', code);
  }
});

test('a directory or another non-regular file named .AppImage is a package install', () => {
  const fs = { statSync(file) {
    assert.equal(file, appImage);
    return { isFile: () => false };
  } };
  assert.equal(installKind({ ...options, env: { APPIMAGE: appImage }, fs }), 'package');
});


test('inherited APPIMAGE cannot classify an executable outside APPDIR as an AppImage', () => {
  assert.equal(installKind({ ...options, env: { APPIMAGE: appImage, APPDIR: appdir },
    fs: boundFs, execPath: '/opt/myflames/myflames' }), 'package');
});

test('APPDIR must be an absolute existing directory bound to the resolved executable', () => {
  for (const APPDIR of [undefined, '', 'relative', '/missing', appImage]) {
    assert.equal(installKind({ ...options, env: { APPIMAGE: appImage, APPDIR }, fs: boundFs }), 'package', String(APPDIR));
  }
  const env = { APPIMAGE: appImage, APPDIR: appdir };
  assert.equal(installKind({ ...options, env, fs: boundFs }), 'appimage');
  assert.equal(installKind({ ...options, env, fs: { ...boundFs, realpathSync() { throw new Error('EACCES'); } } }), 'package');
  // Both sides are resolved: an alias for the mount is still the same layout.
  const aliasFs = { ...boundFs, realpathSync(file) { return file.replace(appdir, '/mount/resolved'); } };
  assert.equal(installKind({ ...options, env, fs: aliasFs }), 'appimage');
});
