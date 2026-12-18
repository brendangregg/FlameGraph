'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const updater = require('../updater.cjs');
const main = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
const posix = { skip: process.platform === 'win32' };
const untrustedImage = 'myflames does not replace its AppImage in a folder other users can change: move it to a private folder, such as ~/Applications, or download the new version from ' + updater.RELEASES_PAGE;

function stat(overrides = {}) {
  return { uid: 0, mode: 0o755, dev: 1, ino: 1, isSymbolicLink: () => false,
    isDirectory: () => true, isFile: () => false, ...overrides };
}
function tree(entries = {}, realpath = file => file) {
  return { realpathSync: realpath, lstatSync(file) {
    const entry = entries[file];
    if (entry instanceof Error) throw entry;
    return stat(entry);
  }, readlinkSync(file) {
    // Linux follows links one at a time, so a fake link needs its target.
    const entry = entries[file];
    if (entry && typeof entry.target === 'string') return entry.target;
    throw Object.assign(new Error('not a link'), { code: 'EINVAL' });
  } };
}
const missing = () => Object.assign(new Error('missing'), { code: 'ENOENT' });

test('POSIX trust checks supplied and resolved ancestry, ownership, modes and lstat errors', posix, () => {
  const file = '/home/user/Apps/myflames.AppImage';
  for (const [entries, expected] of [
    [{}, true],
    [{ '/home/user/Apps': { mode: 0o777 } }, false],
    [{ '/home/user': { uid: 12345 } }, false],
    [{ '/home': { mode: 0o1777, uid: 0 } }, true],
    [{ '/home': { mode: 0o1777, uid: 1001 } }, false],
    [{ [file]: { mode: 0o777, isDirectory: () => false, isFile: () => true } }, false],
    [{ '/home': missing() }, false],
  ]) assert.equal(updater.trustedPosixPath(file, tree(entries), 1001), expected);
  const resolved = original => original.replace('/home/user', '/srv/real');
  assert.equal(updater.trustedPosixPath(file, tree({ '/srv': { mode: 0o777 } }, resolved), 1001), false);
  assert.equal(updater.trustedPosixPath(file, tree({ '/home': { mode: 0o777 } }, resolved), 1001), false);
  // Link permission bits do not confer write access, but its owner still matters.
  const link = { mode: 0o777, isSymbolicLink: () => true, target: resolved(file) };
  assert.equal(updater.trustedPosixPath(file, tree({ [file]: link }, resolved), 1001), true);
  assert.equal(updater.trustedPosixPath(file, tree({ [file]: { ...link, uid: 12345 } }, resolved), 1001), false);
  assert.equal(updater.trustedPosixPath(file, tree({}, () => { throw missing(); }), 1001), false);
});

// User-private group rule: a group-writable element is trusted only when its gid is the
// user's primary gid and that group is private to the user (/etc/group and /etc/passwd).
const UPG = { uid: 1001, gid: 1001, name: 'tester' };
const MiB = 1024 * 1024;
// The probe has spawnSync's interface so Linux policy runs on macOS too.
function cleanAclProbe(command, args) {
  return { status: 0, stdout: args[0] === '--version' ? 'ls (GNU coreutils) 9.5\n' : 'drwxrwxr-x 2 tester tester 4096 Dec 18 12:00 Apps\n' };
}
function upgIdentity({ group = 'tester:x:1001:\n', passwd = 'tester:x:1001:1001:Tester:/home/tester:/bin/sh\n', counts, aclProbe = cleanAclProbe } = {}) {
  return { ...UPG, aclProbe, readFile(file) {
    if (counts) counts[file] = (counts[file] || 0) + 1;
    if (file === '/etc/group') { if (group instanceof Error) throw group; return group; }
    if (file === '/etc/passwd') { if (passwd instanceof Error) throw passwd; return passwd; }
    throw new Error('unexpected read ' + file);
  } };
}
function upgTree(mode = 0o775, gid = 1001) {
  const file = '/home/tester/Apps/myflames.AppImage';
  return { file, fileSystem: tree({
    '/home/tester/Apps': { mode, gid, uid: 1001 },
    [file]: { mode: mode, gid, uid: 1001, isDirectory: () => false, isFile: () => true },
  }) };
}
const upgVerdict = (options = {}, { mode, gid, platform = 'linux' } = {}) => {
  const { file, fileSystem } = upgTree(mode, gid);
  return updater.trustedPosixPath(file, fileSystem, 1001, upgIdentity(options), platform);
};

test('private group: a second member in /etc/group refuses', posix, () => {
  assert.equal(upgVerdict({ group: 'tester:x:1001:bob\n' }), false);
  assert.equal(upgVerdict({ group: 'tester:x:1001:tester,bob\n' }), false);
});

test('private group: the member list is empty or exactly the user, never padded', posix, () => {
  assert.equal(upgVerdict({ group: 'tester:x:1001:tester\n' }), true);
  assert.equal(upgVerdict({ group: 'tester:x:1001:\n' }), true);
  assert.equal(upgVerdict({ group: 'tester:x:1001:tester,,\n' }), false);
  assert.equal(upgVerdict({ group: 'tester:x:1001:,tester\n' }), false);
});

test('private group: the default reader stops at 4 MiB + 1 byte, even if the file grows', posix, () => {
  const { file, fileSystem } = upgTree();
  let requested = 0, opened = 0, closed = 0;
  const reader = {
    ...fileSystem,
    openSync() { opened += 1; return 7; },
    closeSync() { closed += 1; },
    statSync() { return { size: 10 }; }, // claims small; the content is not
    readSync(fd, buffer, offset, length) { requested += length; buffer.fill(0x61, offset, offset + length); return length; },
  };
  assert.equal(updater.trustedPosixPath(file, reader, 1001, { ...UPG }, 'linux'), false);
  assert.ok(requested <= 4 * MiB + 1, 'read at most 4 MiB + 1 byte, got ' + requested);
  assert.equal(opened, closed);
});

test('private group: a second passwd user with that primary gid refuses', posix, () => {
  const passwd = 'tester:x:1001:1001::/home/tester:/bin/sh\nbob:x:1002:1001::/home/bob:/bin/sh\n';
  assert.equal(upgVerdict({ passwd }), false);
});

test('private group: a gid missing from /etc/group refuses', posix, () => {
  assert.equal(upgVerdict({ group: 'devs:x:1002:\nother:x:1003:\n' }), false);
  assert.equal(upgVerdict({ group: '' }), false);
});

test('private group: a group name different from the user name refuses', posix, () => {
  assert.equal(upgVerdict({ group: 'devs:x:1001:\n' }), false);
  assert.equal(upgVerdict({ group: 'devs:x:1001:tester\n' }), false);
});

test('private group: world write refuses even with a private group', posix, () => {
  assert.equal(upgVerdict({}, { mode: 0o777 }), false);
  assert.equal(upgVerdict({}, { mode: 0o772 }), false);
  assert.equal(upgVerdict({}, { mode: 0o757 }), false);
});

test('private group: a gid other than the primary gid refuses', posix, () => {
  assert.equal(upgVerdict({ group: 'tester:x:1001:\ndevs:x:1002:\n' }, { gid: 1002 }), false);
  assert.equal(upgVerdict({}, { gid: null }), false);
});

test('private group: account files over 4 MiB or unreadable refuse', posix, () => {
  const padding = '#' + 'x'.repeat(4 * MiB) + '\n';
  assert.equal(upgVerdict({ group: padding + 'tester:x:1001:\n' }), false);
  assert.equal(upgVerdict({ passwd: padding + 'tester:x:1001:1001::/h:/bin/sh\n' }), false);
  assert.equal(upgVerdict({ group: Object.assign(new Error('denied'), { code: 'EACCES' }) }), false);
  assert.equal(upgVerdict({ passwd: Object.assign(new Error('denied'), { code: 'ENOENT' }) }), false);
  // Without an injected reader the real file system is read; a tree without statSync refuses.
  const { file, fileSystem } = upgTree();
  assert.equal(updater.trustedPosixPath(file, fileSystem, 1001, { ...UPG }, 'linux'), false);
});

test('private group: the rule is off on darwin and win32', posix, () => {
  assert.equal(upgVerdict({}, { platform: 'linux' }), true);
  assert.equal(upgVerdict({}, { platform: 'darwin' }), false);
  assert.equal(upgVerdict({}, { platform: 'win32' }), false);
});

test('private group: a 0775 folder and file of a private group are trusted', posix, () => {
  assert.equal(upgVerdict({}), true);
  assert.equal(upgVerdict({ group: 'tester:x:1001:tester\n' }), true);
  assert.equal(upgVerdict({ group: '# note\nmalformed\nx:x:abc:\ndevs:x:1002:bob\ntester:x:1001:\n',
    passwd: '#c\nbad line\nroot:x:0:0::/root:/bin/sh\nbob:x:1002:1002::/h:/bin/sh\ntester:x:1001:1001::/h:/bin/sh\n' }), true);
  // Only the group-write bit is excused: ownership still counts and a foreign owner refuses.
  const { file } = upgTree();
  const foreign = tree({ '/home/tester/Apps': { mode: 0o775, gid: 1001, uid: 12345 } });
  assert.equal(updater.trustedPosixPath(file, foreign, 1001, upgIdentity(), 'linux'), false);
  // A directory that is group-writable but owned by root with another gid stays refused.
  const rootGroup = tree({ '/home/tester/Apps': { mode: 0o775, gid: 0, uid: 0 } });
  assert.equal(updater.trustedPosixPath(file, rootGroup, 1001, upgIdentity(), 'linux'), false);
});

test('private group: the verdict is computed once per call, not once per element', posix, () => {
  const counts = {};
  const { file, fileSystem } = upgTree();
  assert.equal(updater.trustedPosixPath(file, fileSystem, 1001, upgIdentity({ counts }), 'linux'), true);
  assert.deepEqual(counts, { '/etc/group': 1, '/etc/passwd': 1 });
  // No group-writable element, no read at all.
  const none = {};
  const plain = tree({}, file => file);
  assert.equal(updater.trustedPosixPath(file, plain, 1001, upgIdentity({ counts: none }), 'linux'), true);
  assert.deepEqual(none, {});
});

// Revision 2 regressions, using local account data and an injected ACL probe.
for (const file of ['group', 'passwd']) {
  for (const prefix of ['+', '-']) {
    test(`private group R2-a: ${prefix} compat entry in ${file} refuses`, posix, () => {
      const base = file === 'group' ? 'tester:x:1001:\n' : 'tester:x:1001:1001::/home/tester:/bin/sh\n';
      assert.equal(upgVerdict({ [file]: base + prefix + 'remote::::::\n' }), false);
    });
  }
}

test('private group R2-b: every matching group has exactly four fields and a name', posix, () => {
  for (const invalid of ['tester:x:1001::extra', ':x:1001:', 'tester:x:1001']) {
    assert.equal(upgVerdict({ group: 'tester:x:1001:\n' + invalid + '\n' }), false, invalid);
  }
});

test('private group R2-c: the exact local passwd entry must exist', posix, () => {
  for (const passwd of ['', 'root:x:0:0::/root:/bin/sh\n', 'tester:x:1001:1001\n',
    'tester:x:1001:1001::/home/tester:/bin/sh:extra\n',
    'tester:x:1001:1001::/home/tester:/bin/sh\nalias:x:1001:1001::/home/tester:/bin/sh\n']) {
    assert.equal(upgVerdict({ passwd }), false, passwd);
  }
});

test('private group R2-d: twenty-digit gids and uids cannot alias the current user', posix, () => {
  const long = '00000000000000001001';
  assert.equal(upgVerdict({ group: `tester:x:${long}:\n` }), false);
  assert.equal(upgVerdict({ passwd: `tester:x:1001:${long}::/h:/bin/sh\n` }), false);
  assert.equal(upgVerdict({ passwd: `tester:x:${long}:1001::/h:/bin/sh\n` }), false);
  assert.equal(upgVerdict({ group: 'tester:x:0000001001:\n', passwd: 'tester:x:0000001001:0000001001::/h:/bin/sh\n' }), true);
});

test('private group R2-e: ACL markers, unknown output, non-GNU ls and probe failures refuse', posix, () => {
  for (const mode of ['drwxrwxr-x+', 'drwxrwxr-x?', 'garbage', 'drwxrwxr-x..', '']) {
    const aclProbe = (command, args) => args[0] === '--version' ? cleanAclProbe(command, args) : { status: 0, stdout: mode + ' rest\n' };
    assert.equal(upgVerdict({ aclProbe }), false, mode);
  }
  for (const response of [{ status: 0, stdout: 'BSD ls\n(GNU coreutils)\n' },
    { status: 1, stdout: 'ls (GNU coreutils)\n' },
    { status: null, error: new Error('spawn failed') }]) {
    assert.equal(upgVerdict({ aclProbe: () => response }), false);
  }
  assert.equal(upgVerdict({ aclProbe() { throw new Error('spawn failed'); } }), false);
  assert.equal(upgVerdict({ aclProbe: (command, args) => args[0] === '--version' ? cleanAclProbe(command, args) :
    { status: 1, stdout: 'drwxrwxr-x rest\n' } }), false);
});

test('private group R2-e: SELinux marker accepted, fixed command/env, version cached per probe', posix, () => {
  let versions = 0, elements = 0;
  const aclProbe = (command, args, options) => {
    assert.equal(command, '/bin/ls');
    assert.deepEqual(options.env, { LC_ALL: 'C', PATH: '/usr/bin:/bin' });
    assert.equal(options.shell, false);
    if (args[0] === '--version') { versions += 1; assert.deepEqual(args, ['--version']); }
    else { elements += 1; assert.deepEqual(args.slice(0, 2), ['-ld', '--']); assert.ok(args[2].startsWith('/home/tester/Apps')); }
    return { status: 0, stdout: args[0] === '--version' ? 'ls (GNU coreutils) 9.5\n' : 'drwxrwxr-x. rest\n' };
  };
  assert.equal(upgVerdict({ aclProbe }), true);
  assert.equal(upgVerdict({ aclProbe }), true);
  assert.equal(versions, 1);
  assert.equal(elements, 4, 'each group-writable element gets its own ACL check');
});

test('private group R2-e: accounts and ACL probe run only on the Linux primary-gid slow path', posix, () => {
  for (const options of [{ mode: 0o755 }, { mode: 0o777 }, { gid: 1002 },
    { platform: 'darwin' }, { platform: 'win32' }]) {
    const counts = {};
    let probes = 0;
    upgVerdict({ counts, aclProbe() { probes += 1; throw new Error('unexpected probe'); } }, options);
    assert.deepEqual(counts, {}, JSON.stringify(options));
    assert.equal(probes, 0);
  }
});

function linkTree(entries) {
  return { ...tree(entries), readlinkSync(file) {
    if (!entries[file] || !entries[file].target) throw missing();
    return entries[file].target;
  } };
}
const symlink = (target, uid = 1001) => ({ target, uid, mode: 0o777, isSymbolicLink: () => true });

test('Linux R2-g: every intermediate symlink target ancestry and owner is checked', posix, () => {
  const final = '/safe/app';
  for (const first of ['/entry', '/entry/app']) {
    const entries = first === '/entry' ? { '/entry': symlink('/shared/hop'), '/shared/hop': symlink(final) } :
      { '/entry': symlink('/shared/hop'), '/shared/hop': symlink('/safe') };
    const fileSystem = linkTree({ ...entries, '/shared': { mode: 0o777 } });
    fileSystem.realpathSync = () => final;
    assert.equal(updater.trustedPosixPath(final, fileSystem, 1001, undefined, 'linux'), true);
    assert.equal(updater.trustedPosixPath(first, fileSystem, 1001, undefined, 'linux'), false);
  }
  assert.equal(updater.trustedPosixPath('/entry', linkTree({ '/entry': symlink('/hop'), '/hop': symlink(final, 12345) }), 1001, undefined, 'linux'), false);
  assert.equal(updater.trustedPosixPath('/entry', linkTree({ '/entry': symlink('/safe/../shared/../safe/app'), '/shared': { mode: 0o777 } }), 1001, undefined, 'linux'), false);
  assert.equal(updater.trustedPosixPath('/entry', linkTree({ '/entry': symlink('safe/next'), '/safe/next': symlink('../safe/app') }), 1001, undefined, 'linux'), true);
});

test('Linux R2-g: exactly forty links work, a forty-first link and loops stop', posix, () => {
  for (const count of [40, 41]) {
    const entries = {};
    for (let i = 0; i < count; i += 1) entries['/link' + i] = symlink(i + 1 === count ? '/safe/app' : '/link' + (i + 1));
    const fileSystem = linkTree(entries);
    let reads = 0;
    const read = fileSystem.readlinkSync;
    fileSystem.readlinkSync = file => { reads += 1; return read(file); };
    assert.equal(updater.trustedPosixPath('/link0', fileSystem, 1001, undefined, 'linux'), count === 40);
    assert.equal(reads, 40);
  }
  let reads = 0;
  const loop = linkTree({ '/loop': symlink('/loop') });
  loop.readlinkSync = () => { reads += 1; if (reads > 40) throw new Error('hop limit exceeded'); return '/loop'; };
  assert.equal(updater.trustedPosixPath('/loop', loop, 1001, undefined, 'linux'), false);
  assert.equal(reads, 40);
});

test('Linux XDG storage falls back for writable or foreign ancestors and keeps trusted paths', posix, () => {
  const config = '/home/user/.config/myflames-desktop';
  const base = { platform: 'linux', dataDirectory: config, folder: 'myflames-desktop',
    xdgDataHome: '/srv/shared/data', home: '/home/user' };
  for (const bad of [{ mode: 0o777 }, { uid: 12345 }]) {
    const fileSystem = tree({ '/srv/shared': bad });
    assert.equal(updater.machineDataRoot({ ...base, fileSystem }), '/home/user/.local/share/myflames-desktop');
  }
  assert.equal(updater.machineDataRoot({ ...base, fileSystem: tree() }), '/srv/shared/data/myflames-desktop');
  // Missing descendants are allowed only when the existing ancestry is trusted.
  const entries = { '/srv/shared/data/myflames-desktop': missing(), '/srv/shared/data': missing() };
  assert.equal(updater.machineDataRoot({ ...base, fileSystem: tree(entries) }), '/srv/shared/data/myflames-desktop');
  const linked = tree({ '/untrusted': { mode: 0o777 } }, file => file.replace('/srv/shared', '/untrusted'));
  assert.equal(updater.machineDataRoot({ ...base, fileSystem: linked }), '/home/user/.local/share/myflames-desktop');
  // A pre-existing application folder is checked too, not just XDG_DATA_HOME.
  assert.equal(updater.machineDataRoot({ ...base, fileSystem: tree({ '/srv/shared/data/myflames-desktop': { mode: 0o775 } }) }),
    '/home/user/.local/share/myflames-desktop');
});

test('unsafe XDG and home fallback refuse Linux updates through unsupportedReason', posix, () => {
  const fileSystem = tree({ '/srv': { mode: 0o777 }, '/home': { uid: 12345 } });
  const dataDirectory = '/home/user/.config/myflames-desktop';
  const machineDirectory = updater.machineDataRoot({ platform: 'linux', dataDirectory, folder: 'myflames-desktop',
    xdgDataHome: '/srv/data', home: '/home/user', fileSystem });
  assert.equal(machineDirectory, dataDirectory);
  const machineLocal = updater.machineFolderLocal({ platform: 'linux', machineDirectory, dataDirectory, fileSystem });
  assert.equal(machineLocal, false);
  assert.match(updater.unsupportedReason({ platform: 'linux', packaged: true, installKind: 'appimage', machineLocal }),
    /data folder other users can change.*private data folder/);
  assert.equal(updater.machineFolderLocal({ platform: 'linux', machineDirectory, dataDirectory, fileSystem: tree() }), true);
});

function fixture() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-linux-trust-')));
  const dir = path.join(root, 'Applications'), updates = path.join(root, 'updates'), appdir = path.join(root, 'mount');
  for (const directory of [dir, updates, appdir]) fs.mkdirSync(directory, { mode: 0o700 });
  const file = path.join(dir, 'myflames.AppImage'), execPath = path.join(appdir, 'myflames');
  fs.writeFileSync(file, 'old', { mode: 0o755 });
  fs.writeFileSync(execPath, 'running app', { mode: 0o755 });
  const bytes = Buffer.from('new app');
  const name = 'myflames-3.4.0-linux-x64.AppImage';
  fs.writeFileSync(path.join(updates, name), bytes, { mode: 0o600 });
  fs.writeFileSync(path.join(updates, updater.MANIFEST), JSON.stringify({ schema_version: 'staged-update-1.0',
    version: '3.4.0', platform: 'linux', file: name, size: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex') }), { mode: 0o600 });
  const env = { APPIMAGE: file, APPDIR: appdir };
  return { root, dir, file, updates, execPath, env,
    options: { folder: updates, currentVersion: '3.3.3', version: '3.4.0', env, execPath } };
}

test('AppImage replacement refuses writable folders and foreign ancestors without rename', posix, () => {
  const target = fixture();
  for (const [element, bad] of [[target.dir, { mode: 0o777 }], [target.root, { uid: 12345 }]]) {
    let renames = 0;
    const fileSystem = { ...fs, lstatSync(file) {
      const info = fs.lstatSync(file);
      return file === element ? Object.assign(info, bad.mode === undefined ? bad : { ...bad, mode: (info.mode & ~0o7777) | bad.mode }) : info;
    }, renameSync() { renames += 1; } };
    assert.throws(() => updater.replaceAppImage({ ...target.options, fileSystem }), { message: untrustedImage });
    assert.equal(renames, 0);
    assert.equal(fs.readFileSync(target.file, 'utf8'), 'old');
  }
  const sticky = { ...fs, lstatSync(file) {
    const info = fs.lstatSync(file);
    return file === target.root ? Object.assign(info, { uid: 0, mode: (info.mode & ~0o7777) | 0o1777 }) : info;
  } };
  assert.equal(updater.replaceAppImage({ ...target.options, fileSystem: sticky }).file, target.file);
  assert.equal(fs.readFileSync(target.file, 'utf8'), 'new app');
});

test('AppImage replacement rechecks ancestry and temporary identity before rename', posix, () => {
  for (const change of ['ancestor', 'temporary']) {
    const target = fixture();
    let changed = false, renames = 0;
    const fileSystem = { ...fs,
      fchmodSync(fd, mode) { fs.fchmodSync(fd, mode); changed = true; },
      lstatSync(file) {
        const info = fs.lstatSync(file);
        if (changed && change === 'ancestor' && file === target.root) info.mode = 0o777;
        if (changed && change === 'temporary' && file.endsWith('.part')) info.ino += 1;
        return info;
      }, renameSync() { renames += 1; } };
    assert.throws(() => updater.replaceAppImage({ ...target.options, fileSystem }),
      change === 'ancestor' ? { message: untrustedImage } : /update changed while/);
    assert.equal(renames, 0);
    assert.equal(fs.readFileSync(target.file, 'utf8'), 'old');
  }
});

test('AppImage target rejects inherited APPIMAGE outside APPDIR and missing APPDIR', posix, () => {
  const target = fixture();
  assert.throws(() => updater.appImageTarget(target.env, fs, '/opt/myflames/myflames'), /APPDIR does not contain/);
  assert.throws(() => updater.appImageTarget({ APPIMAGE: target.file }, fs, target.execPath), /APPDIR does not contain/);
  assert.equal(updater.appImageTarget(target.env, fs, target.execPath).file, target.file);
  const fileSystem = { ...fs, renameSync() { assert.fail('must never replace an unrelated AppImage'); } };
  assert.throws(() => updater.replaceAppImage({ ...target.options, execPath: '/opt/myflames/myflames', fileSystem }), /APPDIR does not contain/);
});

// A spawned child as Node reports it: 'spawn' after a start, 'error' (with
// its code) after a failed one, both after spawn() returned.
function fakeChild(errorCode = null) {
  const child = new EventEmitter();
  child.unref = () => { child.unrefed = true; };
  process.nextTick(() => {
    if (errorCode) child.emit('error', Object.assign(new Error('spawn failed'), { code: errorCode }));
    else child.emit('spawn');
  });
  return child;
}

function mainUpdates(target, fileSystem = fs, { install = 'appimage', spawnError = null } = {}) {
  const calls = { spawn: [], errors: [], released: 0, replaced: 0 };
  const api = vm.runInNewContext(`
    let preparedUpdate = { version: '3.4.0', relaunch: false }, quitting = false, fatal = false;
    const linuxInstall = ${JSON.stringify(install)}, windowsStore = false, machineDirectory = null, dataDirectory = null;
    ${main.slice(main.indexOf('function bundleWritable()'), main.indexOf('function fail(error)'))}
    ({ restartToUpdate, replaceAppImageOnQuit, installOnQuit, updateSupport })`, {
    process: { platform: 'linux', env: target.env, execPath: target.execPath }, fs: fileSystem, path, Error,
    updatesDirectory: target.updates,
    dialog: { showErrorBox(title, message) { calls.errors.push(message); } },
    app: { isPackaged: true, getVersion: () => '3.3.3', quit() {}, releaseSingleInstanceLock() { calls.released += 1; } },
    updater: { ...updater, machineFolderLocal: () => true, replaceAppImage(options) {
      assert.equal(options.execPath, target.execPath);
      calls.replaced += 1;
      return updater.replaceAppImage({ ...options, env: target.env, fileSystem });
    }, launchAppImage(file) {
      return updater.launchAppImage(file, (...args) => { calls.spawn.push(args); return fakeChild(spawnError); }, target.env);
    } },
  });
  return { api, calls };
}

test('Linux relaunch refuses changed dev, ino, links or ancestry after replacement', posix, async () => {
  for (const change of ['dev', 'ino', 'link', 'ancestor', 'none']) {
    const target = fixture();
    let changed = false;
    const fileSystem = { ...fs, lstatSync(file) {
      const info = fs.lstatSync(file);
      if (changed && file === target.file) {
        if (change === 'dev' || change === 'ino') info[change] += 1;
        if (change === 'link') info.isSymbolicLink = () => true;
      }
      if (changed && change === 'ancestor' && file === target.root) info.mode = 0o777;
      return info;
    } };
    const { api, calls } = mainUpdates(target, fileSystem);
    assert.equal((await api.restartToUpdate()).ok, true);
    changed = true;
    await api.replaceAppImageOnQuit();
    assert.equal(calls.spawn.length, change === 'none' ? 1 : 0, change);
    assert.equal(calls.replaced, 1, 'quit does not replace an already installed update');
    assert.equal(calls.errors.length, change === 'none' ? 0 : 1);
    if (change === 'dev' || change === 'ino') assert.match(calls.errors[0], /changed after the update/);
    if (change === 'ancestor') assert.equal(calls.errors[0], untrustedImage);
    if (change === 'none') assert.equal(calls.spawn[0][0], target.file);
  }
});

test('a failed AppImage relaunch is shown before the app exits', posix, async () => {
  // PR #157 review R1: spawn reports a failed start as a later 'error'
  // event, so the quit path waits for 'spawn' or 'error' before app.exit.
  for (const code of ['EACCES', 'EAGAIN']) {
    const target = fixture();
    const { api, calls } = mainUpdates(target, fs, { spawnError: code });
    assert.equal((await api.restartToUpdate()).ok, true);
    await api.installOnQuit();
    assert.equal(calls.spawn.length, 1);
    assert.equal(calls.errors.length, 1);
    assert.equal(calls.errors[0], 'myflames installed the update but could not start it (' + code + '). Open myflames again from ' + target.file);
  }
  assert.match(main, /stopBackend\(\)\.finally\(async \(\) => \{ try \{ await installOnQuit\(\); \} finally \{ app\.exit\(fatal \? 1 : 0\); \} \}\)/,
    'the quit path waits for installOnQuit before it exits');
});

test('launchAppImage settles on spawn, error, a throw or no answer', posix, async () => {
  const file = '/home/me/Applications/myflames.AppImage';
  const started = fakeChild();
  assert.equal(await updater.launchAppImage(file, () => started, {}), started);
  assert.equal(started.unrefed, true);
  started.emit('error', new Error('later'));  // never an uncaught exception after a start
  await assert.rejects(updater.launchAppImage(file, () => fakeChild('ENOENT'), {}),
    { message: 'myflames installed the update but could not start it (ENOENT). Open myflames again from ' + file });
  await assert.rejects(updater.launchAppImage(file, () => { throw Object.assign(new Error('x'), { code: 'EMFILE' }); }, {}),
    /could not start it \(EMFILE\)/);
  const silent = new EventEmitter();
  silent.unref = () => {};
  await assert.rejects(updater.launchAppImage(file, () => silent, {}, 20), /could not start it \(ETIMEDOUT\)/);
  // Only a plain error code is shown.
  await assert.rejects(updater.launchAppImage(file, () => fakeChild('bad code\n'), {}),
    { message: 'myflames installed the update but could not start it. Open myflames again from ' + file });
});

test('deb and rpm copies are sent to the release page, AppImages are not', posix, () => {
  const target = fixture();
  const packaged = mainUpdates(target, fs, { install: 'package' }).api.updateSupport();
  assert.equal(packaged.supported, false);
  assert.equal(packaged.releasePage, true);
  assert.match(packaged.reason, /^Installed from a \.deb or \.rpm package/);
  const image = mainUpdates(target, fs, { install: 'appimage' }).api.updateSupport();
  assert.equal(image.releasePage, false);
});

test('each sandbox-disabling switch refuses Linux startup only', () => {
  const start = main.indexOf('function refuseNoSandbox(');
  const refuse = new Function(main.slice(start, main.indexOf('const NO_SANDBOX_MESSAGE')) + 'return refuseNoSandbox;')();
  for (const switchName of ['no-sandbox', 'disable-gpu-sandbox', 'disable-seccomp-filter-sandbox',
    'disable-namespace-sandbox', 'disable-setuid-sandbox', 'no-zygote-sandbox', 'no-zygote']) {
    const app = { commandLine: { hasSwitch: name => name === switchName } };
    assert.equal(refuse(app, 'linux'), true, switchName);
    assert.equal(refuse(app, 'darwin'), false, switchName);
    assert.equal(refuse(app, 'win32'), false, switchName);
  }
  assert.equal(refuse({ commandLine: { hasSwitch: () => false } }, 'linux'), false);
  assert.ok(main.includes('myflames runs only with the Chromium sandbox; start it without switches that disable it.'));
});
