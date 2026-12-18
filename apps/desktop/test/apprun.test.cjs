'use strict';
// The AppImage launcher (build-resources/linux/AppRun) runs under /bin/sh
// against stub commands on a controlled PATH: no real unshare, zenity or app.
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const script = path.resolve(__dirname, '..', 'build-resources', 'linux', 'AppRun');
const posix = { skip: process.platform === 'win32' };

// A folder with a fake app that prints its arguments, an optional fake unshare
// and symlinks to the few system tools the script uses (never zenity or kdialog).
function lab(t, { unshare = null, stickyRoot = false } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-apprun-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appdir = path.join(root, 'appdir');
  const bin = path.join(root, 'bin');
  fs.mkdirSync(appdir); fs.mkdirSync(bin);
  const marker = path.join(root, 'app-ran');
  fs.writeFileSync(path.join(appdir, 'myflames'),
    `#!/bin/sh\n: > '${marker}'\nprintf '%s\\n' "$@"\n`, { mode: 0o755 });
  if (unshare !== null) {
    fs.writeFileSync(path.join(bin, 'unshare'),
      `#!/bin/sh\nprintf '%s\\n' "$*" >> '${path.join(root, 'unshare-args')}'\nexit ${unshare}\n`, { mode: 0o755 });
  }
  for (const tool of ['tr', 'dirname', 'readlink', 'cat', 'id', 'awk', 'wc']) {
    const found = spawnSync('sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim();
    assert.ok(found, tool + ' is available');
    fs.symlinkSync(found, path.join(bin, tool));
  }
  // Keep real metadata within the fixture; model private ancestors above it.
  // This avoids depending on /tmp's sticky permissions for a persistent profile.
  fs.writeFileSync(path.join(bin, 'stat'), `#!${process.execPath}
const fs = require('node:fs');
if (process.argv[2] !== '-c' || !['%u %a', '%g'].includes(process.argv[3])) process.exit(2);
try {
  const file = process.argv[4], root = ${JSON.stringify(root)};
  const s = fs.lstatSync(file);
  if (file !== root && !file.startsWith(root + '/')) { s.uid = 0; s.mode = 0o755; }
  if (${stickyRoot} && file === root) { s.uid = 0; s.mode = 0o1777; }
  console.log(process.argv[3] === '%g' ? String(s.gid) : s.uid + ' ' + (s.mode & 0o7777).toString(8));
} catch { process.exit(1); }
`, { mode: 0o755 });
  const copy = path.join(appdir, 'AppRun');
  fs.copyFileSync(script, copy);
  const run = (args, env = {}, shell = '/bin/sh') => spawnSync(shell, [copy, ...args], {
    encoding: 'utf8', env: { PATH: bin, APPDIR: appdir, ...env },
  });
  return { root, appdir, bin, marker, run };
}

test('AppRun passes the arguments through unchanged and never adds a sandbox switch', posix, t => {
  const { run, marker } = lab(t, { unshare: 0 });
  const args = ['--probe', 'value with spaces', '', '--flag=a b', '%U'];
  const result = run(args);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, args.join('\n') + '\n');
  assert.doesNotMatch(result.stdout + result.stderr, /no-sandbox/);
  assert.ok(fs.existsSync(marker));
  assert.doesNotMatch(fs.readFileSync(script, 'utf8'), /no-sandbox/);
});

test('AppRun finds its folder from its own location when APPDIR is not set', posix, t => {
  const { root, appdir } = lab(t, { unshare: 0 });
  const copy = path.join(root, 'AppRun');
  fs.copyFileSync(script, copy);
  fs.copyFileSync(path.join(appdir, 'myflames'), path.join(root, 'myflames'));
  fs.chmodSync(path.join(root, 'myflames'), 0o755);
  for (const appdirValue of ['', 'relative/folder']) {
    const result = spawnSync('/bin/sh', [copy, 'one', 'two words'], {
      encoding: 'utf8', env: { PATH: path.join(root, 'bin'), APPDIR: appdirValue },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'one\ntwo words\n');
  }
});

test('AppRun refuses to start when unprivileged user namespaces fail, and says how to fix it', posix, t => {
  const { root, run, marker } = lab(t, { unshare: 1 });
  const appimage = path.join(root, 'myflames-1.2.3-linux-x64.AppImage');
  fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
  const result = run(['--probe'], { APPIMAGE: appimage });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.ok(!fs.existsSync(marker), 'the app never runs');
  assert.equal(fs.readFileSync(path.join(root, 'unshare-args'), 'utf8'), '-Ur true\n');
  const text = result.stderr;
  assert.match(text, /only with the Chromium sandbox/);
  assert.match(text, /restricts unprivileged user namespaces/);
  assert.match(text, /Ubuntu 24\.04/);
  assert.match(text, /\.deb or \.rpm/);
  assert.ok(text.includes('AppImage: ' + appimage));
  assert.match(text, /sudo tee \/etc\/apparmor\.d\/myflames-appimage/);
  assert.match(text, /sudo apparmor_parser -r \/etc\/apparmor\.d\/myflames-appimage/);
  assert.ok(text.includes(`sudo tee /etc/apparmor.d/myflames-appimage <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile myflames-appimage "${appimage}" flags=(unconfined) {
  userns,

  # Site-specific additions and overrides. See local/README for details.
  include if exists <local/myflames-appimage>
}
PROFILE
sudo apparmor_parser -r /etc/apparmor.d/myflames-appimage`), text);
  assert.equal(text.split('\n').filter(line => line === 'PROFILE').length, 1);
  assert.doesNotMatch(text, /no-sandbox/);
});

test('AppRun R2-f: root-owned sticky world-writable ancestry withholds persistent profiles', posix, t => {
  const { root, run } = lab(t, { unshare: 1, stickyRoot: true });
  const appimage = path.join(root, 'myflames.AppImage');
  fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
  const result = run([], { APPIMAGE: appimage });
  assert.equal(result.status, 1);
  assert.doesNotMatch(result.stderr, /^sudo tee |^PROFILE$/m);
  assert.match(result.stderr, /private folder/);
});

// Execute the production function with only its absolute data/probe paths
// redirected into this fixture. No production override of /etc or /bin exists.
function groupLab(t) {
  const { root, bin } = lab(t);
  const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
  const group = path.join(root, 'group'), passwd = path.join(root, 'passwd');
  const probe = path.join(root, 'ls'), calls = path.join(root, 'ls-calls');
  const config = path.join(root, 'probe.json');
  fs.writeFileSync(path.join(bin, 'stat'), '#!/bin/sh\nprintf "1001\\n"\n', { mode: 0o755 });
  // Move the id symlink aside before writing the stub.
  fs.renameSync(path.join(bin, 'id'), path.join(bin, 'id-unused'));
  fs.writeFileSync(path.join(bin, 'id'), '#!/bin/sh\ncase "$1" in -un) printf "tester\\n" ;; *) printf "1001\\n" ;; esac\n', { mode: 0o755 });
  fs.writeFileSync(probe, `#!${process.execPath}
const fs = require('node:fs');
const data = JSON.parse(fs.readFileSync(${JSON.stringify(config)}, 'utf8'));
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify({ args, env: process.env }) + '\\n');
const version = args[0] === '--version';
process.stdout.write(version ? data.version : data.listing);
process.exit(version ? data.versionStatus : data.listingStatus);
`, { mode: 0o755 });
  const source = fs.readFileSync(script, 'utf8');
  const body = source.slice(source.indexOf('private_group()'), source.indexOf('profile_allowed()'))
    .replaceAll('/etc/group', quote(group)).replaceAll('/etc/passwd', quote(passwd)).replaceAll('/bin/ls', quote(probe));
  const copy = path.join(root, 'group-check.sh');
  fs.writeFileSync(copy, body + '\nprivate_group /fixture/element || exit 1\nprivate_group /fixture/second\n');
  const run = (options = {}) => {
    fs.writeFileSync(group, options.group ?? 'tester:x:1001:\n');
    fs.writeFileSync(passwd, options.passwd ?? 'tester:x:1001:1001::/home/tester:/bin/sh\n');
    fs.writeFileSync(calls, '');
    fs.writeFileSync(config, JSON.stringify({ version: 'ls (GNU coreutils) 9.5\n', listing: 'drwxrwxr-x rest\n',
      versionStatus: 0, listingStatus: 0, ...options }));
    return spawnSync('/bin/sh', [copy], { encoding: 'utf8', env: { PATH: bin, INHERITED_SENTINEL: 'must-not-leak' } });
  };
  return { run, probe, calls };
}

for (const file of ['group', 'passwd']) {
  for (const prefix of ['+', '-']) {
    test(`AppRun R2-a: ${prefix} compat entry in ${file} refuses`, posix, t => {
      const { run } = groupLab(t);
      const base = file === 'group' ? 'tester:x:1001:\n' : 'tester:x:1001:1001::/home/tester:/bin/sh\n';
      assert.equal(run({ [file]: base + prefix + 'remote::::::\n' }).status, 1);
    });
  }
}

test('AppRun R2-b: matching group lines require four fields and the user name', posix, t => {
  const { run } = groupLab(t);
  for (const bad of ['tester:x:1001::extra', ':x:1001:', 'tester:x:1001']) {
    assert.equal(run({ group: 'tester:x:1001:\n' + bad + '\n' }).status, 1, bad);
  }
});

test('AppRun R2-c: the exact local passwd entry must exist', posix, t => {
  const { run } = groupLab(t);
  for (const passwd of ['', 'root:x:0:0::/root:/bin/sh\n', 'tester:x:1001:1001\n',
    'tester:x:1001:1001::/home/tester:/bin/sh:extra\n',
    'tester:x:1001:1001::/home/tester:/bin/sh\nalias:x:1001:1001::/home/tester:/bin/sh\n']) {
    assert.equal(run({ passwd }).status, 1, passwd);
  }
});

test('AppRun R2-d: twenty-digit gids and uids refuse, ten digits remain valid', posix, t => {
  const { run } = groupLab(t), long = '00000000000000001001';
  assert.equal(run({ group: `tester:x:${long}:\n` }).status, 1);
  assert.equal(run({ passwd: `tester:x:1001:${long}::/h:/bin/sh\n` }).status, 1);
  assert.equal(run({ passwd: `tester:x:${long}:1001::/h:/bin/sh\n` }).status, 1);
  assert.equal(run({ group: 'tester:x:0000001001:\n', passwd: 'tester:x:0000001001:0000001001::/h:/bin/sh\n' }).status, 0);
});

test('AppRun R2-e: ACL and unknown markers, non-GNU ls, nonzero exits and spawn errors refuse', posix, t => {
  const { run, probe } = groupLab(t);
  for (const listing of ['drwxrwxr-x+ rest\n', 'drwxrwxr-x? rest\n', 'garbage\n', 'drwxrwxr-x.. rest\n', '']) {
    assert.equal(run({ listing }).status, 1, listing);
  }
  for (const options of [{ version: 'BSD ls\n(GNU coreutils)\n' }, { versionStatus: 1 }, { listingStatus: 1 }]) {
    assert.equal(run(options).status, 1);
  }
  fs.renameSync(probe, probe + '-unused');
  assert.equal(run().status, 1, 'missing executable');
});

test('AppRun R2-e: accepts SELinux marker, caches GNU version and isolates ls environment', posix, t => {
  const { run, calls } = groupLab(t);
  const result = run({ listing: 'drwxrwxr-x. rest\n' });
  assert.equal(result.status, 0, result.stderr);
  const records = fs.readFileSync(calls, 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(records.map(item => item.args), [['--version'], ['-ld', '--', '/fixture/element'], ['-ld', '--', '/fixture/second']]);
  // The fake ls is a Node script; on macOS Node's own CoreFoundation start adds
  // __CF_USER_TEXT_ENCODING to its environment, which AppRun did not pass.
  for (const item of records) {
    const { __CF_USER_TEXT_ENCODING: _ignored, ...env } = item.env;
    assert.deepEqual(env, { LC_ALL: 'C', PATH: '/usr/bin:/bin' });
  }
});

test('AppRun withholds profile commands for heredoc breakout, quotes, globs, spaces and controls', posix, t => {
  const { root, run } = lab(t, { unshare: 1 });
  for (const name of ['a\nPROFILE\nsudo id\n#b.AppImage', 'a"b.AppImage', 'a*b.AppImage',
    'a b.AppImage', 'a\r\t\x1bb.AppImage', 'a\u0085\u009bb.AppImage']) {
    const appimage = path.join(root, name);
    fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
    const result = run([], { APPIMAGE: appimage });
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stderr, /^sudo tee /m);
    assert.equal(result.stderr.split('\n').filter(line => line === 'PROFILE').length, 0);
    const displayed = [...Buffer.from(appimage)].map(byte => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '?').join('');
    assert.ok(result.stderr.includes('AppImage: ' + displayed));
    assert.match(result.stderr, /Move or rename.*private folder.*~\/Applications\/myflames.AppImage/);
    assert.match(result.stderr, /1\. Install the \.deb or \.rpm/);
  }
});

// The AppRun rule reads the real /etc/group and /etc/passwd (no override exists), so
// the acceptance case only runs where the test user's primary group is really private.
function privateGroupHere() {
  const out = command => spawnSync(command[0], command.slice(1), { encoding: 'utf8' }).stdout.trim();
  const name = out(['id', '-un']), group = out(['id', '-gn']), gid = out(['id', '-g']), uid = out(['id', '-u']);
  const lines = file => { try { return fs.readFileSync(file, 'utf8').split('\n'); } catch { return []; } };
  if (!name || group !== name) return { private: false, reason: `primary group ${group} differs from user ${name}` };
  const groups = lines('/etc/group').map(line => line.split(':')).filter(f => f.length >= 4 && f[2] === gid);
  if (groups.length !== 1 || groups[0][0] !== name || groups[0][3].split(',').some(m => m && m !== name)) {
    return { private: false, reason: 'the group is not private in /etc/group' };
  }
  if (lines('/etc/passwd').map(line => line.split(':')).some(f => f.length >= 4 && f[3] === gid && f[2] !== uid)) {
    return { private: false, reason: 'another /etc/passwd user has this primary group' };
  }
  return { private: true };
}

test('AppRun accepts group-writable folders and files of a private group and still refuses world write', posix, t => {
  const here = privateGroupHere();
  if (process.platform !== 'linux') { t.skip('the private-group rule is Linux only'); return; }
  if (!here.private) { t.skip('the test user has no private primary group here: ' + here.reason); return; }
  const { root, run } = lab(t, { unshare: 1 });
  const directory = path.join(root, 'images');
  fs.mkdirSync(directory, { mode: 0o700 });
  const appimage = path.join(directory, 'myflames.AppImage');
  fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
  // mkdtemp's folder and its ancestors may be group-writable too; chmod what we own.
  fs.chmodSync(directory, 0o775);
  fs.chmodSync(appimage, 0o775);
  assert.match(run([], { APPIMAGE: appimage }).stderr, /^sudo tee /m);
  fs.chmodSync(directory, 0o777);
  assert.doesNotMatch(run([], { APPIMAGE: appimage }).stderr, /^sudo tee /m);
  fs.chmodSync(directory, 0o775);
  fs.chmodSync(appimage, 0o777);
  assert.doesNotMatch(run([], { APPIMAGE: appimage }).stderr, /^sudo tee /m);
});

test('AppRun withholds profile commands for writable folders, writable files and symlinks', posix, t => {
  const { root, run } = lab(t, { unshare: 1 });
  const directory = path.join(root, 'images');
  fs.mkdirSync(directory, { mode: 0o700 });
  const appimage = path.join(directory, 'myflames.AppImage');
  fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
  const refused = file => {
    const result = run([], { APPIMAGE: file });
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stderr, /^sudo tee |^PROFILE$/m);
    assert.match(result.stderr, /private folder/);
  };
  // World write is refused even when the group is private; group write only when it is not.
  for (const mode of privateGroupHere().private ? [0o777, 0o757] : [0o777, 0o775]) {
    fs.chmodSync(directory, mode);
    refused(appimage);
  }
  fs.chmodSync(directory, 0o700);
  fs.chmodSync(appimage, privateGroupHere().private ? 0o757 : 0o775);
  refused(appimage);
  fs.chmodSync(appimage, 0o755);
  const link = path.join(root, 'link.AppImage');
  fs.symlinkSync(appimage, link);
  refused(link);
  const directoryLink = path.join(root, 'linked');
  fs.symlinkSync(directory, directoryLink);
  refused(path.join(directoryLink, 'myflames.AppImage'));
  assert.match(run([], { APPIMAGE: appimage }).stderr, /^sudo tee /m);
});

test('AppRun refuses profile instructions when stat cannot read the path', posix, t => {
  const { root, bin, run } = lab(t, { unshare: 1 });
  const appimage = path.join(root, 'myflames.AppImage');
  fs.writeFileSync(appimage, 'AppImage');
  fs.renameSync(path.join(bin, 'stat'), path.join(bin, 'stat-unused'));
  fs.writeFileSync(path.join(bin, 'stat'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  assert.doesNotMatch(run([], { APPIMAGE: appimage }).stderr, /^sudo tee /m);
});

test('AppRun ignores an inherited APPDIR and executes the app next to itself', posix, t => {
  const { root, appdir, run } = lab(t, { unshare: 0 });
  const other = path.join(root, 'other');
  fs.mkdirSync(other);
  for (const dir of [appdir, other]) {
    fs.writeFileSync(path.join(dir, 'myflames'), `#!/bin/sh\nprintf '%s\\n' "$0"\n`, { mode: 0o755 });
  }
  const result = run([], { APPDIR: other });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, path.join(appdir, 'myflames') + '\n');
});

test('AppRun trust checks also execute under dash when available', posix, t => {
  const dash = spawnSync('sh', ['-c', 'command -v dash'], { encoding: 'utf8' }).stdout.trim();
  if (!dash) { t.skip('dash is unavailable'); return; }
  const { root, run } = lab(t, { unshare: 1 });
  const appimage = path.join(root, 'myflames.AppImage');
  fs.writeFileSync(appimage, 'AppImage', { mode: 0o755 });
  assert.match(run([], { APPIMAGE: appimage }, dash).stderr, /^sudo tee /m);
  assert.doesNotMatch(run([], { APPIMAGE: appimage + '\nPROFILE' }, dash).stderr, /^sudo tee |^PROFILE$/m);
});

test('AppRun starts the app anyway when unshare is missing', posix, t => {
  const { run, marker } = lab(t);
  const result = run(['--probe']);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '--probe\n');
  assert.ok(fs.existsSync(marker));
});
