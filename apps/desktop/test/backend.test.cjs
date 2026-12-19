'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const path = require('node:path');
const fs = require('node:fs');
const { parseLaunchLine, sameOrigin, externalLink, backendEnvironment, startBackend, BACKEND_READY_TIMEOUT_MS,
  STARTING_NOTICE_DELAY_MS, startingNotice } = require('../backend.cjs');
const url = 'http://127.0.0.1:54321/#launch=' + 'S'.repeat(43);
function fixture() {
  const child = new EventEmitter(); child.pid = 12345;
  child.stdout = new PassThrough(); child.stderr = new PassThrough();
  const calls = [], signals = [];
  return { child, calls, signals, dependencies: {
    platform: 'darwin', spawn: (...args) => { calls.push(args); return child; },
    killGroup: (pid, signal) => { signals.push([pid, signal]); if (signal === 'SIGINT') setImmediate(() => child.emit('exit', 0)); },
  } };
}
const settings = { command: 'python3', args: ['-m', 'myflames', 'ui', '--port', '0', '--no-browser'], cwd: '/repo', env: {}, timeout: 100, grace: 10 };
test('launch parsing refuses alternate hosts, credentials, paths and extra parameters', () => {
  assert.equal(parseLaunchLine('myflames UI: ' + url), url);
  for (const value of [url.replace('127.0.0.1', 'localhost'), url.replace('127.0.0.1', '127.1'), url.replace('127.0.0.1', 'evil.test'), url.replace('54321', '65536'), url.replace('54321', '0'), url.replace('/#', '/secret#'), url + '&other=1', url.replace('http:', 'https:'), url.replace('//', '//user@'), url + ' ', url.replace('S'.repeat(43), 'short')]) {
    assert.equal(parseLaunchLine('myflames UI: ' + value), null);
  }
  assert.equal(parseLaunchLine(url), null);
});
test('navigation compares exact origins; external links require permitted HTTPS hosts', () => {
  assert.equal(sameOrigin('http://127.0.0.1:54321/path', 'http://127.0.0.1:54321'), true);
  for (const value of ['http://127.0.0.1:54322/', 'http://127.0.0.1.evil.test:54321/', 'http://user@127.0.0.1:54321/', 'file:///tmp/x', 'javascript:alert(1)']) assert.equal(sameOrigin(value, 'http://127.0.0.1:54321'), false);
  assert.equal(externalLink('https://dev.mysql.com/downloads/shell/'), 'https://dev.mysql.com/downloads/shell/');
  for (const value of ['https://dev.mysql.com.evil.test/', 'https://user@dev.mysql.com/', 'https://dev.mysql.com:123/', 'http://dev.mysql.com/', 'file:///etc/passwd', 'ms-settings:privacy', 'javascript:alert(1)']) assert.equal(externalLink(value), null);
});
test('Parameters documentation links open only the official manuals', () => {
  // myflames/sysvar_docs.py: the MySQL Reference Manual, MariaDB's documentation, Percona's manuals.
  for (const value of ['https://dev.mysql.com/doc/refman/8.4/en/innodb-parameters.html#sysvar_innodb_buffer_pool_size',
    'https://mariadb.com/docs/server/server-usage/storage-engines/innodb/innodb-system-variables#innodb_buffer_pool_size',
    'https://docs.percona.com/percona-server/8.4/innodb-corrupt-table-action.html#innodb_corrupt_table_action',
    'https://docs.percona.com/percona-xtradb-cluster/8.4/wsrep-system-index.html#pxc_strict_mode'])
    assert.equal(externalLink(value), value);
  for (const value of ['http://docs.percona.com/percona-server/8.4/x.html', 'https://docs.percona.com.evil.test/x',
    'https://user@docs.percona.com/x', 'https://docs.percona.com:8443/x', 'https://percona.com/x', 'https://forums.percona.com/x'])
    assert.equal(externalLink(value), null);
});
test('VillageSQL documentation requires the exact HTTPS host', () => {
  for (const value of ['https://villagesql.com/', 'https://villagesql.com/docs/en/8.4/stable/reference.md#extensions'])
    assert.equal(externalLink(value), value);
  // Empty usernames still allow password-only userinfo in a parsed URL.
  const passwordOnly = ['https://', ':', 'fixture-password', '@', 'villagesql.com', '/docs/'].join('');
  assert.equal(new URL(passwordOnly).username, '');
  assert.notEqual(new URL(passwordOnly).password, '');
  assert.equal(externalLink(passwordOnly), null);
  for (const value of [
    'http://villagesql.com/docs/',
    'ftp://villagesql.com/docs/',
    'https://docs.villagesql.com/docs/',
    'https://www.villagesql.com/docs/',
    'https://villagesql.com.evil.test/docs/',
    'https://villagesql.com@evil.test/docs/',
    'https://user@villagesql.com/docs/',
    'https://user:secret@villagesql.com/docs/',
    'https://villagesql.com./docs/',
    'https://villagesql.com:8443/docs/',
    // U+0456 CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I, not Latin i.
    'https://vіllagesql.com/docs/',
  ]) assert.equal(externalLink(value), null, value);
});
test('Home news links open in the default browser, never in the app window', () => {
  // Headline links from myflames/news.py: the MySQL team's posts and mariadb.org.
  for (const value of ['https://blogs.oracle.com/mysql/troubleshooting-mysql-with-opentelemetry-metrics', 'https://mariadb.org/amazic-joins-mariadb-foundation-as-a-silver-sponsor/'])
    assert.equal(externalLink(value), value);
  for (const value of ['http://blogs.oracle.com/mysql/x', 'https://blogs.oracle.com.evil.test/mysql/x', 'https://user@blogs.oracle.com/mysql/x', 'https://blogs.oracle.com:8443/mysql/x', 'https://www.percona.com/blog/x', 'https://planet.mysql.com.evil.test/'])
    assert.equal(externalLink(value), null);
  // target=_blank reaches the window-open handler: it opens a permitted HTTPS
  // link with the system browser and always denies a new app window; any
  // navigation of the app window away from the workspace origin is cancelled.
  const main = require('node:fs').readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  assert.match(main, /setWindowOpenHandler\(\(\{ url \}\) => \{\s*const safe = externalLink\(url\);\s*if \(safe\) void shell\.openExternal\(safe\)[^\n]*\n\s*return \{ action: 'deny' \};/);
  assert.match(main, /on\('will-navigate', \(event, url\) => \{ if \(!sameOrigin\(url, origin\)\) event\.preventDefault\(\); \}\)/);
  assert.match(main, /on\('will-redirect', \(event, url\) => \{ if \(!sameOrigin\(url, origin\)\) event\.preventDefault\(\); \}\)/);
});
test('Safe updates documentation links open in the default browser', () => {
  // The ⓘ next to Safe updates in the Query editor (SafeUpdatesInfo.tsx).
  const links = ['https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_sql_safe_updates',
    'https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables#sql_safe_updates'];
  for (const value of links) assert.equal(externalLink(value), value);
  // Every link in the source is one of them, so a changed URL cannot be
  // silently refused by the allowlist.
  const source = require('node:fs').readFileSync(path.join(__dirname, '..', '..', 'workspace', 'src', 'SafeUpdatesInfo.tsx'), 'utf8');
  assert.deepEqual([...source.matchAll(/https:\/\/[^"'\s`]+/g)].map((m) => m[0]).sort(), [...links].sort());
  for (const value of ['http://mariadb.com/docs/server/', 'https://mariadb.com.evil.test/docs/', 'https://docs.mariadb.com/', 'https://mariadb.com:8443/docs/'])
    assert.equal(externalLink(value), null);
});
test('backend environment isolates HOME and strips injected paths and credentials', () => {
  const env = backendEnvironment('/desktop', { HOME: '/real', USERPROFILE: '/real', PATH: '/tools', PYTHONPATH: '/evil', MYSQL_PWD: 'secret', MYFLAMES_VAULT_PASSPHRASE: 'secret', MYFLAMES_SECRET_BACKEND: 'keychain' });
  assert.equal(env.HOME, path.join('/desktop', 'backend-home')); assert.equal(env.USERPROFILE, env.HOME);
  assert.equal(env.MYFLAMES_SECRET_BACKEND, 'vault'); assert.equal(env.PATH.split(path.delimiter)[0], '/tools');
  for (const key of ['PYTHONPATH', 'MYSQL_PWD', 'MYFLAMES_VAULT_PASSPHRASE']) assert.equal(env[key], undefined);
});
test('ssh gets the real home and agent socket, kept apart from the isolated HOME', () => {
  const env = backendEnvironment('/desktop', { HOME: '/Users/jane', PATH: '/usr/bin', SSH_AUTH_SOCK: '/private/tmp/com.apple.launchd.x/Listeners' }, 'darwin');
  assert.equal(env.HOME, path.join('/desktop', 'backend-home'));
  assert.equal(env.MYFLAMES_SSH_HOME, '/Users/jane');
  assert.equal(env.MYFLAMES_SSH_AUTH_SOCK, '/private/tmp/com.apple.launchd.x/Listeners');
  // The backend passes these to ssh only; the variable ssh reads is never set for the backend itself.
  assert.equal(env.SSH_AUTH_SOCK, undefined);
  const relative = backendEnvironment('/desktop', { HOME: 'relative', SSH_AUTH_SOCK: 'agent.sock' }, 'linux');
  assert.equal(relative.MYFLAMES_SSH_HOME, undefined);
  assert.equal(relative.MYFLAMES_SSH_AUTH_SOCK, undefined);
  // Windows: the profile folder; the agent is a named pipe and needs no variable.
  const windows = backendEnvironment('C:\\desktop', { USERPROFILE: 'C:\\Users\\jane', SSH_AUTH_SOCK: 'C:\\x' }, 'win32', { readdirSync: () => { throw Object.assign(new Error('missing'), { code: 'ENOENT' }); } });
  assert.equal(windows.MYFLAMES_SSH_HOME, 'C:\\Users\\jane');
  assert.equal(windows.MYFLAMES_SSH_AUTH_SOCK, undefined);
});
test('Windows keeps ProgramData for OpenSSH and still drops keys outside the allowlist', () => {
  const none = { readdirSync: () => { throw new Error('missing'); }, statSync: () => { throw new Error('missing'); } };
  const env = backendEnvironment('C:\\desktop', { PATH: 'C:\\Windows\\System32', USERPROFILE: 'C:\\Users\\jane',
    ProgramData: 'C:\\ProgramData', ALLUSERSPROFILE: 'C:\\ProgramData', APPDATA: 'C:\\Users\\jane\\AppData\\Roaming',
    MYSQL_HOME: 'C:\\evil', PYTHONPATH: 'C:\\evil' }, 'win32', none);
  // Without it Windows OpenSSH exits 255 before it logs anything.
  assert.equal(env.ProgramData, 'C:\\ProgramData');
  for (const key of ['ALLUSERSPROFILE', 'APPDATA', 'MYSQL_HOME', 'PYTHONPATH']) assert.equal(env[key], undefined, key);
  assert.equal(env.USERPROFILE, path.join('C:\\desktop', 'backend-home'));
  assert.equal(backendEnvironment('C:\\desktop', { PATH: 'C:\\x' }, 'win32', none).ProgramData, undefined);
});
test('Windows passes the processor architecture names Python falls back to', () => {
  const none = { readdirSync: () => { throw new Error('missing'); }, statSync: () => { throw new Error('missing'); } };
  const env = backendEnvironment('C:\\desktop', {
    PATH: 'C:\\x', PROCESSOR_ARCHITECTURE: 'x86', PROCESSOR_ARCHITEW6432: 'AMD64', PROCESSOR_IDENTIFIER: 'Intel64 Family 6',
  }, 'win32', none);
  assert.equal(env.PROCESSOR_ARCHITECTURE, 'x86');
  assert.equal(env.PROCESSOR_ARCHITEW6432, 'AMD64');
  assert.equal(env.PROCESSOR_IDENTIFIER, undefined);
  assert.equal(backendEnvironment('C:\\desktop', { PATH: 'C:\\x', PROCESSOR_ARCHITECTURE: 'ARM64' }, 'win32', none)
    .PROCESSOR_ARCHITECTURE, 'ARM64');
  for (const dropped of ['', 'AMD64;calc', 'AMD 64', 'AMD64\n', 'A'.repeat(17), 'C:\\x']) {
    assert.equal(backendEnvironment('C:\\desktop', { PATH: 'C:\\x', PROCESSOR_ARCHITECTURE: dropped }, 'win32', none)
      .PROCESSOR_ARCHITECTURE, undefined, JSON.stringify(dropped));
  }
  assert.equal(backendEnvironment('/desktop', { PATH: '/usr/bin', PROCESSOR_ARCHITECTURE: 'AMD64' }, 'darwin', none)
    .PROCESSOR_ARCHITECTURE, undefined);
});

test('Windows passes ProgramData only as a local drive path', () => {
  const none = { readdirSync: () => { throw new Error('missing'); }, statSync: () => { throw new Error('missing'); } };
  const programData = value => backendEnvironment('C:\\desktop', { PATH: 'C:\\x', ProgramData: value }, 'win32', none).ProgramData;
  for (const kept of ['C:\\ProgramData', 'd:/ProgramData', 'C:\\']) assert.equal(programData(kept), kept, kept);
  // ssh reads its system config there: never a share, a device path, a
  // drive-relative or relative value, or text with control characters.
  for (const dropped of ['\\\\server\\share\\ProgramData', '//server/share/ProgramData', '\\\\?\\C:\\ProgramData',
    '\\\\.\\C:\\ProgramData', '\\\\?\\UNC\\server\\share', 'C:ProgramData', 'ProgramData', '.\\ProgramData',
    '\\ProgramData', '', 'C:\\Program\nData', 'C:\\ProgramData\u0000', 'C:\\ProgramData\u007f']) {
    assert.equal(programData(dropped), undefined, JSON.stringify(dropped));
  }
  // Other platforms never use it; the value passes as before.
  assert.equal(backendEnvironment('/desktop', { ProgramData: 'relative' }, 'linux').ProgramData, 'relative');
});
test('Finder client discovery appends fixed locations without shell execution or duplicate entries', () => {
  const env = backendEnvironment('/desktop', { PATH: '/usr/bin:/opt/homebrew/bin' }, 'darwin');
  assert.equal(env.PATH.split(':')[0], '/usr/bin');
  assert.equal(env.PATH.split(':').filter(value => value === '/opt/homebrew/bin').length, 1);
  assert.ok(env.PATH.split(':').includes('/usr/local/mysql/bin'));
  assert.ok(env.PATH.split(':').includes('/opt/homebrew/opt/mysql-client/bin'));
  assert.ok(backendEnvironment('/desktop', {}, 'darwin').PATH.startsWith('/usr/bin:/bin:'));
  assert.ok(backendEnvironment('/desktop', { HOME: '/Users/jane' }, 'darwin').PATH.split(':')
    .includes('/Users/jane/Library/Application Support/Herd/bin'));
  assert.ok(!backendEnvironment('/desktop', { HOME: 'relative' }, 'darwin').PATH.includes('Herd'));
  // A ':' in HOME must not add a relative entry to PATH.
  const split = backendEnvironment('/desktop', { HOME: '/Users/a:relative' }, 'darwin').PATH.split(':');
  assert.ok(!split.some(entry => entry.includes('Herd')), 'no Herd entry for a HOME with a colon');
  assert.ok(split.every(entry => entry.startsWith('/')), 'every PATH entry stays absolute');
  assert.ok(backendEnvironment('/desktop', {}, 'darwin').PATH.endsWith(':/Applications/MySQLWorkbench.app/Contents/MacOS'));
});
test('Finder client discovery finds keg-only versioned Homebrew clients, newest first', () => {
  const fileSystem = { readdirSync(dir) {
    if (dir === '/opt/homebrew/opt') return ['mysql-client@8.0', 'mysql@8.4', 'mysql-client@8.4', 'mariadb@11.4', 'mysql@10.0-rc', 'node@22'];
    throw new Error('ENOENT');
  } };
  const parts = backendEnvironment('/desktop', { PATH: '/usr/bin' }, 'darwin', fileSystem).PATH.split(':');
  const versioned = parts.filter(value => value.includes('@'));
  assert.deepEqual(versioned, ['/opt/homebrew/opt/mariadb@11.4/bin', '/opt/homebrew/opt/mysql@8.4/bin',
    '/opt/homebrew/opt/mysql-client@8.4/bin', '/opt/homebrew/opt/mysql-client@8.0/bin']);
  assert.ok(parts.indexOf('/opt/homebrew/opt/mysql-client/bin') < parts.indexOf(versioned[0]));
  assert.equal(backendEnvironment('/desktop', { PATH: '/custom' }, 'linux').PATH, '/custom');
});
test('Windows client discovery appends installer folders after PATH, newest first', () => {
  // A fake file system, so this runs on any OS: Program Files as the installers leave it.
  const dirs = new Set([
    'C:\\Program Files\\MySQL\\MySQL Server 8.0\\bin', 'C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin',
    'C:\\Program Files\\MySQL\\MySQL Shell 8.4\\bin', 'C:\\Program Files\\MariaDB 11.8\\bin',
    'C:\\Program Files\\MariaDB 10.11\\bin', 'C:\\Program Files (x86)\\MySQL\\MySQL Server 5.7\\bin',
  ]);
  const listing = {
    'C:\\Program Files\\MySQL': ['MySQL Server 8.0', 'MySQL Server 8.4', 'MySQL Shell 8.4', 'MySQL Workbench 8.0', 'MySQL Server 9.1'],
    'C:\\Program Files': ['MariaDB 10.11', 'MariaDB 11.8', 'MySQL', 'Git'],
    'C:\\Program Files (x86)\\MySQL': ['MySQL Server 5.7'],
  };
  // Like Windows, the fake compares paths without case.
  const lowerDirs = new Set([...dirs].map(dir => dir.toLowerCase()));
  const lowerListing = Object.fromEntries(Object.entries(listing).map(([dir, names]) => [dir.toLowerCase(), names]));
  const fileSystem = {
    readdirSync: dir => { const names = lowerListing[dir.toLowerCase()]; if (!names) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); return names; },
    statSync: dir => { if (!lowerDirs.has(dir.toLowerCase())) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); return { isDirectory: () => true }; },
  };
  const inherited = { Path: 'C:\\Windows\\System32;C:\\tools\\mysql\\bin', ProgramFiles: 'C:\\Program Files',
    'ProgramFiles(x86)': 'C:\\Program Files (x86)', ProgramW6432: 'C:\\Program Files' };
  const env = backendEnvironment('C:\\desktop', { ...inherited, PATH: inherited.Path }, 'win32', fileSystem);
  assert.deepEqual(env.PATH.split(';'), [
    'C:\\Windows\\System32', 'C:\\tools\\mysql\\bin',
    'C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin', 'C:\\Program Files\\MySQL\\MySQL Server 8.0\\bin',
    'C:\\Program Files (x86)\\MySQL\\MySQL Server 5.7\\bin',
    'C:\\Program Files\\MariaDB 11.8\\bin', 'C:\\Program Files\\MariaDB 10.11\\bin',
    'C:\\Program Files\\MySQL\\MySQL Shell 8.4\\bin',
  ]);
  // Environment names are case-insensitive on Windows; nothing installed leaves PATH alone.
  const lower = backendEnvironment('C:\\desktop', { PATH: 'C:\\x', programfiles: 'C:\\Program Files' }, 'win32', fileSystem);
  assert.ok(lower.PATH.split(';').includes('C:\\Program Files\\MariaDB 11.8\\bin'));
  const none = { readdirSync: () => { throw new Error('missing'); }, statSync: () => { throw new Error('missing'); } };
  assert.equal(backendEnvironment('C:\\desktop', { PATH: 'C:\\x', ProgramFiles: 'C:\\Program Files' }, 'win32', none).PATH, 'C:\\x');
  // A folder already on PATH, in any case or with a trailing backslash, is not added twice.
  const dup = backendEnvironment('C:\\desktop', { PATH: 'c:\\program files\\mariadb 11.8\\bin\\', ProgramFiles: 'C:\\Program Files',
    ProgramW6432: 'C:\\PROGRAM FILES' }, 'win32', fileSystem);
  assert.equal(dup.PATH.split(';').filter(value => value.toLowerCase().startsWith('c:\\program files\\mariadb 11.8')).length, 1);
  assert.ok(dup.PATH.startsWith('c:\\program files\\mariadb 11.8\\bin\\;'));
});
test('Windows client discovery falls back to the mysql.exe bundled with MySQL Workbench, last', () => {
  // A server with only Workbench installed: mysql.exe sits in the Workbench folder itself, not in bin.
  const files = new Set(['c:\\program files\\mysql\\mysql workbench 8.0 ce\\mysql.exe']);
  const fileSystem = {
    readdirSync: dir => {
      if (dir.toLowerCase() === 'c:\\program files\\mysql') return ['MySQL Workbench 8.0 CE', 'MySQL Workbench 6.3 CE', 'MySQL Server 8.4'];
      throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    },
    statSync: file => {
      if (file.toLowerCase() === 'c:\\program files\\mysql\\mysql server 8.4\\bin') return { isDirectory: () => true, isFile: () => false };
      if (files.has(file.toLowerCase())) return { isDirectory: () => false, isFile: () => true };
      throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    },
  };
  const env = backendEnvironment('C:\\desktop', { PATH: 'C:\\Windows\\System32', ProgramFiles: 'C:\\Program Files' }, 'win32', fileSystem);
  // Server first; Workbench 6.3 CE has no mysql.exe here, so it is not added.
  assert.deepEqual(env.PATH.split(';'), ['C:\\Windows\\System32', 'C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin',
    'C:\\Program Files\\MySQL\\MySQL Workbench 8.0 CE']);
});
test('macOS: the bundled MySQL client is searched last, after PATH and every installed client folder', () => {
  const resources = '/Applications/myflames.app/Contents/Resources';
  const bundled = resources + '/mysql-client/bin';
  const fileSystem = { readdirSync(dir) {
    if (dir === '/opt/homebrew/opt') return ['mysql-client@8.4', 'mariadb@11.4'];
    throw new Error('ENOENT');
  } };
  const env = backendEnvironment('/desktop', { HOME: '/Users/jane', PATH: '/usr/bin:/opt/homebrew/bin' }, 'darwin', fileSystem, resources);
  const parts = env.PATH.split(':');
  assert.equal(parts.at(-1), bundled);
  assert.equal(parts.filter(value => value === bundled).length, 1);
  assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, bundled);
  // Inherited PATH, the standard folders, keg-only Homebrew, Herd and Workbench (PR #16) all come first.
  for (const installed of ['/usr/bin', '/opt/homebrew/bin', '/usr/local/mysql/bin', '/opt/homebrew/opt/mysql-client/bin',
    '/opt/homebrew/opt/mariadb@11.4/bin', '/opt/homebrew/opt/mysql-client@8.4/bin',
    '/Users/jane/Library/Application Support/Herd/bin', '/Applications/MySQLWorkbench.app/Contents/MacOS']) {
    assert.ok(parts.indexOf(installed) >= 0 && parts.indexOf(installed) < parts.indexOf(bundled), installed);
  }
  assert.equal(parts.at(-2), '/Applications/MySQLWorkbench.app/Contents/MacOS');
  // Already on the inherited PATH: moved to the end, never searched earlier.
  for (const alias of [bundled, bundled + '/', bundled + '//', resources + '/mysql-client/./bin']) {
    const moved = backendEnvironment('/desktop', { PATH: alias + ':/usr/bin' }, 'darwin', fileSystem, resources).PATH.split(':');
    assert.equal(moved[0], '/usr/bin', alias);
    assert.equal(moved.at(-1), bundled);
    assert.equal(moved.filter(value => value.startsWith(resources)).length, 1, alias);
  }
});
test('the bundled client is added only for a packaged app with an absolute resources folder', () => {
  for (const env of [backendEnvironment('/desktop', { PATH: '/usr/bin' }, 'darwin'),
    backendEnvironment('/desktop', { PATH: '/usr/bin' }, 'darwin', fs, null),
    backendEnvironment('/desktop', { PATH: '/usr/bin' }, 'darwin', fs, 'relative/Resources')]) {
    assert.ok(env.PATH.endsWith(':/Applications/MySQLWorkbench.app/Contents/MacOS'));
    assert.ok(!env.PATH.includes('Resources'));
    assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, undefined);
  }
  // A folder name holding the PATH separator cannot go on PATH; the backend still gets it by name.
  const colon = backendEnvironment('/desktop', { PATH: '/usr/bin' }, 'darwin', fs, '/Users/jane/a:b/myflames.app/Contents/Resources');
  assert.ok(!colon.PATH.includes('a:b'));
  assert.equal(colon.MYFLAMES_BUNDLED_CLIENT_DIR, '/Users/jane/a:b/myflames.app/Contents/Resources/mysql-client/bin');
});
test('Linux: the bundled MySQL client is searched last, after PATH, with POSIX paths and no duplicate aliases', () => {
  for (const resources of ['/opt/myflames/resources', '/tmp/.mount_myflames/usr/lib/myflames/resources', '/home/jane/My Apps/resources']) {
    const bundled = resources + '/mysql-client/bin';
    for (const alias of [bundled, bundled + '/', bundled + '//', resources + '/mysql-client/./bin']) {
      const inherited = { PATH: '/custom/bin:' + alias + ':/usr/bin:/custom/bin:' };
      const env = backendEnvironment('/desktop', inherited, 'linux', fs, resources);
      assert.equal(env.PATH, '/custom/bin:/usr/bin:' + bundled);
      assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, bundled);
      assert.equal(inherited.PATH, '/custom/bin:' + alias + ':/usr/bin:/custom/bin:', 'inherited environment is not mutated');
    }
  }
});
test('Linux: a packaged client gets a system PATH fallback without inherited PATH', () => {
  for (const inherited of [{}, { PATH: '' }]) {
    const env = backendEnvironment('/desktop', inherited, 'linux', fs, '/opt/myflames/resources');
    assert.equal(env.PATH, '/usr/bin:/bin:/usr/sbin:/sbin:/opt/myflames/resources/mysql-client/bin');
  }
});
test('Linux: development and invalid resources keep PATH unchanged', () => {
  for (const resources of [undefined, null, '', 'relative/resources', 'C:\\myflames\\resources', 42]) {
    const env = backendEnvironment('/desktop', { PATH: '/custom' }, 'linux', fs, resources);
    assert.equal(env.PATH, '/custom');
    assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, undefined);
  }
  assert.equal(backendEnvironment('/desktop', {}, 'linux').PATH, undefined);
});
test('Linux: resources containing a colon are discoverable without injecting PATH entries', () => {
  const resources = '/home/jane/My:Apps/resources';
  const env = backendEnvironment('/desktop', { PATH: '/usr/bin:/bin' }, 'linux', fs, resources);
  assert.equal(env.PATH, '/usr/bin:/bin');
  assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, resources + '/mysql-client/bin');
});
test('Windows: the bundled MySQL client is searched last, after PATH, the installer folders and Workbench', () => {
  const files = new Set(['c:\\program files\\mysql\\mysql workbench 8.0 ce\\mysql.exe']);
  const fileSystem = {
    readdirSync: dir => {
      if (dir.toLowerCase() === 'c:\\program files\\mysql') return ['MySQL Workbench 8.0 CE', 'MySQL Server 8.4'];
      if (dir.toLowerCase() === 'c:\\program files') return ['MariaDB 11.8', 'MySQL'];
      throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    },
    statSync: file => {
      const lower = file.toLowerCase();
      if (lower === 'c:\\program files\\mysql\\mysql server 8.4\\bin' || lower === 'c:\\program files\\mariadb 11.8\\bin') return { isDirectory: () => true, isFile: () => false };
      if (files.has(lower)) return { isDirectory: () => false, isFile: () => true };
      throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    },
  };
  const resources = 'C:\\Users\\jane\\AppData\\Local\\Programs\\myflames-desktop\\resources';
  const bundled = resources + '\\mysql-client\\bin';
  const env = backendEnvironment('C:\\desktop', { PATH: 'C:\\Windows\\System32;C:\\tools\\mysql\\bin', ProgramFiles: 'C:\\Program Files' }, 'win32', fileSystem, resources);
  assert.deepEqual(env.PATH.split(';'), ['C:\\Windows\\System32', 'C:\\tools\\mysql\\bin',
    'C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin', 'C:\\Program Files\\MariaDB 11.8\\bin',
    'C:\\Program Files\\MySQL\\MySQL Workbench 8.0 CE', bundled]);
  assert.equal(env.MYFLAMES_BUNDLED_CLIENT_DIR, bundled);
  // On the inherited PATH in another case or with a trailing backslash: moved to the end once.
  for (const alias of [bundled.toUpperCase() + '\\', bundled.replace(/\\/g, '/'), bundled.replace(/\\/g, '/') + '/']) {
    const moved = backendEnvironment('C:\\desktop', { PATH: alias + ';C:\\Windows\\System32', ProgramFiles: 'C:\\Program Files' }, 'win32', fileSystem, resources);
    const parts = moved.PATH.split(';');
    assert.equal(parts[0], 'C:\\Windows\\System32', alias);
    assert.equal(parts.at(-1), bundled);
    assert.equal(parts.filter(value => value.toLowerCase().includes('myflames-desktop')).length, 1, alias);
  }
});
test('startup tolerates fragmented output and shutdown owns only its child process group', async () => {
  const f = fixture(), ready = startBackend(settings, f.dependencies);
  f.child.stderr.write('Other bounded startup text\nmyflames UI: ' + url.slice(0, 20));
  f.child.stderr.write(url.slice(20) + '\nPress Ctrl+C to stop.\n');
  const backend = await ready;
  assert.equal(backend.url, url);
  assert.equal(f.calls[0][2].detached, true); assert.deepEqual(f.calls[0][2].stdio, ['ignore', 'pipe', 'pipe']);
  await Promise.all([backend.stop(), backend.stop()]);
  assert.deepEqual(f.signals, [[12345, 'SIGINT'], [12345, 'SIGKILL']]);
});
test('startup timeout cleans up and never includes secret output in diagnostics', async () => {
  const f = fixture(), ready = startBackend({ ...settings, timeout: 10 }, f.dependencies);
  f.child.stderr.write('password=private\n');
  await assert.rejects(ready, error => /did not become ready/.test(error.message) && !error.message.includes('private'));
  assert.equal(f.signals[0][0], 12345);
});
test('the default readiness wait outlasts a slow first start and still ends', async t => {
  // A first start after an install can take far longer than 20 s while the
  // system checks the new files; only a backend still starting is waited for.
  assert.equal(BACKEND_READY_TIMEOUT_MS, 120000);
  const { timeout, ...defaults } = settings;
  const settle = promise => { const state = { done: false }; promise.then(() => { state.done = true; }, () => { state.done = true; }); return state; };
  // Bounded turns of the event loop: a regression fails here instead of hanging.
  const turns = async (state, count) => { for (let i = 0; i < count && !state.done; i += 1) await new Promise(resolve => setImmediate(resolve)); };
  let ready;
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const slow = fixture(), slowState = settle(ready = startBackend(defaults, slow.dependencies));
    t.mock.timers.tick(60000);
    await turns(slowState, 5);
    assert.equal(slowState.done, false); assert.deepEqual(slow.signals, []);
    slow.child.stderr.write('myflames UI: ' + url + '\n');
    await turns(slowState, 20);
    assert.equal(slowState.done, true);
    assert.equal((await ready).url, url);
    const hung = fixture(), waiting = startBackend(defaults, hung.dependencies), hungState = settle(waiting);
    t.mock.timers.tick(BACKEND_READY_TIMEOUT_MS - 1);
    await turns(hungState, 5);
    assert.equal(hungState.done, false); assert.deepEqual(hung.signals, []);
    t.mock.timers.tick(1);
    await turns(hungState, 20);
    assert.equal(hungState.done, true, 'the readiness wait ends at BACKEND_READY_TIMEOUT_MS');
    await assert.rejects(waiting, /did not become ready in time/);
    assert.equal(hung.signals[0][0], 12345);
  } finally {
    t.mock.timers.reset();
  }
  await (await ready).stop();
});
test('the starting notice shows on Windows only, after the delay or on a second launch, and closes itself', async () => {
  const fakeTimers = () => {
    const pending = new Map(); let next = 1;
    return { pending, timers: { setTimeout: (fn, ms) => { const id = next++; pending.set(id, { fn, ms }); return id; },
      clearTimeout: id => { pending.delete(id); } },
      fire() { const entries = [...pending.entries()]; pending.clear(); for (const [, entry] of entries) entry.fn(); } };
  };
  const flush = () => new Promise(resolve => setImmediate(resolve));
  assert.equal(STARTING_NOTICE_DELAY_MS, 10000);
  for (const platform of ['darwin', 'linux', 'smoke']) {
    const clock = fakeTimers(), shown = [];
    const notice = startingNotice({ platform, show: signal => { shown.push(signal); return new Promise(() => {}); } }, clock.timers);
    notice.arm(); notice.secondInstance(); clock.fire(); await flush();
    assert.equal(shown.length, 0, platform); assert.equal(clock.pending.size, 0, platform);
  }
  // Windows: the delay opens it once; the end of startup closes it.
  let clock = fakeTimers(), shown = [];
  let notice = startingNotice({ platform: 'win32', show: signal => { shown.push(signal); return new Promise(() => {}); } }, clock.timers);
  notice.arm(); notice.arm();
  assert.equal(clock.pending.size, 1); assert.equal([...clock.pending.values()][0].ms, STARTING_NOTICE_DELAY_MS);
  clock.fire(); await flush();
  assert.equal(shown.length, 1); assert.equal(shown[0].aborted, false);
  notice.secondInstance(); await flush();
  assert.equal(shown.length, 1, 'one notice at a time');
  notice.close();
  assert.equal(shown[0].aborted, true);
  notice.arm(); notice.secondInstance(); clock.fire(); await flush();
  assert.equal(shown.length, 1, 'never again after startup ended');
  // A second launch opens it at once and cancels the delay; once dismissed it can open again.
  clock = fakeTimers(); shown = []; const dismiss = [];
  notice = startingNotice({ platform: 'win32', show: signal => { shown.push(signal); return new Promise(resolve => dismiss.push(resolve)); } }, clock.timers);
  notice.arm(); notice.secondInstance(); await flush();
  assert.equal(shown.length, 1); assert.equal(clock.pending.size, 0);
  dismiss[0]({ response: 0 }); await flush(); await flush();
  notice.secondInstance(); await flush();
  assert.equal(shown.length, 2);
  // Startup that ends before the delay cancels it, and a close in the same turn as an open wins.
  clock = fakeTimers(); shown = [];
  notice = startingNotice({ platform: 'win32', show: signal => { shown.push(signal); return new Promise(() => {}); } }, clock.timers);
  notice.arm(); assert.equal(clock.pending.size, 1);
  notice.close(); assert.equal(clock.pending.size, 0);
  clock.fire(); await flush(); assert.equal(shown.length, 0);
  notice = startingNotice({ platform: 'win32', show: signal => { shown.push(signal); return new Promise(() => {}); } }, clock.timers);
  notice.secondInstance(); notice.close(); await flush();
  assert.equal(shown.length, 0);
  // A failing dialog never throws out of the notice.
  const broken = startingNotice({ platform: 'win32', show: () => { throw new Error('no dialog'); } }, fakeTimers().timers);
  broken.secondInstance(); await flush(); broken.close();
});
test('main.cjs opens the starting notice while launching and closes it when startup ends', () => {
  // A Windows checkout can have CRLF line endings.
  const source = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8').replace(/\r\n/g, '\n');
  assert.match(source, /startingNotice\(\{ platform: smoke \? 'smoke' : process\.platform,/);
  assert.match(source, /app\.on\('second-instance', \(\) => \{ if \(window\) \{[^\n]*\} else starting\.secondInstance\(\); \}\);/);
  const arm = source.indexOf('starting.arm();'), launch = source.indexOf('launching = startBackend({');
  assert.ok(arm >= 0 && launch > arm);
  assert.ok(source.indexOf('backend = await launching;\n  starting.close();') > 0);
  assert.match(source, /function fail\(error\) \{\n  starting\.close\(\);/);
  assert.match(source, /quitting = true;\n    starting\.close\(\);/);
  assert.match(source, /signal \}\) \}\);/);
});
test('spawn failure and early exit produce useful bounded errors', async () => {
  const f = fixture(), ready = startBackend(settings, f.dependencies); f.child.pid = undefined;
  f.child.emit('error', new Error('secret executable path'));
  await assert.rejects(ready, /Check the configured Python executable/);
  const g = fixture(), early = startBackend(settings, g.dependencies);
  g.child.emit('exit', 2);
  await assert.rejects(early, /exit 2/);
});
test('oversized output is rejected and cleaned up', async () => {
  const f = fixture(), ready = startBackend(settings, f.dependencies);
  f.child.stderr.write('x'.repeat(70000)); await assert.rejects(ready, /too much startup output/);
  assert.ok(f.signals.length);
});
test('quit during startup has an immediate owned stop handle', async () => {
  const f = fixture(), ready = startBackend(settings, f.dependencies);
  const rejection = assert.rejects(ready, /stopped before startup/);
  await ready.stop(); await rejection;
});
test('Windows shutdown invokes only the owned process tree once', async () => {
  const f = fixture(), killed = [];
  const ready = startBackend(settings, { ...f.dependencies, platform: 'win32', killTree: async pid => { killed.push(pid); f.child.emit('exit', 0); } });
  f.child.stderr.write('myflames UI: ' + url + '\n'); const backend = await ready;
  await Promise.all([backend.stop(), backend.stop()]);
  assert.deepEqual(killed, [12345]); assert.equal(f.calls[0][2].detached, false);
});
test('Windows tree kill runs taskkill from System32 by absolute path, never by bare name', async () => {
  const { windowsTaskkillPath } = require('../backend.cjs');
  // The launch environment supplies SystemRoot; its name compares without case.
  assert.equal(windowsTaskkillPath({ SystemRoot: 'D:\\WinNT' }), 'D:\\WinNT\\System32\\taskkill.exe');
  assert.equal(windowsTaskkillPath({ SYSTEMROOT: 'D:\\WinNT' }), 'D:\\WinNT\\System32\\taskkill.exe');
  assert.equal(windowsTaskkillPath({ systemroot: 'D:\\WinNT' }), 'D:\\WinNT\\System32\\taskkill.exe');
  if (!process.env.SystemRoot && !process.env.SYSTEMROOT) {
    // Unset (or empty) falls back to the standard system folder.
    assert.equal(windowsTaskkillPath({}), 'C:\\Windows\\System32\\taskkill.exe');
    assert.equal(windowsTaskkillPath({ SystemRoot: '' }), 'C:\\Windows\\System32\\taskkill.exe');
  }
  // The default killTree (no injected one) spawns that absolute path.
  const f = fixture();
  const helper = new EventEmitter();
  helper.kill = () => {};
  const calls = [];
  const spawn = (...args) => { calls.push(args); return calls.length === 1 ? f.child : helper; };
  f.child.kill = () => { setImmediate(() => f.child.emit('exit', 0)); return true; };
  const ready = startBackend({ ...settings, env: { SystemRoot: 'D:\\WinNT' } }, { platform: 'win32', spawn });
  f.child.stderr.write('myflames UI: ' + url + '\n');
  const backend = await ready;
  const stopping = backend.stop();
  setImmediate(() => helper.emit('exit', 0));
  await stopping;
  assert.equal(calls[1][0], 'D:\\WinNT\\System32\\taskkill.exe');
  assert.deepEqual(calls[1][1], ['/PID', '12345', '/T', '/F']);
  assert.equal(calls[1][2].windowsHide, true);
});
test('data paths reject symlinks into the protected CLI store', () => {
  const fs = require('node:fs'), os = require('node:os');
  const { dataPath } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-paths-'));
  try {
    fs.mkdirSync(path.join(directory, '.myflames'));
    fs.symlinkSync(path.join(directory, '.myflames'), path.join(directory, 'alias'), 'junction');
    assert.throws(() => dataPath(path.join(directory, '.myflames'), directory), /separate/);
    assert.throws(() => dataPath(path.join(directory, 'alias', 'new-child'), directory), /separate/);
    // dataPath uses the native realpath, which also expands Windows 8.3 short names.
    assert.equal(dataPath(path.join(directory, 'desktop'), directory), path.join(fs.realpathSync.native(directory), 'desktop'));
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('Windows tree cleanup failure is reported even when direct-child fallback exits', async () => {
  const f = fixture(); f.child.kill = () => { f.child.emit('exit', 0); return true; };
  const ready = startBackend(settings, { ...f.dependencies, platform: 'win32', killTree: async () => { throw new Error('taskkill failed'); } });
  f.child.stderr.write('myflames UI: ' + url + '\n'); const backend = await ready;
  await assert.rejects(backend.stop(), /taskkill failed/);
});
test('Windows shutdown refuses to claim success while the child remains alive', async () => {
  const f = fixture(); f.child.kill = () => false;
  const ready = startBackend(settings, { ...f.dependencies, platform: 'win32', killTree: async () => {} });
  f.child.stderr.write('myflames UI: ' + url + '\n'); const backend = await ready;
  await assert.rejects(backend.stop(), /did not stop/);
});
test('actual backend HOME and store cannot escape through nested symlinks', () => {
  const fs = require('node:fs'), os = require('node:os');
  const { dataPath, isolatedBackendHome } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-home-'));
  const data = path.join(directory, 'desktop'); fs.mkdirSync(data);
  fs.mkdirSync(path.join(directory, '.myflames'));
  try {
    const canonical = dataPath(data, directory);
    fs.symlinkSync(directory, path.join(data, 'backend-home'), 'junction');
    assert.throws(() => isolatedBackendHome(canonical, directory), /separate|isolated/);
    fs.unlinkSync(path.join(data, 'backend-home')); fs.mkdirSync(path.join(data, 'backend-home'));
    fs.symlinkSync(path.join(directory, '.myflames'), path.join(data, 'backend-home', '.myflames'), 'junction');
    assert.throws(() => isolatedBackendHome(canonical, directory), /separate|isolated/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('a data folder Windows creates elsewhere (a Microsoft Store copy) is used by its real path', () => {
  // In an MSIX package a new folder under %APPDATA% is created in the
  // package's LocalCache. The injected mkdir does the same through a link, so
  // the path asked for and the folder's real path differ, as on Windows.
  const fs = require('node:fs'), os = require('node:os');
  const { dataPath, isolatedBackendHome, createDataFolder } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-msix-'));
  try {
    fs.mkdirSync(path.join(directory, 'Roaming'));
    const asked = path.join(directory, 'Roaming', 'myflames-desktop');
    const cache = path.join(directory, 'Packages', 'Example_abc', 'LocalCache', 'Roaming', 'myflames-desktop');
    const redirecting = { mkdirSync: (target, options) => {
      fs.mkdirSync(cache, options);
      if (!fs.existsSync(target)) fs.symlinkSync(cache, target, 'junction');
    } };
    // Before the fix: the path asked for, resolved before the folder existed.
    const before = dataPath(asked, directory);
    redirecting.mkdirSync(before, { recursive: true, mode: 0o700 });
    assert.throws(() => isolatedBackendHome(before, directory), /isolated application directory/);
    fs.unlinkSync(asked); fs.rmSync(path.join(directory, 'Packages'), { recursive: true, force: true });
    // createDataFolder returns the real folder, and the isolation check passes from it.
    const data = createDataFolder(asked, directory, redirecting);
    assert.equal(data, fs.realpathSync.native(cache));
    const home = isolatedBackendHome(data, directory);
    assert.equal(path.dirname(home), data);
    // Without redirection it is the folder asked for, created private.
    const plain = createDataFolder(path.join(directory, 'plain'), directory);
    assert.equal(plain, fs.realpathSync.native(path.join(directory, 'plain')));
    if (process.platform !== 'win32') assert.equal(fs.statSync(plain).mode & 0o777, 0o700);
    // The command-line workspace stays refused.
    assert.throws(() => createDataFolder(path.join(directory, '.myflames'), directory), /separate from the command-line workspace/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('createDataFolder refuses a folder that turns out to be the command-line workspace', () => {
  // The second check runs on the folder's real path: a link swapped in at
  // creation that points into ~/.myflames is refused, directly or nested.
  const fs = require('node:fs'), os = require('node:os');
  const { createDataFolder } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-swap-'));
  try {
    fs.mkdirSync(path.join(directory, '.myflames', 'inner'), { recursive: true });
    fs.mkdirSync(path.join(directory, 'Roaming'));
    for (const target of [path.join(directory, '.myflames'), path.join(directory, '.myflames', 'inner')]) {
      const asked = path.join(directory, 'Roaming', 'myflames-desktop');
      const swapping = { mkdirSync: () => { fs.symlinkSync(target, asked, 'junction'); } };
      assert.throws(() => createDataFolder(asked, directory, swapping), /separate from the command-line workspace/);
      fs.unlinkSync(asked);
    }
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('main.cjs creates both data folders through createDataFolder', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  assert.match(source, /const dataDirectory = createDataFolder\(/);
  assert.match(source, /const machineDirectory = createDataFolder\(/);
  assert.doesNotMatch(source, /fs\.mkdirSync\((dataDirectory|machineDirectory),/);
});
function runtimeFile() {
  const fs = require('node:fs'), os = require('node:os');
  const { toolGroupsFile } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-groups-'));
  return { directory, file: toolGroupsFile(directory, 'test'), cleanup: () => fs.rmSync(directory, { recursive: true, force: true }) };
}
function writeGroups(file, groups) {
  require('node:fs').writeFileSync(file, JSON.stringify({ schema_version: 'tool-groups-1.0', groups }), { mode: 0o600 });
}
// A backend whose cleanup outlasts the grace period (SIGINT is ignored), with
// tool process groups that SIGKILL ends.
function stuckFixture(alive) {
  const f = fixture();
  f.dependencies.killGroup = (pid, signal) => {
    if (pid !== 12345) {
      if (!alive.has(pid)) throw Object.assign(new Error('gone'), { code: 'ESRCH' });
      if (signal === 0) return;
      f.signals.push([pid, signal]);
      if (signal === 'SIGKILL' && !f.immortal?.has(pid)) alive.delete(pid);
      return;
    }
    f.signals.push([pid, signal]);
    if (signal === 'SIGKILL') { f.onKill?.(); setImmediate(() => f.child.emit('exit', null)); }
  };
  return f;
}
test('force stop kills recorded tool groups before and after killing the backend', async () => {
  const fs = require('node:fs');
  const r = runtimeFile(), alive = new Set([4001, 4002]);
  try {
    writeGroups(r.file, [4001]);
    const f = stuckFixture(alive);
    // The backend recorded one more tool just before it was killed.
    f.onKill = () => writeGroups(r.file, [4001, 4002]);
    const ready = startBackend({ ...settings, killWait: 1000, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    const backend = await ready;
    assert.equal(f.calls[0][2].env.MYFLAMES_TOOL_GROUPS_FILE, r.file);
    await Promise.all([backend.stop(), backend.stop()]);
    assert.deepEqual(f.signals, [[12345, 'SIGINT'], [4001, 'SIGKILL'], [12345, 'SIGKILL'], [4002, 'SIGKILL']]);
    assert.equal(alive.size, 0);
    assert.equal(fs.existsSync(r.file), false);
  } finally { r.cleanup(); }
});
test('a normal backend exit still stops a tool group it left listed', async () => {
  const r = runtimeFile(), alive = new Set([4003]);
  try {
    writeGroups(r.file, [4003]);
    const f = stuckFixture(alive);
    const kill = f.dependencies.killGroup;
    f.dependencies.killGroup = (pid, signal) => { kill(pid, signal); if (pid === 12345 && signal === 'SIGINT') setImmediate(() => f.child.emit('exit', 0)); };
    const ready = startBackend({ ...settings, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    await (await ready).stop();
    assert.deepEqual(f.signals, [[12345, 'SIGINT'], [12345, 'SIGKILL'], [4003, 'SIGKILL']]);
  } finally { r.cleanup(); }
});
test('stop is bounded and refuses to claim success while a tool group survives', async () => {
  const r = runtimeFile(), alive = new Set([4004]);
  try {
    writeGroups(r.file, [4004]);
    const f = stuckFixture(alive); f.immortal = new Set([4004]);
    const ready = startBackend({ ...settings, killWait: 100, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    const backend = await ready, started = Date.now();
    await assert.rejects(backend.stop(), /Could not confirm that every owned dump, restore or clone tool stopped/);
    assert.ok(Date.now() - started < 2000);
    assert.ok(f.signals.some(([pid, signal]) => pid === 12345 && signal === 'SIGKILL'));
  } finally { r.cleanup(); }
});
// The backend lists at most MAX_TOOL_GROUPS groups (myflames.lifecycle
// ToolGroups.MAX_GROUPS refuses another tool or tunnel), and a full list is
// read: tunnels and tools together never make a forced quit kill nothing.
test('a full list of tool groups is read, one more is not', { skip: process.platform === 'win32' }, () => {
  const { readToolGroups, MAX_TOOL_GROUPS } = require('../backend.cjs');
  assert.equal(MAX_TOOL_GROUPS, 16);
  const r = runtimeFile();
  try {
    const full = Array.from({ length: MAX_TOOL_GROUPS }, (_, i) => 70000 + i);
    writeGroups(r.file, full);
    assert.deepEqual(readToolGroups(r.file, [process.pid]), { groups: full, readable: true });
    writeGroups(r.file, [...full, 70000 + MAX_TOOL_GROUPS]);
    assert.equal(readToolGroups(r.file, [process.pid]).readable, false);
  } finally { r.cleanup(); }
});
// Tool group records are POSIX only: Windows launches never pass one (below).
test('unexpected tool group records are never signalled and fail the shutdown check', { skip: process.platform === 'win32' }, async () => {
  const fs = require('node:fs');
  const { readToolGroups } = require('../backend.cjs');
  const r = runtimeFile();
  try {
    for (const groups of [[1], [0], [-4005], [process.pid], [12345], ['4005'], [4005.5], 'all', Array(17).fill(4005)]) {
      writeGroups(r.file, groups);
      assert.deepEqual(readToolGroups(r.file, [process.pid, 12345]), { groups: [], readable: false }, JSON.stringify(groups));
    }
    fs.writeFileSync(r.file, '{"schema_version":"other","groups":[4005]}');
    assert.equal(readToolGroups(r.file).readable, false);
    fs.writeFileSync(r.file, 'not json');
    assert.equal(readToolGroups(r.file).readable, false);
    fs.rmSync(r.file);
    assert.deepEqual(readToolGroups(r.file), { groups: [], readable: true });
    const elsewhere = path.join(r.directory, 'elsewhere.json'); writeGroups(elsewhere, [4005]);
    fs.symlinkSync(elsewhere, r.file);
    assert.equal(readToolGroups(r.file).readable, false);
    fs.rmSync(r.file); writeGroups(r.file, [-1]);
    const f = stuckFixture(new Set());
    const ready = startBackend({ ...settings, killWait: 50, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    await assert.rejects((await ready).stop(), /Could not confirm/);
    assert.deepEqual(f.signals, [[12345, 'SIGINT'], [12345, 'SIGKILL']]);
  } finally { r.cleanup(); }
});
test('each launch gets a fresh record in a private runtime folder; earlier records are dropped', { skip: process.platform === 'win32' }, () => {
  const fs = require('node:fs'), os = require('node:os');
  const { toolGroupsFile } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-runtime-'));
  try {
    const first = toolGroupsFile(directory);
    writeGroups(first, [4006]);
    fs.writeFileSync(path.join(directory, 'runtime', '.tool-groups-abc_12'), '{}');
    fs.writeFileSync(path.join(directory, 'runtime', 'keep.txt'), 'other');
    const second = toolGroupsFile(directory);
    assert.notEqual(first, second);
    assert.deepEqual(fs.readdirSync(path.join(directory, 'runtime')), ['keep.txt']);
    assert.equal(fs.statSync(path.join(directory, 'runtime')).mode & 0o777, 0o700);
    fs.rmSync(path.join(directory, 'runtime'), { recursive: true });
    fs.mkdirSync(path.join(directory, 'real'));
    fs.symlinkSync(path.join(directory, 'real'), path.join(directory, 'runtime'));
    assert.throws(() => toolGroupsFile(directory), /private folder/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('Windows launches never pass a tool group record', async () => {
  const f = fixture();
  const ready = startBackend({ ...settings, groupsFile: '/tmp/never.json' }, { ...f.dependencies, platform: 'win32', killTree: async () => { f.child.emit('exit', 0); } });
  f.child.stderr.write('myflames UI: ' + url + '\n'); const backend = await ready;
  assert.equal(f.calls[0][2].env.MYFLAMES_TOOL_GROUPS_FILE, undefined);
  await backend.stop();
});
test('real processes: a stuck backend and its detached tool group are both gone when stop resolves', { skip: process.platform === 'win32' }, async () => {
  const fs = require('node:fs');
  const r = runtimeFile();
  const script = path.join(r.directory, 'fake-backend.cjs');
  // Ignores SIGINT (cleanup that never finishes); its tool ignores SIGTERM
  // and runs in its own process group, like a dump started by lifecycle.py.
  fs.writeFileSync(script, `
    const { spawn } = require('node:child_process'), fs = require('node:fs');
    process.on('SIGINT', () => {});
    const tool = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { detached: true, stdio: 'ignore' });
    fs.writeFileSync(process.env.MYFLAMES_TOOL_GROUPS_FILE, JSON.stringify({ schema_version: 'tool-groups-1.0', groups: [tool.pid] }));
    process.stderr.write('myflames UI: ${url}\\n');
    setInterval(() => {}, 1000);
  `);
  let tool;
  try {
    const backend = await startBackend({ command: process.execPath, args: [script], cwd: r.directory, env: { PATH: process.env.PATH },
      timeout: 10000, grace: 300, killWait: 3000, groupsFile: r.file });
    tool = JSON.parse(fs.readFileSync(r.file, 'utf8')).groups[0];
    assert.ok(Number.isSafeInteger(tool) && tool > 1);
    process.kill(-tool, 0);
    await backend.stop();
    for (const id of [tool, backend.child.pid]) {
      assert.throws(() => process.kill(-id, 0), error => error.code === 'ESRCH' || error.code === 'EPERM');
    }
    assert.equal(backend.child.signalCode, 'SIGKILL');
  } finally {
    if (tool) { try { process.kill(-tool, 'SIGKILL'); } catch { /* already gone */ } }
    r.cleanup();
  }
});
test('after launch, a missing tool group record is unconfirmed; before launch it lists nothing', async () => {
  const r = runtimeFile();
  try {
    const f = fixture();
    const ready = startBackend({ ...settings, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    // The backend removes its record only when it could not rewrite it.
    await assert.rejects((await ready).stop(), /Could not confirm/);
    const g = fixture(), early = startBackend({ ...settings, groupsFile: r.file }, g.dependencies);
    const rejection = assert.rejects(early, /stopped before startup/);
    await early.stop(); await rejection;
  } finally { r.cleanup(); }
});
test('a group seen gone is never signalled again, even if a stale list names it', async () => {
  const r = runtimeFile(), alive = new Set([4007]);
  try {
    writeGroups(r.file, [4007]);
    const f = stuckFixture(alive);
    // The stuck backend never unlisted it, and the id now names a new group.
    f.onKill = () => { writeGroups(r.file, [4007]); alive.add(4007); };
    const ready = startBackend({ ...settings, killWait: 500, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    await (await ready).stop();
    assert.deepEqual(f.signals, [[12345, 'SIGINT'], [4007, 'SIGKILL'], [12345, 'SIGKILL']]);
    assert.ok(alive.has(4007));
  } finally { r.cleanup(); }
});
test('a FIFO in place of the record never blocks shutdown', { skip: process.platform === 'win32' }, () => {
  const { readToolGroups } = require('../backend.cjs');
  const r = runtimeFile();
  try {
    require('node:child_process').execFileSync('mkfifo', [r.file]);
    assert.deepEqual(readToolGroups(r.file, [], true), { groups: [], readable: false });
  } finally { r.cleanup(); }
});
test('a group that vanishes between the check and SIGKILL is never signalled again', async () => {
  const r = runtimeFile(), alive = new Set([4008]);
  try {
    writeGroups(r.file, [4008]);
    const f = stuckFixture(alive), kill = f.dependencies.killGroup;
    let reused = false;
    f.dependencies.killGroup = (pid, signal) => {
      // Gone by the time SIGKILL arrives; the id is then reused by another group.
      if (pid === 4008 && signal === 'SIGKILL' && !reused) { reused = true; throw Object.assign(new Error('gone'), { code: 'ESRCH' }); }
      return kill(pid, signal);
    };
    f.onKill = () => writeGroups(r.file, [4008]);
    const ready = startBackend({ ...settings, killWait: 300, groupsFile: r.file }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    await (await ready).stop();
    assert.deepEqual(f.signals, [[12345, 'SIGINT'], [12345, 'SIGKILL']]);
    assert.ok(alive.has(4008));
  } finally { r.cleanup(); }
});
test('the packaged backend never receives the update test hooks', () => {
  // app_update honors MYFLAMES_TEST_UPDATE(_FILE) only in development; the desktop's
  // environment allowlist must keep them out of the packaged backend too.
  for (const platform of ['darwin', 'win32', 'linux']) {
    const env = backendEnvironment('/desktop', { PATH: '/usr/bin', MYFLAMES_TEST_UPDATE: '99.0.0',
      MYFLAMES_TEST_UPDATE_FILE: '/tmp/evil.zip', MYFLAMES_UPDATES_DIR: '/tmp/elsewhere', MYFLAMES_TOOLS_DIR: '/tmp/evil-tools' }, platform, { readdirSync() { throw new Error('none'); } });
    assert.equal(env.MYFLAMES_TEST_UPDATE, undefined, platform);
    assert.equal(env.MYFLAMES_TEST_UPDATE_FILE, undefined, platform);
    assert.equal(env.MYFLAMES_UPDATES_DIR, undefined, 'main.cjs sets it, never the inherited environment');
    assert.equal(env.MYFLAMES_TOOLS_DIR, undefined, 'main.cjs supplies the checked tools folder');
  }
});

test('Windows passes the folders a chosen database client may live in to the backend', () => {
  // connector._check_client_trust accepts a chosen client only under these
  // roots; without them every real client would be refused (security re-review R1).
  const env = backendEnvironment('C:\\desktop', { PATH: 'C:\\Windows\\System32', ProgramFiles: 'C:\\Program Files',
    'ProgramFiles(x86)': 'C:\\Program Files (x86)', ProgramW6432: 'C:\\Program Files', LOCALAPPDATA: 'C:\\Users\\a\\AppData\\Local',
    USERPROFILE: 'C:\\Users\\a' }, 'win32', { readdirSync() { throw new Error('none'); } });
  assert.equal(env.ProgramFiles, 'C:\\Program Files');
  assert.equal(env['ProgramFiles(x86)'], 'C:\\Program Files (x86)');
  assert.equal(env.ProgramW6432, 'C:\\Program Files');
  assert.equal(env.LOCALAPPDATA, 'C:\\Users\\a\\AppData\\Local');
  assert.notEqual(env.USERPROFILE, 'C:\\Users\\a', 'the backend profile stays isolated');
});

test('main.cjs names the real profile for the backend (a chosen client may live under it)', () => {
  const main = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'main.cjs'), 'utf8');
  assert.match(main, /env\.MYFLAMES_USER_PROFILE = os\.homedir\(\);/);
});


test('main prepares private tools without blocking startup on an unusable folder', () => {
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  const source = main.slice(main.indexOf('function prepareToolsDirectory('), main.indexOf('const toolsDirectory ='));
  const prepare = vm.runInNewContext(source + '\nprepareToolsDirectory', { fs, path, process });
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'myflames-tools-'));
  try {
    const tools = prepare(root);
    assert.equal(tools, path.join(root, 'tools'));
    assert.ok(fs.lstatSync(tools).isDirectory());
    assert.equal(prepare(root), tools);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(tools).mode & 0o777, 0o700);
      fs.chmodSync(tools, 0o755);
      assert.equal(prepare(root), tools);
      assert.equal(fs.statSync(tools).mode & 0o777, 0o700);
      fs.rmdirSync(tools);
      const target = fs.mkdtempSync(path.join(root, 'target-'));
      fs.chmodSync(target, 0o755);
      fs.symlinkSync(target, tools);
      assert.equal(prepare(root), tools);
      assert.ok(fs.lstatSync(tools).isSymbolicLink());
      assert.equal(fs.statSync(target).mode & 0o777, 0o755, 'a link target is never chmodded');
      fs.unlinkSync(tools);
      fs.writeFileSync(tools, 'keep');
      assert.equal(prepare(root), tools);
      assert.equal(fs.readFileSync(tools, 'utf8'), 'keep');
    }
    assert.match(main, /env\.MYFLAMES_TOOLS_DIR = toolsDirectory;/);
    assert.match(main, /process\.platform === 'win32' && process\.env\.MYFLAMES_DESKTOP_DATA/);
    assert.match(main, /env\.MYFLAMES_DESKTOP_DATA = dataDirectory;/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('main never chmods a shared existing tools or updates folder into apparent trust', { skip: process.platform === 'win32' }, () => {
  const vm = require('node:vm'), os = require('node:os');
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  const tools = main.slice(main.indexOf('function prepareToolsDirectory('), main.indexOf('const toolsDirectory ='));
  const updates = main.slice(main.indexOf('const updatesDirectory ='), main.indexOf('// Managed tools are optional'));
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-shared-'));
  try {
    const prepareTools = vm.runInNewContext(tools + '\nprepareToolsDirectory', { fs, path, process });
    const prepareUpdates = (machineDirectory) => {
      vm.runInNewContext(updates, { fs, path, process, machineDirectory });
      return path.join(machineDirectory, 'updates');
    };
    for (const [mode, expected] of [[0o777, 0o777], [0o775, 0o775], [0o757, 0o757], [0o755, 0o700], [0o750, 0o700], [0o700, 0o700]]) {
      for (const [name, prepare, leaf] of [['tools', prepareTools, 'tools'], ['updates', prepareUpdates, 'updates']]) {
        const data = fs.mkdtempSync(path.join(root, name + '-'));
        const folder = path.join(data, leaf);
        fs.mkdirSync(folder, { mode: 0o700 });
        fs.chmodSync(folder, mode);
        assert.equal(prepare(data), folder);
        assert.equal(fs.statSync(folder).mode & 0o777, expected, `${name} ${mode.toString(8)}`);
      }
    }
    // The updater and the backend refuse what main left shared.
    const shared = fs.mkdtempSync(path.join(root, 'shared-'));
    const folder = prepareUpdates(shared);
    assert.equal(fs.statSync(folder).mode & 0o777, 0o700, 'a new updates folder is created 0700');
    fs.chmodSync(folder, 0o775);
    prepareUpdates(shared);
    assert.throws(() => require('../updater.cjs').checkFolder(folder), /not private to this user/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('optional tools storage errors and foreign ownership never throw at startup', () => {
  const vm = require('node:vm');
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  const source = main.slice(main.indexOf('function prepareToolsDirectory('), main.indexOf('const toolsDirectory ='));
  for (const cause of ['lstat', 'mkdir', 'chmod', 'owner']) {
    const calls = [];
    const denied = () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); };
    const fileSystem = {
      lstatSync: () => {
        if (cause === 'lstat') denied();
        if (cause === 'mkdir') throw Object.assign(new Error('missing'), { code: 'ENOENT' });
        return { isSymbolicLink: () => false, isDirectory: () => true, uid: cause === 'owner' ? 1001 : 1000 };
      },
      mkdirSync: () => { calls.push('mkdir'); denied(); },
      chmodSync: () => { calls.push('chmod'); denied(); },
    };
    const prepare = vm.runInNewContext(source + '\nprepareToolsDirectory', {
      fs: fileSystem, path, process: { platform: 'darwin', geteuid: () => 1000 },
    });
    assert.equal(prepare('/data'), path.join('/data', 'tools'), cause);
    assert.deepEqual(calls, cause === 'mkdir' ? ['mkdir'] : cause === 'chmod' ? ['chmod'] : [], cause);
  }
});
// The backend's client option files (myflames connector.py) live under
// tempfile.gettempdir(): every launch gets a private TEMP/TMP/TMPDIR folder,
// removed when the backend exits (security audit PW1).
test('the backend gets a private per-launch temp folder, removed when it exits', async () => {
  const os = require('node:os');
  const { launchTempDirectory } = require('../backend.cjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-temp-'));
  try {
    const tempDirectory = launchTempDirectory(root);
    fs.writeFileSync(path.join(tempDirectory, 'myflames-left.cnf'), 'password="secret"');
    const f = fixture();
    const ready = startBackend({ ...settings, env: { TEMP: '/shared', TMP: '/shared', TMPDIR: '/shared' }, tempDirectory }, f.dependencies);
    f.child.stderr.write('myflames UI: ' + url + '\n');
    const backend = await ready;
    assert.equal(f.calls[0][2].env.TEMP, tempDirectory);
    assert.equal(f.calls[0][2].env.TMP, tempDirectory);
    assert.equal(f.calls[0][2].env.TMPDIR, tempDirectory);
    assert.ok(fs.existsSync(tempDirectory));
    await backend.stop();
    assert.equal(fs.existsSync(tempDirectory), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
test('Windows shutdown also passes and removes the per-launch temp folder', async () => {
  const os = require('node:os');
  const { launchTempDirectory } = require('../backend.cjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-temp-'));
  try {
    const tempDirectory = launchTempDirectory(root);
    const f = fixture();
    const ready = startBackend({ ...settings, env: {}, tempDirectory },
      { ...f.dependencies, platform: 'win32', killTree: async () => { f.child.emit('exit', 0); } });
    f.child.stderr.write('myflames UI: ' + url + '\n');
    const backend = await ready;
    assert.equal(f.calls[0][2].env.TEMP, tempDirectory);
    assert.equal(f.calls[0][2].env.TMP, tempDirectory);
    assert.equal(f.calls[0][2].env.TMPDIR, tempDirectory);
    await backend.stop();
    assert.equal(fs.existsSync(tempDirectory), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
test('password option files left in the system temp folder by 3.6.0 are removed at start', () => {
  const os = require('node:os');
  const { sweepLegacyOptionFiles } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-legacy-'));
  try {
    const stale = path.join(directory, 'myflames-k3j_9x2a.cnf');
    fs.writeFileSync(stale, 'password="secret"');
    const other = path.join(directory, 'other-app.cnf');
    fs.writeFileSync(other, 'keep');
    const folder = path.join(directory, 'myflames-folder.cnf');
    fs.mkdirSync(folder);
    const target = path.join(directory, 'target.txt');
    fs.writeFileSync(target, 'keep');
    const link = path.join(directory, 'myflames-link.cnf');
    let linked = true;
    try { fs.symlinkSync(target, link); } catch { linked = false; }
    sweepLegacyOptionFiles(directory);
    assert.equal(fs.existsSync(stale), false);
    assert.ok(fs.existsSync(other));
    assert.ok(fs.existsSync(folder));
    assert.ok(fs.existsSync(target));
    if (linked) assert.ok(fs.lstatSync(link).isSymbolicLink());
    sweepLegacyOptionFiles(path.join(directory, 'missing'));
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('a stale per-launch temp folder from an earlier launch is removed at start', () => {
  const os = require('node:os');
  const { launchTempDirectory } = require('../backend.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-temp-'));
  try {
    const stale = path.join(directory, 'runtime', 'temp-12345678-1234-1234-1234-123456789abc');
    fs.mkdirSync(stale, { recursive: true });
    fs.writeFileSync(path.join(stale, 'myflames-left.cnf'), 'password="secret"');
    fs.writeFileSync(path.join(directory, 'runtime', 'keep.txt'), 'other');
    const fresh = launchTempDirectory(directory);
    assert.equal(fs.existsSync(stale), false);
    assert.ok(fs.existsSync(path.join(directory, 'runtime', 'keep.txt')));
    assert.match(path.basename(fresh), /^temp-/);
    // Windows has no POSIX modes (the folder inherits its parent's ACL).
    if (process.platform !== 'win32') assert.equal(fs.statSync(fresh).mode & 0o777, 0o700);
    assert.notEqual(fresh, stale);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('backendEnvironment passes validated desktop private roots on linux, darwin and win32', () => {
  const none = { readdirSync() { throw new Error('none'); } };
  // Linux: distinct config dataDirectory and XDG machineDirectory plus runtime and temp.
  const linux = backendEnvironment(
    '/home/jane/.config/myflames-desktop',
    { PATH: '/usr/bin', MYFLAMES_PRIVATE_DIRS: '["/evil/injected"]' },
    'linux',
    none,
    null,
    {
      machineDirectory: '/home/jane/.local/share/myflames-desktop',
      tempDirectory: '/home/jane/.local/share/myflames-desktop/runtime/temp-1234',
    },
  );
  assert.deepEqual(JSON.parse(linux.MYFLAMES_PRIVATE_DIRS), [
    '/home/jane/.config/myflames-desktop',
    '/home/jane/.local/share/myflames-desktop',
    '/home/jane/.local/share/myflames-desktop/runtime',
    '/home/jane/.local/share/myflames-desktop/runtime/temp-1234',
  ]);
  // macOS: single root for dataDirectory and machineDirectory (deduplicated), plus runtime/temp, including ':' in path.
  const darwin = backendEnvironment(
    '/Users/a:b/Library/Application Support/myflames-desktop',
    { PATH: '/usr/bin', MYFLAMES_PRIVATE_DIRS: '/evil' },
    'darwin',
    none,
    null,
    {
      machineDirectory: '/Users/a:b/Library/Application Support/myflames-desktop',
      tempDirectory: '/Users/a:b/Library/Application Support/myflames-desktop/runtime/temp-5678',
    },
  );
  assert.deepEqual(JSON.parse(darwin.MYFLAMES_PRIVATE_DIRS), [
    '/Users/a:b/Library/Application Support/myflames-desktop',
    '/Users/a:b/Library/Application Support/myflames-desktop/runtime',
    '/Users/a:b/Library/Application Support/myflames-desktop/runtime/temp-5678',
  ]);
  // Windows: roaming dataDirectory and machine-local machineDirectory plus runtime and temp.
  const win = backendEnvironment(
    'C:\\Users\\jane\\AppData\\Roaming\\myflames-desktop',
    { PATH: 'C:\\Windows\\System32', MYFLAMES_PRIVATE_DIRS: '["C:\\\\evil"]' },
    'win32',
    none,
    null,
    {
      machineDirectory: 'C:\\Users\\jane\\AppData\\Local\\myflames-desktop',
      tempDirectory: 'C:\\Users\\jane\\AppData\\Local\\myflames-desktop\\runtime\\temp-9abc',
    },
  );
  assert.deepEqual(JSON.parse(win.MYFLAMES_PRIVATE_DIRS), [
    'C:\\Users\\jane\\AppData\\Roaming\\myflames-desktop',
    'C:\\Users\\jane\\AppData\\Local\\myflames-desktop',
    'C:\\Users\\jane\\AppData\\Local\\myflames-desktop\\runtime',
    'C:\\Users\\jane\\AppData\\Local\\myflames-desktop\\runtime\\temp-9abc',
  ]);
  // Relative, empty, root, traversal, drive-relative and control-char values are ignored.
  const filteredPosix = backendEnvironment(
    '/desktop',
    { PATH: '/usr/bin' },
    'linux',
    none,
    null,
    { machineDirectory: 'relative/path', runtimeDirectory: '/', tempDirectory: '/bad/../path' },
  );
  assert.deepEqual(JSON.parse(filteredPosix.MYFLAMES_PRIVATE_DIRS), ['/desktop', '/desktop/runtime']);
  const filteredWin = backendEnvironment(
    'C:\\desktop',
    { PATH: 'C:\\Windows\\System32' },
    'win32',
    none,
    null,
    { machineDirectory: '\\drive-relative', runtimeDirectory: 'C:\\', tempDirectory: 'C:relative' },
  );
  assert.deepEqual(JSON.parse(filteredWin.MYFLAMES_PRIVATE_DIRS), ['C:\\desktop', 'C:\\desktop\\runtime']);
  // Wiring check: main.cjs passes machineDirectory and tempDirectory into backendEnvironment.
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.cjs'), 'utf8');
  assert.match(main, /const tempDirectory = launchTempDirectory\(machineDirectory\);/);
  assert.match(main, /backendEnvironment\([^;]*\{\s*machineDirectory,\s*tempDirectory\s*\}/);
});
