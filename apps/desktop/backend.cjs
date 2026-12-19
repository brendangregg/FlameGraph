'use strict';
const { spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');

// Accept only the CLI's exact loopback launch line. URL normalization must not
// turn alternate hosts, credentials or extra parameters into accepted input.
function parseLaunchLine(line) {
  const match = /^myflames UI: (http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/#launch=[A-Za-z0-9_-]{32,128})$/.exec(line);
  if (!match || Number(match[2]) > 65535) return null;
  return match[1];
}
function sameOrigin(url, origin) {
  try { const parsed = new URL(url); return parsed.origin === origin && !parsed.username && !parsed.password; }
  catch { return false; }
}
// Official sites the workspace links to. blogs.oracle.com: the MySQL team's
// posts that Home news lists (myflames/news.py keeps only /mysql/ links).
// docs.percona.com: Percona's manuals for the variables Parameters links to
// (myflames/sysvar_docs.py).
const EXTERNAL_HOSTS = new Set(['dev.mysql.com', 'mysql.com', 'www.mysql.com', 'mariadb.org', 'mariadb.com', 'github.com', 'tanelpoder.com',
  'blogs.oracle.com', 'docs.percona.com', 'villagesql.com']);
function externalLink(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && !parsed.username && !parsed.password &&
      !parsed.port && EXTERNAL_HOSTS.has(parsed.hostname) ? parsed.href : null;
  } catch { return null; }
}
// Resolve existing ancestors as well as the final path, so a symlink cannot
// redirect the isolated desktop store into the command-line workspace.
function canonicalPath(value) {
  const resolved = path.resolve(value);
  try { return fs.realpathSync.native(resolved); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const parent = path.dirname(resolved);
    if (parent === resolved) throw error;
    return path.join(canonicalPath(parent), path.basename(resolved));
  }
}
function dataPath(value, home, platform = process.platform) {
  const candidate = canonicalPath(value);
  const protectedPath = canonicalPath(path.join(home, '.myflames'));
  const normalized = platform === 'win32' ? candidate.toLowerCase() : candidate;
  const protectedNormalized = platform === 'win32' ? protectedPath.toLowerCase() : protectedPath;
  const relative = path.relative(protectedNormalized, normalized);
  if (!relative || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative))) {
    throw new Error('Desktop data must be separate from the command-line workspace.');
  }
  return candidate;
}
// Create a data folder and return its real path. In an MSIX package (the
// Microsoft Store copy) Windows creates a new folder under %APPDATA% or
// %LOCALAPPDATA% in the package's private LocalCache, so the folder's real
// path differs from the path asked for. Paths derived from the folder must
// start from the real one, or isolatedBackendHome refuses them as outside it.
// Elsewhere both paths are the same.
function createDataFolder(value, home, fileSystem = fs) {
  const requested = dataPath(value, home);
  fileSystem.mkdirSync(requested, { recursive: true, mode: 0o700 });
  return dataPath(requested, home);
}
function isolatedBackendHome(directory, home) {
  const actualHome = dataPath(path.join(directory, 'backend-home'), home);
  const actualStore = dataPath(path.join(actualHome, '.myflames'), home);
  for (const [parent, child] of [[directory, actualHome], [actualHome, actualStore]]) {
    const relative = path.relative(parent, child);
    if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
      throw new Error('Desktop backend data must remain inside its isolated application directory.');
    }
  }
  return actualHome;
}
// The MySQL and MariaDB installers for Windows put their clients in versioned
// folders under Program Files and do not add them to PATH. Searched in this
// order (MySQL first, as on macOS), newest version first within each.
// MySQL Workbench ships mysql.exe in its own folder, not in bin, and its client
// is often older than the server: searched last, only when mysql.exe is there.
const WINDOWS_CLIENT_FOLDERS = [
  ['MySQL', /^MySQL Server (\d+(?:\.\d+)*)$/i, 'bin'],
  ['', /^MariaDB (\d+(?:\.\d+)*)$/i, 'bin'],
  ['MySQL', /^MySQL Shell (\d+(?:\.\d+)*)$/i, 'bin'],
  ['MySQL', /^MySQL Workbench (\d+(?:\.\d+)*)(?: CE)?$/i, '', 'mysql.exe'],
];
function newerFirst(a, b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    if ((x[i] || 0) !== (y[i] || 0)) return (y[i] || 0) - (x[i] || 0);
  }
  return 0;
}
// Windows paths compare without case; keep the first spelling of each.
function uniqueWindowsPaths(paths) {
  const seen = new Set();
  return paths.filter(value => {
    const key = value.toLowerCase().replace(/[\\/]+$/, '');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
function windowsClientDirectories(inherited, fileSystem = fs) {
  const variable = name => {
    const key = Object.keys(inherited).find(candidate => candidate.toLowerCase() === name.toLowerCase());
    return key ? inherited[key] : undefined;
  };
  const roots = uniqueWindowsPaths(['ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'].map(variable).filter(Boolean));
  const found = [];
  for (const [parent, pattern, sub, client] of WINDOWS_CLIENT_FOLDERS) {
    const group = [];
    for (const root of roots) {
      const base = parent ? path.win32.join(root, parent) : root;
      let names;
      try { names = fileSystem.readdirSync(base); } catch { continue; }
      for (const name of names) {
        const match = pattern.exec(name);
        if (!match) continue;
        const bin = path.win32.join(base, name, sub);
        try {
          const found = client ? fileSystem.statSync(path.win32.join(bin, client)).isFile() : fileSystem.statSync(bin).isDirectory();
          if (found) group.push({ bin, version: match[1] });
        } catch { /* not installed */ }
      }
    }
    group.sort((a, b) => newerFirst(a.version, b.version));
    found.push(...group.map(item => item.bin));
  }
  return found;
}
// Versioned Homebrew formulae (mysql-client@8.4, mysql@8.0, mariadb@11.4...) are
// keg-only: never linked into bin, only reachable through opt. Newest first.
const HOMEBREW_VERSIONED_CLIENT = /^(?:mysql-client|mysql|mariadb)@(\d+(?:\.\d+)*)$/;
function homebrewVersionedClientDirectories(fileSystem = fs) {
  const found = [];
  for (const opt of ['/opt/homebrew/opt', '/usr/local/opt']) {
    let names;
    try { names = fileSystem.readdirSync(opt); } catch { continue; }
    const group = [];
    for (const name of names) {
      const match = HOMEBREW_VERSIONED_CLIENT.exec(name);
      if (match) group.push({ bin: path.posix.join(opt, name, 'bin'), version: match[1] });
    }
    group.sort((a, b) => newerFirst(a.version, b.version));
    found.push(...group.map(item => item.bin));
  }
  return found;
}
// The packaged app bundles the official MySQL client (mysql and mysqldump,
// scripts/fetch-mysql-client.py) in <resources>/mysql-client/bin. Only a
// packaged app passes its resources folder; development builds bundle nothing.
function bundledClientDirectory(resources, platform) {
  if (typeof resources !== 'string' || !['darwin', 'win32', 'linux'].includes(platform)) return null;
  const paths = platform === 'win32' ? path.win32 : path.posix;
  return paths.isAbsolute(resources) ? paths.join(resources, 'mysql-client', 'bin') : null;
}
// A drive-letter absolute path (C:\ or C:/), never a UNC share, device path,
// drive-relative or relative value, nor text with control characters.
function localDrivePath(value) {
  return typeof value === 'string' && /^[A-Za-z]:[\\/]/.test(value) && path.win32.isAbsolute(value)
    && !/[\u0000-\u001f\u007f]/.test(value);
}
function backendEnvironment(dataDirectory, inherited = process.env, platform = process.platform, fileSystem = fs, resources = null, privateDirectories = null) {
  const env = {};
  // Preserve tool discovery and OS necessities, never inherited MySQL defaults,
  // Python injection paths, profile overrides or vault secrets.
  // ProgramFiles* and LOCALAPPDATA: where a database client chosen in the
  // workspace may live on Windows (connector._check_client_trust).
  // ProgramData: Windows OpenSSH (ssh, ssh-keygen) exits 255 at start without
  // it, before it logs anything. ssh_tunnel.ssh_environment passes it to ssh;
  // the database clients' own allowlists leave it out. Only a local drive path
  // (C:\ProgramData) is passed: ssh reads its system config there, so a UNC
  // share or a relative value is dropped.
  for (const key of ['PATH', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL',
    'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'LOCALAPPDATA', 'ProgramData']) {
    if (inherited[key] == null) continue;
    if (key === 'ProgramData' && platform === 'win32' && !localDrivePath(inherited[key])) continue;
    env[key] = inherited[key];
  }
  // PROCESSOR_ARCHITECTURE and PROCESSOR_ARCHITEW6432: Python's
  // platform.machine() on Windows asks WMI first and falls back to these.
  // Without them one failed WMI query leaves the machine blank for the whole
  // backend (platform caches it), and Get MySQL Shell is not offered
  // (managed_shell.host_platform). Only a short architecture name is passed.
  if (platform === 'win32') {
    for (const key of ['PROCESSOR_ARCHITECTURE', 'PROCESSOR_ARCHITEW6432']) {
      if (typeof inherited[key] === 'string' && /^[A-Za-z0-9_]{1,16}$/.test(inherited[key])) env[key] = inherited[key];
    }
  }
  // On macOS, Windows and packaged Linux the bundled client is searched last, after PATH and every installed
  // client folder below, so an installed client always wins. The backend also
  // gets the folder by name: it prefers an installed mariadb found anywhere on
  // PATH to the bundled mysql (connector.py), and it can still use the bundled
  // client when the folder name holds the PATH separator.
  const bundled = bundledClientDirectory(resources, platform);
  const delimiter = platform === 'win32' ? ';' : ':';
  const last = bundled && !bundled.includes(delimiter) ? [bundled] : [];
  if (bundled) env.MYFLAMES_BUNDLED_CLIENT_DIR = bundled;
  // Finder does not load shell startup files. Append fixed client installation
  // locations, preserving an explicitly configured PATH's search precedence.
  if (platform === 'darwin') {
    env.PATH = [...new Set((env.PATH || '/usr/bin:/bin:/usr/sbin:/sbin').split(':').filter(value => value && !(bundled && path.posix.normalize(value + '/') === path.posix.normalize(bundled + '/'))).concat([
      '/opt/homebrew/bin', '/usr/local/bin', '/usr/local/mysql/bin',
      '/opt/homebrew/opt/mysql-client/bin', '/usr/local/opt/mysql-client/bin',
      '/opt/homebrew/opt/mysql-shell/bin', '/usr/local/opt/mysql-shell/bin',
      '/opt/homebrew/opt/mariadb/bin', '/usr/local/opt/mariadb/bin', '/opt/local/bin',
    ], homebrewVersionedClientDirectories(fileSystem), [
      // Laravel Herd links its MySQL client here and adds it to PATH only in ~/.zshrc.
      // A HOME with ':' would split into two PATH entries, one of them relative.
      ...(path.posix.isAbsolute(inherited.HOME || '') && !inherited.HOME.includes(':')
        ? [path.posix.join(inherited.HOME, 'Library/Application Support/Herd/bin')] : []),
      // MySQL Workbench bundles mysql and mysqldump, often older than the server: last.
      '/Applications/MySQLWorkbench.app/Contents/MacOS',
    ], last))].join(':');
  } else if (platform === 'win32') {
    // The same folder in another case, with forward slashes or a trailing separator.
    const key = value => path.win32.normalize(value + '\\').toLowerCase();
    env.PATH = uniqueWindowsPaths((env.PATH || '').split(';').filter(value => value && !(bundled && key(value) === key(bundled)))
      .concat(windowsClientDirectories(inherited, fileSystem), last)).join(';');
  } else if (platform === 'linux' && last.length) {
    // Packaged Linux, like macOS: the bundled client is searched last, after
    // PATH, so an installed client always wins. Never split a resource folder
    // containing ':' into separate PATH entries (last is empty then); the named
    // variable above still lets the backend find that client. Development keeps PATH.
    const inheritedPaths = (env.PATH || '/usr/bin:/bin:/usr/sbin:/sbin').split(':')
      .filter(value => value && path.posix.normalize(value + '/') !== path.posix.normalize(bundled + '/'));
    env.PATH = [...new Set([...inheritedPaths, ...last])].join(':');
  }
  env.HOME = path.join(dataDirectory, 'backend-home');
  env.USERPROFILE = env.HOME;
  // SSH tunnels (myflames/ssh_tunnel.py) run the system ssh with the user's
  // own ~/.ssh/config, keys and agent, never the isolated HOME: the backend
  // passes these to ssh alone; database clients keep their isolated
  // environment. On Windows the agent is a named pipe and needs no variable.
  const paths = platform === 'win32' ? path.win32 : path.posix;
  const realHome = platform === 'win32' ? (inherited.USERPROFILE || inherited.HOME) : (inherited.HOME || inherited.USERPROFILE);
  if (realHome && paths.isAbsolute(realHome)) env.MYFLAMES_SSH_HOME = realHome;
  if (platform !== 'win32' && inherited.SSH_AUTH_SOCK && paths.isAbsolute(inherited.SSH_AUTH_SOCK)) {
    env.MYFLAMES_SSH_AUTH_SOCK = inherited.SSH_AUTH_SOCK;
  }
  // Desktop-private roots the workspace's typed-path file readers and writers
  // must refuse (secret_store.private_folders). Built here only, never copied
  // from inherited: dataDirectory (backend-home/.myflames, chromium),
  // machineDirectory (updates, tools, runtime), runtime, and this launch's temp.
  const isPrivateRoot = value => {
    if (typeof value !== 'string' || !value || /[\u0000-\u001f\u007f]/.test(value)) return false;
    if (platform === 'win32') {
      if (!localDrivePath(value) && !/^\\\\[^\\/]+[\\/][^\\/]+/.test(value)) return false;
      if (value.split(/[\\/]+/).includes('..')) return false;
    } else {
      if (!path.posix.isAbsolute(value) || value.split('/').includes('..')) return false;
    }
    const normalized = paths.normalize(value);
    return paths.dirname(normalized) !== normalized;
  };
  const extraObject = privateDirectories && typeof privateDirectories === 'object' && !Array.isArray(privateDirectories)
    ? privateDirectories : null;
  const machineRoot = extraObject && isPrivateRoot(extraObject.machineDirectory)
    ? extraObject.machineDirectory : (isPrivateRoot(dataDirectory) ? dataDirectory : null);
  const runtimeRoot = machineRoot ? paths.join(machineRoot, 'runtime') : null;
  const candidates = [dataDirectory];
  if (Array.isArray(privateDirectories)) {
    candidates.push(...privateDirectories);
    if (runtimeRoot) candidates.push(runtimeRoot);
  } else if (extraObject) {
    candidates.push(extraObject.machineDirectory);
    if (runtimeRoot) candidates.push(runtimeRoot);
    candidates.push(extraObject.runtimeDirectory, extraObject.tempDirectory);
  } else if (runtimeRoot) {
    candidates.push(runtimeRoot);
  }
  const seenPrivate = new Set();
  const privateRoots = [];
  for (const candidate of candidates) {
    if (!isPrivateRoot(candidate)) continue;
    const key = platform === 'win32'
      ? paths.normalize(candidate).toLowerCase().replace(/[\\/]+$/, '')
      : paths.normalize(candidate).replace(/\/+$/, '');
    if (seenPrivate.has(key)) continue;
    seenPrivate.add(key);
    privateRoots.push(candidate);
  }
  if (privateRoots.length) env.MYFLAMES_PRIVATE_DIRS = JSON.stringify(privateRoots);
  env.MYFLAMES_SECRET_BACKEND = 'vault';
  env.PYTHONUNBUFFERED = '1';
  env.PYTHONNOUSERSITE = '1';
  return env;
}

// Dump, restore and clone tools, and SSH tunnels, run in their own process
// groups, which a signal to the backend's group never reaches. The backend
// lists the groups it owns in a fresh file in this private directory
// (tool-groups-1.0, written by myflames.lifecycle.ToolGroups) so stop() can
// end them if the backend must be killed. Files from earlier launches are
// removed, never trusted.
const TOOL_GROUPS_NAME = /^\.?tool-groups-[A-Za-z0-9_-]*(\.json)?$/;
// The most groups the backend lists at once (myflames.lifecycle.ToolGroups
// MAX_GROUPS refuses another tool or tunnel beyond it). A longer list is
// unreadable here, so keep the two equal (test_ssh_tunnel checks it).
const MAX_TOOL_GROUPS = 16;
// The runtime folder holds only this user's own launch state: refuse one that
// is shared, a link or owned by someone else before writing or deleting here.
function privateRuntimeDirectory(dataDirectory, fileSystem = fs) {
  const directory = path.join(dataDirectory, 'runtime');
  fileSystem.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const info = fileSystem.lstatSync(directory);
  if (!info.isDirectory() || (typeof process.getuid === 'function' && info.uid !== process.getuid())) {
    throw new Error('The desktop runtime directory must be a private folder owned by this user.');
  }
  fileSystem.chmodSync(directory, 0o700);
  return directory;
}
function toolGroupsFile(dataDirectory, id = crypto.randomUUID()) {
  const directory = privateRuntimeDirectory(dataDirectory);
  for (const name of fs.readdirSync(directory)) {
    if (TOOL_GROUPS_NAME.test(name)) fs.rmSync(path.join(directory, name), { force: true });
  }
  return path.join(directory, `tool-groups-${id}.json`);
}
// The backend writes client option files holding the typed password under
// tempfile.gettempdir() (myflames connector.py, lifecycle.py). Point TEMP,
// TMP and TMPDIR at a private folder this launch owns: stop() removes it when
// the backend exits, and launchTempDirectory removes earlier launches'
// folders at start, because a SIGKILLed backend removes nothing itself.
// Nothing the backend keeps in temp must survive a restart: its startup
// sweeps (myflames sftp.py, csv_import_api.py) already delete earlier
// processes' leftovers there.
const LAUNCH_TEMP_NAME = /^temp-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// myflames 3.6.0 and earlier wrote password option files straight into the
// system temp folder, and an interrupted quit could leave one behind (release
// security gate F3). Remove those leftovers once per launch: regular files of
// this user only, never a link, a folder or another name.
const LEGACY_OPTION_FILE = /^myflames-[A-Za-z0-9_]+\.cnf$/;
function sweepLegacyOptionFiles(directory = require('node:os').tmpdir(), fileSystem = fs) {
  let names;
  try { names = fileSystem.readdirSync(directory); } catch { return; }
  for (const name of names) {
    if (!LEGACY_OPTION_FILE.test(name)) continue;
    const candidate = path.join(directory, name);
    try {
      const info = fileSystem.lstatSync(candidate);
      if (info.isSymbolicLink() || !info.isFile()) continue;
      if (typeof process.getuid === 'function' && info.uid !== process.getuid()) continue;
      fileSystem.unlinkSync(candidate);
    } catch { /* the next launch tries again */ }
  }
}

function launchTempDirectory(dataDirectory, id = crypto.randomUUID(), fileSystem = fs, legacyTemp = undefined) {
  sweepLegacyOptionFiles(legacyTemp, fileSystem);
  const runtime = privateRuntimeDirectory(dataDirectory, fileSystem);
  for (const name of fileSystem.readdirSync(runtime)) {
    if (!LAUNCH_TEMP_NAME.test(name)) continue;
    const candidate = path.join(runtime, name);
    try {
      const info = fileSystem.lstatSync(candidate);
      if (info.isSymbolicLink() || !info.isDirectory()) continue;
      if (typeof process.getuid === 'function' && info.uid !== process.getuid()) continue;
      fileSystem.rmSync(candidate, { recursive: true, force: true });
    } catch { /* the next launch tries again */ }
  }
  const directory = path.join(runtime, `temp-${id}`);
  fileSystem.mkdirSync(directory, { mode: 0o700 });
  fileSystem.chmodSync(directory, 0o700);
  return directory;
}
// Read the backend's list. The backend writes it before its launch line and
// keeps it until it exits, removing it only when it could not record a change;
// so once it has launched (*required*) a missing file is unreadable. Anything
// unexpected is unreadable, and shutdown then never claims the tools stopped.
function readToolGroups(file, exclude = [], required = false) {
  const none = { groups: [], readable: true }, unreadable = { groups: [], readable: false };
  if (!file) return none;
  let fd;
  // O_NONBLOCK: a FIFO in place of the file must not block the main process.
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0)); }
  catch (error) { return error.code === 'ENOENT' && !required ? none : unreadable; }
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile() || info.size > 4096 || (typeof process.getuid === 'function' && info.uid !== process.getuid())) return unreadable;
    const buffer = Buffer.alloc(4097), length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    if (length > 4096) return unreadable;
    const value = JSON.parse(buffer.toString('utf8', 0, length));
    if (!value || value.schema_version !== 'tool-groups-1.0' || !Array.isArray(value.groups) || value.groups.length > MAX_TOOL_GROUPS) return unreadable;
    const groups = [];
    for (const id of value.groups) {
      if (!Number.isSafeInteger(id) || id <= 1 || id > 0x7fffffff || exclude.includes(id)) return unreadable;
      if (!groups.includes(id)) groups.push(id);
    }
    return { groups, readable: true };
  } catch { return unreadable; }
  finally { fs.closeSync(fd); }
}

// Windows shutdown runs taskkill on the owned process tree. Never resolve it
// through PATH, where a writable directory placed early would supply the
// program: use the System32 copy under the inherited SystemRoot (its name
// compares without case), with C:\Windows as the fallback when it is unset.
function windowsTaskkillPath(env) {
  const source = env || {};
  const key = Object.keys(source).find(name => name.toLowerCase() === 'systemroot');
  const root = (key && source[key]) || process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
  return path.win32.join(root, 'System32', 'taskkill.exe');
}
// The longest wait for the backend's launch line. A backend that exits or
// cannot start fails at once; this bounds only one that is still starting.
// The first start after an install or update can take far longer than a
// normal one while the system checks the new files, so it gets two minutes.
const BACKEND_READY_TIMEOUT_MS = 120000;
// There is no window while the backend starts. On Windows a running app with
// no window shows nothing at all, so a notice says myflames is still starting:
// after `delay` ms of waiting, or at once when the user opens myflames again.
// show(signal) opens it; the signal closes it when startup ends either way.
// Other platforms (and the smokes) pass another platform and never show it.
const STARTING_NOTICE_DELAY_MS = 10000;
function startingNotice({ platform, show, delay = STARTING_NOTICE_DELAY_MS }, timers = { setTimeout, clearTimeout }) {
  let timer = null, showing = null, done = platform !== 'win32';
  function open() {
    if (done || showing) return;
    timers.clearTimeout(timer); timer = null;
    const current = showing = new AbortController();
    // close() in the same turn wins: no notice after startup ended.
    Promise.resolve().then(() => { if (!done && !current.signal.aborted) return show(current.signal); }).catch(() => {})
      .finally(() => { if (showing === current) showing = null; });
  }
  return {
    arm() { if (!done && !showing && timer === null) timer = timers.setTimeout(open, delay); },
    secondInstance: open,
    close() {
      done = true; timers.clearTimeout(timer); timer = null;
      if (showing) showing.abort();
    },
  };
}
function startBackend({ command, args, cwd, env, timeout = BACKEND_READY_TIMEOUT_MS, grace = 5000, killWait = 2000, groupsFile = null, tempDirectory = null }, dependencies = {}) {
  const spawnChild = dependencies.spawn || spawn;
  const platform = dependencies.platform || process.platform;
  const killGroup = dependencies.killGroup || ((pid, signal) => process.kill(-pid, signal));
  const killTree = dependencies.killTree || (pid => new Promise((resolve, reject) => {
    const helper = spawnChild(windowsTaskkillPath(env), ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
    const timer = setTimeout(() => { helper.kill(); reject(new Error('Timed out stopping the owned backend process tree.')); }, grace);
    helper.once('error', () => { clearTimeout(timer); reject(new Error('Could not run taskkill to stop the owned backend.')); });
    helper.once('exit', code => { clearTimeout(timer); if (code === 0) resolve(); else reject(new Error('Could not stop the owned backend process tree.')); });
  }));
  // Process groups are POSIX; on Windows taskkill /T covers the whole tree.
  if (platform === 'win32') groupsFile = null;
  let childEnv = groupsFile ? { ...env, MYFLAMES_TOOL_GROUPS_FILE: groupsFile } : { ...env };
  if (tempDirectory) childEnv = { ...childEnv, TEMP: tempDirectory, TMP: tempDirectory, TMPDIR: tempDirectory };
  const child = spawnChild(command, args, { cwd, env: childEnv, windowsHide: true,
    detached: platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] });
  let settled = false, launched = false, closed = false, stopping = null, timer, buffer = '', bytes = 0;
  // The per-launch temp folder goes once the backend is gone, however it
  // exited; a folder that cannot go (a tool still holds it) is swept by the
  // next launch instead.
  let tempCleaned = false;
  const cleanTemp = () => {
    if (!tempDirectory || tempCleaned) return;
    tempCleaned = true;
    try { fs.rmSync(tempDirectory, { recursive: true, force: true }); } catch { /* the next launch sweeps it */ }
  };
  const exited = new Promise(resolve => child.once('exit', () => { closed = true; cleanTemp(); resolve(); }));
  const pause = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
  function signal(value) {
    if (!child.pid) return;
    try { killGroup(child.pid, value); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  }
  // EPERM: macOS reports a group holding only an unreaped zombie this way, and
  // a group of another user is not ours. Neither runs our tool any more.
  function groupAlive(id) {
    try { killGroup(id, 0); return true; }
    catch (error) { return !(error.code === 'ESRCH' || error.code === 'EPERM'); }
  }
  // SIGKILL each recorded tool group and wait, until the deadline, for all of
  // them to be gone. Returns the groups still running. An id seen gone during
  // this stop is never signalled again: a stale list could name it after the
  // system reused it for another program's group.
  const gone = new Set();
  async function stopGroups(ids, deadline) {
    const check = id => { if (!gone.has(id) && groupAlive(id)) return true; gone.add(id); return false; };
    let alive = ids.filter(check);
    for (const id of alive) {
      try { killGroup(id, 'SIGKILL'); }
      catch (error) { if (error.code === 'ESRCH' || error.code === 'EPERM') gone.add(id); }
    }
    alive = alive.filter(id => !gone.has(id));
    while (alive.length && Date.now() < deadline) {
      await pause(Math.min(25, deadline - Date.now()));
      alive = alive.filter(check);
    }
    return alive;
  }
  async function stop() {
    if (stopping) return stopping;
    stopping = (async () => {
      clearTimeout(timer);
      if (!child.pid) return;
      if (platform === 'win32') {
        if (closed) return; // Do not target a PID that could have been reused.
        let failure;
        try { await killTree(child.pid); } catch (error) { failure = error; }
        if (!closed) child.kill(); // Bounded fallback for the owned direct child.
        let waitTimer;
        await Promise.race([exited, new Promise(resolve => { waitTimer = setTimeout(resolve, grace); })]);
        clearTimeout(waitTimer);
        if (!closed) throw new Error('The owned backend did not stop.');
        if (failure) throw failure; // Tree cleanup may be incomplete, even if parent stopped.
        return;
      }
      // The child owns a fresh process group. This never signals an existing UI
      // or unrelated database process. SIGINT lets Python close its workspace:
      // it stops its dump, restore and clone tools first, then the rest.
      signal('SIGINT');
      let graceTimer;
      await Promise.race([exited, new Promise(resolve => { graceTimer = setTimeout(resolve, grace); })]);
      clearTimeout(graceTimer);
      const deadline = Date.now() + killWait, exclude = [process.pid, child.pid];
      let remaining = [], readable = true;
      if (!closed) {
        // The backend did not finish in time. While it runs, its list names
        // exactly the tool groups that exist: stop them before killing it.
        const record = readToolGroups(groupsFile, exclude, launched);
        readable = record.readable;
        remaining = await stopGroups(record.groups, deadline);
      }
      // Also remove descendants that survived their parent's normal exit.
      signal('SIGKILL');
      let killTimer;
      await Promise.race([exited, new Promise(resolve => { killTimer = setTimeout(resolve, Math.max(0, deadline - Date.now())); })]);
      clearTimeout(killTimer);
      // The backend's last list also covers a tool it started just before it
      // was killed, or one its own cleanup could not stop.
      const last = readToolGroups(groupsFile, exclude, launched);
      readable = readable && last.readable;
      remaining = await stopGroups([...new Set([...remaining, ...last.groups])], deadline);
      if (!closed) throw new Error('The owned backend did not stop.');
      if (remaining.length || !readable) throw new Error('Could not confirm that every owned dump, restore or clone tool stopped.');
      if (groupsFile) { try { fs.rmSync(groupsFile, { force: true }); } catch { /* the next launch removes it */ } }
    })();
    return stopping;
  }
  const ready = new Promise((resolve, reject) => {
    function fail(message) {
      if (settled) return;
      settled = true; clearTimeout(timer);
      void stop().then(() => reject(new Error(message)), () => reject(new Error(message)));
    }
    child.once('error', () => fail('Could not start the Python backend. Check the configured Python executable.'));
    child.once('exit', code => fail(`The Python backend stopped before startup (exit ${code ?? 'signal'}). Build the workspace assets and check the Python installation.`));
    child.stdout.on('data', () => {}); // Drain, but never mirror private output.
    child.stderr.on('data', chunk => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > 65536) return fail('The Python backend produced too much startup output.');
      buffer += chunk.toString('utf8');
      if (buffer.length > 8192 && !buffer.includes('\n')) return fail('Invalid backend startup response.');
      let end;
      while ((end = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, end).replace(/\r$/, ''); buffer = buffer.slice(end + 1);
        const url = parseLaunchLine(line);
        if (url) { settled = launched = true; clearTimeout(timer); resolve({ child, url, stop }); return; }
      }
    });
    timer = setTimeout(() => fail('The Python backend did not become ready in time.'), timeout);
  });
  ready.stop = stop;
  return ready;
}
module.exports = { parseLaunchLine, sameOrigin, externalLink, backendEnvironment, dataPath, isolatedBackendHome, createDataFolder,
  toolGroupsFile, readToolGroups, startBackend, windowsTaskkillPath, launchTempDirectory, sweepLegacyOptionFiles, MAX_TOOL_GROUPS,
  BACKEND_READY_TIMEOUT_MS, STARTING_NOTICE_DELAY_MS, startingNotice };
