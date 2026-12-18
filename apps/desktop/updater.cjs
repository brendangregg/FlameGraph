'use strict';
// In-place application updates. The backend (myflames/app_update.py) downloads
// the release's update asset into the app's private updates folder, checks it
// against the release's .sha256 and writes staged-update.json. This module
// re-reads that manifest from the fixed folder (never a path from the page),
// hashes the file again and hands it to the platform installer: on macOS
// Electron's autoUpdater (Squirrel.Mac), which installs it only when its code
// signature satisfies the running app's designated requirement; on Windows the
// NSIS installer, run silently after the backend has stopped; on Linux the
// AppImage the app runs from, replaced in place (a .deb or .rpm install only
// shows the release page).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { sameOrigin } = require('./backend.cjs');

const MANIFEST = 'staged-update.json';
const MAX_MANIFEST_BYTES = 4096;
const FEED_LIFETIME = 120000; // how long the page waits for Squirrel.Mac to stage the update
const FEED_CAP = 300000;      // the loopback feed never outlives this, even for a late result
const FILE_NAME = /^myflames-([0-9]+\.[0-9]+\.[0-9]+)-(macos|windows|linux)-(arm64|x64|universal)(-setup)?\.(zip|exe|AppImage)$/i;
// The backend's partial downloads (app_update.stage_update).
const PART_NAME = /^\.myflames-stage-[^/\\]*\.part$/;
const PLATFORM_FILE = { darwin: name => /-macos-[^-]+\.zip$/i.test(name), win32: name => /-windows-[^-]+-setup\.exe$/i.test(name),
  linux: name => /-linux-x64\.AppImage$/i.test(name) };
// Where a .deb or .rpm install gets a new version: there is no package repository.
const RELEASES_PAGE = 'https://github.com/vgrippa/myflames/releases/latest';
const UNTRUSTED_APPIMAGE = 'myflames does not replace its AppImage in a folder other users can change: move it to a private folder, such as ~/Applications, or download the new version from ' + RELEASES_PAGE;
const UNTRUSTED_DATA = 'myflames does not update in place from a data folder other users can change: choose a private data folder or download the new version from ' + RELEASES_PAGE;

// Linux executable storage follows connector._check_client_trust: inspect
// both the supplied spelling and the resolved path, all the way to root.
//
// User-private group rule (Linux only, group-write bit only): a group-writable
// element is still trusted when its gid is the user's primary gid and that group
// is private to the user (/etc/group has the gid under the user's own name with
// no other member, and no other /etc/passwd user has it as primary gid). A gid
// missing from /etc/group, or an unreadable or oversized file, is not trusted.
// World write is never excused by it.
const MAX_ACCOUNT_FILE = 4 * 1024 * 1024;
const DECIMAL = /^[0-9]{1,10}$/;

function privateGroupVerdict(fileSystem, euid, identity) {
  try {
    const uid = identity && identity.uid !== undefined ? identity.uid : euid;
    const gid = identity && identity.gid !== undefined ? identity.gid : process.getegid();
    const name = identity && identity.name !== undefined ? identity.name : os.userInfo().username;
    // Read at most MAX_ACCOUNT_FILE + 1 bytes, so a file that grows after any
    // size check is still refused without reading it whole.
    const boundedRead = file => {
      const fd = fileSystem.openSync(file, 'r');
      try {
        const buffer = Buffer.alloc(MAX_ACCOUNT_FILE + 1);
        let total = 0, read;
        while (total < buffer.length && (read = fileSystem.readSync(fd, buffer, total, buffer.length - total, total)) > 0) total += read;
        return buffer.subarray(0, total);
      } finally { fileSystem.closeSync(fd); }
    };
    const readFile = identity && identity.readFile ? identity.readFile : boundedRead;
    if (!Number.isInteger(uid) || !Number.isInteger(gid) || !DECIMAL.test(String(uid)) ||
        !DECIMAL.test(String(gid)) || typeof name !== 'string' || !name) return false;
    const lines = file => {
      const data = readFile(file);
      if (Buffer.byteLength(data) > MAX_ACCOUNT_FILE) throw new Error('too large');
      return String(data).split('\n');
    };
    let groups = 0;
    for (const line of lines('/etc/group')) {
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('+') || line.startsWith('-')) return false;
      const fields = line.split(':');
      if (Number(fields[2]) !== gid) continue;
      if (fields.length !== 4 || !DECIMAL.test(fields[2]) || fields[0] !== name) return false;
      // The member list is empty or exactly the user (upg-rule: no other member, no padding).
      if (fields[3] !== '' && fields[3] !== name) return false;
      groups += 1;
    }
    if (groups === 0) return false;
    let userFound = false;
    for (const line of lines('/etc/passwd')) {
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('+') || line.startsWith('-')) return false;
      const fields = line.split(':');
      if (Number(fields[3]) !== gid) continue;
      if (fields.length !== 7 || fields[0] !== name || !DECIMAL.test(fields[2]) ||
          !DECIMAL.test(fields[3]) || Number(fields[2]) !== uid) return false;
      userFound = true;
    }
    return userFound;
  } catch { return false; }
}

// GNU ls reports an extended ACL with a '+' after its mode token. Cache the
// implementation check per probe (the real spawnSync is shared process-wide).
const gnuLsProbes = new WeakMap();
function noExtendedAcl(element, probe = require('node:child_process').spawnSync) {
  const options = { encoding: 'utf8', shell: false, env: { LC_ALL: 'C', PATH: '/usr/bin:/bin' },
    timeout: 3000, maxBuffer: 64 * 1024 };
  try {
    if (!gnuLsProbes.has(probe)) {
      gnuLsProbes.set(probe, false); // failures, including throws, remain fail-closed
      const version = probe('/bin/ls', ['--version'], options);
      gnuLsProbes.set(probe, !version.error && version.status === 0 && typeof version.stdout === 'string' &&
        version.stdout.split('\n', 1)[0].includes('(GNU coreutils)'));
    }
    if (!gnuLsProbes.get(probe)) return false;
    const listing = probe('/bin/ls', ['-ld', '--', element], options);
    return !listing.error && listing.status === 0 && typeof listing.stdout === 'string' &&
      /^[-dlcbps][-rwxsStT]{9}\.?$/.test(listing.stdout.trimStart().split(/\s+/, 1)[0]);
  } catch { return false; }
}

function trustedPosixPath(file, fileSystem = fs, euid = typeof process.geteuid === 'function' ? process.geteuid() : null, identity, platform = process.platform) {
  // No POSIX user (Windows): nothing is trusted here, and nothing throws.
  if (typeof file !== 'string' || !path.posix.isAbsolute(file) || !Number.isInteger(euid)) return false;
  let privateGroup; // computed at most once per call, only when a group-writable element needs it
  const aclChecked = new Set();
  const groupWritable = (element, info) => {
    if (platform !== 'linux' || (info.mode & 0o022) !== 0o020 || info.uid === undefined || info.gid === undefined ||
        info.gid !== (identity && identity.gid !== undefined ? identity.gid : process.getegid())) return false;
    if (privateGroup === undefined) privateGroup = privateGroupVerdict(fileSystem, euid, identity);
    if (!privateGroup) return false;
    if (!aclChecked.has(element)) {
      if (!noExtendedAcl(element, identity && identity.aclProbe)) return false;
      aclChecked.add(element);
    }
    return true;
  };
  const allowed = (element, info) => {
    if (info.uid !== 0 && info.uid !== euid) return false;
    return info.isSymbolicLink() || !(info.mode & 0o022) ||
      (info.isDirectory() && info.uid === 0 && (info.mode & 0o1000)) || groupWritable(element, info);
  };
  try {
    // Every POSIX platform walks link by link; only the private-group exception
    // (groupWritable) is Linux-only.
    {
      let links = 0;
      // Do not normalize '..' before visiting it: a link can bounce through a
      // writable directory even though its eventual realpath is private.
      const walk = input => {
        if (typeof input !== 'string' || !path.posix.isAbsolute(input)) return false;
        let element = '/', info = fileSystem.lstatSync('/');
        if (!allowed(element, info)) return false;
        let pending = input.split('/');
        while (pending.length) {
          const component = pending.shift();
          if (!component) continue;
          if (!info.isDirectory()) return false;
          if (component === '.') continue;
          if (component === '..') {
            element = path.posix.dirname(element);
            info = fileSystem.lstatSync(element);
            if (!allowed(element, info)) return false;
            continue;
          }
          const next = path.posix.join(element, component);
          const nextInfo = fileSystem.lstatSync(next);
          if (!allowed(next, nextInfo)) return false;
          if (nextInfo.isSymbolicLink()) {
            if (links >= 40) return false;
            links += 1;
            const target = fileSystem.readlinkSync(next);
            if (typeof target !== 'string' || !target) return false;
            if (path.posix.isAbsolute(target)) {
              element = '/';
              info = fileSystem.lstatSync(element);
              if (!allowed(element, info)) return false;
            }
            pending = target.split('/').concat(pending);
          } else {
            element = next;
            info = nextInfo;
          }
        }
        return true;
      };
      // Keep the resolved-path check as well, after the hop walk so loops are
      // bounded here rather than delegated to realpath's platform limit.
      if (!walk(file)) return false;
      const resolved = fileSystem.realpathSync(file);
      return resolved === file || walk(resolved);
    }
  } catch { return false; }
}

// A data folder may not exist yet. Only ENOENT permits climbing to its
// nearest existing ancestor; dangling links and unreadable paths refuse.
function trustedDataPath(file, fileSystem = fs) {
  if (typeof file !== 'string' || !path.posix.isAbsolute(file)) return false;
  let element = file;
  while (true) {
    try {
      fileSystem.lstatSync(element);
      return trustedPosixPath(element, fileSystem);
    } catch (error) {
      if (error.code !== 'ENOENT') return false;
      const parent = path.posix.dirname(element);
      if (parent === element) return false;
      element = parent;
    }
  }
}

function versionParts(value) {
  const match = typeof value === 'string' && /^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-.+)?$/.exec(value.trim());
  return match ? match.slice(1, 4).map(Number) : null;
}
function isNewer(candidate, current) {
  const a = versionParts(candidate), b = versionParts(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

// Open a file in the updates folder without following a link at its name.
function openPlain(file, fileSystem = fs) {
  const before = fileSystem.lstatSync(file);
  if (!before.isFile()) throw new Error('The staged update is not a plain file.');
  const fd = fileSystem.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  const after = fileSystem.fstatSync(fd);
  if (!after.isFile() || after.ino !== before.ino || after.dev !== before.dev) {
    fileSystem.closeSync(fd); throw new Error('The staged update changed while it was read.');
  }
  // On macOS and Linux the staged files are written by this user's backend
  // (mode 0600): a file owned by someone else, or one others could write, is
  // never read, whatever the folder's mode says.
  if (typeof process.geteuid === 'function' && (after.uid !== process.geteuid() || (after.mode & 0o022) !== 0)) {
    fileSystem.closeSync(fd); throw new Error('The staged update is not private to this user.');
  }
  return { fd, size: after.size };
}

// The updates folder must be a real folder, not a link, and on macOS and
// Linux owned by this user with no access for anyone else: its files are
// installed without another check of who put them there.
function checkFolder(folder, platform = process.platform) {
  let stat;
  try { stat = fs.lstatSync(folder); } catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error('The updates folder is not a plain folder.');
  if (platform !== 'win32' && typeof process.getuid === 'function' &&
      (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0)) {
    throw new Error('The updates folder is not private to this user.');
  }
  return true;
}

// staged-update-1.0, as app_update.stage_update writes it; null when absent.
function readManifest(folder, platform = process.platform) {
  if (!checkFolder(folder, platform)) return null;
  const file = path.join(folder, MANIFEST);
  try { fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  const { fd, size } = openPlain(file);
  let text;
  try {
    if (size > MAX_MANIFEST_BYTES) throw new Error('The staged update record is too large.');
    text = fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
  let record;
  try { record = JSON.parse(text); } catch { throw new Error('The staged update record is unreadable.'); }
  const match = record && typeof record.file === 'string' && FILE_NAME.exec(record.file);
  if (!record || record.schema_version !== 'staged-update-1.0' || !match || record.platform !== platform ||
      !PLATFORM_FILE[platform] || !PLATFORM_FILE[platform](record.file) || record.version !== match[1] ||
      !Number.isSafeInteger(record.size) || record.size <= 0 || typeof record.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(record.sha256)) {
    throw new Error('The staged update record is not valid.');
  }
  return { version: record.version, file: record.file, size: record.size, sha256: record.sha256 };
}

function sha256(fd) {
  const hash = crypto.createHash('sha256');
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  let position = 0, read;
  while ((read = fs.readSync(fd, buffer, 0, buffer.length, position)) > 0) {
    hash.update(buffer.subarray(0, read)); position += read;
  }
  return hash.digest('hex');
}

// The staged update, checked again here: a newer version, a plain file of the
// recorded size whose SHA-256 matches. Returns its absolute path and version.
function verifyStaged(folder, currentVersion, platform = process.platform) {
  const record = readManifest(folder, platform);
  if (!record) throw new Error('No update has been downloaded.');
  if (!isNewer(record.version, currentVersion)) throw new Error('The downloaded update is not newer than this version.');
  const file = path.join(folder, record.file);
  const { fd, size } = openPlain(file);
  try {
    if (size !== record.size) throw new Error('The downloaded update has the wrong size.');
    if (sha256(fd) !== record.sha256) throw new Error('The downloaded update does not match its checksum.');
  } finally { fs.closeSync(fd); }
  return { version: record.version, file, size: record.size, sha256: record.sha256 };
}

// Only the workspace's own top frame (with the workspace security origin,
// never an opaque "null" origin such as a sandboxed preview) may use the
// update bridge.
function isWorkspaceSender(event, contents, origin) {
  return !!event && event.sender === contents && !!event.senderFrame && event.senderFrame === contents.mainFrame &&
    sameOrigin(event.senderFrame.url, origin) && event.senderFrame.origin === origin;
}

// Unlink only the names the updater writes: the record, staged release files
// and partial downloads. Anything else in the folder stays.
function removeOwnedFiles(folder) {
  let names;
  try { names = fs.readdirSync(folder); } catch { return 0; }
  let removed = 0;
  for (const name of names) {
    if (name !== MANIFEST && !FILE_NAME.test(name) && !PART_NAME.test(name)) continue;
    const file = path.join(folder, name);
    try { if (!fs.lstatSync(file).isDirectory()) { fs.unlinkSync(file); removed += 1; } } catch { /* already gone */ }
  }
  return removed;
}

// Remove a staged update that is no longer newer (it was installed, or a newer
// version was installed by hand) or whose record cannot be read. Only the
// names the updater writes are removed, and never in a folder that fails
// checkFolder (a link or a shared folder is left alone).
function removeStale(folder, currentVersion, platform = process.platform) {
  try { if (!checkFolder(folder, platform)) return false; } catch { return false; }
  let record = null;
  try { record = readManifest(folder, platform); } catch { /* unreadable: remove below */ }
  if (record && isNewer(record.version, currentVersion)) return false;
  return removeOwnedFiles(folder) > 0;
}

// Remove everything the updater owns from a folder it no longer uses: the
// roaming updates folder of Windows installs from before the move to the
// machine-local folder (security audit SA2-4). The files are only unlinked,
// never read or run, and a folder that fails checkFolder is left alone.
function purgeLegacy(folder, platform = process.platform) {
  try { if (!checkFolder(folder, platform)) return false; } catch { return false; }
  return removeOwnedFiles(folder) > 0;
}

// Where the folders the app executes files from live (updates and tools, and
// the runtime folder on POSIX). On Windows the default data folder is the
// roaming AppData, which can be a redirected share another principal can
// write to, and its owner cannot be checked here; with the default root these
// folders move to the machine-local folder instead (security audit SA2-4).
// A custom MYFLAMES_DESKTOP_DATA root keeps them under itself, where in-place
// updates are refused on Windows (unsupportedReason). macOS and Linux keep
// the one root, covered by the owner and mode checks.
// The machine-local folder the app may execute files from, or null: only a
// drive-absolute path (X:\...) without '..' segments. A UNC share, a
// drive-relative or rooted path and an empty value are refused (release
// security gate F2), so the roaming root stays and in-place updates are off.
function trustedLocalAppData(value) {
  if (typeof value !== 'string' || !/^[A-Za-z]:[\\/]/.test(value)) return null;
  if (value.split(/[\\/]+/).some((part) => part === '..')) return null;
  return value;
}

// Whether the machine-local folder, as resolved after it was created, is
// local on Windows: a folder of its own (not the roaming fallback) whose real
// path is drive-absolute. A junction to a UNC share resolves to \\server\...
// and fails, so in-place updates stay off. macOS and Linux keep one root.
function machineFolderLocal({ platform, machineDirectory, dataDirectory, fileSystem = fs }) {
  if (platform === 'linux') return trustedPosixPath(machineDirectory, fileSystem);
  if (platform !== 'win32') return true;
  return machineDirectory !== dataDirectory && !!trustedLocalAppData(machineDirectory);
}

// The XDG data folder ($XDG_DATA_HOME, else ~/.local/share), or null. The
// XDG Base Directory specification ignores a relative $XDG_DATA_HOME; one
// with '..' segments is ignored too.
function linuxDataHome(xdgDataHome, home) {
  if (typeof xdgDataHome === 'string' && path.posix.isAbsolute(xdgDataHome) &&
      !xdgDataHome.split('/').includes('..')) return xdgDataHome;
  if (typeof home === 'string' && path.posix.isAbsolute(home) && !home.split('/').includes('..')) {
    return path.posix.join(home, '.local', 'share');
  }
  return null;
}

// On Linux the default data folder is Electron's appData ($XDG_CONFIG_HOME,
// else ~/.config); the folders the app executes files from (updates, tools,
// runtime) live in the XDG data folder instead, as they move to the
// machine-local folder on Windows. A custom MYFLAMES_DESKTOP_DATA root keeps
// them under itself, covered by the owner and mode checks as on macOS.
function machineDataRoot({ platform, dataDirectory, localAppData, folder, customDataFolder = false, xdgDataHome, home, fileSystem = fs }) {
  const local = trustedLocalAppData(localAppData);
  if (platform === 'win32' && !customDataFolder && local) return path.join(local, folder);
  if (platform === 'linux' && !customDataFolder) {
    const userHome = home === undefined ? os.homedir() : home;
    const data = linuxDataHome(xdgDataHome === undefined ? process.env.XDG_DATA_HOME : xdgDataHome, userHome);
    for (const candidate of [data, linuxDataHome(null, userHome)]) {
      if (candidate) {
        const root = path.posix.join(candidate, folder);
        if (trustedDataPath(root, fileSystem)) return root;
      }
    }
  }
  // appData/custom roots are checked by machineFolderLocal before an update.
  return dataDirectory;
}

// Why this copy cannot update itself in place, or null when it can. On
// Windows a data folder chosen with MYFLAMES_DESKTOP_DATA may be shared with
// other users, and its owner cannot be checked here: no silent installs then.
// A copy installed from the Microsoft Store (Electron's process.windowsStore)
// is updated by the Store; the GitHub installer would add a second copy.
// On Linux only an AppImage replaces itself (installKind from
// install-kind.cjs; appImageProblem is appImageTarget's refusal, or null).
function unsupportedReason({ platform, packaged, inApplications, bundleWritable, customDataFolder = false,
  machineLocal = true, windowsStore = false, installKind = null, appImageProblem = null }) {
  if (!packaged) return 'Development builds do not update in place.';
  if (platform === 'darwin') {
    if (!inApplications) return 'Move myflames to the Applications folder to update it in place.';
    if (!bundleWritable) return 'myflames cannot replace itself in this folder.';
    return null;
  }
  if (platform === 'win32') {
    if (windowsStore === true) return 'The Microsoft Store installs updates for this copy of myflames.';
    if (customDataFolder) return 'myflames does not update in place when MYFLAMES_DESKTOP_DATA chooses its data folder.';
    if (!machineLocal) return 'myflames does not update in place without a local %LOCALAPPDATA% folder.';
    return null;
  }
  if (platform === 'linux') {
    // No trailing period: the page shows the address as it is.
    if (installKind === 'package') return 'Installed from a .deb or .rpm package: download the new version from ' + RELEASES_PAGE;
    if (installKind === 'appimage') return !machineLocal ? UNTRUSTED_DATA : appImageProblem || null;
    if (installKind === 'dev') return 'Development builds do not update in place.';
  }
  return 'This system does not update in place.';
}

// Squirrel.Mac reads a JSON feed and then the zip it names. Serve exactly
// those two answers, once, on loopback under an unguessable path.
function serveOnce(file, size, { lifetime = FEED_LIFETIME } = {}) {
  const token = crypto.randomBytes(32).toString('hex');
  let served = false;
  // Exact request lines and Host only: nothing is parsed, so no request can throw here.
  const server = http.createServer((request, response) => {
    try {
      const { port } = server.address();
      if (request.headers.host !== `127.0.0.1:${port}`) { response.writeHead(400); response.end(); return; }
      if (request.method === 'GET' && request.url === `/${token}/feed.json`) {
        const body = JSON.stringify({ url: `http://127.0.0.1:${port}/${token}/update.zip` });
        response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
        response.end(body); return;
      }
      if (request.method === 'GET' && request.url === `/${token}/update.zip` && !served) {
        served = true;
        response.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Length': size });
        fs.createReadStream(file).on('error', () => response.destroy()).pipe(response); return;
      }
      response.writeHead(404); response.end();
    } catch {
      try { response.writeHead(400); response.end(); } catch { response.destroy(); }
    }
  });
  server.on('clientError', (_error, socket) => { try { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); } catch { socket.destroy(); } });
  const timer = setTimeout(() => close(), lifetime);
  timer.unref?.();
  function close() { clearTimeout(timer); server.close(); server.closeAllConnections?.(); }
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}/${token}/feed.json`, close }));
  });
}

// Squirrel.Mac's error in plain words, without the cache paths it names.
function squirrelReason(error) {
  const message = error && typeof error.message === 'string' ? error.message : '';
  if (/code signature|did not pass validation|code requirement/i.test(message)) {
    return 'The update is not signed by the developer of this copy of myflames, so it was not installed.';
  }
  if (/lower version|downgrade/i.test(message)) {
    return 'The update is older than this copy of myflames, so it was not installed.';
  }
  const plain = message.replace(/(?:file|https?):\/\/\S+/g, '').replace(/\s+/g, ' ').trim();
  return plain ? 'The update could not be installed: ' + plain.replace(/[.:]+$/, '') + '.' : 'The update could not be installed.';
}

// Hand a verified zip to Squirrel.Mac; resolves when it has staged the update.
// The page waits *lifetime*; Squirrel.Mac cannot be cancelled, so after that
// its result is still followed (onLate on a late success) and the feed stays
// up until it settles or FEED_CAP passes.
async function prepareMac(autoUpdater, staged, { lifetime = FEED_LIFETIME, cap = FEED_CAP, onLate } = {}) {
  const feed = await serveOnce(staged.file, staged.size, { lifetime: Math.max(cap, lifetime) });
  let waiting = true;
  const settled = new Promise((resolve) => {
    const onDownloaded = () => done(null, true);
    const onError = error => done(new Error(squirrelReason(error)), false);
    const onNone = () => done(new Error('The update could not be installed.'), false);
    function done(error, downloaded) {
      autoUpdater.removeListener('update-downloaded', onDownloaded);
      autoUpdater.removeListener('error', onError);
      autoUpdater.removeListener('update-not-available', onNone);
      feed.close();
      if (!waiting && downloaded && onLate) onLate();
      resolve(error);
    }
    autoUpdater.on('update-downloaded', onDownloaded);
    autoUpdater.on('error', onError);
    autoUpdater.on('update-not-available', onNone);
  });
  autoUpdater.setFeedURL({ url: feed.url, serverType: 'json' });
  autoUpdater.checkForUpdates();
  let timer;
  const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve('timeout'), lifetime); timer.unref?.(); });
  const outcome = await Promise.race([settled, timeout]);
  clearTimeout(timer);
  waiting = false;
  if (outcome === 'timeout') throw new Error('Installing the update took too long. myflames keeps trying; check again in a moment.');
  if (outcome) throw outcome;
}

// The NSIS installer electron-builder makes: /S silent, --updated keeps the
// app's data, --force-run starts the new version when it finishes.
function windowsInstallerArgs(relaunch) {
  return ['--updated', '/S', ...(relaunch ? ['--force-run'] : [])];
}
function launchWindowsInstaller(file, relaunch, run = spawn) {
  // Started from its own folder, never the install folder it replaces.
  const child = run(file, windowsInstallerArgs(relaunch), { cwd: path.dirname(file), detached: true, stdio: 'ignore', windowsHide: true, shell: false });
  child.unref();
  return child;
}

// The AppImage this copy runs from, as the AppImage runtime names it in
// APPIMAGE, when myflames may replace it: a plain *.AppImage file (never a
// link, which would be replaced by a file instead of updating what it points
// to) in a plain folder this user can write. Throws the reason otherwise.
function appImageTarget(env = process.env, fileSystem = fs, execPath = process.execPath) {
  const file = env && env.APPIMAGE;
  const missing = 'myflames cannot find the AppImage it runs from.';
  if (typeof file !== 'string' || !path.posix.isAbsolute(file) || !path.posix.basename(file).endsWith('.AppImage')) throw new Error(missing);
  let info;
  try { info = fileSystem.lstatSync(file); } catch { throw new Error(missing); }
  if (info.isSymbolicLink()) {
    throw new Error('myflames was started through a link to its AppImage, so it does not replace it: download the new version from ' + RELEASES_PAGE);
  }
  if (!info.isFile()) throw new Error(missing);
  const dir = path.posix.dirname(file);
  let folder;
  try { folder = fileSystem.lstatSync(dir); } catch { throw new Error(missing); }
  if (folder.isSymbolicLink() || !folder.isDirectory()) throw new Error('myflames cannot replace its AppImage in this folder.');
  try { fileSystem.accessSync(dir, fs.constants.W_OK); }
  catch { throw new Error('myflames cannot replace its AppImage: its folder is not writable. Download the new version from ' + RELEASES_PAGE); }
  // Required here, not at the top: install-kind.cjs ships only in the Linux
  // packages (electron-builder linux.files), and this runs only on Linux.
  const { installKind } = require('./install-kind.cjs');
  if (installKind({ platform: 'linux', env, isPackaged: true, fs: fileSystem, execPath }) !== 'appimage') {
    throw new Error('myflames cannot find the AppImage it runs from: APPDIR does not contain this executable.');
  }
  if (!trustedPosixPath(file, fileSystem)) throw new Error(UNTRUSTED_APPIMAGE);
  return { file, dir, ino: info.ino, dev: info.dev };
}

// Replace the running AppImage with the verified staged one: checked again
// (record, platform, newer version, size and SHA-256), copied to a new file
// in the AppImage's own folder (so the rename stays on one filesystem) while
// the copied bytes are hashed once more, synced, made executable, then
// renamed over APPIMAGE. Nothing is changed when any check fails. *version*
// is the version the person chose to install.
function replaceAppImage({ folder, currentVersion, version, env = process.env, fileSystem = fs, execPath = process.execPath }) {
  const target = appImageTarget(env, fileSystem, execPath);
  if (!trustedPosixPath(folder, fileSystem)) throw new Error(UNTRUSTED_DATA);
  const staged = verifyStaged(folder, currentVersion, 'linux');
  if (version !== undefined && staged.version !== version) throw new Error('The downloaded update changed. Check for updates again.');
  const temporary = path.posix.join(target.dir, '.' + path.posix.basename(target.file) + '.' + crypto.randomBytes(8).toString('hex') + '.part');
  const { fd: source, size } = openPlain(staged.file, fileSystem);
  let output = null, created = false, installed;
  try {
    if (size !== staged.size) throw new Error('The downloaded update has the wrong size.');
    output = fileSystem.openSync(temporary,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
    created = true;
    const hash = crypto.createHash('sha256');
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    let position = 0, read;
    while ((read = fileSystem.readSync(source, buffer, 0, buffer.length, position)) > 0) {
      hash.update(buffer.subarray(0, read));
      let offset = 0;
      while (offset < read) offset += fileSystem.writeSync(output, buffer, offset, read - offset);
      position += read;
    }
    if (position !== staged.size || hash.digest('hex') !== staged.sha256) throw new Error('The downloaded update does not match its checksum.');
    fileSystem.fsyncSync(output);
    fileSystem.fchmodSync(output, 0o755);
    const written = fileSystem.fstatSync(output);
    fileSystem.closeSync(output); output = null;
    const now = appImageTarget(env, fileSystem, execPath);
    if (now.file !== target.file || now.ino !== target.ino || now.dev !== target.dev) {
      throw new Error('The AppImage changed while the update was written, so it was not replaced.');
    }
    const pending = fileSystem.lstatSync(temporary);
    if (pending.isSymbolicLink() || !pending.isFile() || pending.ino !== written.ino || pending.dev !== written.dev) {
      throw new Error('The AppImage update changed while it was written, so it was not installed.');
    }
    fileSystem.renameSync(temporary, target.file);
    created = false;
    installed = fileSystem.lstatSync(target.file);
    if (installed.isSymbolicLink() || !installed.isFile() || installed.ino !== written.ino || installed.dev !== written.dev) {
      throw new Error('The AppImage changed after it was replaced, so it will not be relaunched.');
    }
  } catch (error) {
    if (output !== null) { try { fileSystem.closeSync(output); } catch { /* closing */ } }
    if (created) { try { fileSystem.unlinkSync(temporary); } catch { /* already gone */ } }
    if (error && typeof error.code === 'string') throw new Error('myflames could not replace its AppImage (' + error.code + ').');
    throw error;
  } finally {
    fileSystem.closeSync(source);
  }
  // The rename itself is durable once the folder is synced; best effort.
  try { const dirFd = fileSystem.openSync(target.dir, 'r'); try { fileSystem.fsyncSync(dirFd); } finally { fileSystem.closeSync(dirFd); } } catch { /* synced by the kernel later */ }
  return { file: target.file, version: staged.version, dev: installed.dev, ino: installed.ino };
}

// The new AppImage starts with this copy's environment minus what the
// AppImage runtime set for it; the new runtime sets those for itself.
function appImageEnvironment(env = process.env) {
  const copy = { ...env };
  for (const key of ['APPIMAGE', 'APPDIR', 'ARGV0', 'OWD']) delete copy[key];
  return copy;
}
// Start the replaced AppImage: argv only, no shell, no added Chromium switches.
// A failed start (noexec mount, no process slots) arrives as the child's
// 'error' event, after spawn returns: the promise settles on 'spawn' or
// 'error' (or after *wait* ms), so the caller can report it before quitting.
function launchAppImage(file, run = spawn, env = process.env, wait = 10000) {
  const failed = code => new Error('myflames installed the update but could not start it'
    + (typeof code === 'string' && /^[A-Z0-9_]{1,32}$/.test(code) ? ' (' + code + ')' : '')
    + '. Open myflames again from ' + file);
  let child;
  try { child = run(file, [], { cwd: path.posix.dirname(file), detached: true, stdio: 'ignore', shell: false, env: appImageEnvironment(env) }); }
  catch (error) { return Promise.reject(failed(error && error.code)); }
  return new Promise((resolve, reject) => {
    let settled = false;
    const settle = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) { reject(error); return; }
      child.unref();
      resolve(child);
    };
    const timer = setTimeout(() => settle(failed('ETIMEDOUT')), wait);
    child.once('spawn', () => settle(null));
    // Kept after a successful start too: a later 'error' must never become an uncaught exception.
    child.on('error', error => settle(failed(error && error.code)));
  });
}

module.exports = { MANIFEST, FILE_NAME, RELEASES_PAGE, isNewer, checkFolder, readManifest, verifyStaged, removeStale, purgeLegacy, machineDataRoot, trustedLocalAppData, machineFolderLocal,
  unsupportedReason, isWorkspaceSender, serveOnce, prepareMac, windowsInstallerArgs, launchWindowsInstaller,
  trustedPosixPath, openPlain, appImageTarget, replaceAppImage, appImageEnvironment, launchAppImage };
