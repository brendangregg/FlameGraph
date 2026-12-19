'use strict';
const { app, BrowserWindow, dialog, session, shell, Menu, ipcMain, autoUpdater, webContents } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { backendEnvironment, startBackend, sameOrigin, externalLink, isolatedBackendHome, createDataFolder, toolGroupsFile, launchTempDirectory, startingNotice } = require('./backend.cjs');
const { SmokePhases } = require('./smoke-timing.cjs');
const updater = require('./updater.cjs');
const { guardWebContents, allowSessionRequest, allowFullscreen } = require('./web-contents-guard.cjs');

app.setName('myflames');
// Match the installed desktop entry on both X11 and Wayland, before ready.
if (process.platform === 'linux') app.setDesktopName('myflames.desktop');
process.on('SIGTERM', () => app.quit());
process.on('SIGINT', () => app.quit());
app.enableSandbox();
// WebTransport (HTTP/3) bypasses session.webRequest just like WebRTC, and the
// workspace uses neither API. Disable the Blink runtime feature so no
// renderer can open a WebTransport session (the feature name comes from
// Chromium's runtime_enabled_features.json5; security audit SA2).
app.commandLine.appendSwitch('disable-blink-features', 'WebTransport');
// Electron sets process.windowsStore only in a copy installed from an
// AppX/MSIX package (the Microsoft Store). The Store updates that copy, and it
// keeps its own data folder name, so it never opens an NSIS install's data:
// Windows would change existing files there in place but put new ones (a
// SQLite journal, the vault's temporary file) in the package's LocalCache.
const windowsStore = process.platform === 'win32' && process.windowsStore === true;
// Linux only: 'appimage' updates in place, 'package' (.deb or .rpm) shows the
// release page, 'dev' does neither (install-kind.cjs).
const linuxInstall = process.platform === 'linux'
  ? require('./install-kind.cjs').installKind({ platform: process.platform, env: process.env, isPackaged: app.isPackaged, fs, execPath: process.execPath }) : null;
const dataFolderName = !app.isPackaged ? 'myflames-desktop-development' : windowsStore ? 'myflames-desktop-store' : 'myflames-desktop';
const customDataFolder = !!process.env.MYFLAMES_DESKTOP_DATA;
// createDataFolder returns the folder's real path: a Microsoft Store copy's
// AppData folders really live in its package's LocalCache.
const dataDirectory = createDataFolder(process.env.MYFLAMES_DESKTOP_DATA ||
  path.join(app.getPath('appData'), dataFolderName), os.homedir());
app.setPath('userData', dataDirectory);
app.setPath('sessionData', path.join(dataDirectory, 'chromium'));
// On Windows the default data folder is the roaming AppData, which can be a
// redirected share: the folders the app executes files from (updates, tools,
// runtime) live under the machine-local folder instead (security audit
// SA2-4). Linux puts them in the XDG data folder ($XDG_DATA_HOME, else
// ~/.local/share); macOS keeps one root, covered by the owner and mode
// checks. Electron's app.getPath has no machine-local name (asking for one
// throws at startup), so Windows reads %LOCALAPPDATA%; machineDataRoot keeps
// the roaming root unless it is a drive-absolute local path.
const localAppData = process.platform === 'win32' ? process.env.LOCALAPPDATA || '' : null;
const machineDirectory = createDataFolder(updater.machineDataRoot({ platform: process.platform, dataDirectory,
  localAppData,
  folder: dataFolderName, customDataFolder }), os.homedir());
// The backend downloads and checks an update here (MYFLAMES_UPDATES_DIR);
// updater.cjs reads it back from this fixed folder only.
const updatesDirectory = path.join(machineDirectory, 'updates');
fs.mkdirSync(updatesDirectory, { recursive: true, mode: 0o700 });
// mkdir leaves an existing folder's mode alone. Tighten it to 0700 only when
// it is a real folder this user owns that nobody else could write (no group or
// world write): a chmod of a folder another user could write would hide that
// access, and the files they planted would pass for ours. Any other folder
// stays as it is, so updater.checkFolder refuses it. Windows is unchanged.
try {
  const info = fs.lstatSync(updatesDirectory);
  if (process.platform !== 'win32' && typeof process.geteuid === 'function' && !info.isSymbolicLink() &&
      info.isDirectory() && info.uid === process.geteuid() && (info.mode & 0o022) === 0) {
    fs.chmodSync(updatesDirectory, 0o700);
  }
} catch { /* checked before use */ }
// Managed tools are optional: storage problems must not prevent app startup.
// Never follow a tools link or chmod a folder owned by another user. The
// backend checks the path again and reports the reason before any download.
function prepareToolsDirectory(dataDirectory) {
  const directory = path.join(dataDirectory, 'tools');
  try {
    const info = fs.lstatSync(directory);
    // Tighten only a folder nobody else could write (no group or world write):
    // a chmod would hide earlier shared access. The backend refuses the rest.
    if (!info.isSymbolicLink() && info.isDirectory() && process.platform !== 'win32' &&
        typeof process.geteuid === 'function' && info.uid === process.geteuid() && (info.mode & 0o022) === 0) {
      fs.chmodSync(directory, 0o700);
    }
  } catch (error) {
    if (error.code === 'ENOENT') {
      try { fs.mkdirSync(directory, { mode: 0o700 }); } catch { /* checked by the backend before use */ }
    }
  }
  return directory;
}
const toolsDirectory = prepareToolsDirectory(machineDirectory);
let backend, launching, window, quitting = false, exiting = false, fatal = false, blockedSmokeRequests = 0;
// The update the person chose to install ({ version, relaunch }), and the
// macOS restart that lets Squirrel.Mac quit the app itself.
let preparedUpdate = null, preparing = null, restartingForUpdate = false;
const smoke = process.argv.includes('--smoke') && (!app.isPackaged || process.env.MYFLAMES_DESKTOP_SMOKE === '1');
// A notice while the backend starts with no window yet: Windows only (see
// startingNotice), never in the smokes. Closed when startup ends either way.
const starting = startingNotice({ platform: smoke ? 'smoke' : process.platform,
  show: signal => dialog.showMessageBox({ type: 'info', title: 'myflames', message: 'myflames is still starting',
    detail: 'The window opens as soon as it is ready. The first start after an install or update can take up to two minutes.',
    buttons: ['OK'], defaultId: 0, noLink: true, signal }) });
// A packaged app must never open the unauthenticated loopback DevTools
// endpoint these Chromium switches create. The packaged smokes attach through
// it, so they set MYFLAMES_DESKTOP_AUTOMATION=1 as the explicit opt-in; any
// other packaged launch with the switch refuses to start instead of serving
// the endpoint (security audit SA2-3).
function refuseRemoteDebugging(application, env) {
  if (!application.isPackaged || env.MYFLAMES_DESKTOP_AUTOMATION) return false;
  return application.commandLine.hasSwitch('remote-debugging-port') ||
    application.commandLine.hasSwitch('remote-debugging-pipe');
}
// Linux only: myflames runs only with the Chromium sandbox. The AppImage
// launcher and the .deb and .rpm packages never pass --no-sandbox, so a launch
// that does is refused before any window or backend starts. macOS and Windows
// are not affected.
function refuseNoSandbox(application, platform) {
  return platform === 'linux' && ['no-sandbox', 'disable-gpu-sandbox', 'disable-seccomp-filter-sandbox',
    'disable-namespace-sandbox', 'disable-setuid-sandbox', 'no-zygote-sandbox', 'no-zygote']
    .some(switchName => application.commandLine.hasSwitch(switchName));
}
const NO_SANDBOX_MESSAGE = 'myflames runs only with the Chromium sandbox; start it without switches that disable it.';
if (refuseRemoteDebugging(app, process.env)) {
  process.stderr.write('Refusing to start: the packaged myflames app does not accept remote debugging switches.\n');
  app.quit();
} else if (refuseNoSandbox(app, process.platform)) {
  process.stderr.write(NO_SANDBOX_MESSAGE + '\n');
  // Before ready, showErrorBox only writes to stderr on Linux: show the dialog once ready.
  app.whenReady().then(() => dialog.showErrorBox('Could not open myflames', NO_SANDBOX_MESSAGE))
    .catch(() => {}).finally(() => app.exit(1));
} else if (!app.requestSingleInstanceLock()) app.quit();
else {
  // After the lock: a second launch must not remove an update being staged.
  updater.removeStale(updatesDirectory, app.getVersion());
  // A staged installer left in the roaming updates folder Windows used
  // before the machine-local move must never run: it is deleted unread.
  if (machineDirectory !== dataDirectory) updater.purgeLegacy(path.join(dataDirectory, 'updates'), process.platform);
  // An autoUpdater error with no listener would throw in the main process;
  // prepareMac listens while it works, and this keeps any later one harmless.
  autoUpdater.on('error', () => {});
  app.on('second-instance', () => { if (window) { if (window.isMinimized()) window.restore(); window.focus(); } else starting.secondInstance(); });
  app.on('window-all-closed', () => { if (!restartingForUpdate) app.quit(); });
  // Every quit waits for the backend and its tools to stop: a second Quit
  // while it waits is held too. Only Squirrel.Mac's own quit (exiting) passes.
  app.on('before-quit', event => {
    if (exiting) return;
    event.preventDefault();
    if (quitting) return;
    quitting = true;
    starting.close();
    // installOnQuit settles before the exit: a Linux relaunch reports a failed start.
    stopBackend().finally(async () => { try { await installOnQuit(); } finally { app.exit(fatal ? 1 : 0); } });
  });
  app.whenReady().then(start).catch(fail);
}
async function flushRendererPreferences() {
  // The renderer owns the serialized preference queue. Bound both sides so
  // an unresponsive renderer or backend can never prevent normal shutdown.
  if (window && !window.isDestroyed() && !window.webContents.isDestroyed()) {
    let timer;
    try {
      await Promise.race([
        window.webContents.executeJavaScript('window.__myflamesFlushUiPreferences?.()'),
        new Promise(resolve => { timer = setTimeout(resolve, 1600); }),
      ]);
    } catch { /* A crashed or closing renderer cannot flush. */ }
    finally { clearTimeout(timer); }
  }
}
async function stopBackend() {
  await flushRendererPreferences();
  return Promise.resolve(backend ? backend.stop() : launching?.stop()).catch(() => { fatal = true;
    if (!smoke) dialog.showErrorBox('Backend shutdown incomplete', 'The desktop could not confirm that all owned backend processes stopped. Check your running database operations.');
  });
}
function bundleWritable() {
  if (process.platform !== 'darwin') return true;
  const bundle = path.resolve(process.execPath, '..', '..', '..'); // myflames.app
  try { fs.accessSync(bundle, fs.constants.W_OK); fs.accessSync(path.dirname(bundle), fs.constants.W_OK); return true; }
  catch { return false; }
}
function updateSupport() {
  const reason = updater.unsupportedReason({ platform: process.platform, packaged: app.isPackaged,
    inApplications: process.platform === 'darwin' && app.isInApplicationsFolder(), bundleWritable: bundleWritable(),
    customDataFolder: !!process.env.MYFLAMES_DESKTOP_DATA,
    machineLocal: updater.machineFolderLocal({ platform: process.platform, machineDirectory, dataDirectory }), windowsStore,
    ...(process.platform === 'linux' ? { installKind: linuxInstall, appImageProblem: appImageProblem() } : {}) });
  // releasePage: a .deb or .rpm copy is updated from the release page, never
  // by the AppImage that Download update would otherwise save.
  return { ok: true, supported: !reason, reason, ready: preparedUpdate ? preparedUpdate.version : null, store: windowsStore,
    releasePage: process.platform === 'linux' && linuxInstall === 'package' };
}
// Linux AppImage: why it cannot be replaced (updater.appImageTarget), or null.
function appImageProblem() {
  if (linuxInstall !== 'appimage') return null;
  try { updater.appImageTarget(process.env, fs, process.execPath); return null; }
  catch (error) { return error instanceof Error ? error.message : 'myflames cannot replace its AppImage.'; }
}
// Check the staged update again and give it to the platform installer. The
// page passes nothing: the file and its checksum come from the updates folder.
async function prepareUpdate() {
  const reason = updateSupport().reason;
  if (reason) return { ok: false, reason };
  const staged = updater.verifyStaged(updatesDirectory, app.getVersion());
  if (preparedUpdate && preparedUpdate.version === staged.version) return { ok: true, version: staged.version };
  if (process.platform === 'darwin') {
    // A result after the page stopped waiting still makes the update ready.
    await updater.prepareMac(autoUpdater, staged, { onLate: () => { preparedUpdate = { version: staged.version, relaunch: false }; } });
  }
  preparedUpdate = { version: staged.version, relaunch: false };
  return { ok: true, version: staged.version };
}
async function restartToUpdate() {
  if (!preparedUpdate) return { ok: false, reason: 'No update is ready to install.' };
  if (quitting) return { ok: false, reason: 'myflames is already quitting.' };
  if (process.platform === 'win32') { preparedUpdate.relaunch = true; app.quit(); return { ok: true }; }
  if (process.platform === 'linux') {
    // The AppImage is replaced first, so a refusal is reported and nothing
    // changes; the new copy starts after the backend stopped (installOnQuit).
    if (linuxInstall !== 'appimage') return { ok: false, reason: updateSupport().reason || 'This copy of myflames cannot update itself.' };
    try { preparedUpdate.replaced = updater.replaceAppImage({ folder: updatesDirectory, currentVersion: app.getVersion(), version: preparedUpdate.version, execPath: process.execPath }); }
    catch (error) { return { ok: false, reason: error instanceof Error ? error.message : 'The update could not be installed.' }; }
    preparedUpdate.relaunch = true;
    app.quit();
    return { ok: true };
  }
  // macOS: stop the backend and its tools first, then Squirrel.Mac closes the
  // windows, quits, replaces the app and opens the new version.
  quitting = true; restartingForUpdate = true;
  await stopBackend();
  if (fatal) { app.exit(1); return { ok: false, reason: 'The backend did not stop.' }; }
  autoUpdater.once('error', () => app.exit(0)); // installed at the next start instead
  setTimeout(() => app.exit(0), 15000).unref();
  exiting = true;
  autoUpdater.quitAndInstall();
  return { ok: true };
}
// Windows installs a prepared update when the app quits, after the backend
// stopped: silently, and starting the new version after Restart to update.
function installOnQuit() {
  if (process.platform === 'linux') return replaceAppImageOnQuit();
  if (process.platform !== 'win32' || !preparedUpdate || fatal) return;
  try {
    const staged = updater.verifyStaged(updatesDirectory, app.getVersion());
    if (staged.version === preparedUpdate.version) updater.launchWindowsInstaller(staged.file, preparedUpdate.relaunch);
  } catch { /* offered again at the next start */ }
}
// Linux AppImage: a prepared update replaces the AppImage when the app quits
// (already done by Restart to update), and Restart to update starts it; the
// app exits only after the new copy started or its failure was shown.
async function replaceAppImageOnQuit() {
  if (linuxInstall !== 'appimage' || !preparedUpdate || fatal) return;
  try {
    if (!preparedUpdate.replaced) {
      preparedUpdate.replaced = updater.replaceAppImage({ folder: updatesDirectory, currentVersion: app.getVersion(), version: preparedUpdate.version, execPath: process.execPath });
    }
    if (preparedUpdate.relaunch) {
      // Released first: the new copy would otherwise find this one and quit.
      app.releaseSingleInstanceLock();
      const target = updater.appImageTarget(process.env, fs, process.execPath);
      const written = preparedUpdate.replaced;
      if (target.file !== written.file || target.dev !== written.dev || target.ino !== written.ino) {
        throw new Error('The AppImage changed after the update, so it will not be relaunched.');
      }
      await updater.launchAppImage(target.file);
    }
  } catch (error) {
    dialog.showErrorBox('Could not update myflames', error instanceof Error ? error.message : 'The AppImage update could not be installed or relaunched.');
  }
}
function fail(error) {
  starting.close();
  if (quitting) return;
  fatal = true;
  const message = error instanceof Error ? error.message : 'The desktop workspace could not start.';
  // Never include the launch URL or backend stderr in errors or logs.
  if (smoke) process.stderr.write('Desktop smoke failed: ' + message.replace(/http:\/\/\S+/g, '[private launch URL]') + '\n');
  else dialog.showErrorBox('Could not open myflames', message.replace(/http:\/\/\S+/g, '[private launch URL]'));
  app.quit();
}
async function start() {
  // A private per-launch temp folder (TEMP, TMP, TMPDIR) for the backend's
  // client option files: removed when the backend exits; earlier launches'
  // folders are swept inside launchTempDirectory.
  const tempDirectory = launchTempDirectory(machineDirectory);
  // Every packaged platform searches its bundled client last, after PATH.
  const env = backendEnvironment(dataDirectory, process.env, process.platform, fs,
    app.isPackaged ? process.resourcesPath : null, { machineDirectory, tempDirectory });
  env.HOME = isolatedBackendHome(dataDirectory, os.homedir());
  env.USERPROFILE = env.HOME;
  // ssh reads ~/.ssh from the user's real home (see backendEnvironment).
  env.MYFLAMES_SSH_HOME = os.homedir();
  // The real profile (USERPROFILE is the isolated one): a chosen database
  // client may live under it on Windows (connector._check_client_trust).
  env.MYFLAMES_USER_PROFILE = os.homedir();
  // A downloaded update goes to the user's real Downloads folder, not the isolated HOME.
  env.MYFLAMES_DOWNLOADS_DIR = app.getPath('downloads');
  env.MYFLAMES_UPDATES_DIR = updatesDirectory;
  env.MYFLAMES_TOOLS_DIR = toolsDirectory;
  // Windows custom data folders have no checked ownership/DACL guarantee.
  // Preserve this trusted desktop choice for the managed install guard.
  if (process.platform === 'win32' && process.env.MYFLAMES_DESKTOP_DATA) {
    env.MYFLAMES_DESKTOP_DATA = dataDirectory;
  }
  // The packaged backend entry stops itself if this process dies uncleanly.
  env.MYFLAMES_DESKTOP_PARENT = String(process.pid);
  fs.mkdirSync(env.HOME, { recursive: true, mode: 0o700 });
  const root = path.resolve(__dirname, '../..');
  const binary = path.join(process.resourcesPath, 'backend', 'myflames-backend' + (process.platform === 'win32' ? '.exe' : ''));
  starting.arm();
  launching = startBackend({
    command: app.isPackaged ? binary : (process.env.MYFLAMES_DESKTOP_PYTHON || (process.platform === 'win32' ? 'python' : 'python3')),
    args: [...(app.isPackaged ? [] : ['-m', 'myflames']), 'ui', '--port', '0', '--no-browser'],
    cwd: app.isPackaged ? process.resourcesPath : root, env,
    // Where the backend lists the dump, restore and clone tool process groups
    // it owns, so quitting stops them even if the backend must be killed.
    groupsFile: process.platform === 'win32' ? null : toolGroupsFile(machineDirectory),
    tempDirectory,
  });
  backend = await launching;
  starting.close();
  if (quitting) { await backend.stop(); return; }
  if (backend.child.exitCode !== null || backend.child.signalCode !== null) throw new Error('The local backend exited during startup.');
  backend.child.once('exit', () => { if (!quitting) fail(new Error('The local backend stopped. Reopen myflames to start a fresh session.')); });
  const launchUrl = backend.url;
  const origin = new URL(launchUrl).origin;
  backend.url = null; // Only the initial load needs this one-use secret.
  // App-wide rules for every webContents, not only the workspace window's:
  // deny window.open, refuse webview attach, refuse navigation and redirects
  // off the workspace origin, and close the WebRTC path (security audit SA2).
  // Registered before the window exists so its webContents is covered too;
  // the window's own setWindowOpenHandler below then replaces the guard's,
  // keeping its allowed-external-link behavior.
  guardWebContents(app, { sameOrigin, origin });
  const browserSession = session.fromPartition(`desktop-${crypto.randomUUID()}`);
  await browserSession.setProxy({ mode: 'direct' });
  // One permission is granted, and only to the workspace's own main frame: the
  // Fullscreen API, for Learn's Full screen (the lesson's container in the
  // parent page is the full-screen element; Escape leaves). Subframes,
  // /preview/ URLs (including leading-slash aliases), opaque origins and every
  // other permission request are refused.
  const fullscreenOnly = (contents, permission, url, details) => allowFullscreen(
    permission, url, details, origin, sameOrigin,
    contents && (!contents.isDestroyed || !contents.isDestroyed()) && contents.mainFrame ? contents.mainFrame.origin : '',
  );
  browserSession.setPermissionRequestHandler((contents, permission, callback, details) =>
    callback(fullscreenOnly(contents, permission, details && details.requestingUrl, details)));
  browserSession.setPermissionCheckHandler((contents, permission, requestingOrigin, details) =>
    fullscreenOnly(contents, permission, requestingOrigin, details));
  browserSession.setDevicePermissionHandler(() => false);
  browserSession.webRequest.onBeforeRequest((details, callback) => {
    // The startup smoke exercises local keyword completion only. Never let its
    // synthetic default connection trigger real catalog reads on localhost.
    if (smoke && sameOrigin(details.url, origin) && new URL(details.url).pathname.startsWith('/api/live/')) {
      callback({ cancel: true }); return;
    }
    const allowed = allowSessionRequest(details, origin, sameOrigin);
    if (smoke && !allowed && details.url === 'http://127.0.0.1:65534/') blockedSmokeRequests += 1;
    callback({ cancel: !allowed });
  });
  browserSession.on('will-download', (event, item) => {
    if (!sameOrigin(item.getURL(), origin) && !item.getURL().startsWith(`blob:${origin}/`)) event.preventDefault();
    // Electron's normal save dialog asks for an explicit destination.
  });
  window = new BrowserWindow({ width: 1440, height: 960, minWidth: 720, minHeight: 520,
    show: false, title: 'myflames', backgroundColor: '#202124',
    // preload.cjs exposes only the path of a dropped file (the Files place).
    webPreferences: { session: browserSession, sandbox: true, contextIsolation: true,
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false, nodeIntegrationInWorker: false, nodeIntegrationInSubFrames: false,
      webSecurity: true, allowRunningInsecureContent: false, webviewTag: false, spellcheck: false,
      devTools: !app.isPackaged },
  });
  app.setAboutPanelOptions({ applicationName: 'myflames', applicationVersion: app.getVersion(),
    copyright: 'Apache-2.0', credits: "Inspired by Brendan Gregg's FlameGraph and Tanel Poder's SQL Plan FlameGraphs." });
  const editCommand = async command => {
    if (!window || window.isDestroyed()) return;
    // The single workspace window is also the target during the smoke's
    // emulated focus, when the desktop itself is not the foreground app.
    const target = webContents.getFocusedWebContents() || window.webContents;
    if (!target || target.isDestroyed()) return;
    let handled = false;
    try {
      // Fixed scripts only: no renderer input or arbitrary command names.
      handled = await target.executeJavaScript(command === 'undo'
        ? "window.__myflamesEditCommand?.('undo')"
        : "window.__myflamesEditCommand?.('redo')");
    } catch { /* An unavailable page keeps the native editing fallback. */ }
    if (handled !== true && window && !window.isDestroyed() && !target.isDestroyed()) {
      if (command === 'undo') target.undo();
      else target.redo();
    }
  };
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    ...(process.platform === 'darwin' ? [{ label: 'myflames', submenu: [{ role: 'about' }, { type: 'separator' }, { role: 'quit' }] }] : []),
    { label: 'Edit', submenu: [
      { id: 'edit-undo', label: 'Undo', accelerator: 'CmdOrCtrl+Z', click: () => editCommand('undo') },
      { id: 'edit-redo', label: 'Redo', accelerator: process.platform === 'darwin' ? 'Shift+CmdOrCtrl+Z' : 'CmdOrCtrl+Y', click: () => editCommand('redo') },
      { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' },
    ] },
    { label: 'View', submenu: [{ role: 'reload' }, { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { role: 'togglefullscreen' }] },
    { label: 'Window', submenu: [{ role: 'minimize' }, { role: 'close' }] },
  ]));
  // Keep the renderer alive for the bounded flush when the last window is
  // closed directly, as well as when Quit or an update initiates shutdown.
  let closing = false, flushingClose = false;
  let closeTimer;
  const resetClose = () => {
    clearTimeout(closeTimer);
    closeTimer = null;
    closing = false;
  };
  window.on('closed', resetClose);
  window.on('close', event => {
    if (exiting || closing) return;
    event.preventDefault();
    if (quitting || flushingClose) return;
    flushingClose = true;
    void flushRendererPreferences().finally(() => {
      flushingClose = false;
      if (!window.isDestroyed()) {
        // Replay the ordinary close, preserving the renderer's beforeunload
        // check for unsaved work. A refusal can be followed by another close.
        closing = true;
        // Electron may emit close after window.close() returns. Keep the
        // replay guard until closed, an unload refusal, or a bounded fallback.
        closeTimer = setTimeout(resetClose, 2000);
        window.close();
      }
    });
  });
  const contents = window.webContents;
  // The update bridge (preload.cjs): only the workspace's own top frame, no
  // arguments, and a plain { ok: false, reason } instead of a thrown error.
  const handle = (channel, action) => ipcMain.handle(channel, async event => {
    if (!updater.isWorkspaceSender(event, contents, origin)) throw new Error('Refused.');
    try { return await action(); }
    catch (error) { return { ok: false, reason: error instanceof Error ? error.message : 'The update could not be installed.' }; }
  });
  handle('myflames:update-support', async () => updateSupport());
  handle('myflames:update-prepare', () => (preparing ||= prepareUpdate().finally(() => { preparing = null; })));
  handle('myflames:update-restart', restartToUpdate);
  // Restart to update asked about unsaved changes in the page first, and the
  // backend has stopped by now: a beforeunload refusal would only leave a
  // window with no backend until the fallback exit, so it is overridden.
  contents.on('will-prevent-unload', event => {
    resetClose();
    if (restartingForUpdate) event.preventDefault();
  });
  contents.on('will-attach-webview', event => event.preventDefault());
  contents.on('will-navigate', (event, url) => { if (!sameOrigin(url, origin)) event.preventDefault(); });
  contents.on('will-redirect', (event, url) => { if (!sameOrigin(url, origin)) event.preventDefault(); });
  contents.setWindowOpenHandler(({ url }) => {
    const safe = externalLink(url);
    if (safe) void shell.openExternal(safe).catch(() => {});
    return { action: 'deny' };
  });
  contents.on('render-process-gone', () => fail(new Error('The workspace window stopped. Reopen myflames to restore the saved workspace.')));
  await window.loadURL(launchUrl);
  window.show();
  if (smoke) await smokeWindow(origin);
}
async function smokeWindow(origin) {
  // Explicit local test mode, never a renderer-controlled IPC channel.
  const timing = new SmokePhases(Date.now, (name, ms) => process.stdout.write(`Desktop smoke phase: ${name} at ${ms} ms\n`));
  // The 20 s budget measures the workspace becoming ready and authenticated,
  // before and after the reload. Time in the tools probe is excluded from it,
  // so a slow first-run program scan cannot consume the readiness budget; the
  // 45 s kill in scripts/smoke.cjs stays the hard limit for the whole smoke.
  const deadline = Date.now() + 20000;
  let reloaded = false, mysqlClient = null, last = null;
  while (Date.now() < deadline + timing.elapsed('tools')) {
    timing.begin('ready');
    const status = await window.webContents.executeJavaScript(`(() => {
      const homeStart = !!document.querySelector('.home-start');
      const alertText = Array.from(document.querySelectorAll('.home [role=alert]'), element => (element.innerText || element.textContent || '').trim()).filter(Boolean).join(' ').slice(0, 200);
      const stillOpening = !!document.body && document.body.innerText.includes('Opening your workspace');
      const secretGone = !location.hash;
      return { ready: homeStart && !alertText && !stillOpening, homeStart, alertText, stillOpening, secretGone, node: typeof require, origin: location.origin };
    })()`);
    last = status;
    if (status.ready && status.secretGone) {
      if (status.node !== 'undefined' || status.origin !== origin) throw new Error('Desktop isolation smoke failed.');
      timing.begin('cookie');
      const cookies = await window.webContents.session.cookies.get({ url: origin + '/api/' });
      if (!cookies.some(cookie => cookie.httpOnly)) {
        await new Promise(resolve => setTimeout(resolve, 100));
        continue;
      }
      timing.begin('session');
      const authenticated = await window.webContents.executeJavaScript(`fetch('/api/session/load', {method:'POST', headers:{'Content-Type':'application/json', 'X-Myflames-Token':localStorage.getItem('myflames.session-proof') || ''}, body:'{}'}).then(response => response.ok)`);
      if (!authenticated) throw new Error('Authenticated workspace request failed.');
      if (!reloaded) {
        // Which mysql client the backend found (the bundled one when nothing is installed).
        timing.begin('tools');
        mysqlClient = await window.webContents.executeJavaScript(`fetch('/api/lifecycle/tools', {method:'POST', headers:{'Content-Type':'application/json', 'X-Myflames-Token':localStorage.getItem('myflames.session-proof') || ''}, body:'{}'}).then(response => response.json()).then(report => { const tool = (report.tools || {}).mysql || {}; return { available: tool.available === true, path: tool.path || null, version: tool.version || null }; })`);
        timing.begin('reload');
        reloaded = true;
        await window.loadURL(origin + '/'); // No launch secret on a normal reload.
        continue;
      }
      // Readiness and authentication are proven; the interaction steps below
      // keep their own waitForSmoke labels and bounds.
      timing.end();
      // 1. Page-level CSP probe: connect-src 'self' blocks the fetch before
      // onBeforeRequest sees it; wait (bounded) for the asynchronous
      // securitypolicyviolation event before reading cspBlocked.
      const externalProbe = await window.webContents.executeJavaScript(`(async () => {
        let cspBlocked = false;
        let resolveViolation;
        const violation = new Promise(resolve => { resolveViolation = resolve; });
        const onViolation = event => {
          if (String(event.violatedDirective || '').startsWith('connect-src') &&
              String(event.blockedURI || '').startsWith('http://127.0.0.1:65534')) {
            cspBlocked = true;
            resolveViolation();
          }
        };
        document.addEventListener('securitypolicyviolation', onViolation);
        try {
          const blocked = await fetch('http://127.0.0.1:65534/').then(() => false, () => true);
          if (!cspBlocked) {
            await Promise.race([violation, new Promise(resolve => setTimeout(resolve, 500))]);
          }
          return { blocked, cspBlocked };
        } finally {
          document.removeEventListener('securitypolicyviolation', onViolation);
        }
      })()`);
      // 2. Main-process session.fetch probe: bypasses the page CSP so the
      // session webRequest.onBeforeRequest filter itself is proven to block
      // off-origin traffic (net::ERR_BLOCKED_BY_CLIENT) and increment the counter.
      const filterProbeBlocked = await window.webContents.session.fetch('http://127.0.0.1:65534/').then(
        () => false,
        error => /ERR_BLOCKED_BY_CLIENT/.test(String(error && error.message || error)),
      );
      // The preload is packaged and exposes the Files place's dropped-file
      // paths and the update bridge, which answers from the workspace page.
      const preload = await window.webContents.executeJavaScript(`(async () => { const d = window.myflamesDesktop || {};
        const support = await d.update.support();
        return JSON.stringify(Object.keys(d)) === '["pathForFile","update"]' && JSON.stringify(Object.keys(d.update)) === '["support","prepare","restart"]' &&
          d.pathForFile(new File(['x'], 'x.txt')) === '' && support.ok === true && typeof support.supported === 'boolean'; })()`);
      if (!externalProbe.blocked || !externalProbe.cspBlocked || !filterProbeBlocked || blockedSmokeRequests < 1) {
        throw new Error(`Desktop origin restriction failed (blocked=${externalProbe.blocked}, cspBlocked=${externalProbe.cspBlocked}, filterProbeBlocked=${filterProbeBlocked}, blockedSmokeRequests=${blockedSmokeRequests}).`);
      }
      // A smoke started from a terminal or CI does not make the window key, so
      // Chromium withholds focus events and the editor never opens completion.
      // Emulate page focus for this test mode instead of stealing the user's.
      window.webContents.debugger.attach('1.3');
      await window.webContents.debugger.sendCommand('Emulation.setFocusEmulationEnabled', { enabled: true });
      // Exercise the actual shared shell in Electron, not just its HTTP health.
      await window.webContents.executeJavaScript(`document.querySelector('.command-trigger').click()`);
      await waitForSmoke(`!!document.querySelector('dialog.command-palette[open]')`);
      await window.webContents.executeJavaScript(`Array.from(document.querySelectorAll('.command-option')).find(element => element.innerText.includes('Query editor')).click()`);
      await waitForSmoke(`!!document.querySelector('.sql-editor') && !document.querySelector('dialog.command-palette')`);
      // A new tab already holds text: select it all so the typed text replaces it.
      const before = await window.webContents.executeJavaScript(`(() => { const ed = document.querySelector('.sql-editor'); ed.focus(); ed.select(); return ed.value; })()`);
      // Native input, the way a user's keystrokes arrive.
      window.webContents.insertText('SEL');
      await waitForSmoke(`document.querySelector('.sql-editor').value === 'SEL'`, 'editor input');
      await waitForSmoke(`!!document.querySelector('.sql-completion [role=option]')`);
      // The Edit menu path: Undo and Redo reach the CodeMirror history.
      Menu.getApplicationMenu().getMenuItemById('edit-undo').click();
      await waitForSmoke(`document.querySelector('.sql-editor').value === ${JSON.stringify(before)}`, 'Edit menu Undo');
      Menu.getApplicationMenu().getMenuItemById('edit-redo').click();
      await waitForSmoke(`document.querySelector('.sql-editor').value === 'SEL'`, 'Edit menu Redo');
      // DOM readiness can precede Chromium's next painted frame after reload.
      // Capture the completed editor, not a cached startup/refusal frame.
      await window.webContents.executeJavaScript('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
      fs.writeFileSync(path.join(dataDirectory, 'smoke.png'), (await window.webContents.capturePage()).toPNG());
      fs.writeFileSync(path.join(dataDirectory, 'smoke.json'), JSON.stringify({ ready: true, packaged: app.isPackaged, backendExecutable: backend.child.spawnfile, shellNavigation: true, completion: true, undoRedo: true, authenticated: true, reloadAuthenticated: reloaded, preload, sandbox: window.webContents.getLastWebPreferences().sandbox, nodeIntegration: false, backendPid: backend.child.pid, mysqlClient }));
      process.stdout.write('Desktop smoke timings: ' + timing.format() + '\n');
      process.stdout.write('Desktop smoke passed: authenticated workspace, sandboxed renderer, isolated data.\n');
      app.quit(); return;
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  const detail = last
    ? `home-start present=${last.homeStart}, alert text present=${!!last.alertText}, still opening=${last.stillOpening}, secret still in the hash=${!last.secretGone}` +
      (last.alertText ? `; alert: ${last.alertText}` : '')
    : 'no renderer status';
  throw new Error(`The workspace did not finish authenticating (${detail}). ${timing.describeTimeout(20000)}`);
}

async function waitForSmoke(expression, label = expression) {
  const deadline = Date.now() + 6000;
  while (Date.now() < deadline) {
    if (await window.webContents.executeJavaScript(expression)) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('Desktop workspace interaction timed out: ' + label);
}
