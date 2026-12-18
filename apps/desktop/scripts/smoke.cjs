'use strict';
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { OutputCollector } = require('./smoke-output.cjs');
const { BACKEND_READY_TIMEOUT_MS } = require('../backend.cjs');
// The shell waits up to BACKEND_READY_TIMEOUT_MS for a backend that is still
// starting (a first start after an install); the rest of the smoke gets 45 s.
const SMOKE_LIMIT_MS = BACKEND_READY_TIMEOUT_MS + 45000;
(async () => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'myflames-desktop-smoke-'));
  // Linux unpacked, installed deb/rpm and extracted AppImage folders share
  // the executable/resources layout used by Windows; macOS uses a .app.
  const appPath = process.argv[2] ? path.resolve(process.argv[2]) : null;
  const windows = process.platform === 'win32';
  const linux = process.platform === 'linux';
  const resources = appPath && path.join(appPath, windows || linux ? 'resources' : 'Contents/Resources');
  const executable = appPath ? path.join(appPath, windows ? 'myflames.exe' : linux ? 'myflames' : 'Contents/MacOS/myflames') : require('electron');
  const bundledBackend = appPath && path.join(resources, 'backend', windows ? 'myflames-backend.exe' : 'myflames-backend');
  const env = { ...process.env, MYFLAMES_DESKTOP_DATA: home };
  if (appPath) {
    // Prove that the delivered bundle does not depend on terminal PATH/Python.
    // Windows spells it Path; drop every spelling so only this one is passed.
    for (const key of Object.keys(env)) if (key.toUpperCase() === 'PATH') delete env[key];
    const systemRoot = process.env.SystemRoot || 'C:\\Windows';
    env.PATH = windows ? [path.join(systemRoot, 'System32'), systemRoot].join(path.delimiter) : '/usr/bin:/bin:/usr/sbin:/sbin';
    env.MYFLAMES_DESKTOP_PYTHON = '/missing/python-must-not-be-used';
    env.MYFLAMES_DESKTOP_SMOKE = '1';
  }
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(executable, [...(appPath ? [] : [path.resolve(__dirname, '..')]), '--smoke'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const output = new OutputCollector(20000), diagnostics = new OutputCollector(4000);
  child.stdout.on('data', chunk => { output.push(chunk); });
  // Chromium diagnostics can be noisy. Keep them private unless startup fails.
  child.stderr.on('data', chunk => { diagnostics.push(chunk); });
  let killedByTimer = false;
  const timeout = setTimeout(() => { killedByTimer = true; child.kill('SIGTERM'); }, SMOKE_LIMIT_MS);
  try {
    const code = await new Promise((resolve, reject) => { child.once('error', reject); child.once('exit', resolve); });
    // A stopped app can still exit 0 (it handles SIGTERM as a quit).
    if (code !== 0 || killedByTimer) {
      throw new Error(`Desktop smoke did not complete successfully${killedByTimer ? ` (stopped after ${SMOKE_LIMIT_MS / 1000} s)` : ''}.\nApp stdout: ${output.end()}\nDiagnostics: ${diagnostics.end()}`);
    }
    const report = JSON.parse(await fs.readFile(path.join(home, 'smoke.json'), 'utf8'));
    if (!report.ready || !report.shellNavigation || !report.completion || !report.undoRedo || !report.authenticated || !report.reloadAuthenticated || !report.preload || !report.sandbox || report.nodeIntegration) throw new Error('Desktop isolation checks failed.');
    const samePath = (a, b) => windows ? String(a).toLowerCase() === b.toLowerCase() : a === b;
    if (appPath && (!report.packaged || !samePath(report.backendExecutable, bundledBackend)))
      throw new Error('The packaged app did not use its bundled backend.');
    let clientLine = '';
    if (appPath) {
      // The bundled MySQL client starts with only the system folders on PATH,
      // and the backend found a usable mysql (the bundled one unless one is installed).
      const bin = path.join(resources, 'mysql-client', 'bin');
      const version = require('../mysql-client.lock.json').version;
      const run = spawnSync(path.join(bin, windows ? 'mysql.exe' : 'mysql'), ['--version'], { env: { PATH: env.PATH, ...(windows ? { SystemRoot: process.env.SystemRoot || 'C:\\Windows' } : {}) }, encoding: 'utf8', timeout: 20000 });
      if (run.status !== 0 || !run.stdout.includes('Ver ' + version + ' '))
        throw new Error('The bundled MySQL client did not start: ' + (run.error ? run.error.message : (run.stdout + run.stderr).trim()));
      const client = report.mysqlClient || {};
      if (!client.available) throw new Error('The packaged backend found no usable mysql client.');
      const inside = String(client.path || '').toLowerCase().startsWith((bin + path.sep).toLowerCase());
      clientLine = `Backend mysql client: ${client.path} (${inside ? 'bundled' : 'installed'}). Bundled: ${run.stdout.trim()}\n`;
    }
    try { process.kill(report.backendPid, 0); throw new Error('Owned backend remained alive after desktop exit.'); }
    catch (error) { if (error.code !== 'ESRCH') throw error; }
    const outputDirectory = path.resolve(__dirname, '../smoke-results');
    await fs.mkdir(outputDirectory, { recursive: true });
    await fs.copyFile(path.join(home, 'smoke.png'), path.join(outputDirectory, 'desktop.png'));
    process.stdout.write(output.end() + clientLine + 'Owned backend stopped. Screenshot: apps/desktop/smoke-results/desktop.png\n');
  } finally { clearTimeout(timeout); await fs.rm(home, { recursive: true, force: true }); }
})().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
