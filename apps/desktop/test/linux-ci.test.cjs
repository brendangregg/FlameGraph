'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const yaml = require('js-yaml');
const { OutputCollector } = require('../scripts/smoke-output.cjs');
const { BACKEND_READY_TIMEOUT_MS } = require('../backend.cjs');
const { version: mysqlVersion } = require('../mysql-client.lock.json');

const desktop = path.resolve(__dirname, '..');
const root = path.resolve(desktop, '../..');
const smokeSource = fs.readFileSync(path.join(desktop, 'scripts/smoke.cjs'), 'utf8');
const workflow = yaml.load(fs.readFileSync(path.join(root, '.github/workflows/linux-desktop.yml'), 'utf8'));
const steps = workflow.jobs.packages.steps;
const step = id => {
  const result = steps.find(item => item.id === id || item.name === id);
  assert.ok(result, `Missing workflow step: ${id}`);
  return result;
};

// Execute the real smoke script with only process/filesystem boundaries replaced.
// No Electron process, database or real user profile is opened by these tests.
async function runSmoke(platform, folder, expectedResources, overrides = {}) {
  const paths = platform === 'win32' ? path.win32 : path.posix;
  const home = paths.resolve(platform === 'win32' ? 'C:/temp/smoke' : '/tmp/smoke');
  const calls = { spawned: [], clients: [], removed: [], copied: [], errors: '', output: '' };
  const report = {
    ready: true, shellNavigation: true, completion: true, undoRedo: true,
    authenticated: true, reloadAuthenticated: true, preload: true, sandbox: true,
    nodeIntegration: false, packaged: true, backendPid: 1234,
    backendExecutable: paths.join(expectedResources, 'backend', platform === 'win32' ? 'myflames-backend.exe' : 'myflames-backend'),
    mysqlClient: { available: true, path: paths.join(expectedResources, 'mysql-client/bin/mysql') },
    ...overrides,
  };
  const fakeProcess = {
    platform, argv: ['node', 'smoke.cjs', folder],
    env: { PATH: '/developer/bin', Path: '/other/bin', ELECTRON_RUN_AS_NODE: '1', SystemRoot: 'C:\\Windows' },
    stdout: { write: text => { calls.output += text; } },
    stderr: { write: text => { calls.errors += text; } },
    kill: (pid, signal) => {
      assert.equal(pid, report.backendPid);
      assert.equal(signal, 0);
      throw Object.assign(new Error('No process'), { code: 'ESRCH' });
    },
  };
  const modules = {
    'node:path': paths,
    'node:os': { tmpdir: () => paths.dirname(home) },
    'node:fs/promises': {
      mkdtemp: async () => home,
      readFile: async filename => {
        assert.equal(filename, paths.join(home, 'smoke.json'));
        return JSON.stringify(report);
      },
      mkdir: async () => {},
      copyFile: async (...args) => { calls.copied.push(args); },
      rm: async (...args) => { calls.removed.push(args); },
    },
    'node:child_process': {
      spawn: (...args) => {
        calls.spawned.push(args);
        const child = new EventEmitter();
        child.stdout = new EventEmitter();
        child.stderr = new EventEmitter();
        queueMicrotask(() => child.emit('exit', 0));
        return child;
      },
      spawnSync: (...args) => {
        calls.clients.push(args);
        return { status: 0, stdout: `mysql  Ver ${mysqlVersion} for test`, stderr: '' };
      },
    },
    './smoke-output.cjs': { OutputCollector },
    '../backend.cjs': { BACKEND_READY_TIMEOUT_MS },
    '../mysql-client.lock.json': { version: mysqlVersion },
  };
  await vm.runInNewContext(smokeSource, {
    require: name => { assert.ok(Object.hasOwn(modules, name), name); return modules[name]; },
    process: fakeProcess, __dirname: paths.join(paths.dirname(home), 'scripts'),
    setTimeout, clearTimeout,
  }, { filename: 'smoke.cjs' });
  return { ...calls, exitCode: fakeProcess.exitCode };
}

for (const folder of ['/repo/dist/linux-unpacked', '/opt/myflames', '/repo/squashfs-root', '/path with spaces/squashfs-root']) {
  test(`Linux packaged smoke resolves executable, backend and client in ${folder}`, async () => {
    const result = await runSmoke('linux', folder, `${folder}/resources`);
    assert.equal(result.errors, '');
    assert.equal(result.exitCode, undefined);
    const [executable, args, options] = result.spawned[0];
    assert.equal(executable, `${folder}/myflames`);
    assert.deepEqual(Array.from(args), ['--smoke']);
    assert.equal(options.env.PATH, '/usr/bin:/bin:/usr/sbin:/sbin');
    assert.equal(options.env.Path, undefined);
    assert.equal(options.env.ELECTRON_RUN_AS_NODE, undefined);
    assert.equal(options.env.MYFLAMES_DESKTOP_SMOKE, '1');
    assert.equal(options.env.MYFLAMES_DESKTOP_PYTHON, '/missing/python-must-not-be-used');
    assert.equal(result.clients[0][0], `${folder}/resources/mysql-client/bin/mysql`);
    assert.deepEqual(Array.from(result.clients[0][1]), ['--version']);
    assert.equal(result.copied.length, 1);
    assert.equal(result.removed.length, 1);
  });
}

test('packaged smoke preserves macOS and Windows executable/resources layouts', async () => {
  const mac = await runSmoke('darwin', '/Applications/myflames.app', '/Applications/myflames.app/Contents/Resources');
  assert.equal(mac.errors, '');
  assert.equal(mac.spawned[0][0], '/Applications/myflames.app/Contents/MacOS/myflames');
  assert.equal(mac.clients[0][0], '/Applications/myflames.app/Contents/Resources/mysql-client/bin/mysql');
  const win = await runSmoke('win32', 'C:\\Program Files\\myflames', 'C:\\Program Files\\myflames\\resources');
  assert.equal(win.errors, '');
  assert.equal(win.spawned[0][0], 'C:\\Program Files\\myflames\\myflames.exe');
  assert.equal(win.clients[0][0], 'C:\\Program Files\\myflames\\resources\\mysql-client\\bin\\mysql.exe');
  assert.equal(win.spawned[0][2].env.PATH, 'C:\\Windows\\System32;C:\\Windows');
});

test('Linux smoke rejects a backend outside the bundle and a disabled sandbox', async () => {
  const wrongBackend = await runSmoke('linux', '/opt/myflames', '/opt/myflames/resources', { backendExecutable: '/usr/bin/python3' });
  assert.equal(wrongBackend.exitCode, 1);
  assert.match(wrongBackend.errors, /did not use its bundled backend/);
  const unsafe = await runSmoke('linux', '/opt/myflames', '/opt/myflames/resources', { sandbox: false });
  assert.equal(unsafe.exitCode, 1);
  assert.match(unsafe.errors, /isolation checks failed/);
  assert.equal(unsafe.clients.length, 0);
  assert.equal(unsafe.removed.length, 1);
});

test('Linux workflow parses and every run block has valid Bash syntax', { skip: process.platform === 'win32' }, () => {
  assert.equal(workflow.name, 'Linux desktop');
  assert.ok(workflow.on.workflow_dispatch !== undefined);
  for (const entry of steps.filter(item => item.run)) {
    // Actions substitutes expressions before Bash sees the script.
    const script = entry.run.replace(/\$\{\{[\s\S]*?\}\}/g, 'test-value');
    const result = spawnSync('bash', ['-n'], { input: script, encoding: 'utf8' });
    assert.equal(result.status, 0, `${entry.name}: ${result.error || result.stderr}`);
  }
});

test('deb smoke uses the installed layout and leaves sandbox setup to apt hooks', () => {
  assert.match(step('deb-install').run, /sudo apt-get install -y \.\/apps\/desktop\/dist\/myflames-\*-linux-x64\.deb/);
  assert.match(step('deb-verify').run, /test -x \/opt\/myflames\/myflames/);
  assert.match(step('deb-verify').run, /test -d \/opt\/myflames\/resources/);
  assert.match(step('deb-smoke').run, /xvfb-run -a node scripts\/smoke\.cjs \/opt\/myflames/);
  assert.match(step('deb-remove').run, /sudo apt-get remove -y myflames/);
  assert.match(step('deb-remove').run, /test ! -e \/opt\/myflames/);
  assert.match(step('deb-remove').run, /test ! -e \/usr\/share\/applications\/myflames\.desktop/);
  for (const id of ['deb-install', 'deb-verify', 'deb-smoke', 'deb-remove']) {
    assert.doesNotMatch(step(id).run, /chmod|chown|--no-sandbox|--disable-.*sandbox/);
  }
});

test('AppImage smoke verifies a static type 2 runtime and keeps its sandbox', () => {
  assert.match(step('Build Linux packages').run, /--config\.toolsets\.appimage=1\.0\.3/);
  const script = step('appimage-smoke').run;
  assert.match(script, /header\[8:11\] != b"AI\\x02"/);
  assert.match(script, /"INTERP" in program or "\(NEEDED\)" in dynamic/);
  assert.match(script, /"\$\{images\[0\]\}" --appimage-extract\n/);
  assert.match(script, /grep -F -- '--no-sandbox' squashfs-root\/AppRun "\$\{desktops\[0\]\}"/);
  assert.match(script, /sudo chown root:root squashfs-root\/chrome-sandbox/);
  assert.match(script, /sudo chmod 4755 squashfs-root\/chrome-sandbox/);
  assert.match(script, /xvfb-run -a node scripts\/smoke\.cjs squashfs-root/);
  assert.doesNotMatch(script, /--appimage-extract-and-run/);
  // The only mention of the forbidden flag must be the check of the launchers.
  for (const entry of steps.filter(item => item.run)) {
    const commands = entry.run.split('\n').filter(line => !/^\s*#/.test(line) && !line.includes('grep -F --')).join('\n');
    assert.doesNotMatch(commands, /--no-sandbox|--disable-.*sandbox|apt-get install[^\n]*libfuse2/);
  }
  assert.doesNotMatch(smokeSource, /--no-sandbox|--disable-.*sandbox/);
});

test('rpm metadata, requirements and both recommendations gate install evidence', () => {
  const script = step('rpm-verify').run;
  assert.match(script, /rpm -qpi/);
  assert.match(script, /rpm -qpR/);
  assert.match(script, /%\{RECOMMENDNAME\}/);
  assert.match(script, /grep -Fx libsecret/);
  assert.match(script, /grep -Fx zenity/);
  assert.equal(step('Write install evidence').env.STEP_RPM_VERIFY, '${{ steps.rpm-verify.outcome }}');
  assert.match(step('Write install evidence').run, /"rpm_verify": status/);
  assert.ok(steps.indexOf(step('Install packaging and smoke dependencies')) < steps.indexOf(step('Build Linux packages')));
  assert.match(step('Install packaging and smoke dependencies').run, /apt-get install -y xvfb rpm binutils/);
});

test('Rocky backend pins Python 3.14, checks its hash before extraction and runs on glibc 2.34', () => {
  const build = step('Build backend in Rocky Linux 9');
  assert.equal(build.env.PYTHON_URL, 'https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.14.11%2B20261215-x86_64-unknown-linux-gnu-install_only.tar.gz');
  assert.equal(build.env.PYTHON_SHA256, 'a4077fcbc4043af06bde0e6739bacc660dcbacb52d39d0f69287031f6113d018');
  for (const name of ['macos', 'windows']) {
    const other = yaml.load(fs.readFileSync(path.join(root, `.github/workflows/${name}-desktop.yml`), 'utf8'));
    const pythonSetup = Object.values(other.jobs).flatMap(job => job.steps).find(item => item.uses?.startsWith('actions/setup-python@'));
    assert.equal(pythonSetup.with['python-version'], '3.14');
  }
  const script = build.run;
  assert.match(script, /rockylinux:9 bash -se <<'EOF'/);
  assert.match(script, /getconf GNU_LIBC_VERSION\)" = "glibc 2\.34"/);
  assert.match(script, /sys\.version_info\[:2\] == \(3, 14\)/);
  assert.match(script, /pip install --require-hashes/);
  assert.ok(script.indexOf('sha256sum --check --strict') < script.indexOf('tar -xzf'));
  assert.match(script.split('\nEOF\n')[0], /myflames-backend\/myflames-backend --version/);
  assert.match(script, /chown -R "\$BUILD_UID:\$BUILD_GID" apps\/desktop\/build/);
  assert.doesNotMatch(script, /python3\.11|\/latest\//);
});
