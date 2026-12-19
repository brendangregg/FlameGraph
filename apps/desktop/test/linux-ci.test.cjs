'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const os = require('node:os');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const yaml = require('js-yaml');
const { OutputCollector } = require('../scripts/smoke-output.cjs');
const { BACKEND_READY_TIMEOUT_MS } = require('../backend.cjs');
const { version: mysqlVersion } = require('../mysql-client.lock.json');
const updater = require('../updater.cjs');

const desktop = path.resolve(__dirname, '..');
const root = path.resolve(desktop, '../..');
const smokeSource = fs.readFileSync(path.join(desktop, 'scripts/smoke.cjs'), 'utf8');
const workflowSource = fs.readFileSync(path.join(root, '.github/workflows/linux-desktop.yml'), 'utf8');
const workflow = yaml.load(workflowSource);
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
  for (const entry of Object.values(workflow.jobs).flatMap(job => job.steps).filter(item => item.run)) {
    // Actions substitutes expressions before Bash sees the script.
    const script = entry.run.replace(/\$\{\{[\s\S]*?\}\}/g, 'test-value');
    const result = spawnSync('bash', ['-n'], { input: script, encoding: 'utf8' });
    assert.equal(result.status, 0, `${entry.name}: ${result.error || result.stderr}`);
  }
});

test('Linux workflow path filters track the packaged icon and the workspace logo, and omit nonexistent test paths', () => {
  for (const event of ['push', 'pull_request']) {
    const paths = workflow.on[event].paths;
    assert.ok(paths.includes('docs/brand/myflames-app-icon.png'));
    assert.ok(paths.includes('docs/brand/myflames-app-logo.png'));
    assert.ok(!paths.includes('test/test_linux_*.py'));
  }
});

test('signing requires protected manual dispatch on master with read-only contents', () => {
  assert.equal(workflow.on.workflow_dispatch.inputs.sign.type, 'boolean');
  assert.equal(workflow.on.workflow_dispatch.inputs.sign.default, false);
  const sign = workflow.jobs.sign;
  assert.equal(sign.needs, 'packages');
  assert.equal(sign.if, "github.repository == 'vgrippa/myflames' && github.event_name == 'workflow_dispatch' && inputs.sign && github.ref == 'refs/heads/master'");
  assert.equal(sign.environment, 'linux-release');
  assert.deepEqual(sign.permissions, { contents: 'read' });
  assert.equal(sign['runs-on'], 'ubuntu-22.04');
  const download = sign.steps.find(item => item.uses?.startsWith('actions/download-artifact@'));
  assert.equal(download.uses, 'actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131');
  assert.equal(download.with.name, 'myflames-linux-x64');
  assert.equal(download.with['run-id'], undefined, 'download must belong to this run');
  const upload = sign.steps.find(item => item.uses?.startsWith('actions/upload-artifact@'));
  assert.equal(upload.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(upload.with.name, 'myflames-linux-x64-signed-internal');
  assert.equal(upload.with['retention-days'], 1);
  assert.equal(upload.with['if-no-files-found'], 'error');
  assert.deepEqual(upload.with.path.split('\n').map(line => line.trim()).filter(Boolean), [
    'signed-linux/myflames-*-linux-x64.AppImage',
    'signed-linux/myflames-*-linux-x64.AppImage.sha256',
    'signed-linux/myflames-*-linux-x64.AppImage.asc',
    'signed-linux/myflames-*-linux-x64.deb',
    'signed-linux/myflames-*-linux-x64.deb.sha256',
    'signed-linux/myflames-*-linux-x64.rpm',
    'signed-linux/myflames-*-linux-x64.rpm.sha256',
    'signed-linux/myflames-*-linux-x64-SHA256SUMS',
    'signed-linux/myflames-*-linux-x64-SHA256SUMS.asc',
    'signed-linux/linux-install-evidence.json',
    'signed-linux/linux-signing-evidence.json',
    'signed-linux/linux-signing-evidence.json.asc',
  ]);
});

test('signing secrets exist only in the key-import step env of the sign job', () => {
  const other = structuredClone(workflow);
  delete other.jobs.sign;
  assert.doesNotMatch(JSON.stringify(other), /LINUX_RELEASE_GPG_KEY|LINUX_RELEASE_GPG_PASSPHRASE/);
  const sign = workflow.jobs.sign;
  assert.equal(sign.env, undefined);
  const key = sign.steps.find(item => item.id === 'key-import');
  assert.deepEqual(key.env, {
    LINUX_RELEASE_GPG_KEY: '${{ secrets.LINUX_RELEASE_GPG_KEY }}',
    LINUX_RELEASE_GPG_PASSPHRASE: '${{ secrets.LINUX_RELEASE_GPG_PASSPHRASE }}',
  });
  for (const entry of sign.steps) {
    if (entry !== key) assert.doesNotMatch(JSON.stringify(entry), /LINUX_RELEASE_GPG_KEY|LINUX_RELEASE_GPG_PASSPHRASE/);
    assert.doesNotMatch(entry.run || '', /\$\{\{\s*secrets\.|set\s+-[^\n]*x\b|echo[^\n]*\$LINUX_RELEASE_GPG/);
  }
  assert.match(key.run, /GNUPGHOME=\$\(mktemp -d\)/);
  assert.match(key.run, /chmod 0700 "\$GNUPGHOME"/);
  assert.match(key.run, /passphrase\.chmod\(0o600\)/);
  assert.match(key.run, /batch\\npinentry-mode loopback\\npassphrase-file/);
  assert.match(key.run, /gpg --with-colons --list-secret-keys/);
  assert.match(key.run, /secret != public/);
  const cleanup = sign.steps.find(item => item.name === 'Remove signing keyrings and stop agents');
  assert.equal(cleanup.if, 'always()');
  assert.match(cleanup.run, /gpgconf --kill gpg-agent/);
  assert.match(cleanup.run, /shutil\.rmtree/);
});

test('signing fails clearly before reading secrets when the public key is absent', { skip: process.platform === 'win32' }, t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-sign-key-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const keyCheck = workflow.jobs.sign.steps.find(item => item.name === 'Require the committed release public key');
  const result = spawnSync('bash', ['-e', '-c', keyCheck.run], { cwd: folder, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('The myflames release public key is not committed yet (apps/desktop/build-resources/linux/myflames-release-key.asc)'));
  assert.ok(workflow.jobs.sign.steps.indexOf(keyCheck) < workflow.jobs.sign.steps.findIndex(item => item.id === 'key-import'));
});

test('signing verifies signatures with only the public key and installs the signed bytes', () => {
  const signingStep = id => workflow.jobs.sign.steps.find(item => item.id === id);
  const publicRing = signingStep('public-keyring').run;
  assert.match(publicRing, /LINUX_VERIFY_HOME=\$\(mktemp -d\)/);
  assert.match(publicRing, /--no-autostart --import/);
  assert.match(publicRing, /--no-autostart --export/);
  assert.match(publicRing, /rpmkeys --dbpath "\$LINUX_VERIFY_HOME\/rpmdb" --import/);
  assert.doesNotMatch(publicRing, /secret|LINUX_RELEASE_GPG/);
  for (const id of ['appimage-verify', 'checksums-verify']) {
    assert.match(signingStep(id).run, /gpgv --homedir "\$LINUX_VERIFY_HOME" --keyring "\$LINUX_VERIFY_HOME\/trusted\.gpg"/);
  }
  assert.match(signingStep('rpm-verify').run, /rpmkeys --dbpath "\$LINUX_VERIFY_HOME\/rpmdb" -K/);
  assert.match(signingStep('rpm-verify').run, /Header \.\*Signature/);
  assert.match(signingStep('rpm-verify').run, /Payload SHA256 digest: OK/);
  assert.match(signingStep('rpm-verify').run, /any\(not line\.endswith\(': OK'\) for line in statuses\)/);
  const deb = signingStep('deb-verify').run;
  for (const token of ['_gpgorigin', 'debian-binary', 'control.tar.', 'data.tar.', "['ar', 'p'", "['gpgv'"]) assert.ok(deb.includes(token));
  const verifiedStep = id => workflow.jobs['verify-signed'].steps.find(item => item.id === id);
  assert.match(deb, /len\(members\) != 4/);
  for (const [index, name] of [[0, 'debian-binary'], [1, 'control.tar'], [2, 'data.tar'], [3, '_gpgorigin']]) {
    assert.ok(deb.includes(`members[${index}]`));
    assert.ok(deb.includes(name));
  }
  assert.match(verifiedStep('deb-install').run, /sudo dpkg -i/);
  assert.match(verifiedStep('deb-install').run, /dpkg -s myflames/);
  assert.match(verifiedStep('deb-install').run, /sudo dpkg -r myflames/);
  assert.match(verifiedStep('rpm-query').run, /rpm -qip/);
});

test('signing evidence is signed and verified before private key removal, with installs isolated', () => {
  const sign = workflow.jobs.sign;
  const ids = sign.steps.map(item => item.id);
  assert.ok(ids.indexOf('unsigned-verify') < ids.indexOf('key-import'));
  const removal = ids.indexOf('private-keyring');
  for (const earlier of ['rpm-sign', 'deb-sign', 'appimage-sign', 'checksums', 'public-keyring',
    'appimage-verify', 'checksums-verify', 'rpm-verify', 'deb-verify', 'signing-evidence']) {
    assert.ok(ids.indexOf(earlier) >= 0 && ids.indexOf(earlier) < removal, `before removal: ${earlier}`);
  }
  assert.equal(ids.includes('deb-install'), false);
  assert.equal(ids.includes('rpm-query'), false);
  const run = sign.steps[removal].run;
  assert.match(run, /gpgconf --kill gpg-agent/);
  assert.match(run, /rm -rf -- "\$GNUPGHOME"/);
  assert.match(run, /test ! -e "\$GNUPGHOME"/);
  assert.match(run, /echo "GNUPGHOME=" >> "\$GITHUB_ENV"/);
  const evidence = sign.steps.find(item => item.id === 'signing-evidence');
  assert.equal(evidence.if, undefined);
  assert.match(evidence.run, /'signatures':/);
  assert.match(evidence.run, /'install_evidence_sha256':/);
  assert.match(evidence.run, /--armor --detach-sign linux-signing-evidence.json/);
  assert.match(evidence.run, /gpgv --homedir "\$LINUX_VERIFY_HOME"/);
  assert.match(evidence.run, /linux-signing-evidence.json.asc linux-signing-evidence.json/);
  const verify = workflow.jobs['verify-signed'];
  assert.equal(verify.needs, 'sign');
  assert.equal(verify.if, sign.if);
  assert.match(verify.if, /github.repository == 'vgrippa\/myflames'/);
  assert.equal(verify.environment, undefined);
  assert.doesNotMatch(JSON.stringify(verify), /secrets/);
  assert.deepEqual(verify.permissions, { contents: 'read' });
  assert.equal(verify['runs-on'], 'ubuntu-22.04');
  // Each verification is its own step, so the evidence step can record each outcome.
  const stepRun = (id) => verify.steps.find(item => item.id === id)?.run || '';
  assert.ok(stepRun('evidence-verify').includes('linux-signing-evidence.json.asc'));
  for (const name of ['$LINUX_RELEASE_BASE-SHA256SUMS.asc', 'sha256sum --check --strict']) assert.ok(stepRun('checksums-verify').includes(name));
  assert.ok(stepRun('appimage-verify').includes('$LINUX_RELEASE_BASE.AppImage.asc'));
  const checks = verify.steps.find(item => item.id === 'evidence-verify');
  assert.ok(verify.steps.indexOf(checks) < verify.steps.findIndex(item => item.id === 'deb-install'));
  // The evidence step runs after every check, fails on any failed check, and
  // comes before the only upload of the release artifact.
  const verifyEvidence = verify.steps.find(item => item.id === 'verify-evidence');
  assert.ok(verifyEvidence, 'verify-signed writes its own evidence');
  assert.equal(verifyEvidence.if, undefined, 'evidence is written only when every earlier step passed');
  assert.match(verifyEvidence.run, /linux-verify-signed-evidence\.json/);
  assert.doesNotMatch(verifyEvidence.run, /file_digest/, 'ubuntu-22.04 runs Python 3.10');
  for (const id of ['evidence-verify', 'checksums-verify', 'appimage-verify', 'deb-install', 'rpm-query']) {
    assert.ok(verify.steps.findIndex(item => item.id === id) < verify.steps.indexOf(verifyEvidence), id);
  }
  const verifiedDownload = verify.steps.find(item => item.uses?.startsWith('actions/download-artifact@'));
  assert.equal(verifiedDownload.with.name, 'myflames-linux-x64-signed-internal');
  assert.equal(verifiedDownload.with['run-id'], undefined, 'download must belong to this run');
  const verifiedUpload = verify.steps.find(item => item.uses?.startsWith('actions/upload-artifact@'));
  assert.equal(verifiedUpload.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(verifiedUpload.with.name, 'myflames-linux-x64-signed');
  assert.equal(verifiedUpload.with['if-no-files-found'], 'error');
  assert.deepEqual(verifiedUpload.with.path.split('\n').map(line => line.trim()).filter(Boolean), [
    'signed-linux/myflames-*-linux-x64.AppImage',
    'signed-linux/myflames-*-linux-x64.AppImage.sha256',
    'signed-linux/myflames-*-linux-x64.AppImage.asc',
    'signed-linux/myflames-*-linux-x64.deb',
    'signed-linux/myflames-*-linux-x64.deb.sha256',
    'signed-linux/myflames-*-linux-x64.rpm',
    'signed-linux/myflames-*-linux-x64.rpm.sha256',
    'signed-linux/myflames-*-linux-x64-SHA256SUMS',
    'signed-linux/myflames-*-linux-x64-SHA256SUMS.asc',
    'signed-linux/linux-install-evidence.json',
    'signed-linux/linux-signing-evidence.json',
    'signed-linux/linux-signing-evidence.json.asc',
    'signed-linux/linux-verify-signed-evidence.json',
  ]);
  assert.ok(verify.steps.indexOf(verifyEvidence) < verify.steps.indexOf(verifiedUpload));
  assert.equal(verifiedUpload.if, undefined, 'the release artifact uploads only after every check passed');
  assert.ok(verify.steps.indexOf(checks) < verify.steps.indexOf(verifiedUpload));
  assert.ok(verify.steps.findIndex(item => item.id === 'deb-install') < verify.steps.indexOf(verifiedUpload));
  assert.ok(verify.steps.findIndex(item => item.id === 'rpm-query') < verify.steps.indexOf(verifiedUpload));
  for (const job of [workflow.jobs.packages, sign, verify]) {
    for (const entry of job.steps) {
      if (entry.uses) assert.match(entry.uses, /@[0-9a-f]{40}$/);
    }
  }
  for (const job of [sign, verify]) {
    for (const entry of job.steps) {
      for (const command of (entry.run || '').matchAll(/^\s*python3 (.*)$/gm)) assert.match(command[1], /^-I /);
    }
  }
  for (const entry of workflow.jobs.packages.steps) {
    for (const command of (entry.run || '').matchAll(/^\s*(?:\/opt\/python\/bin\/)?python3\s+(-(?!m\b).*)$/gm)) {
      assert.match(command[1], /^-I /);
    }
  }
});

test('Linux updater never accepts release signatures, checksums or evidence as its update file', t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'myflames-linux-assets-'));
  fs.chmodSync(folder, 0o700);
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const appimage = 'myflames-99.0.0-linux-x64.AppImage';
  const record = { schema_version: 'staged-update-1.0', platform: 'linux', version: '99.0.0',
    file: appimage, size: 42, sha256: 'a'.repeat(64) };
  const write = file => fs.writeFileSync(path.join(folder, updater.MANIFEST), JSON.stringify({ ...record, file }), { mode: 0o600 });
  write(appimage);
  assert.equal(updater.readManifest(folder, 'linux').file, appimage);
  for (const name of [appimage + '.asc', appimage + '.sha256', 'myflames-99.0.0-linux-x64-SHA256SUMS',
    'myflames-99.0.0-linux-x64-SHA256SUMS.asc', 'linux-install-evidence.json', 'linux-signing-evidence.json',
    'linux-signing-evidence.json.asc', 'linux-verify-signed-evidence.json']) {
    write(name);
    assert.throws(() => updater.readManifest(folder, 'linux'), /not valid/, name);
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
  // The desktop app keeps saved passwords in its own vault: no libsecret.
  assert.doesNotMatch(script, /libsecret/);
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
  assert.match(script, /rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4 bash -se <<'EOF'/);
  assert.match(script, /getconf GNU_LIBC_VERSION\)" = "glibc 2\.34"/);
  assert.match(script, /sys\.version_info\[:2\] == \(3, 14\)/);
  assert.match(script, /pip install --require-hashes/);
  assert.ok(script.indexOf('sha256sum --check --strict') < script.indexOf('tar -xzf'));
  assert.match(script.split('\nEOF\n')[0], /myflames-backend\/myflames-backend --version/);
  assert.match(script, /chown -R "\$BUILD_UID:\$BUILD_GID" apps\/desktop\/build/);
  assert.doesNotMatch(script, /python3\.11|\/latest\//);
});
