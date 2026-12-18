'use strict';
// Packaging contract: local builds stay unsigned, release builds sign with the
// hardened runtime and only the JIT entitlement, and the release DMG keeps a
// name the in-app update check (myflames/app_update.py) matches.
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const desktop = path.resolve(__dirname, '..');
const config = JSON.parse(fs.readFileSync(path.join(desktop, 'electron-builder.json'), 'utf8'));
const pkg = JSON.parse(fs.readFileSync(path.join(desktop, 'package.json'), 'utf8'));
// Same whole-label rule as app_update.match_asset_for_platform.
const label = (labels) => new RegExp('(?<![a-z0-9])(?:' + labels.join('|') + ')(?![a-z0-9])');
const artifact = (template, arch, ext) => template
  .replace('${productName}', pkg.productName).replace('${version}', pkg.version)
  .replace('${arch}', arch).replace('${ext}', ext).toLowerCase();

test('every shell module the app requires is packaged', () => {
  // 3.7.0 shipped main.cjs requiring web-contents-guard.cjs without packaging
  // it, so the built app could not start. Every local require of a packaged
  // file must name a packaged file too.
  const packaged = new Set([...config.files, ...(config.linux.files || [])]);
  const missing = [];
  for (const file of [...packaged].filter((name) => name.endsWith('.cjs'))) {
    const source = fs.readFileSync(path.join(desktop, file), 'utf8');
    for (const match of source.matchAll(/require\(\s*['"]\.\/([^'"]+)['"]\s*\)/g)) {
      if (!packaged.has(match[1])) missing.push(file + ' -> ' + match[1]);
    }
  }
  assert.deepEqual(missing, []);
});

// A top-level require sits at the start of a line (indented requires are inside functions,
// which load lazily). The files list ships on every platform, so a file in it must never
// load, at startup, a file only the Linux build packages (install-kind.cjs).
function topLevelLocalRequires(source) {
  const names = [];
  for (const match of source.matchAll(/^[^\s/][^\n]*?require\(\s*['"]\.\/([^'"]+\.cjs)['"]\s*\)/gm)) names.push(match[1]);
  return names;
}

test('files shipped on every platform load only files shipped on every platform at startup', () => {
  const everywhere = new Set(config.files);
  const offending = [];
  for (const file of config.files.filter((name) => name.endsWith('.cjs'))) {
    const source = fs.readFileSync(path.join(desktop, file), 'utf8');
    for (const name of topLevelLocalRequires(source)) if (!everywhere.has(name)) offending.push(file + ' -> ' + name);
  }
  assert.deepEqual(offending, []);
  // The detector sees a top-level require and ignores a lazy one inside a function.
  assert.deepEqual(topLevelLocalRequires("const { installKind } = require('./install-kind.cjs');\n"), ['install-kind.cjs']);
  assert.deepEqual(topLevelLocalRequires("function f() {\n  const { installKind } = require('./install-kind.cjs');\n}\n"), []);
  assert.deepEqual(topLevelLocalRequires("// require('./install-kind.cjs')\nconst a = require('./b.cjs');\n"), ['b.cjs']);
  assert.ok(topLevelLocalRequires(fs.readFileSync(path.join(desktop, 'main.cjs'), 'utf8')).includes('updater.cjs'));
});

test('every app.getPath name the shell asks for exists in the installed Electron', () => {
  // 3.7.0 asked for app.getPath('localAppData'), which Electron does not have:
  // the Windows app threw at startup and its smoke timed out with no output.
  const types = fs.readFileSync(require.resolve('electron/electron.d.ts'), 'utf8');
  const signature = types.match(/getPath\(name: ([^)]*)\): string;/);
  assert.ok(signature, 'electron.d.ts lists the getPath names');
  const known = new Set([...signature[1].matchAll(/'([A-Za-z]+)'/g)].map((match) => match[1]));
  const unknown = [];
  for (const file of config.files.filter((name) => name.endsWith('.cjs'))) {
    const source = fs.readFileSync(path.join(desktop, file), 'utf8');
    for (const match of source.matchAll(/\.getPath\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      if (!known.has(match[1])) unknown.push(file + ': ' + match[1]);
    }
  }
  assert.deepEqual(unknown, []);
});

test('local builds explicitly disable Developer ID signing and notarization', () => {
  assert.equal(config.mac.identity, null);
  assert.equal(config.mac.notarize, false);
  assert.match(pkg.scripts['package:mac'], /--mac dir --arm64/);
});

test('release signing uses the hardened runtime and grants only JIT', () => {
  assert.equal(config.mac.hardenedRuntime, true);
  assert.equal(config.mac.entitlements, 'entitlements.mac.plist');
  assert.equal(config.mac.entitlementsInherit, 'entitlements.mac.plist');
  const plist = fs.readFileSync(path.join(desktop, config.mac.entitlements), 'utf8');
  assert.deepEqual(plist.match(/<key>[^<]+<\/key>/g), ['<key>com.apple.security.cs.allow-jit</key>']);
});

test('the release DMG name is one the update check matches for Apple Silicon', () => {
  const name = artifact(config.dmg.artifactName, 'arm64', 'dmg');
  assert.equal(name, 'myflames-' + pkg.version + '-macos-arm64.dmg');
  assert.match(name, label(['mac', 'macos', 'darwin', 'apple']));
  assert.match(name, label(['arm64', 'aarch64', 'universal']));
});

test('the app names its publisher as NOTICE does, not Electron\'s default', () => {
  // electron-builder takes the Windows CompanyName, the uninstall entry's
  // publisher and the copyright line from author; without it the exe says GitHub, Inc.
  // A Windows checkout may have CRLF line endings.
  const notice = fs.readFileSync(path.join(desktop, '..', '..', 'NOTICE'), 'utf8').replace(/\r\n/g, '\n');
  assert.ok(notice.includes('Copyright 2026 ' + pkg.author + '\n'), 'author must match the NOTICE copyright holder');
});

// Same rule as app_update's update asset and updater.cjs FILE_NAME.
const updateFile = /^myflames-([0-9]+\.[0-9]+\.[0-9]+)-(macos|windows)-(arm64|x64|universal)(-setup)?\.(zip|exe)$/i;

test('the release zip, which the app installs in place, keeps the update file name', () => {
  const name = artifact(config.mac.artifactName, 'arm64', 'zip');
  assert.equal(name, 'myflames-' + pkg.version + '-macos-arm64.zip');
  assert.equal(updateFile.exec(name)[1], pkg.version);
  assert.match(name, label(['mac', 'macos', 'darwin', 'apple']));
  const script = fs.readFileSync(path.join(desktop, 'scripts', 'package-mac-release.sh'), 'utf8');
  assert.match(script, /electron-builder --mac dmg zip --arm64/);
  assert.match(script, /shasum -a 256 "\$zipname" > "\$zipname.sha256"/);
  assert.match(script, /codesign --verify --deep --strict "\$unzipped\/myflames.app"/);
  assert.ok(config.files.includes('updater.cjs'), 'updater.cjs is packaged');
  // Squirrel.Mac refuses a lower version even when it is signed by the same team.
  assert.equal(config.mac.extendInfo.ElectronSquirrelPreventDowngrades, true);
});

test('the desktop, Python and package versions match, so an installed update is not offered again', () => {
  const root = path.join(desktop, '..', '..');
  const python = /__version__ = "([^"]+)"/.exec(fs.readFileSync(path.join(root, 'myflames', '__init__.py'), 'utf8'))[1];
  const project = /^version = "([^"]+)"/m.exec(fs.readFileSync(path.join(root, 'pyproject.toml'), 'utf8'))[1];
  assert.equal(pkg.version, python);
  assert.equal(pkg.version, project);
});

test('Windows builds an unsigned x64 NSIS installer the update check matches', () => {
  assert.deepEqual(config.win.target, [{ target: 'nsis', arch: ['x64'] }]);
  assert.equal(config.win.signtoolOptions, undefined);
  assert.equal(config.win.azureSignOptions, undefined);
  assert.match(pkg.scripts['package:win'], /--win --x64 --publish never/);
  const name = artifact(config.nsis.artifactName, 'x64', 'exe');
  assert.equal(name, 'myflames-' + pkg.version + '-windows-x64-setup.exe');
  assert.equal(updateFile.exec(name)[1], pkg.version);
  assert.match(name, label(['win', 'windows']));
  assert.match(name, label(['x86_64', 'amd64', 'x64']));
  assert.doesNotMatch(name, label(['mac', 'macos', 'darwin', 'apple', 'linux']));
});

test('the Linux configuration uses options supported by the pinned electron-builder', async () => {
  const { validateConfiguration } = require('app-builder-lib/out/util/config/config');
  await validateConfiguration(structuredClone(config), { isEnabled: false });
});

test('deb and rpm install as the package myflames, the name apt and dnf remove', () => {
  // The CI removal step, the lab scenario and the install docs all use this name;
  // without it electron-builder names the package after package.json (myflames-desktop).
  assert.equal(config.deb.packageName, 'myflames');
  assert.equal(config.rpm.packageName, 'myflames');
});

test('the rpm owns /opt/myflames, so removing it leaves no empty folders', () => {
  // fpm lists only files unless told which directories the package owns; without
  // this, dnf remove left the empty /opt/myflames tree on Rocky 9 and Fedora.
  const fpm = config.rpm.fpm;
  const at = fpm.indexOf('--directories');
  assert.ok(at >= 0 && fpm[at + 1] === '/opt/myflames', JSON.stringify(fpm));
});

test('Linux builds only x64 AppImage, deb and rpm with exact release asset names', () => {
  assert.deepEqual(config.linux.target, [
    { target: 'AppImage', arch: ['x64'] }, { target: 'deb', arch: ['x64'] }, { target: 'rpm', arch: ['x64'] },
  ]);
  for (const [target, extension] of [['appImage', 'AppImage'], ['deb', 'deb'], ['rpm', 'rpm']]) {
    // Do not lowercase: AppImage's extension is part of the release contract.
    const name = config[target].artifactName.replace('${version}', pkg.version);
    assert.equal(name, `myflames-${pkg.version}-linux-x64.${extension}`);
  }
  assert.match(pkg.scripts['package:linux'], /^python3 scripts\/fetch-mysql-client\.py --platform linux-x64 && /);
  assert.ok(pkg.scripts['package:linux'].endsWith(' && electron-builder --linux --x64 --publish never '
    + '--config electron-builder.json --config.extraMetadata.homepage=https://myflames.io'));
  assert.equal(config.extraMetadata, undefined, 'Linux metadata must not change macOS or Windows packages');
  assert.equal(config.linux.maintainer, pkg.author, 'FPM has a maintainer without changing the shared author');
});

test('Linux desktop identity matches Electron and uses the existing PNG icon', () => {
  assert.equal(config.linux.executableName, 'myflames');
  assert.equal(config.linux.category, 'Development');
  assert.deepEqual(config.linux.desktop.entry, {
    Name: 'myflames', Comment: 'MySQL and MariaDB performance workspace', StartupWMClass: 'myflames',
  });
  // electron-builder sets Comment from description after merging desktop.entry.
  assert.equal(config.linux.description, config.linux.desktop.entry.Comment);
  const main = fs.readFileSync(path.join(desktop, 'main.cjs'), 'utf8');
  assert.match(main, /if \(process\.platform === 'linux'\) app\.setDesktopName\('myflames\.desktop'\)/);
  assert.equal(config.linux.icon, config.win.icon);
  const icon = pngInfo(path.resolve(desktop, config.linux.icon));
  assert.equal(icon.width, 1024);
  assert.equal(icon.height, 1024);
});

test('Linux recommends native tools and preserves default dependencies and sandbox installer hooks', () => {
  assert.deepEqual(config.deb.recommends, ['libsecret-tools', 'zenity']);
  // FPM 1.17 supports arbitrary RPM tags, not --rpm-recommends.
  assert.deepEqual(config.rpm.fpm, ['--rpm-tag', 'Recommends: libsecret, zenity', '--directories', '/opt/myflames']);
  for (const options of [config, config.linux, config.deb, config.rpm, config.appImage]) {
    assert.equal(options.afterInstall, undefined, 'retain the default SUID and AppArmor installation');
    assert.equal(options.appArmorProfile, undefined);
    assert.equal(options.depends, undefined, 'retain Electron runtime dependencies');
    assert.ok(!(options.executableArgs || []).some(arg => arg.includes('--no-sandbox')));
  }
  const main = fs.readFileSync(path.join(desktop, 'main.cjs'), 'utf8');
  assert.match(main, /app\.enableSandbox\(\)/);
  // The only mention is the switch the shell refuses (hasSwitch), never one it sets.
  // The only place main.cjs may name the switch is the refusal list itself.
  const refusal = main.slice(main.indexOf('function refuseNoSandbox'), main.indexOf('const NO_SANDBOX_MESSAGE'));
  assert.ok(refusal.length > 0 && refusal.includes("'no-sandbox'"));
  assert.doesNotMatch(main.replace(refusal, ''), /['"](?:--)?no-sandbox['"]/);
  assert.doesNotMatch(main, /appendSwitch\(\s*['"]no-sandbox/);
});

test('AppImage desktop launch keeps sandboxing with the installed electron-builder', async () => {
  const AppImageTarget = require('app-builder-lib/out/targets/appimage/AppImageTarget').default;
  const packager = { platformSpecificBuildOptions: config.linux, config, appInfo: { buildVersion: pkg.version } };
  const helper = { computeDesktopEntry: (_options, exec) => exec };
  const target = new AppImageTarget('appImage', packager, helper, '/unused');
  // The legacy AppImage target defaults to --no-sandbox unless explicitly overridden.
  assert.deepEqual(config.appImage.executableArgs, []);
  assert.equal(await target.desktopEntry.value, 'AppRun %U');
});

test('Linux replaces AppRun with a checked-in launcher that never disables the sandbox', { skip: process.platform === 'win32' }, t => {
  // electron-builder 26.18 writes AppRun, then copies the unpacked app over it.
  // Its generated launcher falls back to --no-sandbox when unshare fails.
  // A Linux-only extraFile replaces that launcher in the copied app directory.
  assert.deepEqual(config.linux.extraFiles, [{ from: 'build/AppRun', to: 'AppRun' }]);
  assert.equal(config.extraFiles, undefined);
  const script = pkg.scripts['package:linux'];
  const install = ' && install -m 0755 build-resources/linux/AppRun build/AppRun && ';
  assert.ok(script.includes(install), 'the package script installs the checked-in AppRun as build/AppRun');
  assert.ok(script.indexOf(install) < script.indexOf(' && electron-builder '), 'install AppRun before electron-builder runs');
  assert.doesNotMatch(script, /printf|chmod/);
  const source = path.join(desktop, 'build-resources', 'linux', 'AppRun');
  assert.ok(fs.statSync(source).mode & 0o111, 'the checked-in AppRun is executable');
  assert.match(fs.readFileSync(source, 'utf8'), /^#!\/bin\/sh\n/);
  assert.doesNotMatch(fs.readFileSync(source, 'utf8'), /no-sandbox/);
  const syntax = spawnSync('sh', ['-n', source], { encoding: 'utf8' });
  assert.equal(syntax.status, 0, syntax.stderr);
  // Run the install step of the package script in a scratch copy of the layout.
  const directory = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'myflames-linux-launcher-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.mkdirSync(path.join(directory, 'build-resources', 'linux'), { recursive: true });
  fs.copyFileSync(source, path.join(directory, 'build-resources', 'linux', 'AppRun'));
  fs.chmodSync(path.join(directory, 'build-resources', 'linux', 'AppRun'), 0o644);
  const step = script.slice(script.indexOf('mkdir -p build'), script.indexOf(' && electron-builder '));
  const installed = spawnSync('sh', ['-c', step], { cwd: directory, encoding: 'utf8' });
  assert.equal(installed.status, 0, installed.stderr);
  const launcher = path.join(directory, 'build', 'AppRun');
  assert.equal(fs.statSync(launcher).mode & 0o777, 0o755);
  assert.equal(fs.readFileSync(launcher, 'utf8'), fs.readFileSync(source, 'utf8'));
});

test('AppImage uses the static runtime toolset, which affects only the AppImage target', () => {
  // toolsets.appimage 1.0.3 is the static runtime: no libfuse2 on the host and no
  // --no-sandbox in the desktop entry. In electron-builder 26.18 only
  // targets/appimage reads it; winCodeSign and nsis are separate keys.
  assert.deepEqual(config.toolsets, { appimage: '1.0.3' });
  const { appimageChecksums } = require('app-builder-lib/out/toolsets/linux');
  assert.ok(appimageChecksums['1.0.3'], 'the installed electron-builder knows toolset 1.0.3');
  assert.deepEqual(config.appImage.executableArgs, []);
  for (const platform of ['mac', 'win', 'nsis', 'appx', 'dmg']) assert.equal((config[platform] || {}).toolsets, undefined);
});

test('Linux refuses to start with --no-sandbox before any window or backend starts', () => {
  const main = fs.readFileSync(path.join(desktop, 'main.cjs'), 'utf8');
  const start = main.indexOf('function refuseNoSandbox(');
  assert.ok(start > 0, 'main.cjs defines refuseNoSandbox');
  const refuse = new Function(main.slice(start, main.indexOf('const NO_SANDBOX_MESSAGE')) + 'return refuseNoSandbox;')();
  const application = switches => ({ commandLine: { hasSwitch: name => switches.includes(name) } });
  assert.equal(refuse(application(['no-sandbox']), 'linux'), true);
  assert.equal(refuse(application([]), 'linux'), false);
  assert.equal(refuse(application(['disable-gpu']), 'linux'), false);
  for (const platform of ['darwin', 'win32']) assert.equal(refuse(application(['no-sandbox']), platform), false);
  const gateStart = main.indexOf('} else if (refuseNoSandbox(app, process.platform)) {');
  const gateEnd = main.indexOf('} else if (!app.requestSingleInstanceLock())');
  assert.ok(gateStart > 0 && gateEnd > gateStart, 'the refusal is a branch of the startup guard chain');
  const body = main.slice(gateStart, gateEnd);
  assert.match(body, /dialog\.showErrorBox\(/);
  assert.match(body, /app\.exit\(1\)/);
  assert.doesNotMatch(body, /BrowserWindow|startBackend/);
  assert.match(main, /const NO_SANDBOX_MESSAGE = 'myflames runs only with the Chromium sandbox; start it without switches that disable it\.'/);
  // The single-instance lock, the window and the backend come after the refusal.
  assert.ok(gateStart < main.indexOf('app.whenReady().then(start)'));
});

test('Linux packages its install-kind helper without adding it to other platforms', () => {
  assert.ok(config.linux.files.includes('install-kind.cjs'));
  assert.ok(!config.files.includes('install-kind.cjs'));
  for (const platform of ['mac', 'win']) assert.ok(!(config[platform].files || []).includes('install-kind.cjs'));
  assert.ok(config.extraResources.some(({ from, to }) => from === 'build/backend/myflames-backend' && to === 'backend'));
});

test('the release script refuses to start without an identity and notary credentials', { skip: process.platform === 'win32' }, () => {
  assert.equal(pkg.scripts['package:mac:release'], 'sh scripts/package-mac-release.sh');
  const script = path.join(desktop, 'scripts', 'package-mac-release.sh');
  const env = { PATH: process.env.PATH, HOME: process.env.HOME };
  const identity = { MYFLAMES_MAC_IDENTITY: 'Example (TEAMID)' };
  const missingKey = path.join(desktop, 'test', 'no-such-AuthKey.p8');
  const onMac = process.platform === 'darwin' && process.arch === 'arm64';
  for (const [extra, reason] of [
    [{}, /set MYFLAMES_MAC_IDENTITY/],
    [{ APPLE_KEYCHAIN_PROFILE: 'profile' }, /set MYFLAMES_MAC_IDENTITY/],
    [{ MYFLAMES_MAC_IDENTITY: 'Developer ID Application: Example (TEAMID)', APPLE_KEYCHAIN_PROFILE: 'profile' }, /leave the "Developer ID Application: " prefix out/],
    [identity, /set APPLE_KEYCHAIN_PROFILE, or APPLE_API_KEY/],
    [{ ...identity, APPLE_API_KEY: missingKey }, /set APPLE_API_KEY_ID and APPLE_API_ISSUER/],
    [{ ...identity, APPLE_API_KEY: missingKey, APPLE_API_KEY_ID: 'KEYID' }, /set APPLE_API_KEY_ID and APPLE_API_ISSUER/],
    [{ ...identity, APPLE_API_KEY: missingKey, APPLE_API_KEY_ID: 'KEYID', APPLE_API_ISSUER: 'issuer' }, /cannot read the API key file/],
  ]) {
    const run = spawnSync('sh', [script], { env: { ...env, ...extra }, encoding: 'utf8' });
    assert.equal(run.status, 2, run.stderr);
    assert.match(run.stderr, onMac ? reason : /build on an Apple Silicon Mac/);
    assert.equal(run.stdout, '');
  }
});

test('the app bundles the MySQL client the lock pins, with its license', () => {
  const resources = config.extraResources.map(({ from, to }) => from + ' -> ' + to);
  assert.ok(resources.includes('build/mysql-client -> mysql-client'));
  assert.ok(resources.includes('build/mysql-client/LICENSE -> licenses/MySQL-Client-LICENSE'));
  const lock = JSON.parse(fs.readFileSync(path.join(desktop, 'mysql-client.lock.json'), 'utf8'));
  assert.equal(lock.schema_version, 'mysql-client-lock-1.0');
  assert.match(lock.version, /^8\.4\.\d+$/, 'an 8.4 LTS release');
  assert.deepEqual(lock.programs, ['mysql', 'mysqldump']);
  assert.equal(lock.license, 'GPL-2.0-only WITH Universal-FOSS-exception-1.0');
  assert.equal(lock.source.tag, 'https://github.com/mysql/mysql-server/tree/mysql-' + lock.version);
  assert.match(lock.comment.join(' '), /gpg --verify/);
  const names = {
    'darwin-arm64': `mysql-${lock.version}-macos15-arm64.tar.gz`,
    'linux-x64': `mysql-${lock.version}-linux-glibc2.28-x86_64-minimal.tar.xz`,
    'win32-x64': `mysql-${lock.version}-winx64.zip`,
  };
  assert.deepEqual(Object.keys(lock.archives).sort(), Object.keys(names).sort());
  for (const [platform, entry] of Object.entries(lock.archives)) {
    assert.equal(entry.url, 'https://cdn.mysql.com/Downloads/MySQL-8.4/' + names[platform]);
    const ext = platform === 'win32-x64' ? '.zip' : platform === 'linux-x64' ? '.tar.xz' : '.tar.gz';
    assert.equal(entry.root + ext, names[platform]);
    assert.ok(Number.isSafeInteger(entry.size) && entry.size > 0);
    assert.match(entry.sha256, /^[0-9a-f]{64}$/);
    assert.match(entry.md5, /^[0-9a-f]{32}$/);
  }
  // NOTICE names the same release and where its source is.
  const notice = fs.readFileSync(path.join(desktop, '..', '..', 'NOTICE'), 'utf8');
  assert.ok(notice.includes('MySQL ' + lock.version), 'NOTICE names the bundled MySQL release');
  assert.ok(notice.includes(lock.source.tag), 'NOTICE links the source tag');
});

test('every packaging path fetches the bundled client before electron-builder runs', () => {
  assert.match(pkg.scripts['package:mac'], /^python3 scripts\/fetch-mysql-client\.py --platform darwin-arm64 && electron-builder /);
  const release = fs.readFileSync(path.join(desktop, 'scripts', 'package-mac-release.sh'), 'utf8');
  const fetchAt = release.indexOf('scripts/fetch-mysql-client.py --platform darwin-arm64');
  assert.ok(fetchAt > 0 && fetchAt < release.indexOf('electron-builder --mac dmg'));
  assert.match(release, /"\$client\/bin\/mysql" --version/);
  const workflow = fs.readFileSync(path.join(desktop, '..', '..', '.github', 'workflows', 'windows-desktop.yml'), 'utf8');
  const step = workflow.indexOf('apps/desktop/scripts/fetch-mysql-client.py --platform win32-x64');
  assert.ok(step > 0 && step < workflow.indexOf('npm run package:win'));
  assert.match(workflow, /key: mysql-client-win32-x64-\$\{\{ steps\.mysql-client\.outputs\.sha256 \}\}/);
  assert.match(workflow, /path: apps\/desktop\/build\/mysql-client-cache/);
});

// The Microsoft Store package (MSIX/AppX). The Store signs it at
// certification, so it is built unsigned with the identity Partner Center
// reserved for product 9NS0NZGL63LF; any other identity is rejected on upload.
test('the Store package carries the reserved Partner Center identity and stays unsigned', () => {
  assert.equal(config.appx.identityName, 'ViniciusGrippa.myflames');
  assert.equal(config.appx.publisher, 'CN=35BCFD17-431E-4B7E-96F0-26EA1AB52B4E');
  assert.equal(config.appx.publisherDisplayName, 'Vinicius Grippa');
  assert.equal(config.appx.applicationId, 'myflames');
  assert.equal(config.appx.addAutoLaunchExtension, false);
  for (const key of ['certificateFile', 'certificatePassword', 'certificateSubjectName', 'certificateSha1']) {
    assert.equal(config.appx[key], undefined, key);
    assert.equal(config.win[key], undefined, key);
  }
  assert.equal(config.cscLink, undefined);
  // The NSIS installer stays the only default Windows target; the Store
  // package has its own script.
  assert.deepEqual(config.win.target, [{ target: 'nsis', arch: ['x64'] }]);
  assert.match(pkg.scripts['package:win:store'], /^electron-builder --win appx --x64 --publish never --config electron-builder\.json$/);
});

test('the Store package name is never one the in-place updater installs', () => {
  const name = artifact(config.appx.artifactName, 'x64', 'appx');
  assert.equal(name, 'myflames-' + pkg.version + '-windows-x64-store.appx');
  assert.equal(updateFile.exec(name), null);
});

// Width and height from a PNG's IHDR chunk, and whether it has an alpha channel.
function pngInfo(file) {
  const bytes = fs.readFileSync(file);
  assert.equal(bytes.toString('latin1', 1, 4), 'PNG', file);
  assert.equal(bytes.toString('latin1', 12, 16), 'IHDR', file);
  return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20), alpha: bytes[25] === 6 };
}

test('every Store tile image is present at its size, on a transparent background', () => {
  // electron-builder reads build/appx; a missing tile becomes its SampleAppx placeholder.
  const tiles = {
    'StoreLogo.png': [50, 50], 'StoreLogo.scale-200.png': [100, 100],
    'Square44x44Logo.png': [44, 44], 'Square44x44Logo.scale-200.png': [88, 88],
    'Square150x150Logo.png': [150, 150], 'Square150x150Logo.scale-200.png': [300, 300],
    'Wide310x150Logo.png': [310, 150], 'Wide310x150Logo.scale-200.png': [620, 300],
  };
  for (const size of [16, 24, 32, 48, 256]) tiles[`Square44x44Logo.targetsize-${size}_altform-unplated.png`] = [size, size];
  const folder = path.join(desktop, 'build', 'appx');
  assert.deepEqual(fs.readdirSync(folder).sort(), Object.keys(tiles).sort());
  for (const [name, [width, height]] of Object.entries(tiles)) {
    assert.deepEqual(pngInfo(path.join(folder, name)), { width, height, alpha: true }, name);
  }
});

test('CI builds and checks the Store package only after the installer is uploaded, as its own artifact', () => {
  // A Windows checkout may have CRLF line endings.
  const workflow = fs.readFileSync(path.join(desktop, '..', '..', '.github', 'workflows', 'windows-desktop.yml'), 'utf8').replace(/\r\n/g, '\n');
  const installerUpload = workflow.indexOf('name: myflames-windows-x64\n');
  const storeBuild = workflow.indexOf('npm run package:win:store');
  assert.ok(installerUpload > 0 && storeBuild > installerUpload, 'the Store build runs after the installer artifact is uploaded');
  assert.ok(workflow.indexOf('name: Check the Store package') > storeBuild);
  assert.ok(workflow.indexOf('name: myflames-windows-x64-store\n') > storeBuild);
  // The installer artifact, which releases take, never carries the Store package.
  const installerPaths = workflow.slice(installerUpload, workflow.indexOf('if-no-files-found', installerUpload));
  assert.doesNotMatch(installerPaths, /appx|msix/);
});
