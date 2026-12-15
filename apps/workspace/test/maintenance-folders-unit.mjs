// Exercise the exported folder helpers with the real path functions and an
// in-memory API transport. No browser, filesystem listing or server writes.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';

const require = createRequire(import.meta.url);
const moduleUrl = source => `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
const compile = async name => ts.transpileModule(await fs.readFile(new URL(`../src/${name}`, import.meta.url), 'utf8'), {
  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.ES2020, jsx: ts.JsxEmit.ReactJSX },
}).outputText;
const requests = [];
let listing;
globalThis.__maintenanceFolderApi = (route, body, signal) => {
  requests.push({ route, body, signal });
  return Promise.resolve(typeof listing === 'function' ? listing(body) : listing);
};
const apiUrl = moduleUrl('export const api = (...args) => globalThis.__maintenanceFolderApi(...args); export class ApiError extends Error {}');
const filesUrl = moduleUrl((await compile('filesApi.ts')).replace('"./api"', JSON.stringify(apiUrl)));
const kitUrl = moduleUrl('export const ActionButton = null, ActionStatus = null, Fields = null, useAction = null;');
const perfUrl = moduleUrl('export const Duration = null;');
const opsUrl = moduleUrl('export const chooseBackupDirectory = null, factText = null;');
// OpsShared re-exports Commands from its own module; the folder helpers do not use it.
const commandsUrl = moduleUrl('export const Commands = null;');
const identityUrl = moduleUrl(await compile('serverIdentity.ts'));
const source = (await compile('OpsShared.tsx'))
  .replace('"./serverIdentity"', JSON.stringify(identityUrl))
  .replace('"./Commands"', JSON.stringify(commandsUrl))
  .replace('"react/jsx-runtime"', JSON.stringify(pathToFileURL(require.resolve('react/jsx-runtime')).href))
  .replace('"react"', JSON.stringify(pathToFileURL(require.resolve('react')).href))
  .replace('"./kit"', JSON.stringify(kitUrl)).replace('"./PerfShared"', JSON.stringify(perfUrl))
  .replace('"./opsApi"', JSON.stringify(opsUrl)).replace('"./filesApi"', JSON.stringify(filesUrl));
const { dumpFolderStem, suggestDumpFolder, dumpOutputName } = await import(moduleUrl(source));
try {
  const date = new Date(2026, 0, 2, 0, 5);
  assert.equal(dumpFolderStem('sales', date), 'sales-2026-01-02', 'date uses local calendar fields');
  for (const name of ['../../schema', '\\..\\bad:/name?*<>|"', '.hidden', '--database', '\0\n\r', 'a'.repeat(200), '🔥'.repeat(80)]) {
    const stem = dumpFolderStem(name, date);
    assert.ok(!/[/\\<>:"|?*\u0000-\u001f]/.test(stem), stem);
    assert.ok(!stem.includes('..') && !/^[.\s-]/.test(stem), stem);
    assert.ok(Array.from(stem).length <= 91, stem);
    assert.ok(new TextEncoder().encode(stem).length <= 191, 'fits a portable filename byte limit');
    assert.match(stem, /-2026-01-02$/);
  }
  assert.equal(dumpFolderStem('', date), 'dump-2026-01-02');
  for (const value of ['', '/', '\\', '.', '..', '/backups/..', 'C:\\', '/backups/CON', '/backups/invalid?'])
    assert.equal(dumpOutputName(value, 'generated'), 'generated', 'Browse cannot escape its chosen parent: '+value);
  assert.equal(dumpOutputName('/backup/café', 'generated'), 'café');
  listing = { path: '/Users/dba', home: '/Users/dba', transfers: false, entries: [
    { name: 'sales-2026-01-02' }, { name: 'SALES-2026-01-02-2' },
  ] };
  const signal = new AbortController().signal;
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal), '/Users/dba/sales-2026-01-02-3');
  assert.deepEqual(requests.at(-1), { route: 'files/local/list', body: { path: '' }, signal });
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal,
    ['/Users/dba/sales-2026-01-02-3', '/other/sales-2026-01-02-4']), '/Users/dba/sales-2026-01-02-4');
  listing = { path: 'C:\\Users\\dba', home: 'C:\\Users\\dba', entries: [] };
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02'), 'C:\\Users\\dba\\sales-2026-01-02');
  listing = { path: '/', home: '/', entries: [] };
  assert.equal(await suggestDumpFolder('/', 'sales-2026-01-02'), '/sales-2026-01-02');
  const defaultParent = '/Users/dba/Documents/myflames dumps';
  listing = { path: '/Users/dba/Documents', entries: [] };
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal, [], defaultParent), defaultParent + '/sales-2026-01-02');
  assert.deepEqual(requests.at(-1).body, { path: '/Users/dba/Documents' }, 'missing default is only suggested, never listed or created');
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal,
    [defaultParent + '/sales-2026-01-02'], defaultParent), defaultParent + '/sales-2026-01-02-2', 'missing default still honors session reservations');
  listing = ({ path }) => ({ path, entries: path === '/Users/dba/Documents'
    ? [{ name: 'myflames dumps', kind: 'dir' }] : [{ name: 'sales-2026-01-02' }] });
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal, [], defaultParent), defaultParent + '/sales-2026-01-02-2', 'existing default is listed for collisions');
  listing = { path: '/chosen/backups', entries: [] };
  const beforeChosen = requests.length;
  assert.equal(await suggestDumpFolder('/chosen/backups', 'sales-2026-01-02', signal, [], defaultParent), '/chosen/backups/sales-2026-01-02');
  assert.equal(requests.length, beforeChosen + 1, 'the earlier parent wins without inspecting the default');
  assert.deepEqual(requests.at(-1).body, { path: '/chosen/backups' });
  listing = { path: 'C:\\Users\\dba\\Documents', entries: [] };
  assert.equal(await suggestDumpFolder('', 'sales-2026-01-02', signal, [], 'C:\\Users\\dba\\Documents\\myflames dumps'),
    'C:\\Users\\dba\\Documents\\myflames dumps\\sales-2026-01-02');
  assert.ok(requests.every(r => r.route === 'files/local/list'), 'suggestions never create a directory or start a job');
  const bindingUrl = moduleUrl('export const connectionKey = null;');
  const opsSource = (await compile('opsApi.ts'))
    .replace('"react"', JSON.stringify(pathToFileURL(require.resolve('react')).href))
    .replace('"./api"', JSON.stringify(apiUrl)).replace('"./binding"', JSON.stringify(bindingUrl));
  const { startLifecycle } = await import(moduleUrl(opsSource));
  const plan = Object.freeze({ operation: 'restore', review_token: 'opaque-token', commands: ['exact command'], binding: 'opaque-binding',
    required_acknowledgement: 'REPLACE mysql SYSTEM TABLES ON target' });
  const connection = { host: 'test.invalid' };
  await startLifecycle(connection, plan, 'target');
  assert.equal('typed_acknowledgement' in requests.at(-1).body, false, 'unchecked sends no acknowledgement field');
  await startLifecycle(connection, plan, 'target', undefined, plan.required_acknowledgement);
  const sent = requests.at(-1);
  assert.equal(sent.route, 'lifecycle/start');
  assert.equal(sent.body.typed_acknowledgement, plan.required_acknowledgement);
  assert.equal(sent.body.plan, plan, 'reviewed plan is forwarded without alteration');
  assert.equal(sent.body.typed_target, 'target');
  assert.equal(sent.body.confirmed, true);
  // Compile only the exported pure helpers and the real byte formatter. This
  // avoids mounting the view or replacing the calculations with test doubles.
  const declarations = async (name, names) => {
    const text = await fs.readFile(new URL(`../src/${name}`, import.meta.url), 'utf8');
    const ast = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const found = ast.statements.filter(node => ts.isFunctionDeclaration(node) && names.includes(node.name?.text));
    assert.equal(found.length, names.length);
    return found.map(node => node.getText(ast)).join('\n');
  };
  const helpers = await declarations('Maintenance.tsx', [
    'lifecycleProgress', 'lifecycleRate', 'lifecycleElapsed', 'autoRevealDump',
    'isPosixShellCommandPlan', 'commandLabel', 'posixShellCommandNote',
  ]);
  const formatter = await declarations('PerfShared.tsx', ['bytes']);
  const {
    lifecycleProgress, lifecycleRate, lifecycleElapsed, autoRevealDump,
    isPosixShellCommandPlan, commandLabel, posixShellCommandNote,
  } = await import(moduleUrl(ts.transpileModule(
    formatter + '\n' + helpers, { compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.ES2020 } }).outputText));
  const { joinPath, parentPath } = await import(filesUrl);
  // parentPath trims trailing separators, then takes the parent (filesApi.ts).
  for (const [input, parent] of [
    ['/var/lib/mysql/', '/var/lib'], ['/var/lib/mysql///', '/var/lib'], ['/var', '/'], ['/', '/'], ['//', '//'],
    ['C:\\data\\dumps\\', 'C:\\data'], ['C:\\data', 'C:\\'], ['name', 'name'], ['', ''],
  ]) assert.equal(parentPath(input), parent, `parentPath(${JSON.stringify(input)})`);
  // A path a host reports can hold a long run of separators that does not end
  // it: the trim stays linear (a trailing-separator regex was quadratic here).
  const long = '/' + '/'.repeat(200000) + 'x/';
  const started = performance.now();
  assert.equal(parentPath(long), '/'.repeat(200000), 'long separator run');
  assert.ok(performance.now() - started < 200, `parentPath on 200,000 separators took ${Math.round(performance.now() - started)} ms`);
  assert.equal(joinPath('/backup/', 'myflames-manifest.json'), '/backup/myflames-manifest.json');
  assert.equal(joinPath('C:\\backup', 'myflames-manifest.json'), 'C:\\backup\\myflames-manifest.json');
  const mib = 2 ** 20;
  const sql = { progress: null, output: { written_bytes: 120 * mib, estimated_bytes: 262 * mib } };
  assert.equal(lifecycleProgress(sql).percent, '≈46%');
  assert.equal(lifecycleProgress(sql).output, '120.0 MiB written of about 262.0 MiB');
  assert.equal(lifecycleProgress({ ...sql, progress: 45 }).percent, '45%', 'tool percent wins over table-size estimate');
  assert.equal(lifecycleProgress({ ...sql, progress: 0 }).value, 0, 'reported zero stays determinate');
  assert.equal(lifecycleProgress({ ...sql, progress: 100 }).percent, '100%');
  assert.equal(lifecycleProgress({ progress: null }).value, null, 'older snapshots are indeterminate');
  assert.equal(lifecycleProgress({ progress: null }).output, '');
  for (const estimated_bytes of [null, 0, -1, NaN, Infinity]) {
    const result = lifecycleProgress({ progress: null, output: { written_bytes: mib, estimated_bytes } });
    assert.equal(result.value, null);
    assert.equal(result.output, '1.0 MiB written');
  }
  const over = lifecycleProgress({ progress: null, output: { written_bytes: 1.2 * 2 ** 30, estimated_bytes: 2 ** 30 } });
  assert.equal(over.value, null, 'exceeding an estimate never implies completion');
  assert.equal(over.percent, '');
  assert.equal(over.output, '1.2 GiB written, more than the 1.0 GiB estimate');
  assert.equal(lifecycleProgress({ progress: null, output: { written_bytes: mib, estimated_bytes: mib } }).value, null, 'exact estimate is also indeterminate');
  assert.equal(lifecycleProgress({ progress: null, output: { written_bytes: 9999, estimated_bytes: 10000 } }).percent, '≈99%', 'rounding cannot claim estimated completion');
  assert.equal(lifecycleProgress({ progress: NaN }).value, null);
  assert.equal(lifecycleRate(null, { written: mib, at: 1000 }), null, 'no rate from a single snapshot');
  assert.equal(lifecycleRate({ written: mib, at: 1000 }, { written: 25 * mib, at: 3000 }), 12 * mib);
  assert.equal(lifecycleRate({ written: mib, at: 1000 }, { written: mib, at: 2000 }), 0, 'stalled output shows zero rate');
  assert.equal(lifecycleRate({ written: mib, at: 1000 }, { written: 0, at: 2000 }), null, 'counter reset discards a rate');
  assert.equal(lifecycleRate({ written: 0, at: 1000 }, { written: mib, at: 1000 }), null, 'same-time samples cannot divide by zero');
  assert.equal(lifecycleElapsed(83.9), '1:23');
  assert.equal(lifecycleElapsed(3600), '1:00:00');
  assert.equal(lifecycleElapsed(0), '0:00');
  assert.equal(lifecycleElapsed(-1), '0:00');
  for (const unknown of [null, undefined, NaN, Infinity]) assert.equal(lifecycleElapsed(unknown), '');
  // Abuse case (open lead 17): a schema named "a,calc.exe,b" gives a dump
  // folder with commas, which File Explorer's /select, splits. Windows never
  // opens a folder without a click; macOS opens one this view started, once.
  const comma = { id: 'j1', directory: 'C:\\Users\\John Smith\\a,calc.exe,b-2026-11-06' };
  assert.equal(autoRevealDump(comma, true, new Set(), true), false, 'Windows never auto-reveals');
  assert.equal(autoRevealDump({ id: 'j1', directory: '/Users/dba/app-2026-11-06' }, true, new Set(), false), true);
  assert.equal(autoRevealDump({ id: 'j1', directory: '/Users/dba/app-2026-11-06' }, false, new Set(), false), false, 'adopted jobs never auto-reveal');
  assert.equal(autoRevealDump({ id: 'j1', directory: '/Users/dba/app-2026-11-06' }, true, new Set(['j1']), false), false, 'once per job');
  assert.equal(autoRevealDump({ id: null, directory: '/Users/dba/x' }, true, new Set(), false), false);
  assert.equal(autoRevealDump({ id: 'j2' }, true, new Set(), false), false, 'no folder for failed dumps, restore or clone');
  // Evaluate the exact dropdown expression, including its fallback while
  // target discovery is pending or unavailable. No upstream releases are
  // invented for a product whose backend deliberately withholds them.
  const maintenanceText = await fs.readFile(new URL('../src/Maintenance.tsx', import.meta.url), 'utf8');
  const maintenanceAst = ts.createSourceFile('Maintenance.tsx', maintenanceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const findNodes = matches => {
    const found = [];
    const visit = node => { if (matches(node)) found.push(node); ts.forEachChild(node, visit); };
    visit(maintenanceAst);
    return found;
  };
  const targetNode = findNodes(node => ts.isVariableDeclaration(node) && node.name.getText(maintenanceAst) === 'targetOptions');
  assert.equal(targetNode.length, 1);
  const targetCode = ts.transpileModule(`const targetOptions = ${targetNode[0].initializer.getText(maintenanceAst)};`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const targetOptionsFor = (targetReport, tools) => new Function('targetReport', 'tools', 'versions', 'suggestedTarget', 'shellBlocked', 'shellNeeds',
    targetCode + '\nreturn targetOptions;')(targetReport, tools, ['9.6.0'], null, () => false, () => '');
  const village = { engine: 'mysql', flavor: 'villagesql', product: 'VillageSQL', version: '8.4.11-villagesql-0.0.8' };
  assert.deepEqual(targetOptionsFor({ server: village, targets: [] }, { server: village }), [],
    'an empty VillageSQL target list never reintroduces the installed upstream Shell');
  assert.deepEqual(targetOptionsFor(null, { server: village }), [], 'VillageSQL keeps no fallback while target discovery is unavailable');
  for (const flavor of ['mysql', 'percona', 'readyset']) {
    const server = { engine: 'mysql', flavor };
    assert.deepEqual(targetOptionsFor({ server, targets: [] }, { server }), [['9.6.0', '9.6.0']], `${flavor} keeps its fallback`);
  }
  assert.deepEqual(targetOptionsFor({ server: { engine: 'mariadb' }, targets: [] }, null), []);
  assert.deepEqual(targetOptionsFor({ server: { engine: 'mysql', flavor: 'percona' },
    targets: [{ version: '8.4.11-11', path_label: 'patch' }] }, null), [['8.4.11-11', '8.4.11-11 · patch']]);
  const dumpNode = findNodes(node => ts.isVariableDeclaration(node) && node.name.getText(maintenanceAst) === 'dumpToolOptions');
  assert.equal(dumpNode.length, 1);
  const dumpStatement = dumpNode[0].parent.parent;
  const dumpStatements = dumpStatement.parent.statements;
  const dumpIf = dumpStatements[dumpStatements.indexOf(dumpStatement) + 1];
  assert.ok(ts.isIfStatement(dumpIf), 'execute the actual dump tool option block');
  const dumpCode = ts.transpileModule(dumpStatement.getText(maintenanceAst) + '\n' + dumpIf.getText(maintenanceAst), {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const dumpOptionsFor = (server, offered, installedShell = true) => {
    const tools = { server, offered: { dump: offered } };
    const rawTools = { used: installedShell ? { shell: { version: '9.6.0' } } : {} };
    return new Function('tools', 'rawTools', 'noDumpTool', 'sqlDumpOffered', dumpCode + '\nreturn dumpToolOptions;')(
      tools, rawTools, !offered.length, offered.some(name => name !== 'mysqlsh'));
  };
  assert.equal(dumpOptionsFor(village, ['mysqldump'])[0][1], 'Automatic (mysqldump)',
    'detected Shell cannot be advertised when it is not offered for VillageSQL dumps');
  assert.equal(dumpOptionsFor({ engine: 'mysql' }, ['mysqlsh', 'mysqldump'])[0][1], 'Automatic (MySQL Shell 9.6.0 first)');
  assert.equal(dumpOptionsFor({ engine: 'mysql' }, ['mysqlsh'], false)[0][1], 'Automatic (MySQL Shell first)');
  assert.equal(dumpOptionsFor({ engine: 'mariadb' }, ['mariadb-dump'])[0][1], 'Automatic (mariadb-dump)');
  assert.deepEqual(dumpOptionsFor(village, []), [], 'no available dump tool invents no option');
  const dumpReason = findNodes(node => ts.isJsxExpression(node) && ts.isBinaryExpression(node.expression)
    && node.expression.right.getText(maintenanceAst).startsWith('<p')
    && node.expression.right.getText(maintenanceAst).includes('MySQL Shell cannot dump VillageSQL custom data types'));
  assert.equal(dumpReason.length, 1, 'the dump form explains the custom-type incompatibility');
  const reasonCode = ts.transpileModule('const reason = ' + dumpReason[0].expression.getText(maintenanceAst), {
    compilerOptions: { target: ts.ScriptTarget.ES2020, jsx: ts.JsxEmit.React, jsxFactory: 'jsx' },
    fileName: 'reason.tsx',
  }).outputText;
  const dumpReasonFor = server => new Function('tools', 'jsx', reasonCode + '\nreturn reason;')(
    { server }, (type, props, ...children) => ({ type, props, children }));
  assert.match(dumpReasonFor(village).children.join(''), /MySQL Shell cannot dump VillageSQL custom data types.*use mysqldump/);
  assert.equal(dumpReasonFor({ engine: 'mysql', flavor: 'mysql' }), false, 'other products get no VillageSQL warning');
  console.log('PASS maintenance dump selector names offered tools and explains VillageSQL custom types');
  console.log('PASS maintenance upgrade targets preserve VillageSQL withholding and other-product choices');
  // L3: SQL dump/restore commands label POSIX shell syntax (and WSL/Git Bash on Windows).
  const sqlDumpPlan = { operation: 'dump', tool: { name: 'mysqldump' } };
  const sqlRestorePlan = { operation: 'restore', tool: { name: 'mysql' } };
  const shellDumpPlan = { operation: 'dump', tool: { name: 'mysqlsh' } };
  const clonePlan = { operation: 'clone', tool: { name: 'mysql' } };
  assert.equal(isPosixShellCommandPlan(sqlDumpPlan), true);
  assert.equal(isPosixShellCommandPlan(sqlRestorePlan), true);
  assert.equal(isPosixShellCommandPlan(shellDumpPlan), false);
  assert.equal(isPosixShellCommandPlan(clonePlan), false);
  assert.equal(commandLabel(sqlDumpPlan, 'Exact commands'), 'Exact commands (POSIX shell)');
  assert.equal(commandLabel(shellDumpPlan, 'Exact commands'), 'Exact commands');
  assert.equal(posixShellCommandNote(sqlDumpPlan, false), 'POSIX shell command.');
  assert.match(posixShellCommandNote(sqlDumpPlan, true), /POSIX shell.*WSL or Git Bash.*not Windows Command Prompt/);
  assert.match(posixShellCommandNote(sqlRestorePlan, true), /POSIX shell syntax.*WSL or Git Bash/);
  assert.equal(posixShellCommandNote(shellDumpPlan, true), '');
  assert.equal(posixShellCommandNote(clonePlan, true), '');
  console.log('PASS maintenance reported and estimated progress, over-estimate and unknown output, snapshot rates and elapsed clocks');
  console.log('PASS maintenance folder names, local date, collisions, reserved paths, Windows roots and read-only suggestions');
  console.log('PASS maintenance acknowledgement request omission and exact reviewed-plan round trip');
} finally {
  delete globalThis.__maintenanceFolderApi;
}
