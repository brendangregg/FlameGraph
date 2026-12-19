// Focused workspace flow. All database/editor requests are mocked; plan import
// uses the real /api/analyze parser. Build first, then node test/duckdb-plan.mjs.
// Deliberately not run in the worker copy, which has no node_modules.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { assertPrivilege, open, pause, privilegeAnswer } from './perf-harness.mjs';
import { setEditorText, waitForEditorText } from './editor-helpers.mjs';

const ok = body => ({ status: 200, body });
const query = 'SELECT kind, count(*) FROM duck_lab.events GROUP BY kind';
const statement = `SELECT run_in_duckdb('USE "duck_lab"; EXPLAIN (ANALYZE, FORMAT JSON) ${query}')`;
const aliStatement = `CALL dbms_duckdb.query('USE duckdb.duck_lab; EXPLAIN (ANALYZE, FORMAT JSON) ${query}')`;
const aliError = "AliSQL sends EXPLAIN of DuckDB tables to DuckDB, which accepts no FORMAT option. Use Show DuckDB's plan to see what DuckDB ran.";
const raw = await fs.readFile(new URL('../../../test/mariadb-explain-join.json', import.meta.url), 'utf8');
const profile = JSON.stringify({ latency: 0.001, cpu_time: 0.002, rows_returned: 1,
  children: [{ operator_name: 'TABLE_SCAN', operator_type: 'TABLE_SCAN', operator_timing: 0.002,
    operator_cardinality: 1, operator_rows_scanned: 10, extra_info: { Table: 'duckdb.duck_lab.events' }, children: [] }] });
const estimate = await fs.readFile(new URL('../../../test/fixtures/duckdb/mariadb-11.8.10/duckdb_q1.explain.json', import.meta.url), 'utf8');
const wrapped = `explain_key\texplain_value\nanalyzed_plan\t${profile}`;
const metadata = { route: 'mariadb-plugin', tables: ['duck_lab.events'], other_tables: [] };
const capture = { schema_version: 'capture-1.0', raw, query, mode: 'analyze', engine: 'mariadb', server_version: '11.8.10-MariaDB',
  captured_at: '2026-12-18T12:00:00Z', runs: [{ total_time_ms: 0.495, statistics: null, session_status_delta: {}, plan: raw }],
  measurements: { count: 1, median_ms: 0.495, min_ms: 0.495, max_ms: 0.495, stdev_ms: 0 },
  schema: {}, table_stats: {}, variables: {}, warnings: [], conditions: '', trace: null };
let nextCapture = capture, captureError = '', jobId = 0, runId = 0;
let preparation = { available: true, reason: null, route: 'mariadb-plugin', statement, tables: metadata.tables };
let explainError = false;
let resultShape = 'mariadb', importError = '', prepareDelay = 0, sessionCaptureError = false, importedPlan = profile;
const session = tab => ({ schema_version: 'editor-session-1.0', tab_id: tab, state: 'idle',
  connection: { profile_id: null, name: 'Local MySQL', host: '127.0.0.1', port: 3306, user: '', type: 'production', read_only: false },
  engine: 'mariadb', server_version: '11.8.10-MariaDB', connection_id: 42, database_name: 'duck_lab', autocommit: true, in_transaction: false,
  transaction_source: 'innodb', transaction_note: null, sql_mode: '', backslash_escapes: true, safe_updates: true,
  safe_updates_default: true, read_only_transactions: false, started_at: '2026-12-18T12:00:00Z', idle_seconds: 0,
  idle_timeout_seconds: 1800, ended: false, ended_reason: null, message: null, notes: [], run: null });
function editorReply(body) {
  const sql = body.sql;
  const columns = resultShape === 'ali-columns' ? ['explain_key', 'explain_value']
    : resultShape === 'ali-cell' ? ['RESULT'] : resultShape === 'ordinary' ? ['value'] : ["run_in_duckdb('profile')"];
  const rows = resultShape === 'ali-columns' ? [['physical_plan', 'ignore'], ['analyzed_plan', profile]] : [[wrapped]];
  if (body.explain_format && explainError) {
    const reply = editorReply({ ...body, explain_format: undefined });
    const run = reply.run;
    run.state = 'error';
    run.statements[0] = { ...run.statements[0], sent: `EXPLAIN FORMAT=TRADITIONAL ${sql}`, status: 'error' };
    run.results = [{ type: 'error', statement: 0, code: 7501, sqlstate: 'HY000', message: aliError, detail: '[DuckDB] Parser Error', interrupted: false, position: null }];
    run.error = run.results[0]; run.counts.errors = 1;
    return reply;
  }
  return { status: 'complete', session: session(body.tab_id), run: {
    schema_version: 'editor-run-1.0', id: `run-${++runId}`, kind: 'run', state: 'complete', scope: 'statement',
    started_at: '2026-12-18T12:00:00Z', finished_at: '2026-12-18T12:00:01Z', duration_ms: 1, limit: 1000,
    statements: [{ index: 0, text: sql, sent: sql, start: 0, end: sql.length, verb: 'select', kind: 'read', category: 'read', status: 'ok', duration_ms: 1 }],
    results: [{ type: 'rows', statement: 0, columns: columns.map(name => ({ name, hex: false, type: null })), columns_known: true,
      rows, row_count: rows.length, truncated: false, limit: 1000, stopped: null, label: null, server_rows: rows.length, warnings: 0, duration_ms: 1 }],
    error: null, stopped: null, message: null, counts: { statements: 1, run: 1, rows: rows.length, affected_rows: 0, warnings: 0, errors: 0 },
    audit_id: null, history_id: null,
  } };
}
const h = await open('/api/unused', 'duckdb-plan', {
  '/api/editor/status': ok({ status: 'none', session: null, run: null }),
  '/api/editor/preview': ok({ status: 'ready', statements: [], aggregate: { state: 'unknown', missing: [], reason: '', warning: '' }, policy: { action: 'allow', text: '' } }),
  '/api/editor/history': ok({ items: [] }),
  '/api/editor/saved/list': ok({ items: [] }),
  '/api/editor/open': body => ok({ status: 'idle', session: session(body.tab_id), run: null }),
  '/api/editor/close': ok({ closed: true, session: null }),
  '/api/editor/use': body => ok({ status: 'ok', database: body.database, session: session(body.tab_id) }),
  '/api/editor/run': body => ok(editorReply(body)),
  '/api/live/schemas': ok({ schemas: [{ name: 'duck_lab', tables: 1, system: false }], system: [] }),
  '/api/live/catalog': ok({ schemas: [], tables: [], columns: [], indexes: [] }),
  '/api/analysis/prepare-query': body => ok({ sql: body.query, converted: false, warning: '', problem: '' }),
  '/api/live/start': body => body.session_tab && sessionCaptureError
    ? { status: 400, body: { error: aliError, code: 'plan_failed', query: 'SELECT * FROM duck_lab.current_query WHERE id = 42' } }
    : ok({ id: `capture-${++jobId}` }),
  '/api/live/status': () => ok({ id: `capture-${jobId}`, state: captureError ? 'failed' : 'complete', progress: 1, repeat: 1,
    error: captureError, query, result: captureError ? null : nextCapture }),
  '/api/live/duckdb-profile/prepare': () => ({ ...ok(preparation), delay: prepareDelay }),
  '/api/plan/duckdb-profile': () => importError ? { status: 400, body: { error: importError } } : ok({ plan: importedPlan }),
}, { useConnection: true, refuse: /^\/api\/editor\//, offline: true });
const { page } = h;
const calls = path => h.state.other.filter(item => item.path === `/api/${path}`);
async function analyze({ fail = false, sql = query, errorText = aliError } = {}) {
  await h.button('Query editor', '.main-nav ');
  await setEditorText(page, sql);
  await page.waitForSelector('[data-action=database] option[value=duck_lab]');
  if (await page.$eval('[data-action=database]', element => element.value !== 'duck_lab'))
    await page.select('[data-action=database]', 'duck_lab');
  const before = calls('live/start').length;
  await page.click('[data-action=analyze]');
  await page.waitForSelector('.confirm-sheet', { visible: true });
  await page.click('.confirm-sheet .sheet-buttons button.primary');
  await page.waitForFunction(() => !document.querySelector('.confirm-sheet'));
  if (fail) {
    await page.waitForFunction(text => document.querySelector('.query-lab .error')?.textContent.includes(text), {}, errorText);
  } else {
    for (let n = 0; calls('live/status').filter(item => item.body.id === `capture-${jobId}`).length === 0 && n < 100; n++) await pause(20);
    await page.waitForSelector('.plan-pane button', { visible: true });
    await page.waitForFunction(() => !document.querySelector('.capture-status'));
    await h.button('Explore', '.plan-pane ');
    await page.waitForSelector('.plan-screen', { visible: true });
  }
  assert.equal(calls('live/start').length, before + 1);
}
async function runResult(sql, shape) {
  resultShape = shape;
  await h.button('Query editor', '.main-nav ');
  await setEditorText(page, sql);
  const before = calls('editor/run').length;
  await page.click('[data-action=run]');
  for (let n = 0; calls('editor/run').length === before && n < 100; n++) await pause(20);
  assert.equal(calls('editor/run').length, before + 1, 'one explicit editor Run');
  const header = shape === 'ali-columns' ? 'explain_key' : shape === 'ali-cell' ? 'RESULT' : shape === 'ordinary' ? 'value' : "run_in_duckdb('profile')";
  await page.waitForFunction(name => [...document.querySelectorAll('.results-pane thead th')].some(el => el.textContent.includes(name)), {}, header);
  await page.waitForFunction(() => !document.querySelector('.results-running') && !!document.querySelector('.result-toolbar'));
}
try {
  // Only a MariaDB capture with a non-empty DuckDB table list shows the banner.
  await analyze();
  assert.equal(await page.$('.duckdb-plan-notice'), null);
  nextCapture = { ...capture, duckdb: { ...metadata, tables: [] } };
  await analyze();
  assert.equal(await page.$('.duckdb-plan-notice'), null);
  nextCapture = { ...capture, duckdb: { ...metadata, tables: ['duck_lab.events', 'duck_lab.b', 'duck_lab.c', 'duck_lab.d'] } };
  await analyze();
  assert.match(await h.text('.duckdb-plan-notice'), /duck_lab.events, duck_lab.b, duck_lab.c, and 1 more/);
  assert.match(await h.text('.duckdb-plan-notice'), /MariaDB's EXPLAIN shows its own row-by-row plan, not what DuckDB runs/);

  preparation = { ...preparation, available: false, reason: 'Use an account with SUPER to show DuckDB\'s plan.', statement: null };
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForSelector('.duckdb-plan-notice button[aria-disabled=true]');
  await page.waitForFunction(() => document.body.innerText.includes('Use an account with SUPER'));
  assert.equal(await page.$eval('.duckdb-plan-notice button[aria-disabled=true]', e => getComputedStyle(e).cursor), 'not-allowed');
  assert.ok(await page.$eval('.duckdb-plan-notice button[aria-disabled=true]', e => Number(getComputedStyle(e).opacity) < 1));
  const preparedCount = calls('live/duckdb-profile/prepare').length;
  await page.keyboard.press('Escape');
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForFunction(() => document.body.innerText.includes('Use an account with SUPER'));
  assert.equal(calls('live/duckdb-profile/prepare').length, preparedCount, 'disabled click opens its reason without preparing again');
  await page.keyboard.press('Escape');
  // A new privileges answer (a refresh after a GRANT) supersedes that refusal.
  await h.setPrivileges({ duckdb_profile: privilegeAnswer('allowed', 'SUPER') });
  await page.waitForFunction(() => document.querySelector('.duckdb-plan-notice button')?.getAttribute('aria-disabled') === 'false');
  assert.equal(calls('live/duckdb-profile/prepare').length, preparedCount, 'a privileges refresh prepares nothing by itself');
  // The same answer again, from a fresh report, also clears a new refusal.
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForSelector('.why-disabled:popover-open');
  assert.equal(calls('live/duckdb-profile/prepare').length, preparedCount + 1, 'the re-enabled button prepares again');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.duckdb-plan-notice button[aria-disabled=true]');
  await h.setPrivileges({ duckdb_profile: privilegeAnswer('allowed', 'SUPER') });
  await page.waitForFunction(() => document.querySelector('.duckdb-plan-notice button')?.getAttribute('aria-disabled') === 'false');
  await h.setPrivileges({});

  // The previous popover mounted the real shared host. A new capture must
  // retain focus while preparing and open its first refusal after busy clears.
  await analyze();
  prepareDelay = 600;
  const anchor = '.duckdb-plan-notice button';
  const beforeBusy = calls('live/duckdb-profile/prepare').length;
  await page.focus(anchor);
  await page.keyboard.press('Enter');
  await page.waitForSelector(`${anchor}[aria-busy=true]`);
  assert.equal(await page.$eval(anchor, el => document.activeElement === el && !el.disabled), true);
  await page.keyboard.press('Enter');
  await page.waitForSelector('.why-disabled:popover-open');
  assert.match(await h.text('.why-disabled:popover-open'), /Use an account with SUPER/);
  assert.equal(await page.$eval(anchor, el => el.getAttribute('popovertarget')), await page.$eval('.why-disabled:popover-open', el => el.id));
  assert.equal(calls('live/duckdb-profile/prepare').length, beforeBusy + 1, 'busy click does not prepare again');
  await page.keyboard.press('Escape');
  prepareDelay = 0;

  // A SUPER denial in the shared privileges report of the capture's own
  // connection disables the button before any click: the reason and the
  // advisory GRANT open without a preparation request. Allowed re-enables it.
  await h.setPrivileges({ duckdb_profile: privilegeAnswer('denied', 'SUPER', {
    reason: 'Needs SUPER; This account does not have it.', grant_sql: 'GRANT SUPER ON *.* TO `root`@`localhost`;' }) });
  await analyze();
  const gatedCount = calls('live/duckdb-profile/prepare').length;
  await assertPrivilege(page, anchor, 'denied');
  assert.match(await page.$eval(anchor, el => el.title), /Needs SUPER; This account does not have it\. Connected as root@localhost\./);
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForSelector('.why-disabled:popover-open');
  assert.match(await h.text('.why-disabled:popover-open'), /Needs SUPER/);
  assert.match(await h.text('.why-disabled:popover-open'), /GRANT SUPER ON \*\.\* TO `root`@`localhost`;/);
  assert.equal(calls('live/duckdb-profile/prepare').length, gatedCount, 'a known SUPER denial never prepares');
  await page.keyboard.press('Escape');
  await h.setPrivileges({ duckdb_profile: privilegeAnswer('allowed', 'SUPER') });
  await page.waitForFunction(s => document.querySelector(s)?.getAttribute('aria-disabled') === 'false', {}, anchor);
  assert.equal(await page.$eval(anchor, el => el.dataset.privilegeState), 'allowed');
  assert.equal(calls('live/duckdb-profile/prepare').length, gatedCount, 're-enabling prepares nothing by itself');
  await h.setPrivileges({});

  // A denial that arrives while preparation runs: the reason that opens once
  // it settles is that denial, with its GRANT, not the preparation's reason.
  await analyze();
  prepareDelay = 2000;
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForSelector(`${anchor}[aria-busy=true]`);
  await h.setPrivileges({ duckdb_profile: privilegeAnswer('denied', 'SUPER', {
    reason: 'Needs SUPER; This account does not have it.', grant_sql: 'GRANT SUPER ON *.* TO `root`@`localhost`;' }) });
  await page.waitForSelector('.why-disabled:popover-open', { timeout: 6000 });
  assert.match(await h.text('.why-disabled:popover-open'), /Needs SUPER/);
  assert.match(await h.text('.why-disabled:popover-open'), /GRANT SUPER ON \*\.\* TO `root`@`localhost`;/);
  await page.keyboard.press('Escape');
  prepareDelay = 0;
  await h.setPrivileges({});

  // A new capture resets availability. Preparation opens exact text, runs nothing.
  nextCapture = { ...capture, duckdb: metadata };
  preparation = { available: true, reason: null, route: 'mariadb-plugin', statement, tables: metadata.tables };
  prepareDelay = 200;
  await analyze();
  const runsBefore = calls('editor/run').length;
  await h.button("Show DuckDB's plan", '.duckdb-plan-notice ');
  await page.waitForSelector('.duckdb-plan-notice button[aria-busy=true]');
  await waitForEditorText(page, statement);
  assert.equal(calls('editor/run').length, runsBefore, 'preparation never runs its statement');
  assert.match(await h.text('.query-lab'), /Run this to profile the query inside DuckDB. Running it executes the query./);
  assert.equal(calls('live/duckdb-profile/prepare').at(-1).body.query, query);
  assert.equal(calls('live/duckdb-profile/prepare').at(-1).body.schema, 'duck_lab');
  assert.deepEqual(calls('live/duckdb-profile/prepare').at(-1).body.connection, calls('live/start').at(-1).body.connection);
  prepareDelay = 0;

  await runResult(statement, 'mariadb');
  importError = 'DuckDB did not return a complete profile.';
  await h.button('Open as plan', '.result-toolbar ');
  await page.waitForFunction(text => document.querySelector('.result-toolbar [role=alert]')?.textContent === text, {}, importError);
  assert.equal(calls('plan/duckdb-profile').at(-1).body.text, wrapped, 'posts the unescaped cell without repair');
  importError = '';
  await h.button('Open as plan', '.result-toolbar ');
  await page.waitForSelector('.duckdb-plan-caption');
  await page.click('.duckdb-plan-caption summary');
  assert.match(await h.text('.duckdb-plan-caption'), /Widths are CPU time summed over DuckDB's threads/);
  assert.match(await h.text('.duckdb-plan-caption'), /The query took 1 ms wall time\./);
  // The caption sits above the chart and inspector grid, so the inspector
  // never covers the chart toolbar.
  assert.equal(await page.$eval('.duckdb-plan-caption', e => !!e.closest('.exploration-layout')), false);
  assert.ok(await page.$eval('.plan-screen', root => {
    const bar = root.querySelector('.chart-toolbar'), inspector = root.querySelector('.plan-inspector');
    if (!bar || !inspector || !inspector.checkVisibility()) return true;
    const b = bar.getBoundingClientRect(), i = inspector.getBoundingClientRect();
    return b.bottom <= i.top + 1 || b.right <= i.left + 1;
  }), 'the inspector does not cover the chart toolbar');
  assert.match(await h.text('.plan-meta'), /DuckDB/);
  assert.equal(await page.$('.duckdb-plan-notice'), null);

  importedPlan = estimate;
  await runResult(statement, 'mariadb');
  await h.button('Open as plan', '.result-toolbar ');
  await page.waitForSelector('.plan-screen', { visible: true });
  assert.equal(await page.$('.duckdb-plan-caption'), null, 'estimates have no CPU-time caption');
  importedPlan = profile;

  // Both AliSQL result shapes use the sent CALL, including when the editor changes.
  for (const shape of ['ali-columns', 'ali-cell']) {
    await runResult(aliStatement, shape);
    await setEditorText(page, 'SELECT 123');
    await h.button('Open as plan', '.result-toolbar ');
    await page.waitForSelector('.duckdb-plan-caption');
    assert.equal(calls('plan/duckdb-profile').at(-1).body.text, shape === 'ali-columns' ? profile : wrapped);
  }
  await runResult('SELECT 1', 'ordinary');
  assert.equal(await page.$('.result-toolbar .duckdb-plan-action'), null);

  // The failure recovery offers the same prepare-only action.
  captureError = aliError;
  preparation = { ...preparation, route: 'alisql', statement: aliStatement };
  await analyze({ fail: true });
  const beforeRecovery = calls('editor/run').length;
  await h.button("Show DuckDB's plan", '.query-lab .error ');
  await waitForEditorText(page, aliStatement);
  assert.equal(calls('editor/run').length, beforeRecovery);
  // A new failed capture followed by a synchronous session failure must not
  // reuse the first job's query. The server supplies the bound statement.
  await runResult('SELECT 1', 'ordinary');
  captureError = "ERROR 1146: table doesn't exist";
  sessionCaptureError = true;
  await analyze({ fail: true, sql: 'SELECT * FROM duck_lab.current_query WHERE id = 42', errorText: '1146' });
  await h.button("Run in this tab's session", '.query-lab .error ');
  await page.waitForFunction(text => document.querySelector('.query-lab .error')?.textContent.includes(text), {}, aliError);
  await h.button("Show DuckDB's plan", '.query-lab .error ');
  await waitForEditorText(page, aliStatement);
  assert.equal(calls('live/duckdb-profile/prepare').at(-1).body.query, 'SELECT * FROM duck_lab.current_query WHERE id = 42');
  // Explain failures in the tab retain the original statement and session binding.
  explainError = true;
  await setEditorText(page, query);
  await page.click('[data-action=explain]');
  await page.waitForFunction(text => document.querySelector('.messages')?.textContent.includes(text), {}, aliError);
  assert.match(await h.text('.messages'), /Server details/);
  preparation = { ...preparation, available: false, statement: null, reason: 'This run cannot be profiled.' };
  await h.button("Show DuckDB's plan", '.messages ');
  await page.waitForSelector('.why-disabled:popover-open');
  assert.match(await h.text('.why-disabled:popover-open'), /This run cannot be profiled/);
  await page.keyboard.press('Escape');
  const beforeExplain = calls('editor/run').length;
  const previousButton = await page.$('.messages .duckdb-plan-action button');
  await page.click('[data-action=explain]');
  await page.waitForFunction(el => !el.isConnected, {}, previousButton);
  await page.waitForSelector('.messages .duckdb-plan-action button[aria-disabled=false]');
  assert.equal(calls('editor/run').length, beforeExplain + 1);
  preparation = { ...preparation, available: true, reason: null, statement: aliStatement };
  await h.button("Show DuckDB's plan", '.messages ');
  await waitForEditorText(page, aliStatement);
  assert.equal(calls('live/duckdb-profile/prepare').at(-1).body.query, query);
  assert.equal(calls('live/duckdb-profile/prepare').at(-1).body.schema, 'duck_lab');
  assert.deepEqual(calls('live/duckdb-profile/prepare').at(-1).body.connection, calls('editor/run').at(-1).body.connection);
  explainError = false;
  // The page uses the normal narrow-window layout as well as the desktop one.
  for (const width of [1440, 720]) for (const theme of ['light', 'dark']) {
    await page.setViewport({ width, height: 900 });
    await page.evaluate(theme => { document.documentElement.dataset.theme = theme; }, theme);
    await pause(50);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  }
  assert.deepEqual(h.errors, []);
} finally {
  await h.close();
}
