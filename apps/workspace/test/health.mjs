// Health view of the Server place: mocked /api/live/health with health-1.0
// reports computed from live two-sample captures (fixtures/), the real Python
// server for everything else (session autosave, the Learn catalog). One
// summary line, diagnostics as one-line rows sorted by severity, compact
// tiles, and every explanation in the inspector. Joins without an index, the
// first-table scans and rows read by full scans show the statements behind
// them on request (/api/live/top mocked), with the Performance Schema gate.
import assert from "node:assert/strict";
import path from "node:path";
import { load, open, pause, SERVER_GROUPS, SLOW_DEFAULTS } from "./perf-harness.mjs";

const mysql = await load("health-mysql-8.4.json");
const mariadb = await load("health-mariadb-13.0.json");
const sessionsFixture = await load("sessions-mysql-8.4.json");
const innodbFixture = await load("innodb-mysql-8.4.json");
const locksFixture = await load("locks-mysql-8.4.json");
// A live capture with a 64 MiB buffer pool and random reads of a larger table.
const full = await load("health-mysql-8.4-full.json");
// A second MySQL sample with a different rate, so the sparklines have two points.
const later = structuredClone(mysql);
later.taken_at = "2026-10-13T16:29:40+00:00";
for (const m of later.metrics) {
  if (m.key === "questions") m.value = m.rate = 120.5;
  if (m.key === "queries") m.value = m.rate = 145.2;
  if (m.key === "threads_running") m.value = m.rate = 6;
  if (m.key === "bp_disk_reads") m.value = m.rate = 18.4;
  if (m.key === "threads_connected") m.value = m.rate = 24;
}
const trendOf = (report, key) => report.diagnostics.find((d) => d.key === key).trend;
trendOf(later, "buffer_pool").value = 1048576;
trendOf(later, "redo").value = 2 * 1048576;
// What ui.py answers when the connection fails (request_error_text): plain
// words and what to check, then the client's line, under no second prefix.
const failure = { status: 400, body: { error: "Could not connect to the server. Check that it is running and that the host and port are right. ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (61)" } };
const rank = { problem: 0, watch: 1, off: 2, unknown: 3, info: 4, ok: 5 };

// The statements behind a number: top-1.0 for an attribution order (scan answers Performance Schema off).
const joinStatement = (digest, sample, joins) => ({
  digest, digest_text: "SELECT ?", schema: "shop", count: 60, total_ms: 2400, avg_ms: 40, max_ms: 80, rows_examined: 90000,
  rows_sent: 600, examined_per_sent: 150, no_index_used: 60, no_good_index_used: 0, tmp_disk_tables: 0, sort_merge_passes: 0,
  sample_text: sample, sample_truncated: false, first_seen: "2026-10-13 08:00:00", last_seen: "2026-10-13 16:00:00",
  flags: ["no_index_used"], capture_problem: null, select_full_join: joins, select_range_check: 0, select_scan: 0,
});
const topFor = (body) => body.order === "scan"
  ? { status: 400, body: { error: "Performance Schema is off on this server (performance_schema=OFF), so there are no statement digests." } }
  : { status: 200, body: {
    schema_version: "top-1.0", engine: "mysql", server_version: "8.4.11", order: body.order, limit: body.limit, schema: null,
    notes: ["Counters accumulate since the server started or the digest table was last truncated."],
    statements: [joinStatement("a".repeat(64), "SELECT * FROM orders o JOIN customers c ON c.note = o.note", 60)], table: null,
    coverage: { uptime_s: 3600, first_seen: "2026-10-13 08:00:00", digest_lost: 0, overflow: null } } };

// holdTop: Show statements requests wait in heldTop until answered by the test.
let holdTop = false;
const heldTop = [];
const watchQueue = [];
let watchFallback = {
  schema_version: "watch-1.0",
  engine: "mysql",
  server_version: "8.4.11",
  read_at: "2026-10-27T14:02:31Z",
  threads_running: 4,
  longest_statement: { id: 42, seconds: 2, user: "app", db: "shop" },
  longest_lock_wait: null,
  errors: {},
  notes: [],
  reason: null,
};
// Baselines (/api/baselines/*): an in-memory store with the contract of
// baselines.py (newest first; the reading kept as numbers, statuses and
// headlines; refusals as 400 {error}). test_baselines.py covers the real one.
const baselines = [];
let baselineRefusal = null;
const keepHealth = (r) => ({
  schema_version: r.schema_version, engine: r.engine, server_product: r.server_product ?? null, server_version: r.server_version,
  interval: r.interval, taken_at: r.taken_at, uptime_s: r.uptime_s, summary: r.summary,
  metrics: r.metrics.map(({ key, group, label, unit, value, status }) => ({ key, group, label, unit, value, status })),
  diagnostics: r.diagnostics.map(({ key, title, status, state, headline, value, unit }) => ({ key, title, status, state, headline, value, unit })),
});
const SERVER = { engine: "mysql", flavor: "mysql", product: "MySQL", version: "8.4.11", server_uuid: "3e11fa47-71ca-11e1-9e33-c80aa9429562",
  hostname: "db1", port: 3306 };
// Another server of the same version (a moved tunnel or virtual IP).
const SERVER_B = { ...SERVER, server_uuid: "8f0c2b6e-0a43-11ef-8d43-0242ac120002", hostname: "db2" };
const keyOf = (s) => `${s.engine}/uuid/${s.server_uuid}`;
const describe = (s) => `${s.product} ${s.version} (server_uuid ${s.server_uuid})`;
// A reading as live/health answers it with with_identity: true.
const fromServer = (report, server = SERVER) => ({ ...report,
  reading_server: { verified: true, server_key: keyOf(server), server, uptime_s: report.uptime_s, server_time: "2026-10-14 16:25:26.000000" } });
// The server the connection reaches when a baseline is listed or saved.
let reached = SERVER;
let baselineClock = Date.UTC(2026, 10, 8, 14, 2);
const baselineMocks = {
  "/api/baselines/list": (body) => ({ status: 200, body: { schema_version: "baseline-list-1.0", kind: body.kind, server: reached,
    server_key: keyOf(reached), max: 20,
    items: baselines.filter((b) => b.item.kind === body.kind && b.item.server_key === keyOf(reached)).map((b) => b.item).reverse() } }),
  "/api/baselines/save": (body) => {
    if (baselineRefusal) return baselineRefusal;
    // baselines.py: the reading's own server must be the one reached now.
    const reading = body.report.reading_server?.server;
    if (!reading || body.report.reading_server?.verified !== true) return { status: 400, body: { error: "Could not save the baseline: the server's identity was not read with this reading. Refresh, then save again." } };
    if (keyOf(reading) !== keyOf(reached)) {
      return { status: 400, body: { error: `Could not save the baseline: this reading came from ${describe(reading)}, but the connection now reaches ${describe(reached)}. Refresh, then save again.` } };
    }
    baselineClock += 60_000;
    const item = { id: (baselines.length + 1).toString(16).padStart(32, "0"), kind: body.kind, name: body.name.trim(),
      created_at: new Date(baselineClock).toISOString(), server: reached, server_key: keyOf(reached), taken_at: body.report.taken_at,
      uptime_s: body.report.uptime_s, status: body.report.summary.status, problem: 4, watch: 2, ok: 18 };
    baselines.push({ item, payload: keepHealth(body.report) });
    return { status: 200, body: { ...item, max: 20 } };
  },
  "/api/baselines/get": (body) => {
    const found = baselines.find((b) => b.item.id === body.id);
    return found ? { status: 200, body: { ...found.item, payload: found.payload } }
      : { status: 400, body: { error: "Could not open the baseline: it is no longer saved on this computer." } };
  },
  "/api/baselines/delete": (body) => {
    const index = baselines.findIndex((b) => b.item.id === body.id);
    if (index < 0) return { status: 400, body: { error: "Could not delete the baseline: it is no longer saved on this computer." } };
    baselines.splice(index, 1);
    return { status: 200, body: { deleted: true, id: body.id } };
  },
};
// The list of views docked, as a person who docked it: this suite asserts
// the list's markers and keys (server-nav covers the floating default).
const h = await open("/api/live/health", "health", {
  ...baselineMocks,
  "/api/live/top": (body, request) => (holdTop ? (heldTop.push({ body, request }), null) : topFor(body)),
  "/api/live/watch": () => ({ status: 200, body: watchQueue.shift() || watchFallback }),
  "/api/live/sessions": { status: 200, body: sessionsFixture },
  "/api/live/innodb": { status: 200, body: innodbFixture },
  "/api/live/locks": { status: 200, body: locksFixture },
}, { list: "docked" });
const { page, state, button, text, texts } = h;
state.fallback = { status: 200, body: mysql };
const view = ".server-view[data-view=health]";
const tile = (key) => `${view} .tile-item[data-metric="${key}"]`;
const diag = (key) => `${view} li[data-diagnostic="${key}"]`;
const inspectorTitle = (title) => page.waitForFunction((t) => document.querySelector(".view-inspector h3")?.textContent === t, {}, title);
try {
  // Nothing is read before the Server place is on screen. Health is the first
  // view and reads once when it opens on screen (the default 5 s window).
  assert.equal(state.seen.length, 0, "nothing is read before Health is on screen");
  let releaseFirst;
  state.queue.push({ status: 200, body: mysql, wait: new Promise((r) => { releaseFirst = r; }) });
  await h.server();
  assert.deepEqual(await texts(".source-list .source-group h3"), Object.keys(SERVER_GROUPS));
  assert.deepEqual(await texts(".source-list .source-group:first-child .source-label"), ["Health", "InnoDB", "Error log"]);
  assert.equal(await page.$eval("#server-nav-health", (e) => e.getAttribute("aria-current")), "page");
  await page.waitForSelector(`${view} .capture-status`);
  assert.match(await text(`${view} .capture-status`), /Sampling the server for 5 s/);
  assert.equal(await page.$(`${view} .view-empty`), null, "no empty state while the first read runs");
  releaseFirst();
  await page.waitForSelector(`${view} .summary-line`);
  await h.idle(view);
  assert.equal(state.seen.length, 1, "one read on open");
  assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "-1", "While visible is the default");
  assert.deepEqual(await page.$$eval(`${view} .auto-refresh option`, (els) => els.map((e) => [e.value, e.textContent])),
    [["-1", "While visible"], ["0", "Off"], ["10", "Every 10 s"], ["30", "Every 30 s"], ["60", "Every 60 s"]]);
  // Keep the existing report and baseline scenarios manually driven before the
  // default 5 s automatic refresh can fire under load. The visible-only
  // lifecycle is exercised separately below with its own clock.
  await page.select(`${view} .auto-refresh select`, "0");
  // One reading: Live charts holds each value and one muted line, never a
  // chart of one point or a Min equal to its Max.
  assert.equal(await text(`${view} #health-live-h`), "Live charts");
  assert.ok(await page.$(`${view} .health-live-charts.is-pending`), "live charts wait for a second reading");
  assert.equal(await text(`${view} .health-live-charts-note`), "Collecting…");
  assert.deepEqual(await page.$$eval(`${view} .health-live-chart`, (els) => els.map((e) => [e.dataset.chart,
    e.querySelector(".health-chart-current")?.textContent, !!e.querySelector("svg"), !!e.querySelector(".health-chart-range"),
    Math.round(e.getBoundingClientRect().height) <= 84])),
  [["queries", "283/s", false, false, true], ["threads_running", "2 threads", false, false, true],
    ["bp_disk_reads", "0.30 pages/s", false, false, true], ["threads_connected", "1 connection", false, false, true]]);
  assert.match(await text(`${view} .health-live-chart[data-chart="queries"] .health-chart-summary`), /^Queries per second: 283\/s, one reading so far\.$/);
  // 900 px and below the tiles form strips that scroll sideways: each group's
  // heading carries its share of the summary's count (a dot plus words), so
  // Diagnostics plus the groups add up to the summary line at a glance.
  await page.setViewport({ width: 720, height: 600 });
  await page.waitForFunction((v) => getComputedStyle(document.querySelector(`${v} .tile-section-status`)).display !== "none", {}, view);
  const shares = await page.$$eval(`${view} .health-group`, (els) => els.map((g) => [g.querySelector("h3").textContent,
    g.querySelector(".tile-section-status")?.textContent || "", g.querySelector(".tile-section-status .status-dot") ? g.querySelector(".tile-section-status .status-pill").className : ""]).filter((x) => x[1]));
  assert.deepEqual(shares, [["Row locks", "1 problem, 1 to watch", "status-pill is-problem"], ["Temporary tables and sorts", "2 problems", "status-pill is-problem"]]);
  const tally = (re, texts) => texts.reduce((n, t) => n + Number((t.match(re) || [0, 0])[1]), 0);
  const parts = [await text(`${view} .health-diag-count`), ...shares.map((x) => x[1])];
  const line = await text(`${view} .summary-text`);
  assert.equal(tally(/(\d+) problems?/, parts), tally(/(\d+) problems?/, [line]), `problems add up (${parts.join(" | ")} vs ${line})`);
  assert.equal(tally(/(\d+) to watch/, parts), tally(/(\d+) to watch/, [line]), "to watch adds up");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, "no sideways page scroll at 720 px");
  // A popover opened inside the view paints above the view's sticky toolbar.
  // With the Columns button in the lower half of the window the menu opens
  // above it, over the toolbar band; probe the overlap. (.view-main is its own
  // stacking context, so the panel renders through a portal.)
  // Compact navigation: Back shows the pushed list, then choose the view. The
  // compact layout follows the place's ResizeObserver, so wait for it first.
  await page.waitForSelector('.server-layout.is-compact .server-view[data-view="health"] .server-back', { visible: true });
  await page.click('.server-view[data-view="health"] .server-back');
  await page.waitForSelector('.server-layout.show-list #server-nav-locks', { visible: true });
  await page.click('#server-nav-locks');
  await page.waitForSelector('.server-view[data-view="locks"]', { visible: true });
  const columnsButton = '.server-view[data-view="locks"] button[aria-label="Columns of Transactions"]';
  await page.waitForSelector(columnsButton, { visible: true });
  const placed = await page.evaluate((button) => {
    document.querySelector(button).scrollIntoView({ block: "center", behavior: "instant" });
    const b = document.querySelector(button).getBoundingClientRect();
    window.scrollBy(0, Math.round(b.top - (innerHeight * 0.72)));
    return document.querySelector(button).getBoundingClientRect().toJSON();
  }, columnsButton);
  await page.click(columnsButton);
  await page.waitForSelector('.popover[aria-label="Columns of Transactions"]', { visible: true });
  await page.waitForFunction(() => document.querySelector('.popover[aria-label="Columns of Transactions"]')?.contains(document.activeElement));
  assert.equal(await page.$eval('.popover[aria-label="Columns of Transactions"]', panel => panel.parentElement === document.body), true,
    'the content Columns popover uses the body portal at 720 px');
  const toolbarOf = '.server-layout.is-compact .server-view[data-view="locks"] > .view-toolbar';
  const probe = await page.evaluate((bar) => {
    const pop = document.querySelector('.popover[aria-label="Columns of Transactions"]');
    const toolbar = document.querySelector(bar);
    const pr = pop.getBoundingClientRect();
    const br = toolbar.getBoundingClientRect();
    if (!(pr.top < br.bottom - 4 && pr.bottom > br.top + 4))
      return { overlap: false, pop: pr.toJSON(), bar: br.toJSON() };
    const x = pr.left + pr.width / 2;
    const y = Math.min(br.top + br.height / 2, pr.bottom - 4);
    const el = document.elementFromPoint(x, y);
    return { overlap: true, inside: pop.contains(el), hit: el ? String(el.className || el.tagName) : "none" };
  }, toolbarOf);
  assert.ok(probe.overlap, `the Columns menu opened above its button reaches the sticky toolbar (button at ${JSON.stringify(placed)}, popover ${JSON.stringify(probe.pop)}, toolbar ${JSON.stringify(probe.bar)})`);
  assert.ok(probe.inside, `the Columns menu paints above the sticky toolbar where they overlap (hit: ${probe.hit})`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('.popover[aria-label="Columns of Transactions"]'));
  assert.equal(await page.$eval(columnsButton, button => button === document.activeElement), true,
    'Escape from the portaled Columns menu returns focus to its opener');
  await page.click('.server-view[data-view="locks"] .server-back');
  await page.waitForSelector('.server-layout.show-list #server-nav-health', { visible: true });
  await page.$eval('#server-nav-health', (e) => e.click());
  await page.waitForSelector(`${view} .summary-line`, { visible: true });
  await page.setViewport({ width: 1440, height: 1000 });
  await page.waitForFunction((v) => getComputedStyle(document.querySelector(`${v} .tile-section-status`)).display === "none", {}, view);
  assert.equal(state.seen[0].interval, 5);
  assert.equal(state.seen[0].connection.host, "127.0.0.1");
  assert.equal(state.seen[0].connection.password || "", "", "no password was typed");
  assert.match(await h.popover("About Health"), /Performance Schema is not needed/);
  assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.disabled), false);
  assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "0", "Off remains selected");
  assert.deepEqual(await page.$$eval(`${view} .health-window option`, (els) => els.map((e) => e.value)), ["1", "2", "5", "10", "15", "30", "60"]);
  assert.equal(await page.$eval(`${view} .health-window select`, (e) => e.value), "5");
  // The place's intro is behind the ⓘ next to its title.
  assert.match(await h.popover("About Server"), /changes the server only when you choose an action and confirm it/);

  // Choosing a window does not read; the next Refresh samples over it (below).
  await page.select(`${view} .health-window select`, "10");
  assert.equal(state.seen.length, 1, "choosing a window does not read");
  const summary = await text(`${view} .summary-line`);
  // One count across tiles and diagnostics (3 + 1 problems, 1 + 1 to watch), so
  // it agrees with its tone; the Diagnostics heading breaks its share down.
  assert.match(summary, /Problem\s*4 problems, 2 to watch, 18 ok · /);
  assert.doesNotMatch(summary, /diagnostics:/);
  assert.match(summary, /10\.0 s window at/);
  const facts = await text(`${view} .fact-strip`);
  assert.match(facts, /MySQL 8\.4\.11/);
  assert.match(facts, /Host\s*127\.0\.0\.1:3306/);
  assert.match(facts, /Buffer pool\s*128\.0 MiB/);
  // The badge in the sub-navigation carries the worst status.
  assert.equal(await page.$eval("#server-nav-health .status-dot", (e) => e.className), "status-dot is-problem");
  // Notes are one control; no explanatory paragraph is on screen.
  assert.match(await h.notes(), /Notes about this read/);
  assert.equal(await page.$$eval(`${view} .view-main p`, (els) => els.filter((e) => !e.closest(".summary-line") && e.textContent.length > 80).length), 0);
  assert.deepEqual(await texts(`${view} .view-main h3`),
    ["Live charts", "Diagnostics", "Throughput", "Connections", "InnoDB buffer pool", "Row locks", "Temporary tables and sorts", "Table cache", "Redo and I/O"]);
  // Diagnostics: one row each, problems first, with the headline number.
  const order = await page.$$eval(`${view} li[data-diagnostic]`, (els) => els.map((e) => e.dataset.diagnostic));
  const expected = [...mysql.diagnostics].sort((a, b) => rank[a.status] - rank[b.status]).map((d) => d.key);
  assert.deepEqual(order, expected);
  assert.deepEqual(await page.$$eval(`${view} li[data-diagnostic]`, (els) => els.map((e) => [
    e.dataset.diagnostic, e.querySelector(".row-title")?.textContent,
    e.querySelector(".row-value")?.textContent, e.querySelector(".row-value > span")?.title,
  ])), expected.map((key) => {
    const d = mysql.diagnostics.find((item) => item.key === key);
    return [key, d.title, d.headline, d.headline];
  }), "each diagnostic retains its label, value and full headline for inspection");
  assert.equal(mysql.diagnostics.length, 10);
  assert.match(await text(`${view} .health-diag-count`), /^1 problem, 1 to watch, 6 ok, 2 without a threshold or data$/);
  const rowHeights = await page.$$eval(`${view} li[data-diagnostic] .grouped-row`, (els) => els.map((e) => e.getBoundingClientRect().height));
  assert.ok(rowHeights.every((x) => x <= 40), `one-line rows (${rowHeights.join(", ")})`);
  const bp = mysql.diagnostics.find((d) => d.key === "buffer_pool");
  assert.match(await text(diag("buffer_pool")), new RegExp(bp.headline.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(bp.headline, /^Warming: \d+% full, about .* to full at this rate$/);
  // No threshold while warming: the pill names the state, not a status.
  assert.equal(await text(`${diag("buffer_pool")} .status-pill`), "Warming");
  assert.equal(await page.$eval(`${diag("buffer_pool")} .status-pill`, (e) => e.className), "status-pill is-info");
  // The inspector: verdict, rule, why, numbers (the estimate tagged), settings with defaults, sources.
  await h.select(diag("buffer_pool"));
  await inspectorTitle("Buffer pool: full or warming");
  const bpWhy = await h.inspector();
  assert.match(bpWhy, /Reads from disk are expected while it warms/);
  assert.match(bpWhy, /full when free pages are at or below/);
  assert.doesNotMatch(bpWhy, /What to do/, "no suggestion while warming");
  // One reading: the trend is the value and one muted line, no chart of one point.
  assert.match(bpWhy, /Read from disk\s*[\d.]+ (B|KiB)\/sCollecting…/);
  assert.equal(await page.$(".view-inspector svg.sparkline"), null);
  assert.match(bpWhy, /page cleaner evicts the least recently used pages/);
  assert.match(bpWhy, /Time to full at this ratee?stimate/);
  assert.match(bpWhy, /innodb_lru_scan_depth1024 · default 1024/);
  assert.match(bpWhy, /From Innodb_buffer_pool_pages_total/);
  assert.ok(await page.$('.view-inspector dl[aria-label="Buffer pool: full or warming: numbers"] dt > code'), "wrapped metric identifiers use full-row labels");
  // Keyboard: Down moves to the next diagnostic and details open on Enter; Escape closes it.
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector") && document.activeElement?.matches("[data-row-key]"));
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => !!document.querySelector(".view-inspector h3") && document.querySelector(".view-inspector h3").textContent !== "Buffer pool: full or warming");
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector") && document.activeElement?.matches("[data-row-key]"));
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("Enter");
  await inspectorTitle("Buffer pool: full or warming");
  // A watched diagnostic shows what to do and its caveat.
  await h.select(diag("redo"));
  await inspectorTitle(mysql.diagnostics.find((d) => d.key === "redo").title);
  assert.match(await text(`${diag("redo")} .status-pill`), /Watch/);
  const redo = await h.inspector();
  assert.match(redo, /Covers about .* of writes/);
  assert.match(redo, /What to do.*If this rate is typical of busy periods/s);
  assert.match(redo, /Caveat: One short window may be a burst/);
  assert.match(redo, /Capacity coversabout .* of writes at this rate/);
  assert.match(redo, /innodb_redo_log_capacity100\.0 MiB · default 100\.0 MiB/);
  // A problem diagnostic links to the cause and the lesson.
  await h.select(diag("sorts"));
  await page.waitForFunction(() => /Open Top statements.*Lesson: Filesort/.test(document.querySelector(".view-inspector .inspector-actions-bar")?.textContent || ""));
  await h.select(diag("binlog_cache"));
  await page.waitForFunction(() => !/What to do/.test(document.querySelector(".view-inspector")?.textContent || "x What to do"));
  // Tiles: label, value with unit, status dot plus word; compact, no prose.
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  assert.equal((await page.$$(`${view} .tile-item`)).length, mysql.metrics.length);
  const join = await text(tile("select_full_join"));
  assert.match(join, /Joins without an index/);
  assert.match(join, /Problem/);
  assert.match(join, /\d+(\.\d+)?\s*\/s/);
  assert.equal(await page.$eval(`${tile("select_full_join")} .status-pill`, (e) => e.className), "status-pill is-problem");
  assert.equal((await page.$$(`${tile("select_full_join")} .status-dot`)).length, 1);
  assert.match(await text(`${tile("bp_dirty")} .tile-value`), /^\d+\.\d%$/);
  assert.match(await text(`${tile("redo_generated")} .tile-value`), /KiB\/s/);
  // A tile without a threshold draws no marker (no lone dash); the inspector names it.
  assert.equal(await page.$(`${tile("questions")} .status-pill`), null);
  assert.equal(await page.$$eval(`${view} .tile-item.is-info .status-pill`, (els) => els.length), 0);
  const tileHeights = await page.$$eval(`${view} .metric-tile`, (els) => els.map((e) => e.getBoundingClientRect().height));
  assert.ok(Math.max(...tileHeights) <= 120, `tiles stay at most 120 px (${Math.max(...tileHeights)})`);
  // The tile's inspector: what it measures, the rule, the source variables. Enter opens it.
  await page.focus(`${tile("select_full_join")} button`);
  await page.keyboard.press("Enter");
  await inspectorTitle("Joins without an index");
  const why = await h.inspector();
  assert.match(why, /Select_full_join/);
  assert.match(why, /Rule of thumb: watch when any occur in the window, problem at 10 per second/);
  assert.match(why, /From Select_full_join/);
  // The statements behind it: read only when asked, cumulative since they were first seen.
  const topCalls = () => h.state.other.filter((o) => o.path === "/api/live/top");
  assert.match(why, /Statements behind it/);
  assert.equal(await page.$$eval(".view-inspector .inspector-actions-bar button", (els) => els.filter((e) => /Open (?:in )?Top statements/.test(e.textContent)).length), 0, "attribution owns the Top statements action");
  assert.equal(topCalls().length, 0, "nothing is read until Show statements");
  await page.locator(".view-inspector button ::-p-text(Show statements)").click();
  await page.waitForSelector(".view-inspector .statements-behind-list li");
  assert.deepEqual([topCalls()[0].body.order, topCalls()[0].body.limit, topCalls()[0].body.table], ["full_join", 5, undefined]);
  const behind = await h.inspector();
  assert.equal(await page.$$eval(".view-inspector button", (els) => els.filter((e) => /Open (?:in )?Top statements/.test(e.textContent)).length), 1);
  assert.match(behind, /1 statement by joins without an index, since 2026-10-13 08:00:00/);
  assert.match(behind, /SELECT \* FROM orders o JOIN customers c ON c\.note = o\.note/);
  assert.match(behind, /60 calls · 2\.40 s total · 60 joins without an index · shop/);
  assert.ok(await page.$('.view-inspector [aria-label="Explain statement 1 with joins without an index"]'));
  assert.ok(await page.$('.view-inspector [aria-label="Run analysis on statement 1 with joins without an index"]'));
  await page.click(".view-inspector .statements-behind .notes-button");
  assert.match(await page.$eval(".popover", (e) => e.textContent), /Server uptime 1 h 00 min; the oldest statement listed was first seen 2026-10-13 08:00:00\./);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".popover"));
  await (await page.$(".server-place")).screenshot({ path: path.join(h.shots, "health-statements.png") });
  // The first-table scans tile opens its inspector on click; Performance Schema off is a gate, not an error.
  await h.select(tile("select_scan"));
  await inspectorTitle("Full scans of the first table");
  await page.locator(".view-inspector button ::-p-text(Show statements)").click();
  await page.waitForSelector(".view-inspector .statements-behind .gate");
  assert.deepEqual(topCalls().map((c) => c.body.order), ["full_join", "scan"]);
  assert.match(await text(".view-inspector .statements-behind .gate"), /Performance Schema is off, so there are no statement digests\./);
  assert.ok(await page.$(".view-inspector .statements-behind .gate .instr-link"));
  assert.equal(await page.$(".view-inspector .statements-behind [role=alert]"), null);
  // Rows read by full scans maps to reads without an index.
  await h.select(diag("full_scans"));
  await page.waitForSelector('.view-inspector .statements-behind[data-order="no_index"]');
  // Leaving it while its read is on its way: the late answer is dropped, never kept for later.
  holdTop = true;
  await page.locator(".view-inspector button ::-p-text(Show statements)").click();
  await page.waitForSelector(".view-inspector .statements-behind .capture-status");
  await h.select(tile("select_full_join"));
  await inspectorTitle("Joins without an index");
  holdTop = false;
  const late = heldTop.shift();
  assert.equal(late.body.order, "no_index");
  await late.request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(topFor(late.body).body) }).catch(() => undefined);
  await pause(300);
  await h.select(diag("full_scans"));
  await page.waitForSelector('.view-inspector .statements-behind[data-order="no_index"]');
  assert.equal(await page.$(".view-inspector .statements-behind-list"), null, "the answer read before leaving is not shown");
  assert.ok(await page.$(".view-inspector .statements-behind button ::-p-text(Show statements)"));
  // Open in Top statements: ranked by joins without an index; back to Rank by total time.
  await h.select(tile("select_full_join"));
  await inspectorTitle("Joins without an index");
  assert.ok(await page.$(".view-inspector .statements-behind-list li"), "the list read before is kept");
  await page.locator(".view-inspector button ::-p-text(Open in Top statements)").click();
  await page.waitForSelector("#server-nav-top[aria-current=page]");
  await page.waitForFunction(() => document.querySelector(".server-view[data-view=top] .toolbar-field select")?.value === "full_join");
  for (let i = 0; i < 100 && topCalls().length < 4; i++) await pause(50);
  assert.deepEqual([topCalls()[3].body.order, topCalls()[3].body.limit], ["full_join", 25]);
  await page.waitForSelector('.server-view[data-view=top] tr[data-rank="1"]');
  await page.select(".server-view[data-view=top] .toolbar-field select", "total");
  await h.view("health");
  await page.waitForSelector(`${view} .summary-line`);
  await h.select(tile("questions"));
  await page.waitForFunction(() => /Collecting…/.test(document.querySelector(".view-inspector [data-trend=pending]")?.textContent || ""));
  await (await page.$(".server-place")).screenshot({ path: path.join(h.shots, "health.png") });

  // Links: a flagged row lock tile opens Locks; the view keeps the report.
  await h.select(tile("row_lock_avg"));
  await page.locator(".view-inspector .inspector-actions-bar button ::-p-text(Open Locks)").click();
  await page.waitForSelector("#server-nav-locks[aria-current=page]");
  await page.waitForFunction(() => document.activeElement?.id === "server-nav-locks");
  await h.view("health");
  await page.waitForSelector(`${view} .summary-line`);
  assert.equal(state.seen.length, 1, "switching views does not sample again");
  // The lesson link opens Learn on that lesson.
  await h.select(tile("sort_merge_passes"));
  const links = await text(".view-inspector .inspector-actions-bar");
  assert.match(links, /Open Top statements/);
  assert.match(links, /Lesson: Filesort/);
  await page.locator(".view-inspector .inspector-actions-bar button ::-p-text(Lesson: Filesort)").click();
  await page.waitForFunction(() => document.querySelector(".main-nav [aria-current=page]")?.textContent.includes("Learn"));
  // The open lesson is named by its frame (the top bar shows the title).
  await page.waitForSelector(".teach-workspace iframe[title^=\"Lesson: Filesort\"]", { timeout: 15000 });
  await h.server();
  await page.waitForSelector(`${view} .summary-line`);

  // Refresh: a second sample draws the sparklines on the key tiles.
  let releaseSecond;
  state.queue.push({ status: 200, body: later, wait: new Promise((r) => { releaseSecond = r; }) });
  await h.refresh();
  await page.waitForSelector(`${view} .capture-status`);
  assert.match(await text(`${view} .capture-status`), /Sampling the server for 10 s/);
  releaseSecond();
  await page.waitForFunction(() => !!document.querySelector('.tile-item[data-metric="questions"] svg.sparkline'));
  await h.idle(view);
  assert.equal(state.seen.length, 2);
  assert.equal(state.seen[1].interval, 10, "Refresh samples over the chosen window");
  assert.equal(state.seen[1].connection.password || "", "", "no password was typed");
  const spark = await page.$eval(`${tile("questions")} svg.sparkline`, (e) => [e.getAttribute("aria-label"), e.querySelectorAll("rect").length]);
  const qps = Math.round(mysql.metrics.find((m) => m.key === "questions").value);
  assert.equal(spark[0], `Statements from clients, last 2 samples: low 121/s, high ${qps}/s, latest 121/s`);
  assert.equal(spark[1], 2, "each sample has a hover target");
  for (const key of ["threads_running", "row_lock_waits", "bp_disk_reads"]) assert.ok(await page.$(`${tile(key)} svg.sparkline`), key);
  // Live charts appear above Diagnostics once there are two readings.
  assert.ok(await page.$(`${view} .health-live-charts:not(.is-pending) .health-live-chart svg`), "live charts draw after two readings");
  const chartsBeforeDiag = await page.$eval(`${view} .view-main`, (main) => {
    const charts = main.querySelector(".health-live-charts");
    const diags = main.querySelector(".health-diagnostics");
    return charts.getBoundingClientRect().bottom <= diags.getBoundingClientRect().top + 1;
  });
  assert.equal(chartsBeforeDiag, true, "live charts sit above existing diagnostics");
  assert.equal(await page.$(`${view} .health-live-charts-note`), null, "no opt-in hint after two readings");
  // Connections in use is the count of open connections (Threads_connected),
  // never the share of max_connections; each chart shows its latest reading.
  assert.deepEqual(
    await page.$$eval(`${view} .health-live-chart`, (els) => els.map((e) => [e.dataset.chart, e.querySelector(".health-chart-current").textContent,
      [...e.querySelectorAll(".health-chart-range span")].map((x) => x.textContent)])),
    [
      ["queries", "145/s", ["Min 145/s", "Max 283/s"]],
      ["threads_running", "6 threads", ["Min 2 threads", "Max 6 threads"]],
      ["bp_disk_reads", "18.4 pages/s", ["Min 0.30 pages/s", "Max 18.4 pages/s"]],
      ["threads_connected", "24 connections", ["Min 1 connection", "Max 24 connections"]],
    ],
  );
  assert.match(await text(`${view} .health-live-chart[data-chart="queries"] .health-chart-summary`),
    /^Queries per second: current 145\/s, min 145\/s, max 283\/s over the last 2 readings\.$/);
  assert.match(await page.$eval(`${view} .health-live-chart[data-chart="queries"] .health-chart-hit title`, (e) => e.textContent), /^\d\d:\d\d:\d\d: 283\/s$/,
    "each reading has its time and value on hover");
  assert.deepEqual(
    await page.$$eval(`${view} .health-live-chart`, (els) => els.map((e) => [
      e.dataset.chart,
      e.querySelector(".health-chart-title")?.textContent,
      !!e.querySelector(".health-chart-current")?.textContent,
      e.querySelectorAll(".health-chart-range span").length,
      !!e.querySelector(".health-chart-summary")?.textContent,
      !!e.querySelector('svg[role="img"]')?.getAttribute("aria-label"),
    ])),
    [
      ["queries", "Queries per second", true, 2, true, true],
      ["threads_running", "Threads running", true, 2, true, true],
      ["bp_disk_reads", "Buffer pool reads from disk per second", true, 2, true, true],
      ["threads_connected", "Connections in use", true, 2, true, true],
    ],
  );
  // Diagnostics trend bytes read from disk and redo bytes per second (in the inspector).
  await h.select(diag("buffer_pool"));
  await page.waitForSelector(".view-inspector svg.sparkline");
  assert.match(await page.$eval(".view-inspector svg.sparkline", (e) => e.getAttribute("aria-label")),
    /^Read from disk, last 2 samples: low [\d.]+ (B|KiB)\/s, high 1\.0 MiB\/s, latest 1\.0 MiB\/s$/);
  assert.ok(trendOf(mysql, "buffer_pool").value < 1048576);
  await h.select(diag("redo"));
  await page.waitForFunction(() => /^Redo generated/.test(document.querySelector(".view-inspector svg.sparkline")?.getAttribute("aria-label") || ""));
  assert.match(await page.$eval(".view-inspector svg.sparkline", (e) => e.getAttribute("aria-label")),
    /^Redo generated, last 2 samples: low [\d.]+ KiB\/s, high 2\.0 MiB\/s, latest 2\.0 MiB\/s$/);
  await h.select(diag("table_cache"));
  await page.waitForFunction(() => !document.querySelector(".view-inspector svg.sparkline"));
  assert.equal(await page.$(`${tile("com_select")} svg.sparkline`), null, "only key rates get a trend");

  // Explicit automatic refresh choices remain available. Capture when… below
  // keeps its existing accelerated interval checks.
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  await page.evaluate(() => {
    const original = window.setInterval;
    window.setInterval = (fn, ms, ...rest) => original(fn, ms >= 10000 ? 150 : ms, ...rest);
  });
  const before = state.seen.length;
  await page.select(`${view} .auto-refresh select`, "30");
  assert.equal(await page.$(`${view} .health-live-charts-note`), null, "auto-refresh note hides when Auto-refresh is on");
  await pause(700);
  assert.ok(state.seen.length > before, "auto-refresh sampled again");
  await page.select(`${view} .auto-refresh select`, "0");
  assert.equal(await page.$(`${view} .health-live-charts-note`), null, "no opt-in hint after two readings");
  await h.idle(view);
  const stopped = state.seen.length;
  await pause(500);
  assert.equal(state.seen.length, stopped, "Off stops automatic refresh");
  // History is capped at 60 samples. Each refresh is a new sample (its own
  // taken_at); the same sample again is one reading, never two.
  for (let i = 0; i < 62; i++) {
    state.queue.push({ status: 200, body: { ...mysql, taken_at: new Date(Date.UTC(2026, 9, 13, 17, 0, i)).toISOString() } });
    await h.refresh();
    await h.idle(view);
  }
  assert.equal(await page.$eval(`${tile("questions")} svg.sparkline`, (e) => e.querySelectorAll("rect").length), 60);
  assert.match(await text(`${view} .health-live-chart[data-chart="queries"] .health-chart-summary`), /last 60 readings/);
  // Sixty equal readings: Steady, never a Min equal to its Max.
  assert.equal(await text(`${view} .health-live-chart[data-chart="queries"] .health-chart-range`), "Steady over the last 60 readings");
  assert.match(await text(`${view} .health-live-chart[data-chart="queries"] .health-chart-summary`), /^Queries per second: steady at 283\/s over the last 60 readings\.$/);
  assert.equal(await page.$(`${view} .health-live-chart[data-chart="queries"].is-steady`) !== null, true);
  assert.match(await page.$eval(`${tile("questions")} svg.sparkline`, (e) => e.getAttribute("aria-label")), /^Statements from clients, last 60 samples: steady at \d+\/s$/);
  await h.select(diag("buffer_pool"));
  await page.waitForSelector(".view-inspector [data-trend=steady]");
  assert.match(await text(".view-inspector [data-trend=steady]"), /^Steady at [\d.]+ (B|KiB)\/s over the last 60 readings\.$/);
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));

  // Capture when… watches a condition while Health is on screen, shows the status line + Stop,
  // and on a tripped condition captures sessions, innodb and locks into a new investigation with evidence.
  // Times are this computer's clock: São Paulo is UTC-3, so 14:02:31Z reads 11:02:31.
  await page.emulateTimezone("America/Sao_Paulo");
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  assert.deepEqual(
    await page.$$eval(`${view} .capture-when-form select[aria-label="Check interval"] option`, (els) => els.map((e) => e.value)),
    ["5", "10", "30", "60"],
  );
  assert.equal(await page.$eval(`${view} .capture-when-stop-first input`, (e) => e.checked), true, "Stop after the first capture is on by default");
  await page.select(`${view} .capture-when-form select[aria-label="Check interval"]`, "30");
  watchQueue.push(
    { ...watchFallback, threads_running: 4, read_at: "2026-10-27T14:02:21Z" },
    { ...watchFallback, threads_running: 5, read_at: "2026-10-27T14:02:31Z" },
  );
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  await page.waitForFunction(
    (sel) => /Watching: checked [2-9]\d* times, last at 11:02:31\.\s*Stop/.test(document.querySelector(sel)?.textContent || ""),
    {},
    `${view} .health-watch-status`,
  );
  await page.locator(`${view} .health-watch-status button ::-p-text(Stop)`).click();
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, `${view} .health-watch-line`);
  const watchReads = () => h.state.other.filter((o) => o.path === "/api/live/watch").length;
  const afterStop = watchReads();
  await pause(500);
  assert.equal(watchReads(), afterStop, "Stop ends the checks");

  // Checks run only while Health is on screen: another place pauses them.
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  await page.waitForFunction((sel) => /Watching: checked [1-9]/.test(document.querySelector(sel)?.textContent || ""), {}, `${view} .health-watch-status`);
  await h.button("Investigations", ".main-nav ");
  await page.waitForSelector(".library");
  const away = watchReads();
  await pause(600);
  assert.equal(watchReads(), away, "no check while Health is off screen");
  await h.server();
  for (let i = 0; i < 40 && watchReads() === away; i++) await pause(50);
  assert.ok(watchReads() > away, "checks resume on screen");
  await page.locator(`${view} .health-watch-status button ::-p-text(Stop)`).click();
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, `${view} .health-watch-line`);

  // A condition the read could not judge is named with the server's reason, never taken as zero.
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  await page.click(`${view} .capture-when-conditions .capture-when-row:nth-child(1) input[type=checkbox]`);
  await page.click(`${view} .capture-when-conditions .capture-when-row:nth-child(2) input[type=checkbox]`);
  watchFallback = { ...watchFallback, longest_lock_wait: null, errors: { longest_lock_wait: "This user cannot read information_schema.INNODB_TRX." } };
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  await page.waitForFunction((sel) => /Not judged: row lock waits \(This user cannot read information_schema\.INNODB_TRX\.\)/.test(document.querySelector(sel)?.textContent || ""),
    {}, `${view} .health-watch-status`);
  await page.locator(`${view} .health-watch-status button ::-p-text(Stop)`).click();
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, `${view} .health-watch-line`);
  watchFallback = { ...watchFallback, errors: {} };
  // Back to the threads condition for the capture below.
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  await page.click(`${view} .capture-when-conditions .capture-when-row:nth-child(1) input[type=checkbox]`);
  await page.click(`${view} .capture-when-conditions .capture-when-row:nth-child(2) input[type=checkbox]`);
  // A threshold that is not a whole number is refused beside Start; nothing starts.
  await page.$eval(`${view} input[aria-label="Threads running threshold"]`, (e) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, "");
    e.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const beforeInvalid = watchReads();
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  await page.waitForSelector(`${view} .capture-when-error`);
  assert.equal(await text(`${view} .capture-when-error`), "Enter a whole number from 1 to 100,000 for threads running.");
  assert.equal(watchReads(), beforeInvalid);
  await page.$eval(`${view} input[aria-label="Threads running threshold"]`, (e) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, "32");
    e.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await page.keyboard.press("Escape");

  // Tripped condition saves a new investigation with sessions, innodb, locks and watch evidence.
  const otherBefore = h.state.other.length;
  watchQueue.push({
    ...watchFallback,
    threads_running: 57,
    read_at: "2026-10-27T14:02:31Z",
  });
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  await page.waitForFunction(
    (sel) => /Saved capture\.\s*Open investigation/.test(document.querySelector(sel)?.textContent || ""),
    {},
    `${view} .health-watch-status`,
  );
  // Only the capture's reads, on the connection the watch started on (the Locks view read earlier).
  const watchCalls = h.state.other.slice(otherBefore).filter((o) => ["/api/live/sessions", "/api/live/innodb", "/api/live/locks"].includes(o.path));
  assert.deepEqual(watchCalls.map((o) => o.path), ["/api/live/sessions", "/api/live/innodb", "/api/live/locks"]);
  assert.ok(watchCalls.every((o) => o.body.connection.host === "127.0.0.1" && !o.body.connection.password));
  assert.equal(watchCalls[0].body.active_only, false, "the processlist capture includes idle sessions");
  await page.locator(`${view} .health-watch-status button ::-p-text(Open investigation)`).click();
  await page.waitForSelector(".library-detail h2");
  assert.equal(await text(".library-detail h2"), "Capture: threads running 57 on Local MySQL, 2026-10-27 11:02");
  await page.waitForSelector(".library-evidence [data-evidence-id]");
  const evidenceTitles = await page.$$eval(".library-evidence [data-evidence-id] .row-title", (els) => els.map((e) => e.textContent));
  assert.deepEqual(evidenceTitles, ["Watch trigger snapshot", "Processlist", "InnoDB status", "Locks"]);
  await page.click('.library-evidence [data-evidence-kind="sessions"]');
  await page.waitForSelector(".library-evidence-view .library-evidence-text");
  assert.match(await text(".library-evidence-view .library-evidence-text"), /Sessions|MySQL/i);
  assert.ok(await page.$(".library-evidence-actions button ::-p-text(Copy)"));
  assert.ok(await page.$(".library-evidence-actions button ::-p-text(Download)"));
  await h.server();
  await page.waitForSelector(`${view} .summary-line`);

  // Without Stop after the first capture, a condition that stays met is captured
  // once; the next capture waits until a check finds it cleared.
  const captures = () => h.state.other.filter((o) => o.path === "/api/live/sessions").length;
  const capturesBefore = captures();
  await page.locator(`${view} button ::-p-text(Capture when…)`).click();
  await page.waitForSelector(`${view} .capture-when-form`);
  await page.click(`${view} .capture-when-stop-first input`);
  watchQueue.push(
    { ...watchFallback, threads_running: 57 },
    { ...watchFallback, threads_running: 60 },
    { ...watchFallback, threads_running: 61 },
    { ...watchFallback, threads_running: 4 },
    { ...watchFallback, threads_running: 58 },
  );
  await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
  for (let i = 0; i < 200 && (watchQueue.length || captures() < capturesBefore + 2); i++) await pause(50);
  await page.waitForFunction((sel) => /Saved capture\./.test(document.querySelector(sel)?.textContent || ""), {}, `${view} .health-watch-status`);
  await pause(600);
  assert.equal(captures(), capturesBefore + 2, "one capture per time the condition is met");
  assert.ok(await page.$(`${view} .health-watch-line`), "watching goes on after a capture");
  await page.locator(`${view} .health-watch-line button ::-p-text(Stop)`).click();
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, `${view} .health-watch-line`);
  await page.emulateTimezone();

  // Error: shown in an alert, the last report stays, and automatic reads back off.
  // Start the read manually so the queued failure belongs to this request.
  await page.select(`${view} .auto-refresh select`, "0");
  state.queue.push(failure);
  await h.refresh();
  await page.waitForSelector(`${view} .error`);
  assert.match(await text(`${view} [role=alert]`), /^Could not connect to the server\. Check that it is running and that the host and port are right\. ERROR 2003 \(HY000\): Can't connect to MySQL server on '127\.0\.0\.1:3306' \(61\)/);
  assert.equal((await text(`${view} [role=alert]`)).match(/Could not/g).length, 1, "one lead, no stacked prefixes");
  assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "0");
  assert.ok(await page.$(`${view} .summary-line`));

  // A full buffer pool with a working set larger than it: the bytes read per second.
  state.queue.push({ status: 200, body: full });
  await h.refresh();
  await page.waitForFunction(() => /read from disk$/.test(document.querySelector('li[data-diagnostic="buffer_pool"] .row-value')?.textContent || ""));
  await h.idle(view);
  const fullBp = full.diagnostics.find((d) => d.key === "buffer_pool");
  assert.match(await text(`${diag("buffer_pool")} .row-value`), new RegExp(`^${fullBp.headline.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`));
  assert.match(fullBp.headline, /^\d+\.\d MiB\/s read from disk$/);
  assert.match(await text(`${diag("buffer_pool")} .status-pill`), /Problem/);
  await h.select(diag("buffer_pool"));
  await page.waitForFunction(() => /The buffer pool is full and InnoDB read/.test(document.querySelector(".view-inspector")?.textContent || ""));
  assert.match(await h.inspector(), /Caveat: Leave memory for connections/);
  assert.match(await text(".view-inspector .inspector-actions-bar"), /Lesson: How the buffer pool keeps pages/);
  await page.click(".detail-back");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  await (await page.$(`${view} .health-diagnostics`)).screenshot({ path: path.join(h.shots, "health-diagnostics.png") });

  // MariaDB report: engine label and engine-specific explanations.
  state.queue.push({ status: 200, body: mariadb });
  await h.refresh();
  await page.waitForFunction(() => /MariaDB 13\.0\.2/.test(document.querySelector(".server-view .fact-strip")?.textContent || ""));
  await h.idle(view);
  assert.equal(await page.$(`${view} .error`), null);
  await h.select(tile("bp_hit_ratio"));
  await page.waitForFunction(() => /already includes read-ahead/.test(document.querySelector(".view-inspector")?.textContent || ""));
  assert.equal(await text(`${diag("binlog_cache")} .status-pill`), "Not applicable");
  await h.select(diag("binlog_cache"));
  await page.waitForFunction(() => /The binary log is off/.test(document.querySelector(".view-inspector")?.textContent || ""));
  assert.match(await text(`${diag("tmp_tables")} .status-pill`), /Problem/);
  await h.select(diag("tmp_tables"));
  await page.waitForFunction(() => /go to Aria tables on disk/.test(document.querySelector(".view-inspector")?.textContent || ""));

  // Narrow layout: no horizontal page scroll at 390 px. Tiles form one
  // compact, sideways-scrolling strip; details and diagnostic rows still fit.
  await page.setViewport({ width: 390, height: 844 });
  await pause(250);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(overflow <= 0, `horizontal scroll of ${overflow}px at 390 px`);
  assert.ok(await page.$eval(".view-inspector.is-detail", e => e.getBoundingClientRect().right) <= 390, "details fit the viewport");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  const strip = await page.$eval(tile("redo_generated"), e => {
    const grid = e.closest(".tile-grid");
    const rect = grid.getBoundingClientRect();
    return {
      left: rect.left, right: rect.right, client: grid.clientWidth, scroll: grid.scrollWidth,
      overflow: getComputedStyle(grid).overflowX,
      tops: [...grid.children].map(item => item.getBoundingClientRect().top),
      heights: [...grid.querySelectorAll(".metric-tile")].map(item => item.getBoundingClientRect().height),
    };
  });
  assert.ok(strip.left >= 0 && strip.right <= 390, "the tile strip fits the viewport");
  assert.equal(strip.overflow, "auto", "tile overflow scrolls inside the strip");
  assert.ok(strip.scroll > strip.client, "the fixture's tiles extend sideways");
  assert.equal(new Set(strip.tops).size, 1, "tiles stay on one row");
  assert.ok(strip.heights.every(height => height === 44), "tiles are 44 px tall");
  await page.$eval(tile("redo_generated"), e => e.scrollIntoView({ block: "nearest", inline: "end", behavior: "instant" }));
  assert.ok(await page.$eval(tile("redo_generated"), e => e.getBoundingClientRect().right) <= 390, "the scrolled-to tile is reachable");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  const rights = await page.$$eval(`${view} li[data-diagnostic]`, (els) => els.map((e) => e.getBoundingClientRect().right));
  assert.ok(rights.every((r) => r <= 390), "diagnostic rows fit the viewport");
  await page.screenshot({ path: path.join(h.shots, "health-390.png"), fullPage: true });
  // Check light and dark at 1440 and 720 px: no horizontal overflow and live charts stay readable.
  assert.ok(await page.$(`${view} .health-live-charts`) && await page.$(`${view} .health-watch-status`));
  for (const width of [720, 1440]) {
    for (const theme of ["light", "dark"]) {
      await page.setViewport({ width, height: 900 });
      await page.evaluate((t) => {
        document.documentElement.dataset.theme = t;
      }, theme);
      await pause(100);
      const horiz = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(horiz <= 0, `horizontal overflow of ${horiz}px at ${width}px (${theme})`);
      // The charts and the status line stay inside the view.
      const inside = await page.$$eval(`${view} :is(.health-live-chart, .health-watch-status)`, (els) => els.every((e) => {
        const r = e.getBoundingClientRect();
        const main = e.closest(".server-view").getBoundingClientRect();
        return r.left >= main.left - 1 && r.right <= main.right + 1;
      }));
      assert.ok(inside, `charts fit the view at ${width}px (${theme})`);
      await page.$eval(`${view} .health-live-charts`, (e) => {
        for (let x = e.parentElement; x; x = x.parentElement) x.scrollTop = 0;
        window.scrollTo(0, 0);
      });
      await page.screenshot({ path: path.join(h.shots, `health-watch-${width}-${theme}.png`) });
    }
  }
  await page.evaluate(() => {
    delete document.documentElement.dataset.theme;
  });
  await page.setViewport({ width: 1440, height: 1000 });


  // ---- Is this normal? Save baseline and Compare with baseline live in the
  // Refresh menu (no toolbar button). Comparing marks each tile "was X" and
  // each verdict that changed, and the summary counts the changes; after a
  // restart the tiles built from counters say Not compared. Each reading
  // carries the server it came from (with_identity); one without it, as the
  // MariaDB fixture on screen now, can be neither saved nor compared.
  await page.click(`${view} button[aria-label="Refresh options"]`);
  await page.waitForSelector(`${view} .view-refresh-menu [data-action=save-baseline]`, { visible: true });
  assert.deepEqual(await page.$$eval(`${view} .view-refresh-menu [data-action$=baseline]`, (els) => els.map((e) => [e.disabled,
    e.querySelector(".hint").textContent])), [[true, "Refresh first: the server's identity was not read with this reading."],
    [true, "Refresh first: the server's identity was not read with this reading."]]);
  await page.keyboard.press("Escape");
  state.queue.push({ status: 200, body: fromServer(mysql) });
  await h.refresh();
  await page.waitForFunction(() => /MySQL 8\.4\.11/.test(document.querySelector(".server-view[data-view=health] .fact-strip")?.textContent || ""));
  await h.idle(view);
  assert.equal(state.seen.at(-1).with_identity, true, "the reading asks for the server's identity");
  assert.equal(await page.$$eval(`${view} .view-toolbar button`, (els) => els.filter((e) => /baseline/i.test(e.textContent)).length), 0,
    "no toolbar button for baselines");
  const baselineCalls = (p) => state.other.filter((o) => o.path === `/api/baselines/${p}`);
  const openRefreshMenu = async () => {
    await page.click(`${view} button[aria-label="Refresh options"]`);
    await page.waitForSelector(`${view} .view-refresh-menu [data-action=save-baseline]`, { visible: true });
  };
  const sheet = "dialog.baseline-sheet";
  const setName = (value) => page.$eval(`${sheet} input`, (e, v) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    e.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
  const confirmSheet = () => page.click(`${sheet} .sheet-buttons .action-button`);
  await openRefreshMenu();
  assert.deepEqual(await page.$$eval(`${view} .view-refresh-menu [role=menuitem]`, (els) => els.map((e) => [e.dataset.action, e.disabled])),
    [["refresh-all", false], ["save-baseline", false], ["compare-baseline", false]]);
  assert.match(await text(`${view} [data-action=save-baseline]`), /^Save baseline…Keep this reading on this computer$/);
  // Save: the name starts filled in, Cancel has focus, and the reading on screen is sent.
  await page.click(`${view} [data-action=save-baseline]`);
  await page.waitForSelector(sheet);
  assert.equal(await page.evaluate(() => document.activeElement?.textContent), "Cancel", "Cancel is focused first");
  assert.match(await page.$eval(`${sheet} input`, (e) => e.value), /^Baseline, \d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
  assert.match(await text(sheet), /Saving reads only the server's identity/);
  await setName("Older");
  await confirmSheet();
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  await page.waitForFunction((v) => /Saved the baseline \u2068Older\u2069\./.test(document.querySelector(`${v} .baseline-status`)?.textContent || ""), {}, view);
  const sent = baselineCalls("save").at(-1).body;
  assert.deepEqual([sent.kind, sent.name, sent.report.schema_version, sent.report.taken_at], ["health", "Older", "health-1.0", mysql.taken_at]);
  assert.equal(sent.connection.host, "127.0.0.1");
  assert.equal(sent.connection.password || "", "", "no password was typed");
  // A refusal (the limit of 20) shows in the sheet, which keeps the typed name.
  baselineRefusal = { status: 400, body: { error: "Could not save the baseline: 20 Health baselines of this server are already kept on this computer, the most allowed. Delete one in Compare with baseline, then save again." } };
  await openRefreshMenu();
  await page.click(`${view} [data-action=save-baseline]`);
  await page.waitForSelector(sheet);
  await setName("Before deploy");
  await confirmSheet();
  await page.waitForSelector(`${sheet} .baseline-error`);
  assert.match(await text(`${sheet} .baseline-error`), /20 Health baselines of this server are already kept.*Delete one in Compare with baseline/);
  assert.equal(await page.$eval(`${sheet} input`, (e) => e.value), "Before deploy");
  baselineRefusal = null;
  await confirmSheet();
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  assert.deepEqual(baselines.map((b) => b.item.name), ["Older", "Before deploy"]);
  // The connection now reaches another server of the same version: the
  // reading on screen came from the first one, so it is not filed under the second.
  reached = SERVER_B;
  await openRefreshMenu();
  await page.click(`${view} [data-action=save-baseline]`);
  await page.waitForSelector(sheet);
  await setName("Switched");
  await confirmSheet();
  await page.waitForSelector(`${sheet} .baseline-error`);
  assert.equal(await text(`${sheet} .baseline-error`), `Could not save the baseline: this reading came from ${describe(SERVER)}, but the connection now reaches ${describe(SERVER_B)}. Refresh, then save again.`);
  assert.equal(await page.$eval(`${sheet} input`, (e) => e.value), "Switched");
  await page.keyboard.press("Escape");
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  reached = SERVER;
  assert.deepEqual(baselines.map((b) => b.item.name), ["Older", "Before deploy"], "nothing was filed under the other server");
  // An empty name is refused beside the field; nothing is sent.
  await openRefreshMenu();
  await page.click(`${view} [data-action=save-baseline]`);
  await page.waitForSelector(sheet);
  const savesBefore = baselineCalls("save").length;
  await setName("   ");
  await confirmSheet();
  await page.waitForSelector(`${sheet} .form-error`);
  assert.equal(await text(`${sheet} .form-row .form-error`), "Name the baseline.");
  assert.equal(baselineCalls("save").length, savesBefore);
  await page.keyboard.press("Escape");
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);

  // A later reading on the same run (uptime 14 s, then 614 s): five verdicts changed.
  const changed = structuredClone(mysql);
  changed.taken_at = "2026-10-14T16:35:25.574713+00:00";
  changed.uptime_s = 614;
  const setMetric = (r, key, value, status) => Object.assign(r.metrics.find((m) => m.key === key), { value, status });
  const setDiag = (r, key, status, state, headline) => Object.assign(r.diagnostics.find((d) => d.key === key), { status, state, headline });
  setMetric(changed, "questions", 400, "info");
  setMetric(changed, "threads_running", 40, "watch"); // a gauge: OK, now Watch
  setMetric(changed, "bp_hit_ratio", 92.5, "watch"); // counters: OK, now Watch
  setMetric(changed, "row_lock_time", 3.2, "ok"); // Watch, now OK
  setDiag(changed, "buffer_pool", "ok", "full", "Full, 0.2 MiB/s read from disk"); // Warming, now OK
  setDiag(changed, "redo", "problem", null, "Covers about 4 min of writes"); // Watch, now Problem
  state.queue.push({ status: 200, body: fromServer(changed) });
  await h.refresh();
  await page.waitForFunction((t) => /40/.test(document.querySelector(t)?.textContent || ""), {}, `${tile("threads_running")} .tile-value`);
  await h.idle(view);
  await openRefreshMenu();
  await page.click(`${view} [data-action=compare-baseline]`);
  await page.waitForSelector(`${sheet} .baseline-choices`);
  assert.deepEqual(baselineCalls("list").at(-1).body.kind, "health");
  assert.equal(baselineCalls("list").at(-1).body.connection.host, "127.0.0.1");
  assert.deepEqual(await page.$$eval(`${sheet} .baseline-choice`, (els) => els.map((e) => [e.querySelector(".baseline-choice-name").textContent,
    e.querySelector("input").checked])), [["Before deploy", true], ["Older", false]], "newest first, and chosen");
  assert.match(await text(`${sheet} legend`), /^2 of 20 kept for this server, newest first$/);
  await confirmSheet();
  await page.waitForSelector(`${view} .baseline-bar`);
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  assert.equal(baselineCalls("get").at(-1).body.id, baselines[1].item.id);
  assert.match(await text(`${view} .baseline-bar`), /Baseline\s*Before deploy · \d{4}-\d{2}-\d{2} \d{2}:\d{2}\s*→\s*Now\s*\d\d:\d\d:\d\d/);
  assert.match(await text(`${view} [data-baseline-summary]`), /^ · 5 verdicts changed since Before deploy, \d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
  assert.equal(await text(`${tile("questions")} .tile-compare`), "was 283/s");
  assert.equal(await text(`${tile("threads_running")} .tile-compare`), "was 2 threads");
  assert.equal(await text(`${tile("bp_hit_ratio")} .tile-compare`), "was 100.0%");
  const was = () => page.$$eval(`${view} .verdict-was`, (els) => els.map((e) => [
    e.closest("[data-metric]")?.dataset.metric || e.closest("[data-diagnostic]")?.dataset.diagnostic, e.textContent]));
  assert.deepEqual((await was()).sort(), [["bp_hit_ratio", "was OK"], ["buffer_pool", "was Warming"], ["redo", "was Watch"],
    ["row_lock_time", "was Watch"], ["threads_running", "was OK"]]);
  // Each tile holds its label, value, "was" line and status inside its box (at most 120 px).
  const boxes = await page.$$eval(`${view} .metric-tile`, (els) => els.map((e) => {
    const r = e.getBoundingClientRect(), l = e.querySelector(".tile-label").getBoundingClientRect();
    const c = e.querySelector(".tile-compare")?.getBoundingClientRect(), f = e.querySelector(".tile-foot").getBoundingClientRect();
    return { key: e.closest("[data-metric]").dataset.metric, height: r.height,
      inside: l.top >= r.top - 0.5 && (!c || (c.top >= l.bottom - 0.5 && c.bottom <= f.top + 0.5)) && f.bottom <= r.bottom + 0.5 };
  }));
  assert.deepEqual(boxes.filter((b) => b.height > 120 || !b.inside), [], "tiles keep every line inside");
  for (const [name, selector] of [["diagnostics", `${view} .health-diagnostics`], ["connections", `${view} [aria-labelledby="health-connections"]`],
    ["buffer-pool", `${view} [aria-labelledby="health-buffer_pool"]`]]) {
    await page.$eval(selector, (e) => e.scrollIntoView({ block: "center", behavior: "instant" }));
    await (await page.$(selector)).screenshot({ path: path.join(h.shots, `health-baseline-${name}.png`) });
  }
  // The inspector says what it was and what it is now.
  await h.select(tile("threads_running"));
  await page.waitForFunction(() => /Since the baseline/.test(document.querySelector(".view-inspector")?.textContent || ""));
  assert.match(await h.inspector(), /Since the baselineBefore deploy2 threads · OKNow40 threads · Watch/);
  await h.select(diag("buffer_pool"));
  await page.waitForFunction(() => /Since the baseline/.test(document.querySelector(".view-inspector")?.textContent || ""));
  assert.match(await h.inspector(), /Before deployWarming: 17% full, about 8 min 13 s to full at this rate · WarmingNowFull, 0\.2 MiB\/s read from disk · OK/);
  await page.click(".detail-back");
  // Back restores focus asynchronously and can scroll the list after it renders.
  await page.waitForFunction(() => !document.querySelector(".view-inspector") && document.activeElement?.matches("[data-row-key]"));
  // A restart since the baseline (uptime 30 s): tiles built from counters are
  // not compared; gauges and diagnostics still are.
  const restarted = structuredClone(changed);
  restarted.taken_at = "2026-10-14T16:40:25.574713+00:00";
  restarted.uptime_s = 30;
  state.queue.push({ status: 200, body: fromServer(restarted) });
  // Keep Refresh clear of the sticky app bar after Back restored the list scroll.
  await page.$eval(`${view} [data-action=refresh]`, (e) => e.scrollIntoView({ block: "center", behavior: "instant" }));
  const restartedResponse = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/live/health");
  await h.refresh();
  assert.equal((await (await restartedResponse).json()).uptime_s, restarted.uptime_s, "Refresh receives the queued restart reading");
  await page.waitForFunction((t) => /Not compared/.test(document.querySelector(t)?.textContent || ""), {}, `${tile("questions")} .tile-compare`);
  assert.equal(await page.$eval(`${tile("questions")} .baseline-not-compared`, (e) => e.title), "Not compared: the server restarted since");
  assert.equal(await text(`${tile("threads_running")} .tile-compare`), "was 2 threads");
  assert.deepEqual((await was()).map((x) => x[0]).sort(), ["buffer_pool", "redo", "threads_running"]);
  assert.match(await text(`${view} [data-baseline-summary]`), /3 verdicts changed since Before deploy/);
  assert.match(await text(`${view} .baseline-bar [data-baseline-note]`), /^Not compared: the server restarted since the baseline/);
  // 720 px, light and dark: the bar fits and nothing scrolls sideways.
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    for (const width of [1440, 720]) {
      await page.setViewport({ width, height: 900 });
      await pause(150);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0,
        `no sideways scroll at ${width} px (${theme})`);
      const fits = await page.$eval(`${view} .baseline-bar`, (e) => {
        const r = e.getBoundingClientRect();
        const v = e.closest(".server-view").getBoundingClientRect();
        return r.left >= v.left - 1 && r.right <= v.right + 1;
      });
      assert.ok(fits, `the baseline bar fits at ${width} px (${theme})`);
      await page.screenshot({ path: path.join(h.shots, `health-baseline-${width}-${theme}.png`) });
    }
  }
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  // Delete asks in its row and removes only that baseline; the comparison goes on.
  await page.click(`${view} .baseline-bar [data-action=change-baseline]`);
  await page.waitForSelector(`${sheet} .baseline-choices`);
  assert.equal(await page.$eval(`${sheet} .baseline-choice input:checked`, (e) => e.closest(".baseline-choice").querySelector(".baseline-choice-name").textContent),
    "Before deploy", "the baseline compared now stays chosen");
  await page.click(`${sheet} button[aria-label="Delete baseline Older"]`);
  await page.waitForSelector(`${sheet} [data-action=confirm-delete-baseline]`);
  assert.equal(baselineCalls("delete").length, 0, "nothing is deleted before Delete");
  await page.click(`${sheet} [data-action=confirm-delete-baseline]`);
  await page.waitForFunction((s) => document.querySelectorAll(`${s} .baseline-choice`).length === 1, {}, sheet);
  assert.equal(baselineCalls("delete").at(-1).body.id, "1".padStart(32, "0"));
  assert.match(await text(`${sheet} .baseline-delete-status`), /Deleted Older from this computer\./);
  await page.keyboard.press("Escape");
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  assert.ok(await page.$(`${view} .baseline-bar`), "Cancel keeps the comparison");
  // A reading from another server of the same version is never compared
  // with this server's baseline, and a baseline is never chosen for it.
  state.queue.push({ status: 200, body: fromServer({ ...restarted, taken_at: "2026-10-14T16:45:25.574713+00:00" }, SERVER_B) });
  await h.refresh();
  await page.waitForFunction((v) => /^Not compared: this reading came from/.test(document.querySelector(`${v} .baseline-bar [data-baseline-note]`)?.textContent || ""), {}, view);
  assert.equal(await text(`${view} .baseline-bar [data-baseline-note]`), `Not compared: this reading came from ${describe(SERVER_B)}, and the baseline belongs to ${describe(SERVER)}.`);
  assert.equal(await page.$(`${view} .tile-compare`), null, "no earlier value from another server");
  assert.equal(await page.$(`${view} [data-baseline-summary]`), null);
  await page.click(`${view} .baseline-bar [data-action=change-baseline]`);
  await page.waitForSelector(`${sheet} .baseline-choices`);
  await confirmSheet();
  await page.waitForSelector(`${sheet} .baseline-error`);
  assert.equal(await text(`${sheet} .baseline-error`), `Could not compare: this reading came from ${describe(SERVER_B)}, and the baseline belongs to ${describe(SERVER)}. Refresh, then compare.`);
  await page.keyboard.press("Escape");
  await page.waitForFunction((s) => !document.querySelector(s), {}, sheet);
  state.queue.push({ status: 200, body: fromServer({ ...restarted, taken_at: "2026-10-14T16:46:25.574713+00:00" }) });
  await h.refresh();
  await page.waitForFunction((t) => /was 2 threads/.test(document.querySelector(t)?.textContent || ""), {}, `${tile("threads_running")} .tile-compare`);
  // Stop comparing: the tiles and the summary are as before.
  await page.click(`${view} [data-action=stop-comparing]`);
  await page.waitForFunction((v) => !document.querySelector(`${v} .baseline-bar`), {}, view);
  assert.equal(await page.$(`${view} .tile-compare`), null);
  assert.equal(await page.$(`${view} .verdict-was`), null);
  assert.equal(await page.$(`${view} [data-baseline-summary]`), null);

  // DuckDB group tiles format "bytes" as binary sizes and show detail text when value is null.
  const duckdbReport = structuredClone(mysql);
  duckdbReport.taken_at = "2026-10-14T16:47:25.574713+00:00";
  duckdbReport.groups.push({ key: "duckdb", label: "DuckDB" });
  duckdbReport.metrics.push(
    {
      key: "duckdb_memory_limit", group: "duckdb", label: "Memory limit", explain: "DuckDB setting duckdb_memory_limit.",
      unit: "bytes", value: 1073741824, delta: null, rate: null, max: null, status: "info",
      why: "No threshold: compare with this server's usual values.", rule: null, detail: "1073741824",
      link: null, learn: null, sources: ["duckdb_memory_limit"], inputs: {}, sparkline: false,
    },
    {
      key: "duckdb_max_threads", group: "duckdb", label: "Threads", explain: "DuckDB setting duckdb_max_threads is 0: DuckDB chooses the number of threads.",
      unit: "threads", value: null, delta: null, rate: null, max: null, status: "info",
      why: "No threshold: compare with this server's usual values.", rule: null, detail: "0 (automatic)",
      link: null, learn: null, sources: ["duckdb_max_threads"], inputs: {}, sparkline: false,
    },
    {
      key: "duckdb_version", group: "duckdb", label: "DuckDB version: v2.0.1", explain: "DuckDB library version reported by the server.",
      unit: "", value: null, delta: null, rate: null, max: null, status: "info",
      why: "No threshold: compare with this server's usual values.", rule: null, detail: "v2.0.1",
      link: null, learn: null, sources: ["Duckdb_version"], inputs: {}, sparkline: false,
    },
  );
  duckdbReport.summary.info += 3;
  state.queue.push({ status: 200, body: duckdbReport });
  await h.refresh();
  await page.waitForSelector(`${tile("duckdb_memory_limit")} .tile-value`);
  assert.equal(await text(`${tile("duckdb_memory_limit")} .tile-value`), "1.0 GiB");
  assert.equal(await text(`${tile("duckdb_max_threads")} .tile-value`), "0 (automatic)");
  assert.equal(await text(`${tile("duckdb_version")} .tile-value`), "v2.0.1");

  // Session restore keeps the view, the interval and the inspector, never the report.
  await page.select(`${view} .health-window select`, "30");
  await h.select(diag("tmp_tables"));
  let saved = await h.savedSlow((s) => s.health_interval === 30 && s.inspector === true);
  assert.deepEqual(saved.state.query_lab.slow, { ...SLOW_DEFAULTS, kind: "health", health_interval: 30, inspector: true });
  assert.equal(JSON.stringify(saved.state).includes("health-1.0"), false, "reports are not saved");
  assert.equal(JSON.stringify(saved.state).includes("Innodb_"), false, "sample history is not saved");
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  await page.reload({ waitUntil: "networkidle0" });
  await h.server();
  await page.waitForSelector("#server-nav-health[aria-current=page]");
  assert.equal(await page.$eval(`${view} .health-window select`, (e) => e.value), "30");
  // Off is kept across reload, so restoring a window does not read by itself.
  assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "0");
  await page.waitForSelector(`${view} .view-empty`);
  await h.refresh();
  await page.waitForSelector(`${view} .summary-line`);
  assert.equal(state.seen.at(-1).interval, 30, "manual Refresh uses the restored window");
  assert.equal(await page.$(".view-inspector"), null, "without a restored report there is no selected detail to open");
  // A restored Top statements view stays selected too.
  await h.view("top");
  saved = await h.savedSlow((s) => s.kind === "top");
  assert.equal(saved.state.query_lab.slow.health_interval, 30);

  assert.deepEqual(h.errors, []);
  console.log("health view: ok");
} finally {
  await h.close();
}

// Visible-only automatic reads use real timers here. The pure helper suite
// exhaustively tests deadlines with a fake clock; these cases exercise React,
// request binding, DOM visibility, persistence and the modal boundaries.
async function automaticHealth(fixture) {
  // Synthetic identities match the engine of each recorded report. No claim
  // about an engine's UUID support is derived from these test identities.
  const source = fixture.engine === "mariadb"
    ? { ...SERVER, engine: "mariadb", flavor: "mariadb", product: "MariaDB", version: fixture.server_version,
      server_uuid: null, hostname: "db-maria" } : SERVER;
  const sourceKey = source.server_uuid ? keyOf(source) : `${source.engine}/host/${source.hostname}:${source.port}`;
  const identified = (report) => ({ ...report, reading_server: { verified: true, server_key: sourceKey, server: source,
    uptime_s: report.uptime_s, server_time: "2026-11-08 18:00:00.000000" } });
  const a = await open("/api/live/health", `health-visible-${fixture.engine}`, {
    ...baselineMocks, "/api/live/innodb": { status: 200, body: innodbFixture },
    "/api/baselines/list": { status: 200, body: { schema_version: "baseline-list-1.0", kind: "health",
      server: source, server_key: sourceKey, max: 20, items: [] } },
  }, { list: "docked" });
  const { page, state } = a;
  const errors = [], failedRequests = [], responses = [];
  page.on("console", (msg) => { if (["error", "warning"].includes(msg.type())) errors.push(msg.text()); });
  page.on("requestfailed", (req) => failedRequests.push({ url: req.url(), error: req.failure()?.errorText }));
  page.on("response", (res) => { if (res.url().endsWith("/api/live/health")) responses.push(res.status()); });
  const seen = () => state.seen.length;
  const until = async (condition, message, timeout = 10000) => {
    const deadline = Date.now() + timeout;
    while (!condition() && Date.now() < deadline) await pause(25);
    if (!condition()) {
      await page.screenshot({ path: path.join(a.shots, `health-auto-failure-${fixture.engine}.png`) });
      assert.fail(`${message}: ${JSON.stringify({ requests: state.seen, responses, errors, failedRequests })}`);
    }
  };
  const selectAuto = (value) => page.select(`${view} .auto-refresh select`, value);
  const settle = () => page.waitForFunction((v) => !document.querySelector(`${v} .capture-status`), {}, view);
  const visible = (value) => page.evaluate((next) => {
    // The visibility API has no setter. Simulate the event Electron emits
    // when its native window hides, without requiring an OS window manager.
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => next ? "visible" : "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
  }, value);
  try {
    state.fallback = { status: 200, body: identified(fixture) };
    await a.server();
    await page.waitForSelector(`${view} .summary-line`);
    assert.equal(seen(), 1, "opening Health starts exactly one read");
    assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "-1");
    assert.equal(await a.text(`${view} .health-live-charts-note`), "Collecting…");
    const next = identified({ ...fixture, taken_at: "2026-11-08T18:00:00Z" });
    state.fallback = { status: 200, body: next };
    await page.waitForSelector(`${view} .health-live-chart svg`, { timeout: 8000 });
    assert.equal(seen(), 2, "charts fill automatically with a second reading");
    assert.ok(state.seen.every((body) => body.with_identity === true), "baseline identity stays requested");
    await page.select(`${view} .health-window select`, "1");
    await settle();

    // An invisible native window, an inactive place and an inactive Server
    // view all pause. Returning asks once now, with no catch-up burst.
    for (const [hide, show, name] of [
      [() => visible(false), () => visible(true), "hidden window"],
      [() => a.button("Investigations", ".main-nav "), () => a.server(), "inactive place"],
      [() => a.view("innodb"), () => a.view("health"), "inactive view"],
    ]) {
      await hide();
      const paused = seen();
      await pause(1300);
      assert.equal(seen(), paused, `${name} does not read`);
      await show();
      await until(() => seen() === paused + 1, `${name} resumes once`);
      await settle();
      await pause(250);
      assert.equal(seen(), paused + 1, `${name} has no burst`);
    }

    // Refresh cannot replace the reading or chart beneath an editing form.
    // Baseline sheets keep the reading they opened with; closing resumes once.
    for (const kind of ["save", "compare", "capture"]) {
      await settle();
      if (kind === "capture") {
        await page.click(`${view} button[aria-label="Capture when conditions"]`);
        await page.waitForSelector(`${view} .capture-when-form`);
      } else {
        await page.click(`${view} button[aria-label="Refresh options"]`);
        await page.click(`${view} [data-action=${kind}-baseline]`);
        await page.waitForSelector("dialog.baseline-sheet[open]");
      }
      const paused = seen();
      await pause(1300);
      assert.equal(seen(), paused, `${kind} form pauses automatic reads`);
      await page.keyboard.press("Escape");
      await until(() => seen() === paused + 1, `${kind} closing resumes once`);
      await settle();
    }

    // A slow request never overlaps a second automatic request.
    await selectAuto("0");
    await settle();
    state.delay = 1500;
    const slowBefore = seen();
    await selectAuto("-1");
    await until(() => seen() === slowBefore + 1, "slow read starts");
    await pause(1200);
    assert.equal(seen(), slowBefore + 1, "one read in flight even past the interval");
    // Only a read Refresh started makes it busy: during an automatic read it
    // stays live, so pressing it supersedes that read.
    assert.equal(await page.$eval(`${view} [data-action=refresh]`, (e) => e.getAttribute("aria-busy")), null,
      "Refresh is not busy during an automatic read");
    // Pressing it supersedes that read: Refresh is busy for its own read, also
    // after the older read would have answered, then clears.
    const failedBefore = failedRequests.length;
    await a.refresh();
    await until(() => seen() === slowBefore + 2, "Refresh starts its own read");
    await pause(500);
    assert.equal(await page.$eval(`${view} [data-action=refresh]`, (e) => e.getAttribute("aria-busy")), "true",
      "Refresh is busy for the read it started");
    await page.waitForFunction((v) => !document.querySelector(`${v} [data-action=refresh][aria-busy=true]`), {}, view);
    // The superseded read may be cancelled in flight; nothing else may fail.
    const superseded = failedRequests.splice(failedBefore);
    assert.ok(superseded.every((f) => f.url.endsWith("/api/live/health") && /ABORTED/.test(f.error || "")),
      `only the superseded read is cancelled: ${JSON.stringify(superseded)}`);
    await selectAuto("0");
    await settle();
    state.delay = 0;

    // Two failed reads back off to 2 s and 4 s at the 1 s sampling window;
    // success keeps the last report and restores normal scheduling.
    state.queue.push(failure, failure);
    const failBefore = seen();
    await selectAuto("-1");
    await page.waitForFunction((v) => /retry in 2 s/.test(document.querySelector(`${v} .health-refresh-backoff`)?.textContent || ""), {}, view);
    assert.ok(await page.$(`${view} .summary-line`), "failure keeps the last good report");
    await pause(1100);
    assert.equal(seen(), failBefore + 1, "first retry respects backoff");
    await page.waitForFunction((v) => /retry in 4 s/.test(document.querySelector(`${v} .health-refresh-backoff`)?.textContent || ""), {}, view);
    assert.equal(seen(), failBefore + 2);
    await pause(2100);
    assert.equal(seen(), failBefore + 2, "second retry doubles the wait");
    await until(() => seen() === failBefore + 3, "backoff recovers");
    await settle();
    await page.waitForFunction((v) => !document.querySelector(`${v} .health-refresh-backoff`), {}, view);
    await until(() => seen() === failBefore + 4, "success restores the one-second interval");
    await settle();
    await selectAuto("0");

    // Off means manual reads only, including after a view switch and reload.
    const stopped = seen();
    await a.view("innodb"); await a.view("health");
    await pause(1300);
    assert.equal(seen(), stopped, "Off survives a view switch");
    await a.savedSlow((s) => s.kind === "health" && s.health_interval === 1);
    await page.reload({ waitUntil: "networkidle0" });
    await a.server();
    await page.waitForSelector(`${view} .view-empty`);
    assert.equal(await page.$eval(`${view} .auto-refresh select`, (e) => e.value), "0");
    await pause(1300);
    assert.equal(seen(), stopped, "Off survives reload without a read on open");
    await a.refresh();
    await page.waitForSelector(`${view} .summary-line`);
    assert.equal(seen(), stopped + 1, "manual Refresh still works with Off");

    for (const width of [1440, 720]) for (const theme of ["light", "dark"]) {
      await page.setViewport({ width, height: 900 });
      await page.evaluate((t) => document.documentElement.dataset.theme = t, theme);
      await page.evaluate(() => document.fonts.ready);
      await page.waitForFunction(() => document.documentElement.scrollWidth === document.documentElement.clientWidth);
      await page.screenshot({ path: path.join(a.shots, `health-auto-${fixture.engine}-${width}-${theme}.png`) });
    }
    assert.equal(responses.filter((s) => s === 400).length, 2, "only the two intentional failures");
    assert.ok(responses.every((s) => s === 200 || s === 400));
    assert.deepEqual(failedRequests, [], "no transport errors");
    assert.deepEqual(errors.filter((s) => !/^Failed to load resource: the server responded with a status of 400/.test(s)), []);
    assert.deepEqual(a.errors, []);
  } finally {
    await a.close();
  }
}
await automaticHealth(mysql);
await automaticHealth(mariadb);
console.log("health visible refresh: ok (MySQL and MariaDB)");
