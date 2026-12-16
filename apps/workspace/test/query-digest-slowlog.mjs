// Query digest: the time range picker, manual Run/Stop, server-side quick
// ranges and the local cache bar for the slow log sources, on mocked replies
// recorded from throwaway lab servers (fixtures/top-mysql-8.4-lab.json and
// slow-log-table.json from MySQL 8.4.13 with log_timestamps=SYSTEM at
// UTC-03:00; slow-log-file.json is slowlog.py's reading of
// test/fixtures/slowlog/mariadb-11.4.13-slow.log).
//
// Performance Schema: keeps reading on open and filter changes, filters the
// loaded rows by range (no read) and never calls /api/slow-log/cache.
// Slow log table and file: filter changes never read; Run sends one read and
// Stop ends a held read; table opens at Last hour with quick ranges usable
// before any report; changed filters show "Filters changed. Run to apply them."
// and non-range changes reuse resolved from/to with quick: null; Read again
// sends refresh: true; cache checkbox, status line, Clear and summary cache.line.
// Screenshots at 1440 and 720 px, light and dark, with no horizontal page
// scroll (QDIGEST_SHOTS names their folder).
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { chooseConnection } from "./chrome-helpers.mjs";
import { connectionAction } from "./connection-helpers.mjs";
import { load, open, pause, portalScreenshots } from "./perf-harness.mjs";

const top = await load("top-mysql-8.4-lab.json");
const table = await load("slow-log-table.json");
const tableHit = await load("slow-log-table-hit.json");
const fileReport = await load("slow-log-file.json");
const fileInfo = { file_id: "file-id-1", name: "db1-slow.log", size: 14404, modified: "2026-10-31T12:55:00Z" };
const shotsDir = process.env.QDIGEST_SHOTS || null;
if (shotsDir) await fs.mkdir(shotsDir, { recursive: true });

const seed = `from myflames.workspace_store import WorkspaceStore
import json, sys
s = WorkspaceStore(sys.argv[1])
p1 = s.save("profile", dict(name="Primary", host="127.0.0.1", port=3306, user="root", database="", ssl_mode="PREFERRED", type="production", read_only=False))
p2 = s.save("profile", dict(name="Replica", host="127.0.0.1", port=3307, user="root", database="", ssl_mode="PREFERRED", type="development", read_only=False))
print(json.dumps({"primary": p1["id"], "replica": p2["id"]}))`;

const chooseQueue = [];
const heldReads = [];
const heldTableReads = [];
const heldCacheStatuses = [];
let holdRead = false;
let holdTableRead = false;
let holdCacheStatus = false;
let failTable = false;
let tableCached = false;
let replicaCached = false;
let fileCached = false;
let nextTableOverride = null;
let nextCacheClearUnavailable = false;
let nextCacheStatusOff = false;

const tableEmptyStatus = (body) => ({
  state: "empty",
  coverage: [],
  rows: 0,
  bytes: 0,
  read_at: null,
  covers: body.quick ? false : null,
  line: "Cache: empty",
  hint: "Run reads mysql.slow_log and saves it to the cache.",
});
const tableReadyStatus = (body) => ({
  state: "ready",
  coverage: table.cache.coverage,
  rows: 83,
  bytes: 16384,
  read_at: table.cache.read_at,
  covers: body.quick ? false : Boolean(body.from && body.to),
  line: "Cache: 09:27:34 to 10:27:34 today · 83 rows · read 10:27",
  hint: body.quick
    ? "Quick ranges read mysql.slow_log against the server clock."
    : "In the cache: Run answers at once.",
});
const fileEmptyStatus = () => ({
  state: "empty",
  coverage: [],
  rows: 0,
  bytes: 0,
  read_at: null,
  covers: null,
  line: "Cache: empty",
  hint: "Run reads db1-slow.log and saves it to the cache.",
});
const fileReadyStatus = () => ({
  state: "ready",
  coverage: [],
  rows: 22,
  bytes: 4096,
  read_at: fileReport.cache.read_at,
  covers: true,
  line: "Cache: 22 rows · read 12:56",
  hint: "In the cache: Run answers at once.",
});

const tableOffStatus = () => ({
  state: "off",
  coverage: [],
  rows: 0,
  bytes: 0,
  read_at: null,
  covers: false,
  line: "The cache needs a saved connection.",
  hint: "Save this connection to build and read from the cache.",
});
const unavailableStatus = (source) => ({
  state: "unavailable",
  coverage: [],
  rows: 0,
  bytes: 0,
  read_at: null,
  covers: false,
  line: "The cache is unavailable. Run reads the source.",
  hint: source === "table" ? "Not all in the cache: Run reads mysql.slow_log." : "Run reads the file and builds the cache.",
});

const progress = {
  schema_version: "slow-log-progress-1.0", phase: "reading", bytes_read: 5000, bytes_total: 14404,
  percent: 34.7, elapsed_s: 0.6, stop_requested: false,
};
const json = (request, body, status = 200) => request.respond({ status, contentType: "application/json", body: JSON.stringify(body) })
  .catch(() => "aborted by the page");

function tableReply(body) {
  if (nextTableOverride) {
    const override = nextTableOverride;
    nextTableOverride = null;
    return typeof override === "function" ? override(body) : override;
  }
  const isReplica = body.connection?.port === 3307;
  const cachedNow = isReplica ? replicaCached : tableCached;
  const fromCache = cachedNow && body.cache && !body.refresh && !body.quick && body.from === table.range.from && body.to === table.range.to;
  if (body.cache) {
    if (isReplica) replicaCached = true;
    else tableCached = true;
  }
  const resolvedRange = body.quick === "day"
    ? { from: "2026-10-30 10:27:34.471884", to: "2026-10-31 10:27:34.471884", quick: "day", applied: true }
    : body.quick
      ? { ...table.range, quick: body.quick }
      : { from: body.from || null, to: body.to || null, quick: null, applied: Boolean(body.from || body.to) };
  if (body.cache && fromCache) {
    return { ...tableHit, order: body.order, limit: body.limit, range: resolvedRange };
  }
  const reply = { ...table, order: body.order, limit: body.limit, range: resolvedRange };
  if (!body.cache) delete reply.cache;
  return reply;
}
function fileReply(body) {
  const fromCache = fileCached && body.cache && !body.refresh;
  if (body.cache) fileCached = true;
  const reply = {
    ...fileReport,
    order: body.order,
    limit: body.limit,
    range: { from: body.from || null, to: body.to || null, quick: null, applied: Boolean(body.from || body.to) },
  };
  if (body.cache) {
    reply.cache = fromCache
      ? { ...fileReport.cache, state: "hit", line: "From cache · read 12:56" }
      : { ...fileReport.cache, state: "read", line: "Read from the file at 12:56 · saved to the cache" };
  } else {
    delete reply.cache;
  }
  return reply;
}

function cacheStatusReply(body) {
  if (body.source === "table") {
    const isReplica = body.connection?.port === 3307;
    if (body.action === "clear") {
      if (nextCacheClearUnavailable) {
        nextCacheClearUnavailable = false;
        return unavailableStatus("table");
      }
      if (isReplica) replicaCached = false;
      else tableCached = false;
      return tableEmptyStatus(body);
    }
    if (nextCacheStatusOff) return tableOffStatus();
    const cachedNow = isReplica ? replicaCached : tableCached;
    return cachedNow ? tableReadyStatus(body) : tableEmptyStatus(body);
  }
  if (body.action === "clear") {
    if (nextCacheClearUnavailable) {
      nextCacheClearUnavailable = false;
      return unavailableStatus("file");
    }
    fileCached = false;
    return fileEmptyStatus();
  }
  return fileCached ? fileReadyStatus() : fileEmptyStatus();
}

const h = await open("/api/live/top", "qdigest-slowlog", {
  "/api/live/slow-log": (body, request) => {
    if (holdTableRead) { heldTableReads.push({ body, request }); return null; }
    if (failTable) {
      return { status: 400, body: { error: "This user cannot read mysql.slow_log. Grant it with: GRANT SELECT ON mysql.slow_log TO <user>;" } };
    }
    return { status: 200, body: tableReply(body) };
  },
  "/api/slow-log/choose": () => chooseQueue.shift() || { status: 200, body: { cancelled: true } },
  "/api/slow-log/open-path": (body) => body.path === "/var/log/missing.log"
    ? { status: 400, body: { error: "No file exists at /var/log/missing.log." } } : { status: 200, body: fileInfo },
  "/api/slow-log/read": (body, request) => {
    if (holdRead) { heldReads.push({ body, request }); return null; }
    return { status: 200, body: fileReply(body) };
  },
  "/api/slow-log/progress": () => ({ status: 200, body: progress }),
  "/api/slow-log/stop": () => ({ status: 200, body: { stop_requested: true, message: "Stopping the read." } }),
  "/api/slow-log/cache": (body, request) => {
    if (holdCacheStatus && body.action === "status") {
      heldCacheStatuses.push({ body, request });
      return null;
    }
    return { status: 200, body: cacheStatusReply(body) };
  },
  "/api/live/digest-tables": () => ({ status: 200, body: { schema_version: "digest-tables-1.0", method: "statement text", tables: [], notes: [] } }),
}, { fallback: { status: 200, body: top }, seed });
const { page, errors, text, state } = h;
const qd = '[data-view="query-digest"]';
const calls = (p) => state.other.filter((o) => o.path === p);
const rowCount = () => page.$$eval(`${qd} tbody tr[data-row-key]`, (rows) => rows.length);
async function assertSummaryCacheLine(expectedRegex, label) {
  await page.waitForFunction((q, src, flags) => {
    const el = document.querySelector(`${q} .qd-summary .qd-cache-summary`);
    return !!el && new RegExp(src, flags).test(el.textContent || "");
  }, {}, qd, expectedRegex.source, expectedRegex.flags);
  const metrics = await page.$eval(`${qd} .qd-summary`, (wrap) => {
    const line = wrap.querySelector(".summary-line");
    const textEl = wrap.querySelector(".summary-text");
    const cacheEl = wrap.querySelector(".qd-cache-summary");
    const lineRect = line.getBoundingClientRect();
    const cacheRect = cacheEl.getBoundingClientRect();
    return {
      text: cacheEl.textContent || "",
      summaryText: textEl.textContent || "",
      overflowX: textEl.scrollWidth - textEl.clientWidth,
      visible: cacheRect.width > 0 && cacheRect.height > 0 && cacheRect.right <= lineRect.right + 1,
    };
  });
  assert.match(metrics.text, expectedRegex, `${label}: cache summary text`);
  assert.ok(metrics.overflowX <= 1, `${label}: summary text clipped by ${metrics.overflowX}px (${metrics.summaryText})`);
  assert.ok(metrics.visible, `${label}: .qd-cache-summary must be visible inside .summary-line`);
}
async function pressShortcutIn(selector, modifier) {
  await page.focus(selector);
  await page.evaluate(() => {
    window.__qdShortcutObserved = null;
    window.__qdShortcutListener = (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
        window.__qdShortcutObserved = { defaultPrevented: e.defaultPrevented, targetTag: e.target?.tagName || "" };
      }
    };
    document.addEventListener("keydown", window.__qdShortcutListener);
  });
  await page.keyboard.down(modifier);
  await page.keyboard.press("Enter");
  await page.keyboard.up(modifier);
  return page.evaluate(() => {
    document.removeEventListener("keydown", window.__qdShortcutListener);
    delete window.__qdShortcutListener;
    return window.__qdShortcutObserved;
  });
}
async function setInput(selector, value) {
  await page.$eval(selector, (e, v) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    e.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}
async function openRange() {
  await page.click(`${qd} button[aria-label="Time range"]`);
  await page.waitForSelector('[role=dialog][aria-label="Time range"]');
}
const dialog = '[role=dialog][aria-label="Time range"]';
const shoot = async (name) => {
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    for (const [w, hgt] of [[1440, 900], [720, 520]]) {
      await page.setViewport({ width: w, height: hgt });
      await pause(300);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(overflow <= 0, `${name}: horizontal scroll of ${overflow}px at ${w} px ${theme}`);
      if (w === 720) assert.ok(await toolbarRows() <= 2, `${name}: the toolbar takes ${await toolbarRows()} control rows at 720 px`);
      if (shotsDir) await page.screenshot({ path: path.join(shotsDir, `query-digest-${name}.${w}.${theme}.png`) });
    }
  }
  await page.evaluate(() => { document.documentElement.dataset.theme = "light"; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(200);
};
/** The rows the toolbar's controls take (centers 36 px or more apart). */
const toolbarRows = () => page.$eval(`${qd} .qd-filter-bar`, (bar) => {
  const centers = [];
  for (const el of bar.children) {
    if (!el.getClientRects().length || el.classList.contains("qd-toolbar-break")) continue;
    const box = el.getBoundingClientRect();
    const center = (box.top + box.bottom) / 2;
    if (!centers.some((c) => Math.abs(c - center) < 18)) centers.push(center);
  }
  return centers.length;
});

try {
  await page.click('.main-nav button[data-place="digest"]');
  await page.waitForSelector(`${qd} .qd-summary`);
  assert.deepEqual(await page.$$eval(`${qd} select[aria-label="Source"] option`, (os) => os.map((o) => o.textContent)),
    ["Statement digests", "Slow log table", "Slow log file"]);
  assert.equal(await text(`${qd} .qd-range-label`), "Any time");
  assert.equal(await page.$(`${qd} .qd-cache-bar`), null, "Statement digests shows no cache bar");
  assert.equal(await page.$(`${qd} button[data-action="run"]`), null, "Statement digests shows no Run button");
  assert.equal(calls("/api/slow-log/cache").length, 0, "Statement digests never calls /api/slow-log/cache");
  const all = await rowCount();
  assert.equal(all, top.statements.length);

  // ---- Performance Schema: still reads on filter change, range never reads.
  const readsBeforePfsChange = state.seen.length;
  await page.select(`${qd} select[aria-label="Rank by"]`, "scans");
  for (let i = 0; i < 40 && state.seen.length <= readsBeforePfsChange; i++) await pause(50);
  assert.equal(state.seen.length, readsBeforePfsChange + 1, "Statement digests reads on Rank by change");
  assert.equal(state.seen.at(-1).order, "scans");
  await page.select(`${qd} select[aria-label="Rank by"]`, "time");
  for (let i = 0; i < 40 && state.seen.length <= readsBeforePfsChange + 1; i++) await pause(50);
  const topReads = state.seen.length;
  assert.equal(calls("/api/slow-log/cache").length, 0, "Statement digests filter changes never call /api/slow-log/cache");

  await openRange();
  const rangeLook = await page.$eval(dialog, (panel) => ({
    display: getComputedStyle(panel.querySelector(".qd-range")).display,
    gap: getComputedStyle(panel.querySelector(".qd-range")).rowGap,
    titleMargin: getComputedStyle(panel.querySelector(".popover-title")).marginBottom,
    hintMargins: [...panel.querySelectorAll(".qd-range .hint")].map((hint) => getComputedStyle(hint).margin),
  }));
  assert.deepEqual(rangeLook, { display: "grid", gap: "8px", titleMargin: "0px", hintMargins: ["0px", "0px"] },
    "the range form retains its own internal selectors and spacing");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("type")), "datetime-local", "From has focus");
  assert.match(await text(dialog), /Times are the server's clock \(FIRST_SEEN and LAST_SEEN\)/);
  assert.match(await text(dialog), /totals since counting began/);
  await portalScreenshots(page, "query-digest-range", `${qd} button[aria-label="Time range"]`, dialog);
  await setInput(`${dialog} input[type=datetime-local]:first-of-type`, "2026-10-31T09:50:00");
  const inputs = await page.$$(`${dialog} input[type=datetime-local]`);
  const [fromId, toId] = await Promise.all(inputs.map((i) => i.evaluate((e) => e.id)));
  await setInput(`[id="${toId}"]`, "2026-10-31T09:40:00");
  await page.click(`${dialog} button[type=submit]`);
  assert.equal(await text(`${dialog} .form-error`), "From must be before To.");
  assert.equal(await page.$eval(`${dialog} .form-error`, (error) => getComputedStyle(error).margin), "0px",
    "range validation uses the same zero-margin form rule");
  const from = "2026-10-31T09:47:58", to = "2026-10-31T09:47:59";
  await setInput(`[id="${fromId}"]`, from);
  await setInput(`[id="${toId}"]`, to);
  await shoot("range-dialog");
  await page.focus(`[id="${toId}"]`);
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="Time range"]'));
  const key = (v) => v.replace("T", " ");
  const expected = top.statements.filter((s) => s.first_seen <= key(to) + ".999999" && s.last_seen >= key(from)).length;
  assert.ok(expected > 0 && expected < all, `the range keeps some statements (${expected} of ${all})`);
  await page.waitForFunction((q, n) => document.querySelectorAll(`${q} tbody tr[data-row-key]`).length === n, {}, qd, expected);
  assert.match(await text(`${qd} .qd-range-note`), /Numbers are totals since counting began, not only this range/);
  assert.match(await text(`${qd} .summary-line`), new RegExp(`· ${expected} shown`));
  assert.equal(await page.$eval(`${qd} .qd-range-button`, (e) => e.classList.contains("is-active")), true);
  assert.equal(state.seen.length, topReads, "a range on Performance Schema never reads");
  assert.match(await h.popover("About time ranges and Performance Schema"), /digest table does not record when each call ran/);
  await shoot("pfs-range");
  await openRange();
  await page.locator(`${dialog} button ::-p-text(Last 24 hours)`).click();
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="Time range"]'));
  assert.equal(await text(`${qd} .qd-range-label`), "Last 24 hours");
  assert.equal(await rowCount(), all);
  await openRange();
  await setInput(`${dialog} input[type=datetime-local]`, "2026-10-01T00:00:00");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="Time range"]'));
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Time range", "Escape returns focus");
  await openRange();
  assert.notEqual(await page.$eval(`${dialog} input[type=datetime-local]`, (e) => e.value), "2026-10-01T00:00:00",
    "an edit left unapplied is dropped when the dialog opens again");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="Time range"]'));
  await openRange();
  await page.locator(`${dialog} button ::-p-text(Any time)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Any time", {}, qd);
  assert.equal(await page.$(`${qd} .qd-range-note`), null);

  // ---- Slow log table: opens at Last hour, never reads on change, Run/Stop and cache.
  await page.select(`${qd} select[aria-label="Source"]`, "table");
  await page.waitForSelector(`${qd} .qd-cache-bar`);
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, 0, "switching to Slow log table never reads");
  assert.equal(await text(`${qd} .qd-range-label`), "Last hour");
  assert.match(await text(`${qd} .view-empty`), /Choose the range and filters, then Run\./);
  assert.equal(await page.$eval(`${qd} .qd-cache-toggle input[type=checkbox]`, (e) => e.checked), true, "cache checkbox on by default");
  assert.match(await text(`${qd} .qd-cache-bar`), /Run reads mysql\.slow_log and saves it to the cache\./);
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null, "no Clear button while cache is empty");
  assert.equal(await page.$eval(`${qd} button[data-action="refresh"]`, (e) => e.disabled), true, "Read again disabled before any report");
  assert.match(await text(`${qd} button[data-action="run"]`), /Run/);
  assert.ok(await page.$(`${qd} button[data-action="run"] .qd-run-key`), "Run button shows its shortcut");
  const initialCacheCalls = calls("/api/slow-log/cache");
  assert.equal(initialCacheCalls.length, 1);
  assert.equal(initialCacheCalls[0].body.action, "status");
  assert.equal(initialCacheCalls[0].body.source, "table");
  assert.equal(initialCacheCalls[0].body.quick, "hour");
  assert.equal(initialCacheCalls[0].body.from, null);
  assert.equal(initialCacheCalls[0].body.to, null);

  // Quick ranges are clickable with no report; changing filters never reads.
  await openRange();
  const quickDisabled = await page.$$eval(`${dialog} .qd-range-quick button`, (bs) => bs.map((b) => b.disabled));
  assert.deepEqual(quickDisabled, [false, false, false, false], "all table quick ranges enabled before any report");
  await page.locator(`${dialog} button ::-p-text(Last 24 hours)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Last 24 hours", {}, qd);
  await openRange();
  await page.locator(`${dialog} button ::-p-text(Last hour)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Last hour", {}, qd);
  await page.select(`${qd} select[aria-label="Rank by"]`, "avg");
  await page.select(`${qd} select[aria-label="Statements to load"]`, "20");
  await pause(150);
  assert.equal(calls("/api/live/slow-log").length, 0, "filter and quick-range changes never read");
  await shoot("table-empty");

  // Hold table read: Run sends exactly one read, button becomes Stop, Stop ends it.
  holdTableRead = true;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && !heldTableReads.length; i++) await pause(50);
  assert.equal(heldTableReads.length, 1, "Run sends exactly one table read");
  assert.deepEqual({ ...heldTableReads[0].body, connection: undefined }, {
    connection: undefined, order: "avg", limit: 20, from: null, to: null, user: null, quick: "hour", cache: true, refresh: false,
  });
  await page.waitForSelector(`${qd} button[data-action="stop"]`);
  assert.match(await text(`${qd} .view-status`), /Reading mysql\.slow_log…/);
  await page.click(`${qd} button[data-action="stop"]`);
  await page.waitForSelector(`${qd} button[data-action="run"]`);
  assert.match(await text(`${qd} .qd-feedback`), /Stopped reading mysql\.slow_log\./);
  assert.equal(await rowCount(), 0);
  holdTableRead = false;
  heldTableReads.splice(0).forEach(({ request }) => json(request, table));
  await pause(150);
  assert.equal(await rowCount(), 0, "aborted read reply is ignored");

  // Reset Rank by and Top N, then Run for real.
  await page.select(`${qd} select[aria-label="Rank by"]`, "total");
  await page.select(`${qd} select[aria-label="Statements to load"]`, "50");
  assert.equal(calls("/api/live/slow-log").length, 1, "filter changes after stop still never read");
  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => /^mysql\.slow_log · /.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || ""), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, 2);
  assert.deepEqual({ ...calls("/api/live/slow-log")[1].body, connection: undefined }, {
    connection: undefined, order: "total", limit: 50, from: null, to: null, user: null, quick: "hour", cache: true, refresh: false,
  });
  // Button shows Last hour plus the resolved times; summary visibly shows cache.line (read fixture, QD07).
  const resolvedLabel = await text(`${qd} .qd-range-label`);
  assert.match(resolvedLabel, /^Last hour · .+ to .+$/, `resolved quick label: ${resolvedLabel}`);
  const tableSummary = await text(`${qd} .summary-line .summary-text`);
  assert.match(tableSummary, /Last hour · .+ to .+/);
  await assertSummaryCacheLine(/Read from the server at 10:27 · saved to the cache/, "table read fixture");
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  assert.match(await text(`${qd} .qd-cache-bar`), /Cache: 09:27:34 to 10:27:34 today · 83 rows · read 10:27/);
  assert.match(await text(`${qd} .qd-cache-bar`), /Quick ranges read mysql\.slow_log against the server clock\./);
  assert.deepEqual(await page.$$eval(`${qd} select[aria-label="Rank by"] option`, (os) => os.map((o) => o.textContent)),
    ["Total time", "Calls", "Average time", "Slowest call", "P95", "Lock time", "Rows examined", "Rows sent"]);
  assert.ok(await page.$(`${qd} th[data-col="p95"]`), "P95 column");
  const users = await page.$$eval(`${qd} select[aria-label="User"] option`, (os) => os.map((o) => o.textContent));
  assert.equal(users[0], "All users");
  assert.equal(users.length, table.users.length + 1);

  // User change keeps report, sends no read, shows "Filters changed. Run to apply them.",
  // updates the cache coverage hint to match the resolved interval Run will send (QD04),
  // and Run sends resolved from/to with quick: null (answered from cache hit fixture, QD07).
  const cacheCallsBeforeUser = calls("/api/slow-log/cache").length;
  await page.select(`${qd} select[aria-label="User"]`, table.users[0].name);
  for (let i = 0; i < 40 && calls("/api/slow-log/cache").length <= cacheCallsBeforeUser; i++) await pause(50);
  assert.equal(calls("/api/live/slow-log").length, 2, "User change sends no read");
  assert.equal(await text(`${qd} .qd-dirty-line`), "Filters changed. Run to apply them.");
  assert.equal(await rowCount(), table.statements.length, "report stays on screen while filters changed");
  const userCacheCall = calls("/api/slow-log/cache").at(-1);
  assert.deepEqual(
    { action: userCacheCall.body.action, source: userCacheCall.body.source, quick: userCacheCall.body.quick, from: userCacheCall.body.from, to: userCacheCall.body.to },
    { action: "status", source: "table", quick: null, from: table.range.from, to: table.range.to },
    "cache status uses the resolved bounds the next Run will send (QD04)",
  );
  await page.waitForFunction((q) => /In the cache: Run answers at once\./.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);

  // Run shortcut must not intercept editable controls (Filter statements, selects)
  // or events already handled via defaultPrevented (QD03).
  for (const mod of ["Control", "Meta"]) {
    const inSearch = await pressShortcutIn(`${qd} input[aria-label="Filter statements"]`, mod);
    assert.equal(inSearch?.defaultPrevented, false, `${mod}+Enter in Filter statements is not prevented`);
    const inSelect = await pressShortcutIn(`${qd} select[aria-label="Rank by"]`, mod);
    assert.equal(inSelect?.defaultPrevented, false, `${mod}+Enter in Rank by select is not prevented`);
  }
  await page.focus(`${qd} button[data-action="run"]`);
  await page.evaluate(() => {
    window.__qdPrevent = (e) => { if (e.key === "Enter" && e.ctrlKey) e.preventDefault(); };
    document.addEventListener("keydown", window.__qdPrevent, { capture: true });
  });
  await page.keyboard.down("Control");
  await page.keyboard.press("Enter");
  await page.keyboard.up("Control");
  await page.evaluate(() => {
    document.removeEventListener("keydown", window.__qdPrevent, { capture: true });
    delete window.__qdPrevent;
  });
  await pause(120);
  assert.equal(calls("/api/live/slow-log").length, 2, "editable focus and defaultPrevented never trigger Run");

  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-dirty-line`), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, 3);
  assert.deepEqual({ ...calls("/api/live/slow-log")[2].body, connection: undefined }, {
    connection: undefined, order: "total", limit: 50,
    from: table.range.from, to: table.range.to, user: table.users[0].name, quick: null, cache: true, refresh: false,
  });
  await assertSummaryCacheLine(/From cache · read 10:27/, "table hit fixture");
  assert.equal(await text(`${qd} .qd-range-label`), resolvedLabel, "resolved quick label stays after non-range Run");

  // Changing Time range sends the new quick choice on Run (tested via shortcut too).
  await openRange();
  assert.match(await text(dialog), new RegExp(`Times are ${table.clock.label.replace(/[()+]/g, "\\$&")}`));
  await page.locator(`${dialog} button ::-p-text(Last 24 hours)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Last 24 hours", {}, qd);
  assert.equal(await text(`${qd} .qd-dirty-line`), "Filters changed. Run to apply them.");
  assert.equal(calls("/api/live/slow-log").length, 3, "range change sends no read");
  await page.keyboard.down("Control");
  await page.keyboard.press("Enter");
  await page.keyboard.up("Control");
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-dirty-line`), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, 4, "Ctrl+Enter runs the slow log read");
  assert.deepEqual({ ...calls("/api/live/slow-log")[3].body, connection: undefined }, {
    connection: undefined, order: "total", limit: 50, from: null, to: null, user: table.users[0].name, quick: "day", cache: true, refresh: false,
  });
  assert.match(await text(`${qd} .qd-range-label`), /^Last 24 hours · .+ to .+$/);

  // Read again sends refresh: true.
  await page.select(`${qd} select[aria-label="Rank by"]`, "avg");
  assert.equal(await text(`${qd} .qd-dirty-line`), "Filters changed. Run to apply them.");
  assert.equal(await text(`${qd} button[data-action="refresh"]`), "Read again");
  await page.click(`${qd} button[data-action="refresh"]`);
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-dirty-line`), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, 5);
  assert.equal(calls("/api/live/slow-log")[4].body.refresh, true);
  assert.equal(calls("/api/live/slow-log")[4].body.order, "avg");
  assert.equal(calls("/api/live/slow-log")[4].body.cache, true);

  // Unchecking cache hides cache text and sends cache: false on Run.
  await page.click(`${qd} .qd-cache-toggle input[type=checkbox]`);
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-cache-text`), {}, qd);
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null, "unchecked shows no Clear button");
  assert.equal(await text(`${qd} .qd-cache-bar`), "Build and read from cache");
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length < 6; i++) await pause(50);
  await page.waitForFunction((q) => !document.querySelector(`${q} .spinner`), {}, qd);
  assert.equal(calls("/api/live/slow-log")[5].body.cache, false);
  assert.doesNotMatch(await text(`${qd} .summary-line .summary-text`), /From cache|saved to the cache/);

  // Re-checking cache restores status; Run with cache enabled displays report.cache.line
  // visibly in the summary (including rebuilt and read sentences) and in the screenshots (QD07).
  await page.click(`${qd} .qd-cache-toggle input[type=checkbox]`);
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  nextTableOverride = (body) => ({
    ...table,
    order: body.order,
    limit: body.limit,
    range: { from: "2026-10-30 10:27:34.471884", to: "2026-10-31 10:27:34.471884", quick: "day", applied: true },
    cache: {
      ...table.cache,
      state: "rebuilt",
      line: "The slow log table was emptied or rotated. Read from the source and rebuilt the cache. Read at 10:27 local time.",
    },
  });
  const readsBeforeRebuilt = calls("/api/live/slow-log").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length <= readsBeforeRebuilt; i++) await pause(50);
  await assertSummaryCacheLine(
    /The slow log table was emptied or rotated\. Read from the source and rebuilt the cache\. Read at 10:27 local time\./,
    "table rebuilt sentence",
  );
  // Run a cached read so the loaded-table screenshots visibly show report.cache.line in the summary.
  const readsBeforeShotRun = calls("/api/live/slow-log").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length <= readsBeforeShotRun; i++) await pause(50);
  await assertSummaryCacheLine(/Read from the server at 10:27 · saved to the cache/, "table screenshot read");
  await shoot("table-list");

  // Inspector: latency from the report (no histogram read), who ran it, tables read.
  await h.select(`${qd} tbody tr[data-row-key]:first-child`);
  const inspector = await h.inspector();
  assert.match(inspector, /Latency/);
  const sharedSections = await page.$$eval("[data-statement-inspector] > .inspector-block > h4", (nodes) => nodes.map((n) => n.textContent.trim()));
  assert.deepEqual(sharedSections.slice(0, 6), ["Statement", "Latency", "Rows", "Flags", "Actions", "Source notes"]);
  assert.match(inspector, /Examined per execution/);
  assert.match(inspector, /Examined per row returned/);
  assert.match(inspector, /Run analysis/);
  assert.doesNotMatch(inspector, /Suggested index/, "slow logs have no P_S digest for index advice");
  assert.match(inspector, /Who ran it/);
  assert.match(inspector, /Sample \(the slowest call\)/);
  assert.match(inspector, /Fingerprint/);
  assert.ok(await page.$(".view-inspector .qd-hist svg"), "the histogram is drawn from the report");
  assert.equal(calls("/api/live/digest-histogram").length, 0, "no histogram read for a slow log");
  await shoot("table");
  await page.keyboard.press("Escape");

  // Clear sends action: "clear" and updates status; unavailable clear and off + nullable metrics render cleanly (QD06).
  nextCacheClearUnavailable = true;
  await page.click(`${qd} button[data-action="clear-cache"]`);
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-cache-bar`)?.dataset.cacheState === "unavailable", {}, qd);
  assert.match(await text(`${qd} .qd-cache-bar`), /The cache is unavailable\. Run reads the source\./);
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null, "unavailable status hides Clear");

  // Re-run to restore ready cache, then perform a normal Clear.
  const readsBeforeClear = calls("/api/live/slow-log").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length <= readsBeforeClear; i++) await pause(50);
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  const clearsBefore = calls("/api/slow-log/cache").filter((c) => c.body.action === "clear").length;
  await page.click(`${qd} button[data-action="clear-cache"]`);
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  const clearCalls = calls("/api/slow-log/cache").filter((c) => c.body.action === "clear");
  assert.equal(clearCalls.length, clearsBefore + 1);
  assert.equal(clearCalls.at(-1).body.source, "table");

  // Unsaved connection status "off", report cache state "off", and nullable optional metrics (QD06).
  nextCacheStatusOff = true;
  const nullableStmt = {
    ...table.statements[0],
    lock_time_ms: null,
    rows_sent: null,
    rows_examined: null,
    examined_per_sent: null,
    rows_affected: null,
    bytes_sent: null,
    tmp_tables: null,
    tmp_disk_tables: null,
    sort_merge_passes: null,
    select_scan: null,
    select_full_join: null,
    select_range_check: null,
    filesort: null,
    filesort_on_disk: null,
    errors: null,
    killed: null,
  };
  nextTableOverride = () => ({
    ...table,
    cache: { state: "off", read_at: null, coverage: [], rows: 0, line: "The cache needs a saved connection." },
    statements: [nullableStmt],
  });
  const readsBeforeOff = calls("/api/live/slow-log").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length <= readsBeforeOff; i++) await pause(50);
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-cache-bar`)?.dataset.cacheState === "off", {}, qd);
  assert.match(await text(`${qd} .qd-cache-bar`), /The cache needs a saved connection\./);
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null);
  await assertSummaryCacheLine(/The cache needs a saved connection\./, "table off state");
  assert.equal(await text(`${qd} tbody tr[data-row-key]:first-child td[data-col="ratio"]`), "—", "null rows_examined/rows_sent renders dash");
  await h.select(`${qd} tbody tr[data-row-key]:first-child`);
  await h.inspector();
  await page.keyboard.press("Escape");
  nextCacheStatusOff = false;

  // ---- Database-only change (QD02) and delayed cache status on connection switch (QD05).
  await chooseConnection(page, h.seeded.primary);
  await openRange();
  await page.locator(`${dialog} button ::-p-text(Last hour)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Last hour", {}, qd);
  await page.select(`${qd} select[aria-label="Rank by"]`, "total");
  await page.select(`${qd} select[aria-label="User"]`, "");
  const readsBeforePrimary = calls("/api/live/slow-log").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/live/slow-log").length <= readsBeforePrimary; i++) await pause(50);
  await assertSummaryCacheLine(/Read from the server at 10:27 · saved to the cache/, "Primary Last hour read");
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);

  // Edit only Primary's Default database on Home -> returns with no auto-read, dirty line,
  // updated cache hint, and Run reuses exact resolved bounds with quick: null (QD02 + QD04).
  const readsBeforeDb = calls("/api/live/slow-log").length;
  const cacheBeforeDb = calls("/api/slow-log/cache").length;
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector("#connections-table", { visible: true });
  await connectionAction(page, "Primary", "Edit");
  await page.waitForSelector('input[aria-label="Default database"]', { visible: true });
  await setInput('input[aria-label="Default database"]', "shop");
  await h.button("Save connection");
  await page.waitForFunction(() => /Connection "Primary" saved/.test(document.querySelector(".connections .notice")?.textContent || ""));
  await page.click('.main-nav button[data-place="digest"]');
  await page.waitForSelector(`${qd} .qd-dirty-line`);
  await pause(150);
  assert.equal(calls("/api/live/slow-log").length, readsBeforeDb, "Database-only change never triggers an automatic read (QD02)");
  assert.equal(await text(`${qd} .qd-dirty-line`), "Filters changed. Run to apply them.");
  for (let i = 0; i < 40 && calls("/api/slow-log/cache").length <= cacheBeforeDb; i++) await pause(50);
  const dbCacheCall = calls("/api/slow-log/cache").at(-1);
  assert.deepEqual(
    { action: dbCacheCall.body.action, source: dbCacheCall.body.source, quick: dbCacheCall.body.quick, from: dbCacheCall.body.from, to: dbCacheCall.body.to },
    { action: "status", source: "table", quick: null, from: table.range.from, to: table.range.to },
    "cache status refreshes with resolved bounds after Database-only change",
  );
  await page.waitForFunction((q) => /In the cache: Run answers at once\./.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-dirty-line`), {}, qd);
  assert.equal(calls("/api/live/slow-log").length, readsBeforeDb + 1);
  const dbRunBody = calls("/api/live/slow-log").at(-1).body;
  assert.equal(dbRunBody.connection.database, "shop", "Run sends the updated connection.database");
  assert.equal(dbRunBody.quick, null, "Database-only change reuses resolved bounds with quick: null");
  assert.equal(dbRunBody.from, table.range.from);
  assert.equal(dbRunBody.to, table.range.to);
  await assertSummaryCacheLine(/From cache · read 10:27/, "Database-only Run hit");

  // Delayed cache status on connection switch: Primary's ready coverage and Clear control
  // disappear immediately while Replica's status response is still in flight (QD05).
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  holdCacheStatus = true;
  await chooseConnection(page, h.seeded.replica);
  for (let i = 0; i < 40 && !heldCacheStatuses.some((x) => x.body.connection?.profile_id === h.seeded.replica); i++) await pause(50);
  assert.equal(await page.$(`${qd} .qd-cache-text`), null, "previous connection's cache line/coverage hidden during delayed status");
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null, "previous connection's Clear control hidden during delayed status");
  assert.equal(await page.$eval(`${qd} .qd-cache-bar`, (e) => e.dataset.cacheState), "idle");
  holdCacheStatus = false;
  heldCacheStatuses.splice(0).forEach(({ body, request }) => json(request, cacheStatusReply(body)));
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  await chooseConnection(page, h.seeded.primary);
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);

  // A failed Slow log table read never leaves Statement digests' rows on screen,
  // and a held table Run abandoned by returning to Statement digests never erases
  // the restored Statement digests view when its late reply arrives (QD01).
  await page.select(`${qd} select[aria-label="Source"]`, "pfs");
  await page.waitForFunction((q) => !/^mysql\.slow_log/.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || "x")
    && document.querySelectorAll(`${q} tbody tr[data-row-key]`).length > 0, {}, qd);
  assert.equal(await rowCount(), top.statements.length);
  await page.select(`${qd} select[aria-label="Source"]`, "table");
  assert.equal(await text(`${qd} .qd-range-label`), "Last hour", "switching back to table resets to Last hour");
  holdTableRead = true;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && !heldTableReads.length; i++) await pause(50);
  await page.waitForSelector(`${qd} button[data-action="stop"]`);
  const topReadsBeforePfsRestore = state.seen.length;
  await page.select(`${qd} select[aria-label="Source"]`, "pfs");
  await page.waitForFunction((q, n) => document.querySelectorAll(`${q} tbody tr[data-row-key]`).length === n, {}, qd, top.statements.length);
  assert.equal(state.seen.length, topReadsBeforePfsRestore, "returning to Statement digests restores its report without re-reading");
  holdTableRead = false;
  heldTableReads.splice(0).forEach(({ body, request }) => json(request, tableReply(body)));
  await pause(200);
  assert.equal(await rowCount(), top.statements.length, "late table response does not erase restored Statement digests view (QD01)");
  assert.doesNotMatch(await text(`${qd} .summary-line .summary-text`), /^mysql\.slow_log/);

  failTable = true;
  const tableReadsBeforeFail = calls("/api/live/slow-log").length;
  await page.select(`${qd} select[aria-label="Source"]`, "table");
  assert.equal(await text(`${qd} .qd-range-label`), "Last hour", "switching back to table resets to Last hour");
  assert.equal(calls("/api/live/slow-log").length, tableReadsBeforeFail, "switching to table does not read");
  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => /GRANT SELECT ON mysql\.slow_log/.test(document.querySelector(q)?.textContent || ""), {}, qd);
  assert.equal(await rowCount(), 0, "the Performance Schema statements are not shown as the table's");
  failTable = false;

  // ---- Slow log file: nothing reads on open, choose or filter change; Run/Stop and cache.
  const topBefore = state.seen.length;
  const cacheCallsBeforeFile = calls("/api/slow-log/cache").length;
  const digestTablesBeforeFile = calls("/api/live/digest-tables").length;
  assert.ok(digestTablesBeforeFile >= 1, "table source statements read their tables");
  await page.select(`${qd} select[aria-label="Source"]`, "file");
  await page.waitForSelector(`${qd} .qd-file-empty`);
  assert.match(await text(`${qd} .qd-file-empty`), /Open a slow query log/);
  assert.equal(await text(`${qd} .qd-range-label`), "Any time", "file source starts at Any time");
  assert.equal(await page.$eval(`${qd} button[aria-label="Time range"]`, (e) => e.disabled), true);
  assert.equal(await page.$eval(`${qd} button[data-action="run"]`, (e) => e.disabled), true);
  assert.equal(await page.$eval(`${qd} button[data-action="refresh"]`, (e) => e.disabled), true);
  assert.equal(await page.$eval(`${qd} .qd-cache-toggle input[type=checkbox]`, (e) => e.checked), true, "file cache checkbox on by default");
  assert.equal(calls("/api/slow-log/cache").length, cacheCallsBeforeFile, "no cache status call before a file is chosen");
  await shoot("file-empty");

  // A typed path that does not exist: the error under the field.
  // Ctrl+Enter / Meta+Enter in the empty path input must not be prevented by the Run shortcut (QD03).
  await h.button("Type a path instead");
  await page.waitForSelector(`${qd} .qd-path input`);
  assert.equal(await page.evaluate(() => document.activeElement?.closest(".qd-path") !== null), true);
  for (const mod of ["Control", "Meta"]) {
    const inPath = await pressShortcutIn(`${qd} .qd-path input`, mod);
    assert.equal(inPath?.defaultPrevented, false, `${mod}+Enter in path input is not prevented (QD03)`);
  }
  assert.equal(calls("/api/slow-log/read").length, 0);
  await page.type(`${qd} .qd-path input`, "/var/log/missing.log");
  await page.keyboard.press("Enter");
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-path .form-error`)?.textContent === "No file exists at /var/log/missing.log.", {}, qd);

  // Chooser cancelled, then file chosen: NO automatic read, status fetched, empty state prompts Run.
  await h.button("Choose file…");
  await page.waitForFunction((q) => /No file chosen\./.test(document.querySelector(`${q} .qd-file-line`)?.textContent || ""), {}, qd);
  chooseQueue.push({ status: 200, body: fileInfo });
  await h.button("Choose file…");
  await page.waitForFunction((q) => /Choose the range and filters, then Run\./.test(document.querySelector(`${q} .view-empty`)?.textContent || ""), {}, qd);
  await page.waitForFunction((q) => /Run reads db1-slow\.log/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  assert.equal(calls("/api/slow-log/read").length, 0, "choosing a file never reads");
  assert.equal(await page.$eval(`${qd} button[data-action="run"]`, (e) => e.disabled), false);
  const fileStatusCall = calls("/api/slow-log/cache").at(-1);
  assert.deepEqual(fileStatusCall.body, { action: "status", source: "file", file_id: "file-id-1" });
  // File quick ranges stay disabled before a report gives an anchor.
  await openRange();
  const fileQuickDisabled = await page.$$eval(`${dialog} .qd-range-quick button`, (bs) => bs.map((b) => b.disabled));
  assert.deepEqual(fileQuickDisabled, [false, true, true, true], "file quick ranges wait for a report anchor");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="Time range"]'));

  // Changing Rank by before Run sends no read.
  await page.select(`${qd} select[aria-label="Rank by"]`, "avg");
  await pause(150);
  assert.equal(calls("/api/slow-log/read").length, 0, "file Rank by change never reads");

  // Run with held file read: progress shows, Stop ends it and notifies /api/slow-log/stop.
  holdRead = true;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 60 && !heldReads.length; i++) await pause(50);
  assert.equal(heldReads.length, 1);
  const firstRead = calls("/api/slow-log/read")[0].body;
  assert.equal(firstRead.file_id, "file-id-1");
  assert.match(firstRead.progress_id, /^[0-9a-f]{24}$/);
  assert.deepEqual([firstRead.order, firstRead.limit, firstRead.from, firstRead.to, firstRead.user, firstRead.cache, firstRead.refresh],
    ["avg", 50, null, null, null, true, false]);
  assert.equal("quick" in firstRead, false, "file read does not send quick");
  await page.waitForSelector(`${qd} button[data-action="stop"]`);
  await page.waitForSelector(`${qd} .qd-file-progress progress`);
  assert.match(await text(`${qd} .qd-file-progress`), /35% · 4\.9 KiB of 14\.1 KiB/);
  assert.match(await text(`${qd} .view-status`), /Reading db1-slow\.log…/);
  await page.click(`${qd} button[data-action="stop"]`);
  for (let i = 0; i < 40 && !calls("/api/slow-log/stop").length; i++) await pause(50);
  assert.equal(calls("/api/slow-log/stop").length, 1);
  assert.equal(calls("/api/slow-log/stop")[0].body.progress_id, firstRead.progress_id);
  await page.waitForSelector(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => /Stopped reading the file/.test(document.querySelector(q)?.textContent || ""), {}, qd);
  holdRead = false;
  heldReads.splice(0).forEach(({ request }) => json(request, fileReport));
  await pause(150);

  // Run file read to completion.
  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => /^Slow log file: db1-slow\.log · /.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || ""), {}, qd);
  assert.equal(await rowCount(), fileReport.statements.length);
  await assertSummaryCacheLine(/Read from the file at 12:56 · saved to the cache/, "file read fixture");
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  assert.equal(state.seen.length, topBefore, "a file source sends nothing to the server");
  await shoot("file-list");

  // Inspector: no Tables section (no server), sample origin, latency histogram.
  await h.select(`${qd} tbody tr[data-row-key]:first-child`);
  const fileInspector = await h.inspector();
  assert.doesNotMatch(fileInspector, /Found in the statement text/);
  assert.match(fileInspector, /Sample \(the slowest call\)/);
  assert.match(await text(".view-inspector .qd-sample-meta"), /line \d/);
  assert.equal(await page.$eval('.view-inspector [title*="comes from a file"] button', (e) => e.disabled), false);
  assert.equal(calls("/api/live/digest-tables").length, digestTablesBeforeFile, "only the table source's statements read their tables");
  await shoot("file");
  await page.keyboard.press("Escape");

  // Text export names the file and its clock.
  await page.click(`${qd} button[aria-label="Export query digest"]`);
  await page.click('.export-menu-items button[data-format="text"]');
  await page.waitForSelector('dialog[open] pre[aria-label="text report"]');
  const exported = await text('dialog[open] pre[aria-label="text report"]');
  assert.match(exported, /^# Source: Slow log file: db1-slow\.log \(slow log file\)$/m);
  assert.match(exported, /^# Clock: Times are the server's local time, as the log writes them/m);
  assert.match(exported, /^# Fingerprint: [0-9a-f]{16}$/m);
  assert.doesNotMatch(exported, /^# Connection:/m, "a file is not a connection's report");
  await page.keyboard.press("Escape");

  // Today ends at the file's last entry; choosing Today does not read until Run.
  const fileReadsBeforeToday = calls("/api/slow-log/read").length;
  await openRange();
  assert.match(await text(dialog), /Server local time \(UTC\+05:30\)/);
  await page.locator(`${dialog} button ::-p-text(Today)`).click();
  await page.waitForFunction((q) => document.querySelector(`${q} .qd-range-label`)?.textContent === "Today", {}, qd);
  await pause(150);
  assert.equal(calls("/api/slow-log/read").length, fileReadsBeforeToday, "choosing Today on file does not read");
  assert.equal(await text(`${qd} .qd-dirty-line`), "Filters changed. Run to apply them.");
  await page.click(`${qd} button[data-action="run"]`);
  await page.waitForFunction((q) => !document.querySelector(`${q} .qd-dirty-line`), {}, qd);
  const today = calls("/api/slow-log/read").at(-1).body;
  assert.deepEqual([today.from, today.to], [`${fileReport.anchor.slice(0, 10)}T00:00:00`, fileReport.anchor.slice(0, 19).replace(" ", "T")]);
  await assertSummaryCacheLine(/From cache · read 12:56/, "file hit");

  // Read again on file sends refresh: true.
  const fileReadsBeforeRefresh = calls("/api/slow-log/read").length;
  await page.click(`${qd} button[data-action="refresh"]`);
  for (let i = 0; i < 40 && calls("/api/slow-log/read").length <= fileReadsBeforeRefresh; i++) await pause(50);
  await page.waitForFunction((q) => !document.querySelector(`${q} .spinner`), {}, qd);
  assert.equal(calls("/api/slow-log/read").at(-1).body.refresh, true);

  // Clear cache on file sends action: "clear", source: "file".
  await page.click(`${qd} button[data-action="clear-cache"]`);
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  const fileClear = calls("/api/slow-log/cache").filter((c) => c.body.action === "clear" && c.body.source === "file");
  assert.equal(fileClear.length, 1);
  assert.equal(fileClear[0].body.file_id, "file-id-1");

  // Uncheck cache on file: sends cache: false, kept independently from table.
  await page.click(`${qd} .qd-cache-toggle input[type=checkbox]`);
  const fileReadsBeforeUnchecked = calls("/api/slow-log/read").length;
  await page.click(`${qd} button[data-action="run"]`);
  for (let i = 0; i < 40 && calls("/api/slow-log/read").length <= fileReadsBeforeUnchecked; i++) await pause(50);
  await page.waitForFunction((q) => !document.querySelector(`${q} .spinner`), {}, qd);
  assert.equal(calls("/api/slow-log/read").at(-1).body.cache, false);
  await page.select(`${qd} select[aria-label="Source"]`, "table");
  assert.equal(await page.$eval(`${qd} .qd-cache-toggle input[type=checkbox]`, (e) => e.checked), true, "table keeps its own cache choice");
  await page.select(`${qd} select[aria-label="Source"]`, "file");
  assert.equal(await page.$eval(`${qd} .qd-cache-toggle input[type=checkbox]`, (e) => e.checked), false, "file keeps its own cache choice");

  // Delayed cache status when switching from a ready table cache to an already-chosen file (QD05).
  await page.click(`${qd} .qd-cache-toggle input[type=checkbox]`);
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);
  await page.select(`${qd} select[aria-label="Source"]`, "table");
  await page.waitForSelector(`${qd} button[data-action="clear-cache"]`);
  assert.match(await text(`${qd} .qd-cache-bar`), /83 rows/);
  holdCacheStatus = true;
  await page.select(`${qd} select[aria-label="Source"]`, "file");
  for (let i = 0; i < 40 && !heldCacheStatuses.some((x) => x.body.source === "file" && x.body.file_id === "file-id-1"); i++) await pause(50);
  assert.equal(await page.$(`${qd} .qd-cache-text`), null, "table cache coverage/row count hidden while file status loads (QD05)");
  assert.equal(await page.$(`${qd} button[data-action="clear-cache"]`), null, "table Clear button hidden while file status loads (QD05)");
  holdCacheStatus = false;
  heldCacheStatuses.splice(0).forEach(({ body, request }) => json(request, cacheStatusReply(body)));
  await page.waitForFunction((q) => /Cache: empty/.test(document.querySelector(`${q} .qd-cache-bar`)?.textContent || ""), {}, qd);

  // Statement digests: changing Rank by triggers a live read, never calls
  // /api/slow-log/cache, and a late reply never clears the file's inspector.
  const seenBefore = state.seen.length;
  const cacheCallsBeforePfsReturn = calls("/api/slow-log/cache").length;
  state.delay = 2500;
  await page.select(`${qd} select[aria-label="Source"]`, "pfs");
  await page.select(`${qd} select[aria-label="Rank by"]`, "locks");
  for (let i = 0; i < 60 && state.seen.length === seenBefore; i++) await pause(50);
  assert.equal(state.seen.length, seenBefore + 1, "Statement digests read on change");
  assert.equal(calls("/api/slow-log/cache").length, cacheCallsBeforePfsReturn, "returning to Statement digests sends no cache call");
  state.delay = 0;
  await page.select(`${qd} select[aria-label="Source"]`, "file");
  await page.waitForFunction((q) => /^Slow log file: /.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || ""), {}, qd);
  await h.select(`${qd} tbody tr[data-row-key]:first-child`);
  await h.inspector();
  await pause(3000);
  assert.ok(await page.$(".view-inspector"), "the late reply left the file's inspector open");
  assert.ok(await page.$(`${qd} tbody tr[data-row-key][aria-current="true"]`), "and its row selected");
  assert.deepEqual(errors, []);
  console.log("query-digest-slowlog: ok");
} finally {
  await h.close();
}
