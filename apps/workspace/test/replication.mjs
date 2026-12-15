import { chooseConnection, connectionOption, openRefreshMenu } from "./chrome-helpers.mjs";
// Replication view of the Server place (Workload, after Sessions): mocked
// /api/live/replication with replication-1.0 reports recorded live (MySQL
// 8.4.11 and MariaDB 11.4.13 replicas; fixtures written by ops-fixtures.py),
// the skip and skip loop endpoints answered from the same recordings, and the
// real Python server for the workspace session, saved connections and the
// audit trail. Covers: nothing read until Load, the channel table and the
// inspector, gates (no privilege, not a replica), the skip confirmation with
// the exact statements, Cancel and Escape recorded as declined, a changed or
// expired plan planned again before anything is sent, the skip result, the
// skip loop (none preselected, start, status, Stop from the view and from
// another view), "stopped when myflames restarted" after a reload, a change
// of the connection's type keeping the loop's Stop, greyed reports after a
// connection switch, MariaDB connections, and 390 px.
import assert from "node:assert/strict";
import path from "node:path";
import { assertPrivilege as assertPrivilegeState, privilegeAnswer, load, open, pause, useDefaultConnection } from "./perf-harness.mjs";

// Older live recordings predate receiver coverage and reviewed loop targets.
// Add explicitly synthetic coverage and target identity, keeping recorded SQL.
function receiverGuard(engine, enabled) {
  const instrument = engine === "mariadb" ? "stage/sql/Checking master version" : "stage/sql/Checking source version";
  return {
    receiver_guard: enabled ? "on" : "off",
    receiver_guard_reason: enabled ? null : "Receiver stage instrumentation is off.",
    receiver_guard_instrument: instrument,
    receiver_guard_note: enabled ? "Receiver reconnects are detected; a changed receiver epoch stops the loop." :
      `Receiver reconnects are not detected: enable ${instrument}, global_instrumentation and thread_instrumentation, and allow reads of the receiver stage counters. Performance Schema must be on. All other loop guards remain active.`,
  };
}
function withReceiverGuard(report, enabled) {
  const next = structuredClone(report);
  const guard = receiverGuard(report.engine, enabled);
  Object.assign(next, guard);
  for (const channel of next.channels) if (channel.skip_plan) {
    Object.assign(channel.skip_plan, guard);
    delete channel.skip_plan.review_token;
    delete channel.skip_plan.loop_review_token;
    channel.skip_plan.identity.server_identity ??= report.engine === "mariadb"
      ? { server_id: "1", hostname: "fixture-db", port: "3306" }
      : { server_uuid: "11111111-2222-3333-4444-555555555555" };
  }
  return next;
}

function reText(value) {
  return new RegExp(String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
}

function assertFailureInspector(textValue, failure) {
  assert.match(textValue, reText(`Error${failure.errno} at ${failure.timestamp}`));
  if (failure.worker_id !== null && failure.worker_id !== undefined) {
    assert.match(textValue, reText(`Worker${failure.worker_id}`));
  }
  if (failure.reason) assert.match(textValue, reText(`Reason${failure.reason}`));
  if (failure.table) assert.match(textValue, reText(`Table${failure.table}`));
}

// Retain the shared semantic/focus checks, then check the touch-visible feedback.
async function assertPrivilege(page, selector, state, need) {
  await assertPrivilegeState(page, selector, state, need);
  const feedback = await page.$eval(selector, (button, state) => {
    const wrapper = button.closest('.visible-privilege');
    const note = wrapper
      ? wrapper.querySelector(state === 'unknown' ? '.privilege-status-note' : '.account-sr')
      : button.closest('.sheet-actions')?.querySelector('.privilege-confirm-note');
    const visible = (element) => {
      if (!element) return false;
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return rect.width > 1 && rect.height > 1 && style.clipPath === 'none' && style.visibility !== 'hidden';
    };
    return { visible: visible(note), outside: !!note && !button.contains(note), text: note?.textContent || '',
      inlineUnknown: [...button.querySelectorAll('.privilege-unverified')].some(visible) };
  }, state);
  assert.equal(feedback.inlineUnknown, false, 'status never appears inside the action button');
  if (state === 'unknown' || state === 'denied') {
    assert.equal(feedback.visible, true, 'the gate has visible secondary text');
    assert.equal(feedback.outside, true, 'feedback sits beside or below the button');
    if (state === 'unknown') assert.equal(feedback.text, 'Unverified');
    else if (need) assert.ok(feedback.text.includes(need), feedback.text);
  }
}

const error = withReceiverGuard(await load("replication-mysql-8.4-gtid-error.json"), false);
const healthy = await load("replication-mysql-8.4-healthy.json");
const multi = await load("replication-mysql-8.4-multi-error.json");
const maria = withReceiverGuard(await load("replication-mariadb-11.4-error.json"), false);
// Recorded live: worker 1 failed with 1062, worker 2 then stopped with 3030 and the status reports the 3030.
const behind = await load("replication-mysql-8.4-mta-3030-error.json");
const source = await load("replication-mysql-8.4-source.json");
const denied = await load("replication-mysql-8.4-denied.json");
const skipped = await load("replication-mysql-8.4-skip.json");
const loopRunning = { ...await load("replication-loop-running.json"), ...receiverGuard("mysql", false) };
const loopStopped = await load("replication-loop-stopped.json");
const instruments = await load("instruments-mysql-8.4.json");
instruments.features.push({ key: "replication_receiver", label: "Replication: receiver reconnect guard", view: "replication",
  status: "off", explain: "Detect receiver reconnects during Skip until stopped.",
  missing: ["Receiver stage instrumentation is off"], optional_missing: [], rows: ["group:stage"] });

const STATUS = "/api/live/replication/skip-loop/status";
const START = "/api/live/replication/skip-loop/start";
const STOP = "/api/live/replication/skip-loop/stop";
const SKIP = "/api/live/replication/skip";
const LOOP_REVIEW = "/api/live/replication/skip-loop/review";
const SKIP_REVIEW = "/api/live/replication/skip/review";
const DECLINED = "/api/audit/declined";
/** The loops this myflames holds, by endpoint (host:port:user), like SkipLoopRegistry. */
const registry = new Map();
const endpoint = (c) => `${c?.host}:${c?.port}:${c?.user}`;
/** While true, loop status fails as if myflames were restarting. */
let restarting = false;
let loopReviewBody, skipReviewBody;
const h = await open("/api/live/replication", "replication", {
  [STATUS]: (body) =>
    restarting
      ? { status: 502, body: { error: "myflames is restarting." } }
      : { status: 200, body: { schema_version: "replication-skip-loop-1.0", loops: registry.get(endpoint(body.connection)) || [] } },
  [START]: (body) => {
    assert.ok(["on", "off"].includes(body.receiver_guard), "Start echoes the confirmed coverage mode");
    assert.equal(body.review_token, "review-loop", "Start passes the loop review token, not the single-skip token");
    assert.ok(body.expect?.server_identity, "Start carries the reviewed server identity");
    const { review_token, confirmed, ...details } = body;
    assert.deepEqual(details, loopReviewBody, "Start exactly echoes the on-demand review, including options and first failure");
    const running = { ...loopRunning, ...receiverGuard("mysql", body.receiver_guard === "on") };
    registry.set(endpoint(body.connection), [running]);
    return { status: 200, body: running, delay: 50 };
  },
  "/api/live/instruments": () => ({ status: 200, body: instruments }),
  [STOP]: (body) => {
    registry.set(endpoint(body.connection), [loopStopped]);
    return { status: 200, body: loopStopped };
  },
  [LOOP_REVIEW]: (body) => {
    loopReviewBody = structuredClone(body);
    assert.ok(body.first_failure && body.statements.length, "Review binds the displayed first failure and SQL");
    assert.ok(body.codes.length, "Review is requested only after choosing errors");
    return { status: 200, body: { review_token: "review-loop" } };
  },
  [SKIP_REVIEW]: (body) => {
    skipReviewBody = structuredClone(body);
    return { status: 200, body: { review_token: "review-skip" } };
  },
  [SKIP]: (body) => {
    const { review_token, confirmed, ...details } = body;
    assert.deepEqual(details, skipReviewBody, "Single skip also uses its on-demand review");
    assert.equal(review_token, "review-skip");
    return { status: 200, body: skipped, delay: 50 };
  },
  // Declined sheets reach the real audit endpoint of the isolated store.
  [DECLINED]: (body, request) => {
    void request.continue();
    return null;
  },
}, { fallback: { status: 200, body: denied } });
// The view reads once on its own at start-up (auto-load); later reads are queued per step.
const { page, state, texts } = h;
/** A channel row in the visible copy of the view (a hidden copy is retained). */
const waitRow = (name) => page.waitForFunction((v, key) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && e.querySelector(`[data-row-key="channel:${key}"]`)), {}, view, name);
// A new connection mounts the view again on its default Topology tab; the
// table-based checks below use Channels (Connections on MariaDB).
const channelsTab = () => page.evaluate(() => {
  const tab = [...document.querySelectorAll('[aria-label="Replication sub-tabs"] button')].find((b) => b.offsetParent && /^(Channels|Connections)/.test(b.textContent));
  if (tab) tab.click();
});
// The workspace retains a hidden copy of the view: read the visible match.
const text = (selector) => page.evaluate((q, v) => {
  if (q.startsWith(v)) {
    const all = [...document.querySelectorAll(v)];
    const live = all.find((e) => e.offsetParent) || all[0];
    const rest = q.slice(v.length).trim();
    return (rest ? live.querySelector(rest) : live).textContent;
  }
  return document.querySelector(q).textContent;
}, selector, view);
state.fallback = null;
state.seen.length = 0;
const view = '.server-view[data-view="replication"]';
const sheet = "dialog.ops-confirm[open]";
const confirmButton = `${sheet} .sheet-actions button:last-of-type`;
const cancelButton = `${sheet} .sheet-actions button:first-child`;
const row = (name) => `${view} [data-row-key="channel:${name}"]`;
const calls = (p) => state.other.filter((o) => o.path === p);
async function settle(p, n, message) {
  for (let i = 0; i < 100 && calls(p).length < n; i++) await pause(50);
  assert.equal(calls(p).length, n, message || `${p} called ${n} times`);
}
const audit = () =>
  page.evaluate(async () => {
    const token = (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token;
    const response = await fetch("/api/audit/list", {
      method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": token }, body: "{}",
    });
    return (await response.json()).records;
  });
/** The audit records once at least *n* exist (a declined sheet is recorded in the background). */
async function recorded(n) {
  let records = [];
  for (let i = 0; i < 100 && records.length < n; i++) {
    records = await audit();
    if (records.length < n) await pause(50);
  }
  assert.ok(records.length >= n, `${n} audit records`);
  return records;
}
const api = (route, body) =>
  page.evaluate(async (r, b) => {
    const token = (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token;
    const response = await fetch(r, { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": token }, body: JSON.stringify(b) });
    return response.json();
  }, route, body);
const action = (label) => page.locator(`.view-inspector button ::-p-text(${label})`);
const actionDisabled = (label) =>
  page.$$eval(".view-inspector .inspector-actions button, .view-inspector button", (els, l) => els.find((e) => e.textContent.startsWith(l))?.matches(":disabled, [aria-disabled=true]"), label);
const script = (statements) => statements.map((s) => `/*myflames:replication-skip*/ ${s}`).join(";\n") + ";";
async function openSheet(label) {
  const reads = state.seen.length;
  await action(label).click();
  await page.waitForSelector(sheet);
  assert.equal(state.seen.length, reads + 1, "the failure is read again before the sheet opens");
}
async function closedSheet() {
  await page.waitForFunction(() => !document.querySelector("dialog.ops-confirm"));
}
/** The report with the failing transaction moved on to another GTID (someone skipped it). */
function movedOn(report, n) {
  const next = structuredClone(report);
  const swap = (text) => (typeof text === "string" ? text.replaceAll("306a:13", `306a:${n}`) : text);
  const channel = next.channels[0];
  channel.failing_gtid = swap(channel.failing_gtid);
  channel.skip_plan.identity.gtid = swap(channel.skip_plan.identity.gtid);
  channel.skip_plan.statements = channel.skip_plan.statements.map(swap);
  channel.skip_plan.skip.gtid = swap(channel.skip_plan.skip.gtid);
  return next;
}

try {
  // A saved Development connection to switch to later (the page starts on the unsaved default).
  const replica = await api("/api/profiles/save", {
    value: { name: "Replica", host: "replica.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "development" },
  });
  await api("/api/profiles/save", {
    value: { name: "Archive", host: "archive.test", port: 3307, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "" },
  });
  state.queue.push({ status: 200, body: denied });
  await page.reload({ waitUntil: "networkidle0" });
  // Replication sits in its own top-level place in the main navigation.
  await page.waitForSelector('.main-nav button[data-place="replication"]');
  // A view that is not on screen reads nothing at startup (ViewOnScreenContext, viewOnScreen.ts).
  await pause(500);
  assert.equal(state.seen.length, 0, "Replication reads nothing while its place is not on screen");
  // The reload returned the untouched default form: Use it on Home, as a person
  // does, so the connection's privileges are read (the focus refreshes below).
  await useDefaultConnection(page);
  // Opening the view reads once (auto-load); the first answer is the denied one.
  await h.view("replication");
  // The Topology tab is the default; the table-based checks below use Channels.
  // Section names are short and sentence case.
  assert.deepEqual(await page.$$eval('[aria-label="Replication sub-tabs"] button', (els) => els.filter((e) => e.offsetParent).map((e) => e.textContent)),
    ["Topology", "Channels", "Lag", "GTID", "Recovery"]);
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Channels)').click();
  // No privilege: one sentence from the server, no table, no loop status.
  await page.waitForSelector(`${view} .gate`);
  assert.equal(state.seen.length, 1, "one read when the view opens");
  assert.match(await text(`${view} .gate`), /REPLICATION CLIENT or SUPER/);
  assert.match(await text(`${view} .summary-line`), /Replication status not available/);
  assert.match(await h.popover("About Replication"), /Audit log/);
  // Not readable: the one Unknown state, in the sidebar too, with the reason.
  assert.match(await text('.main-nav button[data-place="replication"]'), /Unknown, replication status not readable/);
  state.queue.push({ status: 200, body: source });
  await h.refresh();
  // Not a replica is a calm state of its own, never Unknown: no gate, no
  // status pill, no sub-tabs, and the sidebar item looks disabled (still
  // focusable) with its tooltip.
  await page.waitForFunction((v) => /Not a replica/.test(document.querySelector(`${v} .view-empty`)?.textContent || ""), {}, view);
  assert.match(await text(`${view} .view-empty`), /SHOW REPLICA STATUS returned no channel/);
  assert.equal(await page.$(`${view} .gate`), null, "not a replica is not a prerequisite gate");
  // The summary names the server; the empty state below says what this means.
  assert.match(await text(`${view} .summary-line`), /^Not a replica · MySQL 8\.4\.\d+/);
  assert.equal(await page.$(`${view} .summary-line .status-indicator`), null, "no status pill for not a replica");
  assert.equal(await page.$('[aria-label="Replication sub-tabs"]'), null, "no sub-tabs without a channel");
  assert.equal(await page.$(`${view} .view-empty button`), null, "a server outside a cluster is offered nothing");
  const replicationItem = '.main-nav button[data-place="replication"]';
  await page.waitForSelector(`${replicationItem}.is-muted`);
  assert.equal(await page.$eval(replicationItem, (e) => e.title), "This connection is not a replica");
  assert.equal(await page.$(`${replicationItem} .status-dot, ${replicationItem} .count-badge`), null, "no Unknown marker");
  assert.equal(await page.$eval(replicationItem, (e) => e.disabled || e.tabIndex < 0), false, "still focusable");
  assert.equal(calls(STATUS).length, 0);
  // A Group Replication member: its group's channels are not asynchronous
  // replication (the backend names them apart), so it is not a replica
  // either, and the place points to Cluster.
  state.queue.push({ status: 200, body: { ...source, group_replication_channels: ["group_replication_applier"], cluster_hint: "group_replication",
    message: "This server is not a replica: SHOW REPLICA STATUS returned no asynchronous channel. Its group_replication_applier channel belongs to Group Replication: Cluster (myflames cluster) shows the group." } });
  await h.refresh();
  await page.waitForFunction((v) => /group_replication_applier/.test(document.querySelector(`${v} .view-empty`)?.textContent || ""), {}, view);
  assert.match(await text(`${view} .view-empty`), /^Not a replica.*no asynchronous channel/s);
  assert.equal(await text(`${view} .view-empty button`), "Open in Topology");
  assert.ok(await page.$(`${replicationItem}.is-muted`), "a group member is not a replica in the sidebar");
  // Open in Topology goes to Topology on its Cluster tab (the Cluster place moved there) (its read is refused by this suite's mock).
  await page.click(`${view} .view-empty button`);
  await page.waitForSelector('.main-nav button[data-place="topology"][aria-current=page]');
  await page.waitForSelector('.server-view[data-view="cluster"]', { visible: true });
  await h.view("replication");
  await page.waitForSelector(`${view} .view-empty`, { visible: true });

  // The recorded duplicate key failure on the default channel.
  state.fallback = { status: 200, body: error };
  await h.refresh();
  await waitRow("");
  await h.idle(view);
  assert.equal(await text(`${view} .summary-text`), "MySQL 8.4.11 · 1 channel · 1 failed · lag unknown");
  const cells = await page.$eval(row(""), (e) => [...e.querySelectorAll("td")].map((td) => td.textContent));
  assert.deepEqual(cells.slice(0, 7), ["(default)", "Problem", "mf-repl-g-src:3306", "Yes", "No", "Unknown", "1062"]);
  await page.waitForSelector('.main-nav button[data-place="replication"] .count-badge');
  assert.equal(await text('.main-nav button[data-place="replication"] .count-badge'), "1");
  await settle(STATUS, 1, "loop status is read once the replica is shown");
  await pause(2500);
  assert.equal(calls(STATUS).length, 1, "no polling while no loop runs");

  // Topology: failed and stopped links remain still, with explicit state labels.
  const topology = ".replication-topology-container";
  const tab = (label) => page.evaluate((l) => {
    [...document.querySelectorAll('[aria-label="Replication sub-tabs"] button')].find((b) => b.offsetParent && b.textContent.startsWith(l)).click();
  }, label);
  const infinite = () => page.evaluate((q) => {
    const root = [...document.querySelectorAll(q)].find((e) => e.offsetParent);
    return document.getAnimations().filter((a) => a.effect?.getComputedTiming().iterations === Infinity && root.contains(a.effect.target)).length;
  }, topology);
  await tab("Topology");
  await page.waitForFunction((q) => [...document.querySelectorAll(q)].some((e) => e.offsetParent && e.querySelector(".topology-link")), {}, topology);
  const label = () => page.evaluate((q) => {
    const root = [...document.querySelectorAll(q)].find((e) => e.offsetParent);
    const link = root.querySelector(".topology-link");
    const box = link.querySelector(".topology-link-state").getBoundingClientRect();
    return { text: link.querySelector(".topology-link-state").textContent, cls: link.className, visible: box.width > 0 && box.height > 0 };
  }, topology);
  const failing = await label();
  assert.equal(failing.text, "Error 1062", "the error state shows a visible text label");
  assert.ok(failing.visible && failing.cls.includes("is-error"));
  assert.equal(await infinite(), 0, "no endless animation while a channel has an error");
  assert.equal(await page.evaluate((q) => [...document.querySelectorAll(q)].find((e) => e.offsetParent).querySelectorAll(".topology-server-glyph").length, topology), 2, "source and replica have server glyphs");
  assert.equal(await page.evaluate((q) => [...document.querySelectorAll(q)].find((e) => e.offsetParent).querySelectorAll(".topology-presentation-controls").length, topology), 0, "motion has no presentation controls");
  // A stopped thread without an error: dashed line, the stopped thread named.
  const stopped = structuredClone(error);
  stopped.channels[0].sql.error = { ...stopped.channels[0].sql.error, errno: 0, message: null };
  stopped.channels[0].io.running = "No";
  stopped.channels[0].sql.running = "Yes";
  state.queue.push({ status: 200, body: stopped });
  await h.refresh();
  await page.waitForFunction((q) => [...document.querySelectorAll(q)].some((e) => e.offsetParent && /IO thread stopped/.test(e.textContent)), {}, topology);
  const idle = await label();
  assert.ok(idle.cls.includes("is-stopped") && idle.visible, "stopped thread drawn as a dashed connector with its label");
  assert.equal(await page.evaluate((q) => getComputedStyle([...document.querySelectorAll(q)].find((e) => e.offsetParent).querySelector(".topology-link.is-stopped .topology-line")).borderTopStyle, topology), "dashed");
  assert.equal(await infinite(), 0, "no endless animation while a thread is stopped");
  await tab("Channels");
  state.queue.push({ status: 200, body: error });
  await h.refresh();
  await waitRow("");

  // The inspector: threads, the error once, lag signals and positions in words.
  await h.select(row(""));
  assert.equal(await page.$eval(".view-inspector", (e) => e.classList.contains("is-detail")), false, "right-pane inspector at 1440 px");
  assert.equal(await page.$eval(row(""), (e) => !!e.offsetParent && e.classList.contains("is-selected")), true, "channel list stays mounted with row selected");
  assert.ok(await page.$(".view-inspector code.ops-gtid"), "GTID sets render in monospace code.ops-gtid");
  const inspector = await h.inspector();
  assert.match(inspector, /\(default\)Problem/);
  assert.match(inspector, /SQL threadNo/);
  assertFailureInspector(inspector, error.channels[0].failure);
  assert.match(inspector, /Tableshop\.t/);
  assert.match(inspector, /Failing GTID7256d98a-c8b1-11f1-be59-aa9276ea306a:13/);
  assert.match(inspector, /Heartbeat interval30 s/);
  assert.match(inspector, /Executed GTID set/);
  const shown = await page.$eval(".view-inspector", (e) => e.innerText);
  assert.equal((shown.match(/Worker 1 failed executing transaction/g) || []).length, 1, "the error text is shown once");
  assert.equal(await actionDisabled("Skip this transaction"), false);
  assert.equal(await actionDisabled("Skip until stopped"), false);

  // Skip this transaction: the exact statements, Cancel focused first.
  const plan = error.channels[0].skip_plan;
  await openSheet("Skip this transaction");
  assert.equal(await text(`${sheet} .eyebrow`), "SKIP TRANSACTION");
  assert.equal(await text(`${sheet} h2`), "Skip the failed transaction on the default channel?");
  assert.equal(await text(`${sheet} .ops-commands code`), script(plan.statements));
  assert.match(await text(`${sheet} .ops-drift`), /missing on the replica/);
  assert.equal(await page.$(`${sheet} .ops-receiver-guard`), null, "single skip has no loop coverage note");
  assert.equal(await page.evaluate(() => document.activeElement?.textContent), "Cancel");
  // Escape sends nothing and is recorded as declined, with the statements shown.
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, 1);
  const declined = calls(DECLINED)[0].body;
  assert.equal(declined.operation, "replication_skip");
  assert.deepEqual(declined.statements, plan.statements.map((s) => `/*myflames:replication-skip*/ ${s}`));
  assert.equal(declined.target.gtid, plan.identity.gtid);
  const records = await recorded(1);
  assert.deepEqual([records[0].status, records[0].operation], ["declined", "replication_skip"]);
  // Cancel too.
  await openSheet("Skip this transaction");
  await page.click(cancelButton);
  await closedSheet();
  await settle(DECLINED, 2);
  assert.deepEqual(calls(DECLINED)[1].body.statements, declined.statements);
  assert.equal(calls(SKIP).length, 0, "nothing was sent");

  // A plan that changed between the sheet and the click is shown again; nothing is sent.
  const moved = movedOn(error, 14);
  await openSheet("Skip this transaction");
  state.queue.push({ status: 200, body: moved });
  await page.click(confirmButton);
  await page.waitForSelector(`${sheet} .ops-notice`);
  assert.match(await text(`${sheet} .ops-notice`), /plan was refreshed.*Nothing was sent\./);
  assert.match(await text(`${sheet} .ops-commands code`), /306a:14'/);
  assert.equal(calls(SKIP).length, 0);
  // Confirming the refreshed plan sends it, then reads the replica again.
  state.fallback = { status: 200, body: moved };
  state.queue.push({ status: 200, body: moved }, { status: 200, body: healthy });
  await page.click(confirmButton);
  await settle(SKIP, 1);
  const sent = calls(SKIP)[0].body;
  assert.equal(sent.channel, "");
  assert.equal(sent.confirmed, true);
  assert.equal(sent.review_token, "review-skip");
  assert.deepEqual(sent.expect, moved.channels[0].skip_plan.identity);
  assert.deepEqual(sent.statements, moved.channels[0].skip_plan.statements);
  assert.equal(sent.connection.host, "127.0.0.1");
  assert.equal("password" in sent.connection ? typeof sent.connection.password : "string", "string");
  await closedSheet();
  await page.waitForSelector(`${view} .ops-result[data-status=skipped]`);
  const result = await text(`${view} .ops-result`);
  assert.match(result, /^Skipped/);
  assert.match(result, /Skipped transaction 7256d98a-c8b1-11f1-be59-aa9276ea306a:13/);
  assert.match(result, /moved past the skipped transaction/);
  await page.waitForFunction((r) => /OK/.test(document.querySelector(r)?.textContent || ""), {}, row(""));
  assert.equal(await page.$('.main-nav button[data-place="replication"] .count-badge'), null, "the badge follows the new report");

  // An expired plan (older than a minute) is read and shown again before anything is sent.
  state.fallback = { status: 200, body: error };
  await h.refresh();
  await page.waitForFunction((r) => /Problem/.test(document.querySelector(r)?.textContent || ""), {}, row(""));
  await h.select(row(""));
  await openSheet("Skip this transaction");
  await page.evaluate(() => {
    const real = Date.now.bind(Date);
    window.__realNow = real;
    Date.now = () => real() + 61_000;
  });
  await page.click(confirmButton);
  await page.waitForSelector(`${sheet} .ops-notice`);
  assert.equal(calls(SKIP).length, 1, "an expired plan sends nothing");
  await page.evaluate(() => { Date.now = window.__realNow; });
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, 3);

  // Skip until stopped: no error code is chosen for you; a cap is required.
  const statusBefore = calls(STATUS).length;
  const reviewsBefore = calls(LOOP_REVIEW).length;
  await openSheet("Skip until stopped");
  assert.equal(calls(LOOP_REVIEW).length, reviewsBefore, "opening a sheet issues no token");
  assert.equal(await text(`${sheet} .eyebrow`), "SKIP UNTIL STOPPED");
  assert.equal((await text(`${sheet} .ops-receiver-guard`)).replace(/\s+/g, " ").trim(), `${plan.receiver_guard_note} How to turn it on`);
  assert.equal(await page.$eval(`${sheet} .ops-drift + .ops-receiver-guard`, e => !!e), true, "coverage immediately follows the drift warning");
  assert.ok(await page.$(`${sheet} [data-instruments-row="feature:replication_receiver"]`));
  const boxes = await page.$$eval(`${sheet} .ops-loop-options input[type=checkbox]`, (els) => els.map((e) => [e.closest("label").textContent, e.checked]));
  assert.deepEqual(boxes, [["1062 Duplicate key", false], ["1032 Row not found", false], ["1452 Foreign key child row", false]]);
  assert.equal(await page.$eval(confirmButton, (e) => e.disabled), true, "Start waits for a chosen error");
  await page.click(`${sheet} .ops-loop-options label:first-of-type input`);
  assert.equal(await page.$eval(confirmButton, (e) => e.disabled), false);
  const skipsField = `${sheet} .ops-loop-options label:nth-of-type(4) input`;
  await page.click(skipsField, { count: 3 });
  await page.keyboard.press("Backspace");
  assert.equal(await page.$eval(confirmButton, (e) => e.disabled), true, "the cap is required");
  await page.type(skipsField, "2");
  assert.equal(calls(LOOP_REVIEW).length, reviewsBefore, "changing options issues no token");
  await page.click(confirmButton);
  await settle(START, 1);
  const startBody = calls(START)[0].body;
  assert.deepEqual([startBody.channel, startBody.codes, startBody.max_skips, startBody.max_minutes, startBody.confirmed], ["", [1062], 2, 10, true]);
  assert.equal(startBody.receiver_guard, "off");
  assert.deepEqual(startBody.expect, { engine: plan.engine, server_identity: plan.identity.server_identity });
  assert.equal(startBody.review_token, "review-loop");
  assert.equal(calls(LOOP_REVIEW).length, reviewsBefore + 1, "Confirm requests one token for the selected policy");
  assert.deepEqual(startBody.first_failure, plan.identity);
  assert.deepEqual(startBody.statements, plan.statements);
  await closedSheet();
  await page.waitForSelector(`${view} .ops-loop[data-loop=running]`);
  assert.match(loopRunning.message, /^Skipping 1062 on channel '': 1 skipped since \d\d:\d\d UTC\.$/);
  assert.ok((await text(`${view} .ops-loop`)).startsWith(loopRunning.message), "the loop's own message");
  assert.match(await text(`${view} .ops-loop`), /Last skip: 7256d98a-c8b1-11f1-be59-aa9276ea306a:16/);
  assert.match(await text(`${view} .ops-loop`), /Reconnect detection off/);
  // Status is read while it runs; a running loop holds the channel's skip actions.
  await settle(STATUS, statusBefore + 2, "loop status is read while the loop runs");
  assert.equal(await actionDisabled("Skip this transaction"), true);
  assert.equal(await actionDisabled("Skip until stopped"), true);
  // The workspace remembers only that a loop was running.
  const saved = await h.savedSlow((s) => s.replication_loop_active === true);
  assert.equal(JSON.stringify(saved.state).includes(loopRunning.job_id), false, "no loop id in the session");

  // Losing skip privileges never takes away Stop for an authorized loop.
  await h.setPrivileges({ skip_gtid: privilegeAnswer("denied", "REPLICATION_SLAVE_ADMIN") });
  assert.equal(await page.$eval(`${view} .ops-loop button`, e => e.disabled || e.getAttribute("aria-disabled") === "true"), false);
  // From another view the loop stays visible with its Stop.
  await h.view("health");
  await page.waitForSelector(".server-content > .ops-loop[data-loop=running]");
  assert.match(await text(".server-content > .ops-loop"), /Reconnect detection off/);
  await page.locator(".server-content > .ops-loop button ::-p-text(Stop)").click();
  await settle(STOP, 1);
  assert.equal(calls(STOP)[0].body.job_id, loopRunning.job_id);
  await h.setPrivileges({});
  await page.waitForFunction(() => !document.querySelector(".server-content > .ops-loop"));
  await h.view("replication");
  await page.waitForSelector(`${view} .ops-loop[data-loop=stopped]`);
  assert.match(await text(`${view} .ops-loop`), /Reached the maximum number of skips\. Skipped 2/);
  assert.equal(await page.$(`${view} .ops-loop button`), null, "a stopped loop has no Stop");
  await h.savedSlow((s) => s.replication_loop_active !== true);

  // A loop running when the workspace was saved, and myflames restarted: the
  // registry is empty, nothing starts, and the view says so before any read.
  registry.clear();
  state.fallback = { status: 200, body: withReceiverGuard(error, true) };
  await h.select(row(""));
  await openSheet("Skip until stopped");
  assert.equal(await text(`${sheet} .ops-receiver-guard`), "Stops if a receiver reconnects.");
  assert.equal(await page.$(`${sheet} [data-instruments-row]`), null);
  await page.click(`${sheet} .ops-loop-options label:first-of-type input`);
  // A fresh read losing coverage must preserve the reviewed "on" requirement.
  state.queue.push({ status: 200, body: error });
  await page.click(confirmButton);
  await settle(START, 2);
  assert.equal(calls(START)[1].body.receiver_guard, "on");
  await closedSheet();
  assert.doesNotMatch(await text(`${view} .ops-loop`), /Reconnect detection off/);
  state.fallback = { status: 200, body: error };
  await h.savedSlow((s) => s.replication_loop_active === true);
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  // myflames restarts: status fails meanwhile, then answers with an empty registry.
  restarting = true;
  registry.clear();
  await pause(2500);
  await h.savedSlow((s) => s.replication_loop_active === true);
  restarting = false;
  const reads = state.seen.length;
  await page.reload({ waitUntil: "networkidle0" });
  await h.server();
  await page.waitForSelector(`${view} .ops-note`);
  assert.equal(await text(`${view} .ops-note`), "Stopped when myflames restarted. Skip loops never resume from a restored workspace.");
  // The view reads once on its own when it opens; no skip is sent.
  await h.view("replication");
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Channels)').click();
  await waitRow("");
  assert.equal(state.seen.length, reads + 1, "one automatic read, nothing more");
  assert.equal(calls(START).length, 2, "a restored workspace never starts a loop");
  await h.savedSlow((s) => s.replication_loop_active !== true);

  // S12 variant: a running loop on a typed (unsaved) connection stays named
  // in a note ("not in a connection group") when switching to another server,
  // with no action buttons and without saving the flag onto the other server.
  const unsavedEp = endpoint(calls(STATUS).at(-1).body.connection);
  registry.set(unsavedEp, [{ ...loopRunning, job_id: "job-unsaved-out" }]);
  await page.reload({ waitUntil: "networkidle0" });
  await h.view("replication");
  await page.waitForSelector(`${view} .ops-loop[data-loop=running]`, { visible: true });
  const archiveSwitchOpt = await connectionOption(page, "Archive");
  await chooseConnection(page, archiveSwitchOpt);
  await page.waitForFunction(() => /archive\.test/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.waitForSelector(`${view} .ops-note`, { visible: true });
  const unsavedNote = (await text(`${view} .ops-note`)).trim();
  assert.match(unsavedNote, /which is not in a topology\. Switch back to .* to check or stop it\./,
    "unsaved out-of-scope loop shows 'not in a topology' note");
  assert.doesNotMatch(unsavedNote, /no longer/, "unsaved connection never says 'no longer'");
  assert.equal(await page.$$eval(`${view} .ops-note button, ${view} .ops-note a`, (els) => els.length), 0,
    "unsaved out-of-scope note has no buttons or links");
  await h.savedSlow((s) => s.replication_loop_active !== true);
  registry.clear();
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  await page.reload({ waitUntil: "networkidle0" });
  await h.view("replication");
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Channels)').click();

  // A loop keeps its Stop after the connection's type changes (same endpoint),
  // persists its member profile id with replication_loop_active, and survives
  // View > Reload when the registry still holds it running.
  const replicaOption = await connectionOption(page, "Replica");
  await chooseConnection(page, replicaOption);
  await page.waitForFunction(() => /replica\.test/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  assert.equal(await page.$(`${view} .ops-note`), null, "the restarted note belongs only to the saved loop's key");
  await h.refresh();
  await waitRow("");
  await h.select(row(""));
  await openSheet("Skip until stopped");
  await page.click(`${sheet} .ops-loop-options label:first-of-type input`);
  await page.click(confirmButton);
  await settle(START, 3);
  assert.equal(calls(START)[2].body.connection.type, "development");
  await page.waitForSelector(`${view} .ops-loop[data-loop=running]`);
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    s.replication_loop_member === replica.id &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes(replica.id));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector(`${view} .ops-loop[data-loop=running]`, { visible: true });
  assert.equal(await page.$(`${view} .ops-note`), null, "View > Reload with a running registry shows no restart note");
  await h.refresh();
  await channelsTab();
  await waitRow("");
  await api("/api/profiles/save", {
    id: replica.id,
    value: { name: "Replica", host: "replica.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "production" },
  });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.waitForSelector('.window-statusbar [data-status="safety"].is-production');
  // The report is from the earlier key: greyed until refreshed; the loop is read again and stays stoppable.
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  await page.waitForSelector(`${view} .ops-loop[data-loop=running] button`);
  const stops = calls(STOP).length;
  await page.$$eval(`${view} .ops-loop button`, (bs) => bs.find((b) => b.offsetParent && b.textContent === "Stop").click());
  await settle(STOP, stops + 1);
  assert.equal(calls(STOP).at(-1).body.connection.type, "production");
  await page.waitForSelector(`${view} .ops-loop[data-loop=stopped]`);
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_member && !s.replication_loop_members);

  // Another connection: the report stays greyed with every skip action off.
  await h.refresh();
  await channelsTab();
  await page.waitForFunction((v) => ![...document.querySelectorAll(v)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  const archiveOption = await connectionOption(page, "Archive");
  await chooseConnection(page, archiveOption);
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  assert.equal(await page.$(`${view} .ops-loop`), null, "the Replica loops are not shown for Archive");
  assert.match(await text(`${view} .other-connection`), /From .*refresh to load this server/);
  await h.select(row(""));
  assert.equal(await actionDisabled("Skip this transaction"), true);
  assert.equal(await actionDisabled("Skip until stopped"), true);
  assert.equal(await page.$('.main-nav button[data-place="replication"] .count-badge, .main-nav button[data-place="replication"] .status-dot'), null, "no badge from another connection");

  // Server's Refresh all reads replication once and the Replication place
  // shows that answer (it is one report, not one per place): back on
  // Replication nothing is greyed and nothing is read again.
  const beforeAll = state.seen.length;
  await h.server();
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /views? refreshed|refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""));
  assert.equal(state.seen.length, beforeAll + 1, "Refresh all sends one replication read");
  await h.view("replication");
  await channelsTab();
  await page.waitForFunction((v) => ![...document.querySelectorAll(v)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  await pause(300);
  assert.equal(state.seen.length, beforeAll + 1, "opening Replication after Refresh all reads nothing more");

  // Synthetic measured durations supplement the live recordings without changing them.
  // Fractional precision, numeric sorting and caveats survive the readable labels.
  const durations = structuredClone(healthy);
  durations.summary.lag_max_s = 252.1256;
  durations.channels[0].lag_s = 252.1256;
  durations.channels[1].lag_s = 36;
  Object.assign(durations.channels[0].sql, { delay_s: 14700.25, remaining_delay_s: 60.75 });
  durations.channels[0].lag_notes = ["Clock changes can skew lag."];
  durations.channels[0].lag_signals = {
    heartbeat_interval_s: 30.1256, heartbeat_age_s: 252.75,
    last_queued_age_s: 14700.25, receiver_idle_s: 1598400.5,
    heartbeats_received: 12, optional_age_s: null, receiver_connected: true,
  };
  state.queue.push({ status: 200, body: durations });
  await h.refresh();
  await channelsTab();
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && /max lag 4 min 12 s$/.test(e.querySelector('.summary-text')?.textContent || "")), {}, view);
  assert.match(await text(`${view} .summary-text`), /max lag 4 min 12 s$/);
  const visible = (selector) => page.evaluate((v, q) => {
    const live = [...document.querySelectorAll(v)].find((e) => e.offsetParent);
    return [...live.querySelectorAll(q)].map((e) => [e.textContent.trim(), e.getAttribute("title"), e.getAttribute("aria-label")]);
  }, view, selector);
  assert.deepEqual(await visible('th[data-col=lag] .th-label'), [["Lag", null, null]]);
  assert.deepEqual(await visible('[data-row-key="channel:"] td[data-col=lag] abbr'),
    [["4 min 12 s", "252.1256 seconds Clock changes can skew lag.", "252.1256 seconds Clock changes can skew lag."]]);
  // A lexical sort would put "36 s" after "4 min 12 s".
  await page.evaluate((v) => [...document.querySelectorAll(v)].find((e) => e.offsetParent).querySelector('th[data-col=lag] .sort-button').click(), view);
  const ascending = await page.evaluate((v) => {
    const live = [...document.querySelectorAll(v)].find((e) => e.offsetParent);
    return live.querySelector('th[data-col=lag]').getAttribute('aria-sort') === 'ascending';
  }, view);
  assert.deepEqual((await visible('tbody tr[data-row-key]')).map(([t]) => t.includes('4 min 12 s')),
    ascending ? [false, true] : [true, false], "lag sorts by seconds");
  assert.deepEqual(await visible('.replication-tiles .tile-item:nth-child(3) .tile-value'), [["4 min 12 s", null, null]]);
  assert.match((await visible('.replication-tiles .tile-item:nth-child(3)'))[0][1], /^252\.1256 seconds\. Seconds behind/);

  await h.select(row(""));
  const fact = (label) => page.$$eval('.view-inspector .inspector-fields > div', (rows, name) => {
    const value = rows.find((e) => e.querySelector('dt')?.textContent === name)?.querySelector('dd');
    return [value?.textContent, value?.querySelector('abbr')?.title];
  }, label);
  for (const [name, words, exact] of [
    ["Lag", "4 min 12 s", "252.1256 seconds"],
    ["Configured delay", "4 h 5 min", "14,700.25 seconds"],
    ["Heartbeat interval", "30 s", "30.1256 seconds"],
    ["Heartbeat age", "4 min 12 s", "252.75 seconds"],
    ["Last queued age", "4 h 5 min", "14,700.25 seconds"],
    ["Receiver idle", "18 d 12 h", "1,598,400.5 seconds"],
  ]) assert.deepEqual(await fact(name), [words, exact], name);
  assert.deepEqual(await fact("Heartbeats received"), ["12", null], "counts stay numeric");
  assert.deepEqual(await fact("Optional age"), ["Not available", null], "missing facts stay missing");
  assert.deepEqual(await fact("Receiver connected"), ["Yes", null], "boolean facts keep their meaning");

  await tab("Lag");
  assert.deepEqual(await visible('[data-row-key="channel:"] td[data-col=lag] abbr'),
    [["4 min 12 s", "252.1256 seconds Clock changes can skew lag.", "252.1256 seconds Clock changes can skew lag."]]);
  assert.deepEqual(await visible('[data-row-key="channel:"] td[data-col=delay] abbr'),
    [["4 h 5 min", "14,700.25 seconds", "14,700.25 seconds"]]);
  assert.deepEqual(await visible('[data-row-key="channel:"] td[data-col=remaining_delay] abbr'),
    [["1 min 0 s", "60.75 seconds", "60.75 seconds"]]);
  assert.match(await text(`${row("")} td[data-col=signals]`), /^Heartbeat interval: 30 s, Heartbeat age: 4 min 12 s$/);
  assert.deepEqual((await visible('[data-row-key="channel:"] td[data-col=signals] abbr')).map(([words, exact]) => [words, exact]),
    [["30 s", "30.1256 seconds"], ["4 min 12 s", "252.75 seconds"]]);
  assert.equal(await text(`${row("ch80")} td[data-col=delay]`), "None", "zero delay stays None");
  assert.equal(await text(`${row("ch80")} td[data-col=remaining_delay]`), "None", "unreported delay keeps its existing state");
  await tab("Topology");
  assert.deepEqual((await visible('.topology-link-lag')).map(([words, exact]) => [words, exact]),
    [["4 min 12 s behind", "252.1256 seconds"], ["36 s behind", "36 seconds"]]);
  assert.deepEqual((await visible('.topology-replica .topology-lag')).map(([words, exact]) => [words, exact]),
    [["OK · 4 min 12 s behind", "252.1256 seconds"]]);
  assert.deepEqual((await visible('.topology-detail-row abbr')).map(([words, exact]) => [words, exact]),
    [["4 h 5 min", "14,700.25 seconds"]]);
  await tab("Channels");
  const partialDurations = structuredClone(durations);
  partialDurations.channels[1].lag_s = null;
  state.queue.push({ status: 200, body: partialDurations });
  await h.refresh();
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && /1 measured \(max 4 min 12 s\) · 1 unknown/.test(e.textContent)), {}, view);
  assert.match(await text(`${view} .summary-text`), /lag unknown$/);
  assert.match(await text(`${view} .replication-tiles`), /1 measured \(max 4 min 12 s\) · 1 unknown/);

  // Two channels; MariaDB names connections.
  state.fallback = { status: 200, body: multi };
  await h.refresh();
  await channelsTab();
  await waitRow("ch80");
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && /2 channels · 1 failed · lag unknown$/.test(e.querySelector('.summary-text')?.textContent || "")), {}, view);
  // One channel's lag is unknown, so the maximum is unknown: a measured 0 s
  // on the healthy channel never reads as caught up.
  assert.equal(await text(`${view} .summary-text`), "MySQL 8.4.11 · 2 channels · 1 failed · lag unknown");
  const tiles = await page.evaluate((v) => {
    const live = [...document.querySelectorAll(v)].find((e) => e.offsetParent);
    return [...live.querySelectorAll(".replication-tiles .metric-tile")].map((t) => [t.querySelector(".tile-label").textContent, t.querySelector(".tile-value").textContent]);
  }, view);
  assert.deepEqual(tiles, [["Replica state", "Failing"], ["Channels", "2"], ["Max applier lag", "Unknown"], ["GTID mode", "ON"]]);
  assert.match(await text(`${view} .replication-tiles`), /1 measured \(max 0 s\) · 1 unknown/);
  assert.equal(await text(`${row("ch80")} td[data-col=lag]`), "Unknown");
  assert.ok((await page.$eval(`${row("ch80")} td[data-col=lag] abbr`, e => e.title)).length > 0, "unknown lag retains its caveats");
  // The state tile's pill counts the channels behind the state instead of repeating it.
  assert.equal(await page.evaluate((v) => {
    const live = [...document.querySelectorAll(v)].find((e) => e.offsetParent);
    return live.querySelector(".replication-tiles .tile-item.is-problem .tile-foot")?.textContent.trim();
  }, view), "1 of 2 channels");
  assert.equal(await page.evaluate((v) => {
    const live = [...document.querySelectorAll(v)].find((e) => e.offsetParent);
    return !!(live.querySelector(".summary-line").compareDocumentPosition(live.querySelector(".replication-tiles")) & Node.DOCUMENT_POSITION_FOLLOWING);
  }, view), true, "the summary line comes first, as in every view");
  // A healthy channel has nothing to recover: no skip actions in its inspector.
  await h.select(row(""));
  assert.match(await h.inspector(), /Enforce GTID consistencyON/);
  assert.equal(await page.$$eval(".view-inspector button", (els) => els.filter((e) => /^Skip/.test(e.textContent)).length), 0, "no skip actions on a healthy channel");
  await h.select(row("ch80"));
  assert.equal(await page.$$eval(".view-inspector button", (els) => els.filter((e) => /^Skip/.test(e.textContent)).length), 2, "the stopped channel keeps its skip actions");
  state.fallback = { status: 200, body: maria };
  await h.refresh();
  await channelsTab();
  await waitRow("src1");
  assert.equal(await text(`${view} .summary-text`), "MariaDB 11.4.13 · 1 connection · 1 failed · lag unknown");
  assert.equal(await text(`${view} thead th:first-child`).then((t) => t.trim()), "Connection");
  await h.select(row("src1"));
  await openSheet("Skip this transaction");
  assert.equal(await text(`${sheet} h2`), "Skip the failed transaction on connection 'src1'?");
  assert.equal(await text(`${sheet} .ops-commands code`), script(maria.channels[0].skip_plan.statements));
  await page.keyboard.press("Escape");
  await closedSheet();

  // A worker stopped behind a failure (3030): the earlier failure is the one shown and skipped.
  state.fallback = { status: 200, body: behind };
  await h.refresh();
  await channelsTab();
  await waitRow("");
  await h.select(row(""));
  const behindInspector = await h.inspector();
  const behindFirstFailure = behind.channels[0].failure;
  assertFailureInspector(behindInspector, behindFirstFailure);
  assert.match(behindInspector, reText(`Status reports error 3030: worker ${behindFirstFailure.worker_id} failed first, and the 3030 worker only stopped behind it.`));
  assert.match(behindInspector, /Failing GTIDe5572236-c8c2-11f1-b861-9a23772a56c6:15/);
  await openSheet("Skip this transaction");
  assert.match(await text(`${sheet} .ops-commands code`), /SET GTID_NEXT = 'e5572236-c8c2-11f1-b861-9a23772a56c6:15'/);
  assert.doesNotMatch(await text(`${sheet} .ops-commands code`), /:16'/);
  const behindPlanError = behind.channels[0].skip_plan.error;
  const behindSheetFields = await text(`${sheet} .inspector-fields`);
  assert.match(behindSheetFields, reText(`Error${behindPlanError.errno}: ${behindPlanError.reason} on ${behindPlanError.table}`));
  assert.match(behindSheetFields, reText(`Worker${behindPlanError.worker_id}`));
  assert.match(await text(`${sheet} .ops-plan-note`), /3030/);
  await page.keyboard.press("Escape");
  await closedSheet();

  // Canonical method keys gate both recovery entries and confirmations.
  const skipButton = '.view-inspector [data-privilege-action="skip_gtid"]';
  await h.setPrivileges({ skip_gtid: privilegeAnswer("denied", "REPLICATION_SLAVE_ADMIN"),
    replication_status: privilegeAnswer("denied", "REPLICATION CLIENT", { grey_out: false }) });
  assert.equal(await page.$eval(`${view} [data-action=refresh]`, e => e.disabled), false);
  await assertPrivilege(page, skipButton, "denied", "REPLICATION_SLAVE_ADMIN");
  assert.equal(await actionDisabled("Skip until stopped"), true);
  const readsBeforeGate = state.seen.length;
  await action("Skip this transaction").click(); await page.keyboard.press("Enter");
  assert.equal(state.seen.length, readsBeforeGate, "denied entry does not start a preflight");
  await h.setPrivileges({ skip_gtid: privilegeAnswer("allowed") });
  await assertPrivilege(page, skipButton, "allowed");
  await openSheet("Skip this transaction");
  await assertPrivilege(page, confirmButton, "allowed");
  await h.setPrivileges({ skip_gtid: privilegeAnswer("denied", "REPLICATION_SLAVE_ADMIN") });
  await assertPrivilege(page, confirmButton, "denied", "REPLICATION_SLAVE_ADMIN");
  const writesBeforeGate = calls(SKIP).length;
  await page.click(confirmButton); await page.keyboard.press("Space");
  assert.equal(calls(SKIP).length, writesBeforeGate);
  await page.keyboard.press("Escape"); await closedSheet();
  await h.setPrivileges({});
  await assertPrivilege(page, skipButton, "unknown");
  await openSheet("Skip until stopped");
  await page.click(`${sheet} input[type=checkbox]`);
  await assertPrivilege(page, confirmButton, "unknown");
  await h.setPrivileges({ skip_gtid: privilegeAnswer("denied", "SYSTEM_VARIABLES_ADMIN") });
  await assertPrivilege(page, confirmButton, "denied", "SYSTEM_VARIABLES_ADMIN");
  const loopsBeforeGate = calls(START).length;
  await page.click(confirmButton);
  assert.equal(calls(START).length, loopsBeforeGate);
  // The denied confirm opens its reason message inside the sheet: the first
  // Escape closes only the message (focus is on its button), the second the sheet.
  await page.waitForSelector(".why-disabled:popover-open", { visible: true });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".why-disabled:popover-open"));
  assert.ok(await page.$("dialog.ops-confirm"), "the first Escape closes only the reason message");
  await page.keyboard.press("Escape"); await closedSheet();
  // MariaDB's counter method must not accidentally use the MySQL GTID key.
  await h.setPrivileges({ skip_gtid: privilegeAnswer("allowed"), skip_counter: privilegeAnswer("denied", "REPLICATION SLAVE ADMIN") });
  state.fallback = { status: 200, body: maria };
  await h.refresh();
  await channelsTab(); await h.idle(view); await h.select(row("src1"));
  await assertPrivilege(page, '.view-inspector [data-privilege-action="skip_counter"]', "denied", "REPLICATION SLAVE ADMIN");
  await h.setPrivileges({});
  await assertPrivilege(page, '.view-inspector [data-privilege-action="skip_counter"]', "unknown");

  // Missing MariaDB coverage is advisory; its link closes and declines the
  // sheet, then selects the dedicated Instruments feature without starting.
  await openSheet("Skip until stopped");
  assert.match(await text(`${sheet} .ops-receiver-guard`), /stage\/sql\/Checking master version/);
  await page.click(`${sheet} input[type=checkbox]`);
  assert.equal(await page.$eval(confirmButton, e => e.disabled), false);
  const startsBeforeLink = calls(START).length;
  const declinesBeforeLink = calls(DECLINED).length;
  await page.click(`${sheet} [data-instruments-row="feature:replication_receiver"]`);
  await closedSheet();
  await settle(DECLINED, declinesBeforeLink + 1);
  assert.equal(calls(START).length, startsBeforeLink);
  // The link opens the Server place on its Instruments row (main.tsx passes
  // onOpenInstruments); it never starts anything.
  await h.onView("instruments");
  await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="instruments"] .view-inspector .inspector-title')]
    .some((e) => !!e.offsetParent && /Replication: receiver reconnect guard/.test(e.textContent || "")));
  assert.equal(calls(START).length, startsBeforeLink);
  await h.view("replication");

  // Phone width: no page scroll.
  // Replication is a place of its own: no list of views to go back to, so the
  // open view fills the window with no horizontal scroll.
  await page.setViewport({ width: 390, height: 844 });
  await pause(250);
  const phone = await page.evaluate(() => {
    // Server can keep its own hidden copy of the view mounted; judge the one on screen.
    const views = [...document.querySelectorAll('.server-view[data-view="replication"]')].filter((e) => !e.closest("[hidden]") && e.offsetParent);
    return {
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      count: views.length,
      back: !!views[0]?.querySelector(".server-back"),
      list: !!document.querySelector(".server-layout.show-list"),
      placeNav: document.querySelector(".main-nav [aria-current=page]")?.textContent?.startsWith("Replication") === true,
    };
  });
  assert.ok(phone.overflow <= 0, `horizontal scroll of ${phone.overflow}px at 390 px`);
  assert.deepEqual({ count: phone.count, back: phone.back, list: phone.list, placeNav: phone.placeNav }, { count: 1, back: false, list: false, placeNav: true });
  await page.screenshot({ path: path.join(h.shots, "replication-390.png"), fullPage: true });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(150);
  await page.screenshot({ path: path.join(h.shots, "replication-1440.png") });

  // Multi-tier upstream tiers in ReplicationTopology: ProxySQL -> Readyset -> MySQL Source -> Replica.
  const multiTierReplica = {
    ...healthy,
    topology_tiers: {
      proxysql: [
        {
          key: "proxysql:127.0.0.1:6032",
          label: "ProxySQL Admin",
          address: "127.0.0.1:6032",
          version: "3.0.11",
          routes_to_readyset: true,
          querypilot_rule_count: 3,
          profile_id: null,
          profile_name: "ProxySQL Admin",
          verified: true,
          evidence: "mysql_servers",
        },
      ],
      readyset: [
        {
          key: "readyset:127.0.0.1:3307",
          label: "Readyset Cache",
          address: "127.0.0.1:3307",
          version: "stable-250605",
          status: "Online",
          replication_status: "Running",
          database_connection: "Connected",
          replication_error: false,
          purpose: "cdc, query",
          cache_count: 4,
          profile_id: null,
          profile_name: "Readyset Cache",
          verified: true,
          evidence: "upstream_servers",
        },
      ],
      live_readyset_connections: 2,
      readyset_heartbeat_schema: true,
      notes: [],
    },
  };
  state.queue.push({ status: 200, body: multiTierReplica });
  await h.refresh();
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Topology)').click();
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  const replTierText = await text(`${view} .upstream-tiers`);
  assert.match(replTierText, /ProxySQL routing tier/);
  assert.match(replTierText, /3 QueryPilot rules/);
  assert.match(replTierText, /Readyset cache tier/);
  assert.match(replTierText, /4 caches/);
  // Lane rs1-B: ProxySQL reports no own health here, so its card reads Not
  // read and its link (the first) stays unread. The reported Replication
  // "Running" runs the Readyset -> database link with an active stem.
  assert.match(replTierText, /Not read/);
  const replTierLinks = await page.$$eval(`${view} .upstream-tiers .tier-link`, (els) => els.map((e) => e.className));
  assert.match(replTierLinks[0] || "", /is-unread/, "the ProxySQL link stays unread without a reported running state");
  assert.match(
    replTierLinks[replTierLinks.length - 1] || "",
    /is-running/,
    "a reported Running replication runs the Readyset tier link",
  );
  assert.ok(await page.$(`${view} .upstream-tiers .cluster-stem.is-active`), "a reported Running replication activates the Readyset stem");
  assert.match(replTierText, /CDC binlog stream & query fallback/, "a running link carries the CDC label");
  assert.equal(await page.$(`${view} .upstream-tiers .cluster-use-node`), null, "no Use chip without a backend profile_id");
  await page.screenshot({ path: path.join(h.shots, "replication-multitier-1440.png") });

  // With the Readyset tier's state stripped the way the backend reports it
  // (Status null, Replication Status null), no card has an OK mark and the
  // card reads Not read (never Online, never OK, never Unknown).
  const strippedTiers = {
    ...multiTierReplica,
    topology_tiers: {
      ...multiTierReplica.topology_tiers,
      readyset: multiTierReplica.topology_tiers.readyset.map((n) => ({ ...n, status: null, replication_status: null })),
    },
  };
  state.queue.push({ status: 200, body: strippedTiers });
  await h.refresh();
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Topology)').click();
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  assert.equal(await page.$(`${view} .upstream-tiers .cluster-mark.is-ok`), null, "no upstream tier card has an OK mark without a reported state");
  assert.equal(await page.$(`${view} .upstream-tiers .tier-link.is-running`), null, "no upstream tier link runs without a reported state");
  const strippedText = await text(`${view} .upstream-tiers`);
  assert.match(strippedText, /Not read/);
  assert.match(strippedText, /Replication not read · query fallback/, "an unread replication link says so");
  assert.doesNotMatch(strippedText, /Online · Repl/, "an unreported Readyset state never renders as Online");
  assert.doesNotMatch(strippedText, /Unknown/, "the backend's unread placeholder never renders");

  // A reported replicator error (the new tier field) draws the Readyset card
  // detached with the problem tone and breaks the link.
  const errorTiers = {
    ...multiTierReplica,
    topology_tiers: {
      ...multiTierReplica.topology_tiers,
      readyset: multiTierReplica.topology_tiers.readyset.map((n) => ({ ...n, replication_error: true })),
    },
  };
  state.queue.push({ status: 200, body: errorTiers });
  await h.refresh();
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Topology)').click();
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  assert.ok(await page.$(`${view} .upstream-tiers .tier-link.is-error`), "a reported replicator error draws the error link");
  assert.ok(
    await page.$(`${view} .upstream-tiers .tier-node.is-detached .cluster-card.is-detached`),
    "a reported replicator error detaches the Readyset card",
  );
  assert.match(await text(`${view} .upstream-tiers`), /Replication error or upstream unreachable/, "an errored link says so");

  // S12: a ProxySQL tier linked only by address evidence (mysql_servers) is
  // labelled Matched by address, never Verified.
  const addrOnly = {
    ...multiTierReplica,
    topology_tiers: {
      ...multiTierReplica.topology_tiers,
      proxysql: multiTierReplica.topology_tiers.proxysql.map((n) => ({ ...n, querypilot_rule_count: 0 })),
    },
  };
  state.queue.push({ status: 200, body: addrOnly });
  await h.refresh();
  await page.locator('[aria-label="Replication sub-tabs"] button ::-p-text(Topology)').click();
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  const addrText = await text(`${view} .upstream-tiers`);
  assert.match(addrText, /Matched by address/, "an address-only ProxySQL link is labelled as such");
  assert.doesNotMatch(addrText, /Verified/, "an address-only match never reads Verified");

  // Multi-threaded worker failure (channel.failure and skip_plan.error): the
  // inspector, Recovery table and skip review sheets show the worker's own
  // reason, default database and failed statement instead of the coordinator summary.
  const coordinatorSummary = "Coordinator stopped because there were error(s) in the worker(s). The most recent failure being: Worker 1 failed executing transaction '2eb40aff-d363-11ee-abc9-001e1e8f6574:148098871299' at master log mysql-bin.090021, end_log_pos 163086271. See error log and/or performance_schema.replication_applier_status_by_worker table for more details about this failure or others, if any.";
  const workerStatement = "ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION p20261127";
  const workerMessage = `Worker 1 failed executing transaction '2eb40aff-d363-11ee-abc9-001e1e8f6574:148098871299' at master log mysql-bin.090021, end_log_pos 163086271; Error 'Error in list of partitions to DROP' on query. Default database: 'nextbilling'. Query: '${workerStatement}'`;
  const workerFailure = {
    errno: 1507,
    message: workerMessage,
    timestamp: "2026-12-06 11:53:25",
    worker_id: 1,
    reason: "Error in list of partitions to DROP",
    database: "nextbilling",
    statement: workerStatement,
    statement_cut: false,
    table: null,
    end_log_pos: 163086271,
    status_message: coordinatorSummary,
  };
  const workerReport = structuredClone(error);
  const workerChannel = workerReport.channels[0];
  workerChannel.sql.error = { errno: 1507, message: coordinatorSummary, timestamp: "261206 11:53:25", table: null, end_log_pos: 163086271 };
  workerChannel.failure = structuredClone(workerFailure);
  workerChannel.skip_plan.error = {
    errno: 1507,
    message: workerMessage,
    timestamp: "2026-12-06 11:53:25",
    table: null,
    end_log_pos: 163086271,
    worker_id: 1,
    reason: "Error in list of partitions to DROP",
    database: "nextbilling",
    statement: workerStatement,
    statement_cut: false,
  };
  state.fallback = { status: 200, body: workerReport };
  await h.refresh();
  await tab("Recovery");
  await page.waitForFunction((v) => [...document.querySelectorAll(v)].some((e) => e.offsetParent && e.querySelector('[data-row-key="channel:"] td[data-col=error] .error-text')), {}, view);
  const [[recText, recTitle]] = await visible('[data-row-key="channel:"] td[data-col=error] .error-text');
  assert.ok(recText.startsWith("Error 1507: Error in list of partitions to DROP"), recText);
  assert.equal(recTitle, workerStatement, "Recovery error tooltip holds the failed statement");

  await h.select(row(""));
  const liveFact = (name) => page.evaluate((label) => {
    const shown = [...document.querySelectorAll(".view-inspector")].find((e) => e.getClientRects().length > 0);
    const value = [...(shown?.querySelectorAll(".inspector-fields > div") || [])]
      .find((e) => e.querySelector("dt")?.textContent === label)?.querySelector("dd");
    return value?.textContent ?? null;
  }, name);
  const liveInspectorState = () => page.evaluate(() => {
    const shown = [...document.querySelectorAll(".view-inspector")].find((e) => e.getClientRects().length > 0);
    const block = shown?.querySelector(".replication-failure-block");
    const details = shown?.querySelector("details.replication-status-message");
    return {
      text: shown?.textContent || "",
      label: block?.querySelector(".replication-failure-label")?.textContent || null,
      pre: block?.querySelector("pre.ops-pre")?.textContent || null,
      hint: block?.querySelector(".hint")?.textContent || null,
      disclosureOpen: details ? details.open : null,
      disclosureSummary: details?.querySelector("summary")?.textContent?.trim() || null,
      disclosurePre: details?.querySelector("pre.ops-pre")?.textContent || null,
    };
  });
  assert.equal(await liveFact("Error"), "1507 at 2026-12-06 11:53:25");
  assert.equal(await liveFact("Worker"), "1");
  assert.equal(await liveFact("Reason"), "Error in list of partitions to DROP");
  assert.equal(await liveFact("Default database"), "nextbilling");
  const inspectorState = await liveInspectorState();
  assert.equal(inspectorState.label, "Failed statement");
  assert.equal(inspectorState.pre, workerStatement);
  assert.equal(inspectorState.hint, null, "uncut statement shows no cut hint");
  assert.equal(inspectorState.disclosureOpen, false, "Status message disclosure starts closed");
  assert.equal(inspectorState.disclosureSummary, "Status message");
  assert.equal(inspectorState.disclosurePre, coordinatorSummary);

  // Skip this transaction sheet shows the reason, worker and failed statement before the drift warning.
  const sheetFacts = () => page.$$eval(`${sheet} .inspector-fields > div`, (rows) =>
    Object.fromEntries(rows.map((e) => [e.querySelector("dt")?.textContent, e.querySelector("dd")?.textContent])),
  );
  await openSheet("Skip this transaction");
  const oneFacts = await sheetFacts();
  assert.equal(oneFacts.Error, "1507: Error in list of partitions to DROP");
  assert.equal(oneFacts.Worker, "1");
  assert.equal(oneFacts["Default database"], "nextbilling");
  const oneBlock = await page.$eval(sheet, (d) => {
    const block = d.querySelector(".replication-failure-block");
    const drift = d.querySelector(".ops-drift");
    return {
      label: block?.querySelector(".replication-failure-label")?.textContent,
      pre: block?.querySelector("pre.ops-pre")?.textContent,
      inCommands: !!block?.closest(".ops-commands"),
      beforeDrift: !!(block && drift && (block.compareDocumentPosition(drift) & Node.DOCUMENT_POSITION_FOLLOWING)),
    };
  });
  assert.deepEqual(oneBlock, { label: "Failed statement", pre: workerStatement, inCommands: false, beforeDrift: true });
  let declines = calls(DECLINED).length;
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, declines + 1);

  // Skip until stopped sheet uses the reason in the Error row and the current error checkbox.
  await openSheet("Skip until stopped");
  const loopFacts = await sheetFacts();
  assert.equal(loopFacts.Error, "1507: Error in list of partitions to DROP");
  assert.equal(loopFacts.Worker, "1");
  assert.equal(await text(`${sheet} .replication-failure-block pre.ops-pre`), workerStatement);
  assert.equal(await page.$eval(`${sheet} .ops-drift + .ops-receiver-guard`, (e) => !!e), true);
  const loopBoxes = await page.$$eval(`${sheet} .ops-loop-options input[type=checkbox]`, (els) => els.map((e) => [e.closest("label").textContent, e.checked]));
  assert.deepEqual(loopBoxes, [
    ["1062 Duplicate key", false],
    ["1032 Row not found", false],
    ["1452 Foreign key child row", false],
    ["1507 Error in list of partitions to DROP", false],
  ]);
  declines = calls(DECLINED).length;
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, declines + 1);

  // A statement cut at 1,024 bytes shows the hint and wraps without horizontal overflow at 720 px.
  const cutStatement = `ALTER TABLE nextbilling.tbasr_client_prefix DROP PARTITION ${"p20261127_".repeat(95)}`;
  const cutReport = structuredClone(workerReport);
  cutReport.channels[0].failure.statement = cutStatement;
  cutReport.channels[0].failure.statement_cut = true;
  cutReport.channels[0].skip_plan.error.statement = cutStatement;
  cutReport.channels[0].skip_plan.error.statement_cut = true;
  state.fallback = { status: 200, body: cutReport };
  await h.refresh();
  await waitRow("");
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector")]
    .some((e) => e.getClientRects().length > 0 && /The server may have cut the end of this text\./.test(e.querySelector(".replication-failure-block .hint")?.textContent || "")));
  assert.equal((await liveInspectorState()).hint, "The server may have cut the end of this text.");
  await openSheet("Skip this transaction");
  assert.equal(await text(`${sheet} .replication-failure-block .hint`), "The server may have cut the end of this text.");
  declines = calls(DECLINED).length;
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, declines + 1);
  await page.setViewport({ width: 720, height: 800 });
  await pause(150);
  const narrowOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(narrowOverflow <= 0, `horizontal scroll of ${narrowOverflow}px at 720 px with long cut statement`);
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(150);

  // A projected statement (server text through dbops.redact, failure.redacted):
  // the credential shows as [redacted] with the Query editor's notice, in the
  // inspector and the skip sheet. The unredacted statement above had no notice.
  const redactedStatement = "CREATE USER u IDENTIFIED BY '[redacted]'";
  const redactedReport = structuredClone(workerReport);
  for (const shown of [redactedReport.channels[0].failure, redactedReport.channels[0].skip_plan.error]) {
    Object.assign(shown, {
      reason: "Operation CREATE USER failed for 'u'@'%'", statement: redactedStatement, statement_cut: false,
      message: workerMessage.replace(/Error 'Error in list.*$/, `Error 'Operation CREATE USER failed for 'u'@'%'' on query. Default database: 'nextbilling'. Query: '${redactedStatement}`),
      redacted: true,
    });
  }
  state.fallback = { status: 200, body: redactedReport };
  await h.refresh();
  await waitRow("");
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector")]
    .some((e) => e.getClientRects().length > 0 && e.querySelector(".replication-failure-block .replication-redacted")));
  const redactedState = await liveInspectorState();
  assert.equal(redactedState.pre, redactedStatement);
  assert.equal(redactedState.hint, "Credentials in it were replaced by [redacted].", "a hidden value is said, not cut");
  await openSheet("Skip this transaction");
  assert.equal(await text(`${sheet} .replication-failure-block pre.ops-pre`), redactedStatement);
  assert.equal(await text(`${sheet} .replication-failure-block .replication-redacted`), "Credentials in it were replaced by [redacted].");
  declines = calls(DECLINED).length;
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, declines + 1);

  // Error 3030 with channel.failure: shows worker 1's failure, 3030 hint, full message (no statement) and closed status message.
  const behindFailure = structuredClone(behind);
  const behindCh = behindFailure.channels[0];
  behindCh.failure = {
    errno: 1062,
    message: behindCh.worker.error.message,
    timestamp: behindCh.worker.error.timestamp,
    worker_id: 1,
    reason: "Duplicate entry '30' for key 't.PRIMARY'",
    database: null,
    statement: null,
    statement_cut: false,
    table: "shop.t",
    end_log_pos: 2793,
    status_message: behindCh.sql.error.message,
  };
  behindCh.skip_plan.error = {
    ...behindCh.skip_plan.error,
    worker_id: 1,
    reason: "Duplicate entry '30' for key 't.PRIMARY'",
    database: null,
    statement: null,
    statement_cut: false,
  };
  state.fallback = { status: 200, body: behindFailure };
  await h.refresh();
  await waitRow("");
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector")]
    .some((e) => e.getClientRects().length > 0 && /worker 1 failed first/.test(e.textContent || "")));
  assert.equal(await liveFact("Error"), `1062 at ${behindCh.worker.error.timestamp}`);
  assert.equal(await liveFact("Worker"), "1");
  assert.equal(await liveFact("Reason"), "Duplicate entry '30' for key 't.PRIMARY'");
  assert.equal(await liveFact("Table"), "shop.t");
  const behindState = await liveInspectorState();
  assert.equal(behindState.label, null, "non-statement error has no Failed statement label in inspector");
  assert.equal(behindState.pre, behindCh.worker.error.message);
  assert.equal(behindState.disclosureOpen, false);
  await openSheet("Skip this transaction");
  const behindSheetFacts = await sheetFacts();
  assert.equal(behindSheetFacts.Error, "1062: Duplicate entry '30' for key 't.PRIMARY' on shop.t");
  assert.equal(behindSheetFacts.Worker, "1");
  assert.equal(await text(`${sheet} .replication-failure-block pre.ops-pre`), behindCh.worker.error.message);
  declines = calls(DECLINED).length;
  await page.keyboard.press("Escape");
  await closedSheet();
  await settle(DECLINED, declines + 1);

  assert.deepEqual(h.errors, []);
  console.log("replication: ok");
} finally {
  await h.close();
}
