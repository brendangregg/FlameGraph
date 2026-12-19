// Refresh all and Host (Server.tsx hostRefreshes):
// (d) Host never read on this connection: skipped by Refresh all (even when
//     Health sees an open session or no_session).
// (a) Health records no_session, then Host read succeeds (open: true):
//     Refresh all includes Host (open: false) and updates the section count.
// (b) A Health no_session read that started before a Host read and arrives
//     after it does not stop Refresh all from refreshing Host (open: false).
// (c) When /api/remote/host (open: false) answers with the backend no_session
//     refusal, Refresh all shows a plain non-error status for Host, keeps the
//     previous Host report on screen, and never opens SSH.
// Every endpoint is mocked: no SSH, no host, no database.
import assert from "node:assert/strict";
import { connectionAction } from "./connection-helpers.mjs";
import { openRefreshMenu } from "./chrome-helpers.mjs";
import { load, open, pause } from "./perf-harness.mjs";

const hostReport = await load("host-report.json");
const readiness = await load("trace-readiness.json");
const health = await load("health-mysql-8.4.json");

const family = {
  family: "host",
  status: "ok",
  diagnostics: [
    {
      key: "host_swap",
      title: "Swap",
      status: "ok",
      state: null,
      headline: "No swap traffic",
      value: 0,
      unit: "pages/s",
      verdict: "The host is not swapping.",
      why: "Swapping mysqld pages makes queries stall.",
      rule: "Problem when pages move in and out.",
      numbers: [],
      settings: [],
      recommendation: null,
      sources: ["/proc/vmstat"],
      learn: null,
      link: null,
      trend: null,
    },
  ],
  metrics: [],
};

const noSession = {
  state: "no_session",
  reason: "The Remote management SSH session is not open, and Health never opens one.",
  link: null,
};

const profile = {
  id: "p-db1",
  name: "db1-prod",
  host: "db1.example",
  port: 3306,
  user: "reader",
  database: "",
  ssl_mode: "PREFERRED",
  ssl_ca: "",
  read_only: false,
  remember_password: true,
  has_saved_password: true,
  secret_backend: "vault",
  secret_backend_label: "myflames encrypted vault",
  type: "production",
  group: "",
};

const links = {
  links: [{ profile_id: "p-db1", ssh_connection_id: "ssh-abc", unit: "mysql.service", state: "linked" }],
};

let healthBody = { ...health, host: family };
let holdNextHealth = false;
let heldHealthRequest = null;
let heldHealthBody = null;
let healthCalls = 0;
let configCalls = 0;

const h = await open("/api/remote/host", "host-refresh-all", {
  "/api/profiles/list": () => ({
    status: 200,
    body: { items: [profile], secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } },
  }),
  "/api/connect": () => ({
    status: 200,
    body: { version: "8.4.11", engine: "mysql", flavor: "mysql", product: "MySQL", databases: ["app"], schemas: ["app"] },
  }),
  "/api/remote/access/list": () => ({ status: 200, body: links }),
  "/api/live/health": (_body, request) => {
    healthCalls += 1;
    if (holdNextHealth) {
      holdNextHealth = false;
      heldHealthRequest = request;
      heldHealthBody = healthBody;
      return null;
    }
    return { status: 200, body: healthBody };
  },
  "/api/live/config": () => {
    configCalls += 1;
    return { status: 500, body: { error: "Not mocked" } };
  },
}, { list: "docked" });

const { page, state } = h;
state.fallback = { status: 200, body: { host: hostReport, family, readiness } };
const hostRead = () => state.seen.filter((b) => b.interval !== undefined);
const view = (kind) => `.server-view[data-view="${kind}"]`;
const external = [];
page.on("request", (r) => {
  const host = new URL(r.url()).hostname;
  if (host && host !== "127.0.0.1" && host !== "localhost") external.push(r.url());
});

async function waitFor(check, what, timeout = 15000) {
  const start = Date.now();
  while (!(await check())) {
    if (Date.now() - start > timeout) assert.fail(`timed out waiting for ${what}`);
    await pause(100);
  }
}

async function readRefreshMenuCount() {
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  const hint = await page.$eval('.view-refresh-menu [data-action="refresh-all"] .hint', (e) => e.textContent.trim());
  const match = /^(\d+)\s+sections?$/.exec(hint);
  assert.ok(match, `unexpected Refresh all count text: ${hint}`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('.view-refresh-menu [data-action="refresh-all"]'));
  return Number(match[1]);
}

async function runRefreshAll() {
  const beforeConfig = configCalls;
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  const hint = await page.$eval('.view-refresh-menu [data-action="refresh-all"] .hint', (e) => e.textContent.trim());
  const match = /^(\d+)\s+sections?$/.exec(hint);
  assert.ok(match, `unexpected Refresh all count text: ${hint}`);
  const menuCount = Number(match[1]);
  await page.click('.view-refresh-menu [data-action="refresh-all"]');
  await waitFor(
    async () =>
      configCalls > beforeConfig &&
      !(await page.$(".server-place .refresh-all-stop")) &&
      Boolean(await page.$(".server-place .refresh-all-status")),
    "Refresh all to complete",
  );
  const statusText = await page.$eval(".server-place .refresh-all-status", (e) => e.textContent.trim());
  const statusMatch = /of\s+(\d+)\s+views?\s+refreshed/.exec(statusText);
  assert.ok(statusMatch, `unexpected Refresh all status text: ${statusText}`);
  const statusTotal = Number(statusMatch[1]);
  assert.equal(statusTotal, menuCount, "Refresh all status total matches menu section count");
  return { menuCount, statusTotal, statusText };
}

async function checkViewports(label) {
  for (const theme of ["light", "dark"]) {
    for (const width of [1440, 720]) {
      await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
      await page.setViewport({ width, height: width === 720 ? 560 : 1000 });
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
      await pause(150);
      const ok = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
      assert.ok(ok, `${label} ${theme} ${width}: no horizontal page overflow`);
    }
  }
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(150);
}

try {
  await page.waitForSelector("#connections-table", { visible: true });
  await connectionAction(page, "db1-prod", "Use");

  // ---- (d) Host never read: skipped even if Health reports a session, and when Health reports no_session ----
  await h.server();
  await h.view("health");
  await page.waitForSelector(`${view("health")} .health-host [data-diagnostic="host:host_swap"]`, { visible: true });
  assert.equal(hostRead().length, 0, "Health never calls /api/remote/host");

  const { menuCount: baseCount } = await runRefreshAll();
  assert.equal(hostRead().length, 0, "(d) Host never read: Refresh all skips Host even when Health saw a session");

  // Record Health no_session (still without ever reading Host).
  healthBody = { ...health, host: noSession };
  const healthBeforeNoSession = healthCalls;
  await h.refresh();
  await waitFor(() => healthCalls > healthBeforeNoSession, "Health no_session read");
  await page.waitForSelector(`${view("health")} [data-host-state="no_session"]`, { visible: true });
  assert.equal(await readRefreshMenuCount(), baseCount, "(d) menu count excludes Host after Health no_session");
  await runRefreshAll();
  assert.equal(hostRead().length, 0, "(d) Host never read: Refresh all skips Host after Health no_session");

  // ---- (a) Health no_session, then Host read succeeds, then Refresh all includes Host (open: false) ----
  await h.workload();
  await h.view("host");
  await page.waitForSelector(`${view("host")} .view-empty`, { visible: true });
  assert.equal(hostRead().length, 0, "opening Host reads nothing until clicked");

  await page.click(`${view("host")} .view-empty button.primary`);
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });
  assert.equal(hostRead().length, 1, "Read host calls /api/remote/host once");
  assert.equal(hostRead()[0].open, true, "Read host click sends open=true");

  healthBody = { ...health, host: family };
  assert.equal(
    await readRefreshMenuCount(),
    baseCount + 1,
    "(a) menu section count includes Host once Host read succeeds after older Health no_session",
  );

  const afterHostRun = await runRefreshAll();
  assert.equal(afterHostRun.menuCount, baseCount + 1, "(a) Refresh all includes Host in section count");
  assert.equal(hostRead().length, 2, "(a) Refresh all calls /api/remote/host after Host read succeeded");
  assert.equal(hostRead()[1].open, false, "(a) Refresh all sends open=false and never opens SSH");
  await checkViewports("host-after-refresh-all");

  // ---- (b) Delayed Health no_session that started before Host read and arrives after it ----
  await h.server();
  await h.view("health");
  await page.waitForSelector(`${view("health")} .health-host [data-diagnostic="host:host_swap"]`, { visible: true });
  healthBody = { ...health, host: noSession };
  holdNextHealth = true;
  heldHealthRequest = null;
  await h.refresh();
  await waitFor(() => heldHealthRequest !== null, "delayed Health request to start");

  // While that older Health request is still in flight, click Refresh on Host (open: true).
  await h.workload();
  await h.view("host");
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });
  await h.refresh();
  await waitFor(() => hostRead().length === 3, "Host click refresh while Health is still in flight");
  assert.equal(hostRead()[2].open, true, "(b) Host refresh click sends open=true");

  // Now let the older Health no_session response arrive AFTER the Host read succeeded.
  await heldHealthRequest.respond({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(heldHealthBody),
  });
  heldHealthRequest = null;
  await h.server();
  await h.view("health");
  await page.waitForSelector(`${view("health")} [data-host-state="no_session"]`, { visible: true });

  // Host must still be included in Refresh all despite the late-arriving Health no_session.
  assert.equal(
    await readRefreshMenuCount(),
    baseCount + 1,
    "(b) delayed Health no_session arriving after Host read does not drop Host from Refresh all",
  );
  const afterDelayedHealth = await runRefreshAll();
  assert.equal(afterDelayedHealth.menuCount, baseCount + 1, "(b) Refresh all still includes Host");
  assert.equal(hostRead().length, 4, "(b) Refresh all calls /api/remote/host after late Health no_session");
  assert.equal(hostRead()[3].open, false, "(b) Refresh all still sends open=false");

  // ---- (c) Backend no_session refusal shows plain non-error status and keeps Host report ----
  // Exact refusal shape from myflames/ui.py + remote_trace.host for open:false when no SSH session is open.
  state.queue.push({
    status: 400,
    body: {
      error: "Read host to open its SSH session.",
      code: "no_session",
      fix: null,
      sudoers_line: null,
    },
  });
  const afterClosedSession = await runRefreshAll();
  assert.equal(afterClosedSession.menuCount, baseCount + 1, "(c) Refresh all attempts Host with open=false");
  assert.equal(hostRead().length, 5, "(c) Refresh all calls /api/remote/host once and never retries with open=true");
  assert.equal(hostRead()[4].open, false, "(c) Refresh all sends open=false and never opens SSH");
  assert.doesNotMatch(afterClosedSession.statusText, /\bHost\b.*failed/, "(c) closed SSH session is not reported as a Host failure");

  // Open the Refresh all popover and verify the Host entry is a plain, non-error status.
  await page.click(".server-place .refresh-all-status");
  await page.waitForSelector('.popover .refresh-all-list li[data-view="host"]', { visible: true });
  const hostEntry = await page.$eval('.popover .refresh-all-list li[data-view="host"]', (el) => ({
    state: el.dataset.state || "",
    pillClass: el.querySelector(".pill, [class*='pill']")?.className || "",
    text: el.textContent?.trim() || "",
  }));
  assert.notEqual(hostEntry.state, "failed", "(c) Refresh all Host entry is not in failed state");
  assert.equal(hostEntry.state, "skipped", "(c) Refresh all Host entry is in skipped state");
  assert.doesNotMatch(hostEntry.pillClass, /tone-problem|problem/, "(c) Refresh all Host status pill is non-error");
  assert.match(hostEntry.text, /Not refreshed/, "(c) Refresh all Host pill uses existing non-error wording");
  assert.match(hostEntry.text, /SSH session closed\. Read host on Host to reopen it\./, "(c) Refresh all Host entry explains closed SSH session");
  assert.match(hostEntry.text, /The previous report stays\./, "(c) Refresh all Host entry says the previous report stays");
  await page.keyboard.press("Escape");
  await page.waitForSelector(".popover .refresh-all-list", { hidden: true });

  // The last Host report stays on screen, with a plain note above it, and no SSH read was triggered.
  await h.workload();
  await h.view("host");
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });
  assert.equal(await page.$(`${view("host")} .gate`), null, "(c) last Host report stays on screen instead of gate");
  const hostNote = await page.$eval('.refresh-note[data-view="host"]', (e) => e.textContent.trim());
  assert.match(hostNote, /SSH session closed\. Read host on Host to reopen it\./);
  assert.match(hostNote, /This is the previous report\./);
  assert.equal(hostRead().length, 5, "(c) viewing Host after no_session opens no SSH");
  await checkViewports("host-after-no-session");
} finally {
  const errors = h.errors.filter((e) => !/Not mocked/.test(e));
  await h.close();
  assert.deepEqual(errors, [], "no page errors");
  assert.deepEqual(external, [], "nothing leaves this machine");
}
console.log("host-refresh-all: ok");
