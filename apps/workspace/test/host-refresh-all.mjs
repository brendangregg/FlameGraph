// Refresh all host-session ordering (Server.tsx hostRefreshes):
// (c) Host never read on this connection: skipped by Refresh all (even when
//     Health sees an open session or no_session).
// (a) Health records no_session, then Host read succeeds (open: true):
//     Host's newer observation wins, so Refresh all includes Host (open: false)
//     and updates the Refresh all section counter to match.
// (b) Host read succeeded, then a newer Health read records no_session:
//     Health's newer observation wins, so Refresh all skips Host and updates
//     the section counter to match.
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
  "/api/live/health": () => {
    healthCalls += 1;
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
  return { menuCount, statusTotal };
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

  // ---- (c) Host never read: skipped even if Health reports a session, and when Health reports no_session ----
  await h.server();
  await h.view("health");
  await page.waitForSelector(`${view("health")} .health-host [data-diagnostic="host:host_swap"]`, { visible: true });
  assert.equal(hostRead().length, 0, "Health never calls /api/remote/host");

  const { menuCount: baseCount } = await runRefreshAll();
  assert.equal(hostRead().length, 0, "(c) Host never read: Refresh all skips Host even when Health saw a session");

  // Now record Health no_session (still without ever reading Host).
  healthBody = { ...health, host: noSession };
  const healthBeforeNoSession = healthCalls;
  await h.refresh();
  await waitFor(() => healthCalls > healthBeforeNoSession, "Health no_session read");
  await page.waitForSelector(`${view("health")} [data-host-state="no_session"]`, { visible: true });
  assert.equal(await readRefreshMenuCount(), baseCount, "(c) menu count excludes Host after Health no_session");
  await runRefreshAll();
  assert.equal(hostRead().length, 0, "(c) Host never read: Refresh all skips Host after Health no_session");

  // ---- (a) Health no_session, then Host read succeeds, then Refresh all includes Host (open: false) ----
  // Health still holds the older no_session report in state; we do not refresh Health before Refresh all.
  await h.workload();
  await h.view("host");
  await page.waitForSelector(`${view("host")} .view-empty`, { visible: true });
  assert.equal(hostRead().length, 0, "opening Host reads nothing until clicked");

  await page.click(`${view("host")} .view-empty button.primary`);
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });
  assert.equal(hostRead().length, 1, "Read host calls /api/remote/host once");
  assert.equal(hostRead()[0].open, true, "Read host click sends open=true");

  // Now the SSH session is open, so subsequent Health reads during Refresh all see family;
  // Health's currently stored report is still the older no_session until Refresh all runs.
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

  // ---- (b) Host read succeeded, then a newer Health no_session, then Refresh all skips Host ----
  healthBody = { ...health, host: noSession };
  const healthBeforeDrop = healthCalls;
  await h.server();
  await h.view("health");
  if (healthCalls === healthBeforeDrop) await h.refresh();
  await waitFor(() => healthCalls > healthBeforeDrop, "newer Health no_session read");
  await page.waitForSelector(`${view("health")} [data-host-state="no_session"]`, { visible: true });

  assert.equal(
    await readRefreshMenuCount(),
    baseCount,
    "(b) menu section count drops Host after newer Health no_session",
  );

  const afterDropRun = await runRefreshAll();
  assert.equal(afterDropRun.menuCount, baseCount, "(b) Refresh all excludes Host in section count");
  assert.equal(hostRead().length, 2, "(b) Refresh all skips Host after newer Health no_session");
  await checkViewports("health-after-no-session");
} finally {
  const errors = h.errors.filter((e) => !/Not mocked/.test(e));
  await h.close();
  assert.deepEqual(errors, [], "no page errors");
  assert.deepEqual(external, [], "nothing leaves this machine");
}
console.log("host-refresh-all: ok");
