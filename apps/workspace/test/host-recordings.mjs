// Workload > Host and Recordings (batch ebpf-1218), against the contract JSON
// in fixtures/ (host-report.json, trace-readiness.json, trace-recording-*.json):
// the gate without a Remote management link (one sentence, Link SSH host, no
// SSH read), the Host numbers and their "which way is better" lines, a
// readiness check and the catalog with overhead badges, a CPU recording shown
// as a flame graph (through Resolving symbols), a histogram recording, Cancel
// with its true sentence, a refused plan, and the Host card in Health. Every
// endpoint is mocked: no SSH, no host, no database. Screenshots (light and
// dark, 1440 and 720 px) go to PERF_SHOTS or the harness folder.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { connectionAction } from "./connection-helpers.mjs";
import { openRefreshMenu } from "./chrome-helpers.mjs";
import { load, open, pause } from "./perf-harness.mjs";

const hostReport = await load("host-report.json");
const readiness = await load("trace-readiness.json");
const stacksRec = await load("trace-recording-stacks.json");
const histRec = await load("trace-recording-histogram.json");
const health = await load("health-mysql-8.4.json");
// The SQL context comes from the backend itself: test/test_remote_trace_context_shape.py
// builds it with remote_trace._context_compare and fails when this file drifts.
const contexts = JSON.parse(await fs.readFile(
  new URL("../../../test/fixtures/host/recording-context.json", import.meta.url), "utf8"));
// The contract example lists two entries; the histogram recording needs its own.
readiness.catalog.push({
  id: "fsync_by_file", title: "fsync latency by file", question: "How long do fsync calls take for the redo log and the binary log?",
  kind: "histogram", overhead: "medium", enabled: true, why_not: null, options: { seconds: { min: 5, max: 120, default: 30 } },
});
readiness.catalog.push({
  id: "page_faults_oom", title: "Page faults and OOM", question: "Is mysqld hitting major page faults or OOM kills?",
  kind: "events", overhead: "low", enabled: true, why_not: null, options: { seconds: { min: 5, max: 120, default: 30 } },
});
// RV5 K4: fault counts are a recording-window summary; OOM kills stay timestamped events.
const eventsRec = {
  catalog_id: "page_faults_oom", state: "done", started_at: "2026-12-18T17:40:00Z", duration_s: 30,
  result: {
    kind: "events", dropped: 0,
    events: [{ at_s: 12.5, fields: { event: "oom_unclassified" } }],
    fault_summary: [
      { event: "major_fault", thread: "InnoDB page cleaner", comm: "ib_pg_flush_co", tid: 1201, count: 1500 },
      { event: "major_fault", thread: "connection", comm: "connection", tid: 1250, count: 3 },
    ],
  },
};

const diagnostics = [
  {
    key: "host_io_pressure", title: "Disk pressure", status: "watch", state: null, headline: "11.8% of the window stalled on I/O",
    value: 11.8, unit: "%", verdict: "Tasks waited on the disk for a noticeable share of the window.",
    why: "Time stalled on I/O is time the server did no work.", rule: "Watch above 10 percent of the window (PSI io some).",
    numbers: [{ key: "io_some", label: "io some", value: 11.8, unit: "%", text: "11.8%" }], settings: [],
    recommendation: { text: "Check the disk with the Disks table and the fsync recording.", caveat: "Pressure can also come from other tenants of the same disk." },
    sources: ["/proc/pressure/io"], learn: null, link: null, trend: null,
  },
  {
    key: "host_swap", title: "Swap", status: "ok", state: null, headline: "No swap traffic", value: 0, unit: "pages/s",
    verdict: "The host is not swapping.", why: "Swapping mysqld pages makes queries stall.", rule: "Problem when pages move in and out.",
    numbers: [], settings: [], recommendation: null, sources: ["/proc/vmstat"], learn: null, link: null, trend: null,
  },
];
const family = { family: "host", status: "watch", diagnostics, metrics: [] };

const profile = {
  id: "p-db1", name: "db1-prod", host: "db1.example", port: 3306, user: "reader", database: "", ssl_mode: "PREFERRED", ssl_ca: "",
  read_only: false, remember_password: true, has_saved_password: true, secret_backend: "vault",
  secret_backend_label: "myflames encrypted vault", type: "production", group: "",
};

// ---- mock state ---------------------------------------------------------------
let links = { links: [] };
const calls = { host: [], readiness: [], plan: [], run: [], cancel: [], get: [], list: [], save: [], del: [] };
const recs = new Map(); // recording_id -> Recording the mock serves
let nextId = 1;
let healthBody = health;
let readinessDelay = 0;
let refuseRun = false;
let planReply = null; // () => {status, body}
let hostReply = { status: 200, body: { host: hostReport, family, readiness } };
const keys = (body) => Object.keys(body).sort();
const planFor = (body) => {
  const entry = readiness.catalog.find((c) => c.id === body.catalog_id);
  const seconds = Number(body.options?.seconds ?? 30);
  return {
    token: `tok-${body.catalog_id}`, catalog_id: body.catalog_id,
    program: `profile:hz:99 /pid == 1234/ { @[ustack] = count(); }\ninterval:s:${seconds} { exit(); }`,
    command: ["sudo", "-n", "--", "/usr/bin/bpftrace", "-f", "json", "-"],
    duration_s: seconds, kill_budget_s: seconds + 20, overhead: entry.overhead, expires_at: new Date(Date.now() + 300000).toISOString(),
  };
};

const h = await open("/api/remote/host", "host-recordings", {
  "/api/profiles/list": () => ({ status: 200, body: { items: [profile], secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } } }),
  "/api/connect": () => ({ status: 200, body: { version: "8.4.11", engine: "mysql", flavor: "mysql", product: "MySQL", databases: ["app"], schemas: ["app"] } }),
  "/api/remote/access/list": () => ({ status: 200, body: links }),
  "/api/live/health": () => ({ status: 200, body: healthBody }),
  "/api/remote/trace/readiness": (body) => {
    calls.readiness.push(body);
    assert.deepEqual(keys(body), ["connection"]);
    return { status: 200, body: readiness, delay: readinessDelay };
  },
  "/api/remote/trace/plan": (body) => {
    calls.plan.push(body);
    assert.deepEqual(keys(body), ["catalog_id", "connection", "options"]);
    return planReply ? planReply(body) : { status: 200, body: planFor(body) };
  },
  "/api/remote/trace/run": (body) => {
    if (refuseRun) return { status: 400, body: { error: "Read host to check this host again.", code: "needs_check" } };
    calls.run.push(body);
    assert.deepEqual(keys(body), ["token"]);
    const id = `rec-${nextId++}`;
    const catalog = body.token.replace(/^tok-/, "");
    recs.set(id, { recording_id: id, catalog_id: catalog, state: "running", started_at: new Date().toISOString(), duration_s: 30 });
    return { status: 200, body: { recording_id: id, state: "running" } };
  },
  "/api/remote/trace/get": (body) => {
    calls.get.push(body);
    assert.deepEqual(keys(body), ["recording_id"]);
    return { status: 200, body: recs.get(body.recording_id) };
  },
  "/api/remote/trace/list": (body) => {
    calls.list.push(body);
    assert.deepEqual(keys(body), ["connection"]);
    return { status: 200, body: { recordings: [...recs.values()] } };
  },
  "/api/remote/trace/cancel": (body) => {
    calls.cancel.push(body);
    assert.deepEqual(keys(body), ["recording_id"]);
    return { status: 200, body: { recording_id: body.recording_id, state: "cancelled" } };
  },
  "/api/remote/trace/save": (body) => {
    calls.save.push(body);
    recs.set(body.recording_id, { ...recs.get(body.recording_id), saved: true });
    return { status: 200, body: { recording_id: body.recording_id, saved: true } };
  },
  "/api/remote/trace/delete": (body) => {
    calls.del.push(body);
    recs.delete(body.recording_id);
    return { status: 200, body: { recording_id: body.recording_id, deleted: true } };
  },
}, { list: "docked" });
const { page, state } = h;
state.fallback = { status: 200, body: { host: hostReport, family, readiness } };
// The host endpoint answers from state.queue/fallback; record what it was sent.
const hostRead = () => state.seen.filter((b) => b.interval !== undefined);
const shots = path.resolve(process.env.PERF_SHOTS || h.shots);
await fs.mkdir(shots, { recursive: true });
const text = (selector) => page.$eval(selector, (e) => e.textContent);
const view = (kind) => `.server-view[data-view="${kind}"]`;
const external = [];
page.on("request", (r) => {
  const host = new URL(r.url()).hostname;
  if (host && host !== "127.0.0.1" && host !== "localhost") external.push(r.url());
});

async function shoot(name) {
  for (const theme of ["light", "dark"]) for (const width of [1440, 720]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    await page.setViewport({ width, height: width === 720 ? 560 : 1000 });
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    await pause(250);
    await noOverflow(`${name} ${theme} ${width}`);
    await page.screenshot({ path: path.join(shots, `host-${name}-${theme}-${width}.png`) });
  }
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(200);
}
async function waitFor(check, what, timeout = 15000) {
  const start = Date.now();
  while (!(await check())) {
    if (Date.now() - start > timeout) assert.fail(`timed out waiting for ${what}`);
    await pause(100);
  }
}
const noOverflow = (what) => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth).then((ok) => assert.ok(ok, `${what}: no horizontal page overflow`));
const clickText = async (scope, label) => {
  const buttons = await page.$$(`${scope} button`);
  for (const b of buttons) {
    if ((await b.evaluate((e) => e.textContent.trim())) === label && (await b.evaluate((e) => e.offsetParent !== null))) { await b.click(); return; }
  }
  assert.fail(`no visible button "${label}" in ${scope}`);
};

try {
  await page.waitForSelector("#connections-table", { visible: true });
  await connectionAction(page, "db1-prod", "Use");

  // ---- 1. The gate: no Remote management link ------------------------------------
  await h.workload();
  const labels = await page.$$eval(".source-list .source-group", (groups) => groups.map((g) => [g.querySelector("h3")?.textContent, [...g.querySelectorAll(".source-label")].map((e) => e.textContent)]));
  assert.deepEqual(labels.at(-1), ["Host", ["Host", "Recordings"]], "Workload has a Host group");
  await h.view("host");
  await page.waitForSelector(`${view("host")} .gate`, { visible: true });
  assert.match(await text(`${view("host")} .gate`), /database host is not linked over SSH/);
  assert.ok(await page.$(`${view("host")} .gate button[data-action="link-ssh-host"]`), "Link SSH host is offered");
  assert.equal(hostRead().length, 0, "opening Host reads nothing: SSH opens only on a click");
  assert.equal(calls.readiness.length, 0);
  await h.view("recordings");
  await page.waitForSelector(`${view("recordings")} .gate`, { visible: true });
  assert.ok(await page.$(`${view("recordings")} .gate button[data-action="link-ssh-host"]`));
  assert.equal(calls.list.length, 0, "no link: even the list is not asked for");
  await shoot("gate");

  // ---- 2. Linked: Read host shows the numbers ------------------------------------
  links = { links: [{ profile_id: "p-db1", ssh_connection_id: "ssh-abc", unit: "mysql.service", state: "linked" }] };
  await h.view("host");
  await page.waitForSelector(`${view("host")} .view-empty`, { visible: true });
  assert.equal(hostRead().length, 0, "linked still reads nothing until the click");
  await page.click(`${view("host")} .view-empty button.primary`);
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });
  assert.equal(hostRead().length, 1);
  assert.deepEqual(keys(hostRead()[0]), ["connection", "interval", "open"]);
  assert.equal(hostRead()[0].open, true, "Read host is the click that may sign in");
  assert.equal(hostRead()[0].interval, 10);
  const tile = (metric) => text(`${view("host")} .tile-item[data-metric="${metric}"]`);
  assert.match(await tile("cpu"), /CPU busy45%.*Lower is better/s, "CPU busy = 100 - idle");
  assert.match(await tile("iowait"), /Waiting for disk6\.9%.*Lower is better/s);
  assert.match(await tile("memory"), /Memory available2\.0 GiB.*Higher is better/s);
  assert.match(await tile("rss"), /mysqld memory4\.0 GiB/);
  assert.match(await tile("disk"), /Busiest disk \(sda2\)37%.*Lower is better/s);
  assert.deepEqual(await page.$$eval(`${view("host")} .host-checks [data-diagnostic]`, (els) => els.map((e) => e.dataset.diagnostic)), ["host_io_pressure", "host_swap"], "problems first");
  const threads = await page.$$eval(`${view("host")} [aria-label="mysqld threads by kind"] tbody tr`, (rows) => rows.map((r) => r.textContent));
  assert.ok(/connection.*12.*88/.test(threads[0]), threads[0]);
  assert.match(await text(`${view("host")} .host-section:nth-of-type(2)`), /lower is better|Lower is better/i);
  assert.match(await text(view("host")), /\/proc\/1234\/io/, "unreadable files are listed");
  assert.equal((await text(view("host"))).includes("— "), false, "no em dash joins phrases");
  await noOverflow("host 1440");
  await shoot("view");
  await h.select(`${view("host")} [data-diagnostic="host_io_pressure"]`);
  assert.match(await h.inspector(), /Tasks waited on the disk/);
  assert.match(await h.inspector(), /Caveat: Pressure can also come from other tenants/);
  await shoot("inspector");

  // ---- 3. Host refused (link not proved) -------------------------------------------
  state.queue.push({ status: 200, body: { host: null, family: null, readiness: { ...readiness, state: "not_proved", reason: "SSH reaches a different host than the one answering SQL.", catalog: [], ebpf: null } } });
  if (await page.$(".detail-back")) await page.click(".detail-back");
  await h.refresh();
  await page.waitForSelector(`${view("host")} [data-host-state="not_proved"]`, { visible: true });
  assert.match(await text(`${view("host")} .gate`), /different host than the one answering SQL/);
  state.fallback = { status: 200, body: { host: hostReport, family, readiness } };
  await h.refresh();
  await page.waitForSelector(`${view("host")} .tile-grid`, { visible: true });

  // ---- 3b. Refresh all re-reads the host without ever signing in -----------------
  const beforeAll = hostRead().length;
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await waitFor(async () => hostRead().length > beforeAll, "Refresh all to read the host");
  assert.equal(hostRead().length, beforeAll + 1, "Refresh all reads the host once");
  assert.equal(hostRead().at(-1).open, false, "Refresh all sends open=false: it never opens SSH");
  await waitFor(async () => !(await page.$(".server-place .refresh-all-stop")), "Refresh all to finish");

  // ---- 4. Recordings: readiness and catalog -----------------------------------------
  await h.view("recordings");
  await waitFor(() => calls.list.length >= 1, "the list of recordings");
  assert.equal(calls.readiness.length, 0, "readiness waits for the click");
  // Host's reading already carried the readiness, so the catalog is there.
  await page.waitForSelector(`${view("recordings")} .rec-card[data-catalog="cpu_profile"]`, { visible: true });
  assert.match(await text(`${view("recordings")} [data-catalog="cpu_profile"] .pill`), /Low overhead/);
  assert.match(await text(`${view("recordings")} [data-catalog="syscalls"] .pill`), /High overhead/);
  assert.match(await text(`${view("recordings")} #rec-catalog-h + .hint`), /Lower is better/);
  const syscallsRecord = `${view("recordings")} button[data-action="record"][data-catalog="syscalls"]`;
  assert.equal(await page.$eval(syscallsRecord, (b) => b.disabled), true, "high overhead needs the acknowledgement");
  assert.match(await text(`${view("recordings")} [data-catalog="syscalls"] [data-why]`), /Tick "I accept the high overhead/);
  await page.click(`${view("recordings")} [data-catalog="syscalls"] input[type="checkbox"]`);
  assert.equal(await page.$eval(syscallsRecord, (b) => b.disabled), false);
  await clickText(view("recordings"), "Check this host");
  await waitFor(() => calls.readiness.length === 1, "the readiness check");
  await shoot("recordings-catalog");
  assert.equal(await page.$(`${view("recordings")} [data-recordings-env-keep]`), null, "no env_keep step when sudo keeps the settings");

  // ---- 4b. bpftrace below 0.20 without the sudoers Defaults line ------------------------
  const defaultsLine = 'Defaults!/usr/bin/bpftrace env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"';
  const envReadiness = structuredClone(readiness);
  envReadiness.ebpf.bpftrace.version = "0.17.0";
  envReadiness.ebpf.sudo = {
    status: "allowed", sudoers_line: null, env_keep: "missing", defaults_line: defaultsLine,
    detail: "sudo -n allows bpftrace, but the sudoers Defaults line to keep BPFTRACE_MAP_KEYS_MAX and BPFTRACE_CACHE_USER_SYMBOLS is missing.",
  };
  const cpuEntry = envReadiness.catalog.find((c) => c.id === "cpu_profile");
  Object.assign(cpuEntry, { enabled: false, why_not: "CPU profile on bpftrace 0.17.0 needs the sudoers Defaults line shown above, so its settings for stack maps and symbol caching reach bpftrace through sudo." });
  const savedReadiness = structuredClone(readiness);
  const swapReadiness = (next) => { for (const key of Object.keys(readiness)) delete readiness[key]; Object.assign(readiness, structuredClone(next)); };
  swapReadiness(envReadiness);
  await clickText(view("recordings"), "Check this host");
  await waitFor(() => calls.readiness.length === 2, "the env_keep readiness check");
  await page.waitForSelector(`${view("recordings")} [data-recordings-env-keep]`, { visible: true });
  const envText = await text(`${view("recordings")} [data-recordings-env-keep]`);
  assert.match(envText, /Defaults line to keep BPFTRACE_MAP_KEYS_MAX/);
  assert.ok(envText.includes(defaultsLine), "the exact Defaults line is shown to copy");
  assert.equal(await page.$(`${view("recordings")} [data-recordings-sudo]`), null, "sudo itself is allowed: no sudoers rule step");
  assert.equal(await page.$eval(`${view("recordings")} button[data-action="record"][data-catalog="cpu_profile"]`, (b) => b.disabled), true,
    "stack recordings wait for the Defaults line");
  assert.match(await text(`${view("recordings")} [data-catalog="cpu_profile"] [data-why]`), /needs the sudoers Defaults line/);
  await noOverflow("recordings env_keep 1440");
  await shoot("recordings-env-keep");
  // Other recordings still run; their plan says what the missing line costs.
  const envNote = "sudoers does not confirm env_keep for BPFTRACE_MAP_KEYS_MAX and BPFTRACE_CACHE_USER_SYMBOLS, so bpftrace maps are limited to 4096 keys.";
  planReply = (body) => ({ status: 200, body: { ...planFor(body), note: envNote } });
  await clickText(`${view("recordings")} [data-catalog="fsync_by_file"]`, "Record");
  await page.waitForSelector("dialog.recording-confirm[open]", { visible: true });
  assert.equal(await text("dialog.recording-confirm [data-plan-note]"), envNote, "the plan note is shown as plain text");
  await shoot("confirm-note");
  await page.keyboard.press("Escape");
  await page.waitForSelector("dialog.recording-confirm", { hidden: true });
  assert.equal(calls.run.length, 0, "closing the review runs nothing");
  planReply = null;
  swapReadiness(savedReadiness);
  await clickText(view("recordings"), "Check this host");
  await waitFor(() => calls.readiness.length === 3, "the readiness check after the Defaults line");
  await page.waitForSelector(`${view("recordings")} [data-recordings-env-keep]`, { hidden: true });

  // ---- 5. A refused plan --------------------------------------------------------------
  planReply = () => ({ status: 400, body: { error: "The process id changed since the link was proved. Check the host again." } });
  const cpuRecord = `${view("recordings")} button[data-action="record"][data-catalog="cpu_profile"]`;
  await page.click(cpuRecord);
  await page.waitForSelector(`${view("recordings")} [data-plan-error]`, { visible: true });
  assert.match(await text(`${view("recordings")} [data-plan-error]`), /process id changed/);
  assert.equal(calls.run.length, 0, "a refused plan starts nothing");
  assert.equal(await page.$("dialog.recording-confirm"), null, "no confirmation for a refused plan");
  const beforeRecheck = calls.readiness.length;
  planReply = () => ({ status: 400, body: { error: "Read host to check this host again.", code: "needs_check" } });
  await page.click(cpuRecord);
  const checkAgain = `${view("recordings")} [data-plan-error] [data-action="check-host-again"]`;
  await page.waitForSelector(checkAgain, { visible: true });
  assert.match(await text(`${view("recordings")} [data-plan-error]`), /Read host to check this host again/);
  await shoot("needs-check");
  assert.equal(calls.readiness.length, beforeRecheck, "a stale check never automatically reads SSH");
  readinessDelay = 800;
  await page.click(checkAgain);
  await page.waitForFunction((selector) => document.querySelector(selector)?.disabled, {}, checkAgain);
  assert.match(await text(checkAgain), /Checking host/);
  await page.waitForSelector(`${view("recordings")} [data-plan-error]`, { hidden: true });
  assert.equal(calls.readiness.length, beforeRecheck + 1, "Check host again makes exactly one readiness request");
  assert.equal(calls.run.length, 0, "checking never starts a recording");
  readinessDelay = 0;
  planReply = null;

  // A stale run uses the same click-only recovery and discards its old review.
  await page.click(cpuRecord);
  await page.waitForSelector("dialog.recording-confirm[open]");
  refuseRun = true;
  await clickText("dialog.recording-confirm", "Start recording");
  const runCheckAgain = 'dialog.recording-confirm [data-run-error] [data-action="check-host-again"]';
  await page.waitForSelector(runCheckAgain, { visible: true });
  assert.equal(calls.readiness.length, beforeRecheck + 1, "a refused run never automatically checks the host");
  await page.click(runCheckAgain);
  await page.waitForSelector("dialog.recording-confirm", { hidden: true });
  assert.equal(calls.readiness.length, beforeRecheck + 2, "run recovery checks exactly once");
  assert.equal(calls.run.length, 0, "run recovery never retries the obsolete plan");
  refuseRun = false;

  // ---- 6. CPU recording: confirm shows the exact program and command -----------------
  await page.click(cpuRecord);
  await page.waitForSelector("dialog.recording-confirm[open]", { visible: true });
  const confirmText = await text("dialog.recording-confirm");
  assert.match(confirmText, /sudo -n -- \/usr\/bin\/bpftrace -f json -/, "the exact command");
  assert.match(confirmText, /profile:hz:99 \/pid == 1234\/ \{ @\[ustack\] = count\(\); \}/, "the exact program");
  assert.match(confirmText, /interval:s:30 \{ exit\(\); \}/);
  assert.match(confirmText, /Low overhead/);
  assert.equal(calls.run.length, 0, "nothing runs before the confirmation");
  await shoot("confirm");
  await clickText("dialog.recording-confirm", "Start recording");
  await page.waitForSelector(`${view("recordings")} .rec-active[data-state="running"]`, { visible: true });
  assert.equal(calls.run.length, 1);
  assert.equal(calls.run[0].token, "tok-cpu_profile");
  assert.equal(await page.$eval(cpuRecord, (b) => b.disabled), true, "the host is busy while a recording runs");
  assert.match(await text(`${view("recordings")} [data-catalog="cpu_profile"] [data-why]`), /busy with|running on this host/);
  // Resolving symbols, then done.
  const id1 = [...recs.keys()][0];
  recs.set(id1, { ...recs.get(id1), state: "resolving" });
  await page.waitForSelector(`${view("recordings")} .rec-active[data-state="resolving"]`, { visible: true, timeout: 8000 });
  assert.match(await text(`${view("recordings")} .rec-active`), /Resolving symbols/);
  assert.match(await text(`${view("recordings")} .rec-active`), /turning addresses into function names/);
  recs.set(id1, { ...stacksRec, recording_id: id1, catalog_id: "cpu_profile", context: contexts.partial });
  await page.waitForSelector(`${view("recordings")} .rec-chart svg.mfc-flame g[data-node-id]`, { visible: true, timeout: 10000 });
  const frames = await page.$$eval(`${view("recordings")} .rec-chart svg.mfc-flame g[data-node-id]`, (g) => g.map((e) => e.getAttribute("aria-label")));
  assert.ok(frames.some((f) => f.startsWith("row_search_mvcc")), "the leaf frame is drawn");
  assert.ok(frames.some((f) => f.startsWith("connection (")), "the thread kind is a frame");
  assert.ok(frames[0].startsWith("mysqld ("), "the root is the process");
  assert.match(frames.find((f) => f.startsWith("mysqld (")), /100\.00%/);
  assert.match(await text(`${view("recordings")} .rec-result`), /380 samples over 30 s/);
  assert.match(await text(`${view("recordings")} .rec-result`), /4% of samples stop before reaching the thread entry/);
  assert.match(await text(`${view("recordings")} [data-direction="flamegraph"]`), /narrower is better/);
  assert.match(await text(`${view("recordings")} [data-recording-context]`), /Over the same window .*: 1 top statement changed; 1 wait event changed\. Open Top statements$/);
  assert.match(await page.$eval(`${view("recordings")} [data-recording-context]`, (e) => e.title), /only digests present in both top-200 samples/);
  assert.ok(await page.$(`${view("recordings")} [data-recording-context] button`), "Open Top statements");
  assert.equal(await page.$(`${view("recordings")} .rec-active`), null, "nothing is running any more");
  await noOverflow("recordings 1440");
  await shoot("flamegraph");
  await clickText(view("recordings"), "Keep this recording");
  await waitFor(() => calls.save.length === 1, "the save");

  // ---- 7. Histogram recording ----------------------------------------------------------
  await clickText(`${view("recordings")} [data-catalog="fsync_by_file"]`, "Record").catch(() => assert.fail("fsync_by_file is in the catalog"));
  await page.waitForSelector("dialog.recording-confirm[open]");
  await clickText("dialog.recording-confirm", "Start recording");
  await waitFor(() => calls.run.length === 2, "the second run");
  const id2 = [...recs.keys()].at(-1);
  recs.set(id2, { ...histRec, recording_id: id2, context: contexts.reset });
  await page.waitForSelector(`${view("recordings")} .rec-hist[data-series="redo log"] .rec-hist-row`, { visible: true, timeout: 10000 });
  const series = await page.$$eval(`${view("recordings")} .rec-hist`, (els) => els.map((e) => e.dataset.series));
  assert.deepEqual(series, ["redo log", "binary log"]);
  assert.match(await text(`${view("recordings")} .rec-hist[data-series="redo log"] p`), /2,450 calls\. Most took 256 to 1\.0 ms|2,450 calls\. Most took/);
  assert.match(await text(`${view("recordings")} .rec-hist[data-series="redo log"] p`), /estimates/);
  const counts = await page.$$eval(`${view("recordings")} .rec-hist[data-series="redo log"] .rec-hist-count`, (els) => els.map((e) => e.textContent));
  assert.deepEqual(counts, ["1,300", "900", "200", "50"]);
  assert.match(await text(`${view("recordings")} .rec-result`), /fewer slow calls is better/);
  assert.deepEqual(await page.$$eval(`${view("recordings")} .rec-notes li`, (els) => els.map((e) => e.textContent)), histRec.result.notes);
  assert.equal(await page.$(`${view("recordings")} .rec-notes img, ${view("recordings")} .rec-notes b`), null, "HTML-looking notes stay literal text");
  assert.match(await text(`${view("recordings")} [data-recording-context]`), /Top statements could not be compared because the server's counters were reset; 0 wait events changed\./);
  await noOverflow("histogram 1440");
  await shoot("histogram");

  // ---- 7b. Page faults: a window summary, then the timestamped OOM events ----------------------
  await clickText(`${view("recordings")} [data-catalog="page_faults_oom"]`, "Record").catch(() => assert.fail("page_faults_oom is in the catalog"));
  await page.waitForSelector("dialog.recording-confirm[open]");
  await clickText("dialog.recording-confirm", "Start recording");
  await waitFor(() => calls.run.length === 3, "the page fault run");
  const id3 = [...recs.keys()].at(-1);
  recs.set(id3, { ...eventsRec, recording_id: id3, context: contexts.unavailable });
  await page.waitForSelector(`${view("recordings")} .rec-fault-summary`, { visible: true, timeout: 10000 });
  const summaryText = await text(`${view("recordings")} .rec-fault-summary`);
  assert.match(summaryText, /Major page faults over the whole recording/);
  assert.match(summaryText, /1,500/);
  assert.match(summaryText, /fewer is better/);
  assert.match(await text(`${view("recordings")} .rec-result`), /OOM kill of another process/);
  assert.doesNotMatch(await text(`${view("recordings")} .rec-result`), /0\.000/, "fault counts are not events at time zero");
  assert.match(await text(`${view("recordings")} [data-recording-context]`), /^No SQL context for this recording\. SQL context could not be sampled\.\s*$/);
  assert.equal(await page.$(`${view("recordings")} [data-recording-context] button`), null, "no link without a context");
  await noOverflow("events 1440");
  await shoot("events");

  // ---- 7c. Waits context edge cases: reset waits window, and capped + untimed wait events ----
  const beforeResetWaits = calls.run.length;
  await page.$eval(`${view("recordings")} [data-catalog="fsync_by_file"] button[data-action="record"]`, (b) => b.scrollIntoView({ block: "center" }));
  await clickText(`${view("recordings")} [data-catalog="fsync_by_file"]`, "Record");
  await page.waitForSelector("dialog.recording-confirm[open]");
  await clickText("dialog.recording-confirm", "Start recording");
  await waitFor(() => calls.run.length === beforeResetWaits + 1, "the waits-reset run");
  const idWaitsReset = [...recs.keys()].at(-1);
  recs.set(idWaitsReset, { ...histRec, recording_id: idWaitsReset, context: contexts.waits_reset });
  await waitFor(
    async () => (await page.$(`${view("recordings")} [data-result="${idWaitsReset}"] [data-recording-context]`)) !== null,
    "waits-reset recording context",
  );
  const waitsResetText = await text(`${view("recordings")} [data-recording-context]`);
  assert.doesNotMatch(waitsResetText, /0 wait events changed/, "reset waits window must not report 0 wait events changed");
  assert.match(waitsResetText, /1 top statement changed; wait events could not be compared because the server's wait counters were reset\./);

  const beforeCappedWaits = calls.run.length;
  await page.$eval(`${view("recordings")} [data-catalog="fsync_by_file"] button[data-action="record"]`, (b) => b.scrollIntoView({ block: "center" }));
  await clickText(`${view("recordings")} [data-catalog="fsync_by_file"]`, "Record");
  await page.waitForSelector("dialog.recording-confirm[open]");
  await clickText("dialog.recording-confirm", "Start recording");
  await waitFor(() => calls.run.length === beforeCappedWaits + 1, "the waits-capped run");
  const idWaitsCapped = [...recs.keys()].at(-1);
  recs.set(idWaitsCapped, { ...histRec, recording_id: idWaitsCapped, context: contexts.waits_capped });
  await waitFor(
    async () => (await page.$(`${view("recordings")} [data-result="${idWaitsCapped}"] [data-recording-context]`)) !== null,
    "waits-capped recording context",
  );
  const waitsCappedText = await text(`${view("recordings")} [data-recording-context]`);
  assert.match(waitsCappedText, /1 top statement changed; 25 wait events changed\./, "changed waits count includes events + more + untimed");

  // ---- 8. Cancel says what is true -------------------------------------------------------
  const before = calls.run.length;
  // The result above (flame graph, notes, context) is tall: bring the button into view first.
  await page.$eval(cpuRecord, (b) => b.scrollIntoView({ block: "center" }));
  await page.click(cpuRecord);
  await page.waitForSelector("dialog.recording-confirm[open]");
  await clickText("dialog.recording-confirm", "Start recording");
  await waitFor(() => calls.run.length === before + 1, "the third run");
  await page.waitForSelector(`${view("recordings")} .rec-active[data-state="running"]`);
  assert.match(await text(`${view("recordings")} .rec-active`), /the host ends the recording by itself/);
  await page.click(`${view("recordings")} button[data-action="cancel-recording"]`);
  await page.waitForSelector(`${view("recordings")} [data-cancel-note]`, { visible: true });
  assert.equal(calls.cancel.length, 1);
  const note = await text(`${view("recordings")} [data-cancel-note]`);
  assert.match(note, /bpftrace on the host ends by itself/);
  assert.match(note, /the host stays busy until then/);
  assert.equal(await page.$eval(cpuRecord, (b) => b.disabled), true, "Record stays off while the host is busy");
  assert.match(await text(`${view("recordings")} [data-catalog="cpu_profile"] [data-why]`), /busy with an earlier recording until/);
  await shoot("cancelled");

  // ---- 9. Health shows the Host card, or why there is none -----------------------------------
  healthBody = { ...health, host: family };
  await h.server();
  await h.view("health");
  await page.waitForSelector(`${view("health")} .health-host [data-diagnostic="host:host_io_pressure"]`, { visible: true });
  assert.match(await text(`${view("health")} .health-host`), /Disk pressure/);
  assert.match(await text(`${view("health")} .health-host .grouped-aside`), /Lower pressure is better/);
  assert.equal(hostRead().length, 4, "Health never reads the host itself");
  await shoot("health");
  await h.select(`${view("health")} [data-diagnostic="host:host_io_pressure"]`);
  assert.match(await h.inspector(), /Tasks waited on the disk/);
  healthBody = { ...health, host: { state: "no_session", reason: "The Remote management SSH session is not open, and Health never opens one.", link: null } };
  if (await page.$(".detail-back")) await page.click(".detail-back");
  await h.refresh();
  await page.waitForSelector(`${view("health")} [data-host-state="no_session"]`, { visible: true });
  assert.match(await text(`${view("health")} [data-host-state="no_session"]`), /Host: not read\. The Remote management SSH session is not open/);
  assert.equal(await page.$(`${view("health")} .health-host`), null);
  const sshBefore = calls.readiness.length;
  await page.click(`${view("health")} [data-action="open-host"]`);
  await page.waitForSelector(view("host"), { visible: true });
  assert.equal(calls.readiness.length, sshBefore, "Open Host only navigates");
} finally {
  const errors = h.errors.filter((e) => !/Not mocked/.test(e));
  await h.close();
  assert.deepEqual(errors, [], "no page errors");
  assert.deepEqual(external, [], "nothing leaves this machine");
}
console.log("host-recordings: ok");
