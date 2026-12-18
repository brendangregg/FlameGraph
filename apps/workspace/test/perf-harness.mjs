// Shared harness for the Server place's view suites (Waits, Indexes, Tables,
// I/O, Parameters, Instruments, Sessions, InnoDB, the sub-navigation):
// the real Python server on a temporary workspace database (session autosave,
// the rest of the API), with one live endpoint mocked from fixtures captured
// on throwaway MySQL and MariaDB servers.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const fixtures = fileURLToPath(new URL("./fixtures/", import.meta.url));

/** Launch the suite browser as the leader of its own process group (POSIX:
 * detached), so closeBrowser's force path can signal the whole tree, renderer,
 * GPU and utility children included. Windows gets the same tree through
 * taskkill /T, as the suite runner's stopWorker does. */
export async function launchBrowser(launchArgs = []) {
  return puppeteer.launch({ headless: "shell", detached: process.platform !== "win32", args: [...browserArgs, ...launchArgs] });
}

/** Stop the browser's whole tree, not only its parent process: on POSIX the
 * group the detached browser leads (kill(-pid)); on Windows taskkill /T. The
 * parent alone is the fallback when the tree signal is refused. */
export function killBrowserTree(browserProcess) {
  if (!browserProcess || browserProcess.exitCode !== null || browserProcess.signalCode !== null) return;
  if (process.platform === "win32") {
    const result = spawnSync("taskkill", ["/F", "/T", "/PID", String(browserProcess.pid)], { stdio: "ignore", timeout: 5000 });
    if ((result.error || result.status !== 0) && browserProcess.exitCode === null && browserProcess.signalCode === null) {
      browserProcess.kill("SIGKILL");
    }
    return;
  }
  // ESRCH means the group is already gone; like EPERM (a group of only an
  // unreaped zombie) it leaves nothing to stop, as run_workspace_suites.mjs.
  try { process.kill(-browserProcess.pid, "SIGKILL"); }
  catch (error) { if (!["ESRCH", "EPERM"].includes(error.code)) throw error; }
  if (browserProcess.exitCode === null && browserProcess.signalCode === null) browserProcess.kill("SIGKILL");
}

/** Close the browser with a bound, then force-stop its whole tree. The bound
 * exists because browser.close() waits on the browser answering Browser.close
 * with no timeout of its own: on a saturated machine the answer never came
 * (the browser was still alive minutes later; health.mjs stalled here twice
 * in release runs until the runner's timeout). */
export async function closeBrowser(browser, { forceMs = 15000 } = {}) {
  const browserProcess = browser.process();
  const force = new Promise((resolve) => {
    const timer = setTimeout(() => {
      killBrowserTree(browserProcess);
      resolve();
    }, forceMs);
    timer.unref();
  });
  await Promise.race([browser.close().catch(() => undefined), force]);
  killBrowserTree(browserProcess);
}

export const load = async (name) => JSON.parse(await fs.readFile(path.join(fixtures, name), "utf8"));
export const pause = (ms) => new Promise((r) => setTimeout(r, ms));

/** Review the three portal regression surfaces in both appearances and at the
 * minimum desktop width. Reopen after each layout settles so the screenshot
 * records the visible opener and panel together, then restore the test state. */
export async function portalScreenshots(page, name, opener, panel) {
  const directory = path.join(root, "local", "portal");
  await fs.mkdir(directory, { recursive: true });
  const viewport = page.viewport();
  const before = await page.evaluate(() => ({ theme: document.documentElement.getAttribute("data-theme"), x: scrollX, y: scrollY }));
  const close = async () => {
    if (!(await page.$(panel))) return;
    await page.keyboard.press("Escape");
    await page.waitForSelector(panel, { hidden: true });
  };
  const reopen = async () => {
    await page.waitForFunction(() => [...document.querySelectorAll(".server-place:not(.is-tuning-place)")]
      .filter(place => !place.closest("[hidden]") && place.offsetParent !== null)
      .every(place => place.querySelector(".server-layout")?.classList.contains("is-compact") === (place.clientWidth < 720)));
    await page.waitForSelector(opener, { visible: true });
    await page.$eval(opener, button => button.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" }));
    await page.click(opener);
    await page.waitForSelector(panel, { visible: true });
    await page.$eval(panel, surface => Promise.allSettled(surface.getAnimations().map(animation => animation.finished)));
    await page.waitForFunction(selector => {
      const surface = document.querySelector(selector);
      const rect = surface.getBoundingClientRect();
      return getComputedStyle(surface).visibility === "visible" && rect.top >= 0 && rect.left >= 0 && rect.right <= innerWidth && rect.bottom <= innerHeight;
    }, {}, panel);
  };
  try {
    for (const theme of ["light", "dark"]) for (const width of [1440, 720]) {
      await close();
      await page.evaluate(value => document.documentElement.dataset.theme = value, theme);
      await page.setViewport({ width, height: width === 1440 ? 900 : 600 });
      await reopen();
      await page.screenshot({ path: path.join(directory, `${name}-${width}-${theme}.png`) });
    }
  } finally {
    await close();
    await page.evaluate(theme => {
      if (theme === null) document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", theme);
    }, before.theme);
    await page.setViewport(viewport);
    await reopen();
    await page.evaluate(({ x, y }) => window.scrollTo(x, y), before);
  }
}
/** Extra Chromium launch flags for sandboxes that refuse the defaults
 * (MYFLAMES_BROWSER_ARGS="--no-sandbox"); empty in a normal environment. */
export const browserArgs = (process.env.MYFLAMES_BROWSER_ARGS || "").split(" ").filter(Boolean);
/** Optional CPU throttling rate (Emulation.setCPUThrottlingRate) for stress
 * runs (MYFLAMES_CPU_THROTTLE=6); off by default (unset or <= 1). */
export const cpuThrottle = Number(process.env.MYFLAMES_CPU_THROTTLE || 0);
export async function applyCpuThrottle(page) {
  if (Number.isFinite(cpuThrottle) && cpuThrottle > 1) await page.emulateCPUThrottling(cpuThrottle);
}

/** The Server sub-navigation labels by group, in order (SERVER_VIEWS in
 * Server.tsx). The one place suites learn the list: update it with a new view. */
export const SERVER_GROUPS = {
  Overview: ["Health", "InnoDB", "Error log"],
  Contention: ["Locks"],
  Schema: ["Indexes", "Tables"],
  Setup: ["Parameters", "Instruments", "Maintenance", "Service"],
  Security: ["Users and roles"],
};
export const WORKLOAD_GROUPS = {
  Queries: ["Top statements", "Processlist"],
  Resources: ["Memory", "Waits", "I/O"],
  Host: ["Host", "Recordings"],
};
export const SERVER_VIEW_LABELS = Object.values(SERVER_GROUPS).flat();
export const WORKLOAD_VIEW_LABELS = Object.values(WORKLOAD_GROUPS).flat();
/** The Server state a session saves when nothing was changed (normalizeLab in
 * session.ts). Suites spread it under the values they set, so an exact
 * comparison stays exact when a view adds a saved key: update it here. */
export const SLOW_DEFAULTS = {
  kind: "health", order: "total", min_seconds: 0, health_interval: 5, schema: "", memory_interval: 5, waits_interval: 10, io_interval: 10,
  inspector: false, sessions_scope: "active", maintenance_section: "tools",
};

/** Explicit synthetic SHOW GRANTS decisions for UI gating, not server evidence. */
export const privilegeAnswer = (state, need = "CONNECTION_ADMIN or SUPER", extra = {}) => ({
  state, allowed: state === "allowed" ? true : state === "denied" ? false : null,
  missing: state === "denied" ? [need] : [], need, reason: state === "denied" ? `Needs ${need}.` : "",
  grey_out: state === "denied", available: true, ...extra,
});
export async function assertPrivilege(page, selector, state, need, { unverifiedBadge = false } = {}) {
  // Wait for the state and aria-disabled together: a dialog can still hold its
  // action disabled while it re-checks the target (slower CI runners).
  await page.waitForFunction((s, expected) => {
    const element = document.querySelector(s);
    return element?.dataset.privilegeState === expected && element.getAttribute("aria-disabled") === String(expected === "denied");
  }, {}, selector, state);
  const actual = await page.$eval(selector, e => ({ disabled: e.disabled, aria: e.getAttribute("aria-disabled"), title: e.title,
    described: (e.getAttribute("aria-describedby") || "").split(" ").map(id => document.getElementById(id)?.textContent || "").join(" "),
    unverified: !!e.querySelector(".privilege-unverified") }));
  assert.equal(actual.disabled, false, "privilege denial never removes the button from keyboard focus");
  assert.equal(actual.aria, String(state === "denied"));
  assert.equal(actual.unverified, unverifiedBadge);
  if (state === "unknown") assert.match(actual.described, /Unverified/);
  if (need) { assert.ok(actual.title.includes(need), actual.title); assert.ok(actual.described.includes(need), actual.described); }
  await page.focus(selector);
  assert.equal(await page.$eval(selector, e => document.activeElement === e), true);
}

/** Seed only a throwaway WorkspaceStore, before its server starts. Existing
 * rows win when onlyMissing is set, including an explicit floating choice. */
export function seedUiPreferences(store, preferences, { onlyMissing = false } = {}) {
  const result = spawnSync(process.env.PYTHON || "python3", ["-c", `
import json, sys
from contextlib import closing
from myflames.workspace_store import WorkspaceStore
store = WorkspaceStore(sys.argv[1])
changes = json.loads(sys.argv[2])
if sys.argv[3] == "true" and store.path.exists():
    with closing(store._connect()) as conn:
        stored = {row[0] for row in conn.execute("SELECT key FROM settings WHERE key LIKE 'ui.%'")}
    changes = {key: value for key, value in changes.items() if 'ui.' + key not in stored}
if changes:
    store.set_ui_preferences(changes)
`, store, JSON.stringify(preferences), String(onlyMissing)], {
    cwd: root, encoding: "utf8", env: { ...process.env, HOME: path.dirname(store), USERPROFILE: path.dirname(store), MYFLAMES_SECRET_BACKEND: "vault" },
  });
  if (result.status !== 0) throw new Error(`UI preference seed failed: ${result.stderr}`);
}

/** Runtime appearance sweeps persist the same value that they paint. Avoid a
 * reload, which would discard the editor or topology state being measured. */
export async function setUiPreferences(page, changes) {
  const preferences = await page.evaluate(async set => {
    const response = await fetch('/api/settings/ui', { method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Myflames-Token': localStorage.getItem('myflames.session-proof') },
      body: JSON.stringify({ set }) });
    if (!response.ok) throw Error(`UI preferences HTTP ${response.status}`);
    return (await response.json()).preferences;
  }, changes);
  if ('theme' in changes) await page.evaluate(theme => {
    if (theme === 'system') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
  }, preferences.theme);
  return preferences;
}

/** Use on the untouched default connection form, as a person does it (a double
 * click on its Home row). myflames reads the server's privileges only for a
 * connection the user opened, so a suite that needs privilege answers (or a
 * connection in use) opens one first. Resolves once the privileges read has
 * been answered. Goes to Home when the Connections list is not on screen, and back. */
export async function useDefaultConnection(page) {
  const listShown = () => page.$eval("#connections-table", (e) => !e.closest("[hidden]") && e.offsetParent !== null).catch(() => false);
  const from = await page.$eval(".main-nav button[aria-current=page]", (e) => e.dataset.place).catch(() => "");
  const away = !(await listShown());
  if (away) await page.locator(".main-nav button[data-place=home]").click();
  await page.waitForSelector("#connections-table tbody tr .cell-name", { visible: true });
  // The unsaved active connection is the default form's row; with saved
  // connections listed, the first row is not necessarily it.
  const row = (await page.$('#connections-table tbody tr[data-row-key="active"] .cell-name'))
    ? '#connections-table tbody tr[data-row-key="active"] .cell-name' : "#connections-table tbody tr .cell-name";
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/live/privileges");
  await page.click(row, { count: 2 });
  await answered;
  await pause(200);
  // Back to the place the suite was in.
  if (away && from) await page.locator(`.main-nav button[data-place=${from}]`).click();
}

/** Start the workspace, open the Server place, and mock *endpoint*.
 * *extra* maps other paths to fixed responses ({status, body, delay?}), for
 * example the database picker's /api/live/schemas, or to a function
 * (body, request) returning one, or null when it answers the request itself
 * later (request.respond). *list* "docked" starts with the list of views
 * docked, as a person who docked it would (suites that assert the list's
 * markers and keys directly); the default is the floating list. *seed* is
 * Python code run with the new store's path as sys.argv[1] before the server
 * starts (its stdout, JSON, is returned as helpers.seeded); *beforeGoto(page)*
 * runs before the first navigation (clock, time zone, media features);
 * *viewport* is the first window size; *refuse* (a RegExp of paths) records
 * and refuses more requests the way unmocked live reads are refused; *offline*
 * aborts every request that is not for the local server (kept in
 * state.blocked); *launchArgs* are extra Chromium switches. Returns helpers;
 * call close() in a finally block. */
export async function open(endpoint, name, extra = {}, {
  fallback = null, list = "floating", seed = "", beforeGoto = null, viewport = { width: 1440, height: 1000 }, refuse = null,
  offline = false, launchArgs = [],
  /** The Connections pane's stored view: "list" (the suites' default) or null for the Map. */
  connectionsView = "list",
  /** Use the default connection form once the page has loaded (see
   * useDefaultConnection): false for the suites about the untouched start. */
  useConnection = false,
  /** A report field (e.g. "taken_at") set to the moment each view read is answered,
   * for views that only trust reports read after an action (a Kill note). */
  stampReport = "",
} = {}) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), `myflames-${name}-`));
  const store = path.join(directory, "workspace.sqlite3");
  let seeded = null;
  if (seed) {
    const result = spawnSync(process.env.PYTHON || "python3", ["-c", seed, store], {
      cwd: root, encoding: "utf8", env: { ...process.env, HOME: directory, USERPROFILE: directory, MYFLAMES_SECRET_BACKEND: "vault" },
    });
    if (result.status !== 0) throw new Error(`seed failed: ${result.stderr}`);
    seeded = JSON.parse(result.stdout || "null");
  }
  if (list === "docked") seedUiPreferences(store, { server_nav_collapsed: false }, { onlyMissing: true });
  const proc = spawn(
    process.env.PYTHON || "python3",
    ["-c", "import os,sys; from pathlib import Path; import myflames.ui as u; u.ASSET_DIR=Path(os.environ.get('MYFLAMES_TEST_ASSETS',u.ASSET_DIR)); s=u.WorkspaceServer(store_path=sys.argv[1]); print(s.launch_url,file=sys.stderr,flush=True); s.serve_forever()", store],
    // A throwaway HOME and the vault backend: never ~/.myflames or the OS keychain.
    { cwd: root, env: { ...process.env, HOME: directory, USERPROFILE: directory, MYFLAMES_SECRET_BACKEND: "vault" } },
  );
  const url = await new Promise((resolve, reject) => {
    let text = "";
    const timer = setTimeout(() => reject(Error(text)), 10000);
    proc.stderr.on("data", (c) => {
      text += c;
      const match = text.match(/http:\/\/127\.0\.0\.1:\d+\/#launch=[A-Za-z0-9_-]+/);
      if (match) {
        clearTimeout(timer);
        resolve(match[0]);
      }
    });
    proc.on("error", reject);
  });
  const browser = await launchBrowser(launchArgs);
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  // slowAssets (a RegExp of paths) holds matching static files back by slowAssetsMs (a lazy chunk that loads late);
  // failAssets (a RegExp of paths) aborts matching static files (a lazy chunk that cannot be read).
  const state = { queue: [], fallback, delay: 0, slowAssets: null, slowAssetsMs: 1500, failAssets: null, seen: [], other: [], blocked: [], privilegeReads: [], privilegesFail: "", privileges: { schema_version: "privileges-1.0", account: "root@localhost", actions: {} } };
  const server = new URL(url).origin;
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    const target = new URL(request.url());
    if (offline && target.origin !== server && !["data:", "blob:"].includes(target.protocol)) {
      state.blocked.push(target.href);
      return request.abort("blockedbyclient");
    }
    const pathname = target.pathname;
    if (pathname !== endpoint && extra[pathname]) {
      const body = JSON.parse(request.postData() || "{}");
      state.other.push({ path: pathname, body });
      const mock = typeof extra[pathname] === "function" ? extra[pathname](body, request) : extra[pathname];
      if (!mock) return;
      // A delayed reply can outlive the page's interest (an aborted read):
      // responding to a dropped request is simply ignored.
      const reply = () => request.respond({ status: mock.status, contentType: "application/json", body: JSON.stringify(mock.body) }).catch(() => {});
      return mock.delay ? void setTimeout(reply, mock.delay) : reply();
    }
    if (pathname !== endpoint && pathname === "/api/live/privileges") {
      // The privileges read of the connection in use (PrivilegesProvider) is
      // not a view read: kept in state.privilegeReads, apart from state.other,
      // and answered from state.privileges (no actions: nothing greyed), or
      // refused with state.privilegesFail when that is set.
      state.privilegeReads.push(JSON.parse(request.postData() || "{}"));
      // state.privilegesFail: the message of a read the server refuses (a failed login).
      if (state.privilegesFail)
        return request.respond({ status: 400, contentType: "application/json", body: JSON.stringify({ error: state.privilegesFail }) });
      return request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(state.privileges) });
    }
    if (pathname !== endpoint) {
      // Other live views are recorded and refused, so a test never reaches a real server.
      if ((pathname.startsWith("/api/live/") && pathname !== "/api/live/kill/prepare") || pathname.startsWith("/api/connection/") ||
          ["/api/lifecycle/tools", "/api/accounts/list", "/api/schema-diagram/read", "/api/remote/service"].includes(pathname) || (refuse && refuse.test(pathname))) {
        state.other.push({ path: pathname, body: JSON.parse(request.postData() || "{}") });
        return request.respond({ status: 400, contentType: "application/json",
          body: JSON.stringify({ error: "Not mocked in this suite." }) });
      }
      if (state.failAssets && state.failAssets.test(pathname)) return request.abort("failed");
      if (state.slowAssets && state.slowAssets.test(pathname)) return void setTimeout(() => request.continue(), state.slowAssetsMs);
      return request.continue();
    }
    state.seen.push(JSON.parse(request.postData() || "{}"));
    const mock = state.queue.shift() || state.fallback;
    const stamped = () => (stampReport && mock.body && typeof mock.body === "object"
      // A moment after the request, as a real read takes time.
      ? { ...mock.body, [stampReport]: new Date(Date.now() + 1000).toISOString() } : mock.body);
    const reply = () => request.respond({ status: mock.status, contentType: "application/json", body: JSON.stringify(stamped()) });
    // A queued report can be held until a test releases an in-flight read.
    if (mock.wait) void mock.wait.then(reply);
    else setTimeout(reply, state.delay);
  });
  await page.setViewport(viewport);
  await applyCpuThrottle(page);
  // The Connections pane opens on its Map; the suites test the List view.
  if (connectionsView) await page.evaluateOnNewDocument((view) => { try { localStorage.setItem("myflames.connections.view", view); } catch {} }, connectionsView);
  if (beforeGoto) await beforeGoto(page);
  await page.goto(url, { waitUntil: "networkidle0" });
  if (useConnection) await useDefaultConnection(page);
  /** The element is on screen (not in a hidden place, view or list). */
  const shown = (selector) => page.$eval(selector, (e) => !e.closest("[hidden]") && e.offsetParent !== null).catch(() => false);
  const shots = process.env.PERF_SHOTS || directory;
  const helpers = {
    page,
    state,
    errors,
    shots,
    seeded,
    async setPrivileges(actions) {
      state.privileges = { ...state.privileges, actions };
      const before = state.privilegeReads.length;
      // The public focus refresh path; advance only during event dispatch so
      // confirmation TTLs and polling clocks are unaffected.
      await page.evaluate(() => {
        const now = Date.now;
        Date.now = () => now() + 61_000;
        try { window.dispatchEvent(new Event("focus")); } finally { Date.now = now; }
      });
      for (let i = 0; i < 100 && state.privilegeReads.length === before; i++) await pause(20);
      assert.equal(state.privilegeReads.length, before + 1, "provider refreshed on focus");
    },
    button: (text, scope = "") => page.locator(`${scope}button ::-p-text(${text})`).click(),
    text: (selector) => page.$eval(selector, (e) => e.textContent),
    /** A button's visible label: its text without the privilege reason
     * (.account-sr) that describes it through aria-describedby. */
    label: (selector) => page.$eval(selector, (e) => {
      const label = e.cloneNode(true);
      label.querySelectorAll(".account-sr").forEach((x) => x.remove());
      return label.textContent;
    }),
    texts: (selector) => page.$$eval(selector, (els) => els.map((e) => e.textContent)),
    idle: (panel) => page.waitForFunction((p) => !document.querySelector(`${p} .spinner`), {}, panel),
    async server() {
      await helpers.button("Server", ".main-nav ");
      await helpers.views();
    },
    async workload() {
      await helpers.button("Workload", ".main-nav ");
      await helpers.views();
    },
    /** Wait for the list of views: docked beside the view, floating (the
     * view's title button, its list closed), or in a narrow place (below
     * COMPACT_WIDTH in Server.tsx, which includes the 720 px window) the
     * pushed list or the pushed view with its Back button. */
    async views() {
      // ResizeObserver applies the measured place width after setViewport.
      // A Back control from the preceding narrow layout may still have a box
      // for one frame before it is removed. Wait for the layout we will use.
      await page.waitForFunction(() => [...document.querySelectorAll(".server-place:not(.is-tuning-place)")]
        .filter((e) => !e.closest("[hidden]") && e.offsetParent !== null)
        .every((e) => e.querySelector(".server-layout")?.classList.contains("is-compact") === (e.clientWidth < 720)));
      // Any of them on screen (kept views stay mounted, hidden, with their own title).
      await page.waitForFunction(() => [...document.querySelectorAll(".server-place:not(.is-tuning-place) :is(.source-list, .view-switcher, .server-view .server-back)")]
        .some((e) => !e.closest("[hidden]") && e.offsetParent !== null));
    },
    /** In a narrow place, go back from the pushed view to the list of views
     * with the view's Back button, as a person would (a no-op otherwise). */
    async backToViews() {
      for (const back of await page.$$(".server-place:not(.is-tuning-place) .server-view .server-back")) {
        if (await back.evaluate((e) => !e.closest("[hidden]") && e.offsetParent !== null)) {
          await back.click();
          await page.waitForSelector(".server-layout.show-list .source-list", { visible: true });
          return;
        }
      }
    },
    /** The list of views is floating (opened from the view's title). */
    floating: () => page.$eval(".server-place:not(.is-tuning-place)", (e) => e.classList.contains("is-nav-collapsed")).catch(() => false),
    /** Wait until *kind* is the view on screen: named by its title button
     * when the list floats, current in the docked list otherwise. */
    async onView(kind) {
      await page.waitForSelector(`.server-view[data-view="${kind}"]`, { visible: true });
      if (await helpers.floating()) await page.waitForSelector(`#${kind}-switcher`, { visible: true });
      else await page.waitForSelector(`#server-nav-${kind}[aria-current=page]`);
    },
    /** Open the floating list from the visible view's title (a no-op when it is open). */
    async openViews() {
      if (await page.$(".view-switcher-popover")) return;
      await page.waitForFunction(() => [...document.querySelectorAll(".server-view .view-switcher")].some((e) => !e.closest("[hidden]") && e.offsetParent !== null));
      const buttons = await page.$$(".server-view .view-switcher");
      for (const b of buttons) {
        if (await b.evaluate((e) => !e.closest("[hidden]") && e.offsetParent !== null)) { await b.click(); break; }
      }
      await page.waitForSelector(".view-switcher-popover .source-list [aria-current=page]");
    },
    /** Open a Server or Workload view from the list of views (docked, or
     * floating: open it from the title, then choose) and wait for it. */
    async view(kind) {
      if (kind === "replication") {
        await helpers.button("Replication", ".main-nav ");
        await page.waitForSelector('.server-view[data-view="replication"]');
        return;
      }
      // Database diagram is a place of its own (SQL workspace group).
      if (kind === "diagram") {
        await page.click('.main-nav button[data-place="diagram"]');
        await page.waitForSelector('.server-place.is-diagram-place .server-view[data-view="diagram"]', { visible: true });
        return;
      }
      const isWorkload = ["top", "sessions", "memory", "waits", "io", "host", "recordings"].includes(kind);
      const place = isWorkload ? "Workload" : "Server";
      if (!(await shown(`#server-nav-${kind}`))) {
        if (!(await page.$(`.main-nav button[data-place="${isWorkload ? "workload" : "server"}"].active`))) {
          await helpers.button(place, ".main-nav ");
        }
        await helpers.views();
        // A narrow place shows the pushed view over its list: Back shows the list.
        if (!(await shown(`#server-nav-${kind}`))) await helpers.backToViews();
        if (!(await shown(`#server-nav-${kind}`))) await helpers.openViews();
      }
      const floating = !!(await page.$(".view-switcher-popover"));
      await page.click(`#server-nav-${kind}`);
      if (floating) {
        // Choosing closes the list; the chosen view's title names it.
        await page.waitForFunction(() => !document.querySelector(".view-switcher-popover"));
      } else {
        await page.waitForSelector(`#server-nav-${kind}[aria-current=page]`);
      }
      await page.waitForSelector(`.server-view[data-view="${kind}"]`, { visible: true });
    },
    /** Open the Full analysis: the second tab of the Tuning place. */
    async fullAnalysis() {
      if (!(await page.$(".main-nav button[data-place=tuning].active"))) {
        await page.waitForSelector('.main-nav button[data-place="tuning"]');
        await page.click('.main-nav button[data-place="tuning"]');
      }
      // The tabs sit in the header, hidden while a full-width detail is open: go back first.
      await page.waitForSelector(".server-view[data-view=tuning]", { visible: true });
      if (!(await page.$eval("#tuning-tab-analysis", (e) => !!e.offsetParent).catch(() => false))) {
        const back = await page.$$(".server-view[data-view=tuning] .detail-back");
        for (const b of back) if (await b.evaluate((e) => !!e.offsetParent)) { await b.click(); break; }
      }
      await page.waitForSelector("#tuning-tab-analysis", { visible: true });
      if (!(await page.$("#tuning-tab-analysis[aria-selected=true]"))) await page.click("#tuning-tab-analysis");
      await page.waitForSelector("#tuning-tab-analysis[aria-selected=true]");
      // The panel is hidden while a full-width detail is open; h.select() goes back.
      await page.waitForSelector("#tuning-panel-analysis");
    },
    /** The toolbar Refresh of the open view (the one place it lives). */
    async refresh() {
      const buttons = await page.$$("[data-action=refresh]");
      for (const btn of buttons) {
        if (await btn.evaluate((el) => !el.closest("[hidden]") && el.offsetParent !== null)) {
          await btn.click();
          return;
        }
      }
      throw new Error("No visible refresh button found");
    },
    /** Return to the list, select an object, and open its full-width details. */
    async select(selector) {
      // Only a detail view on screen counts: places and views stay mounted
      // while hidden, so a document-wide query can match one the user cannot
      // see (and wait for it forever). A DOM click on the visible Back button
      // does not depend on its box, which moves during the inspector's 130 ms
      // kit-panel-in animation (a mouse click there missed on CI). The view can
      // also close by itself when a new report clears the selection.
      const shownDetail = () => page.evaluate(() => [...document.querySelectorAll(".view-inspector.is-detail")]
        .some((e) => e.getClientRects().length > 0));
      for (let attempt = 0; attempt < 3 && await shownDetail(); attempt++) {
        await page.evaluate(() => [...document.querySelectorAll(".view-inspector.is-detail .detail-back")]
          .find((b) => b.getClientRects().length > 0)?.click());
        await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
          .some((e) => e.getClientRects().length > 0), { timeout: 5000 }).catch(() => {});
      }
      assert.ok(!(await shownDetail()), "the detail view closes after Back");
      const row = await page.waitForSelector(selector, { visible: true });
      // Locator waits for a stable box after Back restores list scroll/focus.
      const target = (await row.$("[data-row-key]")) ? `${selector} [data-row-key]` : selector;
      // Centered first: scrolled only as far as needed, a row can sit under the fixed top bar.
      await page.$eval(target, (e) => e.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" }));
      await page.locator(target).click();
      // The inspector of the view on screen: a hidden place can keep its own
      // inspector (and title) mounted.
      await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .inspector-title")]
        .some((e) => e.getClientRects().length > 0));
    },
    /** The inspector's text (title, meta, actions and body): the one on screen,
     * else the first mounted one (a hidden place can keep its own inspector). */
    inspector: () => page.evaluate(() => {
      const all = [...document.querySelectorAll(".view-inspector")];
      const shown = all.find((e) => e.getClientRects().length > 0) || all[0];
      if (!shown) throw new Error("No .view-inspector is mounted");
      return shown.textContent;
    }),
    /** Open an ⓘ popover by its label and return its text; Escape closes it again. */
    async popover(label) {
      const cssAttr = (value) => String(value)
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"')
        .replace(/\n/g, "\\a ")
        .replace(/\r/g, "\\d ");
      const xpathLiteral = (value) => {
        const s = String(value);
        if (!s.includes('"')) return `"${s}"`;
        if (!s.includes("'")) return `'${s}'`;
        return `concat(${s.split('"').map((part) => `"${part}"`).join(', \'"\', ')})`;
      };
      // Wait for any visible Server/Workload layout resize to settle, then find
      // the target button (preferring the sole visible match when duplicates
      // share the label), scroll it into view if obscured, and verify a click
      // at its center hits it before dispatching a real mouse click.
      const ready = await page.waitForFunction((wanted) => {
        const placesReady = [...document.querySelectorAll(".server-place:not(.is-tuning-place)")]
          .filter((e) => !e.closest("[hidden]") && e.offsetParent !== null)
          .every((e) => {
            const layout = e.querySelector(".server-layout");
            return !layout || layout.classList.contains("is-compact") === (e.clientWidth < 720);
          });
        if (!placesReady) return false;
        const isVisible = (el) => {
          if (!el || !el.isConnected) return false;
          if (el.closest("[hidden], [inert], dialog:not([open])")) return false;
          const style = getComputedStyle(el);
          if (style.visibility === "hidden" || style.visibility === "collapse") return false;
          if (el.getClientRects().length === 0) return false;
          const box = el.getBoundingClientRect();
          return box.width > 0 && box.height > 0;
        };
        const matches = [...document.querySelectorAll("button[aria-label]")]
          .filter((b) => b.getAttribute("aria-label") === wanted);
        if (!matches.length) return false;
        const visible = matches.filter(isVisible);
        const target = matches.length > 1 && visible.length === 1 ? visible[0] : matches[0];
        if (!isVisible(target)) return false;
        const box = target.getBoundingClientRect();
        const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
        if (hit && target.contains(hit)) return { index: matches.indexOf(target) };
        target.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
        return false;
      }, {}, label);
      const { index } = await ready.jsonValue();
      await ready.dispose();
      const selector = index === 0
        ? `button[aria-label="${cssAttr(label)}"]`
        : `xpath/(//button[@aria-label=${xpathLiteral(label)}])[${index + 1}]`;
      await page.click(selector);
      const opened = await page.waitForFunction((wanted) => {
        const isOpenAndVisible = (d) => {
          if (!d || !d.isConnected) return false;
          if (d.hasAttribute("popover")) {
            if (!d.matches(":popover-open")) return false;
          } else {
            if (d.closest("[hidden], [inert], dialog:not([open])")) return false;
            if (d.tagName === "DIALOG" && !d.open) return false;
          }
          const style = getComputedStyle(d);
          if (style.visibility === "hidden" || style.visibility === "collapse") return false;
          if (d.getClientRects().length === 0) return false;
          const box = d.getBoundingClientRect();
          return box.width > 0 && box.height > 0;
        };
        const dialog = [...document.querySelectorAll("[role=dialog][aria-label]")]
          .filter((d) => d.getAttribute("aria-label") === wanted)
          .find(isOpenAndVisible);
        return dialog ? { text: dialog.textContent } : false;
      }, {}, label);
      const { text } = await opened.jsonValue();
      await opened.dispose();
      await page.keyboard.press("Escape");
      await page.waitForFunction((wanted) => {
        const isGone = (d) => {
          if (!d.isConnected) return true;
          if (d.hasAttribute("popover")) return !d.matches(":popover-open");
          if (d.tagName === "DIALOG") return !d.open;
          if (d.closest("[hidden], [inert], dialog:not([open])")) return true;
          const style = getComputedStyle(d);
          if (style.visibility === "hidden" || style.visibility === "collapse") return true;
          if (d.getClientRects().length === 0) return true;
          const box = d.getBoundingClientRect();
          return box.width <= 0 || box.height <= 0;
        };
        return [...document.querySelectorAll("[role=dialog][aria-label]")]
          .filter((d) => d.getAttribute("aria-label") === wanted)
          .every(isGone);
      }, {}, label);
      return text;
    },
    /** Open the "N notes" popover of the open view and return its text. */
    async notes() {
      await page.click(".server-view .notes-button");
      const text = await page.$eval(".popover", (e) => e.textContent);
      await page.keyboard.press("Escape");
      await page.waitForFunction(() => !document.querySelector(".popover"));
      return text;
    },
    /** Poll the stored session until *check(slow)* is true; returns slow. */
    async savedSlow(check) {
      const token = await page.evaluate(async () => (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token);
      let saved;
      for (let i = 0; i < 100; i++) {
        saved = await page.evaluate(async (t) => (await fetch("/api/session/load", {
          method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": t }, body: "{}",
        })).json(), token);
        if (saved.state?.query_lab?.slow && check(saved.state.query_lab.slow)) return saved;
        await pause(100);
      }
      assert.fail("the session never saved the expected Server state");
    },
    /** No horizontal page scroll at the desktop window's real minimum
     * (720x520, apps/desktop/main.cjs) or at 390 px: the open view is pushed
     * on screen with a back button, the inspector is a sheet; restores the
     * desktop size.
     * *place* is the selector of a place that shows its one view without a
     * list (for example ".replication-place"). */
    async narrow(file, { place = "" } = {}) {
      await page.setViewport({ width: 720, height: 520 });
      await pause(250);
      const desktopMin = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(desktopMin <= 0, `horizontal scroll of ${desktopMin}px at 720 px (desktop window minimum)`);
      await page.setViewport({ width: 390, height: 844 });
      await pause(250);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(overflow <= 0, `horizontal scroll of ${overflow}px at 390 px`);
      const layout = await page.evaluate((place) => ({
        list: !!document.querySelector(".server-layout.show-list"),
        back: !!document.querySelector(".server-view .server-back"),
        view: [...document.querySelectorAll(".server-view")].some(view => !!view.offsetParent),
        // A place of its own (Replication) has no list of views to go back to:
        // its one view fills the page.
        own: !!place && [...document.querySelectorAll(`${place} .server-view`)].some(view => !!view.offsetParent),
        // Tuning is one view, full width: no list of views to go back to.
        single: !!document.querySelector(".server-place.is-tuning-place"),
      }), place);
      assert.ok(layout.own || layout.list || (layout.back && layout.view) || (layout.single && layout.view && !layout.back),
        `narrow layout: ${JSON.stringify(layout)}`);
      if (file) await page.screenshot({ path: path.join(shots, file), fullPage: true });
      await page.setViewport({ width: 1440, height: 1000 });
      await pause(150);
    },
    async close() {
      await closeBrowser(browser);
      proc.kill();
      await fs.rm(directory, { recursive: true, force: true });
    },
  };
  return helpers;
}
