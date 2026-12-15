import { connectionAction, connectionRow, listView } from "./connection-helpers.mjs";
import { chooseView, openConnectionPicker, openViewList } from "./chrome-helpers.mjs";
// Workspace navigation: places and their active state, the open-plans list,
// the single status indicator and the Settings page with the Audit log
// (a screen with no active place) and About myflames
// (version, license, credits), the Production / Read-only strip across the
// Query editor and Server with the picker's type dot, Home's Connections
// (add, edit, test, use, forget, delete), the connection picker in the Query
// editor and Server, keyboard navigation, and the narrow layout's drawer.
// Mocked profile/connection API, real Python server for the page and plans.
// Run after `npm run build`: node test/navigation.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const directory = await fs.mkdtemp(path.join(os.tmpdir(), "myflames-navigation-"));
const server = spawn(
  process.env.PYTHON || "python3",
  [
    "-c",
    "from myflames.ui import WorkspaceServer; import sys; s=WorkspaceServer(store_path=sys.argv[1]); print(s.launch_url,file=sys.stderr,flush=True); s.serve_forever()",
    path.join(directory, "workspace.sqlite3"),
  ],
  { cwd: root, env: { ...process.env, HOME: directory, USERPROFILE: directory, MYFLAMES_SECRET_BACKEND: "vault" } },
);

const store = { backend: "macos-keychain", label: "macOS Keychain", available: true };
let items = [
  {
    id: "p1", name: "Prod", host: "db.prod", port: 3306, user: "analyst",
    database: "shop", ssl_mode: "REQUIRED", ssl_ca: "",
    has_saved_password: true, secret_backend: "macos-keychain", secret_backend_label: "macOS Keychain",
  },
  {
    id: "p2", name: "Staging", host: "db.staging", port: 3307, user: "dev",
    database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "development", read_only: false,
    has_saved_password: false, secret_backend: "", secret_backend_label: "",
  },
];
let investigations = [];
/** pathname -> { when(body), promise }: matching replies wait for the promise (slow-reply cases). */
const gates = {};
const hold = (pathname, when = () => true) => {
  let release;
  gates[pathname] = { when, promise: new Promise((resolve) => { release = resolve; }) };
  return () => { delete gates[pathname]; release(); };
};
const rawPlan = await fs.readFile(path.join(root, "test/mysql-explain-json-sample.json"), "utf8");
const seen = {};
const handlers = {
  // Like ui.py: summaries newest first (updated_at, then id), filtered, in
  // keyset pages; "get" returns the bundle.
  "/api/investigations/list": (body) => {
    const needle = (body.search || "").trim().toLowerCase();
    const key = (b) => [b.updated_at, b.id];
    const before = (a, b) => a[0] < b[0] || (a[0] === b[0] && a[1] < b[1]);
    const rows = investigations
      .filter((b) => `${b.name} ${b.tags.join(" ")} ${b.notes}`.toLowerCase().includes(needle))
      .filter((b) => !body.cursor || before(key(b), [body.cursor.updated_at, body.cursor.id]))
      .sort((a, b) => (before(key(a), key(b)) ? 1 : -1))
      .map(({ plans, ...rest }) => ({ ...rest, schema_version: "investigation-summary-1.0",
        plans: plans.map((p) => ({ id: p.id, name: p.name })) }));
    const items = rows.slice(0, body.limit);
    const last = items[items.length - 1];
    return { schema_version: "investigation-list-1.0", items,
      next_cursor: rows.length > body.limit ? { updated_at: last.updated_at, id: last.id } : null };
  },
  "/api/investigations/get": (body) => investigations.find((b) => b.id === body.id),
  "/api/investigations/delete": (body) => {
    investigations = investigations.filter((b) => b.id !== body.id);
    return { deleted: true };
  },
  "/api/profiles/list": () => ({ items, secret_store: store }),
  "/api/profiles/save": (body) => {
    const id = body.id || "p" + (items.length + 1);
    const saved = {
      ...body.value,
      id,
      has_saved_password: !!body.remember_password,
      secret_backend: body.remember_password ? store.backend : "",
      secret_backend_label: body.remember_password ? store.label : "",
    };
    items = items.some((p) => p.id === id)
      ? items.map((p) => (p.id === id ? saved : p))
      : [...items, saved];
    return saved;
  },
  "/api/profiles/forget-password": (body) => {
    items = items.map((p) =>
      p.id === body.id ? { ...p, has_saved_password: false, secret_backend: "", secret_backend_label: "" } : p,
    );
    return items.find((p) => p.id === body.id);
  },
  "/api/profiles/delete": (body) => {
    items = items.filter((p) => p.id !== body.id);
    return { deleted: true };
  },
  "/api/connection/test": () => ({ version: "8.4.3", schemas: ["shop"] }),
  "/api/live/top": () => ({
    schema_version: "top-1.0", engine: "mysql", server_version: "8.4.3",
    order: "total", notes: [], statements: [],
  }),
};

let browser;
try {
  const url = await new Promise((resolve, reject) => {
    let text = "";
    const timer = setTimeout(() => reject(Error(text)), 10000);
    server.stderr.on("data", (c) => {
      text += c;
      const match = text.match(/http:\/\/127\.0\.0\.1:\d+\/#launch=[A-Za-z0-9_-]+/);
      if (match) {
        clearTimeout(timer);
        resolve(match[0]);
      }
    });
    server.on("error", reject);
  });
  browser = await puppeteer.launch({ headless: "shell", args: (process.env.MYFLAMES_BROWSER_ARGS || "").split(" ").filter(Boolean) });
  const page = await browser.newPage();
  await listView(page);
  const downloads = await page.createCDPSession();
  await downloads.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: directory });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  // Every page of the suite (a second tab included) answers from these handlers.
  const route = async (request) => {
    const pathname = new URL(request.url()).pathname;
    const handler = handlers[pathname];
    if (!handler) {
      // A real session save can be paused while another tab saves a newer
      // snapshot, so the conflict arrives with the original place on screen.
      const gate = gates[pathname];
      if (gate && gate.when(JSON.parse(request.postData() || "{}"), request)) {
        gate.started = true;
        await gate.promise;
      }
      return request.continue();
    }
    const body = JSON.parse(request.postData() || "{}");
    (seen[pathname] = seen[pathname] || []).push(body);
    const reply = JSON.stringify(handler(body));
    const gate = gates[pathname];
    if (gate && gate.when(body)) await gate.promise;
    try { await request.respond({ status: 200, contentType: "application/json", body: reply }); }
    catch { /* the page aborted the request while it was held */ }
  };
  await page.setRequestInterception(true);
  page.on("request", route);
  await page.setViewport({ width: 1440, height: 1000 });
  await page.goto(url, { waitUntil: "networkidle0" });
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state !== "loading");

  const button = (text, scope = "") => page.locator(`${scope}button ::-p-text(${text})`).click();
  const text = (selector) => page.$eval(selector, (e) => e.textContent);
  const texts = (selector) => page.$$eval(selector, (els) => els.map((e) => e.textContent.trim()));
  const go = (label) => button(label, ".main-nav ");
  const active = () => page.$$eval(".main-nav button.active", (els) => els.map((e) => e.textContent));
  const current = () =>
    page.$$eval(".main-nav [aria-current=page]", (els) => els.map((e) => e.textContent));
  const visible = (selector) =>
    page.$eval(selector, (e) => !!(e.offsetWidth || e.offsetHeight)).catch(() => false);
  const last = (pathname) => (seen[pathname] || []).at(-1);
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth > innerWidth);

  // 1. Places: sixteen (the Cluster place moved into Topology), in order (Topology right after Workload, then
  // Replication, ProxySQL and Readyset; File transfer after Tuning;
  // Query digest, Database diagram and Schema versions right below the Query
  // editor in the SQL workspace group), each with its own icon.
  const places = ["Home", "Server", "Workload", "Topology", "Replication", "ProxySQL", "Readyset", "Tuning", "File transfer", "Query editor", "Query digest", "Database diagram", "Schema versions", "Plans", "Investigations", "Learn"];
  assert.deepEqual(await texts(".main-nav button"), places);
  const icons = await page.$$eval(".main-nav button svg", (els) => els.map((e) => e.innerHTML));
  assert.equal(icons.length, 16);
  assert.equal(new Set(icons).size, 16, "every place has a distinct icon");
  // The SQL workspace group: Query editor, Query digest, Database diagram, Schema versions, Plans.
  assert.deepEqual(await page.$$eval(".main-nav > *", (els) => {
    const start = els.findIndex((e) => e.textContent === "SQL workspace");
    const end = els.findIndex((e) => e.textContent === "Library");
    return els.slice(start + 1, end).map((e) => e.textContent);
  }), ["Query editor", "Query digest", "Database diagram", "Schema versions", "Plans"]);
  assert.equal(await page.$eval(".brand", (e) => e.getAttribute("aria-label")), "myflames Home");
  assert.equal(await page.title(), "myflames · Performance workspace");

  // 2. Active state means "you are here": the empty welcome is Home, not Plans.
  assert.deepEqual(await active(), ["Home"]);
  assert.deepEqual(await current(), ["Home"]);
  assert.ok(await visible(".welcome"));
  assert.match(await text(".topbar-title"), /^Home/);
  await page.waitForSelector('.home [aria-label="Get started"]');
  assert.equal((await page.$$('.topbar button[aria-label="Import plan"]')).length, 1);
  // Home has one Import plan (the top bar, also with recent work) and one
  // primary action (Add connection); the empty state offers the sample.
  assert.equal(await page.$$eval('button', (els) => els.filter((el) => el.textContent.trim() === 'Import plan' && el.getClientRects().length).length), 1, "one Import plan on Home");
  assert.equal(await page.$('.topbar [aria-label="Import plan"].primary'), null, "Import plan is secondary on Home");
  await page.waitForSelector('.home button.primary', { visible: true });
  assert.deepEqual(await page.$$eval('.home button.primary, .topbar button.primary', (els) => els.filter((el) => el.getClientRects().length).map((el) => el.textContent.trim())), ["Add connection"], "one primary action on Home");
  assert.equal((await page.$$('.home-start button ::-p-text(Explore sample plan)')).length, 1, "empty state offers the sample");
  assert.equal(await page.$('.topbar [aria-label="New query tab"]'), null, "New query tab belongs to the editor");
  assert.equal((await page.$$('.home [aria-label="Recent work"]')).length, 1, "one recent list");
  assert.equal(await page.$('.home-capabilities'), null);
  assert.equal((await page.$$('.home .sample-card')).length, 1);
  assert.equal(await page.$$eval('.home .connection-row', rows => rows.every(row => row.getBoundingClientRect().height <= 40)), true);
  assert.equal(await page.$eval('.recent-work', el => el.getBoundingClientRect().top < innerHeight), true);
  const screens = {
    Plans: ".plans-empty",
    "Query editor": ".query-lab",
    "Query digest": ".digest-place .qd-place",
    "Database diagram": ".server-place.is-diagram-place .server-view[data-view=diagram]",
    Server: ".server-place",
    Workload: ".server-place",
    Topology: ".topology-place",
    Replication: ".replication-place",
    ProxySQL: ".proxysql-place",
    Readyset: ".readyset-place",
    Tuning: ".server-place.is-tuning-place .server-view[data-view=tuning]",
    "File transfer": ".files-place .ssh-connections",
    Investigations: ".library .library-split.is-empty .view-empty",
    Learn: ".teach-workspace",
    Home: ".home",
  };
  const sidebarWidths = new Set();
  for (const [label, selector] of Object.entries(screens)) {
    await go(label);
    await page.waitForFunction(
      (s) => { const e = document.querySelector(s); return !!(e && (e.offsetWidth || e.offsetHeight)); },
      {},
      selector,
    );
    assert.deepEqual(await active(), [label], `${label} is the only active place`);
    assert.deepEqual(await current(), [label]);
    assert.match(await text(".topbar-title"), new RegExp("^" + label));
    // An empty library has no list or search pane until something is saved.
    if (label === "Investigations") {
      assert.equal(await text(".library-detail .view-empty h3"), "No investigations yet");
      assert.equal(await page.$(".library-master"), null, "empty investigations hide the list pane");
      assert.equal(await page.$('[aria-label="Search investigations"]'), null);
      assert.deepEqual(await texts(".library-detail .view-empty button.primary"), ["Import plan"],
        "with no open plans, Import plan is the empty library's primary action");
    }
    // The place is named once: the top bar title is not a menu of places or
    // views (the sidebar and the list of views are), and there is one sidebar toggle.
    assert.equal(await page.$$eval(".topbar-title button", (els) => els.length), 0, `${label}: the top bar title is plain text`);
    assert.equal(await page.$$eval(".topbar .icon-button[aria-controls=workspace-sidebar]", (els) => els.length), 1, `${label}: one sidebar toggle`);
    // Exactly one place looks selected: the current one has the selection
    // fill, every other place (a badge dot included) keeps a clear background.
    // (Hover and selection fade in 120 ms; the mouse moves off the list first.)
    await page.mouse.move(900, 600);
    const filled = () => page.$$eval(".main-nav button", (els) => els
      .filter((e) => !["rgba(0, 0, 0, 0)", "transparent"].includes(getComputedStyle(e).backgroundColor)).map((e) => e.textContent));
    await page.waitForFunction((l) => {
      const on = [...document.querySelectorAll(".main-nav button")].filter((e) => !["rgba(0, 0, 0, 0)", "transparent"].includes(getComputedStyle(e).backgroundColor));
      return on.length === 1 && on[0].textContent === l;
    }, { timeout: 3000 }, label).catch(() => {});
    assert.deepEqual(await filled(), [label], `${label}: one place has the selection fill`);
    // A mouse click leaves no focus ring on the place.
    assert.equal(await page.$eval(".main-nav button.active", (e) => e.matches(":focus-visible") || getComputedStyle(e).outlineStyle !== "none"), false,
      `${label}: no focus ring after a click`);
    // One sidebar width for every place: the chrome never shifts.
    sidebarWidths.add(await page.$eval(".sidebar", (e) => Math.round(e.getBoundingClientRect().width)));
    // The top bar stays light: no Local badge (privacy is in About myflames)
    // and no Privileges button (Account and privileges is in the picker).
    assert.equal(await page.$(".topbar .local-badge"), null, `${label}: no Local badge`);
    assert.equal(await page.$('.window-toolbar button[aria-label="Privileges"], .window-toolbar .privileges-button'), null, `${label}: no Privileges button`);
    // Server and Workload have one visible Refresh, with the wider read in its menu.
    if (label === "Server" || label === "Workload") {
      if (label === "Workload") {
        // The later footer checks use this report. A lazy view's container
        // can appear before its first read and status publication complete.
        await page.waitForFunction(() =>
          document.querySelector('.window-statusbar [data-status="engine"]')?.textContent === "MySQL 8.4.3" &&
          !!document.querySelector('.window-statusbar [data-status="refreshed"] time[datetime]'));
      }
      assert.equal(await page.$('.place-toolbar [data-action=refresh-all]'), null,
        `${label}: no competing Refresh all in the top bar`);
      const geometry = await page.evaluate(() => {
        const box = (selector) => [...document.querySelectorAll(selector)]
          .find((e) => e.getClientRects().length)?.getBoundingClientRect();
        const own = box('.server-place .view-refresh [data-action=refresh]');
        const options = box('.server-place .view-refresh [aria-label="Refresh options"]');
        return own && options ? { gap: options.left - own.right, bottom: Math.abs(own.bottom - options.bottom) } : null;
      });
      assert.ok(geometry, `${label}: the view owns the Refresh split button`);
      assert.ok(Math.abs(geometry.gap) <= 1 && geometry.bottom <= 1,
        `${label}: both halves stay together (${JSON.stringify(geometry)})`);
    }
    // Database diagram is a place of its own too: one view, full width.
    if (label === "Database diagram") {
      assert.equal(await page.$eval(".server-place.is-diagram-place", (e) => !!e.querySelector(".source-list, .place-toolbar, .view-switcher")), false,
        "Database diagram shows no Server navigation");
      assert.equal(await page.$eval(".server-place.is-diagram-place .server-content", (e) => Math.round(e.getBoundingClientRect().left)),
        await page.$eval("main", (e) => Math.round(e.getBoundingClientRect().left)), "the diagram starts at the content's edge");
    }
    // The Query editor has no Query digest tab: Query digest is its own place.
    if (label === "Query editor") {
      assert.equal(await page.$(".query-mode-switch"), null, "no Editor | Query digest switch");
      assert.equal(await page.$$eval(".query-lab [role=tab]", (els) => els.some((e) => /Query digest/.test(e.textContent))), false);
    }
    // Tuning is a place of its own: no Server list of views, no Server toolbar.
    if (label === "Tuning") {
      assert.equal(await page.$eval(".server-place.is-tuning-place", (e) => !!e.querySelector(".source-list, .place-toolbar")), false,
        "Tuning shows no Server navigation");
      assert.ok(await page.$('.window-statusbar[aria-label="Workspace status"] [data-status="safety"]'), "Tuning has the window footer");
    }
  }
  assert.equal(sidebarWidths.size, 1, `one sidebar width: ${[...sidebarWidths]}`);
  // The command palette lists the places in the sidebar's order, Compare
  // under Plans (a mode, not a place) and the Audit log with its own icon.
  await page.keyboard.down("Meta"); await page.keyboard.press("k"); await page.keyboard.up("Meta");
  await page.waitForSelector("dialog.command-palette[open]");
  const commands = await page.$$eval(".command-option", (els) => els.map((e) => [e.querySelector("span")?.textContent, e.querySelector("small")?.textContent]));
  assert.deepEqual(commands.filter(([, g]) => g === "Places").map(([l]) => l),
    // The Cluster place moved into Topology: the palette keeps its entry as "Topology · Cluster", right after Topology.
    places.flatMap((p) => (p === "Topology" ? [p, "Topology · Cluster"] : [p])), "palette places follow the sidebar");
  assert.deepEqual(commands.find(([l]) => l === "Compare"), ["Compare", "Plans"]);
  assert.deepEqual(commands.filter(([l]) => l === "Database diagram" || l === "Query digest"),
    [["Query digest", "Places"], ["Database diagram", "Places"]], "one palette entry each, as places");
  assert.equal(commands.some(([l]) => l === "Compare plans"), false);
  // Account and privileges is a palette action as well as a picker item.
  await page.type('input[aria-label="Search commands"]', "privileges");
  assert.deepEqual(await page.$$eval(".command-option", (els) => els.map((e) => [e.querySelector("span")?.textContent, e.querySelector("small")?.textContent])),
    [["Account and privileges", "Actions"]]);
  await page.keyboard.press("Enter");
  await page.waitForSelector("dialog.account-sheet[open]");
  assert.equal(await text("dialog.account-sheet h2"), "Account and privileges");
  await page.waitForFunction(() => document.activeElement?.textContent === "Close" && document.activeElement.closest("dialog.account-sheet"));
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.account-sheet"));
  await page.keyboard.down("Meta"); await page.keyboard.press("k"); await page.keyboard.up("Meta");
  await page.waitForSelector("dialog.command-palette[open]");
  await page.type('input[aria-label="Search commands"]', "audit");
  assert.deepEqual(await texts(".command-option span"), ["Audit log"]);
  const auditIcon = await page.$eval(".command-option svg", (e) => e.innerHTML);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.command-palette"));
  await page.click('button[aria-label="Settings"]');
  await page.waitForSelector(".settings-page");
  assert.equal(await page.$$eval(".settings-page .settings-nav .source-item", (els) => els.find((e) => e.textContent.trim() === "Audit log")?.querySelector("svg")?.innerHTML),
    auditIcon, "the palette uses the Audit log's own icon");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));
  // The keyboard focus ring is visible and is not the selection fill.
  await page.focus('.main-nav button[data-place="server"]');
  await page.keyboard.press("ArrowDown");
  const ring = await page.$eval('.main-nav button[data-place="workload"]', (e) => ({
    focused: document.activeElement === e && e.matches(":focus-visible"),
    outline: getComputedStyle(e).outlineStyle,
    active: e.classList.contains("active"),
  }));
  assert.deepEqual(ring, { focused: true, outline: "solid", active: false }, "keyboard focus draws a ring on a place that is not selected");
  // Server never shows the Tuning view: Server opens its own last view.
  await go("Tuning");
  await page.waitForSelector(".server-place.is-tuning-place .server-view[data-view=tuning]");
  await go("Server");
  // The list of views floats by default: the view's title opens it.
  await page.waitForFunction(() => [...document.querySelectorAll(".server-place:not(.is-tuning-place) .server-view .view-switcher")]
    .some((e) => !e.closest("[hidden]") && e.offsetParent !== null));
  assert.equal(await page.$(".server-place:not(.is-tuning-place) .server-view[data-view=tuning]"), null, "Server does not embed Tuning");
  await openViewList(page);
  assert.equal(await page.$$eval(".source-list .source-item", (els) => els.some((e) => e.dataset.view === "tuning")), false, "Tuning is not a Server view");
  assert.equal(await page.$$eval(".source-list .source-item", (els) => els.some((e) => e.dataset.view === "diagram")), false, "Database diagram is not a Server view");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-switcher-popover"));
  await go("Home");
  assert.equal(await page.$(".welcome") !== null, true);
  // Plans has its own empty state, with Import plan once (in its bar).
  await go("Plans");
  assert.deepEqual(await texts(".plans-bar .segmented button"), ["Explore", "Compare"]);
  assert.equal((await page.$$("button ::-p-text(Import plan)")).length, 1);
  assert.equal(await page.$(".welcome"), null, "the welcome is not part of Plans");

  // 3. One status indicator, no Local badge, no "Local workspace" line.
  assert.equal((await page.$$(".session-status")).length, 1);
  assert.equal((await page.$$(".local-badge")).length, 0);
  assert.equal(await page.evaluate(() => document.body.textContent.includes("Local workspace")), false);
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  assert.equal(await text(".session-status"), "All changes saved");

  // 4. Settings: a page in the main area (the gear). Escape returns to where
  // the user was, with focus back on the gear.
  const settings = 'button[aria-label="Settings"]';
  await page.click(settings);
  await page.waitForSelector(".settings-page");
  assert.equal(await page.$eval(settings, (e) => e.getAttribute("aria-current")), "page", "the gear reads as the current spot");
  assert.deepEqual(await current(), [], "Settings is a page, not a place");
  assert.equal(await page.evaluate(() => document.activeElement?.id), "settings-section-title", "focus moves to the section heading");
  assert.equal(await text(".settings-panel-title"), "Appearance");
  assert.deepEqual((await texts(".settings-page .theme-card .theme-card-name")).slice(0, 3), ["System", "Light", "Dark"]);
  // Workspace: the startup option. Saved passwords exist (Keychain); they are
  // never part of the workspace.
  await page.locator(".settings-page .source-item ::-p-text(Workspace)").click();
  assert.equal(await text(".settings-panel-title"), "Workspace");
  assert.match(await text(".settings-page"), /Restore workspace on startup/);
  assert.equal(await text("#session-toggle-hint"), "Off clears the saved workspace. Passwords are never saved in it.");
  assert.equal(await page.$('.settings-page button[aria-label="About restoring the workspace"]'), null);
  assert.equal(await page.$('.settings-page button[aria-label="About Home news"]'), null);
  assert.equal(await page.$eval(".settings-page .session-toggle input", (e) => e.checked), true);
  // Updates and news: the news switch keeps its visible hint.
  await page.locator(".settings-page .source-item ::-p-text(Updates and news)").click();
  assert.equal(await text("#news-toggle-hint"), "Planet MySQL and the MariaDB Foundation, read over HTTPS while Home is open.");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));
  assert.deepEqual(await current(), ["Plans"], "Escape returns to where the user was");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Settings", "focus returns to the gear");

  // 4b. About myflames: the credit lives in an About window opened from the
  // Settings page, not in a footer on every screen.
  assert.equal(await page.$(".app-footer"), null);
  assert.equal(
    await page.evaluate(() => document.body.textContent.includes("Inspired by")),
    false,
    "no credit footer on every screen",
  );
  const about = "dialog.about-dialog";
  const focused = () => page.evaluate(() => document.activeElement?.textContent.trim());
  const focusLabel = () => page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
  await page.click(settings);
  await page.waitForSelector(".settings-page");
  // The Query editor section is part of the Settings page's own chunk; its
  // six switches render when the section opens.
  await page.locator(".settings-page .source-item ::-p-text(Query editor)").click();
  await page.waitForSelector(".settings-page .settings-editor-group");
  assert.deepEqual(await texts(".settings-page .settings-editor-group .session-toggle"), [
    "Multiple cursors", "Suggestions while typing", "Close brackets and quotes",
    "Wrap long lines", "Problem warnings", "Details on hover",
  ], "the Query editor section lists its six switches");
  // About opens from the bottom of the section list.
  await page.locator(".settings-page .source-item ::-p-text(About myflames)").click();
  await page.waitForSelector(about + "[open]");
  assert.deepEqual(
    await page.$eval(about, (e) => ({
      role: e.getAttribute("role"),
      modal: e.getAttribute("aria-modal"),
      title: document.getElementById(e.getAttribute("aria-labelledby"))?.textContent,
    })),
    { role: "dialog", modal: "true", title: "myflames" },
  );
  assert.equal(
    await page.evaluate((s) => document.activeElement?.closest(s) !== null, about),
    true,
    "focus moves into About",
  );
  assert.equal(
    await page.$eval(about + " .about-mark", (e) => e.getAttribute("src")),
    await page.$eval(".brand img", (e) => e.getAttribute("src")),
    "the same app mark as the sidebar",
  );
  const aboutText = await text(about);
  // Each fact once: the subtitle names the product, the facts the databases.
  assert.equal(aboutText.split("Performance workspace").length - 1, 1, "Performance workspace appears once");
  assert.equal(aboutText.split("MySQL and MariaDB").length - 1, 1, "MySQL and MariaDB appears once");
  assert.equal(await page.$eval(about + " .about-close", (e) => e.classList.contains("primary")), true, "Close is the default button");
  const version = await page.$eval('meta[name="myflames-version"]', (e) => e.content);
  assert.match(version, /^\d+\.\d+/, "the server fills in the package version");
  // About lists the version as a labelled field ("Version" row), the span holds the number.
  assert.equal(await text(about + " .about-version"), version);
  assert.equal(
    await text(about + " .about-credits p"),
    "Inspired by Brendan Gregg's FlameGraph and Tanel Poder's SQL Plan FlameGraphs.",
  );
  assert.deepEqual(
    await page.$$eval(about + " .about-credits a", (els) =>
      els.map((a) => [a.textContent, a.href, a.target, a.rel]),
    ),
    [
      ["Brendan Gregg's FlameGraph", "https://github.com/brendangregg/FlameGraph", "_blank", "noopener noreferrer"],
      [
        "Tanel Poder's SQL Plan FlameGraphs",
        "https://tanelpoder.com/posts/visualizing-sql-plan-execution-time-with-flamegraphs/",
        "_blank",
        "noopener noreferrer",
      ],
    ],
  );
  assert.match(aboutText, /LicenseApache-2\.0/); // a labelled field row since the About redesign
  assert.match(aboutText, /CDDL 1\.0 \(see NOTICE\)/);
  // One privacy line names what the app contacts, and when.
  assert.equal(await text(about + " .about-privacy p"),
    "myflames contacts only your database servers, official release pages when it checks for updates (at start and once a day while that setting is on, or when you ask), and news feeds when shown and turned on.");
  // Focus starts on Close and stays inside: Tab wraps to the first control
  // (Check for updates in the Updates row), Shift+Tab wraps back.
  assert.equal(await focused(), "Close");
  await page.keyboard.press("Tab");
  assert.equal(await focused(), "Check for updates");
  await page.keyboard.down("Shift");
  await page.keyboard.press("Tab");
  await page.keyboard.up("Shift");
  assert.equal(await focused(), "Close");
  // Escape closes it and focus returns to the item that opened it.
  await page.keyboard.press("Escape");
  await page.waitForFunction((s) => !document.querySelector(s), {}, about);
  assert.equal(await focused(), "About myflames");
  // The Close button and a click on the backdrop close it too.
  const openAbout = async () => {
    if (!(await page.$(".settings-page"))) {
      await page.click(settings);
      await page.waitForSelector(".settings-page");
    }
    await page.locator(".settings-page .source-item ::-p-text(About myflames)").click();
    await page.waitForSelector(about + "[open]");
  };
  await openAbout();
  await page.locator(about + " button ::-p-text(Close)").click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, about);
  assert.equal(await focused(), "About myflames");
  await openAbout();
  await page.mouse.click(10, 10);
  await page.waitForFunction((s) => !document.querySelector(s), {}, about);
  assert.equal(await focused(), "About myflames");

  // 4c. The Audit log opens from Settings as a screen of its own: no place is
  // "you are here", the top bar names it, and any place leads back.
  await page.locator(".settings-page .source-item ::-p-text(Audit log)").click();
  await page.waitForSelector(".server-view[data-view=audit]");
  assert.deepEqual(await active(), []);
  assert.deepEqual(await current(), []);
  assert.match(await text(".topbar-title"), /^Audit log/);
  assert.equal(await page.$('.window-statusbar [data-status="safety"]'), null, "the Audit log reads no server: no safety state");
  await go("Home");
  assert.deepEqual(await active(), ["Home"]);

  // 4d. The command palette's "Settings" action opens the Settings page
  // (Meta+K / Ctrl+K), at the Query editor section when that is what was
  // asked for. At 720 px the section list becomes a compact list above the
  // controls, inside the main area. (A switch saving across a reload is step
  // 12: the reload drops state the steps below build, so it runs last.)
  await page.setViewport({ width: 720, height: 520 });
  await page.waitForFunction(() => document.querySelector("#window-sidebar-toggle")?.getAttribute("aria-expanded") === "false");
  const MOD = process.platform === "darwin" ? "Meta" : "Control";
  await page.keyboard.down(MOD); await page.keyboard.press("k"); await page.keyboard.up(MOD);
  await page.waitForSelector("dialog.command-palette[open]");
  await page.type('input[aria-label="Search commands"]', "Query editor settings");
  assert.deepEqual(await texts(".command-option span"), ["Settings"]);
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => !document.querySelector("dialog.command-palette[open]"));
  await page.waitForSelector(".settings-page");
  assert.equal(await text(".settings-panel-title"), "Query editor", "the page opens at the section asked for");
  await page.waitForSelector(".settings-page .settings-editor-group");
  assert.deepEqual(await texts(".settings-page .settings-editor-group .session-toggle"), [
    "Multiple cursors", "Suggestions while typing", "Close brackets and quotes",
    "Wrap long lines", "Problem warnings", "Details on hover",
  ], "the Query editor section lists its six switches");
  // At 720 px the section list becomes a compact list above the controls, and
  // the page never scrolls sideways.
  const settingsLayout = await page.evaluate(() => {
    const nav = document.querySelector(".settings-nav").getBoundingClientRect();
    const panel = document.querySelector(".settings-panel").getBoundingClientRect();
    return { above: nav.bottom <= panel.top + 1, wide: document.documentElement.scrollWidth - innerWidth };
  });
  assert.ok(settingsLayout.above, `at 720 px the section list sits above the controls (${JSON.stringify(settingsLayout)})`);
  assert.ok(settingsLayout.wide <= 0, `no sideways scroll at 720 px (${JSON.stringify(settingsLayout)})`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));
  await page.setViewport({ width: 1440, height: 1000 });

  // 4d2. The version beside the brand opens Settings at Updates and news,
  // which holds the installed version, the update status, Check for updates
  // and View releases.
  await page.click(".brand-version");
  await page.waitForSelector(".settings-page");
  assert.equal(await text(".settings-panel-title"), "Updates and news", "the brand version control opens Updates and news");
  await page.waitForSelector(".settings-page .settings-update-status");
  const updatesText = await text(".settings-page .settings-update-status");
  assert.match(updatesText, /myflames \d+\.\d+\.\d+/, "the section names the installed version");
  assert.match(updatesText, /Check for updates/);
  assert.equal(await page.$eval(".settings-update-status a", (e) => e.textContent), "View releases");
  await page.focus(".brand-version");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.activeElement?.id === "settings-section-title");
  assert.equal(await page.$eval(".window-statusbar", (e) => e.tabIndex), -1, "the empty Settings footer is not a tab stop");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));

  // 4e. The connection in use (the unsaved default) is Production: the window
  // footer of every place that sends to it starts with that state (a dot and
  // words, named for screen readers); Home, Plans and Learn have none, and
  // nothing is drawn over the top bar.
  assert.equal(await page.$('[data-status="safety"]'), null, "no safety state on Home");
  assert.equal(await page.$(".safety-strip"), null, "no strip under the top bar");
  const safety = '.window-statusbar[aria-label="Workspace status"] > .window-statusbar-facts > [data-status="safety"]:first-child';
  for (const label of ["Query editor", "Query digest", "Database diagram", "Server", "Workload", "Topology", "Replication", "ProxySQL", "Readyset", "Tuning"]) {
    await go(label);
    await page.waitForSelector(`${safety}.is-production`);
    assert.equal(await page.$eval(".connection-type-strip", (e) => [e.dataset.connectionStrip, e.getAttribute("aria-hidden")].join(" ")), "production true");
    assert.equal(await text(`${safety} strong`), "Production");
    assert.match(await text(safety), /^Production\s*· changes ask first$/);
    // The sentence names the note; Retry sits outside it as its own button.
    assert.equal(await page.$eval(`${safety} [role=note]`, (e) => e.getAttribute("aria-label")), "Production: every change on Local MySQL asks first");
    assert.equal(await page.$eval(safety, (e) => e.getAttribute("data-safety")), "production");
    assert.equal(await page.$$eval(".window-toolbar", (els) => els.length), 1);
    assert.equal(await page.$eval(".workspace", (e) => e.classList.contains("has-safety-strip")), false);
    // The footer sits below the views: it never covers the top bar.
    const box = await page.$eval(".window-statusbar", (e) => { const r = e.getBoundingClientRect(); return { top: r.top, bottom: r.bottom }; });
    const topbar = await page.$eval(".window-toolbar", (e) => e.getBoundingClientRect().bottom);
    assert.ok(box.top > topbar && Math.round(box.bottom) <= 1000, `${label}: the footer is at the bottom (${JSON.stringify(box)})`);
    // Real values only: the connection in use, and on the places Server
    // draws (Server, Workload, Tuning, Database diagram) the version and time
    // of its last read (Top statements read the mocked 8.4.3 when Workload
    // opened). Unknown fields are hidden.
    await page.waitForFunction(() => document.querySelector('.window-statusbar [data-status="connection"]')?.textContent === "Local MySQL (127.0.0.1:3306)");
    if (label === "Query editor")
      await page.waitForFunction(() => document.querySelector('.window-statusbar [data-status="session"]')?.textContent === "No session");
    const serverDrawn = ["Server", "Workload", "Tuning", "Database diagram"].includes(label);
    if (serverDrawn)
      await page.waitForFunction(() =>
        document.querySelector('.window-statusbar [data-status="engine"]')?.textContent === "MySQL 8.4.3" &&
        !!document.querySelector('.window-statusbar [data-status="refreshed"] time[datetime]'));
    // A read still on its way (Health against this suite's unmocked server) shows "refreshing" until it ends.
    await page.waitForFunction(() => !document.querySelector('.window-statusbar [data-status="refreshing"]'), { timeout: 20000 });
    const fields = await page.$$eval(".window-statusbar [data-status]", (els) => els.map((e) => e.dataset.status));
    assert.deepEqual(fields, label === "Query editor" ? ["safety", "connection", "session"]
      : label === "Query digest" ? ["safety", "engine", "connection"]
      : serverDrawn ? ["safety", "engine", "connection", "refreshed"] : ["safety", "connection"], `${label} status fields`);
    const facts = await page.$$eval(".window-statusbar [data-status]", els => els.map(e => e.textContent).join(" "));
    assert.doesNotMatch(facts, /unknown|not checked|not refreshed/i, "unknown view facts are hidden");
    assert.match(await text(".brand-version"), /\d+\.\d+\.\d+/, "the brand shows the app version");
    const footerText = await text(".window-statusbar");
    assert.equal(footerText.includes(version), false, "the status bar holds no installed app version");
    assert.doesNotMatch(footerText, /myflames|Check for updates|View releases/, "the status bar keeps only the view's facts");
    assert.equal(await page.$eval(".window-statusbar", (e) => e.tabIndex), 0, "a footer with view facts remains a tab stop");
    assert.equal(await page.$eval(".connection-picker .type-dot", (e) => e.getAttribute("aria-label")), "Production");
  }
  for (const label of ["Plans", "Learn", "Investigations", "Home"]) {
    await go(label);
    assert.equal(await page.$('[data-status="safety"]'), null, `no safety state on ${label}`);
    assert.equal(await page.$(".connection-type-strip"), null, `no connection type strip on ${label}`);
  }

  // 5. Open plans: a quiet list with a count; Baseline only with 2+ plans.
  assert.match(await text(".open-plans .section-label"), /Open plans\s*0/i);
  assert.match(await text(".sidebar-empty"), /appear here/);
  await go("Home");
  await button("Explore sample plan");
  await page.waitForFunction(() => document.querySelector(".plan-heading h1")?.textContent === "sample-plan.json");
  assert.deepEqual(await active(), ["Plans"]);
  // The top bar names the place once; the plan header names the plan, and
  // the Explore | Compare switch and Import plan sit in the top bar.
  assert.equal(await text(".topbar-title"), "Plans");
  assert.ok(await page.$(".topbar .plans-bar .segmented"), "Explore | Compare is in the top bar");
  assert.ok(await page.$(".topbar .plans-bar .plans-import"), "Import plan is in the top bar");
  // The plan summary and SQL are disclosures in the plan header, not bands.
  assert.ok(await page.$(".plan-heading .primary-finding > summary"));
  assert.equal(await page.$(".plan-screen > .plan-strip"), null, "no strip below the plan header");
  // Each opens a panel in one click and closes like a popover: the other
  // panel, a click elsewhere, or Escape (focus returns to its summary).
  const openPanel = (sel) => page.$eval(sel, (e) => e.open);
  await page.click(".plan-heading .primary-finding > summary");
  assert.equal(await openPanel(".plan-heading .primary-finding"), true);
  assert.ok(await page.$eval(".plan-heading .primary-finding .plan-header-panel", (e) => e.getBoundingClientRect().right <= innerWidth), "the panel stays on screen");
  if (await page.$(".plan-heading .sql-card")) {
    await page.click(".plan-heading .sql-card > summary");
    assert.equal(await openPanel(".plan-heading .sql-card"), true);
    assert.equal(await openPanel(".plan-heading .primary-finding"), false, "opening SQL closes the summary");
    await page.keyboard.press("Escape");
    assert.equal(await openPanel(".plan-heading .sql-card"), false);
    assert.equal(await page.evaluate(() => document.activeElement?.closest(".sql-card") !== null), true, "focus returns to the SQL summary");
    // The keyboard gets the same one-panel rule.
    await page.focus(".plan-heading .sql-card > summary");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelector(".plan-heading .sql-card").open);
    await page.focus(".plan-heading .primary-finding > summary");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelector(".plan-heading .primary-finding").open && !document.querySelector(".plan-heading .sql-card").open);
  }
  await page.click(".plan-heading h1");
  assert.equal(await openPanel(".plan-heading .primary-finding"), false, "a click elsewhere closes the panel");
  assert.equal(await page.$(".save-state"), null, "sample plan is not an edited investigation");
  assert.match(await text(".open-plans .section-label"), /Open plans\s*1/i);
  assert.match(await text(".plan-item .plan-select small"), /ms/);
  assert.equal(await page.$(".plan-item .visually-hidden"), null, "no Baseline badge with one plan");
  await button("Import plan", ".plans-bar ");
  await page.waitForSelector("dialog[open]");
  await page.focus("dialog textarea");
  await page.keyboard.sendCharacter(await fs.readFile(path.join(root, "test/mariadb-explain-join.json"), "utf8"));
  await page.locator("dialog .field input").fill("after.json");
  await button("Analyze plan");
  await page.waitForFunction(() => document.querySelector(".plan-heading h1")?.textContent === "after.json");
  assert.match(await text(".open-plans .section-label"), /Open plans\s*2/i);
  assert.equal(await page.$(".save-state"), null, "an imported plan is read-only until an investigation is edited");
  assert.match(await text(".window-statusbar-facts"), /Imported plan/);
  assert.deepEqual(await texts(".plan-item .visually-hidden"), ["Baseline"]);
  assert.match(await text(".plan-item:first-child"), /sample-plan\.json.*Baseline/);
  // The open plan is highlighted only while Plans explores it.
  assert.deepEqual(await texts(".plan-item.selected strong"), ["after.json"]);
  await button("Compare", ".plans-bar ");
  await page.waitForSelector(".comparison-row");
  assert.deepEqual(await active(), ["Plans"]);
  assert.equal((await page.$$(".plan-item.selected")).length, 0);
  await go("Home");
  assert.equal((await page.$$(".plan-item.selected")).length, 0);
  // Plans remembers Compare; Explore returns to the plan.
  await go("Plans");
  await page.waitForSelector(".comparison-row");
  await button("Explore", ".plans-bar ");
  // Row actions appear on hover or keyboard focus.
  const removeFirst = '.plan-item:first-child button[aria-label="Remove sample-plan.json"]';
  assert.equal(await page.$eval(removeFirst, (e) => getComputedStyle(e).opacity), "0");
  await page.focus(removeFirst);
  await page.waitForFunction((s) => getComputedStyle(document.querySelector(s)).opacity === "1", {}, removeFirst);
  await page.locator(".plan-select ::-p-text(sample-plan.json)").click();
  await page.waitForFunction(() => document.querySelector(".plan-heading h1")?.textContent === "sample-plan.json");
  assert.deepEqual(await texts(".plan-item.selected strong"), ["sample-plan.json"]);
  // Save investigation lives in the top bar with its own status words.
  assert.equal(await page.$(".topbar .save-state"), null, "viewing and importing plans does not edit an investigation");
  assert.match(await text(".window-statusbar-facts"), /Sample plan/);
  for (const place of ["Query editor", "Server", "Workload", "Investigations", "Learn"]) {
    await go(place);
    assert.equal(await page.$('.topbar [aria-label="Save investigation"]'), null, place + " has no investigation action");
    assert.equal(await page.$('.topbar .save-state'), null, place + " has no investigation status");
  }
  await go("Plans");
  assert.equal(await page.$(".investigation-notes button ::-p-text(Save investigation)"), null);

  // Investigations: selection reveals one detail pane, with search and actions.
  investigations = [
    { schema_version: "investigation-1.0", id: "older", name: "Inventory review", notes: "Stock levels",
      tags: ["inventory"], baseline_id: "only", updated_at: "2026-10-10T12:00:00Z",
      plans: [{ id: "only", name: "inventory.json", raw: rawPlan }] },
    { schema_version: "investigation-1.0", id: "newer", name: "Orders review", notes: "Check the customer lookup",
      tags: ["orders", "release"], baseline_id: "before", updated_at: "2026-10-14T12:00:00Z",
      plans: [{ id: "before", name: "before.json", raw: rawPlan }, { id: "after", name: "after.json", raw: rawPlan }] },
  ];
  await go("Investigations");
  await page.waitForSelector('.library-item[aria-current="true"]');
  assert.deepEqual(await texts(".library-item strong"), ["Orders review", "Inventory review"]);
  assert.equal(await text(".library-detail h2"), "Orders review");
  assert.match(await text(".library-notes"), /Check the customer lookup/);
  assert.deepEqual(await texts(".library-tags .pill"), ["orders", "release"]);
  assert.deepEqual(await texts(".library-plans .pill"), ["Baseline"]);
  await page.setViewport({ width: 390, height: 844 });
  assert.equal(await overflow(), false, "populated investigations fit at 390 px");
  await page.screenshot({ path: path.join(directory, "investigations-populated-mobile.png") });
  await page.setViewport({ width: 1440, height: 1000 });
  await page.focus('.library-item[aria-current="true"]');
  await page.keyboard.press("ArrowDown");
  assert.equal(await text(".library-detail h2"), "Inventory review");
  assert.equal(await page.$eval('.library-actions button:nth-child(2)', (e) => e.disabled), true);
  assert.equal((await page.$$(".library-plans .pill")).length, 0, "one plan has no baseline badge");
  await page.locator('[aria-label="Search investigations"]').fill("customer");
  assert.deepEqual(await texts(".library-item strong"), ["Orders review"], "notes are searchable");
  assert.equal(await text(".library-detail h2"), "Orders review");
  await button("Export", ".library-actions ");
  let exported;
  for (let attempt = 0; attempt < 100; attempt++) {
    try { exported = JSON.parse(await fs.readFile(path.join(directory, "Orders-review.json"), "utf8")); break; }
    catch { await new Promise((resolve) => setTimeout(resolve, 50)); }
  }
  assert.deepEqual(exported, investigations.find((b) => b.id === "newer"), "export preserves notes, tags, plans, and baseline");
  // The list carries summaries in bounded pages; Export reads the complete bundle.
  assert.ok(seen["/api/investigations/list"].every((b) => Number.isInteger(b.limit) && b.limit >= 1 && b.limit <= 50));
  assert.equal(last("/api/investigations/get").id, "newer");
  // After a short typing pause the server searches every saved investigation.
  let listReads;
  for (let attempt = 0; attempt < 100 && last("/api/investigations/list").search !== "customer"; attempt++)
    await new Promise((resolve) => setTimeout(resolve, 20));
  listReads = seen["/api/investigations/list"].length;
  assert.equal(last("/api/investigations/list").search, "customer", "the server searches every saved investigation");
  // The server gets the search trimmed as the list filters it (JavaScript trim, U+FEFF included).
  await page.locator('[aria-label="Search investigations"]').fill("\uFEFF customer ");
  const trimmedRead = () => seen["/api/investigations/list"].slice(listReads).some((b) => b.search === "customer");
  for (let attempt = 0; attempt < 100 && !trimmedRead(); attempt++)
    await new Promise((resolve) => setTimeout(resolve, 20));
  assert.ok(trimmedRead(), "the search is sent trimmed");
  assert.ok(seen["/api/investigations/list"].slice(listReads).every((b) => b.search === b.search.trim()));
  assert.deepEqual(await texts(".library-item strong"), ["Orders review"]);
  await button("Compare to baseline", ".library-actions ");
  await page.waitForSelector('iframe[title="Baseline comparison"]');
  assert.equal(await page.$eval('iframe[title="Baseline comparison"]', (e) => e.getAttribute("sandbox")), "allow-scripts");
  {
    const compFrame = await (await page.$('iframe[title="Baseline comparison"]')).contentFrame();
    await compFrame.waitForSelector("h1");
    const clipResult = await compFrame.evaluate(() => {
      const violations = [];
      document.addEventListener("securitypolicyviolation", (ev) => violations.push(ev.violatedDirective));
      const host = document.createElement("div");
      const dirty = document.createElement("pre");
      dirty.textContent = "SELECT 1 /* *\u0001/ ; \u202eDROP */\r\nnext";
      const clean = document.createElement("pre");
      clean.textContent = "SELECT 1;\nSELECT 2;";
      const pw = document.createElement("input");
      pw.type = "password";
      pw.value = "sec\u001bret";
      host.append(dirty, clean, pw);
      document.body.appendChild(host);
      const runCopy = (el) => {
        const dt = new DataTransfer();
        const ev = new ClipboardEvent("copy", { bubbles: true, cancelable: true, clipboardData: dt });
        el.dispatchEvent(ev);
        return { prevented: ev.defaultPrevented, plain: dt.getData("text/plain") };
      };
      const sel = window.getSelection();
      sel.selectAllChildren(dirty);
      const dirtyCopy = runCopy(dirty);
      sel.selectAllChildren(clean);
      const cleanCopy = runCopy(clean);
      sel.removeAllRanges();
      pw.focus();
      pw.setSelectionRange(0, pw.value.length);
      const pwCopy = runCopy(pw);
      host.remove();
      return { dirtyCopy, cleanCopy, pwCopy, violations };
    });
    assert.deepEqual(clipResult.dirtyCopy, { prevented: true, plain: "SELECT 1 /* * / ;  DROP */\nnext" });
    assert.deepEqual(clipResult.cleanCopy, { prevented: false, plain: "" });
    assert.deepEqual(clipResult.pwCopy, { prevented: false, plain: "" });
    assert.deepEqual(clipResult.violations, []);
  }
  await button("Close comparison", ".library-comparison ");
  assert.equal(await page.$('iframe[title="Baseline comparison"]'), null);
  await page.locator('[aria-label="Search investigations"]').fill("no results");
  assert.equal((await page.$$(".library-item")).length, 0);
  assert.equal(await page.$(".library-detail h2"), null, "a filtered out collection has no stale detail");
  await button("Clear search", ".library ");
  await button("Delete", ".library-actions ");
  await page.waitForSelector("dialog.confirm-sheet[open]");
  assert.equal(await page.evaluate(() => document.activeElement.textContent.trim()), "Cancel");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.confirm-sheet"));
  await page.waitForFunction(() => document.activeElement?.textContent.trim() === "Delete");
  assert.equal((seen["/api/investigations/delete"] || []).length, 0);
  // Selecting an investigation never opens its plans; Open all does so explicitly.
  assert.deepEqual(await active(), ["Investigations"]);
  const reads = (seen["/api/investigations/get"] || []).length;
  await button("Open all", ".library-actions ");
  await page.waitForSelector(".plan-heading");
  assert.equal(seen["/api/investigations/get"].length, reads + 1, "Open all reads the complete bundle");
  assert.deepEqual(await active(), ["Plans"]);
  assert.deepEqual(await texts(".plan-select strong"), ["before.json", "after.json"]);
  await go("Home");
  await page.waitForSelector('[aria-label="Recent work"] [data-kind="investigation"]');
  assert.equal(await page.$('.home [aria-label="Get started"]'), null);
  const homeLayout = await page.evaluate(() => {
    const connections = document.querySelector('.home-launcher > .connections').getBoundingClientRect();
    const recent = document.querySelector('.recent-work').getBoundingClientRect();
    return { sideBySide: recent.left >= connections.right - 1,
      aligned: Math.abs(connections.top - recent.top) < 1,
      visible: recent.top < innerHeight };
  });
  assert.deepEqual(homeLayout, { sideBySide: true, aligned: true, visible: true });
  assert.equal(await page.$(".topbar .window-save"), null, "Home keeps its own Import action");
  assert.equal(await page.$('.topbar [aria-label="Import plan"].primary'), null, "Import is secondary while plans are open");
  assert.equal(await page.$$eval('button', (els) => els.filter((el) => el.textContent.trim() === 'Import plan').length), 1);
  assert.deepEqual(await texts('[aria-label="Recent work"] [data-kind="investigation"] strong'), ["Orders review", "Inventory review"]);
  assert.equal(last("/api/investigations/list").limit, 6, "Home reads only the six recent investigations");
  await page.setViewport({ width: 390, height: 844 });
  assert.equal(await overflow(), false, "Home with recent work fits at 390 px");
  await page.screenshot({ path: path.join(directory, "home-populated-mobile.png") });
  await page.setViewport({ width: 1440, height: 1000 });
  await button("All investigations", ".home ");
  await page.waitForSelector(".library-item");
  for (const id of ["newer", "older"]) {
    await button("Delete", ".library-actions ");
    await button("Delete permanently", "dialog.confirm-sheet ");
    await page.waitForFunction((id) => !document.querySelector(`.library-item[data-row-key="${id}"]`), {}, id);
  }
  await page.click('button[aria-label="About Investigations"]');
  await page.waitForSelector('.popover[role="dialog"][aria-label="About Investigations"]');
  assert.match(await text('.popover[role="dialog"][aria-label="About Investigations"]'), /Saved collections of plans, notes, and tags on this computer\./);
  await page.keyboard.press("Escape");
  assert.equal(await page.$(".library-master"), null, "empty list pane is hidden until the first investigation exists");
  assert.equal(await text(".library-detail .view-empty p"), "Save your open plans with notes and tags on this computer.");
  assert.deepEqual(await texts(".library-detail .view-empty button.primary"), ["Save 2 open plans as an investigation…"]);
  await button("Save 2 open plans as an investigation…", ".library-detail ");
  await page.waitForSelector("dialog.notebook-sheet[open]");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.notebook-sheet[open]"));
  for (const name of ["before.json", "after.json"]) {
    await page.click(`.plan-item button[aria-label="Remove ${name}"]`);
  }
  await page.waitForFunction(() => document.querySelectorAll(".plan-item").length === 0);
  assert.match(await text(".library-detail"), /Import or capture a plan, then save it as an investigation/);
  await button("Import plan", ".library-detail ");
  await page.waitForSelector("dialog.import-dialog[open]");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.import-dialog"));
  await button("Import plan", ".library-detail ");
  await page.waitForSelector("dialog.import-dialog[open]");
  await page.locator("dialog textarea").fill("not JSON");
  await button("Analyze plan", "dialog ");
  await page.waitForSelector('dialog [role="alert"]');
  // Puppeteer fills 100+ characters by setting the value directly, which React
  // never sees: paste it as one character run instead (as browser.mjs does).
  await page.locator("dialog textarea").fill("");
  await page.focus("dialog textarea");
  await page.keyboard.sendCharacter(rawPlan);
  await page.locator("dialog .field input").fill("new-from-investigations.json");
  await button("Analyze plan", "dialog ");
  await page.waitForFunction(() => document.querySelector(".plan-heading h1")?.textContent === "new-from-investigations.json");
  assert.deepEqual(await active(), ["Plans"]);
  assert.ok(await page.$(".topbar button ::-p-text(Save investigation)"), "the imported plan can now be saved as an investigation");

  // Investigations arrive in pages of 25, newest first, with Load more.
  investigations = Array.from({ length: 30 }, (_, i) => ({
    schema_version: "investigation-1.0", id: `bulk-${String(i).padStart(2, "0")}`,
    name: `Bulk ${String(i).padStart(2, "0")}`, notes: "", tags: [], baseline_id: "p",
    updated_at: new Date(Date.UTC(2026, 8, 1) + i * 60000).toISOString(),
    plans: [{ id: "p", name: "p.json", raw: rawPlan }] }));
  const libraryRows = () => page.$$eval(".library-item", (els) => els.map((e) => e.dataset.rowKey));
  const waitFor = async (check, message) => {
    for (let attempt = 0; attempt < 250 && !(await check()); attempt++)
      await new Promise((resolve) => setTimeout(resolve, 20));
    assert.ok(await check(), message);
  };
  await go("Investigations");
  await waitFor(async () => (await libraryRows()).length === 25, "the first page holds 25 investigations");
  assert.equal((await libraryRows())[0], "bulk-29", "newest first");
  // A page that arrives while a delete is pending keeps both: no row is lost.
  const releasePage = hold("/api/investigations/list", (body) => !!body.cursor);
  await button("Load more investigations", ".library ");
  await waitFor(() => !!last("/api/investigations/list").cursor, "Load more asks for the next page");
  const releaseDelete = hold("/api/investigations/delete");
  await button("Delete", ".library-actions ");
  await button("Delete permanently", "dialog.confirm-sheet ");
  await waitFor(() => (seen["/api/investigations/delete"] || []).some((b) => b.id === "bulk-29"), "the delete is sent");
  releasePage();
  await waitFor(async () => (await libraryRows()).length === 30, "the next page arrives during the delete");
  releaseDelete();
  await page.waitForFunction(() => !document.querySelector("dialog.confirm-sheet"));
  const remaining = await libraryRows();
  assert.equal(remaining.length, 29, "the delete removes one row and keeps the page that arrived meanwhile");
  assert.ok(!remaining.includes("bulk-29") && remaining.includes("bulk-00"));
  assert.equal(await page.$(".library button ::-p-text(Load more investigations)"), null, "no more pages");
  // A search typed before the first reply is a search with no match, not an empty library.
  await go("Home");
  const releaseFirst = hold("/api/investigations/list", (body) => !body.search);
  await go("Investigations");
  await page.locator('[aria-label="Search investigations"]').fill("zzz");
  await waitFor(async () => /No matching investigations/.test(await text(".library")), "no match while the first page is pending");
  assert.doesNotMatch(await text(".library-detail"), /No investigations yet/);
  releaseFirst();
  await button("Clear search", ".library ");
  await waitFor(async () => (await libraryRows()).length === 25, "clearing the search lists the first page");
  investigations = [];

  // 6. Home Connections: rows with settings and where the password is kept.
  await go("Home");
  await page.waitForSelector(".connection-row");
  const rows = () => texts(".connection-row [data-col=name] strong");
  assert.deepEqual(await rows(), ["Local MySQL", "Prod", "Staging"]);
  const prodRow = connectionRow("Prod");
  const stagingRow = connectionRow("Staging");
  assert.match(await text(prodRow), /analyst@db\.prod:3306shop/);
  assert.equal(await page.$eval(prodRow + " [data-col=password] span", el => el.title), "Password saved in macOS Keychain");
  // No default database reads as a dash (named for screen readers).
  assert.match(await text(stagingRow), /dev@db\.staging:3307—No default databaseNot saved/);
  // The cell reads "Not saved"; its tooltip keeps the full status.
  assert.equal(await text(stagingRow + " [data-col=password]"), "Not saved");
  assert.equal(await page.$eval(stagingRow + " [data-col=password] span", el => el.title), "No saved password");
  // The unsaved default connection is in use until another is chosen.
  assert.match(await text(".connection-row.is-active"), /Local MySQL.*In use/);
  // G1: the Connections table fits its frame at 1440 and 720 px, light and
  // dark: the Columns control never covers the last header, Type is only as
  // wide as its badge, and Name takes the spare width.
  const tableFit = async (width) => {
    await page.setViewport({ width, height: width === 720 ? 520 : 900 });
    await waitFor(
      () => page.evaluate(() => {
        const frame = document.querySelector(".connections .data-table-frame");
        if (!frame) return false;
        const heads = [...frame.querySelectorAll("thead th[data-col]")];
        if (!heads.length) return false;
        const last = heads.at(-1).getBoundingClientRect();
        const menu = frame.querySelector(".table-columns-cell").getBoundingClientRect();
        return last.right <= menu.left + 1;
      }),
      `the last header stays left of the Columns gutter at ${width} px`,
    );
    const m = await page.evaluate(() => {
      const frame = document.querySelector(".connections .data-table-frame");
      const heads = [...frame.querySelectorAll("thead th[data-col]")];
      const last = heads.at(-1).getBoundingClientRect();
      const menu = frame.querySelector(".table-columns-cell").getBoundingClientRect();
      const widthOf = (key) => parseFloat(frame.querySelector(`col[data-col="${key}"]`)?.style.width || "0");
      return { gap: menu.left - last.right, name: widthOf("name"), type: widthOf("type"),
        pageScroll: document.documentElement.scrollWidth > innerWidth };
    });
    assert.ok(m.gap >= -1, `the Columns control never covers the last header at ${width} px: ${JSON.stringify(m)}`);
    assert.equal(m.pageScroll, false, `no horizontal page scroll at ${width} px`);
    assert.ok(m.name > 108, `Name takes the spare width at ${width} px (it was fixed at 108): ${m.name}`);
    assert.ok(m.type > 0 && m.type < 184, `Type is only as wide as its badge at ${width} px (it was fixed at 184): ${m.type}`);
  };
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    for (const width of [1440, 720]) {
      await tableFit(width);
      await page.screenshot({ path: path.join(directory, `connections-table-${theme}-${width}.png`) });
    }
  }
  await page.evaluate(() => { document.documentElement.dataset.theme = "light"; });
  await page.setViewport({ width: 1440, height: 900 });
  // Test a saved connection from its row: by id, with no password sent.
  await connectionAction(page, "Prod", "Test");
  await page.waitForFunction((s) => document.querySelector(".connection-panel .row-test")?.textContent === "Connected · 8.4.3", {}, prodRow);
  assert.equal(last("/api/connection/test").connection.profile_id, "p1");
  assert.equal(last("/api/connection/test").connection.password, "");
  // Testing opens the focused connection details. Return to the retained
  // list before choosing its row action again.
  await page.click(".connections .detail-back");
  // Use: Prod becomes the connection in use.
  await connectionAction(page, "Prod", "Use");
  await page.waitForFunction(() => /Prod/.test(document.querySelector(".connection-row.is-active")?.textContent || ""));
  assert.match(await text(".connections .notice"), /Using "Prod" in the Query editor and Server/);
  assert.deepEqual(await rows(), ["Prod", "Staging"], "the unsaved row leaves once a saved one is in use");
  // Add: a new connection, saved with its settings only.
  await button("Add connection");
  await page.waitForSelector(".connection-panel");
  assert.equal(await text("#connection-form-title"), "Add connection");
  // The form opens with focus on its first field.
  await page.waitForFunction(
    () =>
      document.activeElement?.closest(".connection-panel label")?.firstChild.textContent.trim() ===
      "Connection name",
  );
  const setField = (label, value) =>
    page.$eval(
      ".connection-panel",
      (panel, label, value) => {
        const input = [...panel.querySelectorAll("label")]
          .find((e) => e.firstChild.textContent.trim() === label)
          .querySelector("input");
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      },
      label,
      value,
    );
  await setField("Connection name", "Reporting");
  await setField("Host", "db.reports");
  await setField("User", "viewer");
  await button("Save connection");
  await page.waitForFunction(() => document.querySelector(".connections .notice")?.textContent.includes("saved without a password"));
  assert.equal(last("/api/profiles/save").id, undefined);
  assert.equal(last("/api/profiles/save").value.host, "db.reports");
  assert.deepEqual(await rows(), ["Prod", "Reporting", "Staging"]);
  assert.match(await text(".connection-row.is-active"), /Prod/, "adding does not change the connection in use");
  await page.click(".connections .detail-back");
  // Edit: change a saved connection's schema.
  await connectionAction(page, "Staging", "Edit");
  await page.waitForFunction(() => document.querySelector("#connection-form-title")?.textContent === "Edit “Staging”");
  await setField("Default database", "reports");
  await button("Save connection");
  await page.waitForFunction(() => /Connection "Staging" saved/.test(document.querySelector(".connections .notice")?.textContent || ""));
  assert.equal(last("/api/profiles/save").id, "p2");
  // Columns are compact while the form is open; the row shows the new schema once it closes.
  await page.click(".connections .inspector-close");
  assert.equal(await page.$(".connection-panel"), null);
  await page.waitForFunction((s) => /reports/.test(document.querySelector(s)?.textContent || ""), {}, stagingRow);
  // A row menu and the inspector share the same confirmation sheet.
  await connectionAction(page, "Reporting", "Delete");
  await page.waitForSelector("dialog.confirm-sheet[open]");
  await button("Cancel", "dialog.confirm-sheet ");
  assert.equal(await page.$("dialog.confirm-sheet"), null);
  assert.ok(await page.$(connectionRow("Reporting")));
  await connectionAction(page, "Reporting", "Delete");
  await button("Delete connection", "dialog.confirm-sheet ");
  await page.waitForFunction(() => !document.querySelector('button[aria-label="Actions for Reporting"]'));
  assert.equal(last("/api/profiles/delete").id, "p3");

  // 7. The picker in the Query editor and Server: name, target, state, switch.
  await go("Query editor");
  const picker = ".window-toolbar .connection-picker";
  assert.equal(await page.$(picker + " select"), null, "connection options start closed");
  await openConnectionPicker(page);
  assert.equal(await page.$eval(picker + " select", (e) => e.selectedOptions[0].textContent), "Prod");
  // New connection…, Manage connections… and Account and privileges live in the picker.
  assert.deepEqual(await texts(picker + " .picker-actions button"), ["New connection…", "Manage connections…", "Account and privileges…"]);
  await button("Account and privileges…", picker + " ");
  await page.waitForSelector("dialog.account-sheet[open]");
  assert.match(await text("dialog.account-sheet .sheet-lead"), /^Prod$/);
  assert.ok(await page.$("dialog.account-sheet button ::-p-text(Refresh privileges)"), "Refresh privileges in the sheet");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.account-sheet"));
  assert.equal(await page.evaluate(() => document.activeElement?.classList.contains("connection-pill")), true, "focus returns to the picker");
  await openConnectionPicker(page);
  assert.equal(await page.$eval('.window-statusbar [data-status="safety"]', (e) => [e.dataset.safety, e.querySelector('.safety-status-text').getAttribute("aria-label")].join(" ")),
    "production Production: every change on Prod asks first");
  assert.match(await text(picker), /analyst@db\.prod:3306 · shop/);
  assert.match(await text(picker + " .picker-state"), /Password saved in macOS Keychain/);
  assert.equal(await page.$(picker + " .picker-password"), null, "no password field when one is saved");
  await button("Use a different password", picker + " ");
  await page.waitForSelector(picker + " .picker-password");
  // Switching to a connection without a saved password asks for it inline.
  await page.select(picker + " select", "p2");
  await page.waitForFunction((s) => /dev@db\.staging:3307/.test(document.querySelector(s).textContent), {}, picker);
  assert.match(await text(picker + " .picker-state"), /No password entered/);
  // Staging is Development: the footer says so (risky changes ask), a green dot in the picker.
  await page.waitForFunction(() => document.querySelector('.window-statusbar [data-status="safety"]')?.dataset.safety === "development");
  assert.match(await text('.window-statusbar [data-status="safety"]'), /^Development\s*· risky changes ask first$/);
  assert.equal(await page.$eval(picker + " .type-dot", (e) => [e.className, e.getAttribute("aria-label")].join(" ")), "type-dot is-development Development");
  await page.locator(picker + " .picker-password").fill("typed-secret");
  await go("Workload");
  const serverPicker = ".window-toolbar .connection-picker";
  await openConnectionPicker(page);
  assert.equal(await page.$eval(serverPicker + " select", (e) => e.value), "p2");
  assert.equal(await page.$eval(serverPicker + " .picker-password", (e) => e.value), "typed-secret");
  await chooseView(page, "top");
  // Top statements reads when it opens on screen (no Load button).
  for (let i = 0; i < 100 && last("/api/live/top")?.connection.profile_id !== "p2"; i++) await new Promise((r) => setTimeout(r, 50));
  await page.waitForFunction(() => !document.querySelector(".server-view .spinner"));
  assert.equal(last("/api/live/top").connection.profile_id, "p2");
  assert.equal(last("/api/live/top").connection.password, "typed-secret");
  // Requests carry the type they are judged by (part of the connection key).
  assert.equal(last("/api/live/top").connection.type, "development");
  assert.equal(last("/api/live/top").connection.read_only, false);
  assert.equal(await page.$eval('.window-statusbar [data-status="safety"]', (e) => e.dataset.safety), "development", "Development on Workload too");
  assert.equal(last("/api/live/top").connection.database, "reports");
  // The connection in use is part of the restorable session; its password is not.
  // A connection switch is navigation: it is saved silently after the
  // debounce, so wait for the stored session itself rather than the status.
  const loadStored = () => page.evaluate(async () => {
    const token = (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token;
    const r = await fetch("/api/session/load", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Myflames-Token": token },
      body: "{}",
    });
    return r.json();
  });
  let stored = await loadStored();
  for (let i = 0; i < 100 && stored.state?.query_lab?.profile_id !== "p2"; i++) {
    await new Promise((r) => setTimeout(r, 100));
    stored = await loadStored();
  }
  assert.equal(stored.state.query_lab.profile_id, "p2");
  assert.equal(stored.state.mode, "workload");
  assert.equal(JSON.stringify(stored).includes("typed-secret"), false);
  // Manage connections goes to Home, where Staging is in use.
  await openConnectionPicker(page);
  await button("Manage connections…", serverPicker + " ");
  await page.waitForSelector(".connections");
  assert.deepEqual(await active(), ["Home"]);
  assert.match(await text(".connection-row.is-active"), /Staging/);
  // Forget a saved password from its row.
  await page.waitForFunction(() => document.activeElement?.id === "connections-table");
  await connectionAction(page, "Prod", "Forget password");
  await page.waitForFunction(() => document.querySelector(".connections .notice")?.textContent.includes("Saved password forgotten"));
  assert.equal(last("/api/profiles/forget-password").id, "p1");
  // Forget password opens the form (compact columns); the row shows Not saved once it closes.
  await page.click(".connections .inspector-close");
  await page.waitForSelector(prodRow + " [data-col=password] span");
  assert.equal(await text(prodRow + " [data-col=password]"), "Not saved");
  assert.equal(await page.$eval(prodRow + " [data-col=password] span", el => el.title), "No saved password");
  // Wait for ViewLayout's deferred focus return after closing the inspector so
  // it cannot steal focus back from the sidebar below.
  await page.waitForFunction(
    () => !document.querySelector(".connections .view-inspector")
      && !!document.activeElement?.closest("#connections-table, .connections"),
    { timeout: 1000 },
  ).catch(() => {});

  // 8. Keyboard: arrows move between places, Enter opens one.
  await page.focus(".main-nav button.active");
  await page.waitForFunction(() => document.activeElement === document.querySelector(".main-nav button.active"));
  await page.keyboard.press("ArrowDown");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Server");
  await page.keyboard.press("End");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Learn");
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("ArrowUp");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Plans");
  await page.keyboard.press("Home");
  // Query editor is the tenth place (the Cluster place moved into Topology) (after Topology, Replication, ProxySQL, Readyset, Tuning and File transfer).
  for (let i = 0; i < 9; i++) await page.keyboard.press("ArrowDown");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Query editor");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector(".main-nav button.active")?.textContent === "Query editor");
  assert.ok(await visible(".query-lab"));
  // The skip link reaches the content.
  assert.equal(await page.$eval(".skip", (e) => e.getAttribute("href")), "#main");

  // 9. Narrow layout: a 48 px icon rail below 900 px with overlay sidebar and open-plans popover, and a drawer at phone width.
  await page.setViewport({ width: 720, height: 520 });
  await page.waitForFunction(() => document.querySelector("#window-sidebar-toggle")?.getAttribute("aria-expanded") === "false");
  assert.equal(await page.$eval(".sidebar", (e) => Math.round(e.getBoundingClientRect().width)), 48, "48 px icon rail at 720 px");
  assert.ok(await visible(".rail-open-plans .rail-plans-button"), "open plans stay reachable from the rail");
  await page.click(".rail-open-plans .rail-plans-button");
  await page.waitForSelector('.popover[aria-label^="Open plans"]');
  assert.ok((await texts('.popover[aria-label^="Open plans"] .plan-select strong')).includes("new-from-investigations.json"));
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('.popover[aria-label^="Open plans"]'));
  await page.click("#window-sidebar-toggle");
  await page.waitForSelector(".sidebar-drawer.open");
  assert.equal(await page.$eval(".sidebar", (e) => Math.round(e.getBoundingClientRect().width)), 208, "toggle opens full sidebar overlay");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".sidebar-drawer.open"));
  assert.equal(await page.evaluate(() => document.activeElement?.id), "window-sidebar-toggle", "Escape returns focus to the toggle");
  await page.setViewport({ width: 390, height: 844 });
  // Resizing resolves before the media-query listener's React update. Wait
  // for that state transition, then verify that the drawer really is hidden.
  await page.waitForFunction(() => document.querySelector("#window-sidebar-toggle")?.getAttribute("aria-expanded") === "false");
  assert.equal(await overflow(), false);
  const menu = "#window-sidebar-toggle";
  assert.ok(await visible(menu));
  assert.equal(await visible(".main-nav"), false, "places wait in the drawer");
  assert.equal(await visible(".session-status"), false, "save status stays in the sidebar");
  assert.equal(await page.$eval(menu, (e) => e.getAttribute("aria-expanded")), "false");
  await page.click(menu);
  await page.waitForFunction(() => !!document.querySelector(".sidebar-drawer.open"));
  assert.equal(await page.$eval(menu, (e) => e.getAttribute("aria-expanded")), "true");
  assert.equal(await page.evaluate(() => document.activeElement?.textContent), "Home", "focus moves into the drawer");
  assert.ok(await visible(".open-plans"));
  assert.equal(await overflow(), false);
  await page.screenshot({ path: path.join(directory, "drawer-mobile.png") });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".sidebar-drawer.open"));
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Show sidebar");
  await page.click(menu);
  await page.waitForSelector(".sidebar-drawer.open");
  await go("Server");
  await page.waitForFunction(() => !document.querySelector(".sidebar-drawer.open"));
  assert.ok(await visible(".server-place"));
  assert.equal(await overflow(), false);
  // Settings is a page in the main area; it and About fit the small window.
  await page.click(menu);
  await page.waitForSelector(".sidebar-drawer.open");
  await page.click(settings);
  await page.waitForSelector(".settings-page");
  await page.waitForFunction(() => !document.querySelector(".sidebar-drawer.open"));
  assert.equal(await overflow(), false, "Settings fits at 390 px");
  const box = await page.$eval(".settings-page", (e) => {
    const r = e.getBoundingClientRect();
    return { left: r.left, right: r.right };
  });
  assert.ok(box.left >= 0 && box.right <= 390, JSON.stringify(box));
  // About myflames fits too.
  await page.locator(".settings-page .source-item ::-p-text(About myflames)").click();
  await page.waitForSelector("dialog.about-dialog[open]");
  const aboutBox = await page.$eval("dialog.about-dialog", (e) => {
    const r = e.getBoundingClientRect();
    return { left: r.left, right: r.right, scroll: e.scrollWidth <= e.clientWidth };
  });
  assert.ok(aboutBox.left >= 0 && aboutBox.right <= 390 && aboutBox.scroll, JSON.stringify(aboutBox));
  await page.screenshot({ path: path.join(directory, "about-mobile.png") });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.about-dialog"));
  assert.equal(await page.evaluate(() => document.activeElement?.textContent.trim()), "About myflames", "focus returns to the item that opened About");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));
  for (const label of places) {
    await page.click(menu);
    await page.waitForSelector(".sidebar-drawer.open");
    await go(label);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(await overflow(), false, `${label} fits at 390 px`);
    if (label === "Query editor") {
      assert.equal(await page.$(".editor-statusbar"), null, "the editor has no status bar of its own");
      assert.deepEqual(await page.$$eval(".window-statusbar", els => els
        .filter(e => e.getClientRects().length > 0).map(e => e.getAttribute("aria-label"))), ["Workspace status"],
        "the phone editor has one visible status bar");
      assert.equal(await page.$(".editor-toolbar .privilege-unverified"), null, "run buttons have no privilege chips");
      assert.ok(await page.$$eval(".editor-privilege-note", els => els.length <= 1));
    }
    await page.screenshot({ path: path.join(directory, `${label.replace(/ /g, "-").toLowerCase()}-mobile.png`) });
  }

  // 10. Query digest, a place of its own, keeps its table and inspector in
  // their own scroll areas: the page is the window minus the top bar and the
  // footer at every size, however many rows are read.
  const digestRow = (i) => ({ digest: i.toString(16).padStart(64, "0"), digest_text: `SELECT * FROM t${i} WHERE id = ?`, schema: "shop",
    count: 120, total_ms: 9000 - i * 10, avg_ms: 45, max_ms: 90, rows_examined: 360000, rows_sent: 1200, examined_per_sent: 300,
    no_index_used: 120, no_good_index_used: 0, tmp_disk_tables: 0, sort_merge_passes: 0, sample_text: null, sample_truncated: false,
    first_seen: "2026-10-12 10:00:00", last_seen: "2026-10-12 11:00:00", flags: ["no_index_used"], capture_problem: null });
  // 1,000 digests on the server: the list ends with one closing "other statements" row.
  handlers["/api/live/top"] = (body) => {
    const statements = Array.from({ length: body.limit }, (_, i) => digestRow(i));
    const listed = statements.reduce((n, s) => n + s.total_ms, 0);
    return { schema_version: "top-1.0", engine: "mysql", server_version: "8.4.3", order: body.order, notes: [], statements,
      totals: { digests: 1000, total_ms: listed + 50000, executions: 120 * body.limit + 3000 },
      others: { digests: 1000 - body.limit, total_ms: 50000, executions: 3000 }, cpu: { collected: false } };
  };
  const digestRows = (p) => p.$$eval(".digest-place tbody tr[data-row-key]", (els) => els.length);
  await page.setViewport({ width: 1440, height: 900 });
  await go("Query digest");
  await page.select('.digest-place select[aria-label="Statements to load"]', "100");
  await page.waitForFunction(() => document.querySelectorAll(".digest-place tbody tr[data-row-key]").length === 100);
  for (const [width, height] of [[1440, 900], [720, 520]]) {
    await page.setViewport({ width, height });
    await new Promise((r) => setTimeout(r, 300));
    const box = await page.evaluate(() => {
      // The nearest box around the rows that scrolls them (the shared table or its view).
      const root = document.querySelector(".digest-place .qd-place");
      let scroller = null;
      for (let e = root.querySelector("tbody tr[data-row-key]")?.parentElement; e && e !== root.parentElement; e = e.parentElement) {
        if (e.scrollHeight > e.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(e).overflowY)) { scroller = e; break; }
      }
      document.querySelectorAll("[data-test-scroller]").forEach((e) => e.removeAttribute("data-test-scroller"));
      scroller?.setAttribute("data-test-scroller", "");
      const r = (s) => root.querySelector(s)?.getBoundingClientRect();
      return { page: document.scrollingElement.scrollHeight - innerHeight, wide: document.documentElement.scrollWidth - innerWidth,
        rows: !!scroller, bottom: root.getBoundingClientRect().bottom, footer: document.querySelector(".window-statusbar").getBoundingClientRect().top,
        toolbar: r(".view-toolbar").bottom, summary: r(".qd-summary")?.top ?? Infinity,
        others: r(".qd-others") ? { top: r(".qd-others").top, bottom: r(".qd-others").bottom, rows: r(".data-table-frame").bottom } : null };
    });
    // The closing row stays in view under the scrolling rows, above the footer.
    assert.ok(box.others && box.others.bottom <= box.footer + 1 && box.others.top >= box.others.rows - 1,
      `${width}: the other-statements row closes the table above the footer ${JSON.stringify(box)}`);
    // A narrow window wraps the toolbar onto several rows: the source line stays below it.
    assert.ok(box.summary >= box.toolbar - 1, `${width}: the source line starts below the toolbar ${JSON.stringify(box)}`);
    assert.ok(box.page <= 1, `${width}: Query digest does not grow the page with its rows ${JSON.stringify(box)}`);
    assert.ok(box.wide <= 0, `${width}: no sideways scroll ${JSON.stringify(box)}`);
    assert.ok(box.rows, `${width}: the rows scroll in their own area ${JSON.stringify(box)}`);
    assert.ok(box.bottom <= box.footer + 1, `${width}: Query digest ends at the footer ${JSON.stringify(box)}`);
    if (width > 1000) {
      const scrolled = await page.$eval("[data-test-scroller]", (e) => {
        e.scrollTop = 100;
        return e.scrollTop;
      });
      assert.ok(scrolled > 0, "the desktop table really scrolls, rather than clipping its rows");
      assert.equal(await page.evaluate(() => document.scrollingElement.scrollTop), 0);
      await page.$eval("[data-test-scroller]", (e) => { e.scrollTop = 0; });
    }
  }
  await page.setViewport({ width: 1440, height: 1000 });

  // The summary line leads with the numbers and fits the 120-character budget.
  await page.setViewport({ width: 1440, height: 900 });
  await new Promise((r) => setTimeout(r, 200));
  const digestSummary = await page.$eval(".digest-place .qd-summary .summary-text", (e) => e.textContent || "");
  assert.match(digestSummary, /^100 statements · [\d.,]+ [a-z]+ total · 12,000 executions/);
  assert.ok(digestSummary.length <= 120, `the summary line is ${digestSummary.length} characters: ${digestSummary}`);
  // The inspector's digest hash is one middle-truncated line, first and last
  // characters kept, with the full value on hover and in Copy.
  await page.click(".digest-place tbody tr[data-row-key]:first-child td[data-col=statement]");
  await page.waitForSelector(".digest-place .view-inspector .qd-digest code");
  const fullDigest = digestRow(0).digest;
  assert.deepEqual(await page.$eval(".digest-place .view-inspector .qd-digest code", (e) => [e.textContent, e.title]),
    [`${fullDigest.slice(0, 16)}…${fullDigest.slice(-8)}`, fullDigest]);
  await page.click(".digest-place .view-inspector button[aria-label='Close inspector']");
  // At the 720 px minimum the controls take at most two rows below the title,
  // nothing overflows, and at least 7 rows stay on screen.
  await page.setViewport({ width: 720, height: 600 });
  await new Promise((r) => setTimeout(r, 300));
  const narrowDigest = await page.evaluate(() => {
    const controls = [...document.querySelectorAll(".digest-place .toolbar-controls > *")]
      .filter((e) => e.getBoundingClientRect().height > 0);
    const tops = [...new Set(controls.map((e) => Math.round(e.getBoundingClientRect().top)))];
    const header = document.querySelector(".digest-place .data-table-frame thead").getBoundingClientRect();
    const footer = document.querySelector(".window-statusbar").getBoundingClientRect().top;
    const rows = [...document.querySelectorAll(".digest-place tbody tr[data-row-key]")]
      .filter((e) => { const r = e.getBoundingClientRect(); return r.top >= header.bottom - 1 && r.bottom <= footer + 1; }).length;
    return { controlRows: tops.length, headerY: Math.round(header.top), rows,
      wide: document.documentElement.scrollWidth - innerWidth };
  });
  assert.ok(narrowDigest.controlRows <= 2, `the controls take at most two rows at 720 px ${JSON.stringify(narrowDigest)}`);
  assert.ok(narrowDigest.rows >= 7, `at least 7 rows visible at 720x600, got ${narrowDigest.rows} (header at y=${narrowDigest.headerY})`);
  assert.ok(narrowDigest.wide <= 0, `no sideways scroll at 720 px ${JSON.stringify(narrowDigest)}`);
  await page.setViewport({ width: 1440, height: 1000 });

  // 11. Reopening a workspace snapshot that is also on Query digest (another
  // tab's newer version) starts Query digest over: its search, selection and
  // report, filter and row limit are dropped, and it reads again. Hold an
  // old read too: it must not keep the new opening busy or replace its report.
  const storedSession = (p) => p.evaluate(async () => {
    const headers = { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" };
    const token = (await (await fetch("/api/auth/session", { method: "POST", headers, body: "{}" })).json()).token;
    const r = await fetch("/api/session/load", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": token }, body: "{}" });
    const j = await r.json();
    return { mode: j.state?.mode, revision: j.revision };
  });
  const storedUntil = async (p, predicate, what) => {
    const deadline = Date.now() + 15000;
    let last;
    while (Date.now() < deadline) {
      last = await storedSession(p);
      if (predicate(last)) return last;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`${what}: ${JSON.stringify(last)}`);
  };
  const search = '.digest-place input[aria-label="Filter statements"]';
  const rankBy = '.digest-place select[aria-label="Rank by"]';
  await page.type(search, "t7");
  await page.click(".digest-place tbody tr[data-row-key]:last-child");
  assert.match(await text(".digest-place tr.is-selected .qd-statement"), /FROM t79 /);
  const oldDigest = await page.$(".digest-place .qd-place");
  const releaseOldRead = hold("/api/live/top", (body) => body.extra_metrics && body.order === "scans");
  await page.select(rankBy, "scans");
  await page.waitForFunction(() => document.querySelector('.digest-place [data-action="refresh"]')?.getAttribute("aria-busy") === "true");
  for (let i = 0; i < 200 && last("/api/live/top")?.order !== "scans"; i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal(last("/api/live/top").order, "scans");
  const connectionBefore = last("/api/live/top").connection;
  const first = await storedUntil(page, (s) => s.mode === "digest", "Query digest was not saved");
  const other = await browser.newPage();
  other.on("pageerror", (e) => errors.push(String(e)));
  await other.setRequestInterception(true);
  other.on("request", route);
  await other.setViewport({ width: 1440, height: 1000 });
  await other.goto(url, { waitUntil: "networkidle0" });
  await other.waitForFunction(() => document.querySelector(".session-status")?.dataset.state !== "loading");
  await other.waitForFunction(() => document.querySelectorAll(".digest-place tbody tr[data-row-key]").length === 50);
  // Pause a real save from the first tab, then return to Query digest before
  // the second tab advances the revision. No connection fields change.
  await page.bringToFront();
  const releaseSave = hold("/api/session/save", (body, request) => request.frame()?.page() === page && body.state?.mode === "query");
  await go("Query editor");
  for (let i = 0; i < 200 && !gates["/api/session/save"].started; i++) await new Promise((r) => setTimeout(r, 50));
  assert.ok(gates["/api/session/save"].started, "the conflicting save is waiting");
  await go("Query digest");
  // The second tab leaves Query digest and comes back, saving each step, so
  // the newest version is on Query digest too.
  await other.locator(".main-nav button ::-p-text(Query editor)").click();
  const away = await storedUntil(other, (s) => s.mode === "query" && s.revision > first.revision, "the second tab did not save");
  await other.locator(".main-nav button ::-p-text(Query digest)").click();
  await storedUntil(other, (s) => s.mode === "digest" && s.revision > away.revision, "the second tab did not save its return");
  await page.bringToFront();
  const readsBefore = seen["/api/live/top"].length;
  assert.equal(await page.$eval(search, (e) => e.value), "t7");
  assert.equal(await page.$eval(rankBy, (e) => e.value), "scans");
  assert.deepEqual(await active(), ["Query digest"]);
  releaseSave();
  await page.waitForFunction(() => document.querySelector(".session-notice")?.textContent.includes("changed in another browser tab"));
  await page.waitForFunction(() => document.querySelector(".main-nav [aria-current=page]")?.textContent === "Query digest");
  await page.waitForFunction((s) => document.querySelector(s)?.value === "", {}, search);
  assert.equal(await page.$eval(search, (e) => e.value), "", "the reopened Query digest starts with no search");
  assert.equal(await oldDigest.evaluate((e) => e.isConnected), false, "the old digest was unmounted");
  await oldDigest.dispose();
  assert.equal(await page.$eval(rankBy, (e) => e.value), "time");
  assert.equal(await page.$eval('.digest-place select[aria-label="Statements to load"]', (e) => e.value), "50");
  await page.waitForFunction(() => document.querySelectorAll(".digest-place tbody tr[data-row-key]").length === 50);
  assert.ok(seen["/api/live/top"].length > readsBefore, "the reopened Query digest reads again");
  const reopened = last("/api/live/top");
  assert.equal(reopened.order, "time");
  assert.equal(reopened.limit, 50);
  for (const field of ["profile_id", "host", "port", "user", "database", "ssl_mode", "ssl_ca", "type", "read_only"])
    assert.equal(reopened.connection[field], connectionBefore[field], `reset kept connection ${field}`);
  // A fresh report selects nothing, so the old selection is gone too.
  assert.equal(await page.$(".digest-place tr.is-selected"), null);
  releaseOldRead();
  // Flush the old interception before checking that it cannot replace the
  // freshly opened report or restore the old selection.
  await page.waitForNetworkIdle();
  assert.equal(await digestRows(page), 50);
  assert.equal(await page.$(".digest-place tr.is-selected"), null, "the old read restores no selection");
  await other.close();

  // 12. Last, after every other step: a Query editor settings switch saves
  // through /api/settings/editor (the real store), stays on across a reload,
  // and a second toggle puts it back off. The reload drops the state the
  // earlier steps built (the Workload read of the mocked 8.4.3), so this
  // runs once nothing else needs it.
  const editorWrite = (on) => page.waitForResponse((r) =>
    r.url().includes("/api/settings/editor") && (r.request().postData() || "").includes(`"soft_wrap":${on}`));
  const wrapSettled = (on) => page.waitForFunction((expected) => {
    const row = [...document.querySelectorAll(".settings-page .settings-editor-group .session-toggle")]
      .find((e) => e.textContent.trim() === "Wrap long lines");
    return !!row && row.querySelector("input").checked === expected;
  }, {}, on);
  const wrapToggle = () => page.locator('.settings-page .settings-editor-group .session-toggle ::-p-text(Wrap long lines)').click();
  await page.keyboard.down(MOD); await page.keyboard.press("k"); await page.keyboard.up(MOD);
  await page.waitForSelector("dialog.command-palette[open]");
  await page.type('input[aria-label="Search commands"]', "Query editor settings");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".settings-page");
  assert.equal(await text(".settings-panel-title"), "Query editor");
  await page.waitForSelector(".settings-page .settings-editor-group");
  let saved = editorWrite(true);
  await wrapToggle();
  await saved;
  await wrapSettled(true);
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state !== "loading");
  await page.keyboard.down(MOD); await page.keyboard.press("k"); await page.keyboard.up(MOD);
  await page.waitForSelector("dialog.command-palette[open]");
  await page.type('input[aria-label="Search commands"]', "Query editor settings");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".settings-page");
  await page.waitForSelector(".settings-page .settings-editor-group");
  await wrapSettled(true);
  saved = editorWrite(false);
  await wrapToggle();
  await saved;
  await wrapSettled(false);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));

  assert.deepEqual(errors, []);
  console.log("Navigation checks passed. " + directory);
} finally {
  if (browser) await browser.close();
  if (server.exitCode === null) {
    server.kill("SIGINT");
    await once(server, "exit");
  }
}
