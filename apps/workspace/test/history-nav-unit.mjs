// Execute the shipped callback bodies without sockets. This follows
// review-read-hooks.mjs; history-nav.mjs owns React/DOM integration.
import assert from "node:assert/strict";
import { test } from "node:test";
import fs from "node:fs";
import vm from "node:vm";
import ts from "typescript";

const source = (file) => ts.createSourceFile(file,
  fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
function find(root, predicate) {
  if (predicate(root)) return root;
  return ts.forEachChild(root, (node) => find(node, predicate));
}
const main = source("main.tsx"), schema = source("SchemaBrowser.tsx");
const named = (root, name) => find(root, (n) => ts.isFunctionDeclaration(n) && n.name?.text === name);
const variable = (root, name) => find(root, (n) => ts.isVariableDeclaration(n) && n.name.getText() === name);
const effect = (root, text) => find(root, (n) => ts.isCallExpression(n) && n.expression.getText() === "useEffect" && n.arguments[0].getText().includes(text)).arguments[0].getText();
function run(text, context) {
  return vm.runInNewContext(ts.transpileModule(text, { compilerOptions: {
    target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None, jsx: ts.JsxEmit.React,
  } }).outputText, context);
}
const plain = (value) => JSON.parse(JSON.stringify(value));
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const flush = () => new Promise(setImmediate);

function history() {
  let actualQuery = { tabId: "q1", reveal: null }, requestedQuery, pendingMember = null;
  const ctx = {
    ready: true, mode: "server", serverViewNow: "health", navKey: "A", navStop: 0,
    // Topology's tab (a history stop, "Topology · Cluster"): none outside Topology.
    topologyTabNav: null, topologyNavigation: undefined, topologyShown: { tab: null, n: 0, connection: "" },
    activeId: "p1", beforeId: "p1", afterId: "p2", plans: [{ id: "p1" }, { id: "p2" }],
    pendingObjectLink: { current: null }, pendingServerView: { current: null }, observedNav: { current: "" }, traversing: { current: null },
    nextNavStop: { current: 0 }, navHistory: { current: { entries: [], index: -1 } },
    navStateRef: { current: { key: "A", name: "A" } }, connectedRequest: { current: { host: "A" } },
    navEntryLabel: (mode, view, tab) => ({ label: `${mode}:${view || ""}${tab ? `:${tab}` : ""}`, icon: "query" }),
    // Topology's Cluster tab member: memberOf("cluster") (clusterMemberId: the
    // chosen member while it is in the topology in use, else its active member)
    // and the stop's copy of it (topologyMemberNav, "" off the Cluster tab).
    // chooseMember is a state update: it applies on a later render (applyMember).
    // requestTopologyTab asks the place for a tab; the tab on screen is the
    // place's acknowledgement (topologyShown), one render later (ackTab).
    // Saved connections (profiles): a Cluster stop's label prefers their name.
    topologyMemberNav: "", clusterMemberId: "", chosenMember: "", groupActive: null, memberChoices: [], profiles: [],
    clusterRestore: { current: "" }, topologyCardFocus: { current: "" }, setTopologyFocusCard() {},
    chooseMember: (place, id) => { ctx.memberChoices.push([place, id]); if (place === "cluster") pendingMember = id; },
    requestTopologyTab: (tab) => { ctx.topologyNavigation = { tab, n: (ctx.topologyNavigation?.n || 0) + 1 }; },
    connectionLabel: (c) => c.host, placeOf: (mode) => mode,
    labState: { tab_id: "q1" }, labRef: { current: { navigationSelection: () => actualQuery } },
    setNavStop: (value) => { ctx.navStop = value; }, setNavRevision() {},
    setLinkBack: (value) => { ctx.linkBack = value; }, setNotice: (value) => { ctx.notice = value; }, setAuditFocus() {},
    setMode: (mode) => { ctx.mode = mode; ctx.serverViewNow = null; },
    go: (mode) => { ctx.mode = mode; ctx.serverViewNow = null; },
    setServerNavigation: (update) => { ctx.requestedView = update({ n: 0 }).view; },
    setActiveId: (id) => { ctx.activeId = id; }, setBeforeId: (id) => { ctx.beforeId = id; }, setAfterId: (id) => { ctx.afterId = id; },
    withLab: (callback) => callback({ restoreNavigation(selection) { requestedQuery = plain(selection); return selection; } }),
  };
  for (const name of ["navSelection", "linkOrigin", "finishLink", "applyNavEntry", "navMove"])
    ctx[name] = run(`(${named(main, name).getText()})`, ctx);
  // What the shell derives on each render from its state (main.tsx memberOf,
  // topologyTabNav, topologyMemberNav).
  const derive = () => {
    const group = ctx.groupActive;
    ctx.clusterMemberId = !group ? ""
      : group.members.some((m) => m.profile_id === ctx.chosenMember) ? ctx.chosenMember : group.active_member_profile_id;
    ctx.topologyTabNav = ctx.mode === "topology" ? ctx.topologyShown.tab : null;
    ctx.topologyMemberNav = ctx.topologyTabNav === "cluster" ? ctx.clusterMemberId : "";
  };
  const recordEffect = run(`(${effect(main, "h.entries.push")})`, ctx);
  const record = () => { derive(); recordEffect(); };
  const applyMember = () => { if (pendingMember !== null) { ctx.chosenMember = pendingMember; pendingMember = null; } };
  // The place answers the last tab request with that tab, or with *instead*
  // when this topology does not have it.
  const ackTab = (instead) => {
    const asked = ctx.topologyNavigation;
    if (asked) ctx.topologyShown = { tab: instead === undefined ? asked.tab : instead, n: asked.n, connection: ctx.navKey };
  };
  const go = (mode, connection = ctx.navKey, tabId = actualQuery.tabId) => {
    ctx.mode = mode; ctx.serverViewNow = mode === "server" ? "health" : null;
    ctx.navKey = connection; ctx.navStateRef.current = { key: connection, name: connection };
    ctx.connectedRequest.current = { host: connection };
    actualQuery = { tabId, reveal: null }; record();
  };
  // A person's own navigation to a Topology tab (and, on Cluster, a member:
  // the Server: control, a map card or a routed zoom), settled.
  const topology = (tab, member = "", connection = ctx.navKey) => {
    ctx.mode = "topology"; ctx.serverViewNow = null; ctx.navKey = connection;
    ctx.navStateRef.current = { key: connection, name: connection };
    ctx.connectedRequest.current = { host: connection };
    if (member) ctx.chosenMember = member;
    ctx.topologyShown = { tab, n: ctx.topologyNavigation?.n || 0, connection }; record();
  };
  const settle = () => {
    if (requestedQuery) { actualQuery = requestedQuery; requestedQuery = null; }
    if (ctx.requestedView) { ctx.serverViewNow = ctx.requestedView; ctx.requestedView = null; }
    applyMember();
    if (ctx.mode === "topology") ackTab();
    record(); record();
  };
  return { ctx, record, go, topology, settle, applyMember, ackTab, query: () => actualQuery };
}

test("cross-connection traversal retains Forward after restoration and repeated effects", () => {
  const h = history();
  h.go("server", "A"); h.go("query", "A"); h.go("query", "B"); h.go("server", "B");
  const entries = h.ctx.navHistory.current.entries.slice();
  h.ctx.navMove(-1); h.settle();
  h.ctx.navMove(-1); h.settle();
  assert.match(h.ctx.notice, /was open on A/);
  assert.equal(h.ctx.navKey, "B");
  assert.deepEqual(h.ctx.navHistory.current.entries, entries);
  assert.equal(h.ctx.navHistory.current.index, 1);
  h.ctx.navMove(1); h.settle(); h.ctx.navMove(1); h.settle();
  assert.equal(h.ctx.mode, "server");
  assert.equal(h.ctx.navHistory.current.index, 3);
});

test("same-place cross-links record tab identities and the chip restores its captured origin", () => {
  const h = history();
  h.go("server"); h.go("query", "A", "q1");
  const origin = h.ctx.linkOrigin();
  h.ctx.finishLink(origin); h.go("query", "A", "q2");
  assert.equal(h.ctx.navHistory.current.entries.length, 3);
  assert.equal(h.ctx.navHistory.current.entries[2].selection.query.tabId, "q2");
  h.go("query", "A", "q3"); // the visible chip still refers to q1
  const chip = find(main, (n) => ts.isJsxAttribute(n) && n.name.text === "onClick" && n.getText().includes("applyNavEntry(linkBack"));
  run(`(${chip.initializer.expression.getText()})()`, h.ctx);
  h.record(); // q3 is still active until the child reports q1
  assert.equal(h.ctx.navHistory.current.index, 1);
  assert.equal(h.ctx.navHistory.current.entries.length, 4);
  h.settle();
  assert.equal(h.query().tabId, "q1");
  h.ctx.navMove(1); h.settle();
  assert.equal(h.query().tabId, "q2");
  assert.equal(h.ctx.navHistory.current.entries.length, 4);
});

test("a cross-link without a document change is still a stop and new navigation truncates Forward", () => {
  const h = history(); h.go("query");
  h.ctx.finishLink(h.ctx.linkOrigin()); h.record();
  assert.equal(h.ctx.navHistory.current.entries.length, 2);
  h.ctx.navMove(-1); h.settle(); h.go("server");
  assert.equal(h.ctx.navHistory.current.entries.length, 2);
  assert.equal(h.ctx.navHistory.current.entries[1].mode, "server");
});

test("palette results are hidden during another connection's debounce and late replies cannot win", async () => {
  const tasks = [], pending = [], opened = [];
  let state;
  const ctx = {
    AbortController, paletteSearchRef: { current: { key: "A", text: "race", open: true } },
    connectedRequest: { current: { host: "A" } },
    window: { setTimeout: (fn) => { tasks.push(fn); return tasks.length; }, clearTimeout() {} },
    searchObjects: (connection, text, signal) => { const task = deferred(); pending.push({ ...task, connection, signal }); return task.promise; },
    setObjectSearch: (value) => { state = typeof value === "function" ? value(state) : value; },
    message: (error) => error.message,
    OBJECT_ICONS: { procedure: "query" }, OBJECT_GROUP_LABELS: { procedure: "Procedure" },
    openObject: (...args) => opened.push(args),
  };
  const search = run(`(navKey, paletteQuery, commandPaletteOpen, paletteConnected) => (${effect(main, "searchObjects(")})()`, ctx);
  const commands = run(`(navKey, paletteQuery, objectSearch, objectSearchHere) => {
    const objectCatalog = {catalog: null}, paletteConnected = true;
    return (${variable(main, "objectCommands").initializer.arguments[0].getText()})();
  }`, ctx);
  const start = (key) => {
    ctx.paletteSearchRef.current = { key, text: "race", open: true }; ctx.connectedRequest.current = { host: key };
    const cleanup = search(key, "race", true, true); tasks.shift()(); return cleanup;
  };
  const result = (name) => ({ objects: [{ kind: "procedure", schema: "shop", name }], truncated: false });
  let cleanup = start("A"); pending[0].resolve(result("race_A")); await flush();
  assert.equal(commands("A", "race", state, true).length, 1);
  assert.equal(commands("B", "race", state, false).length, 0, "B render suppresses A before its effect or debounce");
  cleanup(); cleanup = start("A"); // old A remains pending
  cleanup(); cleanup = start("B");
  cleanup(); cleanup = start("A");
  pending[3].resolve(result("race_current")); await flush();
  pending[1].resolve(result("race_old_A")); pending[2].reject(Error("late_B_error")); await flush();
  assert.deepEqual(plain(state.matches), result("race_current").objects);
  assert.equal(state.error, "");
  cleanup();
});

test("palette selection rechecks identity before navigation and after a lazy editor mount", () => {
  const calls = [], waiting = [];
  const ctx = {
    pendingObjectLink: { current: null }, setNavRevision() {},
    navStateRef: { current: { key: "B" } }, linkOrigin: () => ({}), go: () => calls.push("go"),
    withLab: (fn) => waiting.push(fn), finishLink: () => calls.push("chip"), showCreateSql: () => "SHOW CREATE PROCEDURE shop.race",
  };
  const open = run(`(${named(main, "openObject").getText()})`, ctx);
  const object = { kind: "procedure", schema: "shop", name: "race" };
  open(object, "A"); assert.deepEqual(calls, []); assert.equal(waiting.length, 0);
  ctx.navStateRef.current.key = "A"; open(object, "A");
  ctx.navStateRef.current.key = "B";
  waiting.shift()({ openSql: () => calls.push("sql") });
  assert.deepEqual(calls, ["go"], "an editor loaded later cannot open another connection's object");
});

test("expanded groups read the new connection once and discard cancelled success and failure", async () => {
  const pending = [];
  const ctx = {
    enabled: true, visible: true, key: "A", catalog: { catalog: { schemas: [{ name: "shop" }] } },
    open: new Set(["s:shop", "s:shop/routines"]), groups: {}, OBJECT_GROUPS: [["routines"]],
    groupsKey: (key, schema, group) => `${key}/${schema}/${group}`,
    groupRequests: { current: new Map() }, connectionRef: { current: { host: "A" } },
    AbortController, connectionKey: (c) => c.host,
    setGroups: (fn) => { ctx.groups = fn(ctx.groups); },
    api: (_path, body, signal) => { const task = deferred(); pending.push({ ...task, body, signal }); return task.promise; },
  };
  const loader = run(`(key) => (${named(schema, "loadGroup").getText()})`, ctx);
  ctx.loadGroupRef = { current: loader("A") };
  const loadExpanded = run(`(${effect(schema, "loadGroupRef.current")})`, ctx);
  loadExpanded(); loadExpanded(); assert.equal(pending.length, 1);
  ctx.key = "B"; ctx.connectionRef.current = { host: "B" }; ctx.loadGroupRef.current = loader("B");
  loadExpanded(); loadExpanded(); assert.equal(pending.length, 2);
  assert.equal(pending[1].body.connection.host, "B");
  pending[1].resolve({ objects: [{ name: "B_proc" }] });
  pending[0].resolve({ objects: [{ name: "A_proc" }] }); await flush();
  assert.equal(ctx.groups["B/shop/routines"].data.objects[0].name, "B_proc");
  assert.equal(ctx.groups["A/shop/routines"].data, null, "late A data is not accepted even before cleanup");
  // Cancellation also protects A -> B -> A, where identity alone would pass.
  ctx.key = "A"; ctx.connectionRef.current = { host: "A" }; ctx.loadGroupRef.current = loader("A");
  delete ctx.groups["A/shop/routines"]; loadExpanded();
  ctx.groupRequests.current.get("A/shop/routines").abort();
  pending[2].reject(Error("cancelled group")); await flush();
  assert.equal(ctx.groups["A/shop/routines"].error, "");
});

test("reveal targets the full name past page 200, reports absence and ignores another connection", () => {
  const ctx = {
    key: "A", visible: true, enabled: true, revealId: "target", revealDone: { current: "" },
    reveal: { connection: "A", schema: "shop", table: "table_201", n: 1 },
    open: new Set(), filter: "", nodes: [], tables: {},
    catalog: { loading: false, catalog: { schemas: [{ name: "shop" }] } },
    tablesKey: (key, schema, prefix) => `${key}/${schema}/${prefix}`,
    setFilter: (value) => { ctx.filter = value; }, setOpen: (fn) => { ctx.open = fn(ctx.open); },
    setRevealError: (value) => { ctx.error = value; }, moveTo: (id) => { ctx.focus = id; },
  };
  const start = run(`(${effect(schema, "setFilter(reveal.table")})`, ctx);
  const finish = run(`(${effect(schema, "const wanted = reveal.table")})`, ctx);
  start(); assert.equal(ctx.filter, "table_201");
  ctx.tables["A/shop/table_201"] = { loading: false, error: "", data: { tables: [{ name: "table_201" }], truncated: false } };
  ctx.nodes = [{ id: "target-row", kind: "table", schema: "shop", table: "table_201" }];
  finish(); assert.equal(ctx.focus, "target-row");
  ctx.revealId = "missing"; ctx.reveal = { ...ctx.reveal, table: "missing", n: 2 }; ctx.nodes = [];
  start(); ctx.tables["A/shop/missing"] = { loading: false, error: "", data: { tables: [], truncated: false } };
  finish(); assert.match(ctx.error.message, /no longer visible/);
  ctx.key = "B"; ctx.filter = "B_filter"; ctx.revealDone.current = "";
  start(); finish(); assert.equal(ctx.filter, "B_filter");
});


test("editor history restores only existing tab IDs and never reveals another connection's object", () => {
  const editor = source("QueryLab.tsx");
  const property = find(editor, (n) => ts.isPropertyAssignment(n) && n.name.getText() === "restoreNavigation");
  const tabConnections = { q1: { host: "B" }, q2: { host: "B" } };
  const ctx = {
    tabs: [{ id: "q1" }, { id: "q2" }], tabId: "q1", connection: { host: "B" }, narrow: false,
    // Supply each tab's resolved connection without mounting the editor's refs.
    currentTabConnection: (id) => tabConnections[id] || ctx.connection,
    connectionKey: (c) => c.host, browserRevealSerial: { current: 0 },
    setTabId: (id) => { ctx.selected = id; },
    setBrowserReveal: (value) => { ctx.reveal = value; },
    setSheet: (value) => { ctx.sheet = value; }, setLayout: (fn) => { ctx.layout = fn({ browser: false }); },
  };
  const restore = run(`(${property.initializer.getText()})`, ctx);
  let restored = restore({ tabId: "q2", reveal: { connection: "A", schema: "shop", table: "orders" } });
  assert.equal(ctx.selected, "q2"); assert.equal(ctx.reveal, null); assert.equal(restored.reveal, null);
  restored = restore({ tabId: "closed", reveal: { connection: "B", schema: "shop", table: "orders" } });
  assert.equal(ctx.selected, "q1", "a closed tab is not recreated or run");
  assert.equal(ctx.reveal.table, "orders"); assert.equal(ctx.layout.browser, true);
  const first = ctx.reveal.n;
  restore({ tabId: "q1", reveal: null });
  restore(restored); assert.equal(ctx.reveal.n, first + 1, "a repeated target after clearing still makes a fresh reveal request");
  tabConnections.q2 = { host: "A" };
  restored = restore({ tabId: "q2", reveal: { connection: "B", schema: "shop", table: "orders" } });
  assert.equal(ctx.selected, "q2");
  assert.equal(ctx.reveal, null, "a reveal matching the workspace still cannot reveal another connection's object in this tab");
  assert.equal(restored.reveal, null);
});

test("a lazy object destination records only its settled tab and connection switches cancel the wait", () => {
  const h = history(); h.go("server");
  const origin = h.ctx.linkOrigin();
  h.ctx.pendingObjectLink.current = { connection: "A" };
  h.go("query", "A", "q1");
  assert.equal(h.ctx.navHistory.current.entries.length, 1, "loading the editor is not a history stop");
  h.ctx.pendingObjectLink.current = null;
  h.ctx.finishLink(origin); h.go("query", "A", "q2");
  assert.equal(h.ctx.navHistory.current.entries.length, 2);
  assert.equal(h.ctx.navHistory.current.entries[1].selection.query.tabId, "q2");
  h.ctx.pendingObjectLink.current = { connection: "A" };
  h.go("query", "B", "q2");
  assert.equal(h.ctx.pendingObjectLink.current, null);
  assert.equal(h.ctx.navHistory.current.entries.at(-1).connection, "B");
});

const members = (...ids) => ({ members: ids.map((id) => ({ profile_id: id, profile_name: `Member ${id}` })), active_member_profile_id: ids[0] });
const stops = (h) => h.ctx.navHistory.current.entries.map((e) => [e.mode, e.tab, e.member, e.connection]);
// The member applyNavEntry asked the restore effect to read, consumed as the
// effect consumes it ("" when nothing is to be read).
const restored = (h) => { const id = h.ctx.clusterRestore.current; h.ctx.clusterRestore.current = ""; return id; };

test("Back and Forward restore each Cluster stop's member through queued updates and repeated effects", () => {
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.topology("map"); h.topology("cluster", "mA"); h.topology("map"); h.topology("cluster", "mB");
  const recorded = stops(h);
  assert.deepEqual(recorded.map(([, tab, member]) => [tab, member]), [["map", ""], ["cluster", "mA"], ["map", ""], ["cluster", "mB"]]);
  // Back to Map: nothing is recorded while Topology has not answered.
  h.ctx.navMove(-1); h.record(); h.record();
  assert.equal(h.ctx.topologyTabNav, "cluster", "the tab on screen changes with the place's answer only");
  assert.deepEqual(stops(h), recorded);
  h.settle();
  assert.equal(h.ctx.topologyTabNav, "map");
  assert.equal(restored(h), "", "a Map stop reads no member");
  // Back to the first Cluster stop. The tab's answer lands before the member
  // update, and the recording effect runs at every step in between.
  h.ctx.navMove(-1); h.record();
  assert.equal(restored(h), "mA", "the restored member is read once its request is current");
  h.ackTab(); h.record(); h.record();
  assert.equal(h.ctx.topologyMemberNav, "mB", "the answer came first");
  assert.deepEqual(stops(h), recorded, "the other member's Cluster tab is not a stop");
  h.applyMember(); h.record(); h.record();
  assert.equal(h.ctx.topologyMemberNav, "mA", "the earlier Cluster stop shows its own member");
  assert.equal(h.ctx.navHistory.current.index, 1);
  assert.deepEqual(stops(h), recorded, "the traversal neither appends a stop nor drops Forward");
  // Forward twice; on the Cluster stop the member applies before the answer.
  h.ctx.navMove(1); h.settle();
  assert.equal(restored(h), "");
  h.ctx.navMove(1); h.applyMember(); h.record(); h.ackTab(); h.record(); h.record();
  assert.equal(restored(h), "mB");
  assert.equal(h.ctx.topologyMemberNav, "mB", "Forward returns to the later member");
  assert.equal(h.ctx.navHistory.current.index, 3);
  assert.deepEqual(stops(h), recorded);
  h.ctx.navMove(1); h.settle();
  assert.equal(h.ctx.navHistory.current.index, 3, "nothing after the last stop");
  assert.equal(h.ctx.notice, undefined);
  // The traversal ended: the next navigation of one's own is a stop again.
  h.ctx.navMove(-1); h.settle(); h.ctx.navMove(-1); h.settle(); h.topology("map");
  assert.deepEqual(stops(h).map(([, tab, member]) => [tab, member]), [["map", ""], ["cluster", "mA"], ["map", ""]]);
});

test("adjacent Cluster stops of two members (a routed zoom) survive repeated Back and Forward", () => {
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.topology("cluster", "mA"); h.topology("cluster", "mB");
  const recorded = stops(h);
  assert.deepEqual(recorded.map(([, tab, member]) => [tab, member]), [["cluster", "mA"], ["cluster", "mB"]], "the member is part of the stop");
  for (let round = 0; round < 2; round++) {
    h.ctx.navMove(-1); h.record(); h.record();
    assert.equal(restored(h), "mA", `round ${round}: Back reads the earlier member`);
    assert.deepEqual(stops(h), recorded, `round ${round}: nothing recorded before the answer`);
    h.ackTab(); h.record(); h.applyMember(); h.record(); h.record();
    assert.equal(h.ctx.topologyMemberNav, "mA");
    assert.equal(h.ctx.navHistory.current.index, 0);
    h.ctx.navMove(1); h.applyMember(); h.record(); h.ackTab(); h.record(); h.record();
    assert.equal(restored(h), "mB", `round ${round}: Forward reads the later member`);
    assert.equal(h.ctx.topologyMemberNav, "mB");
    assert.equal(h.ctx.navHistory.current.index, 1);
    assert.deepEqual(stops(h), recorded, `round ${round}: both stops remain`);
  }
  assert.deepEqual(h.ctx.memberChoices, [["cluster", "mA"], ["cluster", "mB"], ["cluster", "mA"], ["cluster", "mB"]]);
});

test("a Cluster stop whose member left the topology keeps the current member, says so and reads nothing", () => {
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.topology("cluster", "mA"); h.topology("map"); h.topology("cluster", "mB");
  const recorded = stops(h);
  h.ctx.groupActive = members("mB", "mC"); h.record(); h.record();
  assert.deepEqual(stops(h), recorded, "the same member after a topology change is not a stop");
  h.ctx.navMove(-2); h.record(); h.ackTab(); h.record(); h.settle();
  assert.deepEqual(h.ctx.memberChoices, [], "nothing is switched");
  assert.equal(restored(h), "", "nothing is read");
  assert.equal(h.ctx.topologyMemberNav, "mB", "the member in use is kept");
  assert.match(h.ctx.notice, /no longer in this topology/);
  assert.match(h.ctx.notice, /Nothing was switched/);
  assert.equal(h.ctx.navHistory.current.index, 0);
  assert.deepEqual(stops(h), recorded, "keeping the member records no stop and keeps Forward");
  // Forward to the stop of the member in use: nothing to restore or read.
  h.ctx.notice = undefined;
  h.ctx.navMove(1); h.settle(); h.ctx.navMove(1); h.settle();
  assert.equal(restored(h), "");
  assert.equal(h.ctx.navHistory.current.index, 2);
  assert.equal(h.ctx.notice, undefined);
  // A member that leaves while its restore is queued never holds the traversal.
  h.ctx.groupActive = members("mA", "mB"); h.topology("cluster", "mA");
  const again = stops(h);
  h.ctx.navMove(-1); h.record();
  assert.equal(restored(h), "mB");
  h.ctx.groupActive = members("mA"); h.ackTab(); h.record(); h.applyMember(); h.record(); h.record();
  assert.equal(h.ctx.topologyMemberNav, "mA", "the removed member falls back to the active one");
  assert.deepEqual(stops(h), again, "the traversal ended without a stop");
  h.topology("map");
  assert.equal(stops(h).length, again.length, "a later navigation of one's own records (truncating Forward)");
  assert.deepEqual(stops(h).at(-1).slice(0, 2), ["topology", "map"]);
});

test("a Cluster stop of another topology switches nothing, reads nothing and keeps Forward", () => {
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.topology("cluster", "mA", "T1"); h.topology("cluster", "mB", "T1");
  // Opening another topology replaces the group and its member choices.
  h.ctx.groupActive = members("mX", "mY"); h.ctx.chosenMember = "";
  h.topology("map", "", "T2");
  const recorded = stops(h);
  assert.deepEqual(recorded.map(([, tab, member, connection]) => [tab, member, connection]),
    [["cluster", "mA", "T1"], ["cluster", "mB", "T1"], ["map", "", "T2"]]);
  h.ctx.navMove(-1); h.record(); h.record(); h.ackTab(); h.record(); h.settle();
  assert.match(h.ctx.notice, /was open on T1; this window is on T2/);
  assert.deepEqual(h.ctx.memberChoices, [], "no member of either topology is chosen");
  assert.equal(restored(h), "", "nothing is read");
  assert.equal(h.ctx.navKey, "T2");
  assert.equal(h.ctx.topologyMemberNav, "mX", "the Cluster tab reads the topology in use");
  assert.equal(h.ctx.navHistory.current.index, 1);
  assert.deepEqual(stops(h), recorded);
  h.ctx.navMove(1); h.settle();
  assert.equal(h.ctx.navHistory.current.index, 2);
  assert.deepEqual(stops(h), recorded);
});

test("a single server's Topology stop restores no member and asks for no read", () => {
  const h = history();
  h.go("server"); h.topology(null); h.go("server");
  const recorded = stops(h);
  assert.deepEqual(recorded.map(([mode, tab, member]) => [mode, tab, member]), [["server", null, ""], ["topology", null, ""], ["server", null, ""]]);
  h.ctx.navMove(-1); h.record(); h.settle();
  assert.equal(h.ctx.mode, "topology");
  assert.equal(h.ctx.topologyNavigation, undefined, "no tab is asked for");
  assert.deepEqual(h.ctx.memberChoices, []);
  assert.equal(restored(h), "");
  assert.equal(h.ctx.navHistory.current.index, 1);
  assert.deepEqual(stops(h), recorded);
  h.ctx.navMove(1); h.settle();
  assert.equal(h.ctx.navHistory.current.index, 2);
  assert.deepEqual(stops(h), recorded);
  assert.equal(h.ctx.notice, undefined);
});

test("Recent lists Topology Cluster and Topology Map as two destinations and names each Cluster stop's member", () => {
  const h = history(); h.ctx.groupActive = members("mA");
  h.go("server"); h.topology("map"); h.topology("cluster", "mA"); h.go("server");
  const memo = variable(main, "recentCommands").initializer.arguments[0].getText();
  h.ctx.applyNavEntryRef = { current() {} };
  const labels = run(`(${memo})`, h.ctx)().map((c) => c.label);
  assert.ok(labels.includes("topology::map") && labels.includes("topology::cluster · Member mA"), labels.join(","));
  h.topology("cluster", "mA"); h.ctx.groupActive = members("mA", "mB"); h.topology("map"); h.topology("cluster", "mB");
  const second = run(`(${memo})`, h.ctx)().map((c) => c.label);
  assert.ok(second.includes("topology::cluster · Member mA"), `the other member is its own stop, named: ${second}`);
  assert.ok(!second.includes("topology::cluster · Member mB"), "the current stop is not repeated");
  assert.equal(h.ctx.navHistory.current.entries.at(-1).label, "topology::cluster · Member mB", "the Back chip and notices read the same label");
});

test("a Cluster stop whose member has no saved name keeps the tab's label", () => {
  const h = history(); h.ctx.groupActive = { members: [{ profile_id: "mA" }], active_member_profile_id: "mA" };
  h.topology("map"); h.topology("cluster", "mA");
  assert.deepEqual(h.ctx.navHistory.current.entries.map((e) => e.label), ["topology::map", "topology::cluster"]);
});

test("a Cluster stop is named by its member's saved connection, renamed since the topology was read", () => {
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.ctx.profiles = [{ id: "mA", name: "East primary" }];
  h.topology("map"); h.topology("cluster", "mA"); h.topology("cluster", "mB");
  assert.deepEqual(h.ctx.navHistory.current.entries.map((e) => e.label),
    ["topology::map", "topology::cluster · East primary", "topology::cluster · Member mB"]);
});

test("a new or reopened workspace clears its history and drops a Cluster member restore", () => {
  for (const name of ["resetWorkspace", "applySession"]) {
    const body = named(main, name).body.getText();
    assert.match(body, /\bclearNavigation\(\);/, `${name} starts its history over through clearNavigation`);
    assert.doesNotMatch(body, /navHistory\.current\s*=/, `${name} keeps no history reset of its own`);
  }
  const h = history(); h.ctx.groupActive = members("mA", "mB");
  h.topology("cluster", "mA"); h.topology("cluster", "mB");
  const controller = new AbortController(), restoring = [];
  // Back to mA was asked while the tab was busy: the restore waits, and a read
  // of it is on its way.
  h.ctx.clusterRestore.current = "mA";
  h.ctx.clusterRestoreRead = { current: { key: "A", controller } };
  h.ctx.setClusterRestoring = (value) => restoring.push(value);
  h.ctx.stopClusterRestore = run(`(${variable(main, "stopClusterRestore").initializer.arguments[0].getText()})`, h.ctx);
  run(`(${named(main, "clearNavigation").getText()})`, h.ctx)();
  assert.equal(h.ctx.clusterRestore.current, "", "the waiting restore is dropped");
  assert.equal(controller.signal.aborted, true, "the restore's read is stopped");
  assert.equal(h.ctx.clusterRestoreRead.current, null);
  assert.deepEqual(restoring, [""], "the busy line goes away");
  assert.deepEqual(plain(h.ctx.navHistory.current), { entries: [], index: -1 });
  assert.equal(h.ctx.traversing.current, null);
  assert.equal(h.ctx.observedNav.current, "");
});

test("a Cluster restore waits while the tab is hidden, reads once it is back and drops for another member", async () => {
  const body = effect(main, "const member = clusterRestore.current");
  const reads = [];
  const ctx = {
    clusterRestore: { current: "mA" }, clusterRestoreRead: { current: null }, clusterReport: null,
    clusterKey: "A|mA", clusterMemberId: "mA", labBusy: true, clusterShown: true, groupActive: members("mA", "mB"),
    clusterRequest: { host: "mA" }, clusterRequestRef: { current: { host: "mA" } }, resetKeyRef: { current: 0 },
    connectionKey: (c) => `A|${c.host}`, connectionLabel: (c) => c.host,
    nextGeneration: () => 1, latestGeneration: () => 1, setClusterRestoring() {}, stopClusterRestore() {},
    sharedRead: (key) => { reads.push(key); return Promise.resolve({}); },
    readCluster() {}, shareCluster() {}, failCluster() {}, AbortController,
  };
  const restore = run(`(${body})`, ctx);
  restore();
  assert.deepEqual(reads, [], "busy: the read waits");
  // The window leaves the Cluster tab before the busy work ends.
  ctx.clusterShown = false; restore(); ctx.labBusy = false; restore();
  assert.deepEqual(reads, [], "a hidden tab is never read for");
  assert.equal(ctx.clusterRestore.current, "mA", "the restore waits for the tab");
  ctx.clusterShown = true; restore();
  assert.deepEqual(reads, ["A|mA"], "back on the tab, the member is read once");
  assert.equal(ctx.clusterRestore.current, "");
  restore();
  assert.deepEqual(reads, ["A|mA"], "never twice");
  await flush();
  // Another member chosen while the tab was hidden: the restore is dropped.
  ctx.clusterRestore.current = "mA"; ctx.clusterShown = false; restore();
  ctx.clusterMemberId = "mB"; ctx.clusterKey = "A|mB"; restore(); ctx.clusterShown = true; restore();
  assert.deepEqual(reads, ["A|mA"]);
  assert.equal(ctx.clusterRestore.current, "");
});

test("the Cluster tab counts as shown only once Topology has settled on it", () => {
  const ctx = { topologyTabNav: "cluster", navKey: "A", topologyShown: { tab: "cluster", n: 1, connection: "A" },
    topologyNavigation: { tab: "cluster", n: 1 } };
  const shown = run(`(() => ${variable(main, "clusterShown").initializer.getText()})`, ctx);
  assert.equal(shown(), true, "settled on Cluster for the connection in use");
  ctx.topologyNavigation = undefined;
  assert.equal(shown(), true, "no tab request since Topology mounted");
  // Map or Cluster actions asked for: the place still reports Cluster until it
  // answers, one render later, and that tab may already be hidden.
  ctx.topologyNavigation = { tab: "actions", n: 2 };
  assert.equal(shown(), false);
  ctx.topologyNavigation = { tab: "cluster", n: 1 }; ctx.topologyShown = { tab: "cluster", n: 1, connection: "B" };
  assert.equal(shown(), false, "another connection's tab");
  ctx.topologyShown = { tab: "cluster", n: 1, connection: "A" }; ctx.topologyTabNav = "map";
  assert.equal(shown(), false);
  ctx.topologyTabNav = null;
  assert.equal(shown(), false, "another place");
});
