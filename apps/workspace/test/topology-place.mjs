// The Topology place: a sidebar place of its own after Workload. On a Group
// connection its tabs (Map, Members, Parameters, Accounts, Plugins) read one
// /api/live/topology section each, only when a tab first comes on screen and
// on Refresh, never on automatic refresh. The four other connection states
// (no connection, unsaved, saved without a group, saved in a group) explain
// and route instead of reading.
// The real workspace server on a temporary store (vault backend, throwaway
// HOME); /api/connect, /api/profiles/* and /api/live/topology are mocked from
// fixtures that follow docs/schemas/topology-group-1.0.json. Other server
// views are refused by the harness. Run after `npm run build`:
// node test/topology-place.mjs
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { webcrypto } from "node:crypto";
import ts from "typescript";
import { open, pause } from "./perf-harness.mjs";
import { chooseConnection, layoutMatrix, openConnectionPicker } from "./chrome-helpers.mjs";
import { connectionAction } from "./connection-helpers.mjs";

// Exercise the owner directly: the sheet's existing guard would otherwise
// conceal a run replacement when callers have different group bindings.
async function checkRollingOwnerSingleFlight() {
  const source = await fs.readFile(new URL("../src/rollingRuns.ts", import.meta.url), "utf8");
  const code = ts.transpileModule(source, { compilerOptions: {
    target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.CommonJS,
  } }).outputText;
  const sent = [], stopped = [];
  const module = { exports: {} };
  class ApiError extends Error {}
  vm.runInNewContext(code, {
    module, exports: module.exports, crypto: webcrypto,
    // Park progress without scheduling timers or opening a connection.
    setTimeout: () => 0,
    require(name) {
      if (name === "react") return {};
      if (name === "./api") return { ApiError };
      if (name === "./kit") return { writeFailure: (error) => ({ message: error.message }) };
      assert.equal(name, "./topologyApi");
      return {
        applyTopologyChange: (...args) => new Promise((resolve) => { sent.push({ args, resolve }); }),
        rollingChangeProgress: () => { throw new Error("Parked polls must not run"); },
        stopTopologyChange: async (...args) => { stopped.push(args); },
      };
    },
  });
  const owner = module.exports;
  const connection = { group_name: "one", profile_id: "a" };
  const report = { group_name: "one", members: [{ profile_id: "a", host: "db1", port: 3306 }] };
  const plan = { members: [], confirmation: { typed_name: null } };
  owner.startRollingRun(connection, report, {}, plan);
  const original = owner.getRollingRun();
  owner.startRollingRun(connection, report, {}, plan);
  owner.startRollingRun({ group_name: "two" }, { ...report, group_name: "two" }, {}, plan);
  owner.startRollingRun(connection, { ...report, members: [{ profile_id: "b", host: "db2", port: 3306 }] }, {}, plan);
  assert.equal(sent.length, 1, "any unfinished run blocks another apply, regardless of binding");
  assert.equal(owner.getRollingRun(), original, "the original progress and connection remain owned");
  await owner.stopRollingRun();
  assert.equal(stopped[0][0], connection, "Stop stays bound to the original connection");
  assert.equal(stopped[0][1], original.progressId);
  sent[0].resolve({ status: "applied" });
  // Drain the VM's cross-realm promise continuation before inspecting it.
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(owner.runTerminal(owner.getRollingRun()), true);
  owner.startRollingRun({ group_name: "two" }, { ...report, group_name: "two" }, {}, plan);
  assert.equal(sent.length, 2, "a terminal run permits a new topology to start");
  sent[1].resolve({ status: "applied" });
  await new Promise((resolve) => setImmediate(resolve));
  owner.clearRollingRun();
  console.log("rolling owner single-flight: passed");
}

await checkRollingOwnerSingleFlight();

const base = {
  port: 3306,
  user: "dba",
  database: "",
  ssl_mode: "PREFERRED",
  ssl_ca: "",
  read_only: false,
  remember_password: true,
  has_saved_password: true,
  secret_backend: "vault",
  secret_backend_label: "myflames encrypted vault",
};
const profiles = [
  { ...base, id: "p-topo-1", name: "db-1", host: "10.0.0.11", type: "production", group: "mf-topo" },
  { ...base, id: "p-topo-2", name: "db-2", host: "10.0.0.12", type: "development", group: "mf-topo" },
  { ...base, id: "p-topo-3", name: "db-3", host: "10.0.0.13", type: "production", group: "mf-topo" },
  { ...base, id: "p-topo-4", name: "db-4", host: "10.0.0.14", type: "development", group: "mf-topo" },
  { ...base, id: "p-solo", name: "solo-db", host: "10.0.0.99", type: "development", group: "" },
  { ...base, id: "p-two-1", name: "two-1", host: "10.0.0.21", type: "development", group: "mf-two" },
  { ...base, id: "p-two-2", name: "two-2", host: "10.0.0.22", type: "development", group: "mf-two" },
];
const memberIds = ["p-topo-1", "p-topo-2", "p-topo-3", "p-topo-4", "p-two-1", "p-two-2"];
const connectCalls = [];
const topologyCalls = [];
const clusterCalls = [];
let topologyDelay = 0;
let connectDelay = 0;
// A per-section delay overrides topologyDelay (a slow Map read beside a fast
// Members one, for the cross-tab busy check).
const topologySectionDelay = {};

function member(over) {
  return {
    profile_id: "", profile_name: "", host: "", port: 3306,
    safety: { type: "production", read_only: false },
    outcome: "read", message: "Read from this member.", elapsed_s: 0.1,
    engine: "mysql", product: "MySQL", version: "8.4.6", version_comment: "MySQL Community Server - GPL",
    server_uuid: null, server_id: null, hostname: null,
    read_only: false, read_only_value: "OFF", super_read_only: false,
    role: "standalone", state: "reachable", lag: null, behind: null, behind_reason: null, channels: [],
    ...over,
  };
}
const members = [
  member({
    profile_id: "p-topo-1", profile_name: "db-1", host: "10.0.0.11", version: "8.4.6",
    role: "primary", state: "ONLINE", super_read_only: false,
    lag: { kind: "gr_applier_queue", value: 0, message: "Transactions waiting in this member's applier queue." },
    behind: { kind: "mysql_gtid_transactions", value: 0, message: "Transactions in the primary or source sample absent from this member sample." },
  }),
  member({
    profile_id: "p-topo-2", profile_name: "db-2", host: "10.0.0.12", version: "8.4.4",
    role: "secondary", state: "ONLINE", super_read_only: true, read_only: true, read_only_value: "ON",
    lag: { kind: "gr_applier_queue", value: 3, message: "Transactions waiting in this member's applier queue." },
    behind: { kind: "mysql_gtid_transactions", value: 1204, message: "Transactions in the primary or source sample absent from this member sample." },
  }),
  member({
    profile_id: "p-topo-3", profile_name: "db-3", host: "10.0.0.13",
    outcome: "failed", message: "Access denied for user 'dba'@'10.0.0.13'.",
    engine: null, product: null, version: null, version_comment: null,
    read_only: null, read_only_value: null, super_read_only: null, role: null, state: null,
  }),
  member({
    profile_id: "p-topo-4", profile_name: "db-4", host: "10.0.0.14",
    outcome: "not_reached", message: "Not read: the time budget did not allow this member to start.",
    engine: null, product: null, version: null, version_comment: null,
    read_only: null, read_only_value: null, super_read_only: null, role: null, state: null,
  }),
];
const summary = { read: 2, failed: 1, not_reached: 1, versions: ["8.4.4", "8.4.6"], text: "2 read, 1 failed, 1 not reached." };

function report(section, extra = {}) {
  return {
    schema_version: "topology-group-1.0", section, group_name: "mf-topo",
    taken_at: "2026-11-21T12:00:00Z", elapsed_s: 0.4,
    effective_safety: { type: "production", read_only: false },
    active_member_profile_id: "p-topo-1", primary_profile_id: "p-topo-1",
    members, summary, ...extra,
  };
}
const notCompared = [
  { profile_id: "p-topo-3", reason: "Access denied for user 'dba'@'10.0.0.13'." },
  { profile_id: "p-topo-4", reason: "Not read: the time budget did not allow this member to start." },
];
const reports = {
  members: report("members"),
  parameters: report("parameters", {
    parameters: {
      rows: [
        { name: "group_replication_group_name", status: "missing", values: { "p-topo-1": "cccccccc-cccc-cccc-cccc-cccccccccccc" }, apply_type: null, dynamic: false },
        { name: "max_connections", status: "different", values: { "p-topo-1": 500, "p-topo-2": 200 }, apply_type: null, dynamic: true },
        { name: "innodb_buffer_pool_size", status: "same", values: { "p-topo-1": 134217728, "p-topo-2": 134217728 }, apply_type: null, dynamic: false },
        { name: "server_id", status: "per_server", values: { "p-topo-1": 11, "p-topo-2": 12 }, apply_type: null, dynamic: false, reason: "Server identity: each member keeps its own value." },
        { name: "audit_log_encryption", status: "missing", values: { "p-topo-1": "[redacted]", "p-topo-2": "[redacted]" }, apply_type: null, dynamic: true, reason: "A value was redacted, truncated or unavailable; it cannot be compared." },
      ],
      compared: ["p-topo-1", "p-topo-2"],
      not_compared: notCompared,
    },
  }),
  accounts: report("accounts", {
    accounts: {
      rows: [
        { account: "'app'@'%'", status: "different", present_on: ["p-topo-1", "p-topo-2"], differences: [
          { profile_id: "p-topo-2", kind: "privileges", detail: "Grants differ: UPDATE on shop.* is missing." },
        ] },
        { account: "'root'@'localhost'", status: "same", present_on: ["p-topo-1", "p-topo-2"], differences: [] },
      ],
      compared: ["p-topo-1", "p-topo-2"],
      not_compared: notCompared,
    },
  }),
  plugins: report("plugins", {
    plugins: {
      rows: [
        { name: "audit_log", kind: "plugin", status: "missing", values: { "p-topo-1": { status: "ACTIVE", version: "1.1" }, "p-topo-2": null } },
        { name: "group_replication", kind: "plugin", status: "different", values: { "p-topo-1": { status: "ACTIVE", version: "1.1.1" }, "p-topo-2": { status: "ACTIVE", version: "1.1.0" } } },
        { name: "clone", kind: "plugin", status: "same", values: { "p-topo-1": { status: "ACTIVE", version: "1.0" }, "p-topo-2": { status: "ACTIVE", version: "1.0" } } },
      ],
      compared: ["p-topo-1", "p-topo-2"],
      not_compared: notCompared,
      notes: [{ profile_id: "p-topo-1", message: "mysql.component lists components installed with INSTALL COMPONENT; components loaded from a manifest file are not listed." }],
    },
  }),
  map: report("map", {
    map: {
      nodes: [
        { id: "p-topo-1", kind: "member", profile_id: "p-topo-1", label: "db-1", host: "10.0.0.11", port: 3306, engine: "mysql", product: "MySQL", version: "8.4.6", role: "primary", state: "ONLINE", outcome: "read", server_uuid: "11111111-1111-1111-1111-111111111111", cluster_id: "gr:cccccccc-cccc-cccc-cccc-cccccccccccc" },
        { id: "p-topo-2", kind: "member", profile_id: "p-topo-2", label: "db-2", host: "10.0.0.12", port: 3306, engine: "mysql", product: "MySQL", version: "8.4.4", role: "secondary", state: "ONLINE", outcome: "read", server_uuid: "22222222-2222-2222-2222-222222222222", cluster_id: "gr:cccccccc-cccc-cccc-cccc-cccccccccccc" },
        { id: "p-topo-3", kind: "member", profile_id: "p-topo-3", label: "db-3", host: "10.0.0.13", port: 3306, engine: null, product: null, version: null, role: null, state: null, outcome: "failed", server_uuid: null, cluster_id: null },
        { id: "p-topo-4", kind: "member", profile_id: "p-topo-4", label: "db-4", host: "10.0.0.14", port: 3306, engine: null, product: null, version: null, role: null, state: null, outcome: "not_reached", server_uuid: null, cluster_id: null },
        { id: "peer:10.0.0.77:3306", kind: "peer", profile_id: null, label: "10.0.0.77:3306", host: "10.0.0.77", port: 3306, server_uuid: null, seen_by: ["p-topo-2"], reason: "Not in this topology" },
      ],
      edges: [
        { from: "p-topo-1", to: "p-topo-2", kind: "replication", evidence: "server_uuid", verified: true, state: "running", label: "Replication" },
        { from: "p-topo-1", to: "peer:10.0.0.77:3306", kind: "replication", evidence: "endpoint", verified: false, state: null, label: "Replication" },
      ],
      clusters: [
        { id: "gr:cccccccc-cccc-cccc-cccc-cccccccccccc", kind: "group_replication", name: "cccccccc-cccc-cccc-cccc-cccccccccccc", members: ["p-topo-1", "p-topo-2"], seen_from: ["p-topo-1", "p-topo-2"] },
      ],
      notes: [{ profile_id: "p-topo-3", message: "Access denied for user 'dba'@'10.0.0.13'." }],
    },
  }),
};

// The rolling change endpoints (docs/schemas/topology-change-plan-1.0.json and
// topology-change-1.0.json), mocked: plan reads, apply writes, stop prevents
// the next member, progress names the member being changed.
const rollingCalls = { plan: [], apply: [], stop: [], progress: [] };
let applyReply = null;
let applyDelay = 0;
let planDelay = 0;
// The failure switches: dropApply aborts the apply request without a reply,
// stopFailures fails that many Stop calls, progressFails fails the progress
// polls, progressReply is the progress snapshot the polls see.
let dropApply = false;
let stopFailures = 0;
let progressFails = false;
let progressReply = { phase: "sending", states: ["sent", "waiting"], status: null,
  profile_id: "p-topo-2", profile_name: "db-2", message: "db-2: sending." };
function rollingMember(over) {
  return {
    profile_id: "", profile_name: "", host: "", port: 3306, identity: null,
    status: "planned", statement: null, before: null, after: null, effect: null,
    caveats: [], privileges: null, config_line: null, reason: null, ...over,
  };
}
const ROLLING_ORDER = "Group Replication and InnoDB Cluster secondaries first, then the primary; ties use saved name order.";
function rollingPlan(membersList) {
  return {
    schema_version: "topology-change-plan-1.0", plan_id: `plan-${rollingCalls.plan.length}`, change_set_id: "cs-1",
    group_name: "mf-topo", name: "max_connections", value: "400", mode: "persist",
    order_rule: ROLLING_ORDER,
    effective_safety: { type: "production", read_only: false },
    confirmation: { required: true, typed_name: "mf-topo" },
    members: membersList,
    expect: {
      group_name: "mf-topo", group_generation: "g1", active_member_profile_id: "p-topo-1",
      active_endpoint: { host: "10.0.0.11", port: 3306, user: "dba", ssl_mode: "PREFERRED", ssl_ca: "", ssh_host: "", ssh_user: "", ssh_port: 22 },
      effective_safety: { type: "production", read_only: false }, members: [],
    },
  };
}
const plannedDb2 = () => rollingMember({
  profile_id: "p-topo-2", profile_name: "db-2", host: "10.0.0.12",
  status: "planned", statement: "SET PERSIST max_connections = 400;",
  before: { global: "200", persisted: null }, after: { global: "400", persisted: "400" },
  effect: { global: "200 to 400" },
});
const plannedDb1 = () => rollingMember({
  profile_id: "p-topo-1", profile_name: "db-1", host: "10.0.0.11",
  status: "planned", statement: "SET PERSIST max_connections = 400;",
  before: { global: "500", persisted: null }, after: { global: "400", persisted: "400" },
  effect: { global: "500 to 400" },
});
const refusedDb1 = () => rollingMember({
  profile_id: "p-topo-1", profile_name: "db-1", host: "10.0.0.11",
  status: "refused", reason: "The live member role is unavailable. Review after it can be read.",
});
// Plan replies in order: first review has a refused member, the rest are clean.
const rollingPlanQueue = [];
const partialResult = () => ({
  schema_version: "topology-change-1.0", plan_id: "plan-2", change_set_id: "cs-1",
  group_name: "mf-topo", name: "max_connections", value: "400", mode: "persist",
  status: "partial", message: "The rolling change stopped. Check each member result before reviewing another change.",
  members: [
    { ...plannedDb2(), status: "applied", message: "The reviewed value was applied.", audit_id: "a-2" },
    { ...plannedDb1(), status: "not_sent", message: "Not sent because this rolling change stopped.", audit_id: "a-1" },
  ],
  audit_ids: ["a-2", "a-1"],
});
const staleResult = () => ({
  schema_version: "topology-change-1.0", plan_id: "plan-3", change_set_id: null,
  group_name: null, name: null, value: null, mode: null,
  status: "stale", message: "The review changed or expired. Review the change again.",
  members: [], audit_ids: [],
});

const h = await open("/api/unused-topology-place", "topology-place", {
  "/api/profiles/list": () => ({ status: 200, body: {
    items: profiles,
    secret_store: { backend: "vault", label: "myflames encrypted vault", available: true },
  } }),
  "/api/connect": (body) => {
    connectCalls.push(body);
    const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
    const grouped = profiles.filter((p) => (p.group || "") === name);
    if (!grouped.length) return { status: 400, body: { error: "No saved connection belongs to this topology." } };
    const active = grouped.find((m) => m.id === body.active_member_profile_id) || grouped[0];
    return { status: 200, body: {
      version: "8.4.6",
      engine: "mysql",
      flavor: "mysql",
      product: "MySQL",
      databases: ["shop"],
      schemas: ["shop"],
      group_connection: {
        group_name: name,
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: active.id,
        primary_profile_id: "p-topo-1",
        members: grouped.map((m) => ({
          profile_id: m.id,
          profile_name: m.name,
          host: m.host,
          port: m.port,
          safety: { type: m.type, read_only: !!m.read_only },
          server_uuid: null,
          role: m.id === "p-topo-1" ? "PRIMARY" : "SECONDARY",
          state: null,
          reachable: body.probe_members === true ? true : null,
        })),
      },
    }, ...(connectDelay ? { delay: connectDelay } : {}) };
  },
  // The Topology place's one endpoint: one bounded read of the whole group
  // per section, on the Group connection (its group name and active member).
  "/api/live/topology": (body) => {
    topologyCalls.push(body);
    assert.ok(["mf-topo", "mf-two"].includes(body.connection.group_name), "topology reads name the group");
    assert.ok(memberIds.includes(body.connection.profile_id), "topology reads name the active member");
    assert.equal(body.connection.password, "", "topology reads never carry a typed password");
    assert.equal(body.connection.group, undefined, "the request never carries the saved group metadata");
    const reply = reports[body.section];
    assert.ok(reply, `unknown topology section ${body.section}`);
    const delay = topologySectionDelay[body.section] ?? topologyDelay;
    return { status: 200, body: reply, ...(delay ? { delay } : {}) };
  },
  // A single server (not a Group connection) shows the cluster view, which
  // reads /api/live/cluster on first show. These fixtures are in no cluster.
  "/api/live/cluster": (body) => {
    clusterCalls.push(body);
    return { status: 200, body: {
      schema_version: "cluster-1.0", engine: "mysql", flavor: "mysql", server_product: "MySQL", server_version: "8.4.6",
      version_comment: "", captured_at: "2026-12-14T12:00:00Z", uptime_s: 100, performance_schema: true,
      available: true, message: null, kind: "none", server: {}, cluster: null, status: "unknown", status_why: "",
      local: null, members: [], galera: null, group_replication: null, metadata: null, routers: [], findings: [],
      summary: { members: 0, ok: 0, watch: 0, problem: 0, unknown: 0 }, statements: [], notes: [],
      connection_group: { name: null, read: [], suggestions: [], join: [] },
    } };
  },
  "/api/profiles/groups/save": (body) => {
    const name = (body.name || "").trim();
    const ids = new Set(body.profile_ids || []);
    for (const p of profiles) {
      if (ids.has(p.id)) p.group = name;
      else if ((p.group || "") === name) p.group = "";
    }
    return { status: 200, body: { group: name, name, profile_ids: [...ids], updated: [...ids], groups: [], profiles } };
  },
  "/api/live/topology/variable/plan": (body) => {
    rollingCalls.plan.push(body);
    assert.equal(body.connection.group_name, "mf-topo", "a rolling plan names the group");
    assert.equal(body.connection.password, undefined, "a rolling plan never carries a password");
    assert.equal(body.name, "max_connections");
    const reply = rollingPlanQueue.length
      ? rollingPlanQueue.shift()
      : rollingPlan([plannedDb2(), plannedDb1()].filter((m) => body.member_ids.includes(m.profile_id)));
    return { status: 200, body: reply, ...(planDelay ? { delay: planDelay } : {}) };
  },
  "/api/live/topology/variable/apply": (body, request) => {
    rollingCalls.apply.push(body);
    assert.ok(body.plan_id && body.expect, "apply sends the reviewed plan_id and expect");
    assert.equal(body.confirmed, true);
    assert.equal(body.typed_name, "mf-topo", "a Production group applies with the typed name");
    assert.ok(body.progress_id, "apply names its progress id");
    if (dropApply) {
      // No reply at all (a network error): the change may still be running.
      dropApply = false;
      void request.abort("connectionreset").catch(() => {});
      return null;
    }
    const reply = applyReply || partialResult();
    return { status: 200, body: reply, ...(applyDelay ? { delay: applyDelay } : {}) };
  },
  "/api/live/topology/variable/stop": (body) => {
    rollingCalls.stop.push(body);
    if (stopFailures > 0) {
      stopFailures -= 1;
      return { status: 500, body: { error: "Stop did not reach the server." } };
    }
    return { status: 200, body: { progress_id: body.progress_id, status: "stopping",
      message: "Stop prevents the next member from starting. A statement already sent is not interrupted." } };
  },
  "/api/live/action/progress": (body) => {
    rollingCalls.progress.push(body);
    if (progressFails) return { status: 500, body: { error: "Progress is not answering." } };
    return { status: 200, body: progressReply };
  },
  "/api/profiles/delete": (body) => {
    const at = profiles.findIndex((p) => p.id === body.id);
    if (at >= 0) profiles.splice(at, 1);
    return { status: 200, body: { deleted: true, id: body.id } };
  },
});
const { page } = h;
const mapShots = fileURLToPath(new URL("../../../local/topo-map/", import.meta.url));
await fs.mkdir(mapShots, { recursive: true });
await fs.mkdir(h.shots, { recursive: true });
const waitFor = async (check, message) => {
  for (let i = 0; i < 300; i++) { if (check()) return; await pause(100); }
  assert.fail(message);
};
const placeText = () => page.$eval(".topology-place", (e) => e.textContent.replace(/\s+/g, " ").trim());
const clickText = async (selector, text) => {
  const found = await page.evaluate((sel, t) => {
    const button = [...document.querySelectorAll(`${sel} button`)].find((b) => b.textContent.trim() === t);
    if (!button) return false;
    button.click();
    return true;
  }, selector, text);
  assert.ok(found, `button "${text}" under ${selector}`);
};
const topoTab = (label) => clickText(".topology-place .segmented", label);
const sections = () => topologyCalls.map((c) => c.section);

try {
  await page.reload({ waitUntil: "networkidle0" });

  // --- The sidebar item sits right after Workload.
  await page.waitForSelector('.main-nav button[data-place="topology"]', { visible: true });
  const order = await page.$$eval(".main-nav button[data-place]", (els) => els.map((e) => e.dataset.place));
  assert.deepEqual(order.slice(0, 5), ["home", "server", "workload", "topology", "replication"],
    "Topology sits after Workload, before Replication");
  assert.equal(await page.$eval('.main-nav button[data-place="topology"]', (e) => e.textContent.trim()), "Topology");
  const placeGlyphs = await page.$$eval('.main-nav button[data-place]', (buttons) => Object.fromEntries(buttons
    .filter((b) => ["topology", "cluster", "plans", "diagram"].includes(b.dataset.place))
    .map((b) => [b.dataset.place, b.querySelector("svg").innerHTML])));
  for (const place of ["cluster", "plans", "diagram"]) assert.notEqual(placeGlyphs.topology, placeGlyphs[place], `Topology has a glyph distinct from ${place}`);

  // --- A single server shows the cluster view itself (the Cluster place moved
  // into Topology). An unsaved connection gets the lead line; the cluster
  // view reads once on first show, exactly as the Cluster place did on open.
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  assert.match(await placeText(), /Save it to add it to a topology\./);
  assert.equal(topologyCalls.length, 0, "an unsaved connection reads no topology");

  // --- A saved connection with no group: the cluster view's own topology bar
  // (New topology... and the no-group line) replaces the old empty state.
  await chooseConnection(page, "p-solo");
  await page.waitForSelector('.topology-place .connection-group-line[data-state="no-group"]', { visible: true });
  assert.equal(await page.$('.topology-place [data-testid="topology-lead"]'), null, "a saved connection in no topology has no lead line");
  assert.equal(topologyCalls.length, 0, "a saved connection without a group reads no topology");
  // Changed: the old "New topology..." editor sheet is gone from this place;
  // the cluster view's topology bar offers "Create a topology..." and its sheet
  // lists this connection as the current member.
  // The cluster view keeps the report of the connection it read until Refresh
  // (as the Cluster place did): read this saved connection before offering it.
  await clickText(".topology-place", "Refresh");
  await waitFor(() => clusterCalls.length === 2 && clusterCalls[1].connection.profile_id === "p-solo", "Refresh reads the saved connection");
  await page.waitForFunction(() => document.querySelector('.topology-place [data-action="create-group"]')?.disabled === false);
  await clickText(".topology-place", "Create a topology…");
  const sheet = 'dialog.connection-group-sheet[open]';
  await page.waitForSelector(sheet, { visible: true });
  assert.equal(await page.$eval(`${sheet} h2`, (e) => e.textContent), "Create a topology");
  assert.ok(await page.$(`${sheet} [data-current-connection="p-solo"]`), "Create a topology includes this connection");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.connection-group-sheet"));
  // ConnectionGroupBar's own no-group line and Create a group... stay.
  assert.match(await placeText(), /No topology: myflames reads only this connection\./);

  // --- A saved connection in a group: the lead line and the open button.
  await chooseConnection(page, "p-topo-2");
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  assert.match(await placeText(), /A single server, saved in topology mf-topo\./);
  assert.equal(topologyCalls.length, 0, "a grouped saved connection reads no topology until used as a topology");
  await clickText(".topology-place", "Use topology mf-topo");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo · 4 servers"));
  assert.deepEqual(connectCalls.at(-1), { group_name: "mf-topo", probe_members: true });

  // --- A Group connection: the tabs in order, and only the tab on screen reads.
  await page.waitForFunction(() => [...document.querySelectorAll(".topology-place .segmented button")].length === 7);
  // Changed: the topology opens on Map while its kind is unknown; the Map read
  // then finds a cluster (its cluster box), so the Cluster tab moves first and
  // Cluster actions appears (tab order depends on the topology's kind).
  assert.deepEqual(
    await page.$$eval(".topology-place .segmented button", (els) => els.map((e) => e.textContent.trim())),
    ["Cluster", "Map", "Members", "Cluster actions", "Parameters", "Accounts", "Plugins"], "the tabs in their order");
  await waitFor(() => topologyCalls.length === 1, "the Map tab read on first show");
  assert.deepEqual(sections(), ["map"], "only the tab on screen reads");
  // Map: members, the "Not in this group" peer, links and the unverified one.
  await page.waitForSelector('.topology-map-list [data-node="peer:10.0.0.77:3306"]', { visible: true });
  const mapText = await placeText();
  assert.match(mapText, /Not in this topology/, "a peer is named as not in this group");
  assert.match(mapText, /reported by db-2/, "the peer names its observer");
  const verifiedEdge = await page.$eval('.topology-map-list [data-edge-kind="replication"][data-verified="true"]', (e) => e.textContent);
  assert.match(verifiedEdge, /db-1 → db-2/);
  assert.match(verifiedEdge, /verified/);
  const unverifiedEdge = await page.$eval('.topology-map-list [data-verified="false"]', (e) => e.textContent);
  assert.match(unverifiedEdge, /db-1 → 10\.0\.0\.77:3306/);
  assert.match(unverifiedEdge, /address match, not verified/, "an address-only link says it is not verified");
  assert.match(mapText, /group replication · 2 members/, "the cluster box is listed");
  // The text lists under the Map keep the body size: the 11 px rule is for
  // the SVG label layer only (.topology-map-label-layer .topology-map-label).
  const listLabelSize = await page.$eval('.topology-map-section[aria-label="Servers"] .topology-map-list .topology-map-label',
    (e) => getComputedStyle(e).fontSize);
  assert.equal(listLabelSize, await page.evaluate(() => getComputedStyle(document.body).fontSize),
    "a list label keeps the body size, not the diagram's 11 px SVG label size");
  // The diagram keeps cluster membership, evidence and read outcomes visible.
  const diagram = ".topology-map-diagram";
  const nodeButton = (id) => `${diagram} button[data-node="${id}"]`;
  const nodeDetails = (id) => `${diagram} button[data-details="${id}"]`;
  assert.deepEqual(await page.$$eval(`${diagram} .topology-map-cluster button[data-node]`, (nodes) => nodes.map((n) => n.dataset.node)),
    ["p-topo-1", "p-topo-2"], "the cluster box contains its member buttons");
  assert.match(await page.$eval(`${diagram} .topology-map-cluster`, (e) => e.getAttribute("aria-label")), /Group Replication: cccccccc/);
  const peerId = "peer:10.0.0.77:3306";
  assert.equal(await page.$eval(nodeButton(peerId), (e) => getComputedStyle(e).borderTopStyle), "dashed", "a peer is drawn dashed");
  assert.match(await page.$eval(nodeButton(peerId), (e) => e.textContent), /10\.0\.0\.77:3306.*Not in this topology/s);
  assert.match(await page.$eval(nodeButton("p-topo-3"), (e) => e.textContent), /Failed/);
  assert.match(await page.$eval(nodeButton("p-topo-4"), (e) => e.textContent), /Not reached/);
  assert.match(await page.$eval(`${diagram} .topology-map-edge[data-verified="false"] title`, (e) => e.textContent), /address match, not verified/);
  assert.equal(await page.$eval(`${diagram} .topology-map-edge[data-verified="false"] > path`, (e) => e.getAttribute("stroke-dasharray")), "6 5");
  assert.equal(await page.$eval(`${diagram} .topology-map-edge[data-verified="true"] > path`, (e) => e.getAttribute("stroke-dasharray")), null);
  assert.match(await page.$eval(`${diagram} .topology-map-edge[data-verified="true"] text`, (e) => e.textContent), /running/, "link state is text as well as color");
  const legend = await page.$eval(`${diagram} .topology-map-legend`, (e) => e.textContent);
  assert.match(legend, /Dashed: not verified \(address or server ID match\)/, "the legend covers both unverified evidences");
  assert.match(legend, /Dotted: same server \(alias\)/, "the legend keeps the alias style");
  const positions = () => page.$$eval(`${diagram} button[data-node]`, (nodes) => nodes.map((n) => ({
    id: n.dataset.node, x: n.getBoundingClientRect().left, y: n.getBoundingClientRect().top,
  })));
  const firstPositions = await positions();
  const nodeY = (id) => firstPositions.find((n) => n.id === id).y;
  assert.ok(nodeY("p-topo-1") < nodeY("p-topo-2"), "a replication source is above its replica inside a cluster");
  assert.ok(nodeY("p-topo-1") < nodeY(peerId), "a replication peer appears downstream");
  // Tab reaches every card and its Details button in visual group order (a
  // peer card has no Details button: its click already opens the inspector).
  // Enter on Details uses the same member inspector as Members, without
  // sending a read; the card itself opens the member's place (covered in
  // topology-groups.mjs).
  const expectedFocus = await page.$$eval(`${diagram} button[data-node], ${diagram} button[data-details]`,
    (nodes) => nodes.map((n) => n.dataset.node || n.dataset.details));
  await page.focus(`${diagram} .topology-map-scroll`);
  const focusIds = [];
  for (let i = 0; i < expectedFocus.length; i++) {
    await page.keyboard.press("Tab");
    focusIds.push(await page.evaluate(() => document.activeElement?.dataset.node || document.activeElement?.dataset.details));
  }
  assert.deepEqual(focusIds, expectedFocus);
  await page.focus(nodeDetails("p-topo-2"));
  await page.keyboard.press("Enter");
  assert.match(await h.inspector(), /db-2.*Secondary.*super_read_only/s, "Enter on Details opens the shared member inspector");
  await page.click('.topology-place .inspector-close');
  await page.click(nodeDetails("p-topo-1"));
  assert.match(await h.inspector(), /db-1.*Primary/s, "click on Details opens the shared member inspector");
  assert.match(await h.inspector(), /address match, not verified/, "incident links explain address-only evidence in the inspector");
  await page.click('.topology-place .inspector-close');
  await page.click(nodeButton(peerId));
  const peerInspector = await h.inspector();
  assert.match(peerInspector, /Reported bydb-2/, "the peer inspector names saved-member observers");
  assert.match(peerInspector, /Not in this topology: add a saved connection for 10\.0\.0\.77:3306 to this topology to read it\./);
  assert.equal(await page.$('.topology-place .view-inspector .topology-member-actions'), null, "a peer has no saved-member actions");
  await page.click('.topology-place .inspector-close');
  assert.deepEqual(await positions(), firstPositions, "selection never moves nodes");
  assert.deepEqual(sections(), ["map"], "node selection never reads a member or peer");
  // No read on automatic refresh: nothing polls while the place stays open.
  await pause(1500);
  assert.deepEqual(sections(), ["map"], "no read on automatic refresh");

  // --- Members: busy with the elapsed read text, then the table with roles,
  // failed and not-reached members, and version drift in the summary.
  topologyDelay = 1200;
  await topoTab("Members");
  await page.waitForFunction(() => document.querySelector(".topology-place")?.textContent.includes("Reading 4 servers…"));
  topologyDelay = 0;
  await waitFor(() => sections().includes("members"), "the Members tab read when shown");
  await page.waitForSelector('.topology-place tr[data-row-key="p-topo-2"]', { visible: true });
  const summaryLine = await page.$eval(".topology-place .summary-line", (e) => e.textContent.replace(/\s+/g, " ").trim());
  assert.match(summaryLine, /2 versions: 8\.4\.4, 8\.4\.6/, "the summary names version drift");
  assert.match(summaryLine, /2 read, 1 failed, 1 not reached\./, "the summary keeps the counts");
  const rowText = (id) => page.$eval(`.topology-place tr[data-row-key="${id}"]`, (e) => e.textContent.replace(/\s+/g, " ").trim());
  assert.match(await rowText("p-topo-1"), /Primary/);
  assert.match(await rowText("p-topo-1"), /db-1/);
  assert.match(await rowText("p-topo-2"), /Secondary/);
  assert.match(await rowText("p-topo-2"), /MySQL 8\.4\.4/);
  assert.match(await rowText("p-topo-3"), /Failed · Access denied for user 'dba'@'10\.0\.0\.13'\./);
  assert.match(await rowText("p-topo-4"), /Not reached · Not read: the time budget did not allow this member to start\./);
  assert.deepEqual(sections(), ["map", "members"], "still one read per shown tab");

  // A row's inspector: facts, and Use in Server views / Open in Cluster by role.
  await h.select('.topology-place tr[data-row-key="p-topo-2"]');
  const inspector = await h.inspector();
  assert.match(inspector, /db-2/);
  assert.match(inspector, /Secondary/);
  assert.match(inspector, /super_read_only/);
  assert.match(inspector, /gr_applier_queue/);
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector button")]
    .some((b) => b.textContent.trim() === "Use in Server views"));
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector button")]
    .some((b) => b.textContent.trim() === "Open in the Cluster tab"));

  // Refresh re-reads the tab on screen.
  const beforeRefresh = topologyCalls.length;
  await h.refresh();
  await waitFor(() => topologyCalls.length === beforeRefresh + 1, "Refresh re-read the tab on screen");
  assert.equal(topologyCalls.at(-1).section, "members", "Refresh re-reads the tab on screen");
  await pause(1200);
  assert.equal(topologyCalls.length, beforeRefresh + 1, "no automatic read follows a Refresh");

  // --- Parameters: Differences hides same and per-server rows; All shows
  // them with the Per server pill; not-compared members keep their reason.
  await topoTab("Parameters");
  await waitFor(() => sections().includes("parameters"), "the Parameters tab read when shown");
  const paramRow = (name) => page.$(`.topology-place tr[data-row-key="${name}"]`);
  await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
  assert.ok(await paramRow("group_replication_group_name"), "a missing row shows under Differences");
  assert.equal(await paramRow("innodb_buffer_pool_size"), null, "Differences hides a same row");
  assert.equal(await paramRow("server_id"), null, "Differences hides a per-server row");
  const headers = await page.$$eval(".topology-place .drift-table thead th", (els) => els.map((e) => e.textContent.trim()));
  assert.ok(headers.includes("db-1") && headers.includes("db-2"), "one column per compared member");
  assert.match(await placeText(), /Not compared ?db-3: Access denied/, "not-compared members keep their reason");
  await clickText(".topology-place .drift-controls", "All");
  await page.waitForSelector('.topology-place tr[data-row-key="innodb_buffer_pool_size"]', { visible: true });
  assert.ok(await paramRow("server_id"), "All shows the per-server row");
  await page.waitForFunction(() => [...document.querySelectorAll('.topology-place tr[data-row-key="server_id"] .pill')]
    .some((e) => e.textContent.trim() === "Per server"), "the per-server row carries the pill");
  // The search box narrows the matrix.
  await page.type(".topology-place .drift-search", "max_conn");
  await page.waitForFunction(() => !document.querySelector('.topology-place tr[data-row-key="server_id"]'));
  assert.ok(await paramRow("max_connections"), "the search keeps matching rows");
  await page.click(".topology-place .drift-search", { count: 3 });
  await page.keyboard.press("Backspace");
  await page.waitForSelector('.topology-place tr[data-row-key="server_id"]', { visible: true });

  // --- Accounts: the busy text says accounts are read one at a time; then
  // the row's inspector shows differences and the member link.
  topologyDelay = 1200;
  await topoTab("Accounts");
  await page.waitForFunction(() => document.querySelector(".topology-place")?.textContent
    .includes("Reading accounts on 4 servers. Accounts are read one at a time, so this can take a few minutes."),
    { timeout: 5000 });
  topologyDelay = 0;
  await waitFor(() => sections().includes("accounts"), "the Accounts tab read when shown");
  await h.select(".topology-place .drift-table tbody tr");
  const accountInspector = await h.inspector();
  assert.match(accountInspector, /Grants differ: UPDATE on shop\.\* is missing\./, "the inspector shows the differences");
  const openUsers = await page.$$eval(".view-inspector button", (els) => els.map((e) => e.textContent.trim()).filter((t) => t.startsWith("Open in Users and roles on ")));
  assert.deepEqual(openUsers, ["Open in Users and roles on db-1", "Open in Users and roles on db-2"],
    "each compared member offers its Users and roles");
  // The link sets the Server place's member choice and opens Users and roles.
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Open in Users and roles on db-2").click());
  await page.waitForSelector('.main-nav button[data-place="server"].active', { visible: true });
  await page.waitForFunction(() => !!document.querySelector('.server-place .group-server-segmented button[data-value="p-topo-2"][aria-pressed="true"]')
    || document.querySelector(".server-place .group-server-select")?.value === "p-topo-2",
    "Users and roles opened with db-2 chosen");

  // --- Back to Map: its report is kept, no second read.
  await page.click('.main-nav button[data-place="topology"]');
  await topoTab("Map");
  await page.waitForSelector('.topology-map-list [data-node="peer:10.0.0.77:3306"]', { visible: true });
  const mapCalls = sections().filter((s) => s === "map").length;
  await pause(500);
  assert.equal(sections().filter((s) => s === "map").length, mapCalls, "a read tab never reads again on its own");

  // Sticky toolbar, no horizontal page scroll, light and dark.
  assert.equal(await page.$eval(".topbar-stack", (e) => getComputedStyle(e).position), "sticky", "the toolbar stays sticky");
  await layoutMatrix(page, mapShots, "topology-map");
  await page.setViewport({ width: 1440, height: 900 });
  await page.click(nodeDetails("p-topo-2"));
  await page.waitForSelector('.topology-place .view-inspector', { visible: true });
  await layoutMatrix(page, mapShots, "topology-map-inspector");
  await page.click('.topology-place .inspector-close');
  await page.setViewport({ width: 1440, height: 900 });

  // Multiple upstream tiers, deep replicas, circular replication and the
  // 16-member limit exercise layout rather than just the small screenshot.
  const originalMap = reports.map.map;
  const originalMembers = reports.map.members;
  const makeNode = (id, extra = {}) => ({ ...originalMap.nodes[0], id, profile_id: id,
    label: id, host: `${id}.example.test`, role: "standalone", state: "reachable", cluster_id: null, ...extra });
  const extraNodes = [
    makeNode("proxy", { role: "proxy", product: "ProxySQL", version: "3.0.2" }),
    makeNode("cache", { role: "cache", product: "Readyset", version: "2026.11" }),
    makeNode("replica-1", { role: "replica" }), makeNode("replica-2", { role: "replica" }),
    makeNode("cycle-1", { role: "source", state: "connecting" }), makeNode("cycle-2", { role: "replica", state: "stopped" }),
    ...Array.from({ length: 6 }, (_, i) => makeNode(`extra-${i}`, i === 0 ? { label: '<img src=x onerror="window.topologyInjected=true">' + "Long name ".repeat(30) }
      : i === 1 ? { host: "[2001:db8::1]" } : {})),
  ];
  const link = (from, to, extra = {}) => ({ from, to, kind: "replication", evidence: "server_uuid", verified: true,
    state: "running", label: "Replication", ...extra });
  reports.map.map = {
    ...originalMap,
    nodes: [...originalMap.nodes, ...extraNodes],
    edges: [...originalMap.edges,
      link("proxy", "cache", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "SHUNNED", label: "hostgroup 10" }),
      link("proxy", "cache", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "ONLINE", label: "hostgroup 20" }),
      // Three routes out of one proxy into one cluster box: their labels used
      // to pile up beside the proxy card.
      link("proxy", "p-topo-1", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "SHUNNED_AWS_BGD", label: "hostgroup 15" }),
      link("proxy", "p-topo-2", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "SHUNNED_REPLICATION_LAG", label: "hostgroup 10" }),
      link("proxy", "p-topo-1", { kind: "proxy_route", evidence: "endpoint", verified: false, state: null, label: "hostgroup 20" }),
      link("cache", "p-topo-1", { kind: "cache_upstream", state: "up", label: "Upstream" }),
      link("p-topo-2", "replica-1"), link("replica-1", "replica-2"),
      link("cycle-1", "cycle-2", { state: "connecting" }), link("cycle-2", "cycle-1", { state: "stopped" }),
    ],
    clusters: [originalMap.clusters[0], { id: "unconfirmed", kind: "pxc", name: "No identity confirmed", members: [], seen_from: ["p-topo-3"] }],
  };
  reports.map.members = [...members, ...extraNodes.map((node) => member({
    profile_id: node.profile_id, profile_name: node.label, host: node.host, role: node.role, state: node.state,
  }))];
  assert.equal(reports.map.members.length, 16);
  await h.refresh();
  await page.waitForSelector(nodeButton("replica-2"), { visible: true });
  const complexPositions = await positions();
  const complexY = (id) => complexPositions.find((node) => node.id === id).y;
  assert.ok(complexY("proxy") < complexY("cache"), "ProxySQL is above Readyset");
  assert.ok(complexY("cache") < complexY("p-topo-1"), "caches are above databases");
  assert.ok(complexY("p-topo-2") < complexY("replica-1") && complexY("replica-1") < complexY("replica-2"), "deepest replicas are lowest");
  assert.equal(complexY("cycle-1"), complexY("cycle-2"), "a circular replication component shares a level");
  assert.match(await page.$eval(`${diagram} .topology-map-edge[data-edge-kind="proxy_route"] text`, (e) => e.textContent), /SHUNNED/);
  const routePaths = await page.$$eval(`${diagram} .topology-map-edge[data-edge-kind="proxy_route"] > path:first-of-type`, (paths) => paths.map((p) => p.getAttribute("d")));
  assert.equal(new Set(routePaths).size, routePaths.length, "every hostgroup route has its own path");
  // Drawn labels never mislead, at either window width: no two drawn labels
  // overlap, no card covers a label, and every drawn label lies within 6 px
  // of a segment of its own line. A label that cannot fit is omitted
  // (data-label-omitted) and one note under the diagram says so.
  const LABEL_NEAR = 6;
  const assertLabelsClear = async (width) => {
    const { boxes, cards } = await page.$$eval(`${diagram} .topology-map-edge`, (groups) => {
      const svgRect = document.querySelector(".topology-map-edges").getBoundingClientRect();
      const orient = (p, q, r) => Math.sign((q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x));
      const onSeg = (p, q, r) => q.x <= Math.max(p.x, r.x) && q.x >= Math.min(p.x, r.x)
        && q.y <= Math.max(p.y, r.y) && q.y >= Math.min(p.y, r.y);
      const segsMeet = (p1, q1, p2, q2) => {
        const o1 = orient(p1, q1, p2), o2 = orient(p1, q1, q2), o3 = orient(p2, q2, p1), o4 = orient(p2, q2, q1);
        if (o1 !== o2 && o3 !== o4) return true;
        return (o1 === 0 && onSeg(p1, p2, q1)) || (o2 === 0 && onSeg(p1, q2, q1))
          || (o3 === 0 && onSeg(p2, p1, q2)) || (o4 === 0 && onSeg(p2, q1, q2));
      };
      const pointSeg = (p, a, b) => {
        const dx = b.x - a.x, dy = b.y - a.y;
        const len2 = dx * dx + dy * dy;
        const t = len2 ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / len2)) : 0;
        return Math.hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy));
      };
      const pointRect = (p, rect) => Math.hypot(
        Math.max(rect.left - p.x, 0, p.x - rect.right), Math.max(rect.top - p.y, 0, p.y - rect.bottom));
      const rectSeg = (rect, a, b) => {
        if (pointRect(a, rect) === 0 || pointRect(b, rect) === 0) return 0;
        const corners = [
          { x: rect.left, y: rect.top }, { x: rect.right, y: rect.top },
          { x: rect.left, y: rect.bottom }, { x: rect.right, y: rect.bottom },
        ];
        let best = Math.min(pointRect(a, rect), pointRect(b, rect));
        for (let c = 0; c < 4; c++) {
          const d = (c + 1) % 4;
          if (segsMeet(a, b, corners[c], corners[d])) return 0;
          best = Math.min(best, pointSeg(corners[c], a, b));
        }
        return best;
      };
      const boxes = [];
      for (const g of groups) {
        const text = g.querySelector("text");
        if (!text) continue;
        // A label the browser has not drawn (outside the visible part of a
        // large diagram) reports a 0x0 box at the origin; measure it from its
        // anchor and text length instead, so the check never depends on layout.
        const bb = text.getBBox();
        let box;
        if (bb.width > 0 && bb.height > 0) {
          box = { left: bb.x, top: bb.y, right: bb.x + bb.width, bottom: bb.y + bb.height, text: text.textContent };
        } else {
          const x = Number(text.getAttribute("x")), y = Number(text.getAttribute("y"));
          const w = text.textContent.length * 6.4;
          const anchor = text.getAttribute("text-anchor");
          const left = anchor === "middle" ? x - w / 2 : anchor === "end" ? x - w : x;
          box = { left, top: y - 9, right: left + w, bottom: y + 3, text: text.textContent };
        }
        const d = g.querySelector("path").getAttribute("d");
        const pts = [];
        let cur = { x: 0, y: 0 };
        for (const m of d.matchAll(/([MLVH])(-?[\d.]+)(?:,(-?[\d.]+))?/g)) {
          if (m[1] === "M" || m[1] === "L") cur = { x: +m[2], y: +m[3] };
          else if (m[1] === "V") cur = { x: cur.x, y: +m[2] };
          else cur = { x: +m[2], y: cur.y };
          pts.push({ ...cur });
        }
        let near = Infinity;
        for (let i = 0; i + 1 < pts.length; i++) near = Math.min(near, rectSeg(box, pts[i], pts[i + 1]));
        boxes.push({ ...box, near });
      }
      const cards = [...document.querySelectorAll(".topology-map-diagram button[data-node]")].map((el) => {
        const r = el.getBoundingClientRect();
        return { left: r.left - svgRect.left, top: r.top - svgRect.top, right: r.right - svgRect.left,
          bottom: r.bottom - svgRect.top, id: el.dataset.node };
      });
      return { boxes, cards };
    });
    for (let a = 0; a < boxes.length; a++) {
      assert.ok(boxes[a].near <= LABEL_NEAR,
        `label "${boxes[a].text}" touches its own line at ${width} px (nearest segment ${boxes[a].near.toFixed(1)} px)`);
      for (let b = a + 1; b < boxes.length; b++) {
        const overlap = boxes[a].left < boxes[b].right && boxes[b].left < boxes[a].right
          && boxes[a].top < boxes[b].bottom && boxes[b].top < boxes[a].bottom;
        assert.ok(!overlap, `edge labels do not overlap at ${width} px: "${boxes[a].text}" and "${boxes[b].text}"`);
      }
      for (const card of cards) {
        const covered = boxes[a].left < card.right && card.left < boxes[a].right
          && boxes[a].top < card.bottom && card.top < boxes[a].bottom;
        assert.ok(!covered, `label "${boxes[a].text}" is not covered by card ${card.id} at ${width} px`);
      }
    }
  };
  const checkOmissionNote = async () => {
    const omitted = await page.$$eval(`${diagram} .topology-map-edge[data-label-omitted="true"]`, (els) => els.length);
    const note = await page.$(".topology-map-labels-omitted");
    if (omitted > 0) {
      assert.ok(note, "the omitted-labels note shows when labels were omitted");
      assert.equal(await page.$eval(".topology-map-labels-omitted", (e) => e.textContent),
        "Some link labels did not fit; every link is listed below.");
      assert.equal(await page.$$eval(".topology-map-labels-omitted", (els) => els.length), 1, "the note shows once");
    } else {
      assert.equal(note, null, "no omitted-labels note when every label fit");
    }
    return omitted;
  };
  await page.setViewport({ width: 1440, height: 900 });
  await assertLabelsClear(1440);
  await page.setViewport({ width: 720, height: 520 });
  await assertLabelsClear(720);
  await page.setViewport({ width: 1440, height: 900 });
  await checkOmissionNote();
  assert.match(await page.$eval(nodeButton("extra-1"), (e) => e.textContent), /\[2001:db8::1\]:3306/, "IPv6 addresses have one pair of brackets");
  assert.match(await page.$eval(nodeButton("cycle-1"), (e) => e.textContent), /connecting/);
  assert.match(await page.$eval(`${diagram} [data-cluster="unconfirmed"]`, (e) => e.textContent), /Percona XtraDB Cluster.*No confirmed members/s);
  assert.equal(await page.$(`${diagram} img`), null, "reported labels stay text");
  assert.equal(await page.evaluate(() => window.topologyInjected), undefined, "reported labels never execute HTML");
  await h.idle(".topology-place");
  const beforeRepeatMap = topologyCalls.length;
  await h.refresh();
  await waitFor(() => topologyCalls.length === beforeRepeatMap + 1, "Map Refresh sent one read");
  await h.idle(".topology-place");
  assert.deepEqual(await positions(), complexPositions, "the same report produces the same positions on Refresh");
  await layoutMatrix(page, mapShots, "topology-map-complex");
  const upstreamVisible = await page.$eval(`${diagram} .topology-map-scroll`, (region) => {
    const bounds = region.getBoundingClientRect();
    return ["proxy", "cache"].every((id) => {
      const node = region.querySelector(`button[data-node="${id}"]`).getBoundingClientRect();
      return node.left >= bounds.left && node.right <= bounds.right;
    });
  });
  assert.ok(upstreamVisible, "small upstream tiers are visible on opening even when the database row is wide");
  const diagramScroll = await page.$eval(`${diagram} .topology-map-scroll`, (e) => {
    e.scrollLeft = e.scrollWidth;
    return { left: e.scrollLeft, overflow: getComputedStyle(e).overflowX, pageLeft: window.scrollX };
  });
  assert.ok(diagramScroll.left > 0, "wide groups scroll inside the diagram at 720 px");
  assert.equal(diagramScroll.overflow, "auto");
  assert.equal(diagramScroll.pageLeft, 0, "scrolling the diagram never moves the page sideways");

  // --- Dense ProxySQL routing (the review fixtures): two hostgroups for
  // each of two clustered backends, ten per backend, then 300 per backend
  // at the 600-link cap. Drawn labels never overlap, never sit under a card
  // and stay within 6 px of their own line.
  const denseMap = (hostgroups) => {
    const backends = (prefix, clusterId) => [1, 2].map((n) => makeNode(`${prefix}${n}`, {
      role: n === 1 ? "primary" : "secondary", state: "ONLINE", cluster_id: clusterId }));
    const edges = [];
    for (const target of ["be-a1", "be-b1"])
      for (let hg = 0; hg < hostgroups; hg++)
        edges.push(link("proxy-dense", target, { kind: "proxy_route", evidence: "endpoint", verified: false,
          state: hg % 3 === 0 ? "SHUNNED" : "ONLINE", label: `hostgroup ${hg}` }));
    return {
      nodes: [makeNode("proxy-dense", { role: "proxy", product: "ProxySQL", version: "3.0.2" }),
        ...backends("be-a", "gr:aaaa"), ...backends("be-b", "gr:bbbb")],
      edges,
      clusters: [
        { id: "gr:aaaa", kind: "group_replication", name: "backend-a", members: ["be-a1", "be-a2"], seen_from: ["be-a1", "be-a2"] },
        { id: "gr:bbbb", kind: "group_replication", name: "backend-b", members: ["be-b1", "be-b2"], seen_from: ["be-b1", "be-b2"] },
      ],
      notes: [],
    };
  };
  const denseMembers = (mapData) => mapData.nodes.map((node) => member({
    profile_id: node.profile_id, profile_name: node.label, host: node.host, role: node.role, state: node.state }));
  for (const hostgroups of [2, 10, 300]) {
    reports.map.map = denseMap(hostgroups);
    reports.map.members = denseMembers(reports.map.map);
    await h.refresh();
    await page.waitForSelector(nodeButton("be-b2"), { visible: true, timeout: 15000 });
    await page.setViewport({ width: 1440, height: 900 });
    await assertLabelsClear(1440);
    await page.setViewport({ width: 720, height: 520 });
    await assertLabelsClear(720);
    await page.setViewport({ width: 1440, height: 900 });
    await checkOmissionNote();
    if (hostgroups === 300)
      assert.equal(await page.$$eval(`${diagram} svg .topology-map-edge`, (els) => els.length), 600,
        "the 300-per-backend fixture draws exactly at the link cap");
  }

  // --- Crowded circular links with long names: some candidates exhaust, so
  // those labels are omitted and the note says every link is listed below.
  reports.map.map = {
    nodes: [makeNode("cycle-1", { role: "source", state: "connecting" }), makeNode("cycle-2", { role: "replica", state: "stopped" })],
    edges: Array.from({ length: 60 }, (_, i) =>
      link(i % 2 ? "cycle-2" : "cycle-1", i % 2 ? "cycle-1" : "cycle-2", {
        state: i % 2 ? "stopped" : "connecting",
        label: `replication channel ${i} with a deliberately long descriptive name ${"padding ".repeat(20)}`.trim(),
      })),
    clusters: [], notes: [],
  };
  reports.map.members = denseMembers(reports.map.map);
  await h.refresh();
  await page.waitForSelector(nodeButton("cycle-2"), { visible: true });
  await page.setViewport({ width: 1440, height: 900 });
  await assertLabelsClear(1440);
  await page.setViewport({ width: 720, height: 520 });
  await assertLabelsClear(720);
  await page.setViewport({ width: 1440, height: 900 });
  assert.ok((await checkOmissionNote()) > 0, "crowded circular links omit the labels that cannot fit");
  reports.map.map = originalMap;
  reports.map.members = originalMembers;
  await h.refresh();
  await page.waitForSelector(nodeButton("p-topo-2"), { visible: true });

  // A peer listed in cluster evidence remains an unconsented peer.
  reports.map.map = { ...originalMap, clusters: [{ ...originalMap.clusters[0], members: ["p-topo-1", "p-topo-2", peerId] }] };
  reports.map.members = originalMembers;
  await h.refresh();
  await page.waitForFunction(() => document.querySelectorAll('.topology-map-cluster .is-peer').length === 1);
  assert.equal(await page.$eval(`${diagram} .topology-map-cluster .is-peer`, (e) => getComputedStyle(e).borderTopStyle), "dashed");

  // ProxySQL route edges: every SHUNNED variant (SHUNNED_REPLICATION_LAG,
  // SHUNNED_AWS_BGD) gets the problem tone and an unreported
  // (configuration-only) state gets the unknown tone and wording. The drawn
  // label stays "hostgroup N"; the route's reasons ride in the edge's reason
  // field and show in the tooltip and the Links list.
  const proxyNode = makeNode("proxy", { role: "proxy", product: "ProxySQL", version: "3.0.2" });
  reports.map.map = {
    ...originalMap,
    nodes: [...originalMap.nodes, proxyNode],
    edges: [
      ...originalMap.edges,
      link("proxy", "p-topo-1", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "SHUNNED_REPLICATION_LAG", label: "hostgroup 10", reason: "Shunned for replication lag. No ONLINE member in this hostgroup." }),
      link("proxy", "p-topo-2", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "SHUNNED_AWS_BGD", label: "hostgroup 15" }),
      link("proxy", "p-topo-2", { kind: "proxy_route", evidence: "endpoint", verified: false, state: null, label: "hostgroup 20" }),
      link("proxy", "p-topo-1", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "OFFLINE_SOFT", label: "hostgroup 30", reason: "No new traffic; existing queries and transactions may finish." }),
      link("proxy", "p-topo-2", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "OFFLINE_HARD", label: "hostgroup 40", reason: "ProxySQL has taken this backend out of traffic. No ONLINE member in this hostgroup." }),
      link("proxy", "p-topo-2", { kind: "proxy_route", evidence: "endpoint", verified: false, state: "offline", label: "hostgroup 50", reason: "In the monitor's offline hostgroup." }),
    ],
  };
  reports.map.members = [...originalMembers, member({
    profile_id: proxyNode.profile_id, profile_name: proxyNode.label, host: proxyNode.host, role: proxyNode.role, state: proxyNode.state,
  })];
  await h.refresh();
  await page.waitForFunction(() => document.querySelectorAll('.topology-map-diagram .topology-map-edge[data-edge-kind="proxy_route"]').length === 6);
  // The edge <title> carries the short label, the state and the reason; the
  // drawn label may be omitted when it does not fit beside its line, so it is
  // not the source here.
  const proxyEdgeStates = await page.$$eval(`${diagram} .topology-map-edge[data-edge-kind="proxy_route"]`, (els) =>
    els.map((el) => ({
      tone: ["tone-problem", "tone-unknown", "tone-ok", "tone-watch"].find((c) => el.classList.contains(c)) || "",
      title: el.querySelector("title")?.textContent || "",
      arrow: el.querySelector("path")?.getAttribute("marker-end") || "",
    })));
  const expectedRoutes = [
    ["tone-problem", "hostgroup 10 · SHUNNED_REPLICATION_LAG", "Shunned for replication lag. No ONLINE member in this hostgroup."],
    ["tone-problem", "hostgroup 15 · SHUNNED_AWS_BGD", ""],
    ["tone-unknown", "hostgroup 20 · State not reported", ""],
    ["tone-problem", "hostgroup 30 · OFFLINE_SOFT", "No new traffic; existing queries and transactions may finish."],
    ["tone-problem", "hostgroup 40 · OFFLINE_HARD", "ProxySQL has taken this backend out of traffic. No ONLINE member in this hostgroup."],
    ["tone-problem", "hostgroup 50 · offline", "In the monitor's offline hostgroup."],
  ];
  assert.equal(proxyEdgeStates.length, expectedRoutes.length);
  const proxyListText = await page.$$eval('.topology-map-section', (sections) => sections.map((el) => el.textContent).join("\n"));
  expectedRoutes.forEach(([tone, text, reason], i) => {
    assert.equal(proxyEdgeStates[i].tone, tone, `route ${i} tone`);
    assert.ok(proxyEdgeStates[i].title.includes(text), `route ${i} title has "${text}": ${proxyEdgeStates[i].title}`);
    if (reason) assert.ok(proxyEdgeStates[i].title.includes(reason), `route ${i} title has the reason: ${proxyEdgeStates[i].title}`);
    if (tone === "tone-problem") assert.match(proxyEdgeStates[i].arrow, /-problem\)/, `route ${i} has the down-link arrow`);
    if (reason) assert.ok(proxyListText.includes(reason), `route ${i} keeps its reason in the list`);
  });
  // The drawn labels stay short (no reasons), at both window widths.
  const drawnRouteLabels = await page.$$eval(`${diagram} .topology-map-edge[data-edge-kind="proxy_route"] text`, (els) =>
    els.map((el) => el.textContent));
  for (const drawn of drawnRouteLabels) {
    assert.match(drawn, /^hostgroup \d+( · |$)/, `drawn route label is the short hostgroup label: ${drawn}`);
    assert.ok(!/No ONLINE member|out of traffic|new traffic|replication lag|offline hostgroup/.test(drawn),
      `drawn route label carries no reason: ${drawn}`);
  }
  await page.setViewport({ width: 1440, height: 900 });
  await assertLabelsClear(1440);
  await page.setViewport({ width: 720, height: 520 });
  await assertLabelsClear(720);
  await page.setViewport({ width: 1440, height: 900 });
  await checkOmissionNote();
  reports.map.members = originalMembers;

  // Empty reports do not produce invalid geometry or hide the text alternative.
  reports.map.map = { nodes: [], edges: [], clusters: [], notes: [] };
  await h.refresh();
  await page.waitForFunction(() => document.querySelector('.topology-place')?.textContent.includes("No servers were reported."));
  assert.ok(await page.$('.topology-map-section[aria-label="Servers"]'));
  reports.map.map = originalMap;
  await page.setViewport({ width: 1440, height: 900 });

  // --- A router alias: a second saved connection to db-1's server (the same
  // server_uuid, duplicate_of set) is one dotted alias link with an "Alias
  // of" badge, never a second primary.
  const aliasMember = member({
    profile_id: "p-topo-5", profile_name: "db-1-router", host: "10.0.0.15", port: 6446,
    role: "primary", state: "ONLINE", duplicate_of: "p-topo-1",
    server_uuid: "11111111-1111-1111-1111-111111111111",
  });
  const aliasNode = {
    id: "p-topo-5", kind: "member", profile_id: "p-topo-5", label: "db-1-router",
    host: "10.0.0.15", port: 6446, engine: "mysql", product: "MySQL", version: "8.4.6",
    role: "primary", state: "ONLINE", outcome: "read",
    server_uuid: "11111111-1111-1111-1111-111111111111", cluster_id: null, duplicate_of: "p-topo-1",
  };
  reports.map.map = {
    ...originalMap,
    nodes: [...originalMap.nodes, aliasNode],
    edges: [...originalMap.edges,
      { from: "p-topo-5", to: "p-topo-1", kind: "alias", evidence: "server_uuid", verified: false, state: null, label: "same server (alias)" }],
  };
  reports.map.members = [...originalMembers, aliasMember];
  await h.refresh();
  await page.waitForSelector(nodeButton("p-topo-5"), { visible: true });
  assert.match(await page.$eval(nodeButton("p-topo-5"), (e) => e.textContent), /Alias of db-1/, "the alias node carries the badge");
  const aliasLink = await page.$eval('.topology-map-list [data-edge-kind="alias"]', (e) => e.textContent);
  assert.match(aliasLink, /db-1-router → db-1/);
  assert.match(aliasLink, /Same server \(alias\)/, "the alias link is labeled in the text list");
  assert.match(await page.$eval('.topology-place .topology-map-section[aria-label="Servers"] [data-node="p-topo-5"]', (e) => e.textContent),
    /Alias of db-1/, "the Servers list marks the alias");
  assert.equal(await page.$eval(`${diagram} .topology-map-edge[data-edge-kind="alias"] > path`, (e) => e.getAttribute("stroke-dasharray")),
    "2 4", "the alias link is dotted");
  assert.match(await page.$eval(`${diagram} .topology-map-edge[data-edge-kind="alias"] title`, (e) => e.textContent), /Same server \(alias\)/);
  assert.doesNotMatch(await placeText(), /more than one primary/i, "an alias never reads as a second primary");
  await page.click(nodeDetails("p-topo-5"));
  assert.match(await h.inspector(),
    /This saved connection reaches the same server as db-1 \(for example a router or proxy port\)\. A rolling change refuses it when db-1 is also selected\. The map shows both saved connections, linked as aliases; db-1 represents the server in its cluster\. Drift tables list both\./,
    "the alias inspector explains the duplicate connection");
  assert.match(await h.inspector(), /Same server \(alias\)/, "the alias link in the inspector keeps its label");
  await page.click('.topology-place .inspector-close');

  // The Members row marks the alias the same way.
  const originalMembersReport = reports.members;
  reports.members = { ...originalMembersReport, members: [...members, aliasMember] };
  await topoTab("Members");
  await h.refresh();
  await page.waitForSelector('.topology-place tr[data-row-key="p-topo-5"]', { visible: true });
  assert.match(await rowText("p-topo-5"), /Alias of db-1/, "the Members row marks the alias");
  assert.match(await rowText("p-topo-1"), /Primary/, "the canonical member keeps its role");
  reports.members = originalMembersReport;
  await topoTab("Map");
  await page.waitForSelector(nodeButton("p-topo-5"), { visible: true });

  // --- Read only: both flags decide (read_only ON with super_read_only OFF
  // is still read-only), and a raw MariaDB value is shown as it was read.
  const membersBeforeReadOnly = reports.members;
  reports.members = { ...membersBeforeReadOnly, members: [
    member({ profile_id: "p-topo-1", profile_name: "db-1", host: "10.0.0.11",
      read_only: true, read_only_value: "ON", super_read_only: false }),
    member({ profile_id: "p-topo-2", profile_name: "db-2", host: "10.0.0.12",
      read_only: false, read_only_value: "OFF", super_read_only: true }),
    member({ profile_id: "p-topo-3", profile_name: "db-3", host: "10.0.0.13",
      read_only: true, read_only_value: "ON", super_read_only: true }),
    member({ profile_id: "p-topo-4", profile_name: "db-4", host: "10.0.0.14",
      engine: "mariadb", product: "MariaDB", version: "12.0.2",
      read_only: true, read_only_value: "NO_LOCK", super_read_only: null }),
  ] };
  await topoTab("Members");
  const membersReadsBefore = sections().filter((s) => s === "members").length;
  await h.refresh();
  await waitFor(() => sections().filter((s) => s === "members").length === membersReadsBefore + 1,
    "the read-only Refresh read the new fixture");
  await page.waitForFunction(() => document.querySelector('.topology-place tr[data-row-key="p-topo-1"]')?.textContent.includes("On (read_only)"),
    { timeout: 10000 });
  assert.match(await rowText("p-topo-1"), /On \(read_only\)/, "read_only ON with super_read_only OFF is read-only");
  assert.doesNotMatch(await rowText("p-topo-1"), /\bOff\b/, "read_only ON never shows Off");
  assert.match(await rowText("p-topo-2"), /On \(super_read_only\)/, "super_read_only alone names its flag");
  assert.match(await rowText("p-topo-3"), /On \(both\)/, "both flags together");
  assert.match(await rowText("p-topo-4"), /On \(read_only=NO_LOCK\)/, "the raw MariaDB value is shown");
  reports.members = membersBeforeReadOnly;
  await h.refresh();
  await waitFor(() => sections().filter((s) => s === "members").length === membersReadsBefore + 2,
    "the members fixture was restored");
  await topoTab("Map");
  await page.waitForSelector(nodeButton("p-topo-5"), { visible: true });

  // --- A MariaDB replication link matched only by server ID says it is not
  // verified and keeps the dashed style; a capped map shows the note once,
  // above the diagram.
  const mariaNode = (id, host, extra = {}) => ({
    id, kind: "member", profile_id: id, label: id, host, port: 3306,
    engine: "mariadb", product: "MariaDB", version: "11.4.5", role: "standalone", state: "reachable", outcome: "read",
    server_uuid: null, cluster_id: null, duplicate_of: null, ...extra,
  });
  const mariaMember = (id, host, extra = {}) => member({
    profile_id: id, profile_name: id, host, engine: "mariadb", product: "MariaDB", version: "11.4.5",
    version_comment: "mariadb.org binary distribution", server_uuid: null, super_read_only: null, ...extra,
  });
  reports.map.map = {
    nodes: [mariaNode("maria-1", "10.0.0.31", { role: "source" }), mariaNode("maria-2", "10.0.0.32", { role: "replica", state: "connecting" })],
    edges: [{ from: "maria-2", to: "maria-1", kind: "replication", evidence: "server_id", verified: false, state: "connecting", label: "server ID match, not verified" }],
    clusters: [],
    notes: [
      { profile_id: "maria-1", message: "Map rows capped at 64 per member; some reported topology is omitted." },
      { profile_id: "maria-2", message: "This member could not confirm its own cluster membership." },
    ],
  };
  reports.map.members = [
    mariaMember("maria-1", "10.0.0.31", { role: "source", server_id: 1 }),
    mariaMember("maria-2", "10.0.0.32", {
      role: "replica", state: "connecting", server_id: 2,
      channels: [{ name: "", source_host: "10.0.0.31", source_port: 3306, source_uuid: null, source_server_id: 1, io_running: "Connecting", sql_running: "Yes", seconds_behind: null }],
    }),
  ];
  await h.refresh();
  await page.waitForSelector(nodeButton("maria-2"), { visible: true });
  const mariaLink = await page.$eval('.topology-map-list [data-edge-kind="replication"]', (e) => e.textContent);
  assert.match(mariaLink, /maria-2 → maria-1/);
  assert.match(mariaLink, /server ID match, not verified/, "the text list names the unverified ID match");
  assert.doesNotMatch(mariaLink, /address match/, "the generic address wording is not used for an ID match");
  assert.equal(await page.$eval(`${diagram} .topology-map-edge[data-verified="false"] > path`, (e) => e.getAttribute("stroke-dasharray")),
    "6 5", "the ID-only link keeps the dashed style");
  assert.match(await page.$eval(`${diagram} .topology-map-edge[data-verified="false"] title`, (e) => e.textContent),
    /server ID match, not verified/, "the tooltip names the unverified ID match");
  await page.click(nodeDetails("maria-2"));
  assert.match(await h.inspector(), /server ID match, not verified/, "the inspector names the unverified ID match");
  await page.click('.topology-place .inspector-close');
  // The cap note shows once, above the diagram; other notes stay in Notes.
  assert.equal(await page.evaluate(() => document.querySelector(".topology-place").textContent.split("Map rows capped at 64").length - 1),
    1, "the cap note shows once");
  assert.equal(await page.$$eval(".topology-map-caps p", (els) => els.filter((e) => e.textContent.includes("Map rows capped at 64")).length),
    1, "the cap note is above the diagram");
  const capsBeforeDiagram = await page.evaluate(() => {
    const caps = document.querySelector(".topology-map-caps");
    const el = document.querySelector(".topology-map-diagram");
    return !!(caps && el && (caps.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING));
  });
  assert.ok(capsBeforeDiagram, "the cap note sits above the diagram");
  assert.equal(await page.evaluate(() =>
    document.querySelector('.topology-map-section[aria-label="Notes"]').textContent.includes("Map rows capped at 64")),
    false, "the cap note is not repeated in Notes");
  assert.match(await page.$eval('.topology-map-section[aria-label="Notes"]', (e) => e.textContent),
    /could not confirm its own cluster membership/, "other notes stay in the Notes section");
  reports.map.map = originalMap;
  reports.map.members = originalMembers;
  await h.refresh();
  await page.waitForSelector(nodeButton("p-topo-2"), { visible: true });

  // --- A 4,000-node, 16,000-link map: the diagram caps links at 600;
  // text lists grow on demand and look up endpoint labels through one index.
  // Routing links keep this a wide map rather than a 4,000-level chain.
  const bigNodes = Array.from({ length: 4000 }, (_, i) =>
    makeNode(`big-${i}`, { label: `Server ${i}` }));
  const bigEdges = Array.from({ length: 16000 }, (_, i) =>
    link(`big-${i % 4000}`, `big-${(i + 1) % 4000}`, { kind: "proxy_route" }));
  reports.map.map = { nodes: bigNodes, edges: bigEdges, clusters: [], notes: [] };
  reports.map.members = bigNodes.map((node) => member({
    profile_id: node.profile_id, profile_name: node.label, host: node.host, role: node.role,
  }));
  const bigStart = Date.now();
  await h.refresh();
  await page.waitForSelector('.topology-map-list [data-node="big-0"]', { visible: true, timeout: 30000 });
  const bigElapsed = Date.now() - bigStart;
  assert.ok(bigElapsed < 10000, `a 4,000-node, 16,000-link map rendered within 10 s (took ${bigElapsed} ms)`);
  console.log(`topology-place: large map first render ${bigElapsed} ms`);
  const capText = await page.$eval(`${diagram} .topology-map-edge-cap`, (e) => e.textContent);
  assert.equal(capText, "Showing 600 of 16000 links; the text list below has all of them.", "the diagram names the cap");
  assert.equal(await page.evaluate(() =>
    document.querySelector(".topology-place").textContent.split("Showing 600 of 16000 links").length - 1),
    1, "the cap note shows once");
  const drawnEdges = await page.$$eval(`${diagram} svg .topology-map-edge`, (els) => els.length);
  assert.equal(drawnEdges, 600, "the diagram draws at most 600 links");
  const listedEdges = await page.$$eval('.topology-map-section[aria-label="Links"] [data-edge-kind]', (els) => els.length);
  assert.equal(listedEdges, 200, "the Links list initially renders 200 links");
  const linksSection = '.topology-map-section[aria-label="Links"]';
  const serversSection = '.topology-map-section[aria-label="Servers"]';
  assert.equal(await page.$$eval(`${serversSection} > ul > li`, (els) => els.length), 200,
    "the Servers list initially renders 200 nodes above the 500-node threshold");
  assert.match(await page.$eval(`${linksSection} li`, (e) => e.textContent), /Server 0 → Server 1/,
    "links use endpoint labels from the index");
  await clickText(linksSection, "Show 200 more");
  await page.waitForFunction(() => document.querySelectorAll('.topology-map-section[aria-label="Links"] li').length === 400);
  await clickText(serversSection, "Show 200 more");
  await page.waitForFunction(() => document.querySelectorAll('.topology-map-section[aria-label="Servers"] > ul > li').length === 400);
  // Reach the final server page and final link page. Yield between
  // native clicks so each update commits before requesting the next page.
  await page.evaluate(async () => {
    for (const label of ["Servers", "Links"]) {
      const section = document.querySelector(`.topology-map-section[aria-label="${label}"]`);
      while (section.querySelector(":scope > button")) {
        section.querySelector(":scope > button").click();
        await new Promise((resolve) => requestAnimationFrame(resolve));
      }
    }
  });
  assert.equal(await page.$$eval(`${serversSection} > ul > li`, (els) => els.length), 4000,
    "all servers remain reachable");
  assert.equal(await page.$$eval(`${linksSection} li`, (els) => els.length), 16000,
    "all links remain reachable");
  assert.equal(await page.$(`${serversSection} > button`), null, "no server button remains after the last page");
  assert.equal(await page.$(`${linksSection} > button`), null, "no link button remains after the last page");
  await h.refresh();
  await page.waitForFunction(() => document.querySelectorAll('.topology-map-section[aria-label="Links"] li').length === 200);
  assert.equal(await page.$$eval(`${serversSection} > ul > li`, (els) => els.length), 200,
    "Refresh resets both text lists to their first page");
  reports.map.map = originalMap;
  reports.map.members = originalMembers;
  await h.refresh();
  await page.waitForSelector(nodeButton("p-topo-2"), { visible: true });

  // --- Parameters: a row's inspector offers the rolling change; where it
  // cannot run the button stays focusable (aria-disabled) with the reason as
  // its hidden description and title, and click, Enter or Space opens the
  // shared WhyDisabled message, never a caption and never the sheet.
  await topoTab("Parameters");
  await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
  await clickText(".topology-place .drift-controls", "All");
  const changeButton = ".view-inspector .topology-member-actions button";
  const changeAction = () => page.$eval(changeButton, (e) => {
    const description = document.getElementById(e.getAttribute("aria-describedby") || "");
    return {
      disabled: e.disabled,
      ariaDisabled: e.getAttribute("aria-disabled"),
      title: e.title,
      descriptionHidden: !!description && description.classList.contains("visually-hidden"),
      descriptionText: (description?.textContent || "").trim(),
      captions: e.parentElement.querySelectorAll("p").length,
    };
  });
  await h.select('.topology-place tr[data-row-key="server_id"]');
  let action = await changeAction();
  assert.equal(action.disabled, false, "a per-server row's change button is not natively disabled");
  assert.equal(action.ariaDisabled, "true", "a per-server row cannot be changed as one");
  assert.equal(action.title, "Server identity: each member keeps its own value.", "the reason is the button's title");
  assert.equal(action.descriptionHidden, true, "the reason is the button's hidden description");
  assert.equal(action.descriptionText, "Server identity: each member keeps its own value.");
  assert.equal(action.captions, 0, "no caption text under the disabled button");
  await h.select('.topology-place tr[data-row-key="audit_log_encryption"]');
  action = await changeAction();
  assert.equal(action.ariaDisabled, "true", "a redacted row cannot be changed as one");
  assert.match(action.title, /A value was redacted, truncated or unavailable/);
  assert.equal(action.captions, 0, "no caption text under the disabled button");
  reports.parameters.effective_safety = { type: "production", read_only: true };
  await h.refresh();
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  action = await changeAction();
  assert.equal(action.disabled, false, "a Read-only block keeps the button focusable");
  assert.equal(action.ariaDisabled, "true", "a Read-only topology cannot change");
  assert.equal(action.title, "This topology is Read-only.", "the Read-only reason is the button's title");
  assert.equal(action.descriptionText, "This topology is Read-only.", "the Read-only reason is the hidden description");
  assert.equal(action.captions, 0, "no caption text under the disabled button");
  const openWhy = async (way) => {
    await page.$eval(changeButton, (b) => b.focus());
    if (way === "click") await page.$eval(changeButton, (b) => b.click());
    else await page.keyboard.press(way);
    await page.waitForSelector(".why-disabled:popover-open", { visible: true });
    const message = await page.$eval(".why-disabled:popover-open", (e) => e.textContent.replace(/\s+/g, " ").trim());
    assert.match(message, /This topology is Read-only\./, `${way} on the blocked change opens the message with the reason`);
    assert.equal(await page.$("dialog.rolling-change-sheet"), null, `${way} on the blocked change opens no change sheet`);
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector(".why-disabled:popover-open"), { timeout: 5000 });
    assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), "Change on every member…",
      `Escape after ${way} closes the message and keeps focus on the button`);
  };
  await openWhy("click");
  await openWhy("Enter");
  await openWhy("Space");
  reports.parameters.effective_safety = { type: "production", read_only: false };
  const beforeUnlockRefresh = topologyCalls.length;
  await h.refresh();
  await waitFor(() => topologyCalls.length === beforeUnlockRefresh + 1, "Parameters Refresh sent one read");
  await h.idle(".topology-place");

  // --- The rolling change sheet: value, mode and members, one review, apply
  // with progress, Stop, and the per-member result.
  const sheetSel = "dialog.rolling-change-sheet[open]";
  const sheetButton = async (text) => page.evaluate((t) => {
    const button = [...document.querySelectorAll("dialog.rolling-change-sheet .sheet-buttons button")]
      .find((b) => b.textContent.trim() === t);
    if (!button) return null;
    return { disabled: button.disabled };
  }, text);
  const sheetClick = async (text) => {
    const found = await page.evaluate((t) => {
      const button = [...document.querySelectorAll("dialog.rolling-change-sheet .sheet-buttons button, dialog.rolling-change-sheet .rolling-applying button")]
        .find((b) => b.textContent.trim() === t && !b.disabled);
      if (!button) return false;
      button.click();
      return true;
    }, text);
    assert.ok(found, `sheet button "${text}"`);
  };
  const sheetText = async () => page.$eval("dialog.rolling-change-sheet", (e) => e.textContent.replace(/\s+/g, " ").trim());
  const tickOf = (name) => page.evaluate((n) => {
    const label = [...document.querySelectorAll("dialog.rolling-change-sheet .rolling-members label")]
      .find((l) => l.textContent.includes(n));
    const input = label?.querySelector("input");
    return input ? { checked: input.checked, disabled: input.disabled } : null;
  }, name);
  const setTheme = (theme) => page.evaluate((t) => {
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem("myflames.theme", t); } catch { /* best effort */ }
  }, theme);
  const rollingShots = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "local", "topo-rolling");
  await fs.mkdir(rollingShots, { recursive: true });

  // Put the place in a known state before selecting max_connections: wait for
  // any active read, close an open detail inspector (retried Back or Escape),
  // switch to Parameters, and wait for the max_connections row to be visible.
  const closeDetailInspector = async () => {
    const pressEscapeOnInspector = async () => {
      await page.$eval(".topology-place .server-view", (section) => {
        const target = section.querySelector(".view-inspector.is-detail button, h2");
        if (target instanceof HTMLElement) target.focus();
      }).catch(() => {});
      await page.keyboard.press("Escape");
    };
    const waitClosed = () => page.waitForFunction(() => !document.querySelector(".view-inspector.is-detail"), { timeout: 5000 })
      .then(() => true, () => false);
    for (let attempt = 0; attempt < 3 && (await page.$(".view-inspector.is-detail")); attempt += 1) {
      const back = await page.$(".view-inspector.is-detail .detail-back");
      if (back) await back.click().catch(() => {});
      else await pressEscapeOnInspector();
      if (await waitClosed()) break;
    }
    if (await page.$(".view-inspector.is-detail")) {
      await pressEscapeOnInspector();
      await waitClosed();
    }
    assert.equal(await page.$(".view-inspector.is-detail"), null, "detail inspector closed before selecting max_connections");
  };
  await h.idle(".topology-place");
  await closeDetailInspector();
  await topoTab("Parameters");
  await page.waitForFunction(() =>
    document.querySelector('.topology-place .segmented button[data-value="parameters"][aria-pressed="true"]'));
  await h.idle(".topology-place");
  await closeDetailInspector();
  await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });

  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  assert.equal(await page.$eval(`${sheetSel} .rolling-field input`, (e) => e.value), "500", "prefilled with the most common current value");
  assert.deepEqual(await tickOf("db-1"), { checked: true, disabled: false },
    "a member already at the target stays ticked: the fresh plan, not the last read, marks it unchanged");
  assert.deepEqual(await tickOf("db-2"), { checked: true, disabled: false }, "a differing member starts ticked");
  assert.deepEqual(await tickOf("db-3"), { checked: false, disabled: true }, "a failed member is listed unticked and disabled");
  assert.deepEqual(await tickOf("db-4"), { checked: false, disabled: true }, "a not-reached member is listed unticked and disabled");
  assert.match(await sheetText(), /Access denied for user 'dba'@'10\.0\.0\.13'\./, "an excluded member keeps its reason");
  assert.match(await sheetText(), /This server now \(SET GLOBAL\)/);
  assert.match(await sheetText(), /Now and after restart \(SET PERSIST\)/);
  assert.match(await sheetText(), /After restart only \(SET PERSIST_ONLY\)/);
  await page.click(`${sheetSel} .rolling-field input`, { count: 3 });
  await page.type(`${sheetSel} .rolling-field input`, "400");
  assert.deepEqual(await tickOf("db-1"), { checked: true, disabled: false }, "editing the value keeps a differing member ticked");

  // Review: a refused member is listed with its reason and keeps Apply off.
  rollingPlanQueue.push(rollingPlan([plannedDb2(), refusedDb1()]));
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  assert.deepEqual(rollingCalls.plan[0].member_ids, ["p-topo-1", "p-topo-2"], "the review plans the ticked members");
  assert.deepEqual(await page.$$eval(`${sheetSel} .rolling-review-list li`, (els) => els.map((e) => e.dataset.member)),
    ["p-topo-2", "p-topo-1"], "the review lists the members in plan order");
  let text = await sheetText();
  assert.match(text, /SET PERSIST max_connections = 400;/, "the exact statement is shown");
  assert.match(text, /200 → 400/, "before and after are shown");
  assert.match(text, /Group Replication and InnoDB Cluster secondaries first, then the primary/, "the order rule is one sentence");
  assert.match(text, /The live member role is unavailable\./, "the refused member keeps its reason");
  assert.match(text, /Type mf-topo to confirm/, "a Production group asks for the typed name");
  assert.match(text, /Change max_connections on 2 of 4 members/, "the title counts the excluded members");
  assert.match(text, /Not changed: db-3, db-4\./, "the excluded members are named");
  assert.match(text, /Untick the refused servers and review again\./);
  assert.equal((await sheetButton("Apply")).disabled, true, "a refused member keeps Apply disabled");

  // Back, review again: the clean plan still needs the typed name and the
  // acknowledgement of the excluded members.
  await sheetClick("Back");
  await page.waitForSelector(`${sheetSel} .rolling-members`, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li[data-member="p-topo-2"]`, { visible: true });
  assert.deepEqual(await page.$$eval(`${sheetSel} .rolling-review-list li`, (els) => els.map((e) => e.dataset.member)),
    ["p-topo-2", "p-topo-1"], "the clean review keeps the plan order");
  assert.equal((await sheetButton("Apply")).disabled, true, "Apply waits for the typed name");
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  assert.equal((await sheetButton("Apply")).disabled, true, "the excluded members keep Apply waiting for the acknowledgement");
  assert.match(await sheetText(), /I understand db-3, db-4 will not be changed\./);
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  assert.equal((await sheetButton("Apply")).disabled, false, "the typed name and the acknowledgement unlock Apply");
  await setTheme("dark");
  await page.screenshot({ path: path.join(rollingShots, "review-1440-dark.png") });

  // Apply: progress names the member, Stop answers with its sentence, and the
  // partial result lists every member.
  applyDelay = 2500;
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  assert.ok(rollingCalls.progress.length > 0, "the sheet polls the progress of the apply");
  await sheetClick("Stop");
  await waitFor(() => rollingCalls.stop.length === 1, "Stop reaches the stop endpoint");
  assert.equal(rollingCalls.stop[0].progress_id, rollingCalls.apply[0].progress_id, "Stop names the apply's progress id");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("Stop requested. No later server will start; a statement already sent is not interrupted."));
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true, timeout: 10000 });
  text = await sheetText();
  assert.match(text, /The rolling change stopped\. Check each member result before reviewing another change\./, "the overall status is one sentence");
  assert.match(text, /Open the Audit log/, "the result links to the Audit log");
  assert.ok(await page.$(`${sheetSel} .rolling-result-list li[data-member="p-topo-2"][data-status="applied"]`), "db-2 applied");
  assert.ok(await page.$(`${sheetSel} .rolling-result-list li[data-member="p-topo-1"][data-status="not_sent"]`), "db-1 not sent");
  assert.match(text, /Not sent because this rolling change stopped\./);
  assert.match(text, /The reviewed value was applied\./);

  // The result at 720 px: no horizontal page scroll, light and dark.
  await page.setViewport({ width: 720, height: 520 });
  await setTheme("light");
  await pause(200);
  await page.screenshot({ path: path.join(rollingShots, "result-720-light.png") });
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    await pause(150);
    const metrics = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    assert.ok(metrics.scroll <= metrics.client, `the rolling result sheet at 720px (${theme}) has no horizontal page scroll`);
  }
  await setTheme("dark");
  await page.setViewport({ width: 1440, height: 900 });
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  assert.match(await placeText(), /Refresh reads the topology again/, "the Parameters tab offers Refresh after a change");

  // A stale review offers to review again.
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  applyReply = staleResult();
  applyDelay = 0;
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("The review changed or expired. Review the change again."));
  await sheetClick("Review again");
  await page.waitForSelector(`${sheetSel} .rolling-field input`, { visible: true });
  await sheetClick("Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  applyReply = null;

  // --- The review shows effect.text (never the raw object keys), each
  // member's own statement kind, and only the scopes its after names: a
  // MariaDB member in a persist plan shows its Global change and the
  // option-file line, not "Persisted: NULL → NULL".
  reports.parameters.members = members.map((m) => (m.profile_id === "p-topo-2"
    ? { ...m, engine: "mariadb", product: "MariaDB", version: "11.4.5" } : m));
  await h.refresh();
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  rollingPlanQueue.push(rollingPlan([
    rollingMember({
      profile_id: "p-topo-2", profile_name: "db-2", host: "10.0.0.12",
      status: "planned", statement: "SET GLOBAL max_connections = 400;", effective_mode: "global",
      before: { global: "200" }, after: { global: "400" },
      effect: { now: "200 to 400", after_restart: "option file", needs_restart: false,
        text: "Applies now; the option file keeps it after a restart." },
      caveats: ["Not persisted: add this line to the server's option file"],
      config_line: "max_connections = 400",
    }),
    rollingMember({
      profile_id: "p-topo-1", profile_name: "db-1", host: "10.0.0.11",
      status: "planned", statement: "SET PERSIST max_connections = 400;", effective_mode: "persist",
      before: { global: "500", persisted: null }, after: { global: "400", persisted: "400" },
      effect: { now: "500 to 400", after_restart: "400", needs_restart: false,
        text: "Applies now and stays after a restart." },
    }),
  ]));
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  text = await sheetText();
  assert.match(text, /Applies now; the option file keeps it after a restart\./, "effect.text is shown");
  assert.match(text, /Applies now and stays after a restart\./, "each member shows its own effect text");
  assert.doesNotMatch(text, /needs_restart/, "the raw effect object keys are never shown");
  const mariaLi = await page.$eval(`${sheetSel} .rolling-review-list li[data-member="p-topo-2"]`, (e) => e.textContent);
  assert.match(mariaLi, /SET GLOBAL/, "the MariaDB member names its own statement kind");
  assert.match(mariaLi, /Global: 200 → 400/, "the MariaDB member shows its Global change");
  assert.doesNotMatch(mariaLi, /Persisted/, "no empty Persisted line for a MariaDB member in a persist plan");
  assert.match(mariaLi, /max_connections = 400/, "the option-file line is shown");
  const mysqlLi = await page.$eval(`${sheetSel} .rolling-review-list li[data-member="p-topo-1"]`, (e) => e.textContent);
  assert.match(mysqlLi, /SET PERSIST/, "the MySQL member names SET PERSIST next to its statement");
  assert.match(mysqlLi, /Persisted: NULL → 400/, "the MySQL member shows its Persisted change");
  await sheetClick("Back");
  await sheetClick("Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  reports.parameters.members = members;
  await h.refresh();

  // --- The run outlives the sheet: switching the group keeps the banner in
  // the Topology place, and Show reopens the sheet with Stop still available.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  applyDelay = 8000;
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  // Switch the connection with the sheet open (the picker sits behind the
  // modal sheet, so click it directly): the sheet closes, the run goes on.
  await page.evaluate(() => document.querySelector(".window-toolbar .connection-pill").click());
  await page.waitForSelector(".window-toolbar .picker-panel", { visible: true });
  await page.select('.window-toolbar select[aria-label="Connection"]', "p-solo");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  // A single server's Topology is the cluster view, with the running change's
  // banner above it (runBanner on every layout of the place).
  await page.waitForSelector(".topology-place.is-single .rolling-run-banner", { visible: true });
  assert.match(await page.$eval(".topology-place.is-single .rolling-run-banner", (e) => e.textContent.replace(/\s+/g, " ").trim()),
    /Rolling change running: max_connections, server \d of 2\./, "the run shows on a single server");
  // The rest of this case reads the banner on the topology again.
  await chooseConnection(page, "p-topo-2");
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  await clickText(".topology-place", "Use topology mf-topo");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await page.waitForSelector(".topology-place .rolling-run-banner", { visible: true });
  const banner = () => page.$eval(".topology-place .rolling-run-banner", (e) => e.textContent.replace(/\s+/g, " ").trim());
  assert.match(await banner(), /Rolling change running: max_connections, server \d of 2\./);
  // The banner at 720 px: no horizontal page scroll, light and dark.
  await page.setViewport({ width: 720, height: 520 });
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    await pause(150);
    const metrics = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    assert.ok(metrics.scroll <= metrics.client, `the rolling banner at 720px (${theme}) has no horizontal page scroll`);
  }
  await page.setViewport({ width: 1440, height: 900 });
  await clickText(".topology-place .rolling-run-banner", "Show");
  await page.waitForSelector(sheetSel, { visible: true });
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  await sheetClick("Stop");
  await waitFor(() => rollingCalls.stop.length === 2, "Stop from the reopened sheet reaches the stop endpoint");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("Stop requested."),
    { timeout: 10000 });
  applyDelay = 0;
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true, timeout: 20000 });
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  assert.equal(await page.$(".topology-place .rolling-run-banner"), null, "closing the result clears the banner");

  // --- A lost apply reply: the sheet keeps polling the same progress id on
  // the original connection, Stop stays available, and the last progress
  // stands as the final state.
  await chooseConnection(page, "p-topo-2");
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  await clickText(".topology-place", "Use topology mf-topo");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await topoTab("Parameters");
  await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  // Freeze only Date.now: the polling timers still run normally. Advancing
  // this clock proves the 30 s grace without adding a 30 s wall-clock wait.
  await page.evaluate(() => {
    window.topologyRealNow = Date.now;
    window.topologyNow = Date.now();
    Date.now = () => window.topologyNow;
  });
  dropApply = true;
  progressReply = { phase: "unknown", states: [], status: null,
    profile_id: null, profile_name: null, message: null };
  const appliesBefore = rollingCalls.apply.length;
  await sheetClick("Apply");
  await waitFor(() => rollingCalls.apply.length === appliesBefore + 1, "the lost apply was sent");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("The server is not answering progress; the change may still be running."));
  await page.evaluate(() => { window.topologyNow += 20000; });
  const beforeUnknown20 = rollingCalls.progress.length;
  await waitFor(() => rollingCalls.progress.length > beforeUnknown20, "unknown progress was polled at 20 s");
  assert.equal(await page.$(`${sheetSel} .rolling-result`), null, "unknown for 20 s keeps the run active");
  assert.equal(await page.$eval(`${sheetSel} .rolling-applying button`, (e) => e.disabled), false,
    "Stop remains available while registration is unknown");
  assert.match(await sheetText(), /the change may still be running/, "unknown progress keeps the warning");
  assert.equal(rollingCalls.apply.length, appliesBefore + 1, "unknown progress never retries apply");
  progressReply = { phase: "sending", states: ["sent", "waiting"], status: null,
    profile_id: "p-topo-2", profile_name: "db-2", message: "db-2: sending." };
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  assert.equal(await page.$(`${sheetSel} .rolling-result`), null, "a real snapshot after 20 s continues the same run");
  await page.evaluate(() => { Date.now = window.topologyRealNow; });
  const pollsBefore = rollingCalls.progress.length;
  const stopLost = await page.$eval(`${sheetSel} .rolling-applying button`, (e) => e.disabled);
  assert.equal(stopLost, false, "Stop stays available after a lost reply");
  progressReply = { phase: "finished", states: ["done", "done"], status: "applied",
    profile_id: null, profile_name: null, message: "Finished: applied on 2 members." };
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("The result reply was lost; this is the last state the server reported."), { timeout: 10000 });
  assert.ok(rollingCalls.progress.length > pollsBefore, "the sheet kept polling after the lost reply");
  assert.equal(rollingCalls.progress.at(-1).progress_id, rollingCalls.apply.at(-1).progress_id,
    "the polls kept the apply's progress id");
  text = await sheetText();
  assert.match(text, /Open the Audit log/, "the lost reply links to the Audit log");
  assert.match(text, /Finished: applied on 2 members\./, "the last progress is the shown final state");
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));

  // --- A failed Stop shows its error and can be retried; only an
  // acknowledged Stop disables Stop.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  progressReply = { phase: "sending", states: ["sent", "waiting"], status: null,
    profile_id: "p-topo-2", profile_name: "db-2", message: "db-2: sending." };
  stopFailures = 1;
  applyDelay = 8000;
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  await sheetClick("Stop");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("Stop did not reach the server."), { timeout: 10000 });
  const stopRetry = await page.$eval(`${sheetSel} .rolling-applying button`, (e) => ({ disabled: e.disabled, label: e.textContent.trim() }));
  assert.deepEqual(stopRetry, { disabled: false, label: "Stop" }, "a failed Stop shows its error and stays available");
  await sheetClick("Stop");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("Stop requested."),
    { timeout: 10000 });
  const stopAcked = await page.$eval(`${sheetSel} .rolling-applying button`, (e) => e.disabled);
  assert.equal(stopAcked, true, "only an acknowledged Stop disables Stop");
  applyDelay = 0;
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true, timeout: 20000 });
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));

  // --- Two Apply clicks before React commits the busy state send one apply:
  // the run is single flight for its group.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  const appliesBeforeDouble = rollingCalls.apply.length;
  await page.evaluate(() => {
    const button = [...document.querySelectorAll("dialog.rolling-change-sheet .sheet-buttons button")]
      .find((b) => b.textContent.trim() === "Apply");
    button.click();
    button.click();
  });
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true, timeout: 10000 });
  assert.equal(rollingCalls.apply.length, appliesBeforeDouble + 1, "two Apply clicks send one apply");
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));

  // --- While Review reads the members and builds the review, the sheet says
  // so; it never reads as an apply.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  planDelay = 2500;
  await sheetClick("Review");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("Reading the selected servers and building the review"), { timeout: 10000 });
  assert.doesNotMatch(await sheetText(), /Applying the reviewed change/, "planning never reads as applying");
  planDelay = 0;
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await sheetClick("Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));

  // --- A slow apply can be left: after the slow-reply grace, Cancel becomes
  // Close and Escape closes the sheet; the run continues under the banner.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  applyDelay = 11000;
  progressReply = { phase: "sending", states: ["sent", "waiting"], status: null,
    profile_id: "p-topo-2", profile_name: "db-2", message: "db-2: sending." };
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.rolling-change-sheet .sheet-buttons button")]
    .some((b) => b.textContent.trim() === "Close"), { timeout: 15000 });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  // The inspector keeps the list hidden; the banner is there all the same.
  await page.waitForFunction(() => document.querySelector(".topology-place .rolling-run-banner"));
  assert.match(await banner(), /Rolling change running: max_connections/, "the run continues under the banner after Escape");
  applyDelay = 0;
  await page.waitForFunction(() => document.querySelector(".topology-place .rolling-run-banner")?.textContent.includes("finished"),
    { timeout: 10000 });
  await clickText(".topology-place .rolling-run-banner", "Show");
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true });
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  assert.equal(await page.$(".topology-place .rolling-run-banner"), null, "closing the result clears the banner");

  // --- A lost reply with failing progress polls: the run never ends on
  // failed polls, Stop stays available, and the sheet says the server is not
  // answering. Unknown progress stays active until 30 s after the lost
  // reply, then shows Audit. The Audit link closes before navigating.
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  await page.evaluate(() => {
    window.topologyRealNow = Date.now;
    window.topologyNow = Date.now();
    Date.now = () => window.topologyNow;
  });
  dropApply = true;
  progressFails = true;
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("The server is not answering progress; the change may still be running."), { timeout: 15000 });
  const silentStop = await page.$eval(`${sheetSel} .rolling-applying button`, (e) => e.disabled);
  assert.equal(silentStop, false, "Stop stays available while progress is not answering");
  await pause(4500);
  assert.equal(await page.$(`${sheetSel} .rolling-result`), null, "failed polls never end the run");
  const silentPolls = rollingCalls.progress.length;
  await waitFor(() => rollingCalls.progress.length > silentPolls, "the polls keep trying after a lost reply");
  progressFails = false;
  progressReply = { phase: "unknown", states: [], status: null, profile_id: null, profile_name: null, message: null };
  await page.evaluate(() => { window.topologyNow += 29999; });
  const beforeUnknown30 = rollingCalls.progress.length;
  await waitFor(() => rollingCalls.progress.length > beforeUnknown30, "unknown progress was polled before 30 s");
  assert.equal(await page.$(`${sheetSel} .rolling-result`), null, "unknown at 29,999 ms is not terminal");
  assert.equal(await page.$eval(`${sheetSel} .rolling-applying button`, (e) => e.disabled), false,
    "Stop stays available until the grace expires");
  await page.evaluate(() => { window.topologyNow += 1; });
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent
    .includes("The server no longer reports this change; check the Audit log for each member."), { timeout: 20000 });
  await page.evaluate(() => { Date.now = window.topologyRealNow; });
  assert.equal(await page.$(`${sheetSel} .rolling-applying`), null, "unknown at 30 s ends the run");
  assert.match(await sheetText(), /Open the Audit log/, "the unknown phase links to the Audit log");
  await page.evaluate(() => [...document.querySelectorAll("dialog.rolling-change-sheet .text-button")]
    .find((b) => b.textContent.trim() === "Open the Audit log").click());
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"),
    { timeout: 5000 });
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForFunction(() => document.querySelector(".topology-place .segmented"));
  assert.equal(await page.$(".topology-place .rolling-run-banner"), null, "the Audit link closed the sheet and the run");

  // --- A run is bound to its group incarnation: in mf-two the same
  // parameter does not attach mf-topo's run; the banner names mf-topo and
  // offers no Show.
  await topoTab("Parameters");
  await page.waitForFunction(() => document.querySelector('.topology-place tr[data-row-key="max_connections"]'));
  await h.select('.topology-place tr[data-row-key="max_connections"]');
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  await sheetClick("Review");
  await page.waitForSelector(`${sheetSel} .rolling-review-list li`, { visible: true });
  await page.type(`${sheetSel} .rolling-typed input`, "mf-topo");
  await page.click(`${sheetSel} .rolling-excluded input[type=checkbox]`);
  applyDelay = 20000;
  progressReply = { phase: "sending", states: ["sent", "waiting"], status: null,
    profile_id: "p-topo-2", profile_name: "db-2", message: "db-2: sending." };
  await sheetClick("Apply");
  await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("db-2: sending."),
    { timeout: 10000 });
  // Switch the connection with the run going (the picker sits behind the
  // modal sheet, so click it directly): the sheet closes, and another group
  // never attaches the run.
  await page.evaluate(() => document.querySelector(".window-toolbar .connection-pill").click());
  await page.waitForSelector(".window-toolbar .picker-panel", { visible: true });
  await page.select('.window-toolbar select[aria-label="Connection"]', "p-two-1");
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  await clickText(".topology-place", "Use topology mf-two");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-two"));
  await page.waitForSelector(".topology-place .segmented", { visible: true });
  await topoTab("Parameters");
  await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
  await page.waitForSelector(".topology-place .rolling-run-banner", { visible: true });
  assert.match(await banner(), /Rolling change running in topology mf-topo\./, "another group's run is its own banner");
  assert.equal(await page.$(".topology-place .rolling-run-banner button"), null, "another group's banner offers no Show");
  await page.evaluate(() => document.querySelector('.topology-place tr[data-row-key="max_connections"]').click());
  await page.waitForFunction(() => document.querySelector(".view-inspector .inspector-title"));
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
    .find((b) => b.textContent.trim() === "Change on every member…").click());
  await page.waitForSelector(sheetSel, { visible: true });
  text = await sheetText();
  assert.match(text, /A rolling change is already running in topology mf-topo: max_connections\./,
    "another group's run is named in the sheet");
  assert.doesNotMatch(text, /db-2: sending\./, "another group's run progress is never attached");
  await sheetClick("Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  await chooseConnection(page, "p-topo-2");
  await page.waitForSelector('.topology-place [data-testid="topology-lead"]', { visible: true });
  await clickText(".topology-place", "Use topology mf-topo");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await page.waitForSelector(".topology-place .rolling-run-banner", { visible: true });
  assert.match(await banner(), /Rolling change running: max_connections, server \d of 2\./,
    "back in mf-topo the run is attached again");
  applyDelay = 0;
  await page.waitForFunction(() => document.querySelector(".topology-place .rolling-run-banner")?.textContent.includes("finished"),
    { timeout: 30000 });
  await clickText(".topology-place .rolling-run-banner", "Show");
  await page.waitForSelector(`${sheetSel} .rolling-result`, { visible: true });
  await sheetClick("Close");
  await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
  assert.equal(await page.$(".topology-place .rolling-run-banner"), null, "closing the result clears the banner");

  // publishes and never clears the next read's spinner; the tab reads again.
  // (A literal second Refresh during a read is refused by the busy toolbar
  // button, so the supersede goes through the same readTab path instead.)
  await topoTab("Members");
  await page.waitForSelector('.topology-place tr[data-row-key="p-topo-2"]', { visible: true });
  reports.members = { ...reports.members, summary: { ...summary, text: "2 read, 1 failed, 1 not reached. Read again." } };
  const membersBefore = sections().filter((s) => s === "members").length;
  topologyDelay = 2000;
  await h.refresh();
  await waitFor(() => sections().filter((s) => s === "members").length === membersBefore + 1, "the slow Refresh read started");
  await page.waitForFunction(() => document.querySelector(".topology-place")?.textContent.includes("Reading 4 servers…"));
  await chooseConnection(page, "p-solo");
  await page.waitForSelector(".topology-place.is-single", { visible: true });
  await pause(2200);
  assert.equal(sections().filter((s) => s === "members").length, membersBefore + 1, "the aborted read never published");
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology mf-topo"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  // Changed: reopening the group opens on its default tab (Cluster once the
  // kind is known), so choose the Members tab again before it reads.
  await topoTab("Members");
  await waitFor(() => sections().filter((s) => s === "members").length === membersBefore + 2, "back on the group, the tab reads again");
  await page.waitForFunction(() => document.querySelector(".topology-place")?.textContent.includes("Reading 4 servers…"),
    { timeout: 5000 });
  await page.waitForFunction(() => document.querySelector(".topology-place .summary-line")?.textContent.includes("Read again."),
    { timeout: 10000 });
  topologyDelay = 0;

  // --- A group switch during a first read, and back: the tab reads again.
  topologyDelay = 2500;
  await topoTab("Plugins");
  await waitFor(() => sections().filter((s) => s === "plugins").length === 1, "the Plugins tab read on first show");
  await chooseConnection(page, "p-solo");
  await page.waitForSelector(".topology-place.is-single", { visible: true });
  topologyDelay = 0;
  await pause(2700);
  assert.equal(sections().filter((s) => s === "plugins").length, 1, "the aborted first read never published");
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology mf-topo"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await topoTab("Plugins");  // Changed: the group reopens on its default tab.
  await waitFor(() => sections().filter((s) => s === "plugins").length === 2, "back on the group, the shown tab reads again");
  await page.waitForSelector('.topology-place tr[data-row-key="plugin:audit_log"]', { visible: true });

  // --- A membership edit drops the old report and never reads on its own.
  await page.waitForSelector(".window-statusbar .statusbar-group-edit", { visible: true });
  await page.click(".window-statusbar .statusbar-group-edit");
  const editor = 'dialog.group-editor-sheet[open]';
  await page.waitForSelector(editor, { visible: true });
  await page.click(`${editor} .group-editor-item[data-profile-id="p-topo-4"] input[type="checkbox"]`);
  await clickText(editor, "Save topology");
  await page.waitForFunction(() => !document.querySelector("dialog.group-editor-sheet"));
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo · 3 servers"));
  await page.waitForSelector(".topology-place .view-empty", { visible: true });
  assert.match(await placeText(), /Read the topology/, "the edited group's old report is dropped");
  await pause(800);
  assert.equal(sections().filter((s) => s === "plugins").length, 2, "the membership edit never reads on its own");
  await h.refresh();
  await waitFor(() => sections().filter((s) => s === "plugins").length === 3, "Refresh reads the edited group");

  // --- An endpoint edit of a non-active member changes the report key too:
  // the reports are dropped, and the edit never starts a read on its own.
  profiles.find((p) => p.id === "p-topo-3").host = "10.0.0.113";
  await page.click(".window-statusbar .statusbar-group-edit");
  await page.waitForSelector(editor, { visible: true });
  await clickText(editor, "Save topology");
  await page.waitForFunction(() => !document.querySelector("dialog.group-editor-sheet"));
  await page.waitForSelector(".topology-place .view-empty", { visible: true });
  assert.match(await placeText(), /Read the topology/, "an endpoint edit drops the old report");
  const readsAfterEndpointEdit = topologyCalls.length;
  await pause(800);
  assert.equal(topologyCalls.length, readsAfterEndpointEdit, "an endpoint edit never reads on its own");
  await h.refresh();
  await waitFor(() => topologyCalls.length === readsAfterEndpointEdit + 1, "Refresh reads the group after an endpoint edit");
  assert.equal(topologyCalls.at(-1).section, "plugins", "Refresh re-reads the tab on screen");
  profiles.find((p) => p.id === "p-topo-3").host = "10.0.0.13";

  // --- Opening another group from Home never reads the previous group.
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="query"]');
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology mf-topo"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await page.click('.main-nav button[data-place="home"]');
  const twoCard = '[data-testid="home-group-connections"] .group-connection-row[data-group="mf-two"]';
  await page.waitForSelector(`${twoCard} button[data-action="open-group"]`, { visible: true });
  const readsBeforeOpen = topologyCalls.length;
  connectDelay = 1000;
  await page.click(`${twoCard} button[data-action="open-group"]`);
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-two"),
    { timeout: 10000 });
  connectDelay = 0;
  await waitFor(() => topologyCalls.length > readsBeforeOpen, "Topology read the newly opened group");
  assert.ok(topologyCalls.slice(readsBeforeOpen).every((c) => c.connection.group_name === "mf-two"),
    "opening mf-two from Home never read the previous group");

  // --- Busy is per tab: a slow Map read keeps its own busy slot while the
  // Members read starts and finishes, so back on Map the place is still
  // busy (never a Load button, never a duplicate read).
  await page.reload({ waitUntil: "networkidle0" });
  topologySectionDelay.map = 4000;
  const mapReadsBeforeBusy = sections().filter((s) => s === "map").length;
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology mf-topo"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-topo"));
  await page.click('.main-nav button[data-place="topology"]');
  await waitFor(() => sections().filter((s) => s === "map").length === mapReadsBeforeBusy + 1, "the slow Map read started");
  await topoTab("Members");
  await page.waitForSelector('.topology-place tr[data-row-key="p-topo-2"]', { visible: true, timeout: 15000 });
  await topoTab("Map");
  await page.waitForFunction(() => /Reading \d+ servers…/.test(document.querySelector(".topology-place")?.textContent || ""),
    { timeout: 5000 });
  assert.equal(await page.$(".topology-place .view-empty"), null, "a tab still reading never offers Load");
  await page.waitForSelector('.topology-map-list [data-node="p-topo-2"]', { visible: true, timeout: 15000 });
  await pause(500);
  assert.equal(sections().filter((s) => s === "map").length, mapReadsBeforeBusy + 1,
    "no duplicate Map read while it was reading");
  topologySectionDelay.map = 0;

  // --- No connection: deleting the saved connection in use leaves an empty
  // connection, and the place shows the usual no-connection state.
  await chooseConnection(page, "p-topo-4");
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector(".connection-row", { visible: true });
  await connectionAction(page, "db-4", "Delete");
  await page.waitForSelector("dialog[open]", { visible: true });
  await page.evaluate(() => [...document.querySelectorAll("dialog[open] .sheet-buttons button")]
    .find((b) => b.textContent.trim() === "Delete connection").click());
  await page.waitForFunction(() => !document.querySelector("dialog[open]"));
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector(".topology-place .view-empty", { visible: true });
  await page.waitForFunction(() => document.querySelector(".topology-place")?.textContent.includes("Connect to a server to read its topology."));

  assert.deepEqual(h.errors, [], "no page errors");
  console.log("topology-place: all checks passed");
} finally {
  await h.close();
}
