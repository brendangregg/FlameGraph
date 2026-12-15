// Topology connection groups (myflames 3.4.3 section 4):
// 1. Group field in Connections editor, datalist of existing groups, help text,
//    save through /api/profiles/save, and group shown in the connection list
//    and connection picker.
// 2. ConnectionGroupBar in Cluster, Replication, ProxySQL and Readyset places:
//    - group set with read outcomes (read, not_reached, failed)
//    - join callout with Add to G and Not now (persists until app restart)
//    - suggestions with Review… sheet, ungrouped items pre-ticked, type pills, address,
//      current group, evidence text, editable group name pre-filled from
//      suggested_name, moves from another group unticked and disclosed
//    - no group and no suggestions with Create a group…
//    - unsaved connections never acquire a saved identity by name or endpoint
//    - busy, result and error states on /api/profiles/group, then re-read
// 3. layoutMatrix on the bar and on the open sheet (1440/720 x light/dark).
// 4. The Topology map on a Group connection: a member card opens that
//    member's place (Readyset, ProxySQL, Cluster, Replication or Server),
//    with a Details button that keeps the inspector, a per-place member note,
//    focus that follows the navigation, and a Back to Topology chip that
//    keeps the map's selection and returns focus to the card.
import assert from "node:assert/strict";
import path from "node:path";
import { chooseConnection, connectionOption, layoutMatrix, openConnectionPicker } from "./chrome-helpers.mjs";
import { load, open, pause, setUiPreferences } from "./perf-harness.mjs";

const clusterBase = await load("cluster-ic-8.4-healthy.json");
const replicationBase = await load("replication-mysql-8.4-healthy.json");
const replicationError = await load("replication-mysql-8.4-gtid-error.json");
const proxysqlBase = await load("proxysql-lab.json");
const readysetBase = await load("readyset-lab.json");
const healthBase = await load("health-mysql-8.4.json");
const lifecycleTools = await load("lifecycle-tools-mysql.json");
const lifecycleJobRunning = await load("lifecycle-job-dump-running.json");
const lifecycleJobCancelled = await load("lifecycle-job-dump-cancelled.json");
const lifecycleJobDone = await load("lifecycle-job-dump-done.json");
const lifecycleDumpPlan = await load("lifecycle-plan-dump.json");
lifecycleDumpPlan.review_token = "round2-dump-review";
lifecycleTools.default_dump_parent = "/tmp/myflames-browser-dumps";

const profiles = [
  {
    id: "p-ic-1",
    name: "cluster-ic-1",
    host: "10.0.0.11",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "production",
    read_only: false,
    group: "mf-ic",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  },
  {
    id: "p-ic-2",
    name: "cluster-ic-2",
    host: "10.0.0.12",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "development",
    read_only: false,
    group: "",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  },
  {
    id: "p-ic-3",
    name: "cluster-ic-3",
    host: "10.0.0.13",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "production",
    read_only: false,
    group: "legacy-ic",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  },
  {
    id: "p-solo",
    name: "solo-db",
    host: "10.0.0.99",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "development",
    read_only: false,
    group: "",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  },
];

const saveCalls = [];
const groupCalls = [];
const replicationReads = [];
const proxysqlReads = [];
let groupError = "";
let profilesFail = false;
let holdNav3LoopFailure = false;
let failNav2JobsList = false;
let lifecycleListReply = null;
let nextLifecycleStart = null;
let navGroupMemberIds = null;
let profilesListCalls = 0;
let onGroupSuccess = null;
let replicationReport = structuredClone(replicationBase);
let replicationReportFor = null;
let proxysqlReport = structuredClone(proxysqlBase);

// Section 8 (Topology map navigation): the Group connection mf-nav, its Map
// report and the reads of the member places it opens.
const connectCalls = [];
const topologyCalls = [];
const readysetReads = [];
const healthReads = [];
const loopRegistry = new Map();
const loopStarts = [];
const loopStatusReads = [];
const loopStops = [];
let loopReviewBody, skipReviewBody;
const lifecycleJobs = new Map();
const lifecycleJobLists = [];
const lifecycleStatusReads = [];
const lifecycleCancels = [];
const loopEndpoint = (c) => `${c?.host}:${c?.port}:${c?.user}`;
// Lifecycle ownership can survive a saved endpoint edit. Capture the original
// owner and start address before an edit, as the backend does at job creation.
const lifecycleOwners = new Map();
const lifecycleStatusFailures = new Set();
const lifecycleCancelFailures = new Map();
function matchingLifecycleJobs(connection) {
  const current = profiles.find(p => p.id === connection?.profile_id && loopEndpoint(p) === loopEndpoint(connection));
  const matches = [];
  for (const [ep, jobs] of lifecycleJobs) {
    for (const job of jobs) {
      let owner = lifecycleOwners.get(job.id);
      if (!owner) {
        const profile = profiles.find(p => loopEndpoint(p) === ep);
        const start = job.started_on || { host: profile?.host || connection.host, port: profile?.port || connection.port };
        owner = { profileId: profile?.id || "", started_on: { ...start } };
        lifecycleOwners.set(job.id, owner);
      }
      const owner_match = ep === loopEndpoint(connection) ? "endpoint"
        : current && owner.profileId === current.id ? "saved_connection" : null;
      if (owner_match) matches.push({ ep, job: { ...job, started_on: { ...owner.started_on }, owner_match } });
    }
  }
  return matches;
}
const loopRunning = await load("replication-loop-running.json");
const loopStopped = await load("replication-loop-stopped.json");
function navMember(over) {
  return {
    profile_id: "", profile_name: "", host: "", port: 3306,
    safety: { type: "production", read_only: false },
    outcome: "read", message: "Read from this member.", elapsed_s: 0.1,
    engine: "mysql", product: "MySQL", version: "8.4.6", version_comment: "MySQL Community Server - GPL",
    server_uuid: null, server_id: null, hostname: null,
    read_only: false, read_only_value: "OFF", super_read_only: false,
    role: "standalone", state: "reachable", lag: null, behind: null, behind_reason: null, channels: [],
    duplicate_of: null, ...over,
  };
}
const navMembers = [
  navMember({ profile_id: "p-nav-1", profile_name: "nav-db-1", host: "10.0.1.11", role: "primary", state: "ONLINE", server_uuid: "11111111-1111-1111-1111-1111111111aa" }),
  navMember({ profile_id: "p-nav-2", profile_name: "nav-db-2", host: "10.0.1.12", role: "source", state: "running", server_uuid: "22222222-2222-2222-2222-2222222222aa" }),
  navMember({ profile_id: "p-nav-3", profile_name: "nav-db-3", host: "10.0.1.13", server_uuid: "33333333-3333-3333-3333-3333333333aa" }),
  navMember({ profile_id: "p-nav-proxy", profile_name: "nav-proxy", host: "10.0.1.14", port: 6032, engine: null, product: "ProxySQL Admin", version: "2.5.1", version_comment: null, role: "proxy" }),
  navMember({ profile_id: "p-nav-rs", profile_name: "nav-rs", host: "10.0.1.15", port: 3307, engine: null, product: "Readyset", version: "2410.30", version_comment: null, role: "cache" }),
];
function navMapNode(over) {
  return {
    id: "", kind: "member", profile_id: "", label: "", host: "", port: 3306,
    engine: "mysql", product: "MySQL", version: "8.4.6", role: "standalone",
    state: "reachable", outcome: "read", server_uuid: null, cluster_id: null, duplicate_of: null,
    ...over,
  };
}
const navMapReport = {
  schema_version: "topology-group-1.0", section: "map", group_name: "mf-nav",
  taken_at: "2026-11-26T12:00:00Z", elapsed_s: 0.3,
  effective_safety: { type: "production", read_only: false },
  active_member_profile_id: "p-nav-1", primary_profile_id: "p-nav-1",
  members: navMembers,
  summary: { read: 5, failed: 0, not_reached: 0, versions: ["8.4.6"], text: "5 read." },
  map: {
    nodes: [
      navMapNode({ id: "p-nav-proxy", profile_id: "p-nav-proxy", label: "nav-proxy", host: "10.0.1.14", port: 6032, engine: null, product: "ProxySQL Admin", version: "2.5.1", role: "proxy" }),
      navMapNode({ id: "p-nav-rs", profile_id: "p-nav-rs", label: "nav-rs", host: "10.0.1.15", port: 3307, engine: null, product: "Readyset", version: "2410.30", role: "cache" }),
      navMapNode({ id: "p-nav-1", profile_id: "p-nav-1", label: "nav-db-1", host: "10.0.1.11", role: "primary", state: "ONLINE", server_uuid: "11111111-1111-1111-1111-1111111111aa" }),
      navMapNode({ id: "p-nav-2", profile_id: "p-nav-2", label: "nav-db-2", host: "10.0.1.12", role: "source", state: "running", server_uuid: "22222222-2222-2222-2222-2222222222aa" }),
      navMapNode({ id: "p-nav-3", profile_id: "p-nav-3", label: "nav-db-3", host: "10.0.1.13", server_uuid: "33333333-3333-3333-3333-3333333333aa" }),
      { id: "peer:10.0.0.88:3306", kind: "peer", profile_id: null, label: "10.0.0.88:3306", host: "10.0.0.88", port: 3306, server_uuid: null, seen_by: ["p-nav-2"], reason: "Not in this topology" },
    ],
    edges: [
      { from: "p-nav-proxy", to: "p-nav-rs", kind: "proxy_route", evidence: "endpoint", verified: true, state: "ONLINE", label: "ProxySQL route" },
      { from: "p-nav-rs", to: "p-nav-1", kind: "cache_upstream", evidence: "server_uuid", verified: true, state: "running", label: "Cache upstream" },
      { from: "p-nav-2", to: "p-nav-3", kind: "replication", evidence: "server_uuid", verified: true, state: "running", label: "Replication" },
      { from: "p-nav-2", to: "peer:10.0.0.88:3306", kind: "replication", evidence: "endpoint", verified: false, state: null, label: "Replication" },
    ],
    clusters: [],
    notes: [],
  },
};

const h = await open("/api/live/cluster", "topology-groups", {
  "/api/profiles/list": () => {
    profilesListCalls += 1;
    if (profilesFail) {
      return { status: 500, body: { error: "The workspace store is busy." } };
    }
    return {
      status: 200,
      body: {
        items: profiles,
        secret_store: {
          backend: "vault",
          label: "myflames encrypted vault",
          available: true,
        },
      },
    };
  },
  "/api/profiles/save": (body) => {
    saveCalls.push(body);
    const val = body.value || {};
    const id = body.id || `p-saved-${saveCalls.length}`;
    const existing = profiles.find((p) => p.id === id);
    const record = {
      ...(existing || {}),
      id,
      name: (val.name || val.host || "unnamed").trim(),
      host: val.host || "127.0.0.1",
      port: Number(val.port) || 3306,
      user: val.user || "",
      database: val.database || "",
      ssl_mode: val.ssl_mode || "PREFERRED",
      ssl_ca: val.ssl_ca || "",
      type: val.type === "development" ? "development" : "production",
      read_only: val.read_only === true,
      group:
        typeof val.group === "string"
          ? val.group.trim()
          : existing?.group || "",
      remember_password: Boolean(body.remember_password),
      has_saved_password: Boolean(body.remember_password),
      secret_backend: "vault",
      secret_backend_label: "myflames encrypted vault",
    };
    if (existing) Object.assign(existing, record);
    else profiles.push(record);
    return { status: 200, body: record };
  },
  "/api/profiles/group": (body) => {
    groupCalls.push(body);
    if (groupError) {
      return { status: 400, body: { error: groupError } };
    }
    const ids = Array.isArray(body.profile_ids) ? body.profile_ids : [];
    const targetGroup = typeof body.group === "string" ? body.group.trim() : "";
    for (const id of ids) {
      const found = profiles.find((p) => p.id === id);
      if (found) found.group = targetGroup;
    }
    if (onGroupSuccess) onGroupSuccess(body);
    return { status: 200, body: { updated: ids, group: targetGroup } };
  },
  // The group editor sheet (Edit group…): an unticked member leaves the group.
  "/api/profiles/groups/save": (body) => {
    const name = (body.name || "").trim();
    const previous = (body.previous_name || "").trim() || name;
    const ids = new Set(Array.isArray(body.profile_ids) ? body.profile_ids : []);
    for (const p of profiles) {
      if (ids.has(p.id)) p.group = name;
      else if ((p.group || "") === previous) p.group = "";
    }
    return { status: 200, body: { group: name, name, profile_ids: [...ids], updated: [...ids] } };
  },
  "/api/live/replication": (body) => {
    replicationReads.push(body);
    return { status: 200, body: replicationReportFor ? replicationReportFor(body) : replicationReport };
  },
  "/api/live/replication/skip-loop/review": (body) => {
    loopReviewBody = structuredClone(body);
    assert.ok(body.first_failure && body.statements.length, "Loop review binds the displayed first failure and SQL");
    assert.ok(body.codes.length, "Loop review is requested only after choosing errors");
    return { status: 200, body: { review_token: "review-loop" } };
  },
  "/api/live/replication/skip/review": (body) => {
    skipReviewBody = structuredClone(body);
    assert.ok(body.expect && body.statements.length, "Skip review binds the displayed failed transaction and SQL");
    return { status: 200, body: { review_token: "review-skip" } };
  },
  "/api/live/replication/skip-loop/start": (body) => {
    assert.equal(body.review_token, "review-loop", "Start passes the loop review token");
    const { review_token, confirmed, ...details } = body;
    assert.deepEqual(details, loopReviewBody, "Start exactly echoes the on-demand review");
    loopStarts.push(body);
    const running = structuredClone(loopRunning);
    loopRegistry.set(loopEndpoint(body.connection), [running]);
    return { status: 200, body: running };
  },
  "/api/live/replication/skip-loop/status": (body) => {
    loopStatusReads.push(body);
    if (holdNav3LoopFailure && body.connection?.profile_id === "p-nav-3") {
      return { status: 500, body: { error: "The workspace is busy." } };
    }
    return { status: 200, body: { schema_version: "replication-skip-loop-1.0", loops: loopRegistry.get(loopEndpoint(body.connection)) || [] } };
  },
  "/api/live/replication/skip-loop/stop": (body) => {
    assert.equal(body.connection.password, "", "Skip loop stop never carries another member's typed password");
    loopStops.push(body);
    loopRegistry.set(loopEndpoint(body.connection), [structuredClone(loopStopped)]);
    return { status: 200, body: structuredClone(loopStopped) };
  },
  "/api/lifecycle/tools": () => ({ status: 200, body: lifecycleTools }),
  "/api/files/local/list": body => ({ status: 200, body: {
    path: body.path || "/tmp/myflames-browser-dumps", home: "/tmp", entries: [], transfers: false,
  } }),
  "/api/lifecycle/jobs": (body) => {
    assert.ok(!body.connection.password, "registry listing never carries a typed password");
    lifecycleJobLists.push(body);
    const reply = lifecycleListReply?.(body);
    if (reply) return reply;
    if (failNav2JobsList && body.connection?.profile_id === "p-nav-2") {
      return { status: 500, body: { error: "The workspace is busy." } };
    }
    return {
      status: 200,
      body: { schema_version: "lifecycle-jobs-1.0", jobs: matchingLifecycleJobs(body.connection).map(m => m.job) },
    };
  },
  "/api/lifecycle/status": (body) => {
    assert.ok(!body.connection.password, "registry status never carries another member's typed password");
    lifecycleStatusReads.push(body);
    if (lifecycleStatusFailures.has(body.id)) return { status: 500, body: { error: "Synthetic registry status failure." } };
    const match = matchingLifecycleJobs(body.connection).find(m => m.job.id === body.id);
    return match ? { status: 200, body: match.job } : { status: 400, body: { error: "No such job." } };
  },
  "/api/lifecycle/prepare": () => ({ status: 200, body: lifecycleDumpPlan }),
  "/api/lifecycle/start": (body) => {
    assert.ok(nextLifecycleStart, "the test explicitly queued a reviewed start");
    const started = { ...nextLifecycleStart, started_on: { host: body.connection.host, port: body.connection.port } };
    nextLifecycleStart = null;
    const ep = loopEndpoint(body.connection);
    lifecycleJobs.set(ep, [...(lifecycleJobs.get(ep) || []), started]);
    lifecycleOwners.set(started.id, { profileId: body.connection.profile_id, started_on: { ...started.started_on } });
    return { status: 200, body: started };
  },
  "/api/lifecycle/cancel": (body) => {
    assert.equal(body.connection.password, "", "Maintenance cancel never carries another member's typed password");
    lifecycleCancels.push(body);
    const failure = lifecycleCancelFailures.get(body.id);
    if (failure) return failure;
    const match = matchingLifecycleJobs(body.connection).find(m => m.job.id === body.id);
    if (!match) return { status: 400, body: { error: "No such job." } };
    const cancelled = { ...match.job, ...structuredClone(lifecycleJobCancelled), id: body.id,
      started_on: match.job.started_on, owner_match: match.job.owner_match };
    lifecycleJobs.set(match.ep, (lifecycleJobs.get(match.ep) || []).map((j) => (j.id === body.id ? cancelled : j)));
    return { status: 200, body: cancelled };
  },
  "/api/live/proxysql": (body) => {
    proxysqlReads.push(body);
    return { status: 200, body: proxysqlReport };
  },
  "/api/connect": (body) => {
    connectCalls.push(body);
    const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
    const grouped = profiles.filter((p) => (p.group || "") === name && (!navGroupMemberIds || name !== "mf-nav" || navGroupMemberIds.includes(p.id)));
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
        primary_profile_id: active.id,
        members: grouped.map((m) => ({
          profile_id: m.id,
          profile_name: m.name,
          host: m.host,
          port: m.port,
          safety: { type: m.type, read_only: !!m.read_only },
          server_uuid: null,
          role: m.id === active.id ? "PRIMARY" : "SECONDARY",
          state: null,
          reachable: body.probe_members === true ? true : null,
        })),
      },
    } };
  },
  "/api/live/topology": (body) => {
    topologyCalls.push(body);
    assert.equal(body.connection.group_name, "mf-nav", "the map read names its group");
    assert.equal(body.section, "map", "only the Map tab is read here");
    return { status: 200, body: navMapReport };
  },
  "/api/live/readyset": (body) => {
    readysetReads.push(body);
    return { status: 200, body: readysetBase };
  },
  "/api/live/health": (body) => {
    healthReads.push(body);
    return { status: 200, body: healthBase };
  },
});

const { page, state } = h;

// The Cluster place moved into Topology: open Topology and, on a Group
// connection, its Cluster tab (a single server shows the cluster view directly).
async function openCluster(page) {
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector(".topology-place", { visible: true });
  const tab = await page.$('[aria-label="Topology sections"] button[data-value="cluster"]');
  if (tab && (await tab.evaluate((b) => b.getAttribute("aria-pressed"))) !== "true") await tab.click();
  await page.waitForSelector('.server-view[data-view="cluster"]', { visible: true });
}
const clusterView = '.server-view[data-view="cluster"]';
const writtenShots = [];

async function refreshClusterTo(report) {
  const before = state.seen.length;
  state.fallback = { status: 200, body: report };
  await h.refresh();
  for (let i = 0; i < 60 && state.seen.length === before; i++) await pause(20);
  assert.equal(state.seen.length, before + 1, "Refresh reads the cluster once");
  await page.waitForFunction(
    (sel) => !document.querySelector(`${sel} .spinner`) && document.querySelector(`${sel} .summary-line`),
    {},
    clusterView,
  );
  await pause(120);
}

try {
  await page.reload({ waitUntil: "networkidle0" });

  // ---------------------------------------------------------------------------
  // 1. Connections editor, list and picker
  // ---------------------------------------------------------------------------
  // The Connections editor lives on the Home place (no sub-section buttons):
  // open Home through the places navigation, as connections.mjs does.
  await page.waitForSelector('.main-nav button[data-place="home"]', { visible: true });
  if (!(await page.$('.main-nav button[data-place="home"].active'))) {
    await page.click('.main-nav button[data-place="home"]');
  }
  await page.waitForSelector('.server-view[data-view="connections"] tbody tr[data-row-key="p-ic-1"]');

  // List shows the group badge next to the connection name.
  const listGroupTags = await page.$$eval(
    '.server-view[data-view="connections"] tbody tr[data-row-key="p-ic-1"] .connection-group-tag',
    (els) => els.map((e) => e.textContent.trim()),
  );
  assert.deepEqual(listGroupTags, ["mf-ic"], "Connection list shows the group next to the name");

  // Edit solo-db: verify Group field, datalist of existing groups, and help text.
  await page.click('.server-view[data-view="connections"] tbody tr[data-row-key="p-solo"] .connection-actions');
  await page.waitForSelector('.connection-menu button[aria-label="Edit solo-db"]', { visible: true });
  await page.click('.connection-menu button[aria-label="Edit solo-db"]');
  await page.waitForSelector('#connection-group-hint', { visible: true });

  const hintText = await page.$eval('#connection-group-hint', (el) => el.textContent.trim());
  assert.equal(
    hintText,
    "Connections in the same topology may be read together to draw a cluster or replication environment. myflames never reads a saved connection outside the topology of the connection in use.",
  );

  const datalistOptions = await page.$$eval(
    '#connection-group-list option',
    (els) => els.map((e) => e.value),
  );
  assert.deepEqual(datalistOptions, ["legacy-ic", "mf-ic"], "Existing group names are offered in the datalist");

  // Type a new group name and save through /api/profiles/save.
  await page.evaluate(() => {
    const input = document.querySelector('input[list="connection-group-list"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, "stage-topo");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await page.evaluate(() => {
    const btn = [...document.querySelectorAll('.connection-panel .button-row button')].find(
      (b) => b.textContent.trim() === "Save connection",
    );
    btn.click();
  });
  for (let i = 0; i < 40 && saveCalls.length === 0; i++) await pause(25);
  assert.equal(saveCalls.length, 1, "Save connection calls /api/profiles/save");
  assert.equal(saveCalls[0].id, "p-solo");
  assert.equal(saveCalls[0].value.group, "stage-topo", "Group field saves through profile save");

  // Verify the updated group shows in the connection list and picker.
  await page.waitForFunction(
    () =>
      document
        .querySelector('.server-view[data-view="connections"] tbody tr[data-row-key="p-solo"] .connection-group-tag')
        ?.textContent?.trim() === "stage-topo",
  );
  // Reset solo-db's group to "" for the topology discovery scenarios below.
  profiles.find((p) => p.id === "p-solo").group = "";

  // The connection picker lives in the toolbar of a connection place, never on
  // Home (main.tsx connectionPlace): open the Query editor, as connections.mjs
  // does for its picker checks.
  await page.click('.main-nav button[data-place="query"]');
  await page.waitForSelector('.window-toolbar .connection-pill', { visible: true });

  // Select cluster-ic-1 in the connection picker and verify the picker pill and option show its group.
  await chooseConnection(page, await connectionOption(page, "cluster-ic-1"));
  const pillGroup = await page.$eval(
    '.window-toolbar .connection-pill .connection-group-tag',
    (el) => el.textContent.trim(),
  );
  assert.equal(pillGroup, "mf-ic", "Connection picker pill shows the active topology");
  await openConnectionPicker(page);
  const pickerOptionTexts = await page.$$eval(
    '.window-toolbar select[aria-label="Connection"] option',
    (els) => els.map((e) => e.textContent.trim()),
  );
  assert.ok(
    pickerOptionTexts.includes("cluster-ic-1 (mf-ic)"),
    `Picker options include group name: ${pickerOptionTexts.join(", ")}`,
  );
  await page.keyboard.press("Escape");

  // ---------------------------------------------------------------------------
  // 2. Cluster place — State 1: group set with read outcomes (read, not_reached, failed)
  // ---------------------------------------------------------------------------
  const reportGroupRead = {
    ...structuredClone(clusterBase),
    connection_group: {
      name: "mf-ic",
      read: [
        { id: "p-ic-2", name: "cluster-ic-2", type: "development", outcome: "read" },
        { id: "p-ic-3", name: "cluster-ic-3", type: "production", outcome: "read" },
        {
          id: "p-ic-router",
          name: "cluster-ic-router",
          type: "production",
          outcome: "not_reached",
          message: "connection timed out",
        },
        {
          id: "p-ic-4",
          name: "cluster-ic-4",
          type: "production",
          outcome: "failed",
          message: "Access denied",
        },
      ],
      suggestions: [],
      join: [],
      suggested_name: "mf-ic",
    },
  };
  state.fallback = { status: 200, body: reportGroupRead };
  await openCluster(page);
  await page.waitForSelector(`${clusterView} .connection-group-bar [data-state="group-read"]`, { visible: true });

  const barText1 = await page.$eval(
    `${clusterView} .connection-group-bar`,
    (el) => el.textContent.replace(/\s+/g, " ").trim(),
  );
  assert.match(barText1, /Topology mf-ic · read cluster-ic-2, cluster-ic-3/);
  assert.match(barText1, /cluster-ic-router not reached: connection timed out/);
  assert.match(barText1, /cluster-ic-4 failed: Access denied/);

  // Verify the bar is positioned above .cluster-topology.
  const barAboveTopology = await page.evaluate((sel) => {
    const bar = document.querySelector(`${sel} .connection-group-bar`).getBoundingClientRect();
    const topo = document.querySelector(`${sel} .cluster-topology`).getBoundingClientRect();
    return bar.bottom <= topo.top + 2;
  }, clusterView);
  assert.equal(barAboveTopology, true, "ConnectionGroupBar sits above ClusterTopology");

  // Run layoutMatrix on the bar (1440 & 720, light & dark).
  writtenShots.push(
    ...(await layoutMatrix(page, h.shots, "topology-group-bar", {
      frame: `${clusterView} .connection-group-bar`,
    })),
  );
  await page.setViewport({ width: 1440, height: 900 });

  // ---------------------------------------------------------------------------
  // 3. Cluster place — State 2: join callout with Not now and Add to G (+ error state)
  // ---------------------------------------------------------------------------
  await chooseConnection(page, await connectionOption(page, "cluster-ic-2"));
  const reportJoin = {
    ...structuredClone(clusterBase),
    connection_group: {
      name: "",
      read: [],
      suggestions: [],
      join: [
        {
          group: "mf-ic",
          evidence: "gr_group_name",
          evidence_text: "same Group Replication group_name as cluster-ic-1",
        },
        {
          group: "other-ic",
          evidence: "server_uuid",
          evidence_text: "listed in replication_group_members on other-ic-1",
        },
      ],
      suggested_name: "mfcluster",
    },
  };
  await refreshClusterTo(reportJoin);

  const joinLines = await page.$$eval(
    `${clusterView} .connection-group-bar [data-state="group-join"]`,
    (els) => els.map((e) => e.textContent.replace(/\s+/g, " ").trim()),
  );
  assert.equal(joinLines.length, 2);
  assert.match(
    joinLines[0],
    /This connection is part of the mf-ic topology \(same Group Replication group_name as cluster-ic-1\)\. Add it to mf-ic\?/,
  );

  // Clicking "Not now" on the second join callout hides it for this connection across refreshes.
  await page.evaluate((sel) => {
    const rows = [...document.querySelectorAll(`${sel} .connection-group-bar [data-state="group-join"]`)];
    const second = rows.find((r) => r.textContent.includes("other-ic"));
    second.querySelector('button[data-action="join-dismiss"]').click();
  }, clusterView);
  await refreshClusterTo(reportJoin);
  const joinLinesAfterDismiss = await page.$$eval(
    `${clusterView} .connection-group-bar [data-state="group-join"]`,
    (els) => els.map((e) => e.textContent.replace(/\s+/g, " ").trim()),
  );
  assert.equal(joinLinesAfterDismiss.length, 1, "Not now hides the dismissed join callout across refreshes");
  assert.ok(!joinLinesAfterDismiss[0].includes("other-ic"));

  // Test error state when Add to mf-ic fails.
  groupError = "Unknown profile ID in group update.";
  await page.click(`${clusterView} .connection-group-bar button[data-action="join-add"]`);
  await page.waitForSelector(`${clusterView} .connection-group-bar .action-status[data-phase="failed"]`, {
    visible: true,
  });
  const joinErrText = await page.$eval(
    `${clusterView} .connection-group-bar .action-status[data-phase="failed"]`,
    (el) => el.textContent.trim(),
  );
  assert.match(joinErrText, /Unknown profile ID in group update\./);
  assert.deepEqual(groupCalls.at(-1), {
    profile_ids: ["p-ic-2"],
    group: "mf-ic",
  });

  // Now succeed on Add to mf-ic and verify the place re-reads.
  groupError = "";
  const readsBeforeJoin = state.seen.length;
  onGroupSuccess = () => {
    state.fallback = {
      status: 200,
      body: {
        ...structuredClone(clusterBase),
        connection_group: {
          name: "mf-ic",
          read: [{ id: "p-ic-1", name: "cluster-ic-1", type: "production", outcome: "read" }],
          suggestions: [],
          join: [],
          suggested_name: "mf-ic",
        },
      },
    };
  };
  await page.click(`${clusterView} .connection-group-bar button[data-action="join-add"]`);
  await page.waitForFunction(
    (sel) =>
      document
        .querySelector(`${sel} .connection-group-bar [data-state="group-read"]`)
        ?.textContent?.includes("Topology mf-ic · read cluster-ic-1"),
    {},
    clusterView,
  );
  assert.equal(state.seen.length, readsBeforeJoin + 1, "Add to G re-reads the Cluster place");
  assert.deepEqual(groupCalls.at(-1), {
    profile_ids: ["p-ic-2"],
    group: "mf-ic",
  });
  onGroupSuccess = null;

  // ---------------------------------------------------------------------------
  // 4. Cluster place — State 3: suggestions with Review… sheet, pre-ticked items,
  //    type pills, evidence text, editable group name pre-filled from suggested_name,
  //    and unticked production connection safety
  // ---------------------------------------------------------------------------
  await chooseConnection(page, await connectionOption(page, "solo-db"));
  const reportSuggestions = {
    ...structuredClone(clusterBase),
    connection_group: {
      name: "",
      read: [],
      suggestions: [
        {
          id: "p-ic-2",
          name: "cluster-ic-2",
          type: "development",
          address: "10.0.0.12:3306",
          group: "",
          evidence: "gr_member",
          evidence_text: "online member in performance_schema.replication_group_members",
        },
        {
          id: "p-ic-3",
          name: "cluster-ic-3",
          type: "production",
          address: "10.0.0.13:3306",
          group: "legacy-ic",
          evidence: "gr_member",
          evidence_text: "secondary member in performance_schema.replication_group_members",
        },
      ],
      join: [],
      suggested_name: "mfcluster",
    },
  };
  await refreshClusterTo(reportSuggestions);

  const suggestionsBarText = await page.$eval(
    `${clusterView} .connection-group-bar [data-state="group-suggestions"]`,
    (el) => el.textContent.replace(/\s+/g, " ").trim(),
  );
  assert.match(suggestionsBarText, /2 saved connections are part of this topology/);

  // Open the Review… sheet.
  await page.click(`${clusterView} .connection-group-bar button[data-action="review-group-suggestions"]`);
  const sheetSel = "dialog.connection-group-sheet[open]";
  await page.waitForSelector(sheetSel, { visible: true });

  // Verify group name input is pre-filled with suggested_name ("mfcluster").
  const prefilledGroup = await page.$eval(
    `${sheetSel} .connection-group-field input`,
    (el) => el.value,
  );
  assert.equal(prefilledGroup, "mfcluster", "Group name input is pre-filled from suggested_name");

  // Ungrouped suggestions start ticked; moving a connection from another group
  // needs explicit consent and names the group it would leave.
  const sheetItems = await page.$$eval(
    `${sheetSel} li[data-suggestion-id]`,
    (els) =>
      els.map((li) => ({
        id: li.dataset.suggestionId,
        checked: li.querySelector('input[type="checkbox"]').checked,
        name: li.querySelector(".connection-group-item-name")?.textContent?.trim(),
        typePill: li.querySelector(".type-tag")?.textContent?.trim(),
        typeClass: li.querySelector(".type-tag")?.className,
        address: li.querySelector(".connection-group-addr")?.textContent?.trim(),
        currentGroup: li.querySelector(".connection-group-current")?.textContent?.trim() || "",
        evidence: li.querySelector(".connection-group-evidence")?.textContent?.trim() || "",
      })),
  );
  assert.deepEqual(sheetItems, [
    {
      id: "p-ic-2",
      checked: true,
      name: "cluster-ic-2",
      typePill: "Development",
      typeClass: "type-tag is-development",
      address: "10.0.0.12:3306",
      currentGroup: "",
      evidence: "online member in performance_schema.replication_group_members",
    },
    {
      id: "p-ic-3",
      checked: false,
      name: "cluster-ic-3",
      typePill: "Production",
      typeClass: "type-tag is-production",
      address: "10.0.0.13:3306",
      currentGroup: "Moves it from topology legacy-ic",
      evidence: "secondary member in performance_schema.replication_group_members",
    },
  ]);

  // Run layoutMatrix on the open sheet (1440 & 720, light & dark).
  writtenShots.push(
    ...(await layoutMatrix(page, h.shots, "topology-group-sheet", {
      frame: sheetSel,
    })),
  );
  await page.setViewport({ width: 1440, height: 900 });

  // A move can be explicitly selected, then unticked before confirmation.
  await page.click(`${sheetSel} li[data-suggestion-id="p-ic-3"] input[type="checkbox"]`);
  assert.equal(await page.$eval(`${sheetSel} li[data-suggestion-id="p-ic-3"] input[type="checkbox"]`, (el) => el.checked), true);
  await page.click(`${sheetSel} li[data-suggestion-id="p-ic-3"] input[type="checkbox"]`);
  await page.evaluate((sel) => {
    const input = document.querySelector(`${sel} .connection-group-field input`);
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, "mfcluster-custom");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, sheetSel);

  // Confirm button text reflects the 2 connections being added (current p-solo + ticked p-ic-2).
  const confirmButtonText = await page.$eval(
    `${sheetSel} .sheet-buttons button.primary`,
    (el) => el.textContent.trim(),
  );
  assert.equal(confirmButtonText, "Add 2 to mfcluster-custom");

  const readsBeforeReviewConfirm = state.seen.length;
  onGroupSuccess = (reqBody) => {
    state.fallback = {
      status: 200,
      body: {
        ...structuredClone(clusterBase),
        connection_group: {
          name: reqBody.group,
          read: [{ id: "p-ic-2", name: "cluster-ic-2", type: "development", outcome: "read" }],
          suggestions: [],
          join: [],
          suggested_name: reqBody.group,
        },
      },
    };
  };
  await page.click(`${sheetSel} .sheet-buttons button.primary`);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, sheetSel);

  const reviewCall = groupCalls.at(-1);
  assert.deepEqual(
    reviewCall,
    {
      profile_ids: ["p-solo", "p-ic-2"],
      group: "mfcluster-custom",
    },
    "Calls /api/profiles/group with current profile id + ticked ids and chosen name",
  );
  assert.ok(
    !reviewCall.profile_ids.includes("p-ic-3"),
    "Unticked production connection is never sent to /api/profiles/group",
  );
  assert.equal(state.seen.length, readsBeforeReviewConfirm + 1, "Confirming Review sheet re-reads the Cluster place");
  onGroupSuccess = null;

  // ---------------------------------------------------------------------------
  // 5. Cluster place — State 4: no group and no suggestions with Create a group…
  // ---------------------------------------------------------------------------
  profiles.find((p) => p.id === "p-solo").group = "";
  const reportNoGroup = {
    ...structuredClone(clusterBase),
    connection_group: {
      name: "",
      read: [],
      suggestions: [],
      join: [],
      suggested_name: "solo-cluster",
    },
  };
  await refreshClusterTo(reportNoGroup);

  const noGroupText = await page.$eval(
    `${clusterView} .connection-group-bar [data-state="no-group"]`,
    (el) => el.textContent.replace(/\s+/g, " ").trim(),
  );
  assert.match(noGroupText, /No topology: myflames reads only this connection\./);
  assert.match(noGroupText, /Create a topology…/);

  await page.click(`${clusterView} .connection-group-bar button[data-action="create-group"]`);
  await page.waitForSelector(sheetSel, { visible: true });

  const createPrefilled = await page.$eval(
    `${sheetSel} .connection-group-field input`,
    (el) => el.value,
  );
  assert.equal(createPrefilled, "solo-cluster");

  const createConfirmLabel = await page.$eval(
    `${sheetSel} .sheet-buttons button.primary`,
    (el) => el.textContent.trim(),
  );
  assert.equal(createConfirmLabel, "Add 1 to solo-cluster");

  const readsBeforeCreate = state.seen.length;
  onGroupSuccess = (reqBody) => {
    state.fallback = {
      status: 200,
      body: {
        ...structuredClone(clusterBase),
        connection_group: {
          name: reqBody.group,
          read: [],
          suggestions: [],
          join: [],
          suggested_name: reqBody.group,
        },
      },
    };
  };
  await page.click(`${sheetSel} .sheet-buttons button.primary`);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, sheetSel);
  assert.deepEqual(groupCalls.at(-1), {
    profile_ids: ["p-solo"],
    group: "solo-cluster",
  });
  assert.equal(state.seen.length, readsBeforeCreate + 1, "Create a group re-reads the Cluster place");
  onGroupSuccess = null;

  // ---------------------------------------------------------------------------
  // 6. Replication and ProxySQL places render ConnectionGroupBar and re-read
  // ---------------------------------------------------------------------------
  profiles.find((p) => p.id === "p-solo").group = "";
  replicationReport = {
    ...structuredClone(replicationBase),
    connection_group: {
      name: "",
      read: [],
      suggestions: [
        {
          id: "p-ic-2",
          name: "cluster-ic-2",
          type: "development",
          address: "10.0.0.12:3306",
          group: "",
          evidence: "source_uuid",
          evidence_text: "source_uuid matches SHOW REPLICA STATUS on this replica",
        },
      ],
      join: [],
      suggested_name: "repl-group",
    },
  };
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.replication-place .connection-group-bar [data-state="group-suggestions"]', {
    visible: true,
  });
  const replBarText = await page.$eval(
    '.replication-place .connection-group-bar [data-state="group-suggestions"]',
    (el) => el.textContent.replace(/\s+/g, " ").trim(),
  );
  assert.match(replBarText, /1 saved connection is part of this topology/);

  const replicationView = '.replication-place .server-view[data-view="replication"]';
  async function assertReplicationBarAbove(selector) {
    assert.equal(await page.evaluate((view, target) => {
      const bar = document.querySelector(`${view} .connection-group-bar`);
      const content = document.querySelector(`${view} ${target}`);
      return bar.parentElement === content.parentElement &&
        bar.nextElementSibling === content &&
        bar.getBoundingClientRect().bottom <= content.getBoundingClientRect().top + 2;
    }, replicationView, selector), true, `Replication bar is a sibling directly above ${selector}`);
  }
  await assertReplicationBarAbove('.replication-topology-container');
  writtenShots.push(...await layoutMatrix(page, h.shots, "replication-group-bar", {
    frame: `${replicationView} .connection-group-bar`,
  }));
  await page.setViewport({ width: 1440, height: 900 });

  // Changing tabs must let React remove and restore the bar with the topology.
  // The tab lives in the sub-tabs segmented control (a "Channels" metric tile
  // is a button too, so scope the text selector), as replication.mjs does.
  await page.locator(`${replicationView} [aria-label="Replication sub-tabs"] button ::-p-text(Channels)`).click();
  await page.waitForFunction((view) => !document.querySelector(`${view} .connection-group-bar`), {}, replicationView);
  await page.locator(`${replicationView} [aria-label="Replication sub-tabs"] button ::-p-text(Topology)`).click();
  await page.waitForSelector(`${replicationView} .replication-topology-container`, { visible: true });
  await assertReplicationBarAbove('.replication-topology-container');

  // Confirm the Review… sheet in Replication and verify /api/live/replication re-reads.
  await page.click('.replication-place .connection-group-bar button[data-action="review-group-suggestions"]');
  await page.waitForSelector(sheetSel, { visible: true });
  const replReadsBefore = replicationReads.length;
  onGroupSuccess = (reqBody) => {
    replicationReport = {
      ...structuredClone(replicationBase),
      connection_group: {
        name: reqBody.group,
        read: [{ id: "p-ic-2", name: "cluster-ic-2", type: "development", outcome: "read" }],
        suggestions: [],
        join: [],
        suggested_name: reqBody.group,
      },
    };
  };
  await page.click(`${sheetSel} .sheet-buttons button.primary`);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, sheetSel);
  assert.deepEqual(groupCalls.at(-1), {
    profile_ids: ["p-solo", "p-ic-2"],
    group: "repl-group",
  });
  await page.waitForFunction(
    () =>
      document
        .querySelector('.replication-place .connection-group-bar [data-state="group-read"]')
        ?.textContent?.includes("Topology repl-group · read cluster-ic-2"),
  );
  assert.ok(replicationReads.length > replReadsBefore, "Replication place re-reads after group update");
  onGroupSuccess = null;

  // A source with no replica channels still offers its group's controls.
  // Switching from a non-topology tab exercises the empty-state visibility rule.
  await page.locator(`${replicationView} [aria-label="Replication sub-tabs"] button ::-p-text(Channels)`).click();
  replicationReport = {
    ...structuredClone(replicationReport),
    replica: false,
    channels: [],
    message: "This server is not a replica: it has no replication channel.",
  };
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForFunction((view) => document.querySelector(`${view} .view-empty`)?.textContent.includes("Not a replica"), {}, replicationView);
  await assertReplicationBarAbove('.view-main > .view-empty');
  writtenShots.push(...await layoutMatrix(page, h.shots, "replication-source-group-bar", {
    frame: `${replicationView} .connection-group-bar`,
  }));
  await page.setViewport({ width: 1440, height: 900 });

  // ProxySQL place renders ConnectionGroupBar above ProxySqlTopologyDiagram.
  proxysqlReport = {
    ...structuredClone(proxysqlBase),
    connection_group: {
      name: "repl-group",
      read: [{ id: "p-ic-2", name: "cluster-ic-2", type: "development", outcome: "read" }],
      suggestions: [],
      join: [],
      suggested_name: "repl-group",
    },
  };
  await page.click('.main-nav button[data-place="proxysql"]');
  // The bar sits on the Topology section; the place opens on Servers
  // (ProxySqlPlace default tab).
  await page.waitForSelector('.proxysql-view [aria-label="ProxySQL sections"] button[data-value="topology"]', { visible: true });
  await page.click('.proxysql-view [aria-label="ProxySQL sections"] button[data-value="topology"]');
  await page.waitForSelector('.proxysql-view .connection-group-bar [data-state="group-read"]', {
    visible: true,
  });
  const proxyBarText = await page.$eval(
    '.proxysql-view .connection-group-bar [data-state="group-read"]',
    (el) => el.textContent.replace(/\s+/g, " ").trim(),
  );
  assert.match(proxyBarText, /Topology repl-group · read cluster-ic-2/);

  // ---------------------------------------------------------------------------
  // 7. Unsaved connections with colliding display fields never become profiles.
  // ---------------------------------------------------------------------------
  const unsavedJoin = {
    ...structuredClone(reportNoGroup),
    connection_group: {
      ...structuredClone(reportNoGroup.connection_group),
      join: [{ group: "mf-ic", evidence: "gr_member", evidence_text: "same member address" }],
    },
  };
  const callsBeforeUnsaved = groupCalls.length;
  for (const name of ["solo-db", "unsaved endpoint twin"]) {
    await page.click('.main-nav button[data-place="home"]');
    // Home's Connections editor: no sub-section buttons exist.
    await page.waitForSelector('.server-view[data-view="connections"] .connections-table-toolbar .button.small', { visible: true });
    await page.click('.connections-table-toolbar .button.small');
    await page.waitForSelector('.connection-panel', { visible: true });
    // Both cases share the saved endpoint; one also shares its exact name.
    for (const [label, value] of [["Host", "10.0.0.99"], ["Port", "3306"], ["User", "dba"], ["Connection name", name]]) {
      await page.evaluate((text, value) => {
        const field = [...document.querySelectorAll('.connection-panel label.field')]
          .find((el) => el.firstChild.textContent.trim() === text);
        const input = field.querySelector('input');
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }, label, value);
    }
    await page.locator('.connection-panel button ::-p-text(Use without saving)').click();
    state.fallback = { status: 200, body: unsavedJoin };
    await openCluster(page);
    // The picker lives in a connection place's toolbar, never on Home: check
    // the cleared identity here, on the Cluster place.
    await openConnectionPicker(page);
    assert.equal(await page.$eval('.window-toolbar select[aria-label="Connection"]', (el) => el.value), "",
      "Use without saving clears the saved profile identity");
    await page.keyboard.press("Escape");
    // Opening the place on a connection it has not read reads once on its own
    // (the first twin); the second twin shares the first's connection key, so
    // the kept report answers at once. Either way the bar is up before Refresh,
    // keeping the read count in refreshClusterTo exact.
    await page.waitForSelector(`${clusterView} [data-state="unsaved-connection"]`, { visible: true });
    await refreshClusterTo(unsavedJoin);
    await page.waitForSelector(`${clusterView} [data-state="unsaved-connection"]`, { visible: true });
    assert.equal(await page.$eval(`${clusterView} [data-state="unsaved-connection"]`, (el) => el.textContent.trim()),
      "Save this connection to add it to a topology.");
    assert.equal(await page.$$eval(`${clusterView} [data-action="join-add"], ${clusterView} [data-action="create-group"]`, (els) => els.length),
      0, "Unsaved connections have no Add or Create action, even with a matching saved name or endpoint");
    assert.equal(state.seen.at(-1).connection.profile_id, undefined, "The active connection is unsaved");
  }
  assert.equal(groupCalls.length, callsBeforeUnsaved, "Unsaved display-field collisions never update a saved group");

  // Reviewing suggested saved connections remains available, without ever
  // listing or adding the current unsaved connection.
  await refreshClusterTo(reportSuggestions);
  await page.click(`${clusterView} [data-action="review-group-suggestions"]`);
  await page.waitForSelector(sheetSel, { visible: true });
  assert.equal(await page.$$eval(`${sheetSel} [data-current-connection]`, (els) => els.length), 0);
  assert.equal(await page.$eval(`${sheetSel} .sheet-buttons button.primary`, (el) => el.textContent.trim()), "Add 1 to mfcluster");
  await page.click(`${sheetSel} .sheet-buttons button.primary`);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, sheetSel);
  assert.deepEqual(groupCalls.at(-1), { profile_ids: ["p-ic-2"], group: "mfcluster" },
    "Review adds only the selected saved suggestion when the current connection is unsaved");

  // ---------------------------------------------------------------------------
  // 8. Topology map on a Group connection: a member card opens that member's
  //    place; Details keeps the inspector; the note is the place's own; focus
  //    follows the navigation and Back returns it to the card.
  // ---------------------------------------------------------------------------
  profiles.push(
    { id: "p-nav-1", name: "nav-db-1", host: "10.0.1.11", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "production", read_only: false, group: "mf-nav", remember_password: true, has_saved_password: true, secret_backend: "vault", secret_backend_label: "myflames encrypted vault" },
    { id: "p-nav-2", name: "nav-db-2", host: "10.0.1.12", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "development", read_only: false, group: "mf-nav", remember_password: true, has_saved_password: true, secret_backend: "vault", secret_backend_label: "myflames encrypted vault" },
    { id: "p-nav-3", name: "nav-db-3", host: "10.0.1.13", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "development", read_only: false, group: "mf-nav", remember_password: true, has_saved_password: true, secret_backend: "vault", secret_backend_label: "myflames encrypted vault" },
    { id: "p-nav-proxy", name: "nav-proxy", host: "10.0.1.14", port: 6032, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", type: "production", read_only: false, group: "mf-nav", remember_password: true, has_saved_password: true, secret_backend: "vault", secret_backend_label: "myflames encrypted vault" },
    // nav-rs carries its own database and read-only flag: the sidebar badge and
    // the top-edge strip on its place are the member's, not the connection in
    // use's.
    { id: "p-nav-rs", name: "nav-rs", host: "10.0.1.15", port: 3307, user: "dba", database: "shop", ssl_mode: "PREFERRED", ssl_ca: "", type: "development", read_only: true, group: "mf-nav", remember_password: true, has_saved_password: true, secret_backend: "vault", secret_backend_label: "myflames encrypted vault" },
  );
  // The saved-connections list re-reads on window focus.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await pause(1100);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-rs"]', { visible: true });
  assert.equal(topologyCalls.length, 1, "the Map tab read once when shown");
  assert.equal(connectCalls.length, 1, "opening the topology is the one /api/connect");
  const connectsBefore = connectCalls.length;
  const rsCard = '.topology-map-node[data-node="p-nav-rs"]';
  // Screenshots go through the harness's shots folder; layoutMatrix adds the
  // overflow checks (1440/720 px, light/dark).
  async function takeShots(name, hover) {
    for (const width of [1440, 720]) {
      await page.setViewport({ width, height: 900 });
      for (const theme of ["light", "dark"]) {
        await setUiPreferences(page, { theme });
        if (hover) await page.hover(hover);
        await pause(150);
        await page.screenshot({ path: path.join(h.shots, `${name}-${width}-${theme}.png`) });
        writtenShots.push(`${name}-${width}-${theme}`);
      }
    }
    await page.setViewport({ width: 1440, height: 900 });
    await setUiPreferences(page, { theme: "light" });
    await pause(150);
  }
  // The map with the Details button visible on hover.
  await takeShots("topo-map-details", rsCard);
  writtenShots.push(...await layoutMatrix(page, h.shots, "topo-map", { frame: ".topology-place" }));
  await page.setViewport({ width: 1440, height: 900 });
  await setUiPreferences(page, { theme: "light" });

  const rsDetails = '.topology-map-node-details[aria-label="Details for nav-rs"]';
  // Details is always shown without a hover-capable pointer (touch, and some
  // headless runners report hover: none) and while focus is inside its card
  // (focus returns to the card after Back), so clear focus first and expect
  // the rest state the media query gives.
  const canHover = await page.evaluate(() => matchMedia("(hover: hover)").matches);
  await page.evaluate(() => { if (document.activeElement instanceof HTMLElement) document.activeElement.blur(); });
  await page.hover(rsCard);
  await pause(180);
  const hoverOpacity = await page.$eval(rsDetails, (e) => getComputedStyle(e).opacity);
  assert.equal(hoverOpacity, "1", "Details shows while its card is hovered");
  await page.hover(".topology-map-legend");
  await pause(180);
  const restOpacity = await page.$eval(rsDetails, (e) => getComputedStyle(e).opacity);
  assert.equal(restOpacity, canHover ? "0" : "1",
    canHover ? "Details hides again when the pointer leaves" : "Details stays visible without a hover-capable pointer");
  // On touch (no hover) the Details button is always visible: the stylesheet
  // keeps a (hover: none) rule for it. (Headless Chrome does not emulate the
  // hover media feature, so the rule itself is what the test can prove.)
  const touchRule = await page.evaluate(() => {
    for (const sheet of document.styleSheets) {
      let rules;
      try { rules = sheet.cssRules; } catch { continue; }
      for (const rule of rules) {
        if (!(rule instanceof CSSMediaRule) || rule.conditionText !== "(hover: none)") continue;
        for (const inner of rule.cssRules) {
          if (inner.selectorText === ".topology-map-node-details" && inner.style.opacity === "1") return true;
        }
      }
    }
    return false;
  });
  assert.equal(touchRule, true, "Details is always visible without hover (touch)");

  // A member card's name and title state the navigation; a peer card has no
  // Details button (its click already opens the inspector).
  const cardA11y = await page.$eval(rsCard, (e) => ({ label: e.getAttribute("aria-label") || "", title: e.getAttribute("title") || "" }));
  assert.ok(cardA11y.label.startsWith("Open nav-rs in Readyset: "), `the card's name states the navigation: ${cardA11y.label}`);
  assert.match(cardA11y.title, /Opens the Readyset place on this member/, "the card's title states the navigation");
  const clusterCardA11y = await page.$eval('.topology-map-node[data-node="p-nav-1"]', (e) => e.getAttribute("aria-label") || "");
  assert.ok(clusterCardA11y.startsWith("Open nav-db-1 in the Cluster tab: "), `the cluster card's name states the navigation: ${clusterCardA11y}`);
  assert.equal(await page.$('.topology-map-node-details[data-details="peer:10.0.0.88:3306"]'), null, "a peer card has no Details button");

  // The Details button opens the inspector without navigating.
  await page.click('.topology-map-node-details[aria-label="Details for nav-rs"]');
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .inspector-title")]
    .some((e) => e.getClientRects().length > 0));
  assert.match(await h.inspector(), /nav-rs/, "Details opens the member inspector");
  assert.match(await h.inspector(), /Readyset/, "the inspector names the engine");
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector button")]
    .some((b) => b.textContent.trim() === "Open in Readyset"));
  assert.ok(await page.$('.main-nav button[data-place="topology"].active'), "Details never leaves the map");
  assert.equal(readysetReads.length, 0, "Details never reads the member's place");
  await page.click('.topology-place .inspector-close');

  // A peer card opens the inspector and never navigates.
  await page.click('.topology-map-node[data-node="peer:10.0.0.88:3306"]');
  assert.match(await h.inspector(), /Not in this topology/, "a peer keeps its inspector");
  assert.ok(await page.$('.main-nav button[data-place="topology"].active'), "a peer never navigates");
  await page.click('.topology-place .inspector-close');

  // A Readyset member opens the Readyset place on that member.
  await page.click(rsCard);
  await page.waitForSelector('.main-nav button[data-place="readyset"].active');
  for (let i = 0; i < 100 && !readysetReads.length; i++) await pause(25);
  assert.equal(readysetReads.length, 1, "the Readyset place reads when opened");
  assert.equal(readysetReads[0].connection.profile_id, "p-nav-rs", "the read carries the clicked member");
  assert.equal(readysetReads[0].connection.group_name, "mf-nav", "the read re-checks group membership");
  assert.equal(readysetReads[0].connection.database, "shop", "the read carries the member's database");
  assert.equal(connectCalls.length, connectsBefore, "navigation never opens a new connection");
  const rsNote = "Using nav-rs from topology mf-nav.";
  assert.equal(await page.$eval('.nav-member-note', (e) => e.textContent.trim()), rsNote);
  assert.equal(await page.$eval('.nav-member-note', (e) => e.getAttribute("title")), rsNote, "the truncated note keeps its full text in the title");
  // The sidebar badge and the top-edge strip are the member's own: nav-rs is
  // read-only with database shop; the connection in use (nav-db-1) is neither.
  let readysetBadgeHtml = "";
  for (let i = 0; i < 100 && !readysetBadgeHtml.includes("nav-marker"); i++) {
    readysetBadgeHtml = await page.$eval('.main-nav button[data-place="readyset"]', (e) => e.outerHTML);
    await pause(150);
  }
  assert.ok(readysetBadgeHtml.includes("nav-marker"), `the Readyset badge is the member's own: ${readysetBadgeHtml}`);
  assert.equal(await page.$eval('.connection-type-strip', (e) => e.dataset.connectionStrip), "read-only", "the strip shows the member's read-only flag");
  // The Readyset report of its own member mutes nothing else: the ProxySQL
  // and Cluster places read other members and stay plain sidebar items.
  assert.equal(await page.$eval('.main-nav button[data-place="proxysql"]', (e) => e.dataset.muted || ""), "", "a Readyset member's report never mutes ProxySQL");
  assert.equal(await page.$eval('.main-nav button[data-place="topology"]', (e) => e.dataset.muted || ""), "", "a Readyset member's report never mutes Topology");
  // The arrival note in the Readyset place, with the picker intact at 720 px.
  writtenShots.push(...await layoutMatrix(page, h.shots, "topo-arrive-readyset", { frame: ".window-toolbar" }));
  await page.setViewport({ width: 1440, height: 900 });
  await setUiPreferences(page, { theme: "light" });
  // (Changed: the chip names the Topology tab it returns to, "Topology · Map".)
  // Back to Topology returns with the same selection kept and focus on the card.
  await page.click('button.nav-back-chip[aria-label^="Back to Topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  // Back asks for the tab it left (the Map), which keeps the selection.
  await page.waitForSelector(`${rsCard}.is-selected`, { timeout: 3000 });
  await page.waitForFunction(() => document.activeElement?.getAttribute("data-node") === "p-nav-rs", { timeout: 3000 });

  // The note is the place's own: from the sidebar, Server and ProxySQL read
  // the active member (no member was chosen for them) and show no note.
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  const healthSidebar = healthReads.length;
  for (let i = 0; i < 100 && healthReads.length === healthSidebar; i++) await pause(25);
  assert.equal(healthReads.at(-1).connection.profile_id, "p-nav-1", "Server from the sidebar reads the active member");
  assert.equal(await page.$('.nav-member-note'), null, "no nav-rs note follows into the Server place");
  assert.equal(await page.$('.server-place .group-server-note'), null, "the Server header has no member note for the active member");
  const proxySidebar = proxysqlReads.length;
  await page.click('.main-nav button[data-place="proxysql"]');
  await page.waitForSelector('.main-nav button[data-place="proxysql"].active');
  for (let i = 0; i < 100 && proxysqlReads.length === proxySidebar; i++) await pause(25);
  assert.equal(proxysqlReads.at(-1).connection.profile_id, "p-nav-1", "ProxySQL from the sidebar reads the active member");
  assert.equal(await page.$('.nav-member-note'), null, "no nav-rs note follows into the ProxySQL place");
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');

  // A ProxySQL member (product "ProxySQL Admin", as the backend reports it)
  // opens the ProxySQL place on that member.
  const proxyBeforeCard = proxysqlReads.length;
  await page.click('.topology-map-node[data-node="p-nav-proxy"]');
  await page.waitForSelector('.main-nav button[data-place="proxysql"].active');
  for (let i = 0; i < 100 && proxysqlReads.length === proxyBeforeCard; i++) await pause(25);
  assert.equal(proxysqlReads.at(-1).connection.profile_id, "p-nav-proxy", "the read carries the clicked member");
  assert.equal(proxysqlReads.at(-1).connection.group_name, "mf-nav", "the read re-checks group membership");
  assert.equal(await page.$eval('.nav-member-note', (e) => e.textContent.trim()), "Using nav-proxy from topology mf-nav.");
  // The badge is keyed to the member the place reads: the read above answered
  // for nav-proxy, so the sidebar names nav-proxy's state.
  let proxyBadgeHtml = "";
  for (let i = 0; i < 100 && !proxyBadgeHtml.includes("nav-marker"); i++) {
    proxyBadgeHtml = await page.$eval('.main-nav button[data-place="proxysql"]', (e) => e.outerHTML);
    await pause(150);
  }
  assert.ok(proxyBadgeHtml.includes("nav-marker"), `the ProxySQL badge is the member's own: ${proxyBadgeHtml}`);
  // The ProxySQL report of its own member mutes nothing else either: Readyset
  // still reads nav-rs, and Cluster still reads nav-db-1.
  assert.equal(await page.$eval('.main-nav button[data-place="readyset"]', (e) => e.dataset.muted || ""), "", "a ProxySQL member's report never mutes Readyset");
  assert.equal(await page.$eval('.main-nav button[data-place="topology"]', (e) => e.dataset.muted || ""), "", "a ProxySQL member's report never mutes Topology");

  // Switching places through the sidebar keeps each place's own note: Readyset
  // still reads nav-rs, never nav-proxy.
  await page.click('.main-nav button[data-place="readyset"]');
  await page.waitForSelector('.main-nav button[data-place="readyset"].active');
  assert.equal(await page.$eval('.nav-member-note', (e) => e.textContent.trim()), rsNote, "the Readyset place keeps its own member note");
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');

  // A cluster member switches Topology to its Cluster tab on that member
  // (changed: the Cluster place is gone, so the sidebar stays on Topology).
  state.fallback = { status: 200, body: clusterBase };
  const clusterReadsNav = state.seen.length;
  await page.click('.topology-map-node[data-node="p-nav-1"]');
  await page.waitForSelector('.server-view[data-view="cluster"]', { visible: true });
  for (let i = 0; i < 100 && state.seen.length === clusterReadsNav; i++) await pause(25);
  assert.equal(state.seen.at(-1).connection.profile_id, "p-nav-1", "the Cluster place reads the clicked member");
  assert.equal(state.seen.at(-1).connection.group_name, "mf-nav", "the read re-checks group membership");
  // The clicked member is the active member: the place reads the connection
  // in use and no note is needed.
  assert.equal(await page.$('.nav-member-note'), null, "no member note when the place reads the active member");
  await page.click('button.nav-back-chip[aria-label^="Back to Topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  // Back from the Cluster tab the card opened (the same place) keeps the card
  // selected and focused, as Back from another place does.
  await page.waitForSelector('.topology-map-node[data-node="p-nav-1"].is-selected', { timeout: 3000 });
  await page.waitForFunction(() => document.activeElement?.getAttribute("data-node") === "p-nav-1", { timeout: 3000 });

  // Keyboard Enter on a focused card navigates the same way, on a member not
  // read yet: the wait is for that member's own read. nav-db-2 answers as a
  // plain server (no channels), so the shared cluster report read on nav-db-1
  // is the only source a leaked cluster kind could come from.
  replicationReport = {
    ...structuredClone(replicationBase),
    replica: false,
    channels: [],
    message: "This server is not a replica: it has no replication channel.",
  };
  const replReadsNav = replicationReads.length;
  await page.focus('.topology-map-node[data-node="p-nav-2"]');
  await page.keyboard.press("Enter");
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  for (let i = 0; i < 100 && replicationReads.length === replReadsNav; i++) await pause(25);
  assert.equal(replicationReads.at(-1).connection.profile_id, "p-nav-2", "Enter opens the clicked member's Replication place");
  assert.equal(replicationReads.at(-1).connection.group_name, "mf-nav", "the read re-checks group membership");
  assert.equal(await page.$eval('.nav-member-note', (e) => e.textContent.trim()), "Using nav-db-2 from topology mf-nav.");
  // Keyboard activation lands focus on the place's heading.
  await page.waitForFunction(() => document.activeElement?.id === "replication-title");
  // The cluster report read on nav-db-1 never lends its kind to this member:
  // nav-db-2's Not a replica state offers no Open Cluster action.
  await page.waitForFunction(() => document.querySelector('.replication-place')?.textContent.includes("Not a replica"));
  assert.equal(await page.evaluate(() =>
    [...document.querySelectorAll('.replication-place button')].some((b) => b.textContent.trim() === "Open in Topology")),
    false, "another member's cluster report never lends Open Cluster to this member");
  // A skip loop running on this non-active member. The replica answer turns
  // the loop status poll on; Server's banner must show it and stop it there.
  loopRegistry.set("10.0.1.12:3306:dba", [structuredClone(loopRunning)]);
  replicationReport = structuredClone(replicationBase);
  const loopStatusBefore = loopStatusReads.length;
  await page.click(`${replicationView} button[data-action="refresh"]`);
  for (let i = 0; i < 100 && loopStatusReads.length === loopStatusBefore; i++) await pause(25);
  assert.equal(loopStatusReads.at(-1).connection.profile_id, "p-nav-2", "loop status reads on the replication member");
  await page.click('button.nav-back-chip[aria-label^="Back to Topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  // Focus returns to the card that opened the place, driven by the Topology
  // place itself once its map shows the card (no settle pause).
  await page.waitForFunction(() => document.activeElement?.getAttribute("data-node") === "p-nav-2");

  // Server's persistent banner shows the loop started on the non-active
  // replication member, names the server it runs on, and stops it there.
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  assert.ok(await page.$$eval('.server-content > .ops-loop .ops-last',
    (els) => els.some((e) => e.textContent.trim() === "on nav-db-2 · 10.0.1.12:3306 · SECONDARY")),
    "the banner names the member the loop runs on");
  await page.click('.server-content > .ops-loop button');
  for (let i = 0; i < 100 && !loopStops.length; i++) await pause(25);
  assert.equal(loopStops.length, 1, "Stop from the banner was sent");
  assert.equal(loopStops.at(-1).connection.profile_id, "p-nav-2", "Stop goes to the member the loop runs on, not the member on screen");
  assert.equal(loopStops.at(-1).connection.group_name, "mf-nav");
  assert.equal(loopStops.at(-1).connection.host, "10.0.1.12");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');

  // Any other database member opens the Server place on that member, with the
  // member note in the view header. The place was visited above (it read the
  // active member): the previous member's report stays, greyed, until an
  // explicit Refresh, whose read is the login to the clicked member.
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  // Five members: the Server: control is a select naming the chosen member.
  await page.waitForFunction(() => document.querySelector('.server-view[data-view="health"] .group-server-select')?.value === "p-nav-3");
  assert.equal(await page.$eval('.server-place .group-server-note', (e) => e.textContent.trim()), "Using nav-db-3 from topology mf-nav.");
  const healthBefore = healthReads.length;
  await h.refresh();
  for (let i = 0; i < 100 && healthReads.length === healthBefore; i++) await pause(25);
  assert.equal(healthReads.at(-1).connection.profile_id, "p-nav-3", "the explicit read is the login to the clicked member");
  assert.equal(healthReads.at(-1).connection.group_name, "mf-nav", "the read re-checks group membership");
  await page.click('button.nav-back-chip[aria-label^="Back to Topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');

  // Refresh all reads the reports of the members the Replication and Cluster
  // places read, never overwriting them with the connection in use.
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  const clusterBadgeBefore = await page.$eval('.main-nav button[data-place="topology"]', (e) => e.textContent);
  const replReadsBeforeAll = replicationReads.length, clusterReadsBeforeAll = state.seen.length;
  await page.click('.server-view[data-view="health"] button[aria-label="Refresh options"]');
  await page.click('[data-action="refresh-all"]');
  for (let i = 0; i < 200 && !(replicationReads.length > replReadsBeforeAll && state.seen.length > clusterReadsBeforeAll); i++) await pause(25);
  assert.ok(replicationReads.length > replReadsBeforeAll && state.seen.length > clusterReadsBeforeAll, "Refresh all read both topology reports");
  await page.waitForFunction(() => !document.querySelector(".refresh-all-stop"));
  assert.equal(replicationReads.at(-1).connection.profile_id, "p-nav-2", "Refresh all keeps the member the Replication place reads");
  assert.equal(replicationReads.at(-1).connection.group_name, "mf-nav", "the read re-checks group membership");
  assert.equal(state.seen.at(-1).connection.profile_id, "p-nav-1", "Refresh all keeps the member the Cluster place reads");
  assert.equal(await page.$eval('.main-nav button[data-place="topology"]', (e) => e.textContent), clusterBadgeBefore, "the Cluster badge is the same report after Refresh all");
  // The replication place still shows its own member's report, never a report
  // the connection in use overwrote it with.
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  assert.equal(await page.$('.replication-place .gate.other-connection'), null, "Refresh all never overwrote the replication member's report");
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');

  assert.equal(topologyCalls.length, 1, "the map never re-read on navigation");
  assert.equal(connectCalls.length, connectsBefore, "no card ever opened a new connection");

  // A group edit that removes a member a place was on: the notice names the
  // removal and never hides another place's "Using <member>" note, and it
  // clears on the next navigation.
  await page.click('.main-nav button[data-place="readyset"]');
  await page.waitForSelector('.main-nav button[data-place="readyset"].active');
  await page.click('.window-statusbar .statusbar-group-edit');
  await page.waitForSelector('dialog.group-editor-sheet[open]', { visible: true });
  await page.click('dialog.group-editor-sheet[open] .group-editor-item[data-profile-id="p-nav-proxy"] input[type="checkbox"]');
  await page.click('dialog.group-editor-sheet[open] .sheet-buttons button.primary');
  await page.waitForFunction(() => !document.querySelector('dialog.group-editor-sheet[open]'));
  await page.waitForFunction(() => {
    const text = document.querySelector('.nav-member-note')?.textContent || "";
    return text.includes("nav-proxy is not in this topology any more; its views moved to nav-db-1.") &&
      text.includes("Using nav-rs from topology mf-nav.");
  });
  assert.equal(await page.$eval('.nav-member-note', (e) => e.getAttribute("title")), await page.$eval('.nav-member-note', (e) => e.textContent.trim()), "the joined note keeps its full text in the title");
  await openCluster(page);
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  assert.equal(await page.$('.nav-member-note'), null, "the removal notice clears on navigation");
  await page.click('.main-nav button[data-place="readyset"]');
  await page.waitForSelector('.main-nav button[data-place="readyset"].active');
  assert.equal(await page.$eval('.nav-member-note', (e) => e.textContent.trim()), rsNote, "only the place's own note remains");

  // ---------------------------------------------------------------------------
  // 9. Write-safety S4: a skip loop started on p-nav-2 stays visible with Stop
  //    bound to p-nav-2 when p-nav-3's card moves Replication (non-replica or
  //    replica), and survives View > Reload without a false restart note.
  //    Variant: a running maintenance job on another member stays visible with
  //    Cancel bound to that member.
  // ---------------------------------------------------------------------------
  // Mark p-nav-3 as a replica card on the map so its card opens Replication.
  navMembers.find((m) => m.profile_id === "p-nav-3").role = "replica";
  navMapReport.map.nodes.find((n) => n.id === "p-nav-3").role = "replica";
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  // Changed: Topology may be on its Cluster tab here (the previous step opened
  // it); the map card and its Refresh live on the Map tab.
  await page.click('[aria-label="Topology sections"] button[data-value="map"]');
  const topoBeforeRefresh = topologyCalls.length;
  await page.click('.topology-place:not([hidden]) button[data-action="refresh"]');
  for (let i = 0; i < 100 && topologyCalls.length === topoBeforeRefresh; i++) await pause(25);
  await page.waitForFunction(() => (document.querySelector('.topology-map-node[data-node="p-nav-3"]')?.getAttribute("aria-label") || "").startsWith("Open nav-db-3 in Replication:"));

  // Start a skip loop on p-nav-2 from its card.
  loopRegistry.clear();
  let nav3IsReplica = false;
  replicationReportFor = (body) => {
    if (body.connection.profile_id === "p-nav-2") return structuredClone(replicationError);
    if (body.connection.profile_id === "p-nav-3" && !nav3IsReplica) {
      return {
        ...structuredClone(replicationBase),
        replica: false,
        channels: [],
        message: "This server is not a replica: it has no replication channel.",
      };
    }
    return structuredClone(replicationBase);
  };
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  const replBeforeStart = replicationReads.length;
  await page.click(`${replicationView} button[data-action="refresh"]`);
  for (let i = 0; i < 100 && replicationReads.length === replBeforeStart; i++) await pause(25);
  assert.ok(replicationReads.length > replBeforeStart, "Refresh started a /api/live/replication read for p-nav-2");
  assert.equal(replicationReads.at(-1).connection.profile_id, "p-nav-2", "Refresh targeted p-nav-2");
  const channelRow = `${replicationView} [data-row-key="channel:"]`;
  const captureChannelDiag = () => page.evaluate((view, rowSel) => {
    const describe = (el) => el
      ? `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}${typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().replace(/\s+/g, ".") : ""}[${(el.textContent || "").trim().slice(0, 50)}]`
      : null;
    const rv = document.querySelector(view);
    const row = document.querySelector(rowSel);
    const box = row?.getBoundingClientRect();
    const hit = box && box.width > 0 && box.height > 0
      ? document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)
      : null;
    const insp = document.querySelector('.replication-place .view-inspector');
    const buttons = insp ? [...insp.querySelectorAll("button")].map((b) => ({
      text: b.textContent.trim(),
      disabled: b.disabled,
      ariaDisabled: b.getAttribute("aria-disabled"),
      ariaBusy: b.getAttribute("aria-busy"),
      title: b.title || "",
      why: b.getAttribute("data-why-reason") || "",
      describedBy: (b.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean)
        .map((id) => document.getElementById(id)?.textContent?.trim() || "").filter(Boolean).join(" | "),
    })) : [];
    const status = rv?.querySelector(".view-status");
    const statusRect = status?.getBoundingClientRect();
    return {
      scrollY: window.scrollY,
      viewport: { width: window.innerWidth, height: window.innerHeight },
      summary: (rv?.querySelector(".summary-text")?.textContent || "").trim(),
      otherConnection: rv?.getAttribute("data-other-connection") || null,
      viewStatusHeight: statusRect ? Math.round(statusRect.height) : null,
      viewStatusIdle: status?.classList.contains("is-idle") ?? null,
      viewStatusText: (status?.textContent || "").trim(),
      rowExists: !!row,
      rowSelected: !!row?.classList.contains("is-selected"),
      rowAriaCurrent: row?.getAttribute("aria-current") || null,
      rowRect: box ? { top: Math.round(box.top), bottom: Math.round(box.bottom), left: Math.round(box.left), right: Math.round(box.right) } : null,
      elementUnderRowCenter: describe(hit),
      rowCenterInRow: !!(row && hit && row.contains(hit)),
      inspectorOpen: !!insp && insp.getClientRects().length > 0,
      inspectorHeading: insp?.querySelector(".inspector-title")?.textContent?.trim() || null,
      inspectorButtons: buttons,
      loops: [...document.querySelectorAll('.replication-place .ops-loop')].map((e) => ({
        state: e.getAttribute("data-loop"),
        text: (e.textContent || "").trim().slice(0, 80),
      })),
    };
  }, replicationView, channelRow);
  let s4Step = "refresh-render";
  let atClick = null;
  try {
    // Wait for the refreshed failure report to render and for .view-status
    // ("Reading replication…") to collapse back to idle before interacting with
    // the table: otherwise the status bar can collapse between clickablePoint()
    // and mousePressed, shifting the 1-row table above the click point.
    await page.waitForFunction((view) => {
      const rv = document.querySelector(view);
      if (!rv) return false;
      const summary = rv.querySelector(".summary-text")?.textContent || "";
      const status = rv.querySelector(".view-status");
      return summary.includes("1 failed") && !rv.querySelector(".spinner") && !!status?.classList.contains("is-idle");
    }, {}, replicationView);
    s4Step = "channels-row";
    await page.evaluate(() => {
      const tab = [...document.querySelectorAll('[aria-label="Replication sub-tabs"] button')]
        .find((b) => b.offsetParent && b.textContent.startsWith("Channels"));
      if (tab && tab.getAttribute("aria-pressed") !== "true") tab.click();
    });
    await page.waitForFunction((view, rowSel) => {
      const row = document.querySelector(rowSel);
      return !!row && row.offsetParent !== null && (row.textContent || "").includes("1062") &&
        document.querySelectorAll(`${view} tbody tr[data-row-key]`).length === 1;
    }, {}, replicationView, channelRow);
    // Ensure the channel row itself is what a real mouse click at its center
    // reaches (not covered by a sticky bar or table header), scrolling as a
    // user would before clicking.
    s4Step = "row-hit-test";
    await page.waitForFunction((rowSel) => {
      const row = document.querySelector(rowSel);
      if (!row) return false;
      const box = row.getBoundingClientRect();
      if (box.width <= 0 || box.height <= 0) return false;
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      if (hit && row.contains(hit)) return true;
      row.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
      return false;
    }, {}, channelRow);
    atClick = await captureChannelDiag();
    await page.click(channelRow);
    s4Step = "row-selected-inspector";
    await page.waitForFunction((rowSel) => {
      const row = document.querySelector(rowSel);
      const insp = document.querySelector('.replication-place .view-inspector');
      const title = insp?.querySelector(".inspector-title");
      return !!row?.classList.contains("is-selected") && row.getAttribute("aria-current") === "true" &&
        !!title && title.getClientRects().length > 0;
    }, {}, channelRow);
    s4Step = "skip-until-stopped-button";
    await page.waitForFunction(() => [...document.querySelectorAll('.replication-place .view-inspector button')]
      .some((b) => b.textContent.includes("Skip until stopped") && !b.disabled && b.getAttribute("aria-disabled") !== "true"));
  } catch (err) {
    const atTimeout = await captureChannelDiag().catch((e) => ({ captureError: String(e) }));
    err.message = `${err.message}\nS4 channel inspector diagnostics: ${JSON.stringify({
      step: s4Step,
      replReadsDelta: replicationReads.length - replBeforeStart,
      lastReplProfile: replicationReads.at(-1)?.connection?.profile_id || null,
      loopStatusReads: loopStatusReads.length,
      atClick,
      atTimeout,
    })}`;
    throw err;
  }
  await page.evaluate(() => {
    [...document.querySelectorAll('.replication-place .view-inspector button')]
      .find((b) => b.textContent.includes("Skip until stopped"))?.click();
  });
  await page.waitForSelector('dialog.ops-confirm[open]', { visible: true });
  await page.click('dialog.ops-confirm[open] .ops-loop-options label:first-of-type input');
  const startsBeforeS4 = loopStarts.length;
  await page.click('dialog.ops-confirm[open] .sheet-actions button:last-of-type');
  for (let i = 0; i < 100 && loopStarts.length === startsBeforeS4; i++) await pause(25);
  assert.equal(loopStarts.at(-1).connection.profile_id, "p-nav-2", "loop start runs on p-nav-2");
  await page.waitForFunction(() => !document.querySelector('dialog.ops-confirm[open]'));
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    s.replication_loop_member === "p-nav-2" &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));

  // Open p-nav-3's card as a non-replica: Server's banner (and Replication)
  // must still show the nav-db-2 loop.
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  const replBeforeNav3NonReplica = replicationReads.length;
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  for (let i = 0; i < 100 && replicationReads.length === replBeforeNav3NonReplica; i++) await pause(25);
  await page.waitForFunction(() => document.querySelector('.replication-place')?.textContent.includes("Not a replica"));
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  assert.ok(await page.$$eval('.server-content > .ops-loop .ops-last',
    (els) => els.some((e) => e.textContent.trim() === "on nav-db-2 · 10.0.1.12:3306 · SECONDARY")),
    "Server's banner still names nav-db-2 after opening non-replica p-nav-3");

  // Open p-nav-3's card as a replica (whose own loop poll returns []): it must
  // publish only p-nav-3's key and never overwrite nav-db-2's loop or Stop.
  nav3IsReplica = true;
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  const statusBeforeNav3Replica = loopStatusReads.length;
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  for (let i = 0; i < 120 && !loopStatusReads.slice(statusBeforeNav3Replica).some((b) => b.connection.profile_id === "p-nav-3"); i++) await pause(25);
  assert.ok(loopStatusReads.slice(statusBeforeNav3Replica).some((b) => b.connection.profile_id === "p-nav-3"), "p-nav-3 polled its own loop status");
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  assert.ok(await page.$$eval('.server-content > .ops-loop .ops-last',
    (els) => els.some((e) => e.textContent.trim() === "on nav-db-2 · 10.0.1.12:3306 · SECONDARY")),
    "Server's banner still names nav-db-2 after replica p-nav-3 polled []");
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    s.replication_loop_member === "p-nav-2" &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  const stopsBeforeS4 = loopStops.length;
  await page.click('.server-content > .ops-loop[data-loop="running"] button');
  for (let i = 0; i < 100 && loopStops.length === stopsBeforeS4; i++) await pause(25);
  assert.equal(loopStops.at(-1).connection.profile_id, "p-nav-2", "Stop posts skip-loop/stop with profile_id p-nav-2 even while Replication is on p-nav-3");
  assert.equal(loopStops.at(-1).connection.group_name, "mf-nav");
  assert.equal(loopStops.at(-1).connection.host, "10.0.1.12");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_member);

  // View > Reload with the registry still running on nav-db-2: restore polls
  // p-nav-2, shows no "Stopped when myflames restarted" note, and keeps the
  // nav-db-2 loop visible with a working Stop.
  loopRegistry.set("10.0.1.12:3306:dba", [structuredClone(loopRunning)]);
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    s.replication_loop_member === "p-nav-2" &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const statusBeforeReload = loopStatusReads.length;
  await page.reload({ waitUntil: "networkidle0" });
  for (let i = 0; i < 160 && !loopStatusReads.slice(statusBeforeReload).some((b) => b.connection.profile_id === "p-nav-2"); i++) await pause(25);
  assert.ok(loopStatusReads.slice(statusBeforeReload).some((b) => b.connection.profile_id === "p-nav-2"), "reload polls the persisted loop member p-nav-2");
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  assert.equal(await page.$('.replication-place .ops-note'), null, "no false Stopped when myflames restarted note on reload");
  assert.ok(await page.$$eval('.replication-place .ops-loop[data-loop="running"] .ops-last',
    (els) => els.some((e) => e.textContent.includes("on nav-db-2"))),
    "the reloaded Replication place names the running nav-db-2 loop");
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  assert.ok(await page.$$eval('.server-content > .ops-loop[data-loop="running"] .ops-last',
    (els) => els.some((e) => e.textContent.includes("on nav-db-2"))),
    "the reloaded Server banner names the running nav-db-2 loop");
  const stopsBeforeReloadStop = loopStops.length;
  await page.click('.server-content > .ops-loop[data-loop="running"] button');
  for (let i = 0; i < 100 && loopStops.length === stopsBeforeReloadStop; i++) await pause(25);
  assert.equal(loopStops.at(-1).connection.profile_id, "p-nav-2", "Stop after reload targets p-nav-2");
  assert.equal(loopStops.at(-1).connection.host, "10.0.1.12");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));

  // Variant: a running maintenance job on another member of the active group
  // stays visible in Server's banner with a working Cancel bound to that member.
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-nav-2" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  const chooseMaintServer = async (id, label) => {
    const sel = await page.$('.server-view[data-view="maintenance"] .group-server-select');
    if (sel) await page.select('.server-view[data-view="maintenance"] .group-server-select', id);
    else await page.evaluate((target) => {
      const m = [...document.querySelectorAll('.server-view[data-view="maintenance"] .group-server-segmented button')]
        .find((b) => b.title.includes(target));
      m?.click();
    }, label || (id === "p-nav-2" ? "nav-db-2" : "nav-db-3"));
  };
  await chooseMaintServer("p-nav-2");
  await page.evaluate(() => {
    [...document.querySelectorAll('.server-view[data-view="maintenance"] [aria-label="Maintenance task"] button')]
      .find((b) => b.textContent.trim() === "Dump")?.click();
  });
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-nav-2"][data-state="running"]');
  await chooseMaintServer("p-nav-3");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-nav-2"]', { visible: true });
  await h.view("health");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-nav-2"]', { visible: true });
  assert.match(await page.$eval('.server-content > .ops-loop[data-maintenance-job="job-nav-2"]', (e) => e.textContent),
    /Dump on nav-db-2 · 10\.0\.1\.12:3306 · SECONDARY is running\./);
  const cancelsBefore = lifecycleCancels.length;
  await page.click('.server-content > .ops-loop[data-maintenance-job="job-nav-2"] button.action-button');
  for (let i = 0; i < 100 && lifecycleCancels.length === cancelsBefore; i++) await pause(25);
  assert.equal(lifecycleCancels.at(-1).id, "job-nav-2");
  assert.equal(lifecycleCancels.at(-1).connection.profile_id, "p-nav-2", "Cancel targets the job's member p-nav-2");
  assert.equal(lifecycleCancels.at(-1).connection.group_name, "mf-nav");
  assert.equal(lifecycleCancels.at(-1).connection.host, "10.0.1.12");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job="job-nav-2"]'));

  // ---------------------------------------------------------------------------
  // 10. Write-safety S6-S9: multi-member reload (p-nav-1, p-nav-2, p-nav-3),
  //     background polling of advancing/finished other-member loops and jobs,
  //     endpoint-key Stop with visible stale-key refusal reason, and keeping
  //     the loop flag with a note when the active profile moves out of group.
  // ---------------------------------------------------------------------------
  // S6: three loops running on p-nav-1 (active), p-nav-2 and p-nav-3 survive
  // View > Reload when Server is on screen, polling every member including the
  // active one.
  loopRegistry.clear();
  loopRegistry.set("10.0.1.11:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-nav-1" }]);
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-nav-2" }]);
  loopRegistry.set("10.0.1.13:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-nav-3" }]);
  replicationReportFor = () => structuredClone(replicationBase);
  // Switch Replication away from p-nav-1 first (to p-nav-2 and p-nav-3), then
  // reopen mf-nav so Replication reads p-nav-1 fresh and polls its running loop.
  for (const id of ["p-nav-2", "p-nav-3"]) {
    await page.click('.main-nav button[data-place="topology"]');
    await page.waitForSelector('.main-nav button[data-place="topology"].active');
    const sb = loopStatusReads.length;
    await page.click(`.topology-map-node[data-node="${id}"]`);
    await page.waitForSelector('.main-nav button[data-place="replication"].active');
    await page.click(`${replicationView} button[data-action="refresh"]`);
    for (let i = 0; i < 120 && !loopStatusReads.slice(sb).some((b) => b.connection.profile_id === id); i++) await pause(25);
    assert.ok(loopStatusReads.slice(sb).some((b) => b.connection.profile_id === id), `${id} polled its running loop`);
  }
  const soloOpt = await connectionOption(page, "solo-db");
  await page.keyboard.press("Escape");
  await chooseConnection(page, soloOpt);
  await page.waitForFunction(() => /10\.0\.0\.99/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  const stBeforeMulti = loopStatusReads.length;
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  for (let i = 0; i < 120 && !loopStatusReads.slice(stBeforeMulti).some((b) => b.connection.profile_id === "p-nav-1"); i++) await pause(25);
  assert.ok(loopStatusReads.slice(stBeforeMulti).some((b) => b.connection.profile_id === "p-nav-1"), "p-nav-1 polled its running loop");
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForFunction(() => document.querySelectorAll('.server-content > .ops-loop[data-loop="running"]').length === 3);
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    ["p-nav-1", "p-nav-2", "p-nav-3"].every((id) => s.replication_loop_members.includes(id)));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const statusBeforeMultiReload = loopStatusReads.length;
  await page.reload({ waitUntil: "networkidle0" });
  for (let i = 0; i < 200; i++) {
    const polled = new Set(loopStatusReads.slice(statusBeforeMultiReload).map((b) => b.connection.profile_id));
    if (polled.has("p-nav-1") && polled.has("p-nav-2") && polled.has("p-nav-3")) break;
    await pause(25);
  }
  const polledAfterMulti = new Set(loopStatusReads.slice(statusBeforeMultiReload).map((b) => b.connection.profile_id));
  assert.ok(polledAfterMulti.has("p-nav-1"), "S6 reload keeps the active member's own loop poll");
  assert.ok(polledAfterMulti.has("p-nav-2") && polledAfterMulti.has("p-nav-3"), "S6 reload polls every persisted group member");
  await page.waitForFunction(() => document.querySelectorAll('.server-content > .ops-loop[data-loop="running"]').length === 3);
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  assert.equal(await page.$('.replication-place .ops-note'), null, "no false restart note when all three loops are still running");
  await page.waitForFunction(() => document.querySelectorAll('.replication-place .ops-loop[data-loop="running"]').length === 3);
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  // Stop all three from Server's banner and confirm each targets its own server.
  for (const [label, expectedId, expectedHost] of [
    ["", "p-nav-1", "10.0.1.11"],
    ["nav-db-2", "p-nav-2", "10.0.1.12"],
    ["nav-db-3", "p-nav-3", "10.0.1.13"],
  ]) {
    const stopsBefore = loopStops.length;
    const clicked = await page.evaluate((targetLabel) => {
      const rows = [...document.querySelectorAll('.server-content > .ops-loop[data-loop="running"]')];
      const row = rows.find((e) => targetLabel === ""
        ? ![...e.querySelectorAll(".ops-last")].some((s) => s.textContent.trim().startsWith("on "))
        : e.textContent.includes(targetLabel));
      const b = row && [...row.querySelectorAll("button")].find((x) => x.textContent.includes("Stop"));
      if (!b) return false;
      b.click();
      return true;
    }, label);
    assert.equal(clicked, true, `Stop clicked for ${expectedId}`);
    for (let i = 0; i < 100 && loopStops.length === stopsBefore; i++) await pause(25);
    assert.equal(loopStops.at(-1).connection.profile_id, expectedId, `Stop targets ${expectedId}`);
    assert.equal(loopStops.at(-1).connection.host, expectedHost);
  }
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_members);

  // S7: background shell polling refreshes an advancing other-member loop and
  // clears it once the loop ends, then stops polling; maintenance-job variant
  // clears a finished other-member job banner too.
  loopRegistry.clear();
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s7" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  // Advance p-nav-2's registry while Replication shows p-nav-3.
  loopRegistry.set("10.0.1.12:3306:dba", [{
    ...structuredClone(loopRunning),
    job_id: "job-s7",
    skips_done: 400,
    message: "Skipping 1062 on channel '': 400 skipped since 18:16 UTC.",
  }]);
  await page.waitForFunction(() =>
    [...document.querySelectorAll('.replication-place .ops-loop[data-loop="running"] strong')]
      .some((e) => e.textContent.includes("400 skipped")),
    { timeout: 8000 });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  assert.ok(await page.$$eval('.server-content > .ops-loop[data-loop="running"] strong',
    (els) => els.some((e) => e.textContent.includes("400 skipped"))),
    "S7 Server banner shows the refreshed skip count");
  // End p-nav-2's loop in the registry: Server's banner must clear and polling must stop.
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopStopped), job_id: "job-s7" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'), { timeout: 8000 });
  const nav2PollsAfterStop = loopStatusReads.filter((b) => b.connection.profile_id === "p-nav-2").length;
  await pause(2500);
  assert.equal(loopStatusReads.filter((b) => b.connection.profile_id === "p-nav-2").length, nav2PollsAfterStop,
    "S7 stops background polling once the other member's loop ends");

  // S7 maintenance-job variant: a running job on p-nav-2 updates while Server shows p-nav-3.
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-s7-maint" }]);
  await h.view("maintenance");
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-s7-maint"][data-state="running"]');
  await chooseMaintServer("p-nav-3");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-s7-maint"]', { visible: true });
  const maintPollsBefore = lifecycleStatusReads.filter((b) => b.connection.profile_id === "p-nav-2" && b.id === "job-s7-maint").length;
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobCancelled), id: "job-s7-maint" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job="job-s7-maint"]'), { timeout: 8000 });
  assert.ok(lifecycleStatusReads.filter((b) => b.connection.profile_id === "p-nav-2" && b.id === "job-s7-maint").length > maintPollsBefore,
    "S7 maintenance variant polled the other member's job and cleared its banner");

  // S8: plain connection loop -> open group Stop succeeds by endpointKey;
  // edited endpoint -> Stop sends nothing and shows a visible refusal reason.
  loopRegistry.clear();
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s8-plain" }]);
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  const nav2Opt = await connectionOption(page, "nav-db-2");
  await page.keyboard.press("Escape");
  await chooseConnection(page, nav2Opt);
  await page.waitForFunction(() => /10\.0\.1\.12/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  const stopsBeforeS8Plain = loopStops.length;
  await page.click('.server-content > .ops-loop[data-loop="running"] button');
  for (let i = 0; i < 100 && loopStops.length === stopsBeforeS8Plain; i++) await pause(25);
  assert.equal(loopStops.at(-1).connection.profile_id, "p-nav-2", "S8 plain->group Stop matches by endpointKey");
  assert.equal(loopStops.at(-1).connection.host, "10.0.1.12");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));

  // S8 stale endpoint edit: host changes to 10.0.1.99 -> Stop sends nothing and
  // displays a visible alert reason on the banner.
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s8-stale" }]);
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  const nav2Profile = profiles.find((p) => p.id === "p-nav-2");
  nav2Profile.host = "10.0.1.99";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await pause(800);
  const stopsBeforeStale = loopStops.length;
  await page.click('.server-content > .ops-loop[data-loop="running"] button');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"] .ops-loop-error[role="alert"]', { visible: true });
  assert.equal(loopStops.length, stopsBeforeStale, "S8 stale endpoint sends no Stop request");
  assert.match(await page.$eval('.server-content > .ops-loop[data-loop="running"] .ops-loop-error', (e) => e.textContent),
    /Could not send Stop:.*changed/, "S8 banner explains why Stop was refused");
  // Restore p-nav-2's host so S9 runs with the original endpoint.
  nav2Profile.host = "10.0.1.12";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await pause(600);

  // S9: active profile p-nav-1 moves to another group before reload while
  // p-nav-2 stays in mf-nav -> zero status reads to p-nav-2, flag kept, visible
  // .ops-note naming nav-db-2.
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const nav1Profile = profiles.find((p) => p.id === "p-nav-1");
  nav1Profile.group = "other-group";
  const statusBeforeMoved = loopStatusReads.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  assert.equal(loopStatusReads.slice(statusBeforeMoved).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "S9 never polls a saved loop member outside the active connection's group");
  const movedNoteServer = await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim());
  assert.match(movedNoteServer, /nav-db-2.*mf-nav/, "S9 Server note names the outside-group member and group");
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.waitForSelector('.replication-place .ops-note', { visible: true });
  assert.match(await page.$eval('.replication-place .ops-note', (e) => e.textContent.trim()), /nav-db-2.*mf-nav/,
    "S9 Replication note names the outside-group member and group");
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  // S10: when the loop member itself leaves its group, the backend keeps the
  // loop running, so restore keeps the flag and shows the no-group note without
  // polling p-nav-2; an id is dropped only when its saved connection is deleted.
  nav1Profile.group = "mf-nav";
  nav2Profile.group = "";
  const statusBeforeLeft = loopStatusReads.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector('.replication-place .ops-note', { visible: true });
  assert.equal(loopStatusReads.slice(statusBeforeLeft).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "S10 never polls a saved loop member that left its group");
  const noGroupPattern = /nav-db-2, which is not in a topology\. Open nav-db-2 to check or stop it\./;
  assert.match(await page.$eval('.replication-place .ops-note', (e) => e.textContent.trim()), noGroupPattern,
    "S10 Replication note names the member with the no-group wording after reload");
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()), noGroupPattern,
    "S10 Server note names the member with the no-group wording after reload");
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));

  // S10 in-window: a member removed from the active group by a refresh while
  // its loop runs leaves the live banner, gets no polls, keeps the saved flag,
  // and stays visible in the note list until its saved connection is deleted.
  async function focusProfilesRefresh() {
    const before = profilesListCalls;
    await pause(1100);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    for (let i = 0; i < 120 && profilesListCalls === before; i++) await pause(25);
    assert.ok(profilesListCalls > before, "focus refreshed /api/profiles/list");
    await pause(200);
  }
  nav2Profile.group = "mf-nav";
  await focusProfilesRefresh();
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.main-nav button[data-place="topology"]');
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  nav2Profile.group = "";
  await focusProfilesRefresh();
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Refresh topology mf-nav"]', { visible: true });
  const connectsBeforeS10Refresh = connectCalls.length;
  await page.click('button[aria-label="Refresh topology mf-nav"]');
  for (let i = 0; i < 120 && connectCalls.length === connectsBeforeS10Refresh; i++) await pause(25);
  await pause(400);
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'));
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()), /nav-db-2, which is no longer in a topology\. Open nav-db-2 to check or stop it\./,
    "S10 in-window refresh moves the removed member's running loop into the no-group note");
  const pollsAfterInWindowLeave = loopStatusReads.length;
  await pause(2500);
  assert.equal(loopStatusReads.slice(pollsAfterInWindowLeave).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "S10 in-window refresh stops polling the removed member");
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  // Control: deleting the saved connection itself drops the note and flag.
  const nav2Idx = profiles.indexOf(nav2Profile);
  profiles.splice(nav2Idx, 1);
  await focusProfilesRefresh();
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-note'));
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_members);
  profiles.splice(nav2Idx, 0, nav2Profile);
  nav2Profile.group = "mf-nav";
  await focusProfilesRefresh();

  // S11: one failed /api/profiles/list read marks the unresolved loop row
  // "Status not refreshed" without killing the poller; once the list recovers
  // and the registry advances to 400, the banner updates within two LOOP_POLL_MS
  // and clears when the loop ends.
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s11" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Refresh topology mf-nav"]', { visible: true });
  const connectsBeforeS11 = connectCalls.length;
  await page.click('button[aria-label="Refresh topology mf-nav"]');
  for (let i = 0; i < 120 && connectCalls.length === connectsBeforeS11; i++) await pause(25);
  await page.waitForSelector('.main-nav button[data-place="topology"].active');
  await page.click('.topology-place button[data-action="refresh"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await page.click('.topology-map-node[data-node="p-nav-2"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  const pollsBeforeS11Fail = loopStatusReads.length;
  for (let i = 0; i < 180 && !loopStatusReads.slice(pollsBeforeS11Fail).some((b) => b.connection.profile_id === "p-nav-2"); i++) await pause(25);
  assert.ok(loopStatusReads.slice(pollsBeforeS11Fail).some((b) => b.connection.profile_id === "p-nav-2"),
    "S11 baseline background poller polls p-nav-2 after reload");
  profilesFail = true;
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    [...document.querySelectorAll('.server-content > .ops-loop[data-loop="running"] .ops-loop-stale')]
      .some((e) => e.textContent.trim() === "Status not refreshed"),
    { timeout: 4000 });
  // H1: clicking Stop while the saved-connections list failed to load sends
  // nothing and says the list could not be read rather than claiming the member
  // left the group.
  const stopsBeforeH1 = loopStops.length;
  await page.click('.server-content > .ops-loop[data-loop="running"] button');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"] .ops-loop-error[role="alert"]', { visible: true });
  assert.equal(loopStops.length, stopsBeforeH1, "H1 sends no Stop while the saved-connections list failed");
  const h1Error = await page.$eval('.server-content > .ops-loop[data-loop="running"] .ops-loop-error', (e) => e.textContent.trim());
  assert.match(h1Error, /saved connections list could not be read/, "H1 says the saved connections list could not be read");
  assert.doesNotMatch(h1Error, /no longer in the active topology/, "H1 does not blame group membership");
  // Let at least one LOOP_POLL_MS tick fire while no target resolves.
  await pause(2500);
  profilesFail = false;
  loopRegistry.set("10.0.1.12:3306:dba", [{
    ...structuredClone(loopRunning),
    job_id: "job-s11",
    skips_done: 400,
    checks: 400,
    message: "Skipping 1062 on channel '': 400 skipped since 18:16 UTC.",
  }]);
  const pollsBeforeRecover = loopStatusReads.length;
  const listBeforeRecover = profilesListCalls;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  for (let i = 0; i < 120 && profilesListCalls === listBeforeRecover; i++) await pause(25);
  await page.waitForFunction(() =>
    [...document.querySelectorAll('.server-content > .ops-loop[data-loop="running"] strong')]
      .some((e) => e.textContent.includes("400 skipped")) &&
    !document.querySelector('.server-content > .ops-loop[data-loop="running"] .ops-loop-stale'),
    { timeout: 4500 });
  assert.ok(loopStatusReads.slice(pollsBeforeRecover).some((b) => b.connection.profile_id === "p-nav-2"),
    "S11 poller resumed after /api/profiles/list recovered");
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopStopped), job_id: "job-s11" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'),
    { timeout: 5000 });

  // S12: p-nav-3's restore status read returns 500 on reload while p-nav-2's
  // succeeds -> p-nav-3 stays saved, shows "Status not refreshed" in the note,
  // and retries every 2 s through loopMemberRequest until a read succeeds.
  loopRegistry.clear();
  loopRegistry.set("10.0.1.12:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s12-2" }]);
  loopRegistry.set("10.0.1.13:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-s12-3" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  for (const id of ["p-nav-2", "p-nav-3"]) {
    await page.click('.main-nav button[data-place="topology"]');
    await page.waitForSelector('.main-nav button[data-place="topology"].active');
    const sb = loopStatusReads.length;
    await page.click(`.topology-map-node[data-node="${id}"]`);
    await page.waitForSelector('.main-nav button[data-place="replication"].active');
    await page.click(`${replicationView} button[data-action="refresh"]`);
    for (let i = 0; i < 120 && !loopStatusReads.slice(sb).some((b) => b.connection.profile_id === id); i++) await pause(25);
    assert.ok(loopStatusReads.slice(sb).some((b) => b.connection.profile_id === id), `S12 setup polled ${id}`);
  }
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2") &&
    s.replication_loop_members.includes("p-nav-3"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  holdNav3LoopFailure = true;
  const statusBeforeS12Reload = loopStatusReads.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true });
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /Status not refreshed.*nav-db-3/, "S12 names the failed restore member with Status not refreshed");
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-2") &&
    s.replication_loop_members.includes("p-nav-3"));
  const nav3ReadsWhileFailing = loopStatusReads.slice(statusBeforeS12Reload).filter((b) => b.connection.profile_id === "p-nav-3").length;
  assert.ok(nav3ReadsWhileFailing >= 1, "S12 attempted initial restore status read for p-nav-3");
  holdNav3LoopFailure = false;
  await page.waitForFunction(() =>
    document.querySelectorAll('.server-content > .ops-loop[data-loop="running"]').length === 2 &&
    !document.querySelector('.server-content > .ops-note'),
    { timeout: 6000 });
  assert.ok(loopStatusReads.slice(statusBeforeS12Reload).filter((b) => b.connection.profile_id === "p-nav-3").length > nav3ReadsWhileFailing,
    "S12 retried p-nav-3 through loopMemberRequest until a read succeeded");
  assert.ok(await page.$$eval('.server-content > .ops-loop[data-loop="running"] .ops-last',
    (els) => els.some((e) => e.textContent.includes("nav-db-2")) && els.some((e) => e.textContent.includes("nav-db-3"))),
    "S12 recovered both nav-db-2 and nav-db-3 running banners");
  loopRegistry.clear();
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'),
    { timeout: 6000 });
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_members);

  // H3: a restored member that rejoins its group while its reads fail moves
  // from the outside-group note into the failed list ("Status not refreshed");
  // once a read succeeds the banner comes back and the note clears.
  loopRegistry.clear();
  loopRegistry.set("10.0.1.13:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-h3" }]);
  const nav3Profile = profiles.find((p) => p.id === "p-nav-3");
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-3"]', { visible: true });
  await page.click('.topology-map-node[data-node="p-nav-3"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-3"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  // After reload every status read for p-nav-3 fails: "Status not refreshed".
  holdNav3LoopFailure = true;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /Status not refreshed.*nav-db-3/, "H3 failed restore read shows Status not refreshed");
  // Move p-nav-3 to another saved group: the outside-group wording applies.
  nav3Profile.group = "other-group";
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    /outside the active connection's topology/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 6000 });
  // Rejoin while the reads still fail: back to "Status not refreshed", never
  // "outside the active connection's topology".
  nav3Profile.group = "mf-nav";
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    /Status not refreshed/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 6000 });
  const h3Note = await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim());
  assert.match(h3Note, /Status not refreshed.*nav-db-3/, "H3 rejoined member with failing reads is Status not refreshed");
  assert.doesNotMatch(h3Note, /outside the active connection's topology/, "H3 never calls the rejoined member outside the group");
  // Reads succeed again: the banner returns and the note clears.
  holdNav3LoopFailure = false;
  await page.waitForSelector('.server-content > .ops-loop[data-loop="running"]', { visible: true, timeout: 6000 });
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-note'), { timeout: 6000 });
  await h.savedSlow((s) =>
    s.replication_loop_active === true &&
    Array.isArray(s.replication_loop_members) &&
    s.replication_loop_members.includes("p-nav-3"));
  loopRegistry.clear();
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-loop="running"]'),
    { timeout: 6000 });
  await h.savedSlow((s) => s.replication_loop_active !== true && !s.replication_loop_members);

  // S13 + H2 (list failing): a running maintenance job whose member leaves the
  // group moves into a note in Server's status area with zero polls or cancels,
  // adjusts wording while the profiles list fails, and drops only when its
  // saved connection is deleted.
  lifecycleJobs.clear();
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-s13" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Open topology mf-nav"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-nav"]');
  await page.waitForSelector('.topology-map-node[data-node="p-nav-2"]', { visible: true });
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-s13"][data-state="running"]');
  await chooseMaintServer("p-nav-3");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-s13"]', { visible: true });
  nav2Profile.group = "";
  await focusProfilesRefresh();
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Refresh topology mf-nav"]', { visible: true });
  const connectsBeforeS13 = connectCalls.length;
  await page.click('button[aria-label="Refresh topology mf-nav"]');
  for (let i = 0; i < 120 && connectCalls.length === connectsBeforeS13; i++) await pause(25);
  await pause(400);
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job="job-s13"]'));
  await page.waitForSelector('.server-content > .ops-note', { visible: true });
  const s13Note = await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim());
  assert.match(s13Note, /dump was running on nav-db-2, which is no longer in a topology\. Open nav-db-2 to check or cancel it\./,
    "S13 names the out-of-scope running maintenance job in a note");
  assert.equal(await page.$$eval('.server-content > .ops-note button, .server-content > .ops-note a', (els) => els.length), 0,
    "S13 note has no Cancel button or link");
  const maintPollsAfterLeave = lifecycleStatusReads.length;
  const maintCancelsAfterLeave = lifecycleCancels.length;
  await pause(2500);
  assert.equal(lifecycleStatusReads.slice(maintPollsAfterLeave).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "S13 never polls an out-of-scope maintenance job");
  assert.equal(lifecycleCancels.length, maintCancelsAfterLeave, "S13 never cancels an out-of-scope maintenance job");
  // H2 list-failing wording: while /api/profiles/list fails, the note explains
  // the list could not be read rather than claiming the server left a group.
  profilesFail = true;
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    /saved connections list could not be read/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 4000 });
  assert.doesNotMatch(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /no longer in a topology/, "H2 list-failing note does not claim the member left a group");
  profilesFail = false;
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    /no longer in a topology/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 4000 });
  // S13 control: deleting the saved connection drops the maintenance job note.
  const nav2Pos = profiles.indexOf(nav2Profile);
  profiles.splice(nav2Pos, 1);
  await focusProfilesRefresh();
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-note'));
  profiles.splice(nav2Pos, 0, nav2Profile);
  nav2Profile.group = "mf-nav";
  lifecycleJobs.clear();
  await focusProfilesRefresh();

  // S14: a running maintenance job on another member survives View > Reload:
  // the running jobs' member ids are saved next to the loop member ids, and on
  // restore each same-group member's job registry is listed again through the
  // member resolver (registry read only, no password).
  lifecycleJobs.clear();
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-s14" }]);
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('button[aria-label="Refresh topology mf-nav"]', { visible: true });
  const connectsBeforeS14 = connectCalls.length;
  await page.click('button[aria-label="Refresh topology mf-nav"]');
  for (let i = 0; i < 120 && connectCalls.length === connectsBeforeS14; i++) await pause(25);
  assert.ok(connectCalls.length > connectsBeforeS14, "S14 opened the topology");
  await pause(400);
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-s14"][data-state="running"]');
  await chooseMaintServer("p-nav-3");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-s14"]', { visible: true });
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const listsBeforeS14Reload = lifecycleJobLists.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-s14"]', { visible: true, timeout: 8000 });
  assert.match(await page.$eval('.server-content > .ops-loop[data-maintenance-job="job-s14"] strong', (e) => e.textContent),
    /Dump on nav-db-2/, "S14 names the running dump on nav-db-2 after reload");
  const s14RestoredLists = lifecycleJobLists.slice(listsBeforeS14Reload);
  assert.ok(s14RestoredLists.some((b) => b.connection.profile_id === "p-nav-2"),
    "S14 lists nav-db-2's job registry again after reload");
  assert.equal(s14RestoredLists.every((b) => !b.connection.password), true,
    "S14 restore lists carry no password");
  // S14 outside variant (g2): nav-db-2 leaves its group; after reload the
  // running job is still named in a note and gets no registry read, and the
  // id is dropped only when its saved connection is deleted.
  nav2Profile.group = "";
  await focusProfilesRefresh();
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true, timeout: 8000 });
  const s14Note = await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim());
  assert.match(s14Note, /maintenance job was running on nav-db-2, which is not in a topology\. Open nav-db-2 to check or cancel it\./,
    "S14 names the outside member's running job after reload");
  const listsBeforeS14Leave = lifecycleJobLists.length;
  await pause(2500);
  assert.equal(lifecycleJobLists.slice(listsBeforeS14Leave).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "S14 never lists an outside member's registry");
  const nav2DelPos = profiles.indexOf(nav2Profile);
  profiles.splice(nav2DelPos, 1);
  await focusProfilesRefresh();
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-note'));
  await h.savedSlow((s) => !Array.isArray(s.lifecycle_job_members) || !s.lifecycle_job_members.includes("p-nav-2"));
  profiles.splice(nav2DelPos, 0, nav2Profile);
  nav2Profile.group = "mf-nav";
  lifecycleJobs.clear();
  await focusProfilesRefresh();

  // JB2/JB3/JB7: a job's immutable target survives a saved endpoint edit,
  // while status and banner Cancel use the verified current saved owner.
  // A failed Cancel remains visible even after successful status polling.
  const openMaintenanceGroup = async () => {
    // Reload restores a saved member, not the live Group connection. Open
    // the group explicitly before using its Server picker in this setup.
    await page.click('.main-nav button[data-place="home"]');
    const opener = 'button[aria-label="Open topology mf-nav"], button[aria-label="Refresh topology mf-nav"]';
    await page.waitForSelector(opener, { visible: true });
    const before = connectCalls.length;
    await page.click(opener);
    for (let i = 0; i < 120 && connectCalls.length === before; i++) await pause(25);
    assert.ok(connectCalls.length > before, "the test explicitly opened its topology");
    await h.view("maintenance");
    await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
    await page.evaluate(() => {
      [...document.querySelectorAll('.server-view[data-view="maintenance"] [aria-label="Maintenance task"] button')]
        .find(b => b.textContent.trim() === "Dump")?.click();
    });
  };
  const editedJobId = "job-jb3-edited-owner";
  const editedJobBanner = `.server-content > .ops-loop[data-maintenance-job="${editedJobId}"]`;
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: editedJobId,
    started_on: { host: "10.0.1.12", port: 3306 } }]);
  await openMaintenanceGroup();
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector(`.server-view[data-view="maintenance"] .ops-job[data-job="${editedJobId}"][data-state="running"]`);
  await chooseMaintServer("p-nav-3");
  await h.view("health");
  await page.waitForSelector(editedJobBanner, { visible: true });
  lifecycleStatusFailures.add(editedJobId);
  nav2Profile.host = "10.0.1.99";
  nav2Profile.port = 3310;
  await focusProfilesRefresh();
  assert.match(await page.$eval(`${editedJobBanner} strong`, e => e.textContent), /10\.0\.1\.12:3306/,
    "JB2 the banner retains the start address before a new status reply arrives");
  assert.doesNotMatch(await page.$eval(`${editedJobBanner} strong`, e => e.textContent), /10\.0\.1\.99/);
  for (let i = 0; i < 200 && !lifecycleStatusReads.some(b => b.id === editedJobId && b.connection.host === "10.0.1.99"); i++) await pause(25);
  const editedStatus = lifecycleStatusReads.find(b => b.id === editedJobId && b.connection.host === "10.0.1.99");
  assert.ok(editedStatus, "JB3 status is requested after the saved endpoint edit");
  assert.equal(editedStatus.connection.profile_id, "p-nav-2");
  assert.equal(editedStatus.connection.port, 3310);
  assert.ok(!editedStatus.connection.password);
  await page.waitForSelector(`${editedJobBanner} .ops-loop-stale`, { visible: true });
  // Round 2 consent: the open group retains its old member snapshot while
  // the saved profile moves out. Neither that snapshot nor a saved-owner
  // endpoint fallback authorizes polling or Cancel from this group.
  nav2Profile.group = "other-group";
  await focusProfilesRefresh();
  await page.waitForSelector(editedJobBanner, { hidden: true });
  const outStatus = lifecycleStatusReads.filter(b => b.id === editedJobId).length;
  const outCancels = lifecycleCancels.length;
  await pause(1900);
  assert.equal(lifecycleStatusReads.filter(b => b.id === editedJobId).length, outStatus,
    "a stale open-group snapshot cannot poll an edited saved owner outside its group");
  assert.equal(lifecycleCancels.length, outCancels);
  assert.match(await page.$eval('.server-content > .ops-note', e => e.textContent), /other-group.*outside the active connection's topology/);
  nav2Profile.group = "mf-nav";
  await focusProfilesRefresh();
  await page.waitForSelector(editedJobBanner, { visible: true });
  profilesFail = true;
  await focusProfilesRefresh();
  await page.waitForSelector(editedJobBanner, { hidden: true });
  const unreadStatus = lifecycleStatusReads.filter(b => b.id === editedJobId).length;
  await pause(1900);
  assert.equal(lifecycleStatusReads.filter(b => b.id === editedJobId).length, unreadStatus,
    "a failed current profiles read cannot use the open group's stale member list");
  profilesFail = false;
  await focusProfilesRefresh();
  await page.waitForSelector(editedJobBanner, { visible: true });
  await page.waitForSelector(`${editedJobBanner} .ops-loop-stale`, { visible: true });
  lifecycleCancelFailures.set(editedJobId, { status: 502, body: { error: "Synthetic cancellation reply was lost." } });
  const cancelsBeforeJB7 = lifecycleCancels.length;
  await page.click(`${editedJobBanner} button.action-button`);
  await page.waitForSelector(`${editedJobBanner} .ops-loop-error[role="alert"]`, { visible: true });
  assert.equal(lifecycleCancels.length, cancelsBeforeJB7 + 1, "JB3 banner Cancel sends one request");
  assert.equal(lifecycleCancels.at(-1).connection.host, "10.0.1.99");
  assert.equal(lifecycleCancels.at(-1).connection.port, 3310);
  assert.equal(lifecycleCancels.at(-1).connection.profile_id, "p-nav-2");
  assert.match(await page.$eval(`${editedJobBanner} .ops-loop-error`, e => e.textContent),
    /Outcome unknown\..*Synthetic cancellation reply was lost\./,
    "JB7 the failed Cancel preserves its unknown-outcome message");
  const statusBeforeJB7Recovery = lifecycleStatusReads.length;
  lifecycleStatusFailures.delete(editedJobId);
  await page.waitForFunction(s => !document.querySelector(`${s} .ops-loop-stale`), { timeout: 8000 }, editedJobBanner);
  assert.ok(lifecycleStatusReads.slice(statusBeforeJB7Recovery).some(b => b.id === editedJobId), "a later status request succeeds");
  assert.match(await page.$eval(`${editedJobBanner} .ops-loop-error`, e => e.textContent), /Outcome unknown/,
    "JB7 successful polling and owner rebinding do not erase a failed Cancel");
  assert.match(await page.$eval(`${editedJobBanner} strong`, e => e.textContent), /Dump started on 10\.0\.1\.12:3306 is running\./,
    "JB2 a saved-owner status reply still names the original server");

  // Restore the same job from a saved-connection-only registry match. The
  // edited address is used for access, never as the job's execution target.
  await h.savedSlow(s => s.kind === "health" && s.lifecycle_job_members?.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const listsBeforeJB2 = lifecycleJobLists.length;
  const connectsBeforeJB2 = connectCalls.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector(editedJobBanner, { visible: true, timeout: 8000 });
  assert.ok(lifecycleJobLists.slice(listsBeforeJB2).some(b => b.connection.profile_id === "p-nav-2" && b.connection.host === "10.0.1.99"),
    "JB2 reload lists the current saved owner without connecting to it");
  assert.equal(connectCalls.length, connectsBeforeJB2, "registry restore never opens a saved connection");
  assert.match(await page.$eval(`${editedJobBanner} strong`, e => e.textContent), /Dump started on 10\.0\.1\.12:3306 is running\./);
  assert.doesNotMatch(await page.$eval(`${editedJobBanner} strong`, e => e.textContent), /10\.0\.1\.99/);
  lifecycleCancelFailures.delete(editedJobId);
  await page.click(`${editedJobBanner} button.action-button`);
  await page.waitForFunction(s => !document.querySelector(s), {}, editedJobBanner);
  assert.equal(lifecycleCancels.at(-1).connection.host, "10.0.1.99", "JB3 Cancel works after saved-owner adoption");
  nav2Profile.host = "10.0.1.12";
  nav2Profile.port = 3306;
  lifecycleJobs.clear();
  await focusProfilesRefresh();

  // JB9: Health restores a job on its active member before Maintenance has
  // mounted. Server owns the polling, stale feedback and completion cleanup.
  const activeJobId = "job-jb9-active-health";
  const activeJobBanner = `.server-content > .ops-loop[data-maintenance-job="${activeJobId}"]`;
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: activeJobId,
    started_on: { host: "10.0.1.12", port: 3306 } }]);
  await openMaintenanceGroup();
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector(`.server-view[data-view="maintenance"] .ops-job[data-job="${activeJobId}"][data-state="running"]`);
  await h.view("health");
  await h.savedSlow(s => s.kind === "health" && s.lifecycle_job_members?.includes("p-nav-2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  lifecycleStatusFailures.add(activeJobId);
  const statusBeforeJB9 = lifecycleStatusReads.length;
  const connectsBeforeJB9 = connectCalls.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.server-view[data-view="health"]', { visible: true });
  assert.equal(await page.$('.server-view[data-view="maintenance"]'), null, "JB9 Maintenance is not mounted after the Health reload");
  await page.waitForSelector(`${activeJobBanner} .ops-loop-stale`, { visible: true, timeout: 8000 });
  const activePolls = lifecycleStatusReads.slice(statusBeforeJB9).filter(b => b.id === activeJobId);
  assert.ok(activePolls.length, "JB9 Server polls its active member without Maintenance");
  assert.equal(activePolls.every(b => b.connection.profile_id === "p-nav-2" && b.connection.host === "10.0.1.12" && !b.connection.password), true);
  assert.equal(connectCalls.length, connectsBeforeJB9, "JB9 restore and polling never open a saved connection");
  const maintenanceBadgeText = async () => {
    const floating = await h.floating();
    if (floating) await h.openViews();
    const label = await page.$eval('#server-nav-maintenance', e => e.textContent);
    if (floating) await page.keyboard.press("Escape");
    return label;
  };
  assert.match(await maintenanceBadgeText(), /1 running/, "JB9 the badge reflects the restored running job");
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: activeJobId,
    started_on: { host: "10.0.1.12", port: 3306 } }]);
  lifecycleStatusFailures.delete(activeJobId);
  await page.waitForFunction(s => !document.querySelector(s), { timeout: 8000 }, activeJobBanner);
  assert.doesNotMatch(await maintenanceBadgeText(), /running/, "JB9 completed status clears the Maintenance running badge");
  await h.savedSlow(s => !s.lifecycle_job_members?.includes("p-nav-2"));
  assert.equal(await page.$('.server-view[data-view="maintenance"]'), null, "JB9 completion was noticed without mounting Maintenance");
  lifecycleJobs.clear();

  // The active connection saved in the session, polled like savedSlow.
  async function savedConnectionHost(host) {
    for (let i = 0; i < 100; i++) {
      const saved = await page.evaluate(async () => {
        const t = (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token;
        return (await fetch("/api/session/load", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": t }, body: "{}" })).json();
      });
      if (saved.state?.query_lab?.connection?.host === host) return;
      await pause(100);
    }
    assert.fail(`the session never saved the active connection ${host}`);
  }
  // Home's group button reads "Open" after a reload and "Refresh" while the
  // group connection is active: take either, and wait for the connect.
  async function openOrRefreshNavGroup() {
    await page.click('.main-nav button[data-place="home"]');
    const both = 'button[aria-label="Refresh topology mf-nav"], button[aria-label="Open topology mf-nav"]';
    await page.waitForSelector(both, { visible: true });
    const before = connectCalls.length;
    await page.click(both);
    for (let i = 0; i < 120 && connectCalls.length === before; i++) await pause(25);
    assert.ok(connectCalls.length > before, "opened the topology mf-nav");
    await pause(400);
  }

  // JB4: an outside restored member is rechecked when the active connection or
  // group changes into its scope, and its note follows the saved connection's
  // current name and group instead of the fields snapshot at reload.
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-jb4" }]);
  await openOrRefreshNavGroup();
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-jb4"][data-state="running"]');
  await chooseMaintServer("p-nav-3");
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-jb4"]', { visible: true });
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  // Reload with solo-db (no group) active: p-nav-2 restores as outside.
  const soloOptJB4 = await connectionOption(page, "solo-db");
  await page.keyboard.press("Escape");
  await chooseConnection(page, soloOptJB4);
  await page.waitForFunction(() => /10\.0\.0\.99/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await savedConnectionHost("10.0.0.99");
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  const listsBeforeJB4Reload = lifecycleJobLists.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true, timeout: 8000 });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /maintenance job was running on nav-db-2 \(topology mf-nav\), which is outside the active connection's topology\./,
    "JB4 names the outside member with its group after reload");
  await pause(2000);
  assert.equal(lifecycleJobLists.slice(listsBeforeJB4Reload).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "JB4 never lists an outside member's registry");
  // A rename while outside updates the note (no stale snapshot fields).
  nav2Profile.name = "nav-db-2-renamed";
  await focusProfilesRefresh();
  await page.waitForFunction(() =>
    /nav-db-2-renamed \(topology mf-nav\)/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 4000 });
  // Switching the active connection into the member's group rechecks it.
  const nav1OptJB4 = await connectionOption(page, "nav-db-1");
  await page.keyboard.press("Escape");
  await chooseConnection(page, nav1OptJB4);
  await page.waitForFunction(() => /10\.0\.1\.11/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-jb4"]', { visible: true, timeout: 8000 });
  assert.ok(lifecycleJobLists.slice(listsBeforeJB4Reload).some((b) => b.connection.profile_id === "p-nav-2"),
    "JB4 lists the member's registry once the active connection enters its group");
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-note'), { timeout: 6000 });
  nav2Profile.name = "nav-db-2";
  await focusProfilesRefresh();

  // JB6: a restored member whose registry read keeps failing and which then
  // leaves the group moves to the outside note once and stops retrying.
  await savedConnectionHost("10.0.1.11");
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  failNav2JobsList = true;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true, timeout: 8000 });
  await page.waitForFunction(() =>
    /Status not refreshed/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""),
    { timeout: 8000 });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /Status not refreshed for nav-db-2/, "JB6 names the failed restore member with Status not refreshed");
  nav2Profile.group = "";
  await focusProfilesRefresh();
  await page.waitForFunction(() => {
    const t = document.querySelector('.server-content > .ops-note')?.textContent || "";
    return /no longer in a topology/.test(t) && !/Status not refreshed/.test(t);
  }, { timeout: 8000 });
  const jb6ListCount = lifecycleJobLists.filter((b) => b.connection.profile_id === "p-nav-2").length;
  await pause(4000);
  assert.equal(lifecycleJobLists.filter((b) => b.connection.profile_id === "p-nav-2").length, jb6ListCount,
    "JB6 stops retrying a member that left the group");
  failNav2JobsList = false;
  nav2Profile.group = "mf-nav";
  await focusProfilesRefresh();
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-jb4"]', { visible: true, timeout: 8000 });
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: "job-jb4" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job]'), { timeout: 6000 });
  lifecycleJobs.clear();

  // JB5: when the first saved-connections read after reload fails, remembered
  // job members are named in the list-failure note (no registry reads) instead
  // of staying pending in silence.
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-jb5" }]);
  await openOrRefreshNavGroup();
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-jb5"][data-state="running"]');
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-nav-2"));
  profilesFail = true;
  const listsBeforeJB5Reload = lifecycleJobLists.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-note', { visible: true, timeout: 8000 });
  assert.match(await page.$eval('.server-content > .ops-note', (e) => e.textContent.trim()),
    /maintenance job was running on p-nav-2, and the saved connections list could not be read/,
    "JB5 names the remembered member in the list-failure note");
  await pause(2000);
  assert.equal(lifecycleJobLists.slice(listsBeforeJB5Reload).some((b) => b.connection.profile_id === "p-nav-2"), false,
    "JB5 issues no registry reads for remembered members while the saved-connections list fails");
  profilesFail = false;
  await pause(1100);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-jb5"]', { visible: true, timeout: 8000 });
  assert.ok(lifecycleJobLists.slice(listsBeforeJB5Reload).some((b) => b.connection.profile_id === "p-nav-2"),
    "JB5 lists the member's registry once the saved-connections list recovers");
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: "job-jb5" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job]'), { timeout: 6000 });
  lifecycleJobs.clear();

  // JB8: a saved member id containing a comma survives the restore encoding
  // (JSON, not a comma-joined list) and is listed again after reload.
  profiles.push({
    id: "p-comma,2",
    name: "comma-db",
    host: "10.0.1.17",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "production",
    read_only: false,
    group: "mf-nav",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  });
  await focusProfilesRefresh();
  lifecycleJobs.set("10.0.1.17:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: "job-jb8" }]);
  await openOrRefreshNavGroup();
  await h.view("maintenance");
  await page.waitForSelector('.server-view[data-view="maintenance"] .group-server-select, .server-view[data-view="maintenance"] .group-server-segmented', { visible: true });
  await chooseMaintServer("p-comma,2", "comma-db");
  await page.waitForSelector('.server-view[data-view="maintenance"] .ops-job[data-job="job-jb8"][data-state="running"]');
  await h.savedSlow((s) => Array.isArray(s.lifecycle_job_members) && s.lifecycle_job_members.includes("p-comma,2"));
  await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
  const listsBeforeJB8Reload = lifecycleJobLists.length;
  await page.reload({ waitUntil: "networkidle0" });
  await page.click('.main-nav button[data-place="server"]');
  await page.waitForSelector('.main-nav button[data-place="server"].active');
  await page.waitForSelector('.server-content > .ops-loop[data-maintenance-job="job-jb8"]', { visible: true, timeout: 8000 });
  assert.ok(lifecycleJobLists.slice(listsBeforeJB8Reload).some((b) => b.connection.profile_id === "p-comma,2"),
    "JB8 restores a member id containing a comma");
  lifecycleJobs.set("10.0.1.17:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: "job-jb8" }]);
  await page.waitForFunction(() => !document.querySelector('.server-content > .ops-loop[data-maintenance-job]'), { timeout: 6000 });
  lifecycleJobs.clear();
  profiles.splice(profiles.findIndex((p) => p.id === "p-comma,2"), 1);
  await focusProfilesRefresh();
  await h.savedSlow((s) => !Array.isArray(s.lifecycle_job_members) || !s.lifecycle_job_members.includes("p-comma,2"));

  // Round 2 restores use controlled registry replies and the real saved
  // session. No database or saved-connection login is part of restoration.
  async function selectPlainMember(name, host) {
    const option = await connectionOption(page, name);
    await page.keyboard.press("Escape");
    await chooseConnection(page, option);
    await page.waitForFunction(wanted => document.querySelector(".window-toolbar .picker-target")?.textContent.includes(wanted), {}, host);
    await h.view("health");
    await savedConnectionHost(host);
  }
  async function restoreJobMembers(ids, waitUntil = "networkidle0") {
    await page.waitForFunction(() => document.querySelector(".session-status")?.dataset.state === "saved");
    await page.evaluate(async memberIds => {
      const token = (await (await fetch("/api/auth/session", { method: "POST", headers: {
        "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "",
      }, body: "{}" })).json()).token;
      const call = async (route, body) => (await fetch(`/api/session/${route}`, { method: "POST", headers: {
        "Content-Type": "application/json", "X-Myflames-Token": token,
      }, body: JSON.stringify(body) })).json();
      const saved = await call("load", {});
      saved.state.query_lab.slow.lifecycle_job_members = memberIds;
      const result = await call("save", { state: saved.state, revision: saved.revision, client_id: `round2-${Date.now()}`, seq: 1 });
      if (result.error || result.stale) throw new Error("Could not seed the restored job member ids");
    }, ids);
    await page.reload({ waitUntil });
    await page.waitForSelector('.main-nav button[data-place="server"]', { visible: true });
    await page.click('.main-nav button[data-place="server"]');
    await page.waitForSelector('.main-nav button[data-place="server"].active');
  }
  const maintView = '.server-view[data-view="maintenance"]';
  console.log("topology-groups: round-2 consent checks passed; checking restore races");

  // R2-2: a new job on an edited saved endpoint cannot erase a failed
  // restore of an older job belonging to that same saved connection id.
  await selectPlainMember("nav-db-1", "10.0.1.11");
  const oldRestoreJob = "job-r2-old-endpoint";
  const newRestoreJob = "job-r2-new-endpoint";
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: oldRestoreJob }]);
  lifecycleOwners.set(oldRestoreJob, { profileId: "p-nav-2", started_on: { host: "10.0.1.12", port: 3306 } });
  nav2Profile.host = "10.0.1.98";
  await focusProfilesRefresh();
  failNav2JobsList = true;
  await restoreJobMembers(["p-nav-2"]);
  await page.waitForFunction(() => /Status not refreshed for nav-db-2/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  await openMaintenanceGroup();
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector(`${maintView} .ops-actions button`, { visible: true });
  nextLifecycleStart = { ...structuredClone(lifecycleJobRunning), id: newRestoreJob };
  await page.waitForFunction(v => [...document.querySelectorAll(`${v} .ops-actions button`)]
    .some(b => /Start dump/.test(b.textContent) && !b.disabled), {}, maintView);
  await page.$$eval(`${maintView} .ops-actions button`, buttons => buttons.find(b => /Start dump/.test(b.textContent)).click());
  await page.waitForSelector('dialog.ops-confirm[open]');
  await page.click('dialog.ops-confirm .sheet-actions button:last-of-type');
  await page.waitForSelector(`${maintView} .ops-job[data-job="${newRestoreJob}"][data-state="running"]`);
  assert.match(await page.$eval('.server-content > .ops-note', e => e.textContent), /Status not refreshed for nav-db-2/,
    "starting a new job with the same profile id does not clear the failed restore");
  lifecycleJobs.set("10.0.1.98:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: newRestoreJob }]);
  await page.waitForSelector(`${maintView} .ops-job[data-job="${newRestoreJob}"][data-state="done"]`);
  await h.savedSlow(s => s.lifecycle_job_members?.includes("p-nav-2"));
  const failedListsBefore = lifecycleJobLists.filter(b => b.connection.profile_id === "p-nav-2").length;
  await pause(1900);
  assert.ok(lifecycleJobLists.filter(b => b.connection.profile_id === "p-nav-2").length > failedListsBefore,
    "the unresolved older registry keeps retrying after the new job finishes");
  failNav2JobsList = false;
  await page.waitForSelector(`${maintView} .ops-job[data-job="${oldRestoreJob}"][data-state="running"]`, { visible: true, timeout: 8000 });
  await page.waitForFunction(() => !/Status not refreshed/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: oldRestoreJob }]);
  await page.waitForSelector(`${maintView} .ops-job[data-job="${oldRestoreJob}"][data-state="done"]`);
  lifecycleJobs.clear();
  nav2Profile.host = "10.0.1.12";
  await focusProfilesRefresh();
  console.log("topology-groups: failed restore survives a new job on the same saved id");

  // R2-3: A is classified outside while B's registry reply is delayed. A
  // connection switch into A's group must abort/requeue that old batch.
  await selectPlainMember("solo-db", "10.0.0.99");
  const scopeJobId = "job-r2-scope-race";
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: scopeJobId }]);
  lifecycleListReply = body => body.connection.profile_id === "p-solo"
    ? { status: 200, body: { schema_version: "lifecycle-jobs-1.0", jobs: [] }, delay: 6500 } : null;
  const beforeScopeLists = lifecycleJobLists.length;
  await restoreJobMembers(["p-nav-2", "p-solo"], "domcontentloaded");
  for (let i = 0; i < 160 && !lifecycleJobLists.slice(beforeScopeLists).some(b => b.connection.profile_id === "p-solo"); i++) await pause(25);
  assert.ok(lifecycleJobLists.slice(beforeScopeLists).some(b => b.connection.profile_id === "p-solo"), "B's registry read is in flight");
  const scopeConnects = connectCalls.length;
  await selectPlainMember("nav-db-1", "10.0.1.11");
  await page.waitForSelector(`.server-content > .ops-loop[data-maintenance-job="${scopeJobId}"]`, { visible: true, timeout: 5000 });
  await pause(6700);
  assert.equal(await page.$(`.server-content > .ops-loop[data-maintenance-job="${scopeJobId}"]`) !== null, true,
    "B's late empty reply cannot leave the now-reachable A in the outside note");
  assert.doesNotMatch(await page.$$eval('.server-content > .ops-note', es => es.map(e => e.textContent).join(" ")), /nav-db-2.*outside/);
  assert.equal(connectCalls.length, scopeConnects, "scope reconciliation only reads registries");
  lifecycleListReply = null;
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: scopeJobId }]);
  await page.waitForFunction(id => !document.querySelector(`[data-maintenance-job="${id}"]`), {}, scopeJobId);
  lifecycleJobs.clear();
  console.log("topology-groups: scope changes requeue an in-flight restore batch");

  // R3a: the store can revoke a group after the page's profiles read. A
  // successful HTTP reply denying that scope is not an empty registry.
  await selectPlainMember("nav-db-1", "10.0.1.11");
  const deniedRestoreJob = "job-r3-scope-denied";
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: deniedRestoreJob }]);
  lifecycleListReply = body => {
    if (body.connection.profile_id !== "p-nav-2") return null;
    assert.equal(body.connection.group_name, "mf-nav", "the restore still carries its last known group");
    nav2Profile.group = "r3-outside";
    return { status: 200, body: { schema_version: "lifecycle-jobs-1.0", jobs: [], scope_denied: true } };
  };
  const beforeDeniedConnects = connectCalls.length;
  await restoreJobMembers(["p-nav-2"]);
  await page.waitForFunction(() => /Status not refreshed for nav-db-2/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  await h.savedSlow(s => s.lifecycle_job_members?.includes("p-nav-2"));
  assert.equal(await page.$(`[data-maintenance-job="${deniedRestoreJob}"]`), null,
    "a scope-denied reply adopts no job");
  await focusProfilesRefresh();
  await page.waitForFunction(() => /nav-db-2.*r3-outside.*outside/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  await h.savedSlow(s => s.lifecycle_job_members?.includes("p-nav-2"));
  const deniedLists = lifecycleJobLists.filter(b => b.connection.profile_id === "p-nav-2").length;
  await pause(1800);
  assert.equal(lifecycleJobLists.filter(b => b.connection.profile_id === "p-nav-2").length, deniedLists,
    "a denied member reclassified outside stops registry retries");
  lifecycleListReply = null;
  nav2Profile.group = "mf-nav";
  await focusProfilesRefresh();
  await page.waitForSelector(`.server-content > .ops-loop[data-maintenance-job="${deniedRestoreJob}"]`, { visible: true, timeout: 8000 });
  assert.equal(connectCalls.length, beforeDeniedConnects, "scope denial and recovery never open a saved connection");
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: deniedRestoreJob }]);
  await page.waitForFunction(id => !document.querySelector(`[data-maintenance-job="${id}"]`), {}, deniedRestoreJob);
  lifecycleJobs.clear();
  console.log("topology-groups: scope-denied restore retains the member until group consent recovers");

  // R2-5: equal database host/port through a different SSH destination is
  // still a different execution target. Both banner and card keep the route.
  const sshJobId = "job-r2-ssh-route";
  nav2Profile.ssh_host = "old-bastion.example";
  nav2Profile.ssh_port = 2222;
  nav2Profile.ssh_user = "private-ssh-user";
  await focusProfilesRefresh();
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: sshJobId,
    started_on: { host: "10.0.1.12", port: 3306, ssh_host: "old-bastion.example", ssh_port: 2222 } }]);
  await openMaintenanceGroup();
  await chooseMaintServer("p-nav-2");
  await page.waitForSelector(`${maintView} .ops-job[data-job="${sshJobId}"]`);
  await chooseMaintServer("p-nav-3");
  await h.view("health");
  nav2Profile.ssh_host = "new-bastion.example";
  nav2Profile.ssh_port = 2200;
  await focusProfilesRefresh();
  const sshBanner = `.server-content > .ops-loop[data-maintenance-job="${sshJobId}"]`;
  await page.waitForSelector(sshBanner, { visible: true });
  for (let i = 0; i < 160 && !lifecycleStatusReads.some(b => b.id === sshJobId && b.connection.ssh_host === "new-bastion.example"); i++) await pause(25);
  assert.ok(lifecycleStatusReads.some(b => b.id === sshJobId && b.connection.ssh_host === "new-bastion.example"));
  assert.match(await page.$eval(`${sshBanner} strong`, e => e.textContent), /started on 10\.0\.1\.12:3306 via old-bastion\.example:2222/);
  await h.view("maintenance");
  assert.match(await page.$eval(`${maintView} .ops-job[data-job="${sshJobId}"] strong`, e => e.textContent), /via old-bastion\.example:2222/);
  assert.doesNotMatch(await page.$eval(`${maintView} .ops-job[data-job="${sshJobId}"] strong`, e => e.textContent), /new-bastion|private-ssh-user/);
  lifecycleJobs.set("10.0.1.12:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: sshJobId,
    started_on: { host: "10.0.1.12", port: 3306, ssh_host: "old-bastion.example", ssh_port: 2222 } }]);
  await page.waitForSelector(`${maintView} .ops-job[data-job="${sshJobId}"][data-state="done"]`);
  lifecycleJobs.clear();
  delete nav2Profile.ssh_host;
  delete nav2Profile.ssh_port;
  delete nav2Profile.ssh_user;
  await focusProfilesRefresh();
  console.log("topology-groups: job labels preserve the original public SSH destination");

  // R2-6: [a, b,c, owner] and [a,b, c, owner] have the same comma-joined
  // text. Only the group snapshot changes, not the successful profiles value.
  const commaProfiles = ["a", "b,c", "a,b", "c"].map((id, i) => ({ ...profiles.find(p => p.id === "p-nav-1"),
    id, name: `scope-${id}`, host: `10.0.2.${i + 1}`, group: "mf-nav" }));
  profiles.push(...commaProfiles);
  await focusProfilesRefresh();
  await selectPlainMember("nav-db-1", "10.0.1.11");
  const commaJobId = "job-r2-comma-scope";
  lifecycleJobs.set("10.0.2.3:3306:dba", [{ ...structuredClone(lifecycleJobRunning), id: commaJobId }]);
  lifecycleListReply = body => body.connection.profile_id === "a,b"
    ? { status: 500, body: { error: "Hold the restored member until its group opens." } } : null;
  await restoreJobMembers(["a,b"]);
  await page.waitForFunction(() => /Status not refreshed/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  navGroupMemberIds = ["a", "b,c", "p-nav-1"];
  await openOrRefreshNavGroup();
  await h.view("health");
  await page.waitForFunction(() => /scope-a,b.*outside/.test(document.querySelector('.server-content > .ops-note')?.textContent || ""));
  lifecycleListReply = null;
  navGroupMemberIds = ["a,b", "c", "p-nav-1"];
  await openOrRefreshNavGroup();
  await h.view("health");
  await page.waitForSelector(`.server-content > .ops-loop[data-maintenance-job="${commaJobId}"]`, { visible: true, timeout: 8000 });
  assert.ok(lifecycleJobLists.some(b => b.connection.profile_id === "a,b" && b.connection.group_name === "mf-nav"),
    "unambiguous group scope encoding requeues the newly reachable comma id");
  lifecycleJobs.set("10.0.2.3:3306:dba", [{ ...structuredClone(lifecycleJobDone), id: commaJobId }]);
  await page.waitForFunction(id => !document.querySelector(`[data-maintenance-job="${id}"]`), {}, commaJobId);
  navGroupMemberIds = null;
  for (const p of commaProfiles) profiles.splice(profiles.indexOf(p), 1);
  lifecycleJobs.clear();
  await focusProfilesRefresh();

  // H2 plain connection: a saved connection that was never in a group says
  // "not in a connection group", never "no longer in a connection group".
  profiles.push({
    id: "p-plain",
    name: "plain-db",
    host: "10.0.0.77",
    port: 3306,
    user: "dba",
    database: "",
    ssl_mode: "PREFERRED",
    ssl_ca: "",
    type: "development",
    read_only: false,
    group: "",
    remember_password: true,
    has_saved_password: true,
    secret_backend: "vault",
    secret_backend_label: "myflames encrypted vault",
  });
  await focusProfilesRefresh();
  loopRegistry.clear();
  loopRegistry.set("10.0.0.77:3306:dba", [{ ...structuredClone(loopRunning), job_id: "job-h2-plain" }]);
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.main-nav button[data-place="replication"].active');
  const plainOptH2 = await connectionOption(page, "plain-db");
  await page.keyboard.press("Escape");
  await chooseConnection(page, plainOptH2);
  await page.waitForFunction(() => /10\.0\.0\.77/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.click(`${replicationView} button[data-action="refresh"]`);
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  const nav1OptH2 = await connectionOption(page, "nav-db-1");
  await page.keyboard.press("Escape");
  await chooseConnection(page, nav1OptH2);
  await page.waitForFunction(() => /10\.0\.1\.11/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.waitForSelector('.replication-place .ops-note', { visible: true });
  const h2PlainNote = await page.$eval('.replication-place .ops-note', (e) => e.textContent.trim());
  assert.match(h2PlainNote, /plain-db, which is not in a topology\. Open plain-db to check or stop it\./,
    "H2 plain connection never in a group says 'not in a topology'");
  assert.doesNotMatch(h2PlainNote, /no longer/, "H2 plain connection never says 'no longer'");
  const plainOptBack = await connectionOption(page, "plain-db");
  await page.keyboard.press("Escape");
  await chooseConnection(page, plainOptBack);
  await page.waitForFunction(() => /10\.0\.0\.77/.test(document.querySelector(".window-toolbar .picker-target")?.textContent || ""));
  await page.waitForSelector('.replication-place .ops-loop[data-loop="running"]', { visible: true });
  await page.click('.replication-place .ops-loop[data-loop="running"] button');
  await page.waitForFunction(() => !document.querySelector('.replication-place .ops-loop[data-loop="running"]'));
  loopRegistry.clear();

  assert.deepEqual(h.errors, [], "Group actions and replication branch changes produce no runtime exceptions");

  console.log(`topology-groups: ok (${writtenShots.length} screenshots: ${writtenShots.join(", ")})`);
} finally {
  await h.close();
}
