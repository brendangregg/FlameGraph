// The Cluster place: mocked /api/live/cluster answering cluster-1.0 reports
// that the real backend computed (cluster-fixtures.py: live recordings of a
// MariaDB 11.8 Galera, a Percona XtraDB Cluster 8.4 and a MySQL 8.4 InnoDB
// Cluster, states derived from them, and synthetic servers), and the real
// Python server for the session and saved connections. Covers: the place
// right after Replication, nothing read until it is on screen, one read on
// open, each kind (Galera, PXC, InnoDB Cluster with routers, multi-primary
// Group Replication), the topology (member cards, roles, "This connection",
// a degraded member drawn apart by a dashed edge, a broken link and a mark,
// not color alone; controlled motion), Members and Routers tables, the inspector
// per member and per router, findings, the not-a-cluster state and the
// sidebar item that looks disabled but stays focusable, an account that
// cannot read, connection binding (another connection's report greyed, the
// sidebar back to normal), Refresh, Refresh all feeding the place, keyboard,
// and the 720 px window. The whole-cluster view on a Group connection
// (galera-peers-1.0: peer rows on the cards, the Nodes table and the
// inspector, the per-connection list, the tone the summary folds in), the
// health window (galera-window-1.0: the "Last N s" block, its findings
// superseding the report's, the busy and unavailable lines, markup abuse
// cases) and the triggers of both reads.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chooseConnection, connectionOption, layoutMatrix, openConnectionPicker, openRefreshMenu } from "./chrome-helpers.mjs";
import { load, open, pause } from "./perf-harness.mjs";

const csShots = fileURLToPath(new URL("../../../local/cs-shots/", import.meta.url));
mkdirSync(csShots, { recursive: true });
const peerShots = fileURLToPath(new URL("../../../local/screens/", import.meta.url));
mkdirSync(peerShots, { recursive: true });
const int2Shots = fileURLToPath(new URL("../../../local/galera/int2/shots/", import.meta.url));
mkdirSync(int2Shots, { recursive: true });
const l5Shots = fileURLToPath(new URL("../../../local/galera/int2/shots-l5/", import.meta.url));
mkdirSync(l5Shots, { recursive: true });
const l5bShots = fileURLToPath(new URL("../../../local/galera/int2/shots-l5b/", import.meta.url));
mkdirSync(l5bShots, { recursive: true });
const fx5Shots = fileURLToPath(new URL("../../../local/galera/int2/shots-fx5/", import.meta.url));
mkdirSync(fx5Shots, { recursive: true });
const secShots = fileURLToPath(new URL("../../../local/galera/int2/shots-sec/", import.meta.url));
mkdirSync(secShots, { recursive: true });
const sec2Shots = fileURLToPath(new URL("../../../local/galera/int2/shots-sec2/", import.meta.url));
mkdirSync(sec2Shots, { recursive: true });
const rmUiclShots = fileURLToPath(new URL("../../../local/rel371/shots-rmuicl/", import.meta.url));
mkdirSync(rmUiclShots, { recursive: true });

const R = {};
for (const name of ["galera-11.8-healthy", "galera-11.8-donor", "galera-11.8-two-of-three", "galera-11.8-non-primary", "pxc-8.4-healthy",
  "pxc-8.4-donor", "pxc-8.4-member-donor", "ic-8.4-healthy", "ic-8.4-degraded", "ic-8.4-unreachable", "ic-8.4-no-quorum",
  "ic-8.4-member-offline", "ic-8.4-local-offline", "gr-8.4-multi-primary", "gr-8.4-denied", "mysql-8.4-standalone",
  "mariadb-11.8-standalone", "pxc-8.4-two-of-three", "galera-11.8-two-nodes", "galera-11.8-partial-seeds", "galera-mysql-8.4-healthy",
  "galera-11.8-wsrep-off", "ic-8.4-read-replica", "ic-8.4-read-replica-local", "plan-switchover", "result-switchover",
  "progress-sending", "ic-8.4-clusterset-primary", "ic-8.4-clusterset-replica", "ic-8.4-clusterset-replica-channel-off",
  "ic-8.4-clusterset-invalidated", "ic-8.4-read-replica-clusterset",
  "ic-8.4-clusterset-primary-fenced", "ic-8.4-clusterset-primary-no-quorum",
  "window-galera-ok", "window-galera-busy"]) R[name] = await load(`cluster-${name}.json`);

const view = '.server-view[data-view="cluster"]';
// The Cluster place moved into Topology: the sidebar marker is on the Topology item,
// and openClusterTab() reaches the cluster view (the Cluster tab on a Group connection).
const nav = '.main-nav button[data-place="topology"]';
const plans = [];
const sends = [];
const declined = [];
const connectCalls = [];
const peerCalls = [];
// The whole-cluster read of the galera group, armed per case (body, delay).
const peersMock = { body: null, delay: 0 };
const windowCalls = [];
// The health window of the connected Galera or PXC node (galera-window-1.0),
// armed per case (body, delay).
const windowMock = { body: null, delay: 0 };
// The Recovery advisor endpoints (galera-recovery-1.0), built in parallel in
// the backend; mocked here from the shared contract. Every call is recorded:
// none must happen on Cluster open (collect only on a click). Each handler
// rejects a request field the server does not accept (the accepted sets of
// myflames/cluster_recovery.py), so a client drift fails this suite.
const recoveryCalls = [];
const recoveryMock = { collect: null, collectDelay: 0, evidence: null, evidenceDelay: 0, evidenceError: null, commands: null, review: null, reviewError: null, run: null, runDelay: 0, runError: null, runUnknown: null, nodeError: null };
// The accepted request fields per endpoint (cluster_recovery.py _fields and
// _evidence): a drift in the client is refused here like the server refuses it.
const RECOVERY_ACCEPTED = {
  collect: { required: ["connection"], optional: ["session"] },
  evidence: { required: ["session", "node", "kind"], optional: ["text", "facts"] },
  commands: { required: ["session", "node"], optional: [] },
  review: { required: ["session", "node", "row_id"], optional: [] },
  run: { required: ["session", "node", "row_id", "token", "typed"], optional: [] },
  cancel: { required: ["session", "node"], optional: [] },
  node: { required: ["connection", "profile_id", "ssh_connection_id", "sftp_state_dir", "sudo"], optional: [] },
};
const RECOVERY_PASTES = new Set(["grastate_paste", "gvwstate_paste", "recovery_paste"]);
const RECOVERY_KINDS = new Set([...RECOVERY_PASTES, "stopped", "install", "still_off", "inventory_complete", "ack", "outcome_unknown"]);
function recoveryFieldError(kind, body) {
  const spec = RECOVERY_ACCEPTED[kind];
  const allowed = new Set([...spec.required, ...spec.optional]);
  for (const key of Object.keys(body || {})) if (!allowed.has(key)) return `Send only the required recovery fields: ${[...allowed].sort().join(", ")}; got ${key}.`;
  for (const key of spec.required) if (!(key in (body || {}))) return `Missing recovery field: ${key}.`;
  if (kind === "evidence") {
    if (!RECOVERY_KINDS.has(body.kind)) return "Unknown recovery evidence kind.";
    const extra = Object.keys(body).filter((k) => !["session", "node", "kind"].includes(k)).sort();
    const expected = RECOVERY_PASTES.has(body.kind) ? ["text"] : body.kind === "install" ? ["facts"] : [];
    if (extra.join(",") !== expected.join(",")) return "Send only the text or installation facts required for this evidence kind.";
  }
  return null;
}
// The reviewed action's result, armed per case (body, delay).
const actionMock = { body: null, delay: 1500 };
// Filled with the saved ids of the galera group profiles before they connect.
const galeraIds = {};
// Filled with the saved ids of the recovery group profiles before they connect.
const recoveryIds = {};
const unreadIds = {};
const galeraRoIds = {};
let planDelay = 0;
// Topology "production" without its DR member (a member that left the
// topology after a history stop read it), armed per case.
const productionMock = { withoutRemote: false };
const remoteCalls = { accessList: 0, plan: [], run: [], cancel: [], acknowledge: [], revoke: [] };
const remoteMock = {
  links: [],
  planReply: null,
  runHandler: null,
  ackReply: { status: 200, body: { acknowledged: true, audit_id: 901 } },
  progressReply: null,
};
const sshMock = {
  connections: [
    { id: "ssh-1", name: "galera-1 ssh", host: "192.168.80.12", port: 22, user: "ops", auth: "agent", key_path: "", has_secret: false, remote_dir: "", local_dir: "", updated: "2026-11-28T10:00:00Z" },
    { id: "ssh-2", name: "galera-2 ssh", host: "192.168.80.13", port: 22, user: "ops", auth: "agent", key_path: "", has_secret: false, remote_dir: "", local_dir: "", updated: "2026-11-28T10:00:00Z" },
  ],
};
// Seed the galera and recovery topologies with their saved Galera identities
// (what myflames records after a Cluster read), so Topology's Cluster actions
// tab and Recovery advisor recognize their cluster kind even when every node is down.
// The unread topology has no saved identity: a stopped cluster never read.
const galeraClusterUuid = R["galera-11.8-healthy"].cluster.uuid;
const galeraClusterName = R["galera-11.8-healthy"].cluster.name;
const galeraNodeUuids = Object.fromEntries(R["galera-11.8-healthy"].members.map((m) => [m.name, m.uuid]));
const clusterSeed = `from myflames.workspace_store import WorkspaceStore
import json, sys
s = WorkspaceStore(sys.argv[1]); ids = {}
def add(name, host, group, identity, read_only=False):
    p = s.save('profile', dict(name=name, host=host, port=3306, user='dba', database='', ssl_mode='PREFERRED', ssl_ca='', read_only=read_only, group=group))
    if identity:
        s.record_topology_identity(p['id'], identity)
    ids[name] = p['id']
for name, host, nuuid in [
    ('galera-1', '192.168.80.12', ${JSON.stringify(galeraNodeUuids["galera-1"])}),
    ('galera-2', '192.168.80.13', ${JSON.stringify(galeraNodeUuids["galera-2"])}),
    ('galera-3', '192.168.80.14', ${JSON.stringify(galeraNodeUuids["galera-3"])}),
]:
    add(name, host, 'galera', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': ${JSON.stringify(galeraClusterUuid)}, 'cluster_name': ${JSON.stringify(galeraClusterName)}, 'wsrep_node_uuid': nuuid})
for name, host, nuuid in [
    ('rec-1', '192.168.90.12', 'rec-node-1'),
    ('rec-2', '192.168.90.13', 'rec-node-2'),
]:
    add(name, host, 'recovery', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': 'wsrep-recovery-0001', 'cluster_name': 'recovery', 'wsrep_node_uuid': nuuid})
for name, host in [('unread-1', '192.168.91.12'), ('unread-2', '192.168.91.13')]:
    add(name, host, 'unread', None)
for name, host, nuuid in [
    ('galera-ro-1', '192.168.92.12', 'ro-node-1'),
    ('galera-ro-2', '192.168.92.13', 'ro-node-2'),
]:
    add(name, host, 'galera-ro', {'cluster_kind': 'galera', 'wsrep_cluster_uuid': 'wsrep-ro-0001', 'cluster_name': 'galera-ro', 'wsrep_node_uuid': nuuid}, read_only=True)
print(json.dumps(ids))
`;
const topologyCalls = [];
const h = await open("/api/live/cluster", "cluster", {
  // Changed: a Group connection of unknown kind opens Topology on Map, which reads /api/live/topology;
  // answered with a fast 400 so the real backend never logs in to the fixture hosts.
  "/api/live/topology": (body) => { topologyCalls.push(body); return { status: 400, body: { error: "The topology map is not armed in this suite." } }; },
  "/api/live/cluster/plan": (body) => {
    plans.push(body);
    const plan = body.action === "check_clusterset" ? {
      ...R["plan-switchover"], action: "check_clusterset", title: "Check ClusterSet with MySQL Shell?", confirm_label: "Check ClusterSet",
      typed_guard: null, review_token: "check-token", statements: ["print(JSON.stringify(myflamesClusterSet.status({extended: 1}), null, 2));"],
      policy: { action: "allow", tone: "danger", title: "Read", text: "This check only reads.", connection_type: "production", read_only: true },
    } : R["plan-switchover"];
    return { status: 200, body: plan, delay: planDelay };
  },
  "/api/live/cluster/action": (body) => { sends.push(body); return { status: 200, body: actionMock.body || R["result-switchover"], delay: actionMock.delay }; },
  // The backend endpoint is written in parallel; mocked here from the shared
  // contract (galera-peers-1.0).
  "/api/live/cluster/peers": (body) => {
    peerCalls.push(body);
    return peersMock.body
      ? { status: 200, body: peersMock.body, delay: peersMock.delay }
      : { status: 400, body: { error: "The peers answer is not armed in this case." } };
  },
  // The backend endpoint is written in parallel; mocked here from the shared
  // contract (galera-window-1.0; the bodies are computed by the real
  // myflames/galera_window.py from the recorded wsrep status rows).
  "/api/live/cluster/window": (body) => {
    windowCalls.push(body);
    return windowMock.body
      ? { status: 200, body: windowMock.body, delay: windowMock.delay }
      : { status: 400, body: { error: "The window answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/collect": (body) => {
    recoveryCalls.push({ kind: "collect", body });
    const bad = recoveryFieldError("collect", body);
    if (bad) return { status: 400, body: { error: bad } };
    return recoveryMock.collect
      ? { status: 200, body: recoveryMock.collect, delay: recoveryMock.collectDelay }
      : { status: 400, body: { error: "The recovery collect answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/evidence": (body) => {
    recoveryCalls.push({ kind: "evidence", body });
    const bad = recoveryFieldError("evidence", body);
    if (bad) return { status: 400, body: { error: bad } };
    if (recoveryMock.evidenceError) return { status: 400, body: { error: recoveryMock.evidenceError } };
    return recoveryMock.evidence
      ? { status: 200, body: recoveryMock.evidence, delay: recoveryMock.evidenceDelay }
      : { status: 400, body: { error: "The recovery evidence answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/commands": (body) => {
    recoveryCalls.push({ kind: "commands", body });
    const bad = recoveryFieldError("commands", body);
    if (bad) return { status: 400, body: { error: bad } };
    return recoveryMock.commands
      ? { status: 200, body: recoveryMock.commands }
      : { status: 400, body: { error: "The commands answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/review": (body) => {
    recoveryCalls.push({ kind: "review", body });
    const bad = recoveryFieldError("review", body);
    if (bad) return { status: 400, body: { error: bad } };
    if (recoveryMock.reviewError) return { status: 400, body: { error: recoveryMock.reviewError } };
    return recoveryMock.review
      ? { status: 200, body: recoveryMock.review }
      : { status: 400, body: { error: "The review answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/run": (body) => {
    recoveryCalls.push({ kind: "run", body });
    const bad = recoveryFieldError("run", body);
    if (bad) return { status: 400, body: { error: bad } };
    if (recoveryMock.runError) return { status: 400, body: { error: recoveryMock.runError } };
    // The server's RunOutcomeUnknown answer (myflames/ui.py): HTTP 500 with
    // outcome "unknown", for example a parse failure after SSH started.
    if (recoveryMock.runUnknown) return { status: 500, body: { error: recoveryMock.runUnknown, status: "unknown", outcome: "unknown",
      audit_id: "37e2f9bcf8b24af296799cd5c000f18e", progress_id: "196d7d995666b7765309b0de04ad1ef5" } };
    return recoveryMock.run
      ? { status: 200, body: recoveryMock.run, delay: recoveryMock.runDelay }
      : { status: 400, body: { error: "The run answer is not armed in this case." } };
  },
  "/api/live/cluster/recovery/cancel": (body) => {
    recoveryCalls.push({ kind: "cancel", body });
    const bad = recoveryFieldError("cancel", body);
    if (bad) return { status: 400, body: { error: bad } };
    return { status: 200, body: { schema: "galera-recovery-1.0", session: body.session || null, node: body.node || null, cancelled: true } };
  },
  "/api/live/cluster/recovery/node": (body) => {
    recoveryCalls.push({ kind: "node", body });
    const bad = recoveryFieldError("node", body);
    if (bad) return { status: 400, body: { error: bad } };
    if (recoveryMock.nodeError) return { status: 400, body: { error: recoveryMock.nodeError } };
    return { status: 200, body: { schema: "galera-recovery-1.0", node: {
      node: body.profile_id || null, profile_id: body.profile_id || null, name: body.profile_id || "node",
      ssh_connection_id: body.ssh_connection_id || null, sftp_state_dir: body.sftp_state_dir || null,
      sudo: !!body.sudo, revision: 1,
      ssh: body.ssh_connection_id ? "linked" : "none",
      ssh_reason: body.ssh_connection_id ? null : "No SSH connection: while this server is stopped, myflames cannot read its grastate.dat or gvwstate.dat, and cannot run recovery or start commands on it. You can paste their output instead.",
      limits: [] } } };
  },
  // The saved SSH connections the Node access table offers: local store data,
  // never a login.
  "/api/ssh/connections/list": () => ({ status: 200, body: {
    connections: sshMock.connections, known_hosts_file: "/tmp/known_hosts" } }),
  "/api/remote/access/list": () => {
    remoteCalls.accessList += 1;
    return { status: 200, body: { links: remoteMock.links, galera_nodes: [] } };
  },
  "/api/review/revoke": (body) => {
    remoteCalls.revoke.push(body);
    return { status: 200, body: { revoked: true } };
  },
  "/api/remote/action/plan": (body) => {
    remoteCalls.plan.push(body);
    return remoteMock.planReply
      ? remoteMock.planReply(body)
      : { status: 400, body: { error: "No remote plan mock armed.", code: "not_mocked" } };
  },
  "/api/remote/action/run": (body, request) => {
    remoteCalls.run.push(body);
    if (!remoteMock.runHandler) {
      return { status: 400, body: { error: "No remote run mock armed.", code: "not_mocked" } };
    }
    return typeof remoteMock.runHandler === "function"
      ? remoteMock.runHandler(body, request)
      : remoteMock.runHandler;
  },
  "/api/remote/action/cancel": (body) => {
    remoteCalls.cancel.push(body);
    return { status: 200, body: { cancelled: true, progress_id: body.progress_id } };
  },
  "/api/remote/action/acknowledge": (body) => {
    remoteCalls.acknowledge.push(body);
    return typeof remoteMock.ackReply === "function" ? remoteMock.ackReply(body) : remoteMock.ackReply;
  },
  "/api/live/action/progress": (body) =>
    remoteMock.progressReply
      ? (typeof remoteMock.progressReply === "function" ? remoteMock.progressReply(body) : remoteMock.progressReply)
      : ({ status: 200, body: R["progress-sending"] }),
  "/api/audit/declined": (body) => { declined.push(body); return { status: 200, body: { audit_id: "x", status: "declined" } }; },
  // The ClusterSet fixture's routes name the members of group "production":
  // "local" (Local member, mf-ic-1) and "remote" (DR member, mf-dr-1). The
  // galera group's members are the three nodes of the galera-11.8 fixtures.
  "/api/connect": (body) => {
    connectCalls.push(body);
    const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
    const member = (id, profileName, host, role) => ({
      profile_id: id, profile_name: profileName, host, port: 3306,
      safety: { type: "production", read_only: false },
      server_uuid: null, role, state: null, reachable: true,
    });
    if (name === "galera") return { status: 200, body: {
      version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
      databases: [], schemas: [],
      group_connection: {
        group_name: "galera",
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: body.active_member_profile_id || galeraIds["galera-1"],
        primary_profile_id: null,
        members: [member(galeraIds["galera-1"], "galera-1", "192.168.80.12", null),
          member(galeraIds["galera-2"], "galera-2", "192.168.80.13", null),
          member(galeraIds["galera-3"], "galera-3", "192.168.80.14", null)],
      },
    } };
    if (name === "recovery") return { status: 200, body: {
      version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
      databases: [], schemas: [],
      group_connection: {
        group_name: "recovery",
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: body.active_member_profile_id || recoveryIds["rec-1"],
        primary_profile_id: null,
        members: [member(recoveryIds["rec-1"], "rec-1", "192.168.90.12", null),
          member(recoveryIds["rec-2"], "rec-2", "192.168.90.13", null)],
      },
    } };
    if (name === "unread") return { status: 200, body: {
      version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
      databases: [], schemas: [],
      group_connection: {
        group_name: "unread",
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: body.active_member_profile_id || unreadIds["unread-1"],
        primary_profile_id: null,
        members: [member(unreadIds["unread-1"], "unread-1", "192.168.91.12", null),
          member(unreadIds["unread-2"], "unread-2", "192.168.91.13", null)],
      },
    } };
    if (name === "galera-ro") return { status: 200, body: {
      version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
      databases: [], schemas: [],
      group_connection: {
        group_name: "galera-ro",
        effective_safety: { type: "production", read_only: true },
        active_member_profile_id: body.active_member_profile_id || galeraRoIds["galera-ro-1"],
        primary_profile_id: null,
        members: [
          { ...member(galeraRoIds["galera-ro-1"], "galera-ro-1", "192.168.92.12", null), safety: { type: "production", read_only: true } },
          { ...member(galeraRoIds["galera-ro-2"], "galera-ro-2", "192.168.92.13", null), safety: { type: "production", read_only: true } },
        ],
      },
    } };
    if (name !== "production") return { status: 400, body: { error: "No saved connection belongs to this topology." } };
    return { status: 200, body: {
      version: "8.4.3", engine: "mysql", flavor: "mysql", product: "MySQL",
      databases: [], schemas: [],
      group_connection: {
        group_name: "production",
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: "local",
        primary_profile_id: "local",
        members: [member("local", "Local member", "mf-ic-1", "PRIMARY"), member("remote", "DR member", "mf-dr-1", "SECONDARY")]
          .filter((m) => !productionMock.withoutRemote || m.profile_id !== "remote"),
      },
    } };
  },
}, { seed: clusterSeed });
const { page, state } = h;
const api = (route, body) =>
  page.evaluate(async (r, b) => {
    const token = (await (await fetch("/api/auth/session", { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" }, body: "{}" })).json()).token;
    const response = await fetch(r, { method: "POST", headers: { "Content-Type": "application/json", "X-Myflames-Token": token }, body: JSON.stringify(b) });
    return response.json();
  }, route, body);
/** The findings with their Details state, in order. */
const findingStates = () => page.$$eval(`${view} .cluster-findings li`, (lis) => lis.map((li) => ({
  title: li.querySelector(".cluster-finding-title").textContent,
  expanded: li.querySelector(".cluster-finding-toggle").getAttribute("aria-expanded") })));
async function toggleFinding(pattern) {
  const at = (await findingStates()).findIndex((f) => pattern.test(f.title));
  assert.ok(at >= 0, `a finding matches ${pattern}`);
  await page.click(`${view} .cluster-findings li:nth-child(${at + 1}) .cluster-finding-toggle`);
}
const visible = (selector) => page.$$eval(selector, (els) => els.filter((e) => e.offsetParent || e.getClientRects().length).map((e) => e.textContent.replace(/\s+/g, " ").trim()));
const shot = (file) => page.screenshot({ path: path.join(h.shots, file), fullPage: false });
const MOD = process.platform === "darwin" ? "Meta" : "Control";
const rgbChannels = (cssColor) => {
  const m = String(cssColor || "").match(/rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};
const luminance = (rgb) => (rgb ? 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2] : NaN);
const findAx = (node, pred) => {
  if (!node) return null;
  if (pred(node)) return node;
  for (const child of node.children || []) {
    const hit = findAx(child, pred);
    if (hit) return hit;
  }
  return null;
};
async function answer(report) {
  state.fallback = { status: 200, body: report };
}
/** Select appearance through Settings > Appearance (the app's own preference
 * flow, without opening the command palette or sending catalog reads) and
 * wait for persistence so no stale preference reply repaints before a shot (W9). */
async function setTheme(theme) {
  await page.evaluate(() => window.dispatchEvent(new CustomEvent("myflames-popover", { detail: "" })));
  await page.keyboard.down(MOD);
  await page.keyboard.press(",");
  await page.keyboard.up(MOD);
  await page.waitForSelector(`.settings-page .theme-card[data-theme-id="${theme}"]`, { visible: true });
  await page.click(`.settings-page .theme-card[data-theme-id="${theme}"]`);
  await page.evaluate(async () => { await window.__myflamesFlushUiPreferences?.(); });
  await page.waitForFunction(async (expected) => {
    const current = document.documentElement.dataset.theme || "system";
    if (current !== expected) return false;
    const reply = await fetch("/api/settings/ui", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" },
      body: "{}",
    }).then((r) => r.json());
    return reply.preferences?.theme === expected;
  }, {}, theme);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));
  await page.waitForSelector(view, { visible: true });
}
async function assertThemeColors(theme, msgSelector, contextLabel) {
  const colors = await page.evaluate((sel) => {
    const msg = document.querySelector(sel);
    return {
      attr: document.documentElement.dataset.theme || "system",
      scheme: getComputedStyle(document.documentElement).colorScheme,
      bodyBg: getComputedStyle(document.body).backgroundColor,
      msgBg: msg ? getComputedStyle(msg).backgroundColor : "",
      msgInk: msg ? getComputedStyle(msg).color : "",
    };
  }, msgSelector);
  assert.equal(colors.attr, theme, `${contextLabel}: data-theme is ${theme}`);
  assert.equal(colors.scheme, theme, `${contextLabel}: color-scheme is ${theme}`);
  const bodyL = luminance(rgbChannels(colors.bodyBg));
  const msgBgL = luminance(rgbChannels(colors.msgBg));
  const msgInkL = luminance(rgbChannels(colors.msgInk));
  if (theme === "dark") {
    assert.ok(bodyL < 80 && msgBgL < 80 && msgInkL > 150, `${contextLabel}: expected dark colors, got ${JSON.stringify(colors)}`);
  } else {
    assert.ok(bodyL > 200 && msgBgL > 200 && msgInkL < 120, `${contextLabel}: expected light colors, got ${JSON.stringify(colors)}`);
  }
  return colors;
}
async function assertNoChromeOverlap(msgSelector, contextLabel) {
  const check = await page.evaluate((sel) => {
    const msg = document.querySelector(sel);
    if (!msg) return { found: false };
    const r = msg.getBoundingClientRect();
    const overlaps = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
    const statusBar = document.querySelector(".window-statusbar");
    const statusRect = statusBar && statusBar.getClientRects().length ? statusBar.getBoundingClientRect() : null;
    const stickyBars = [...document.querySelectorAll(".topbar-stack, .view-toolbar, .place-toolbar, .editor-toolbar, .teach-toolbar, .connection-group-bar")]
      .filter((el) => {
        if (!el.isConnected || el.closest('[hidden], [inert], [aria-hidden="true"]') || !el.getClientRects().length) return false;
        const pos = getComputedStyle(el).position;
        return pos === "sticky" || pos === "fixed";
      })
      .map((el) => {
        const b = el.getBoundingClientRect();
        return { cls: el.className, top: b.top, bottom: b.bottom, left: b.left, right: b.right, overlap: overlaps(r, b) };
      });
    return {
      found: true,
      rect: { left: r.left, right: r.right, top: r.top, bottom: r.bottom, vw: window.innerWidth, vh: window.innerHeight },
      statusBar: statusRect ? { top: statusRect.top, bottom: statusRect.bottom, overlap: overlaps(r, statusRect) } : null,
      stickyBars,
    };
  }, msgSelector);
  assert.equal(check.found, true, `${contextLabel}: message is open`);
  assert.ok(
    check.rect.left >= 0 && check.rect.top >= 0 && check.rect.right <= check.rect.vw && check.rect.bottom <= check.rect.vh,
    `${contextLabel}: inside viewport: ${JSON.stringify(check.rect)}`,
  );
  if (check.statusBar) {
    assert.equal(check.statusBar.overlap, false, `${contextLabel}: never covers fixed status bar: ${JSON.stringify(check)}`);
    assert.ok(check.rect.bottom <= check.statusBar.top + 0.5, `${contextLabel}: ends above status bar: ${JSON.stringify(check)}`);
  }
  for (const bar of check.stickyBars) {
    assert.equal(bar.overlap, false, `${contextLabel}: never covers sticky toolbar ${bar.cls}: ${JSON.stringify(check)}`);
  }
}
async function refreshTo(report, { preservePopover = false } = {}) {
  // Changed: Refresh acts on the visible Topology tab, so a Group connection must be on its Cluster tab.
  const clusterTab = await page.$('[aria-label="Topology sections"] button[data-value="cluster"][aria-pressed="false"]');
  if (clusterTab) { await clusterTab.click(); await page.waitForSelector(view, { visible: true }); await pause(150); }
  const before = state.seen.length;
  await answer(report);
  if (preservePopover) {
    // A DOM activation refreshes without an outside pointer gesture light-
    // dismissing the message first, so these cases exercise report updates.
    await page.evaluate(() => [...document.querySelectorAll("[data-action=refresh]")]
      .find((b) => !b.closest("[hidden]") && b.getClientRects().length)?.click());
  } else await h.refresh();
  await page.waitForFunction((n, sel) => !document.querySelector(`${sel} .spinner`), {}, before, view);
  for (let i = 0; i < 50 && state.seen.length === before; i++) await pause(20);
  assert.equal(state.seen.length, before + 1, "Refresh sends one read");
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`) && document.querySelector(`${sel} .summary-line, ${sel} .clusterset-map`), {}, view);
  await pause(150);
}
async function tab(label) {
  await page.evaluate((label, sel) => [...document.querySelectorAll(`${sel} .segmented button`)].find((b) => b.textContent.trim().startsWith(label)).click(), label, view);
  await pause(200);
}
async function openClusterTab() {
  const shown = await page.evaluate(() => [...document.querySelectorAll(".topology-place")].some((e) => e.getClientRects().length > 0));
  if (!shown) await page.click(nav);
  await page.waitForFunction(() => [...document.querySelectorAll(".topology-place")].some((e) => e.getClientRects().length > 0));
  const cluster = await page.$('[aria-label="Topology sections"] button[data-value="cluster"]');
  if (cluster && (await cluster.evaluate((b) => b.getAttribute("aria-pressed"))) !== "true") await cluster.click();
  await page.waitForSelector(view, { visible: true });
}
async function backToList() {
  const back = await page.$(".view-inspector.is-detail .detail-back");
  if (back) { await back.click(); await page.waitForFunction(() => !document.querySelector(".view-inspector.is-detail")); }
}

try {
  await fs.mkdir(h.shots, { recursive: true });
  await api("/api/profiles/save", { value: { name: "Node A", host: "node-a.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "" } });
  await api("/api/profiles/save", { value: { name: "Solo", host: "solo.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "" } });
  await api("/api/profiles/save", { value: { name: "cluster-galera-2", host: "192.168.80.3", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "" } });
  // A saved connection at a drcluster member's address, in the group the
  // ClusterSet fixture's routes name: the metadata-only zoom's fix names it
  // ("Use DR member"), never a new connection, and the group opens as one
  // Group connection for the routed zoom.
  await api("/api/profiles/save", { value: { name: "DR member", host: "mf-dr-1", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", group: "production" } });
  await api("/api/profiles/save", { value: { name: "Read-only", host: "readonly.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "", read_only: true } });
  // Loner has no group (the advisor's absence on an individual connection);
  // galera-1..3 and rec-1..2 are seeded above with their saved Galera identities.
  await api("/api/profiles/save", { value: { name: "Loner", host: "loner.test", port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "" } });
  await page.reload({ waitUntil: "networkidle0" });

  // Session hydration can finish after networkidle under parallel browser load.
  await page.waitForSelector(nav, { visible: true });
  // The place sits right after Replication and reads nothing until it is on screen.
  const places = await page.$$eval(".main-nav button[data-place]", (els) => els.map((e) => e.dataset.place));
  // Changed: there is no Cluster place any more; its item became Topology (which precedes Replication).
  assert.ok(!places.includes("cluster"), `no Cluster place in the sidebar: ${places}`);
  assert.equal(places[places.indexOf("replication") - 1], "topology", `Topology precedes Replication: ${places}`);
  assert.equal(await page.$eval(nav, (b) => (b.childNodes[1]?.textContent || "").trim()), "Topology");
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "", "before the first read the item looks normal");
  await pause(400);
  assert.equal(state.seen.length, 0, "nothing is read before the place is opened");

  // InnoDB Cluster: one read on open, the summary, tiles, the topology.
  await answer(R["ic-8.4-healthy"]);
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-topology`);
  assert.equal(state.seen.length, 1, "opening the place reads once");
  assert.ok(state.seen[0].connection, "the read carries the connection in use");
  assert.match((await visible(`${view} .summary-line`))[0], /MySQL InnoDB Cluster mfcluster · 3 of 3 members ONLINE · single-primary/);
  assert.deepEqual(await visible(`${view} .segmented button`), ["Overview", "Members", "Routers1"]);
  const tiles = await visible(`${view} .tile-label`);
  assert.deepEqual(tiles, ["Quorum", "Members", "This member", "Mode"]);
  const cards = await page.$$eval(`${view} .cluster-members .cluster-card`, (els) => els.map((e) => ({
    label: e.getAttribute("aria-label"), local: e.classList.contains("is-local"), role: e.querySelector(".cluster-role")?.textContent,
    state: e.querySelector(".cluster-mark")?.textContent, flow: e.querySelector(".cluster-flow")?.textContent })));
  assert.equal(cards.length, 3);
  assert.equal(cards.filter((c) => c.local).length, 1, "one card is this connection");
  assert.deepEqual(cards.map((c) => c.role).sort(), ["Primary", "Secondary", "Secondary"]);
  assert.ok(cards.every((c) => c.state === "ONLINE" && /^Queue \d+ · applier \d+$/.test(c.flow)), JSON.stringify(cards));
  assert.equal(await page.$$eval(`${view} .cluster-card.is-local .cluster-local`, (els) => els.map((e) => e.textContent).join()), "This connection");
  // Every card's lines start at the same height, the local one included.
  const nameTops = await page.$$eval(`${view} .cluster-members .cluster-card`, (els) => els.map((e) => e.querySelector(".cluster-name").getBoundingClientRect().top - e.getBoundingClientRect().top));
  assert.equal(new Set(nameTops).size, 1, `name rows line up: ${nameTops}`);
  assert.match(await h.text(`${view} .cluster-bus-label`), /Single-primary group · quorum · tolerates 1 failure/);
  assert.equal(await page.$$eval(`${view} .cluster-routers .cluster-card`, (els) => els.length), 1, "the router hangs under the group");
  // Motion conveys known healthy membership, with an OS override.
  const stemMotion = () => page.$eval(`${view} .cluster-stem.is-active`, (e) => getComputedStyle(e, "::after").animationName);
  assert.equal(await stemMotion(), "topology-membership");
  // Lane F9: Cluster's own stems keep the 18 px default dot travel (the 24 px
  // stem minus the 6 px dot); only the shorter tier stems override it.
  const clusterDotTravel = await page.$eval(`${view} .cluster-stem.is-active`, (stem) => {
    const probe = document.body.appendChild(document.createElement("div"));
    const travel = getComputedStyle(stem).getPropertyValue("--stem-dot-travel").trim() || "18px";
    probe.style.cssText = `position:absolute;visibility:hidden;transform:translateY(${travel})`;
    const t = getComputedStyle(probe).transform;
    probe.remove();
    return t === "none" ? 0 : parseFloat(t.slice(7, -1).split(",").pop());
  });
  assert.equal(clusterDotTravel, 18, "a Cluster stem keeps the 18 px dot travel");
  assert.equal(await page.$(`${view} .topology-presentation-controls`), null, "no presentation controls");
  const controlLabels = await page.$$eval(`${view} button`, (els) => els.map((e) => (e.textContent || "").trim()));
  for (const label of ["Depth", "Pause motion", "Resume motion"]) assert.ok(!controlLabels.includes(label), `no ${label} button`);
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  assert.equal(await stemMotion(), "none", "system reduced motion overrides playback");
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "no-preference" }]);
  assert.equal(await stemMotion(), "topology-membership");
  const info = await h.popover("About Topology");
  assert.match(info, /does not measure traffic or throughput/);
  assert.match(info, /Opening it reads; nothing changes/);
  assert.match(info, /asks first, and is recorded in the Audit log/);
  assert.match(info, /MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, MySQL InnoDB Cluster/);
  assert.match(info, /OK: quorum, and every expected member present and healthy/);
  // The healthy summary reads like Watch and Problem: a shape and the word, inline.
  assert.notEqual(await page.$eval(`${view} .summary-line .status-pill.is-ok .status-dot`, (d) => getComputedStyle(d).display), "none");
  // d06: OK member cards draw a green dot instead of a checkmark.
  assert.equal(await page.$eval(`${view} .cluster-mark.is-ok .cluster-shape`, (d) => getComputedStyle(d).borderRadius), "50%");
  // d19.2: window footer shows server version in the cluster view (Topology's status scope is cluster: there).
  assert.match(await page.$eval(".window-statusbar", (el) => el.textContent || ""), /MySQL 8\.4/, "the footer shows the server version");
  // A name equal to its address is announced once.
  assert.ok(cards.every((c) => c.label.split("mf-ic-").length === 2), JSON.stringify(cards.map((c) => c.label)));
  await shot("cluster-ic-topology.png");
  assert.equal(await page.$eval(nav, (b) => [...b.querySelectorAll(".status-dot")].filter((d) => d.getClientRects().length).length), 0, "OK draws no marker");
  assert.match(await page.$eval(nav, (b) => b.textContent), /cluster OK/, "the state still reaches screen readers");

  // The identity line under the summary names this server, and the overview
  // band lists every cluster-wide action the backend offers, enabled or not.
  assert.equal(await h.text(`${view} .cluster-identity`),
    "You are connected to mf-ic-1:3306, a SECONDARY, ONLINE. Stop and Start act on this server only.");
  const overview = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled"), tab: e.tabIndex, why: e.getAttribute("aria-describedby") })));
  assert.deepEqual(overview.map((a) => a.label), R["ic-8.4-healthy"].actions.map((a) => a.label));
  assert.ok(overview.every((a) => a.disabled === "true"), "every mode switch and bare ClusterSet placeholder is disabled here");
  assert.ok(overview.every((a) => a.tab === 0), "a disabled action stays in the tab order");
  // Each reason is the button's accessible description, in the DOM but not
  // visible: never a caption under the group before a click.
  const reasons = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(),
    title: e.title,
    reason: (document.getElementById(e.getAttribute("aria-describedby") || "")?.textContent || "").replace(/\s+/g, " ").trim(),
    reasonHidden: document.getElementById(e.getAttribute("aria-describedby") || "")?.classList.contains("visually-hidden") || false,
    controls: document.getElementById(e.getAttribute("aria-describedby") || "")?.querySelectorAll("button, .ops-commands").length })));
  for (const [i, a] of R["ic-8.4-healthy"].actions.entries()) {
    assert.equal(reasons[i].label, a.label);
    assert.ok(reasons[i].reason.includes(a.why_not), `${a.id}: its reason is described: ${reasons[i].reason}`);
    assert.ok(reasons[i].reason.includes(a.fix), `${a.id}: its fix is described: ${reasons[i].reason}`);
    assert.equal(reasons[i].reasonHidden, true, `${a.id}: the description is visually hidden, not a caption`);
    assert.equal(reasons[i].title, [...new Set([a.why_not, a.fix].filter(Boolean))].join(" "), `${a.id}: hover explains the disabled action`);
    assert.equal(reasons[i].controls, 0, `${a.id}: its hidden description contains no controls or Commands`);
  }
  assert.equal(await page.$$eval(`${view} .cluster-actions .cluster-action-why`, (els) =>
    els.filter((e) => e.getClientRects().length).length), 0, "no reason text is visible under the buttons before a click");
  // Click, Enter or Space on a disabled action opens the message anchored to
  // the button with the reason; it plans and sends nothing.
  const plansBeforeDisabled = plans.length;
  const firstWhy = R["ic-8.4-healthy"].actions[0];
  const openWhy = `${view} .cluster-actions .cluster-action-why:popover-open`;
  await page.focus(`${view} .cluster-actions .review-actions > button`);
  await page.keyboard.press("Enter");
  await page.waitForFunction((sel, text) => {
    const open = document.querySelector(sel);
    return !!open && open.textContent.includes(text);
  }, {}, openWhy, firstWhy.why_not);
  let whyText = await page.$eval(openWhy, (e) => e.textContent);
  assert.ok(whyText.includes(firstWhy.why_not) && whyText.includes(firstWhy.fix), `Enter opens the reason message: ${whyText}`);
  // Escape closes it and focus is back on the button.
  await page.keyboard.press("Escape");
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, openWhy);
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-describedby")), overview[0].why,
    "after Escape the focus is back on the disabled action");
  // Space opens it too; clicking a second action's button closes the first
  // message and opens the second; clicking the same button again closes it.
  const thirdWhy = R["ic-8.4-healthy"].actions[2];
  const thirdWhyButton = `${view} .cluster-actions .review-actions > button:nth-of-type(3)`;
  await page.keyboard.press("Space");
  await page.waitForFunction((sel, text) => {
    const open = document.querySelector(sel);
    return !!open && open.textContent.includes(text);
  }, {}, openWhy, firstWhy.why_not);
  await page.click(thirdWhyButton);
  await page.waitForFunction((sel, text) => {
    const open = document.querySelector(sel);
    return !!open && open.textContent.includes(text);
  }, {}, openWhy, thirdWhy.why_not);
  whyText = await page.$eval(openWhy, (e) => e.textContent);
  assert.ok(whyText.includes(thirdWhy.why_not), `the other action's message replaces the first: ${whyText}`);
  assert.equal(await page.$$eval(".cluster-action-why:popover-open", (els) => els.length), 1, "one message at a time");
  await page.click(thirdWhyButton);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, openWhy);
  await page.click(thirdWhyButton);
  await page.waitForSelector(openWhy, { visible: true });
  await page.click(`${view} .summary-line`);
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, openWhy);
  await pause(300);
  assert.equal(plans.length, plansBeforeDisabled, "a disabled action plans nothing");
  assert.equal(sends.length, 0, "disabled-action messages send no action requests");
  assert.equal(await page.$("dialog.action-review[open]"), null, "a disabled action opens no review sheet");

  // W11: double click plus an Enter/Space burst on a disabled action sends
  // 0 plans and 0 requests.
  await page.click(thirdWhyButton, { clickCount: 2 });
  await page.focus(thirdWhyButton);
  for (const key of ["Enter", "Space", "Enter", "Space", "Enter"]) await page.keyboard.press(key);
  await pause(200);
  assert.equal(plans.length, plansBeforeDisabled, "double click + Enter/Space burst plans nothing");
  assert.equal(sends.length, 0, "double click + Enter/Space burst sends nothing");
  assert.equal(await page.$("dialog.action-review[open]"), null, "double click + Enter/Space burst opens no review sheet");
  if (await page.$(openWhy)) {
    await page.keyboard.press("Escape");
    await page.waitForFunction((sel) => !document.querySelector(sel), {}, openWhy);
  }

  // W2: shared popover coordination with About Topology. Opening About Topology
  // while a disabled message is open closes the message, and Escape closes
  // About Topology; opening a disabled message while About Topology is open
  // closes About Topology.
  // Focus can move to an opening dialog on a slow runner: focus until it sticks.
  await page.waitForFunction((sel) => { const b = document.querySelector(sel); b?.focus(); return !!b && document.activeElement === b; }, {}, thirdWhyButton);
  await page.keyboard.press("Enter");
  await page.waitForSelector(openWhy, { visible: true });
  await page.click(`${view} button[aria-label="About Topology"]`);
  await page.waitForSelector('[role=dialog][aria-label="About Topology"]', { visible: true });
  assert.equal(await page.$(openWhy), null, "opening About Topology closes the older disabled-action message");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="About Topology"]'));
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "About Topology",
    "Escape closes About Topology and returns focus to its button");
  await page.click(`${view} button[aria-label="About Topology"]`);
  await page.waitForSelector('[role=dialog][aria-label="About Topology"]', { visible: true });
  // Focus can move to an opening dialog on a slow runner: focus until it sticks.
  await page.waitForFunction((sel) => { const b = document.querySelector(sel); b?.focus(); return !!b && document.activeElement === b; }, {}, thirdWhyButton);
  await page.keyboard.press("Enter");
  await page.waitForSelector(openWhy, { visible: true });
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label="About Topology"]'));
  assert.equal(await page.$('[role=dialog][aria-label="About Topology"]'), null, "opening a disabled-action message closes About Topology");
  await page.keyboard.press("Escape");
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, openWhy);

  // W1 (H1): opening with Enter then navigating back with Cmd+[ closes the
  // hidden place's message immediately, so the very first Escape in the next
  // place reaches a document listener un-consumed.
  await page.focus(`${view} .cluster-actions .review-actions > button`);
  await page.keyboard.press("Enter");
  await page.waitForSelector(openWhy, { visible: true });
  await page.keyboard.down(MOD);
  await page.keyboard.press("[");
  await page.keyboard.up(MOD);
  await page.waitForFunction((sel) => !document.querySelector(`${sel}.active`), {}, nav);
  await page.waitForFunction(() => !document.querySelector(".cluster-action-why:popover-open"));
  await page.evaluate(() => {
    window.__escRecorded = [];
    window.__escHandler = (e) => {
      if (e.key === "Escape") window.__escRecorded.push({ defaultPrevented: e.defaultPrevented });
    };
    document.addEventListener("keydown", window.__escHandler);
  });
  await page.keyboard.press("Escape");
  const escRecorded = await page.evaluate(() => {
    document.removeEventListener("keydown", window.__escHandler);
    return window.__escRecorded;
  });
  assert.equal(escRecorded.length, 1, "first Escape after Cmd+[ reaches the document un-eaten");
  assert.equal(escRecorded[0].defaultPrevented, false, "hidden WhyDisabled does not preventDefault on Escape");
  await openClusterTab();
  await page.waitForSelector(`${nav}.active`);
  await page.waitForSelector(`${view} .cluster-topology`, { visible: true });

  // W3 (missing button fallback): focus inside the message when a refresh
  // removes the action altogether moves focus to a visible fallback, never body.
  await page.click(thirdWhyButton);
  await page.waitForSelector(`${openWhy} .why-disabled-close`, { visible: true });
  await page.focus(`${openWhy} .why-disabled-close`);
  const withoutThird = structuredClone(R["ic-8.4-healthy"]);
  withoutThird.actions = withoutThird.actions.slice(0, 2);
  await refreshTo(withoutThird, { preservePopover: true });
  assert.equal(await page.$(openWhy), null, "removing the action closes its message");
  const fallbackFocus = await page.evaluate(() => ({
    isBody: document.activeElement === document.body || !document.activeElement,
    visible: !!document.activeElement && document.activeElement.getClientRects().length > 0,
  }));
  assert.equal(fallbackFocus.isBody, false, "focus never drops to body when the action unmounts");
  assert.equal(fallbackFocus.visible, true, "fallback focus lands on a visible element");
  await refreshTo(R["ic-8.4-healthy"]);

  // Refresh invalidates an open explanation; server text remains literal in
  // both the hidden description and the message, even when it resembles HTML
  // or contains U+200B and U+202E (W11).
  await page.click(thirdWhyButton);
  await page.waitForSelector(openWhy, { visible: true });
  const changedWhy = structuredClone(R["ic-8.4-healthy"]);
  const literalReason = '<img src=x onerror="window.__whyInjection = true"> needs <script>privileges</script>.';
  const literalFix = '<svg onload="window.__whyInjection = true">Grant\u200b\u202e it first.';
  changedWhy.actions[2].why_not = literalReason;
  changedWhy.actions[2].fix = literalFix;
  await refreshTo(changedWhy, { preservePopover: true });
  assert.equal(await page.$(openWhy), null, "Refresh closes a message when its explanation changes");
  await page.click(thirdWhyButton);
  await page.waitForFunction((sel, reason) => document.querySelector(sel)?.textContent.includes(reason), {}, openWhy, literalReason);
  assert.ok((await page.$eval(openWhy, (e) => e.textContent)).includes(literalFix), "fix with markup, U+200B and U+202E stays literal text");
  assert.equal(await page.$eval(openWhy, (e) => e.querySelectorAll("img, script, svg:not(.why-disabled-close svg)").length), 0, "server text never becomes message markup");
  assert.equal(await page.$eval(thirdWhyButton, (b) => document.getElementById(b.getAttribute("aria-describedby")).querySelectorAll("img, svg, script").length),
    0, "server text never becomes hidden-description markup");
  assert.equal(await page.evaluate(() => window.__whyInjection), undefined, "server text cannot execute");
  await refreshTo(R["ic-8.4-healthy"], { preservePopover: true });
  assert.equal(await page.$(openWhy), null, "the next explanation change also closes the message");

  // Keyboard: arrows move between member cards and select; Enter opens the inspector; Escape returns.
  await page.focus(`${view} .cluster-members .cluster-card`);
  await page.keyboard.press("ArrowRight");
  const second = await page.evaluate(() => document.activeElement?.getAttribute("data-row-key"));
  assert.ok(second && second.startsWith("member:"), "ArrowRight moves to the next card");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".view-inspector .inspector-title");
  const inspector = await h.inspector();
  assert.match(inspector, /performance_schema\.replication_group_members/);
  assert.match(inspector, /Group Replication counters/);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  await page.waitForFunction((key) => document.activeElement?.getAttribute("data-row-key") === key, {}, second);

  // Each table keeps its own column layout, saved with the workspace:
  // hiding Version among Members leaves the Routers' Version, and the
  // layout survives Topology and a reload.
  const membersTable = `${view} .data-table-wrap[aria-label="Cluster members"]`;
  const routersTable = `${view} .data-table-wrap[aria-label="Routers"]`;
  const columnKeys = (t) => page.$$eval(`${t} thead th[data-col]`, (els) => els.map((e) => e.dataset.col));
  const membersMenu = '[role=dialog][aria-label="Columns of Cluster members"]';
  await tab("Members");
  await page.waitForSelector(`${membersTable} thead th[data-col="version"]`);
  await page.click(`${view} button[aria-label="Columns of Cluster members"]`);
  await page.waitForSelector(membersMenu);
  await page.click(`${membersMenu} input[data-col="version"]`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label^="Columns of"]'));
  assert.ok(!(await columnKeys(membersTable)).includes("version"), "Version hidden among Members");
  await tab("Routers");
  await page.waitForSelector(`${routersTable} thead th[data-col]`);
  assert.ok((await columnKeys(routersTable)).includes("version"), "Routers keep their own Version column");
  await tab("Overview");
  await tab("Members");
  assert.ok(!(await columnKeys(membersTable)).includes("version"), "the Members layout survives a visit to Topology");
  const savedColumns = await h.savedSlow((s) => (s.columns_v1?.["cluster.members"]?.hidden || []).includes("version"));
  assert.equal(savedColumns.state.query_lab.slow.columns_v1["cluster.routers"], undefined, "Routers have no layout of their own yet");
  await page.reload({ waitUntil: "networkidle0" });
  await answer(R["ic-8.4-healthy"]);
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-topology`);
  await tab("Members");
  await page.waitForSelector(`${membersTable} thead th[data-col]`);
  assert.ok(!(await columnKeys(membersTable)).includes("version"), "the Members layout is restored after a reload");
  await page.click(`${view} button[aria-label="Columns of Cluster members"]`);
  await page.waitForSelector(membersMenu);
  await page.click(`${membersMenu} .columns-reset`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role=dialog][aria-label^="Columns of"]'));
  assert.ok((await columnKeys(membersTable)).includes("version"), "Reset columns shows Version again");
  await h.savedSlow((s) => !s.columns_v1?.["cluster.members"]);
  await tab("Overview");

  // Routers table and its inspector.
  await tab("Routers");
  await page.waitForSelector(`${view} [data-row-key^="router:"]`);
  const routerRow = await visible(`${view} tbody tr`);
  assert.match(routerRow[0], /mf-ic-router.*MySQL Router 8\.4\.10.*6446.*6447.*6450/);
  await h.select(`${view} tr[data-row-key^="router:"]`);
  assert.match(await h.inspector(), /MySQL Router writes its check-in time periodically.*It is shown, not judged/);
  await backToList();

  // Changes live in the member's inspector, one home: Make primary on an
  // ONLINE secondary. The review shows the exact statement with the
  // member's UUID; Escape records a declined attempt and sends nothing.
  await tab("Members");
  const secondary = R["ic-8.4-healthy"].members.find((m) => m.key === R["plan-switchover"].member_key);
  await h.select(`${view} tr[data-row-key="${secondary.key}"]`);
  const memberButtons = await page.$$eval(".view-inspector .inspector-actions-bar .review-actions > button", (els) => els.map((e) => e.textContent.trim()));
  assert.deepEqual(memberButtons, secondary.actions.map((a) => a.label));
  assert.ok(memberButtons.includes("Make primary…"), memberButtons.join());
  // The member page lists every member action the backend offers, always: on
  // this secondary connection Make primary is enabled, Start Group Replication
  // stays visible, focusable and disabled with its reason as its description.
  const onSecondary = await page.$$eval(".view-inspector .inspector-actions-bar .review-actions > button", (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true", tab: e.tabIndex,
    reason: (document.getElementById(e.getAttribute("aria-describedby") || "")?.textContent || "").replace(/\s+/g, " ").trim() })));
  const secondaryEnabled = Object.fromEntries(onSecondary.map((a) => [a.label, !a.disabled]));
  assert.equal(onSecondary.find((a) => a.label === "Make primary…").disabled, false, "Make primary is enabled on this secondary");
  const startDisabled = onSecondary.find((a) => a.label === "Start Group Replication…");
  assert.equal(startDisabled.disabled, true);
  assert.equal(startDisabled.tab, 0, "a disabled member action stays in the tab order");
  assert.match(startDisabled.reason, /This member is not OFFLINE\. Stop Group Replication on this member before starting it again\./);
  const plansBeforeMember = plans.length;
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Start Group Replication…").click());
  await page.waitForSelector(".view-inspector .cluster-action-why:popover-open", { visible: true });
  assert.equal(plans.length, plansBeforeMember, "a disabled member action plans nothing");
  assert.equal(await page.$("dialog.action-review[open]"), null, "a disabled member action opens no review sheet");
  // Clicking the same action again closes its message (the inspector stays).
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Start Group Replication…").click());
  await page.waitForFunction(() => !document.querySelector(".view-inspector .cluster-action-why:popover-open"));
  planDelay = 1200;
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions button")].find((b) => b.textContent.trim() === "Make primary…").click());
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .review-actions > button")].some((b) => b.textContent === "Reading…"));
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Start Group Replication…").click());
  assert.equal(await page.$(".view-inspector .cluster-action-why:popover-open"), null, "a busy group opens no disabled-action message");
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  planDelay = 0;
  assert.deepEqual({ action: plans[0].action, member: plans[0].member_key }, { action: "switchover", member: secondary.key });
  const sheet = await page.$eval("dialog.action-review[open]", (d) => ({ eyebrow: d.querySelector(".eyebrow").textContent,
    sql: d.querySelector(".ops-pre code").textContent, confirm: d.querySelector(".sheet-actions button:last-child").textContent }));
  assert.equal(sheet.eyebrow, "SELECT group_replication_set_as_primary");
  assert.equal(sheet.sql, `/*myflames:cluster_op*/ SELECT group_replication_set_as_primary('${secondary.uuid}');`);
  assert.equal(sheet.confirm, `Make ${secondary.name} primary`);
  await pause(400);
  await shot("cluster-review.png");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
  for (let i = 0; i < 50 && !declined.length; i++) await pause(20);
  assert.deepEqual({ op: declined[0]?.operation, statements: declined[0]?.statements }, { op: "cluster_action", statements: R["plan-switchover"].statements });
  assert.equal(sends.length, 0, "nothing sent on Escape");
  // Confirm: the same sheet follows the send (the shared review, ActionReview.tsx):
  // Sending… on a button that cannot be clicked twice, the statement Sent
  // until the server answers, then Done, what changed and Close.
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions button")].find((b) => b.textContent.trim() === "Make primary…").click());
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  await page.click("dialog.action-review[open] .sheet-actions button:last-child");
  await page.waitForFunction(() => /Sent\. Waiting for the server's answer/.test(document.querySelector("dialog.action-review[open] .action-phase")?.textContent || ""));
  const applying = await page.$eval("dialog.action-review[open]", (d) => ({ confirm: d.querySelector(".sheet-actions button:last-child").textContent,
    ariaDisabled: d.querySelector(".sheet-actions button:last-child").getAttribute("aria-disabled"), steps: [...d.querySelectorAll(".action-steps li")].map((li) => li.dataset.state) }));
  assert.deepEqual(applying, { confirm: "Sending…", ariaDisabled: "true", steps: ["sent"] });
  await page.waitForSelector("dialog.action-review[open] .action-outcome");
  const answered = await page.$eval("dialog.action-review[open]", (d) => ({ outcome: d.querySelector(".action-outcome").textContent,
    steps: [...d.querySelectorAll(".action-steps li")].map((li) => li.dataset.state),
    effect: [...d.querySelectorAll(".action-effect tbody th")].map((e) => e.textContent) }));
  assert.match(answered.outcome, /^Done/);
  assert.deepEqual(answered.steps, ["done"]);
  assert.deepEqual(answered.effect, ["Primary"]);
  assert.doesNotMatch(await page.$eval("dialog.action-review[open] .action-effect", (e) => e.textContent),
    /Not readable/i, "the effect table says why a value is missing, never 'Not readable'");
  assert.equal(sends.length, 1);
  assert.match(sends[0].progress_id, /^[0-9a-f]{32}$/);
  await page.evaluate(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-actions button")].find((b) => b.textContent.trim() === "Close").click());
  await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
  await page.waitForSelector(`${view} .action-result`);
  assert.match(await page.$eval(`${view} .action-result`, (e) => e.textContent), /Done/);
  await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .action-result .text-button`)].find((b) => b.textContent.trim() === "Close").click(), view);
  await backToList();

  // A disabled action that needs a privilege opens its message on click: the
  // reason, the copyable GRANT (the existing copy pattern) with "Run it as an
  // administrator, then Refresh.", and the unreadable-privileges line on the
  // action whose privileges the server cannot be asked.
  const grantReport = JSON.parse(JSON.stringify(R["ic-8.4-healthy"]));
  const grantMember = grantReport.members.find((m) => m.local);
  const stopAction = grantMember.actions.find((a) => a.id === "stop_member");
  stopAction.enabled = false;
  stopAction.why_not = "This account lacks GROUP_REPLICATION_ADMIN.";
  stopAction.fix = "Grant it on this server.";
  stopAction.missing_privileges = [["GROUP_REPLICATION_ADMIN", "*.*"]];
  stopAction.grant_sql = ["GRANT GROUP_REPLICATION_ADMIN ON *.* TO 'dba'@'%';",
    ...Array.from({ length: 12 }, (x, i) => `-- grant note ${i + 1}: run as an administrator, then Refresh`)].join("\n");
  const startAction = grantMember.actions.find((a) => a.id === "start_member");
  startAction.privileges_unreadable = true;
  await page.evaluate(() => { window.__grants = []; navigator.clipboard.writeText = (t) => (window.__grants.push(t), Promise.resolve()); });
  await refreshTo(grantReport);
  await h.select(`${view} tr[data-row-key="${grantMember.key}"]`);
  const clickMemberAction = async (label) => {
    const button = await page.evaluateHandle((l) => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .find((b) => b.textContent.trim() === l), label);
    await button.asElement().click();
    await button.dispose();
  };
  const memberWhy = ".view-inspector .cluster-action-why:popover-open";
  // Before any click the inspector shows no caption: the reasons are hidden descriptions.
  assert.equal(await page.$$eval(".view-inspector .cluster-action-why", (els) => els.filter((e) => e.getClientRects().length).length),
    0, "no reason text is visible under the member actions before a click");
  await clickMemberAction("Stop Group Replication…");
  await page.waitForFunction((sel) => !!document.querySelector(sel)?.textContent.includes("GROUP_REPLICATION_ADMIN"), {}, memberWhy);
  let grantInspector = await h.inspector();
  assert.match(grantInspector, /This account lacks GROUP_REPLICATION_ADMIN\. Grant it on this server\./);
  assert.match(grantInspector, /Run it as an administrator, then Refresh\./);
  await clickMemberAction("Stop Group Replication…");
  await page.waitForFunction(() => !document.querySelector(".view-inspector .cluster-action-why:popover-open"));
  await clickMemberAction("Start Group Replication…");
  await page.waitForFunction((sel) => !!document.querySelector(sel)?.textContent.includes("Privileges could not be read"), {}, memberWhy);
  assert.match(await h.inspector(), /Privileges could not be read; the server refuses the change if one is missing\./);
  await clickMemberAction("Stop Group Replication…");
  await page.waitForSelector(`${memberWhy} .ops-pre`, { visible: true });
  // The top-layer message stays beside its anchor, and follows the button
  // in DOM order so Tab reaches the scrollable GRANT and then Copy.
  const anchored = await page.$eval(memberWhy, (message) => {
    const button = message.previousElementSibling;
    const a = button.getBoundingClientRect();
    const b = message.getBoundingClientRect();
    return { supports: CSS.supports("anchor-name", "--probe") && CSS.supports("position-area", "block-end span-inline-end"),
      anchor: button.style.getPropertyValue("anchor-name"), target: message.style.getPropertyValue("position-anchor"),
      distance: Math.min(Math.abs(a.bottom - b.top), Math.abs(a.top - b.bottom)) };
  });
  assert.equal(anchored.supports, true, "Puppeteer's Chromium supports CSS anchor positioning");
  assert.ok(anchored.anchor && anchored.anchor === anchored.target, "the message uses its own button's CSS anchor");
  assert.ok(anchored.distance <= 1, `the message touches its anchor's block edge: ${JSON.stringify(anchored)}`);
  await page.$eval(memberWhy, (message) => message.previousElementSibling.focus());
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Grant for Stop Group Replication",
    "Tab from the action enters its message at the scrollable GRANT");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Copy: Grant for Stop Group Replication",
    "the next Tab reaches Copy inside the message");
  // W5: verify the Chromium accessibility tree exposes the named non-modal
  // dialog and its controls (Copy, Close).
  const grantAx = await page.accessibility.snapshot();
  const grantDialog = findAx(grantAx, (n) => n.role === "dialog" && n.name === "Why Stop Group Replication is unavailable");
  assert.ok(grantDialog, `accessibility tree exposes named dialog for Stop Group Replication`);
  assert.ok(findAx(grantDialog, (n) => n.role === "button" && n.name === "Copy: Grant for Stop Group Replication"), "Copy control is inside the named dialog");
  assert.ok(findAx(grantDialog, (n) => n.role === "button" && n.name === "Close"), "Close control is inside the named dialog");
  await page.keyboard.press("Escape");
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, memberWhy);
  assert.ok(await page.$(".view-inspector"), "Escape dismisses only the message, keeping its inspector open");
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), "Stop Group Replication…",
    "Escape from inside the message returns focus to the action");

  // W1 (H1): with the message open, moving focus to an inspector control
  // outside the message lets a single Escape close the inspector.
  await clickMemberAction("Stop Group Replication…");
  await page.waitForSelector(memberWhy, { visible: true });
  await page.focus(".view-inspector .detail-back");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  assert.equal(await page.$(memberWhy), null, "inspector closes on one Escape when focus is outside the message");

  // W3 + S-F1: focus inside the message (Copy) never drops to body when a
  // refresh enables the action and unmounts the message, and never lands on
  // the newly enabled action button (lands on a safe visible fallback instead).
  await h.select(`${view} tr[data-row-key="${grantMember.key}"]`);
  await clickMemberAction("Stop Group Replication…");
  await page.waitForSelector(`${memberWhy} .ops-commands button`, { visible: true });
  await page.focus(`${memberWhy} .ops-commands button`);
  const enabledReport = structuredClone(grantReport);
  const enabledStop = enabledReport.members.find((m) => m.local).actions.find((a) => a.id === "stop_member");
  enabledStop.enabled = true;
  enabledStop.why_not = null;
  enabledStop.fix = null;
  enabledStop.grant_sql = null;
  await refreshTo(enabledReport, { preservePopover: true });
  assert.equal(await page.$(memberWhy), null, "enabling the action closes and unmounts the message");
  const enabledFocus = await page.evaluate(() => ({
    text: document.activeElement?.textContent?.trim() || "",
    isBody: !document.activeElement || document.activeElement === document.body,
    visible: !!document.activeElement && document.activeElement.getClientRects().length > 0,
  }));
  assert.equal(enabledFocus.isBody, false, "W3: focus never drops to body when enabling the action unmounts the message");
  assert.equal(enabledFocus.visible, true, "W3: focus lands on a visible fallback element");
  assert.notEqual(enabledFocus.text, "Stop Group Replication…",
    "S-F1: focus never moves onto the newly enabled action button");

  // W11: fix and grant_sql containing markup plus U+200B and U+202E add no
  // elements, run no script, and Copy replaces U+202E with a space while keeping literal markup and U+200B.
  const abuseGrantReport = structuredClone(grantReport);
  const abuseStop = abuseGrantReport.members.find((m) => m.local).actions.find((a) => a.id === "stop_member");
  abuseStop.fix = '<img src=x onerror="window.__w11Fix=1"><svg onload="window.__w11Fix=2">Grant\u200b\u202e it.';
  abuseStop.grant_sql = "GRANT GROUP_REPLICATION_ADMIN ON *.* TO '<img src=x onerror=window.__w11Grant=1><svg onload=window.__w11Grant=2>\u200b\u202e'@'%';";
  await refreshTo(abuseGrantReport);
  await page.evaluate(() => { window.__grants = []; navigator.clipboard.writeText = (t) => (window.__grants.push(t), Promise.resolve()); });
  await clickMemberAction("Stop Group Replication…");
  await page.waitForSelector(`${memberWhy} .ops-commands button`, { visible: true });
  assert.equal(await page.$eval(memberWhy, (e) => e.querySelectorAll("img, script, svg:not(.why-disabled-close svg)").length), 0, "W11: no element created from fix or grant_sql");
  assert.equal(await page.evaluate(() => window.__w11Fix || window.__w11Grant || 0), 0, "W11: no script executes");
  await page.click(`${memberWhy} .ops-commands button`);
  await page.waitForFunction(() => /Copied\./.test(document.querySelector(".view-inspector .cluster-action-why:popover-open .ops-commands [role=status]")?.textContent || ""));
  assert.equal(
    await page.evaluate(() => window.__grants.at(-1)),
    abuseStop.grant_sql.replace(/\u202e/g, " "),
    "W11 + lead 27: Copy replaces bidi override U+202E with a space while keeping literal markup and U+200B",
  );
  assert.equal(
    await page.$eval(".view-inspector .cluster-action-why:popover-open .ops-commands [role=status]", (e) => e.textContent),
    "Copied. Removed 1 control character.",
  );
  await page.keyboard.press("Escape");
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, memberWhy);
  await refreshTo(grantReport);

  // A long GRANT scrolls inside its box instead of stretching the page, in both
  // real appearances selected through the app's preference flow (W8, W9).
  const grantBg = {};
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    await clickMemberAction("Stop Group Replication…");
    await page.waitForSelector(`${memberWhy} .ops-pre`, { visible: true });
    await pause(150);
    const box = await page.evaluate(() => {
      const msg = document.querySelector(".view-inspector .cluster-action-why:popover-open");
      const e = msg?.querySelector(".ops-pre");
      return {
        found: !!e,
        maxH: e ? getComputedStyle(e).maxHeight : "",
        scroll: e ? e.scrollHeight : 0, client: e ? e.clientHeight : 0,
        pre: e ? e.scrollHeight - e.clientHeight : null,
        page: document.documentElement.scrollWidth - document.documentElement.clientWidth };
    });
    assert.ok(box.pre > 0, `a long GRANT scrolls inside its box (${theme}): ${JSON.stringify(box)}`);
    assert.ok(box.page <= 0, `no horizontal page scroll with the GRANT open (${theme}): ${box.page}`);
    const colors = await assertThemeColors(theme, memberWhy, `GRANT 1440 ${theme}`);
    grantBg[theme] = colors.msgBg;
    await shot(`cluster-why-grant-1440-${theme}.png`);
    await page.keyboard.press("Escape");
    await page.waitForFunction((sel) => !document.querySelector(sel), {}, memberWhy);
  }
  assert.notEqual(grantBg.light, grantBg.dark, `GRANT message background differs between light and dark: ${JSON.stringify(grantBg)}`);
  await setTheme("system");
  await clickMemberAction("Stop Group Replication…");
  await page.waitForSelector(`${memberWhy} .ops-pre`, { visible: true });
  await pause(150);
  await page.evaluate(() => { window.__grants = []; navigator.clipboard.writeText = (t) => (window.__grants.push(t), Promise.resolve()); });
  await shot("cluster-grant.png");
  await page.click(".view-inspector .cluster-action-why:popover-open .ops-commands button");
  await page.waitForFunction(() => /Copied\./.test(document.querySelector(".view-inspector .cluster-action-why:popover-open .ops-commands [role=status]")?.textContent || ""));
  assert.equal(await page.evaluate(() => window.__grants[0]), stopAction.grant_sql, "Copy puts the GRANT on the clipboard");
  // The Close button in the message closes it and returns focus to the action.
  await page.click(`${memberWhy} .why-disabled-close`);
  await page.waitForFunction(() => !document.querySelector(".view-inspector .cluster-action-why:popover-open"));
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), "Stop Group Replication…",
    "the message's Close button returns focus to its action");
  const plansBeforeGrant = plans.length;
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Stop Group Replication…").click());
  await page.waitForSelector(memberWhy, { visible: true });
  await pause(300);
  assert.equal(plans.length, plansBeforeGrant, "the action with the missing privilege still plans nothing");
  await backToList();
  // No Management tab: the sections stay the cluster's.
  assert.deepEqual(await visible(`${view} .segmented button`), ["Overview", "Members", "Routers1"]);
  await tab("Overview");

  // A degraded group: the unreachable member is drawn apart (dashed edge,
  // broken link, warning mark and the word), and findings name it.
  await refreshTo(R["ic-8.4-degraded"]);
  const degraded = await page.$$eval(`${view} .cluster-members .cluster-card`, (els) => els.map((e) => ({
    state: e.querySelector(".cluster-mark")?.textContent, detached: e.classList.contains("is-detached"),
    border: getComputedStyle(e).borderTopStyle, mark: !!e.querySelector(".cluster-mark.is-watch .cluster-shape"),
    stem: e.parentElement.querySelector(".cluster-stem")?.classList.contains("is-broken") })));
  const unreachable = degraded.find((c) => c.state === "UNREACHABLE");
  assert.deepEqual(unreachable, { state: "UNREACHABLE", detached: true, border: "dashed", mark: true, stem: true });
  const recovering = degraded.find((c) => c.state === "RECOVERING");
  assert.equal(recovering.detached, false);
  assert.equal(recovering.border, "solid");
  assert.ok(degraded.filter((c) => c.state === "ONLINE").every((c) => !c.detached && c.border === "solid"));
  const findings = await visible(`${view} .cluster-findings li`);
  // One scale: UNREACHABLE and RECOVERING with quorum are Watch.
  assert.ok(findings.some((f) => /^Watch.*is UNREACHABLE/.test(f)), findings.join(" | "));
  assert.ok(findings.some((f) => /Cannot survive another failure/.test(f)));
  assert.match((await visible(`${view} .summary-line`))[0], /^Watch/);
  assert.ok(await page.$(`${nav} .status-dot.is-watch`), "the sidebar names the state");
  assert.match(await page.$eval(nav, (b) => b.textContent), /to watch/);
  // Not OK: the findings come first, above the tiles; one line each, the
  // title in foreground text with only the member name linked, the reason on demand.
  const order = await page.$eval(`${view} .view-main`, (m) => [...m.querySelectorAll(".cluster-findings, .cluster-tiles")].map((e) => e.className));
  assert.deepEqual(order.map((c) => c.split(" ")[0]), ["cluster-findings", "cluster-tiles"]);
  const row = await page.$$eval(`${view} .cluster-findings li`, (lis) => lis.map((li) => ({
    link: li.querySelector(".cluster-finding-title .text-button")?.textContent || null,
    title: li.querySelector(".cluster-finding-title").textContent, hidden: li.querySelector(".cluster-finding-text").hidden })));
  assert.ok(row.every((r) => r.hidden), "reasons are on demand");
  const unreachableRow = row.find((r) => /UNREACHABLE/.test(r.title));
  assert.equal(unreachableRow.link, "mf-ic-3:3306");
  assert.equal(unreachableRow.title, "mf-ic-3:3306 is UNREACHABLE");
  await page.click(`${view} .cluster-findings li:last-child .cluster-finding-toggle`);
  assert.equal(await page.$eval(`${view} .cluster-findings li:last-child .cluster-finding-text`, (e) => e.hidden), false);
  // Details stay with their finding, never its position: with RECOVERING's
  // open, a report where UNREACHABLE takes that place opens nothing.
  await page.click(`${view} .cluster-findings li:last-child .cluster-finding-toggle`);
  await toggleFinding(/is RECOVERING$/);
  assert.deepEqual((await findingStates()).filter((f) => f.expanded === "true").map((f) => f.title), ["mf-ic-2:3306 is RECOVERING"]);
  await refreshTo(R["ic-8.4-unreachable"]);
  assert.deepEqual((await findingStates()).filter((f) => f.expanded === "true"), [], "no other finding opens in its place");
  await refreshTo(R["ic-8.4-degraded"]);
  await toggleFinding(/is RECOVERING$/);
  // Degraded tiles carry their tone: the quorum tile when one more failure loses it.
  assert.ok(await page.$(`${view} li.tile-item.is-watch`), "a degraded tile has its tone");
  await shot("cluster-ic-degraded.png");
  // Members: state pills with words; the inspector says why.
  await tab("Members");
  const memberRows = await visible(`${view} tbody tr`);
  assert.equal(memberRows.length, 3);
  assert.ok(memberRows.some((r) => /UNREACHABLE/.test(r)) && memberRows.some((r) => /RECOVERING/.test(r)));
  const recoveringKey = R["ic-8.4-degraded"].members.find((m) => m.state === "RECOVERING").key;
  await h.select(`${view} tr[data-row-key="${recoveringKey}"]`);
  assert.match(await h.inspector(), /Queues: 4 in certification, 12 in the applier\./);
  await backToList();
  await shot("cluster-ic-members.png");

  // The same member page, connected to the primary: the same buttons as on
  // the secondary connection, with different enabled states and visible reasons.
  const primaryMember = R["ic-8.4-degraded"].members.find((m) => m.local);
  await h.select(`${view} tr[data-row-key="${primaryMember.key}"]`);
  const onPrimary = await page.$$eval(".view-inspector .inspector-actions-bar .review-actions > button", (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true", tab: e.tabIndex,
    reason: (document.getElementById(e.getAttribute("aria-describedby") || "")?.textContent || "").replace(/\s+/g, " ").trim() })));
  assert.deepEqual(onPrimary.map((a) => a.label), Object.keys(secondaryEnabled), "primary and secondary connections list the same member actions");
  assert.notDeepEqual(Object.fromEntries(onPrimary.map((a) => [a.label, !a.disabled])), secondaryEnabled,
    "the enabled states differ between the primary and the secondary connection");
  const makeOnPrimary = onPrimary.find((a) => a.label === "Make primary…");
  assert.equal(makeOnPrimary.disabled, true, "Make primary is disabled on the primary");
  assert.equal(makeOnPrimary.tab, 0);
  assert.match(makeOnPrimary.reason, /mf-ic-1:3306 is already the primary\. Choose an ONLINE secondary\./);
  assert.equal(onPrimary.find((a) => a.label === "Stop Group Replication…").disabled, false, "Stop runs on the connected member");
  // The overview band lists the same cluster-wide actions on both connections.
  const degradedOverview = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => e.textContent.trim()));
  assert.deepEqual(degradedOverview, R["ic-8.4-degraded"].actions.map((a) => a.label));
  assert.deepEqual(degradedOverview, overview.map((a) => a.label), "the same overview buttons on both connections");
  await backToList();

  // No quorum, a MISSING instance, this member OFFLINE.
  await tab("Overview");
  await refreshTo(R["ic-8.4-no-quorum"]);
  assert.ok(await page.$(`${view} .cluster-bus.is-broken`), "the group line is broken without quorum");
  assert.match(await h.text(`${view} .cluster-bus-label`), /no quorum/);
  await refreshTo(R["ic-8.4-member-offline"]);
  assert.ok((await visible(`${view} .cluster-card.is-detached .cluster-mark`)).includes("MISSING"));
  // Recorded live: a paused member is UNREACHABLE and keeps its role badge.
  await refreshTo(R["ic-8.4-unreachable"]);
  const paused = await page.$$eval(`${view} .cluster-card.is-detached`, (els) => els.map((e) => [e.querySelector(".cluster-role")?.textContent, e.querySelector(".cluster-mark")?.textContent]));
  assert.deepEqual(paused, [["Secondary", "UNREACHABLE"]]);
  await shot("cluster-ic-unreachable.png");
  await refreshTo(R["ic-8.4-local-offline"]);
  // This member left the group: no group count, nothing called out of the group.
  assert.match(await h.text(`${view} .cluster-bus-label`), /not visible from this member/);
  const blindSummary = (await visible(`${view} .summary-line`))[0];
  assert.doesNotMatch(blindSummary, /\d+ of \d+ members ONLINE/);
  assert.match(blindSummary, /this member OFFLINE · group not visible from here/);
  // d15: sidebar place badge shows a dot and a neutral count, with the word in its tooltip and accessible name.
  assert.equal(await page.$eval(`${nav} .nav-marker .count-badge`, (m) => m.textContent), "1");
  assert.ok(await page.$(`${nav} .nav-marker .status-dot.is-problem`));
  assert.match(await page.$eval(`${nav} .nav-marker`, (m) => m.getAttribute("title") || ""), /cluster problem, 1 member with a problem/);
  assert.match(await page.$eval(nav, (b) => b.textContent), /cluster problem, 1 member with a problem/);
  assert.match(await h.text(`${view} .tile-item:nth-child(2) .tile-value`), /^Not visible/);
  assert.ok((await visible(`${view} .cluster-card.is-local.is-detached .cluster-mark`)).includes("OFFLINE"));
  assert.equal((await visible(`${view} .cluster-card:not(.is-local) .cluster-mark`)).filter((s) => s === "Not visible here").length, 2);
  assert.ok((await visible(`${view} .cluster-card:not(.is-local) .cluster-flow`)).every((t) => !/Not in the group/.test(t)));
  // The router check-in is this member's frozen copy.
  await tab("Routers");
  assert.match((await visible(`${view} tbody tr`))[0], /this member's copy/);
  await tab("Overview");
  // From a group member, the read replica hangs apart from the group line.
  await refreshTo(R["ic-8.4-read-replica"]);
  const replica = await page.$eval(`${view} .cluster-card.is-replica`, (e) => ({
    inGroup: !!e.closest(".cluster-group"), stem: getComputedStyle(e.parentElement.querySelector(".cluster-stem")).borderLeftStyle }));
  assert.deepEqual(replica, { inGroup: false, stem: "dashed" });
  assert.equal(await page.$$eval(`${view} .cluster-group .cluster-card`, (els) => els.length), 3);
  // Connected to the read replica itself: an InnoDB Cluster, not "not part of a cluster".
  await refreshTo(R["ic-8.4-read-replica-local"]);
  assert.match((await visible(`${view} .summary-line`))[0], /this server is a read replica · Replicating/);
  // It never claims quorum it cannot see: unknown, with the reason.
  const quorumTile = await page.$eval(`${view} .tile-item:first-child`, (t) => ({ text: t.textContent, title: t.getAttribute("title") || t.querySelector("[title]")?.getAttribute("title") || "" }));
  assert.match(quorumTile.text, /Quorum.*Not visible.*Failures tolerated unknown/);
  assert.match(quorumTile.title, /^A read replica is not a group member/);
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");

  // InnoDB ClusterSet: the Topology tab opens on the zoomable set map. One
  // card per cluster: role, the status word with the Shell term as secondary
  // text, member count and primary when read, and how it was read; an arrow
  // from the primary cluster to each replica carries the channel state.
  const csShot = (file) => page.screenshot({ path: path.join(csShots, file), fullPage: false });
  const csCards = () => page.$$eval(`${view} .clusterset-map .clusterset-cluster`, (els) => els.map((e) => ({
    name: e.dataset.cluster, local: e.classList.contains("is-local"), text: (e.innerText || e.textContent).replace(/\s+/g, " ") })));
  const openCluster = async (name, how) => {
    const sel = `${view} .clusterset-cluster[data-cluster="${name}"]`;
    if (how === "button") await page.click(`${sel} .clusterset-open`);
    else if (how === "double") await page.evaluate((s) => document.querySelector(s)
      .dispatchEvent(new MouseEvent("dblclick", { bubbles: true })), sel);
    else { await page.focus(sel); await page.keyboard.press("Enter"); }
    await page.waitForSelector(`${view} .clusterset-breadcrumb`, { visible: true });
    await pause(250);
  };
  const zoomOut = async (how) => {
    if (how === "button") await page.click(`${view} .clusterset-zoom-out`);
    else { await page.keyboard.down(MOD); await page.keyboard.press("ArrowUp"); await page.keyboard.up(MOD); await pause(100); }
    await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
    await pause(250);
  };
  const pressZoomOut = async () => {
    await page.keyboard.down(MOD); await page.keyboard.press("ArrowUp"); await page.keyboard.up(MOD);
    await pause(100);
  };
  const waitForZoomRead = async (name) => {
    await page.waitForFunction((sel, cluster) => !document.querySelector(`${sel} .clusterset-pending`)
      && document.querySelector(`${sel} .summary-line`)?.textContent.includes(`InnoDB Cluster ${cluster}`), {}, view, name);
  };
  const holdZoomRead = (body, status = 200) => {
    let release;
    const wait = new Promise((resolve) => { release = resolve; });
    state.queue.push({ status, body, wait });
    return release;
  };
  // Every regenerated scenario carries the complete backend catalog. Removal
  // has two catalog variants but one visible choice button: nine controls.
  const setFamilies = ["set_primary_cluster", "force_primary_cluster", "rejoin_cluster", "repair_cluster",
    "remove_cluster", "remove_cluster_keep", "set_routing_option", "create_replica_cluster",
    "dissolve_clusterset", "check_clusterset"];
  for (const [name, report] of Object.entries(R).filter(([, r]) => r.clusterset)) {
    const entries = report.actions.filter((a) => a.scope === "clusterset");
    assert.deepEqual(entries.map((a) => a.id.split(":")[0]), setFamilies, `${name}: all catalog families`);
    assert.equal(new Set(report.actions.map((a) => a.id)).size, report.actions.length, `${name}: unique action IDs`);
    assert.ok(entries.every((a) => a.enabled || (a.why_not && a.fix)), `${name}: every disabled entry explains why and how to proceed`);
    await refreshTo(report);
    const controls = await page.$$eval(`${view} .cluster-actions[aria-label="ClusterSet changes"] .review-actions > button`,
      (buttons) => buttons.map((b) => ({ label: b.textContent.trim(), disabled: b.getAttribute("aria-disabled") === "true",
        reason: document.getElementById(b.getAttribute("aria-describedby") || "")?.textContent || "" })));
    // This connection is individual (no group): an action routed through
    // another member's saved connection is disabled with the reason instead of
    // being planned without its route (ClusterPlace.gateUngroupedRoutes).
    const peerReadFamilies = new Set(["set_primary_cluster", "force_primary_cluster", "rejoin_cluster", "repair_cluster",
      "remove_cluster", "remove_cluster_keep", "create_replica_cluster"]);
    const gated = (a) => a.enabled && (peerReadFamilies.has(a.id.split(":")[0]) || (!a.target?.self && a.target?.profile_id))
      ? { ...a, enabled: false, why_not: "only an open topology may use" } : a;
    const gatedEntries = entries.map(gated);
    const expected = gatedEntries.filter((a) => !a.id.startsWith("remove_cluster_keep:")).map((a) => {
      if (!a.id.startsWith("remove_cluster:")) return a;
      const pair = gatedEntries.filter((e) => e.id === a.id || e.id === a.id.replace("remove_cluster:", "remove_cluster_keep:"));
      return { ...a, label: `Remove ${a.cluster_name} from the ClusterSet…`, enabled: pair.some((e) => e.enabled) };
    });
    assert.equal(controls.length, 9, `${name}: all nine set controls render`);
    assert.deepEqual(controls.map((b) => b.label), expected.map((a) => a.label), `${name}: real catalog labels`);
    for (const [i, action] of expected.entries()) {
      assert.equal(controls[i].disabled, !action.enabled, `${name}: ${action.id} eligibility`);
      if (!action.enabled) assert.ok(controls[i].reason.includes(action.why_not), `${name}: ${action.id} retains its disabled reason`);
    }
  }

  await refreshTo(R["ic-8.4-clusterset-primary"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  const setLine = await h.text(`${view} .clusterset-setline`);
  assert.match(setLine, /ClusterSet mfcs/);
  assert.match(setLine, /Healthy/);
  assert.match(setLine, /Read on Local member \(this connection\)/);
  let csCardList = await csCards();
  assert.deepEqual(csCardList.map((c) => [c.name, c.local]), [["mfcluster", true], ["drcluster", false]]);
  assert.match(csCardList[0].text, /primary cluster/i);
  assert.match(csCardList[0].text, /OK OK/, `the status word with the Shell term: ${csCardList[0].text}`);
  assert.match(csCardList[0].text, /3 members · primary mf-ic-1:3306/);
  assert.match(csCardList[0].text, /This connection/);
  assert.match(csCardList[1].text, /replica cluster/i);
  assert.match(csCardList[1].text, /3 members · primary mf-dr-1:3306/);
  assert.match(csCardList[1].text, /Read through DR member/);
  assert.match(csCardList[1].text, /Not checked/,
    "running replica threads do not establish Shell's GTID consistency verdict");
  assert.equal(await page.$(`${view} .clusterset-cluster[data-cluster="drcluster"] .clusterset-shell`), null,
    "an unchecked replica has no Shell OK term");
  assert.match(await page.$eval(`${view} .clusterset-cluster[data-cluster="drcluster"] .cluster-mark`,
    (e) => e.className), /is-unknown/, "an unchecked replica never gets a green status mark");
  assert.match(await h.text(`${view} .clusterset-link-label`), /clusterset_replication · receiver ON · applier ON/);
  // The set status reason is on demand, the Findings Details pattern.
  const setReason = `${view} .clusterset-setline .clusterset-reason-text`;
  assert.equal(await page.$eval(setReason, (e) => e.hidden), true, "the set status reason is on demand");
  await page.click(`${view} .clusterset-setline .cluster-finding-toggle`);
  assert.equal(await page.$eval(setReason, (e) => e.hidden), false);
  assert.match(await page.$eval(setReason, (e) => e.textContent), /Every cluster was read with quorum/);
  await page.click(`${view} .clusterset-setline .cluster-finding-toggle`);
  // The set level leads with the ClusterSet (set status line, set changes,
  // map): the local cluster's own summary (status line, Quorum/Members/This
  // member/Mode cards, group line) renders only when zoomed into it.
  assert.equal(await page.$(`${view} .summary-line`), null, "no cluster status line at the ClusterSet level");
  assert.equal(await page.$(`${view} .cluster-tiles`), null, "no cluster summary cards at the ClusterSet level");
  assert.equal(await page.$(`${view} .cluster-identity`), null, "no group line at the ClusterSet level");
  assert.ok(await page.$(`${view} .clusterset-setline`), "the ClusterSet header leads the set level");
  const setFirst = await page.evaluate((sel) => {
    const main = document.querySelector(`${sel} .view-main`);
    const first = main.querySelector(".clusterset-setline, .summary-line, .cluster-tiles, .cluster-identity");
    return first ? first.className : "";
  }, view);
  assert.match(setFirst, /clusterset-setline/, "the ClusterSet header comes before any cluster summary");
  // The ClusterSet changes sit above the map: the named replica cluster gets
  // its own button (disabled without group peer reads), and the bare
  // placeholder keeps its original reason.
  const csAction = R["ic-8.4-clusterset-primary"].actions.find((a) => a.id === "set_primary_cluster:drcluster");
  assert.ok(csAction && csAction.enabled, "the named ClusterSet action is enabled");
  const csButtons = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true",
    reason: (document.getElementById(e.getAttribute("aria-describedby") || "")?.textContent || "").replace(/\s+/g, " ").trim() })));
  assert.equal(csButtons.find((b) => b.label === "Make drcluster the primary cluster…").disabled, true);
  assert.match(csButtons.find((b) => b.label === "Make drcluster the primary cluster…").reason, /reads from other ClusterSet members/);
  const rejoinPlaceholder = csButtons.find((b) => b.label === "Rejoin cluster to the ClusterSet…");
  assert.equal(rejoinPlaceholder.disabled, true);
  assert.match(rejoinPlaceholder.reason, /No eligible target cluster is recorded in this ClusterSet\./);
  // The zoom transition is a short scale and fade; reduced motion skips it.
  const zoomAnim = () => page.$eval(`${view} .clusterset-zoom`, (e) => {
    const style = getComputedStyle(e);
    return { name: style.animationName, ms: parseFloat(style.animationDuration) * 1000 };
  });
  assert.equal((await zoomAnim()).name, "clusterset-zoom");
  assert.ok((await zoomAnim()).ms < 250, `the transition stays under 250 ms: ${(await zoomAnim()).ms}`);
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  assert.equal((await zoomAnim()).name, "none", "reduced motion skips the zoom transition");
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "no-preference" }]);

  // Zoom into the local cluster with the Open button: today's cluster view,
  // only this cluster's changes, and the breadcrumb with its shortcut.
  await openCluster("mfcluster", "button");
  assert.match(await h.text(`${view} .clusterset-crumb`), /ClusterSet mfcs › mfcluster/);
  assert.match(await h.text(`${view} .clusterset-zoom-out`), /Zoom out/);
  assert.equal(await h.text(`${view} .clusterset-zoom-out kbd`), process.platform === "darwin" ? "⌘↑" : "Ctrl+↑",
    "the Zoom out button shows the shortcut");
  // The zoomed cluster's own summary (status line and cards) returns.
  assert.match((await visible(`${view} .summary-line`))[0], /InnoDB Cluster mfcluster/, "the zoomed cluster's status line returns");
  assert.deepEqual(await visible(`${view} .tile-label`), ["Quorum", "Members", "This member", "Mode"], "the zoomed cluster's cards return");
  assert.equal(await page.$$eval(`${view} .cluster-group .cluster-card`, (els) => els.length), 3, "the local cluster zooms into today's cluster view");
  const zoomedActions = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => e.textContent.trim()));
  assert.deepEqual(zoomedActions, ["Switch to single-primary…", "Switch to multi-primary…"], "the set changes stay on the map");
  // Members and Routers tabs follow the zoomed cluster.
  await tab("Members");
  assert.equal((await visible(`${view} tbody tr`)).length, 3, "the Members tab shows the zoomed cluster");
  await zoomOut("button");
  assert.equal(await page.$eval(`${view} .segmented [aria-pressed="true"]`, (b) => b.textContent.trim()), "Overview",
    "zoom out from Members returns to the Topology map");
  await openCluster("mfcluster", "button");
  await tab("Routers");
  assert.match((await visible(`${view} tbody tr`))[0], /mf-ic-router/);
  await zoomOut("keyboard");
  assert.equal(await page.$eval(`${view} .segmented [aria-pressed="true"]`, (b) => b.textContent.trim()), "Overview",
    "the shortcut from Routers returns to the Topology map");
  await openCluster("mfcluster", "button");
  // The selection survives a zoom out and back in (the inspector is the
  // place's full-width detail, so it closes first, as elsewhere).
  const secondMember = R["ic-8.4-clusterset-primary"].members[1];
  await page.click(`${view} .cluster-card[data-row-key="${secondMember.key}"]`);
  await page.waitForSelector(".view-inspector .inspector-title");
  assert.match(await h.inspector(), new RegExp(secondMember.name.replace(/[.:]/g, "\\$&")));
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  await zoomOut("button");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-cluster")), "mfcluster",
    "zoom out focuses the cluster's card on the map");
  assert.equal(await page.$$eval(`${view} .cluster-group .cluster-card`, (els) => els.length), 0, "the map replaces the member cards");
  await openCluster("mfcluster", "double");
  assert.equal(await page.$eval(`${view} .cluster-card[data-row-key="${secondMember.key}"]`, (e) => e.getAttribute("aria-pressed")), "true",
    "the selection is kept across zooming");
  // Enter on a focused card zooms in; the shortcut on the Zoom out button returns.
  await zoomOut("button");
  await openCluster("mfcluster", "enter");
  await zoomOut("keyboard");
  assert.equal(await page.$(`${view} .summary-line`), null, "back at the set level the cluster summary is gone again");
  // Cmd/Ctrl+0 is the View menu's Actual Size: it never zooms out. Nor does
  // the zoom-out shortcut fire while a text field has focus.
  await openCluster("mfcluster", "button");
  await page.keyboard.down(MOD); await page.keyboard.press("0"); await page.keyboard.up(MOD);
  await pause(150);
  assert.ok(await page.$(`${view} .clusterset-breadcrumb`), "Cmd/Ctrl+0 stays zoomed (Actual Size belongs to the View menu)");
  await page.evaluate((sel) => {
    const input = document.createElement("input");
    input.type = "text";
    document.querySelector(`${sel} .clusterset-breadcrumb`).append(input);
    input.focus();
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", metaKey: true, ctrlKey: true, bubbles: true }));
    input.remove();
  }, view);
  await pause(100);
  assert.ok(await page.$(`${view} .clusterset-breadcrumb`), "the zoom-out shortcut is ignored in a text field");
  // Native dialogs and modal sheets own their keys, including when focus is
  // on a button rather than a text field. Hidden dialogs do not block zoom.
  for (const native of [true, false]) {
    await page.evaluate((native) => {
      const modal = document.createElement(native ? "dialog" : "aside");
      modal.id = "zoom-key-modal";
      if (!native) { modal.setAttribute("role", "dialog"); modal.setAttribute("aria-modal", "true"); }
      const button = document.createElement("button");
      button.textContent = "Modal control";
      modal.append(button);
      document.body.append(modal);
      if (native) modal.showModal();
      button.focus();
    }, native);
    await pressZoomOut();
    assert.ok(await page.$(`${view} .clusterset-breadcrumb`), `the shortcut stays inside ${native ? "a native dialog" : "a modal sheet"}`);
    await page.evaluate(() => document.getElementById("zoom-key-modal").remove());
  }
  await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector(view, { hidden: true });
  await page.evaluate(() => document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", metaKey: true, ctrlKey: true, bubbles: true })));
  await openClusterTab();
  await page.waitForSelector(view, { visible: true });
  assert.ok(await page.$(`${view} .clusterset-breadcrumb`), "the shortcut does not change a hidden Cluster place");
  await page.evaluate(() => {
    const dialog = document.createElement("dialog");
    dialog.id = "zoom-key-hidden";
    document.body.append(dialog);
  });
  await zoomOut("keyboard");
  await page.evaluate(() => document.getElementById("zoom-key-hidden").remove());
  await openCluster("mfcluster", "button");
  await zoomOut("button");

  // Dissolving the ClusterSet (or removing this cluster from it) ends the
  // navigation: the fresh report replaces the view, zoomed in or zoomed out,
  // never the stale pre-dissolve snapshot.
  const freshClusterView = async (when) => {
    await page.waitForFunction((sel) => !document.querySelector(`${sel} .clusterset-breadcrumb`)
      && !document.querySelector(`${sel} .clusterset-map`)
      && !document.querySelector(`${sel} .clusterset-setline`)
      && !!document.querySelector(`${sel} .cluster-topology`), {}, view);
    assert.match((await visible(`${view} .summary-line`))[0], /MySQL InnoDB Cluster mfcluster/,
      `the fresh report shows after the ClusterSet is gone (${when})`);
    assert.deepEqual(await page.$$eval(`${view} .cluster-local`, (els) => els.map((e) => e.textContent)),
      ["This connection"], `the fresh report is not greyed as the stale snapshot (${when})`);
  };
  await openCluster("mfcluster", "button");
  await refreshTo(R["ic-8.4-healthy"]);
  await freshClusterView("zoomed in");
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  await openCluster("mfcluster", "button");
  await zoomOut("button");
  await refreshTo(R["ic-8.4-healthy"]);
  await freshClusterView("zoomed out");
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });

  // A cluster with a saved route zooms through the per-place member routing
  // (chooseMember, the mechanism the Topology map's cards use): the place
  // moves to the route's group member, reads its report, and the top bar says
  // which connection it uses. No myflames:cluster-zoom event fires.
  await page.evaluate(() => { window.__zooms = []; window.addEventListener("myflames:cluster-zoom", (e) => window.__zooms.push(e.detail.profileId)); });
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology production"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
  await openClusterTab(); // Changed: a Group connection opens Topology, so choose the Cluster tab
  await pause(300);
  // The group opens on its active member ("local"); Refresh makes its report
  // the current one, and the set map renders again. Changed: the Group connection
  // opens Topology (Map or Cluster tab), so the Cluster tab is chosen first (above).
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  assert.equal(state.seen.at(-1).connection.profile_id, "local", "the topology reads its active member");
  assert.equal(state.seen.at(-1).connection.group_name, "production");
  // Synthetic routed response: unlike the overview, its local topology and
  // catalog belong to drcluster. A report from the old connection is never
  // evidence that the requested cluster was read.
  const routedDr = JSON.parse(JSON.stringify(R["ic-8.4-clusterset-primary"]).replaceAll("mf-ic", "mf-dr"));
  routedDr.cluster.name = "drcluster";
  routedDr.metadata.cluster_name = "drcluster";
  routedDr.clusterset = structuredClone(R["ic-8.4-clusterset-primary"].clusterset);
  routedDr.clusterset.local_cluster = "drcluster";
  routedDr.clusterset.local_role = "REPLICA";
  for (const cluster of routedDr.clusterset.clusters) {
    cluster.local = cluster.name === "drcluster";
    cluster.route.self = cluster.local;
    cluster.read = cluster.local ? "this_connection" : "route";
  }
  const zoomReads = state.seen.length;
  const finishFirstZoom = holdZoomRead(routedDr);
  await openCluster("drcluster", "button");
  assert.deepEqual(await page.evaluate(() => window.__zooms), [], "no myflames:cluster-zoom event: the zoom uses the member routing");
  assert.match(await h.text(`${view} .clusterset-pending`), /Reading drcluster through DR member/);
  assert.equal(await page.$(`${view} .summary-line`), null, "a pending route shows no old cluster summary");
  assert.equal(await page.$(`${view} .cluster-actions`), null, "a pending route shows no old cluster actions");
  // The place reads the route's member once, through the Group connection.
  for (let i = 0; i < 100 && state.seen.length === zoomReads; i++) await pause(20);
  assert.ok(state.seen.length > zoomReads, "the routed zoom reads the route's member");
  const routedRead = state.seen.at(-1).connection;
  assert.equal(routedRead.profile_id, "remote", "the zoomed cluster is read through its route's saved connection");
  assert.equal(routedRead.group_name, "production");
  assert.equal(routedRead.host, "mf-dr-1");
  await page.waitForFunction(() => (document.querySelector(".nav-member-note")?.textContent || "").includes("Using DR member from topology production."));
  // The mock answers that member's report: the pending status clears and the
  // zoomed view renders it.
  finishFirstZoom();
  await waitForZoomRead("drcluster");
  assert.equal(await page.$$eval(`${view} .cluster-group .cluster-card`, (els) => els.length), 3);
  assert.match(await h.text(`${view} .clusterset-crumb`), /› drcluster/);
  assert.match(await h.text(`${view} .cluster-card.is-local`), /mf-dr-1/);
  await zoomOut("button");
  state.queue.push({ status: 200, body: R["ic-8.4-clusterset-primary"] });
  await openCluster("mfcluster", "button");
  await waitForZoomRead("mfcluster");
  await zoomOut("button");

  // A -> B while A is pending: hold both replies and release A first.
  // Neither the breadcrumb, member inspector nor actions may adopt A's data.
  const finishOldZoom = holdZoomRead(routedDr);
  await openCluster("drcluster", "button");
  await zoomOut("button");
  const readsBeforeSecondZoom = state.seen.length;
  const finishNewZoom = holdZoomRead(R["ic-8.4-clusterset-primary"]);
  await openCluster("mfcluster", "button");
  await page.waitForFunction((sel) => document.querySelector(`${sel} .clusterset-pending`)?.textContent.includes("mfcluster"), {}, view);
  assert.equal(state.seen.length, readsBeforeSecondZoom + 1, "another zoom starts its own routed read");
  assert.equal(state.seen.at(-1).connection.profile_id, "local", "the old map's local route belongs to the source connection");
  finishOldZoom();
  await pause(150);
  assert.match(await h.text(`${view} .clusterset-crumb`), /› mfcluster/);
  assert.equal(await page.$(`${view} .cluster-topology`), null, "an obsolete reply cannot populate another cluster's topology");
  assert.equal(await page.$(`${view} .cluster-actions`), null, "an obsolete reply cannot populate another cluster's actions");
  assert.equal(await page.$(`${view} .view-inspector .review-actions`), null, "an obsolete reply cannot expose member actions");
  finishNewZoom();
  await waitForZoomRead("mfcluster");
  assert.match(await h.text(`${view} .cluster-card.is-local`), /mf-ic-1/);
  await zoomOut("button");

  // A failed route keeps the map and a usable way back. Reopening the same
  // route starts a new read even though its connection key has not changed.
  state.queue.push({ status: 400, body: { error: "Routed cluster read failed." } });
  await openCluster("drcluster", "button");
  await page.waitForFunction((sel) => document.querySelector(`${sel} .clusterset-pending`)?.textContent.includes("was not read"), {}, view);
  assert.equal(await page.$(`${view} .cluster-topology`), null);
  await zoomOut("button");
  assert.equal((await csCards()).length, 2, "a failed route retains the ClusterSet map");
  const readsBeforeRetry = state.seen.length;
  state.queue.push({ status: 200, body: routedDr });
  await openCluster("drcluster", "button");
  await waitForZoomRead("drcluster");
  assert.equal(state.seen.length, readsBeforeRetry + 1, "reopening a failed route retries it");
  await zoomOut("button");

  // An answered but unreadable report also keeps the source map. Refresh
  // retries within the same zoom, without changing the breadcrumb.
  state.queue.push({ status: 200, body: R["ic-8.4-clusterset-primary"] });
  await openCluster("mfcluster", "button");
  await waitForZoomRead("mfcluster");
  await zoomOut("button");
  state.queue.push({ status: 200, body: R["gr-8.4-denied"] });
  await openCluster("drcluster", "button");
  await page.waitForFunction((sel) => document.querySelector(`${sel} .clusterset-pending`)?.textContent.includes("was not read"), {}, view);
  assert.match(await h.text(`${view} .clusterset-crumb`), /› drcluster/);
  assert.equal(await page.$(`${view} .cluster-topology`), null, "an unreadable route never wipes the map with an unrelated report");
  await zoomOut("button");
  assert.equal((await csCards()).length, 2);
  const finishWrongCluster = holdZoomRead(R["ic-8.4-clusterset-primary"]);
  await openCluster("drcluster", "button");
  finishWrongCluster();
  await page.waitForFunction((sel) => document.querySelector(`${sel} .clusterset-pending`)?.textContent.includes("was not read"), {}, view);
  assert.equal(await page.$(`${view} .summary-line`), null, "a current-key report of the wrong cluster is still rejected");
  const inconsistentCluster = structuredClone(routedDr);
  inconsistentCluster.cluster.name = "mfcluster";
  const readsBeforeMismatch = state.seen.length;
  await answer(inconsistentCluster);
  await h.refresh();
  for (let i = 0; i < 100 && state.seen.length === readsBeforeMismatch; i++) await pause(20);
  assert.equal(state.seen.length, readsBeforeMismatch + 1, "the inconsistent topology was read on the requested connection");
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  assert.equal(await page.$(`${view} .summary-line`), null, "the ClusterSet label cannot substitute for the topology's cluster identity");
  await answer(routedDr);
  await h.refresh();
  await waitForZoomRead("drcluster");
  assert.match(await h.text(`${view} .clusterset-crumb`), /› drcluster/);
  await zoomOut("button");

  // A connection switch ends the zoom before its delayed answer can arrive.
  state.queue.push({ status: 200, body: R["ic-8.4-clusterset-primary"] });
  await openCluster("mfcluster", "button");
  await waitForZoomRead("mfcluster");
  await zoomOut("button");
  const finishAbandonedZoom = holdZoomRead(routedDr);
  await openCluster("drcluster", "button");
  await chooseConnection(page, await connectionOption(page, "Solo"));
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .clusterset-breadcrumb`), {}, view);
  finishAbandonedZoom();
  await pause(150);
  assert.equal(await page.$(`${view} .clusterset-breadcrumb`), null, "an abandoned route never revives its breadcrumb");
  assert.equal(await page.$(`${view} .cluster-topology`), null, "an abandoned route never replaces the retained map");
  // Back to a plain connection for the rest of the suite.
  await pause(200);

  // Back and Forward restore the member each Topology · Cluster stop read, and
  // read it once. A routed zoom moves the Cluster tab from the active member
  // to the route's member (two adjacent stops); Back shows the first member's
  // own report again, never the zoomed member's greyed until Refresh, and
  // Forward the zoomed member's. Each read goes through the topology in use.
  // Helpers of the history cases below (Back and Forward on Topology · Cluster).
  const backKey = async () => { await page.keyboard.down(MOD); await page.keyboard.press("["); await page.keyboard.up(MOD); };
  const forwardKey = async () => { await page.keyboard.down(MOD); await page.keyboard.press("]"); await page.keyboard.up(MOD); };
  const readsSince = (from) => state.seen.slice(from).map((b) => `${b.connection.group_name || ""}/${b.connection.profile_id || b.connection.host}`);
  const localCluster = () => page.$$eval(`${view} .clusterset-map .clusterset-cluster.is-local`, (els) => els.map((e) => e.dataset.cluster));
  const greyed = () => page.$eval(view, (e) => e.dataset.otherConnection === "true");
  const memberNote = () => page.$eval(".nav-member-note", (e) => e.textContent).catch(() => "");
  // The view's loading line (its own read, or the shell's restore read: one line).
  const restoreBusy = () => page.$(`${view} .view-status .capture-status`);
  const loadingLines = () => page.$$eval(`${view} .capture-status`, (els) => els.map((e) => e.textContent.replace(/\s+/g, " ").trim()));
  // The view on screen shows this cluster as the local one, read on the
  // connection in use (not greyed), with no read on its way.
  const showsLocal = (name) => page.waitForFunction((sel, n) => {
    const v = [...document.querySelectorAll(sel)].find((e) => e.getClientRects().length > 0);
    return !!v && v.dataset.otherConnection !== "true" && !v.querySelector(".spinner")
      && v.querySelector(".clusterset-map .clusterset-cluster.is-local")?.dataset.cluster === n;
  }, {}, view, name);
  {
    await answer(R["ic-8.4-clusterset-primary"]);
    const openStart = state.seen.length;
    await openConnectionPicker(page);
    await page.click('button[aria-label="Open topology production"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
    await openClusterTab();
    await showsLocal("mfcluster");
    assert.deepEqual(readsSince(openStart), ["production/local"], "opening the Cluster tab reads the active member once");
    const zoomStart = state.seen.length;
    state.queue.push({ status: 200, body: routedDr });
    await openCluster("drcluster", "button");
    await waitForZoomRead("drcluster");
    assert.deepEqual(readsSince(zoomStart), ["production/remote"], "the routed zoom reads the route's member once");

    // Back: the Cluster tab is on the active member again and reads it once,
    // with a busy line until the answer, which is shown as this connection's.
    const backStart = state.seen.length;
    const finishBack = holdZoomRead(R["ic-8.4-clusterset-primary"]);
    await backKey();
    for (let i = 0; i < 100 && state.seen.length === backStart; i++) await pause(20);
    assert.deepEqual(readsSince(backStart), ["production/local"], "Back reads the restored member, not leaving the other member's report greyed");
    await page.waitForFunction((sel) => !!document.querySelector(`${sel} .view-status .capture-status`), {}, view);
    const backLines = await loadingLines();
    assert.ok(backLines.length === 1 && backLines[0].startsWith("Reading the cluster…"), `one loading line, in the view's own status: ${backLines}`);
    assert.equal(await page.$(`${view} .clusterset-breadcrumb`), null, "Back leaves the zoom");
    finishBack();
    await showsLocal("mfcluster");
    assert.deepEqual(readsSince(backStart), ["production/local"], "Back reads the restored member once");
    assert.equal(await restoreBusy(), null, "the busy line ends with the read");
    assert.doesNotMatch(await memberNote(), /DR member/, "the top bar no longer names the zoomed member");

    // Forward: the zoomed member again, read once.
    const forwardStart = state.seen.length;
    state.queue.push({ status: 200, body: routedDr });
    await forwardKey();
    await showsLocal("drcluster");
    assert.deepEqual(readsSince(forwardStart), ["production/remote"], "Forward reads the restored member once");
    assert.match(await memberNote(), /Using DR member from topology production\./);

    // Both stops are still there: Back and Forward again, and nothing past the last one.
    const againStart = state.seen.length;
    await backKey();
    await showsLocal("mfcluster");
    state.queue.push({ status: 200, body: routedDr });
    await forwardKey();
    await showsLocal("drcluster");
    assert.deepEqual(readsSince(againStart), ["production/local", "production/remote"], "history kept both stops");
    const endStart = state.seen.length;
    await forwardKey();
    await pause(400);
    assert.deepEqual(readsSince(endStart), [], "Forward past the last stop reads nothing");
    assert.deepEqual(await localCluster(), ["drcluster"]);

    // A late answer: Forward to the zoomed member, then Back before its read
    // answers. The read stops with its busy line, the active member's report
    // (already this member's) is shown without a read, and the late reply
    // never lands.
    await backKey();
    await showsLocal("mfcluster");
    const lateStart = state.seen.length;
    const finishLate = holdZoomRead(routedDr);
    await forwardKey();
    await page.waitForFunction((sel) => !!document.querySelector(`${sel} .view-status .capture-status`), {}, view);
    assert.equal(await greyed(), true, "until it answers, the other member's report shows greyed under the busy line");
    await backKey();
    await showsLocal("mfcluster");
    assert.equal(await restoreBusy(), null, "Back ends the busy line");
    finishLate();
    await pause(400);
    assert.deepEqual(await localCluster(), ["mfcluster"], "the late reply for the other member never lands");
    assert.equal(await greyed(), false);
    assert.deepEqual(readsSince(lateStart), ["production/remote"], "returning to the member whose report is shown reads nothing");

    // A stop whose member left the topology: the Cluster tab keeps the member
    // in use, a notice says so, and nothing is read or switched.
    state.queue.push({ status: 200, body: routedDr });
    await forwardKey();
    await showsLocal("drcluster");
    productionMock.withoutRemote = true;
    await openConnectionPicker(page);
    // The topology in use is opened again from its row (Refresh topology).
    await page.click('button[aria-label="Refresh topology production"]');
    await page.waitForFunction(() => /not in this topology any more/.test(document.querySelector(".nav-member-note")?.textContent || ""));
    const goneStart = state.seen.length;
    await backKey();
    await page.waitForFunction(() => [...document.querySelectorAll(".notice")].some((e) => /no longer in this topology/.test(e.textContent)));
    assert.ok((await page.$$eval(".notice", (els) => els.map((e) => e.textContent))).some((t) =>
      t.includes("Topology · Cluster · DR member: that member is no longer in this topology. Nothing was switched: the Cluster tab keeps its current member.")));
    await pause(400);
    assert.deepEqual(readsSince(goneStart), [], "a removed member is neither switched to nor read");
    assert.doesNotMatch(await memberNote(), /Using DR member/);
    assert.equal(await restoreBusy(), null);
    productionMock.withoutRemote = false;

    // Another topology: a stop of production switches nothing and reads no
    // member of production (the Cluster tab reads the topology in use).
    await openConnectionPicker(page);
    for (const n of ["galera-1", "galera-2", "galera-3"]) galeraIds[n] = await connectionOption(page, n);
    await page.click('.window-toolbar button[aria-label="Open topology galera"]');
    await page.waitForFunction(() => /galera/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
    await pause(400);
    const switchStart = state.seen.length;
    await backKey();
    await page.waitForFunction(() => [...document.querySelectorAll(".notice")].some((e) =>
      /^Topology · Cluster · DR member was open on .*production.*; this window is on .*galera.*\. Nothing was switched: views read the connection in use\./.test(e.textContent.trim())));
    await pause(400);
    assert.ok(readsSince(switchStart).every((r) => r.startsWith("galera/")), `no member of production is read: ${readsSince(switchStart)}`);
    assert.match(await page.$eval(".window-toolbar .connection-pill", (e) => e.textContent), /galera/, "the connection in use is kept");
    assert.equal(await restoreBusy(), null);

    // A single server: Back to its Topology restores no member and reads nothing more.
    await chooseConnection(page, await connectionOption(page, "Solo"));
    await page.waitForFunction((sel) => { const v = [...document.querySelectorAll(sel)].find((e) => e.getClientRects().length > 0);
      return !!v && !v.querySelector(".spinner") && v.dataset.otherConnection !== "true"; }, {}, view);
    assert.equal(state.seen.at(-1).connection.host, "solo.test", "the single server's cluster view read it");
    const singleStart = state.seen.length;
    await page.click('.main-nav button[data-place="home"]');
    await page.waitForFunction(() => document.querySelector('.main-nav button[data-place="home"]')?.getAttribute("aria-current") === "page");
    await backKey();
    await page.waitForFunction((sel) => [...document.querySelectorAll(sel)].some((e) => e.getClientRects().length > 0), {}, view);
    await pause(400);
    assert.deepEqual(readsSince(singleStart), [], "Back to a single server's Topology reads nothing more");
    assert.equal(await greyed(), false);
    assert.equal(await memberNote(), "");
    assert.equal(await restoreBusy(), null);
  }

  // A cluster without a route: the metadata members, every action disabled,
  // and the fix (the saved connection for one of its members, never a new one).
  const metaOnly = JSON.parse(JSON.stringify(R["ic-8.4-clusterset-primary"]));
  const metaDr = metaOnly.clusterset.clusters.find((c) => c.name === "drcluster");
  metaDr.route = null;
  metaDr.read = "metadata_only";
  metaDr.status = "NOT_READ";
  metaDr.status_reason = "No saved connection in this topology was verified as a route into this cluster.";
  metaOnly.clusterset.status = "AVAILABLE";
  metaOnly.clusterset.status_reason = "The primary cluster is OK; at least one other cluster is not OK or was not read.";
  await refreshTo(metaOnly);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  assert.match((await csCards())[1].text, /Metadata only/);
  assert.match((await csCards())[1].text, /Not read/);
  assert.equal(await page.$(`${view} .clusterset-cluster[data-cluster="drcluster"] .clusterset-shell`), null,
    "no saved route does not establish Shell UNKNOWN");
  await openCluster("drcluster", "button");
  assert.equal(await page.evaluate(() => window.__zooms.length), 0, "no route, no zoom request");
  const metaText = await h.text(`${view} .clusterset-metadata-only`);
  assert.match(metaText, /Metadata only/);
  assert.match(metaText, /mf-dr-1:3306/);
  assert.match(metaText, /This cluster was not read, so no change is offered/);
  const metaButtons = await page.$$eval(`${view} .clusterset-metadata-only .review-actions > button`, (els) => els.map((e) => e.getAttribute("aria-disabled")));
  assert.ok(metaButtons.length > 0 && metaButtons.every((d) => d === "true"), "every action is disabled on a metadata-only cluster");
  assert.deepEqual(await page.$$eval(`${view} .clusterset-metadata-only .review-actions > button`, (els) => els.map((b) => b.textContent.trim())),
    ["Make drcluster the primary cluster…", "Fail over to drcluster…", "Repair replication on drcluster…", "Remove drcluster from the ClusterSet…"],
    "metadata-only zoom includes only its target's actions, with removal choices merged");
  assert.equal(await h.text(`${view} .clusterset-metadata-only .cluster-use-node`), "Use DR member");
  await tab("Members");
  const metaRows = await visible(`${view} tbody tr`);
  assert.equal(metaRows.length, 3, "the Members tab lists the metadata members");
  assert.match(metaRows[0], /mf-dr-1:3306/);
  await tab("Overview");
  await zoomOut("button");

  // An individual (non-group) connection cannot follow a saved route: the
  // shell's member routing only moves an active Group connection, so the zoom
  // never starts a wait that cannot end. It shows the metadata with the
  // reason and the way to read the cluster (Use DR member) instead.
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  assert.match((await csCards())[1].text, /Read through DR member/, "the route is advertised on the card");
  const readsBeforeSoloZoom = state.seen.length;
  await openCluster("drcluster", "button");
  assert.equal(await page.$(`${view} .clusterset-pending`), null, "an individual connection never waits on a routed read");
  assert.equal(state.seen.length, readsBeforeSoloZoom, "no routed read starts without a topology");
  assert.equal(await page.evaluate(() => window.__zooms.length), 0, "no zoom request the shell cannot honour");
  const soloMeta = await h.text(`${view} .clusterset-metadata-only`);
  assert.match(soloMeta, /Metadata only/);
  assert.match(soloMeta, /This cluster was not read, so no change is offered/);
  assert.equal(await h.text(`${view} .clusterset-metadata-only .cluster-use-node`), "Use DR member");
  await zoomOut("button");

  // The same individual connection never advertises an action whose route the
  // plan would omit: it is disabled with the reason, and clicking it plans
  // nothing.
  await refreshTo(R["ic-8.4-clusterset-replica"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  const gateLabel = "Make mfcluster the primary cluster…";
  const gatedButton = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true",
    reason: (document.getElementById(e.getAttribute("aria-describedby") || "")?.textContent || "").replace(/\s+/g, " ").trim() })))
    .then((all) => all.find((b) => b.label === gateLabel));
  assert.ok(gatedButton, `${gateLabel} is listed`);
  assert.equal(gatedButton.disabled, true, "a route-requiring action is disabled without a topology");
  assert.match(gatedButton.reason, /through their saved connections, which only an open topology may use\./);
  assert.match(gatedButton.reason, /Open the server's topology, then try again\./);
  const plansBeforeGate = plans.length;
  await page.evaluate((sel, text) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
    .find((b) => b.textContent.trim() === text).click(), view, gateLabel);
  await page.waitForSelector(`${view} .cluster-action-why:popover-open`, { visible: true });
  assert.match(await h.text(`${view} .cluster-action-why:popover-open`), /only an open topology may use/);
  await page.keyboard.press("Escape");
  await page.waitForFunction((sel) => !document.querySelector(sel), {}, `${view} .cluster-action-why:popover-open`);
  assert.equal(plans.length, plansBeforeGate, "a route-gated action plans nothing");
  assert.equal(await page.$("dialog.clusterset-form[open]"), null, "a route-gated action opens no form");

  // Open a saved member of production individually. The catalog can have
  // discovered peers, but target.self only proves Shell's execution route.
  await chooseConnection(page, await connectionOption(page, "DR member"));
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  assert.equal(state.seen.at(-1).connection.group_name, undefined);
  const selfActions = R["ic-8.4-clusterset-primary"].actions.filter((a) =>
    ["set_primary_cluster:drcluster", "remove_cluster:drcluster", "remove_cluster_keep:drcluster"].includes(a.id));
  assert.equal(selfActions.length, 3);
  assert.ok(selfActions.every((a) => a.target.self), "all three variants use the local Shell route");
  assert.ok(selfActions.filter((a) => a.id !== "remove_cluster_keep:drcluster").every((a) => a.enabled),
    "the backend fixture reproduces the enabled self-route bypass");
  assert.equal(selfActions.find((a) => a.id === "remove_cluster_keep:drcluster").enabled, false,
    "the older Shell version's disabled removal variant keeps its original gate");
  const selfButtons = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true" })));
  for (const label of ["Make drcluster the primary cluster…", "Remove drcluster from the ClusterSet…"]) {
    assert.equal(selfButtons.find((b) => b.label === label)?.disabled, true, `${label} needs peers despite target.self`);
  }
  const localCheckLabel = R["ic-8.4-clusterset-primary"].actions.find((a) => a.id === "check_clusterset").label;
  assert.equal(selfButtons.find((b) => b.label === localCheckLabel)?.disabled, false,
    "the local read-only Check remains available on an individual connection");
  const plansBeforeSelfGate = plans.length;
  await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
    .find((b) => b.textContent.trim() === "Make drcluster the primary cluster…").click(), view);
  await page.waitForSelector(`${view} .cluster-action-why:popover-open`, { visible: true });
  assert.match(await h.text(`${view} .cluster-action-why:popover-open`), /reads from other ClusterSet members/);
  await page.keyboard.press("Escape");
  assert.equal(plans.length, plansBeforeSelfGate, "a self-route peer action cannot start review individually");
  assert.equal(await page.$("dialog.clusterset-form[open]"), null);

  // Failover executes on the connected replica but still needs group routes
  // to prove that every old-primary member is unreachable before review.
  const localFailover = structuredClone(R["ic-8.4-clusterset-replica"]);
  const failover = localFailover.actions.find((a) => a.id.startsWith("force_primary_cluster:"));
  assert.equal(failover.target.self, true, "failover's Shell route is the local replica");
  failover.enabled = true;
  failover.why_not = null;
  failover.fix = null;
  await refreshTo(localFailover);
  const failoverButton = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els, text) =>
    els.find((e) => e.textContent.trim() === text)?.getAttribute("aria-disabled"), failover.label);
  assert.equal(failoverButton, "true", "local failover still requires the topology's reachability checks");
  // The same action is enabled again once the topology is active.
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology production"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
  await openClusterTab(); // Changed: a Group connection opens Topology, so choose the Cluster tab
  await pause(300);
  await refreshTo(R["ic-8.4-clusterset-replica"]);
  assert.equal(state.seen.at(-1).connection.group_name, "production");
  const ungated = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((e) => ({
    label: e.textContent.trim(), disabled: e.getAttribute("aria-disabled") === "true" })))
    .then((all) => all.find((b) => b.label === gateLabel));
  assert.equal(ungated.disabled, false, "the topology carries the route the action needs");
  // Back to the plain connection for the rest of the suite.
  await chooseConnection(page, await connectionOption(page, "Solo"));
  await pause(200);

  // The status words, in plain words with the Shell term, across the states:
  // a stopped channel, an invalidated cluster, an unread one.
  await refreshTo(R["ic-8.4-clusterset-replica-channel-off"]);
  csCardList = await csCards();
  const offCard = csCardList.find((c) => c.name === "mfcluster");
  assert.match(offCard.text, /Not replicating OK_NOT_REPLICATING/, offCard.text);
  assert.match(offCard.text, /This connection/);
  const misconfPrimary = csCardList.find((c) => c.name === "maincluster");
  assert.match(misconfPrimary.text, /Read through DR member/);
  assert.match(misconfPrimary.text, /Misconfigured OK_MISCONFIGURED/, misconfPrimary.text);
  assert.match(await page.$eval(`${view} .clusterset-cluster[data-cluster="maincluster"] .cluster-mark`,
    (e) => e.className), /is-watch/, "OK_MISCONFIGURED never falls back to Not read or green OK");
  assert.match(await h.text(`${view} .clusterset-setline`), /Available/);
  assert.match(await h.text(`${view} .clusterset-setline`), /Read on DR member/);
  const cardReason = `${view} .clusterset-cluster[data-cluster="mfcluster"] .clusterset-reason-text`;
  assert.equal(await page.$eval(cardReason, (e) => e.hidden), true, "a card's status reason is on demand");
  await page.click(`${view} .clusterset-cluster[data-cluster="mfcluster"] .cluster-finding-toggle`);
  assert.equal(await page.$eval(cardReason, (e) => e.hidden), false);
  assert.match(await page.$eval(cardReason, (e) => e.textContent), /clusterset_replication channel reports receiver OFF/);
  const offLink = await page.$eval(`${view} .clusterset-link`, (e) => ({ cls: e.className, text: e.textContent,
    style: getComputedStyle(e.querySelector(".clusterset-arrow")).borderTopStyle }));
  assert.match(offLink.cls, /is-problem/);
  assert.match(offLink.text, /receiver OFF.*error 2003/);
  assert.equal(offLink.style, "dashed", "a stopped channel is a broken arrow, not color alone");
  // An invalidated replica cluster: the word, a dashed edge and a broken arrow.
  await refreshTo(R["ic-8.4-clusterset-invalidated"]);
  const dr = await page.$eval(`${view} .clusterset-cluster[data-cluster="drcluster"]`, (e) => ({
    cls: e.className, text: (e.innerText || e.textContent).replace(/\s+/g, " "), border: getComputedStyle(e).borderTopStyle }));
  assert.match(dr.cls, /is-invalidated/);
  assert.match(dr.text, /Invalidated INVALIDATED/);
  assert.equal(dr.border, "dashed");
  assert.match(await h.text(`${view} .clusterset-link-label`), /Invalidated · not replicating/);
  await shot("cluster-clusterset-invalidated-1440.png");

  // A fenced primary and a primary without quorum come from SQL answer
  // variants through the real read model, including Shell's fence action.
  await refreshTo(R["ic-8.4-clusterset-primary-fenced"]);
  csCardList = await csCards();
  const fencedCard = csCardList.find((c) => c.name === "mfcluster");
  assert.match(fencedCard.text, /Writes fenced OK_FENCED_WRITES/, fencedCard.text);
  assert.match(await page.$eval(`${view} .clusterset-cluster[data-cluster="mfcluster"] .cluster-mark`,
    (e) => e.className), /is-watch/);
  assert.match(csCardList.find((c) => c.name === "drcluster").text, /Not checked/,
    "a replica's expected super_read_only does not make it Writes fenced");
  await refreshTo(R["ic-8.4-clusterset-primary-no-quorum"]);
  const notOkCard = (await csCards()).find((c) => c.name === "mfcluster");
  assert.match(notOkCard.text, /Not OK NOT_OK/, notOkCard.text);
  assert.match(await page.$eval(`${view} .clusterset-cluster[data-cluster="mfcluster"] .cluster-mark`,
    (e) => e.className), /is-problem/);
  assert.match(await h.text(`${view} .clusterset-setline`), /Unavailable/);

  // Map status words and Shell terms (C8/G5): OK_MISCONFIGURED on a replica
  // never falls back to Not read or draws a green channel arrow; MISSING maps
  // to Shell's OK_MISCONFIGURED; CONNECTING never claims OK_NOT_REPLICATING;
  // every Shell Cluster_global_status word is mapped; raw-SRO NOT_OK omits the
  // Shell term; pinned target_cluster UUIDs resolve via clusters[].uuid.
  const mapWords = structuredClone(R["ic-8.4-clusterset-primary"]);
  mapWords.clusterset.clusters[0].status = "NOT_OK";
  mapWords.clusterset.clusters[0].super_read_only = true;
  mapWords.clusterset.clusters[1].uuid = "dddddddd-2222-11f0-8a00-0242ac130002";
  mapWords.clusterset.clusters[1].status = "OK_MISCONFIGURED";
  mapWords.clusterset.clusters[1].channel = {
    present: true, receiver_state: "ON", applier_state: "ON", last_error_number: 0,
    source: "other-primary:3306", source_uuid: "99999999-9999-11f0-8a00-0242ac130002",
    status: "MISCONFIGURED", read_error: null, workers: [],
  };
  mapWords.clusterset.clusters.push(
    {
      ...structuredClone(mapWords.clusterset.clusters[1]),
      name: "missingcluster", uuid: null, status: "NOT_REPLICATING",
      channel: { present: false, status: "MISSING", read_error: null, workers: [] },
    },
    {
      ...structuredClone(mapWords.clusterset.clusters[1]),
      name: "conncluster", uuid: null, status: "NOT_REPLICATING",
      channel: { present: true, receiver_state: "CONNECTING", applier_state: "ON", last_error_number: 0, status: "CONNECTING", read_error: null, workers: [] },
    },
    {
      ...structuredClone(mapWords.clusterset.clusters[1]),
      name: "errantcluster", uuid: null, status: "OK_NOT_CONSISTENT",
      channel: { present: true, receiver_state: "ON", applier_state: "ON", last_error_number: 0, status: "OK", read_error: null, workers: [] },
    },
  );
  mapWords.clusterset.routing_options = { stored_configuration: true, options: { target_cluster: "dddddddd-2222-11f0-8a00-0242ac130002" } };
  await refreshTo(mapWords);
  const wordChecks = await page.$$eval(`${view} .clusterset-map .clusterset-cluster`, (els) => Object.fromEntries(els.map((e) => [
    e.dataset.cluster,
    {
      word: e.querySelector(".cluster-mark")?.textContent || "",
      tone: e.querySelector(".cluster-mark")?.className || "",
      shell: e.querySelector(".clusterset-shell")?.textContent || null,
    },
  ])));
  assert.deepEqual(wordChecks.mfcluster, { word: "Not OK", tone: "cluster-mark is-problem", shell: null },
    "raw-SRO primary NOT_OK omits Shell term");
  assert.deepEqual(wordChecks.drcluster, { word: "Misconfigured", tone: "cluster-mark is-watch", shell: "OK_MISCONFIGURED" },
    "OK_MISCONFIGURED maps to Misconfigured / OK_MISCONFIGURED");
  assert.deepEqual(wordChecks.missingcluster, { word: "Not replicating", tone: "cluster-mark is-problem", shell: "OK_MISCONFIGURED" },
    "missing channel uses Shell's OK_MISCONFIGURED, never OK_NOT_REPLICATING");
  assert.deepEqual(wordChecks.conncluster, { word: "Connecting", tone: "cluster-mark is-watch", shell: null },
    "CONNECTING channel never claims OK_NOT_REPLICATING");
  assert.deepEqual(wordChecks.errantcluster, { word: "Not consistent", tone: "cluster-mark is-problem", shell: "OK_NOT_CONSISTENT" },
    "Shell OK_NOT_CONSISTENT is mapped");
  const replicaLinks = await page.$$eval(`${view} .clusterset-replica`, (els) => Object.fromEntries(els.map((li) => [
    li.querySelector(".clusterset-cluster")?.dataset.cluster,
    { cls: li.querySelector(".clusterset-link")?.className || "", text: li.querySelector(".clusterset-link-label")?.textContent || "" },
  ])));
  assert.match(replicaLinks.drcluster.cls, /is-problem/, "misconfigured replica channel never draws green");
  assert.match(replicaLinks.drcluster.cls, /is-broken/, "misconfigured replica channel draws broken/dashed");
  assert.doesNotMatch(replicaLinks.drcluster.cls, /is-ok/);
  assert.match(replicaLinks.drcluster.text, /misconfigured/);
  assert.match(replicaLinks.missingcluster.cls, /is-problem.*is-broken|is-broken.*is-problem/);
  assert.match(replicaLinks.missingcluster.text, /missing/);
  assert.match(replicaLinks.conncluster.cls, /is-watch/);
  assert.match(await h.text(`${view} .clusterset-plain`), /Routing options → drcluster/,
    "ClusterSet map resolves pinned target_cluster UUID via clusters[].uuid");

  // Connected to a read replica of the ClusterSet's primary cluster: the map
  // still renders, from the replica's replicated copy of the metadata.
  await refreshTo(R["ic-8.4-read-replica-clusterset"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  const rrCards = await csCards();
  assert.deepEqual(rrCards.map((c) => c.name), ["mfcluster", "drcluster"]);
  assert.match(rrCards[0].text, /Not read/, rrCards[0].text);
  assert.equal(await page.$(`${view} .clusterset-cluster[data-cluster="mfcluster"] .clusterset-shell`), null,
    "an unread cluster has no Shell UNKNOWN term");
  const rrLine = await h.text(`${view} .clusterset-setline`);
  assert.match(rrLine, /Unknown/);
  assert.match(rrLine, /this cluster's metadata copy, may be behind/);
  // The read replica's own status line and notes stay for the zoom into its
  // cluster: at the set level only the ClusterSet shows.
  assert.equal(await page.$(`${view} .summary-line`), null, "the read replica's status line stays for the zoom");
  await openCluster("mfcluster", "button");
  assert.match((await visible(`${view} .summary-line`))[0], /this server is a read replica/);
  assert.match(await h.notes(), /the ClusterSet read here is its replicated copy of the metadata and may be behind/);
  await zoomOut("button");

  // The set map and a zoomed cluster at the 720 px minimum window and at
  // 1440 px, in both themes: no horizontal page scroll.
  await refreshTo(R["ic-8.4-clusterset-primary"]);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    await page.setViewport({ width: 1440, height: 1000 });
    await pause(200);
    await csShot(`set-map-1440-${theme}.png`);
    await page.setViewport({ width: 720, height: 520 });
    await pause(300);
    assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0,
      `horizontal page scroll on the set map at 720 px (${theme})`);
    await csShot(`set-map-720-${theme}.png`);
  }
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await openCluster("mfcluster", "button");
  const scrollTop = () => page.evaluate((sel) => {
    const main = document.querySelector(`${sel} .view-main`);
    if (main) main.scrollTop = 0;
    window.scrollTo(0, 0);
  }, view);
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    await page.setViewport({ width: 720, height: 520 });
    await scrollTop();
    await pause(300);
    assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0,
      `horizontal page scroll on a zoomed cluster at 720 px (${theme})`);
    await csShot(`zoomed-cluster-720-${theme}.png`);
    await page.setViewport({ width: 1440, height: 1000 });
    await scrollTop();
    await pause(200);
    await csShot(`zoomed-cluster-1440-${theme}.png`);
  }
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await zoomOut("button");

  // ClusterSet action parameters: set-level entries that need a choice open a
  // small form before the review, and the plan request carries `parameters`
  // only when the form set them.
  const openFormGroup = async () => {
    if (await page.$eval(".window-toolbar .connection-pill", (e) => e.textContent.includes("Topology production"))) return;
    await openConnectionPicker(page);
    await page.click('button[aria-label="Open topology production"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
    await openClusterTab(); // Changed: a Group connection opens Topology, so choose the Cluster tab
    await pause(300);
  };
  await openFormGroup();
  const csActionEntry = (id, label, extra = {}) => ({
    schema_version: "cluster-action-1.1", id, label, scope: "clusterset", kind: "risky", via: "mysqlsh",
    danger: true, description: label, member_key: null, member_name: null, member_uuid: null,
    cluster_name: null, enabled: true, why_not: null, fix: null, missing_privileges: [], grant_sql: null,
    privileges_unreadable: false, target: { self: true, member_name: "mf-ic-1:3306" }, ...extra,
  });
  const gate = { enabled: true, why_not: null, fix: null };
  const paramReport = JSON.parse(JSON.stringify(R["ic-8.4-clusterset-primary"]));
  paramReport.clusterset.routing_options = { stored_configuration: true, options: { target_cluster: "primary", invalidated_cluster_policy: "drop_all" } };
  // These form-specific capabilities deliberately override the real entries
  // (newer Shell and a spare), rather than leaving duplicate catalog IDs.
  paramReport.actions = paramReport.actions.filter((a) => !/^(remove_cluster|remove_cluster_keep|create_replica_cluster|set_routing_option|dissolve_clusterset)(:|$)/.test(a.id));
  paramReport.actions.push(
    csActionEntry("remove_cluster:drcluster", "Remove and dissolve the cluster drcluster…"),
    csActionEntry("remove_cluster_keep:drcluster", "Remove drcluster, keep the cluster running…"),
    csActionEntry("create_replica_cluster:spare", "Create replica cluster on Spare server…"),
    csActionEntry("set_routing_option", "Change ClusterSet routing defaults…", { danger: false, options: {
      target_cluster: { ...gate }, invalidated_cluster_policy: { ...gate }, stats_updates_frequency: { ...gate },
      use_replica_primary_as_rw: { ...gate }, read_only_targets: { ...gate },
      tags: { enabled: false, why_not: "tags needs MySQL Shell 8.1.0 or later.", fix: null },
      guideline: { enabled: false, why_not: "guideline needs MySQL Shell 9.2.0 or later.", fix: null } } }),
    csActionEntry("dissolve_clusterset", "Dissolve ClusterSet…"),
  );
  const clickSetAction = (label) => page.evaluate((sel, text) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
    .find((b) => b.textContent.trim() === text)?.click(), view, label);
  const formSelector = "dialog.clusterset-form[open]";
  const formConfirm = () => page.$eval(formSelector, (d) => {
    const b = [...d.querySelectorAll(".sheet-buttons button")].pop();
    return { text: b.textContent.replace(/\s+/g, " ").trim(), disabled: b.disabled };
  });
  const clickFormConfirm = () => page.$eval(formSelector, (d) => [...d.querySelectorAll(".sheet-buttons button")].pop().click());
  const closeReview = async () => {
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
  };
  const setFormInput = (sel, value) => page.evaluate((s, v) => {
    const input = document.querySelector(s);
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set.call(input, v);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, sel, value);
  await refreshTo(paramReport);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  const removeEntries = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) =>
    els.map((e) => e.textContent.trim()).filter((t) => /Remove.*drcluster|Remove drcluster/.test(t)));
  assert.deepEqual(removeEntries, ["Remove drcluster from the ClusterSet…"], "one remove entry per replica cluster");

  // Remove: the entry opens the chooser with the two variants, each with its
  // consequence; choosing one starts the normal review with that action id.
  let plansBeforeForm = plans.length;
  await clickSetAction("Remove drcluster from the ClusterSet…");
  await page.waitForSelector(formSelector, { visible: true });
  assert.equal(plans.length, plansBeforeForm, "the remove chooser plans nothing");
  const choices = await page.$$eval(`${formSelector} .clusterset-choice`, (els) => els.map((e) => ({
    id: e.dataset.choice, text: (e.innerText || e.textContent).replace(/\s+/g, " "),
    disabled: e.querySelector(".button").getAttribute("aria-disabled") === "true" })));
  assert.deepEqual(choices.map((c) => c.id), ["dissolve", "keep"]);
  assert.match(choices[0].text, /dissolves it into standalone instances/);
  assert.match(choices[1].text, /standalone InnoDB Cluster/);
  assert.ok(choices.every((c) => !c.disabled));
  assert.equal((await formConfirm()).disabled, true, "the review waits for a choice");
  await page.$eval(`${formSelector} .clusterset-choice[data-choice="dissolve"] .button`, (b) => b.click());
  await clickFormConfirm();
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeForm + 1, "choosing remove plans once");
  assert.equal(plans.at(-1).action, "remove_cluster:drcluster");
  assert.equal(plans.at(-1).connection.group_name, "production", "the removal review carries group consent");
  assert.ok(!("parameters" in plans.at(-1)), "removal without options sends no parameters");
  await closeReview();
  await clickSetAction("Remove drcluster from the ClusterSet…");
  await page.waitForSelector(formSelector, { visible: true });
  await page.$eval(`${formSelector} .clusterset-choice[data-choice="keep"] .button`, (b) => b.click());
  await clickFormConfirm();
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.at(-1).action, "remove_cluster_keep:drcluster", "the keep choice plans remove_cluster_keep");
  await closeReview();

  // A catalog-disabled choice stays visible and shows its reason on click.
  const keepOff = JSON.parse(JSON.stringify(paramReport));
  keepOff.actions = keepOff.actions.map((a) => a.id === "remove_cluster_keep:drcluster"
    ? { ...a, enabled: false, why_not: "removeCluster's dissolve option needs MySQL Shell 9.0.0 or later.", fix: "Install MySQL Shell 9.0.0 or later, then Refresh." }
    : a);
  await refreshTo(keepOff);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  plansBeforeForm = plans.length;
  await clickSetAction("Remove drcluster from the ClusterSet…");
  await page.waitForSelector(formSelector, { visible: true });
  const keepChoice = await page.$eval(`${formSelector} .clusterset-choice[data-choice="keep"] .button`, (b) => b.getAttribute("aria-disabled"));
  assert.equal(keepChoice, "true", "a disabled choice stays visible, disabled");
  await page.click(`${formSelector} .clusterset-choice[data-choice="keep"] .button`);
  await page.waitForFunction(() => /9\.0\.0/.test(document.querySelector("dialog.clusterset-form .why-disabled")?.textContent || ""));
  assert.equal(plans.length, plansBeforeForm, "a disabled choice plans nothing");
  await page.$eval(formSelector, (d) => [...d.querySelectorAll(".sheet-buttons button")][0].click());
  await page.waitForFunction(() => !document.querySelector("dialog.clusterset-form[open]"));

  // Create replica cluster: the target comes from the offered catalog entries
  // (never typed), the name is pre-filled and validated, and recoveryMethod is
  // a required explicit choice.
  await refreshTo(paramReport);
  await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
  await clickSetAction("Create replica cluster on Spare server…");
  await page.waitForSelector(formSelector, { visible: true });
  const targetOptions = await page.$eval(`${formSelector} select`, (s) => [...s.options].map((o) => o.textContent));
  assert.deepEqual(targetOptions, ["Spare server"], "the target is chosen from the offered saved connections");
  const suggested = await page.$eval(`${formSelector} input`, (i) => i.value);
  assert.match(suggested, /^[A-Za-z_][A-Za-z0-9_.-]{0,62}$/, "the pre-filled name follows MySQL Shell's rule");
  assert.ok(suggested.length > 0);
  assert.equal((await formConfirm()).disabled, true, "create needs an explicit recoveryMethod");
  await setFormInput(`${formSelector} input`, "1bad name");
  await page.$eval(`${formSelector} .clusterset-choice[data-choice="incremental"] .button`, (b) => b.click());
  assert.equal((await formConfirm()).disabled, true, "an invalid name holds the review back");
  await setFormInput(`${formSelector} input`, "replica-dr-2");
  assert.equal((await formConfirm()).disabled, false);
  plansBeforeForm = plans.length;
  await clickFormConfirm();
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeForm + 1);
  assert.equal(plans.at(-1).action, "create_replica_cluster:spare", "the target comes from the catalog entry");
  assert.deepEqual(plans.at(-1).parameters, { name: "replica-dr-2", recoveryMethod: "incremental" });
  await closeReview();

  // Router routing: only the options the backend accepts, pre-filled with the
  // stored values, and the plan carries option and value.
  await clickSetAction("Change ClusterSet routing defaults…");
  await page.waitForSelector(formSelector, { visible: true });
  const routing = await page.$eval(formSelector, (d) => {
    const selects = [...d.querySelectorAll("select")];
    return { options: [...selects[0].options].map((o) => o.value), option: selects[0].value, value: selects[1]?.value ?? null };
  });
  assert.deepEqual(routing.options, ["target_cluster", "invalidated_cluster_policy", "stats_updates_frequency", "use_replica_primary_as_rw", "read_only_targets"],
    "only the options the backend accepts");
  assert.equal(routing.option, "target_cluster");
  assert.equal(routing.value, "primary", "the routing form is pre-filled with the stored value");
  await page.select(`${formSelector} select`, "invalidated_cluster_policy");
  const policy = await page.$eval(formSelector, (d) => [...d.querySelectorAll("select")][1]?.value);
  assert.equal(policy, "drop_all", "the stored policy pre-fills the value");
  plansBeforeForm = plans.length;
  await clickFormConfirm();
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeForm + 1);
  assert.equal(plans.at(-1).action, "set_routing_option");
  assert.deepEqual(plans.at(-1).parameters, { option: "invalidated_cluster_policy", value: "drop_all" });
  await closeReview();

  // A set action whose form has nothing to offer (no unreachable replica to
  // invalidate) goes straight to review; the request carries no `parameters`
  // key.
  plansBeforeForm = plans.length;
  await clickSetAction("Make drcluster the primary cluster…");
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeForm + 1);
  assert.equal(plans.at(-1).action, "set_primary_cluster:drcluster");
  assert.ok(!("parameters" in plans.at(-1)), "no invalidation choice applies, so no parameters");
  await closeReview();

  // Pre-review forms belong to one connection and one catalog generation.
  // Refresh and connection changes can happen outside the sheet (Refresh all,
  // saved profile edits or another window), so dispatch the real controls.
  const refreshBehindForm = async (reply) => {
    const before = state.seen.length;
    state.queue.push(reply);
    await page.$eval(`${view} [data-action="refresh"]`, (b) => b.click());
    await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
    for (let i = 0; i < 100 && state.seen.length === before; i++) await pause(20);
    assert.equal(state.seen.length, before + 1, "the background refresh ran");
    await page.waitForSelector(formSelector, { hidden: true });
  };
  const soloId = await connectionOption(page, "Solo");
  const readOnlyId = await connectionOption(page, "Read-only");
  const nodeId = await connectionOption(page, "Node A");
  await page.keyboard.press("Escape");
  const selectBehindForm = async (id) => {
    await page.$eval(".window-toolbar .connection-pill", (b) => b.click());
    await page.waitForSelector('.window-toolbar select[aria-label="Connection"]');
    await page.select('.window-toolbar select[aria-label="Connection"]', id);
    await page.waitForSelector(formSelector, { hidden: true });
    await page.keyboard.press("Escape");
  };
  for (const kind of ["connection", "read-only", "failed read", "catalog"]) {
    await openFormGroup();
    await refreshTo(paramReport);
    plansBeforeForm = plans.length;
    await clickSetAction("Remove drcluster from the ClusterSet…");
    await page.waitForSelector(formSelector, { visible: true });
    await page.$eval(`${formSelector} .clusterset-choice[data-choice="keep"] .button`, (b) => b.click());
    assert.equal((await formConfirm()).disabled, false, "the old form could review before invalidation");
    if (kind === "connection") {
      // A different endpoint, including a stale report, closes the form.
      await selectBehindForm(nodeId);
    } else if (kind === "read-only") await selectBehindForm(readOnlyId);
    else if (kind === "failed read") await refreshBehindForm({ status: 400, body: { error: "Catalog refresh failed." } });
    else {
      const changedCatalog = structuredClone(paramReport);
      for (const action of changedCatalog.actions.filter((a) => a.id.startsWith("remove_cluster"))) action.enabled = false;
      await refreshBehindForm({ status: 200, body: changedCatalog });
    }
    assert.equal(await page.$(formSelector), null, `${kind} invalidates the parameter sheet`);
    assert.equal(await page.$("dialog.action-review[open]"), null, `${kind} cannot open a review from an invalid form`);
    assert.equal(plans.length, plansBeforeForm, `${kind} sends no stale plan`);
  }

  // A busy review cannot be bypassed by activating another pre-review action.
  await refreshTo(paramReport);
  planDelay = 600;
  plansBeforeForm = plans.length;
  await clickSetAction("Make drcluster the primary cluster…");
  await page.waitForFunction((sel) => [...document.querySelectorAll(`${sel} .review-actions > button`)].some((b) => b.textContent === "Reading…"), {}, view);
  await clickSetAction("Remove drcluster from the ClusterSet…");
  assert.equal(await page.$(formSelector), null, "a busy action cannot open a parameter sheet");
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeForm + 1, "busy action activation never starts a second plan");
  planDelay = 0;
  await closeReview();

  // Only the fixed Check call gets the read-only exception. Every set change,
  // whole-cluster change and member change retains its refusal and reason.
  await chooseConnection(page, readOnlyId);
  const checkReport = structuredClone(paramReport);
  const checkLabel = checkReport.actions.find((a) => a.id === "check_clusterset").label;
  await refreshTo(checkReport);
  const checkButtons = await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((b) => ({
    label: b.textContent.trim(), blocked: b.getAttribute("aria-disabled") === "true",
  })));
  assert.equal(checkButtons.find((b) => b.label === checkLabel).blocked, false, "Check is available on a Read-only connection");
  assert.ok(checkButtons.filter((b) => b.label !== checkLabel).every((b) => b.blocked), "every set change stays blocked on Read-only");
  plansBeforeForm = plans.length;
  await clickSetAction("Remove drcluster from the ClusterSet…");
  await page.waitForSelector(`${view} .cluster-action-why:popover-open`, { visible: true });
  assert.match(await h.text(`${view} .cluster-action-why:popover-open`), /read-only in myflames/);
  await page.keyboard.press("Escape");
  assert.equal(plans.length, plansBeforeForm, "a read-only write activation plans nothing");
  await clickSetAction(checkLabel);
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.at(-1).action, "check_clusterset");
  assert.equal(plans.at(-1).connection.read_only, true, "the Check plan retains the connection's read-only policy");
  const checkConfirm = "dialog.action-review[open] .sheet-buttons button:last-child";
  assert.deepEqual(await page.$eval(checkConfirm, (b) => ({ disabled: b.disabled, danger: b.classList.contains("danger-solid"), primary: b.classList.contains("primary") })),
    { disabled: false, danger: false, primary: true }, "Check confirms as a read even when the production policy returned danger tone");
  const sendsBeforeCheck = sends.length;
  await page.click(checkConfirm);
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")].some((b) => b.textContent.trim() === "Close"));
  assert.equal(sends.length, sendsBeforeCheck + 1);
  assert.equal(sends.at(-1).plan.action, "check_clusterset");
  assert.equal(sends.at(-1).review_token, "check-token", "the check keeps the server-issued review token");
  assert.deepEqual(sends.at(-1).plan.statements, ["print(JSON.stringify(myflamesClusterSet.status({extended: 1}), null, 2));"],
    "the read exception preserves the exact reviewed call");
  assert.equal(sends.at(-1).connection.read_only, true, "confirm preserves Read-only rather than changing connection policy");
  await closeReview();
  await openCluster("mfcluster", "button");
  assert.ok((await page.$$eval(`${view} .cluster-actions .review-actions > button`, (els) => els.map((b) => b.getAttribute("aria-disabled")))).every((value) => value === "true"),
    "whole-cluster changes remain blocked on Read-only");
  await page.click(`${view} .cluster-card[data-row-key="${secondMember.key}"]`);
  await page.waitForSelector(".view-inspector .review-actions");
  assert.ok((await page.$$eval(".view-inspector .review-actions > button", (els) => els.map((b) => b.getAttribute("aria-disabled")))).every((value) => value === "true"),
    "member changes remain blocked on Read-only");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));
  await zoomOut("button");
  await chooseConnection(page, soloId);

  // Multi-primary Group Replication without metadata: every member PRIMARY, no Routers tab.
  await refreshTo(R["gr-8.4-multi-primary"]);
  assert.deepEqual(await visible(`${view} .segmented button`), ["Overview", "Members"]);
  assert.deepEqual(await visible(`${view} .cluster-members .cluster-role`), ["Primary", "Primary", "Primary"]);
  assert.match((await visible(`${view} .summary-line`))[0], /MySQL Group Replication · 3 of 3 members ONLINE · multi-primary/);
  // An enabled cluster-wide action plans from the overview band, for the group.
  const plansBeforeMode = plans.length;
  await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
    .find((b) => b.textContent.trim() === "Switch to single-primary…").click(), view);
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  assert.equal(plans.length, plansBeforeMode + 1, "the enabled overview action plans");
  assert.deepEqual({ action: plans.at(-1).action, member: plans.at(-1).member_key },
    { action: "switch_to_single_primary", member: null }, "an overview action plans for the group, not a member");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));

  // MariaDB Galera: only this node is judged; the others are listed without a verdict.
  await refreshTo(R["galera-11.8-healthy"]);
  assert.match((await visible(`${view} .summary-line`))[0], /MariaDB Galera Cluster mf_galera · Primary component · 3 nodes · this node Synced/);
  const galera = await page.$$eval(`${view} .cluster-members .cluster-card`, (els) => els.map((e) => ({
    local: e.classList.contains("is-local"), state: e.querySelector(".cluster-mark")?.textContent,
    flow: e.querySelector(".cluster-flow")?.textContent || null,
    useBtn: e.parentElement.querySelector(".cluster-use-node")?.textContent || null,
    meta: [...e.querySelectorAll(".cluster-meta")].map((m) => m.textContent) })));
  assert.deepEqual(galera.map((c) => c.state).sort(), ["In the component · not read here", "In the component · not read here", "Synced"]);
  assert.ok(galera.filter((c) => !c.local).every((c) => c.flow === null), "non-local Galera cards do not repeat the 3-line explanation");
  assert.deepEqual(galera.filter((c) => c.useBtn).map((c) => c.useBtn), ["Use cluster-galera-2"]);
  const galeraNotes = await h.notes();
  assert.match(galeraNotes, /Each other node's state and queues are read on that node; connect to it to inspect\./);
  assert.ok(galera.find((c) => c.local).meta.some((m) => /^MariaDB 11\.8\.9/.test(m)), JSON.stringify(galera));
  // Port 0: the host alone (a note explains it); another node's version is not visible, so none is shown.
  assert.ok(galera.every((c) => c.meta.some((m) => /^192\.168\.80\.\d+$/.test(m))), JSON.stringify(galera));
  assert.ok(galera.filter((c) => !c.local).every((c) => !c.meta.includes("MariaDB")), "no bare product name");
  assert.deepEqual(await visible(`${view} .tile-label`), ["Component", "Nodes", "This node", "Flow control paused"]);
  assert.match(await h.text(`${view} .tile-item:nth-child(2)`), /3 in component.*1 inspected here/);
  assert.match(await h.text(`${view} .cluster-bus-label`), /^Primary component · 3 nodes · tolerates 1 failure$/);
  await shot("cluster-galera-topology.png");
  // Galera says Node, not Member.
  assert.deepEqual(await visible(`${view} .segmented button`), ["Overview", "Nodes"]);
  await tab("Nodes");
  const galeraCols = await visible(`${view} thead th`);
  assert.ok(galeraCols[0].startsWith("Node"), galeraCols.join());
  for (const col of ["Receive queue", "Send queue", "Flow control paused", "Cert failures"]) assert.ok(galeraCols.some((c) => c.startsWith(col)), `${col} in ${galeraCols}`);
  // The table fits at 1440 px: nothing under the Columns button, no cut address.
  const fit = await page.$eval(`${view} .data-table-wrap`, (w) => ({ client: w.clientWidth, scroll: w.scrollWidth,
    cut: [...w.querySelectorAll("td")].filter((td) => td.scrollWidth > td.clientWidth + 1).map((td) => td.textContent) }));
  assert.ok(fit.scroll <= fit.client, JSON.stringify(fit));
  assert.deepEqual(fit.cut, []);
  // A node action that must run on that node opens its message on click: the
  // reason and fix, with the saved connection for that node's address (Use
  // cluster-galera-2), which switches the connection.
  const galera2 = R["galera-11.8-healthy"].members.find((m) => m.name === "galera-2");
  await h.select(`${view} tr[data-row-key="${galera2.key}"]`);
  const nodeInspector = await h.inspector();
  assert.match(nodeInspector, /Desync runs on the node it changes, galera-2; this connection is to galera-1\./);
  assert.match(nodeInspector, /Connect to galera-2 to desync it\./);
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Desync this node…").click());
  await page.waitForSelector(".view-inspector .cluster-action-why:popover-open .cluster-use-node", { visible: true });
  const useFix = await page.$$eval(".view-inspector .cluster-action-why:popover-open .cluster-use-node", (els) => els.map((e) => e.textContent));
  assert.deepEqual(useFix, ["Use cluster-galera-2"], `the message carries the saved connection: ${useFix}`);
  await page.click(".view-inspector .cluster-action-why:popover-open .cluster-use-node");
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("cluster-galera-2"));
  await page.waitForFunction(() => !document.querySelector(".view-inspector .cluster-action-why:popover-open"));
  assert.equal(await page.$(".view-inspector .cluster-action-why:popover-open"), null, "the message does not carry over to another connection");
  await backToList();
  await tab("Overview");
  await refreshTo(R["galera-11.8-donor"]);
  const donor = await page.$$eval(`${view} .cluster-card.is-local`, (els) => els.map((e) => ({ state: e.querySelector(".cluster-mark").textContent,
    watch: e.classList.contains("tone-watch"), flow: e.querySelector(".cluster-flow").textContent })));
  assert.deepEqual(donor, [{ state: "Donor/Desynced", watch: true, flow: "Receive queue 0 · send 0 · flow control paused 0%" }]);
  // The finding names the measured cause.
  await page.click(`${view} .cluster-findings li .cluster-finding-toggle`);
  assert.match(await h.text(`${view} .cluster-findings li .cluster-finding-text`), /^wsrep_desync is ON/);
  await refreshTo(R["galera-11.8-two-of-three"]);
  assert.match(await h.text(`${view} .cluster-bus-label`), /Primary component · 2 of 3 nodes/);
  assert.ok((await visible(`${view} .cluster-findings li`)).some((f) => /Fewer nodes than configured/.test(f)));
  await refreshTo(R["galera-11.8-non-primary"]);
  assert.ok(await page.$(`${view} .cluster-bus.is-broken`));
  assert.match(await h.text(`${view} .cluster-bus-label`), /non-Primary component · 1 of 3 nodes/);
  // A partial seed list: the size alone, never "3 of 1".
  await refreshTo(R["galera-11.8-partial-seeds"]);
  assert.match(await h.text(`${view} .cluster-bus-label`), /^Primary component · 3 nodes ·/);
  assert.doesNotMatch((await visible(`${view} .summary-line`))[0], / of 1/);
  // Two nodes: one more failure stops the cluster.
  await refreshTo(R["galera-11.8-two-nodes"]);
  assert.match((await visible(`${view} .cluster-findings li`)).join(" | "), /Cannot survive another failure/);
  // wsrep_on OFF on a joined node: still a cluster, a problem.
  await refreshTo(R["galera-11.8-wsrep-off"]);
  assert.match((await visible(`${view} .summary-line`))[0], /^Problem/);
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");
  // Galera on MySQL that is not Percona XtraDB Cluster.
  await refreshTo(R["galera-mysql-8.4-healthy"]);
  assert.match((await visible(`${view} .summary-line`))[0], /Galera Cluster for MySQL mf_pxc/);

  // Percona XtraDB Cluster: every node's state comes from pxc_cluster_view.
  await refreshTo(R["pxc-8.4-healthy"]);
  assert.deepEqual(await visible(`${view} .cluster-members .cluster-mark`), ["Synced", "Synced", "Synced"]);
  // PXC in the place (the summary names the product); the full name on hover.
  assert.ok((await visible(`${view} .cluster-members .cluster-meta`)).some((m) => /^PXC 8\.4\.11/.test(m)));
  await refreshTo(R["pxc-8.4-member-donor"]);
  // One word for one state on every surface: the card, the finding title.
  assert.ok((await visible(`${view} .cluster-card.tone-watch .cluster-mark`)).includes("Donor/Desynced"));
  assert.match((await visible(`${view} .cluster-findings li .cluster-finding-title`))[0], /is Donor\/Desynced$/);
  await tab("Nodes");
  const pxcFit = await page.$eval(`${view} .data-table-wrap`, (w) => ({ client: w.clientWidth, scroll: w.scrollWidth }));
  // Topology is a flush pane, as the Cluster place was: the Nodes table fits at 1440.
  assert.ok(pxcFit.scroll <= pxcFit.client, `the PXC Nodes table fits at 1440: ${JSON.stringify(pxcFit)}`);
  await tab("Overview");
  // A node down: the configured entry that is not in the component is named and drawn apart.
  await refreshTo(R["pxc-8.4-two-of-three"]);
  assert.deepEqual(await visible(`${view} .cluster-card.is-placeholder .cluster-name`), ["mf-pxc-2"]);
  await refreshTo(R["pxc-8.4-donor"]);
  assert.deepEqual(await visible(`${view} .cluster-card.is-local .cluster-mark`), ["Donor/Desynced"]);
  await shot("cluster-pxc-topology.png");

  // An account that cannot read: one sentence, backend grant_sql in Commands, no muted sidebar.
  await refreshTo(R["gr-8.4-denied"]);
  const deniedGate = await h.text(`${view} .gate`);
  assert.match(deniedGate, /cannot read performance_schema\.replication_group_members/);
  assert.doesNotMatch(deniedGate, /\bGRANT\b/i, "deniedText never builds a GRANT inside .gate");
  assert.equal(await page.$(`${view} .gate code`), null, "no browser-built GRANT code element in .gate");
  assert.equal(await page.$eval(`${view} .cluster-denied-grant .ops-pre code`, (e) => e.textContent),
    R["gr-8.4-denied"].grant_sql, "backend grant_sql renders in Commands block");
  assert.ok(await page.$(`${view} .cluster-denied-grant button[aria-label="Copy: Grant to read cluster status"]`),
    "Commands block carries its Copy button");
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");

  // S-F4 abuse cases: hostile user/host text in report.message never produces a GRANT
  // when backend grant_sql is null or absent (nor does a plain message without grant_sql).
  const deniedLead = "This account cannot read performance_schema.replication_group_members (it needs SELECT on performance_schema): ";
  for (const [label, user, host, grantSql] of [
    ["ctrl-a", "\u0001\\! touch /tmp/x #", "%", null],
    ["egrave", "\u00c8".repeat(7) + "\\! touch /tmp/x #", "%", null],
    ["esc-host", "app", "h\u001b[201~", null],
    ["benign-msg-omitted-grant", "app", "%", undefined],
  ]) {
    const abused = structuredClone(R["gr-8.4-denied"]);
    abused.message = `${deniedLead}ERROR 1142 (42000) at line 1: SELECT command denied to user '${user}'@'${host}' for table 'replication_group_members'`;
    if (grantSql === undefined) delete abused.grant_sql;
    else abused.grant_sql = grantSql;
    await refreshTo(abused);
    const body = await page.$eval(view, (e) => ({
      gate: e.querySelector(".gate")?.textContent || "",
      gateCode: !!e.querySelector(".gate code"),
      grantBlock: !!e.querySelector(".cluster-denied-grant, .ops-commands"),
      all: e.textContent || "",
    }));
    assert.match(body.gate, /cannot read performance_schema\.replication_group_members/, `${label}: keeps reason`);
    assert.equal(body.gateCode, false, `${label}: no <code> inside .gate`);
    assert.equal(body.grantBlock, false, `${label}: no Commands block without backend grant_sql`);
    assert.doesNotMatch(body.all, /\bGRANT\b/i, `${label}: no GRANT text shown`);
  }

  // Not part of a cluster: a calm state naming the three kinds, and a muted
  // sidebar item that stays focusable and opens the place.
  await refreshTo(R["mysql-8.4-standalone"]);
  assert.equal(await h.text(`${view} .view-empty h3`), "Not part of a cluster");
  const calm = await h.text(`${view} .view-empty p`);
  assert.match(calm, /MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster and MySQL InnoDB Cluster/);
  assert.match(calm, /^This server has no Galera provider, and Group Replication is not installed or not running\./);
  assert.equal(await page.$(`${view} .gate`), null, "not a warning");
  assert.equal(await page.$$eval(`${view} .segmented`, (els) => els.length), 0, "no sections without a cluster");
  // Changed: Topology is never muted. The cluster view says "Not part of a cluster" itself
  // (above), and the sidebar item stays a normal, focusable item with no disabled look.
  const muted = await page.$eval(nav, (b) => ({ muted: b.dataset.muted || "", title: b.title, disabled: b.disabled, tab: b.tabIndex }));
  assert.equal(muted.muted, "", "Topology is never muted");
  assert.notEqual(muted.title, "This connection is not part of a cluster");
  assert.equal(muted.disabled, false);
  assert.equal(muted.tab, 0);
  await shot("cluster-not-a-cluster.png");
  // Away from the place, Tab reaches the item and Enter opens Topology.
  await page.click('.main-nav button[data-place="home"]');
  await pause(300);
  const look = await page.$eval(nav, (b) => {
    const probe = document.createElement("span");
    probe.style.color = "var(--ink-faint)";
    document.body.append(probe);
    const faint = getComputedStyle(probe).color;
    probe.remove();
    return { color: getComputedStyle(b).color, faint };
  });
  assert.notEqual(look.color, look.faint, "Topology never takes the muted text color");
  await page.focus(nav);
  await page.keyboard.press("Enter");
  await page.waitForSelector(`${nav}.active`);
  await page.waitForFunction((sel) => !!document.querySelector(`${sel} .view-empty`)?.offsetParent, {}, view);
  await refreshTo(R["mariadb-11.8-standalone"]);
  assert.match(await h.text(`${view} .view-empty p`), /wsrep_on is OFF/);

  // Connection binding: on another connection the report is greyed until
  // Refresh, and the sidebar no longer claims anything about it.
  await refreshTo(R["galera-11.8-healthy"]);
  const before = state.seen.length;
  const nodeA = await connectionOption(page, "Node A");
  await chooseConnection(page, nodeA);
  await page.waitForFunction((sel) => [...document.querySelectorAll(sel)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  assert.match(await h.text(`${view} .other-connection`), /From .*refresh to load this server/);
  // Another connection's report never marks a member "This connection".
  const stale = await page.evaluate((sel) => ({
    text: document.querySelector(sel).textContent,
    labels: [...document.querySelectorAll(`${sel} [aria-label]`)].map((e) => e.getAttribute("aria-label")).join(" | "),
    chips: [...document.querySelectorAll(`${sel} .cluster-local`)].map((e) => e.textContent) }), view);
  assert.doesNotMatch(stale.text, /This connection/);
  assert.doesNotMatch(stale.labels, /this connection/i);
  assert.deepEqual(stale.chips, ["Read here"]);
  assert.equal(await page.$(`${nav} .status-dot`), null, "no marker from another connection");
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");
  // Another connection's report offers no change: one blocked line under the
  // group, and a click opens the message leading with that line.
  const galeraLocal = R["galera-11.8-healthy"].members.find((m) => m.local);
  await page.click(`${view} .cluster-card[data-row-key="${galeraLocal.key}"]`);
  await page.waitForSelector(".view-inspector .review-actions button");
  assert.equal(await page.$eval(".view-inspector .review-actions button", (b) => b.getAttribute("aria-disabled")), "true");
  const plansBefore = plans.length;
  await page.click(".view-inspector .review-actions button");
  await page.waitForFunction((sel) => !!document.querySelector(sel)?.textContent.includes("This report was read on"), {},
    ".view-inspector .cluster-action-why:popover-open");
  const blockedMsg = await page.$eval(".view-inspector .cluster-action-why:popover-open", (e) => e.textContent);
  assert.match(blockedMsg, /^This report was read on/, `the blocked line leads the message: ${blockedMsg}`);
  assert.equal(plans.length, plansBefore, "nothing is planned on another connection's report");
  await page.click(".view-inspector .review-actions button");
  await page.waitForFunction(() => !document.querySelector(".view-inspector .cluster-action-why:popover-open"));
  await backToList();
  await page.keyboard.press("Escape");
  await pause(300);
  assert.equal(state.seen.length, before, "switching while on screen keeps the old report until Refresh");
  await refreshTo(R["mysql-8.4-standalone"]);
  assert.equal(state.seen.at(-1).connection.host, "node-a.test");
  // Changed: Topology is never muted (the view above says "Not part of a cluster").
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");
  // Another connection: the Topology item is normal (not read yet).
  const solo = await connectionOption(page, "Solo");
  await chooseConnection(page, solo);
  await pause(300);
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "", "unknown for a connection not read yet");
  // Leaving and coming back on screen with another connection's report reads once.
  await page.click('.main-nav button[data-place="home"]');
  await pause(300);
  const reads = state.seen.length;
  await answer(R["pxc-8.4-healthy"]);
  await openClusterTab();
  await page.waitForFunction((sel) => /Percona XtraDB Cluster/.test(document.querySelector(`${sel} .summary-line`)?.textContent || ""), {}, view);
  assert.equal(state.seen.length, reads + 1, "opening with a report from another connection reads once");
  assert.equal(state.seen.at(-1).connection.host, "solo.test");

  // Until now the Cluster place read nothing but /api/live/cluster (the review
  // above planned and sent one change, whose progress it followed).
  // A connection chosen in the picker checks its readiness (connection
  // readiness contract): that check is not a view read.
  assert.deepEqual(state.other.filter((o) => o.path.startsWith("/api/live/") && !o.path.startsWith("/api/live/cluster/")
    && o.path !== "/api/live/action/progress" && o.path !== "/api/live/readiness" && o.path !== "/api/live/topology").map((o) => o.path), [], "no other view read");
  // Server's Refresh all reads the cluster once, and the place shows that answer.
  await answer(R["mysql-8.4-standalone"]);
  const beforeAll = state.seen.length;
  await h.server();
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""), { timeout: 20000 });
  assert.equal(state.seen.length, beforeAll + 1, "Refresh all sends one cluster read");
  // Changed: Topology is never muted; the cluster view shows "Not part of a cluster" instead (below).
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "", "Topology is never muted");
  await openClusterTab();
  await page.waitForFunction((sel) => !!document.querySelector(`${sel} .view-empty`)?.offsetParent, {}, view);
  await pause(300);
  assert.equal(state.seen.length, beforeAll + 1, "opening Cluster after Refresh all reads nothing more");

  // Back joins a read of the restored member already on its way. Refresh all
  // starts on the topology's active member and its reply is held; a routed
  // zoom then reads the other member, a newer cluster read, so Refresh all's
  // own answer is dropped as older (Server.tsx). Back to the active member
  // waits on that same request (sharedRead: no second one is sent) with one
  // loading line, and shows its answer as this connection's report.
  {
    await answer(R["ic-8.4-clusterset-primary"]);
    await openConnectionPicker(page);
    await page.click('button[aria-label="Open topology production"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
    await openClusterTab();
    await showsLocal("mfcluster");
    const allStart = state.seen.length;
    const finishAll = holdZoomRead(R["ic-8.4-clusterset-primary"]);
    await h.server();
    await page.evaluate(() => window.scrollTo(0, 0));
    await openRefreshMenu(page);
    await page.click(".server-place [data-action=refresh-all]");
    for (let i = 0; i < 250 && state.seen.length === allStart; i++) await pause(20);
    assert.deepEqual(readsSince(allStart), ["production/local"], "Refresh all reads the Cluster tab's member, and its reply is held");
    await openClusterTab();
    await showsLocal("mfcluster");
    const zoomStart = state.seen.length;
    state.queue.push({ status: 200, body: routedDr });
    await openCluster("drcluster", "button");
    await waitForZoomRead("drcluster");
    assert.deepEqual(readsSince(zoomStart), ["production/remote"], "the zoom's read of the other member completes");
    const backStart = state.seen.length;
    await backKey();
    await page.waitForFunction(() => !document.querySelector(".nav-member-note")?.textContent.includes("DR member"));
    await pause(400);
    const lines = await loadingLines();
    assert.deepEqual(readsSince(backStart), [], "Back sends no second request while Refresh all's is on its way");
    finishAll();
    let shown = null;
    for (let i = 0; i < 100; i++) {
      shown = { local: await localCluster(), greyed: await greyed() };
      if (shown.local[0] === "mfcluster" && !shown.greyed) break;
      await pause(30);
    }
    assert.deepEqual(shown, { local: ["mfcluster"], greyed: false }, "Back shows the restored member's report from the joined read");
    assert.ok(lines.length === 1 && lines[0].startsWith("Reading the cluster…"), `one loading line while it waited: ${lines}`);
    await showsLocal("mfcluster");
    assert.deepEqual(readsSince(backStart), [], "the restored member was read by the one request in flight");
    await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop"), { timeout: 20000 });
    // Back to the single server for the rest of the suite.
    await answer(R["mysql-8.4-standalone"]);
    const soloStart = state.seen.length;
    await chooseConnection(page, await connectionOption(page, "Solo"));
    for (let i = 0; i < 100 && state.seen.length === soloStart; i++) await pause(20);
    await page.waitForFunction((sel) => { const v = [...document.querySelectorAll(sel)].find((e) => e.getClientRects().length > 0);
      return !!v && !v.querySelector(".spinner") && !!v.querySelector(".view-empty"); }, {}, view);
    assert.equal(state.seen.at(-1).connection.host, "solo.test");
  }

  // ProxySQL Admin connection: calm Not part of a cluster state with Open ProxySQL action and muted sidebar item.
  const proxyAdminReport = {
    ...R["mysql-8.4-standalone"],
    server_product: "ProxySQL Admin",
    server_version: "3.0.11",
    message: "Not part of a cluster: this connection is a ProxySQL Admin interface.",
  };
  await refreshTo(proxyAdminReport);
  assert.equal(await h.text(`${view} .view-empty h3`), "Not part of a cluster");
  assert.equal(await h.text(`${view} .view-empty p`), "This connection is a ProxySQL Admin interface.");
  assert.equal(await h.text(`${view} .view-empty button.primary`), "Open ProxySQL");
  // Changed: never muted; the view's own state carries the message.
  assert.equal(await page.$eval(nav, (b) => b.dataset.muted || ""), "");
  await page.click(`${view} .view-empty button.primary`);
  await page.waitForSelector('.main-nav button[data-place="proxysql"].active');
  await openClusterTab();
  await page.waitForSelector(`${nav}.active`);

  // A failed read keeps the last report greyed with its age, a short reason
  // (no client dump), and no "This connection".
  await refreshTo(R["galera-11.8-healthy"]);
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:34102' (61)" } };
  await h.refresh();
  await page.waitForFunction((sel) => document.querySelector(`${sel} .view-status .error`), {}, view);
  const failedRead = await page.evaluate((sel) => ({
    error: document.querySelector(`${sel} .view-status .error`).textContent,
    stale: document.querySelector(sel).classList.contains("is-stale"),
    note: document.querySelector(`${sel} .cluster-stale`)?.textContent || "",
    chips: [...document.querySelectorAll(`${sel} .cluster-local`)].map((e) => e.textContent) }), view);
  assert.match(failedRead.error, /^Could not connect to 127\.0\.0\.1:34102/);
  assert.doesNotMatch(failedRead.error, /mysql client exited|ERROR 2003/);
  assert.equal(failedRead.stale, true);
  assert.match(failedRead.note, /^Last read .*the read since failed/);
  assert.deepEqual(failedRead.chips, ["Read here"]);
  // Refresh all shares that state: a successful read through it ends the
  // stale state, and a failed one starts it.
  async function refreshAll(body, status = 200) {
    state.fallback = { status, body };
    await h.server();
    await page.evaluate(() => window.scrollTo(0, 0));
    await openRefreshMenu(page);
    await page.click(".server-place [data-action=refresh-all]");
    await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""), { timeout: 20000 });
    await openClusterTab();
    await page.waitForFunction((sel) => !!document.querySelector(`${sel} .summary-line`)?.offsetParent, {}, view);
    await pause(200);
    return page.evaluate((sel) => ({ stale: document.querySelector(sel).classList.contains("is-stale"),
      chips: [...document.querySelectorAll(`${sel} .cluster-local`)].map((e) => e.textContent),
      error: document.querySelector(`${sel} .view-status .error`)?.textContent || "" }), view);
  }
  assert.deepEqual(await refreshAll(R["galera-11.8-healthy"]), { stale: false, chips: ["This connection"], error: "" });
  const afterAllFailed = await refreshAll({ error: "mysql client exited 1: ERROR 2013 (HY000): Lost connection to MySQL server at 'reading initial communication packet'" }, 400);
  assert.equal(afterAllFailed.stale, true);
  assert.deepEqual(afterAllFailed.chips, ["Read here"]);
  assert.match(afterAllFailed.error, /^Lost the connection to the server while reading/);

  // A failed read on a different connection drops the stale other-connection
  // report, and ERROR 1045 without Access denied shows the server's own line.
  await chooseConnection(page, await connectionOption(page, "Node A"));
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 1045 (28000): near \"@@hostname\": syntax error" } };
  await h.refresh();
  await page.waitForFunction((sel) => document.querySelector(`${sel} .view-status .error`), {}, view);
  assert.equal(await page.$(`${view} .other-connection`), null, "stale report from another connection dropped on failed read");
  assert.equal(await page.$(`${view} .cluster-topology`), null);
  assert.match(await h.text(`${view} .view-status .error`), /near "@@hostname": syntax error/);
  assert.doesNotMatch(await h.text(`${view} .view-status .error`), /user name or password/);
  await chooseConnection(page, await connectionOption(page, "Solo"));

  // Details never carry over to another connection's report, even for the
  // same finding.
  await refreshTo(R["ic-8.4-degraded"]);
  await toggleFinding(/^Cannot survive another failure/);
  assert.equal((await findingStates()).find((f) => /^Cannot survive/.test(f.title)).expanded, "true");
  await chooseConnection(page, await connectionOption(page, "Node A"));
  await page.waitForFunction((sel) => [...document.querySelectorAll(sel)].some((e) => e.offsetParent && e.hasAttribute("data-other-connection")), {}, view);
  await refreshTo(R["ic-8.4-degraded"]);
  assert.equal(state.seen.at(-1).connection.host, "node-a.test");
  assert.deepEqual((await findingStates()).filter((f) => f.expanded === "true"), [], "a new connection starts with every finding closed");

  // A read-only connection keeps a client block even when eligibility changes.
  // A slot-only disabled reason has the same sentence as an enabled-but-blocked
  // action, so the enabled transition must close it independently of text.
  await chooseConnection(page, await connectionOption(page, "Read-only"));
  const blockedReport = structuredClone(R["ic-8.4-healthy"]);
  // This case exercises a uniformly blocked group of writes. The complete
  // catalog's read-only Check exception is covered on the set map above.
  blockedReport.actions = blockedReport.actions.filter((a) => a.id !== "check_clusterset");
  Object.assign(blockedReport.actions[2], {
    enabled: false, why_not: null, fix: null, privileges_unreadable: true,
  });
  await refreshTo(blockedReport);
  await page.click(thirdWhyButton);
  await page.waitForFunction((sel) => document.querySelector(sel)?.textContent.includes("Privileges could not be read"), {}, openWhy);
  const blockedReason = "This connection is read-only in myflames, so changes are refused.";
  assert.equal(await page.$eval(openWhy, (e) => e.querySelector("p")?.textContent), blockedReason,
    "the client block is the message's first sentence");
  assert.equal(await page.$eval(thirdWhyButton, (b) => b.title), blockedReason, "a blocked action's hover text is the client block");
  assert.equal(await page.$$eval(`${view} .cluster-actions .review-actions > .hint`, (els) => els.length), 1,
    "the group keeps one visible blocked line");
  const newlyEnabled = structuredClone(blockedReport);
  Object.assign(newlyEnabled.actions[2], { enabled: true, privileges_unreadable: false });
  await refreshTo(newlyEnabled, { preservePopover: true });
  assert.equal(await page.$(openWhy), null, "an enabled transition closes the message even when the blocked sentence is unchanged");
  await page.click(thirdWhyButton);
  await page.waitForFunction((sel, text) => document.querySelector(sel)?.textContent === text, {}, openWhy, blockedReason);
  await pause(100);
  assert.ok(await page.$(openWhy), "an already enabled but blocked action can still explain the client block");
  await refreshTo(blockedReport, { preservePopover: true });
  assert.ok(await page.$(openWhy), "the unchanged blocked message may stay open when the catalog disables the action");
  await refreshTo(newlyEnabled, { preservePopover: true });
  assert.equal(await page.$(openWhy), null, "a later enabled transition also closes a message first opened while enabled and blocked");
  await chooseConnection(page, await connectionOption(page, "Node A"));

  // The app's 720 px minimum window: no page scroll sideways; the cards wrap
  // inside the frame; the sections stay reachable; the first tab's content
  // starts above the fold.
  await refreshTo(R["ic-8.4-degraded"]);
  await page.setViewport({ width: 720, height: 520 });
  await pause(400);
  const narrow = await page.evaluate((sel) => ({
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    tabs: [...document.querySelectorAll(`${sel} .segmented button`)].filter((b) => b.offsetParent).length,
    frame: (() => { const f = document.querySelector(`${sel} .cluster-topology`); return f ? f.scrollWidth - f.clientWidth : null; })(),
    top: document.querySelector(`${sel} .cluster-topology`).getBoundingClientRect().top,
    fold: document.querySelector(".window-statusbar").getBoundingClientRect().top,
  }), view);
  assert.ok(narrow.overflow <= 0, `horizontal page scroll at 720 px: ${narrow.overflow}`);
  assert.equal(narrow.tabs, 3);
  assert.equal(narrow.frame, 0, "the cards wrap instead of running off the right edge");
  assert.ok(narrow.top < narrow.fold - 24, `the topology starts above the fold: ${JSON.stringify(narrow)}`);
  // L3-U3: the summary tiles wrap to two short rows instead of clipping a
  // tile mid-word ("This node S") in a sideways scrolling strip.
  const tiles720 = await page.evaluate((sel) => {
    const grid = document.querySelector(`${sel} .cluster-tiles .tile-grid`);
    if (!grid) return null;
    const g = grid.getBoundingClientRect();
    return {
      scroll: grid.scrollWidth - grid.clientWidth,
      items: [...grid.querySelectorAll(".tile-item")].map((t) => {
        const r = t.getBoundingClientRect();
        return { label: t.querySelector(".tile-label")?.textContent, left: Math.round(r.left - g.left), right: Math.round(r.right - g.right) };
      }),
      valueClip: [...grid.querySelectorAll(".tile-value")].map((v) => v.scrollWidth - v.clientWidth),
    };
  }, view);
  assert.ok(tiles720, "the tiles render at 720 px");
  assert.ok(tiles720.scroll <= 1, `the tile grid does not scroll sideways at 720 px: ${tiles720.scroll}`);
  assert.ok(tiles720.items.every((i) => i.left >= -1 && i.right <= 1), `every tile is fully inside the grid at 720 px: ${JSON.stringify(tiles720.items)}`);
  assert.ok(tiles720.valueClip.every((c) => c <= 1), `no tile value clips at 720 px: ${tiles720.valueClip}`);
  // The action band wraps at 720x520, and a disabled action's open message
  // never covers the fixed status bar or a sticky toolbar (W6), in both real
  // appearances selected through the app's preference flow (W8, W9).
  const narrowBg = {};
  const narrowWhySel = `${view} .cluster-actions .cluster-action-why:popover-open`;
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    await page.evaluate((sel) => document.querySelector(`${sel} .cluster-actions`)?.scrollIntoView({ block: "end" }), view);
    await pause(150);
    await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
      .find((b) => b.getAttribute("aria-disabled") === "true").click(), view);
    await page.waitForFunction((sel) => {
      const open = document.querySelector(sel);
      return !!open && open.getClientRects().length > 0 && (open.textContent || "").length > 0;
    }, {}, narrowWhySel);
    await pause(150);
    const wrap = await page.evaluate((sel) => ({
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      band: document.querySelector(`${sel} .cluster-actions`) ? 1 : 0,
    }), view);
    assert.equal(wrap.band, 1, "the overview action band is present at 720 px");
    assert.ok(wrap.overflow <= 0, `horizontal page scroll at 720 px (${theme}): ${wrap.overflow}`);
    await assertNoChromeOverlap(narrowWhySel, `Cluster 720x520 bottom (${theme})`);
    const colors = await assertThemeColors(theme, narrowWhySel, `Cluster 720x520 (${theme})`);
    narrowBg[theme] = colors.msgBg;
    await shot(`cluster-720-${theme}.png`);
    await shot(`cluster-why-720-${theme}.png`);
    // Also verify no overlap when the anchor sits near the top sticky toolbar.
    await page.evaluate((sel) => document.querySelector(`${sel} .cluster-actions`)?.scrollIntoView({ block: "start" }), view);
    await pause(150);
    await assertNoChromeOverlap(narrowWhySel, `Cluster 720x520 top (${theme})`);
    await page.keyboard.press("Escape");
    await page.waitForFunction((sel) => !document.querySelector(sel), {}, narrowWhySel);
  }
  assert.notEqual(narrowBg.light, narrowBg.dark, `720 px message background differs between light and dark: ${JSON.stringify(narrowBg)}`);
  await setTheme("system");
  await pause(150);
  await shot("cluster-720.png");
  await tab("Members");
  await pause(200);
  assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0);
  const tableTop = await page.evaluate((sel) => ({ top: document.querySelector(`${sel} .data-table-wrap`).getBoundingClientRect().top,
    fold: document.querySelector(".window-statusbar").getBoundingClientRect().top }), view);
  assert.ok(tableTop.top < tableTop.fold - 24, `the members table starts above the fold: ${JSON.stringify(tableTop)}`);
  await page.setViewport({ width: 1440, height: 1000 });
  await h.narrow("cluster-390.png", { place: ".cluster-place" });

  // Multi-tier upstream tiers in ClusterTopology: ProxySQL -> Readyset -> InnoDB Cluster.
  await page.setViewport({ width: 1440, height: 1000 });
  const multiTierCluster = {
    ...R["ic-8.4-healthy"],
    topology_tiers: {
      proxysql: [
        {
          key: "proxysql:127.0.0.1:6032",
          label: "ProxySQL Admin",
          address: "127.0.0.1:6032",
          version: "3.0.11",
          routes_to_readyset: true,
          querypilot_rule_count: 2,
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
          cache_count: 7,
          profile_id: null,
          profile_name: "Readyset Cache",
          verified: true,
          evidence: "upstream_servers",
        },
      ],
      live_readyset_connections: 3,
      readyset_heartbeat_schema: true,
      notes: [],
    },
  };
  await refreshTo(multiTierCluster);
  await tab("Overview");
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  const clusterTierText = await h.text(`${view} .upstream-tiers`);
  assert.match(clusterTierText, /ProxySQL routing tier/);
  assert.match(clusterTierText, /2 QueryPilot rules/);
  assert.match(clusterTierText, /Readyset cache tier/);
  assert.match(clusterTierText, /7 caches/);
  // Lane rs1-B: ProxySQL reports no own health here, so its card reads Not
  // read and its link (the first) stays unread. The reported Replication
  // "Running" runs the Readyset -> database link with an active stem.
  assert.match(clusterTierText, /Not read/);
  const clusterTierLinks = await page.$$eval(`${view} .upstream-tiers .tier-link`, (els) => els.map((e) => e.className));
  assert.match(clusterTierLinks[0] || "", /is-unread/, "the ProxySQL link stays unread without a reported running state");
  assert.match(
    clusterTierLinks[clusterTierLinks.length - 1] || "",
    /is-running/,
    "a reported Running replication runs the Readyset tier link",
  );
  assert.ok(await page.$(`${view} .upstream-tiers .cluster-stem.is-active`), "a reported Running replication activates the Readyset stem");
  // Lane F9: on the shared tier topology the dot travel follows the shorter
  // stems, so the dot never travels into a tier card.
  const tierStemDots = await page.$$eval(`${view} .upstream-tiers .cluster-stem.is-active`, (stems) => {
    const probe = document.body.appendChild(document.createElement("div"));
    const rows = stems.map((stem) => {
      const travel = getComputedStyle(stem).getPropertyValue("--stem-dot-travel").trim() || "18px";
      probe.style.cssText = `position:absolute;visibility:hidden;transform:translateY(${travel})`;
      const t = getComputedStyle(probe).transform;
      const ty = t === "none" ? 0 : parseFloat(t.slice(7, -1).split(",").pop());
      return {
        cls: String(stem.className),
        height: stem.getBoundingClientRect().height,
        dot: parseFloat(getComputedStyle(stem, "::after").height),
        travel: ty,
      };
    });
    probe.remove();
    return rows;
  });
  for (const dot of tierStemDots) {
    assert.ok(Number.isFinite(dot.travel) && dot.travel >= 0, `tier stem dot travel resolves: ${JSON.stringify(dot)}`);
    assert.ok(dot.dot <= 6 && dot.travel + dot.dot <= dot.height + 0.5, `motion dot stays on the tier stem: ${JSON.stringify(dot)}`);
  }
  assert.match(clusterTierText, /CDC binlog stream & query fallback/, "a running link carries the CDC label");
  // S8: server-reported versions inside the compound role labels sit in <bdi>.
  const roleBdis = await page.$$eval(`${view} .upstream-tiers .cluster-role bdi`, (els) => els.map((e) => e.textContent));
  assert.deepEqual(roleBdis, ["3.0.11", "stable-250605"], "server versions in role labels are bidi-isolated");
  assert.equal(await page.$(`${view} .upstream-tiers .cluster-use-node`), null, "no Use chip without a backend profile_id");
  await shot("cluster-multitier-1440.png");

  // With the Readyset tier's state stripped the way the backend reports it
  // (Status null, Replication Status null), no card has an OK mark and the
  // card reads Not read (never Online, never OK, never Unknown).
  const strippedTiers = {
    ...multiTierCluster,
    topology_tiers: {
      ...multiTierCluster.topology_tiers,
      readyset: multiTierCluster.topology_tiers.readyset.map((n) => ({ ...n, status: null, replication_status: null })),
    },
  };
  await refreshTo(strippedTiers);
  await tab("Overview");
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  assert.equal(await page.$(`${view} .upstream-tiers .cluster-mark.is-ok`), null, "no upstream tier card has an OK mark without a reported state");
  assert.equal(await page.$(`${view} .upstream-tiers .tier-link.is-running`), null, "no upstream tier link runs without a reported state");
  const strippedText = await h.text(`${view} .upstream-tiers`);
  assert.match(strippedText, /Not read/);
  assert.match(strippedText, /Replication not read · query fallback/, "an unread replication link says so");
  assert.doesNotMatch(strippedText, /Online · Repl/, "an unreported Readyset state never renders as Online");
  assert.doesNotMatch(strippedText, /Unknown/, "the backend's unread placeholder never renders");
  await refreshTo(multiTierCluster);

  // A reported replicator error (the new tier field) draws the Readyset card
  // detached with the problem tone and breaks the link.
  const errorTiers = {
    ...multiTierCluster,
    topology_tiers: {
      ...multiTierCluster.topology_tiers,
      readyset: multiTierCluster.topology_tiers.readyset.map((n) => ({ ...n, replication_error: true })),
    },
  };
  await refreshTo(errorTiers);
  await tab("Overview");
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  assert.ok(await page.$(`${view} .upstream-tiers .tier-link.is-error`), "a reported replicator error draws the error link");
  assert.ok(
    await page.$(`${view} .upstream-tiers .tier-node.is-detached .cluster-card.is-detached`),
    "a reported replicator error detaches the Readyset card",
  );
  assert.match(await h.text(`${view} .upstream-tiers`), /Replication error or upstream unreachable/, "an errored link says so");
  await refreshTo(multiTierCluster);

  // S12: a ProxySQL tier linked only by address evidence (mysql_servers) is
  // labelled Matched by address, never Verified.
  const addrOnly = {
    ...multiTierCluster,
    topology_tiers: {
      ...multiTierCluster.topology_tiers,
      proxysql: multiTierCluster.topology_tiers.proxysql.map((n) => ({ ...n, querypilot_rule_count: 0 })),
    },
  };
  await refreshTo(addrOnly);
  await tab("Overview");
  await page.waitForSelector(`${view} .upstream-tiers`, { visible: true });
  const addrText = await h.text(`${view} .upstream-tiers`);
  assert.match(addrText, /Matched by address/, "an address-only ProxySQL link is labelled as such");
  assert.doesNotMatch(addrText, /Verified/, "an address-only match never reads Verified");
  await refreshTo(multiTierCluster);

  // ---- Whole-cluster view (galera-peers-1.0): on a Group connection whose
  // report is Galera or PXC, the Cluster place reads every member through its
  // own saved connection, at its own triggers only.
  assert.deepEqual(peerCalls, [], "no peers read so far: individual connections and non-Galera reports never call the endpoint");
  await openConnectionPicker(page);
  for (const n of ["galera-1", "galera-2", "galera-3"]) galeraIds[n] = await connectionOption(page, n);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  // The Group connection opens from the picker's group row, never from a member.
  const openGaleraGroup = async () => {
    await openConnectionPicker(page);
    await page.click('.window-toolbar button[aria-label="Open topology galera"]');
    await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
    await page.waitForFunction(() => /galera/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
    // Changed: a Group connection of unknown kind opens Topology on Map; when Topology is already on
    // screen, choose the Cluster tab (from another place the caller opens it, so nothing is read early).
    if (await page.evaluate(() => [...document.querySelectorAll(".topology-place")].some((e) => e.getClientRects().length > 0))) {
      await openClusterTab();
      await pause(300);
    }
  };
  const [m1, m2, m3] = ["galera-1", "galera-2", "galera-3"].map((n) => R["galera-11.8-healthy"].members.find((m) => m.name === n));
  // The report as the backend serves it on this Group connection: the group bar names it.
  const galeraGroupReport = { ...R["galera-11.8-healthy"], connection_group: { name: "galera", read: [], suggestions: [], join: [] } };
  // Metrics as the schema requires them (galera_peers._metrics): every key
  // present, booleans, numbers and nulls exactly as its types say.
  const peerMetrics = (over = {}) => ({
    local_state: null, local_recv_queue: null, local_recv_queue_avg: null, local_send_queue: null,
    local_send_queue_avg: null, flow_control_paused: null, flow_control_sent: null, flow_control_recv: null,
    cert_deps_distance: null, local_cert_failures: null, local_bf_aborts: null, desync_count: null,
    local_index: null, cluster_conf_id: null, cluster_weight: null, flow_control_paused_ns: null,
    gmcast_segment: null, ready: null, connected: null, flow_control_active: null, local_state_comment: null,
    evs_state: null, provider_version: null, cluster_state_uuid: null, local_state_uuid: null,
    cluster_status: null, gcomm_uuid: null, evs_delayed: null, evs_repl_latency: null,
    last_committed: null, local_cached_downto: null, ...over,
  });
  const peerRow = (profileName, over = {}) => ({
    profile_id: galeraIds[profileName], profile_name: profileName, member_key: null, member_name: null, node_uuid: null,
    duplicate_of: null, outcome: "failed", message: "This saved connection could not be read.", state: null,
    cluster_status: null, last_committed: null, metrics: peerMetrics(), version: null, provider_version: null, desync: null,
    read_at: null, behind: null, incomplete: [], findings: [], notes: [], ...over,
  });
  const peersAnswer = () => ({
    schema: "galera-peers-1.0", available: true, read_at: "2026-11-28T18:05:00Z", kind: "galera",
    active_profile_id: galeraIds["galera-1"],
    peers: [
      peerRow("galera-1", { outcome: "skipped_active", member_key: m1.key, member_name: "galera-1",
        state: "Synced", desync: false, last_committed: 128800, version: "11.8.9",
        message: "This saved connection is the connection in use; its state is in the report above." }),
      peerRow("galera-2", { outcome: "read", member_key: m2.key, member_name: "galera-2", node_uuid: m2.uuid,
        state: "Donor/Desynced", cluster_status: "Primary", desync: true, last_committed: 128799, version: "11.8.9", provider_version: "26.4.21",
        metrics: peerMetrics({ local_recv_queue: 3, local_send_queue: 1, flow_control_paused: 0.02, local_cert_failures: 0 }),
        read_at: "2026-11-28T18:04:59Z", message: "Read through this saved connection." }),
      peerRow("galera-3", { outcome: "no_password", message: "No password is saved for this saved connection." }),
    ],
    findings: [{ id: "peer-desync", status: "watch", title: "galera-2 is desynced", text: "wsrep_desync is ON on galera-2, read on galera-2.", member: m2.key }],
    notes: ["Each node's state read through its own saved connection."],
  });
  // Coming back to the group from Solo mounts a new cluster view in Topology, which reads the peers
  // once on open, as the place's contract says (once per connection, after the report); the old
  // Cluster place stayed mounted and its Refresh joined that open read. peerDup counts such open
  // reads so the exact-count assertions below keep their meaning.
  let peerDup = 0;
  const waitPeerCalls = async (n, msg) => {
    n += peerDup;
    for (let i = 0; i < 150 && peerCalls.length < n; i++) await pause(20);
    assert.equal(peerCalls.length, n, msg);
  };
  const waitWindowCalls = async (n, msg) => {
    for (let i = 0; i < 150 && windowCalls.length < n; i++) await pause(20);
    assert.equal(windowCalls.length, n, msg);
  };

  // (a) Opening Cluster on the group reads the peers once, after the report.
  await page.click('.main-nav button[data-place="replication"]');
  await page.waitForSelector('.server-view[data-view="replication"]', { visible: true });
  await openGaleraGroup();
  await answer(galeraGroupReport);
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-busy"];
  const seenBeforeOpen = state.seen.length;
  const windowsBeforeOpen = windowCalls.length;
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-topology`);
  assert.equal(state.seen.length, seenBeforeOpen + 1, "the open read asks for the report first");
  await waitPeerCalls(1, "opening Cluster on the group reads the peers once");
  assert.equal(peerCalls[0].connection.group_name, "galera", "the peers read carries the topology");
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  assert.equal(peerCalls.length, 1, "the open read starts exactly one peers read");
  // The health window measures once on open, after the report, on the same
  // connection (no Group connection needed, never on a timer).
  await waitWindowCalls(windowsBeforeOpen + 1, "opening Cluster measures the health window once");
  assert.equal(windowCalls.at(-1).connection.group_name, "galera", "the window read carries the connection in use");
  await page.waitForSelector(`${view} .cluster-window`);
  await pause(300);
  assert.equal(windowCalls.length, windowsBeforeOpen + 1, "the open read starts exactly one window read");

  // A node with a peer row shows its own state, desync, last committed and
  // version with "read on <profile>"; an unread node keeps "not read here".
  const peerCards = await page.$$eval(`${view} .cluster-members .cluster-card`, (els) => els.map((e) => ({
    name: e.querySelector(".cluster-name")?.textContent,
    state: e.querySelector(".cluster-mark")?.textContent,
    flow: e.querySelector(".cluster-flow")?.textContent || null,
    meta: [...e.querySelectorAll(".cluster-meta")].map((m) => m.textContent) })));
  const cardByName = Object.fromEntries(peerCards.map((c) => [c.name, c]));
  assert.equal(cardByName["galera-1"].state, "Synced", "the connected node is unchanged");
  assert.equal(cardByName["galera-2"].state, "Donor/Desynced", "a read node shows its own state");
  assert.match(cardByName["galera-2"].flow, /Desync ON · last committed 128,799 · read on galera-2/);
  assert.ok(cardByName["galera-2"].meta.includes("MariaDB 11.8.9"), `a read node shows its own version: ${cardByName["galera-2"].meta}`);
  assert.equal(cardByName["galera-3"].state, "In the component · not read here", "an unread node keeps the component line");
  assert.equal(cardByName["galera-3"].flow, null);
  // The compact per-connection list: each outcome's message.
  const peerList = await page.$$eval(`${view} .cluster-peers li`, (els) => els.map((e) => ({
    name: e.querySelector(".cluster-peer-name")?.textContent, outcome: e.dataset.outcome, text: e.textContent })));
  assert.deepEqual(peerList.map((r) => [r.name, r.outcome]),
    [["galera-1", "skipped_active"], ["galera-2", "read"], ["galera-3", "no_password"]]);
  assert.match(peerList[0].text, /connection in use/);
  assert.match(peerList[2].text, /No password is saved/, "an unread connection says why");
  // The response findings sit beside the Cluster findings, marked as read
  // across the group.
  const groupFindings = await h.text(`${view} .cluster-peer-findings`);
  assert.match(groupFindings, /Read across the topology/);
  assert.match(groupFindings, /galera-2 is desynced/);
  // L3-U1: the summary tone folds the group findings in: the report is OK,
  // the group read found a Watch (galera-2 desynced, plus the busy window).
  await page.waitForSelector(`${view} .summary-line .status-pill.is-watch`);
  // L3-U2: the Nodes tile counts every node read: the active node and each
  // peer read through its own saved connection.
  const tileHints = await page.$$eval(`${view} .cluster-tiles .metric-tile`, (els) => els.map((e) => ({
    label: e.querySelector(".tile-label")?.textContent, hint: e.querySelector(".tile-hint")?.textContent || "" })));
  assert.equal(tileHints.find((t) => t.label === "Nodes")?.hint, "2 of 3 nodes read", `the Nodes tile counts the group read: ${JSON.stringify(tileHints)}`);
  // The health window's "Last N s" block: rates with the since-start values
  // as context, the write-set cache IST estimate and the latency line.
  const windowText = await h.text(`${view} .cluster-window`);
  assert.match(windowText, /Last 5 s/);
  assert.match(windowText, /Flow control paused\s*26% · since reset 0%/, `the window rate beside the since-reset value: ${windowText}`);
  assert.match(windowText, /Applied write sets\s*50 \(10\/s\)/);
  assert.match(windowText, /Replicated\s*25 \(5\/s\)/);
  assert.match(windowText, /Received\s*28 \(5\.6\/s\)/);
  assert.match(windowText, /Queues now\s*receive 4 · send 0/);
  assert.match(windowText, /write-set cache/, "the IST estimate words the cache as write-set cache");
  assert.doesNotMatch(windowText, /GCache/, "never GCache");
  assert.match(windowText, /Replication latency \(the provider's own stats period\): avg <1 ms, max 1\.1 ms/);
  // U-4: one "Last N s" section holds the metrics and the window's findings,
  // so there is one "Last 5 s" label, not two headings.
  const windowSectionText = await h.text(`${view} .cluster-window`);
  assert.match(windowSectionText, /Last 5 s/);
  const windowFindingText = await h.text(`${view} .cluster-window .cluster-window-findings`);
  assert.match(windowFindingText, /Flow control paused replication in this window/);
  assert.match(windowFindingText, /Certification failures in this window/);
  assert.match(windowFindingText, /Brute-force aborts in this window/);
  const lastLabels = await page.$$eval(`${view} .cluster-row-label`, (els) =>
    els.filter((e) => /^(Read across the topology|Last )/.test(e.textContent)).map((e) => e.textContent));
  assert.deepEqual(lastLabels.filter((t) => t.startsWith("Last ")), ["Last 5 s"], `one "Last N s" section: ${lastLabels}`);
  assert.equal(await page.$(`${view} .cluster-window-findings > .cluster-row-label`), null, "the window findings have no second heading");
  // U-1: the Flow control paused tile leads with the window value, since start
  // as its second line.
  const flowTile = await page.$$eval(`${view} .cluster-tiles .metric-tile`, (els) => {
    const t = els.find((e) => e.querySelector(".tile-label")?.textContent === "Flow control paused");
    return t ? { label: t.querySelector(".tile-label")?.textContent, value: t.querySelector(".tile-value")?.textContent,
      hint: t.querySelector(".tile-hint")?.textContent } : null;
  });
  assert.deepEqual(flowTile, { label: "Flow control paused", value: "26% last 5 s", hint: "Since start 0% · receive queue 0" },
    `U-1: the window value leads the tile: ${JSON.stringify(flowTile)}`);
  // U-2: the IST headline is one plain sentence; the summary stays behind
  // "How this is estimated".
  const istLine = await page.$eval(`${view} .cluster-window-ist`, (p) => ({
    headline: p.childNodes[0]?.textContent || "",
    detail: p.querySelector(".cluster-window-ist-detail")?.textContent || "",
    detailHidden: p.querySelector(".cluster-window-ist-detail")?.hidden ?? null,
  }));
  assert.match(istLine.headline, /^A node that leaves now can rejoin from this node's write-set cache without a full copy/);
  assert.doesNotMatch(istLine.headline, /GCS|GCache/i, "the headline drops the GCS wording");
  assert.equal(istLine.detailHidden, true, "the summary is on demand");
  assert.match(istLine.detail, /GCS's IST safety gap/, "the summary keeps the detail");
  await page.evaluate((sel) => document.querySelector(sel).click(), `${view} .cluster-window-ist .cluster-finding-toggle`);
  await page.waitForFunction((sel) => document.querySelector(`${sel} .cluster-window-ist-detail`)?.hidden === false, {}, view);
  const istToggle = await page.$eval(`${view} .cluster-window-ist .cluster-finding-toggle`, (b) => b.textContent);
  assert.equal(istToggle, "Hide how this is estimated");
  await page.evaluate((sel) => document.querySelector(sel).click(), `${view} .cluster-window-ist .cluster-finding-toggle`);
  await page.waitForFunction((sel) => document.querySelector(`${sel} .cluster-window-ist-detail`)?.hidden === true, {}, view);
  // T11: the Nodes table shows a peer-read node's own state, version and
  // queues; an unread node keeps "In the component" and the dash cells.
  await tab("Nodes");
  const nodeCells = (key) => page.$$eval(`${view} .data-table tr[data-row-key="${key}"] td`, (els) => els.map((e) => e.textContent.replace(/\s+/g, " ").trim()));
  const cells2 = await nodeCells(m2.key);
  assert.match(cells2[1], /^Donor\/Desynced$/, `a read node's own state: ${cells2}`);
  assert.match(cells2[3], /^MariaDB 11\.8\.9$/, `a read node's own version: ${cells2}`);
  assert.deepEqual(cells2.slice(4), ["3", "1", "2%", "0"], `a read node's own queues, flow control and cert failures: ${cells2}`);
  const cells3 = await nodeCells(m3.key);
  assert.match(cells3[1], /In the component/, "an unread node keeps the component line");
  assert.deepEqual(cells3.slice(4), ["—", "—", "—", "—"], `an unread node keeps the dash cells: ${cells3}`);
  // The node inspector carries the peer read: state, cluster status, desync,
  // last committed, provider version and where the read happened.
  await page.click(`${view} .data-table tr[data-row-key="${m2.key}"]`);
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .inspector-title")].some((e) => e.getClientRects().length > 0));
  const peerInspector = await h.inspector();
  assert.match(peerInspector, /Read on galera-2 through the topology/);
  assert.match(peerInspector, /Cluster status\s*Primary/);
  assert.match(peerInspector, /wsrep_desync\s*ON/);
  assert.match(peerInspector, /Last committed seqno\s*128,799/);
  assert.match(peerInspector, /Galera provider\s*26\.4\.21/);
  assert.match(peerInspector, /This node's wsrep status · read on galera-2/);
  assert.match(peerInspector, /Receive queue\s*3/, `the inspector shows the node's own queues: ${peerInspector.slice(0, 400)}`);
  await backToList();
  await tab("Overview");
  await page.waitForSelector(`${view} .cluster-topology`);
  await layoutMatrix(page, peerShots, "cluster-peers", { frame: `${view} .cluster-topology` });
  await setTheme("system");
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);
  // The batch's shots: the Group connection's Galera view with the peers and
  // the window, light and dark at 1440 and 720 px; the unread peer is in the
  // map and in the per-connection list.
  await layoutMatrix(page, int2Shots, "cluster-window", { frame: `${view} .cluster-topology` });
  await layoutMatrix(page, int2Shots, "cluster-peers-unread", { frame: `${view} .cluster-peers` });
  await setTheme("system");
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);

  // (b) Cluster's own Refresh reads the peers once more, after the report.
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitPeerCalls(2, "the place's own Refresh reads the peers once");
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  assert.equal(peerCalls.length, 2, "Refresh starts exactly one peers read");

  // The Server place's Refresh all supplies the report; it never starts the
  // peers read, and reopening Cluster after it reads nothing again.
  await h.server();
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""), { timeout: 20000 });
  await pause(400);
  assert.equal(peerCalls.length, 2, "Refresh all never reads the peers");
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  assert.equal(peerCalls.length, 2, "reopening after Refresh all does not read the peers again");

  // A replacement node reusing a member key with another UUID is not joined
  // to the old peer row: Refresh all changes the report (galera-2 has a new
  // UUID), the kept peer row names the old one, so the card shows no peer
  // read while the row stays in the per-connection list.
  const replacedReport = { ...galeraGroupReport,
    members: galeraGroupReport.members.map((m) => m.key === m2.key ? { ...m, uuid: "00000000-0000-0000-0000-00000000beef" } : m) };
  await answer(replacedReport);
  await h.server();
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""), { timeout: 20000 });
  await pause(400);
  assert.equal(peerCalls.length, 2, "Refresh all never reads the peers, even with a changed report");
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  const replacedCard = await page.$eval(`${view} .cluster-card[data-row-key="${m2.key}"]`, (e) => ({
    mark: e.querySelector(".cluster-mark")?.textContent, flow: e.querySelector(".cluster-flow")?.textContent || null }));
  assert.equal(replacedCard.mark, "In the component · not read here", "a peer row whose UUID does not match is not shown on the card");
  assert.equal(replacedCard.flow, null, "no peer flow on the replacement node");
  const replacedList = await page.$$eval(`${view} .cluster-peers li`, (els) => els.map((e) => ({
    name: e.querySelector(".cluster-peer-name")?.textContent, outcome: e.dataset.outcome })));
  assert.ok(replacedList.some((r) => r.name === "galera-2" && r.outcome === "read"), "the row stays in the per-connection list");

  // Retry after a failed read reads the peers again, once.
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL server on '192.168.80.2' (61)" } };
  await h.refresh();
  await page.waitForFunction((sel) => document.querySelector(`${sel} .view-status .error`), {}, view);
  await pause(200);
  assert.equal(peerCalls.length, 2, "a failed report read does not read the peers");
  await answer(galeraGroupReport);
  await page.click(`${view} .view-status-retry`);
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`) && !document.querySelector(`${sel} .view-status .error`), {}, view);
  await waitPeerCalls(3, "Retry reads the peers once");
  await page.waitForSelector(`${view} .cluster-peers`);

  // (c) A completed Cluster action reads the peers once, after its follow-up read.
  await answer(galeraGroupReport);
  await page.click(`${view} .cluster-card[data-row-key="${m1.key}"]`);
  await page.waitForSelector(".view-inspector .review-actions button");
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Desync this node…").click());
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  const sendsBeforePeers = sends.length;
  await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")]
    .some((b) => b.textContent.trim() === "Close"), { timeout: 20000 });
  assert.equal(sends.length, sendsBeforePeers + 1, "the reviewed Desync was sent");
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitPeerCalls(4, "a completed Cluster action reads the peers once after its follow-up read");
  await page.waitForSelector(`${view} .cluster-peers`);
  await page.keyboard.press("Escape");
  await pause(200);

  // A refused Cluster action refreshes the report as usual but starts no
  // peers read: only a completed success reads the peers after an action.
  actionMock.body = { ...R["result-switchover"], status: "refused",
    message: "The reviewed token is stale. Nothing was sent." };
  await answer(galeraGroupReport);
  await page.evaluate((sel, k) => document.querySelector(`${sel} .cluster-card[data-row-key="${k}"]`)?.click(), view, m1.key);
  await page.waitForSelector(".view-inspector .review-actions button");
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Desync this node…").click());
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  const sendsBeforeRefused = sends.length;
  await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")]
    .some((b) => b.textContent.trim() === "Close"), { timeout: 20000 });
  assert.equal(sends.length, sendsBeforeRefused + 1, "the reviewed Desync was sent and answered refused");
  assert.match(await h.text("dialog.action-review[open]"), /Nothing sent/);
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await pause(400);
  assert.equal(peerCalls.length, 4, "a refused Cluster action starts no peers read");
  await page.keyboard.press("Escape");
  await pause(200);
  actionMock.body = null;

  // A connection change drops a peers answer that arrives late.
  peersMock.delay = 1200;
  await h.refresh();
  await waitPeerCalls(5, "the slow peers read started");
  await page.waitForSelector(`${view} .cluster-peers-status .cluster-peers-stop`, { visible: true });
  assert.match(await h.text(`${view} .cluster-peers-status`), /Reading 3 topology members…/);
  await chooseConnection(page, await connectionOption(page, "Solo"));
  await pause(1600);
  assert.equal(await page.$(`${view} .cluster-peers`), null, "the late answer is dropped after the switch");
  assert.equal(await page.$(`${view} .cluster-peers-status`), null, "no busy line survives the switch");
  peersMock.delay = 0;
  // A non-group connection showing the same Galera report never reads peers.
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await pause(300);
  assert.equal(peerCalls.length, 5, "a connection without a group never calls the endpoint");

  // Stop ends the peers read with a reason, the late answer is dropped, and
  // Read them starts one new read.
  await answer(galeraGroupReport);
  await openGaleraGroup();
  await waitPeerCalls(6, "back on the group, opening the Cluster tab reads the peers once");
  peerDup = 1;
  await h.refresh();
  await waitPeerCalls(6, "back on the group, Refresh reads the peers");
  await page.waitForSelector(`${view} .cluster-peers`);
  peersMock.delay = 1500;
  await h.refresh();
  await waitPeerCalls(7, "the slow peers read started again");
  await page.waitForSelector(`${view} .cluster-peers-status .cluster-peers-stop`, { visible: true });
  await page.click(`${view} .cluster-peers-stop`);
  await page.waitForFunction((sel) => /Stopped/.test(document.querySelector(`${sel} .cluster-peers-status`)?.textContent || ""), {}, view);
  await pause(1800);
  assert.equal(await page.$(`${view} .cluster-peers`), null, "a stopped read shows no result from the late answer");
  peersMock.delay = 0;
  await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-peers-status button`)]
    .find((b) => b.textContent.trim() === "Read them")?.click(), view);
  await waitPeerCalls(8, "Read them starts one new peers read");
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  assert.equal(peerCalls.length, 8 + peerDup, "every peers trigger fired exactly once");

  // A Refresh while a peer read is in flight cancels it and starts a fresh
  // one: the superseded read is never retried and its late answer dropped.
  await answer(galeraGroupReport);
  peersMock.delay = 1500;
  await h.refresh();
  await waitPeerCalls(9, "the slow peers read started");
  await page.waitForSelector(`${view} .cluster-peers-status .cluster-peers-stop`, { visible: true });
  await h.refresh();
  await waitPeerCalls(10, "a Refresh during a peer read cancels it and starts a fresh one");
  await page.waitForSelector(`${view} .cluster-peers-status .cluster-peers-stop`, { visible: true });
  peersMock.delay = 0;
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(400);
  assert.equal(peerCalls.length, 10 + peerDup, "the superseded peer read is not retried");

  // A completed Cluster action reads the peers even when its follow-up
  // report read fails.
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL server on '192.168.80.2' (61)" } };
  await page.evaluate((sel, k) => document.querySelector(`${sel} .cluster-card[data-row-key="${k}"]`)?.click(), view, m1.key);
  await page.waitForSelector(".view-inspector .review-actions button");
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
    .find((b) => b.textContent.trim() === "Desync this node…").click());
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")]
    .some((b) => b.textContent.trim() === "Close"), { timeout: 20000 });
  await waitPeerCalls(11, "a completed action reads the peers even when its follow-up report read fails");
  await page.waitForSelector(`${view} .cluster-peers`);
  await page.keyboard.press("Escape");
  await pause(200);
  await answer(galeraGroupReport);

  // A peer row missing required fields has no verdict: unknown tone, and the
  // card names the missing fields instead of a healthy mark.
  peersMock.body = peersAnswer();
  peersMock.body.peers[1] = peerRow("galera-2", { outcome: "read", member_key: m2.key, member_name: "galera-2", node_uuid: m2.uuid,
    state: "Synced", desync: false, last_committed: 128800, version: "11.8.9", provider_version: "26.4.21",
    read_at: "2026-11-28T18:06:00Z", incomplete: ["flow_control_paused", "local_recv_queue"],
    message: "Read through this saved connection, but some wsrep status was missing." });
  await h.refresh();
  await waitPeerCalls(12, "Refresh reads the peers again");
  await page.waitForSelector(`${view} .cluster-peers`);
  const incompleteCard = await page.$eval(`${view} .cluster-card[data-row-key="${m2.key}"]`, (e) => ({
    cls: e.className, mark: e.querySelector(".cluster-mark")?.textContent || "" }));
  assert.ok(incompleteCard.cls.includes("tone-unknown"), `an incomplete peer read is not judged: ${incompleteCard.cls}`);
  assert.match(incompleteCard.mark, /flow_control_paused/, "the card names the missing fields");
  assert.doesNotMatch(incompleteCard.mark, /Synced/, "no healthy mark for an incomplete read");
  assert.equal(peerCalls.length, 12 + peerDup, "every peers trigger fired exactly once");

  // FX-5c: an invalid_identity row renders like an unread node: its message
  // in the per-connection list, never a read, and the card and the Nodes tile
  // keep the node unread.
  peersMock.body = peersAnswer();
  peersMock.body.peers[2] = peerRow("galera-3", { outcome: "invalid_identity",
    message: "This server reported an identity myflames cannot check safely (for example an invalid version or an unusual host name), so nothing from it is shown." });
  const peersBeforeInvalid = peerCalls.length;
  await h.refresh();
  await waitPeerCalls(peersBeforeInvalid + 1 - peerDup, "Refresh reads the peers again");
  await page.waitForSelector(`${view} .cluster-peers`);
  await pause(300);
  const invalidList = await page.$$eval(`${view} .cluster-peers li`, (els) => els.map((e) => ({
    name: e.querySelector(".cluster-peer-name")?.textContent, outcome: e.dataset.outcome, text: e.textContent })));
  const invalidRow = invalidList.find((r) => r.name === "galera-3");
  assert.equal(invalidRow?.outcome, "invalid_identity", "the row carries the server outcome");
  assert.match(invalidRow?.text || "", /identity myflames cannot check safely/, "an invalid_identity row shows its message");
  const invalidCard = await page.$eval(`${view} .cluster-card[data-row-key="${m3.key}"]`, (e) => ({
    mark: e.querySelector(".cluster-mark")?.textContent, flow: e.querySelector(".cluster-flow")?.textContent || null }));
  assert.equal(invalidCard.mark, "In the component · not read here", "an invalid_identity node is never shown as read");
  assert.equal(invalidCard.flow, null, "an invalid_identity node shows no peer flow");
  const invalidTiles = await page.$$eval(`${view} .cluster-tiles .metric-tile`, (els) => els.map((e) => ({
    label: e.querySelector(".tile-label")?.textContent, hint: e.querySelector(".tile-hint")?.textContent || "" })));
  assert.equal(invalidTiles.find((t) => t.label === "Nodes")?.hint, "2 of 3 nodes read",
    `an invalid_identity node never counts as read: ${JSON.stringify(invalidTiles)}`);
  peersMock.body = peersAnswer();

  // Switching connections while a completed action's follow-up report is
  // pending must not start peer logins through the abandoned connection.
  const peersBeforeActionSwitch = peerCalls.length;
  const finishAbandonedActionRead = holdZoomRead(galeraGroupReport);
  try {
    await page.evaluate((sel, k) => document.querySelector(`${sel} .cluster-card[data-row-key="${k}"]`)?.click(), view, m1.key);
    await page.waitForSelector(".view-inspector .review-actions button");
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .find((b) => b.textContent.trim() === "Desync this node…").click());
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    const readsBeforeActionSwitch = state.seen.length;
    const sendsBeforeActionSwitch = sends.length;
    await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
    await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")]
      .some((b) => b.textContent.trim() === "Close"), { timeout: 20000 });
    await page.waitForSelector(`${view} .spinner`, { visible: true });
    assert.equal(sends.length, sendsBeforeActionSwitch + 1, "the action completed before switching connections");
    assert.equal(state.seen.length, readsBeforeActionSwitch + 1, "the post-action follow-up read is pending");
    assert.equal(state.seen.at(-1).connection.group_name, "galera", "the pending read belongs to the old topology");
    assert.equal(peerCalls.length, peersBeforeActionSwitch, "peers wait for the follow-up report read");
    await page.keyboard.press("Escape");
    await chooseConnection(page, await connectionOption(page, "Solo"));
    await pause(300);
    // The view Topology unmounted starts nothing through the abandoned Group connection.
    assert.equal(peerCalls.length, peersBeforeActionSwitch, "no peers request goes through the abandoned group");
  } finally {
    finishAbandonedActionRead();
  }
  await pause(300);
  assert.equal(peerCalls.length, peersBeforeActionSwitch, "the late follow-up answer sends no further peers request");
  assert.equal(await page.$(`${view} .cluster-peers`), null, "the abandoned action cannot restore old peer results");
  assert.equal(await page.$(`${view} .cluster-peers-status`), null, "the abandoned action leaves no peer read running");

  // ---- Health window display (galera-window-1.0), continued: the window's
  // findings supersede the report findings they cover, an unavailable window
  // keeps the report findings with its reason in one line, and Refresh all
  // never measures.
  const windowsBase = windowCalls.length;
  const findingsReport = { ...galeraGroupReport, status: "watch",
    findings: [
      { id: "flow_control", status: "watch", title: "Flow control paused replication", text: "wsrep_flow_control_paused is 12% since the provider's statistics were last reset." },
      { id: "cert_failures", status: "watch", title: "Certification failures", text: "5 certification failures since start.", setting: "wsrep_provider_options" },
    ] };
  await answer(findingsReport);
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-busy"];
  await openGaleraGroup();
  await page.waitForSelector(`${view} .cluster-topology`);
  await waitWindowCalls(windowsBase + 1, "reopening the group measures the window once");
  await page.waitForSelector(`${view} .cluster-window-findings`);
  let findingTitles = await page.$$eval(`${view} .cluster-findings li .cluster-finding-title`, (els) => els.map((e) => e.textContent));
  assert.ok(!findingTitles.includes("Flow control paused replication"), "the window supersedes the report's since-reset flow-control finding");
  assert.ok(!findingTitles.includes("Certification failures"), "the window supersedes the report's cert-failures finding");
  assert.ok(findingTitles.some((t) => t.startsWith("Flow control paused replication in this window")), "the window's own finding shows");
  // The window's own Refresh trigger measures again, once.
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitWindowCalls(windowsBase + 2, "the place's own Refresh measures the window once");
  await page.waitForSelector(`${view} .cluster-window`);
  await pause(300);
  assert.equal(windowCalls.length, windowsBase + 2, "Refresh starts exactly one window read");
  // Unavailable: the report findings stay and the reason shows in one line.
  windowMock.body = { schema: "galera-window-1.0", available: false, message: "The first sample's server identity could not be verified." };
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitWindowCalls(windowsBase + 3, "Refresh measures the window even when it answers unavailable");
  await page.waitForFunction((sel) => /identity could not be verified/.test(document.querySelector(`${sel} .cluster-window-status`)?.textContent || ""), {}, view);
  assert.equal(await page.$(`${view} .cluster-window`), null, "no window block when the window is unavailable");
  assert.equal(await page.$(`${view} .cluster-window-findings`), null, "no window findings when the window is unavailable");
  findingTitles = await page.$$eval(`${view} .cluster-findings li .cluster-finding-title`, (els) => els.map((e) => e.textContent));
  assert.ok(findingTitles.some((t) => t.startsWith("Flow control paused replication")), "an unavailable window keeps the report's findings");
  assert.ok(findingTitles.some((t) => t.startsWith("Certification failures")), "an unavailable window keeps every report finding");
  // A configuration finding shows its setting as code; findings without one
  // show no code.
  const settingCodes = await page.$$eval(`${view} .cluster-finding-setting`, (els) => els.map((e) => ({ tag: e.tagName, text: e.textContent })));
  assert.deepEqual(settingCodes, [{ tag: "CODE", text: "wsrep_provider_options" }], `the setting renders as code: ${JSON.stringify(settingCodes)}`);
  // L5b (#15): the window response's supersedes may be empty or partial; a
  // report finding is hidden only when the window lists its id.
  const reportFindingTitles = () => page.$$eval(`${view} .cluster-findings li .cluster-finding-title`, (els) =>
    els.filter((e) => !e.closest(".cluster-window, .cluster-peer-findings")).map((e) => e.textContent));
  windowMock.body = { ...R["window-galera-busy"], supersedes: [] };
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitWindowCalls(windowsBase + 4, "Refresh measures the window with an empty supersedes");
  await page.waitForSelector(`${view} .cluster-window`);
  let reportTitles = await reportFindingTitles();
  assert.ok(reportTitles.includes("Flow control paused replication"), "an empty supersedes keeps the report's flow-control finding");
  assert.ok(reportTitles.some((t) => t.startsWith("Certification failures")), "an empty supersedes keeps the report's cert-failures finding");
  windowMock.body = { ...R["window-galera-busy"], supersedes: ["cert_failures"] };
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitWindowCalls(windowsBase + 5, "Refresh measures the window with a partial supersedes");
  await page.waitForSelector(`${view} .cluster-window`);
  reportTitles = await reportFindingTitles();
  assert.ok(reportTitles.includes("Flow control paused replication"), "a partial supersedes keeps the unlisted finding");
  assert.ok(!reportTitles.some((t) => t.startsWith("Certification failures")), "a partial supersedes hides only the listed finding");
  windowMock.body = R["window-galera-busy"];
  // While it measures, a busy line names the window.
  windowMock.delay = 1500;
  await h.refresh();
  await waitWindowCalls(windowsBase + 6, "the slow window read started");
  await page.waitForFunction((sel) => /Measuring the last 5 s…/.test(document.querySelector(`${sel} .cluster-window-status`)?.textContent || ""), {}, view);
  assert.ok(await page.$(`${view} .cluster-window-status .cluster-window-busy`), "a visible busy state while the window measures");
  windowMock.delay = 0;
  await page.waitForSelector(`${view} .cluster-window`);
  // Refresh all never measures the window, and reopening after it measures
  // nothing again.
  await h.server();
  await page.evaluate(() => window.scrollTo(0, 0));
  await openRefreshMenu(page);
  await page.click(".server-place [data-action=refresh-all]");
  await page.waitForFunction(() => !document.querySelector(".server-place .refresh-all-stop") && /refreshed/.test(document.querySelector(".server-place .refresh-all-status")?.textContent || ""), { timeout: 20000 });
  await pause(400);
  assert.equal(windowCalls.length, windowsBase + 6, "Refresh all never measures the window");
  await openClusterTab();
  await page.waitForSelector(`${view} .cluster-window`);
  await pause(300);
  assert.equal(windowCalls.length, windowsBase + 6, "reopening after Refresh all does not measure again");

  // C1: a completed InnoDB Cluster action on a Group connection sends no
  // peers request, even when its follow-up report read fails; the window
  // belongs to Galera and PXC reports only. (On the galera group connection
  // so the send passes the group re-check; the report is the InnoDB Cluster
  // one, which is what the guard judges.)
  await answer(R["ic-8.4-healthy"]);
  await h.refresh();
  await page.waitForFunction((sel) => /InnoDB Cluster/.test(document.querySelector(`${sel} .summary-line`)?.textContent || ""), {}, view);
  const peersBeforeIcAction = peerCalls.length;
  const windowsBeforeIcAction = windowCalls.length;
  await pause(400);
  assert.equal(windowCalls.length, windowsBeforeIcAction, "an InnoDB Cluster report never measures the Galera health window");
  const switchMember = R["ic-8.4-healthy"].members.find((m) => m.key === R["plan-switchover"].member_key);
  await page.click(`${view} .cluster-card[data-row-key="${switchMember.key}"]`);
  await page.waitForSelector(".view-inspector .review-actions button");
  await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions button")]
    .find((b) => b.textContent.trim() === "Make primary…").click());
  await page.waitForSelector("dialog.action-review[open]", { visible: true });
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL server on 'mf-ic-1' (61)" } };
  const sendsBeforeC1 = sends.length;
  await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
  await page.waitForFunction(() => [...document.querySelectorAll("dialog.action-review[open] .sheet-buttons button")]
    .some((b) => b.textContent.trim() === "Close"), { timeout: 20000 });
  assert.equal(sends.length, sendsBeforeC1 + 1, "the reviewed change was sent");
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await pause(400);
  assert.equal(peerCalls.length, peersBeforeIcAction, "C1: an InnoDB Cluster action starts no Galera peer read, even when its follow-up read fails");
  assert.equal(windowCalls.length, windowsBeforeIcAction, "C1: a completed action never measures the window");
  await page.keyboard.press("Escape");
  await pause(200);

  // H5: peer rows render server text as text: markup, a closing tag with a
  // script, an RTL override and a 64 KiB message never inject an element and
  // never push the page sideways.
  const h5img = '<img src=x onerror="window.__peerInject=1">';
  const h5script = '</div><script>window.__peerInject=2</scr' + 'ipt>';
  peersMock.body = {
    schema: "galera-peers-1.0", available: true, read_at: "2026-11-28T18:05:00Z", kind: "galera",
    active_profile_id: galeraIds["galera-1"],
    peers: [
      peerRow("galera-1", { outcome: "skipped_active", member_key: m1.key, member_name: "galera-1",
        state: "Synced", desync: false, message: h5img }),
      peerRow("galera-2", { outcome: "read", member_key: m2.key, member_name: h5script, node_uuid: m2.uuid,
        profile_name: "galera-2‮", state: "Synced", desync: false, last_committed: 128800,
        version: h5img, provider_version: h5script,
        metrics: peerMetrics({ local_recv_queue: 1 }), read_at: "2026-11-28T18:06:00Z", message: "x".repeat(64 * 1024) }),
      peerRow("galera-3", { outcome: "failed", message: h5script }),
    ],
    findings: [],
    notes: [`${h5img} ‮`],
  };
  const peersBeforeH5 = peerCalls.length;
  await answer(galeraGroupReport);
  windowMock.body = R["window-galera-ok"];
  await h.refresh();
  await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
  await waitPeerCalls(peersBeforeH5 + 1 - peerDup, "the Refresh reads the hostile peers");
  await page.waitForFunction((sel) => (document.querySelector(`${sel} .cluster-peers`)?.textContent || "").includes("<img src=x"), {}, view);
  await pause(300);
  assert.equal(await page.evaluate(() => window.__peerInject || 0), 0, "H5: no peer text executes");
  assert.equal(await page.$$eval(`${view} img, ${view} script`, (els) => els.length), 0, "H5: no element injected into the Cluster view");
  const h5text = await h.text(`${view} .cluster-peers`);
  assert.ok(h5text.includes("<img src=x"), "H5: markup renders as text in the peers list");
  assert.ok(h5text.includes("x".repeat(1000)), "H5: the 64 KiB message renders as text");
  assert.ok(h5text.includes("‮"), "H5: the RTL override renders as a character");
  const h5card = await page.$eval(`${view} .cluster-card[data-row-key="${m2.key}"]`, (e) => e.textContent);
  assert.ok(h5card.includes("<img src=x"), "H5: the card's version renders as text");
  assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0,
    "H5: the 64 KiB message stays inside the window");
  // The inspector renders the peer's hostile version and provider as text too.
  await page.click(`${view} .cluster-card[data-row-key="${m2.key}"]`);
  await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .inspector-title")].some((e) => e.getClientRects().length > 0));
  const h5inspector = await h.inspector();
  assert.ok(h5inspector.includes("<img src=x"), "H5: the inspector's version renders as text");
  assert.ok(h5inspector.includes("</div><script>"), "H5: the inspector's provider renders as text");
  assert.equal(await page.$$eval(`.view-inspector img, .view-inspector script`, (els) => els.length), 0, "H5: no element injected into the inspector");
  await backToList();

  // ---- Recovery advisor (galera-recovery-1.0): entry points, the states,
  // Node access, host-command modes, the typed review, and abuse cases. The
  // mock bodies follow the real answers of myflames/cluster_recovery.py
  // (generated from test/test_cluster_recovery_api.py's fakes): node rows
  // carry the session node key (the profile id), evidence has decimal-text
  // positions, and only collect and the node save send the connection.
  const recoveryEvidence = (seqno, over = {}) => ({
    source: "sql", state_uuid: "58fabe80-cc92-11f1-baa6-0b645d2f9239", seqno, conf_id: null,
    safe_to_bootstrap: null, cluster_status: null, local_state: null, gcomm_uuid: null,
    view: null, read_on: null, collected_at: "2026-11-29T05:05:27+00:00", ...over,
  });
  const recoveryInstall = (over = {}) => ({
    kind: "unknown", unit: null, os_user: null, datadir: null, state_dir: null, config: null, provenance: {}, ...over,
  });
  const recoveryNode = (name, over = {}) => ({
    node: galeraIds[name] || name, profile_id: galeraIds[name] || null, name,
    ssh_connection_id: null, sftp_state_dir: null, sudo: false, revision: 0,
    // The real server reads sql "none" only on a component member without a
    // saved connection in the group; a saved node it could not read is
    // "failed" (cluster_recovery.py _empty_node).
    sql: "failed", sql_reason: "The database connection has not been read.", ssh: "none", ssh_reason: null, limits: [],
    running: null, running_source: null,
    evidence: recoveryEvidence(null, { source: null }), install: recoveryInstall(),
    verdict: "unknown", why: "", needs: [], ...over,
  });
  const recoveryAnswer = (over = {}) => ({
    schema: "galera-recovery-1.0", session: "rec-1", expires_in: 600, group_name: "galera",
    collected_at: new Date().toISOString(), mode: "show",
    inventory_complete: false, acknowledged: false, nodes: [],
    plan: { decision: "refuse", recommended: null, reasons: [] }, ...over,
  });
  // The real acknowledgement text (galera_recovery._ACKNOWLEDGEMENT).
  const ACK_TEXT = "Confirm that no node or partition was bootstrapped separately and both quorum overrides, pc.ignore_sb and pc.ignore_quorum, remained OFF on every node since all nodes last shared a Primary view.";
  const needsReport = recoveryAnswer({
    nodes: [
      recoveryNode("galera-1", { sql: "failed",
        sql_reason: "This saved connection could not be read. Its position is unknown until it answers, or until you read its files over SSH.",
        ssh: "linked",
        limits: ["No database connection: myflames cannot read this node's state, position or flow control, and cannot desync, resync or bootstrap it."],
        needs: ["Read its grastate.dat over SSH or paste it."] }),
      recoveryNode("galera-2", { running: false, running_source: "attested",
        limits: ["No SSH connection: while this server is stopped, myflames cannot read its grastate.dat or gvwstate.dat, and cannot run recovery or start commands on it. You can paste their output instead."],
        evidence: recoveryEvidence("1230", { source: "grastate", safe_to_bootstrap: false }),
        needs: ["Its position is unknown until it answers, or until you read its files over SSH."] }),
      recoveryNode("galera-3"),
    ],
    plan: { decision: "refuse", recommended: null, reasons: [
      "galera-1's position is unknown: read its files over SSH or paste them.",
      "The inventory is not confirmed complete."] },
  });
  const readyReport = recoveryAnswer({
    inventory_complete: true,
    nodes: [
      recoveryNode("galera-1", { sql: "read", running: false, running_source: "attested",
        limits: ["Installation: mariadb / galera 11.8.9-MariaDB-ubu2404-log, from the last read at 2026-11-29T05:05:27+00:00."],
        evidence: recoveryEvidence("1200", { source: "grastate", safe_to_bootstrap: false }),
        verdict: "behind", why: "34 sequence numbers behind the highest observed position (1234)." }),
      recoveryNode("galera-2", { sql: "read", running: false, running_source: "sql", ssh: "linked",
        limits: ["Installation: mariadb / galera 11.8.9-MariaDB-ubu2404-log, from the last read at 2026-11-29T05:05:27+00:00."],
        evidence: recoveryEvidence("1234", { source: "grastate", safe_to_bootstrap: true }),
        verdict: "most_advanced", why: "This node has the highest sequence number (1234) in the shared history." }),
      recoveryNode("galera-3", { sql: "read", running: false, running_source: "attested",
        limits: ["Installation: mariadb / galera 11.8.9-MariaDB-ubu2404-log, from the last read at 2026-11-29T05:05:27+00:00."],
        evidence: recoveryEvidence("1180", { source: "grastate", safe_to_bootstrap: false }),
        verdict: "behind", why: "54 sequence numbers behind the highest observed position (1234)." }),
    ],
    plan: { decision: "bootstrap", recommended: "galera-2", reasons: [
      "galera-2 has the highest sequence number (1234) in the shared history 58fabe80-cc92-11f1-baa6-0b645d2f9239. Every supplied node has a reconciled position and none reports Primary; matching state UUIDs alone do not exclude histories split by separate bootstraps or quorum overrides.",
      "Include every cluster node, including unreachable nodes, and refresh all evidence before acting. This advice cannot verify omitted nodes or changes after collection."],
      requires_ack: "no_separate_bootstrap", acknowledgement: ACK_TEXT },
  });
  const recoveryAcked = () => ({ ...recoveryMock.collect, acknowledged: true });
  const openRecoveryByText = async (text) => {
    await openClusterTab();
    await page.evaluate((sel, label) => [...document.querySelectorAll(`${sel} button`)]
      .find((b) => b.textContent.trim() === label)?.click(), view, text);
    await page.waitForSelector("dialog.cluster-recovery[open]");
  };
  const closeRecovery = async () => {
    await page.evaluate(() => [...document.querySelectorAll("dialog.cluster-recovery[open] .sheet-buttons button")]
      .find((b) => b.textContent.trim() === "Close")?.click());
    await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery[open]"));
  };
  const recoveryCollectCalls = () => recoveryCalls.filter((c) => c.kind === "collect").length;
  const recoveryPanelText = () => h.text("dialog.cluster-recovery[open]");
  const clickRecoveryButton = async (scope, text) => {
    await page.evaluate((sel, label) => [...document.querySelectorAll(sel)]
      .find((b) => b.textContent.trim() === label)?.click(), scope, text);
  };
  const uiPreferenceRead = async (key) => page.evaluate(async (k) => {
    const reply = await fetch("/api/settings/ui", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" },
      body: "{}",
    }).then((r) => r.json());
    return reply.preferences?.[k] ?? null;
  }, key);

  // Entry points: a non-Primary component on a Group connection offers the
  // advisor; opening Cluster or Refresh sends no recovery request. (The galera
  // group connection is already active from the window sections above.)
  const nonPrimaryGroupReport = { ...R["galera-11.8-non-primary"], connection_group: { name: "galera", read: [], suggestions: [], join: [] } };
  await answer(nonPrimaryGroupReport);
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-ok"];
  await h.refresh();
  await page.waitForSelector(`${view} .cluster-topology`);
  await pause(400);
  assert.equal(recoveryCalls.length, 0, "no recovery request on Cluster open or Refresh");
  const advisorButton = await page.$eval(`${view} .cluster-recovery-open`, (b) => b.textContent.trim());
  assert.equal(advisorButton, "Recovery advisor…", "the non-Primary component offers the advisor among the Cluster actions");

  // Collecting with Cancel: the panel collects on its entry click (the only
  // click that collects), lands on Topology's Cluster actions tab, and Cancel
  // returns to the intro without a report.
  recoveryMock.collect = needsReport;
  recoveryMock.collectDelay = 1500;
  await openRecoveryByText("Recovery advisor…");
  assert.equal(
    await page.$eval('[aria-label="Topology sections"] button[data-value="actions"]', (b) => b.getAttribute("aria-pressed")),
    "true",
    "Recovery advisor… switches to the Cluster actions tab",
  );
  assert.match(await recoveryPanelText(), /Collecting the nodes' evidence…/);
  await clickRecoveryButton("dialog.cluster-recovery[open] button", "Cancel");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery[open]")?.textContent.includes("Collect evidence"));
  recoveryMock.collectDelay = 0;
  await pause(1700);
  assert.match(await recoveryPanelText(), /Collect evidence/, "the late collect answer is dropped after Cancel");
  assert.equal(await page.$("dialog.cluster-recovery[open] .cluster-recovery-nodes"), null, "no report after Cancel");
  const collectsBeforeClick = recoveryCollectCalls();
  await clickRecoveryButton("dialog.cluster-recovery[open] button", "Collect evidence");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  assert.equal(recoveryCollectCalls(), collectsBeforeClick + 1, "the button collects again");
  assert.equal(recoveryCollectCalls(), 2, "collect happens only on clicks");

  // Needs evidence: the header sentence, per-node limits and actions.
  const needsText = await recoveryPanelText();
  assert.match(needsText, /Full Galera use needs a database connection and an SSH connection for every node\./);
  assert.match(needsText, /No database connection: myflames cannot read this node's state/);
  assert.match(needsText, /No SSH connection: while this server is stopped/);
  assert.match(needsText, /Refused/);
  assert.match(needsText, /galera-1's position is unknown: read its files over SSH or paste them\./);
  const nodeRows = await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-node", (els) => els.map((e) => ({
    node: e.dataset.node,
    buttons: [...e.querySelectorAll(".cluster-recovery-node-actions button")].map((b) => b.textContent.trim()),
    needs: [...e.querySelectorAll(".cluster-recovery-need")].map((n) => n.textContent),
    running: e.querySelector(".cluster-recovery-running")?.textContent || null,
    position: e.querySelector(".cluster-recovery-position")?.textContent || null,
  })));
  assert.deepEqual(nodeRows.map((r) => r.node), ["galera-1", "galera-2", "galera-3"]);
  assert.ok(nodeRows[0].buttons.includes("Read files over SSH"), "a linked SSH node offers the file read");
  assert.ok(!nodeRows[2].buttons.includes("Read files over SSH"), "no SSH, no file read");
  for (const row of nodeRows) assert.ok(row.buttons.includes("Paste…") && row.buttons.includes("Show commands"), `per-node actions: ${row.buttons}`);
  assert.ok(nodeRows[0].buttons.includes("Mark stopped"), "a node not known stopped offers Mark stopped");
  assert.ok(!nodeRows[1].buttons.includes("Mark stopped"), "an attested stopped node does not repeat it");
  assert.equal(nodeRows[1].running, "Stopped (you confirmed)");
  assert.match(nodeRows[1].position, /^seqno 1230/);
  assert.match(nodeRows[1].needs[0], /position is unknown/);

  // "Read files over SSH" collects again through the session; "Mark stopped"
  // attests; "Paste…" sends the pasted evidence the server parses.
  const collectsBeforeSsh = recoveryCollectCalls();
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-1] .cluster-recovery-node-actions button", "Read files over SSH");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  await pause(200);
  assert.equal(recoveryCollectCalls(), collectsBeforeSsh + 1, "Read files over SSH collects through the session");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-1] .cluster-recovery-node-actions button", "Mark stopped");
  await pause(200);
  const stoppedCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "stopped");
  assert.equal(stoppedCall.length, 1);
  assert.equal(stoppedCall[0].body.node, galeraIds["galera-1"], "evidence names the session node key");
  assert.ok(!("connection" in stoppedCall[0].body), "evidence is authorized by the session, not the connection");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Paste…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-paste textarea");
  await page.select("dialog.cluster-recovery[open] .cluster-recovery-paste select", "gvwstate_paste");
  await page.type("dialog.cluster-recovery[open] .cluster-recovery-paste textarea", "my_uuid: bbbb\nview_id: 3");
  recoveryMock.evidence = recoveryAcked();
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-paste button", "Send");
  await pause(300);
  const pasteCall = recoveryCalls.at(-1);
  assert.equal(pasteCall.kind, "evidence");
  assert.equal(pasteCall.body.kind, "gvwstate_paste");
  assert.equal(pasteCall.body.node, galeraIds["galera-2"]);
  assert.match(pasteCall.body.text, /my_uuid/);
  recoveryMock.evidence = null;

  // The inventory checkbox sends inventory_complete (no facts, a node of the
  // session) and adopts the answer.
  assert.equal(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-inventory input", (i) => i.checked), false);
  recoveryMock.evidence = recoveryAnswer({ ...needsReport, inventory_complete: true });
  await page.click("dialog.cluster-recovery[open] .cluster-recovery-inventory input");
  await pause(300);
  const inventoryCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "inventory_complete");
  assert.equal(inventoryCall.length, 1);
  assert.ok(!("facts" in inventoryCall[0].body), "inventory_complete sends no facts");
  assert.equal(inventoryCall[0].body.node, needsReport.nodes[0].node, "inventory_complete names a node of the session");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-inventory input")?.checked === true);
  recoveryMock.evidence = null;

  // Node access: the select over saved SSH connections, the DB name, and sudo;
  // saving posts the access row and never opens a connection.
  const accessRows = await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-access tbody tr", (els) => els.map((tr) => ({
    node: tr.dataset.node,
    db: tr.cells[1].textContent,
    options: [...(tr.querySelector("select")?.options || [])].map((o) => o.textContent),
    sudo: tr.querySelector("input[type=checkbox]")?.checked ?? null,
  })));
  assert.deepEqual(accessRows.map((r) => [r.node, r.db]), [["galera-1", "galera-1"], ["galera-2", "galera-2"], ["galera-3", "galera-3"]]);
  assert.deepEqual(accessRows[0].options, ["Not linked", "galera-1 ssh", "galera-2 ssh"], "the SSH select lists saved SSH connections");
  const nodeCallsBefore = recoveryCalls.filter((c) => c.kind === "node").length;
  const connectsBeforeAccess = connectCalls.length;
  await page.select("dialog.cluster-recovery[open] .cluster-recovery-access tr[data-node=galera-1] select", "ssh-1");
  await pause(300);
  const nodeCalls = recoveryCalls.filter((c) => c.kind === "node");
  assert.equal(nodeCalls.length, nodeCallsBefore + 1, "linking saves the access row");
  assert.equal(nodeCalls.at(-1).body.ssh_connection_id, "ssh-1");
  assert.equal(nodeCalls.at(-1).body.profile_id, galeraIds["galera-1"]);
  await page.evaluate(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-access tr[data-node=galera-2] input[type=checkbox]").click());
  await pause(300);
  assert.equal(recoveryCalls.filter((c) => c.kind === "node").at(-1).body.sudo, true, "the sudo choice saves");
  assert.equal(connectCalls.length, connectsBeforeAccess, "saving node access opens no connection");
  // SEC-F N1: the save sends exactly the five fields the server accepts (the
  // mock refuses anything else), and a refused save shows the server's error
  // while the control keeps the server state.
  assert.deepEqual(Object.keys(recoveryCalls.filter((c) => c.kind === "node").at(-1).body).sort(),
    ["connection", "profile_id", "sftp_state_dir", "ssh_connection_id", "sudo"], "N1: exactly the accepted fields");
  recoveryMock.nodeError = "Node access or installation changed. Collect again; nothing was run.";
  await page.evaluate(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-access tr[data-node=galera-3] input[type=checkbox]").click());
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-access-error", { visible: true });
  assert.match(await h.text("dialog.cluster-recovery[open] .cluster-recovery-access-error"), /Collect again; nothing was run\./);
  assert.equal(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-access tr[data-node=galera-3] input[type=checkbox]", (i) => i.checked),
    false, "N1: a refused save keeps the server state");
  recoveryMock.nodeError = null;

  // Needs evidence screenshots, light and dark at 1440 and 720.
  await layoutMatrix(page, l5bShots, "recovery-needs-evidence", { frame: "dialog.cluster-recovery[open]" });
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);

  // FX-5: the Needs evidence state in its fixed form (1440 light), then the
  // three display fixes. Start from a fresh collection of the needs report.
  recoveryMock.collect = needsReport;
  await closeRecovery();
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "light";
    try { localStorage.setItem("myflames.theme", "light"); } catch {}
  });
  await pause(300);
  await page.screenshot({ path: path.join(fx5Shots, "recovery-needs-evidence-1440-light.png") });
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });

  // UI-R3: the Refused reasons read like the node notes (the same computed
  // size and line height), not the dialog's default list font.
  const refusedStyle = await page.evaluate(() => {
    const read = (el) => { const s = getComputedStyle(el); return [s.fontSize, s.lineHeight]; };
    return { li: read(document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-refused li")),
      need: read(document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-need")) };
  });
  assert.deepEqual(refusedStyle.li, refusedStyle.need, "UI-R3: the Refused reasons read like the node notes");
  assert.equal(refusedStyle.li[0], "12px", "UI-R3: the small recovery text, not the default list font");

  // UI-R1: the inventory checkbox follows the server's inventory_complete.
  // A failed send reverts it and says why; in flight the control shows its
  // busy state and still reads the server state.
  recoveryMock.evidence = null;
  recoveryMock.evidenceDelay = 0;
  await page.click("dialog.cluster-recovery[open] .cluster-recovery-inventory input");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-evidence-error", { visible: true });
  assert.match(await h.text("dialog.cluster-recovery[open] .cluster-recovery-evidence-error"), /not armed/);
  assert.equal(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-inventory input", (i) => i.checked), false,
    "UI-R1: a failed confirmation reverts to the server report");
  recoveryMock.evidence = recoveryAnswer({ ...needsReport, inventory_complete: true });
  recoveryMock.evidenceDelay = 800;
  await page.click("dialog.cluster-recovery[open] .cluster-recovery-inventory input");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-inventory.is-busy");
  assert.equal(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-inventory input", (i) => i.checked), false,
    "UI-R1: in flight the checkbox still shows the server state");
  assert.equal(await page.$("dialog.cluster-recovery[open] .cluster-recovery-evidence-error"), null,
    "UI-R1: a new send clears the error");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-inventory input")?.checked === true);
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-inventory.is-busy"));
  recoveryMock.evidence = null;
  recoveryMock.evidenceDelay = 0;

  // UI-R2: the node card and the Node access table read one source, the
  // server node row. A saved connection never reads as "No database
  // connection" on the card while the table lists it; a component member
  // without one says "None in this group".
  recoveryMock.collect = recoveryAnswer({ nodes: [...needsReport.nodes,
    recoveryNode("galera-4", { node: "member:unsaved-g4", profile_id: null, sql: "none",
      sql_reason: "No database connection: myflames cannot read this node's state, position or flow control, and cannot desync, resync or bootstrap it." })] });
  await closeRecovery();
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  const cardAccess = await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-node", (els) => els.map((e) => ({
    node: e.dataset.node, access: e.querySelector(".cluster-recovery-node-access")?.textContent || "" })));
  assert.ok(cardAccess.find((r) => r.node === "galera-2").access.startsWith("Database not read"),
    "UI-R2: a saved connection the server could not read is Database not read, on card and table alike");
  assert.ok(cardAccess.find((r) => r.node === "galera-4").access.startsWith("No database connection"),
    "UI-R2: a member without a saved connection in the group says so");
  const accessDb = await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-access tbody tr", (els) => els.map((tr) => [tr.dataset.node, tr.cells[1].textContent]));
  assert.deepEqual(accessDb, [["galera-1", "galera-1"], ["galera-2", "galera-2"], ["galera-3", "galera-3"], ["galera-4", "None in this topology"]],
    "UI-R2: the table reads the server node rows, never the profiles list");

  // Ready: most advanced, the acknowledgement with its exact text, then
  // commands. The first use asks the mode; "Don't ask again" stores it.
  recoveryMock.collect = readyReport;
  await closeRecovery();
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  const readyText = await recoveryPanelText();
  assert.match(readyText, /Most advanced: galera-2 \(seqno 1234\)/);
  assert.match(readyText, /Bootstrap only galera-2\. Starting another node first can lose committed transactions\./);
  assert.match(readyText, /Confirm that no node or partition was bootstrapped separately and both quorum overrides/);
  recoveryMock.commands = { schema: "galera-recovery-1.0", session: "rec-1", node: readyReport.nodes[1].node,
    commands: [
      { id: "recover", purpose: "Recover only this stopped instance. Capture the entire invocation's stdout/stderr and actual exit status as one identified attempt; do not reuse a shared error log.",
        command: "mariadbd --defaults-file=/etc/database.cnf --wsrep-recover --user=dbadmin --datadir=/srv/database --wsrep-data-home-dir=/srv/provider --disable-log-error",
        argv: ["mariadbd", "--defaults-file=/etc/database.cnf", "--wsrep-recover", "--user=dbadmin", "--datadir=/srv/database", "--wsrep-data-home-dir=/srv/provider", "--disable-log-error"],
        sql: false, runs_on: "galera-2", writes: true, privileged: true, needs: null, runnable: true, runnable_reason: null,
        attempt_id: "1Z-q6uO3i7ZB_8ugB-RpmQ",
        paste_envelope: 'mariadbd --defaults-file=/etc/database.cnf --wsrep-recover --user=dbadmin --datadir=/srv/database --wsrep-data-home-dir=/srv/provider --disable-log-error; echo "myflames-attempt 1Z-q6uO3i7ZB_8ugB-RpmQ exit=$?"' },
      { id: "bootstrap", purpose: "Bootstrap the selected stopped mariadb.service instance once using its verified helper.",
        command: "galera_new_cluster", argv: ["galera_new_cluster"], sql: false, runs_on: "galera-2", writes: true, privileged: true, needs: null,
        requires_ack: "no_separate_bootstrap", acknowledgement: ACK_TEXT, runnable: true, runnable_reason: null },
      { id: "read_grastate", purpose: "Read grastate.dat from the provider directory; a running server needs a current SQL position.",
        command: "cat -- /srv/provider/grastate.dat", argv: ["cat", "--", "/srv/provider/grastate.dat"], sql: false, runs_on: "galera-2",
        writes: false, privileged: true, needs: null, runnable: false,
        runnable_reason: "cat is not one of the programs myflames runs over SSH." },
    ] };
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery-chooser[open]");
  assert.match(await h.text("dialog.cluster-recovery-chooser[open]"), /Show commands/);
  assert.match(await h.text("dialog.cluster-recovery-chooser[open]"), /Run over SSH after review/);
  await page.click("dialog.cluster-recovery-chooser[open] .checkbox input");
  await clickRecoveryButton("dialog.cluster-recovery-chooser[open] .sheet-buttons button", "Apply");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  assert.equal(await uiPreferenceRead("galera_host_commands"), "show", "Don't ask again stores the mode");
  assert.equal(await page.evaluate(() => localStorage.getItem("myflames.cluster.hostCommandsChosen")), "1", "the chooser was answered");
  const commandsCall = recoveryCalls.filter((c) => c.kind === "commands").at(-1);
  assert.ok(!("connection" in commandsCall.body), "commands is authorized by the session, not the connection");
  const commandList = await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-command", (els) => els.map((e) => ({
    purpose: e.querySelector(".cluster-recovery-purpose")?.textContent,
    blocks: [...e.querySelectorAll(".ops-pre code")].map((c) => c.textContent),
    hint: e.querySelector(".hint")?.textContent || null,
  })));
  assert.equal(commandList.length, 3);
  assert.ok(commandList[0].purpose.startsWith("Recover only this stopped instance"));
  assert.deepEqual(commandList[0].blocks.length, 1, "show mode lists only the paste envelope, not the bare command");
  assert.match(commandList[0].blocks[0], /myflames-attempt 1Z-q6uO3i7ZB_8ugB-RpmQ exit=\$\?/, "the envelope is the shown command");
  assert.equal(commandList[0].hint, "The last line lets myflames check the exit status of what you paste.");
  assert.deepEqual(commandList[1].blocks, ["galera_new_cluster"], "a row without an envelope shows its command");
  assert.equal(commandList[1].hint, null);
  assert.deepEqual(commandList[2].blocks, ["cat -- /srv/provider/grastate.dat"]);
  assert.ok(await page.$("dialog.cluster-recovery[open] .cluster-recovery-commands .cluster-recovery-paste textarea"), "the paste box follows the envelope");
  assert.equal(await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-command button", (els) =>
    els.filter((b) => b.textContent.trim() === "Run over SSH…").length), 0, "show mode has no Run buttons");

  // The acknowledgement: the checkbox sends ack and the answer adopts it.
  recoveryMock.evidence = recoveryAcked();
  await page.click("dialog.cluster-recovery[open] .cluster-recovery-ack input");
  await pause(300);
  const ackCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "ack");
  assert.equal(ackCall.length, 1);
  assert.equal(ackCall[0].body.node, readyReport.nodes[0].node, "ack names a node of the session");
  assert.ok(!("connection" in ackCall[0].body) && !("facts" in ackCall[0].body), "ack sends only session, node and kind");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-ack input")?.checked === true);
  recoveryMock.evidence = null;

  // Ready-with-commands screenshots.
  await layoutMatrix(page, l5bShots, "recovery-ready-commands", { frame: "dialog.cluster-recovery[open]" });
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);
  await closeRecovery();

  // SEC-F N3: applying a host-command mode always stores the server
  // preference; only "Don't ask again" skips the chooser next time. The Run
  // buttons follow the stored preference, never the session choice.
  await page.evaluate(() => { try { localStorage.removeItem("myflames.cluster.hostCommandsChosen"); } catch {} });
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery-chooser[open]");
  await page.click("dialog.cluster-recovery-chooser[open] .cluster-recovery-choice:nth-child(2) input");
  await clickRecoveryButton("dialog.cluster-recovery-chooser[open] .sheet-buttons button", "Apply");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  await page.waitForFunction(async () => {
    const reply = await fetch("/api/settings/ui", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Myflames-Token": localStorage.getItem("myflames.session-proof") || "" },
      body: "{}",
    }).then((r) => r.json());
    return reply.preferences?.galera_host_commands === "ssh_after_review";
  });
  assert.equal(await uiPreferenceRead("galera_host_commands"), "ssh_after_review", "N3: applying a mode always stores the server preference");
  assert.equal(await page.evaluate(() => localStorage.getItem("myflames.cluster.hostCommandsChosen")), null, "N3: only Don't ask again skips the chooser");
  assert.ok((await page.$$eval("dialog.cluster-recovery[open] .cluster-recovery-command button", (els) => els.map((b) => b.textContent.trim()))).includes("Run over SSH…"),
    "N3: the Run buttons follow the stored preference");
  await closeRecovery();

  // Settings: the Clusters section's Host commands select round-trips through
  // the preference, in screenshots too.
  await page.keyboard.down(MOD);
  await page.keyboard.press(",");
  await page.keyboard.up(MOD);
  await page.waitForSelector(".settings-page");
  await page.evaluate(() => [...document.querySelectorAll(".settings-nav .source-item")]
    .find((b) => b.textContent.trim() === "Clusters")?.click());
  await page.waitForSelector("#galera-host-commands");
  assert.match(await h.text(".settings-page"), /Host commands/);
  const settingsPreference = async () => page.$eval("#galera-host-commands", (s) => s.value);
  await page.select("#galera-host-commands", "ssh_after_review");
  await page.evaluate(async () => { await window.__myflamesFlushUiPreferences?.(); });
  assert.equal(await settingsPreference(), "ssh_after_review");
  assert.equal(await uiPreferenceRead("galera_host_commands"), "ssh_after_review", "the Settings select saves the mode");
  await page.select("#galera-host-commands", "show");
  await page.evaluate(async () => { await window.__myflamesFlushUiPreferences?.(); });
  assert.equal(await uiPreferenceRead("galera_host_commands"), "show", "the toggle round-trips back");
  await layoutMatrix(page, l5Shots, "settings-clusters", { frame: ".settings-panel" });
  await page.select("#galera-host-commands", "ssh_after_review");
  await page.evaluate(async () => { await window.__myflamesFlushUiPreferences?.(); });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".settings-page"));

  // Run over SSH after review: the typed guard holds Run back until the node
  // name matches; the outcome states "unknown: it may have run" plainly.
  recoveryMock.collect = { ...readyReport, mode: "ssh_after_review", acknowledged: true };
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  assert.equal(await page.$("dialog.cluster-recovery-chooser[open]"), null, "no chooser once the mode is stored");
  recoveryMock.review = { schema: "galera-recovery-1.0", session: "rec-1", node: readyReport.nodes[1].node, row_id: "bootstrap",
    token: "review-token-1", command: "galera_new_cluster", argv: ["galera_new_cluster"],
    ssh_target: "operator@galera-2.ssh.example:22", host_key_fingerprint: "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA",
    runs_as: "Runs as operator", typed: "galera-2",
    warnings: ["If gvwstate.dat is missing at execution: Host identity not proved: grastate UUID only. Type the node name to continue."],
    progress_id: "096d7d995666b7765309b0de04ad1ef5" };
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  const reviewText = await h.text("dialog.cluster-recovery-review[open]");
  assert.match(reviewText, /galera_new_cluster/);
  assert.match(reviewText, /operator@galera-2\.ssh\.example:22/);
  assert.match(reviewText, /SHA256:ZkAslGjFiUHdGf\/WUL8rQvkib4PTvQatUV0OUQSncCA/);
  assert.match(reviewText, /Runs as\s*operator/);
  assert.match(reviewText, /Host identity not proved: grastate UUID only\./);
  const runReady = () => page.$eval("dialog.cluster-recovery-review[open] .sheet-buttons .primary", (b) => b.disabled);
  assert.equal(await runReady(), true, "Run waits for the typed node name");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-1");
  assert.equal(await runReady(), true, "a wrong name does not enable Run");
  await page.$eval("dialog.cluster-recovery-review[open] input", (i) => { i.value = ""; i.dispatchEvent(new Event("input", { bubbles: true })); });
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  assert.equal(await runReady(), false, "the typed node name enables Run");
  const reviewShotName = "recovery-review";
  await layoutMatrix(page, l5Shots, reviewShotName, { frame: "dialog.cluster-recovery-review[open]" });
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);
  recoveryMock.run = { schema: "galera-recovery-1.0", session: "rec-1", node: readyReport.nodes[1].node, row_id: "bootstrap",
    status: "unknown", outcome: "unknown", message: "ssh exited 255, which is its own error.",
    audit_id: "17e2f9bcf8b24af296799cd5c000f18e", progress_id: "096d7d995666b7765309b0de04ad1ef5",
    result: { exit_code: 255, output: "Pseudo-terminal will not be allocated\nRead from socket failed\n", truncated: false,
      outcome: "unknown", reason: "ssh exited 255, which is its own error." },
    report: { ...readyReport, mode: "ssh_after_review", acknowledged: true } };
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome");
  const outcomeText = await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-outcome");
  assert.match(outcomeText, /Unknown: it may have run\./);
  assert.match(outcomeText, /ssh exited 255/);
  assert.match(outcomeText, /Pseudo-terminal will not be allocated/);
  const runCall = recoveryCalls.filter((c) => c.kind === "run").at(-1);
  assert.equal(runCall.body.token, "review-token-1");
  assert.equal(runCall.body.typed, "galera-2");
  assert.equal(runCall.body.row_id, "bootstrap");
  assert.equal(runCall.body.node, readyReport.nodes[1].node, "run names the session node key");
  assert.ok(!("connection" in runCall.body), "run is authorized by the session and token, not the connection");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));

  // A non-runnable row keeps its reason on a click; it never reviews.
  const reviewCallsBefore = recoveryCalls.filter((c) => c.kind === "review").length;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(3) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-why", { visible: true });
  assert.match(await h.text("dialog.cluster-recovery[open] .cluster-recovery-why"), /cat is not one of the programs myflames runs over SSH\./);
  assert.equal(recoveryCalls.filter((c) => c.kind === "review").length, reviewCallsBefore, "a non-runnable row never asks for a review");
  await closeRecovery();

  // SEC-F F2: the review sheet's Cancel posts recovery/cancel once and keeps
  // the may-have-run wording, and the run's final answer shows when it
  // arrives. Closing the sheet during a run posts cancel once too.
  const cancelCalls = () => recoveryCalls.filter((c) => c.kind === "cancel");
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  recoveryMock.run = { schema: "galera-recovery-1.0", session: "rec-1", node: readyReport.nodes[1].node, row_id: "bootstrap",
    status: "ok", outcome: "ok", message: null,
    audit_id: "27e2f9bcf8b24af296799cd5c000f18e", progress_id: "096d7d995666b7765309b0de04ad1ef5",
    result: { exit_code: 0, output: "Bootstrapped.\n", truncated: false, outcome: "ok", reason: null },
    report: { ...readyReport, mode: "ssh_after_review", acknowledged: true } };
  recoveryMock.runDelay = 1500;
  const cancelsBefore = cancelCalls().length;
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-status");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .cluster-recovery-status button", "Cancel");
  assert.match(await h.text("dialog.cluster-recovery-review[open]"), /may have run/, "F2: Cancel keeps the may-have-run wording");
  await pause(200);
  assert.equal(cancelCalls().length, cancelsBefore + 1, "F2: Cancel posts recovery/cancel once");
  assert.deepEqual(Object.keys(cancelCalls().at(-1).body).sort(), ["node", "session"], "F2: cancel sends only session and node");
  await page.waitForFunction(() => /Done \(exit 0\)\./.test(
    document.querySelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome")?.textContent || ""));
  assert.match(await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-outcome"), /Done \(exit 0\)\./,
    "F2: the run's final answer shows when it arrives after Cancel");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-status");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  await pause(200);
  assert.equal(cancelCalls().length, cancelsBefore + 2, "F2: closing the sheet during a run posts cancel once");
  await pause(1600);
  assert.equal(cancelCalls().length, cancelsBefore + 2, "F2: the dropped late answer does not cancel again");
  recoveryMock.runDelay = 0;

  // SEC-F N4: a refused run (HTTP 400, "Nothing was run.") shows as refused
  // with the server's message, never "may have run".
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  recoveryMock.runError = "This review is no longer available. Nothing was run.";
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome.is-error");
  const refusedRunText = await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-outcome");
  assert.match(refusedRunText, /Refused: This review is no longer available\. Nothing was run\./);
  assert.doesNotMatch(refusedRunText, /may have run/, "N4: an answered refusal is never may-have-run");
  assert.equal(await page.$("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown"), null,
    "SEC-F2: a refusal without a pending audit offers no acknowledgement");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  recoveryMock.runError = null;

  // C2-2: an HTTP 500 answer with outcome "unknown" (ui.py's RunOutcomeUnknown,
  // for example a parse failure after SSH started) reads "Unknown: it may have
  // run." with the server's message, never "Refused".
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  recoveryMock.runUnknown = "The run's answer could not be parsed after the command started.";
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome.is-unknown");
  const unknownRunText = await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-outcome");
  assert.match(unknownRunText, /Unknown: it may have run\./);
  assert.match(unknownRunText, /could not be parsed after the command started\./);
  assert.doesNotMatch(unknownRunText, /Refused/, "C2-2: an unknown outcome never reads Refused");
  assert.equal(await page.$("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown"), null,
    "C2-2: an answered unknown outcome offers no stuck-claim acknowledgement");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  recoveryMock.runUnknown = null;
  await closeRecovery();

  // SEC-F2 stuck claim: a review or a run refused with "This node has a
  // pending host-command audit" (cluster_recovery.py _pending) offers "Mark
  // the last run's outcome unknown…" for that node. It asks with the
  // confirmation sentence, then sends the outcome_unknown evidence; the
  // server's refusal (the wait) shows as text.
  const unknownCalls = () => recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "outcome_unknown");
  const unknownCallsBefore = unknownCalls().length;
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  recoveryMock.reviewError = "This node has a pending host-command audit. Check its outcome before another run. Nothing was run.";
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  assert.match(await h.text("dialog.cluster-recovery-review[open]"), /pending host-command audit/, "SEC-F2: the refused review shows the server's sentence");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown button", "Mark the last run's outcome unknown…");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery-review[open]")?.textContent
    .includes("myflames records its outcome as unknown"));
  assert.match(await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown"),
    /The last command on galera-2 may have run\. myflames records its outcome as unknown and lets you run a new command\./,
    "SEC-F2: the confirmation sentence names the node");
  assert.equal(unknownCalls().length, unknownCallsBefore, "SEC-F2: the sentence alone sends nothing");
  recoveryMock.evidenceError = "Wait at least 960 seconds after the command started before acknowledging an unknown outcome.";
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown .sheet-buttons button", "Record outcome unknown");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown .error", { visible: true });
  assert.match(await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown .error"),
    /Wait at least 960 seconds/, "SEC-F2: the server's refusal shows as text");
  assert.equal(unknownCalls().length, unknownCallsBefore + 1, "SEC-F2: the confirmed acknowledgement sends once");
  assert.deepEqual(Object.keys(unknownCalls().at(-1).body).sort(), ["kind", "node", "session"],
    "SEC-F2: outcome_unknown sends only session, node and kind");
  assert.equal(unknownCalls().at(-1).body.node, galeraIds["galera-2"], "SEC-F2: outcome_unknown names the session node key");
  recoveryMock.evidenceError = null;
  recoveryMock.evidence = { ...readyReport, mode: "ssh_after_review", acknowledged: true };
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown .sheet-buttons button", "Record outcome unknown");
  await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown")?.textContent
    .includes("Recorded: the outcome is unknown"));
  assert.equal(unknownCalls().length, unknownCallsBefore + 2, "SEC-F2: the accepted acknowledgement sends once more");
  recoveryMock.evidence = null;
  await clickRecoveryButton("dialog.cluster-recovery-review[open] > .sheet-buttons button", "Cancel");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));

  // A refused run over the same pending audit offers the acknowledgement too.
  recoveryMock.reviewError = null;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command:nth-of-type(2) button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  recoveryMock.runError = "This node has a pending host-command audit. Check its outcome before another run. Nothing was run.";
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome.is-error");
  assert.match(await h.text("dialog.cluster-recovery-review[open] .cluster-recovery-outcome"),
    /Refused: This node has a pending host-command audit\./);
  assert.ok(await page.$("dialog.cluster-recovery-review[open] .cluster-recovery-ack-unknown button"),
    "SEC-F2: a refused run offers the stuck-claim acknowledgement");
  recoveryMock.runError = null;
  await clickRecoveryButton("dialog.cluster-recovery-review[open] > .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  await closeRecovery();

  // Restart all: one plain instruction.
  recoveryMock.collect = recoveryAnswer({
    inventory_complete: true, acknowledged: false,
    nodes: [recoveryNode("galera-1", { running: false, evidence: recoveryEvidence("1234") }),
      recoveryNode("galera-2", { running: false, evidence: recoveryEvidence("1230") }),
      recoveryNode("galera-3", { running: false, evidence: recoveryEvidence("1220") })],
    plan: { decision: "restart_all", recommended: null, reasons: ["Every node reports the same state."] },
  });
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-restart");
  assert.match(await recoveryPanelText(), /Start every node normally\./);
  await closeRecovery();

  // SEC-F N2: the still-off confirmation sends the still_off evidence with
  // the server's exact needs sentence beside it, and the install form sends
  // typed installation facts, so a stopped cluster can reach a plan from the
  // UI. The sentences are galera_recovery._quorum_override_needs verbatim.
  const stillOffNeedSb = "Read the effective pc.ignore_sb setting from this node's provider and installation configuration and verify it is OFF before comparing transaction positions.";
  const stillOffNeedQuorum = "Read the effective pc.ignore_quorum setting from this node's provider and installation configuration and verify it is OFF before comparing transaction positions.";
  const stoppedReport = recoveryAnswer({
    inventory_complete: true,
    nodes: [
      recoveryNode("galera-1", { running: false, running_source: "attested",
        install: recoveryInstall({ kind: "systemd", unit: "mariadb.service", os_user: "mysql",
          datadir: "/var/lib/mysql", state_dir: "/var/lib/mysql",
          config: { "pc.ignore_sb": false, "pc.ignore_quorum": false, defaults_file: "/etc/mysql/my.cnf",
            wsrep_new_cluster: false, wsrep_cluster_address: "gcomm://192.168.90.2,192.168.90.3" },
          provenance: { kind: "user", unit: "user", os_user: "user", datadir: "sql", state_dir: "sql",
            "config.pc.ignore_sb": "sql", "config.pc.ignore_quorum": "sql", "config.defaults_file": "sql",
            "config.wsrep_new_cluster": "sql", "config.wsrep_cluster_address": "sql",
            at: "2026-11-29T05:05:27+00:00" } }),
        evidence: recoveryEvidence("1234", { source: "grastate", safe_to_bootstrap: true }),
        verdict: "most_advanced", why: "This node has the highest sequence number (1234) in the shared history." }),
      recoveryNode("galera-2", { running: false, running_source: "attested",
        needs: [stillOffNeedSb, stillOffNeedQuorum],
        evidence: recoveryEvidence("1230", { source: "grastate", safe_to_bootstrap: false }) }),
      recoveryNode("galera-3", { running: false, running_source: "attested",
        needs: [stillOffNeedSb, stillOffNeedQuorum],
        evidence: recoveryEvidence("1220", { source: "grastate", safe_to_bootstrap: false }) }),
    ],
    plan: { decision: "refuse", recommended: null, reasons: ["galera-2 and galera-3 have not confirmed their quorum overrides."] },
  });
  recoveryMock.collect = stoppedReport;
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  assert.equal(await page.$("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-1] .cluster-recovery-stilloff"), null,
    "N2: overrides already OFF need no still-off confirmation");
  const stillOffText = await h.text("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-stilloff");
  assert.ok(stillOffText.includes(stillOffNeedSb), "N2: the exact pc.ignore_sb sentence shows");
  assert.ok(stillOffText.includes(stillOffNeedQuorum), "N2: the exact pc.ignore_quorum sentence shows");
  // SEC-F2: each override need shows once, inside the confirmation box with
  // its button; the node's needs list drops the duplicates while it shows.
  for (const name of ["galera-2", "galera-3"]) {
    const rowText = await h.text(`dialog.cluster-recovery[open] .cluster-recovery-node[data-node=${name}]`);
    for (const need of [stillOffNeedSb, stillOffNeedQuorum]) {
      assert.equal(rowText.split(need).length - 1, 1, `SEC-F2: ${name} shows the override need once`);
    }
    const rowNeeds = await page.$$eval(`dialog.cluster-recovery[open] .cluster-recovery-node[data-node=${name}] .cluster-recovery-need`,
      (els) => els.map((e) => e.textContent));
    assert.ok(!rowNeeds.some((s) => /pc\.ignore_(sb|quorum)/.test(s)), `SEC-F2: ${name}'s needs list keeps no duplicates`);
  }
  await layoutMatrix(page, secShots, "recovery-stilloff", { frame: "dialog.cluster-recovery[open]" });
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);
  recoveryMock.evidence = recoveryAnswer({ ...stoppedReport, nodes: stoppedReport.nodes.map((n, i) => i === 1
    ? recoveryNode("galera-2", { running: false, running_source: "attested",
        install: recoveryInstall({ config: { "pc.ignore_sb": false, "pc.ignore_quorum": false } }),
        evidence: recoveryEvidence("1230", { source: "grastate", safe_to_bootstrap: false }) })
    : n) });
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-stilloff button",
    "pc.ignore_sb and pc.ignore_quorum stayed OFF on this node");
  await pause(300);
  const stillOffCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "still_off");
  assert.equal(stillOffCall.length, 1, "N2: the confirmation sends still_off once");
  assert.equal(stillOffCall[0].body.node, galeraIds["galera-2"], "N2: still_off names the session node key");
  assert.ok(!("facts" in stillOffCall[0].body) && !("text" in stillOffCall[0].body), "N2: still_off carries no facts or text");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-stilloff"));
  recoveryMock.evidence = null;

  // The install form: kind, unit, os_user, datadir, state_dir and the startup
  // facts (config.defaults_file, the --wsrep-new-cluster checkbox and
  // wsrep_cluster_address), plus engine and product only without SQL facts.
  // SEC-F2: every field has a visible label, and labels and inputs sit in one
  // aligned two-column grid that collapses to one column at 720 px.
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-3] .cluster-recovery-node-actions button", "Installation…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-install");
  assert.ok(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-install", (f) =>
    [...f.querySelectorAll("select")].some((s) => s.value === "mariadb|galera")),
    "N2: without SQL facts the form asks engine and product");
  const formLayout = await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-install", (f) => {
    const controls = [...f.querySelectorAll("input, select")];
    const grid = f.querySelector(".cluster-recovery-install-grid");
    return {
      controls: controls.length,
      labelled: controls.every((c) => !!c.id && !!f.querySelector(`label[for="${CSS.escape(c.id)}"]`)),
      cols: grid ? getComputedStyle(grid).gridTemplateColumns.split(" ").filter(Boolean).length : 0,
      labelLefts: new Set([...f.querySelectorAll(".cluster-recovery-install-grid > label")].map((l) => Math.round(l.getBoundingClientRect().left))).size,
      inputLefts: new Set([...f.querySelectorAll(".cluster-recovery-install-grid > input, .cluster-recovery-install-grid > select")]
        .map((c) => Math.round(c.getBoundingClientRect().left))).size,
    };
  });
  assert.ok(formLayout.controls >= 5, `SEC-F2: the form shows its fields: ${JSON.stringify(formLayout)}`);
  assert.ok(formLayout.labelled, "SEC-F2: every install field has a visible label, the selects included");
  assert.equal(formLayout.cols, 2, "SEC-F2: labels and inputs in a two-column grid");
  assert.equal(formLayout.labelLefts, 1, "SEC-F2: the labels share one fixed column");
  assert.equal(formLayout.inputLefts, 1, "SEC-F2: the inputs align in one column");
  await layoutMatrix(page, secShots, "recovery-install-form", { frame: "dialog.cluster-recovery[open]" });
  await layoutMatrix(page, sec2Shots, "recovery-install-form", { frame: "dialog.cluster-recovery[open]" });
  // The matrix ends at 720 px dark: the grid has collapsed to one column.
  const cols720 = await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-install-grid",
    (g) => getComputedStyle(g).gridTemplateColumns.split(" ").filter(Boolean).length);
  assert.equal(cols720, 1, "SEC-F2: the install form collapses to one column at 720 px");
  await page.evaluate(() => { delete document.documentElement.dataset.theme; });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);
  await page.select('dialog.cluster-recovery[open] .cluster-recovery-install select[aria-label="How it is installed"]', "systemd");
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="systemd unit for galera-3"]', "mariadb.service");
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="Operating-system user for galera-3"]', "mysql");
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="Data directory for galera-3"]', "/var/lib/mysql");
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="Provider state directory for galera-3"]', "/var/lib/mysql");
  await page.select('dialog.cluster-recovery[open] .cluster-recovery-install select[aria-label="Defaults file"]', "path");
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="Defaults file path for galera-3"]', "/etc/mysql/my.cnf");
  // C2-3: the startup facts the advisor requires (galera_recovery._config_problem).
  const newClusterBox = 'dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="This node starts without --wsrep-new-cluster for galera-3"]';
  assert.equal(await page.$eval(newClusterBox, (c) => c.checked), false, "C2-3: an unknown --wsrep-new-cluster starts unchecked");
  await page.click(newClusterBox);
  await page.type('dialog.cluster-recovery[open] .cluster-recovery-install input[aria-label="wsrep_cluster_address for galera-3"]', "gcomm://192.168.90.2,192.168.90.3");
  recoveryMock.evidence = stoppedReport;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-install .sheet-buttons button", "Save installation facts");
  await pause(300);
  const installCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "install");
  assert.equal(installCall.length, 1, "N2: the form sends the install evidence once");
  assert.equal(installCall[0].body.node, galeraIds["galera-3"], "N2: install names the session node key");
  assert.deepEqual(installCall[0].body.facts, {
    kind: "systemd", unit: "mariadb.service", os_user: "mysql", datadir: "/var/lib/mysql",
    state_dir: "/var/lib/mysql",
    config: { defaults_file: "/etc/mysql/my.cnf", wsrep_new_cluster: false,
      wsrep_cluster_address: "gcomm://192.168.90.2,192.168.90.3" },
    engine: "mariadb", product: "galera",
  }, "N2: the form sends exactly the typed facts the server accepts");
  assert.ok(!("text" in installCall[0].body), "N2: install carries no text");

  // C2-3: stating the node starts with --wsrep-new-cluster (check, then
  // uncheck) sends wsrep_new_cluster true; an untouched address sends nothing.
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-3] .cluster-recovery-node-actions button", "Installation…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-install");
  await page.click(newClusterBox);
  await page.click(newClusterBox);
  recoveryMock.evidence = stoppedReport;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-install .sheet-buttons button", "Save installation facts");
  await pause(300);
  const toggledCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "install").at(-1);
  assert.equal(toggledCall.body.facts.config.wsrep_new_cluster, true, "C2-3: an unchecked stated checkbox sends wsrep_new_cluster true");
  assert.ok(!("wsrep_cluster_address" in toggledCall.body.facts.config), "C2-3: an untouched address sends nothing");

  // C2-3: an untouched form sends no startup facts at all (unknown stays
  // unknown); the server keeps what it already has.
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button", "Installation…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-install");
  recoveryMock.evidence = stoppedReport;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-install .sheet-buttons button", "Save installation facts");
  await pause(300);
  const untouchedCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "install").at(-1);
  assert.ok(!("wsrep_new_cluster" in untouchedCall.body.facts.config), "C2-3: an untouched checkbox sends nothing");
  assert.ok(!("wsrep_cluster_address" in untouchedCall.body.facts.config), "C2-3: an empty address sends nothing");
  // With SQL facts the identity stays the SQL read's: no engine/product select.
  // SEC-F2 pre-fill: the form starts from the report node's install facts with
  // the "from the last read at <time>" provenance line, and a save sends
  // nothing the user never saw (no engine or product here).
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-1] .cluster-recovery-node-actions button", "Installation…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-install");
  assert.ok(!(await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-install", (f) =>
    [...f.querySelectorAll("select")].some((s) => s.value === "mariadb|galera"))),
    "N2: SQL facts keep engine and product out of the form");
  assert.match(await h.text("dialog.cluster-recovery[open] .cluster-recovery-install-provenance"),
    /Pre-filled from the last read at 2026-11-29T05:05:27\+00:00\./, "SEC-F2: the provenance line dates the pre-filled facts");
  const prefilled = await page.$eval("dialog.cluster-recovery[open] .cluster-recovery-install", (f) => ({
    kind: f.querySelector('select[aria-label="How it is installed"]')?.value,
    unit: f.querySelector('input[aria-label="systemd unit for galera-1"]')?.value ?? null,
    osUser: f.querySelector('input[aria-label="Operating-system user for galera-1"]')?.value,
    datadir: f.querySelector('input[aria-label="Data directory for galera-1"]')?.value,
    stateDir: f.querySelector('input[aria-label="Provider state directory for galera-1"]')?.value,
    defaults: f.querySelector('select[aria-label="Defaults file"]')?.value,
    defaultsPath: f.querySelector('input[aria-label="Defaults file path for galera-1"]')?.value ?? null,
    withoutNewCluster: f.querySelector('input[aria-label="This node starts without --wsrep-new-cluster for galera-1"]')?.checked,
    clusterAddress: f.querySelector('input[aria-label="wsrep_cluster_address for galera-1"]')?.value,
  }));
  assert.deepEqual(prefilled, { kind: "systemd", unit: "mariadb.service", osUser: "mysql",
    datadir: "/var/lib/mysql", stateDir: "/var/lib/mysql", defaults: "path", defaultsPath: "/etc/mysql/my.cnf",
    withoutNewCluster: true, clusterAddress: "gcomm://192.168.90.2,192.168.90.3" },
    "SEC-F2: the form pre-fills what the server knows for the node");
  recoveryMock.evidence = stoppedReport;
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-install .sheet-buttons button", "Save installation facts");
  await pause(300);
  const prefillCall = recoveryCalls.filter((c) => c.kind === "evidence" && c.body.kind === "install").at(-1);
  assert.deepEqual(prefillCall.body.facts, {
    kind: "systemd", unit: "mariadb.service", os_user: "mysql", datadir: "/var/lib/mysql",
    state_dir: "/var/lib/mysql",
    config: { defaults_file: "/etc/mysql/my.cnf", wsrep_new_cluster: false,
      wsrep_cluster_address: "gcomm://192.168.90.2,192.168.90.3" },
  }, "SEC-F2: a pre-filled form sends exactly the shown facts, never a hidden field");
  assert.ok(!("engine" in prefillCall.body.facts) && !("product" in prefillCall.body.facts),
    "SEC-F2: engine and product are not sent from a form that never showed them");
  recoveryMock.evidence = null;
  await closeRecovery();

  // Stale evidence says "Collect again before acting" and Collect again reads
  // through the session.
  recoveryMock.collect = { ...readyReport, collected_at: new Date(Date.now() - 10 * 60 * 1000).toISOString() };
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-stale");
  assert.match(await h.text("dialog.cluster-recovery[open] .cluster-recovery-stale"), /collect again before acting/);
  const collectsBeforeStale = recoveryCollectCalls();
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-stale button", "Collect again");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready");
  await pause(200);
  assert.equal(recoveryCollectCalls(), collectsBeforeStale + 1, "Collect again reads through the session");
  assert.equal(recoveryCalls.filter((c) => c.kind === "collect").at(-1).body.session, "rec-1");
  await closeRecovery();

  // The failure state on a Group connection offers "Recover a stopped
  // cluster…"; an individual connection gets neither entry point. The failure
  // state needs no report at all, which only a fresh shell has: reload first,
  // and arm the failing read before the group opens (its open read would
  // otherwise succeed and leave a report).
  state.fallback = { status: 400, body: { error: "mysql client exited 1: ERROR 2003 (HY000): Can't connect to MySQL server on '192.168.90.2' (61)" } };
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector(nav, { visible: true });
  await openConnectionPicker(page);
  for (const n of ["rec-1", "rec-2"]) recoveryIds[n] = await connectionOption(page, n);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await openConnectionPicker(page);
  await page.click('.window-toolbar button[aria-label="Open topology recovery"]');
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await page.waitForFunction(() => /recovery/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
  await openClusterTab();
  await h.refresh();
  await page.waitForSelector(`${view} .view-empty`);
  const failureButtons = await page.$$eval(`${view} .view-empty button`, (els) => els.map((b) => b.textContent.trim()));
  assert.ok(failureButtons.includes("Retry"));
  assert.ok(failureButtons.includes("Recover a stopped cluster…"), "the failure state on a topology offers the recovery entry");
  assert.ok(failureButtons.includes("Cluster actions…"), "the failure state on a topology replaces Bootstrap Primary… with Cluster actions…");
  assert.ok(!failureButtons.includes("Bootstrap Primary…"), "Bootstrap Primary… is removed from the cluster view failure state");
  recoveryMock.collect = readyReport;
  await openRecoveryByText("Recover a stopped cluster…");
  assert.equal(
    await page.$eval('[aria-label="Topology sections"] button[data-value="actions"]', (b) => b.getAttribute("aria-pressed")),
    "true",
    "Recover a stopped cluster… switches to the Cluster actions tab",
  );
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  assert.match(await recoveryPanelText(), /Full Galera use needs a database connection and an SSH connection for every node\./);
  await closeRecovery();
  // Failed state "Cluster actions…" switches to the actions tab without opening Recovery.
  await openClusterTab();
  await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .view-empty button`)]
    .find((b) => b.textContent.trim() === "Cluster actions…")?.click(), view);
  await page.waitForSelector('[data-testid="topology-cluster-actions"]', { visible: true });
  assert.equal(
    await page.$eval('[aria-label="Topology sections"] button[data-value="actions"]', (b) => b.getAttribute("aria-pressed")),
    "true",
    "Cluster actions… in the failed state switches to the actions tab",
  );
  assert.equal(await page.$("dialog.cluster-recovery[open]"), null, "Cluster actions… does not open Recovery");
  // A topology never read (no saved identity, so its kind is unknown) has no
  // Cluster actions tab yet, but its failed state still opens the Recovery
  // advisor: a stopped cluster never read stays recoverable.
  await openConnectionPicker(page);
  for (const n of ["unread-1", "unread-2"]) unreadIds[n] = await connectionOption(page, n);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await openConnectionPicker(page);
  await page.click('.window-toolbar button[aria-label="Open topology unread"]');
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await page.waitForFunction(() => /unread/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
  await openClusterTab();
  await h.refresh();
  await page.waitForSelector(`${view} .view-empty`);
  const unreadButtons = await page.$$eval(`${view} .view-empty button`, (els) => els.map((b) => b.textContent.trim()));
  assert.ok(unreadButtons.includes("Recover a stopped cluster…"), "a topology never read keeps the recovery entry");
  assert.ok(!unreadButtons.includes("Cluster actions…"), "no Cluster actions pointer before the cluster kind is known");
  assert.equal(await page.$('[aria-label="Topology sections"] button[data-value="actions"]'), null, "no Cluster actions tab before the kind is known");
  await openRecoveryByText("Recover a stopped cluster…");
  assert.equal(await page.$eval('[aria-label="Topology sections"] button[data-value="cluster"]', (b) => b.getAttribute("aria-pressed")), "true",
    "the advisor opens over the Cluster tab when there is no Cluster actions tab");
  await closeRecovery();
  const recoveryCallsBeforeSolo = recoveryCalls.length;
  await chooseConnection(page, await connectionOption(page, "Loner"));
  await pause(300);
  await h.refresh();
  await page.waitForSelector(`${view} .view-empty`);
  const soloButtons = await page.$$eval(`${view} .view-empty button`, (els) => els.map((b) => b.textContent.trim()));
  assert.ok(soloButtons.includes("Retry"));
  assert.ok(!soloButtons.includes("Recover a stopped cluster…"), "no recovery entry outside a topology");
  assert.ok(!soloButtons.includes("Cluster actions…"), "no Cluster actions pointer outside a topology");
  await refreshTo(nonPrimaryGroupReport);
  await pause(300);
  assert.equal(await page.$(`${view} .cluster-recovery-open`), null, "an individual connection never lists the advisor");
  assert.equal(await page.$(`${view} .cluster-service-pointer`), null, "an individual connection never shows the service pointer");
  assert.equal(recoveryCalls.length, recoveryCallsBeforeSolo, "no recovery request on an individual connection");

  // Hostile text: node names, plan reasons and run output render as bounded
  // text only, never as elements, and never push the page sideways.
  await openGaleraGroup();
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-ok"];
  await refreshTo(nonPrimaryGroupReport);
  const recImg = '<img src=x onerror="window.__recInject=1">';
  const recScript = '</div><script>window.__recInject=2</scr' + 'ipt>';
  recoveryMock.collect = recoveryAnswer({
    nodes: [
      recoveryNode(`galera-1${recImg}`, { ssh: "linked", limits: [`${recScript} limit text`], needs: [`Paste ${recImg}`] }),
      recoveryNode("galera-2", { running: false, evidence: recoveryEvidence("1234") }),
    ],
    plan: { decision: "refuse", recommended: null, reasons: [`${recImg} is ahead of this node.`, `${recScript} refusal`] },
  });
  recoveryMock.review = { schema: "galera-recovery-1.0", session: "rec-1", node: `galera-1${recImg}`, row_id: "recover",
    token: "tok", command: recImg, argv: ["mysqld", "--wsrep-recover"], ssh_target: `ops@${recScript}:22`,
    host_key_fingerprint: "SHA256:x", runs_as: "Runs as ops", typed: "galera-2", warnings: [`warning ${recImg}`],
    progress_id: "0f0e0d0c0b0a09988776655443322110" };
  recoveryMock.commands = { schema: "galera-recovery-1.0", session: "rec-1", node: `galera-1${recImg}`,
    commands: [{ id: "recover", purpose: `Purpose ${recImg}`, command: "mysqld --wsrep-recover", argv: ["mysqld", "--wsrep-recover"],
      sql: false, runs_on: "galera-2", writes: true, privileged: true, needs: null, runnable: true, runnable_reason: null }] };
  recoveryMock.run = { schema: "galera-recovery-1.0", session: "rec-1", node: `galera-1${recImg}`, row_id: "recover",
    status: "error", outcome: "error", message: `Failed ${recScript}`, audit_id: "a1", progress_id: "0f0e0d0c0b0a09988776655443322110",
    result: { exit_code: 1, output: `${recImg}\n${recScript}`, truncated: false, outcome: "error", reason: `Failed ${recScript}` },
    report: recoveryAnswer() };
  recoveryMock.collect.mode = "ssh_after_review";
  await openRecoveryByText("Recovery advisor…");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes");
  const hostileText = await recoveryPanelText();
  assert.ok(hostileText.includes("<img src=x"), "hostile text renders as text");
  assert.equal(await page.$$eval("dialog.cluster-recovery[open] img, dialog.cluster-recovery[open] script", (els) => els.length), 0, "no element injected into the panel");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-node-actions button", "Show commands");
  await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands");
  await clickRecoveryButton("dialog.cluster-recovery[open] .cluster-recovery-command button", "Run over SSH…");
  await page.waitForSelector("dialog.cluster-recovery-review[open]");
  await page.type("dialog.cluster-recovery-review[open] input", "galera-2");
  await page.click("dialog.cluster-recovery-review[open] .sheet-buttons .primary");
  await page.waitForSelector("dialog.cluster-recovery-review[open] .cluster-recovery-outcome");
  assert.ok((await h.text("dialog.cluster-recovery-review[open]")).includes("</div><script>"), "hostile output renders as text");
  assert.equal(await page.$$eval("dialog.cluster-recovery-review[open] img, dialog.cluster-recovery-review[open] script", (els) => els.length), 0, "no element injected into the review");
  assert.equal(await page.evaluate(() => window.__recInject || 0), 0, "no hostile text executes");
  assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0,
    "hostile text stays inside the window");
  await clickRecoveryButton("dialog.cluster-recovery-review[open] .sheet-buttons button", "Close");
  await page.waitForFunction(() => !document.querySelector("dialog.cluster-recovery-review[open]"));
  await closeRecovery();
  await openClusterTab();

  // U-3: at 720 px the "Last N s" block keeps its two-column definition grid.
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-busy"];
  await refreshTo(galeraGroupReport);
  await page.waitForSelector(`${view} .cluster-window`);
  await page.setViewport({ width: 720, height: 520 });
  await pause(300);
  const grid720 = await page.$eval(`${view} .cluster-window .inspector-fields`, (dl) => {
    const cols = getComputedStyle(dl).gridTemplateColumns.split(" ").filter(Boolean);
    const firstDt = dl.querySelector("dt");
    const firstDd = dl.querySelector("dd");
    const dtTop = firstDt.getBoundingClientRect().top;
    const ddTop = firstDd.getBoundingClientRect().top;
    return { cols: cols.length, sameRow: Math.abs(dtTop - ddTop) < 2 };
  });
  assert.equal(grid720.cols, 2, `U-3: two-column grid at 720 px: ${JSON.stringify(grid720)}`);
  assert.equal(grid720.sameRow, true, "U-3: label and value share one row at 720 px");
  assert.ok((await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)) <= 0,
    "no horizontal page scroll at 720 px with the window block");
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(250);

  // ---- Remote management phases 2-3: Cluster pointers and Cluster actions tab ----
  sshMock.connections = [
    ...sshMock.connections,
    { id: "ssh-3", name: "galera-3 ssh", host: "192.168.80.14", port: 22, user: "ops", auth: "agent", key_path: "", has_secret: false, remote_dir: "", local_dir: "", updated: "2026-11-28T10:00:00Z" },
  ];
  const soloIdRemote = await connectionOption(page, "Solo");
  const reloadClusterLinks = async (links, report = galeraGroupReport) => {
    remoteMock.links = links;
    await h.server();
    await answer(report);
    await openClusterTab();
    await page.waitForSelector(`${view} .cluster-topology`);
    await pause(250);
  };
  const openActionsTabFromPointer = async () => {
    await page.waitForSelector(`${view} .cluster-service-pointer button`, { visible: true });
    await page.click(`${view} .cluster-service-pointer button`);
    await page.waitForSelector('[data-testid="topology-cluster-actions"]', { visible: true });
    assert.equal(
      await page.$eval('[aria-label="Topology sections"] button[data-value="actions"]', (b) => b.getAttribute("aria-pressed")),
      "true",
      "Cluster actions… pointer switches to the actions tab",
    );
  };
  const makeRemotePlan = ({
    action,
    label,
    profileId,
    profileName,
    unit = "mariadb.service",
    command = `sudo -n -- systemctl restart ${unit}`,
    commands = null,
    typedGuard = profileName,
    policyKind = "production",
    policyText = "Type the connection name to confirm.",
    warnings = ["This restarts the database server on the host."],
    clusterImpact = { kind: "galera", action, quorum_before: true, quorum_after: true },
    token = `tok-${action}-1`,
    progressId = "d".repeat(32),
  }) => ({
    schema: "remote-action-plan-1.0",
    action,
    label,
    profile_id: profileId,
    profile_name: profileName,
    ssh_connection_id: "ssh-1",
    ssh_target: "ops@192.168.80.12:22",
    host_key_fingerprint: "SHA256:ClusterRemoteTestKey",
    runs_as: "root via sudo -n",
    unit,
    sudo: {
      ok: true,
      matched_command: command,
      line: `ops ALL=(root) NOPASSWD: /usr/bin/${command.replace(/^sudo -n -- /, "")}`,
    },
    proof: {
      mode: "live",
      status: "proved",
      detail: "Matched live node identity and systemd unit.",
      fragment_path: `/usr/lib/systemd/system/${unit}`,
      timeout_stop_s: 90,
      timeout_start_s: 90,
    },
    commands: commands || [{ profile_id: profileId, profile_name: profileName, unit, argv: command.split(" "), command }],
    cluster_impact: clusterImpact,
    typed_guard: typedGuard,
    review_token: token,
    progress_id: progressId,
    warnings,
    policy: {
      action: typedGuard ? "confirm" : "review",
      kind: policyKind,
      requires_typed_confirmation: Boolean(typedGuard),
      text: policyText,
    },
  });
  const tcaRoot = '[data-testid="topology-cluster-actions"]';
  const tcaWholeSel = `${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .review-actions > button`;
  const tcaMemberSel = (profileId) => `${tcaRoot} [data-member-actions="${profileId}"] .review-actions > button`;
  const clickActionButton = async (sel, label) => {
    await page.evaluate((s, lbl) => {
      const btn = [...document.querySelectorAll(s)].find((b) => b.textContent.trim() === lbl);
      if (!btn) throw new Error(`Missing action button ${lbl} in ${s}`);
      btn.click();
    }, sel, label);
  };
  const remoteSheetSel = "dialog.remote-action-sheet[open]";

  // 1. Cluster view pointers: overview and member inspector point to Cluster actions
  //    instead of duplicating Restart/Stop/Start buttons.
  await reloadClusterLinks([], galeraGroupReport);
  assert.ok(await page.$(`${view} .cluster-service-pointer`), "overview shows Service commands pointer");
  assert.equal(await page.$eval(`${view} .cluster-service-pointer .cluster-row-label`, (e) => e.textContent.trim()), "Service commands · the whole cluster");
  assert.equal(await page.$eval(`${view} .cluster-service-pointer button`, (e) => e.textContent.trim()), "Cluster actions…");

  // Member inspector shows Service commands pointer and no Restart/Stop/Start buttons.
  await h.select(`${view} .cluster-card[data-row-key="${m2.key}"]`);
  const inspectorText = await h.text(".view-inspector");
  assert.match(inspectorText, /Service commands/);
  assert.match(inspectorText, /Restart, stop and start this node from Cluster actions\./);
  const inspectorBtns = await page.$$eval(".view-inspector button", (els) => els.map((b) => b.textContent.trim()));
  assert.ok(inspectorBtns.includes("Cluster actions…"), "member inspector offers Cluster actions…");
  for (const forbidden of ["Restart…", "Stop…", "Start…", "Start / Rejoin…"]) {
    assert.ok(!inspectorBtns.includes(forbidden), `member inspector has no ${forbidden} button`);
  }
  // Clicking the member inspector's Cluster actions… switches to the actions tab.
  await clickActionButton(".view-inspector .inspector-block button", "Cluster actions…");
  await page.waitForSelector(tcaRoot, { visible: true });
  assert.equal(
    await page.$eval('[aria-label="Topology sections"] button[data-value="actions"]', (b) => b.getAttribute("aria-pressed")),
    "true",
    "member inspector Cluster actions… switches to the actions tab",
  );
  await openClusterTab();
  await backToList();
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));

  // Unlinked Galera topology on Cluster actions tab: Whole cluster and member
  // buttons stay visible with aria-disabled="true" and explain why (never calling /plan).
  await openActionsTabFromPointer();
  await page.waitForSelector(tcaWholeSel, { visible: true });
  const wholeStatesUnlinked = await page.$$eval(tcaWholeSel, (els) =>
    els.map((b) => ({ label: b.textContent.trim(), disabled: b.getAttribute("aria-disabled") })),
  );
  assert.deepEqual(wholeStatesUnlinked, [
    { label: "Rolling restart…", disabled: "true" },
    { label: "Bootstrap Primary…", disabled: "true" },
  ]);
  const plansBeforeActionsDisabled = remoteCalls.plan.length;
  await clickActionButton(tcaWholeSel, "Rolling restart…");
  await page.waitForSelector(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .cluster-action-why:popover-open`, { visible: true });
  const unlinkedRollWhy = await h.text(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .cluster-action-why:popover-open`);
  assert.match(unlinkedRollWhy, /galera-1 \(not linked\)/);
  assert.match(unlinkedRollWhy, /galera-2 \(not linked\)/);
  assert.match(unlinkedRollWhy, /galera-3 \(not linked\)/);
  await clickActionButton(tcaWholeSel, "Rolling restart…");
  await page.waitForFunction(() => !document.querySelector(".cluster-action-why:popover-open"));

  const m1Sel = tcaMemberSel(galeraIds["galera-1"]);
  const unlinkedM1 = await page.$$eval(m1Sel, (els) =>
    els.map((b) => ({ label: b.textContent.trim(), disabled: b.getAttribute("aria-disabled") })),
  );
  assert.deepEqual(unlinkedM1, [
    { label: "Restart…", disabled: "true" },
    { label: "Stop…", disabled: "true" },
    { label: "Start / Rejoin…", disabled: "true" },
  ]);
  await clickActionButton(m1Sel, "Restart…");
  await page.waitForSelector(`${tcaRoot} [data-member-actions="${galeraIds["galera-1"]}"] .cluster-action-why:popover-open`, { visible: true });
  assert.match(
    await h.text(`${tcaRoot} [data-member-actions="${galeraIds["galera-1"]}"] .cluster-action-why:popover-open`),
    /No SSH connection is linked/,
  );
  assert.equal(remoteCalls.plan.length, plansBeforeActionsDisabled, "disabled Cluster actions buttons never call /plan");
  await clickActionButton(m1Sel, "Restart…");
  await page.waitForFunction(() => !document.querySelector(".cluster-action-why:popover-open"));

  // Stale SSH link on galera-1 explains that the saved endpoint changed.
  await reloadClusterLinks([
    { profile_id: galeraIds["galera-1"], ssh_connection_id: "ssh-1", ssh_name: "galera-1 ssh", host_key_fingerprint: "SHA256:g1", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "stale" },
  ], galeraGroupReport);
  await openActionsTabFromPointer();
  await clickActionButton(m1Sel, "Stop…");
  await page.waitForSelector(`${tcaRoot} [data-member-actions="${galeraIds["galera-1"]}"] .cluster-action-why:popover-open`, { visible: true });
  assert.match(
    await h.text(`${tcaRoot} [data-member-actions="${galeraIds["galera-1"]}"] .cluster-action-why:popover-open`),
    /stale/i,
  );
  await clickActionButton(m1Sel, "Stop…");
  await page.waitForFunction(() => !document.querySelector(".cluster-action-why:popover-open"));

  // 2. Non-Galera topology also shows the overview pointer; single server shows no service buttons or pointer.
  await openConnectionPicker(page);
  await page.click('.window-toolbar button[aria-label="Open topology production"]');
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await page.waitForFunction(() => /production/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
  await answer(R["ic-8.4-healthy"]);
  await openClusterTab();
  await page.waitForFunction((sel) => /InnoDB Cluster mfcluster/.test(document.querySelector(`${sel} .summary-line`)?.textContent || "") && !document.querySelector(`${sel} .spinner`), {}, view);
  await page.waitForSelector(`${view} .cluster-service-pointer`, { visible: true });
  assert.ok(await page.$(`${view} .cluster-service-pointer`), "InnoDB Cluster on a topology also shows the Service commands pointer");

  // Single server (Solo): no service pointer and no service buttons on Galera or InnoDB Cluster.
  remoteMock.links = [
    { profile_id: soloIdRemote, ssh_connection_id: "ssh-1", ssh_name: "solo ssh", host_key_fingerprint: "SHA256:solo", unit: "mysql.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
  ];
  await chooseConnection(page, soloIdRemote);
  await refreshTo(R["galera-11.8-healthy"]);
  assert.equal(await page.$(`${view} .cluster-service-pointer`), null, "single server Galera has no service pointer");
  await h.select(`${view} .cluster-card[data-row-key="${m1.key}"]`);
  const soloGaleraInspector = await h.text(".view-inspector");
  assert.equal(soloGaleraInspector.includes("Service commands"), false, "single server member inspector has no Service commands section");
  const soloGaleraBtns = await page.$$eval(".view-inspector button", (els) => els.map((b) => b.textContent.trim()));
  for (const forbidden of ["Cluster actions…", "Restart…", "Stop…", "Start…", "Start / Rejoin…"]) {
    assert.ok(!soloGaleraBtns.includes(forbidden), `single server Galera inspector has no ${forbidden}`);
  }
  await backToList();
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));

  await refreshTo(R["ic-8.4-healthy"]);
  assert.equal(await page.$(`${view} .cluster-service-pointer`), null, "single server InnoDB Cluster has no service pointer");
  const icPrimary = R["ic-8.4-healthy"].members.find((m) => m.local);
  await h.select(`${view} .cluster-card[data-row-key="${icPrimary.key}"]`);
  assert.equal((await h.text(".view-inspector")).includes("Service commands"), false, "single server IC inspector has no Service commands section");
  await backToList();
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector(".view-inspector"));

  // 3. Linked Galera topology on Cluster actions tab: layout matrix screenshots,
  //    Stop…, Start / Rejoin… (galera_rejoin), refusal & pending_audit acknowledge.
  const allGaleraLinks = [
    { profile_id: galeraIds["galera-1"], ssh_connection_id: "ssh-1", ssh_name: "galera-1 ssh", host_key_fingerprint: "SHA256:g1", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
    { profile_id: galeraIds["galera-2"], ssh_connection_id: "ssh-2", ssh_name: "galera-2 ssh", host_key_fingerprint: "SHA256:g2", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
    { profile_id: galeraIds["galera-3"], ssh_connection_id: "ssh-3", ssh_name: "galera-3 ssh", host_key_fingerprint: "SHA256:g3", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
  ];
  remoteMock.links = allGaleraLinks;
  peersMock.body = peersAnswer();
  windowMock.body = R["window-galera-ok"];
  await openGaleraGroup();
  await refreshTo(galeraGroupReport);
  await page.waitForSelector(`${view} .cluster-peers`);
  await openActionsTabFromPointer();

  const m2Sel = tcaMemberSel(galeraIds["galera-2"]);
  await page.waitForSelector(m2Sel, { visible: true });
  const linkedM2 = await page.$$eval(m2Sel, (els) =>
    els.map((b) => ({ label: b.textContent.trim(), disabled: b.getAttribute("aria-disabled") })),
  );
  assert.deepEqual(linkedM2, [
    { label: "Restart…", disabled: "false" },
    { label: "Stop…", disabled: "false" },
    { label: "Start / Rejoin…", disabled: "false" },
  ]);

  // Screenshots of Cluster actions at 1440 and 720 px, light and dark.
  await layoutMatrix(page, rmUiclShots, "cluster-actions-tab", { frame: tcaRoot });
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "light";
    try { localStorage.setItem("myflames.theme", "light"); } catch {}
  });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(200);

  // Stop… confirms and completes on galera-2.
  remoteMock.planReply = (body) => ({
    status: 200,
    body: makeRemotePlan({
      action: body.action,
      label: "Stop Galera service",
      profileId: body.profile_id,
      profileName: "galera-2",
      command: "sudo -n -- systemctl stop mariadb.service",
      typedGuard: "galera-2",
    }),
  });
  remoteMock.runHandler = (body) => ({
    status: 200,
    body: {
      schema: "remote-action-result-1.0",
      action: "service_stop",
      status: "done",
      outcome: "ok",
      message: "Stopped mariadb.service on galera-2 while Primary keeps quorum.",
      audit_id: 501,
      progress_id: body.progress_id,
      steps: [{ profile_id: galeraIds["galera-2"], unit: "mariadb.service", command: "sudo -n -- systemctl stop mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", main_pid: null, sql_answered: false, proof_status: "proved" } }],
      after_report: null,
    },
  });
  await clickActionButton(m2Sel, "Stop…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  assert.equal(remoteCalls.plan.at(-1).action, "service_stop");
  assert.equal(remoteCalls.plan.at(-1).profile_id, galeraIds["galera-2"]);
  await page.type(`${remoteSheetSel} .action-typed input`, "galera-2");
  await page.click(`${remoteSheetSel} .sheet-buttons button.danger-solid`);
  await page.waitForSelector(`${remoteSheetSel} .action-outcome[data-status="done"]`, { visible: true });
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Close)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);
  const stopInlineOutcome = await h.text(`${tcaRoot} [data-member-actions="${galeraIds["galera-2"]}"] [data-testid="conn-inspector-outcome"]`);
  assert.match(stopInlineOutcome, /Done/);
  assert.match(stopInlineOutcome, /Stopped mariadb\.service on galera-2/);

  // Start / Rejoin… in a Galera topology plans galera_rejoin.
  remoteMock.planReply = (body) => ({
    status: 200,
    body: makeRemotePlan({
      action: body.action,
      label: "Start and rejoin Galera node",
      profileId: body.profile_id,
      profileName: "galera-2",
      command: "sudo -n -- systemctl start mariadb.service",
      typedGuard: "galera-2",
    }),
  });
  await clickActionButton(m2Sel, "Start / Rejoin…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  assert.equal(remoteCalls.plan.at(-1).action, "galera_rejoin");
  const runsBeforeCancel = remoteCalls.run.length;
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Cancel)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);
  // Cancel on the Cluster actions tab revokes the unused review token and runs nothing.
  for (let i = 0; i < 50 && !remoteCalls.revoke.some((b) => b.review_token === "tok-galera_rejoin-1"); i++) await pause(20);
  assert.ok(remoteCalls.revoke.some((b) => b.review_token === "tok-galera_rejoin-1"), "Cancel revokes the galera_rejoin review token");
  assert.equal(remoteCalls.run.length, runsBeforeCancel, "Cancel runs nothing");

  // Plan refusal (pending_audit) renders inline error + Acknowledge unknown outcome button.
  remoteMock.planReply = () => ({
    status: 400,
    body: {
      error: "A previous host action on galera-2 has an unknown outcome.",
      code: "pending_audit",
      fix: "Confirm whether the command finished, then click Acknowledge unknown outcome.",
      sudoers_line: null,
    },
  });
  await clickActionButton(m2Sel, "Restart…");
  const m2Refusal = `${tcaRoot} [data-member-actions="${galeraIds["galera-2"]}"] .service-action-refusal`;
  await page.waitForSelector(m2Refusal, { visible: true });
  assert.match(await h.text(m2Refusal), /unknown outcome/i);
  await page.click(`${m2Refusal} button.button`);
  await page.waitForSelector(`${tcaRoot} [data-member-actions="${galeraIds["galera-2"]}"] .service-action-notice`, { visible: true });
  assert.equal(remoteCalls.acknowledge.at(-1).profile_id, galeraIds["galera-2"]);

  // 4. Whole cluster on Cluster actions tab: Recovery advisor entry, Rolling restart…
  //    sheet polish + screenshots + partial / unknown / development runs.
  recoveryMock.collect = readyReport;
  await page.click(`${tcaRoot} button[data-action="topology-recovery"]`);
  await page.waitForSelector("dialog.cluster-recovery[open]", { visible: true });
  await closeRecovery();

  const rollingPlanBody = ({ typedGuard = "galera", policyKind = "production" } = {}) =>
    makeRemotePlan({
      action: "galera_rolling_restart",
      label: "Rolling restart Galera cluster",
      profileId: galeraIds["galera-1"],
      profileName: "galera-1",
      unit: "mariadb.service",
      commands: [
        { profile_id: galeraIds["galera-1"], profile_name: "galera-1", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
        { profile_id: galeraIds["galera-2"], profile_name: "galera-2", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
        { profile_id: galeraIds["galera-3"], profile_name: "galera-3", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
      ],
      clusterImpact: {
        kind: "galera",
        action: "galera_rolling_restart",
        quorum_before: true,
        quorum_after: true,
        nodes: [
          { profile_id: galeraIds["galera-1"], profile_name: "galera-1", unit: "mariadb.service", ssh_target: "ops@192.168.80.12:22", host_key_fingerprint: "SHA256:g1" },
          { profile_id: galeraIds["galera-2"], profile_name: "galera-2", unit: "mariadb.service", ssh_target: "ops@192.168.80.13:22", host_key_fingerprint: "SHA256:g2" },
          { profile_id: galeraIds["galera-3"], profile_name: "galera-3", unit: "mariadb.service", ssh_target: "ops@192.168.80.14:22", host_key_fingerprint: "SHA256:g3" },
        ],
      },
      warnings: ["Restarts one node at a time; wait for Primary Synced before moving to the next."],
      typedGuard,
      policyKind,
      policyText: "Type the connection name to confirm.",
    });

  remoteMock.planReply = () => ({ status: 200, body: rollingPlanBody() });
  await clickActionButton(tcaWholeSel, "Rolling restart…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  assert.equal(remoteCalls.plan.at(-1).action, "galera_rolling_restart");
  assert.deepEqual(remoteCalls.plan.at(-1).options, {});

  // Verify sheet polish: warnings appear before typed guard, and duplicate guard text is omitted.
  const rollingLayout = await page.$eval(remoteSheetSel, (dlg) => {
    const bodyText = dlg.textContent || "";
    const warns = [...dlg.querySelectorAll(".ops-warning")];
    const typed = dlg.querySelector(".action-typed");
    const lastWarn = warns[warns.length - 1];
    return {
      hasDuplicateText: bodyText.includes("Type the connection name to confirm."),
      hasSingleGuard: bodyText.includes("Type galera to confirm"),
      warnBottom: lastWarn ? lastWarn.getBoundingClientRect().bottom : 0,
      typedTop: typed ? typed.getBoundingClientRect().top : 0,
      typedLabelCount: [...dlg.querySelectorAll(".action-typed > span")].length,
      // FX-D: a sheet warning is as wide as the blocks above it (proof, impact, typed field).
      warnWidths: warns.filter((w) => !w.closest(".remote-impact-section")).map((w) => Math.round(w.getBoundingClientRect().width)),
      blockWidth: typed ? Math.round(typed.getBoundingClientRect().width) : 0,
    };
  });
  assert.ok(rollingLayout.warnWidths.length > 0 && rollingLayout.warnWidths.every((w) => w >= rollingLayout.blockWidth - 1),
    `sheet warnings span the full width: ${JSON.stringify(rollingLayout)}`);
  assert.equal(rollingLayout.hasDuplicateText, false, "duplicate policy.text is suppressed");
  assert.equal(rollingLayout.hasSingleGuard, true, "single topology typed guard shown");
  assert.equal(rollingLayout.typedLabelCount, 1);
  assert.ok(rollingLayout.warnBottom <= rollingLayout.typedTop, "warnings sit above the typed guard");

  // Screenshots of the rolling restart sheet at 1440 and 720 px, light and dark.
  await layoutMatrix(page, rmUiclShots, "rolling-restart-sheet", { frame: remoteSheetSel });
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "light";
    try { localStorage.setItem("myflames.theme", "light"); } catch {}
  });
  await page.setViewport({ width: 1440, height: 1000 });
  await pause(200);

  // Topology name is required as the typed guard on Production; partial or node name stays disabled.
  await page.type(`${remoteSheetSel} .action-typed input`, "galera");
  assert.equal(await page.$eval(`${remoteSheetSel} .sheet-buttons button.danger-solid`, (b) => b.disabled), false);
  await page.type(`${remoteSheetSel} .action-typed input`, "-1");
  assert.equal(await page.$eval(`${remoteSheetSel} .sheet-buttons button.danger-solid`, (b) => b.disabled), true);
  await page.keyboard.press("Backspace");
  await page.keyboard.press("Backspace");
  assert.equal(await page.$eval(`${remoteSheetSel} .sheet-buttons button.danger-solid`, (b) => b.disabled), false);

  // Confirm rolling restart -> partial result (galera-1 ok, galera-2 error, galera-3 not_sent).
  remoteMock.runHandler = (body) => ({
    status: 200,
    body: {
      schema: "remote-action-result-1.0",
      action: "galera_rolling_restart",
      status: "partial",
      outcome: "partial",
      message: "galera-2 failed to rejoin Primary; stopped before galera-3.",
      audit_id: 601,
      progress_id: body.progress_id,
      steps: [
        { profile_id: galeraIds["galera-1"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", detail: "Primary Synced", cluster_status: "Primary", local_state: 4 } },
        { profile_id: galeraIds["galera-2"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 1, outcome: "error", output: "", truncated: false, reason: "systemctl exited 1", verification: null },
        { profile_id: galeraIds["galera-3"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: null, outcome: "not_sent", output: "", truncated: false, reason: "Stopped after galera-2 failed.", verification: null },
      ],
      after_report: null,
    },
  });
  await page.click(`${remoteSheetSel} .sheet-buttons button.danger-solid`);
  await page.waitForSelector(`${remoteSheetSel} .action-outcome[data-status="partial"]`, { visible: true });
  const partialSheetText = await h.text(remoteSheetSel);
  assert.match(partialSheetText, /Rolling restart summary/);
  assert.match(partialSheetText, /galera-1 \(Ran and verified: Primary Synced\)/);
  assert.match(partialSheetText, /galera-2 \(Ran, failed \(exit 1\): systemctl exited 1\)/);
  assert.match(partialSheetText, /galera-3 \(Stopped after galera-2 failed\.\)/);
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Close)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);

  const inlineOutcome = await h.text(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] [data-testid="conn-inspector-outcome"][data-action-status="partial"]`);
  assert.match(inlineOutcome, /Partial/);
  assert.match(inlineOutcome, /galera-2 failed to rejoin Primary; stopped before galera-3\./);
  const inlineNodes = await h.text(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] [data-testid="conn-inspector-outcome-nodes"]`);
  assert.equal(inlineNodes.trim(), "Ran: galera-1 (verified), galera-2 (failed: systemctl exited 1). Did not run: galera-3 (Stopped after galera-2 failed).");

  // Rolling restart HTTP 500 RunOutcomeUnknown queries progress and distinguishes ran / unknown / did not run.
  remoteMock.planReply = () => ({ status: 200, body: rollingPlanBody() });
  remoteMock.progressReply = () => ({
    status: 200,
    body: { found: true, phase: "finished", states: ["done", "unknown", "not_sent"], outcome: "unknown" },
  });
  remoteMock.runHandler = (body) => ({
    status: 500,
    body: {
      error: "SSH channel closed while restarting galera-2",
      status: "unknown",
      outcome: "unknown",
      audit_id: 602,
      progress_id: body.progress_id,
    },
  });
  await clickActionButton(tcaWholeSel, "Rolling restart…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  await page.type(`${remoteSheetSel} .action-typed input`, "galera");
  await page.click(`${remoteSheetSel} .sheet-buttons button.danger-solid`);
  await page.waitForSelector(`${remoteSheetSel} .action-outcome[data-status="unknown"]`, { visible: true });
  const unknownSheetText = await h.text(remoteSheetSel);
  assert.match(unknownSheetText, /Rolling restart summary/);
  assert.match(unknownSheetText, /galera-1 \(Ran: Completed before the later unknown outcome\.\)/);
  assert.match(unknownSheetText, /Outcome unknown.*galera-2/);
  assert.match(unknownSheetText, /Did not run.*galera-3 \(Stopped before this node after an unknown outcome on an earlier node\.\)/);
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Close)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);

  // Rolling restart on Development omits typed guard (confirm immediately enabled).
  remoteMock.progressReply = null;
  remoteMock.planReply = () => ({ status: 200, body: rollingPlanBody({ typedGuard: null, policyKind: "development" }) });
  remoteMock.runHandler = (body) => ({
    status: 200,
    body: {
      schema: "remote-action-result-1.0",
      action: "galera_rolling_restart",
      status: "done",
      outcome: "ok",
      message: "Restarted every Galera node cleanly.",
      audit_id: 603,
      progress_id: body.progress_id,
      steps: [
        { profile_id: galeraIds["galera-1"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", cluster_status: "Primary", local_state: 4 } },
        { profile_id: galeraIds["galera-2"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", cluster_status: "Primary", local_state: 4 } },
        { profile_id: galeraIds["galera-3"], unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", cluster_status: "Primary", local_state: 4 } },
      ],
      after_report: null,
    },
  });
  await clickActionButton(tcaWholeSel, "Rolling restart…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  assert.equal(await page.$(`${remoteSheetSel} .action-typed`), null, "Development rolling restart has no typed guard");
  assert.equal(await page.$eval(`${remoteSheetSel} .sheet-buttons button.danger-solid`, (b) => b.disabled), false);
  await page.click(`${remoteSheetSel} .sheet-buttons button.danger-solid`);
  await page.waitForSelector(`${remoteSheetSel} .action-outcome[data-status="done"]`, { visible: true });
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Close)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);

  // Bootstrap Primary… plans galera_bootstrap with options {} and the topology's group_name;
  // Cancel in the sheet revokes the unused review token and sends no run.
  remoteMock.planReply = (body) => ({
    status: 200,
    body: makeRemotePlan({
      action: body.action,
      label: "Bootstrap Galera Primary",
      profileId: body.profile_id,
      profileName: "galera-1",
      command: "sudo -n -- galera_new_cluster",
      typedGuard: "galera",
      token: "tok-galera_bootstrap-1",
    }),
  });
  const runsBeforeBootstrapCancel = remoteCalls.run.length;
  await clickActionButton(tcaWholeSel, "Bootstrap Primary…");
  await page.waitForSelector(remoteSheetSel, { visible: true });
  assert.equal(remoteCalls.plan.at(-1).action, "galera_bootstrap");
  assert.deepEqual(remoteCalls.plan.at(-1).options, {});
  assert.equal(remoteCalls.plan.at(-1).connection?.group_name, "galera");
  await page.locator(`${remoteSheetSel} .sheet-buttons button ::-p-text(Cancel)`).click();
  await page.waitForFunction((s) => !document.querySelector(s), {}, remoteSheetSel);
  for (let i = 0; i < 50 && !remoteCalls.revoke.some((b) => b.review_token === "tok-galera_bootstrap-1"); i++) await pause(20);
  assert.ok(remoteCalls.revoke.some((b) => b.review_token === "tok-galera_bootstrap-1"), "Cancel revokes the galera_bootstrap review token");
  assert.equal(remoteCalls.run.length, runsBeforeBootstrapCancel, "Cancel after Bootstrap Primary plan sends no run");

  // 5. Read-only topology on Cluster actions tab: whole-cluster commands are disabled
  //    with a Read-only reason even when every member has a valid SSH link, and clicking sends no plan.
  for (const n of ["galera-ro-1", "galera-ro-2"]) galeraRoIds[n] = await connectionOption(page, n);
  remoteMock.links = [
    { profile_id: galeraRoIds["galera-ro-1"], ssh_connection_id: "ssh-1", ssh_name: "galera-1 ssh", host_key_fingerprint: "SHA256:g1", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
    { profile_id: galeraRoIds["galera-ro-2"], ssh_connection_id: "ssh-2", ssh_name: "galera-2 ssh", host_key_fingerprint: "SHA256:g2", unit: "mariadb.service", proved_at: "2026-12-08T10:00:00Z", state: "linked" },
  ];
  await openConnectionPicker(page);
  await page.click('.window-toolbar button[aria-label="Open topology galera-ro"]');
  await page.waitForFunction(() => !document.querySelector(".window-toolbar .picker-panel"));
  await page.waitForFunction(() => /galera-ro/.test(document.querySelector(".window-toolbar .connection-pill")?.textContent || ""));
  await page.waitForSelector('[aria-label="Topology sections"] button[data-value="actions"]', { visible: true });
  await page.click('[aria-label="Topology sections"] button[data-value="actions"]');
  await page.waitForSelector(tcaWholeSel, { visible: true });
  await page.waitForFunction((sel) => /Remote management on all 2 members/.test(document.querySelector(sel)?.textContent || ""), {}, `${tcaRoot} .creadiness`);
  const wholeStatesRo = await page.$$eval(tcaWholeSel, (els) =>
    els.map((b) => ({ label: b.textContent.trim(), disabled: b.getAttribute("aria-disabled") })),
  );
  assert.deepEqual(wholeStatesRo, [
    { label: "Rolling restart…", disabled: "true" },
    { label: "Bootstrap Primary…", disabled: "true" },
  ]);
  const plansBeforeRo = remoteCalls.plan.length;
  for (const label of ["Rolling restart…", "Bootstrap Primary…"]) {
    await clickActionButton(tcaWholeSel, label);
    await page.waitForSelector(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .cluster-action-why:popover-open`, { visible: true });
    assert.match(
      await h.text(`${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .cluster-action-why:popover-open`),
      /Every database connection in this topology is Read-only\./,
      `${label} explains Read-only gating`,
    );
    await clickActionButton(tcaWholeSel, label);
    await page.waitForFunction(() => !document.querySelector(".cluster-action-why:popover-open"));
  }
  assert.equal(remoteCalls.plan.length, plansBeforeRo, "clicking Read-only disabled whole-cluster commands sends no plan");

  assert.deepEqual(h.errors, []);
  console.log("cluster: ok");
} finally {
  await h.close();
}
