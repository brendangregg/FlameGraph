// Unit tests for clusterMembership (TopologyClusterActions.tsx): which members
// of a cluster topology are nodes, which are other members Cluster actions
// skip, and which are not read yet. Built from saved identities and the
// Topology place's Map read (topology_group.py cluster boxes: `members` are
// attested nodes, `seen_from` every member that reported the cluster).
// Also the Cluster actions outcome label and per-node rolling line
// (actionOutcomePill, rollingOutcomeLine, remoteInline.tsx).
// Run from apps/workspace:
//   node test/topology-membership-unit.mjs
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

const dir = await fs.mkdtemp(path.join(os.tmpdir(), "membership-unit-"));
const out = path.join(dir, "membership.mjs");
await build({
  entryPoints: [new URL("../src/TopologyClusterActions.tsx", import.meta.url).pathname],
  bundle: true,
  platform: "node",
  format: "esm",
  jsx: "automatic",
  loader: { ".css": "empty", ".svg": "text", ".png": "empty" },
  outfile: out,
  logLevel: "silent",
});
const { clusterMembership } = await import(pathToFileURL(out).href);
const pillOut = path.join(dir, "remote-inline.mjs");
await build({
  entryPoints: [new URL("../src/remoteInline.tsx", import.meta.url).pathname],
  bundle: true,
  platform: "node",
  format: "esm",
  jsx: "automatic",
  loader: { ".css": "empty", ".svg": "text", ".png": "empty" },
  outfile: pillOut,
  logLevel: "silent",
});
const { actionOutcomePill, rollingOutcomeLine, planBasis } = await import(pathToFileURL(pillOut).href);

const galera = (uuid) => ({ cluster_kind: "galera", wsrep_cluster_uuid: uuid, cluster_name: `wsrep-${uuid}` });
const gr = (group) => ({ cluster_kind: "group_replication", gr_group_name: group, cluster_name: "" });
const db = (id, identity = null, extra = {}) => ({
  id, name: id, target: `dba@${id}:3306`, type: "production", read_only: false, topology: "t", identity, ...extra,
});
const data = (members) => ({
  databases: members,
  servers: [],
  ssh: [],
  topologies: [{ name: "t", type: "production", read_only: false, profile_ids: members.map((m) => m.id), ssh_ids: [] }],
});
const node = (id, extra = {}) => ({
  id: `n-${id}`, kind: "member", profile_id: id, label: id, host: id, port: 3306, engine: "mysql", product: null,
  version: null, role: null, state: null, outcome: "read", server_uuid: null, cluster_id: null, duplicate_of: null, ...extra,
});
const map = (nodes, clusters = []) => ({ nodes, edges: [], clusters, notes: [] });
const box = (id, kind, members, seenFrom = members, name = id) => ({ id, kind, name, members, seen_from: seenFrom });
const ids = (list) => list.map((m) => m.id).sort();
const reasons = (m) => Object.fromEntries([...m].sort());

// 1. An alias is never a second node, even with the node's saved identity;
//    a ProxySQL member the read reached is not a cluster node.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("a", galera("U")), db("p")]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
    node("a", { duplicate_of: "n1" }), node("p", { role: "proxy", engine: null }),
  ], [box("wsrep:U", "galera", ["n1", "n2"])]));
  assert.equal(m.kind, "galera");
  assert.deepEqual(ids(m.nodes), ["n1", "n2"]);
  assert.deepEqual(reasons(m.others), { a: "Same server as n1", p: "Not a cluster node" });
  assert.equal(m.unread.size, 0);
}

// 2. A Group Replication member whose group is stopped (OFFLINE) gets the
//    role of a standalone server, but reported the group: still a node.
{
  const d = data([db("g1", gr("G")), db("g2", gr("G")), db("g3")]);
  const m = clusterMembership(d, "t", null, map([
    node("g1", { role: "primary", cluster_id: "gr:G" }), node("g2", { role: "secondary", cluster_id: "gr:G" }),
    node("g3", { role: "standalone" }),
  ], [box("gr:G", "group_replication", ["g1", "g2"], ["g1", "g2", "g3"])]));
  assert.deepEqual(ids(m.nodes), ["g1", "g2", "g3"], "a stopped member stays a node");
  assert.equal(m.others.size, 0);
}

// 3. An async replica of the cluster, outside every box, is not a node.
{
  const d = data([db("g1", gr("G")), db("g2", gr("G")), db("r1")]);
  const m = clusterMembership(d, "t", null, map([
    node("g1", { role: "primary", cluster_id: "gr:G" }), node("g2", { role: "secondary", cluster_id: "gr:G" }),
    node("r1", { role: "replica" }),
  ], [box("gr:G", "innodb_cluster", ["g1", "g2"])]));
  assert.deepEqual(ids(m.nodes), ["g1", "g2"]);
  assert.deepEqual(reasons(m.others), { r1: "Not a cluster node" });
}

// 4. Two clusters of the same kind and no saved node to pick one: the read
//    cannot say which the topology runs, so every member waits.
{
  const d = data([db("x1"), db("x2"), db("y1")]);
  const m = clusterMembership(d, "t", "galera", map([
    node("x1", { role: "node", cluster_id: "wsrep:A" }), node("x2", { role: "node", cluster_id: "wsrep:A" }),
    node("y1", { role: "node", cluster_id: "wsrep:B" }),
  ], [box("wsrep:A", "galera", ["x1", "x2"]), box("wsrep:B", "galera", ["y1"])]));
  assert.deepEqual(m.nodes, []);
  assert.deepEqual(reasons(m.unread), {
    x1: "In one of several clusters the Map found",
    x2: "In one of several clusters the Map found",
    y1: "In one of several clusters the Map found",
  });
}

// 5. The same, with saved nodes in one cluster: the other cluster's member is
//    another cluster's, named, and a member saved in the topology's cluster
//    that the read now finds in another one follows the read.
{
  const d = data([db("x1", galera("A")), db("x2", galera("A")), db("y1"), db("x3", galera("A"))]);
  const m = clusterMembership(d, "t", null, map([
    node("x1", { role: "node", cluster_id: "wsrep:A" }), node("x2", { role: "node", cluster_id: "wsrep:A" }),
    node("y1", { role: "node", cluster_id: "wsrep:B" }), node("x3", { role: "node", cluster_id: "wsrep:B" }),
  ], [box("wsrep:A", "galera", ["x1", "x2"], ["x1", "x2"], "east"), box("wsrep:B", "galera", ["y1", "x3"], ["y1", "x3"], "west")]));
  assert.deepEqual(ids(m.nodes), ["x1", "x2"]);
  assert.deepEqual(reasons(m.others), { x3: "In another cluster (\u2068west\u2069)", y1: "In another cluster (\u2068west\u2069)" });
}

// 5b. A server-reported cluster name carrying its own direction controls
//     (an early PDI, then RLO) loses them before it is isolated, so it cannot
//     close the isolate and reorder the text after it.
{
  const d = data([db("x1", galera("A")), db("x2", galera("A")), db("y1")]);
  const hostile = "we\u2069\u202Est\u200F\u2066";
  const m = clusterMembership(d, "t", null, map([
    node("x1", { role: "node", cluster_id: "wsrep:A" }), node("x2", { role: "node", cluster_id: "wsrep:A" }),
    node("y1", { role: "node", cluster_id: "wsrep:B" }),
  ], [box("wsrep:A", "galera", ["x1", "x2"], ["x1", "x2"], "east"), box("wsrep:B", "galera", ["y1"], ["y1"], hostile)]));
  assert.deepEqual(reasons(m.others), { y1: "In another cluster (\u2068west\u2069)" });
}

// 6. Another family's cluster is named by its kind.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("g1")]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
    node("g1", { role: "primary", cluster_id: "gr:G" }),
  ], [box("wsrep:U", "galera", ["n1", "n2"]), box("gr:G", "group_replication", ["g1"])]));
  assert.deepEqual(reasons(m.others), { g1: "In another cluster (Group Replication)" });
}

// 7. Not read, a failed read, and a read with no role: not known yet.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("u1"), db("u2"), db("u3")]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
    node("u2", { outcome: "failed" }), node("u3", { role: null }),
  ], [box("wsrep:U", "galera", ["n1", "n2"])]));
  assert.deepEqual(reasons(m.unread), { u1: "Not read yet", u2: "Could not be read", u3: "Its role could not be read" });
}

// 8. No Map read: saved identities decide, the rest are not read yet.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("p")]);
  const m = clusterMembership(d, "t", null, null);
  assert.deepEqual(ids(m.nodes), ["n1", "n2"]);
  assert.deepEqual(reasons(m.unread), { p: "Not read yet" });
}

// 9. A replication topology has no cluster membership.
{
  const d = data([db("s1", { server_uuid: "s" }), db("r1", { source_uuids: ["s"] })]);
  assert.equal(clusterMembership(d, "t", null, null), null);
}

// 10. A live read outranks a saved identity: a saved Galera node the read
//     finds standalone (wsrep off), outside every box, is not a node.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("n3", galera("U"))]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
    node("n3", { role: "standalone" }),
  ], [box("wsrep:U", "galera", ["n1", "n2"])]));
  assert.deepEqual(ids(m.nodes), ["n1", "n2"]);
  assert.deepEqual(reasons(m.others), { n3: "Not a cluster node" });
}

// 11. Saved nodes split evenly across two boxes: no box is picked on a guess.
{
  const d = data([db("x1", galera("A")), db("y1", galera("A"))]);
  const m = clusterMembership(d, "t", null, map([
    node("x1", { role: "node", cluster_id: "wsrep:A" }), node("y1", { role: "node", cluster_id: "wsrep:B" }),
  ], [box("wsrep:A", "galera", ["x1"]), box("wsrep:B", "galera", ["y1"])]));
  assert.deepEqual(m.nodes, []);
  assert.deepEqual(reasons(m.unread), {
    x1: "In one of several clusters the Map found",
    y1: "In one of several clusters the Map found",
  });
}

// 12. A node role in no box, with no saved identity: its cluster is not known.
{
  const d = data([db("n1", galera("U")), db("n2", galera("U")), db("q")]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
    node("q", { role: "node" }),
  ], [box("wsrep:U", "galera", ["n1", "n2"])]));
  assert.deepEqual(ids(m.nodes), ["n1", "n2"]);
  assert.deepEqual(reasons(m.unread), { q: "Its cluster could not be confirmed" });
}

// 13. The live cluster name wins over a saved one (a renamed cluster).
{
  const d = data([db("n1", galera("U")), db("n2", galera("U"))]);
  const m = clusterMembership(d, "t", null, map([
    node("n1", { role: "node", cluster_id: "wsrep:U" }), node("n2", { role: "node", cluster_id: "wsrep:U" }),
  ], [box("wsrep:U", "galera", ["n1", "n2"], ["n1", "n2"], "renamed")]));
  assert.equal(m.name, "renamed");
  assert.equal(clusterMembership(d, "t", null, null).name, "wsrep-U", "the saved name without a read");
}

// 14. The outcome label of a Cluster actions run (actionOutcomePill): a step
// whose check after the command failed reads Failed, never "Done".
{
  const step = (state) => ({ verification: state ? { state } : null });
  const done = (...states) => ({ status: "done", steps: states.map(step) });
  assert.deepEqual(actionOutcomePill(done("verified")), { tone: "ok", label: "Done" });
  assert.deepEqual(actionOutcomePill(done("verified", "failed")), { tone: "problem", label: "Failed" }, "a failed check is a failure");
  assert.deepEqual(actionOutcomePill(done("failed", "joining")), { tone: "problem", label: "Failed" }, "failed wins over still syncing");
  assert.deepEqual(actionOutcomePill(done("verified", "joining")), { tone: "watch", label: "Done (still syncing)" });
  assert.deepEqual(actionOutcomePill(done("verified", "timeout")), { tone: "watch", label: "Done (not fully verified)" });
  assert.deepEqual(actionOutcomePill({ status: "unknown", steps: [] }), { tone: "watch", label: "Outcome unknown" });
  assert.deepEqual(actionOutcomePill({ status: "partial", steps: [] }), { tone: "problem", label: "Partial" });
  assert.deepEqual(actionOutcomePill({ status: "refused", steps: [] }), { tone: "unknown", label: "Nothing sent" });
  assert.deepEqual(actionOutcomePill({ status: "failed", steps: [] }), { tone: "problem", label: "Failed" });
}

// 15. Per-node rolling outcome line (rollingOutcomeLine, remoteInline.tsx).
{
  const rollPlan = {
    action: "galera_rolling_restart",
    commands: [
      { profile_id: "p1", profile_name: "galera-1" },
      { profile_id: "p2", profile_name: "galera-2" },
      { profile_id: "p3", profile_name: "galera-3" },
    ],
  };

  // Partial 3-node rolling restart: node 1 ok + verified, node 2 error with reason, node 3 not sent.
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "partial",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "verified", detail: "Primary Synced" } },
        { profile_id: "p2", outcome: "error", reason: "systemctl exited 1", verification: null },
        { profile_id: "p3", outcome: "not_sent", reason: "Stopped after galera-2 failed.", verification: null },
      ],
    }),
    "Ran: galera-1 (verified), galera-2 (failed: systemctl exited 1). Did not run: galera-3 (Stopped after galera-2 failed).",
    "partial 3-node rolling restart lists ran, failed with reason, and not sent",
  );

  // Unknown result with no step for the last node falls back to "Unknown: ...".
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "unknown",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "verified" } },
        { profile_id: "p2", outcome: "unknown", reason: "SSH channel closed" },
      ],
    }),
    "Ran: galera-1 (verified). Unknown: galera-2 (SSH channel closed), galera-3 (may have run).",
    "unknown result with missing trailing step reports Unknown for the missing node",
  );

  // An ok step whose post-command verification failed reads "check failed".
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "partial",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "failed", detail: "Non-Primary" } },
        { profile_id: "p2", outcome: "not_sent" },
        { profile_id: "p3", outcome: "not_sent" },
      ],
    }),
    "Ran: galera-1 (check failed: Non-Primary). Did not run: galera-2, galera-3.",
    "ok with failed verification reads check failed",
  );
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "partial",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "failed" } },
        { profile_id: "p2", outcome: "not_sent" },
        { profile_id: "p3", outcome: "not_sent" },
      ],
    }),
    "Ran: galera-1 (check failed). Did not run: galera-2, galera-3.",
    "ok with failed verification and no detail reads check failed",
  );

  // Every outcome unknown (the reply was lost): no "Ran: none", since each
  // node may have run; a joining node reads "still syncing" as the sheet does.
  assert.equal(
    rollingOutcomeLine(rollPlan, { status: "unknown", steps: [] }),
    "Unknown: galera-1 (may have run), galera-2 (may have run), galera-3 (may have run).",
    "an all-unknown rolling run never says Ran: none",
  );
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "partial",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "joining", detail: "Joiner, 40% received." } },
        { profile_id: "p2", outcome: "not_sent" },
        { profile_id: "p3", outcome: "not_sent" },
      ],
    }),
    "Ran: galera-1 (still syncing: Joiner, 40% received). Did not run: galera-2, galera-3.",
    "a joining node reads still syncing",
  );
  // A host's reason ending in a long run of periods is trimmed in linear
  // time (a /\.+$/ regex retried at every period: quadratic).
  {
    const dots = ".".repeat(200000);
    const t0 = Date.now();
    const line = rollingOutcomeLine(rollPlan, {
      status: "partial",
      steps: [
        { profile_id: "p1", outcome: "error", reason: `${dots}x` },
        { profile_id: "p2", outcome: "not_sent", reason: `stopped${dots}` },
        { profile_id: "p3", outcome: "not_sent" },
      ],
    });
    assert.ok(Date.now() - t0 < 500, `trailing-period trim is linear: ${Date.now() - t0} ms`);
    assert.ok(line.includes(`(failed: ${dots}x)`), "periods before other text are kept");
    assert.ok(line.includes("galera-2 (stopped)"), "trailing periods are trimmed");
  }

  // A done result and a one-command plan both return empty string.
  assert.equal(
    rollingOutcomeLine(rollPlan, {
      status: "done",
      steps: [
        { profile_id: "p1", outcome: "ok", verification: { state: "verified" } },
        { profile_id: "p2", outcome: "ok", verification: { state: "verified" } },
        { profile_id: "p3", outcome: "ok", verification: { state: "verified" } },
      ],
    }),
    "",
    "done rolling restart returns empty line",
  );
  const singlePlan = {
    action: "service_restart",
    commands: [{ profile_id: "p1", profile_name: "galera-1" }],
  };
  assert.equal(
    rollingOutcomeLine(singlePlan, {
      status: "partial",
      steps: [{ profile_id: "p1", outcome: "error", reason: "boom" }],
    }),
    "",
    "one-command plan returns empty line for partial",
  );
  assert.equal(
    rollingOutcomeLine(singlePlan, { status: "unknown", steps: [] }),
    "",
    "one-command plan returns empty line for unknown",
  );
}

// 16. A plan's basis (planBasis, remoteInline.tsx): every part of the target's
// identity (connectionKey: endpoint, TLS, SSH, safety, topology) and the
// caller's scope; a target no longer saved has none.
{
  const conn = { profile_id: "p1", host: "db1", port: 3306, user: "app", ssl_mode: "REQUIRED", ssl_ca: "", group_name: "G" };
  const base = planBasis(conn, "scope-1");
  assert.equal(planBasis({ ...conn }, "scope-1"), base, "the same connection and scope keep the basis");
  for (const [label, change, scope] of [
    ["TLS mode", { ssl_mode: "VERIFY_IDENTITY" }, "scope-1"],
    ["CA file", { ssl_ca: "/etc/ca.pem" }, "scope-1"],
    ["SSH host", { ssh_host: "jump", ssh_user: "ops" }, "scope-1"],
    ["read-only", { read_only: true }, "scope-1"],
    ["topology", { group_name: "H" }, "scope-1"],
    ["scope", {}, "scope-2"],
  ]) {
    assert.notEqual(planBasis({ ...conn, ...change }, scope), base, `${label} changes the basis`);
  }
  assert.equal(planBasis(null, "scope-1"), "", "no target, no basis");
}

await fs.rm(dir, { recursive: true, force: true });
console.log("topology-membership-unit: 16 cases passed");
