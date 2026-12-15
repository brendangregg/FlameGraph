// Scope and search of the Connections area (src/connectionsFilter.ts): pure
// functions, no browser. Run: node test/connections-filter.mjs
import assert from "node:assert/strict";
import {
  buildLookup, defaultScope, drawsRef, filterConnections, parseScope, scopeContaining, scopeOptions, sshTopologyName, unsavedShown,
} from "../src/connectionsFilter.ts";
import {
  cleanIdentity, clusterSuggestions, clusterText, galeraDiffers, galeraNote, KIND_NOT_READ, lastRead, memberCluster, memberRole, membersOf, serversOf, sshHostOf, sshMemberLabel, topologyCluster,
} from "../src/connectionsIdentity.ts";

const db = (id, name, topology = "") => ({ id, name, target: `dba@${id}.example:3306`, type: null, read_only: false, topology });
const sh = (id, name, topology = "") => ({ id, name, target: `ops@${id}.example`, auth: "agent", topology });
const data = {
  databases: [db("d1", "Alpha", "Prod"), db("d2", "Beta", "Prod"), db("d3", "Gamma", "Lab"), db("d4", "Delta")],
  ssh: [sh("s1", "Bastion", "Prod"), sh("s2", "Lab host", "Lab"), sh("s3", "Spare"), sh("s4", "Other box")],
  servers: [
    { profile_id: "d1", ssh_connection_id: "s1", unit: "mysqld", state: "linked" },
    { profile_id: "d3", ssh_connection_id: "s4", unit: null, state: "linked" },
    { profile_id: "d4", ssh_connection_id: "s3", unit: "mysql-b", state: "linked" },
  ],
  topologies: [
    { name: "Prod", type: null, read_only: false, profile_ids: ["d1", "d2"], ssh_ids: ["s1"] },
    { name: "Lab", type: null, read_only: false, profile_ids: ["d3"], ssh_ids: ["s2"] },
  ],
};
const ids = (r) => ({
  t: r.topologies.map((x) => x.name), d: r.databases.map((x) => x.id), s: r.servers.map((x) => x.profile_id), h: r.ssh.map((x) => x.id),
});

// Options: the Stack (one topology at a time) never offers "All connections"; the Grid and the List do.
assert.deepEqual(scopeOptions(data, "stack").map((o) => o.label), ["Lab", "Prod", "Not in a topology"]);
assert.deepEqual(scopeOptions(data, "grid").map((o) => o.label), ["All connections", "Lab", "Prod", "Not in a topology"]);
assert.deepEqual(scopeOptions(data, "list").map((o) => o.label), ["All connections", "Lab", "Prod", "Not in a topology"]);
assert.equal(scopeOptions(data, "stack").find((o) => o.label === "Prod").detail, "2 database · 1 SSH");
assert.equal(scopeOptions(data, "stack").at(-1).detail, "1 database · 2 SSH");

// Scope rules.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "")), { t: ["Prod", "Lab"], d: ["d1", "d2", "d3", "d4"], s: ["d1", "d3", "d4"], h: ["s1", "s2", "s3", "s4"] });
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Prod" }, "")), { t: ["Prod"], d: ["d1", "d2"], s: ["d1"], h: ["s1"] });
// A server's SSH connection from another topology comes along.
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Lab" }, "")), { t: ["Lab"], d: ["d3"], s: ["d3"], h: ["s2", "s4"] });
assert.deepEqual(ids(filterConnections(data, { kind: "none" }, "")), { t: [], d: ["d4"], s: ["d4"], h: ["s3", "s4"] });
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Gone" }, "")), { t: [], d: [], s: [], h: [] });

// Search: name and target, case-insensitive, trimmed; empty means no filter.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "   ")), ids(data));
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, " ALPHA ")), { t: ["Prod"], d: ["d1"], s: ["d1"], h: [] });
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "d2.example")), { t: ["Prod"], d: ["d2"], s: [], h: [] });
// An SSH match keeps the server connection that uses it, not its database connection.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "bastion")), { t: ["Prod"], d: [], s: ["d1"], h: ["s1"] });
// A unit matches its server connection only.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "mysql-b")), { t: [], d: [], s: ["d4"], h: [] });
// A topology name matches its card; a member match keeps the card.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "lab")), { t: ["Lab"], d: [], s: [], h: ["s2"] });
// Search stays inside the scope.
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Prod" }, "gamma")), { t: ["Prod"], d: [], s: [], h: [] });
assert.deepEqual(ids(filterConnections(data, { kind: "none" }, "spare")), { t: [], d: [], s: ["d4"], h: ["s3"] });

// Z5: the scope's own topology always shows, even when the search matches none of its fields.
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Lab" }, "zzz")).t, ["Lab"]);
assert.deepEqual(ids(filterConnections(data, { kind: "topology", name: "Prod" }, "delta")).t, ["Prod"]);
// Outside a topology scope the search rule for topology cards stays.
assert.deepEqual(ids(filterConnections(data, { kind: "all" }, "zzz")).t, []);
assert.deepEqual(ids(filterConnections(data, { kind: "none" }, "zzz")).t, []);
// Z5: totals are the scope's data before the search ("N of M": M from the empty query, N after the search).
{
  const scope = { kind: "topology", name: "Prod" };
  const total = filterConnections(data, scope, "");
  const found = filterConnections(data, scope, "nomatch");
  assert.equal(total.topologies.length, 1);
  assert.equal(total.databases.length, 2);
  assert.equal(found.topologies.length, 1);
  assert.equal(found.databases.length, 0);
  assert.equal(filterConnections(data, scope, "alpha").databases.length, 1);
  assert.equal(filterConnections(data, { kind: "all" }, "").databases.length, data.databases.length);
}

// Default scope.
assert.deepEqual(defaultScope(data, "list", null, "Prod"), { kind: "all" });
assert.deepEqual(defaultScope(data, "list", { kind: "topology", name: "Lab" }, null), { kind: "topology", name: "Lab" });
assert.deepEqual(defaultScope(data, "list", { kind: "topology", name: "Gone" }, null), { kind: "all" });
assert.deepEqual(defaultScope(data, "stack", { kind: "all" }, "Prod"), { kind: "topology", name: "Prod" });
assert.deepEqual(defaultScope(data, "stack", { kind: "topology", name: "Lab" }, "Prod"), { kind: "topology", name: "Lab" });
assert.deepEqual(defaultScope(data, "stack", null, "Prod"), { kind: "topology", name: "Prod" });
assert.deepEqual(defaultScope(data, "stack", null, null), { kind: "topology", name: "Lab" });
assert.deepEqual(defaultScope(data, "stack", { kind: "topology", name: "Gone" }, "Nope"), { kind: "topology", name: "Lab" });
assert.deepEqual(defaultScope({ ...data, topologies: [] }, "stack", null, null), { kind: "none" });
assert.deepEqual(defaultScope(data, "stack", { kind: "none" }, "Prod"), { kind: "none" });

// N1: a server shown through one side keeps both names through the lookup built from the unfiltered data.
const lookup = buildLookup(data);
{
  const viaDb = filterConnections(data, { kind: "all" }, "ALPHA");
  assert.deepEqual(viaDb.ssh, [], "the filtered arrays lose the SSH side");
  const server = viaDb.servers[0];
  assert.equal(lookup.databases.get(server.profile_id).name, "Alpha");
  assert.equal(lookup.ssh.get(server.ssh_connection_id).name, "Bastion");
  const viaSsh = filterConnections(data, { kind: "all" }, "bastion");
  assert.deepEqual(viaSsh.databases, [], "the filtered arrays lose the database side");
  assert.equal(lookup.databases.get(viaSsh.servers[0].profile_id).target, "dba@d1.example:3306");
  assert.equal(lookup.ssh.get(viaSsh.servers[0].ssh_connection_id).target, "ops@s1.example");
}

// N4: an SSH record whose topology has no database member counts as in no topology.
assert.equal(sshTopologyName("Prod", ["Prod", "Lab"]), "Prod");
assert.equal(sshTopologyName(" Prod ", ["Prod"]), "Prod");
assert.equal(sshTopologyName("Ghost", ["Prod", "Lab"]), "");
assert.equal(sshTopologyName("", ["Prod"]), "");
assert.equal(sshTopologyName(undefined, ["Prod"]), "");
{
  const orphan = { ...data, ssh: [...data.ssh, sh("s5", "Orphan", sshTopologyName("Ghost", ["Prod", "Lab"]))] };
  assert.deepEqual(ids(filterConnections(orphan, { kind: "none" }, "orphan")).h, ["s5"]);
  assert.deepEqual(ids(filterConnections(orphan, { kind: "topology", name: "Prod" }, "orphan")).h, []);
}

// N4: the unsaved in-use row follows scope and search (never inside a topology scope).
assert.equal(unsavedShown({ kind: "all" }, "", "Scratch", "u@h:3306"), true);
assert.equal(unsavedShown({ kind: "none" }, "  ", "Scratch", "u@h:3306"), true);
assert.equal(unsavedShown({ kind: "topology", name: "Prod" }, "", "Scratch", "u@h:3306"), false);
assert.equal(unsavedShown({ kind: "all" }, "SCRAT", "Scratch", "u@h:3306"), true);
assert.equal(unsavedShown({ kind: "all" }, "3306", "Scratch", "u@h:3306"), true);
assert.equal(unsavedShown({ kind: "all" }, "zzz", "Scratch", "u@h:3306"), false);

// N2: the scope that holds an item the current scope or search hides.
assert.equal(scopeContaining(data, { kind: "ssh", id: "s1" }, "stack", { kind: "topology", name: "Prod" }, ""), null);
assert.deepEqual(scopeContaining(data, { kind: "ssh", id: "s3" }, "stack", { kind: "topology", name: "Prod" }, ""), { scope: { kind: "none" }, clearSearch: false });
assert.deepEqual(scopeContaining(data, { kind: "database", id: "d3" }, "stack", { kind: "topology", name: "Prod" }, ""), { scope: { kind: "topology", name: "Lab" }, clearSearch: false });
assert.deepEqual(scopeContaining(data, { kind: "server", profile_id: "d4" }, "stack", { kind: "topology", name: "Prod" }, "alpha"), { scope: { kind: "none" }, clearSearch: true });
assert.deepEqual(scopeContaining(data, { kind: "database", id: "d3" }, "list", { kind: "topology", name: "Prod" }, ""), { scope: { kind: "all" }, clearSearch: false });
// Z6 F5: only the search hides an item of the current scope: keep the scope, clear the search.
assert.deepEqual(scopeContaining(data, { kind: "database", id: "d2" }, "list", { kind: "topology", name: "Prod" }, "alpha"), { scope: { kind: "topology", name: "Prod" }, clearSearch: true });
assert.deepEqual(scopeContaining(data, { kind: "ssh", id: "s3" }, "stack", { kind: "none" }, "bastion"), { scope: { kind: "none" }, clearSearch: true });
assert.deepEqual(scopeContaining(data, { kind: "database", id: "d3" }, "stack", { kind: "topology", name: "Prod" }, "alpha"), { scope: { kind: "topology", name: "Lab" }, clearSearch: true });
assert.equal(scopeContaining(data, { kind: "ssh", id: "gone" }, "stack", { kind: "none" }, ""), null);
assert.equal(drawsRef(filterConnections(data, { kind: "none" }, ""), { kind: "ssh", id: "s4" }), true);

assert.deepEqual(parseScope('{"kind":"topology","name":"A"}'), { kind: "topology", name: "A" });
assert.equal(parseScope('{"kind":"topology"}'), null);
assert.equal(parseScope("nope"), null);
assert.equal(lookup.topologies?.get("Prod")?.name, "Prod");

// Identity rules (src/connectionsIdentity.ts): saved metadata only, no guessing.
assert.equal(cleanIdentity(null), null);
assert.equal(cleanIdentity([]), null);
assert.equal(cleanIdentity({ unknown: "x" }), null);
assert.deepEqual(
  cleanIdentity({
    server_uuid: "u1",
    cluster_kind: "innodb_cluster",
    cluster_id: "c1",
    cluster_name: "prod",
    member_role: "primary",
    router_hosts: ["router1.example", "", 42],
    source_uuids: ["s0"],
    recorded_at: "2026-12-08T10:00:00Z",
    ignored: true,
  }),
  {
    server_uuid: "u1",
    cluster_kind: "innodb_cluster",
    cluster_id: "c1",
    cluster_name: "prod",
    member_role: "primary",
    router_hosts: ["router1.example"],
    source_uuids: ["s0"],
    recorded_at: "2026-12-08T10:00:00Z",
  },
);

const idDb = (id, name, topology, identity) => ({ ...db(id, name, topology), identity });
const T = "2026-12-08T12:30:00Z";

// Cluster kinds: Galera, PXC, InnoDB Cluster, Group Replication, ClusterSet, Replication.
assert.deepEqual(
  topologyCluster([
    idDb("g1", "galera-1", "G", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "shop", recorded_at: T }),
    idDb("g2", "galera-2", "G", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "shop", recorded_at: T }),
  ]),
  { kind: "galera", label: "Galera", name: "shop" },
);
assert.equal(clusterText({ label: "Galera", name: "shop" }), "Galera · shop");
assert.equal(clusterText({ label: "Replication", name: "" }), "Replication");
assert.equal(clusterText(null), KIND_NOT_READ);

assert.deepEqual(
  topologyCluster([
    idDb("p1", "pxc-1", "P", { cluster_kind: "pxc", wsrep_cluster_uuid: "w2", cluster_name: "pay", recorded_at: T }),
    idDb("p2", "pxc-2", "P", { cluster_kind: "pxc", wsrep_cluster_uuid: "w2", cluster_name: "pay", recorded_at: T }),
  ]),
  { kind: "pxc", label: "Percona XtraDB Cluster", name: "pay" },
);

const icMembers = [
  idDb("i1", "ic-1", "IC", { cluster_kind: "innodb_cluster", cluster_id: "cid-1", gr_group_name: "gr-1", cluster_name: "core", member_role: "primary", router_hosts: ["router1.example", "[2001:db8::5]:6446"], recorded_at: T }),
  idDb("i2", "ic-2", "IC", { cluster_kind: "innodb_cluster", cluster_id: "cid-1", gr_group_name: "gr-1", cluster_name: "core", member_role: "secondary", recorded_at: T }),
  idDb("i3", "ic-rr", "IC", { cluster_kind: "innodb_cluster", cluster_id: "cid-1", cluster_name: "core", source_uuids: ["u-i1"], recorded_at: T }),
];
assert.deepEqual(topologyCluster(icMembers), { kind: "innodb_cluster", label: "InnoDB Cluster", name: "core" });
assert.deepEqual(
  topologyCluster([
    idDb("r1", "gr-1", "GR", { cluster_kind: "group_replication", gr_group_name: "gr-9", member_role: "primary", recorded_at: T }),
    idDb("r2", "gr-2", "GR", { cluster_kind: "group_replication", gr_group_name: "gr-9", member_role: "secondary", recorded_at: T }),
  ]),
  { kind: "group_replication", label: "Group Replication", name: "" },
);
assert.deepEqual(
  topologyCluster([
    idDb("c1", "cs-1", "CS", { cluster_kind: "innodb_cluster", cluster_id: "cid-a", clusterset_id: "cs-1", clusterset_name: "global", recorded_at: T }),
    idDb("c2", "cs-2", "CS", { cluster_kind: "innodb_cluster", cluster_id: "cid-b", clusterset_id: "cs-1", clusterset_name: "global", recorded_at: T }),
  ]),
  { kind: "clusterset", label: "InnoDB ClusterSet", name: "global" },
);

// Replication topology (source + replica via saved server_uuid/source_uuids).
const replMembers = [
  idDb("m1", "primary-box", "R", { server_uuid: "uuid-src", recorded_at: T }),
  idDb("m2", "replica-box", "R", { server_uuid: "uuid-rep", source_uuids: ["uuid-src"], recorded_at: T }),
  idDb("m3", "chain-box", "R", { server_uuid: "uuid-chain", source_uuids: ["uuid-rep"], recorded_at: T }),
];
assert.deepEqual(topologyCluster(replMembers), { kind: "replication", label: "Replication", name: "" });
// Sibling replicas sharing a recorded external source form one connected replication component.
assert.deepEqual(
  topologyCluster([
    idDb("s1", "rep-a", "R", { server_uuid: "u-ra", source_uuids: ["ext-A"], recorded_at: T }),
    idDb("s2", "rep-b", "R", { server_uuid: "u-rb", source_uuids: ["ext-A"], recorded_at: T }),
  ]),
  { kind: "replication", label: "Replication", name: "" },
);
// Unrelated replicas or a source/replica pair plus an unrelated external replica are not one replication topology.
assert.equal(
  topologyCluster([
    idDb("u1", "rep-a", "R", { server_uuid: "u-ra", source_uuids: ["ext-A"], recorded_at: T }),
    idDb("u2", "rep-b", "R", { server_uuid: "u-rb", source_uuids: ["ext-B"], recorded_at: T }),
  ]),
  null,
);
assert.equal(
  topologyCluster([
    idDb("m1", "src", "R", { server_uuid: "uuid-src", recorded_at: T }),
    idDb("m2", "rep", "R", { server_uuid: "uuid-rep", source_uuids: ["uuid-src"], recorded_at: T }),
    idDb("m3", "other-rep", "R", { server_uuid: "uuid-ext", source_uuids: ["ext-B"], recorded_at: T }),
  ]),
  null,
);

// Disagreement, unread members, and no guessing from names/ports.
assert.equal(topologyCluster([]), null);
assert.equal(topologyCluster([idDb("x1", "galera-primary:4567", "X", null)]), null);
assert.equal(
  topologyCluster([
    idDb("x1", "n1", "X", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "a" }),
    idDb("x2", "n2", "X", { cluster_kind: "galera", wsrep_cluster_uuid: "w2", cluster_name: "b" }),
  ]),
  null,
);
assert.equal(
  topologyCluster([
    idDb("x1", "n1", "X", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "a" }),
    idDb("x2", "n2", "X", null),
  ]),
  null,
);
assert.deepEqual(
  topologyCluster([
    idDb("x1", "n1", "X", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "a" }),
    idDb("x2", "n2", "X", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", cluster_name: "b" }),
  ]),
  { kind: "galera", label: "Galera", name: "" },
);
// Saved UUID/ID without cluster_kind still reads the identity field without guessing names.
assert.deepEqual(memberCluster({ wsrep_cluster_uuid: "w9" }), { kind: "galera", field: "wsrep_cluster_uuid", value: "w9", name: "" });
assert.deepEqual(memberCluster({ cluster_id: "c9", cluster_name: "ic" }), { kind: "innodb_cluster", field: "cluster_id", value: "c9", name: "ic" });

// Last known roles and read timestamps.
assert.deepEqual(memberRole(icMembers[0], icMembers), { role: "primary", at: T });
assert.deepEqual(memberRole(icMembers[1], icMembers), { role: "secondary", at: T });
assert.deepEqual(memberRole(icMembers[2], icMembers), { role: "replica", at: T });
assert.deepEqual(memberRole(replMembers[0], replMembers), { role: "source", at: T });
assert.deepEqual(memberRole(replMembers[1], replMembers), { role: "source and replica", at: T });
assert.deepEqual(memberRole(replMembers[2], replMembers), { role: "replica", at: T });
assert.deepEqual(
  memberRole(idDb("g1", "g1", "G", { cluster_kind: "galera", wsrep_cluster_uuid: "w1", recorded_at: T }), []),
  { role: "node", at: T },
);
assert.deepEqual(memberRole(idDb("u1", "u1", "", null), []), { role: null, at: null });
// The time beside a role is the time of the view the role came from.
{
  const TC = "2026-12-08T11:30:00Z", TR = "2026-12-08T10:05:00Z";
  const raw = { cluster_kind: "innodb_cluster", cluster_id: "c1", server_uuid: "u-ic", source_uuids: ["u-source"],
    recorded_at: TC, cluster_recorded_at: TC, replication_recorded_at: TR, server_recorded_at: TC };
  assert.deepEqual(
    { c: cleanIdentity(raw).cluster_recorded_at, r: cleanIdentity(raw).replication_recorded_at, s: cleanIdentity(raw).server_recorded_at },
    { c: TC, r: TR, s: TC },
  );
  const replica = idDb("t1", "ic-rr", "IC", cleanIdentity(raw));
  assert.deepEqual(memberRole(replica, [replica]), { role: "replica", at: TR });
  const primary = idDb("t2", "ic-p", "IC", cleanIdentity({ ...raw, member_role: "primary", source_uuids: undefined }));
  assert.deepEqual(memberRole(primary, [primary]), { role: "primary", at: TC });
  // Role "source" takes the newest replication_recorded_at among the members naming it;
  // "source and replica" takes the older of the two times; none recorded shows no time.
  const T1 = "2026-12-08T09:15:00Z", T2 = "2026-12-08T10:30:00Z", T3 = "2026-12-08T11:00:00Z";
  const src = idDb("s0", "src", "R", cleanIdentity({
    cluster_kind: "innodb_cluster", cluster_id: "c1", server_uuid: "u-src",
    recorded_at: TC, cluster_recorded_at: TC, server_recorded_at: TC,
  }));
  const repOld = idDb("r1", "rep-old", "R", cleanIdentity({
    server_uuid: "u-r1", source_uuids: ["u-src"],
    recorded_at: TC, cluster_recorded_at: TC, replication_recorded_at: T1,
  }));
  const repNew = idDb("r2", "rep-new", "R", cleanIdentity({
    server_uuid: "u-r2", source_uuids: ["u-src"],
    recorded_at: TC, cluster_recorded_at: TC, replication_recorded_at: T2,
  }));
  assert.deepEqual(memberRole(src, [src, repOld]), { role: "source", at: T1 });
  assert.deepEqual(memberRole(src, [src, repOld, repNew]), { role: "source", at: T2 });
  // Source and replica: older of own replication_recorded_at and naming replicas' newest replication_recorded_at.
  const midNewer = idDb("m-hi", "mid-hi", "R", cleanIdentity({
    server_uuid: "u-mid", source_uuids: ["u-up"],
    recorded_at: TC, replication_recorded_at: T3,
  }));
  const midOlder = idDb("m-lo", "mid-lo", "R", cleanIdentity({
    server_uuid: "u-mid", source_uuids: ["u-up"],
    recorded_at: TC, replication_recorded_at: T1,
  }));
  const leaf = idDb("leaf", "leaf", "R", cleanIdentity({
    server_uuid: "u-leaf", source_uuids: ["u-mid"],
    recorded_at: TC, replication_recorded_at: T2,
  }));
  assert.deepEqual(memberRole(midNewer, [midNewer, leaf]), { role: "source and replica", at: T2 });
  assert.deepEqual(memberRole(midOlder, [midOlder, leaf]), { role: "source and replica", at: T1 });
  // No replication_recorded_at on naming members -> no time.
  const untimedRep = idDb("r-no-t", "rep-no-t", "R", cleanIdentity({
    server_uuid: "u-rnt", source_uuids: ["u-src"],
    recorded_at: TC, cluster_recorded_at: TC,
  }));
  assert.deepEqual(memberRole(src, [src, untimedRep]), { role: "source", at: null });
}
assert.match(lastRead(T), /^Last read /);
assert.equal(lastRead(null), null);
assert.equal(lastRead("not-a-date"), null);

// SSH host extraction and InnoDB Cluster Router host vs SSH host labels.
assert.equal(sshHostOf({ ...sh("s1", "R", "IC"), host: "router1.example" }), "router1.example");
assert.equal(sshHostOf({ ...sh("s1", "R", "IC"), target: "ops@router1.example:2222" }), "router1.example");
assert.equal(sshHostOf({ ...sh("s1", "R", "IC"), target: "ops@[2001:db8::5]:22" }), "2001:db8::5");
assert.equal(sshMemberLabel({ ...sh("s1", "R", "IC"), host: "ROUTER1.example" }, "innodb_cluster", icMembers), "Router host");
assert.equal(sshMemberLabel({ ...sh("s2", "V6", "IC"), target: "ops@[2001:db8::5]:22" }, "clusterset", icMembers), "Router host");
assert.equal(sshMemberLabel({ ...sh("s3", "Ops", "IC"), host: "ops.example" }, "innodb_cluster", icMembers), "SSH host");
assert.equal(sshMemberLabel({ ...sh("s1", "R", "G"), host: "router1.example" }, "galera", icMembers), null);
assert.equal(sshMemberLabel({ ...sh("s1", "R", ""), host: "router1.example" }, null, icMembers), null);

// Cluster suggestions: same cluster not in one topology together.
{
  const dbs = [
    idDb("a1", "PXC 1", "", { cluster_kind: "pxc", wsrep_cluster_uuid: "w-pxc", cluster_name: "" }),
    idDb("a2", "PXC 2", "", { cluster_kind: "pxc", wsrep_cluster_uuid: "w-pxc", cluster_name: "billing" }),
    idDb("b1", "IC 1", "Prod", { cluster_kind: "innodb_cluster", cluster_id: "c-prod", cluster_name: "Prod" }),
    idDb("b2", "IC 2", "", { cluster_kind: "innodb_cluster", cluster_id: "c-prod", cluster_name: "Prod" }),
    idDb("c1", "Done 1", "Done", { cluster_kind: "galera", wsrep_cluster_uuid: "w-done", cluster_name: "done" }),
    idDb("c2", "Done 2", "Done", { cluster_kind: "galera", wsrep_cluster_uuid: "w-done", cluster_name: "done" }),
    idDb("s1", "Solo", "", { cluster_kind: "group_replication", gr_group_name: "gr-solo" }),
  ];
  const topos = [
    { name: "Prod", type: null, read_only: false, profile_ids: ["b1"], ssh_ids: [] },
    { name: "Done", type: null, read_only: false, profile_ids: ["c1", "c2"], ssh_ids: [] },
  ];
  const sug = clusterSuggestions(dbs, topos);
  assert.deepEqual(
    sug.map((s) => ({ kind: s.kind, field: s.field, value: s.value, profile_ids: s.profile_ids, name: s.name, suggested_name: s.suggested_name })),
    [
      { kind: "pxc", field: "wsrep_cluster_uuid", value: "w-pxc", profile_ids: ["a1", "a2"], name: "", suggested_name: "Percona XtraDB Cluster" },
      { kind: "innodb_cluster", field: "cluster_id", value: "c-prod", profile_ids: ["b1", "b2"], name: "Prod", suggested_name: "Prod 2" },
    ],
  );
  assert.deepEqual(membersOf(topos[1], dbs).map((d) => d.id), ["c1", "c2"]);

  // F1: suggestion named only when every member agrees; store cleaning runs before the taken check.
  for (const pair of [
    [
      idDb("e1", "Evil first", "", { cluster_kind: "innodb_cluster", cluster_id: "c-evil", cluster_name: "<img src=x onerror=window.__clr_xss=1>" }),
      idDb("r1", "Real 1", "", { cluster_kind: "innodb_cluster", cluster_id: "c-evil", cluster_name: "mfcluster" }),
      idDb("r2", "Real 2", "", { cluster_kind: "innodb_cluster", cluster_id: "c-evil", cluster_name: "mfcluster" }),
    ],
    [
      idDb("r1", "Real 1", "", { cluster_kind: "innodb_cluster", cluster_id: "c-evil", cluster_name: "mfcluster" }),
      idDb("e1", "Evil last", "", { cluster_kind: "innodb_cluster", cluster_id: "c-evil", cluster_name: "<img src=x onerror=window.__clr_xss=1>" }),
    ],
  ]) {
    const [s] = clusterSuggestions(pair, []);
    assert.equal(s.name, "", "disagreeing cluster names yield an empty suggestion name");
    assert.equal(s.suggested_name, "InnoDB Cluster", "disagreeing cluster names suggest the kind label");
  }

  for (const dirty of ["pay\u0000", "pay\u200b", "pay\u202e", "pa\u00ady", "pay\u0085", "pay\ud800", "pay\udc00", " pay\u200b\u0000 "]) {
    const [s] = clusterSuggestions([
      idDb("d1", "D1", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-dirty", cluster_name: dirty }),
      idDb("d2", "D2", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-dirty", cluster_name: dirty }),
    ], []);
    assert.equal(s.suggested_name, "pay", `control/format/surrogate chars stripped from ${JSON.stringify(dirty)}`);
    assert.doesNotMatch(s.suggested_name, /[\u0000-\u001f\u007f-\u009f\u00ad\u200b\u202e\ud800-\udfff]/);
  }

  {
    const [s] = clusterSuggestions([
      idDb("f1", "F1", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-empty", cluster_name: "\u202e\u200b\ud800" }),
      idDb("f2", "F2", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-empty", cluster_name: "\u202e\u200b\ud800" }),
    ], []);
    assert.equal(s.suggested_name, "Galera", "only Cc/Cf/Cs chars fall back to the kind label");
  }

  for (const dirtyProd of ["Prod\u0000", "Prod\u200b", "\u202eProd\u00ad", " Prod\ud800 "]) {
    const [s] = clusterSuggestions([
      idDb("p1", "P1", "", { cluster_kind: "innodb_cluster", cluster_id: "c-taken", cluster_name: dirtyProd }),
      idDb("p2", "P2", "", { cluster_kind: "innodb_cluster", cluster_id: "c-taken", cluster_name: dirtyProd }),
    ], [{ name: "Prod", type: null, read_only: false, profile_ids: ["p1"], ssh_ids: [] }]);
    assert.equal(s.suggested_name, "Prod 2", `cleaned ${JSON.stringify(dirtyProd)} collides with Prod and gets suffix`);
  }

  {
    const longEmoji = "x".repeat(79) + "😀";
    const [s1] = clusterSuggestions([
      idDb("l1", "L1", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-long1", cluster_name: longEmoji }),
      idDb("l2", "L2", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-long1", cluster_name: longEmoji }),
    ], []);
    assert.ok(s1.suggested_name.length <= 80 && !/[\ud800-\udfff]$/.test(s1.suggested_name), "80-unit slice never leaves an unpaired surrogate");

    const takenEmoji = "x".repeat(74) + "😀";
    const [s2] = clusterSuggestions([
      idDb("l3", "L3", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-long2", cluster_name: takenEmoji }),
      idDb("l4", "L4", "", { cluster_kind: "galera", wsrep_cluster_uuid: "w-long2", cluster_name: takenEmoji }),
    ], [{ name: takenEmoji, type: null, read_only: false, profile_ids: ["l3"], ssh_ids: [] }]);
    assert.ok(s2.suggested_name.length <= 80 && s2.suggested_name.endsWith(" 2"));
    assert.equal(s2.suggested_name.replace(/ 2$/, "").match(/[\ud800-\udbff]$/), null, "suffix slice never splits a surrogate pair");
  }
}

// serversOf(), galeraDiffers() and galeraNote() across Remote management and Galera node SSH states.
{
  const profiles = [{ id: "g1" }, { id: "g2" }, { id: "g3" }, { id: "g4" }, { id: "g5" }];
  const links = [
    { profile_id: "g2", ssh_connection_id: "s2", unit: "mariadb.service", state: "stale" },
    { profile_id: "g3", ssh_connection_id: "s3", unit: null, state: "linked" },
    { profile_id: "g4", ssh_connection_id: "s4", unit: null, state: "missing" },
    { profile_id: "orphan", ssh_connection_id: "s1", unit: null, state: "linked" },
  ];
  const nodes = [
    { profile_id: "g1", ssh_connection_id: "s1", state: "stale" },
    { profile_id: "g2", ssh_connection_id: "s2", state: "stale" },
    { profile_id: "g3", ssh_connection_id: "s3", state: "stale" },
    { profile_id: "g4", ssh_connection_id: null, state: "linked" },
    { profile_id: "g5", ssh_connection_id: null, state: "linked" },
    { profile_id: "orphan", ssh_connection_id: "s1", state: "linked" },
  ];
  const merged = serversOf(profiles, links, nodes);
  assert.deepEqual(merged.map((s) => [s.profile_id, s.source, s.state, s.galera?.state ?? null]), [
    ["g1", "galera", "stale", "stale"],
    ["g2", "remote", "stale", "stale"],
    ["g3", "remote", "linked", "stale"],
    ["g4", "remote", "missing", "linked"],
  ]);
  const byId = new Map(merged.map((s) => [s.profile_id, s]));
  assert.equal(galeraDiffers(byId.get("g1")), false);
  assert.equal(galeraDiffers(byId.get("g2")), true);
  assert.equal(galeraDiffers(byId.get("g3")), true);
  assert.equal(galeraDiffers({ profile_id: "g3", ssh_connection_id: "s3", unit: null, state: "linked", source: "remote", galera: { ssh_connection_id: "s3", state: "linked" } }), false);
  assert.equal(galeraDiffers({ profile_id: "g3", ssh_connection_id: "s3", unit: null, state: "linked", source: "remote", galera: { ssh_connection_id: "s3", state: "missing" } }), true);

  const gData = {
    databases: [
      db("g1", "Galera 1", "Shop"),
      db("g2", "Galera 2", "Shop"),
      db("g3", "Galera 3", ""),
      db("g4", "Galera 4", "Shop"),
      db("g6", "Galera 6", "Shop"),
    ],
    ssh: [sh("s1", "Host 1", "Shop"), sh("s2", "Host 2", "Shop"), sh("s3", "Host 3")],
    servers: merged,
    topologies: [{ name: "Shop", type: null, read_only: false, profile_ids: ["g1", "g2", "g4", "g6"], ssh_ids: ["s1", "s2"] }],
  };

  // Both stale (DB endpoint edited): must NOT claim Remote management uses an SSH connection, and must offer fix: "link".
  const bothStale = galeraNote(byId.get("g2"), gData);
  assert.equal(bothStale?.fix, "link");
  assert.doesNotMatch(bothStale.text, /Remote management uses/);
  assert.match(bothStale.text, /Remote management does not apply/);
  assert.match(bothStale.text, /Cluster node operations do not use them/);

  // Stale Galera node access on a profile removed from a topology (Remote linked): notes outside a topology, no cluster fix.
  const removedTopo = galeraNote(byId.get("g3"), gData);
  assert.equal(removedTopo?.fix, null);
  assert.match(removedTopo.text, /outside a topology/);
  assert.match(removedTopo.text, /Remote management uses Host 3/);

  // Missing Remote SSH with linked Galera node access without SSH: does NOT claim Remote management uses anything.
  const missingRemote = galeraNote(byId.get("g4"), gData);
  assert.equal(missingRemote?.fix, "link");
  assert.doesNotMatch(missingRemote.text, /Remote management uses/);
  assert.match(missingRemote.text, /have no SSH connection/);
  assert.match(missingRemote.text, /Remote management does not apply/);

  // Stale Remote link with linked Galera node access (ssh_connection_id: null): must NOT say Remote management uses an SSH connection.
  const staleRemoteNoGaleraSsh = galeraNote(
    { profile_id: "g6", ssh_connection_id: "s2", unit: null, state: "stale", source: "remote", galera: { ssh_connection_id: null, state: "linked" } },
    gData,
  );
  assert.equal(staleRemoteNoGaleraSsh?.fix, "link");
  assert.doesNotMatch(staleRemoteNoGaleraSsh.text, /Remote management uses/);
  assert.match(staleRemoteNoGaleraSsh.text, /have no SSH connection/);
  assert.match(staleRemoteNoGaleraSsh.text, /Remote management does not apply/);

  // Galera-only stale node: fix: "link", explains neither applies.
  const galeraOnlyStale = galeraNote(byId.get("g1"), gData);
  assert.equal(galeraOnlyStale?.fix, "link");
  assert.match(galeraOnlyStale.text, /no Remote management link/);
  assert.match(galeraOnlyStale.text, /Cluster node operations do not use them/);

  // Linked Remote + stale Galera inside a topology: offers fix: "cluster".
  const linkedRemoteStaleGalera = galeraNote(
    { profile_id: "g6", ssh_connection_id: "s2", unit: null, state: "linked", source: "remote", galera: { ssh_connection_id: "s2", state: "stale" } },
    gData,
  );
  assert.equal(linkedRemoteStaleGalera?.fix, "cluster");
  assert.match(linkedRemoteStaleGalera.text, /Remote management uses Host 2/);

  // Both stale by an SSH host or port edit: the SSH sentence appears once.
  const sshBoth = galeraNote(
    { profile_id: "g2", ssh_connection_id: "s1", unit: null, state: "stale", stale_reason: "ssh_target_changed", source: "remote",
      galera: { ssh_connection_id: "s1", state: "stale", stale_reason: "ssh_target_changed" } },
    gData,
  );
  const sentence = "The SSH connection's host or port changed.";
  assert.equal(sshBoth.text.split(sentence).length - 1, 1, `SSH sentence once: ${sshBoth.text}`);
  const sshServerOnly = galeraNote(
    { profile_id: "g2", ssh_connection_id: "s1", unit: null, state: "stale", stale_reason: "ssh_target_changed", source: "remote",
      galera: { ssh_connection_id: "s1", state: "missing" } },
    gData,
  );
  assert.equal(sshServerOnly.text.split(sentence).length - 1, 1, `SSH sentence once: ${sshServerOnly.text}`);

  // Matching linked Remote and Galera: no note.
  assert.equal(
    galeraNote(
      { profile_id: "g6", ssh_connection_id: "s2", unit: null, state: "linked", source: "remote", galera: { ssh_connection_id: "s2", state: "linked" } },
      gData,
    ),
    null,
  );
}
console.log("Connections filter and identity checks passed.");
