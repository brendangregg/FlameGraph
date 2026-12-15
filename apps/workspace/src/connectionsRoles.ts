// Roles and order of the compact Connections views (Grid and Stack): pure, no
// React, no I/O. Roles come only from saved topology identities
// (connectionsIdentity.ts); a connection with no recorded role is a plain
// "Database" or "SSH" tile, never a guessed one.
import { serverLinkBlocker, type ConnDatabase, type ConnectionsData, type ConnServer, type ConnSsh, type ConnTopology } from "./connectionsModel";
import { memberRole, membersOf, savedClusterOf, sshMemberLabel, topologyCluster, type ClusterKind, type TopologyCluster } from "./connectionsIdentity";

const ROLE_WORD: Record<string, string> = {
  primary: "Primary",
  secondary: "Secondary",
  source: "Source",
  replica: "Replica",
  node: "Node",
  "source and replica": "Source and replica",
};
const ROLE_RANK: Record<string, number> = { primary: 0, source: 0, "source and replica": 1, secondary: 2, replica: 2, node: 3 };

export type RoledDatabase = { db: ConnDatabase; role: string | null; word: string; rank: number; at: string | null };
export type RoledSsh = { ssh: ConnSsh; word: string; router: boolean };

/** A database connection's recorded role, its tile word and its sort rank. */
export function roleOf(db: ConnDatabase, topology: ConnTopology | undefined, all: ConnDatabase[]): RoledDatabase {
  const r = memberRole(db, topology ? membersOf(topology, all) : [db]);
  const role = r.role;
  return { db, role, word: role ? ROLE_WORD[role] ?? role : "", rank: role ? ROLE_RANK[role] ?? 4 : 5, at: r.at };
}

export function sortRoled(list: RoledDatabase[]): RoledDatabase[] {
  return [...list].sort((a, b) => a.rank - b.rank || a.db.name.localeCompare(b.db.name));
}

/** "Router host" or "SSH host" inside an InnoDB Cluster topology, else no word (the key icon says SSH). */
export function sshRole(c: ConnSsh, kind: ClusterKind | null, members: ConnDatabase[]): RoledSsh {
  const label = sshMemberLabel(c, kind, members);
  return { ssh: c, word: label ?? "", router: label === "Router host" };
}

/** One group of the Grid: a topology (or the connections in none) with its shown members. */
export type GridGroup = {
  key: string;
  topology: ConnTopology | null;
  cluster: TopologyCluster | null;
  /** The kind Cluster actions follow (savedClusterOf, as Topology's tab):
   * a cluster with a ProxySQL or Readyset member still offers them. */
  actionsKind: ClusterKind | null;
  databases: RoledDatabase[];
  ssh: RoledSsh[];
};

/** The Grid's groups: each shown topology by name, then "Not in a topology" when it has anything. */
export function gridGroups(shown: ConnectionsData, all: ConnDatabase[], topologyByName: ReadonlyMap<string, ConnTopology>): GridGroup[] {
  const topologies = [...shown.topologies].sort((a, b) => a.name.localeCompare(b.name));
  const out: GridGroup[] = [];
  const placedDb = new Set<string>();
  const placedSsh = new Set<string>();
  for (const t of topologies) {
    const members = membersOf(t, all);
    const cluster = topologyCluster(members);
    const dbs = shown.databases.filter((d) => d.topology === t.name || t.profile_ids.includes(d.id));
    const ssh = shown.ssh.filter((c) => c.topology === t.name || t.ssh_ids.includes(c.id));
    dbs.forEach((d) => placedDb.add(d.id));
    ssh.forEach((c) => placedSsh.add(c.id));
    out.push({
      key: `topology:${t.name}`,
      topology: t,
      cluster,
      actionsKind: savedClusterOf(members)?.kind ?? null,
      databases: sortRoled(dbs.map((d) => roleOf(d, t, all))),
      ssh: ssh.map((c) => sshRole(c, cluster?.kind ?? null, members)).sort((a, b) => Number(b.router) - Number(a.router) || a.ssh.name.localeCompare(b.ssh.name)),
    });
  }
  const restDb = shown.databases.filter((d) => !placedDb.has(d.id));
  const restSsh = shown.ssh.filter((c) => !placedSsh.has(c.id));
  if (restDb.length || restSsh.length) {
    out.push({
      key: "none",
      topology: null,
      cluster: null,
      actionsKind: null,
      databases: sortRoled(restDb.map((d) => roleOf(d, d.topology ? topologyByName.get(d.topology) : undefined, all))),
      ssh: restSsh.map((c) => ({ ssh: c, word: "", router: false })).sort((a, b) => a.ssh.name.localeCompare(b.ssh.name)),
    });
  }
  return out;
}

/** One tier of the Stack, top to bottom. */
export type StackTier =
  | { key: string; title: string; kind: "ssh"; ssh: RoledSsh[] }
  | { key: string; title: string; kind: "database"; databases: RoledDatabase[] };

const isGroupReplication = (k: ClusterKind | null) => k === "innodb_cluster" || k === "group_replication" || k === "clusterset";

/** The Stack's tiers for one topology (or the connections in none), by recorded role:
 * InnoDB Cluster: Routers, Primary, Secondaries; Replication: Source, Source and replica,
 * Replicas; Galera: Nodes; else one Database connections tier. Members whose role was not
 * read form "Role not read yet". SSH connections linked to a shown database connection
 * hang under it (host plate) and are not repeated; the rest close the stack. */
export function stackTiers(
  shown: ConnectionsData, topology: ConnTopology | null, all: ConnDatabase[], servers: ConnServer[],
): { cluster: TopologyCluster | null; actionsKind: ClusterKind | null; tiers: StackTier[] } {
  const members = topology ? membersOf(topology, all) : [];
  const cluster = topology ? topologyCluster(members) : null;
  const actionsKind = topology ? savedClusterOf(members)?.kind ?? null : null;
  const kind = cluster?.kind ?? null;
  const roled = sortRoled(shown.databases.map((d) => roleOf(d, topology ?? undefined, all)));
  const shownIds = new Set(shown.databases.map((d) => d.id));
  const linkedSsh = new Set(servers.filter((s) => shownIds.has(s.profile_id)).map((s) => s.ssh_connection_id));
  const ssh = shown.ssh.map((c) => sshRole(c, kind, members));
  const routers = ssh.filter((r) => r.router);
  const others = ssh.filter((r) => !r.router && !linkedSsh.has(r.ssh.id));
  const tiers: StackTier[] = [];
  const db = (key: string, title: string, list: RoledDatabase[]) => { if (list.length) tiers.push({ key, title, kind: "database", databases: list }); };
  if (routers.length) tiers.push({ key: "routers", title: "Routers", kind: "ssh", ssh: routers });
  // Tier by the roles that were recorded, even when the topology's kind is not agreed
  // yet (a member that was never read, such as a Readyset cache, leaves it unknown).
  const has = (...roles: string[]) => roled.some((r) => r.role !== null && roles.includes(r.role));
  if (isGroupReplication(kind) || (kind === null && has("primary", "secondary"))) {
    db("primary", "Primary", roled.filter((r) => r.role === "primary"));
    db("secondary", "Secondaries", roled.filter((r) => r.role === "secondary"));
    db("unread", "Role not read yet", roled.filter((r) => r.role !== "primary" && r.role !== "secondary"));
  } else if (kind === "galera" || kind === "pxc" || (kind === null && has("node"))) {
    db("nodes", "Nodes", roled);
  } else if (kind === "replication" || (kind === null && has("source", "replica", "source and replica"))) {
    db("source", "Source", roled.filter((r) => r.role === "source"));
    db("both", "Source and replica", roled.filter((r) => r.role === "source and replica"));
    db("replica", "Replicas", roled.filter((r) => r.role === "replica"));
    db("unread", "Role not read yet", roled.filter((r) => !r.role));
  } else {
    db("databases", "Database connections", roled);
  }
  if (others.length) tiers.push({ key: "ssh", title: routers.length ? "Other SSH connections" : "SSH connections", kind: "ssh", ssh: others });
  return { cluster, actionsKind, tiers };
}

/** Cluster actions over SSH (rolling restart, bootstrap, member restart) need a valid
 * Remote management link on every database member: how many have one, and why the rest do not. */
export type TopologyReadiness = { total: number; linked: number; issues: string[]; ready: boolean };

export function topologyReadiness(
  topology: ConnTopology, all: ConnDatabase[], servers: ReadonlyMap<string, ConnServer>, ssh: ReadonlyMap<string, ConnSsh>,
): TopologyReadiness {
  const members = membersOf(topology, all);
  const issues: string[] = [];
  let linked = 0;
  for (const m of members) {
    const blocker = serverLinkBlocker(servers.get(m.id), m, (() => { const s = servers.get(m.id); return s ? ssh.get(s.ssh_connection_id) : undefined; })());
    if (blocker) issues.push(`${m.name}: ${blocker.why_not}`);
    else linked += 1;
  }
  return { total: members.length, linked, issues, ready: members.length > 0 && linked === members.length };
}

/** Cluster kinds whose topology offers cluster or member actions over SSH. */
export const hasClusterActions = (kind: ClusterKind | null | undefined) =>
  kind === "galera" || kind === "pxc" || kind === "innodb_cluster" || kind === "group_replication" || kind === "clusterset";
