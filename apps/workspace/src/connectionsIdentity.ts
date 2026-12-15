// What the saved topology identity of each database connection says about its
// cluster (pure; no React, no I/O). The identity is recorded by earlier reads
// (myflames/connection_groups.py identity_from_report, stored by
// workspace_store.record_topology_identity): nothing here guesses from names,
// hosts or ports, and nothing opens a session.
import type { ConnDatabase, ConnectionsData, ConnServer, ConnSsh, ConnTopology, LinkState } from "./connectionsModel";

/** The saved `topology_identity` of a profile; absent fields were never recorded. */
export type TopologyIdentity = {
  server_uuid?: string;
  gr_group_name?: string;
  cluster_kind?: string;
  cluster_name?: string;
  cluster_id?: string;
  clusterset_id?: string;
  clusterset_name?: string;
  wsrep_cluster_uuid?: string;
  wsrep_node_uuid?: string;
  member_role?: string;
  source_uuids?: string[];
  router_hosts?: string[];
  recorded_at?: string;
  /** When each view last read its own facts; recorded_at is only the headline time. */
  cluster_recorded_at?: string;
  replication_recorded_at?: string;
  server_recorded_at?: string;
};

export type ClusterKind = "galera" | "pxc" | "innodb_cluster" | "group_replication" | "clusterset" | "replication";

export const CLUSTER_LABEL: Record<ClusterKind, string> = {
  galera: "Galera",
  pxc: "Percona XtraDB Cluster",
  innodb_cluster: "InnoDB Cluster",
  group_replication: "Group Replication",
  clusterset: "InnoDB ClusterSet",
  replication: "Replication",
};

export const KIND_NOT_READ = "Kind not read yet";

export type ClusterFact = {
  kind: ClusterKind;
  /** The saved identity field that names the cluster, and its value. */
  field: "wsrep_cluster_uuid" | "gr_group_name" | "cluster_id" | "clusterset_id";
  value: string;
  /** The cluster's name as recorded ("" when none was recorded). */
  name: string;
};

const text = (v: unknown): string => (typeof v === "string" ? v : "");
const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x !== "") : []);

/** Keep only the recorded identity fields this module reads; anything else is dropped. */
export function cleanIdentity(raw: unknown): TopologyIdentity | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const out: TopologyIdentity = {};
  for (const key of ["server_uuid", "gr_group_name", "cluster_kind", "cluster_name", "cluster_id", "clusterset_id",
    "clusterset_name", "wsrep_cluster_uuid", "wsrep_node_uuid", "member_role", "recorded_at",
    "cluster_recorded_at", "replication_recorded_at", "server_recorded_at"] as const) {
    if (text(r[key])) out[key] = text(r[key]);
  }
  if (Array.isArray(r.source_uuids)) out.source_uuids = list(r.source_uuids);
  if (Array.isArray(r.router_hosts)) out.router_hosts = list(r.router_hosts);
  return Object.keys(out).length ? out : null;
}

/** The cluster one member's saved identity names, or null when none was recorded. */
export function memberCluster(id: TopologyIdentity | null | undefined): ClusterFact | null {
  if (!id) return null;
  if (id.clusterset_id) return { kind: "clusterset", field: "clusterset_id", value: id.clusterset_id, name: id.clusterset_name || "" };
  const kind = id.cluster_kind;
  if (id.wsrep_cluster_uuid && (!kind || kind === "galera" || kind === "pxc")) {
    return { kind: kind === "pxc" ? "pxc" : "galera", field: "wsrep_cluster_uuid", value: id.wsrep_cluster_uuid, name: id.cluster_name || "" };
  }
  if (id.cluster_id && (!kind || kind === "innodb_cluster")) {
    return { kind: "innodb_cluster", field: "cluster_id", value: id.cluster_id, name: id.cluster_name || "" };
  }
  if (id.gr_group_name && (!kind || kind === "group_replication" || kind === "innodb_cluster")) {
    return { kind: kind === "innodb_cluster" ? "innodb_cluster" : "group_replication", field: "gr_group_name", value: id.gr_group_name, name: id.cluster_name || "" };
  }
  return null;
}

/** Other members whose saved identity lists this member as a replication source. */
function replicasNaming(db: ConnDatabase, members: ConnDatabase[]): ConnDatabase[] {
  const uuid = db.identity?.server_uuid;
  return uuid ? members.filter((m) => m.id !== db.id && (m.identity?.source_uuids ?? []).includes(uuid)) : [];
}

const isReplica = (db: ConnDatabase) => (db.identity?.source_uuids ?? []).length > 0;

/** True when all members form one connected replication component through saved
 * server_uuid/source_uuids links or shared recorded source_uuids. */
function isConnectedReplication(members: ConnDatabase[]): boolean {
  if (members.length < 2) return false;
  const byUuid = new Map<string, number[]>();
  const link = (uuid: string, index: number) => {
    const group = byUuid.get(uuid);
    if (group) group.push(index);
    else byUuid.set(uuid, [index]);
  };
  const activeSources = new Set<string>();
  members.forEach((m, i) => {
    for (const src of m.identity?.source_uuids ?? []) {
      activeSources.add(src);
      link(src, i);
    }
  });
  if (activeSources.size === 0) return false;
  members.forEach((m, i) => {
    const uuid = m.identity?.server_uuid;
    if (uuid && activeSources.has(uuid)) link(uuid, i);
  });
  const memberUuids = members.map((m) => {
    const uuids = new Set(m.identity?.source_uuids ?? []);
    const uuid = m.identity?.server_uuid;
    if (uuid && activeSources.has(uuid)) uuids.add(uuid);
    return uuids;
  });
  const visited = new Set<number>([0]);
  const queue = [0];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const uuid of memberUuids[cur]) {
      for (const next of byUuid.get(uuid) ?? []) {
        if (!visited.has(next)) {
          visited.add(next);
          queue.push(next);
        }
      }
    }
  }
  return visited.size === members.length;
}

export type TopologyCluster = { kind: ClusterKind; label: string; name: string };

/** The kind and name the members' saved identities agree on, or null ("Kind not read yet"). */
export function topologyCluster(members: ConnDatabase[]): TopologyCluster | null {
  if (members.length === 0) return null;
  const facts = members.map((m) => memberCluster(m.identity));
  const first = facts[0];
  if (first && facts.every((f) => f && f.kind === first.kind && f.field === first.field && f.value === first.value)) {
    const names = new Set(facts.map((f) => f!.name));
    return { kind: first.kind, label: CLUSTER_LABEL[first.kind], name: names.size === 1 ? first.name : "" };
  }
  // Replication: no member names a cluster, and all members form one connected
  // replication component through their saved server_uuid/source_uuids.
  if (members.length > 1 && facts.every((f) => f === null) && isConnectedReplication(members)) {
    return { kind: "replication", label: CLUSTER_LABEL.replication, name: "" };
  }
  return null;
}

/** The cluster a saved topology runs, from its members' recorded identities.
 * Every member agreeing (topologyCluster) decides it; otherwise the members
 * with cluster evidence must agree, and the rest (`unnamed`: a ProxySQL or
 * Readyset member, an async replica, or a node never read) neither decide
 * nor block it. A topology whose members name no cluster but one of them a
 * replication source is "replication". Home's Cluster actions and Topology's
 * Cluster actions tab both follow this rule. */
export type SavedTopologyCluster = {
  kind: ClusterKind;
  name: string;
  nodes: ConnDatabase[];
  unnamed: ConnDatabase[];
};

export function savedClusterOf(members: ConnDatabase[]): SavedTopologyCluster | null {
  const whole = topologyCluster(members);
  if (whole) return { kind: whole.kind, name: whole.name, nodes: members, unnamed: [] };
  const facts = members.map((m) => ({ m, f: memberCluster(m.identity) }));
  const withFact = facts.filter((x) => x.f !== null);
  const first = withFact[0]?.f;
  // No member names a cluster, and one replicates from a source: a
  // replication topology (with a Readyset or ProxySQL member never read, say).
  if (!first && members.some((m) => (m.identity?.source_uuids ?? []).length > 0)) {
    return { kind: "replication", name: "", nodes: members, unnamed: [] };
  }
  if (!first || !withFact.every(({ f }) => f!.kind === first.kind && f!.field === first.field && f!.value === first.value)) return null;
  const names = new Set(withFact.map(({ f }) => f!.name));
  return {
    kind: first.kind,
    name: names.size === 1 ? first.name : "",
    nodes: withFact.map(({ m }) => m),
    unnamed: facts.filter((x) => x.f === null).map(({ m }) => m),
  };
}

export type MemberRole = { role: string | null; at: string | null };

function parsedTime(at: string | null | undefined): number | null {
  if (!at) return null;
  const ms = new Date(at).getTime();
  return Number.isNaN(ms) ? null : ms;
}

function replicationReadAt(id: TopologyIdentity | null | undefined): string | null {
  if (!id) return null;
  if (id.replication_recorded_at) return id.replication_recorded_at;
  // Identities saved before per-view times carry only recorded_at.
  if (!id.cluster_recorded_at && !id.server_recorded_at) return id.recorded_at || null;
  return null;
}

function newestReplicationAt(members: ConnDatabase[]): string | null {
  let best: string | null = null;
  let bestMs = -Infinity;
  for (const m of members) {
    const at = replicationReadAt(m.identity);
    const ms = parsedTime(at);
    if (at && ms !== null && ms > bestMs) {
      best = at;
      bestMs = ms;
    }
  }
  return best;
}

/** A member's last known role from saved identities (null when none is recorded)
 * and the time of its last recorded read. */
export function memberRole(db: ConnDatabase, members: ConnDatabase[]): MemberRole {
  const id = db.identity;
  const headline = id?.recorded_at || null;
  // The time beside a role is the time of the view the role came from.
  const clusterAt = id?.cluster_recorded_at || headline;
  const fact = memberCluster(id);
  if (fact && (fact.kind === "galera" || fact.kind === "pxc")) return { role: "node", at: clusterAt };
  if (fact && (fact.kind === "innodb_cluster" || fact.kind === "group_replication" || fact.kind === "clusterset")) {
    const recorded = id?.member_role?.toLowerCase();
    if (recorded === "primary" || recorded === "secondary") return { role: recorded, at: clusterAt };
  }
  const namingMembers = replicasNaming(db, members);
  const source = namingMembers.length > 0;
  const replica = isReplica(db);
  if (source && replica) {
    const sourceAt = newestReplicationAt(namingMembers);
    const replicaAt = replicationReadAt(id);
    const sMs = parsedTime(sourceAt);
    const rMs = parsedTime(replicaAt);
    const at = sourceAt && replicaAt && sMs !== null && rMs !== null
      ? (sMs <= rMs ? sourceAt : replicaAt)
      : null;
    return { role: "source and replica", at };
  }
  if (source) {
    return { role: "source", at: newestReplicationAt(namingMembers) };
  }
  if (replica) {
    return { role: "replica", at: replicationReadAt(id) };
  }
  return { role: null, at: headline };
}

/** "Last read <date time>" in the viewer's locale; null when nothing was recorded or the time is not valid. */
export function lastRead(at: string | null): string | null {
  if (!at) return null;
  const when = new Date(at);
  if (Number.isNaN(when.getTime())) return null;
  return `Last read ${when.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`;
}

function hostOnly(raw: string): string {
  let host = raw.trim();
  if (host.startsWith("[")) return host.slice(1, host.indexOf("]") > 0 ? host.indexOf("]") : undefined).trim().toLowerCase();
  const colon = host.lastIndexOf(":");
  if (colon > 0 && host.indexOf(":") === colon) host = host.slice(0, colon);
  return host.trim().toLowerCase();
}

/** The host part of an SSH connection's user@host:port target. */
export function sshHostOf(ssh: ConnSsh): string {
  if (ssh.host) return ssh.host;
  const at = ssh.target.lastIndexOf("@");
  let host = at >= 0 ? ssh.target.slice(at + 1) : ssh.target;
  if (host.startsWith("[")) return host.slice(1, host.indexOf("]") > 0 ? host.indexOf("]") : undefined);
  const colon = host.lastIndexOf(":");
  if (colon > 0 && host.indexOf(":") === colon) host = host.slice(0, colon);
  return host;
}

/** In an InnoDB Cluster topology, "Router host" when the members' saved identity
 * lists a router on the SSH host, otherwise "SSH host"; null in any other topology. */
export function sshMemberLabel(ssh: ConnSsh, topologyKind: ClusterKind | null, members: ConnDatabase[]): string | null {
  if (topologyKind !== "innodb_cluster" && topologyKind !== "clusterset") return null;
  const host = hostOnly(sshHostOf(ssh));
  const routers = new Set(members.flatMap((m) => m.identity?.router_hosts ?? []).map(hostOnly).filter(Boolean));
  return host && routers.has(host) ? "Router host" : "SSH host";
}

export type ClusterSuggestion = ClusterFact & {
  label: string;
  /** Saved database connections whose identity names this cluster (two or more). */
  profile_ids: string[];
  /** A topology name to start the editor with. */
  suggested_name: string;
};

const sliceTopologyName = (value: string, max: number): string => {
  const cut = value.slice(0, max);
  const last = cut.length > 0 ? cut.charCodeAt(cut.length - 1) : 0;
  // Never end on an unpaired high surrogate when max cuts a surrogate pair.
  return (last >= 0xd800 && last <= 0xdbff && value.length > max ? cut.slice(0, -1) : cut).trim();
};

/** Clean a cluster name with the store's validate_group / suggested_name rule
 * (no Cc, Cf or Cs characters, trimmed, max 80 UTF-16 units). */
export function cleanTopologyName(raw: string): string {
  return sliceTopologyName(raw.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "").trim(), 80);
}

/** Saved database connections that one cluster holds but that are not all in one topology. */
export function clusterSuggestions(databases: ConnDatabase[], topologies: ConnTopology[] = []): ClusterSuggestion[] {
  const groups = new Map<string, { fact: ClusterFact; names: Set<string>; ids: string[] }>();
  for (const db of databases) {
    const fact = memberCluster(db.identity);
    if (!fact) continue;
    const key = `${fact.field}\u0000${fact.value}`;
    const g = groups.get(key);
    if (g) {
      g.ids.push(db.id);
      g.names.add(fact.name);
    } else groups.set(key, { fact, names: new Set([fact.name]), ids: [db.id] });
  }
  const taken = new Set(topologies.map((t) => t.name));
  const out: ClusterSuggestion[] = [];
  for (const { fact, names, ids } of groups.values()) {
    if (ids.length < 2) continue;
    const homes = new Set(ids.map((id) => databases.find((d) => d.id === id)?.topology ?? ""));
    if (homes.size === 1 && !homes.has("")) continue;
    const label = CLUSTER_LABEL[fact.kind];
    // Name the suggestion only when every member's recorded name agrees (topologyCluster's rule).
    const agreedName = names.size === 1 ? fact.name : "";
    const base = cleanTopologyName(agreedName) || label;
    let name = base;
    for (let n = 2; taken.has(name); n += 1) {
      const suffix = ` ${n}`;
      name = `${sliceTopologyName(base, Math.min(75, 80 - suffix.length))}${suffix}`;
    }
    out.push({ ...fact, name: agreedName, label, profile_ids: [...ids].sort(), suggested_name: name });
  }
  return out.sort((a, b) => a.suggested_name.localeCompare(b.suggested_name));
}

/** "InnoDB Cluster · prod" for a cluster, or "Kind not read yet". */
export function clusterText(c: { label: string; name: string } | null): string {
  return c ? (c.name ? `${c.label} · ${c.name}` : c.label) : KIND_NOT_READ;
}

/** The database members of a topology, in member order, from every saved database connection. */
export function membersOf(topology: ConnTopology, databases: ConnDatabase[]): ConnDatabase[] {
  const byId = new Map(databases.map((d) => [d.id, d]));
  return topology.profile_ids.map((id) => byId.get(id)).filter((d): d is ConnDatabase => d !== undefined);
}

export type StaleReason = "ssh_target_changed";

export const SSH_STALE_TEXT = "The SSH connection's host or port changed. Link it again.";

/** The explicit stale reason recorded on a stale link, or null for endpoint/topology changes. */
export function staleReason(item: { state: LinkState } | null | undefined): StaleReason | null {
  if (!item || item.state !== "stale") return null;
  const reason = (item as { stale_reason?: unknown }).stale_reason;
  return reason === "ssh_target_changed" ? "ssh_target_changed" : null;
}

/** Server connections: every Remote management link, with the Galera node SSH
 * settings of the same database connection attached, plus a server connection
 * for Galera node SSH settings that have an SSH connection but no Remote
 * management link. Saved metadata only. */
export function serversOf(
  profiles: ReadonlyArray<{ id: string }>,
  links: ReadonlyArray<{ profile_id: string; ssh_connection_id: string; unit: string | null; state: LinkState; stale_reason?: string | null }>,
  nodes: ReadonlyArray<{ profile_id: string; ssh_connection_id: string | null; state: LinkState; stale_reason?: string | null }>,
): ConnServer[] {
  const known = new Set(profiles.map((p) => p.id));
  const galera = new Map(nodes.filter((n) => known.has(n.profile_id)).map((n) => [n.profile_id, n]));
  const withReason = <T extends object>(obj: T, reason: string | null | undefined): T =>
    reason === "ssh_target_changed" ? ({ ...obj, stale_reason: reason } as T) : obj;
  const out: ConnServer[] = links.filter((l) => known.has(l.profile_id)).map((l) => {
    const node = galera.get(l.profile_id);
    const galeraEntry = node
      ? withReason({ ssh_connection_id: node.ssh_connection_id, state: node.state }, node.stale_reason)
      : null;
    return withReason({ ...l, source: "remote", galera: galeraEntry }, l.stale_reason);
  });
  for (const node of galera.values()) {
    if (!node.ssh_connection_id || out.some((s) => s.profile_id === node.profile_id)) continue;
    const galeraEntry = withReason({ ssh_connection_id: node.ssh_connection_id, state: node.state }, node.stale_reason);
    out.push(withReason({
      profile_id: node.profile_id,
      ssh_connection_id: node.ssh_connection_id,
      unit: null,
      state: node.state,
      source: "galera",
      galera: galeraEntry,
    }, node.stale_reason));
  }
  return out.sort((a, b) => a.profile_id.localeCompare(b.profile_id));
}

/** True when a Remote management server connection also has Galera node SSH
 * settings that are stale, missing, or point to a different SSH connection. */
export function galeraDiffers(server: ConnServer): boolean {
  return server.source !== "galera" && Boolean(
    server.galera && (server.galera.state !== "linked" || server.galera.ssh_connection_id !== server.ssh_connection_id),
  );
}

/** When Topology's Cluster tab's Galera node SSH settings and the Remote management
 * link of one database connection differ, which one applies and how to fix it. */
export function galeraNote(
  server: ConnServer,
  data: ConnectionsData,
): { text: string; fix: "link" | "cluster" | null } | null {
  const g = server.galera;
  if (!g) return null;
  const db = data.databases.find((d) => d.id === server.profile_id);
  const topologyName = db?.topology.trim() || "";
  const gSshChanged = staleReason(g) === "ssh_target_changed";
  const serverSshChanged = staleReason(server) === "ssh_target_changed";
  const name = (id: string | null) => {
    const ssh = id ? data.ssh.find((s) => s.id === id) : undefined;
    return ssh ? (ssh.name || ssh.target || ssh.id) : id ? "a deleted SSH connection" : "no SSH connection";
  };
  if (server.source === "galera") {
    const extra = g.state === "stale"
      ? gSshChanged
        ? ` ${SSH_STALE_TEXT}`
        : topologyName
          ? " The node settings also belong to an earlier address or topology, so Cluster node operations do not use them."
          : " This database connection is outside a topology and the node settings belong to an earlier address or topology, so Cluster node operations do not use them."
      : g.state === "missing"
        ? " The SSH connection was deleted, so Cluster node operations do not use it."
        : "";
    return {
      text: `These are the Galera node SSH settings of Topology's Cluster tab (${name(g.ssh_connection_id)}); this database connection has no Remote management link, so service control and host reads have no SSH connection.${extra}`,
      fix: "link",
    };
  }
  if (server.state !== "linked") {
    if (g.state === "stale" && gSshChanged && serverSshChanged) {
      return {
        text: `${SSH_STALE_TEXT} Cluster node operations do not use the Galera node SSH settings and Remote management does not apply.`,
        fix: "link",
      };
    }
    const remoteReason = server.state === "stale"
      ? serverSshChanged
        ? "Remote management does not apply"
        : "the Remote management link is stale because the database connection's address changed, so Remote management does not apply"
      : "the Remote management SSH connection was deleted, so Remote management does not apply";
    const suffix = serverSshChanged || gSshChanged ? ` ${SSH_STALE_TEXT}` : " Link the SSH connection again.";
    if (g.state === "stale") {
      const galeraPart = gSshChanged
        ? "Cluster node operations do not use the Galera node SSH settings"
        : topologyName
          ? "The Galera node SSH settings belong to an earlier address or topology, so Cluster node operations do not use them"
          : "This database connection is outside a topology and its Galera node SSH settings belong to an earlier address or topology, so Cluster node operations do not use them";
      return {
        text: `${galeraPart}; ${remoteReason}.${suffix}`,
        fix: "link",
      };
    }
    if (g.state === "missing") {
      return {
        text: `The Galera node SSH connection was deleted, so Cluster node operations do not use it; ${remoteReason}.${suffix}`,
        fix: "link",
      };
    }
    const galeraPart = g.ssh_connection_id === null
      ? "Cluster node operations have no SSH connection (Galera node SSH settings)"
      : `Cluster node operations use ${name(g.ssh_connection_id)} (Galera node SSH settings)`;
    return {
      text: `${galeraPart}; ${remoteReason}.${suffix}`,
      fix: "link",
    };
  }
  if (g.state === "stale") {
    if (gSshChanged) {
      if (!topologyName) {
        return {
          text: `This database connection is outside a topology. ${SSH_STALE_TEXT} Cluster node operations do not use the Galera node SSH settings; Remote management uses ${name(server.ssh_connection_id)}.`,
          fix: null,
        };
      }
      return {
        text: `${SSH_STALE_TEXT} Cluster node operations do not use the Galera node SSH settings; Remote management uses ${name(server.ssh_connection_id)}. Save Node access again in Topology's Cluster tab.`,
        fix: "cluster",
      };
    }
    if (!topologyName) {
      return {
        text: `This database connection is outside a topology and its Galera node SSH settings belong to an earlier address or topology, so Cluster node operations do not use them; Remote management uses ${name(server.ssh_connection_id)}.`,
        fix: null,
      };
    }
    return {
      text: `The Galera node SSH settings belong to an earlier address or topology, so Cluster node operations do not use them; Remote management uses ${name(server.ssh_connection_id)}. Save Node access again in Topology's Cluster tab.`,
      fix: "cluster",
    };
  }
  if (g.state === "missing") {
    return {
      text: `The Galera node SSH connection was deleted, so Cluster node operations do not use it; Remote management uses ${name(server.ssh_connection_id)}. Link the SSH connection again so both use one.`,
      fix: "link",
    };
  }
  if (g.ssh_connection_id !== server.ssh_connection_id) {
    const galeraPart = g.ssh_connection_id === null
      ? "Cluster node operations have no SSH connection (Galera node SSH settings)"
      : `Cluster node operations use ${name(g.ssh_connection_id)} (Galera node SSH settings)`;
    return {
      text: `${galeraPart}; Remote management uses ${name(server.ssh_connection_id)}. Link the SSH connection again so both use one.`,
      fix: "link",
    };
  }
  return null;
}
