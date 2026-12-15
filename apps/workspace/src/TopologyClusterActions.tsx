// The Topology place's Cluster actions tab: the commands a cluster topology
// offers over SSH, the same ones as the topology's inspector on Home
// (topologyActions.ts): cluster-wide Rolling restart and Bootstrap Primary for
// Galera and Percona XtraDB Cluster, and Restart, Stop and Start per member.
// Each member needs a Remote management link (its database connection plus an
// SSH connection); a member without one keeps its buttons, disabled with the
// reason. Built from saved metadata and the Topology place's own Map read
// only: nothing here opens a session until a command is clicked, and every
// command opens a plan to review first.
import { ActionGroup } from "./CatalogActions";
import { Icon } from "./components";
import { useWritePolicy } from "./Connections";
import { linkWarning } from "./ConnectionsTiles";
import { CLUSTER_LABEL, memberCluster, membersOf, savedClusterOf, type ClusterKind, type SavedTopologyCluster } from "./connectionsIdentity";
import {
  topologyMemberActions,
  topologyRemoteActions,
  type ConnDatabase,
  type ConnectionsData,
  type ConnServer,
  type ConnSsh,
} from "./connectionsModel";
import { roleOf, sortRoled, topologyReadiness } from "./connectionsRoles";
import { EmptyState, InspectorSection, ToolbarButton } from "./kit";
import type { TopologyActionRunner } from "./topologyActions";
import type { MapMemberNode, TopologyMap } from "./topologyApi";

export type ClusterActionsLookup = {
  servers: ReadonlyMap<string, ConnServer>;
  ssh: ReadonlyMap<string, ConnSsh>;
};

export function clusterActionsLookup(data: ConnectionsData): ClusterActionsLookup {
  return {
    servers: new Map(data.servers.map((s) => [s.profile_id, s])),
    ssh: new Map(data.ssh.map((s) => [s.id, s])),
  };
}

export type { SavedTopologyCluster } from "./connectionsIdentity";

/** The cluster a saved topology runs (connectionsIdentity.savedClusterOf). */
export function savedTopologyCluster(data: ConnectionsData, name: string): SavedTopologyCluster | null {
  const topology = data.topologies.find((t) => t.name === name);
  return topology ? savedClusterOf(membersOf(topology, data.databases)) : null;
}

/** The cluster kind of a saved topology (savedTopologyCluster). */
export function savedClusterKind(data: ConnectionsData, name: string): ClusterKind | null {
  return savedTopologyCluster(data, name)?.kind ?? null;
}

/** Galera kinds share wsrep identities; InnoDB Cluster, ClusterSet and Group
 * Replication share Group Replication's. */
// Direction controls a server-reported name could carry (LRE..RLO, LRI..PDI,
// LRM, RLM, ALM): removed before the name is isolated.
const stripBidi = (text: string) => text.replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, "");
const family = (kind: string) => (kind === "galera" || kind === "pxc" ? "wsrep" : kind === "replication" ? "replication" : "gr");

/** What each member of a cluster topology is to Cluster actions. A ProxySQL or
 * Readyset member saves no identity, and neither does a node never read, so
 * the saved identities alone cannot tell them apart: the Map read can. */
export type ClusterMembership = {
  kind: ClusterKind;
  name: string;
  /** Nodes of the cluster: a saved identity names it, or the Map read finds them in it. */
  nodes: ConnDatabase[];
  /** Known not to be nodes, with the reason shown: a ProxySQL, Readyset,
   * replica or standalone member as the Map read found it, a member whose
   * saved identity names another cluster, another saved connection to the
   * same server. Cluster actions skip them, as the backend does
   * (remote_cluster_actions R3). */
  others: Map<string, string>;
  /** Not known either way yet (never read, or its read failed): no node
   * actions, and the whole-cluster commands wait for a read that tells. */
  unread: Map<string, string>;
};

export function clusterMembership(
  data: ConnectionsData, name: string, fallbackKind: ClusterKind | null, map: TopologyMap | null,
): ClusterMembership | null {
  const topology = data.topologies.find((t) => t.name === name);
  if (!topology) return null;
  const members = membersOf(topology, data.databases);
  const savedAll = savedTopologyCluster(data, name);
  const saved = savedAll && savedAll.kind !== "replication" ? savedAll : null;
  const kind = saved?.kind ?? (fallbackKind && fallbackKind !== "replication" ? fallbackKind : null);
  if (!kind) return null;
  const fam = family(kind);
  const savedNodes = new Set((saved?.nodes ?? []).map((m) => m.id));
  const savedFact = saved?.nodes.map((m) => memberCluster(m.identity)).find((f) => f !== null) ?? null;
  // Without a saved verdict, facts of this kind's family count only while they name one cluster.
  const familyFacts = members.map((m) => memberCluster(m.identity)).filter((f): f is NonNullable<typeof f> => !!f && family(f.kind) === fam);
  const oneCluster = new Set(familyFacts.map((f) => `${f.field}:${f.value}`)).size === 1;
  const mapNodes = new Map((map?.nodes ?? [])
    .filter((n): n is MapMemberNode => n.kind === "member")
    .map((n) => [n.profile_id, n]));
  const clusters = map?.clusters ?? [];
  // A box holds the members its nodes attest (members) and every member that
  // reported the cluster's identity (seen_from): a Galera node outside the
  // Primary component, or a Group Replication member whose group is stopped
  // (OFFLINE), which the read gives the role of a standalone server or a
  // replica (topology_group.py member roles, cluster boxes).
  const inBox = (c: (typeof clusters)[number], id: string) => c.members.includes(id) || c.seen_from.includes(id);
  const boxes = clusters.filter((c) => family(c.kind) === fam);
  // The box holding most saved nodes; a tie names no box (the read cannot
  // say which cluster the topology runs, so nothing is enabled on a guess).
  const overlap = (c: (typeof clusters)[number]) => [...savedNodes].filter((id) => inBox(c, id)).length;
  const ranked = [...boxes].sort((a, b) => overlap(b) - overlap(a));
  const box = ranked.length > 0 && overlap(ranked[0]) > 0
    ? (ranked.length > 1 && overlap(ranked[1]) === overlap(ranked[0]) ? null : ranked[0])
    : boxes.length === 1 ? boxes[0] : null;
  const nameOf = (id: string) => members.find((m) => m.id === id)?.name || id;
  const nodes: ConnDatabase[] = [];
  const others = new Map<string, string>();
  const unread = new Map<string, string>();
  for (const m of members) {
    const fact = memberCluster(m.identity);
    const read = mapNodes.get(m.id);
    const readOk = read?.outcome === "read";
    // Where the Map read found the member, if anywhere.
    const where = (read?.cluster_id ? clusters.find((c) => c.id === read.cluster_id) : undefined)
      ?? clusters.find((c) => inBox(c, m.id));
    // Another saved connection to a server already in the list is never a
    // second node, whatever its saved identity says.
    if (read?.duplicate_of) others.set(m.id, `Same server as ${nameOf(read.duplicate_of)}`);
    else if (box && inBox(box, m.id)) nodes.push(m);
    else if (where && family(where.kind) !== fam) others.set(m.id, `In another cluster (${CLUSTER_LABEL[where.kind]})`);
    // The cluster name comes from the server: drop its own direction controls,
    // then isolate it (FSI ... PDI) so it cannot reorder the text around it.
    else if (where && box) others.set(m.id, where.name ? `In another cluster (\u2068${stripBidi(where.name)}\u2069)` : "In another cluster");
    // Several clusters of this kind and no saved node to pick one: the read
    // cannot tell which one the topology runs.
    else if (where) unread.set(m.id, "In one of several clusters the Map found");
    // Outside every box, the read gives these roles only to a server in
    // neither Group Replication nor Galera (topology_group.py member roles):
    // a live read outranks a saved identity.
    else if (readOk && (read.role === "proxy" || read.role === "cache" || read.role === "replica"
      || read.role === "source" || read.role === "standalone")) others.set(m.id, "Not a cluster node");
    else if (savedNodes.has(m.id)) nodes.push(m);
    else if (fact && family(fact.kind) !== fam) others.set(m.id, `In another cluster (${CLUSTER_LABEL[fact.kind]})`);
    else if (fact && savedFact && fact.field === savedFact.field && fact.value !== savedFact.value) others.set(m.id, "In another cluster");
    // A node role in no box: the read reached a cluster node that reported
    // no cluster identity, so which cluster it is in is not known.
    else if (readOk && (read.role === "node" || read.role === "primary" || read.role === "secondary")) unread.set(m.id, "Its cluster could not be confirmed");
    else if (!saved && fact && oneCluster) nodes.push(m);
    else unread.set(m.id, read && !readOk ? "Could not be read" : readOk ? "Its role could not be read" : "Not read yet");
  }
  const names = new Set(familyFacts.map((f) => f.name).filter(Boolean));
  // The live box's name first: a saved name may predate a rename.
  return { kind, name: box?.name || saved?.name || (names.size === 1 ? [...names][0] : ""), nodes, others, unread };
}

function SshLine({ server, ssh }: { server?: ConnServer; ssh?: ConnSsh }) {
  if (!server) {
    return (
      <span className="tca-ssh is-warn">
        <Icon name="warning" size={12} /> No SSH host linked
      </span>
    );
  }
  const warn = linkWarning(server);
  return (
    <span className={`tca-ssh${warn ? " is-warn" : ""}`}
      title={ssh ? `${ssh.name} (${ssh.target})${server.unit ? `, ${server.unit}` : ""}` : undefined}>
      <Icon name={warn ? "warning" : "key"} size={12} />
      <bdi>{ssh?.name ?? "SSH connection deleted"}</bdi>
      {warn ? <span> · {warn}</span> : server.unit ? <small> · <bdi>{server.unit}</bdi></small> : null}
    </span>
  );
}

/** Node actions for one member, for the Map and Members inspectors. */
export function MemberActionsSection({ data, topologyName, profileId, runner, kind: fallbackKind = null, map = null }: {
  data: ConnectionsData;
  topologyName: string;
  profileId: string;
  runner: TopologyActionRunner;
  /** The kind the Topology place settled on (saved, the Cluster read or the Map). */
  kind?: ClusterKind | null;
  /** The Topology place's Map read, which tells nodes from other members. */
  map?: TopologyMap | null;
}) {
  // The shell's write policy (settings still loading or unreadable) blocks
  // every change, as in the cluster view; the backend refuses it either way.
  const blocked = useWritePolicy()?.blocked ?? "";
  const topology = data.topologies.find((t) => t.name === topologyName);
  const db = data.databases.find((d) => d.id === profileId);
  if (!topology || !db || !topology.profile_ids.includes(profileId)) return null;
  // The same membership as the Cluster actions tab: node actions for nodes only.
  const cluster = clusterMembership(data, topologyName, fallbackKind, map);
  if (!cluster || !cluster.nodes.some((n) => n.id === profileId)) return null;
  const kind = cluster.kind;
  const { servers, ssh } = clusterActionsLookup(data);
  const server = servers.get(profileId);
  const linked = server ? ssh.get(server.ssh_connection_id) : undefined;
  const list = topologyMemberActions(kind, db, server, linked);
  if (list.length === 0) return null;
  return (
    <InspectorSection title="Node actions">
      <div className="service-actions-section" data-member-actions={profileId}>
        <p className="tca-inspector-ssh"><SshLine server={server} ssh={linked} /></p>
        <ActionGroup
          list={list}
          label={`Node actions for ${db.name}`}
          blocked={blocked}
          planning={runner.planningIn(`member:${profileId}:`)}
          busy={runner.locked}
          onStart={(a) => runner.startMember(profileId, db.name, a)}
        />
        {runner.feedback(`member:${profileId}`)}
      </div>
    </InspectorSection>
  );
}

export function TopologyClusterActions({ topologyName, data, fallbackKind = null, map = null, loadError, activeMemberId, runner, onRetry, onOpenConnections, onOpenMap, onRecover }: {
  topologyName: string;
  /** The kind read live (the Cluster read or the Map), for a topology whose
   * saved identities do not name it yet. */
  fallbackKind?: ClusterKind | null;
  /** The Topology place's Map read, which tells nodes from other members. */
  map?: TopologyMap | null;
  /** Null while the saved SSH connections and links are read. */
  data: ConnectionsData | null;
  loadError: string;
  activeMemberId: string;
  runner: TopologyActionRunner;
  onRetry: () => void;
  onOpenConnections?: () => void;
  /** Show the Map tab, whose read tells members not read yet apart. */
  onOpenMap?: () => void;
  /** Galera and PXC: open the Recovery advisor (ClusterRecovery.tsx). */
  onRecover?: () => void;
}) {
  const blocked = useWritePolicy()?.blocked ?? "";
  if (loadError && !data) {
    return (
      <EmptyState icon="warning" title="Could not read the saved SSH links"
        action={<ToolbarButton primary onClick={onRetry}>Retry</ToolbarButton>}>
        {loadError}
      </EmptyState>
    );
  }
  if (!data) return <p className="hint">Reading the saved SSH links…</p>;
  const topology = data.topologies.find((t) => t.name === topologyName);
  if (!topology) {
    return (
      <EmptyState icon="globe" title="This topology is not saved any more">
        Open a saved topology to run cluster actions.
      </EmptyState>
    );
  }
  const members = membersOf(topology, data.databases);
  const cluster = clusterMembership(data, topologyName, fallbackKind, map);
  const kind = cluster?.kind ?? null;
  const nodes = cluster?.nodes ?? [];
  const others = cluster?.others ?? new Map<string, string>();
  const unread = cluster?.unread ?? new Map<string, string>();
  const unreadMembers = members.filter((m) => unread.has(m.id));
  const { servers, ssh } = clusterActionsLookup(data);
  // Readiness and the whole-cluster blockers count the cluster's nodes, and
  // members not read yet (they may be nodes): a ProxySQL or Readyset member
  // needs no SSH link to restart the cluster.
  const counted = [...nodes, ...unreadMembers];
  const ready = topologyReadiness({ ...topology, profile_ids: counted.map((m) => m.id) }, data.databases, servers, ssh);
  // "Every member is Read-only" is asked of the members the commands act on,
  // not of a ProxySQL or Readyset member they skip.
  const acted = { ...topology, read_only: counted.length > 0 && counted.every((m) => m.read_only) };
  const whole = topologyRemoteActions(acted, kind, nodes, servers, ssh, unreadMembers);
  const roled = sortRoled(members.map((m: ConnDatabase) => roleOf(m, topology, data.databases)));

  return (
    <div className="tca" data-testid="topology-cluster-actions">
      <div className="tca-head">
        <span className="tca-kind">
          <strong>{kind ? CLUSTER_LABEL[kind] : "Cluster"}</strong>
          {cluster?.name ? <> · <bdi>{cluster.name}</bdi></> : null}
          {` · ${nodes.length} ${nodes.length === 1 ? "node" : "nodes"}`}
          {others.size > 0 && ` · ${others.size} other ${others.size === 1 ? "member" : "members"}`}
          {unread.size > 0 && ` · ${unread.size} not read yet`}
        </span>
        <span className={`creadiness ${ready.ready ? "is-ready" : "is-partial"}`}
          title={ready.issues.length ? ready.issues.join("\n") : undefined}>
          <Icon name={ready.ready ? "check" : "warning"} size={12} />
          {ready.ready
            ? `Remote management on all ${ready.total} members`
            : `Remote management on ${ready.linked} of ${ready.total} members`}
        </span>
        {!ready.ready && onOpenConnections && (
          <button type="button" className="text-button" onClick={onOpenConnections}>Link SSH hosts in Connections</button>
        )}
        {unread.size > 0 && onOpenMap && (
          <button type="button" className="text-button" data-action="topology-read-map" onClick={onOpenMap}
            title="The Map read tells the cluster's nodes from ProxySQL, Readyset and replicas">Read the Map</button>
        )}
      </div>
      <p className="hint tca-note">Each command opens a plan to review first. Nothing runs on a server until you confirm it.</p>

      {whole.length > 0 && (
        <section className="tca-section" aria-labelledby="tca-whole">
          <h3 id="tca-whole" className="tca-title">Whole cluster</h3>
          <div className="service-actions-section">
            <ActionGroup
              list={whole}
              label={`Cluster actions for ${topologyName}`}
              blocked={blocked}
              planning={runner.planningIn("topology:")}
              busy={runner.locked}
              onStart={runner.startTopology}
            />
            {runner.feedback("topology")}
          </div>
        </section>
      )}

      {onRecover && (
        <section className="tca-section" aria-labelledby="tca-recovery">
          <h3 id="tca-recovery" className="tca-title">Recovery</h3>
          <div className="tca-recovery">
            <p className="hint">
              Every node stopped, or no Primary component? The Recovery advisor finds the most advanced node
              (wsrep_last_committed while mysqld runs, grastate.dat or wsrep-recover while it is down) and bootstraps
              from that node only. It shows each host command first; running one over SSH needs a review.
            </p>
            <button type="button" className="button" data-action="topology-recovery" onClick={onRecover}>Recover a stopped cluster…</button>
          </div>
        </section>
      )}

      <section className="tca-section" aria-labelledby="tca-members">
        <h3 id="tca-members" className="tca-title">Members</h3>
        <ul className="tca-members">
          {roled.map(({ db, word }) => {
            const server = servers.get(db.id);
            const linked = server ? ssh.get(server.ssh_connection_id) : undefined;
            const otherWhy = others.get(db.id) ?? "";
            const unreadWhy = unread.get(db.id) ?? "";
            const list = otherWhy || unreadWhy ? [] : topologyMemberActions(kind, db, server, linked);
            const active = db.id === activeMemberId;
            return (
              <li key={db.id} className={`tca-member${active ? " is-active" : ""}`} data-member-actions={db.id}>
                <div className="tca-member-row">
                  <span className="tca-member-name">
                    <Icon name="database" size={14} />
                    <strong title={db.name}><bdi>{db.name}</bdi></strong>
                    {word && <span className="tca-role">{word}</span>}
                    {active && <span className="tca-active" title="The member single-server views use">Active member</span>}
                  </span>
                  <span className="tca-target" title={db.target}><bdi>{db.target}</bdi></span>
                  {otherWhy || unreadWhy ? <span className="tca-ssh" data-member-state={otherWhy ? "other" : "unread"}><bdi>{otherWhy || unreadWhy}</bdi></span> : <SshLine server={server} ssh={linked} />}
                  {list.length > 0 ? (
                    <ActionGroup
                      list={list}
                      label={`Node actions for ${db.name}`}
                      blocked={blocked}
                      planning={runner.planningIn(`member:${db.id}:`)}
                      busy={runner.locked}
                      onStart={(a) => runner.startMember(db.id, db.name, a)}
                    />
                  ) : <span className="hint">{otherWhy ? "Cluster actions skip it" : unreadWhy ? "The Map read tells whether it is a node" : "No node actions for this kind"}</span>}
                </div>
                {runner.feedback(`member:${db.id}`)}
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}
