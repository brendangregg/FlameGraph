// The shared contract of the Connections area (Home > Connections): the four
// kinds of connection object and the props of the presentational views that
// draw them (ConnectionsGrid, ConnectionsStack and ConnectionsSections). Connections.tsx builds
// ConnectionsData from saved metadata only; nothing here opens a session.
import type { ConnectionType } from "./api";
import type { SshAuth } from "./filesApi";
import type { ClusterSuggestion, TopologyIdentity } from "./connectionsIdentity";

/** A saved database connection (a profile). */
export type ConnDatabase = {
  id: string;
  name: string;
  /** user@host:port, as connectionTarget() prints it. */
  target: string;
  type: ConnectionType | null;
  read_only: boolean;
  /** Topology name; "" when it is in none. */
  topology: string;
  /** The saved topology identity from earlier reads (connectionsIdentity.ts); null when none. */
  identity?: TopologyIdentity | null;
};

/** A saved SSH connection. */
export type ConnSsh = {
  id: string;
  name: string;
  /** user@host:port of the SSH login. */
  target: string;
  auth: SshAuth;
  /** Topology name; "" when it is in none. */
  topology: string;
  /** The SSH host alone, when known (Router host labels compare it). */
  host?: string;
};

/** linked: endpoint unchanged and SSH connection present; stale: the database
 * connection's endpoint changed since the link was saved; missing: the SSH
 * connection was deleted. */
export type LinkState = "linked" | "stale" | "missing";

/** A server connection: a database connection whose Remote management links
 * an SSH connection on the same host. At most one per database connection. */
export type ConnServer = {
  profile_id: string;
  ssh_connection_id: string;
  /** The systemd unit, when one was saved. */
  unit: string | null;
  state: LinkState;
  /** Where the link comes from: Remote management (default) or only the
   * Cluster place's Galera node SSH settings (Node access). */
  source?: "remote" | "galera";
  /** The Galera node SSH settings of this database connection, when saved. */
  galera?: GaleraNodeSsh | null;
};

/** The Cluster place's per-node SSH settings (Node access), as saved: stale when
 * the node access belongs to an earlier endpoint or topology (Cluster ignores it). */
export type GaleraNodeSsh = { ssh_connection_id: string | null; state: LinkState };

/** A topology: database members (and so their server connections) and SSH members. */
export type ConnTopology = {
  name: string;
  /** The strictest member type. */
  type: ConnectionType | null;
  /** True only when every database member is read-only. */
  read_only: boolean;
  profile_ids: string[];
  ssh_ids: string[];
};

/** One selectable item; a server connection is keyed by its database connection. */
export type ConnRef =
  | { kind: "topology"; name: string }
  | { kind: "server"; profile_id: string }
  | { kind: "database"; id: string }
  | { kind: "ssh"; id: string };

export type ConnKind = ConnRef["kind"];

export type ConnectionsData = {
  databases: ConnDatabase[];
  ssh: ConnSsh[];
  servers: ConnServer[];
  topologies: ConnTopology[];
};

/** Counts per area inside the chosen scope, before the search (the "M" of "N of M"). */
export type ConnTotals = {
  topologies: number;
  servers: number;
  databases: number;
  ssh: number;
  /** Everything saved, regardless of scope: only for "nothing saved at all" checks. */
  saved?: { topologies: number; servers: number; databases: number; ssh: number };
};

/** Active scope and search state passed to presentational views. */
export type ConnFilterState = {
  /** True when the scope is not "All connections". */
  scoped: boolean;
  query: string;
  onClearSearch: () => void;
};

/** Name lookups built from the unfiltered data: a card or row shown through
 * one side only (a server connection whose peer the search hides) still
 * resolves the other side's name, target, type and state. */
export type ConnLookup = {
  databases: Map<string, ConnDatabase>;
  ssh: Map<string, ConnSsh>;
  topologies?: Map<string, ConnTopology>;
  /** Every server connection, by database connection id (topology readiness counts all members). */
  servers?: Map<string, ConnServer>;
};

/** Props of every presentational Connections view. */
export type ConnViewProps = ConnectionsData & {
  /** Lookups over everything saved; when absent the views use the arrays above. */
  lookup?: ConnLookup;
  /** Counts before filtering, for "N of M" badges and filtered empty states. */
  totals?: ConnTotals;
  /** Scope and search state, for filtered empty messages and Clear search. */
  filter?: ConnFilterState;
  selected: ConnRef | null;
  /** The database connection in use, if any (marked "In use"). */
  activeProfileId: string | null;
  /** The topology in use, if any. */
  activeTopology: string | null;
  /** Click, Space or Enter on a map card; click on a list row. */
  onSelect: (ref: ConnRef) => void;
  /** Double click: use a database or server connection, open a topology, edit an SSH connection. */
  onOpen: (ref: ConnRef) => void;
  /** The Add button of one area. */
  onAdd: (kind: ConnKind) => void;
  /** Disable the Add buttons while a save or delete runs. */
  busy?: boolean;
  /** Saved database connections of one cluster that are not in one topology together. */
  suggestions?: ClusterSuggestion[];
  /** Open the topology editor pre-filled with a cluster's saved database connections. */
  onCreateTopologyFrom?: (suggestion: ClusterSuggestion) => void;
  /** Grid: show this topology in the Stack view. */
  onShowStack?: (topology: string) => void;
  /** Stack: link an SSH connection to this database connection (Remote management). */
  onLinkSsh?: (profileId: string) => void;
  /** Use a topology: connect to every member as one connection (the Group connection), on the primary first. */
  onUseTopology?: (topology: string) => void;
  /** Open the Topology place's Cluster actions tab for this topology, using it first when it is not in use. */
  onClusterActions?: (topology: string) => void;
};

/** A stable string key for a connection reference (data-ckey, selection sets). */
export function refKey(ref: ConnRef): string {
  switch (ref.kind) {
    case "topology": return `topology:${ref.name}`;
    case "server": return `server:${ref.profile_id}`;
    default: return `${ref.kind}:${ref.id}`;
  }
}

export function sameRef(a: ConnRef | null, b: ConnRef | null): boolean {
  if (!a || !b || a.kind !== b.kind) return false;
  switch (a.kind) {
    case "topology": return a.name === (b as typeof a).name;
    case "server": return a.profile_id === (b as typeof a).profile_id;
    default: return a.id === (b as { id: string }).id;
  }
}

// ---- Remote service and cluster action gating (saved metadata only) ---------

export type ConnectionsServiceActionId =
  | "check_service"
  | "service_restart"
  | "service_stop"
  | "service_start";

export type ConnectionsTopologyActionId =
  | "galera_rolling_restart"
  | "galera_bootstrap";

export type ConnectionsMemberActionId =
  | "service_restart"
  | "service_stop"
  | "service_start"
  | "galera_rejoin"
  | "ic_restart_member";

export type ConnectionsRemoteActionId =
  | ConnectionsServiceActionId
  | ConnectionsTopologyActionId
  | ConnectionsMemberActionId;

export type ConnectionsActionEntry<Id extends string = ConnectionsRemoteActionId> = {
  id: Id;
  label: string;
  scope: "service" | "topology" | "member";
  danger: boolean;
  description: string;
  enabled: boolean;
  why_not: string | null;
  fix: string | null;
};

export type ActionBlocker = { why_not: string; fix: string };

function combineBlockers(blockers: (ActionBlocker | null)[]): ActionBlocker | null {
  const active = blockers.filter((b): b is ActionBlocker => b !== null);
  if (active.length === 0) return null;
  return {
    why_not: [...new Set(active.map((b) => b.why_not))].join(" "),
    fix: [...new Set(active.map((b) => b.fix))].join(" "),
  };
}

/** Why saved metadata blocks host service reads or actions on one database connection. */
export function serverLinkBlocker(
  server: ConnServer | undefined,
  db: ConnDatabase | undefined,
  ssh: ConnSsh | undefined,
): ActionBlocker | null {
  if (!db) {
    return {
      why_not: "The saved database connection is not available.",
      fix: "Save the database connection before running service actions.",
    };
  }
  if (!server) {
    return {
      why_not: "No SSH connection is linked in Remote management.",
      fix: "Link an SSH connection in Remote management to check or control this service.",
    };
  }
  if (server.source === "galera") {
    return {
      why_not: "This database connection has Galera node SSH settings only and no Remote management link.",
      fix: "Link an SSH connection in Remote management to check or control this service.",
    };
  }
  if (server.state === "stale") {
    return {
      why_not: "The Remote management link is stale because the database connection's address changed.",
      fix: "Link the SSH connection again in Remote management.",
    };
  }
  if (server.state === "missing" || !ssh) {
    return {
      why_not: "The linked SSH connection was deleted.",
      fix: "Link an available SSH connection in Remote management.",
    };
  }
  return null;
}

/** Why Read-only policy blocks write actions on one database connection. */
export function serverReadOnlyBlocker(db: ConnDatabase | undefined): ActionBlocker | null {
  if (db?.read_only) {
    return {
      why_not: "This database connection is Read-only.",
      fix: "Turn off Read-only in the database connection's settings to run service actions.",
    };
  }
  return null;
}

function makeEntry<Id extends string>(
  base: Omit<ConnectionsActionEntry<Id>, "enabled" | "why_not" | "fix">,
  blocker: ActionBlocker | null,
): ConnectionsActionEntry<Id> {
  return {
    ...base,
    enabled: blocker === null,
    why_not: blocker ? blocker.why_not : null,
    fix: blocker ? blocker.fix : null,
  };
}

/** Service actions shown in ServerInspector (metadata-only gating; zero network reads). */
export function serverServiceActions(
  server: ConnServer | undefined,
  db: ConnDatabase | undefined,
  ssh: ConnSsh | undefined,
): ConnectionsActionEntry<ConnectionsServiceActionId>[] {
  const linkBlocker = serverLinkBlocker(server, db, ssh);
  const writeBlocker = combineBlockers([serverReadOnlyBlocker(db), linkBlocker]);
  return [
    makeEntry(
      {
        id: "check_service",
        label: "Check service",
        scope: "service",
        danger: false,
        description: "Check the systemd unit, same-server proof and sudo readiness over SSH.",
      },
      linkBlocker,
    ),
    makeEntry(
      {
        id: "service_restart",
        label: "Restart…",
        scope: "service",
        danger: true,
        description: "Plan and review a systemd service restart over SSH.",
      },
      writeBlocker,
    ),
    makeEntry(
      {
        id: "service_stop",
        label: "Stop…",
        scope: "service",
        danger: true,
        description: "Plan and review stopping this systemd service over SSH.",
      },
      writeBlocker,
    ),
    makeEntry(
      {
        id: "service_start",
        label: "Start…",
        scope: "service",
        danger: true,
        description: "Plan and review starting this stopped systemd service over SSH.",
      },
      writeBlocker,
    ),
  ];
}

function linkIssueLabel(server: ConnServer | undefined, ssh: ConnSsh | undefined): string {
  if (!server) return "not linked";
  if (server.source === "galera") return "Galera node SSH only";
  if (server.state === "stale") return "stale link";
  if (server.state === "missing" || !ssh) return "missing SSH connection";
  return "";
}

/** Cluster-wide actions shown in TopologyInspector for Galera and PXC topologies. */
export function topologyRemoteActions(
  topology: ConnTopology,
  clusterKind: string | null,
  members: ConnDatabase[],
  serverByProfileId: ReadonlyMap<string, ConnServer>,
  sshById: ReadonlyMap<string, ConnSsh>,
  /** Members not read yet, so not known to be cluster nodes or not
   * (TopologyClusterActions clusterMembership): the whole-cluster commands
   * wait until a read tells. */
  unread: ConnDatabase[] = [],
): ConnectionsActionEntry<ConnectionsTopologyActionId>[] {
  if (clusterKind !== "galera" && clusterKind !== "pxc") return [];

  const noMembersBlocker: ActionBlocker | null =
    members.length + unread.length === 0
      ? {
          why_not: "This topology has no saved database connections.",
          fix: "Add the cluster's database connections to this topology.",
        }
      : null;

  const badLinks: string[] = [];
  for (const m of members) {
    const srv = serverByProfileId.get(m.id);
    const ssh = srv ? sshById.get(srv.ssh_connection_id) : undefined;
    const issue = linkIssueLabel(srv, ssh);
    if (issue) badLinks.push(`${m.name || m.id} (${issue})`);
  }
  const linksBlocker: ActionBlocker | null =
    badLinks.length > 0
      ? {
          why_not: `Every member needs a valid Remote management link: ${badLinks.join(", ")}.`,
          fix: "Link an available SSH connection in Remote management for every member of this topology.",
        }
      : null;

  const readOnlyMembers = members.filter((m) => m.read_only);
  const rollingReadOnlyBlocker: ActionBlocker | null = topology.read_only
    ? {
        why_not: "Every database connection in this topology is Read-only.",
        fix: "Turn off Read-only on the member connections to run cluster actions.",
      }
    : readOnlyMembers.length > 0
      ? {
          why_not: `Read-only members cannot be restarted: ${readOnlyMembers.map((m) => m.name || m.id).join(", ")}.`,
          fix: "Turn off Read-only on every member to run a rolling restart.",
        }
      : null;

  const minMembersBlocker: ActionBlocker | null =
    members.length + unread.length === 1
      ? {
          why_not: "Rolling restart needs at least two members in this topology.",
          fix: "Add all cluster members to this topology before running a rolling restart.",
        }
      : null;

  const unreadBlocker: ActionBlocker | null =
    unread.length > 0
      ? {
          why_not: `Not known yet whether these members are cluster nodes: ${unread.map((m) => m.name || m.id).join(", ")}.`,
          fix: "Read the topology's Map: it tells the cluster's nodes from ProxySQL, Readyset and replicas.",
        }
      : null;

  const bootstrapReadOnlyBlocker: ActionBlocker | null = topology.read_only
    ? {
        why_not: "Every database connection in this topology is Read-only.",
        fix: "Turn off Read-only on the member connections to bootstrap a Primary component.",
      }
    : null;

  const rollingBlocker = combineBlockers([
    noMembersBlocker,
    rollingReadOnlyBlocker,
    minMembersBlocker,
    unreadBlocker,
    linksBlocker,
  ]);
  const bootstrapBlocker = combineBlockers([
    noMembersBlocker,
    bootstrapReadOnlyBlocker,
    unreadBlocker,
    linksBlocker,
  ]);

  return [
    makeEntry(
      {
        id: "galera_rolling_restart",
        label: "Rolling restart…",
        scope: "topology",
        danger: true,
        description: "Restart Galera members one by one, waiting for Primary Synced after each node.",
      },
      rollingBlocker,
    ),
    makeEntry(
      {
        id: "galera_bootstrap",
        label: "Bootstrap Primary…",
        scope: "topology",
        danger: true,
        description: "Bootstrap a stopped Galera Primary component from the node with the highest committed sequence number.",
      },
      bootstrapBlocker,
    ),
  ];
}

/** Per-member node actions shown in TopologyInspector for Galera, PXC and InnoDB Cluster topologies. */
export function topologyMemberActions(
  clusterKind: string | null,
  db: ConnDatabase | undefined,
  server: ConnServer | undefined,
  ssh: ConnSsh | undefined,
): ConnectionsActionEntry<ConnectionsMemberActionId>[] {
  const isGalera = clusterKind === "galera" || clusterKind === "pxc";
  const isIc =
    clusterKind === "innodb_cluster" ||
    clusterKind === "group_replication" ||
    clusterKind === "clusterset";
  if (!isGalera && !isIc) return [];

  const blocker = combineBlockers([
    serverReadOnlyBlocker(db),
    serverLinkBlocker(server, db, ssh),
  ]);

  if (isGalera) {
    return [
      makeEntry(
        {
          id: "service_restart",
          label: "Restart…",
          scope: "member",
          danger: true,
          description: "Plan and review restarting this Galera member over SSH.",
        },
        blocker,
      ),
      makeEntry(
        {
          id: "service_stop",
          label: "Stop…",
          scope: "member",
          danger: true,
          description: "Plan and review stopping this Galera member over SSH.",
        },
        blocker,
      ),
      makeEntry(
        {
          id: "galera_rejoin",
          label: "Start / Rejoin…",
          scope: "member",
          danger: true,
          description: "Plan and review starting this stopped Galera member to rejoin the Primary component.",
        },
        blocker,
      ),
    ];
  }

  return [
    makeEntry(
      {
        id: "ic_restart_member",
        label: "Restart…",
        scope: "member",
        danger: true,
        description: "Plan and review restarting this InnoDB Cluster member over SSH.",
      },
      blocker,
    ),
    makeEntry(
      {
        id: "service_stop",
        label: "Stop…",
        scope: "member",
        danger: true,
        description: "Plan and review stopping this InnoDB Cluster member over SSH.",
      },
      blocker,
    ),
    makeEntry(
      {
        id: "service_start",
        label: "Start…",
        scope: "member",
        danger: true,
        description: "Plan and review starting this stopped InnoDB Cluster member over SSH.",
      },
      blocker,
    ),
  ];
}

/** Monotonic remote_access revision merge after Check service or a remote action
 * records last_proved on the backend (never regresses to an older revision). */
export function applyRemoteRevision(
  currentRevision: number | null,
  report: { profile_id?: string | null; revision?: number | null } | null | undefined,
  expectedProfileId?: string,
): number | null {
  if (!report || typeof report.revision !== "number" || !Number.isInteger(report.revision)) {
    return currentRevision;
  }
  if (expectedProfileId && report.profile_id && report.profile_id !== expectedProfileId) {
    return currentRevision;
  }
  if (currentRevision === null) return report.revision;
  return report.revision > currentRevision ? report.revision : currentRevision;
}
