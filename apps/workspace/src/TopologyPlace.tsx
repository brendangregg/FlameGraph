// The Topology place: every kind of topology, and the one home of cluster
// work (there is no Cluster place). It adapts to what the connection in use
// is:
// - A topology in use (a Group connection) that runs a cluster (Galera,
//   Percona XtraDB Cluster, InnoDB Cluster, Group Replication, ClusterSet)
//   opens on Cluster (the cluster view, ClusterPlace.tsx, read as the Cluster
//   place read it) and adds Cluster actions (SSH commands and Recovery) to
//   Map, Members, Parameters, Accounts and Plugins.
// - Any other topology (replication, servers with ProxySQL or Readyset, a
//   group of unrelated servers) has Map, Members, Parameters, Accounts and
//   Plugins, opening on Map.
// - A single server shows the cluster it belongs to as this server sees it
//   (or that it is in none), under a line naming its saved topology or
//   offering a new one.
// The kind comes from the members' saved identities first, then from the
// last cluster read of this topology, then from the Map read. Every Map,
// Members, Parameters, Accounts or Plugins read is one POST
// /api/live/topology section, sent only when a tab first comes on screen and
// on Refresh, never on automatic refresh, never polling.
// Reports are kept per group connection key, membership and tab: an edit of
// the group's members makes the old membership's reports stale, and
// switching the group drops the reads on their way.
import { Fragment, useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Connection, GroupConnection, Profile } from "./api";
import { connectionKey, endpointKey } from "./binding";
import { ConnectionGroupBar } from "./ConnectionGroupBar";
import { GroupDriftTable } from "./GroupDriftTable";
import { TopologyMap, mapAddress, mapEdgeLabel, mapEdgeText, mapEdgeVerification, mapNodeLabels } from "./TopologyMap";
import { RollingChangeSheet } from "./RollingChangeSheet";
import { runBinding, runMemberSpot, runTerminal, useRollingRun } from "./rollingRuns";
import {
  DataTable, EmptyState, Fields, InspectorContext, InspectorSection, Pill, Segmented, SummaryLine, ToolbarButton,
  ViewLayout, ViewStatus, type BadgeTone, type Column, type InspectorContent, type InspectorShared, type Selection,
} from "./kit";
import { plural } from "./OpsShared";
import { namedProductLabel } from "./serverIdentity";
import { ViewOnScreenContext, useViewOnScreen } from "./viewOnScreen";
import { openWhyDisabled } from "./whyDisabledBus";
import {
  readTopology, type AccountRow, type MapEdge, type MapMemberNode, type MemberRole, type ParameterRow, type PluginRow, type TopologyGroupReport,
  type TopologyMember, type TopologySection,
} from "./topologyApi";
import { buildConnectionsData } from "./connectionsData";
import { hasClusterActions } from "./connectionsRoles";
import { CLUSTER_LABEL, type ClusterKind } from "./connectionsIdentity";
import { sshConnections, type SshConnection } from "./filesApi";
import { remoteAccessList, type GaleraNodeLink, type RemoteLink } from "./remoteApi";
import { lazyComponent } from "./lazy";
import { useTopologyActions } from "./topologyActions";
import { MemberActionsSection, TopologyClusterActions, clusterMembership, savedTopologyCluster } from "./TopologyClusterActions";
import "./topology-place.css";

/** The read sections; Cluster (the cluster view of this topology, reading as
 * the Cluster place did); and Cluster actions, which reads nothing from the
 * servers. */
type PlaceTab = TopologySection | "cluster" | "actions";
export type TopologyTab = PlaceTab;
const isReadTab = (t: PlaceTab): t is TopologySection => t !== "cluster" && t !== "actions";

const ClusterRecovery = lazyComponent(() => import("./ClusterRecovery").then((m) => m.ClusterRecovery));

// A cluster topology opens on Cluster, so it comes first; the others open on Map.
const TABS: { value: PlaceTab; label: string; title: string }[] = [
  { value: "cluster", label: "Cluster", title: "The cluster's state, nodes, health window, findings and changes" },
  { value: "map", label: "Map", title: "The topology's servers and links as verified reads report them" },
  { value: "members", label: "Members", title: "Every member of the topology with its role, state and lag" },
  { value: "actions", label: "Cluster actions", title: "Restart, stop and start members over SSH, cluster-wide commands and Recovery" },
  { value: "parameters", label: "Parameters", title: "Server parameters compared across the topology" },
  { value: "accounts", label: "Accounts", title: "Accounts compared across the topology" },
  { value: "plugins", label: "Plugins", title: "Plugins and components compared across the topology" },
];

/** A tab's name, for the window's history (Back, the palette's Recent views). */
export const TOPOLOGY_TAB_LABEL: Record<PlaceTab, string> = Object.fromEntries(TABS.map((t) => [t.value, t.label])) as Record<PlaceTab, string>;

/** The live kinds the Map read names (topology_group.py map clusters). */
const MAP_KINDS = new Set<ClusterKind>(["galera", "pxc", "innodb_cluster", "group_replication"]);

const ROLE_LABEL: Record<string, string> = {
  primary: "Primary", secondary: "Secondary", node: "Node", source: "Source",
  replica: "Replica", standalone: "Standalone", proxy: "Proxy", cache: "Cache",
};
const OUTCOME_LABEL: Record<string, string> = { read: "Read", failed: "Failed", not_reached: "Not reached" };
const CLUSTER_ROLES = new Set(["primary", "secondary", "node"]);
const REPLICATION_ROLES = new Set(["source", "replica"]);
/** The single-server place a member's card opens, from its role and product. */
export type MemberPlace = "server" | "cluster" | "replication" | "proxysql" | "readyset";
/** What a member's card or inspector action needs to open its place. */
export type OpenMemberInfo = {
  profile_id: string;
  profile_name: string;
  role: MemberRole | null;
  product: string | null;
};
function memberPlace(member: { role: MemberRole | null; product: string | null }): MemberPlace {
  if (member.role === "cache" || member.product === "Readyset") return "readyset";
  // The backend reports ProxySQL's product as "ProxySQL Admin"
  // (topology_group.py); "ProxySQL" covers older reports.
  if (member.role === "proxy" || member.product === "ProxySQL" || member.product === "ProxySQL Admin") return "proxysql";
  if (member.role && CLUSTER_ROLES.has(member.role)) return "cluster";
  if (member.role && REPLICATION_ROLES.has(member.role)) return "replication";
  return "server";
}
/** The place a member card opens, as the word its buttons and cards use. */
const MEMBER_PLACE_LABEL: Record<MemberPlace, string> = {
  server: "Server", cluster: "the Cluster tab", replication: "Replication", proxysql: "ProxySQL", readyset: "Readyset",
};
const PARAMETER_STATUS: Record<string, [BadgeTone | "info", string]> = {
  same: ["ok", "Same"], different: ["warn", "Different"], missing: ["warn", "Missing"], per_server: ["info", "Per server"],
};

/** Why a Parameters row cannot be changed on every member, or "" when it can. */
function rollingChangeBlock(row: ParameterRow, report: TopologyGroupReport, connection: Connection): string {
  if (report.effective_safety.read_only || connection.read_only) return "This topology is Read-only.";
  if (row.status === "per_server") return row.reason || "Each member keeps its own value for this parameter.";
  const compared = report.parameters?.compared || [];
  if (row.reason) return row.reason;
  if (compared.some((id) => row.values[id] === undefined || row.values[id] === null || row.values[id] === "[redacted]"))
    return "A value is redacted or unavailable on a member.";
  return "";
}

function engineText(m: TopologyMember): string {
  return namedProductLabel(m.version, m.server_base, m.product) || [m.product || (m.engine === "mariadb" ? "MariaDB" : m.engine === "mysql" ? "MySQL" : ""), m.version || ""]
    .filter(Boolean).join(" ");
}

function readOnlyText(m: TopologyMember): string {
  // Both flags decide: MySQL gates writes with super_read_only on top of
  // read_only, so read_only ON with super_read_only OFF is still read-only;
  // MariaDB has read_only alone (super_read_only stays null there), with raw
  // values NO_LOCK and NO_LOCK_NO_ADMIN that also refuse writes.
  if (m.read_only === null && m.super_read_only === null) return "—";
  const raw = m.read_only_value && !["ON", "OFF"].includes(m.read_only_value.toUpperCase())
    ? m.read_only_value : "";
  if (m.read_only && m.super_read_only) return "On (both)";
  if (m.super_read_only) return "On (super_read_only)";
  if (m.read_only) return `On (read_only${raw ? `=${raw}` : ""})`;
  return "Off";
}

/** The flags behind the read-only cell, for its tooltip. */
function readOnlyTitle(m: TopologyMember): string {
  const flag = (name: string, value: boolean | null) =>
    value === null ? `${name}: not read` : `${name}: ${value ? "ON" : "OFF"}`;
  return [flag("read_only", m.read_only), flag("super_read_only", m.super_read_only)].join(" · ");
}

/** A report's key: the connection's identity plus the group's membership
 * (member profile ids with their host:port, order-insensitive). Editing the
 * group's members or any member's endpoint under the same name, or
 * recreating a group under a name already read, changes the key, so the old
 * membership's reports never answer for the group as it is now. */
function membershipKey(group: GroupConnection | null | undefined): string {
  return (group?.members.map((m) => `${m.profile_id}@${m.host}:${m.port}`) || []).sort().join(",");
}
function reportKey(connection: Connection, group: GroupConnection | null | undefined): string {
  return `${connectionKey(connection)}|${membershipKey(group)}`;
}

export function TopologyPlace({ connection, group = null, profiles, disabled = false, onOpenGroup, onNewGroup, onUseInServer, onOpenCluster, onOpenReplication, onOpenAccounts, onOpenMember, memberConnection, onOpenConnections, renderCluster, liveClusterKind = null, tabRequest, onTabChange, focusCard = "", onCardFocused }: {
  connection: Connection;
  /** The active Group connection, when the connection in use is one. */
  group?: GroupConnection | null;
  profiles?: Profile[];
  disabled?: boolean;
  /** Open a connection group as one Group connection, with a member probe. */
  onOpenGroup: (name: string) => void;
  /** Open the group editor in create mode, these saved connections ticked. */
  onNewGroup: (memberIds: string[]) => void;
  /** Set the Server place's member choice (memberByPlace "server"). */
  onUseInServer: (profileId: string) => void;
  onOpenCluster: () => void;
  onOpenReplication: () => void;
  /** Open Server > Users and roles with this member chosen. */
  onOpenAccounts: (profileId: string) => void;
  /** Open the place of a member's card (Readyset, ProxySQL, Cluster,
   * Replication or Server), reading that member where the place routes one. */
  onOpenMember?: (member: OpenMemberInfo, place: MemberPlace) => void;
  /** The connection a cluster action for this member is planned on: the
   * member's saved settings with the topology's name and safety. */
  memberConnection?: (profileId: string) => Connection | null;
  /** Open Home > Connections, where Remote management links are set up. */
  onOpenConnections?: () => void;
  /** The cluster view (ClusterPlace.tsx) in this place's frame: the Cluster
   * tab of a topology in use (`tabs`, this place's sections), or the whole
   * place on a single server (`tabs` null, `lead` naming its topology). */
  renderCluster?: (frame: { id: string; title: string; tabs: ReactNode | null; lead?: ReactNode; onClusterActions?: () => void; onRecover?: () => void }) => ReactNode;
  /** The cluster kind the last cluster read of this connection reported
   * (ClusterSet for an InnoDB Cluster in one), "none" when it is not part
   * of a cluster, null before a read. */
  liveClusterKind?: ClusterKind | "none" | null;
  /** A tab another place or the window's history asks for; `n` tells two
   * requests for the same tab apart. */
  tabRequest?: { tab: TopologyTab; n: number };
  /** The tab on screen (null on a single server, which has no tabs), the
   * last tabRequest it answers (0 before any), and the connection it is on
   * (connectionKey), so the shell records a stop only once the place has
   * settled on the connection in use. */
  onTabChange?: (tab: TopologyTab | null, n: number, connection: string) => void;
  /** A map card Back to Topology returns focus to, consumed on screen. */
  focusCard?: string;
  /** The focusCard card took focus; clear the pending key. */
  onCardFocused?: () => void;
}) {
  // The tab the user (or a request) chose; null keeps the kind's default.
  const [chosenState, setChosenTab] = useState<PlaceTab | null>(null);
  // The default tab, fixed when a topology first comes on screen (see defaultTab).
  const [firstDefaultState, setFirstDefault] = useState<PlaceTab | null>(null);
  const [selectedKey, setSelectedKey] = useState("");
  const [inspectorOpen, setInspectorOpen] = useState(false);
  // The Recovery key the advisor was opened for (recoveryKey): another
  // topology or membership never shows it, from the first render that has it.
  const [recoveryFor, setRecoveryFor] = useState("");
  // The topology key whose cluster view is mounted (see clusterFrame).
  const [clusterKeptState, setClusterKept] = useState("");
  // The values this render works with: a render-phase adjustment below sets
  // both the state (for the next render) and these, so nothing later in this
  // render reads the value it replaced.
  let chosenTab = chosenState;
  let firstDefault = firstDefaultState;
  let clusterKept = clusterKeptState;
  // Another topology (or a single server) drops the chosen tab and the fixed
  // default in the render that switches, before any read or mount can start
  // on the old tab; an edit of this topology's members keeps both.
  const tagName = connection.group_name || "";
  const [seenName, setSeenName] = useState(tagName);
  if (seenName !== tagName) {
    setSeenName(tagName);
    setChosenTab(null);
    setFirstDefault(null);
    setClusterKept("");
    chosenTab = null;
    firstDefault = null;
    clusterKept = "";
  }
  // A tab asked for from elsewhere (an "Open cluster" link, a map card, Back)
  // applies in the render that sees it too, so nothing reads or mounts on the
  // tab shown before it. `answered` moves with the chosen tab, so the tab
  // reported for a request is the tab it asked for (or the default, when this
  // topology does not have that tab).
  const [answered, setAnswered] = useState(0);
  // The tab the last committed render showed (written after commit, read here).
  const shownTab = useRef<PlaceTab | null>(null);
  // The tab this render's request asked for, checked below once the shown
  // tabs are known.
  let requestedTab: PlaceTab | null = null;
  if (tabRequest && tabRequest.n !== answered) {
    setAnswered(tabRequest.n);
    setChosenTab(tabRequest.tab);
    chosenTab = tabRequest.tab;
    requestedTab = tabRequest.tab;
  }
  const [inspectorWidth, setInspectorWidth] = useState(360);
  const [changeRow, setChangeRow] = useState<ParameterRow | null>(null);
  const [changeDone, setChangeDone] = useState(false);
  // The blocked rolling change's reason is the button's hidden description.
  const changeWhyId = useId();
  // The rolling change run outlives its sheet (rollingRuns.ts): a connection
  // change, a group switch or a Refresh here never loses it; the banner
  // reopens the sheet on the run's own connection and report snapshot.
  const rollingRun = useRollingRun();
  // A run answers only for its own group incarnation: another group (or the
  // same name after a membership edit) gets the run's banner, never its
  // sheet, progress or Stop. A place without a group of its own keeps the
  // banner with Show, which reopens the sheet on the run's own connection
  // and report snapshot.
  const placeBinding = connection.group_name && group ? runBinding(connection.group_name, group.members) : null;
  const ownPlaceRun = rollingRun && (placeBinding === null || rollingRun.binding === placeBinding) ? rollingRun : null;
  const rollingSheetRun = changeRow && ownPlaceRun && ownPlaceRun.row.name === changeRow.name ? ownPlaceRun : null;
  const selection: Selection = {
    key: selectedKey,
    select: (key: string, open?: boolean) => {
      setSelectedKey(key);
      if (open !== false) setInspectorOpen(true);
    },
  };
  const inspector = useMemo<InspectorShared>(() => ({
    open: inspectorOpen && !!selectedKey, setOpen: setInspectorOpen,
    width: inspectorWidth, setWidth: setInspectorWidth, sheet: false,
  }), [inspectorOpen, selectedKey, inspectorWidth]);

  const key = reportKey(connection, group);
  // Recovery's own key leaves out the write safety reportKey carries: a
  // safety change (the saved list read again, say) must not unmount the
  // advisor, whose unmount cancels a host command it runs.
  const recoveryKey = `${endpointKey(connectionKey(connection))}|${connection.group_name || ""}|${membershipKey(group)}`;
  useEffect(() => { setRecoveryFor((cur) => (cur === recoveryKey ? cur : "")); }, [recoveryKey]);
  const isGroup = !!connection.group_name;
  const [reports, setReports] = useState<Record<string, TopologyGroupReport>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  // Busy is per request (connection key and tab): a slow Map read keeps its
  // slot while a Members read starts and finishes, and the visible busy
  // state is the current tab's own entry, never another tab's.
  const [busy, setBusy] = useState<Record<string, true>>({});
  const [doneAt, setDoneAt] = useState<Record<string, number>>({});
  const [startedAt, setStartedAt] = useState<Record<string, number>>({});
  const controllers = useRef(new Map<string, AbortController>());
  const tried = useRef(new Set<string>());
  const connectionRef = useRef(connection);
  connectionRef.current = connection;
  const groupRef = useRef(group);
  groupRef.current = group;

  const readTab = useCallback(async (section: TopologySection) => {
    const startKey = reportKey(connectionRef.current, groupRef.current);
    const id = `${startKey}:${section}`;
    controllers.current.get(id)?.abort();
    const controller = new AbortController();
    controllers.current.set(id, controller);
    setBusy((current) => ({ ...current, [id]: true }));
    setStartedAt((current) => ({ ...current, [id]: Date.now() }));
    setErrors((current) => {
      if (!(id in current)) return current;
      const next = { ...current };
      delete next[id];
      return next;
    });
    let published = false;
    try {
      const report = await readTopology(connectionRef.current, section, controller.signal);
      // Only the request still registered for the tab publishes and clears
      // the spinner: a Refresh registered a newer controller, a group switch
      // cleared the map, and a superseded request leaves both to its
      // replacement.
      if (controller.signal.aborted || controllers.current.get(id) !== controller) return;
      if (reportKey(connectionRef.current, groupRef.current) !== startKey) return;
      setReports((current) => ({ ...current, [id]: report }));
      setDoneAt((current) => ({ ...current, [id]: Date.now() }));
      published = true;
    } catch (error) {
      if (controller.signal.aborted || (error as Error).name === "AbortError") return;
      if (controllers.current.get(id) !== controller) return;
      setErrors((current) => ({ ...current, [id]: (error as Error).message }));
      published = true;
    } finally {
      const registered = controllers.current.get(id);
      if (registered === controller) controllers.current.delete(id);
      if (registered === controller || registered === undefined) {
        setBusy((current) => {
          if (!(id in current)) return current;
          const next = { ...current };
          delete next[id];
          return next;
        });
        // An attempt that produced neither a report nor an error (a group
        // switch aborted it) frees the tab's first read: shown again, the
        // tab reads again.
        if (!published) tried.current.delete(id);
      }
    }
  }, []);

  // Switching the group (or leaving a Group connection) aborts every read on
  // its way; reports stay keyed to the connection that read them.
  useEffect(() => {
    const running = controllers.current;
    return () => {
      for (const controller of running.values()) controller.abort();
      running.clear();
    };
  }, [key]);

  const seenKey = useRef<string | null>(null);
  const lastGroupName = useRef<string | null>(null);
  // Switching the connection or group closes the change sheet; an unfinished
  // run keeps going in rollingRuns and the banner below reopens it.
  // A key change with the same group name is a membership edit: every report
  // of the old membership is stale, so drop it together with the selection
  // and the change sheet. An edit never reads on its own; marking the edited
  // group's tabs as tried keeps their first-show read for the next explicit
  // open or Refresh. A switch to another group keeps the first-show read.
  useEffect(() => {
    const previous = seenKey.current;
    const name = group?.group_name || null;
    const edited = previous !== null && previous !== key && lastGroupName.current !== null && lastGroupName.current === name;
    seenKey.current = key;
    lastGroupName.current = name;
    if (previous === null || previous === key) return;
    const prefix = `${key}:`;
    const dropOld = <T,>(current: Record<string, T>): Record<string, T> => {
      const ids = Object.keys(current);
      if (ids.every((id) => id.startsWith(prefix))) return current;
      const next: Record<string, T> = {};
      for (const id of ids) if (id.startsWith(prefix)) next[id] = current[id];
      return next;
    };
    setReports(dropOld);
    setErrors(dropOld);
    setBusy(dropOld);
    setDoneAt(dropOld);
    setStartedAt(dropOld);
    for (const id of Array.from(tried.current)) if (!id.startsWith(prefix)) tried.current.delete(id);
    setSelectedKey("");
    setInspectorOpen(false);
    setChangeRow(null);
    setChangeDone(false);
    if (edited) for (const t of TABS) tried.current.add(`${prefix}${t.value}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const onScreen = useViewOnScreen();
  // Cluster actions come from saved metadata only (SSH connections and Remote
  // management links, read from the local store, never from a server): read
  // whenever the place comes on screen on a topology, so a link made on Home
  // shows here, and again on Refresh of the Cluster actions tab.
  const [meta, setMeta] = useState<{ ssh: SshConnection[]; links: RemoteLink[]; galera: GaleraNodeLink[] } | null>(null);
  const [metaError, setMetaError] = useState("");
  const metaAbort = useRef<AbortController | null>(null);
  const loadMeta = useCallback(async () => {
    metaAbort.current?.abort();
    const controller = new AbortController();
    metaAbort.current = controller;
    setMetaError("");
    try {
      const [ssh, links] = await Promise.all([sshConnections(controller.signal), remoteAccessList(controller.signal)]);
      if (controller.signal.aborted) return;
      setMeta({
        ssh: Array.isArray(ssh.connections) ? ssh.connections : [],
        links: Array.isArray(links.links) ? links.links : [],
        galera: Array.isArray(links.galera_nodes) ? links.galera_nodes : [],
      });
    } catch (e) {
      if (controller.signal.aborted || (e as Error).name === "AbortError") return;
      setMetaError((e as Error).message);
    } finally {
      if (metaAbort.current === controller) metaAbort.current = null;
    }
  }, []);
  useEffect(() => {
    if (onScreen && isGroup) void loadMeta();
  }, [onScreen, isGroup, group?.group_name, profiles, loadMeta]);
  useEffect(() => () => metaAbort.current?.abort(), []);
  const clusterData = useMemo(
    () => (profiles ? buildConnectionsData(profiles, meta?.ssh ?? [], meta?.links ?? [], meta?.galera ?? []) : null),
    [profiles, meta],
  );
  const topologyName = group?.group_name || "";
  // The kind adapts the tabs: a cluster the members' saved identities name
  // (known before any read), then the last cluster read of this topology,
  // then the Map read's clusters, and last a replication topology as saved
  // identities suggest it (a read that finds a cluster overrules that).
  const savedCluster = clusterData && topologyName ? savedTopologyCluster(clusterData, topologyName) : null;
  const savedKind = savedCluster && savedCluster.kind !== "replication" ? savedCluster.kind : null;
  const mapRead = reports[`${key}:map`]?.map ?? null;
  const mapKind = mapRead?.clusters.find((c) => MAP_KINDS.has(c.kind))?.kind ?? null;
  // "none" names only the member the Cluster tab reads (a replica or a
  // proxy can say it in a cluster topology): never the whole topology's kind.
  const live = isGroup && liveClusterKind !== "none" ? liveClusterKind : null;
  const clusterKind: ClusterKind | null = savedKind ?? live ?? mapKind ?? (savedCluster?.kind === "replication" ? "replication" : null);
  const knownCluster = isGroup && hasClusterActions(clusterKind);
  // The Map read proves no cluster only when it reached every database
  // member and each is a replica, a source or a standalone server (roles the
  // group read gives only outside Group Replication and Galera): a read that
  // failed on the nodes of a stopped cluster proves nothing.
  const mapDatabases = (mapRead?.nodes ?? []).filter((n): n is MapMemberNode => n.kind === "member" && n.role !== "proxy" && n.role !== "cache");
  const mapSaysNone = mapRead !== null && mapRead.clusters.length === 0 && mapDatabases.length > 0
    && mapDatabases.every((n) => n.outcome === "read" && (n.role === "replica" || n.role === "source" || n.role === "standalone"));
  // Not a cluster: a replication topology as saved, or the Map read above.
  const knownNotCluster = isGroup && !knownCluster && (clusterKind === "replication" || mapSaysNone);
  const showActions = knownCluster;
  // A topology of unknown kind (never read) keeps the Cluster tab, so the
  // cluster is one click away before any read; the tab stays while it is the
  // one chosen, even after the read finds no cluster (the view says so).
  const showCluster = isGroup && !!renderCluster && (!knownNotCluster || chosenTab === "cluster");
  const galeraKind = clusterKind === "galera" || clusterKind === "pxc";
  // Whole-cluster commands plan on a cluster node, never on a ProxySQL,
  // Readyset or replica member (the same membership the Cluster actions tab shows).
  const actionMembers = useMemo(() => (clusterData && topologyName
    ? clusterMembership(clusterData, topologyName, clusterKind, mapRead)?.nodes ?? []
    : []), [clusterData, topologyName, clusterKind, mapRead]);
  const runner = useTopologyActions({
    topologyName,
    members: actionMembers,
    busy: disabled,
    buildConnection: (profileId) => memberConnection?.(profileId) ?? null,
    basisScope: recoveryKey,
  });
  // Links known: only then can a member's missing link be told apart from an unread one.
  const actionsData = meta ? clusterData : null;

  // The tab on screen: the one chosen, while this topology has it, else the
  // kind's default (Cluster for a cluster, Map for the rest). The default is
  // fixed when the topology first comes on screen, so a kind learned later
  // (from the Map read) never moves the user off the tab they are reading.
  const tabShown = (t: PlaceTab) => (t === "cluster" ? showCluster : t === "actions" ? showActions : true);
  // A request for a tab this topology does not show now (Cluster actions on
  // a topology whose kind is not read yet) is not kept as the choice: a later
  // read that brings the tab never moves the user off the tab they are on.
  if (requestedTab && !tabShown(requestedTab)) {
    setChosenTab(null);
    chosenTab = null;
  }
  const kindDefault: PlaceTab = knownCluster && showCluster ? "cluster" : "map";
  if (onScreen && isGroup && firstDefault === null) {
    setFirstDefault(kindDefault);
    firstDefault = kindDefault;
  }
  const defaultTab: PlaceTab = firstDefault && tabShown(firstDefault) ? firstDefault : kindDefault;
  const tab: PlaceTab = chosenTab && tabShown(chosenTab) ? chosenTab : defaultTab;
  // A request that keeps the tab already shown (Back to the Map a card left
  // from, or a request for a tab this topology does not show) keeps the
  // selection; another tab starts with none, as a tab click does, except Back
  // to the Map from the Cluster tab a card opened: that card is selected
  // again, as Back from another place keeps it.
  if (requestedTab && tab !== shownTab.current) {
    setSelectedKey(tab === "map" && focusCard ? focusCard : "");
    setInspectorOpen(false);
  }
  const reportedTab = isGroup ? tab : null;
  const placeKey = connectionKey(connection);
  useEffect(() => { onTabChange?.(reportedTab, answered, placeKey); }, [reportedTab, answered, placeKey, onTabChange]);
  useEffect(() => { shownTab.current = isGroup ? tab : null; }, [isGroup, tab]);

  const currentId = `${key}:${tab}`;
  // A tab reads when it first comes on screen on a Group connection, once per
  // group connection and tab. Refresh is the only other read.
  useEffect(() => {
    if (!onScreen || !isGroup || disabled || !isReadTab(tab)) return;
    if (reports[currentId] || errors[currentId] || tried.current.has(currentId)) return;
    tried.current.add(currentId);
    void readTab(tab);
  }, [onScreen, isGroup, disabled, currentId, tab, reports, errors, readTab]);

  const profile = profiles?.find((p) => p.id === connection.profile_id);
  const savedGroup = (profile?.group || connection.group || "").trim();

  const memberName = useCallback((profileId: string) => {
    const report = reports[currentId];
    const found = report?.members.find((m) => m.profile_id === profileId)
      || group?.members.find((m) => m.profile_id === profileId);
    return found?.profile_name || profileId;
  }, [reports, currentId, group]);

  const serverCount = group?.members.length || 0;
  const busyHere = busy[currentId] === true;
  const busyText = busyHere
    ? tab === "accounts"
      ? `Reading accounts on ${plural(serverCount, "server")}. Accounts are read one at a time, so this can take a few minutes.`
      : `Reading ${plural(serverCount, "server")}…`
    : "";
  const error = errors[currentId] || "";
  const report = reports[currentId] || null;

  const rootRef = useRef<HTMLDivElement>(null);
  // Back from a member's place (the Back chip or history Back) returns focus
  // to the card that opened it. The shell hands the card's key over as
  // focusCard and this place consumes it in the commit where the place is on
  // screen and its map shows the card, however long the map took to render:
  // no timer polls for it.
  useLayoutEffect(() => {
    if (!focusCard || !onScreen) return;
    const card = rootRef.current?.querySelector<HTMLElement>(`.topology-map-node[data-node="${CSS.escape(focusCard)}"]`);
    if (!card || card.closest("[hidden]")) return;
    card.focus({ preventScroll: true });
    onCardFocused?.();
  }, [focusCard, onScreen, report, tab, onCardFocused]);

  const membersContent: InspectorContent | null = useMemo(() => {
    if ((tab !== "members" && tab !== "map") || !report || !selection.key) return null;
    const member = report.members.find((m) => m.profile_id === selection.key);
    if (!member) return null;
    const aliasName = member.duplicate_of
      ? report.members.find((other) => other.profile_id === member.duplicate_of)?.profile_name || member.duplicate_of
      : "";
    const openPlace = memberPlace(member);
    const actions = (
      <div className="topology-member-actions">
        <ToolbarButton className="small" onClick={() => onUseInServer(member.profile_id)}>Use in Server views</ToolbarButton>
        {onOpenMember && openPlace !== "server" && (
          <ToolbarButton className="small" onClick={() => onOpenMember(member, openPlace)}>
            Open in {MEMBER_PLACE_LABEL[openPlace]}</ToolbarButton>
        )}
        {!onOpenMember && member.role && CLUSTER_ROLES.has(member.role) && (
          <ToolbarButton className="small" onClick={onOpenCluster}>Open in the Cluster tab</ToolbarButton>
        )}
        {!onOpenMember && member.role && REPLICATION_ROLES.has(member.role) && (
          <ToolbarButton className="small" onClick={onOpenReplication}>Open in Replication</ToolbarButton>
        )}
      </div>
    );
    return {
      key: member.profile_id,
      title: member.profile_name,
      meta: <Pill tone={member.outcome === "read" ? "ok" : member.outcome === "failed" ? "danger" : "warn"}>{OUTCOME_LABEL[member.outcome]}</Pill>,
      actions,
      body: <>
        <InspectorSection title="Member">
          <Fields rows={[
            ["Server", `${member.profile_name} (${member.host}:${member.port})`],
            !!member.role && ["Role", ROLE_LABEL[member.role] || member.role],
            !!member.state && ["State", member.state],
            ["Engine and version", engineText(member) || "Not read"],
            ["Read only", readOnlyText(member)],
            member.super_read_only !== null && ["super_read_only", member.super_read_only ? "On" : "Off"],
            !!member.hostname && ["Hostname", member.hostname],
            !!member.server_uuid && ["UUID", <code className="ops-wrap">{member.server_uuid}</code>],
            member.lag && ["Lag", `${member.lag.value === null ? "Not reported" : member.lag.value.toLocaleString()} (${member.lag.kind})`],
            member.lag && ["Lag message", member.lag.message],
            member.behind && ["Behind", `${member.behind.value.toLocaleString()} (${member.behind.kind})`],
            member.behind && ["Behind message", member.behind.message],
            !member.behind && !!member.behind_reason && ["Behind", member.behind_reason],
            ["Read", `${OUTCOME_LABEL[member.outcome]} in ${member.elapsed_s.toLocaleString()} s`],
            ["Message", member.message],
          ]} />
        </InspectorSection>
        {actionsData && topologyName && (
          <MemberActionsSection data={actionsData} topologyName={topologyName} profileId={member.profile_id} runner={runner}
            kind={clusterKind} map={mapRead} />
        )}
        {member.duplicate_of && (
          <InspectorSection title="Alias">
            <p>
              This saved connection reaches the same server as {aliasName}{" "}
              (for example a router or proxy port). A rolling change refuses it when {aliasName} is also selected.{" "}
              The map shows both saved connections, linked as aliases; {aliasName} represents the server in its cluster. Drift tables list both.
            </p>
          </InspectorSection>
        )}
        {member.channels.length > 0 && (
          <InspectorSection title="Channels">
            {member.channels.map((channel, index) => (
              <Fragment key={`${channel.name}-${index}`}>
                <Fields rows={[
                  ["Channel", channel.name || "(default)"],
                  ["Source", `${channel.source_host || "?"}:${channel.source_port ?? "?"}`],
                  ["IO running", channel.io_running || "Not reported"],
                  ["SQL running", channel.sql_running || "Not reported"],
                  ["Seconds behind", channel.seconds_behind === null ? "Not reported" : channel.seconds_behind.toLocaleString()],
                ]} />
              </Fragment>
            ))}
          </InspectorSection>
        )}
        {tab === "map" && <MapNodeLinks report={report} nodeId={report.map?.nodes.find((node) => node.profile_id === member.profile_id)?.id || member.profile_id} />}
      </>,
    };
  }, [tab, report, selection.key, onUseInServer, onOpenCluster, onOpenReplication, onOpenMember, actionsData, topologyName, runner, clusterKind, mapRead]);

  const peerContent: InspectorContent | null = useMemo(() => {
    if (tab !== "map" || !report?.map || !selection.key) return null;
    const peer = report.map.nodes.find((node) => node.id === selection.key);
    if (!peer || peer.kind !== "peer") return null;
    const peerLabel = !peer.host && /^\?(?::\d+)?$/.test(peer.label) ? "Replica without a reported address" : peer.label;
    return {
      key: peer.id,
      title: peerLabel,
      meta: <Pill tone="neutral">Not in this topology</Pill>,
      body: <>
        <InspectorSection title="Reported peer">
          <Fields rows={[
            ["Address", mapAddress(peer)],
            ["Reported by", peer.seen_by.map(memberName).join(", ") || "Not reported"],
          ]} />
          <p>{peer.host
            ? `Not in this topology: add a saved connection for ${mapAddress(peer)} to this topology to read it.`
            : "Not in this topology: add a saved connection for this server to this topology to read it."}</p>
        </InspectorSection>
        <MapNodeLinks report={report} nodeId={peer.id} />
      </>,
    };
  }, [tab, report, selection.key, memberName]);

  const accountsContent: InspectorContent | null = useMemo(() => {
    if (tab !== "accounts" || !report?.accounts || !selection.key) return null;
    const row = report.accounts.rows.find((r) => r.account === selection.key);
    if (!row) return null;
    const compared = report.accounts!.compared;
    return {
      key: row.account,
      title: row.account,
      meta: <Pill tone={row.status === "same" ? "ok" : "warn"}>{row.status === "same" ? "Same" : row.status === "missing" ? "Missing" : "Different"}</Pill>,
      actions: compared.length ? (
        <div className="topology-member-actions">
          {compared.map((id) => (
            <ToolbarButton key={id} className="small" onClick={() => onOpenAccounts(id)}>
              Open in Users and roles on {memberName(id)}
            </ToolbarButton>
          ))}
        </div>
      ) : undefined,
      body: (
        <InspectorSection title="Differences">
          {row.differences.length === 0 ? (
            <p>No differences on the compared members.</p>
          ) : (
            <ul className="topology-differences">
              {row.differences.map((difference, index) => (
                <li key={`${difference.profile_id}-${difference.kind}-${index}`}>
                  <strong>{memberName(difference.profile_id)}</strong> ({difference.kind}): {difference.detail}
                </li>
              ))}
            </ul>
          )}
        </InspectorSection>
      ),
    };
  }, [tab, report, selection.key, comparedIds(report), memberName, onOpenAccounts]);

  const parametersContent: InspectorContent | null = useMemo(() => {
    if (tab !== "parameters" || !report?.parameters || !selection.key) return null;
    const row = report.parameters.rows.find((r) => r.name === selection.key);
    if (!row) return null;
    const section = report.parameters;
    const [tone, word] = PARAMETER_STATUS[row.status] || PARAMETER_STATUS.same;
    const blocked = rollingChangeBlock(row, report, connection);
    return {
      key: row.name,
      title: row.name,
      meta: <Pill tone={tone}>{word}</Pill>,
      actions: (
        <div className="topology-member-actions">
          {/* A blocked change stays focusable (aria-disabled): the reason is
              its hidden description and title, and click, Enter or Space
              opens the shared WhyDisabled message; it never opens the sheet. */}
          <ToolbarButton className="small" primary
            aria-disabled={!!blocked} aria-describedby={blocked ? changeWhyId : undefined}
            title={blocked || undefined} data-why-reason={blocked || undefined}
            onClick={(event) => {
              if (!blocked) { setChangeRow(row); return; }
              event.preventDefault();
              event.stopPropagation();
              openWhyDisabled({ anchor: event.currentTarget, reason: blocked });
            }}>Change on every member…</ToolbarButton>
          {blocked && <span id={changeWhyId} className="visually-hidden">{blocked}</span>}
        </div>
      ),
      body: (
        <InspectorSection title="Parameter">
          <Fields rows={[
            ["Apply type", row.apply_type || (row.dynamic === null ? "Unknown" : row.dynamic ? "Dynamic" : "Restart required")],
            ...section.compared.map((id): [string, ReactNode] => [
              memberName(id),
              row.values[id] === undefined || row.values[id] === null
                ? <span className="drift-cell-missing">Not present</span>
                : String(row.values[id]),
            ]),
            !!row.reason && ["Note", row.reason],
          ]} />
        </InspectorSection>
      ),
    };
  }, [tab, report, selection.key, connection, memberName]);

  const content = membersContent || peerContent || accountsContent || parametersContent;

  const groupTabs = (
    <Segmented<PlaceTab>
      label="Topology sections"
      value={tab}
      onChange={(next) => { setChosenTab(next); setSelectedKey(""); setInspectorOpen(false); }}
      // A known cluster leads with Cluster (its default); a topology of
      // unknown kind keeps Cluster after Members, behind its Map default.
      options={(knownCluster ? TABS : [...TABS.slice(1, 3), TABS[0], ...TABS.slice(3)]).filter((t) => tabShown(t.value)).map((t) => ({
        value: t.value, label: t.label,
        title: t.value === "cluster" && clusterKind ? `${CLUSTER_LABEL[clusterKind]}: ${t.title.charAt(0).toLowerCase()}${t.title.slice(1)}` : t.title,
      }))}
    />
  );

  const summary = report ? summaryText(report) : "";
  const drift = report && isReadTab(tab) ? driftSection(report, tab) : null;

  // A rolling change outlives its sheet: this banner reopens it (Show, with
  // Stop) on every layout of the place, the Cluster tab and a single server
  // included.
  const runBanner = rollingRun && !rollingSheetRun ? (ownPlaceRun ? (
    <p className="rolling-run-banner" role="status">
      {runTerminal(ownPlaceRun)
        ? `Rolling change finished: ${ownPlaceRun.plan.name}.`
        : `Rolling change running: ${ownPlaceRun.plan.name}, server ${runMemberSpot(ownPlaceRun).at} of ${runMemberSpot(ownPlaceRun).of}.`}
      {" "}
      <button type="button" className="text-button" onClick={() => setChangeRow(ownPlaceRun.row)}>Show</button>
    </p>
  ) : !runTerminal(rollingRun) ? (
    <p className="rolling-run-banner" role="status">
      {`Rolling change running in topology ${rollingRun.plan.group_name || rollingRun.connection.group_name}.`}
    </p>
  ) : null) : null;

  const sheets = (
    <>
      {changeRow && (rollingSheetRun || report?.parameters) && (
        <RollingChangeSheet
          connection={rollingSheetRun ? rollingSheetRun.connection : connection}
          report={rollingSheetRun ? rollingSheetRun.report : report!}
          row={changeRow}
          onClose={() => setChangeRow(null)}
          onChanged={() => setChangeDone(true)}
        />
      )}
      {runner.sheet}
      {isGroup && recoveryFor === recoveryKey && (
        <ClusterRecovery key={recoveryKey} connection={connection} groupName={topologyName} onClose={() => setRecoveryFor("")} />
      )}
    </>
  );

  // The cluster view keeps the Cluster place's view id ("cluster") and its
  // column layouts, under this place's title. It mounts the first time the
  // Cluster tab shows for this topology and then stays mounted, hidden and
  // reading nothing, while another tab is on screen (as the Cluster place
  // stayed mounted once opened): its peers, health window, selection and
  // running actions survive a trip to Map.
  /** The cluster view's pointers to service commands land here, as a tab click does. */
  const openActionsTab = () => { setChosenTab("actions"); setSelectedKey(""); setInspectorOpen(false); };
  const clusterTab = isGroup && tab === "cluster" && showCluster && !!renderCluster;
  // Mounted only once it comes on screen, never while Topology is hidden.
  const clusterActive = clusterTab && onScreen;
  if (clusterActive && clusterKept !== key) {
    setClusterKept(key);
    clusterKept = key;
  }
  const clusterFrame = isGroup && showCluster && (clusterKept === key || clusterActive) ? (
    <div className="topology-place is-cluster" hidden={!clusterTab}>
      <ViewOnScreenContext.Provider value={clusterActive}>
        {/* One "Topology sections" control on the page at a time: hidden, the frame drops it. */}
        {renderCluster?.({
          id: "cluster",
          title: "Topology",
          tabs: clusterTab ? groupTabs : null,
          lead: clusterTab ? runBanner : null,
          // Service commands and Recovery live on the Cluster actions tab; the
          // cluster view only points there (ClusterFrame in ClusterPlace.tsx).
          onClusterActions: showActions ? openActionsTab : undefined,
          // Galera and PXC, and a topology whose kind is not read yet (a stopped
          // cluster never read): the advisor opens over whichever tab is shown.
          onRecover: galeraKind || (!knownCluster && !knownNotCluster) ? () => {
            // Paused (the buttons are disabled too): neither the tab nor the
            // advisor changes.
            if (disabled) return;
            if (showActions) openActionsTab();
            setRecoveryFor(recoveryKey);
          } : undefined,
        })}
      </ViewOnScreenContext.Provider>
    </div>
  ) : null;
  // A single server: the cluster it belongs to, as this server sees it,
  // under a line naming its topology or offering one.
  if (!isGroup && renderCluster && (connection.host || connection.profile_id)) {
    return (
      <>
        <div className="topology-place is-cluster is-single" ref={rootRef}>
          {renderCluster({
            id: "cluster",
            title: "Topology",
            tabs: null,
            lead: <>{runBanner}<SingleServerLead connection={connection} savedGroup={savedGroup} disabled={disabled} onOpenGroup={onOpenGroup} /></>,
          })}
        </div>
        {sheets}
      </>
    );
  }

  return (
    <>
    {clusterFrame}
    <InspectorContext.Provider value={inspector}>
      <div className="topology-place" ref={rootRef} hidden={clusterTab}>
        <ViewLayout
          id="topology"
          title="Topology"
          controls={isGroup && !clusterTab ? groupTabs : undefined}
          onRefresh={isGroup ? () => {
            if (!isReadTab(tab)) { void loadMeta(); return; }
            setChangeDone(false);
            void readTab(tab);
          } : undefined}
          refreshDisabled={disabled}
          loading={!!busyText}
          inspector={content}
          inspectorEmpty={<p>Select a row to see its details.</p>}
          info={<>
            <p>The whole topology of the connection in use: its members, their roles and state, and how parameters, accounts and plugins differ across them.</p>
            <p>The tabs follow what the topology is. A cluster (MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, InnoDB Cluster, Group Replication, InnoDB ClusterSet) opens on Cluster: its health, nodes, findings and changes. Its Cluster actions restart, stop and start members over SSH, and on Galera recover a stopped cluster. A replication topology, or servers with ProxySQL or Readyset, opens on Map.</p>
            <p>A tab reads once when it first comes on screen, and again on Refresh. Reading changes nothing: the read logs in to each saved member of the topology, one bounded read each, and draws links only from verified identity matches.</p>
            <p>Cluster actions need Remote management on each node: its database connection linked to an SSH connection. Every command opens a plan to review first.</p>
          </>}
          status={<ViewStatus
            loading={busyText || undefined}
            error={error || undefined}
            startedAt={startedAt[currentId]}
            doneAt={doneAt[currentId]}
            onRetry={error && isReadTab(tab) ? () => { void readTab(tab); } : undefined}
          />}
        >
          {!clusterTab && runBanner}
          {!isGroup ? (
            <NonGroupState
              connection={connection}
              profiles={profiles}
              savedGroup={savedGroup}
              onOpenGroup={onOpenGroup}
              onNewGroup={onNewGroup}
            />
          ) : !isReadTab(tab) ? (tab === "cluster" ? null :
            <TopologyClusterActions
              topologyName={topologyName}
              data={actionsData}
              fallbackKind={clusterKind}
              map={mapRead}
              onOpenMap={() => { setChosenTab("map"); setSelectedKey(""); setInspectorOpen(false); }}
              loadError={metaError}
              activeMemberId={group?.active_member_profile_id || ""}
              runner={runner}
              onRetry={() => { void loadMeta(); }}
              onOpenConnections={onOpenConnections}
              onRecover={galeraKind && !disabled ? () => setRecoveryFor(recoveryKey) : undefined}
            />
          ) : report ? (
            tab === "members" ? (
              <MembersTab report={report} summary={summary} selection={selection} />
            ) : tab === "map" ? (
              <MapTab report={report} memberName={memberName} selection={selection} onOpenMember={onOpenMember} />
            ) : drift ? (
              <>
                {tab === "parameters" && (changeDone || !!(ownPlaceRun && runTerminal(ownPlaceRun))) && (
                  <p className="hint topology-change-done">A rolling change finished. Refresh reads the topology again; nothing was re-read on its own.</p>
                )}
                <DriftTab tab={tab} drift={drift} report={report} memberName={memberName} selection={selection} />
              </>
            ) : null
          ) : busyHere ? null : (
            <EmptyState
              icon="globe"
              title={error ? "Could not read the topology" : "Read the topology"}
              action={<ToolbarButton primary disabled={disabled} onClick={() => { void readTab(tab); }}>{error ? "Retry" : "Load"}</ToolbarButton>}
            >
              {error || "The whole topology of the connection in use. Reading changes nothing."}
            </EmptyState>
          )}
        </ViewLayout>
      </div>
    </InspectorContext.Provider>
    {sheets}
    </>
  );
}

function comparedIds(report: TopologyGroupReport | null): string {
  return report?.accounts ? report.accounts.compared.join(",") : "";
}

function summaryText(report: TopologyGroupReport): string {
  const versions = report.summary.versions;
  const drift = versions.length > 1 ? `${versions.length} versions: ${versions.join(", ")} · ` : "";
  return `${drift}${report.summary.text}`;
}

function driftSection(report: TopologyGroupReport, tab: TopologySection) {
  if (tab === "parameters") return report.parameters || null;
  if (tab === "accounts") return report.accounts || null;
  if (tab === "plugins") return report.plugins || null;
  return null;
}

/** Above the cluster view on a single server: the topology it is saved in,
 * or that it is not saved. Nothing here reads a server. */
function SingleServerLead({ connection, savedGroup, disabled, onOpenGroup }: {
  connection: Connection;
  savedGroup: string;
  disabled: boolean;
  onOpenGroup: (name: string) => void;
}) {
  if (!connection.profile_id) {
    return (
      <p className="topology-lead" data-testid="topology-lead">
        <span>A single server that is not saved. Save it to add it to a topology.</span>
      </p>
    );
  }
  if (savedGroup) {
    return (
      <p className="topology-lead" data-testid="topology-lead">
        <span>A single server, saved in topology <strong><bdi>{savedGroup}</bdi></strong>. Use the topology to read every member, compare them and run cluster actions.</span>
        <ToolbarButton className="small" primary disabled={disabled} onClick={() => onOpenGroup(savedGroup)}>Use topology {savedGroup}</ToolbarButton>
      </p>
    );
  }
  // In no topology: the cluster view's own topology bar offers to create one
  // (with the saved connections it found for this cluster), so nothing here.
  return null;
}

/** The four states of a connection that is not a Group connection. */
function NonGroupState({ connection, profiles, savedGroup, onOpenGroup, onNewGroup }: {
  connection: Connection;
  profiles?: Profile[];
  savedGroup: string;
  onOpenGroup: (name: string) => void;
  onNewGroup: (memberIds: string[]) => void;
}) {
  if (!connection.host && !connection.profile_id) {
    return (
      <EmptyState icon="globe" title="No connection">
        Connect to a server to read its topology.
      </EmptyState>
    );
  }
  if (!connection.profile_id) {
    return (
      <EmptyState icon="globe" title="Not a saved connection">
        Save this connection to add it to a topology.
      </EmptyState>
    );
  }
  if (savedGroup) {
    return (
      <EmptyState
        icon="globe"
        title={`This connection is in topology ${savedGroup}.`}
        action={<ToolbarButton primary onClick={() => onOpenGroup(savedGroup)}>Open topology {savedGroup}</ToolbarButton>}
      >
        The Topology place reads the whole topology when you open a topology.
      </EmptyState>
    );
  }
  return (
    <>
      <p className="topology-member-note">
        The Topology place reads a whole topology of servers. This connection is not in a topology.
      </p>
      <div className="topology-group-actions">
        <ToolbarButton primary onClick={() => onNewGroup(connection.profile_id ? [connection.profile_id] : [])}>New topology…</ToolbarButton>
      </div>
      <ConnectionGroupBar group={null} connection={connection} profiles={profiles} />
    </>
  );
}

function MembersTab({ report, summary, selection }: { report: TopologyGroupReport; summary: string; selection: Selection }) {
  const columns: Column<TopologyMember>[] = [
    {
      key: "server", label: "Server", primary: true, flex: true, width: 160, minWidth: 140,
      sort: (m) => m.profile_name,
      render: (m) => (
        <span className="cell-name">
          <strong className="cell-truncate" title={m.profile_name}>{m.profile_name}</strong>
          <span className="topology-map-detail">{m.host}:{m.port}</span>
          {m.duplicate_of && (
            <span className="topology-alias-badge">
              Alias of {report.members.find((other) => other.profile_id === m.duplicate_of)?.profile_name || m.duplicate_of}
            </span>
          )}
        </span>
      ),
    },
    { key: "role", label: "Role", sort: (m) => m.role || "", render: (m) => (m.role ? ROLE_LABEL[m.role] || m.role : "—") },
    { key: "state", label: "State", sort: (m) => m.state || "", render: (m) => m.state || "—" },
    {
      key: "engine", label: "Engine and version", sort: (m) => engineText(m),
      render: (m) => engineText(m) ? <span title={m.version_comment || engineText(m)}>{engineText(m)}</span> : "—",
    },
    {
      key: "readonly", label: "Read only", sort: (m) => readOnlyText(m),
      render: (m) => <span title={readOnlyTitle(m)}>{readOnlyText(m)}</span>,
    },
    {
      key: "lag", label: "Lag", num: true, sort: (m) => m.lag?.value ?? null,
      render: (m) => m.lag
        ? <span title={`${m.lag.kind}: ${m.lag.message}`}>{m.lag.value === null ? "—" : m.lag.value.toLocaleString()}</span>
        : "—",
    },
    {
      key: "behind", label: "Behind", num: true, sort: (m) => m.behind?.value ?? null,
      render: (m) => m.behind
        ? <span title={`${m.behind.kind}: ${m.behind.message}`}>{m.behind.value.toLocaleString()}</span>
        : m.behind_reason ? <span title={m.behind_reason}>—</span> : "—",
    },
    {
      key: "read", label: "Read", sort: (m) => m.outcome,
      render: (m) => m.outcome === "read"
        ? OUTCOME_LABEL.read
        : <span title={m.message}>{OUTCOME_LABEL[m.outcome]}{m.message ? ` · ${m.message}` : ""}</span>,
    },
  ];
  return (
    <>
      <SummaryLine notesTitle="What the summary counts">{summary}</SummaryLine>
      <DataTable id="topology.members" label="Topology members" columns={columns} rows={report.members} rowKey={(m) => m.profile_id} selection={selection} />
    </>
  );
}

function DriftTab({ tab, drift, report, memberName, selection }: {
  tab: TopologySection;
  drift: NonNullable<TopologyGroupReport["parameters"] | TopologyGroupReport["accounts"] | TopologyGroupReport["plugins"]>;
  report: TopologyGroupReport;
  memberName: (profileId: string) => string;
  selection: Selection;
}) {
  const members = drift.compared.map((id) => ({ id, name: memberName(id) }));
  const common = {
    members,
    notCompared: drift.not_compared,
    notes: "notes" in drift ? drift.notes : undefined,
    memberName,
    selection,
  };
  if (tab === "parameters") {
    const section = report.parameters!;
    return (
      <GroupDriftTable<ParameterRow>
        id="topology.parameters" label="Parameters" itemLabel="Parameter"
        rows={section.rows} rowKey={(row) => row.name} itemName={(row) => row.name}
        cell={(row, id) => {
          const value = row.values[id];
          if (value === undefined || value === null) return <span className="drift-cell-missing">Not present</span>;
          return <span title={String(value)}>{String(value)}</span>;
        }}
        {...common}
      />
    );
  }
  if (tab === "accounts") {
    const section = report.accounts!;
    return (
      <GroupDriftTable<AccountRow>
        id="topology.accounts" label="Accounts" itemLabel="Account"
        rows={section.rows} rowKey={(row) => row.account} itemName={(row) => row.account}
        cell={(row, id) => row.present_on.includes(id)
          ? "Present"
          : <span className="drift-cell-missing">Not present</span>}
        {...common}
      />
    );
  }
  const section = report.plugins!;
  return (
    <GroupDriftTable<PluginRow>
      id="topology.plugins" label="Plugins" itemLabel="Plugin"
      rows={section.rows} rowKey={(row) => `${row.kind}:${row.name}`} itemName={(row) => row.name}
      cell={(row, id) => {
        const value = row.values[id];
        if (!value) return <span className="drift-cell-missing">Not present</span>;
        return <span title={[value.status, value.version].filter(Boolean).join(" · ")}>
          {[value.status, value.version].filter(Boolean).join(" · ")}
        </span>;
      }}
      {...common}
    />
  );
}

/** The diagram and its accessible text alternative share the same report. */
function MapTab({ report, memberName, selection, onOpenMember }: { report: TopologyGroupReport; memberName: (profileId: string) => string; selection: Selection; onOpenMember?: (member: OpenMemberInfo, place: MemberPlace) => void }) {
  const map = report.map;
  const indexed = useMemo(() => map ? {
    labels: mapNodeLabels(map),
    members: map.nodes.filter((node) => node.kind === "member"),
    peers: map.nodes.filter((node) => node.kind === "peer"),
  } : null, [map]);
  // Small server lists stay complete; larger ones use the same 200-row
  // pages as links. Each new report, including Refresh, resets the pages.
  const firstPage = { map, members: (indexed?.members.length || 0) > 500 ? 200 : 500,
    peers: (indexed?.peers.length || 0) > 500 ? 200 : 500, links: 200 };
  const [pages, setPages] = useState(firstPage);
  const visible = pages.map === map ? pages : firstPage;
  if (!map) return null;
  const { labels, members, peers } = indexed!;
  const labelOf = (id: string) => labels.get(id) || id;
  const showMore = (list: "members" | "peers" | "links") =>
    setPages({ ...visible, [list]: visible[list] + 200 });
  const edgeText = (edge: MapEdge) =>
    edge.kind === "alias"
      ? mapEdgeLabel(edge)
      : `${mapEdgeLabel(edge)}${edge.state ? ` · ${edge.state}` : ""} · ${mapEdgeVerification(edge)}${edge.reason ? ` · ${edge.reason}` : ""}`;
  // Cap notes explain what the diagram left out, so they sit above it; every
  // note shows once.
  const capNotes = map.notes.filter((note) => /^Map \w+ capped at /.test(note.message));
  const otherNotes = map.notes.filter((note) => !capNotes.includes(note));
  const noteText = (note: { profile_id: string; message: string }) =>
    `${note.profile_id ? `${memberName(note.profile_id)}: ` : ""}${note.message}`;
  return (
    <>
      {capNotes.length > 0 && (
        <div className="topology-map-caps" role="note">
          {capNotes.map((note, index) => (
            <p key={`${note.profile_id}-${index}`} className="hint">{noteText(note)}</p>
          ))}
        </div>
      )}
      <TopologyMap map={map} selection={selection} onOpenNode={onOpenMember ? (node) => {
        if (node.kind !== "member") return;
        const member = { profile_id: node.profile_id, profile_name: node.label, role: node.role, product: node.product };
        onOpenMember(member, memberPlace(member));
      } : undefined} openPlaceName={onOpenMember ? (node) =>
        node.kind === "member" ? MEMBER_PLACE_LABEL[memberPlace({ role: node.role, product: node.product })] : null : undefined} />
      <section className="topology-map-section" aria-label="Servers">
        <h3>Servers</h3>
        <ul className="topology-map-list">
          {members.slice(0, visible.members).map((node) => (
            <li key={node.id} data-node={node.id}>
              <span className="topology-map-label">{node.label}</span>
              <span className="topology-map-detail">
                {mapAddress(node)}
                {node.role ? ` · ${ROLE_LABEL[node.role] || node.role}` : ""}
                {node.state ? ` · ${node.state}` : ""}
                {node.outcome !== "read" ? ` · ${OUTCOME_LABEL[node.outcome]}` : ""}
                {node.duplicate_of ? ` · Alias of ${labelOf(node.duplicate_of)}` : ""}
              </span>
            </li>
          ))}
        </ul>
        {members.length > visible.members && <button type="button" className="button" onClick={() => showMore("members")}>Show 200 more</button>}
        {peers.length > 0 && (
          <div className="topology-map-peers">
            <h4>Not in this topology</h4>
            <ul className="topology-map-list">
              {peers.slice(0, visible.peers).map((node) => (
                <li key={node.id} data-node={node.id}>
                  <span className="topology-map-label">{node.label}</span>
                  <span className="topology-map-detail">
                    {node.reason}
                    {node.kind === "peer" && node.seen_by.length > 0 ? ` · reported by ${node.seen_by.map(memberName).join(", ")}` : ""}
                  </span>
                </li>
              ))}
            </ul>
            {peers.length > visible.peers && <button type="button" className="button" onClick={() => showMore("peers")}>Show 200 more</button>}
          </div>
        )}
      </section>
      <section className="topology-map-section" aria-label="Links">
        <h3>Links</h3>
        {map.edges.length === 0 ? (
          <p className="hint">No verified links between the members.</p>
        ) : (
          <ul className="topology-map-list">
            {map.edges.slice(0, visible.links).map((edge, index) => (
              <li key={`${edge.from}-${edge.to}-${edge.kind}-${index}`} data-edge-kind={edge.kind} data-verified={edge.verified ? "true" : "false"}>
                <span className="topology-map-label">{labelOf(edge.from)} → {labelOf(edge.to)}</span>
                <span className="topology-map-detail">{edgeText(edge)}</span>
              </li>
            ))}
          </ul>
        )}
        {map.edges.length > visible.links && <button type="button" className="button" onClick={() => showMore("links")}>Show 200 more</button>}
      </section>
      {map.clusters.length > 0 && (
        <section className="topology-map-section" aria-label="Clusters">
          <h3>Clusters</h3>
          <ul className="topology-map-list">
            {map.clusters.map((cluster) => (
              <li key={cluster.id} data-cluster={cluster.id}>
                <span className="topology-map-label">{cluster.name}</span>
                <span className="topology-map-detail">
                  {cluster.kind.replace(/_/g, " ")} · {plural(cluster.members.length, "member")}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {otherNotes.length > 0 && (
        <section className="topology-map-section topology-map-notes" aria-label="Notes">
          <h3>Notes</h3>
          {otherNotes.map((note, index) => (
            <p key={`${note.profile_id}-${index}`} className="hint">{noteText(note)}</p>
          ))}
        </section>
      )}
    </>
  );
}

/** Incident links stay available to keyboard users through the node inspector. */
function MapNodeLinks({ report, nodeId }: { report: TopologyGroupReport; nodeId: string }) {
  const map = report.map;
  if (!map) return null;
  const edges = map.edges.filter((edge) => edge.from === nodeId || edge.to === nodeId);
  if (!edges.length) return null;
  const label = (id: string) => map.nodes.find((node) => node.id === id)?.label || id;
  return <InspectorSection title="Links">
    {edges.map((edge, index) => <Fields key={`${edge.from}-${edge.to}-${index}`} rows={[
      ["Link", `${label(edge.from)} → ${label(edge.to)}`],
      ["State and verification", mapEdgeText(edge)],
      ["Evidence", edge.evidence || "Not reported"],
    ]} />)}
  </InspectorSection>;
}
