import { namedProductLabel } from "./serverIdentity";
import type { SqlOpenOptions } from "./statementThread";
// The Server, Workload and Tuning places: live views of the connection in use.
// Server uses a grouped sub-navigation (Overview, Contention, Schema, Setup,
// Security) and Workload uses Queries and Resources, with a status dot or count
// badge per view from data already loaded; Tuning renders full width without a
// list of views. Each view has a toolbar, one summary line, a table or grouped
// list, and an inspector for the selected row.
//
// Reports stay in memory while the workspace is open (switching views keeps
// them) and are never saved. The selected view, the controls, and whether the
// inspector is open are restored with the workspace (session.ts).
//
// Refresh all (view Refresh menu, ⌥⌘R) reads every Server section, including
// unopened views. Full analysis runs separately from the per-view reads so
// its own worker pool cannot multiply the concurrency limit. At most
// REFRESH_CONCURRENCY view reads run at once, the
// sampling views first, one run at a time, each view's read shared with its
// own Refresh (binding.ts sharedRead) and dropped when the connection changes
// or a newer read of the view started. Stop or Escape ends it; a view that
// failed keeps its previous report and is marked in the list of views.
import { useUiPreferences } from "./uiPreferences";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AnalysisFinding,
  AnalysisLink,
  AnalysisReport,
  AnalysisSource,
  Capture,
  CaptureOrigin,
  ConfigReport,
  Connection,
  ConnectionPlan,
  ErrorLogReport,
  ExtensionsReport,
  GroupConnection,
  HealthReport,
  IndexesReport,
  InnodbReport,
  InstrumentsReport,
  IoReport,
  LocksReport,
  Plan,
  Profile,
  SessionsReport,
  TablesReport,
  TopOrder,
  TopReport,
  TopStatement,
  TopTable,
  MemoryReport,
  WaitsReport,
} from "./api";
import { api } from "./api";
import { useReadiness } from "./readiness";
import { validateDiagram, rebuildDiagramLayout, type DiagramDocument, type SchemaDiagram } from "./schemaDiagramModel";
import type { AccountsReport } from "./accountsApi";
import {
  ActionButton,
  writeFailure,
  ColumnStoreContext,
  RefreshAllContext,
  useColumnStore,
  ViewActivityContext,
  ViewBackLabelContext,
  ViewSwitcherContext,
  ViewServerContext,
  type ViewSwitcherShared,
  useWindowStatus,
  NavMarker,
  countState,
  type BadgeTone,
  InfoPopover,
  InspectorContext,
  Popover,
  closePopovers,
  focusWithoutScroll,
  SourceList,
  StatusPill,
  TONE_TEXT,
  ToolbarButton,
  useElapsed,
  ACTION_ELAPSED_AFTER_MS,
  storeInspectorWidth,
  storedInspectorWidth,
  type ColumnPrefs,
  type InspectorShared,
  type Selection,
  type SourceItem,
  type Tone,
} from "./kit";
import { Icon } from "./components";
import { serverKind, loopMemberIds, type ServerKind, type SlowState } from "./session";
import {
  connectionKey,
  connectionLabel,
  endpointKey,
  keyGroupName,
  keyProfileId,
  lastViewRead,
  latestGeneration,
  nextGeneration,
  readRunning,
  sharedRead,
  useConnectionReads,
  type Bound,
} from "./binding";
import { HealthView, emptyHealth, rememberHealth, switchHealthConnection, type HealthMemory } from "./Health";
import { GroupServerPicker, groupMemberLabel } from "./GroupServerPicker";
import { ErrorLogView, ERROR_LOG_READ, errorLogBody } from "./ErrorLog";
import { analysisSource as reportSource } from "./Report";
import {
  TopStatementsView,
  clearStatementsBehind,
  topRead,
  useTopStatements,
  type DigestAction,
  type LabSettings,
} from "./SlowQueries";
import { LocksView } from "./Locks";
import type { TableFocus } from "./Tables";
import { InstrumentsLinkContext, InstrumentsView } from "./Instruments";
import { MaintenanceView, adoptJobs, emptyMaintenance, lifecycleJobLabel, type MaintenanceMemory, type MaintenanceSection } from "./Maintenance";
import { ServiceView, serviceNavMarker } from "./ServiceView";
import type { RemoteServiceReport } from "./remoteApi";
import type { HostResponse } from "./hostTypes";
import { ReplicationLoopBanner } from "./Replication";
import {
  JOB_POLL_MS,
  cancelLifecycleJob,
  jobActive,
  listLifecycleJobs,
  loopActive,
  readLifecycleJob,
  readSkipLoops,
  stopSkipLoop,
  type LifecycleJob,
  type LifecycleTools,
  type ReplicationReport,
  type SkipLoop,
} from "./opsApi";
import type { ClusterReport } from "./clusterApi";
import { ViewOnScreenContext } from "./viewOnScreen";
import { ALL_SERVER_VIEWS, EXTENSIONS_VIEW, SERVER_GROUPS, SERVER_VIEWS, WORKLOAD_GROUPS, WORKLOAD_KINDS, WORKLOAD_VIEWS } from "./serverViews";
import { lazyComponent, preloadWhenIdle } from "./lazy";
import { shortcut } from "./platform";
import "./server.css";

// Views that Server uses only as components load their chunk on first open
// (lazy.tsx); the rest share helpers with Server and come with it. Once the
// place is open, the others load in idle time, so switching views does not
// wait.
const InnodbView = lazyComponent(() => import("./InnoDB").then((m) => m.InnodbView));
const TuningView = lazyComponent(() => import("./Tuning").then((m) => m.TuningView));
const SessionsView = lazyComponent(() => import("./Sessions").then((m) => m.SessionsView));
const MemoryView = lazyComponent(() => import("./Memory").then((m) => m.MemoryView));
const WaitsView = lazyComponent(() => import("./Waits").then((m) => m.WaitsView));
const IoView = lazyComponent(() => import("./IoStats").then((m) => m.IoView));
const HostView = lazyComponent(() => import("./Host").then((m) => m.HostView));
const RecordingsView = lazyComponent(() => import("./Recordings").then((m) => m.RecordingsView));
const IndexesView = lazyComponent(() => import("./Indexes").then((m) => m.IndexesView));
const TablesView = lazyComponent(() => import("./Tables").then((m) => m.TablesView));
const ConfigView = lazyComponent(() => import("./Config").then((m) => m.ConfigView));
const SchemaDiagramView = lazyComponent(() => import("./SchemaDiagram").then((m) => m.SchemaDiagramView));
const AccountsView = lazyComponent(() => import("./Accounts").then((m) => m.AccountsView));
const ExtensionsView = lazyComponent(() => import("./Extensions").then((m) => m.ExtensionsView));
const LAZY_VIEWS = [InnodbView, TuningView, SessionsView, MemoryView, WaitsView, IoView, HostView, RecordingsView, IndexesView, TablesView, ConfigView, SchemaDiagramView, AccountsView];
/** Focuses the element with *id* after this task, or once it appears: a view
 * whose chunk is still loading mounts its heading a moment later (up to 2 s). */
/** A view's title, for focus. A view with tabs keeps every tab mounted
 * (Parameters and Users and roles with Compare): the title of the tab on screen. */
function viewTitle(id: string): HTMLElement | null {
  const element = document.getElementById(id);
  if (!element || !element.closest("[hidden]")) return element;
  const panels = element.closest('[role="tabpanel"]')?.parentElement;
  return panels?.querySelector<HTMLElement>(':scope > [role="tabpanel"]:not([hidden]) .view-toolbar h2[tabindex="-1"]') || element;
}

function focusWhenMounted(id: string) {
  let tries = 0;
  const attempt = () => {
    const element = viewTitle(id);
    if (element) element.focus();
    else if (tries++ < 40) window.setTimeout(attempt, 50);
  };
  window.setTimeout(attempt);
}

/** Names of what Refresh all reads that is not a view in a list: the Full
 * analysis lives in the Tuning place. */
const READ_LABELS: Partial<Record<ServerKind, string>> = { report: "Full analysis", tuning: "Tuning", replication: "Replication", cluster: "Cluster", diagram: "Database diagram" };

/** Refresh all adds these places to the Server and Workload views. */
const EXTRA_REFRESH_SECTIONS = ["replication", "cluster", "report"] as const;

/** Imported or other-server diagrams are never replaced by Refresh all. */
function refreshDiagramDatabase(diagram: DiagramDocument | null, selected: string, key: string): string {
  return diagram?.source.kind === "server" && diagram.source.key === key
    ? diagram.source.database || "" : !diagram ? selected.trim() : "";
}

/** Below this width the sub-navigation becomes a screen of its own. */
const COMPACT_WIDTH = 720;
/** Below this width the inspector is a bottom sheet instead of a pane. */
const SHEET_WIDTH = 1040;
/** Refresh all: view reads in flight at once (each one is a client process
 * and a server connection; the server may cap max_user_connections). */
export const REFRESH_CONCURRENCY = 3;
/** Views that sample over a window start first, so the total is the longest window. */
const WINDOWED: ServerKind[] = ["health", "memory", "waits", "io", "host"];

type RefreshState = "queued" | "loading" | "ok" | "failed" | "stopped" | "replaced";
type RefreshItem = {
  view: ServerKind;
  label: string;
  state: RefreshState;
  error?: string;
  at?: string;
  /** When this section started reading, rather than when it was queued. */
  startedAt?: number;
  /** The view's report when this read failed, stopped or was replaced: a newer
   * report (its own Refresh) means the view is no longer stale. */
  report?: unknown;
  /** A replaced read's answer: when the view shows it anyway (a joined read), it counts as refreshed. */
  result?: unknown;
};
/** Stop in the progress strip takes clicks only after this long. */
const STOP_ARM_MS = 600;
/** One Refresh all: the connection it ran on and each view's outcome. */
type RefreshRun = {
  id: number;
  key: string;
  label: string;
  state: "running" | "done" | "stopped";
  reason?: string;
  started: string;
  views: RefreshItem[];
};
/** One view's read for Refresh all: the same parameters and request as its own Refresh. */
type RefreshTask = {
  connection: Connection;
  view: ServerKind;
  label: string;
  params: string;
  request: (c: Connection, signal: AbortSignal) => Promise<unknown>;
  accept: (b: Bound<never>) => void | boolean;
};
/** Health memory stamped with a monotonic sequence when a new report arrives. */
type SequencedHealth = HealthMemory & { hostSeq: number };
/** Host report stamped with the same monotonic sequence so newer observations win. */
type SequencedHost = Bound<HostResponse> & { seq: number };
const REFRESH_TEXT: Record<RefreshState, [Tone, string]> = {
  queued: ["info", "Waiting"],
  loading: ["info", "Reading"],
  ok: ["ok", "Refreshed"],
  failed: ["problem", "Failed"],
  stopped: ["unknown", "Not refreshed"],
  replaced: ["info", "Replaced"],
};
function ago(iso: string | null | undefined, now: number) {
  if (!iso) return "";
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return "";
  const seconds = Math.max(0, Math.round((now - then) / 1000));
  const age = seconds < 60 ? `${seconds} s ago` : seconds < 3600 ? `${Math.round(seconds / 60)} min ago` : `${Math.round(seconds / 3600)} h ago`;
  return `${new Date(then).toLocaleTimeString()}, ${age}`;
}

/** "schema.table" from a Full analysis link (the first dot splits). */
function tableFromText(text: string | undefined): TopTable | null {
  if (!text) return null;
  const at = text.indexOf(".");
  return at > 0 ? { schema: text.slice(0, at), table: text.slice(at + 1) } : null;
}

function toneOf(status: string | null | undefined): Tone {
  return status === "ok" || status === "watch" || status === "problem" || status === "info" || status === "unknown"
    ? status
    : "unknown";
}
// A sub-navigation marker (NavMarker): a dot for state, a neutral pill for a
// count; the item's hidden text (", Watch", ", 5 blocked") names it once.
function dot(tone: Tone, text: string): Marker {
  return { badge: <NavMarker tone={tone} />, badgeText: text, tone };
}
// A count draws a dot and the count only (a list row is narrow); the state
// word moves into the tooltip and the hidden text ("2 flagged, Watch").
function count(n: number, tone: BadgeTone, text: string): Marker {
  const state = countState(tone);
  const word = state ? TONE_TEXT[state] : "";
  return { badge: <NavMarker compact announce={false} tone={state} count={n} countTone={tone} />, badgeText: word && !text.includes(word) ? `${text}, ${word}` : text, tone: state };
}
/** A list item's marker and the state it stands for (the floating title's
 * marker sums up the other views from it). */
type Marker = Pick<SourceItem, "badge" | "badgeText"> & { tone?: Tone };
/** With the list of views floated, the title says when another view needs
 * attention: the worst state among the others, and how many share it. */
function othersMarker(tones: (Tone | undefined)[]): ViewSwitcherShared["others"] {
  const problems = tones.filter((t) => t === "problem").length;
  const watches = tones.filter((t) => t === "watch").length;
  const count = problems + watches;
  if (!count) return null;
  const text = `${count} other ${count === 1 ? "view needs" : "views need"} attention`;
  return { tone: problems ? "problem" : "watch", count, text };
}

/** Keep the original public SSH route in both banners and Maintenance cards.
 * Maintenance receives these labels through its memory, alongside Cancel errors. */
function lifecycleTargetLabel(job: LifecycleJob, key: string, label: string): string {
  const start = job.started_on;
  if (!start) return label;
  let edited = lifecycleJobLabel(job, key, "") !== "";
  try {
    const parts: unknown = JSON.parse(key);
    if (Array.isArray(parts)) {
      const ssh = Array.isArray(parts[6]) ? parts[6] : null;
      edited = edited || (ssh?.[1] || "") !== (start.ssh_host || "") ||
        (!!start.ssh_host && (Number(ssh?.[3]) || 22) !== (start.ssh_port || 22));
    }
  } catch { /* The snapshot still supplies the public starting route. */ }
  return edited || !!start.ssh_host ? `started on ${start.host}:${start.port}${start.ssh_host ? ` via ${start.ssh_host}:${start.ssh_port || 22}` : ""}` : label;
}

export function Server({
  place = "server",
  onScreen = true,
  onNavigatePlace,
  picker,
  connection,
  placeConnections = null,
  disabled,
  settings,
  initial,
  onStateChange,
  onDigest,
  onShowPlan,
  onAddPlan,
  onOpenPlan,
  onBatchChange,
  onOpenLesson,
  onOpenSql,
  onOpenInvestigation,
  onOpenRemoteSetup,
  onOpenFiles,
  link,
  instrumentsLink,
  navigation,
  navCollapsed,
  onToggleNavCollapsed: toggleNavCollapsed,
  groupServer = null,
  replicationLoops: propReplicationLoops,
  onReplicationLoops: propOnReplicationLoops,
  restoredLoopKeys = [],
  staleLoopEndpoints = [],
  restoredOutsideNote = "",
  resolveMemberConnection,
  replication: propReplication,
  onReplication: propOnReplication,
  cluster: propCluster,
  onCluster: propOnCluster,
  onClusterFailed: propOnClusterFailed,
  columns: propColumns,
  onColumns: propOnColumns,
  profiles = [],
  profilesLoaded = true,
  profilesFailed = "",
}: {
  /** The place on screen (or shown last, while another place is): Server and
   * Workload list their views; Tuning and Database diagram show their one
   * view, full width. */
  place?: "server" | "workload" | "tuning" | "diagram";
  /** The place is on screen (not hidden behind another place). Views read on
   * open only while it is (viewOnScreen.ts). */
  onScreen?: boolean;
  onNavigatePlace?: (place: "server" | "workload" | "tuning" | "diagram" | "replication" | "cluster", view: ServerKind) => void;
  /** Command palette navigation: changes the visible view without reading it. */
  navigation?: { view: ServerKind; n: number };
  /** The list of views floats (opened from the view's title) instead of
   * docking beside the view; the shell owns this preference (main.tsx). */
  navCollapsed: boolean;
  onToggleNavCollapsed: () => void;
  picker: React.ReactNode;
  connection: Connection;
  /** The members Replication and Topology's Cluster tab read (their own choices
   * on a Group connection): Refresh all reads their reports on those members,
   * and a skip loop running on the replication member stays visible here.
   * Absent, both places read this place's connection. */
  placeConnections?: { replication: Connection; cluster: Connection } | null;
  /** A Group connection (one connection group as one connection): the
   * Server: control and the member's name, address and role, drawn in every
   * view's header (kit.tsx ViewServerContext). Choosing a member switches
   * this place to it (an explicit open; the shell re-reads with its
   * connection). *note* says when a removed member moved the views. */
  groupServer?: {
    group: GroupConnection;
    member: string;
    note: string;
    onChoose: (profileId: string) => void;
  } | null;
  /** The Query editor is capturing: reads and row actions wait. */
  disabled: boolean;
  settings: LabSettings;
  initial?: SlowState;
  onStateChange: (state: SlowState) => void;
  /** Open a Top statements row in the Query editor (and run it), only while
   * the connection in use is still *expect* (connectionKey). */
  onDigest: (row: TopStatement, rank: number, action: DigestAction, expect: string) => void;
  onShowPlan: (capture: Capture, name: string) => Promise<unknown>;
  onAddPlan: (capture: Capture, name: string, cancelled?: () => boolean, origin?: CaptureOrigin) => Promise<Plan | undefined>;
  onOpenPlan: (id: string) => void;
  onBatchChange: (running: boolean) => void;
  /** Open a Learn lesson linked from Health. */
  onOpenLesson?: (lesson: string) => void;
  /** Open a statement in the Query editor without running it (new tab, or current tab when append is set). */
  onOpenSql?: (sql: string, options?: SqlOpenOptions) => void;
  /** Open a saved investigation in Investigations (e.g. from Health's Capture when…). */
  onOpenInvestigation?: (id: string) => void;
  /** Open the connection form at the Remote management section (for a saved or active connection). */
  onOpenRemoteSetup?: (profileId?: string | null) => void;
  /** Open the File transfer place to add or trust an SSH connection. */
  onOpenFiles?: () => void;
  /** A link from the Query editor's schema browser: open Indexes or Tables
   * on one table (n changes per click; from is the key it was read with). */
  link?: { view: "indexes" | "tables" | "health"; schema: string; table: string; from: string; n: number } | null;
  /** A link from the Replication place's "instrument is off" note: open
   * Instruments at that row (n changes per click). */
  instrumentsLink?: { row: string; n: number } | null;
  /** Skip loops per connectionKey, owned by the shell. */
  replicationLoops?: Record<string, Bound<SkipLoop[]>>;
  onReplicationLoops?: (loops: Bound<SkipLoop[]>) => void;
  /** Keys of restored same-group loops that stay visible after reload before
   * the Group connection is opened again. */
  restoredLoopKeys?: string[];
  /** Endpoints whose background skip-loop poll could not resolve or failed. */
  staleLoopEndpoints?: string[];
  /** Note when a restored loop's member is outside the active connection's group. */
  restoredOutsideNote?: string;
  /** Rebuilds a group member's request connection by profile id (main.tsx
   * memberRequest, or the same-group profile after reload). Stop and Cancel
   * match by endpointKey (dbops.identity_endpoint) and show a reason otherwise. */
  resolveMemberConnection?: (profileId: string) => Connection | null;
  /** The Replication place's report, owned by the shell: Refresh all reads
   * replication once and the place shows that answer. */
  replication?: Bound<ReplicationReport> | null;
  onReplication?: (report: Bound<ReplicationReport>) => void;
  /** The cluster view's report (Topology's Cluster tab), owned by the shell like Replication's:
   * Refresh all reads it, and the sidebar learns when the connection in use
   * is not part of a cluster. */
  cluster?: Bound<ClusterReport> | null;
  onCluster?: (report: Bound<ClusterReport>) => void;
  /** Refresh all could not read the cluster (the place greys its last report). */
  onClusterFailed?: (key: string, message: string) => void;
  /** Column layouts by table id, owned by the shell when given, so tables
   * outside Server (Topology's Cluster tab) keep theirs in the same saved state;
   * otherwise kept here, restored from *initial*. */
  columns?: Record<string, ColumnPrefs>;
  onColumns?: (update: (all: Record<string, ColumnPrefs>) => Record<string, ColumnPrefs>) => void;
  /** Saved connections (no passwords): Maintenance's Clone fills its donor from one. */
  profiles?: Profile[];
  /** Whether the saved-connections list has loaded cleanly (and any load error). */
  profilesLoaded?: boolean;
  profilesFailed?: string;
}) {
  // Tuning (with its Full analysis tab) is a place of its own, never a view
  // chosen inside Server: an earlier session that saved either as the Server
  // view opens Health there.
  const [serverSelectedKind, setServerSelectedKind] = useState<ServerKind>(() => {
    return initial?.kind && !WORKLOAD_KINDS.includes(initial.kind) && !["tuning", "report", "replication", "cluster", "diagram"].includes(initial.kind) ? initial.kind : "health";
  });
  const [workloadSelectedKind, setWorkloadSelectedKind] = useState<ServerKind>(() => {
    return initial?.kind && WORKLOAD_KINDS.includes(initial.kind) ? initial.kind : "top";
  });
  useEffect(() => preloadWhenIdle(LAZY_VIEWS), []);
  const tuningPlace = place === "tuning";
  const diagramPlace = place === "diagram";
  // Tuning and Database diagram are places of one view each: no list of
  // views, no Refresh all toolbar, full width.
  const singlePlace = tuningPlace || diagramPlace;
  // Identity comes only from this connection's successful reads. Restored or
  // stale readiness facts cannot offer a product-specific view on an unknown
  // server, and opening a menu never starts an identity query.
  const readiness = useReadiness(connection);
  const [serverFlavor, setServerFlavor] = useState<{ key: string; flavor: string | null }>({ key: "", flavor: null });
  const villagesql = serverFlavor.key === connectionKey(connection) && serverFlavor.flavor === "villagesql";
  const visibleServerKind = serverSelectedKind === "extensions" && !villagesql ? "health" : serverSelectedKind;
  const kind: ServerKind = place === "workload" ? workloadSelectedKind : tuningPlace ? "tuning" : diagramPlace ? "diagram" : visibleServerKind;
  const kindRef = useRef(kind);
  kindRef.current = kind;
  // A place of one view saves the Server view under it, so Server opens where it was.
  const savedKind = singlePlace ? serverSelectedKind : kind;
  const [order, setOrder] = useState(initial?.order || "total");
  const [minSeconds, setMinSeconds] = useState(initial?.min_seconds || 0);
  const [healthInterval, setHealthInterval] = useState(initial?.health_interval || 5);
  // The schema in focus for I/O and Top statements, and the Waits and I/O
  // windows, are restored with the workspace; reports are not.
  const [schema, setSchema] = useState(initial?.schema ?? "");
  const [memoryInterval, setMemoryInterval] = useState(initial?.memory_interval || 5);
  const [waitsInterval, setWaitsInterval] = useState(initial?.waits_interval || 10);
  const [ioInterval, setIoInterval] = useState(initial?.io_interval || 10);
  const [indexesSchemas, setIndexesSchemas] = useState<string[]>(initial?.indexes_schemas || []);
  const [tablesSchemas, setTablesSchemas] = useState<string[]>(initial?.tables_schemas || []);
  const [sessionsScope, setSessionsScope] = useState<"active" | "all" | "locked">(initial?.sessions_scope || "active");
  /** Maintenance's open task section, restored with the workspace. */
  const [maintenanceSection, setMaintenanceSection] = useState<MaintenanceSection>(initial?.maintenance_section || "tools");
  const activeKey = connectionKey(connection);
  const replicationPlaceConnection = placeConnections?.replication || connection;
  const clusterPlaceConnection = placeConnections?.cluster || connection;
  const replicationPlaceKey = connectionKey(replicationPlaceConnection);
  const [localReplicationLoops, setLocalReplicationLoops] = useState<Record<string, Bound<SkipLoop[]>>>({});
  const effectiveLoops = propReplicationLoops !== undefined ? propReplicationLoops : localReplicationLoops;
  const groupMemberIds = useMemo(
    () => (groupServer ? new Set(groupServer.group.members.map((m) => m.profile_id)) : null),
    [groupServer],
  );
  // The scope the member resolver sees: the connection in use and the open
  // group's membership, as a stable value so an effect can depend on it.
  const groupScopeKey = groupServer
    ? JSON.stringify([groupServer.group.group_name, groupServer.group.members.map((m) => m.profile_id).sort()])
    : "";
  // The open group's member list can lag an external saved-connection edit.
  // Lifecycle registry reads and Cancel require consent from the latest
  // successful profiles read as well as the open group, before rebuilding a
  // request for another member. A plain active connection needs no group.
  const lifecycleMemberConnection = useCallback((id: string): Connection | null => {
    if (!id) return null;
    const own = id === connection.profile_id;
    if (own && !connection.group_name) return connection;
    if (!profilesLoaded || profilesFailed) return null;
    const current = profiles.find((p) => p.id === connection.profile_id);
    const target = profiles.find((p) => p.id === id);
    const group = groupServer?.group.group_name || connection.group_name || (current?.group || "").trim();
    if (!group || !current || !target || (current.group || "").trim() !== group || (target.group || "").trim() !== group) return null;
    if (groupServer && !groupServer.group.members.some((m) => m.profile_id === id)) return null;
    return own ? connection : resolveMemberConnection?.(id) || null;
  }, [activeKey, profiles, profilesLoaded, profilesFailed, groupScopeKey, resolveMemberConnection]);
  const groupKeyInScope = useCallback(
    (key: string) => {
      if (endpointKey(key) === endpointKey(activeKey)) return true;
      if (!groupMemberIds) return false;
      const pid = keyProfileId(key);
      return !!pid && groupMemberIds.has(pid);
    },
    [activeKey, groupMemberIds],
  );
  // Active skip loops belong here when their endpoint is the member on screen,
  // the Replication place's current member, any member of the active group, or
  // a restored same-group member after View > Reload. Every running loop keeps
  // its banner and Stop whichever member Replication or Server shows.
  const activeLoopBounds = useMemo(() => {
    const activeEp = endpointKey(activeKey);
    const replEp = endpointKey(replicationPlaceKey);
    const restoredEps = new Set(restoredLoopKeys.map(endpointKey));
    const list = Object.values(effectiveLoops).filter((bound) => {
      if (!bound.report.some(loopActive)) return false;
      const ep = endpointKey(bound.key);
      return (
        ep === activeEp ||
        ep === replEp ||
        restoredEps.has(ep) ||
        groupKeyInScope(bound.key)
      );
    });
    const order = groupServer
      ? new Map(groupServer.group.members.map((m, i) => [m.profile_id, i]))
      : null;
    list.sort((a, b) => {
      if (endpointKey(a.key) === activeEp) return -1;
      if (endpointKey(b.key) === activeEp) return 1;
      if (order) {
        const ai = order.get(keyProfileId(a.key)) ?? 9999;
        const bi = order.get(keyProfileId(b.key)) ?? 9999;
        if (ai !== bi) return ai - bi;
      }
      return a.key.localeCompare(b.key);
    });
    return list;
  }, [effectiveLoops, activeKey, replicationPlaceKey, restoredLoopKeys, groupKeyInScope, groupServer]);
  /** Names the server a loop or job runs on when it is not the member on screen. */
  const memberServerLabel = (bound: Bound<unknown>) => {
    if (endpointKey(bound.key) === endpointKey(activeKey)) return "";
    const pid = keyProfileId(bound.key);
    const member = pid ? groupServer?.group.members.find((m) => m.profile_id === pid) : undefined;
    const profile = pid ? profiles.find((p) => p.id === pid) : undefined;
    // Names may follow a saved edit; addresses must describe the bound work.
    try {
      const parts: unknown = JSON.parse(bound.key);
      if (Array.isArray(parts) && typeof parts[1] === "string" && typeof parts[2] === "number") {
        if (member) return groupMemberLabel({ ...member, host: parts[1], port: parts[2] });
        if (profile) return `${profile.name} · ${parts[1]}:${parts[2]}`;
      }
    } catch { /* Keep the bound label when its key cannot be read. */ }
    return bound.label;
  };
  const [inspectorOpen, setInspectorOpen] = useState(initial?.inspector === true);
  /** A Full analysis ran (restored; the report itself never is). */
  const [reportRun, setReportRun] = useState(initial?.report_run === true);
  const preferences = useUiPreferences();
  const [inspectorWidth, setInspectorWidth] = useState(storedInspectorWidth);
  useEffect(() => { setInspectorWidth(preferences.inspector_width); }, [preferences.inspector_width]);
  /** The floating list of views is open (under the view's title, kit.tsx ViewSwitcher). */
  // Held as the view it was opened on: navigation from elsewhere (the command
  // palette, a link) never carries an open list onto another view.
  const [floatingMenuFor, setFloatingMenuFor] = useState<ServerKind | null>(null);
  const setFloatingMenuOpen = useCallback((open: boolean) => setFloatingMenuFor(open ? kindRef.current : null), []);
  /** A view chosen from the floating list: its title button takes focus once it is on screen. */
  const switcherFocus = useRef(false);
  /** Docked from the floating list's own header: the list and the Dock button
   * in it are gone, so focus moves to the toolbar's Dock/Float toggle. */
  const dockFocus = useRef(false);
  const takeSwitcherFocus = useCallback(() => {
    const take = switcherFocus.current;
    switcherFocus.current = false;
    return take;
  }, []);
  // Column widths and hidden columns of every Server table, by table id,
  // restored with the workspace (session.ts validates them). The shell owns
  // them when it passes them (shared with the cluster view's tables).
  const [ownColumns, setOwnColumns] = useState<Record<string, ColumnPrefs>>(initial?.columns_v1 || {});
  const columns = propColumns ?? ownColumns;
  const columnStore = useColumnStore(columns, propOnColumns ?? setOwnColumns);
  /** Maintenance memory is ephemeral: reports, plans, jobs and donor secrets
   * never reach the session (session.ts keeps the section, the loop flag and
   * the running jobs' saved member ids). */
  const [maintenance, setMaintenance] = useState<MaintenanceMemory>(emptyMaintenance);
  const maintenancePresentation = useMemo(() => ({
    ...maintenance,
    jobs: maintenance.jobs.map((b) => ({ ...b, label: lifecycleTargetLabel(b.report, b.key, b.label) })),
  }), [maintenance]);
  // Members with running jobs when the workspace was saved (S14): after a
  // reload each same-group member's job registry is listed (registry read
  // only, no database login), members outside the active connection's group
  // are named in a note and dropped only when their saved connection was
  // deleted, and failed reads retry every JOB_POLL_MS. The ids stay saved
  // until their jobs are listed again or their connection is gone.
  const [restoredJobs, setRestoredJobs] = useState<{
    pending: string[];
    outside: { id: string; name: string; group: string; hadGroup: boolean; listFailed: boolean }[];
    failed: { id: string; name: string }[];
  }>(() => ({ pending: loopMemberIds(initial?.lifecycle_job_members), outside: [], failed: [] }));
  // Saved member ids of running jobs: the jobs' own members plus the restored
  // ids still unresolved (pending, outside, failed), deduped and capped like
  // the skip-loop member ids. Stabilized by serialized content so job polls
  // and outside-member label refreshes never re-fire effects with equal ids.
  const activeJobMemberKey = useMemo(() => {
    const out: string[] = [];
    for (const b of maintenance.jobs) {
      if (!jobActive(b.report)) continue;
      const pid = keyProfileId(b.key);
      if (pid && !out.includes(pid)) out.push(pid);
    }
    return JSON.stringify(out);
  }, [maintenance.jobs]);
  const activeJobMemberIds = useMemo(
    () => JSON.parse(activeJobMemberKey) as string[],
    [activeJobMemberKey],
  );
  const jobMembersSaveKey = useMemo(
    () => JSON.stringify(loopMemberIds([
      ...activeJobMemberIds,
      ...restoredJobs.pending,
      ...restoredJobs.outside.map((o) => o.id),
      ...restoredJobs.failed.map((f) => f.id),
    ])),
    [activeJobMemberIds, restoredJobs],
  );
  const jobMembersSave = useMemo(
    () => JSON.parse(jobMembersSaveKey) as string[],
    [jobMembersSaveKey],
  );
  const restoredJobsRef = useRef(restoredJobs);
  restoredJobsRef.current = restoredJobs;
  const reportRef = useRef(onStateChange);
  reportRef.current = onStateChange;
  const latestConnection = useRef(connection);
  latestConnection.current = connection;
  const latestPlaceConnections = useRef({ replication: replicationPlaceConnection, cluster: clusterPlaceConnection });
  latestPlaceConnections.current = { replication: replicationPlaceConnection, cluster: clusterPlaceConnection };
  const disabledRef = useRef(disabled);
  disabledRef.current = disabled;
  useEffect(() => {
    reportRef.current?.({
      kind: savedKind,
      order,
      min_seconds: minSeconds,
      health_interval: healthInterval,
      schema,
      memory_interval: memoryInterval,
      waits_interval: waitsInterval,
      io_interval: ioInterval,
      ...(indexesSchemas.length ? { indexes_schemas: indexesSchemas } : {}),
      ...(tablesSchemas.length ? { tables_schemas: tablesSchemas } : {}),
      inspector: inspectorOpen,
      sessions_scope: sessionsScope,
      maintenance_section: maintenanceSection,
      ...(reportRun ? { report_run: true } : {}),
      ...(jobMembersSave.length ? { lifecycle_job_members: jobMembersSave } : {}),
      ...(Object.keys(columns).length ? { columns_v1: columns } : {}),
    });
  }, [savedKind, order, minSeconds, healthInterval, schema, memoryInterval, waitsInterval, ioInterval, indexesSchemas, tablesSchemas, inspectorOpen, sessionsScope, maintenanceSection, reportRun, jobMembersSave, columns]);

  // Reports, kept while the place is mounted (never saved). Each one carries
  // the key of the connection it was read from (binding.ts): a report from
  // another connection stays on screen, greyed, with its actions off.
  const hostSessionSeq = useRef(0);
  const [health, setHealth] = useState<SequencedHealth>(() => ({ ...emptyHealth, hostSeq: 0 }));
  const updateHealth = useCallback((next: (previous: HealthMemory) => HealthMemory) => {
    const seq = ++hostSessionSeq.current;
    setHealth((previous) => {
      const updated = next(previous);
      if (updated === previous) return previous;
      return { ...updated, hostSeq: updated.report !== previous.report ? seq : previous.hostSeq };
    });
  }, []);
  // A connection switch clears Health's readings and stops Capture when…
  // (a capture on its way finishes for the connection it started on).
  useEffect(() => {
    updateHealth((prev) => switchHealthConnection(prev, activeKey));
  }, [activeKey, updateHealth]);
  const [innodb, setInnodb] = useState<Bound<InnodbReport> | null>(null);
  const [errorlog, setErrorlog] = useState<Bound<ErrorLogReport> | null>(null);
  const [sessions, setSessions] = useState<Bound<SessionsReport> | null>(null);
  const [memory, setMemory] = useState<Bound<MemoryReport> | null>(null);
  const [waits, setWaits] = useState<Bound<WaitsReport> | null>(null);
  const [io, setIo] = useState<Bound<IoReport> | null>(null);
  // Host: read only on a click (it opens SSH). Its seconds are not saved with the session.
  const [host, setHost] = useState<SequencedHost | null>(null);
  const acceptHost = useCallback((b: Bound<HostResponse>) => {
    const seq = ++hostSessionSeq.current;
    setHost((previous) =>
      previous && previous.key === b.key && previous.report === b.report ? previous : { ...b, seq },
    );
  }, []);
  const [hostInterval, setHostInterval] = useState(10);
  const [locks, setLocks] = useState<Bound<LocksReport> | null>(null);
  const [indexes, setIndexes] = useState<Bound<IndexesReport> | null>(null);
  const [tables, setTables] = useState<Bound<TablesReport> | null>(null);
  const [diagram, setDiagram] = useState<DiagramDocument | null>(null);
  const latestDiagram = useRef(diagram);
  latestDiagram.current = diagram;
  // Keep an unbuilt diagram's explicit database selection available to the
  // global refresh, across view switches, but never across connections.
  const [diagramSelection, setDiagramSelection] = useState({ key: activeKey, defaultDatabase: connection.database || "", database: connection.database || "" });
  const diagramDatabase = diagramSelection.key === activeKey && diagramSelection.defaultDatabase === (connection.database || "")
    ? diagramSelection.database : connection.database || "";
  const chooseDiagramDatabase = useCallback((key: string, database: string) => {
    if (key !== connectionKey(latestConnection.current)) return;
    setDiagramSelection({ key, defaultDatabase: latestConnection.current.database || "", database });
  }, []);
  const [config, setConfig] = useState<Bound<ConfigReport> | null>(null);
  const [accounts, setAccounts] = useState<Bound<AccountsReport> | null>(null);
  const [instruments, setInstruments] = useState<Bound<InstrumentsReport> | null>(null);
  const [extensions, setExtensions] = useState<Bound<ExtensionsReport> | null>(null);
  const [service, setService] = useState<Bound<RemoteServiceReport> | null>(null);
  const [localReplication, setLocalReplication] = useState<Bound<ReplicationReport> | null>(null);
  const replication = propReplication !== undefined ? propReplication : localReplication;
  const setReplication = useCallback(
    (report: Bound<ReplicationReport>) => {
      setLocalReplication(report);
      propOnReplication?.(report);
    },
    [propOnReplication],
  );
  const [localCluster, setLocalCluster] = useState<Bound<ClusterReport> | null>(null);
  const cluster = propCluster !== undefined ? propCluster : localCluster;
  const setCluster = useCallback(
    (report: Bound<ClusterReport>) => {
      setLocalCluster(report);
      propOnCluster?.(report);
    },
    [propOnCluster],
  );
  const setReplicationLoops = useCallback(
    (loops: Bound<SkipLoop[]>) => {
      if (propReplicationLoops === undefined) {
        setLocalReplicationLoops((current) => {
          const endpoint = endpointKey(loops.key);
          const updated: Record<string, Bound<SkipLoop[]>> = {};
          for (const [k, v] of Object.entries(current)) {
            if (k !== loops.key && endpointKey(k) === endpoint) continue;
            updated[k] = v;
          }
          updated[loops.key] = loops;
          return updated;
        });
      }
      propOnReplicationLoops?.(loops);
    },
    [propReplicationLoops, propOnReplicationLoops],
  );
  /** Maintenance memory is ephemeral: reports, plans, jobs and donor secrets
   * never reach the session (session.ts keeps the section, the loop flag and
   * the running jobs' saved member ids). */
  const [analysis, setAnalysis] = useState<Bound<AnalysisReport> | null>(null);
  const [analysisSource, setAnalysisSource] = useState<AnalysisSource | null>(null);
  // Full analysis reads live here, not in its view, so a run survives switching views.
  const analysisReads = useConnectionReads(connection);
  const [analysisStarted, setAnalysisStarted] = useState<{ key: string; at: number } | null>(null);
  const topStatements = useTopStatements({ connection, settings, order, onAddPlan, onBatchChange });
  const [activity, setActivity] = useState<{ key: string; views: Record<string, boolean> }>({ key: activeKey, views: {} });
  const reportActivity = useCallback((view: string, loading: boolean) => {
    setActivity((old) => {
      if (old.key !== activeKey) return loading ? { key: activeKey, views: { [view]: true } } : old;
      if (!!old.views[view] === loading) return old;
      return { key: activeKey, views: { ...old.views, [view]: loading } };
    });
  }, [activeKey]);
  // Order accepted report objects independently of the wall clock. Failed
  // reads retain their receipt, and another connection never relabels this one.
  const received = useRef(new WeakMap<object, { at: number; order: number }>());
  const receiptSequence = useRef(0);
  const [lastRead, setLastRead] = useState<{ key: string; at?: number; engineVersion?: string }>({ key: activeKey });
  useEffect(() => {
    const reports = [!readiness.stale && readiness.facts ? { key: activeKey, report: readiness.facts } : null,
      health.report ? { key: health.key, report: health.report } : null,
      innodb, errorlog, sessions, memory, waits, io, host, locks, indexes, tables, config, instruments, extensions, replication, cluster,
      accounts,
      diagram && diagram.source.key === activeKey ? { key: activeKey, report: diagram.diagram } : null,
      maintenance.tools, maintenance.upgrade, service, analysis, topStatements.top];
    let at: number | undefined;
    let engineVersion: string | undefined;
    let versionAt = -1;
    let flavor: string | null = null;
    let flavorAt = -1;
    for (const bound of reports) {
      if (!bound || bound.key !== activeKey) continue;
      let seen = received.current.get(bound.report);
      if (seen === undefined) {
        seen = { at: bound === topStatements.top ? topStatements.refreshedAt ?? Date.now() : Date.now(), order: ++receiptSequence.current };
        received.current.set(bound.report, seen);
      }
      at = Math.max(at ?? seen.at, seen.at);
      const report = bound.report;
      if ('flavor' in report && typeof report.flavor === "string" && report.flavor && seen.order > flavorAt) {
        flavor = report.flavor;
        flavorAt = seen.order;
      }
      const version = "server_version" in report ? report.server_version : "version" in report ? report.version : null;
      if (version && seen.order > versionAt) {
        const engine = 'engine' in report ? report.engine : null;
        // Percona Server keeps engine "mysql"; its reports name the product.
        const product = "server_product" in report && typeof report.server_product === "string" ? report.server_product
          : "product" in report && typeof report.product === "string" ? report.product : null;
        const base = 'server_base' in report && typeof report.server_base === "string" ? report.server_base : null;
        engineVersion = namedProductLabel(version, base, product)
          || `${product || (engine === "mariadb" ? "MariaDB" : engine === "mysql" ? "MySQL" : "Server")} ${version}`;
        versionAt = seen.order;
      }
    }
    setLastRead((old) => old.key === activeKey && old.at === at && old.engineVersion === engineVersion
      ? old : { key: activeKey, at, engineVersion });
    setServerFlavor((old) => old.key === activeKey && old.flavor === flavor ? old : { key: activeKey, flavor });
  }, [activeKey, readiness.facts, readiness.stale, health.report, health.key, innodb, errorlog, sessions, memory, waits, io, host, locks, indexes, tables,
    config, instruments, extensions, replication, cluster, accounts, diagram, maintenance.tools, maintenance.upgrade, service, analysis, topStatements.top, topStatements.refreshedAt]);

  // Links between views.
  const [instrumentsTarget, setInstrumentsTarget] = useState<{ row: string; n: number } | null>(null);
  const [indexesRequest, setIndexesRequest] = useState(0);
  const [tablesRequest, setTablesRequest] = useState(0);
  const [indexesFocus, setIndexesFocus] = useState<TableFocus>(null);
  const [tablesFocus, setTablesFocus] = useState<TableFocus>(null);
  // The connection each view's report was read from ("" before the first read).
  const reportKeys: Record<ServerKind, string> = {
    health: health.report ? health.key : "",
    innodb: innodb?.key || "",
    errorlog: errorlog?.key || "",
    tuning: analysis?.key || (health.report ? health.key : ""),
    report: analysis?.key || "",
    top: topStatements.top?.key || "",
    sessions: sessions?.key || "",
    replication: replication?.key || "",
    cluster: cluster?.key || "",
    memory: memory?.key || "",
    waits: waits?.key || "",
    io: io?.key || "",
    host: host?.key || "",
    recordings: "",
    locks: locks?.key || "",
    indexes: indexes?.key || "",
    tables: tables?.key || "",
    diagram: diagram?.source.key || (diagram ? "import" : ""),
    config: config?.key || "",
    instruments: instruments?.key || "",
    extensions: extensions?.key || "",
    accounts: accounts?.key || "",
    maintenance:
      (maintenanceSection === "upgrade" ? maintenance.upgrade?.key : maintenance.tools?.key) || "",
    service: service?.key || "",
  };
  // The selected row of each view (kept while switching views), bound to the
  // report it was chosen in: once the view holds a report from another
  // connection, the selection no longer applies.
  const [selected, setSelected] = useState<Partial<Record<ServerKind, { key: string; report: string }>>>({});
  const selection = (view: ServerKind): Selection => {
    const chosen = selected[view];
    const report = reportKeys[view];
    return {
      key: chosen && chosen.report === report ? chosen.key : "",
      select: (key, open) => {
        setSelected((s) => (s[view]?.key === key && s[view]?.report === report ? s : { ...s, [view]: { key, report } }));
        if (open) setInspectorOpen(true);
      },
    };
  };

  // Layout: three panes when wide, a sheet inspector below SHEET_WIDTH, and a
  // pushed list (the views list first, then the view) below COMPACT_WIDTH.
  const placeRef = useRef<HTMLElement>(null);
  const [width, setWidth] = useState(() => (typeof window !== "undefined" ? window.innerWidth : 0));
  useEffect(() => {
    const element = placeRef.current;
    if (!element) return;
    const measure = () => {
      const w = element.clientWidth;
      if (w > 0) setWidth((prev) => (prev === w ? prev : w));
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  const compact = width > 0 && width < COMPACT_WIDTH;
  // The list floats in a wide window only; the narrow layout keeps its own
  // pushed list (Back), and Tuning has no list of views.
  const floating = !singlePlace && navCollapsed && !compact;
  const floatingNavOpen = floating && onScreen && floatingMenuFor === kind;
  useEffect(() => {
    if (!floating || !onScreen || floatingMenuFor !== kind) setFloatingMenuFor(null);
  }, [floating, onScreen, kind]);
  // Dock from the floating list's header: the Dock button goes with the list,
  // so focus lands on the toolbar's Dock/Float toggle (now Float the list of
  // views), or on the view's title when there is no toggle, never on the page.
  useEffect(() => {
    if (floating || !dockFocus.current) return;
    dockFocus.current = false;
    const focused = document.activeElement;
    if (focused && focused !== document.body && focused.isConnected) return;
    const toggle = placeRef.current?.querySelector<HTMLElement>(".server-sidebar-toggle");
    const target = toggle ?? viewTitle(`${kind}-title`);
    target?.focus({ preventScroll: true });
  }, [floating, kind]);
  const sheet = width > 0 && width < SHEET_WIDTH;
  const [pushed, setPushed] = useState(false);
  const showList = compact && !pushed;
  // A wide window always shows a view beside the list: when it narrows to the
  // pushed layout, that view stays on screen (Back shows the list).
  const wide = width > 0 && !compact;
  useEffect(() => {
    if (wide) setPushed(true);
  }, [wide]);

  const inspector: InspectorShared = useMemo(
    () => ({
      open: inspectorOpen,
      setOpen: setInspectorOpen,
      width: inspectorWidth,
      setWidth: (w: number) => {
        setInspectorWidth(w);
        storeInspectorWidth(w);
      },
      sheet,
    }),
    [inspectorOpen, inspectorWidth, sheet],
  );
  // ⌥⌘I (Alt+Ctrl+I elsewhere) shows or hides the inspector while Server is on screen.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.altKey && (e.metaKey || e.ctrlKey) && e.code === "KeyI")) return;
      if (!placeRef.current || placeRef.current.offsetParent === null) return;
      e.preventDefault();
      setInspectorOpen((o) => !o);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  /** Choose a view from the list (narrow layouts push it on screen). Tuning
   * has one home, its own place: a route to it goes there. */
  function choose(view: ServerKind) {
    if (view === "extensions" && !villagesql) return;
    if (view === "replication" || view === "cluster") {
      onNavigatePlace?.(view, view);
      return;
    }
    // Database diagram is a place of its own (it was a Schema view).
    if (view === "diagram") {
      if (!diagramPlace) onNavigatePlace?.("diagram", "diagram");
      return;
    }
    if (view === "tuning" || view === "report") {
      // The Full analysis is the Tuning place's second tab.
      if (view === "report") setFullAnalysisRequest((n) => n + 1);
      if (!tuningPlace) onNavigatePlace?.("tuning", "tuning");
      return;
    }
    if (WORKLOAD_KINDS.includes(view)) {
      setWorkloadSelectedKind(view);
      if (place !== "workload") onNavigatePlace?.("workload", view);
    } else {
      setServerSelectedKind(view);
      if (place !== "server") onNavigatePlace?.("server", view);
    }
    keepMounted(view);
    // Once a view is chosen it stays on screen if the window narrows.
    setPushed(true);
    if (compact) focusWhenMounted(`${view}-title`);
  }
  const keepInspectorOnNavigation = useRef(false);
  useEffect(() => {
    if (!navigation) return;
    // Views effects run first: a link that revealed a row already opened its inspector.
    if (keepInspectorOnNavigation.current) keepInspectorOnNavigation.current = false;
    else setInspectorOpen(false);
    choose(navigation.view);
  }, [navigation?.n]);
  // A link to the Full analysis opens the Tuning place on that tab; each new
  // request (n) switches to it again.
  const [fullAnalysisRequest, setFullAnalysisRequest] = useState(0);
  const tuningTab = useMemo(
    () => (fullAnalysisRequest ? { tab: "analysis" as const, n: fullAnalysisRequest } : null),
    [fullAnalysisRequest],
  );
  /** These views run operations (reviewed SQL, a skip loop, a dump) that
   * must survive a view switch, so each is mounted on first visit and kept
   * mounted, hidden, after that. */
  // Replication is a place of its own (ReplicationPlace, mounted by the
  // shell, which also mounts it at once for a restored skip loop so its
  // status read finds a loop still running in this myflames, or says it
  // stopped when myflames restarted; it never starts one): Server keeps no
  // hidden copy of it. Its report and loops are shared through the
  // shell, so Refresh all and the loop banner below still cover it.
  const [keptViews, setKeptViews] = useState<ServerKind[]>(() => {
    const list: ServerKind[] = [];
    if (initial?.kind && ["maintenance", "service", "tables", "instruments", "accounts", "config", "recordings"].includes(initial.kind)) list.push(initial.kind);
    return list;
  });
  function keepMounted(view: ServerKind) {
    if (["maintenance", "service", "tables", "instruments", "accounts", "config", "recordings"].includes(view))
      setKeptViews((list) => (list.includes(view) ? list : [...list, view]));
  }
  /** A link from a report may read with that report's schema or table only
   * while the report is from the connection in use (*from* is its key). */
  function linkFromHere(from: string) {
    return from === connectionKey(latestConnection.current);
  }
  /** Switch views from a link and move focus to it. A link that carries a
   * schema reads with it, so it needs the key of the report it came from. */
  function openView(view: ServerKind | string, linkSchema?: string, from?: string) {
    if (linkSchema !== undefined && from !== undefined && !linkFromHere(from)) return;
    const target = serverKind(view);
    choose(target);
    keepMounted(target);
    setPushed(true);
    if (target === "top" && !disabledRef.current && (!topStatements.top || linkSchema !== undefined)) {
      void topStatements.load(linkSchema !== undefined ? linkSchema : schema);
    }
    if (linkSchema !== undefined) {
      setSchema(linkSchema);
      if (target === "indexes") {
        setIndexesSchemas(linkSchema ? [linkSchema] : []);
        setIndexesFocus(null);
        setIndexesRequest((n) => n + 1);
      }
    }
    window.setTimeout(() => {
      const nav = document.getElementById(`server-nav-${target}`);
      if (nav && nav.offsetParent !== null) nav.focus({ preventScroll: true });
      else focusWhenMounted(`${target}-title`);
    });
  }
  const returningToViews = useRef(false);
  useEffect(() => {
    if (showList && returningToViews.current) {
      returningToViews.current = false;
      focusWithoutScroll(document.getElementById(`server-nav-${kind}`));
    }
  }, [showList, kind]);
  function back() {
    returningToViews.current = true;
    setPushed(false);
  }
  /** Open Instruments at one row (from another view's "instrument is off" note). */
  function openInstruments(row: string) {
    setInstrumentsTarget((t) => ({ row, n: (t?.n || 0) + 1 }));
    // The destination detail owns focus. A delayed navigation focus would
    // steal it after Instruments has revealed the requested setting.
    setServerSelectedKind("instruments");
    if (place !== "server") {
      // The place switch arrives as a navigation, which closes the inspector; the row
      // revealed by this link must stay open.
      keepInspectorOnNavigation.current = true;
      onNavigatePlace?.("server", "instruments");
    }
    keepMounted("instruments");
    setPushed(true);
  }
  /** Indexes and Tables link to each other for one table, from a report of
   * the connection in use (*from*) only. */
  function openTable(view: "indexes" | "tables", linkSchema: string, table: string, from: string) {
    if (!linkFromHere(from)) return;
    if (view === "indexes") {
      setIndexesSchemas([linkSchema]);
      setIndexesFocus({ schema: linkSchema, table });
      setIndexesRequest((n) => n + 1);
    } else {
      setTablesSchemas([linkSchema]);
      setTablesFocus({ schema: linkSchema, table });
      setTablesRequest((n) => n + 1);
    }
    openView(view);
  }
  // The Replication place's "How to turn it on" link: Instruments at that row.
  const instrumentsLinkN = instrumentsLink?.n;
  useEffect(() => {
    if (instrumentsLink) openInstruments(instrumentsLink.row);
    // Once per click (n).
  }, [instrumentsLinkN]);
  // The schema browser's Open in Indexes / Open in Tables, for the connection in use only.
  const linkN = link?.n;
  useEffect(() => {
    // Home's Server Health opens Health; the schema browser opens a table.
    if (link) { if (link.view === "health") openView("health"); else openTable(link.view, link.schema, link.table, link.from); }
    // Once per click (n).
  }, [linkN]);
  /** Open the plan of a connection's running statement (Sessions and Locks), on
   * the connection the report was read from. */
  async function explainConnection(id: number, from: Connection) {
    if (connectionKey(from) !== connectionKey(latestConnection.current))
      throw new Error("The connection in use changed. Nothing was read; refresh to load this server.");
    const plan = await api<ConnectionPlan>("live/explain-connection", { connection: from, connection_id: id });
    const label = plan.mode === "explain" ? "estimated plan" : "partial analyze";
    await onShowPlan(plan.capture, `Connection ${id} · ${label}`);
  }
  /** Top statements behind a number (Health, Indexes, the Full analysis): an
   * attribution order and, for a table, the "Table: schema.table" filter. The
   * schema filter is cleared, since a table can be named from any default schema. */
  function openTop(nextOrder: TopOrder, table: TopTable | null, from: string) {
    // It reads Top statements at once: not while the Query editor is capturing.
    if (!linkFromHere(from) || disabledRef.current) return;
    setOrder(nextOrder);
    setSchema("");
    openView("top");
    void topStatements.load("", { order: nextOrder, table });
  }
  /** A Full analysis link: the view it names, with its row selected when that
   * view holds a report for the connection in use. */
  function openLink(link: AnalysisLink, finding: AnalysisFinding, from: string) {
    if (link.view === "top") {
      openTop((link.order as TopOrder) || "total", tableFromText(link.table), from);
      return;
    }
    const target = serverKind(link.view);
    let row = "";
    if (link.key && target === "config") row = config?.report.checks.find(c => c.key === link.key)?.settings[0]?.name || "";
    else if (link.key && target === "innodb") row = `section:${link.key}`;
    else if (link.key && target === "health" && finding.source?.view === "health")
      row = `${finding.source.kind === "diagnostic" ? "diag" : "metric"}:${link.key}`;
    const report = reportKeys[target];
    if (row && report && report === connectionKey(latestConnection.current)) {
      setSelected((s) => ({ ...s, [target]: { key: row, report } }));
      setInspectorOpen(true);
      // From the Tuning place (the Full analysis) the view is in another place: that
      // navigation closes the inspector, but this link's revealed row must stay open.
      const crosses = WORKLOAD_KINDS.includes(target) ? place !== "workload" : place !== "server";
      if (crosses) keepInspectorOnNavigation.current = true;
    }
    openView(target);
  }

  // ---- Refresh all ----------------------------------------------------------
  const [refresh, setRefresh] = useState<RefreshRun | null>(null);
  const refreshControl = useRef<{ id: number; controller: AbortController } | null>(null);
  const refreshSeq = useRef(0);
  // The progress strip shows Stop only while running. It takes clicks after
  // STOP_ARM_MS, so a fast repeated click cannot stop the run it started.
  const stopArmedAt = useRef(0);
  const [stopArmed, setStopArmed] = useState(true);
  const [clock, setClock] = useState(0);
  /** The report object each view shows now (identity, never compared by value). */
  const reportOf = (view: ServerKind): unknown =>
    ({
      health: health.report,
      innodb: innodb?.report,
      errorlog: errorlog?.report,
      tuning: analysis?.report,
      report: analysis?.report,
      top: topStatements.top?.report,
      sessions: sessions?.report,
      replication: replication?.report,
      cluster: cluster?.report,
      memory: memory?.report,
      waits: waits?.report,
      io: io?.report,
      host: host?.report,
      recordings: null,
      locks: locks?.report,
      indexes: indexes?.report,
      tables: tables?.report,
      diagram: diagram?.diagram,
      config: config?.report,
      instruments: instruments?.report,
      extensions: extensions?.report,
      accounts: accounts?.report,
      maintenance: maintenanceSection === "upgrade" ? maintenance.upgrade?.report : maintenance.tools?.report,
      service: service?.report,
    })[view] ?? null;
  const reportOfRef = useRef(reportOf);
  reportOfRef.current = reportOf;
  /** Host is in Refresh all only when it was read on this connection by a
   * click and the newest observation of the host session on this connection
   * (Host's last successful read vs Health's last host line) does not say
   * "no_session". */
  function hostRefreshes(key: string): boolean {
    // Host metrics need no bpftrace or sudo: a successful read is enough.
    if (!host || host.key !== key || !host.report.host) return false;
    const line = health.key === key ? health.report?.host : undefined;
    if (line && "state" in line && line.state === "no_session") {
      return host.seq > health.hostSeq;
    }
    return true;
  }
  /** Read every section with its current settings, whether or not it has
   * been opened. Imported diagrams remain local documents and are never replaced. */
  function refreshTasks(): RefreshTask[] {
    const key = connectionKey(latestConnection.current);
    const live = <T,>(b: Bound<T> | null) => (b && b.key === key ? b.report : null);
    const tasks: RefreshTask[] = [];
    const add = (view: ServerKind, params: string, path: string, body: (c: Connection) => object, accept: (b: Bound<never>) => void | boolean) => {
      const via = view === "cluster" ? latestPlaceConnections.current.cluster : view === "replication" ? latestPlaceConnections.current.replication : latestConnection.current;
      const readKey = connectionKey(via);
      // The view's own read still on its way is joined, never replaced.
      const own = lastViewRead(view, readKey);
      const joined = own && readRunning(readKey, own.params) ? own : null;
      tasks.push({
        connection: via,
        view,
        label: ALL_SERVER_VIEWS.find((v) => v.id === view)?.label || READ_LABELS[view] || view,
        params: joined ? joined.params : params,
        request: joined ? joined.request : (c, signal) => api(path, body(c), signal),
        accept,
      });
    };
    // Each read matches the view's own Refresh (its load() in the view's file).
    // Settings a view keeps to itself (Locks' Waits only, Tables' Fresh
    // numbers) come from the last read that view asked for.
    const lastFlag = (view: ServerKind, fallback: boolean) => {
      const own = lastViewRead(view, key);
      return own ? own.params.endsWith(":true") : fallback;
    };
    // with_identity, as Health's own read: a baseline names the server its reading came from.
    add("health", `health:${healthInterval}`, "live/health", (c) => ({ connection: c, interval: healthInterval, with_identity: true }), (b) =>
        updateHealth((previous) => rememberHealth(previous, b as Bound<HealthReport>)),
      );
    add("memory", `memory:${memoryInterval}`, "live/memory", (c) => ({ connection: c, interval: memoryInterval }), (b) => setMemory(b as Bound<MemoryReport>));
    add("waits", `waits:${waitsInterval}`, "live/waits", (c) => ({ connection: c, interval: waitsInterval }), (b) => setWaits(b as Bound<WaitsReport>));
    {
      const target = schema.trim();
      add("io", `io:${ioInterval}:${target}`, "live/io", (c) => (target ? { connection: c, interval: ioInterval, schema: target } : { connection: c, interval: ioInterval }), (b) =>
        setIo(b as Bound<IoReport>),
      );
    }
    // InnoDB's Refresh reads without the raw text (Show raw output asks for it).
    add("innodb", "innodb:false", "live/innodb", (c) => ({ connection: c, raw: false }), (b) => setInnodb(b as Bound<InnodbReport>));
    add("errorlog", ERROR_LOG_READ, "live/error-log", errorLogBody, (b) => setErrorlog(b as Bound<ErrorLogReport>));
    {
      const read = topRead(order, schema, topStatements.table);
      const target = schema.trim();
      add("top", read.params, "live/top", read.body, (b) => topStatements.accept(b as Bound<TopReport>, target));
    }
    {
      // The same parameters and key as the view's own read (Sessions.tsx
      // load()): the source it last asked for, SHOW FULL PROCESSLIST by
      // default, so a running read is joined and the report matches its picker.
      const activeOnly = sessionsScope === "active";
      const lockedOnly = sessionsScope === "locked";
      const lastSource = lastViewRead("sessions", key)?.params.split(":")[3];
      const source = lastSource === "auto" ? "auto" : "show_processlist";
      add("sessions", `sessions:${activeOnly}:${minSeconds}:${source}:${lockedOnly}`, "live/sessions", (c) => ({ connection: c, active_only: activeOnly, min_seconds: minSeconds, source_mode: source, locked_only: lockedOnly }), (b) =>
        setSessions(b as Bound<SessionsReport>),
      );
    }
    const locksReport = live(locks);
    {
      const waitsOnly = lastFlag("locks", locksReport?.scope === "waits");
      add("locks", `locks:${waitsOnly}`, "live/locks", (c) => ({ connection: c, limit: 500, waits_only: waitsOnly }), (b) => setLocks(b as Bound<LocksReport>));
    }
    {
      const scope = `indexes:${JSON.stringify(indexesSchemas)}`;
      const allSchemas = lastViewRead("indexes", key)?.params === `${scope}:all`;
      add("indexes", `${scope}${allSchemas ? ":all" : ""}`, "live/indexes", (c) => ({ connection: c, ...(indexesSchemas.length ? { schemas: indexesSchemas } : {}), ...(allSchemas ? { all_schemas: true } : {}) }), (b) =>
        setIndexes(b as Bound<IndexesReport>),
      );
    }
    const tablesReport = live(tables);
    {
      const own = lastViewRead("tables", key);
      const scope = `tables:${JSON.stringify(tablesSchemas)}:`;
      // Consent belongs to the last explicitly requested scope, never to a
      // newly chosen database list. Keep Fresh numbers ahead of the :all suffix.
      const sameScope = own?.params.startsWith(scope);
      const allSchemas = !!sameScope && own!.params.endsWith(":all");
      const fresh = (sameScope ? own!.params.slice(scope.length).split(":")[0] === "true" : !!tablesReport?.statistics?.fresh_requested) && tablesReport?.engine !== "mariadb";
      add("tables", `${scope}${fresh}${allSchemas ? ":all" : ""}`, "live/tables", (c) => ({ connection: c, ...(tablesSchemas.length ? { schemas: tablesSchemas } : {}), fresh, ...(allSchemas ? { all_schemas: true } : {}) }), (b) =>
        setTables(b as Bound<TablesReport>),
      );
    }
    // A changed database selection requires the diagram's own replacement
    // review. Refresh only the existing document's source, or the explicit
    // picker/default database when no document has been built yet.
    const database = refreshDiagramDatabase(diagram, diagramDatabase, key);
    if (database) {
      add("diagram", `diagram:${JSON.stringify(database)}`, "schema-diagram/read", c => ({ connection: c, database }), b => {
        const report = validateDiagram((b as Bound<SchemaDiagram>).report);
        const sameSource = (doc: DiagramDocument | null) => !doc ||
          (doc.source.kind === "server" && doc.source.key === key && doc.source.database === database);
        // Layout edits do not invalidate fresh metadata. Use the latest
        // positions, but never overwrite an import or another database.
        if (!sameSource(latestDiagram.current)) return false;
        setDiagram(old => sameSource(old) ? {
          diagram: rebuildDiagramLayout(report, old?.diagram),
          source: { kind: "server", key, label: b.label, database },
        } : old);
      });
    }
    // Host reads over SSH, so Refresh all includes it only after a click read it
    // and while that SSH session is still open; it never opens a session itself.
    if (hostRefreshes(key)) {
      add("host", `host:${hostInterval}`, "remote/host", (c) => ({ connection: c, interval: hostInterval, open: false }), (b) => acceptHost(b as Bound<HostResponse>));
    }
    add("accounts", "accounts", "accounts/list", (c) => ({ connection: c }), (b) => setAccounts(b as Bound<AccountsReport>));
    add("config", "config", "live/config", (c) => ({ connection: c }), (b) => setConfig(b as Bound<ConfigReport>));
    add("instruments", "instruments", "live/instruments", (c) => ({ connection: c }), (b) => setInstruments(b as Bound<InstrumentsReport>));
    if (villagesql) add("extensions", "extensions", "live/extensions", (c) => ({ connection: c }), (b) => setExtensions(b as Bound<ExtensionsReport>));
    // Replication status and detected maintenance tools refresh like the other
    // views; loop starts, preflights, jobs and the upgrade check never run in
    // Refresh all.
    add("replication", "replication", "live/replication", (c) => ({ connection: c }), (b) => setReplication(b as Bound<ReplicationReport>));
    // The cluster view's status (read-only); it also tells the sidebar when
    // the connection in use is not part of a cluster.
    add("cluster", "cluster", "live/cluster", (c) => ({ connection: c }), (b) => setCluster(b as Bound<ClusterReport>));
    add("maintenance", "maintenance-tools", "lifecycle/tools", (c) => ({ connection: c }), (b) =>
        setMaintenance((m) => ({ ...m, tools: b as Bound<LifecycleTools> })),
      );
    add("report", "report", "live/report", c => ({ connection: c }), b => {
      setAnalysis(b as Bound<AnalysisReport>);
      setAnalysisSource(reportSource(latestConnection.current));
      setReportRun(true);
    });
    const order_ = (v: ServerKind) => (WINDOWED.includes(v) ? 0 : 1);
    // Existing individual reads occupy worker slots too. Join them before
    // starting new requests, otherwise a held Locks read plus three sampling
    // reads would exceed the global budget.
    return tasks.sort((a, b) => Number(readRunning(connectionKey(b.connection), b.params)) - Number(readRunning(connectionKey(a.connection), a.params)) || order_(a.view) - order_(b.view));
  }
  /** Refresh every Server section of the connection in use; a second call while one runs does nothing. */
  async function refreshAll() {
    if (refreshControl.current || disabled) return;
    const c = latestConnection.current;
    const key = connectionKey(c);
    const label = connectionLabel(c);
    const tasks = refreshTasks();
    if (!tasks.length) return;
    const id = ++refreshSeq.current;
    const controller = new AbortController();
    refreshControl.current = { id, controller };
    stopArmedAt.current = Date.now() + STOP_ARM_MS;
    setStopArmed(false);
    window.setTimeout(() => setStopArmed(true), STOP_ARM_MS);
    setRefresh({
      id,
      key,
      label,
      state: "running",
      started: new Date().toISOString(),
      views: tasks.map((t) => ({ view: t.view, label: t.label, state: "queued" })),
    });
    const update = (view: ServerKind, patch: Partial<RefreshItem>) =>
      setRefresh((r) => (r && r.id === id ? { ...r, views: r.views.map((v) => (v.view === view ? { ...v, ...patch } : v)) } : r));
    const queue = tasks.filter(task => task.view !== "report");
    const reportTask = tasks.find(task => task.view === "report");
    const worker = async (queue: RefreshTask[]) => {
      for (let task = queue.shift(); task && !controller.signal.aborted; task = queue.shift()) {
        // A report joined from Tuning keeps that read's original start time.
        // Store it in this run too: either waiter can finish first, and opening
        // Tuning midway through Refresh all must show the elapsed read time.
        const startedAt = task.view === "report" && analysisStarted?.key === key && readRunning(key, task.params)
          ? analysisStarted.at : Date.now();
        update(task.view, { state: "loading", startedAt });
        // A newer read of this view (its own Refresh) wins over this one.
        const generation = nextGeneration(task.view);
        const current = task;
        const readKey = connectionKey(current.connection);
        const currentConnection = () => current.view === "cluster"
          ? latestPlaceConnections.current.cluster
          : current.view === "replication"
            ? latestPlaceConnections.current.replication
            : latestConnection.current;
        try {
          const result = await sharedRead(readKey, current.params, (signal) => current.request(current.connection, signal), { signal: controller.signal });
          if (controller.signal.aborted) throw new DOMException("Stopped", "AbortError");
          // Refreshed only when shown: a newer read of the view (or another
          // connection) replaced this one, so its answer is dropped.
          if (connectionKey(currentConnection()) === readKey && latestGeneration(current.view) === generation) {
            const accepted = current.accept({ key: readKey, label: connectionLabel(current.connection), report: result as never });
            update(current.view, accepted === false
              ? { state: "replaced", result, report: reportOfRef.current(current.view) }
              : { state: "ok", at: new Date().toISOString(), error: undefined });
          } else update(current.view, { state: "replaced", result, report: reportOfRef.current(current.view) });
        } catch (e) {
          const stopped = controller.signal.aborted || (e as Error).name === "AbortError";
          const report = reportOfRef.current(current.view);
          update(current.view, stopped ? { state: "stopped", report } : { state: "failed", error: (e as Error).message, report });
          if (!stopped && current.view === "cluster" && connectionKey(currentConnection()) === readKey) propOnClusterFailed?.(readKey, (e as Error).message);
        }
      }
    };
    // The report endpoint has its own bounded worker pool. Finish an existing
    // analysis before starting view reads; otherwise run it after they finish.
    // A separate phase prevents three HTTP requests from hiding many SQL reads.
    const joinedReport = reportTask && readRunning(key, reportTask.params);
    if (joinedReport) await worker([reportTask]);
    await Promise.all(Array.from({ length: Math.min(REFRESH_CONCURRENCY, queue.length) }, () => worker(queue)));
    if (reportTask && !joinedReport) await worker([reportTask]);
    setRefresh((r) =>
      r && r.id === id
        ? {
            ...r,
            state: controller.signal.aborted ? "stopped" : "done",
            views: r.views.map((v) =>
              v.state === "queued" || v.state === "loading" ? { ...v, state: "stopped", report: reportOfRef.current(v.view) } : v,
            ),
          }
        : r,
    );
    if (refreshControl.current?.id === id) refreshControl.current = null;
  }
  /** Stop Refresh all: nothing more starts, reads on their way are dropped (and
   * aborted unless a view's own Refresh waits for the same read). */
  function stopRefresh(reason = "Stopped.") {
    const run = refreshControl.current;
    if (!run) return;
    refreshControl.current = null;
    run.controller.abort();
    setRefresh((r) => (r && r.id === run.id ? { ...r, reason } : r));
  }
  const refreshRef = useRef({ refreshAll, stopRefresh });
  refreshRef.current = { refreshAll, stopRefresh };
  // Refresh all belongs to the Server and Workload Refresh menus; Tuning and
  // Database diagram have none.
  const tuningRef = useRef(singlePlace);
  tuningRef.current = singlePlace;
  // Switching the connection, or leaving the workspace, stops it.
  useEffect(() => {
    if (refreshControl.current && refresh && refresh.key !== activeKey) stopRefresh("The connection in use changed.");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeKey]);
  useEffect(
    () => () => {
      refreshControl.current?.controller.abort();
      clearStatementsBehind();
    },
    [],
  );
  // ⌥⌘R (Alt+Ctrl+R elsewhere) runs Refresh all while Server is on screen;
  // Escape stops a run unless something else used it (a popover, the inspector).
  const running = refresh?.state === "running" && !!refreshControl.current;
  // The menu vanishes after the first click. A repeated click can then hit
  // empty content and blur the trigger, even after several animation frames.
  // During the same grace period that keeps that click from stopping the run,
  // repair focus after the click itself, without taking it from another control.
  useEffect(() => {
    if (!running || stopArmed) return;
    const place = placeRef.current;
    const toStop = () => {
      const active = document.activeElement;
      if ((!active || active === document.body) && Date.now() < stopArmedAt.current) {
        place?.querySelector<HTMLButtonElement>(".refresh-all-stop")?.focus({ preventScroll: true });
      }
    };
    toStop();
    place?.addEventListener("click", toStop);
    return () => place?.removeEventListener("click", toStop);
  }, [running, stopArmed]);
  useWindowStatus(`${place || "server"}:${activeKey}`, {
    connectionState: connectionLabel(connection),
    engineVersion: lastRead.key === activeKey ? lastRead.engineVersion : undefined,
    refreshedAt: lastRead.key === activeKey ? lastRead.at : undefined,
    refreshing: (running && refresh?.key === activeKey) || !!topStatements.loading || !!analysisReads.loading ||
      (activity.key === activeKey && Object.values(activity.views).some(Boolean)),
  });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!placeRef.current || placeRef.current.offsetParent === null || tuningRef.current) return;
      if (e.altKey && (e.metaKey || e.ctrlKey) && e.code === "KeyR") {
        e.preventDefault();
        void refreshRef.current.refreshAll();
        return;
      }
      if (e.key !== "Escape" || e.defaultPrevented || !refreshControl.current) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest?.("dialog, [role=dialog], input, select, textarea")) return;
      e.preventDefault();
      refreshRef.current.stopRefresh();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // The ages in the Refresh all list move on while it is open.
  useEffect(() => {
    if (!refresh) return;
    setClock(Date.now());
    const timer = window.setInterval(() => setClock(Date.now()), 15000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  // Badges from data already loaded for the connection in use (nothing is
  // read for a badge, and a report from another connection has none).
  const current = <T,>(b: Bound<T> | null) => (b && b.key === activeKey ? b.report : null);
  const innodbNow = current(innodb);
  const errorlogNow = current(errorlog);
  const sessionsNow = current(sessions);
  const locksNow = current(locks);
  const indexesNow = current(indexes);
  const tablesNow = current(tables);
  const configNow = current(config);
  const instrumentsNow = current(instruments);
  const extensionsNow = current(extensions);
  const topNow = current(topStatements.top);
  const badges: Partial<Record<ServerKind, Marker>> = {};
  const memoryNow = current(memory);
  if (memoryNow) {
    const tone = memoryNow.status === "not_judged" ? "unknown" : memoryNow.status;
    badges.memory = dot(tone, memoryNow.status === "not_judged" ? "Not judged" : TONE_TEXT[tone]);
  }
  if (health.report && health.key === activeKey) {
    const tone = toneOf(health.report.summary.status);
    badges.health = dot(tone, TONE_TEXT[tone]);
  }
  if (innodbNow) {
    const tone = innodbNow.available ? toneOf(innodbNow.summary?.status || innodbNow.status) : "unknown";
    badges.innodb = dot(tone, innodbNow.available ? TONE_TEXT[tone] : "not available");
  }
  if (errorlogNow) {
    const n = errorlogNow.counts_current_run.error;
    badges.errorlog = errorlogNow.available
      ? count(n, n > 0 ? "warn" : "ok", `${n} ${n === 1 ? "error" : "errors"} this run, ${n > 0 ? "Watch" : "OK"}`)
      : dot("unknown", "not available");
  }
  if (topNow) {
    const flagged = topNow.statements.filter((s) => s.flags.length).length;
    if (flagged) badges.top = count(flagged, "warn", `${flagged} flagged`);
  }
  if (sessionsNow && sessionsNow.summary.active > 0) {
    const n = sessionsNow.summary.active;
    const tone = toneOf(sessionsNow.summary.status);
    badges.sessions =
      tone === "problem" || tone === "watch"
        ? count(n, tone === "problem" ? "danger" : "warn", `${n} active, ${TONE_TEXT[tone]}`)
        : count(n, "neutral", `${n} active`);
  }
  if (locksNow) {
    const blocked = locksNow.summary.blocked_sessions + (locksNow.ddl_waits?.length || 0);
    badges.locks = blocked
      ? count(blocked, "danger", `${blocked} blocked`)
      : dot("ok", "nothing waiting");
  }
  if (indexesNow) {
    const n = indexesNow.summary.unused_candidates + indexesNow.summary.redundant;
    badges.indexes = n ? count(n, "warn", `${n} to review`) : dot("ok", "nothing to review");
  }
  if (tablesNow) {
    const tone = toneOf(tablesNow.summary.status);
    badges.tables = dot(tone, TONE_TEXT[tone]);
  }
  if (configNow) {
    const tone = toneOf(configNow.summary.status);
    badges.config = dot(tone, TONE_TEXT[tone]);
  }
  if (instrumentsNow) {
    const off = !instrumentsNow.status.enabled;
    const missing = instrumentsNow.features.filter((f) => f.status === "off").length;
    badges.instruments = off
      ? dot("off", "Performance Schema off")
      : missing
        ? dot("watch", `${missing} views missing instruments`)
        : dot("ok", "ready");
  }
  if (extensionsNow) {
    const { installed, failing, deprecated_protocol, unsupported_protocol, pending } = extensionsNow.summary;
    badges.extensions = failing || unsupported_protocol ? dot("problem", "Updates or protocols need attention")
      : deprecated_protocol || pending ? dot("watch", "Updates pending or deprecated protocols")
      : installed === null ? dot("unknown", "Inventory not collected")
      : count(installed, "neutral", `${installed} installed`);
  }
  // Maintenance: jobs of the connection in use (plus running jobs of any
  // member of the active group, so switching Server: never hides a running
  // dump, restore or clone). Restored members (S14) count too: the resolver
  // is the same same-group rule the restore used, so a member that left its
  // group after the restore falls back to the out-of-scope note. Nothing is
  // polled or read for a badge.
  const jobInScope = useCallback(
    (key: string) => {
      if (endpointKey(key) === endpointKey(activeKey)) return true;
      const pid = keyProfileId(key);
      return !!pid && !!lifecycleMemberConnection(pid);
    },
    [activeKey, lifecycleMemberConnection],
  );
  const maintenanceJobsNow = maintenance.jobs.filter(
    (b) => b.key === activeKey || (jobActive(b.report) && jobInScope(b.key)),
  );
  const maintenanceActive = maintenanceJobsNow.filter((b) => jobActive(b.report));
  const maintenanceFailed = maintenanceJobsNow.filter(
    (b) =>
      b.key === activeKey &&
      !jobActive(b.report) &&
      (b.report.state === "failed" || b.report.state === "refused" || b.report.result?.status === "verification_failed"),
  );
  if (maintenanceActive.length)
    badges.maintenance = count(maintenanceActive.length, "warn", `${maintenanceActive.length} running`);
  else if (maintenanceFailed.length)
    badges.maintenance = count(maintenanceFailed.length, "danger", `${maintenanceFailed.length} failed`);
  const accountsNow = current(accounts);
  if (accountsNow) badges.accounts = count(accountsNow.accounts.length, "neutral", `${accountsNow.accounts.length} accounts read${accountsNow.complete ? "" : " (partial list)"}`);
  const serviceNow = current(service);
  if (serviceNow) {
    const marker = serviceNavMarker(serviceNow);
    badges.service = dot(marker.tone, marker.text);
  }
  // Refresh all on this connection: a spinner while a view waits or reads, and
  // a mark on a view it could not refresh (its report is the previous one).
  const refreshHere = refresh && refresh.key === activeKey ? refresh : null;
  const refreshOf = (view: ServerKind) => refreshHere?.views.find((v) => v.view === view);
  /** A replaced read whose answer the view shows anyway (a joined read) did refresh it. */
  const outcome = (v: RefreshItem): RefreshState =>
    v.state === "replaced" && v.result !== undefined && reportOf(v.view) === v.result ? "ok" : v.state;
  /** The view still shows the report it had when Refresh all could not refresh it
   * (a newer report from its own Refresh clears the mark; the run's list keeps the outcome). */
  const staleNow = (v: RefreshItem | undefined) =>
    !!v && (v.state === "failed" || v.state === "stopped" || outcome(v) === "replaced") && reportOf(v.view) === v.report;
  const marked = (view: ServerKind): Pick<SourceItem, "badge" | "badgeText"> | undefined => {
    const item = refreshOf(view);
    const own = badges[view];
    if (!item) return own;
    if (item.state === "queued" || item.state === "loading")
      return { badge: <span className="spinner source-refreshing" aria-hidden="true" />, badgeText: "refreshing" };
    if (item && staleNow(item)) {
      const why = item.state === "failed" ? `not refreshed: ${item.error}` : "not refreshed";
      const state = item.state === "failed" ? "failed" : "stopped";
      return {
        badge: (
          <>
            {own?.badge}
            <span className="source-stale" title={why} data-refresh={state}>
              <Icon name="warning" size={12} />
            </span>
          </>
        ),
        badgeText: [own?.badgeText, why].filter(Boolean).join(", "),
      };
    }
    return own;
  };
  const activeViews = place === "workload" ? WORKLOAD_VIEWS : villagesql
    ? SERVER_VIEWS.flatMap((view) => view.id === "instruments" ? [view, EXTENSIONS_VIEW] : [view]) : SERVER_VIEWS;
  const activeGroups = place === "workload" ? WORKLOAD_GROUPS : SERVER_GROUPS;
  const groups = activeGroups.map((label) => ({
    label,
    items: activeViews.filter((v) => v.group === label).map((v) => {
      const { badge, badgeText } = marked(v.id) || {};
      return { id: v.id, label: v.label, icon: v.icon, badge, badgeText };
    }),
  }));
  // Counting does not allocate request closures or inspect in-flight reads on
  // every render; build the actual tasks only when Refresh all starts.
  // Service reads over SSH only on view open or its own Refresh, never in Refresh all.
  const refreshableCount = ALL_SERVER_VIEWS.length - 3 - (villagesql ? 0 : 1) + EXTRA_REFRESH_SECTIONS.length +
    (hostRefreshes(activeKey) ? 1 : 0) +
    (refreshDiagramDatabase(diagram, diagramDatabase, activeKey) ? 1 : 0);
  const refreshDone = refreshHere ? refreshHere.views.filter((v) => outcome(v) === "ok").length : 0;
  const refreshFailed = refreshHere ? refreshHere.views.filter((v) => v.state === "failed") : [];
  // While it runs: how far it got and the views being read now (a slow view is
  // named, not hidden behind a count); then what it refreshed and what failed.
  const refreshReading = refreshHere && running ? refreshHere.views.filter((v) => v.state === "loading").map((v) => v.label) : [];
  const refreshText = !refreshHere
    ? ""
    : running
      ? `Refreshing ${Math.min(refreshDone + 1, refreshHere.views.length)} of ${refreshHere.views.length}` +
        (refreshReading.length
          ? ` · ${refreshReading.slice(0, 3).join(", ")}${refreshReading.length > 3 ? ` and ${refreshReading.length - 3} more` : ""}`
          : "") + "…"
      : `${refreshDone} of ${refreshHere.views.length} ${refreshHere.views.length === 1 ? "view" : "views"} refreshed` +
        (refreshFailed.length ? `; ${refreshFailed.map((v) => v.label).join(", ")} failed` : "") +
        (refreshHere.state === "stopped" && refreshDone + refreshFailed.length < refreshHere.views.length ? "; stopped" : "");
  // Announced once at the start and once at the end, never per view.
  const refreshAnnounce = !refreshHere ? "" : running
    ? `Refreshing ${refreshHere.views.length} ${refreshHere.views.length === 1 ? "view" : "views"} on ${refreshHere.label}…`
    : refreshText + ".";
  const refreshSeconds = useElapsed(running && refreshHere ? Date.parse(refreshHere.started) : null);
  const viewFailure = staleNow(refreshOf(kind)) ? refreshOf(kind) : undefined;
  const listLabel = place === "workload" ? "Workload views" : "Server views";
  const others = othersMarker(activeViews.filter((v) => v.id !== kind).map((v) => badges[v.id]?.tone));
  /** The floating list of views, opened from the view's title (ViewLayout
   * draws it through ViewSwitcherContext, for the view on screen only). */
  const switcherFor = (view: ServerKind): ViewSwitcherShared | null => floating ? {
    label: listLabel,
    open: floatingNavOpen,
    setOpen: setFloatingMenuOpen,
    active: view === kind,
    others,
    takeFocus: takeSwitcherFocus,
    list: (
      <>
        <div className="server-floating-header">
          <span>{listLabel}{others ? ` · ${others.text}` : ""}</span>
          <button
            type="button"
            className="icon-button"
            title="Dock the list of views"
            aria-label="Dock the list of views"
            onClick={() => {
              dockFocus.current = true;
              setFloatingMenuOpen(false);
              toggleNavCollapsed();
            }}
          >
            <Icon name="browser" size={13} />
          </button>
        </div>
        <SourceList
          label={listLabel}
          groups={groups}
          current={kind}
          onSelect={(id) => {
            if (id !== kind) switcherFocus.current = true;
            setFloatingMenuOpen(false);
            choose(id as ServerKind);
          }}
          idPrefix="server-nav-"
          selectOnFocus={false}
        />
      </>
    ),
  } : null;

  // Performance Schema on or off, from any report already loaded for this connection.
  const known = [instrumentsNow, current(memory), current(waits), current(io), indexesNow, configNow, sessionsNow, innodbNow, errorlogNow].find(
    (r): r is NonNullable<typeof r> => !!r && typeof r.performance_schema === "boolean",
  );
  const performanceSchema = instrumentsNow ? instrumentsNow.status.enabled : known ? known.performance_schema : null;
  // Tuning and Database diagram have no list of views to go back to.
  const onBack = compact && !singlePlace ? back : undefined;
  const refreshAnalysis = refreshHere?.views.find(v => v.view === "report");
  const analysisPhase = !!running && refreshAnalysis?.state === "loading";
  const common = { connection, disabled: disabled || !!analysisPhase, onBack };
  // A persistent status area: an active skip loop or a running maintenance
  // job stays reachable from any view, so Stop and Cancel are never lost
  // while the work runs. Loops listed here belong to the connection in use
  // (on a Group connection, to the member the Replication place runs on,
  // whichever member the Server: control shows); stopping one is
  // cancellation of an authorized action, so it stays enabled during
  // capture, policy loading and on a read-only connection.
  const latestResolveMember = useRef(resolveMemberConnection);
  latestResolveMember.current = resolveMemberConnection;
  const latestLifecycleMember = useRef(lifecycleMemberConnection);
  latestLifecycleMember.current = lifecycleMemberConnection;
  const latestProfiles = useRef(profiles);
  latestProfiles.current = profiles;
  const latestProfilesStatus = useRef({ loaded: profilesLoaded, failed: profilesFailed });
  latestProfilesStatus.current = { loaded: profilesLoaded, failed: profilesFailed };
  const seenJobProfileGroups = useRef(new Set<string>());
  for (const p of profiles) {
    if ((p.group || "").trim()) seenJobProfileGroups.current.add(p.id);
  }
  // S14 restore: list the job registry of every saved job member that is a
  // same-group member again (registry read only, no database login, no new
  // connection). An outside member keeps its id saved and is named in the
  // note; it is dropped only when its saved connection was deleted. The spec
  // is JSON: a saved id may itself contain a comma.
  const restoredJobSpec = useMemo(
    () => (restoredJobs.pending.length ? JSON.stringify([...restoredJobs.pending].sort()) : ""),
    [restoredJobs],
  );
  useEffect(() => {
    if (!restoredJobSpec) return;
    if (profilesFailed) {
      // While the saved-connections list fails, nothing is read or dropped:
      // the pending ids move to the note as "group unknown" and stay saved.
      setRestoredJobs((prev) => {
        const seen = new Set(prev.outside.map((o) => o.id));
        const marked = prev.pending
          .filter((id) => !seen.has(id))
          .map((id) => ({ id, name: id, group: "", hadGroup: false, listFailed: true }));
        if (!marked.length) return prev;
        const markedIds = new Set(marked.map((m) => m.id));
        return {
          ...prev,
          pending: prev.pending.filter((id) => seen.has(id)),
          outside: [...prev.outside, ...marked],
          failed: prev.failed.filter((f) => !markedIds.has(f.id)),
        };
      });
      return;
    }
    // The first read has not finished (and has not failed): wait for it.
    if (!profilesLoaded) return;
    const ids = JSON.parse(restoredJobSpec) as string[];
    const controller = new AbortController();
    async function run() {
      const resolve = latestLifecycleMember.current;
      const known = latestProfiles.current;
      const reads: { id: string; c: Connection }[] = [];
      const outside: { id: string; name: string; group: string; hadGroup: boolean; listFailed: boolean }[] = [];
      const dropped: string[] = [];
      for (const id of ids) {
        const c = resolve ? resolve(id) : null;
        if (c) { reads.push({ id, c }); continue; }
        const p = known.find((x) => x.id === id);
        // Deleted saved connection: drop the id. Leaving a group does not
        // stop a running job on the backend, so it stays named.
        if (!p) { dropped.push(id); continue; }
        const group = (p.group || "").trim();
        outside.push({ id, name: p.name || id, group, hadGroup: !!group || seenJobProfileGroups.current.has(id), listFailed: false });
      }
      const doneIds: string[] = [];
      const failed: { id: string; name: string }[] = [];
      if (reads.length) {
        const answers = await Promise.allSettled(
          reads.map(async (r) => ({ ...r, answer: await listLifecycleJobs(r.c, controller.signal) })),
        );
        if (controller.signal.aborted) return;
        for (let i = 0; i < answers.length; i++) {
          const a = answers[i], r = reads[i];
          // A stale group claim can be denied before the profiles list catches
          // up. Keep that member saved, just like a failed registry read.
          if (a.status === "fulfilled" && !a.value.answer.scope_denied) {
            doneIds.push(r.id);
            if (a.value.answer.jobs.length) {
              setMaintenance((m) => adoptJobs(m, connectionKey(r.c), connectionLabel(r.c), a.value.answer.jobs));
            }
          } else {
            failed.push({ id: r.id, name: known.find((x) => x.id === r.id)?.name || r.id });
          }
        }
      }
      setRestoredJobs((prev) => ({
        pending: prev.pending.filter((id) => !ids.includes(id)),
        outside: [...prev.outside.filter((o) => !doneIds.includes(o.id) && !dropped.includes(o.id) && !outside.some((n) => n.id === o.id)), ...outside],
        // A member that moved outside since its read failed leaves the retry
        // list too: it is named in the outside note, not retried forever.
        failed: [...prev.failed.filter((f) => !doneIds.includes(f.id) && !dropped.includes(f.id) && !failed.some((n) => n.id === f.id) && !outside.some((n) => n.id === f.id)), ...failed],
      }));
    }
    void run();
    return () => controller.abort();
  }, [restoredJobSpec, profiles, profilesLoaded, profilesFailed, activeKey, groupScopeKey]);
  // Failed registry reads retry every JOB_POLL_MS through the same resolver;
  // a read that succeeds drops the member from the failed list.
  useEffect(() => {
    const failIds = restoredJobs.failed.map((f) => f.id);
    if (!failIds.length || !profilesLoaded || profilesFailed) return;
    const timer = window.setTimeout(() => {
      setRestoredJobs((prev) => {
        const add = failIds.filter((id) => !prev.pending.includes(id));
        return add.length ? { ...prev, pending: [...prev.pending, ...add] } : prev;
      });
    }, JOB_POLL_MS);
    return () => window.clearTimeout(timer);
  }, [restoredJobs, profilesLoaded, profilesFailed]);
  // Outside members that became resolvable again (a connection or group
  // switch into their scope, or a rejoined group) queue for a fresh registry
  // read; a deleted saved connection drops out of the note and the saved ids.
  // A different job on the same saved id does not prove the registry was
  // listed: only a successful listing clears an unresolved restore.
  // Entries that stay outside follow the saved connection's current name and
  // group, and say "group unknown" while the list cannot be read.
  const outsideJobIds = JSON.stringify(restoredJobs.outside.map((o) => o.id).sort());
  useEffect(() => {
    if ((!profilesLoaded && !profilesFailed) || !restoredJobsRef.current.outside.length) return;
    const resolve = latestLifecycleMember.current;
    setRestoredJobs((prev) => {
      let changed = false;
      const keep: typeof prev.outside = [];
      const requeue: string[] = [];
      for (const o of prev.outside) {
        if (profilesFailed) {
          if (!o.listFailed) { changed = true; keep.push({ ...o, listFailed: true }); }
          else keep.push(o);
          continue;
        }
        const p = latestProfiles.current.find((x) => x.id === o.id);
        if (!p) { changed = true; continue; }
        if (resolve && resolve(o.id)) { changed = true; requeue.push(o.id); continue; }
        const group = (p.group || "").trim();
        const fresh = { id: o.id, name: p.name || o.id, group, hadGroup: !!group || seenJobProfileGroups.current.has(o.id), listFailed: false };
        if (o.listFailed || o.name !== fresh.name || o.group !== fresh.group || o.hadGroup !== fresh.hadGroup) {
          changed = true;
          keep.push(fresh);
        } else keep.push(o);
      }
      if (!changed) return prev;
      return { ...prev, outside: keep, pending: [...prev.pending, ...requeue.filter((id) => !prev.pending.includes(id))] };
    });
  }, [profiles, profilesLoaded, profilesFailed, resolveMemberConnection, activeKey, groupScopeKey, outsideJobIds]);
  function resolveBoundConnection(boundKey: string, action: "Stop" | "Cancel"): { connection: Connection | null; reason: string } {
    const wanted = endpointKey(boundKey);
    const pid = keyProfileId(boundKey);
    // Lifecycle requests may follow the saved owner across endpoint edits.
    // The backend verifies that owner against the store. Skip-loop Stop keeps
    // its strict endpoint match because it has a different ownership contract.
    const lifecycleOwner = (c: Connection) => action === "Cancel" && !!pid && c.profile_id === pid;
    const active = latestConnection.current;
    const activeConsent = action === "Stop" || !active.group_name || (!!pid && !!latestLifecycleMember.current(pid));
    if (activeConsent && (endpointKey(connectionKey(active)) === wanted || lifecycleOwner(active))) {
      return { connection: latestConnection.current, reason: "" };
    }
    if (action === "Stop" && endpointKey(connectionKey(latestPlaceConnections.current.replication)) === wanted) {
      return { connection: latestPlaceConnections.current.replication, reason: "" };
    }
    const kindWord = action === "Stop" ? "skip loop" : "job";
    if (!pid) {
      return {
        connection: null,
        reason: `Could not send ${action}: the active connection changed since this ${kindWord} started.`,
      };
    }
    const rebuilt = action === "Cancel" ? latestLifecycleMember.current(pid) : latestResolveMember.current?.(pid);
    if (rebuilt) {
      if (endpointKey(connectionKey(rebuilt)) === wanted || lifecycleOwner(rebuilt)) {
        return { connection: rebuilt, reason: "" };
      }
      return {
        connection: null,
        reason: `Could not send ${action}: this saved connection's address, user, TLS or SSH settings changed since the ${kindWord} started.`,
      };
    }
    if (latestProfilesStatus.current.failed) {
      return {
        connection: null,
        reason: `Could not send ${action}: the saved connections list could not be read.`,
      };
    }
    if (!latestProfilesStatus.current.loaded) {
      return {
        connection: null,
        reason: `Could not send ${action}: the saved connections list has not loaded yet.`,
      };
    }
    const known = latestProfiles.current.find((p) => p.id === pid);
    return {
      connection: null,
      reason: known
        ? `Could not send ${action}: ${known.name || pid} is no longer in the active topology.`
        : `Could not send ${action}: this saved connection was deleted.`,
    };
  }
  const latestResolveBound = useRef(resolveBoundConnection);
  latestResolveBound.current = resolveBoundConnection;
  const [loopStopping, setLoopStopping] = useState<{ key: string; id: string } | null>(null);
  const [loopStopErrors, setLoopStopErrors] = useState<Record<string, string>>({});
  const loopStoppingRef = useRef(new Set<string>());
  async function stopLoopNow(bound: Bound<SkipLoop[]>, loop: SkipLoop) {
    const id = loop.job_id;
    const stopKey = id ? `${bound.key}:${id}` : "";
    if (!id || loopStoppingRef.current.has(stopKey)) return;
    // Stop goes only to a connection whose endpointKey matches the loop's
    // bound endpoint (the backend's dbops.identity_endpoint rule); otherwise
    // show why nothing was sent on the banner.
    const { connection: c, reason } = resolveBoundConnection(bound.key, "Stop");
    if (!c) {
      setLoopStopErrors((prev) => ({ ...prev, [stopKey]: reason }));
      return;
    }
    setLoopStopErrors((prev) => {
      if (!(stopKey in prev)) return prev;
      const next = { ...prev };
      delete next[stopKey];
      return next;
    });
    loopStoppingRef.current.add(stopKey);
    setLoopStopping({ key: bound.key, id });
    try {
      await stopSkipLoop(c, id);
      const answer = await readSkipLoops(c);
      setReplicationLoops({ key: connectionKey(c), label: connectionLabel(c), report: answer.loops });
    } catch {
      // The view shows loop status errors; the persistent banner stays quiet.
    } finally {
      loopStoppingRef.current.delete(stopKey);
      setLoopStopping((pending) => (pending?.key === bound.key && pending.id === id ? null : pending));
    }
  }
  const [jobCancelling, setJobCancelling] = useState("");
  const [jobCancelErrors, setJobCancelErrors] = useState<Record<string, string>>({});
  function clearJobCancelError(id: string) {
    setJobCancelErrors((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
  }
  const jobCancellingRef = useRef(new Set<string>());
  async function cancelJobNow(bound: Bound<LifecycleJob>) {
    const id = bound.report.id;
    // Job ids survive owner-key rebinding by the status poller. Keep pending
    // state and failures with the job so a successful status cannot hide them.
    const cancelKey = id || "";
    if (!id || jobCancellingRef.current.has(cancelKey)) return;
    const { connection: c, reason } = resolveBoundConnection(bound.key, "Cancel");
    if (!c) {
      setJobCancelErrors((prev) => ({ ...prev, [cancelKey]: reason }));
      return;
    }
    setJobCancelErrors((prev) => {
      if (!(cancelKey in prev)) return prev;
      const next = { ...prev };
      delete next[cancelKey];
      return next;
    });
    jobCancellingRef.current.add(cancelKey);
    setJobCancelling(cancelKey);
    try {
      const job = await cancelLifecycleJob(c, id);
      const nextKey = connectionKey(c);
      const nextLabel = connectionLabel(c);
      setMaintenance((m) => ({
        ...m,
        jobs: m.jobs.map((b) => (b.report.id === id ? { key: nextKey, label: lifecycleJobLabel(job, nextKey, nextLabel), report: job } : b)),
      }));
    } catch (e) {
      const failure = writeFailure(e, { audited: true });
      setJobCancelErrors((prev) => ({ ...prev, [cancelKey]: `${failure.phase === "unknown" ? "Outcome unknown. " : ""}${failure.message}` }));
    } finally {
      jobCancellingRef.current.delete(cancelKey);
      setJobCancelling((pending) => (pending === cancelKey ? "" : pending));
    }
  }
  const MAINTENANCE_JOB_LABEL: Record<string, string> = { dump: "Dump", restore: "Restore", clone: "Clone" };
  const jobsHere = maintenanceJobsNow.filter((b) => jobActive(b.report));
  // Running maintenance jobs whose member left the active group (or is outside
  // scope): named in a status note, dropped only when the saved connection was
  // deleted, never polled or cancelled from the note.
  const outOfScopeJobsNote = useMemo(() => {
    const profilesKnown = profilesLoaded && !profilesFailed;
    const inScope = new Set(jobsHere.map((b) => `${b.key}:${b.report.id || ""}`));
    const items: { id: string; op: string; name: string; group: string; hadGroup: boolean; listFailed: boolean }[] = [];
    const seen = new Set<string>();
    for (const b of maintenance.jobs) {
      if (!jobActive(b.report)) continue;
      if (inScope.has(`${b.key}:${b.report.id || ""}`) || endpointKey(b.key) === endpointKey(activeKey)) continue;
      const pid = keyProfileId(b.key);
      const p = pid ? profiles.find((item) => item.id === pid) : undefined;
      if (pid && profilesKnown && !p) continue;
      const dedupeKey = b.report.id ? `${endpointKey(b.key)}:${b.report.id}` : `${endpointKey(b.key)}:${b.report.operation}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const listFailed = !!pid && !!profilesFailed;
      items.push({
        id: pid,
        op: (MAINTENANCE_JOB_LABEL[b.report.operation] || b.report.operation).toLowerCase(),
        name: p?.name || b.label || pid,
        group: listFailed ? "" : (p ? (p.group || "").trim() : ""),
        hadGroup: !!keyGroupName(b.key) || (!!pid && seenJobProfileGroups.current.has(pid)),
        listFailed,
      });
    }
    if (!items.length) return "";
    if (items.length === 1) {
      const j = items[0];
      if (j.listFailed) {
        return `A ${j.op} was running on ${j.name}, and the saved connections list could not be read to check its topology. Open ${j.name} or retry loading saved connections to check or cancel it.`;
      }
      if (!j.group) {
        return j.hadGroup
          ? `A ${j.op} was running on ${j.name}, which is no longer in a topology. Open ${j.name} to check or cancel it.`
          : `A ${j.op} was running on ${j.name}, which is not in a topology. ${j.id ? `Open ${j.name}` : `Switch back to ${j.name}`} to check or cancel it.`;
      }
      return `A ${j.op} was running on ${j.name} (topology ${j.group}), which is outside the active connection's topology. Switch to that connection or open its topology to check or cancel it.`;
    }
    const labels = items.map((j) => `${j.op} on ${j.name}${j.group ? ` (topology ${j.group})` : ""}`);
    if (items.every((j) => j.listFailed)) {
      return `Maintenance jobs were running (${labels.join(", ")}), and the saved connections list could not be read to check their topology. Open those connections or retry loading saved connections to check or cancel them.`;
    }
    if (items.every((j) => !j.group && !j.listFailed && j.hadGroup)) {
      return `Maintenance jobs were running (${labels.join(", ")}), which are no longer in a topology. Open those connections to check or cancel them.`;
    }
    if (items.every((j) => !j.group && !j.listFailed && !j.hadGroup)) {
      return `Maintenance jobs were running (${labels.join(", ")}), which are not in a topology. Open those connections to check or cancel them.`;
    }
    return `Maintenance jobs were running (${labels.join(", ")}), which are outside the active connection's topology. Switch to those connections or open their topology to check or cancel them.`;
  }, [maintenance.jobs, jobsHere, activeKey, profiles, profilesLoaded, profilesFailed]);
  // Restored job members (S14) that could not be listed after reload: outside
  // the active connection's group gets the same wording as a member whose
  // running job left the group in-window (the operation is not known until
  // the member is listed again); a failed registry read is "Status not
  // refreshed" and retries. Dropped only when the saved connection was deleted.
  const restoredJobsNote = useMemo(() => {
    const items = restoredJobs.outside;
    const failedItems = restoredJobs.failed;
    const parts: string[] = [];
    if (items.length) {
      const one = items.length === 1;
      const lead = one ? "A maintenance job was running on " : "Maintenance jobs were running on ";
      const verb = one ? "is" : "are", obj = one ? "it" : "them", poss = one ? "its" : "their";
      const openText = one ? `Open ${items[0].name}` : "Open those connections";
      const tail = `to check or cancel ${obj}.`;
      if (items.every((o) => o.listFailed)) {
        parts.push(`${lead}${items.map((o) => o.name).join(", ")}, and the saved connections list could not be read to check ${poss} topology. ${openText} or retry loading saved connections ${tail}`);
      } else if (items.every((o) => !o.group && !o.listFailed && o.hadGroup)) {
        parts.push(`${lead}${items.map((o) => o.name).join(", ")}, which ${verb} no longer in a topology. ${openText} ${tail}`);
      } else if (items.every((o) => !o.group && !o.listFailed && !o.hadGroup)) {
        parts.push(`${lead}${items.map((o) => o.name).join(", ")}, which ${verb} not in a topology. ${openText} ${tail}`);
      } else {
        const names = one
          ? items[0].name + (items[0].group ? ` (topology ${items[0].group})` : "")
          : items.map((o) => `${o.name} (${o.listFailed ? "topology unknown" : o.group ? `topology ${o.group}` : "not in a topology"})`).join(", ");
        parts.push(`${lead}${names}, which ${verb} outside the active connection's topology. Switch to ${one ? "that connection" : "those connections"} or open ${poss} topology ${tail}`);
      }
    }
    if (failedItems.length) {
      const one = failedItems.length === 1;
      parts.push(`Status not refreshed for ${failedItems.map((f) => f.name).join(", ")}: ${one ? "a maintenance job was" : "maintenance jobs were"} running before reload, and myflames is checking again.`);
    }
    return parts.join(" ");
  }, [restoredJobs]);
  // MaintenanceView polls the member on screen once mounted. Until then,
  // Server also follows that member's restored jobs: registry reads only.
  const maintenanceMounted = keptViews.includes("maintenance");
  const otherActiveJobs = useMemo(
    () => jobsHere
      .filter((b) => (!maintenanceMounted || endpointKey(b.key) !== endpointKey(activeKey)) && !!b.report.id)
      .map((b) => `${b.key}\u0000${b.report.id}`)
      .sort()
      .join("\n"),
    [jobsHere, activeKey, maintenanceMounted],
  );
  const [staleJobKeys, setStaleJobKeys] = useState<string[]>([]);
  useEffect(() => {
    if (!otherActiveJobs) {
      setStaleJobKeys((prev) => (prev.length ? [] : prev));
      return;
    }
    const entries = otherActiveJobs.split("\n").map((line) => {
      const sep = line.indexOf("\u0000");
      return { boundKey: line.slice(0, sep), id: line.slice(sep + 1) };
    });
    const controller = new AbortController();
    let timer: number | undefined;
    const updateStale = (staleSet: Set<string>) => {
      const next = [...staleSet].sort();
      setStaleJobKeys((prev) =>
        prev.length === next.length && prev.every((v, i) => v === next[i]) ? prev : next,
      );
    };
    async function poll() {
      const resolved = entries.map((e) => ({
        ...e,
        cancelKey: `${e.boundKey}:${e.id}`,
        c: latestResolveBound.current(e.boundKey, "Cancel").connection,
      }));
      const targets = resolved.filter((e): e is { boundKey: string; id: string; cancelKey: string; c: Connection } => !!e.c);
      const stale = new Set(resolved.filter((e) => !e.c).map((e) => e.cancelKey));
      if (targets.length) {
        const answers = await Promise.allSettled(
          targets.map(async (t) => ({ ...t, job: await readLifecycleJob(t.c, t.id, controller.signal) })),
        );
        if (controller.signal.aborted) return;
        const updates: { boundKey: string; nextKey: string; nextLabel: string; job: LifecycleJob }[] = [];
        for (let i = 0; i < answers.length; i++) {
          const answer = answers[i];
          if (answer.status === "fulfilled") {
            updates.push({
              boundKey: answer.value.boundKey,
              nextKey: connectionKey(answer.value.c),
              nextLabel: connectionLabel(answer.value.c),
              job: answer.value.job,
            });
          } else {
            stale.add(targets[i].cancelKey);
          }
        }
        if (updates.length) {
          setMaintenance((m) => ({
            ...m,
            jobs: m.jobs.map((b) => {
              const u = updates.find((item) => item.boundKey === b.key && item.job.id === b.report.id);
              return u ? { key: u.nextKey, label: lifecycleJobLabel(u.job, u.nextKey, u.nextLabel), report: u.job } : b;
            }),
          }));
        }
      }
      if (!controller.signal.aborted) {
        updateStale(stale);
        timer = window.setTimeout(() => { void poll(); }, JOB_POLL_MS);
      }
    }
    timer = window.setTimeout(() => { void poll(); }, JOB_POLL_MS);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [otherActiveJobs]);
  // A Group connection: every single-server view's header names the member it
  // reads (name · address · role) beside the Server: control that chooses it.
  const groupServerMember = groupServer ? groupServer.group.members.find((m) => m.profile_id === groupServer.member) || null : null;
  const viewServer = groupServer && groupServerMember ? (
    <span className="group-server" data-member={groupServer.member}>
      <GroupServerPicker group={groupServer.group} value={groupServer.member} narrow={compact} onChoose={groupServer.onChoose} />
      {!compact && groupServer.group.members.length <= 4 && <span className="view-server-name">{groupMemberLabel(groupServerMember)}</span>}
      {groupServer.note && <span className="group-server-note" role="status">{groupServer.note}</span>}
    </span>
  ) : null;
  const view = (() => {
    switch (kind) {
      case "health":
        return (
          <HealthView
            {...common}
            selection={selection("health")}
            interval={healthInterval}
            onIntervalChange={setHealthInterval}
            memory={health}
            onMemory={updateHealth}
            onOpenView={openView}
            onOpenLesson={onOpenLesson}
            performanceSchema={performanceSchema}
            settings={settings}
            onDigest={onDigest}
            onOpenTop={openTop}
            onOpenInvestigation={onOpenInvestigation}
          />
        );
      case "innodb":
        return <InnodbView {...common} selection={selection("innodb")} report={innodb} onReport={setInnodb} onOpenView={openView} />;
      case "errorlog":
        return <ErrorLogView {...common} selection={selection("errorlog")} report={errorlog} onReport={setErrorlog} />;
      case "extensions":
        return <ExtensionsView {...common} selection={selection("extensions")} report={extensions} onReport={setExtensions} />;
      case "tuning":
        return (
          <TuningView
            {...common}
            selection={selection("tuning")}
            // Bound to the connection it was read from: after a switch the Full
            // analysis and the scorecard name that server (other-connection note,
            // actions off) and never show it as this one's (tuningInputs).
            report={analysis}
            health={health}
            config={config}
            tables={tables}
            onOpenTop={openTop}
            tabRequest={tuningTab}
            runBlocked={running}
            source={analysisSource}
            reads={analysisReads}
            refreshRunning={analysisPhase}
            startedAt={analysisReads.loading && analysisStarted?.key === activeKey ? analysisStarted.at
              : analysisPhase ? refreshAnalysis.startedAt : undefined}
            wasRun={reportRun}
            settings={settings}
            onDigest={onDigest}
            onOpenLink={openLink}
            onOpenLesson={onOpenLesson}
            onRunReport={async () => {
              if (disabled || running || analysisReads.running()) return;
              const started = { key: analysisReads.currentKey(), at: Date.now() };
              setAnalysisStarted(started);
              let from: Connection | null = null;
              try {
                await analysisReads.run(
                  "report",
                  "Running the full analysis…",
                  (c, signal) => {
                    from = c;
                    return api<AnalysisReport>("live/report", { connection: c }, signal);
                  },
                  (b) => {
                    setAnalysis(b);
                    setAnalysisSource(reportSource(from || connection));
                    setReportRun(true);
                  },
                );
              } finally {
                // A previous connection's completion cannot clear a newer run.
                setAnalysisStarted(current => current === started ? null : current);
              }
            }}
            onOpenSql={onOpenSql}
            onOpenView={openView}
          />
        );
      case "top":
        return (
          <TopStatementsView
            {...common}
            selection={selection("top")}
            state={topStatements}
            order={order}
            onOrderChange={setOrder}
            schema={schema}
            onSchemaChange={setSchema}
            settings={settings}
            onDigest={onDigest}
            onOpenPlan={onOpenPlan}
            onOpenSql={onOpenSql}
          />
        );
      case "sessions":
        return (
          <SessionsView
            {...common}
            selection={selection("sessions")}
            report={sessions}
            onReport={setSessions}
            scope={sessionsScope}
            onScopeChange={setSessionsScope}
            minSeconds={minSeconds}
            onMinSecondsChange={setMinSeconds}
            onShowPlan={explainConnection}
            onOpenView={openView}
            onOpenSql={onOpenSql}
          />
        );
      case "memory":
        return <MemoryView {...common}
          selection={selection("memory")} interval={memoryInterval} onIntervalChange={setMemoryInterval}
          report={memory} onReport={setMemory} />;
      case "waits":
        return (
          <WaitsView
            {...common}
            selection={selection("waits")}
            interval={waitsInterval}
            onIntervalChange={setWaitsInterval}
            report={waits}
            onReport={setWaits}
            onOpenView={openView}
          />
        );
      case "io":
        return (
          <IoView
            {...common}
            selection={selection("io")}
            interval={ioInterval}
            onIntervalChange={setIoInterval}
            schema={schema}
            onSchemaChange={setSchema}
            report={io}
            onReport={setIo}
            onOpenIndexes={(name, from) => openView("indexes", name, from)}
            onOpenTop={(name, from) => openView("top", name, from)}
          />
        );
      case "host":
        return (
          <HostView
            {...common}
            selection={selection("host")}
            interval={hostInterval}
            onIntervalChange={setHostInterval}
            report={host}
            onReport={acceptHost}
            onOpenRemoteSetup={onOpenRemoteSetup}
            onOpenView={openView}
          />
        );
      case "locks":
        return (
          <LocksView
            {...common}
            selection={selection("locks")}
            report={locks}
            onReport={setLocks}
            onShowPlan={explainConnection}
          />
        );
      case "indexes":
        return (
          <IndexesView
            {...common}
            selection={selection("indexes")}
            schemas={indexesSchemas}
            onSchemasChange={setIndexesSchemas}
            report={indexes}
            onReport={setIndexes}
            loadRequest={indexesRequest}
            onLoadRequestDone={() => setIndexesRequest(0)}
            focus={indexesFocus}
            onFocusChange={setIndexesFocus}
            onOpenTables={(name, table, from) => openTable("tables", name, table, from)}
            settings={settings}
            onDigest={onDigest}
            onOpenTop={openTop}
            onOpenSql={onOpenSql}
          />
        );
      case "diagram":
        return <SchemaDiagramView {...common} selection={selection("diagram")} document={diagram} onDocument={setDiagram} selectedDatabase={diagramDatabase} onDatabaseChange={chooseDiagramDatabase} />;
      // Operations views mount once and stay mounted, hidden, in
      // .server-keep below: an open preflight or a running job survives
      // switching views and keeps its polls and control paths. Replication
      // is its own place (choose() routes there).
      case "replication":
      case "cluster":
      case "recordings":
      case "maintenance":
      case "service":
      case "tables":
      case "instruments":
      case "accounts":
      case "config":
        return null;
    }
  })();

  return (
    <InstrumentsLinkContext.Provider value={openInstruments}>
      <ViewServerContext.Provider value={viewServer}>
      <InspectorContext.Provider value={inspector}>
        <ColumnStoreContext.Provider value={columnStore}>
        <RefreshAllContext.Provider value={singlePlace ? null : {
          label: connectionLabel(connection), count: refreshableCount,
          disabled, running, run: () => { void refreshAll(); },
        }}>
        <ViewActivityContext.Provider value={reportActivity}>
        <ViewBackLabelContext.Provider value={place === "workload" ? "Workload" : "Server"}>
        <section
          className={`server-place${tuningPlace ? " is-tuning-place is-single-place" : diagramPlace ? " is-diagram-place is-single-place" : navCollapsed && !compact ? " is-nav-collapsed" : ""}`}
          aria-labelledby={tuningPlace ? "tuning-place-title" : diagramPlace ? "diagram-place-title" : "server-title"}
          data-place-view={tuningPlace ? "tuning" : diagramPlace ? "diagram" : undefined}
          ref={placeRef}
        >
          {singlePlace ? (
            // The top bar names the place; its view toolbar is the header.
            <h1 id={tuningPlace ? "tuning-place-title" : "diagram-place-title"} className="visually-hidden">{tuningPlace ? "Tuning" : "Database diagram"}</h1>
          ) : (
          <div className={`place-toolbar has-refresh-all${compact ? " is-compact" : ""}`}>
            <div className="place-title">
              <h1 id="server-title">{place === "workload" ? "Workload" : "Server"}</h1>
              <InfoPopover label={place === "workload" ? "About Workload" : "About Server"}>
                {place === "workload" ? (
                  <>
                    <p>
                      Live views of the connection in use for query workload and resource consumption:
                      Top statements, Processlist, Waits, and I/O. Each view reads when you open it;
                      Refresh reads again or retries a failed read. Its numbers stay in memory until you close the workspace.
                    </p>
                    <p>
                      They only read, except Kill in Processlist (with explicit confirmation).
                    </p>
                    <p>
                      Refresh options offers Refresh every view on this connection ({shortcut("R", true)}): Server and Workload sections, Replication and Cluster, including unopened views, three at a time. Full analysis runs in a separate phase. Database diagram is read once a database is chosen; imported diagrams stay unchanged. Maintenance refreshes tool detection only.
                    </p>
                  </>
                ) : (
                  <>
                    <p>
                      Live views of the connection in use, grouped by job. Each view reads when you open it;
                      Refresh reads again or retries a failed read. Tables and Indexes still ask before reading a large schema.
                      Numbers stay in memory until you close the workspace.
                    </p>
                    <p>
                      They only read. myflames changes the server only when you choose an action and confirm it: Kill in
                      Locks, Change in Parameters, a skip in Replication, or a dump, restore or clone in
                      Maintenance, or changes in Users and roles (your account needs the privilege).
                    </p>
                    <p>Refresh options offers Refresh every view on this connection ({shortcut("R", true)}): Server and Workload sections, Replication and Cluster, including unopened views, three at a time. Full analysis runs in a separate phase. Database diagram is read once a database is chosen; imported diagrams stay unchanged. Maintenance refreshes tool detection only.</p>
                  </>
                )}
              </InfoPopover>
              {/* One control for the list of views: dock or float it in a
                  wide window; in a narrow one, where the list is a screen of
                  its own, a Views menu switches views without going back. */}
              {compact && (
                <Popover
                  label={place === "workload" ? "Workload views" : "Server views"}
                  menu
                  buttonClassName="icon-button server-views-menu"
                  buttonTitle={`Switch ${place === "workload" ? "Workload" : "Server"} view`}
                  trigger={<Icon name="menu" size={14} />}
                >
                  <div className="topbar-menu-dropdown views-dropdown">
                    {groups.map((group) => (
                      <div key={group.label} className="topbar-menu-group" role="group" aria-label={group.label}>
                        <div className="topbar-menu-section-title" aria-hidden="true">{group.label}</div>
                        {group.items.map((v) => (
                          <button
                            key={v.id}
                            type="button"
                            role="menuitem"
                            className={`topbar-menu-item${kind === v.id ? " is-active" : ""}`}
                            aria-current={kind === v.id ? "page" : undefined}
                            onClick={() => {
                              closePopovers();
                              choose(v.id as ServerKind);
                            }}
                          >
                            <Icon name={v.icon} size={14} />
                            <span>{v.label}</span>
                          </button>
                        ))}
                      </div>
                    ))}
                  </div>
                </Popover>
              )}
              {!compact && (
                <button
                  type="button"
                  className="icon-button server-sidebar-toggle"
                  aria-label={navCollapsed ? "Dock the list of views" : "Float the list of views"}
                  title={navCollapsed ? "Dock the list of views" : "Float the list of views"}
                  onClick={toggleNavCollapsed}
                >
                  <Icon name={navCollapsed ? "browser" : "split-pane"} size={14} />
                </button>
              )}
            </div>
            {picker}
            <div className="refresh-all" role="group" aria-label="Refresh all">
              {running ? (
                <ToolbarButton
                  className="refresh-all-stop"
                  aria-busy="true"
                  aria-disabled={!stopArmed || undefined}
                  onClick={() => { if (Date.now() >= stopArmedAt.current) stopRefresh(); }}
                  title="Stop refreshing (Escape)"
                >
                  <span className="spinner" aria-hidden="true" />
                  Stop
                </ToolbarButton>
              ) : null}
              <span className="visually-hidden" role="status">{refreshAnnounce}</span>
              {refreshHere && (
                <Popover
                  label="Refresh all: each view"
                  wide
                  className="refresh-all-anchor"
                  buttonClassName={`text-button refresh-all-status${refreshFailed.length ? " has-failures" : ""}`}
                  trigger={
                    <span>
                      {refreshText}
                      {running && refreshSeconds * 1000 >= ACTION_ELAPSED_AFTER_MS && (
                        <span className="action-elapsed" aria-hidden="true">{refreshSeconds} s so far</span>
                      )}
                    </span>
                  }
                >
                  <h3 className="popover-title">Refresh all on {refreshHere.label}</h3>
                  <ul className="refresh-all-list">
                    {refreshHere.views.map((v) => {
                      const state = outcome(v);
                      const [tone, word] = REFRESH_TEXT[state];
                      const since = state !== "ok" && v.report !== undefined && reportOf(v.view) !== v.report;
                      const retained = v.report ? "The previous report stays." : "No report has been loaded yet.";
                      return (
                        <li key={v.view} data-view={v.view} data-state={state}>
                          <StatusPill tone={tone} label={word} />
                          <span className="refresh-all-view">{v.label}</span>
                          <span className="hint">
                            {state === "ok"
                              ? ago(v.at, clock || Date.now())
                              : since
                                ? `${state === "failed" ? `${v.error} ` : ""}Refreshed since by its own Refresh.`
                                : state === "failed"
                                  ? `${v.error} ${retained}`
                                  : state === "stopped"
                                    ? retained
                                    : state === "replaced"
                                      ? `A newer read of this view was asked for, so this answer was not shown. ${retained}`
                                      : ""}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                  {refreshHere.reason && <p className="hint">{refreshHere.reason}</p>}
                </Popover>
              )}
            </div>
          </div>
          )}
          <div className={`server-layout${compact ? " is-compact" : ""}${showList && !singlePlace ? " show-list" : ""}${navCollapsed && !compact && !singlePlace ? " is-nav-collapsed" : ""}`}>
            {!singlePlace && !floating && (
              <div className="server-source-wrap">
                <SourceList
                  label={listLabel}
                  groups={groups}
                  current={kind}
                  onSelect={(id) => choose(id as ServerKind)}
                  idPrefix="server-nav-"
                  pushed={compact}
                  selectOnFocus={!compact}
                />
              </div>
            )}
            <div className="server-content">
              {viewFailure && (
                <p className="refresh-note" role="note" data-view={kind}>
                  <Icon name="warning" size={14} />
                  {viewFailure.state === "failed"
                    ? `Refresh all could not refresh ${viewFailure.label}: ${viewFailure.error} ${viewFailure.report ? "This is the previous report." : "No report has been loaded yet."}`
                    : viewFailure.state === "replaced"
                      ? `Refresh all did not refresh ${viewFailure.label}: a newer read replaced it. ${viewFailure.report ? "This is the previous report." : "No report has been loaded yet."}`
                      : `Refresh all stopped before ${viewFailure.label}. ${viewFailure.report ? "This is the previous report." : "No report has been loaded yet."}`}
                </p>
              )}
              {activeLoopBounds.map((bound) => (
                <ReplicationLoopBanner
                  key={bound.key}
                  loops={bound.report.filter(loopActive)}
                  server={memberServerLabel(bound)}
                  stale={staleLoopEndpoints.includes(endpointKey(bound.key))}
                  stopping={loopStopping?.key === bound.key ? loopStopping.id : ""}
                  errorFor={(l) => (l.job_id ? loopStopErrors[`${bound.key}:${l.job_id}`] || "" : "")}
                  onStop={(l) => void stopLoopNow(bound, l)}
                />
              ))}
              {restoredOutsideNote && <p className="ops-note" role="status">{restoredOutsideNote}</p>}
              {outOfScopeJobsNote && <p className="ops-note" role="status">{outOfScopeJobsNote}</p>}
              {restoredJobsNote && <p className="ops-note" role="status">{restoredJobsNote}</p>}
              {jobsHere
                .filter((b) => kind !== "maintenance" || endpointKey(b.key) !== endpointKey(activeKey))
                .map((b) => {
                  const cancelKey = b.report.id ? `${b.key}:${b.report.id}` : "";
                  const cancelling = !!b.report.id && jobCancelling === b.report.id;
                  const jobError = b.report.id ? jobCancelErrors[b.report.id] || "" : "";
                  const jobStale = !!cancelKey && (!maintenanceMounted || endpointKey(b.key) !== endpointKey(activeKey)) &&
                    (staleJobKeys.includes(cancelKey) || !resolveBoundConnection(b.key, "Cancel").connection);
                  const startedElsewhere = lifecycleTargetLabel(b.report, b.key, "");
                  const target = memberServerLabel(b) || b.label;
                  return (
                    <div key={b.report.id || b.key} className="ops-loop" role="status" data-maintenance-job={b.report.id || undefined}>
                      <div className="ops-loop-copy">
                        <strong>{MAINTENANCE_JOB_LABEL[b.report.operation] || b.report.operation}{startedElsewhere ? ` ${startedElsewhere}` : ` on ${target}`} is running.</strong>
                        {jobStale && <span className="ops-last ops-loop-stale">Status not refreshed</span>}
                        {jobError && <span className="ops-last ops-loop-error" role="alert">{jobError}</span>}
                      </div>
                      {b.report.id && (
                        <ActionButton
                          busy={cancelling}
                          busyLabel="Cancelling…"
                          disabled={cancelling}
                          onClick={() => void cancelJobNow(b)}
                        >
                          Cancel
                        </ActionButton>
                      )}
                      {kind !== "maintenance" && <ToolbarButton onClick={() => choose("maintenance")}>Open Maintenance</ToolbarButton>}
                    </div>
                  );
                })}
              <ViewSwitcherContext.Provider value={switcherFor(kind)}>
                <ViewOnScreenContext.Provider value={onScreen && !(compact && showList && !singlePlace)}>{view}</ViewOnScreenContext.Provider>
              </ViewSwitcherContext.Provider>
              {keptViews.includes("tables") && (
                <div className="server-keep" hidden={kind !== "tables"}>
                  <ViewSwitcherContext.Provider value={switcherFor("tables")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "tables" && !(compact && showList)}>
                  <InspectorContext.Provider value={{...inspector, open: inspector.open && kind === "tables"}}>
                    <TablesView
                      {...common}
                      selection={selection("tables")}
                      schemas={tablesSchemas}
                      onSchemasChange={setTablesSchemas}
                      report={tables}
                      onReport={setTables}
                      loadRequest={tablesRequest}
                      onLoadRequestDone={() => setTablesRequest(0)}
                      focus={tablesFocus}
                      onFocusChange={setTablesFocus}
                      onOpenIndexes={(name, table, from) => openTable("indexes", name, table, from)}
                      onOpenSql={onOpenSql}
                    />
                  </InspectorContext.Provider>
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {keptViews.includes("instruments") && (
                <div className="server-keep" hidden={kind !== "instruments"}>
                  <ViewSwitcherContext.Provider value={switcherFor("instruments")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "instruments" && !(compact && showList)}>
                  <InspectorContext.Provider value={{...inspector, open: inspector.open && kind === "instruments"}}>
                    <InstrumentsView
                      {...common}
                      selection={selection("instruments")}
                      report={instruments}
                      onReport={setInstruments}
                      target={instrumentsTarget}
                      onTargetDone={() => setInstrumentsTarget(null)}
                      onOpenView={openView}
                      onOpenSql={onOpenSql}
                    />
                  </InspectorContext.Provider>
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {/* Parameters: staged edits, change outcomes, a snapshot being
                  saved and a comparison survive a switch to another view. */}
              {(keptViews.includes("config") || kind === "config") && (
                <div className="server-keep" hidden={kind !== "config"}>
                  <ViewSwitcherContext.Provider value={switcherFor("config")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "config" && !(compact && showList)}>
                  <InspectorContext.Provider value={{...inspector, open: inspector.open && kind === "config"}}>
                    <ConfigView {...common} selection={selection("config")} report={config} onReport={setConfig} onOpenSql={onOpenSql} />
                  </InspectorContext.Provider>
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {/* Account writes and one-time passwords must survive navigation
                  until acknowledged, without saving secrets in the session. */}
              {keptViews.includes("accounts") && (
                <div className="server-keep" hidden={kind !== "accounts"}>
                  <ViewSwitcherContext.Provider value={switcherFor("accounts")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "accounts" && !(compact && showList)}>
                  <InspectorContext.Provider value={{...inspector, open: inspector.open && kind === "accounts"}}>
                    <AccountsView {...common} selection={selection("accounts")} report={accounts} onReport={setAccounts} />
                  </InspectorContext.Provider>
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {keptViews.includes("maintenance") && (
                <div className="server-keep" hidden={kind !== "maintenance"}>
                  <ViewSwitcherContext.Provider value={switcherFor("maintenance")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "maintenance" && !(compact && showList)}>
                  <MaintenanceView
                    {...common}
                    selection={selection("maintenance")}
                    section={maintenanceSection}
                    onSection={setMaintenanceSection}
                    memory={maintenancePresentation}
                    onMemory={setMaintenance}
                    profiles={profiles}
                    jobCancelErrors={jobCancelErrors}
                    onJobCancelled={clearJobCancelError}
                  />
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {keptViews.includes("recordings") && (
                <div className="server-keep" hidden={kind !== "recordings"}>
                  <ViewSwitcherContext.Provider value={switcherFor("recordings")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "recordings" && !(compact && showList)}>
                  <RecordingsView
                    {...common}
                    hostReadiness={host && host.key === activeKey ? host.report.readiness : null}
                    onOpenRemoteSetup={onOpenRemoteSetup}
                    onOpenView={openView}
                  />
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
              {keptViews.includes("service") && (
                <div className="server-keep" hidden={kind !== "service"}>
                  <ViewSwitcherContext.Provider value={switcherFor("service")}>
                  <ViewOnScreenContext.Provider value={onScreen && kind === "service" && !(compact && showList)}>
                  <ServiceView
                    {...common}
                    report={service}
                    onReport={setService}
                    onOpenRemoteSetup={onOpenRemoteSetup}
                    onOpenFiles={onOpenFiles}
                  />
                  </ViewOnScreenContext.Provider>
                  </ViewSwitcherContext.Provider>
                </div>
              )}
            </div>
          </div>
        </section>
        </ViewBackLabelContext.Provider>
        </ViewActivityContext.Provider>
        </RefreshAllContext.Provider>
        </ColumnStoreContext.Provider>
      </InspectorContext.Provider>
      </ViewServerContext.Provider>
    </InstrumentsLinkContext.Provider>
  );
}
