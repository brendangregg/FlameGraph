// The cluster view: the cluster the connection in use belongs to (MariaDB
// Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, MySQL
// InnoDB Cluster, Group Replication). It is no longer a place of its own: the
// Topology place shows it (ClusterFrame), as its Cluster tab on a topology in
// use and as the whole place on a single server; "the Cluster place" in the
// comments below means this view. Opening it reads; the changes a member
// offers (cluster.py "reviewed actions") sit in its inspector, one home, and
// go through the reviewed flow (ActionReview.tsx). Summary
// line, then (when the cluster is not OK) the findings as one compact line
// each, the metric tiles, then Topology (ClusterTopology), Members (Nodes on
// Galera) and, for InnoDB Cluster, Routers, with an inspector per member or
// router. The report is owned by the shell, so Server's Refresh all feeds
// this place and the sidebar knows when the connection is not part of a
// cluster. A report that is not the connection in use's current one (from
// another connection, or kept after a failed read) is greyed and never marks
// a member "This connection".
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { ActionGroup as CatalogActionGroup } from "./CatalogActions";
import { type Connection, type Profile } from "./api";
import { connectionKey, connectionLabel, useConnectionReads, type Bound } from "./binding";
import { useWritePolicy } from "./Connections";
import { ConnectionGroupBar } from "./ConnectionGroupBar";
import { ActionResult, useReviewedActions } from "./ActionReview";
import {
  DataTable,
  EmptyState,
  Fields,
  InspectorContext,
  InspectorSection,
  PrerequisiteGate,
  Segmented,
  SummaryLine,
  ToolbarButton,
  ViewLayout,
  ViewStatus,
  useWindowStatus,
  type Column,
  type InspectorContent,
  type InspectorShared,
  type Selection,
  type Tone,
} from "./kit";
import { MetricTile, TileGrid } from "./tiles";
import { useOpenRead, useViewOnScreen } from "./viewOnScreen";
import { Commands, engineName, plural } from "./OpsShared";
import {
  ageText, blindMember, checkInText, failureText, flowPercent, identityText,
  isGalera, isReadReplica, kindLabel,
  memberNoun, peerReadOnNode, readCluster, readClusterPeers, readClusterWindow, stateWord, utcText, planClusterAction, sendClusterAction,
  type ClusterAction, type ClusterFailure, type ClusterFinding, type ClusterMember, type ClusterPeer, type ClusterPeersReport,
  type ClusterReport, type ClusterRouter, type ClusterSetCluster, type ClusterSetMember, type ClusterWindowRate, type ClusterWindowReport,
} from "./clusterApi";
import {
  ClusterMark, ClusterTopology, GLOSSARY, instanceProfile, matchingProfile, namedGroupProfile, memberAddress, memberEngine,
  memberEngineFull, memberFlow, memberKey, peerEngine, peerEngineFull, peerFlow, peerTone, routerKey, type LocalMarker,
} from "./ClusterTopology";
import { ClusterSetMap } from "./ClusterSetMap";
import { ClusterSetActionForm, type ClusterSetFormRequest } from "./ClusterSetActionForm";
import { shortcut } from "./platform";
import "./cluster.css";

export type ClusterTab = "topology" | "members" | "routers";

/** The Topology place shows this view: on a topology in use as its Cluster
 * tab (`tabs`, the Topology sections, take the toolbar and the cluster's own
 * sections move to the top of the content), and on a single server as the
 * whole place (`tabs` null: the cluster's sections stay in the toolbar).
 * `lead` opens the content, above the summary: the topology the server is
 * saved in, or how to make one. Service commands and Recovery live in
 * Topology's Cluster actions tab, never here: `onClusterActions` switches to
 * that tab (set only while the topology has it), and `onRecover` opens the
 * Recovery advisor (set for a Galera or PXC topology, and for one whose kind
 * is not read yet, so a stopped cluster never read stays recoverable). */
export type ClusterFrame = {
  id: string;
  title: string;
  tabs: ReactNode | null;
  lead?: ReactNode;
  onClusterActions?: () => void;
  onRecover?: () => void;
};

/** A routed zoom keeps its source map until the requested connection reports
 * the named cluster. The request id also distinguishes retries on one route. */
type ClusterZoom = { id: number; name: string; profileId: string | null; before: Bound<ClusterReport> | null };
type ClusterNavigation = { key: string; source: Bound<ClusterReport>; zoom: ClusterZoom | null };

/** The metadata-only zoom's members table selects nothing: there is no live
 * member to inspect. */
const metadataSelection: Selection = { key: "", select: () => {} };

/** Without an active Group connection the workspace never opens another
 * saved connection (the group is the consent), so planClusterAction omits
 * target_profile_id and the backend plans without the route. A catalog entry
 * can still arrive enabled after discovering same-group peers for an
 * individually opened profile. target.self describes where Shell executes;
 * ClusterSet changes can also need peer reads for review and reachability.
 * Both cases keep their reason instead of failing during planning. */
function gateUngroupedRoutes(actions: ClusterAction[] | undefined, groupName: string | null | undefined,
    profiles?: Profile[]): ClusterAction[] {
  const list = actions || [];
  if (groupName) return list;
  return list.map((a) => {
    if (!a.enabled) return a;
    const peerReads = a.scope === "clusterset" &&
      /^(set_primary_cluster|force_primary_cluster|rejoin_cluster|repair_cluster|remove_cluster|remove_cluster_keep|create_replica_cluster):/.test(a.id);
    const savedRoute = !a.target?.self && !!a.target?.profile_id;
    if (!peerReads && !savedRoute) return a;
    const group = (profiles?.find((p) => p.id === a.target?.profile_id)?.group || "").trim();
    return { ...a, enabled: false,
      why_not: peerReads
        ? "This change needs reads from other ClusterSet members through their saved connections, which only an open topology may use."
        : `This change runs on ${a.target.member_name || "another server"} through its saved connection, which only an open topology may use.`,
      fix: group ? `Open the ${group} topology, then try again.` : "Open the server's topology, then try again." };
  });
}

/** A cluster's two removal variants (removeCluster with dissolve true or
 * false) collapse into one entry per replica cluster; it opens the choice
 * sheet (ClusterSetActionForm). */
export function mergeRemoveChoices(actions: ClusterAction[]): ClusterAction[] {
  const out: ClusterAction[] = [];
  const seen = new Set<string>();
  for (const a of actions) {
    const m = /^remove_cluster(?:_keep)?:(.+)$/.exec(a.id);
    if (!m) { out.push(a); continue; }
    if (seen.has(m[1])) continue;
    seen.add(m[1]);
    const pair = [actions.find((x) => x.id === `remove_cluster:${m[1]}`), actions.find((x) => x.id === `remove_cluster_keep:${m[1]}`)];
    const base = pair.find((x) => x?.enabled) || pair[0] || pair[1];
    if (!base) continue;
    const offered = pair.some((x) => x?.enabled);
    out.push({ ...base, id: `remove_cluster_choice:${m[1]}`, label: `Remove ${m[1]} from the ClusterSet…`,
      enabled: offered, why_not: offered ? null : base.why_not, fix: offered ? null : base.fix });
  }
  return out;
}
const metadataMemberColumns: Column<ClusterSetMember>[] = [
  { key: "name", label: "Member", primary: true, flex: true, sort: (m) => m.label || m.address || "", render: (m) => m.label || m.address || "?" },
  { key: "state", label: "State", minWidth: 100, sort: (m) => m.state || "", render: (m) => m.state || "Not read" },
  { key: "role", label: "Role", minWidth: 100, sort: (m) => m.role || "", render: (m) => m.role || "—" },
];
const ROLE_WORD: Record<string, string> = { PRIMARY: "Primary", SECONDARY: "Secondary", READ_REPLICA: "Read replica" };
const SOURCE_TEXT: Record<string, string> = {
  wsrep_local_state_comment: "wsrep_local_state_comment on this node",
  pxc_cluster_view: "performance_schema.pxc_cluster_view on this node",
  replication_group_members: "performance_schema.replication_group_members",
  metadata: "InnoDB Cluster metadata only",
  replication_channel: "the read_replica_replication channel (replication_connection_status, replication_applier_status)",
};
// One label per metric: the same words on cards, in the table and here.
const METRIC_LABELS: Record<string, string> = {
  transactions_in_queue: "Certification queue", applier_queue: "Applier queue",
  conflicts_detected: "Conflicts", transactions_checked: "Transactions checked",
  rows_validating: "Rows validating", remote_applied: "Remote applied",
  local_proposed: "Local proposed", local_rollback: "Local rollbacks",
  local_recv_queue: "Receive queue", local_recv_queue_avg: "Receive queue average",
  local_send_queue: "Send queue", local_send_queue_avg: "Send queue average",
  flow_control_paused: "Flow control paused", flow_control_active: "Flow control active",
  flow_control_sent: "Flow control messages sent", flow_control_recv: "Flow control messages received",
  cert_deps_distance: "Certification dependency distance", local_cert_failures: "Cert failures",
  local_bf_aborts: "Brute-force aborts", desync_count: "Desync count", last_committed: "Last committed seqno",
  local_index: "Local index", cluster_conf_id: "Cluster configuration id", cluster_weight: "Cluster weight",
  local_state: "Local state number", ready: "Ready", connected: "Connected", evs_state: "EVS state",
  receiver_state: "Receiver", applier_state: "Applier", last_error_number: "Last error number",
};

function metricText(key: string, value: number | string | boolean | null | undefined): string {
  if (value === null || value === undefined) return "Not reported";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (key === "flow_control_paused" && typeof value === "number") return `${flowPercent(value)} (fraction ${value})`;
  return typeof value === "number" ? value.toLocaleString() : value;
}

/** When the report was read, as "14:40:03 (5 min ago)". */
function readAt(report: ClusterReport): string {
  const at = new Date(report.captured_at);
  if (Number.isNaN(at.getTime())) return "";
  const age = ageText((Date.now() - at.getTime()) / 1000);
  return `${at.toLocaleTimeString()}${age ? ` (${age})` : ""}`;
}

/** The member's state as one phrase ("this node Synced"; for a report that
 * is not the current one, "read on pxc-3 at 14:40:03 (5 min ago): Synced"). */
function localPhrase(report: ClusterReport, me: ClusterMember, stale: boolean) {
  return stale ? `read on ${me.name}${readAt(report) ? ` at ${readAt(report)}` : ""}: ${stateWord(me)}` : `this ${memberNoun(report).toLowerCase()} ${stateWord(me)}`;
}

/** One line (at most 120 characters) naming the cluster and its state. */
export function summaryText(report: ClusterReport, stale = false): string {
  if (!report.available) return engineName(report.engine, report.server_version, report.server_product, report.server_base);
  if (report.kind === "none") return engineName(report.engine, report.server_version, report.server_product, report.server_base);
  const c = report.cluster;
  const parts = [`${kindLabel(report)}${c.name ? ` ${c.name}` : ""}`];
  const me = report.members.find((m) => m.local);
  if (isGalera(report)) {
    if (c.component) parts.push(`${c.component} component`);
    // One word order everywhere: "2 of 3 nodes", "3 nodes".
    if (c.size !== null) parts.push(c.expected_size && c.expected_size !== c.size ? `${c.size} of ${plural(c.expected_size, "node")}` : plural(c.size, "node"));
    if (me?.state) parts.push(localPhrase(report, me, stale));
    return parts.join(" · ");
  }
  const blind = blindMember(report);
  if (me && isReadReplica(me)) {
    parts.push(stale ? `${localPhrase(report, me, true)} (a read replica)` : "this server is a read replica", ...(stale ? [] : [stateWord(me)]));
  } else if (blind) {
    parts.push(stale ? localPhrase(report, blind, true) : `this member ${blind.state}`, "group not visible from here");
  } else {
    const group = report.members.filter((m) => m.state_source === "replication_group_members");
    const online = group.filter((m) => m.state === "ONLINE").length;
    const total = Math.max(c.expected_size || 0, group.length);
    parts.push(`${online} of ${plural(total, "member")} ONLINE`);
    if (stale && me) parts.push(localPhrase(report, me, true));
  }
  if (c.topology) parts.push(c.topology === "single_primary" ? "single-primary" : "multi-primary");
  if (c.quorum === false) parts.push("no quorum");
  return parts.join(" · ");
}

export function ClusterPlace({ connection, disabled = false, report, onReport, failure = null, onFailure, onOpenProxySql, onOpenReadyset, profiles, onSwitchConnection, onEditGroup, groupRevision = 0, reportRevision, onZoomCluster, frame, restoring = false, onStopRestore }: {
  connection: Connection;
  disabled?: boolean;
  /** Owned by the shell so Server's Refresh all feeds this place and the sidebar. */
  report: Bound<ClusterReport> | null;
  onReport: (report: Bound<ClusterReport>) => void;
  /** The last failed read (this place's or Refresh all's), shared by the shell. */
  failure?: ClusterFailure | null;
  onFailure?: (key: string, message: string) => void;
  onOpenProxySql?: () => void;
  onOpenReadyset?: () => void;
  profiles?: Profile[];
  onSwitchConnection?: (id: string) => void;
  onEditGroup?: (name: string) => void;
  /** A successful edit of the active group invalidates its action catalog. */
  groupRevision?: number;
  /** The groupRevision the shared report was read at (undefined: unknown). */
  reportRevision?: number;
  /** A ClusterSet card with a saved route asks to zoom into that cluster
   * through the route's saved connection (the coordinator wires the report
   * swap in main.tsx). */
  onZoomCluster?: (profileId: string) => void;
  /** Shown as a section of another place (the Topology place's Cluster tab). */
  frame?: ClusterFrame;
  /** The shell is reading this connection's report because Back or Forward
   * restored its member (main.tsx): shown as this view's loading line, and
   * its Stop stops that read too. */
  restoring?: boolean;
  onStopRestore?: () => void;
}) {
  const [selectedKey, setSelectedKey] = useState("");
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [inspectorWidth, setInspectorWidth] = useState(360);
  const [tab, setTab] = useState<ClusterTab>("topology");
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
  const key = connectionKey(connection);
  const current = report && report.key === key ? report.report : null;
  useWindowStatus(`cluster:${key}`, {
    connectionState: connection.host ? connectionLabel(connection) : "No connection",
    engineVersion: current && current.server_version ? engineName(current.engine, current.server_version, current.server_product, current.server_base) : undefined,
  });
  return (
    <InspectorContext.Provider value={inspector}>
      <div className="cluster-place">
        <ClusterView connection={connection} disabled={disabled} report={report} onReport={onReport}
          failure={failure} onFailure={onFailure} selection={selection} tab={tab} onTab={setTab}
          onOpenProxySql={onOpenProxySql} onOpenReadyset={onOpenReadyset} profiles={profiles} onSwitchConnection={onSwitchConnection}
          onEditGroup={onEditGroup} groupRevision={groupRevision} reportRevision={reportRevision} onZoomCluster={onZoomCluster} frame={frame}
          restoring={restoring} onStopRestore={onStopRestore} />
      </div>
    </InspectorContext.Provider>
  );
}

/** A finding's identity across reports: its rule and the member it names
 * (a second finding of the same rule and member gets its occurrence). */
export function findingKeys(findings: ClusterFinding[]): string[] {
  const seen = new Map<string, number>();
  return findings.map((f) => {
    const key = `${f.id}:${f.member ?? ""}`;
    const n = seen.get(key) || 0;
    seen.set(key, n + 1);
    return n ? `${key}#${n}` : key;
  });
}

/** The place's own whole-cluster read of a Group connection (the Cluster
 * report itself stays the shell's): one flight per connection, dropped with it. */
type ClusterPeersState =
  | { key: string; phase: "reading" }
  | { key: string; phase: "done"; report: ClusterPeersReport }
  | { key: string; phase: "error"; message: string }
  | { key: string; phase: "stopped" };

/** The health window of the connected Galera or PXC node (galera-window-1.0):
 * two status samples a few seconds apart, read on Cluster open and this
 * place's own Refresh only. One flight per connection, dropped with it. */
type ClusterWindowState =
  | { key: string; phase: "reading" }
  | { key: string; phase: "done"; report: ClusterWindowReport }
  | { key: string; phase: "error"; message: string };

/** One line of the per-connection list: the outcome's message (read, or not
 * read and why). */
function peerLine(p: ClusterPeer): string {
  if (p.message) return p.message;
  if (peerReadOnNode(p)) return [p.state, p.desync === null ? "" : `Desync ${p.desync ? "ON" : "OFF"}`].filter(Boolean).join(", ") || "Read.";
  return "Not read.";
}

/** Findings, one compact line each: the state's shape, the title in
 * foreground text with only the member name as a link, and the reason on
 * demand, stacked under the title. Details stay open by the finding's
 * identity, so a refresh never opens another finding; the caller remounts
 * this per connection, so nothing carries over to another cluster. */
function FindingList({ findings, names, selection, label }: {
  findings: ClusterFinding[]; names: Map<string, string>; selection: Selection; label: string;
}) {
  const base = useId();
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const keys = findingKeys(findings);
  return (
    <ul className="cluster-findings" aria-label={label}>
      {findings.map((f: ClusterFinding, i) => {
        const id = `${base}-finding-${i}`;
        const key = keys[i];
        const name = f.member ? names.get(f.member) : undefined;
        const linked = !!name && f.title.startsWith(name);
        const shown = !!open[key];
        return (
          <li key={key} className={shown ? "is-open" : undefined}>
            <span className="cluster-finding-head">
              <ClusterMark tone={f.status} label={f.status === "problem" ? "Problem" : "Watch"} />
              <span className="cluster-finding-title">
                {linked ? <>
                  <button type="button" className="text-button" onClick={() => selection.select(f.member!, true)}>{name}</button>
                  {f.title.slice(name!.length)}
                </> : f.title}
                {f.setting && <code className="cluster-finding-setting">{f.setting}</code>}
              </span>
              <button type="button" className="text-button cluster-finding-toggle" aria-expanded={shown} aria-controls={id}
                onClick={() => setOpen((o) => ({ ...o, [key]: !o[key] }))}>
                {shown ? "Hide details" : "Details"}
              </button>
            </span>
            <p id={id} className="cluster-finding-text" hidden={!shown}>{f.text}</p>
          </li>
        );
      })}
    </ul>
  );
}

/** "5 s" from the window's measured interval ("the window" when unknown). */
function intervalText(seconds: number | null | undefined): string {
  if (typeof seconds !== "number" || seconds <= 0) return "the window";
  return `${Math.round(seconds * 10) / 10} s`;
}

/** A window rate as "12 (2.4/s)" ("Not reported" when unknown). */
function rateText(entry?: ClusterWindowRate | null): string {
  if (!entry || typeof entry.delta !== "number") return "Not reported";
  const rate = typeof entry.rate === "number" ? ` (${entry.rate.toLocaleString()}/s)` : "";
  return `${entry.delta.toLocaleString()}${rate}`;
}

/** The window's EVS replication latency line ("avg 0.5 ms, max 1.1 ms"). */
function latencyText(w: ClusterWindowReport): string {
  const l = w.latency;
  if (!l || typeof l.avg_s !== "number") return "";
  const ms = (s: number) => (s * 1000 < 1 ? "<1 ms" : `${Math.round(s * 10000) / 10} ms`);
  return `Replication latency (the provider's own stats period): avg ${ms(l.avg_s)}${typeof l.max_s === "number" ? `, max ${ms(l.max_s)}` : ""}`;
}

/** The compact rows of the "Last N s" block; since-start values stay as context. */
function windowRows(w: ClusterWindowReport): [string, ReactNode][] {
  const rows: [string, ReactNode][] = [
    ["Flow control paused", `${flowPercent(w.rates?.flow_control_paused)}${typeof w.since_reset?.flow_control_paused === "number" ? ` · since reset ${flowPercent(w.since_reset.flow_control_paused)}` : ""}`],
    ["Applied write sets", rateText(w.rates?.last_committed)],
    ["Replicated", rateText(w.rates?.replicated)],
    ["Received", rateText(w.rates?.received)],
  ];
  const recv = w.now?.local_recv_queue;
  const send = w.now?.local_send_queue;
  if (recv != null || send != null) rows.push(["Queues now", `receive ${recv ?? "?"} · send ${send ?? "?"}`]);
  return rows;
}

/** The incremental-transfer estimate (U-2): the headline is one plain
 * sentence; the full summary with its assumptions stays behind "How this is
 * estimated". Without a headline (no duration known) the summary is the line. */
function WindowIst({ ist }: { ist: NonNullable<ClusterWindowReport["ist"]> | null }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  if (!ist || !ist.summary) return null;
  if (!ist.headline) return <p className="cluster-window-ist">{ist.summary}</p>;
  return (
    <p className="cluster-window-ist">
      {ist.headline}
      {" "}
      <button type="button" className="text-button cluster-finding-toggle" aria-expanded={open} aria-controls={id}
        onClick={() => setOpen((o) => !o)}>
        {open ? "Hide how this is estimated" : "How this is estimated"}
      </button>
      <span id={id} className="cluster-window-ist-detail" hidden={!open}>{ist.summary}</span>
    </p>
  );
}

/** One action group (cluster-wide on the overview, or a member's on its
 * page): every action the backend lists, always. A disabled action stays
 * visible, focusable and muted with aria-disabled; its why_not and fix are its
 * accessible description and open as a message anchored to the button on
 * click (the shared ActionGroup, WhyDisabled), with the GRANT to run when a
 * privilege is missing and a Use <connection> link when the fix is to connect
 * to a member this workspace already knows. A Group member without a saved
 * route offers the shared group editor. Clicking a disabled action never
 * plans or sends. */
function ActionGroup({ list, label, blocked, readBlocked = blocked, planning, busy, onStart, report, profiles, onSwitchConnection, groupName, onEditGroup }: {
  list: ClusterAction[];
  label: string;
  /** Why every change is blocked regardless of eligibility (a stale report, a read-only connection). */
  blocked: string;
  /** The fixed Shell check is a read; every other catalog entry stays a change. */
  readBlocked?: string;
  planning: string;
  busy: boolean;
  onStart: (a: ClusterAction) => void;
  report: ClusterReport;
  profiles?: Profile[];
  onSwitchConnection?: (id: string) => void;
  groupName?: string;
  onEditGroup?: (name: string) => void;
}) {
  // The shared ActionGroup does the rendering; the slot adds the
  // Cluster-only extras (Edit group, Use <connection>, GRANT Commands,
  // privileges_unreadable) inside the message a disabled action opens.
  const hasCheck = list.some((a) => a.id === "check_clusterset");
  const shown = hasCheck && blocked !== readBlocked ? list.map((a) => a.id === "check_clusterset" ? a : {
    ...a, enabled: false, why_not: [blocked, !a.enabled && a.why_not].filter(Boolean).join(" "), fix: a.enabled ? null : a.fix,
  }) : list;
  return (
    <CatalogActionGroup list={shown} label={label} blocked={hasCheck ? readBlocked : blocked} planning={planning} busy={busy} onStart={onStart}
      slot={(a) => {
        const note = a.enabled ? a.target?.note : undefined;
        const editGroup = !a.enabled && a.scope === "member" && a.target?.profile_id === null && groupName && onEditGroup
          ? () => onEditGroup(groupName) : undefined;
        const member = !a.target?.self ? report.members.find((m) => m.key === a.member_key) : undefined;
        // Group hints name a consenting saved login. A single connection can
        // suggest switching to any saved login at the member's address.
        const use = !a.enabled && member && onSwitchConnection
          ? groupName ? namedGroupProfile(a.fix || "", groupName, profiles) : matchingProfile(member, profiles)
          : undefined;
        return {
          note,
          hasReason: !!(a.grant_sql || a.privileges_unreadable),
          content: (
            <>
              {editGroup && (
                <button type="button" className="text-button cluster-edit-group" onClick={editGroup}>
                  Edit topology…
                </button>
              )}
              {use && onSwitchConnection && (
                <button type="button" className="text-button cluster-use-node" onClick={() => onSwitchConnection(use.id)}>
                  Use {use.name}
                </button>
              )}
              {a.grant_sql && (
                <>
                  <Commands text={a.grant_sql} label={`Grant for ${a.label.replace(/[….]+$/, "")}`} />
                  <p className="hint">Run it as an administrator, then Refresh.</p>
                </>
              )}
              {a.privileges_unreadable && (
                <p className="hint">Privileges could not be read; the server refuses the change if one is missing.</p>
              )}
            </>
          ),
        };
      }} />
  );
}

function ClusterView({ connection, disabled, report: incomingBound, onReport, failure, onFailure, selection, tab, onTab, onOpenProxySql, onOpenReadyset, profiles, onSwitchConnection, onEditGroup, groupRevision, reportRevision, onZoomCluster, frame, restoring, onStopRestore }: {
  connection: Connection; disabled: boolean; report: Bound<ClusterReport> | null;
  onReport: (report: Bound<ClusterReport>) => void; failure: ClusterFailure | null; onFailure?: (key: string, message: string) => void;
  selection: Selection; tab: ClusterTab; onTab: (tab: ClusterTab) => void;
  onOpenProxySql?: () => void; onOpenReadyset?: () => void; profiles?: Profile[]; onSwitchConnection?: (id: string) => void;
  onEditGroup?: (name: string) => void; groupRevision: number; reportRevision?: number;
  onZoomCluster?: (profileId: string) => void;
  frame?: ClusterFrame;
  restoring: boolean; onStopRestore?: () => void;
}) {
  const reads = useConnectionReads(connection);
  const onScreen = useViewOnScreen();
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const [navigation, setNavigation] = useState<ClusterNavigation | null>(null);
  const zoomSequence = useRef(0);
  // Only the connection switch explicitly requested by this zoom can keep
  // its navigation. After adoption, the full connection key owns it.
  const routedZoom = useRef<{ id: number; profileId: string; group: string } | null>(null);
  const requested = routedZoom.current;
  const adoptingRoute = !!requested && requested.id === navigation?.zoom?.id
    && requested.profileId === connection.profile_id && requested.group === (connection.group_name || "");
  const navigationHere = navigation && (navigation.key === reads.key || adoptingRoute) ? navigation : null;
  const zoom = navigationHere?.zoom || null;
  const waitingForConnection = !!zoom?.profileId && zoom.profileId !== connection.profile_id;
  const incomingSet = incomingBound?.report.available && incomingBound.report.kind === "innodb_cluster"
    ? incomingBound.report.clusterset : null;
  const zoomReportMatches = !!zoom && !waitingForConnection && incomingBound?.key === reads.key
    && (!zoom.profileId || incomingBound !== zoom.before)
    && incomingBound.report.cluster.name === zoom.name && incomingSet?.local_cluster === zoom.name
    && incomingSet.name === navigationHere?.source.report.clusterset?.name;
  // A failed or mismatched route must never replace the map with an empty
  // report or put another cluster's members/actions under this breadcrumb.
  const bound = navigationHere && ((zoom && !zoomReportMatches)
    || incomingBound?.key !== reads.key || !incomingSet || incomingBound.report.cluster.name !== incomingSet.local_cluster)
    ? navigationHere.source : incomingBound;
  const report = bound?.report || null;
  const other = bound && bound.key !== reads.key ? bound.label : null;
  // A failed read of the connection in use (this place's Refresh or Refresh
  // all) that left the report on screen as it was: shown as the last report
  // until a read succeeds through either path (a new report).
  const current = failure && failure.key === reads.key && failure.over === incomingBound ? failure : null;
  const failedOver = !other && !!report && !!current;
  const zoomPending = !!zoom?.profileId && !zoomReportMatches;
  const stale = !!other || failedOver || zoomPending || bound !== incomingBound;
  const marker: LocalMarker = stale
    ? { word: "Read here", title: `This report was read on ${bound?.label || "another connection"}${report ? `, ${readAt(report)}` : ""}` }
    : { word: "This connection" };
  // The zoomable ClusterSet level (ClusterSetMap): null is the set map. A
  // zoom survives a refresh of the same report; a connection change ends it,
  // except the one a routed zoom itself causes (routedZoom below).
  const cs = report && report.available && report.kind === "innodb_cluster" ? report.clusterset || null : null;
  const zoomRef = useRef<ClusterZoom | null>(null);
  zoomRef.current = zoom;
  const scrollKept = useRef(0);
  useEffect(() => {
    const routed = routedZoom.current;
    routedZoom.current = null;
    if (routed && routed.id === navigation?.zoom?.id && connection.profile_id === routed.profileId
      && (connection.group_name || "") === routed.group) {
      setNavigation((n) => n?.zoom?.id === routed.id ? { ...n, key: reads.key } : null);
    } else setNavigation((n) => n?.key === reads.key ? n : null);
  }, [reads.key]);
  // A report that no longer records the zoomed cluster ends the zoom.
  useEffect(() => {
    const next = incomingBound?.key === reads.key ? incomingBound.report.clusterset : null;
    if (zoom && next && !next.clusters.some((c) => (c.name || "") === zoom.name)) {
      setNavigation(null);
      onTab("topology");
    }
  }, [incomingBound, reads.key, zoom]);
  // A fresh report of the connection in use that no longer records the
  // ClusterSet this navigation came from (the set was dissolved, or this
  // cluster was removed from it) ends the navigation itself: the view leaves
  // the zoom and shows the fresh report, never the stale snapshot. Only a
  // successful read proves that: a report that could not read the server
  // keeps the zoom's "was not read" state.
  useEffect(() => {
    if (!navigationHere || incomingBound?.key !== reads.key || !incomingBound.report.available) return;
    const source = navigationHere.source.report.clusterset;
    const fresh = incomingBound.report.kind === "innodb_cluster" ? incomingBound.report.clusterset : null;
    if (fresh && source && (fresh.name || null) === (source.name || null)) return;
    routedZoom.current = null;
    setNavigation(null);
    onTab("topology");
  }, [incomingBound, reads.key, navigationHere]);
  const zoomCluster = zoom && cs ? cs.clusters.find((c) => (c.name || "") === zoom.name) || null : null;
  const zoomKind: "local" | "routed" | "metadata" | null = !zoomCluster ? null
    : zoomReportMatches || cs?.local_cluster === zoom?.name ? "local"
      : zoom?.profileId ? "routed" : "metadata";
  // At the ClusterSet level the place leads with the ClusterSet (set status
  // line, set changes, map): the local cluster's own summary (status line,
  // the Quorum/Members/This member/Mode cards, the group line) renders only
  // when zoomed into that cluster. A metadata-only zoom, or a routed one
  // still waiting for its member's report, shows none of the report on
  // screen either: it belongs to another cluster.
  const showClusterSummary = !cs || (!!zoom && zoomKind !== "metadata" && !zoomPending);
  function openCluster(c: ClusterSetCluster) {
    if (!bound || !cs || (zoomRef.current && zoomRef.current.name === (c.name || ""))) return;
    scrollKept.current = document.querySelector(".cluster-view .view-main")?.scrollTop || 0;
    const useRoute = c.route && (!c.route.self || (!!connection.group_name && !!navigationHere && c.route.profile_id !== connection.profile_id));
    // A routed zoom asks the shell to move this place to the route's saved
    // connection (the per-place member routing, main.tsx chooseMember), which
    // only an active Group connection can do. On an individual connection the
    // requested member never becomes current and the view would wait forever,
    // so the zoom stays on the metadata: its fix names the saved connection
    // to switch to.
    const profileId = (!stale || !!navigationHere) && useRoute && onZoomCluster && connection.group_name
      ? c.route?.profile_id || null : null;
    const target = { id: ++zoomSequence.current, name: c.name || "", profileId, before: incomingBound };
    setNavigation({ key: reads.key, source: bound, zoom: target });
    onTab("topology");
    // A saved route asks the shell to move this place to that member (the
    // per-place member routing the Topology map's cards use); that member's
    // report is then the zoomed view.
    if (profileId && onZoomCluster) {
      if (profileId !== connection.profile_id) routedZoom.current = { id: target.id, profileId, group: connection.group_name || "" };
      onZoomCluster(profileId);
    }
  }
  function zoomOut() {
    const current = zoomRef.current;
    if (!current) return;
    routedZoom.current = null;
    setNavigation((n) => n ? { ...n, zoom: null } : null);
    onTab("topology");
    requestAnimationFrame(() => {
      const main = document.querySelector(".cluster-view .view-main");
      if (main) main.scrollTop = scrollKept.current;
      const card = document.querySelector(`.clusterset-cluster[data-cluster="${CSS.escape(current.name)}"]`);
      if (card instanceof HTMLElement) card.focus();
    });
  }
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!onScreen || !zoomRef.current || !(e.metaKey || e.ctrlKey) || e.key !== "ArrowUp") return;
      if ([...document.querySelectorAll('dialog[open], [aria-modal="true"], [role="dialog"], [role="alertdialog"]')]
        .some((dialog) => dialog.getClientRects().length > 0)) return;
      // Not while typing: a text field keeps its keys.
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) return;
      e.preventDefault();
      zoomOut();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onScreen]);
  const zoomMismatch = zoomPending && !waitingForConnection && !reads.loading && incomingBound?.key === reads.key
    && incomingBound !== navigationHere?.source ? `The saved connection did not report ${zoom?.name}. Refresh to try again.` : "";
  const pendingStatus = zoom && (
    <p className="clusterset-pending" role="status">
      {current || reads.error || zoomMismatch ? `${zoom.name} was not read. Refresh to try again.`
        : `Reading ${zoom.name} through ${zoomCluster?.route?.profile_name || "the saved connection"}…`}
    </p>
  );
  // The whole-cluster view on a Group connection (galera-peers-1.0): every
  // Galera member of the group read through its own saved connection. The
  // peer read is this place's own; the Cluster report stays the shell's.
  // Triggers: Cluster open on screen (once per connection, even when Refresh
  // all already supplied the report), this place's own Refresh and Retry, and
  // once after a completed Cluster action. Never because the Server place's
  // Refresh all changed the report, never without group_name, never for a
  // report that is not Galera or PXC, never on a timer.
  const [peers, setPeers] = useState<ClusterPeersState | null>(null);
  const peerAbort = useRef<AbortController | null>(null);
  const peerRequested = useRef<string | null>(null);
  async function readPeers() {
    // Single flight per connection; never from a view Topology unmounted (a
    // switch to another topology or a single server keeps no old view).
    if (!mountedRef.current || reads.currentKey() !== reads.key || disabled || !connection.group_name || peerAbort.current) return;
    const controller = new AbortController();
    peerAbort.current = controller;
    const key = reads.key;
    setPeers({ key, phase: "reading" });
    try {
      const result = await readClusterPeers(connection, controller.signal);
      if (peerAbort.current !== controller) return; // stopped, or the connection changed
      setPeers({ key, phase: "done", report: result });
    } catch (error) {
      if (peerAbort.current !== controller) return;
      setPeers({ key, phase: "error", message: failureText((error as Error).message) });
    } finally {
      if (peerAbort.current === controller) peerAbort.current = null;
    }
  }
  /** A peer trigger cancels an in-flight peer read and starts a fresh one. */
  function restartPeers() {
    const controller = peerAbort.current;
    peerAbort.current = null;
    controller?.abort();
    void readPeers();
  }
  function stopPeers() {
    const controller = peerAbort.current;
    if (!controller) return;
    peerAbort.current = null;
    controller.abort();
    setPeers({ key: reads.key, phase: "stopped" });
  }
  // A connection change drops peer results and in-flight answers.
  useEffect(() => {
    peerRequested.current = null;
    const controller = peerAbort.current;
    peerAbort.current = null;
    controller?.abort();
    setPeers(null);
  }, [reads.key]);
  // Unmounted: nothing waits for the peer read.
  useEffect(() => () => {
    const controller = peerAbort.current;
    peerAbort.current = null;
    controller?.abort();
  }, []);
  // The health window (galera-window-1.0): the connected node's own wsrep
  // rates and findings over a few seconds, on Cluster open and this place's
  // own Refresh. Never on a timer, never from the Server place's Refresh all,
  // never after an action; it needs no Group connection (it samples the
  // connection in use) and never delays the report.
  const [healthWindow, setHealthWindow] = useState<ClusterWindowState | null>(null);
  const windowAbort = useRef<AbortController | null>(null);
  const windowRequested = useRef<string | null>(null);
  async function readWindow() {
    // Single flight per connection; never from an unmounted view.
    if (!mountedRef.current || reads.currentKey() !== reads.key || disabled || windowAbort.current) return;
    const controller = new AbortController();
    windowAbort.current = controller;
    const key = reads.key;
    setHealthWindow({ key, phase: "reading" });
    try {
      const result = await readClusterWindow(connection, controller.signal);
      if (windowAbort.current !== controller) return; // the connection changed
      setHealthWindow({ key, phase: "done", report: result });
    } catch (error) {
      if (windowAbort.current !== controller) return;
      setHealthWindow({ key, phase: "error", message: failureText((error as Error).message) });
    } finally {
      if (windowAbort.current === controller) windowAbort.current = null;
    }
  }
  /** A window trigger cancels an in-flight window read and starts a fresh one. */
  function restartWindow() {
    const controller = windowAbort.current;
    windowAbort.current = null;
    controller?.abort();
    void readWindow();
  }
  // A connection change drops window results and in-flight answers.
  useEffect(() => {
    windowRequested.current = null;
    const controller = windowAbort.current;
    windowAbort.current = null;
    controller?.abort();
    setHealthWindow(null);
  }, [reads.key]);
  // Unmounted: nothing waits for the window read.
  useEffect(() => () => {
    const controller = windowAbort.current;
    windowAbort.current = null;
    controller?.abort();
  }, []);
  // Opening Cluster on screen reads the peers once per connection, after the
  // report, even when Refresh all already supplied it. A report Refresh all
  // changes while the place is open starts nothing (peerRequested holds).
  const peersOpenReady = !disabled && !!onScreen && !!connection.group_name && !stale && !!report && report.available && isGalera(report);
  useEffect(() => {
    if (!peersOpenReady || peerRequested.current === reads.key) return;
    peerRequested.current = reads.key;
    void readPeers();
  }, [peersOpenReady, reads.key]);
  // Opening Cluster on screen measures the health window once per connection,
  // after the report, for an available Galera or PXC report only.
  const windowOpenReady = !disabled && !!onScreen && !stale && !!report && report.available && isGalera(report);
  useEffect(() => {
    if (!windowOpenReady || windowRequested.current === reads.key) return;
    windowRequested.current = reads.key;
    void readWindow();
  }, [windowOpenReady, reads.key]);
  async function load(force = false, peers: "no" | "after-report" | "after-action" = "no") {
    if (disabled) return;
    const key = reads.key;
    const read = await reads.run("cluster", "Reading the cluster…", readCluster, onReport, { force, onError: (message) => onFailure?.(reads.key, message) });
    // Unmounted meanwhile (Topology switched to another topology or a single
    // server): the old view starts nothing, its key ref still names the old connection.
    if (!mountedRef.current || reads.currentKey() !== key) return;
    // The health window follows only the place's own report reads (Refresh,
    // Retry) on an available Galera or PXC report.
    if (peers === "after-report" && read && read.report.available && isGalera(read.report)) restartWindow();
    // The peer read starts after the report and never delays it; each trigger
    // cancels an in-flight peer read and starts a fresh one. After a completed
    // action it starts even when the follow-up report read failed or was
    // superseded on this connection (read is null then), but only when the
    // action came from this connection's current Galera or PXC report: an
    // InnoDB Cluster or Group Replication action never starts Galera peer
    // logins. A fresh non-Galera report ends it. Switching connections never
    // starts an old peer read.
    if (peers === "no" || !connection.group_name) return;
    if (read && !(read.report.available && isGalera(read.report))) return;
    if (!read && (peers === "after-report" || !(report && report.available && isGalera(report)))) return;
    restartPeers();
  }
  // A routed zoom moved the place to the route's member (the shell's
  // per-place member routing): read that member once its connection is in
  // use. Until its report arrives the pending status shows; the report it
  // replaces is another connection's (other), greyed. One read per zoom and
  // connection key: a failed read keeps the map and the reason, and Refresh
  // or reopening the same route retries.
  const routedRead = useRef<{ id: number; key: string } | null>(null);
  useEffect(() => {
    if (!zoom || !zoomPending || waitingForConnection || disabled) return;
    if (routedRead.current?.id === zoom.id && routedRead.current.key === reads.key) return;
    routedRead.current = { id: zoom.id, key: reads.key };
    void load(true);
  }, [zoom?.id, zoomPending, waitingForConnection, disabled, reads.key]);
  const policy = useWritePolicy();
  // ActionReview strips the token into a separate send argument. Keep the
  // clicked catalog route with that token, outside the signed plan, so a
  // refresh or another selection cannot redirect the reviewed action.
  const reviewedTarget = useRef<{ token: string; profileId: string | null } | null>(null);
  const actions = useReviewedActions({
    connection, operation: "cluster_action",
    send: (c, plan, token, typed, progressId) => sendClusterAction(c, plan, token, typed, progressId,
      reviewedTarget.current?.token === token ? reviewedTarget.current.profileId : null),
    // The follow-up read always refreshes the report; only a completed
    // success starts the whole-cluster peer read (never a refused, failed,
    // partial or unknown outcome).
    onSent: (result) => { void load(true, result.status === "done" ? "after-action" : "no"); },
  });
  // Topology mounts this view again after a switch or an edit: it reads again
  // on mount only when the shared report of this connection predates the
  // last topology edit (a fresh one, Refresh all's say, stands).
  const seenGroupRevision = useRef(incomingBound && incomingBound.key === reads.key && reportRevision !== undefined
    ? reportRevision : groupRevision);
  const freshReport = !!incomingBound && incomingBound.key === reads.key && reportRevision !== undefined && reportRevision >= groupRevision;
  const groupChanged = seenGroupRevision.current !== groupRevision && !freshReport;
  useEffect(() => {
    if (seenGroupRevision.current === groupRevision) return;
    if (freshReport) { seenGroupRevision.current = groupRevision; return; }
    if (!onScreen || disabled) return;
    seenGroupRevision.current = groupRevision;
    void load(true);
  }, [groupRevision, freshReport, onScreen, disabled, reads.key]);
  // Reads when the place opens on screen, once per connection (viewOnScreen.ts).
  useOpenRead({ key: reads.key, reportKey: bound?.key, ready: !disabled, busy: groupChanged || !!reads.loading || reads.running(), read: () => { void load(); } });

  const isCluster = !!report && report.available && report.kind !== "none";
  const routersTab = !!report && report.kind === "innodb_cluster";
  const shownTab: ClusterTab = !routersTab && tab === "routers" ? "topology" : tab;
  const members = report?.members || [];
  const routers = report?.routers || [];
  const chosenMember = isCluster && !zoomPending && zoomKind !== "metadata" ? members.find((m) => m.key === selection.key) : undefined;
  const routerIndex = isCluster && !zoomPending && zoomKind !== "metadata" ? routers.findIndex((r, i) => routerKey(r, i) === selection.key) : -1;
  const chosenRouter = routerIndex >= 0 ? routers[routerIndex] : undefined;
  const galera = !!report && isGalera(report);
  const noun = report ? memberNoun(report) : "Member";
  // The whole-cluster read of this connection, only while it is current.
  const peersHere = peers && peers.key === reads.key ? peers : null;
  const peersReport = peersHere?.phase === "done" && peersHere.report.available ? peersHere.report : null;
  const peersByMember = new Map<string, ClusterPeer>();
  for (const p of peersReport?.peers || []) {
    if (!peerReadOnNode(p) || !p.member_key) continue;
    // The join is by member_key; when both UUIDs are known they must match
    // too, or the key belongs to a replacement node and the row stays in the
    // per-connection list only.
    const member = members.find((m) => m.key === p.member_key);
    if (member?.uuid && p.node_uuid && member.uuid !== p.node_uuid) continue;
    peersByMember.set(p.member_key, p);
  }
  const groupSize = connection.group_name ? (profiles || []).filter((p) => (p.group || "").trim() === connection.group_name).length : 0;
  // Nodes read through their saved connections (outcome read, UUID-checked):
  // the active node is the report's own, so it is not counted again.
  const peersRead = [...peersByMember.values()].filter((p) => p.outcome === "read").length;
  // The health window of this connection, only while it is current.
  const windowHere = healthWindow && healthWindow.key === reads.key ? healthWindow : null;
  const windowReport = windowHere?.phase === "done" && windowHere.report.available ? windowHere.report : null;
  // The Recovery advisor's entry among the Cluster actions: a non-Primary
  // component, or peers that were never read (or could not be read).
  const nonPrimary = galera && !!report?.cluster.component && report.cluster.component !== "Primary";
  const peersUnread = !!connection.group_name && !peersReport;
  /** A peer-read node's own row (never the local member's: the report has it). */
  const peerOf = (m: ClusterMember): ClusterPeer | undefined => {
    const p = galera && !m.local ? peersByMember.get(m.key) : undefined;
    return p && peerReadOnNode(p) ? p : undefined;
  };
  /** A node's own wsrep value: the peer row's for a peer-read node. */
  const nodeMetric = (m: ClusterMember, name: string): unknown => {
    const p = peerOf(m);
    return p ? p.metrics?.[name] : m.metrics?.[name];
  };

  // Changes only on the current report of the connection in use, with its
  // write policy known and not read-only.
  const readBlock = stale ? (other ? `This report was read on ${other}. Refresh to read the connection in use.` : "The last read failed. Refresh first.")
    : disabled ? "Reads are paused." : policy?.blocked ? policy.blocked
      : "";
  const changeBlock = readBlock || (connection.read_only ? "This connection is read-only in myflames, so changes are refused." : "");
  // An individual (non-group) connection never advertises an action whose
  // route the plan would omit (gateUngroupedRoutes).
  const allActions = useMemo(
    () => gateUngroupedRoutes(report?.actions, connection.group_name, stale ? undefined : profiles),
    [report, connection.group_name, stale, profiles]);
  const [setForm, setSetForm] = useState<{
    request: ClusterSetFormRequest; key: string; catalog: ClusterAction[]; groupRevision: number;
  } | null>(null);
  const activeSetForm = setForm && setForm.key === reads.key && setForm.catalog === allActions
    && setForm.groupRevision === groupRevision && !changeBlock && !actions.busy ? setForm.request : null;
  useEffect(() => {
    if (setForm && !activeSetForm) setSetForm(null);
  }, [setForm, activeSetForm]);
  function openSetForm(request: ClusterSetFormRequest) {
    setSetForm({ request, key: reads.key, catalog: allActions, groupRevision });
  }
  function reviewPlan(a: ClusterAction, parameters?: Record<string, unknown>) {
    void actions.review(a.id, async (c) => {
      const profileId = a.target?.profile_id ?? null;
      const plan = await planClusterAction(c, a.id, a.member_key ?? null, profileId, parameters);
      reviewedTarget.current = { token: plan.review_token || "", profileId };
      // The server still classifies and authorizes the exact reviewed call.
      // Its generic production policy's danger tone does not fit this read.
      if (a.id === "check_clusterset" && plan.action === "check_clusterset") {
        plan.policy = { ...(plan.policy || { action: "confirm", title: plan.title, text: "" }), tone: "primary" };
      }
      return plan;
    });
  }
  function start(a: ClusterAction, parameters?: Record<string, unknown>) {
    // Form choices are resolved against this render's catalog, then pass
    // through the same guards as their original action button.
    if (parameters !== undefined) {
      const latest = activeSetForm && allActions.find((entry) => entry.id === a.id);
      if (!latest) return;
      a = latest;
    }
    if ((a.id === "check_clusterset" ? readBlock : changeBlock) || actions.busy || !a.enabled) return;
    if (cs && parameters === undefined) {
      // Set-level actions with choices fill them before the review.
      const remove = /^remove_cluster_choice:(.+)$/.exec(a.id);
      if (remove) { openSetForm({ kind: "remove", name: remove[1] }); return; }
      if (/^create_replica_cluster:/.test(a.id)) { openSetForm({ kind: "create", action: a }); return; }
      if (/^set_routing_option(:|$)/.test(a.id)) { openSetForm({ kind: "routing", action: a }); return; }
      // Promotion and dissolve open their forms only when this read shows
      // the condition their choice answers: unreachable replica clusters to
      // invalidate (the PromoteForm candidates), or a cluster the dissolve
      // cannot reach (force). Without it they go straight to review.
      const promote = /^(?:set_primary_cluster|force_primary_cluster):(.+)$/.exec(a.id);
      if (promote && cs.clusters.some((c) =>
        c.role === "REPLICA" && !c.invalidated && !!c.name && c.name !== promote[1] && c.read === "failed")) {
        openSetForm({ kind: "promote", action: a });
        return;
      }
      if (/^dissolve_clusterset(:|$)/.test(a.id) && cs.clusters.some((c) => c.read === "failed")) {
        openSetForm({ kind: "dissolve", action: a });
        return;
      }
    }
    reviewPlan(a, parameters);
  }
  // Set-level changes: scope "clusterset" once the backend lane tags it;
  // today the three ClusterSet families arrive as overview actions.
  const isSetAction = (a: ClusterAction) =>
    (a.scope as string) === "clusterset" || /^(set_primary_cluster|force_primary_cluster|rejoin_cluster)(:|$)/.test(a.id);
  const setActions = cs ? allActions.filter(isSetAction) : [];
  const setDisplay = mergeRemoveChoices(setActions);
  const clusterActions = cs ? allActions.filter((a) => !isSetAction(a)) : allActions;
  const metadataActions = zoom ? mergeRemoveChoices(setActions.filter((a) => a.cluster_name === zoom.name)) : [];
  // A cluster without a route: its members from the metadata, every action
  // disabled, and the way to read it (never a new connection).
  const metadataBlock = "This cluster was not read, so no change is offered: only the ClusterSet metadata is shown.";
  const metadataMembers = zoomKind === "metadata" && zoomCluster ? zoomCluster.members || [] : [];
  const groupProfiles = connection.group_name ? profiles?.filter((p) => (p.group || "").trim() === connection.group_name) : profiles;
  const metadataUse = zoomKind === "metadata" && !stale && onSwitchConnection
    ? metadataMembers.map((m) => instanceProfile(m, groupProfiles)).find((p): p is Profile => !!p)
    : undefined;
  const metadataFix = zoomKind === "metadata" && zoom ? (
    metadataUse && onSwitchConnection ? (
      <button type="button" className="text-button cluster-use-node" onClick={() => onSwitchConnection(metadataUse.id)}>
        Use {metadataUse.name}
      </button>
    ) : connection.group_name ? (
      <p className="hint">
        Add a saved connection for a {zoom.name} member to this topology.
        {onEditGroup && !stale && (
          <> <button type="button" className="text-button cluster-edit-group" onClick={() => onEditGroup(connection.group_name!)}>Edit topology…</button></>
        )}
      </p>
    ) : (
      <p className="hint">No saved connection is a {zoom.name} member.</p>
    )
  ) : null;
  const metadataView = zoomKind === "metadata" && zoomCluster && zoom ? (
    <div className="clusterset-metadata-only">
      <p className="cluster-flow">
        {zoomCluster.read === "failed" && zoomCluster.read_error ? zoomCluster.read_error : "Metadata only: the members as the ClusterSet metadata records them; their state is read on them."}
      </p>
      {metadataFix}
      {metadataMembers.length ? (
        <ul className="clusterset-instances" aria-label={`${zoom.name} members`}>
          {metadataMembers.map((m) => (
            <li key={m.server_uuid || m.address || m.label || ""}>
              <span className="clusterset-instance-name" title={m.address || ""}>{m.label || m.address || "?"}</span>
              {m.instance_type === "read-replica" && <span className="clusterset-tag">Read replica</span>}
              {m.state && <span className="clusterset-tag">{m.state}</span>}
              {m.role && <span className="clusterset-tag">{m.role}</span>}
            </li>
          ))}
        </ul>
      ) : (
        <p className="cluster-flow">No members in the metadata read here.</p>
      )}
      {metadataActions.length > 0 && (
        <section className="cluster-actions" aria-label={`Changes for ${zoom.name}`}>
          <span className="cluster-row-label">Changes · {zoom.name}</span>
          <ActionGroup list={metadataActions} label={`Changes for ${zoom.name}`} blocked={metadataBlock}
            planning={actions.planning} busy={actions.busy} onStart={start} report={report!}
            profiles={stale ? undefined : profiles} onSwitchConnection={stale ? undefined : onSwitchConnection}
            groupName={connection.group_name} onEditGroup={stale ? undefined : onEditGroup} />
        </section>
      )}
    </div>
  ) : null;
  const setRouters = zoomKind === "metadata" && zoom ? (cs?.routers || []).filter((r) => !r.cluster_name || r.cluster_name === zoom.name) : [];
  const openClusterActions = !stale ? frame?.onClusterActions : undefined;
  const openRecovery = !stale ? frame?.onRecover : undefined;
  const memberActions = (m: ClusterMember): ReactNode => (m.actions || []).length && report ? (
    <ActionGroup list={gateUngroupedRoutes(m.actions, connection.group_name, stale ? undefined : profiles)} label={`Changes for ${m.name}`} blocked={changeBlock} planning={actions.planning}
      busy={actions.busy} onStart={start} report={report} profiles={stale ? undefined : profiles}
      onSwitchConnection={stale ? undefined : onSwitchConnection} groupName={connection.group_name}
      onEditGroup={stale ? undefined : onEditGroup} />
  ) : undefined;
  const chosenPeer = chosenMember ? peerOf(chosenMember) : undefined;
  const content: InspectorContent | null = report && chosenMember
    ? memberInspector(report, chosenMember, stale ? bound?.label || "" : null, memberActions(chosenMember), chosenPeer, openClusterActions)
    : report && chosenRouter ? routerInspector(chosenRouter, routerKey(chosenRouter, routerIndex)) : null;

  const memberColumns: Column<ClusterMember>[] = [
    // A starting width close to the names, so the flexible column leaves the
    // numbers and the address whole at 1440 px.
    { key: "name", label: noun, primary: true, flex: true, width: 150, minWidth: 140, sort: (m) => m.name, render: (m) => (
      <span className="cluster-cell-name"><span className="cluster-cell-text">{m.name}</span>{m.local && <span className="cluster-local" title={marker.title}>{marker.word}</span>}</span>) },
    { key: "state", label: "State", minWidth: 120, sort: (m) => peerOf(m)?.state || stateWord(m), render: (m) => {
      const p = peerOf(m);
      if (p) return <ClusterMark tone={peerTone(p)} label={p.state || "Read"} title={peerFlow(p)} />;
      return <ClusterMark tone={m.status as Tone} label={stateWord(m)} title={m.status_why.join(" ")} />;
    } },
    ...(galera ? [] : [{ key: "role", label: "Role", sort: (m: ClusterMember) => m.role || "", render: (m: ClusterMember) => (m.role ? ROLE_WORD[m.role] || m.role : "—") }]),
    // InnoDB Cluster names members by their address (the metadata label).
    ...(members.some((m) => memberAddress(m) !== m.name) ? [{ key: "address", label: "Address", sort: (m: ClusterMember) => memberAddress(m), render: (m: ClusterMember) => memberAddress(m) }] : []),
    { key: "version", label: "Version", sort: (m) => { const p = peerOf(m); return p ? peerEngine(report!, p) : memberEngine(report!, m); }, render: (m) => {
      const p = peerOf(m);
      if (p) return <span title={peerEngineFull(report!, p)}>{peerEngine(report!, p)}</span>;
      return memberEngine(report!, m)
        ? <span title={memberEngineFull(report!, m)}>{memberEngine(report!, m)}</span> : <span title="Read on that node">—</span>;
    } },
    ...(galera ? [
      { key: "recv", label: "Receive queue", num: true, title: "wsrep_local_recv_queue (each node's own)", sort: (m: ClusterMember) => num(nodeMetric(m, "local_recv_queue")), render: (m: ClusterMember) => numCell(nodeMetric(m, "local_recv_queue")) },
      { key: "send", label: "Send queue", num: true, title: "wsrep_local_send_queue (each node's own)", sort: (m: ClusterMember) => num(nodeMetric(m, "local_send_queue")), render: (m: ClusterMember) => numCell(nodeMetric(m, "local_send_queue")) },
      { key: "paused", label: "Flow control paused", num: true, title: `${GLOSSARY.flow} (wsrep_flow_control_paused, each node's own)`, sort: (m: ClusterMember) => num(nodeMetric(m, "flow_control_paused")), render: (m: ClusterMember) => {
        const v = nodeMetric(m, "flow_control_paused");
        return typeof v === "number" ? flowPercent(v) : "—";
      } },
      { key: "cert", label: "Cert failures", num: true, title: "wsrep_local_cert_failures: the node's own transactions rolled back by certification, cumulative (each node's own)", sort: (m: ClusterMember) => num(nodeMetric(m, "local_cert_failures")), render: (m: ClusterMember) => numCell(nodeMetric(m, "local_cert_failures")) },
      ...(report?.kind === "pxc" ? [{ key: "segment", label: "Segment", num: true, title: "gmcast segment (pxc_cluster_view)", sort: (m: ClusterMember) => m.segment ?? null, render: (m: ClusterMember) => m.segment ?? "—" }] : []),
    ] : [
      { key: "queue", label: "Certification queue", num: true, title: "COUNT_TRANSACTIONS_IN_QUEUE (now): transactions waiting for conflict checks", sort: (m: ClusterMember) => num(m.metrics.transactions_in_queue), render: (m: ClusterMember) => numCell(m.metrics.transactions_in_queue) },
      { key: "applier", label: "Applier queue", num: true, title: "COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE (now): certified transactions waiting to be applied", sort: (m: ClusterMember) => num(m.metrics.applier_queue), render: (m: ClusterMember) => numCell(m.metrics.applier_queue) },
      { key: "conflicts", label: "Conflicts", num: true, title: "COUNT_CONFLICTS_DETECTED (cumulative)", sort: (m: ClusterMember) => num(m.metrics.conflicts_detected), render: (m: ClusterMember) => numCell(m.metrics.conflicts_detected) },
      { key: "applied", label: "Remote applied", num: true, title: "COUNT_TRANSACTIONS_REMOTE_APPLIED (cumulative)", sort: (m: ClusterMember) => num(m.metrics.remote_applied), render: (m: ClusterMember) => numCell(m.metrics.remote_applied) },
      { key: "rollback", label: "Local rollbacks", num: true, title: "COUNT_TRANSACTIONS_LOCAL_ROLLBACK (cumulative)", sort: (m: ClusterMember) => num(m.metrics.local_rollback), render: (m: ClusterMember) => numCell(m.metrics.local_rollback) },
    ]),
  ];
  const copyNote = "Read from this member's metadata copy, which may be out of date: it left the group.";
  const routerColumns: Column<ClusterRouter>[] = [
    { key: "name", label: "Router", primary: true, flex: true, sort: (r) => r.name || r.address || "", render: (r) => r.name || r.address || "Router" },
    // A router bootstrapped without --name is named by its host alone.
    ...(routers.some((r) => r.name) ? [{ key: "address", label: "Host", sort: (r: ClusterRouter) => r.address || "", render: (r: ClusterRouter) => r.address || "—" }] : []),
    { key: "version", label: "Version", sort: (r) => r.version || "", render: (r) => [r.product, r.version].filter(Boolean).join(" ") || "—" },
    { key: "rw", label: "RW port", num: true, title: "Read-write port: MySQL Router sends it to the primary", sort: (r) => r.ports.RWEndpoint || "", render: (r) => r.ports.RWEndpoint || "—" },
    { key: "ro", label: "RO port", num: true, title: "Read-only port: MySQL Router sends it to the secondaries", sort: (r) => r.ports.ROEndpoint || "", render: (r) => r.ports.ROEndpoint || "—" },
    { key: "split", label: "RW split port", num: true, title: "Read/write splitting port: reads to secondaries, writes to the primary", sort: (r) => r.ports.RWSplitEndpoint || "", render: (r) => r.ports.RWSplitEndpoint || "—" },
    { key: "checkin", label: "Last check-in", sort: (r) => r.last_check_in_age_s, render: (r) => r.last_check_in
      ? <span title={`${r.last_check_in_utc ? utcText(r.last_check_in_utc) : `${r.last_check_in} (server time)`}. MySQL Router writes it periodically, on the writable member; it is shown, not judged.${r.from_local_copy ? ` ${copyNote}` : ""}`}>
        {ageText(r.last_check_in_age_s) || r.last_check_in}{r.from_local_copy ? " · this member's copy" : ""}</span> : "Not recorded" },
  ];

  const tiles = report && isCluster ? clusterTiles(report, stale, peersRead, windowReport) : null;
  // The group's findings and the health window's findings speak for nodes and
  // moments the report's own verdict does not cover: the summary tone folds
  // them in (an OK report with a Watch across the group reads Watch).
  const groupTone = worst([
    ...(peersReport?.findings || []).map((f) => f.status as Tone),
    ...(windowReport?.findings || []).map((f) => f.status as Tone),
  ]);
  const tone: Tone | undefined = !report || !isCluster ? (report && !report.available ? "unknown" : undefined)
    : groupTone ? worst([report.status as Tone, groupTone]) : report.status;
  const failed = current ? failureText(current.message) : reads.error && !onFailure ? failureText(reads.error) : zoomMismatch;
  // The window's findings replace the report findings they supersede (the
  // window's cover now; the report's cover since the last status reset).
  const superseded = new Set(windowReport?.supersedes || []);
  const shownFindings = isCluster && shownTab !== "routers"
    ? (superseded.size ? report!.findings.filter((f) => !superseded.has(f.id)) : report!.findings) : [];
  const findings = shownFindings.length > 0 ? (
    <FindingList key={bound?.key} findings={shownFindings} names={new Map(report!.members.map((m) => [m.key, m.name]))} selection={selection} label="Findings" />
  ) : null;
  // The group's own findings, beside the Cluster findings and marked as read
  // across the group. Server text renders as text only.
  const peerFindings = isCluster && peersReport && (peersReport.findings || []).length > 0 && shownTab !== "routers" ? (
    <div className="cluster-peer-findings" key={`peer-findings:${bound?.key}`}>
      <span className="cluster-row-label">Read across the topology</span>
      <FindingList findings={peersReport.findings || []} names={new Map(report!.members.map((m) => [m.key, m.name]))}
        selection={selection} label="Findings read across the topology" />
    </div>
  ) : null;
  // The compact "Last N s" block (U-4: one section, metrics then its
  // findings, not two headings): rates, the incremental-transfer estimate and
  // latency, with the since-start values kept as context. The headline is one
  // plain sentence; the full summary stays behind "How this is estimated" (U-2).
  const windowBlock = galera && windowReport && showClusterSummary ? (
    <section className="cluster-window" aria-label={`Last ${intervalText(windowReport.interval_s)}`}>
      <span className="cluster-row-label">Last {intervalText(windowReport.interval_s)}</span>
      <Fields rows={windowRows(windowReport)} />
      <WindowIst ist={windowReport.ist || null} />
      {latencyText(windowReport) && (
        <p className="cluster-window-latency" title={windowReport.latency?.note}>{latencyText(windowReport)}</p>
      )}
      {(windowReport.findings || []).length > 0 && shownTab !== "routers" && (
        <div className="cluster-window-findings" key={`window-findings:${bound?.key}`}>
          <FindingList findings={windowReport.findings || []} names={new Map(report!.members.map((m) => [m.key, m.name]))}
            selection={selection} label={`Findings of the last ${intervalText(windowReport.interval_s)}`} />
        </div>
      )}
    </section>
  ) : null;
  const summaryNotes = useMemo(() => {
    if (!report) return undefined;
    const list = [...report.notes];
    if (isGalera(report) && !list.some((n) => /Each other node's state and queues are read on that node/i.test(n))) {
      list.push("Each other node's state and queues are read on that node; connect to it to inspect.");
    }
    return list.length ? list : undefined;
  }, [report]);
  const isProxySql = !!report && (report.server_product === "ProxySQL Admin" || /ProxySQL Admin interface/i.test(report.message || ""));
  const isReadyset = !!report && (report.readyset_hint === true || report.server_product === "Readyset" || /Readyset/i.test(report.message || ""));
  // Each table keeps its own column layout (ColumnStoreContext, saved with
  // the workspace): Galera and PXC Nodes, Group Replication Members and
  // Routers have different columns, so each has its own id and instance.
  const membersTable = galera ? "cluster.nodes" : "cluster.members";
  const sections = isCluster ? (
    <Segmented<ClusterTab>
      label="Cluster sections"
      value={shownTab}
      onChange={onTab}
      options={[
        { value: "topology", label: frame ? "Overview" : "Topology", title: galera ? "The nodes in the component, as this node sees them" : `The members joined to the group${routersTab ? ", read replicas and routers" : ""}` },
        { value: "members", label: `${noun}s`, title: `Every ${noun.toLowerCase()} with its state${galera ? "" : ", role"} and queues` },
        ...(routersTab ? [{ value: "routers" as ClusterTab, label: "Routers", title: "MySQL Router instances registered in the metadata", count: routers.length }] : []),
      ]}
    />
  ) : undefined;
  return (
    <>
    <ViewLayout id={frame?.id ?? "cluster"} title={frame?.title ?? "Cluster"} className={`cluster-view${frame ? " is-framed" : ""}${failedOver ? " is-stale" : ""}`} onRefresh={() => { void load(false, "after-report"); }} refreshDisabled={disabled}
      loading={!!reads.loading || restoring} otherConnection={other} inspector={content}
      inspectorEmpty={<p>Select a {noun.toLowerCase()} to see its state, role, queues and where each value comes from.</p>}
      controls={frame?.tabs ?? sections}
      info={<>
        <p>The cluster the connection in use belongs to: MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, MySQL InnoDB Cluster or Group Replication. Members are shown as this server sees them.</p>
        <p>Galera exposes only the connected node's own state, so the other nodes are listed in the component without a verdict: connect to a node to inspect it. Percona XtraDB Cluster names every node's state.</p>
        <p>OK: quorum, and every expected member present and healthy. Watch: quorum holds but a member is missing or in transition, or one more failure would stop the cluster. Problem: no quorum, a member in error, or the connected member cannot see the group.</p>
        <p>Opening it reads; nothing changes. A member's inspector offers the changes that do what they say on that server: make a secondary the primary, stop or start Group Replication on the connected member, and on MariaDB Galera desync, resync or bootstrap a Primary component on the connected node. Each one shows the exact statement, asks first, and is recorded in the Audit log.</p>
        <p>Motion on the topology shows healthy group membership as last read; it does not measure traffic or throughput. Members that are not healthy stay still, and your system’s reduced motion setting turns motion off.</p>
      </>}
      status={<>
        {/* One loading line for this view's read and the shell's restore read
            (main.tsx), which can join the same request; Stop stops both. */}
        <ViewStatus loading={reads.loading || (restoring ? "Reading the cluster…" : undefined) || (actions.planning ? "Reading the member for review…" : undefined)} error={failed || actions.error}
          onStop={reads.loading || restoring ? () => { reads.stop(); onStopRestore?.(); } : undefined} onRetry={failed && !actions.error ? () => { void load(true, "after-report"); } : undefined} doneAt={reads.doneAt} />
        {peersHere?.phase === "reading" && (
          <p className="cluster-peers-status" role="status">
            Reading {groupSize ? plural(groupSize, "topology member") : "topology members"}…
            <button type="button" className="text-button cluster-peers-stop" onClick={stopPeers}>Stop</button>
          </p>
        )}
        {peersHere?.phase === "stopped" && (
          <p className="cluster-peers-status" role="status">
            Stopped: the topology members were not read.
            <button type="button" className="text-button" onClick={() => { void readPeers(); }}>Read them</button>
          </p>
        )}
        {peersHere?.phase === "error" && (
          <p className="cluster-peers-status" role="status">
            The topology members could not be read: {peersHere.message}
            <button type="button" className="text-button" onClick={() => { void readPeers(); }}>Retry</button>
          </p>
        )}
        {peersHere?.phase === "done" && !peersHere.report.available && (
          <p className="cluster-peers-status" role="status">{peersHere.report.message || "The topology members were not read."}</p>
        )}
        {windowHere?.phase === "reading" && (
          <p className="cluster-window-status" role="status"><span className="cluster-window-busy" aria-hidden="true" />Measuring the last 5 s…</p>
        )}
        {windowHere?.phase === "done" && !windowHere.report.available && (
          <p className="cluster-window-status" role="status">{windowHere.report.message || "The health window was not measured."}</p>
        )}
        {windowHere?.phase === "error" && (
          <p className="cluster-window-status" role="status">The health window could not be read: {windowHere.message}</p>
        )}
        {actions.result && <ActionResult shown={actions.result} onClose={actions.clearResult} />}
        {/* Close leaves progress here even while the inspector hides the list. */}
        {actions.sheet}
      </>}>
      {frame?.lead}
      {frame?.tabs && sections && <div className="cluster-framed-sections">{sections}</div>}
      {report ? <>
        {failedOver && (
          <div className="gate other-connection cluster-stale" role="note">
            <p>Last read {readAt(report)}; the read since failed. Refresh to try again.</p>
          </div>
        )}
        {showClusterSummary && (
          <SummaryLine tone={tone} toneLabel={!report.available ? "Not available" : report.status === "unknown" ? "Not judged" : undefined}
            notes={summaryNotes}
            notesTitle="Notes: where the values come from, what this server cannot see, and engine differences">
            {summaryText(report, stale)}
          </SummaryLine>
        )}
        {showClusterSummary && isCluster && !stale && !!identityText(report, connection.group_name) && <p className="cluster-identity">{identityText(report, connection.group_name)}</p>}
        {!report.available ? (
          <>
            <PrerequisiteGate>{deniedText(report.message)}</PrerequisiteGate>
            {typeof report.grant_sql === "string" && report.grant_sql.length > 0 && (
              <div className="cluster-denied-grant">
                <Commands text={report.grant_sql} label="Grant to read cluster status" />
                <p className="hint">Run it as an administrator, then Refresh.</p>
              </div>
            )}
          </>
        ) : report.kind === "none" ? (
          <>
            {report.connection_group && (
              <ConnectionGroupBar
                group={report.connection_group}
                connection={connection}
                profiles={profiles}
                disabled={disabled || stale}
                onReload={() => load(true)}
              />
            )}
            {isProxySql ? (
              <EmptyState
                icon="cluster"
                title="Not part of a cluster"
                action={!other && onOpenProxySql ? <ToolbarButton primary onClick={onOpenProxySql}>Open ProxySQL</ToolbarButton> : undefined}
              >
                This connection is a ProxySQL Admin interface.
              </EmptyState>
            ) : isReadyset ? (
              <EmptyState
                icon="cluster"
                title="Not part of a cluster"
                action={!other && onOpenReadyset ? <ToolbarButton primary onClick={onOpenReadyset}>Open Readyset</ToolbarButton> : undefined}
              >
                This connection is a Readyset cache instance.
              </EmptyState>
            ) : (
              <EmptyState icon="cluster" title="Not part of a cluster">
                {notClusterReason(report.message)} myflames reads MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster and MySQL InnoDB Cluster (and Group Replication without InnoDB Cluster).
              </EmptyState>
            )}
          </>
        ) : <>
          {/* Zoomed into a ClusterSet cluster: the way back to the set map. */}
          {cs && zoom && (
            <div className="clusterset-breadcrumb">
              <span className="clusterset-crumb">ClusterSet {cs.name || "(unnamed)"} › {zoom.name}</span>
              <button type="button" className="text-button clusterset-zoom-out" onClick={zoomOut}
                title={`Back to the ClusterSet map (${shortcut("↑")})`}>
                Zoom out <kbd>{shortcut("↑")}</kbd>
              </button>
            </div>
          )}
          {/* Not OK: what is wrong comes first, above the tiles. */}
          {showClusterSummary && report.status !== "ok" && <>{findings}{peerFindings}</>}
          {showClusterSummary && tiles}
          {windowBlock}
          {showClusterSummary && report.status === "ok" && <>{findings}{peerFindings}</>}
          {shownTab === "topology" ? (
            cs && !zoom ? (
              <div className="clusterset-zoom" key="set-map">
                <ConnectionGroupBar
                  group={report.connection_group}
                  connection={connection}
                  profiles={profiles}
                  disabled={disabled || stale}
                  onReload={() => load(true)}
                />
                {setDisplay.length > 0 && (
                  <section className="cluster-actions" aria-label="ClusterSet changes">
                    <span className="cluster-row-label">Changes · the ClusterSet</span>
                    <ActionGroup list={setDisplay} label="Changes for the ClusterSet" blocked={changeBlock} readBlocked={readBlock}
                      planning={actions.planning} busy={actions.busy} onStart={start} report={report}
                      profiles={stale ? undefined : profiles} onSwitchConnection={stale ? undefined : onSwitchConnection}
                      groupName={connection.group_name}
                      onEditGroup={stale ? undefined : onEditGroup} />
                  </section>
                )}
                {activeSetForm && (
                  <ClusterSetActionForm request={activeSetForm} catalog={setActions} cs={cs}
                    onCancel={() => setSetForm(null)}
                    onReview={(action, parameters) => { setSetForm(null); start(action, parameters); }} />
                )}
                <ClusterSetMap cs={cs} onOpen={openCluster} current={!stale} />
              </div>
            ) : cs && zoom ? (
              <div className="clusterset-zoom" key={`zoom-${zoom.name}`}>
                {zoomPending ? pendingStatus : metadataView || (
                  <>
                    <ConnectionGroupBar
                      group={report.connection_group}
                      connection={connection}
                      profiles={profiles}
                      disabled={disabled || stale}
                      onReload={() => load(true)}
                    />
                    <ClusterTopology report={report} selection={selection} marker={marker}
                      profiles={!stale ? profiles : undefined} onSwitchConnection={!stale ? onSwitchConnection : undefined}
                      onOpenReadyset={!stale ? onOpenReadyset : undefined} onOpenProxySql={!stale ? onOpenProxySql : undefined}
                      groupName={!stale ? connection.group_name : undefined} />
                  </>
                )}
              </div>
            ) : (
              <>
                <ConnectionGroupBar
                  group={report.connection_group}
                  connection={connection}
                  profiles={profiles}
                  disabled={disabled || stale}
                  onReload={() => load(true)}
                />
                <ClusterTopology report={report} selection={selection} marker={marker}
                  profiles={!stale ? profiles : undefined} onSwitchConnection={!stale ? onSwitchConnection : undefined}
                  onOpenReadyset={!stale ? onOpenReadyset : undefined} onOpenProxySql={!stale ? onOpenProxySql : undefined}
                  groupName={!stale ? connection.group_name : undefined} peers={peersByMember} />
                {/* The whole-cluster read: each saved connection, read or not and why. */}
                {galera && connection.group_name && peersReport && (
                  <section className="cluster-peers" aria-label="Each node's own read through the topology">
                    <span className="cluster-row-label">Each node's own read · {connection.group_name}</span>
                    <ul>
                      {(peersReport.peers || []).map((p) => (
                        <li key={p.profile_id || p.profile_name || ""} data-outcome={p.outcome}>
                          <span className="cluster-peer-name">{p.profile_name || p.profile_id || "Saved connection"}</span>
                          <span className="cluster-peer-message">{peerLine(p)}</span>
                        </li>
                      ))}
                    </ul>
                    {(peersReport.notes || []).map((note, i) => <p key={i} className="hint">{note}</p>)}
                  </section>
                )}
              </>
            )
          ) : shownTab === "members" ? (
            zoomPending ? pendingStatus : zoomKind === "metadata" && zoomCluster ? (
              <DataTable key="clusterset.members" id="clusterset.members" label={`${zoom?.name || "Cluster"} members`}
                columns={metadataMemberColumns} rows={metadataMembers}
                rowKey={(m) => m.server_uuid || m.address || m.label || ""} selection={metadataSelection} />
            ) : (
              <DataTable key={membersTable} id={membersTable} label={`Cluster ${noun.toLowerCase()}s`} columns={memberColumns} rows={members} rowKey={memberKey} selection={selection} />
            )
          ) : (
            zoomPending ? pendingStatus : zoomKind === "metadata" && zoom ? (
              setRouters.length ? (
                <ul className="clusterset-plain" aria-label="Routers, stored configuration">
                  {setRouters.map((r, i) => (
                    <li key={r.id ?? i}>
                      {r.name || r.address || "Router"}
                      {typeof r.options?.target_cluster === "string" && r.options.target_cluster ? ` → ${r.options.target_cluster}` : ""}
                    </li>
                  ))}
                </ul>
              ) : <EmptyState icon="cluster" title="No routers recorded">No MySQL Router is recorded for {zoom.name} in the ClusterSet metadata.</EmptyState>
            ) : routers.length ? (
              <DataTable key="cluster.routers" id="cluster.routers" label="Routers" columns={routerColumns} rows={routers} rowKey={(r) => routerKey(r, routers.indexOf(r))} selection={selection} />
            ) : <EmptyState icon="cluster" title="No routers registered">No MySQL Router is registered for this cluster in the InnoDB Cluster metadata.</EmptyState>
          )}
          {/* Every cluster-wide change, always: the mode switches and, in a
              ClusterSet zoomed into a cluster, this cluster's changes (the
              ClusterSet changes stay on the set map), each enabled or with
              its reason and fix. Below the tab content so the first screen
              stays the cluster's state. */}
          {clusterActions.length > 0 && (!cs || (!!zoom && zoomKind !== "metadata" && !zoomPending)) && (
            <section className="cluster-actions" aria-label="Cluster changes">
              <span className="cluster-row-label">Changes · the whole cluster</span>
              <ActionGroup list={clusterActions} label="Changes for the cluster" blocked={changeBlock} readBlocked={readBlock}
                planning={actions.planning} busy={actions.busy} onStart={start} report={report}
                profiles={stale ? undefined : profiles} onSwitchConnection={stale ? undefined : onSwitchConnection}
                groupName={connection.group_name}
                onEditGroup={stale ? undefined : onEditGroup} />
            </section>
          )}
          {openClusterActions && (!cs || (!!zoom && zoomKind !== "metadata" && !zoomPending)) && (
            <section className="cluster-actions cluster-service-pointer" aria-label="Service commands">
              <span className="cluster-row-label">Service commands · the whole cluster</span>
              <button type="button" className="button" onClick={openClusterActions}>
                Cluster actions…
              </button>
            </section>
          )}
          {/* Recovery advice compares every node, so it needs a Group
              connection. It is offered among the Cluster actions when the
              component is non-Primary or the group's peers are unread, and
              opens the Recovery advisor on the Cluster actions tab. */}
          {galera && !!openRecovery && !!connection.group_name && (nonPrimary || peersUnread) && (!cs || (!!zoom && zoomKind !== "metadata" && !zoomPending)) && (
            <section className="cluster-actions cluster-recovery-entry" aria-label="Recovery advisor">
              <button type="button" className="button cluster-recovery-open" disabled={disabled} onClick={openRecovery}>
                Recovery advisor…
              </button>
            </section>
          )}
        </>}
      </> : reads.loading ? null : failed ? (
        <EmptyState icon="cluster" title="Could not read the cluster" action={<>
          <ToolbarButton primary disabled={disabled} onClick={() => { void load(false, "after-report"); }}>Retry</ToolbarButton>
          {/* When every node is down the report read fails: the Recovery
              advisor (Galera, PXC, or a topology never read) and the Cluster
              actions tab (a topology whose cluster kind is known) are the way in. */}
          {openRecovery && (
            <ToolbarButton disabled={disabled} className="cluster-recovery-open" onClick={openRecovery}>Recover a stopped cluster…</ToolbarButton>
          )}
          {openClusterActions && (
            <ToolbarButton disabled={disabled} onClick={openClusterActions}>Cluster actions…</ToolbarButton>
          )}
        </>}>
          {failed}
        </EmptyState>
      ) : (
        <EmptyState icon="cluster" title="Read the cluster" action={<ToolbarButton primary disabled={disabled} onClick={() => { void load(); }}>Load</ToolbarButton>}>
          The cluster the connection in use belongs to, its members and their state. Reading changes nothing.
        </EmptyState>
      )}
    </ViewLayout>
    </>
  );
}

/** An account that cannot read: the reason in one sentence, without the
 * client's error text (kept in the CLI and JSON). Never parses SQL out of the
 * error message; any advisory GRANT comes from report.grant_sql. */
function deniedText(message: string | null): string {
  const text = message || "Cluster status is not available for this connection.";
  const reason = text.split(/:\s*(?:mysql client exited \d+:\s*)?ERROR \d+/)[0].replace(/\s*$/, "");
  return reason.endsWith(".") ? reason : `${reason}.`;
}

/** The backend's sentence without its "Not part of a cluster:" lead, which the title already says. */
function notClusterReason(message: string | null): string {
  const text = (message || "").replace(/^Not part of a cluster:\s*/, "");
  // An identifier (wsrep_on) keeps its case.
  return !text || /^\S*_/.test(text) ? text : text.charAt(0).toUpperCase() + text.slice(1);
}

function num(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}
function numCell(value: unknown) {
  return typeof value === "number" ? value.toLocaleString() : "—";
}
/** The flow-control tile (U-1): the health window's value leads when the
 * window was measured ("26% last 5 s"), with the since-start value as the
 * second line; otherwise the since-start value alone, as before. */
function FlowTile({ report, window }: { report: ClusterReport; window: ClusterWindowReport | null }) {
  const since = flowPercent(report.galera?.metrics?.flow_control_paused);
  const windowValue = window && typeof window.rates?.flow_control_paused === "number"
    ? `${flowPercent(window.rates.flow_control_paused)} last ${intervalText(window.interval_s)}` : null;
  const queue = report.galera?.metrics?.local_recv_queue ?? "unknown";
  return (
    <MetricTile rowKey="flow" label="Flow control paused" value={windowValue || since}
      attrs={{ title: `${GLOSSARY.flow} wsrep_flow_control_paused on this node.${windowValue ? " The value covers the measured window; the second line is since the last status reset or start." : " Since the last status reset or start."}` }}
      trend={<span className="tile-hint">{windowValue ? `Since start ${since} · receive queue ${queue}` : `Receive queue ${queue}`}</span>} />
  );
}
function worst(tones: Tone[]): Tone | undefined {
  return tones.includes("problem") ? "problem" : tones.includes("watch") ? "watch" : undefined;
}

function clusterTiles(report: ClusterReport, stale: boolean, peersRead = 0, window: ClusterWindowReport | null = null) {
  const c = report.cluster;
  const me = report.members.find((m) => m.local);
  const galera = isGalera(report);
  const s = report.summary;
  const counts = [
    s.watch ? `${s.watch} to watch` : "",
    s.problem ? plural(s.problem, "problem") : "",
  ].filter(Boolean);
  const blind = blindMember(report) || (me && isReadReplica(me) ? me : null);
  // Quorum and failures tolerated carry their own tone: no majority is a
  // problem, one more failure away from losing it a watch.
  const quorumTone: Tone | undefined = c.quorum === false ? "problem" : c.quorum && c.failures_tolerated === 0 ? "watch" : undefined;
  // A member that cannot see the group (a read replica, or this member out of
  // it) never claims quorum: both stay unknown, with the reason.
  const unseen = !galera && c.quorum === null && blind
    ? isReadReplica(blind) ? "A read replica is not a group member, so it cannot see the group's quorum." : "This member is not in the group, so it cannot see the group's quorum."
    : "";
  const tolerance = c.failures_tolerated !== null ? <span className="tile-hint">{`Tolerates ${plural(c.failures_tolerated, "failure")}`}</span>
    : unseen ? <span className="tile-hint">Failures tolerated unknown</span> : undefined;
  let membersTile;
  if (galera) {
    const judged = s.members - s.unknown;
    // Nodes read anywhere: the active node and each peer read through its own
    // saved connection, over the report's members.
    const read = judged + peersRead;
    const short = c.size !== null && !!c.expected_size && c.size < c.expected_size;
    const readText = peersRead
      ? (read >= s.members ? "Every node read" : `${read} of ${plural(s.members, "node")} read`)
      : (s.unknown ? `${judged} inspected here` : "");
    membersTile = (
      <MetricTile rowKey="members" label="Nodes" value={c.size === null ? "Unknown" : c.size.toLocaleString()}
        unit={c.expected_size && c.expected_size !== c.size ? `of ${c.expected_size} configured` : "in component"}
        tone={worst([...report.members.map((m) => m.status as Tone), ...(short ? ["watch" as Tone] : [])])}
        trend={<span className="tile-hint">{[readText, ...counts].filter(Boolean).join(" · ") || (peersRead ? "Every node read" : "Every node inspected here")}</span>} />
    );
  } else if (blind) {
    membersTile = (
      <MetricTile rowKey="members" label="Members" value="Not visible" unit={c.expected_size ? `${c.expected_size} in metadata` : undefined}
        trend={<span className="tile-hint">{isReadReplica(blind) ? "A read replica is not in the group" : "This member is not in the group"}</span>} />
    );
  } else {
    const group = report.members.filter((m) => m.state_source === "replication_group_members");
    const online = group.filter((m) => m.state === "ONLINE").length;
    const total = Math.max(c.expected_size || 0, group.length);
    membersTile = (
      <MetricTile rowKey="members" label="Members" value={online.toLocaleString()} unit={`of ${total} ONLINE`}
        tone={worst(report.members.map((m) => m.status as Tone))}
        trend={counts.length ? <span className="tile-hint">{counts.join(" · ")}</span> : undefined} />
    );
  }
  return (
    <section className="cluster-tiles cluster-place-tiles" aria-label="Cluster summary">
      <TileGrid label="Cluster summary">
        {galera ? (
          <MetricTile rowKey="component" label="Component" value={c.component ? c.component.replace(/^non-/, "Non-") : "Unknown"}
            tone={quorumTone} toneLabel={c.quorum === false ? "No quorum" : undefined} trend={tolerance}
            attrs={{ title: `${GLOSSARY.component} ${GLOSSARY.tolerates}${c.failures_tolerated !== null ? " Assumes equal pc.weight." : ""}` }} />
        ) : (
          <MetricTile rowKey="quorum" label="Quorum" value={c.quorum === null ? "Not visible" : c.quorum ? "Yes" : "No"}
            tone={quorumTone} trend={tolerance} attrs={{ title: unseen ? `${unseen} ${GLOSSARY.tolerates}` : GLOSSARY.tolerates }} />
        )}
        {membersTile}
        <MetricTile rowKey="this" label={stale ? "Read from" : galera ? "This node" : me && isReadReplica(me) ? "This server" : "This member"} value={me ? stateWord(me) : "Not found"}
          tone={me && me.status !== "ok" && me.status !== "unknown" ? (me.status as Tone) : undefined}
          trend={me && (stale || (!galera && me.role)) ? <span className="tile-hint">{[stale ? me.name : "", !galera && me.role ? ROLE_WORD[me.role] || me.role : ""].filter(Boolean).join(" · ")}</span> : undefined} />
        {galera ? (
          <FlowTile report={report} window={window} />
        ) : (
          <MetricTile rowKey="topology" label="Mode" value={c.topology === "multi_primary" ? "Multi-primary" : c.topology === "single_primary" ? "Single-primary" : "Unknown"}
            trend={report.kind === "innodb_cluster" ? <span className="tile-hint">{plural(report.routers.length, "router")}</span> : undefined} />
        )}
      </TileGrid>
    </section>
  );
}

function memberInspector(report: ClusterReport, m: ClusterMember, readOn: string | null, actions?: ReactNode, peer?: ClusterPeer, onClusterActions?: () => void): InspectorContent {
  // A peer-read node shows its own read: state, cluster status, desync, last
  // committed, provider version and queues, and where the read happened.
  const source = peer && peerReadOnNode(peer) ? peer : null;
  const metrics = source
    ? Object.entries(source.metrics || {}).filter(([k, v]) => k in METRIC_LABELS && k !== "local_state_comment" && v !== null && v !== undefined)
    : Object.entries(m.metrics || {}).filter(([k]) => k in METRIC_LABELS && k !== "local_state_comment");
  const g = report.galera;
  const galera = isGalera(report);
  const flow = source ? peerFlow(source) : memberFlow(report, m);
  const whys = source ? [] : m.status_why;
  return {
    key: m.key,
    title: m.name,
    meta: source ? <ClusterMark tone={peerTone(source)} label={source.state || "Read"} /> : <ClusterMark tone={m.status as Tone} label={stateWord(m)} />,
    actions,
    body: <>
      <InspectorSection title={memberNoun(report)}>
        <Fields rows={[
          source ? ["Read from", `Read on ${source.profile_name || "its saved connection"} through the topology`] as [string, ReactNode]
            : ["Read from", m.state_source ? SOURCE_TEXT[m.state_source] || m.state_source : "Not readable from this server"] as [string, ReactNode],
          !source && !!m.pxc_status && m.state_source === "pxc_cluster_view" && ["pxc_cluster_view STATUS", m.pxc_status],
          !!source?.cluster_status && ["Cluster status", source.cluster_status],
          !!m.role && ["Role", ROLE_WORD[m.role] || m.role],
          ["Address", memberAddress(m)],
          ["Version", source ? peerEngineFull(report, source) : memberEngineFull(report, m) || "Not visible here"],
          !!source && source.desync !== null && ["wsrep_desync", source.desync ? "ON" : "OFF"],
          !!source && typeof source.last_committed === "number" && ["Last committed seqno", source.last_committed.toLocaleString()],
          !!source?.provider_version && ["Galera provider", source.provider_version],
          !!m.uuid && ["UUID", <code className="ops-wrap">{m.uuid}</code>],
          m.local && (readOn ? ["Report read on", readOn] : ["This connection", "Yes"]),
          !!m.label && m.label !== m.name && ["Metadata label", m.label],
          !!m.communication_stack && ["Communication stack", m.communication_stack],
          m.segment !== undefined && m.segment !== null && ["Segment", String(m.segment)],
        ]} />
        {whys.map((s, i) => <p key={i}>{s}</p>)}
        {(source?.notes || []).map((s, i) => <p key={`peer-note-${i}`} className="hint">{s}</p>)}
        {!whys.some((s) => s.includes(flow)) && <p className="hint">{flow}</p>}
      </InspectorSection>
      {onClusterActions && (
        <InspectorSection title="Service commands">
          <p className="cluster-service-pointer-note">Restart, stop and start this node from Cluster actions.</p>
          <button type="button" className="button" onClick={onClusterActions}>Cluster actions…</button>
        </InspectorSection>
      )}
      {metrics.length > 0 && (
        <InspectorSection title={galera
          ? source ? `This node's wsrep status · read on ${source.profile_name || "its saved connection"}` : "This node's wsrep status"
          : m.state_source === "replication_channel" ? "Replication channel" : "Group Replication counters"}>
          <Fields rows={metrics.map(([k, v]) => [METRIC_LABELS[k], metricText(k, v)] as [string, string])} />
          <p className="hint">{galera
            ? source ? "Read on that node; averages and flow control cover the time since its provider's statistics were last reset or since start."
              : "Averages and flow control cover the time since the provider's statistics were last reset or since start."
            : m.state_source === "replication_channel" ? "Read on this read replica; the Replication place shows the channel in detail."
              : "Queue lengths and rows validating are current; the other counts are cumulative. Another member's numbers are the ones it last sent to this member."}</p>
        </InspectorSection>
      )}
      {m.local && g && (
        <InspectorSection title="Node settings">
          <Fields rows={[
            !!g.wsrep_on && ["wsrep_on", g.wsrep_on],
            ["wsrep_node_name", g.node_name || "Not set"],
            ["wsrep_node_address", g.node_address || "Not set"],
            ["wsrep_cluster_address", g.cluster_address || "Not set"],
            ["wsrep_desync", g.desync || "Not set"],
            !!g.pxc_strict_mode && ["pxc_strict_mode", g.pxc_strict_mode],
            !!g.pxc_maint_mode && ["pxc_maint_mode", g.pxc_maint_mode],
            !!report.cluster.provider?.version && ["Galera provider", `${report.cluster.provider?.name || "Galera"} ${report.cluster.provider?.version}`],
          ]} />
        </InspectorSection>
      )}
    </>,
  };
}

function routerInspector(r: ClusterRouter, key: string): InspectorContent {
  return {
    key,
    title: r.name || r.address || "Router",
    meta: <ClusterMark tone="unknown" label="Not judged" />,
    body: <>
      <InspectorSection title="Router">
        <Fields rows={[
          ["Host", r.address || "Not recorded"],
          ["Product", [r.product, r.version].filter(Boolean).join(" ") || "Not recorded"],
          !!r.ports.RWEndpoint && ["Read-write port", r.ports.RWEndpoint],
          !!r.ports.ROEndpoint && ["Read-only port", r.ports.ROEndpoint],
          !!r.ports.RWSplitEndpoint && ["Read-write split port", r.ports.RWSplitEndpoint],
          !!r.ports.RWXEndpoint && ["X Protocol read-write port", r.ports.RWXEndpoint],
          !!r.ports.ROXEndpoint && ["X Protocol read-only port", r.ports.ROXEndpoint],
          ["Last check-in", checkInText(r)],
        ]} />
        {r.from_local_copy && <p>Read from this member's copy of the metadata, which stopped updating when it left the group: the check-in may be out of date. Connect to an ONLINE member for the current time.</p>}
        <p>Registered in the InnoDB Cluster metadata. MySQL Router writes its check-in time periodically, on the writable member: by default every tenth metadata refresh (about every 5 s), never by default in a ClusterSet, or as its stats_updates_frequency option sets. It is shown, not judged: the server cannot tell whether the router is routing now.</p>
      </InspectorSection>
    </>,
  };
}
