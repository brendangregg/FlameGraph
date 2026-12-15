// The Cluster place's wire types (cluster-1.1, docs/schemas/cluster-1.0.json,
// myflames/cluster.py) and its one read. Small on purpose: the shell imports
// it to name the place's state in the sidebar without loading the place.
import { api, type Connection, type ConnectionGroup } from "./api";
import type { Bound } from "./binding";
import type { ReviewedPlan, ReviewedResult } from "./ActionReview";
import type { DatabaseTopologyTiers } from "./readysetApi";

export type ClusterStatus = "ok" | "watch" | "problem" | "unknown";
export type ClusterKind = "galera" | "pxc" | "innodb_cluster" | "group_replication" | "none";

export type ClusterMember = {
  key: string;
  name: string;
  address: string | null;
  host: string | null;
  port: number | null;
  uuid: string | null;
  state: string | null;
  state_source: "wsrep_local_state_comment" | "pxc_cluster_view" | "replication_group_members" | "metadata" | "replication_channel" | null;
  role: string | null;
  version: string | null;
  local: boolean;
  status: ClusterStatus;
  status_why: string[];
  metrics: Record<string, number | string | boolean | null>;
  label?: string | null;
  endpoint?: string | null;
  in_metadata?: boolean;
  instance_type?: string | null;
  communication_stack?: string | null;
  pxc_status?: string | null;
  segment?: number | null;
  /** Reviewed changes offered on this member (the workspace endpoint adds them). */
  actions?: ClusterAction[];
};

export type ClusterRouter = {
  id: number | null;
  name: string | null;
  product: string | null;
  address: string | null;
  version: string | null;
  last_check_in: string | null;
  last_check_in_age_s: number | null;
  /** The check-in as UTC (ISO-8601 with Z). */
  last_check_in_utc?: string | null;
  /** Read from the metadata copy of a member that left the group. */
  from_local_copy?: boolean;
  ports: Partial<Record<"RWEndpoint" | "ROEndpoint" | "RWSplitEndpoint" | "RWXEndpoint" | "ROXEndpoint", string>>;
};

export type ClusterFinding = { id: string; status: "watch" | "problem"; title: string; text: string; member?: string;
  /** A configuration finding's variable name (galera_checks); absent otherwise. */
  setting?: string | null };

export type ClusterReport = {
  schema_version: "cluster-1.0" | "cluster-1.1";
  engine: "mysql" | "mariadb";
  /** mysql, percona or mariadb; Percona XtraDB Cluster is engine "mysql", flavor "percona". */
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql";
  /** MySQL, Percona Server, Percona XtraDB Cluster or MariaDB. */
  server_product?: string; server_base?: string | null;
  server_version: string | null;
  version_comment: string | null;
  captured_at: string;
  uptime_s: number | null;
  performance_schema: boolean;
  available: boolean;
  message: string | null;
  /** Advisory GRANT for a denied cluster read, built on the backend from CURRENT_USER(); null or absent when unavailable. */
  grant_sql?: string | null;
  kind: ClusterKind;
  server: { hostname: string | null; port: number | null; report_host: string | null; server_uuid: string | null };
  cluster: {
    name: string | null;
    uuid: string | null;
    size: number | null;
    expected_size: number | null;
    expected_source: "wsrep_cluster_address" | "mysql_innodb_cluster_metadata" | null;
    component: string | null;
    quorum: boolean | null;
    failures_tolerated: number | null;
    topology: "single_primary" | "multi_primary" | null;
    provider: { name: string | null; version: string | null; vendor: string | null } | null;
  };
  status: ClusterStatus;
  status_why: string[];
  local: string | null;
  members: ClusterMember[];
  galera: {
    node_name: string | null;
    node_address: string | null;
    cluster_address: string | null;
    incoming_addresses: string[];
    gcomm_uuid: string | null;
    desync: string | null;
    pxc_strict_mode: string | null;
    pxc_maint_mode: string | null;
    wsrep_on?: string | null;
    members_source: "wsrep_cluster_members" | "wsrep_incoming_addresses" | null;
    address_nodes?: number | null;
    address_names_this_node?: boolean | null;
    /** wsrep_cluster_address entries not in the component, when they can be named. */
    missing?: string[];
    /** Required wsrep status not reported (nothing judged then). */
    incomplete?: string[];
    metrics: Record<string, number | string | boolean | null>;
  } | null;
  group_replication: {
    group_name: string | null;
    single_primary_mode: string | null;
    local_address: string | null;
    group_seeds: string | null;
    view_id: string | null;
  } | null;
  metadata: {
    available: boolean;
    schema_version: string | null;
    cluster_id: string | null;
    cluster_name: string | null;
    primary_mode: "pm" | "mm" | null;
    instances: { label: string | null; server_uuid: string | null; address: string | null; endpoint: string | null; instance_type?: string | null }[];
    reason: string | null;
    /** "left_group": this member's frozen copy; "read_replica": a read replica's replicated copy. */
    local_copy?: "left_group" | "read_replica" | null;
  } | null;
  /** InnoDB ClusterSet the cluster belongs to (absent outside one). */
  clusterset?: ClusterSet | null;
  routers: ClusterRouter[];
  findings: ClusterFinding[];
  summary: { members: number; ok: number; watch: number; problem: number; unknown: number };
  statements: string[];
  notes: string[];
  readyset_hint?: boolean;
  topology_tiers?: DatabaseTopologyTiers | null;
  connection_group?: ConnectionGroup | null;
  /** Cluster-wide changes the overview offers (the workspace endpoint adds
   * them; cluster.py overview_actions): mode switches and, in a ClusterSet,
   * the ClusterSet changes, each enabled or with its reason and fix. */
  actions?: ClusterAction[];
};

/** An instance of another cluster of the ClusterSet, from the shared
 * metadata: who it is, not its state (read on it). */
export type ClusterSetInstance = {
  label: string | null;
  address: string | null;
  server_uuid: string | null;
  instance_type: string | null;
  /** The instance this replica cluster's clusterset_replication channel connects to. */
  source: boolean;
};

/** A group-consented saved connection, verified by server UUID during this read. */
export type ClusterSetRoute = {
  profile_id: string | null;
  profile_name: string | null;
  self: boolean;
};

export type ClusterSetMember = ClusterSetInstance & {
  /** Null when this member is known only from metadata. */
  state: string | null;
  role: string | null;
};

export type ClusterSetChannel = {
  receiver_state?: string;
  applier_state?: string;
  last_error_number?: number;
  last_error_message?: string;
  source?: string;
  present: boolean | null;
  read_error: string | null;
  workers: { worker_id: number | null; state: string | null;
    last_error_number: number | null; last_error_message: string | null }[];
};

export type ClusterSetStatus = "OK" | "NOT_REPLICATING" | "FENCED_WRITES" | "NOT_OK" | "INVALIDATED" | "NOT_READ";

export type ClusterSetRouter = {
  id: number | null;
  name: string | null;
  address: string | null;
  version: string | null;
  cluster_name: string | null;
  options: Record<string, unknown> | null;
  /** Stored metadata, not evidence that this Router refreshed or accepted traffic. */
  stored_configuration: true;
};

export type ClusterSetCluster = {
  name: string | null;
  role: "PRIMARY" | "REPLICA" | string | null;
  invalidated: boolean;
  local: boolean;
  /** The cluster's Group Replication group name (v2_gr_clusters.group_name),
   * when the backend emits it: stored target_cluster routing values hold this
   * UUID, and the routing form maps it back to the cluster name. */
  uuid?: string | null;
  /** Empty for this cluster: its members are the report's members. */
  instances: ClusterSetInstance[];
  /** Fields below are emitted by cluster-1.1; older saved reports omit them. */
  route?: ClusterSetRoute | null;
  read?: "this_connection" | "route" | "metadata_only" | "failed";
  read_error?: string | null;
  members?: ClusterSetMember[];
  primary?: ClusterSetMember | null;
  quorum?: boolean | null;
  /** super_read_only on this cluster's primary; normally true on a replica cluster. */
  fenced_writes?: boolean | null;
  channel?: ClusterSetChannel | null;
  status?: ClusterSetStatus;
  status_reason?: string;
  /** GTID consistency is not computed in this release. */
  gtid_consistency?: null;
};

export type ClusterSet = {
  name: string | null;
  local_cluster: string | null;
  local_role: string | null;
  invalidated: boolean;
  primary_cluster: string | null;
  clusters: ClusterSetCluster[];
  /** The clusterset_replication channel, read on a replica cluster's primary only. */
  channel: { receiver_state?: string; applier_state?: string; last_error_number?: number;
    last_error_message?: string; source?: string } | null;
  /** Read from a replica cluster's replicated copy of the metadata. */
  from_local_copy: boolean;
  status?: "HEALTHY" | "AVAILABLE" | "UNAVAILABLE" | "UNKNOWN";
  status_reason?: string;
  gtid_consistency?: null;
  /** A decimal string preserves the metadata's 64-bit view counter. */
  view_id?: string | null;
  metadata_read_on?: ClusterSetRoute;
  /** Null when unreadable; an empty array means no registrations were found. */
  routers?: ClusterSetRouter[] | null;
  routing_options?: { stored_configuration: true; options: Record<string, unknown> | null };
};

/** A read of the connection *key* that failed, and the report on screen
 * when it did (kept, greyed, as the last report until a read succeeds). */
export type ClusterFailure = { key: string; message: string; over: Bound<ClusterReport> | null };

export const readCluster = (connection: Connection, signal?: AbortSignal) =>
  api<ClusterReport>("live/cluster", { connection }, signal);

/** One saved connection of the group, read on its own (galera_peers._entry).
 * member_key is set only for outcomes read and skipped_active and equals a
 * members[].key of the cluster-1.1 report the active connection returned. */
export type ClusterPeer = {
  profile_id: string | null;
  profile_name: string | null;
  member_key: string | null;
  member_name: string | null;
  node_uuid: string | null;
  duplicate_of: string | null;
  outcome: "read" | "skipped_active" | "outside_view" | "unproved_membership" | "duplicate_of"
    | "unproved" | "mismatch" | "no_password" | "not_galera" | "failed" | "invalid_identity";
  message: string | null;
  state: string | null;
  cluster_status: string | null;
  last_committed: number | null;
  metrics: Record<string, number | string | boolean | null>;
  version: string | null;
  provider_version: string | null;
  /** wsrep_desync as a boolean (cluster._on); null when not read. */
  desync: boolean | null;
  read_at: string | null;
  behind: number | null;
  incomplete: string[];
  findings: ClusterFinding[];
  notes: string[];
};

/** The whole-cluster read of a Group connection (docs/schemas/galera-peers-1.0.json):
 * every Galera member of the group through its own saved connection. */
export type ClusterPeersReport = {
  schema: "galera-peers-1.0";
  available: boolean;
  read_at?: string;
  kind?: "galera" | "pxc";
  active_profile_id?: string | null;
  peers?: ClusterPeer[];
  findings?: ClusterFinding[];
  notes?: string[];
  /** Why no peer was read, when available is false. */
  message?: string;
};

export const readClusterPeers = (connection: Connection, signal?: AbortSignal) =>
  api<ClusterPeersReport>("live/cluster/peers", { connection }, signal);

/** One rate entry of the health window: the counter's delta over the window
 * and its per-second rate (galera_window._rate_entry); null when unknown. */
export type ClusterWindowRate = { delta: number | null; rate: number | null };

/** The health window of the connected Galera or PXC node (galera-window-1.0,
 * myflames/galera_window.py): two status samples a few seconds apart, so the
 * flow-control and conflict figures cover now instead of since start. Read on
 * Cluster open and the place's own Refresh only, never on a timer and never
 * from the Server place's Refresh all. */
export type ClusterWindowReport = {
  schema: "galera-window-1.0";
  available: boolean;
  /** Why the window was not measured, when available is false. */
  message?: string;
  /** Report finding ids the window's findings replace (they cover now, the
   * report's cover since the last status reset). */
  supersedes?: string[];
  interval_s?: number | null;
  rates?: Record<string, ClusterWindowRate> & { flow_control_paused?: number | null };
  now?: {
    local_recv_queue?: number | null; local_send_queue?: number | null;
    flow_control_active?: boolean | null; flow_control_requested?: boolean | null;
    applier_thread_count?: number | null; thread_count?: number | null;
    open_transactions?: number | null; last_committed?: number | null; uptime_s?: number | null;
  };
  since_reset?: Record<string, number | string | null> & { label?: string };
  ist?: {
    local_cached_downto?: number | null; last_committed?: number | null;
    cached_seqnos?: number | null; safety_gap?: number | null; safe_ist_seqno?: number | null;
    safe_seqnos?: number | null; applied_per_s?: number | null; scope?: string;
    donor_coverage_estimate_s?: number | null;
    /** One plain sentence leading the estimate (galera_window ist headline). */
    headline?: string | null;
    /** The full estimate with its assumptions, behind "How this is estimated". */
    summary?: string | null;
  };
  latency?: {
    raw?: string | null; min_s?: number | null; avg_s?: number | null; max_s?: number | null;
    stddev_s?: number | null; count?: number | null; scope?: string; note?: string;
  };
  delayed?: { uuid: string; addr: string | null; count: number }[];
  findings?: ClusterFinding[];
  notes?: string[];
};

export const readClusterWindow = (connection: Connection, signal?: AbortSignal) =>
  api<ClusterWindowReport>("live/cluster/window", { connection }, signal);

// ---- Recovery advisor (galera-recovery-1.0, docs/schemas/galera-recovery-1.0.json,
// myflames/cluster_recovery.py). Group connections only: the server builds
// every evidence value from its own reads, so the client sends only ids,
// pasted text, attestations and install facts it typed. Only collect and the
// node-access save carry the connection; the session id authorizes every
// other call, and its node key (never the display name) identifies the node.

/** A node's evidence, all parsed on the server (SQL, SFTP or a paste). */
export type RecoveryEvidence = {
  source: "sql" | "grastate" | "recovered" | "pasted" | null;
  state_uuid: string | null;
  /** Decimal text, so values beyond 2^53 compare exactly. */
  seqno: string | null;
  /** The cluster configuration id of the SQL read, decimal text. */
  conf_id: string | null;
  safe_to_bootstrap: boolean | null;
  cluster_status: string | null;
  local_state: string | number | null;
  gcomm_uuid: string | null;
  /** The last saved Primary view (gvwstate.dat), with its sequence as text. */
  view: {
    my_uuid: string;
    view_id: { uuid: string; seq: string };
    bootstrap: boolean;
    members: { uuid: string; segment: number }[];
    problems: string[];
  } | null;
  read_on: string | null;
  collected_at: string;
};

/** The node's installation as the server knows it (SQL read or typed facts);
 * provenance names the source of each fact. */
export type RecoveryInstall = {
  kind: "systemd" | "mysqld" | "unknown";
  unit: string | null;
  os_user: string | null;
  datadir: string | null;
  state_dir: string | null;
  config?: Record<string, unknown> | null;
  provenance: Record<string, string>;
};

/** One node of the inventory: its access, what is known and what is missing. */
export type RecoveryNode = {
  /** The session's key for this node; every other recovery request names it. */
  node: string;
  /** Null for a component member with no saved connection in the group. */
  profile_id: string | null;
  name: string;
  ssh_connection_id: string | null;
  sftp_state_dir: string | null;
  sudo: boolean;
  revision: number;
  sql: "read" | "failed" | "none";
  sql_reason: string | null;
  ssh: "linked" | "none" | "failed";
  ssh_reason: string | null;
  /** Per-node access limits, in plain sentences. */
  limits: string[];
  running: boolean | null;
  running_source: "sql" | "attested" | null;
  evidence: RecoveryEvidence;
  install: RecoveryInstall;
  verdict: "unknown" | "primary" | "other_history" | "most_advanced" | "behind";
  why: string;
  needs: string[];
};

/** The recovery plan: what the server advises after ranking every node. */
export type RecoveryPlan = {
  decision: "refuse" | "bootstrap" | "restart_all";
  /** The node name the plan recommends bootstrapping first. */
  recommended: string | null;
  reasons: string[];
  requires_ack?: "no_separate_bootstrap";
  /** The exact acknowledgement text when requires_ack. */
  acknowledgement?: string;
};

/** The recovery session report (galera-recovery-1.0). */
export type ClusterRecoveryReport = {
  schema: "galera-recovery-1.0";
  session: string;
  expires_in: number;
  group_name: string;
  collected_at: string;
  mode: "show" | "ssh_after_review";
  inventory_complete: boolean;
  acknowledged: boolean;
  nodes: RecoveryNode[];
  plan: RecoveryPlan;
};

/** Evidence kinds the panel can send; the server parses everything. The
 * outcome_unknown kind acknowledges a stuck run claim: the node's last
 * command may have run, and its outcome is recorded as unknown. */
export type RecoveryEvidenceKind =
  | "grastate_paste" | "gvwstate_paste" | "recovery_paste" | "stopped"
  | "install" | "still_off" | "inventory_complete" | "ack" | "outcome_unknown";

/** One node's access row (the /node answer's node field): the saved link
 * between the group member and its SSH connection, the SFTP state path and
 * the sudo choice. Saving never opens a connection. */
export type RecoveryNodeAccess = {
  /** The session node key (the saved member's profile id). */
  node: string;
  profile_id: string | null;
  name: string;
  ssh_connection_id: string | null;
  /** Set when the SSH read uses another path than the server's state dir. */
  sftp_state_dir: string | null;
  sudo: boolean;
  revision: number;
  ssh: "linked" | "none" | "failed";
  ssh_reason: string | null;
  limits: string[];
};

/** One host command row (galera-recovery-1.0 commands answer). */
export type RecoveryCommandRow = {
  id: string;
  purpose: string;
  /** The display command; null while its gate (the ack) keeps it withheld. */
  command: string | null;
  argv: string[] | null;
  sql: boolean;
  runs_on: string;
  writes: boolean;
  privileged: boolean;
  needs: string | null;
  runnable: boolean;
  runnable_reason: string | null;
  requires_ack?: "no_separate_bootstrap";
  acknowledgement?: string;
  requires?: string;
  after?: string;
  /** The recover row's one-use attempt and the envelope the paste needs. */
  attempt_id?: string;
  paste_envelope?: string;
};

/** The commands answer for one node. */
export type RecoveryCommandsResponse = {
  schema: "galera-recovery-1.0";
  session: string;
  node: string;
  commands: RecoveryCommandRow[];
};

/** The review sheet's content for one host command (server-issued token). */
export type RecoveryReview = {
  schema: "galera-recovery-1.0";
  session: string;
  node: string;
  row_id: string;
  token: string;
  command: string;
  argv: string[];
  /** user@host:port. */
  ssh_target: string;
  host_key_fingerprint: string;
  runs_as: string;
  /** The node name to type before running. */
  typed: string;
  warnings: string[];
  progress_id: string;
};

/** The outcome of one run over SSH. */
export type RecoveryRunResult = {
  schema: "galera-recovery-1.0";
  session: string;
  node: string;
  row_id: string;
  status: "ok" | "error" | "unknown";
  outcome: "ok" | "error" | "unknown";
  message: string | null;
  audit_id: string;
  progress_id: string;
  result: {
    exit_code: number | null;
    output: string;
    truncated: boolean;
    outcome: "ok" | "error" | "unknown";
    reason: string | null;
  };
  /** The refreshed report after the run. */
  report: ClusterRecoveryReport;
};

export const collectClusterRecovery = (connection: Connection, session: string | null = null, signal?: AbortSignal) =>
  api<ClusterRecoveryReport>("live/cluster/recovery/collect", { connection, ...(session ? { session } : {}) }, signal);

/** Evidence takes the session's node key, never the display name; only the
 * paste kinds add text, only install adds facts. */
export const sendClusterRecoveryEvidence = (
  session: string, node: string, kind: RecoveryEvidenceKind,
  body?: { text?: string; facts?: Record<string, unknown> }, signal?: AbortSignal,
) =>
  api<ClusterRecoveryReport>("live/cluster/recovery/evidence", {
    session, node, kind, ...(body?.text !== undefined ? { text: body.text } : {}),
    ...(body?.facts !== undefined ? { facts: body.facts } : {}) }, signal);

export const readClusterRecoveryCommands = (session: string, node: string, signal?: AbortSignal) =>
  api<RecoveryCommandsResponse>("live/cluster/recovery/commands", { session, node }, signal);

export const saveClusterRecoveryNodeAccess = (
  connection: Connection, profileId: string,
  access: { ssh_connection_id: string | null; sftp_state_dir: string | null; sudo: boolean },
) =>
  api<{ schema: "galera-recovery-1.0"; node: RecoveryNodeAccess }>("live/cluster/recovery/node",
    { connection, profile_id: profileId, ...access });

export const reviewClusterRecoveryCommand = (session: string, node: string, rowId: string) =>
  api<RecoveryReview>("live/cluster/recovery/review", { session, node, row_id: rowId });

export const runClusterRecoveryCommand = (session: string, node: string, rowId: string,
    token: string, typed: string, signal?: AbortSignal) =>
  api<RecoveryRunResult>("live/cluster/recovery/run", { session, node, row_id: rowId, token, typed }, signal);

/** Stop a run in flight: the server sets the runner's cancel event. The local
 * request still answers, and the answer decides the outcome; a true cancel
 * answer (cancelled false) only means no run was found. */
export const cancelClusterRecoveryCommand = (session: string, node: string) =>
  api<{ schema: "galera-recovery-1.0"; session: string; node: string; cancelled: boolean }>(
    "live/cluster/recovery/cancel", { session, node });

/** The peer rows a member card may show: a proved read of that member. */
export const peerReadOnNode = (p: ClusterPeer) =>
  (p.outcome === "read" || p.outcome === "skipped_active") && !!p.member_key;

export const KIND_LABEL: Record<ClusterKind, string> = {
  galera: "MariaDB Galera Cluster",
  pxc: "Percona XtraDB Cluster",
  innodb_cluster: "MySQL InnoDB Cluster",
  group_replication: "MySQL Group Replication",
  none: "Not part of a cluster",
};

/** The product name (cluster.kind_label): Galera on MySQL that is not
 * Percona XtraDB Cluster is Codership's Galera Cluster for MySQL. */
export function kindLabel(report: Pick<ClusterReport, "kind" | "engine">): string {
  return report.kind === "galera" && report.engine === "mysql" ? "Galera Cluster for MySQL" : KIND_LABEL[report.kind];
}

export const isGalera = (report: Pick<ClusterReport, "kind">) => report.kind === "galera" || report.kind === "pxc";
/** "Node" on Galera and Percona XtraDB Cluster, "Member" on Group Replication and InnoDB Cluster. */
export const memberNoun = (report: Pick<ClusterReport, "kind">) => (isGalera(report) ? "Node" : "Member");

/** The sentence the sidebar item carries when the connection in use is known
 * not to be part of a cluster. */
export const NOT_A_CLUSTER = "This connection is not part of a cluster";

/** What the sidebar shows for the Cluster place, from a report of the
 * connection in use only (`key`): nothing before the first read, a muted item
 * when it is not part of a cluster, else the cluster's status. */
export function clusterNav(bound: Bound<ClusterReport> | null, key: string):
  | { state: "unread" }
  | { state: "none" }
  | { state: "cluster"; status: ClusterStatus; problems: number; text: string } {
  if (!bound || bound.key !== key || !bound.report) return { state: "unread" };
  const report = bound.report;
  if (report.available && report.kind === "none") return { state: "none" };
  if (!report.available) return { state: "cluster", status: "unknown", problems: 0, text: "cluster status not readable" };
  const problems = report.summary.problem;
  const text = report.status === "ok" ? "cluster OK" : report.status === "unknown" ? "cluster not judged"
    : `cluster ${report.status === "problem" ? "problem" : "to watch"}${problems ? `, ${problems} ${problems === 1 ? "member" : "members"} with a problem` : ""}`;
  return { state: "cluster", status: report.status, problems, text };
}

export const isReadReplica = (m: ClusterMember) => m.instance_type === "read-replica" || m.role === "READ_REPLICA";

/** The connected member left the group (OFFLINE or ERROR) and cannot see it. */
export function blindMember(report: ClusterReport): ClusterMember | null {
  const me = report.members.find((m) => m.local);
  return me && !isGalera(report) && (me.state === "OFFLINE" || me.state === "ERROR") ? me : null;
}

/** The word a member's state reads as. Galera and PXC states arrive in the
 * node's own words (Synced, Donor/Desynced, Joiner); Group Replication states
 * stay upper case as MySQL Shell prints them. A state this server cannot
 * read says so, never a guess. */
export function stateWord(member: ClusterMember): string {
  const state = member.state;
  if (state) return state;
  if (isReadReplica(member)) return "Read replica";
  if (member.state_source === "metadata") return "Not visible here";
  return "In the component";
}

/** A member that is not taking part: drawn apart (dashed), not by color alone. */
export function memberDetached(member: ClusterMember): boolean {
  return ["UNREACHABLE", "MISSING", "OFFLINE", "ERROR"].includes((member.state || "").toUpperCase())
    || member.status === "problem";
}

/** wsrep_flow_control_paused as one percent text (cluster.flow_percent):
 * one decimal, cut rather than rounded up, "<0.1%" for a small non-zero value. */
export function flowPercent(value: unknown): string {
  if (typeof value !== "number") return "Unknown";
  const pct = value * 100;
  if (pct <= 0) return "0%";
  if (pct < 0.1) return "<0.1%";
  const tenths = Math.floor(Math.round(pct * 10 * 1e6) / 1e6);
  return `${tenths % 10 ? (tenths / 10).toFixed(1) : String(tenths / 10)}%`;
}

/** "4 s ago", "3 min ago", "2 h ago", "5 days ago" (cluster.age_text). */
export function ageText(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "";
  const s = Math.max(0, Math.trunc(seconds));
  if (s < 120) return `${s} s ago`;
  if (s < 7200) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

/** "2026-10-20 15:47:23 UTC" from the ISO time. */
export function utcText(iso: string | null | undefined): string {
  return iso ? `${iso.replace("T", " ").replace(/Z$/, "").replace(/\.\d+$/, "")} UTC` : "";
}

/** A router's check-in as every surface shows it: its age and the UTC time
 * (cluster.check_in_text). */
export function checkInText(r: ClusterRouter): string {
  if (!r.last_check_in) return "Not recorded";
  const age = ageText(r.last_check_in_age_s);
  const when = r.last_check_in_utc ? utcText(r.last_check_in_utc) : `${r.last_check_in} server time`;
  return age ? `${age} (${when})` : when;
}

/** A failed read as one short sentence, without the client's wrapper. */
export function failureText(error: string): string {
  const raw = (error || "").replace(/^mysql client exited \d+:\s*/, "").trim();
  const code = raw.match(/ERROR (\d+)/)?.[1];
  const where = raw.match(/on '([^']+)'/)?.[1];
  const target = where ? ` ${where}` : " the server";
  if (code === "2003" || code === "2002") return `Could not connect to${target}: it refused the connection or did not answer. The server may be down.`;
  if (code === "2013") return `Lost the connection to${target} while reading: the server may be paused, restarting or overloaded.`;
  if (code === "2005") return `The host${target} could not be resolved.`;
  if (code === "1045" && /access denied/i.test(raw)) return "The server refused this account's user name or password.";
  if (/timed out/i.test(raw)) return "The read timed out: the server did not answer in time.";
  const line = raw.split("\n")[0];
  return line.length > 180 ? `${line.slice(0, 177)}…` : line || "The read failed.";
}

/** A reviewed change the cluster offers (docs/schemas/cluster-1.0.json
 * #/$defs/action, cluster-action-1.1; cluster.py _evaluate_action). Every
 * action is listed, enabled or not; a disabled one keeps its reason
 * (why_not), the way to make it runnable (fix) and, when a privilege is
 * missing, the GRANT to run. */
export type ClusterAction = {
  schema_version: "cluster-action-1.1";
  /** A fixed id, or set_primary_cluster[:<cluster>] / rejoin_cluster[:<cluster>]. */
  id: string;
  label: string;
  /** overview: the Cluster overview band; member: that member's page;
   * clusterset: the ClusterSet map (the backend lane tags the ClusterSet
   * families; older reports carry them as overview). */
  scope: "overview" | "member" | "clusterset";
  /** dbops classification; the cluster changes are risky. */
  kind: "write" | "risky";
  /** sql on the target member, a Group Replication UDF, or MySQL Shell. */
  via: "sql" | "udf" | "mysqlsh";
  danger: boolean;
  description: string;
  member_key: string | null;
  member_name: string | null;
  member_uuid: string | null;
  cluster_name: string | null;
  enabled: boolean;
  why_not: string | null;
  fix: string | null;
  /** [privilege, scope] pairs the account lacks (filled by the backend when it can read them). */
  missing_privileges: string[][];
  grant_sql: string | null;
  privileges_unreadable: boolean;
  /** Where the change runs. In a Group connection, profile_id is the
   * backend's saved route, or null when none is usable. confirm marks an
   * address suggestion whose identity Review must prove before issuing a token. */
  target: { self: boolean; member_name: string | null; profile_id?: string | null; confirm?: boolean; note?: string };
  /** set_routing_option entries: the Router options the backend accepts, each
   * with its Shell-version gate (cluster.py _clusterset_routing_options). */
  options?: Record<string, { minimum_shell?: number[]; enabled: boolean; why_not: string | null; fix: string | null }> | null;
};

/** The member-scope actions that change only the server they run on
 * (cluster.py _LOCAL_ACTIONS): the identity line names them. */
export const LOCAL_ACTION_IDS = new Set(["stop_member", "start_member", "desync_node", "resync_node", "bootstrap_pc"]);

/** The identity sentence under the Cluster summary: the server read here,
 * then either the Group connection's saved routes or the connected server's
 * local actions. A missing report field drops its part of the sentence. */
export function identityText(report: ClusterReport, groupName = ""): string {
  const route = groupName ? `Each member's actions run through its own saved connection in ${groupName}.` : "";
  const me = report.members.find((m) => m.local);
  if (!me) return route;
  const server = report.server || {};
  const address = me.host ? (me.port ? `${me.host.includes(":") ? `[${me.host}]` : me.host}:${me.port}` : me.host)
    : me.address || (server.hostname ? `${server.hostname}${server.port ? `:${server.port}` : ""}` : "");
  let text = `You are connected to ${me.name}${address && address !== me.name ? ` (${address})` : ""}`;
  const detail = [me.role ? `a ${me.role}` : "", me.state || ""].filter(Boolean).join(", ");
  text += `${detail ? `, ${detail}` : ""}.`;
  if (route) return `${text} ${route}`;
  const verbs = (me.actions || []).filter((a) => LOCAL_ACTION_IDS.has(a.id))
    .map((a) => a.label.replace(/[….]+$/, "").split(" ")[0]).filter(Boolean);
  if (verbs.length) {
    const list = verbs.length === 1 ? verbs[0] : `${verbs.slice(0, -1).join(", ")} and ${verbs[verbs.length - 1]}`;
    text += ` ${list} act${verbs.length === 1 ? "s" : ""} on this server only.`;
  }
  return text;
}

export const planClusterAction = (connection: Connection, action: string, memberKey: string | null, targetProfileId: string | null = null,
    parameters?: Record<string, unknown>) =>
  api<ReviewedPlan>("live/cluster/plan", { connection, action, member_key: memberKey,
    ...(connection.group_name ? { target_profile_id: targetProfileId } : {}),
    ...(parameters && Object.keys(parameters).length ? { parameters } : {}) });

export const sendClusterAction = (connection: Connection, plan: ReviewedPlan, token: string, typed: string, progressId: string, targetProfileId: string | null = null) =>
  api<ReviewedResult>("live/cluster/action", { connection, plan, review_token: token, typed, confirmed: true, progress_id: progressId,
    ...(connection.group_name ? { target_profile_id: targetProfileId } : {}) });
