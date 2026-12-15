// Remote management API client (Phase 1 read-only + Phases 2-3 reviewed host actions).
// Every type and request key matches docs/schemas/remote-service-1.1.json and
// docs/schemas/remote-action-1.0.json (/api/remote/*).
import { api, ApiError, type Connection } from "./api";

export type RemoteSuggestionReason = "same_host" | "tunnel_host";

export type RemoteAccess = {
  profile_id: string;
  ssh_connection_id: string | null;
  ssh_name: string | null;
  unit: string | null;
  revision: number;
  valid: boolean;
  /** Why an invalid link is stale when the SSH connection's host or port was edited; null otherwise. */
  stale_reason?: string | null;
};

export type RemoteAccessSuggestion = {
  ssh_connection_id: string;
  name: string;
  reason: RemoteSuggestionReason;
};

export type RemoteAccessGetResult = {
  access: RemoteAccess | null;
  suggestions: RemoteAccessSuggestion[];
};

export type RemoteHostKeyState = "trusted" | "unknown" | "changed";

export type RemoteServiceSsh = {
  id: string;
  name: string;
  target: string;
  host_key: RemoteHostKeyState;
};

export type RemoteServiceUnit = {
  unit: string;
  load_state: string | null;
  active_state: string | null;
};

export type RemoteServiceDetails = {
  unit: string;
  load_state: string | null;
  active_state: string | null;
  sub_state: string | null;
  main_pid: number | null;
  started_at: string | null;
  restarts: number | null;
  fragment_path: string | null;
  timeout_stop_s: number | null;
  timeout_start_s: number | null;
};

export type RemoteProofStatus = "proved" | "warning" | "failed" | "unknown";
export type RemoteProofCheckId = "pid" | "start_time" | "hostname";

export type RemoteProofCheck = {
  id: RemoteProofCheckId;
  ok: boolean | null;
  detail: string;
};

export type RemoteServiceProof = {
  status: RemoteProofStatus;
  checks: RemoteProofCheck[];
  detail: string;
};

export type RemoteSudoStatus = "ok" | "denied" | "missing" | "unknown";

export type RemoteSudoVerb = {
  status: RemoteSudoStatus;
  detail: string;
  sudoers_line: string | null;
};

export type RemoteServiceSudo = {
  status: RemoteSudoStatus;
  detail: string;
  sudoers_line: string | null;
  verbs?: {
    restart: RemoteSudoVerb;
    start: RemoteSudoVerb;
    stop: RemoteSudoVerb;
  };
};

export type RemoteLastProved = {
  proved_at: string | null;
  unit: string | null;
  ssh_connection_id: string | null;
  host_key_fingerprint: string | null;
  hostname: string | null;
  valid: boolean;
};

export type RemoteServiceActionId = "service_restart" | "service_stop" | "service_start";

export type RemoteServiceAction = {
  id: RemoteServiceActionId;
  label: string;
  scope: "service";
  danger: boolean;
  description: string;
  enabled: boolean;
  why_not: string | null;
  fix: string | null;
  sudoers_line: string | null;
};

export type RemoteServiceState =
  | "no_link"
  | "invalid_link"
  | "ssh_error"
  | "not_systemd"
  | "ready";

export type RemoteServiceReport = {
  schema: "remote-service-1.0" | "remote-service-1.1";
  profile_id: string | null;
  revision: number | null;
  read_at: string;
  ssh: RemoteServiceSsh | null;
  unit: string | null;
  units: RemoteServiceUnit[];
  service: RemoteServiceDetails | null;
  proof: RemoteServiceProof;
  sudo: RemoteServiceSudo;
  last_proved?: RemoteLastProved | null;
  actions?: RemoteServiceAction[];
  systemd: boolean | null;
  state: RemoteServiceState;
  reason: string | null;
  notes: string[];
};

/** Contract unit pattern: starts with ASCII letter/digit, ends with .service, no escapes. */
export const REMOTE_UNIT_RE = /^[A-Za-z0-9][A-Za-z0-9@._-]{0,199}\.service$/;

export function remoteUnitProblem(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return "";
  if (!REMOTE_UNIT_RE.test(trimmed)) {
    return "Enter a systemd service unit name ending in .service (letters, digits, @, ., _, -), or leave empty.";
  }
  return "";
}

export function isRevisionConflict(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 409 || error.code === "revision_changed");
}

export function suggestionReasonText(reason: RemoteSuggestionReason): string {
  return reason === "tunnel_host" ? "The SSH tunnel's host" : "Same host as this connection";
}

export function proofCheckLabel(id: RemoteProofCheckId): string {
  switch (id) {
    case "pid":
      return "Process ID";
    case "start_time":
      return "Start time";
    case "hostname":
      return "Hostname";
    default:
      return id;
  }
}

/** Proof line text: names the deciding check(s) using backend details and,
 * for warning, includes proof.detail (the how-to sentence). */
export function decidingProofDetail(proof: RemoteServiceProof | undefined): string {
  if (!proof) return "";
  const direct = (proof.detail || "").trim();
  const checks = proof.checks || [];
  const pid = checks.find((c) => c.id === "pid");

  if (proof.status === "proved") {
    if (direct && pid?.ok === true && pid.detail) {
      return `${direct} ${pid.detail}`;
    }
    if (direct) return direct;
    const matched = checks.filter((c) => (c.id === "pid" || c.id === "start_time") && c.ok === true);
    if (matched.length) return matched.map((c) => `${proofCheckLabel(c.id)}: ${c.detail}`).join(" ");
  }

  if (proof.status === "warning") {
    const mismatched = checks.filter((c) => c.ok === false);
    if (mismatched.length) {
      if (direct) return direct;
      return mismatched
        .map((c) => (c.detail ? `${proofCheckLabel(c.id)}: ${c.detail}` : `${proofCheckLabel(c.id)} did not match.`))
        .join(" ");
    }
    const matched = checks.filter((c) => c.ok === true).map((c) => proofCheckLabel(c.id));
    const unavailable = checks.filter((c) => c.ok === null).map((c) => proofCheckLabel(c.id));
    let summary = "";
    if (matched.length && unavailable.length) {
      summary = `${matched.join(" and ")} matched; ${unavailable.join(", ")} unavailable.`;
    } else if (matched.length) {
      summary = `${matched.join(" and ")} matched.`;
    } else if (unavailable.length) {
      summary = `${unavailable.join(", ")} unavailable.`;
    }
    return [summary, direct].filter(Boolean).join(" ");
  }

  if (proof.status === "failed") {
    if (direct) {
      if (pid?.ok === false && pid.detail && /process ID/i.test(direct)) {
        return `${direct} ${pid.detail}`;
      }
      return direct;
    }
    const failed = checks.find((c) => c.ok === false);
    if (failed) return `${proofCheckLabel(failed.id)}: ${failed.detail}`;
  }

  return direct || checks[0]?.detail || "";
}

/** Sudo detail sentence from backend sudo.detail (with backend-matched fallbacks). */
export function sudoDetailSentence(report: RemoteServiceReport): string {
  const detail = (report.sudo?.detail || "").trim();
  if (detail) return detail;
  switch (report.sudo?.status) {
    case "missing":
      return "sudo is not installed on the SSH host.";
    case "denied":
      return "Cannot run systemctl restart through sudo without a password on this host.";
    case "ok":
      return "Can run systemctl restart through sudo without a password on this host.";
    default:
      return "The sudo permission check did not finish.";
  }
}

/** Report state reason from backend report.reason (with backend-matched fallbacks). */
export function remoteStateReason(report: RemoteServiceReport): string {
  const reason = (report.reason || "").trim();
  if (reason) return reason;
  switch (report.state) {
    case "no_link":
      return "Link an SSH connection in Remote management.";
    case "invalid_link":
      return "The saved database endpoint changed. Save the SSH link again.";
    case "not_systemd":
      return "This SSH host does not run Linux with systemd.";
    case "ssh_error":
      return "Could not connect over SSH.";
    default:
      return "";
  }
}

export function remoteAccessGet(profile_id: string, signal?: AbortSignal): Promise<RemoteAccessGetResult> {
  return api<RemoteAccessGetResult>("remote/access/get", { profile_id }, signal);
}

/** One database connection linked to an SSH connection (a server connection);
 * saved metadata only: nothing is read from either server. */
export type RemoteLink = {
  profile_id: string;
  ssh_connection_id: string;
  unit: string | null;
  state: "linked" | "stale" | "missing";
};

/** Topology's Cluster tab Galera node SSH settings (Node access) of one database
 * connection; ssh_connection_id is null when node access has no SSH link. */
export type GaleraNodeLink = {
  profile_id: string;
  ssh_connection_id: string | null;
  state: "linked" | "stale" | "missing";
};

export type RemoteLinks = { links: RemoteLink[]; galera_nodes?: GaleraNodeLink[] };

export function remoteAccessList(signal?: AbortSignal): Promise<RemoteLinks> {
  return api<RemoteLinks>("remote/access/list", {}, signal);
}

export function remoteAccessSave(
  params: {
    profile_id: string;
    ssh_connection_id: string | null;
    unit: string | null;
    expect_revision: number | null;
  },
  signal?: AbortSignal,
): Promise<{ access: RemoteAccess }> {
  return api<{ access: RemoteAccess }>(
    "remote/access/save",
    {
      profile_id: params.profile_id,
      ssh_connection_id: params.ssh_connection_id,
      unit: params.unit,
      expect_revision: params.expect_revision,
    },
    signal,
  );
}

export function remoteAccessDelete(
  params: { profile_id: string; expect_revision: number },
  signal?: AbortSignal,
): Promise<{ deleted: true }> {
  return api<{ deleted: true }>(
    "remote/access/delete",
    {
      profile_id: params.profile_id,
      expect_revision: params.expect_revision,
    },
    signal,
  );
}

export function remoteService(connection: Connection, signal?: AbortSignal): Promise<RemoteServiceReport> {
  return api<RemoteServiceReport>("remote/service", { connection }, signal);
}

export function remoteCheck(profile_id: string, signal?: AbortSignal): Promise<RemoteServiceReport> {
  return api<RemoteServiceReport>("remote/check", { profile_id }, signal);
}

// ---- Remote host actions (Phases 2-3, remote-action-1.0) --------------------

export type RemoteActionId =
  | "service_restart"
  | "service_stop"
  | "service_start"
  | "galera_bootstrap"
  | "galera_rejoin"
  | "galera_rolling_restart"
  | "ic_restart_member";

export type RemoteActionOptions =
  | Record<string, never>
  | { ack?: boolean | "no_separate_bootstrap" }
  | { order?: string[] };

export type RemoteActionPlanCommand = {
  profile_id: string;
  profile_name: string;
  unit: string;
  argv: string[];
  command: string;
};

export type RemoteActionPlanProof = {
  mode: "live" | "last_proved";
  status: string;
  detail?: string | null;
  checks?: RemoteProofCheck[];
  main_pid?: number | null;
  started_at?: string | null;
  fragment_path?: string | null;
  timeout_stop_s?: number | null;
  timeout_start_s?: number | null;
  last_proved?: RemoteLastProved | null;
  nodes?: {
    profile_id: string;
    profile_name: string;
    proof: RemoteActionPlanProof;
  }[];
};

export type RemoteActionPlanSudo = {
  status: string;
  verb: string;
  detail?: string;
  sudoers_line?: string | null;
  matched_command?: string | null;
  nodes?: {
    profile_id: string;
    profile_name: string;
    sudo: RemoteActionPlanSudo;
  }[];
};

export type RemoteActionPlanPolicy = {
  action: string | null;
  kind: "risky";
  category?: string | null;
  connection_type: string | null;
  read_only: boolean | null;
  tone?: string | null;
  title?: string | null;
  text?: string | null;
};

export type RemoteActionBootstrapNode = {
  profile_id: string;
  profile_name: string;
  unit: string;
  state_uuid: string | null;
  seqno: number | null;
  safe_to_bootstrap: boolean | null;
  has_gvwstate: boolean;
};

export type RemoteActionRollingNode = {
  profile_id: string;
  profile_name: string;
  unit: string;
  ssh_target: string;
  host_key_fingerprint: string;
  local_weight: number;
  member_uuid: string | null;
  timeout_stop_s: number | null;
  timeout_start_s: number | null;
};

export type RemoteActionGrastate = {
  uuid: string | null;
  seqno: number | null;
  safe_to_bootstrap: boolean | null;
};

export type RemoteActionClusterImpact = {
  kind: "galera" | "group_replication";
  action?: "galera_rejoin" | "galera_bootstrap" | "galera_rolling_restart";
  topology?: string;
  flavor?: "mariadb" | "pxc";
  normal_unit?: string;
  bootstrap_unit?: string;
  cluster_size?: number | null;
  cluster_size_before?: number | null;
  expected_cluster_size?: number | null;
  primary_synced_peers?: number | null;
  cluster_state_uuid?: string | null;
  member_uuid?: string | null;
  local_weight?: number | null;
  weight_before?: number | null;
  weight_after?: number | null;
  peers_checked?: number | null;
  total_members?: number | null;
  online_before?: number | null;
  online_after?: number | null;
  member_role?: string | null;
  single_primary_mode?: boolean | null;
  start_on_boot?: boolean | null;
  quorum_before?: boolean;
  quorum_after?: boolean;
  primary_failover?: boolean;
  seqno?: number | null;
  safe_to_bootstrap?: boolean | null;
  grastate?: RemoteActionGrastate | null;
  requires_ack?: string | null;
  acknowledgement?: string | null;
  order?: string[];
  nodes?: (RemoteActionBootstrapNode | RemoteActionRollingNode)[];
};

export type RemoteActionPlan = {
  schema: "remote-action-plan-1.0";
  action: RemoteActionId;
  label: string;
  danger: true;
  profile_id: string;
  profile_name: string;
  unit: string;
  ssh_target: string;
  host_key_fingerprint: string;
  runs_as: "root via sudo -n";
  commands: RemoteActionPlanCommand[];
  proof: RemoteActionPlanProof;
  sudo: RemoteActionPlanSudo;
  cluster_impact: RemoteActionClusterImpact | null;
  warnings: string[];
  typed_guard: string | null;
  progress_id: string;
  review_token: string;
  expires_in: number;
  policy: RemoteActionPlanPolicy;
};

export type RemoteActionVerificationState =
  | "verified"
  | "joining"
  | "timeout"
  | "cancelled"
  | "failed";

export type RemoteActionVerification = {
  state: RemoteActionVerificationState;
  detail?: string | null;
  active_state?: string | null;
  sub_state?: string | null;
  main_pid?: number | null;
  started_at?: string | null;
  sql_answered?: boolean;
  proof_status?: string | null;
  cluster_status?: string | null;
  local_state?: number | null;
  cluster_state_uuid?: string | null;
  cluster_size?: number | null;
  member_state?: string | null;
  member_role?: string | null;
  primary_switched?: boolean;
};

export type RemoteActionStepOutcome =
  | "ok"
  | "error"
  | "unknown"
  | "not_sent"
  | "cancelled";

export type RemoteActionStep = {
  profile_id: string | null;
  unit: string | null;
  command: string | null;
  exit_code: number | null;
  outcome: RemoteActionStepOutcome;
  output: string;
  truncated: boolean;
  reason: string | null;
  verification: RemoteActionVerification | null;
};

export type RemoteActionStatus =
  | "done"
  | "failed"
  | "refused"
  | "unknown"
  | "partial";

export type RemoteActionResult = {
  schema: "remote-action-result-1.0";
  action: RemoteActionId;
  status: RemoteActionStatus;
  outcome: string;
  message: string;
  audit_id: string | number | null;
  progress_id: string;
  steps: RemoteActionStep[];
  after_report: RemoteServiceReport | null;
};

export type RemoteActionRefusal = {
  error: string;
  code: string;
  fix: string | null;
  sudoers_line: string | null;
};

export type RemoteActionUnknownOutcome = {
  error: string;
  status: "unknown";
  outcome: "unknown";
  audit_id: string | number | null;
  progress_id: string | null;
};

export type RemoteActionCancelResponse = {
  cancelled: boolean;
};

export type RemoteActionAcknowledgeResponse = {
  acknowledged: true;
  audit_id: string | number;
};

export function remoteActionPlan(
  params: {
    connection: Connection;
    profile_id: string;
    action: RemoteActionId;
    options?: RemoteActionOptions;
  },
  signal?: AbortSignal,
): Promise<RemoteActionPlan> {
  return api<RemoteActionPlan>(
    "remote/action/plan",
    {
      connection: params.connection,
      profile_id: params.profile_id,
      action: params.action,
      options: params.options ?? {},
    },
    signal,
  );
}

export function remoteActionRun(
  params: {
    connection: Connection;
    profile_id: string;
    action: RemoteActionId;
    options?: RemoteActionOptions;
    review_token: string;
    typed: string | null;
    progress_id: string;
  },
  signal?: AbortSignal,
): Promise<RemoteActionResult> {
  return api<RemoteActionResult>(
    "remote/action/run",
    {
      connection: params.connection,
      profile_id: params.profile_id,
      action: params.action,
      options: params.options ?? {},
      review_token: params.review_token,
      typed: params.typed ?? null,
      progress_id: params.progress_id,
    },
    signal,
  );
}

export function remoteActionCancel(
  params: {
    connection: Connection;
    profile_id: string;
    progress_id: string;
  },
  signal?: AbortSignal,
): Promise<RemoteActionCancelResponse> {
  return api<RemoteActionCancelResponse>(
    "remote/action/cancel",
    {
      connection: params.connection,
      profile_id: params.profile_id,
      progress_id: params.progress_id,
    },
    signal,
  );
}

export function remoteActionAcknowledge(
  params: {
    connection: Connection;
    profile_id: string;
  },
  signal?: AbortSignal,
): Promise<RemoteActionAcknowledgeResponse> {
  return api<RemoteActionAcknowledgeResponse>(
    "remote/action/acknowledge",
    {
      connection: params.connection,
      profile_id: params.profile_id,
    },
    signal,
  );
}

/** Text without its trailing periods, for a reason quoted inside a sentence.
 * A loop, not /\.+$/: that regex retries at every period of a long run, so
 * text a host sends could take quadratic time. */
export function trimTrailingPeriods(text: string): string {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 46) end -= 1;
  return end === text.length ? text : text.slice(0, end);
}

export function remoteActionErrorInfo(err: unknown): {
  message: string;
  code: string;
  fix: string | null;
  sudoers_line: string | null;
  status: number | null;
  unknownOutcome: boolean;
  audit_id: string | number | null;
  progress_id: string | null;
} {
  if (err instanceof ApiError) {
    const data = err.data || {};
    const fix = typeof data.fix === "string" && data.fix.trim() ? data.fix : null;
    const sudoers_line =
      typeof data.sudoers_line === "string" && data.sudoers_line.trim() ? data.sudoers_line : null;
    const unknownOutcome =
      err.status >= 500 && (data.status === "unknown" || data.outcome === "unknown");
    const audit_id =
      typeof data.audit_id === "string" || typeof data.audit_id === "number" ? data.audit_id : null;
    const progress_id = typeof data.progress_id === "string" ? data.progress_id : null;
    return {
      message: err.message || "The remote action failed.",
      code: err.code || "",
      fix,
      sudoers_line,
      status: err.status,
      unknownOutcome,
      audit_id,
      progress_id,
    };
  }
  const msg = err instanceof Error ? err.message : String(err || "The remote action failed.");
  return {
    message: msg,
    code: "",
    fix: null,
    sudoers_line: null,
    status: null,
    unknownOutcome: true,
    audit_id: null,
    progress_id: null,
  };
}
