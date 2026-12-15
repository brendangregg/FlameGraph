// Shared modal review, progress, verification and outcome sheet for every
// reviewed Remote management action (Phases 2-3: service restart/stop/start,
// Galera bootstrap/rejoin/rolling restart, and InnoDB Cluster member restart).
// Reused by Server > Setup > Service, Cluster, and Connections.
import { useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, revokeReview, type Connection } from "./api";
import { Commands } from "./Commands";
import { ConnectionTypeBand, TYPE_LABEL } from "./Connections";
import { Checkbox, Disclosure, Fields, StatusPill, useFocusScope, type Tone } from "./kit";
import {
  proofCheckLabel,
  remoteActionAcknowledge,
  remoteActionCancel,
  remoteActionErrorInfo,
  remoteActionRun,
  trimTrailingPeriods,
  type RemoteActionAcknowledgeResponse,
  type RemoteActionBootstrapNode,
  type RemoteActionClusterImpact,
  type RemoteActionOptions,
  type RemoteActionPlan,
  type RemoteActionResult,
  type RemoteActionRollingNode,
  type RemoteActionStepOutcome,
  type RemoteActionVerification,
  type RemoteActionVerificationState,
} from "./remoteApi";
import "./service.css";

const PROGRESS_POLL_MS = 400;
const CANCEL_RETRY_MS = 150;
const OPEN_AUDIT_EVENT = "myflames-open-audit";
const DEFAULT_BOOTSTRAP_ACK =
  "Confirm that no node or partition was bootstrapped separately and both quorum overrides, " +
  "pc.ignore_sb and pc.ignore_quorum, remained OFF on every node since all nodes last shared a Primary view.";

type PolledProgress = {
  phase?: string;
  states?: string[];
  status?: string | null;
  elapsed_s?: number | null;
  waiting_s?: number | null;
  timeout_s?: number | null;
};

export type RemoteActionSheetProps = {
  /** Planned action returned by POST /api/remote/action/plan. */
  plan: RemoteActionPlan;
  /** Database connection passed to /run, /cancel and /acknowledge. */
  connection: Connection;
  /** Optional display label for the connection band. */
  connectionLabel?: string;
  /** Original options passed to plan (for galera_rolling_restart order). */
  options?: RemoteActionOptions;
  /** Optional client-side block reason that prevents confirming. */
  blocked?: string;
  /** Called once a run finishes (including unknown or failed outcomes). */
  onDone?: (result: RemoteActionResult) => void;
  /** Called if an abandoned pending host-command claim was acknowledged. */
  onAcknowledged?: (ack: RemoteActionAcknowledgeResponse) => void;
  /** Optional callback to open the Audit log at the recorded audit_id. */
  onOpenAudit?: (auditId: string | null) => void;
  /** Close the modal sheet. */
  onClose: () => void;
};

export type RemoteBeforeAfterRow = {
  what: string;
  before: string;
  after: string;
};

export type RemoteOutcomeSummary = {
  tone: Tone;
  label: string;
  detail: string;
  isUnknown: boolean;
  isPartial: boolean;
};

export function requiresBootstrapAck(plan: Pick<RemoteActionPlan, "action" | "cluster_impact">): boolean {
  return plan.action === "galera_bootstrap" || Boolean(plan.cluster_impact?.requires_ack);
}

export function isRollingRemotePlan(plan: Pick<RemoteActionPlan, "action" | "commands">): boolean {
  return plan.action === "galera_rolling_restart" || plan.commands.length > 1;
}

export function canConfirmRemoteAction(params: {
  plan: RemoteActionPlan;
  typed: string;
  ackChecked: boolean;
  running: boolean;
  blocked?: string;
  hasResult?: boolean;
}): boolean {
  if (params.running || params.hasResult || params.blocked) return false;
  if (params.plan.policy?.read_only === true || params.plan.policy?.action === "refuse") return false;
  if (requiresBootstrapAck(params.plan) && !params.ackChecked) return false;
  if (params.plan.typed_guard && params.typed !== params.plan.typed_guard) return false;
  return true;
}

export function effectiveRemoteRunOptions(
  plan: Pick<RemoteActionPlan, "action" | "cluster_impact">,
  ackChecked: boolean,
  baseOptions?: RemoteActionOptions,
): RemoteActionOptions {
  if (requiresBootstrapAck(plan)) {
    return { ack: ackChecked ? "no_separate_bootstrap" : false };
  }
  if (plan.action === "galera_rolling_restart") {
    const order =
      baseOptions && "order" in baseOptions && Array.isArray(baseOptions.order)
        ? baseOptions.order
        : undefined;
    return order ? { order } : {};
  }
  return {};
}

export function remoteStepOutcomePill(outcome: RemoteActionStepOutcome | string): { tone: Tone; label: string } {
  switch (outcome) {
    case "ok":
    case "done":
      return { tone: "ok", label: "Done" };
    case "sent":
      return { tone: "info", label: "Sent" };
    case "waiting":
      return { tone: "unknown", label: "Waiting" };
    case "error":
    case "failed":
      return { tone: "problem", label: "Failed" };
    case "unknown":
      return { tone: "watch", label: "Outcome unknown" };
    case "cancelled":
      return { tone: "watch", label: "Cancelled" };
    case "not_sent":
    case "not_run":
      return { tone: "unknown", label: "Not sent" };
    default:
      return { tone: "unknown", label: String(outcome || "Unknown") };
  }
}

export function remoteVerificationPill(
  state: RemoteActionVerificationState,
): { tone: Tone; label: string } {
  switch (state) {
    case "verified":
      return { tone: "ok", label: "Verified" };
    case "joining":
      return { tone: "watch", label: "Joining" };
    case "timeout":
      return { tone: "watch", label: "Timed out" };
    case "cancelled":
      return { tone: "watch", label: "Cancelled" };
    case "failed":
      return { tone: "problem", label: "Failed" };
    default:
      return { tone: "unknown", label: String(state) };
  }
}

export function remoteOutcomeSummary(result: RemoteActionResult): RemoteOutcomeSummary {
  if (result.status === "unknown") {
    const msg = (result.message || "").trim();
    const hasMayHaveRun = /may have run/i.test(msg);
    const detail = msg
      ? hasMayHaveRun
        ? msg
        : `Outcome unknown: the command may have run on the host. ${msg}`
      : "Outcome unknown: the command may have run on the host.";
    return {
      tone: "watch",
      label: "Outcome unknown",
      detail,
      isUnknown: true,
      isPartial: false,
    };
  }
  if (result.status === "partial") {
    return {
      tone: "problem",
      label: "Partial",
      detail: result.message || "Some commands ran and later steps were not sent.",
      isUnknown: false,
      isPartial: true,
    };
  }
  if (result.status === "refused") {
    return {
      tone: "unknown",
      label: "Nothing sent",
      detail: result.message || "Nothing was sent to the host.",
      isUnknown: false,
      isPartial: false,
    };
  }
  if (result.status === "failed") {
    return {
      tone: "problem",
      label: "Failed",
      detail: result.message || "The host command failed.",
      isUnknown: false,
      isPartial: false,
    };
  }
  const verifications = result.steps.map((s) => s.verification?.state).filter(Boolean);
  if (verifications.includes("failed")) {
    return {
      tone: "problem",
      label: "Failed",
      detail: result.message || "Verification failed after the host command ran.",
      isUnknown: false,
      isPartial: false,
    };
  }
  if (verifications.includes("joining")) {
    return {
      tone: "watch",
      label: "Done (still syncing)",
      detail: result.message || "The service started and is still syncing with the cluster.",
      isUnknown: false,
      isPartial: false,
    };
  }
  if (
    verifications.includes("timeout") ||
    verifications.includes("cancelled")
  ) {
    return {
      tone: "watch",
      label: "Done (not fully verified)",
      detail: result.message || "The host command exited 0, but verification did not finish.",
      isUnknown: false,
      isPartial: false,
    };
  }
  return {
    tone: "ok",
    label: "Done",
    detail: result.message || "The action completed and verified.",
    isUnknown: false,
    isPartial: false,
  };
}

export function isDuplicateTypedGuardPolicyText(
  policyText: string | null | undefined,
  typedGuard: string | null | undefined,
): boolean {
  if (!typedGuard || !policyText) return false;
  return /^\s*type\b.*\bto\s+confirm[.!]?\s*$/i.test(policyText.trim());
}

/** The plan's PRIMARY failover line (remote_actions._check_gr_quorum) is shown
 * once, under Cluster impact beside Member role PRIMARY, and left out of the
 * warnings list below it. The plan and its audit keep the line unchanged; the
 * sheet's own note is the fallback when the plan carries none. */
const PRIMARY_FAILOVER_LINE = /current Group Replication PRIMARY\b.*\bprimary failover\b/i;
export function splitPrimaryFailoverWarning(
  plan: Pick<RemoteActionPlan, "cluster_impact" | "warnings">,
): { failover: string | null; warnings: string[] } {
  const warnings = plan.warnings || [];
  if (!plan.cluster_impact?.primary_failover) return { failover: null, warnings };
  const index = warnings.findIndex((line) => PRIMARY_FAILOVER_LINE.test(line));
  if (index < 0) return { failover: null, warnings };
  return { failover: warnings[index], warnings: warnings.filter((_, i) => i !== index) };
}

export type RollingNodeSummaryEntry = {
  profile_id: string;
  profile_name: string;
  unit: string;
  ran: "ran" | "unknown" | "not_sent";
  statusLabel: string;
  reason: string;
};

export type RollingResultSummary = {
  entries: RollingNodeSummaryEntry[];
  ranNodes: RollingNodeSummaryEntry[];
  unknownNodes: RollingNodeSummaryEntry[];
  notSentNodes: RollingNodeSummaryEntry[];
};

export function summarizeRollingResult(
  plan: Pick<RemoteActionPlan, "commands" | "unit">,
  result: Pick<RemoteActionResult, "status" | "message" | "steps">,
): RollingResultSummary {
  const usedIndices = new Set<number>();
  const entries: RollingNodeSummaryEntry[] = plan.commands.map((cmd, idx) => {
    let stepIdx = result.steps.findIndex(
      (s, sIdx) => !usedIndices.has(sIdx) && s.profile_id && s.profile_id === cmd.profile_id,
    );
    if (stepIdx < 0 && idx < result.steps.length && !usedIndices.has(idx)) {
      stepIdx = idx;
    }
    const step = stepIdx >= 0 ? result.steps[stepIdx] : undefined;
    if (stepIdx >= 0) usedIndices.add(stepIdx);

    const outcome =
      step?.outcome ||
      (result.status === "refused"
        ? "not_sent"
        : result.status === "unknown"
          ? "unknown"
          : "not_sent");
    const v = step?.verification;
    let ran: "ran" | "unknown" | "not_sent";
    let statusLabel: string;
    let reason: string;

    if (outcome === "ok") {
      ran = "ran";
      if (v?.state === "joining") {
        statusLabel = "Ran (still syncing)";
        reason = (v.detail || step?.reason || "").trim();
      } else if (v && v.state !== "verified") {
        statusLabel = `Ran (verification ${v.state})`;
        reason = (v.detail || step?.reason || result.message || "").trim();
      } else {
        statusLabel = v?.state === "verified" ? "Ran and verified" : "Ran";
        reason = (v?.detail || step?.reason || "").trim();
      }
    } else if (outcome === "error") {
      ran = "ran";
      statusLabel =
        typeof step?.exit_code === "number" ? `Ran, failed (exit ${step.exit_code})` : "Ran, failed";
      reason = (step?.reason || v?.detail || result.message || "The host command failed.").trim();
    } else if (outcome === "unknown") {
      ran = "unknown";
      statusLabel = "Outcome unknown (may have run)";
      reason = (step?.reason || result.message || "The command may have run on the host.").trim();
    } else {
      ran = "not_sent";
      statusLabel = outcome === "cancelled" ? "Cancelled (not sent)" : "Did not run (not sent)";
      reason = (step?.reason || result.message || "Stopped before this node.").trim();
    }

    return {
      profile_id: cmd.profile_id,
      profile_name: cmd.profile_name,
      unit: step?.unit || cmd.unit || plan.unit,
      ran,
      statusLabel,
      reason,
    };
  });

  return {
    entries,
    ranNodes: entries.filter((e) => e.ran === "ran"),
    unknownNodes: entries.filter((e) => e.ran === "unknown"),
    notSentNodes: entries.filter((e) => e.ran === "not_sent"),
  };
}

export function unknownRemoteActionResult(
  plan: RemoteActionPlan,
  err: unknown,
  progressStates?: string[],
  progressPhase?: string,
): RemoteActionResult {
  const info = remoteActionErrorInfo(err);
  const rawMessage = trimTrailingPeriods(info.message || "No answer arrived from the workspace server.");
  const detail = /may have run/i.test(rawMessage)
    ? info.message
    : `Outcome unknown: the command may have run on the host (${rawMessage}).`;
  const hasPerStepStates =
    progressPhase === "finished" &&
    Array.isArray(progressStates) &&
    progressStates.length === plan.commands.length;
  return {
    schema: "remote-action-result-1.0",
    action: plan.action,
    status: "unknown",
    outcome: "unknown",
    message: detail,
    audit_id: info.audit_id,
    progress_id: info.progress_id || plan.progress_id,
    steps: plan.commands.map((cmd, idx) => {
      const state = hasPerStepStates ? progressStates[idx] : undefined;
      if (state === "done") {
        return {
          profile_id: cmd.profile_id,
          unit: cmd.unit,
          command: cmd.command,
          exit_code: 0,
          outcome: "ok",
          output: "",
          truncated: false,
          reason: "Completed before the later unknown outcome.",
          verification: null,
        };
      }
      if (state === "failed") {
        return {
          profile_id: cmd.profile_id,
          unit: cmd.unit,
          command: cmd.command,
          exit_code: null,
          outcome: "error",
          output: "",
          truncated: false,
          reason: detail,
          verification: null,
        };
      }
      if (state === "not_sent") {
        return {
          profile_id: cmd.profile_id,
          unit: cmd.unit,
          command: cmd.command,
          exit_code: null,
          outcome: "not_sent",
          output: "",
          truncated: false,
          reason: "Stopped before this node after an unknown outcome on an earlier node.",
          verification: null,
        };
      }
      return {
        profile_id: cmd.profile_id,
        unit: cmd.unit,
        command: cmd.command,
        exit_code: null,
        outcome: "unknown",
        output: "",
        truncated: false,
        reason: detail,
        verification: null,
      };
    }),
    after_report: null,
  };
}

export function openRemoteAuditLog(
  auditId: string | number | null | undefined,
  onOpenAudit?: (id: string | null) => void,
): void {
  const normalized = auditId === null || auditId === undefined ? null : String(auditId);
  if (onOpenAudit) {
    onOpenAudit(normalized);
    return;
  }
  window.dispatchEvent(new CustomEvent(OPEN_AUDIT_EVENT, { detail: normalized || "" }));
}

function formatTimeShort(raw: string | null | undefined): string {
  const text = (raw || "").trim();
  if (!text) return "Unknown";
  const ms = /^\d+(?:\.\d+)?$/.test(text) ? Number(text) * 1000 : Date.parse(text);
  return Number.isFinite(ms) ? new Date(ms).toLocaleString() : text;
}

function formatServiceState(active?: string | null, sub?: string | null): string {
  if (!active) return "Unknown";
  return sub && sub !== active ? `${active} (${sub})` : active;
}

function formatSqlState(answered: boolean | undefined): string {
  if (answered === true) return "Answering";
  if (answered === false) return "Not answering";
  return "Unknown";
}

function beforeServiceState(plan: RemoteActionPlan): string {
  if (plan.proof.mode === "last_proved") return "Inactive (stopped)";
  return "Active (running)";
}

function beforeMainPid(plan: RemoteActionPlan): string {
  if (plan.proof.mode === "last_proved") return "0";
  if (typeof plan.proof.main_pid === "number" && plan.proof.main_pid > 0) {
    return String(plan.proof.main_pid);
  }
  return "Unknown";
}

function afterServiceState(
  step: RemoteActionResult["steps"][number] | undefined,
  result: RemoteActionResult,
): string {
  const svc = result.after_report?.service;
  if (svc?.active_state) return formatServiceState(svc.active_state, svc.sub_state);
  const v = step?.verification;
  if (v?.active_state) return formatServiceState(v.active_state, v.sub_state);
  if (step?.outcome === "not_sent") return "Unchanged (not sent)";
  return "Unknown";
}

function afterMainPid(
  step: RemoteActionResult["steps"][number] | undefined,
  result: RemoteActionResult,
): string {
  const svc = result.after_report?.service;
  if (typeof svc?.main_pid === "number") return String(svc.main_pid);
  const v = step?.verification;
  if (typeof v?.main_pid === "number") return String(v.main_pid);
  if (step?.outcome === "not_sent") return "Unchanged";
  return "Unknown";
}

function afterProofText(
  plan: RemoteActionPlan,
  step: RemoteActionResult["steps"][number] | undefined,
  result: RemoteActionResult,
): string {
  if (result.after_report?.proof?.status) return result.after_report.proof.status;
  if (step?.verification?.proof_status) return step.verification.proof_status;
  if (plan.action === "service_stop" && step?.verification?.state === "verified") return "Stopped";
  if (step?.outcome === "not_sent") return "Unchanged";
  return "Unknown";
}

function verificationDetailLine(v: RemoteActionVerification | null): string {
  if (!v) return "";
  return (v.detail || "").trim();
}

export function buildBeforeAfterRows(
  plan: RemoteActionPlan,
  result: RemoteActionResult,
): RemoteBeforeAfterRow[] {
  const rows: RemoteBeforeAfterRow[] = [];
  if (isRollingRemotePlan(plan)) {
    const proofByProfile = new Map(
      (plan.proof.nodes || []).map((n) => [n.profile_id, n.proof]),
    );
    for (let i = 0; i < plan.commands.length; i++) {
      const cmd = plan.commands[i];
      const step = result.steps[i];
      const nodeProof = proofByProfile.get(cmd.profile_id);
      const beforePid =
        typeof nodeProof?.main_pid === "number" && nodeProof.main_pid > 0
          ? String(nodeProof.main_pid)
          : "Unknown";
      const afterPid =
        typeof step?.verification?.main_pid === "number"
          ? String(step.verification.main_pid)
          : step?.outcome === "not_sent"
            ? beforePid
            : "Unknown";
      const afterCluster = step?.verification?.cluster_status
        ? `${step.verification.cluster_status}${step.verification.local_state === 4 ? " (Synced)" : ""}`
        : step?.verification?.state === "joining"
          ? "Joining / Syncing"
          : step?.outcome === "not_sent"
            ? "Not sent"
            : remoteStepOutcomePill(step?.outcome || "unknown").label;
      rows.push({
        what: `${cmd.profile_name} (${cmd.unit})`,
        before: `Active (PID ${beforePid}, Primary Synced)`,
        after: `${afterCluster} (PID ${afterPid})`,
      });
    }
    return rows;
  }

  const step = result.steps[0];
  const v = step?.verification ?? null;
  const beforeSql = plan.proof.mode === "last_proved" ? "Not answering" : "Answering";
  const afterSql =
    typeof v?.sql_answered === "boolean"
      ? formatSqlState(v.sql_answered)
      : result.after_report?.state === "ready" && result.after_report?.service?.active_state === "active"
        ? "Answering"
        : step?.outcome === "not_sent"
          ? beforeSql
          : "Unknown";

  rows.push({
    what: "Service state",
    before: beforeServiceState(plan),
    after: afterServiceState(step, result),
  });
  rows.push({
    what: "Main PID",
    before: beforeMainPid(plan),
    after: afterMainPid(step, result),
  });
  if (plan.proof.started_at || v?.started_at || result.after_report?.service?.started_at) {
    rows.push({
      what: "Started at",
      before: plan.proof.started_at ? formatTimeShort(plan.proof.started_at) : "Stopped",
      after:
        v?.started_at || result.after_report?.service?.started_at
          ? formatTimeShort(v?.started_at || result.after_report?.service?.started_at)
          : plan.action === "service_stop" && v?.state === "verified"
            ? "Stopped"
            : step?.outcome === "not_sent"
              ? "Unchanged"
              : "Unknown",
    });
  }
  rows.push({
    what: "SQL",
    before: beforeSql,
    after: afterSql,
  });
  rows.push({
    what: "Same-server proof",
    before: plan.proof.mode === "last_proved" ? "Saved last_proved" : plan.proof.status || "proved",
    after: afterProofText(plan, step, result),
  });

  const impact = plan.cluster_impact;
  if (impact?.kind === "galera" || v?.cluster_status) {
    const beforeCluster =
      impact?.action === "galera_bootstrap"
        ? "Stopped (no Primary)"
        : impact?.action === "galera_rejoin"
          ? "Stopped"
          : "Primary (Synced)";
    const afterCluster = v?.cluster_status
      ? `${v.cluster_status}${v.local_state === 4 ? " (Synced)" : ""}`
      : v?.state === "joining"
        ? "Joining / Syncing"
        : step?.outcome === "not_sent"
          ? beforeCluster
          : "Unknown";
    rows.push({ what: "Galera state", before: beforeCluster, after: afterCluster });

    const beforeSize = impact?.cluster_size ?? impact?.cluster_size_before;
    if (typeof beforeSize === "number" || typeof v?.cluster_size === "number") {
      rows.push({
        what: "Cluster size",
        before: typeof beforeSize === "number" ? String(beforeSize) : "Unknown",
        after:
          typeof v?.cluster_size === "number"
            ? String(v.cluster_size)
            : step?.outcome === "not_sent" && typeof beforeSize === "number"
              ? String(beforeSize)
              : "Unknown",
      });
    }
  } else if (impact?.kind === "group_replication" || v?.member_state || v?.member_role) {
    rows.push({
      what: "Group Replication state",
      before: "ONLINE",
      after: v?.member_state || (step?.outcome === "not_sent" ? "ONLINE" : "Unknown"),
    });
    if (impact?.member_role || v?.member_role) {
      const afterRole = v?.member_role
        ? `${v.member_role}${v.primary_switched ? " (Primary switched)" : ""}`
        : step?.outcome === "not_sent"
          ? impact?.member_role || "Unknown"
          : "Unknown";
      rows.push({
        what: "Member role",
        before: impact?.member_role || "Unknown",
        after: afterRole,
      });
    }
  }
  return rows;
}

function isBootstrapNode(
  node: RemoteActionBootstrapNode | RemoteActionRollingNode,
): node is RemoteActionBootstrapNode {
  return "seqno" in node;
}

function quorumText(
  impact: RemoteActionClusterImpact,
  phase: "before" | "after",
): string {
  const has = phase === "before" ? impact.quorum_before : impact.quorum_after;
  const label = has === true ? "Has quorum" : has === false ? "No quorum" : "Unknown";
  if (impact.kind === "galera") {
    const weight = phase === "before" ? impact.weight_before : impact.weight_after;
    if (typeof weight === "number" && typeof impact.weight_before === "number") {
      return `${label} (Synced weight ${weight} of ${impact.weight_before})`;
    }
    if (phase === "before" && typeof impact.cluster_size_before === "number") {
      return `${label} (${impact.cluster_size_before} Primary nodes)`;
    }
    if (phase === "after" && typeof impact.expected_cluster_size === "number") {
      return `${label} (expected size ${impact.expected_cluster_size})`;
    }
    return label;
  }
  const online = phase === "before" ? impact.online_before : impact.online_after;
  if (typeof online === "number" && typeof impact.total_members === "number") {
    return `${label} (${online} of ${impact.total_members} ONLINE)`;
  }
  return label;
}

function runningPhaseText(
  plan: RemoteActionPlan,
  progress: PolledProgress | null,
  elapsedS: number,
  cancelling: boolean,
  replyLost = false,
): string {
  const targetHost = isRollingRemotePlan(plan) ? "the cluster hosts" : plan.ssh_target;
  if (cancelling && replyLost) {
    return `The run reply was lost; cancelling… this action may still run on ${targetHost}. (${elapsedS} s)`;
  }
  if (cancelling) return `Cancelling… (${elapsedS} s elapsed)`;
  if (replyLost) {
    return `The run reply was lost; this action may still run on ${targetHost}. Checking progress… (${elapsedS} s)`;
  }
  const phase = progress?.phase;
  if (phase === "checking") return `Re-checking target, host keys and sudo… (${elapsedS} s)`;
  if (phase === "sending") {
    const limit = progress?.timeout_s;
    return `Running over SSH on ${plan.ssh_target}… (${elapsedS} s${limit ? ` of at most ${limit} s` : ""})`;
  }
  if (phase === "reading") return `Command exited 0. Verifying service state… (${elapsedS} s)`;
  if (phase === "finished") return `Finishing… (${elapsedS} s)`;
  return `Starting reviewed action… (${elapsedS} s)`;
}

export function RemoteActionSheet({
  plan,
  connection,
  connectionLabel,
  options,
  blocked,
  onDone,
  onAcknowledged,
  onOpenAudit,
  onClose,
}: RemoteActionSheetProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelButtonRef = useRef<HTMLButtonElement>(null);
  const doneButtonRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const descId = useId();
  const typedId = useId();

  const [typed, setTyped] = useState("");
  const [ackChecked, setAckChecked] = useState(false);
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [replyLost, setReplyLost] = useState(false);
  const [progress, setProgress] = useState<PolledProgress | null>(null);
  const [elapsedS, setElapsedS] = useState(0);
  const [result, setResult] = useState<RemoteActionResult | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackError, setAckError] = useState("");
  const [ackResult, setAckResult] = useState<RemoteActionAcknowledgeResponse | null>(null);

  const runningRef = useRef(false);
  runningRef.current = running;
  const replyLostRef = useRef(false);
  replyLostRef.current = replyLost;
  const lostRunErrRef = useRef<unknown>(null);
  const runSeqRef = useRef(0);
  const sentRef = useRef(false);
  const cancelPostedRef = useRef(false);
  const cancelInFlightRef = useRef(false);
  const cancelSucceededRef = useRef(false);
  const cancelTimerRef = useRef<number | null>(null);
  const tokenActiveRef = useRef(Boolean(plan.review_token));
  const mountedRef = useRef(true);
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;
  const latestPlanRef = useRef(plan);
  latestPlanRef.current = plan;
  const latestConnectionRef = useRef(connection);
  latestConnectionRef.current = connection;

  function clearCancelRetry() {
    if (cancelTimerRef.current !== null) {
      window.clearTimeout?.(cancelTimerRef.current);
      cancelTimerRef.current = null;
    }
    cancelInFlightRef.current = false;
  }

  function finalizeLostReply(snap?: PolledProgress | null) {
    if (!mountedRef.current || !replyLostRef.current) return;
    const err = lostRunErrRef.current;
    const finalStates =
      snap?.phase === "finished" &&
      Array.isArray(snap.states) &&
      snap.states.length === latestPlanRef.current.commands.length
        ? snap.states
        : undefined;
    clearCancelRetry();
    runSeqRef.current += 1;
    replyLostRef.current = false;
    runningRef.current = false;
    setReplyLost(false);
    setRunning(false);
    setCancelling(false);
    const unknownOutcome = unknownRemoteActionResult(
      latestPlanRef.current,
      err,
      finalStates,
      snap?.phase,
    );
    setResult(unknownOutcome);
    onDoneRef.current?.(unknownOutcome);
  }

  // Reset form state if a new plan arrives while mounted, revoking any previous unused token.
  const prevTokenRef = useRef(plan.review_token);
  useEffect(() => {
    if (prevTokenRef.current !== plan.review_token) {
      if (tokenActiveRef.current && prevTokenRef.current) {
        revokeReview(prevTokenRef.current);
      }
      prevTokenRef.current = plan.review_token;
      tokenActiveRef.current = Boolean(plan.review_token);
      clearCancelRetry();
      runSeqRef.current += 1;
      sentRef.current = false;
      cancelPostedRef.current = false;
      cancelSucceededRef.current = false;
      replyLostRef.current = false;
      lostRunErrRef.current = null;
      runningRef.current = false;
      setTyped("");
      setAckChecked(false);
      setRunning(false);
      setCancelling(false);
      setReplyLost(false);
      setProgress(null);
      setElapsedS(0);
      setResult(null);
      setAckBusy(false);
      setAckError("");
      setAckResult(null);
    }
  }, [plan.review_token]);

  function revokeUnusedToken() {
    const token = latestPlanRef.current.review_token;
    if (tokenActiveRef.current && token) {
      tokenActiveRef.current = false;
      revokeReview(token);
    }
  }

  function postCancel() {
    if (cancelSucceededRef.current || cancelInFlightRef.current || !runningRef.current) return;
    cancelInFlightRef.current = true;
    cancelPostedRef.current = true;
    setCancelling(true);
    const seq = runSeqRef.current;

    async function attemptCancel() {
      if (!mountedRef.current || !runningRef.current || runSeqRef.current !== seq) {
        if (runSeqRef.current === seq) cancelInFlightRef.current = false;
        return;
      }
      try {
        const res = await remoteActionCancel({
          connection: latestConnectionRef.current,
          profile_id: latestPlanRef.current.profile_id,
          progress_id: latestPlanRef.current.progress_id,
        });
        if (!mountedRef.current || !runningRef.current || runSeqRef.current !== seq) {
          if (runSeqRef.current === seq) cancelInFlightRef.current = false;
          return;
        }
        if (res?.cancelled === true) {
          cancelSucceededRef.current = true;
          cancelInFlightRef.current = false;
          return;
        }
      } catch (err) {
        if (!mountedRef.current || !runningRef.current || runSeqRef.current !== seq) {
          if (runSeqRef.current === seq) cancelInFlightRef.current = false;
          return;
        }
        const info = remoteActionErrorInfo(err);
        if (info.status !== null && info.status >= 400 && info.status < 500) {
          cancelInFlightRef.current = false;
          cancelPostedRef.current = false;
          setCancelling(false);
          return;
        }
      }
      if (!mountedRef.current || !runningRef.current || runSeqRef.current !== seq) {
        if (runSeqRef.current === seq) cancelInFlightRef.current = false;
        return;
      }
      cancelTimerRef.current = window.setTimeout(() => {
        cancelTimerRef.current = null;
        void attemptCancel();
      }, CANCEL_RETRY_MS);
    }

    void attemptCancel();
  }

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearCancelRetry();
      if (runningRef.current && !cancelSucceededRef.current) {
        cancelPostedRef.current = true;
        void remoteActionCancel({
          connection: latestConnectionRef.current,
          profile_id: latestPlanRef.current.profile_id,
          progress_id: latestPlanRef.current.progress_id,
        }).catch(() => {});
      }
      if (!sentRef.current) {
        revokeUnusedToken();
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function handleDialogClose() {
    if (runningRef.current) {
      postCancel();
      return;
    }
    if (!sentRef.current) {
      revokeUnusedToken();
    }
    onClose();
  }

  useFocusScope(dialogRef, {
    open: true,
    onClose: handleDialogClose,
    initialFocus: () => (result ? doneButtonRef.current : cancelButtonRef.current),
  });

  useEffect(() => {
    if (result) doneButtonRef.current?.focus({ preventScroll: true });
  }, [result]);

  useEffect(() => {
    if (!running) return;
    const started = Date.now();
    setElapsedS(0);
    const tick = window.setInterval(() => {
      setElapsedS(Math.max(0, Math.round((Date.now() - started) / 1000)));
    }, 1000);
    let stopped = false;
    let pollFailures = 0;
    async function poll() {
      while (!stopped && mountedRef.current) {
        await new Promise((resolve) => window.setTimeout(resolve, PROGRESS_POLL_MS));
        if (stopped || !mountedRef.current) return;
        try {
          const snap = await api<PolledProgress>("live/action/progress", {
            progress_id: plan.progress_id,
          });
          if (stopped || !mountedRef.current) return;
          pollFailures = 0;
          setProgress(snap);
          if (replyLostRef.current && (snap?.phase === "finished" || snap?.phase === "unknown")) {
            stopped = true;
            finalizeLostReply(snap);
            return;
          }
        } catch {
          if (replyLostRef.current) {
            pollFailures += 1;
            if (pollFailures >= 3) {
              stopped = true;
              finalizeLostReply(null);
              return;
            }
          }
          // Progress only describes an active run; /run's own response decides.
        }
      }
    }
    void poll();
    return () => {
      stopped = true;
      window.clearInterval(tick);
    };
  }, [running, plan.progress_id]);

  const confirmEnabled = canConfirmRemoteAction({
    plan,
    typed,
    ackChecked,
    running,
    blocked,
    hasResult: !!result,
  });

  async function handleConfirm() {
    if (!confirmEnabled) return;
    clearCancelRetry();
    runSeqRef.current += 1;
    sentRef.current = true;
    tokenActiveRef.current = false;
    cancelPostedRef.current = false;
    cancelSucceededRef.current = false;
    replyLostRef.current = false;
    lostRunErrRef.current = null;
    runningRef.current = true;
    setRunning(true);
    setCancelling(false);
    setReplyLost(false);
    setProgress(null);
    const runOptions = effectiveRemoteRunOptions(plan, ackChecked, options);
    try {
      const outcome = await remoteActionRun({
        connection,
        profile_id: plan.profile_id,
        action: plan.action,
        options: runOptions,
        review_token: plan.review_token,
        typed: plan.typed_guard ? typed : null,
        progress_id: plan.progress_id,
      });
      if (!mountedRef.current) return;
      clearCancelRetry();
      runSeqRef.current += 1;
      runningRef.current = false;
      replyLostRef.current = false;
      setRunning(false);
      setCancelling(false);
      setReplyLost(false);
      setResult(outcome);
      onDoneRef.current?.(outcome);
    } catch (err) {
      if (!mountedRef.current) return;
      const info = remoteActionErrorInfo(err);
      // HTTP 400 refusal before SSH started (nothing was run).
      if (info.status !== null && info.status < 500 && !info.unknownOutcome) {
        clearCancelRetry();
        runSeqRef.current += 1;
        runningRef.current = false;
        replyLostRef.current = false;
        setRunning(false);
        setCancelling(false);
        setReplyLost(false);
        const refusedOutcome: RemoteActionResult = {
          schema: "remote-action-result-1.0",
          action: plan.action,
          status: "refused",
          outcome: info.code || "refused",
          message: info.message,
          audit_id: info.audit_id,
          progress_id: plan.progress_id,
          steps: plan.commands.map((cmd) => ({
            profile_id: cmd.profile_id,
            unit: cmd.unit,
            command: cmd.command,
            exit_code: null,
            outcome: "not_sent",
            output: "",
            truncated: false,
            reason: info.message,
            verification: null,
          })),
          after_report: null,
        };
        setResult(refusedOutcome);
        onDoneRef.current?.(refusedOutcome);
        return;
      }
      // HTTP 500 RunOutcomeUnknown or dropped network reply -> check progress, keep polling if still running.
      try {
        const snap = await api<PolledProgress>("live/action/progress", {
          progress_id: plan.progress_id,
        });
        if (!mountedRef.current) return;
        if (
          (info.status === null || !info.unknownOutcome) &&
          (snap?.phase === "received" ||
            snap?.phase === "checking" ||
            snap?.phase === "sending" ||
            snap?.phase === "reading")
        ) {
          lostRunErrRef.current = err;
          replyLostRef.current = true;
          setReplyLost(true);
          setProgress(snap);
          return;
        }
        clearCancelRetry();
        runSeqRef.current += 1;
        runningRef.current = false;
        replyLostRef.current = false;
        setRunning(false);
        setCancelling(false);
        setReplyLost(false);
        const unknownOutcome = unknownRemoteActionResult(
          plan,
          err,
          snap?.states,
          snap?.phase,
        );
        setResult(unknownOutcome);
        onDoneRef.current?.(unknownOutcome);
        return;
      } catch {
        if (!mountedRef.current) return;
      }
      clearCancelRetry();
      runSeqRef.current += 1;
      runningRef.current = false;
      replyLostRef.current = false;
      setRunning(false);
      setCancelling(false);
      setReplyLost(false);
      const unknownOutcome = unknownRemoteActionResult(plan, err);
      setResult(unknownOutcome);
      onDoneRef.current?.(unknownOutcome);
    }
  }

  async function handleAcknowledgePending() {
    if (ackBusy) return;
    setAckBusy(true);
    setAckError("");
    try {
      const ack = await remoteActionAcknowledge({
        connection,
        profile_id: plan.profile_id,
      });
      if (!mountedRef.current) return;
      setAckResult(ack);
      onAcknowledged?.(ack);
    } catch (err) {
      if (!mountedRef.current) return;
      setAckError(remoteActionErrorInfo(err).message);
    } finally {
      if (mountedRef.current) setAckBusy(false);
    }
  }

  const connType =
    plan.policy?.connection_type === "development"
      ? "development"
      : plan.policy?.connection_type === "production"
        ? "production"
        : connection.type || "production";
  const readOnly = plan.policy?.read_only === true || connection.read_only === true;
  const rolling = isRollingRemotePlan(plan);
  const commandBlockText = plan.commands.map((c) => c.command).join("\n");
  const impact = plan.cluster_impact;
  const { failover: failoverWarning, warnings: planWarnings } = splitPrimaryFailoverWarning(plan);
  const summary = result ? remoteOutcomeSummary(result) : null;
  const rollingSummary = rolling && result ? summarizeRollingResult(plan, result) : null;
  const beforeAfterRows = result ? buildBeforeAfterRows(plan, result) : [];
  const canAckPending =
    !!result && result.status === "refused" && result.outcome === "pending_audit" && !ackResult;

  const targetSummary = rolling
    ? `${impact?.topology || plan.profile_name} (${plan.commands.length} members)`
    : `${plan.profile_name} · ${plan.unit}`;

  const baseRows: [string, React.ReactNode][] = [
    ["Target", targetSummary],
    [
      "Connection policy",
      `${TYPE_LABEL[connType]}${readOnly ? ", read-only" : ""} (risky action)`,
    ],
    ["Runs as", <code>{plan.runs_as}</code>],
  ];

  if (!rolling) {
    baseRows.push(["SSH target", <code>{plan.ssh_target}</code>]);
    baseRows.push([
      "Host key fingerprint",
      <code className="remote-fingerprint">{plan.host_key_fingerprint}</code>,
    ]);
    baseRows.push(["Unit", <code>{plan.unit}</code>]);
    baseRows.push([
      "Unit file (FragmentPath)",
      plan.proof.fragment_path ? (
        <code className="service-path">{plan.proof.fragment_path}</code>
      ) : (
        "Not reported"
      ),
    ]);
    if (plan.sudo?.matched_command) {
      baseRows.push(["Sudo rule matched", <code>{plan.sudo.matched_command}</code>]);
    }
    if (plan.proof.timeout_stop_s != null || plan.proof.timeout_start_s != null) {
      const stopTxt =
        typeof plan.proof.timeout_stop_s === "number" ? `${plan.proof.timeout_stop_s} s` : "Default";
      const startTxt =
        typeof plan.proof.timeout_start_s === "number" ? `${plan.proof.timeout_start_s} s` : "Default";
      baseRows.push(["Systemd timeouts", `Stop ${stopTxt}, Start ${startTxt}`]);
    }
  } else {
    baseRows.push(["Execution order", "Sequential, one node at a time (Primary + Synced verified after each step)"]);
  }

  const stepLiveStates = plan.commands.map((_c, idx) => {
    const raw = progress?.states?.[idx];
    if (replyLost && progress?.phase !== "finished") {
      return "unknown";
    }
    return raw || "waiting";
  });

  return createPortal(
    <dialog
      ref={dialogRef}
      className="confirm-sheet ops-confirm action-review remote-action-sheet"
      role="alertdialog"
      tabIndex={-1}
      aria-labelledby={titleId}
      aria-describedby={descId}
      aria-busy={running || undefined}
      onCancel={(e) => {
        e.preventDefault();
        handleDialogClose();
      }}
    >
      <ConnectionTypeBand
        connection={connection}
        label={connectionLabel || plan.profile_name}
        type={connType}
        readOnly={readOnly}
      />
      <div className="dialog-heading">
        <div>
          <div className="eyebrow remote-sheet-eyebrow">
            <span>Remote host action</span>
            <StatusPill tone="problem" label="Risky" />
          </div>
          <h2 id={titleId}>{plan.label}</h2>
        </div>
      </div>

      <div className="sheet-body">
        <p id={descId} className="sheet-lead">
          {rolling
            ? `Runs on ${plan.commands.length} Galera nodes sequentially through passwordless sudo over pinned SSH.`
            : `Runs on ${plan.profile_name} (${plan.ssh_target}) through passwordless sudo over pinned SSH.`}
        </p>

        {result && summary ? (
          <>
            <div className="action-outcome" role="status" data-status={result.status}>
              <StatusPill tone={summary.tone} label={summary.label} />
              <p>{summary.detail}</p>
              {summary.isUnknown && (
                <p className="hint">
                  Do not run this action again until you check the host service state, SQL status, and the Audit log.
                </p>
              )}
              {summary.isPartial && (
                <p className="hint">
                  Earlier steps completed on the host; remaining steps were stopped and were not sent.
                </p>
              )}
            </div>

            {rollingSummary && (summary.isPartial || summary.isUnknown) && (
              <section className="remote-impact-section" aria-label="Nodes that ran and did not run">
                <h4>Rolling restart summary</h4>
                <Fields
                  rows={[
                    [
                      "Ran",
                      rollingSummary.ranNodes.length
                        ? rollingSummary.ranNodes
                            .map((n) => `${n.profile_name} (${n.statusLabel}${n.reason ? `: ${n.reason}` : ""})`)
                            .join("; ")
                        : "None",
                    ],
                    rollingSummary.unknownNodes.length > 0
                      ? [
                          "Outcome unknown",
                          rollingSummary.unknownNodes
                            .map((n) => `${n.profile_name} (${n.reason || "may have run"})`)
                            .join("; "),
                        ]
                      : null,
                    [
                      "Did not run",
                      rollingSummary.notSentNodes.length
                        ? rollingSummary.notSentNodes
                            .map((n) => `${n.profile_name} (${n.reason || "not sent"})`)
                            .join("; ")
                        : "None",
                    ],
                  ]}
                />
              </section>
            )}

            {beforeAfterRows.length > 0 && (
              <table className="action-effect remote-before-after">
                <caption>Before and after verification</caption>
                <thead>
                  <tr>
                    <th scope="col">What</th>
                    <th scope="col">Before</th>
                    <th scope="col">After</th>
                  </tr>
                </thead>
                <tbody>
                  {beforeAfterRows.map((row, idx) => (
                    <tr
                      key={idx}
                      data-changed={row.before !== row.after ? "true" : undefined}
                    >
                      <th scope="row">{row.what}</th>
                      <td>{row.before}</td>
                      <td>{row.after}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            <ol className="action-steps remote-steps" aria-label="Executed steps">
              {result.steps.map((step, idx) => {
                const pill = remoteStepOutcomePill(step.outcome);
                const vPill = step.verification ? remoteVerificationPill(step.verification.state) : null;
                const vDetail = verificationDetailLine(step.verification);
                const planCmd =
                  (step.profile_id
                    ? plan.commands.find((c) => c.profile_id === step.profile_id)
                    : undefined) || plan.commands[idx];
                const nodeName = planCmd?.profile_name || step.profile_id || "";
                return (
                  <li key={idx} className="remote-step-item" data-state={step.outcome}>
                    <div className="remote-step-head">
                      {rolling && nodeName && <strong className="remote-step-node">{nodeName}</strong>}
                      <code>{step.command || step.unit || planCmd?.command || plan.unit}</code>
                      <span className="action-step-state">
                        <StatusPill tone={pill.tone} label={pill.label} />
                        {vPill && <StatusPill tone={vPill.tone} label={vPill.label} />}
                      </span>
                    </div>
                    <div className="remote-step-meta">
                      {typeof step.exit_code === "number" && (
                        <span className="hint">Exit {step.exit_code}</span>
                      )}
                      {step.reason && <span className="hint">{step.reason}</span>}
                      {vDetail && <span className="hint">{vDetail}</span>}
                    </div>
                    {step.output && (
                      <div className="remote-step-output-wrap">
                        <pre className="ops-pre remote-step-output" tabIndex={0} aria-label="Command output">
                          <code>{step.output}</code>
                        </pre>
                        {step.truncated && (
                          <p className="hint">Output was truncated at the server limit.</p>
                        )}
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>

            {canAckPending && (
              <div className="remote-ack-pending" role="region" aria-label="Abandoned pending claim">
                <p className="hint">
                  If the previous command timed out without finishing its audit record, acknowledge its unknown outcome to clear the node claim.
                </p>
                {ackError && (
                  <p className="form-error" role="alert">
                    {ackError}
                  </p>
                )}
                <button
                  type="button"
                  className="button"
                  disabled={ackBusy}
                  onClick={() => void handleAcknowledgePending()}
                >
                  {ackBusy ? "Acknowledging…" : "Acknowledge unknown outcome"}
                </button>
              </div>
            )}

            {ackResult && (
              <p className="hint" role="status">
                Recorded outcome unknown for audit {String(ackResult.audit_id)}. You can review this action again now.
              </p>
            )}

            {(result.audit_id !== null || result.status !== "refused") && (
              <p className="hint action-audit">
                {result.status === "unknown"
                  ? "Recorded in the Audit log as outcome unknown."
                  : "Recorded in the Audit log."}{" "}
                <button
                  type="button"
                  className="text-button"
                  onClick={() => openRemoteAuditLog(result.audit_id, onOpenAudit)}
                >
                  Open the Audit log
                </button>
              </p>
            )}
          </>
        ) : running ? (
          <>
            <p className="action-phase" role="status" aria-live="polite">
              <span className="spinner" aria-hidden="true" />{" "}
              {runningPhaseText(plan, progress, elapsedS, cancelling, replyLost)}
            </p>
            <ol className="action-steps" aria-label="Host commands and their state">
              {plan.commands.map((cmd, idx) => {
                const state = stepLiveStates[idx];
                const pill = remoteStepOutcomePill(state);
                return (
                  <li key={`${cmd.profile_id}:${idx}`} data-state={state}>
                    {rolling && cmd.profile_name && <strong className="remote-step-node">{cmd.profile_name}</strong>}
                    <code>{cmd.command}</code>
                    <span className="action-step-state">
                      {state === "sent" && <span className="spinner" aria-hidden="true" />}
                      <StatusPill tone={pill.tone} label={pill.label} />
                    </span>
                  </li>
                );
              })}
            </ol>
            <p className="hint">
              Sent once under single-use review token. Cancel asks the server to stop before spawn or terminate the SSH command if already started.
            </p>
          </>
        ) : (
          <>
            <Commands
              label={
                rolling
                  ? "Exact host commands to run one by one"
                  : "Exact host command to run"
              }
              text={commandBlockText}
            />

            <Fields label="Host and service details" rows={baseRows} />

            {rolling && impact?.nodes && impact.nodes.length > 0 && (
              <Disclosure
                title="Rolling restart order and host details"
                count={impact.nodes.length}
                open={true}
                className="remote-nodes-disclosure"
              >
                <div className="remote-table-wrap">
                  <table className="remote-nodes-table">
                    <thead>
                      <tr>
                        <th scope="col">Order</th>
                        <th scope="col">Node</th>
                        <th scope="col">Unit</th>
                        <th scope="col">SSH target</th>
                        <th scope="col">Host key</th>
                      </tr>
                    </thead>
                    <tbody>
                      {impact.nodes.map((n, idx) => {
                        if (isBootstrapNode(n)) return null;
                        return (
                          <tr key={n.profile_id}>
                            <td>{idx + 1}</td>
                            <td>{n.profile_name}</td>
                            <td>
                              <code>{n.unit}</code>
                            </td>
                            <td>
                              <code>{n.ssh_target}</code>
                            </td>
                            <td>
                              <code className="remote-fingerprint">{n.host_key_fingerprint}</code>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Disclosure>
            )}

            <section className="remote-proof-section" aria-label="Same-server proof">
              <div className="remote-proof-head">
                <StatusPill
                  tone={plan.proof.status === "proved" ? "ok" : "watch"}
                  label={plan.proof.mode === "last_proved" ? "Last proved (stopped)" : "Proved (live)"}
                />
                {plan.proof.detail && <span className="hint">{plan.proof.detail}</span>}
              </div>

              {plan.proof.mode === "live" ? (
                <>
                  {!rolling && (plan.proof.main_pid != null || plan.proof.started_at) && (
                    <Fields
                      rows={[
                        typeof plan.proof.main_pid === "number" && plan.proof.main_pid > 0
                          ? ["Main PID", <code className="service-mono">{plan.proof.main_pid}</code>]
                          : null,
                        plan.proof.started_at
                          ? ["Started at", formatTimeShort(plan.proof.started_at)]
                          : null,
                      ]}
                    />
                  )}
                  {!rolling && plan.proof.checks && plan.proof.checks.length > 0 && (
                    <Disclosure
                      title="Same-server proof checks"
                      count={plan.proof.checks.length}
                      className="remote-proof-checks"
                    >
                      <ul className="service-checks">
                        {plan.proof.checks.map((c) => (
                          <li key={c.id} className="service-check-item">
                            <span className="service-check-name">{proofCheckLabel(c.id)}</span>
                            <StatusPill
                              tone={c.ok === true ? "ok" : c.ok === false ? "problem" : "unknown"}
                              label={c.ok === true ? "Matched" : c.ok === false ? "Mismatch" : "Unavailable"}
                            />
                            <span className="service-check-detail">{c.detail}</span>
                          </li>
                        ))}
                      </ul>
                    </Disclosure>
                  )}
                  {rolling && plan.proof.nodes && plan.proof.nodes.length > 0 && (
                    <Fields
                      rows={plan.proof.nodes.map((np) => [
                        np.profile_name,
                        `Proved (MainPID ${np.proof.main_pid ?? "unknown"})`,
                      ])}
                    />
                  )}
                </>
              ) : (
                plan.proof.last_proved && (
                  <Fields
                    rows={[
                      ["Proved at", formatTimeShort(plan.proof.last_proved.proved_at)],
                      plan.proof.last_proved.unit
                        ? ["Saved unit", <code>{plan.proof.last_proved.unit}</code>]
                        : null,
                      plan.proof.last_proved.hostname
                        ? ["Saved hostname", <code>{plan.proof.last_proved.hostname}</code>]
                        : null,
                      plan.proof.last_proved.host_key_fingerprint
                        ? [
                            "Saved host key",
                            <code className="remote-fingerprint">
                              {plan.proof.last_proved.host_key_fingerprint}
                            </code>,
                          ]
                        : null,
                    ]}
                  />
                )
              )}
            </section>

            {impact && (
              <section className="remote-impact-section" aria-label="Cluster impact">
                <h4>Cluster impact</h4>
                <Fields
                  rows={[
                    [
                      "Cluster kind",
                      impact.kind === "galera" ? "Galera / Percona XtraDB Cluster" : "InnoDB Cluster / Group Replication",
                    ],
                    ["Quorum before", quorumText(impact, "before")],
                    ["Quorum after", quorumText(impact, "after")],
                    impact.member_role ? ["Member role", impact.member_role] : null,
                    typeof impact.primary_synced_peers === "number"
                      ? ["Primary Synced peers", String(impact.primary_synced_peers)]
                      : null,
                    typeof impact.seqno === "number"
                      ? ["Bootstrap seqno", <code className="service-mono">{impact.seqno}</code>]
                      : null,
                    typeof impact.safe_to_bootstrap === "boolean"
                      ? [
                          "safe_to_bootstrap",
                          <code>{impact.safe_to_bootstrap ? "1 (safe)" : "0"}</code>,
                        ]
                      : null,
                    impact.grastate
                      ? [
                          "grastate.dat",
                          <code>
                            {`seqno: ${impact.grastate.seqno ?? "unknown"}, safe_to_bootstrap: ${
                              impact.grastate.safe_to_bootstrap === true
                                ? "1"
                                : impact.grastate.safe_to_bootstrap === false
                                  ? "0"
                                  : "unknown"
                            }`}
                          </code>,
                        ]
                      : null,
                    impact.flavor
                      ? [
                          "Bootstrap path",
                          impact.flavor === "pxc"
                            ? `PXC (${impact.bootstrap_unit || "mysql@bootstrap.service"})`
                            : "MariaDB (galera_new_cluster)",
                        ]
                      : null,
                  ]}
                />

                {impact.action === "galera_bootstrap" && impact.nodes && impact.nodes.length > 0 && (
                  <Disclosure
                    title="Cluster node positions (grastate.dat)"
                    count={impact.nodes.length}
                    open={true}
                    className="remote-nodes-disclosure"
                  >
                    <div className="remote-table-wrap">
                      <table className="remote-nodes-table">
                        <thead>
                          <tr>
                            <th scope="col">Node</th>
                            <th scope="col">seqno</th>
                            <th scope="col">safe_to_bootstrap</th>
                            <th scope="col">gvwstate.dat</th>
                          </tr>
                        </thead>
                        <tbody>
                          {impact.nodes.map((n) => {
                            if (!isBootstrapNode(n)) return null;
                            return (
                              <tr key={n.profile_id}>
                                <td>{n.profile_name}</td>
                                <td>
                                  <code className="service-mono">{n.seqno ?? "unknown"}</code>
                                </td>
                                <td>
                                  <code>
                                    {n.safe_to_bootstrap === true
                                      ? "1"
                                      : n.safe_to_bootstrap === false
                                        ? "0"
                                        : "unknown"}
                                  </code>
                                </td>
                                <td>{n.has_gvwstate ? "Present" : "Missing"}</td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </Disclosure>
                )}

                {impact.primary_failover && (
                  <p className="ops-warning" role="note">
                    {failoverWarning ||
                      "Primary failover: this member is currently PRIMARY. Stopping or restarting it will elect a new primary; consider running Make primary in Topology first."}
                  </p>
                )}
              </section>
            )}

            {blocked && (
              <p className="ops-warning" role="alert">
                {blocked}
              </p>
            )}
            {planWarnings.map((line, i) => (
              <p className="ops-warning" role="note" key={i}>
                {line}
              </p>
            ))}
            {plan.policy?.text && !isDuplicateTypedGuardPolicyText(plan.policy.text, plan.typed_guard) && (
              <p className="hint">{plan.policy.text}</p>
            )}

            {requiresBootstrapAck(plan) && (
              <div className="remote-ack-box">
                <Checkbox checked={ackChecked} disabled={running} onChange={setAckChecked}>
                  {impact?.acknowledgement || DEFAULT_BOOTSTRAP_ACK}
                </Checkbox>
              </div>
            )}

            {plan.typed_guard && (
              <label className="ops-field action-typed" htmlFor={typedId}>
                <span>
                  Type <code>{plan.typed_guard}</code> to confirm
                </span>
                <input
                  id={typedId}
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  value={typed}
                  disabled={running}
                  onChange={(e) => setTyped(e.target.value)}
                />
              </label>
            )}

            <p className="hint">
              Before running, myflames re-reads the target, host keys, and sudo rules, and sends nothing if anything changed.
            </p>
          </>
        )}
      </div>

      <div className="dialog-actions sheet-actions">
        <span className="sheet-progress" role="status" aria-live="polite" data-busy={running || undefined}>
          {running && (
            <span className="sheet-progress-text">
              {cancelling ? "Cancelling" : replyLost ? "Reply lost; checking progress" : "Running on host"}
            </span>
          )}
        </span>
        <div className="sheet-buttons">
          {result ? (
            <button ref={doneButtonRef} type="button" className="button primary" onClick={handleDialogClose}>
              Close
            </button>
          ) : running ? (
            <>
              <button
                ref={cancelButtonRef}
                type="button"
                className="button"
                disabled={cancelling}
                onClick={postCancel}
              >
                {cancelling ? "Cancelling…" : "Cancel"}
              </button>
              <button
                type="button"
                className="button action-button danger-solid is-pending"
                aria-disabled="true"
                aria-busy="true"
              >
                <span className="action-button-label is-busy">
                  <span>
                    <span className="spinner" aria-hidden="true" />
                    Running…
                  </span>
                </span>
              </button>
            </>
          ) : (
            <>
              <button
                ref={cancelButtonRef}
                type="button"
                className="button"
                onClick={handleDialogClose}
              >
                Cancel
              </button>
              <button
                type="button"
                className="button action-button danger-solid"
                disabled={!confirmEnabled}
                onClick={() => void handleConfirm()}
              >
                {plan.label}
              </button>
            </>
          )}
        </div>
      </div>
    </dialog>,
    document.body,
  );
}
