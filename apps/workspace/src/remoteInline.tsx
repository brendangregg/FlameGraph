// Inline feedback for remote actions planned from a list of servers: the
// planning line with Cancel, a refusal with its fix and sudoers entry, and the
// outcome of a reviewed run. Shared by the Connections inspector and the
// Topology place's Cluster actions; the plan and run stay in RemoteActionSheet.
import type { Connection } from "./api";
import { Commands } from "./Commands";
import { StatusPill, type Tone } from "./kit";
import { trimTrailingPeriods, type RemoteActionPlan, type RemoteActionResult } from "./remoteApi";
import { connectionKey } from "./binding";

export type InlinePlanError = {
  scopeKey: string;
  profileId: string;
  connection: Connection | null;
  targetLabel?: string;
  message: string;
  code: string;
  fix: string | null;
  sudoers_line: string | null;
};

export type ActiveInspectorPlan = {
  scopeKey: string;
  profileId: string;
  label: string;
  connection: Connection;
  plan: RemoteActionPlan;
  /** What the plan was made against (target endpoint and safety, and the
   * topology's endpoint and membership): when it changes, Confirm waits. */
  basis?: string;
};

/** The basis of a remote action plan: the target connection's identity
 * (connectionKey: saved id, endpoint, TLS, SSH, type, read-only, topology),
 * plus a caller scope (a topology's endpoint and membership). */
export function planBasis(conn: Connection | null, scope = ""): string {
  if (!conn) return "";
  return JSON.stringify([scope, connectionKey(conn)]);
}

export const PLAN_BASIS_CHANGED = "The saved connection or the topology changed after this plan was made. Close it and plan again.";

export type InlineOutcomeState = {
  scopeKey: string;
  targetLabel?: string;
  result: RemoteActionResult;
  /** The plan that ran: a rolling command's outcome names each node. */
  plan?: RemoteActionPlan;
};

/** Per node, which hosts a rolling command (several commands, one per node)
 * ran on, may have run on, and never reached, when it stopped part way or
 * its outcome is unknown; empty otherwise (the message says it all). Kept
 * here rather than in the lazily loaded RemoteActionSheet. */
export function rollingOutcomeLine(plan: RemoteActionPlan, result: RemoteActionResult): string {
  const isRolling = plan.action === "galera_rolling_restart" || plan.commands.length > 1;
  if (!isRolling || (result.status !== "partial" && result.status !== "unknown")) return "";
  const ran: string[] = [];
  const unknown: string[] = [];
  const notSent: string[] = [];
  const used = new Set<number>();
  plan.commands.forEach((cmd, idx) => {
    let at = result.steps.findIndex((s, i) => !used.has(i) && !!s.profile_id && s.profile_id === cmd.profile_id);
    if (at < 0 && idx < result.steps.length && !used.has(idx)) at = idx;
    if (at >= 0) used.add(at);
    const step = at >= 0 ? result.steps[at] : undefined;
    const outcome = step?.outcome || (result.status === "unknown" ? "unknown" : "not_sent");
    // In parentheses inside a sentence: no closing period of its own.
    const reason = trimTrailingPeriods((step?.reason || step?.verification?.detail || "").trim());
    if (outcome === "ok" || outcome === "error") {
      const state = step?.verification?.state;
      const how = outcome === "error" ? `failed${reason ? `: ${reason}` : ""}`
        : state === "verified" ? "verified"
          : state === "joining" ? `still syncing${reason ? `: ${reason}` : ""}`
            : state ? `check ${state}${reason ? `: ${reason}` : ""}`
              : reason || "ran";
      ran.push(`${cmd.profile_name} (${how})`);
    } else if (outcome === "unknown") {
      // As the sheet reads it: an unknown outcome may have run.
      unknown.push(`${cmd.profile_name} (${reason || "may have run"})`);
    } else {
      notSent.push(`${cmd.profile_name}${reason ? ` (${reason})` : ""}`);
    }
  });
  return [
    // "Ran: none" only when no node may have run either.
    ran.length ? `Ran: ${ran.join(", ")}` : unknown.length ? "" : "Ran: none",
    unknown.length ? `Unknown: ${unknown.join(", ")}` : "",
    notSent.length ? `Did not run: ${notSent.join(", ")}` : "",
  ].filter(Boolean).join(". ") + ".";
}

export function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === "object" && (err as { name?: string }).name === "AbortError");
}

export function actionOutcomePill(result: RemoteActionResult): { tone: Tone; label: string } {
  // A step whose check after the command failed is a failure even though the
  // command itself exited 0 (as the Service view's serviceOutcomeMark reads it).
  if (result.status === "done" && result.steps.some((s) => s.verification?.state === "failed")) {
    return { tone: "problem", label: "Failed" };
  }
  if (result.status === "done") {
    if (result.steps.some((s) => s.verification?.state === "joining")) {
      return { tone: "watch", label: "Done (still syncing)" };
    }
    if (result.steps.some((s) => s.verification && s.verification.state !== "verified")) {
      return { tone: "watch", label: "Done (not fully verified)" };
    }
    return { tone: "ok", label: "Done" };
  }
  if (result.status === "unknown") return { tone: "watch", label: "Outcome unknown" };
  if (result.status === "partial") return { tone: "problem", label: "Partial" };
  if (result.status === "refused") return { tone: "unknown", label: "Nothing sent" };
  return { tone: "problem", label: "Failed" };
}

export function InlineProgress({ text, onCancel }: { text: string; onCancel: () => void }) {
  return (
    <div className="service-action-outcome" role="status" data-testid="conn-inspector-progress">
      <span className="spinner" aria-hidden="true" />
      <span className="service-action-outcome-text">{text}</span>
      <button type="button" className="text-button" onClick={onCancel}>
        Cancel
      </button>
    </div>
  );
}

export function InlineActionRefusal({
  error,
  ackBusy,
  onAcknowledge,
  onDismiss,
}: {
  error: InlinePlanError;
  ackBusy: boolean;
  onAcknowledge?: () => void;
  onDismiss: () => void;
}) {
  return (
    <div
      className="service-action-refusal"
      role="alert"
      data-testid="conn-inspector-refusal"
      data-error-code={error.code || undefined}
    >
      <p className="form-error">
        {error.targetLabel ? `${error.targetLabel}: ` : ""}
        {error.message}
      </p>
      {error.fix && <p className="hint">{error.fix}</p>}
      {error.sudoers_line && (
        <Commands text={error.sudoers_line} label="sudoers entry for remote action" />
      )}
      <div className="button-row">
        {error.code === "pending_audit" && onAcknowledge && (
          <button
            type="button"
            className="button"
            disabled={ackBusy}
            onClick={onAcknowledge}
          >
            {ackBusy ? "Acknowledging…" : "Acknowledge unknown outcome"}
          </button>
        )}
        <button type="button" className="text-button" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
    </div>
  );
}

export function InlineActionOutcome({
  outcome,
  onDismiss,
}: {
  outcome: InlineOutcomeState;
  onDismiss: () => void;
}) {
  const pill = actionOutcomePill(outcome.result);
  const nodes = outcome.plan ? rollingOutcomeLine(outcome.plan, outcome.result) : "";
  return (
    <div
      className="service-action-outcome"
      role="status"
      data-testid="conn-inspector-outcome"
      data-action-status={outcome.result.status}
    >
      <StatusPill tone={pill.tone} label={pill.label} />
      <span className="service-action-outcome-text">
        {outcome.targetLabel ? `${outcome.targetLabel}: ` : ""}
        {outcome.result.message}
        {nodes && <span className="service-action-outcome-nodes" data-testid="conn-inspector-outcome-nodes"> {nodes}</span>}
      </span>
      <button type="button" className="text-button" onClick={onDismiss}>
        Dismiss
      </button>
    </div>
  );
}
