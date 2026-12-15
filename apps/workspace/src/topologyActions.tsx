// Cluster and member actions over SSH for one topology: the plan step, its
// inline feedback and the review sheet. Shared by the Connections inspector
// (Home) and the Topology place's Cluster actions tab, so both offer the same
// commands with the same blockers. A click asks the backend for a plan
// (POST /api/remote/action/plan); only RemoteActionSheet runs a reviewed plan.
// Nothing here opens a session on its own.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { revokeReview, type Connection } from "./api";
import type {
  ConnDatabase,
  ConnectionsActionEntry,
  ConnectionsMemberActionId,
  ConnectionsTopologyActionId,
} from "./connectionsModel";
import { useWritePolicy } from "./Connections";
import { lazyComponent } from "./lazy";
import {
  remoteActionAcknowledge,
  remoteActionErrorInfo,
  remoteActionPlan,
  type RemoteActionId,
} from "./remoteApi";
import {
  InlineActionOutcome,
  InlineActionRefusal,
  InlineProgress,
  isAbortError,
  planBasis,
  PLAN_BASIS_CHANGED,
  type ActiveInspectorPlan,
  type InlineOutcomeState,
  type InlinePlanError,
} from "./remoteInline";

const RemoteActionSheet = lazyComponent(() =>
  import("./RemoteActionSheet").then((m) => m.RemoteActionSheet),
);

export type TopologyActionRunner = {
  /** The id of the action being planned in this scope prefix ("topology:" or
   * "member:<id>:"), or "" when none is. */
  planningIn(prefix: string): string;
  /** True while any plan request or review sheet is open, or the caller is busy. */
  locked: boolean;
  startTopology(entry: ConnectionsActionEntry<ConnectionsTopologyActionId>): void;
  startMember(
    memberId: string,
    memberName: string,
    entry: ConnectionsActionEntry<ConnectionsMemberActionId>,
  ): void;
  /** Progress, refusal and outcome lines for one scope ("topology" or "member:<id>"). */
  feedback(scopeKey: string): ReactNode;
  /** The review sheet of the plan in progress; render it once. */
  sheet: ReactNode;
};

export function useTopologyActions({
  topologyName,
  members,
  busy,
  buildConnection,
  onRevision,
  basisScope = "",
}: {
  topologyName: string;
  /** The topology's saved database connections, in saved order. */
  members: ConnDatabase[];
  busy: boolean;
  /** The connection a plan for this member is sent on, or null when its saved
   * settings are not loaded. */
  buildConnection(profileId: string): Connection | null;
  /** A run recorded a new remote_access revision for this member. */
  onRevision?(profileId: string, revision: number): void;
  /** The topology's endpoint and membership (TopologyPlace's recoveryKey):
   * an open review sheet's Confirm waits when it changes. */
  basisScope?: string;
}): TopologyActionRunner {
  const policyBlocked = useWritePolicy()?.blocked ?? "";
  const [planningKey, setPlanningKey] = useState("");
  const [progress, setProgress] = useState<{ scopeKey: string; text: string } | null>(null);
  const [planError, setPlanError] = useState<InlinePlanError | null>(null);
  const [activePlan, setActivePlan] = useState<ActiveInspectorPlan | null>(null);
  const [lastOutcome, setLastOutcome] = useState<InlineOutcomeState | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackNotice, setAckNotice] = useState<{ scopeKey: string; text: string } | null>(null);

  const reqAbort = useRef<AbortController | null>(null);
  const reqSeq = useRef(0);
  const topoNameRef = useRef(topologyName);
  topoNameRef.current = topologyName;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      reqSeq.current += 1;
      reqAbort.current?.abort();
      reqAbort.current = null;
    };
  }, []);

  // Switching to another topology aborts any in-flight click request and clears inline results.
  useEffect(() => {
    reqSeq.current += 1;
    reqAbort.current?.abort();
    reqAbort.current = null;
    setPlanningKey("");
    setProgress(null);
    setPlanError(null);
    setActivePlan(null);
    setLastOutcome(null);
    setAckBusy(false);
    setAckNotice(null);
  }, [topologyName]);

  function cancelInFlight() {
    reqSeq.current += 1;
    reqAbort.current?.abort();
    reqAbort.current = null;
    setPlanningKey("");
    setProgress(null);
  }

  async function runPlanRequest({
    scopeKey,
    actionKey,
    profileId,
    actionId,
    actionLabel,
    targetLabel,
  }: {
    scopeKey: string;
    actionKey: string;
    profileId: string;
    actionId: RemoteActionId;
    actionLabel: string;
    targetLabel: string;
  }) {
    if (planningKey || activePlan || busy) return;
    const reqConn = buildConnection(profileId);
    if (!reqConn) {
      setPlanError({
        scopeKey,
        profileId,
        connection: null,
        targetLabel,
        message: "The saved database connection settings are not loaded.",
        code: "unsaved_profile",
        fix: "Reload the Connections list and try again.",
        sudoers_line: null,
      });
      return;
    }

    reqAbort.current?.abort();
    const controller = new AbortController();
    reqAbort.current = controller;
    const seq = ++reqSeq.current;
    const topoName = topologyName;
    setPlanningKey(actionKey);
    setProgress({
      scopeKey,
      text: `Planning ${actionLabel.replace(/[….]+$/, "")} on ${targetLabel}…`,
    });
    setPlanError(null);
    setAckNotice(null);

    try {
      const plan = await remoteActionPlan(
        {
          connection: reqConn,
          profile_id: profileId,
          action: actionId,
          options: {},
        },
        controller.signal,
      );
      if (!mountedRef.current || reqSeq.current !== seq || topoNameRef.current !== topoName) {
        revokeReview(plan.review_token);
        return;
      }
      setActivePlan({
        scopeKey,
        profileId,
        label: targetLabel,
        connection: reqConn,
        plan,
        basis: planBasis(reqConn, basisScope),
      });
    } catch (err) {
      if (isAbortError(err) || !mountedRef.current || reqSeq.current !== seq || topoNameRef.current !== topoName) return;
      const info = remoteActionErrorInfo(err);
      setPlanError({
        scopeKey,
        profileId,
        connection: reqConn,
        targetLabel,
        message: info.message,
        code: info.code,
        fix: info.fix,
        sudoers_line: info.sudoers_line,
      });
    } finally {
      if (mountedRef.current && reqSeq.current === seq) {
        setPlanningKey("");
        setProgress(null);
        reqAbort.current = null;
      }
    }
  }

  function startTopology(entry: ConnectionsActionEntry<ConnectionsTopologyActionId>) {
    const target =
      entry.id === "galera_bootstrap"
        ? members.find((m) => !m.read_only) || members[0]
        : members[0];
    if (!target) return;
    void runPlanRequest({
      scopeKey: "topology",
      actionKey: `topology:${entry.id}`,
      profileId: target.id,
      actionId: entry.id,
      actionLabel: entry.label,
      targetLabel: topologyName,
    });
  }

  function startMember(
    memberId: string,
    memberName: string,
    entry: ConnectionsActionEntry<ConnectionsMemberActionId>,
  ) {
    void runPlanRequest({
      scopeKey: `member:${memberId}`,
      actionKey: `member:${memberId}:${entry.id}`,
      profileId: memberId,
      actionId: entry.id,
      actionLabel: entry.label,
      targetLabel: memberName,
    });
  }

  async function handleAcknowledgePending(errState: InlinePlanError) {
    if (ackBusy || !errState.connection) return;
    const topoName = topologyName;
    setAckBusy(true);
    setAckNotice(null);
    try {
      const ack = await remoteActionAcknowledge({
        connection: errState.connection,
        profile_id: errState.profileId,
      });
      if (!mountedRef.current || topoNameRef.current !== topoName) return;
      setPlanError(null);
      setAckNotice({
        scopeKey: errState.scopeKey,
        text: `Recorded unknown outcome for audit ${String(ack.audit_id)}. You can plan an action again.`,
      });
    } catch (err) {
      if (!mountedRef.current || topoNameRef.current !== topoName) return;
      const info = remoteActionErrorInfo(err);
      setPlanError({
        ...errState,
        message: info.message,
        code: info.code,
        fix: info.fix,
        sudoers_line: info.sudoers_line,
      });
    } finally {
      if (mountedRef.current) setAckBusy(false);
    }
  }

  const feedback = (scopeKey: string) => (
    <>
      {progress?.scopeKey === scopeKey && (
        <InlineProgress text={progress.text} onCancel={cancelInFlight} />
      )}
      {planError?.scopeKey === scopeKey && (
        <InlineActionRefusal
          error={planError}
          ackBusy={ackBusy}
          onAcknowledge={
            planError.code === "pending_audit" && planError.connection
              ? () => void handleAcknowledgePending(planError)
              : undefined
          }
          onDismiss={() => setPlanError(null)}
        />
      )}
      {ackNotice?.scopeKey === scopeKey && (
        <p className="hint service-action-notice" role="status">
          {ackNotice.text}
        </p>
      )}
      {lastOutcome?.scopeKey === scopeKey && planError?.scopeKey !== scopeKey && (
        <InlineActionOutcome outcome={lastOutcome} onDismiss={() => setLastOutcome(null)} />
      )}
    </>
  );

  // Confirm waits while writes are blocked here, or when the target's saved
  // connection or the topology changed since the plan (the backend refuses
  // those too; this keeps the sheet from offering a run it will refuse).
  const sheetBlocked = !activePlan ? ""
    : policyBlocked || (planBasis(buildConnection(activePlan.profileId), basisScope) !== activePlan.basis ? PLAN_BASIS_CHANGED : "");
  const sheet = activePlan ? (
    <RemoteActionSheet
      plan={activePlan.plan}
      blocked={sheetBlocked || undefined}
      connection={activePlan.connection}
      connectionLabel={activePlan.label}
      onDone={(result) => {
        if (!mountedRef.current || topoNameRef.current !== topologyName) return;
        setLastOutcome({
          scopeKey: activePlan.scopeKey,
          targetLabel: activePlan.label,
          result,
          plan: activePlan.plan,
        });
        const rev = result.after_report?.revision;
        if (typeof rev === "number" && Number.isInteger(rev)) {
          onRevision?.(result.after_report?.profile_id || activePlan.profileId, rev);
        }
      }}
      onAcknowledged={(ack) => {
        if (!mountedRef.current || topoNameRef.current !== topologyName) return;
        setAckNotice({
          scopeKey: activePlan.scopeKey,
          text: `Recorded unknown outcome for audit ${String(ack.audit_id)}. You can plan an action again.`,
        });
      }}
      onClose={() => setActivePlan(null)}
    />
  ) : null;

  return {
    planningIn: (prefix) => (planningKey.startsWith(prefix) ? planningKey.slice(prefix.length) : ""),
    locked: busy || !!planningKey || !!activePlan,
    startTopology,
    startMember,
    feedback,
    sheet,
  };
}
