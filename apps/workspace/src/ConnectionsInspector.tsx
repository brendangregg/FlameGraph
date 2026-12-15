// Presentational inspector for the Connections area (Home > Connections):
// displays details, related items (clickable via onSelect) and actions for a
// selected database connection, SSH connection, server connection, or topology.
// Stays metadata-only on open and selection: never opens a database or SSH
// session until the user clicks Check service or a host service action. A
// topology's cluster actions run in the Topology place, never here.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { revokeReview } from "./api";
import { ActionGroup } from "./CatalogActions";
import { Commands } from "./Commands";
import { SafetyTags, TypeDot, useConnectionsRemote } from "./Connections";
import { Icon } from "./components";
import {
  applyRemoteRevision,
  serverServiceActions,
  type ConnDatabase,
  type ConnKind,
  type ConnRef,
  type ConnServer,
  type ConnSsh,
  type ConnTopology,
  type ConnectionsActionEntry,
  type ConnectionsData,
  type ConnectionsServiceActionId,
  type LinkState,
} from "./connectionsModel";
import type { SshAuth } from "./filesApi";
import { Fields, InspectorSection, StatusPill, type Tone } from "./kit";
import { lazyComponent } from "./lazy";
import { hasClusterActions } from "./connectionsRoles";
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
import {
  decidingProofDetail,
  remoteActionAcknowledge,
  remoteActionErrorInfo,
  remoteActionPlan,
  remoteCheck,
  remoteStateReason,
  sudoDetailSentence,
  type RemoteActionId,
  type RemoteServiceDetails,
  type RemoteServiceReport,
} from "./remoteApi";
import {
  CLUSTER_LABEL, SSH_STALE_TEXT, clusterText, galeraNote, lastRead, memberCluster, memberRole, membersOf,
  savedClusterOf, sshMemberLabel, staleReason, topologyCluster,
  type ClusterSuggestion,
} from "./connectionsIdentity";
export { galeraNote };

const RemoteActionSheet = lazyComponent(() =>
  import("./RemoteActionSheet").then((m) => m.RemoteActionSheet),
);

export type InspectorActions = {
  onUse(profileId: string): void;
  onEditDatabase(profileId: string): void;
  onLinkSsh(profileId: string): void;
  onEditSsh(sshId: string): void;
  onOpenFiles(sshId: string): void;
  onDeleteDatabase(profileId: string): void;
  onDeleteSsh(sshId: string): void;
  onRemoveLink(profileId: string): void;
  onOpenTopology(name: string): void;
  /** Open the Topology place on its Cluster actions tab, using the topology first when it is not in use. */
  onClusterActions(name: string): void;
  onEditTopology(name: string): void;
  onNewTopology(member: ConnRef): void;
  onDeleteTopology(name: string): void;
  /** Open the topology editor pre-filled with a cluster's saved database connections. */
  onCreateTopologyFrom(suggestion: ClusterSuggestion): void;
  onSelect(ref: ConnRef): void;
};

export type ConnectionsInspectorProps = {
  item: ConnRef;
  data: ConnectionsData;
  /** Clusters whose saved database connections are not in one topology together. */
  suggestions?: ClusterSuggestion[];
  activeProfileId: string | null;
  activeTopology: string | null;
  busy?: boolean;
  actions: InspectorActions;
};

const KIND_LABEL: Record<ConnKind, string> = {
  database: "Database connection",
  ssh: "SSH connection",
  server: "Server connection",
  topology: "Topology",
};

const SSH_AUTH_LABEL: Record<SshAuth, string> = {
  agent: "SSH agent or keys",
  key: "Key file",
  password: "Password",
};

function linkStatePill(state: LinkState): { tone: Tone; label: string } {
  switch (state) {
    case "linked":
      return { tone: "ok", label: "Linked" };
    case "stale":
      return { tone: "watch", label: "Stale" };
    case "missing":
      return { tone: "problem", label: "Missing" };
  }
}

function linkStateExplanation(server: ConnServer): string {
  if (server.state === "stale") {
    if (staleReason(server) === "ssh_target_changed") {
      return SSH_STALE_TEXT;
    }
    return "The database connection's address changed after this link was saved; link it again.";
  }
  if (server.state === "missing") {
    return "The SSH connection was deleted.";
  }
  return "";
}

function renderClusterText(cluster: { label: string; name: string } | null): ReactNode {
  if (!cluster) return clusterText(null);
  return cluster.name ? <>{cluster.label} · <bdi>{cluster.name}</bdi></> : cluster.label;
}

function dbDisplayName(db: ConnDatabase): string {
  return db.name || db.target || db.id;
}

function sshDisplayName(ssh: ConnSsh): string {
  return ssh.name || ssh.target || ssh.id;
}

function serverDisplayName(
  server: ConnServer,
  db: ConnDatabase | undefined,
  ssh: ConnSsh | undefined,
): string {
  const left = db ? dbDisplayName(db) : server.profile_id;
  if (!ssh) return left;
  return `${left} · ${sshDisplayName(ssh)}`;
}

// ---- Inline feedback helpers for Connections remote actions -----------------

function checkServicePill(service: RemoteServiceDetails | null): { tone: Tone; label: string } {
  if (!service) return { tone: "unknown", label: "Service not detected" };
  const active = (service.active_state || "").toLowerCase();
  const sub = (service.sub_state || "").toLowerCase();
  if (active === "active") {
    if (!sub || sub === "running") return { tone: "ok", label: sub ? `Active (${sub})` : "Active" };
    return { tone: "watch", label: `Active (${sub})` };
  }
  if (active === "activating" || active === "reloading" || active === "deactivating") {
    const cap = active.charAt(0).toUpperCase() + active.slice(1);
    return { tone: "watch", label: sub && sub !== active ? `${cap} (${sub})` : cap };
  }
  if (active === "failed") return { tone: "problem", label: sub && sub !== "failed" ? `Failed (${sub})` : "Failed" };
  if (active === "inactive") {
    return { tone: "problem", label: sub && sub !== "inactive" ? `Inactive (${sub})` : "Inactive" };
  }
  return { tone: "unknown", label: active ? active.charAt(0).toUpperCase() + active.slice(1) : "Unknown" };
}

function checkProofPill(status: RemoteServiceReport["proof"]["status"]): { tone: Tone; label: string } {
  if (status === "proved") return { tone: "ok", label: "Same server: Proved" };
  if (status === "warning") return { tone: "watch", label: "Same server: Warning" };
  if (status === "failed") return { tone: "problem", label: "Same server: Failed" };
  return { tone: "unknown", label: "Same server: Unknown" };
}

function checkSudoPill(status: RemoteServiceReport["sudo"]["status"] | undefined): { tone: Tone; label: string } {
  if (status === "ok") return { tone: "ok", label: "Sudo ready" };
  if (status === "denied") return { tone: "watch", label: "Sudo denied" };
  if (status === "missing") return { tone: "watch", label: "sudo missing" };
  return { tone: "unknown", label: "Sudo unknown" };
}

function InlineCheckResult({
  report,
  onDismiss,
}: {
  report: RemoteServiceReport;
  onDismiss: () => void;
}) {
  const unitLabel = report.service?.unit || report.unit;
  return (
    <div className="remote-check-result" role="status" data-check-state={report.state} data-testid="conn-inspector-check-result">
      {report.state === "ready" ? (
        <>
          <p className="remote-check-line">
            {(() => {
              const sm = checkServicePill(report.service);
              const pid =
                report.service && typeof report.service.main_pid === "number" && report.service.main_pid > 0
                  ? ` · PID ${report.service.main_pid}`
                  : "";
              return (
                <>
                  <StatusPill tone={sm.tone} label={sm.label} />
                  <span>
                    {unitLabel ? <code className="conn-inspector-code">{unitLabel}</code> : "No unit selected"}
                    {pid}
                  </span>
                </>
              );
            })()}
          </p>
          <p className="remote-check-line">
            {(() => {
              const pm = checkProofPill(report.proof.status);
              const detail = decidingProofDetail(report.proof);
              return (
                <>
                  <StatusPill tone={pm.tone} label={pm.label} />
                  {detail && <span>{detail}</span>}
                </>
              );
            })()}
          </p>
          <p className="remote-check-line">
            {(() => {
              const su = checkSudoPill(report.sudo?.status);
              return (
                <>
                  <StatusPill tone={su.tone} label={su.label} />
                  <span>{sudoDetailSentence(report)}</span>
                </>
              );
            })()}
          </p>
          {report.sudo?.status !== "ok" && report.sudo?.sudoers_line && (
            <Commands text={report.sudo.sudoers_line} label="sudoers entry for systemctl" />
          )}
        </>
      ) : (
        <p className="remote-check-line">
          <StatusPill
            tone={report.state === "ssh_error" ? "problem" : report.state === "invalid_link" ? "watch" : "unknown"}
            label={
              report.state === "ssh_error"
                ? "SSH error"
                : report.state === "not_systemd"
                  ? "Not systemd"
                  : report.state === "invalid_link"
                    ? "Link needs review"
                    : "Not linked"
            }
          />
          <span>{remoteStateReason(report)}</span>
        </p>
      )}
      <div>
        <button type="button" className="text-button" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
    </div>
  );
}

function RelatedButton({
  icon,
  title,
  detail,
  badge,
  onClick,
}: {
  icon: "database" | "key" | "server" | "topology";
  title: string;
  detail?: string;
  badge?: ReactNode;
  onClick: () => void;
}) {
  return (
    <button type="button" className="conn-inspector-rel-button" onClick={onClick}>
      <span className="conn-inspector-rel-icon" aria-hidden="true">
        <Icon name={icon} size={14} />
      </span>
      <span className="conn-inspector-rel-text">
        <span className="conn-inspector-rel-title">{title}</span>
        {detail && <span className="conn-inspector-rel-detail">{detail}</span>}
      </span>
      {badge && <span className="conn-inspector-rel-badge">{badge}</span>}
      <span className="conn-inspector-rel-chevron" aria-hidden="true">
        <Icon name="disclosure" size={12} />
      </span>
    </button>
  );
}

function InspectorHeading({
  kind,
  name,
  inUse,
}: {
  kind: ConnKind;
  name: string;
  inUse?: boolean;
}) {
  return (
    <header className="conn-inspector-head">
      <div className="conn-inspector-eyebrow">
        <span className="conn-inspector-kind">{KIND_LABEL[kind]}</span>
        {inUse && <StatusPill tone="ok" label="In use" />}
      </div>
      <h3 className="conn-inspector-name">{name}</h3>
    </header>
  );
}

function ClusterSuggestionSection({
  suggestion,
  busy,
  onCreate,
}: {
  suggestion: ClusterSuggestion;
  busy: boolean;
  onCreate: (s: ClusterSuggestion) => void;
}) {
  return (
    <InspectorSection title="Same cluster">
      <p className="hint" data-testid="conn-inspector-suggestion">
        {suggestion.profile_ids.length} saved database connections reported the same {suggestion.label}
        {suggestion.name ? <> (<bdi>{suggestion.name}</bdi>)</> : ""} but are not in one topology together.
      </p>
      <div className="button-row">
        <button
          type="button"
          className="button"
          data-action="create-topology-from-cluster"
          disabled={busy}
          onClick={() => onCreate(suggestion)}
        >
          Create topology from this cluster
        </button>
      </div>
    </InspectorSection>
  );
}

function DatabaseInspector({
  db,
  data,
  suggestion,
  isActive,
  busy,
  actions,
}: {
  db: ConnDatabase;
  data: ConnectionsData;
  suggestion?: ClusterSuggestion;
  isActive: boolean;
  busy: boolean;
  actions: InspectorActions;
}) {
  const server = data.servers.find((s) => s.profile_id === db.id);
  const linkedSsh = server ? data.ssh.find((s) => s.id === server.ssh_connection_id) : undefined;
  const topologyName = db.topology.trim();
  const topology = topologyName ? data.topologies.find((t) => t.name === topologyName) : undefined;
  const resolvedType = db.type === "development" ? "development" : "production";
  const topoMembers = topology ? membersOf(topology, data.databases) : [db];
  const fact = memberCluster(db.identity);
  const cluster = fact
    ? { label: CLUSTER_LABEL[fact.kind], name: fact.name }
    : topology
      ? topologyCluster(topoMembers)
      : (db.identity?.source_uuids ?? []).length > 0
        ? { label: CLUSTER_LABEL.replication, name: "" }
        : null;
  const role = memberRole(db, topoMembers);
  const readAt = lastRead(role.at);

  return (
    <>
      <InspectorHeading kind="database" name={dbDisplayName(db)} inUse={isActive} />
      <InspectorSection title="Details">
        <Fields
          label="Database connection details"
          rows={[
            ["Target", <code className="conn-inspector-code">{db.target || "No host set"}</code>],
            ["Type", <SafetyTags type={resolvedType} readOnly={db.read_only} />],
            ["Read-only", db.read_only ? "Yes (changes refused)" : "No"],
            ["Cluster", <span data-testid="conn-inspector-cluster">{renderClusterText(cluster)}</span>],
            role.role && ["Last known role", <span data-testid="conn-inspector-role">{role.role}</span>],
            readAt && ["Last read", readAt.replace(/^Last read /, "")],
          ]}
        />
      </InspectorSection>
      {suggestion && (
        <ClusterSuggestionSection suggestion={suggestion} busy={busy} onCreate={actions.onCreateTopologyFrom} />
      )}
      <InspectorSection title="Server connection">
        {server ? (
          <ul className="conn-inspector-rel-list">
            <li>
              <RelatedButton
                icon="server"
                title={serverDisplayName(server, db, linkedSsh)}
                detail={server.unit || (linkedSsh ? linkedSsh.target : "SSH connection deleted")}
                badge={<StatusPill {...linkStatePill(server.state)} quiet />}
                onClick={() => actions.onSelect({ kind: "server", profile_id: server.profile_id })}
              />
            </li>
          </ul>
        ) : (
          <p className="hint conn-inspector-none">No SSH connection linked.</p>
        )}
      </InspectorSection>
      <InspectorSection title="Topology">
        {topologyName ? (
          <ul className="conn-inspector-rel-list">
            <li>
              <RelatedButton
                icon="topology"
                title={topology ? topology.name : topologyName}
                detail={
                  topology
                    ? `${topology.profile_ids.length} database, ${topology.ssh_ids.length} SSH`
                    : undefined
                }
                onClick={() =>
                  actions.onSelect({ kind: "topology", name: topology ? topology.name : topologyName })
                }
              />
            </li>
          </ul>
        ) : (
          <p className="hint conn-inspector-none">Not in a topology.</p>
        )}
      </InspectorSection>
      <div className="conn-inspector-actions button-row" role="group" aria-label="Database connection actions">
        <button
          type="button"
          className="button primary"
          data-action="use"
          disabled={busy}
          onClick={() => actions.onUse(db.id)}
        >
          Use
        </button>
        <button
          type="button"
          className="button"
          data-action="edit-database"
          disabled={busy}
          onClick={() => actions.onEditDatabase(db.id)}
        >
          Edit…
        </button>
        <button
          type="button"
          className="button"
          data-action="link-ssh"
          disabled={busy}
          onClick={() => actions.onLinkSsh(db.id)}
        >
          Link SSH connection…
        </button>
        <button
          type="button"
          className="button"
          data-action="topology"
          disabled={busy}
          onClick={() =>
            topologyName
              ? actions.onEditTopology(topologyName)
              : actions.onNewTopology({ kind: "database", id: db.id })
          }
        >
          Topology…
        </button>
        <button
          type="button"
          className="button danger"
          data-action="delete-database"
          disabled={busy}
          onClick={() => actions.onDeleteDatabase(db.id)}
        >
          Delete…
        </button>
      </div>
    </>
  );
}

function SshInspector({
  ssh,
  data,
  busy,
  actions,
}: {
  ssh: ConnSsh;
  data: ConnectionsData;
  busy: boolean;
  actions: InspectorActions;
}) {
  const servers = data.servers.filter((s) => s.ssh_connection_id === ssh.id);
  const topologyName = ssh.topology.trim();
  const topology = topologyName ? data.topologies.find((t) => t.name === topologyName) : undefined;
  const topoMembers = topology ? membersOf(topology, data.databases) : [];
  const cluster = topology ? topologyCluster(topoMembers) : null;
  const hostLabel = sshMemberLabel(ssh, cluster?.kind ?? null, topoMembers);

  return (
    <>
      <InspectorHeading kind="ssh" name={sshDisplayName(ssh)} />
      <InspectorSection title="Details">
        <Fields
          label="SSH connection details"
          rows={[
            ["Target", <code className="conn-inspector-code">{ssh.target || "No host set"}</code>],
            ["Authentication", SSH_AUTH_LABEL[ssh.auth] || ssh.auth],
            hostLabel && ["Role in topology", <span data-testid="conn-inspector-ssh-role">{hostLabel}</span>],
          ]}
        />
      </InspectorSection>
      <InspectorSection title="Server connections">
        {servers.length > 0 ? (
          <ul className="conn-inspector-rel-list">
            {servers.map((srv) => {
              const db = data.databases.find((d) => d.id === srv.profile_id);
              return (
                <li key={srv.profile_id}>
                  <RelatedButton
                    icon="server"
                    title={serverDisplayName(srv, db, ssh)}
                    detail={srv.unit || (db ? db.target : undefined)}
                    badge={<StatusPill {...linkStatePill(srv.state)} quiet />}
                    onClick={() => actions.onSelect({ kind: "server", profile_id: srv.profile_id })}
                  />
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="hint conn-inspector-none">Not linked to any database connection.</p>
        )}
      </InspectorSection>
      <InspectorSection title="Topology">
        {topologyName ? (
          <ul className="conn-inspector-rel-list">
            <li>
              <RelatedButton
                icon="topology"
                title={topology ? topology.name : topologyName}
                detail={
                  topology
                    ? `${topology.profile_ids.length} database, ${topology.ssh_ids.length} SSH`
                    : undefined
                }
                onClick={() =>
                  actions.onSelect({ kind: "topology", name: topology ? topology.name : topologyName })
                }
              />
            </li>
          </ul>
        ) : (
          <p className="hint conn-inspector-none">Not in a topology.</p>
        )}
      </InspectorSection>
      <div className="conn-inspector-actions button-row" role="group" aria-label="SSH connection actions">
        <button
          type="button"
          className="button"
          data-action="edit-ssh"
          disabled={busy}
          onClick={() => actions.onEditSsh(ssh.id)}
        >
          Edit…
        </button>
        <button
          type="button"
          className="button primary"
          data-action="open-files"
          disabled={busy}
          onClick={() => actions.onOpenFiles(ssh.id)}
        >
          Open in File transfer
        </button>
        <button
          type="button"
          className="button"
          data-action="topology"
          disabled={busy}
          onClick={() =>
            topologyName
              ? actions.onEditTopology(topologyName)
              : actions.onNewTopology({ kind: "ssh", id: ssh.id })
          }
        >
          Topology…
        </button>
        <button
          type="button"
          className="button danger"
          data-action="delete-ssh"
          disabled={busy}
          onClick={() => actions.onDeleteSsh(ssh.id)}
        >
          Delete…
        </button>
      </div>
    </>
  );
}

function ServerInspector({
  server,
  data,
  suggestion,
  isActive,
  busy,
  actions,
}: {
  server: ConnServer;
  data: ConnectionsData;
  suggestion?: ClusterSuggestion;
  isActive: boolean;
  busy: boolean;
  actions: InspectorActions;
}) {
  const remoteCtx = useConnectionsRemote();
  const db = data.databases.find((d) => d.id === server.profile_id);
  const ssh = data.ssh.find((s) => s.id === server.ssh_connection_id);
  const topologyName = db?.topology.trim() || "";
  const topology = topologyName ? data.topologies.find((t) => t.name === topologyName) : undefined;
  const fromGalera = server.source === "galera";
  const explanation = fromGalera ? "" : linkStateExplanation(server);
  const statePill = linkStatePill(server.state);
  const galera = galeraNote(server, data);
  const serviceActions = serverServiceActions(server, db, ssh);
  const serverName = db ? dbDisplayName(db) : server.profile_id;

  const [planningId, setPlanningId] = useState("");
  const [progressText, setProgressText] = useState("");
  const [checkReport, setCheckReport] = useState<RemoteServiceReport | null>(null);
  const [planError, setPlanError] = useState<InlinePlanError | null>(null);
  const [activePlan, setActivePlan] = useState<ActiveInspectorPlan | null>(null);
  const [lastOutcome, setLastOutcome] = useState<InlineOutcomeState | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackNotice, setAckNotice] = useState("");
  const [lastRevision, setLastRevision] = useState<number | null>(null);

  const reqAbort = useRef<AbortController | null>(null);
  const reqSeq = useRef(0);
  const profileRef = useRef(server.profile_id);
  profileRef.current = server.profile_id;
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

  // Switching to another server connection aborts any in-flight click request and clears inline results.
  useEffect(() => {
    reqSeq.current += 1;
    reqAbort.current?.abort();
    reqAbort.current = null;
    setPlanningId("");
    setProgressText("");
    setCheckReport(null);
    setPlanError(null);
    setActivePlan(null);
    setLastOutcome(null);
    setAckBusy(false);
    setAckNotice("");
    setLastRevision(null);
  }, [server.profile_id]);

  const knownRevision = applyRemoteRevision(
    lastRevision,
    { profile_id: server.profile_id, revision: remoteCtx?.revisions[server.profile_id] ?? null },
    server.profile_id,
  );

  function cancelInFlight() {
    reqSeq.current += 1;
    reqAbort.current?.abort();
    reqAbort.current = null;
    setPlanningId("");
    setProgressText("");
  }

  async function handleServiceAction(entry: ConnectionsActionEntry<ConnectionsServiceActionId>) {
    if (planningId || activePlan || busy) return;
    reqAbort.current?.abort();
    const controller = new AbortController();
    reqAbort.current = controller;
    const seq = ++reqSeq.current;
    const targetId = server.profile_id;
    setPlanningId(entry.id);
    setPlanError(null);
    setAckNotice("");

    if (entry.id === "check_service") {
      setProgressText(`Checking service on ${serverName}…`);
      try {
        const report = await remoteCheck(targetId, controller.signal);
        if (!mountedRef.current || reqSeq.current !== seq || profileRef.current !== targetId) return;
        setCheckReport(report);
        const nextRev = applyRemoteRevision(lastRevision, report, targetId);
        if (nextRev !== null) {
          setLastRevision(nextRev);
          remoteCtx?.recordRevision(targetId, nextRev);
        }
      } catch (err) {
        if (isAbortError(err) || !mountedRef.current || reqSeq.current !== seq || profileRef.current !== targetId) return;
        const info = remoteActionErrorInfo(err);
        setPlanError({
          scopeKey: "service",
          profileId: targetId,
          connection: null,
          message: info.message,
          code: info.code,
          fix: info.fix,
          sudoers_line: info.sudoers_line,
        });
      } finally {
        if (mountedRef.current && reqSeq.current === seq) {
          setPlanningId("");
          setProgressText("");
          reqAbort.current = null;
        }
      }
      return;
    }

    const reqConn = remoteCtx?.buildConnection(targetId) ?? null;
    if (!reqConn) {
      setPlanningId("");
      setProgressText("");
      reqAbort.current = null;
      setPlanError({
        scopeKey: "service",
        profileId: targetId,
        connection: null,
        message: "The saved database connection settings are not loaded.",
        code: "unsaved_profile",
        fix: "Reload the Connections list and try again.",
        sudoers_line: null,
      });
      return;
    }

    setProgressText(`Planning ${entry.label.replace(/[….]+$/, "")} on ${serverName}…`);
    try {
      const plan = await remoteActionPlan(
        {
          connection: reqConn,
          profile_id: targetId,
          action: entry.id as RemoteActionId,
          options: {},
        },
        controller.signal,
      );
      if (!mountedRef.current || reqSeq.current !== seq || profileRef.current !== targetId) {
        revokeReview(plan.review_token);
        return;
      }
      setActivePlan({
        scopeKey: "service",
        profileId: targetId,
        label: serverName,
        connection: reqConn,
        plan,
        basis: planBasis(reqConn),
      });
    } catch (err) {
      if (isAbortError(err) || !mountedRef.current || reqSeq.current !== seq || profileRef.current !== targetId) return;
      const info = remoteActionErrorInfo(err);
      setPlanError({
        scopeKey: "service",
        profileId: targetId,
        connection: reqConn,
        message: info.message,
        code: info.code,
        fix: info.fix,
        sudoers_line: info.sudoers_line,
      });
    } finally {
      if (mountedRef.current && reqSeq.current === seq) {
        setPlanningId("");
        setProgressText("");
        reqAbort.current = null;
      }
    }
  }

  async function handleAcknowledgePending(errState: InlinePlanError) {
    if (ackBusy || !errState.connection) return;
    const targetId = errState.profileId;
    setAckBusy(true);
    setAckNotice("");
    try {
      const ack = await remoteActionAcknowledge({
        connection: errState.connection,
        profile_id: targetId,
      });
      if (!mountedRef.current || profileRef.current !== targetId) return;
      setPlanError(null);
      setAckNotice(`Recorded unknown outcome for audit ${String(ack.audit_id)}. You can plan an action again.`);
    } catch (err) {
      if (!mountedRef.current || profileRef.current !== targetId) return;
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

  return (
    <>
      <InspectorHeading
        kind="server"
        name={serverDisplayName(server, db, ssh)}
        inUse={isActive}
      />
      {explanation && (
        <p className={`conn-inspector-warning is-${server.state}`} role="note">
          <Icon name="warning" size={14} />
          <span>{explanation}</span>
        </p>
      )}
      {galera && (
        <div className="conn-inspector-warning is-stale" role="note" data-testid="conn-inspector-galera-note">
          <Icon name="warning" size={14} />
          <div className="conn-inspector-warning-body">
            <span>{galera.text}</span>
            {galera.fix === "link" && db && (
              <button type="button" className="text-button" data-action="fix-galera-link" disabled={busy}
                onClick={() => actions.onLinkSsh(server.profile_id)}>
                Link SSH connection again…
              </button>
            )}
            {galera.fix === "cluster" && topologyName && (
              <button type="button" className="text-button" data-action="fix-galera-cluster" disabled={busy}
                onClick={() => actions.onOpenTopology(topologyName)}>
                Open topology <bdi>{topologyName}</bdi>
              </button>
            )}
          </div>
        </div>
      )}
      {suggestion && (
        <ClusterSuggestionSection suggestion={suggestion} busy={busy} onCreate={actions.onCreateTopologyFrom} />
      )}
      <InspectorSection title="Details">
        <Fields
          label="Server connection details"
          rows={[
            ["Settings from", <span data-testid="conn-inspector-settings-from">{fromGalera
              ? "Galera node SSH settings (Cluster, Node access)"
              : server.galera ? "Remote management and Galera node SSH settings" : "Remote management"}</span>],
            ["Link state", <StatusPill tone={statePill.tone} label={statePill.label} />],
            [
              "Service unit",
              server.unit ? (
                <code className="conn-inspector-code">{server.unit}</code>
              ) : (
                <span className="conn-inspector-muted">Auto-detect</span>
              ),
            ],
            db && ["Database target", <code className="conn-inspector-code">{db.target || "No host set"}</code>],
            db && [
              "Type",
              <SafetyTags
                type={db.type === "development" ? "development" : "production"}
                readOnly={db.read_only}
              />,
            ],
            ssh && ["SSH target", <code className="conn-inspector-code">{ssh.target || "No host set"}</code>],
          ]}
        />
      </InspectorSection>
      <InspectorSection title="Service actions">
        <div
          className="service-actions-section"
          data-testid="conn-inspector-service-actions"
          data-remote-revision={knownRevision !== null ? String(knownRevision) : undefined}
        >
          <ActionGroup
            list={serviceActions}
            label="Service actions"
            blocked=""
            planning={planningId}
            busy={busy || !!planningId || !!activePlan}
            onStart={(a) => void handleServiceAction(a)}
          />
          {progressText && <InlineProgress text={progressText} onCancel={cancelInFlight} />}
          {planError && (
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
          {ackNotice && (
            <p className="hint service-action-notice" role="status">
              {ackNotice}
            </p>
          )}
          {checkReport && (
            <InlineCheckResult report={checkReport} onDismiss={() => setCheckReport(null)} />
          )}
          {lastOutcome && !planError && (
            <InlineActionOutcome outcome={lastOutcome} onDismiss={() => setLastOutcome(null)} />
          )}
        </div>
      </InspectorSection>
      <InspectorSection title="Related connections">
        <ul className="conn-inspector-rel-list">
          {db ? (
            <li>
              <RelatedButton
                icon="database"
                title={dbDisplayName(db)}
                detail={db.name && db.target && db.name !== db.target ? db.target : "Database connection"}
                badge={
                  <TypeDot
                    type={db.type === "development" ? "development" : "production"}
                    readOnly={db.read_only}
                  />
                }
                onClick={() => actions.onSelect({ kind: "database", id: db.id })}
              />
            </li>
          ) : (
            <li className="hint conn-inspector-none">Database connection not found.</li>
          )}
          {ssh ? (
            <li>
              <RelatedButton
                icon="key"
                title={sshDisplayName(ssh)}
                detail={ssh.name && ssh.target && ssh.name !== ssh.target ? ssh.target : "SSH connection"}
                onClick={() => actions.onSelect({ kind: "ssh", id: ssh.id })}
              />
            </li>
          ) : (
            <li className="hint conn-inspector-none">
              {server.state === "missing" ? "SSH connection unavailable." : "The SSH connection was deleted."}
            </li>
          )}
          {topologyName && (
            <li>
              <RelatedButton
                icon="topology"
                title={topology ? topology.name : topologyName}
                detail="Topology"
                onClick={() =>
                  actions.onSelect({ kind: "topology", name: topology ? topology.name : topologyName })
                }
              />
            </li>
          )}
        </ul>
      </InspectorSection>
      <div className="conn-inspector-actions button-row" role="group" aria-label="Server connection actions">
        <button
          type="button"
          className="button primary"
          data-action="use"
          disabled={busy || !db}
          onClick={() => actions.onUse(server.profile_id)}
        >
          Use
        </button>
        <button
          type="button"
          className="button"
          data-action="edit-database"
          disabled={busy || !db}
          onClick={() => actions.onEditDatabase(server.profile_id)}
        >
          Edit database connection…
        </button>
        <button
          type="button"
          className="button"
          data-action="edit-ssh"
          disabled={busy || !ssh}
          title={!ssh ? "The SSH connection was deleted." : undefined}
          onClick={() => actions.onEditSsh(server.ssh_connection_id)}
        >
          Edit SSH connection…
        </button>
        {server.state !== "linked" && db && galera?.fix !== "link" && (
          <button
            type="button"
            className="button"
            data-action="link-ssh"
            disabled={busy}
            onClick={() => actions.onLinkSsh(server.profile_id)}
          >
            Link SSH connection…
          </button>
        )}
        {!fromGalera && (
          <button
            type="button"
            className="button danger"
            data-action="remove-link"
            disabled={busy}
            onClick={() => actions.onRemoveLink(server.profile_id)}
          >
            Remove link…
          </button>
        )}
      </div>
      {activePlan && (
        <RemoteActionSheet
          plan={activePlan.plan}
          connection={activePlan.connection}
          connectionLabel={activePlan.label}
          // The saved connection edited while the sheet is open: Confirm waits
          // (the backend refuses that run too).
          blocked={planBasis(remoteCtx?.buildConnection(activePlan.profileId) ?? null) !== activePlan.basis ? PLAN_BASIS_CHANGED : undefined}
          onDone={(result) => {
            if (!mountedRef.current || profileRef.current !== activePlan.profileId) return;
            setLastOutcome({ scopeKey: "service", result });
            if (result.after_report) {
              setCheckReport(result.after_report);
              const nextRev = applyRemoteRevision(lastRevision, result.after_report, activePlan.profileId);
              if (nextRev !== null) {
                setLastRevision(nextRev);
                remoteCtx?.recordRevision(activePlan.profileId, nextRev);
              }
            }
          }}
          onAcknowledged={(ack) => {
            if (!mountedRef.current || profileRef.current !== activePlan.profileId) return;
            setAckNotice(`Recorded unknown outcome for audit ${String(ack.audit_id)}. You can plan an action again.`);
          }}
          onClose={() => setActivePlan(null)}
        />
      )}
    </>
  );
}

function TopologyInspector({
  topology,
  data,
  suggestion,
  isActive,
  busy,
  actions,
}: {
  topology: ConnTopology;
  data: ConnectionsData;
  suggestion?: ClusterSuggestion;
  isActive: boolean;
  busy: boolean;
  actions: InspectorActions;
}) {
  const dbById = new Map(data.databases.map((d) => [d.id, d]));
  const sshById = new Map(data.ssh.map((s) => [s.id, s]));
  const serverByProfileId = new Map(data.servers.map((s) => [s.profile_id, s]));
  const serverMemberCount = topology.profile_ids.filter((id) => serverByProfileId.has(id)).length;
  const resolvedType = topology.type === "development" ? "development" : "production";
  const members = membersOf(topology, data.databases);
  const cluster = topologyCluster(members);
  // Cluster actions follow Topology's rule (savedClusterOf): a cluster with
  // a ProxySQL or Readyset member offers them though the kind line waits.
  const actionsKind = savedClusterOf(members)?.kind ?? null;

  return (
    <>
      <InspectorHeading kind="topology" name={topology.name} inUse={isActive} />
      <InspectorSection title="Details">
        <Fields
          label="Topology details"
          rows={[
            ["Kind", <span data-testid="conn-inspector-topology-kind">{renderClusterText(cluster)}</span>],
            topology.profile_ids.length > 0 && [
              "Type",
              <SafetyTags type={resolvedType} readOnly={topology.read_only} />,
            ],
            ["Database connections", String(topology.profile_ids.length)],
            serverMemberCount > 0 && ["Server connections", String(serverMemberCount)],
            ["SSH connections", String(topology.ssh_ids.length)],
          ]}
        />
      </InspectorSection>
      {/* Service commands, rolling restarts and recovery run in one place: the
          Topology place's Cluster actions tab, on the topology in use. */}
      {hasClusterActions(actionsKind) && (
        <InspectorSection title="Cluster actions">
          <div className="service-actions-section" data-testid="conn-inspector-cluster-actions">
            <p className="hint">
              Service commands, rolling restarts and recovery run from the Topology place
              {isActive ? "." : ", on the topology in use. This uses the topology first."}
            </p>
            <button
              type="button"
              className="button"
              data-action="topology-cluster-actions"
              disabled={busy}
              onClick={() => actions.onClusterActions(topology.name)}
            >
              Open Cluster actions
            </button>
          </div>
        </InspectorSection>
      )}
      {suggestion && (
        <ClusterSuggestionSection suggestion={suggestion} busy={busy} onCreate={actions.onCreateTopologyFrom} />
      )}
      <InspectorSection title={`Database connections (${topology.profile_ids.length})`}>
        {topology.profile_ids.length > 0 ? (
          <ul className="conn-inspector-rel-list">
            {topology.profile_ids.map((id) => {
              const db = dbById.get(id);
              const srv = serverByProfileId.get(id);
              const linkedSsh = srv ? sshById.get(srv.ssh_connection_id) : undefined;
              const memberName = db ? dbDisplayName(db) : id;
              const detailParts: string[] = [];
              if (db?.target && db.name && db.name !== db.target) detailParts.push(db.target);
              const role = db ? memberRole(db, members) : { role: null, at: null };
              if (role.role) detailParts.push(role.role);
              const readAt = lastRead(role.at);
              if (readAt) detailParts.push(readAt);
              if (srv) {
                detailParts.push(
                  linkedSsh ? `SSH: ${sshDisplayName(linkedSsh)}` : "SSH link missing",
                );
              }
              return (
                <li key={id}>
                  <RelatedButton
                    icon="database"
                    title={memberName}
                    detail={detailParts.join(" · ") || undefined}
                    badge={
                      db ? (
                        <TypeDot
                          type={db.type === "development" ? "development" : "production"}
                          readOnly={db.read_only}
                        />
                      ) : undefined
                    }
                    onClick={() => actions.onSelect({ kind: "database", id })}
                  />
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="hint conn-inspector-none">No database connections.</p>
        )}
      </InspectorSection>
      <InspectorSection title={`SSH connections (${topology.ssh_ids.length})`}>
        {topology.ssh_ids.length > 0 ? (
          <ul className="conn-inspector-rel-list">
            {topology.ssh_ids.map((id) => {
              const ssh = sshById.get(id);
              const hostLabel = ssh ? sshMemberLabel(ssh, cluster?.kind ?? null, members) : null;
              const target = ssh?.name && ssh.target && ssh.name !== ssh.target ? ssh.target : "";
              return (
                <li key={id}>
                  <RelatedButton
                    icon="key"
                    title={ssh ? sshDisplayName(ssh) : id}
                    detail={[hostLabel, target].filter(Boolean).join(" · ") || undefined}
                    onClick={() => actions.onSelect({ kind: "ssh", id })}
                  />
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="hint conn-inspector-none">No SSH connections.</p>
        )}
      </InspectorSection>
      <div className="conn-inspector-actions button-row" role="group" aria-label="Topology actions">
        <button
          type="button"
          className="button primary"
          data-action="open-topology"
          disabled={busy}
          onClick={() => actions.onOpenTopology(topology.name)}
        >
          Open
        </button>
        <button
          type="button"
          className="button"
          data-action="edit-topology"
          disabled={busy}
          onClick={() => actions.onEditTopology(topology.name)}
        >
          Edit topology…
        </button>
        <button
          type="button"
          className="button danger"
          data-action="delete-topology"
          disabled={busy}
          onClick={() => actions.onDeleteTopology(topology.name)}
        >
          Delete topology…
        </button>
      </div>
    </>
  );
}

export default function ConnectionsInspector({
  item,
  data,
  suggestions = [],
  activeProfileId,
  activeTopology,
  busy = false,
  actions,
}: ConnectionsInspectorProps) {
  let body: ReactNode = null;

  if (item.kind === "database") {
    const db = data.databases.find((d) => d.id === item.id);
    body = db ? (
      <DatabaseInspector
        db={db}
        data={data}
        suggestion={suggestions.find((s) => s.profile_ids.includes(db.id))}
        isActive={activeProfileId === db.id}
        busy={busy}
        actions={actions}
      />
    ) : (
      <>
        <InspectorHeading kind="database" name={item.id} />
        <p className="hint">This database connection is no longer saved.</p>
      </>
    );
  } else if (item.kind === "ssh") {
    const ssh = data.ssh.find((s) => s.id === item.id);
    body = ssh ? (
      <SshInspector ssh={ssh} data={data} busy={busy} actions={actions} />
    ) : (
      <>
        <InspectorHeading kind="ssh" name={item.id} />
        <p className="hint">This SSH connection is no longer saved.</p>
      </>
    );
  } else if (item.kind === "server") {
    const server = data.servers.find((s) => s.profile_id === item.profile_id);
    body = server ? (
      <ServerInspector
        server={server}
        data={data}
        suggestion={suggestions.find((s) => s.profile_ids.includes(server.profile_id))}
        isActive={activeProfileId === server.profile_id}
        busy={busy}
        actions={actions}
      />
    ) : (
      <>
        <InspectorHeading kind="server" name={item.profile_id} />
        <p className="hint">This server connection link is no longer saved.</p>
      </>
    );
  } else {
    const topology = data.topologies.find((t) => t.name === item.name);
    body = topology ? (
      <TopologyInspector
        topology={topology}
        data={data}
        suggestion={suggestions.find((s) => topology.profile_ids.some((id) => s.profile_ids.includes(id)))}
        isActive={activeTopology === topology.name}
        busy={busy}
        actions={actions}
      />
    ) : (
      <>
        <InspectorHeading kind="topology" name={item.name} />
        <p className="hint">This topology is no longer saved.</p>
      </>
    );
  }

  return (
    <div className="connections-inspector" data-kind={item.kind}>
      {body}
    </div>
  );
}
