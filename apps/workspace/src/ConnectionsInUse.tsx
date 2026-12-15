// The "In use" bar at the top of the Connections area: the connection (or
// topology) the workspace runs on, always visible whatever the view, scope,
// search, scroll or collapsed groups. "Show" selects it and brings it on
// screen; "Stack" opens its topology's Stack. An unsaved connection in use is
// named too ("Not saved"). Presentational; saved metadata only, no session.
import { Icon } from "./components";
import { SafetyTags } from "./Connections";
import { clusterText, membersOf, topologyCluster } from "./connectionsIdentity";
import type { ConnectionsData, ConnRef } from "./connectionsModel";
import { roleOf } from "./connectionsRoles";

export type UnsavedInUse = { name: string; target: string } | null;

export function ConnectionsInUse({ data, activeProfileId, activeTopology, unsaved, onShow, onShowStack, onOpenTopology }: {
  data: ConnectionsData;
  activeProfileId: string | null;
  activeTopology: string | null;
  unsaved: UnsavedInUse;
  onShow: (ref: ConnRef) => void;
  onShowStack?: (topology: string) => void;
  /** Open the Topology place for the topology in use. */
  onOpenTopology?: (topology: string) => void;
}) {
  const db = activeProfileId ? data.databases.find((d) => d.id === activeProfileId) : undefined;
  const topoName = activeTopology || db?.topology || "";
  const topo = topoName ? data.topologies.find((t) => t.name === topoName) : undefined;
  const cluster = topo ? topologyCluster(membersOf(topo, data.databases)) : null;
  const role = db ? roleOf(db, topo, data.databases) : null;
  const server = db ? data.servers.find((s) => s.profile_id === db.id) : undefined;
  const host = server ? data.ssh.find((s) => s.id === server.ssh_connection_id) : undefined;

  if (!db && !unsaved && !activeTopology) {
    return (
      <div className="cinuse is-none" role="status" data-testid="connections-in-use">
        <span className="cinuse-label">No connection in use</span>
        <span className="cinuse-hint">Double click a connection, or select it and choose Use.</span>
      </div>
    );
  }

  // A whole topology in use: the bar names the topology, its kind, its members and the active member.
  if (activeTopology && topo) {
    const n = new Set([...topo.profile_ids, ...data.databases.filter((d) => d.topology === topo.name).map((d) => d.id)]).size;
    const tref: ConnRef = { kind: "topology", name: topo.name };
    return (
      <div className="cinuse is-topology" role="region" aria-label="Connection in use" data-testid="connections-in-use">
        <span className="cinuse-label"><span className="cinuse-dot" aria-hidden="true" />In use · topology</span>
        <span className="cinuse-what">
          <Icon name="topology" size={16} />
          <strong className="cinuse-name" title={topo.name}><bdi>{topo.name}</bdi></strong>
        </span>
        <span className="cinuse-role"><bdi>{clusterText(cluster)}</bdi> · every member ({n}) as one connection</span>
        {db && (
          <span className="cinuse-member" title="Single-server views (Query editor, Health, Sessions) run on the active member; switch it in their server picker">
            Active member <strong><bdi>{db.name}</bdi></strong>{role?.role ? ` (${role.role})` : ""}
          </span>
        )}
        <span className="cinuse-tags">{topo.type && <SafetyTags type={topo.type} readOnly={topo.read_only} />}</span>
        <span className="cinuse-actions">
          <button type="button" className="button small" onClick={() => onShow(tref)}>Show</button>
          {onShowStack && <button type="button" className="button small" onClick={() => onShowStack(topo.name)}><Icon name="diagram" size={14} /> Stack</button>}
          {onOpenTopology && <button type="button" className="button small" onClick={() => onOpenTopology(topo.name)}>Open Topology place</button>}
        </span>
      </div>
    );
  }

  const ref: ConnRef | null = activeTopology && !db ? { kind: "topology", name: activeTopology } : db ? { kind: "database", id: db.id } : null;
  const name = db?.name ?? unsaved?.name ?? activeTopology ?? "";
  const target = db?.target ?? unsaved?.target ?? "";
  const where = activeTopology ? `topology ${activeTopology}` : topo ? `in ${topo.name}` : "";
  const words = [role?.word, where].filter(Boolean);
  return (
    <div className="cinuse" role="region" aria-label="Connection in use" data-testid="connections-in-use">
      <span className="cinuse-label"><span className="cinuse-dot" aria-hidden="true" />In use</span>
      <span className="cinuse-what">
        <Icon name={!db && activeTopology ? "topology" : "connection"} size={16} />
        <strong className="cinuse-name" title={name}><bdi>{name}</bdi></strong>
        {target && <span className="cinuse-target" title={target}><bdi>{target}</bdi></span>}
      </span>
      {words.length > 0 && <span className="cinuse-role" title={topo ? clusterText(cluster) : undefined}>{words.join(" ")}</span>}
      <span className="cinuse-tags">
        {db?.type && <SafetyTags type={db.type} readOnly={db.read_only} />}
        {!db && unsaved && <span className="ctile-chip is-warn">Not saved</span>}
        {host && <span className="ctile-chip" title={`Remote management: ${host.name}`}><Icon name="key" size={12} /> <bdi>{host.name}</bdi></span>}
      </span>
      <span className="cinuse-actions">
        {ref && <button type="button" className="button small" onClick={() => onShow(ref)}>Show</button>}
        {topo && onShowStack && (
          <button type="button" className="button small" onClick={() => onShowStack(topo.name)}><Icon name="diagram" size={14} /> Stack</button>
        )}
      </span>
    </div>
  );
}
