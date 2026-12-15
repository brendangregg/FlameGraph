// The Stack view of the Connections area: one topology drawn as the layers a
// DBA reads it by, top to bottom, from the members' recorded roles: Routers,
// then Primary and Secondaries (InnoDB Cluster), Source and Replicas
// (replication) or Nodes (Galera), each database connection with its SSH host
// hung under it (the server connection, as one unit). Tiers center and wrap,
// joined by one short connector, so five nodes and three routers stay three
// short rows instead of a web of lines. Presentational; no API call.
import { useMemo } from "react";
import { Icon } from "./components";
import { SafetyTags } from "./Connections";
import { clusterText } from "./connectionsIdentity";
import { refKey, sameRef } from "./connectionsModel";
import type { ConnRef, ConnViewProps } from "./connectionsModel";
import { hasClusterActions, stackTiers, topologyReadiness } from "./connectionsRoles";
import { authWord, DatabaseChips, HostPlate, Tile, TileChip } from "./ConnectionsTiles";

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export default function ConnectionsStack(props: ConnViewProps) {
  const { databases, ssh, servers, topologies, lookup, selected, activeProfileId, activeTopology, onSelect, onOpen, busy, filter, onLinkSsh, onUseTopology, onClusterActions } = props;
  const dbById = useMemo(() => lookup?.databases ?? new Map(databases.map((d) => [d.id, d])), [lookup, databases]);
  const sshById = useMemo(() => lookup?.ssh ?? new Map(ssh.map((s) => [s.id, s])), [lookup, ssh]);
  const all = useMemo(() => [...dbById.values()], [dbById]);
  const serverByProfile = useMemo(() => new Map(servers.map((s) => [s.profile_id, s])), [servers]);
  const topology = topologies[0] ?? null;
  const { cluster, actionsKind, tiers } = useMemo(
    () => stackTiers({ databases, ssh, servers, topologies }, topology, all, servers),
    [databases, ssh, servers, topologies, topology, all],
  );
  const usedBy = useMemo(() => {
    const m = new Map<string, number>();
    for (const s of servers) m.set(s.ssh_connection_id, (m.get(s.ssh_connection_id) ?? 0) + 1);
    return m;
  }, [servers]);
  const isSel = (ref: ConnRef) => sameRef(selected, ref);
  const query = filter?.query.trim() ?? "";
  const topoRef: ConnRef | null = topology ? { kind: "topology", name: topology.name } : null;
  const inUse = topology ? activeTopology === topology.name : false;
  const dbCount = topology ? new Set([...topology.profile_ids, ...all.filter((d) => d.topology === topology.name).map((d) => d.id)]).size : databases.length;
  const sshCount = topology ? topology.ssh_ids.length : ssh.length;
  const ready = topology ? topologyReadiness(topology, all, lookup?.servers ?? serverByProfile, sshById) : null;

  return (
    <div className={`cstack${inUse ? " is-topology-in-use" : ""}`} role="region" aria-label="Connections stack">
      {topology && topoRef ? (
        <div className="cstack-banner">
          <button type="button" className={`cstack-banner-title${isSel(topoRef) ? " is-selected" : ""}`} data-ckey={refKey(topoRef)}
            aria-pressed={isSel(topoRef)}
            aria-label={`Topology ${topology.name}, ${clusterText(cluster)}, ${plural(dbCount, "database connection")}, ${plural(sshCount, "SSH connection")}${inUse ? ", in use" : ""}`}
            onClick={() => onSelect(topoRef)} onDoubleClick={() => onOpen(topoRef)}>
            <Icon name="topology" size={18} />
            <span className="cstack-banner-text">
              <strong><bdi>{topology.name}</bdi></strong>
              <small><bdi>{clusterText(cluster)}</bdi> · {plural(dbCount, "database")} · {sshCount} SSH</small>
            </span>
            <span className="ctile-check" aria-hidden="true"><Icon name="check" size={12} /></span>
          </button>
          {topology.type && <SafetyTags type={topology.type} readOnly={topology.read_only} />}
          {(inUse || databases.some((d) => d.id === activeProfileId)) && (
            <span className="cinuse-pill"><span className="cinuse-dot" aria-hidden="true" />
              {inUse ? "In use as a topology" : <>In use: <bdi>{databases.find((d) => d.id === activeProfileId)?.name}</bdi></>}
            </span>
          )}
          {hasClusterActions(actionsKind) && ready && ready.total > 0 && (
            <span className={`creadiness${ready.ready ? " is-ready" : " is-partial"}`}
              title={ready.ready ? "Every member has a Remote management link." : ready.issues.join("\n")}>
              <Icon name={ready.ready ? "check" : "warning"} size={12} />
              {ready.ready ? `Remote management on all ${ready.total}` : `Remote management on ${ready.linked} of ${ready.total}`}
            </span>
          )}
          <span className="cstack-open">
            {hasClusterActions(actionsKind) && onClusterActions && (
              <button type="button" className="button small" data-action="topology-cluster-actions" disabled={busy}
                title={inUse ? "Open the Topology place on its Cluster actions tab"
                  : "Use the topology, then open the Topology place on its Cluster actions tab"}
                onClick={() => onClusterActions(topology.name)}>Cluster actions</button>
            )}
            {inUse
              ? <button type="button" className="button small" onClick={() => onOpen(topoRef)}>Open Topology place</button>
              : <button type="button" className="button small primary" disabled={busy}
                  title="Connect to every member as one connection, starting on the primary or source"
                  onClick={() => (onUseTopology ?? (() => onOpen(topoRef)))(topology.name)}>Use topology</button>}
          </span>
        </div>
      ) : (
        <div className="cstack-banner"><span className="cstack-banner-title is-static"><strong>Not in a topology</strong></span></div>
      )}
      {tiers.length === 0 && (
        <p className="cgrid-empty">
          {query ? <>No matches. <button type="button" className="text-button" onClick={filter?.onClearSearch}>Clear search</button></> : "No connections in this scope."}
        </p>
      )}
      <ol className="cstack-tiers">
        {tiers.map((tier, i) => (
          <li key={tier.key} className={`cstack-tier is-${tier.kind}`}>
            {i > 0 && <span className="cstack-joint" aria-hidden="true" />}
            <h3 className="cstack-tier-title">
              {tier.title} <span className="conn-count">{tier.kind === "ssh" ? tier.ssh.length : tier.databases.length}</span>
            </h3>
            <ul className="cstack-row">
              {tier.kind === "ssh" ? tier.ssh.map((r) => {
                const c = r.ssh;
                const ref: ConnRef = { kind: "ssh", id: c.id };
                const n = usedBy.get(c.id) ?? 0;
                return (
                  <li key={c.id} className="cstack-unit">
                    <Tile item={ref} role={r.word} icon="key" name={c.name} target={c.target}
                      label={`${r.word || "SSH connection"} ${c.name}, ${c.target}, ${authWord(c.auth)}`}
                      selected={isSel(ref)} onSelect={onSelect} onOpen={onOpen}>
                      {n > 0 && <TileChip tone="link">Host of {plural(n, "database")}</TileChip>}
                    </Tile>
                  </li>
                );
              }) : tier.databases.map((r) => {
                const d = r.db;
                const ref: ConnRef = { kind: "database", id: d.id };
                const server = serverByProfile.get(d.id);
                const link = server ? sshById.get(server.ssh_connection_id) : undefined;
                const using = d.id === activeProfileId;
                return (
                  <li key={d.id} className={`cstack-unit${isSel(ref) || isSel({ kind: "server", profile_id: d.id }) ? " is-selected" : ""}${using ? " is-in-use" : inUse ? " is-member-in-use" : ""}`}>
                    <Tile item={ref} role={r.word} icon="connection" name={d.name} target={d.target}
                      memberInUse={inUse} inUseLabel={inUse ? "Active member" : "In use"}
                      lead={r.role === "primary" || r.role === "source"}
                      label={`Database connection ${d.name}, ${d.target}${r.role ? `, ${r.role}` : ""}${using ? ", in use" : ""}`}
                      selected={isSel(ref)} inUse={using} onSelect={onSelect} onOpen={onOpen}>
                      <DatabaseChips db={d} server={server} ssh={link} showLink={false} />
                    </Tile>
                    <HostPlate db={d} server={server} ssh={link} selected={isSel({ kind: "server", profile_id: d.id })}
                      onSelect={onSelect} onOpen={onOpen} onLink={onLinkSsh} busy={busy} />
                  </li>
                );
              })}
            </ul>
          </li>
        ))}
      </ol>
    </div>
  );
}
