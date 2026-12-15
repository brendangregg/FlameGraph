// The Grid view of the Connections area (Home > Connections), its default: one
// group per topology (then the connections in none), each a dense grid of
// same-size tiles, database connections and SSH connections in separate rows.
// A server connection (Remote management) is a chip on its database tile, not
// a card of its own, so a five-node cluster with three routers is eight tiles,
// not twenty-one. An SSH connection that serves a database connection of the
// same group already shows as that tile's chip, so those hosts fold behind a
// "Show N linked hosts" toggle and the SSH row keeps the others (routers,
// unlinked hosts). Groups collapse. "Stack" on a group opens the Stack view of
// that topology. Presentational: saved metadata in, callbacks out; no API call.
import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "./components";
import { SafetyTags } from "./Connections";
import { clusterText } from "./connectionsIdentity";
import { refKey, sameRef } from "./connectionsModel";
import type { ConnRef, ConnViewProps } from "./connectionsModel";
import { gridGroups, hasClusterActions, topologyReadiness, type GridGroup } from "./connectionsRoles";
import { authWord, DatabaseChips, Tile, TileChip } from "./ConnectionsTiles";

const COLLAPSED_KEY = "myflames.connections.grid.collapsed";

function readCollapsed(): Set<string> {
  try {
    const v = JSON.parse(localStorage.getItem(COLLAPSED_KEY) || "[]");
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch { return new Set(); }
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export default function ConnectionsGrid(props: ConnViewProps) {
  const { databases, ssh, servers, topologies, lookup, selected, activeProfileId, activeTopology, onSelect, onOpen, onAdd, busy, filter, totals, onShowStack, onUseTopology, onClusterActions } = props;
  const [collapsed, setCollapsed] = useState<Set<string>>(readCollapsed);
  // Groups whose linked SSH hosts are shown (folded by default; not remembered).
  const [unfolded, setUnfolded] = useState<Set<string>>(() => new Set());
  const dbById = useMemo(() => lookup?.databases ?? new Map(databases.map((d) => [d.id, d])), [lookup, databases]);
  const sshById = useMemo(() => lookup?.ssh ?? new Map(ssh.map((s) => [s.id, s])), [lookup, ssh]);
  const topoByName = useMemo(() => lookup?.topologies ?? new Map(topologies.map((t) => [t.name, t])), [lookup, topologies]);
  const all = useMemo(() => [...dbById.values()], [dbById]);
  const serverByProfile = useMemo(() => new Map(servers.map((s) => [s.profile_id, s])), [servers]);
  const allServers = useMemo(() => lookup?.servers ?? serverByProfile, [lookup, serverByProfile]);
  const groups = useMemo(() => gridGroups({ databases, ssh, servers, topologies }, all, topoByName), [databases, ssh, servers, topologies, all, topoByName]);
  // Which database connections each SSH connection serves (for the SSH tile and "related").
  const usedBy = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const s of servers) m.set(s.ssh_connection_id, [...(m.get(s.ssh_connection_id) ?? []), s.profile_id]);
    return m;
  }, [servers]);

  // Related tiles: the other side of the selected item's Remote management link.
  const related = useMemo(() => {
    const out = new Set<string>();
    if (!selected) return out;
    if (selected.kind === "database" || selected.kind === "server") {
      const id = selected.kind === "database" ? selected.id : selected.profile_id;
      const s = serverByProfile.get(id);
      if (s) out.add(`ssh:${s.ssh_connection_id}`);
      if (selected.kind === "server") out.add(`database:${id}`);
    } else if (selected.kind === "ssh") {
      for (const id of usedBy.get(selected.id) ?? []) out.add(`database:${id}`);
    }
    return out;
  }, [selected, serverByProfile, usedBy]);

  // A selection made elsewhere (the In use bar's Show, a search reveal, a save) opens the
  // group that holds it and brings the tile on screen.
  // Once per selection: a selection whose tile is not in the groups yet (a
  // save whose list is still on its way) is revealed when the groups have it,
  // and a later change of the groups (a search) never scrolls again.
  const revealed = useRef("");
  useEffect(() => {
    if (!selected) { revealed.current = ""; return; }
    const key = refKey(selected.kind === "server" ? { kind: "database", id: selected.profile_id } : selected);
    if (revealed.current === key) return;
    const group = groups.find((g) => (selected.kind === "topology" ? g.topology?.name === selected.name
      : g.databases.some((r) => `database:${r.db.id}` === key) || g.ssh.some((r) => `ssh:${r.ssh.id}` === key)));
    if (!group) return;
    revealed.current = key;
    if (collapsed.has(group.key)) {
      setCollapsed((prev) => { const next = new Set(prev); next.delete(group.key); try { localStorage.setItem(COLLAPSED_KEY, JSON.stringify([...next])); } catch { /* not remembered */ } return next; });
    }
    // A linked SSH host chosen elsewhere (the inspector, a search reveal)
    // stays shown after the selection moves on, so its row does not reflow
    // under the next click. An unlinked host or a router unfolds nothing.
    if (selected.kind === "ssh") {
      const shownDb = new Set(group.databases.map((r) => r.db.id));
      if ((usedBy.get(selected.id) ?? []).some((p) => shownDb.has(p))) {
        setUnfolded((prev) => (prev.has(group.key) ? prev : new Set(prev).add(group.key)));
      }
    }
    const frame = requestAnimationFrame(() => {
      document.querySelector<HTMLElement>(`.cgrid [data-ckey="${CSS.escape(key)}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
    return () => cancelAnimationFrame(frame);
  }, [selected, groups]);

  const toggle = (key: string) => setCollapsed((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    try { localStorage.setItem(COLLAPSED_KEY, JSON.stringify([...next])); } catch { /* not remembered */ }
    return next;
  });

  const saved = totals?.saved;
  const savedTotal = saved ? saved.databases + saved.ssh + saved.topologies : databases.length + ssh.length + topologies.length;
  if (savedTotal === 0) {
    return (
      <div className="cgrid" role="region" aria-label="Connections grid">
        <div className="conn-empty">
          <Icon name="connection" size={22} />
          <h3>No connections yet</h3>
          <p>Add a database connection or an SSH connection. Link the two to manage a server, and group connections into a topology.</p>
          <div className="conn-empty-actions">
            <button type="button" className="button primary" disabled={busy} onClick={() => onAdd("database")}><Icon name="plus" size={14} /> Add connection</button>
            <button type="button" className="button" disabled={busy} onClick={() => onAdd("ssh")}><Icon name="plus" size={14} /> Add SSH connection…</button>
          </div>
        </div>
      </div>
    );
  }

  const isSel = (ref: ConnRef) => sameRef(selected, ref);
  const query = filter?.query.trim() ?? "";

  const renderGroup = (g: GridGroup) => {
    const t = g.topology;
    const open = !collapsed.has(g.key);
    const bodyId = `cgrid-body-${refKey(t ? { kind: "topology", name: t.name } : { kind: "ssh", id: "none" }).replace(/[^A-Za-z0-9_-]/g, "_")}`;
    const dbTotal = t ? new Set([...t.profile_ids, ...all.filter((d) => d.topology === t.name).map((d) => d.id)]).size : g.databases.length;
    const sshTotal = t ? t.ssh_ids.length : g.ssh.length;
    const linked = g.databases.filter((r) => serverByProfile.has(r.db.id)).length;
    const topoRef: ConnRef | null = t ? { kind: "topology", name: t.name } : null;
    const topoSelected = topoRef ? isSel(topoRef) : false;
    const inUse = t ? activeTopology === t.name : false;
    const inUseDb = g.databases.find((r) => r.db.id === activeProfileId)?.db;
    const holdsInUse = inUse || Boolean(inUseDb);
    const summary = [plural(dbTotal, "database"), `${sshTotal} SSH`].join(" · ");
    void linked;
    const ready = t ? topologyReadiness(t, all, allServers, sshById) : null;
    const clusterActions = t ? hasClusterActions(g.actionsKind) : false;
    return (
      <section key={g.key} className={`cgrid-group${topoSelected ? " is-selected" : ""}${open ? "" : " is-collapsed"}${holdsInUse ? " has-in-use" : ""}${inUse ? " is-topology-in-use" : ""}`}
        aria-label={t ? `Topology ${t.name}` : "Not in a topology"}>
        {inUse && <span className="cgrid-inuse-tab" aria-hidden="true">In use · whole topology</span>}
        <header className="cgrid-group-head">
          <div className="cgrid-group-line">
          <button type="button" className="cgrid-collapse icon-button" aria-expanded={open} aria-controls={bodyId}
            aria-label={`${open ? "Collapse" : "Expand"} ${t ? t.name : "Not in a topology"}`} onClick={() => toggle(g.key)}>
            <Icon name="chevron-down" size={14} />
          </button>
          {t && topoRef ? (
            <button type="button" className="cgrid-group-title" data-ckey={refKey(topoRef)} aria-pressed={topoSelected}
              aria-label={`Topology ${t.name}, ${clusterText(g.cluster)}, ${summary}${inUse ? ", in use" : ""}`}
              onClick={() => onSelect(topoRef)} onDoubleClick={() => onOpen(topoRef)}>
              <Icon name="topology" size={16} />
              <strong><bdi>{t.name}</bdi></strong>
              <span className="cgrid-group-kind"><bdi>{clusterText(g.cluster)}</bdi></span>
              <span className="ctile-check" aria-hidden="true"><Icon name="check" size={12} /></span>
            </button>
          ) : (
            <span className="cgrid-group-title is-static"><strong>Not in a topology</strong></span>
          )}
          {t && (
            <span className="cgrid-group-actions">
              {onShowStack && (
                <button type="button" className="button small icon-only" title={`Stack: ${t.name} by role (routers, primary, secondaries and their hosts)`}
                  aria-label={`Show ${t.name} as a stack`} onClick={() => onShowStack(t.name)}>
                  <Icon name="diagram" size={14} />
                </button>
              )}
              {clusterActions && onClusterActions && (
                <button type="button" className="button small" data-action="topology-cluster-actions" disabled={busy}
                  title={inUse ? "Open the Topology place on its Cluster actions tab"
                    : "Use the topology, then open the Topology place on its Cluster actions tab"}
                  onClick={() => onClusterActions(t.name)}>
                  Cluster actions
                </button>
              )}
              {inUse ? (
                <button type="button" className="button small" title="Open the Topology place for the topology in use"
                  onClick={() => onOpen({ kind: "topology", name: t.name })}>Open Topology place</button>
              ) : (
                <button type="button" className="button small primary" disabled={busy}
                  title="Connect to every member as one connection, starting on the primary or source"
                  onClick={() => (onUseTopology ?? ((n: string) => onOpen({ kind: "topology", name: n })))(t.name)}>
                  Use topology
                </button>
              )}
            </span>
          )}
          </div>
          <div className="cgrid-group-sub">
            <span className="cgrid-group-meta">{summary}</span>
            {t?.type && <SafetyTags type={t.type} readOnly={t.read_only} />}
            {clusterActions && ready && ready.total > 0 && (
              <span className={`creadiness${ready.ready ? " is-ready" : " is-partial"}`}
                title={ready.ready ? "Every member has a Remote management link: cluster actions over SSH can run."
                  : `Cluster actions over SSH need a Remote management link on every member.\n${ready.issues.join("\n")}`}>
                <Icon name={ready.ready ? "check" : "warning"} size={12} />
                {ready.ready ? `Remote management on all ${ready.total} members` : `Remote management on ${ready.linked} of ${ready.total} members`}
              </span>
            )}
            {holdsInUse && (
              <span className="cinuse-pill" title="The connection the workspace runs on">
                <span className="cinuse-dot" aria-hidden="true" />
                {inUse ? <>In use as a topology{inUseDb && <> · active member <bdi>{inUseDb.name}</bdi></>}</> : <>In use: <bdi>{inUseDb?.name}</bdi></>}
              </span>
            )}
          </div>
        </header>
        <div id={bodyId} className="cgrid-group-body" hidden={!open}>
          {g.databases.length === 0 && g.ssh.length === 0 && (
            <p className="cgrid-empty">
              {query ? <>No matches in this topology. <button type="button" className="text-button" onClick={filter?.onClearSearch}>Clear search</button></> : "No connections."}
            </p>
          )}
          {g.databases.length > 0 && (
            <div className="cgrid-sub">
              <h4 className="cgrid-sub-title">Database connections <span className="conn-count">{g.databases.length}</span></h4>
              <ul className="cgrid-tiles" aria-label={`Database connections${t ? ` in ${t.name}` : " not in a topology"}`}>
                {g.databases.map((r) => {
                  const d = r.db;
                  const ref: ConnRef = { kind: "database", id: d.id };
                  const server = serverByProfile.get(d.id);
                  const link = server ? sshById.get(server.ssh_connection_id) : undefined;
                  const using = d.id === activeProfileId;
                  return (
                    <li key={d.id}>
                      <Tile item={ref} role={r.word} icon="connection" name={d.name} target={d.target}
                        memberInUse={inUse} inUseLabel={inUse ? "Active member" : "In use"}
                        lead={r.role === "primary" || r.role === "source"}
                        label={`Database connection ${d.name}, ${d.target}${r.role ? `, ${r.role}` : ""}${link ? `, Remote management on ${link.name}` : ""}${using ? ", in use" : ""}`}
                        selected={isSel(ref) || isSel({ kind: "server", profile_id: d.id })} inUse={using}
                        related={related.has(refKey(ref))} onSelect={onSelect} onOpen={onOpen}>
                        <DatabaseChips db={d} server={server} ssh={link} />
                      </Tile>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
          {g.ssh.length > 0 && (() => {
            // An SSH connection that serves a database connection shown in this group
            // is that tile's chip already: fold it unless asked, searched or selected.
            const shownDb = new Set(g.databases.map((r) => r.db.id));
            const isLinked = (id: string) => (usedBy.get(id) ?? []).some((p) => shownDb.has(p));
            const linkedRows = g.ssh.filter((r) => isLinked(r.ssh.id));
            const selectedLinked = selected?.kind === "ssh" && linkedRows.some((r) => r.ssh.id === selected.id);
            const showLinked = linkedRows.length === 0 || unfolded.has(g.key) || Boolean(query) || selectedLinked;
            const rows = showLinked ? g.ssh : g.ssh.filter((r) => !isLinked(r.ssh.id));
            const listId = `${bodyId}-ssh`;
            const fold = (next: boolean) => setUnfolded((prev) => {
              const out = new Set(prev);
              if (next) out.add(g.key); else out.delete(g.key);
              return out;
            });
            return (
              <div className="cgrid-sub is-ssh">
                <h4 className="cgrid-sub-title">SSH connections <span className="conn-count">{g.ssh.length}</span>
                  {linkedRows.length > 0 && !query && !selectedLinked && (
                    <button type="button" className="text-button cgrid-ssh-fold" aria-expanded={showLinked} aria-controls={rows.length > 0 ? listId : undefined}
                      title="SSH connections that give a database connection above Remote management: its tile shows the link"
                      onClick={() => fold(!showLinked)}>
                      {showLinked ? `Hide ${plural(linkedRows.length, "linked host")}` : `Show ${plural(linkedRows.length, "linked host")}`}
                    </button>
                  )}
                </h4>
                {rows.length > 0 && (
                  <ul id={listId} className="cgrid-tiles is-ssh" aria-label={`SSH connections${t ? ` in ${t.name}` : " not in a topology"}`}>
                    {rows.map((r) => {
                      const c = r.ssh;
                      const ref: ConnRef = { kind: "ssh", id: c.id };
                      const n = usedBy.get(c.id)?.length ?? 0;
                      return (
                        <li key={c.id}>
                          <Tile item={ref} role={r.word} icon="key" name={c.name} target={c.target}
                            label={`${r.word || "SSH connection"} ${c.name}, ${c.target}, ${authWord(c.auth)}${n ? `, Remote management for ${plural(n, "database connection")}` : ""}`}
                            selected={isSel(ref)} related={related.has(refKey(ref))} onSelect={onSelect} onOpen={onOpen}>
                            {n > 0 && <TileChip tone="link" title="Database connections that use this SSH connection for Remote management">Host of {plural(n, "database")}</TileChip>}
                          </Tile>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            );
          })()}
        </div>
      </section>
    );
  };

  return (
    <div className="cgrid" role="region" aria-label="Connections grid">
      {groups.length === 0 ? (
        <p className="cgrid-empty">
          {query ? <>No matches. <button type="button" className="text-button" onClick={filter?.onClearSearch}>Clear search</button></> : "Nothing in this scope."}
        </p>
      ) : groups.map(renderGroup)}
    </div>
  );
}
