// Scope and search of the Connections area (pure; no React, no I/O). The Stack
// shows one topology at a time (or the connections in none); the Grid and the
// List can show everything. One search narrows every area. Nothing here reads a server.
import type { ConnectionsData, ConnLookup, ConnRef } from "./connectionsModel";

export type ConnScope = { kind: "all" } | { kind: "topology"; name: string } | { kind: "none" };
export type ConnView = "grid" | "stack" | "list";

/** The Grid and the List can show every connection at once; the Stack draws one topology. */
export const showsAll = (view: ConnView) => view !== "stack";
export type ScopeOption = { scope: ConnScope; label: string; detail: string };

export const NO_TOPOLOGY_LABEL = "Not in a topology";
export const ALL_LABEL = "All connections";

export function sameScope(a: ConnScope, b: ConnScope): boolean {
  return a.kind === b.kind && (a.kind !== "topology" || a.name === (b as typeof a).name);
}

const counts = (databases: number, ssh: number) => `${databases} database · ${ssh} SSH`;

export function scopeOptions(data: ConnectionsData, view: ConnView): ScopeOption[] {
  const out: ScopeOption[] = [];
  if (showsAll(view)) {
    out.push({ scope: { kind: "all" }, label: ALL_LABEL, detail: counts(data.databases.length, data.ssh.length) });
  }
  const names = data.topologies.map((t) => t.name).sort((a, b) => a.localeCompare(b));
  for (const name of names) {
    const t = data.topologies.find((item) => item.name === name)!;
    out.push({ scope: { kind: "topology", name }, label: name, detail: counts(t.profile_ids.length, t.ssh_ids.length) });
  }
  out.push({
    scope: { kind: "none" },
    label: NO_TOPOLOGY_LABEL,
    detail: counts(data.databases.filter((d) => !d.topology).length, data.ssh.filter((s) => !s.topology).length),
  });
  return out;
}

function exists(data: ConnectionsData, scope: ConnScope, view: ConnView): boolean {
  if (scope.kind === "none") return true;
  if (scope.kind === "all") return showsAll(view);
  return data.topologies.some((t) => t.name === scope.name);
}

export function defaultScope(
  data: ConnectionsData,
  view: ConnView,
  stored: ConnScope | null,
  activeTopology: string | null,
): ConnScope {
  if (stored && exists(data, stored, view)) {
    if (showsAll(view) || stored.kind !== "all") return stored;
  }
  if (showsAll(view)) return { kind: "all" };
  if (activeTopology && data.topologies.some((t) => t.name === activeTopology)) {
    return { kind: "topology", name: activeTopology };
  }
  const first = data.topologies.map((t) => t.name).sort((a, b) => a.localeCompare(b))[0];
  return first !== undefined ? { kind: "topology", name: first } : { kind: "none" };
}

/** Parse a stored scope; anything else is null. */
export function parseScope(raw: string | null): ConnScope | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as { kind?: unknown; name?: unknown };
    if (v && v.kind === "all") return { kind: "all" };
    if (v && v.kind === "none") return { kind: "none" };
    if (v && v.kind === "topology" && typeof v.name === "string" && v.name) return { kind: "topology", name: v.name };
  } catch { /* not a scope */ }
  return null;
}

const has = (text: string, q: string) => text.toLowerCase().includes(q);

export function filterConnections(data: ConnectionsData, scope: ConnScope, query: string): ConnectionsData {
  // 1. Scope.
  let databases = data.databases;
  let ssh = data.ssh;
  let topologies = data.topologies;
  if (scope.kind === "topology") {
    const t = data.topologies.find((item) => item.name === scope.name);
    topologies = t ? [t] : [];
    databases = data.databases.filter((d) => d.topology === scope.name || !!t?.profile_ids.includes(d.id));
  } else if (scope.kind === "none") {
    topologies = [];
    databases = data.databases.filter((d) => !d.topology);
  }
  const dbIds = new Set(databases.map((d) => d.id));
  const servers = data.servers.filter((s) => dbIds.has(s.profile_id));
  if (scope.kind !== "all") {
    const used = new Set(servers.map((s) => s.ssh_connection_id));
    const t = scope.kind === "topology" ? data.topologies.find((item) => item.name === scope.name) : undefined;
    ssh = data.ssh.filter((c) => used.has(c.id)
      || (scope.kind === "topology" ? c.topology === scope.name || !!t?.ssh_ids.includes(c.id) : !c.topology));
  }
  let scoped: ConnectionsData = { databases, ssh, servers, topologies };

  // 2. Search.
  const q = query.trim().toLowerCase();
  if (!q) return scoped;
  const dbName = new Map(scoped.databases.map((d) => [d.id, d.name]));
  const sshName = new Map(data.ssh.map((c) => [c.id, c.name]));
  const dbShown = scoped.databases.filter((d) => has(d.name, q) || has(d.target, q));
  const sshShown = scoped.ssh.filter((c) => has(c.name, q) || has(c.target, q));
  const dbSet = new Set(dbShown.map((d) => d.id));
  const sshSet = new Set(sshShown.map((c) => c.id));
  const serversShown = scoped.servers.filter((s) => dbSet.has(s.profile_id) || sshSet.has(s.ssh_connection_id)
    || has(dbName.get(s.profile_id) || "", q) || has(sshName.get(s.ssh_connection_id) || "", q) || has(s.unit || "", q));
  // A topology scope always keeps its own card: it is what the user picked.
  const topologiesShown = scoped.topologies.filter((t) => scope.kind === "topology" || has(t.name, q)
    || dbShown.some((d) => d.topology === t.name || t.profile_ids.includes(d.id))
    || sshShown.some((c) => c.topology === t.name || t.ssh_ids.includes(c.id)));
  scoped = { databases: dbShown, ssh: sshShown, servers: serversShown, topologies: topologiesShown };
  return scoped;
}

/** Name lookups over the unfiltered data, for views that show a server connection through one side. */
export function buildLookup(data: ConnectionsData): ConnLookup {
  return {
    databases: new Map(data.databases.map((d) => [d.id, d])),
    ssh: new Map(data.ssh.map((s) => [s.id, s])),
    topologies: new Map(data.topologies.map((t) => [t.name, t])),
    servers: new Map(data.servers.map((s) => [s.profile_id, s])),
  };
}

/** The topology an SSH record counts in: its saved group, but only when a
 * topology of that name exists (one needs a database member); else "". */
export function sshTopologyName(group: string | null | undefined, knownTopologies: Iterable<string>): string {
  const name = (group || "").trim();
  if (!name) return "";
  for (const known of knownTopologies) if (known === name) return name;
  return "";
}

/** Whether the unsaved "in use" connection row shows: never inside a topology
 * scope (an unsaved connection is in none), and only when it matches the search. */
export function unsavedShown(scope: ConnScope, query: string, name: string, target: string): boolean {
  if (scope.kind === "topology") return false;
  const q = query.trim().toLowerCase();
  return !q || [name, target].some((v) => has(v || "", q));
}

export function refName(data: ConnectionsData, ref: ConnRef): string | null {
  switch (ref.kind) {
    case "topology": return data.topologies.some((t) => t.name === ref.name) ? ref.name : null;
    case "database": return data.databases.find((d) => d.id === ref.id)?.name ?? null;
    case "ssh": return data.ssh.find((s) => s.id === ref.id)?.name ?? null;
    default: return data.servers.some((s) => s.profile_id === ref.profile_id)
      ? data.databases.find((d) => d.id === ref.profile_id)?.name ?? ref.profile_id : null;
  }
}

/** Whether the filtered data draws the item. */
export function drawsRef(shown: ConnectionsData, ref: ConnRef): boolean {
  switch (ref.kind) {
    case "topology": return shown.topologies.some((t) => t.name === ref.name);
    case "database": return shown.databases.some((d) => d.id === ref.id);
    case "ssh": return shown.ssh.some((s) => s.id === ref.id);
    default: return shown.servers.some((s) => s.profile_id === ref.profile_id);
  }
}

/** The scope that contains an item the current scope and search hide: its
 * topology, or "Not in a topology" (the List may also use "All connections").
 * Null when the item is drawn already or is not in the data. */
export function scopeContaining(
  data: ConnectionsData, ref: ConnRef, view: ConnView, current: ConnScope, query: string,
): { scope: ConnScope; clearSearch: boolean } | null {
  if (refName(data, ref) === null) return null;
  if (drawsRef(filterConnections(data, current, query), ref)) return null;
  // Only the search hides it: keep the scope and clear the search.
  if (query.trim() && drawsRef(filterConnections(data, current, ""), ref)) return { scope: current, clearSearch: true };
  let scope: ConnScope;
  if (showsAll(view)) scope = { kind: "all" };
  else {
    const home = ref.kind === "topology" ? ref.name
      : ref.kind === "database" ? data.databases.find((d) => d.id === ref.id)?.topology
      : ref.kind === "ssh" ? data.ssh.find((s) => s.id === ref.id)?.topology
      : data.databases.find((d) => d.id === ref.profile_id)?.topology;
    scope = home ? { kind: "topology", name: home } : { kind: "none" };
  }
  const clearSearch = !drawsRef(filterConnections(data, scope, query), ref);
  return { scope, clearSearch };
}
