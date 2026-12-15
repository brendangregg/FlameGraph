// The Connections area's four kinds of saved connection (Topologies, Server
// connections, Database connections, SSH connections) in a Grid, Stack or List view.
// Loaded on demand by Connections.tsx so the entry chunk stays small. It reads
// saved metadata only (profiles, the saved SSH records, the Remote management
// links): it never opens a database or SSH session to draw or list anything.
// The presentational views (ConnectionsGrid, ConnectionsStack, ConnectionsSections,
// ConnectionsInspector, ServerLinkSheet) have no API calls; this module owns
// the reads, the selection and every action.
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type HTMLAttributes, type ReactNode } from "react";
import type { Profile } from "./api";
import { ActionStatus, closePopovers, ConfirmSheet, errorText, Popover, SearchField, Select, useAction, type InspectorContent } from "./kit";
import { Icon } from "./components";
import { sshConnectionDelete, sshConnections, type SshConnection } from "./filesApi";
import { remoteAccessDelete, remoteAccessGet, remoteAccessList, type GaleraNodeLink, type RemoteLink } from "./remoteApi";
import { clusterSuggestions, type ClusterSuggestion } from "./connectionsIdentity";
import { buildConnectionsData } from "./connectionsData";
export { serversOf } from "./connectionsIdentity";
import { ServerConnectionsSection, SshConnectionsSection } from "./ConnectionsSections";
import {
  type ConnectionsData,
  type ConnKind,
  type ConnRef,
  type ConnViewProps,
} from "./connectionsModel";
import type { InspectorActions } from "./ConnectionsInspector";
import { ConnectionsInUse, type UnsavedInUse } from "./ConnectionsInUse";
import {
  ALL_LABEL, buildLookup, defaultScope, filterConnections, NO_TOPOLOGY_LABEL, parseScope, refName, sameScope, scopeContaining,
  scopeOptions, unsavedShown, type ConnScope, type ConnView,
} from "./connectionsFilter";

const scopeKey = (s: ConnScope) => (s.kind === "topology" ? `t:${s.name}` : s.kind);
const scopeStore = (view: ConnView) => `myflames.connections.scope.${view}`;

/** What the Topologies list and the Database connections table (built by Connections) show. */
export type ListFilter = {
  scope: ConnScope;
  query: string;
  /** Topology names and database connection ids that pass scope and search. */
  topologies: Set<string>;
  databases: Set<string>;
  totalTopologies: number;
  totalDatabases: number;
  /** "2 of 7" when the filter hides some, else the total (with its noun). */
  count(shown: number, total: number, noun?: string): ReactNode;
  /** What an area emptied by the filter says. */
  emptyNote: ReactNode;
  /** Whether the unsaved "in use" row shows: not inside a topology, and it matches the search. */
  unsaved(name: string, target: string): boolean;
  /** Props that make a Topologies row selectable (click, Enter, Space) and open on double click. */
  rowProps(name: string): HTMLAttributes<HTMLLIElement> & { "data-row-key": string };
};

const ConnectionsGrid = lazy(() => import("./ConnectionsGrid"));
const ConnectionsStack = lazy(() => import("./ConnectionsStack"));
const ConnectionsInspector = lazy(() => import("./ConnectionsInspector"));
const ServerLinkSheet = lazy(() => import("./ServerLinkSheet").then((m) => ({ default: m.ServerLinkSheet })));
const SshConnectionSheet = lazy(() => import("./SshConnections").then((m) => ({ default: m.SshConnectionSheet })));

/** The File transfer place opens the SSH connection stored under this key. */
const FILES_SELECTED_KEY = "myflames.files.selected";

export type ConnectionsHost = {
  /** The saved database connections (deleted ones already left out). */
  profiles: Profile[];
  activeProfileId: string | null;
  activeTopology: string | null;
  /** The connection in use when it is not saved (name and target), else null. */
  unsavedInUse: UnsavedInUse;
  /** A save or delete runs: Add and action buttons wait. */
  busy: boolean;
  view: ConnView;
  /** Switch the view (the Grid's "Stack" button opens the Stack of one topology). */
  setView(view: ConnView): void;
  /** The existing Topologies list and Database connections table, as Connections builds them. */
  topologiesList: (filter: ListFilter) => ReactNode;
  databasesList: (filter: ListFilter) => ReactNode;
  use(profileId: string): void;
  editDatabase(profileId: string): void;
  deleteDatabase(profileId: string): void;
  addDatabase(): void;
  openTopology(name: string): void;
  /** Use a topology as one connection (every member), without leaving Home. */
  useTopology(name: string): void;
  /** Open the Topology place's Cluster actions tab, using the topology first when it is not in use. */
  openClusterActions(name: string): void;
  editTopology(name: string): void;
  deleteTopology(name: string): void;
  /** Open the topology editor in create mode with these members ticked (and this name and cluster evidence, when given). */
  newTopology(profileIds: string[], sshIds: string[], name?: string, suggestion?: ClusterSuggestion): void;
  openFiles(): void;
  /** The inspector for the selected item (null: none selected). */
  setInspector(content: InspectorContent | null): void;
  /** A card or row was chosen: Connections closes an open edit form. */
  chosen(): void;
  /** Connections calls these: read the saved records again, select, clear the selection. */
  register(api: { reload(): void; clear(): void; select(ref: ConnRef): void; reveal(ref: ConnRef): void } | null): void;
};

type Read<T> = { items: T; error: string };

export default function ConnectionsHub({ host }: { host: ConnectionsHost }) {
  const { profiles, view, setInspector, register } = host;
  const [sshRead, setSshRead] = useState<Read<SshConnection[]>>({ items: [], error: "" });
  const [linkRead, setLinkRead] = useState<Read<RemoteLink[]>>({ items: [], error: "" });
  const [galeraNodes, setGaleraNodes] = useState<GaleraNodeLink[]>([]);
  const [selected, setSelected] = useState<ConnRef | null>(null);
  const [linkSheet, setLinkSheet] = useState<null | { profileId?: string; sshId?: string }>(null);
  const [sshSheet, setSshSheet] = useState<null | "new" | SshConnection>(null);
  const [deletingSsh, setDeletingSsh] = useState<SshConnection | null>(null);
  const [removingLink, setRemovingLink] = useState<string | null>(null);
  const [reading, setReading] = useState(false);
  const delSsh = useAction("connections-delete-ssh");
  const delLink = useAction("connections-remove-link");
  const delSshRef = useRef(delSsh);
  delSshRef.current = delSsh;
  const delLinkRef = useRef(delLink);
  delLinkRef.current = delLink;
  const readSeq = useRef(0);
  const readAbort = useRef<AbortController | null>(null);
  const [query, setQuery] = useState("");
  const [reveal, setReveal] = useState<ConnRef | null>(null);
  const [scopeNote, setScopeNote] = useState("");
  const [stored, setStored] = useState<Record<ConnView, ConnScope | null>>(() => {
    const read = (v: ConnView) => { try { return parseScope(localStorage.getItem(scopeStore(v))); } catch { return null; } };
    return { grid: read("grid"), stack: read("stack"), list: read("list") };
  });

  const selectedRef = useRef<ConnRef | null>(null);
  selectedRef.current = selected;
  const viewRef = useRef(view);
  viewRef.current = view;
  // Closing the inspector returns focus to the card or row that opened it.
  const returnFocus = useCallback((ref: ConnRef | null) => {
    if (!ref) return;
    window.setTimeout(() => {
      const active = document.activeElement;
      if (active && active !== document.body) return;
      const id = ref.kind === "topology" ? ref.name : ref.kind === "server" ? ref.profile_id : ref.id;
      const key = CSS.escape(ref.kind === "topology" ? `topology:${id}` : `${ref.kind}:${id}`);
      const row = CSS.escape(id);
      const sel = viewRef.current !== "list" ? `.connections [data-ckey="${key}"]`
        : ref.kind === "topology" ? `[data-testid="home-group-connections"] [data-row-key="${row}"]`
        : ref.kind === "database" ? `#connections-table [data-row-key="${row}"]`
        : ref.kind === "server" ? `[aria-label="Server connections table"] [data-row-key="${row}"]`
        : `[aria-label="SSH connections table"] [data-row-key="${row}"]`;
      document.querySelector<HTMLElement>(sel)?.focus({ preventScroll: true });
    }, 30);
  }, []);
  const hostRef = useRef(host);
  hostRef.current = host;
  const choose = useCallback((ref: ConnRef) => { hostRef.current.chosen(); setSelected(ref); setReveal(ref); }, []);
  const reload = useCallback(async () => {
    readAbort.current?.abort();
    const controller = new AbortController();
    readAbort.current = controller;
    const seq = ++readSeq.current;
    setReading(true);
    const [ssh, links] = await Promise.allSettled([
      sshConnections(controller.signal),
      remoteAccessList(controller.signal),
    ]);
    if (seq !== readSeq.current || controller.signal.aborted) return;
    setSshRead((prev) => ssh.status === "fulfilled"
      ? { items: Array.isArray(ssh.value.connections) ? ssh.value.connections : [], error: "" }
      : { items: prev.items, error: errorText(ssh.reason) });
    setLinkRead((prev) => links.status === "fulfilled"
      ? { items: Array.isArray(links.value.links) ? links.value.links : [], error: "" }
      : { items: prev.items, error: errorText(links.reason) });
    if (links.status === "fulfilled") setGaleraNodes(Array.isArray(links.value.galera_nodes) ? links.value.galera_nodes : []);
    setReading(false);
  }, []);
  // A new list of saved connections (any save, delete or topology change) reads the rest again.
  useEffect(() => { void reload(); }, [profiles, reload]);
  useEffect(() => () => {
    readSeq.current += 1;
    readAbort.current?.abort();
    readAbort.current = null;
  }, []);
  useEffect(() => {
    register({ reload: () => void reload(), clear: () => { returnFocus(selectedRef.current); setSelected(null); }, select: choose, reveal: (ref) => setReveal(ref) });
    return () => register(null);
  }, [register, reload]);

  // ---- ConnectionsData: saved metadata only -------------------------------
  const data: ConnectionsData = useMemo(
    () => buildConnectionsData(profiles, sshRead.items, linkRead.items, galeraNodes),
    [profiles, sshRead.items, linkRead.items, galeraNodes],
  );
  const suggestions = useMemo(() => clusterSuggestions(data.databases, data.topologies), [data]);

  // ---- Scope and search: Grid, Stack and List show what passes both ---------
  const scope = defaultScope(data, view, stored[view], host.activeTopology);
  const shown = useMemo(() => filterConnections(data, scope, query), [data, scope.kind, (scope as { name?: string }).name, query]);
  // The "N of M" totals count inside the scope, before the search.
  const inScope = useMemo(() => filterConnections(data, scope, ""), [data, scope.kind, (scope as { name?: string }).name]);
  const options = useMemo(() => scopeOptions(data, view), [data, view]);
  const applyScope = (next: ConnScope) => {
    setStored((prev) => ({ ...prev, [view]: next }));
    try { localStorage.setItem(scopeStore(view), JSON.stringify(next)); } catch { /* not remembered */ }
  };
  const chooseScope = (key: string) => {
    const next = options.find((o) => scopeKey(o.scope) === key)?.scope;
    if (!next) return;
    setScopeNote("");
    applyScope(next);
  };
  // A saved or explicitly selected item outside the scope or search: show the
  // scope that holds it instead of selecting something that is not drawn.
  useEffect(() => {
    if (!reveal || reading) return;
    const name = refName(data, reveal);
    if (name === null) return;
    const found = scopeContaining(data, reveal, view, scope, query);
    setReveal(null);
    if (!found) return;
    if (sameScope(found.scope, scope)) {
      setQuery("");
      setScopeNote(`Search cleared to show ${name}.`);
      return;
    }
    applyScope(found.scope);
    if (found.clearSearch) setQuery("");
    const label = found.scope.kind === "topology" ? found.scope.name : found.scope.kind === "all" ? ALL_LABEL : NO_TOPOLOGY_LABEL;
    setScopeNote(`Showing ${label} to include ${name}.${found.clearSearch ? " Search cleared." : ""}`);
  }, [reveal, reading, data, view, scope, query]);
  const listFilter: ListFilter = {
    scope, query,
    topologies: new Set(shown.topologies.map((t) => t.name)),
    databases: new Set(shown.databases.map((d) => d.id)),
    totalTopologies: inScope.topologies.length,
    totalDatabases: inScope.databases.length,
    count: (n, total, noun) => (n < total ? `${n} of ${total}` : noun ? `${total} ${total === 1 ? noun : `${noun}s`}` : total),
    unsaved: (name, target) => unsavedShown(scope, query, name, target),
    rowProps: (name) => ({
      "data-row-key": name,
      tabIndex: 0,
      className: `group-connection-row${host.activeTopology === name ? " is-active" : ""}${selected?.kind === "topology" && selected.name === name ? " is-selected" : ""}`,
      onClick: (e) => { if (!(e.target as HTMLElement).closest("button")) choose({ kind: "topology", name }); },
      onDoubleClick: (e) => { if (!(e.target as HTMLElement).closest("button")) host.openTopology(name); },
      onKeyDown: (e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); choose({ kind: "topology", name }); } },
    }),
    emptyNote: (
      <>
        {query.trim() ? "No matches." : "Nothing in this topology matches."}
        {query.trim() && <>{" "}<button type="button" className="text-button" onClick={() => setQuery("")}>Clear search</button></>}
      </>
    ),
  };

  // The selected item left the data (deleted, renamed, unlinked): select nothing.
  const exists = (ref: ConnRef) => {
    switch (ref.kind) {
      case "topology": return data.topologies.some((t) => t.name === ref.name);
      case "server": return data.servers.some((s) => s.profile_id === ref.profile_id);
      case "database": return data.databases.some((d) => d.id === ref.id);
      default: return data.ssh.some((s) => s.id === ref.id);
    }
  };
  useEffect(() => {
    if (selected && !reading && !exists(selected)) setSelected(null);
    if (reveal && !reading && !exists(reveal)) setReveal(null);
  }, [data, reading]);

  // ---- Actions -------------------------------------------------------------
  const actions: InspectorActions = useMemo(() => ({
    onUse: (id) => hostRef.current.use(id),
    onEditDatabase: (id) => hostRef.current.editDatabase(id),
    onLinkSsh: (id) => setLinkSheet({ profileId: id }),
    onEditSsh: (id) => {
      const c = sshRead.items.find((item) => item.id === id);
      if (c) setSshSheet(c);
    },
    onOpenFiles: (id) => {
      try { localStorage.setItem(FILES_SELECTED_KEY, id); } catch { /* the place opens its last connection */ }
      hostRef.current.openFiles();
    },
    onDeleteDatabase: (id) => hostRef.current.deleteDatabase(id),
    onDeleteSsh: (id) => {
      const c = sshRead.items.find((item) => item.id === id);
      if (c) { delSshRef.current.reset(); setDeletingSsh(c); }
    },
    onRemoveLink: (profileId) => { delLinkRef.current.reset(); setRemovingLink(profileId); },
    onOpenTopology: (name) => hostRef.current.openTopology(name),
    onClusterActions: (name) => hostRef.current.openClusterActions(name),
    onEditTopology: (name) => hostRef.current.editTopology(name),
    onNewTopology: (member) => {
      if (member.kind === "ssh") hostRef.current.newTopology([], [member.id]);
      else if (member.kind === "database") hostRef.current.newTopology([member.id], []);
      else if (member.kind === "server") hostRef.current.newTopology([member.profile_id], []);
    },
    onDeleteTopology: (name) => hostRef.current.deleteTopology(name),
    onCreateTopologyFrom: (s) => hostRef.current.newTopology(s.profile_ids, [], s.suggested_name, s),
    onSelect: choose,
  }), [sshRead.items, choose]);

  const onOpen = (ref: ConnRef) => {
    if (ref.kind === "database") actions.onUse(ref.id);
    else if (ref.kind === "server") actions.onUse(ref.profile_id);
    else if (ref.kind === "topology") actions.onOpenTopology(ref.name);
    else actions.onEditSsh(ref.id);
  };
  const onAdd = (kind: ConnKind) => {
    if (kind === "topology") host.newTopology([], []);
    else if (kind === "server") setLinkSheet({});
    else if (kind === "database") host.addDatabase();
    else setSshSheet("new");
  };
  const busy = host.busy || delSsh.pending || delLink.pending;
  const lookup = useMemo(() => buildLookup(data), [data]);
  const viewProps: ConnViewProps = {
    ...shown,
    lookup,
    // One denominator in every area: what the chosen scope holds before the search.
    // The saved counts only tell "nothing saved at all" from "nothing in this scope".
    totals: {
      topologies: inScope.topologies.length, servers: inScope.servers.length,
      databases: inScope.databases.length, ssh: inScope.ssh.length,
      saved: { topologies: data.topologies.length, servers: data.servers.length, databases: data.databases.length, ssh: data.ssh.length },
    },
    filter: {
      scoped: scope.kind !== "all",
      query,
      onClearSearch: () => setQuery(""),
    },
    selected,
    activeProfileId: host.activeProfileId,
    activeTopology: host.activeTopology,
    onSelect: choose,
    onOpen,
    onAdd,
    busy,
    // A hint above the Grid and the Stack for each cluster that has a connection in the scope.
    suggestions: suggestions.filter((s) => s.profile_ids.some((id) => inScope.databases.some((d) => d.id === id))),
    onCreateTopologyFrom: actions.onCreateTopologyFrom,
    onShowStack: (name) => {
      const next: ConnScope = { kind: "topology", name };
      setStored((prev) => ({ ...prev, stack: next }));
      try { localStorage.setItem(scopeStore("stack"), JSON.stringify(next)); } catch { /* not remembered */ }
      host.setView("stack");
    },
    onLinkSsh: actions.onLinkSsh,
    onUseTopology: (name) => host.useTopology(name),
    onClusterActions: (name) => host.openClusterActions(name),
  };

  // ---- The inspector slot of the pane --------------------------------------
  const inspector: InspectorContent | null = useMemo(() => {
    if (!selected || !exists(selected)) return null;
    const title = selected.kind === "topology" ? selected.name
      : selected.kind === "server" ? data.databases.find((d) => d.id === selected.profile_id)?.name || selected.profile_id
      : selected.kind === "database" ? data.databases.find((d) => d.id === selected.id)?.name || selected.id
      : data.ssh.find((s) => s.id === selected.id)?.name || selected.id;
    const kind = selected.kind === "topology" ? "Topology" : selected.kind === "server" ? "Server connection"
      : selected.kind === "database" ? "Database connection" : "SSH connection";
    return {
      key: `${selected.kind}:${selected.kind === "topology" ? selected.name : selected.kind === "server" ? selected.profile_id : selected.id}`,
      title,
      meta: kind,
      body: (
        <Suspense fallback={<p role="status">Loading details…</p>}>
          <ConnectionsInspector item={selected} data={data} suggestions={suggestions} activeProfileId={host.activeProfileId}
            activeTopology={host.activeTopology} busy={busy} actions={actions} />
        </Suspense>
      ),
    };
  }, [selected, data, suggestions, host.activeProfileId, host.activeTopology, busy, actions]);
  useEffect(() => { setInspector(inspector); }, [inspector, setInspector]);
  useEffect(() => () => setInspector(null), [setInspector]);

  // ---- Delete an SSH connection, remove a link -----------------------------
  function dropSsh() {
    const target = deletingSsh;
    if (!target) return;
    void delSsh.run(
      async () => { await sshConnectionDelete(target.id); await reload(); },
      { pending: `Deleting SSH connection ${target.name}…`, done: () => `SSH connection ${target.name} deleted.` },
    ).then((res) => { if (res.ok) setDeletingSsh(null); });
  }
  function dropLink() {
    const profileId = removingLink;
    if (!profileId) return;
    void delLink.run(
      async () => {
        const current = await remoteAccessGet(profileId);
        if (current.access) await remoteAccessDelete({ profile_id: profileId, expect_revision: current.access.revision });
        await reload();
      },
      { pending: "Removing the link…", done: () => "Link removed. Both connections stay." },
    ).then((res) => { if (res.ok) setRemovingLink(null); });
  }

  const retry = (what: string, error: string) => (
    <p role="alert" className="error connections-read-error" data-testid="connections-read-error">
      {what} could not be read.{" "}
      <button type="button" className="text-button" disabled={reading} onClick={() => void reload()}>Retry</button>
      <span className="visually-hidden"> {error}</span>
    </p>
  );
  const serverNote = linkRead.error ? retry("Server connections", linkRead.error) : null;
  const sshNote = sshRead.error ? retry("SSH connections", sshRead.error) : null;

  const nameOf = (profileId: string) => data.databases.find((d) => d.id === profileId)?.name || profileId;
  const sshNames = sshRead.items.map((c) => c.name);

  return (
    <>
      <ConnectionsInUse data={data} activeProfileId={host.activeProfileId} activeTopology={host.activeTopology}
        unsaved={host.unsavedInUse} onShow={choose} onShowStack={viewProps.onShowStack} onOpenTopology={host.openTopology} />
      <div className="connections-filter" role="group" aria-label="Scope and search">
        <label className="connections-filter-scope">
          <span>Show</span>
          <Select value={scopeKey(scope)} label="Show"
            options={options.map((o): [string, string] => [scopeKey(o.scope), `${o.label} (${o.detail})`])}
            onChange={chooseScope} />
        </label>
        <SearchField label="Search connections" value={query} onChange={setQuery} />
        {view !== "list" && (
          <Popover menu label="Add" className="connections-add" buttonClassName="button small primary" disabled={busy}
            trigger={<><Icon name="plus" size={14} /> Add</>}>
            <div className="connection-menu">
              <button role="menuitem" onClick={() => { closePopovers(); onAdd("database"); }}>Database connection…</button>
              <button role="menuitem" onClick={() => { closePopovers(); onAdd("ssh"); }}>SSH connection…</button>
              <button role="menuitem" onClick={() => { closePopovers(); onAdd("server"); }}>Link SSH to a database connection…</button>
              <button role="menuitem" onClick={() => { closePopovers(); onAdd("topology"); }}>Topology…</button>
            </div>
          </Popover>
        )}
      </div>
      {scopeNote && <p role="status" className="hint" data-testid="connections-scope-note">{scopeNote}</p>}
      {view !== "list" ? (
        <>
          {serverNote}
          {sshNote}
          {viewProps.suggestions && viewProps.suggestions.length > 0 && (
            <ClusterSuggestions suggestions={viewProps.suggestions} databases={data.databases} busy={busy}
              onCreate={viewProps.onCreateTopologyFrom} />
          )}
          <Suspense fallback={<p role="status">Loading connections…</p>}>
            {view === "grid" ? <ConnectionsGrid {...viewProps} /> : <ConnectionsStack {...viewProps} />}
          </Suspense>
        </>
      ) : (
        <>
          {host.topologiesList(listFilter)}
          <ServerConnectionsSection {...viewProps} />
          {serverNote}
          {host.databasesList(listFilter)}
          <SshConnectionsSection {...viewProps} />
          {sshNote}
        </>
      )}
      {linkSheet && (
        <Suspense fallback={<p role="status">Loading…</p>}>
          <ServerLinkSheet databases={data.databases} ssh={data.ssh} servers={data.servers}
            profileId={linkSheet.profileId} sshId={linkSheet.sshId}
            onClose={() => setLinkSheet(null)}
            onSaved={(profileId) => { setLinkSheet(null); void reload(); if (profileId) setReveal({ kind: "server", profile_id: profileId }); }} />
        </Suspense>
      )}
      {sshSheet && (
        <Suspense fallback={<p role="status">Loading…</p>}>
          <SshConnectionSheet
            initial={sshSheet === "new" ? undefined : sshSheet}
            profiles={profiles}
            existingNames={sshNames.filter((n) => sshSheet === "new" || n !== sshSheet.name)}
            onClose={() => setSshSheet(null)}
            onSaved={(c) => { setSshSheet(null); choose({ kind: "ssh", id: c.id }); void reload(); }}
            onDeleted={() => { setSshSheet(null); setSelected(null); void reload(); }} />
        </Suspense>
      )}
      {deletingSsh && (
        <ConfirmSheet
          title={`Delete SSH connection ${deletingSsh.name}?`}
          description="Remove these settings and any saved SSH secret from this computer."
          confirmLabel="Delete SSH connection"
          busy={delSsh.pending}
          busyLabel="Deleting…"
          onCancel={() => { delSsh.reset(); setDeletingSsh(null); }}
          onConfirm={dropSsh}
        >
          {(() => {
            const used = data.servers.filter((s) => s.ssh_connection_id === deletingSsh.id);
            return used.length > 0 && (
              <p className="hint" data-testid="delete-ssh-links">
                Deleting {deletingSsh.name} also removes its link from {used.length} database {used.length === 1 ? "connection" : "connections"}: {used.map((s) => nameOf(s.profile_id)).join(", ")}. Their server connections disappear; the database connections stay.
              </p>
            );
          })()}
          <ActionStatus state={delSsh} />
        </ConfirmSheet>
      )}
      {removingLink && (
        <ConfirmSheet
          title={`Remove the link of ${nameOf(removingLink)}?`}
          description={data.servers.find((s) => s.profile_id === removingLink)?.galera
            ? "Removes the Remote management link and also clears this Galera node's SSH connection and sudo opt-in. The database connection and the SSH connection stay."
            : "Removes the Remote management link and also clears any saved Galera node SSH connection and sudo opt-in. The database connection and the SSH connection stay."}
          confirmLabel="Remove link"
          busy={delLink.pending}
          busyLabel="Removing…"
          onCancel={() => { delLink.reset(); setRemovingLink(null); }}
          onConfirm={dropLink}
        >
          <ActionStatus state={delLink} />
        </ConfirmSheet>
      )}
    </>
  );
}

/** Saved database connections of one cluster that are in no topology together,
 * above the Grid and the Stack, each with a pre-filled Create topology. */
function ClusterSuggestions({ suggestions, databases, busy, onCreate }: {
  suggestions: ClusterSuggestion[];
  databases: { id: string; name: string }[];
  busy: boolean;
  onCreate?: (s: ClusterSuggestion) => void;
}) {
  const nameOf = new Map(databases.map((d) => [d.id, d.name]));
  return (
    <div className="conn-suggestions" role="region" aria-label="Cluster topology suggestions" data-testid="conn-cluster-suggestions">
      {suggestions.map((s) => {
        const names = s.profile_ids.map((id) => nameOf.get(id) ?? id);
        const title = s.name ? `${s.label} (${s.name})` : s.label;
        return (
          <p key={`${s.field}:${s.value}`} className="conn-suggestion" data-testid="conn-cluster-suggestion">
            <Icon name="topology" size={14} />
            <span className="conn-suggestion-text">
              <bdi>{names.join(", ")}</bdi> reported the same{" "}
              {s.name ? <>{s.label} (<bdi>{s.name}</bdi>)</> : s.label}, but are not in one topology together.
            </span>
            {onCreate && (
              <button type="button" className="button small" data-action="create-topology-from-cluster"
                aria-label={`Create topology from this cluster: ${title}`} disabled={busy} onClick={() => onCreate(s)}>
                Create topology from this cluster
              </button>
            )}
          </p>
        );
      })}
    </div>
  );
}
