// List view sections for the Connections area (Home > Connections):
// Server connections and SSH connections. Presentational only: data and
// callbacks come through ConnViewProps (connectionsModel.ts); styles live in
// connections-sections.css (already imported from styles.ts).
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode, type RefObject } from "react";
import { TypeDot } from "./Connections";
import { DataTable, Pill, StatusPill, ToolbarButton, type Column, type SortState, type Tone } from "./kit";
import {
  type ConnDatabase,
  type ConnFilterState,
  type ConnRef,
  type ConnServer,
  type ConnSsh,
  type ConnViewProps,
  type LinkState,
} from "./connectionsModel";
import { galeraDiffers, membersOf, sshMemberLabel, topologyCluster } from "./connectionsIdentity";
import type { SshAuth } from "./filesApi";

type WidthBand = "wide" | "medium" | "narrow" | "compact" | "tiny";

function widthBandFor(width: number): WidthBand {
  if (width >= 980) return "wide";
  if (width >= 860) return "medium";
  if (width >= 740) return "narrow";
  if (width >= 520) return "compact";
  return "tiny";
}

/** Measure the section's width and map it to coarse breakpoints so resizing
 * only re-renders when a column visibility threshold is crossed. */
function useSectionWidthBand(ref: RefObject<HTMLElement>): WidthBand {
  const [band, setBand] = useState<WidthBand>(() =>
    widthBandFor(typeof window !== "undefined" ? window.innerWidth : 1440),
  );
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const next = el.clientWidth;
      if (next > 0) setBand(widthBandFor(next));
    };
    measure();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", measure);
      return () => window.removeEventListener("resize", measure);
    }
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [ref]);
  return band;
}

const LINK_STATE_META: Record<LinkState, { label: string; tone: Tone; title?: string }> = {
  linked: { label: "Linked", tone: "ok" },
  stale: {
    label: "Address changed",
    tone: "watch",
    title: "The database connection's address changed after this link was saved; link it again.",
  },
  missing: {
    label: "SSH connection deleted",
    tone: "watch",
    title: "The SSH connection was deleted.",
  },
};

function serverStateMeta(server: ConnServer): { label: string; tone: Tone; title?: string } {
  if (server.state === "stale" && server.source === "galera") {
    return {
      label: "Needs review",
      tone: "watch",
      title: "The Galera node SSH settings belong to an earlier address or topology.",
    };
  }
  if (server.state === "linked" && galeraDiffers(server)) {
    return {
      label: "Node access differs",
      tone: "watch",
      title: "Galera node SSH settings differ from Remote management.",
    };
  }
  return LINK_STATE_META[server.state];
}

const SSH_AUTH_LABEL: Record<SshAuth, string> = {
  agent: "SSH agent",
  key: "Key file",
  password: "Password",
};

function compareOptionalText(a: string, b: string, dir: "asc" | "desc"): number {
  const aEmpty = !a;
  const bEmpty = !b;
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return 1;
  if (bEmpty) return -1;
  return a.localeCompare(b) * (dir === "asc" ? 1 : -1);
}

function clickedRowKey(e: MouseEvent<HTMLDivElement>): string | null {
  const el = e.target as HTMLElement;
  const row = el.closest<HTMLElement>("tbody [data-row-key]");
  if (!row || el.closest("button, label, input, select, a, [role=menu]")) return null;
  return row.dataset.rowKey || null;
}

function handleTableWrapperKeyDown(e: KeyboardEvent<HTMLDivElement>, ref: RefObject<HTMLDivElement>) {
  if ((e.target as HTMLElement).closest('input:not([type="checkbox"]), select, textarea, button, [role=menu], [role=dialog]')) {
    return;
  }
  if (e.target === e.currentTarget && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
    e.preventDefault();
    ref.current?.querySelector<HTMLElement>("tbody [data-row-key]")?.focus();
  }
}

type ServerRow = {
  server: ConnServer;
  ref: ConnRef;
  db: ConnDatabase | undefined;
  dbName: string;
  dbTarget: string;
  sshName: string;
  sshTarget: string;
  sshMissing: boolean;
  unit: string;
  topology: string;
  stateMeta: { label: string; tone: Tone; title?: string };
  fromGalera: boolean;
  isActive: boolean;
};

const SERVER_DETAIL_COLUMNS: Record<WidthBand, string[]> = {
  wide: [],
  medium: ["topology"],
  narrow: ["topology", "ssh"],
  compact: ["topology", "ssh", "database"],
  tiny: ["topology", "ssh", "database"],
};

function filteredEmptyNote(filter: ConnFilterState, hasTopology: boolean): ReactNode {
  if (filter.query.trim()) {
    return (
      <>
        No matches.{" "}
        <button type="button" className="text-button" onClick={filter.onClearSearch}>
          Clear search
        </button>
      </>
    );
  }
  return hasTopology ? "Nothing in this topology matches." : "None outside topologies.";
}

export function ServerConnectionsSection({
  databases,
  ssh,
  servers,
  topologies,
  totals,
  filter,
  selected,
  activeProfileId,
  onSelect,
  onOpen,
  onAdd,
  busy = false,
  lookup,
}: ConnViewProps) {
  const sectionRef = useRef<HTMLElement>(null);
  const tableRef = useRef<HTMLDivElement>(null);
  const band = useSectionWidthBand(sectionRef);
  const detailColumns = SERVER_DETAIL_COLUMNS[band];
  const compact = detailColumns.length > 0;
  const [sort, setSort] = useState<SortState>({ key: "server", dir: "asc" });

  const rows = useMemo<ServerRow[]>(() => {
    const dbById = lookup?.databases ?? new Map<string, ConnDatabase>(databases.map((db) => [db.id, db]));
    const sshById = lookup?.ssh ?? new Map<string, ConnSsh>(ssh.map((conn) => [conn.id, conn]));

    return servers.map((server) => {
      const db = dbById.get(server.profile_id);
      const sshConn = sshById.get(server.ssh_connection_id);
      const sshMissing = !sshConn;
      const dbName = db?.name || db?.target || server.profile_id;
      const sshName = sshConn
        ? sshConn.name || sshConn.target || server.ssh_connection_id
        : server.state === "missing"
          ? "deleted SSH connection"
          : server.ssh_connection_id;
      return {
        server,
        ref: { kind: "server", profile_id: server.profile_id },
        db,
        dbName,
        dbTarget: db?.target || "",
        sshName,
        sshTarget: sshConn?.target || "",
        sshMissing,
        unit: server.unit || "",
        topology: db?.topology || "",
        stateMeta: serverStateMeta(server),
        fromGalera: server.source === "galera",
        isActive: activeProfileId !== null && server.profile_id === activeProfileId,
      };
    });
  }, [databases, ssh, servers, activeProfileId, lookup]);

  const sortedRows = useMemo(() => {
    const sign = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      let cmp = 0;
      switch (sort.key) {
        case "server":
          cmp = a.dbName.localeCompare(b.dbName) * sign;
          break;
        case "database":
          cmp = compareOptionalText(a.dbTarget, b.dbTarget, sort.dir);
          break;
        case "ssh":
          cmp = compareOptionalText(a.sshTarget, b.sshTarget, sort.dir);
          break;
        case "service":
          cmp = compareOptionalText(a.unit, b.unit, sort.dir);
          break;
        case "topology":
          cmp = compareOptionalText(a.topology, b.topology, sort.dir);
          break;
        case "state":
          cmp = a.stateMeta.label.localeCompare(b.stateMeta.label) * sign;
          break;
      }
      return (
        cmp ||
        a.dbName.localeCompare(b.dbName) ||
        a.sshName.localeCompare(b.sshName) ||
        a.server.profile_id.localeCompare(b.server.profile_id)
      );
    });
  }, [rows, sort]);

  const columns = useMemo<Column<ServerRow>[]>(
    () => [
      {
        key: "server",
        label: "Server connection",
        primary: true,
        flex: true,
        minWidth: 160,
        sort: (row) => row.dbName,
        render: (row) => {
          const fullName = `${row.dbName} with ${row.sshName}`;
          return (
            <span className="cell-name">
              {row.db && <TypeDot type={row.db.type || "production"} readOnly={row.db.read_only} />}
              <span className="conn-server-pair cell-truncate" title={fullName}>
                <strong className="conn-server-db">
                  <bdi>{row.dbName}</bdi>
                </strong>
                <span className="conn-server-with"> with </span>
                <span className={`conn-server-ssh${row.sshMissing ? " cell-empty" : ""}`}>
                  <bdi>{row.sshName}</bdi>
                </span>
              </span>
              {row.fromGalera && (
                <Pill tone="neutral" title="From the Galera node SSH settings in Topology's Cluster tab">
                  Galera node SSH
                </Pill>
              )}
              {row.isActive && <Pill tone="info">In use</Pill>}
            </span>
          );
        },
      },
      {
        key: "database",
        label: "Database",
        // Room for user@ipv4:port; State gives its spare width to the address columns.
        width: 172,
        minWidth: 110,
        sort: (row) => row.dbTarget,
        render: (row) =>
          row.dbTarget ? (
            <span className="cell-truncate" title={row.dbTarget}>
              <bdi>{row.dbTarget}</bdi>
            </span>
          ) : (
            <span className="cell-empty">Not set</span>
          ),
      },
      {
        key: "ssh",
        label: "SSH login",
        width: 156,
        minWidth: 110,
        sort: (row) => row.sshTarget,
        render: (row) =>
          row.sshTarget ? (
            <span className="cell-truncate" title={row.sshTarget}>
              <bdi>{row.sshTarget}</bdi>
            </span>
          ) : (
            <span className="cell-empty" title={row.sshMissing ? "SSH connection deleted" : undefined}>
              {row.sshMissing ? "Deleted" : "Not set"}
            </span>
          ),
      },
      {
        key: "service",
        label: "Service",
        width: 136,
        minWidth: 84,
        sort: (row) => row.unit,
        render: (row) =>
          row.unit ? (
            <code className="cell-truncate conn-unit" title={row.unit}>
              <bdi>{row.unit}</bdi>
            </code>
          ) : (
            <span className="cell-empty">Not set</span>
          ),
      },
      {
        key: "topology",
        label: "Topology",
        width: 112,
        minWidth: 84,
        sort: (row) => row.topology,
        render: (row) =>
          row.topology ? (
            <span className="connection-group-tag conn-topology-tag" title={`Topology ${row.topology}`}>
              <bdi>{row.topology}</bdi>
            </span>
          ) : (
            <span className="cell-empty">None</span>
          ),
      },
      {
        key: "state",
        label: "State",
        // No declared width: the widest state pill in the rows sets it (pills never truncate).
        minWidth: 96,
        sort: (row) => row.stateMeta.label,
        render: (row) => (
          <StatusPill tone={row.stateMeta.tone} label={row.stateMeta.label} title={row.stateMeta.title} />
        ),
      },
    ],
    [],
  );

  const selectedKey = selected && selected.kind === "server" ? selected.profile_id : "";
  const selectedElsewhere = selected !== null && selected.kind !== "server";
  const [cursor, setCursor] = useState(selectedKey);
  useEffect(() => {
    if (selectedKey) setCursor(selectedKey);
    else if (selectedElsewhere) setCursor("");
  }, [selectedKey, selectedElsewhere]);

  const totalServers = totals?.servers ?? rows.length;
  const isFiltered = rows.length < totalServers;
  const isFilteredEmpty =
    rows.length === 0 && (totals?.saved?.servers ?? totalServers) > 0 && Boolean(filter && (filter.scoped || filter.query.trim()));

  return (
    <section
      ref={sectionRef}
      className="connections-section connections-servers-section"
      aria-label="Server connections"
      data-testid="home-server-connections"
    >
      <div className="connections-section-head">
        <h3 className="group-connections-title connections-section-title">Server connections</h3>
        <span
          className="connections-section-count"
          aria-label={isFiltered ? `${rows.length} of ${totalServers} server connections` : undefined}
        >
          {isFiltered ? `${rows.length} of ${totalServers}` : `${rows.length} ${rows.length === 1 ? "connection" : "connections"}`}
        </span>
        {rows.length > 0 && (
          <ToolbarButton
            icon="plus"
            className="connections-section-add"
            disabled={busy}
            onClick={() => onAdd("server")}
          >
            Link SSH connection…
          </ToolbarButton>
        )}
      </div>

      {rows.length === 0 ? (
        <div className="connections-section-empty">
          <p className="hint">
            {isFilteredEmpty && filter
              ? filteredEmptyNote(filter, topologies.length > 0)
              : "No server connections yet. Link an SSH connection to a database connection to manage its service."}
          </p>
          <ToolbarButton
            icon="plus"
            className="connections-section-add"
            disabled={busy}
            onClick={() => onAdd("server")}
          >
            Link SSH connection…
          </ToolbarButton>
        </div>
      ) : (
        <div
          ref={tableRef}
          className="connections-section-table"
          tabIndex={-1}
          aria-label="Server connections table"
          data-compact={compact || undefined}
          onClick={(e) => {
            const key = clickedRowKey(e);
            if (!key) return;
            setCursor(key);
            onSelect({ kind: "server", profile_id: key });
          }}
          onKeyDown={(e) => handleTableWrapperKeyDown(e, tableRef)}
        >
          <DataTable
            label="Server connections"
            columns={columns}
            rows={sortedRows}
            rowKey={(row) => row.server.profile_id}
            sort={sort}
            onSortChange={setSort}
            selection={{
              key: cursor || "\0",
              select: (key, open) => {
                setCursor(key);
                if (open) onSelect({ kind: "server", profile_id: key });
              },
            }}
            selectionHighlight="active"
            onActivate={(row) => onOpen(row.ref)}
            rowClass={(row) => `connection-row${row.isActive ? " is-active" : ""}`}
            rowAttrs={(row) => ({
              "aria-label": `${row.dbName} with ${row.sshName}, ${row.stateMeta.label}${row.fromGalera ? ", from Galera node SSH settings" : ""}${row.unit ? `, service ${row.unit}` : ""}${row.topology ? `, topology ${row.topology}` : ""}${row.isActive ? ", in use" : ""}`,
            })}
            compact={compact}
            detailColumns={detailColumns}
          />
        </div>
      )}
    </section>
  );
}

type SshRow = {
  ssh: ConnSsh;
  ref: ConnRef;
  name: string;
  target: string;
  authLabel: string;
  hostLabel: string | null;
  topology: string;
  usedByNames: string[];
  usedByText: string;
};

const SSH_DETAIL_COLUMNS: Record<WidthBand, string[]> = {
  wide: [],
  medium: [],
  narrow: ["topology"],
  compact: ["topology", "auth"],
  tiny: ["topology", "auth", "used-by"],
};

export function SshConnectionsSection({
  databases,
  ssh,
  servers,
  topologies,
  totals,
  filter,
  selected,
  onSelect,
  onOpen,
  onAdd,
  busy = false,
  lookup,
}: ConnViewProps) {
  const sectionRef = useRef<HTMLElement>(null);
  const tableRef = useRef<HTMLDivElement>(null);
  const band = useSectionWidthBand(sectionRef);
  const detailColumns = SSH_DETAIL_COLUMNS[band];
  const compact = detailColumns.length > 0;
  const [sort, setSort] = useState<SortState>({ key: "name", dir: "asc" });

  const rows = useMemo<SshRow[]>(() => {
    const dbById = lookup?.databases ?? new Map<string, ConnDatabase>(databases.map((db) => [db.id, db]));
    const topoByName = lookup?.topologies ?? new Map(topologies.map((t) => [t.name, t]));
    const allDatabases = [...dbById.values()];

    const usedByMap = new Map<string, string[]>();
    for (const server of servers) {
      const db = dbById.get(server.profile_id);
      const dbName = db?.name || db?.target || server.profile_id;
      const list = usedByMap.get(server.ssh_connection_id);
      if (list) list.push(dbName);
      else usedByMap.set(server.ssh_connection_id, [dbName]);
    }
    for (const list of usedByMap.values()) {
      list.sort((a, b) => a.localeCompare(b));
    }

    return ssh.map((conn) => {
      const usedByNames = usedByMap.get(conn.id) || [];
      const topo = conn.topology ? topoByName.get(conn.topology) : undefined;
      const topoMembers = topo ? membersOf(topo, allDatabases) : [];
      const cluster = topo ? topologyCluster(topoMembers) : null;
      const hostLabel = sshMemberLabel(conn, cluster?.kind ?? null, topoMembers);
      return {
        ssh: conn,
        ref: { kind: "ssh", id: conn.id },
        name: conn.name || conn.target || conn.id,
        target: conn.target || "",
        authLabel: SSH_AUTH_LABEL[conn.auth],
        hostLabel,
        topology: conn.topology || "",
        usedByNames,
        usedByText: usedByNames.join(", "),
      };
    });
  }, [databases, ssh, servers, topologies, lookup]);

  const sortedRows = useMemo(() => {
    const sign = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      let cmp = 0;
      switch (sort.key) {
        case "name":
          cmp = a.name.localeCompare(b.name) * sign;
          break;
        case "login":
          cmp = compareOptionalText(a.target, b.target, sort.dir);
          break;
        case "auth":
          cmp = a.authLabel.localeCompare(b.authLabel) * sign;
          break;
        case "topology":
          cmp = compareOptionalText(a.topology, b.topology, sort.dir);
          break;
        case "used-by":
          cmp = compareOptionalText(a.usedByText, b.usedByText, sort.dir);
          break;
      }
      return cmp || a.name.localeCompare(b.name) || a.ssh.id.localeCompare(b.ssh.id);
    });
  }, [rows, sort]);

  const columns = useMemo<Column<SshRow>[]>(
    () => [
      {
        key: "name",
        label: "Name",
        primary: true,
        flex: true,
        minWidth: 140,
        sort: (row) => row.name,
        render: (row) => (
          <span className="cell-name">
            <strong className="cell-truncate" title={row.name}>
              <bdi>{row.name}</bdi>
            </strong>
            {row.hostLabel && <Pill tone={row.hostLabel === "Router host" ? "info" : "neutral"}>{row.hostLabel}</Pill>}
          </span>
        ),
      },
      {
        key: "login",
        label: "Login",
        width: 170,
        minWidth: 120,
        sort: (row) => row.target,
        render: (row) =>
          row.target ? (
            <span className="cell-truncate" title={row.target}>
              <bdi>{row.target}</bdi>
            </span>
          ) : (
            <span className="cell-empty">Not set</span>
          ),
      },
      {
        key: "auth",
        label: "Authentication",
        width: 118,
        minWidth: 96,
        sort: (row) => row.authLabel,
        render: (row) => (
          <span className="cell-truncate" title={row.authLabel}>
            {row.authLabel}
          </span>
        ),
      },
      {
        key: "topology",
        label: "Topology",
        width: 112,
        minWidth: 84,
        sort: (row) => row.topology,
        render: (row) =>
          row.topology ? (
            <span className="connection-group-tag conn-topology-tag" title={`Topology ${row.topology}`}>
              <bdi>{row.topology}</bdi>
            </span>
          ) : (
            <span className="cell-empty">None</span>
          ),
      },
      {
        key: "used-by",
        label: "Used by",
        width: 170,
        minWidth: 100,
        sort: (row) => row.usedByText,
        render: (row) =>
          row.usedByNames.length > 0 ? (
            <span className="cell-truncate" title={row.usedByText}>
              {row.usedByNames.map((name, idx) => (
                <span key={`${name}-${idx}`}>
                  {idx > 0 ? ", " : ""}
                  <bdi>{name}</bdi>
                </span>
              ))}
            </span>
          ) : (
            <span className="cell-empty">None</span>
          ),
      },
    ],
    [],
  );

  const selectedKey = selected && selected.kind === "ssh" ? selected.id : "";
  const selectedElsewhere = selected !== null && selected.kind !== "ssh";
  const [cursor, setCursor] = useState(selectedKey);
  useEffect(() => {
    if (selectedKey) setCursor(selectedKey);
    else if (selectedElsewhere) setCursor("");
  }, [selectedKey, selectedElsewhere]);

  const totalSsh = totals?.ssh ?? rows.length;
  const isFiltered = rows.length < totalSsh;
  const isFilteredEmpty =
    rows.length === 0 && (totals?.saved?.ssh ?? totalSsh) > 0 && Boolean(filter && (filter.scoped || filter.query.trim()));

  return (
    <section
      ref={sectionRef}
      className="connections-section connections-ssh-section"
      aria-label="SSH connections"
      data-testid="home-ssh-connections"
    >
      <div className="connections-section-head">
        <h3 className="group-connections-title connections-section-title">SSH connections</h3>
        <span
          className="connections-section-count"
          aria-label={isFiltered ? `${rows.length} of ${totalSsh} SSH connections` : undefined}
        >
          {isFiltered ? `${rows.length} of ${totalSsh}` : `${rows.length} ${rows.length === 1 ? "connection" : "connections"}`}
        </span>
        {rows.length > 0 && (
          <ToolbarButton
            icon="plus"
            className="connections-section-add"
            disabled={busy}
            onClick={() => onAdd("ssh")}
          >
            Add SSH connection…
          </ToolbarButton>
        )}
      </div>

      {rows.length === 0 ? (
        <div className="connections-section-empty">
          <p className="hint">
            {isFilteredEmpty && filter
              ? filteredEmptyNote(filter, topologies.length > 0)
              : "No SSH connections yet. Add one to transfer files or to manage a database server's service."}
          </p>
          <ToolbarButton
            icon="plus"
            className="connections-section-add"
            disabled={busy}
            onClick={() => onAdd("ssh")}
          >
            Add SSH connection…
          </ToolbarButton>
        </div>
      ) : (
        <div
          ref={tableRef}
          className="connections-section-table"
          tabIndex={-1}
          aria-label="SSH connections table"
          data-compact={compact || undefined}
          onClick={(e) => {
            const key = clickedRowKey(e);
            if (!key) return;
            setCursor(key);
            onSelect({ kind: "ssh", id: key });
          }}
          onKeyDown={(e) => handleTableWrapperKeyDown(e, tableRef)}
        >
          <DataTable
            label="SSH connections"
            columns={columns}
            rows={sortedRows}
            rowKey={(row) => row.ssh.id}
            sort={sort}
            onSortChange={setSort}
            selection={{
              key: cursor || "\0",
              select: (key, open) => {
                setCursor(key);
                if (open) onSelect({ kind: "ssh", id: key });
              },
            }}
            selectionHighlight="active"
            onActivate={(row) => onOpen(row.ref)}
            rowClass={() => "connection-row"}
            rowAttrs={(row) => ({
              "aria-label": `${row.name}${row.hostLabel ? `, ${row.hostLabel}` : ""}, ${row.authLabel}${row.target ? `, ${row.target}` : ""}${row.topology ? `, topology ${row.topology}` : ""}${row.usedByText ? `, used by ${row.usedByText}` : ""}`,
            })}
            compact={compact}
            detailColumns={detailColumns}
          />
        </div>
      )}
    </section>
  );
}
