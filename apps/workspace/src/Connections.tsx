// Saved connections (the API calls them profiles) and the active connection
// that the Query editor and Server use. The UI says "connection"; requests
// keep the `profiles/*` endpoints and `profile_id`.
import { namedProductLabel } from "./serverIdentity";
import { lazy, Suspense, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, clientMissingCode, profileGroups, type Connection, type ConnectionType, type DuckDBFacet, type GroupSaveResult, type Profile, type SecretStore } from "./api";
import type { ConnectionsHost, ListFilter } from "./ConnectionsHub";
import type { ClusterSuggestion } from "./connectionsIdentity";
import type { ConnRef } from "./connectionsModel";
import type { ConnView } from "./connectionsFilter";
import { ClientMissingNotice } from "./ClientMissing";
import { Icon } from "./components";
import { groupConnectionLabel } from "./binding";

const GroupEditorSheet = lazy(() => import("./GroupEditorSheet").then(module => ({ default: module.GroupEditorSheet })));
// Readiness (the per-server facts strip and its checks) is most of its own
// module; the strip rides with the first screen the way the editor chunk
// does (preload beside the first render), and Check/test runs import it on
// demand. lazyComponent keeps a mounted strip from remounting when the chunk
// lands (lazy.tsx).
const ReadinessFacts = lazyComponent(() => import("./readiness").then((m) => m.ReadinessFacts));
void ReadinessFacts.preload().catch(() => {});
import { connectionKey, connectionLabel, hostHasSpace, sshKey, trimPasted, trimPastedEnd } from "./binding";
import { ActionButton, ActionStatus, Checkbox, ConfirmSheet, DataTable, InspectorContext, Popover, closePopovers,
  Segmented, Select, ViewLayout, useFocusScope, type Column, type InspectorContent } from "./kit";
import { usePrivileges } from "./privileges";
import { lazyComponent } from "./lazy";
import { defaultConnection, relativeTime, type SessionConnection } from "./session";

// The Grid, Stack and List views of the four kinds of connection (and their
// reads, selection and sheets) load beside the first render, like the
// readiness strip.
const loadHub = () => import("./ConnectionsHub");
const ConnectionsHub = lazy(loadHub);
void loadHub().catch(() => {});
const VIEW_KEY = "myflames.connections.view";
const ImportConnections = lazy(() => import("./ImportConnections").then(module => ({ default: module.ImportConnections })));
// The form's fields below the first ones and its SSH and Remote management
// sections live in their own chunk, loaded beside the first render. The form
// body mounts once it is here, so every field is present together (no field
// appears a tick after the form opens).
type FormSections = typeof import("./ConnectionFormSections");
let formSections: FormSections | null = null;
// A failed chunk read is cached for the window, so each retry reads a
// cache-busted copy of the same module (as the Import and Update dialogs do).
const retryFormSections: (() => Promise<FormSections>)[] = (() => {
  try {
    return [
      import.meta.glob("./ConnectionFormSections.tsx", { query: "?open-retry" }),
      import.meta.glob("./ConnectionFormSections.tsx", { query: "?open-retry=2" }),
      import.meta.glob("./ConnectionFormSections.tsx", { query: "?open-retry=3" }),
    ].map((variant) => Object.values(variant)[0] as () => Promise<FormSections>);
  } catch {
    return []; // a bundler without import.meta.glob (the static render test): retry with the plain import
  }
})();
let formFailures = 0;
const loadFormSections = (): Promise<FormSections> =>
  (formFailures === 0 || retryFormSections.length === 0 ? import("./ConnectionFormSections") : retryFormSections[Math.min(formFailures, retryFormSections.length) - 1]())
    .then((m) => (formSections = m), (error) => { formFailures += 1; throw error; });
void loadFormSections().catch(() => {});

/** connection/test: the version, the product named in @@version_comment, and the bounded database list. */
type ConnectionTestResult = {
  version: string;
  engine?: string;
  flavor?: string;
  product?: string;
  server_base?: string | null;
  /** Present for MariaDB and AliSQL: whether DuckDB runs on the server. */
  duckdb?: DuckDBFacet;
  schemas?: string[];
  databases?: string[];
  databases_truncated?: boolean;
  databases_error?: string;
  /** "Through SSH host bastion" for a test that went through an SSH tunnel. */
  through_ssh?: string;
};
const SYSTEM_DATABASES = ["mysql", "sys", "performance_schema", "information_schema", "villagesql"];
export function isSystemDatabase(name: string, flavor?: string) {
  const database = name.trim().toLowerCase();
  return SYSTEM_DATABASES.includes(database) && (database !== "villagesql" || flavor === "villagesql");
}
/** "8.4.11", "11.8.9-MariaDB-log" (they name themselves), "Percona Server 8.4.11-11". */
function testedServer(r: ConnectionTestResult) {
  return namedProductLabel(r.version, r.server_base, r.product)
    || (r.flavor === "percona" && r.product ? `${r.product} ${r.version}` : r.version);
}
/** "DuckDB 2.0.1" (or "DuckDB") when the server runs DuckDB, else null. */
function duckdbChipText(r: ConnectionTestResult) {
  return r.duckdb?.enabled === true ? (r.duckdb.duckdb_version ? `DuckDB ${r.duckdb.duckdb_version}` : "DuckDB") : null;
}
/** "Connected · 8.4.11", with " · Through SSH host bastion" through SSH. */
function testedText(r: ConnectionTestResult) {
  return `Connected · ${testedServer(r)}${r.through_ssh ? ` · ${r.through_ssh}` : ""}`;
}

/** The connection the Query editor and Server send requests to. The password
 * is typed for this page only and is never part of the saved session. */
export type ActiveConnection = {
  /** Saved connection id, or "" for settings that are not saved. */
  id: string;
  fields: SessionConnection;
  password: string;
};

/** Plain-language location of a remembered password ("saved in macOS Keychain"). */
export function storedIn(backend?: string, label?: string) {
  return backend === "vault"
    ? "encrypted on this computer"
    : `saved in ${label || "the system credential store"}`;
}
/** "Password saved in macOS Keychain" or "No saved password". */
export function passwordStatus(p?: Profile) {
  return p?.has_saved_password
    ? `Password ${storedIn(p.secret_backend, p.secret_backend_label)}`
    : "No saved password";
}
/** The non-secret fields of a connection or saved connection, in session
 * order. Spaces pasted around the host or CA path, or after the database,
 * are dropped as the server drops them (live.connection_options). Stored
 * group metadata stays on profiles; Group requests carry group_name. */
export function connectionFields(c: Partial<Connection>): SessionConnection {
  return {
    name: c.name || "",
    host: trimPasted(c.host || ""),
    port: c.port || 3306,
    user: c.user || "",
    database: trimPastedEnd(c.database || ""),
    ssl_mode: c.ssl_mode || "PREFERRED",
    ssl_ca: trimPasted(c.ssl_ca || ""),
    read_only: c.read_only === true,
    ...sshFields(c),
  };
}
/** The form's settings as they are sent: the same trimming as connectionFields.
 * SSH user and port without an SSH host are sent too, so the server says what is missing. */
function tidy(c: Connection): Connection {
  const { ssh_host: _host, ssh_user: _user, ssh_port: _port, group: rawGroup, ...rest } = c;
  const user = trimPasted(c.ssh_user || ""), port = Number(c.ssh_port) || 0;
  const group = typeof rawGroup === "string" ? rawGroup.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 80) : undefined;
  return { ...rest, host: trimPasted(c.host || ""), database: trimPastedEnd(c.database || ""), ssl_ca: trimPasted(c.ssl_ca || ""),
    ...(group !== undefined ? { group } : {}), ...sshFields(c), ...(user ? { ssh_user: user } : {}), ...(port ? { ssh_port: port } : {}) };
}
/**
 * What the user meant by the text in the Host field: a host name or address
 * without the spaces a paste brings along, or the parts of a pasted
 * "host:port", "[IPv6]:port" or mysql:// / mariadb:// URL. Null when there is
 * nothing to change.
 */
export function splitHost(text: string): { host: string; port?: number; user?: string; password?: string; database?: string } | null {
  const value = trimPasted(text);
  const url = /^(mysql|mariadb|mysqlx):\/\//i.test(value) ? (() => { try { return new URL(value); } catch { return null; } })() : null;
  if (url) {
    const decode = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
    const host = url.hostname.replace(/^\[(.*)\]$/, "$1");
    if (!host) return null;
    const database = decode(url.pathname.replace(/^\//, ""));
    return {
      host,
      ...(url.port ? { port: Number(url.port) } : {}),
      ...(url.username ? { user: decode(url.username) } : {}),
      ...(url.password ? { password: decode(url.password) } : {}),
      ...(database ? { database } : {}),
    };
  }
  // One colon only: an IPv6 address has several and keeps them.
  const pair = value.match(/^\[([0-9A-Fa-f:.]+(?:%[\w.-]+)?)\]:(\d{1,5})$/) || value.match(/^([^:\s[\]]+):(\d{1,5})$/);
  if (pair && Number(pair[2]) >= 1 && Number(pair[2]) <= 65535) return { host: pair[1], port: Number(pair[2]) };
  const bracketed = value.match(/^\[([0-9A-Fa-f:.]+(?:%[\w.-]+)?)\]$/);
  if (bracketed) return { host: bracketed[1] };
  return value === text ? null : { host: value };
}
/** "analyst@127.0.0.1:3306", or "analyst@127.0.0.1:3306 via bastion" through SSH. */
export function connectionTarget(c: Pick<Connection, "user" | "host" | "port"> & Partial<Pick<Connection, "ssh_host">>) {
  if (!c.host) return "No connection";
  const via = trimPasted(c.ssh_host || "");
  return `${c.user ? `${c.user}@` : ""}${c.host}:${c.port}${via ? ` via ${via}` : ""}`;
}
/** Default name for a new connection: user@host (plus :port when port is not 3306). */
export function defaultConnectionName(user: string, host: string, port: number): string {
  const split = splitHost(host || "");
  const h = split ? split.host : trimPasted(host || "");
  const u = (split?.user ?? user ?? "").trim();
  const p = split?.port ?? Number(port);
  if (!h) return u;
  const portSuffix = Number.isInteger(p) && p >= 1 && p <= 65535 && p !== 3306 ? `:${p}` : "";
  return `${u ? `${u}@` : ""}${h}${portSuffix}`;
}
// ---- Write safety: Production, Development, Read-only (db-operations) ------

/** The write safety of the connection in use, as the server judges it
 * (dbops.connection_safety): the saved connection's type and read-only flag
 * while the settings in use keep its host, port, user and TLS settings;
 * otherwise Production, read-only when either the saved connection or the
 * settings in use ask for it. An unsaved connection is always Production. The
 * request carries the result, so the server's answer is the same. */
export type Safety = {
  type: ConnectionType;
  read_only: boolean;
  /** A saved connection whose host, port, user and TLS settings are in use. */
  endpointMatches: boolean;
  /** False until the saved connections are loaded (the type is not known yet). */
  known: boolean;
};
/** Host, port, user, TLS and SSH settings, compared like workspace_store.ENDPOINT_FIELDS. */
function endpoint(c: Partial<Connection>) {
  const base = [trimPasted(c.host || "") || "127.0.0.1", Number(c.port) || 3306, c.user || "", c.ssl_mode || "", trimPasted(c.ssl_ca || "")];
  const ssh = sshKey(c);
  return JSON.stringify(ssh ? [...base, ssh] : base);
}
export function sameEndpoint(a: Partial<Connection>, b: Partial<Connection>) {
  return endpoint(a) === endpoint(b);
}
export function connectionSafety(active: ActiveConnection, profiles: Profile[] | null): Safety {
  const asked = active.fields.read_only === true;
  if (!active.id) return { type: "production", read_only: asked, endpointMatches: false, known: true };
  const profile = profiles?.find((p) => p.id === active.id);
  if (!profile) return { type: "production", read_only: asked, endpointMatches: false, known: !!profiles };
  const matches = sameEndpoint(active.fields, profile);
  return {
    type: matches && profile.type === "development" ? "development" : "production",
    // While its endpoint is in use the saved connection decides (so a change
    // made elsewhere shows on the next read of the list); with other
    // settings on screen, their own read-only choice counts too (the server
    // takes either: a request never lowers the protection).
    read_only: profile.read_only === true || (!matches && asked),
    endpointMatches: matches,
    known: true,
  };
}
export const TYPE_LABEL: Record<ConnectionType, string> = { production: "Production", development: "Development" };
export function TypeDot({ type, readOnly }: { type: ConnectionType; readOnly?: boolean }) {
  const label = readOnly ? `${TYPE_LABEL[type]}, read-only` : TYPE_LABEL[type];
  return <span className={`type-dot is-${readOnly ? "read-only" : type}`} role="img" aria-label={label} title={label} />;
}
/** Type and Read-only as two compact pills in a connection row or the Audit
 * log. They never merge into one truncating string: a read-only Development
 * connection keeps its teal pill and the Read-only outline beside it. */
export function SafetyTags({ type, readOnly }: { type: ConnectionType; readOnly: boolean }) {
  return (
    <span className="safety-tags">
      <span className={`type-tag is-${type}`}>{TYPE_LABEL[type]}</span>
      {readOnly && <span className="type-tag is-read-only">Read-only</span>}
    </span>
  );
}
const groupTag = (g?: string) => g ? <span className="connection-group-tag" title={`Topology ${g}`}>{g}</span> : null;
/**
 * The write policy of the connection in use, for write actions (Kill). While
 * it is not known (saved connections not loaded, or the list failed),
 * `blocked` says why and write actions stay off. `check` reads the saved
 * connections again right before a write is sent and returns the request
 * connection with the type and read-only flag as they are now, so a sheet
 * confirmed under another policy (changed in another tab or the CLI) sends
 * nothing: its connection key no longer matches.
 */
export type WritePolicy = { blocked: string; check: (connection?: Connection) => Promise<Connection> };
export const WritePolicyContext = createContext<WritePolicy | null>(null);
export function useWritePolicy() {
  return useContext(WritePolicyContext);
}

/** Shared saved-profile connection builder and remote_access.revision cache for
 * lazy Connections children (ConnectionsInspector, RemoteSettings) without
 * pulling remoteApi into the entry chunk. */
export type ConnectionsRemoteContextValue = {
  buildConnection(profileId: string, groupName?: string): Connection | null;
  revisions: Record<string, number>;
  recordRevision(profileId: string, revision: number | null | undefined): void;
  setRevision(profileId: string, revision: number | null | undefined): void;
  clearRevision(profileId: string): void;
  reloadHub(): void;
};
export const ConnectionsRemoteContext = createContext<ConnectionsRemoteContextValue | null>(null);
export function useConnectionsRemote() {
  return useContext(ConnectionsRemoteContext);
}
/** The write safety of the connection in use, first in the window footer of
 * the places that send to it (Query editor, Server, Workload, Replication,
 * Tuning): Production asks before every change, Read-only refuses them,
 * Development asks only before risky ones. While the policy is not known it
 * assumes Production and says why (`unknown`: "loading" or the error text),
 * with Retry after a failure. A dot plus words, never color alone; the full
 * sentence is its accessible name and tooltip. */
export function SafetyStatus({
  safety,
  name,
  unknown,
  onRetry,
}: {
  safety: Safety;
  name: string;
  unknown?: string;
  onRetry?: () => void;
}) {
  const loading = unknown === "loading";
  const [state, word, detail, sentence] = !safety.known
    ? [
        "unknown",
        "Production assumed",
        loading ? "reading settings" : "settings not loaded",
        loading
          ? `Production assumed: reading the settings of ${name}; changes stay off until they load`
          : `Production assumed: could not read the settings of ${name}${unknown ? ` (${unknown})` : ""}; changes stay off until they load`,
      ]
    : safety.read_only
      ? ["read-only", "Read-only", "changes refused", `Read-only: myflames refuses every change on ${name}`]
      : safety.type === "production"
        ? ["production", "Production", "changes ask first", `Production: every change on ${name} asks first`]
        : ["development", "Development", "risky changes ask first", `Development: changes on ${name} ask first only when risky`];
  return (
    <span className={`safety-status is-${state}`} data-status="safety" data-safety={state} title={sentence}>
      <span className="safety-status-dot" aria-hidden="true" />
      <span className="safety-status-text" role="note" aria-label={sentence}>
        <strong>{word}</strong>{" "}
        <span className="safety-status-detail" aria-hidden="true">· {detail}</span>
      </span>
      {!safety.known && !loading && onRetry && (
        <button type="button" className="safety-retry" onClick={onRetry} aria-label={`Retry reading the settings of ${name}`}>
          Retry
        </button>
      )}
    </span>
  );
}

/** A thin decorative strip along the top edge of the window on places that send
 * to the connection in use. Hidden from assistive technology; the type word
 * stays in the window footer. */
export function ConnectionTypeStrip({ safety }: { safety: Safety }) {
  const state = !safety.known ? "production" : safety.read_only ? "read-only" : safety.type;
  return <div className={`connection-type-strip is-${state}`} data-connection-strip={state} aria-hidden="true" />;
}

/** The band at the top of every write review sheet: names the connection's
 * type in words and shows the reviewed connection target, colored with the
 * same token as the top-edge strip. The target is connectionLabel's, so a
 * connection through SSH reads "Prod (app@127.0.0.1:3306 via bastion)": the
 * database host alone would name another server. */
export function ConnectionTypeBand({
  connection,
  label,
  type,
  readOnly,
}: {
  connection?: {
    name?: string | null;
    host?: string | null;
    port?: number | null;
    user?: string | null;
    ssl_mode?: string | null;
    ssh_host?: string | null;
    type?: ConnectionType | string | null;
    read_only?: boolean | null;
  } | null;
  label?: string;
  type?: string;
  readOnly?: boolean;
}) {
  const rawType = type || connection?.type;
  const resolvedType: ConnectionType = rawType === "development" ? "development" : "production";
  const isReadOnly = readOnly ?? connection?.read_only === true;
  const state = isReadOnly ? "read-only" : resolvedType;
  const typeWord = isReadOnly ? `Read-only (${TYPE_LABEL[resolvedType]})` : TYPE_LABEL[resolvedType];
  const full = connection?.host
    ? {
        name: connection.name || undefined,
        host: connection.host,
        port: connection.port || 3306,
        user: connection.user || "",
        ssl_mode: connection.ssl_mode || "",
        ssh_host: connection.ssh_host || "",
      }
    : null;
  const targetText = full
    ? full.name
      ? connectionLabel(full)
      : label || connectionLabel(full)
    : label || "No connection";
  return (
    <div className={`connection-type-band is-${state}`} data-connection-type={state}>
      <span className="connection-type-band-dot" aria-hidden="true" />
      <strong>{typeWord}</strong>
      <span className="connection-type-band-sep" aria-hidden="true">·</span>
      <span className="connection-type-band-target" title={targetText}>{targetText}</span>
    </div>
  );
}

/** What a request sends: the active settings, its typed password, and the
 * saved connection id so the server can fill a remembered password, with the
 * type and read-only flag it is judged by (binding.ts connectionKey). */
export function requestConnection(active: ActiveConnection, safety?: Safety): Connection {
  // Empty host alone is not enough: the backend defaults it to localhost.
  // An invalid port keeps a cleared picker from opening a new local session.
  const c: Connection = { ...active.fields, port: active.fields.host ? active.fields.port : 0, password: active.password };
  if (safety) {
    c.type = safety.type;
    c.read_only = safety.read_only;
  }
  return active.id ? { ...c, profile_id: active.id } : c;
}

const blank = (): Connection => ({ ...defaultConnection, password: "", type: "production", group: "" });

/** A row's Test result, for the connection identity it tested (binding.ts
 * connectionKey) and the request that produced it. */
type ConnectionRow = { key: string; fields: SessionConnection; profile?: Profile };
// The API has no usage history. Keep only observations from this page lifetime,
// never substitute the profile's modification time for its last use.
const lastUsed = new Map<string, string>();
export function recordConnectionUse(id: string) {
  if (id) lastUsed.set(id, new Date().toISOString());
}

type RowTest = { identity: string; seq: number } & ({ state: "testing" } | { state: "ok" | "failed"; text: string; /** DuckDB chip text for a server that runs DuckDB. */ duckdb?: string; /** The refusal code when the test was refused for a client problem ("client-missing" or "client-auth-plugin"). */ missing?: string });

/**
 * The Connections section of Home: saved connections as rows, and a form to
 * add or edit one. A duplicate name is refused inline; Save connection asks
 * about the typed password; a successful Test connection offers to save it.
 */
export function Connections({
  profiles,
  secretStore,
  refresh,
  active,
  busy,
  onUse,
  onTested,
  onActiveDeleted,
  onGroupSaved,
  onGroupDeleted,
  onOpenGroup,
  onUseGroup,
  onGroupClusterActions,
  activeGroup = null,
  loading = false,
  loadError = "",
  addRequest = 0,
  onAddHandled,
  editRequest = null,
  onEditHandled,
  onOpenFiles,
}: {
  profiles: Profile[];
  secretStore: SecretStore | null;
  refresh: () => Promise<Profile[]>;
  active: ActiveConnection;
  /** A capture is running: saving and testing wait. */
  busy: boolean;
  /** Make these settings the active connection. */
  onUse: (id: string, fields: SessionConnection, password: string) => void;
  /** A click on Test connection (the form or a row), as it is sent. */
  onTested?: (connection: Connection) => void;
  loading?: boolean;
  loadError?: string;
  /** Clear both settings and typed credentials after removing the active row. */
  onActiveDeleted: () => void;
  /** A group edit applies at once; the shell moves an active Group connection. */
  onGroupSaved?: (result: GroupSaveResult, previousName: string) => void | Promise<unknown>;
  /** A deleted group's saved connections stay; the shell drops its Group connection. */
  onGroupDeleted?: (name: string) => void | Promise<unknown>;
  /** Open a connection group as one Group connection (an explicit open). */
  onOpenGroup?: (name: string) => void;
  /** Use a connection group as one Group connection and stay on Home (Use topology). */
  onUseGroup?: (name: string) => void;
  /** Open the Topology place's Cluster actions tab for a group, using the group first when it is not in use. */
  onGroupClusterActions?: (name: string) => void;
  /** The Group connection in use, or null for a plain connection. */
  activeGroup?: { name: string; count: number } | null;
  /** Above zero: New connection… was chosen elsewhere (picker, palette); open
   * the Add connection form, then call onAddHandled so it opens only once. */
  addRequest?: number;
  onAddHandled?: () => void;
  /** Open a saved (or active) connection form at a section (e.g. Remote management). */
  editRequest?: { profileId: string; section: "remote"; n: number } | null;
  onEditHandled?: () => void;
  /** Open the File transfer place to add or trust an SSH connection. */
  onOpenFiles?: () => void;
}) {
  // null: the form is closed. "": a new connection. Otherwise the id being edited.
  const [importingConnections, setImportingConnections] = useState(false);
  const [sectionsLoaded, setSectionsLoaded] = useState(formSections !== null);
  const [sectionsFailed, setSectionsFailed] = useState(false);
  const readSections = () => {
    setSectionsFailed(false);
    void loadFormSections().then(() => setSectionsLoaded(true), () => setSectionsFailed(true));
  };
  useEffect(() => { if (!formSections) readSections(); }, []);
  const [readinessNote, setReadinessNote] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Connection>(blank);
  // Names and flavor belong to the same accepted test of the form's settings.
  const [schemas, setSchemas] = useState<string[]>([]);
  const [schemaFlavor, setSchemaFlavor] = useState("");
  const [schemasError, setSchemasError] = useState("");
  const [showSystemSchemas, setShowSystemSchemas] = useState(false);
  const [typingSchema, setTypingSchema] = useState(false);
  const schemaInputRef = useRef<HTMLInputElement>(null);
  const nameEditedRef = useRef(false);
  const [status, setStatus] = useState("");
  // The DuckDB chip belongs to the status line it was tested with; any other status hides it.
  const [statusChip, setStatusChip] = useState<{ status: string; text: string } | null>(null);
  const [error, setError] = useState("");
  /** The shown error was a refused read for a missing database client. */
  const [errorMissing, setErrorMissing] = useState("");
  const [testing, setTesting] = useState(false);
  const [testSince, setTestSince] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [profileSaveRev, setProfileSaveRev] = useState(0);
  const [remoteOpenSeq, setRemoteOpenSeq] = useState(0);
  const [forgetting, setForgetting] = useState(false);
  // One save at a time (the ref answers before React re-renders).
  const savingRef = useRef(false);
  // Each save's own answer about its password, by connection id: when the
  // list read right after a save failed, the list can hold a stale entry (or
  // lack a just-saved connection), and a retry must not read its stored
  // password as unsaved. A successful list read is newer and clears the
  // entries it covers (in saveProfile and in the profiles effect below).
  const savedPasswordById = useRef<Record<string, boolean>>({});
  // A newer list replaces each kept save answer it covers. A failed read
  // keeps the list's identity (savedConnections.ts), so this effect does not
  // run and the answers stay.
  useEffect(() => {
    for (const p of profiles) delete savedPasswordById.current[p.id];
  }, [profiles]);
  // formGen changes when the form opens or closes; draftGen also when a field
  // changes. A save applies its answer only to the same form, a test only to
  // the same settings.
  const formGen = useRef(0);
  const draftGen = useRef(0);
  const testSeq = useRef(0);
  const statusFromTest = useRef(false);
  const activeRef = useRef(active);
  activeRef.current = active;
  // Changes on every Use here; with the active connection's settings it tells
  // whether a newer choice was made while a save was on its way.
  const useGen = useRef(0);
  const choice = () => JSON.stringify([useGen.current, activeRef.current.id, activeRef.current.fields]);
  const rowSeq = useRef(0);
  // Save connection asks whether to keep the typed password. `target`
  // undefined = the connection being edited (or a new one); "" = new.
  const [savePrompt, setSavePrompt] = useState<null | {
    askPassword: boolean;
    target?: string;
  }>(null);
  const savePromptRef = useRef<HTMLDivElement>(null);
  useFocusScope(savePromptRef, { open: !!savePrompt, onClose: () => setSavePrompt(null) });
  // After a successful connection test with a typed password, offer to save it.
  const [offerSave, setOfferSave] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ConnectionRow[] | null>(null);
  const [deleting, setDeleting] = useState(false);
  // The Delete sheet was closed while the deletion had no reply yet.
  const [deleteLeft, setDeleteLeft] = useState(false);
  const deletingRef = useRef(false);
  const [deletedIds, setDeletedIds] = useState<string[]>([]);
  const [deleteErrors, setDeleteErrors] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState<string[]>([]);
  const [cursor, setCursor] = useState("");
  // The group being edited in the group editor sheet (null: closed).
  const [editingGroup, setEditingGroup] = useState<string | null>(null);
  // Create mode of the same sheet: the saved connections ticked when it opens
  // (null: closed). The unsaved "active" row is never a member.
  const [creatingGroup, setCreatingGroup] = useState<string[] | null>(null);
  // The SSH connections ticked and suggested name in create mode, and "Delete topology…" from an inspector.
  const [creatingSsh, setCreatingSsh] = useState<string[]>([]);
  const [creatingName, setCreatingName] = useState("");
  const [creatingSuggestion, setCreatingSuggestion] = useState<ClusterSuggestion | null>(null);
  const [groupDeleting, setGroupDeleting] = useState(false);
  // Grid (the default), Stack (one topology by role) or List. A stored "map" from earlier versions opens the Grid.
  const [view, setViewState] = useState<ConnView>(() => { try { const v = localStorage.getItem(VIEW_KEY); return v === "list" || v === "stack" ? v : "grid"; } catch { return "grid"; } });
  const setView = (v: ConnView) => { setViewState(v); try { localStorage.setItem(VIEW_KEY, v); } catch { /* not remembered */ } };
  const [hubInspector, setHubInspector] = useState<InspectorContent | null>(null);
  const hubApi = useRef<{ reload(): void; clear(): void; select(ref: ConnRef): void; reveal(ref: ConnRef): void } | null>(null);
  const registerHub = useCallback((api: typeof hubApi.current) => { hubApi.current = api; }, []);
  const [sheet, setSheet] = useState(() => typeof window !== "undefined" && window.innerWidth < 1040);
  const [phone, setPhone] = useState(() => typeof window !== "undefined" && window.innerWidth <= 650);
  const [inspectorWidth, setInspectorWidth] = useState(340);
  const tableRef = useRef<HTMLDivElement>(null);
  const addButtonRef = useRef<HTMLButtonElement>(null);
  // The Database connections area's Add button (the List view's; deleting from the table happens there).
  // List has its own Add connection; Grid and Stack have the empty screen's
  // Add connection or the hub's Add menu, so focus never drops to the page.
  const focusAdd = () => {
    if (addButtonRef.current) { addButtonRef.current.focus(); return; }
    (document.querySelector<HTMLElement>(".conn-empty-actions button:not(:disabled)")
      ?? document.querySelector<HTMLElement>(".connections-add button:not(:disabled)"))?.focus();
  };
  useEffect(() => {
    const media = window.matchMedia("(max-width: 1039px)");
    const change = () => setSheet(media.matches);
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 650px)");
    const change = () => setPhone(media.matches);
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  const [rowTests, setRowTests] = useState<Record<string, RowTest>>({});
  // Development holds only for one host, port, user and TLS settings: the
  // ones a saved Development connection was saved with, or the ones on screen
  // when Development was chosen. Any change to them makes the form show and
  // save Production until Development is chosen again (as the server does).
  const [devFor, setDevFor] = useState<{ key: string; label: string } | null>(null);
  const nameField = useRef<HTMLInputElement>(null);
  // The name field exists once the form's fields have loaded: focus waits for it.
  const focusName = useRef(false);
  const focusNameField = () => {
    if (!focusName.current || !nameField.current) return;
    focusName.current = false;
    nameField.current.focus();
  };
  useEffect(focusNameField, [sectionsLoaded, editingId]);
  const formRef = useRef<HTMLDivElement>(null);

  const profile = editingId ? profiles.find((p) => p.id === editingId) : undefined;
  // A saved connection with a remembered password connects without typing it:
  // the server fills the password for that one request from the secret store.
  const savedPassword = !!profile?.has_saved_password;
  const usingSaved = savedPassword && !draft.password;
  // Requests are built from the connection fields only: the form's group is
  // stored metadata (the user's consent), never sent to a server endpoint.
  const { group: _formGroup, ...formFields } = tidy(draft);
  const formConnection: Connection = editingId
    ? { ...formFields, profile_id: editingId }
    : formFields;
  const hostProblem = hostHasSpace(draft.host || "") ? "A host name or IP address cannot contain spaces." : "";
  const portProblem = Number.isInteger(draft.port) && draft.port >= 1 && draft.port <= 65535 ? "" : "Enter a port from 1 to 65535.";
  const trimmedName = (draft.name || "").trim();
  const duplicateProfile = trimmedName
    ? profiles.find(
        (p) =>
          p.id !== editingId &&
          !deletedIds.includes(p.id) &&
          (p.name || "").trim().toLowerCase() === trimmedName.toLowerCase(),
      )
    : undefined;
  const nameProblem = duplicateProfile
    ? `A saved connection named ${(duplicateProfile.name || "").trim()} already exists.`
    : "";
  const canRemember = !!secretStore?.available;
  const movedFromDevelopment = !!devFor && devFor.key !== endpoint(draft);
  const shownType: ConnectionType = devFor && !movedFromDevelopment ? "development" : "production";
  /** Development for the endpoint of *c* (null: Production). */
  const developmentFor = (c: Partial<Connection>) => ({
    key: endpoint(c),
    label: `${connectionTarget({ user: c.user || "", host: c.host || "", port: c.port || 3306, ssh_host: c.ssh_host })}${c.ssl_mode ? ` (TLS ${c.ssl_mode})` : ""}`,
  });

  function openForm(p?: Profile, fields?: SessionConnection, options?: { skipFocus?: boolean }) {
    statusFromTest.current = false;
    formGen.current++;
    draftGen.current++;
    const source = p || fields;
    nameEditedRef.current = !!source;
    const key = p?.id || (fields === active.fields ? "active" : "");
    setCursor(key);
    setSelected(key ? [key] : []);
    setEditingId(p ? p.id : "");
    setDevFor(p?.type === "development" ? developmentFor(p) : null);
    setDraft(
      source
        ? { ...connectionFields(source), password: fields === active.fields ? active.password : "", type: p?.type === "development" ? "development" : "production", group: p?.group || "" }
        : (() => { const b = blank(); return { ...b, name: defaultConnectionName(b.user || "", b.host || "", b.port || 3306) }; })(),
    );
    setSavePrompt(null);
    setOfferSave(false);
    setSchemas([]);
    setReadinessNote("");
    setSchemasError("");
    setShowSystemSchemas(false);
    setTypingSchema(false);
    setStatus("");
    setError("");
    if (!sheet && !options?.skipFocus) { focusName.current = true; window.setTimeout(focusNameField); }
  }
  function closeForm() {
    formGen.current++;
    draftGen.current++;
    setEditingId(null);
    setSavePrompt(null);
    setOfferSave(false);
    // A link saved or removed in the form shows in the Grid, the Stack and the lists.
    hubApi.current?.reload();
  }
  // New connection… from the picker or the palette.
  useEffect(() => {
    if (!addRequest) return;
    openForm();
    onAddHandled?.();
  }, [addRequest]);
  // Open a connection's form straight at Remote management (from Server > Setup > Service).
  useEffect(() => {
    if (!editRequest) return;
    const p = editRequest.profileId ? profiles.find((item) => item.id === editRequest.profileId) : undefined;
    if (editRequest.profileId && !p && loading) return;
    openForm(p, p ? undefined : active.fields, { skipFocus: true });
    setRemoteOpenSeq((n) => n + 1);
    onEditHandled?.();
  }, [editRequest, profiles, loading]);
  function chooseType(type: ConnectionType) {
    setDevFor(type === "development" ? developmentFor(draft) : null);
  }
  /** Leaving Host: drop pasted spaces and move a pasted port, user, password
   * or database (host:port, [IPv6]:port, a mysql:// URL) to their fields. */
  function tidyHost() {
    const parts = splitHost(draft.host || "");
    if (!parts) return;
    const moved: string[] = [];
    edit("host", parts.host);
    if (parts.port !== undefined && parts.port !== draft.port) { edit("port", parts.port); moved.push("port"); }
    if (parts.user !== undefined) { edit("user", parts.user); moved.push("user"); }
    if (parts.password !== undefined) { edit("password", parts.password); moved.push("password"); }
    if (parts.database !== undefined) { edit("database", parts.database); moved.push("schema"); }
    if (moved.length) {
      statusFromTest.current = false;
      setStatus(`Moved the ${moved.join(", ").replace(/, ([^,]*)$/, " and $1")} from Host to ${moved.length === 1 ? "its field" : "their fields"}.`);
    }
  }
  function edit<K extends keyof Connection>(key: K, value: Connection[K]) {
    setReadinessNote("");
    if (key === "name") nameEditedRef.current = true;
    setDraft((c) => {
      const next = { ...c, [key]: value };
      if (!editingId && !nameEditedRef.current && (key === "host" || key === "user" || key === "port")) {
        next.name = defaultConnectionName(next.user || "", next.host || "", next.port || 3306);
      }
      return next;
    });
    // Type, Read-only and Group do not change what a test connects to.
    if (key === "type" || key === "read_only" || key === "group") return;
    if (key !== "name" && key !== "database") {
      setSchemas([]);
      setSchemasError("");
      setTypingSchema(false);
    }
    draftGen.current++;
    if (editingId) setRowTests(tests => {
      const next = { ...tests };
      delete next[editingId];
      return next;
    });
    // A test result describes the settings that were tested, not these.
    if (statusFromTest.current) {
      statusFromTest.current = false;
      setStatus("");
      setOfferSave(false);
    }
  }

  /** Save the connection. `withPassword` stores the typed password in the
   * secret store. Otherwise a password already saved for that connection is
   * kept, and a connection without one stays without one. */
  async function saveProfile(withPassword: boolean, targetId = editingId || "") {
    // Single flight: a second click while a save runs does nothing, so one
    // Save never creates two connections.
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setError("");
    setSavePrompt(null);
    setOfferSave(false);
    // What is saved, the form it came from, and the connection in use, as
    // they are now; each is checked again after every await.
    const gen = formGen.current;
    const chosen = choice();
    const startedOn = activeRef.current.id;
    const { password, ...rest } = tidy(draft);
    const resolvedName = (rest.name || "").trim() || defaultConnectionName(rest.user || "", rest.host || "", rest.port || 3306);
    // The type is always sent: the one on screen (a moved Development
    // connection shows and saves Production until Development is chosen again).
    const settings = { ...rest, name: resolvedName, type: shownType, read_only: draft.read_only === true, group: rest.group || "" };
    try {
      const target = profiles.find((p) => p.id === targetId);
      const storeTyped = withPassword && !!password;
      // The most recent successful save's own answer wins over the list until
      // a newer list read succeeds: a stale entry (the refresh right after
      // that save failed, so the list still shows the password as unsaved, or
      // lacks a just-saved connection) must not turn a settings-only retry
      // into forgetting the stored password.
      const answered = Object.prototype.hasOwnProperty.call(savedPasswordById.current, targetId);
      const keepExisting = !storeTyped && !!(answered ? savedPasswordById.current[targetId] : target?.has_saved_password);
      const p = await api<Profile>("profiles/save", {
        id: targetId || undefined,
        value: settings,
        password: storeTyped ? password : undefined,
        remember_password: storeTyped || keepExisting,
      });
      savedPasswordById.current[p.id] = !!p.has_saved_password;
      // A saved connection outside the scope or search is revealed, not left hidden.
      hubApi.current?.reveal({ kind: "database", id: p.id });
      // The profile is durable now. Retain its id before another await, so
      // an optional module or list read failure cannot turn a retry into a
      // second create request.
      if (formGen.current === gen) {
        setEditingId(p.id);
        setDevFor(settings.type === "development" ? developmentFor(settings) : null);
        setProfileSaveRev((n) => n + 1);
      }
      // A successful list read supersedes the kept save answers it names,
      // even when its content is unchanged (the list then keeps its identity
      // and the profiles effect above does not run).
      for (const item of await refresh()) delete savedPasswordById.current[item.id];
      try {
        (await import("./readiness")).copyReadiness(formConnection, { ...settings, profile_id: p.id });
      } catch {
        setError("The connection was saved, but readiness details could not be loaded. Reload to check readiness.");
        setErrorMissing("");
      }
      // The edited connection stays in use, and a first saved connection
      // becomes the one in use, unless the user chose another connection
      // (Use, Use without saving, the picker) or moved to another form meanwhile.
      const sameForm = formGen.current === gen;
      if (choice() === chosen && ((sameForm && !startedOn) || startedOn === p.id || (!!targetId && startedOn === targetId)))
        onUse(p.id, connectionFields(settings), password || "");
      statusFromTest.current = false;
      setStatus(
        p.has_saved_password
          ? `Connection "${p.name}" saved. Password ${storedIn(p.secret_backend, p.secret_backend_label)}.`
          : `Connection "${p.name}" saved without a password. Enter it when you connect; you can save it later.`,
      );
    } catch (e) {
      setError((e as Error).message);
      setErrorMissing("");
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }
  /** Save connection: refuse a duplicate name, then ask whether to keep the
   * typed password, so the choice is never a checkbox that is easy to miss. */
  function startSave() {
    setError("");
    setOfferSave(false);
    if (nameProblem || hostProblem || portProblem) {
      if (nameProblem) nameField.current?.focus();
      return;
    }
    const askPassword = !!draft.password && canRemember;
    if (askPassword) setSavePrompt({ askPassword });
    else void saveProfile(false);
  }
  async function testForm() {
    // The answer belongs to these settings: it is dropped once the fields
    // change or another form opens, and a newer test replaces it.
    const gen = draftGen.current;
    const seq = ++testSeq.current;
    const tested = { editing: editingId, password: draft.password };
    setTesting(true);
    setTestSince(Date.now());
    setError("");
    onTested?.(formConnection);
    // The result line belongs to this test from now on.
    if (statusFromTest.current) { statusFromTest.current = false; setStatus(""); }
    try {
      const readinessModule = await import("./readiness");
      const [test, readiness] = await Promise.allSettled([
        api<ConnectionTestResult>("connection/test", { connection: formConnection }),
        readinessModule.checkReadiness(formConnection),
      ]);
      if (test.status === "rejected") throw test.reason;
      const r = test.value;
      if (draftGen.current !== gen || testSeq.current !== seq) return;
      const dbs = Array.isArray(r.databases) ? r.databases : Array.isArray(r.schemas) ? r.schemas : [];
      setSchemas(dbs);
      setSchemaFlavor(r.flavor || "");
      setSchemasError(r.databases_error || "");
      setTypingSchema(false);
      setShowSystemSchemas(!!draft.database && isSystemDatabase(draft.database, r.flavor));
      statusFromTest.current = true;
      const connected = readiness.status === "fulfilled" ? `Connected · ${readinessModule.readinessLine(readiness.value)}` : testedText(r);
      setStatus(connected);
      const chip = duckdbChipText(r);
      setStatusChip(chip ? { status: connected, text: chip } : null);
      setReadinessNote(readiness.status === "fulfilled" ? readinessModule.readinessHint(readiness.value) : "Readiness could not be checked; try Check now.");
      if (tested.editing && !savedPassword && tested.password && canRemember)
        setOfferSave(true);
    } catch (e) {
      if (draftGen.current === gen && testSeq.current === seq) {
        setError((e as Error).message);
        setErrorMissing(clientMissingCode(e));
      }
    } finally {
      if (testSeq.current === seq) setTesting(false);
    }
  }
  /** Stop waiting for the test: its answer is dropped (the server ends the
   * attempt at its own connect timeout). */
  function stopTest() {
    testSeq.current++;
    setTesting(false);
    setStatus("Stopped waiting for the test. Nothing was saved or changed.");
    statusFromTest.current = true;
  }
  async function forget(id: string) {
    if (forgetting) return;
    setError("");
    setForgetting(true);
    try {
      await api("profiles/forget-password", { id });
      savedPasswordById.current[id] = false;
      await refresh();
      setStatus("Saved password forgotten. Enter the password to connect.");
    } catch (e) {
      setError(`Could not forget the saved password: ${(e as Error).message}`);
      setErrorMissing("");
    } finally {
      setForgetting(false);
    }
  }
  function askDelete(rows: ConnectionRow[]) {
    if (!rows.length || deletingRef.current || savingRef.current) return;
    setError("");
    setConfirmDelete(rows);
  }
  async function remove() {
    if (!confirmDelete || deletingRef.current) return;
    // DataTable owns sorting. Preserve its displayed order, rather than the
    // profile storage order, so deleting a row advances to its neighbour.
    const displayed = Array.from(tableRef.current?.querySelectorAll<HTMLElement>("tbody [data-row-key]") || [])
      .map(row => row.dataset.rowKey!);
    const targets = new Set(confirmDelete.map(row => row.key));
    const anchor = displayed.indexOf(targets.has(cursor) ? cursor : displayed.find(key => targets.has(key)) || "");
    const focusOrder = anchor < 0 ? displayed : [...displayed.slice(anchor), ...displayed.slice(0, anchor).reverse()];
    deletingRef.current = true;
    setDeleting(true);
    setDeleteErrors({});
    const failures: Record<string, string> = {};
    const removed: string[] = [];
    // Per-id endpoints are deliberately non-atomic. A failed row stays selected
    // with its own error; successful deletions never reappear after a list error.
    for (const row of confirmDelete) {
      try {
        if (row.profile) await api("profiles/delete", { id: row.key });
        removed.push(row.key);
        lastUsed.delete(row.key);
        setDeletedIds(ids => [...ids, row.key]);
        if (row.profile ? activeRef.current.id === row.key :
          !activeRef.current.id && sameEndpoint(activeRef.current.fields, row.fields)) onActiveDeleted();
        if (editingId === row.key || (!row.profile && editingId === "")) closeForm();
      } catch (e) { failures[row.key] = (e as Error).message; }
    }
    setSelected(Object.keys(failures));
    setDeleteErrors(failures);
    setStatus(removed.length ? `${removed.length} ${removed.length === 1 ? "connection removed" : "connections removed"}.` : "");
    try { await refresh(); }
    catch (e) { setError(`Could not refresh connections: ${(e as Error).message}`); setErrorMissing(""); }
    finally {
      deletingRef.current = false;
      setDeleting(false);
      setConfirmDelete(null);
      setDeleteLeft(false);
      // Wait for both the confirmation and any deleted row's form to close.
      // Failed deletions remain in the table and can receive focus again.
      window.setTimeout(() => {
        const remaining = Array.from(tableRef.current?.querySelectorAll<HTMLElement>("tbody [data-row-key]") || []);
        const next = focusOrder.map(key => remaining.find(row => row.dataset.rowKey === key)).find(Boolean) || remaining[0];
        setCursor(next?.dataset.rowKey || "");
        if (next) {
          next.focus();
          next.scrollIntoView({ block: "nearest" });
        } else focusAdd();
      });
    }
  }
  /** Test a row. The answer applies only to the latest test of that row, and
   * shows only while the row still has the settings that were tested. */
  async function testRow(key: string, connection: Connection) {
    const identity = connectionKey(connection);
    const seq = ++rowSeq.current;
    const put = (next: RowTest) => setRowTests((t) => (t[key]?.seq === seq ? { ...t, [key]: next } : t));
    setRowTests((t) => ({ ...t, [key]: { state: "testing", identity, seq } }));
    onTested?.(connection);
    try {
      const [test] = await Promise.allSettled([
        api<ConnectionTestResult>("connection/test", { connection }),
        import("./readiness").then((m) => m.checkReadiness(connection)),
      ]);
      if (test.status === "rejected") throw test.reason;
      const r = test.value;
      put({ state: "ok", text: testedText(r), duckdb: duckdbChipText(r) || undefined, identity, seq });
    } catch (e) {
      put({ state: "failed", text: (e as Error).message, identity, seq, missing: clientMissingCode(e) || undefined });
    }
  }
  function use(id: string, fields: SessionConnection, password: string) {
    useGen.current++;
    onUse(id, fields, password);
    setStatus(`Using "${fields.name || connectionTarget(fields)}" in the Query editor and Server.`);
    setError("");
  }

  const storeSentence =
    secretStore && !canRemember
      ? "Passwords stay in memory for this session."
      : `Save connection asks whether to keep the password; a saved password is ${storedIn(secretStore?.backend, secretStore?.label)}, never in the workspace database, captures, or exports.`;

  const existingGroups = [...new Set(profiles.filter(p => !deletedIds.includes(p.id)).map(p => (p.group || "").trim()).filter(Boolean))].sort();
  const connectionGroups = profileGroups(profiles.filter(p => !deletedIds.includes(p.id)));

  const rows: ConnectionRow[] = [
    ...(!active.id && active.fields.host ? [{ key: "active", fields: active.fields }] : []),
    ...profiles.filter(p => !deletedIds.includes(p.id)).map(p => ({ key: p.id, fields: connectionFields(p), profile: p })),
  ];
  // Scope and search come from the hub's filter bar; no filter shows every row. The unsaved row
  // follows the search text and is hidden inside a topology.
  const rowsFor = (f: ListFilter | null) => f ? rows.filter(row => row.profile ? f.databases.has(row.key)
    : f.unsaved(row.fields.name, connectionTarget(row.fields))) : rows;
  const selectedRows = rows.filter(row => selected.includes(row.key));
  // Only saved connections can join a group; the unsaved "active" row cannot.
  const selectedSaved = selectedRows.filter(row => row.profile);
  /** Open the group editor in create mode, with these saved connections ticked. */
  function openNewGroup(members: string[], sshIds: string[] = [], name = "", suggestion: ClusterSuggestion | null = null) {
    if (deleting || saving) return;
    setEditingGroup(null);
    setGroupDeleting(false);
    setCreatingSsh(sshIds);
    setCreatingName(name);
    setCreatingSuggestion(suggestion);
    setCreatingGroup(members);
  }
  async function groupSavedHere(result: GroupSaveResult, previousName: string) {
    await onGroupSaved?.(result, previousName);
    hubApi.current?.reload();
  }
  async function groupDeletedHere(name: string) {
    await onGroupDeleted?.(name);
    hubApi.current?.reload();
  }
  // New group… starts with the saved connection in use ticked, when there is one.
  const activeSavedId = active.id && profiles.some(p => p.id === active.id) ? [active.id] : [];
  function activate(row: ConnectionRow) {
    if (deleting || saving) return;
    use(row.profile?.id || "", row.fields, (row.key === active.id || row.key === "active") && sameEndpoint(row.fields, active.fields) ? active.password : "");
  }
  function duplicate(row: ConnectionRow) {
    openForm(undefined, { ...row.fields, name: `${row.fields.name || connectionTarget(row.fields)} copy` });
    // Copy settings, never a remembered or typed password. Preserve the policy
    // only for the same endpoint, with the same guard as editing a connection.
    setDevFor(row.profile?.type === "development" ? developmentFor(row.fields) : null);
  }
  const columns: Column<ConnectionRow>[] = [
    { key: "select", label: "Select", hiddenLabel: true, width: 48, render: row => (
      <Checkbox checked={selected.includes(row.key)} disabled={deleting} onChange={checked => {
        setCursor(row.key);
        setSelected(ids => checked ? [...new Set([...ids, row.key])] : ids.filter(id => id !== row.key));
      }}><span className="visually-hidden">Select {row.fields.name || connectionTarget(row.fields)}</span></Checkbox>
    ) },
    // At 1440 px every column fits the table frame (842 px beside Recent work) whatever the
    // font: the columns from Type to Last used sit at what their header or badge needs, Name
    // (the flexible column) starts small and takes the width the others leave, and Server
    // starts at the width of "MySQL 8.4.11" but gives room back while its cells are empty.
    { key: "name", label: "Name", primary: true, flex: true, width: 96, minWidth: 96, sort: row => row.fields.name,
      render: row => <span className="cell-name">
        <TypeDot type={row.profile?.type || "production"} readOnly={row.fields.read_only} />
        <strong className="cell-truncate" title={row.fields.name || connectionTarget(row.fields)}>{row.fields.name || connectionTarget(row.fields)}</strong>
        {groupTag(row.profile?.group)}
        <span className={`connection-type-short${row.fields.read_only ? " is-read-only" : ""}`} aria-hidden="true">
          {row.profile?.type === "development" ? "Dev" : "Prod"}
        </span>
      </span> },
    // No declared width: the badge (Production, Development, Read-only) sets it.
    { key: "type", label: "Type", sort: row => row.profile?.type || "production", render: row => (
      <SafetyTags type={row.profile?.type || "production"} readOnly={row.fields.read_only} />
    ) },
    { key: "endpoint", label: "user@host:port", width: 112, minWidth: 92, sort: row => connectionTarget(row.fields),
      render: row => <span className="cell-truncate" title={connectionTarget(row.fields)}>{connectionTarget(row.fields)}</span> },
    { key: "schema", label: "Database", title: "Default database", width: 94, sort: row => row.fields.database,
      render: row => row.fields.database
        ? <span className="cell-truncate" title={row.fields.database}>{row.fields.database}</span>
        : <span className="cell-truncate cell-empty" title="No default database">—<span className="visually-hidden">No default database</span></span> },
    { key: "server", label: "Server", width: 103, minWidth: 72,
      render: row => <ReadinessFacts connection={{ ...row.fields, profile_id: row.profile?.id, type: row.profile?.type }} /> },
    { key: "password", label: "Password", width: 80, sort: row => row.profile?.has_saved_password ? 1 : 0,
      render: row => <span className="cell-truncate" title={passwordStatus(row.profile)}>{row.profile?.has_saved_password ? "Saved" : "Not saved"}</span> },
    { key: "last-used", label: "Last used", width: 80, title: "Usage observed during this window; earlier use is not recorded.",
      sort: row => lastUsed.get(row.key) || "", render: row => row.profile?.id === active.id || row.key === "active" ? <span title="In use">In use</span>
        : lastUsed.has(row.key) ? <time className="cell-truncate" title={new Date(lastUsed.get(row.key)!).toLocaleString()} dateTime={lastUsed.get(row.key)}>{relativeTime(lastUsed.get(row.key)!)}</time>
          : <span className="cell-empty" title="Not used in this window. Earlier use is not recorded.">—<span className="visually-hidden">Not used in this window</span></span> },
  ];
  function rowMenu(row: ConnectionRow) {
    const name = row.fields.name || connectionTarget(row.fields);
    const act = (action: () => void) => { closePopovers(); action(); };
    return <Popover menu label={`Actions for ${name}`} buttonTitle={`Actions for ${name}`} buttonClassName="icon-button connection-actions"
      disabled={deleting || saving} trigger={<Icon name="more" />}>
      <div className="connection-menu">
        {row.profile ? <>
          <button role="menuitem" onClick={() => act(() => activate(row))} aria-label={`Use ${name}`}>Use</button>
          <button role="menuitem" onClick={() => act(() => openForm(row.profile))} aria-label={`Edit ${name}`}>Edit</button>
          <button role="menuitem" onClick={() => act(() => duplicate(row))} aria-label={`Duplicate ${name}`}>Duplicate</button>
          <button role="menuitem" disabled={busy} onClick={() => act(() => {
            void import("./readiness").then((m) => m.checkReadiness({ ...row.fields, type: row.profile?.type, profile_id: row.key,
              password: row.key === active.id && sameEndpoint(row.fields, active.fields) ? active.password : "" }).catch(() => {}));
          })} aria-label={`Check now ${name}`}>Check now</button>
          <button role="menuitem" disabled={busy} onClick={() => act(() => {
            openForm(row.profile);
            void testRow(row.key, { ...row.fields, type: row.profile?.type, profile_id: row.key, password: row.key === active.id && sameEndpoint(row.fields, active.fields) ? active.password : "" });
          })} aria-label={`Test ${name}`}>Test</button>
          <button role="menuitem" disabled={busy || !row.profile.has_saved_password}
            onClick={() => act(() => { openForm(row.profile); void forget(row.key); })}
            aria-label={`Forget the saved password of ${name}`}>Forget password</button>
          <button role="menuitem" onClick={() => act(() => askDelete([row]))} aria-label={`Delete ${name}…`}>Delete…</button>
        </> : <>
          <button role="menuitem" onClick={() => act(() => openForm(undefined, row.fields))} aria-label={`Save ${name}`}>Save</button>
          <button role="menuitem" onClick={() => act(() => askDelete([row]))} aria-label={`Remove ${name}`}>Remove</button>
        </>}
      </div>
    </Popover>;
  }
  const FS = formSections;
  const form = !FS ? (sectionsFailed ? (
    <p role="alert" className="error" data-testid="connection-form-load-failed">
      The connection form could not be loaded.{" "}
      <button type="button" className="text-button" onClick={readSections}>Retry</button>
    </p>
  ) : <p role="status" className="hint">Loading the form…</p>) : (
        <div
          className="connection-panel"
          ref={formRef}
          role="group"
          aria-labelledby="connection-form-title"
        >
          <h3 id="connection-form-title" className="visually-hidden">
            {editingId ? `Edit “${profile?.name || draft.name}”` : "Add connection"}
          </h3>
          {editingId && !statusFromTest.current && <ReadinessFacts connection={formConnection} details />}
          <div className="connection-fields">
            <label className="field">
              Connection name
              <input
                ref={nameField}
                value={draft.name}
                aria-invalid={nameProblem ? true : undefined}
                aria-describedby={nameProblem ? "connection-name-problem" : undefined}
                onChange={(e) => edit("name", e.target.value)}
              />
              {nameProblem && <span className="form-error" id="connection-name-problem" role="alert">{nameProblem}</span>}
            </label>
            <label className="field">
              Host
              <input
                value={draft.host}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                aria-invalid={hostProblem ? true : undefined}
                aria-describedby={hostProblem ? "connection-host-problem" : undefined}
                onChange={(e) => edit("host", e.target.value)}
                onBlur={tidyHost}
              />
              {hostProblem && <span className="form-error" id="connection-host-problem" role="alert">{hostProblem}</span>}
            </label>
            <div className="field-pair">
              <label className="field">
                Port
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={draft.port || ""}
                  aria-invalid={portProblem ? true : undefined}
                  aria-describedby={portProblem ? "connection-port-problem" : undefined}
                  onChange={(e) => edit("port", e.target.value === "" ? 0 : +e.target.value)}
                />
                {portProblem && <span className="form-error" id="connection-port-problem" role="alert">{portProblem}</span>}
              </label>
              <label className="field">
                User
                <input
                  autoComplete="username"
                  value={draft.user}
                  onChange={(e) => edit("user", e.target.value)}
                />
              </label>
            </div>
            <FS.PasswordField draft={draft} edit={edit} editingId={editingId} usingSaved={usingSaved} savedPassword={savedPassword}
              canRemember={canRemember} backend={profile?.secret_backend} backendLabel={profile?.secret_backend_label} busy={busy}
              forgetting={forgetting} forget={(id) => void forget(id)} />
            <FS.SchemaAndTopologyFields draft={draft} edit={edit} schemas={schemas} schemasError={schemasError} flavor={schemaFlavor}
              typing={typingSchema} setTyping={setTypingSchema} showSystem={showSystemSchemas} setShowSystem={setShowSystemSchemas}
              schemaInputRef={schemaInputRef} existingGroups={existingGroups} />
          </div>
          <FS.ConnectionSafetyAndTls draft={draft} edit={edit} editingId={editingId} shownType={shownType} chooseType={chooseType}
            movedFromDevelopment={movedFromDevelopment} devForLabel={devFor?.label || ""} />
          <FS.SshSettings draft={draft} edit={edit} formKey={formGen.current} />
          <FS.RemoteSettings
            profileId={editingId || ""}
            formKey={formGen.current}
            saveRev={profileSaveRev}
            openRequest={remoteOpenSeq}
            onOpenFiles={onOpenFiles}
            onLinkChanged={() => hubApi.current?.reload()}
          />
          <div className="button-row">
            {/* Busy buttons keep focus (aria-disabled): a spinner, a
                present-tense label, and a second click sends nothing. */}
            <ActionButton
              busy={testing}
              busyLabel="Testing…"
              disabled={!testing && (busy || deleting || saving)}
              onClick={() => void testForm()}
            >
              Test connection
            </ActionButton>
            <ActionButton
              primary
              busy={saving}
              busyLabel="Saving…"
              disabled={!saving && (busy || !!savePrompt || deleting || !!nameProblem)}
              onClick={startSave}
            >
              Save connection
            </ActionButton>
            <button
              className="button"
              disabled={saving}
              onClick={closeForm}
            >
              Cancel
            </button>
            <button
              className="button"
              onClick={() => {
                // The server refuses these too (Test, Save); Use must not
                // quietly connect to another port or host instead.
                const ssh = sshProblem(draft);
                if (hostProblem || portProblem || ssh) { setError(hostProblem || portProblem || ssh); setErrorMissing(""); return; }
                const resolvedName = (draft.name || "").trim() || defaultConnectionName(draft.user || "", draft.host || "", draft.port || 3306);
                use(editingId || "", connectionFields({ ...draft, name: resolvedName }), draft.password || "");
              }}
            >
              {editingId ? "Use" : "Use without saving"}
            </button>
          </div>
          {savePrompt && (
            <div
              className="save-prompt"
              role="group"
              aria-labelledby="save-prompt-title"
              ref={savePromptRef}
              tabIndex={-1}
            >
                <>
                  <p id="save-prompt-title">
                    <strong>Also save the password?</strong> It will be{" "}
                    {storedIn(secretStore?.backend, secretStore?.label)}, never
                    in the workspace database, captures, or exports.
                  </p>
                  <div className="button-row">
                    <button
                      className="button primary"
                      autoFocus
                      disabled={saving}
                      onClick={() =>
                        saveProfile(true, savePrompt.target ?? editingId ?? "")
                      }
                    >
                      Save with password
                    </button>
                    <button
                      className="button"
                      disabled={saving}
                      onClick={() =>
                        saveProfile(false, savePrompt.target ?? editingId ?? "")
                      }
                    >
                      Settings only
                    </button>
                    <button
                      className="text-button"
                      onClick={() => setSavePrompt(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </>
            </div>
          )}
          {offerSave && profile && !savedPassword && draft.password && (
            <div
              className="save-prompt"
              role="group"
              aria-labelledby="offer-save-title"
            >
              <p id="offer-save-title">
                <strong>Save this password for “{profile.name}”?</strong> It
                will be {storedIn(secretStore?.backend, secretStore?.label)}.
              </p>
              <div className="button-row">
                <button
                  className="button primary"
                  disabled={saving}
                  onClick={() => saveProfile(true, editingId || "")}
                >
                  Save password
                </button>
                <button
                  className="text-button"
                  onClick={() => setOfferSave(false)}
                >
                  Not now
                </button>
              </div>
            </div>
          )}
          {editingId && profile && (
            <button
              className="text-button danger delete-connection"
              disabled={saving || deleting}
              onClick={() => askDelete([{ key: profile.id, fields: connectionFields(profile), profile }])}
            >
              Delete connection
            </button>
          )}
          {/* A test running from the form: the seconds, and Stop waiting when slow. */}
          <ActionStatus
            className="connections-progress"
            state={{ phase: testing ? "pending" : "idle", message: `Testing the connection to ${connectionTarget({ user: draft.user || "", host: draft.host || "", port: draft.port || 3306 })}…`, startedAt: testSince }}
            onStop={stopTest}
            stopLabel="Stop waiting"
          />
          {/* Always mounted: what Test, Save and Forget password did is announced. */}
          <div className="connections-live" role="status" aria-live="polite">
            {status && <p className="notice connections-status"><bdi>{status}</bdi>{statusChip && statusChip.status === status && <> <span className="ctile-chip" title="This server runs DuckDB">{statusChip.text}</span></>}</p>}
            {readinessNote && <p className="hint"><bdi>{readinessNote}</bdi></p>}
            {editingId && rowTests[editingId] && rowTests[editingId].identity === connectionKey(formConnection) && rowTests[editingId].state !== "failed" && (
              <p className="row-test">
                {rowTests[editingId].state === "testing"
                  ? <><span className="spinner" aria-hidden="true" /> Testing the connection…</>
                  : <>{(rowTests[editingId] as { text: string }).text}{(rowTests[editingId] as { duckdb?: string }).duckdb && <> <span className="ctile-chip" title="This server runs DuckDB">{(rowTests[editingId] as { duckdb?: string }).duckdb}</span></>}</>}
              </p>
            )}
          </div>
          {error && (errorMissing ? (
            <ClientMissingNotice text={errorMissing === "client-auth-plugin" ? error : ""} onRetry={() => void testForm()} />
          ) : (
            <p role="alert" className="error">{error}</p>
          ))}
          {editingId && rowTests[editingId] && rowTests[editingId].identity === connectionKey(formConnection) && rowTests[editingId].state === "failed" && (
            (rowTests[editingId] as { missing?: string }).missing ? (
              <ClientMissingNotice text={(rowTests[editingId] as { missing?: string }).missing === "client-auth-plugin" ? (rowTests[editingId] as { text: string }).text : ""} onRetry={() => {
                if (profile) void testRow(editingId, { ...connectionFields(profile), type: profile.type, profile_id: profile.id,
                  password: editingId === active.id && sameEndpoint(connectionFields(profile), active.fields) ? active.password : "" });
              }} />
            ) : (
              <p className="row-test" role="alert">{(rowTests[editingId] as { text: string }).text}</p>
            )
          )}
          <p className="hint">
            Connections store server settings. {storeSentence} Requires a local
            mysql or mariadb client.
          </p>
        </div>
  );
  const topologiesNodeFor = (f: ListFilter | null) => {
    const groups = f ? connectionGroups.filter(g => f.topologies.has(g.name)) : connectionGroups;
    return (
          <section className="group-connections-section" aria-label="Topologies" data-testid="home-group-connections">
            <div className="connections-area-head">
              <h3 className="group-connections-title">Topologies</h3>
              <span className="connections-count">{f ? f.count(groups.length, f.totalTopologies) : connectionGroups.length}</span>
              <button type="button" className="button small" disabled={deleting || saving} onClick={() => openNewGroup(activeSavedId)}><Icon name="plus" size={14} /> New topology…</button>
            </div>
            {groups.length === 0 ? connectionGroups.length > 0 && f ? (
              <p className="hint group-connections-empty">{f.emptyNote}</p>
            ) : (
              <p className="hint group-connections-empty">
                No topologies yet. A topology opens a cluster or replication environment as one connection.{" "}
              </p>
            ) : (
              <ul className="group-connections-list">
                {groups.map((g) => {
                  const isActive = activeGroup?.name === g.name;
                  const memberList = g.profile_ids
                    .map((id) => {
                      const p = profiles.find((item) => item.id === id);
                      return p ? p.name || connectionTarget(p) : id;
                    })
                    .join(", ");
                  return (
                    <li key={g.name} className={`group-connection-row${isActive ? " is-active" : ""}`} data-group={g.name} {...f?.rowProps(g.name)}>
                      <span className="group-connection-open">
                        <span className="group-connection-name">{g.name}</span>
                        <span className="group-connection-count">· {g.count} {g.count === 1 ? "server" : "servers"}</span>
                        <span className="group-connection-members" title={memberList}>{memberList}</span>
                      </span>
                      <SafetyTags type={g.type} readOnly={g.read_only} />
                      <span className="group-connection-actions">
                        {isActive && <span className="group-connection-active-note">In use</span>}
                        <button type="button" className="button small" data-action="open-group"
                          aria-label={isActive ? `Refresh topology ${g.name}` : `Open topology ${g.name}`}
                          onClick={() => onOpenGroup?.(g.name)}>{isActive ? "Refresh" : "Open"}</button>
                        <button type="button" className="button small" data-action="edit-group"
                          aria-label={`Edit topology ${g.name}`}
                          onClick={() => setEditingGroup(g.name)}>Edit topology…</button>
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
    );
  };
  const databasesNodeFor = (f: ListFilter | null) => {
    const visibleRows = rowsFor(f);
    // Count saved database connections; the unsaved "in use" row, while it shows, is named apart.
    const savedShown = visibleRows.filter(row => row.profile).length, savedTotal = profiles.filter(p => !deletedIds.includes(p.id)).length;
    const unsavedShown = visibleRows.some(row => !row.profile);
    return (
  <>
        <div className="connections-table-toolbar">
          {!loading && !loadError && <h3 className="group-connections-title saved-connections-title">Database connections</h3>}
          {/* The note about the unsaved row is cut first (ellipsis, full text in the title) so the
              toolbar's single line never pushes Add connection past the window. */}
          <span className="connections-count" title={unsavedShown ? "The connection in use is not saved, so it is not counted." : undefined}>
            {f ? f.count(savedShown, f.totalDatabases, "connection") : `${savedTotal} ${savedTotal === 1 ? "connection" : "connections"}`}{unsavedShown && " · 1 not saved"}
          </span>
          {editingId === null && selectedSaved.length > 0 && <button className="button" disabled={deleting || saving} onClick={() => openNewGroup(selectedSaved.map(row => row.key))}>Topology ({selectedSaved.length})…</button>}
          {editingId === null && !!selectedRows.length && <button className="button" disabled={deleting || saving} onClick={() => askDelete(selectedRows)}>Delete ({selectedRows.length})</button>}
          <button ref={addButtonRef} type="button" className="button small primary" disabled={deleting || saving} onClick={() => openForm()}><Icon name="plus" size={14} /> Add connection</button>
        </div>
        <div ref={tableRef} id="connections-table" tabIndex={-1} aria-label="Connections table" data-compact={phone || editingId !== null || !!hubInspector || undefined} onClick={e => {
          // A plain click on a saved connection's row shows it in the inspector (side panel only, never
          // the narrow sheet); Shift and Cmd/Ctrl select several rows, and keys keep their meaning (Enter uses).
          const el = e.target as HTMLElement, row = el.closest<HTMLElement>("tbody [data-row-key]");
          if (row && !sheet && !e.shiftKey && !e.metaKey && !e.ctrlKey && row.dataset.rowKey !== "active" && !el.closest("button, label, input, select, a, [role=menu]")) hubApi.current?.select({ kind: "database", id: row.dataset.rowKey! });
        }} onKeyDown={e => {
          if ((e.target as HTMLElement).closest('input:not([type="checkbox"]), select, textarea, button, [role=menu], [role=dialog]')) return;
          if (e.key === "Delete" || e.key === "Backspace") {
            e.preventDefault();
            askDelete(selectedRows.length ? selectedRows : rows.filter(row => row.key === cursor));
          }
          if (e.target === e.currentTarget && ["ArrowDown", "ArrowUp"].includes(e.key)) {
            e.preventDefault();
            tableRef.current?.querySelector<HTMLElement>("tbody [data-row-key]")?.focus();
          }
        }}>
          <DataTable label="Connections" defaultSort={{ key: "name", dir: "asc" }} columns={columns} rows={visibleRows} rowKey={row => row.key}
            selection={{ key: cursor, select: key => setCursor(key) }} multiSelection={{ keys: selected, select: setSelected }} onActivate={activate}
            rowClass={row => `connection-row${(row.profile?.id === active.id || row.key === "active") ? " is-active" : ""}`}
            rowAttrs={row => ({ "aria-label": `${row.fields.name || connectionTarget(row.fields)}${row.profile?.group ? `, topology ${row.profile.group}` : ""}${row.profile?.id === active.id || row.key === "active" ? ", in use" : ""}` })}
            rowAction={rowMenu} compact={sheet || editingId !== null || !!hubInspector} detailColumns={phone || editingId !== null || !!hubInspector ? ["type", "endpoint", "schema", "server", "password", "last-used"] : ["schema", "server", "password", "last-used"]}
            empty={loading ? undefined : <p className="empty-small">{f && savedTotal > 0 ? f.emptyNote : "Add a connection to start working with a server."}</p>} />
        </div>
  </>
    );
  };
  const hubProfiles = useMemo(() => profiles.filter(p => !deletedIds.includes(p.id)), [profiles, deletedIds]);
  const [remoteRevisions, setRemoteRevisions] = useState<Record<string, number>>({});
  const recordRevision = useCallback((profileId: string, revision: number | null | undefined) => {
    if (!profileId || typeof revision !== "number" || !Number.isInteger(revision)) return;
    setRemoteRevisions((prev) =>
      prev[profileId] !== undefined && prev[profileId] >= revision
        ? prev
        : { ...prev, [profileId]: revision },
    );
  }, []);
  const setRevision = useCallback((profileId: string, revision: number | null | undefined) => {
    if (!profileId || typeof revision !== "number" || !Number.isInteger(revision)) return;
    setRemoteRevisions((prev) => (prev[profileId] === revision ? prev : { ...prev, [profileId]: revision }));
  }, []);
  const clearRevision = useCallback((profileId: string) => {
    if (!profileId) return;
    setRemoteRevisions((prev) => {
      if (!(profileId in prev)) return prev;
      const next = { ...prev };
      delete next[profileId];
      return next;
    });
  }, []);
  const buildConnection = useCallback((profileId: string, groupName?: string): Connection | null => {
    const p = hubProfiles.find((item) => item.id === profileId);
    if (!p) return null;
    const fields = connectionFields(p);
    const password =
      p.id === activeRef.current.id && sameEndpoint(fields, activeRef.current.fields)
        ? activeRef.current.password
        : "";
    return {
      ...fields,
      profile_id: p.id,
      type: p.type === "development" ? "development" : "production",
      read_only: p.read_only === true,
      ...(password ? { password } : {}),
      ...(groupName ? { group_name: groupName } : {}),
    };
  }, [hubProfiles]);
  const reloadHub = useCallback(() => { hubApi.current?.reload(); }, []);
  const remoteContextValue = useMemo<ConnectionsRemoteContextValue>(
    () => ({
      buildConnection,
      revisions: remoteRevisions,
      recordRevision,
      setRevision,
      clearRevision,
      reloadHub,
    }),
    [buildConnection, remoteRevisions, recordRevision, setRevision, clearRevision, reloadHub],
  );
  const host: ConnectionsHost = {
    profiles: hubProfiles,
    activeProfileId: active.id || null,
    activeTopology: activeGroup?.name || null,
    unsavedInUse: !active.id && active.fields.host ? { name: active.fields.name || connectionTarget(active.fields), target: connectionTarget(active.fields) } : null,
    busy: deleting || saving,
    view,
    setView,
    topologiesList: topologiesNodeFor,
    databasesList: databasesNodeFor,
    use: id => { const row = rows.find(r => r.key === id); if (row) activate(row); },
    editDatabase: id => { const p = profiles.find(item => item.id === id); if (p) openForm(p); },
    deleteDatabase: id => { const row = rows.find(r => r.key === id); if (row) askDelete([row]); },
    addDatabase: () => openForm(),
    openTopology: name => onOpenGroup?.(name),
    useTopology: name => (onUseGroup ?? onOpenGroup)?.(name),
    openClusterActions: name => (onGroupClusterActions ?? onOpenGroup)?.(name),
    editTopology: name => { setGroupDeleting(false); setEditingGroup(name); },
    deleteTopology: name => { setGroupDeleting(true); setEditingGroup(name); },
    newTopology: (ids, sshIds, name, suggestion) => openNewGroup(ids.length || sshIds.length ? ids : activeSavedId, sshIds, name || "", suggestion ?? null),
    openFiles: () => onOpenFiles?.(),
    setInspector: setHubInspector,
    chosen: () => { if (editingId !== null && !saving) closeForm(); },
    register: registerHub,
  };
  return (
    <ConnectionsRemoteContext.Provider value={remoteContextValue}>
    <InspectorContext.Provider value={{ open: editingId !== null || !!hubInspector, setOpen: value => {
      if (!value) { if (editingId !== null) closeForm(); else hubApi.current?.clear(); }
      else if (hubApi.current) { if (profiles.some(p => p.id === cursor)) hubApi.current.select({ kind: "database", id: cursor }); }
      else openForm(rows.find(row => row.key === cursor)?.profile, rows.find(row => row.key === cursor)?.fields);
    }, sheet, width: inspectorWidth, setWidth: setInspectorWidth }}>
      <ViewLayout id="connections" title="Connections" className="home-pane connections"
        // The edit form is a full view with Back; a selected item is a side panel beside the Grid, the Stack or the lists.
        detailBackLabel={editingId === null ? "" : undefined}
        info={<p>Double click or press Enter to use a connection. Select rows to delete them together. Last used covers this window only.</p>}
        controls={<span className="connections-header-actions"><Segmented<ConnView> label="Connections view" className="connections-view-switch" value={view} onChange={setView}
          options={[{ value: "grid", label: "Grid", title: "Every topology as a group of tiles" }, { value: "stack", label: "Stack", title: "One topology by role: routers, primary, secondaries and their hosts" }, { value: "list", label: "List", title: "Four lists: topologies, server, database and SSH connections" }]} /><Popover menu label="Connections menu" buttonClassName="icon-button" trigger={<Icon name="more" />}>
          <div className="connection-menu"><button role="menuitem" onClick={() => { closePopovers(); setImportingConnections(true); }}>
            Import from MySQL Workbench or DBeaver…
          </button></div>
        </Popover></span>}
        inspector={editingId === null ? hubInspector : { key: editingId || "new", title: editingId ? `Edit “${profile?.name || draft.name}”` : "Add connection", body: form }}>
        {loading && <p role="status">Loading connections…</p>}
        {loadError && <p role="alert" className="error">{loadError} <button className="text-button" onClick={() => void refresh().catch(e => { setError((e as Error).message); setErrorMissing(""); })}>Retry connections</button></p>}
        {!loading && !loadError ? (
          // Until the chunk lands only a status line shows: swapping a list for the hub's list would detach its nodes.
          <Suspense fallback={<p role="status">Loading connections…</p>}>
            <ConnectionsHub host={host} />
          </Suspense>
        ) : databasesNodeFor(null)}
        {Object.entries(deleteErrors).map(([id, message]) => <p key={id} role="alert" className="error connection-delete-error">
          {profiles.find(p => p.id === id)?.name || id}: {message}
        </p>)}
        {/* Always mounted: what a deletion (or Use) did is announced. */}
        <ActionStatus className="connections-progress" state={{ phase: deleting && deleteLeft ? "pending" : "idle",
          message: "Deleting the chosen connections…", startedAt: null }} />
        <div className="connections-live" role="status" aria-live="polite">
          {editingId === null && status && <p className="notice connections-status">{status}</p>}
        </div>
        {editingId === null && error && <p role="alert" className="error connections-status">{error}</p>}
      </ViewLayout>
      {importingConnections && <Suspense fallback={<p role="status">Loading import…</p>}><ImportConnections profiles={profiles} refresh={refresh} onClose={() => setImportingConnections(false)} /></Suspense>}
      {editingGroup && (
        <Suspense fallback={<p role="status">Loading the topology editor…</p>}>
          <GroupEditorSheet
            group={editingGroup}
            startDeleting={groupDeleting}
            profiles={profiles.filter(p => !deletedIds.includes(p.id))}
            onSaved={groupSavedHere}
            onDeleted={groupDeletedHere}
            onClose={() => { setEditingGroup(null); setGroupDeleting(false); }}
          />
        </Suspense>
      )}
      {creatingGroup && (
        <Suspense fallback={<p role="status">Loading the topology editor…</p>}>
          <GroupEditorSheet
            group={null}
            initialName={creatingName}
            initialMembers={creatingGroup}
            initialSshMembers={creatingSsh}
            initialSuggestion={creatingSuggestion ?? undefined}
            profiles={profiles.filter(p => !deletedIds.includes(p.id))}
            onSaved={groupSavedHere}
            onDeleted={groupDeletedHere}
            onClose={() => { setCreatingGroup(null); setCreatingSuggestion(null); }}
          />
        </Suspense>
      )}
      {confirmDelete && !deleteLeft && <ConfirmSheet title={confirmDelete.every(row => !row.profile) ? "Remove connection?"
        : confirmDelete.length === 1 ? "Delete connection?" : `Delete ${confirmDelete.length} connections?`}
        description="Remove these settings from this computer. Existing editor sessions are not closed."
        busy={deleting} busyLabel={confirmDelete.every(row => !row.profile) ? "Removing…" : "Deleting…"}
        progress="Removing from this computer"
        onLeave={() => setDeleteLeft(true)} leaveText="Still deleting. Close does not stop it; the list updates when it ends."
        confirmLabel={confirmDelete.every(row => !row.profile) ? "Remove connection" : confirmDelete.length === 1 ? "Delete connection" : "Delete connections"}
        onCancel={() => setConfirmDelete(null)} onConfirm={() => void remove()}>
        <ul className="connection-delete-list">{confirmDelete.map(row => <li key={row.key}>
          <strong>{row.fields.name || connectionTarget(row.fields)}</strong>
          <span>{row.profile ? row.profile.has_saved_password ? "Saved password will also be removed." : "No saved password to remove." : "Unsaved settings only; nothing on disk to delete."}</span>
          {(row.profile?.id === active.id || row.key === "active") && <span>This connection is in use. The picker will switch to No connection and its typed password will be cleared.</span>}
        </li>)}</ul>
      </ConfirmSheet>}
    </InspectorContext.Provider>
    </ConnectionsRemoteContext.Provider>
  );
}

/**
 * The compact active-connection picker in the Query editor and Server
 * headers: which connection is in use, a switch, the password when none is
 * saved, and a way to Home's Connections.
 */
export function ConnectionPicker({
  profiles,
  active,
  safety,
  onSwitch,
  onPassword,
  onPasswordCommit,
  onManage,
  onAdd,
  onAccount,
  onOpenGroup,
  onEditGroup,
  activeGroup = null,
  note,
}: {
  profiles: Profile[];
  active: ActiveConnection;
  /** The type and read-only flag the connection in use is judged by. */
  safety: Safety;
  onSwitch: (id: string) => void;
  onPassword: (password: string) => void;
  onPasswordCommit?: () => void;
  onManage: () => void;
  /** New connection…: Home's Add connection form. */
  onAdd?: () => void;
  /** Opens Account and privileges for the connection in use. */
  onAccount?: () => void;
  /** Open a connection group as one Group connection (an explicit open). */
  onOpenGroup?: (name: string) => void;
  /** Edit a group in the group editor sheet. */
  onEditGroup?: (name: string) => void;
  /** The Group connection in use, or null for a plain connection. */
  activeGroup?: { name: string; count: number } | null;
  /** A one-off remark, such as a connection that no longer exists. */
  note?: string;
}) {
  const privileges = usePrivileges();
  const profile = profiles.find((p) => p.id === active.id);
  const groups = profileGroups(profiles);
  const saved = !!profile?.has_saved_password;
  const [override, setOverride] = useState(false);
  const passwordField = useRef<HTMLInputElement>(null);
  const committedPassword = useRef(active.password);
  useEffect(() => { committedPassword.current = active.password; }, [active.id]);
  function commitPassword(password = active.password) {
    if (password === committedPassword.current) return;
    committedPassword.current = password;
    onPasswordCommit?.();
  }
  useEffect(() => { if (override) passwordField.current?.focus(); }, [override]);
  useEffect(() => setOverride(false), [active.id]);
  const hasConnection = !!active.fields.host;
  const showPassword = hasConnection && (!saved || override || !!active.password);
  // A Group connection names the group; a plain connection names itself.
  const name = activeGroup
    ? groupConnectionLabel(activeGroup.name, activeGroup.count)
    : active.fields.name || connectionTarget(active.fields);
  const state = active.password
    ? "Typed password"
    : saved
      ? passwordStatus(profile)
      : "No password entered";
  return (
    <div className="connection-picker" role="group" aria-label="Connection in use">
      <Popover label={hasConnection ? `Connection in use: ${name} · ${connectionTarget(active.fields)} · ${safety.known ? `${TYPE_LABEL[safety.type]}${safety.read_only ? " · Read-only" : ""}` : "Production assumed · settings not loaded"}` : "No connection"}
        className="connection-popover" buttonClassName="connection-pill" wide
        trigger={<>
          {hasConnection && (safety.known ? <TypeDot type={safety.type} readOnly={safety.read_only} /> : <span className="status-dot is-unknown" aria-label="Policy unknown" role="img" />)}
          <span className="connection-pill-name">{name}</span>
          {groupTag(activeGroup ? activeGroup.name : profile?.group)}
          <span className="picker-target">{active.fields.name ? ` · ${connectionTarget(active.fields)}` : ""}</span>
          {/* The badges' space is reserved while the settings load (Production
              is assumed meanwhile, as the window footer says): they appear
              without moving the pill or the rest of the toolbar. */}
          {hasConnection && (() => {
            const badgeType = safety.known ? safety.type : "production";
            const badgeReadOnly = safety.known && safety.read_only;
            return <>
              <span className={`safety-tags${safety.known ? "" : " is-reserved"}`} aria-hidden={safety.known ? undefined : true}>
                <span className={`type-tag is-${badgeType}`}>{TYPE_LABEL[badgeType]}</span>
                {badgeReadOnly && <span className="type-tag is-read-only">Read-only</span>}
              </span>
              {/* Where the pills yield to width, a short type word stays beside the
                  dot (the Popover label names the type in full). */}
              <span className={`connection-pill-type is-${badgeType}${badgeReadOnly ? " is-read-only" : ""}${safety.known ? "" : " is-reserved"}`} aria-hidden="true">
                {badgeType === "development" ? "Dev" : "Prod"}
              </span>
            </>;
          })()}
          <span className="down-chevron"><Icon name="disclosure" size={12} /></span>
        </>}>
        <div className="picker-panel">
          <h3 className="popover-title">Connection in use</h3>
          <label className="field">Connection
            <Select label="Connection" value={activeGroup ? "group-connection" : active.id} onChange={id => {
              if (id === "group-connection") return;
              onSwitch(id);
              const chosen = profiles.find(p => p.id === id);
              // The probe sends the connection fields only (connectionFields):
              // stored group metadata never leaves the profile list.
              if (chosen) void import("./readiness").then((m) => m.checkReadiness({ ...connectionFields(chosen), type: chosen.type, profile_id: chosen.id,
                password: id === active.id ? active.password : "" }).catch(() => {}));
            }} options={[
              ...(activeGroup ? [["group-connection", name] as [string, string]] : []),
              ...(profile ? [] : [[active.id, hasConnection ? `${name} (not saved)` : "No connection"] as [string, string]]),
              ...profiles.map((p): [string, string] => [p.id, p.group ? `${p.name} (${p.group})` : p.name]),
            ]} />
          </label>
          {groups.length > 0 && (
            <section className="group-connections-section" aria-label="Topologies">
              <h4 className="group-connections-title">Topologies</h4>
              <ul className="group-connections-list">
                {groups.map((g) => {
                  const isActive = activeGroup?.name === g.name;
                  return (
                    <li key={g.name} className={`group-connection-row${isActive ? " is-active" : ""}`} data-group={g.name}>
                      <button type="button" className="group-connection-open"
                        aria-label={isActive ? `Refresh topology ${g.name}` : `Open topology ${g.name}`}
                        onClick={() => { closePopovers(); onOpenGroup?.(g.name); }}>
                        <span className="group-connection-name">{g.name}</span>
                        <span className="group-connection-count">· {g.count} {g.count === 1 ? "server" : "servers"}</span>
                        <SafetyTags type={g.type} readOnly={g.read_only} />
                      </button>
                      <span className="group-connection-actions">
                        {isActive && <span className="group-connection-active-note">In use</span>}
                        <button type="button" className="button small" data-action="edit-group"
                          aria-label={`Edit topology ${g.name}`}
                          onClick={() => { closePopovers(); onEditGroup?.(g.name); }}>Edit topology…</button>
                      </span>
                    </li>
                  );
                })}
              </ul>
            </section>
          )}
          {hasConnection && <>
          <p className="picker-endpoint">{connectionTarget(active.fields)}{active.fields.database ? ` · ${active.fields.database}` : ""}</p>
          <ReadinessFacts connection={{ ...active.fields, profile_id: active.id || undefined, type: profile?.type }} details />
          <p className="hint">TLS {active.fields.ssl_mode}</p>
          {hasConnection && safety.known && <SafetyTags type={safety.type} readOnly={safety.read_only} />}
          <p className={`picker-state${saved && !active.password ? " saved" : ""}`}>{state}</p>
          {showPassword ? <label className="field">Session password
            <span className="picker-password-row">
              <input ref={passwordField} type="password" className="picker-password" aria-label={`Password for ${name}`}
                placeholder={saved ? "Saved password" : "Password"} autoComplete="current-password"
                value={active.password} onChange={(e) => onPassword(e.target.value)}
                onBlur={() => commitPassword()}
                onKeyDown={e => { if (e.key === "Enter") { e.preventDefault(); commitPassword(); } }} />
              <button type="button" className="button picker-password-set" disabled={active.password === committedPassword.current}
                title="Use this password for this window"
                onClick={() => commitPassword()}>Set</button>
            </span>
            <span className="hint">Set, Enter or leaving the field applies it for this window. It is never saved.</span>
          </label> : <button className="button" onClick={() => setOverride(true)}>Use a different password</button>}
          {saved && showPassword && <button className="button" onClick={() => { onPassword(""); commitPassword(""); setOverride(false); }}>Use saved password</button>}
          </>}
          {!hasConnection && <p className="hint">Choose a connection to work with a server.</p>}
          {note && <p className="hint picker-note" role="status">{note}</p>}
          {hasConnection && privileges?.report?.account && <p className="hint picker-account">Connected as {privileges.report.account}</p>}
          <div className="picker-actions">
            {onAdd && <button type="button" className="button picker-new" onClick={() => { closePopovers(); onAdd(); }}>
              <Icon name="plus" size={14} /> New connection…</button>}
            <button type="button" className="button picker-manage" onClick={() => { closePopovers(); onManage(); }}>Manage connections…</button>
            {hasConnection && privileges && onAccount && <button type="button" className="button picker-account-button" aria-haspopup="dialog"
              onClick={() => { closePopovers(); onAccount(); }}>Account and privileges…</button>}
          </div>
        </div>
      </Popover>
    </div>
  );
}

// ---- Connect through SSH (myflames/ssh_tunnel.py) ----------------------------
//
// A connection can reach its server through an SSH tunnel that the backend
// opens with the system ssh and the user's own ~/.ssh/config, keys and agent.
// Host and Port then name the database as the SSH host reaches it.

/** The SSH fields of a connection as they are sent (pasted spaces dropped),
 * or none for a direct connection: SSH user and port count only with a host. */
export function sshFields(c: Partial<Connection>): Pick<Connection, "ssh_host" | "ssh_user" | "ssh_port"> {
  const host = trimPasted(c.ssh_host || "");
  if (!host) return {};
  const user = trimPasted(c.ssh_user || ""), port = Number(c.ssh_port) || 0;
  return { ssh_host: host, ...(user ? { ssh_user: user } : {}), ...(port ? { ssh_port: port } : {}) };
}
/** What is wrong with the SSH fields, as the server checks them
 * (ssh_tunnel.ssh_fields), or "". */
export function sshProblem(c: Partial<Connection>): string {
  const host = trimPasted(c.ssh_host || ""), user = trimPasted(c.ssh_user || ""), port = Number(c.ssh_port) || 0;
  if (!host) return user || port ? "Enter the SSH host, or clear SSH user and SSH port." : "";
  if (host.includes("@")) return "Enter the SSH user in SSH user, not in SSH host.";
  if (/[:/]/.test(host)) return "Enter only the SSH host name or alias in SSH host, and the port in SSH port.";
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]{0,252}$/.test(host))
    return "SSH host: letters, digits, dots, hyphens and underscores, not starting with a hyphen.";
  if (user && !/^[A-Za-z0-9_][A-Za-z0-9._@-]{0,127}$/.test(user))
    return "SSH user: letters, digits, dots, hyphens, underscores or @, not starting with a hyphen or @.";
  if (port && !(Number.isInteger(port) && port >= 1 && port <= 65535)) return "Enter an SSH port from 1 to 65535, or leave it empty.";
  return "";
}
