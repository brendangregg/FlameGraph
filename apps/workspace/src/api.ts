import type { HostFamily, HostNoSession, HostResponse, Recording, RecordingState, TracePlan, TraceReadiness } from "./hostTypes";
import type { ChartData } from "./charts/core/types";
import type { SshConnection } from "./filesApi";

export type View =
  | "flamegraph"
  | "tree"
  | "bargraph"
  | "workbench"
  | "stats";
export type Finding = {
  text: string;
  severity: string;
  /** Sidecar category: full_scan, filesort, temp_table, … */
  category?: string;
  node_ids?: string[];
  node_labels?: string[];
};
export type Suggestion = { action: string; why?: string; severity: string };
export type Analysis = {
  schema_version: string;
  source: { engine?: string };
  plan_summary: {
    /** Null when the plan carries no measurement (sidecar 1.4). */
    total_time_ms: number | null;
    rows_sent: number | null;
    rows_examined_estimate: number | null;
    operator_count: number;
  };
  executive_summary: string;
  primary_action?: { ref: string };
  warnings: Finding[];
  suggestions: Suggestion[];
  query?: { raw?: string };
  /** Sidecar teach hooks; the workspace leaves `query_sql` to Export JSON. */
  teach_hooks?: (Record<string, unknown> & { query_sql?: string })[];
};
export type Operator = {
  node_id: string;
  label: string;
  depth: number;
  self_time_ms: number;
  total_time_ms: number;
  rows: number;
  loops: number;
  details: Record<string, unknown>;
  parent_id?: string | null;
  children?: string[];
};
export type Plan = {
  id: string;
  name: string;
  raw: string;
  analysis: Analysis;
  operators: Operator[];
  query: string;
  teach_hooks?: TeachHook[];
  capture?: Capture;
  notes?: string;
  /** chart-data-2.0 for the full tree (the bundle also reads 1.0); drawn in-page by PlanChart. */
  chart_data?: ChartData;
};
/** Existing /api/report export endpoint. Stats is app UI, not a chart renderer. */
export type PlanReportRequest = {
  plan: string;
  query?: string;
  view?: Exclude<View, "stats">;
  hide_literals?: boolean;
  format?: "html" | "json";
  /** Preserve the original sidecar's collected evidence on a JSON export. */
  analysis?: Analysis;
};

export type Comparison = {
  analysis: {
    before: { total_time_ms: number; timing_available?: boolean; timing_basis?: string };
    after: { total_time_ms: number; timing_available?: boolean; timing_basis?: string };
    deltas: MatchDelta[];
    summary: {
      timing_available?: boolean;
      timing_comparable?: boolean;
      time_delta_ms: number;
      time_delta_pct: number | null;
      regressions: number;
      improvements: number;
      unchanged?: number;
      unmeasured?: number;
      not_comparable?: number;
    };
  };
  html: string;
};
/** A failed API request. `code` is a machine-readable reason when the server sends one. */
export class ApiError extends Error {
  status: number;
  code: string;
  data: Record<string, unknown>;
  constructor(message: string, status: number, data: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = typeof data.code === "string" ? data.code : "";
    this.data = data;
  }
}
/** True when a request was refused because no MySQL or MariaDB command-line
 * client is available (connector.py ClientMissingError); the workspace answers
 * it with the ClientMissingNotice and the Client tools dialog. */
export function isClientMissing(error: unknown): boolean {
  return error instanceof ApiError && error.code === "client-missing";
}
/** True when the client ran but lacks the authentication plugin the server's
 * account needs; the workspace shows the same notice as client-missing, with
 * the server's own text instead of the generic sentence. */
export function isClientAuthPlugin(error: unknown): boolean {
  return error instanceof ApiError && error.code === "client-auth-plugin";
}
/** The client refusal code of a failed request, or "" for any other error. */
export function clientMissingCode(error: unknown): "client-missing" | "client-auth-plugin" | "" {
  if (isClientMissing(error)) return "client-missing";
  if (isClientAuthPlugin(error)) return "client-auth-plugin";
  return "";
}

// ---- Client tools (which MySQL/MariaDB program runs each job) ---------------
// client-tools-1.0 (docs/DEVELOPER_REFERENCE.md): one resolver answers which
// program runs queries, dumps, restores and MySQL Shell jobs for the server in
// use; every surface shows that one answer.

export type ClientToolsEngine = "mysql" | "mariadb";
export type ClientToolsOrigin = "bundled" | "homebrew" | "macports" | "mysql-installer" | "workbench" | "mariadb-installer" | "system" | "path" | "folder";
export type ClientToolsReason = "chosen" | "series" | "newer" | "older" | "unknown_server" | "other_engine" | "newest";
export type ClientToolsRole = "client" | "dump" | "load" | "backup" | "shell";
export type ClientToolsProgram = { path: string; realpath: string; version: string };
/** One installation of an engine's client tools found on this computer. */
export type ClientToolsInstallation = {
  /** Stable id: "<engine>:<realpath folder>" ("bundled" is never a key). */
  key: string;
  engine: ClientToolsEngine;
  version: string;
  series: string;
  /** The realpath folder; found_in is where it was found (a PATH entry, a
   * common folder or the bundled folder). */
  folder: string;
  found_in: string;
  origin: ClientToolsOrigin;
  origin_label: string;
  bundled: boolean;
  has_auth_plugins: boolean;
  /** "mysql", "mysqldump", "mariadb", "mariadb-dump", … */
  programs: Record<string, ClientToolsProgram>;
  /** Engines whose Settings choice is this installation ([] when automatic). */
  chosen_for: ClientToolsEngine[];
};
export type ClientToolsShell = { path: string; realpath: string; version: string; origin: ClientToolsOrigin; origin_label: string };
/** The program the resolver picked for one role on the server in use. */
export type ClientToolUse = {
  role: ClientToolsRole; program: string; path: string; version: string; engine: ClientToolsEngine;
  /** Installation.key, null for a shell. */
  installation: string | null;
  origin: ClientToolsOrigin; origin_label: string; bundled: boolean;
  reason: ClientToolsReason;
  /** e.g. the older-than-server sentence. */
  warning: string | null;
};
export type ClientToolMissing = { role: ClientToolsRole; program: string; text: string };
/** The stored Settings choice of one engine; a kept error names why a stored
 * choice cannot be used now (never silently replaced). */
export type ClientToolsChoice = { path: string | null; installation: string | null; error: string | null };
export type ClientToolsUsed = {
  client: ClientToolUse | null; dump: ClientToolUse | null; load: ClientToolUse | null;
  backup: ClientToolUse | null; shell: ClientToolUse | null;
  missing: ClientToolMissing[]; notes: string[];
};
export type ClientToolsServerRead = "not-read" | "remembered" | "read";
export type ClientTools = {
  schema_version: "client-tools-1.0";
  /** Sorted: engine, then version newest first, then search order. */
  installations: ClientToolsInstallation[];
  /** MySQL Shell copies, newest first. */
  shells: ClientToolsShell[];
  skipped: { path: string; reason: string }[];
  choice: { mysql: ClientToolsChoice; mariadb: ClientToolsChoice };
  /** Present only when the request names a connection (null: not read, or unreadable).
   * A remembered server carries no product. */
  server?: { engine: ClientToolsEngine; version: string; product?: string } | null;
  server_error?: { code: string; error: string } | null;
  /** How `server` came: "not-read" (nothing signed in; the roles are chosen
   * without server facts), "remembered" (a session the user opened already
   * identified it) or "read" (the request carried read_server: true). */
  server_read?: ClientToolsServerRead;
  used?: ClientToolsUsed;
};
// ---- Managed MySQL Shell (Settings > Client tools > MySQL Shell) ----------
// managed-shell-status-1.0 (docs/DEVELOPER_REFERENCE.md): the backend's
// managed_shell module downloads the pinned Oracle MySQL Shell into
// myflames's data folder on request; nothing is redistributed by myflames.
export type ShellJobState = "downloading" | "verifying" | "installing" | "done" | "failed" | "cancelled";
export type ManagedShellJob = {
  id: string; state: ShellJobState; version: string;
  received: number; total: number; elapsed_s: number; error: string | null;
  /** A failed/cancelled worker is still removing files; install rejoins it. */
  cleaning: boolean;
};
export type ManagedShellStatus = {
  schema_version: "managed-shell-status-1.0";
  supported: boolean;
  unsupported_reason: string | null;
  platform: string | null;
  pinned: { version: string; size: number; license: string; license_url: string; downloads_url: string } | null;
  installed: { path: string; version: string; origin: string; origin_label: string } | null;
  job: ManagedShellJob | null;
};
// Capture and erase the fragment as soon as this module loads. It is never
// written to storage, the DOM, a request URL, or the saved workspace.
let launchSecret = "";
let authentication: Promise<string> | null = null;
const SESSION_PROOF = "myflames.session-proof";
function sessionProof(): string {
  try { return window.localStorage.getItem(SESSION_PROOF) || ""; }
  catch { return ""; }
}
function captureLaunchSecret() {
  if (typeof window === "undefined") return;
  const secret = new URLSearchParams(window.location.hash.slice(1)).get("launch");
  if (secret) {
    launchSecret = secret;
    authentication = null;
  }
  if (window.location.hash) window.history.replaceState(null, "", window.location.pathname + window.location.search);
}
captureLaunchSecret();
/** The server's overload refusal (ui.py `_refuse_request`): a 503 written
 * before the request is read, so the launch secret never reached the server
 * and the attempt may be retried like one that got no answer. */
class OverloadRefusal extends Error {
  constructor() {
    super("The server is busy. Open the launch URL printed by myflames ui to try again.");
  }
}
export function authenticate(): Promise<string> {
  captureLaunchSecret();
  if (!authentication) {
    const body = JSON.stringify(launchSecret ? { secret: launchSecret } : {});
    const attempt = () => fetch("/api/auth/session", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Myflames-Bootstrap": "1", "X-Myflames-Token": sessionProof() }, body,
    }).then(async response => {
      // The overload refusal (ui.py _refuse_request) is written before the
      // request is read: the secret never reached the server, so a 503 does
      // not spend it and the attempt is retried like one without an answer.
      if (response.status === 503) throw new OverloadRefusal();
      // Any other answer means the launch secret reached the server: it is spent.
      launchSecret = "";
      const result = await response.json();
      if (!response.ok || typeof result.token !== "string" || !result.token)
        throw new ApiError(result.error || "Open the launch URL printed by myflames ui.", response.status, result);
      // Unlike cookies, this storage belongs to the exact origin including
      // its port. It is useful only together with the HttpOnly session cookie.
      try { window.localStorage.setItem(SESSION_PROOF, result.token); }
      catch { /* This tab still works when browser storage is unavailable. */ }
      return result.token;
    });
    // Retry only a failure that left the launch secret unread: fetch rejects
    // with TypeError when the server was still starting, restarting, or reset
    // the connection before reading the request, and the overload refusal is
    // a 503 the server writes before reading the request. Any other HTTP
    // answer spends the secret. The promise stays uncached after such a
    // failure so a later call tries again; a refusal (an ApiError) is final
    // and stays cached, failing every call the same way.
    let unanswered = false;
    const pending: Promise<string> = (async () => {
      let lastError: unknown;
      for (let tries = 0; tries < 3; tries++) {
        try {
          return await attempt();
        } catch (error) {
          if (!(error instanceof TypeError || error instanceof OverloadRefusal)) throw error;
          lastError = error;
          await new Promise((resolve) => setTimeout(resolve, 250));
        }
      }
      unanswered = true;
      throw lastError;
    })();
    authentication = pending;
    // Leave the promise uncached when every attempt failed without an answer,
    // so a later call tries again.
    pending.catch(() => {
      if (unanswered && authentication === pending) authentication = null;
    });
  }
  return authentication;
}
/** The installed myflames version, filled in by ui.py ("" under the Vite
 * dev server, where the placeholder is left as is). */
export function appVersion() {
  if (typeof document === "undefined") return "";
  const value =
    document.querySelector<HTMLMetaElement>('meta[name="myflames-version"]')
      ?.content || "";
  return value.startsWith("__") ? "" : value;
}
export async function api<T>(
  path: string,
  body: object | string,
  signal?: AbortSignal,
  keepalive = false,
): Promise<T> {
  const csrf = await authenticate();
  const response = await fetch(`/api/${path}`, {
    credentials: "same-origin",
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Myflames-Token": csrf,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
    signal,
    keepalive,
  });
  let result: Record<string, unknown> = {};
  try {
    result = await response.json();
  } catch {
    /* an empty or non-JSON error body keeps the generic message */
  }
  if (!response.ok)
    throw new ApiError(
      typeof result.error === "string"
        ? result.error
        : "The request failed. Try again.",
      response.status,
      result,
    );
  return result as T;
}
export function download(text: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const numberFormats = new Map<string, Intl.NumberFormat>();
/** The same text as value.toLocaleString(undefined, options), with one
 * formatter per options instead of one per call (building a formatter per
 * number was the largest cost of drawing a table of numbers). */
export function formatNumber(value: number, options: Intl.NumberFormatOptions) {
  const key = JSON.stringify(options);
  let format = numberFormats.get(key);
  if (!format) numberFormats.set(key, (format = new Intl.NumberFormat(undefined, options)));
  return format.format(value);
}
export function time(ms: number | null | undefined) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms > 0 && ms < 1) return `${(ms * 1000).toFixed(1)} µs`;
  return `${formatNumber(ms, { maximumFractionDigits: 2 })} ms`;
}
export function number(value: number | null | undefined) {
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  return formatNumber(value, { maximumFractionDigits: 0 });
}
export function safePreview(html: string) {
  // The iframe has an opaque origin. This policy also keeps report/plan content
  // from making external requests or submitting forms inside the preview.
  const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; form-action 'none'; base-uri 'none'">`;
  // Match a real <head> tag only: "<header ...>" must not swallow the policy,
  // because a meta in the body is ignored by every browser.
  const head = /<head(?:\s[^>]*)?>/i.exec(html);
  if (head) {
    const at = head.index + head[0].length;
    return html.slice(0, at) + policy + html.slice(at);
  }
  // No <head> tag: put the policy after a leading doctype and <html> tag when
  // they are present, else first. A parser treats a meta this early as head
  // content, so the policy still takes effect.
  const lead = /^(?:\s*<!doctype[^>]*>)?(?:\s*<html(?:\s[^>]*)?>)?/i.exec(html);
  const at = lead ? lead[0].length : 0;
  return html.slice(0, at) + policy + html.slice(at);
}

/** Register a sandboxed HTML preview with the local server so the iframe gets
 * its own HTTP CSP (including sandbox) instead of inheriting script-src 'self'. */
export async function createPreview(
  html: string,
  mode: "comparison" | "interactive" = "comparison",
  signal?: AbortSignal,
): Promise<string> {
  const result = await api<{ url: string }>("preview", { html, mode }, signal);
  return result.url;
}

export type TeachHook = {
  lesson: string;
  match: { short_label?: string };
  note: string;
};
export type DuckdbCapture = { route: "mariadb-plugin" | "alisql"; tables: string[]; other_tables: string[] };
/** Page-memory origin only. Never contains a saved password or grants. */
export type CaptureOrigin = { key: string; schema: string };
export type DuckdbProfileTarget = { connection: Connection; schema: string; query: string };
export type DuckdbProfilePreparation = {
  available: boolean;
  reason: string | null;
  route: "mariadb-plugin" | "alisql" | null;
  statement: string | null;
  tables: string[];
};
export function prepareDuckdbProfile(target: DuckdbProfileTarget, signal?: AbortSignal) {
  return api<DuckdbProfilePreparation>("live/duckdb-profile/prepare", target, signal);
}
export function importDuckdbProfile(text: string) {
  return api<{ plan: string }>("plan/duckdb-profile", { text });
}

export type Capture = {
  duckdb?: DuckdbCapture;
  raw: string;
  query: string;
  mode: string;
  engine: string;
  server_version: string;
  captured_at: string;
  runs: {
    total_time_ms: number | null;
    statistics: Record<string, number> | null;
    session_status_delta: Record<string, number>;
    plan: string;
  }[];
  measurements: {
    count: number;
    median_ms: number | null;
    min_ms: number | null;
    max_ms: number | null;
    stdev_ms: number | null;
  };
  schema: Record<string, unknown>;
  table_stats: Record<string, unknown>;
  variables: Record<string, unknown>;
  trace: {
    data: unknown;
    missing_bytes: number;
    insufficient_privileges: number;
  } | null;
  warnings: string[];
  conditions: string;
  /** Where the evidence came from: a digest, or a label such as
   * "mysqlsh-diagnostics" (import-shell). */
  source?: CaptureSource | string | null;
};
/** The digest source of a capture, or null for any other origin. */
export function digestSource(capture?: Capture | null): CaptureSource | null {
  const source = capture?.source;
  return source && typeof source === "object" && source.kind === "digest"
    ? source
    : null;
}
/** A capture started from a Performance Schema statement digest. */
export type CaptureSource = {
  kind: "digest";
  digest: string;
  schema: string | null;
};
export type Connection = {
  name: string;
  host: string;
  port: number;
  user: string;
  password?: string;
  database: string;
  ssl_mode: string;
  ssl_ca?: string;
  /** Selected saved profile; the server fills a remembered password from it. */
  profile_id?: string;
  /** Write safety (dbops.connection_safety): what the connection in use is
   * judged by. The server decides; a request never lowers the protection
   * (an unsaved connection is Production whatever it claims). */
  type?: ConnectionType;
  /** Refuse every write sent through myflames. */
  read_only?: boolean;
  /** Through an SSH tunnel (ssh_tunnel.py): the SSH host or ~/.ssh/config
   * Host alias; host and port are then the database as that host reaches it. */
  ssh_host?: string;
  /** SSH user; empty: User in ~/.ssh/config, else the local user name. */
  ssh_user?: string;
  /** SSH port; 0 or absent: Port in ~/.ssh/config, else 22. */
  ssh_port?: number;
  /** Topology discovery consent group ("" or absent means no group). */
  group?: string;
  /** Set on a Group connection (POST /api/connect): the connection group this
   * connection is the active member of. Part of the connection's identity. */
  group_name?: string;
};
/** Production asks before every write; Development only before risky ones. */
export type ConnectionType = "production" | "development";
export type Profile = Connection & {
  id: string;
  group?: string;
  remember_password?: boolean;
  has_saved_password?: boolean;
  secret_backend?: string;
  secret_backend_label?: string;
  /** Evidence from earlier reads (server and cluster identity, recorded_at); never a secret. */
  topology_identity?: Record<string, unknown>;
};

export type ConnectionGroupReadOutcome = "read" | "failed" | "not_reached";
export type ConnectionGroupReadItem = {
  id: string;
  name: string;
  type?: ConnectionType | string;
  outcome: ConnectionGroupReadOutcome;
  message?: string | null;
};
export type ConnectionGroupSuggestion = {
  id: string;
  name: string;
  type?: ConnectionType | string;
  address: string;
  group?: string;
  evidence: string;
  evidence_text: string;
};
export type ConnectionGroupJoin = {
  group: string;
  evidence: string;
  evidence_text: string;
};
export type ConnectionGroup = {
  name: string;
  read: ConnectionGroupReadItem[];
  suggestions: ConnectionGroupSuggestion[];
  join: ConnectionGroupJoin[];
  suggested_name?: string;
};

// ---- Group connections (POST /api/connect, /api/profiles/groups/*) -----------
// A connection group opened as one Group connection (ui._connect_response):
// the reply is the active member's connection/test discovery plus
// group_connection. Live member facts are read for the other members only on
// an explicit open or Refresh (probe_members: true).

/** The safety a group member or a whole Group connection is judged by. */
export type GroupSafety = { type: ConnectionType; read_only: boolean };
export type GroupConnectionMember = {
  profile_id: string;
  profile_name: string;
  host: string;
  port: number;
  safety: GroupSafety;
  /** Live facts; null when the member was not probed or could not be read. */
  server_uuid: string | null;
  role: string | null;
  state: string | null;
  reachable: boolean | null;
};
export type GroupConnection = {
  group_name: string;
  /** The strictest member type (the backend computes it); read_only is the active member's own. */
  effective_safety: GroupSafety;
  active_member_profile_id: string;
  primary_profile_id: string | null;
  members: GroupConnectionMember[];
};
/** POST /api/connect: the active member's discovery plus group_connection.
 * With allowUnreachable and no member answering, only group_connection. */
export type GroupConnectResult = {
  version?: string;
  engine?: string;
  flavor?: string;
  product?: string;
  schemas?: string[];
  databases?: string[];
  databases_truncated?: boolean;
  databases_error?: string;
  through_ssh?: string;
  group_connection: GroupConnection;
};
/** Open a connection group as one Group connection. probe (an explicit open
 * or Refresh) logs in to the other members; without it only the active
 * member is read. allowUnreachable (Topology's Cluster actions) opens the
 * topology even when the active member does not answer: the first member
 * that answered the probe becomes active, and when none answered every
 * member reports reachable false. */
export function openConnectionGroup(
  name: string,
  options: { activeMember?: string; probe?: boolean; allowUnreachable?: boolean } = {},
  signal?: AbortSignal,
) {
  return api<GroupConnectResult>("connect", {
    group_name: name,
    ...(options.activeMember ? { active_member_profile_id: options.activeMember } : {}),
    ...(options.probe ? { probe_members: true } : {}),
    ...(options.allowUnreachable ? { allow_unreachable: true } : {}),
  }, signal);
}
/** One connection group, as connection_groups.list_groups reports it. */
export type ProfileGroup = {
  name: string;
  profile_ids: string[];
  count: number;
  /** The strictest member type: any Production member makes it production. */
  type: ConnectionType;
  /** True only when every member is read-only. */
  read_only: boolean;
};
export type GroupSaveResult = {
  group: string;
  name: string;
  profile_ids: string[];
  updated: string[];
  groups: ProfileGroup[];
  /** The whole saved-connections list after the edit (never a password). */
  profiles: Profile[];
  /** The whole saved SSH connection list after the edit (never a secret); absent from an older backend. */
  ssh_connections?: SshConnection[];
};
/** Create or edit one connection group (rename with previousName); the saved
 * connections of members that leave the group stay. sshIds, when given, are
 * exactly the group's SSH members; without it SSH membership stays. */
export function saveConnectionGroup(name: string, profileIds: string[], previousName?: string, signal?: AbortSignal, sshIds?: string[]) {
  return api<GroupSaveResult>("profiles/groups/save", {
    name,
    profile_ids: profileIds,
    ...(sshIds ? { ssh_ids: sshIds } : {}),
    ...(previousName ? { previous_name: previousName } : {}),
  }, signal);
}
/** Delete one connection group; its saved connections stay. */
export function deleteConnectionGroup(name: string) {
  return api<{ deleted: boolean; group: string; name: string; updated: string[]; groups: ProfileGroup[]; profiles: Profile[]; ssh_connections?: SshConnection[] }>(
    "profiles/groups/delete", { name });
}
/** The groups of a saved-connections list, as connection_groups.list_groups
 * computes them (the picker lists groups beside saved connections). */
export function profileGroups(profiles: Pick<Profile, "id" | "group" | "type" | "read_only">[]): ProfileGroup[] {
  const byName = new Map<string, ProfileGroup>();
  for (const p of profiles) {
    const name = (p.group || "").trim();
    if (!name) continue;
    let group = byName.get(name);
    if (!group) byName.set(name, (group = { name, profile_ids: [], count: 0, type: "development", read_only: true }));
    group.profile_ids.push(p.id);
    group.count += 1;
    if (p.type !== "development") group.type = "production";
    if (p.read_only !== true) group.read_only = false;
  }
  return [...byName.values()].sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.name.localeCompare(b.name));
}

// ---- Audit trail of server writes (dbops.py, /api/audit/*) ------------------

/** pending: written before sending, never finished; unknown: interrupted
 * after the statement may have reached the server. */
export type AuditStatus = "pending" | "ok" | "error" | "declined" | "refused" | "unknown" | "stopped";
/** One audit-1.0 record: statements as stored (redacted), never a password. */
export type AuditRecord = {
  id: string;
  attempted_at: string;
  finished_at: string | null;
  status: AuditStatus;
  outcome: string | null;
  outcome_unknown: boolean;
  surface: "ui" | "cli";
  os_user: string;
  operation: string;
  connection: {
    profile_id: string | null;
    profile_name: string | null;
    type: string | null;
    read_only: boolean | null;
    host: string | null;
    port: number | null;
    user: string | null;
    /** The SSH target ("deploy@bastion:2222") of a connection through SSH. */
    ssh?: string | null;
    engine: string | null;
    server_version: string | null;
  };
  statements: string[];
  target: unknown;
  verified: unknown;
  policy: unknown;
  error_code: number | null;
  message: string | null;
  rows_affected: number | null;
  after: unknown;
  duration_ms: number | null;
};
export type AuditReport = {
  schema_version: "audit-1.0";
  retention_days: number;
  records: AuditRecord[];
  /** Older records match the filters (list with `before`: the last id). */
  has_more?: boolean;
};
export type AuditExport = { format: "json" | "csv"; content: string; mime: string; filename: string };

export type AuditObject =
  | { kind: "parameter"; key: string }
  | { kind: "account"; key: { name: string; host: string; role: boolean } }
  | { kind: "index"; key: { schema: string; table: string; index: string } };
/** One local SQLite lookup. No database connection or server read. */
export function readObjectAudit(server: string, object: AuditObject, signal?: AbortSignal, ssh?: { host: string; user: string; port: number }) {
  return api<{ schema_version: "audit-1.0"; records: AuditRecord[] }>("audit/object", { server, ...(ssh ? { ssh } : {}), ...object }, signal);
}

/**
 * Record that a write's confirmation was cancelled (Cancel or Escape):
 * nothing was sent. *statements* are the ones the sheet would have sent and
 * *connection* the same identity the write would have used. A *reviewToken*
 * the sheet holds is sent as the body's top-level review_token (never inside
 * *target*, which is written to the audit trail), so the server cancels that
 * review. Best effort: a failure to record never keeps the sheet open.
 */
export function recordDeclined(operation: string, statements: string[], connection: Connection, target?: Record<string, unknown>, reviewToken?: string) {
  return api<{ audit_id: string; status: "declined" }>("audit/declined", {
    operation, statements, connection, target,
    ...(reviewToken ? { review_token: reviewToken } : {}),
  }).catch(
    () => null,
  );
}

/**
 * Give back a review token the workspace will not use: a newer plan replaced
 * the one it came with, or a dialog closed without confirming. The server
 * forgets the review and records nothing in the audit trail. Best effort: a
 * failure is swallowed and the caller never waits on the answer.
 */
export function revokeReview(reviewToken?: string) {
  if (!reviewToken) return;
  void api<{ revoked: boolean }>("review/revoke", { review_token: reviewToken }).catch(() => null);
}
/** Where remembered passwords go on this computer. Never contains secrets. */
export type SecretStore = {
  backend: string;
  label: string;
  available: boolean;
  error?: string;
};
export type EvidenceKind = "sessions" | "innodb" | "locks" | "watch";
export type InvestigationEvidence = {
  id: string;
  kind: EvidenceKind;
  captured_at: string;
  title: string;
  text: string;
  data: Record<string, unknown> | null;
  data_trimmed?: boolean;
  text_trimmed?: boolean;
  note?: string;
};
export type InvestigationEvidenceSummary = {
  id: string;
  kind: EvidenceKind;
  captured_at: string;
  title: string;
  data_trimmed?: boolean;
  text_trimmed?: boolean;
  note?: string;
};
export type Bundle = {
  schema_version: "investigation-1.0";
  id?: string;
  name: string;
  notes: string;
  tags: string[];
  baseline_id: string;
  plans: {
    id: string;
    name: string;
    raw: string;
    notes?: string;
    capture?: Capture;
  }[];
  evidence?: InvestigationEvidence[];
  updated_at?: string;
};
/**
 * investigation-summary-1.0: one row of `investigations/list`. Everything
 * Home and Library show, without the saved plans; `getInvestigation` returns
 * the complete bundle for Open, Compare and Export.
 */
export type InvestigationSummary = Omit<Bundle, "schema_version" | "plans" | "evidence"> & {
  schema_version: "investigation-summary-1.0";
  id: string;
  plans: { id: string; name: string; capture?: { mode?: string | null } }[];
  evidence?: InvestigationEvidenceSummary[];
};
export type WatchReport = {
  schema_version: "watch-1.0";
  engine?: string | null;
  server_version?: string | null;
  server_product?: string | null; server_base?: string | null;
  threads_running: number | null;
  longest_statement: {
    id: number;
    seconds: number;
    user: string | null;
    db: string | null;
  } | null;
  /** Seconds an InnoDB transaction has waited for its row lock (trx_wait_started), never a running time. */
  longest_lock_wait: {
    id: number;
    seconds: number;
  } | null;
  /** A statement waiting for a metadata or table lock: seconds are how long the statement has run. */
  longest_waiting_statement?: {
    id: number;
    seconds: number;
    state: string;
  } | null;
  read_at: string;
  reason?: string | null;
  errors: {
    threads_running: string | null;
    longest_statement: string | null;
    longest_lock_wait: string | null;
    longest_waiting_statement?: string | null;
  };
  notes: string[];
};
export type InvestigationCursor = { updated_at: string; id: string };
/** investigation-list-1.0: newest first; `next_cursor` is null on the last page. */
export type InvestigationPage = {
  schema_version: "investigation-list-1.0";
  items: InvestigationSummary[];
  next_cursor: InvestigationCursor | null;
};
/** One page of saved investigations (1 to 50), filtered like Library's search. */
export function listInvestigations(limit: number, cursor: InvestigationCursor | null = null,
  search = "", signal?: AbortSignal) {
  return api<InvestigationPage>("investigations/list", { limit, cursor, search }, signal);
}
/** The complete saved bundle; a bundle read from a file is already complete. */
export function getInvestigation(item: InvestigationSummary | Bundle, signal?: AbortSignal): Promise<Bundle> {
  return item.schema_version === "investigation-1.0" ? Promise.resolve(item) :
    api<Bundle>("investigations/get", { id: item.id }, signal);
}
/**
 * The analysis as Export JSON writes it. `/api/analyze` sends the SQL once
 * (`query.raw`) instead of in every teach hook; the exported sidecar keeps
 * `query_sql` on each hook, as the CLI's does.
 */
export function exportedAnalysis(analysis: Analysis): Analysis {
  const sql = analysis.query?.raw;
  if (!sql || !Array.isArray(analysis.teach_hooks)) return analysis;
  return {
    ...analysis,
    teach_hooks: analysis.teach_hooks.map((hook) =>
      "query_sql" in hook ? hook : { ...hook, query_sql: sql }),
  };
}
export type MatchDelta = {
  before_node_id: string | null;
  after_node_id: string | null;
  before_label: string;
  after_label: string;
  short_label: string;
  classification: string;
  measured?: boolean;
  matching: { method: string; confidence: string; status: string };
  self_time_ms: {
    before_measured?: boolean;
    after_measured?: boolean;
    before: number | null;
    after: number | null;
    change_pct: number | null;
  };
  rows?: {
    before: number | null;
    after: number | null;
    change_pct: number | null;
  };
};
export type IndexHint = {
  status: "no_predicate" | "suggestion" | "covered" | "not_explainable" | "unknown";
  reason: string;
  table?: string;
  schema?: string;
  columns?: string[];
  index?: string;
  ddl?: string;
  caveats?: string;
};
export function indexSuggestion(connection: Connection, digest: string, schema: string | null, signal?: AbortSignal) {
  return api<IndexHint>("live/index-suggestion", { connection, digest, schema }, signal);
}

export type TopStatement = {
  /** Text-only advice computed with the report, requiring no extra read. */
  index_hint?: IndexHint;
  digest: string | null;
  digest_text: string | null;
  schema: string | null;
  count: number;
  total_ms: number;
  avg_ms: number;
  max_ms: number;
  rows_examined: number;
  rows_sent: number;
  examined_per_sent: number | null;
  no_index_used: number;
  no_good_index_used: number;
  tmp_disk_tables: number;
  tmp_tables?: number;
  lock_time_ms?: number;
  sort_merge_passes: number;
  sample_text: string | null;
  sample_truncated: boolean;
  /** True when the server replaced a credential in the sample with [redacted]. */
  sample_redacted?: boolean;
  first_seen: string | null;
  last_seen: string | null;
  flags: string[];
  /** Why Explain and Run analysis refuse this statement, or null. The
   * server applies capture's own SELECT-only rule. */
  capture_problem?: string | null;
  analysis_sql?: string | null;
  analysis_warning?: string | null;
  /** Workload attribution counters (absent in older replies): executions
   * that joined a later table with a full scan or a range check for each
   * row, and executions whose first table was scanned. */
  select_full_join?: number;
  select_range_check?: number;
  select_scan?: number;
  /** With a table filter: how the digest text names the table (a text match, not proof). */
  table_match?: { schema: string; table: string; kind: "qualified" | "unqualified"; label: string };
  /** Origin source e.g. "mysql.slow_log" or "performance_schema" */
  source?: string;
  /** Read against the whole server (top-1.0 with server context; absent in
   * older replies and the Full analysis): SUM_CPU_TIME and the quantiles
   * (upper bounds of the histogram bucket), null where the server has no such
   * column (MariaDB, older MySQL). */
  cpu_ms?: number | null;
  p95_ms?: number | null;
  p99_ms?: number | null;
  p999_ms?: number | null;
  /** First seen in the last 24 hours, decided on the server; false while the
   * counters cover a day or less (then every statement would be new). */
  new?: boolean;
};
/** What a digest list covers: uptime, the oldest FIRST_SEEN listed, the
 * overflow row (DIGEST IS NULL) and Performance_schema_digest_lost. */
export type TopCoverage = {
  /** Whole digest table's oldest FIRST_SEEN, regardless of the display threshold (with_identity only). */
  oldest_first_seen?: string | null;
  uptime_s: number | null;
  first_seen: string | null;
  digest_lost: number | null;
  overflow: { executions: number; total_ms: number } | null;
  /** The oldest FIRST_SEEN of the whole digest table when it began more than
   * an hour after the server started (reset, or statements began later). */
  counting_since?: string | null;
};
/** Digest rows summed: the whole digest table (totals) or the rows a list
 * does not hold (others). */
export type TopTotals = { digests: number; total_ms: number; executions: number };
/** One bucket of a statement's latency histogram (digest-histogram-1.0);
 * high_ms is null for the open-ended last bucket. */
export type DigestHistogramBucket = { bucket: number; low_ms: number; high_ms: number | null; count: number };
export type DigestHistogram = {
  schema_version: "digest-histogram-1.0";
  engine: string;
  server_version: string | null;
  flavor?: string;
  server_product?: string | null; server_base?: string | null;
  schema: string | null;
  digest: string;
  available: boolean;
  reason: string | null;
  buckets: DigestHistogramBucket[];
};
/** Read-only metadata for names found in statement text, not proof of access. */
export type DigestTable = {
  schema: string | null;
  name: string;
  found: boolean;
  type: "table" | "view" | "system view" | "sequence" | null;
  engine: string | null;
  rows_estimate: number | null;
  data_bytes: number | null;
  index_bytes: number | null;
  indexes: { name: string; unique: boolean; columns: string[]; visible: boolean | null }[];
};
export type DigestTables = {
  schema_version: "digest-tables-1.0";
  method: "statement text";
  tables: DigestTable[];
  notes: string[];
};
/** Orders of Top statements: the four rankings plus the workload attribution
 * filters (only digests whose counter is above zero). */
export type TopOrder =
  | "total"
  | "time"
  | "avg"
  | "examined"
  | "rows"
  | "count"
  | "exec_count"
  | "full_join"
  | "scan"
  | "scans"
  | "no_index"
  | "tmp_tables"
  | "locks";
export type TopTable = { schema: string; table: string };
/** top-1.0 text_limits: why a listed statement's sample or digest text was
 * cut. Names the startup parameter behind it, its current value, a suggested
 * value, and the estimated extra Performance Schema memory (estimate_basis:
 * "measured", "formula", or the reason there is no estimate). Null when
 * nothing listed was cut. */
export type TopTextLimitPart = {
  cut_rows: number;
  suggested: number | null;
  /** Digest only: each parameter's new value, the suggestion or its own value when already larger. */
  suggested_values?: Record<string, number> | null;
  estimate_bytes: number | null;
  estimate_basis: string | null;
};
export type TopTextLimits = {
  sql_text: (TopTextLimitPart & { name: string; value: number }) | null;
  /** Digest text is limited by the smaller of the two values; raise both. */
  digest: (TopTextLimitPart & { names: string[]; values: Record<string, number | null> }) | null;
  /** MySQL 8.0+: SET PERSIST_ONLY stages the change for the next start. */
  persist_only: boolean;
};
export type TopReport = {
  schema_version: "top-1.0";
  engine: string;
  server_version: string;
  server_product?: string | null; server_base?: string | null;
  order: string;
  notes: string[];
  statements: TopStatement[];
  limit?: number;
  schema?: string | null;
  /** The table filter the list was read with, or null. */
  table?: TopTable | null;
  coverage?: TopCoverage;
  /** With a table filter: the label, its caveats and how many digests were checked. */
  match?: { label: string; caveats: string[]; candidates: number; capped: boolean };
  /** Every digest row of the server (null when unread). */
  totals?: TopTotals | null;
  /** The digests this list does not hold, or null when it holds them all. */
  others?: TopTotals | null;
  /** MySQL with SUM_CPU_TIME: whether the events_statements_cpu consumer is
   * on (null: unread); null itself on MariaDB or without the column. */
  cpu?: { collected: boolean | null } | null;
  /** Which startup parameter cut sample or digest text and what raising it
   * costs (null when nothing listed was cut, or in older replies). */
  text_limits?: TopTextLimits | null;
};
export type RunningStatement = {
  id: number;
  user: string | null;
  host: string | null;
  db: string | null;
  command: string;
  time_s: number | null;
  state: string | null;
  info: string | null;
  explainable: boolean;
};
export type RunningReport = {
  schema_version: "running-1.0";
  engine: string;
  source: string;
  notes: string[];
  statements: RunningStatement[];
};
export type ConnectionPlan = {
  raw: string;
  mode: "explain" | "analyze-partial";
  connection_id: number;
  query: string;
  warnings: string[];
  capture: Capture;
};
/** locks-1.0: one row lock, as data_locks (MySQL) or INNODB_LOCKS (MariaDB) reports it. */
export type RowLock = {
  lock_id: string | null;
  trx_id: string | null;
  connection_id: number | null;
  schema: string | null;
  table: string | null;
  partition: string | null;
  index: string | null;
  lock_type: string | null;
  mode: string | null;
  status: string | null;
  lock_data: string | null;
  lock_data_truncated: boolean;
  lock_data_missing: boolean;
  mode_label: string;
  explain: string;
};
export type LockEdge = {
  kind: "row" | "metadata";
  reason: "granted" | "queued";
  lock: {
    lock_type?: string | null;
    mode?: string | null;
    mode_label?: string | null;
    object_type?: string | null;
    schema?: string | null;
    table?: string | null;
    index?: string | null;
    lock_data?: string | null;
  };
  wait_s: number | null;
  statement_s: number | null;
  certain?: boolean;
};
export type LockNode = {
  key: string;
  connection_id: number | null;
  trx_id: string | null;
  user: string | null;
  host: string | null;
  db: string | null;
  command: string | null;
  state: string | null;
  time_s: number | null;
  query: string | null;
  statement_token?: string | null;
  info_omitted?: boolean;
  last_statement: string | null;
  idle_in_transaction: boolean;
  trx_state: string | null;
  trx_age_s: number | null;
  rows_locked: number | null;
  root: boolean;
  cycle: boolean;
  blocked_count: number;
  kill: { query: string | null; connection: string } | null;
  waits_for: LockEdge[] | null;
  blocked: LockNode[];
  repeat?: boolean;
  truncated?: boolean;
  omitted_branches?: number;
  truncation_reason?: "depth";
  /** locks-1.1: the fingerprint sent with a Kill, and whether this account may end it. */
  trx_started?: string | null;
  rows_modified?: number | null;
  ps_thread_id?: number | null;
  kill_allowed?: boolean | null;
  xa_prepared?: XaPrepared | null;
  /** locks-1.1: "multi" means the open transaction spans more than the running
   * statement, so KILL QUERY leaves it open with its locks; "statement" is a
   * single autocommit statement; null when unknown. */
  trx_scope?: "multi" | "statement" | null;
  /** Where trx_scope comes from; "timing" means the transaction started at
   * least 2 s before the running statement. */
  trx_scope_source?: "performance_schema" | "earlier_changes" | "timing" | null;
};
/** A prepared XA transaction (MySQL): ending its session releases nothing; XA COMMIT or XA ROLLBACK does. */
export type XaPrepared = { xid: string | null; commit: string | null; rollback: string | null };
export type LockTransaction = {
  trx_id: string;
  state: string | null;
  started: string | null;
  age_s: number | null;
  connection_id: number | null;
  wait_s: number | null;
  rows_locked: number | null;
  rows_modified: number | null;
  lock_structs: number | null;
  tables_locked: number | null;
  isolation_level: string | null;
  user: string | null;
  host: string | null;
  db: string | null;
  command: string | null;
  time_s: number | null;
  current_statement: string | null;
  statement_token?: string | null;
  info_omitted?: boolean;
  last_statement: string | null;
  query_truncated: boolean;
  idle_in_transaction: boolean;
  /** locks-1.1: see LockNode.trx_scope. */
  trx_scope?: "multi" | "statement" | null;
  trx_scope_source?: "performance_schema" | "earlier_changes" | "timing" | null;
};
export type MetadataLock = {
  object_type: string | null;
  schema: string | null;
  name: string | null;
  lock_type: string | null;
  short: string | null;
  duration: string | null;
  status: string | null;
  connection_id: number | null;
  explain: string;
};
export type DeadlockLock = {
  lock_type: string;
  schema: string | null;
  table: string | null;
  index: string | null;
  mode: string;
  mode_label: string;
  explain: string;
  waiting: boolean;
  records: {
    heap_no: number;
    supremum: boolean;
    as_signed_int: number | null;
    fields: { hex: string | null; asc: string | null }[];
  }[];
};
export type Deadlock = {
  detected_at: string | null;
  victim: number | null;
  victim_trx_id: string | null;
  raw: string;
  raw_truncated: boolean;
  transactions: {
    n: number;
    trx_id: string | null;
    connection_id: number | null;
    user: string | null;
    host: string | null;
    active_s: number | null;
    statement: string | null;
    row_locks: number | null;
    holds: DeadlockLock[];
    waiting_for: DeadlockLock | null;
    victim: boolean;
  }[];
};
export type LocksReport = {
  /** Server observed while reading the report; absent in older reports. */
  server_identity?: KillServerIdentity;
  schema_version: "locks-1.0" | "locks-1.1";
  engine: string;
  /** mysql, percona or mariadb: Percona Server keeps engine "mysql". */
  flavor?: string | null;
  /** MySQL, Percona Server, Percona XtraDB Cluster or MariaDB. */
  server_product?: string | null; server_base?: string | null;
  server_version: string;
  captured_at: string;
  scope: "all" | "waits" | "deadlock";
  limit: number;
  capabilities: {
    performance_schema: boolean;
    process_privilege: boolean | null;
    transactions: boolean;
    row_locks: "all" | "waits_only" | "none";
    lock_waits: boolean;
    metadata_locks: boolean;
    mdl_instrument: boolean | null;
    last_statement: boolean;
    deadlock: boolean;
    data_locks_global_latch: boolean;
  };
  notes: string[];
  summary: {
    transactions: number;
    row_lock_waits: number;
    metadata_lock_waits: number;
    blocked_sessions: number;
    root_blockers: number;
    idle_in_transaction_blockers: number;
    longest_wait_s: number | null;
    oldest_transaction_s: number | null;
    row_locks: number;
    deadlock: boolean;
  };
  blocking_tree: LockNode[];
  blocking_tree_budget?: {
    node_limit: number; edge_limit: number; depth_limit: number;
    nodes: number; edges: number; omitted_roots: number; omitted_branches: number; truncated: boolean;
  };
  waits_truncated?: boolean;
  transactions: LockTransaction[];
  row_locks: RowLock[];
  row_locks_truncated: boolean;
  metadata_locks: {
    locks: MetadataLock[];
    waits: {
      waiting: MetadataLock;
      statement: string | null;
      statement_s: number | null;
      certain: boolean;
      blocked_by: { reason: string; lock: MetadataLock; statement: string | null }[];
      blocker_groups?: { group_id: number; reason: string; total: number; omitted: number }[];
      blockers_total?: number;
      blockers_omitted?: number;
      truncated?: boolean;
    }[];
    truncated: boolean;
    blocker_groups?: {
      id: number; object_type: string; schema: string | null; name: string | null;
      status: string; lock_type: string; locks: number; owners: number;
    }[];
    total_edges?: number;
    materialized_edges?: number;
    edge_limit?: number;
    totals_scope?: "collected_locks";
    waits_truncated?: boolean;
  };
  deadlock: Deadlock | null;
  /** locks-1.1 (absent in locks-1.0 reports). */
  ddl_waits?: DdlWait[];
  kill_privilege?: KillPrivilege | null;
  /** locks-1.1: whether INNODB_TRX was read for this report (absent: unknown). */
  trx_checked?: boolean;
};
/** locks-1.1: what this account may KILL, read from SHOW GRANTS (a hint; the server decides). */
export type KillPrivilege = {
  checked: boolean;
  user: string | null;
  account: string | null;
  can_kill_others: boolean | null;
  via: string | null;
  system_user: boolean | null;
  super_only?: boolean;
  error?: string;
};
/** A session that holds up a waiting DDL statement (exact, holding a lock, or likely). */
export type DdlBlocker = {
  connection_id: number | null;
  user: string | null;
  host: string | null;
  db: string | null;
  command: string | null;
  state: string | null;
  time_s: number | null;
  statement: string | null;
  statement_token?: string | null;
  info_omitted?: boolean;
  last_statement: string | null;
  ps_thread_id: number | null;
  trx_id: string | null;
  trx_scope?: "multi" | "statement" | null;
  trx_scope_source?: "performance_schema" | "earlier_changes" | "timing" | null;
  trx_state: string | null;
  trx_started: string | null;
  trx_age_s: number | null;
  rows_locked: number | null;
  rows_modified: number | null;
  idle_in_transaction: boolean;
  running: boolean;
  kill_allowed: boolean | null;
  xa_prepared: XaPrepared | null;
  reason: "holds" | "queued" | "chain" | "open_transaction";
  certain: boolean;
  locks: { lock_type: string | null; short: string | null; duration: string | null; status: string | null }[];
  started_before_ddl: boolean | null;
  via: number | null;
  waits_for: number[];
  culprit: boolean;
};
export type DdlWait = {
  connection_id: number;
  user: string | null;
  host: string | null;
  db: string | null;
  statement: string | null;
  kind: string;
  state: string | null;
  wait_s: number | null;
  object_type: string | null;
  schema: string | null;
  table: string | null;
  /** The table the statement names; differs from `table` when a foreign key or RENAME locks another one. */
  statement_schema?: string | null;
  statement_table?: string | null;
  requested: string | null;
  requested_short: string | null;
  precision: "exact" | "granted_locks" | "likely";
  blockers: DdlBlocker[];
  blockers_truncated: boolean;
  queued: {
    connection_id: number;
    user: string | null;
    host: string | null;
    statement: string | null;
    wait_s: number | null;
    lock_type: string | null;
    short: string | null;
    certain: boolean;
  }[];
};
/** kill-1.0: the answer of POST /api/live/kill (refusals are results, not errors). */
export type KillServerIdentity = { server_uuid: string } | { server_id: string; hostname: string; version: string };
export type KillExpect = {
  user: string | null;
  host: string | null;
  trx_started: string | null;
  ps_thread_id: number | null;
  connection_identity: string;
  server_identity: KillServerIdentity;
};
export type KillReview = { review_token: string; statements: string[]; expect: KillExpect; connection_id: number; mode: "connection" | "query" };
export function prepareKill(connection: Connection, connection_id: number, mode: "connection" | "query", expect: KillExpect, signal?: AbortSignal) {
  return api<KillReview>("live/kill/prepare", { connection, connection_id, mode, expect }, signal);
}
/** Only called after the user confirms the captured connection and server. */
export function killLockSession(connection: Connection, connection_id: number, mode: "connection" | "query", expect: KillExpect, review_token: string) {
  return api<KillResult>("live/kill", { connection, connection_id, mode, confirmed: true, expect, review_token });
}
export type BulkKillTarget = {
  connection_id: number;
  mode: "connection" | "query";
  expect: KillExpect;
};
export type BulkKillReview = {
  review_token: string;
  targets: BulkKillTarget[];
  mode: "connection" | "query";
  statements: string[];
};
export type BulkKillResult = {
  schema_version: "kill-bulk-1.0";
  total: number;
  killed: number;
  gone: number;
  refused: number;
  denied: number;
  errors: number;
  message: string;
  results: Array<{ connection_id: number; status: string; message: string }>;
};
export function prepareBulkKill(connection: Connection, targets: BulkKillTarget[], signal?: AbortSignal) {
  return api<BulkKillReview>("live/kill/bulk/prepare", { connection, targets, mode: targets[0]?.mode || "connection" }, signal);
}
export function killBulkSessions(connection: Connection, targets: BulkKillTarget[], review_token: string) {
  return api<BulkKillResult>("live/kill/bulk", { connection, targets, mode: targets[0]?.mode || "connection", confirmed: true, review_token });
}
export type TableColumnInfo = {
  name: string;
  type: string;
  nullable: boolean;
  default: string | null;
  key: string;
  extra: string;
};
export function fetchTableColumns(connection: Connection, schema: string, table: string) {
  return api<{ schema: string; table: string; columns: TableColumnInfo[] }>("live/table-columns", { connection, schema, table });
}
/** The latency histogram of one statement digest (MySQL only; read-only). */
export function readDigestTables(connection: Connection, schema: string | null, text: string, signal?: AbortSignal) {
  return api<DigestTables>("live/digest-tables", { connection, schema, text }, signal);
}

export function readDigestHistogram(connection: Connection, schema: string | null, digest: string, signal?: AbortSignal) {
  return api<DigestHistogram>("live/digest-histogram", { connection, schema, digest }, signal);
}
/** kill-1.0: the session as read just before the KILL was sent. */
export type KillTargetRead = {
  connection_id: number;
  user: string | null;
  host: string | null;
  command: string | null;
  state: string | null;
  info: string | null;
  statement_token?: string | null;
  time_s: number | null;
  trx: {
    trx_id: string | null;
    state: string | null;
    started: string | null;
    age_s: number | null;
    rows_locked: number | null;
    rows_modified: number | null;
  } | null;
  /** Whether INNODB_TRX was read for this answer. */
  trx_checked: boolean;
};
/** kill-1.0: the session re-read right after the KILL. */
export type KillAfter = {
  present: boolean;
  command?: string | null;
  state?: string | null;
  statement?: string | null;
  statement_token?: string | null;
  info_omitted?: boolean;
  trx_state?: string | null;
  rows_modified?: number | null;
  /** Whether INNODB_TRX was read for this answer. */
  trx_checked?: boolean;
  trx_started?: string | null;
  rows_locked?: number | null;
  /** The same transaction is still open (a KILL QUERY leaves it). */
  same_trx?: boolean | null;
  /** After the connection disappeared, its transaction id was found in INNODB_TRX. */
  trx_survived?: boolean | null;
  /** False when the detached XA survival lookup failed; true after a read or rule-based skip. */
  trx_survival_checked?: boolean;
};
export type KillResult = {
  schema_version: "kill-1.0";
  status: "killed" | "refused" | "denied" | "gone";
  message: string;
  statement: string | null;
  connection_id: number;
  mode: "connection" | "query";
  verified: string[];
  target?: KillTargetRead | null;
  after: KillAfter | null;
};
/** health-1.0: a status from two SHOW GLOBAL STATUS samples (rules of thumb). */
export type HealthStatus = "ok" | "watch" | "problem" | "info" | "unknown";
export type HealthMetric = {
  key: string;
  group: string;
  label: string;
  /** What the metric measures, in plain language. */
  explain: string;
  unit: string;
  /** The headline number: a per-second rate, a current value, or a share. */
  value: number | null;
  delta: number | null;
  rate: number | null;
  max: number | null;
  status: HealthStatus;
  /** The observation and the rule of thumb behind the status. */
  why: string;
  rule: string | null;
  detail: string;
  /** Another Server view that shows the cause (Locks, Top statements…). */
  link: { view: "top" | "running" | "locks"; label: string } | null;
  /** A Learn lesson key, or null. */
  learn: string | null;
  sources: string[];
  inputs: Record<string, number | null>;
  /** Key rate worth a small trend line across refreshes. */
  sparkline: boolean;
};
export type HealthReport = {
  schema_version: "health-1.0";
  engine: string;
  /** mysql, percona or mariadb: Percona Server keeps engine "mysql" (MySQL rules apply). */
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql" | "alisql";
  /** The name to show: MySQL, Percona Server, Percona XtraDB Cluster or MariaDB. */
  server_product?: string; server_base?: string | null;
  server_version: string | null;
  interval: number;
  elapsed_s: number | null;
  started_at: string;
  taken_at: string;
  uptime_s: number | null;
  restarted: boolean;
  server: {
    engine: string;
    version: string | null;
    uptime_s: number | null;
    max_connections: number | null;
    table_open_cache: number | null;
    buffer_pool_bytes: number | null;
    page_size: number | null;
    redo_capacity_bytes: number | null;
  };
  summary: {
    /** The worst of the metrics and the diagnostics. */
    status: "ok" | "watch" | "problem";
    problem: number;
    watch: number;
    ok: number;
    info: number;
    unknown: number;
    /** Counts per status for the diagnostics (absent in older reports). */
    diagnostics?: Record<HealthStatus, number>;
  };
  groups: { key: string; label: string }[];
  /** Explained answers built from several deltas (absent in older reports). */
  diagnostics?: HealthDiagnostic[];
  metrics: HealthMetric[];
  notes: string[];
  /** The host family, or why there is none (no open Remote management session). */
  host?: HostFamily | HostNoSession;
};
/** One health diagnostic: the numbers, the rule, a verdict, and the why. */
export type HealthDiagnostic = {
  key: string;
  title: string;
  status: HealthStatus;
  /** "full", "warming" or "room" (buffer pool), "not_applicable" (binary log off, thread pool), or null. */
  state: string | null;
  /** The key number as text: "12.4 MiB/s read from disk". */
  headline: string;
  value: number | null;
  unit: string;
  verdict: string;
  why: string;
  rule: string;
  numbers: {
    key: string;
    label: string;
    value: number | null;
    unit: string;
    text: string;
    /** A projection, not a measurement. */
    estimate?: boolean;
  }[];
  settings: { name: string; value: string; display: string; default: string | null }[];
  recommendation: { text: string; caveat: string } | null;
  sources: string[];
  learn: string | null;
  link: { view: "top" | "running" | "locks"; label: string } | null;
  /** A rate worth a small trend line across refreshes. */
  trend: { key: string; label: string; unit: string; value: number | null } | null;
};
/** Shared by the Performance workspace's live views (waits, indexes, io, config). */
type PerfBase = {
  engine: string;
  /** mysql, percona or mariadb: Percona Server keeps engine "mysql" (MySQL rules apply). */
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql" | "alisql";
  /** The name to show: MySQL, Percona Server, Percona XtraDB Cluster or MariaDB. */
  server_product?: string; server_base?: string | null;
  server_version: string | null;
  taken_at: string;
  uptime_s: number | null;
  performance_schema: boolean;
  notes: string[];
};
/** memory-1.0: allocator accounting, never machine RAM or process RSS. */
export type MemoryValue = { current_bytes: number | null; high_bytes: number | null; source: string; collection_reason?: string };
/** engine_note: what this engine cannot put in the category (MariaDB Sort). */
export type MemoryCategory = MemoryValue & { elapsed_s: number | null; key: string; label: string; share_pct: number | null; growth_bytes_per_s: number | null; engine_note?: string };
export type MemoryEvent = MemoryValue & { event: string; category: string };
export type MemoryAccount = MemoryValue & { user: string | null; host: string | null };
export type MemorySession = MemoryAccount & { thread_id: number | null; processlist_id: number | null };
export type MemoryFinding = { key: string; status: "watch" | "not_judged"; rule: string; reason: string };
export type MemoryReport = PerfBase & {
  schema_version: "memory-1.0";
  available: boolean;
  source: "performance_schema" | "mariadb_status" | null;
  interval: number;
  elapsed_s: number | null;
  window_status: "ok" | "restarted" | "coverage_changed" | "unavailable";
  status: "ok" | "watch" | "not_judged";
  gate: string | null;
  /** The Instruments row the gate's action opens ("ps", "group:memory", "actors"). */
  gate_row?: string | null;
  /** Foreground threads, read while thread_instrumentation is on: INSTRUMENTED = NO ones record no memory. */
  thread_coverage?: { uninstrumented: number; foreground: number } | null;
  coverage: { enabled: number; total: number } | null;
  consumers: Record<string, boolean> | null;
  current_bytes: number | null;
  high_bytes: number | null;
  growth_bytes_per_s: number | null;
  innodb_buffer_pool_size: number | null;
  buffer_pool_share_pct: number | null;
  categories: MemoryCategory[];
  events: MemoryEvent[];
  sessions: MemorySession[];
  accounts: MemoryAccount[];
  collection: { events: boolean; sessions: boolean; accounts: boolean };
  findings: MemoryFinding[];
};
export function memoryReport(connection: Connection, interval: number, signal?: AbortSignal) {
  return api<MemoryReport>("live/memory", { connection, interval }, signal);
}

/** waits-1.0: wait events over a window and since server start. */
export type WaitEvent = {
  event: string;
  class: string;
  class_label: string;
  meaning: string;
  count: number;
  wait_ms: number;
  avg_ms: number | null;
  timed: boolean;
  /** Window only: milliseconds of waiting per second of wall time, summed across threads. */
  wait_ms_per_s?: number | null;
  /** Since start only: the longest single wait. */
  max_ms?: number | null;
};
export type WaitClass = {
  class: string;
  label: string;
  explain: string;
  events: number;
  count: number;
  wait_ms: number;
  wait_ms_per_s?: number | null;
};
export type WaitCoverage = {
  class: string;
  label: string;
  explain: string;
  enabled: number;
  timed: number;
  total: number;
  state: "on" | "partial" | "off";
  enable?: { runtime: string; config: string };
};
export type WaitsReport = PerfBase & {
  schema_version: "waits-1.0";
  interval: number;
  elapsed_s: number | null;
  started_at: string | null;
  restarted: boolean;
  available: boolean;
  unavailable: string | null;
  coverage: WaitCoverage[] | null;
  /** Shown with every enable statement. */
  enable_caveat: string;
  window: {
    status: "ok" | "reset" | "restarted";
    events: WaitEvent[];
    classes: WaitClass[];
    untimed: { event: string; count: number }[];
    more?: number;
  } | null;
  since_start: {
    uptime_s: number | null;
    events: WaitEvent[];
    classes: WaitClass[];
    more: number;
  } | null;
};
/** indexes-1.0: unused and redundant indexes, full scans. */
export type UnusedIndex = {
  action_blocked_reason?: string;
  schema: string;
  table: string;
  index: string;
  columns: string;
  visible: boolean;
  foreign_keys: string[];
  verdict: "candidate" | "keep";
  /** Why it is kept: it backs a foreign key, or user statistics saw it read. */
  keep_reason?: "foreign_key" | "userstat" | null;
  /** Rows INDEX_STATISTICS counts through it (userstat=ON beside Performance Schema), else null. */
  userstat_rows_read?: number | null;
  why: string;
  test_sql?: string;
  drop_sql?: string;
  caveat?: string;
};
export type RedundantIndex = {
  action_blocked_reason?: string;
  schema: string;
  table: string;
  index: string;
  columns: string;
  unique: boolean;
  visible: boolean;
  dominant: string;
  dominant_columns: string;
  reason: string;
  foreign_keys: string[];
  why: string;
  test_sql: string;
  drop_sql: string;
  caveat: string;
};
export type FullScanTable = {
  schema: string;
  table: string;
  rows_without_index: number;
  rows_with_index: number;
  share_rows: number;
  fetch_ms_without_index: number | null;
  fetch_ms_with_index: number | null;
  share_time: number | null;
  mostly: boolean;
  why: string;
};
export type IndexInventoryRow = { action_blocked_reason?: string; engine?: string; schema: string; table: string; index: string; columns: string; unique: boolean; type: string; visible: boolean };
export type IndexesReport = PerfBase & {
  indexes?: IndexInventoryRow[];
  schema_version: "indexes-1.0";
  scope: { schema: string | null; schemas?: string[] | null; server_wide: boolean };
  source: "performance_schema" | "userstat" | null;
  available: boolean;
  /** userstat=ON (MariaDB, Percona Server): the source with Performance Schema off, evidence beside it. */
  userstat?: { enabled: boolean; read: boolean; role: "source" | "evidence" | null };
  unused: UnusedIndex[];
  redundant: RedundantIndex[];
  full_scans: FullScanTable[];
  no_data: { schema: string; table: string; indexes: number; reason: string; reason_text?: string }[];
  foreign_keys: number;
  summary: {
    tables: number;
    indexes: number;
    unused: number;
    unused_candidates: number;
    keep_foreign_key: number;
    keep_userstat?: number;
    redundant: number;
    full_scans: number;
    mostly_full_scans: number;
    no_data: number;
  };
  more: { indexes?: number; unused: number; redundant: number; full_scans: number; no_data: number };
};
/** io-1.0: table and file I/O over a window and since server start. */
export type IoTable = {
  schema: string;
  table: string;
  ops: number | null;
  total_ms: number | null;
  read_rows: number;
  read_ms: number | null;
  write_rows: number;
  write_ms: number | null;
  inserts: number | null;
  updates: number | null;
  deletes: number | null;
  total_ms_per_s?: number | null;
};
export type IoFile = {
  file: string;
  event: string;
  kind: string;
  label: string;
  schema: string | null;
  table: string | null;
  partition: string | null;
  read_ops: number;
  read_bytes: number;
  read_ms: number;
  write_ops: number;
  write_bytes: number;
  write_ms: number;
  misc_ops: number;
  misc_ms: number;
  total_ms: number;
};
export type IoFileClass = Omit<IoFile, "file" | "kind" | "label" | "schema" | "table" | "partition"> & {
  meaning: string;
};
export type IoGlobal = {
  key: string;
  label: string;
  unit: string;
  explain: string;
  sources: string[];
  delta: number | null;
  rate: number | null;
};
export type IoReport = PerfBase & {
  schema_version: "io-1.0";
  collection?: {
    instance_limit: number;
    budget_s: number;
    all_instances: boolean;
    counts: Partial<Record<"tables" | "files" | "userstat", number>>;
    omitted: ("tables" | "files" | "userstat")[];
    complete: boolean;
  };
  interval: number;
  elapsed_s: number | null;
  started_at: string | null;
  restarted: boolean;
  scope: { schema: string | null };
  source: "performance_schema" | "userstat" | "status";
  global: IoGlobal[];
  window: {
    status: "ok" | "reset" | "restarted";
    tables: IoTable[];
    files: IoFile[];
    file_classes: IoFileClass[];
    more: Record<string, number>;
  } | null;
  since_start: {
    uptime_s: number | null;
    tables: IoTable[];
    files: IoFile[];
    file_classes: IoFileClass[];
    more: Record<string, number>;
  } | null;
};
/** config-1.0: settings with engine defaults and rule-of-thumb statuses. */
export type ConfigSetting = {
  name: string;
  value: string | null;
  display: string | null;
  default: string | null;
  set_by: string | null;
  alias?: string;
  dynamic?: boolean | null;
};
export type ConfigCheck = {
  key: string;
  group: string;
  label: string;
  explain: string;
  value: string | null;
  status: HealthStatus;
  why: string;
  rule: string | null;
  caveat: string;
  action: { sql?: string; config?: string; text?: string } | null;
  settings: ConfigSetting[];
  sources: string[];
};
/** parameters-1.0: catalog metadata; null preserves an unknown or SQL NULL. */
export type ConfigParameter = {
  sensitive?: boolean;
  name: string;
  value: string | null;
  truncated: boolean;
  scope: "global" | "both" | null;
  apply_type: "dynamic" | "static" | null;
  /** none: set by the server; no option or statement changes it. */
  modifiable: "now" | "restart" | "option_file" | "none" | null;
  type: "bytes" | "integer" | "double" | "boolean" | "enum" | "set" | "flagset" | "string" | null;
  values: string[] | null;
  min: number | null;
  max: number | null;
  block_size: number | null;
  default: string | null;
  source: string | null;
  source_label: string | null;
  source_path: string | null;
  set_time: string | null;
  set_user: string | null;
  set_host: string | null;
  persisted: boolean | null;
  modified: boolean | null;
  description: string | null;
  /** The official manual page (parameters.documentation); absent in older reports. */
  documentation?: { url: string; source: string } | null;
  checks: string[];
  /** "percona": a variable Percona Server adds (on Percona Server only); null otherwise. */
  vendor?: "percona" | "villagesql" | "duckdb" | null;
};
export type ConfigParameters = {
  schema_version: "parameters-1.0";
  complete: boolean;
  /** mysql, percona or mariadb (which product's documentation describes the items); absent in older reports. */
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql" | "alisql";
  notes: string[];
  items: ConfigParameter[];
};
export type ConfigReport = PerfBase & {
  schema_version: "config-1.0";
  summary: HealthReport["summary"];
  groups: { key: string; label: string }[];
  checks: ConfigCheck[];
  parameters?: ConfigParameters;
};
/** instruments-1.0: Performance Schema setup with gain, loss, cost and the statements to run (ps_instruments.py). */
export type InstrumentCost = { level: "low" | "moderate" | "high"; text: string };
export type InstrumentSql = { on: { runtime: string; config: string }; off: { runtime: string; config: string } };
export type InstrumentFeature = { key: string; label: string; view: string; required: boolean };
export type InstrumentGroup = {
  key: string;
  id: string;
  label: string;
  match: string | null;
  enabled: number | null;
  timed: number | null;
  total: number | null;
  state: "on" | "off" | "partial" | "counted" | "absent" | "unknown";
  changed: number | null;
  changed_names?: string[];
  builtin?: number;
  kinds?: { kind: string; enabled: number; total: number }[] | null;
  default: string;
  timed_applies: boolean;
  gain: string;
  lose: string;
  cost: InstrumentCost | null;
  sql: InstrumentSql | null;
  features: InstrumentFeature[];
};
export type Instrument = {
  name: string;
  group: string;
  enabled: boolean;
  timed: boolean | null;
  timed_applies: boolean;
  default_enabled: boolean | null;
  default_timed: boolean | null;
  builtin: boolean;
  properties: string;
};
export type InstrumentConsumer = {
  name: string;
  id: string;
  enabled: boolean | null;
  effective: boolean | null;
  blocked_by: string[];
  default: boolean;
  requires: string[];
  gain: string;
  lose: string;
  cost: InstrumentCost;
  sql: InstrumentSql;
  features: InstrumentFeature[];
};
export type InstrumentsSetup = {
  rows: Record<string, string | boolean>[];
  state: "default" | "custom" | "empty";
  restore: string | null;
  explain: string;
  default_text: string;
  disabled_table_schemas?: string[];
};
export type InstrumentsPreset = {
  key: string;
  label: string;
  summary: string;
  gain: string;
  cost: InstrumentCost;
  runtime: string;
  config: string;
  undo: string | null;
  notes: string[];
  applied: boolean | null;
  restore_setup?: string | null;
};
export type InstrumentsReport = PerfBase & {
  schema_version: "instruments-1.0";
  available: boolean;
  unavailable: string | null;
  status: {
    id: string;
    enabled: boolean;
    default: boolean;
    text: string;
    enable: { config: string; persist: string | null; persist_text: string | null } | null;
    disable: { config: string } | null;
    memory_bytes: number | null;
    sizes: Record<string, number>;
    lost: string[];
    cost: string;
  };
  features: {
    key: string;
    label: string;
    view: string;
    explain: string;
    status: "ready" | "partial" | "off" | "unavailable" | "unknown" | "not_needed";
    missing: string[];
    optional_missing: string[];
    rows: string[];
  }[];
  instruments: Instrument[];
  groups: InstrumentGroup[];
  consumers: InstrumentConsumer[];
  actors: InstrumentsSetup | null;
  objects: InstrumentsSetup | null;
  presets: InstrumentsPreset[];
  rules: string[];
  privileges: string;
  read_only_note: string;
};
/** extensions-1.0: read-only VillageSQL extension inventory. A null value is
 * unavailable; an empty list or zero is a successful, empty server read. */
export type ExtensionVariable = { name: string; value: string | null; kind: "system" | "status" };
export type ExtensionColumn = { schema: string; table: string; column: string; data_type: string };
export type ExtensionRoutine = { schema: string; routine: string; routine_type: string; parameter: string | null; data_type: string };
export type ExtensionUsage<T> = { count: number | null; sample: T[]; truncated: boolean | null };
export type ServerExtension = {
  name: string;
  version: string | null;
  pending: { version: string | null; requested_at: string | null; last_error: string | null; error_truncated: boolean; last_error_at: string | null } | null;
  protocol: number | null;
  protocol_state: "current" | "deprecated" | "unsupported" | "unknown";
  protocol_note?: string | null;
  sdk_version: string | null;
  functions: string[] | null;
  types: string[] | null;
  functions_truncated: boolean | null;
  types_truncated: boolean | null;
  columns: ExtensionUsage<ExtensionColumn>;
  routines: ExtensionUsage<ExtensionRoutine>;
  variables: ExtensionVariable[] | null;
  variables_truncated: boolean | null;
};
export type ExtensionsReport = PerfBase & {
  schema_version: "extensions-1.0";
  available: boolean;
  reason: string | null;
  settings: {
    veb_dir: string | null;
    preview_extensions: boolean | null;
    server_protocol: number | null;
    schema_version: string | null;
    codebase: string | null;
    build: { git_sha: string | null; is_dirty: boolean | null } | null;
  };
  status: { veb_cache_repaired: number | null; install_count: number | null; uninstall_count: number | null };
  extensions: ServerExtension[] | null;
  other_variables: ExtensionVariable[] | null;
  other_variables_truncated: boolean | null;
  summary: { installed: number | null; pending: number | null; failing: number | null; deprecated_protocol: number | null; unsupported_protocol: number | null };
};
/** schemas-1.0: the schema picker's list (perf_common.schema_catalog). */
export type SchemaInfo = { name: string; tables: number; system: boolean };
/** Offline release catalog, with no connection or live variable values. */
export type ParamNames = {
  schema_version: "param-names-1.0";
  engine: "mysql" | "mariadb";
  requested: string;
  release: string | null;
  exact: boolean;
  names: { name: string; scope: "global" | "session" | "both"; type: string | null; dynamic: boolean | null; deprecated: boolean }[];
};
export const paramNames = (engine: ParamNames["engine"], version: string, signal?: AbortSignal) =>
  api<ParamNames>("config/versions/names", { engine, version }, signal);
export type SchemaCatalog = PerfBase & {
  schema_version: "schemas-1.0";
  schemas: SchemaInfo[];
  /** Base tables in every non-system schema. */
  user_tables: number;
  /** Indexes reads every user schema by default only up to this many tables. */
  all_limit: number;
  all_note: string;
  system: string[];
};
/** schema-2.0: complete inventory, primary keys and nullable InnoDB free-space ratios. */
export type TableStatement = { label: string; sql: string; template?: boolean;
  /** Every schema, table, column and index name the statement embeds; the copy is refused when one is not paste-safe. */
  names?: string[] };
export type MissingPrimaryKey = {
  schema: string;
  table: string;
  engine: string | null;
  rows: number | null;
  size_bytes: number | null;
  partitioned: boolean;
  kind: "no_usable_key" | "not_null_unique";
  status: "problem" | "watch";
  /** The index InnoDB clusters on, "hidden row ID", or null (not InnoDB). */
  clustered_on: string | null;
  unique_keys: { index: string; columns: string; usable: boolean; why_not: string | null }[];
  why: string;
  checks: TableStatement[];
  fixes: TableStatement[];
  caveat: string;
  /** userstat=ON: rows read and changed since it started (TABLE_STATISTICS); null when unknown (a partitioned table). */
  rows_read?: number | null;
  rows_changed?: number | null;
  stats_reason?: string;
};
export type FreeSpaceRow = {
  schema: string;
  table: string;
  engine?: string | null;
  rows: number | null;
  data_bytes: number | null;
  index_bytes: number | null;
  free_bytes: number | null;
  free_pct: number | null;
  partitioned: boolean;
  tablespace: "file_per_table" | "system" | "general" | null;
  tablespace_name: string | null;
  status: "ok" | "watch" | "problem" | "shared" | "unknown" | "info";
  why: string;
  fix_sql?: string;
  online_sql?: string;
  caveat?: string;
  stats_reason?: string;
};
export type TableInventoryRow = {
  schema: string; table: string; engine: string | null; rows: number | null;
  data_bytes: number | null; index_bytes: number | null; size_bytes: number | null; partitioned: boolean;
  free_bytes?: number | null;
  stats_reason?: string;
  /** userstat=ON (MariaDB, Percona Server): rows read and changed since it started; null when unknown (a partitioned table). */
  rows_read?: number | null; rows_changed?: number | null;
};
export type TablesReport = PerfBase & {
  /** Complete scoped inventory on current servers; absent in older saved reports. */
  tables?: TableInventoryRow[];
  schema_version: "schema-1.0" | "schema-2.0";
  scope: { schemas: string[] | null; all_user_schemas: boolean; excluded: string[] };
  statistics: { fresh_requested: boolean; fresh: boolean; cache_expiry_s: number | null; cached: boolean };
  tablespaces_known: boolean;
  /** userstat=ON (MariaDB, Percona Server): TABLE_STATISTICS read for activity. */
  userstat?: { enabled: boolean; read: boolean };
  tablespace_collection?: { show_create_limit: number; deadline_s: number; unresolved: number };
  summary: {
    status: "ok" | "watch" | "problem";
    tables: number;
    innodb: number;
    other_engines: number;
    no_usable_key: number;
    not_null_unique: number;
    gipk: number;
    free_problem: number;
    free_watch: number;
    free_info?: number;
    shared: number;
    unknown_tablespace: number;
  };
  thresholds: Partial<Record<"watch" | "problem", { free_pct: number; free_bytes: number }>>;
  rules: Record<string, string>;
  why: { key: string; title: string; text: string }[];
  missing_primary_keys: MissingPrimaryKey[];
  generated_primary_keys: { schema: string; table: string; engine: string | null; rows: number | null; size_bytes: number | null; stats_reason?: string }[];
  fragmentation: FreeSpaceRow[];
  shared_tablespaces: { name: string; type: string; free_bytes: number; tables: string[]; why: string }[];
  more: { tables?: number; missing_primary_keys: number; generated_primary_keys: number; fragmentation: number };
};
/** sessions-1.0: the process list, post-processed (sessions.py). Replaces running-1.0. */
export type SessionFlag = "long_running" | "idle_in_trx" | "lock_wait" | "system_thread" | "own_connection";
export type SessionTrx = {
  id: string;
  state: string | null;
  started: string | null;
  age_s: number | null;
  wait_started: string | null;
  wait_s: number | null;
  rows_locked: number | null;
  rows_modified: number | null;
  lock_structs: number | null;
  tables_locked: number | null;
  isolation_level: string | null;
  read_only: boolean | null;
  operation_state: string | null;
};
/** Shared by sessions-1.0 and the read-only ddl-progress-1.0 poll. */
export type DdlProgressItem = {
  id: number;
  stage: string;
  stage_label: string;
  percent: number | null;
  completed: number | string | null;
  estimated: number | string | null;
  elapsed_s: number | null;
  left_s: number | null;
  statement_kind: string;
  source: "performance_schema" | "processlist_progress";
  units: "rows" | "work_units" | null;
  /** Why the percentage is unknown (the server's estimate trails the work done). */
  note?: string | null;
};
export type DdlProgress = {
  available: boolean;
  reason: string | null;
  missing: string[];
  source: "performance_schema" | "processlist_progress" | null;
  items: DdlProgressItem[];
};
export type DdlProgressReport = DdlProgress & {
  schema_version: "ddl-progress-1.0";
  engine?: string | null;
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql" | "alisql" | null;
  server_product?: string | null; server_base?: string | null;
  server_version?: string | null;
  taken_at?: string;
  uptime_s?: number | null;
  performance_schema?: boolean;
};
export function ddlProgress(connection: Connection, connection_ids: number[], signal?: AbortSignal) {
  return api<DdlProgressReport>("live/ddl-progress", { connection, connection_ids }, signal);
}
export type SessionHistory = {
  id: number;
  available: boolean;
  reason: string | null;
  limit: number;
  statements: { event_id: string; sql: string | null; duration_ms: number | null;
    rows_examined: number | null; rows_sent: number | null; errors: number | null;
    errno: number | null; message: string | null }[];
};
export function sessionHistory(connection: Connection, id: number, signal?: AbortSignal) {
  return api<SessionHistory>("live/sessions/history", { connection, id }, signal);
}
export type Session = {
  blocked_by?: number[];
  blocks?: number;
  blocks_total?: number;
  blocks_ids?: number[];
  root_blocker?: boolean;
  longest_wait_s?: number | null;
  id: number;
  user: string | null;
  host: string | null;
  client_host: string | null;
  client_port: number | null;
  db: string | null;
  command: string | null;
  time_s: number | null;
  state: string | null;
  info: string | null;
  info_short: string | null;
  info_truncated: boolean;
  info_redacted?: boolean;
  info_omitted?: boolean;
  statement_token?: string | null;
  last_statement: string | null;
  last_statement_redacted?: boolean;
  last_statement_omitted?: boolean;
  thread_kind: "client" | "daemon" | "replication";
  trx: SessionTrx | null;
  /** innodb: a row lock or an InnoDB table lock (INNODB_TRX LOCK WAIT); metadata; table (table-level lock). */
  lock_wait: { kind: "innodb" | "metadata" | "table"; wait_s: number | null; detail: string | null } | null;
  ddl?: DdlProgressItem | null;
  progress: { stage: number; max_stage: number; pct: number } | null;
  memory_used: number | null;
  rows_examined: number | null;
  explainable: boolean;
  flags: SessionFlag[];
  status: HealthStatus;
  why: string | null;
  active: boolean;
  is_locked?: boolean;
  lock_status?: "waiting" | "holding" | null;
  lock_detail?: string | null;
  /** sessions-1.0: see LockNode.trx_scope. */
  trx_scope?: "multi" | "statement" | null;
  trx_scope_source?: "performance_schema" | "earlier_changes" | "timing" | null;
};
export type SessionBreakdown = { key: string | null; count: number; other?: boolean }[];
export type SessionsReport = PerfBase & {
  /** Server observed while reading the report; absent in older reports. */
  server_identity?: KillServerIdentity;
  schema_version: "sessions-1.0";
  /** Whether INNODB_TRX was read for this report (absent: unknown). */
  trx_checked?: boolean;
  /** Collected direct wait edges before list filters, capped at 5,000. */
  blocking_edges?: { waiter: number; blocker: number }[];
  ddl?: DdlProgress;
  source: string;
  source_mode?: "auto" | "show_processlist";
  ps_show_processlist?: "ON" | "OFF" | null;
  processlist_source?: string;
  capabilities: { process_privilege: boolean | null; transactions: boolean; history_list_length: boolean };
  filters: { active_only: boolean; user: string | null; host: string | null; db: string | null; min_seconds: number; locked_only?: boolean };
  limit: number;
  thresholds: { long_running_s: number[]; trx_age_s: number[] };
  rules: Record<string, string>;
  summary: {
    status: HealthStatus;
    text: string;
    total: number;
    active: number;
    idle: number;
    system: number;
    running_statements: number;
    long_running: { watch: number; problem: number };
    idle_in_trx: number;
    lock_wait: { innodb: number; metadata: number; table: number; total: number };
    locked?: number;
    waiting_locks?: number;
    root_blockers?: { id: number; blocks_total: number; longest_wait_s: number | null }[];
    connections: {
      current: number | null;
      max: number | null;
      max_used: number | null;
      running: number | null;
      listed: number;
      used_pct: number | null;
      peak_pct: number | null;
      status: HealthStatus;
      rule: string | null;
    };
    by_command: SessionBreakdown;
    by_state: SessionBreakdown;
    by_user: SessionBreakdown;
    by_host: SessionBreakdown;
    by_db: SessionBreakdown;
    oldest_transaction: {
      connection_id: number | null;
      trx_id: string | null;
      age_s: number | null;
      state: string | null;
      read_only: boolean | null;
      isolation_level: string | null;
      rows_locked: number | null;
      rows_modified: number | null;
      session_command: string | null;
      user: string | null;
      client_host: string | null;
      idle: boolean | null;
      status: HealthStatus;
      rule: string | null;
    } | null;
    history_list_length: { value: number | null; source: string | null; status: HealthStatus; rule: string | null } | null;
  };
  attention: Record<"long_running" | "idle_in_trx" | "lock_wait", { id: number; seconds: number | null; status: HealthStatus; kind?: string }[]>;
  matched: number;
  truncated: boolean;
  sessions: Session[];
  links: Record<string, { view: string; label: string }>;
};
/** innodb-1.0: SHOW ENGINE INNODB STATUS parsed into sections (innodb_status.py). */
export type InnodbItem = {
  key: string;
  label: string;
  value: number | string | null;
  unit: string | null;
  text: string;
  status: HealthStatus | null;
  rule: string | null;
};
export type InnodbSection = {
  key: string;
  title: string;
  present: boolean;
  status: HealthStatus;
  summary: string;
  items: InnodbItem[];
  data: Record<string, unknown> | null;
  links: { view: string; label: string }[];
};
export type InnodbReport = PerfBase & {
  schema_version: "innodb-1.0";
  available: boolean;
  error: { code: string; message: string } | null;
  status: HealthStatus;
  header: { printed_at: string | null; window_s: number | null } | null;
  summary: { status: HealthStatus; problem: number; watch: number; ok: number; info: number; unknown: number; text: string };
  sections: InnodbSection[];
  parse: { complete: boolean; sections_found: string[]; unknown_sections: string[]; truncated_by_server: boolean } | null;
  rules: Record<string, string>;
  raw: { text: string; truncated: boolean } | null;
};

/** error-log-1.0: read-only server error log; messages are already decoded by the backend. */
export type ErrorLogEntry = {
  logged: string;
  thread_id: number | null;
  prio: "System" | "Error" | "Warning" | "Note";
  error_code: string | null;
  subsystem: string | null;
  message: string;
  previous_run: boolean;
};
export type ErrorLogCode = {
  error_code: string | null;
  prio: string;
  subsystem: string | null;
  count: number;
  first_logged: string;
  last_logged: string;
  sample: string;
};
export type ErrorLogReport = PerfBase & {
  schema_version: "error-log-1.0";
  available: boolean;
  reason: null | "performance_schema_off" | "denied" | "no_pfs_sink" | "log_to_stderr" | "remote"
    | "other_host" | "not_found" | "not_readable" | "identity_mismatch" | "identity_unverified" | "unrecognized_format";
  reason_text: string | null;
  how_to_view: string | null;
  source: null | "performance_schema.error_log" | "file";
  settings: {
    log_error: string | null;
    log_error_verbosity: number | null;
    log_error_services: string | null;
    log_warnings: number | null;
    datadir: string | null;
  };
  buffer: null | { bytes: number; events: number; expired_events: number; latest_write: string | null; capacity_bytes: 5242880 };
  file: null | { path: string; size_bytes: number; read_bytes: number; truncated: boolean; banner_found: boolean };
  server_started: string | null;
  counts: { system: number; error: number; warning: number; note: number };
  counts_current_run: { system: number; error: number; warning: number; note: number };
  codes: ErrorLogCode[];
  entries: ErrorLogEntry[];
  entries_total: number;
  limit: number;
  levels: string[];
  summary: { status: "ok" | "watch" | "unknown"; text: string };
};

/** report-1.0: the Full analysis (myflames/report.py), one read-only run of
 * every Server view composed into ranked findings, sections and the
 * statements behind the numbers. Recommendations are text, never applied. */
export type AnalysisStatus = "problem" | "watch" | "unknown" | "info" | "ok";
export type AnalysisLink = {
  /** A Server view id (health, config, top…). */
  view: string;
  label: string;
  /** The row of that view (a check, a metric or diagnostic key). */
  key?: string;
  /** Top statements links: the attribution order and table ("schema.table"). */
  order?: string;
  table?: string;
};
export type AnalysisFinding = {
  /** Health diagnostic state; absent in older report-1.0 payloads. */
  state?: string | null;
  id: string;
  family: string;
  status: AnalysisStatus;
  title: string;
  headline: string;
  /** What this server shows, without the rule. */
  verdict: string;
  why: string;
  rule: string | null;
  caveat: string | null;
  action: { text?: string; sql?: string; config?: string } | null;
  numbers: { label: string; text: string; value?: number; unit?: string }[];
  settings: { name: string; value?: string; display?: string; default?: string | null }[];
  links: AnalysisLink[];
  source: { view: string; kind: string; key: string } | null;
  learn: string | null;
  impact: number | null;
  attribution: "full_joins" | "full_scans" | null;
};
export type AnalysisSection = {
  key: string;
  title: string;
  status: AnalysisStatus;
  summary: string;
  counts: Record<AnalysisStatus, number>;
  findings: string[];
  views: string[];
  notes: string[];
};
export type AnalysisView = {
  key: string;
  label: string;
  status: "ok" | "limited" | "failed" | "skipped";
  schema_version: string | null;
  started_at: string | null;
  taken_at: string | null;
  elapsed_s: number | null;
  error: string | null;
  notes: string[];
};
export type AnalysisScanTable = {
  schema: string;
  table: string;
  label: string;
  rows_without_index: number | null;
  fetch_ms_without_index: number | null;
  share_time: number | null;
  statements: TopStatement[];
  capped: boolean;
  error: string | null;
};
export type AnalysisAttribution = {
  available: boolean;
  /** One sentence when statements could not be linked (Performance Schema off…). */
  gate: string | null;
  fix: string | null;
  label: string;
  caveats: string[];
  coverage: TopCoverage | null;
  health_window: { select_full_join: number | null; rate: number | null; elapsed_s: number | null; status: string | null } | null;
  full_joins: { order: string; statements: TopStatement[]; taken_at: string | null } | null;
  full_scans: AnalysisScanTable[];
  notes: string[];
};
export type AnalysisReport = {
  schema_version: "report-1.0";
  myflames_version: string;
  engine: string;
  /** mysql, percona or mariadb: Percona Server keeps engine "mysql" (MySQL rules apply). */
  flavor?: "mysql" | "percona" | "mariadb" | "villagesql" | "alisql";
  /** The name to show: MySQL, Percona Server, Percona XtraDB Cluster or MariaDB. */
  server_product?: string; server_base?: string | null;
  server_version: string | null;
  taken_at: string;
  uptime_s: number | null;
  performance_schema: boolean;
  header: {
    server: { engine: string; flavor?: string; product?: string; server_base?: string | null; version: string | null; version_comment: string | null; uptime_s: number | null; performance_schema: boolean };
    started_at: string | null;
    elapsed_s: number | null;
    interval: number;
    scope: { schemas: string[] | null; all_user_schemas: boolean; text: string };
    views: AnalysisView[];
    failures: { view: string; label: string; status: "failed" | "skipped"; error: string }[];
  };
  summary: { problem: number; watch: number; unknown: number; info: number; ok: number; findings: number; status: AnalysisStatus; text: string };
  look_first: string | null;
  findings: AnalysisFinding[];
  sections: AnalysisSection[];
  attribution: AnalysisAttribution;
  checklist: { covered: { key: string; label: string }[]; not_checked: { label: string; reason: string }[] };
  notes: string[];
};
/** The connection a Full analysis was read from, without secrets: an export names it. */
export type AnalysisSource = { label: string; host: string; port: number; user: string; type?: "production" | "development" };
/** POST /api/report/export: a report-1.0 report as a file, generated from the JSON. */
export type AnalysisExport = { format: string; content: string; mime: string; filename: string };

// ---- Query editor sessions (/api/editor/*, editor_session.py) ----------------

/** editor-session-1.0: one tab's client session (one server session). */
export type EditorTransactionMeter = {
  age_seconds: number;
  age_source: "innodb" | "observed";
  rows_modified: string | null;
  rows_locked: string | null;
  lock_structs: string | null;
  blocking: number | null;
  blocking_truncated: boolean;
  note: string | null;
};
/** Exact unsigned server counters; a missing timer is not zero elapsed time. */
export type EditorStatementStats = ({ available: false; reason: string } | ({
  available: true; reason: null; event_id: string;
} & Record<"rows_examined" | "rows_sent" | "rows_affected" | "no_index_used" | "no_good_index_used" |
  "created_tmp_tables" | "created_tmp_disk_tables" | "sort_merge_passes" | "select_full_join" |
  "select_scan" | "lock_time" | "errors" | "warnings", string> & { timer_wait: string | null })) & {
  /** False when Explain analyze refuses this statement's text (SET, SHOW, …);
   * absent from an older backend, which the editor treats as true. */
  analyzable?: boolean;
  /** Why analyzable is false (a sentence); empty otherwise. */
  analyze_reason?: string;
};
export type EditorSession = {
  schema_version: "editor-session-1.0";
  tab_id: string;
  state: "starting" | "idle" | "running" | "ended";
  connection: {
    profile_id: string | null;
    name: string | null;
    host: string;
    port: number;
    user: string;
    type: ConnectionType;
    read_only: boolean;
  };
  engine: "mysql" | "mariadb" | null;
  server_version: string | null;
  /** From the version alone: Percona's release suffix names Percona Server. */
  server_product?: string | null; server_base?: string | null;
  connection_id: number | null;
  autocommit: boolean | null;
  /** True or false, or null when this server cannot tell. */
  in_transaction: boolean | null;
  transaction_source: string | null;
  transaction_note: string | null;
  transaction_meter?: EditorTransactionMeter | null;
  sql_mode: string | null;
  backslash_escapes: boolean | null;
  safe_updates: boolean | null;
  safe_updates_default: boolean;
  read_only_transactions: boolean;
  started_at: string;
  idle_seconds: number;
  idle_timeout_seconds: number;
  ended: boolean;
  /** closed, idle, connection_lost, client_exited, unresponsive, stopped, protocol, reconnected, server_exit, start_failed */
  ended_reason: string | null;
  message: string | null;
  notes: string[];
  run: { id: string; state: string } | null;
  /** The session's default database (DATABASE()), null when it has none. */
  database_name?: string | null;
};
/** A result column: the name from the first row (types are not in the client's XML output). */
export type EditorColumn = { name: string; hex: boolean; type: string | null };
export type EditorRows = {
  type: "rows";
  statement: number;
  columns: EditorColumn[];
  /** False for an empty result set: the XML output names no columns then. */
  columns_known: boolean;
  /** null is SQL NULL; every other value is the server's text. */
  rows: (string | null)[][];
  row_count: number;
  truncated: boolean;
  limit: number;
  /** row_limit / size_limit: one read stopped with KILL QUERY; *_read: read to its end, extra rows dropped. */
  stopped: "row_limit" | "row_limit_read" | "size_limit" | "size_limit_read" | null;
  label: string | null;
  server_rows: number | null;
  warnings: number | null;
  duration_ms: number | null;
};
export type EditorOk = {
  type: "ok";
  statement: number;
  affected_rows: number | null;
  info: string | null;
  warnings: number | null;
  duration_ms: number | null;
};
export type EditorError = {
  type: "error";
  statement: number;
  code: number | null;
  sqlstate: string | null;
  message: string;
  /** Interrupted by Stop (and undone). */
  interrupted: boolean;
  duration_ms: number | null;
  /** UTF-16 offset in the sql sent, with its line and column. */
  position: { offset: number; line: number; column: number; exact?: boolean } | null;
};
export type EditorResult = EditorRows | EditorOk | EditorError;
export type EditorStatementStatus = "pending" | "running" | "ok" | "error" | "stopped" | "not_run" | "session_ended";
export type EditorStatement = {
  server_stats?: EditorStatementStats;
  index: number;
  text: string;
  start: number;
  end: number;
  verb: string | null;
  kind: string | null;
  category: string | null;
  status: EditorStatementStatus;
  duration_ms: number | null;
  sent?: string;
};
/** editor-run-1.0: one run (Run, Run all, Commit, Rollback). */
export type EditorRun = {
  schema_version: "editor-run-1.0";
  id: string;
  kind: "run" | "action";
  state: "running" | "complete" | "error" | "stopped" | "session_ended";
  scope: string;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  limit: number;
  statements: EditorStatement[];
  results: EditorResult[];
  error: EditorError | null;
  stopped: { by: string; interrupted: boolean; message: string } | null;
  message: string | null;
  /** The tab's On error option for this run: Run all with "continue" runs
   * every statement and counts the failures instead of stopping. */
  on_error?: "stop" | "continue";
  counts: { statements: number; run: number; rows: number; affected_rows: number; warnings: number; errors: number };
  audit_id: string | null;
  history_id: string | null;
};
/** What a write needs before it is sent: a one-time token for exactly these statements. */
export type EditorConfirmation = {
  token: string;
  expires_in: number;
  title: string;
  text: string;
  tone: "danger" | "primary";
  kind: string;
  category: string;
  reasons: string[];
  /** Statements that commit a transaction that is (or may be) open: they always ask. */
  warnings: string[];
  in_transaction: boolean | null;
  statements: string[];
  count: number;
  connection_type: ConnectionType;
  connection: { name: string; host: string; port: number; user: string };
};
export type EditorReply = {
  status: "complete" | "error" | "stopped" | "running" | "session_ended" | "needs_confirmation" | "refused" | "declined" | "invalid" | "idle" | "starting" | "ended" | "none";
  session?: EditorSession | null;
  run?: EditorRun | null;
  confirmation?: EditorConfirmation;
  message?: string;
  code?: string;
  audit_id?: string;
};
export type EditorStop = { stopped: boolean; stop_requested?: boolean; message: string; session: EditorSession | null };
export type EditorClose = { closed: boolean; reason?: "transaction_open" | "transaction_unknown"; message?: string; session: EditorSession | null };
/** /api/editor/use: the tab session's new default database (status "none"
 * when the tab has no session yet; the choice applies when it opens). */
export type EditorUseReply = { status: string; database: string | null; session: EditorSession | null };
/** /api/editor/file/open: a chosen .sql/.txt file, at most 5 MiB. The token
 * binds the tab to the file for this backend's lifetime; the renderer never
 * sends a path for writing. */
export type EditorFileOpenReply =
  | { cancelled: true }
  | { cancelled: false; name: string; sql: string; token: string; warning: string | null };
/** /api/editor/file/save: written atomically (temp file, fsync, rename). */
export type EditorFileSaveReply =
  | { cancelled: true }
  | { cancelled: false; token: string; name: string; path: string };
export type EditorHistoryItem = {
  at: string;
  tab_id: string;
  connection: { profile_id: string | null; name: string | null; host: string; port: number };
  engine: string | null;
  kind: string;
  scope: string;
  sql: string;
  sql_truncated: boolean;
  statements: number;
  statements_run: number;
  duration_ms: number | null;
  rows: number;
  affected_rows: number;
  status: string;
  error_code: number | null;
};
/** saved-query-1.0 (/api/editor/saved/*): a query kept on this computer.
 * Its SQL, name and note are redacted (dbops.redact, as the history) before
 * they are stored; an empty folder is no folder. */
export type SavedQuery = {
  id: string;
  schema_version: "saved-query-1.0";
  name: string;
  folder: string;
  sql: string;
  note: string;
  database: string | null;
  created: string;
  updated: string;
};
export type SavedQueryList = { items: SavedQuery[]; max_entries: number; max_bytes: number; max_sql: number };
export type EditorExport = { format: string; content: string; mime: string; filename: string };
/** catalog-1.0: the schema browser's tables of one schema, or one table's columns and indexes. */
export type CatalogTables = {
  schema_version: "catalog-1.0";
  level: "tables";
  schema: string;
  tables: { name: string; type: "table" | "view" | "system view" | "sequence" }[];
  truncated: boolean;
  limit: number;
  prefix: string | null;
  after: string | null;
  next_after: string | null;
};
export type CatalogColumn = {
  name: string;
  type: string;
  nullable: boolean;
  key: string;
  default: string | null;
  extra: string;
  generated: boolean;
};
export type CatalogIndex = {
  name: string;
  unique: boolean;
  primary: boolean;
  type: string;
  columns: { name: string | null; expression: string | null; sub_part: number | null }[];
};
export type CatalogTable = {
  schema_version: "catalog-1.0";
  level: "table";
  schema: string;
  table: string;
  columns: CatalogColumn[];
  indexes: CatalogIndex[];
};
/** catalog-1.0, level "objects": the routines, triggers or events of one schema (schema browser groups). */
export type CatalogRoutine = { name: string; kind: "procedure" | "function" };
export type CatalogTrigger = { name: string; table: string | null; event: string; timing: string };
export type CatalogEvent = { name: string; status: string };
export type CatalogObjects = {
  schema_version: "catalog-1.0";
  level: "objects";
  schema: string;
  group: "routines" | "triggers" | "events";
  objects: (CatalogRoutine | CatalogTrigger | CatalogEvent)[];
  truncated: boolean;
  limit: number;
};
/** object-search-1.0: the command palette's bounded object search across the connection's schemas. */
export type CatalogObjectKind =
  | "table" | "view" | "system view" | "sequence" | "procedure" | "function" | "trigger" | "event";
export type CatalogObject = { kind: CatalogObjectKind; schema: string; name: string };
export type ObjectSearch = {
  schema_version: "object-search-1.0";
  text: string;
  objects: CatalogObject[];
  truncated: boolean;
  limit: number;
};
/** Bounded (50 matches, 2 s) object name search; names with the text anywhere. */
export const searchObjects = (connection: Connection, text: string, signal?: AbortSignal) =>
  api<ObjectSearch>("live/object-search", { connection, text }, signal);

export type AppUpdateInfo = {
  schema_version: "app-update-1.0";
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_title: string;
  release_notes: string;
  published_at: string;
  html_url: string;
  asset_name?: string | null;
  asset_url?: string | null;
  asset_size?: number | null;
  /** The release file the desktop app installs (macOS .zip, Windows -setup.exe). */
  update_asset_name?: string | null;
  update_asset_url?: string | null;
  update_asset_size?: number | null;
  /** The published .sha256 of the download and of the update file, when the release has one. */
  asset_checksum_url?: string | null;
  update_checksum_url?: string | null;
  /** When the release metadata was read (UTC, ISO 8601). */
  checked_at?: string;
  error?: string;
  /** A short plain reason when the check failed. */
  reason?: string;
  /** The outcome kept in the workspace store (present from the workspace). */
  last_check?: AppUpdateLastCheck | null;
};

/** The last update check kept on this computer (never release notes or URLs). */
export type AppUpdateLastCheck = {
  checked_at: string;
  outcome: "up_to_date" | "available" | "failed";
  current_version: string;
  latest_version: string | null;
  reason: string | null;
};

/** The backend's download of the update file (app_update.stage_update). */
export type AppUpdateStaging = {
  schema_version: "app-update-stage-1.0";
  state: "running" | "done" | "failed";
  version: string | null;
  received: number;
  total: number | null;
  reason: string | null;
};

/** Asks GitHub for the latest release: Check for updates, or the automatic check when it is on. */
export const checkAppUpdate = (force = false, signal?: AbortSignal) =>
  api<AppUpdateInfo>("app/update/check", { force }, signal);

/** The stored last check, the setting and the update download; local only, never the network. */
export const appUpdateStatus = (signal?: AbortSignal) =>
  api<{
    schema_version: "app-update-status-1.0"; current_version: string; last_check: AppUpdateLastCheck | null;
    auto_check?: boolean; staging?: AppUpdateStaging | null;
    staged?: { version: string; file: string; size: number } | null;
    /** Dump, restore or clone operations running now (quitting stops them). */
    active_operations?: string[];
  }>("app/update/status", {}, signal);

/** Download and verify the update file the last check found (answers at once; progress in status). */
export const stageAppUpdate = (signal?: AbortSignal) =>
  api<AppUpdateStaging>("app/update/stage", {}, signal);

/** "Check for updates automatically": read, or store when *auto_check* is given. */
export const appUpdateSettings = (auto_check?: boolean, signal?: AbortSignal) =>
  api<{ schema_version: "app-update-settings-1.0"; auto_check: boolean }>(
    "app/update/settings", auto_check === undefined ? {} : { auto_check }, signal);

export const downloadAppUpdate = (asset_url?: string | null, release_url?: string | null, signal?: AbortSignal) =>
  api<{ status: string; download_path?: string; message: string; html_url?: string }>(
    "app/update/download",
    { asset_url, release_url },
    signal
  );

// Connection readiness and imports: read-only facts, never credentials.
export type Readiness = {
  engine: string; flavor: string; product: string; version: string;
  server_base?: string | null;
  read_only: boolean | null; super_read_only: boolean | null;
  performance_schema: boolean | null; replica: boolean | null;
  group_member: boolean | null; galera_member: boolean | null;
  privileges: Record<string, boolean | null>;
  actions: Record<string, { allowed: boolean | null; need: string; note: string }>;
  notes: string[]; checked_at: string;
};
export const readReadiness = (connection: Connection) => api<Readiness>("live/readiness", { connection });
export type ConnectionImportTool = "workbench" | "dbeaver";
export type ImportedConnection = Pick<Connection, "name" | "host" | "port" | "user" | "database" | "ssh_host" | "ssh_user" | "ssh_port"> & { error?: string };
export type ConnectionImportResult = { items: ImportedConnection[]; found: boolean; cancelled: boolean };
export const previewConnections = (tool: ConnectionImportTool, choose = false) =>
  api<ConnectionImportResult>("connections/import", { tool, choose });

// ---- Host and Recordings (batch ebpf-1218) -------------------------------------
// Read host: opens SSH, only from a click. Recordings need a proved Remote
// management link, passwordless sudo for bpftrace and a review token per run.
/** Read the host. *open* is true only for the user's Read host click, which
 * may sign in to SSH; Refresh all sends false and gets no_session instead. */
export const hostRead = (connection: Connection, interval: number, open: boolean, signal?: AbortSignal) =>
  api<HostResponse>("remote/host", { connection, interval, open }, signal);
export const traceReadiness = (connection: Connection, signal?: AbortSignal) =>
  api<TraceReadiness>("remote/trace/readiness", { connection }, signal);
export const tracePlan = (
  connection: Connection,
  catalog_id: string,
  options: Record<string, number | boolean>,
  signal?: AbortSignal,
) => api<TracePlan>("remote/trace/plan", { connection, catalog_id, options }, signal);
export const traceRun = (token: string, signal?: AbortSignal) =>
  api<{ recording_id: string; state: RecordingState }>("remote/trace/run", { token }, signal);
export const traceCancel = (recording_id: string, signal?: AbortSignal) =>
  api<{ recording_id: string; state?: RecordingState; message?: string; busy_until?: string | null }>(
    "remote/trace/cancel", { recording_id }, signal);
export const traceList = (connection: Connection, signal?: AbortSignal) =>
  api<{ recordings: Recording[] }>("remote/trace/list", { connection }, signal);
export const traceGet = (recording_id: string, signal?: AbortSignal) =>
  api<Recording>("remote/trace/get", { recording_id }, signal);
export const traceSave = (recording_id: string, signal?: AbortSignal) =>
  api<{ recording_id: string; saved?: boolean }>("remote/trace/save", { recording_id }, signal);
export const traceDelete = (recording_id: string, signal?: AbortSignal) =>
  api<{ recording_id: string; deleted?: boolean }>("remote/trace/delete", { recording_id }, signal);
/** Whether a server runs DuckDB and through which route (connection/test `duckdb`; absent for other servers). */
export type DuckDBFacet = {
  route: "mariadb-plugin" | "alisql";
  enabled: boolean | null;
  duckdb_version: string | null;
};
