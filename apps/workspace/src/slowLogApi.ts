// Query digest's slow log sources: typed calls for /api/slow-log/* (a slow
// query log file on this computer, slowlog_api.py) and /api/live/slow-log
// (mysql.slow_log over the connection in use, slow_queries.py). Both answer
// slow-log-1.0 (docs/schemas/slow-log-1.0.json); a file read with a
// progress_id reports slow-log-progress-1.0. Python writes every number and
// sentence; the view lays them out.
import { api, type Connection, type DigestHistogramBucket } from "./api";
import type { QuickRange } from "./digestTimes";

export type SlowLogOrder = "total" | "count" | "avg" | "max" | "p95" | "lock" | "examined" | "sent";
export type SlowLogQuick = QuickRange;
export type SlowLogCacheInterval = { from: string | null; to: string | null };
export type SlowLogCacheState = "hit" | "read" | "rebuilt" | "too_large" | "unavailable" | "off";
export type SlowLogReportCache = {
  state: SlowLogCacheState;
  /** When the cached data was read from the source, UTC ISO string, or null. */
  read_at: string | null;
  /** Table intervals in server clock keys; empty array for a file. */
  coverage: SlowLogCacheInterval[];
  rows: number;
  /** Sentence written by Python for the report summary. */
  line: string;
};
export type SlowLogCacheAction = "status" | "clear";
export type SlowLogCacheStatusState = "empty" | "ready" | "changed" | "too_large" | "off" | "unavailable";
export type SlowLogCacheRequest =
  | {
      action: SlowLogCacheAction;
      source: "table";
      connection: Connection;
      from?: string | null;
      to?: string | null;
      quick?: SlowLogQuick | null;
    }
  | {
      action: SlowLogCacheAction;
      source: "file";
      file_id: string;
    };
export type SlowLogCacheStatus = {
  state: SlowLogCacheStatusState;
  coverage: SlowLogCacheInterval[];
  rows: number;
  bytes: number;
  read_at: string | null;
  covers: boolean | null;
  line: string;
  hint: string;
};
export type SlowLogName = { name: string; count: number };
export type SlowLogSample = {
  text: string;
  truncated: boolean;
  db: string | null;
  user: string | null;
  host: string | null;
  /** As the log writes it, in the report's clock. */
  time: string | null;
  thread_id: number | null;
  query_time_ms: number;
  /** The entry's first line in the file; null for the table. */
  line: number | null;
};
/** One slow-log-1.0 statement (docs/schemas/slow-log-1.0.json): optional log
 * metrics are explicitly nullable when the log format or server omits them. */
export type SlowLogStatement = {
  digest: null;
  fingerprint_id: string;
  digest_text: string;
  schema: string | null;
  count: number;
  total_ms: number;
  avg_ms: number;
  min_ms: number;
  max_ms: number;
  p95_ms: number | null;
  p99_ms: number | null;
  p999_ms: number | null;
  lock_time_ms: number | null;
  rows_sent: number | null;
  rows_examined: number | null;
  examined_per_sent: number | null;
  rows_affected: number | null;
  bytes_sent: number | null;
  no_index_used: null;
  no_good_index_used: null;
  tmp_tables: number | null;
  tmp_disk_tables: number | null;
  sort_merge_passes: number | null;
  select_scan: number | null;
  select_full_join: number | null;
  select_range_check: null;
  filesort: number | null;
  filesort_on_disk: number | null;
  errors: number | null;
  killed: number | null;
  sample_text: string | null;
  sample_truncated: boolean;
  sample: SlowLogSample | null;
  first_seen: string | null;
  last_seen: string | null;
  users: SlowLogName[];
  hosts: SlowLogName[];
  histogram: DigestHistogramBucket[];
  admin: boolean;
  flags: string[];
  cpu_ms: null;
  new: boolean;
  capture_problem: string | null;
  analysis_sql: string | null;
  analysis_warning: string;
  source: "slow_log_file" | "mysql.slow_log";
};
export type SlowLogClock = {
  kind: "utc" | "offset" | "local" | "mixed" | "none" | "server";
  /** A short name: "UTC", "UTC-03:00", "Server local time", "Server time (UTC-03:00)". */
  label: string | null;
  offsets: string[];
  /** One sentence on what the times mean. */
  text: string;
};
export type SlowLogFileSource = { kind: "file"; name: string; size_bytes: number; modified: string | null; file_id?: string };
export type SlowLogTableSource = { kind: "table"; table: "mysql.slow_log"; rows: number | null; rows_read: number; capped: boolean };
export type SlowLogReport = {
  schema_version: "slow-log-1.0";
  source: SlowLogFileSource | SlowLogTableSource;
  engine: "mysql" | "mariadb" | null;
  flavor: "mysql" | "percona" | "villagesql" | "mariadb" | null;
  server_product: string | null;
  server_base?: "mysql" | "percona" | null;
  server_version: string | null;
  clock: SlowLogClock;
  time_meaning: { event: "end" | "start" | null; text: string };
  range: { from: string | null; to: string | null; quick?: SlowLogQuick | null; applied: boolean };
  cache?: SlowLogReportCache;
  filters: { user: string | null; database: string | null };
  order: SlowLogOrder;
  limit: number;
  /** The earliest and latest time in the whole source, whatever the range. */
  span: { first: string | null; last: string | null };
  /** The newest time the source knows (quick ranges end here). */
  anchor: string | null;
  totals: { statements: number; executions: number; total_ms: number; in_range: number; out_of_range: number };
  others: { statements: number; executions: number; total_ms: number } | null;
  users: SlowLogName[];
  databases: SlowLogName[];
  parse: {
    bytes: number; lines: number; entries: number; malformed: number;
    problems: { line: number | null; reason: string }[];
    long_lines: number; truncated_statements: number; admin_commands: number; excluded_own: number;
    no_time: number; inferred_times: number;
  };
  notes: string[];
  statements: SlowLogStatement[];
};
export type SlowLogFile = { file_id: string; name: string; size: number; modified: string | null };
export type SlowLogChoice = SlowLogFile | { cancelled: true };
export type SlowLogProgress = {
  schema_version: "slow-log-progress-1.0";
  phase: "reading" | "done" | "stopped" | "failed" | "unknown";
  bytes_read: number;
  bytes_total: number | null;
  percent: number | null;
  elapsed_s: number | null;
  stop_requested: boolean;
};
/** What a slow log read asks for (both sources). */
export type SlowLogQuery = {
  order: SlowLogOrder;
  limit: number;
  /** "YYYY-MM-DDTHH:MM[:SS]" or "YYYY-MM-DD HH:MM:SS.ffffff" or "" (no bound), in the source's clock. */
  from: string;
  to: string;
  /** "" for every user. */
  user: string;
  /** Optional default database filter ("" or null for every database). */
  database?: string | null;
  /** Table source only: server-resolved quick range; from and to are sent as null when set. */
  quick?: SlowLogQuick | null;
  /** Read from and save to the local slow-log cache. */
  cache?: boolean;
  /** Skip the cache lookup and read the source again (saves when cache is true). */
  refresh?: boolean;
};

function commonBody(query: SlowLogQuery) {
  return {
    order: query.order,
    limit: query.limit,
    user: query.user || null,
    ...(query.database !== undefined ? { database: query.database || null } : {}),
    cache: Boolean(query.cache),
    refresh: Boolean(query.refresh),
  };
}

/** The native file chooser (any file: slow logs often have no extension). */
export const chooseSlowLog = () => api<SlowLogChoice>("slow-log/choose", {});
/** A typed path, checked the same way. */
export const openSlowLogPath = (path: string) => api<SlowLogFile>("slow-log/open-path", { path });
/** Read the whole file into a report; progress_id lets slowLogProgress and stopSlowLog follow it. */
export const readSlowLog = (file: SlowLogFile, query: SlowLogQuery, progressId: string, signal?: AbortSignal) =>
  api<SlowLogReport>("slow-log/read", {
    file_id: file.file_id,
    progress_id: progressId,
    from: query.from || null,
    to: query.to || null,
    ...commonBody(query),
  }, signal);
export const slowLogProgress = (progressId: string, signal?: AbortSignal) =>
  api<SlowLogProgress>("slow-log/progress", { progress_id: progressId }, signal);
export const stopSlowLog = (progressId: string) =>
  api<{ stop_requested: boolean; message: string }>("slow-log/stop", { progress_id: progressId });
/** mysql.slow_log of the connection in use, inside the range. */
export const readSlowLogTable = (connection: Connection, query: SlowLogQuery, signal?: AbortSignal) => {
  const quick = query.quick ?? null;
  return api<SlowLogReport>("live/slow-log", {
    connection,
    from: quick ? null : (query.from || null),
    to: quick ? null : (query.to || null),
    quick,
    ...commonBody(query),
  }, signal);
};
/** Local cache status or clear (never connects to a server). */
export const slowLogCache = (request: SlowLogCacheRequest, signal?: AbortSignal) => {
  if (request.source === "table") {
    const quick = request.quick ?? null;
    return api<SlowLogCacheStatus>("slow-log/cache", {
      action: request.action,
      source: "table",
      connection: request.connection,
      from: quick ? null : (request.from || null),
      to: quick ? null : (request.to || null),
      quick,
    }, signal);
  }
  return api<SlowLogCacheStatus>("slow-log/cache", {
    action: request.action,
    source: "file",
    file_id: request.file_id,
  }, signal);
};

/** A random id for one read's progress (8 to 64 characters of [A-Za-z0-9_-]). */
export function progressId() {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
