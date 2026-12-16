// Unit tests for digestTimes.ts (Query digest's time range: keys, the
// Performance Schema overlap rule, quick ranges and the button's text).
// Run: node test/digest-times.mjs
//
// The keys follow slowlog.normalize_bound in Python: both ends inclusive to
// the precision written, wall-clock digits never moved to another zone.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { transformWithEsbuild } from "vite";

const source = await fs.readFile(new URL("../src/digestTimes.ts", import.meta.url), "utf8");
const { code } = await transformWithEsbuild(source, "digestTimes.ts", { loader: "ts", format: "esm", target: "es2020" });
const { ANY_TIME, inputValue, overlaps, quickLabel, quickRange, quickResolvedText, rangeActive, rangeProblem, rangeText, sameRange, timeKey, wallText } =
  await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));

// Keys: padded down for From, up for To, like Python's normalize_bound.
assert.equal(timeKey("2026-10-31T10:00"), "2026-10-31 10:00:00.000000");
assert.equal(timeKey("2026-10-31T10:00", true), "2026-10-31 10:00:59.999999");
assert.equal(timeKey("2026-10-31", true), "2026-10-31 23:59:59.999999");
assert.equal(timeKey("2026-10-31 10:00:05.5", true), "2026-10-31 10:00:05.599999");
assert.equal(timeKey("2026-10-31 10:00:05.123456"), "2026-10-31 10:00:05.123456");
for (const bad of ["", "soon", "2026-02-30T10:00", "2026-10-31T24:00", "31/10/2026"]) assert.equal(timeKey(bad), null, bad);

// Problems: unreadable values and From after To; an open end is fine.
assert.equal(rangeProblem(ANY_TIME), "");
assert.equal(rangeProblem({ from: "2026-10-31T10:00", to: "" }), "");
assert.equal(rangeProblem({ from: "2026-10-31T11:00", to: "2026-10-31T10:00" }), "From must be before To.");
assert.equal(rangeProblem({ from: "2026-10-31T10:00", to: "2026-10-31T10:00" }), "", "one minute, both ends included");
assert.equal(rangeProblem({ from: "x", to: "" }), "From is not a date and time.");
assert.equal(rangeActive(ANY_TIME), false);
assert.equal(rangeActive({ from: "", to: "2026-10-31T10:00" }), true);
assert.equal(rangeActive({ from: "", to: "", quick: "hour" }), true);
assert.equal(sameRange({ from: "", to: "", quick: "hour" }, { from: "", to: "", quick: "hour" }), true);
assert.equal(sameRange({ from: "", to: "", quick: "hour" }, { from: "", to: "", quick: "day" }), false);
assert.equal(sameRange({ from: "", to: "", quick: "hour" }, ANY_TIME), false);
assert.equal(sameRange({ from: "2026-10-31T09:00", to: "2026-10-31T10:00" }, { from: "2026-10-31T09:00", to: "2026-10-31T10:00" }), true);
assert.equal(overlaps(null, null, { from: "", to: "", quick: "hour" }), true, "unresolved quick range keeps rows");

// Performance Schema: a statement is kept when first seen <= To and last seen >= From.
const range = { from: "2026-10-31T10:00", to: "2026-10-31T11:00" };
assert.equal(overlaps("2026-10-31 09:00:00.000000", "2026-10-31 10:00:00.000000", range), true, "last seen at From");
assert.equal(overlaps("2026-10-31 11:00:30.000000", "2026-10-31 12:00:00.000000", range), true, "first seen inside the To minute");
assert.equal(overlaps("2026-10-31 11:01:00.000000", "2026-10-31 12:00:00.000000", range), false, "first seen after To");
assert.equal(overlaps("2026-10-31 08:00:00.000000", "2026-10-31 09:59:59.999999", range), false, "last seen before From");
assert.equal(overlaps("2026-10-31 08:00:00", "2026-10-31 12:00:00", range), true, "spans the range");
assert.equal(overlaps(null, null, range), false, "no times: not seen in the range");
assert.equal(overlaps(null, null, ANY_TIME), true, "no range keeps everything");

// Quick ranges end at the anchor (the newest time in the report), in its clock.
assert.deepEqual(quickRange("hour", "2026-10-31 10:07:23.840005"),
  { from: "2026-10-31T09:07:23", to: "2026-10-31T10:07:23", quick: "hour" });
assert.deepEqual(quickRange("day", "2026-03-01 00:30:00"), { from: "2026-02-28T00:30:00", to: "2026-03-01T00:30:00", quick: "day" });
assert.deepEqual(quickRange("today", "2026-10-31 18:24:14"), { from: "2026-10-31T00:00:00", to: "2026-10-31T18:24:14", quick: "today" });
// A wall-clock hour is 3,600 s of digits: no local daylight saving rule applies.
assert.deepEqual(quickRange("hour", "2026-03-08 03:30:00"), { from: "2026-03-08T02:30:00", to: "2026-03-08T03:30:00", quick: "hour" });
assert.equal(quickRange("hour", null), null);

// Values for the datetime-local fields, and the button's text.
assert.equal(inputValue("2026-10-31 10:07:23.840005"), "2026-10-31T10:07:23");
assert.equal(inputValue("2026-10-31T10:07"), "2026-10-31T10:07:00");
assert.equal(inputValue(""), "");
assert.equal(rangeText(ANY_TIME), "Any time");
assert.equal(rangeText({ from: "", to: "", quick: "hour" }), "Last hour");
assert.equal(rangeText({ from: "a", to: "b", quick: "day" }), "Last 24 hours");
assert.equal(quickLabel("hour"), "Last hour");
assert.equal(quickLabel("day"), "Last 24 hours");
assert.equal(quickLabel("today"), "Today");
assert.equal(quickResolvedText("hour", null, null), "Last hour");
const resolvedSame = quickResolvedText("hour", "2026-10-31 10:02:00.000000", "2026-10-31 11:02:00.000000");
assert.ok(resolvedSame.startsWith("Last hour · ") && resolvedSame.includes(" to "), resolvedSame);
assert.ok(!resolvedSame.includes("31"), `same-day quick range omits the date: ${resolvedSame}`);
const resolvedCross = quickResolvedText("day", "2026-10-30 10:02:00.000000", "2026-10-31 10:02:00.000000");
assert.ok(resolvedCross.startsWith("Last 24 hours · ") && resolvedCross.includes("30") && resolvedCross.includes("31"), resolvedCross);
assert.ok(quickResolvedText("hour", "2026-10-31 10:02:00", null).startsWith("Last hour · From "));
assert.ok(quickResolvedText("hour", null, "2026-10-31 11:02:00").startsWith("Last hour · Until "));
const same = rangeText({ from: "2026-10-31T09:00", to: "2026-10-31T10:30" });
assert.ok(same.startsWith(wallText("2026-10-31T09:00")) && same.includes(" to "), same);
assert.ok(!same.split(" to ")[1].includes("31"), `a range within one day names the day once: ${same}`);
assert.ok(rangeText({ from: "2026-10-31T09:00", to: "" }).startsWith("From "));
assert.ok(rangeText({ from: "", to: "2026-10-31T09:00" }).startsWith("Until "));
// Wall text keeps the digits as written (never shifted by this computer's zone).
assert.match(wallText("2026-10-31 23:30:00"), /31/);
assert.match(wallText("2026-10-31 23:30:00"), /11:30|23:30/);

// ---- slowLogApi.ts types and request body (QD06) ---------------------------
const workspaceDir = fileURLToPath(new URL("..", import.meta.url));
const repoDir = fileURLToPath(new URL("../../..", import.meta.url));
const schema = JSON.parse(await fs.readFile(path.join(repoDir, "docs/schemas/slow-log-1.0.json"), "utf8"));
const schemaCacheStates = schema.properties.cache.properties.state.enum;
assert.deepEqual([...schemaCacheStates].sort(), ["hit", "off", "read", "rebuilt", "too_large", "unavailable"]);
assert.equal(schema.properties.cache.type, "object", "schema defines cache as an optional object, not null");

// Type-check slowLogApi.ts against every backend cache state, nullable metrics,
// database request field, and non-null report cache object.
const virtualCheckFile = path.join(workspaceDir, "src/__slowLogApi_contract_check.ts");
const virtualSource = `
import type {
  SlowLogCacheState, SlowLogCacheStatus, SlowLogCacheStatusState,
  SlowLogQuery, SlowLogReport, SlowLogStatement,
} from "./slowLogApi";

const reportStates: SlowLogCacheState[] = ${JSON.stringify(schemaCacheStates)};
const statusStates: SlowLogCacheStatusState[] = ["empty", "ready", "changed", "too_large", "off", "unavailable"];
const unavailableStatus: SlowLogCacheStatus = {
  state: "unavailable",
  coverage: [],
  rows: 0,
  bytes: 0,
  read_at: null,
  covers: false,
  line: "The cache is unavailable. Run reads the source.",
  hint: "Not all in the cache: Run reads mysql.slow_log.",
};
const nullableStmt: SlowLogStatement = {
  digest: null,
  fingerprint_id: "0123456789abcdef",
  digest_text: "SELECT ?",
  schema: null,
  count: 1,
  total_ms: 1.5,
  avg_ms: 1.5,
  min_ms: 1.5,
  max_ms: 1.5,
  p95_ms: null,
  p99_ms: null,
  p999_ms: null,
  lock_time_ms: null,
  rows_sent: null,
  rows_examined: null,
  examined_per_sent: null,
  rows_affected: null,
  bytes_sent: null,
  no_index_used: null,
  no_good_index_used: null,
  tmp_tables: null,
  tmp_disk_tables: null,
  sort_merge_passes: null,
  select_scan: null,
  select_full_join: null,
  select_range_check: null,
  filesort: null,
  filesort_on_disk: null,
  errors: null,
  killed: null,
  sample_text: null,
  sample_truncated: false,
  sample: null,
  first_seen: null,
  last_seen: null,
  users: [],
  hosts: [],
  histogram: [],
  admin: false,
  flags: [],
  cpu_ms: null,
  new: false,
  capture_problem: null,
  analysis_sql: null,
  analysis_warning: "",
  source: "slow_log_file",
};
const offReport: SlowLogReport = {
  schema_version: "slow-log-1.0",
  source: { kind: "table", table: "mysql.slow_log", rows: 1, rows_read: 1, capped: false },
  engine: "mysql",
  flavor: "mysql",
  server_product: "MySQL",
  server_base: null,
  server_version: "8.4.13",
  clock: { kind: "server", label: "Server time", offsets: [], text: "Server time." },
  time_meaning: { event: "end", text: "End time." },
  range: { from: null, to: null, quick: "hour", applied: false },
  cache: { state: "off", read_at: null, coverage: [], rows: 0, line: "The cache needs a saved connection." },
  filters: { user: null, database: "shop" },
  order: "total",
  limit: 50,
  span: { first: null, last: null },
  anchor: null,
  totals: { statements: 1, executions: 1, total_ms: 1.5, in_range: 1, out_of_range: 0 },
  others: null,
  users: [],
  databases: [],
  parse: {
    bytes: 0, lines: 0, entries: 1, malformed: 0, problems: [],
    long_lines: 0, truncated_statements: 0, admin_commands: 0, excluded_own: 0, no_time: 1, inferred_times: 0,
  },
  notes: [],
  statements: [nullableStmt],
};
const queryWithDb: SlowLogQuery = { order: "total", limit: 50, from: "", to: "", user: "", database: "shop", quick: "hour", cache: true, refresh: false };
const queryNullDb: SlowLogQuery = { order: "total", limit: 50, from: "", to: "", user: "", database: null };
// @ts-expect-error cache is optional in slow-log-1.0.json, never null
const badNullCache: SlowLogReport["cache"] = null;
void [reportStates, statusStates, unavailableStatus, offReport, queryWithDb, queryNullDb, badNullCache];
`;
const configPath = path.join(workspaceDir, "tsconfig.json");
const configFile = ts.readConfigFile(configPath, ts.sys.readFile);
const parsed = ts.parseJsonConfigFileContent(configFile.config, ts.sys, workspaceDir);
const host = ts.createCompilerHost(parsed.options);
const origGetSourceFile = host.getSourceFile.bind(host);
const origFileExists = host.fileExists.bind(host);
const origReadFile = host.readFile.bind(host);
host.fileExists = (f) => path.resolve(f) === virtualCheckFile || origFileExists(f);
host.readFile = (f) => (path.resolve(f) === virtualCheckFile ? virtualSource : origReadFile(f));
host.getSourceFile = (f, lang, onErr, shouldCreate) => path.resolve(f) === virtualCheckFile
  ? ts.createSourceFile(f, virtualSource, lang)
  : origGetSourceFile(f, lang, onErr, shouldCreate);
const program = ts.createProgram([virtualCheckFile], parsed.options, host);
const diagnostics = ts.getPreEmitDiagnostics(program, program.getSourceFile(virtualCheckFile));
assert.deepEqual(
  diagnostics.map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n")),
  [],
  "slowLogApi.ts types match slow-log-1.0.json and backend cache states",
);

// Runtime check: slowLogApi forwards optional database when provided and omits it when undefined.
const apiSrc = await fs.readFile(new URL("../src/slowLogApi.ts", import.meta.url), "utf8");
const stubbedSrc = apiSrc.replace(
  /import \{ api, [^}]+\} from "\.\/api";/,
  "export const sent = []; const api = (endpoint, body) => { sent.push({ endpoint, body }); return Promise.resolve({}); };",
);
const { code: apiCode } = await transformWithEsbuild(stubbedSrc, "slowLogApi.ts", { loader: "ts", format: "esm", target: "es2020" });
const slowLogApi = await import("data:text/javascript;base64," + Buffer.from(apiCode).toString("base64"));
const fakeConn = { name: "Test", host: "127.0.0.1", port: 3306, user: "root", database: "shop", ssl_mode: "PREFERRED" };
const fakeFile = { file_id: "f1", name: "slow.log", size: 100, modified: null };
await slowLogApi.readSlowLogTable(fakeConn, { order: "total", limit: 50, from: "", to: "", user: "", database: "shop", quick: "hour", cache: true });
await slowLogApi.readSlowLogTable(fakeConn, { order: "total", limit: 50, from: "", to: "", user: "", database: "", quick: "hour" });
await slowLogApi.readSlowLogTable(fakeConn, { order: "total", limit: 50, from: "", to: "", user: "", quick: "hour" });
await slowLogApi.readSlowLog(fakeFile, { order: "total", limit: 50, from: "", to: "", user: "", database: "crm", cache: true }, "abcdef12");
assert.equal(slowLogApi.sent[0].body.database, "shop");
assert.equal(slowLogApi.sent[1].body.database, null);
assert.equal("database" in slowLogApi.sent[2].body, false);
assert.equal(slowLogApi.sent[3].body.database, "crm");

console.log("digest-times: ok");
