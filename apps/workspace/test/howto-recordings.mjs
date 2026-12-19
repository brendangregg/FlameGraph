// How-to guide recordings (docs/screenshots/howto-<id>.gif): short animated
// GIFs of common tasks, driven through the real built workspace the same way
// readme-screenshots.mjs captures the PNGs (perf harness, throwaway HOME and
// store, fixture-backed reads, frozen clock, nothing outside 127.0.0.1).
//
// While a guide records, a caption near the bottom right names the keys being
// pressed and a dot follows the pointer; both are injected into the page by
// this script only and are never part of the app bundle.
//
// Frames are page screenshots at a fixed rate, encoded with gifski. A GIF
// over 1.5 MB is re-encoded smaller (quality, then width, then fps).
//
//   npm run build && npm run docs:howtos      (writes docs/screenshots)
//   node test/howto-recordings.mjs --only multi-cursor
//   node test/howto-recordings.mjs --out DIR  (writes DIR instead)
//   node test/howto-recordings.mjs --stale    (records only guides whose
//     sources changed since the manifest entry; prints their ids, or
//     "No stale how-to GIFs." and exits without starting a browser)
//   --dry-run (with --stale): print the stale ids without recording.
//
// Each guide declares its sources (1 to 8 repo-relative files: the place
// components it drives, their CSS, the feature's client module; never shared
// kit files). After a guide records, its entry in howto-manifest.json (in the
// output folder) is updated: sha256 of each source, the app version and the
// recording time (contract: docs/screenshots/howto-manifest.json).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chooseConnection, openConnectionPicker } from "./chrome-helpers.mjs";
import { EDITOR, editorSelection, setEditorText, waitForEditorText } from "./editor-helpers.mjs";
import { load, open, pause } from "./perf-harness.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const onlyFlag = process.argv.indexOf("--only");
const only = onlyFlag > 0 ? process.argv[onlyFlag + 1] : "";
const staleFlag = process.argv.includes("--stale");
const dryRun = process.argv.includes("--dry-run");
if (staleFlag && only) throw new Error("--stale and --only cannot be used together.");
const outFlag = process.argv.indexOf("--out");
const out = path.resolve(outFlag > 0 ? process.argv[outFlag + 1] : path.join(root, "docs/screenshots"));
const GIFSKI = "/opt/homebrew/bin/gifski";
const SIZE = { width: 1280, height: 800 };
const FPS = 10;
const MAX_BYTES = 1.5 * 1024 * 1024;
// The same frozen moment as the README screenshots.
const CLOCK = "2026-10-14T16:26:00Z";
const RUN_SQL = "SELECT id, customer_id, status, total FROM orders WHERE status = 'new' ORDER BY id LIMIT 24;";

await fs.access(GIFSKI).catch(() => {
  throw new Error(`gifski not found at ${GIFSKI}: install it (brew install gifski) to record the how-to GIFs.`);
});
await fs.access(path.join(root, "myflames/ui_assets/index.html")).catch(() => {
  throw new Error("No built workspace in myflames/ui_assets: run `npm run build` in apps/workspace first.");
});
await fs.mkdir(out, { recursive: true });

// ---- fixtures (as readme-screenshots.mjs, plus capture jobs for Explore) ----
const health = await load("health-mysql-8.4-full.json");
const schemas = await load("schemas-mysql-8.4.json");
schemas.schemas = [{ name: "shop", tables: 4, system: false }, ...schemas.schemas.filter((s) => s.system)];
schemas.user_tables = 4;
const ORDERS_COLUMNS = ["id", "customer_id", "status", "total", "created_at"]
  .map((name) => ({ name, type: name === "id" || name === "customer_id" ? "int" : name === "total" ? "decimal(10,2)" : name === "created_at" ? "datetime" : "varchar(20)", nullable: false, key: name === "id" ? "PRI" : "", default: null, extra: "", generated: false }));
const catalog = (body) => body.table
  ? { schema_version: "catalog-1.0", level: "table", schema: body.schema, table: body.table, columns: ORDERS_COLUMNS, indexes: [] }
  : { schema_version: "catalog-1.0", level: "tables", schema: body.schema, truncated: false, limit: 200, prefix: null, after: null,
    next_after: null, tables: [{ name: "customers", type: "table" }, { name: "order_items", type: "table" }, { name: "orders", type: "table" }, { name: "products", type: "table" }] };
// The mocked session reflects the transaction the recording opened: only the
// transaction guide sets txOpen, and it rolls back before it ends.
let txOpen = false;
const session = (over = {}) => ({
  schema_version: "editor-session-1.0", tab_id: "1", state: "idle",
  connection: { profile_id: null, name: "Dev MySQL", host: "dev.example", port: 3306, user: "dba", type: "development", read_only: false },
  engine: "mysql", server_version: "8.4.11", connection_id: 42, autocommit: true, in_transaction: txOpen,
  transaction_source: "performance_schema", transaction_note: null, sql_mode: "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES",
  backslash_escapes: true, safe_updates: true, safe_updates_default: true, read_only_transactions: false,
  started_at: CLOCK, idle_seconds: 0, idle_timeout_seconds: 1800, ended: false, ended_reason: null, message: null, notes: [], run: null,
  ...over,
});
const READ_VERBS = new Set(["select", "show", "with", "explain", "describe", "rollback"]);
const statement = (sql) => {
  const verb = sql.trim().split(/\s+/)[0].toLowerCase().replace(/;$/, "");
  const kind = READ_VERBS.has(verb) ? "read" : "write";
  return { index: 0, text: sql, start: 0, end: sql.length, verb, kind, category: kind, status: "ok", duration_ms: 12 };
};
const runBase = (sql) => ({
  schema_version: "editor-run-1.0", id: "run-1", kind: "run", state: "complete", scope: "selection",
  started_at: CLOCK, finished_at: CLOCK, duration_ms: 12, limit: 1000, statements: [statement(sql)],
  error: null, stopped: null, message: null, audit_id: null, history_id: null,
});
// A write's reply (no rows): START TRANSACTION opens the session's
// transaction, Roll back in the transaction pill closes it.
const writeRun = (sql, affected = 0) => ({ ...runBase(sql),
  results: [{ type: "ok", statement: 0, affected_rows: affected, info: null, warnings: 0, duration_ms: 3 }],
  counts: { statements: 1, run: 1, rows: 0, affected_rows: affected, warnings: 0, errors: 0 } });
const editorRun = (sql) => {
  // The transaction guide re-reads the row it just updated.
  const one = /WHERE id = 7/i.test(sql);
  const columns = (one ? ["id", "status"] : ["id", "customer_id", "status", "total", "created_at"]).map((name) => ({ name, hex: false, type: null }));
  const rows = one ? [["7", "paid"]] : Array.from({ length: 24 }, (_, i) => [String(i + 1), String(100 + i), i % 3 ? "paid" : "new",
    (19.5 + i * 3.25).toFixed(2), `2026-10-${String(1 + (i % 28)).padStart(2, "0")} 10:00:00`]);
  return { ...runBase(sql),
    results: [{ type: "rows", statement: 0, columns, columns_known: true, rows, row_count: rows.length, truncated: false,
      limit: 1000, stopped: null, label: null, server_rows: rows.length, warnings: 0, duration_ms: 12 }],
    counts: { statements: 1, run: 1, rows: rows.length, affected_rows: 0, warnings: 0, errors: 0 } };
};
const explainRun = (sql) => {
  const columns = ["id", "select_type", "table", "partitions", "type", "possible_keys", "key", "key_len", "ref", "rows", "filtered", "Extra"]
    .map((name) => ({ name, hex: false, type: null }));
  const rows = [["1", "SIMPLE", "orders", null, "ALL", "status", null, null, null, "24", "100.00", "Using where"]];
  return { ...runBase(sql),
    results: [{ type: "rows", statement: 0, columns, columns_known: true, rows, row_count: 1, truncated: false,
      limit: 1000, stopped: null, label: null, server_rows: 1, warnings: 0, duration_ms: 3 }],
    counts: { statements: 1, run: 1, rows: 1, affected_rows: 0, warnings: 0, errors: 0 } };
};
// Explore captures EXPLAIN FORMAT=JSON (MySQL format 2), without actual
// execution counters. Adapt the simple scan fixture to the editor's query.
const scanFixture = JSON.parse(await fs.readFile(path.join(root, "test/fixtures/explain-001-table-scan-users-no-filter.json"), "utf8"));
const PLAN_RAW = JSON.stringify({
  ...Object.fromEntries(Object.entries(scanFixture).filter(([key]) => !key.startsWith("actual_"))),
  query: RUN_SQL, operation: "Table scan on orders", table_name: "orders", schema_name: "shop",
  used_columns: ["id", "customer_id", "status", "total"],
});
const CAPTURE = { schema_version: "capture-1.0", raw: PLAN_RAW, query: RUN_SQL, mode: "explain", engine: "mysql",
  server_version: "8.4.11", captured_at: CLOCK, conditions: "", warnings: [], runs: [], measurements: { count: 0 },
  schema: {}, table_stats: {}, variables: {}, trace: null };
const ok = (body) => ({ status: 200, body });
// Run sends the editor's whole text plus the caret; the session runs the one
// statement at the caret. The mock picks it the same way (the recorded
// scripts have no procedure bodies).
const atCursor = (body) => {
  const full = body.sql || "";
  if (typeof body.cursor !== "number") return full.trim();
  let from = 0;
  for (let i = 0; i < body.cursor && i < full.length; i++) if (full[i] === ";") from = i + 1;
  const end = full.indexOf(";", body.cursor);
  return full.slice(from, end < 0 ? full.length : end + 1).trim();
};

// Edit table data… (guide: edit-table-rows): an editable orders grid; after
// Apply changes the reloaded page shows the saved value.
let tableApplied = false;
const cell = (value) => ({ kind: "text", value });
const tablePage = () => ({
  snapshot_id: "snapshot", schema: "shop", table: "orders",
  columns: [{ name: "id", type: "int", kind: "text", nullable: false },
    { name: "customer_id", type: "int", kind: "text", nullable: false },
    { name: "status", type: "varchar(20)", kind: "text", nullable: false },
    { name: "total", type: "decimal(10,2)", kind: "text", nullable: false }],
  rows: [
    { id: "r1", values: [cell("7"), cell("102"), cell(tableApplied ? "paid" : "new"), cell("42.50")] },
    { id: "r2", values: [cell("8"), cell("104"), cell("paid"), cell("19.75")] },
    { id: "r3", values: [cell("9"), cell("105"), cell("new"), cell("58.00")] },
  ],
  editable: true, reason: "", key: ["id"], offset: 0, limit: 50, has_more: false, expires_in: 300 });

// Import CSV… (guide: import-csv): a small clean file into shop.orders, the
// contracts of docs/schemas (csv-inspect-1.0, csv-import-plan-1.0 and
// csv-import-result-1.0), simplified from import-csv.mjs.
const CSV_FILE = { file_id: "file-1", name: "orders-2026-10.csv", size: 481, modified: "2026-10-14T09:12:00Z" };
const CSV_HEAD = ["id", "customer_id", "status", "total"];
const CSV_ROWS = [["101", "103", "new", "42.50"], ["102", "104", "paid", "19.75"], ["103", "105", "paid", "58.00"],
  ["104", "103", "new", "12.00"], ["105", "106", "new", "77.30"], ["106", "104", "paid", "23.40"]];
const CSV_FORMAT = { encoding: "utf-8", separator: ",", quote: '"', escape: "", header: true, line_ending: "\n", skip_lines: 0, empty: "null", null_markers: ["\\N"] };
let csvApplying = false;
const csvInspect = (body) => ({ schema_version: "csv-inspect-1.0", file: CSV_FILE, detected: CSV_FORMAT, format: body.format || CSV_FORMAT,
  columns: CSV_HEAD.map((header, i) => ({ index: i, header, name: header,
    inferred: { sql_type: ["INT UNSIGNED", "INT UNSIGNED", "VARCHAR(20)", "DECIMAL(10,2)"][i], nullable: false, max_length: 8 },
    samples: CSV_ROWS.slice(0, 3).map((r) => r[i]) })),
  preview: { rows: CSV_ROWS.map((r) => [...r]), lines: CSV_ROWS.map((_r, i) => i + 2), truncated: false },
  rows: CSV_ROWS.length, rows_estimate: null, rows_counted: true, problems: [], problems_total: 0,
  notes: ["Line endings: LF."] });
const csvPlan = (body) => {
  const list = body.target.mapping.filter((m) => m.csv_index !== null).map((m) => `\`${m.column}\``).join(", ");
  return ok({ schema_version: "csv-import-plan-1.0", token: "tok-1", ready: true, blockers: [], expires_in: 600,
    file: { ...CSV_FILE, sha256: "ab".repeat(32) }, format: body.format || CSV_FORMAT,
    connection: { name: "Dev MySQL", host: "dev.example", port: 3306, user: "dba", type: "development", read_only: false, engine: "mysql", server_version: "8.4.11" },
    target: { mode: body.target.mode, schema: "shop", table: "orders", exists: true, engine: "InnoDB", transactional: true,
      columns: [], rows_estimate: 24, triggers: 0, foreign_keys: 0, check_constraints: 0, primary_key: ["id"] },
    mapping: body.target.mapping.map((m) => ({ csv_index: m.csv_index, csv_header: m.csv_index === null ? "" : CSV_HEAD[m.csv_index],
      column: m.column, type: "varchar(40)" })),
    statements: { create: null,
      data_sample: `INSERT INTO \`shop\`.\`orders\` (${list}) VALUES (101, 103, 'new', 42.50), (102, 104, 'paid', 19.75) …`,
      data_summary: `INSERT INTO \`shop\`.\`orders\` (${list}) VALUES ... : 6 rows in 1 statement from orders-2026-10.csv`,
      setup: ["SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',STRICT_ALL_TABLES')", "SET SESSION lock_wait_timeout = 5"] },
    batches: 1, rows: { total: 6, valid: 6, invalid: 0, skipped: 0 }, problems: [], problems_total: 0,
    method: { chosen: body.method, load_data_available: false, local_infile: false, client_limits_files: false,
      why: "The server has local_infile OFF (MySQL's default), so it refuses LOAD DATA LOCAL. myflames never changes it; INSERT batches work either way." },
    transaction: { ...body.transaction, commits: 1 }, on_error: body.on_error,
    privileges: [{ action: "insert", state: "allowed", reason: "Allowed through INSERT on shop.*." }],
    policy: { action: "confirm", tone: "danger", title: "Risky write",
      text: "Connection Dev MySQL is a Development connection. myflames asks only before risky writes, and this statement is one.",
      connection_type: "development", read_only: false },
    warnings: [], notes: [], drop_hint: null });
};
const CSV_RESULT = { schema_version: "csv-import-result-1.0", outcome: "done", rows: { total: 6, sent: 6, committed: 6, skipped: 0 },
  failed_at: null, next_line: null, last_committed_line: null, server_error: null, warnings: { count: 0, items: [] },
  duration_ms: 840, table_created: false, table_rows_after: 30, drop_hint: null, audit: { id: "audit-1" },
  problems: [], problems_total: 0, method: "insert", transaction: { mode: "all", every: 0 } };

// Query digest baselines (guide: digest-baseline): the /api/baselines/*
// contract of baselines.py answered from memory, as query-digest-baselines.mjs
// does, over the recorded lab reading fixtures/top-mysql-8.4-lab.json.
const digestRecorded = await load("top-mysql-8.4-lab.json");
const DIGEST_SERVER_TIME = "2026-10-31 10:18:52.000000";
const DIGEST_SERVER = { engine: "mysql", flavor: "mysql", product: "MySQL", version: digestRecorded.server_version,
  server_uuid: "3e11fa47-71ca-11e1-9e33-c80aa9429562", hostname: "lab", port: 3306 };
const DIGEST_KEY = `mysql/uuid/${DIGEST_SERVER.server_uuid}`;
const digestTop = { ...digestRecorded, coverage: { ...digestRecorded.coverage, oldest_first_seen: "2026-10-31 09:48:00.000000" },
  reading_server: { verified: true, server_key: DIGEST_KEY, server: DIGEST_SERVER, uptime_s: digestRecorded.coverage.uptime_s + 1, server_time: DIGEST_SERVER_TIME } };
// A reading 600 s later on the same run: one digest new, two grown by over 50%.
const digestLater = structuredClone(digestTop);
digestLater.coverage.uptime_s = 2454;
const byDigest = (r, prefix) => r.statements.find((s) => s.digest.startsWith(prefix));
Object.assign(byDigest(digestLater, "2f09595d41"), { count: 753, total_ms: 6.789 + 600 * 0.05 });
Object.assign(byDigest(digestLater, "2dd7bae4c1"), { count: 93, total_ms: 5.961 + 30 * 0.5 });
digestLater.statements.push({ ...byDigest(digestTop, "2dd7bae4c1"), digest: "e".repeat(64),
  digest_text: "SELECT * FROM `audit_log` WHERE `ts` > ?", count: 120, total_ms: 360, avg_ms: 3,
  first_seen: "2026-10-31 10:25:00.000000", last_seen: "2026-10-31 10:28:00.000000", sample_text: null, new: false });
digestLater.statements.push({ ...byDigest(digestTop, "2f09595d41"), digest: "f".repeat(64),
  digest_text: "INSERT INTO `audit_log` (`ts`, `actor`, `action`) VALUES (?, ?, ?)", count: 96, total_ms: 288, avg_ms: 3,
  first_seen: "2026-10-31 10:26:00.000000", last_seen: "2026-10-31 10:28:30.000000", sample_text: null, new: false });
let digestReport = digestTop;
const digestBaselines = [];
let digestClock = Date.UTC(2026, 9, 14, 16, 26);
const keepDigests = (r) => ({
  schema_version: r.schema_version, engine: r.engine, server_version: r.server_version, server_product: r.server_product ?? null,
  order: r.order, limit: r.limit, read_at: r.read_at, server_time: DIGEST_SERVER_TIME,
  coverage: { uptime_s: r.coverage.uptime_s, counting_since: r.coverage.counting_since ?? null, oldest_first_seen: r.coverage.oldest_first_seen ?? null, digest_lost: r.coverage.digest_lost },
  totals: r.totals ?? null,
  statements: r.statements.map(({ digest, schema, digest_text, count, total_ms, avg_ms, max_ms, first_seen, last_seen }) =>
    ({ digest, schema, digest_text, count, total_ms, avg_ms, max_ms, first_seen, last_seen })),
});

// Database diagram (guide: diagram): four shop tables and their foreign keys,
// the model schema-diagram.mjs builds.
const diagramColumn = (name, data_type = "bigint", primary_key = false, nullable = false) => ({ name, data_type, primary_key, nullable });
const DIAGRAM = { schema_version: "schema-diagram-1.0",
  tables: [
    { id: "customers", schema: "shop", name: "customers", columns: [diagramColumn("id", "bigint", true), diagramColumn("name", "varchar(100)"), diagramColumn("email", "varchar(255)"), diagramColumn("created_at", "datetime")] },
    { id: "orders", schema: "shop", name: "orders", columns: [diagramColumn("id", "bigint", true), diagramColumn("customer_id"), diagramColumn("ordered_at", "datetime"), diagramColumn("status", "varchar(20)")] },
    { id: "order_items", schema: "shop", name: "order_items", columns: [diagramColumn("order_id", "bigint", true), diagramColumn("product_id", "bigint", true), diagramColumn("quantity", "int"), diagramColumn("price", "decimal(10,2)")] },
    { id: "products", schema: "shop", name: "products", columns: [diagramColumn("id", "bigint", true), diagramColumn("name", "varchar(100)"), diagramColumn("price", "decimal(10,2)"), diagramColumn("category_id")] },
  ],
  relationships: [
    { id: "orders_customer", name: "orders_customer", from_table: "orders", from_columns: ["customer_id"], to_table: "customers", to_columns: ["id"] },
    { id: "items_order", name: "items_order", from_table: "order_items", from_columns: ["order_id"], to_table: "orders", to_columns: ["id"] },
    { id: "items_product", name: "items_product", from_table: "order_items", from_columns: ["product_id"], to_table: "products", to_columns: ["id"] },
  ],
  warnings: [] };

// Schema versions (guide: schema-compare): the replay fixtures of
// schema-versions.mjs, generated by the Python package, trimmed to one saved
// version and its comparison with the database now.
let schemaMade = null;
const schemaFixtures = () => {
  if (!schemaMade) {
    schemaMade = JSON.parse(execFileSync(process.env.PYTHON || "python3", ["-c", `
import json, sys
sys.path.insert(0, 'test')
import _schema_replay as r
from myflames import schema_versions as sv
before, after = r.snapshot('mysql-8.4', 'before'), r.snapshot('mysql-8.4', 'after')
for s in (before, after):
    s['server']['host'], s['server']['port'] = '127.0.0.1', 3306
    note = next(o for o in s['objects'] if o['type'] == 'table' and o['name'] == 'notes')
    note['ddl'] += ' ROW_FORMAT=' + ('COMPACT' if s is before else 'DYNAMIC')
before, after = sv.validate_snapshot(before), sv.validate_snapshot(after)
v1 = {'id': 'a' * 32, 'saved_at': '2026-10-14T08:00:00Z', 'source_key': sv.source_key(before), 'number': 1,
      'name': 'before release 42', 'note': ''}
v1.update(sv.version_summary(before))
report = sv.compare(before, after, {'kind': 'version', 'id': v1['id'], 'number': 1, 'name': v1['name']}, {'kind': 'live'})
report['comparison_id'] = 'howto-comparison'
report['markdown'] = sv.format_markdown(report)
print(json.dumps({'v1': v1, 'snapshot': before, 'report': report}))
`], { cwd: root, maxBuffer: 64 * 1024 * 1024 }).toString());
  }
  return schemaMade;
};
// The catalog the schema-compare guide reads: the saved version's databases.
const SV_CATALOG = { schema_version: "schemas-1.0", engine: "mysql", server_version: "8.4.11", user_tables: 14, all_limit: 2000, all_note: "", system: [],
  schemas: [{ name: "sv_b", tables: 7, system: false }, { name: "sv_m", tables: 7, system: false }, { name: "mysql", tables: 38, system: true }] };
let schemasReply = null;
if (!only || only === "schema-compare") schemaFixtures();

const extra = {
  "/api/live/schemas": () => ok(schemasReply || schemas),
  "/api/live/catalog": (body) => ok(catalog(body)),
  "/api/editor/open": ok({ status: "idle", session: session() }),
  "/api/editor/status": ok({ status: "none", session: null, run: null }),
  "/api/editor/run": (body) => {
    const sql = atCursor(body);
    if (/^(start transaction|begin);?$/i.test(sql)) {
      txOpen = true;
      return ok({ status: "complete", session: session(), run: writeRun(sql) });
    }
    if (/^(update|insert|replace|delete)\b/i.test(sql))
      return ok({ status: "complete", session: session(), run: writeRun(sql, 1) });
    return ok({ status: "complete", session: session(),
      run: body.explain_format ? explainRun(sql) : editorRun(sql) });
  },
  "/api/editor/rollback": () => {
    txOpen = false;
    return ok({ status: "complete", session: session(), run: { ...writeRun("ROLLBACK"), kind: "action" } });
  },
  "/api/editor/commit": () => {
    txOpen = false;
    return ok({ status: "complete", session: session(), run: { ...writeRun("COMMIT"), kind: "action" } });
  },
  "/api/editor/export": (body) => {
    const rows = body.result?.rows || [];
    const names = (body.result?.columns || []).map((c) => c.name);
    const content = body.format === "json"
      ? JSON.stringify(rows.map((r) => Object.fromEntries(names.map((n, i) => [n, r[i]]))), null, 2)
      : [names.join(","), ...rows.map((r) => r.map((v) => v ?? "").join(","))].join("\r\n");
    const mime = { csv: "text/csv", json: "application/json", markdown: "text/markdown" }[body.format] || "text/plain";
    return ok({ format: body.format, content, mime, filename: `myflames-result.${body.format}` });
  },
  "/api/editor/close": ok({ closed: true, session: null }),
  "/api/editor/history": ok({ items: [] }),
  "/api/editor/preview": (body) => ok({ status: "ready",
    statements: [{ index: 0, kind: statement(body.sql || "SELECT 1").kind, action_keys: [], state: "unknown", missing: [], reason: "" }],
    aggregate: { state: "unknown", missing: [], reason: "", warning: "" }, policy: { action: "run", text: "" } }),
  "/api/table-data/open": () => ok(tablePage()),
  "/api/table-data/close": ok({ status: "closed" }),
  "/api/table-data/prepare": ok({ snapshot_id: "snapshot", review_token: "one-use",
    statements: ["UPDATE `shop`.`orders` SET `status` = 'paid' WHERE `id` = 7 LIMIT 1"],
    privileges: [], connection: { host: "dev.example", port: 3306, user: "dba" }, connection_type: "development", warnings: [] }),
  "/api/table-data/decline": ok({ status: "ready" }),
  "/api/table-data/apply": ok({ status: "running", snapshot_id: "snapshot" }),
  "/api/table-data/status": (_body, request) => {
    setTimeout(() => {
      tableApplied = true;
      void request.respond({ status: 200, contentType: "application/json",
        body: JSON.stringify({ snapshot_id: "snapshot", status: "complete", message: "Changes committed. Reload the table." }) }).catch(() => {});
    }, 500);
    return null;
  },
  "/api/import/csv/choose": ok(CSV_FILE),
  "/api/import/csv/inspect": (body) => ok(csvInspect(body)),
  "/api/import/csv/plan": (body, request) => {
    const reply = csvPlan(body);
    setTimeout(() => void request.respond({ status: reply.status, contentType: "application/json", body: JSON.stringify(reply.body) }).catch(() => {}), 250);
    return null;
  },
  "/api/import/csv/progress": () => ok({ schema_version: "csv-import-progress-1.0", kind: csvApplying ? "apply" : "plan",
    phase: csvApplying ? "sending" : "checking", rows_total: 6, rows_checked: 6, rows_sent: csvApplying ? 4 : 0, rows_committed: 0,
    batches_done: 0, batches_total: 1, in_flight: csvApplying, started_at: CLOCK, elapsed_s: 1, stop_requested: false }),
  "/api/import/csv/apply": (_body, request) => {
    csvApplying = true;
    setTimeout(() => {
      csvApplying = false;
      void request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(CSV_RESULT) }).catch(() => {});
    }, 1200);
    return null;
  },
  "/api/import/csv/stop": ok({ stop_requested: true, message: "Stopping after the current batch." }),
  "/api/live/top": () => ok(digestReport),
  "/api/live/digest-tables": ok({ schema_version: "digest-tables-1.0", method: "statement text", tables: [], notes: [] }),
  "/api/baselines/list": (body) => ok({ schema_version: "baseline-list-1.0", kind: body.kind, server: DIGEST_SERVER,
    server_key: DIGEST_KEY, max: 20, items: digestBaselines.filter((b) => b.item.kind === body.kind).map((b) => b.item).reverse() }),
  "/api/baselines/save": (body) => {
    digestClock += 60_000;
    const item = { id: (digestBaselines.length + 1).toString(16).padStart(32, "0"), kind: body.kind, name: body.name.trim(),
      created_at: new Date(digestClock).toISOString(), server: DIGEST_SERVER, server_key: DIGEST_KEY, read_at: body.report.read_at,
      server_time: DIGEST_SERVER_TIME, uptime_s: body.report.coverage.uptime_s, order: body.report.order, limit: body.report.limit,
      statements: body.report.statements.length };
    digestBaselines.push({ item, payload: keepDigests(body.report) });
    return ok({ ...item, max: 20 });
  },
  "/api/baselines/get": (body) => {
    const found = digestBaselines.find((b) => b.item.id === body.id);
    return found ? ok({ ...found.item, payload: found.payload })
      : { status: 400, body: { error: "Could not open the baseline: it is no longer saved on this computer." } };
  },
  "/api/schema-diagram/read": () => ok(structuredClone(DIAGRAM)),
  "/api/schema-versions/list": () => ok({ schema_version: "schema-version-list-1.0", items: [schemaFixtures().v1] }),
  "/api/schema-versions/get": (body) => {
    const made = schemaFixtures();
    return ok({ ...made.v1, id: body.id, snapshot: made.snapshot });
  },
  "/api/schema-versions/compare": () => ok(schemaFixtures().report),
  "/api/schema-versions/sync": () => ok(schemaFixtures().report),
  // Explore from an Explain result captures the plan in the tab's session.
  "/api/live/start": ok({ id: "howto-capture" }),
  "/api/live/status": ok({ id: "howto-capture", state: "complete", progress: 1, repeat: 1, error: "", result: CAPTURE }),
  "/api/live/readiness": ok({ engine: "mysql", flavor: "mysql", product: "MySQL", version: "8.4.11", read_only: false, super_read_only: false,
    performance_schema: true, replica: false, group_member: false, galera_member: false, privileges: {}, actions: {}, notes: [], checked_at: CLOCK }),
  "/api/news": ok({ schema_version: "news-1.0", enabled: true, items: [], fetched_at: null, stale: true, offline: true, sources: [] }),
  "/api/app/update/check": { status: 500, body: { error: "Not expected while recording." } },
};
const seed = `from myflames.workspace_store import WorkspaceStore
import json, sys
store = WorkspaceStore(sys.argv[1]); ids = {}
store.set_ui_preferences({"theme": "light"})
for name, host, kind in (("Dev MySQL", "dev.example", "development"), ("Prod MySQL", "prod.example", "production")):
    saved = store.save("profile", dict(name=name, host=host, port=3306, user="dba", database="shop", ssl_mode="REQUIRED", type=kind, read_only=False), password=None, remember=False)
    ids[name] = saved["id"]
print(json.dumps(ids))`;

// A clock that starts at CLOCK and ticks normally from there: the editor's
// completion debounce stalls on a fully frozen Date (Tab stops accepting
// suggestions), so only the epoch is fixed. Locale is fixed too; the
// recording overlay (key caption bottom right, pointer dot) is injected only
// while recording.
async function fixPage(page) {
  await page.evaluateOnNewDocument((fixed) => {
    const Real = Date;
    const start = Real.now();
    const now = () => fixed + (Real.now() - start);
    function Frozen(...args) {
      if (!new.target) return new Real(now()).toString();
      return args.length ? new Real(...args) : new Real(now());
    }
    Frozen.prototype = Real.prototype;
    Frozen.now = now;
    Frozen.parse = Real.parse;
    Frozen.UTC = Real.UTC;
    globalThis.Date = Frozen;
  }, Date.parse(CLOCK));
  await page.emulateTimezone("UTC");
  const cdp = await page.createCDPSession();
  await cdp.send("Emulation.setLocaleOverride", { locale: "en-US" });
  await page.evaluateOnNewDocument(() => {
    const install = () => {
      if (document.getElementById("howto-keys")) return;
      const style = document.createElement("style");
      style.textContent = [
        "#howto-keys{position:fixed;right:18px;bottom:18px;z-index:2147483647;pointer-events:none;",
        "font:600 14px/1.4 -apple-system,system-ui,sans-serif;color:#fff;background:rgba(17,17,17,.85);",
        "padding:7px 12px;border-radius:8px;opacity:0;transition:opacity .15s;letter-spacing:.02em;}",
        "#howto-keys.show{opacity:1;}",
        "#howto-dot{position:fixed;left:-100px;top:-100px;width:16px;height:16px;margin:-8px 0 0 -8px;",
        "z-index:2147483647;pointer-events:none;border-radius:50%;background:rgba(234,88,12,.45);",
        "border:2px solid rgba(154,52,18,.95);box-sizing:border-box;}",
      ].join("");
      document.head.appendChild(style);
      const keys = document.createElement("div");
      keys.id = "howto-keys";
      keys.setAttribute("aria-hidden", "true");
      const dot = document.createElement("div");
      dot.id = "howto-dot";
      dot.setAttribute("aria-hidden", "true");
      document.body.append(keys, dot);
      window.addEventListener("mousemove", (e) => { dot.style.left = `${e.clientX}px`; dot.style.top = `${e.clientY}px`; }, true);
      window.addEventListener("mousedown", () => { dot.style.background = "rgba(234,88,12,.85)"; }, true);
      window.addEventListener("mouseup", () => { dot.style.background = "rgba(234,88,12,.45)"; }, true);
      window.__howtoKeys = (text) => { keys.textContent = text || ""; keys.classList.toggle("show", !!text); };
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", install);
    else install();
  });
}

// ---- recording --------------------------------------------------------------
/** Page screenshots at FPS into a temp directory; encode with gifski. */
class Recorder {
  constructor(page, directory) {
    this.page = page;
    this.directory = directory;
    this.frames = 0;
    this.chain = Promise.resolve();
    this.busy = false;
    this.timer = null;
  }
  start() {
    this.startedAt = Date.now();
    this.timer = setInterval(() => {
      if (this.busy) return;
      this.busy = true;
      this.chain = this.chain.then(async () => {
        const png = await this.page.screenshot();
        await fs.writeFile(path.join(this.directory, `frame-${String(this.frames++).padStart(6, "0")}.png`), png);
        this.busy = false;
      });
    }, 1000 / FPS);
  }
  async stop() {
    clearInterval(this.timer);
    await this.chain;
    this.seconds = (Date.now() - this.startedAt) / 1000;
  }
  /** Drop the frames captured so far: the GIF starts on the screen showing
   * now (after the setup: choosing the connection, the refresh banner, the
   * loading skeletons). */
  async restart() {
    clearInterval(this.timer);
    await this.chain;
    for (let i = 0; i < this.frames; i++)
      await fs.rm(path.join(this.directory, `frame-${String(i).padStart(6, "0")}.png`), { force: true });
    this.frames = 0;
    this.startedAt = Date.now();
    await this.caption("");
    this.start();
  }
  caption(text) {
    return this.page.evaluate((t) => window.__howtoKeys?.(t), text);
  }
  hold(ms) {
    return pause(ms);
  }
}

// ---- page helpers -----------------------------------------------------------
const clickButton = async (page, text, scope = "") => {
  const handle = await page.waitForFunction((text, scope) => [...document.querySelectorAll(`${scope} button`)]
    .find((b) => b.textContent.trim() === text && b.getClientRects().length && !b.disabled), {}, text, scope);
  await handle.asElement().click();
  await handle.dispose();
};
/** The page point of line (1-based), column (0-based) in the editor. */
async function posPoint(page, line, col) {
  return page.$eval(EDITOR, (el, line, col) => {
    const lineEl = el.querySelectorAll(".cm-line")[line - 1];
    if (!lineEl) throw new Error(`no editor line ${line}`);
    let left = col;
    const walker = document.createTreeWalker(lineEl, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      if (node.length >= left) {
        const range = document.createRange();
        range.setStart(node, left);
        range.setEnd(node, left);
        const r = range.getBoundingClientRect();
        return { x: r.left + 1, y: r.top + r.height / 2 };
      }
      left -= node.length;
    }
    const r = lineEl.getBoundingClientRect();
    return { x: r.left + 4, y: r.top + r.height / 2 };
  }, line, col);
}
const cursorCount = (page) => page.$eval(`${EDITOR}`, (el) => el.closest(".cm-editor").querySelectorAll(".cm-cursor").length);
async function press(page, ...keys) {
  const holds = keys.slice(0, -1);
  for (const k of holds) await page.keyboard.down(k);
  await page.keyboard.press(keys[keys.length - 1]);
  for (const k of holds.reverse()) await page.keyboard.up(k);
}
/** Drag with fixed steps so the motion reads in the recording. */
async function drag(page, from, to, { steps = 8, keys = [] } = {}) {
  await page.mouse.move(from.x, from.y);
  for (const k of keys) await page.keyboard.down(k);
  await page.mouse.down();
  for (let i = 1; i <= steps; i++) {
    await page.mouse.move(from.x + ((to.x - from.x) * i) / steps, from.y + ((to.y - from.y) * i) / steps);
    await pause(70);
  }
  await page.mouse.up();
  for (const k of keys) await page.keyboard.up(k);
}
/** Esc closes suggestions first, then extra cursors: press until one cursor. */
async function escapeToOneCursor(page) {
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press("Escape");
    await pause(120);
    if ((await cursorCount(page)) <= 1) return;
  }
  assert.equal(await cursorCount(page), 1, "Esc kept one cursor");
}
/** Click the visible completion option whose label starts with *text*. */
async function pickCompletion(page, text) {
  const handle = await page.waitForFunction((t) => [...document.querySelectorAll(".cm-tooltip-autocomplete li")]
    .find((li) => li.textContent.trim().startsWith(t) && li.getClientRects().length), { timeout: 8000 }, text);
  await handle.asElement().click();
  await handle.dispose();
}

// Guides that need the connection group (and, for the cluster pair, the grant
// report): their mocks sit on top of the shared extra, fresh per boot.
const GROUP_GUIDES = new Set(["group-open", "group-edit", "cluster-reasons", "cluster-grant"]);
// Mocks a single guide needs beyond `extra`, keyed by guide id. Each value
// is a function returning a route map, so fixtures are built per recording;
// the guide slots near the end of this file register theirs with
// GUIDE_MOCKS.set(id, () => ({ ... })).
const GUIDE_MOCKS = new Map();
async function boot(id) {
  const mocks = { ...extra };
  if (GROUP_GUIDES.has(id)) Object.assign(mocks, groupMocks());
  if (GUIDE_MOCKS.has(id)) Object.assign(mocks, GUIDE_MOCKS.get(id)());
  if (id === "cluster-reasons" || id === "cluster-grant") mocks["/api/live/cluster"] = ok(clusterGrant);
  const h = await open("/api/live/health", "howto-recordings", mocks, {
    fallback: ok(health), seed, beforeGoto: fixPage, viewport: SIZE,
    refuse: /^\/api\/editor\/(?!saved\/)/,
    offline: true,
    launchArgs: ["--disable-partial-raster", "--force-color-profile=srgb"],
  });
  await h.page.waitForFunction(() => /Dev MySQL/.test(document.body.textContent) && /Prod MySQL/.test(document.body.textContent));
  // Exports (a result CSV, a diagram, a sync script) download into a
  // throwaway directory instead of the person's Downloads folder.
  h.downloads = await fs.mkdtemp(path.join(os.tmpdir(), "myflames-howto-dl-"));
  const cdp = await h.page.createCDPSession();
  await cdp.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: h.downloads });
  return h;
}
async function openEditor(h) {
  await clickButton(h.page, "Query editor", ".main-nav");
  await chooseConnection(h.page, h.seeded["Dev MySQL"]);
  await h.page.waitForSelector(EDITOR);
}
/** The editor with the Schemas panel open and the shop schema expanded. */
async function openSchemaTree(h) {
  const { page } = h;
  await openEditor(h);
  if (await page.$('button[aria-label="Show the schema browser"]')) await page.click('button[aria-label="Show the schema browser"]');
  await page.waitForSelector(".schema-browser .tree-row.kind-schema");
  await page.click(".schema-browser .tree-row.kind-schema");
  await page.waitForSelector('.schema-browser .tree-row.kind-table[data-node$="orders"]');
}
/** Plans with the bundled sample plan open and its chart drawn. */
async function openSamplePlan(h) {
  const { page } = h;
  await clickButton(page, "Plans", ".main-nav ");
  await clickButton(page, "Explore sample plan");
  await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
}

// ---- guides -----------------------------------------------------------------
const MULTI_SQL = [
  "SELECT id FROM orders WHERE status = 'new';",
  "SELECT id FROM orders WHERE status = 'paid';",
  "SELECT id FROM orders WHERE status = 'refunded';",
].join("\n");
const TX_SQL = [
  "START TRANSACTION;",
  "UPDATE orders SET status = 'paid' WHERE id = 7;",
  "SELECT id, status FROM orders WHERE id = 7;",
].join("\n");

const GUIDES = [
  ["multi-cursor", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/editor/SqlEditor.tsx", "apps/workspace/src/editor/keymap.ts", "apps/workspace/src/editor.css", "apps/workspace/src/editor-cm.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, MULTI_SQL);
    await rec.restart();
    await rec.hold(1200);
    // Three cursors: click line 1, then Option-click lines 2 and 3 at the same column.
    let p = await posPoint(page, 1, 9);
    await page.mouse.click(p.x, p.y);
    await rec.caption("⌥ click");
    await page.keyboard.down("Alt");
    for (const line of [2, 3]) {
      p = await posPoint(page, line, 9);
      await page.mouse.click(p.x, p.y);
      await pause(200);
    }
    await page.keyboard.up("Alt");
    assert.equal(await cursorCount(page), 3, "Option-click added two cursors");
    await rec.hold(1500);
    await rec.caption("type once");
    await page.keyboard.type(", customer_id", { delay: 45 });
    await rec.hold(2000);
    await rec.caption("Esc");
    await escapeToOneCursor(page);
    await rec.hold(1000);
    // ⌘D twice on "status" (line 1, after the edit at 0-based column 41).
    p = await posPoint(page, 1, 43);
    await page.mouse.click(p.x, p.y);
    await pause(150);
    await rec.caption("⌘D ⌘D");
    await press(page, "Meta", "d");
    await pause(300);
    await press(page, "Meta", "d");
    await pause(300);
    assert.equal(await cursorCount(page), 2, "⌘D twice selected two occurrences");
    await rec.hold(1500);
    await rec.caption("type: state");
    await page.keyboard.type("state", { delay: 45 });
    await rec.hold(1500);
    await rec.caption("Esc");
    await escapeToOneCursor(page);
    await rec.hold(800);
    // ⇧⌘L on "orders" selects all three occurrences (column 30 after the edit).
    p = await posPoint(page, 2, 30);
    await page.mouse.click(p.x, p.y);
    await rec.caption("⇧⌘L");
    await press(page, "Meta", "Shift", "l");
    await pause(150);
    assert.ok((await cursorCount(page)) >= 3, "⇧⌘L selected every occurrence");
    await rec.hold(1800);
    await rec.caption("Esc");
    await escapeToOneCursor(page);
    await rec.hold(800);
    // ⇧Option-drag a box over the "id" column of all three lines.
    const from = await posPoint(page, 1, 7);
    const to = await posPoint(page, 3, 9);
    await rec.caption("⇧⌥ drag");
    await drag(page, from, to, { keys: ["Shift", "Alt"] });
    const selection = await editorSelection(page);
    assert.notEqual(selection.start, selection.end, "the box selection is not empty");
    await rec.hold(1500);
    await rec.caption("");
  }],
  ["suggestions", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/editor/completion.ts", "apps/workspace/src/sqlCompletion.ts", "apps/workspace/src/completion.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, "");
    await rec.restart();
    await rec.hold(1000);
    let p = await posPoint(page, 1, 0);
    await page.mouse.click(p.x, p.y);
    await rec.caption("type: SEL");
    await page.keyboard.type("SEL", { delay: 110 });
    await page.waitForSelector(".cm-tooltip-autocomplete", { visible: true });
    await rec.hold(1200);
    await rec.caption("Tab");
    await page.keyboard.press("Tab");
    await pause(300);
    await page.waitForFunction(() => document.querySelector(".sql-editor")?.value === "SELECT");
    await rec.hold(1000);
    await rec.caption("type: FROM o");
    await page.keyboard.type(" FROM o", { delay: 90 });
    await page.waitForSelector(".cm-tooltip-autocomplete", { visible: true });
    await rec.hold(1200);
    await rec.caption("click orders");
    await pickCompletion(page, "orders");
    await page.waitForFunction(() => document.querySelector(".sql-editor")?.value === "SELECT FROM orders");
    await rec.hold(1000);
    await rec.caption("type: o");
    await page.keyboard.type(" o", { delay: 90 });
    await rec.hold(800);
    // Back after "SELECT ": complete a column through the alias o.
    p = await posPoint(page, 1, 7);
    await page.mouse.click(p.x, p.y);
    await rec.caption("type: o.");
    await page.keyboard.type("o.", { delay: 110 });
    await page.waitForSelector(".cm-tooltip-autocomplete", { visible: true });
    await rec.hold(1200);
    await rec.caption("click status");
    await pickCompletion(page, "status");
    await page.keyboard.type(" ");
    await page.waitForFunction(() => document.querySelector(".sql-editor")?.value === "SELECT o.status FROM orders o");
    await rec.hold(1200);
    // Show the on-demand list at the end of the statement.
    p = await posPoint(page, 1, 7);
    await page.mouse.click(p.x, p.y);
    await page.keyboard.press("End");
    await pause(150);
    await rec.caption("Ctrl+Space");
    await press(page, "Control", "Space");
    await page.waitForSelector(".cm-tooltip-autocomplete", { visible: true });
    await rec.hold(1500);
    await rec.caption("Esc");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector(".cm-tooltip-autocomplete"));
    assert.equal(await page.$eval(".sql-editor", (e) => e.value), "SELECT o.status FROM orders o");
    await rec.caption("");
  }],
  ["run-explain", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/ResultsPane.tsx", "apps/workspace/src/result-grid.css", "apps/workspace/src/PlanScreen.tsx"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, RUN_SQL);
    await rec.restart();
    await rec.hold(1800);
    await rec.caption("⌘Enter");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => /24 rows/.test(document.body.textContent));
    await rec.hold(2800);
    await rec.caption("click Explain");
    await page.click("[data-action=explain]");
    await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .some((b) => b.textContent.trim() === "Explore" && b.getClientRects().length), { timeout: 10000 });
    await rec.hold(2000);
    await rec.caption("click Explore");
    const explore = await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .find((b) => b.textContent.trim() === "Explore" && b.getClientRects().length));
    await explore.asElement().click();
    await explore.dispose();
    await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
    await page.waitForFunction(() => [...document.querySelectorAll(".plan-screen svg")]
      .map((svg) => svg.textContent).join(" ").match(/\borders\b/));
    assert.match(await page.$$eval(".plan-screen svg", (svgs) => svgs.map((svg) => svg.textContent).join(" ")), /\borders\b/);
    await rec.caption("");
    await rec.hold(3000);
  }],
  ["find-replace", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/editor/FindBar.tsx", "apps/workspace/src/editor/find.ts", "apps/workspace/src/editor-find.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, MULTI_SQL.replace(/FROM orders/g, "FROM orders"));
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("⌘F");
    await press(page, "Meta", "f");
    await page.waitForSelector(".sql-find", { visible: true });
    await rec.hold(1000);
    await rec.caption("type: status");
    await page.click('.sql-find input[aria-label="Find"]');
    await page.keyboard.type("status", { delay: 70 });
    await rec.hold(1500);
    await rec.caption("⌘G");
    await press(page, "Meta", "g");
    await rec.hold(1000);
    await rec.caption("⌥⌘F");
    await press(page, "Meta", "Alt", "f");
    await page.waitForSelector('.sql-find input[aria-label="Replace with"]', { visible: true });
    await rec.hold(1000);
    await rec.caption("type: state");
    await page.click('.sql-find input[aria-label="Replace with"]');
    await page.keyboard.type("state", { delay: 70 });
    await rec.hold(1200);
    await rec.caption("click Replace all");
    await clickButton(page, "Replace all", ".sql-find");
    await page.waitForFunction(() => (document.querySelector(".sql-editor")?.value.match(/state =/g) || []).length === 3);
    await rec.hold(2500);
    await rec.caption("⌘Z");
    await page.$eval(EDITOR, (el) => el.focus());
    await press(page, "Meta", "z");
    await page.waitForFunction(() => (document.querySelector(".sql-editor")?.value.match(/status =/g) || []).length === 3);
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["settings-theme", ["apps/workspace/src/SettingsPage.tsx", "apps/workspace/src/QueryEditorSettings.tsx", "apps/workspace/src/settings.css", "apps/workspace/src/theme-picker.ts"], async (h, rec) => {
    const { page } = h;
    await rec.hold(800);
    await rec.caption("⌘,");
    await press(page, "Meta", ",");
    await page.waitForSelector('.settings-page [data-theme-id="dark"]', { visible: true });
    await rec.hold(1000);
    await rec.caption("click Dark");
    await page.click('[data-theme-id="dark"]');
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await rec.hold(2500);
    await rec.caption("click System");
    await page.click('[data-theme-id="system"]');
    await page.waitForFunction(() => !document.documentElement.dataset.theme);
    await rec.hold(2500);
    await rec.caption("click Query editor");
    await page.click("#settings-section-editor");
    await page.waitForFunction(() => /Multiple cursors/.test(document.querySelector(".settings-panel")?.textContent || ""));
    await rec.hold(1200);
    const toggle = async (on) => {
      await page.locator('.settings-page .settings-editor-group .session-toggle ::-p-text(Multiple cursors)').click();
      await page.waitForFunction((want) => {
        const field = [...document.querySelectorAll(".settings-editor-group .check-field")]
          .find((f) => /Multiple cursors/.test(f.textContent));
        return field?.querySelector("input")?.checked === want;
      }, {}, on);
    };
    await rec.caption("Multiple cursors: off");
    await toggle(false);
    await rec.hold(1200);
    await rec.caption("Multiple cursors: on");
    await toggle(true);
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["layout", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/Sidebar.tsx", "apps/workspace/src/editor.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, RUN_SQL);
    await rec.restart();
    await rec.caption("⌘Enter");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => /24 rows/.test(document.body.textContent));
    await rec.hold(2000);
    // Sidebar: drag the right edge wider.
    let box = await (await page.waitForSelector(".sidebar-resizer")).boundingBox();
    const resizerPoint = () => ({ x: box.x + box.width / 2, y: box.y + box.height / 2 });
    await rec.caption("drag sidebar edge");
    const from = resizerPoint();
    await drag(page, from, { x: from.x + 80, y: from.y });
    const widened = await page.$eval(".sidebar-resizer", (e) => Number(e.getAttribute("aria-valuenow")));
    assert.ok(widened > 208, `sidebar widened (${widened})`);
    await rec.hold(2500);
    // Query editor splitter: drag the editor taller.
    const splitter = await (await page.waitForSelector(".editor-splitter")).boundingBox();
    const beforeHeight = await page.$eval(".editor-splitter", (e) => Number(e.getAttribute("aria-valuenow")));
    await rec.caption("drag editor splitter");
    const sfrom = { x: splitter.x + splitter.width / 2, y: splitter.y + splitter.height / 2 };
    await drag(page, sfrom, { x: sfrom.x, y: sfrom.y + 90 });
    const taller = await page.$eval(".editor-splitter", (e) => Number(e.getAttribute("aria-valuenow")));
    assert.ok(taller > beforeHeight, `editor grew (${beforeHeight} to ${taller})`);
    await rec.hold(2500);
    // Double-click the sidebar edge to reset it (the editor splitter has only
    // drag and arrow keys: QueryLab.tsx "editor-splitter").
    box = await (await page.waitForSelector(".sidebar-resizer")).boundingBox();
    await rec.caption("double-click to reset");
    const p = resizerPoint();
    await page.mouse.click(p.x, p.y, { count: 2 });
    await page.waitForFunction(() => document.querySelector(".sidebar-resizer")?.getAttribute("aria-valuenow") === "208");
    await rec.caption("");
    await rec.hold(2200);
  }],
  ["edit-table-rows", ["apps/workspace/src/TableData.tsx", "apps/workspace/src/table-data.css", "apps/workspace/src/tableDataApi.ts", "apps/workspace/src/SchemaBrowser.tsx"], async (h, rec) => {
    const { page } = h;
    tableApplied = false;
    await openSchemaTree(h);
    await rec.restart();
    await rec.hold(1000);
    await rec.caption("right-click orders");
    await page.click('.schema-browser .tree-row.kind-table[data-node$="orders"]', { button: "right" });
    await page.waitForSelector(".schema-browser .context-menu[role=menu]");
    await rec.caption("Edit table data…");
    await page.locator(".schema-browser .context-menu [role=menuitem] ::-p-text(Edit table data)").click();
    await page.waitForSelector(".table-data-panel input");
    await rec.hold(2500);
    await rec.caption("change new to paid");
    await page.click('input[aria-label="status for r1"]', { count: 3 });
    await page.keyboard.type("paid", { delay: 80 });
    await rec.hold(1200);
    await rec.caption("Review 1 change");
    await clickButton(page, "Review 1 change", ".table-data-panel ");
    await page.waitForSelector(".confirm-sheet");
    await rec.hold(3500);
    await rec.caption("Apply changes");
    await clickButton(page, "Apply changes", ".confirm-sheet ");
    await page.waitForFunction(() => document.querySelector(".table-data-panel [role=status]")?.textContent.includes("Changes committed"));
    await rec.hold(2500);
    await rec.caption("Reload rows");
    await clickButton(page, "Reload rows", ".table-data-panel ");
    await page.waitForFunction(() => document.querySelector('input[aria-label="status for r1"]')?.value === "paid");
    await rec.caption("");
    await rec.hold(1500);
  }],
  ["transaction", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/editor.css", "apps/workspace/src/editor-insights.css"], async (h, rec) => {
    const { page } = h;
    txOpen = false;
    await openEditor(h);
    await setEditorText(page, TX_SQL);
    await rec.restart();
    await rec.hold(1000);
    let p = await posPoint(page, 1, 5);
    await page.mouse.click(p.x, p.y);
    await pause(1000);
    await rec.caption("⌘Enter: START TRANSACTION");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => document.querySelector(".tx-state")?.dataset.state === "Transaction open");
    await rec.caption("Transaction open");
    await rec.hold(2500);
    p = await posPoint(page, 2, 5);
    await page.mouse.click(p.x, p.y);
    await pause(1000);
    await rec.caption("⌘Enter: UPDATE");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => /affected/i.test(document.querySelector(".results-pane")?.textContent || ""));
    await rec.hold(2500);
    p = await posPoint(page, 3, 5);
    await page.mouse.click(p.x, p.y);
    await pause(1000);
    await rec.caption("⌘Enter: SELECT");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => [...document.querySelectorAll(".result-table tbody tr td")]
      .some((td) => td.textContent === "paid"));
    await rec.hold(2500);
    await rec.caption("click Transaction open");
    await page.click(".editor-transaction-trigger");
    await page.waitForSelector("[data-action=rollback]", { visible: true });
    await rec.hold(2500);
    await rec.caption("Roll back");
    await page.click("[data-action=rollback]");
    await page.waitForFunction(() => document.querySelector(".statusbar-note")?.textContent === "Rolled back.");
    await rec.caption("Rolled back.");
    await rec.hold(2500);
    await rec.caption("");
  }],
  ["explain-plans", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/PlanChart.tsx", "apps/workspace/src/perf.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, RUN_SQL);
    await rec.restart();
    const p = await posPoint(page, 1, 12);
    await page.mouse.click(p.x, p.y);
    await rec.hold(1200);
    await rec.caption("Explain format: JSON");
    await page.select('select[aria-label="Explain format"]', "json");
    await rec.hold(1200);
    await rec.caption("click Explain");
    await page.click("[data-action=explain]");
    await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .some((b) => b.textContent.trim() === "Explore" && b.getClientRects().length), { timeout: 10000 });
    await rec.hold(2500);
    await rec.caption("click Explore");
    const explore = await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .find((b) => b.textContent.trim() === "Explore" && b.getClientRects().length));
    await explore.asElement().click();
    await explore.dispose();
    await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
    await rec.hold(2500);
    await rec.caption("Execution tree");
    await page.click('.segmented[aria-label="Chart view"] button[data-value="tree"]');
    await page.waitForFunction(() => document.querySelector(".plan-chart")?.dataset.view === "tree"
      || !!document.querySelector(".plan-screen .mfc-tree"));
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["results-export", ["apps/workspace/src/ResultsPane.tsx", "apps/workspace/src/result-grid.css", "apps/workspace/src/resultFilter.ts", "apps/workspace/src/reportTableExport.ts"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, RUN_SQL);
    await rec.restart();
    await rec.caption("⌘Enter");
    await press(page, "Meta", "Enter");
    await page.waitForFunction(() => /24 rows/.test(document.body.textContent));
    await rec.hold(1500);
    await rec.caption("filter: new");
    await page.click('input[aria-label="Filter loaded rows"]');
    await page.keyboard.type("new", { delay: 90 });
    await page.waitForFunction(() => /8 of 24 loaded rows/.test(document.body.textContent));
    await rec.hold(1500);
    await rec.caption("click the total heading to sort");
    await page.click('.result-table th[data-col="c3"] .sort-button');
    await rec.hold(1500);
    await rec.caption("Export 8 filtered rows");
    await page.click('button[aria-label="Export result 1"]');
    await page.waitForSelector(".popover .popover-title");
    await rec.hold(2500);
    await rec.caption("choose CSV");
    await clickButton(page, "CSV", ".popover ");
    await page.waitForFunction(() => /exported as myflames-result\.csv/.test(document.body.textContent));
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["named-parameters", ["apps/workspace/src/QueryLab.tsx", "apps/workspace/src/FillParameters.tsx", "apps/workspace/src/fillValues.ts", "apps/workspace/src/editor-panels.css"], async (h, rec) => {
    const { page } = h;
    await openEditor(h);
    await setEditorText(page, "SELECT id FROM orders WHERE id = :id;");
    await rec.restart();
    const p = await posPoint(page, 1, 5);
    await page.mouse.click(p.x, p.y);
    await rec.hold(1000);
    await rec.caption("Run analysis options");
    await page.click('button[aria-label="Run analysis options"]');
    await page.waitForSelector(".editor-options-popover.popover");
    await rec.hold(1500);
    await rec.caption("Parameters and execution conditions");
    await page.click(".editor-parameters summary");
    await page.waitForSelector('textarea[aria-label="Query parameters"]', { visible: true });
    await rec.hold(1200);
    await rec.caption('type: {"id": 42}');
    // The app pre-fills the skeleton when the SQL names :id; replace the
    // value outright (in the harness ⌘A did not clear the field).
    await page.click('textarea[aria-label="Query parameters"]');
    await page.$eval('textarea[aria-label="Query parameters"]', (e, v) => {
      e.focus();
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(e, v);
      e.dispatchEvent(new Event("input", { bubbles: true }));
    }, '{"id": 42}');
    await page.waitForFunction(() => document.querySelector('textarea[aria-label="Query parameters"]')?.value === '{"id": 42}');
    await rec.hold(2500);
    await page.keyboard.press("Escape");
    await pause(1000);
    await rec.caption("click Explain");
    await page.click("[data-action=explain]");
    if (process.env.HOWTO_DEBUG) { await pause(1500); console.log("NP-DEBUG", JSON.stringify(h.state.other.filter((o) => o.path === "/api/editor/run").map((o) => ({ sql: o.body.sql, ef: o.body.explain_format, params: o.body.parameters }))), JSON.stringify(await page.evaluate(() => ({ alerts: [...document.querySelectorAll("[role=alert], .editor-error, .editor-note")].map((e) => e.textContent), explore: [...document.querySelectorAll("button")].filter((b) => /Explore/.test(b.textContent)).length })))); }
    await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .some((b) => b.textContent.trim() === "Explore" && b.getClientRects().length), { timeout: 10000 });
    await rec.caption("Explore in the Explain result");
    await rec.hold(3000);
    await rec.caption("");
  }],
  ["digest-baseline", ["apps/workspace/src/QueryDigest.tsx", "apps/workspace/src/Baselines.tsx", "apps/workspace/src/query-digest.css", "apps/workspace/src/baselines.css", "apps/workspace/src/baselinesApi.ts"], async (h, rec) => {
    const { page } = h;
    digestReport = digestTop;
    digestBaselines.length = 0;
    const qd = '[data-view="query-digest"]';
    await rec.caption("Query digest");
    await page.click('.main-nav button[data-place="digest"]');
    await page.waitForSelector(`${qd} tbody tr[data-row-key]`);
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("click Refresh");
    await h.refresh();
    await page.waitForFunction((q) => /^30 statement/.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || ""), {}, qd);
    await rec.hold(2500);
    await rec.caption("Refresh options → Save baseline…");
    await page.click(`${qd} button[aria-label="Refresh options"]`);
    await page.waitForSelector(`${qd} [data-action=save-baseline]`, { visible: true });
    await rec.hold(1000);
    await page.click(`${qd} [data-action=save-baseline]`);
    await page.waitForSelector("dialog.baseline-sheet");
    await rec.hold(2500);
    await rec.caption("name: Before deploy");
    await page.$eval("dialog.baseline-sheet input", (e) => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, "Before deploy");
      e.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await rec.hold(1200);
    await rec.caption("click Save baseline");
    await page.click("dialog.baseline-sheet .sheet-buttons .action-button");
    await page.waitForFunction(() => /Saved the baseline/.test(document.body.textContent));
    await rec.hold(2500);
    // The reading after the deployment: two digests new, two grown.
    digestReport = digestLater;
    await rec.caption("click Refresh");
    await h.refresh();
    await page.waitForFunction((q) => /^32 statement/.test(document.querySelector(`${q} .summary-line .summary-text`)?.textContent || ""), {}, qd);
    await rec.hold(1500);
    await rec.caption("Refresh options → Compare with baseline…");
    await page.click(`${qd} button[aria-label="Refresh options"]`);
    await page.waitForSelector(`${qd} [data-action=compare-baseline]`, { visible: true });
    await rec.hold(1000);
    await page.click(`${qd} [data-action=compare-baseline]`);
    await page.waitForSelector("dialog.baseline-sheet .baseline-choices");
    await rec.hold(2500);
    await rec.caption("choose the baseline");
    await page.click("dialog.baseline-sheet .baseline-choice");
    await rec.hold(1200);
    await rec.caption("click Compare");
    await page.click("dialog.baseline-sheet .sheet-buttons .action-button");
    await page.waitForSelector(`${qd} [data-baseline-changes]`);
    await page.waitForFunction((q) => /new, 2 grew/.test(document.querySelector(`${q} [data-baseline-summary]`)?.textContent || ""), {}, qd);
    await rec.caption("Since the baseline");
    await rec.hold(3500);
    await rec.caption("");
  }],
  ["compare-plans", ["apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/perf.css", "apps/workspace/src/planDisplay.ts"], async (h, rec) => {
    const { page } = h;
    await clickButton(page, "Plans", ".main-nav ");
    await rec.caption("Explore sample plan");
    await clickButton(page, "Explore sample plan");
    await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
    await rec.hold(2000);
    await rec.caption("Import plan");
    await clickButton(page, "Import plan", ".plans-bar ");
    await page.waitForSelector("dialog[open] input[type=file]");
    await (await page.$("dialog[open] input[type=file]")).uploadFile(path.join(root, "test/mariadb-explain-join.json"));
    await page.waitForFunction(() => document.querySelectorAll(".plan-item").length === 2);
    await rec.hold(1500);
    await rec.caption("click Compare");
    await clickButton(page, "Compare", ".plans-bar ");
    await page.waitForSelector(".compare-selectors select");
    const ids = await page.$$eval(".compare-selectors select",
      (sels) => sels.map((s) => [...s.options].filter((o) => o.value).map((o) => o.value)));
    await rec.caption("Before and After");
    await page.select(".compare-selectors label:first-of-type select", ids[0][0]);
    await page.select(".compare-selectors label:last-of-type select", ids[1][1] || ids[1][0]);
    await page.waitForSelector(".comparison-row");
    await rec.hold(3000);
    await rec.caption("click a change");
    const rows = await page.$$(".comparison-row");
    await rows[Math.min(1, rows.length - 1)].click();
    await page.waitForFunction(() => !!document.querySelector(".comparison-row.selected"));
    await rec.caption("");
    await rec.hold(3000);
  }],
  ["slowest-operator", ["apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/PlanStats.tsx", "apps/workspace/src/perf.css"], async (h, rec) => {
    const { page } = h;
    await openSamplePlan(h);
    await rec.hold(2000);
    await rec.caption("Go to");
    await clickButton(page, "Go to");
    await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .some((b) => b.textContent.trim() === "Largest self time" && b.getClientRects().length));
    await rec.hold(1500);
    await rec.caption("Largest self time");
    await clickButton(page, "Largest self time");
    await page.waitForFunction(() => /Self time/.test(document.querySelector(".plan-fold")?.textContent || ""));
    await rec.hold(3000);
    await rec.caption("click Stats");
    await page.click('.segmented[aria-label="Chart view"] button[data-value="stats"]');
    await page.waitForFunction(() => /Time per table/.test(document.body.textContent) && /Time per operator type/.test(document.body.textContent));
    await rec.caption("");
    await rec.hold(3000);
  }],
  ["investigation", ["apps/workspace/src/Library.tsx", "apps/workspace/src/PlanScreen.tsx"], async (h, rec) => {
    const { page } = h;
    await openSamplePlan(h);
    await rec.hold(1200);
    await rec.caption("Save investigation");
    await clickButton(page, "Save investigation", ".topbar ");
    await page.waitForSelector("dialog.notebook-sheet[open]");
    await rec.hold(2500);
    await rec.caption("name: Orders index review");
    await page.click(".notebook-grid .field:nth-child(1) input");
    await page.keyboard.type("Orders index review", { delay: 40 });
    await rec.hold(1000);
    await rec.caption("Baseline: the open plan");
    const baseline = await page.$eval(".notebook-grid .field:nth-child(3) select option", (o) => o.value);
    await page.select(".notebook-grid .field:nth-child(3) select", baseline);
    await rec.hold(1000);
    await rec.caption("type the findings");
    await page.click(".investigation-notes textarea");
    await page.keyboard.type("Full scan on orders: add an index on status.", { delay: 25 });
    await rec.hold(1200);
    await rec.caption("click Save");
    await clickButton(page, "Save", "dialog.notebook-sheet .sheet-actions ");
    await page.waitForFunction(() => !document.querySelector("dialog.notebook-sheet"));
    await rec.hold(1500);
    await rec.caption("open Investigations");
    await clickButton(page, "Investigations", ".main-nav ");
    await page.waitForSelector(".library-item");
    await rec.hold(1200);
    await page.click(".library-item");
    await page.waitForSelector(".library-detail h2");
    await rec.hold(1500);
    await rec.caption("click Open all");
    await clickButton(page, "Open all", ".library-actions ");
    await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["import-csv", ["apps/workspace/src/ImportCsv.tsx", "apps/workspace/src/import-csv.css", "apps/workspace/src/importCsvApi.ts"], async (h, rec) => {
    const { page } = h;
    csvApplying = false;
    const sheet = "dialog.import-csv-sheet";
    const nextEnabled = (label) => page.waitForFunction((s, l) => {
      const b = [...document.querySelectorAll(`${s} .sheet-actions button`)].find((e) => e.textContent.trim() === l);
      return b && !b.disabled && b.getAttribute("aria-disabled") !== "true";
    }, { timeout: 10000 }, sheet, label);
    await openSchemaTree(h);
    await rec.restart();
    await rec.hold(500);
    await rec.caption("right-click orders");
    await page.click('.schema-browser .tree-row.kind-table[data-node$="orders"]', { button: "right" });
    await page.waitForSelector(".schema-browser .context-menu[role=menu]");
    await rec.caption("Import CSV…");
    await page.locator(".schema-browser .context-menu [role=menuitem] ::-p-text(Import CSV…)").click();
    await page.waitForSelector(`${sheet}[open]`);
    await rec.hold(1200);
    await rec.caption("Choose file…");
    await clickButton(page, "Choose file…", `${sheet} `);
    await page.waitForSelector(`${sheet} [aria-label="Preview of the first rows"]`);
    await rec.hold(2500);
    await rec.caption("Next");
    await clickButton(page, "Next", `${sheet} .sheet-actions `);
    await page.waitForFunction((s) => /Target/.test(document.querySelector(`${s} [aria-current=step]`)?.textContent || ""), {}, sheet);
    await nextEnabled("Next");
    await rec.hold(1500);
    await rec.caption("Next");
    await clickButton(page, "Next", `${sheet} .sheet-actions `);
    await page.waitForFunction((s) => /Check/.test(document.querySelector(`${s} [aria-current=step]`)?.textContent || ""), {}, sheet);
    await nextEnabled("Review…");
    await rec.hold(2500);
    await rec.caption("Review…");
    await clickButton(page, "Review…", `${sheet} .sheet-actions `);
    await page.waitForFunction((s) => /Review/.test(document.querySelector(`${s} [aria-current=step]`)?.textContent || ""), {}, sheet);
    await rec.hold(3500);
    await rec.caption("click Import");
    await clickButton(page, "Import", `${sheet} .sheet-actions `);
    await page.waitForFunction((s) => /committed/i.test(document.querySelector(s)?.textContent || ""), { timeout: 15000 }, sheet);
    await rec.caption("");
    await rec.hold(2500);
  }],
  ["diagram", ["apps/workspace/src/SchemaDiagram.tsx", "apps/workspace/src/schema-diagram.css", "apps/workspace/src/schemaDiagramModel.ts"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="diagram"]');
    await page.waitForSelector('.server-view[data-view="diagram"]', { visible: true });
    await page.waitForSelector('select[aria-label="Database"] option[value="shop"]');
    await rec.caption("Database: shop");
    await page.select('select[aria-label="Database"]', "shop");
    await rec.hold(1000);
    await rec.caption("click Load");
    await page.click('[data-action="refresh"]');
    await page.waitForSelector(".diagram-table");
    await rec.hold(2500);
    await rec.caption("find: orders");
    await page.click('[aria-label="Find a table or column"]');
    await page.keyboard.type("orders", { delay: 70 });
    await rec.hold(1200);
    await rec.caption("click the orders heading");
    await page.click('[data-table-id="orders"]');
    await page.waitForFunction(() => /customer_id → id/.test(document.querySelector(".view-inspector")?.textContent || ""));
    await rec.hold(2500);
    // The orders detail is full-width (the diagram's toolbar is hidden under
    // it); go back before Export.
    await rec.caption("close the detail");
    await page.click(".view-inspector .inspector-close");
    await page.waitForFunction(() => [...document.querySelectorAll("button")]
      .some((b) => b.textContent.trim() === "Export" && b.getClientRects().length && !b.disabled));
    await rec.hold(1000);
    await rec.caption("Export → Editable JSON");
    if (process.env.HOWTO_DEBUG) console.log("DG-DEBUG", await page.evaluate(() => JSON.stringify([...document.querySelectorAll("button")].map((b) => ({ t: b.textContent.trim().slice(0, 30), v: !!b.getClientRects().length, d: b.disabled })).filter((b) => /Export|Import|Load|Diagram|Mermaid/.test(b.t)))));
    await clickButton(page, "Export");
    await page.waitForSelector(".diagram-export-menu");
    await rec.hold(1200);
    await clickButton(page, "Editable JSON");
    await page.waitForFunction(() => !document.querySelector(".diagram-export-menu"));
    await rec.caption("");
    await rec.hold(1000);
  }],
  ["schema-compare", ["apps/workspace/src/SchemaVersions.tsx", "apps/workspace/src/schema-versions.css", "apps/workspace/src/schemaVersionsApi.ts"], async (h, rec) => {
    const { page } = h;
    schemasReply = SV_CATALOG;
    await page.click('.main-nav button[data-place="schema"]');
    await page.waitForSelector(".schema-versions-view tbody tr");
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("select the saved version");
    await page.click('.schema-versions-view tbody tr td[data-col="database"]');
    await page.waitForSelector(".view-inspector .schema-inspector-actions button.primary");
    await rec.hold(1200);
    await rec.caption("Compare with the database now");
    await page.click(".view-inspector .schema-inspector-actions button.primary");
    await page.waitForSelector(".schema-compare-sides");
    await page.waitForSelector('.schema-versions-view tbody tr[data-row-key]');
    await rec.hold(2500);
    await rec.caption("select a changed object");
    await page.locator('.schema-versions-view tbody tr td[data-col="name"] ::-p-text(customers)').click();
    await page.waitForSelector(".schema-changes-table");
    await rec.hold(2500);
    await clickButton(page, "Back to differences", ".schema-versions-view ");
    await page.waitForSelector('.schema-versions-view tbody tr[data-row-key]');
    await rec.caption("Sync script");
    await page.click("#schema-compare-tab-sync");
    await page.waitForSelector(".schema-migration");
    await rec.hold(3000);
    await rec.caption("Open in Query editor");
    await page.click(".schema-migration-actions button.primary");
    await page.waitForFunction(() => /-- Schema sync by myflames/.test(document.querySelector(".sql-editor")?.value || ""));
    await rec.caption("");
    await rec.hold(2000);
  }],
];

// ============================================================================
// BEGIN server / connections / topology how-to recordings (one appended
// block: the guides of docs/handbook/howto-server.md, howto-connections.md
// and howto-topology.md). Own fixtures, mocks, boot variant and GUIDES
// entries below; nothing above this banner is touched, so parallel edits to
// the editor guides merge cleanly.
// ============================================================================
const locksDdl = await load("locks-mysql-26.7-ddl.json");
// The additive identity fields the Kill sheet trusts, as the suites set them.
locksDdl.server_identity = { server_uuid: "locks-server-uuid" };
const sessionsActive = await load("sessions-mysql-8.4-active.json");
// The additive identity fields the view trusts, as sessions.mjs sets them.
sessionsActive.server_identity = { server_uuid: "sessions-server-uuid" };
sessionsActive.trx_checked = true;
const instrumentsLive = await load("instruments-mysql-8.4.json");
const topLab = await load("top-mysql-8.4-lab.json");
const indexesReport = await load("indexes-mysql-8.4.json");
const tablesFragmented = await load("tables-mysql-8.4.json");
const parametersCatalog = await load("parameters-mysql.json");
const variableGlobal = await load("variable-mysql-8.4-global.json");
const compareFixtures = await load("server-compare.json");
const instrumentsSelected = await load("instruments-selection.json");
const replReceiverGuard = {
  receiver_guard: "off",
  receiver_guard_reason: "Receiver stage instrumentation is off.",
  receiver_guard_instrument: "stage/sql/Checking source version",
  receiver_guard_note: "Receiver reconnects are not detected: the loop's other guards remain active.",
};
const replicationError = await load("replication-mysql-8.4-gtid-error.json");
Object.assign(replicationError, replReceiverGuard);
// Like withReceiverGuard in replication.mjs: the additive guard fields and the
// review token, leaving the recorded transaction identities and SQL untouched.
for (const channel of replicationError.channels) if (channel.skip_plan) Object.assign(channel.skip_plan, replReceiverGuard, { review_token: "review-skip" });
const replicationHealthy = await load("replication-mysql-8.4-healthy.json");
const replicationSkipped = await load("replication-mysql-8.4-skip.json");
const clusterHealthy = await load("cluster-ic-8.4-healthy.json");
const clusterPlan = await load("cluster-plan-switchover.json");
const clusterResult = await load("cluster-result-switchover.json");
const clusterProgress = await load("cluster-progress-sending.json");
const proxysqlLab = await load("proxysql-lab.json");
const proxysqlPlanOffline = await load("proxysql-plan-offline-soft.json");
const proxysqlPlanSave = await load("proxysql-plan-save.json");
const proxysqlDone = await load("proxysql-result-done.json");
const proxysqlProgress = await load("proxysql-progress-sending.json");
const proxysqlDigests = await load("proxysql-digests-time.json");
const readysetLab = await load("readyset-lab.json");
const readysetExplain = await load("readyset-explain-both.json");
const readysetPlan = await load("readyset-plan-create-cache.json");
const readysetDone = await load("readyset-result-create-done.json");
const readysetProgress = await load("readyset-progress-sending.json");

// Connection groups (guides: group-open, group-edit; the picker for the
// cluster-reasons and cluster-grant connections): release-shots.mjs's group,
// three saved connections in mf-ic (db-2 the primary) beside solo-db, with
// Dev MySQL and Prod MySQL standing in for the seeded list.
const groupBase = {
  port: 3306, user: "dba", database: "", ssl_mode: "PREFERRED", ssl_ca: "",
  read_only: false, remember_password: true, has_saved_password: true,
  secret_backend: "vault", secret_backend_label: "myflames encrypted vault",
};
const GROUP_PRIMARY = "p-ic-2";
// Cluster actions with a disabled action's reason, fix and GRANT (guides:
// cluster-reasons, cluster-grant): release-shots.mjs's grant report.
const clusterGrant = JSON.parse(JSON.stringify(clusterHealthy));
{
  const action = clusterGrant.actions.find((a) => a.id === "switch_to_single_primary");
  action.enabled = false;
  action.why_not = "This account lacks GROUP_REPLICATION_ADMIN.";
  action.fix = "Grant it on the primary, then Refresh.";
  action.missing_privileges = [["GROUP_REPLICATION_ADMIN", "*.*"]];
  action.grant_sql = "GRANT GROUP_REPLICATION_ADMIN ON *.* TO 'dba'@'%';";
}
/** The group mocks, fresh per recording so group-edit's save never leaks into
 * another guide: release-shots.mjs's profiles, /api/connect with a group and
 * group-connections.mjs's /api/profiles/groups/save over the same list. */
function groupMocks() {
  const profiles = [
    { ...groupBase, id: "p-ic-1", name: "db-1", host: "10.0.0.11", type: "development", group: "mf-ic" },
    { ...groupBase, id: "p-ic-2", name: "db-2", host: "10.0.0.12", type: "production", group: "mf-ic" },
    { ...groupBase, id: "p-ic-3", name: "db-3", host: "10.0.0.13", type: "development", group: "mf-ic" },
    { ...groupBase, id: "p-solo", name: "solo-db", host: "10.0.0.99", type: "development", group: "" },
    { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
    { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
  ];
  const groupList = () => {
    const byName = new Map();
    for (const p of profiles) {
      const g = (p.group || "").trim();
      if (!g) continue;
      if (!byName.has(g)) byName.set(g, []);
      byName.get(g).push(p);
    }
    return [...byName.entries()]
      .sort(([a], [b]) => a.toLowerCase().localeCompare(b.toLowerCase()) || a.localeCompare(b))
      .map(([name, members]) => ({ name, profile_ids: members.map((m) => m.id), count: members.length,
        type: members.some((m) => m.type !== "development") ? "production" : "development",
        read_only: members.every((m) => m.read_only === true) }));
  };
  return {
    "/api/profiles/list": () => ok({ items: profiles,
      secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } }),
    // Opening a Group connection: the backend picks the primary as the active
    // member, or keeps the member a group save asks for.
    "/api/connect": (body) => {
      const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
      const members = profiles.filter((p) => (p.group || "") === name);
      if (!members.length) return { status: 400, body: { error: "No saved connection belongs to this topology." } };
      const primary = members.find((m) => m.id === GROUP_PRIMARY) || null;
      let active = null;
      if (body.active_member_profile_id) {
        active = members.find((m) => m.id === body.active_member_profile_id) || null;
        if (!active) return { status: 400, body: { error: "That saved connection is not a member of this topology." } };
      }
      if (!active) active = primary || members[0];
      const type = members.some((m) => m.type !== "development") ? "production" : "development";
      return ok({
        version: "8.4.3", engine: "mysql", flavor: "mysql", product: "MySQL",
        databases: ["shop"], schemas: ["shop"],
        group_connection: {
          group_name: name,
          effective_safety: { type, read_only: false },
          active_member_profile_id: active.id,
          primary_profile_id: primary ? primary.id : null,
          members: members.map((m) => ({
            profile_id: m.id, profile_name: m.name, host: m.host, port: m.port,
            safety: { type: m.type, read_only: false }, server_uuid: null,
            role: m.id === GROUP_PRIMARY ? "PRIMARY" : "SECONDARY", state: null, reachable: true,
          })),
        },
      });
    },
    "/api/profiles/groups/save": (body) => {
      const name = (body.name || "").trim();
      const previous = (body.previous_name || "").trim() || name;
      const ids = new Set(body.profile_ids || []);
      if (!name || !ids.size) return { status: 400, body: { error: "Enter a topology name." } };
      for (const p of profiles) {
        if (ids.has(p.id)) p.group = name;
        else if ((p.group || "") === previous) p.group = "";
      }
      return ok({ group: name, name, profile_ids: [...ids], updated: [...ids], groups: groupList(), profiles });
    },
  };
}

// Accounts (Users and roles), shaped as accounts.mjs builds them.
const accountDetail = {
  schema_version: "account-1.0", name: "app", host: "%", engine: "mysql", version: "8.4.0", exists: true,
  fingerprint: "fp-1", grants: ["GRANT SELECT ON *.* TO `app`@`%`"],
  attributes: { locked: false, expired: false, plugin: "caching_sha2_password" },
  model: { global: ["SELECT"], dynamic: [], global_grantable: ["SELECT"], static_grant_option: false, schemas: [], tables: [], columns: [], routines: [], proxies: [], restrictions: [], roles: [], unparsed: [] },
  roles: [], default_roles: [], defaults_checked: true, warnings: [],
  privilege_catalog: {
    global: [{ name: "SELECT" }, { name: "INSERT", grantable_here: true }, { name: "UPDATE", grantable_here: true }],
    database: [{ name: "SELECT", grantable_here: true }, { name: "CREATE ROUTINE", grantable_here: true, description: "Create stored routines." }],
    table: [{ name: "SELECT", grantable_here: true }], column: [{ name: "SELECT", grantable_here: true }],
    routine: [{ name: "EXECUTE", grantable_here: true }], proxy: [{ name: "PROXY", grantable_here: true }],
  },
  privilege_catalog_meta: { engine: "mysql", version: "8.4.0", source: "server" },
  grant_scopes: [
    { id: "server:global", label: "*.*", level: "global", cells: [{ privilege: "SELECT", direct: true, grantable: false }] },
    ...["shop", "inventory", "mysql"].map((database) => ({ id: `server:${database}`, label: `${database}.*`, level: "database", database, pattern: false, system: database === "mysql", cells: [] })),
  ],
};
const accountsReport = {
  schema_version: "accounts-1.0", engine: "mysql", version: "8.4.0", complete: true, warnings: [],
  accounts: [
    { name: "app", host: "%", plugin: "caching_sha2_password", locked: false, expired: false, role: false },
    { name: "reader", host: "%", role: true, locked: true },
    { name: "mysql.sys", host: "localhost", locked: true }],
  role_grants: [], default_roles: [],
};
let accountPlanCount = 0;
let latestAccountPlan = null;
const accountPlanMock = (body) => {
  accountPlanCount += 1;
  latestAccountPlan = {
    schema_version: "account-plan-1.0", plan_id: `plan-${accountPlanCount}`, change_set_id: `set-${accountPlanCount}`,
    name: body.user, host: body.host, role: body.role, operation: body.operation, account: body.user, engine: "mysql", version: "8.4.0",
    request: Object.fromEntries(Object.entries(body).filter(([key]) => !["connection", "password"].includes(key))),
    before: structuredClone(accountDetail), expect: "fp-1", status: "ready",
    statements: [`GRANT ${(body.privileges || ["SELECT"]).join(", ")} ON \`${body.database}\`.* TO \`${body.user}\`@\`${body.host}\``],
    warnings: [], guards: { blocked: [], typed_name: `${body.user}@${body.host}` },
    privileges: { state: "allowed", allowed: true, missing: [], reason: "Required privileges are present." },
    policy: { action: "confirm", text: "Development: confirm this account change." },
  };
  return ok(latestAccountPlan);
};
const accountApplyMock = () => ok({
  schema_version: "account-change-1.0", change_set_id: latestAccountPlan?.change_set_id,
  status: "applied", message: "Statements accepted.", before: latestAccountPlan?.before,
  after: { ...accountDetail, grants: ["GRANT SELECT ON *.* TO `app`@`%`", "GRANT CREATE ROUTINE ON `shop`.* TO `app`@`%`"] },
  diff: { added: ["GRANT CREATE ROUTINE ON `shop`.* TO `app`@`%`"], removed: [] },
  statements: (latestAccountPlan?.statements || []).map((sql, index) => ({ index, statement: sql, status: "ok" })),
  warnings: [], audit_ids: ["audit-1"],
});

// Kill reviews and sends (Locks and Processlist), as locks.mjs/sessions.mjs mock them.
const killPrepare = (body) => ok({ review_token: "review-kill",
  statements: [`/*myflames:kill*/ KILL ${body.mode === "query" ? "QUERY" : "CONNECTION"} ${body.connection_id}`],
  expect: body.expect, connection_id: body.connection_id, mode: body.mode });
const killReply = { schema_version: "kill-1.0", status: "killed", connection_id: 53, mode: "connection",
  statement: "KILL CONNECTION 53", verified: ["user", "host", "not this session", "server thread", "transaction"],
  message: "Ended connection 53. Its open transaction was rolled back (1 row changed) and its locks were released.",
  target: { connection_id: 53, user: "app", host: "172.17.0.1", command: "Sleep", state: null, info: null, time_s: 5,
    trx: { trx_id: "2123", state: "RUNNING", started: "2026-10-14 16:57:12", age_s: 5, rows_locked: 1, rows_modified: 1 }, trx_checked: true },
  after: { present: false, trx_checked: true, trx_started: null, rows_locked: null, same_trx: null } };
const bulkPrepare = (body) => ok({ review_token: "review-bulk", targets: body.targets, mode: body.targets[0]?.mode || "query",
  statements: body.targets.map((t) => `/*myflames:kill*/ KILL ${t.mode === "query" ? "QUERY" : "CONNECTION"} ${t.connection_id}`) });
const bulkReply = (body) => ok({ schema_version: "kill-bulk-1.0", total: body.targets.length, killed: body.targets.length,
  gone: 0, refused: 0, denied: 0, errors: 0, message: `Ended ${body.targets.length} ${body.targets.length === 1 ? "query" : "queries"}.`,
  results: body.targets.map((t) => ({ connection_id: t.connection_id, status: "killed", message: "Ended." })) });

// Explain top N captures (as digest-actions.mjs mocks the capture engine: a
// queued job per start, complete with the plan on the first status poll).
const topJobs = new Map();
const topPlan = (query) => JSON.stringify({ query, operation: "Sort: orders.total DESC", access_type: "sort",
  estimated_rows: 3000, estimated_total_cost: 302.75,
  inputs: [{ operation: "Table scan on orders", access_type: "table", table_name: "orders", estimated_rows: 3000, estimated_total_cost: 302.75 }] });
const topCapture = (request) => ({ schema_version: "capture-1.0", raw: topPlan(request.query), query: request.query, mode: request.mode || "explain",
  engine: "mysql", server_version: "8.4.3", captured_at: CLOCK, conditions: "", warnings: [],
  runs: [{ total_time_ms: null, statistics: null, session_status_delta: {}, plan: "" }],
  measurements: { count: 0, median_ms: null, min_ms: null, max_ms: null, stdev_ms: null },
  schema: {}, table_stats: {}, variables: {}, trace: null, ...(request.source ? { source: request.source } : {}) });
const topMocks = {
  "/api/live/top": ok(topLab),
  "/api/live/start": (body) => { const id = `howto-top-${topJobs.size + 1}`; topJobs.set(id, body); return ok({ id, state: "queued" }); },
  "/api/live/status": (body) => ok({ id: body.id, state: "complete", progress: 1, repeat: 1, error: "",
    result: topJobs.has(body.id) ? topCapture(topJobs.get(body.id)) : null }),
};

// Parameters: one generic variable detail and plan per name (as config.mjs
// builds them over the variable fixture), plus the server comparison.
const parameterVariable = (name) => {
  const p = parametersCatalog.parameters.items.find((item) => item.name === name) || {};
  const v = structuredClone(variableGlobal.variable);
  Object.assign(v, { name, type: p.type || "integer", values: p.values || null, min: p.min ?? 1, max: p.max ?? 100000,
    global_value: p.value ?? "151", default: p.default ?? "151", scope: "both", session_value: p.value ?? "151", nullable: false,
    dynamic: p.apply_type === "dynamic", description: p.description, read_at: "2026-10-14T16:26:00Z" });
  for (const m of Object.values(v.modes)) { m.available = true; m.recommended = false; m.reason = null; }
  if (v.modes.global) v.modes.global.recommended = true;
  return v;
};
const parameterPlan = (body) => {
  const v = parameterVariable(body.name);
  const verb = { global: "SET GLOBAL", persist: "SET PERSIST", persist_only: "SET PERSIST_ONLY", session: "SET SESSION" }[body.mode] || "SET GLOBAL";
  const sql = body.mode === "reset_persist" ? `RESET PERSIST ${body.name}` : `${verb} ${body.name} = ${body.value}`;
  const plan = structuredClone(variableGlobal.plan);
  Object.assign(plan, { engine: "mysql", name: body.name, variable: v, mode: body.mode, requested: body.value, value: body.value, display: body.value,
    statement: sql, status: "ready", problems: [],
    before: { global: v.global_value, session: v.session_value, persisted: null, persisted_state: { state: "absent", present: null, value: null } },
    policy: { action: "confirm", tone: "primary", title: "Development", text: "" },
    privileges: { need: "SYSTEM_VARIABLES_ADMIN", note: "", checked: true, allowed: true, via: null },
    config_line: `${body.name} = ${body.value}`,
    effect: { now: true, after_restart: body.mode !== "global", needs_restart: false, text: "Changes the running value." } });
  plan.expect = { name: body.name, mode: body.mode, statement: sql, global_value: v.global_value, session_value: v.session_value, persisted_value: null };
  return plan;
};
const parameterMocks = {
  "/api/live/config": ok(parametersCatalog),
  "/api/live/variable": (body) => ok(parameterVariable(body.name)),
  "/api/live/variable/plan": (body) => ok(parameterPlan(body)),
  "/api/live/variable/apply": (body) => body.declined
    ? ok({ status: "declined" })
    : ok({ ...structuredClone(variableGlobal.change), name: body.name, mode: body.mode, status: "changed", message: "The new value was read back." }),
  "/api/config/compare": ok(compareFixtures.parameters),
};

// Table structure (Server > Tables), a small table-structure-1.0 body.
const tableStructure = (body) => ok({ schema_version: "table-structure-1.0", schema: body.schema, table: body.table, type: "table",
  engine: "InnoDB", collation: "utf8mb4_0900_ai_ci", comment: "",
  columns: [
    { name: "id", position: 1, type: "bigint unsigned", nullable: false, default: null, extra: "auto_increment", comment: "", character_set: null, collation: null, key: "PRI", generated: null },
    { name: "note", position: 2, type: "varchar(190)", nullable: true, default: null, extra: "", comment: "", character_set: "utf8mb4", collation: "utf8mb4_0900_ai_ci", key: "", generated: null },
    { name: "created_at", position: 3, type: "datetime", nullable: false, default: "CURRENT_TIMESTAMP", extra: "", comment: "", character_set: null, collation: null, key: "", generated: null }],
  indexes: [{ name: "PRIMARY", primary: true, unique: true, type: "BTREE", comment: "", visible: true, columns: [{ name: "id", expression: null, sub_part: null, order: "asc" }] }],
  foreign_keys: [],
  create_table: `CREATE TABLE \`${body.table}\` (\n  \`id\` bigint unsigned NOT NULL AUTO_INCREMENT,\n  \`note\` varchar(190) DEFAULT NULL,\n  \`created_at\` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,\n  PRIMARY KEY (\`id\`\n) ENGINE=InnoDB`,
  create_error: null, filename: `${body.schema}.${body.table}.sql` });

// The replication read flips to healthy once the reviewed skip is sent.
let replicationSkipSent = false;
const replicationMocks = {
  "/api/live/replication": () => ok(replicationSkipSent ? replicationHealthy : replicationError),
  "/api/live/replication/skip/review": () => ok({ review_token: "review-skip" }),
  "/api/live/replication/skip": () => { replicationSkipSent = true; return ok(replicationSkipped); },
  "/api/live/replication/skip-loop/status": ok({ schema_version: "replication-skip-loop-1.0", loops: [] }),
  "/api/live/instruments": ok(instrumentsLive),
};

// The driver boots every guide through boot() above, which passes the shared
// `extra` map: this block's endpoints are added to it here (new keys only),
// and the two endpoints the editor guides already use delegate to the
// original mock unless the request is clearly this block's (a write review, or
// a capture started for a digest batch, which carries a source).
// The write reviews of Indexes, Tables and Instruments run through the editor
// API (ReviewedSqlAction): preview, then a needs_confirmation run, then the
// confirmed run (as indexes.mjs and instruments.mjs mock them).
const isWriteSql = (sql) => /^(ALTER|OPTIMIZE|ANALYZE|DROP|UPDATE\s+performance_schema)/i.test((sql || "").trim());
const baseEditorRun = extra["/api/editor/run"];
const baseLiveStart = extra["/api/live/start"];
const baseLiveStatus = extra["/api/live/status"];
// The connection-group guide saves the group through the real endpoint, then
// the Cluster place re-reads: as topology-groups.mjs swaps state.fallback on
// /api/profiles/group success, the mock names the new group from then on.
let clusterGroupSaved = "";
const clusterRead = () => ok(clusterGroupSaved
  ? { ...clusterHealthy, connection_group: {
    name: clusterGroupSaved, read: [], suggestions: [], join: [], suggested_name: clusterGroupSaved } }
  : clusterHealthy);
Object.assign(extra, {
  "/api/editor/run": (body) => {
    if (body.decline) return ok({ status: "declined" });
    if (body.confirmed) return ok({ status: "complete", session: session(), run: { ...runBase(body.sql),
      statements: [{ ...statement(body.sql), verb: "write", kind: "write", category: "write" }],
      results: [], counts: { statements: 1, run: 1, rows: 0, affected_rows: 0, warnings: 0, errors: 0 } } });
    if (isWriteSql(body.sql)) return ok({ status: "needs_confirmation", confirmation: { token: "howto-review",
      text: "Review the statement before it runs.", tone: "primary",
      connection: { user: "dba", host: "dev.example", port: 3306 }, connection_type: "development",
      warnings: [], statements: [body.sql], typed_target: null } });
    return baseEditorRun(body);
  },
  "/api/live/start": (body) => body.source ? topMocks["/api/live/start"](body) : baseLiveStart,
  "/api/live/status": (body) => topJobs.has(body.id) ? topMocks["/api/live/status"](body) : baseLiveStatus,
  "/api/live/locks": () => ok({ ...locksDdl, captured_at: new Date(Date.now() + 1000).toISOString() }),
  "/api/live/kill/prepare": killPrepare,
  "/api/live/kill": ok(killReply),
  "/api/live/kill/bulk/prepare": bulkPrepare,
  "/api/live/kill/bulk": (body) => bulkReply(body),
  "/api/live/sessions": () => ok({ ...sessionsActive, taken_at: new Date(Date.now() + 1000).toISOString() }),
  // Query digest reads ask for the server's identity (with_identity), which
  // baselines require; Top statements reads do not and keep the lab fixture.
  "/api/live/top": (body) => (body && body.with_identity ? ok(digestReport) : topMocks["/api/live/top"]),
  "/api/live/indexes": ok(indexesReport),
  "/api/live/tables": ok(tablesFragmented),
  "/api/live/table-structure": tableStructure,
  "/api/live/instruments": ok(instrumentsSelected),
  "/api/accounts/list": ok(accountsReport),
  "/api/accounts/read": (body) => ok({ ...accountDetail, name: body.user, host: body.host }),
  "/api/accounts/scope-objects": (body) => ok({ database: body.database, tables: [{ name: "orders" }, { name: "customers" }], procedures: [], functions: [], truncated: false, warnings: [] }),
  "/api/accounts/plan": accountPlanMock,
  "/api/accounts/apply": accountApplyMock,
  "/api/live/replication": replicationMocks["/api/live/replication"],
  "/api/live/replication/skip/review": replicationMocks["/api/live/replication/skip/review"],
  "/api/live/replication/skip": replicationMocks["/api/live/replication/skip"],
  "/api/live/replication/skip-loop/status": replicationMocks["/api/live/replication/skip-loop/status"],
  "/api/live/cluster": clusterRead,
  "/api/profiles/group": (body) => {
    clusterGroupSaved = (body.group || "").trim();
    return ok({ updated: body.profile_ids || [], group: clusterGroupSaved });
  },
  "/api/live/cluster/plan": ok(clusterPlan),
  "/api/live/cluster/action": { ...ok(clusterResult), delay: 600 },
  "/api/live/action/progress": ok(clusterProgress),
  "/api/live/proxysql": ok(proxysqlLab),
  "/api/live/proxysql/plan": (body) => ok(body.action === "servers_save" ? proxysqlPlanSave : proxysqlPlanOffline),
  "/api/live/proxysql/action": { ...ok(proxysqlDone), delay: 500 },
  "/api/live/proxysql/digests": ok(proxysqlDigests),
  "/api/live/readyset": ok(readysetLab),
  "/api/live/readyset/explain-cache": ok(readysetExplain),
  "/api/live/readyset/plan": ok(readysetPlan),
  "/api/live/readyset/action": { ...ok(readysetDone), delay: 500 },
  "/api/connections/import": ok({ found: true, cancelled: false, items: [
    { name: "Bench MySQL", host: "bench.example", port: 3306, user: "reader", database: "" },
    { name: "Reports MariaDB", host: "reports.example", port: 3307, user: "etl", database: "reports",
      ssh_host: "bastion.example", ssh_user: "deploy", ssh_port: 2222 }] }),
  ...parameterMocks,
});

/** Choose the seeded Development connection from the toolbar picker. */
async function useDev(h, rec) {
  await rec.caption("choose Dev MySQL");
  await chooseConnection(h.page, h.seeded["Dev MySQL"]);
  await rec.caption("");
  await rec.hold(300);
}
/** Click the first visible element whose text starts with *text*. */
async function clickText(page, selector, text) {
  const handle = await page.waitForFunction((sel, t) => [...document.querySelectorAll(sel)]
    .find((b) => b.textContent.trim().startsWith(t) && b.getClientRects().length), {}, selector, text);
  await handle.asElement().click();
  await handle.dispose();
}
/** A place of its own in the sidebar (Replication, Cluster, ProxySQL, Readyset). */
async function openPlace(h, place) {
  // The cluster view is Topology's Cluster tab on a topology, and the whole
  // Topology place on a single server.
  const nav = place === "cluster" ? "topology" : place;
  await h.page.waitForSelector(`.main-nav button[data-place="${nav}"]`, { visible: true });
  await h.page.click(`.main-nav button[data-place="${nav}"]`);
  if (place === "cluster") {
    await h.page.waitForFunction(() => {
      const shown = (e) => e && !e.closest("[hidden]") && e.getClientRects().length > 0;
      return shown(document.querySelector('.server-view[data-view="cluster"]'))
        || shown(document.querySelector('[aria-label="Topology sections"] button[data-value="cluster"]'));
    });
    const tab = await h.page.$('[aria-label="Topology sections"] button[data-value="cluster"]:not([aria-pressed="true"])');
    if (tab) await tab.click();
  }
  await h.page.waitForSelector(`.server-view[data-view="${place}"]`, { visible: true });
}
/** A topology place read under the previous connection keeps it ("From …,
 * refresh to load this server"); Refresh reads it for the connection in use. */
async function refreshForConnection(h, place) {
  // A topology opened from the picker shows the tab its kind starts on: the
  // cluster view is its Cluster tab, so bring that tab up first.
  if (place === "cluster") await openPlace(h, "cluster");
  const before = h.state.seen.length;
  await h.refresh();
  for (let i = 0; i < 150 && h.state.seen.length === before; i++) await pause(20);
  await h.page.waitForFunction((sel) => [...document.querySelectorAll(sel)]
    .some((v) => v.offsetParent && !v.classList.contains("is-other-connection") && !v.querySelector(".spinner")),
    { timeout: 15000 }, `.server-view[data-view="${place}"]`);
}

GUIDES.push(
  // ---- docs/handbook/howto-server.md ----
  ["kill-blocking", ["apps/workspace/src/Locks.tsx", "apps/workspace/src/locks.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Locks");
    await h.server();
    await useDev(h, rec);
    await h.view("locks");
    const view = '.server-view[data-view="locks"]';
    await page.waitForSelector(`${view} .lock-tree`, { visible: true });
    await rec.restart();
    await rec.hold(1800);
    await rec.caption("select the blocker");
    await h.select(`${view} .lock-tree tr[data-connection="53"]`);
    await rec.hold(1800);
    await rec.caption("click Kill…");
    await page.click('.view-inspector [aria-label="Kill blocker: connection 53"]');
    await page.waitForSelector("dialog.kill-dialog[open]");
    // The reviewed statement (kill/prepare) enables the confirm button.
    await page.waitForFunction(() => {
      const b = document.querySelector("dialog.kill-dialog .sheet-actions .danger-solid");
      return b && !b.disabled && b.getAttribute("aria-disabled") !== "true";
    });
    await rec.caption("");
    await rec.hold(3500);
    await rec.caption("Kill connection 53");
    await page.click("dialog.kill-dialog .sheet-actions .danger-solid");
    await page.waitForFunction(() => [...document.querySelectorAll(".kill-result")]
      .some((e) => e.classList.contains("killed") && e.offsetParent !== null));
    await rec.caption("");
    await rec.hold(2800);
  }],
  ["top-statements", ["apps/workspace/src/SlowQueries.tsx", "apps/workspace/src/digest.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Workload > Top statements");
    await h.workload();
    await useDev(h, rec);
    await h.view("top");
    const view = '.server-view[data-view="top"]';
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    // The place read Top statements under the previous connection ("From …,
    // refresh to load this server"): Explain top N stays off until a refresh.
    await refreshForConnection(h, "top");
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.restart();
    await rec.caption("");
    await rec.hold(2500);
    await rec.caption("select a statement");
    await h.select(`${view} tbody tr[data-row-key]`);
    await rec.hold(2500);
    // The list's toolbar (with Explain top N) shows again after Back.
    await rec.caption("Back to statements");
    await clickText(page, `${view} button`, "Back to statements");
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(1000);
    await rec.caption("click Explain top 5");
    await clickText(page, `${view} button`, "Explain top 5");
    await page.waitForFunction(() => /plans added to the open plans/.test(
      [...document.querySelectorAll(".server-view[data-view=\"top\"]")].map((v) => v.textContent).join(" ")), { timeout: 20000 });
    assert.ok(h.state.other.filter((o) => o.path === "/api/live/start").length > 0, "captures started");
    await rec.caption("");
    await rec.hold(2500);
  }],
  ["kill-sessions", ["apps/workspace/src/Sessions.tsx", "apps/workspace/src/MassKillDialog.tsx", "apps/workspace/src/sessions.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Workload > Processlist");
    await h.workload();
    await useDev(h, rec);
    await h.view("sessions");
    const view = '.server-view[data-view="sessions"]';
    await page.waitForSelector(`${view} tbody tr[data-session]`, { visible: true });
    await rec.caption("");
    await rec.hold(1500);
    await rec.caption("click Kill sessions…");
    await page.click(`${view} .view-toolbar button[data-action=kill-sessions]`);
    await page.waitForSelector("dialog.mass-kill-dialog[open]");
    await rec.hold(1000);
    await rec.caption("Kill query");
    await clickText(page, 'dialog.mass-kill-dialog .segmented[aria-label="Kill mode"] button', "Kill query");
    await rec.hold(1000);
    await rec.caption("preset: Runaway queries");
    await clickText(page, "dialog.mass-kill-dialog .mass-kill-presets button", "Runaway queries");
    await page.waitForFunction(() => /[1-9]\d* matching sessions/.test(document.querySelector(".preview-title")?.textContent || ""));
    await rec.caption("");
    await rec.hold(2500);
    const footer = await page.waitForFunction(() => {
      const b = document.querySelector(".mass-kill-footer-actions button.danger");
      return b && !b.disabled && /Kill \d+ quer/.test(b.textContent) ? b : false;
    });
    await rec.caption("review the sessions");
    await rec.hold(1200);
    await footer.asElement().click();
    await footer.dispose();
    await page.waitForSelector("dialog.confirm-sheet[open]");
    await page.waitForFunction(() => /KILL QUERY \d+/.test(document.querySelector("dialog.confirm-sheet")?.textContent || ""));
    await rec.caption("check the statements");
    await rec.hold(2500);
    await clickText(page, "dialog.confirm-sheet .sheet-actions button", "Send ");
    await page.waitForFunction(() => !document.querySelector("dialog.mass-kill-dialog"), { timeout: 10000 });
    assert.ok(h.state.other.some((o) => o.path === "/api/live/kill/bulk"), "the reviewed KILLs were sent");
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["hide-index", ["apps/workspace/src/Indexes.tsx", "apps/workspace/src/indexes.css", "apps/workspace/src/ReviewedSqlAction.tsx"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Indexes");
    await h.server();
    await useDev(h, rec);
    await h.view("indexes");
    const view = '.server-view[data-view="indexes"]';
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(1000);
    await rec.caption("filter: Unused");
    await clickText(page, `${view} .segmented button`, "Unused");
    const rows = `${view} [aria-label="Unused indexes"] tbody tr[data-row-key]`;
    await page.waitForSelector(rows, { visible: true });
    await rec.caption("");
    await rec.hold(1500);
    await rec.caption("select the index");
    await h.select(rows);
    await rec.hold(2500);
    await rec.caption("Set invisible…");
    // The selected index opens its full-width detail (the list is hidden
    // under it), so the action is the detail's own button.
    await page.click('.view-inspector [data-reviewed-sql="Set invisible"]');
    await page.waitForSelector("dialog.confirm-sheet[open]");
    await page.waitForFunction(() => /ALTER TABLE/.test(document.querySelector("dialog.confirm-sheet .sql-preview")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3500);
    await rec.caption("confirm");
    await page.click("dialog.confirm-sheet .sheet-actions button:last-child");
    await page.waitForFunction(() => !document.querySelector("dialog.confirm-sheet"), { timeout: 10000 });
    await page.waitForFunction(() => /completed/.test(document.querySelector("[data-reviewed-status]")?.textContent || ""));
    await rec.caption("");
    await rec.hold(2500);
  }],
  ["optimize-table", ["apps/workspace/src/Tables.tsx", "apps/workspace/src/tables.css", "apps/workspace/src/TableStructure.tsx", "apps/workspace/src/table-structure.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Tables");
    await h.server();
    await useDev(h, rec);
    await h.view("tables");
    const view = '.server-view[data-view="tables"]';
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(700);
    await rec.caption("filter: Fragmentation");
    await clickText(page, `${view} .segmented[aria-label="List"] button`, "Fragmentation");
    const row = `${view} [aria-label="Fragmentation by table"] tbody tr[data-row-key]`;
    await page.waitForSelector(row, { visible: true });
    await rec.caption("");
    await rec.hold(900);
    await rec.caption("select the table");
    await h.select(row);
    await rec.hold(1500);
    await rec.caption("Table structure");
    await clickText(page, ".view-inspector button", "Table structure");
    await page.waitForSelector("dialog.text-sheet[open] .table-structure-table", { visible: true });
    await rec.caption("");
    await rec.hold(3500);
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector("dialog.text-sheet"));
    await rec.hold(1000);
    await rec.caption("Optimize table…");
    // The selected table's detail is full-width (the list is hidden under
    // it), so the action is the detail's own button.
    await page.click('.view-inspector [data-reviewed-sql^="Optimize "]');
    await page.waitForSelector("dialog.confirm-sheet[open]");
    await page.waitForFunction(() => /OPTIMIZE TABLE/.test(document.querySelector("dialog.confirm-sheet .sql-preview")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3500);
    await rec.caption("confirm");
    await page.click("dialog.confirm-sheet .sheet-actions button:last-child");
    await page.waitForFunction(() => !document.querySelector("dialog.confirm-sheet"), { timeout: 10000 });
    await page.waitForFunction(() => /completed/.test(document.querySelector("[data-reviewed-status]")?.textContent || ""));
    await rec.caption("");
    await rec.hold(2500);
  }],
  ["parameters-compare", ["apps/workspace/src/Config.tsx", "apps/workspace/src/config.css", "apps/workspace/src/ServerCompare.tsx", "apps/workspace/src/server-compare.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Parameters");
    await h.server();
    await useDev(h, rec);
    await h.view("config");
    const view = '.server-view[data-view="config"]';
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(700);
    await rec.caption("Show: Recommendations");
    await page.select(`${view} .toolbar-field select`, "recommendations");
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.caption("");
    await rec.hold(900);
    await rec.caption("select a parameter");
    const name = await page.$eval(`${view} tbody tr[data-row-key]`, (tr) => tr.dataset.rowKey);
    await h.select(`${view} tbody tr[data-row-key="${name}"]`);
    await rec.hold(1600);
    // The parameter's detail covers the list; Back returns to it before Edit.
    await rec.caption("Back");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector(".view-inspector"));
    await rec.hold(1000);
    await rec.caption("click Edit");
    await page.click(`${view} [data-action="edit-parameters"]`);
    const input = `${view} #parameter-value-${name}`;
    await page.waitForSelector(input, { visible: true });
    await rec.hold(400);
    await rec.caption("enter the new value");
    if (await page.$eval(input, (e) => e.getAttribute("role") === "switch" || e.tagName === "SELECT")) {
      await page.click(input);
    } else {
      await page.click(input, { count: 3 });
      await page.keyboard.type("200", { delay: 90 });
    }
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="config"] .toolbar-controls button')]
      .some((b) => b.textContent === "Review and apply (1)"));
    await rec.hold(1200);
    await rec.caption("Review and apply (1)");
    await clickText(page, `${view} .toolbar-controls button`, "Review and apply (1)");
    await page.waitForSelector("dialog.parameter-batch-sheet[open]");
    await page.waitForFunction(() => /SET (PERSIST|GLOBAL)/.test(document.querySelector("dialog.parameter-batch-sheet")?.textContent || ""));
    await rec.caption("");
    await rec.hold(2800);
    await rec.caption("confirm");
    await page.click("dialog.parameter-batch-sheet .sheet-actions button:last-of-type");
    await page.waitForFunction(() => !document.querySelector("dialog.parameter-batch-sheet"), { timeout: 10000 });
    await rec.hold(1300);
    await rec.caption("Compare tab");
    await page.click("#parameters-views-tab-compare");
    await page.waitForSelector('[data-view="parameters-compare"] select[aria-label="Target"]', { visible: true });
    await rec.hold(1000);
    await rec.caption("Target: Prod MySQL");
    const target = await page.$eval('[data-view="parameters-compare"] select[aria-label="Target"]', (sel) =>
      [...sel.options].find((o) => /Prod MySQL/.test(o.textContent))?.value);
    assert.ok(target, "Prod MySQL is a compare target");
    await page.select('[data-view="parameters-compare"] select[aria-label="Target"]', target);
    await rec.hold(1000);
    await rec.caption("click Compare");
    await page.click('[data-view="parameters-compare"] .server-compare-run button');
    await page.waitForSelector('[data-view="parameters-compare"] .comparison-header', { visible: true });
    await rec.caption("");
    await rec.hold(2800);
  }],
  ["instruments-preset", ["apps/workspace/src/Instruments.tsx", "apps/workspace/src/instruments.css", "apps/workspace/src/ReviewedSqlAction.tsx"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Instruments");
    await h.server();
    await useDev(h, rec);
    await h.view("instruments");
    const view = '.server-view[data-view="instruments"]';
    await page.waitForSelector("#instr-ps", { visible: true });
    await rec.caption("");
    await rec.hold(1100);
    await rec.caption("Preset: Wait analysis");
    await page.select(`${view} select[aria-label=Preset]`, "waits");
    await rec.hold(1400);
    await rec.caption("Show statements");
    await page.click(`${view} .instr-show-statements`);
    await page.waitForSelector(".view-inspector .perf-sql pre", { visible: true });
    await rec.caption("");
    await rec.hold(2600);
    await rec.caption("Apply Wait analysis…");
    await page.click('.view-inspector [data-reviewed-sql="Apply Wait analysis"]');
    await page.waitForSelector("dialog.confirm-sheet[open]");
    await page.waitForFunction(() => /UPDATE performance_schema/.test(document.querySelector("dialog.confirm-sheet .sql-preview")?.textContent || ""));
    await rec.hold(2800);
    await rec.caption("confirm");
    await page.click("dialog.confirm-sheet .sheet-actions button:last-child");
    await page.waitForFunction(() => !document.querySelector("dialog.confirm-sheet"), { timeout: 10000 });
    await page.waitForFunction(() => /completed/.test(document.querySelector("[data-reviewed-status]")?.textContent || ""));
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["users-grants", ["apps/workspace/src/Accounts.tsx", "apps/workspace/src/accounts.css", "apps/workspace/src/accountsApi.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Server > Users and roles");
    await h.server();
    await useDev(h, rec);
    await h.view("accounts");
    const view = '.server-view[data-view="accounts"]';
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.caption("");
    await rec.hold(1100);
    await rec.caption("select app@%");
    await h.select(`${view} tbody tr[data-row-key]`);
    await page.waitForSelector(".account-matrix", { visible: true });
    await rec.hold(1400);
    await rec.caption("Grant level: Databases");
    await page.select('select[aria-label="Grant level"]', "database");
    await rec.hold(1000);
    await rec.caption("Add scope");
    await clickText(page, ".view-inspector button", "Add scope");
    await page.waitForSelector('.account-scope-form select[aria-label="Database"]', { visible: true });
    await page.select('.account-scope-form select[aria-label="Database"]', "shop");
    await rec.hold(1000);
    await clickText(page, ".account-scope-form button", "Use scope");
    await page.waitForSelector(".account-matrix", { visible: true });
    await rec.hold(1000);
    await rec.caption("tick CREATE ROUTINE");
    await page.$$eval(".account-matrix tbody tr", (rows) => {
      const row = rows.find((r) => (r.querySelector(".account-privilege-name")?.textContent || r.querySelector("th")?.textContent) === "CREATE ROUTINE");
      row?.querySelector("input")?.click();
    });
    await rec.hold(1200);
    await rec.caption("Review changes");
    await clickText(page, ".view-inspector button", "Review changes");
    await page.waitForSelector(".account-review[open]", { visible: true });
    await page.waitForFunction(() => /GRANT CREATE ROUTINE ON `shop`\.\*/.test(document.querySelector(".account-review")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3200);
    await rec.caption("type app@% to confirm");
    await page.click(".account-review .account-typed input");
    await page.keyboard.type("app@%", { delay: 90 });
    await rec.hold(1000);
    await rec.caption("apply");
    await page.click(".account-review .sheet-actions button:last-of-type");
    await page.waitForFunction(() => !document.querySelector(".account-review[open]"), { timeout: 10000 });
    await page.waitForSelector('[aria-label="Account change result"]', { visible: true });
    await rec.caption("");
    await rec.hold(2600);
  }],
  // ---- docs/handbook/howto-connections.md ----
  // The group bar is the same in the four topology places; this one uses Cluster.
  ["connection-group", ["apps/workspace/src/ConnectionGroupBar.tsx", "apps/workspace/src/topology-presentation.css", "apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Cluster");
    await openPlace(h, "cluster");
    await useDev(h, rec);
    await rec.caption("Refresh");
    await refreshForConnection(h, "cluster");
    await rec.caption("");
    await page.waitForSelector('.server-view[data-view="cluster"] .cluster-topology', { visible: true });
    await page.waitForSelector('.server-view[data-view="cluster"] .cluster-topology', { visible: true });
    await page.waitForFunction(() => /No topology/.test(
      [...document.querySelectorAll(".connection-group-line")].map((e) => e.textContent).join(" ")));
    await rec.caption("");
    await rec.hold(1300);
    await rec.caption("Create a topology…");
    await clickText(page, ".connection-group-actions button", "Create a topology…");
    await page.waitForSelector("dialog.connection-group-sheet[open]", { visible: true });
    await rec.hold(1300);
    await rec.caption("name the topology");
    // The sheet pre-fills the topology's suggested name (mfcluster here);
    // select it outright, then type the guide's name over it.
    await page.click(".connection-group-field input", { count: 3 });
    await page.keyboard.type("shop-pipeline", { delay: 70 });
    // The Create sheet groups the connection in use; ticking other saved
    // connections is the Review sheet's flow (the bar's Review… state).
    await page.waitForFunction(() => [...document.querySelectorAll("dialog.connection-group-sheet .sheet-actions button")]
      .some((b) => /Add 1 to shop-pipeline/.test(b.textContent) && !b.disabled));
    await rec.hold(1400);
    await rec.caption("Add to shop-pipeline");
    await clickText(page, "dialog.connection-group-sheet .sheet-actions button", "Add ");
    await page.waitForFunction(() => !document.querySelector("dialog.connection-group-sheet[open]"), { timeout: 10000 });
    await page.waitForFunction(() => /shop-pipeline/.test(
      [...document.querySelectorAll(".connection-group-line, .connection-group-summary, [data-state]")].map((e) => e.textContent).join(" ")));
    await rec.caption("");
    await rec.hold(2600);
  }],
  ["group-open", ["apps/workspace/src/Connections.tsx", "apps/workspace/src/group-connections.css", "apps/workspace/src/GroupServerPicker.tsx"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await rec.restart();
    await rec.hold(1500);
    await rec.caption("open the connection picker");
    await openConnectionPicker(page);
    await page.waitForSelector('.picker-panel .group-connection-row[data-group="mf-ic"]', { visible: true });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("Open topology mf-ic");
    await page.click('button[aria-label="Open topology mf-ic"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-ic · 3 servers"));
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("Server: starts on the primary");
    await h.server();
    await page.waitForSelector('.server-view[data-view="health"] .group-server-picker', { visible: true });
    await page.waitForFunction(() => document.querySelector('.server-view[data-view="health"] .view-server-name')?.textContent.includes("db-2"));
    await rec.caption("");
    await rec.hold(3400);
  }],
  ["group-edit", ["apps/workspace/src/GroupEditorSheet.tsx", "apps/workspace/src/group-connections.css", "apps/workspace/src/Connections.tsx"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await openConnectionPicker(page);
    await page.click('button[aria-label="Open topology mf-ic"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-ic · 3 servers"));
    await rec.restart();
    await rec.hold(700);
    await rec.caption("Edit topology…");
    await openConnectionPicker(page);
    await page.click('.picker-panel button[aria-label="Edit topology mf-ic"]');
    await page.waitForSelector("dialog.group-editor-sheet[open]", { visible: true });
    await page.waitForFunction(() => document.querySelector('dialog.group-editor-sheet input[aria-label="Topology name"]')?.value === "mf-ic");
    await rec.caption("");
    await rec.hold(2500);
    await rec.caption("untick db-3");
    await page.click('dialog.group-editor-sheet .group-editor-item[data-profile-id="p-ic-3"] input[type="checkbox"]');
    await rec.hold(1300);
    await rec.caption("rename the topology");
    await page.click('dialog.group-editor-sheet input[aria-label="Topology name"]', { count: 3 });
    await page.keyboard.type("mf-ic-eu", { delay: 70 });
    await rec.hold(1000);
    await rec.caption("Save topology");
    await page.click("dialog.group-editor-sheet .sheet-buttons button.primary");
    await page.waitForFunction(() => !document.querySelector("dialog.group-editor-sheet"));
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-ic-eu · 2 servers"));
    await rec.caption("");
    await rec.hold(3600);
  }],
  ["import-connections", ["apps/workspace/src/Connections.tsx", "apps/workspace/src/ImportConnections.tsx"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Home: Connections menu");
    await page.click('.connections-header-actions button[aria-label="Connections menu"]');
    await rec.hold(1000);
    await rec.caption("Import from MySQL Workbench or DBeaver…");
    await clickText(page, '[role="menu"] button', "Import from MySQL Workbench or DBeaver…");
    await page.waitForSelector("dialog.connection-import-sheet[open]");
    await page.waitForFunction(() => document.querySelector(".connection-import-preview")?.textContent.includes("Reports MariaDB"));
    await rec.caption("");
    await rec.hold(3400);
    await rec.caption("Import 2 connections");
    await clickText(page, "dialog.connection-import-sheet button", "Import 2 connections");
    await page.waitForFunction(() => document.querySelector("dialog.connection-import-sheet")?.textContent.includes("Imported 2 connections."));
    await rec.caption("");
    await rec.hold(2500);
    await clickText(page, "dialog.connection-import-sheet button", "Done");
    await page.waitForFunction(() => /Reports MariaDB/.test(document.body.textContent) && !document.querySelector("dialog.connection-import-sheet"));
    await rec.hold(2800);
  }],
  // ---- docs/handbook/howto-topology.md ----
  ["replication-skip", ["apps/workspace/src/ReplicationPlace.tsx", "apps/workspace/src/Replication.tsx", "apps/workspace/src/replication.css", "apps/workspace/src/opsApi.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Replication");
    await openPlace(h, "replication");
    await useDev(h, rec);
    await rec.caption("Refresh");
    await refreshForConnection(h, "replication");
    await rec.caption("");
    const view = '.server-view[data-view="replication"]';
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="replication"]')]
      .some((v) => v.offsetParent && v.querySelector(".summary-line")), { timeout: 15000 });
    await rec.hold(1300);
    await rec.caption("Recovery");
    await clickText(page, '[aria-label="Replication sub-tabs"] button', "Recovery");
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="replication"]')]
      .some((v) => v.offsetParent && v.querySelector('[data-row-key="channel:"]')));
    await rec.hold(700);
    await rec.caption("select the stopped channel");
    await h.select(`${view} [data-row-key="channel:"]`);
    await page.waitForFunction(() => /1062/.test(document.querySelector(".view-inspector")?.textContent || ""));
    await rec.hold(1800);
    await rec.caption("Skip this transaction…");
    await clickText(page, ".view-inspector button", "Skip this transaction");
    await page.waitForSelector("dialog.ops-confirm[open]");
    await page.waitForFunction(() => /GTID|sql_slave_skip/i.test(document.querySelector("dialog.ops-confirm")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3000);
    // The statements to send sit below the facts and warnings: show them.
    await page.evaluate(() => [...document.querySelectorAll("dialog.ops-confirm[open] .ops-commands")]
      .find((e) => /GTID_NEXT|_skip_counter/i.test(e.textContent))?.scrollIntoView({ block: "center" }));
    await rec.caption("the statements to send");
    await rec.hold(3000);
    await rec.caption("Skip transaction");
    await page.click("dialog.ops-confirm .sheet-actions button:last-of-type");
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="replication"] .ops-result')]
      .some((e) => e.dataset.status === "skipped" && e.offsetParent !== null), { timeout: 10000 });
    await rec.caption("");
    await rec.hold(2400);
  }],
  ["cluster-primary", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Cluster");
    await openPlace(h, "cluster");
    await useDev(h, rec);
    await rec.caption("Refresh");
    await refreshForConnection(h, "cluster");
    await rec.caption("");
    const view = '.server-view[data-view="cluster"]';
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="cluster"]')]
      .some((v) => v.offsetParent && v.querySelector(".cluster-topology")), { timeout: 15000 });
    await rec.hold(1400);
    await rec.caption("Members");
    await clickText(page, `${view} .segmented[aria-label="Cluster sections"] button`, "Members");
    await page.waitForSelector(`${view} tbody tr[data-row-key^="member:"]`, { visible: true });
    await rec.hold(700);
    await rec.caption("select a secondary");
    await h.select(`${view} tr[data-row-key="${clusterPlan.member_key}"]`);
    await rec.hold(1000);
    await rec.caption("Make primary…");
    await clickText(page, ".view-inspector .review-actions button", "Make primary…");
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /group_replication_set_as_primary/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("confirm");
    await page.click("dialog.action-review[open] .sheet-actions button:last-child");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 10000 });
    await rec.hold(2200);
    await clickText(page, "dialog.action-review[open] .sheet-actions button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    await rec.caption("");
    await rec.hold(1600);
  }],
  ["cluster-reasons", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await chooseConnection(page, "p-ic-1");
    await openPlace(h, "cluster");
    const view = '.server-view[data-view="cluster"]';
    await page.waitForSelector(`${view} .cluster-actions .review-actions > button`, { visible: true });
    await page.evaluate((sel) => document.querySelector(sel)?.scrollIntoView({ block: "center" }), `${view} .cluster-actions`);
    await rec.restart();
    await rec.hold(1000);
    await rec.caption("Changes · the whole cluster");
    await rec.hold(3000);
    await rec.caption("a disabled action: click for the reason and the fix");
    await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
      .find((b) => b.getAttribute("aria-disabled") === "true")?.click(), view);
    await page.waitForSelector(`${view} .cluster-actions .cluster-action-why:popover-open`, { visible: true });
    await rec.hold(2800);
    await rec.caption("a member page");
    await h.select(`${view} .cluster-card[data-row-key="${clusterHealthy.members[1].key}"]`);
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .some((b) => b.textContent.trim() === "Stop Group Replication…"));
    await page.evaluate(() => document.querySelector(".view-inspector .review-actions")?.scrollIntoView({ block: "center" }));
    await rec.caption("");
    await rec.hold(3200);
  }],
  ["cluster-grant", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    // The clipboard permission a desktop browser grants on a click, so Copy
    // shows "Copied." instead of the fallback (misestimates.mjs does the same).
    await page.browserContext().overridePermissions(new URL(page.url()).origin,
      ["clipboard-read", "clipboard-write", "clipboard-sanitized-write"]);
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await chooseConnection(page, "p-ic-1");
    await openPlace(h, "cluster");
    const view = '.server-view[data-view="cluster"]';
    // The GRANT lives in the disabled action's message: click the action first.
    await page.waitForSelector(`${view} .cluster-actions .review-actions > button`, { visible: true });
    await page.evaluate((sel) => [...document.querySelectorAll(`${sel} .cluster-actions .review-actions > button`)]
      .find((b) => b.textContent.trim() === "Switch to single-primary…")?.click(), view);
    await page.waitForSelector(`${view} .cluster-actions .cluster-action-why:popover-open .ops-pre`, { visible: true });
    await page.evaluate((sel) => document.querySelector(sel)?.scrollIntoView({ block: "center" }), `${view} .cluster-actions`);
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("the GRANT for the missing privilege");
    await rec.hold(3600);
    await rec.caption("Copy");
    await page.click(`${view} .cluster-action-why:popover-open button[aria-label="Copy: Grant for Switch to single-primary"]`);
    await page.waitForSelector(`${view} .cluster-action-why:popover-open .ops-commands [role="status"]`, { visible: true });
    await rec.caption("");
    await rec.hold(4600);
  }],
  ["proxysql-offline", ["apps/workspace/src/ProxySqlPlace.tsx", "apps/workspace/src/proxysql.css", "apps/workspace/src/proxysqlApi.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("ProxySQL");
    await openPlace(h, "proxysql");
    await useDev(h, rec);
    await rec.caption("Refresh");
    await refreshForConnection(h, "proxysql");
    await rec.caption("");
    const view = '.server-view[data-view="proxysql"]';
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="proxysql"]')]
      .some((v) => v.offsetParent && v.querySelector(".summary-line")), { timeout: 15000 });
    await rec.hold(1200);
    await rec.caption("Servers");
    await clickText(page, `${view} .segmented button`, "Servers");
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(800);
    await rec.caption("select the backend");
    await h.select(`${view} tbody tr[data-row-key="rt|32|mf-ic-2|3306"]`);
    await rec.hold(1000);
    await rec.caption("Set OFFLINE_SOFT…");
    await clickText(page, ".view-inspector .review-actions button", "Set OFFLINE_SOFT…");
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /OFFLINE_SOFT/.test(document.querySelector("dialog.action-review .ops-pre")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("confirm");
    await page.click("dialog.action-review[open] .sheet-actions button:last-child");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 10000 });
    await rec.hold(2300);
    await clickText(page, "dialog.action-review[open] .sheet-actions button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    await rec.caption("");
    await rec.hold(1600);
  }],
  ["readyset-cache", ["apps/workspace/src/ReadysetPlace.tsx", "apps/workspace/src/readyset.css", "apps/workspace/src/readysetApi.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Readyset");
    await openPlace(h, "readyset");
    await useDev(h, rec);
    await rec.caption("Refresh");
    await refreshForConnection(h, "readyset");
    await rec.caption("");
    const view = '.server-view[data-view="readyset"]';
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="readyset"]')]
      .some((v) => v.offsetParent && v.querySelector(".summary-line")), { timeout: 15000 });
    await rec.hold(1200);
    await rec.caption("Proxied");
    await clickText(page, `${view} .segmented button`, "Proxied");
    await page.waitForSelector(`${view} tbody tr[data-row-key]`, { visible: true });
    await rec.hold(800);
    await rec.caption("select the query");
    await h.select(`${view} tbody tr[data-row-key="pq:q_3333cccc"]`);
    await rec.hold(900);
    await rec.caption("Create cache…");
    await clickText(page, ".view-inspector button", "Create cache…");
    await page.waitForSelector("dialog.readyset-create-dialog[open]", { visible: true });
    // The pre-filled query id runs the support check (EXPLAIN) on its own.
    await page.waitForFunction(() => /Shallow: Supported/.test(document.querySelector("dialog.readyset-create-dialog")?.textContent || ""), { timeout: 10000 });
    await rec.caption("Check support (EXPLAIN)");
    await rec.hold(3000);
    await rec.caption("Review CREATE CACHE…");
    await page.click('dialog.readyset-create-dialog .sheet-actions button:last-child');
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /CREATE SHALLOW CACHE/.test(document.querySelector("dialog.action-review .ops-pre")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("Create shallow cache");
    await page.click("dialog.action-review[open] .sheet-actions button:last-child");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 10000 });
    await rec.hold(2200);
    await clickText(page, "dialog.action-review[open] .sheet-actions button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    await rec.caption("");
    await rec.hold(1600);
  }],
);
// ============================================================================
// END server / connections / topology how-to recordings
// ============================================================================

// Guide slots: each lane adds its fixtures, GUIDE_MOCKS.set(...) calls and one
// GUIDES.push(...) only between its own start and end markers.

// ==== slot G1 start: topology: groups and the Topology map ====
// G1 fixtures: the mf-ic group over groupMocks()'s db-1..3 (db-2 the primary)
// with one reported peer, shaped as topology-place.mjs shapes
// topology-group-1.0 (one report per tab section).
const g1Member = (over) => ({
  profile_id: "", profile_name: "", host: "", port: 3306,
  safety: { type: "development", read_only: false },
  outcome: "read", message: "Read from this member.", elapsed_s: 0.1,
  engine: "mysql", product: "MySQL", version: "8.4.11", version_comment: "MySQL Community Server - GPL",
  server_uuid: null, server_id: null, hostname: null,
  read_only: false, read_only_value: "OFF", super_read_only: false,
  role: "standalone", state: "reachable", lag: null, behind: null, behind_reason: null, channels: [],
  ...over,
});
const G1_CLUSTER = "gr:cccccccc-cccc-cccc-cccc-cccccccccccc";
function g1TopologyMocks() {
  const lag = (value) => ({ kind: "gr_applier_queue", value, message: "Transactions waiting in this member's applier queue." });
  const behind = { kind: "mysql_gtid_transactions", value: 1204, message: "Transactions in the primary or source sample absent from this member sample." };
  const members = [
    g1Member({ profile_id: "p-ic-2", profile_name: "db-2", host: "10.0.0.12", version: "8.4.11",
      safety: { type: "production", read_only: false },
      role: "primary", state: "ONLINE", server_uuid: "22222222-2222-2222-2222-222222222222", lag: lag(0), behind: { ...behind, value: 0 } }),
    g1Member({ profile_id: "p-ic-1", profile_name: "db-1", host: "10.0.0.11", version: "8.4.11",
      role: "secondary", state: "ONLINE", server_uuid: "11111111-1111-1111-1111-111111111111",
      read_only: true, read_only_value: "ON", super_read_only: true, lag: lag(3), behind }),
    g1Member({ profile_id: "p-ic-3", profile_name: "db-3", host: "10.0.0.13", version: "8.4.11",
      role: "secondary", state: "ONLINE", server_uuid: "33333333-3333-3333-3333-333333333333",
      read_only: true, read_only_value: "ON", super_read_only: true, lag: lag(1), behind }),
  ];
  const summary = { read: 3, failed: 0, not_reached: 0, versions: ["8.4.11"], text: "3 read." };
  const compared = ["p-ic-2", "p-ic-1", "p-ic-3"];
  const report = (section, extra = {}) => ({
    schema_version: "topology-group-1.0", section, group_name: "mf-ic",
    taken_at: "2026-10-14T16:26:00Z", elapsed_s: 0.4,
    effective_safety: { type: "production", read_only: false },
    active_member_profile_id: "p-ic-2", primary_profile_id: "p-ic-2",
    members, summary, ...extra,
  });
  const mapNode = (m, cluster) => ({
    id: m.profile_id, kind: "member", profile_id: m.profile_id, label: m.profile_name,
    host: m.host, port: m.port, engine: m.engine, product: m.product, version: m.version,
    role: m.role, state: m.state, outcome: m.outcome, server_uuid: m.server_uuid, cluster_id: cluster,
  });
  const reports = {
    map: report("map", { map: {
      nodes: [
        mapNode(members[0], G1_CLUSTER), mapNode(members[1], G1_CLUSTER), mapNode(members[2], G1_CLUSTER),
        { id: "peer:10.0.0.77:3306", kind: "peer", profile_id: null, label: "10.0.0.77:3306",
          host: "10.0.0.77", port: 3306, server_uuid: null, seen_by: ["p-ic-1"], reason: "Not in this topology" },
      ],
      edges: [
        { from: "p-ic-2", to: "p-ic-1", kind: "replication", evidence: "server_uuid", verified: true, state: "running", label: "Replication" },
        { from: "p-ic-2", to: "p-ic-3", kind: "replication", evidence: "server_uuid", verified: true, state: "running", label: "Replication" },
        { from: "p-ic-2", to: "peer:10.0.0.77:3306", kind: "replication", evidence: "endpoint", verified: false, state: null, label: "Replication" },
      ],
      clusters: [{ id: G1_CLUSTER, kind: "group_replication", name: "cccccccc-cccc-cccc-cccc-cccccccccccc",
        members: compared, seen_from: compared }],
      notes: [],
    } }),
    members: report("members"),
    parameters: report("parameters", { parameters: {
      rows: [
        { name: "group_replication_group_name", status: "missing", values: { "p-ic-2": "cccccccc-cccc-cccc-cccc-cccccccccccc" }, apply_type: null, dynamic: false },
        { name: "max_connections", status: "different", values: { "p-ic-2": 500, "p-ic-1": 200, "p-ic-3": 200 }, apply_type: null, dynamic: true },
        { name: "innodb_buffer_pool_size", status: "same", values: { "p-ic-2": 134217728, "p-ic-1": 134217728, "p-ic-3": 134217728 }, apply_type: null, dynamic: false },
        { name: "server_id", status: "per_server", values: { "p-ic-2": 12, "p-ic-1": 11, "p-ic-3": 13 }, apply_type: null, dynamic: false, reason: "Server identity: each member keeps its own value." },
      ],
      compared, not_compared: [],
    } }),
    accounts: report("accounts", { accounts: {
      rows: [
        { account: "'app'@'%'", status: "different", present_on: compared, differences: [
          { profile_id: "p-ic-1", kind: "privileges", detail: "Grants differ: UPDATE on shop.* is missing." }] },
        { account: "'root'@'localhost'", status: "same", present_on: compared, differences: [] },
      ],
      compared, not_compared: [],
    } }),
    plugins: report("plugins", { plugins: {
      rows: [
        { name: "audit_log", kind: "plugin", status: "missing", values: { "p-ic-2": { status: "ACTIVE", version: "1.1" }, "p-ic-1": null, "p-ic-3": { status: "ACTIVE", version: "1.1" } } },
        { name: "group_replication", kind: "plugin", status: "different", values: { "p-ic-2": { status: "ACTIVE", version: "1.1.1" }, "p-ic-1": { status: "ACTIVE", version: "1.1.0" }, "p-ic-3": { status: "ACTIVE", version: "1.1.0" } } },
        { name: "clone", kind: "plugin", status: "same", values: { "p-ic-2": { status: "ACTIVE", version: "1.0" }, "p-ic-1": { status: "ACTIVE", version: "1.0" }, "p-ic-3": { status: "ACTIVE", version: "1.0" } } },
      ],
      compared, not_compared: [],
      notes: [{ profile_id: "p-ic-2", message: "mysql.component lists components installed with INSTALL COMPONENT; components loaded from a manifest file are not listed." }],
    } }),
  };
  const base = groupMocks();
  return {
    ...base,
    // The status bar names the connected server: agree with the members.
    "/api/connect": (body) => {
      const reply = base["/api/connect"](body);
      return reply.status === 200 ? { ...reply, body: { ...reply.body, version: "8.4.11" } } : reply;
    },
    "/api/live/topology": (body) => ok(reports[body.section] || reports.map),
  };
}
GUIDE_MOCKS.set("topology-read-group", g1TopologyMocks);
GUIDE_MOCKS.set("topology-open-server", g1TopologyMocks);

// Create a connection group from Home (topology-new-group): the same small lab
// as groupMocks(), but no group exists yet; db-1..3 become mf-ic.
function g1NewGroupMocks() {
  const profiles = [
    { ...groupBase, id: "p-g1-1", name: "db-1", host: "10.0.0.11", type: "development", group: "" },
    { ...groupBase, id: "p-g1-2", name: "db-2", host: "10.0.0.12", type: "production", group: "" },
    { ...groupBase, id: "p-g1-3", name: "db-3", host: "10.0.0.13", type: "development", group: "" },
    { ...groupBase, id: "p-g1-solo", name: "solo-db", host: "10.0.0.99", type: "development", group: "" },
    { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
    { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
  ];
  const groupList = () => {
    const byName = new Map();
    for (const p of profiles) {
      const g = (p.group || "").trim();
      if (!g) continue;
      if (!byName.has(g)) byName.set(g, []);
      byName.get(g).push(p);
    }
    return [...byName.entries()]
      .sort(([a], [b]) => a.toLowerCase().localeCompare(b.toLowerCase()) || a.localeCompare(b))
      .map(([name, members]) => ({ name, profile_ids: members.map((m) => m.id), count: members.length,
        type: members.some((m) => m.type !== "development") ? "production" : "development",
        read_only: members.every((m) => m.read_only === true) }));
  };
  return {
    "/api/profiles/list": () => ok({ items: profiles,
      secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } }),
    "/api/profiles/groups/save": (body) => {
      const name = (body.name || "").trim();
      const previous = (body.previous_name || "").trim() || name;
      const ids = new Set(body.profile_ids || []);
      if (!name || !ids.size) return { status: 400, body: { error: "Enter a topology name." } };
      for (const p of profiles) {
        if (ids.has(p.id)) p.group = name;
        else if ((p.group || "") === previous) p.group = "";
      }
      return ok({ group: name, name, profile_ids: [...ids], updated: [...ids], groups: groupList(), profiles });
    },
  };
}
GUIDE_MOCKS.set("topology-new-group", g1NewGroupMocks);

/** Home, with its saved connections listed. */
async function g1Home(h) {
  const { page } = h;
  if (!(await page.$('.main-nav button[data-place="home"].active')))
    await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('.server-view[data-view="connections"] tbody tr[data-row-key]', { visible: true });
}
/** Open mf-ic's group card on Home and wait for the Topology map. */
async function g1OpenGroup(h) {
  const { page } = h;
  await g1Home(h);
  await page.waitForSelector('button[aria-label="Open topology mf-ic"]', { visible: true });
  await page.click('button[aria-label="Open topology mf-ic"]');
  await page.waitForSelector('.topology-place .topology-map-node[data-node="p-ic-1"]', { visible: true });
}

GUIDES.push(
  ["topology-new-group", ["apps/workspace/src/Connections.tsx", "apps/workspace/src/GroupEditorSheet.tsx", "apps/workspace/src/group-connections.css"], async (h, rec) => {
    const { page } = h;
    await g1Home(h);
    await rec.restart();
    await rec.hold(3000);
    await rec.caption("New topology…");
    await clickText(page, '.group-connections-section[aria-label="Topologies"] .connections-area-head button', "New topology…");
    await page.waitForSelector("dialog.group-editor-sheet[open]", { visible: true });
    await rec.hold(1600);
    await rec.caption("Topology name: mf-ic");
    await page.click('dialog.group-editor-sheet input[aria-label="Topology name"]');
    await page.keyboard.type("mf-ic", { delay: 90 });
    await rec.hold(1200);
    await rec.caption("tick db-1, db-2 and db-3");
    for (const id of ["p-g1-1", "p-g1-2", "p-g1-3"]) {
      await page.click(`dialog.group-editor-sheet .group-editor-item[data-profile-id="${id}"] input[type="checkbox"]`);
      await pause(600);
    }
    await rec.hold(1800);
    await rec.caption("Create topology");
    await page.click("dialog.group-editor-sheet .sheet-buttons button.primary");
    await page.waitForFunction(() => !document.querySelector("dialog.group-editor-sheet"));
    await page.waitForSelector('.group-connection-row[data-group="mf-ic"]', { visible: true });
    await rec.caption("");
    await rec.hold(4800);
  }],
  ["topology-read-group", ["apps/workspace/src/TopologyPlace.tsx", "apps/workspace/src/TopologyMap.tsx", "apps/workspace/src/GroupDriftTable.tsx", "apps/workspace/src/topologyApi.ts", "apps/workspace/src/topology-place.css"], async (h, rec) => {
    const { page } = h;
    await g1OpenGroup(h);
    await rec.restart();
    await rec.caption("Map: the whole topology");
    await rec.hold(3200);
    await rec.caption("Parameters");
    await clickText(page, ".topology-place .segmented button", "Parameters");
    await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
    await rec.hold(1200);
    await rec.caption("select max_connections");
    await h.select('.topology-place tr[data-row-key="max_connections"]');
    await rec.hold(2600);
    // The row's detail covers the list (and the tabs): Escape goes back first.
    await rec.caption("Esc");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
      .some((e) => e.getClientRects().length > 0));
    await rec.caption("Accounts");
    await clickText(page, ".topology-place .segmented button", "Accounts");
    await page.waitForSelector(".topology-place tr[data-row-key=\"'app'@'%'\"]", { visible: true });
    await rec.hold(1000);
    await rec.caption("select 'app'@'%'");
    await h.select(".topology-place tr[data-row-key=\"'app'@'%'\"]");
    await rec.hold(2600);
    await rec.caption("Esc");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
      .some((e) => e.getClientRects().length > 0));
    await rec.caption("Plugins");
    await clickText(page, ".topology-place .segmented button", "Plugins");
    await page.waitForSelector('.topology-place tr[data-row-key="plugin:group_replication"]', { visible: true });
    await rec.hold(2200);
    await rec.caption("Refresh");
    await h.refresh();
    await page.waitForSelector('.topology-place tr[data-row-key="plugin:group_replication"]', { visible: true });
    await rec.caption("");
    await rec.hold(1500);
  }],
  ["topology-open-server", ["apps/workspace/src/TopologyPlace.tsx", "apps/workspace/src/TopologyMap.tsx", "apps/workspace/src/topologyApi.ts", "apps/workspace/src/topology-place.css"], async (h, rec) => {
    const { page } = h;
    await g1OpenGroup(h);
    await rec.restart();
    await rec.caption("Topology > Map");
    await rec.hold(3800);
    await rec.caption("click the db-1 card");
    await page.click('.topology-map-node[data-node="p-ic-1"]');
    await page.waitForSelector('.main-nav button[data-place="topology"].active');
    await page.waitForFunction(() => document.querySelector(".nav-member-note")?.textContent.trim() === "Using db-1 from topology mf-ic.");
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view="cluster"]')]
      .some((v) => v.offsetParent && v.querySelector(".cluster-topology")), { timeout: 15000 });
    await rec.caption("Using db-1 from topology mf-ic.");
    await rec.hold(6200);
    await rec.caption("Back to Topology");
    await page.click('button.nav-back-chip[aria-label^="Back to Topology"]');
    await page.waitForSelector('.main-nav button[data-place="topology"].active');
    await page.waitForSelector('.topology-map-node[data-node="p-ic-1"].is-selected');
    await rec.caption("");
    await rec.hold(4000);
  }],
);
// ==== slot G1 end ====

// ==== slot G2 start: topology: change on every member, cluster action on another member ====
// Both guides open the shared groupMocks() connection group mf-ic from the
// picker (db-1, db-2 the primary, db-3 at 10.0.0.11-13; db-2 is Production,
// so the group asks for the typed name). topology-change-every-member mirrors
// topology-place.mjs's Parameters drift and rolling change endpoints;
// cluster-action-other-member mirrors group-connections.mjs's routed member
// actions over the healthy InnoDB Cluster fixture, read as Group Replication.
const g2Profiles = [
  { id: "p-ic-1", name: "db-1", host: "10.0.0.11", type: "development", role: "secondary" },
  { id: "p-ic-2", name: "db-2", host: "10.0.0.12", type: "production", role: "primary" },
  { id: "p-ic-3", name: "db-3", host: "10.0.0.13", type: "development", role: "secondary" },
];
const g2Uuid = {
  "p-ic-1": "1062e681-cc92-11f1-83dd-b6daec340a27",
  "p-ic-2": "10a527c5-cc92-11f1-956e-2a01c1402350",
  "p-ic-3": "10db71e2-cc92-11f1-aaa1-eec8cb922a3b",
};
const g2Compared = g2Profiles.map((p) => p.id);
// groupMocks()'s connect reply predates the lab (8.4.3); the status bar names
// the connected server, so answer with the members' 8.4.11.
const g2GroupMocks = () => {
  const base = groupMocks();
  const connect = base["/api/connect"];
  return { ...base, "/api/connect": (body) => {
    const reply = connect(body);
    return reply.status === 200 ? { ...reply, body: { ...reply.body, version: "8.4.11" } } : reply;
  } };
};
const g2Members = g2Profiles.map((p) => ({
  profile_id: p.id, profile_name: p.name, host: p.host, port: 3306,
  safety: { type: p.type, read_only: false },
  outcome: "read", message: "Read from this member.", elapsed_s: 0.1,
  engine: "mysql", product: "MySQL", version: "8.4.11", version_comment: "MySQL Community Server - GPL",
  server_uuid: g2Uuid[p.id], server_id: null, hostname: p.host,
  read_only: p.role !== "primary", read_only_value: p.role === "primary" ? "OFF" : "ON",
  super_read_only: p.role !== "primary",
  role: p.role, state: "ONLINE",
  lag: null, behind: null, behind_reason: null, channels: [], duplicate_of: null,
}));
// The Topology place's one read per tab (topology-group-1.0). max_connections
// differs (500, 500, 200), so the sheet pre-fills 500.
const g2Topology = (section) => {
  const base = {
    schema_version: "topology-group-1.0", section, group_name: "mf-ic",
    taken_at: CLOCK, elapsed_s: 0.4,
    effective_safety: { type: "production", read_only: false },
    active_member_profile_id: "p-ic-2", primary_profile_id: "p-ic-2",
    members: g2Members,
    summary: { read: 3, failed: 0, not_reached: 0, versions: ["8.4.11"], text: "3 read." },
  };
  if (section === "parameters") return { ...base, parameters: {
    rows: [
      { name: "max_connections", status: "different", values: { "p-ic-1": 500, "p-ic-2": 500, "p-ic-3": 200 }, apply_type: null, dynamic: true },
      { name: "innodb_buffer_pool_size", status: "same", values: { "p-ic-1": 134217728, "p-ic-2": 134217728, "p-ic-3": 134217728 }, apply_type: null, dynamic: false },
      { name: "server_id", status: "per_server", values: { "p-ic-1": 11, "p-ic-2": 12, "p-ic-3": 13 }, apply_type: null, dynamic: false, reason: "Server identity: each member keeps its own value." },
    ],
    compared: g2Compared, not_compared: [] } };
  if (section === "accounts") return { ...base, accounts: { rows: [], compared: g2Compared, not_compared: [] } };
  if (section === "plugins") return { ...base, plugins: { rows: [], compared: g2Compared, not_compared: [] } };
  if (section === "map") return { ...base, map: {
    nodes: g2Profiles.map((p) => ({ id: p.id, kind: "member", profile_id: p.id, label: p.name, host: p.host, port: 3306,
      engine: "mysql", product: "MySQL", version: "8.4.11", role: p.role, state: "ONLINE", outcome: "read",
      server_uuid: g2Uuid[p.id], cluster_id: "gr:cccccccc-cccc-cccc-cccc-cccccccccccc", duplicate_of: null })),
    edges: [],
    clusters: [{ id: "gr:cccccccc-cccc-cccc-cccc-cccccccccccc", kind: "group_replication",
      name: "cccccccc-cccc-cccc-cccc-cccccccccccc", members: g2Compared, seen_from: g2Compared }],
    notes: [] } };
  return base; // members
};
// The rolling plan (topology-change-plan-1.0): secondaries first, then the
// primary, every member planned with its exact statement.
const g2PlanMember = (id, before) => {
  const p = g2Profiles.find((profile) => profile.id === id);
  return {
    profile_id: p.id, profile_name: p.name, host: p.host, port: 3306, identity: null,
    status: "planned", statement: "SET PERSIST max_connections = 400;",
    before: { global: before, persisted: null }, after: { global: "400", persisted: "400" },
    effect: { global: `${before} to 400` }, caveats: [], privileges: null,
    config_line: "max_connections = 400", reason: null,
  };
};
const g2PlanOrder = [g2PlanMember("p-ic-1", "500"), g2PlanMember("p-ic-3", "200"), g2PlanMember("p-ic-2", "500")];
GUIDE_MOCKS.set("topology-change-every-member", () => {
  let progressTick = 0;
  return {
    ...g2GroupMocks(),
    "/api/live/topology": (body) => ok(g2Topology(body.section)),
    "/api/live/topology/variable/plan": (body) => ok({
      schema_version: "topology-change-plan-1.0", plan_id: "g2-plan-1", change_set_id: "g2-cs-1",
      group_name: "mf-ic", name: body.name, value: body.value, mode: body.mode,
      order_rule: "Group Replication and InnoDB Cluster secondaries first, then the primary; ties use saved name order.",
      effective_safety: { type: "production", read_only: false },
      confirmation: { required: true, typed_name: "mf-ic" },
      members: g2PlanOrder.filter((m) => body.member_ids.includes(m.profile_id)),
      expect: { group_name: "mf-ic", group_generation: "g1", active_member_profile_id: "p-ic-2",
        active_endpoint: { host: "10.0.0.12", port: 3306, user: "dba", ssl_mode: "PREFERRED", ssl_ca: "", ssh_host: "", ssh_user: "", ssh_port: 22 },
        effective_safety: { type: "production", read_only: false }, members: [] },
    }),
    // A slow apply, so the sheet shows the per-member progress before the
    // per-server outcome (the polls name the member being changed in order).
    "/api/live/topology/variable/apply": () => ({ ...ok({
      schema_version: "topology-change-1.0", plan_id: "g2-plan-1", change_set_id: "g2-cs-1",
      group_name: "mf-ic", name: "max_connections", value: "400", mode: "persist",
      status: "applied", message: "The reviewed value was applied on every member.",
      members: g2PlanOrder.map((m, i) => ({ ...m, status: "applied", message: "The reviewed value was applied.", audit_id: `g2-a-${i + 1}` })),
      audit_ids: ["g2-a-1", "g2-a-2", "g2-a-3"],
    }), delay: 3200 }),
    "/api/live/action/progress": () => {
      const m = g2PlanOrder[Math.min(progressTick++, g2PlanOrder.length - 1)];
      return ok({ phase: "sending", states: ["sent", "waiting"], status: null,
        profile_id: m.profile_id, profile_name: m.profile_name, message: `${m.profile_name}: sending.` });
    },
  };
});
// The cluster read on the Group connection: every member routed to its own
// saved connection, so each member's Stop Group Replication… is enabled.
const g2Db1Key = clusterHealthy.members[0].key;
const g2StopTemplate = clusterHealthy.members[0].actions.find((a) => a.id === "stop_member");
const g2StartTemplate = clusterHealthy.members[0].actions.find((a) => a.id === "start_member");
function g2Cluster(connection) {
  const report = structuredClone(clusterHealthy);
  report.kind = "group_replication";
  report.metadata = null;
  report.routers = [];
  report.actions = [];
  report.findings = [];
  report.connection_group = null;
  report.captured_at = CLOCK;
  report.members.forEach((m, i) => {
    const p = g2Profiles[i];
    m.name = p.name;
    m.label = p.name;
    m.host = p.host;
    m.port = 3306;
    m.address = `${p.host}:3306`;
    m.endpoint = m.address;
    m.local = p.id === connection.profile_id;
    m.role = p.role.toUpperCase();
    m.state = "ONLINE";
    const target = { self: m.local, member_name: p.name, profile_id: p.id };
    m.actions = [
      { ...structuredClone(g2StopTemplate), member_key: m.key, member_name: p.name, member_uuid: m.uuid,
        enabled: true, why_not: null, fix: null, target },
      { ...structuredClone(g2StartTemplate), member_key: m.key, member_name: p.name, member_uuid: m.uuid,
        enabled: false, why_not: "This member is not OFFLINE.",
        fix: "Stop Group Replication on this member before starting it again.", target },
    ];
  });
  const local = report.members.find((m) => m.local);
  report.local = local.key;
  report.server = { hostname: local.host, port: 3306, report_host: local.host, server_uuid: local.uuid };
  return report;
}
GUIDE_MOCKS.set("cluster-action-other-member", () => ({
  ...g2GroupMocks(),
  "/api/live/cluster": (body) => ok(g2Cluster(body.connection)),
  "/api/live/cluster/plan": (body) => {
    const report = g2Cluster(body.connection);
    const member = report.members.find((m) => m.key === body.member_key);
    const p = g2Profiles.find((profile) => profile.id === (body.target_profile_id || body.connection.profile_id));
    const target = `${p.name} (${p.host}:3306)`;
    return ok({
      schema_version: "cluster-action-1.1", action: "stop_member", member_key: member.key,
      eyebrow: "STOP GROUP_REPLICATION", title: `Stop Group Replication on ${target}?`,
      confirm_label: "Stop Group Replication",
      description: "This member leaves the group and becomes read-only (super_read_only ON).",
      target_text: target, server_name: target,
      statements: ["/*myflames:cluster_op*/ STOP GROUP_REPLICATION;"],
      facts: [["Runs on", target], ["Server UUID", member.uuid], ["Listed in the cluster as", member.name]],
      warnings: [], typed_guard: null,
      undo: "START GROUP_REPLICATION;", next: null,
      expect: { kind: report.kind, member: { key: member.key, uuid: member.uuid } },
      policy: { action: "confirm", tone: "danger", title: "Review cluster change", text: "Confirm the reviewed change." },
      review_token: "g2-stop-1",
    });
  },
  "/api/live/cluster/action": { ...ok({
    schema_version: "cluster-action-1.1", action: "stop_member", status: "done", message: "Group Replication stopped.",
    statements: ["/*myflames:cluster_op*/ STOP GROUP_REPLICATION;"], sent: ["/*myflames:cluster_op*/ STOP GROUP_REPLICATION;"],
    not_sent: [], error: null, after: null, undo: "START GROUP_REPLICATION;", next: null,
    audit_id: "g2-audit-stop", states: ["done"],
  }), delay: 700 },
}));
/** Open the mf-ic Group connection from the picker on the Query place. */
async function g2OpenGroup(h) {
  const { page } = h;
  await page.click('.main-nav button[data-place="query"]');
  await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
  await openConnectionPicker(page);
  await page.click('button[aria-label="Open topology mf-ic"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology mf-ic · 3 servers"));
}
GUIDES.push(
  ["topology-change-every-member", ["apps/workspace/src/TopologyPlace.tsx", "apps/workspace/src/RollingChangeSheet.tsx", "apps/workspace/src/topology-place.css", "apps/workspace/src/topologyApi.ts"], async (h, rec) => {
    const { page } = h;
    await g2OpenGroup(h);
    await page.click('.main-nav button[data-place="topology"]');
    await page.waitForSelector(".topology-place .topology-map-node", { visible: true });
    await rec.restart();
    await rec.hold(1400);
    await rec.caption("Parameters");
    await clickText(page, ".topology-place .segmented button", "Parameters");
    await page.waitForSelector('.topology-place tr[data-row-key="max_connections"]', { visible: true });
    await rec.caption("");
    await rec.hold(1200);
    await rec.caption("select max_connections");
    await h.select('.topology-place tr[data-row-key="max_connections"]');
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector button")]
      .some((b) => b.textContent.trim() === "Change on every member…"));
    await rec.hold(900);
    await rec.caption("Change on every member…");
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector button")]
      .find((b) => b.textContent.trim() === "Change on every member…").click());
    await page.waitForSelector("dialog.rolling-change-sheet[open]", { visible: true });
    await rec.caption("");
    await rec.hold(1600);
    await rec.caption("New value: 400");
    await page.click("dialog.rolling-change-sheet .rolling-field input", { count: 3 });
    await page.keyboard.type("400", { delay: 90 });
    await rec.hold(900);
    await rec.caption("Now and after restart (SET PERSIST)");
    await clickText(page, "dialog.rolling-change-sheet .rolling-modes label", "Now and after restart");
    await rec.hold(1000);
    await rec.caption("Review");
    await clickText(page, "dialog.rolling-change-sheet .sheet-buttons button", "Review");
    await page.waitForSelector("dialog.rolling-change-sheet .rolling-review-list li", { visible: true });
    await rec.caption("");
    await rec.hold(3200);
    await rec.caption("type: mf-ic");
    await page.type("dialog.rolling-change-sheet .rolling-typed input", "mf-ic", { delay: 90 });
    await rec.hold(900);
    await rec.caption("Apply");
    await page.evaluate(() => [...document.querySelectorAll("dialog.rolling-change-sheet .sheet-buttons button")]
      .find((b) => b.textContent.trim() === "Apply" && !b.disabled).click());
    await page.waitForFunction(() => document.querySelector("dialog.rolling-change-sheet")?.textContent.includes("sending."), { timeout: 10000 });
    await rec.caption("");
    await rec.hold(2400);
    await page.waitForSelector("dialog.rolling-change-sheet .rolling-result", { visible: true, timeout: 15000 });
    assert.equal(await page.$$eval("dialog.rolling-change-sheet .rolling-result-list li[data-status=\"applied\"]", (els) => els.length), 3,
      "the outcome lists every member applied");
    await rec.hold(3000);
    await rec.caption("Close");
    await clickText(page, "dialog.rolling-change-sheet .sheet-buttons button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.rolling-change-sheet"));
    await rec.caption("");
    await rec.hold(1500);
  }],
  ["cluster-action-other-member", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    await g2OpenGroup(h);
    await openPlace(h, "cluster");
    const view = '.server-view[data-view="cluster"]';
    await page.waitForSelector(`${view} .cluster-card`, { visible: true });
    await page.waitForFunction((sel) => document.querySelector(`${sel} .cluster-identity`)?.textContent
      .includes("Each member's actions run through its own saved connection in mf-ic."), {}, view);
    await rec.restart();
    await rec.caption("connected to db-2; actions route per member");
    await rec.hold(3200);
    await rec.caption("select db-1");
    await h.select(`${view} .cluster-card[data-row-key="${g2Db1Key}"]`);
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .some((b) => b.textContent.trim() === "Stop Group Replication…"));
    await rec.caption("");
    await rec.hold(1800);
    await rec.caption("Stop Group Replication…");
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .find((b) => b.textContent.trim() === "Stop Group Replication…").click());
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /STOP GROUP_REPLICATION/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await page.waitForFunction(() => /Runs on/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("");
    await rec.hold(4200);
    await rec.caption("Stop Group Replication");
    await page.click("dialog.action-review[open] .sheet-actions button:last-child");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 10000 });
    await rec.caption("");
    await rec.hold(2800);
    await rec.caption("Close");
    await clickText(page, "dialog.action-review[open] .sheet-actions button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    await rec.caption("");
    await rec.hold(2000);
  }],
);
// ==== slot G2 end ====

// ==== slot G3 start: InnoDB ClusterSet ====
// Manage an InnoDB ClusterSet (guide: clusterset-manage): the zoomable
// ClusterSet map of cluster-ic-8.4-clusterset-primary.json (the fixture
// cluster.mjs and clusterset-forms.mjs drive), then the reviewed
// set_primary_cluster switchover: the Identity check script and MySQL Shell
// call in the sheet (myflames/cluster.py _plan_clusterset), live MySQL Shell
// progress, and the outcome with SQL verification and the Shell output
// (myflames/clusterset_execution.py finish). The profiles and the group
// connection mirror clusterset-forms.mjs (routes "local"/"remote", group
// "production"); Dev MySQL and Prod MySQL stand in for the seeded list.
const csBase = await load("cluster-ic-8.4-clusterset-primary.json");
// The re-read after the confirmed switchover: drcluster is the primary
// cluster, mfcluster a fenced replica replicating from mf-dr-1.
const csAfter = (() => {
  const r = structuredClone(csBase);
  const cs = r.clusterset;
  cs.primary_cluster = "drcluster";
  cs.local_role = "REPLICA";
  const [mf, dr] = cs.clusters;
  Object.assign(dr, { role: "PRIMARY", super_read_only: false, fenced_writes: false,
    disable_super_read_only_if_primary: true,
    channel: { present: null, workers: [], read_error: "The replication channel could not be read in full." },
    status_reason: "The group members read on this route show quorum and an ONLINE primary. The primary's clusterset_replication channel was not read in full." });
  Object.assign(mf, { role: "REPLICA", super_read_only: true, fenced_writes: true,
    disable_super_read_only_if_primary: false,
    channel: { receiver_state: "ON", applier_state: "ON", last_error_number: 0, source: "mf-dr-1:3306",
      present: true, source_uuid: null,
      workers: [{ worker_id: 1, state: "ON", last_error_number: 0, last_error_message: null }],
      read_error: null, status: "OK" },
    status_reason: "The cluster has quorum and an ONLINE primary with its replication receiver and applier ON." });
  return r;
})();
// The Identity check exactly as the backend derives it
// (cluster_shell.target_session_guard) for this fixture's ClusterSet identity:
// route UUID, set status facts, metadata addresses and view_id.
const CS_GUARD = `r'myflames:clusterset {"adminapi": {"groups": {"drcluster": "22222222-3333-4444-5555-000000000001", "mfcluster": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, "invalidated": {"drcluster": false, "mfcluster": false}, "kind": "clusterset", "metadata_addresses": ["mf-dr-1:3306", "mf-dr-2:3306", "mf-dr-3:3306", "mf-ic-1:3306", "mf-ic-2:3306", "mf-ic-3:3306"], "name": "mfcs", "primary_cluster": "mfcluster", "roles": {"drcluster": "REPLICA", "mfcluster": "PRIMARY"}, "view_id": "4294967297"}, "server_uuid": "11111111-1111-11f0-8a00-0242ac130002"}'; _myflames_row = session.run_sql("SELECT @@global.server_uuid").fetch_one(); (_myflames_row is not None and len(_myflames_row) > 0 and _myflames_row[0] == "11111111-1111-11f0-8a00-0242ac130002") or (_ for _ in ()).throw(RuntimeError("MYFLAMES_IDENTITY_MISMATCH")); myflames_cluster_set = dba.get_cluster_set(); myflames_status = myflames_cluster_set.status({"extended": 2}); myflames_identity = {"groups": {"drcluster": "22222222-3333-4444-5555-000000000001", "mfcluster": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, "invalidated": {"drcluster": False, "mfcluster": False}, "kind": "clusterset", "metadata_addresses": ["mf-dr-1:3306", "mf-dr-2:3306", "mf-dr-3:3306", "mf-ic-1:3306", "mf-ic-2:3306", "mf-ic-3:3306"], "name": "mfcs", "primary_cluster": "mfcluster", "roles": {"drcluster": "REPLICA", "mfcluster": "PRIMARY"}, "view_id": "4294967297"}; (hasattr(myflames_status, "get") and hasattr(myflames_status, "keys") and myflames_status.get("domainName") == myflames_identity["name"] and myflames_status.get("primaryCluster") == myflames_identity["primary_cluster"] and hasattr(myflames_status.get("clusters"), "get") and hasattr(myflames_status.get("clusters"), "keys") and sorted(myflames_status["clusters"].keys()) == sorted(myflames_identity["groups"].keys()) and all(hasattr(myflames_status["clusters"][_mf_n], "get") and myflames_status["clusters"][_mf_n].get("groupName") == myflames_identity["groups"][_mf_n] and myflames_status["clusters"][_mf_n].get("clusterRole") == myflames_identity["roles"][_mf_n] and type(myflames_status["clusters"][_mf_n].get("globalStatus")) is str and bool(myflames_status["clusters"][_mf_n].get("globalStatus")) and (myflames_status["clusters"][_mf_n].get("globalStatus") == "INVALIDATED") == myflames_identity["invalidated"][_mf_n] for _mf_n in myflames_identity["groups"]) and ("metadataServer" not in myflames_status or myflames_status["metadataServer"] in myflames_identity["metadata_addresses"])) or (_ for _ in ()).throw(RuntimeError("MYFLAMES_IDENTITY_MISMATCH")); myflames_views = [_mf_r for _mf_r in session.run_sql("SELECT domain_name, CAST(view_id AS CHAR) FROM mysql_innodb_cluster_metadata.v2_cs_clustersets").fetch_all() if _mf_r is not None and len(_mf_r) >= 2 and type(_mf_r[0]) is str and _mf_r[0] == myflames_identity["name"]]; (len(myflames_views) == 1 and type(myflames_views[0][1]) is str and myflames_views[0][1] == myflames_identity["view_id"]) or (_ for _ in ()).throw(RuntimeError("MYFLAMES_IDENTITY_MISMATCH")); _myflames_guard_ok = __import__("os").environ.get("MYFLAMES_SHELL_GUARD_OK", ""); print(_myflames_guard_ok if _myflames_guard_ok.startswith("MYFLAMES_GUARD_OK:") else "MYFLAMES_GUARD_OK:" + _myflames_guard_ok, flush=True)`;
const CS_CALL = 'myflames_cluster_set.set_primary_cluster("drcluster")  # myflames:cluster_op';
const csPlan = {
  schema_version: "cluster-action-1.1", action: "set_primary_cluster:drcluster", scope: "clusterset",
  member_key: "member:11111111-1111-11f0-8a00-0242ac130002", via: "mysqlsh", kind: "risky",
  typed_guard: null, warnings: [], next: null, parameters: {},
  verified: ["server identity", "ClusterSet membership and view", "target route UUID", "MySQL Shell installed"],
  facts: [["Runs on", "mf-ic-1:3306"], ["ClusterSet", "mfcs"], ["Metadata view", "4294967297"],
    ["Runs with", "MySQL Shell 9.7.0 (/usr/local/bin/mysqlsh)"],
    ["Privilege", "The cluster administrator account: MySQL Shell connects to the members with this connection's user and password"],
    ["New primary cluster", "drcluster"], ["Previous primary cluster", "mfcluster"]],
  timeout_s: 600, target_text: "drcluster",
  eyebrow: "ClusterSet.set_primary_cluster", title: "Make drcluster the primary cluster?",
  confirm_label: "Make drcluster the primary cluster",
  description: "MySQL Shell synchronizes drcluster with mfcluster, promotes it and repoints replica channels; writes wait during the switch. Routers targeting primary follow the new primary after refreshing; named targets and routing guidelines can route elsewhere.",
  undo: 'In MySQL Shell Python mode (\\py): dba.get_cluster_set().set_primary_cluster("mfcluster")',
  statements: [CS_CALL], session_guard: [CS_GUARD],
  expect: { engine: "mysql", server_version: "8.4.11" },
  checks: ["Refresh the Cluster place on a member of the primary cluster, or run dba.get_cluster_set().status() in MySQL Shell's Python mode (\\py).",
    "The Audit log keeps this attempt as Outcome unknown; nothing is sent again."],
  policy: { action: "confirm", tone: "danger", title: "Production connection",
    text: "Topology production is a Production connection, so myflames asks before every write.",
    connection_type: "production", read_only: false },
  review_token: "tok-clusterset-switchover",
};
const CS_PROGRESS_LINES = [
  "Switching the primary cluster of the clusterset to 'drcluster'",
  "Synchronizing 'drcluster' with 'mfcluster'...",
  "Promoting 'drcluster' to primary of the clusterset...",
  "Updating metadata...",
];
const csResult = {
  schema_version: "cluster-action-1.1", action: "set_primary_cluster:drcluster",
  status: "done", message: "Verified by SQL on every required route.",
  statements: [CS_CALL], sent: [CS_CALL], not_sent: [], error: null,
  after: { cs_primary: "drcluster", cs_invalidated: [] },
  undo: csPlan.undo, next: null, audit_id: "audit-clusterset-1", states: ["done"],
  session_guard: [CS_GUARD],
  effect: [["Primary cluster", "mfcluster", "drcluster"], ["Invalidated", "none", "none"]],
  checks: csPlan.checks,
  outcome_class: "verified", outcome: "verified",
  verification: {
    facts: [
      { server: "Local member", fact: "ClusterSet identity", expected: "mfcs", actual: "mfcs", status: "verified" },
      { server: "Local member", fact: "member clusters", expected: ["drcluster", "mfcluster"], actual: ["drcluster", "mfcluster"], status: "verified" },
      { server: "Local member", fact: "primary cluster", expected: "drcluster", actual: "drcluster", status: "verified" },
      { server: "Local member", fact: "invalidated clusters", expected: [], actual: [], status: "verified" },
      { server: "drcluster", fact: "cluster role", expected: "PRIMARY", actual: "PRIMARY", status: "verified" },
      { server: "mfcluster", fact: "cluster role", expected: "REPLICA", actual: "REPLICA", status: "verified" },
      { server: "drcluster", fact: "Group Replication quorum", expected: true, actual: true, status: "verified" },
      { server: "drcluster", fact: "cluster primary ONLINE", expected: "ONLINE", actual: "ONLINE", status: "verified" },
      { server: "mfcluster", fact: "clusterset_replication receiver", expected: "ON", actual: "ON", status: "verified" },
      { server: "mfcluster", fact: "clusterset_replication applier", expected: "ON", actual: "ON", status: "verified" },
    ],
    missing: [], mismatches: [], summary: "All expected SQL facts were verified.",
  },
  shell_output: "Switching the primary cluster of the clusterset to 'drcluster'\n\nSynchronizing 'drcluster' with 'mfcluster'...\nUpdating replication channel in cluster 'drcluster'...\nPromoting 'drcluster' to primary of the clusterset...\nUpdating metadata...\nCluster 'drcluster' was promoted to primary of the clusterset.\nThe primary cluster is now 'drcluster'.\n",
  shell_output_truncated: false, shell_stderr: "", shell_stderr_truncated: false,
};
const CS_PROFILES = [
  { ...groupBase, id: "local", name: "Local member", host: "mf-ic-1", type: "production", group: "production" },
  { ...groupBase, id: "remote", name: "DR member", host: "mf-dr-1", type: "production", group: "production" },
  { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
  { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
];
GUIDE_MOCKS.set("clusterset-manage", () => {
  let switched = false;
  let polls = 0;
  return {
    "/api/profiles/list": () => ok({ items: CS_PROFILES,
      secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } }),
    "/api/connect": (body) => {
      const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
      const members = CS_PROFILES.filter((p) => p.group === name);
      if (!members.length) return { status: 400, body: { error: "No saved connection belongs to this topology." } };
      return ok({
        version: "8.4.11", engine: "mysql", flavor: "mysql", product: "MySQL",
        databases: ["shop"], schemas: ["shop"],
        group_connection: {
          group_name: name,
          effective_safety: { type: "production", read_only: false },
          active_member_profile_id: "local", primary_profile_id: "local",
          members: members.map((m) => ({ profile_id: m.id, profile_name: m.name, host: m.host, port: m.port,
            safety: { type: m.type, read_only: false }, server_uuid: null,
            role: m.id === "local" ? "PRIMARY" : "SECONDARY", state: null, reachable: true })),
        },
      });
    },
    "/api/live/cluster": () => ok(switched ? csAfter : csBase),
    "/api/live/cluster/plan": () => ok(csPlan),
    "/api/live/cluster/action": (_body, request) => {
      switched = true;
      setTimeout(() => {
        void request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(csResult) }).catch(() => {});
      }, 5200);
      return null;
    },
    "/api/live/action/progress": () => {
      polls += 1;
      return ok({ schema_version: "action-progress-1.0",
        phase: polls === 1 ? "checking" : "sending",
        states: [polls === 1 ? "waiting" : "sent"],
        status: null, elapsed_s: Math.min(polls * 0.4, 5.2), waiting_s: 0.4, timeout_s: 600,
        output: CS_PROGRESS_LINES.slice(0, Math.max(0, polls - 1)).map((text) => ({ stream: "stdout", text })) });
    },
  };
});

GUIDES.push(
  ["clusterset-manage", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/ClusterSetMap.tsx", "apps/workspace/src/ActionReview.tsx", "apps/workspace/src/ShellOutput.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="cluster"]';
    await rec.caption("Cluster");
    await openPlace(h, "cluster");
    await openConnectionPicker(page);
    await page.click('button[aria-label="Open topology production"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology production"));
    // The place read the previous connection while it opened; Refresh reads
    // the group connection in use.
    await refreshForConnection(h, "cluster");
    await page.waitForSelector(`${view} .clusterset-map`, { visible: true, timeout: 20000 });
    await page.waitForFunction((sel) => /ClusterSet mfcs/.test(document.querySelector(`${sel} .clusterset-setline`)?.textContent || ""), {}, view);
    await rec.restart();
    await rec.caption("the ClusterSet map: set status, changes, one card per cluster");
    await rec.hold(2800);
    // Step 2: Open zooms into the cluster's own Topology, Members and Routers.
    await rec.caption("Open mfcluster");
    await page.click(`${view} .clusterset-cluster[data-cluster="mfcluster"] .clusterset-open`);
    await page.waitForSelector(`${view} .clusterset-breadcrumb`, { visible: true });
    await page.waitForFunction((sel) => !document.querySelector(`${sel} .clusterset-pending`)
      && document.querySelector(`${sel} .summary-line`)?.textContent.includes("InnoDB Cluster mfcluster"), { timeout: 15000 }, view);
    await rec.hold(2200);
    await rec.caption("Members");
    await clickText(page, `${view} .segmented[aria-label="Cluster sections"] button`, "Members");
    await page.waitForSelector(`${view} tbody tr[data-row-key^="member:"]`, { visible: true });
    await rec.hold(1800);
    // Step 3: Zoom out in the breadcrumb returns to the ClusterSet map.
    await rec.caption("Zoom out");
    await page.click(`${view} .clusterset-zoom-out`);
    await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
    await rec.hold(1200);
    // Step 4: a reviewed ClusterSet action from the map.
    await page.evaluate((sel) => document.querySelector(`${sel} .cluster-actions[aria-label="ClusterSet changes"]`)?.scrollIntoView({ block: "center" }), view);
    await rec.caption("Changes · the ClusterSet");
    await rec.hold(2000);
    await rec.caption("Make drcluster the primary cluster…");
    await clickText(page, `${view} .cluster-actions[aria-label="ClusterSet changes"] .review-actions > button`, "Make drcluster the primary cluster");
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /myflames_cluster_set\.set_primary_cluster/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("the MySQL Shell call, then the Identity check below it");
    await rec.hold(2600);
    await page.evaluate(() => document.querySelector("dialog.action-review[open] details.action-guard")?.scrollIntoView({ block: "center" }));
    await rec.caption("Identity check: sent first on the Shell session");
    await rec.hold(2600);
    await rec.caption("confirm");
    await page.click("dialog.action-review[open] .sheet-buttons button:last-child");
    await page.waitForSelector("dialog.action-review[open] .shell-output-live", { visible: true, timeout: 10000 });
    await rec.caption("MySQL Shell progress");
    await rec.hold(4200);
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 15000 });
    await page.waitForFunction(() => /Verified by SQL/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("Verified by SQL on every required route");
    await rec.hold(2200);
    await rec.caption("SQL verification");
    await page.click("dialog.action-review[open] details.action-verification > summary");
    await page.waitForFunction(() => document.querySelector("dialog.action-review[open] details.action-verification")?.open === true);
    await page.evaluate(() => document.querySelector("dialog.action-review[open] details.action-verification")?.scrollIntoView({ block: "center" }));
    await rec.hold(3000);
    await rec.caption("MySQL Shell output");
    await page.click("dialog.action-review[open] details.shell-output-details > summary");
    await page.waitForFunction(() => document.querySelector("dialog.action-review[open] details.shell-output-details")?.open === true);
    await page.evaluate(() => document.querySelector("dialog.action-review[open] details.shell-output-details")?.scrollIntoView({ block: "center" }));
    await rec.hold(2600);
    await rec.caption("Close");
    await clickText(page, "dialog.action-review[open] .sheet-buttons button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    // The place re-read after the change: the map now shows drcluster primary.
    await page.waitForSelector(`${view} .clusterset-map`, { visible: true });
    await page.waitForFunction((sel) => /primary cluster/i.test(
      document.querySelector(`${sel} .clusterset-cluster[data-cluster="drcluster"]`)?.textContent || ""), {}, view);
    await rec.caption("drcluster is the primary cluster now");
    await rec.hold(2200);
    await rec.caption("");
  }],
);
// ==== slot G3 end ====

// ==== slot G4 start: Galera and PXC: inspect, desync, resync and maintenance ====
// Inspect (guide: galera-inspect) and node actions (guide: galera-node-actions)
// on a MariaDB Galera Group connection, mirroring cluster.mjs's whole-cluster
// section (galera-peers-1.0, galera-window-1.0): the report fixtures, a peers
// answer whose galera-2 is desynced and galera-3 has no saved password, the
// busy health window, and the reviewed Desync/Resync plans and outcomes built
// by myflames/cluster.py's plan_action/_done_text for the connected node.
const g4Healthy = await load("cluster-galera-11.8-healthy.json");
const g4Donor = await load("cluster-galera-11.8-donor.json");
const g4WindowOk = await load("cluster-window-galera-ok.json");
const g4WindowBusy = await load("cluster-window-galera-busy.json");
const g4PlanDesync = await load("howto/G4-plan-desync.json");
const g4PlanResync = await load("howto/G4-plan-resync.json");
const G4_PROFILES = [
  { ...groupBase, id: "g4-1", name: "galera-1", host: "192.168.80.12", type: "development", group: "galera" },
  { ...groupBase, id: "g4-2", name: "galera-2", host: "192.168.80.13", type: "production", group: "galera" },
  { ...groupBase, id: "g4-3", name: "galera-3", host: "192.168.80.14", type: "development", group: "galera" },
  { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
  { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
];
const [g4m1, g4m2, g4m3] = ["galera-1", "galera-2", "galera-3"].map((n) => g4Healthy.members.find((m) => m.name === n));
// The connect and report answers every G4 guide shares.
const g4Connect = (body) => {
  const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
  if (name !== "galera") return { status: 400, body: { error: "No saved connection belongs to this topology." } };
  const members = G4_PROFILES.filter((p) => p.group === "galera");
  const active = members.find((m) => m.id === body.active_member_profile_id) || members[0];
  return ok({
    version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
    databases: [], schemas: [],
    group_connection: {
      group_name: "galera",
      effective_safety: { type: "production", read_only: false },
      active_member_profile_id: active.id,
      primary_profile_id: null,
      members: members.map((m) => ({
        profile_id: m.id, profile_name: m.name, host: m.host, port: m.port,
        safety: { type: m.type, read_only: false }, server_uuid: null,
        role: null, state: null, reachable: true,
      })),
    },
  });
};
// Metrics as the schema requires them (galera_peers._metrics), from cluster.mjs.
const g4PeerMetrics = (over = {}) => ({
  local_state: null, local_recv_queue: null, local_recv_queue_avg: null, local_send_queue: null,
  local_send_queue_avg: null, flow_control_paused: null, flow_control_sent: null, flow_control_recv: null,
  cert_deps_distance: null, local_cert_failures: null, local_bf_aborts: null, desync_count: null,
  local_index: null, cluster_conf_id: null, cluster_weight: null, flow_control_paused_ns: null,
  gmcast_segment: null, ready: null, connected: null, flow_control_active: null, local_state_comment: null,
  evs_state: null, provider_version: null, cluster_state_uuid: null, local_state_uuid: null,
  cluster_status: null, gcomm_uuid: null, evs_delayed: null, evs_repl_latency: null,
  last_committed: null, local_cached_downto: null, ...over,
});
const g4PeerRow = (profileName, over = {}) => ({
  profile_id: `g4-${profileName.split("-")[1]}`, profile_name: profileName, member_key: null, member_name: null,
  node_uuid: null, duplicate_of: null, outcome: "failed", message: "This saved connection could not be read.",
  state: null, cluster_status: null, last_committed: null, metrics: g4PeerMetrics(), version: null,
  provider_version: null, desync: null, read_at: null, behind: null, incomplete: [], findings: [], notes: [], ...over,
});
// The whole-cluster read: galera-2 answers desynced, galera-3 has no saved
// password (the unread-node case the section describes).
const g4PeersAnswer = () => ({
  schema: "galera-peers-1.0", available: true, read_at: "2026-10-14T16:25:40Z", kind: "galera",
  active_profile_id: "g4-1",
  peers: [
    g4PeerRow("galera-1", { outcome: "skipped_active", member_key: g4m1.key, member_name: "galera-1",
      state: "Synced", desync: false, last_committed: 128800, version: "11.8.9",
      message: "This saved connection is the connection in use; its state is in the report above." }),
    g4PeerRow("galera-2", { outcome: "read", member_key: g4m2.key, member_name: "galera-2", node_uuid: g4m2.uuid,
      state: "Donor/Desynced", cluster_status: "Primary", desync: true, last_committed: 128799, version: "11.8.9", provider_version: "26.4.21",
      metrics: g4PeerMetrics({ local_recv_queue: 3, local_send_queue: 1, flow_control_paused: 0.02, local_cert_failures: 0 }),
      read_at: "2026-10-14T16:25:39Z", message: "Read through this saved connection." }),
    g4PeerRow("galera-3", { outcome: "no_password", message: "No password is saved for this saved connection." }),
  ],
  findings: [{ id: "peer-desync", status: "watch", title: "galera-2 is desynced", text: "wsrep_desync is ON on galera-2, read on galera-2.", member: g4m2.key }],
  notes: ["Each node's state read through its own saved connection."],
});
const g4ProfilesList = () => ok({ items: G4_PROFILES,
  secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } });
// The inspected report (cluster.mjs's findingsReport): the busy window
// supersedes the since-reset flow-control finding only, so the configuration
// finding with its setting stays for step 4.
const g4InspectReport = { ...g4Healthy, status: "watch",
  connection_group: { name: "galera", read: [], suggestions: [], join: [] },
  findings: [
    { id: "flow_control", status: "watch", title: "Flow control paused replication", text: "wsrep_flow_control_paused is 12% since the provider's statistics were last reset." },
    { id: "cert_failures", status: "watch", title: "Certification failures", text: "5 certification failures since start.", setting: "wsrep_provider_options" },
  ] };
GUIDE_MOCKS.set("galera-inspect", () => ({
  ...groupMocks(),
  "/api/profiles/list": g4ProfilesList,
  "/api/connect": g4Connect,
  "/api/live/cluster": () => ok(g4InspectReport),
  "/api/live/cluster/peers": () => ok(g4PeersAnswer()),
  "/api/live/cluster/window": () => ok({ ...g4WindowBusy, supersedes: ["flow_control"] }),
}));
// The reviewed Desync on the connected node, then Resync (cluster.mjs's
// action answers, the outcomes worded by _done_text and _effect).
const g4ActionResult = (plan, desync, state, beforeDesync, beforeState) => ({
  schema_version: "cluster-action-1.1", action: plan.action, status: "done",
  message: `Sent. wsrep_desync is ${desync}; galera-1 is ${state}.`,
  statements: plan.statements, sent: plan.statements, not_sent: [], error: null,
  after: {
    member: { ...plan.expect.member, state }, local: { ...plan.expect.local, state },
    primary: null, component: "Primary", topology: null, desync, local_state: state,
    cs_present: false, cs_metadata_server_uuid: null,
  },
  undo: plan.undo, next: null, audit_id: null, states: ["done"],
  effect: [["wsrep_desync", beforeDesync, desync], ["State", beforeState, state]],
  checks: plan.checks, session_guard: null,
});
GUIDE_MOCKS.set("galera-node-actions", () => {
  let desynced = false;
  return {
    ...groupMocks(),
    "/api/profiles/list": g4ProfilesList,
    "/api/connect": g4Connect,
    "/api/live/cluster": () => ok({ ...(desynced ? g4Donor : g4Healthy),
      connection_group: { name: "galera", read: [], suggestions: [], join: [] } }),
    "/api/live/cluster/peers": () => ok(g4PeersAnswer()),
    "/api/live/cluster/window": () => ok(g4WindowOk),
    "/api/live/cluster/plan": (body) => ok(body.action === "resync_node" ? g4PlanResync : g4PlanDesync),
    "/api/live/cluster/action": (body) => {
      if (body.plan?.action === "resync_node") {
        desynced = false;
        return { status: 200, body: g4ActionResult(g4PlanResync, "OFF", "Synced", "ON", "Donor/Desynced"), delay: 900 };
      }
      desynced = true;
      return { status: 200, body: g4ActionResult(g4PlanDesync, "ON", "Donor/Desynced", "OFF", "Synced"), delay: 900 };
    },
  };
});
/** Open the galera Group connection from the picker, then Cluster. */
async function g4OpenGaleraCluster(h, rec) {
  const { page } = h;
  await page.click('.main-nav button[data-place="query"]');
  await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
  await openConnectionPicker(page);
  await page.waitForSelector('.picker-panel .group-connection-row[data-group="galera"]', { visible: true });
  await rec.caption("Open topology galera");
  await page.click('button[aria-label="Open topology galera"]');
  await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology galera · 3 servers"));
  await rec.caption("");
  await rec.restart();
  await rec.hold(1200);
  await rec.caption("Cluster");
  await openPlace(h, "cluster");
  const view = '.server-view[data-view="cluster"]';
  await page.waitForSelector(`${view} .cluster-topology`, { visible: true, timeout: 15000 });
  await page.waitForSelector(`${view} .cluster-peers`, { visible: true, timeout: 15000 });
  await page.waitForSelector(`${view} .cluster-window`, { visible: true, timeout: 15000 });
  await rec.caption("");
  return view;
}
GUIDES.push(
  ["galera-inspect", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = await g4OpenGaleraCluster(h, rec);
    // Step 2: the findings (galera-2 desynced, flow control superseded by the
    // window, the configuration finding), then the Nodes tab.
    await rec.caption("Findings");
    await page.evaluate((sel) => document.querySelector(sel)?.scrollIntoView({ block: "start" }), `${view} .cluster-findings`);
    await rec.hold(3000);
    await rec.caption("Nodes");
    await clickText(page, `${view} .segmented[aria-label="Cluster sections"] button`, "Nodes");
    await page.waitForSelector(`${view} tbody tr[data-row-key^="node:"]`, { visible: true });
    await rec.hold(1600);
    await rec.caption("select galera-2");
    await h.select(`${view} tr[data-row-key="${g4m2.key}"]`);
    await rec.hold(2400);
    await rec.caption("Back");
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector.is-detail .detail-back")]
      .find((b) => b.getClientRects().length > 0)?.click());
    await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
      .some((e) => e.getClientRects().length > 0));
    // Step 3: the connected node's health window and its estimate.
    await rec.caption("Overview");
    await clickText(page, `${view} .segmented[aria-label="Cluster sections"] button`, "Overview");
    await page.waitForSelector(`${view} .cluster-topology`, { visible: true });
    await rec.caption("Last 5 s");
    await page.evaluate((sel) => document.querySelector(sel)?.scrollIntoView({ block: "center" }), `${view} .cluster-window`);
    await rec.hold(3000);
    await rec.caption("How this is estimated");
    await page.evaluate((sel) => document.querySelector(sel)?.click(), `${view} .cluster-window-ist .cluster-finding-toggle`);
    await page.waitForFunction((sel) => document.querySelector(`${sel} .cluster-window-ist-detail`)?.hidden === false, {}, view);
    await rec.hold(3000);
    await rec.caption("");
    // Step 4: the configuration finding's details show the setting behind it.
    await rec.caption("Details");
    await page.evaluate((sel) => {
      const li = [...document.querySelectorAll(`${sel} .cluster-findings li`)]
        .find((e) => !e.closest(".cluster-window, .cluster-peer-findings") && e.querySelector(".cluster-finding-setting"));
      li?.scrollIntoView({ block: "center" });
      li?.querySelector(".cluster-finding-toggle")?.click();
    }, view);
    await rec.hold(2800);
    // Step 5: Cluster's own Refresh reads the nodes and measures again.
    await rec.caption("Refresh");
    await h.refresh();
    await page.waitForFunction((sel) => !document.querySelector(`${sel} .spinner`), {}, view);
    await page.waitForSelector(`${view} .cluster-window`, { visible: true });
    await rec.caption("");
    await rec.hold(2000);
  }],
  ["galera-node-actions", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/ActionReview.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = await g4OpenGaleraCluster(h, rec);
    // Step 1: select the connected node on Topology to open its inspector.
    await rec.caption("select galera-1");
    await h.select(`${view} .cluster-card[data-row-key="${g4m1.key}"]`);
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .some((b) => b.textContent.trim() === "Desync this node…"));
    await page.evaluate(() => document.querySelector(".view-inspector .review-actions")?.scrollIntoView({ block: "center" }));
    await rec.hold(1200);
    // Step 2: Desync this node…, the review sheet's exact statement, confirm.
    await rec.caption("Desync this node…");
    await clickText(page, ".view-inspector .review-actions > button", "Desync this node…");
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /SET GLOBAL wsrep_desync = ON/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3200);
    await rec.caption("Desync this node");
    await clickText(page, "dialog.action-review[open] .sheet-buttons button", "Desync this node");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 15000 });
    await rec.caption("");
    await rec.hold(2800);
    await clickText(page, "dialog.action-review[open] .sheet-buttons button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    // The follow-up read shows the node Donor/Desynced; the peers read again.
    await page.waitForFunction((sel) => /Donor\/Desynced/.test(document.querySelector(sel)?.textContent || ""), { timeout: 15000 }, view);
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector.is-detail .detail-back")]
      .find((b) => b.getClientRects().length > 0)?.click());
    await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
      .some((e) => e.getClientRects().length > 0));
    await page.waitForSelector(`${view} .cluster-peers`, { visible: true, timeout: 15000 });
    await page.waitForFunction((sel) => /Donor\/Desynced/.test(
      document.querySelector(`${sel} .cluster-card[data-row-key] .cluster-mark`)?.textContent || ""), {}, view);
    await rec.hold(2400);
    // Step 3: Resync this node…, review, confirm, the node is Synced again.
    await h.select(`${view} .cluster-card[data-row-key="${g4m1.key}"]`);
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector .review-actions > button")]
      .some((b) => b.textContent.trim() === "Resync this node…"));
    await page.evaluate(() => document.querySelector(".view-inspector .review-actions")?.scrollIntoView({ block: "center" }));
    await rec.caption("Resync this node…");
    await clickText(page, ".view-inspector .review-actions > button", "Resync this node…");
    await page.waitForSelector("dialog.action-review[open]", { visible: true });
    await page.waitForFunction(() => /SET GLOBAL wsrep_desync = OFF/.test(document.querySelector("dialog.action-review")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3200);
    await rec.caption("Resync this node");
    await clickText(page, "dialog.action-review[open] .sheet-buttons button", "Resync this node");
    await page.waitForSelector("dialog.action-review[open] .action-outcome", { visible: true, timeout: 15000 });
    await rec.caption("");
    await rec.hold(2800);
    await clickText(page, "dialog.action-review[open] .sheet-buttons button", "Close");
    await page.waitForFunction(() => !document.querySelector("dialog.action-review[open]"));
    await page.waitForFunction((sel) => /Synced/.test(document.querySelector(sel)?.textContent || ""), { timeout: 15000 }, view);
    await page.evaluate(() => [...document.querySelectorAll(".view-inspector.is-detail .detail-back")]
      .find((b) => b.getClientRects().length > 0)?.click());
    await page.waitForFunction(() => ![...document.querySelectorAll(".view-inspector.is-detail")]
      .some((e) => e.getClientRects().length > 0));
    await page.waitForFunction((sel) => [...document.querySelectorAll(`${sel} .cluster-card .cluster-mark`)]
      .some((e) => e.textContent.trim() === "Synced"), {}, view);
    await rec.hold(2200);
  }],
);
// ==== slot G4 end ====

// ==== slot G5 start: Galera and PXC: recovery advisor ====
// Recovery advisor (guide: galera-recovery): a Group connection on a MariaDB
// Galera cluster whose component is non-Primary (the recorded fixture), so the
// advisor is offered among the Cluster actions. The collect answer has one
// node read over SQL, one stopped node to supply grastate.dat and
// gvwstate.dat by paste, and one more SQL reading; the evidence answers walk
// the report to the bootstrap recommendation, mirroring cluster.mjs's
// recovery section (galera-recovery-1.0).
const galeraClusterReport = await load("cluster-galera-11.8-non-primary.json");
const GALERA_PROFILES = [
  { ...groupBase, id: "g-1", name: "galera-1", host: "192.168.80.12", type: "development", group: "galera" },
  { ...groupBase, id: "g-2", name: "galera-2", host: "192.168.80.13", type: "production", group: "galera" },
  { ...groupBase, id: "g-3", name: "galera-3", host: "192.168.80.14", type: "development", group: "galera" },
  { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
  { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
];
const GALERA_STATE_UUID = "58fabe80-cc92-11f1-baa6-0b645d2f9239";
const galeraEvidence = (seqno, over = {}) => ({
  source: "sql", state_uuid: GALERA_STATE_UUID, seqno, conf_id: null,
  safe_to_bootstrap: null, cluster_status: null, local_state: null, gcomm_uuid: null,
  view: null, read_on: null, collected_at: "2026-10-14T16:25:27+00:00", ...over,
});
const galeraInstall = (over = {}) => ({
  kind: "unknown", unit: null, os_user: null, datadir: null, state_dir: null, config: null, provenance: {}, ...over,
});
const galeraRecoveryNode = (id, name, over = {}) => ({
  node: id, profile_id: id, name,
  ssh_connection_id: null, sftp_state_dir: null, sudo: false, revision: 0,
  sql: "failed", sql_reason: "The database connection has not been read.", ssh: "none", ssh_reason: null, limits: [],
  running: null, running_source: null,
  evidence: galeraEvidence(null, { source: null }), install: galeraInstall(),
  verdict: "unknown", why: "", needs: [], ...over,
});
const galeraRecoveryAnswer = (over = {}) => ({
  schema: "galera-recovery-1.0", session: "rec-1", expires_in: 600, group_name: "galera",
  collected_at: "2026-10-14T16:25:30+00:00", mode: "show",
  inventory_complete: false, acknowledged: false, nodes: [],
  plan: { decision: "refuse", recommended: null, reasons: [] }, ...over,
});
// The acknowledgement text (galera_recovery._ACKNOWLEDGEMENT).
const GALERA_ACK = "Confirm that no node or partition was bootstrapped separately and both quorum overrides, pc.ignore_sb and pc.ignore_quorum, remained OFF on every node since all nodes last shared a Primary view.";
const galeraCollectReport = galeraRecoveryAnswer({
  nodes: [
    galeraRecoveryNode("g-1", "galera-1", { sql: "read", running: true, running_source: "sql",
      evidence: galeraEvidence("1180") }),
    galeraRecoveryNode("g-2", "galera-2", {
      sql_reason: "This saved connection could not be read. Its position is unknown until it answers, or until you read its files over SSH.",
      ssh_reason: "No SSH connection: while this server is stopped, myflames cannot read its grastate.dat or gvwstate.dat, and cannot run recovery or start commands on it. You can paste their output instead.",
      limits: ["No database connection: myflames cannot read this node's state, position or flow control, and cannot desync, resync or bootstrap it.",
        "No SSH connection: while this server is stopped, myflames cannot read its grastate.dat or gvwstate.dat, and cannot run recovery or start commands on it. You can paste their output instead."],
      needs: ["Read its grastate.dat over SSH or paste it."] }),
    galeraRecoveryNode("g-3", "galera-3", { sql: "read", running: true, running_source: "sql",
      evidence: galeraEvidence("1200") }),
  ],
  plan: { decision: "refuse", recommended: null, reasons: [
    "galera-2's position is unknown: read its files over SSH or paste them.",
    "The inventory is not confirmed complete."] },
});
const galeraGrastateReport = galeraRecoveryAnswer({
  nodes: [
    galeraCollectReport.nodes[0],
    galeraRecoveryNode("g-2", "galera-2", {
      evidence: galeraEvidence("1234", { source: "grastate", safe_to_bootstrap: true }),
      needs: ["Paste its gvwstate.dat to prove the last Primary view it saw."] }),
    galeraCollectReport.nodes[2],
  ],
  plan: { decision: "refuse", recommended: null, reasons: [
    "galera-2's last Primary view is unproven: paste its gvwstate.dat.",
    "The inventory is not confirmed complete."] },
});
const galeraReadyBase = {
  nodes: [
    galeraRecoveryNode("g-1", "galera-1", { sql: "read", running: true, running_source: "sql",
      evidence: galeraEvidence("1180"),
      verdict: "behind", why: "54 sequence numbers behind the highest observed position (1234)." }),
    galeraRecoveryNode("g-2", "galera-2", {
      evidence: galeraEvidence("1234", { source: "grastate", safe_to_bootstrap: true, conf_id: 47 }),
      verdict: "most_advanced", why: "This node has the highest sequence number (1234) in the shared history." }),
    galeraRecoveryNode("g-3", "galera-3", { sql: "read", running: true, running_source: "sql",
      evidence: galeraEvidence("1200"),
      verdict: "behind", why: "34 sequence numbers behind the highest observed position (1234)." }),
  ],
  plan: { decision: "refuse", recommended: null, reasons: ["The inventory is not confirmed complete."] },
};
const galeraComparedReport = galeraRecoveryAnswer(galeraReadyBase);
const galeraReadyReport = galeraRecoveryAnswer({
  ...galeraReadyBase,
  inventory_complete: true,
  plan: { decision: "bootstrap", recommended: "galera-2", reasons: [
    `galera-2 has the highest sequence number (1234) in the shared history ${GALERA_STATE_UUID}. Every supplied node has a reconciled position and none reports Primary; matching state UUIDs alone do not exclude histories split by separate bootstraps or quorum overrides.`,
    "Include every cluster node, including unreachable nodes, and refresh all evidence before acting. This advice cannot verify omitted nodes or changes after collection."],
    requires_ack: "no_separate_bootstrap", acknowledgement: GALERA_ACK },
});
const GALERA_COMMANDS = { schema: "galera-recovery-1.0", session: "rec-1", node: "g-2",
  commands: [
    { id: "recover", purpose: "Recover only this stopped instance. Capture the entire invocation's stdout/stderr and actual exit status as one identified attempt; do not reuse a shared error log.",
      command: "mariadbd --defaults-file=/etc/database.cnf --wsrep-recover --user=dbadmin --datadir=/srv/database --wsrep-data-home-dir=/srv/provider --disable-log-error",
      argv: ["mariadbd", "--defaults-file=/etc/database.cnf", "--wsrep-recover", "--user=dbadmin", "--datadir=/srv/database", "--wsrep-data-home-dir=/srv/provider", "--disable-log-error"],
      sql: false, runs_on: "galera-2", writes: true, privileged: true, needs: null, runnable: true, runnable_reason: null,
      attempt_id: "1Z-q6uO3i7ZB_8ugB-RpmQ",
      paste_envelope: 'mariadbd --defaults-file=/etc/database.cnf --wsrep-recover --user=dbadmin --datadir=/srv/database --wsrep-data-home-dir=/srv/provider --disable-log-error; echo "myflames-attempt 1Z-q6uO3i7ZB_8ugB-RpmQ exit=$?"' },
    { id: "bootstrap", purpose: "Bootstrap the selected stopped mariadb.service instance once using its verified helper.",
      command: "galera_new_cluster", argv: ["galera_new_cluster"], sql: false, runs_on: "galera-2", writes: true, privileged: true, needs: null,
      requires_ack: "no_separate_bootstrap", acknowledgement: GALERA_ACK, runnable: true, runnable_reason: null },
    { id: "read_grastate", purpose: "Read grastate.dat from the provider directory; a running server needs a current SQL position.",
      command: "cat -- /srv/provider/grastate.dat", argv: ["cat", "--", "/srv/provider/grastate.dat"], sql: false, runs_on: "galera-2",
      writes: false, privileged: true, needs: null, runnable: false,
      runnable_reason: "cat is not one of the programs myflames runs over SSH." },
  ] };
const GRASTATE_PASTE = [
  "# GALERA saved state",
  "version: 2.1",
  `uuid:    ${GALERA_STATE_UUID}`,
  "seqno:   1234",
  "safe_to_bootstrap: 1",
].join("\n");
const GVWSTATE_PASTE = [
  `my_uuid: ${GALERA_STATE_UUID}`,
  "#vwbeg",
  `view_id: 3 ${GALERA_STATE_UUID} 47`,
  "bootstrap: 0",
  `member: ${GALERA_STATE_UUID} 0`,
  "member: 8c3f2a10-cc93-11f1-9c44-1a2b3c4d5e6f 0",
  "member: a57a5d64-cc92-11f1-9569-7fa5350ac23b 0",
  "#vwend",
].join("\n");
GUIDE_MOCKS.set("galera-recovery", () => ({
  ...groupMocks(),
  "/api/profiles/list": () => ok({ items: GALERA_PROFILES,
    secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } }),
  "/api/connect": (body) => {
    const name = typeof body.group_name === "string" ? body.group_name.trim() : "";
    if (name !== "galera") return { status: 400, body: { error: "No saved connection belongs to this topology." } };
    const members = GALERA_PROFILES.filter((p) => p.group === "galera");
    const active = members.find((m) => m.id === body.active_member_profile_id) || members[0];
    return ok({
      version: "11.8.9", engine: "mariadb", flavor: "mariadb", product: "MariaDB",
      databases: [], schemas: [],
      group_connection: {
        group_name: "galera",
        effective_safety: { type: "production", read_only: false },
        active_member_profile_id: active.id,
        primary_profile_id: null,
        members: members.map((m) => ({
          profile_id: m.id, profile_name: m.name, host: m.host, port: m.port,
          safety: { type: m.type, read_only: false }, server_uuid: null,
          role: null, state: null, reachable: true,
        })),
      },
    });
  },
  "/api/live/cluster": () => ok({ ...galeraClusterReport,
    connection_group: { name: "galera", read: [], suggestions: [], join: [] } }),
  // The whole-cluster read on Cluster open: the other nodes are down.
  "/api/live/cluster/peers": () => ok({
    schema: "galera-peers-1.0", available: true, read_at: "2026-10-14T16:25:40Z", kind: "galera",
    active_profile_id: "g-1",
    peers: [
      { profile_id: "g-1", profile_name: "galera-1", member_key: null, member_name: null, node_uuid: null,
        duplicate_of: null, outcome: "skipped_active", message: "This saved connection is the connection in use; its state is in the report above.",
        state: null, cluster_status: null, last_committed: null, metrics: null, version: null, provider_version: null, desync: null,
        read_at: null, behind: null, incomplete: [], findings: [], notes: [] },
      ...[["g-2", "galera-2"], ["g-3", "galera-3"]].map(([id, name]) => ({
        profile_id: id, profile_name: name, member_key: null, member_name: null, node_uuid: null,
        duplicate_of: null, outcome: "failed", message: "This saved connection could not be read.",
        state: null, cluster_status: null, last_committed: null, metrics: null, version: null, provider_version: null, desync: null,
        read_at: null, behind: null, incomplete: [], findings: [], notes: [] })),
    ],
    findings: [], notes: ["Each node's state read through its own saved connection."] }),
  // The health window cannot be measured on a non-Primary component.
  "/api/live/cluster/window": { status: 400, body: { error: "The health window could not be measured: this node is not in the Primary component." } },
  "/api/ssh/connections/list": () => ok({ connections: [], known_hosts_file: "/tmp/known_hosts" }),
  "/api/live/cluster/recovery/collect": () => ok(galeraCollectReport),
  "/api/live/cluster/recovery/evidence": (body) => {
    if (body.kind === "grastate_paste") return ok(galeraGrastateReport);
    if (body.kind === "gvwstate_paste") return ok(galeraComparedReport);
    if (body.kind === "inventory_complete") return ok(galeraReadyReport);
    if (body.kind === "ack") return ok({ ...galeraReadyReport, acknowledged: true });
    return ok(galeraReadyReport);
  },
  "/api/live/cluster/recovery/commands": () => ok(GALERA_COMMANDS),
}));
/** Set a React-controlled textarea's value as one paste. */
async function pasteEvidenceText(page, selector, text) {
  await page.$eval(selector, (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }, text);
}
GUIDES.push(
  ["galera-recovery", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/ClusterRecovery.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await openConnectionPicker(page);
    await page.waitForSelector('.picker-panel .group-connection-row[data-group="galera"]', { visible: true });
    await rec.caption("Open topology galera");
    await page.click('button[aria-label="Open topology galera"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology galera · 3 servers"));
    await rec.caption("");
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("Cluster");
    await openPlace(h, "cluster");
    const view = '.server-view[data-view="cluster"]';
    await page.waitForSelector(`${view} .cluster-recovery-open`, { visible: true, timeout: 15000 });
    await rec.caption("");
    await rec.hold(1800);
    await rec.caption("Recovery advisor…");
    await page.click(`${view} .cluster-recovery-open`);
    await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-nodes", { timeout: 15000 });
    await rec.caption("Collect evidence");
    await rec.hold(3000);
    await rec.caption("galera-2: Paste… grastate.dat");
    await clickText(page, 'dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button', "Paste…");
    await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-paste textarea");
    await pasteEvidenceText(page, "dialog.cluster-recovery[open] .cluster-recovery-paste textarea", GRASTATE_PASTE);
    await rec.hold(1600);
    await rec.caption("Send");
    await clickText(page, "dialog.cluster-recovery[open] .cluster-recovery-paste button", "Send");
    await page.waitForFunction(() => document.querySelector('dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-position')?.textContent.includes("1234"));
    await rec.hold(1500);
    await rec.caption("galera-2: Paste… gvwstate.dat");
    await clickText(page, 'dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button', "Paste…");
    await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-paste select");
    await page.select("dialog.cluster-recovery[open] .cluster-recovery-paste select", "gvwstate_paste");
    await pasteEvidenceText(page, "dialog.cluster-recovery[open] .cluster-recovery-paste textarea", GVWSTATE_PASTE);
    await rec.hold(1400);
    await rec.caption("Send");
    await clickText(page, "dialog.cluster-recovery[open] .cluster-recovery-paste button", "Send");
    await page.waitForFunction(() => document.querySelector('dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-verdict')?.textContent.startsWith("Most advanced"));
    await rec.hold(1800);
    await rec.caption("These are all the nodes of this cluster");
    await page.click("dialog.cluster-recovery[open] .cluster-recovery-inventory input");
    await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-ready", { timeout: 10000 });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("galera-2: Show commands");
    await clickText(page, 'dialog.cluster-recovery[open] .cluster-recovery-node[data-node=galera-2] .cluster-recovery-node-actions button', "Show commands");
    await page.waitForSelector("dialog.cluster-recovery-chooser[open]", { timeout: 10000 });
    await rec.hold(1800);
    await rec.caption("Apply");
    await page.click("dialog.cluster-recovery-chooser[open] .sheet-buttons button.primary");
    await page.waitForSelector("dialog.cluster-recovery[open] .cluster-recovery-commands", { timeout: 10000 });
    await page.evaluate(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-commands")?.scrollIntoView({ block: "start" }));
    await rec.caption("");
    await rec.hold(2600);
    await rec.caption("acknowledge: no separate bootstrap");
    await page.click("dialog.cluster-recovery[open] .cluster-recovery-ack input");
    await page.waitForFunction(() => document.querySelector("dialog.cluster-recovery[open] .cluster-recovery-ack input")?.checked === true);
    await rec.caption("");
    await rec.hold(1800);
  }],
);
// ==== slot G5 end ====

// ==== slot G6 start: server: automatic capture, Full analysis ====
// Capture when… (guide: health-capture-when): the watch of health.mjs, one
// calm check then a tripped one (a 47 s InnoDB row lock wait), then the
// capture's three reads. The save and the Investigations place go to the real
// store-backed server, as in health.mjs.
const g6Sessions = await load("sessions-mysql-8.4.json");
const g6Innodb = await load("innodb-mysql-8.4.json");
const g6Locks = await load("locks-mysql-8.4.json");
const G6_WATCH_CALM = {
  schema_version: "watch-1.0", engine: "mysql", server_version: "8.4.11",
  threads_running: 4,
  longest_statement: { id: 42, seconds: 2, user: "app", db: "shop" },
  longest_lock_wait: null,
  read_at: "2026-10-14T16:26:05Z", reason: null, errors: {}, notes: [],
};
const G6_WATCH_TRIP = {
  ...G6_WATCH_CALM,
  longest_lock_wait: { id: 87, seconds: 47 },
  read_at: "2026-10-14T16:26:12Z",
};
GUIDE_MOCKS.set("health-capture-when", () => {
  const watchQueue = [{ ...G6_WATCH_CALM }, { ...G6_WATCH_TRIP }];
  return {
    "/api/live/watch": () => ok(watchQueue.shift() || G6_WATCH_CALM),
    "/api/live/sessions": ok(g6Sessions),
    "/api/live/innodb": ok(g6Innodb),
    "/api/live/locks": ok(g6Locks),
  };
});
// Full analysis (guide: server-full-analysis): the report replay of
// tuning-browser.mjs, with the no-password account check a problem so the
// grade caps at C, as its capped case does.
const g6Report = await load("report-mysql-8.4.json");
Object.assign(g6Report.findings.find((f) => f.id === "checks.no_password"), { status: "problem", headline: "1" });
GUIDE_MOCKS.set("server-full-analysis", () => ({
  "/api/live/report": ok(g6Report),
}));
GUIDES.push(
  ["health-capture-when", ["apps/workspace/src/Health.tsx", "apps/workspace/src/health.css", "apps/workspace/src/Library.tsx"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="health"]';
    await rec.caption("Server > Health");
    await h.server();
    await useDev(h, rec);
    await refreshForConnection(h, "health");
    await page.waitForSelector(`${view} .summary-line`, { visible: true });
    await rec.caption("");
    await rec.hold(1200);
    await rec.caption("Capture when…");
    await page.locator(`${view} button ::-p-text(Capture when…)`).click();
    await page.waitForSelector(`${view} .capture-when-form`, { visible: true });
    await rec.caption("");
    await rec.hold(1600);
    await rec.caption("tick A row lock wait older than 10 s");
    await page.click(`${view} .capture-when-conditions .capture-when-row:nth-child(2) input[type=checkbox]`);
    await rec.hold(900);
    await rec.caption("check every 5 s");
    await page.select(`${view} .capture-when-form select[aria-label="Check interval"]`, "5");
    await rec.hold(900);
    await rec.caption("Start");
    await page.locator(`${view} .capture-when-form button ::-p-text(Start)`).click();
    await page.waitForFunction((sel) => /Watching: checked [1-9]/.test(document.querySelector(sel)?.textContent || ""),
      {}, `${view} .health-watch-status`);
    await rec.caption("watching while Health is on screen");
    await rec.hold(2400);
    await rec.caption("a row lock wait of 47 s fires the capture");
    await page.waitForFunction((sel) => /Saved capture\./.test(document.querySelector(sel)?.textContent || ""),
      { timeout: 25000 }, `${view} .health-watch-status`);
    await rec.caption("");
    await rec.hold(2200);
    await rec.caption("Open investigation");
    await page.locator(`${view} .health-watch-status button ::-p-text(Open investigation)`).click();
    await page.waitForSelector(".library-detail h2", { visible: true });
    await page.waitForSelector(".library-evidence [data-evidence-id]", { visible: true });
    assert.match(await page.$eval(".library-detail h2", (e) => e.textContent), /^Capture: row lock wait 47 s on Dev MySQL/);
    await rec.caption("");
    await rec.hold(3200);
  }],
  ["server-full-analysis", ["apps/workspace/src/Tuning.tsx", "apps/workspace/src/tuningRules.ts", "apps/workspace/src/Report.tsx",
    "apps/workspace/src/tuning.css", "apps/workspace/src/report.css"], async (h, rec) => {
    const { page } = h;
    // Setup: a Health read on the connection, so the Scorecard opens with
    // measured checks; the grade itself comes from the run recorded below.
    await h.server();
    await useDev(h, rec);
    await refreshForConnection(h, "health");
    await page.waitForSelector('.server-view[data-view="health"] .summary-line', { visible: true });
    await rec.restart();
    await rec.caption("Tuning");
    await page.click('.main-nav button[data-place="tuning"]');
    await page.waitForSelector(".server-view[data-view=tuning] .tuning", { visible: true });
    await page.waitForFunction(() => /^\d+$/.test(document.querySelector(".tuning-score-number")?.firstChild?.textContent || ""));
    await rec.caption("");
    await rec.hold(2400);
    await rec.caption("filter: Not measured");
    await page.click('.tuning-filters .segmented button[data-value="unknown"]');
    await page.waitForSelector('.tuning-check[data-check="no_password"]', { visible: true });
    await rec.hold(1800);
    await rec.caption("filter: Needs attention");
    await page.click('.tuning-filters .segmented button[data-value="attention"]');
    await page.waitForSelector('.tuning-check[data-check="buffer_pool"]', { visible: true });
    await rec.hold(1200);
    await rec.caption("select the buffer pool check");
    await h.select('.tuning-check[data-check="buffer_pool"]');
    await rec.caption("");
    await rec.hold(2600);
    await rec.caption("Full analysis");
    await h.fullAnalysis();
    await rec.hold(900);
    await rec.caption("Run full analysis");
    await page.click('.server-view[data-view=tuning] [data-action=run-analysis]');
    await page.waitForSelector("#tuning-panel-analysis .report-look", { visible: true, timeout: 25000 });
    await rec.caption("Look at first");
    await rec.hold(3000);
    await rec.caption("Export > HTML");
    await page.click('.server-view[data-view=tuning] button[aria-label="Export the full analysis"]');
    await page.waitForSelector('.export-menu-items [role="menuitem"][data-format="html"]', { visible: true });
    await rec.hold(800);
    await page.click('.export-menu-items [role="menuitem"][data-format="html"]');
    await page.waitForFunction(() => [...document.querySelectorAll('.server-view[data-view=tuning] [role="status"]')]
      .some((e) => /^Saved \S/.test(e.textContent || "")), { timeout: 15000 });
    await rec.caption("");
    await rec.hold(1600);
    await rec.caption("the grade once the report is measured");
    await page.click("#tuning-tab-scorecard");
    await page.waitForFunction(() => /^Grade [A-F]$/.test(document.querySelector(".tuning-grade")?.textContent || ""));
    await rec.caption("");
    await rec.hold(3200);
  }],
);
// ==== slot G6 end ====

// ==== slot G7 start: server: upgrade check, dump and restore, Get MySQL Shell ====
// maintenance-upgrade-dump mirrors maintenance.mjs: the lifecycle tools, the
// MySQL Shell upgrade report (upgrade-shell-8.0.46-to-8.4.0.json), the release
// targets, the dump plan with its review token, and the job running then done.
// get-mysql-shell mirrors client-tools.mjs's managed Shell section: nothing
// usable found, a download job steered by its status polls, done, and the
// re-read client tools list naming the copy Downloaded by myflames. The
// download job endpoints are mocked; nothing is ever downloaded.
// The recording's connection is MySQL 8.4.11 with the managed MySQL Shell
// 9.7.0, so the recorded fixtures (server 8.4.3, Shell 9.6.0, a check of
// 8.0.46 for target 8.4.0) are retagged to agree with it: every version,
// version_tuple, path and label.
const g7Retag = (value, pairs) => {
  if (typeof value === "string") {
    let out = value;
    for (const [from, to] of pairs) out = out.split(from).join(to);
    return out;
  }
  if (Array.isArray(value)) {
    const hit = pairs.find(([from]) => from === value.join("."));
    return hit ? hit[1].split(".").map(Number) : value.map((item) => g7Retag(item, pairs));
  }
  if (value && typeof value === "object")
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, g7Retag(item, pairs)]));
  return value;
};
const G7_SERVER = "8.4.11";
// The managed copy the get-mysql-shell guide downloads (G7_PINNED 9.7.0).
const G7_MANAGED_SHELL = { path: "/Users/dba/Library/Application Support/myflames/tools/mysqlsh/bin/mysqlsh",
  origin: "managed", origin_label: "Downloaded by myflames" };
const g7Tools = g7Retag(await load("lifecycle-tools-mysql.json"), [["8.4.3", G7_SERVER], ["9.6.0", "9.7.0"]]);
g7Tools.default_dump_parent = "/Users/dba/maintenance";
Object.assign(g7Tools.tools.mysqlsh, G7_MANAGED_SHELL, { realpath: G7_MANAGED_SHELL.path, installation: null });
for (const copy of g7Tools.copies)
  if (copy.name === "mysqlsh") Object.assign(copy, G7_MANAGED_SHELL, { realpath: G7_MANAGED_SHELL.path, installation: null });
Object.assign(g7Tools.used.shell, { path: G7_MANAGED_SHELL.path, installation: null,
  origin: G7_MANAGED_SHELL.origin, origin_label: G7_MANAGED_SHELL.origin_label });
// The recorded Shell check of 8.0.46 for target 8.4.0, retagged to this
// connection: server 8.4.11, target 9.7.0 (the next LTS, a direct upgrade
// path the installed Shell 9.7.0 can check: lifecycle.py refuses only when
// the source is not older than the Shell or the target is newer than it).
const g7Upgrade = g7Retag(await load("upgrade-shell-8.0.46-to-8.4.0.json"), [["8.0.46", G7_SERVER], ["8.4.0", "9.7.0"]]);
const g7Targets = await load("lifecycle-upgrade-targets-mysql-8.4.json");
g7Targets.server.version = G7_SERVER;
// upgrade_paths skips releases at or below the server; with Shell 9.7.0 every
// offered target is checkable (check[:2] <= shell[:2]).
const g7Tuple = (v) => v.split(".").map(Number);
const g7Newer = (a, b) => g7Tuple(a).some((n, i) => n !== g7Tuple(b)[i]) &&
  g7Tuple(a).reduce((d, n, i) => (d === 0 ? Math.sign(n - g7Tuple(b)[i]) : d), 0) > 0;
g7Targets.targets = g7Targets.targets
  .filter((t) => g7Newer(t.check_version, G7_SERVER))
  .map((t) => ({ ...t, shell: { ok: true, needs: null } }));
const g7DumpPlan = g7Retag(await load("lifecycle-plan-dump.json"), [["8.4.3", G7_SERVER]]);
g7DumpPlan.review_token = "review-dump";
const g7JobRunning = g7Retag(await load("lifecycle-job-dump-running.json"), [["8.4.3", G7_SERVER]]);
const g7JobDone = g7Retag(await load("lifecycle-job-dump-done.json"), [["8.4.3", G7_SERVER]]);
const g7Job = (base, extraFields = {}) => ({ ...structuredClone(base), id: "job-1",
  started_on: { host: "dev.example", port: 3306 }, owner_match: "endpoint", ...extraFields });
GUIDE_MOCKS.set("maintenance-upgrade-dump", () => {
  let statusPolls = 0;
  return {
    "/api/lifecycle/tools": ok(g7Tools),
    "/api/lifecycle/jobs": ok({ schema_version: "lifecycle-jobs-1.0", jobs: [], scope_denied: false }),
    "/api/lifecycle/upgrade-targets": { ...ok(g7Targets), delay: 50 },
    "/api/lifecycle/upgrade-check": { ...ok(g7Upgrade), delay: 400 },
    "/api/files/local/list": (body) => ok({ path: body.path || "/Users/dba", home: "/Users/dba", entries: [], transfers: false }),
    "/api/files/local/reveal": (body) => ok({ revealed: body.path }),
    // The plan answers the request: a Whole instance dump (no schemas) reads
    // as --all-databases, as lifecycle.py's _dump_args builds it.
    "/api/lifecycle/prepare": (body) => {
      const plan = structuredClone(g7DumpPlan);
      if (!body.schemas?.length) {
        plan.request = { ...plan.request, directory: body.directory, schemas: [], tables: [] };
        plan.target = body.directory;
        plan.commands = ["mysqldump --defaults-file=<0600 file> --single-transaction --quick --routines --events --triggers --hex-blob --add-drop-table --set-gtid-purged=OFF --all-databases > " + body.directory + "/dump.sql"];
      }
      return { ...ok(plan), delay: 300 };
    },
    "/api/lifecycle/start": { ...ok(g7Job(g7JobRunning)), delay: 200 },
    // Two running polls (25%), then the done snapshot with its verification.
    "/api/lifecycle/status": () => {
      statusPolls += 1;
      return ok(statusPolls < 3
        ? g7Job(g7JobRunning, { elapsed_s: 20 + statusPolls * 30 })
        : g7Job(g7JobDone, { elapsed_s: 91 }));
    },
    "/api/lifecycle/cancel": ok(g7Job(g7JobRunning, { state: "cancelled" })),
  };
});
const G7_PINNED = { version: "9.7.0", size: 157547585, license: "GPL-2.0-only WITH Universal-FOSS-exception-1.0",
  license_url: "https://www.mysql.com/about/legal/licensing/oem/", downloads_url: "https://dev.mysql.com/downloads/shell/9.7.html" };
const G7_INSTALLED = { path: "/Users/dba/Library/Application Support/myflames/tools/mysqlsh/bin/mysqlsh", version: "9.7.0",
  origin: "managed", origin_label: "Downloaded by myflames" };
GUIDE_MOCKS.set("get-mysql-shell", () => {
  let job = null;
  let polls = 0;
  const snapshot = () => ok({ schema_version: "managed-shell-status-1.0", supported: true, unsupported_reason: null,
    platform: "darwin-arm64", pinned: G7_PINNED, installed: job?.state === "done" ? G7_INSTALLED : null, job });
  // The status poll advances the mocked job: 12%, 33%, 58%, 81%, then the
  // checksum step (four polls) and the install step (three), then done. No
  // bytes are ever downloaded.
  const advance = () => {
    if (!job) return;
    if (job.state === "downloading") {
      polls += 1;
      if (polls >= 6) { job = { ...job, state: "verifying" }; polls = 0; }
      else job = { ...job, received: Math.round((G7_PINNED.size * [0, 12, 33, 58, 81][Math.min(polls, 4)]) / 100), elapsed_s: 0.4 * polls };
    } else if (job.state === "verifying") {
      polls += 1;
      if (polls >= 4) { job = { ...job, state: "installing" }; polls = 0; }
    } else if (job.state === "installing") {
      polls += 1;
      if (polls >= 3) { job = { ...job, state: "done" }; polls = 0; }
    }
  };
  return {
    // Nothing usable on this computer: no installations, no shells.
    "/api/client/tools": () => ok({ schema_version: "client-tools-1.0", installations: [], skipped: [],
      shells: job?.state === "done" ? [G7_INSTALLED] : [],
      choice: { mysql: { path: null, installation: null, error: null }, mariadb: { path: null, installation: null, error: null } } }),
    "/api/client/shell/status": () => { advance(); return snapshot(); },
    "/api/client/shell/install": () => {
      if (!job || !["downloading", "verifying", "installing"].includes(job.state)) {
        job = { id: "0".repeat(31) + "1", state: "downloading", version: "9.7.0", received: 0,
          total: G7_PINNED.size, elapsed_s: 0.2, error: null, cleaning: false };
        polls = 0;
      }
      return snapshot();
    },
    "/api/client/shell/cancel": () => { if (job) job = { ...job, state: "cancelled" }; return snapshot(); },
  };
});
/** Set the Maintenance form field whose label is *label* to *value*. */
async function g7Field(page, view, label, value) {
  const handle = await page.waitForSelector(`${view} .ops-field label ::-p-text(${label}), ${view} label.ops-field ::-p-text(${label}), ${view} .form-row > label ::-p-text(${label})`);
  const input = await handle.evaluateHandle((span) => span.closest("label").control || span.closest("label").querySelector("input"));
  await input.click({ count: 3 });
  await page.keyboard.press("Backspace");
  if (value) await input.type(value, { delay: 30 });
  await handle.dispose();
  await input.dispose();
}
GUIDES.push(
  ["maintenance-upgrade-dump", ["apps/workspace/src/Maintenance.tsx", "apps/workspace/src/OpsShared.tsx", "apps/workspace/src/ops.css", "apps/workspace/src/opsApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="maintenance"]';
    const sheet = "dialog.ops-confirm[open]";
    await rec.caption("Server > Maintenance");
    await h.server();
    await useDev(h, rec);
    await h.view("maintenance");
    await page.waitForSelector(`${view} [data-row-key^="tool:"]`, { visible: true });
    await rec.restart();
    await rec.caption("Tools on this computer");
    await rec.hold(2800);
    await rec.caption("Upgrade check");
    await clickText(page, `${view} .segmented button`, "Upgrade check");
    await page.waitForSelector(`${view} select[aria-label="Target version"]`);
    await rec.hold(1200);
    await rec.caption("Target version: Other version…");
    await page.select(`${view} select[aria-label="Target version"]`, "custom");
    await rec.caption("Exact version: 9.7.0");
    await g7Field(page, view, "Exact version", "9.7.0");
    await rec.hold(900);
    await rec.caption("Check upgrade");
    await clickText(page, `${view} .ops-actions button`, "Check upgrade");
    await page.waitForSelector(`${view} [data-row-key^="finding:"]`, { timeout: 15000 });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("select the first finding");
    await h.select(`${view} [data-row-key="finding:0"]`);
    await rec.hold(2200);
    // The finding opens its detail page; go back before switching section.
    if (await page.$(`${view} .detail-back`)) await page.click(`${view} .detail-back`);
    await page.evaluate(() => window.scrollTo({ top: 0, left: 0, behavior: "instant" }));
    await page.waitForFunction((v) => [...document.querySelectorAll(`${v} .segmented button`)]
      .some((b) => b.textContent.trim() === "Dump" && b.getClientRects().length), {}, view);
    await rec.caption("Dump");
    await clickText(page, `${view} .segmented button`, "Dump");
    await page.waitForFunction((v) => !!document.querySelector(`${v} .ops-folder-input input`)?.value, {}, view);
    await rec.hold(1000);
    await rec.caption("Scope: Whole instance; the output folder");
    await page.click(`${view} .ops-folder-input input`, { count: 3 });
    await page.keyboard.type("/Users/dba/maintenance/backup", { delay: 12 });
    await rec.hold(1200);
    await rec.caption("Start dump…");
    await page.$eval(`${view} .ops-actions button`, (e) => e.scrollIntoView({ block: "center" }));
    await clickText(page, `${view} .ops-actions button`, "Start dump");
    await page.waitForSelector(sheet);
    await page.waitForFunction((s) => /mysqldump /.test(document.querySelector(`${s} .ops-commands code`)?.textContent || ""), {}, sheet);
    await rec.caption("the reviewed command");
    await rec.hold(3800);
    await rec.caption("confirm");
    await page.click(`${sheet} .sheet-actions button:last-of-type`);
    await page.waitForSelector(`${view} .ops-job[data-job=job-1][data-state=running]`, { timeout: 10000 });
    await rec.caption("the job's progress");
    await rec.hold(2000);
    await page.waitForSelector(`${view} .ops-job[data-job=job-1][data-state=done]`, { timeout: 15000 });
    await rec.caption("Completed; the folder was opened");
    await rec.hold(2800);
    await rec.caption("");
  }],
  ["get-mysql-shell", ["apps/workspace/src/ClientTools.tsx", "apps/workspace/src/clientToolsApi.ts", "apps/workspace/src/clientToolsText.ts", "apps/workspace/src/client-missing.css", "apps/workspace/src/SettingsPage.tsx"], async (h, rec) => {
    const { page } = h;
    const dialog = "dialog.client-tools-dialog";
    const shellSection = `${dialog} [data-shell-section]`;
    await rec.restart();
    await rec.hold(1000);
    await rec.caption("⌘,");
    await press(page, "Meta", ",");
    await page.waitForSelector(".settings-page .source-item", { visible: true });
    await rec.hold(1200);
    await rec.caption("Client tools");
    await page.locator(".settings-page .source-item ::-p-text(Client tools)").click();
    await page.waitForFunction(() => [...document.querySelectorAll(".settings-panel button")]
      .some((b) => b.textContent.trim() === "Client tools…" && b.getClientRects().length));
    await rec.hold(1000);
    await rec.caption("Client tools…");
    await clickButton(page, "Client tools…", ".settings-panel ");
    await page.waitForSelector(`${dialog}[open]`);
    await page.waitForSelector(`${shellSection} .managed-shell-actions .action-button`);
    await page.$eval(shellSection, (e) => {
      const d = e.closest("dialog");
      if (d) d.scrollTop = Math.max(0, e.offsetTop - 120);
    });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("Get MySQL Shell");
    await clickButton(page, "Get MySQL Shell", `${shellSection} `);
    await page.waitForSelector(`${shellSection} progress`);
    await page.waitForFunction(() => /from Oracle: 33%/.test(document.querySelector("[data-shell-section]")?.textContent || ""), { timeout: 10000 });
    await rec.caption("downloading; Stop cancels");
    await rec.hold(1200);
    await page.waitForFunction(() => /Checking the SHA-256 checksum/.test(document.querySelector("[data-shell-section]")?.textContent || ""), { timeout: 10000 });
    await rec.caption("checksum and archive verified");
    await rec.hold(1800);
    await page.waitForFunction(() => /MySQL Shell 9\.7\.0 is ready\./.test(document.querySelector("[data-shell-section]")?.textContent || ""), { timeout: 10000 });
    await rec.caption("MySQL Shell 9.7.0 is ready.");
    await rec.hold(2600);
    // The install re-read the tools list: the copy shows under Found on this computer.
    await page.$eval(`${dialog} .client-tools-shells`, (e) => e.scrollIntoView({ block: "center" })).catch(() => {});
    await rec.hold(2000);
    await rec.caption("close the dialog");
    await page.click(`${dialog} button[aria-label="Close dialog"]`);
    await page.waitForFunction(() => !document.querySelector("dialog.client-tools-dialog"));
    await rec.caption("");
    await rec.hold(1200);
  }],
);
// ==== slot G7 end ====

// ==== slot G8 start: plans and files: hidden literals report, schema version, file transfer ====

// Schema versions (guide: schema-version-save): the saved version of the shop
// database on Dev MySQL, built by the Python package (validate_snapshot and
// version_summary), so counts, checksum and coverage are real.
let g8SchemaMade = null;
const g8SchemaFixtures = () => {
  if (!g8SchemaMade) {
    g8SchemaMade = JSON.parse(execFileSync(process.env.PYTHON || "python3", ["-c", `
import json
from myflames import schema_versions as sv

def table(name, ddl, cols):
    return {'type': 'table', 'name': name, 'ddl': ddl,
            'columns': {c: [None, None] for c in cols}}

snap = {
    'schema_version': 'schema-snapshot-1.0',
    'taken_at': '2026-10-14T16:26:00Z',
    'database': 'shop',
    'server': {'engine': 'mysql', 'flavor': 'mysql', 'server_product': 'MySQL',
               'server_version': '8.4.11', 'hostname': 'dev.example', 'host': 'dev.example',
               'port': 3306, 'lower_case_table_names': '0'},
    'connection': {'profile_name': 'Dev MySQL'},
    'coverage': {kind: {'state': 'complete', 'reason': ''} for kind in ('tables', 'routines', 'triggers', 'events')},
    'objects': [
        {'type': 'database', 'name': 'shop', 'ddl': 'CREATE DATABASE shop DEFAULT CHARACTER SET utf8mb4'},
        table('customers', """CREATE TABLE customers (
  id bigint unsigned NOT NULL AUTO_INCREMENT,
  name varchar(100) NOT NULL,
  email varchar(255) DEFAULT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB""", ['id', 'name', 'email']),
        table('orders', """CREATE TABLE orders (
  id bigint unsigned NOT NULL AUTO_INCREMENT,
  customer_id bigint unsigned NOT NULL,
  status varchar(20) NOT NULL,
  total decimal(10,2) NOT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY (id),
  KEY customer_id (customer_id)
) ENGINE=InnoDB""", ['id', 'customer_id', 'status', 'total', 'created_at']),
        table('order_items', """CREATE TABLE order_items (
  order_id bigint unsigned NOT NULL,
  product_id bigint unsigned NOT NULL,
  quantity int NOT NULL,
  price decimal(10,2) NOT NULL,
  PRIMARY KEY (order_id, product_id)
) ENGINE=InnoDB""", ['order_id', 'product_id', 'quantity', 'price']),
        table('products', """CREATE TABLE products (
  id bigint unsigned NOT NULL AUTO_INCREMENT,
  name varchar(100) NOT NULL,
  price decimal(10,2) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB""", ['id', 'name', 'price']),
    ],
    'notes': [],
}
snap = sv.validate_snapshot(snap)
item = {'id': 'b' * 32, 'saved_at': '2026-10-14T16:26:00Z', 'source_key': sv.source_key(snap),
        'number': 1, 'name': 'release 42', 'note': ''}
item.update(sv.version_summary(snap))
print(json.dumps({'item': item, 'snapshot': snap}))
`], { cwd: root, maxBuffer: 64 * 1024 * 1024 }).toString());
  }
  return g8SchemaMade;
};

GUIDE_MOCKS.set("schema-version-save", () => {
  let saved = [];
  return {
    "/api/schema-versions/list": () => ok({ schema_version: "schema-version-list-1.0", items: saved }),
    "/api/schema-versions/save": (body) => {
      const made = g8SchemaFixtures();
      const item = { ...made.item, database: body.database, name: body.name || made.item.name, note: body.note || "" };
      saved = [item];
      return { ...ok(item), delay: 400 };
    },
    "/api/schema-versions/get": (body) => {
      const found = saved.find((v) => v.id === body.id) || saved[0];
      return ok({ ...found, snapshot: g8SchemaFixtures().snapshot });
    },
  };
});

// File transfer (guide: file-transfer): every SFTP endpoint is mocked (the
// listing trees, the host-key scan and trust, the download job and its
// progress), as files-browser.mjs keeps its in-memory backend. The download
// lands mysql-error.log in This computer when the job finishes.
const G8_T = Math.floor(Date.parse(CLOCK) / 1000);
const g8Dir = (name, mtime = G8_T - 86400) => ({ name, kind: "dir", is_dir: true, size: 4096, mtime, mode: 0o40755 });
const g8File = (name, size, mtime = G8_T - 3600) => ({ name, kind: "file", is_dir: false, size, mtime, mode: 0o100644 });
const G8_ERROR_LOG = 96 * 1024 * 1024;

GUIDE_MOCKS.set("file-transfer", () => {
  let saved = null;
  let trusted = false;
  let landed = false;
  let job = null;
  const steps = [
    { state: "running", phase: "transferring", started_at: CLOCK, bytes_done: 24 * 1024 * 1024, rate_bps: 12 * 1024 * 1024, eta_s: 6 },
    { state: "running", phase: "transferring", bytes_done: 65 * 1024 * 1024, rate_bps: 12 * 1024 * 1024, eta_s: 3 },
    { state: "finished", phase: null, bytes_done: G8_ERROR_LOG, files_done: 1, rate_bps: 0, eta_s: null, finished_at: CLOCK,
      items: [{ source: "/home/dba/mysql-error.log", target: "/Users/lab/mysql-error.log", bytes: G8_ERROR_LOG, done: G8_ERROR_LOG, state: "finished", error: null }] },
  ];
  return {
    "/api/ssh/connections/list": () => ok({ connections: saved ? [saved] : [], known_hosts_file: "/Users/lab/.myflames/known_hosts" }),
    "/api/ssh/hosts": ok({ hosts: [], ssh_found: true, message: "" }),
    "/api/ssh/keys": ok({ keys: [] }),
    // The real backend checks host keys strictly (sftp.py): the first test of
    // an unknown host fails with host_key_unknown, which turns the sheet into
    // the trust step; the retest after Trust and connect succeeds.
    "/api/ssh/connections/test": () => trusted
      ? { ...ok({ ok: true, home: "/home/dba", elapsed_ms: 240 }), delay: 300 }
      : { status: 400, body: { error: "dev.example is not a trusted host yet.", code: "host_key_unknown" }, delay: 300 },
    "/api/ssh/connections/save": (body) => {
      saved = { id: "ssh-1", key_path: "", remote_dir: "", local_dir: "", has_secret: false, updated: CLOCK, ...body.connection };
      return ok({ connection: saved });
    },
    "/api/ssh/hostkey/scan": () => ({ ...ok({ host: "dev.example", token: "hk-1", warning: null,
      keys: [{ type: "ssh-ed25519", bits: 256, fingerprint: "SHA256:2o7Kk9Qz1Y0yYd2o8Jt3y5c0m8s1vN6p0r4x7a2b9c1d" }] }), delay: 300 }),
    "/api/ssh/hostkey/trust": () => { trusted = true; return ok({ trusted: true, host: "dev.example" }); },
    "/api/files/remote/list": () => trusted
      ? ok({ path: "/home/dba", home: "/home/dba", entries: [
          g8Dir("backups"), g8Dir("logs"), g8File("my.cnf", 1820, G8_T - 7200),
          g8File("mysql-error.log", G8_ERROR_LOG, G8_T - 60), g8File("slow-queries.log", 12 * 1024 * 1024, G8_T - 1800)] })
      : { status: 400, body: { error: "dev.example is not a trusted host yet.", code: "host_key_unknown" } },
    "/api/files/local/list": () => ok({ path: "/Users/lab", home: "/Users/lab", transfers: true, entries: [
      g8Dir("Desktop"), g8Dir("Documents"), g8Dir("Downloads"),
      ...(landed ? [g8File("mysql-error.log", G8_ERROR_LOG, G8_T)] : []),
      g8File("notes.txt", 2048, G8_T - 86400)] }),
    "/api/files/download": (body) => {
      job = { id: "job-1", ssh: body.ssh, ssh_name: saved?.name || "dba@dev.example", direction: "download",
        state: "queued", phase: null, on_exists: body.on_exists, target_dir: body.local_dir, sources: body.remote_paths,
        files_total: 1, files_done: 0, files_skipped: 0, files_failed: 0, bytes_total: G8_ERROR_LOG, bytes_done: 0,
        rate_bps: 0, eta_s: null, started_at: null, finished_at: null, error: null, error_code: null, current: null,
        items: [{ source: body.remote_paths[0], target: `${body.local_dir}/mysql-error.log`, bytes: G8_ERROR_LOG, done: 0, state: "queued", error: null }],
        items_more: 0, failed_items: [] };
      return ok({ job: structuredClone(job) });
    },
    "/api/files/jobs": () => {
      if (job && steps.length) {
        Object.assign(job, steps.shift());
        if (job.state === "finished") landed = true;
      }
      return ok({ jobs: job ? [structuredClone(job)] : [] });
    },
  };
});

GUIDES.push(
  ["report-hide-literals", ["apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/perf.css", "apps/workspace/src/planDisplay.ts"], async (h, rec) => {
    const { page } = h;
    await openSamplePlan(h);
    await rec.restart();
    await rec.hold(1500);
    await rec.caption("Export in the plan header");
    await page.click('button[aria-label="Export plan"]');
    await page.waitForSelector('.export-menu [data-option="hide-literals"]', { visible: true });
    await page.waitForFunction(() => document.querySelector('.export-menu [data-option="hide-literals"]')?.getAttribute("aria-checked") === "true");
    await rec.caption("Hide literal values: on");
    await rec.hold(2500);
    await rec.caption("choose HTML report");
    await clickButton(page, "HTML report", ".export-menu-items ");
    await page.waitForFunction(() => /Saved sample-plan-report\.html/.test(document.querySelector(".plan-export-status")?.textContent || ""), { timeout: 20000 });
    // "Saved" can show before Chrome moves the finished download into place.
    let report;
    for (let tries = 0; !report && tries < 50; tries += 1) {
      report = (await fs.readdir(h.downloads)).find((f) => f.endsWith("-report.html"));
      if (!report) await pause(200);
    }
    assert.ok(report, "the report was downloaded");
    const html = await fs.readFile(path.join(h.downloads, report), "utf8");
    assert.ok(html.includes("limit ?"), "literals are hidden in the exported report");
    assert.ok(!html.includes("limit 20"), "no literal values in the exported report");
    // The export menu stays open while the report builds; close it for the final frame.
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector(".export-menu [data-option]"));
    await rec.caption("Saved sample-plan-report.html");
    await rec.hold(3000);
    await rec.caption("");
  }],
  ["schema-version-save", ["apps/workspace/src/SchemaVersions.tsx", "apps/workspace/src/schema-versions.css", "apps/workspace/src/schemaVersionsApi.ts"], async (h, rec) => {
    const { page } = h;
    await page.click('.main-nav button[data-place="schema"]');
    await page.waitForSelector(".schema-versions-view .view-empty", { visible: true });
    await chooseConnection(h.page, h.seeded["Dev MySQL"]);
    await page.waitForSelector('.schema-database-filter select option[value="shop"]', { timeout: 10000 });
    await rec.restart();
    await rec.hold(1500);
    await rec.caption("Save version…");
    await clickButton(page, "Save version…", ".schema-versions-view ");
    await page.waitForSelector("dialog[open] select#schema-save-database", { visible: true });
    await rec.hold(1500);
    await rec.caption("Database: shop");
    await page.select("dialog[open] select#schema-save-database", "shop");
    await rec.hold(800);
    await rec.caption("name: release 42");
    await page.click("dialog[open] #schema-save-name");
    await page.keyboard.type("release 42", { delay: 60 });
    await rec.hold(1200);
    await rec.caption("click Save version");
    await clickButton(page, "Save version", "dialog[open] .sheet-actions ");
    await page.waitForFunction(() => !document.querySelector("dialog[open]"), { timeout: 15000 });
    await page.waitForSelector(".schema-versions-view tbody tr", { visible: true });
    await page.waitForFunction(() => /Saved version 1 of shop/.test(document.querySelector(".schema-versions-line")?.textContent || ""), { timeout: 15000 });
    await page.waitForSelector(".view-inspector .schema-inspector-actions", { visible: true, timeout: 10000 });
    await rec.caption("");
    await rec.hold(3500);
  }],
  ["file-transfer", ["apps/workspace/src/FilesPlace.tsx", "apps/workspace/src/SshConnections.tsx", "apps/workspace/src/FileBrowser.tsx",
    "apps/workspace/src/FilePane.tsx", "apps/workspace/src/Transfers.tsx", "apps/workspace/src/filesApi.ts",
    "apps/workspace/src/files-place.css", "apps/workspace/src/files.css"], async (h, rec) => {
    const { page } = h;
    await rec.caption("File transfer");
    await page.click('.main-nav button[data-place="files"]');
    await page.waitForFunction(() => /No SSH connections/.test(document.querySelector(".files-place")?.textContent || ""));
    await rec.restart();
    await rec.hold(1500);
    await rec.caption("New SSH connection");
    await clickButton(page, "New SSH connection", ".files-place ");
    await page.waitForSelector("dialog.ssh-sheet[open]", { visible: true });
    await rec.hold(1200);
    await rec.caption("Start from: Dev MySQL");
    await page.select("dialog.ssh-sheet #ssh-conn-start", `profile:${h.seeded["Dev MySQL"]}`);
    await rec.hold(1000);
    await rec.caption("User: dba");
    await page.click("dialog.ssh-sheet #ssh-conn-user");
    await page.keyboard.type("dba", { delay: 90 });
    await rec.hold(1000);
    await rec.caption("Authentication: SSH agent or keys");
    await rec.hold(1200);
    await rec.caption("Test connection");
    await page.click("dialog.ssh-sheet .ssh-test-button");
    // host_key_unknown turns the sheet itself into the trust step (the form is
    // replaced, no second dialog), with the scanned fingerprint to compare.
    await page.waitForSelector("dialog.ssh-sheet code.hostkey-fingerprint", { visible: true, timeout: 10000 });
    await rec.caption("Trust this server? Compare the fingerprint");
    await rec.hold(3000);
    await rec.caption("Trust and connect");
    await clickButton(page, "Trust and connect", "dialog.ssh-sheet ");
    // After trust the sheet returns to the form and the test runs again on its
    // own; then Save adds the connection and opens its panes.
    await page.waitForFunction(() => /Connected in/.test(document.querySelector("dialog.ssh-sheet .ssh-sheet-status")?.textContent || ""), { timeout: 10000 });
    await rec.hold(1500);
    await rec.caption("Save");
    await page.click("dialog.ssh-sheet .ssh-save-button");
    await page.waitForFunction(() => !document.querySelector("dialog.ssh-sheet[open]"), { timeout: 10000 });
    await page.waitForSelector('[data-side="remote"] [data-name="mysql-error.log"]', { visible: true, timeout: 10000 });
    await page.waitForFunction(() => document.querySelector(".files-identity .status-indicator")?.textContent === "Connected");
    await rec.hold(1500);
    await rec.caption("select mysql-error.log");
    await page.click('[data-side="remote"] .files-grid-body [data-name="mysql-error.log"]');
    await rec.hold(1200);
    await rec.caption("click Download");
    await clickButton(page, "Download", '[data-side="remote"] ');
    await page.waitForSelector('.files-job[data-job="job-1"]', { visible: true });
    await rec.caption("Transfers: the download runs");
    await rec.hold(1800);
    await page.waitForSelector('.files-job[data-job="job-1"][data-state="finished"]', { timeout: 15000 });
    await page.waitForSelector('[data-side="local"] [data-name="mysql-error.log"]', { visible: true });
    await rec.caption("Done: 1 file, 96.0 MiB");
    await rec.hold(3000);
    await rec.caption("");
  }],
);
// ==== slot G8 end ====

// ==== slot G9 start: VillageSQL: Extensions and KNN plans ====
// VillageSQL fixtures: the recorded 0.0.8 extensions report (the .report of
// the perf recording, read the way extensions.mjs reads it) and the recorded
// released 0.0.8 distance-scan plan. explain-knn-8.4-q1-analyze-json-v2.json
// is the same KNN query without the custom index (Limit over Sort over a
// table scan, so no KNN SCAN operator); the guide records
// explain-cidx-8.4-s1-analyze-json-v2.json, whose finite Limit sits directly
// above the custom-index distance scan, so the card shows K=10 inherited. The
// plan header shows the imported file's name, so the guide copies the fixture
// to a throwaway folder as villagesql-nearest-products.json and imports that.
const villageExtensions = JSON.parse(await fs.readFile(
  path.join(root, "test/fixtures/perf/extensions-villagesql-8.4.json"), "utf8")).report;
// Identity the way extensions.mjs and villagesql-identity-unit.mjs establish
// it: the connection check's readiness carries the validated villagesql
// flavor; product or version labels alone never open the Extensions view.
const VILLAGE_READINESS = { engine: "mysql", flavor: "villagesql", product: "VillageSQL",
  version: "8.4.11-villagesql-0.0.8", read_only: false, super_read_only: false,
  performance_schema: true, replica: false, group_member: false, galera_member: false,
  privileges: {}, actions: {}, notes: [], checked_at: CLOCK };
GUIDE_MOCKS.set("villagesql-extensions", () => ({
  "/api/live/readiness": ok(VILLAGE_READINESS),
  "/api/live/extensions": () => ok(structuredClone(villageExtensions)),
}));
GUIDES.push(
  ["villagesql-extensions", ["apps/workspace/src/Extensions.tsx", "apps/workspace/src/extensions.css", "apps/workspace/src/extensionsApi.ts", "apps/workspace/src/serverIdentity.ts"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="extensions"]';
    await rec.caption("Server");
    await h.server();
    await rec.caption("choose Dev MySQL (VillageSQL 0.0.8)");
    await chooseConnection(page, h.seeded["Dev MySQL"]);
    // The connection check stores the validated identity; only then does
    // Setup gain Extensions (extensions.mjs waits on the same record).
    await page.waitForFunction(() => Object.values(JSON.parse(localStorage.getItem("myflames.connectionReadiness.v1") || "{}"))
      .some((entry) => entry && !entry.stale && entry.facts && entry.facts.flavor === "villagesql"));
    await rec.caption("Setup > Extensions");
    await h.view("extensions");
    await page.waitForSelector(`${view} table[aria-label="Extensions"] tbody tr[data-row-key]`, { visible: true, timeout: 15000 });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("select vsql_vector");
    await h.select(`${view} tbody tr[data-row-key="vsql_vector"]`);
    await page.waitForFunction(() => [...document.querySelectorAll(".view-inspector")]
      .some((e) => e.getClientRects().length && /Protocol 6 · Current/.test(e.textContent) && /l2_distance/.test(e.textContent)));
    await rec.caption("");
    await rec.hold(3500);
  }],
  ["villagesql-knn-plan", ["apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/PlanChart.tsx", "apps/workspace/src/ImportPlanDialog.tsx", "apps/workspace/src/perf.css", "apps/workspace/src/planDisplay.ts"], async (h, rec) => {
    const { page } = h;
    await rec.caption("Plans");
    await clickButton(page, "Plans", ".main-nav ");
    await rec.hold(1000);
    await rec.caption("Import plan");
    await clickButton(page, "Import plan", ".plans-bar ");
    await page.waitForSelector("dialog[open] input[type=file]");
    await rec.hold(800);
    await rec.caption("choose the plan file");
    // The plan header names the imported file: copy the recorded fixture to a
    // neutral name first, so no fixture file name shows in the guide.
    const knnFile = path.join(await fs.mkdtemp(path.join(os.tmpdir(), "myflames-howto-knn-")),
      "villagesql-nearest-products.json");
    await fs.copyFile(path.join(root, "test/fixtures/villagesql/explain-cidx-8.4-s1-analyze-json-v2.json"), knnFile);
    await (await page.$("dialog[open] input[type=file]")).uploadFile(knnFile);
    await page.waitForSelector(".plan-screen svg", { visible: true, timeout: 15000 });
    await page.waitForFunction(() => [...document.querySelectorAll(".plan-screen svg")]
      .map((svg) => svg.textContent).join(" ").includes("KNN SCAN"));
    await rec.caption("");
    await rec.hold(2500);
    await rec.caption("select the KNN SCAN card");
    const card = await page.waitForFunction(() =>
      [...document.querySelectorAll(".plan-screen svg text")].find((t) => /KNN SCAN/.test(t.textContent)) || false);
    await card.asElement().click();
    await card.dispose();
    await page.waitForFunction(() => /Up to 10 nearest rows requested/.test(document.body.textContent));
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("Chart view: Flame graph");
    await page.click('.segmented[aria-label="Chart view"] button[data-value="flamegraph"]');
    await page.waitForFunction(() => [...document.querySelectorAll(".plan-screen svg")]
      .map((svg) => svg.textContent).join(" ").includes("KNN SCAN"));
    await rec.caption("");
    await rec.hold(2500);
  }],
);
// ==== slot G9 end ====

// ==== slot G10 start: Connections, Remote management and host actions over SSH ====
// See all your connections (guide: connections-overview), Set up Remote
// management (remote-management-link), Control a database service over SSH
// (service-restart-review) and cluster host actions (cluster-host-actions).
// Saved metadata only: the profiles, SSH connections and Remote management
// links are answered from memory, and the /api/remote/* answers are shaped as
// connections-hub.mjs, remote-service.mjs and cluster.mjs shape them
// (remote-service-1.1, remote-action-plan-1.0). Every review ends with Cancel,
// so no run is ever sent; nothing reaches a server or an SSH host.
const g10Ssh = (id, name, host, user, group) => ({ id, name, host, port: 22, user, auth: "agent", key_path: "",
  has_secret: false, remote_dir: "", local_dir: "", updated: CLOCK, group });
const G10_SSH = [
  g10Ssh("ssh-g1", "galera-1 host", "192.168.80.12", "ops", "galera"),
  g10Ssh("ssh-g2", "galera-2 host", "192.168.80.13", "ops", "galera"),
  g10Ssh("ssh-g3", "galera-3 host", "192.168.80.14", "ops", "galera"),
  g10Ssh("ssh-dev", "dev host", "dev.example", "dba", ""),
];
// The galera nodes' saved identity (record_topology_identity after a Cluster
// read): the cluster kind and name, and each node's wsrep UUID, which is how
// the Cluster place matches a member to its saved connection.
const g10Seen = "2026-10-14T16:20:00Z";
const g10Galera = (id, member) => ({ ...G4_PROFILES.find((p) => p.id === id),
  topology_identity: { cluster_kind: "galera", wsrep_cluster_uuid: g4Healthy.cluster.uuid, cluster_name: g4Healthy.cluster.name,
    wsrep_node_uuid: member.uuid, member_role: "node", recorded_at: g10Seen, cluster_recorded_at: g10Seen } });
const g10Ic = (id, name, host, type, role, uuid) => ({ ...groupBase, id, name, host, type, group: "mf-ic",
  topology_identity: { server_uuid: uuid, cluster_kind: "innodb_cluster", cluster_id: "mf-ic-cluster", cluster_name: "mfcluster",
    gr_group_name: "cccccccc-cccc-cccc-cccc-cccccccccccc", member_role: role, recorded_at: g10Seen, cluster_recorded_at: g10Seen } });
const g10Profiles = () => [
  g10Galera("g4-1", g4m1), g10Galera("g4-2", g4m2), g10Galera("g4-3", g4m3),
  g10Ic("p-ic-1", "db-1", "10.0.0.11", "development", "secondary", g2Uuid["p-ic-1"]),
  g10Ic("p-ic-2", "db-2", "10.0.0.12", "production", "primary", g2Uuid["p-ic-2"]),
  g10Ic("p-ic-3", "db-3", "10.0.0.13", "development", "secondary", g2Uuid["p-ic-3"]),
  { ...groupBase, id: "p-dev", name: "Dev MySQL", host: "dev.example", type: "development", group: "" },
  { ...groupBase, id: "p-prod", name: "Prod MySQL", host: "prod.example", type: "production", group: "" },
];
const G10_GALERA_LINKS = [
  { profile_id: "g4-1", ssh_connection_id: "ssh-g1", unit: "mariadb.service", state: "linked" },
  { profile_id: "g4-2", ssh_connection_id: "ssh-g2", unit: "mariadb.service", state: "linked" },
  { profile_id: "g4-3", ssh_connection_id: "ssh-g3", unit: "mariadb.service", state: "linked" },
];
const G10_DEV_LINK = { profile_id: "p-dev", ssh_connection_id: "ssh-dev", unit: "mysql.service", state: "linked" };
/** The saved metadata every G10 guide reads; *links* answers /api/remote/access/list. */
const g10Metadata = (links) => ({
  "/api/profiles/list": () => ok({ items: g10Profiles(),
    secret_store: { backend: "vault", label: "myflames encrypted vault", available: true } }),
  "/api/connect": g4Connect,
  "/api/ssh/connections/list": () => ok({ connections: structuredClone(G10_SSH), known_hosts_file: "/Users/lab/.myflames/ssh_known_hosts" }),
  "/api/remote/access/list": () => ok({ links: links(), galera_nodes: [] }),
  "/api/review/revoke": () => ok({ revoked: true }),
});
// The service read times of the remote-service fixtures, moved to the
// recordings' frozen day.
const g10Today = (text) => text.replaceAll("2026-12-06T19:59:23+00:00", "2026-10-14T09:12:04+00:00")
  .replaceAll("2026-12-06T20:01:03+00:00", "2026-10-14T16:25:50+00:00");
// Remote management Check on Dev MySQL (remote-service-ready-proved.json for
// the dev host: MySQL, PID from performance_schema, passwordless sudo ready).
const g10DevCheck = JSON.parse(g10Today(JSON.stringify(await load("remote-service-ready-proved.json")))
  .replaceAll("operator", "dba").replaceAll("db1.example", "dev.example").replaceAll("db1-host", "dev host")
  .replaceAll("11111111111111111111111111111111", "ssh-dev").replaceAll("p-db1", "p-dev"));
// Service on galera-2 (remote-service-ready-proved-mariadb.json for the
// galera-2 host) with the remote-service-1.1 actions: Restart and Stop ready,
// Start refused while the service runs.
const g10Unit = "mariadb.service";
const g10Sudoers = `ops ALL=(root) NOPASSWD: /usr/bin/systemctl restart ${g10Unit}, /usr/bin/systemctl start ${g10Unit}, /usr/bin/systemctl stop ${g10Unit}, /usr/bin/systemctl start --no-block ${g10Unit}`;
const g10MariaService = await load("remote-service-ready-proved-mariadb.json");
const g10Service = (() => {
  const base = JSON.parse(g10Today(JSON.stringify(g10MariaService))
    .replaceAll("operator", "ops").replaceAll("db1.example", "192.168.80.13").replaceAll("db1-host", "galera-2 host")
    .replaceAll("11111111111111111111111111111111", "ssh-g2").replaceAll("p-db1", "g4-2"));
  const verb = (v) => ({ status: "ok", detail: `ops can run systemctl ${v} ${g10Unit} through sudo without a password on this host.`, sudoers_line: g10Sudoers });
  return { ...base, schema: "remote-service-1.1", read_at: "2026-10-14T16:25:50+00:00",
    sudo: { ...base.sudo, verbs: { restart: verb("restart"), start: verb("start"), stop: verb("stop") } },
    last_proved: { proved_at: "2026-10-14T16:25:50+00:00", unit: g10Unit, ssh_connection_id: "ssh-g2",
      host_key_fingerprint: "SHA256:Gq3c7Rk2vN8pX1sYwL5mT0aE4dH9jB6uF2zK7oC3iQ8", hostname: "galera-2", valid: true },
    actions: [
      { id: "service_restart", label: "Restart…", scope: "service", danger: true, enabled: true, why_not: null, fix: null, sudoers_line: null,
        description: "Restart this systemd database service via passwordless sudo." },
      { id: "service_stop", label: "Stop…", scope: "service", danger: true, enabled: true, why_not: null, fix: null, sudoers_line: null,
        description: "Stop this systemd database service via passwordless sudo." },
      { id: "service_start", label: "Start…", scope: "service", danger: true, enabled: false, sudoers_line: null,
        why_not: "The database service is already running.", fix: "Use Restart or Stop instead.",
        description: "Start this stopped systemd database service via passwordless sudo." },
    ] };
})();
// The galera nodes' SSH targets and pinned host keys, by saved connection.
const G10_NODES = {
  "g4-1": { name: "galera-1", host: "192.168.80.12", key: "SHA256:Lp8wE2rT6yU1iO9aS3dF7gH4jK0lZ5xC2vB8nM6qW1e", pid: 271 },
  "g4-2": { name: "galera-2", host: "192.168.80.13", key: g10Service.last_proved.host_key_fingerprint, pid: 277 },
  "g4-3": { name: "galera-3", host: "192.168.80.14", key: "SHA256:Zx4cV7bN1mQ9wE3rT6yU2iO8pA5sD0fG4hJ7kL1zX3c", pid: 283 },
};
const g10Command = (verb) => ({ argv: ["sudo", "-n", "--", "systemctl", verb, g10Unit], command: `sudo -n -- systemctl ${verb} ${g10Unit}` });
/** A reviewed host action plan (remote-action-plan-1.0), as remote-service.mjs builds it. */
function g10Plan(body) {
  const rolling = body.action === "galera_rolling_restart";
  const id = rolling ? "g4-1" : body.profile_id;
  const node = G10_NODES[id];
  const verb = body.action === "service_stop" ? "stop" : "restart";
  const label = rolling ? "Rolling restart Galera cluster" : verb === "stop" ? "Stop service" : "Restart service";
  const order = ["g4-2", "g4-3", "g4-1"]; // non-active members first, the active member last
  return {
    schema: "remote-action-plan-1.0", action: body.action, label, danger: true,
    profile_id: id, profile_name: node.name, unit: g10Unit,
    ssh_target: `ops@${node.host}:22`, host_key_fingerprint: node.key, runs_as: "root via sudo -n",
    commands: (rolling ? order : [id]).map((pid) => ({ profile_id: pid, profile_name: G10_NODES[pid].name, unit: g10Unit, ...g10Command(verb) })),
    proof: { mode: "live", status: "proved", detail: "The process ID and service start time identify the SQL server on this host.",
      main_pid: node.pid, started_at: "2026-10-14T09:12:04+00:00", fragment_path: `/usr/lib/systemd/system/${g10Unit}`,
      timeout_stop_s: 90, timeout_start_s: 90,
      checks: [
        { id: "pid", ok: true, detail: `PID ${node.pid} (pid_file); service MainPID ${node.pid}.` },
        { id: "start_time", ok: true, detail: "Service start is within 10 seconds of SQL time minus Uptime." },
        { id: "hostname", ok: true, detail: "SSH /etc/hostname matches SQL @@hostname." },
      ],
      ...(rolling ? { nodes: order.map((pid) => ({ profile_id: pid, profile_name: G10_NODES[pid].name,
        proof: { mode: "live", status: "proved", main_pid: G10_NODES[pid].pid } })) } : {}) },
    sudo: { status: "ok", verb, detail: `ops can run systemctl ${verb} ${g10Unit} through sudo without a password on this host.`,
      sudoers_line: g10Sudoers, matched_command: `/usr/bin/systemctl ${verb} ${g10Unit}` },
    cluster_impact: rolling
      ? { kind: "galera", action: "galera_rolling_restart", topology: "galera", cluster_size: 3, weight_before: 3, weight_after: 2,
        quorum_before: true, quorum_after: true,
        nodes: order.map((pid) => ({ profile_id: pid, profile_name: G10_NODES[pid].name, unit: g10Unit,
          ssh_target: `ops@${G10_NODES[pid].host}:22`, host_key_fingerprint: G10_NODES[pid].key })) }
      : { kind: "galera", cluster_size: 3, weight_before: 3, weight_after: 2, quorum_before: true, quorum_after: true, primary_failover: false },
    warnings: [rolling ? "Restarts one node at a time and waits for Primary Synced before the next node."
      : `Restarting briefly interrupts connections on ${node.name}.`],
    typed_guard: rolling ? "galera" : node.name,
    progress_id: "e".repeat(32), review_token: `g10-${body.action}`, expires_in: 300,
    policy: { action: "confirm", kind: "risky", category: "remote_service_action", connection_type: "production", read_only: false,
      tone: "danger", title: "Production", text: "Type the name to confirm." },
  };
}
GUIDE_MOCKS.set("connections-overview", () => g10Metadata(() => [...G10_GALERA_LINKS, G10_DEV_LINK]));
GUIDE_MOCKS.set("remote-management-link", () => {
  let access = null;
  return {
    ...g10Metadata(() => [...G10_GALERA_LINKS, ...(access ? [G10_DEV_LINK] : [])]),
    "/api/remote/access/get": (body) => ok(body.profile_id === "p-dev"
      ? { access, suggestions: access ? [] : [{ ssh_connection_id: "ssh-dev", name: "dev host", reason: "same_host" }] }
      : { access: null, suggestions: [] }),
    "/api/remote/access/save": (body) => {
      access = { profile_id: body.profile_id, ssh_connection_id: body.ssh_connection_id, ssh_name: "dev host",
        unit: body.unit, revision: (access?.revision || 0) + 1, valid: true };
      return { ...ok({ access }), delay: 400 };
    },
    "/api/remote/check": () => ({ ...ok({ ...g10DevCheck, revision: access?.revision || 1 }), delay: 1200 }),
  };
});
GUIDE_MOCKS.set("service-restart-review", () => ({
  ...g10Metadata(() => [...G10_GALERA_LINKS, G10_DEV_LINK]),
  "/api/live/readiness": ok({ engine: "mariadb", flavor: "mariadb", product: "MariaDB", version: "11.8.9", read_only: false, super_read_only: false,
    performance_schema: true, replica: false, group_member: false, galera_member: true, privileges: {}, actions: {}, notes: [], checked_at: CLOCK }),
  "/api/remote/service": () => ({ ...ok(structuredClone(g10Service)), delay: 500 }),
  "/api/remote/action/plan": (body) => ({ ...ok(g10Plan(body)), delay: 600 }),
}));
// Every node answers through its own saved connection (galera-peers-1.0).
const g10Peers = () => ({
  schema: "galera-peers-1.0", available: true, read_at: "2026-10-14T16:25:40Z", kind: "galera", active_profile_id: "g4-1",
  peers: [
    g4PeerRow("galera-1", { outcome: "skipped_active", member_key: g4m1.key, member_name: "galera-1",
      state: "Synced", desync: false, last_committed: 128800, version: "11.8.9",
      message: "This saved connection is the connection in use; its state is in the report above." }),
    ...[[g4m2, "galera-2", 128799], [g4m3, "galera-3", 128800]].map(([m, name, seq]) => g4PeerRow(name, {
      outcome: "read", member_key: m.key, member_name: name, node_uuid: m.uuid, state: "Synced", cluster_status: "Primary",
      desync: false, last_committed: seq, version: "11.8.9", provider_version: "26.4.21",
      metrics: g4PeerMetrics({ local_recv_queue: 0, local_send_queue: 0, flow_control_paused: 0, local_cert_failures: 0 }),
      read_at: "2026-10-14T16:25:39Z", message: "Read through this saved connection." })),
  ],
  findings: [], notes: ["Each node's state read through its own saved connection."],
});
GUIDE_MOCKS.set("cluster-host-actions", () => ({
  ...groupMocks(),
  ...g10Metadata(() => [...G10_GALERA_LINKS, G10_DEV_LINK]),
  "/api/live/cluster": () => ok({ ...g4Healthy, connection_group: { name: "galera", read: [], suggestions: [], join: [] } }),
  "/api/live/cluster/peers": () => ok(g10Peers()),
  "/api/live/cluster/window": () => ok(g4WindowOk),
  "/api/remote/action/plan": (body) => ({ ...ok(g10Plan(body)), delay: 600 }),
}));
// The cluster topology tour shows the same galera topology and its saved links.
GUIDE_MOCKS.set("topology-cluster-tabs", () => GUIDE_MOCKS.get("cluster-host-actions")());

/** Home's Connections on the Grid, the galera topology and its tiles ready. */
async function g10Map(h) {
  const { page } = h;
  if (!(await page.$('.main-nav button[data-place="home"].active')))
    await page.click('.main-nav button[data-place="home"]');
  await page.waitForSelector('.connections-view-switch button[data-value="grid"]', { visible: true });
  await page.click('.connections-view-switch button[data-value="grid"]');
  await page.waitForSelector('.connections .cgrid [data-ckey="topology:galera"]', { visible: true });
  await page.waitForSelector('.connections .cgrid [data-ckey="database:g4-2"]', { visible: true });
}
/** Choose a Show scope by its label (the option text starts with "<label> ("),
 * with the pointer on the Show picker so no hovered tile is highlighted. */
async function g10Show(page, label) {
  await page.evaluate(() => document.querySelector(".connections-filter")?.scrollIntoView({ block: "nearest" }));
  const box = await (await page.$(".connections-filter select")).boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 6 });
  const value = await page.$$eval(".connections-filter select option", (os, l) => os.find((o) => o.textContent.startsWith(`${l} (`))?.value, label);
  assert.ok(value, `Show option ${label}`);
  await page.select(".connections-filter select", value);
}
const g10Remote = 'details[data-section="remote"]';
const g10Sheet = "dialog.remote-action-sheet[open]";
/** Scroll the open review sheet to one of its sections. */
const g10ScrollSheet = (page, selector) => page.evaluate((s) =>
  document.querySelector(s)?.scrollIntoView({ block: "center", behavior: "smooth" }), `${g10Sheet} ${selector}`);
/** Cancel the review sheet: nothing was confirmed, so nothing runs and the review token is revoked. */
async function g10Cancel(page, rec) {
  await rec.caption("Cancel: nothing runs");
  await clickText(page, `${g10Sheet} .sheet-buttons button`, "Cancel");
  await page.waitForFunction((s) => !document.querySelector(s), {}, g10Sheet);
}

GUIDES.push(
  ["connections-overview", ["apps/workspace/src/ConnectionsHub.tsx", "apps/workspace/src/ConnectionsGrid.tsx",
    "apps/workspace/src/ConnectionsStack.tsx", "apps/workspace/src/ConnectionsTiles.tsx",
    "apps/workspace/src/ConnectionsSections.tsx", "apps/workspace/src/ConnectionsInspector.tsx",
    "apps/workspace/src/connectionsFilter.ts", "apps/workspace/src/connections-grid.css"], async (h, rec) => {
    const { page } = h;
    await g10Map(h);
    await rec.restart();
    await rec.caption("Home > Connections: Grid");
    await rec.hold(3200);
    await rec.caption("select the galera topology");
    await page.click('.connections .cgrid [data-ckey="topology:galera"]');
    await page.waitForSelector('[data-testid="conn-inspector-cluster-actions"]', { visible: true });
    await rec.hold(3200);
    await rec.caption("select galera-2");
    await page.click('.connections .cgrid [data-ckey="database:g4-2"]');
    await page.waitForSelector(".conn-inspector-actions", { visible: true });
    await rec.hold(3200);
    await rec.caption("Esc");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector(".conn-inspector-actions"));
    await rec.hold(800);
    await rec.caption("Show: mf-ic");
    await g10Show(page, "mf-ic");
    await page.waitForSelector('.connections .cgrid [data-ckey="topology:mf-ic"]', { visible: true });
    await rec.hold(2600);
    await rec.caption("Show: Not in a topology");
    await g10Show(page, "Not in a topology");
    await page.waitForSelector('.connections .cgrid [data-ckey="database:p-dev"]', { visible: true });
    await rec.hold(2600);
    await rec.caption("List");
    await page.click('.connections-view-switch button[data-value="list"]');
    await page.waitForSelector("#connections-table", { visible: true });
    await rec.hold(2600);
    await rec.caption("Search connections: galera");
    await page.click('.connections-filter input[type="search"]');
    await page.keyboard.type("galera", { delay: 90 });
    await page.waitForFunction(() => document.querySelectorAll("#connections-table tbody [data-row-key]:not([data-row-key=active])").length === 3);
    await rec.hold(3000);
    await rec.caption("");
  }],
  ["remote-management-link", ["apps/workspace/src/RemoteSettings.tsx", "apps/workspace/src/ConnectionFormSections.tsx", "apps/workspace/src/remoteApi.ts",
    "apps/workspace/src/ConnectionsInspector.tsx"], async (h, rec) => {
    const { page } = h;
    await g1Home(h);
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("select Dev MySQL");
    await page.click('#connections-table tbody tr[data-row-key="p-dev"]');
    await page.waitForSelector('.conn-inspector-actions button[data-action="edit-database"]', { visible: true });
    await rec.hold(1400);
    await rec.caption("Edit…");
    await page.click('.conn-inspector-actions button[data-action="edit-database"]');
    await page.waitForSelector(g10Remote, { visible: true });
    await rec.caption("Remote management");
    await page.evaluate((s) => document.querySelector(s)?.scrollIntoView({ block: "center" }), g10Remote);
    if (!(await page.$eval(g10Remote, (e) => e.open))) await page.click(`${g10Remote} summary`);
    await page.waitForSelector(`${g10Remote} [data-remote-suggestion="same_host"]`, { visible: true });
    assert.equal(await page.$eval(`${g10Remote} select[aria-label="SSH connection"]`, (e) => e.value), "ssh-dev", "the same-host SSH connection is suggested");
    await page.evaluate((s) => document.querySelector(s)?.scrollIntoView({ block: "center" }), g10Remote);
    await rec.caption("Suggested: dev host (same host)");
    await rec.hold(3200);
    await rec.caption("Save link");
    await clickText(page, `${g10Remote} button`, "Save link");
    await page.waitForFunction((s) => document.querySelector(`${s} .remote-feedback`)?.textContent.includes("Remote management link saved."), {}, g10Remote);
    await rec.hold(1800);
    await rec.caption("Check");
    await clickText(page, `${g10Remote} button`, "Check");
    await page.waitForSelector(`${g10Remote} .remote-check-result[data-check-state="ready"]`, { visible: true, timeout: 10000 });
    await page.evaluate((s) => document.querySelector(`${s} .remote-check-result`)?.scrollIntoView({ block: "center" }), g10Remote);
    await rec.caption("Same server: Proved · Sudo ready");
    await rec.hold(4200);
    await rec.caption("");
  }],
  ["service-restart-review", ["apps/workspace/src/ServiceView.tsx", "apps/workspace/src/RemoteActionSheet.tsx", "apps/workspace/src/service.css",
    "apps/workspace/src/remoteApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="service"]';
    await h.server();
    await chooseConnection(page, "g4-2");
    await rec.restart();
    await rec.hold(800);
    await rec.caption("Setup > Service");
    await h.view("service");
    await page.waitForSelector(`${view} .service-actions-section .review-actions`, { visible: true, timeout: 15000 });
    await rec.hold(3600);
    await rec.caption("Restart…");
    await clickText(page, `${view} .service-actions-section .review-actions button`, "Restart…");
    await page.waitForSelector(g10Sheet, { visible: true, timeout: 10000 });
    await page.waitForFunction((s) => /sudo -n -- systemctl restart mariadb\.service/.test(document.querySelector(s)?.textContent || ""), {}, g10Sheet);
    await rec.caption("Exact host command, SSH target and host key");
    await rec.hold(3600);
    await g10ScrollSheet(page, ".remote-proof-section");
    await rec.caption("Same-server proof: Proved (live)");
    await rec.hold(3200);
    await g10ScrollSheet(page, '.remote-impact-section[aria-label="Cluster impact"]');
    await rec.caption("Cluster impact: quorum kept");
    await rec.hold(3200);
    await g10ScrollSheet(page, ".action-typed");
    await rec.caption("type galera-2 to confirm");
    await page.type(`${g10Sheet} .action-typed input`, "galera-2", { delay: 90 });
    await page.waitForFunction((s) => document.querySelector(`${s} .sheet-buttons button.danger-solid`)?.disabled === false, {}, g10Sheet);
    await rec.hold(1600);
    await g10Cancel(page, rec);
    await rec.hold(1800);
    await rec.caption("");
  }],
  ["cluster-host-actions", ["apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/TopologyPlace.tsx", "apps/workspace/src/TopologyClusterActions.tsx",
    "apps/workspace/src/RemoteActionSheet.tsx", "apps/workspace/src/cluster.css", "apps/workspace/src/clusterApi.ts", "apps/workspace/src/remoteApi.ts"], async (h, rec) => {
    const { page } = h;
    const view = await g4OpenGaleraCluster(h, rec);
    const tcaRoot = '[data-testid="topology-cluster-actions"]';
    const memberActions = `${tcaRoot} [data-member-actions="g4-3"] .review-actions > button`;
    const wholeActions = `${tcaRoot} .tca-section[aria-labelledby="tca-whole"] .review-actions > button`;
    await page.evaluate((s) => document.querySelector(`${s} .cluster-service-pointer`)?.scrollIntoView({ block: "center" }), view);
    await rec.caption("Cluster actions");
    await page.click(`${view} .cluster-service-pointer button`);
    await page.waitForSelector(tcaRoot, { visible: true, timeout: 10000 });
    await page.waitForFunction((s) => [...document.querySelectorAll(s)]
      .some((b) => b.textContent.trim() === "Restart…" && b.getAttribute("aria-disabled") !== "true"), {}, memberActions);
    await page.evaluate((s) => document.querySelector(s)?.scrollIntoView({ block: "center" }), `${tcaRoot} [data-member-actions="g4-3"]`);
    await rec.hold(2800);
    await rec.caption("galera-3: Restart…");
    await clickText(page, memberActions, "Restart…");
    await page.waitForSelector(g10Sheet, { visible: true, timeout: 10000 });
    await page.waitForFunction((s) => /galera-3/.test(document.querySelector(s)?.textContent || ""), {}, g10Sheet);
    await rec.caption("the host command and same-server proof");
    await rec.hold(3200);
    await g10ScrollSheet(page, '.remote-impact-section[aria-label="Cluster impact"]');
    await rec.caption("Cluster impact: quorum kept");
    await rec.hold(2800);
    await g10Cancel(page, rec);
    await rec.hold(1000);
    await page.evaluate((s) => document.querySelector(s)?.scrollIntoView({ block: "center" }), `${tcaRoot} .tca-section[aria-labelledby="tca-whole"]`);
    await rec.caption("Whole cluster");
    await rec.hold(2400);
    await rec.caption("Rolling restart…");
    await clickText(page, wholeActions, "Rolling restart…");
    await page.waitForSelector(g10Sheet, { visible: true, timeout: 10000 });
    await page.waitForSelector(`${g10Sheet} .remote-nodes-disclosure`, { visible: true });
    await rec.caption("one node at a time, galera-1 (in use) last");
    await rec.hold(3600);
    await g10ScrollSheet(page, ".action-typed");
    await rec.caption("type galera to confirm");
    await page.type(`${g10Sheet} .action-typed input`, "galera", { delay: 90 });
    await page.waitForFunction((s) => document.querySelector(`${s} .sheet-buttons button.danger-solid`)?.disabled === false, {}, g10Sheet);
    await rec.hold(1600);
    await g10Cancel(page, rec);
    await rec.hold(1600);
    await rec.caption("");
  }],
  // "Work with a cluster topology": the tabs a cluster topology opens with,
  // Cluster first, then Cluster actions and back through Map.
  ["topology-cluster-tabs", ["apps/workspace/src/TopologyPlace.tsx", "apps/workspace/src/TopologyClusterActions.tsx",
    "apps/workspace/src/ClusterPlace.tsx", "apps/workspace/src/topologyActions.tsx"], async (h, rec) => {
    const { page } = h;
    const view = '.server-view[data-view="cluster"]';
    const tabs = '[aria-label="Topology sections"]';
    const sections = `${view} .segmented[aria-label="Cluster sections"] button`;
    const tcaRoot = '[data-testid="topology-cluster-actions"]';
    const scrollTo = (sel, block = "start") => page.evaluate((s, b) => document.querySelector(s)?.scrollIntoView({ block: b }), sel, block);
    const clusterReads = () => h.state.other.filter((o) => /^\/api\/live\/cluster(\/peers|\/window)?$/.test(o.path)).length;
    // Open the topology from the connection picker, then Topology from the
    // sidebar without choosing a tab (openPlace would click Cluster itself):
    // a known cluster must land on the Cluster tab on its own.
    await page.click('.main-nav button[data-place="query"]');
    await page.waitForSelector(".window-toolbar .connection-pill", { visible: true });
    await openConnectionPicker(page);
    await page.waitForSelector('.picker-panel .group-connection-row[data-group="galera"]', { visible: true });
    await rec.caption("Open topology galera");
    await page.click('button[aria-label="Open topology galera"]');
    await page.waitForFunction(() => document.querySelector(".window-toolbar .connection-pill")?.textContent.includes("Topology galera · 3 servers"));
    await rec.caption("");
    await rec.restart();
    await rec.hold(1200);
    await rec.caption("Topology");
    await page.click('.main-nav button[data-place="topology"]');
    await page.waitForFunction((t) => [...document.querySelectorAll(`${t} button`)].some((b) => b.getAttribute("aria-pressed") === "true"),
      { timeout: 15000 }, tabs);
    assert.equal(await page.$eval(`${tabs} button[aria-pressed="true"]`, (b) => b.dataset.value), "cluster",
      "a known cluster opens on the Cluster tab");
    await page.waitForSelector(`${view} .cluster-topology`, { visible: true, timeout: 15000 });
    await page.waitForSelector(`${view} .cluster-peers`, { visible: true, timeout: 15000 });
    await page.waitForSelector(`${view} .cluster-window`, { visible: true, timeout: 15000 });
    await rec.caption("Topology > Cluster: summary and findings");
    await rec.hold(3000);
    await scrollTo(`${view} .cluster-window`);
    await rec.caption("Last 5 s health window");
    await rec.hold(2600);
    await rec.caption("Nodes");
    await clickText(page, sections, "Nodes");
    await page.waitForSelector(`${view} tbody tr[data-row-key^="node:"]`, { visible: true });
    await rec.hold(2600);
    const readsBefore = clusterReads();
    await rec.caption("Cluster actions");
    await page.click(`${tabs} button[data-value="actions"]`);
    await page.waitForSelector(tcaRoot, { visible: true, timeout: 10000 });
    await page.waitForSelector(`${tcaRoot} .tca-head`, { visible: true });
    await rec.hold(3000);
    await scrollTo(`${tcaRoot} #tca-whole`, "center");
    await rec.caption("Whole cluster: Rolling restart…, Bootstrap Primary…");
    await rec.hold(2800);
    await scrollTo(`${tcaRoot} #tca-recovery`, "center");
    await rec.caption("Recovery: Recover a stopped cluster…");
    await rec.hold(2600);
    await scrollTo(`${tcaRoot} #tca-members`, "start");
    await rec.caption("Members: per-node Restart…, Stop…, Start / Rejoin…");
    await rec.hold(3200);
    await rec.caption("Cluster: the last read, no new read");
    await page.click(`${tabs} button[data-value="cluster"]`);
    // The Cluster tab comes back on the section it was left on (Nodes).
    await page.waitForSelector(`${view} tbody tr[data-row-key^="node:"]`, { visible: true, timeout: 10000 });
    await rec.hold(2600);
    assert.equal(clusterReads(), readsBefore, "leaving Cluster and coming back sends no new cluster, peer or window read");
    await rec.caption("");
  }],
);
// ==== slot G10 end ====

// ==== slot G11 start: DuckDB plans: MariaDB plugin and AliSQL ====
// See what DuckDB ran for a MariaDB query (guide: duckdb-plan-mariadb) and
// Show DuckDB's plan on AliSQL (guide: duckdb-plan-alisql). The plans, the
// profiles and the AliSQL error come from the recorded lab captures under
// test/fixtures/duckdb (MariaDB 11.8.10 with the plugin, AliSQL 8.0.44-3);
// the profiling statements are built by the package's own
// duckdb_profile.build_statement, and Open as plan goes through the real
// /api/plan/duckdb-profile parser. Only the database reads are answered from
// memory (as duckdb-plan.mjs does); nothing reaches a server.
const DUCK_QUERY = "SELECT kind, COUNT(*) AS n, AVG(value) AS avg_value FROM events GROUP BY kind";
const duckFixture = (dir, file) => fs.readFile(path.join(root, "test/fixtures/duckdb", dir, file), "utf8");
const duckStatement = (route) => execFileSync(process.env.PYTHON || "python3", ["-I", "-c", `
import sys
sys.path.insert(0, sys.argv[1])
from myflames import duckdb_profile
print(duckdb_profile.build_statement(sys.argv[2], 'duck_lab', sys.argv[3]), end='')
`, root, route, DUCK_QUERY], { cwd: root }).toString();
const duckMariadbPlan = await duckFixture("mariadb-11.8.10", "q1.analyze.json");
// The cell run_in_duckdb returns: the lab client printed it as a hex binary
// cell; the profile text starts at its explain_key header.
const duckMariadbCell = Buffer.from((await duckFixture("mariadb-11.8.10", "run_in_duckdb_cell.hex.txt")).trim().replace(/^0x/, ""), "hex").toString("utf8");
const duckAliProfile = JSON.parse(await duckFixture("alisql-8.0.44-3", "duckdb_q1.analyze.json"));
const duckAliDetail = (await duckFixture("alisql-8.0.44-3", "q1.explain_json.all.txt")).replace(/^ERROR 7501 \(HY000\) at line \d+: /, "").split("\n")[0];
const DUCK_ALI_ERROR = "AliSQL sends EXPLAIN of DuckDB tables to DuckDB, which accepts no FORMAT option. Use Show DuckDB's plan to see what DuckDB ran.";
const duckSession = (engine, version) => () => session({ engine, server_version: version, database_name: "duck_lab" });
const duckBase = (engine, version) => {
  const make = duckSession(engine, version);
  return {
    "/api/live/schemas": ok({ schemas: [{ name: "duck_lab", tables: 4, system: false }, ...schemas.schemas.filter((s) => s.system)], user_tables: 4 }),
    "/api/editor/open": (body) => ok({ status: "idle", session: { ...make(), tab_id: body.tab_id } }),
    "/api/editor/use": (body) => ok({ status: "ok", database: body.database, session: { ...make(), tab_id: body.tab_id } }),
    "/api/analysis/prepare-query": (body) => ok({ sql: body.query, converted: false, warning: "", problem: "" }),
  };
};
const duckRows = (sql, columns, rows) => ({ ...runBase(sql), id: "run-duck",
  statements: [{ ...statement(sql), sent: sql }],
  results: [{ type: "rows", statement: 0, columns: columns.map((name) => ({ name, hex: false, type: null })), columns_known: true,
    rows, row_count: rows.length, truncated: false, limit: 1000, stopped: null, label: null, server_rows: rows.length, warnings: 0, duration_ms: 12 }],
  counts: { statements: 1, run: 1, rows: rows.length, affected_rows: 0, warnings: 0, errors: 0 } });
// The reasons dbops.classify gives for each route's statement.
const DUCK_REASON = {
  "mariadb-plugin": "run_in_duckdb runs any DuckDB SQL with DuckDB's own access (including files when duckdb_allow_file_io is ON) and executes the query it is given.",
  alisql: "dbms_duckdb.query runs any DuckDB SQL with DuckDB's own access and executes the query it is given.",
};
const duckConfirmation = (sql, reason) => ({ token: "duck-token", expires_in: 300, title: "Risky write",
  text: "Connection Dev MySQL is a Development connection. myflames asks only before risky writes, and this statement is one.",
  tone: "danger", kind: "risky", category: "server",
  reasons: [reason],
  warnings: [], typed_target: null, alter_preflight: null, in_transaction: false, statements: [sql], count: 1,
  connection_type: "development", connection: { name: "Dev MySQL", host: "dev.example", port: 3306, user: "dba" } });

GUIDE_MOCKS.set("duckdb-plan-mariadb", () => {
  const statementText = duckStatement("mariadb-plugin");
  const metadata = { route: "mariadb-plugin", tables: ["duck_lab.events"], other_tables: [] };
  const capture = { ...CAPTURE, raw: duckMariadbPlan, query: DUCK_QUERY, mode: "analyze", engine: "mariadb", server_version: "11.8.10-MariaDB",
    runs: [{ total_time_ms: 318.99, statistics: null, session_status_delta: {}, plan: duckMariadbPlan }],
    measurements: { count: 1, median_ms: 318.99, min_ms: 318.99, max_ms: 318.99, stdev_ms: 0 }, duckdb: metadata };
  return { ...duckBase("mariadb", "11.8.10-MariaDB"),
    "/api/live/start": ok({ id: "duck-capture" }),
    "/api/live/status": ok({ id: "duck-capture", state: "complete", progress: 1, repeat: 1, error: "", query: DUCK_QUERY, result: capture }),
    "/api/live/duckdb-profile/prepare": ok({ available: true, reason: null, route: "mariadb-plugin", statement: statementText, tables: metadata.tables }),
    "/api/editor/preview": ok({ status: "ready", statements: [{ index: 0, kind: "risky", action_keys: [], state: "unknown", missing: [], reason: "" }],
      aggregate: { state: "unknown", missing: [], reason: "", warning: "" }, policy: { action: "confirm", text: "" } }),
    "/api/editor/run": (body) => body.confirmed === true
      ? ok({ status: "complete", session: duckSession("mariadb", "11.8.10-MariaDB")(), run: duckRows(body.sql, [body.sql.trim().replace(/^SELECT\s+/i, "")], [[duckMariadbCell]]) })
      : ok({ status: "needs_confirmation", session: duckSession("mariadb", "11.8.10-MariaDB")(), confirmation: duckConfirmation(body.sql, DUCK_REASON["mariadb-plugin"]) }),
  };
});
GUIDE_MOCKS.set("duckdb-plan-alisql", () => {
  const statementText = duckStatement("alisql");
  const profileText = JSON.stringify(duckAliProfile, null, 4);
  const make = duckSession("mysql", "8.0.44-3-alisql-dev");
  return { ...duckBase("mysql", "8.0.44-3-alisql-dev"),
    "/api/live/duckdb-profile/prepare": ok({ available: true, reason: null, route: "alisql", statement: statementText, tables: ["duck_lab.events"] }),
    "/api/editor/preview": ok({ status: "ready", statements: [{ index: 0, kind: "risky", action_keys: [], state: "unknown", missing: [], reason: "" }],
      aggregate: { state: "unknown", missing: [], reason: "", warning: "" }, policy: { action: "confirm", text: "" } }),
    "/api/editor/run": (body) => {
      if (body.explain_format) {
        const sql = body.sql.trim();
        const run = { ...runBase(sql), id: "run-duck-explain", state: "error",
          statements: [{ ...statement(sql), sent: `EXPLAIN FORMAT=${{ table: "TRADITIONAL", tree: "TREE", json: "JSON" }[body.explain_format]} ${sql}`, status: "error" }],
          results: [{ type: "error", statement: 0, code: 7501, sqlstate: "HY000", message: DUCK_ALI_ERROR, ...(body.explain_format === "json" ? { detail: duckAliDetail } : {}), interrupted: false, position: null }],
          counts: { statements: 1, run: 1, rows: 0, affected_rows: 0, warnings: 0, errors: 1 } };
        run.error = run.results[0];
        return ok({ status: "complete", session: make(), run });
      }
      return body.confirmed === true
        ? ok({ status: "complete", session: make(), run: duckRows(body.sql, ["explain_key", "explain_value"], [["analyzed_plan", profileText]]) })
        : ok({ status: "needs_confirmation", session: make(), confirmation: duckConfirmation(body.sql, DUCK_REASON.alisql) });
    },
  };
});
/** The editor on the duck_lab database holding *sql*, recording from there. */
async function duckEditor(h, rec, sql) {
  const { page } = h;
  await openEditor(h);
  await setEditorText(page, sql);
  await page.waitForSelector("[data-action=database] option[value=duck_lab]");
  await page.select("[data-action=database]", "duck_lab");
  await rec.restart();
}
/** Review the opened profiling statement, run it, confirm, and open its plan. */
async function duckRunAndOpen(h, rec, statementText) {
  const { page } = h;
  await waitForEditorText(page, statementText);
  await page.waitForFunction(() => /Run this to profile the query inside DuckDB/.test(document.body.textContent));
  // The opened statement is selected and the editor shows its end: scroll
  // back so its start (SELECT run_in_duckdb( or CALL dbms_duckdb.query() shows.
  await page.$eval(".cm-scroller", (el) => { el.scrollLeft = 0; });
  await rec.caption("");
  await rec.hold(3500);
  await rec.caption("click Run selection");
  await page.click("[data-action=run]");
  await page.waitForSelector(".confirm-sheet.editor-confirm", { visible: true });
  await rec.caption("");
  await rec.hold(2800);
  await rec.caption("click Run statement");
  await clickButton(page, "Run statement", ".confirm-sheet ");
  await page.waitForFunction(() => [...document.querySelectorAll(".result-toolbar button")].some((b) => b.textContent.trim() === "Open as plan"));
  await rec.caption("");
  await rec.hold(2500);
  await rec.caption("click Open as plan");
  await clickButton(page, "Open as plan", ".result-toolbar ");
  await page.waitForSelector(".duckdb-plan-caption", { visible: true, timeout: 15000 });
  await page.waitForFunction(() => [...document.querySelectorAll(".plan-screen svg")].map((svg) => svg.textContent).join(" ").includes("Table scan"));
  await rec.caption("");
  await rec.hold(2500);
  await rec.caption("open How to read it");
  await page.click(".duckdb-plan-caption summary");
  await page.waitForFunction(() => /Widths are CPU time summed over DuckDB's threads/.test(document.body.textContent));
  await rec.caption("");
  await rec.hold(3500);
}
const DUCK_SOURCES = ["apps/workspace/src/DuckdbPlan.tsx", "apps/workspace/src/PlanScreen.tsx", "apps/workspace/src/QueryLab.tsx", "apps/workspace/src/ResultsPane.tsx", "myflames/duckdb_profile.py"];
GUIDES.push(
  ["duckdb-plan-mariadb", DUCK_SOURCES, async (h, rec) => {
    const { page } = h;
    await duckEditor(h, rec, DUCK_QUERY);
    await rec.hold(1500);
    await rec.caption("click Run analysis");
    await page.click("[data-action=analyze]");
    await page.waitForSelector(".confirm-sheet", { visible: true });
    await rec.caption("");
    await rec.hold(2200);
    await rec.caption("click Run analysis");
    await page.click(".confirm-sheet .sheet-buttons button.primary");
    await page.waitForFunction(() => !document.querySelector(".confirm-sheet"));
    await page.waitForFunction(() => [...document.querySelectorAll(".plan-pane button")]
      .some((b) => b.textContent.trim() === "Explore" && b.getClientRects().length), { timeout: 10000 });
    await rec.caption("");
    await rec.hold(1800);
    await rec.caption("click Explore");
    await clickButton(page, "Explore", ".plan-pane ");
    await page.waitForSelector(".duckdb-plan-notice", { visible: true, timeout: 15000 });
    await page.waitForFunction(() => [...document.querySelectorAll(".plan-screen svg")].map((svg) => svg.textContent).join(" ").length > 0);
    assert.match(await page.$eval(".duckdb-plan-notice", (e) => e.textContent), /duck_lab\.events/);
    await rec.caption("");
    await rec.hold(3500);
    await rec.caption("click Show DuckDB's plan");
    await clickButton(page, "Show DuckDB's plan", ".duckdb-plan-notice ");
    await duckRunAndOpen(h, rec, duckStatement("mariadb-plugin"));
  }],
  ["duckdb-plan-alisql", DUCK_SOURCES, async (h, rec) => {
    const { page } = h;
    await duckEditor(h, rec, DUCK_QUERY);
    await rec.hold(1500);
    await rec.caption("click Explain");
    await page.click("[data-action=explain]");
    await page.waitForFunction((text) => document.querySelector(".messages")?.textContent.includes(text), { timeout: 10000 }, DUCK_ALI_ERROR);
    await rec.caption("");
    await rec.hold(4000);
    await rec.caption("click Show DuckDB's plan");
    await clickButton(page, "Show DuckDB's plan", ".messages ");
    await duckRunAndOpen(h, rec, duckStatement("alisql"));
  }],
);
// ==== slot G11 end ====
// ==== host-recordings guide ====
// Workload > Host, Read host, then Recordings: a CPU profile with its review,
// the flame graph and the SQL context note. Every endpoint is mocked; the
// recording and its context are the committed contract fixtures (the context
// is built by remote_trace._context_compare, test_remote_trace_context_shape.py).
const hostReport = await load("host-report.json");
const hostReadiness = await load("trace-readiness.json");
const cpuRecording = await load("trace-recording-stacks.json");
const recordingContexts = JSON.parse(await fs.readFile(path.join(root, "test/fixtures/host/recording-context.json"), "utf8"));
const hostFamily = { family: "host", status: "ok", diagnostics: [], metrics: [] };
let recordingProfile = "";
const recordingsState = new Map();
GUIDE_MOCKS.set("host-recordings", () => {
  recordingsState.clear();
  return {
    "/api/remote/access/list": () => ok({ links: recordingProfile
      ? [{ profile_id: recordingProfile, ssh_connection_id: "ssh-abc", unit: "mysql.service", state: "linked" }] : [] }),
    "/api/remote/host": ok({ host: hostReport, family: hostFamily, readiness: hostReadiness }),
    "/api/remote/trace/readiness": ok(hostReadiness),
    "/api/remote/trace/plan": (body) => ok({
      token: `tok-${body.catalog_id}`, catalog_id: body.catalog_id,
      program: "profile:hz:99 /pid == 1234/ { @[ustack] = count(); }\ninterval:s:30 { exit(); }",
      command: ["sudo", "-n", "--", "/usr/bin/bpftrace", "-f", "json", "-"],
      duration_s: 30, kill_budget_s: 50, overhead: "low", expires_at: "2026-10-14T16:31:00Z" }),
    "/api/remote/trace/run": (body) => {
      const id = "rec-1";
      recordingsState.set(id, { recording_id: id, catalog_id: body.token.replace(/^tok-/, ""), state: "running", started_at: cpuRecording.started_at, duration_s: 30 });
      return ok({ recording_id: id, state: "running" });
    },
    "/api/remote/trace/get": (body) => ok(recordingsState.get(body.recording_id)),
    "/api/remote/trace/list": () => ok({ recordings: [...recordingsState.values()] }),
    "/api/remote/trace/save": (body) => ok({ recording_id: body.recording_id, saved: true }),
  };
});
GUIDES.push(
  ["host-recordings", ["apps/workspace/src/Host.tsx", "apps/workspace/src/Recordings.tsx", "apps/workspace/src/hostTypes.ts"], async (h, rec) => {
    const { page } = h;
    recordingProfile = h.seeded["Dev MySQL"];
    const host = '.server-view[data-view="host"]';
    const recordings = '.server-view[data-view="recordings"]';
    await rec.caption("Workload > Host");
    await h.workload();
    await useDev(h, rec);
    await h.view("host");
    await page.waitForSelector(`${host} .view-empty button.primary`, { visible: true });
    await rec.restart();
    await rec.caption("");
    await rec.hold(1800);
    await rec.caption("Read host");
    await page.click(`${host} .view-empty button.primary`);
    await page.waitForSelector(`${host} .tile-grid`, { visible: true });
    await rec.caption("");
    await rec.hold(3000);
    await rec.caption("open Recordings");
    await page.waitForSelector(`${host} [data-action="open-recordings"]`);
    await page.$eval(`${host} [data-action="open-recordings"]`, (b) => b.scrollIntoView({ block: "center" }));
    await rec.hold(1200);
    await page.click(`${host} [data-action="open-recordings"]`);
    await page.waitForSelector(`${recordings} .rec-card[data-catalog="cpu_profile"]`, { visible: true });
    await rec.caption("");
    await rec.hold(2200);
    await rec.caption("CPU profile: Record");
    await page.click(`${recordings} button[data-action="record"][data-catalog="cpu_profile"]`);
    await page.waitForSelector("dialog.recording-confirm[open]", { visible: true });
    await rec.caption("");
    await rec.hold(3200);
    await rec.caption("Start recording");
    await clickText(page, "dialog.recording-confirm button", "Start recording");
    await page.waitForSelector(`${recordings} .rec-active[data-state="running"]`, { visible: true });
    await rec.hold(2000);
    recordingsState.set("rec-1", { ...cpuRecording, recording_id: "rec-1", catalog_id: "cpu_profile", context: recordingContexts.partial });
    await page.waitForSelector(`${recordings} .rec-chart svg.mfc-flame g[data-node-id]`, { visible: true, timeout: 15000 });
    await rec.caption("Done: where mysqld spends CPU");
    await rec.hold(3000);
    await page.$eval(`${recordings} [data-recording-context]`, (e) => e.scrollIntoView({ block: "center" }));
    await rec.caption("The same window in Top statements and Waits");
    await rec.hold(3600);
  }],
);
// ==== host-recordings guide end ====

// ---- driver -------------------------------------------------------------------
// The manifest (howto-manifest.json in the output folder) records which
// feature files each GIF shows, per the howto-manifest-1.0 contract: 2-space
// indent, keys sorted at every level, trailing newline.
const MANIFEST_SCHEMA = "howto-manifest-1.0";
const manifestPath = path.join(out, "howto-manifest.json");
const APP_VERSION = JSON.parse(await fs.readFile(path.join(root, "apps/desktop/package.json"), "utf8")).version;
const hashSource = async (rel) => createHash("sha256").update(await fs.readFile(path.join(root, rel))).digest("hex");
const sortDeep = (value) => Array.isArray(value)
  ? value.map(sortDeep)
  : value && typeof value === "object"
    ? Object.fromEntries(Object.keys(value).sort().map((k) => [k, sortDeep(value[k])]))
    : value;
const readManifest = async () => {
  try {
    const parsed = JSON.parse(await fs.readFile(manifestPath, "utf8"));
    if (parsed && parsed.schema_version === MANIFEST_SCHEMA && parsed.guides && typeof parsed.guides === "object")
      return { schema_version: MANIFEST_SCHEMA, guides: parsed.guides };
  } catch { /* missing or unparseable: start from an empty manifest */ }
  return { schema_version: MANIFEST_SCHEMA, guides: {} };
};
const writeManifest = (manifest) =>
  fs.writeFile(manifestPath, JSON.stringify(sortDeep({ schema_version: MANIFEST_SCHEMA, guides: manifest.guides }), null, 2) + "\n");

// Fail fast, before any browser starts: every guide declares 1 to 8 sources
// and each of them exists.
const guideById = new Map();
for (const [id, sources] of GUIDES) {
  if (!Array.isArray(sources) || sources.length < 1 || sources.length > 8)
    throw new Error(`${id}: declare 1 to 8 sources (got ${Array.isArray(sources) ? sources.length : "none"}).`);
  for (const rel of sources)
    await fs.access(path.join(root, rel)).catch(() => { throw new Error(`${id}: source not found: ${rel}`); });
  guideById.set(id, sources);
}
// A guide is stale when its entry is missing, or a listed source is missing
// or its sha256 changed since the recording.
const staleGuides = async (manifest) => {
  const ids = [];
  for (const [id, sources] of GUIDES) {
    const entry = manifest.guides[id];
    if (!entry || !entry.sources) { ids.push(id); continue; }
    for (const rel of sources) {
      const current = await hashSource(rel).catch(() => null);
      if (!current || entry.sources[rel] !== current) { ids.push(id); break; }
    }
  }
  return ids;
};

let chosen;
if (staleFlag) {
  const manifest = await readManifest();
  const ids = await staleGuides(manifest);
  if (!ids.length) {
    console.log("No stale how-to GIFs.");
    process.exit(0);
  }
  console.log(`Stale how-to GIFs: ${ids.join(", ")}`);
  if (dryRun) process.exit(0);
  const staleSet = new Set(ids);
  chosen = GUIDES.filter(([id]) => staleSet.has(id));
} else {
  chosen = GUIDES.filter(([id]) => !only || id === only);
}
if (!chosen.length) throw new Error(`Unknown guide "${only}". Known: ${GUIDES.map(([id]) => id).join(", ")}`);
const manifest = await readManifest();
const results = [];
for (const [id, sources, steps] of chosen) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), `myflames-howto-${id}-`));
  const h = await boot(id);
  const rec = new Recorder(h.page, directory);
  try {
    rec.start();
    await steps(h, rec);
    await rec.hold(1000); // a one-second hold on the final state
  } finally {
    await rec.stop();
  }
  assert.deepEqual(h.errors, [], `${id}: page errors`);
  assert.deepEqual(h.state.blocked, [], `${id}: requests outside the local server (blocked)`);
  await h.close();
  await fs.rm(h.downloads, { recursive: true, force: true });
  const file = path.join(out, `howto-${id}.gif`);
  const frames = (await fs.readdir(directory)).filter((f) => f.endsWith(".png")).sort()
    .map((f) => path.join(directory, f));
  assert.ok(frames.length >= FPS * 3, `${id}: too few frames (${frames.length})`);
  // The capture loop skips ticks while a screenshot is in flight, so the real
  // rate is below FPS; play back at the measured rate (kept inside 8-12 fps)
  // for real-time motion.
  const playbackFps = Math.min(12, Math.max(8, Math.round(rec.frames / rec.seconds)));
  // Re-encode smaller until the GIF fits; report what it took.
  const attempts = [
    { fps: playbackFps, quality: 90, width: SIZE.width },
    { fps: playbackFps, quality: 70, width: SIZE.width },
    { fps: 8, quality: 70, width: 1024 },
    { fps: 8, quality: 60, width: 960 },
    { fps: 6, quality: 50, width: 854 },
  ];
  let encoded = null;
  for (const a of attempts) {
    execFileSync(GIFSKI, ["-o", file, "--fps", String(a.fps), "--quality", String(a.quality), "--width", String(a.width), ...frames],
      { stdio: ["ignore", "pipe", "pipe"] });
    const { size } = await fs.stat(file);
    encoded = { ...a, size };
    if (size <= MAX_BYTES) break;
  }
  const probe = JSON.parse(execFileSync("ffprobe", ["-v", "error", "-count_frames", "-select_streams", "v:0",
    "-show_entries", "stream=nb_read_frames,duration", "-of", "json", file], { encoding: "utf8" })).streams[0];
  const probedFrames = Number(probe.nb_read_frames);
  const seconds = Number(probe.duration);
  await fs.rm(directory, { recursive: true, force: true });
  results.push({ id, file, ...encoded, gifFrames: probedFrames, seconds });
  console.log(`howto-${id}.gif  ${(encoded.size / 1024).toFixed(0)} KB  ${probedFrames} frames  ${seconds.toFixed(1)} s  (${encoded.fps} fps q${encoded.quality} ${encoded.width}px)`);
  assert.ok(encoded.size <= MAX_BYTES, `${id}: still over 1.5 MB after re-encoding`);
  // The guide recorded: update its manifest entry (a guide that throws above
  // keeps its old entry) and drop entries of guides that no longer exist.
  const hashed = {};
  for (const rel of sources) hashed[rel] = await hashSource(rel);
  manifest.guides[id] = {
    app_version: APP_VERSION,
    file: `howto-${id}.gif`,
    recorded_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    sources: hashed,
  };
  for (const key of Object.keys(manifest.guides)) if (!guideById.has(key)) delete manifest.guides[key];
  await writeManifest(manifest);
}
console.log(`recorded ${results.length} guide(s) into ${path.relative(root, out)}`);
