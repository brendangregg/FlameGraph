// Preparation only: execution belongs to the editor's existing reviewed Run.
import { useEffect, useRef, useState } from "react";
import { importDuckdbProfile, prepareDuckdbProfile, time, type DuckdbProfileTarget, type EditorRows, type EditorStatement, type Plan } from "./api";
import { connectionKey } from "./binding";
import { ActionButton } from "./kit";
import { privilegeResult, usePrivileges } from "./privileges";
import { openWhyDisabled } from "./whyDisabledBus";

export const ALISQL_DUCKDB_PLAN_ERROR = "AliSQL sends EXPLAIN of DuckDB tables to DuckDB, which accepts no FORMAT option. Use Show DuckDB's plan to see what DuckDB ran.";
const PROFILE_NOTICE = "Run this to profile the query inside DuckDB. Running it executes the query.";
export type OpenDuckdbSql = (sql: string, options: { from: string; notice: string; exact: boolean; database: string }) => void;

export function ShowDuckdbPlan({ target, onOpenSql, blocked = "" }: {
  target: DuckdbProfileTarget | null;
  onOpenSql: OpenDuckdbSql;
  blocked?: string;
}) {
  const identity = target ? JSON.stringify([connectionKey(target.connection), target.schema, target.query]) : "";
  const currentKey = JSON.stringify([identity, blocked]);
  const latest = useRef(currentKey);
  latest.current = currentKey;
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [unavailable, setUnavailable] = useState("");
  const [error, setError] = useState("");
  const [pendingReason, setPendingReason] = useState<{ key: string; anchor: HTMLButtonElement; reason: string } | null>(null);
  // The shared privileges report answers for the place's connection only; a
  // target on another connection keeps the preparation's own SUPER check.
  const privileges = usePrivileges();
  const report = target && privileges?.report && privileges.key === connectionKey(target.connection) ? privileges.report : null;
  const gate = report ? privilegeResult(report.actions.duckdb_profile, report.account) : null;
  const denied = gate && gate.available && gate.state === "denied" && gate.disabledReason ? gate : null;
  const reason = blocked || (!target ? "Use the capture's connection and capture the plan again to profile it." : denied?.disabledReason || unavailable);
  const grantSql = !blocked && target && denied ? denied.grantSql || null : null;
  // What the button says now: a reason that opens after preparation settles
  // shows a denial that arrived meanwhile, with its GRANT.
  const shown = useRef({ denied: false, reason, grantSql });
  shown.current = { denied: !!denied && reason === denied.disabledReason, reason, grantSql };
  useEffect(() => {
    setBusy(false); setUnavailable(""); setError(""); setPendingReason(null);
    return () => { request.current?.abort(); request.current = null; };
  }, [identity, blocked]);
  // A fresh privileges report of the target's connection (a refresh, for
  // example after a GRANT or REVOKE) supersedes an earlier refusal, even when
  // its answer is unchanged; the next click prepares and checks again.
  useEffect(() => { setUnavailable(""); }, [report]);
  useEffect(() => {
    if (!pendingReason || busy) return;
    setPendingReason(null);
    if (pendingReason.key !== latest.current) return;
    const now = shown.current;
    openWhyDisabled(now.denied ? { anchor: pendingReason.anchor, reason: now.reason, grantSql: now.grantSql }
      : { anchor: pendingReason.anchor, reason: pendingReason.reason });
  }, [pendingReason, busy]);
  async function prepare(anchor: HTMLButtonElement) {
    if (!target || reason || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true); setError("");
    try {
      const result = await prepareDuckdbProfile(target, controller.signal);
      if (controller.signal.aborted || latest.current !== currentKey) return;
      if (!result.available || !result.statement) {
        const why = result.reason || "DuckDB profiling is unavailable for this query.";
        setUnavailable(why);
        setPendingReason({ key: currentKey, anchor, reason: why });
        return;
      }
      onOpenSql(result.statement, { from: connectionKey(target.connection), notice: PROFILE_NOTICE, exact: true, database: target.schema });
    } catch (e) {
      if (!controller.signal.aborted && latest.current === currentKey) setError((e as Error).message);
    } finally {
      if (request.current === controller) { request.current = null; setBusy(false); }
    }
  }
  return <span className="duckdb-plan-action">
    <button type="button" className="button small" aria-busy={busy}
      aria-disabled={!!reason || busy} data-why-reason={reason || undefined} data-why-grant={grantSql || undefined} title={reason || undefined}
      data-privilege-action="duckdb_profile" data-privilege-state={gate?.state}
      onClick={event => { if (!busy) reason ? openWhyDisabled({ anchor: event.currentTarget, reason, grantSql }) : void prepare(event.currentTarget); }}>
      {busy ? "Preparing…" : "Show DuckDB's plan"}
    </button>
    {error && <span role="alert">{error}</span>}
  </span>;
}

/** Inspect the actual completed result, never the editor's subsequently edited SQL.
 * AliSQL releases expose either explain_key/explain_value or a RESULT text table.
 * The server parser owns unwrapping and validating the cell, including errors.
 */
export function duckdbProfileCell(result: EditorRows, statement?: EditorStatement): string | null {
  if (!result.columns_known || result.truncated || result.stopped) return null;
  const single = result.columns.length === 1 && result.rows.length === 1 && result.rows[0].length === 1;
  if (single && /^run_in_duckdb\(/i.test(result.columns[0].name)) return result.rows[0][0];
  if (!/^\s*CALL\s+dbms_duckdb\.query\s*\(/i.test(statement?.sent || statement?.text || "")) return null;
  const key = result.columns.findIndex(c => c.name.toLowerCase() === "explain_key");
  const value = result.columns.findIndex(c => c.name.toLowerCase() === "explain_value");
  if (key >= 0 && value >= 0) {
    const profiles = result.rows.filter(row => row[key] === "analyzed_plan");
    return profiles.length === 1 ? profiles[0][value] ?? null : null;
  }
  return single ? result.rows[0][0] : null;
}

export function OpenDuckdbPlan({ text, onImport }: { text: string; onImport: (plan: string) => Promise<unknown> }) {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  async function open() {
    if (pending.current) return;
    pending.current = true; setBusy(true); setError("");
    try {
      const result = await importDuckdbProfile(text);
      if (alive.current) await onImport(result.plan);
    } catch (e) {
      if (alive.current) setError((e as Error).message);
    } finally {
      pending.current = false;
      if (alive.current) setBusy(false);
    }
  }
  return <span className="duckdb-plan-action">
    <ActionButton small busy={busy} busyLabel="Opening…" onClick={() => void open()}>Open as plan</ActionButton>
    {error && <span role="alert">{error}</span>}
  </span>;
}

/** How DuckDB widths read: CPU time summed over its threads, beside the
 * query's wall time. Shown only when the profile carries timings. The plan
 * screen places it above its chart and inspector grid; a Compare pane
 * shows it above its own chart. */
export function DuckdbPlanCaption({ plan }: { plan: Plan }) {
  const wall = plan.chart_data?.wall_ms;
  if (plan.analysis.source.engine !== "duckdb" || !plan.chart_data?.timing_available) return null;
  return <details className="duckdb-plan-caption">
    <summary>How to read it</summary>
    <p>Widths are CPU time summed over DuckDB's threads{typeof wall === "number" && Number.isFinite(wall)
      ? `. The query took ${time(wall)} wall time.` : "."}</p>
  </details>;
}
