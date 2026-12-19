// Workload > Recordings: short eBPF recordings of mysqld on the database
// host (bpftrace, run over the linked SSH connection). Each recording is a
// reviewed action: the exact bpftrace program and command are shown in the
// confirmation, and nothing starts without it. SSH opens only on a click
// (Check this host, Record); listing past recordings reads myflames' own
// memory. Needs a proved Remote management link and passwordless sudo for
// bpftrace (or a root login, which is root-equivalent and said so).
// Results: stacks as a flame graph, histograms as bars, tables and events.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type Connection } from "./api";
import { tracePlan, traceReadiness, traceRun, traceCancel, traceList, traceGet, traceSave, traceDelete } from "./api";
import { connectionKey, useConnectionReads } from "./binding";
import { Commands } from "./Commands";
import { mount, type ChartHandle } from "./charts";
import { foldStacks, percent, seriesBins } from "./hostFold";
import { linkGate, useHostLink } from "./hostLink";
import { mostCalls, rangeText } from "./latencyHistogram";
import type {
  CatalogEntry,
  HistogramResult,
  Recording,
  RecordingState,
  StacksResult,
  TracePlan,
  TraceReadiness,
} from "./hostTypes";
import {
  Checkbox,
  ConfirmSheet,
  DataTable,
  EmptyState,
  FactStrip,
  NumberField,
  Pill,
  PrerequisiteGate,
  StatusPill,
  ViewLayout,
  ViewStatus,
  type Column,
  type Tone,
} from "./kit";
import { useViewOnScreen } from "./viewOnScreen";

const TERMINAL: RecordingState[] = ["done", "failed", "cancelled"];
const POLL_MS = 2000;
// Match ebpf_catalog._MAX_TEXT_NOTES and its 400-character warning cap.
const MAX_NOTES = 10;
const MAX_NOTE_CHARS = 400;
type RecordingError = { message: string; needsCheck: boolean };
const recordingError = (e: unknown, fallback: string): RecordingError => ({
  message: errorText(e, fallback),
  needsCheck: e instanceof ApiError && e.code === "needs_check",
});

const STATE_WORDS: Record<RecordingState, string> = {
  planned: "Planned",
  running: "Recording",
  resolving: "Resolving symbols",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};
const STATE_TONE: Record<RecordingState, Tone> = {
  planned: "info", running: "info", resolving: "info", done: "ok", failed: "problem", cancelled: "unknown",
};
const OVERHEAD_WORDS = { low: "Low overhead", medium: "Medium overhead", high: "High overhead" } as const;

const clock = (iso: string | null | undefined) => {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(t) ? new Date(t).toLocaleTimeString() : "";
};
/** The sentence under a done recording about the SQL context. The context is
 *  server-derived (remote_trace._context_compare): read every field as
 *  optional and never throw on a missing or malformed one. */
function contextNote(recording: Recording): { text: string; title?: string; link: boolean } {
  const context = recording.context;
  if (!context || typeof context !== "object") return { text: "", link: false };
  if (context.state === "unavailable") {
    const reason = typeof context.reason === "string" && context.reason ? context.reason : "SQL context could not be sampled.";
    return { text: `No SQL context for this recording. ${reason}`, link: false };
  }
  const top = context.top && typeof context.top === "object" ? context.top : null;
  // Rows are digests present in both samples; a zero delta is not a change.
  const statements = Array.isArray(top?.statements)
    ? top.statements.filter((s) => !!s && typeof s === "object" && (Number(s.count) > 0 || Number(s.total_ms) > 0)).length
    : null;
  const waits = context.waits && typeof context.waits === "object" ? context.waits : null;
  const waitsWindow = waits?.window && typeof waits.window === "object" ? waits.window : null;
  const from = clock(recording.started_at);
  const to = clock(recording.finished_at);
  const span = from && to ? ` (${from} to ${to})` : "";
  const parts: string[] = [];
  if (top?.state === "reset") parts.push("Top statements could not be compared because the server's counters were reset");
  else if (top?.state === "unknown" || statements === null) parts.push("Top statements could not be compared because the two samples are not from the same running server");
  else parts.push(`${statements} top ${statements === 1 ? "statement" : "statements"} changed`);
  if (!waitsWindow) {
    parts.push("no wait events were compared");
  } else if (waitsWindow.status === "reset") {
    parts.push("wait events could not be compared because the server's wait counters were reset");
  } else if (waitsWindow.status === "restarted") {
    parts.push("wait events could not be compared because the server restarted");
  } else if (waitsWindow.status !== "ok") {
    parts.push("wait events could not be compared");
  } else if (Array.isArray(waitsWindow.events)) {
    const more = typeof waitsWindow.more === "number" && Number.isFinite(waitsWindow.more) && waitsWindow.more > 0
      ? Math.floor(waitsWindow.more) : 0;
    const untimed = Array.isArray(waitsWindow.untimed) ? waitsWindow.untimed.length : 0;
    const events = waitsWindow.events.length + more + untimed;
    parts.push(`${events} wait ${events === 1 ? "event" : "events"} changed`);
  } else {
    parts.push("no wait events were compared");
  }
  const note = typeof top?.note === "string" ? top.note.slice(0, 300) : "";
  return { text: `Over the same window${span}: ${parts.join("; ")}.`, title: note || undefined, link: true };
}

const optionLabel = (key: string) =>
  key === "seconds" ? "Seconds" : key === "acknowledge_overhead" ? "I accept the high overhead on this server"
    : key.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
const commandText = (command: string | string[]) => (Array.isArray(command) ? command.join(" ") : command);
const errorText = (e: unknown, fallback: string) => (e instanceof Error && e.message ? e.message : fallback);

/** The flame graph of a stacks result, drawn by the shared chart runtime. */
function FlameChart({ result, durationS, title }: { result: StacksResult; durationS: number; title: string }) {
  const host = useRef<HTMLDivElement>(null);
  const data = useMemo(() => foldStacks(result, durationS, title), [result, durationS, title]);
  const [failed, setFailed] = useState("");
  useLayoutEffect(() => {
    const element = host.current;
    if (!element) return;
    let chart: ChartHandle | null = null;
    let timer = 0;
    const draw = () => {
      chart?.destroy();
      element.replaceChildren();
      const width = Math.max(720, Math.floor(element.clientWidth) || 1200);
      try {
        setFailed("");
        chart = mount(element, data, { view: "flamegraph", width, bridge: false, options: { workspace: true } });
      } catch (e) {
        setFailed(errorText(e, "The chart could not be drawn."));
      }
    };
    draw();
    // Redraw once for a new width, not on every pixel.
    const observer = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (Math.abs((element.clientWidth || 0) - lastWidth.current) > 24) { lastWidth.current = element.clientWidth; draw(); }
      }, 150);
    });
    const lastWidth = { current: element.clientWidth };
    observer.observe(element);
    return () => {
      window.clearTimeout(timer);
      observer.disconnect();
      chart?.destroy();
    };
  }, [data]);
  return (
    <>
      {failed && <p className="form-error" role="alert">{failed}</p>}
      <div ref={host} className="rec-chart" data-chart="flamegraph" />
    </>
  );
}

function Histogram({ result }: { result: HistogramResult }) {
  return (
    <div className="rec-hist-series">
      {result.series.map((series) => {
        const bins = seriesBins(series, result.unit);
        const peak = bins.reduce((m, b) => Math.max(m, b.count), 0);
        const most = mostCalls(bins, series.count);
        const unit = result.unit === "us" ? "µs" : result.unit;
        return (
          <section key={series.label} className="rec-hist" data-series={series.label}>
            <h4>{series.label}</h4>
            <p>
              {series.count.toLocaleString()} calls.{" "}
              {most ? `Most took ${rangeText(most.low_ms, most.high_ms)}. ` : ""}
              {series.p50 !== null && series.p95 !== null && series.p99 !== null
                ? `Median ${series.p50} ${unit}, 95th percentile ${series.p95} ${unit}, 99th ${series.p99} ${unit}${series.estimated ? " (estimates from doubling buckets)" : ""}.`
                : ""}
            </p>
            {bins.map((b) => (
              <div key={b.index} className="rec-hist-row" data-empty={b.count === 0 ? "true" : undefined}>
                <span className="rec-hist-label">{rangeText(b.low_ms, b.high_ms)}</span>
                <span className="rec-hist-bar" style={{ width: `${peak ? Math.max(0.5, (b.count / peak) * 100) : 0}%` }} role="img"
                  aria-label={`${b.count} calls from ${rangeText(b.low_ms, b.high_ms)}`} />
                <span className="rec-hist-count">{b.count.toLocaleString()}</span>
              </div>
            ))}
          </section>
        );
      })}
      <p className="hint">Bars run from fast at the top to slow at the bottom, on a time axis that doubles at each step. A recording with fewer slow calls is better.</p>
    </div>
  );
}

function ResultTable({ result }: { result: Extract<NonNullable<Recording["result"]>, { kind: "table" }> }) {
  type Row = Record<string, string | number | null>;
  const columns: Column<Row>[] = result.columns.map((c, i) => ({
    key: c.key,
    label: c.unit ? `${c.label} (${c.unit})` : c.label,
    flex: i === 0,
    num: result.rows.some((r) => typeof r[c.key] === "number"),
    sort: (r: Row) => r[c.key] ?? null,
    render: (r: Row) => (r[c.key] === null || r[c.key] === undefined ? "—" : String(r[c.key])),
  }));
  return (
    <>
      <DataTable label="Recording result" columns={columns} rows={result.rows} rowKey={(r) => JSON.stringify(r)} empty="The recording saw nothing." />
      <p className="hint">Time columns: lower is better. Count columns show how often something happened; they are not good or bad by themselves.</p>
    </>
  );
}

// Event names from ebpf_catalog._parse_fault_oom_line; anything else shows as sent.
const EVENT_LABELS: Record<string, string> = {
  major_fault: "Major page fault",
  oom_kill: "OOM kill of a mysqld thread",
  oom_unclassified: "OOM kill of another process",
};
const FIELD_LABELS: Record<string, string> = { event: "Event", thread: "Thread kind", comm: "Thread name", tid: "Thread ID", count: "Count" };
const eventText = (k: string, v: string | number | null | undefined) =>
  v === null || v === undefined ? "—" : k === "event" && typeof v === "string" && EVENT_LABELS[v] ? EVENT_LABELS[v] : String(v);

function ResultEvents({ result }: { result: Extract<NonNullable<Recording["result"]>, { kind: "events" }> }) {
  const keys = Array.from(new Set(result.events.flatMap((e) => Object.keys(e.fields))));
  type Row = { at_s: number; fields: Record<string, string | number | null> };
  const columns: Column<Row>[] = [
    { key: "at", label: "At (s)", num: true, sort: (r) => r.at_s, render: (r) => r.at_s.toFixed(3) },
    ...keys.map((k) => ({ key: `f:${k}`, label: FIELD_LABELS[k] || k, render: (r: Row) => eventText(k, r.fields[k]) })),
  ];
  const summary = result.fault_summary || [];
  type FaultRow = (typeof summary)[number];
  const faultColumns: Column<FaultRow>[] = [
    { key: "thread", label: "Thread kind", flex: true, sort: (r) => r.thread, render: (r) => r.thread || "—" },
    { key: "comm", label: "Thread name", sort: (r) => r.comm, render: (r) => r.comm || "—" },
    { key: "tid", label: "Thread ID", num: true, sort: (r) => r.tid, render: (r) => (r.tid === null ? "—" : String(r.tid)) },
    { key: "count", label: "Major faults", num: true, sort: (r) => r.count, render: (r) => r.count.toLocaleString() },
  ];
  return (
    <>
      {result.fault_summary && (
        <section className="rec-fault-summary" aria-label="Major page faults over the recording">
          <h4>Major page faults over the whole recording</h4>
          <DataTable label="Major page faults" columns={faultColumns} rows={summary}
            rowKey={(r) => `${r.tid ?? ""}:${r.comm}`} empty="No thread of the server had a major page fault." />
          <p className="hint">Each major fault waited for a read from disk. Counts cover the whole recording; fewer is better.</p>
        </section>
      )}
      <DataTable label="Recording events" columns={columns} rows={result.events} rowKey={(r) => `${r.at_s}:${JSON.stringify(r.fields)}`} empty="No event was recorded." />
      <p className="hint">Each row is one event in time order. Fewer events is better.{result.dropped > 0 ? ` ${result.dropped.toLocaleString()} rows were dropped because there were too many.` : ""}</p>
    </>
  );
}

function ResultView({ recording, entry }: { recording: Recording; entry: CatalogEntry | undefined }) {
  const result = recording.result;
  const title = entry?.title || recording.catalog_id;
  if (!result) return <p className="hint">This recording has no result.</p>;
  if ("error" in result) return <p className="form-error" role="alert">{result.error}</p>;
  switch (result.kind) {
    case "stacks":
      return (
        <>
          <p>
            {result.total.toLocaleString()} samples over {recording.duration_s ?? "?"} s. {result.truncated ? "Only the heaviest stacks are kept. " : ""}
            {result.early_stop_note || (result.early_stop_ratio > 0 ? `${percent(result.early_stop_ratio)} of samples stop early.` : "")}
          </p>
          <FlameChart result={result} durationS={recording.duration_s || 30} title={title} />
          <p className="hint" data-direction="flamegraph">
            Wider means more samples, so more CPU time spent there: a wide frame near the top is where the time goes, and narrower is better. Hot color marks frames with more time of their own.
            Times are each frame's share of the {recording.duration_s ?? "?"} s recording, so they are estimates; the tooltip gives the sample counts. Click a frame to zoom.
          </p>
        </>
      );
    case "histogram":
      return <Histogram result={result} />;
    case "table":
      return <ResultTable result={result} />;
    case "events":
      return <ResultEvents result={result} />;
  }
}

export function RecordingsView({
  connection,
  disabled,
  onBack,
  hostReadiness,
  onOpenRemoteSetup,
  onOpenView,
}: {
  connection: Connection;
  disabled: boolean;
  onBack?: () => void;
  /** The readiness the Host reading already carried (same connection), so Recordings need not open SSH again. */
  hostReadiness?: TraceReadiness | null;
  onOpenRemoteSetup?: (profileId?: string | null) => void;
  onOpenView?: (view: string) => void;
}) {
  const key = connectionKey(connection);
  // One state per connection: choosing another connection starts clean.
  return (
    <RecordingsFor key={key} connection={connection} disabled={disabled} onBack={onBack} hostReadiness={hostReadiness}
      onOpenRemoteSetup={onOpenRemoteSetup} onOpenView={onOpenView} />
  );
}

function RecordingsFor({ connection, disabled, onBack, hostReadiness, onOpenRemoteSetup, onOpenView }: {
  connection: Connection;
  disabled: boolean;
  onBack?: () => void;
  hostReadiness?: TraceReadiness | null;
  onOpenRemoteSetup?: (profileId?: string | null) => void;
  onOpenView?: (view: string) => void;
}) {
  const reads = useConnectionReads(connection);
  const { link, recheck } = useHostLink(connection);
  const onScreen = useViewOnScreen();
  const [own, setOwn] = useState<TraceReadiness | null>(null);
  const readiness = own || hostReadiness || null;
  const [recordings, setRecordings] = useState<Recording[]>([]);
  const [selected, setSelected] = useState("");
  const [values, setValues] = useState<Record<string, Record<string, number | boolean>>>({});
  const [planning, setPlanning] = useState("");
  const [planErrors, setPlanErrors] = useState<Record<string, RecordingError | undefined>>({});
  const [review, setReview] = useState<{ entry: CatalogEntry; plan: TracePlan } | null>(null);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<RecordingError | null>(null);
  const checking = useRef(false);
  const [cancelNote, setCancelNote] = useState<Record<string, string>>({});
  const [busyUntil, setBusyUntil] = useState<string | null>(null);
  const [error, setError] = useState("");
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  const gateLink = link === "unsaved" || link === "none" || link === "stale";
  const catalog = readiness?.catalog ?? [];
  const entryOf = (id: string) => catalog.find((c) => c.id === id);
  const merge = useCallback((next: Recording) => {
    setRecordings((list) => {
      const at = list.findIndex((r) => r.recording_id === next.recording_id);
      if (at < 0) return [next, ...list];
      const copy = [...list];
      copy[at] = { ...copy[at], ...next };
      return copy;
    });
  }, []);

  // Past recordings live in myflames' memory: listing them never opens SSH.
  const loadList = useCallback(async () => {
    try {
      const answer = await traceList(connection);
      if (mounted.current) setRecordings((old) => {
        const fresh = new Map(answer.recordings.map((r) => [r.recording_id, r]));
        // Keep a result already fetched; the list may carry only the summary.
        return answer.recordings.map((r) => ({ ...(old.find((o) => o.recording_id === r.recording_id) || {}), ...fresh.get(r.recording_id)! }));
      });
    } catch (e) {
      if (mounted.current) setError(errorText(e, "Could not list the recordings."));
    }
  }, [connection]);
  useEffect(() => {
    if (onScreen && link === "linked") void loadList();
  }, [onScreen, link, loadList]);

  // Poll the recordings that are still going; stop when all are over.
  const active = recordings.filter((r) => !TERMINAL.includes(r.state));
  const activeIds = active.map((r) => r.recording_id).join(",");
  useEffect(() => {
    if (!activeIds) return;
    const id = window.setInterval(() => {
      for (const rid of activeIds.split(",")) {
        void traceGet(rid).then((r) => { if (mounted.current) merge(r); }).catch(() => undefined);
      }
    }, POLL_MS);
    return () => window.clearInterval(id);
  }, [activeIds, merge]);
  // A finished recording fetches its full result once.
  useEffect(() => {
    for (const r of recordings) {
      if (r.state === "done" && !r.result && !r.reason) void traceGet(r.recording_id).then((full) => { if (mounted.current) merge(full); }).catch(() => undefined);
    }
  }, [recordings, merge]);

  async function check() {
    if (checking.current || disabled || gateLink) return;
    checking.current = true;
    recheck();
    try {
      await reads.run("recordings:readiness", "Checking the host over SSH…", (c, signal) => traceReadiness(c, signal),
      (b) => {
        setOwn(b.report); setBusyUntil(b.report.busy_until); setError("");
        setPlanErrors((all) => Object.fromEntries(Object.entries(all).filter(([, e]) => !e?.needsCheck)));
        if (runError?.needsCheck) { setRunError(null); setReview(null); }
      });
    } finally { checking.current = false; }
  }

  const hostBusy = active.length > 0 || (!!(busyUntil || readiness?.busy_until) && Date.parse((busyUntil || readiness?.busy_until)!) > Date.now());
  const busyText = active.length
    ? "A recording is running on this host."
    : `The host is busy with an earlier recording until ${clock(busyUntil || readiness?.busy_until)}.`;

  const valueOf = (entry: CatalogEntry, name: string) => {
    const spec = entry.options[name];
    const mine = values[entry.id]?.[name];
    if (mine !== undefined) return mine;
    return "default" in spec ? spec.default : false;
  };
  const optionsOf = (entry: CatalogEntry) => {
    const out: Record<string, number | boolean> = {};
    for (const name of Object.keys(entry.options)) out[name] = valueOf(entry, name);
    return out;
  };
  const setValue = (id: string, name: string, v: number | boolean) => setValues((all) => ({ ...all, [id]: { ...(all[id] || {}), [name]: v } }));
  const blocked = (entry: CatalogEntry): string => {
    if (readiness?.state !== "ready") return "Check the host first.";
    if (!entry.enabled) return entry.why_not || "Not available on this host.";
    if (hostBusy) return busyText;
    for (const [name, spec] of Object.entries(entry.options)) {
      if ("type" in spec && spec.required && valueOf(entry, name) !== true) return `Tick "${optionLabel(name)}" first.`;
      if ("min" in spec) {
        const v = Number(valueOf(entry, name));
        if (!Number.isInteger(v) || v < spec.min || v > spec.max) return `${optionLabel(name)} must be a whole number from ${spec.min} to ${spec.max}.`;
      }
    }
    return "";
  };

  async function plan(entry: CatalogEntry) {
    setPlanning(entry.id);
    setPlanErrors((e) => ({ ...e, [entry.id]: undefined }));
    try {
      const made = await tracePlan(connection, entry.id, optionsOf(entry));
      if (mounted.current) { setReview({ entry, plan: made }); setRunError(null); }
    } catch (e) {
      if (mounted.current) setPlanErrors((all) => ({ ...all, [entry.id]: recordingError(e, "The plan was refused.") }));
    } finally {
      if (mounted.current) setPlanning("");
    }
  }
  async function confirm() {
    if (!review) return;
    setRunning(true);
    setRunError(null);
    try {
      const started = await traceRun(review.plan.token);
      merge({ recording_id: started.recording_id, catalog_id: review.entry.id, state: started.state, duration_s: review.plan.duration_s, started_at: new Date().toISOString() });
      setSelected(started.recording_id);
      setReview(null);
    } catch (e) {
      setRunError(recordingError(e, "The recording did not start."));
    } finally {
      if (mounted.current) setRunning(false);
    }
  }
  async function cancel(r: Recording) {
    try {
      const answer = await traceCancel(r.recording_id);
      if (answer.state && answer.state !== "cancelled" && answer.state !== "running" && answer.state !== "resolving") {
        // The recording finished before Stop took effect: show its own outcome.
        merge({ ...r, state: answer.state });
        setCancelNote((n) => { const next = { ...n }; delete next[r.recording_id]; return next; });
        return;
      }
      const ends = answer.busy_until || (r.started_at && r.duration_s ? new Date(Date.parse(r.started_at) + r.duration_s * 1000).toISOString() : null);
      if (answer.busy_until) setBusyUntil(answer.busy_until);
      else if (ends) setBusyUntil(ends);
      merge({ ...r, state: answer.state || "cancelled" });
      setCancelNote((n) => ({ ...n, [r.recording_id]: answer.message
        || `Cancelled here. bpftrace on the host ends by itself when its ${r.duration_s ?? "set"} s are over${ends ? `, at about ${clock(ends)}` : ""}, and the host stays busy until then, so a new recording cannot start before.` }));
    } catch (e) {
      setError(errorText(e, "Cancel did not reach the server."));
    }
  }
  async function keep(r: Recording) {
    try { await traceSave(r.recording_id); merge({ ...r, saved: true }); } catch (e) { setError(errorText(e, "Could not save the recording.")); }
  }
  async function remove(r: Recording) {
    try {
      await traceDelete(r.recording_id);
      setRecordings((list) => list.filter((x) => x.recording_id !== r.recording_id));
      setSelected((s) => (s === r.recording_id ? "" : s));
    } catch (e) { setError(errorText(e, "Could not delete the recording.")); }
  }

  const shown = recordings.find((r) => r.recording_id === selected) || null;
  const sudo = readiness?.ebpf?.sudo;
  const bt = readiness?.ebpf?.bpftrace;
  const loading = !!reads.loading;
  const checkAgainButton = (
    <button type="button" className="button" data-action="check-host-again"
      disabled={disabled || gateLink || loading} onClick={() => void check()}>
      {loading ? "Checking host…" : "Check host again"}
    </button>
  );
  const linkButton = (
    <button type="button" className="button primary" data-action="link-ssh-host" disabled={!onOpenRemoteSetup}
      onClick={() => onOpenRemoteSetup?.(connection.profile_id || null)}>
      Link SSH host
    </button>
  );
  const notReady = readiness && readiness.state !== "ready";
  const elapsedOf = (r: Recording) => {
    const t = r.started_at ? Date.parse(r.started_at) : NaN;
    return Number.isFinite(t) ? Math.max(0, Math.round((Date.now() - t) / 1000)) : null;
  };

  return (
    <ViewLayout
      id="recordings"
      title="Recordings"
      className="recordings-view"
      onBack={onBack}
      info={
        <>
          <p>Short recordings of mysqld on the database host with eBPF: where CPU goes, how long fsync takes, which syscalls run. They answer questions the server's own counters cannot.</p>
          <p>Each recording shows its exact program and command before it runs, ends by itself, and is logged in the audit. Nothing is installed on the host.</p>
        </>
      }
      onRefresh={() => void check()}
      refreshLabel="Check this host"
      refreshBusyLabel="Checking host…"
      refreshDisabled={disabled || gateLink}
      loading={loading}
      status={<ViewStatus loading={reads.loading} error={reads.error || error} errorCode={reads.errorCode} onStop={reads.stop}
        onRetry={reads.error ? () => void check() : undefined} doneAt={reads.doneAt} />}
    >
      {gateLink && (
        <div data-recordings-state="no_link">
          <PrerequisiteGate action={linkButton}>{linkGate(link)}</PrerequisiteGate>
        </div>
      )}
      {!gateLink && !readiness && !loading && (
        <EmptyState icon="run" title="Check this host first"
          action={<button type="button" className="button primary" disabled={disabled} onClick={() => void check()}>Check this host</button>}>
          Checking opens the linked SSH connection and looks for bpftrace and passwordless sudo. It changes nothing.
        </EmptyState>
      )}
      {notReady && (
        <div data-recordings-state={readiness.state}>
          <PrerequisiteGate action={readiness.state === "no_link" || readiness.state === "invalid_link" || readiness.state === "not_proved" ? linkButton : undefined}>
            {readiness.reason || "Recordings need a proved Remote management link for this connection."}
          </PrerequisiteGate>
        </div>
      )}
      {readiness?.ebpf && (
        <>
          <FactStrip label="Recording readiness" facts={[
            ["bpftrace", bt?.path ? `${bt.version || "unknown version"} (${bt.path})` : "Not installed"],
            ["Sudo", readiness.ebpf.root_login ? "Root login (root-equivalent)" : sudo?.status === "allowed" ? "Allowed for bpftrace" : sudo?.status || "Unknown"],
            ["BTF", readiness.ebpf.btf === null ? "Unknown" : readiness.ebpf.btf ? "Present" : "Missing"],
            ["Lockdown", readiness.ebpf.lockdown || "Unknown"],
          ]} />
          {!bt?.path && readiness.ebpf.install_command && (
            <div className="rec-section" data-recordings-install>
              <p>bpftrace is not installed on the host. Run this on the host as an administrator. myflames never installs anything.</p>
              <Commands text={readiness.ebpf.install_command} label="Install command for bpftrace" />
            </div>
          )}
          {sudo && sudo.status !== "allowed" && !readiness.ebpf.root_login && (
            <div className="rec-section" data-recordings-sudo>
              <p>{sudo.detail || "Passwordless sudo for bpftrace is not set up."}</p>
              {sudo.sudoers_line && <Commands text={sudo.sudoers_line} label="sudoers line for bpftrace" />}
            </div>
          )}
          {sudo && sudo.status === "allowed" && !readiness.ebpf.root_login && (sudo.env_keep === "missing" || sudo.env_keep === "unknown") && (
            <div className="rec-section" data-recordings-env-keep>
              <p>{sudo.detail || "sudoers does not confirm env_keep for bpftrace."} Add this line with visudo, then check the host again; stack recordings need it on this bpftrace version.</p>
              {sudo.defaults_line && <Commands text={sudo.defaults_line} label="sudoers Defaults line for bpftrace" />}
            </div>
          )}
          {readiness.ebpf.root_login && (
            <p className="hint">This SSH login is root, so a recording runs with full root rights on the host.</p>
          )}
        </>
      )}
      {hostBusy && readiness && <p className="hint" data-recordings-busy role="status">{busyText}</p>}
      {catalog.length > 0 && (
        <section className="rec-section" aria-labelledby="rec-catalog-h">
          <h3 id="rec-catalog-h">Recordings you can make</h3>
          <p className="hint">Overhead is how much the recording slows mysqld while it runs. Lower is better.</p>
          <ul className="rec-catalog">
            {catalog.map((entry) => {
              const why = blocked(entry);
              return (
                <li key={entry.id} className="rec-card" data-catalog={entry.id} data-enabled={entry.enabled ? "true" : "false"}>
                  <div className="rec-card-head">
                    <h4>{entry.title}</h4>
                    <Pill tone={entry.overhead === "high" ? "danger" : entry.overhead === "medium" ? "warn" : "ok"}>{OVERHEAD_WORDS[entry.overhead]}</Pill>
                  </div>
                  <p className="rec-question">{entry.question}</p>
                  <div className="rec-options">
                    {Object.entries(entry.options).map(([name, spec]) =>
                      "type" in spec ? (
                        <Checkbox key={name} checked={valueOf(entry, name) === true} onChange={(v) => setValue(entry.id, name, v)} disabled={!entry.enabled}>
                          {optionLabel(name)}
                        </Checkbox>
                      ) : (
                        <label key={name}>
                          <span>{optionLabel(name)}</span>
                          <NumberField label={`${entry.title}: ${optionLabel(name)}`} value={String(valueOf(entry, name))} min={spec.min} max={spec.max}
                            unit={name === "seconds" ? "s" : undefined} disabled={!entry.enabled}
                            onChange={(t) => setValue(entry.id, name, t === "" ? NaN : Math.trunc(Number(t)))} />
                        </label>
                      ),
                    )}
                  </div>
                  <div className="rec-card-foot">
                    <button type="button" className="button primary" data-action="record" data-catalog={entry.id}
                      disabled={!!why || !!planning || disabled || loading} title={why || undefined} onClick={() => void plan(entry)}>
                      {planning === entry.id ? "Planning…" : "Record"}
                    </button>
                    {why && <span className="hint rec-why" data-why>{why}</span>}
                  </div>
                  {planErrors[entry.id] && <div className="form-error rec-card-foot" role="alert" data-plan-error>
                    <span>{planErrors[entry.id]?.message}</span>
                    {planErrors[entry.id]?.needsCheck && checkAgainButton}
                  </div>}
                </li>
              );
            })}
          </ul>
        </section>
      )}
      {active.length > 0 && (
        <section className="rec-section" aria-labelledby="rec-active-h">
          <h3 id="rec-active-h">Running now</h3>
          {active.map((r) => {
            const elapsed = elapsedOf(r);
            return (
              <div key={r.recording_id} className="rec-active" data-recording={r.recording_id} data-state={r.state} role="status">
                <p>
                  <StatusPill tone={STATE_TONE[r.state]} label={STATE_WORDS[r.state]} /> {entryOf(r.catalog_id)?.title || r.catalog_id}
                  {elapsed !== null && r.duration_s ? ` · ${Math.min(elapsed, r.duration_s)} of ${r.duration_s} s` : ""}
                </p>
                {r.state === "resolving" && <p className="hint">The recording is over. bpftrace is turning addresses into function names. This can take a few seconds.</p>}
                {r.state === "running" && <p className="hint">Cancel stops waiting here, and the host ends the recording by itself within its {r.duration_s ?? "set"} s. The host stays busy until then.</p>}
                <div className="rec-card-foot">
                  <button type="button" className="button" data-action="cancel-recording" onClick={() => void cancel(r)}>Cancel</button>
                </div>
              </div>
            );
          })}
        </section>
      )}
      {Object.entries(cancelNote).map(([id, text]) => (
        <p key={id} className="hint" data-cancel-note={id} role="status">{text}</p>
      ))}
      {recordings.length > 0 && (
        <section className="rec-section" aria-labelledby="rec-list-h">
          <h3 id="rec-list-h">This session's recordings</h3>
          <ul className="rec-list">
            {recordings.map((r) => (
              <li key={r.recording_id}>
                <button type="button" className="button" data-recording-row={r.recording_id} aria-current={r.recording_id === selected ? "true" : undefined}
                  onClick={() => setSelected(r.recording_id)}>
                  {entryOf(r.catalog_id)?.title || r.catalog_id} · {STATE_WORDS[r.state]}{r.started_at ? ` · ${clock(r.started_at)}` : ""}{r.saved ? " · saved" : ""}
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
      {shown && (
        <section className="rec-result" aria-label="Recording result" data-result={shown.recording_id} data-kind={shown.result && "kind" in shown.result ? shown.result.kind : undefined}>
          <h3>{entryOf(shown.catalog_id)?.title || shown.catalog_id}</h3>
          {shown.state === "done" && <ResultView recording={shown} entry={entryOf(shown.catalog_id)} />}
          {shown.state === "done" && shown.result && "kind" in shown.result && !!shown.result.notes?.length && (
            <section className="rec-notes" aria-label="Notes">
              <h4>Notes</h4>
              <ul>{shown.result.notes.slice(0, MAX_NOTES).map((note, index) => (
                <li key={index}>{Array.from(note).slice(0, MAX_NOTE_CHARS).join("")}</li>
              ))}</ul>
            </section>
          )}
          {shown.state === "failed" && <p className="form-error" role="alert">{shown.reason || (shown.result && "error" in shown.result ? shown.result.error : "The recording failed.")}</p>}
          {shown.state === "cancelled" && <p className="hint">This recording was cancelled here, so it has no result.</p>}
          {!TERMINAL.includes(shown.state) && <p className="hint">{STATE_WORDS[shown.state]}. The result appears here when it ends.</p>}
          {shown.state === "done" && shown.context && (() => {
            const note = contextNote(shown);
            return (
              <p className="hint" data-recording-context title={note.title}>
                {note.text}{" "}
                {note.link && onOpenView && <button type="button" className="text-button" onClick={() => onOpenView("top")}>Open Top statements</button>}
              </p>
            );
          })()}
          <div className="rec-card-foot">
            {shown.state === "done" && !shown.saved && (
              <button type="button" className="button" data-action="save-recording" onClick={() => void keep(shown)}>Keep this recording</button>
            )}
            {shown.state === "done" && shown.saved && <span className="hint">Saved on this computer: the parsed result only.</span>}
            {TERMINAL.includes(shown.state) && (
              <button type="button" className="button" data-action="delete-recording" onClick={() => void remove(shown)}>Delete</button>
            )}
          </div>
        </section>
      )}
      {review && (
        <ConfirmSheet
          eyebrow="Recording on the database host"
          title={`Record: ${review.entry.title}`}
          description={`This runs bpftrace on the host for ${review.plan.duration_s} s. ${OVERHEAD_WORDS[review.plan.overhead]}. It reads kernel events for mysqld only and writes nothing on the host.`}
          confirmLabel="Start recording"
          confirmTone="primary"
          busy={running || loading}
          busyLabel={loading ? "Checking host…" : "Starting…"}
          progress="Waiting for the host"
          onCancel={() => { if (!running) { setReview(null); setRunError(null); } }}
          onConfirm={() => void confirm()}
          className="recording-confirm"
        >
          <p><strong>Command on the host</strong></p>
          <Commands text={commandText(review.plan.command)} label="Command that runs on the host" />
          <p><strong>bpftrace program</strong></p>
          <div className="rec-program"><Commands text={review.plan.program} label="bpftrace program that runs" /></div>
          {review.plan.note && <p className="hint" data-plan-note>{Array.from(review.plan.note).slice(0, MAX_NOTE_CHARS).join("")}</p>}
          <p className="hint">The recording ends by itself after {review.plan.duration_s} s; symbol names are resolved for up to {review.plan.kill_budget_s} s in total. Cancel stops waiting here, not on the host.</p>
          {runError && <div className="form-error rec-card-foot" role="alert" data-run-error>
            <span>{runError.message}</span>{runError.needsCheck && checkAgainButton}
          </div>}
        </ConfirmSheet>
      )}
    </ViewLayout>
  );
}
