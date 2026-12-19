// Pure helpers for the Recordings view: a stacks result folded into
// chart-data (the flame graph in charts/flamegraph.ts draws it), a histogram
// series as display bins (the shape latencyHistogram.ts summarizes), and
// small text helpers. No React and no runtime imports, so node tests run it.
import type { ChartData, ChartNode } from "./charts/core/types";
import type { HistogramSeries, StacksResult } from "./hostTypes";

/** Most distinct frames drawn; the rest of the samples fold into one frame. */
export const MAX_FRAMES = 8000;
/** Label of the frame that holds the samples past MAX_FRAMES. */
export const OTHER_LABEL = "(other, not drawn)";

/** One folded frame while the tree is built. */
type Folded = { id: string; label: string; own: number; kids: Map<string, Folded>; threads: Map<string, number> };

/** The stacks of a recording as one tree: a root named after the process,
 * then each thread kind, then the frames from the root of the call to the
 * leaf (the order the result carries). A frame's width is its samples.
 *
 * The flame graph view measures time, so each sample counts as its share of
 * the recording: samples / total samples x the recording's seconds. Widths and
 * percentages are exact for the samples; the times are estimates, and each
 * frame's tooltip says how many samples it holds. */
export function foldStacks(result: StacksResult, durationS: number, title: string, rootLabel = "mysqld"): ChartData {
  const total = result.stacks.reduce((sum, s) => sum + (Number.isFinite(s.count) && s.count > 0 ? s.count : 0), 0);
  const windowMs = Math.max(1, durationS) * 1000;
  let serial = 0;
  const make = (label: string): Folded => ({ id: `f${serial++}`, label, own: 0, kids: new Map(), threads: new Map() });
  const root = make(rootLabel);
  let frames = 1;
  let other: Folded | null = null;
  // Heaviest stacks first, so the frames that get cut are the lightest.
  const ordered = [...result.stacks].filter((s) => s.count > 0 && Number.isFinite(s.count)).sort((a, b) => b.count - a.count);
  for (const stack of ordered) {
    let node = root;
    const path = [stack.thread || "thread", ...stack.frames];
    let dropped = false;
    for (const label of path) {
      let next = node.kids.get(label);
      if (!next) {
        if (frames >= MAX_FRAMES) { dropped = true; break; }
        next = make(label);
        node.kids.set(label, next);
        frames++;
      }
      node = next;
    }
    if (dropped) {
      if (!other) { other = make(OTHER_LABEL); root.kids.set(OTHER_LABEL, other); }
      node = other;
    }
    node.own += stack.count;
    node.threads.set(stack.thread, (node.threads.get(stack.thread) || 0) + stack.count);
  }
  const nodes: ChartNode[] = [];
  const walk = (f: Folded, parent: ChartNode | null, depth: number): number => {
    const node = blankNode(f.id, f.label, parent?.id ?? null, depth);
    node.self_ms = total > 0 ? (f.own / total) * windowMs : 0;
    nodes.push(node);
    if (parent) parent.children.push(node.id);
    let sum = f.own;
    for (const kid of f.kids.values()) sum += walk(kid, node, depth + 1);
    node.total_ms = total > 0 ? (sum / total) * windowMs : 0;
    node.flame_details = `${sum.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} samples (${f.own.toLocaleString("en-US")} in this frame itself)`;
    return sum;
  };
  walk(root, null, 0);
  return {
    schema_version: "chart-data-2.0",
    title,
    engine: "",
    display_unit: "ms",
    timing_available: true,
    root_id: root.id,
    nodes,
    projection: { focus_id: "", collapsed_ids: [], selected_id: "", metric: "self_time" },
    metrics_meta: {
      self_time: { label: "Samples", unit: "ms" }, total_time: { label: "Samples with callees", unit: "ms" },
      rows: { label: "Rows", unit: "" }, estimate_error: { label: "Estimate", unit: "" },
    },
    labels: { join_types: {}, metric_notes: { base: "", collapsed: "", select_list: "" } },
  };
}

function blankNode(id: string, label: string, parent: string | null, depth: number): ChartNode {
  return {
    id, parent_id: parent, children: [], depth, input_kind: parent ? "input" : null,
    short_label: label, full_label: label, folded_label: label, operation: label, family: "", wb_kind: "unknown",
    join_type: null, phase: "", arrow_width: 1, measured: true, self_ms: 0, total_ms: 0, actual_rows: null,
    estimated_rows: null, loops: null, first_row_ms: null, last_row_ms: null, estimated_cost: null,
    table: "", schema: "", index: "", access_type: "", index_access_type: "", condition: "", ranges: [],
    covering: null, join_algorithm: "", complexity: null, teach_index: null, highlight_id: null,
    metrics: {
      self_time: [0, ""], total_time: [0, ""], rows: [null, ""], estimate_error: [null, ""],
    },
    details_text: "", flame_details: "",
  };
}

/** The share of samples whose stack the process drew past `depth` frames, as a
 * whole percent for display. */
export function percent(ratio: number | null | undefined): string {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) return "unknown";
  const value = ratio * 100;
  return `${value >= 10 ? Math.round(value) : Number(value.toFixed(1))}%`;
}

/** Milliseconds per unit of a histogram result ("ns", "us", "ms"). */
export function unitToMs(unit: string): number {
  return unit === "ns" ? 1e-6 : unit === "us" || unit === "µs" ? 1e-3 : unit === "ms" ? 1 : unit === "s" ? 1000 : 1e-3;
}

/** A series' buckets as display bins in milliseconds, lowest first. A gap
 * between two busy buckets becomes one empty bin, so the bars stay in order
 * and the axis reads left to right from fast to slow. */
export function seriesBins(series: HistogramSeries, unit: string): { low_ms: number; high_ms: number | null; count: number; index: number }[] {
  const per = unitToMs(unit);
  const busy = series.buckets
    .filter((b) => b.count > 0 && Number.isFinite(b.low) && Number.isFinite(b.high) && b.high > b.low)
    .sort((a, b) => a.low - b.low);
  const bins: { low_ms: number; high_ms: number | null; count: number; index: number }[] = [];
  let edge: number | null = null;
  for (const b of busy) {
    if (edge !== null && b.low > edge) bins.push({ low_ms: edge * per, high_ms: b.low * per, count: 0, index: bins.length });
    bins.push({ low_ms: b.low * per, high_ms: b.high * per, count: b.count, index: bins.length });
    edge = b.high;
  }
  return bins;
}
