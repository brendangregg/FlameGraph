// Unit tests for hostFold.ts (Recordings: stacks folded into chart-data for the
// flame graph, histogram series as display bins). Run: node test/host-fold.mjs
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { transformWithEsbuild } from "vite";

const source = await fs.readFile(new URL("../src/hostFold.ts", import.meta.url), "utf8");
const { code } = await transformWithEsbuild(source, "hostFold.ts", { loader: "ts", format: "esm", target: "es2020" });
const { MAX_FRAMES, OTHER_LABEL, foldStacks, percent, seriesBins, unitToMs } =
  await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));

const stacks = {
  kind: "stacks", total: 380, truncated: false, early_stop_ratio: 0.04, early_stop_note: "",
  stacks: [
    { thread: "connection", count: 120, frames: ["start_thread", "handle_connection", "do_command"] },
    { thread: "connection", count: 80, frames: ["start_thread", "handle_connection", "fsync"] },
    { thread: "ib_log_flush", count: 20, frames: ["start_thread", "log_flusher", "fsync"] },
  ],
};
const byLabel = (data, label) => data.nodes.filter((n) => n.short_label === label);

// ---- one tree: process, thread kind, frames root first ---------------------------
const data = foldStacks(stacks, 30, "CPU profile");
assert.equal(data.schema_version, "chart-data-2.0");
const root = data.nodes.find((n) => n.id === data.root_id);
assert.equal(root.short_label, "mysqld");
assert.deepEqual(root.children.map((id) => data.nodes.find((n) => n.id === id).short_label).sort(), ["connection", "ib_log_flush"]);
// The root's width is the whole recording; frames are their share of the samples.
assert.equal(Math.round(root.total_ms), 30000);
const handle = byLabel(data, "handle_connection")[0];
assert.equal(Math.round(handle.total_ms), Math.round((200 / 220) * 30000));
assert.equal(handle.self_ms, 0, "a frame with only callees has no time of its own");
const doCommand = byLabel(data, "do_command")[0];
assert.equal(Math.round(doCommand.self_ms), Math.round((120 / 220) * 30000));
assert.match(doCommand.flame_details, /120 of 220 samples/);
// The same function under different parents stays two frames (it is a tree, not a table).
assert.equal(byLabel(data, "fsync").length, 2);
// Children keep the order the heaviest stack first, and every id is unique.
assert.equal(new Set(data.nodes.map((n) => n.id)).size, data.nodes.length);
for (const node of data.nodes) for (const child of node.children) assert.equal(data.nodes.find((n) => n.id === child).parent_id, node.id);

// ---- nothing to draw ----------------------------------------------------------------
const none = foldStacks({ ...stacks, stacks: [] }, 30, "empty");
assert.equal(none.nodes.length, 1);
assert.equal(none.nodes[0].total_ms, 0);
// Bad counts are ignored, never turned into NaN widths.
const bad = foldStacks({ ...stacks, stacks: [{ thread: "x", count: NaN, frames: ["a"] }, { thread: "x", count: -4, frames: ["b"] }, ...stacks.stacks] }, 30, "bad");
assert.equal(Math.round(bad.nodes.find((n) => n.id === bad.root_id).total_ms), 30000);
assert.ok(bad.nodes.every((n) => Number.isFinite(n.self_ms) && Number.isFinite(n.total_ms)));

// ---- host text is data: a frame named like markup stays a label ------------------------
const hostile = foldStacks({ ...stacks, stacks: [{ thread: "<img onerror=x>", count: 5, frames: ["<script>alert(1)</script>"] }] }, 30, "h");
assert.ok(byLabel(hostile, "<script>alert(1)</script>").length === 1);

// ---- a huge result is capped and the rest folds into one frame --------------------------
const many = { ...stacks, stacks: Array.from({ length: MAX_FRAMES + 500 }, (_, i) => ({ thread: "t", count: 1 + (i % 3), frames: [`f${i}`] })) };
const capped = foldStacks(many, 30, "many");
assert.ok(capped.nodes.length <= MAX_FRAMES + 2, `capped at ${capped.nodes.length}`);
assert.ok(byLabel(capped, OTHER_LABEL).length === 1, "the lightest stacks fold into one frame");
assert.equal(Math.round(capped.nodes.find((n) => n.id === capped.root_id).total_ms), 30000, "no samples are lost");

// ---- histogram bins: gaps become an empty bin, order is fast to slow -----------------------
const series = { label: "x", count: 60, p50: 1, p95: 2, p99: 3, buckets: [
  { low: 1024, high: 2048, count: 10 }, { low: 256, high: 512, count: 40 }, { low: 512, high: 1024, count: 0 }, { low: 4096, high: 8192, count: 10 },
] };
const bins = seriesBins(series, "us");
assert.deepEqual(bins.map((b) => b.count), [40, 0, 10, 0, 10]);
assert.deepEqual(bins.map((b) => [b.low_ms, b.high_ms]), [[0.256, 0.512], [0.512, 1.024], [1.024, 2.048], [2.048, 4.096], [4.096, 8.192]]);
assert.deepEqual(seriesBins({ ...series, buckets: [] }, "us"), []);
assert.equal(unitToMs("ns"), 1e-6);
assert.equal(unitToMs("us"), 1e-3);
assert.equal(unitToMs("ms"), 1);

// ---- the share of early-stop samples as text -----------------------------------------------
assert.equal(percent(0.04), "4%");
assert.equal(percent(0.5), "50%");
assert.equal(percent(0.004), "0.4%");
assert.equal(percent(null), "unknown");
console.log("host-fold: ok");
