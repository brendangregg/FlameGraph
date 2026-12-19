// Metric tiles, tile grids and sparklines for the server views. Only lazy
// places use them, so they load with those places instead of the entry chunk
// (docs/DEVELOPER_REFERENCE.md, "Bundle and lazy loading").
import { Children, type CSSProperties, type ReactNode } from "react";
import { StatusPill, moveRowFocus, type Selection, type Tone } from "./kit";

// ---- Metric tiles ------------------------------------------------------------

export function MetricTile({
  rowKey,
  selection,
  label,
  value,
  unit,
  tone,
  toneLabel,
  trend,
  attrs,
  compare,
  badge,
}: {
  rowKey: string;
  selection?: Selection;
  label: string;
  value: string;
  unit?: string;
  tone?: Tone;
  toneLabel?: string;
  trend?: ReactNode;
  attrs?: Record<string, string | undefined>;
  /** One short muted line under the value (a baseline's "was 12/s"). */
  compare?: ReactNode;
  /** A marker after the status (a changed verdict). */
  badge?: ReactNode;
}) {
  const selected = !!selection && selection.key === rowKey;
  const content = (
    <>
      <span className="tile-label">{label}</span>
      <span className="tile-value">
        {value}
        {unit && <span className="tile-unit">{unit === "%" || unit.startsWith("/") ? unit : ` ${unit}`}</span>}
      </span>
      {compare && <span className="tile-compare">{compare}</span>}
      <span className="tile-foot">
        {/* A tile without a threshold (info, no label of its own) draws no
            marker: a lone dash in most tiles read as missing data. */}
        {tone && !(tone === "info" && !toneLabel) && <StatusPill tone={tone} label={toneLabel} quiet />}
        {badge}
        {trend}
      </span>
    </>
  );
  return (
    <li className={`tile-item${tone ? ` is-${tone}` : ""}`} {...(attrs || {})}>
      {selection ? (
        <button
          type="button"
          className={`metric-tile${selected ? " is-selected" : ""}`}
          data-row-key={rowKey}
          data-row-axis="both"
          aria-current={selected ? "true" : undefined}
          onClick={() => selection.select(rowKey, true)}
          onKeyDown={(e) => {
            const next = moveRowFocus(e, "button.metric-tile[data-row-key]", ".view-main, [data-rows]");
            if (next?.dataset.rowKey) selection.select(next.dataset.rowKey, false);
          }}
        >
          {content}
        </button>
      ) : (
        <div className="metric-tile is-static">{content}</div>
      )}
    </li>
  );
}

/** Equal-width tiles: every tile in a grid has the same width. The frame is a
 * size container, so kit.css picks the column count from the tile count and
 * the room the grid has: up to six in one row, seven or eight as rows of
 * four, and balanced rows (three, then two) when a row does not fit. */
export function TileGrid({ label, children }: { label: string; children: ReactNode }) {
  const tiles = Children.toArray(children).length;
  const columns = tiles <= 6 ? Math.max(1, tiles) : tiles <= 8 ? 4 : 6;
  return (
    <div className="tile-grid-frame">
      <ul className="tile-grid" aria-label={label} data-tiles={tiles > 8 ? "many" : tiles}
        style={{ "--tiles": columns } as CSSProperties}>
        {children}
      </ul>
    </div>
  );
}

// ---- Sparkline ----------------------------------------------------------------

export type TrendPoint = { at: string; value: number };
/** How a series of readings reads on screen: how many there are, the latest,
 * the lowest and highest as *format* writes them, and steady when two or more
 * readings all show the same text (a Min equal to its Max says nothing). Only
 * the server's values are formatted; nothing is computed from them. */
export type TrendRange = { readings: number; current: string; low: string; high: string; steady: boolean };
export function trendRange(points: TrendPoint[], format: (value: number) => string): TrendRange | null {
  if (!points.length) return null;
  const values = points.map((p) => p.value);
  const low = format(Math.min(...values));
  const high = format(Math.max(...values));
  return { readings: points.length, current: format(values[values.length - 1]), low, high, steady: points.length > 1 && low === high };
}
/** A small single-series trend: muted line, the latest point in the accent,
 * each sample's value on hover, and a text summary for screen readers. */
export function Sparkline({
  points,
  label,
  format,
  width = 96,
  height = 22,
  className = "",
}: {
  points: TrendPoint[];
  label: string;
  format: (value: number) => string;
  width?: number;
  height?: number;
  className?: string;
}) {
  if (points.length < 2) return null;
  const pad = 3;
  const values = points.map((p) => p.value);
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const step = (width - 2 * pad) / (points.length - 1);
  const x = (i: number) => pad + i * step;
  const y = (v: number) => height - pad - ((v - min) / span) * (height - 2 * pad);
  const path = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`).join(" ");
  const last = points[points.length - 1];
  const range = trendRange(points, format) as TrendRange;
  const summary = range.steady
    ? `${label}, last ${points.length} samples: steady at ${range.current}`
    : `${label}, last ${points.length} samples: low ${range.low}, high ${range.high}, latest ${range.current}`;
  return (
    <svg className={`sparkline ${className}`} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" role="img" aria-label={summary}>
      <title>{summary}</title>
      <path d={path} className="sparkline-line" vectorEffect="non-scaling-stroke" />
      {points.map((p, i) => (
        <rect key={i} className="sparkline-hit" x={x(i) - step / 2} y={0} width={step} height={height}>
          <title>{`${new Date(p.at).toLocaleTimeString()}: ${format(p.value)}`}</title>
        </rect>
      ))}
      <circle cx={x(points.length - 1)} cy={y(last.value)} r={2.5} className="sparkline-last" />
    </svg>
  );
}
