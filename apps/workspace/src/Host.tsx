// Workload > Host: the database host's own numbers over a short window
// (host-1.0 from myflames/host_metrics.py, judged by host_rules.py): CPU,
// pressure, memory and swap, mysqld's threads, disks and the network, read
// over the linked SSH connection. SSH opens only when you click Read host:
// opening the view reads nothing from the host. Without a proved Remote
// management link the view shows one sentence and Link SSH host.
import { useState } from "react";
import { type Connection, type HealthDiagnostic } from "./api";
import { useConnectionReads, type Bound } from "./binding";
import { hostRead } from "./api";
import { useHostLink, linkGate } from "./hostLink";
import type { HostDisk, HostReport, HostResponse } from "./hostTypes";
import { WINDOW_INTERVALS } from "./session";
import { WindowSelect, bytes, count } from "./PerfShared";
import {
  DataTable,
  Disclosure,
  EmptyState,
  Fields,
  GroupedList,
  GroupedRow,
  InspectorSection,
  PrerequisiteGate,
  StatusPill,
  SummaryLine,
  ViewLayout,
  ViewStatus,
  isIdentifier,
  type Column,
  type InspectorContent,
  type Selection,
  type Tone,
} from "./kit";
import { MetricTile, TileGrid } from "./tiles";

const pct = (v: number | null | undefined, digits = 1) => (typeof v === "number" && Number.isFinite(v) ? `${v.toFixed(digits)}` : "—");
const rate = (v: number | null | undefined) => (typeof v === "number" && Number.isFinite(v) ? count(v) : "—");
const msText = (v: number | null | undefined) => (typeof v === "number" && Number.isFinite(v) ? `${v < 10 ? v.toFixed(1) : Math.round(v)} ms` : "—");

function diagnosticWords(x: HealthDiagnostic): string {
  switch (x.status) {
    case "ok": return "OK";
    case "watch": return "Watch";
    case "problem": return "Problem";
    case "unknown": return "Unknown";
    default: return "Info";
  }
}

/** The inspector of one host diagnostic: verdict, rule, why, numbers, settings. */
export function diagnosticInspector(x: HealthDiagnostic, key: string): InspectorContent {
  return {
    key,
    title: x.title,
    meta: (
      <>
        <StatusPill tone={x.status} label={diagnosticWords(x)} />
        <span>{x.headline}</span>
      </>
    ),
    body: (
      <>
        <InspectorSection title="Verdict">
          <p>{x.verdict}</p>
        </InspectorSection>
        {x.recommendation && (x.status === "watch" || x.status === "problem") && (
          <InspectorSection title="What to do">
            <p>{x.recommendation.text}</p>
            <p className="hint">Caveat: {x.recommendation.caveat}</p>
          </InspectorSection>
        )}
        <InspectorSection title="Rule">
          <p>{x.rule}</p>
        </InspectorSection>
        <InspectorSection title="Why it matters">
          <p>{x.why}</p>
        </InspectorSection>
        {x.numbers.length > 0 && (
          <InspectorSection title="Numbers">
            <Fields
              label={`${x.title}: numbers`}
              rows={x.numbers.map((n) => [isIdentifier(n.label) ? <code>{n.label}</code> : n.label, n.text])}
            />
          </InspectorSection>
        )}
        {x.settings.length > 0 && (
          <InspectorSection title="Settings">
            <Fields label={`${x.title}: settings`} rows={x.settings.map((v) => [<code key="n">{v.name}</code>, v.display])} />
          </InspectorSection>
        )}
        {x.sources.length > 0 && <p className="hint">From {x.sources.join(", ")}</p>}
      </>
    ),
  };
}

function DiskTable({ disks }: { disks: HostDisk[] }) {
  const columns: Column<HostDisk>[] = [
    {
      key: "disk", flex: true, label: "Disk", sort: (d) => d.partition || d.device,
      render: (d) => (
        <span>
          <code>{d.partition || d.device}</code>
          {d.mount && <span className="hint"> {d.mount}</span>}
          {d.roles.length > 0 && <span className="hint"> · {d.roles.join(", ")}</span>}
        </span>
      ),
    },
    { key: "util", label: "Busy (%)", num: true, title: "Share of the window the disk had work queued. Lower is better.", sort: (d) => d.util_pct, render: (d) => pct(d.util_pct, 0) },
    { key: "rawait", label: "Read wait", num: true, title: "Average time a read took. Lower is better.", sort: (d) => d.read_await_ms, render: (d) => msText(d.read_await_ms) },
    { key: "wawait", label: "Write wait", num: true, title: "Average time a write took. Lower is better.", sort: (d) => d.write_await_ms, render: (d) => msText(d.write_await_ms) },
    { key: "read", label: "Read (KiB/s)", num: true, title: "Read throughput. Neither direction is better by itself.", sort: (d) => d.read_kib_per_s, render: (d) => rate(d.read_kib_per_s) },
    { key: "write", label: "Written (KiB/s)", num: true, title: "Write throughput. Neither direction is better by itself.", sort: (d) => d.write_kib_per_s, render: (d) => rate(d.write_kib_per_s) },
    { key: "free", label: "Free space", num: true, title: "Free bytes on the file system. Higher is better.", sort: (d) => d.free_bytes, render: (d) => bytes(d.free_bytes) },
  ];
  return (
    <DataTable
      id="host.disks"
      label="Disks"
      columns={columns}
      rows={disks}
      rowKey={(d) => d.partition || d.device}
      defaultSort={{ key: "util", dir: "desc" }}
      empty="No disk was read."
    />
  );
}

function ThreadTable({ report }: { report: HostReport }) {
  const columns: Column<HostReport["threads_by_name"][number]>[] = [
    { key: "name", flex: true, label: "Thread kind", sort: (t) => t.name, render: (t) => <code>{t.name}</code> },
    { key: "threads", label: "Threads", num: true, sort: (t) => t.threads, render: (t) => count(t.threads) },
    {
      key: "cpu", label: "CPU (% of one CPU)", num: true,
      title: "CPU time of every thread of this kind over the window. 100 is one full CPU. Lower is better.",
      sort: (t) => t.cpu_pct, render: (t) => pct(t.cpu_pct, 1),
    },
  ];
  return (
    <DataTable id="host.threads" label="mysqld threads by kind" columns={columns} rows={report.threads_by_name}
      rowKey={(t) => t.name} defaultSort={{ key: "cpu", dir: "desc" }} empty="No thread was read." />
  );
}

export function HostView({
  connection,
  disabled,
  onBack,
  selection,
  interval,
  onIntervalChange,
  report: bound,
  onReport,
  onOpenRemoteSetup,
  onOpenView,
}: {
  connection: Connection;
  disabled: boolean;
  onBack?: () => void;
  selection: Selection;
  interval: number;
  onIntervalChange: (seconds: number) => void;
  report: Bound<HostResponse> | null;
  onReport: (report: Bound<HostResponse>) => void;
  onOpenRemoteSetup?: (profileId?: string | null) => void;
  onOpenView?: (view: string) => void;
}) {
  const reads = useConnectionReads(connection);
  const { link, recheck } = useHostLink(connection);
  const [disclosed, setDisclosed] = useState(false);
  const response = bound?.report ?? null;
  const other = bound && bound.key !== reads.key ? bound.label : null;
  const host = response?.host ?? null;
  const family = response?.family ?? null;
  const loading = !!reads.loading;
  const profile = connection.profile_id || null;

  async function load() {
    recheck();
    await reads.run(
      `host:${interval}`,
      `Reading the host for ${interval} s…`,
      (c, signal) => hostRead(c, interval, true, signal),
      onReport,
    );
  }

  const gateLink = link === "unsaved" || link === "none" || link === "stale";
  // The host answered without a report: the link is not proved or SSH failed.
  const refused = !!response && !response.host;
  const refusal = response?.readiness?.reason || "The Remote management link is not proved for this connection.";
  const linkButton = (
    <button type="button" className="button primary" data-action="link-ssh-host" disabled={!!other || !onOpenRemoteSetup}
      onClick={() => onOpenRemoteSetup?.(profile)}>
      Link SSH host
    </button>
  );

  const diagnostics = [...(family?.diagnostics ?? [])];
  const [type, name] = selection.key.split(/:(.*)/s);
  const picked = type === "diag" ? diagnostics.find((d) => d.key === name) : undefined;
  const inspector: InspectorContent | null = picked ? diagnosticInspector(picked, selection.key) : null;

  const cpuBusy = host ? (host.cpu.idle_pct === null ? null : Math.max(0, 100 - host.cpu.idle_pct)) : null;
  const swapMove = host && host.memory.swap_in_per_s !== null && host.memory.swap_out_per_s !== null
    ? host.memory.swap_in_per_s + host.memory.swap_out_per_s : null;
  const worstDisk = host?.disks.reduce<HostDisk | null>((w, d) => (d.util_pct !== null && (!w || (w.util_pct ?? -1) < d.util_pct) ? d : w), null) ?? null;
  const tone = (value: number | null, watch: number, problem: number): Tone | undefined =>
    value === null ? undefined : value >= problem ? "problem" : value >= watch ? "watch" : undefined;

  const unreadable = host?.unreadable ?? [];
  const summaryTone: Tone | undefined = family ? family.status : undefined;
  const summaryText = host
    ? `${host.host.hostname || "Host"} over ${Math.round(host.interval_s)} s, read at ${new Date(host.read_at).toLocaleTimeString()}. ${diagnostics.length ? `${diagnostics.filter((d) => d.status === "problem").length} problems, ${diagnostics.filter((d) => d.status === "watch").length} to watch.` : ""}`
    : "";

  return (
    <ViewLayout
      id="host"
      title="Host"
      className="host-view"
      onBack={onBack}
      info={
        <>
          <p>The database host's own CPU, memory, disks and network over a short window, read through the linked SSH connection. It answers whether the host or the server is the limit.</p>
          <p>It reads only when you click Read host, and only reads files: nothing is installed or changed on the host.</p>
        </>
      }
      controls={<WindowSelect value={interval} options={WINDOW_INTERVALS} onChange={onIntervalChange} disabled={loading} />}
      onRefresh={() => void load()}
      refreshLabel="Read host"
      refreshBusyLabel="Reading host…"
      refreshDisabled={disabled || gateLink}
      loading={loading}
      otherConnection={other}
      inspector={inspector}
      inspectorEmpty={<p>Select a check to see its numbers, rule and settings.</p>}
      status={<ViewStatus loading={reads.loading} error={reads.error} errorCode={reads.errorCode} onStop={reads.stop}
        onRetry={reads.error ? () => void load() : undefined} doneAt={reads.doneAt} slowAfter={(interval + 20) * 1000} />}
    >
      {gateLink && (
        <div data-host-state="no_link">
          <PrerequisiteGate action={linkButton}>{linkGate(link)}</PrerequisiteGate>
        </div>
      )}
      {!gateLink && refused && (
        <div data-host-state={response?.readiness?.state || "refused"}>
          <PrerequisiteGate action={linkButton}>{refusal}</PrerequisiteGate>
        </div>
      )}
      {!gateLink && !response && !loading && !reads.error && (
        <EmptyState
          icon="server"
          title="No host reading yet"
          action={
            <button type="button" className="button primary" disabled={disabled} onClick={() => void load()}>
              Read host
            </button>
          }
        >
          The host's CPU, memory, disks and network over {interval} s. Reading opens the linked SSH connection.
        </EmptyState>
      )}
      {host && (
        <>
          <SummaryLine tone={summaryTone} toneLabel={family ? diagnosticWords({ status: family.status } as HealthDiagnostic) : undefined}
            notes={host.notes.length ? host.notes : undefined}>
            {summaryText}
          </SummaryLine>
          <TileGrid label="Host numbers">
            <MetricTile rowKey="tile:cpu" label="CPU busy" value={pct(cpuBusy, 0)} unit="%" tone={tone(cpuBusy, 70, 90)}
              compare="Lower is better" attrs={{ "data-metric": "cpu" }} />
            <MetricTile rowKey="tile:iowait" label="Waiting for disk" value={pct(host.cpu.iowait_pct)} unit="%" tone={tone(host.cpu.iowait_pct, 10, 25)}
              compare="Lower is better" attrs={{ "data-metric": "iowait" }} />
            <MetricTile rowKey="tile:memory" label="Memory available" value={bytes(host.memory.available_bytes)}
              compare="Higher is better" attrs={{ "data-metric": "memory" }} />
            <MetricTile rowKey="tile:swap" label="Swap traffic" value={rate(swapMove)} unit="pages/s" tone={swapMove !== null && swapMove > 0 ? "watch" : undefined}
              compare="Lower is better" attrs={{ "data-metric": "swap" }} />
            <MetricTile rowKey="tile:rss" label="mysqld memory" value={bytes(host.mysqld ? (host.mysqld.rss_anon_bytes ?? 0) + (host.mysqld.rss_file_bytes ?? 0) : null)}
              compare="Lower leaves more room" attrs={{ "data-metric": "rss" }} />
            <MetricTile rowKey="tile:disk" label={worstDisk ? `Busiest disk (${worstDisk.partition || worstDisk.device})` : "Busiest disk"} value={pct(worstDisk?.util_pct ?? null, 0)} unit="%"
              tone={tone(worstDisk?.util_pct ?? null, 70, 95)} compare="Lower is better" attrs={{ "data-metric": "disk" }} />
          </TileGrid>
          <p className="hint host-direction">Every tile says which way is better. Colors appear only past a rule of thumb; the checks below say why.</p>
          {diagnostics.length > 0 && (
            <GroupedList id="host-checks-h" title="Checks" className="host-checks">
              {[...diagnostics].sort((a, b) => rank(a.status) - rank(b.status)).map((x) => (
                <GroupedRow key={x.key} rowKey={`diag:${x.key}`} selection={selection} tone={x.status} toneLabel={diagnosticWords(x)}
                  label={x.title} value={<span title={x.headline}>{x.headline}</span>} attrs={{ "data-diagnostic": x.key }} wrap />
              ))}
            </GroupedList>
          )}
          <section className="host-section" aria-labelledby="host-threads-h">
            <h3 id="host-threads-h">mysqld threads by kind</h3>
            <p className="hint">CPU over the window. 100 is one full CPU. Lower is better.{host.mysqld?.threads_truncated ? " Only the first 4,096 threads were read." : ""}</p>
            <ThreadTable report={host} />
          </section>
          <section className="host-section" aria-labelledby="host-disks-h">
            <h3 id="host-disks-h">Disks</h3>
            <p className="hint">The disks that hold the data, redo log, binary log and temporary files. Busy and wait: lower is better. Free space: higher is better.</p>
            <DiskTable disks={host.disks} />
          </section>
          <section className="host-section" aria-labelledby="host-pressure-h">
            <h3 id="host-pressure-h">Pressure</h3>
            <p className="hint">The share of the window in which tasks stalled for a resource (PSI). Lower is better; 0 means no stall.</p>
            <Fields
              label="Pressure"
              rows={(["cpu", "memory", "io"] as const).map((k) => {
                const p = host.pressure[k];
                return [k === "io" ? "I/O" : k === "cpu" ? "CPU" : "Memory",
                  p ? `some ${pct(p.some_pct)}%${p.full_pct === null || p.full_pct === undefined ? "" : `, full ${pct(p.full_pct)}%`}` : "Not available"];
              })}
            />
          </section>
          <section className="host-section" aria-labelledby="host-network-h">
            <h3 id="host-network-h">Network</h3>
            <p className="hint">Listen queue overflows and drops: lower is better, 0 is healthy. Retransmitted segments: lower is better.</p>
            <Fields
              label="Network"
              rows={[
                ["Listen queue overflows", rate(host.network.listen_overflows)],
                ["Listen queue drops", rate(host.network.listen_drops)],
                ["Retransmitted segments", `${rate(host.network.retrans_segs_per_s)}/s (${pct(host.network.retrans_pct, 2)}% of sent)`],
              ]}
            />
          </section>
          <Disclosure title="What could not be read" open={disclosed} onToggle={setDisclosed}>
            {unreadable.length === 0 ? (
              <p className="hint">Every file was read.</p>
            ) : (
              <ul className="host-unreadable">
                {unreadable.map((u) => (
                  <li key={u.path}><code>{u.path}</code> ({u.reason})</li>
                ))}
              </ul>
            )}
          </Disclosure>
          {onOpenView && (
            <p className="hint">
              To see where mysqld spends its time on this host,{" "}
              <button type="button" className="text-button" data-action="open-recordings" onClick={() => onOpenView("recordings")}>open Recordings</button>.
            </p>
          )}
        </>
      )}
    </ViewLayout>
  );
}

function rank(status: string): number {
  return status === "problem" ? 0 : status === "watch" ? 1 : status === "unknown" ? 2 : status === "info" ? 3 : 4;
}
