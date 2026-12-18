// Server > Parameters: a searchable catalog with local multi-value drafts,
// preview, and one exact-SQL batch review. Plans are bounded to three reads;
// writes run sequentially and stop at the first unconfirmed outcome. Reports,
// drafts and reviews belong to one connection. The single-variable sheet keeps
// all modes, including the Query editor handoff for Session SQL.
import { useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, formatNumber, revokeReview, type ConfigCheck, type ConfigReport, type ConfigParameter, type Connection } from "./api";
import { sqlLiteral } from "./sqlIdent";
import { uptime } from "./Health";
import { connectionKey, connectionLabel, useConnectionReads, type Bound } from "./binding";
import { useOpenRead } from "./viewOnScreen";
import { PrivilegeConfirmLabel, privilegeResult, targetPrivilege, usePrivilege } from "./privileges";
import { ConnectionTypeBand, useWritePolicy } from "./Connections";
import { CopySql, bytes, engineLabel } from "./PerfShared";
import { ObjectChanges, parameterUndo } from "./ObjectChanges";
import {
  ActionStatus,
  ConfirmSheet,
  // DataTable rowContextMenu provides copy with toast feedback.
  EmptyState,
  FactStrip,
  Disclosure,
  DataTable,
  Fields,
  Notice,
  StatusDot,
  ToolbarSelect,
  type Column,
  InspectorSection,
  Pill,
  Popover,
  SearchField,
  Select,
  StatusPill,
  SummaryLine,
  ViewLayout,
  ViewStatus,
  useInspector,
  useSince,
  writeFailure,
  type InspectorContent,
  type Selection,
} from "./kit";
import "./config.css";
import { ServerCompareHost } from "./ServerCompare";

// ---- variables.py contract ----------------------------------------------------------

export type VariableMode = "global" | "persist" | "persist_only" | "session" | "reset_persist";
const MODE_ACTION: Record<VariableMode, string> = { global: "set_global", persist: "set_persist", persist_only: "set_persist_only", session: "set_session_restricted", reset_persist: "reset_persist" };
type ModeInfo = { available: boolean; reason: string | null; recommended: boolean };
/** variable-1.0: one variable as the server reports it. */
export type VariableInfo = {
  schema_version: "variable-1.0";
  sensitive?: boolean;
  engine: "mysql" | "mariadb";
  server_version: string | null;
  name: string;
  exists: boolean;
  scope: "global" | "both" | "session" | null;
  dynamic: boolean | null;
  nullable: boolean;
  read_at: string;
  type: "bytes" | "integer" | "double" | "boolean" | "enum" | "set" | "flagset" | "string" | null;
  values: string[] | null;
  min: number | null;
  max: number | null;
  block_size: number | null;
  global_value: string | null;
  session_value: string | null;
  default: string | null;
  set_by: string | null;
  source: string | null;
  persisted: { supported: boolean; value: string | null; present: boolean | null; load: boolean | null };
  description: string | null;
  notes: string[];
  modes: Record<VariableMode, ModeInfo>;
};
type PersistedState = { state: "present" | "absent" | "unreadable" | "unsupported"; present: boolean | null; value: string | null };
type VariableValues = { global: string | null; session: string | null; persisted: string | null; persisted_state?: PersistedState };
/** variable-plan-1.0: the checked change, its exact statement and what it does. */
export type VariablePlan = {
  schema_version: "variable-plan-1.0";
  sensitive?: boolean;
  engine: "mysql" | "mariadb";
  server_version: string | null;
  name: string;
  mode: VariableMode;
  requested: string | null;
  value: string | null;
  display: string | null;
  status: "ready" | "refused";
  problems: { code: string; message: string }[];
  statement: string | null;
  config_line: string | null;
  before: VariableValues;
  variable: VariableInfo;
  undo: string[];
  effect: { now: boolean; after_restart: boolean; needs_restart: boolean; text: string } | null;
  caveats: string[];
  privileges: { need: string; note: string; checked: boolean; allowed: boolean | null; via: string | null } | null;
  expect: Record<string, unknown> | null;
  alternative: { mode: VariableMode | null; config_line: string | null; text: string } | null;
  policy?: { action: "allow" | "confirm" | "refuse"; tone: "danger" | "primary"; title: string; text: string };
};
/** variable-change-1.0: what was sent and the value read back. */
export type VariableChange = {
  schema_version: "variable-change-1.0";
  name: string;
  mode: VariableMode;
  status: string;
  message: string;
  statement: string | null;
  adjusted: boolean;
  value_matched?: boolean | null;
  before: VariableValues | null;
  after: (VariableValues & { resize_status?: string | null }) | null;
};

const MODE_ORDER: VariableMode[] = ["global", "persist", "persist_only", "session", "reset_persist"];
const SECRET_SESSION_REASON = "myflames does not put secret values in a Query tab, which is saved on this computer. Run SET SESSION in your own client.";
const SECRET_PERSIST_CAVEAT = "SET PERSIST writes the value to mysqld-auto.cnf. The server encrypts it there only when it marks the variable SENSITIVE and a keyring component is loaded; otherwise it is stored in plain text (for a SENSITIVE variable the server then warns, or refuses when persist_sensitive_variables_in_plaintext is OFF).";
const MODES: Record<VariableMode, { label: string; hint: string; verb: string; confirm: string }> = {
  global: { label: "Now only", hint: "SET GLOBAL: until the server restarts.", verb: "SET GLOBAL", confirm: "Set globally" },
  persist: {
    label: "Now and after restart",
    hint: "SET PERSIST: also writes mysqld-auto.cnf.",
    verb: "SET PERSIST",
    confirm: "Set and persist",
  },
  persist_only: {
    label: "After restart only",
    hint: "SET PERSIST_ONLY: the running value stays until a restart.",
    verb: "SET PERSIST_ONLY",
    confirm: "Persist for next restart",
  },
  session: {
    label: "Session",
    hint: "Run in the Query editor to change only that tab’s session.",
    verb: "SET SESSION",
    confirm: "Open in Query editor",
  },
  reset_persist: {
    label: "Remove the persisted value",
    hint: "RESET PERSIST: the running value stays.",
    verb: "RESET PERSIST",
    confirm: "Remove persisted value",
  },
};

/** Hand off the server-generated SQL verbatim, with its statement terminator.
 * This action never calls the apply endpoint. The editor owns execution. */
export function openSessionSql(plan: VariablePlan, onOpenSql?: (sql: string) => void): boolean {
  if (plan.mode !== "session" || plan.status !== "ready" || plan.sensitive || plan.variable?.sensitive || !plan.statement || !onOpenSql) return false;
  onOpenSql(plan.statement.endsWith(";") ? plan.statement : `${plan.statement};`);
  return true;
}

/** The connection a Change sheet was opened for (Locks' killVia pattern). */
type Via = { connection: Connection; key: string; label: string };
type ChangeRequest = { name: string; mode: VariableMode | null; via: Via; draft?: string | null; exactMode?: boolean; sensitive?: boolean };
type ChangeNote = { name: string; mode: VariableMode; status: string; message: string; type: VariableInfo["type"]; result: VariableChange | null; via?: Via };

const BYTE_NAMES = /(_size|_capacity|_ram|_packet|_buffer|_limit|_threshold|_max_table_size)$/i;
function isByteParam(type: VariableInfo["type"], name?: string) {
  return type === "bytes" || (type === null && !!name && BYTE_NAMES.test(name));
}

export function formattedValue(type: VariableInfo["type"], value: string | null | undefined, name?: string): { text: string; raw?: string } {
  if (value === undefined) return { text: "not read" };
  if (value === null) return { text: "SQL NULL" };
  if (value === "") return { text: "(empty)" };
  if (value === "NULL") return { text: "'NULL' (text)" };
  if (isByteParam(type, name)) {
    if (/^\d+$/.test(value)) {
      const n = Number(value);
      if (n >= 1024) return { text: bytes(n), raw: `${n.toLocaleString()} bytes` };
    }
    const m = value.match(/^([0-9.]+\s*[KMGT]i?B)\s*\(([\d,]+(?:\s*bytes)?)\)$/i);
    if (m) return { text: m[1], raw: m[2].endsWith("bytes") ? m[2] : `${m[2]} bytes` };
  }
  return { text: value };
}

function valueSpan(type: VariableInfo["type"], value: string | null | undefined, name?: string) {
  const f = formattedValue(type, value, name);
  return <span title={f.raw}>{f.text}</span>;
}

/** A value as the server shows it; sizes also in KiB, MiB, GiB. */
function valueText(type: VariableInfo["type"], value: string | null | undefined) {
  if (value === undefined) return "not read";
  if (value === null) return "SQL NULL";
  if (value === "") return "(empty)";
  if (value === "NULL") return "'NULL' (text)";
  const n = Number(value);
  if (type === "bytes" && /^\d+$/.test(value) && n >= 1024) return `${bytes(n)} (${n.toLocaleString()})`;
  return value;
}

function persistedText(type: VariableInfo["type"], state: PersistedState | undefined, value: string | null) {
  if (!state) return value === null ? "not read" : valueText(type, value);
  if (state.state === "absent") return "no value";
  if (state.state === "unreadable") return "not readable";
  if (state.state === "unsupported") return "not supported";
  return valueText(type, state.value);
}

function modeAvailable(info: VariableInfo, mode: VariableMode): boolean {
  return !!info.modes[mode]?.available && !(mode === "session" && info.sensitive);
}

function modeReason(info: VariableInfo, mode: VariableMode): string | null {
  return mode === "session" && info.sensitive && info.modes.session?.available
    ? SECRET_SESSION_REASON : info.modes[mode]?.reason;
}

function firstMode(info: VariableInfo, wanted: VariableMode | null): VariableMode | null {
  if (wanted && modeAvailable(info, wanted)) return wanted;
  const recommended = MODE_ORDER.find((m) => modeAvailable(info, m) && info.modes[m]?.recommended);
  return recommended || MODE_ORDER.find((m) => m !== "reset_persist" && modeAvailable(info, m)) || null;
}

function startValue(info: VariableInfo, mode: VariableMode | null) {
  if (info.sensitive) return "";
  const raw = (mode === "session" ? info.session_value : info.global_value) ?? info.session_value ?? "";
  if (info.type === "boolean") return ["1", "ON", "TRUE", "YES"].includes(raw.toUpperCase()) ? "ON" : "OFF";
  if (info.type === "enum" && info.values) return info.values.find((v) => v.toLowerCase() === raw.toLowerCase()) || info.values[0] || raw;
  return raw;
}

const SENSITIVE_VALUE_HINT = "The current value is hidden. Type the complete new value; the server checks it.";

function rangeHint(info: VariableInfo) {
  if (info.sensitive) return SENSITIVE_VALUE_HINT;
  const fmt = (n: number | null) => (n === null ? "?" : info.type === "bytes" ? bytes(n) : n.toLocaleString());
  const range = info.min !== null || info.max !== null ? ` from ${fmt(info.min)} to ${fmt(info.max)}` : "";
  switch (info.type) {
    case "bytes":
      return `Bytes${range}; K, M, G and T are converted. DEFAULT restores the server's default.`;
    case "integer":
      return `A whole number${range}. DEFAULT restores the server's default.`;
    case "double":
      return `A number${range}.`;
    case "set":
      return info.values ? `A comma list of: ${info.values.join(", ")}.` : "A comma list.";
    case "flagset":
      return "A comma list of flag=on or flag=off; flags not named keep their value.";
    case "boolean":
    case "enum":
      return "";
    default:
      return "The server checks the value.";
  }
}

/** A set-typed value (sql_mode): one checkbox per allowed member in a popover,
 * joined with "," in the catalog's order; Edit as text keeps the raw field.
 * Members the catalog does not list are kept, appended as they were. */
function SetValueField({ info, value, onChange, id, hintId, disabled, label }: { info: Pick<VariableInfo, "type"> & { values: string[] }; value: string; onChange: (v: string) => void; id: string; hintId: string; disabled: boolean; label?: string }) {
  const [asText, setAsText] = useState(false);
  const members = value.split(",").map((m) => m.trim()).filter(Boolean);
  const known = new Set(info.values.map((v) => v.toLowerCase()));
  const chosen = new Set(members.filter((m) => known.has(m.toLowerCase())).map((m) => m.toLowerCase()));
  const extra = members.filter((m) => !known.has(m.toLowerCase()));
  function toggle(member: string, on: boolean) {
    const next = new Set(chosen);
    if (on) next.add(member.toLowerCase());
    else next.delete(member.toLowerCase());
    onChange([...info.values.filter((v) => next.has(v.toLowerCase())), ...extra].join(","));
  }
  if (asText)
    return (
      <span className="set-value">
        <input
          id={id}
          className="variable-input"
          value={value}
          disabled={disabled}
          spellCheck={false}
          autoComplete="off"
          aria-describedby={hintId}
          aria-label={label}
          onChange={(e) => onChange(e.target.value)}
        />
        <button type="button" className="text-button" disabled={disabled} onClick={() => setAsText(false)}>Choose from list</button>
      </span>
    );
  return (
    <span className="set-value" id={id} tabIndex={-1} aria-describedby={hintId}>
      <Popover
        label={label ? `Choose ${label} members` : "Choose members"}
        className="set-value-popover"
        panelClassName="set-value-panel"
        buttonClassName="set-value-button"
        disabled={disabled}
        trigger={<span className="set-value-summary">{value || "(empty)"}</span>}
      >
        <span className="set-value-members" role="group" aria-label={label || "Members"}>
          {info.values.map((v) => (
            <label key={v} className="set-value-member">
              <input type="checkbox" checked={chosen.has(v.toLowerCase())} onChange={(e) => toggle(v, e.target.checked)} />
              <span>{v}</span>
            </label>
          ))}
        </span>
        {extra.length > 0 && <p className="hint">Not in the list; kept as they are: {extra.join(", ")}</p>}
      </Popover>
      <button type="button" className="text-button set-value-as-text" disabled={disabled} onClick={() => setAsText(true)}>Edit as text</button>
    </span>
  );
}

/** The value control for the variable's type. */
function ValueField({ info, value, onChange, id, hintId, disabled, label }: { info: Pick<VariableInfo, "type" | "values">; value: string; onChange: (v: string) => void; id: string; hintId: string; disabled: boolean; label?: string }) {
  if (info.type === "boolean")
    return <button id={id} type="button" role="switch" aria-checked={value === "ON"} aria-label={label} aria-describedby={hintId}
      className="config-switch" disabled={disabled} onClick={() => onChange(value === "ON" ? "OFF" : "ON")}>
      <span className="config-switch-track" aria-hidden="true"><span /></span><span>{value === "ON" ? "On" : "Off"}</span>
    </button>;
  if (info.type === "enum" && info.values?.length)
    return <Select id={id} label={label} value={value} options={info.values.map((v) => [v, v] as [string, string])} onChange={onChange} disabled={disabled} describedBy={hintId} />;
  if (info.type === "set" && info.values?.length)
    return <SetValueField info={{ type: info.type, values: info.values }} value={value} onChange={onChange} id={id} hintId={hintId} disabled={disabled} label={label} />;
  return (
    <input
      id={id}
      className="variable-input"
      value={value}
      disabled={disabled}
      spellCheck={false}
      autoComplete="off"
      inputMode={info.type === "integer" || info.type === "double" || info.type === "bytes" ? "decimal" : undefined}
      aria-describedby={hintId}
      aria-label={label}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

function privilegeText(p: NonNullable<VariablePlan["privileges"]>) {
  if (p.need === "no privilege" && p.allowed === true) return "No privilege needed.";
  const allowed = p.checked === false && p.allowed !== true ? null : p.allowed;
  const state = allowed === true ? (p.via ? `your grants include ${p.via}` : "permission confirmed") : allowed === false ? "your grants do not seem to include it" : "permission could not be verified; the server decides";
  return `${p.need} (${state}).${p.note ? ` ${p.note}` : ""}`;
}

/** The review token a plan's expect carries, when it carries one. */
function planToken(plan: VariablePlan | null): string {
  const token = plan?.expect?.review_token;
  return typeof token === "string" ? token : "";
}

/** The Change sheet: the value, when it applies, and the exact statement,
 * checked by the server (plan) as the inputs settle. Cancel has focus;
 * Cancel and Escape send nothing and are recorded as declined. */
function VariableSheet({
  request,
  activeKey,
  left,
  onLeave,
  onClose,
  onDone,
  onOpenSql,
}: {
  request: ChangeRequest;
  activeKey: string;
  left: boolean;
  onLeave: (startedAt: number) => void;
  onClose: () => void;
  onDone: (note: ChangeNote) => void;
  onOpenSql?: (sql: string) => void;
}) {
  const policy = useWritePolicy();
  const [info, setInfo] = useState<VariableInfo | null>(null);
  const [readError, setReadError] = useState("");
  const [mode, setMode] = useState<VariableMode | null>(null);
  const [value, setValue] = useState("");
  const [valueEntered, setValueEntered] = useState(false);
  const [isNull, setIsNull] = useState(false);
  const [plan, setPlan] = useState<VariablePlan | null>(null);
  const [planning, setPlanning] = useState(false);
  const [planError, setPlanError] = useState("");
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const since = useSince(busy);
  const seq = useRef(0);
  const cancelled = useRef(false);
  // The review tokens of the plans this sheet received, newest last. A token
  // the sheet abandons goes back to the server: a newer plan gives back the
  // ones it replaces, and Cancel gives back the rest.
  const reviewTokens = useRef<string[]>([]);
  const name = request.name;
  const { via } = request;

  /** Every token the sheet still holds goes back to the server, once. */
  function releaseTokens() {
    const held = reviewTokens.current;
    reviewTokens.current = [];
    for (const token of held) revokeReview(token);
  }
  // Closed without a send in flight (a policy change or settings read failure
  // at confirm, the Session SQL handoff, navigation away): the tokens the
  // sheet still holds go back. A send keeps its token; the apply consumed it.
  useEffect(() => () => {
    if (!sending.current) releaseTokens();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api<VariableInfo>("live/variable", { connection: via.connection, name }, controller.signal)
      .then((v) => {
        if (controller.signal.aborted) return;
        // Undo retains its scope even when a fresh read no longer offers it.
        const m = request.exactMode ? request.mode : firstMode(v, request.mode);
        setInfo(v);
        setMode(m);
        const draft = v.sensitive && request.draft?.includes("[redacted]") ? undefined : request.draft;
        setValue(draft ?? startValue(v, m));
        setValueEntered(draft !== undefined);
        setIsNull(request.draft === null || (request.draft === undefined && v.nullable && (m === "session" ? v.session_value : v.global_value) === null));
      })
      .catch((e) => {
        if (!controller.signal.aborted) setReadError((e as Error).message);
      });
    return () => controller.abort();
  }, [request, via, name]);

  // Plan the change once the inputs settle; only the latest answer counts.
  // Without an available mode (a read-only MariaDB variable) the plan of
  // SET GLOBAL still says why and gives the option file line.
  const undoUnavailable = !!request.exactMode && !!info && (!request.mode || !modeAvailable(info, request.mode));
  const undoReason = undoUnavailable ? `Cannot undo: ${request.mode && info ? modeReason(info, request.mode) || "the original scope is no longer available." : "the original scope is unknown."}` : "";
  const planMode: VariableMode | null = undoUnavailable ? null : mode ?? (info?.exists ? "global" : null);
  const requestedValue = (planMode ?? request.mode) === "reset_persist" || isNull ? null : value;
  const loaded = !!info;
  const needsValue = !!info?.sensitive && planMode !== "reset_persist" && !valueEntered;
  useEffect(() => {
    if (!loaded || !planMode || needsValue) {
      setPlanning(false);
      setPlan(null);
      return;
    }
    const id = ++seq.current;
    // A request still inside the debounce may be aborted; once it is sent its
    // transport stays open, because aborting it would drop an answer whose
    // review token the server already issued. A superseded request is stale:
    // its plan still arrives and its token goes back.
    let sent = false;
    let stale = false;
    const controller = new AbortController();
    setPlanning(true);
    setPlanError("");
    const timer = window.setTimeout(() => {
      sent = true;
      api<VariablePlan>("live/variable/plan", {
        connection: via.connection,
        name,
        value: requestedValue,
        mode: planMode,
      }, controller.signal)
        .then((p) => {
          // A plan the sheet can no longer use (superseded, cancelled or the
          // sheet closed): its token goes back before the answer is dropped.
          if (stale || controller.signal.aborted || seq.current !== id || cancelled.current) {
            revokeReview(planToken(p));
            return;
          }
          setPlan(p);
          setInfo(p.variable);
          setPlanError("");
          // This plan replaces the previous one: its token is the only one
          // the sheet may still use, so the older ones go back.
          const token = planToken(p);
          for (const older of reviewTokens.current) if (older !== token) revokeReview(older);
          reviewTokens.current = token ? [token] : [];
        })
        .catch((e) => {
          if (stale || controller.signal.aborted || seq.current !== id) return;
          setPlan(null);
          setPlanError((e as Error).message);
        })
        .finally(() => {
          if (!stale && !controller.signal.aborted && seq.current === id) setPlanning(false);
        });
    }, 350);
    return () => {
      stale = true;
      window.clearTimeout(timer);
      // Only a request never sent may be aborted; a sent one must answer.
      if (!sent) controller.abort();
    };
  }, [loaded, planMode, requestedValue, via, name, needsValue]);

  const current = !!plan && plan.mode === planMode && plan.requested === requestedValue && !planning;
  const generic = usePrivilege(MODE_ACTION[planMode || "global"]);
  // Neither the variable nor an ordinary SET SESSION can be judged by a
  // generic restricted-variable answer. Wait for this mode's exact hint.
  const gate = current && plan?.privileges ? targetPrivilege(generic, plan.privileges) : privilegeResult();
  const ready = !needsValue && !undoUnavailable && current && !!mode && plan?.status === "ready";
  const stale = activeKey !== via.key;
  const refused = current && plan?.policy?.action === "refuse";
  const blocked = policy?.blocked || (via.connection.read_only ? "This connection is read-only." : "");
  const tone = !mode ? "primary" : (current && plan?.policy?.tone) || (mode === "session" ? "primary" : "danger");
  const verb = mode ? MODES[mode].verb : info && info.engine === "mariadb" ? "OPTION FILE" : "SET";
  const valueId = `variable-value-${name}`;
  const hintId = `variable-hint-${name}`;

  function cancel() {
    if (sending.current || cancelled.current) return;
    cancelled.current = true;
    // Cancelling before a plan arrives is still an attempt. A previous plan
    // belongs to different inputs and must never become the audit evidence.
    const intentMode = planMode ?? request.mode ?? "global";
    const latest = reviewTokens.current[reviewTokens.current.length - 1] || "";
    reviewTokens.current = [];
    if (intentMode === "session") {
      // Session changes run from the Query editor, so no decline is recorded;
      // the token the sheet holds still goes back.
      revokeReview(latest);
      onClose();
      return;
    }
    const reviewed = current ? plan : null;
    const isSensitive = !!(request.sensitive || info?.sensitive || reviewed?.sensitive || reviewed?.variable?.sensitive || plan?.sensitive || plan?.variable?.sensitive);
    void api<VariableChange>("live/variable/apply", {
      connection: via.connection, name, mode: intentMode, value: requestedValue,
      declined: true, expect: reviewed?.expect ?? null, reviewed_statement: reviewed?.statement ?? null,
      ...(isSensitive ? { sensitive: true } : {}),
      // The decline revokes the latest token server-side; it stays out of the
      // audited expect. Any token a replaced plan left goes back on its own.
      ...(latest ? { review_token: latest } : {}),
    }).catch(() => null);
    onClose();
  }

  async function confirm() {
    if (mode === "session") {
      // The Query editor owns the statement from here; the sheet's plan token
      // is not part of the handoff, so it goes back.
      if (ready && plan && !info?.sensitive && !stale && !busy && openSessionSql(plan, onOpenSql)) releaseTokens();
      return;
    }
    if (!ready || !plan || !mode || stale || refused || sending.current || blocked || gate.disabledReason) return;
    sending.current = true;
    setBusy(true);
    const base = { name, mode, type: info?.type ?? null, result: null };
    if (policy) {
      // The type and read-only flag as they are now: the sheet was opened under the old ones.
      try {
        const active = await policy.check(via.connection);
        if (connectionKey(active) !== via.key) {
          // Nothing was sent: the held token goes back as the sheet closes.
          sending.current = false;
          releaseTokens();
          onDone({ ...base, status: "refused", message: "The connection's settings changed after this sheet opened, so nothing was sent. Check them and try again." });
          return;
        }
      } catch (e) {
        sending.current = false;
        releaseTokens();
        onDone({ ...base, status: "error", message: `Could not read the connection's settings, so nothing was sent: ${(e as Error).message}` });
        return;
      }
    }
    try {
      const isSensitive = !!(request.sensitive || info?.sensitive || plan.sensitive || plan.variable?.sensitive);
      const result = await api<VariableChange>("live/variable/apply", {
        connection: via.connection,
        name,
        mode,
        value: requestedValue,
        expect: plan.expect,
        confirmed: true,
        ...(isSensitive ? { sensitive: true } : {}),
      });
      // The server consumed this plan's token; the sheet forgets it.
      reviewTokens.current = reviewTokens.current.filter(t => t !== planToken(plan));
      onDone({ ...base, status: result.status, message: result.message, result });
    } catch (e) {
      const failure = writeFailure(e, { audited: true });
      onDone({ ...base, status: failure.phase, message: failure.message });
    }
  }

  const modes = info ? MODE_ORDER.filter((m) => modeAvailable(info, m) && (!request.exactMode || m === request.mode)) : [];
  const confirmLabel = mode ? MODES[mode].confirm : "No change at runtime";
  let lock = "";
  if (undoReason) lock = undoReason;
  else if (stale) lock = "The connection in use changed after this sheet opened. Close it and open Review change again.";
  else if (mode === "session") lock = !onOpenSql ? "Query editor is unavailable. Copy the statement to your query tab." : "";
  else if (blocked) lock = blocked;
  else if (refused) lock = plan?.policy?.text || "This connection is read-only in myflames.";

  // Keep the owner mounted while hidden: Close never cancels or repeats a send.
  if (left) return null;
  return (
    <ConfirmSheet
      className="variable-sheet"
      band={<ConnectionTypeBand connection={via.connection} label={via.label} />}
      eyebrow={verb}
      title={mode === "reset_persist" ? `Remove ${name} from mysqld-auto.cnf?` : info && !mode && info.exists ? `Change ${name} at the next restart?` : `Change ${name}?`}
      description={
        mode === "session" ? "Open this statement in the current Query editor tab without running it." : info && !mode && info.exists
          ? "This setting changes only when the server starts, so myflames has nothing to send."
          : "Check the statement before you send it. Right before sending, myflames reads the variable again and stops if it changed."
      }
      busy={busy}
      busyLabel="Applying…"
      progress="Waiting for the server to apply the change"
      onLeave={() => onLeave(since ?? Date.now())}
      leaveText="The change may still be running. Close does not stop it; its outcome shows in Parameters."
      // Nothing to send (no mode): no privilege applies, so no gate on the label.
      confirmLabel={mode && mode !== "session" ? <PrivilegeConfirmLabel gate={gate} showStatus={false}>{confirmLabel}</PrivilegeConfirmLabel> : confirmLabel}
      confirmTone={mode === "session" ? "primary" : tone}
      confirmDisabled={!ready || stale || (mode === "session" ? !onOpenSql : refused || !!blocked)}
      onCancel={cancel}
      onConfirm={() => void confirm()}
    >
      {!info && !readError && (
        <p className="hint" role="status">
          Reading {name}…
        </p>
      )}
      {readError && (
        <p className="variable-problems" role="alert">
          {readError}
        </p>
      )}
      {info && (
        <>
          <dl className="variable-facts">
            <div>
              <dt>Server</dt>
              <dd>
                {via.label} · {engineLabel(info)}
              </dd>
            </div>
            {current && plan && (
              <>
                <div>
                  <dt>{planMode === "session" ? "Planning session value" : "Global before"}</dt>
                  <dd>{valueText(info.type, planMode === "session" ? plan.before.session : plan.before.global)}</dd>
                </div>
                {planMode !== "session" && (info.set_by || info.source) && (
                  <div><dt>Global source</dt><dd>{info.set_by || info.source}{info.set_by && info.source ? ` (${info.source})` : ""}</dd></div>
                )}
                {info.persisted.supported && planMode !== "session" && (
                  <div>
                    <dt>mysqld-auto.cnf</dt>
                    <dd>{persistedText(info.type, plan.before.persisted_state, plan.before.persisted)}</dd>
                  </div>
                )}
                <div><dt>Read at</dt><dd>{info.read_at ? <time dateTime={info.read_at}>{info.read_at}</time> : "not recorded"}</dd></div>
              </>
            )}
          </dl>
          {modes.length > 0 ? (
            <fieldset className="variable-modes" disabled={busy}>
              <legend>When it applies</legend>
              {modes.map((m) => (
                <label key={m}>
                  <input type="radio" name={`variable-mode-${name}`} value={m} checked={mode === m} onChange={() => setMode(m)} />
                  <span>
                    <strong>{MODES[m].label}</strong>
                    <span className="hint">{MODES[m].hint}</span>
                  </span>
                </label>
              ))}
            </fieldset>
          ) : (
            info.exists && !request.exactMode && (
              <p className="variable-note" role="note">
                {info.modes.global.reason} It changes only at a restart.
              </p>
            )
          )}
          {!request.exactMode && info.sensitive && info.modes.session?.available && (
            <p className="variable-note" role="note">{SECRET_SESSION_REASON}</p>
          )}
          {info.sensitive && (mode === "persist" || mode === "persist_only") && !(current && plan?.status === "ready" && !undoUnavailable) && (
            <p className="variable-note" role="note">{SECRET_PERSIST_CAVEAT}</p>
          )}
          {!request.exactMode && request.mode === "reset_persist" && !info.modes.reset_persist?.available && (
            <p className="variable-note" role="note">
              {info.modes.reset_persist?.reason} The value was loaded from it at startup; after a RESET PERSIST the
              source stays until the next restart.
            </p>
          )}
          {info.engine === "mariadb" && modes.length > 0 && (
            <p className="hint variable-note">MariaDB has no SET PERSIST: to keep a value after a restart, copy the option file line below.</p>
          )}
          {info.exists && mode !== "reset_persist" && (
            <div className="variable-field">
              <label htmlFor={valueId}>New value</label>
              <ValueField info={info} value={value} onChange={v => { setValue(v); setValueEntered(true); }} id={valueId} hintId={hintId} disabled={busy || isNull} />
              {info.nullable && (
                <label><input type="checkbox" checked={isNull} disabled={busy} onChange={(e) => setIsNull(e.target.checked)} /> Set SQL NULL</label>
              )}
              <span id={hintId} className="hint">
                {rangeHint(info)}
                {current && plan?.display && plan.display !== value ? ` Sends ${plan.display}.` : ""}
              </span>
            </div>
          )}
          {planning && (
            <p className="hint" role="status">
              Checking with the server…
            </p>
          )}
          {planError && (
            <Notice variant="error" className="variable-problems">
              {planError}
            </Notice>
          )}
          {current && plan && !undoUnavailable && <PlanDetails plan={plan} onUseMode={(m) => setMode(m)} canUse={(m) => modes.includes(m)} />}
          {lock && (
            <p className="variable-problems" role="alert">
              {lock}
            </p>
          )}
          {current && mode && mode !== "session" && plan?.policy && !refused && <p className="hint variable-policy">{plan.policy.text}</p>}
        </>
      )}
    </ConfirmSheet>
  );
}

function PlanDetails({ plan, onUseMode, canUse }: { plan: VariablePlan; onUseMode: (m: VariableMode) => void; canUse: (m: VariableMode) => boolean }) {
  const alt = plan.alternative;
  // Without a mode that can change it now, the sheet already says why; the alternative says what to do.
  const problems = plan.problems.filter((p) => !(alt && p.code === "mode_unavailable" && !canUse(plan.mode)));
  return (
    <div className="variable-plan">
      {problems.length > 0 && (
        <ul className="variable-problems" role="alert">
          {problems.map((p) => (
            <li key={p.code + p.message}>{p.message}</li>
          ))}
        </ul>
      )}
      {alt && (
        <div className="variable-alternative">
          <p>{alt.text}</p>
          {alt.mode && canUse(alt.mode) && (
            <button type="button" className="text-button" onClick={() => onUseMode(alt.mode as VariableMode)}>
              Use {MODES[alt.mode].label}
            </button>
          )}
          {alt.config_line && <CopySql sql={alt.config_line} label={`Option file line for ${plan.name}`} />}
        </div>
      )}
      {(plan.privileges || plan.statement) && (
        <dl className="variable-facts variable-permissions">
          <div>
            <dt>Permissions</dt>
            <dd>{plan.privileges ? privilegeText(plan.privileges) : "Permission could not be verified. The server decides whether this change is allowed."}</dd>
          </div>
        </dl>
      )}
      {plan.status === "ready" && plan.statement && (
        <>
          <span className="variable-label">Statement</span>
          <pre className="variable-statement" tabIndex={0} aria-label="The exact statement">
            <code>{plan.statement};</code>
          </pre>
          <dl className="variable-facts">
            {plan.effect && (
              <div>
                <dt>Effect</dt>
                <dd>{plan.mode === "session" ? "Run this statement in the Query editor to affect that tab’s session." : plan.effect.text}</dd>
              </div>
            )}
            {plan.mode !== "session" && plan.undo.length > 0 && (
              <div>
                <dt>Undo</dt>
                <dd>
                  <code>{plan.undo.join(" ")}</code>
                </dd>
              </div>
            )}
          </dl>
          {plan.caveats.length > 0 && (
            <ul className="variable-caveats">
              {plan.caveats.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
          )}
          {plan.engine === "mariadb" && plan.config_line && plan.mode !== "session" && (
            <CopySql sql={plan.config_line} label={`Option file line for ${plan.name}`} />
          )}
        </>
      )}
    </div>
  );
}

const HEADLINE: Record<string, string> = {
  changed: "Changed.",
  applied_unverified: "Applied; verification incomplete.",
  unchanged: "Not applied.",
  denied: "The server refused.",
  refused_by_server: "The server refused.",
  interrupted: "Interrupted.",
  failed: "Could not change it.",
  error: "Could not change it.",
  unknown: "Outcome unknown.",
};

/** The answer to a change, announced and focused, with before and after. */
function ChangeResultNote({ note, currentKey, onDismiss, noteRef }: { note: ChangeNote; currentKey: string; onDismiss: () => void; noteRef: React.RefObject<HTMLDivElement> }) {
  const r = note.result;
  const rows: [string, string, string][] = [];
  if (r && r.before && r.after) {
    if (note.mode === "global" || note.mode === "persist") rows.push(["Global", valueText(note.type, r.before.global), valueText(note.type, r.after.global)]);
    if (note.mode === "session") rows.push(["Session", valueText(note.type, r.before.session), valueText(note.type, r.after.session)]);
    if (note.mode !== "global" && note.mode !== "session") rows.push(["mysqld-auto.cnf", persistedText(note.type, r.before.persisted_state, r.before.persisted), persistedText(note.type, r.after.persisted_state, r.after.persisted)]);
  }
  const alreadySet = note.status === "unchanged" && r?.value_matched === true;
  const tone = note.status === "changed" || alreadySet ? "ok" : note.status === "denied" || note.status === "error" || note.status === "failed" ? "danger" : "warn";
  // The rows already show before and after; the message adds only what they cannot (a rounding, a session, a reset).
  const plain = note.status === "changed" && !r?.adjusted && rows.length > 0 && ["global", "persist", "persist_only"].includes(note.mode);
  return (
    <div ref={noteRef} tabIndex={-1} className={`variable-result is-${tone}`} role={note.status === "changed" ? "status" : "alert"} data-status={note.status}>
      <p>
        <strong>{alreadySet ? "Already set." : HEADLINE[note.status] || "Nothing was sent."}</strong> {plain ? `${note.name}, ${MODES[note.mode].label.toLowerCase()}.` : note.message}
      </p>
      {note.via && note.via.key !== currentKey && <p className="hint">Sent on {note.via.label}, not the connection in use.</p>}
      {rows.length > 0 && (
        <dl className="variable-facts">
          {rows.map(([label, before, after]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>
                {before} → {after}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {r?.after?.resize_status && <p className="hint">Resize: {r.after.resize_status}</p>}
      <button type="button" className="text-button" onClick={onDismiss}>
        Dismiss
      </button>
    </div>
  );
}

/** Older reports contain only checked settings. Unknown catalog fields stay
 * unknown; the single-variable sheet can still read and review their modes. */
function parametersOf(report: ConfigReport): ConfigParameter[] {
  if (report.parameters) return report.parameters.items;
  const rows = new Map<string, ConfigParameter>();
  for (const check of report.checks) for (const setting of check.settings) {
    const previous = rows.get(setting.name);
    if (previous) {
      if (!previous.checks.includes(check.key)) previous.checks.push(check.key);
      if (!previous.description && check.settings[0]?.name === setting.name) previous.description = check.explain;
      continue;
    }
    const dynamic = setting.dynamic;
    rows.set(setting.name, {
      name: setting.name, value: setting.value, truncated: false, scope: null,
      apply_type: dynamic === true ? "dynamic" : dynamic === false ? "static" : null,
      // A static legacy row does not establish whether MySQL permits persistence.
      modifiable: dynamic === true ? "now" : dynamic === false && report.engine === "mariadb" ? "option_file" : null,
      type: null, values: null, min: null, max: null, block_size: null,
      default: setting.default, source: setting.set_by, source_label: setting.set_by,
      source_path: null, set_time: null, set_user: null, set_host: null,
      persisted: report.engine === "mysql" && setting.set_by === "SET PERSIST" ? true : null,
      modified: setting.default !== null && setting.display !== null ? setting.default !== setting.display : null,
      // The check describes its first setting; oneLine falls back the same way.
      description: check.settings[0]?.name === setting.name ? check.explain : null, checks: [check.key],
    });
  }
  return [...rows.values()];
}

const allowedValuesCache = new WeakMap<ConfigParameter, string>();
function allowedValues(p: ConfigParameter) {
  const cached = allowedValuesCache.get(p);
  if (cached !== undefined) return cached;
  let result = "";
  if (p.type === "boolean") result = "OFF, ON";
  else if (p.type === "enum" || p.type === "set" || p.type === "flagset") result = p.values?.join(", ") || "";
  else if (p.type === "string") result = "Any text";
  else if (["bytes", "integer", "double"].includes(p.type || "") && (p.min !== null || p.max !== null)) {
    const fmt = (n: number | null) => n === null ? "?" : p.type === "bytes" ? bytes(n) : formatNumber(n, { maximumSignificantDigits: 21 });
    result = `${fmt(p.min)} to ${fmt(p.max)}`;
  }
  allowedValuesCache.set(p, result);
  return result;
}
function applyType(p: ConfigParameter) { return p.apply_type === "dynamic" ? "Dynamic" : p.apply_type === "static" ? "Static" : "Unknown"; }
function sourceDetails(p: ConfigParameter) {
  return [p.source_path, p.set_user || p.set_host ? `${p.set_user || "?"}@${p.set_host || "?"}${p.set_time ? ` at ${p.set_time}` : ""}` : p.set_time].filter(Boolean).join(" · ");
}
function unmodifiable(p: ConfigParameter, engine: string | null) {
  if (p.truncated) return "The current value was truncated. Use Change to read the full value before reviewing a change.";
  if (p.modifiable === "none") return "Set by the server; no option or statement changes it.";
  if (p.modifiable === "option_file" || (engine === "mariadb" && p.apply_type === "static")) return "Option file only; restart the server after changing the option file.";
  if (p.modifiable === "now" || (engine === "mysql" && p.modifiable === "restart")) return "";
  return "myflames cannot tell whether it can change while running.";
}
function draftValue(p: ConfigParameter) {
  if (p.sensitive) return "";
  if (p.type === "boolean") return ["1", "ON", "TRUE", "YES"].includes((p.value || "").toUpperCase()) ? "ON" : "OFF";
  if (p.type === "enum") return p.values?.find(v => v.toLowerCase() === (p.value || "").toLowerCase()) || p.value || "";
  return p.value ?? "";
}
/** SET GLOBAL and SET PERSIST change the global value; connected sessions keep their copy. */
function whenApplies(p: ConfigParameter) {
  if (p.modifiable === "restart") return "Applies after the next restart";
  return p.scope === "both" ? "Applies now to new sessions; existing sessions keep their value" : "Applies now";
}

type StagedParameter = { parameter: ConfigParameter; value: string };
type BatchRequest = { rows: StagedParameter[]; via: Via; engine: string | null; serverVersion?: string | null };
/** SET PERSIST exists: MySQL 8.0 and later (MySQL 5.7 and MariaDB have none). An unknown version counts as current. */
function hasSetPersist(engine: string | null, version: string | null | undefined) {
  if (engine !== "mysql") return false;
  const major = Number(/^\s*(\d+)\./.exec(version || "")?.[1]);
  return !(major > 0 && major < 8);
}
type BatchResult = { name: string; status: string; message: string; result?: VariableChange; type?: VariableInfo["type"] };
type BatchPlans = { signature: string; plans: Record<string, VariablePlan>; errors: Record<string, string> };
const BATCH_LIMIT = 25;

type ParameterIntent = { name: string; value: string; mode: VariableMode };

/** Bound concurrent preflight reads without starting queued work after abort. */
async function planParameterBatch(intents: ParameterIntent[], signal: AbortSignal,
  read: (intent: ParameterIntent) => Promise<VariablePlan>,
  accept: (name: string, plan: VariablePlan) => void, reject: (name: string, message: string) => void,
) {
  let next = 0;
  async function worker() {
    while (!signal.aborted && next < intents.length) {
      const intent = intents[next++];
      try {
        const plan = await read(intent);
        if (!signal.aborted) accept(intent.name, plan);
      } catch (e) {
        if (!signal.aborted) reject(intent.name, (e as Error).message);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(3, intents.length) }, () => worker()));
}

/** Policy is re-read once per confirmed batch; the server re-verifies each
 * plan's expect immediately before its individual statement. Never retry. */
async function applyParameterBatch(rows: StagedParameter[], intents: ParameterIntent[], via: Via,
  plans: Record<string, VariablePlan>, check: (() => Promise<Connection>) | undefined,
  currentKey: () => string, apply: (intent: ParameterIntent, plan: VariablePlan) => Promise<VariableChange>,
): Promise<BatchResult[]> {
  const results: BatchResult[] = rows.map(r => ({ name: r.parameter.name, status: "not_sent", message: "Not sent because an earlier change stopped the batch." }));
  try {
    if (check && connectionKey(await check()) !== via.key) throw new Error("The connection's settings changed after this sheet opened.");
    if (currentKey() !== via.key) throw new Error("The connection in use changed.");
  } catch (e) {
    results.forEach(r => { r.message = `Could not confirm the connection's settings; nothing was sent. ${(e as Error).message}`; });
    return results;
  }
  for (let i = 0; i < intents.length; i++) {
    const intent = intents[i];
    if (currentKey() !== via.key) {
      results[i].message = "The connection in use changed; this change was not sent.";
      break;
    }
    try {
      const result = await apply(intent, plans[intent.name]);
      results[i] = { name: intent.name, status: result.status, message: result.message, result, type: rows[i].parameter.type };
      if (result.status !== "changed") break;
    } catch (e) {
      const failure = writeFailure(e, { audited: true });
      results[i] = { name: intent.name, status: failure.phase, message: failure.message };
      break;
    }
  }
  return results;
}

/** The review tokens a sheet still owes the server, one per reviewed name.
 * A token leaves only one way: replace (a newer plan took its place), remove
 * (its row left the review), consume (a confirmed apply used it; it never
 * goes back) or drain (Cancel or close). Each exit hands back what it drops. */
function tokenLedger() {
  const held = new Map<string, string>();
  return {
    /** Record the token of name's newest plan; returns the one it replaced. */
    replace(name: string, token: string): string[] {
      const previous = held.get(name);
      if (token) held.set(name, token);
      else held.delete(name);
      return previous && previous !== token ? [previous] : [];
    },
    /** Drop name's token; returns it. */
    remove(name: string): string[] {
      const token = held.get(name);
      held.delete(name);
      return token ? [token] : [];
    },
    /** Forget the tokens a confirmed apply consumed; they never go back. */
    consume(names: string[]) {
      for (const name of names) held.delete(name);
    },
    /** Every token still held, once. */
    drain(): string[] {
      const tokens = [...held.values()];
      held.clear();
      return tokens;
    },
  };
}
type TokenLedger = ReturnType<typeof tokenLedger>;

/** One review is a bounded set of server-generated plans. Changing the scope
 * invalidates all earlier plans immediately, including their audit evidence. */
function ParameterBatchSheet({ request, activeKey, left, onLeave, onClose, onRemove, onDone }: {
  request: BatchRequest; activeKey: string; onClose: () => void;
  left: boolean; onLeave: (startedAt: number) => void;
  onRemove: (name: string) => void; onDone: (results: BatchResult[]) => void;
}) {
  const policy = useWritePolicy();
  const [rows, setRows] = useState(request.rows);
  const [persist, setPersist] = useState(true);
  const [answers, setAnswers] = useState<BatchPlans>({ signature: "", plans: {}, errors: {} });
  const [busy, setBusy] = useState(false);
  const since = useSince(busy);
  const sending = useRef(false);
  const cancelled = useRef(false);
  // Every review token this sheet still owes the server, by parameter: kept
  // apart from the current answers, so a replaced plan or a removed row
  // cannot strand the token it was issued.
  const ledgerRef = useRef<TokenLedger | null>(null);
  if (!ledgerRef.current) ledgerRef.current = tokenLedger();
  const ledger = ledgerRef.current;
  // Closed without a send in flight (navigation away): the tokens the sheet
  // still holds go back. Cancel and a finished apply already drained them.
  useEffect(() => () => {
    if (!sending.current) for (const token of ledger.drain()) revokeReview(token);
  }, [ledger]);
  const latestKey = useRef(activeKey);
  latestKey.current = activeKey;
  const persistable = hasSetPersist(request.engine, request.serverVersion);
  const modeOf = (p: ConfigParameter): VariableMode => p.modifiable === "restart" ? "persist_only" : persistable && persist ? "persist" : "global";
  const intents = rows.map(r => ({ name: r.parameter.name, value: r.value, mode: modeOf(r.parameter) }));
  const signature = JSON.stringify(intents);
  const current = answers.signature === signature;
  const plans = current ? answers.plans : {};
  const errors = current ? answers.errors : {};

  useEffect(() => {
    if (rows.length > BATCH_LIMIT) return;
    // Sent reads are never aborted: aborting the transport would drop a plan
    // whose token the server already issued. A superseded generation is stale
    // instead; a plan that still arrives has its token given back at once.
    // The signal only stops queued reads and gates the answers.
    let stale = false;
    const controller = new AbortController();
    setAnswers({ signature, plans: {}, errors: {} });
    // Each response belongs to this exact set of values, modes and connection.
    void planParameterBatch(intents, controller.signal,
      intent => api<VariablePlan>("live/variable/plan", { connection: request.via.connection, ...intent })
        .then(plan => {
          if (stale) revokeReview(planToken(plan));
          return plan;
        }),
      (name, plan) => {
        for (const replaced of ledger.replace(name, planToken(plan))) revokeReview(replaced);
        setAnswers(a => a.signature !== signature ? a : { ...a, plans: { ...a.plans, [name]: plan } });
      },
      (name, message) => setAnswers(a => a.signature !== signature ? a : { ...a, errors: { ...a.errors, [name]: message } }),
    );
    return () => { stale = true; controller.abort(); };
    // signature includes every row, value and mode; the review's via is immutable.
  }, [signature, request, ledger]);

  const gateFor = (plan: VariablePlan) => targetPrivilege(privilegeResult(), plan.privileges);
  const gates = Object.values(plans).map(gateFor);
  const gate = gates.find(g => !!g.disabledReason) || gates.find(g => g.state === "unknown") || gates[0] || privilegeResult();
  const ready = rows.length > 0 && rows.length <= BATCH_LIMIT && rows.every(({ parameter: p, value }) => {
    const plan = plans[p.name];
    return plan?.status === "ready" && !!plan.statement && !!plan.expect && plan.name === p.name && plan.requested === value && plan.mode === modeOf(p) && plan.policy?.action !== "refuse";
  });
  const blocked = policy?.blocked || (request.via.connection.read_only ? "This connection is read-only." : "");
  const stale = activeKey !== request.via.key;
  const policyPlan = Object.values(plans).find(p => p.policy?.action === "refuse") || Object.values(plans).find(p => p.policy);

  function cancel() {
    if (sending.current || cancelled.current) return;
    cancelled.current = true;
    const byName = new Map(rows.map(r => [r.parameter.name, r.parameter]));
    for (const intent of intents) {
      const reviewed = plans[intent.name];
      const isSensitive = !!(byName.get(intent.name)?.sensitive || reviewed?.sensitive || reviewed?.variable?.sensitive);
      void api<VariableChange>("live/variable/apply", {
        connection: request.via.connection, ...intent, declined: true,
        expect: reviewed?.expect ?? null, reviewed_statement: reviewed?.statement ?? null,
        ...(isSensitive ? { sensitive: true } : {}),
      }).catch(() => null);
    }
    // Tokens the declines did not consume (a replaced plan, a row whose read
    // never answered) go back on their own.
    for (const token of ledger.drain()) revokeReview(token);
    onClose();
  }
  function remove(name: string) {
    if (sending.current) return;
    // The row leaves the review: its plan's token goes back with it.
    for (const token of ledger.remove(name)) revokeReview(token);
    setRows(r => r.filter(x => x.parameter.name !== name));
    onRemove(name);
  }
  async function confirm() {
    if (!ready || sending.current || stale || blocked || gate.disabledReason) return;
    sending.current = true; setBusy(true);
    const byName = new Map(rows.map(r => [r.parameter.name, r.parameter]));
    const results = await applyParameterBatch(rows, intents, request.via, plans, policy ? () => policy.check(request.via.connection) : undefined,
      () => latestKey.current,
      (intent, plan) => {
        const isSensitive = !!(byName.get(intent.name)?.sensitive || plan.sensitive || plan.variable?.sensitive);
        return api<VariableChange>("live/variable/apply", {
          connection: request.via.connection, ...intent, expect: plan.expect, confirmed: true,
          ...(isSensitive ? { sensitive: true } : {}),
        });
      },
    );
    // A sent change consumed its plan's token; the tokens of the changes the
    // batch never reached go back.
    ledger.consume(results.filter(r => r.status !== "not_sent").map(r => r.name));
    for (const token of ledger.drain()) revokeReview(token);
    onDone(results);
  }
  if (left) return null;
  return <ConfirmSheet className="parameter-batch-sheet"
    band={<ConnectionTypeBand connection={request.via.connection} label={request.via.label} />}
    eyebrow="PARAMETERS" title={`Apply ${rows.length} parameter ${rows.length === 1 ? "change" : "changes"}?`}
    description="Review every statement for this server. Each value is checked again before sending. The batch stops at the first change that is not confirmed."
    busy={busy} busyLabel="Applying…" progress="Waiting for the server to apply the parameter changes"
    onLeave={() => onLeave(since ?? Date.now())}
    leaveText="The changes may still be running. Close does not stop them; their outcomes show in Parameters."
    confirmLabel={<PrivilegeConfirmLabel gate={gate} showStatus={false}>{`Apply ${rows.length} changes`}</PrivilegeConfirmLabel>}
    confirmDisabled={!ready || stale || !!blocked} confirmTone={policyPlan?.policy?.tone || "danger"} onCancel={cancel} onConfirm={() => void confirm()}>
    <Fields rows={[["Server", request.via.label]]} />
    {persistable && rows.some(r => r.parameter.modifiable === "now") && <label className="parameter-persist">
      <input type="checkbox" checked={persist} disabled={busy} onChange={e => setPersist(e.target.checked)} /> Keep after restart
    </label>}
    {request.engine === "mysql" && !persistable && rows.some(r => r.parameter.modifiable === "now") &&
      <p className="hint">MySQL 5.7 has no SET PERSIST: SET GLOBAL lasts until the server restarts. Add the same values to the option file to keep them.</p>}
    {rows.length > BATCH_LIMIT && <p className="variable-problems" role="alert">Review at most {BATCH_LIMIT} changes at once. Remove changes to continue.</p>}
    {rows.map(({ parameter: p, value }) => {
      const plan = plans[p.name];
      return <section className="parameter-review-row" key={p.name} data-parameter-review={p.name}>
        <div className="parameter-review-heading"><strong><code>{p.name}</code></strong><button type="button" className="text-button" disabled={busy} aria-label={`Remove ${p.name}`} onClick={() => remove(p.name)}>Remove</button></div>
        <Fields rows={[["Current value", valueText(p.type, plan ? plan.before.global : p.value)], ["New value", valueText(p.type, value)], ["When it applies", whenApplies(p)]]} />
        {!plan && !errors[p.name] && rows.length <= BATCH_LIMIT && <p className="hint" role="status">Checking with the server…</p>}
        {errors[p.name] && <p className="variable-problems" role="alert">{errors[p.name]}</p>}
        {plan && <>
          {plan.statement && <pre className="variable-statement" tabIndex={0} aria-label={`Exact statement for ${p.name}`}><code>{plan.statement}{plan.statement.endsWith(";") ? "" : ";"}</code></pre>}
          {plan.problems.length > 0 && <ul className="variable-problems" role="alert">{plan.problems.map(problem => <li key={problem.code + problem.message}>{problem.message}</li>)}</ul>}
          <p className="hint variable-permissions">{plan.privileges ? privilegeText(plan.privileges) : "Permission could not be verified. The server decides."}</p>
          {plan.effect && <p className="hint">{plan.effect.text}</p>}
          {plan.undo.length > 0
            ? <Disclosure title="Undo and caveats"><CopySql sql={plan.undo.join("\n")} label={`Undo ${p.name}`} />{plan.caveats.map(c => <p className="hint" key={c}>{c}</p>)}</Disclosure>
            : plan.caveats.length > 0 && <ul className="variable-caveats">{plan.caveats.map(c => <li key={c}>{c}</li>)}</ul>}
          {plan.engine === "mariadb" && <><p className="hint">MariaDB has no SET PERSIST. Copy this line to the option file to keep the value after restart.</p>{plan.config_line && <CopySql sql={plan.config_line} label={`Option file line for ${p.name}`} />}</>}
        </>}
      </section>;
    })}
    {policyPlan?.policy && <p className="hint variable-policy">{policyPlan.policy.text}</p>}
    {(stale || blocked) && <p className="variable-problems" role="alert">{stale ? "The connection in use changed. Close this review; nothing will be sent." : blocked}</p>}
  </ConfirmSheet>;
}

const SEVERITY: Record<string, number> = { problem: 0, watch: 1 };
/** The most severe finding first: problem, then watch. */
function findings(checks: ConfigCheck[]) {
  return checks.filter(c => c.status in SEVERITY).sort((a, b) => SEVERITY[a.status] - SEVERITY[b.status]);
}
/** Only the official manuals the desktop app opens (apps/desktop/backend.cjs). */
const DOC_HOSTS = new Set(["dev.mysql.com", "mariadb.com", "docs.percona.com", "villagesql.com"]);
/** DuckDB documents its variables in the products' repositories: allow exactly these pages, not all of github.com. */
const DUCKDB_DOC_URLS = new Set([
  "https://github.com/MariaDB/server/blob/11.4/storage/duckdb/README.md",
  "https://github.com/alibaba/AliSQL/blob/AliSQL-8.0.44-3/wiki/duckdb/duckdb-en.md",
]);
export function documentationLink(doc: ConfigParameter["documentation"]): { url: string; source: string } | null {
  if (!doc || typeof doc.url !== "string") return null;
  try {
    const u = new URL(doc.url);
    return u.protocol === "https:" && !u.username && !u.password && !u.port && (DOC_HOSTS.has(u.hostname) || DUCKDB_DOC_URLS.has(u.href))
      ? { url: u.href, source: doc.source || "Documentation" } : null;
  } catch { return null; }
}
/** One plain sentence: the server's own description, else the opening
 * sentence of a check that is about this parameter first. */
export function oneLine(p: ConfigParameter, checks: ConfigCheck[]) {
  const text = p.description || checks.find(c => c.settings[0]?.name === p.name)?.explain || "";
  const first = text.trim().match(/^.*?[.!?](?=\s+[A-Z(]|$)/s)?.[0] || text.trim();
  return first.length > 240 ? `${first.slice(0, 239).trimEnd()}…` : first;
}
/** When a change takes effect, in words (replaces Apply type and Scope). */
function changeTiming(p: ConfigParameter, engine: string | null) {
  if (p.modifiable === "none") return "Set by the server";
  if (p.apply_type === "dynamic") return p.scope === "both" ? "Now, for new sessions" : "Now";
  if (p.modifiable === "restart") return "After a restart";
  if (p.modifiable === "option_file" || (engine === "mariadb" && p.apply_type === "static")) return "Option file, then a restart";
  return p.apply_type === "static" ? "After a restart" : "Unknown";
}
function sourceText(p: ConfigParameter) {
  const details = sourceDetails(p);
  return [p.source_label || p.source || "Unknown", details].filter(Boolean).join(" · ");
}

/** The single recommendation for a parameter: the most severe finding, its
 * reason, the suggested change and one caveat line. */
function ParameterRecommendation({ name, flagged }: { name: string; flagged: ConfigCheck[] }) {
  const [check, ...others] = flagged;
  // Additive names metadata is absent from older config-1.0 payloads.
  const action: (NonNullable<ConfigCheck["action"]> & { names?: string[] }) | null = check.action;
  return <InspectorSection title="Recommendation">
    <div className="parameter-finding" data-check={check.key}>
      <p className="parameter-finding-head"><StatusPill tone={check.status} /><strong>{check.label}</strong></p>
      <p>{check.why}</p>
      {action?.text && <p>{action.text}</p>}
      {action?.sql && <CopySql sql={action.sql} names={action.names} label={`Suggested statement for ${name}`} />}
      {action?.config && <CopySql sql={action.config} names={action.names} label={`Option file line for ${name}`} />}
      {check.caveat && <p className="hint">{check.caveat}</p>}
      {others.length > 0 && <p className="hint">Also flagged: {others.map(c => c.label).join(", ")}.</p>}
    </div>
  </InspectorSection>;
}

export function ConfigView(props: Omit<Parameters<typeof ConfigListView>[0], "onVersionHistory">) {
  return <ServerCompareHost kind="parameters" connection={props.connection} disabled={props.disabled} onBack={props.onBack}
    versions={{ report: props.report, selected: props.selection.key }}
    renderList={(controls, links) => <ConfigListView {...props} compareControls={controls} onVersionHistory={links.openVersionHistory} />} />;
}

function ConfigListView({ connection, disabled, onBack, selection, report: bound, onReport, onOpenSql, compareControls, onVersionHistory }: {
  connection: Connection; disabled: boolean; onBack?: () => void; selection: Selection;
  compareControls?: ReactNode; report: Bound<ConfigReport> | null; onReport: (report: Bound<ConfigReport>) => void; onOpenSql?: (sql: string, options?: { append?: boolean }) => void;
  /** Versions > Parameter history for a parameter (the release catalog; reads no server). */
  onVersionHistory?: (name: string, engine: "mysql" | "mariadb" | null) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [editing, setEditing] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [preview, setPreview] = useState(false);
  const [batch, setBatch] = useState<BatchRequest | null>(null);
  const [batchResults, setBatchResults] = useState<BatchResult[]>([]);
  const [batchResultVia, setBatchResultVia] = useState<Via | null>(null);
  const [batchLeft, setBatchLeft] = useState<number | null>(null);
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const [auditRevision, setAuditRevision] = useState(0);
  const [changeLeft, setChangeLeft] = useState<number | null>(null);
  const [note, setNote] = useState<ChangeNote | null>(null);
  const [focusName, setFocusName] = useState("");
  const trigger = useRef<HTMLElement | null>(null);
  const noteRef = useRef<HTMLDivElement>(null);
  const resultsRef = useRef<HTMLDivElement>(null);
  const policy = useWritePolicy();
  const sharedInspector = useInspector();
  const reads = useConnectionReads(connection);
  const loading = !!reads.loading;
  const report = bound?.report ?? null;
  const other = bound && bound.key !== reads.key ? bound.label : null;
  const parameters = useMemo(() => report ? parametersOf(report) : [], [report]);
  const checkMap = useMemo(() => new Map(report?.checks.map(c => [c.key, c]) || []), [report]);
  const recommendation = (p: ConfigParameter) => p.checks.map(k => checkMap.get(k)).find(c => c?.status === "problem") || p.checks.map(k => checkMap.get(k)).find(c => c?.status === "watch");
  const actionsOff = disabled || loading || !!other || !!change || !!batch;
  const offTitle = other ? `From ${other}: refresh to load this server` : policy?.blocked || (connection.read_only ? "This connection is read-only." : disabled ? "Select an available connection." : "");
  const editOff = actionsOff || !!offTitle || !report;

  async function load(force = false) {
    if (disabled) return;
    await reads.run("config", "Reading parameters…", (c, signal) => api<ConfigReport>("live/config", { connection: c }, signal), onReport, { force });
  }
  useOpenRead({ key: reads.key, reportKey: bound?.key, ready: !disabled, busy: loading || reads.running(), read: () => { void load(); } });
  useEffect(() => {
    setDrafts({}); setEditing(false); setPreview(false); setFilter("all"); setFocusName("");
    setNote(null); setBatchResults([]);
  }, [reads.key]);
  // Legacy links carry a check key; row selection always uses the parameter name.
  useEffect(() => {
    if (!selection.key || parameters.some(p => p.name === selection.key)) return;
    const name = checkMap.get(selection.key)?.settings[0]?.name;
    if (name && parameters.some(p => p.name === name)) selection.select(name, true);
  }, [selection.key, parameters, checkMap]);

  const pending = useMemo(
    () => parameters.filter(p => Object.prototype.hasOwnProperty.call(drafts, p.name)).map(parameter => ({ parameter, value: drafts[parameter.name] })),
    [parameters, drafts],
  );
  const rawDeferredSearch = useDeferredValue(search);
  const deferredSearch = search === "" ? "" : rawDeferredSearch;
  const needle = deferredSearch.trim().toLowerCase();
  const rows = useMemo(
    () => {
      if (!needle && filter === "all") return parameters;
      return parameters.filter(p => (!needle || [p.name, p.value || "", p.description || ""].some(v => v.toLowerCase().includes(needle))) &&
        (filter === "all" || filter === "modified" && p.modified === true || filter === "dynamic" && p.apply_type === "dynamic" || filter === "static" && p.apply_type === "static" || filter === "recommendations" && !!recommendation(p) || filter === "pending" && Object.prototype.hasOwnProperty.call(drafts, p.name)));
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [parameters, needle, filter, drafts, checkMap],
  );
  useEffect(() => {
    if (!focusName || !editing) return;
    // Filtering to the requested row also brings a windowed row into the DOM.
    const frame = window.requestAnimationFrame(() => {
      const el = document.getElementById(`parameter-value-${focusName}`);
      if (el) { el.focus(); setFocusName(""); }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [focusName, editing, rows.length]);

  function discard(name: string) { setDrafts(d => { const next = { ...d }; delete next[name]; return next; }); }
  function stage(p: ConfigParameter, value: string) {
    if (editOff || unmodifiable(p, report?.engine || null)) return;
    setDrafts(d => { const next = { ...d }; if (!p.sensitive && value === draftValue(p)) delete next[p.name]; else next[p.name] = value; return next; });
  }
  function cancelEditing() { setDrafts({}); setEditing(false); setPreview(false); if (filter === "pending") setFilter("all"); }
  function editParameter(p: ConfigParameter) {
    if (editOff) return;
    setEditing(true); setSearch(p.name); setFilter("all"); setFocusName(p.name);
    selection.select(p.name, false); sharedInspector?.setOpen(false);
  }
  function openChange(name: string, mode: VariableMode | null, el: HTMLElement, sensitive?: boolean) {
    if (other || disabled || change || batch) return;
    trigger.current = el; setNote(null);
    setChange({ name, mode, via: { connection, key: reads.key, label: connectionLabel(connection) }, ...(sensitive ? { sensitive: true } : {}) });
  }
  function closeChange() { setChange(null); window.setTimeout(() => trigger.current?.focus(), 0); }
  async function changed(result: ChangeNote) {
    setAuditRevision(n => n + 1);
    const via = change?.via; setChange(null); setChangeLeft(null); setNote({ ...result, via });
    window.setTimeout(() => noteRef.current?.focus(), 0);
    if (result.status === "changed" && via && reads.currentKey() === via.key) { discard(result.name); await load(true); }
  }
  async function batchDone(results: BatchResult[]) {
    setAuditRevision(n => n + 1);
    const via = batch?.via; setBatch(null); setBatchLeft(null);
    setBatchResults(results);
    setBatchResultVia(via || null);
    window.setTimeout(() => resultsRef.current?.focus(), 0);
    if (!via || reads.currentKey() !== via.key) return;
    const changedNames = new Set(results.filter(r => r.status === "changed").map(r => r.name));
    setDrafts(d => { const next = { ...d }; for (const name of changedNames) delete next[name]; return next; });
    const remaining = pending.some(r => !changedNames.has(r.parameter.name));
    setEditing(remaining); setPreview(remaining);
    if (!remaining && filter === "pending") setFilter("all");
    await load(true);
  }
  const columns: Column<ConfigParameter>[] = [
    { key: "name", label: "Name", primary: true, width: 260, sort: p => p.name, render: p => <span className="parameter-name">{recommendation(p) && <StatusDot tone={recommendation(p)!.status} />}<code>{p.name}</code>{p.vendor === "duckdb" && <Pill title="A DuckDB variable">DuckDB</Pill>}{p.vendor === "percona" && <Pill title="A variable Percona Server adds to MySQL">Percona</Pill>}{p.vendor === "villagesql" && <Pill title="A variable VillageSQL adds to MySQL">VillageSQL</Pill>}</span> },
    { key: "value", label: "Value", width: editing ? 320 : 180, minWidth: editing ? 300 : undefined, sort: p => p.value, render: p => {
      const staged = Object.prototype.hasOwnProperty.call(drafts, p.name);
      const reason = unmodifiable(p, report?.engine || null);
      if (!editing || reason) {
        const f = formattedValue(p.type, p.value, p.name);
        return <span title={reason || (p.truncated ? "Value truncated" : f.raw || f.text)}>{f.text}{p.truncated ? "…" : ""}</span>;
      }
      const id = `parameter-value-${p.name}`;
      return <span className={`parameter-cell-editor${p.sensitive ? " parameter-cell-editor-sensitive" : ""}`} onKeyDown={e => e.stopPropagation()} onClick={e => e.stopPropagation()}>
        {staged && drafts[p.name] === "DEFAULT" ? <code>DEFAULT</code> : <ValueField info={p} label={p.name} value={staged ? drafts[p.name] : draftValue(p)} onChange={v => stage(p, v)} id={id} hintId={`${id}-hint`} disabled={editOff} />}
        {staged && <><span className="hint parameter-current" title={`Current value: ${valueText(p.type, p.value)}`}>{valueText(p.type, p.value)}</span><button type="button" className="text-button" aria-label={`Discard ${p.name}`} onClick={() => discard(p.name)}>Discard</button></>}
        <span className={p.sensitive ? "hint" : "account-sr"} id={`${id}-hint`}>{p.sensitive ? SENSITIVE_VALUE_HINT : `${p.name}. ${allowedValues(p)}`}</span>
      </span>;
    } },
    { key: "allowed", label: "Allowed values", width: 190, render: p => <span title={allowedValues(p)}>{allowedValues(p)}</span> },
    { key: "apply_type", label: "Apply type", sort: p => applyType(p), render: p => applyType(p) },
    { key: "source", label: "Source", sort: p => p.source_label, render: p => <span title={sourceDetails(p)}>{p.source_label || ""}</span> },
    { key: "type", label: "Data type", sort: p => p.type, render: p => p.type || "" },
    { key: "description", label: "Description", flex: true, width: 320, render: p => <span title={p.description || ""}>{p.description || ""}</span> },
  ];
  let inspector: InspectorContent | null = null;
  const selected = parameters.find(p => p.name === selection.key);
  if (selected && report) {
    const p = selected;
    const reason = unmodifiable(p, report.engine);
    const resettable = report.engine === "mysql" && p.apply_type === "dynamic" && ["bytes", "integer", "double", "boolean"].includes(p.type || "");
    const checks = p.checks.map(k => checkMap.get(k)).filter((c): c is ConfigCheck => !!c);
    const flagged = findings(checks);
    const doc = documentationLink(p.documentation);
    const line = oneLine(p, checks);
    inspector = { key: p.name, title: p.name,
      meta: <>{valueSpan(p.type, p.value, p.name)}{flagged[0] && <StatusPill tone={flagged[0].status} />}</>,
      actions: <div className="config-actions">
        <button type="button" className="button primary" disabled={editOff || !!reason} title={offTitle || reason || undefined} onClick={() => editParameter(p)}>Stage value for review</button>
        {resettable && <button type="button" className="button" disabled={editOff || !!reason} title={offTitle || reason || undefined} onClick={() => { setEditing(true); stage(p, "DEFAULT"); sharedInspector?.setOpen(false); setPreview(true); }}>Reset to default</button>}
        <button type="button" className="button" data-change={p.name} disabled={actionsOff || !!offTitle || p.modifiable === "none"}
          title={offTitle || (p.modifiable === "none" ? reason : undefined) || undefined} onClick={e => openChange(p.name, null, e.currentTarget, p.sensitive)}>Change this parameter…</button>
        {p.persisted === true && <button type="button" className="button" data-reset={p.name} disabled={actionsOff || !!offTitle} title={offTitle || undefined} onClick={e => openChange(p.name, "reset_persist", e.currentTarget, p.sensitive)}>Reset persisted value…</button>}
        {onVersionHistory && <button type="button" className="button" data-action="version-history" title={`Every ${report.engine === "mariadb" ? "MariaDB" : "MySQL"} release where ${p.name} changed or was deprecated`}
          onClick={() => onVersionHistory(p.name, report.engine === "mariadb" ? "mariadb" : report.engine === "mysql" ? "mysql" : null)}>Version history</button>}
      </div>,
      body: <>
        <div className="parameter-about">
          {line ? <p className="parameter-summary">{line}</p> : !doc && <p className="hint">The server gives no description for this parameter.</p>}
          {doc && <p className="parameter-docs"><a href={doc.url} target="_blank" rel="noreferrer" data-doc-link={p.name}>Documentation<span className="visually-hidden"> for {p.name}, opens in your browser</span></a><span className="hint">{doc.source}</span></p>}
        </div>
        <InspectorSection title="Current value">
          <Fields label={`${p.name} facts`} rows={[
            ["Value", valueSpan(p.type, p.value, p.name)],
            ["Default", p.default === null ? "Unknown" : valueSpan(p.type, p.default, p.name)],
            ["Source", sourceText(p)],
            ["Changes", changeTiming(p, report.engine)],
            ["Allowed", allowedValues(p) || "Unknown"],
            report.engine === "mysql" ? ["Persisted", p.persisted === null ? "Unknown" : p.persisted ? "Yes" : "No"] : null,
            checks.length > 0 && !flagged.length ? ["Checked", <span className="parameter-checked">{checks.map(c => <span key={c.key}><StatusPill tone={c.status} /> {c.label}</span>)}</span>] : null,
          ]} />
        </InspectorSection>
        {flagged.length > 0 && <ParameterRecommendation name={p.name} flagged={flagged} />}
        {!other && <ObjectChanges key={`${p.name}:${auditRevision}`} connection={connection} object={{ kind: "parameter", key: p.name }} undo={record => {
          const intent = parameterUndo(record);
          return intent && <button type="button" className="button small" disabled={actionsOff || !!offTitle || !!reason}
            title={offTitle || reason || undefined} onClick={e => {
              if (actionsOff || offTitle || reason) return;
              trigger.current = e.currentTarget; setNote(null);
              setChange({ name: p.name, mode: intent.mode, draft: intent.value, exactMode: true,
                ...(p.sensitive ? { sensitive: true } : {}),
                via: { connection, key: reads.key, label: connectionLabel(connection) } });
            }}>Undo…</button>;
        }} />}
      </> };
  }
  const s = report?.summary;
  const notes = [...(report?.notes || []), ...(report?.parameters?.notes || [])];
  if (report?.parameters && !report.parameters.complete) notes.push("The parameter catalog is incomplete. Some parameters or metadata could not be read.");
  return <ViewLayout id="config" title="Parameters" className="config-panel" onBack={onBack}
    info={<><p>Every server parameter, with its allowed values, source and when it applies.</p><p>Edit stages local drafts. Preview changes, then review every exact statement before applying. Recommendations are rules of thumb; select a parameter for its recommendation and a link to the official documentation.</p></>}
    controls={<>{compareControls}{report && <>
      <SearchField label="Filter parameters" value={search} onChange={setSearch} placeholder="Filter parameters" />
      <ToolbarSelect label="Show" value={filter} options={[["all", "All"], ["modified", "Modified"], ["dynamic", "Dynamic"], ["static", "Static"], ["recommendations", "Recommendations"], ...(editing ? [["pending", "Pending"] as [string, string]] : [])]} onChange={setFilter} />
      {!editing ? <button type="button" className="button primary" data-action="edit-parameters" disabled={editOff} title={offTitle || (loading ? "Reading parameters…" : undefined)} onClick={() => setEditing(true)}>Edit</button> : <>
        <button type="button" className="button" onClick={cancelEditing}>Cancel</button>
        <button type="button" className="button" aria-expanded={preview} onClick={() => setPreview(v => !v)}>Preview changes ({pending.length})</button>
        <button type="button" className="button primary" disabled={editOff || pending.length === 0 || pending.length > BATCH_LIMIT} title={pending.length > BATCH_LIMIT ? `Review at most ${BATCH_LIMIT} changes at once.` : offTitle || undefined}
          onClick={() => { if (!editOff && pending.length && pending.length <= BATCH_LIMIT) setBatch({ rows: pending, via: { connection, key: reads.key, label: connectionLabel(connection) }, engine: report.engine, serverVersion: report.server_version }); }}>Review and apply ({pending.length})</button>
      </>}
    </>}</>}
    onRefresh={() => void load()} refreshDisabled={disabled} loading={loading} otherConnection={other}
    inspector={inspector} inspectorEmpty={<p>Select a parameter to inspect its source, allowed values and recommendations.</p>}
    status={<><ViewStatus loading={reads.loading} error={reads.error} errorCode={reads.errorCode}
      onStop={reads.loading ? reads.stop : undefined} onRetry={reads.error ? () => void load() : undefined} doneAt={reads.doneAt} />
      {change && changeLeft !== null && <div className="view-status variable-pending"><ActionStatus state={{ phase: "pending", startedAt: changeLeft,
        message: `Waiting for the reply to the change to ${change.name}${change.via.key !== reads.key ? ` on ${change.via.label}` : ""}. Its outcome shows here.` }} /></div>}
      {batch && batchLeft !== null && <div className="view-status parameter-batch-pending"><ActionStatus state={{ phase: "pending", startedAt: batchLeft,
        message: `Waiting for the replies to the parameter changes${batch.via.key !== reads.key ? ` on ${batch.via.label}` : ""}. Their outcomes show here.` }} /></div>}
      {note && <ChangeResultNote note={note} currentKey={reads.key} noteRef={noteRef} onDismiss={() => setNote(null)} />}
      {batchResults.length > 0 && <div ref={resultsRef} tabIndex={-1} className="parameter-results variable-result" role="status">
        {batchResultVia && batchResultVia.key !== reads.key && <p className="hint">Sent on {batchResultVia.label}, not the connection in use.</p>}
        <strong>Parameter changes</strong><ul>{batchResults.map(r => <li key={r.name} data-result={r.name} data-status={r.status}><code>{r.name}</code>: {r.status === "changed" ? "Changed" : r.status === "not_sent" ? "Not sent" : r.status === "applied_unverified" ? "Applied; verification incomplete" : r.status === "unknown" ? "Outcome unknown" : "Not changed"}. {r.message}
          {r.result?.before && r.result.after && <span className="hint parameter-result-values">Global: {valueText(r.type ?? null, r.result.before.global)} → {valueText(r.type ?? null, r.result.after.global)}
            {r.result.mode !== "global" && <> · mysqld-auto.cnf: {persistedText(r.type ?? null, r.result.before.persisted_state, r.result.before.persisted)} → {persistedText(r.type ?? null, r.result.after.persisted_state, r.result.after.persisted)}</>}
          </span>}
        </li>)}</ul>
        <button type="button" className="text-button" onClick={() => setBatchResults([])}>Dismiss</button>
      </div>}
    </>}
  >
    {!report && !loading && (disabled || !!reads.error) && <EmptyState icon="configuration" title="No parameters loaded" action={<button type="button" className="button primary" disabled={disabled} onClick={() => void load()}>Load parameters</button>}>Select an available connection and refresh to read its parameters.</EmptyState>}
    {report && s && <>
      <SummaryLine tone={s.status} notes={[...new Set(notes)]}>{parameters.length} parameters, {parameters.filter(p => p.modified === true).length} modified · {s.problem} {s.problem === 1 ? "problem" : "problems"}, {s.watch} to watch</SummaryLine>
      <FactStrip label="Server" facts={[["Server", engineLabel(report)], ["Uptime", uptime(report.uptime_s)]]} />
      {pending.length > BATCH_LIMIT && <p role="alert" className="variable-problems">Review at most {BATCH_LIMIT} changes at once. Discard changes in Preview to continue.</p>}
      {preview && editing && <section className="parameter-preview" aria-label="Preview changes"><h3>Preview changes ({pending.length})</h3>
        <DataTable label="Pending parameter changes" rows={pending} rowKey={r => r.parameter.name} columns={[
          { key: "name", label: "Name", primary: true, render: r => <code>{r.parameter.name}</code> },
          { key: "current", label: "Current value", render: r => valueText(r.parameter.type, r.parameter.value) },
          { key: "new", label: "New value", render: r => valueText(r.parameter.type, r.value) },
          { key: "apply", label: "Apply type", render: r => applyType(r.parameter) },
          { key: "when", label: "When it applies", flex: true, render: r => whenApplies(r.parameter) },
          { key: "remove", label: "Remove", render: r => <button type="button" className="text-button" aria-label={`Remove ${r.parameter.name} from preview`} onClick={() => discard(r.parameter.name)}>Remove</button> },
        ]} empty="No pending changes." />
      </section>}
      <DataTable id="parameters.all" label="Parameters" columns={columns} rows={rows} rowKey={p => p.name} selection={selection} compact={sharedInspector?.sheet ?? false} detailColumns={["allowed", "type", "description"]}
        rowClass={p => Object.prototype.hasOwnProperty.call(drafts, p.name) ? "parameter-staged" : ""} empty="No parameters match this filter."
        rowContextMenu={(p, { copy }) => [
          ...(p.modifiable !== "none" ? [{
            label: "Edit parameter value…",
            icon: "edit",
            onClick: () => openChange(p.name, p.modifiable === "now" ? "global" : p.modifiable === "restart" ? "persist_only" : null, document.body, p.sensitive),
          }] : []),
          {
            label: "Inspect parameter",
            icon: "info",
            onClick: () => selection.select(p.name, true),
          },
          ...(documentationLink(p.documentation) ? [{
            label: "Open documentation",
            icon: "browser" as const,
            onClick: () => { window.open(documentationLink(p.documentation)!.url, "_blank", "noopener,noreferrer"); },
          }] : []),
          { divider: true as const },
          {
            label: `Copy variable name (${p.name})`,
            icon: "copy",
            onClick: () => void copy(p.name, "Copied variable name"),
          },
          {
            label: `Copy current value (${valueText(p.type, p.value)})`,
            icon: "copy",
            onClick: () => void copy(valueText(p.type, p.value), "Copied current value"),
          },
          ...(onOpenSql ? [{
            label: "Query in Editor (SHOW VARIABLES)",
            icon: "query",
            onClick: () => onOpenSql(`SHOW VARIABLES LIKE ${sqlLiteral(p.name)};`),
          }] : []),
        ]} />
    </>}
    {change && <VariableSheet request={change} activeKey={reads.key} left={changeLeft !== null}
      onLeave={at => { setChangeLeft(at); window.setTimeout(() => document.querySelector<HTMLElement>(".variable-pending .action-status")?.focus(), 0); }}
      onClose={closeChange} onDone={n => void changed(n)} onOpenSql={onOpenSql ? sql => { setChange(null); onOpenSql(sql, { append: true }); } : undefined} />}
    {batch && <ParameterBatchSheet request={batch} activeKey={reads.key} left={batchLeft !== null}
      onLeave={at => { setBatchLeft(at); window.setTimeout(() => document.querySelector<HTMLElement>(".parameter-batch-pending .action-status")?.focus(), 0); }}
      onClose={() => setBatch(null)} onRemove={name => { if (batch.via.key === reads.currentKey()) discard(name); }} onDone={results => void batchDone(results)} />}
  </ViewLayout>;
}
