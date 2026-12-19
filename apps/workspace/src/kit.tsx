// Shared components for data views (the Server place first): a source list
// for sub-navigation, a view toolbar, a sortable and selectable data table,
// grouped one-line rows, compact metric tiles, an inspector for the selected
// row (a resizable pane, or a bottom sheet on narrow layouts), info popovers,
// a notes button, status dots and pills, count badges, a segmented control,
// a confirmation sheet, a prerequisite gate, and an empty state.
//
// Design rules (.claude/skills/web-design): tokens only, one component per
// job, explanations behind ⓘ or in the inspector, never always-visible prose.
import {
  Children,
  cloneElement,
  isValidElement,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { currentUiPreferences, setUiPreference, INSPECTOR_MIN, INSPECTOR_MAX, INSPECTOR_DEFAULT } from "./uiPreferences";
export { INSPECTOR_MIN, INSPECTOR_MAX, INSPECTOR_DEFAULT };
import { Icon, isIconName, type IconName } from "./components";
import { createPortal } from "react-dom";
import { shortcut } from "./platform";
import { ClientMissingNotice } from "./ClientMissing";
import "./kit.css";

// Only the innermost open surface owns keyboard navigation. A drawer may
// contain Settings, and a popover may be opened from a confirmation sheet.
type FocusScopeEntry = {
  root: HTMLElement;
  trapsTab: boolean;
  ownsEscape?: () => boolean;
};
const focusScopes: FocusScopeEntry[] = [];
/** Each open scope's opener, so a scope whose opener was removed from the DOM
 * (a menu that closed on blur while the palette held focus) can return focus
 * to the opener of the scope that contained it. */
const scopeOpeners = new WeakMap<HTMLElement, HTMLElement | null>();
const FOCUSABLE = 'button, [href], input, select, textarea, summary, [tabindex]';
/** The items a menu's arrow keys move between: actions and the choices
 * that apply to them (an Export menu's "Hide literal values"). */
const MENU_ITEMS = '[role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]';

/** The newest open surface that currently owns Escape. Modal/trapped scopes
 * always own Escape; non-modal anchored messages own it only when focus is on
 * their anchor or inside them. */
function topEscapeScope(): HTMLElement | null {
  for (let i = focusScopes.length - 1; i >= 0; i--) {
    const entry = focusScopes[i];
    if (!entry.ownsEscape || entry.ownsEscape()) return entry.root;
  }
  return null;
}

/** The newest open scope that traps Tab and menu arrow keys. */
function topTabScope(): HTMLElement | null {
  for (let i = focusScopes.length - 1; i >= 0; i--) {
    if (focusScopes[i].trapsTab) return focusScopes[i].root;
  }
  return null;
}

/** Join the shared surface stack without trapping Tab or moving focus on open
 * (used by WhyDisabled so the newest popover or dialog owns Escape). */
export function registerFocusScope(root: HTMLElement, options?: {
  opener?: HTMLElement | null;
  ownsEscape?: () => boolean;
}) {
  const entry: FocusScopeEntry = { root, trapsTab: false, ownsEscape: options?.ownsEscape };
  focusScopes.push(entry);
  if (options && "opener" in options) scopeOpeners.set(root, options.opener ?? null);
  return {
    isTopForEscape: () => topEscapeScope() === root,
    release: () => {
      const at = focusScopes.lastIndexOf(entry);
      if (at >= 0) focusScopes.splice(at, 1);
    },
  };
}

/** A sheet opened from an action menu returns to the menu's trigger, even
 * when that menu lives in a portal and closes before the sheet mounts. */
export function actionOpener(): HTMLElement | null {
  const active = document.activeElement;
  if (!(active instanceof HTMLElement) || active === document.body) return null;
  const menu = active.closest<HTMLElement>('[role="menu"]');
  if (!menu) return active;
  return (menu.id ? document.querySelector<HTMLElement>(`[aria-controls="${CSS.escape(menu.id)}"]`) : null)
    || scopeOpeners.get(menu) || null;
}

/** Shared lifecycle for dialogs, popovers, drawers and context menus. Callers
 * provide a focusable container (tabIndex=-1) for empty or disabled content.
 * Mutable callbacks do not restart the scope or overwrite its opener. */
export function useFocusScope<T extends HTMLElement>(ref: RefObject<T>, options: {
  open: boolean;
  onClose: () => void;
  initialFocus?: () => HTMLElement | null | undefined;
  returnFocus?: () => HTMLElement | null | undefined;
  menu?: boolean;
}) {
  const latest = useRef(options);
  latest.current = options;
  useEffect(() => {
    const root = ref.current;
    if (!options.open || !root) return;
    const opener = latest.current.returnFocus?.() || (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    const dialog = root instanceof HTMLDialogElement ? root : null;
    if (dialog && !dialog.open) dialog.showModal();
    const entry: FocusScopeEntry = { root, trapsTab: true };
    focusScopes.push(entry);
    scopeOpeners.set(root, opener);
    // aria-disabled actions remain focusable so their restriction can be read.
    const visible = (el: HTMLElement) => !el.matches(':disabled') &&
      !el.closest('[hidden], [inert], [aria-hidden="true"]') && !!el.getClientRects().length &&
      getComputedStyle(el).visibility !== 'hidden';
    const items = () => Array.from(root.querySelectorAll<HTMLElement>(latest.current.menu ? MENU_ITEMS : FOCUSABLE))
      .filter((el) => (latest.current.menu || el.tabIndex >= 0) && visible(el));
    const focusFirst = () => {
      const preferred = latest.current.initialFocus?.();
      (preferred && visible(preferred) ? preferred : items()[0] || root).focus({ preventScroll: true });
    };
    // Popovers are positioned in a layout effect; retry once if initially hidden.
    focusFirst();
    const frame = requestAnimationFrame(() => {
      if (topTabScope() === root && (!root.contains(document.activeElement) || document.activeElement === root)) focusFirst();
    });
    const key = (event: globalThis.KeyboardEvent) => {
      // A native modal dialog holding focus (About) takes precedence, even when
      // it is rendered inside this scope (About inside the phone drawer); a
      // scope inside that dialog (a popover in a sheet) still handles its keys.
      const native = document.activeElement?.closest('dialog[open]');
      if (native && native !== root && !native.contains(root)) return;
      if (event.key === 'Escape') {
        if (topEscapeScope() !== root) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        latest.current.onClose();
        return;
      }
      if (topTabScope() !== root) return;
      const nodes = items();
      const at = nodes.indexOf(document.activeElement as HTMLElement);
      if (latest.current.menu && ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        const next = event.key === 'Home' ? 0 : event.key === 'End' ? nodes.length - 1 :
          event.key === 'ArrowDown' ? (at + 1) % nodes.length : (at <= 0 ? nodes.length - 1 : at - 1);
        (nodes[next] || root).focus();
      } else if (event.key === 'Tab') {
        if (!nodes.length || at < 0 || (event.shiftKey ? at === 0 : at === nodes.length - 1)) {
          event.preventDefault();
          (event.shiftKey ? nodes[nodes.length - 1] || root : nodes[0] || root).focus();
        }
        event.stopPropagation();
      }
    };
    document.addEventListener('keydown', key, true);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener('keydown', key, true);
      const wasTop = focusScopes[focusScopes.length - 1]?.root === root || topTabScope() === root;
      const at = focusScopes.lastIndexOf(entry);
      if (at >= 0) focusScopes.splice(at, 1);
      const focused = document.activeElement;
      const restore = wasTop && (root.contains(focused) || focused === document.body || !focused?.isConnected);
      if (dialog?.open) dialog.close();
      // Do not steal focus from an action that deliberately opened a new surface.
      if (!restore || !opener) return;
      // An opener removed with its surface (a menu that closed on blur) still
      // knows its scope: walk the detached subtree to the nearest scope root
      // and use that scope's opener instead, bounded against cycles.
      let target: HTMLElement | null = opener;
      for (let depth = 0; target && !target.isConnected && depth < 8; depth++) {
        let scope: HTMLElement | null = target.parentElement;
        while (scope && !scopeOpeners.has(scope)) scope = scope.parentElement;
        target = scope ? scopeOpeners.get(scope) ?? null : null;
      }
      if (target?.isConnected && visible(target)) target.focus({ preventScroll: true });
    };
  }, [ref, options.open]);
}

/** Focus that follows an inspector or detail opening or closing, or a Back
 * navigation: the page must not jump to the target, so focus moves with
 * preventScroll, and only a target outside the visible area (the viewport,
 * intersected with any scroll container holding it) is scrolled into view
 * with block: "nearest", so a visible target never moves. */
export function focusWithoutScroll(element: HTMLElement | null | undefined) {
  if (!element) return;
  element.focus({ preventScroll: true });
  let clipTop = 0;
  let clipBottom = window.innerHeight;
  for (let node = element.parentElement; node; node = node.parentElement) {
    if (!/(auto|scroll)/.test(getComputedStyle(node).overflowY)) continue;
    const box = node.getBoundingClientRect();
    clipTop = Math.max(clipTop, box.top);
    clipBottom = Math.min(clipBottom, box.bottom);
  }
  const rect = element.getBoundingClientRect();
  if (rect.bottom < clipTop || rect.top > clipBottom) element.scrollIntoView({ block: "nearest" });
}

// ---- Status --------------------------------------------------------------

/** Status roles: never color alone, always a dot plus a short word. */
export type Tone = "ok" | "watch" | "problem" | "info" | "unknown" | "off";
export const TONE_TEXT: Record<Tone, string> = {
  ok: "OK",
  watch: "Watch",
  problem: "Problem",
  info: "No threshold",
  unknown: "Unknown",
  off: "Off",
};
const TONE_RANK: Record<Tone, number> = { problem: 0, watch: 1, off: 2, unknown: 3, info: 4, ok: 5 };
/** Sort key: problems first, then watch, then everything else, OK last. */
export function toneRank(tone: Tone) {
  return TONE_RANK[tone] ?? 6;
}
/** The worst of several statuses (OK when there are none). */
export function worstTone(tones: Tone[]): Tone {
  return tones.reduce<Tone>((worst, t) => (toneRank(t) < toneRank(worst) ? t : worst), "ok");
}

export function StatusDot({ tone, label }: { tone: Tone; label?: string }) {
  return (
    <span className={`status-indicator is-${tone}`}><span className={`status-dot is-${tone}`} aria-hidden="true" />{label || TONE_TEXT[tone]}</span>
  );
}

/** A dot and a short word (OK, Watch, Problem, Off…). In a status column
 * (`quiet`), the normal states step back with muted ink so only the others
 * draw the eye, while always drawing both the dot and the word. */
export function StatusPill({ tone, label, title, quiet = false }: { tone: Tone; label?: string; title?: string; quiet?: boolean }) {
  const word = label || TONE_TEXT[tone];
  return (
    <span className={`status-pill is-${tone}${quiet && (tone === "ok" || tone === "info") && word === TONE_TEXT[tone] ? " is-quiet" : ""}`} title={title || (quiet ? word : undefined)}>
      <span className="status-dot" aria-hidden="true" />
      {word}
    </span>
  );
}

export type BadgeTone = "neutral" | "warn" | "danger" | "ok";
export function CountBadge({ count, tone = "neutral", label }: { count: number; tone?: BadgeTone; label?: string }) {
  const state = tone === "danger" ? "Problem" : tone === "warn" ? "Watch" : tone === "ok" ? "OK" : "";
  return (
    <span className={`count-badge is-${tone}`} role="img" aria-label={label || `${count.toLocaleString()} ${state}`.trim()} title={label}>
      {count.toLocaleString()}{state && ` ${state}`}
    </span>
  );
}

/** The marker beside a navigation row (Server and Workload views, sidebar
 * places): one system everywhere. A dot and word carry state (OK draws
 * nothing), and a count is always a neutral pill beside it. The
 * words reach screen readers through `text` (or the row's own hidden text). */
export function NavMarker({ tone, count, countTone = "neutral", text, compact = false, announce = true }: {
  tone?: Tone;
  count?: number;
  countTone?: BadgeTone;
  text?: string;
  /** False when the caller already gives the row its own hidden text (Server's
   * list of views), so a screen reader hears the state once. */
  announce?: boolean;
  /** Narrow rows (sidebar places, lists of views): a dot plus a neutral count
   * when there is something to count, otherwise the dot alone with the word in
   * its tooltip and `text`. */
  compact?: boolean;
}) {
  const state = tone || countState(countTone);
  const word = state && state !== "ok" ? TONE_TEXT[state] : "";
  const terse = compact;
  const srText = text
    ? terse && word && !/other view/i.test(text) && !text.toLowerCase().includes(word.toLowerCase()) ? `${word}, ${text}` : text
    : terse && word ? word : "";
  return (
    <>
      <span className="nav-marker" aria-hidden="true" title={terse ? (srText || word || undefined) : undefined}>
        {state && <span className={`status-dot is-${state}`} />}
        {word && !terse && <span>{word}</span>}
        {count !== undefined && <CountBadge count={count} />}
      </span>
      {announce && srText && <span className="visually-hidden">, {srText}</span>}
    </>
  );
}
/** The state a count stands for in a navigation marker. */
export function countState(tone: BadgeTone): Tone | undefined {
  return tone === "danger" ? "problem" : tone === "warn" ? "watch" : undefined;
}

/** A small flag in a row (≤ 3 per row); the meaning is on hover and for screen readers. */
export function Pill({ children, tone = "neutral", title }: { children: ReactNode; tone?: BadgeTone | "info"; title?: string }) {
  return (
    <span className={`pill is-${tone}`} title={title}>
      {children}
      {title && <span className="visually-hidden">: {title}</span>}
    </span>
  );
}

// ---- Popovers: ⓘ help and notes --------------------------------------------

/** Only one popover is open at a time across the page. */
export const POPOVER_EVENT = "myflames-popover";

/** A button that opens a small, non-modal popover (≤ 320 px, closes with
 * Escape, a click outside, or another popover). */
export function Popover({
  label,
  trigger,
  className = "",
  panelClassName = "",
  buttonClassName = "info-button",
  wide,
  buttonTitle,
  disabled = false,
  busy = false,
  menu = false,
  width: panelWidth,
  initialFocus,
  children,
}: {
  /** Accessible name of the button and the popover. */
  label: string;
  /** Button content; an ⓘ icon by default. */
  trigger?: ReactNode;
  className?: string;
  /** Styles owned by the panel, independent of its trigger's DOM ancestors. */
  panelClassName?: string;
  buttonClassName?: string;
  /** Up to 400 px wide (notes lists). */
  wide?: boolean;
  /** Tooltip of a button whose content is an icon. */
  buttonTitle?: string;
  /** Disables the trigger and closes an open panel. */
  disabled?: boolean;
  /** A running action keeps the trigger focusable, but cannot open it again. */
  busy?: boolean;
  /** Action menus use arrow navigation; forms keep dialog navigation. */
  menu?: boolean;
  /** Panel width in px for a compact menu (default 320, or 400 when wide). */
  width?: number;
  /** A selector inside the panel for the item focused on open (default: the first item). */
  initialFocus?: string;
  children: ReactNode;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [style, setStyle] = useState<CSSProperties>({ visibility: "hidden" });
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  // Escape the view's stacking context without lifting scrolled content over
  // its sticky toolbar. Dialogs and nested popovers already own their layer.
  const anchorEl = button.current;
  const portal = open && !!anchorEl?.closest(".view-main") &&
    !anchorEl.closest("dialog, .popover, .editor-options-popover");
  useFocusScope(panel, {
    open, onClose: () => setOpen(false), returnFocus: () => button.current, menu,
    initialFocus: initialFocus ? () => panel.current?.querySelector<HTMLElement>(initialFocus) : undefined,
  });
  useEffect(() => {
    if (!open) return;
    window.dispatchEvent(new CustomEvent(POPOVER_EVENT, { detail: id }));
    const other = (e: Event) => {
      if ((e as CustomEvent).detail !== id) setOpen(false);
    };
    const outside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (!panel.current?.contains(target) && !button.current?.contains(target)) setOpen(false);
    };
    window.addEventListener(POPOVER_EVENT, other);
    document.addEventListener("mousedown", outside);
    return () => {
      window.removeEventListener(POPOVER_EVENT, other);
      document.removeEventListener("mousedown", outside);
    };
  }, [open, id]);
  useEffect(() => { if (disabled) setOpen(false); }, [disabled]);
  // Fixed position below (or above) the button, kept inside the viewport.
  useLayoutEffect(() => {
    if (!open) return;
    const anchor = button.current?.parentElement;
    const inherited = new Set<string>();
    // Root theme/text tokens continue inheriting from body. Copy only local
    // overrides that the portal would otherwise lose, and refresh them when
    // an ancestor's theme, font, density or visibility changes.
    const inheritAppearance = () => {
      const p = panel.current;
      if (!portal || !anchor || !p) return true;
      const source = getComputedStyle(anchor);
      if (!anchor.isConnected || !anchor.getClientRects().length ||
          anchor.closest('[hidden], [inert], [aria-hidden="true"]') ||
          source.visibility === "hidden" || button.current?.matches(":disabled")) {
        setOpen(false);
        return false;
      }
      const body = getComputedStyle(document.body);
      const next = new Set<string>();
      for (let i = 0; i < source.length; i++) {
        const property = source[i];
        if (!property.startsWith("--")) continue;
        const value = source.getPropertyValue(property);
        if (value === body.getPropertyValue(property)) continue;
        p.style.setProperty(property, value);
        next.add(property);
      }
      for (const property of inherited) if (!next.has(property)) p.style.removeProperty(property);
      inherited.clear();
      for (const property of next) inherited.add(property);
      p.style.fontFamily = source.fontFamily;
      p.style.direction = source.direction;
      // A report from another connection is dimmed as a group. Its menus
      // used to share that compositing too, including Readyset's own shade.
      let opacity = 1;
      const filters: string[] = [];
      for (let el: HTMLElement | null = anchor; el && el !== document.body; el = el.parentElement) {
        const context = el === anchor ? source : getComputedStyle(el);
        opacity *= Number(context.opacity);
        if (context.filter !== "none") filters.push(context.filter);
      }
      p.style.setProperty("--popover-context-opacity", String(opacity));
      p.style.filter = filters.join(" ") || "none";
      return true;
    };
    const place = () => {
      const b = button.current?.getBoundingClientRect();
      const p = panel.current;
      if (!b || !p) return;
      const width = Math.min(panelWidth || (wide ? 400 : 320), window.innerWidth - 16);
      const left = Math.max(8, Math.min(b.left - 12, window.innerWidth - width - 8));
      const height = p.offsetHeight;
      // The fixed window footer paints over the panel, so a panel opened above
      // it ends at its top edge (720 x 520 window: the last lines were hidden).
      const footer = document.querySelector(".window-statusbar")?.getBoundingClientRect().top;
      const floor = footer !== undefined && footer >= b.bottom ? Math.min(footer, window.innerHeight) : window.innerHeight;
      const below = b.bottom + 6;
      const top = below + height > floor - 8 && b.top - height - 6 > 8 ? b.top - height - 6 : below;
      const boundedTop = Math.max(8, Math.min(top, floor - Math.min(height, floor - 16) - 8));
      p.style.visibility = "visible";
      setStyle({ left, top: boundedTop, width, maxHeight: floor - boundedTop - 8 });
    };
    const update = () => { if (inheritAppearance()) place(); };
    update();
    const observer = portal ? new MutationObserver(update) : null;
    for (let el = anchor; observer && el; el = el.parentElement) {
      observer.observe(el, { attributes: true,
        attributeFilter: ["class", "style", "data-theme", "dir", "hidden", "inert", "aria-hidden", "disabled"] });
    }
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open, wide, panelWidth, portal]);
  return (
    <span className={`popover-anchor ${className}`}>
      <button
        ref={button}
        type="button"
        className={buttonClassName}
        aria-label={label}
        aria-haspopup={menu ? "menu" : "dialog"}
        disabled={disabled}
        aria-busy={busy || undefined}
        aria-disabled={busy || undefined}
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        title={trigger ? buttonTitle : label}
        onClick={() => {
          if (busy) return;
          setStyle({ visibility: "hidden" });
          setOpen((o) => !o);
        }}
      >
        {trigger || <Icon name="info" size={15} />}
      </button>
      {open && (() => {
        const panelNode = (
          <div ref={panel} id={id} className={`popover${wide ? " is-wide" : ""}${panelClassName ? ` ${panelClassName}` : ""}`} tabIndex={-1} role={menu ? "menu" : "dialog"} aria-label={label} style={style}>
            {children}
          </div>
        );
        return portal ? createPortal(panelNode, document.body) : panelNode;
      })()}
    </span>
  );
}

/** One format in an Export menu. */
export type ExportFormat = { key: string; label: string; onSelect: () => void; disabled?: boolean; busy?: boolean; busyLabel?: string };
/** A choice that applies to every format of an Export menu ("Hide literal
 * values"): a menu checkbox item, reached with the arrow keys like the
 * formats and toggled with Space or Return; the menu stays open. */
export type ExportToggle = { key: string; label: string; checked: boolean; onChange: (checked: boolean) => void; busy?: boolean; title?: string };

/** The one Export control: export icon, "Export" and a chevron-down pull-down
 * menu of formats (a macOS pull-down button). With a single format it is a
 * plain button without the chevron. Every place that exports uses this. */
export function ExportMenu({ label, formats, disabled = false, className = "", title, busy = false, busyLabel, toggles = [] }: {
  /** Accessible name, e.g. "Export plan". */
  label: string;
  formats: ExportFormat[];
  /** Choices that apply to every format, shown above them as menu checkbox items. */
  toggles?: ExportToggle[];
  disabled?: boolean;
  className?: string;
  busy?: boolean;
  busyLabel?: string;
  /** Tooltip; defaults to the accessible name. */
  title?: string;
}) {
  const face = <>{busy ? <span className="spinner" aria-hidden="true" /> : <Icon name="export" size={14} />}
    {busyLabel ? <span className="action-button-label" data-reserve={busy ? "Export" : busyLabel}><span>{busy ? busyLabel : "Export"}</span></span> : <span>Export</span>}</>;
  if (formats.length === 1 && !toggles.length) {
    const only = formats[0];
    return <button type="button" className={`button export-button ${className}`} aria-label={label} title={title || label}
      disabled={!busy && (disabled || only.disabled)} aria-busy={busy || undefined} aria-disabled={busy || undefined} onClick={() => { if (!busy) only.onSelect(); }}>{face}</button>;
  }
  // Opening focuses the first format (the usual next step); the choices sit
  // above it, one arrow key away.
  return <Popover menu width={200} label={label} buttonTitle={title || label} disabled={!busy && disabled} busy={busy}
    className={`export-menu ${className}`} buttonClassName="button export-button"
    initialFocus='.export-menu-items [role="menuitem"]:not(:disabled)'
    trigger={<>{face}<Icon name="chevron-down" size={12} /></>}>
    {toggles.length > 0 && <div className="export-menu-options" role="group" aria-label="Export options">
      {toggles.map((toggle) => {
        // Busy (an export on its way): still focusable, but it does not change.
        const unavailable = busy || !!toggle.busy;
        return <button key={toggle.key} type="button" role="menuitemcheckbox" aria-checked={toggle.checked} data-option={toggle.key}
          aria-disabled={unavailable || undefined} title={toggle.title}
          onClick={() => { if (!unavailable) toggle.onChange(!toggle.checked); }}>
          <span className="export-menu-check" aria-hidden="true" />{toggle.label}
        </button>;
      })}
    </div>}
    <div className="export-menu-items">
      {formats.map((format) => format.busyLabel ? <ActionButton key={format.key} role="menuitem" data-format={format.key}
        busy={format.busy} busyLabel={format.busyLabel} disabled={!format.busy && format.disabled}
        onClick={format.onSelect}>{format.label}</ActionButton> : <button key={format.key} type="button" role="menuitem" data-format={format.key}
        disabled={busy || format.disabled} onClick={() => { closePopovers(); format.onSelect(); }}>{format.label}</button>)}
    </div>
  </Popover>;
}

/** Close every open popover (after an action inside one moved on). */
export function closePopovers() {
  window.dispatchEvent(new CustomEvent(POPOVER_EVENT, { detail: "" }));
}

/** ⓘ next to a title: what this is and how to read it. */
export function InfoPopover({ label, children }: { label: string; children: ReactNode }) {
  return <Popover label={label}>{children}</Popover>;
}

/** "ⓘ 3 notes": engine differences, caveats and privileges, on demand. */
export function NotesButton({ notes, label = "Notes about this read", title }: { notes: ReactNode[]; label?: string; title?: string }) {
  if (!notes.length) return null;
  return (
    <Popover
      label={label}
      buttonTitle={title}
      wide
      className="notes-anchor"
      buttonClassName="notes-button"
      trigger={
        <>
          <Icon name="info" size={14} />
          {notes.length} {notes.length === 1 ? "note" : "notes"}
        </>
      }
    >
      <h3 className="popover-title">{label}</h3>
      <ul className="popover-notes">
        {notes.map((n, i) => (
          <li key={i}>{n}</li>
        ))}
      </ul>
    </Popover>
  );
}

// ---- Segmented control -----------------------------------------------------

export type Segment<T extends string> = {
  value: T;
  label: ReactNode;
  count?: number | null;
  disabled?: boolean;
  title?: string;
};
/** Modes of the same content (Active / All, Unused / Redundant…). With
 * *tabs* (an id prefix) the same control switches tab panels: a tablist of
 * tabs `${tabs}-tab-${value}` controlling `${tabs}-panel-${value}`, one tab
 * stop, arrows, Home and End. */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
  className = "",
  tabs,
}: {
  label: string;
  value: T;
  options: Segment<T>[];
  onChange: (value: T) => void;
  className?: string;
  tabs?: string;
}) {
  const group = useRef<HTMLDivElement>(null);
  function onKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const enabled = options.map((o, i) => (o.disabled ? -1 : i)).filter((i) => i >= 0);
    const at = enabled.indexOf(index);
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    const next = step ? enabled[(at + step + enabled.length) % enabled.length]
      : tabs && event.key === "Home" ? enabled[0]
      : tabs && event.key === "End" ? enabled[enabled.length - 1]
      : undefined;
    if (next === undefined) return;
    event.preventDefault();
    onChange(options[next].value);
    group.current?.querySelectorAll<HTMLButtonElement>("button")[next]?.focus();
  }
  return (
    <div ref={group} className={`segmented ${className}`} role={tabs ? "tablist" : "group"} aria-label={label}>
      {options.map((o, i) => (
        <button
          key={o.value}
          type="button"
          {...(tabs
            ? { role: "tab", id: `${tabs}-tab-${o.value}`, "aria-selected": o.value === value,
                "aria-controls": `${tabs}-panel-${o.value}`, tabIndex: o.value === value ? 0 : -1 }
            : { "aria-pressed": o.value === value })}
          disabled={o.disabled}
          title={o.title}
          data-value={o.value}
          onClick={() => onChange(o.value)}
          onKeyDown={(e) => onKey(e, i)}
        >
          {o.label}
          {o.count !== undefined && o.count !== null && <span className="segment-count">{o.count.toLocaleString()}</span>}
        </button>
      ))}
    </div>
  );
}

// ---- Controls: one height, one look -----------------------------------------

/** A native select with the shared look (custom chevron; keyboard, screen
 * readers and the platform menu unchanged). */
export function Select<V extends string | number>({
  value,
  options,
  onChange,
  label,
  disabled,
  id,
  className = "",
  describedBy,
}: {
  value: V;
  options: [V, string][];
  onChange: (value: string) => void;
  /** Accessible name when no visible label wraps the select. */
  label?: string;
  disabled?: boolean;
  id?: string;
  className?: string;
  describedBy?: string;
}) {
  return (
    <select
      id={id}
      className={`select ${className}`.trim()}
      aria-label={label}
      aria-describedby={describedBy}
      value={value}
      disabled={disabled}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map(([v, text]) => (
        <option key={String(v)} value={v}>
          {text}
        </option>
      ))}
    </select>
  );
}

/** A checkbox and its label: a drawn box over the native input. */
export function Checkbox({
  checked,
  onChange,
  children,
  disabled,
  busy,
  className = "",
  describedBy,
  title,
  id,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  children: ReactNode;
  disabled?: boolean;
  /** Unavailable for a moment (a save on its way): it keeps keyboard focus
   * (aria-disabled, not disabled) and ignores changes until it is done. */
  busy?: boolean;
  className?: string;
  describedBy?: string;
  title?: string;
  id?: string;
}) {
  return (
    <label className={`checkbox${busy ? " is-busy" : ""} ${className}`.trim()} title={title}>
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-disabled={busy || undefined}
        aria-describedby={describedBy}
        onChange={(e) => { if (!busy) onChange(e.target.checked); }}
      />
      <span>{children}</span>
    </label>
  );
}

/** A number field without spin buttons (arrow keys still step), with its
 * unit inside the field ("s", "rows"). *onChange* gets the typed text. */
export function NumberField({
  value,
  onChange,
  label,
  unit,
  min,
  max,
  step,
  disabled,
  id,
  className = "",
  describedBy,
}: {
  value: number | string;
  onChange: (value: string) => void;
  /** Accessible name when no visible label wraps the field. */
  label?: string;
  unit?: string;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  id?: string;
  className?: string;
  describedBy?: string;
}) {
  return (
    <span className={`number-field${disabled ? " is-disabled" : ""} ${className}`.trim()}>
      <input
        id={id}
        type="number"
        inputMode="numeric"
        aria-label={label}
        aria-describedby={describedBy}
        value={value}
        min={min}
        max={max}
        step={step}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
      />
      {unit && (
        <span className="number-unit" aria-hidden="true">
          {unit}
        </span>
      )}
    </span>
  );
}

/** A toolbar button: one control height, an optional icon before the text. */
export function ToolbarButton({
  icon,
  primary,
  className = "",
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { icon?: IconName; primary?: boolean }) {
  return (
    <button type="button" className={`button${primary ? " primary" : ""} ${className}`.trim()} {...rest}>
      {icon && <Icon name={icon} size={15} />}
      {children}
    </button>
  );
}

/** An icon-only button: its name is the label (also its tooltip). */
export function IconButton({
  icon,
  label,
  size = 16,
  className = "",
  title,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { icon: IconName; label: string; size?: number }) {
  return (
    <button type="button" className={`icon-button ${className}`.trim()} aria-label={label} title={title ?? label} {...rest}>
      <Icon name={icon} size={size} />
    </button>
  );
}

// ---- Actions: immediate, honest feedback ----------------------------------------
//
// Every action reacts in the same frame as the click and says what is going on
// and what happened (docs/DEVELOPER_REFERENCE.md, "Action feedback"):
//   idle -> pending (spinner and a present-tense label on the button, aria-busy,
//   a second click sends nothing, focus stays) -> done (what changed) or failed
//   (the error in plain words, with Try again for reads) or unknown (a write
//   that got no reply: it may have run and is never sent again).
// One polite live region per action announces the start and the outcome; the
// elapsed seconds are drawn but never announced.

/** A pending action shows how long it has waited from this point on. */
export const ACTION_ELAPSED_AFTER_MS = 1000;
/** Without a reply for this long, a read offers Stop and a sheet may be closed
 * while its request goes on. */
export const ACTION_SLOW_AFTER_MS = 10_000;

export type ActionPhase = "idle" | "pending" | "done" | "failed" | "unknown";
export type ActionState = {
  phase: ActionPhase;
  /** What is happening ("Testing the connection…") or what happened. */
  message: string;
  /** The server's machine-readable reason (ApiError.code), when it sent one. */
  code?: string;
  /** Date.now() when the request was sent (pending only). */
  startedAt: number | null;
  /** Date.now() when it ended (done, failed, unknown). */
  endedAt: number | null;
};
export const IDLE_ACTION: ActionState = { phase: "idle", message: "", startedAt: null, endedAt: null };

function isAbort(error: unknown) {
  return (error as { name?: string } | null)?.name === "AbortError";
}
/** The message of an error, never "[object Object]". */
export function errorText(error: unknown): string {
  const message = (error as { message?: unknown } | null)?.message;
  return typeof message === "string" && message ? message : String(error || "Something went wrong.");
}
/** A write that failed: the server refused it with an error (4xx, "failed":
 * its words say what was done), or its outcome is unknown (no reply, or the
 * request broke on the way: it may have run, and it is never sent again).
 * The message never repeats the word the caller shows ("Outcome unknown."). */
export function writeFailure(error: unknown, options: { audited?: boolean } = {}): { phase: "failed" | "unknown"; message: string } {
  const status = (error as { status?: unknown } | null)?.status;
  if (typeof status === "number" && status >= 400 && status < 500) return { phase: "failed", message: errorText(error) };
  const why = errorText(error);
  return {
    phase: "unknown",
    message: (typeof status === "number" ? `The request failed (${why}).` : `No reply arrived (${why}).`) +
      " It may have run, so it is not sent again." + (options.audited ? " Its record is in the Audit log." : ""),
  };
}

/** The time *active* last became true (Date.now()), or null while it is false. */
export function useSince(active: boolean): number | null {
  const since = useRef<number | null>(null);
  if (active && since.current === null) since.current = Date.now();
  if (!active) since.current = null;
  return since.current;
}
/** Whole seconds since *since*, ticking once a second; 0 without a start. */
export function useElapsed(since: number | null | undefined): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (since == null) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [since]);
  return since == null ? 0 : Math.max(0, Math.floor((now - since) / 1000));
}

/** A message from a caller's formatter, or *fallback* when it throws (the
 * error is logged): an action always ends with words, never stuck pending. */
function format(make: () => string, fallback: string): string {
  try {
    return make();
  } catch (error) {
    console.error("Action message failed:", error);
    return fallback;
  }
}

export type ActionResult<R> =
  | { ok: true; value: R }
  | { ok: false; reason: "busy" | "cancelled" | "failed" | "unknown"; error?: unknown };
export type ActionText<R> = {
  /** Present tense, shown and announced at once: "Testing the connection…". */
  pending: string;
  /** What happened; "" (or nothing) leaves no line behind. */
  done?: string | ((value: R) => string);
  /** A write: an error without the server's answer means outcome unknown. */
  write?: boolean;
  /** A write recorded in the Audit log (named in the unknown message). */
  audited?: boolean;
  failed?: (error: unknown) => string;
};

/**
 * One action's lifecycle. `run(work, text)` does nothing while the same action
 * runs (single flight), shows *pending* at once, then the outcome. A request
 * ended by `cancel()`, a new *scope* (the connection or the form it belongs
 * to) or unmounting ends quietly: its answer is never applied (the result is
 * `{ ok: false, reason: "cancelled" }`). Writes should not pass a scope: their
 * outcome is always reported.
 */
export function useAction(scope = "") {
  const [state, setState] = useState<ActionState>(IDLE_ACTION);
  const ticket = useRef<{ id: number; controller: AbortController } | null>(null);
  const seq = useRef(0);
  const cancel = useCallback(() => {
    const t = ticket.current;
    ticket.current = null;
    t?.controller.abort();
    setState(IDLE_ACTION);
  }, []);
  useEffect(() => () => {
    ticket.current?.controller.abort();
    ticket.current = null;
  }, []);
  const lastScope = useRef(scope);
  useEffect(() => {
    if (lastScope.current === scope) return;
    lastScope.current = scope;
    cancel();
  }, [scope, cancel]);
  const run = useCallback(async <R,>(work: (signal: AbortSignal) => Promise<R>, text: ActionText<R>): Promise<ActionResult<R>> => {
    if (ticket.current) return { ok: false, reason: "busy" };
    const t = { id: ++seq.current, controller: new AbortController() };
    ticket.current = t;
    setState({ phase: "pending", message: text.pending, startedAt: Date.now(), endedAt: null });
    let value: R;
    try {
      value = await work(t.controller.signal);
    } catch (error) {
      if (ticket.current !== t) return { ok: false, reason: "cancelled", error };
      ticket.current = null;
      if (isAbort(error) && !text.write) {
        setState(IDLE_ACTION);
        return { ok: false, reason: "cancelled", error };
      }
      const written = text.write ? writeFailure(error, { audited: text.audited }) : null;
      const failure = written
        ? { phase: written.phase, message: written.phase === "unknown" ? `Outcome unknown. ${written.message}` : written.message }
        : { phase: "failed" as const, message: format(() => (text.failed ? text.failed(error) : errorText(error)), errorText(error)) };
      setState({ ...failure, startedAt: null, endedAt: Date.now() });
      return { ok: false, reason: failure.phase, error };
    }
    if (ticket.current !== t) return { ok: false, reason: "cancelled" };
    // The work is done whatever its summary says: a summary that throws
    // leaves a plain "Done.", never a spinner that never ends.
    const message = format(() => (typeof text.done === "function" ? text.done(value) : text.done || ""), "Done.");
    ticket.current = null;
    setState({ phase: message ? "done" : "idle", message, startedAt: null, endedAt: Date.now() });
    return { ok: true, value };
  }, []);
  /** Show an outcome decided elsewhere (a reply whose status says it failed). */
  const show = useCallback((phase: Exclude<ActionPhase, "pending">, message: string) => {
    if (ticket.current) return;
    setState(phase === "idle" ? IDLE_ACTION : { phase, message, startedAt: null, endedAt: Date.now() });
  }, []);
  const reset = useCallback(() => { if (!ticket.current) setState(IDLE_ACTION); }, []);
  return { ...state, pending: state.phase === "pending", run, cancel, show, reset };
}
export type Action = ReturnType<typeof useAction>;

/**
 * A button that runs an action. While *busy* it shows a spinner and
 * *busyLabel* (present tense: "Testing…"), sets aria-busy, ignores clicks
 * (so a double click sends one request) and stays focusable (aria-disabled),
 * so focus never falls to the page. Its width never changes: the other label
 * is reserved, invisible, in the same cell.
 */
export function ActionButton({
  busy = false,
  busyLabel,
  icon,
  primary,
  danger,
  small,
  className = "",
  children,
  onClick,
  labelClassName = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  busy?: boolean; busyLabel?: string; icon?: IconName; primary?: boolean; danger?: boolean; small?: boolean;
  /** Extra class on the label (Refresh hides its label below 650 px). */
  labelClassName?: string;
}) {
  const idle = typeof children === "string" ? children : undefined;
  const reserve = busy ? idle : busyLabel;
  const kind = primary ? " primary" : danger ? " danger" : "";
  return (
    <button
      type="button"
      {...rest}
      className={`button action-button${kind}${small ? " small" : ""}${busy ? " is-pending" : ""}${icon ? " has-icon" : ""} ${className}`.trim()}
      aria-busy={busy || undefined}
      aria-disabled={busy || rest["aria-disabled"] || undefined}
      onClick={(e) => {
        if (busy) {
          e.preventDefault();
          return;
        }
        if (rest["aria-disabled"] === true || rest["aria-disabled"] === "true") {
          if (onClick && (onClick as { whyDisabled?: boolean }).whyDisabled) {
            onClick(e);
            return;
          }
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
    >
      {icon && (
        <span className="action-button-icon" aria-hidden="true">
          {busy ? <span className="spinner" /> : <Icon name={icon} size={15} />}
        </span>
      )}
      <span className={`action-button-label${busy ? " is-busy" : ""} ${labelClassName}`.trim()} data-reserve={reserve || undefined}>
        <span>
          {!icon && busy && <span className="spinner" aria-hidden="true" />}
          {busy && busyLabel ? busyLabel : children}
        </span>
      </span>
    </button>
  );
}

/**
 * The line beside or under an action: a spinner, what is happening and the
 * seconds waited (after 1 s, never announced); then what happened, or the
 * error with Try again. Always mounted, so its polite live region announces
 * the start and the outcome. Idle, it takes no room.
 */
export function ActionStatus({
  state,
  onRetry,
  retryLabel = "Try again",
  onStop,
  stopLabel = "Stop",
  onDismiss,
  slowAfter = ACTION_SLOW_AFTER_MS,
  slowText = "Still waiting for the server.",
  className = "",
  keepLine = false,
  children,
}: {
  state: Pick<ActionState, "phase" | "message" | "startedAt">;
  /** Keep its line while idle (an empty, invisible line), so the start of an
   * action never moves the control that started it (a load button in an
   * empty state, centered in its box). */
  keepLine?: boolean;
  onRetry?: () => void;
  retryLabel?: string;
  /** Stop waiting (offered once the action is slow). */
  onStop?: () => void;
  stopLabel?: string;
  onDismiss?: () => void;
  slowAfter?: number;
  slowText?: string;
  className?: string;
  /** Extra content after the message (a link to the result). */
  children?: ReactNode;
}) {
  const pending = state.phase === "pending";
  const since = useSince(pending);
  const elapsed = useElapsed(pending ? state.startedAt ?? since : null);
  const slow = pending && elapsed * 1000 >= slowAfter;
  const bad = state.phase === "failed" || state.phase === "unknown";
  const root = useRef<HTMLDivElement>(null);
  /** Run *fn*, then keep keyboard focus: the clicked Stop, Try again or
   * Dismiss goes away, so focus moves to the action beside this line (or to
   * the line itself), never to the page. */
  const keepFocus = (fn: () => void) => () => {
    fn();
    window.requestAnimationFrame(() => restoreFocus(root.current, ".action-button:not(:disabled)"));
  };
  return (
    <div ref={root} tabIndex={-1} className={`action-status${keepLine ? " keeps-line" : ""} ${className}`.trim()} data-phase={state.phase}>
      <span className="action-status-text" role="status" aria-live="polite" aria-atomic="true">
        {pending && <span className="spinner" aria-hidden="true" />}
        {state.phase === "done" && <span className="action-status-icon"><Icon name="check" size={12} /></span>}
        {bad && <span className="action-status-icon"><Icon name="warning" size={12} /></span>}
        {state.phase !== "idle" && <span className="action-status-message">{state.message}</span>}
        {slow && <span className="action-status-slow"> {slowText}</span>}
      </span>
      {pending && elapsed * 1000 >= ACTION_ELAPSED_AFTER_MS && (
        <span className="action-elapsed" aria-hidden="true">{elapsed} s so far</span>
      )}
      {state.phase !== "idle" && children}
      {slow && onStop && <button type="button" className="text-button" onClick={keepFocus(onStop)}>{stopLabel}</button>}
      {bad && onRetry && <button type="button" className="text-button" onClick={keepFocus(onRetry)}>{retryLabel}</button>}
      {!pending && state.phase !== "idle" && onDismiss && (
        <button type="button" className="text-button" onClick={keepFocus(onDismiss)}>Dismiss</button>
      )}
    </div>
  );
}

/** After a control inside *line* went away (Stop, Try again, Dismiss): when
 * focus fell to the page, put it on the nearest control matching *near*
 * around the line, else on the line (tabIndex -1). */
function restoreFocus(line: HTMLElement | null, near: string) {
  if (!line || !line.isConnected) return;
  const active = document.activeElement;
  if (active && active !== document.body && active.isConnected) return;
  let scope: HTMLElement | null = line.parentElement;
  for (let depth = 0; scope && depth < 3; depth++, scope = scope.parentElement) {
    const target = scope.querySelector<HTMLElement>(near);
    if (target && target.getClientRects().length) {
      target.focus({ preventScroll: true });
      return;
    }
  }
  line.focus({ preventScroll: true });
}

// ---- Compound controls ----------------------------------------------------

/** Two adjacent buttons: the primary action and independently named options.
 * disabled disables both; the arrow exposes aria-expanded while open. Children
 * are ordinary form controls/actions inside Popover, dismissed by Escape or
 * outside click. Use closePopovers() after an option that completes an action. */
export function SplitButton({ label, icon, primary, disabled, onClick, popoverLabel, children }: {
  label: string; icon?: IconName; primary?: boolean; disabled?: boolean;
  onClick: () => void; popoverLabel: string; children: ReactNode;
}) {
  return <div className={`split-button${primary ? " is-primary" : ""}${disabled ? " is-disabled" : ""}`} role="group" aria-label={label}>
    <ToolbarButton icon={icon} primary={primary} disabled={disabled} onClick={onClick}>{label}</ToolbarButton>
    <Popover label={popoverLabel} buttonTitle={popoverLabel} disabled={disabled}
      buttonClassName={`button split-button-options${primary ? " primary" : ""}`}
      trigger={<span className="down-chevron"><Icon name="disclosure" size={12} /></span>}>
      {children}
    </Popover>
  </div>;
}

/** Aligned form rows. Rows stack below 650 px; className is additive. */
export function FormGrid({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`form-grid ${className}`.trim()}>{children}</div>;
}
/** One labelled control/group. htmlFor targets the control; hint and error
 * are linked to direct input/select/textarea children automatically. For a
 * composite control pass its describedBy prop using `${htmlFor}-hint` or
 * `${htmlFor}-error`. An error replaces the hint and is announced. */
export function FormRow({ label, htmlFor, hint, error, children }: {
  label: ReactNode; htmlFor?: string; hint?: ReactNode; error?: ReactNode; children: ReactNode;
}) {
  const generated = useId();
  const id = htmlFor || generated;
  const describedBy = error ? `${id}-error` : hint ? `${id}-hint` : undefined;
  const content = Children.map(children, (child) => {
    if (!isValidElement<{ "aria-describedby"?: string; "aria-invalid"?: boolean }>(child) ||
        !["input", "select", "textarea"].includes(child.type as string)) return child;
    return cloneElement(child, {
      "aria-describedby": [child.props["aria-describedby"], describedBy].filter(Boolean).join(" ") || undefined,
      "aria-invalid": error ? true : child.props["aria-invalid"],
    });
  });
  return <div className={`form-row${error ? " has-error" : ""}`}>
    <label htmlFor={htmlFor}>{label}</label>
    <div className="form-row-control">{content}
      {(error || hint) && <p id={describedBy} className={error ? "form-error" : "hint"} role={error ? "alert" : undefined}>{error || hint}</p>}
    </div>
  </div>;
}

/** Stays at the bottom of the owning pane. Zero/nonfinite counts render
 * nothing; review/discard callbacks never apply changes themselves. */
export function PendingBar({ count, summary, onReview, onDiscard }: {
  count: number; summary?: string; onReview: () => void; onDiscard: () => void;
}) {
  if (!Number.isFinite(count) || count <= 0) return null;
  const pending = Math.floor(count);
  if (!pending) return null;
  return <div className="pending-bar" role="region" aria-label="Pending changes">
    <span role="status">{pending} {pending === 1 ? "change" : "changes"} pending{summary ? ` · ${summary}` : ""}</span>
    <ToolbarButton primary onClick={onReview}>Review changes</ToolbarButton>
    <ToolbarButton onClick={onDiscard}>Discard</ToolbarButton>
  </div>;
}

/** A persisted first-pane size in CSS pixels. horizontal = side by side;
 * vertical = top/bottom. The container must receive a bounded width/height.
 * min/max are clamped to available space on resize, leaving 48 px for pane 2.
 * Arrows resize 8 px (Shift: 32), Home/End use the limits, Enter collapses or
 * restores pane 1 when collapsible. Drag cancellation restores its start size.
 * Storage errors are harmless; only size/collapse state is stored, no content.
 * Both panes stay mounted; a collapsed first pane is hidden and unfocusable. */
export function SplitPane({ direction, initialSize, minSize, maxSize, storageKey, first, second, collapsible = false }: {
  direction: "horizontal" | "vertical"; initialSize: number; minSize: number; maxSize: number;
  storageKey: string; first: ReactNode; second: ReactNode; collapsible?: boolean;
}) {
  const root = useRef<HTMLDivElement>(null);
  const firstId = useId();
  const floor = Number.isFinite(minSize) ? Math.max(0, minSize) : 0;
  const ceiling = Number.isFinite(maxSize) ? Math.max(floor, maxSize) : Math.max(floor, 1200);
  const fallback = clamp(Number.isFinite(initialSize) ? initialSize : floor, floor, ceiling);
  const key = `myflames.split.${storageKey}`;
  const read = () => {
    try {
      const saved = JSON.parse(localStorage.getItem(key) || "null");
      if (saved && typeof saved.size === "number" && Number.isFinite(saved.size))
        return { size: clamp(saved.size, floor, ceiling), collapsed: collapsible && saved.collapsed === true };
    } catch { /* Disabled storage or an older/corrupt preference. */ }
    return { size: fallback, collapsed: false };
  };
  const [state, setState] = useState(read);
  const [extent, setExtent] = useState<number | null>(null);
  const [dragging, setDragging] = useState(false);
  const drag = useRef<{ pointer: number; start: number; size: number; before: typeof state } | null>(null);
  const stateRef = useRef(state);
  stateRef.current = state;
  useEffect(() => { setState(read()); }, [key, floor, ceiling, collapsible]);
  useLayoutEffect(() => {
    const el = root.current;
    if (!el) return;
    const measure = () => {
      const size = direction === "horizontal" ? el.clientWidth : el.clientHeight;
      // Hidden places have no dimensions; retain the last usable bound.
      if (size > 0) setExtent(size);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [direction]);
  const upper = Math.min(ceiling, extent === null ? ceiling : Math.max(0, extent - 56));
  const lower = Math.min(floor, upper);
  const size = state.collapsed ? 0 : clamp(state.size, lower, upper);
  const save = (next: typeof state) => {
    stateRef.current = next;
    setState(next);
    try { localStorage.setItem(key, JSON.stringify(next)); } catch { /* Best effort. */ }
  };
  const toggle = () => save({ size: state.size, collapsed: !state.collapsed });
  const finish = (e: ReactPointerEvent<HTMLDivElement>, cancelled: boolean) => {
    const d = drag.current;
    if (!d || d.pointer !== e.pointerId) return;
    drag.current = null;
    setDragging(false);
    if (cancelled) setState(d.before);
    else save(stateRef.current);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
  };
  return <div ref={root} className={`split-pane is-${direction}${dragging ? " is-dragging" : ""}${state.collapsed ? " is-collapsed" : ""}`}
    style={{ "--split-size": `${size}px` } as CSSProperties}>
    <div id={firstId} className="split-pane-first" hidden={state.collapsed}>{first}</div>
    <div className="split-pane-divider">
      <div className="split-pane-handle" role="separator" tabIndex={0} aria-label="Resize panes"
        aria-orientation={direction === "horizontal" ? "vertical" : "horizontal"}
        aria-controls={firstId} aria-valuemin={state.collapsed ? 0 : lower} aria-valuemax={upper}
        aria-valuenow={Math.round(size)} aria-valuetext={state.collapsed ? "Collapsed" : `${Math.round(size)} pixels`}
        onDoubleClick={collapsible ? toggle : undefined}
        onKeyDown={(e) => {
          if (e.key === "Enter" && collapsible) { e.preventDefault(); toggle(); return; }
          const decrease = direction === "horizontal" ? "ArrowLeft" : "ArrowUp";
          const increase = direction === "horizontal" ? "ArrowRight" : "ArrowDown";
          if (![decrease, increase, "Home", "End"].includes(e.key)) return;
          e.preventDefault();
          const step = e.shiftKey ? 32 : 8;
          const next = e.key === "Home" ? lower : e.key === "End" ? upper : size + (e.key === decrease ? -step : step);
          save({ size: clamp(next, lower, upper), collapsed: false });
        }}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          e.preventDefault();
          e.currentTarget.focus();
          drag.current = { pointer: e.pointerId, start: direction === "horizontal" ? e.clientX : e.clientY, size, before: state };
          e.currentTarget.setPointerCapture(e.pointerId);
          setDragging(true);
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (!d || d.pointer !== e.pointerId) return;
          const next = { size: clamp(d.size + (direction === "horizontal" ? e.clientX : e.clientY) - d.start, lower, upper), collapsed: false };
          stateRef.current = next;
          setState(next);
        }}
        onPointerUp={(e) => finish(e, false)} onPointerCancel={(e) => finish(e, true)}
        onLostPointerCapture={(e) => finish(e, true)} />
      {collapsible && <IconButton className="split-pane-toggle" icon="split-pane" size={12}
        label={state.collapsed ? "Expand first pane" : "Collapse first pane"} aria-expanded={!state.collapsed}
        aria-controls={firstId} onClick={toggle} />}
    </div>
    <div className="split-pane-second">{second}</div>
  </div>;
}

// ---- Window status --------------------------------------------------------

/** Places publish already-known telemetry, never start a read for chrome.
 * Scope must include connectionKey (and editor tab id when applicable). This
 * prevents a hidden place/old connection from labelling the active place.
 * No provided value means unknown, never an implied successful connection. */
export type WindowStatus = {
  engineVersion?: string;
  connectionState?: string;
  transaction?: string;
  refreshedAt?: number | null;
  refreshing?: boolean;
  sessionState?: string;
  lastRunAt?: number | null;
  durationMs?: number | null;
  rows?: number | null;
};
type WindowStatusPublish = (scope: string, value: WindowStatus | null) => void;
const WindowStatusPublishContext = createContext<WindowStatusPublish | null>(null);
const WindowStatusValuesContext = createContext<Record<string, WindowStatus>>({});
function sameWindowStatus(a: WindowStatus | undefined, b: WindowStatus | null): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return (
    a.engineVersion === b.engineVersion &&
    a.connectionState === b.connectionState &&
    a.transaction === b.transaction &&
    a.refreshedAt === b.refreshedAt &&
    a.refreshing === b.refreshing &&
    a.sessionState === b.sessionState &&
    a.lastRunAt === b.lastRunAt &&
    a.durationMs === b.durationMs &&
    a.rows === b.rows
  );
}
export function WindowStatusProvider({ children }: { children: ReactNode }) {
  const [values, setValues] = useState<Record<string, WindowStatus>>({});
  const publish = useCallback((scope: string, value: WindowStatus | null) => {
    setValues((old) => {
      if (sameWindowStatus(old[scope], value)) return old;
      const next = { ...old };
      if (value) next[scope] = value;
      else delete next[scope];
      return next;
    });
  }, []);
  return (
    <WindowStatusPublishContext.Provider value={publish}>
      <WindowStatusValuesContext.Provider value={values}>{children}</WindowStatusValuesContext.Provider>
    </WindowStatusPublishContext.Provider>
  );
}
/** Call in a place with a stable scope and the latest known values. Cleanup
 * drops its contribution on unmount/scope change. Only one owner per scope.
 * Shell scopes: `server:${connectionKey(connection)}` and
 * `query:${connectionKey(connection)}:${tabId}`. Plans use `plans:${planId}`;
 * compare uses `compare:${beforeId}:${afterId}`. Never publish an old report
 * under the current connection's scope. */
export function useWindowStatus(scope: string, value: WindowStatus) {
  const publish = useContext(WindowStatusPublishContext);
  const { engineVersion, connectionState, transaction, refreshedAt, refreshing, sessionState, lastRunAt, durationMs, rows } = value;
  useEffect(() => {
    publish?.(scope, { engineVersion, connectionState, transaction, refreshedAt, refreshing, sessionState, lastRunAt, durationMs, rows });
  }, [publish, scope, engineVersion, connectionState, transaction, refreshedAt, refreshing, sessionState, lastRunAt, durationMs, rows]);
  useEffect(() => () => publish?.(scope, null), [publish, scope]);
}
type StatusLayout = { dropped: string[]; shrink: string[]; shrinkLead: boolean };
const EMPTY_STATUS_LAYOUT: StatusLayout = { dropped: [], shrink: [], shrinkLead: false };
const STATUS_TIER_2 = ["refreshing", "rows", "duration", "session", "transaction"];
const STATUS_TIER_3 = ["refreshed", "last-run"];
function fitStatusFacts(
  totalAvail: number,
  gap: number,
  items: { status: string; width: number }[],
  moreReserve = 0,
): StatusLayout {
  const widthOf = (list: { width: number }[]) =>
    list.reduce((sum, item) => sum + item.width, 0) + gap * Math.max(0, list.length - 1);
  if (totalAvail <= 0 || widthOf(items) <= totalAvail) return EMPTY_STATUS_LAYOUT;
  const dropped = new Set<string>();
  const visible = () => items.filter((item) => !dropped.has(item.status));
  const availFor = () => (dropped.size > 0 ? Math.max(0, totalAvail - moreReserve) : totalAvail);
  // Tier 3 (last run and refreshed) drops first while keeping its DOM node,
  // tooltip and assistive text reachable. Dropping any fact adds the "+N"
  // button, so once dropped is non-empty we measure against the space left
  // beside that button.
  for (const key of STATUS_TIER_3) {
    if (widthOf(visible()) <= availFor()) break;
    if (items.some((item) => item.status === key)) dropped.add(key);
  }
  if (widthOf(visible()) <= availFor()) {
    return { dropped: [...dropped], shrink: [], shrinkLead: false };
  }
  // Tier 1 (safety lead, engine, connection) stays whole whenever the bar can hold it;
  // Tier 2 (transaction, session, rows, duration, refreshing) shrinks next.
  const tier1 = items.filter((item) => !STATUS_TIER_2.includes(item.status) && !STATUS_TIER_3.includes(item.status));
  const tier1Width = widthOf(tier1);
  const tier2Count = visible().filter((item) => STATUS_TIER_2.includes(item.status)).length;
  const availBeforeTier2 = availFor();
  if (tier1Width <= availBeforeTier2 && (tier2Count === 0 || availBeforeTier2 - tier1Width - gap >= 24)) {
    return { dropped: [...dropped], shrink: [], shrinkLead: false };
  }
  for (const key of STATUS_TIER_2) {
    if (items.some((item) => item.status === key)) dropped.add(key);
  }
  const availAfter = availFor();
  if (tier1Width <= availAfter) {
    return { dropped: [...dropped], shrink: [], shrinkLead: false };
  }
  const shrink: string[] = [];
  if (items.some((item) => item.status === "connection")) shrink.push("connection");
  const withoutConnection = tier1.filter((item) => item.status !== "connection");
  if (widthOf(withoutConnection) > availAfter && items.some((item) => item.status === "engine")) {
    shrink.push("engine");
  }
  const leadOnly = withoutConnection.filter((item) => item.status !== "engine");
  return { dropped: [...dropped], shrink, shrinkLead: widthOf(leadOnly) > availAfter };
}

/** The window footer. *lead* comes first, left-aligned: the shell puts the
 * write safety of the connection in use there (Connections.tsx SafetyStatus)
 * on the places that send to it. */
export function WindowStatusBar({ scope, fallback = {}, lead }: { scope: string; fallback?: WindowStatus; lead?: ReactNode }) {
  const values = useContext(WindowStatusValuesContext);
  const value = { ...fallback, ...values[scope] };
  const stamp = (at: number | null | undefined) => {
    if (typeof at !== "number" || !Number.isFinite(at)) return null;
    const date = new Date(at);
    return Number.isNaN(date.getTime()) ? null :
      <time dateTime={date.toISOString()} title={date.toLocaleString()}>{date.toLocaleTimeString()}</time>;
  };
  const refreshed = stamp(value.refreshedAt);
  const ran = stamp(value.lastRunAt);
  const knownNumber = (n: number | null | undefined): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0;
  const hasFacts = !!(lead || value.engineVersion || value.connectionState || value.sessionState || value.transaction
    || ran || knownNumber(value.durationMs) || knownNumber(value.rows) || value.refreshing || refreshed);
  const barRef = useRef<HTMLElement>(null);
  const factsRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLSpanElement>(null);
  const [layout, setLayout] = useState<StatusLayout>(EMPTY_STATUS_LAYOUT);
  const hasDropped = layout.dropped.length > 0;
  const measure = useCallback(() => {
    const bar = barRef.current;
    const el = factsRef.current;
    if (!bar || !el) return;
    const barStyle = getComputedStyle(bar);
    const totalAvail = bar.clientWidth
      - (parseFloat(barStyle.paddingLeft) || 0)
      - (parseFloat(barStyle.paddingRight) || 0);
    if (totalAvail <= 0) return;
    const barGap = parseFloat(barStyle.columnGap || barStyle.gap) || 0;
    const gap = parseFloat(getComputedStyle(el).columnGap || getComputedStyle(el).gap) || 0;
    const moreWidth = moreRef.current
      ? Math.ceil(moreRef.current.getBoundingClientRect().width)
      : Math.ceil((parseFloat(barStyle.fontSize) || 12) * 3.2);
    const moreReserve = moreWidth + barGap;
    el.dataset.measuring = "1";
    const items = Array.from(el.children).map((child) => ({
      status: (child as HTMLElement).dataset.status || "lead",
      width: child.getBoundingClientRect().width,
    }));
    delete el.dataset.measuring;
    const next = fitStatusFacts(totalAvail, gap, items, moreReserve);
    setLayout((prev) =>
      prev.shrinkLead === next.shrinkLead
      && prev.dropped.length === next.dropped.length
      && prev.shrink.length === next.shrink.length
      && prev.dropped.every((v, i) => v === next.dropped[i])
      && prev.shrink.every((v, i) => v === next.shrink[i])
        ? prev
        : next
    );
  }, []);
  useLayoutEffect(measure, [
    measure,
    hasFacts,
    hasDropped,
    lead,
    value.engineVersion,
    value.connectionState,
    value.sessionState,
    value.transaction,
    value.lastRunAt,
    value.durationMs,
    value.rows,
    value.refreshing,
    value.refreshedAt,
  ]);
  useEffect(() => {
    const bar = barRef.current;
    if (!bar || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(bar);
    return () => observer.disconnect();
  }, [measure]);
  const lastRunTitle = ran ? `Last run ${new Date(value.lastRunAt!).toLocaleString()}` : undefined;
  const refreshedTitle = refreshed ? `Refreshed ${new Date(value.refreshedAt!).toLocaleString()}` : undefined;
  const durationTitle = knownNumber(value.durationMs) ? `${value.durationMs.toLocaleString()} ms` : undefined;
  const rowsTitle = knownNumber(value.rows) ? `${value.rows.toLocaleString()} ${value.rows === 1 ? "row" : "rows"}` : undefined;
  const titles: Record<string, string | undefined> = {
    engine: value.engineVersion,
    connection: value.connectionState,
    session: value.sessionState,
    transaction: value.transaction,
    "last-run": lastRunTitle,
    duration: durationTitle,
    rows: rowsTitle,
    refreshing: value.refreshing ? "Refreshing…" : undefined,
    refreshed: refreshedTitle,
  };
  const droppedFacts = layout.dropped
    .map((key) => ({ key, text: titles[key] }))
    .filter((item): item is { key: string; text: string } => Boolean(item.text));
  const droppedTitle = droppedFacts.map((item) => item.text).join(" · ");
  const moreLabel = `${droppedFacts.length} more status ${droppedFacts.length === 1 ? "fact" : "facts"}`;
  const factClass = (key: string, base?: string) =>
    [base, layout.dropped.includes(key) && "is-dropped", layout.shrink.includes(key) && "is-shrinkable"].filter(Boolean).join(" ") || undefined;
  return <footer ref={barRef} className="window-statusbar" aria-label="Workspace status" tabIndex={hasFacts ? 0 : undefined} title={droppedTitle || undefined}>
    <div ref={factsRef} className="window-statusbar-facts" data-shrink-lead={layout.shrinkLead ? "1" : undefined}>
      {lead}
      {value.engineVersion && <span className={factClass("engine")} data-status="engine" title={value.engineVersion}>{value.engineVersion}</span>}
      {value.connectionState && <span className={factClass("connection")} data-status="connection" title={value.connectionState}>{value.connectionState}</span>}
      {value.sessionState && <span className={factClass("session")} data-status="session" title={value.sessionState}>{value.sessionState}</span>}
      {value.transaction && <span className={factClass("transaction")} data-status="transaction" title={value.transaction}>{value.transaction}</span>}
      {ran && <span className={factClass("last-run")} data-status="last-run" title={lastRunTitle}>Last run {ran}</span>}
      {durationTitle && <span className={factClass("duration")} data-status="duration" title={durationTitle}>{durationTitle}</span>}
      {rowsTitle && <span className={factClass("rows")} data-status="rows" title={rowsTitle}>{rowsTitle}</span>}
      {/* Drawn, not announced: the view's own status line announces its read. */}
      {value.refreshing && <span className={factClass("refreshing")} data-status="refreshing" title="Refreshing…">Refreshing…</span>}
      {refreshed && <span className={factClass("refreshed", "window-statusbar-refresh")} data-status="refreshed" title={refreshedTitle}>Refreshed {refreshed}</span>}
    </div>
    {droppedFacts.length > 0 && (
      <span ref={moreRef} className="window-statusbar-more-wrap">
        <Popover
          label={moreLabel}
          trigger={`+${droppedFacts.length}`}
          className="window-statusbar-more-anchor"
          buttonClassName="window-statusbar-more"
          panelClassName="window-statusbar-more-panel"
          buttonTitle={moreLabel}
          width={280}
        >
          <div className="popover-title">More status</div>
          <ul className="window-statusbar-more-list">
            {droppedFacts.map((fact) => (
              <li key={fact.key} data-status-more={fact.key}>{fact.text}</li>
            ))}
          </ul>
        </Popover>
      </span>
    )}
  </footer>;
}

/** ViewLayout reports its existing loading state to Server, without new reads
 * or DOM observers. The owner binds the callback to the active connection. */
export const ViewActivityContext = createContext<((view: string, loading: boolean) => void) | null>(null);

/** The name of the place whose list of views a narrow layout's back button
 * returns to ("Server", "Workload"). */
export const ViewBackLabelContext = createContext("Server");

/** The floating list of views (Server and Workload with the list floated):
 * the view's title becomes a pop-up button that opens the list under it.
 * Provided by Server per view, only while the list floats; ViewLayout
 * consumes it for its own title and clears it for anything nested. */
export type ViewSwitcherShared = {
  /** The list's name ("Server views"): the popover's accessible name. */
  label: string;
  /** The list is open (one state for the place; only the active view draws it). */
  open: boolean;
  setOpen: (open: boolean) => void;
  /** This view is the one on screen (kept views stay mounted, hidden). */
  active: boolean;
  /** The popover's content: its header and the grouped list of views. */
  list: ReactNode;
  /** The worst status among the other views of the list, if any needs attention. */
  others?: { tone: "problem" | "watch"; count: number; text: string } | null;
  /** After a choice, the chosen view's title button takes focus once. */
  takeFocus: () => boolean;
};
export const ViewSwitcherContext = createContext<ViewSwitcherShared | null>(null);

/** The view title as a pop-up button ("Health ▾") and, under it, the list of
 * views in a popover. Enter, Space or Down opens it on the current view;
 * arrows, Home and End move; Enter or Space chooses; Escape or a click
 * outside closes it and returns focus to the title. */
function ViewSwitcher({ id, title, shared }: { id: string; title: string; shared: ViewSwitcherShared }) {
  const button = useRef<HTMLButtonElement>(null);
  const popover = useRef<HTMLDivElement>(null);
  const open = shared.open && shared.active;
  const latest = useRef(shared);
  latest.current = shared;
  const [maxHeight, setMaxHeight] = useState<number | undefined>(undefined);
  useLayoutEffect(() => {
    if (!open) return;
    // Within the window: from under the title to above the window footer.
    const measure = () => {
      const top = button.current?.getBoundingClientRect().bottom ?? 0;
      const footer = document.querySelector<HTMLElement>(".window-statusbar")?.getBoundingClientRect().height ?? 0;
      setMaxHeight(Math.max(160, Math.floor(window.innerHeight - top - footer - 16)));
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [open]);
  useFocusScope(popover, {
    open,
    onClose: () => latest.current.setOpen(false),
    returnFocus: () => button.current,
    initialFocus: () => popover.current?.querySelector<HTMLElement>('[aria-current="page"]'),
  });
  useEffect(() => {
    if (!open) return;
    // One popover at a time: opening another closes this list, and this list closes the others.
    window.dispatchEvent(new CustomEvent(POPOVER_EVENT, { detail: `${id}-views` }));
    const other = (event: Event) => {
      if ((event as CustomEvent).detail !== `${id}-views`) latest.current.setOpen(false);
    };
    const onDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (popover.current?.contains(target) || button.current?.contains(target)) return;
      latest.current.setOpen(false);
      // A click on empty space leaves focus nowhere: return it to the title.
      // A click on a control keeps focus there.
      requestAnimationFrame(() => {
        const focused = document.activeElement;
        if (!focused || focused === document.body || !focused.isConnected) button.current?.focus({ preventScroll: true });
      });
    };
    window.addEventListener(POPOVER_EVENT, other);
    document.addEventListener("mousedown", onDown);
    return () => {
      window.removeEventListener(POPOVER_EVENT, other);
      document.removeEventListener("mousedown", onDown);
    };
  }, [open, id]);
  useEffect(() => {
    if (!shared.active || !latest.current.takeFocus()) return;
    // Only when the choice left focus nowhere (the list closed with its view):
    // a view that loads late never takes focus from a surface opened since.
    const focused = document.activeElement;
    if (!focused || focused === document.body || !focused.isConnected) button.current?.focus({ preventScroll: true });
  }, [shared.active]);
  const others = shared.others;
  return (
    <>
      <h2 id={`${id}-title`} tabIndex={-1} className="view-switcher-heading">
        <button
          ref={button}
          type="button"
          id={`${id}-switcher`}
          className={`view-switcher${open ? " is-open" : ""}`}
          aria-haspopup="dialog"
          aria-expanded={open}
          aria-controls={open ? `${id}-views` : undefined}
          title={others ? `${title} (${others.text})` : `Switch ${shared.label.replace(/ views$/, "")} view`}
          onClick={() => shared.setOpen(!open)}
          onKeyDown={(event) => {
            if (event.key === "ArrowDown" && !open) {
              event.preventDefault();
              shared.setOpen(true);
            }
          }}
        >
          <span id={`${id}-title-name`} className="view-switcher-name">{title}</span>
          <span className="view-switcher-chevron">
            <span className="view-switcher-chevron-icon" aria-hidden="true"><Icon name="chevron-down" size={12} /></span>
            {others && (
              <span className={`view-switcher-marker is-${others.tone}`} title={others.text}>
                <NavMarker compact tone={others.tone} count={others.count} text={others.text} />
              </span>
            )}
          </span>
        </button>
      </h2>
      {open && (
        <div
          ref={popover}
          id={`${id}-views`}
          role="dialog"
          aria-label={shared.label}
          tabIndex={-1}
          className="view-switcher-popover"
          style={maxHeight ? ({ maxHeight: `${maxHeight}px` } as CSSProperties) : undefined}
        >
          {shared.list}
        </div>
      )}
    </>
  );
}

// ---- Rows: keyboard movement shared by tables, grouped lists and tiles -----

/** Arrow keys move focus between the [data-row-key] items of the nearest
 * [data-rows] container; the caller decides what selection follows. */
export function moveRowFocus(
  event: KeyboardEvent<HTMLElement>,
  items_selector = "[data-row-key]",
  scope_selector = "[data-rows]",
): HTMLElement | null {
  const keys = ["ArrowDown", "ArrowUp", "Home", "End"];
  const horizontal = (event.currentTarget as HTMLElement).dataset.rowAxis === "both";
  if (horizontal) keys.push("ArrowRight", "ArrowLeft");
  if (!keys.includes(event.key)) return null;
  const scope = (event.currentTarget as HTMLElement).closest(scope_selector);
  if (!scope) return null;
  const items = [...scope.querySelectorAll<HTMLElement>(items_selector)].filter((e) =>
    // Rows inside a closed disclosure are laid out but not visible.
    typeof e.checkVisibility === "function" ? e.checkVisibility() : e.offsetParent !== null,
  );
  const at = items.indexOf(event.currentTarget as HTMLElement);
  if (at < 0) return null;
  const next =
    event.key === "Home"
      ? 0
      : event.key === "End"
        ? items.length - 1
        : event.key === "ArrowDown" || event.key === "ArrowRight"
          ? Math.min(items.length - 1, at + 1)
          : Math.max(0, at - 1);
  event.preventDefault();
  const target = items[next];
  target.focus();
  target.scrollIntoView({ block: "nearest" });
  return target;
}

/** What a view gives its rows: the selected key and how to change it.
 * open = true also opens the inspector (click, Enter). */
export type Selection = { key: string; select: (key: string, open?: boolean) => void };

// ---- Data table ------------------------------------------------------------

export type Column<T> = {
  /** Stable id: stored widths and hidden columns refer to it, never to the label. */
  key: string;
  label: ReactNode;
  /** Plain name for the Columns menu and the resize handle, when the label is not a string. */
  name?: string;
  /** Header tooltip: what the column measures. */
  title?: string;
  num?: boolean;
  /** Sortable when given; numbers start largest first. */
  sort?: (row: T) => string | number | null;
  render: (row: T) => ReactNode;
  className?: string;
  /** The header reads only for screen readers (an actions column). */
  hiddenLabel?: boolean;
  /** Takes the width the other columns leave, truncating its text (one per table). */
  flex?: boolean;
  /** The row's name (by default the first text column): when the frame is
   * too narrow it keeps NAME_FLOOR px of text beside its flags, and the other
   * text columns give up room first. */
  primary?: boolean;
  /** Starting width in px; otherwise measured from the header and the rows. */
  width?: number;
  /** Never narrower than this (a status word that must stay whole). On the
   * flexible column it replaces the 260 px SQL-text minimum. */
  minWidth?: number;
};
export type SortState = { key: string; dir: "asc" | "desc" };

/** *rows*, kept as the array of the previous render while it holds the same
 * objects in the same order. A view that filters its report on every render
 * (a keystroke elsewhere, a selection) then passes a table the same rows, so
 * the table neither sorts again nor measures its columns again; rows of a new
 * report are new objects, so they still do. */
export function useStableRows<T>(rows: T[]): T[] {
  const last = useRef(rows);
  const previous = last.current;
  if (previous !== rows && (previous.length !== rows.length || rows.some((row, i) => row !== previous[i]))) last.current = rows;
  return last.current;
}

export function sortRows<T>(rows: T[], sort: SortState | null, value: ((row: T) => string | number | null) | undefined) {
  if (!sort || !value) return rows;
  const sign = sort.dir === "asc" ? 1 : -1;
  // Each row's value is read once, not twice per comparison (accessors may
  // build a string per call); the stable sort keeps the same order.
  const keyed = rows.map((row) => ({ row, key: value(row) }));
  keyed.sort((a, b) => {
    const x = a.key;
    const y = b.key;
    if (x === y) return 0;
    if (x === null || x === undefined) return 1;
    if (y === null || y === undefined) return -1;
    return (x < y ? -1 : 1) * sign;
  });
  return keyed.map((entry) => entry.row);
}

/** One table's column layout as the user left it: widths in px by column
 * key, and the keys of hidden columns. Stored with the workspace. */
export type ColumnPrefs = { widths?: Record<string, number>; hidden?: string[] };
/** Where tables keep their column layout (the Server place keeps it in the
 * workspace session); without one, a table remembers it while mounted. */
export type ColumnStore = {
  get: (table: string) => ColumnPrefs | undefined;
  set: (table: string, prefs: ColumnPrefs | null) => void;
};
export const ColumnStoreContext = createContext<ColumnStore | null>(null);
/** A ColumnStore over one record of layouts by table id (Server and the
 * shell keep it in the workspace session); clearing a table removes it. */
export function useColumnStore(
  columns: Record<string, ColumnPrefs>,
  setColumns: (update: (all: Record<string, ColumnPrefs>) => Record<string, ColumnPrefs>) => void,
): ColumnStore {
  return useMemo(
    () => ({
      get: (table) => columns[table],
      set: (table, prefs) =>
        setColumns((all) => {
          const next = { ...all };
          if (prefs) next[table] = prefs;
          else delete next[table];
          return next;
        }),
    }),
    [columns, setColumns],
  );
}
export const COLUMN_MIN = 48;
export const COLUMN_MAX = 1200;
/** The flexible column never gets narrower than this. */
const FLEX_MIN = 260;
/** Measured text columns start at most this wide (wider content truncates). */
const AUTO_MAX = 360;
/** A text column wider than this may give up room when the frame is narrow. */
const SHRINK_FLOOR = 140;
/** The name column keeps this much (plus its flags) when the frame is narrow,
 * for example when the inspector opens. */
const NAME_FLOOR = 220;
/** Width of a trailing row-action column. Columns itself has a separate
 * 36 px gutter outside the horizontal scroller (kit.css). */
const MENU_COLUMN = 36;
/** Cell padding (left + right) and room for the sort mark. */
const CELL_PAD = 26;
const SORT_MARK = 12;
/** Above this many rows only the rows in view (plus a margin) are drawn. */
export const WINDOW_ROWS = 300;
const OVERSCAN = 16;

function columnName<T>(c: Column<T>) {
  return c.name || (typeof c.label === "string" ? c.label : c.key);
}
const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

let clipMod: typeof import("./clipboard") | null = null;
export const loadClip = () => (clipMod ? Promise.resolve(clipMod) : import("./clipboard")).then((m) => {
  // A failed warm-up must not prevent a later successful load from installing
  // the selection listener. The installer itself is idempotent.
  m.installCopySanitizer();
  return (clipMod = m);
}).catch(() => null);

export async function copyToClipboard(text: string): Promise<boolean> {
  const m = await loadClip();
  return m ? m.copyToClipboard(text).catch(() => false) : false;
}

export type TableContextAction =
  | {
      label: string;
      icon?: ReactNode;
      shortcut?: string;
      danger?: boolean;
      disabled?: boolean;
      /** Why the item is off (with *disabled*), a second line under its label:
       * the item stays focusable (aria-disabled) so the reason can be read. */
      hint?: string;
      onClick: () => void;
    }
  | { divider: true };

/** Row and cell actions share measured placement, dismissal and keyboard focus. */
export function ContextMenu({ x, y, label, header, opener, actions, onClose, className = "", portal = false, closeOnBlur = false }: {
  x: number;
  y: number;
  label: string;
  header?: ReactNode;
  opener: HTMLElement | null;
  actions: TableContextAction[];
  onClose: () => void;
  className?: string;
  /** Escape a toolbar's stacking context without changing other menus. */
  portal?: boolean;
  /** Dismiss when another control or surface takes keyboard focus. */
  closeOnBlur?: boolean;
}) {
  const panel = useRef<HTMLDivElement>(null);
  const [style, setStyle] = useState<CSSProperties>({ left: 8, top: 8, visibility: "hidden" });
  // A divider is meaningful only between actions; an empty menu draws nothing.
  const items = actions.filter((action, index) => !("divider" in action) ||
    (index > 0 && !("divider" in actions[index - 1]) && actions.slice(index + 1).some(item => !("divider" in item))));
  const open = items.some(action => !("divider" in action));
  useFocusScope(panel, { open, onClose, menu: true, returnFocus: () => opener });
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (!panel.current?.contains(event.target as Node)) onClose();
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open, onClose]);
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const element = panel.current;
      if (!element) return;
      const footer = document.querySelector(".window-statusbar")?.getBoundingClientRect().top;
      const floor = footer !== undefined && footer >= y ? Math.min(footer, window.innerHeight) : window.innerHeight;
      // Measure the natural menu within the current viewport, not a height
      // left over from an earlier, smaller window or an estimated item count.
      element.style.visibility = "visible";
      element.style.maxHeight = `${Math.max(0, floor - 16)}px`;
      const left = Math.max(8, Math.min(x, window.innerWidth - element.offsetWidth - 8));
      const top = Math.max(8, Math.min(y, floor - element.offsetHeight - 8));
      setStyle({ left, top, maxHeight: Math.max(0, floor - top - 8) });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open, x, y, actions]);
  if (!open) return null;
  const menu = <div ref={panel} className={`context-menu ${className}`.trim()} role="menu" aria-label={label} tabIndex={-1}
    onBlur={closeOnBlur ? event => { if (!event.currentTarget.contains(event.relatedTarget)) onClose(); } : undefined}
    style={{ ...style, minWidth: "min(220px, calc(100vw - 16px))", maxWidth: "min(380px, calc(100vw - 16px))" }}>
    {header && <div className="context-menu-header">{header}</div>}
    {items.map((action, index) => {
      if ("divider" in action) return <div key={`divider-${index}`} className="context-menu-divider" role="separator" />;
      const explained = !!action.disabled && !!action.hint;
      return <button key={`${index}-${action.label}`} type="button" role="menuitem"
        className={[action.danger ? "is-danger" : "", action.hint ? "has-hint" : ""].filter(Boolean).join(" ")}
        disabled={action.disabled && !explained} aria-disabled={explained ? true : undefined} title={action.hint}
        onClick={() => { if (!action.disabled) { onClose(); action.onClick(); } }}>
        {action.icon && <span className="context-menu-icon">{typeof action.icon === "string" && isIconName(action.icon) ? <Icon name={action.icon} /> : action.icon}</span>}
        {action.hint ? <span className="context-menu-text"><span>{action.label}</span><small className="context-menu-hint">{action.hint}</small></span> : <span>{action.label}</span>}
        {action.shortcut && <span className="context-menu-shortcut">{action.shortcut}</span>}
      </button>;
    })}
  </div>;
  return portal ? createPortal(menu, document.body) : menu;
}

/** Marks *marker* with data-more-left / data-more-right while *scroller* has
 * content scrolled out of view past that edge, for an edge shadow (overlay
 * scroll bars stay hidden until the pointer scrolls, so a column cut at the
 * edge would otherwise look covered). Attributes are set on the element, so
 * scrolling never re-renders. */
export function useScrollEdges(scroller: RefObject<HTMLElement>, marker: RefObject<HTMLElement>) {
  const lastLeft = useRef(-1);
  const mark = useCallback(() => {
    const el = scroller.current;
    const box = marker.current;
    if (!el || !box) return;
    lastLeft.current = el.scrollLeft;
    const end = el.scrollWidth - el.clientWidth;
    box.toggleAttribute("data-more-left", end > 1 && el.scrollLeft > 1);
    box.toggleAttribute("data-more-right", end > 1 && el.scrollLeft < end - 1);
  }, [scroller, marker]);
  const onScroll = useCallback(() => {
    const el = scroller.current;
    if (!el || el.scrollLeft === lastLeft.current) return;
    mark();
  }, [scroller, mark]);
  useLayoutEffect(mark, [mark]);
  // The scroller can mount later (a table that had no rows): attach to
  // whichever element is current after each render, once.
  const attached = useRef<{ el: HTMLElement; detach: () => void } | null>(null);
  useEffect(() => {
    const el = scroller.current;
    if (attached.current?.el === el) return;
    attached.current?.detach();
    attached.current = null;
    if (!el) return;
    mark();
    el.addEventListener("scroll", onScroll, { passive: true });
    const observer = new ResizeObserver(mark);
    observer.observe(el);
    if (el.firstElementChild) observer.observe(el.firstElementChild);
    attached.current = {
      el,
      detach: () => {
        el.removeEventListener("scroll", onScroll);
        observer.disconnect();
      },
    };
  });
  useEffect(() => () => {
    attached.current?.detach();
    attached.current = null;
  }, []);
}

/** A dense, sortable, selectable table (Activity Monitor): sticky header,
 * right-aligned tabular numbers, row focus with the arrow keys, Enter opens
 * the inspector. Every column can be resized (pointer or keyboard) and
 * hidden from the Columns menu; with *id* inside a ColumnStoreContext the
 * layout is kept with the workspace. Long tables draw only the rows in view.
 * Horizontal scroll stays inside the table frame. */
export function DataTable<T>({
  id,
  label,
  columns,
  rows,
  rowKey,
  selection,
  selectionHighlight = "always",
  defaultSort = null,
  sort: controlledSort,
  onSortChange,
  rowAttrs,
  rowAction,
  rowClass,
  empty,
  className = "",
  detailColumns = [],
  compact = false,
  density = "default",
  multiSelection,
  onActivate,
  rowContextMenu,
  nativeRowMenu = true,
  onVisibleColumns,
}: {
  /** Stable id of the table ("indexes.unused"), for the stored column layout. */
  id?: string;
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  selection?: Selection;
  /** Active-only fill follows the inspector or table focus; the cursor stays put. */
  selectionHighlight?: "always" | "active";
  defaultSort?: SortState | null;
  /** Controlled sorting lets paginated callers sort the complete collection first. */
  sort?: SortState | null;
  onSortChange?: (sort: SortState) => void;
  rowAttrs?: (row: T) => Record<string, string | undefined>;
  /** Optional visible action in the existing trailing column. */
  rowAction?: (row: T) => ReactNode;
  rowClass?: (row: T) => string;
  empty?: ReactNode;
  className?: string;
  /** Detail columns omitted by a compact preset; explicit choices win. */
  detailColumns?: string[];
  compact?: boolean;
  /** Row height only, independent of the compact column preset: 28 or 32 px. */
  density?: "compact" | "default";
  /** Optional collection selection, independent of the keyboard cursor. */
  multiSelection?: { keys: string[]; select: (keys: string[]) => void };
  /** Collections can select with one click and activate with Enter/double click. */
  onActivate?: (row: T) => void;
  /** Custom context menu actions for a row (shown above the standard Copy cell action). */
  rowContextMenu?: (
    row: T,
    helpers: {
      col?: Column<T>;
      cellText?: string;
      copy: (text: string, msg?: string) => Promise<void>;
      close: () => void;
    }
  ) => TableContextAction[];
  /** False when the caller draws its own row menu (the Query editor results):
   * the table then opens no "Row actions" menu on right click, Shift+F10 or
   * the ContextMenu key, so only one menu ever opens. */
  nativeRowMenu?: boolean;
  /** The keys of the columns on screen, in order, whenever they change (the
   * Columns menu hides some): a caller that selects or copies cells itself
   * (the Query editor's result grid) leaves hidden columns out. */
  onVisibleColumns?: (keys: string[]) => void;
}) {
  const rangeAnchor = useRef<string>("");
  const inspector = useInspector();
  const [focused, setFocused] = useState(false);
  const showSelection = selectionHighlight === "always" || !!inspector?.open || focused;
  const store = useContext(ColumnStoreContext);
  const [localPrefs, setLocalPrefs] = useState<ColumnPrefs | null>(null);
  const persisted = !!(id && store);
  const prefs = (persisted ? store!.get(id!) : localPrefs) || null;
  const savePrefs = (next: ColumnPrefs | null) => {
    const clean = next && (Object.keys(next.widths || {}).length || (next.hidden || []).length) ? next : null;
    if (persisted) store!.set(id!, clean);
    else setLocalPrefs(clean);
  };
  const keys = columns.map((c) => c.key);
  const signature = keys.join("\u0000");
  // The stored layout, checked against the columns this table has now:
  // unknown keys are dropped, and at least one column always stays visible.
  const explicitHidden = new Set((prefs?.hidden || []).filter((k) => keys.includes(k)));
  if (explicitHidden.size >= columns.length) explicitHidden.clear();
  const userWidths: Record<string, number> = {};
  for (const [k, v] of Object.entries(prefs?.widths || {}))
    if (keys.includes(k) && typeof v === "number" && Number.isFinite(v)) userWidths[k] = v;
  const autoHidden = compact ? detailColumns : [];
  const hidden = new Set([...explicitHidden, ...autoHidden.filter((k) => keys.includes(k) && userWidths[k] === undefined)]);
  // A compact preset must never remove every column, even after customization.
  if (hidden.size >= columns.length) {
    const first = keys.find((k) => !explicitHidden.has(k));
    if (first) hidden.delete(first);
  }
  const visible = columns.filter((c) => !hidden.has(c.key));
  const visibleSignature = visible.map((c) => c.key).join("\u0000");
  const reportVisible = useRef(onVisibleColumns);
  reportVisible.current = onVisibleColumns;
  useLayoutEffect(() => {
    reportVisible.current?.(visibleSignature ? visibleSignature.split("\u0000") : []);
  }, [visibleSignature]);

  // Sorting: the accessor is looked up among all columns (hidden ones too),
  // so hiding, showing or resizing never changes the order.
  const [localSort, setLocalSort] = useState<SortState | null>(defaultSort);
  const sort = controlledSort === undefined ? localSort : controlledSort;
  const latestColumns = useRef(columns);
  latestColumns.current = columns;
  const stableRows = useStableRows(rows);
  const sorted = useMemo(() => {
    if (onSortChange) return stableRows;
    const column = latestColumns.current.find((c) => c.key === sort?.key);
    return sortRows(stableRows, sort, column?.sort);
  }, [stableRows, sort, signature, onSortChange]);
  const latestRowKey = useRef(rowKey);
  latestRowKey.current = rowKey;
  const rowKeys = useMemo(() => sorted.map((r) => latestRowKey.current(r)), [sorted]);
  function onSort(c: Column<T>) {
    const next: SortState = sort?.key === c.key ? { key: c.key, dir: sort.dir === "asc" ? "desc" : "asc" } : { key: c.key, dir: c.num ? "desc" : "asc" };
    if (onSortChange) onSortChange(next);
    else setLocalSort(next);
  }

  // Widths: measured from the header and the rows drawn (grow only while the
  // table is mounted, so an automatic refresh does not make columns jump),
  // then the user's widths, clamped to each column's minimum.
  const wrap = useRef<HTMLDivElement>(null);
  const table = useRef<HTMLTableElement>(null);
  const [frame, setFrame] = useState(0);
  const [measurable, setMeasurable] = useState(false);
  const [measured, setMeasured] = useState<{
    sig: string;
    natural: Record<string, number>;
    min: Record<string, number>;
    /** Width of a column's flags (pills) in its widest row. */
    flags: Record<string, number>;
  }>({
    sig: "",
    natural: {},
    min: {},
    flags: {},
  });
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    row: T;
    key: string;
    col?: Column<T>;
    cellText?: string;
    opener: HTMLElement | null;
  } | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | null>(null);

  const showToast = (msg: string, ms = 1800) => {
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    setToast(msg);
    toastTimer.current = window.setTimeout(() => setToast(null), ms);
  };

  useEffect(() => {
    if (contextMenu && !clipMod) void loadClip();
  }, [contextMenu]);

  const copyWithFeedback = async (text: string, msg?: string) => {
    setContextMenu(null);
    const mod = await loadClip();
    const res = mod && await mod.copyToClipboardResult(text).catch(() => null);
    showToast(mod && res?.ok ? mod.copyFeedback(msg || "Copied to clipboard", res.removed) : "Could not copy to clipboard", res?.ok && res.removed > 0 ? 3200 : 1800);
  };

  const natural = measured.sig === signature ? measured.natural : {};
  const mins = measured.sig === signature ? measured.min : {};
  const flagWidths = measured.sig === signature ? measured.flags : {};
  // A flexible column keeps FLEX_MIN (SQL text) unless it names its own
  // minimum (a connection or table name needs less).
  const minOf = (c: Column<T>) =>
    Math.min(COLUMN_MAX, Math.max(mins[c.key] || COLUMN_MIN, c.flex ? c.minWidth ?? FLEX_MIN : COLUMN_MIN, c.minWidth || 0));
  const baseOf = (c: Column<T>) =>
    clamp(userWidths[c.key] ?? (c.width ?? natural[c.key] ?? (c.flex ? FLEX_MIN : c.num ? 96 : 140)), minOf(c), COLUMN_MAX);
  // A drag shows its width live and is stored when the pointer is released.
  const [dragging, setDragging] = useState<{ key: string; width: number } | null>(null);
  let base = visible.map((c) => (dragging?.key === c.key ? clamp(dragging.width, minOf(c), COLUMN_MAX) : baseOf(c)));
  // The frame is the data viewport, already excluding the fixed Columns
  // gutter. Only rows with actions need a trailing column inside that viewport.
  const actionWidth = rowAction ? MENU_COLUMN : 0;
  // Too wide for the frame: only long text columns the user has not sized
  // give up room, and never below SHRINK_FLOOR or their measured minimum
  // (label, flags); past that the table scrolls sideways inside its frame
  // instead of crushing short columns. The name column gives up room last,
  // and keeps NAME_FLOOR px of text beside its flags (or its whole width
  // when that is less).
  const needed = base.reduce((a, b) => a + b, 0) + actionWidth;
  if (frame > 0 && needed > frame) {
    const primary = visible.findIndex((c) => c.primary);
    const flex = visible.findIndex((c) => c.flex);
    const name = primary >= 0 ? primary : flex >= 0 ? flex : visible.findIndex((c) => !c.num);
    const floorOf = (c: Column<T>, i: number) =>
      i === name ? Math.max(minOf(c), Math.min(base[i], NAME_FLOOR + (flagWidths[c.key] || 0))) : Math.max(minOf(c), SHRINK_FLOOR);
    let over = needed - frame;
    // First, columns that start from a fixed width wider than their widest
    // value and label give the spare room back: nothing truncates, and a
    // table that fits no longer scrolls a column under the Columns menu.
    const slack = visible.map((c, i) =>
      c.width !== undefined && !c.flex && userWidths[c.key] === undefined && dragging?.key !== c.key && natural[c.key] !== undefined
        ? Math.max(0, base[i] - Math.max(natural[c.key], minOf(c)))
        : 0,
    );
    const spare = slack.reduce((a, b) => a + b, 0);
    if (spare > 0) {
      const cut = Math.min(over, spare);
      base = base.map((w, i) => w - (cut * slack[i]) / spare);
      over -= cut;
    }
    for (const nameNow of [false, true]) {
      const room = visible.map((c, i) =>
        !c.num && userWidths[c.key] === undefined && dragging?.key !== c.key && (i === name) === nameNow
          ? Math.max(0, base[i] - floorOf(c, i))
          : 0,
      );
      const total = room.reduce((a, b) => a + b, 0);
      const cut = Math.min(over, total);
      if (total > 0 && cut > 0) {
        base = base.map((w, i) => w - (cut * room[i]) / total);
        over -= cut;
      }
    }
  }
  // Whole pixels, so the columns add up to the frame exactly (a fractional
  // total scrolled the table by a pixel).
  base = base.map((w) => Math.floor(w));
  // One column takes the room the others leave: the flexible one, else the
  // last text column, else the last one. The row actions, when present,
  // occupy their own column; the Columns control never covers this viewport.
  let fill = visible.findIndex((c) => c.flex);
  if (fill < 0) fill = visible.map((c) => !c.num).lastIndexOf(true);
  if (fill < 0) fill = visible.length - 1;
  const others = base.reduce((sum, w, i) => (i === fill ? sum : sum + w), 0) + actionWidth;
  const widths = base.map((w, i) => (i === fill && frame > 0 ? Math.max(w, frame - others) : w));
  const tableWidth = widths.reduce((a, b) => a + b, 0) + actionWidth;

  useLayoutEffect(() => {
    const el = wrap.current;
    if (!el) return;
    // Full-width details keep this list mounted but hidden. Preserve its last
    // usable measurements until it is visible again. Visibility needs its
    // own state: restoring the same frame must retry a deferred measurement.
    const update = () => {
      setMeasurable(el.clientWidth > 0);
      if (el.clientWidth > 0) setFrame(el.clientWidth);
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, [rows.length > 0]);

  // Mark columns beyond the data viewport. The Columns gutter is outside
  // that viewport, so even a partly scrolled value cannot pass beneath it.
  const frameEl = useRef<HTMLDivElement>(null);
  useScrollEdges(wrap, frameEl);

  // Long tables: draw the rows in view only, with spacers above and below.
  const windowed = sorted.length > WINDOW_ROWS;
  const [view, setView] = useState({ top: 0, height: 760 });
  const [rowHeight, setRowHeight] = useState(density === "compact" ? 28 : 32);
  const [headHeight, setHeadHeight] = useState(32);
  const computeWindow = (top: number, height: number, total: number, headH: number, rowH: number) => {
    if (total <= WINDOW_ROWS) return { first: 0, last: total };
    const rawFirst = Math.max(0, Math.floor((top - headH) / rowH));
    const visCount = Math.max(1, Math.ceil((height + headH) / rowH));
    const qFirst = Math.floor(rawFirst / 4) * 4;
    return {
      first: Math.max(0, qFirst - OVERSCAN),
      last: Math.min(total, qFirst + visCount + OVERSCAN),
    };
  };
  const { first, last } = computeWindow(view.top, view.height, sorted.length, headHeight, rowHeight);
  const windowRef = useRef({ first, last, total: sorted.length, headHeight, rowHeight });
  windowRef.current = { first, last, total: sorted.length, headHeight, rowHeight };
  const scrollRaf = useRef<number | null>(null);
  const lastScrollAt = useRef(0);
  useEffect(() => () => {
    if (scrollRaf.current !== null) window.cancelAnimationFrame(scrollRaf.current);
  }, []);
  const shown = useMemo(() => windowed ? sorted.slice(first, last) : sorted, [windowed, sorted, first, last]);

  // Measure once the rows change: each column's max-content width (table
  // laid out automatically for a moment, before paint) and its header label.
  // A table that cannot be measured then (hidden behind full-width details or
  // in another view) measures when the observer sees it become visible again.
  const hiddenSig = [...hidden].join("\u0000");
  const measuredFor = useRef<{ rows: T[]; signature: string; hidden: string } | null>(null);
  const seenRows = useRef<WeakSet<object>>(new WeakSet());
  useLayoutEffect(() => {
    const done = measuredFor.current;
    if (
      done &&
      done.signature === signature &&
      done.hidden === hiddenSig &&
      (done.rows === shown || shown.every(r => typeof r === "object" && r !== null && seenRows.current.has(r as object)))
    )
      return;
    const t = table.current;
    const el = wrap.current;
    if (!t || !el || !t.tHead || el.clientWidth === 0) return;
    // Only rendered rows were measured. A later page/window, or a newly
    // visible column, must establish its own numeric and pill minimums.
    if (!done || done.signature !== signature || done.hidden !== hiddenSig) seenRows.current = new WeakSet();
    const left = el.scrollLeft;
    t.classList.add("is-measuring");
    const next: Record<string, number> = measured.sig === signature ? { ...measured.natural } : {};
    const nextMin: Record<string, number> = measured.sig === signature ? { ...measured.min } : {};
    const nextFlags: Record<string, number> = measured.sig === signature ? { ...measured.flags } : {};
    let changed = measured.sig !== signature;
    for (const th of [...t.tHead.rows[0].cells]) {
      const key = th.dataset.col;
      const c = key ? columns.find((x) => x.key === key) : undefined;
      if (!c || !key) continue;
      const head = th.querySelector(".th-label");
      // The table is laid out at max-content here, so the label's box is its full width.
      const labelWidth = head && !c.hiddenLabel ? head.getBoundingClientRect().width : 0;
      let min = Math.max(COLUMN_MIN, Math.ceil(labelWidth) + CELL_PAD + (c.sort ? SORT_MARK : 0));
      const full = Math.ceil(th.getBoundingClientRect().width);
      // Numbers never truncate: their widest value is part of the minimum.
      if (c.num) min = Math.max(min, full);
      // Neither do flags: a cell's pills keep their size (a name beside them truncates).
      const cells = t.tBodies[0].querySelectorAll<HTMLElement>(`:scope > tr[data-row-key] > td[data-col="${CSS.escape(key)}"]`);
      for (let i = 0; i < cells.length; i++) {
        const pills = cells[i].querySelectorAll(".pill, .status-pill, .type-tag");
        if (!pills.length) continue;
        let flags = 0;
        pills.forEach((p) => (flags += p.getBoundingClientRect().width + 8));
        // A name beside the flags keeps a few characters.
        const pillWidth = CELL_PAD + (cells[i].querySelector(".cell-name > :not(.pill, .status-pill, .type-tag)") ? 64 : 0) + flags;
        min = Math.max(min, Math.ceil(pillWidth));
        if ((nextFlags[key] || 0) < Math.ceil(flags) - 1) {
          nextFlags[key] = Math.ceil(flags);
          changed = true;
        }
      }
      min = Math.min(min, COLUMN_MAX);
      const width = c.flex ? FLEX_MIN : clamp(full, min, c.num ? COLUMN_MAX : Math.max(min, AUTO_MAX));
      if ((nextMin[key] || 0) < min) {
        nextMin[key] = min;
        changed = true;
      }
      if ((next[key] || 0) < width - 1) {
        next[key] = width;
        changed = true;
      }
    }
    t.classList.remove("is-measuring");
    el.scrollLeft = left;
    measuredFor.current = { rows: shown, signature, hidden: hiddenSig };
    for (const r of shown) {
      if (typeof r === "object" && r !== null) seenRows.current.add(r as object);
    }
    if (changed) setMeasured({ sig: signature, natural: next, min: nextMin, flags: nextFlags });
  }, [shown, signature, hiddenSig, measurable]);
  // Row and header heights, for the spacers of a long table.
  useLayoutEffect(() => {
    const t = table.current;
    if (!t || !t.tHead) return;
    const sample = [...t.tBodies[0].rows].find((r) => r.dataset.rowKey !== undefined);
    if (sample && sample.offsetHeight > 0 && Math.abs(sample.offsetHeight - rowHeight) > 0.5) setRowHeight(sample.offsetHeight);
    const head = t.tHead.offsetHeight;
    if (head && Math.abs(head - headHeight) > 0.5) setHeadHeight(head);
  }, [sorted.length > 0, density, signature, measurable]);

  // Keyboard: the next row may not be drawn yet in a long table; scroll it
  // into the window, then focus it once it is.
  const pendingFocus = useRef("");
  useLayoutEffect(() => {
    const key = pendingFocus.current;
    if (!key || !table.current) return;
    const row = table.current.querySelector<HTMLElement>(`tbody tr[data-row-key="${CSS.escape(key)}"]`);
    if (!row) return;
    pendingFocus.current = "";
    row.focus({ preventScroll: true });
    row.scrollIntoView({ block: "nearest" });
  }, [first, last]);
  function selectRange(key: string, extend: boolean, toggle: boolean) {
    if (!multiSelection) return;
    if (extend) {
      const start = rowKeys.indexOf(rangeAnchor.current || selection?.key || key);
      const end = rowKeys.indexOf(key);
      const range = rowKeys.slice(Math.min(start < 0 ? end : start, end), Math.max(start, end) + 1);
      multiSelection.select(toggle ? [...new Set([...multiSelection.keys, ...range])] : range);
    } else {
      rangeAnchor.current = key;
      multiSelection.select(toggle ? (multiSelection.keys.includes(key)
        ? multiSelection.keys.filter(k => k !== key) : [...multiSelection.keys, key]) : [key]);
    }
  }
  function goTo(index: number, extend = false, keep = false) {
    const key = rowKeys[index];
    if (key === undefined || !selection) return;
    const el = wrap.current;
    if (windowed && el) {
      if (scrollRaf.current !== null) {
        window.cancelAnimationFrame(scrollRaf.current);
        scrollRaf.current = null;
      }
      const top = headHeight + index * rowHeight;
      if (top < el.scrollTop + headHeight) el.scrollTop = top - headHeight;
      else if (top + rowHeight > el.scrollTop + el.clientHeight) el.scrollTop = top + rowHeight - el.clientHeight;
      setView({ top: el.scrollTop, height: el.clientHeight });
    }
    pendingFocus.current = key;
    const row = table.current?.querySelector<HTMLElement>(`tbody tr[data-row-key="${CSS.escape(key)}"]`);
    if (row) {
      pendingFocus.current = "";
      row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
    }
    selection.select(key, false);
    if (!keep) selectRange(key, extend, false);
  }
  function onRowKey(e: KeyboardEvent<HTMLTableRowElement>, key: string) {
    if (!selection || e.target !== e.currentTarget) return;
    if (nativeRowMenu && (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10"))) {
      e.preventDefault();
      const rect = e.currentTarget.getBoundingClientRect();
      const tr = e.currentTarget;
      const row = sorted[rowKeys.indexOf(key)];
      if (!row) return;
      const col = visible[0];
      const cell = col && tr.querySelector(`td[data-col="${CSS.escape(col.key)}"]`);
      setContextMenu({
        x: rect.left + 40,
        y: rect.bottom + 4,
        row,
        key,
        col,
        cellText: cell ? (cell.textContent || "").trim() : undefined,
        opener: tr,
      });
      return;
    }
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (e.key === " " && multiSelection) selectRange(key, e.shiftKey, true);
      else if (onActivate) {
        const row = sorted[rowKeys.indexOf(key)];
        if (row) onActivate(row);
      } else selection.select(key, true);
      return;
    }
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      if (wrap.current) wrap.current.scrollLeft += e.key === "ArrowRight" ? 48 : -48;
      return;
    }
    const at = rowKeys.indexOf(key);
    const page = Math.max(1, Math.floor((wrap.current?.clientHeight || 400) / rowHeight) - 1);
    const next =
      e.key === "ArrowDown"
        ? at + 1
        : e.key === "ArrowUp"
          ? at - 1
          : e.key === "Home"
            ? 0
            : e.key === "End"
              ? rowKeys.length - 1
              : e.key === "PageDown"
                ? at + page
                : e.key === "PageUp"
                  ? at - page
                  : null;
    if (next === null || at < 0) return;
    e.preventDefault();
    goTo(clamp(next, 0, rowKeys.length - 1), e.shiftKey, e.metaKey || e.ctrlKey);
  }

  // Resizing: pointer drag on a header's right edge, or the keyboard on it.
  const drag = useRef<{ key: string; x: number; width: number } | null>(null);
  // Saving keeps what is stored for columns this table does not show right
  // now (Waits has columns per time range); they are ignored until they return.
  const elsewhere = {
    widths: Object.fromEntries(Object.entries(prefs?.widths || {}).filter(([k]) => !keys.includes(k))),
    hidden: (prefs?.hidden || []).filter((k) => !keys.includes(k)),
  };
  function commitWidth(c: Column<T>, width: number) {
    const value = Math.round(clamp(width, minOf(c), COLUMN_MAX));
    savePrefs({ widths: { ...elsewhere.widths, ...userWidths, [c.key]: value }, hidden: [...elsewhere.hidden, ...explicitHidden] });
  }
  function autoWidth(c: Column<T>) {
    const rest = { ...elsewhere.widths, ...userWidths };
    // Fitting an explicitly shown detail column must not hide it again.
    if (detailColumns.includes(c.key)) rest[c.key] = Math.round(clamp(natural[c.key] ?? c.width ?? 140, minOf(c), COLUMN_MAX));
    else delete rest[c.key];
    savePrefs({ widths: rest, hidden: [...elsewhere.hidden, ...explicitHidden] });
  }
  function toggleColumn(key: string) {
    const next = new Set(explicitHidden);
    const sized = { ...elsewhere.widths, ...userWidths };
    if (hidden.has(key)) {
      next.delete(key);
      // Showing a compacted column pins its current width, using the existing
      // persisted width contract so the choice survives inspector toggles and restore.
      const c = columns.find((column) => column.key === key)!;
      if (detailColumns.includes(key)) sized[key] = Math.round(baseOf(c));
    }
    else if (visible.length > 1) next.add(key);
    else return; // The last visible column stays.
    savePrefs({ widths: sized, hidden: [...elsewhere.hidden, ...keys.filter((k) => next.has(k))] });
  }
  const customized = Object.keys(userWidths).length > 0 || explicitHidden.size > 0;

  // A truncated cell shows its full text on hover.
  const lastHoverCell = useRef<HTMLElement | null>(null);
  function onHover(e: ReactPointerEvent<HTMLTableSectionElement>) {
    if (performance.now() - lastScrollAt.current < 100) return;
    const td = (e.target as HTMLElement).closest?.("td");
    if (!td || td === lastHoverCell.current || (td.hasAttribute("title") && !td.dataset.autoTitle)) return;
    lastHoverCell.current = td;
    const clipped =
      td.scrollWidth > td.clientWidth + 1 ||
      [...td.querySelectorAll<HTMLElement>(".cell-truncate, .cell-name > *")].some((x) => x.scrollWidth > x.clientWidth + 1);
    if (clipped) {
      td.title = (td.textContent || "").trim();
      td.dataset.autoTitle = "true";
    } else if (td.dataset.autoTitle) {
      td.removeAttribute("title");
      delete td.dataset.autoTitle;
    }
  }

  if (!rows.length && empty) return <div className="table-empty">{empty}</div>;
  const focusKey = selection && rowKeys.includes(selection.key) ? selection.key : rowKeys[0];
  const focusShown = rowKeys.slice(first, first + shown.length).includes(focusKey);
  const cellClass = (c: Column<T>) => [c.num ? "num" : "", c.flex ? "cell-flex" : "", c.className || ""].join(" ").trim() || undefined;
  return (
    <div ref={frameEl} className={`data-table-frame density-${density} ${className}`.trim()} data-density={density}>
      <div
        ref={wrap}
        className="data-table-wrap"
        role="region"
        aria-label={label}
        tabIndex={selection ? undefined : 0}
        data-rows
        onFocusCapture={() => setFocused(true)}
        onBlurCapture={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setFocused(false);
        }}
        onScroll={(e) => {
          lastScrollAt.current = performance.now();
          if (!windowed) return;
          const el = e.currentTarget;
          if (el.clientHeight <= 0 || scrollRaf.current !== null) return;
          scrollRaf.current = window.requestAnimationFrame(() => {
            scrollRaf.current = null;
            const cur = wrap.current;
            if (!cur || cur.clientHeight <= 0) return;
            const { first: curFirst, last: curLast, total, headHeight: hH, rowHeight: rH } = windowRef.current;
            const next = computeWindow(cur.scrollTop, cur.clientHeight, total, hH, rH);
            if (next.first !== curFirst || next.last !== curLast) {
              setView({ top: cur.scrollTop, height: cur.clientHeight });
            }
          });
        }}
      >
        <table
          ref={table}
          className="data-table is-sized"
          aria-label={label}
          role={multiSelection ? "grid" : undefined}
          aria-multiselectable={multiSelection ? true : undefined}
          aria-rowcount={windowed ? sorted.length + 1 : undefined}
          style={{ width: tableWidth }}
        >
          <colgroup>
            {visible.map((c, i) => (
              <col key={c.key} data-col={c.key} style={{ width: widths[i] }} />
            ))}
            {rowAction && <col className="col-menu" style={{ width: actionWidth }} />}
          </colgroup>
          <thead>
            <tr aria-rowindex={windowed ? 1 : undefined}>
              {visible.map((c, i) => {
                const active = sort?.key === c.key;
                const name = columnName(c);
                return (
                  <th
                    key={c.key}
                    scope="col"
                    data-col={c.key}
                    className={cellClass(c)}
                    title={c.title}
                    aria-sort={active ? (sort!.dir === "asc" ? "ascending" : "descending") : c.sort ? "none" : undefined}
                  >
                    {c.hiddenLabel ? (
                      <span className="visually-hidden th-label">{c.label}</span>
                    ) : c.sort ? (
                      <button type="button" className="sort-button" onClick={() => onSort(c)}>
                        <span className="th-label">{c.label}</span>
                        <span className="sort-mark" aria-hidden="true">
                          {active && <span className={sort!.dir === "asc" ? "sort-up" : "sort-down"}><Icon name="disclosure" size={12} /></span>}
                        </span>
                      </button>
                    ) : (
                      <span className="th-label">{c.label}</span>
                    )}
                    <span
                      className="col-resize"
                      role="separator"
                      aria-orientation="vertical"
                      aria-label={`Width of ${name}`}
                      aria-valuemin={minOf(c)}
                      aria-valuemax={COLUMN_MAX}
                      aria-valuenow={Math.round(widths[i])}
                      title={`Drag to resize ${name}; double-click to fit`}
                      tabIndex={0}
                      onPointerDown={(e) => {
                        e.preventDefault();
                        drag.current = { key: c.key, x: e.clientX, width: widths[i] };
                        (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
                        setDragging({ key: c.key, width: widths[i] });
                      }}
                      onPointerMove={(e) => {
                        const d = drag.current;
                        if (d && d.key === c.key) setDragging({ key: c.key, width: d.width + e.clientX - d.x });
                      }}
                      onPointerUp={(e) => {
                        const d = drag.current;
                        drag.current = null;
                        setDragging(null);
                        if (d && d.key === c.key && e.clientX !== d.x) commitWidth(c, d.width + e.clientX - d.x);
                      }}
                      onPointerCancel={() => {
                        drag.current = null;
                        setDragging(null);
                      }}
                      onLostPointerCapture={() => {
                        drag.current = null;
                        setDragging(null);
                      }}
                      onDoubleClick={() => autoWidth(c)}
                      onClick={(e) => e.stopPropagation()}
                      onKeyDown={(e) => {
                        const step = e.shiftKey ? 64 : 16;
                        const now = widths[i];
                        if (e.key === "ArrowRight") commitWidth(c, now + step);
                        else if (e.key === "ArrowLeft") commitWidth(c, now - step);
                        else if (e.key === "Home") commitWidth(c, minOf(c));
                        else if (e.key === "End") commitWidth(c, COLUMN_MAX);
                        else return;
                        e.preventDefault();
                        e.stopPropagation();
                      }}
                    />
                  </th>
                );
              })}
              {rowAction && <th className="col-menu" scope="col"><span className="visually-hidden">Row actions</span></th>}
            </tr>
          </thead>
          <tbody onPointerOver={onHover}>
            {windowed && first > 0 && (
              <tr className="row-spacer" aria-hidden="true">
                <td colSpan={visible.length + (rowAction ? 1 : 0)} style={{ height: first * rowHeight }} />
              </tr>
            )}
            {shown.map((row, i) => {
              const key = rowKeys[first + i];
              const selected = multiSelection ? multiSelection.keys.includes(key) : !!selection && selection.key === key;
              const focusable = key === focusKey || (!focusShown && i === 0);
              return (
                <tr
                  key={key}
                  data-row-key={key}
                  aria-rowindex={windowed ? first + i + 2 : undefined}
                  className={[selected && showSelection ? "is-selected" : "", rowClass?.(row) || ""].join(" ").trim() || undefined}
                  aria-current={!multiSelection && selection && selected ? "true" : undefined}
                  aria-selected={multiSelection ? selected : undefined}
                  tabIndex={selection ? (focusable ? 0 : -1) : undefined}
                  onClick={selection ? (e) => {
                    if ((multiSelection || onActivate) && (e.target as HTMLElement).closest("button, label, input, select, a, [role=menu]")) return;
                    selectRange(key, e.shiftKey, e.metaKey || e.ctrlKey);
                    selection.select(key, !onActivate);
                    e.currentTarget.focus({ preventScroll: true });
                  } : undefined}
                  onDoubleClick={onActivate ? (e) => {
                    if (!(e.target as HTMLElement).closest("button, label, input, select, a, [role=menu]")) onActivate(row);
                  } : undefined}
                  onKeyDown={selection ? (e) => onRowKey(e, key) : undefined}
                  onContextMenu={nativeRowMenu ? (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    const td = (e.target as HTMLElement).closest("td[data-col]");
                    const colKey = td?.getAttribute("data-col") || undefined;
                    const col = visible.find((c) => c.key === colKey);
                    const cellText = td ? (td.textContent || "").trim() : undefined;

                    const tr = e.currentTarget;
                    if (selection) {
                      selectRange(key, e.shiftKey, e.metaKey || e.ctrlKey);
                      selection.select(key, false);
                    }

                    setContextMenu({
                      x: e.clientX,
                      y: e.clientY,
                      row,
                      key,
                      col,
                      cellText,
                      opener: selection ? tr : document.activeElement as HTMLElement | null,
                    });
                  } : undefined}
                  {...(rowAttrs ? rowAttrs(row) : {})}
                >
                  {visible.map((c) => (
                    <td key={c.key} data-col={c.key} className={cellClass(c)}>
                      {c.render(row)}
                    </td>
                  ))}
                  {rowAction && <td className="col-menu">{rowAction(row)}</td>}
                </tr>
              );
            })}
            {windowed && last < sorted.length && (
              <tr className="row-spacer" aria-hidden="true">
                <td colSpan={visible.length + (rowAction ? 1 : 0)} style={{ height: (sorted.length - last) * rowHeight }} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="table-columns-cell">
        <Popover
          label={`Columns of ${label}`}
          className="table-columns"
          buttonClassName="icon-button table-columns-button"
          buttonTitle="Columns"
          trigger={
            <>
              <Icon name="columns" size={15} />
              <span className="visually-hidden">Columns</span>
            </>
          }
        >
          <h3 className="popover-title">Columns</h3>
          <ul className="columns-list">
            {columns.map((c) => {
              const shownNow = !hidden.has(c.key);
              const lastOne = shownNow && visible.length === 1;
              return (
                <li key={c.key}>
                  <label className="checkbox" title={lastOne ? "At least one column stays visible" : undefined}>
                    <input
                      type="checkbox"
                      data-col={c.key}
                      checked={shownNow}
                      disabled={lastOne}
                      onChange={() => toggleColumn(c.key)}
                    />
                    <span>{columnName(c)}</span>
                  </label>
                </li>
              );
            })}
          </ul>
          <p className="hint columns-hint">Drag a header edge to resize; double-click it to fit.</p>
          <button type="button" className="button small columns-reset" disabled={!customized} onClick={() => savePrefs(null)}>
            Reset columns
          </button>
        </Popover>
      </div>
      {contextMenu && <ContextMenu x={contextMenu.x} y={contextMenu.y} label="Row actions"
        opener={contextMenu.opener} onClose={() => setContextMenu(null)} actions={[
          ...(rowContextMenu?.(contextMenu.row, {
            col: contextMenu.col, cellText: contextMenu.cellText,
            copy: copyWithFeedback, close: () => setContextMenu(null),
          }) || []),
          ...(contextMenu.cellText !== undefined ? [{ divider: true } as const, {
            label: "Copy cell", icon: "copy",
            onClick: () => void copyWithFeedback(contextMenu.cellText!, "Cell value copied"),
          }] : []),
        ]} />}
      {toast && <div className="table-copy-toast" role="status">{toast}</div>}
    </div>
  );
}

// ---- Grouped list (System Settings) -----------------------------------------

export function GroupedList({
  id,
  title,
  count,
  info,
  aside,
  footer,
  children,
  className = "",
}: {
  id: string;
  title: ReactNode;
  count?: number;
  /** ⓘ content for the group title. */
  info?: ReactNode;
  /** Right side of the group header (a one-line summary or a control). */
  aside?: ReactNode;
  /** One secondary line under the group, only when needed. */
  footer?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`grouped ${className}`} aria-labelledby={id}>
      <header className="grouped-head">
        <h3 id={id}>
          {title}
          {count !== undefined && <span className="count">{count.toLocaleString()}</span>}
        </h3>
        {info && <InfoPopover label={`About ${typeof title === "string" ? title : "this group"}`}>{info}</InfoPopover>}
        {aside && <span className="grouped-aside">{aside}</span>}
      </header>
      <ul className="grouped-rows">
        {children}
      </ul>
      {footer && <p className="grouped-footer">{footer}</p>}
    </section>
  );
}

/** One line: status, label, secondary text, value on the right, chevron. */
export function GroupedRow({
  rowKey,
  selection,
  tone,
  toneLabel,
  label,
  detail,
  value,
  secondary,
  attrs,
  depth = 0,
  wrap = false,
  className = "",
}: {
  rowKey: string;
  selection?: Selection;
  tone?: Tone;
  toneLabel?: string;
  label: ReactNode;
  /** Secondary text after the label (one line, muted). */
  detail?: ReactNode;
  value?: ReactNode;
  /** Muted text under the value (a default, a unit). */
  secondary?: ReactNode;
  attrs?: Record<string, string | undefined>;
  depth?: number;
  /** In a narrow view, the value moves under the label instead of cutting it. */
  wrap?: boolean;
  className?: string;
}) {
  const selected = !!selection && selection.key === rowKey;
  const body = (
    <>
      {tone && <StatusPill tone={tone} label={toneLabel} quiet />}
      <span className="row-label">
        {/* A narrow view can cut a long label: hovering shows it whole. */}
        <span className="row-title" title={typeof label === "string" ? label : undefined}>{label}</span>
        {detail && <span className="row-detail">{detail}</span>}
      </span>
      {(value !== undefined || secondary) && (
        <span className="row-value">
          {value}
          {secondary && <span className="row-secondary">{secondary}</span>}
        </span>
      )}
      {selection && <Icon name="disclosure" size={14} />}
    </>
  );
  return (
    <li className={`grouped-item${depth ? ` depth-${Math.min(depth, 3)}` : ""} ${className}`} {...(attrs || {})}>
      {selection ? (
        <button
          type="button"
          className={`grouped-row${selected ? " is-selected" : ""}${wrap ? " is-wrapping" : ""}`}
          data-row-key={rowKey}
          aria-current={selected ? "true" : undefined}
          onClick={() => selection.select(rowKey, true)}
          onKeyDown={(e) => {
            // Up and Down move through every grouped row of the view, across groups.
            const next = moveRowFocus(e, "button.grouped-row[data-row-key]", ".view-main, [data-rows]");
            if (next?.dataset.rowKey) selection.select(next.dataset.rowKey, false);
          }}
        >
          {body}
        </button>
      ) : (
        <div className={`grouped-row is-static${wrap ? " is-wrapping" : ""}`}>{body}</div>
      )}
    </li>
  );
}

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

// ---- Dismissible notice -------------------------------------------------------

/** An error or note line the reader can dismiss: a small × (aria-label
 * "Dismiss") at the end of the row. Dismissal is client-side only and keyed
 * on the message: it hides the current content, and content with a different
 * identity (a new error of the same view) shows again. The markup contract of
 * the places it replaces is kept: a <p> whose class and role come from
 * *variant* ("error" → role alert / .error, "note" → role status / .notice),
 * overridable with *role* and *className*; the × sits inside that element. */
export function Notice({ variant, role, className, children, noticeKey, onDismiss }: {
  variant: "error" | "note";
  /** Overrides the variant's role (a note that must interrupt: role="alert"). */
  role?: "alert" | "status";
  /** Replaces the variant's class when the placement has its own (the
   * Parameters sheet's .variable-problems). */
  className?: string;
  children: ReactNode;
  /** The content identity when children are not a plain string (a message
   * with an inline action): a dismissal holds until this key changes. */
  noticeKey?: string;
  onDismiss?: () => void;
}) {
  const [dismissed, setDismissed] = useState<string | null>(null);
  const identity = noticeKey ?? (typeof children === "string" ? children : "");
  // Content that went away resets the dismissal, so a message that clears and
  // returns identical counts as new content.
  if (!identity && dismissed !== null) setDismissed(null);
  if (!identity || dismissed === identity) return null;
  return (
    <p role={role || (variant === "error" ? "alert" : "status")} className={className || (variant === "error" ? "error" : "notice")}>
      <span className="notice-body">{children}</span>
      <IconButton
        icon="close"
        size={12}
        className="notice-dismiss"
        label="Dismiss"
        onClick={() => {
          setDismissed(identity);
          onDismiss?.();
        }}
      />
    </p>
  );
}

// ---- Gates, empty states, summary ------------------------------------------------

/** A view that cannot run: one sentence and one action (Workbench). */
export function PrerequisiteGate({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="gate" role="note">
      <Icon name="warning" size={18} />
      <p>{children}</p>
      {action && <span className="gate-action">{action}</span>}
    </div>
  );
}

/** Nothing loaded yet: a title, one line, and the one action. */
export function EmptyState({
  icon,
  title,
  children,
  action,
}: {
  icon: IconName;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="view-empty">
      <Icon name={icon} size={22} />
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

/** One line per view (≤ 120 characters), with the notes button at the end.
 * On desktop it stays on one line: a longer text truncates and shows in full
 * on hover. */
export function SummaryLine({ tone, toneLabel, children, notes, notesTitle, extra }: {
  tone?: Tone;
  toneLabel?: string;
  children: ReactNode;
  notes?: ReactNode[];
  /** What the notes are about, on hover (a glossary line for the "notes" button). */
  notesTitle?: string;
  extra?: ReactNode;
}) {
  const text = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    const el = text.current;
    if (!el) return;
    if (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1) el.title = (el.textContent || "").trim();
    else el.removeAttribute("title");
  }, [children, tone, toneLabel]);
  return (
    <div className="summary-line">
      <p>
        {tone && <StatusPill tone={tone} label={toneLabel} />}
        <span className="summary-text" ref={text}>
          {children}
        </span>
      </p>
      {extra}
      {notes && <NotesButton notes={notes} title={notesTitle} />}
    </div>
  );
}

/** Facts on one line: "Server MySQL 8.4 · Uptime 2 d". Under 900 px it folds
 * into a Details disclosure so narrow windows reach the content first.
 * *title* explains the whole strip on hover. */
export function FactStrip({ label, facts, title }: { label: string; facts: [string, ReactNode][]; title?: string }) {
  const [narrow, setNarrow] = useState(() => typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(max-width: 900px)").matches);
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(max-width: 900px)");
    const change = () => setNarrow(media.matches);
    change();
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  return (
    <details className="fact-strip-details" open={!narrow}>
      <summary className="fact-strip-summary">
        <Icon name="disclosure" size={14} />
        Details
      </summary>
      <dl className="fact-strip" aria-label={label} title={title}>
        {facts.map(([dt, dd]) => (
          <div key={dt}>
            <dt>{dt}</dt>
            <dd>{dd}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}

/** Advanced or rarely used detail, collapsed by default. */
export function Disclosure({
  title,
  count,
  open,
  onToggle,
  children,
  className = "",
  id,
}: {
  title: ReactNode;
  count?: number;
  open?: boolean;
  onToggle?: (open: boolean) => void;
  children: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <details
      id={id}
      className={`disclosure ${className}`}
      open={open}
      onToggle={onToggle ? (e) => onToggle((e.currentTarget as HTMLDetailsElement).open) : undefined}
    >
      <summary>
        <Icon name="disclosure" size={14} />
        {title}
        {count !== undefined && <span className="count">{count.toLocaleString()}</span>}
      </summary>
      <div className="disclosure-body">{children}</div>
    </details>
  );
}

// ---- Confirmation sheet ---------------------------------------------------------

/** A modal confirmation for a consequential action: what happens, Cancel
 * focused first, Escape cancels. While *busy* the confirm button shows a
 * spinner and *busyLabel* and keeps focus (aria-disabled), the action row
 * counts the seconds, and Cancel and Escape send nothing more. With
 * *onLeave*, after ACTION_SLOW_AFTER_MS without a reply Cancel becomes Close:
 * the sheet closes and the request goes on (the owner shows its outcome). */
export function ConfirmSheet({
  eyebrow,
  title,
  description,
  busy,
  busyLabel,
  progress,
  onLeave,
  leaveText = "It may still be running on the server. Close does not stop it; the outcome shows in the view.",
  confirmLabel,
  confirmTone = "danger",
  confirmDisabled = false,
  returnFocus,
  onCancel,
  onConfirm,
  secondary,
  doneLabel,
  band,
  children,
  className = "",
}: {
  eyebrow?: string;
  title: ReactNode;
  description?: ReactNode;
  busy?: boolean;
  /** The confirm button's label while busy, present tense ("Sending…", "Deleting…"). */
  busyLabel?: string;
  /** What the action row says while busy (default "Waiting for the reply"). */
  progress?: string;
  /** Close the sheet while the request goes on (offered when it is slow). */
  onLeave?: () => void;
  leaveText?: string;
  confirmLabel: ReactNode;
  confirmTone?: "danger" | "primary";
  /** Keeps the confirm button off until the request is ready (a form inside the sheet). */
  confirmDisabled?: boolean;
  /** An asynchronous preflight may finish after focus moved from its opener. */
  returnFocus?: () => HTMLElement | null | undefined;
  onCancel: () => void;
  onConfirm: () => void;
  /** A second way forward, between Cancel and the confirm button (Roll back and close). */
  secondary?: { label: ReactNode; onClick: () => void };
  /** The request was answered: one button (this label) closes the sheet
   * through onCancel, after the optional secondary; there is no Cancel. */
  doneLabel?: ReactNode;
  /** Connection type band rendered at the top of a server-write review sheet. */
  band?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const done = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const descId = useId();
  const leaveId = useId();
  const since = useSince(!!busy);
  const elapsed = useElapsed(since);
  const canLeave = !!busy && !!onLeave && elapsed * 1000 >= ACTION_SLOW_AFTER_MS;
  const dismiss = () => {
    if (!busy) onCancel();
    else if (canLeave) onLeave?.();
  };
  useFocusScope(dialog, { open: true, onClose: dismiss, initialFocus: () => cancel.current, returnFocus });
  const answered = !!doneLabel;
  // Cancel leaves with the answer: focus moves to the button that closes.
  useEffect(() => { if (answered) done.current?.focus(); }, [answered]);
  const busyText = busyLabel || (typeof confirmLabel === "string" ? confirmLabel : "");
  const reserve = busy ? (typeof confirmLabel === "string" ? confirmLabel : undefined) : busyLabel;
  // Retained list views can be hidden while their selected detail is open.
  // Keep consequential reviews outside those layout ancestors so the native
  // dialog remains visible and Cancel can receive focus.
  return createPortal(
    <dialog
      ref={dialog}
      className={`confirm-sheet ${className}`}
      role={confirmTone === "danger" ? "alertdialog" : "dialog"}
      tabIndex={-1}
      aria-labelledby={titleId}
      aria-describedby={description ? descId : undefined}
      onCancel={(e) => {
        e.preventDefault();
        dismiss();
      }}
      aria-busy={busy || undefined}
    >
      {band}
      <div className="dialog-heading">
        <div>
          {eyebrow && <div className="eyebrow">{eyebrow}</div>}
          <h2 id={titleId}>{title}</h2>
        </div>
      </div>
      {/* The body scrolls in a short window; the title and the actions stay
          in view (the 720x520 minimum window has 492 px of content). */}
      <div className="sheet-body">
        {description && (
          <p id={descId} className="sheet-lead">
            {description}
          </p>
        )}
        {children}
        {/* Slow: what Close does, at the end of the body, never in the action row. */}
        {canLeave && <p className="sheet-leave-note" id={leaveId}>{leaveText}</p>}
      </div>
      <div className="dialog-actions sheet-actions">
        {/* Always mounted: announces the send at once (the busy label, read
            aloud only), then after 1 s a short line (what it waits for, then
            "No reply yet") with the seconds, drawn but never announced. It
            stays one line, so the buttons never move. */}
        <span className="sheet-progress" role="status" aria-live="polite" data-busy={busy || undefined}>
          {busy && elapsed * 1000 < ACTION_ELAPSED_AFTER_MS && busyText && (
            <span className="visually-hidden">{busyText}</span>
          )}
          {busy && elapsed * 1000 >= ACTION_ELAPSED_AFTER_MS && (
            <>
              <span className="sheet-progress-text">{canLeave ? "No reply yet" : progress || "Waiting for the server"}</span>
              <span className="action-elapsed" aria-hidden="true">{elapsed} s so far</span>
              {canLeave && <span className="visually-hidden">. {leaveText}</span>}
            </>
          )}
        </span>
        {/* The buttons share one box (display: contents), so the first is Cancel and the last confirms. */}
        <div className="sheet-buttons">
          {answered ? (
            <>
              {secondary && (
                <button type="button" className="button" onClick={secondary.onClick}>
                  {secondary.label}
                </button>
              )}
              <button ref={done} type="button" className="button primary" onClick={onCancel}>
                {doneLabel}
              </button>
            </>
          ) : (
            <>
              <button ref={cancel} type="button" className="button" disabled={busy && !canLeave} onClick={dismiss}
                aria-describedby={canLeave ? leaveId : undefined}>
                {canLeave ? "Close" : "Cancel"}
              </button>
              {secondary && (
                <button type="button" className="button" disabled={busy} onClick={secondary.onClick}>
                  {secondary.label}
                </button>
              )}
              <button
                type="button"
                className={`button action-button ${confirmTone === "danger" ? "danger-solid" : "primary"}${busy ? " is-pending" : ""}`}
                disabled={!busy && confirmDisabled}
                aria-disabled={busy || undefined}
                aria-busy={busy || undefined}
                onClick={() => { if (!busy && !confirmDisabled) onConfirm(); }}
              >
                <span className={`action-button-label${busy ? " is-busy" : ""}`} data-reserve={reserve || undefined}>
                  <span>
                    {busy && <span className="spinner" aria-hidden="true" />}
                    {busy && busyText ? busyText : confirmLabel}
                  </span>
                </span>
              </button>
            </>
          )}
        </div>
      </div>
    </dialog>, document.body
  );
}

// ---- Inspector -------------------------------------------------------------------

/** The inspector width is shared with the persisted UI preferences. */
export const storedInspectorWidth = () => currentUiPreferences().inspector_width;
export function storeInspectorWidth(width: number) {
  void setUiPreference("inspector_width", Math.max(INSPECTOR_MIN, Math.min(INSPECTOR_MAX, Math.round(width)))).catch(() => {});
}

/** The place's inspector: open or closed (restored with the workspace), its
 * width, and whether the layout shows it as a bottom sheet. */
export type InspectorShared = {
  open: boolean;
  setOpen: (open: boolean) => void;
  width: number;
  setWidth: (width: number) => void;
  sheet: boolean;
};
export const InspectorContext = createContext<InspectorShared | null>(null);
export function useInspector() {
  return useContext(InspectorContext);
}

/** What a view shows for its selection. */
export type InspectorContent = {
  /** Changes when the selection changes (scrolls the body to the top). */
  key: string;
  title: ReactNode;
  /** A status pill, a kind, or a short fact under the title. */
  meta?: ReactNode;
  /** Primary actions for the selection (Explain, Kill…). */
  actions?: ReactNode;
  body: ReactNode;
};

export function InspectorSection({ title, children, info }: { title: string; children: ReactNode; info?: ReactNode }) {
  const id = useId();
  return (
    <section className="inspector-block" aria-labelledby={id}>
      <h4 id={id}>
        {title}
        {info && <InfoPopover label={`About ${title}`}>{info}</InfoPopover>}
      </h4>
      {children}
    </section>
  );
}

/** A label that is an identifier (innodb_buffer_pool_size, Innodb_rows_read,
 * schema.table): one word with an underscore or a dot. */
const IDENTIFIER = /^[A-Za-z_$][\w$]*(?:\.[\w$*]+)*$/;
export function isIdentifier(text: unknown): text is string {
  return typeof text === "string" && /[_.]/.test(text) && IDENTIFIER.test(text);
}
/** Label / value pairs in the inspector. A label that is an identifier is
 * shown as code. Only code labels longer than 20 characters stack over the
 * value; short keys keep the same two-column alignment as plain labels. */
function nodeText(node: ReactNode): string {
  return Children.toArray(node).map((child) => isValidElement<{ children?: ReactNode }>(child)
    ? nodeText(child.props.children) : typeof child === "string" || typeof child === "number" ? String(child) : "").join("");
}
export function Fields({ label, rows }: { label?: string; rows: ([ReactNode, ReactNode] | null | false | undefined | "" | 0)[] }) {
  const shown = rows.filter(Boolean) as [ReactNode, ReactNode][];
  if (!shown.length) return null;
  return (
    <dl className="inspector-fields" aria-label={label}>
      {shown.map(([dt, dd], i) => (
        <div key={i}>
          <dt className={(isIdentifier(dt) ? dt.length > 20 : isValidElement<{ children?: ReactNode }>(dt) && dt.type === "code" && nodeText(dt.props.children).length > 20) ? "is-long-label" : undefined}>{isIdentifier(dt) ? <code>{dt}</code> : dt}</dt>
          <dd>{dd}</dd>
        </div>
      ))}
    </dl>
  );
}

function Inspector({
  content,
  empty,
  onClose,
  detailBackLabel,
}: {
  content: InspectorContent | null;
  empty: ReactNode;
  onClose: () => void;
  detailBackLabel?: string;
}) {
  const shared = useInspector();
  const titleId = useId();
  const body = useRef<HTMLDivElement>(null);
  const root = useRef<HTMLElement>(null);
  const sheet = !detailBackLabel && !!shared?.sheet;
  const width = shared?.width ?? INSPECTOR_DEFAULT;
  useEffect(() => {
    body.current?.scrollTo?.({ top: 0 });
    if(detailBackLabel)focusWithoutScroll(root.current?.querySelector<HTMLButtonElement>(".detail-back"));
  }, [content?.key]);
  // Shared scopes let nested row menus and confirmation dialogs own focus
  // without the sheet trapping their keys or closing underneath them.
  useFocusScope(root, { open: sheet, onClose });
  const drag = useRef<{ x: number; width: number } | null>(null);
  // Key repeats can arrive before the next render: resize from the latest width.
  const latest = useRef(width);
  latest.current = width;
  function resize(next: number) {
    const max = Math.min(INSPECTOR_MAX, Math.max(INSPECTOR_MIN, window.innerWidth - 640));
    const value = Math.max(INSPECTOR_MIN, Math.min(max, Math.round(next)));
    latest.current = value;
    shared?.setWidth(value);
  }
  return (
    <>
      {sheet && <div className="sheet-scrim" aria-hidden="true" onClick={onClose} />}
      <aside
        ref={root}
        className={`view-inspector${detailBackLabel ? " is-detail" : sheet ? " is-sheet" : ""}`}
        aria-labelledby={titleId}
        role={detailBackLabel ? "region" : sheet ? "dialog" : "complementary"}
        aria-modal={sheet ? true : undefined}
        style={sheet || detailBackLabel ? undefined : { width }}
        tabIndex={sheet ? -1 : undefined}
      >
        {!sheet && !detailBackLabel && (
          <div
            className="inspector-resize"
            role="separator"
            aria-orientation="vertical"
            aria-label="Inspector width"
            aria-valuemin={INSPECTOR_MIN}
            aria-valuemax={INSPECTOR_MAX}
            aria-valuenow={width}
            tabIndex={0}
            onPointerDown={(e) => {
              drag.current = { x: e.clientX, width };
              (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              if (drag.current) resize(drag.current.width + drag.current.x - e.clientX);
            }}
            onPointerUp={(e) => {
              if (drag.current) resize(drag.current.width + drag.current.x - e.clientX);
              drag.current = null;
            }}
            onPointerCancel={() => { drag.current = null; }}
            onLostPointerCapture={() => { drag.current = null; }}
            onKeyDown={(e) => {
              const step = e.shiftKey ? 64 : 16;
              if (e.key === "ArrowLeft") resize(latest.current + step);
              else if (e.key === "ArrowRight") resize(latest.current - step);
              else if (e.key === "Home") resize(INSPECTOR_MIN);
              else if (e.key === "End") resize(INSPECTOR_MAX);
              else return;
              e.preventDefault();
            }}
          />
        )}
        <header className="inspector-head">
          {detailBackLabel&&<button type="button" className="button ghost detail-back inspector-close" onClick={onClose}><Icon name="back" size={14}/>{detailBackLabel}</button>}
          <div className="inspector-title">
            <h3 id={titleId}>{content ? content.title : "Inspector"}</h3>
            {content?.meta && <div className="inspector-meta">{content.meta}</div>}
          </div>
          {!detailBackLabel&&<IconButton icon="close" size={15} className="inspector-close" label="Close inspector" title="Close inspector (Escape)" onClick={onClose} />}
        </header>
        {content?.actions && <div className="inspector-actions-bar">{content.actions}</div>}
        <div className="inspector-scroll" ref={body}>
          {content ? content.body : <div className="inspector-placeholder">{empty}</div>}
        </div>
      </aside>
    </>
  );
}

// ---- View layout: toolbar, content, inspector -------------------------------------

/** Server supplies the wider read only in Server and Workload. Other places
 * retain their own Refresh scope and never inherit this menu. */
export const RefreshAllContext = createContext<{
  label: string;
  count: number;
  disabled: boolean;
  running: boolean;
  run: () => void;
} | null>(null);

/** With a Group connection, the server this place works on: the Server:
 * picker and the member's name, address and role, drawn in every view's
 * header (ViewLayout). Null without a Group connection. */
export const ViewServerContext = createContext<ReactNode>(null);

/** The anatomy every data view shares: a toolbar (title, ⓘ, controls,
 * Refresh), then the content, and the inspector for the selection. Escape
 * closes the inspector and returns focus to the selected row. */
export function ViewLayout({
  id,
  title,
  hideTitle = false,
  info,
  controls,
  onRefresh,
  refreshDisabled,
  refreshLabel = "Refresh",
  refreshBusyLabel = "Refreshing…",
  loading,
  onBack,
  inspector,
  inspectorEmpty,
  detailBackLabel = `Back to ${title.toLocaleLowerCase()}`,
  status,
  children,
  className = "",
  otherConnection,
  otherAction,
  refreshMenu,
}: {
  id: string;
  title: string;
  /** The app top bar already names this screen; keep its focus/ARIA target. */
  hideTitle?: boolean;
  info?: ReactNode;
  controls?: ReactNode;
  /** More items in the Refresh split button's menu (role="menuitem"
   * buttons, after Refresh every view): actions on the reading on screen,
   * such as Save baseline, so they add no toolbar button. */
  refreshMenu?: ReactNode;
  onRefresh?: () => void;
  refreshDisabled?: boolean;
  /** The Refresh button's words when it reads something not shown yet
   * (Database diagram: "Load" until a diagram of the chosen database is shown). */
  refreshLabel?: string;
  refreshBusyLabel?: string;
  loading?: boolean;
  /** Narrow layouts: back to the list of views. */
  onBack?: () => void;
  inspector?: InspectorContent | null;
  inspectorEmpty?: ReactNode;
  /** Show selected content in the full view, retaining the list underneath. */
  detailBackLabel?: string;
  /** Loading line and errors, under the toolbar. */
  status?: ReactNode;
  children: ReactNode;
  className?: string;
  /** The report on screen was read from another connection (its label):
   * it is greyed, and the view turns its actions off. */
  otherConnection?: string | null;
  /** The read that loads this server, when it is not Refresh (Tuning's
   * scorecard runs the full analysis). Named in the note and its optional button. */
  otherAction?: { label: string; onClick?: () => void; disabled?: boolean;
    /** The note's sentence, when "From X. <label> to load this server." does not fit. */
    text?: string };
}) {
  const refreshAll = useContext(RefreshAllContext);
  const reportActivity = useContext(ViewActivityContext);
  const backLabel = useContext(ViewBackLabelContext);
  // The floating list of views: this view's title switches views (never in
  // the narrow layout, where Back returns to the list, or for a hidden title).
  const offered = useContext(ViewSwitcherContext);
  const switcher = offered && !onBack && !hideTitle ? offered : null;
  // A Group connection names the member this view reads, next to its title.
  const viewServer = useContext(ViewServerContext);
  useEffect(() => {
    reportActivity?.(id, !!loading);
    return () => reportActivity?.(id, false);
  }, [reportActivity, id, loading]);
  const shared = useInspector();
  const main = useRef<HTMLDivElement>(null);
  const open = !!shared?.open && ((!shared.sheet && !detailBackLabel) || !!inspector);
  const detailOpen = !!detailBackLabel && open;
  function close() {
    shared?.setOpen(false);
    // Return focus to the selected row once the inspector is gone, unless it
    // opened again or focus already went somewhere else in the meantime.
    window.setTimeout(() => {
      const split = main.current?.parentElement;
      if (!split || split.querySelector(".view-inspector")) return;
      const active = document.activeElement as HTMLElement | null;
      if (active && active !== document.body && split.contains(active)) return;
      const row = main.current?.querySelector<HTMLElement>('.is-selected[data-row-key], [aria-current="true"][data-row-key]');
      focusWithoutScroll(row);
    });
  }
  return (
    <ViewSwitcherContext.Provider value={null}>
    <section
      className={`server-view ${className}${otherConnection ? " is-other-connection" : ""}`}
      aria-labelledby={switcher ? `${id}-title-name` : `${id}-title`}
      data-view={id}
      data-other-connection={otherConnection ? "true" : undefined}
      onKeyDown={(e) => {
        // A modal dialog (the Kill sheet) handles its own Escape.
        if ((e.target as HTMLElement).closest?.("dialog")) return;
        if (e.key === "Escape" && open && !e.defaultPrevented) {
          e.preventDefault();
          close();
        }
      }}
    >
      <header className="view-toolbar">
        {onBack && (
          <button type="button" className="server-back" onClick={onBack}>
            <Icon name="back" size={14} />
            {backLabel}
          </button>
        )}
        <div className={`view-title${switcher ? " has-switcher" : ""}`}>
          {switcher ? (
            <ViewSwitcher id={id} title={title} shared={switcher} />
          ) : (
            <h2 id={`${id}-title`} tabIndex={-1} className={hideTitle ? "visually-hidden" : undefined}>
              {title}
            </h2>
          )}
          {info && <InfoPopover label={`About ${title}`}>{info}</InfoPopover>}
          {viewServer}
        </div>
        <div className="toolbar-controls" hidden={detailOpen}>{controls}</div>
        <div className="toolbar-end">
          {onRefresh && (
            // While it reads: a spinner and "Refreshing…", aria-busy, clicks
            // ignored, and focus stays on it (aria-disabled, not disabled).
            <span className={refreshAll || refreshMenu ? "split-button view-refresh" : undefined}>
              <ActionButton
                className="toolbar-refresh"
                labelClassName="toolbar-refresh-label"
                aria-label={refreshLabel}
                data-action="refresh"
                icon="refresh"
                busy={!!loading}
                busyLabel={refreshBusyLabel}
                disabled={!loading && !!refreshDisabled}
                onClick={onRefresh}
              >
                {refreshLabel}
              </ActionButton>
              {(refreshAll || refreshMenu) && (
                // With items of its own the menu stays available while
                // Refresh every view cannot run; that item says so itself.
                <Popover menu label="Refresh options" buttonTitle="Refresh options"
                  buttonClassName="button split-button-options" wide
                  disabled={!refreshMenu && !!refreshAll?.disabled} busy={!refreshMenu && !!refreshAll?.running}
                  trigger={<Icon name="chevron-down" size={12} />}>
                  <div className="view-refresh-menu">
                    {refreshAll && (
                      // aria-disabled while running, never disabled: a focused
                      // button that turns disabled drops focus on the page;
                      // this one keeps it until the menu returns it to its
                      // Refresh options button.
                      <button type="button" role="menuitem" data-action="refresh-all"
                        disabled={refreshAll.disabled}
                        aria-disabled={refreshAll.running || undefined}
                        title={`Reads all ${refreshAll.count} sections on ${refreshAll.label} (${shortcut("R", true)})`}
                        onClick={(e) => {
                          if (refreshAll.running) return;
                          // Hand focus to the Refresh options button first (it
                          // stays focusable while busy), synchronously, so no
                          // later effect has to win a race against a reader.
                          e.currentTarget.closest(".view-refresh")?.querySelector<HTMLButtonElement>(".split-button-options")?.focus();
                          closePopovers(); refreshAll.run();
                        }}>
                        <span>Refresh every view on {refreshAll.label} ({shortcut("R", true)})</span>
                        <span className="hint">{refreshAll.count} sections</span>
                      </button>
                    )}
                    {refreshMenu}
                  </div>
                </Popover>
              )}
            </span>
          )}
          {shared && !shared.sheet && !detailBackLabel && (
            <IconButton
              icon="inspector"
              className="inspector-toggle"
              aria-pressed={shared.open}
              label={shared.open ? "Hide inspector" : "Show inspector"}
              title={`${shared.open ? "Hide" : "Show"} inspector (${shortcut("I", true)})`}
              onClick={() => (shared.open ? close() : shared.setOpen(true))}
            />
          )}
        </div>
      </header>
      {status}
      {detailOpen&&otherConnection&&(otherAction
        ? <div className="gate other-connection" role="note"><Icon name="connection" size={18}/><p>{otherAction.text || `From ${otherConnection}. ${otherAction.label} to load this server.`}</p>
            {otherAction.onClick && <span className="gate-action"><button type="button" className="button" disabled={otherAction.disabled || loading} onClick={otherAction.onClick}>{otherAction.label}</button></span>}</div>
        : <div className="gate other-connection" role="note"><Icon name="connection" size={18}/><p>From {otherConnection}, refresh to load this server.</p></div>)}
      <div
        className={`view-split${open && !shared?.sheet && !detailOpen ? " has-inspector" : ""}`}
        style={open && !shared?.sheet && !detailOpen ? ({ "--inspector-w": `${shared?.width ?? INSPECTOR_DEFAULT}px` } as CSSProperties) : undefined}
      >
        <div className="view-main" ref={main} hidden={detailOpen}>
          {otherConnection && otherAction ? (
            <div className="gate other-connection" role="note">
              <Icon name="connection" size={18} />
              <p>{otherAction.text || `From ${otherConnection}. ${otherAction.label} to load this server.`}</p>
              {otherAction.onClick && (
                <span className="gate-action">
                  <button type="button" className="button" disabled={otherAction.disabled || loading} onClick={otherAction.onClick}>
                    {otherAction.label}
                  </button>
                </span>
              )}
            </div>
          ) : otherConnection && (
            <div className="gate other-connection" role="note">
              <Icon name="connection" size={18} />
              <p>From {otherConnection}, refresh to load this server.</p>
            </div>
          )}
          {children}
        </div>
        {open && (
          <Inspector
            content={inspector || null}
            empty={inspectorEmpty || <p>Select a row to see its details here.</p>}
            onClose={close}
            detailBackLabel={detailBackLabel}
          />
        )}
      </div>
    </section>
    </ViewSwitcherContext.Provider>
  );
}

/** Loading line and error for a view (under the toolbar). The loading line
 * counts the seconds after 1 s (never announced); a slow read says so and
 * offers *onStop*; an error offers *onRetry* ("Try again", only for a read's
 * error). A polite live region, always mounted, announces the start of a
 * read and, with *doneAt* (reads.doneAt), that it was updated. Every new
 * *loading* text is announced, so it must not change while a read runs (no
 * counts of seconds in it: this line counts them). */
export function ViewStatus({
  loading,
  error,
  errorCode = "",
  children,
  onStop,
  onRetry,
  doneAt,
  startedAt,
  elapsed: countSeconds = true,
  slowAfter = 20_000,
  slowText = "Still waiting for the server.",
}: {
  /** What the read does, the same text from its start to its end. */
  loading?: string;
  error?: string;
  /** The error's machine-readable reason (reads.errorCode). "client-missing"
   * and "client-auth-plugin" show the ClientMissingNotice (Choose client
   * tools…, Try again) instead of the bare text. */
  errorCode?: string;
  children?: ReactNode;
  /** Stop waiting for the read (reads.stop), offered once it is slow. */
  onStop?: () => void;
  /** Read again after a failed read. */
  onRetry?: () => void;
  /** When the last read was shown (reads.doneAt): announced as "Updated at …". */
  doneAt?: number;
  /** The read owner's start time, preserved while this view is unmounted. */
  startedAt?: number;
  /** false to hide elapsed seconds while retaining slow-read feedback. */
  elapsed?: boolean;
  /** A read is slow after this long (sampling views add their window). */
  slowAfter?: number;
  /** Said once the read is slow (drawn, not announced). */
  slowText?: string;
}) {
  const since = useSince(!!loading);
  const seconds = useElapsed(loading ? startedAt ?? since : null);
  const slow = !!loading && seconds * 1000 >= slowAfter;
  const root = useRef<HTMLDivElement>(null);
  // Stop and Try again go away when clicked: focus moves to the view's Refresh.
  const refocus = () => window.requestAnimationFrame(() =>
    restoreFocus(root.current, "[data-action=refresh]:not(:disabled)"));
  const [announce, setAnnounce] = useState("");
  const previous = useRef({ loading, doneAt });
  const stopped = useRef(false);
  // The reader can dismiss the current error (×); it stays hidden until the
  // message changes or clears (a fresh failed read of the same view shows again).
  const [dismissedError, setDismissedError] = useState("");
  if (!error && dismissedError) setDismissedError("");
  const showError = !!error && error !== dismissedError;
  useEffect(() => {
    const was = previous.current;
    previous.current = { loading, doneAt };
    if (loading && loading !== was.loading) {
      stopped.current = false;
      setAnnounce(loading);
    } else if (doneAt && doneAt !== was.doneAt) setAnnounce(`Updated at ${new Date(doneAt).toLocaleTimeString()}.`);
    else if (!loading && was.loading && !stopped.current) setAnnounce("");
  }, [loading, doneAt]);
  return (
    <div ref={root} tabIndex={-1} className={`view-status${!loading && !showError ? " is-idle" : ""}`}>
      <span className="visually-hidden" role="status" aria-live="polite">{announce}</span>
      {loading && (
        <p className="capture-status">
          <span className="spinner" aria-hidden="true" /> {loading}
          {countSeconds && seconds * 1000 >= ACTION_ELAPSED_AFTER_MS && (
            <span className="action-elapsed" aria-hidden="true">{seconds} s so far</span>
          )}
          {slow && <span className="hint">{slowText}</span>}
          {slow && onStop && (
            <button
              type="button"
              className="text-button view-status-stop"
              onClick={() => {
                stopped.current = true;
                setAnnounce("Stopped waiting. The view keeps what it showed before.");
                onStop();
                refocus();
              }}
            >
              Stop
            </button>
          )}
        </p>
      )}
      {showError && (
        // The alert holds the error alone; Try again sits beside it in the same box.
        <div className={`error view-status-error${onRetry ? " has-retry" : ""}`}>
          {errorCode === "client-missing" || errorCode === "client-auth-plugin" ? (
            <ClientMissingNotice text={errorCode === "client-auth-plugin" ? error : ""} onRetry={onRetry ? () => { onRetry(); refocus(); } : undefined} />
          ) : (
            <>
              <p role="alert">
                {error}
                {children}
              </p>
              {onRetry && (
                <button type="button" className="text-button view-status-retry" onClick={() => { onRetry(); refocus(); }}>
                  Try again
                </button>
              )}
            </>
          )}
          <IconButton
            icon="close"
            size={12}
            className="notice-dismiss"
            label="Dismiss"
            onClick={() => {
              setDismissedError(error || "");
              refocus();
            }}
          />
        </div>
      )}
    </div>
  );
}

// ---- Automatic refresh control -----------------------------------------------------

/** "Auto-refresh: Off / 10 s / 30 s / 60 s": one control, off by default. */
export function AutoRefresh({
  value,
  options,
  onChange,
  disabled,
  describedBy,
}: {
  value: number;
  options: number[];
  onChange: (seconds: number) => void;
  disabled?: boolean;
  describedBy?: string;
}) {
  return (
    <label className="toolbar-field auto-refresh">
      <span>Auto-refresh</span>
      <Select
        label="Automatic refresh"
        describedBy={describedBy}
        value={value}
        disabled={disabled}
        onChange={(v) => onChange(+v)}
        options={[[0, "Off"], ...options.map((v): [number, string] => [v, `Every ${v} s`])]}
      />
    </label>
  );
}

/** A labeled select in a toolbar. */
export function ToolbarSelect({
  label,
  value,
  options,
  onChange,
  disabled,
  className = "",
}: {
  label: string;
  value: string | number;
  options: [string | number, string][];
  onChange: (value: string) => void;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <label className={`toolbar-field ${className}`}>
      <span>{label}</span>
      <Select value={value} disabled={disabled} onChange={onChange} options={options} />
    </label>
  );
}

/** A search field in a toolbar (filters the rows on screen; never a server read). */
export function SearchField({
  label,
  value,
  onChange,
  placeholder,
  id,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  id?: string;
}) {
  return (
    <label className="toolbar-search">
      <Icon name="search" size={14} />
      <input
        id={id}
        type="search"
        aria-label={label}
        value={value}
        placeholder={placeholder || label}
        spellCheck={false}
        autoCapitalize="off"
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

// ---- Source list (grouped sub-navigation) ---------------------------------------------

export type SourceItem = {
  id: string;
  label: string;
  icon: IconName;
  /** A count badge or a status dot from data already loaded. */
  badge?: ReactNode;
  /** What the badge says, for screen readers ("2 blocked"). */
  badgeText?: string;
};
/** A System Settings-style list of views, grouped by job, with a status dot or
 * count badge per item. Arrow keys move between items; in the pushed list of
 * narrow layouts they only move focus and Enter opens the view. */
export function SourceList({
  label,
  groups,
  current,
  onSelect,
  idPrefix,
  pushed,
  selectOnFocus = !pushed,
}: {
  label: string;
  groups: { label: string; items: SourceItem[] }[];
  current: string;
  onSelect: (id: string) => void;
  idPrefix: string;
  /** Narrow layouts: the list is a screen of its own (selection pushes the view). */
  pushed?: boolean;
  /** Drawers keep arrow navigation local until Enter chooses a view. */
  selectOnFocus?: boolean;
}) {
  const ids = groups.flatMap((g) => g.items.map((i) => i.id));
  function onKey(event: KeyboardEvent<HTMLButtonElement>, id: string) {
    const at = ids.indexOf(id);
    const next =
      event.key === "ArrowDown"
        ? Math.min(ids.length - 1, at + 1)
        : event.key === "ArrowUp"
          ? Math.max(0, at - 1)
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? ids.length - 1
              : -1;
    if (next < 0) return;
    event.preventDefault();
    const target = document.getElementById(`${idPrefix}${ids[next]}`);
    target?.focus();
    if (selectOnFocus) onSelect(ids[next]);
  }
  return (
    <nav className={`source-list${pushed ? " is-pushed" : ""}`} aria-label={label}>
      {groups.map((g) => (
        <div key={g.label} className="source-group">
          <h3 id={`${idPrefix}group-${g.label.toLowerCase()}`}>{g.label}</h3>
          <ul aria-labelledby={`${idPrefix}group-${g.label.toLowerCase()}`}>
            {g.items.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  id={`${idPrefix}${item.id}`}
                  className="source-item"
                  data-view={item.id}
                  aria-current={item.id === current ? "page" : undefined}
                  tabIndex={item.id === current ? 0 : -1}
                  onClick={() => onSelect(item.id)}
                  onKeyDown={(e) => onKey(e, item.id)}
                >
                  <Icon name={item.icon} />
                  <span className="source-label">{item.label}</span>
                  {item.badge}
                  {item.badgeText && <span className="visually-hidden">, {item.badgeText}</span>}
                  <span className="source-chevron" aria-hidden="true">
                    <Icon name="disclosure" size={14} />
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}
