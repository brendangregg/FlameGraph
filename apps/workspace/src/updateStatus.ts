// Application updates, shared by the badge beside the logo, Settings >
// Updates and news, About myflames and the Software update dialog. GitHub is asked by
// checkForUpdates: from a click, or from the automatic check (at start and
// once a day) while "Check for updates automatically" is on (never in a
// Microsoft Store copy, which the Store updates). Update downloads
// the release's update file through the backend (checked against its
// published SHA-256) and hands it to the desktop app (window.myflamesDesktop
// .update, desktop/updater.cjs), which installs it at restart or quit.
import { useSyncExternalStore } from "react";
import {
  appUpdateSettings, appUpdateStatus, appVersion, checkAppUpdate, stageAppUpdate,
  type AppUpdateInfo, type AppUpdateLastCheck, type AppUpdateStaging,
} from "./api";
import { lazyComponent } from "./lazy";

// The dialog (with the release-notes renderer) is off the first screen: its
// chunk loads when the badge or the Settings entry is pointed at or focused,
// or at the latest when one of them is clicked. Every opener goes through
// openUpdateDialog, which awaits this preload, so no entry point can open the
// dialog before its chunk is ready. A failed module fetch is cached for the
// window, so every retry reads its own cache-busted copy of the same chunk
// (Vite bundles one chunk per ?open-retry variant; lazyComponent counts the
// failures and asks for the attempt's copy).
const loadUpdateDialog = () => import("./UpdateDialog").then((m) => m.UpdateDialog);
const retryUpdateDialog = [
  import.meta.glob("./UpdateDialog.tsx", { query: "?open-retry", import: "UpdateDialog" }),
  import.meta.glob("./UpdateDialog.tsx", { query: "?open-retry=2", import: "UpdateDialog" }),
  import.meta.glob("./UpdateDialog.tsx", { query: "?open-retry=3", import: "UpdateDialog" }),
  import.meta.glob("./UpdateDialog.tsx", { query: "?open-retry=4", import: "UpdateDialog" }),
].map((variant) => Object.values(variant)[0] as () => ReturnType<typeof loadUpdateDialog>);
const reloadUpdateDialog = (attempt: number): ReturnType<typeof loadUpdateDialog> =>
  retryUpdateDialog[Math.min(attempt, retryUpdateDialog.length) - 1]();
export const UpdateDialogView = lazyComponent(loadUpdateDialog, reloadUpdateDialog);

/** What the desktop app answers about updating this copy in place. */
/** store: this copy came from the Microsoft Store, which updates it; the
 * GitHub installer would add a second copy, so Download update is not offered.
 * releasePage: a Linux .deb or .rpm copy: the dialog opens the release page
 * instead of saving the AppImage. */
export type DesktopUpdateSupport = { ok: boolean; supported: boolean; reason: string | null; ready: string | null; store?: boolean; releasePage?: boolean };
type DesktopUpdateResult = { ok: boolean; reason?: string; version?: string };
type DesktopUpdateBridge = {
  support(): Promise<DesktopUpdateSupport>;
  prepare(): Promise<DesktopUpdateResult>;
  restart(): Promise<DesktopUpdateResult>;
};

/** The desktop app's update bridge (preload.cjs), or null in a browser. */
export function desktopUpdate(): DesktopUpdateBridge | null {
  const bridge = (window as unknown as { myflamesDesktop?: { update?: DesktopUpdateBridge } }).myflamesDesktop?.update;
  return bridge && typeof bridge.prepare === "function" ? bridge : null;
}

/** This copy's update comes from the release page only, never as a saved
 * file: a Linux .deb or .rpm copy (releasePage), or a Linux copy whose answer
 * failed (ok false), whose install kind is then unknown and which must never
 * be sent the AppImage. */
export function releasePageOnly(support: DesktopUpdateSupport | null): boolean {
  if (!support || !desktopUpdate()) return false;
  if (support.releasePage === true) return true;
  return support.ok === false && /linux/i.test(typeof navigator === "undefined" ? "" : navigator.platform || "");
}

export type UpdateState = {
  /** The stored last check has been read. */
  loaded: boolean;
  /** Reading the stored last check failed: its outcome is unknown (retried on the next mount). */
  loadFailed: boolean;
  checking: boolean;
  last: AppUpdateLastCheck | null;
  /** The full answer of a check made in this window (needed to download). */
  info: AppUpdateInfo | null;
  /** "Check for updates automatically" (null until read). */
  autoCheck: boolean | null;
  /** Whether this copy can update itself; null outside the desktop app or until asked. */
  support: DesktopUpdateSupport | null;
  /** The backend's download of the update file. */
  staging: AppUpdateStaging | null;
  /** Update is running: checking, downloading or handing the file to the installer. */
  installing: boolean;
  /** The version installed at restart or quit, once the desktop app has it. */
  ready: string | null;
  installError: string | null;
  /** The Software update dialog is open, with the check answer captured when it opened. */
  dialog: { info: AppUpdateInfo | null } | null;
  /** An opener clicked: the dialog's chunk (and, when needed, a check) is on
   * its way. Every launching control shows busy until the dialog is open. */
  opening: boolean;
  /** The dialog's chunk could not be read: the dialog stayed closed, and the
   * control named by *from* ("badge", "menu" or "check") shows this with Retry. */
  openError: { from: string; message: string } | null;
};

/** A result older than this is shown as a past result, never as current. */
export const STALE_AFTER_MS = 24 * 60 * 60 * 1000;
/** The automatic check runs again after a failure once this much time has passed. */
const RETRY_FAILED_AFTER_MS = 60 * 60 * 1000;

let state: UpdateState = {
  loaded: false, loadFailed: false, checking: false, last: null, info: null, autoCheck: null,
  support: null, staging: null, installing: false, ready: null, installError: null, dialog: null,
  opening: false, openError: null,
};
const listeners = new Set<() => void>();
let loading = false;
let supportInFlight: Promise<DesktopUpdateSupport | null> | null = null;
let inFlight: Promise<AppUpdateInfo | null> | null = null;
let installing: Promise<void> | null = null;
let returnFocus: HTMLElement | null = null;

function set(patch: Partial<UpdateState>) {
  state = { ...state, ...patch };
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useUpdateStatus(): UpdateState {
  return useSyncExternalStore(subscribe, () => state, () => state);
}

const plain = (e: unknown, fallback: string) => (e instanceof Error && e.message ? e.message : fallback);
const delay = (ms: number) => new Promise((resolve) => window.setTimeout(resolve, ms));

/** Read desktop update support once if it has not been read yet (no network). */
function ensureUpdateSupport(): Promise<DesktopUpdateSupport | null> {
  if (!desktopUpdate()) return Promise.resolve(null);
  if (state.support !== null) return Promise.resolve(state.support);
  return readUpdateSupport();
}

/** Read the stored last check, the setting and any download once per page
 * (again after a failed read). Local only: no GitHub request. */
export function loadUpdateStatus() {
  void ensureUpdateSupport();
  if (loading || state.loaded) return;
  loading = true;
  appUpdateStatus()
    .then((r) => {
      set({ loaded: true, loadFailed: false, last: state.last ?? r.last_check ?? null,
        autoCheck: state.autoCheck ?? r.auto_check ?? true, staging: state.staging ?? r.staging ?? null });
      void resumeInstall(r.staging ?? null, !!r.staged);
    })
    .catch(() => set({ loadFailed: true }))
    .finally(() => { loading = false; });
}

/** After a reload: follow a download still running, and give an update that
 * finished downloading to the desktop app again (no network). */
async function resumeInstall(staging: AppUpdateStaging | null, staged: boolean) {
  const bridge = desktopUpdate();
  if (!bridge) return;
  const support = await ensureUpdateSupport();
  if (!support || !support.supported || state.ready || installing) return;
  if (staging?.state === "running" || staged) void run(() => finishInstall(bridge, staging));
}

/** Ask the desktop app whether this copy can update in place (no network).
 * A failed answer reads as "no", so Download update stays available. */
export function readUpdateSupport(): Promise<DesktopUpdateSupport | null> {
  const bridge = desktopUpdate();
  if (!bridge) return Promise.resolve(null);
  if (supportInFlight) return supportInFlight;
  let request: Promise<DesktopUpdateSupport>;
  try {
    request = Promise.resolve(bridge.support());
  } catch (e) {
    request = Promise.reject(e);
  }
  supportInFlight = request
    .then((support) => {
      const resolved: DesktopUpdateSupport = support && typeof support === "object"
        ? support
        : { ok: false, supported: false, reason: null, ready: null };
      set({ support: resolved, ready: state.ready ?? resolved.ready ?? null });
      return resolved;
    })
    .catch(() => {
      const fallback: DesktopUpdateSupport = state.support ?? { ok: false, supported: false, reason: null, ready: null };
      set({ support: fallback });
      return fallback;
    })
    .finally(() => { supportInFlight = null; });
  return supportInFlight;
}

/** Ask GitHub for the latest release: a click, or the automatic check. */
export function checkForUpdates(): Promise<AppUpdateInfo | null> {
  if (inFlight) return inFlight;
  set({ checking: true });
  inFlight = checkAppUpdate(true)
    .then((info) => {
      const checkedAt = info.checked_at || new Date().toISOString();
      const last: AppUpdateLastCheck = info.last_check ?? (info.error
        ? { checked_at: checkedAt, outcome: "failed", current_version: info.current_version, latest_version: null,
            reason: info.reason || info.error }
        : { checked_at: checkedAt, outcome: info.update_available ? "available" : "up_to_date",
            current_version: info.current_version, latest_version: info.latest_version, reason: null });
      const usable = info.error ? null : info;
      set({ loaded: true, loadFailed: false, last, info: usable });
      return usable;
    })
    .catch((e: unknown) => {
      // The workspace itself did not answer: shown for this window only.
      set({ loaded: true, loadFailed: false, info: null, last: { checked_at: new Date().toISOString(), outcome: "failed",
        current_version: appVersion(), latest_version: null,
        reason: e instanceof Error ? e.message.replace(/\.$/, "") : "the request failed" } });
      return null;
    })
    .finally(() => {
      inFlight = null;
      set({ checking: false });
    });
  return inFlight;
}

/** Whether the automatic check is due: never checked, a result older than a
 * day, or a failure more than an hour old. */
export function automaticCheckDue(last: AppUpdateLastCheck | null, now = Date.now()): boolean {
  if (!last) return true;
  const at = Date.parse(last.checked_at);
  if (Number.isNaN(at)) return true;
  const age = now - at;
  return age > STALE_AFTER_MS || (last.outcome === "failed" && age > RETRY_FAILED_AFTER_MS);
}

let automatic: number | null = null;
let waitingForSupport = false;
function runAutomaticCheck() {
  // Never in a Microsoft Store copy (the Store updates it), and never while
  // Software update is open (the release it shows stays the one Update installs).
  if (state.support?.store === true) return;
  if (state.autoCheck === true && state.loaded && !state.checking && !state.installing && !state.ready
      && !state.dialog && automaticCheckDue(state.last)) void checkForUpdates();
}
/** At start (after 10 s) and every hour, check when due and the setting is on.
 * When the desktop bridge is present, the first automatic check waits for
 * update-support so a Microsoft Store copy never races that answer. */
export function startAutomaticChecks() {
  if (automatic !== null) return;
  loadUpdateStatus();
  const tick = () => {
    if (waitingForSupport) return;
    if (desktopUpdate() && state.support === null) {
      waitingForSupport = true;
      void ensureUpdateSupport().finally(() => {
        waitingForSupport = false;
        runAutomaticCheck();
      });
      return;
    }
    runAutomaticCheck();
  };
  window.setTimeout(tick, 10_000);
  automatic = window.setInterval(tick, 60 * 60 * 1000);
}

let settingWrites = 0;
/** Turn the automatic check on or off (stored in the workspace store). */
export async function setAutoCheck(on: boolean): Promise<void> {
  const mine = ++settingWrites;
  const r = await appUpdateSettings(on);
  if (mine === settingWrites) set({ autoCheck: r.auto_check === true });
}

function run(work: () => Promise<void>): Promise<void> {
  if (!installing) installing = work().finally(() => { installing = null; });
  return installing;
}

/** Update: check again when needed, download and verify the update file, then
 * hand it to the desktop app. Progress and errors land in the shared state.
 * *expected* is the version the person is looking at: a newer release found
 * since then is shown first instead of installed unseen. */
export function installUpdate(expected?: string | null): Promise<void> {
  return run(async () => {
    const bridge = desktopUpdate();
    if (!bridge || state.ready) return;
    set({ installing: true, installError: null });
    try {
      const support = await bridge.support();
      set({ support });
      if (!support.supported) throw new Error(support.reason || "This copy of myflames cannot update itself.");
      // The backend downloads only the file its last check found, so a result
      // read from the store (after a restart) is checked again first.
      const info = state.info?.update_available ? state.info : await checkForUpdates();
      if (!info?.update_available) {
        throw new Error(state.last?.outcome === "failed" ? `Could not check: ${state.last.reason}` : "No newer version was found.");
      }
      if (expected && info.latest_version !== expected) {
        if (state.dialog) set({ dialog: { info } });
        throw new Error(`myflames ${info.latest_version} was released since this window opened. Check its details, then click Update again.`);
      }
      let staging: AppUpdateStaging | null;
      try {
        staging = await stageAppUpdate();
      } catch (e) {
        // The download may have started even though its answer was lost: adopt it.
        let current: AppUpdateStaging | null = null;
        try { current = (await appUpdateStatus()).staging ?? null; } catch { /* keep the first error */ }
        if (!current || current.state === "failed" || current.version !== info.latest_version) throw e;
        staging = current;
      }
      set({ staging });
      await finishInstall(bridge, staging);
    } catch (e) {
      set({ installError: plain(e, "The update could not be installed."), installing: false });
    }
  });
}

async function finishInstall(bridge: DesktopUpdateBridge, started: AppUpdateStaging | null) {
  set({ installing: true, installError: null });
  try {
    let staging = started;
    let misses = 0;
    while (staging?.state === "running") {
      await delay(750);
      try {
        const status = await appUpdateStatus();
        staging = status.staging ?? null;
        misses = 0;
      } catch (e) {
        if (++misses >= 5) throw e;
      }
      set({ staging });
    }
    if (staging && staging.state === "failed") throw new Error(staging.reason || "The download failed.");
    const prepared = await bridge.prepare();
    if (!prepared.ok) throw new Error(prepared.reason || "The update could not be installed.");
    set({ ready: prepared.version || staging?.version || null, installing: false });
  } catch (e) {
    set({ installError: plain(e, "The update could not be installed."), installing: false });
  }
}

/** Restart to update: the desktop app stops the backend, installs and reopens. */
export async function restartToUpdate(): Promise<void> {
  const bridge = desktopUpdate();
  if (!bridge || !state.ready) return;
  set({ installError: null });
  try {
    const result = await bridge.restart();
    if (!result.ok) set({ installError: result.reason || "myflames could not restart." });
  } catch (e) {
    set({ installError: plain(e, "myflames could not restart.") });
  }
}

/** Open Software update from a launching control (*launcher* is "badge",
 * "menu" or "check", the control an error belongs to). The dialog's chunk is
 * awaited first: controls stay busy (state.opening) until the dialog is open,
 * and a chunk that cannot be read keeps the dialog closed and leaves a
 * dismissible error with Retry at the launching control instead. Without a
 * fresh answer, an available result is checked again first (it holds the
 * download). */
export async function openUpdateDialog(from?: HTMLElement | null, launcher = "badge"): Promise<boolean> {
  if (state.opening) return false;
  // A Retry launches while its error is still on screen: it keeps focus when
  // the attempt fails again.
  const retried = state.openError !== null;
  returnFocus = from ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  set({ opening: true, openError: null });
  try {
    await UpdateDialogView.preload();
    const info = state.info?.update_available || state.ready || state.installing ? state.info : await checkForUpdates();
    set({ dialog: { info: info ?? state.info }, opening: false, openError: null });
    return true;
  } catch {
    set({ opening: false, openError: { from: launcher, message: "The Software update window could not be loaded." } });
    if (retried) {
      requestAnimationFrame(() => {
        document.querySelector<HTMLElement>(".update-open-error .update-open-retry")?.focus();
      });
    }
    return false;
  }
}
/** Dismiss the error a failed opening left at its launching control. Focus
 * returns to the control that opened the dialog. */
export function dismissUpdateOpenError() {
  if (!state.openError) return;
  set({ openError: null });
  const back = returnFocus;
  if (back && back.isConnected) requestAnimationFrame(() => back.focus());
}
/** Check again from Software update: a successful answer replaces what the open dialog shows. */
export async function checkAgainInDialog() {
  const info = await checkForUpdates();
  if (info && state.dialog) set({ dialog: { info } });
}
export function closeUpdateDialog() {
  set({ dialog: null });
}
export const updateDialogReturnFocus = () => returnFocus;

export type UpdatePhase = "available" | "downloading" | "preparing" | "ready";

/** What the badge beside the logo shows, or null when there is nothing to do. */
export function updatePhase(s: UpdateState, now = new Date()): UpdatePhase | null {
  if (s.ready) return "ready";
  if (s.installing) return s.staging?.state === "running" ? "downloading" : "preparing";
  if (s.last?.outcome !== "available") return null;
  const when = checkedWhen(s.last.checked_at, now);
  return when && !when.stale ? "available" : null;
}

/** 0-100 while downloading, when the size is known. */
export function stagingPercent(staging: AppUpdateStaging | null): number | null {
  if (!staging || !staging.total || staging.total <= 0) return null;
  return Math.max(0, Math.min(100, Math.floor((staging.received / staging.total) * 100)));
}

export function updatePhaseLabel(s: UpdateState, phase: UpdatePhase): string {
  const version = s.ready || s.staging?.version || s.last?.latest_version || s.info?.latest_version || "";
  const name = version ? `myflames ${version}` : "The update";
  if (phase === "ready") return `${name} is ready: restart to update`;
  if (phase === "preparing") return `Preparing ${name}…`;
  if (phase === "downloading") {
    const percent = stagingPercent(s.staging);
    return percent === null ? `Downloading ${name}…` : `Downloading ${name}: ${percent}%`;
  }
  return `Update available: ${name}`;
}

const sameDay = (a: Date, b: Date) =>
  a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

/** "today at 10:42", "yesterday", "Oct 18" (with the year when it differs), in local time. */
export function checkedWhen(iso: string, now = new Date()): { text: string; title: string; stale: boolean } | null {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return null;
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  const text = sameDay(at, now)
    ? `today at ${at.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}`
    : sameDay(at, yesterday)
      ? "yesterday"
      : at.toLocaleDateString(undefined, at.getFullYear() === now.getFullYear()
        ? { month: "short", day: "numeric" }
        : { month: "short", day: "numeric", year: "numeric" });
  return {
    text,
    title: at.toLocaleString(undefined, { dateStyle: "full", timeStyle: "medium" }),
    stale: now.getTime() - at.getTime() > STALE_AFTER_MS,
  };
}

/** The status words for a last check. A stale result names itself as the last result. */
export function updateStatusText(last: AppUpdateLastCheck | null, stale: boolean, loadFailed = false): string {
  if (!last) return loadFailed ? "Last check unknown" : "Not checked yet";
  if (last.outcome === "failed") return `Could not check: ${last.reason || "unknown reason"}`;
  const found = last.outcome === "available" ? `${last.latest_version} available` : "Up to date";
  return stale ? `Last result: ${found.charAt(0).toLowerCase()}${found.slice(1)}` : found;
}
