// Start fresh: loaded on demand, the first time the sheet opens
// (docs/DEVELOPER_REFERENCE.md, "Bundle and lazy loading").
import { useRef } from "react";
import { useFocusScope } from "./kit";

/** A deliberate workspace action, available even when nothing was restored. */
export function FreshWorkspaceSheet({ backupAvailable, onClose, onStart }: {
  backupAvailable: boolean; onClose: () => void; onStart: (backup: boolean) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useFocusScope(dialog, { open: true, onClose });
  return <dialog ref={dialog} className="fresh-workspace-sheet notebook-sheet" tabIndex={-1}
    aria-labelledby="fresh-workspace-title" onCancel={(event) => { event.preventDefault(); onClose(); }}>
    <div className="dialog-heading"><h2 id="fresh-workspace-title">Start fresh</h2></div>
    <p>Close the open plans and query tabs and clear this workspace. Saved investigations and connections remain available.</p>
    {backupAvailable && <p>Download a backup of your unsaved plans before starting fresh? Query tab text is not included in this backup.</p>}
    <div className="dialog-actions sheet-actions">
      <button type="button" className="button" onClick={onClose}>Cancel</button>
      <button type="button" className="button" onClick={() => onStart(false)}>{backupAvailable ? "Start fresh without a backup" : "Start fresh"}</button>
      {backupAvailable && <button type="button" className="button primary" onClick={() => onStart(true)}>Download backup and start fresh</button>}
    </div>
  </dialog>;
}
