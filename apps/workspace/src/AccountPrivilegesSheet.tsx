import { useId, useRef } from "react";
import { createPortal } from "react-dom";
import { useFocusScope } from "./kit";
import { privilegeResult, usePrivileges } from "./privileges";
import { actionLabel } from "./privilegeLabels";

/**
 * Account and privileges of the connection in use: the account a new session
 * logs in as, its active roles, its grants and the actions it is denied or
 * that SHOW GRANTS cannot verify. Opened from the connection picker or the
 * command palette; greyed actions keep their own reasons where they appear.
 */
export function AccountPrivilegesSheet({ name, hasConnection, onClose }: {
  /** Name of the connection in use, for the lead line. */
  name: string;
  hasConnection: boolean;
  onClose: () => void;
}) {
  const privileges = usePrivileges();
  const report = privileges?.report || null;
  // read_privileges returns credential-stripped grant lines at the top level.
  const grantLines = (report as { grants?: string[] } | null)?.grants;
  const dialog = useRef<HTMLDialogElement>(null);
  const close = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const leadId = useId();
  useFocusScope(dialog, { open: true, onClose, initialFocus: () => close.current,
    // Back to the picker when it is on screen, else where the sheet was opened.
    returnFocus: () => document.querySelector<HTMLElement>(".window-toolbar .connection-pill") });
  return createPortal(
    <dialog ref={dialog} className="confirm-sheet account-sheet" role="dialog" tabIndex={-1}
      aria-labelledby={titleId} aria-describedby={leadId}
      onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="dialog-heading"><div><h2 id={titleId}>Account and privileges</h2></div></div>
      <div className="sheet-body">
        <p id={leadId} className="sheet-lead">{hasConnection ? name : "No connection in use. Choose one in the connection picker or in Connections on Home."}</p>
        {hasConnection && (report ? <>
          <p>Connected as {report.account}</p>
          <p className="hint">New sessions. An editor tab can have different active roles.</p>
          <p>Active roles: {(report.current_roles || []).map(r => r.host ? `${r.name}@${r.host}` : r.name).join(", ") || "None"}</p>
          {(grantLines || report.model) && <details><summary>Grants</summary>
            <pre className="ops-pre">{grantLines ? grantLines.join("\n") : JSON.stringify(report.model, null, 2)}</pre>
          </details>}
          <details><summary>Denied and unverified actions</summary><ul>
            {Object.entries(report.actions).filter(([, answer]) => answer.state !== "allowed").map(([action, answer]) =>
              <li key={action}><strong>{actionLabel(action)}</strong>: {privilegeResult(answer, report.account).reason}</li>)}
          </ul></details>
        </> : <p className="hint">{privileges?.loading ? "Reading privileges…" : "Unverified. Privileges have not been read for this connection."}</p>)}
        {hasConnection && privileges?.error && <p role="alert" className="error">{privileges.error}</p>}
      </div>
      <div className="dialog-actions sheet-actions">
        {hasConnection && privileges && <button type="button" className={`button${privileges.loading ? " is-busy" : ""}`} aria-disabled={privileges.loading || undefined}
          onClick={() => { if (!privileges.loading) void privileges.refresh(true); }}>
          {privileges.loading ? "Reading privileges…" : "Refresh privileges"}
        </button>}
        <button ref={close} type="button" className="button primary" onClick={onClose}>Close</button>
      </div>
    </dialog>,
    document.body,
  );
}
