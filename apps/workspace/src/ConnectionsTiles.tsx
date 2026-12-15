// The tile both compact Connections views draw (ConnectionsGrid, ConnectionsStack):
// one fixed-anatomy card per saved connection (role line, name, target, chips),
// plus the host plate the Stack hangs under a database connection. The selected
// tile carries an accent border, a tinted fill and a check mark; nothing else
// dims, so the selection is the only accent on screen. Presentational: names
// and targets render as React text inside <bdi>, never as markup.
import type { ReactNode } from "react";
import { Icon } from "./components";
import type { IconName } from "./components";
import { SafetyTags } from "./Connections";
import { refKey } from "./connectionsModel";
import type { ConnDatabase, ConnRef, ConnServer, ConnSsh } from "./connectionsModel";

export const AUTH_WORD: Record<string, string> = { key: "Key", password: "Password", agent: "SSH agent" };
export const authWord = (auth: string) => AUTH_WORD[auth] ?? auth;

/** What a server connection's link needs, as a short chip text; null when it is fine. */
export function linkWarning(s: ConnServer | undefined): string | null {
  if (!s) return null;
  if (s.state === "stale") return s.source === "galera" ? "Needs review" : "Address changed";
  if (s.state === "missing") return "SSH connection deleted";
  return null;
}

export function TileChip({ children, tone, title }: { children: ReactNode; tone?: "warn" | "use" | "link"; title?: string }) {
  return <span className={`ctile-chip${tone ? ` is-${tone}` : ""}`} title={title}>{children}</span>;
}

type TileProps = {
  item: ConnRef;
  /** The small uppercase line: a role ("Primary", "Router host") or the kind. */
  role: string;
  icon: IconName;
  name: string;
  target: string;
  /** The accessible name: kind, name, target and every chip in words. */
  label: string;
  selected: boolean;
  inUse?: boolean;
  /** The tab text of the tile in use: "In use", or "Active member" inside the topology in use. */
  inUseLabel?: string;
  /** A member of the topology in use (not its active member): a thin green edge. */
  memberInUse?: boolean;
  /** A tile linked to the selected one (its SSH host, its database connection). */
  related?: boolean;
  /** A role that leads its tier (Primary, Source) reads a little stronger. */
  lead?: boolean;
  onSelect: (ref: ConnRef) => void;
  onOpen: (ref: ConnRef) => void;
  children?: ReactNode;
};

/** One saved connection. Click or Space/Enter selects (the inspector opens); double click uses or opens it. */
export function Tile({ item, role, icon, name, target, label, selected, inUse, inUseLabel = "In use", memberInUse, related, lead, onSelect, onOpen, children }: TileProps) {
  return (
    <button
      type="button"
      className={`ctile is-${item.kind}${selected ? " is-selected" : ""}${related ? " is-related" : ""}${inUse ? " is-in-use" : ""}${memberInUse && !inUse ? " is-member-in-use" : ""}${lead ? " is-lead" : ""}`}
      data-ckey={refKey(item)}
      aria-pressed={selected}
      aria-label={label}
      onClick={() => onSelect(item)}
      onDoubleClick={() => onOpen(item)}
    >
      {inUse && <span className="ctile-inuse-tab" aria-hidden="true">{inUseLabel}</span>}
      <span className="ctile-head">
        <span className="ctile-icon"><Icon name={icon} size={14} /></span>
        <strong className="ctile-name" title={name}><bdi>{name}</bdi></strong>
        {role && <span className="ctile-role">{role}</span>}
        <span className="ctile-check" aria-hidden="true"><Icon name="check" size={12} /></span>
      </span>
      <span className="ctile-target" title={target}><bdi>{target}</bdi></span>
      {children && <span className="ctile-chips">{children}</span>}
    </button>
  );
}

/** The chips of a database connection tile: safety and its SSH link (In use is the tile's tab). */
export function DatabaseChips({ db, server, ssh, showLink = true }: {
  db: ConnDatabase; server?: ConnServer; ssh?: ConnSsh; showLink?: boolean;
}) {
  const warn = linkWarning(server);
  return (
    <>
      {db.type && <SafetyTags type={db.type} readOnly={db.read_only} />}
      {showLink && server && !warn && (
        <TileChip tone="link" title={`Remote management: SSH connection ${ssh?.name ?? ""}`}>
          <Icon name="key" size={12} /> <bdi>{ssh?.name ?? "SSH"}</bdi>
        </TileChip>
      )}
      {showLink && warn && <TileChip tone="warn" title="The Remote management link needs review">{warn}</TileChip>}
    </>
  );
}

/** The host plate under a database tile in the Stack: the server connection
 * (database plus its SSH host) as one unit. Unlinked: a quiet Link button. */
export function HostPlate({ db, server, ssh, selected, onSelect, onOpen, onLink, busy }: {
  db: ConnDatabase;
  server?: ConnServer;
  ssh?: ConnSsh;
  selected: boolean;
  onSelect: (ref: ConnRef) => void;
  onOpen: (ref: ConnRef) => void;
  onLink?: (profileId: string) => void;
  busy?: boolean;
}) {
  if (!server) {
    return (
      <button type="button" className="ctile-plate is-empty" disabled={busy || !onLink}
        aria-label={`Link an SSH connection to ${db.name}`}
        onClick={() => onLink?.(db.id)}>
        <Icon name="plus" size={12} /> Link SSH host…
      </button>
    );
  }
  const ref: ConnRef = { kind: "server", profile_id: db.id };
  const warn = linkWarning(server);
  return (
    <button type="button"
      className={`ctile-plate${selected ? " is-selected" : ""}${warn ? " is-warn" : ""}`}
      data-ckey={refKey(ref)}
      aria-pressed={selected}
      aria-label={`Server connection ${db.name} on ${ssh?.name ?? "a deleted SSH connection"}${server.unit ? `, unit ${server.unit}` : ""}${warn ? `, ${warn.toLowerCase()}` : ""}`}
      onClick={() => onSelect(ref)}
      onDoubleClick={() => onOpen(ref)}>
      <span className="ctile-plate-icon"><Icon name="key" size={12} /></span>
      <span className="ctile-plate-text" title={ssh ? `${ssh.name} (${ssh.target})${server.unit ? `, ${server.unit}` : ""}` : undefined}>
        <bdi>{ssh?.name ?? "SSH connection deleted"}</bdi>
      </span>
      {warn
        ? <span className="ctile-plate-warn" title={`${warn}: the Remote management link needs review`}><Icon name="warning" size={12} /> {warn}</span>
        : server.unit && <small className="ctile-plate-unit"><bdi>{server.unit}</bdi></small>}
    </button>
  );
}
