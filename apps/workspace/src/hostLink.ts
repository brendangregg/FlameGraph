// Whether the connection in use has a Remote management link, from saved
// metadata only (remote/access/list): nothing is read from either server and
// no SSH connection is opened. The proof of the link (that SSH reaches the
// same server answering SQL) is only known after a click that reads the host.
import { useCallback, useEffect, useRef, useState } from "react";
import type { Connection } from "./api";
import { connectionKey } from "./binding";
import { remoteAccessList } from "./remoteApi";
import { useViewOnScreen } from "./viewOnScreen";

export type HostLink = "checking" | "unsaved" | "none" | "stale" | "linked";

/** The link state of *connection*, checked when the view comes on screen. */
export function useHostLink(connection: Connection): { link: HostLink; recheck: () => void } {
  const key = connectionKey(connection);
  const onScreen = useViewOnScreen();
  const profile = connection.profile_id || "";
  const [state, setState] = useState<{ key: string; link: HostLink }>({ key: "", link: "checking" });
  const latest = useRef(key);
  latest.current = key;
  const check = useCallback(() => {
    if (!profile) {
      setState({ key, link: "unsaved" });
      return;
    }
    const controller = new AbortController();
    remoteAccessList(controller.signal)
      .then((all) => {
        if (latest.current !== key) return;
        const found = all.links.find((l) => l.profile_id === profile);
        setState({ key, link: !found ? "none" : found.state === "linked" ? "linked" : found.state === "stale" ? "stale" : "none" });
      })
      .catch(() => {
        if (latest.current === key && !controller.signal.aborted) setState({ key, link: "none" });
      });
    return () => controller.abort();
  }, [key, profile]);
  useEffect(() => {
    if (!onScreen) return;
    return check();
  }, [onScreen, check]);
  return { link: state.key === key ? state.link : "checking", recheck: () => void check() };
}

/** The one gate sentence for a link that is not usable. */
export function linkGate(link: HostLink): string {
  switch (link) {
    case "unsaved":
      return "This connection is not saved. Save it, then link the database host over SSH.";
    case "stale":
      return "The linked SSH connection was removed or changed. Link the database host over SSH again.";
    default:
      return "The database host is not linked over SSH. Link it once, and myflames reads this host when you ask it to.";
  }
}
