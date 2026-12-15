"""Plain-text rendering of a sessions report."""
from .perf_common import _count_text, _duration_text
from .server_info import server_label

SHORT_WIDTH = 160


def _short(text, width=SHORT_WIDTH):
    text = " ".join((text or "").split())
    return text if len(text) <= width else text[:width - 1] + "…"


_MARK = {"ok": "", "watch": "WATCH", "problem": "PROBLEM", "unknown": "?"}


def _secs(value):
    return "—" if value is None else ("%.1f s" % value if value < 100 else _duration_text(value))


def format_text(report):
    from .perf_common import table_text
    s = report["summary"]
    head = "%s, %s" % (server_label(report), report["source"])
    lines = [head, "Status: %s. %s" % (s["status"].upper() if s["status"] != "ok" else "ok", s["text"]), ""]
    c = s["connections"]
    lines.append("SUMMARY")
    if c["max"]:
        lines.append("  Connections   %s of max_connections %s (%.0f%%), peak %s, running %s%s" % (
            _count_text(c["current"]), _count_text(c["max"]), c["used_pct"] or 0,
            _count_text(c["max_used"]), _count_text(c["running"]),
            "  [%s]" % c["status"].upper() if c["status"] in ("watch", "problem") else ""))
    lines.append("  Sessions      %d listed: %d active, %d idle, %d system; %d idle in transaction; %d waiting "
                 "for a lock" % (s["total"], s["active"], s["idle"], s["system"], s["idle_in_trx"],
                                 s["lock_wait"]["total"]))
    for key, label in (("by_command", "By command"), ("by_state", "By state"), ("by_user", "By user"),
                       ("by_host", "By host"), ("by_db", "By database")):
        items = s[key]
        if items:
            lines.append("  %-13s %s" % (label, ", ".join(
                "%s %d" % ("other" if i.get("other") else ("(none)" if i["key"] is None else i["key"]), i["count"])
                for i in items[:6])))
    oldest = s["oldest_transaction"]
    if oldest:
        lines.append("  Oldest trx    connection %s, %s%s%s" % (
            oldest["connection_id"] or "?", _duration_text(oldest["age_s"]),
            " (idle)" if oldest["idle"] else "",
            "  [%s]" % oldest["status"].upper() if oldest["status"] != "ok" else ""))
    history = s["history_list_length"]
    if history:
        lines.append("  History list  %s%s" % (_count_text(history["value"]),
                                              "  [%s]" % history["status"].upper()
                                              if history["status"] in ("watch", "problem") else ""))
    ddl = report.get("ddl", {})
    if ddl.get("items"):
        lines += ["", "DDL PROGRESS"]
        for item in ddl["items"]:
            progress = "%g%%" % item["percent"] if item["percent"] is not None else "percentage unknown"
            left = (", about %s left (estimate)" % _duration_text(item["left_s"])
                    if item["left_s"] is not None else ", time left unknown")
            lines.append("  %s on %s: %s (%s) %s%s" % (
                item["statement_kind"], item["id"], item["stage_label"].lower(), item["stage"], progress, left))
    if ddl.get("missing") or (ddl and not ddl.get("available")):
        lines.append("  DDL progress: " + (ddl.get("reason") or "Unknown."))
    flagged = [x for x in report["sessions"] if x["status"] in ("watch", "problem")]
    if flagged:
        lines += ["", "FLAGGED"]
        for x in flagged:
            lines.append("  %-7s %s %s@%s: %s" % (_MARK[x["status"]], x["id"], x["user"] or "?",
                                                  x["client_host"] or "?", x["why"] or ""))
    lines.append("")
    rows = [[str(x["id"]), _secs(x["time_s"]), x["user"] or "—", x["client_host"] or "—", x["db"] or "—",
             x["command"] or "—", _short(x["state"] or "", 28) or "—", ",".join(x["flags"]) or "—",
             _short(x["info"], 60) or ("last: " + _short(x["last_statement"], 54) if x["last_statement"] else "—")]
            for x in report["sessions"]]
    if rows:
        lines.append(table_text(['>ID', '>TIME', 'USER', 'HOST', 'DB', 'COMMAND', 'STATE', 'FLAGS', 'SQL'], rows))
    else:
        lines.append("No sessions match%s." % (" (active only; --all shows idle and system sessions)"
                                               if report["filters"]["active_only"] else ""))
    if report["truncated"]:
        lines.append("(%d of %d matching sessions shown; raise --limit to see more)" % (
            len(report["sessions"]), report["matched"]))
    return "\n".join(lines) + "\n"
