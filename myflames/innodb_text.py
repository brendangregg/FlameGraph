"""Plain-text rendering of an InnoDB status report."""
from .perf_common import _duration_text
from .server_info import server_label

_MARK = {"ok": "ok", "watch": "WATCH", "problem": "PROBLEM", "info": "-", "unknown": "?"}


def format_text(report):
    import textwrap
    head = server_label(report)
    header = report["header"]
    if header.get("printed_at"):
        head += ", status printed %s" % header["printed_at"]
    if header.get("window_s") is not None:
        head += ", averages over %d s" % header["window_s"]
    s = report["summary"]
    lines = [head, "Status: %s. %s" % (s["status"].upper() if s["status"] not in ("ok",) else "ok", s["text"]), ""]
    wrap = textwrap.TextWrapper(width=100, initial_indent="      ", subsequent_indent="      ")
    for section in report["sections"]:
        lines.append("%-7s %s" % (_MARK.get(section["status"], "?"), section["title"].upper()))
        lines += wrap.wrap(section["summary"])
        width = max([len(i["label"]) for i in section["items"]] or [0])
        for item in section["items"]:
            mark = _MARK.get(item.get("status"), "") if item.get("status") in ("watch", "problem") else ""
            lines.append(("        %s  %s  %s" % (item["label"].ljust(width), item["text"], mark)).rstrip())
        for item in section["items"]:
            if item.get("status") in ("watch", "problem") and item.get("rule"):
                lines += textwrap.wrap("Rule of thumb: %s." % item["rule"], width=100,
                                       initial_indent="        ", subsequent_indent="        ")
        if section["key"] == "transactions" and section["data"]:
            for trx in section["data"]["transactions"][:5]:
                lines.append("        trx %s%s, %s%s%s" % (
                    trx["trx_id"], " (connection %s)" % trx["connection_id"] if trx["connection_id"] else "",
                    "active %s" % _duration_text(trx["active_s"]) if trx["active_s"] is not None else trx["state"],
                    ", LOCK WAIT %s" % _duration_text(trx["wait_s"]) if trx["lock_wait"] and trx["wait_s"] is not None
                    else ", LOCK WAIT" if trx["lock_wait"] else "",
                    ": " + " ".join(trx["statement"].split())[:70] if trx["statement"] else ""))
        lines.append("")
    return "\n".join(lines)
