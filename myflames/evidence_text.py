"""Plain-text rendering of watch reports and of saved investigation evidence."""
import json

from . import innodb_text as innodb_status, locks_text as locks, sessions_text as sessions
from .server_info import server_label


def format_text(report):
    """Plain-text summary of a ``watch-1.0`` report."""
    if not isinstance(report, dict):
        return "Watch snapshot unavailable.\n"
    head = server_label(report)
    if report.get("read_at"):
        head += " at %s" % report["read_at"]
    lines = [head]
    tr = report.get("threads_running")
    lines.append("  Threads running: %s" % (tr if tr is not None else "unknown"))
    stmt = report.get("longest_statement")
    if isinstance(stmt, dict) and stmt.get("id") is not None:
        who = stmt.get("user") or "?"
        db = (" on %s" % stmt["db"]) if stmt.get("db") else ""
        lines.append("  Longest statement: connection %s (%s%s), %s s" % (
            stmt["id"], who, db, stmt.get("seconds")))
    else:
        lines.append("  Longest statement: none")
    wait = report.get("longest_lock_wait")
    errors = report.get("errors") if isinstance(report.get("errors"), dict) else {}
    if isinstance(wait, dict) and wait.get("id") is not None:
        lines.append("  Longest row lock wait: connection %s, waiting %s s" % (
            wait["id"], wait.get("seconds")))
    elif errors.get("longest_lock_wait"):
        lines.append("  Longest row lock wait: not read")
    else:
        lines.append("  Longest row lock wait: none")
    waiting = report.get("longest_waiting_statement")
    if isinstance(waiting, dict) and waiting.get("id") is not None:
        lines.append("  Statement waiting for a metadata or table lock: connection %s (%s), running %s s" % (
            waiting["id"], waiting.get("state") or "?", waiting.get("seconds")))
    for note in report.get("notes") or []:
        lines.append("  Note: %s" % note)
    return "\n".join(lines) + "\n"


def format_evidence_text(kind, data):
    """Format a report dict with the matching module's ``format_text`` helper.

    A report the module cannot format (an older or partial report) is shown
    as its JSON, so an evidence item with data never has empty text.
    """
    if not isinstance(data, dict):
        return ""
    formatters = {"sessions": sessions.format_text, "innodb": innodb_status.format_text,
                  "locks": locks.format_text, "watch": format_text}
    text = ""
    try:
        if kind in formatters:
            text = formatters[kind](data)
    except Exception:
        text = ""
    if not text or not text.strip():
        text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return text
