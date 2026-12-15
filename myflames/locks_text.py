"""Plain-text rendering of a lock report."""


def _same_name(a, b):
    return a is not None and b is not None and (a == b or a.casefold() == b.casefold())


DDL_LIKELY_MAX = 20


def _edge_wait(edge):
    """Seconds waited: the lock wait start when known, else the statement's running time."""
    return edge.get("wait_s") if edge.get("wait_s") is not None else edge.get("statement_s")


def _one_line(text, width):
    text = " ".join((text or "").split())
    return text if len(text) <= width else text[:width - 1] + "…"


def _secs(value):
    if value is None:
        return "?"
    value = float(value)
    if value >= 3600:
        return "%dh%02dm" % (value // 3600, (value % 3600) // 60)
    if value >= 60:
        return "%dm%02ds" % (value // 60, value % 60)
    return "%ds" % value


def _who(n):
    if n.get("connection_id"):
        name = "connection %d" % n["connection_id"]
    else:
        name = "transaction %s (no session)" % n.get("trx_id")
    extra = [x for x in (n.get("user") and "%s@%s" % (n["user"], n.get("host") or "?"), n.get("db")) if x]
    return name + (" (%s)" % ", ".join(extra) if extra else "")


def _rows(count):
    """'1 row', '2,500 rows', '? rows'."""
    if count is None:
        return "? rows"
    return "%s row%s" % ("{:,}".format(count), "" if count == 1 else "s")


def _lock_text(lock):
    if not lock:
        return "?"
    where = ".".join(x for x in (lock.get("schema"), lock.get("table")) if x) or "?"
    if lock.get("lock_type") == "RECORD":
        data = lock.get("lock_data")
        return "%s (%s) on %s index %s%s" % (lock.get("mode"), lock.get("mode_label"), where,
                                              lock.get("index") or "?",
                                              " [%s]" % _one_line(data, 40) if data else "")
    return "%s (%s) on %s" % (lock.get("mode"), lock.get("mode_label") or lock.get("lock_type"), where)


def _tree_lines(node, depth, out):
    pad = "  " * depth
    if depth == 0:
        head = "%s%s ROOT BLOCKER" % (pad, _who(node).upper()[:1] + _who(node)[1:])
        if node.get("cycle"):
            head += " (in a wait cycle)"
        out.append(head + ", blocks %d" % node.get("blocked_count", 0))
    else:
        for e in node.get("waits_for") or []:
            lock = e["lock"]
            if e["kind"] == "metadata":
                what = "metadata %s on %s %s" % (lock.get("lock_type"), lock.get("object_type"),
                                                 ".".join(x for x in (lock.get("schema"), lock.get("table")) if x))
                if e["reason"] == "queued":
                    what += " (queued behind a waiting request)"
            else:
                what = "row lock " + _lock_text(lock)
            seconds = _secs(_edge_wait(e)) if _edge_wait(e) is not None else "?"
            if e.get("wait_s") is None and e.get("statement_s") is not None:
                seconds = "~" + seconds
            out.append("%s└─ %s waits %s for %s" % (pad[:-2], _who(node), seconds, what))
            break
    detail = pad + "   "
    if node.get("trx_id"):
        parts = ["trx %s" % node["trx_id"]]
        if node.get("trx_state"):
            parts.append(node["trx_state"])
        if node.get("trx_age_s") is not None:
            parts.append("open " + _secs(node["trx_age_s"]))
        if node.get("rows_locked") is not None:
            parts.append("%d rows locked" % node["rows_locked"])
        out.append(detail + ", ".join(parts))
    if node.get("idle_in_transaction"):
        out.append("%sidle in transaction for %s (command Sleep)" % (detail, _secs(node.get("time_s"))))
    if node.get("query"):
        out.append("%srunning: %s" % (detail, _one_line(node["query"], 100)))
    elif node.get("last_statement"):
        out.append("%slast statement: %s" % (detail, _one_line(node["last_statement"], 100)))
    if node.get("kill"):
        kill = node["kill"]
        if not node.get("xa_prepared"):
            out.append("%sto end it yourself: %s" % (detail, " or ".join(
                x for x in (kill.get("query"), kill.get("connection")) if x)))
        if node.get("xa_prepared"):
            xa = node["xa_prepared"]
            out.append("%sprepared XA transaction: ending the session releases nothing; end it with %s" % (
                detail, "%s or %s" % (xa["commit"], xa["rollback"]) if xa.get("xid")
                else "XA COMMIT or XA ROLLBACK"))
        elif node.get("kill_allowed"):
            out.append("%sor with Kill blocker, after a confirmation" % detail)
    if node.get("repeat"):
        out.append("%s(shown above)" % detail)
    if node.get("truncated"):
        out.append("%s(omitted branches: %d)" % (detail, node.get("omitted_branches", 0)))
    for child in node.get("blocked") or []:
        _tree_lines(child, depth + 1, out)


def no_connection_text(engine):
    """What owns a metadata lock that no client connection holds."""
    if engine == "mariadb":
        return "It belongs to a background server thread."
    return ("It belongs to a background server thread, or to a prepared XA transaction that is no longer "
            "attached to a session. XA RECOVER lists prepared XA transactions (it needs XA_RECOVER_ADMIN), "
            "and XA COMMIT 'xid' or XA ROLLBACK 'xid' ends one.")


_PRECISION_HEAD = {"exact": "blocked by", "granted_locks": "sessions holding a lock on the table",
                   "likely": "likely blockers (no metadata lock data; see notes)"}


def _ddl_lines(d, report, out):
    where = ".".join(x for x in (d["schema"], d["table"]) if x) or "?"
    named = ".".join(x for x in (d.get("statement_schema"), d.get("statement_table")) if x)
    wants = " for %s" % d["requested"] if d["requested"] else ""
    if named and d["table"] and not (_same_name(d.get("statement_table"), d["table"])
                                     and _same_name(d.get("statement_schema"), d["schema"])):
        # A foreign key or RENAME also locks other tables (MySQL).
        wants += " on %s" % where
        where = named
    out.append("Connection %d (%s@%s) %s on %s waits ~%s%s: %s" % (
        d["connection_id"], d["user"] or "?", d["host"] or "?", d["kind"], where, _secs(d["wait_s"]),
        wants, _one_line(d["statement"], 90)))
    if not d["blockers"]:
        out.append("  no blocker found%s" % (" (see notes)" if d["precision"] != "exact" else ""))
    else:
        out.append("  %s:" % _PRECISION_HEAD[d["precision"]])
    for b in d["blockers"]:
        if not b["connection_id"]:
            out.append("  - a thread with no client connection (server thread %s)%s" % (
                b.get("ps_thread_id") or "?", ", holds %s" % ", ".join(l["lock_type"] for l in b["locks"])
                if b["locks"] else ""))
            out.append("    " + no_connection_text(report["engine"]))
            continue
        parts = ["connection %d (%s@%s)" % (b["connection_id"], b["user"] or "?", b["host"] or "?")]
        if b["locks"]:
            parts.append("holds %s" % ", ".join("%s%s" % (l["lock_type"], " (%s)" % l["duration"].lower()
                                                           if l.get("duration") else "") for l in b["locks"]))
        if b["reason"] == "queued":
            parts.append("its own request waits ahead of the DDL")
        if b["reason"] == "chain":
            parts.append("blocks connection %d, which the DDL waits for" % b["via"])
        if b["idle_in_transaction"]:
            parts.append("idle in transaction %s" % _secs(b["time_s"]))
        elif b["running"]:
            parts.append("running %s" % _secs(b["time_s"]))
        if b["trx_age_s"] is not None:
            parts.append("transaction open %s" % _secs(b["trx_age_s"]))
        if b["rows_modified"] is not None:
            parts.append("%s changed" % _rows(b["rows_modified"]))
        if b["started_before_ddl"] is True:
            parts.append("started before the DDL")
        elif b["started_before_ddl"] is False:
            parts.append("started after the DDL")
        if b["waits_for"]:
            parts.append("itself waits for connection %s" % ", ".join(str(i) for i in b["waits_for"]))
        out.append("  - " + ", ".join(parts))
        if b["culprit"]:
            out.append("    usual culprit: %s" % (
                "an idle transaction at the start of the chain" if b["reason"] == "chain"
                else "a transaction left open after using the table"))
        if b["statement"]:
            out.append("    running: %s" % _one_line(b["statement"], 100))
        elif b["last_statement"]:
            out.append("    last statement: %s" % _one_line(b["last_statement"], 100))
        if b.get("xa_prepared"):
            xa = b["xa_prepared"]
            out.append("    prepared XA transaction: ending the session releases nothing; end it with %s" % (
                "%s or %s" % (xa["commit"], xa["rollback"]) if xa.get("xid") else "XA COMMIT or XA ROLLBACK"))
        elif b["kill_allowed"]:
            out.append("    end it: Kill blocker in the Locks tab")
        elif b["kill_allowed"] is False:
            out.append("    ending it needs another account (see notes): KILL %d" % b["connection_id"])
    if d["blockers_truncated"]:
        out.append("  (showing the first %d)" % DDL_LIKELY_MAX)
    if d["queued"]:
        out.append("  queued behind it%s: %s" % (
            "" if d["precision"] == "exact" else " (likely)", "; ".join(
                "connection %d %s (%s)" % (q["connection_id"], _one_line(q["statement"], 50) or "?",
                                           _secs(q["wait_s"])) for q in d["queued"][:10])
            + ("; and %d more" % (len(d["queued"]) - 10) if len(d["queued"]) > 10 else "")))


def format_text(report):
    """Human output: DDL waits, blocking tree, transactions, row locks, metadata waits, deadlock."""
    from .text_format import _table
    out = []
    if report.get("ddl_waits"):
        out.append("DDL WAITING FOR A METADATA LOCK")
        for d in report["ddl_waits"]:
            _ddl_lines(d, report, out)
            out.append("")
    if report["scope"] != "deadlock":
        out.append("BLOCKING TREE")
        if report["blocking_tree"]:
            for root in report["blocking_tree"]:
                _tree_lines(root, 0, out)
                out.append("")
        else:
            out.append("No session is waiting for a lock.\n")
        trx = report["transactions"]
        out.append("TRANSACTIONS (%d)" % len(trx))
        if trx:
            rows = [[t["trx_id"] or "?", str(t["connection_id"] or "-"), t["state"] or "?",
                     _secs(t["age_s"]), "idle" if t["idle_in_transaction"] else (t["command"] or "?"),
                     "-" if t["rows_locked"] is None else str(t["rows_locked"]),
                     (t["isolation_level"] or "?").replace("REPEATABLE READ", "RR").replace("READ COMMITTED", "RC"),
                     _one_line(t["current_statement"] or (t["last_statement"] and "last: " + t["last_statement"]) or "", 60) or "-"]
                    for t in trx]
            out.append(_table(["TRX", ">CONN", "STATE", ">AGE", "SESSION", ">ROWS", "ISO", "STATEMENT"], rows).rstrip("\n"))
        elif not report["capabilities"]["transactions"]:
            out.append("Not available (see notes).")
        out.append("")
        locks = report["row_locks"]
        out.append("ROW LOCKS (%d%s)" % (len(locks), ", waits only" if report["capabilities"]["row_locks"] == "waits_only" else ""))
        if locks:
            rows = [[lock["status"] or "?", str(lock["trx_id"]), str(lock["connection_id"] or "-"),
                     ".".join(x for x in (lock["schema"], lock["table"]) if x) or "?",
                     lock["index"] or "-", lock["mode"] or "?", lock["mode_label"] or "",
                     _one_line(lock["lock_data"], 40) if lock["lock_data"] else "-"]
                    for lock in locks]
            out.append(_table(["STATUS", "TRX", ">CONN", "TABLE", "INDEX", "MODE", "MEANING", "LOCK_DATA"], rows).rstrip("\n"))
        out.append("")
        mdl = report["metadata_locks"]["waits"]
        if mdl:
            out.append("METADATA LOCK WAITS (%d)" % len(mdl))
            for w in mdl:
                p = w["waiting"]
                blockers = ", ".join("%s by connection %s%s" % (b["lock"]["short"], b["lock"]["connection_id"] or "?",
                                                               " (queued)" if b["reason"] == "queued" else "")
                                     for b in w["blocked_by"]) or "no conflicting lock found"
                out.append("connection %s waits %s for %s on %s %s; blocked by %s" % (
                    p["connection_id"] or "?", _secs(w["statement_s"]), p["short"], p["object_type"],
                    ".".join(x for x in (p["schema"], p["name"]) if x), blockers))
            out.append("")
    dl = report.get("deadlock")
    if report["scope"] == "deadlock" or dl:
        out.append("LATEST DETECTED DEADLOCK")
        if not dl:
            out.append("None recorded since the server started." if report["capabilities"]["deadlock"]
                       else "Not available (see notes).")
        else:
            out.append("at %s; rolled back transaction (%s)" % (dl["detected_at"] or "?", dl["victim"] or "?"))
            for t in dl["transactions"]:
                out.append("(%d) trx %s, connection %s%s: %s" % (
                    t["n"], t["trx_id"], t["connection_id"], " [VICTIM]" if t["victim"] else "",
                    _one_line(t["statement"], 90) or "?"))
                for lock in t["holds"]:
                    out.append("    holds   %s" % _lock_text(lock))
                if t["waiting_for"]:
                    out.append("    waits   %s" % _lock_text(t["waiting_for"]))
            if report["scope"] == "deadlock":
                out.append("")
                out.append(dl["raw"])
    return "\n".join(out).rstrip("\n") + "\n"
