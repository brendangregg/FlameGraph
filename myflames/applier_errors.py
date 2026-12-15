"""Rule for which replication applier error text is shown or hidden."""
import re

from . import dbops

_COORDINATOR_SUMMARY = ("Coordinator stopped because there were error(s) in the worker(s). "
                        "The most recent failure being: ")
_WORKER_FAILURE = re.compile(
    r"Worker ([0-9]+) failed executing transaction '([^']+)'"
    r"(?: at (?:source|master) log ([^\s,]+), end_log_pos ([0-9]+))?"
    r"(?=; |\. See error log|\Z)")
_ROW_TABLE_HEAD = re.compile(r"Could not execute \S+ event on table ")
_ROW_TABLE_END = re.compile(r";(?= |\Z)")
_ROW_EVENT_TAIL = re.compile(r"; the event's (?:source|master) log ([^\s,]+), end_log_pos ([0-9]+)\Z")
_QUERY_DB_MARKER = "' on query. Default database: '"
_QUERY_SQL_MARKER = "'. Query: '"
_ERROR_PARTS_MAX_CHARS = 4096
_MAX_SERVER_ERRMSG_BYTES = 1023
# MySQL byte-cuts at 1,024 bytes (sql/rpl_reporting.cc:174,
# sql/rpl_reporting.h:42). Performance Schema keeps the well-formed prefix
# (sql-common/sql_string.cc:860), which can be only 1,020 UTF-8 bytes.
# Reaching this threshold warns of a possible cut, not a proven truncation.
_POSSIBLY_CUT_ERRMSG_BYTES = 1020
_QUERY_ERROR = re.compile(r"Error '(.*?)' on query\. Default database: '(.*?)'\. Query: '(.*)\Z", re.S)
_ROW_ERROR = re.compile(
    r"(.*?)"
    r"(?:, Error_code:|; the event's (?:source|master) log |\Z)", re.S)

#: ER_WRONG_VALUE_FOR_VAR and ER_PARSE_ERROR echo the rejected value or the
#: statement near the error (the same rule as sessions._ECHO_ERRNOS).
_ECHO_ERRNOS = (1231, 1064)
#: Shown, after the error number, in place of server text that may repeat a
#: credential. Worded to be true for every reason the text is hidden: a
#: statement that carried a credential, and an echo error whose statement was
#: cut or is a row event (redaction cannot tell what it repeats).
TEXT_HIDDEN = "The server's text is not shown because it may repeat a credential."


def _echo_hidden(message, errno):
    """True when the server text may repeat a credential redaction cannot
    find, so only the error number and TEXT_HIDDEN are shown. For any error
    number (the rule of Sessions and AuditTrail.complete): the statement it
    quotes carried a credential, or a text not split into a statement holds
    one (the "different errors" forms carry the replica's own error under
    another number, FEDERATED 1432 and 1433 quote the connection string).
    For an echo error (1064, 1231): also a statement that is missing (a row
    event) or cut. The coordinator summary is server-built and exempt."""
    if not message or message.startswith(_COORDINATOR_SUMMARY):
        return False
    parts = error_parts(message)
    statement = parts["statement"]
    quoted = message if statement is None else statement
    if dbops.redact(quoted) != quoted:
        return True
    return errno in _ECHO_ERRNOS and (statement is None or parts["statement_cut"])


def _hidden_message(errno):
    """``ERROR <n>: `` and TEXT_HIDDEN (TEXT_HIDDEN alone without a number)."""
    if isinstance(errno, int) and not isinstance(errno, bool) and errno > 0:
        return "ERROR %d: %s" % (errno, TEXT_HIDDEN)
    return TEXT_HIDDEN


def _shown(text):
    """Server text for display: dbops.redact, None stays None."""
    return dbops.redact(text) if text else text


def _shown_message(message, errno):
    """A whole applier error message for display."""
    if message and _echo_hidden(message, errno):
        return _hidden_message(errno)
    return _shown(message)


def display_error(message, errno=None):
    """A replication error message for display in any view (Full analysis,
    the Cluster view's channels and workers): dbops.redact, or only the error
    number and TEXT_HIDDEN for a text that may repeat a credential."""
    return _shown_message(message, errno) if isinstance(message, str) else message


def _row_error_boundary(cause, relay_tables=()):
    """Display-only table and reason boundary; Table_map names disambiguate '; '."""
    head = _ROW_TABLE_HEAD.match(cause)
    if head is None:
        return None, None
    start = head.end()
    # The server prints unquoted db.table. Prefer the longest exact relay
    # name, since a shorter table name can end at an internal '; ' too.
    matches = [name for name in relay_tables if name and cause.startswith(name + ";", start)
               and (start + len(name) + 1 == len(cause) or cause[start + len(name) + 1] == " ")]
    if matches:
        table = max(matches, key=len)
        end = start + len(table) + 1
    else:
        boundary = _ROW_TABLE_END.search(cause, start)
        if boundary is None or boundary.start() == start:
            return None, None
        table = cause[start:boundary.start()]
        end = boundary.end()
    return table, end + (1 if cause[end:end + 1] == " " else 0)


def _error_details(message, relay_tables=()):
    """``(table, end_log_pos, log_file)`` from server-built parts of an applier error."""
    message = message or ""
    too_long = len(message) > _ERROR_PARTS_MAX_CHARS
    head = message[:_ERROR_PARTS_MAX_CHARS] if too_long else message
    table, end_pos, log_file = None, None, None
    if head.startswith(_COORDINATOR_SUMMARY):
        summary = _WORKER_FAILURE.match(head, len(_COORDINATOR_SUMMARY))
        if summary and summary.group(3) and summary.group(4):
            log_file = summary.group(3)
            end_pos = int(summary.group(4)) or None
        return None, end_pos, log_file
    worker = _WORKER_FAILURE.match(head)
    if worker:
        if worker.group(3) and worker.group(4):
            log_file = worker.group(3)
            end_pos = int(worker.group(4)) or None
        cause = head[worker.end():]
        if cause.startswith("; "):
            cause = cause[2:]
        else:
            return None, end_pos, log_file
    else:
        cause = head
    table, _reason_start = _row_error_boundary(cause, relay_tables)
    if (not too_long and log_file is None and end_pos is None
            and cause.startswith("Could not execute ")
            and len(head.encode("utf-8")) < _MAX_SERVER_ERRMSG_BYTES):
        tail = _ROW_EVENT_TAIL.search(cause)
        if tail:
            log_file = tail.group(1)
            end_pos = int(tail.group(2)) or None
    return table, end_pos, log_file


def error_parts(message, relay_tables=()):
    """Extract the cause and query from an applier message without parsing SQL."""
    message = message or ""
    too_long = len(message) > _ERROR_PARTS_MAX_CHARS
    head = message[:_ERROR_PARTS_MAX_CHARS] if too_long else message
    table, end_pos, _log_file = _error_details(message, relay_tables)
    parts = {"reason": None, "database": None, "statement": None,
             "statement_cut": too_long or len(head.encode("utf-8")) >= _POSSIBLY_CUT_ERRMSG_BYTES,
             "table": table, "end_log_pos": end_pos}
    if head.startswith(_COORDINATOR_SUMMARY):
        return parts
    worker = _WORKER_FAILURE.match(head)
    cause = head[worker.end():] if worker else head
    if worker and cause.startswith("; "):
        cause = cause[2:]
    if too_long:
        parts["reason"] = cause or None
        return parts
    ambiguous = cause.count(_QUERY_DB_MARKER) > 1 or cause.count(_QUERY_SQL_MARKER) > 1
    query = None if ambiguous else _QUERY_ERROR.fullmatch(cause)
    if query:
        reason, database, statement = query.groups()
        closed = statement.endswith("'")
        parts.update(reason=reason or None, database=database or None,
                     statement=statement[:-1] if closed else statement,
                     statement_cut=parts["statement_cut"] or not closed)
    elif ambiguous:
        parts["reason"] = cause or None
    else:
        _table, reason_start = _row_error_boundary(cause, relay_tables)
        row = _ROW_ERROR.match(cause, reason_start) if reason_start is not None else None
        parts["reason"] = (row.group(1) if row else cause) or None
    return parts
