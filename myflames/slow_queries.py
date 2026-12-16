"""mysql.slow_log as a Query digest source (``slow-log-1.0``).

The rows of the slow log table inside a time range, summed by statement
fingerprint exactly like a slow log file (slowlog.py), with the same report.
Read-only: one context SELECT and one bounded SELECT of the table, both
tagged so myflames' own reads are left out of later reports.

Verified against server source (mysql-server and mariadb-server checkouts):

* MySQL stores ``current_utime`` (taken when the statement is logged, after it
  ended) in start_time (Log_to_csv_event_handler::log_slow, sql/log.cc);
  MariaDB stores the statement's start (LOGGER::slow_log_print passes
  thd->start_time, sql/log.cc).
* start_time is a TIMESTAMP(6) of a CSV table, which stores text: each row's
  digits are in the time zone of the session that ran the logged statement
  (Field_timestampf val_str, storage/csv/ha_tina.cc), and every reader gets the
  same digits. The range compares those digits; the report names this
  session's zone and says that applications setting their own differ.
* MySQL 8.0.28 and later log a statement whose whole time exceeds
  long_query_time; 5.7 and 8.0 before 8.0.28 count the time after tables are
  locked (utime_after_lock, sql/sql_class.h); MariaDB counts after locks too
  and logs at or above the threshold (sql/sql_class.h).
* query_time and lock_time are TIME(6); sql_text is a MEDIUMBLOB on MySQL and
  MEDIUMTEXT on MariaDB (MySQL scripts/mysql_system_tables.sql; MariaDB
  scripts/mariadb_system_tables.sql). LEFT and CHAR_LENGTH count bytes of
  the blob and characters of the text alike, so the cut check uses both.
* With the default CSV engine the table has no index, so every read scans it.
"""
import datetime
import math
import re

from . import dbops, read_cancel, slowlog
from .connector import ConnectorError, unescape_mysql
from .perf_common import _server, conn_identity, denied, reason, text_rows
from .server_info import detect_flavor, server_version_tuple

TAG = "/*myflames:slow_log*/ "
#: Rows read per report (the newest in the range).
MAX_ROWS = 20000
#: sql_text read per row (bytes of MySQL's blob, characters of MariaDB's
#: text); a longer statement is marked cut.
TEXT_CHARS = 8192
#: Output one read may produce: the client is stopped at
#: connector.MAX_STDOUT_BYTES (64 MiB), so long statements read fewer rows.
READ_BUDGET = 40 * 1024 * 1024
#: Server execution limit for each table scan, in milliseconds.
READ_LIMIT_MS = 120000
#: Seconds added above each server execution limit for the client timeout,
#: so the server stops a scan before the client process is killed.
READ_TIMEOUT_MARGIN_S = 10
#: Estimated output of one row besides its text, and the worst growth of the
#: text (four bytes a character, each byte escaped by the client).
ROW_BYTES = 512
TEXT_GROWTH = 2

_CONTEXT_SQL = ("SELECT DATE_FORMAT(NOW(6), '%Y-%m-%d %H:%i:%s.%f'), @@session.time_zone, @@system_time_zone, "
                "TIMESTAMPDIFF(MINUTE, UTC_TIMESTAMP(), NOW()), @@global.log_output, @@global.slow_query_log, "
                "@@global.long_query_time")
# Always true for every row (including NULL) and kept by MySQL 8.0.16+/8.4/9.x
# (remove_eq_conds, fold_condition) and MariaDB, so MySQL 8.0+ wraps the CSV
# TableScanIterator in FilterIterator (which checks thd->killed per row, unlike
# AggregateIterator over TableScanIterator).
_SCAN_FILTER = "IF(thread_id = 1, 1, 1) = 1"
_SPAN_SQL = ("SELECT DATE_FORMAT(MIN(start_time), '%Y-%m-%d %H:%i:%s.%f'), "
             "DATE_FORMAT(MAX(start_time), '%Y-%m-%d %H:%i:%s.%f'), COUNT(*) "
             "FROM mysql.slow_log AS s WHERE " + _SCAN_FILTER)
# Match MySQL 3024 and MariaDB 1969 by number (MariaDB 12.2.2 changed the 1969
# message text). MySQL 5.7.7-8.0.18 report a MAX_EXECUTION_TIME hit inside
# filesort as ER_FILSORT_ABORT (1028) wrapping the execution-time message.
_LIMIT_ERROR = re.compile(
    r"\bERROR\s+(?:3024|1969)\b|\bERROR\s+1028\b.*maximum\s+statement\s+execution\s+time",
    re.IGNORECASE,
)
_TIME = re.compile(r"^(-)?(\d+):(\d{2}):(\d{2})(?:\.(\d{1,6}))?$")
_USER_HOST = re.compile(r"^(?P<priv>[^\[]*)\[(?P<user>[^\]]*)\] @ (?P<host>[^\[]*?) ?\[(?P<ip>[^\]]*)\]")


def check_request(range_from=None, range_to=None, order="total", limit=slowlog.DEFAULT_LIMIT, user=None,
                  database=None, quick=None):
    """Validate a request before connecting; returns the range keys."""
    slowlog.check_options(order, limit, user, database)
    if quick not in (None, "hour", "day", "today"):
        raise ValueError("Choose Last hour, Last 24 hours or Today.")
    if quick is not None:
        if range_from not in (None, "") or range_to not in (None, ""):
            raise ValueError("Choose a quick range or From and To, not both.")
        return None, None
    return slowlog.check_range(range_from, range_to)


def _quick_bounds(quick, now):
    """Resolve wall-clock digits without applying this computer's time zone."""
    try:
        anchor = datetime.datetime.strptime(now, "%Y-%m-%d %H:%M:%S.%f")
        if quick == "today":
            start = anchor.replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            start = anchor - datetime.timedelta(seconds=3600 if quick == "hour" else 86400)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("The server time could not be read, so a quick range cannot be used. Enter From and To.")
    return (slowlog.normalize_bound(start.strftime("%Y-%m-%d %H:%M:%S.%f")),
            slowlog.normalize_bound(anchor.strftime("%Y-%m-%d %H:%M:%S.%f"), end=True))


def _limited_select(sql, engine, version_tuple, read_limit_ms):
    """Limit only table reads; the cheap context SELECT keeps its own clock.

    MySQL's MAX_EXECUTION_TIME hint first appears in the 5.7.7 lexer and
    takes milliseconds. MariaDB's max_statement_time takes decimal seconds
    (sql/sys_vars.cc), scoped to this statement rather than the session.
    """
    if engine == "mariadb":
        seconds = ("%d.%03d" % divmod(read_limit_ms, 1000)).rstrip("0").rstrip(".")
        return "SET STATEMENT max_statement_time=%s FOR %s" % (seconds, sql)
    if tuple(version_tuple or ()) >= (5, 7, 7):
        return "SELECT /*+ MAX_EXECUTION_TIME(%d) */ %s" % (read_limit_ms, sql[len("SELECT "):])
    return sql


def _is_limit_error(text):
    return bool(_LIMIT_ERROR.search(text or ""))


def _limit_message(read_limit_ms):
    return ("The read stopped after %s s. mysql.slow_log has no index, so each read scans the whole table: "
            "a narrower range shortens the sort, not the scan. For a large table, read the slow log file instead."
            % ("%g" % (read_limit_ms / 1000.0)))


def _scan_rows(conn, sql, read_limit_ms):
    """Run one table-scanning read with enough client timeout for the server limit."""
    min_timeout = int(math.ceil(read_limit_ms / 1000.0)) + READ_TIMEOUT_MARGIN_S
    current = getattr(conn, "query_timeout", None)
    if isinstance(current, (int, float)) and not isinstance(current, bool) and current < min_timeout:
        text = conn.run(TAG + sql, extra_flags=["--comments"], timeout=min_timeout)
        return [[unescape_mysql(c) for c in line.split("\t")]
                for line in text.split("\n") if line]
    return text_rows(conn, sql, TAG)


def time_micros(text):
    """A TIME value ("00:00:01.000123", "838:59:59") in microseconds, or None."""
    m = _TIME.match((text or "").strip())
    if not m or m.group(1):
        return None
    seconds = int(m.group(2)) * 3600 + int(m.group(3)) * 60 + int(m.group(4))
    return seconds * 1000000 + int((m.group(5) or "0").ljust(6, "0"))


def _null(cell):
    return None if cell is None or cell == "NULL" else cell


def _offset_text(minutes):
    sign = "-" if minutes < 0 else "+"
    minutes = abs(minutes)
    return "%s%02d:%02d" % (sign, minutes // 60, minutes % 60)


def _clock(time_zone, system_zone, offset_minutes):
    zone = "time_zone=%s" % (time_zone or "unknown")
    if (time_zone or "").upper() == "SYSTEM" and system_zone:
        zone += ", system time zone %s" % system_zone
    each = (" Each row keeps the time zone of the session that ran the statement: a client that sets its own "
            "time_zone logs in that zone.")
    if offset_minutes is None:
        return {"kind": "server", "label": "Server time", "offsets": [],
                "text": "Times are as the server wrote them; this session's zone is %s.%s" % (zone, each)}
    offset = _offset_text(offset_minutes)
    label = "UTC" if offset_minutes == 0 else "UTC" + offset
    return {"kind": "server", "label": "Server time (%s)" % label, "offsets": [offset],
            "text": "Times are as the server wrote them; this session's zone is %s, now %s.%s" % (zone, label, each)}


def _threshold_sentence(engine, version_tuple, seconds):
    """When the server logs a statement, as its own source compares it."""
    if engine == "mariadb":
        return ("MariaDB logs a statement whose time after its tables are locked is at least long_query_time "
                "(%s s)." % seconds)
    if isinstance(version_tuple, (tuple, list)) and (0, 0, 0) < tuple(version_tuple)[:3] < (8, 0, 28):
        return ("This MySQL version logs a statement whose time after its tables are locked exceeds "
                "long_query_time (%s s); waits for table locks are not counted." % seconds)
    return "MySQL logs a statement whose whole time, lock waits included, exceeds long_query_time (%s s)." % seconds


def _rows_that_fit(sizes, max_rows):
    """How many of the newest rows (their text's byte lengths, newest first)
    fit READ_BUDGET; at least one, at most *max_rows*."""
    used, fit = 0, 0
    for size in sizes[:max_rows]:
        length = int(size) if size and str(size).isdigit() else TEXT_CHARS * 4
        used += ROW_BYTES + length * TEXT_GROWTH
        if fit and used > READ_BUDGET:
            break
        fit += 1
    return max(fit, 1) if sizes else max_rows


def slow_log_table_report(conn, range_from=None, range_to=None, user=None, database=None, order="total",
                          limit=slowlog.DEFAULT_LIMIT, max_rows=MAX_ROWS, quick=None, read_limit_ms=READ_LIMIT_MS,
                          cache=None, refresh=False, profile_id=None):
    """The ``slow-log-1.0`` report of mysql.slow_log rows inside the range."""
    options = locals()
    if cache is not None and profile_id:
        with cache.table_read(profile_id) as generation:
            options['expected_generation'] = generation
            return _slow_log_table_report(**options)
    return _slow_log_table_report(**options)


def _slow_log_table_report(conn, range_from=None, range_to=None, user=None, database=None, order="total",
                          limit=slowlog.DEFAULT_LIMIT, max_rows=MAX_ROWS, quick=None, read_limit_ms=READ_LIMIT_MS,
                          cache=None, refresh=False, profile_id=None, expected_generation=None):
    """The ``slow-log-1.0`` report of mysql.slow_log rows inside the range."""
    low, high = check_request(range_from, range_to, order, limit, user, database, quick)
    if isinstance(read_limit_ms, bool) or not isinstance(read_limit_ms, int) or not 1 <= read_limit_ms <= 4294967295:
        raise ValueError("Choose a read limit from 1 to 4294967295 ms.")
    if cache is None:
        engine, version, version_tuple, _ = _server(conn, TAG)
    else:
        # Reuse the connector's cached metadata accessors, including its normal
        # discovery when first opened. No performance_schema probe is needed.
        version = conn.server_version()
        comment_reader = getattr(conn, 'server_version_comment', None)
        comment = comment_reader() if callable(comment_reader) and detect_flavor(version) != 'mariadb' else ''
        engine, version_tuple = detect_flavor(version, comment), server_version_tuple(version)
    context_sql = _CONTEXT_SQL
    if cache is not None:
        context_sql += ", @@hostname, @@port" if engine == 'mariadb' else ", @@server_uuid"
    read_cancel.check()
    try:
        context = text_rows(conn, context_sql, TAG)
    except ConnectorError:
        context = []
    row = list(context[0]) + [None] * 9 if context else [None] * 9
    now, time_zone, system_zone, offset, log_output, enabled, long_query = (_null(c) for c in row[:7])
    if quick is not None:
        low, high = _quick_bounds(quick, now)
    try:
        offset_minutes = int(offset) if offset is not None else None
    except ValueError:
        offset_minutes = None
    identity = conn_identity(conn, engine, version)
    ssh_host = getattr(conn, 'ssh_host', None) or None
    ssh_port = (getattr(conn, 'ssh_port', None) or None) if ssh_host else None
    cache_identity = dict(
        identity,
        engine=engine,
        host=getattr(conn, 'host', None),
        port=getattr(conn, 'port', None),
        user=getattr(conn, 'user', None) or None,
        ssh_host=ssh_host,
        ssh_port=ssh_port,
    )
    if engine == 'mariadb':
        hostname, port = _null(row[7]), _null(row[8])
        server_id = '%s:%s' % (hostname.lower().rstrip('.'), port) if hostname and port else None
        cache_identity['server_address'] = server_id
    else:
        server_id = _null(row[7])
        cache_identity['server_uuid'] = server_id.lower() if server_id else None
    metadata = dict(engine=engine, server_version=version, flavor=identity.get('flavor'),
                    server_product=identity.get('server_product'), anchor=now,
                    clock=_clock(time_zone, system_zone, offset_minutes))
    if cache is not None and profile_id and server_id and not refresh:
        report = cache.table_report(profile_id, low, high, user, database, order, limit,
                                    identity=cache_identity, quick=quick, extra_notes=[], **metadata)
        if report is not None:
            report['notes'] = _context_notes(engine, version_tuple, log_output, enabled, long_query,
                                             report['source']['rows_read'] == 0) + report['notes']
            read_cancel.check()
            return report
    # No text filter: a /*myflames: comment is ordinary statement text that
    # any client can write, so it never leaves a row out.
    where = []
    if low:
        where.append("start_time >= '%s'" % low)
    if high:
        where.append("start_time <= '%s'" % high)
    condition = " AND ".join(where) or _SCAN_FILTER
    try:
        span = _scan_rows(conn, _limited_select(_SPAN_SQL, engine, version_tuple, read_limit_ms), read_limit_ms)
        span_rows = _null((list(span[0]) + [None] * 3)[2]) if span else None
        fit = max_rows
        if not (span_rows and str(span_rows).isdigit()
                and int(span_rows) * (ROW_BYTES + TEXT_CHARS * 4 * TEXT_GROWTH) <= READ_BUDGET):
            # Long statements could pass the client's output limit: read the
            # length of each row's text first (a small read) and take the
            # newest rows that fit.
            size_sql = ("SELECT OCTET_LENGTH(CONVERT(LEFT(sql_text, %d) USING utf8mb4)) FROM mysql.slow_log "
                        "WHERE %s ORDER BY start_time DESC LIMIT %d" % (TEXT_CHARS, condition, max_rows + 1))
            sizes = _scan_rows(conn, _limited_select(size_sql, engine, version_tuple, read_limit_ms), read_limit_ms)
            fit = _rows_that_fit([_null(r[0]) if r else None for r in sizes], max_rows)
        sql = ("SELECT DATE_FORMAT(start_time, '%%Y-%%m-%%d %%H:%%i:%%s.%%f'), user_host, query_time, lock_time, "
               "rows_sent, rows_examined, db, thread_id, CHAR_LENGTH(sql_text), "
               "CONVERT(LEFT(sql_text, %d) USING utf8mb4) FROM mysql.slow_log WHERE %s ORDER BY start_time DESC LIMIT %d"
               % (TEXT_CHARS, condition, fit + 1))
        rows = _scan_rows(conn, _limited_select(sql, engine, version_tuple, read_limit_ms), read_limit_ms)
    except ConnectorError as exc:
        # ConnectorError retains the mysql client's ERROR number in its text;
        # it has no numeric errno attribute. Do not mistake other failures
        # (including a transport timeout or a non-timeout 1028) for a server
        # execution limit.
        if _is_limit_error(reason(exc)):
            raise ValueError(_limit_message(read_limit_ms))
        if denied(exc):
            raise ValueError("This user cannot read mysql.slow_log. Grant it with: "
                             "GRANT SELECT ON mysql.slow_log TO <user>;")
        raise ValueError("Could not read mysql.slow_log: " + reason(exc))
    capped = len(rows) > fit
    rows = rows[:fit]
    stats = slowlog.ParseStats()
    aggregator = slowlog.Aggregator(low, high, user, database)
    entries = []
    malformed = []
    for number, cells in enumerate(reversed(rows), 1):
        if number % 4096 == 1:
            read_cancel.check()
        cells = list(cells) + [None] * (10 - len(cells))
        start, user_host, query_time, lock_time, sent, examined, db, thread, length, text = \
            (_null(c) for c in cells[:10])
        entry = slowlog.Entry()
        entry.line = None
        entry.time = start[:26] if start else None
        query_us = time_micros(query_time)
        if query_us is None or text is None or not str(text).strip():
            problem = "A row has an unreadable query_time or no sql_text."
            stats.problem(None, problem)
            malformed.append((slowlog.time_key(entry.time), problem))
            continue
        entry.query_us = query_us
        entry.lock_us = time_micros(lock_time)
        for name, value in (("rows_sent", sent), ("rows_examined", examined)):
            if value is not None and str(value).isdigit():
                entry.values[name] = int(value)
        m = _USER_HOST.match(user_host or "")
        if m:
            entry.user = m.group("user").strip() or m.group("priv").strip() or None
            entry.host = m.group("host").strip() or m.group("ip").strip() or None
        entry.db = db or None
        entry.thread_id = int(thread) if thread and str(thread).isdigit() else None
        text = str(text).strip()
        if text.endswith(";"):
            text = text[:-1].rstrip()
        entry.text = text
        entry.truncated = bool(length and str(length).isdigit() and int(length) > TEXT_CHARS)
        if entry.truncated:
            stats.truncated += 1
        stats.entries += 1
        if entry.time is not None:
            stats.zones[None] += 1
        aggregator.add(entry)
        if cache is not None:
            entries.append(entry)
    span_row = list(span[0]) + [None] * 3 if span else [None] * 3
    stats.first, stats.last = _null(span_row[0]), _null(span_row[1])
    table_rows = _null(span_row[2])
    notes = _context_notes(engine, version_tuple, log_output, enabled, long_query, not rows)
    if capped:
        notes.append("Only the newest %s rows in the range were read%s%s. Narrow the range to see earlier ones."
                     % ("{:,}".format(fit),
                        " (their statements' text fills what one read may return)" if fit < max_rows else "",
                        "; the User and Database choices apply to those rows" if user is not None or database is not None
                        else ""))
    source = {"kind": "table", "table": "mysql.slow_log", "rows": int(table_rows) if table_rows and
              str(table_rows).isdigit() else None, "rows_read": len(rows), "capped": capped,
              "kind_name": "mysql.slow_log"}
    report = slowlog.build_report(aggregator, stats, source, order, limit, extra_notes=notes, **metadata)
    report["range"]["quick"] = quick
    read_cancel.check()
    if cache is not None:
        if not profile_id:
            report['cache'] = cache._result('off')
        elif not server_id:
            report['cache'] = cache._result('unavailable')
            report['cache']['line'] = 'The server identity could not be read. The read was not cached.'
        else:
            try:
                store_high = slowlog.normalize_bound(now) if now else None
            except ValueError:
                store_high = None
            if store_high is None:
                report['cache'] = cache._result('unavailable')
            else:
                store_high = min(high, store_high) if high is not None else store_high
                if low is not None and low > store_high:
                    report['cache'] = cache._result('unavailable')
                else:
                    held = [entry for entry in entries if entry.time is None or
                            slowlog.time_key(entry.time) <= store_high]
                    held_problems = [p for p in malformed if p[0] is None or p[0] <= store_high]
                    redacted = _redact_table_entries(held)
                    if redacted is None:
                        report['cache'] = cache._result('unavailable')
                    else:
                        report['cache'] = cache.table_store(
                            profile_id, redacted, stats, source, low, store_high, identity=cache_identity,
                            oldest=stats.first, capped=capped, malformed=held_problems,
                            stats_exact=(high == store_high), expected_generation=expected_generation,
                            replace_untimed=(low is None and high is None), **metadata)
    return report


def _redact_table_entries(entries):
    """Redact SQL credential clauses before entries are stored on disk.

    Uses dbops.redact (the same redactor build_report applies) with per-text
    memoization and fails closed (returns None) on unexpected errors so raw
    credentials are never written to the table cache.
    """
    seen = {}
    for index, entry in enumerate(entries, 1):
        if index % 1024 == 1:
            read_cancel.check()
        text = entry.text
        if text is None:
            continue
        redacted = seen.get(text)
        if redacted is None:
            try:
                redacted = dbops.redact(text)
            except Exception:
                return None
            if not isinstance(redacted, str):
                return None
            seen[text] = redacted
        entry.text = redacted
    return entries


def _context_notes(engine, version_tuple, log_output, enabled, long_query, empty):
    """Context changes on every Run, including a cache hit."""
    notes = []
    if empty and log_output and "TABLE" not in str(log_output).upper():
        notes.append("The server writes its slow log to %s (log_output), not to this table. Open the log file "
                     "instead: choose Slow log file as the source." % log_output)
    if enabled is not None and str(enabled).upper() in ("0", "OFF"):
        notes.append("The slow query log is off (slow_query_log=OFF): the table gets no new rows.")
    try:
        threshold = float(long_query) if long_query is not None else None
    except ValueError:
        threshold = None
    if threshold:
        notes.append("%s Sessions can set their own threshold, and log_queries_not_using_indexes adds faster "
                     "statements." % _threshold_sentence(engine, version_tuple, "%g" % threshold))
    return notes
