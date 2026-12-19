"""The shared safety layer for every statement myflames sends that changes server state.

Every write path (``locks.kill_session`` today; the Query editor, variable
changes and replication actions next) goes through the same four parts:

* :func:`classify` reads SQL text and says whether it only reads, writes, or
  is a risky write, with the reasons. It splits scripts into statements the
  way the mysql client does (comments, quoted strings and identifiers under
  both backslash readings, executable comments ``/*! */`` and ``/*M! */``
  whose content is code, ``DELIMITER`` lines), using :func:`lex_sql` for
  every quote and comment boundary. It is a hint:
  a SELECT can call a stored function that writes, and anything myflames
  cannot prove to be a read is classified as a write or a risky write.
* :func:`decide` turns a classification plus the connection's type
  (``production`` or ``development``) and read-only flag into ``refuse``,
  ``confirm`` or ``allow``, with the text to show.
* :func:`privilege_hint` maps an operation to the privileges it needs per
  engine and version and checks them against ``SHOW GRANTS`` (one parser,
  :func:`parse_grants`, for every operation). The server decides; this only
  explains a refusal before it happens.
* The audit trail: :func:`record_attempt` writes a ``pending`` record before a
  statement is sent and :func:`complete` finishes it, so a crash leaves an
  "outcome unknown" record instead of nothing. Declined and refused attempts
  are recorded too (:func:`record_outcome`). Secrets are redacted
  (:func:`redact`) and no password is ever stored. Records live in the
  ``audit`` table of ``~/.myflames/workspace.sqlite3`` (owner-only), kept for
  ``DEFAULT_RETENTION_DAYS`` days unless configured otherwise.

Classification decisions (see docs/DEVELOPER_REFERENCE.md, "Write safety"):

* ``SELECT ... FOR UPDATE``, ``FOR SHARE`` and ``LOCK IN SHARE MODE`` are
  writes (category ``locking_read``): they change no data, but they lock the
  rows they read until the transaction ends and other sessions wait.
* ``SELECT ... INTO OUTFILE | DUMPFILE`` is a write (category ``file``);
  ``INTO @var`` and ``:=`` assign user variables (write, category ``session``).
* ``SET NAMES``, ``SET [SESSION] TRANSACTION ...`` and ``SET SESSION`` of a
  short list of variables that only change how this session reads or shows
  results (:data:`SESSION_READ_VARIABLES`) are reads (category ``session``).
  Any other ``SET SESSION`` and user variable assignment is a write in
  category ``session`` (the lighter, primary tone). Session variables that
  affect replication (:data:`SESSION_RISKY_VARIABLES`, such as
  ``sql_log_bin``) are risky.
* ``CALL``, ``EXECUTE``, ``EXECUTE IMMEDIATE``, ``BEGIN NOT ATOMIC`` and any
  statement myflames does not recognize are risky (category ``unknown``):
  myflames cannot see what they run.
* UPDATE or DELETE without a top-level WHERE, or with an always-true one, is
  risky. With a WHERE, it is risky when the caller passes the key columns of
  the table (``key_columns``) and WHERE compares none of them; without that
  information it is a write and the reason says the key was not checked.
"""
import array
import bisect
import csv
import datetime
import functools
import getpass
import heapq
import io
import json
import re
import sys
import time
import uuid

from .live import DASH_CONTROL
from .server_info import VILLAGESQL_SENSITIVE_VARIABLES, parse_version_tuple
from .workspace_store import CONNECTION_TYPES

KINDS = ("read", "write", "risky")
_RANK = {"read": 0, "write": 1, "risky": 2}
DEFAULT_CONNECTION_TYPE = "production"
ACTIONS = ("allow", "confirm", "refuse")
#: Categories whose writes change only this session or take short row locks:
#: their confirmation uses the lighter, primary tone (db-operations skill, section 6).
LIGHT_CATEGORIES = ("session", "transaction", "locking_read")

#: SET SESSION of these only changes how this session reads or shows results,
#: so it is classified as a read.
SESSION_READ_VARIABLES = frozenset((
    "character_set_client", "character_set_connection", "character_set_results", "collation_connection",
    "time_zone", "lc_time_names", "max_execution_time", "max_statement_time", "sql_select_limit",
    "transaction_isolation", "tx_isolation",
    "div_precision_increment", "group_concat_max_len", "profiling", "profiling_history_size",
    "optimizer_trace", "optimizer_trace_features", "optimizer_trace_limit", "optimizer_trace_offset",
    "optimizer_trace_max_mem_size", "end_markers_in_json", "explain_format", "explain_json_format_version",
    "information_schema_stats_expiry", "optimizer_switch", "optimizer_search_depth", "optimizer_prune_level",
    "eq_range_index_dive_limit", "cte_max_recursion_depth", "max_recursive_iterations",
    "net_read_timeout", "net_write_timeout", "wait_timeout", "interactive_timeout",
    "lock_wait_timeout", "innodb_lock_wait_timeout",
))

#: Session variables that change what reaches the binary log or how the
#: server identifies events: replicas and point-in-time recovery depend on them.
SESSION_RISKY_VARIABLES = {
    "sql_log_bin": "With sql_log_bin off, this session's writes skip the binary log, so replicas and "
                   "point-in-time recovery miss them.",
    "binlog_format": "binlog_format changes how this session's writes are logged for replicas.",
    "binlog_row_image": "binlog_row_image changes what row events carry to replicas.",
    "binlog_row_value_options": "binlog_row_value_options changes what row events carry to replicas.",
    "binlog_annotate_row_events": "binlog_annotate_row_events changes what the binary log records.",
    "binlog_direct_non_transactional_updates": "This changes how non-transactional writes reach the binary log.",
    "pseudo_thread_id": "pseudo_thread_id is meant for replaying binary logs.",
    "pseudo_slave_mode": "pseudo_slave_mode is meant for replaying binary logs.",
    "pseudo_replica_mode": "pseudo_replica_mode is meant for replaying binary logs.",
    "gtid_next": "gtid_next sets the GTID of this session's next transaction by hand, which changes what "
                 "replicas apply.",
    "gtid_seq_no": "gtid_seq_no sets the next GTID sequence number by hand, which changes what replicas apply.",
    "gtid_domain_id": "gtid_domain_id changes the GTID domain of this session's writes.",
    "server_id": "A session server_id changes the origin recorded for this session's writes.",
    "skip_replication": "skip_replication marks this session's writes so replicas set to skip them never apply "
                        "them.",
    "wsrep_on": "wsrep_on off keeps this session's writes from replicating to the other Galera nodes.",
}

#: Session variables myflames sets to protect an editor session (read-only
#: transactions, safe updates): changing them, even for one statement with
#: MariaDB SET STATEMENT, is a write.
SESSION_GUARD_VARIABLES = frozenset(("transaction_read_only", "tx_read_only", "sql_safe_updates"))

AMBIGUOUS_REASON = ("SQL reads differently under NO_BACKSLASH_ESCAPES, ANSI_QUOTES, MariaDB MSSQL mode, "
                    "server versions or client families; all possible readings were classified.")
_IDENT = r"(?:`\d+`|[A-Z_$][A-Z0-9_$]*)"


def sql_mode_flags(sql_mode, engine=None, server_version=None):
    """The lexical flags of a known mode, including server combination names.

    mysql-5.7.44 sql/sys_vars.cc:3794-3839; mysql-8.0.46:4896-4909.
    MariaDB sql/sys_vars.cc:3999-4039 and sql/sql_class.h:168-192.
    None means unknown, not an empty mode. Without version facts this single
    reading includes legacy aliases; lexer_readings also checks modern modes.
    """
    if not isinstance(sql_mode, str):
        return None
    names = {name.strip().upper() for name in sql_mode.split(",")}
    ansi = {"ANSI_QUOTES", "ANSI"}
    version = parse_version_tuple(server_version, leading=True, default=None)
    if engine != "mysql" or version is None or version < (8, 0, 0):
        ansi.update(("ORACLE", "MSSQL", "POSTGRESQL", "DB2", "MAXDB"))
    return {"backslash_escapes": "NO_BACKSLASH_ESCAPES" not in names,
            "ansi_quotes": bool(names & ansi),
            "mssql": engine != "mysql" and "MSSQL" in names}


def oracle_mode(sql_mode, engine):
    """Whether a known MariaDB session uses its PL/SQL stored-program grammar."""
    return engine == "mariadb" and isinstance(sql_mode, str) and "ORACLE" in {
        name.strip().upper() for name in sql_mode.split(",")}


def _synced_mariadb_ansi_quotes(engine, server_ansi_quotes):
    """Expected MariaDB-client ANSI_QUOTES status bit after sync, or None.

    MariaDB servers advertise SERVER_STATUS_ANSI_QUOTES when the mode is active
    (mariadb-11.8.9 sql/sys_vars.cc:4002-4009). MySQL servers never define or
    send that bit (mysql-8.4.0 include/mysql_com.h:838, sql/sys_vars.cc:4710-4718),
    so a MariaDB client talking to MySQL always holds False after sync.
    """
    if engine == "mariadb":
        return bool(server_ansi_quotes)
    if engine == "mysql":
        return False
    return None


def _client_ansi_statuses(family, engine, server_ansi_quotes, synced):
    """Possible client_ansi_quotes readings; single value only when testable."""
    if family == "mysql":
        return (False,)
    if synced:
        expected = _synced_mariadb_ansi_quotes(engine, server_ansi_quotes)
        if expected is not None:
            return (expected,)
    return (False, True)


def lexer_readings(backslash_escapes=None, engine=None, sql_mode=None, server_version=None,
                   client_engine=None, sql=None, client_status_synced=False):
    """Bounded complete readings, never a mixture of independently masked tokens.

    Unknown server facts need all three version-number grammars. Keep the
    actual engine unknown so a guessed dialect cannot authorize a version
    gate. The client family is independent of the server it connects to.
    """
    version = parse_version_tuple(server_version, leading=True, prefer_mariadb=engine == "mariadb", default=None)
    flags = sql_mode_flags(sql_mode, engine, server_version)
    modes = [flags] if flags is not None else [
        {"backslash_escapes": b, "ansi_quotes": a, "mssql": m}
        for b in ((True, False) if backslash_escapes is None else (bool(backslash_escapes),))
        for a in (False, True)
        for m in ((False,) if engine == "mysql" else (False, True))]
    if flags is not None and (engine not in ("mysql", "mariadb") or (engine == "mysql" and version is None)):
        for candidate in (sql_mode_flags(sql_mode, "mysql", "5.7.44"),
                          sql_mode_flags(sql_mode, "mysql", "8.1.0")):
            if candidate not in modes:
                modes.append(candidate)
    if engine == "mariadb":
        dialects = ("mariadb",)
    elif engine == "mysql" and version is not None:
        dialects = ("mysql_legacy" if version < (8, 1, 0) else "mysql",)
    else:
        dialects = ("mysql", "mysql_legacy", "mariadb")
    clients = (client_engine,) if client_engine in ("mysql", "mariadb") else ("mysql", "mariadb")
    # Stored programs restore sql_mode without refreshing the reply's quote
    # bits. MariaDB's SET STATEMENT sql_mode=... FOR does the same: its reply
    # is sent before the restore runs the sql_mode update hook
    # (mariadb-11.8.9 sql/sql_parse.cc:2467-2468,1934-1935, before the
    # restore at 2536 and 1967). Either bit can therefore disagree with
    # either value of the mode,
    # on direct connections too. Only a preceding sql_mode update reply lets
    # a caller select the synchronized reading. MySQL never advertises ANSI.
    # mysql-8.4.0:client/mysql.cc:2771-2784,sql/sys_vars.cc:4710-4718,
    # sql/sp_head.cc:2106-2107,2305;
    # mariadb-11.8.9:client/mysql.cc:2659-2663,sql/sys_vars.cc:3997-4011,
    # sql/sp_head.cc:1193-1194,1489.
    readings = [dict(mode, comment_dialect=dialect, client_engine=family, client_ansi_quotes=status,
                     client_backslash_escapes=client_backslash)
                for mode in modes for dialect in dialects for family in clients
                for status in _client_ansi_statuses(family, engine, mode["ansi_quotes"], client_status_synced)
                for client_backslash in ((mode["backslash_escapes"],) if client_status_synced else (True, False))]
    if sql is None:
        return readings
    # Do not rescan a long unquoted statement for modes with no applicable
    # characters. Executable comments keep every digit grammar; double quotes
    # with backslashes keep the unknown server's ANSI status-bit alternatives.
    has_backslash, has_double, has_bracket = "\\" in sql, '"' in sql, "[" in sql
    has_comments = "/*" in sql
    dialect_matters = has_comments or (engine not in ("mysql", "mariadb") and has_backslash and has_double)
    client_matters = (has_backslash or "/*M!" in sql or "/*+" in sql or
                      re.search(r"^[ \t\r\f\v]*delimiter", sql, re.I | re.M | re.ASCII) is not None)
    unique, seen = [], set()
    for reading in readings:
        key = (reading["backslash_escapes"] if has_backslash else None,
               reading["ansi_quotes"] if has_double else None,
               reading["mssql"] if has_bracket else None,
               reading["comment_dialect"] if dialect_matters else None,
               reading["client_engine"] if client_matters else None,
               reading["client_ansi_quotes"] if has_backslash and has_double else None,
               reading["client_backslash_escapes"] if has_backslash else None)
        if key not in seen:
            seen.add(key)
            unique.append(reading)
    return unique


CLIENT_STATUS_SYNC = "SET SESSION sql_mode = @@SESSION.sql_mode"
CLIENT_STATUS_SYNC_REASON = ("A helper SET refreshes the client's quote status immediately before this statement; "
                             "it keeps the session's current sql_mode.")
CLIENT_STATUS_SYNC_REQUIRED = ("The session quote mode is unknown or the session is not bound. "
                               "The client's NO_BACKSLASH_ESCAPES or ANSI_QUOTES status can change how this SQL is read. "
                               "Open a bound session with a known sql_mode before running it.")


def client_status_probe(delimiter, backslash_escapes, ansi_quotes=None, client_engine=None,
                        server_ansi_quotes=None):
    """Build (sql, expected_value) to confirm the client's active quote bits.

    Under the expected bits the client reads one SELECT; under any stale bit
    it splits at the embedded copy of *delimiter* and sends a prefix with an
    unclosed quote that the server rejects before later packets are scanned.
    Comments after the embedded delimiter keep trailing quotes balanced so an
    interactive client never swallows its following delimiter marker.
    """
    if (not isinstance(delimiter, str) or not delimiter or
            any(ch in delimiter for ch in "'\"\\`\r\n\t\f\v ") or "/*" in delimiter or "*/" in delimiter):
        raise ValueError("Invalid client status probe delimiter.")
    if not backslash_escapes:
        return "SELECT '\\''" + delimiter + "' /* ' */ AS mf_probe", "\\'" + delimiter
    sql = "SELECT '\\'" + delimiter + "' /* ' */ AS mf_probe"
    if ansi_quotes is not None and client_engine != "mysql":
        srv_ansi = ansi_quotes if server_ansi_quotes is None else bool(server_ansi_quotes)
        if ansi_quotes and not srv_ansi:
            raise ValueError("Invalid client status probe ANSI mode.")
        if ansi_quotes and client_engine is None:
            sql += ' /*M!999999 "\\""' + delimiter + '" */ /* " */'
        elif not ansi_quotes and srv_ansi:
            sql += ' /*!99999 "\\"' + delimiter + '" */ /* " */'
        elif ansi_quotes:
            sql += ", 1 AS \"\\\"\"" + delimiter + "\" /* \" */"
        else:
            sql += ", 1 AS \"\\\"" + delimiter + "\" /* \" */"
    return sql, "'" + delimiter


def client_status_probe_spec(engine, server_version, sql_mode, client_engine, delimiter):
    """Return (probe_sql, expected_columns, expected_row) using the synced-bit rule."""
    flags = sql_mode_flags(sql_mode, engine, server_version)
    if flags is None:
        return None, None, None
    backslash = flags["backslash_escapes"]
    probe_ansi = (_synced_mariadb_ansi_quotes(engine, flags["ansi_quotes"])
                  if backslash and client_engine != "mysql" else None)
    probe_sql, expected_value = client_status_probe(
        delimiter, backslash, ansi_quotes=probe_ansi, client_engine=client_engine,
        server_ansi_quotes=flags["ansi_quotes"])
    expected_columns = ["mf_probe"]
    expected_row = [expected_value]
    if backslash and probe_ansi is not None and client_engine != "mysql" and (
            not flags["ansi_quotes"] or (engine == "mariadb" and client_engine == "mariadb")):
        expected_columns.append(('\\"' + delimiter) if probe_ansi else ('"' + delimiter))
        expected_row.append("1")
    return probe_sql, expected_columns, expected_row


def client_status_sensitive(sql, delimiter=";", client_engine=None):
    """Whether stale reply bits can change one client's framing or bytes.

    Compare complete client scans, including newline/command/closer effects,
    independently of server modes. ANSI changes a token's label even when
    its boundaries agree, so string/identifier labels alone do not trigger a
    SET. Client-family or dollar-grammar disagreements still need their own
    validation after synchronization; a SET cannot repair those differences.
    """
    if "\\" not in sql:
        return False
    families = (client_engine,) if client_engine in ("mysql", "mariadb") else ("mysql", "mariadb")
    for family in families:
        for dollars in ((False, True) if family == "mysql" and "$" in sql else (False,)):
            reference = None
            for escaping in (True, False):
                for ansi in ((False, True) if family == "mariadb" else (False,)):
                    scan = lex_sql(sql, client=True, client_delimiter=delimiter, client_engine=family,
                                   client_backslash_escapes=escaping, client_ansi_quotes=ansi,
                                   dollar_quotes=dollars)
                    meaning = ([("quoted" if kind in ("string", "identifier") else kind, start, end)
                                for kind, start, end in scan["tokens"]], scan["unclosed"], scan["issues"])
                    if reference is None:
                        reference = meaning
                    elif meaning != reference:
                        return True
    return False


def _comment_header(sql, at, engine, version_id, wsrep_on, comment_dialect=None):
    """An executable opener and its server disposition, without reading its body."""
    maria = sql.startswith("/*M!", at)
    start = at + (4 if maria else 3)
    reversed_comment = sql[start:start + 1] == "!"
    digits_at = start + int(reversed_comment)
    dialect = comment_dialect or ("mysql_legacy" if engine == "mysql" and
                                  (version_id is None or version_id < 80100) else engine)
    # mysql-5.7.44 sql/sql_lex.cc:1923-1938 and mysql-8.0.46:1892-1910
    # always consume five digits. mysql-8.1.0:1911-1929 adds the sixth.
    pattern = {"mariadb": r"[0-9]{5,6}", "mysql_legacy": r"[0-9]{5}"}.get(
        dialect, r"(?:[0-9]{6}(?=[ \t\r\n\f\v])|[0-9]{5})")
    digits = re.match(pattern, sql[digits_at:digits_at + 7])
    required = int(digits.group()) if digits else None
    end = digits_at + (len(digits.group()) if digits else 0)
    problem = None
    if reversed_comment:
        executes, problem = None, "reversed executable comment"
    elif engine == "mysql" and maria:
        executes = False
    elif dialect == "mysql_legacy" and required is not None and required >= 80100:
        # This grammar exists only below 8.1. Even with an unknown version,
        # a server using it cannot execute a gate of 80100 or higher. Do not
        # invent a leading sixth digit of SQL in an impossible execution.
        executes = False
        if version_id is None or engine not in ("mysql", "mariadb"):
            problem = "unknown version for executable comment"
    elif engine not in ("mysql", "mariadb") and (maria or required is not None):
        executes, problem = None, "unknown engine for executable comment"
    elif engine == "mariadb" and not maria and required == 99997 and wsrep_on is not False:
        # A local wsrep session executes this otherwise skipped marker.
        # mariadb-server/sql/sql_lex.cc:2492-2500.
        executes, problem = None, "MariaDB wsrep executable comment /*!99997"
    elif engine == "mariadb" and not maria and required is not None and 50700 <= required <= 99999:
        executes = False
    elif required is not None and version_id is None:
        executes, problem = None, "unknown version for executable comment"
    else:
        executes = required is None or required <= version_id
    return {"start": at, "opener_end": end, "opener": sql[at:end],
            "executes": executes, "certain": executes is not None and problem is None, "problem": problem,
            "maria": maria, "required": required}


def _hint_quotes_closed(body):
    """Hint quotes must close before the first */, with doubling as escape.

    mysql-5.7.44 sql/sql_lex_hints.h:150-188 (quoted identifiers);
    mysql-8.0.46:110-147 (also quoted text). Clients do not see hint
    quotes, so comment markers and backslashes are checked separately,
    including inside otherwise balanced spans.
    """
    pos, quote = 0, None
    while pos < len(body):
        char = body[pos]
        if quote is None:
            if char in "'\"`":
                quote = char
        elif char == quote:
            if body[pos + 1:pos + 2] == quote:
                pos += 1
            else:
                quote = None
        pos += 1
    return quote is None


def lex_sql(sql, backslash_escapes=True, engine=None, server_version=None,
            dollar_quotes=False, client=False, unknown_execute=True, wsrep_on=None,
            client_delimiter=None, framing=(), ansi_quotes=False, mssql=False,
            sql_mode=None, comment_dialect=None, client_engine=None, client_ansi_quotes=False,
            client_backslash_escapes=None, _cache=None, _framing_key=None):
    """Read SQL once, preserving source spans and every lexical uncertainty.

    Tokens are (kind, start, end). Executed comment openers/closers are
    separate tokens: quotes and line comments in their SQL bodies own their
    complete contents, including apparent ``*/`` markers. Ordinary comments
    consume no nested level; skipped versioned comments consume one.

    ``client`` selects the framing differences in the client's add_line:
    it does not evaluate version gates, and -- needs ASCII whitespace.
    Both passes use this same quote/comment scanner. Server code must never
    be derived from the client pass. Unknown version gates can be read both
    ways by the classifier; the editor requires bound facts before sending.

    Sources: mysql-server/sql/sql_lex.cc:1037-1066,1782-1812,1931-2075;
    mariadb-server/sql/sql_lex.cc:1639-1694,1824-1860,2401-2562;
    mysql-server/client/mysql.cc:2785-2799,2838-2965.
    """
    if not isinstance(sql, str):
        raise ValueError("Pass SQL text.")
    flags = sql_mode_flags(sql_mode, engine, server_version)
    if flags is not None:
        backslash_escapes, ansi_quotes, mssql = (flags[key] for key in
                                                ("backslash_escapes", "ansi_quotes", "mssql"))
    # MariaDB add_line honors ANSI_QUOTES and never escapes inside backticks
    # (mariadb-10.11.16 client/mysql.cc:2630-2634). MySQL ignores ANSI_QUOTES
    # (mysql-8.4.0 client/mysql.cc:2771-2785). Neither knows MSSQL brackets.
    # Only MariaDB servers advertise the ANSI status bit (mariadb-11.8.9
    # sql/sys_vars.cc:4002-4009; mysql-8.4.0:4710-4718), but a proxy can
    # consume that reply. This function scans one explicit status reading;
    # lexer_readings enumerates both even with a known server and mode.
    if client:
        ansi_quotes = client_engine == "mariadb" and client_ansi_quotes
        mssql = False
        if client_backslash_escapes is not None:
            backslash_escapes = client_backslash_escapes
    version = parse_version_tuple(server_version, leading=True, prefer_mariadb=engine == "mariadb", default=None)
    version_id = None if version is None else version[0] * 10000 + version[1] * 100 + version[2]
    # The splitter supplies the retained scan's integer identity. Derive its
    # delimiter map once; equal maps still share a lexer result when other
    # client token roles differ. Arbitrary caller-owned framing stays mutable
    # and is snapshotted on every call, as on the uncached path.
    saved_framing = _cache.get(("framing", _framing_key)) if _cache is not None and _framing_key is not None else None
    if saved_framing is None:
        framing_at = {start: end for kind, start, end in framing if kind in ("delimiter_command", "delimiter")}
        framing_key = tuple(sorted(framing_at.items())) if _cache is not None else None
        if _cache is not None and _framing_key is not None:
            values = _cache.setdefault("framing_values", {})
            framing_key = values.setdefault(framing_key, len(values))
            _cache[("framing", _framing_key)] = (framing_at, framing_key)
    else:
        framing_at, framing_key = saved_framing
    cache_key = None
    if _cache is not None:
        # Cache the scanner's effective inputs, after mode/status overrides.
        # The version/comment switches are only read in the /* branch. Keep
        # the delimiter even in server scans: optimizer-hint checks use it.
        comments = (version_id, unknown_execute, wsrep_on, comment_dialect) if "/*" in sql else ()
        cache_key = ("lex", sql, backslash_escapes, engine, dollar_quotes, client,
                     client_delimiter, framing_key, ansi_quotes, mssql,
                     client_engine, comments)
        try:
            cached = _cache.get(cache_key)
        except TypeError:
            # Preserve the uncached handling of unusual, unhashable options.
            cache_key = None
        else:
            if cached is not None:
                return cached
    tokens, comments, unclosed, issues = [], [], [], []
    n, pos, code_start = len(sql), 0, 0
    active, pending = None, False
    command_start = 0
    # Unit heads inside executable comments can all look past the same
    # trailing comments. Share their landing positions within this scan.
    command_comment_skips = {} if client else None

    def token(kind, start, end):
        if code_start < start:
            tokens.append(("code", code_start, start))
        tokens.append((kind, start, end))

    def consume_comment(start, nested):
        # consume_comment(1) calls consume_comment(0), not itself: one level
        # only, even when the inner text contains more /* openers.
        at = start
        while at < n:
            if sql.startswith("*/", at):
                return at + 2, True
            if nested and sql.startswith("/*", at):
                end = sql.find("*/", at + 2)
                if end < 0:
                    return n, False
                at = end + 2
            else:
                at += 1
        return n, False

    def check_comment_commands(start, end):
        # read_and_execute checks each physical line before add_line. MySQL
        # 8.2+ can discard an unclosed special-comment buffer as comment-only
        # (mysql-8.4.0:client/mysql.cc:2455-2481,2577-2593). Older MySQL
        # and MariaDB require an empty buffer, but refuse command-looking
        # lines in every comment kind on every client. Inspect raw comment
        # text, including quotes: the pre-line lookup is not the SQL lexer.
        for match in _COMMENT_COMMAND_LINE.finditer(sql, start + 2, end):
            name = match.group(1).upper()
            after = sql[match.end():match.end() + 1]
            if (name in ("DELIMITER", "\\") or not after or after in _CLIENT_SPACE + ";" or
                    (client_delimiter and sql.startswith(client_delimiter, match.end()))):
                issues.append((match.start(1), REASON_COMMENT_COMMAND))

    def check_quoted_newline(start, end):
        # add_line tests in_string at each physical line's END, including
        # the closing line of a dollar body. Earlier lines stay quoted and
        # retain their newlines. This is conservative when another quote or
        # comment later on the closing line protects or flushes that output.
        # mysql-8.1.0:client/mysql.cc:2764-2815;
        # mysql-8.4.0:client/mysql.cc:2931-2982.
        line = sql.rfind("\n", start, end) + 1
        if client and line > start and sql[line:line + 9].lower() == "delimiter":
            issues.append((line, REASON_DELIMITER_NEWLINE))

    while pos < n:
        ch = sql[pos]
        if pos in framing_at:
            end = framing_at[pos]
            token("framing", pos, end)
            pos = code_start = end
            continue
        if client:
            line_start = pos == 0 or sql[pos - 1] == "\n"
            if pos == command_start:
                # MySQL 8.2+ also looks past earlier lines containing only
                # block comments, including executed /*! SQL */. Inspect
                # this raw prefix once per unit before its SQL body can set
                # pending or open a quote. A DELIMITER consumed by our own
                # splitter loses this issue only after the server reading
                # proves that the discarded prefix contains no SQL.
                command = _client_named_command(sql, pos, client_delimiter, across_lines=True,
                                                _comment_skips=command_comment_skips)
                if command is not None and command[2]:
                    issues.append((command[0], REASON_NAMED_CLIENT_COMMAND % command[1]))
            if client_delimiter is not None and line_start and not pending and active is None:
                command = _DELIMITER_COMMAND.match(sql, pos)
                if command:
                    value, end = _delimiter_argument(sql, command.end(), client_engine)
                    if value and "\\" not in value:
                        client_delimiter = value
                    token("delimiter_command", pos, end)
                    pos = code_start = end
                    command_start = end
                    continue
            # add_line's newline guard is independent of find_command:
            # even delimiter_x at column zero loses the line ending after
            # pending SQL. The first nine bytes suffice, without a word
            # boundary. Strings and ordinary comments are consumed whole
            # below; special-comment command lines have their own refusal.
            # mysql-8.4.0:client/mysql.cc:1233-1244,2966-2982;
            # mariadb-11.8.9:client/mysql.cc:1185-1195,2878-2892.
            if line_start and active is None and sql[pos:pos + 9].lower() == "delimiter":
                issues.append((pos, REASON_DELIMITER_NEWLINE))
            if active is None and (line_start or pos == command_start):
                # MySQL 8.4.0/HEAD looks past leading /* ... */ before
                # add_line, even when those bytes are executable SQL or
                # contain quotes. Refuse instead of changing the reviewed
                # text or trying to retain the command's discarded tail.
                command = _client_named_command(sql, pos, client_delimiter,
                                                _comment_skips=command_comment_skips)
                if command is not None:
                    at, name, after_comment = command
                    if not pending or after_comment:
                        issues.append((at, REASON_NAMED_CLIENT_COMMAND % name))
            # add_line tests the delimiter before opening a quote/dollar body.
            if client_delimiter is not None and sql.startswith(client_delimiter, pos):
                end = pos + len(client_delimiter)
                token("delimiter", pos, end)
                pos = code_start = end
                command_start = end
                pending = False
                continue
        if active is not None and sql.startswith("*/", pos):
            if client:
                check_comment_commands(active["start"], pos)
                if (pos and sql[pos - 1] == "/") or sql[pos + 2:pos + 3] == "*":
                    issues.append((pos, REASON_COMMENT_OVERLAP))
            # The conditional-comment branch in add_line clears ss_comment
            # at '*', then examines '/' on the next iteration. A delimiter
            # can start at that slash (client/mysql.cc:2946-2948).
            # A following '*' can instead reopen /*. Servers and MariaDB
            # 12.0.1 consume both closer bytes for /*! and /*+ (not /*M!),
            # so refuse that overlap for all clients
            # (mariadb-12.0.1:client/mysql.cc:2779-2792).
            close_end = pos + (1 if client else 2)
            token("executable_close", pos, close_end)
            active["end"] = pos + 2
            active = None
            pos = close_end
            code_start = pos
            continue
        if ch in "'\"`" or (ch == "[" and mssql and engine != "mysql"):
            start, quote = pos, "]" if ch == "[" else ch
            identifier = ch in "`[" or (ch == '"' and ansi_quotes)
            pos += 1
            closed = False
            while pos < n:
                if sql[pos] == quote:
                    # add_line closes at the first quote, then checks the
                    # delimiter before the next quote can reopen a string.
                    # The server pass must respect that same packet break.
                    # mysql-8.4.0:client/mysql.cc:2824-2825,2931-2947;
                    # mariadb-11.8.9:client/mysql.cc:2729,2857-2863.
                    delimiter_next = ((client and client_delimiter is not None and
                                       sql.startswith(client_delimiter, pos + 1)) or pos + 1 in framing_at)
                    if pos + 1 < n and sql[pos + 1] == quote and not delimiter_next:
                        pos += 2
                        continue
                    pos += 1
                    closed = True
                    break
                # Server identifiers escape only by doubling. The MySQL
                # client consumes backslash pairs even inside backticks,
                # except that a following backtick still closes the name.
                escapes = backslash_escapes and (not identifier or (client and client_engine != "mariadb"))
                if sql[pos] == "\\" and escapes:
                    if client and (pos + 1 == n or sql[pos + 1] == "\n" or sql.startswith("\r\n", pos + 1)):
                        issues.append((pos, REASON_TRAILING_BACKSLASH))
                    pos = min(n, pos + (1 if client and quote == "`" and sql[pos + 1:pos + 2] == "`" else 2))
                else:
                    pos += 1
            token("identifier" if identifier else "string", start, pos)
            pending = True
            if not closed:
                unclosed.append((start, pos))
            elif client:
                check_quoted_newline(start, pos)
            code_start = pos
            continue
        if dollar_quotes and ch == "$" and (pos == 0 or not (
                sql[pos - 1].isalnum() or sql[pos - 1] in "_$" or ord(sql[pos - 1]) >= 128)):
            dollar = re.match(r"\$[\w\x80-\U0010ffff]*\$", sql[pos:])
            if dollar:
                start, tag = pos, dollar.group()
                end = sql.find(tag, pos + len(tag))
                pos = n if end < 0 else end + len(tag)
                token("string", start, pos)
                pending = True
                if end < 0:
                    unclosed.append((start, pos))
                elif client:
                    check_quoted_newline(start, pos)
                code_start = pos
                continue
        dash = sql.startswith("--", pos)
        after_dash = sql[pos + 2:pos + 3]
        dash_comment = dash and (not after_dash or after_dash in _CLIENT_SPACE or
                                 (not client and (ord(after_dash) < 32 or ord(after_dash) == 127)))
        if dash and DASH_CONTROL.match(sql, pos):
            issues.append((pos, REASON_DASH_CONTROL))
        if ch == "#" or dash_comment:
            end = sql.find("\n", pos)
            end = n if end < 0 else end
            token("comment", pos, end)
            pos = code_start = end
            continue
        if sql.startswith("/*", pos):
            # mariadb-11.8.9:client/mysqldump.cc:798;
            # mariadb-10.11.16:client/mysqldump.c:750.
            if sql.startswith("/*M!999999\\- enable the sandbox mode */", pos):
                issues.append((pos, REASON_DUMP_SANDBOX))
            special = sql.startswith("/*!", pos) or (sql.startswith("/*M!", pos) and
                                                       (not client or client_engine == "mariadb"))
            if client and active is not None:
                # add_line's ml_comment and ss_comment interact:
                # the first */ can clear ss_comment while leaving ml_comment
                # open. Do not pretend the nested comment is an independent
                # token (mysql-9.7.0:client/mysql.cc:2913-2948).
                issues.append((pos, REASON_NESTED_CLIENT_COMMENT))
            header = _comment_header(sql, pos, engine, version_id, wsrep_on, comment_dialect) if special else None
            # Inside executed code an ordinary /* ... */ is scanned just
            # like any other SQL comment. It restores the enclosing state.
            if header is not None:
                comments.append(header)
                execute = client or header["executes"] is True or (
                    header["executes"] is None and unknown_execute)
                if execute:
                    if active is not None:
                        # The server has a single in_comment state, not an
                        # unbounded stack of executable comment bodies.
                        active["end"] = pos
                    # add_line does not consume a server version number or
                    # an atomic opener. Its next character can itself start
                    # a client delimiter, even the '*' or '!' in this marker.
                    opener_end = pos + 1 if client else header["opener_end"]
                    token("executable_open", pos, opener_end)
                    active = header
                    pos = code_start = opener_end
                    continue
            # MySQL sees /*M! as an ordinary comment, not consume_comment(1).
            nested = bool(header and not (engine == "mysql" and header["maria"]))
            end, closed = consume_comment(pos + 2, nested and not client)
            token("comment", pos, end)
            if client:
                check_comment_commands(pos, end - 2 if closed else end)
            if client and closed:
                # add_line's ordinary opener has no !ml_comment guard:
                # /*/ consumes the '*' before the closer can see it.
                # mysql-5.7.44:client/mysql.cc:2721-2738; mysql-8.0.46:2616-2628;
                # mysql-8.4.0:2895-2908; mysql-9.7.0:2913-2926;
                # mariadb-10.11.16:2788-2805; mariadb-11.8.9:2817-2834;
                # mariadb-12.0.1:2739-2758. A hint's closing slash can
                # also start another /* (mysql-8.4.0:2928-2930).
                if sql[end - 3:end] == "/*/" or sql[end - 1:end + 1] == "/*":
                    issues.append((pos, REASON_COMMENT_OVERLAP))
            if client and header is None and not sql.startswith("/*+", pos):
                # mysql-8.4.0:client/mysql.cc:2907-2930 sets ss_comment for
                # /*! or /*+ even while ml_comment is open. The first */
                # then clears only ss_comment, unlike the server's first-*/
                # boundary. MariaDB has the same /*! interaction
                # (mariadb-11.8.9:client/mysql.cc:2834-2859); /*M! does not
                # set ss_comment there. Refuse all three special openers on
                # every client, across lines too, without modelling version-
                # specific state. Quotes and #/-- inside this body are data.
                body = sql[pos + 2:end - 1 if closed else end]
                if any(opener in body for opener in ("/*!", "/*+", "/*M!")):
                    issues.append((pos, REASON_NESTED_ORDINARY_COMMENT))
            if header is not None:
                header["end"] = end
            if not closed:
                unclosed.append((pos, end))
            if _READYSET_CREATE_HINT.match(sql[pos:end]):
                issues.append((pos, REASON_READYSET_HINT))
            if sql.startswith("/*+", pos) and "\\" in sql[pos:end]:
                at = sql.index("\\", pos, end)
                issues.append((at, REASON_CLIENT_COMMAND % sql[at + 1:at + 2]))
            if sql.startswith("/*+", pos):
                body = sql[pos + 3:end - 2 if closed else end]
                # Include the closer's '*' only for the opener check. Keep
                # the actual body for quotes and the conservative '--' at
                # body-end check; the closing marker is not hint content.
                marker_body = sql[pos + 3:end - 1 if closed else end]
                # Nested /*! changes MySQL's SSC_HINT to SSC_CONDITIONAL
                # even on one line. It also sets conditional state in
                # MariaDB 10.11-11.8 ordinary /*+ comments. The # / -- hint
                # bug affects MySQL 5.7.44, 8.0.42, 8.1.0, 8.4.0, 8.4.5 and
                # 9.1.0; fixed in 9.2.0 (514931dba1e, Bug#30875669) and
                # 8.0.43/8.4.6 (94a29a8a117, Bug#37572191).
                # Refuse hazardous bodies on every client,
                # independent of its patch release.
                if ("/*" in marker_body or any(mark in body for mark in ("#", "\\")) or
                        re.search(r"--(?:\s|$)", body) or
                        not _hint_quotes_closed(body)):
                    issues.append((pos, REASON_HINT))
            # MySQL's ss_comment is local to add_line, so after the first
            # newline a hint's quotes/comments/delimiters become client code.
            # Refuse those forms instead of guessing how the private frame
            # survives them. The all-client hint restriction above also
            # covers the one-line nested/comment cases.
            if sql.startswith("/*+", pos):
                body = sql[pos + 3:end - 2 if closed else end]
                multiline = "\n" in body or "\r" in body
                if multiline and (any(quote in body for quote in "'\"`") or
                                  (client_delimiter is not None and client_delimiter in body) or
                                  (client and client_engine != "mariadb" and
                                   re.search(r"(?<![\w$\x80-\U0010ffff])\$[\w\x80-\U0010ffff]*\$", body))):
                    issues.append((pos, REASON_MULTILINE_HINT))
            if (client and client_engine != "mariadb" and sql.startswith("/*+", pos) and closed and client_delimiter is not None and
                    sql.startswith(client_delimiter, end - 1)):
                issues.append((end - 1, REASON_EXECUTED_FRAMING))
            pos = code_start = end
            continue
        # The client can discard a command and all its parameters, including
        # a /* that the server pass would otherwise treat as a comment.
        # Check both complete readings: a quote in skipped conditional SQL
        # must not hide a command exposed by the other pass. Quoted/comment
        # tokens have already been consumed above, so their text stays data.
        if ch == "\\" and sql[pos + 1:pos + 2] not in ("g", "G", "N"):
            issues.append((pos, REASON_CLIENT_COMMAND % sql[pos + 1:pos + 2]))
        if ch not in _CLIENT_SPACE:
            pending = True
        pos += 1
    if code_start < n:
        tokens.append(("code", code_start, n))
    if active is not None:
        if client:
            check_comment_commands(active["start"], n)
        active["end"] = n
        active["problem"] = "unterminated executable comment"
        unclosed.append((active["start"], n))
    result = {"tokens": tokens, "comments": comments, "unclosed": unclosed, "issues": issues}
    if cache_key is not None:
        # Different mode inputs can yield identical complete scans. Retain
        # one result per interned meaning, not another large token list for
        # every input key. Only canonical scans need their ids kept alive.
        scan_key = _scan_cache_key(result, _cache)
        shared = _cache.setdefault("scans", {}).setdefault(scan_key, result)
        if shared is not result:
            del _cache["scan_keys"][id(result)]
        result = shared
        _cache[cache_key] = result
    return result


def skipped_executable_comments(sql, engine, server_version, backslash_escapes=None, wsrep_on=None,
                                sql_mode=None):
    """Executable comments skipped or uncertain under the server's own lexer.

    Return source offsets, the opener (never SQL text), and ``certain``.
    Unknown quote modes inspect both readings. Executed comments with an
    unterminated body are included as uncertain, so callers can refuse them.
    """
    found = {}
    for reading in lexer_readings(backslash_escapes, engine, sql_mode, server_version, sql=sql):
        # Scan both possible dispositions when server facts are incomplete.
        for unknown_execute in (True, False):
            scan = lex_sql(sql, engine=engine, server_version=server_version,
                           unknown_execute=unknown_execute, wsrep_on=wsrep_on, **reading)
            for comment in scan["comments"]:
                if comment["executes"] is False or comment["problem"]:
                    item = {k: comment[k] for k in ("start", "end", "opener", "certain")}
                    if comment["problem"]:
                        item.update(certain=False, problem=comment["problem"])
                    found[(item["start"], item["end"])] = item
            if not any(comment["executes"] is None for comment in scan["comments"]):
                break
    return [found[span] for span in sorted(found)]


#: A line whose first word starts with "delimiter" is the client's DELIMITER
#: command in --binary-mode (client/mysql.cc find_command and
#: is_delimiter_command compare only the first 9 characters).
_DELIMITER_COMMAND = re.compile(r"[ \t\v\f\r]*(delimiter[^ \t\r\n\f\v]*)", re.I | re.ASCII)
_DELIMITER_LINE = re.compile(r"^[ \t\v\f\r]*delimiter[^ \t\r\n\f\v]*", re.I | re.M | re.ASCII)
_CLIENT_SPACE = " \t\n\r\f\v"
_NAMED_CLIENT_COMMAND = re.compile(r"delimiter|charset|sandbox", re.I | re.ASCII)
# Union of named commands in the supported client command tables, used only
# for command-looking lines *inside* block comments. Ordinary SQL keeps the
# narrower checks above. mysql-8.4.0:client/mysql.cc:404-452;
# mariadb-12.0.1:client/mysql.cc:381-426 (also costs and sandbox).
_COMMENT_COMMAND_LINE = re.compile(
    r"\n[ \t\r\f\v]*(\\|delimiter|charset|sandbox|clear|connect|edit|ego|exit|go|help|"
    r"nopager|notee|pager|print|prompt|quit|rehash|source|status|system|tee|use|warnings|"
    r"nowarning|resetconnection|query_attributes|ssl_session_data_print|costs|\?)", re.I | re.ASCII)


def _client_named_command(sql, start, delimiter, across_lines=False, _comment_skips=None):
    """A command at a line/unit head, conservatively skipping block comments.

    mysql-8.4.0 client/mysql.cc:2453-2464,2577-2593 runs this lookup
    before reading any quotes in the comments. The older MySQL and MariaDB
    clients do not skip the prefix, but the editor refuses it on both.
    The unit-head check crosses newlines too: executable comments count as
    comments here, whatever the server does with their bodies. Line-local
    checks keep their bounded lookahead while a statement is pending.
    """
    at, after_comment = start, False
    skipped = []
    while True:
        # Cache only the raw comment-prefix landing, never the command:
        # DELIMITER can change during a scan. Line-local and cross-line
        # lookups must also keep separate entries. Every recorded prefix
        # skips a comment, preserving after_comment on a cache hit.
        key = (across_lines, at)
        if _comment_skips is not None and key in _comment_skips:
            at, after_comment = _comment_skips[key], True
            break
        while at < len(sql) and sql[at] in (_CLIENT_SPACE if across_lines else " \t\r\f\v"):
            at += 1
        if across_lines and (sql.startswith("#", at) or (sql.startswith("--", at) and
                (at + 2 == len(sql) or sql[at + 2] in _CLIENT_SPACE))):
            skipped.append(key)
            end = sql.find("\n", at)
            if end < 0:
                at = len(sql)
                break
            at, after_comment = end + 1, True
            continue
        if not sql.startswith("/*", at):
            break
        skipped.append(key)
        end = sql.find("*/", at + 2)
        if end < 0:
            at = len(sql)
            break
        at, after_comment = end + 2, True
    if _comment_skips is not None:
        for key in skipped:
            _comment_skips[key] = at
    command = _NAMED_CLIENT_COMMAND.match(sql, at)
    if command is None:
        return None
    name, end = command.group().upper(), command.end()
    # add_line also looks up the completed buffer after removing its
    # delimiter. Thus charset; and charset// can be command spellings,
    # while CHARSET(...) and identifiers such as charset_name remain SQL.
    if name != "DELIMITER" and end < len(sql) and sql[end] not in _CLIENT_SPACE and not (
            delimiter is not None and sql.startswith(delimiter, end)):
        return None
    return at, name, after_comment


#: Only ASCII white space separates tokens: both lexers read a non-ASCII
#: space such as U+00A0 or U+3000 as an identifier character (a multibyte lead
#: byte), so ``CONCAT\u00a0(`` names another function; str.split() would
#: drop it.
_CODE_SPACE = re.compile("[%s]+" % re.escape(_CLIENT_SPACE))
#: Flags every write sends to the mysql or mariadb client: keep comments (the
#: myflames tag) and turn the client's backslash commands off (--binary-mode
#: disables all but \C and DELIMITER in non-interactive use; MariaDB also
#: recognizes \- (sandbox). The lexer refuses those remaining commands).
WRITE_CLIENT_FLAGS = ("--comments", "--binary-mode")
REASON_CLIENT_COMMAND = ("Client backslash commands (\\%s) are not supported outside SQL strings and comments. "
                         "Remove the command before running this SQL.")
REASON_DUMP_SANDBOX = ("Found the mariadb-dump sandbox line, a mariadb client command; "
                       "delete that line to run the rest here, or use Maintenance > Restore for a whole dump.")
REASON_NAMED_CLIENT_COMMAND = ("The client command %s is not supported here. "
                               "Put DELIMITER on its own line at the script start or after a complete statement, "
                               "with only whitespace or ordinary comments on earlier lines; use SQL instead of other client commands.")
REASON_COMMENT_COMMAND = ("A multi-line comment contains a line starting with a client command. "
                          "Move the command outside the comment or reword that line before running this SQL.")
REASON_DASH_CONTROL = ("'--' before a control character is code to the client and a comment to the server, so the "
                       "statement boundaries are uncertain.")
REASON_DELIMITER = ("A DELIMITER line needs a nonempty delimiter without backslashes, NUL, carriage returns, "
                    "or leading or trailing whitespace. Close quoted arguments and use a value both "
                    "client families read alike when the family is unknown. "
                    "Use at most 15 UTF-8 bytes for the delimiter and 255 UTF-8 bytes for the command line. "
                    "Start the delimiter with an ASCII character. "
                    "Quote the delimiter on a CRLF line, or use LF line endings.")
REASON_DELIMITER_NEWLINE = ("A SQL line starts with DELIMITER at column zero. The client can remove its newline "
                            "and join it to the next line. Indent or quote this identifier, avoid a line break "
                            "inside a string just before DELIMITER, or put a DELIMITER "
                            "command after a complete statement.")
REASON_CRLF_TRANSPORT = ("The MySQL client on Windows removes carriage returns from CRLF lines. "
                         "Use LF line endings in this statement so the reviewed and sent text agree.")
REASON_COMMENT_FRAMING = ("A client delimiter splits a comment the server skips, so its SQL cannot be read "
                          "as one complete server comment.")
REASON_EXECUTED_FRAMING = ("A client delimiter splits an executable comment before it closes. "
                           "Close the comment before the delimiter.")
REASON_QUOTE_FRAMING = ("A client delimiter splits a server string or quoted identifier. "
                        "Use quoting that the client and server can frame together.")
REASON_NESTED_CLIENT_COMMENT = ("A nested /* inside an executable comment changes the client's comment state. "
                                "Use SQL without nested executable comments.")
REASON_NESTED_ORDINARY_COMMENT = ("An ordinary comment contains a nested /*!, /*+ or /*M! opener. "
                                  "Some clients can end this comment differently from the server. "
                                  "Remove the nested opener before running this SQL.")
REASON_COMMENT_OVERLAP = ("A /* opener overlaps a comment's closing */ marker. "
                          "Some clients read a different comment boundary. Separate these markers with whitespace.")
REASON_HINT = ("An optimizer hint (/*+ ... */) contains a comment marker "
               "(/*, # or -- followed by whitespace or a line ending), a backslash, or an unclosed quote. "
               "Close quoted values before */ and remove comment markers and backslashes, including inside quotes.")
REASON_MULTILINE_HINT = ("A multi-line optimizer hint contains quotes, dollar quotes or the client delimiter. "
                         "Keep this hint on one line or remove those characters.")
REASON_TRAILING_BACKSLASH = ("A line ends with a backslash inside a string or quoted identifier. "
                            "The client can change that text; move the backslash away from the line ending.")
REASON_READYSET_HINT = "A /*rs+ ... create ... */ hint creates a Readyset cache when run on Readyset."
_READYSET_CREATE_HINT = re.compile(r"^/\*rs\+.*\bcreate\b", re.I | re.S)


def _usable_delimiter(value):
    """Reject values the client's byte buffer or scanner cannot preserve."""
    if (not isinstance(value, str) or not value or any(ch in value for ch in "\\\r\n\x00") or
            value[0] in _CLIENT_SPACE or value[-1] in _CLIENT_SPACE or ord(value[0]) >= 128):
        return False
    # add_line copies a multibyte character before checking the delimiter
    # when the client character set is multibyte (use_mb(charset_info)),
    # so a UTF-8 delimiter must start with ASCII to be recognized.
    # mysql-8.4.0:client/mysql.cc:2759-2770;
    # mariadb-11.8.9:client/mysql.cc:2643-2657.
    try:
        return len(value.encode("utf-8")) <= 15
    except UnicodeEncodeError:
        return False


def _delimiter_argument(sql, at, client_engine=None):
    """The argument of a DELIMITER command line starting at *at*, read like
    the selected client's get_arg: (delimiter or None, end of line). Text
    after a closing quote is ignored; an unquoted value ends at a space,
    not a tab. MySQL accepts an unclosed quote; MariaDB requires closure
    and unescapes doubled quotes and backslash pairs except in backticks.
    An unknown client family requires both readings to agree.

    In binary mode, batch_readline keeps a CR before LF on Unix and in
    MariaDB, while MySQL Windows removes it. get_arg keeps CR in an unquoted
    argument. Refuse CR-bearing delimiters instead of silently stripping CR
    and choosing another platform's boundary. Keep offsets in the original
    text. mysql-8.4.0:client/readline.cc:75-95,client/mysql.cc:4861-4900;
    mariadb-11.8.9:client/readline.cc:38-44,client/mysql.cc:5023-5080.
    """
    newline = sql.find("\n", at)
    stop = len(sql) if newline < 0 else newline
    # com_delimiter truncates before get_arg, and truncates its result a
    # second time. Refuse instead of silently choosing different framing.
    # Count the whole physical line, including ignored trailing text and
    # indentation (older clients pass it to com_delimiter unchanged).
    # mysql-8.4.0:client/mysql.cc:237,4617-4632;
    # mariadb-11.8.9:client/mysql.cc:302,4883-4902.
    start = sql.rfind("\n", 0, at) + 1
    try:
        if len(sql[start:stop].encode("utf-8")) > 255:
            return None, stop
    except UnicodeEncodeError:
        return None, stop
    rest = sql[at:stop]
    def argument(family):
        pos = 0
        while pos < len(rest) and rest[pos] in _CLIENT_SPACE:
            pos += 1
        quote = rest[pos:pos + 1]
        quote = quote if quote in ("'", '"', "`") else ""
        pos += bool(quote)
        value, closed = [], not quote
        while pos < len(rest):
            ch = rest[pos]
            if (ch == "\\" and pos + 1 < len(rest) and
                    (not quote if family == "mysql" else quote != "`")):
                pos += 1
                value.append(rest[pos])
            elif quote and ch == quote and family == "mariadb" and rest[pos + 1:pos + 2] == quote:
                value.append(ch)
                pos += 1
            elif ch == (quote or " "):
                closed = True
                break
            else:
                value.append(ch)
            pos += 1
        value = "".join(value)
        # Whitespace at either edge can turn an inserted comment separator
        # into a delimiter. Reject it before review rather than changing
        # statement boundaries during pre-send revalidation.
        if not _usable_delimiter(value) or (family == "mariadb" and not closed):
            return None
        return value

    if client_engine in ("mysql", "mariadb"):
        value = argument(client_engine)
    else:
        value = argument("mysql")
        if value != argument("mariadb"):
            value = None
    return value, stop


# ---- splitting -----------------------------------------------------------------------

def _scan_cache_key(scan, cache):
    """Intern immutable scan contents once per object in one classify call.

    Keep the scan alive alongside its integer key so object ids cannot be
    reused. Full tuples are hashed only when interning a new scan, never
    for each statement's fragment lookup. The optional derived ends index
    does not change a scan's meaning.
    """
    keys = cache.setdefault("scan_keys", {})
    saved = keys.get(id(scan))
    if saved is None:
        key = (tuple(scan["tokens"]),
               tuple(tuple(sorted(comment.items())) for comment in scan["comments"]),
               tuple(scan["unclosed"]), tuple(scan["issues"]))
        values = cache.setdefault("scan_values", {})
        saved = keys[id(scan)] = (scan, values.setdefault(key, len(values)))
    return saved[1]


def _masked_fragment(sql, scan, start, end, _cache=None, _scan_key=None):
    """Mask one source range using the server tokens, never rescan with a regex."""
    cache_key = None
    if _cache is not None:
        if _scan_key is None:
            _scan_key = _scan_cache_key(scan, _cache)
        cache_key = ("mask", sql, _scan_key, start, end)
        try:
            cached = _cache.get(cache_key)
        except TypeError:
            cache_key = None
        else:
            if cached is not None:
                return cached
    code, idents, spans = [], [], []
    ends = scan.get("ends")
    if ends is None:
        ends = scan["ends"] = [token[2] for token in scan["tokens"]]
    at = bisect.bisect_right(ends, start)
    while at < len(ends):
        kind, left, right = scan["tokens"][at]
        if left >= end:
            break
        left, right = max(left, start), min(right, end)
        spans.append((kind, left, right))
        if kind == "code":
            code.append(sql[left:right])
        elif kind == "identifier":
            code.append("`%d`" % len(idents))
            quote = "]" if sql[left] == "[" else sql[left]
            idents.append(sql[left + 1:right - 1].replace(quote * 2, quote))
        elif kind == "string":
            code.append("''")
        else:
            code.append(" ")
        at += 1
    result = _CODE_SPACE.sub(" ", "".join(code)).strip(" "), idents, tuple(spans)
    if cache_key is not None:
        _cache[cache_key] = result
    return result


def split_statements(sql, backslash_escapes=True, delimiter=";", dollar_quotes=False,
                     engine=None, server_version=None, unknown_execute=True, wsrep_on=None,
                     ansi_quotes=False, mssql=False, sql_mode=None, comment_dialect=None, client_engine=None,
                     client_ansi_quotes=False, discarded_prefixes=None, client_backslash_escapes=None, _cache=None):
    """Client statement boundaries with code masked by the server's SQL lexer.

    ``text`` and offsets retain the original SQL. ``code``, ``idents`` and
    ``token_spans`` come exclusively from :func:`lex_sql`'s server reading.
    The client framing pass uses that same lexer with ``client=True``:
    conditional comments do not suppress client delimiters, regardless of
    whether the server will execute their contents. An unusable DELIMITER,
    client command or unclosed token is never a safe unit.

    DELIMITER/get_arg: mysql-server/client/mysql.cc:2661-2682,4652-4671,4897-4935;
    delimiter and line-comment recognition: :2838-2912; MariaDB :2746-2833.
    Dollar bodies use the optional newer client grammar (:2715-2746).
    If supplied, ``discarded_prefixes`` collects (start, end, delimiter)
    for consumed DELIMITER lines. The editor compares both original ranges
    and argument values before any prefix disappears from a planned unit.
    """
    if not isinstance(sql, str):
        raise ValueError("Pass SQL text.")
    # add_line scans physical lines independently. A caller-supplied
    # delimiter must not cross a line or depend on CRLF translation either.
    if not _usable_delimiter(delimiter):
        raise ValueError("Pass a delimiter of 1 to 15 UTF-8 bytes starting with ASCII, without backslashes, NUL, line endings, "
                         "or leading or trailing whitespace.")
    framing = lex_sql(sql, backslash_escapes, engine, server_version, dollar_quotes, client=True,
                      client_delimiter=delimiter, sql_mode=sql_mode, ansi_quotes=ansi_quotes,
                      client_engine=client_engine, comment_dialect=comment_dialect,
                      client_ansi_quotes=client_ansi_quotes, client_backslash_escapes=client_backslash_escapes,
                      _cache=_cache)
    framing_key = _scan_cache_key(framing, _cache) if _cache is not None else None
    scan = lex_sql(sql, backslash_escapes, engine, server_version, dollar_quotes,
                   unknown_execute=unknown_execute, wsrep_on=wsrep_on, framing=framing["tokens"],
                   ansi_quotes=ansi_quotes, mssql=mssql, sql_mode=sql_mode, comment_dialect=comment_dialect,
                   _cache=_cache, _framing_key=framing_key)
    cache_key = None
    scan_key = None
    if _cache is not None:
        scan_key = _scan_cache_key(scan, _cache)
        # Equal complete scans produce equal units even when the original
        # mode arguments differ. Prefix collection has an output argument,
        # so leave that splitter path uncached.
        if discarded_prefixes is None:
            cache_key = ("split", sql, delimiter, client_engine,
                         framing_key, scan_key)
            try:
                cached = _cache.get(cache_key)
            except TypeError:
                cache_key = None
            else:
                if cached is not None:
                    return cached
        # _masked_fragment adds an ends index. Give it private dictionaries;
        # tokens/comments/issues and the resulting idents are only read by
        # the splitter and classification consumers. Populate both indexes
        # even on a fragment-cache hit, which does not run the helper body.
        framing = dict(framing, ends=[token[2] for token in framing["tokens"]])
        scan = dict(scan, ends=[token[2] for token in scan["tokens"]])
        # Pass the originals' integer keys to fragment lookups. The private
        # copies and their ends indexes can die when this split finishes;
        # retaining their object ids would keep every index alive too.

    def interval_index(ranges):
        starts, ends = [], []
        farthest = -1
        for left, right in sorted(ranges):
            starts.append(left)
            farthest = max(farthest, right)
            ends.append(farthest)
        return starts, ends

    def overlaps(index, start, end):
        starts, ends = index
        at = bisect.bisect_left(starts, end) - 1
        return at >= 0 and ends[at] > start

    # Comments can contain many client statement endings. Index their
    # intervals once instead of scanning every comment for every ending.
    # Prefix maxima also retain enclosing comments when intervals overlap.
    executed_comments = interval_index((comment["start"], comment["end"])
                                      for comment in scan["comments"] if comment["executes"] is not False)
    unclosed_tokens = interval_index(scan["unclosed"] + framing["unclosed"])
    all_issues = scan["issues"] + framing["issues"]
    issue_order = sorted(range(len(all_issues)), key=lambda at: all_issues[at][0])
    issue_positions = [all_issues[at][0] for at in issue_order]

    def issues_between(start, end):
        left = bisect.bisect_left(issue_positions, start)
        right = bisect.bisect_left(issue_positions, end)
        # Preserve the original server-then-client issue order, including
        # issues the lexer discovers out of position order when closing a
        # comment. Sorting the whole list by position would change output.
        for at in sorted(issue_order[left:right]):
            yield all_issues[at]

    out = []
    consumed_delimiters = set()
    state = {"start": 0, "pending": False, "issues": [], "unclosed": False}
    pos, token_index = 0, 0
    n = len(sql)

    def issue(reason):
        if reason not in state["issues"]:
            state["issues"].append(reason)

    def finish(end, next_start):
        start = state["start"]
        code, idents, tokens = _masked_fragment(sql, scan, start, end, _cache=_cache, _scan_key=scan_key)
        # A skipped comment cannot mask SQL across separate COM_QUERYs.
        # In --force mode a later fragment could execute after the first
        # fragment's unclosed-comment error. Refuse this framing, including
        # for classifier callers outside the editor's packet builder.
        for boundary in (start, end):
            index = bisect.bisect_right(scan["ends"], boundary)
            if index < len(scan["tokens"]):
                kind, left, right = scan["tokens"][index]
                if kind == "comment" and left < boundary < right:
                    issue(REASON_COMMENT_FRAMING)
                if kind in ("string", "identifier") and left < boundary < right:
                    issue(REASON_QUOTE_FRAMING)
            if overlaps(executed_comments, boundary, boundary):
                issue(REASON_EXECUTED_FRAMING)
        for at, reason in issues_between(start, end):
            if not (at in consumed_delimiters and reason == REASON_NAMED_CLIENT_COMMAND % "DELIMITER"):
                issue(reason)
        unclosed = state["unclosed"] or overlaps(unclosed_tokens, start, end)
        if code or state["pending"] or state["issues"] or unclosed:
            raw = sql[start:end]
            lead = len(raw) - len(raw.lstrip())
            text = raw.strip()
            # MySQL's Windows batch reader changes even CRLF inside quoted
            # data. MariaDB's binary reader preserves it. Command lines and
            # whitespace between units are already outside this sent span;
            # refuse remaining changes instead of rewriting SQL literals.
            # mysql-8.4.0:client/readline.cc:75-95.
            if sys.platform == "win32" and client_engine != "mariadb" and "\r\n" in text:
                issue(REASON_CRLF_TRANSPORT)
            unused_code, unused_idents, client_tokens = _masked_fragment(
                sql, framing, start, end, _cache=_cache, _scan_key=framing_key)
            out.append({"text": text, "start": start + lead, "end": start + lead + len(text),
                        "code": code, "idents": idents, "token_spans": tokens,
                        "client_token_spans": client_tokens,
                        "unclosed": bool(unclosed), "issues": list(state["issues"]), "delimiter": delimiter,
                        "next_start": next_start})
        state.update(start=next_start, pending=False, issues=[], unclosed=False)

    tokens = framing["tokens"]
    while pos < n:
        while token_index < len(tokens) and tokens[token_index][2] <= pos:
            token_index += 1
        if token_index == len(tokens):
            break
        kind, left, right = tokens[token_index]
        if kind == "delimiter_command":
            command = _DELIMITER_COMMAND.match(sql, left)
            value, line_end = _delimiter_argument(sql, command.end(), client_engine)
            # A MySQL client treats /*M! SQL */ as an ordinary comment, but
            # a MariaDB server executes it. Only discard a prefix the server
            # also ignores. Keep unsafe text in a refused unit, including
            # when this DELIMITER is the last line of the run.
            # mysql-8.4.0:client/mysql.cc:2455-2471,2895-2902;
            # mariadb-11.8.9:sql/sql_lex.cc:2416-2467.
            prefix_code, unused_idents, unused_tokens = _masked_fragment(
                sql, scan, state["start"], left, _cache=_cache, _scan_key=scan_key)
            ignored = not prefix_code and not overlaps(executed_comments, state["start"], left)
            if ignored:
                consumed_delimiters.add(command.start(1))
                if discarded_prefixes is not None:
                    discarded_prefixes.append((state["start"], line_end, value))
            else:
                issue("SQL before DELIMITER may run on the server. End it with the current delimiter "
                      "before changing DELIMITER.")
            # Suppress only the exact command proved safe above. Other
            # commands and problems in the prefix must still refuse.
            for at, reason in issues_between(state["start"], line_end):
                if not (at in consumed_delimiters and reason == REASON_NAMED_CLIENT_COMMAND % "DELIMITER"):
                    issue(reason)
            if not ignored:
                finish(line_end, line_end)
            if value and "\\" not in value:
                delimiter = value
            else:
                state["unclosed"] = True
                issue(REASON_DELIMITER)
            pos = line_end
            state["start"] = pos
            continue
        if kind == "delimiter":
            finish(left, right)
            pos = right
            continue
        if kind != "code":
            if kind in ("identifier", "string"):
                state["pending"] = True
            pos = right
            continue
        ch = sql[pos]
        if ch == "\\":
            following = sql[pos + 1:pos + 2]
            if following in ("g", "G"):
                finish(pos, pos + 2)
                pos += 2
                continue
            # lex_sql reports unsupported commands in both complete passes.
        if ch not in _CLIENT_SPACE:
            state["pending"] = True
        pos += 1
    finish(n, n)
    if cache_key is not None:
        _cache[cache_key] = out
    return out


# ---- classification -----------------------------------------------------------------

def _verdict(kind, category, reason=None):
    return {"kind": kind, "category": category, "reasons": [reason] if reason else []}


def _worst(verdicts, default=None):
    verdicts = [v for v in verdicts if v]
    if not verdicts:
        return default or _verdict("read", "read")
    # Within the same kind, a category confirmed in the danger tone wins.
    worst = max(verdicts, key=lambda v: (_RANK[v["kind"]], v["category"] not in LIGHT_CATEGORIES))
    reasons = []
    for v in sorted(verdicts, key=lambda v: -_RANK[v["kind"]]):
        for r in v["reasons"]:
            if r not in reasons:
                reasons.append(r)
    return {"kind": worst["kind"], "category": worst["category"], "reasons": reasons}


def _flat(code):
    """*code* with everything inside parentheses blanked (the parentheses stay)."""
    out, depth = [], 0
    for ch in code:
        if ch == "(":
            out.append("(" if depth == 0 else " ")
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
            out.append(")" if depth == 0 else " ")
        else:
            out.append(ch if depth == 0 else " ")
    return "".join(out)


def _name(token, idents):
    m = re.match(r"`(\d+)`$", token)
    if m:
        index = int(m.group(1))
        return idents[index] if index < len(idents) else ""
    return token


_OBJECT_WORDS = ("READYSET", "TABLE", "TABLES", "INDEX", "VIEW", "DATABASE", "SCHEMA", "USER", "ROLE", "PROCEDURE",
                 "FUNCTION", "TRIGGER", "EVENT", "SERVER", "TABLESPACE", "LOGFILE", "SEQUENCE", "INSTANCE",
                 "PACKAGE", "RESOURCE", "UNDO", "SPATIAL", "CACHE", "CACHES", "QUERIES")


def _verb(upper):
    words = re.findall(r"[A-Z_]+|@@[A-Z_]+|\(", upper)
    words = [w for w in words if w != "("]
    if not words:
        return ""
    first = words[0]
    if first in ("CREATE", "ALTER", "DROP") and len(words) > 1:
        for w in words[1:8]:
            if w in _OBJECT_WORDS:
                return "%s %s" % (first, w)
        return first
    if first == "SET" and len(words) > 1:
        scope = words[1].lstrip("@")
        if scope in ("GLOBAL", "PERSIST", "PERSIST_ONLY", "SESSION", "LOCAL", "PASSWORD", "TRANSACTION",
                     "NAMES", "ROLE", "DEFAULT", "STATEMENT", "RESOURCE"):
            return "SET " + scope
        return "SET"
    if first in ("EXPLAIN", "DESCRIBE", "DESC"):
        return first + " ANALYZE" if "ANALYZE" in words[1:4] else first
    if first == "ANALYZE":
        return "ANALYZE TABLE" if len(words) > 1 and words[1] in ("TABLE", "TABLES", "NO_WRITE_TO_BINLOG",
                                                                 "LOCAL") else first
    if first in ("START", "STOP", "RESET", "CHANGE", "FLUSH", "LOCK", "UNLOCK", "LOAD", "XA", "RENAME",
                 "PURGE", "INSTALL", "UNINSTALL") and len(words) > 1:
        return "%s %s" % (first, words[1])
    if first == "KILL":
        return "KILL QUERY" if len(words) > 1 and words[1] == "QUERY" else "KILL"
    return first


# Native readers shared by every supported server: MySQL 5.7+, MariaDB
# 10.11+ (VillageSQL follows the MySQL rules). Keep this deliberately
# conservative: an unknown name can resolve to a stored function or a UDF
# (MySQL 9.7 sql/parse_tree_items.cc:269-294). Do not add a version-specific
# name here: on another supported server it could resolve to a stored routine.
# Qualified and quoted names never inherit this exemption. This is a lexical
# safety gate, not a proof about arbitrary SQL or a substitute for privileges.
_READ_FUNCTIONS = frozenset("""
ABS ACOS ASIN ATAN ATAN2 AVG BIT_AND BIT_OR BIT_XOR CEIL CEILING CHAR
CHAR_LENGTH CHARACTER_LENGTH COALESCE CONCAT CONCAT_WS CONNECTION_ID CONV
CONVERT CONVERT_TZ COS COT COUNT CRC32 CURDATE CURRENT_DATE CURRENT_TIME
CURRENT_TIMESTAMP CURRENT_USER CURTIME DATABASE DATE DATE_ADD DATE_FORMAT
DATE_SUB DATEDIFF DAY DAYNAME DAYOFMONTH DAYOFWEEK DAYOFYEAR DEGREES EXP EXTRACT
FIELD FIND_IN_SET FLOOR FORMAT FOUND_ROWS FROM_BASE64 FROM_DAYS FROM_UNIXTIME
GREATEST GROUP_CONCAT HEX HOUR IF IFNULL INSERT INSTR ISNULL JSON_ARRAY
JSON_ARRAYAGG JSON_CONTAINS JSON_CONTAINS_PATH JSON_EXTRACT JSON_KEYS
JSON_LENGTH JSON_OBJECT JSON_OBJECTAGG JSON_QUOTE JSON_TYPE JSON_UNQUOTE
JSON_VALID LCASE LEAST LEFT LENGTH LN LOCATE LOG LOG10 LOG2 LOWER LPAD LTRIM
MAKEDATE MAKETIME MAX MICROSECOND MID MIN MINUTE MOD MONTH MONTHNAME NOW
NULLIF OCT OCTET_LENGTH ORD PI POSITION POW POWER QUARTER QUOTE RADIANS RAND
REPEAT REPLACE REVERSE RIGHT ROUND RPAD RTRIM SCHEMA SECOND SESSION_USER
SHA2 SIGN SIN SLEEP SPACE SQRT STD STDDEV STDDEV_POP STDDEV_SAMP STRCMP
STR_TO_DATE SUBDATE SUBSTR SUBSTRING SUBSTRING_INDEX SUM SYSDATE SYSTEM_USER
TAN TIME TIME_FORMAT TIME_TO_SEC TIMEDIFF TIMESTAMP TIMESTAMPADD TIMESTAMPDIFF
TO_BASE64 TO_DAYS TO_SECONDS TRIM TRUNCATE UCASE UNHEX UNIX_TIMESTAMP UPPER USER
UTC_DATE UTC_TIME UTC_TIMESTAMP UUID UUID_SHORT VAR_POP VAR_SAMP VARIANCE VERSION WEEK WEEKDAY
WEEKOFYEAR YEAR YEARWEEK CAST ROW ROW_COUNT
""".split())

#: MySQL 9.6.0 moves these from sql/item_create.cc into the classic_hashing
#: component (WL#16956, first tag mysql-9.6.0; mysql-9.5.0:sql/item_create.cc
#: still lists them); without the component an unqualified name resolves to a
#: stored function (sql/parse_tree_items.cc:276-292). MariaDB keeps them
#: native (mariadb-10.11.1 sql/item_create.cc).
_HASH_FUNCTIONS = frozenset(("MD5", "SHA", "SHA1"))
#: Window functions: native from MySQL 8.0 (absent from mysql-5.7.44
#: sql/lex.h, present in mysql-8.0.46) and on every supported MariaDB
#: (mariadb-10.11.1 sql/lex.h, sql/item_create.cc).
_WINDOW_FUNCTIONS = frozenset(("RANK", "LAG", "LEAD", "NTILE", "ROW_NUMBER", "CUME_DIST", "DENSE_RANK",
                               "FIRST_VALUE", "LAST_VALUE", "NTH_VALUE", "PERCENT_RANK"))
#: Grammar words that can precede parentheses on MySQL 8.0 (mysql-8.0.46
#: sql/lex.h:507,245,343; absent from mysql-5.7.44) and on every supported
#: MariaDB (mariadb-10.11.1 sql/lex.h:467,230,298). On MySQL 5.7 they can
#: name a stored function.
_WINDOW_WORDS = frozenset(("OVER", "EXCEPT", "INTERSECT"))

# These names depend on IGNORE_SPACE when separated from their opening
# parenthesis (MySQL sql/sql_lex.cc:1618-1633; both engines sql/lex.h).
_SPACE_SENSITIVE_FUNCTIONS = frozenset("""
BIT_AND BIT_OR BIT_XOR CAST COUNT CUME_DIST CURDATE CURTIME
DATE_ADD DATE_FORMAT DATE_SUB DENSE_RANK EXTRACT FIRST_VALUE GROUP_CONCAT JSON_ARRAYAGG
JSON_OBJECTAGG LAG LEAD MAX MID MIN NOW NTH_VALUE
NTILE PERCENT_RANK POSITION RANK SESSION_USER STD STDDEV STDDEV_POP
STDDEV_SAMP SUBDATE SUBSTR SUBSTRING SUM SYSDATE SYSTEM_USER TRIM
VARIANCE VAR_POP VAR_SAMP
""".split())

# These grammar words can precede parentheses without calling a function.
# Only unqualified, unquoted words qualify; db.IN(...) remains unknown.
# _select_parens adds OVER, EXCEPT and INTERSECT per engine and version.
_SELECT_PARENS = frozenset("""
SELECT FROM WHERE HAVING ON USING AS IN EXISTS NOT AND OR XOR ALL ANY SOME
DISTINCT PARTITION BY ORDER GROUP LIMIT OFFSET UNION
JOIN INNER LEFT RIGHT CROSS NATURAL OUTER STRAIGHT_JOIN WHEN THEN ELSE
CASE VALUES VALUE ROWS RANGE BETWEEN FOR FORCE USE IGNORE INDEX KEY
DECIMAL NUMERIC SIGNED UNSIGNED BINARY NCHAR VARCHAR CHARSET
""".split())
#: Identifier characters outside quotes: both lexers accept any byte that
#: starts a multibyte character (MySQL strings/sql_chars.cc my_ismb1st,
#: MariaDB mysys/charset.c is_multi_byte_ident), so with utf8mb4 every
#: non-ASCII character counts, symbols such as € included, not only \w.
_IDENT_CHAR = r"[\w$\u0080-\U0010FFFF]"
_FUNCTION_TOKEN = re.compile(r"`\d+`|''|%s+|[^\s]" % _IDENT_CHAR, re.UNICODE)
_ADMIN_FUNCTION_PREFIXES = ("GROUP_REPLICATION_", "ASYNCHRONOUS_CONNECTION_FAILOVER_",
                            "KEYRING_", "VERSION_TOKENS_", "SERVICE_GET_", "SERVICE_RELEASE_")


def _native_read_functions(engine, server_version):
    """Version-specific readers stay unknown until server facts establish them.

    CURRENT_ROLE: mysql-8.0.11 sql/item_create.cc:1316 and mariadb-10.11.1
    sql/sql_yacc.yy:9850. JSON_VALUE: mysql-8.0.21:sql/sql_yacc.yy:1261,
    10005-10010 adds JSON_VALUE_SYM (absent in mysql-8.0.20); MariaDB's
    checked floor is mariadb-10.11.1:sql/item_create.cc:5787. Other floors
    are checked versions, not claims about first releases. MD5, SHA and SHA1
    leave sql/item_create.cc for the classic_hashing component in MySQL 9.6.0
    (WL#16956, first tag mysql-9.6.0; mysql-9.5.0 still lists them); MariaDB
    keeps them. The window functions are native from MySQL 8.0 (absent from
    mysql-5.7.44 sql/lex.h, present in mysql-8.0.46) and on every supported
    MariaDB (mariadb-10.11.1). Missing engine or version facts return the
    intersection over all supported versions (MySQL 5.7+, MariaDB 10.11+),
    which excludes both groups.
    """
    version = parse_version_tuple(server_version, leading=True,
                                  prefer_mariadb=engine == "mariadb", default=None)
    names = set(_READ_FUNCTIONS)
    if engine == "mariadb" and (version is None or version >= (10, 11, 0)):
        names.update(_HASH_FUNCTIONS)
        names.update(_WINDOW_FUNCTIONS)
    elif engine == "mysql" and version is not None:
        if version >= (8, 0, 0):
            names.update(_WINDOW_FUNCTIONS)
        if version < (9, 6, 0):
            names.update(_HASH_FUNCTIONS)
    if version is not None:
        if ((engine == "mysql" and version >= (8, 0, 11)) or
                (engine == "mariadb" and version >= (10, 11, 1))):
            names.add("CURRENT_ROLE")
        if ((engine == "mysql" and version >= (8, 0, 21)) or
                (engine == "mariadb" and version >= (10, 11, 1))):
            names.add("JSON_VALUE")
    return names


def _select_parens(engine, server_version):
    """Grammar words that can precede parentheses on this server.

    OVER, EXCEPT and INTERSECT are keywords from MySQL 8.0 (mysql-8.0.46
    sql/lex.h:507,245,343; mysql-5.7.44 lacks them, so there they can call a
    stored function) and on every supported MariaDB (mariadb-10.11.1
    sql/lex.h:467,230,298; window functions from 10.2, the set operators from
    10.3). Missing facts keep the intersection over all supported versions.
    """
    version = parse_version_tuple(server_version, leading=True,
                                  prefer_mariadb=engine == "mariadb", default=None)
    names = set(_SELECT_PARENS)
    if engine == "mariadb" and (version is None or version >= (10, 11, 0)):
        names.update(_WINDOW_WORDS)
    elif engine == "mysql" and version is not None and version >= (8, 0, 0):
        names.update(_WINDOW_WORDS)
    return names


def _select_function_checks(upper, idents, native_functions=None, select_parens=None):
    """Inspect calls in the shared scanner's code, never strings/comments.

    Parenthesis pairs make CTE column declarations cheap to recognize without
    swallowing calls inside their bodies. Strings are empty quoted tokens;
    treating one followed by '(' as unknown also covers ANSI_QUOTES function
    names, which the shared scanner otherwise reads as strings.
    """
    matches = list(_FUNCTION_TOKEN.finditer(upper))
    tokens = [match.group() for match in matches]
    pairs, stack = {}, []
    for i, token in enumerate(tokens):
        if token == "(":
            stack.append(i)
        elif token == ")" and stack:
            pairs[stack.pop()] = i
    found = []
    for i, token in enumerate(tokens):
        quoted = token.startswith("`") or token == "''"
        if token.startswith("`"):
            name = idents[int(token[1:-1])].upper()
        else:
            name = token
        qualified = i > 0 and tokens[i - 1] == "."
        # In MariaDB ORACLE mode seq.NEXTVAL is an expression, with no ().
        # The mode is not known here, so a column with this name is ambiguous.
        if qualified and token == "''":
            found.append(_verdict("risky", "unknown", "A quoted identifier may name a sequence expression under ANSI_QUOTES."))
        if qualified and name == "NEXTVAL":
            found.append(_verdict("risky", "sequence", "A qualified NEXTVAL can advance a MariaDB sequence."))
        if i + 1 >= len(tokens) or tokens[i + 1] != "(":
            continue
        if not quoted and not re.match(r"^%s+$" % _IDENT_CHAR, token):
            continue
        end = pairs.get(i + 1)
        # WITH c(cols) AS (...) and derived-table aliases t(cols) declare
        # names, even when quoted. Calls within their bodies are still scanned.
        if not qualified and ((end is not None and tokens[end + 1:end + 3] == ["AS", "("]) or
                              (i > 0 and tokens[i - 1] in ("AS", ")"))):
            continue
        if not qualified and not quoted:
            if name in (select_parens or _SELECT_PARENS):
                continue
            if name in ("GET_LOCK", "RELEASE_LOCK", "RELEASE_ALL_LOCKS", "NEXTVAL", "SETVAL"):
                # The existing SELECT checks supply their precise category.
                continue
            if name == "LAST_INSERT_ID":
                if i + 2 < len(tokens) and tokens[i + 2] == ")":
                    continue
                found.append(_verdict("write", "session", "LAST_INSERT_ID with an argument changes session state."))
                continue
            if name in (native_functions or _READ_FUNCTIONS) and (name not in _SPACE_SENSITIVE_FUNCTIONS or
                                           matches[i].end() == matches[i + 1].start()):
                continue
        if name == "RUN_IN_DUCKDB":
            found.append(_verdict("risky", "server", "run_in_duckdb runs any DuckDB SQL with DuckDB's own access "
                                  "(including files when duckdb_allow_file_io is ON) and executes the query it is given."))
        elif name.startswith(("DUCKDB_LOAD_", "DUCKDB_EXPORT_")) or name in ("DUCKDB_CHECKPOINT", "DUCKDB_ANALYZE"):
            found.append(_verdict("risky", "server", "%s reads or writes server files or changes DuckDB state." % name))
        elif not qualified and token != "''" and name.startswith(_ADMIN_FUNCTION_PREFIXES):
            # A backquoted name still calls the loadable function; only a
            # schema-qualified name means a stored function.
            found.append(_verdict("risky", "server", "This administrative function may change server state."))
        else:
            found.append(_verdict("risky", "unknown", ("BENCHMARK runs an expression many times and can load the server."
                                   if not qualified and not quoted and name == "BENCHMARK" else
                                   "This function is not a verified native reader; "
                                   "it may run a stored routine or a user-defined function with side effects.")))
    return found


# INSERT/REPLACE target columns declare names, not a call to the table.
# Use only the shared scanner's masked code, and accept only a column-name
# list: an unresolved list (especially one containing a call) stays visible.
_INSERT_COLUMN_NAME = r"(?:`\d+`|''|%s+)" % _IDENT_CHAR
_INSERT_TARGET_COLUMNS = re.compile(
    r"\b(?:INSERT|REPLACE)\b(?:\s+(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE)\b)*"
    r"\s*(?:INTO\b)?\s*%s(?:\s*\.\s*%s)?\s*"
    r"(?:PARTITION\s*\([^()]*\)\s*)?(?P<columns>\(\s*(?:%s(?:\s*,\s*%s)*)?\s*\))"
    % (_INSERT_COLUMN_NAME, _INSERT_COLUMN_NAME, _INSERT_COLUMN_NAME, _INSERT_COLUMN_NAME))

# CREATE [TEMPORARY] TABLE name (columns ...): the table name is not a call.
_CREATE_TABLE_TARGET = re.compile(
    r"\bCREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>%s(?:\s*\.\s*%s)?)"
    % (_INSERT_COLUMN_NAME, _INSERT_COLUMN_NAME))


def _write_function_checks(upper, idents, verdict, native_functions=None, select_parens=None):
    """Keep risky expression effects without changing ordinary write reasons.

    Scan the complete statement, including CTEs, SET right-hand sides and
    nested SELECT sources. Only target column declarations and CREATE TABLE
    target names are excluded.
    SELECT's session/lock effects already fit the ordinary write policy;
    calls with a server effect must still require confirmation on Development.
    """
    expressions = _INSERT_TARGET_COLUMNS.sub(
        lambda match: match.group()[:match.start('columns') - match.start()] + ' ', upper)
    expressions = _CREATE_TABLE_TARGET.sub(
        lambda match: match.group()[:match.start('name') - match.start()] + ' ', expressions)
    # Only calls with a known server effect (DuckDB runners and file
    # functions, administrative functions) raise a write to risky. Unknown
    # or stored functions keep the enclosing write's verdict, as before:
    # the statement is already reviewed as a write.
    found = [check for check in _select_function_checks(expressions, idents, native_functions, select_parens)
             if check['kind'] == 'risky' and check['category'] == 'server']
    if not found:
        return verdict
    # Keep a concrete server effect (including an existing CALL DuckDB
    # verdict) ahead of unknown calls or the enclosing write's category.
    verdicts = found + [verdict]
    verdicts.sort(key=lambda check: check['category'] == 'server', reverse=True)
    return _worst(verdicts)


def _select_checks(upper, idents, into=True, native_functions=None, select_parens=None):
    """The SELECT expression checks; *into* False skips INTO (an explained
    INSERT INTO or SELECT ... INTO writes nothing)."""
    found = _select_function_checks(upper, idents, native_functions, select_parens)
    if into and re.search(r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b", upper):
        found.append(_verdict("write", "file", "INTO OUTFILE or DUMPFILE writes a file on the database server host "
                                               "(it needs the FILE privilege)."))
    elif into and re.search(r"\bINTO\b", upper):
        found.append(_verdict("write", "session", "INTO assigns the result to variables."))
    if re.search(r"\bFOR\s+(?:UPDATE|SHARE)\b|\bLOCK\s+IN\s+SHARE\s+MODE\b", upper):
        found.append(_verdict("write", "locking_read",
                              "A locking read (FOR UPDATE, FOR SHARE, LOCK IN SHARE MODE) locks the rows it reads "
                              "until the transaction ends; other sessions that change them wait."))
    if ":=" in upper:
        found.append(_verdict("write", "session", "The := operator assigns user variables."))
    if re.search(r"\b(?:GET_LOCK|RELEASE_LOCK|RELEASE_ALL_LOCKS)\s*\(", upper):
        found.append(_verdict("write", "lock", "This built-in takes or releases a named user lock."))
    if re.search(r"\b(?:NEXTVAL|SETVAL)\s*\(|\bNEXT\s+VALUE\s+FOR\b", upper):
        found.append(_verdict("write", "sequence", "NEXTVAL, SETVAL and NEXT VALUE FOR change a sequence."))
    return _worst(found, _verdict("read", "read"))


def _always_true(where):
    text = " ".join(where.split())
    return bool(re.match(r"^\(?\s*(?:TRUE|NOT\s+FALSE|NOT\s+0|[1-9]\d*|''\s*=\s*''|(\d+)\s*=\s*\1)\s*\)?$", text))


#: Longest WHERE clause the key check reads; a longer one is judged risky.
MAX_WHERE_CHECK = 20000
_WHERE_TOKEN = re.compile(r"\s*(?:(`\d+`|[A-Z_$][A-Z0-9_$]*)|(<=>|<=|>=|<>|!=|=|<|>)|(''|-?\d+(?:\.\d+)?|\?|:[A-Z_]\w*|"
                          r"@[A-Z0-9_$.]+|@''|0X[0-9A-F]+|X'')|(\.)|(\()|(\))|(\S))")
_LITERAL_WORDS = ("NULL", "TRUE", "FALSE")


def _key_conditions(where, idents):
    """Key columns WHERE pins to values: ``col = literal``, ``literal = col``,
    ``col <=> literal`` and ``col IN (...)``, not negated. One linear pass."""
    tokens = []
    for m in _WHERE_TOKEN.finditer(where):
        if m.group(1):
            word = m.group(1)
            tokens.append(("literal" if word in _LITERAL_WORDS else "name", word))
        elif m.group(2):
            tokens.append(("op", m.group(2)))
        elif m.group(3):
            tokens.append(("literal", m.group(3)))
        elif m.group(4):
            tokens.append(("dot", "."))
        elif m.group(5):
            tokens.append(("open", "("))
        elif m.group(6):
            tokens.append(("close", ")"))
        else:
            tokens.append(("other", m.group(7)))
    # Fold qualified names (t.col, db.t.col) into their last part.
    folded = []
    for kind, value in tokens:
        if folded and folded[-1][0] == "dot" and kind == "name" and len(folded) > 1 and folded[-2][0] == "name":
            folded.pop()
            folded[-1] = ("name", value)
        else:
            folded.append((kind, value))
    used = set()
    for i, (kind, value) in enumerate(folded):
        if kind != "name" or value in ("AND", "OR", "XOR", "NOT", "IS", "IN", "LIKE", "BETWEEN"):
            continue
        negated = i > 0 and folded[i - 1] == ("name", "NOT") or \
            i > 1 and folded[i - 1][0] == "open" and folded[i - 2] == ("name", "NOT")
        if negated:
            continue
        nxt = folded[i + 1] if i + 1 < len(folded) else None
        after = folded[i + 2] if i + 2 < len(folded) else None
        prev = folded[i - 1] if i > 0 else None
        before = folded[i - 2] if i > 1 else None
        if nxt and nxt[0] == "op" and nxt[1] in ("=", "<=>") and after and after[0] == "literal":
            used.add(_name(value, idents).lower())
        elif nxt == ("name", "IN") and after and after[0] == "open" and i + 3 < len(folded) and \
                folded[i + 3][0] == "literal":
            used.add(_name(value, idents).lower())
        elif prev and prev[0] == "op" and prev[1] in ("=", "<=>") and before and before[0] == "literal" and \
                not (i > 2 and folded[i - 3] == ("name", "NOT")):
            used.add(_name(value, idents).lower())
    return used


def _update_delete(verb, upper, idents, key_columns):
    flat = _flat(upper)
    where = re.search(r"\bWHERE\b", flat)
    does = "changes" if verb == "UPDATE" else "deletes"
    if not where:
        return _verdict("risky", "dml", "%s without a WHERE clause %s every row of the table." % (verb, does))
    rest_flat = flat[where.end():]
    end = re.search(r"\b(?:ORDER\s+BY|LIMIT|RETURNING)\b", rest_flat)
    condition = upper[where.end():where.end() + end.start()] if end else upper[where.end():]
    if _always_true(condition):
        return _verdict("risky", "dml", "The WHERE clause is always true, so %s %s every row." % (verb, does))
    if key_columns is None:
        return _verdict("risky", "dml", "%s %s the rows WHERE selects, and myflames could not check whether WHERE "
                                        "pins a key column, so it may %s many rows." % (verb, does, does[:-1]))
    keys = {str(k).lower() for k in key_columns if k}
    if len(condition) > MAX_WHERE_CHECK:
        return _verdict("risky", "dml", "The WHERE clause is too long for myflames to check its key columns.")
    if re.search(r"\b(?:OR|XOR)\b|\|\|", condition):
        return _verdict("risky", "dml", "The WHERE clause uses OR, so myflames cannot tell how many rows %s %s."
                        % (verb, does))
    used = sorted(_key_conditions(condition, idents) & keys)
    if not used:
        return _verdict("risky", "dml", "The WHERE clause pins no key column (%s) to a value, so %s may %s many rows."
                        % (", ".join(sorted(keys)) or "the table has no key", verb, does[:-1]))
    return _verdict("write", "dml", "%s %s the rows WHERE selects by key column %s." % (verb, does, ", ".join(used)))


_SET_ITEM = re.compile(r"\s*(?:(GLOBAL|PERSIST_ONLY|PERSIST|SESSION|LOCAL)\s+|@@(GLOBAL|PERSIST_ONLY|PERSIST|SESSION|"
                       r"LOCAL)\s*\.\s*|(@@)|(@))?\s*(''|%s(?:\s*\.\s*%s)?|[A-Z0-9_$.]+)\s*(?::=|=)" % (_IDENT, _IDENT))


# A function call (a stored function can write; GET_LOCK takes a named lock),
# a := assignment, a subquery (SELECT or TABLE) or a MariaDB sequence advance (NEXT VALUE FOR is
# a general expression there) in a value. Any call counts, pure or not: a name
# of identifier characters (_IDENT_CHAR: letters, digits, _, $ and any
# non-ASCII character), a quoted name (`f`, or "f" under ANSI_QUOTES, which the
# scanner masks as the string '') or a string followed by "(". The value is
# the scanner's code: strings are '' and quoted identifiers `N`, so a
# parenthesis inside a string literal never counts.
_SET_VALUE_WRITES = re.compile(r"(?:%s|[`'\"])\s*\(|:=|\b(?:SELECT|TABLE)\b|\bNEXT\s+VALUE\s+FOR\b" % _IDENT_CHAR,
                               re.I)
# myflames' own text value (variables._text_literal via perf_common.literal):
# exactly one hex string converted to utf8mb4 and nothing else. Only this form,
# anchored to the whole value, is exempt from the call test above.
_SET_TEXT_LITERAL = re.compile(r"\s*CONVERT\(\s*X''\s+USING\s+UTF8MB4\s*\)\s*", re.I)
_QUALIFIED_PART = re.compile(r"\.\s*(`\d+`|''|[\w$]+)")


def _set_value_writes(value, idents):
    """True when a SET value (scanner code after ``=``) can change state."""
    if _SET_TEXT_LITERAL.fullmatch(value):
        return False
    if _SET_VALUE_WRITES.search(value):
        return True
    # In MariaDB sql_mode=ORACLE, seq.NEXTVAL (quoted or not) advances a
    # sequence without parentheses (sql_lex.cc create_item_ident); a quoted
    # part after a dot may be an ANSI_QUOTES name, so it counts too.
    for part in _QUALIFIED_PART.finditer(value):
        token = part.group(1)
        if token == "''" or _name(token, idents).upper() == "NEXTVAL":
            return True
    return False


#: Client character sets whose reading of the editor's UTF-8 bytes matches the
#: classifier's (MySQL utf8 is utf8mb3; MariaDB utf8 is utf8mb3, or utf8mb4
#: when old_mode drops UTF8_IS_UTF8MB3). Under a multibyte set such as gbk or
#: big5 the server pairs the last byte of a UTF-8 character with a following
#: backslash or backtick (mysql-server sql/sql_lex.cc, my_ismbchar; MariaDB
#: the same), so a statement the classifier reads as one string can carry a
#: second statement.
UTF8_CLIENT_CHARSETS = frozenset(("utf8mb4", "utf8mb3", "utf8"))
CLIENT_CHARSET_REASON = ("Changes the client character set. myflames sends UTF-8, and another character set "
                         "changes how the server reads the statements that follow.")
CHARSET_CLIENT_CLAUSE = ("NOT (LOWER(@@SESSION.character_set_client) IN (%s))"
                         % ", ".join("'%s'" % name for name in sorted(UTF8_CLIENT_CHARSETS)))
CHARSET_GUARD_REFUSAL = "The server's client character set is not UTF-8; non-ASCII SQL was not executed."


def charset_session_guard():
    """One ASCII SQL statement that raises ERROR 1242 when the executing
    session's ``character_set_client`` is outside :data:`UTF8_CLIENT_CHARSETS`.

    Send it in the same ``COM_QUERY`` packet as the non-ASCII SQL (framed with
    ``DELIMITER``): MySQL (``sql/sql_parse.cc:2167-2243``) and MariaDB
    (``sql/sql_parse.cc:1900-1906``) stop the packet at the first error before
    lexing later statements.
    """
    return ["SET @myflames_target = (SELECT 1 FROM (SELECT 1 UNION ALL SELECT 1) AS g WHERE %s);"
            % CHARSET_CLIENT_CLAUSE]


def with_charset_guard(guard):
    """Append :data:`CHARSET_CLIENT_CLAUSE` to a single-line target guard."""
    if len(guard) != 1 or not isinstance(guard[0], str) or not guard[0].endswith(");"):
        raise ValueError("Invalid target guard")
    if "@@SESSION.character_set_client" in guard[0]:
        return list(guard)
    return [guard[0][:-2] + " OR %s);" % CHARSET_CLIENT_CLAUSE]


def session_guard_for_statements(guard, statements):
    """Return *guard* with :data:`CHARSET_CLIENT_CLAUSE` when any statement
    carries non-ASCII text, matching what :func:`target_guarded_script` sends."""
    if not guard:
        return list(guard or ())
    if any(isinstance(s, str) and s and not s.isascii() for s in (statements or ())):
        return with_charset_guard(guard)
    return list(guard)


def choose_packet_delimiter(texts):
    """Pick a client DELIMITER (at most 15 bytes) absent from all *texts*."""
    items = [t for t in texts if t]
    chosen = next((value for value in _TARGET_DELIMITERS if all(value not in text for text in items)), None)
    if chosen is not None:
        return chosen
    import secrets
    # Both clients store at most 15 delimiter bytes: mysql-8.4.7
    # client/mysql.cc:226,4415 and mariadb-11.4.9:281,4597.
    while chosen is None or any(chosen in text for text in items):
        chosen = "__mf_" + secrets.token_hex(4) + "__"
    return chosen


def _utf8_client_charset(value, idents, collate=False):
    """True when *value* (the text after NAMES, CHARACTER SET, CHARSET or
    character_set_client =) names a UTF-8 client character set.

    Strings are masked in the code and DEFAULT, variables and expressions
    name a set the classifier cannot see, so none of them count: only a
    bare or backquoted name from UTF8_CLIENT_CHARSETS, with an optional
    COLLATE of the same family after NAMES.
    """
    name = r"(`\d+`|[A-Z0-9_]+|'')"
    m = re.match(r"\s*" + name + (r"(?:\s+COLLATE\s+" + name + r")?" if collate else "") + r"\s*$", value, re.I)
    if not m:
        return False
    # A masked string is read from the statement's string literals
    # (_Idents.strings, lexer order). When the statement holds only this
    # value's strings their order is known; otherwise every string must be
    # an exact set name, so no masked value can be anything else.
    strings = getattr(idents, "strings", None)
    quoted = [g for g in m.groups() if g == "''"]
    if quoted and strings is None:
        return False
    if quoted and len(strings) == len(quoted):
        values = iter(strings)
        charset = next(values) if m.group(1) == "''" else _name(m.group(1), idents)
        collation = (next(values) if m.group(2) == "''" else _name(m.group(2), idents)) \
            if collate and m.group(2) else None
    elif quoted:
        if not all(s.lower() in UTF8_CLIENT_CHARSETS for s in strings):
            return False
        charset = strings[0] if m.group(1) == "''" else _name(m.group(1), idents)
        # A quoted COLLATE value is an exact set name here, never a
        # collation; a bare one is still checked below.
        collation = _name(m.group(2), idents) if collate and m.group(2) and m.group(2) != "''" else None
    else:
        charset = _name(m.group(1), idents)
        collation = _name(m.group(2), idents) if collate and m.group(2) else None
    if charset.lower() not in UTF8_CLIENT_CHARSETS:
        return False
    return collation is None or bool(_UTF8_CHARSET_NAME.fullmatch(collation))


_UTF8_CHARSET_NAME = re.compile(r"(?:utf8mb4|utf8mb3|utf8)(?:_[A-Za-z0-9_]+)?", re.I)


class _Idents(list):
    """A statement's identifiers, plus its string literals in lexer order when
    they are all UTF-8 character set or collation names, so
    ``SET NAMES 'utf8mb4'`` keeps its read verdict although strings are masked
    in the code (see _utf8_client_charset)."""
    strings = None


def _with_string_facts(stmt):
    """*stmt*'s identifiers, marked when a SET statement's only string
    literals are UTF-8 character set or collation names (token spans come from
    the server lexer, so a masked '' is exactly one of them)."""
    idents = stmt["idents"]
    code = stmt["code"]
    if "''" not in code or not re.match(r"\s*SET\b", code, re.I):
        return idents
    text, start, strings = stmt["text"], stmt["start"], []
    for kind, left, right in stmt.get("token_spans") or ():
        if kind != "string":
            continue
        body = text[left - start + 1:right - start - 1]
        if not _UTF8_CHARSET_NAME.fullmatch(body):
            return idents
        strings.append(body)
    if not strings or len(strings) != code.count("''"):
        return idents
    marked = _Idents(idents)
    marked.strings = strings
    return marked


def _set_items(rest, idents, scoped=True):
    """Verdicts for a comma list of SET assignments (*rest* is after SET).

    NAMES, CHARACTER SET and CHARSET are one item of the list, so
    ``SET NAMES utf8mb4, GLOBAL read_only = 0`` is judged by every item.
    *scoped* False reads the list of MariaDB SET STATEMENT, whose variables
    last one statement: only the risky ones count there.
    """
    found = []
    flat_rest = _flat(rest)
    cuts = [-1] + [i for i, ch in enumerate(flat_rest) if ch == ","] + [len(rest)]
    for a, b in zip(cuts, cuts[1:]):
        piece = rest[a + 1:b]
        if not piece.strip():
            found.append(_verdict("risky", "unknown", "myflames could not read this SET statement."))
            continue
        names = re.match(r"\s*(?:NAMES|CHARACTER\s+SET|CHARSET)\b", piece)
        if names:
            if _utf8_client_charset(piece[names.end():], idents, collate=True):
                found.append(_verdict("read", "session", "Changes the character set of this session only."))
            else:
                found.append(_verdict("write", "session", CLIENT_CHARSET_REASON))
            continue
        m = _SET_ITEM.match(piece)
        if not m:
            found.append(_verdict("risky", "unknown", "myflames could not read this SET statement."))
            continue
        scope = m.group(1) or m.group(2)
        variable = _name(re.split(r"\s*\.\s*", m.group(5))[-1], idents).lower()
        if not scoped:
            # MariaDB SET STATEMENT values are expressions too (sql_yacc.yy
            # set_stmt_option: set_expr_or_default). The server refuses stored
            # functions and table references there, but built-ins such as
            # GET_LOCK and := assignments run; flagging any call stays safe.
            if _set_value_writes(piece[m.end():], idents):
                found.append(_verdict("write", "session", "The value calls a function, assigns a variable or runs a "
                                                          "subquery, which can change data."))
            if variable in SESSION_RISKY_VARIABLES:
                found.append(_verdict("risky", "replication", SESSION_RISKY_VARIABLES[variable]))
            elif variable in SESSION_GUARD_VARIABLES or variable == "character_set_client":
                found.append(_verdict("write", "session", "SET STATEMENT changes %s for the statement, which lifts "
                                                          "a protection of this session." % variable))
            elif scope or m.group(3) or m.group(4):
                found.append(_verdict("risky", "unknown", "myflames could not read this SET STATEMENT."))
            continue
        if m.group(4):
            found.append(_verdict("write", "session", "Assigns a user variable in this session."))
        elif scope == "GLOBAL":
            found.append(_verdict("risky", "global", "SET GLOBAL changes %s for the whole server until it restarts."
                                  % variable))
        elif scope == "PERSIST":
            found.append(_verdict("risky", "persist", "SET PERSIST changes %s now and writes it to mysqld-auto.cnf, "
                                                      "so it also applies after a restart." % variable))
        elif scope == "PERSIST_ONLY":
            found.append(_verdict("risky", "persist", "SET PERSIST_ONLY writes %s to mysqld-auto.cnf for the next "
                                                      "restart." % variable))
        elif variable in SESSION_RISKY_VARIABLES:
            found.append(_verdict("risky", "replication", SESSION_RISKY_VARIABLES[variable]))
        elif variable == "character_set_client" and not _utf8_client_charset(piece[m.end():], idents):
            found.append(_verdict("write", "session", CLIENT_CHARSET_REASON))
        elif variable in SESSION_READ_VARIABLES:
            if _set_value_writes(piece[m.end():], idents):
                found.append(_verdict("write", "session", "The value calls a function, assigns a variable or runs a "
                                                          "subquery, which can change data."))
            else:
                found.append(_verdict("read", "session", "Changes %s for this session only." % variable))
        else:
            found.append(_verdict("write", "session", "Changes %s for this session only." % variable))
    return found


# The FOR that ends a MariaDB SET STATEMENT assignment list. Values are
# expressions (sql_yacc.yy set_stmt_option), and the only FOR an expression
# can hold outside parentheses is the sequence form NEXT VALUE FOR s or
# PREVIOUS VALUE FOR s (sql_yacc.yy column_default_non_parenthesized_expr).
_SET_STATEMENT_FOR = re.compile(r"(?<![@$])\bFOR\b")
_SEQUENCE_VALUE_FOR = re.compile(r"\b(?:NEXT|PREVIOUS)\s+VALUE\s*$")


def _set_statement_for(flat):
    """The match of the FOR that starts the statement after SET STATEMENT's
    assignments in *flat* (code with parentheses blanked), or None."""
    for found in _SET_STATEMENT_FOR.finditer(flat):
        if not _SEQUENCE_VALUE_FOR.search(flat[:found.start()]):
            return found
    return None


def _set_checks(upper, idents):
    head = re.match(r"\s*SET\b", upper)
    if head is None:
        return _verdict("risky", "unknown", "myflames could not read this SET statement.")
    rest = upper[head.end():]
    if re.match(r"\s*PASSWORD\b", rest):
        return _verdict("risky", "account", "SET PASSWORD changes an account password.")
    if re.match(r"\s*DEFAULT\s+ROLE\b", rest):
        return _verdict("risky", "account", "SET DEFAULT ROLE changes which roles an account gets at login.")
    if re.match(r"\s*ROLE\b", rest):
        return _verdict("write", "session", "SET ROLE changes the roles active in this session.")
    if re.match(r"\s*RESOURCE\s+GROUP\b", rest):
        return _verdict("write", "server", "SET RESOURCE GROUP moves threads to another resource group.")
    m = re.match(r"\s*(?:(GLOBAL|SESSION|LOCAL|PERSIST|PERSIST_ONLY)\s+)?TRANSACTION\b", rest)
    if m:
        if m.group(1) in ("GLOBAL", "PERSIST", "PERSIST_ONLY"):
            return _verdict("risky", "global", "SET %s TRANSACTION changes the default for every new session."
                            % m.group(1))
        if re.search(r"\bREAD\s+WRITE\b", rest):
            return _verdict("write", "session", "READ WRITE lets this session's next transactions change data.")
        return _verdict("read", "session", "Sets this session's next transactions only.")
    if re.match(r"\s*STATEMENT\b", rest):
        found = _set_statement_for(_flat(upper))
        if not found:
            return _verdict("risky", "unknown", "myflames could not read this SET STATEMENT.")
        statement_at = re.match(r"\s*STATEMENT\b", rest).end() + (len(upper) - len(rest))
        variables = _set_items(upper[statement_at:found.start()], idents, scoped=False)
        inner = _classify_code(upper[found.end():], idents, None)
        inner = _worst([inner] + variables)
        inner["reasons"] = inner["reasons"] + ["SET STATEMENT changes variables for this one statement."]
        return inner
    return _worst(_set_items(rest, idents), _verdict("risky", "unknown", "myflames could not read this SET statement."))


_REPLICATION_WORDS = r"(?:REPLICA|SLAVE|SLAVES|GROUP_REPLICATION|ALL)"


def _classify_code(upper, idents, key_columns, native_functions=None, select_parens=None):
    """Verdict for one statement's masked code, upper-cased."""
    upper = upper.strip()
    text = upper
    lead = re.match(r"^[\s(]*([A-Z_]+)", text)
    if not lead:
        return _verdict("risky", "unknown", "myflames could not tell what this statement does.")
    word = lead.group(1)
    after = text[lead.end():]
    nxt = re.match(r"\s*([A-Z_]+)", after)
    second = nxt.group(1) if nxt else ""

    if word in ("SELECT", "TABLE", "VALUES"):
        return _select_checks(upper, idents, native_functions=native_functions, select_parens=select_parens)
    if word == "WITH":
        flat = _flat(text)
        main = re.search(r"\b(SELECT|TABLE|VALUES|UPDATE|DELETE|INSERT|REPLACE)\b", flat[lead.end():])
        if not main:
            return _select_checks(upper, idents, native_functions=native_functions, select_parens=select_parens)
        verb = main.group(1)
        at = lead.end() + main.start()
        if verb in ("UPDATE", "DELETE"):
            return _update_delete(verb, text[at:], idents, key_columns)
        if verb in ("INSERT", "REPLACE"):
            return _verdict("write", "dml", "%s adds rows." % verb)
        return _select_checks(upper, idents, native_functions=native_functions, select_parens=select_parens)
    if word == "HANDLER":
        # Both engines retain OPEN's MDL ticket with MDL_EXPLICIT duration
        # (sql/sql_handler.cc). Match the operation after the table name,
        # not OPEN inside a quoted name, READ predicate or alias.
        # Quoted names need no following space; bare names must stay whole.
        name = r"(?:`\d+`|''|%s+(?!%s))" % (_IDENT_CHAR, _IDENT_CHAR)
        if re.match(r"\s*%s(?:\s*\.\s*%s)?\s*OPEN\b" % (name, name), after):
            return _verdict("risky", "lock", "HANDLER OPEN holds a metadata lock on the table until "
                                            "HANDLER CLOSE or the session ends")
        # HANDLER READ evaluates its WHERE expression on the server; apply
        # the SELECT expression checks (functions, :=, named locks) to it.
        return _select_checks(upper, idents, native_functions=native_functions, select_parens=select_parens)
    if word == "SHOW":
        # SHOW's WHERE and expression parts are evaluated by the server
        # (sql/sql_show.cc evaluates the condition like a SELECT WHERE), so
        # SHOW TABLES WHERE GET_LOCK('x', 0) would take a named lock. Apply
        # the SELECT expression checks instead of trusting the verb.
        return _select_checks(upper, idents, native_functions=native_functions, select_parens=select_parens)
    if word == "GET":
        # GET DIAGNOSTICS only assigns variables (session state).
        return _verdict("write", "session", "GET DIAGNOSTICS assigns condition information to variables.")
    if word in ("HELP", "USE", "CHECKSUM", "SIGNAL", "RESIGNAL", "DEALLOCATE"):
        return _verdict("read", "session" if word in ("USE", "DEALLOCATE") else "read")
    if word == "PREPARE":
        # MariaDB accepts any expression after FROM and evaluates it at
        # PREPARE (mariadb sql/sql_yacc.yy prepare, sql/sql_prepare.cc
        # get_dynamic_sql_string), so GET_LOCK or := there already took
        # effect. MySQL takes a string literal or a user variable only
        # (mysql sql/sql_yacc.yy prepare). Only those two stay a read; every
        # other source gets the SELECT expression checks.
        source = re.match(r"\s*(?:`\d+`|''|[A-Z_$][A-Z0-9_$]*)\s+FROM\s+(.+)$", after, re.S)
        if source and re.match(r"^(?:''|@(?:[\w$.]+|`\d+`|''))$", source.group(1)):
            return _verdict("read", "session", "PREPARE only prepares a statement; EXECUTE runs it.")
        expr = source.group(1) if source else after
        return _select_checks(expr, idents, native_functions=native_functions, select_parens=select_parens)
    if word in ("EXPLAIN", "DESCRIBE", "DESC"):
        rest = after
        analyzed = False
        while True:
            m = re.match(r"\s*(ANALYZE\b|EXTENDED\b|PARTITIONS\b|FORMAT\s*=\s*[A-Z_]+|INTO\s+@\S+)", rest)
            if not m:
                break
            if m.group(1).startswith("ANALYZE"):
                analyzed = True
            if m.group(1).startswith("INTO"):
                return _verdict("write", "session", "EXPLAIN ... INTO assigns the plan to a user variable.")
            rest = rest[m.end():]
        if re.match(r"\s*\([\s(]*SET\b", rest):
            # Keep an unreadable SET behind EXPLAIN on the same refusal
            # path as a parenthesized SET at the statement head.
            return _set_checks(rest, idents)
        if analyzed and rest.strip():
            inner = _classify_code(rest, idents, key_columns, native_functions, select_parens)
            inner["reasons"] = ["EXPLAIN ANALYZE runs the statement."] + inner["reasons"]
            return inner
        # Plain EXPLAIN does not run the statement, but planning evaluates
        # constant parts: a derived table without tables is materialized
        # while the plan is built (sql/sql_derived.cc; sql/sql_lex.cc
        # has_tables()), so GET_LOCK, :=, sequences and, before MySQL 8.0.42,
        # 8.4.5 and 9.3.0, stored functions in it take effect (Bug#37560280).
        if re.match(r"\s*(?:CREATE|ALTER|DROP|RENAME|TRUNCATE|GRANT|REVOKE)\b", rest):
            # EXPLAIN takes no DDL on either engine: the server refuses it
            # with a syntax error and runs nothing.
            return _verdict("read", "read")
        # INSERT/REPLACE's target column list is names, not a call: drop it
        # (a column list holds no parentheses) and check the value expressions.
        target = re.match(r"\s*(?:INSERT|REPLACE)\b(?:\s+(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE)\b)*"
                          r"\s*(?:INTO\b)?\s*(?:`\d+`|[A-Z0-9_$]+)(?:\s*\.\s*(?:`\d+`|[A-Z0-9_$]+))?"
                          r"\s*(?:PARTITION\s*\([^()]*\)\s*)?\(", rest)
        if target and ")" in rest[target.end():]:
            close = rest.index(")", target.end())
            if "(" not in rest[target.end():close]:
                rest = rest[:target.end() - 1] + " " + rest[close + 1:]
        verdict = _select_checks(rest, idents, into=False, native_functions=native_functions,
                                 select_parens=select_parens)
        if verdict["kind"] != "read":
            verdict["reasons"] = ["EXPLAIN evaluates constant expressions and derived tables while it plans "
                                  "the statement."] + verdict["reasons"]
        return verdict
    if word == "ANALYZE":
        if re.match(r"\s*(?:SELECT|UPDATE|DELETE|INSERT|REPLACE|WITH|FORMAT\b|\()", after):
            inner_text = re.sub(r"^\s*FORMAT\s*=\s*[A-Z_]+", "", after)
            inner = _classify_code(inner_text, idents, key_columns, native_functions, select_parens)
            inner["reasons"] = ["MariaDB ANALYZE runs the statement."] + inner["reasons"]
            return inner
        return _verdict("write", "maintenance", "ANALYZE TABLE updates index statistics.")
    if word == "CHECK":
        return _verdict("write", "maintenance", "CHECK TABLE is table maintenance, not a plain read.")
    if word == "SET":
        return _set_checks(text, idents)
    if word == "RESET":
        if second == "PERSIST":
            return _verdict("risky", "persist", "RESET PERSIST removes settings from mysqld-auto.cnf.")
        if second == "QUERY":
            return _verdict("write", "server", "RESET QUERY CACHE empties the query cache.")
        return _verdict("risky", "replication", "RESET %s discards replication or binary log state." % second)
    if word == "KILL":
        if second == "QUERY":
            return _verdict("risky", "kill", "KILL QUERY stops another session's running statement.")
        return _verdict("risky", "kill", "KILL ends another session and rolls back its open transaction.")
    if word == "START":
        if second == "TRANSACTION":
            if re.search(r"\bREAD\s+WRITE\b", after):
                return _verdict("write", "transaction", "START TRANSACTION READ WRITE allows changes even when the "
                                                        "session is read-only.")
            return _verdict("read", "transaction")
        if re.match(r"\s*" + _REPLICATION_WORDS + r"\b", after):
            return _verdict("risky", "replication", "START %s changes replication." % second)
        return _verdict("risky", "unknown", "myflames could not tell what this START statement does.")
    if word == "STOP":
        if re.match(r"\s*" + _REPLICATION_WORDS + r"\b", after):
            return _verdict("risky", "replication", "STOP %s changes replication." % second)
        return _verdict("risky", "unknown", "myflames could not tell what this STOP statement does.")
    if word == "BEGIN":
        if re.match(r"\s*NOT\s+ATOMIC\b", after):
            return _verdict("risky", "unknown", "A compound statement can run any statement inside it.")
        return _verdict("read", "transaction")
    if word in ("ROLLBACK", "SAVEPOINT", "RELEASE"):
        return _verdict("read", "transaction")
    if word == "COMMIT":
        return _verdict("write", "transaction", "COMMIT makes this session's changes permanent.")
    if word == "XA":
        if second == "RECOVER":
            return _verdict("read", "transaction")
        if second in ("COMMIT", "ROLLBACK"):
            return _verdict("risky", "transaction", "XA %s can end a prepared transaction that another session "
                                                    "started." % second)
        return _verdict("write", "transaction", "XA %s is part of a distributed transaction." % second)
    if word == "CHANGE":
        return _verdict("risky", "replication", "CHANGE %s changes replication settings." % second)
    if word == "PURGE":
        return _verdict("risky", "replication", "PURGE BINARY LOGS deletes binary log files.")
    if word == "CLONE":
        return _verdict("risky", "clone", "CLONE copies or replaces a data directory.")
    if word in ("GRANT", "REVOKE"):
        return _verdict("risky", "account", "%s changes account privileges." % word)
    if word in ("CREATE", "ALTER", "DROP", "RENAME"):
        if word == "DROP" and second == "PREPARE":
            return _verdict("read", "session")
        if re.match(r"\s*(?:OR\s+REPLACE\s+)?(?:USER|ROLE)\b", after):
            return _verdict("risky", "account", "%s %s changes accounts." % (word, re.match(
                r"\s*(?:OR\s+REPLACE\s+)?(USER|ROLE)", after).group(1)))
        if word in ("CREATE", "DROP") and re.match(r"\s*(?:OR\s+REPLACE\s+)?TEMPORARY\s+TABLES?\b", after):
            return _verdict("write", "ddl_temporary", "A temporary table exists only in this session.")
        if word == "ALTER" and second == "READYSET":
            return _verdict("risky", "server", "ALTER READYSET changes the Readyset server's replication, tables, "
                                               "memory or mode.")
        if word == "CREATE" and re.match(r"\s*(?:(?:DEEP|SHALLOW)\s+)?CACHE\b", after):
            return _verdict("risky", "server", "CREATE CACHE adds or replaces a Readyset query cache.")
        if word == "DROP" and re.match(
                r"\s*(?:CACHE\b|ALL\s+(?:(?:DEEP|SHALLOW)\s+)?CACHES\b|ALL\s+PROXIED\s+QUERIES\b)", after):
            return _verdict("risky", "server", "DROP CACHE removes Readyset query caches or recorded proxied queries.")
        if word == "ALTER" and second == "INSTANCE":
            return _verdict("risky", "server", "ALTER INSTANCE changes the whole server.")
        if re.match(r"\s*(?:OR\s+REPLACE\s+)?SERVER\b", after):
            return _verdict("risky", "server", "%s SERVER changes a federated server definition." % word)
        return _verdict("risky", "ddl", "DDL changes the schema, commits any open transaction, and can wait for "
                                        "a metadata lock that blocks the table's other users.")
    if word == "TRUNCATE":
        return _verdict("risky", "ddl", "TRUNCATE removes every row and cannot be rolled back.")
    if word == "OPTIMIZE":
        return _verdict("risky", "maintenance", "OPTIMIZE TABLE rebuilds the table.")
    if word == "REPAIR":
        return _verdict("risky", "maintenance", "REPAIR TABLE repairs the table.")
    if word == "LOAD":
        if second in ("DATA", "XML"):
            return _verdict("risky", "bulk", "LOAD %s inserts rows from a file." % second)
        return _verdict("write", "server", "LOAD INDEX INTO CACHE preloads indexes.")
    if word == "CACHE":
        return _verdict("write", "server", "CACHE INDEX assigns indexes to a key cache.")
    if word in ("INSERT", "REPLACE"):
        reason = ("REPLACE deletes a row with the same key, then inserts." if word == "REPLACE"
                  else "INSERT adds rows.")
        return _verdict("write", "dml", reason)
    if word in ("UPDATE", "DELETE"):
        return _update_delete(word, text[text.index(word):], idents, key_columns)
    if word == "LOCK":
        return _verdict("risky", "lock", "LOCK %s makes other sessions that need what it locks wait until it is "
                                         "released." % second)
    if word == "UNLOCK":
        return _verdict("read", "lock")
    if word == "FLUSH":
        if re.match(r"\s*(?:CACHE\b|ALL\s+SHALLOW\s+CACHES\b)", after):
            return _verdict("risky", "server", "FLUSH CACHE discards cached Readyset entries so later reads refresh "
                                               "from upstream.")
        if re.search(r"\bTABLES?\b", _flat(text)):
            return _verdict("risky", "server", "FLUSH TABLES waits for running statements and makes new ones "
                                               "wait; WITH READ LOCK blocks every write.")
        return _verdict("write", "server", "FLUSH reloads or resets server state.")
    if word == "DO":
        return _verdict("risky", "unknown", "DO evaluates expressions without returning a result, so it runs only "
                                            "for their effects; a stored function can change data.")
    if word in ("CALL", "EXECUTE"):
        call = re.match(r"\s*(`\d+`|[A-Z_$][A-Z0-9_$]*)\s*\.\s*(`\d+`|[A-Z_$][A-Z0-9_$]*)\s*\(", after)
        if word == "CALL" and call and tuple(_name(part, idents).upper() for part in call.groups()) == ("DBMS_DUCKDB", "QUERY"):
            return _verdict("risky", "server", "dbms_duckdb.query runs any DuckDB SQL with DuckDB's own access "
                            "and executes the query it is given.")
        return _verdict("risky", "unknown", "myflames cannot see which statements %s runs." % word)
    if word in ("INSTALL", "UNINSTALL"):
        return _verdict("risky", "server", "%s loads or removes a plugin or component." % word)
    if word in ("SHUTDOWN", "RESTART"):
        return _verdict("risky", "server", "%s stops the server." % word)
    if word == "BINLOG":
        return _verdict("risky", "server", "BINLOG applies binary log events.")
    if word == "IMPORT":
        return _verdict("risky", "server", "IMPORT TABLE adds tables from files.")
    if word == "BACKUP":
        return _verdict("risky", "server", "BACKUP takes server-wide backup locks.")
    return _verdict("risky", "unknown", "myflames does not recognize %s, so it treats it as a risky write." % word)


REASON_MULTI = ("The client sends this as one request and the server runs each ';'-separated statement in it; "
                "the worst one counts.")


def _classify_statement(stmt, key_columns, native_functions=None, select_parens=None):
    """Verdict for one client statement. Under a DELIMITER other than ';' the
    text can hold several server statements (the client connects with
    CLIENT_MULTI_STATEMENTS), so each ';'-separated part is judged."""
    if stmt["unclosed"] or stmt.get("issues"):
        reasons = list(stmt.get("issues") or [])
        if stmt["unclosed"] and REASON_DELIMITER not in reasons:
            reasons.append("An unclosed quote, comment or DELIMITER line makes the statement boundaries uncertain.")
        category = "server" if not stmt["unclosed"] and reasons == [REASON_READYSET_HINT] else "unknown"
        return {"kind": "risky", "category": category, "reasons": reasons}
    parts = [p for p in stmt["code"].upper().split(";") if p.strip()]
    idents = _with_string_facts(stmt)
    verdicts = []
    for part in parts:
        verdict = _classify_code(part, idents, key_columns, native_functions, select_parens)
        # Merge once per complete server statement, after resolving wrappers.
        # SET STATEMENT's inner classifier has no engine/version facts, so
        # checking there would mistake known native readers for risky calls.
        # SELECT and plain EXPLAIN already check their expressions directly.
        # Every other write (CREATE TEMPORARY TABLE ... SELECT, EXPLAIN ...
        # INTO @var) gets the same server-effect checks.
        verb = _verb(part)
        if verdict["kind"] == "write" or verb.partition(' ')[0] in (
                "SET", "WITH", "INSERT", "REPLACE", "UPDATE", "DELETE") or verb in (
                "EXPLAIN ANALYZE", "DESCRIBE ANALYZE", "DESC ANALYZE", "ANALYZE"):
            verdict = _write_function_checks(part, idents, verdict, native_functions, select_parens)
        verdicts.append(verdict)
    verdict = _worst(verdicts)
    if len(parts) > 1:
        verdict["reasons"].append(REASON_MULTI)
    return verdict


def _classify_reading(sql, backslash_escapes, key_columns, engine=None, server_version=None,
                      unknown_execute=True, wsrep_on=None, delimiter=";", _cache=None, **quote_args):
    units = split_statements(sql, backslash_escapes, delimiter=delimiter, engine=engine,
                             server_version=server_version, unknown_execute=unknown_execute,
                             wsrep_on=wsrep_on, _cache=_cache, **quote_args)
    statements = []
    native_functions = _native_read_functions(engine, server_version)
    select_parens = _select_parens(engine, server_version)
    for stmt in units:
        verdict = _classify_statement(stmt, key_columns, native_functions, select_parens)
        statements.append({"text": stmt["text"], "start": stmt["start"], "end": stmt["end"],
                           "verb": _verb(stmt["code"].upper()), "kind": verdict["kind"],
                           "category": verdict["category"], "reasons": verdict["reasons"]})
    return units, statements


def classify(sql, backslash_escapes=None, key_columns=None, engine=None, server_version=None, wsrep_on=None,
             sql_mode=None, client_engine=None, client_status_synced=False, delimiter=";", _use_cache=True,
             _cache=None):
    """Classify every modelled server reading and keep the worst effect.

    Unknown engines or MySQL versions use all version-number grammars. Unknown quote modes
    compare complete readings, not a union of independently masked tokens.
    Unknown version conditions still fail closed when mixed conditions could
    expose code that neither the all-execute nor all-skip reading exposes.
    """
    if not isinstance(sql, str):
        raise ValueError("Pass SQL text.")
    if len(sql) > 1000000:
        raise ValueError("SQL text is limited to 1,000,000 characters.")
    # Never retain SQL (which can contain credentials) between requests or
    # share mutable scanner results with concurrent classifier calls. Tests
    # can disable reuse while exercising the same complete reading logic.
    # A caller-owned _cache lives only for that caller's own planning pass.
    cache = _cache if _cache is not None else ({} if _use_cache else None)
    readings = lexer_readings(backslash_escapes, engine, sql_mode, server_version, client_engine, sql,
                              client_status_synced=client_status_synced)
    units, statements = _classify_reading(sql, key_columns=key_columns, engine=engine,
                                         server_version=server_version, wsrep_on=wsrep_on,
                                         delimiter=delimiter, _cache=cache, **readings[0])
    reference = _mode_reading(units, _cache=cache)
    skipped_reference = None
    summary = _worst(statements)
    ambiguous = False

    def merge(alternative):
        # Preserve original source text while merging overlapping verdicts.
        first = 0
        for statement in statements:
            while first < len(alternative) and alternative[first]["end"] <= statement["start"]:
                first += 1
            end = first
            while end < len(alternative) and alternative[end]["start"] < statement["end"]:
                end += 1
            if end > first:
                statement.update(_worst([statement] + alternative[first:end]))

    for reading in readings[1:]:
        units, alternative = _classify_reading(sql, key_columns=key_columns, engine=engine,
                                              server_version=server_version, wsrep_on=wsrep_on,
                                              delimiter=delimiter, _cache=cache, **reading)
        meaning = _mode_reading(units, _cache=cache)
        if meaning != reference:
            # A future gate cannot execute with the legacy five-digit
            # grammar. If that yields exactly the existing all-skip reading,
            # it adds no lexical ambiguity: conditional execute/skip effects
            # already participate in the worst verdict below. A sixth digit
            # exposed as SQL, different quotes or client framing still does.
            if reading["comment_dialect"] == "mysql_legacy":
                if skipped_reference is None:
                    skipped, unused = _classify_reading(
                        sql, key_columns=key_columns, engine=engine, server_version=server_version,
                        unknown_execute=False, wsrep_on=wsrep_on, delimiter=delimiter, _cache=cache, **readings[0])
                    skipped_reference = _mode_reading(skipped, _cache=cache)
                ambiguous = ambiguous or meaning != skipped_reference
            else:
                ambiguous = True
        summary = _worst([summary, _worst(alternative)])
        merge(alternative)
    if ambiguous:
        summary["reasons"].append(AMBIGUOUS_REASON)
    for reading in readings if "/*" in sql else ():
        scan = lex_sql(sql, engine=engine, server_version=server_version, wsrep_on=wsrep_on, _cache=cache, **reading)
        uncertain = [c for c in scan["comments"] if c["problem"]]
        if uncertain:
            unused_units, alternative = _classify_reading(
                sql, key_columns=key_columns, engine=engine, server_version=server_version,
                unknown_execute=False, wsrep_on=wsrep_on, delimiter=delimiter, _cache=cache, **reading)
            summary = _worst([summary, _worst(alternative)])
            merge(alternative)
            if len({c["opener"] for c in uncertain}) > 1 or any(
                    c.get("problem") in ("reversed executable comment", "unterminated executable comment",
                                         "MariaDB wsrep executable comment /*!99997") for c in uncertain):
                ambiguous = True
                unknown = _verdict("risky", "unknown",
                                   "Executable comments have uncertain server conditions, so myflames cannot "
                                   "confirm which SQL executes.")
                summary = _worst([summary, unknown])
                for statement in statements:
                    statement.update(_worst([statement, unknown]))
    for reading in readings if "$" in sql else ():
        plain = split_statements(sql, delimiter=delimiter, engine=engine, server_version=server_version,
                                 wsrep_on=wsrep_on, _cache=cache, **reading)
        dollars = split_statements(sql, delimiter=delimiter, dollar_quotes=True, engine=engine,
                                   server_version=server_version, wsrep_on=wsrep_on, _cache=cache, **reading)
        if _target_reading(plain) != _target_reading(dollars):
            ambiguous = True
            summary = _verdict("risky", "unknown", "Dollar quotes change the SQL interpretation between clients.")
            statements = [dict(s, kind="risky", category="unknown",
                               reasons=list(s["reasons"]) + summary["reasons"]) for s in statements]
            break
    return {"kind": summary["kind"], "category": summary["category"], "reasons": summary["reasons"],
            "statements": statements, "count": len(statements), "ambiguous": ambiguous}


# ---- the confirmation policy -----------------------------------------------------------

#: On a read-only connection the server enforces it too: run this in the
#: session before any statement as additional protection against table writes.
#: This does not sandbox administrative UDFs or named locks. The
#: classifier treats any later change of transaction_read_only, SET
#: TRANSACTION READ WRITE and START TRANSACTION READ WRITE as writes, so the
#: guard cannot be lifted on a read-only connection.
READ_ONLY_SESSION_GUARD = ("SET SESSION TRANSACTION READ ONLY",)

# The same UUID grammar used for reviewed Cluster and replication actions.
_TARGET_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TARGET_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,255}")
_TARGET_UID = re.compile(r"[A-Za-z0-9+/=_-]{1,64}")
_TARGET_ERROR = re.compile(r"^(?:(?:mysql client|mysqlsh) exited \d+:\s*)?ERROR\s+(\d+)"
                           r"(?:\s+\([^\r\n)]*\))?\s+at line (\d+):", re.M)
TARGET_IDENTITY_MISMATCH = ("The server answering this connection is not the one you reviewed. Nothing was sent. "
                            "Refresh and review again.")
TARGET_IDENTITY_OR_CHARSET_MISMATCH = (
    "The server answering this connection is not the one you reviewed, or its client character set is not UTF-8. "
    "Nothing was sent. Refresh and review again."
)
# Both clients keep their delimiter in a 16-byte buffer. None of these
# candidates contains whitespace, quoting or a client backslash command.
_TARGET_DELIMITERS = ("$$", "//", "__mf_end_1__", "__mf_end_2__")
_TARGET_MARKER = re.compile(r"^myflames_guard_ok_[0-9a-f]{32}_[0-9]+$", re.M)
# PXC 5.7 (Galera 3) rejects tableless SELECTs while wsrep_ready=OFF
# (non-Primary) with ERROR 1047, while permitting reads from information_schema
# (wsrep_tables_accessible_when_detached). Referencing information_schema keeps
# marker and grant-frame SELECTs usable on a detached PXC 5.7 node.
_DETACHED_WSREP_FROM = " FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'information_schema'"


def _is_wsrep_not_ready(exc):
    text = str(exc)
    return error_code(text) == 1047 and "WSREP has not yet prepared node for application use" in text


def target_guard_markers(text):
    """Private acknowledgements only, never SQL result rows or credentials."""
    return tuple(_TARGET_MARKER.findall(text or ""))


def target_script_markers(sql):
    """Only acknowledgements inserted immediately after a packet's guard."""
    return tuple(re.findall(
        r"^SET @myflames_target = [^\r\n]*?; SELECT '(myflames_guard_ok_[0-9a-f]{32}_[0-9]+)'"
        r"(?: FROM information_schema\.SCHEMATA WHERE SCHEMA_NAME = 'information_schema')?; ",
        sql or "", re.M))


def strip_target_guard_markers(text, markers=()):
    # Filter this invocation's nonce, preserving ordinary result rows that
    # happen to resemble the reserved prefix, including unguarded queries.
    private = set(markers)
    return "\n".join(row for row in text.split("\n") if row not in private)


_ECHO_SEPARATOR = re.compile(r"^(?:(?:mysql client|mysqlsh) exited -?\d+:[ \t]*)?(--------------)$", re.M)


def _normalize_error_text(text):
    return (text or "").replace("\r\n", "\n")


def _without_echo(text):
    """Normalize CRLF to LF and drop any echoed query through its last closing separator.

    Unbalanced separators indicate an unclosed (or ambiguous) echo: drop
    everything from the first opening separator on so no partial SQL or
    embedded diagnostic-looking line survives.
    """
    text = _normalize_error_text(text)
    matches = list(_ECHO_SEPARATOR.finditer(text))
    if not matches:
        return text
    if len(matches) % 2:
        return text[:matches[0].start(1)].rstrip()
    return text[matches[-1].end():].lstrip("\n")


def _target_error_match(text):
    # MariaDB can echo the entire query before its diagnostic. A newline in
    # a quoted value may itself look like ERROR ... at line ...; only search
    # after the client's closing echo separator in that case.
    return _TARGET_ERROR.search(_without_echo(text))


def target_error_text(exc):
    """The diagnostic without echoed SQL or private acknowledgement names."""
    text = _without_echo(str(exc))
    match = _TARGET_ERROR.search(text)
    if match:
        text = text[match.start():]
    text = re.sub(r"myflames_guard_ok_[0-9a-f]{32}_[0-9]+", "[identity acknowledgement]", text)
    return re.sub(r"myflames_evidence_[0-9a-f]+", "[identity evidence]", text)


def _evidence_error_text(exc, password=None):
    """Keep app-built transport details or one server diagnostic, never SQL."""
    from .ssh_tunnel import TunnelError
    if isinstance(exc, TunnelError):
        # SSH explanations never need evidence SQL. The generic SSH failure
        # can include a stderr line, so discard any echoed private packet.
        detail = str(exc)
        if re.search(r"myflames_(?:evidence|guard_ok)_|(?:^|\r?\n)--------------(?:\r?\n|$)", detail):
            detail = ""
    else:
        # The connector appends the query after the timeout duration. Keep
        # only its anchored numeric clause, not SQL or arbitrary stderr.
        timeout = re.match(r"Query timed out after [0-9]+(?:\.[0-9]+)?s\b", str(exc))
        if timeout:
            detail = timeout.group()
        else:
            match = re.search(r"^(?:(?:mysql client|mysqlsh) exited \d+:\s*)?(ERROR\s+\d+\b[^\r\n]*)",
                              target_error_text(exc), re.M)
            if match is None:
                return ""
            detail = re.split(r"\bnear\s+['\"`]", match.group(1), maxsplit=1, flags=re.I)[0].rstrip()
    return redact(detail, password if isinstance(password, str) else None)


def target_has_galera(variables, engine=None):
    """Require a node UUID for a provider that can still be connected.

    MariaDB sql/wsrep_var.cc:107-108 checks a nonempty provider != 'none'.
    A MariaDB server with global wsrep_on OFF hides provider status, including
    its node UUID. Only a successful read of both server-level connection
    status fields can establish that this is a disconnected standalone server.
    Keep incomplete snapshots and MySQL/PXC providers fail closed.
    """
    variables = variables or {}
    provider = str(variables.get("wsrep_provider") or "").strip().lower()
    if (engine == "mariadb" and str(variables.get("wsrep_on", "")).upper() in ("OFF", "0")
            and not variables.get("wsrep_gcomm_uuid")
            and all(key in variables for key in _GALERA_CONNECTION_STATUS)):
        connected = variables.get("wsrep_connected")
        size = variables.get("wsrep_cluster_size")
        if str(connected).upper() == "OFF" and str(size) == "0":
            return False
    return (engine == "pxc" or provider not in ("", "none") or
            str(variables.get("wsrep_on", "")).upper() in ("ON", "1"))


_EVIDENCE_VARIABLES = ("server_uuid", "server_uid", "server_id", "hostname", "port", "version", "version_comment",
                       "wsrep_on", "wsrep_provider", "wsrep_node_name")
_GALERA_CONNECTION_STATUS = ("wsrep_connected", "wsrep_cluster_size")
_EVIDENCE_STATUS = ("wsrep_gcomm_uuid",) + _GALERA_CONNECTION_STATUS


class _TargetIdentityError(ValueError):
    """An app-built identity explanation safe to keep in a scope refusal."""


class TargetEvidenceConnection(object):
    """Keep every successful review read on one node, even through a router.

    Each identity prefix and its read are ONE COM_QUERY, using a client
    delimiter absent from the entire payload. All reads in this scope must
    agree. No result from another node is ever returned to the caller.
    Identity failures are sticky, including when an optional reader catches
    one. A server error after the validated prefix preserves normal fallbacks.
    This binds the node, not a transactional snapshot of changing server data.
    """
    def __init__(self, conn):
        self.connection = conn
        self.variables = None
        self.problem = None
        self._detached_select = False
        self.read_failure = None
        self._consent_error = None

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def server_version(self):
        """Use this scope's packet metadata, never the transport's cache."""
        from .connector import ConnectorError
        self.check()
        if self.variables is None:
            sql = "SELECT @@version" + (_DETACHED_WSREP_FROM if self._detached_select else "")
            try:
                self.run(sql, extra_flags=["--comments"])
            except ConnectorError as exc:
                if self._detached_select and _DETACHED_WSREP_FROM in sql:
                    raise
                if not _is_wsrep_not_ready(exc):
                    raise
                self.check()
                self.run("SELECT @@version" + _DETACHED_WSREP_FROM, extra_flags=["--comments"])
        return self.variables.get("version", "")

    def server_version_comment(self):
        self.server_version()
        return self.variables.get("version_comment", "")

    def villagesql_server_version(self, version=None, version_comment=None):
        """Keep optional product metadata inside this scope's validated reads."""
        from .connector import ConnectorError
        from .perf_common import Reader
        from .server_info import product_identity
        self.check()
        version = self.server_version() if version is None else version
        comment = self.server_version_comment() if version_comment is None else version_comment
        if product_identity(version, comment)["flavor"] != "villagesql":
            self.check()
            return None
        # Do not delegate this method through __getattr__: that would read
        # outside the scope's target validation and use the transport cache.
        if "_villagesql_version_cache" not in self.__dict__:
            try:
                rows = Reader(self, "/*myflames:target-evidence*/ ").rows("SELECT @@villagesql_server_version")
                self._villagesql_version_cache = rows[0][0] if rows and rows[0] else ""
            except ConnectorError:
                self._villagesql_version_cache = ""
        self.check()
        return self._villagesql_version_cache or None

    def is_mariadb(self):
        from .server_info import detect_flavor
        return detect_flavor(self.server_version(), self.server_version_comment()) == "mariadb"

    def check(self):
        from .connector import ConnectorError
        if self._consent_error is not None:
            raise self._consent_error
        if self.problem:
            error = ConnectorError(self.problem)
            error.identity_outcome = "identity_unavailable"
            # Callers classify the original read failure from this attribute.
            # It is never chained: a __cause__ would put raw client stderr
            # into any traceback a log prints.
            error.read_failure = self.read_failure
            raise error from None

    def run_write(self, *args, **kwargs):
        self.check()
        return self.connection.run_write(*args, **kwargs)

    def run_stdin(self, *args, **kwargs):
        self.check()
        return self.connection.run_stdin(*args, **kwargs)

    def run(self, sql, extra_flags=None, **kwargs):
        from .connector import ConnectorError, PartialReadError, unescape_mysql
        from .perf_common import named_rows
        self.check()
        failure = None
        try:
            marker = "myflames_evidence_" + uuid.uuid4().hex
            units = split_statements(sql)
            # Boundary checks and transport are part of validation too. A
            # failed prefix must poison the scope even if an optional reader
            # catches the error and tries to continue with earlier evidence.
            bodies = []
            for unit in units:
                start, end = _target_statement_span(unit["text"])
                bodies.append(unit["text"][start:end])
            if not units or any(unit["delimiter"] != ";" or unit["issues"] or unit["unclosed"] for unit in units):
                raise ValueError("uncertain review evidence SQL boundaries")
            leading = re.match(r"\s*(/\*myflames:[^\r\n]*?\*/)", units[0]["text"])
            tag = (leading.group(1) if leading else "/*myflames:target-evidence*/") + " "
            needs_charset_guard = any(b and not b.isascii() for b in bodies)

            def build_packet(detached):
                from_clause = _DETACHED_WSREP_FROM if detached else ""
                packet_body = tag + "SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s);\n" % ", ".join("'%s'" % key for key in _EVIDENCE_VARIABLES)
                packet_body += tag + "SHOW GLOBAL STATUS WHERE Variable_name IN (%s);\n" % ", ".join("'%s'" % key for key in _EVIDENCE_STATUS)
                if needs_charset_guard:
                    # A SET statement: allowed on a detached Galera node
                    # (mariadb-server sql/sql_parse.cc:3721-3737) and adds no
                    # result set before the marker.
                    packet_body += tag + charset_session_guard()[0] + "\n"
                packet_body += tag + "SELECT '%s'%s;\n" % (marker, from_clause)
                packet_body += "\n;\n".join(bodies) + "\n"
                # Account names and other server data may contain every fixed
                # candidate; choose_packet_delimiter checks random ones against
                # the complete packet as well.
                delim = choose_packet_delimiter((packet_body,))
                return "DELIMITER %s\n%s%s\n" % (delim, packet_body, delim)

            flags = list(extra_flags or [])
            if "--skip-reconnect" not in flags:
                flags.append("--skip-reconnect")
            if "--comments" not in flags:
                flags.append("--comments")
            # The connector retains stdout separately from error messages.
            # A valid prefix alone is insufficient: only a server diagnostic
            # at this packet's line proves the read, rather than transport,
            # failed. Transport errors cannot authorize an optional fallback.
            kwargs["retain_partial_stdout"] = True
            for attempt in range(2):
                try:
                    text = self.connection.run(build_packet(self._detached_select),
                                               extra_flags=flags, **kwargs)
                    break
                except PartialReadError as exc:
                    if (attempt == 0 and not self._detached_select and _is_wsrep_not_ready(exc)
                            and marker not in (exc.stdout or "")):
                        self._detached_select = True
                        continue
                    failure = exc
                    match = _target_error_match(str(exc))
                    if not match or int(match.group(2)) != 2 or 2000 <= int(match.group(1)) <= 2999:
                        raise
                    text, failure = exc.stdout, exc
                    break
                except ConnectorError as exc:
                    failure = exc
                    raise
                except BaseException as exc:
                    failure = exc
                    raise
            if "--xml" in flags:
                # mysql prints one XML document per result set. Preserve the
                # original result document exactly for Reader.named().
                documents = list(re.finditer(r"(?:<\?xml[^>]*>\s*)?<resultset\b[^>]*?"
                                             r"(?:/>|>[\s\S]*?</resultset>)", text))
                if len(documents) < 3:
                    raise ValueError("missing evidence result sets")
                evidence = documents[:3]
                marker_rows = named_rows(evidence[2].group())
                if len(marker_rows) != 1 or list(marker_rows[0].values()) != [marker]:
                    raise ValueError("missing evidence marker")
                values = {}
                for document in evidence[:2]:
                    for row in named_rows(document.group()):
                        row = {key.lower(): value for key, value in row.items()}
                        key = row["variable_name"].lower()
                        if key in values:
                            raise ValueError("duplicate server identity field")
                        values[key] = row["value"]
                output = text[evidence[2].end():].lstrip("\r\n")
            else:
                prefix, separator, output = text.partition(marker + "\n")
                if not separator or (prefix and not prefix.endswith("\n")):
                    raise ValueError("missing evidence marker")
                values = {}
                for line in prefix.splitlines():
                    key, value = line.split("\t")
                    if key.lower() in values:
                        raise ValueError("duplicate server identity field")
                    values[key.lower()] = unescape_mysql(value)
            if any(key not in _EVIDENCE_VARIABLES + _EVIDENCE_STATUS for key in values):
                raise ValueError("unexpected server identity field")
            required = ("server_uuid",) if "server_uuid" in values else ("server_id", "hostname", "port", "version")
            if not all(values.get(key) for key in required):
                raise ValueError("missing server identity")
            engine = "mysql" if "server_uuid" in values else "mariadb"
            identity = {key: values[key] for key in required}
            identity = target_galera_identity(None, engine, identity, values)
            target_session_guard(engine, identity)
            if self.variables is not None:
                # Connection state can change on the same identified node.
                # Only a validated node UUID permits ignoring those fields;
                # a disconnected-provider waiver keeps its complete proof.
                volatile = _GALERA_CONNECTION_STATUS if identity.get("wsrep_gcomm_uuid") else ()
                previous = {key: value for key, value in self.variables.items() if key not in volatile}
                current = {key: value for key, value in values.items() if key not in volatile}
                if previous != current:
                    raise ValueError("the server identity changed between evidence packets")
            self.variables = values
        except BaseException as exc:
            from .connection_groups import ProfileReadError
            if isinstance(exc, ProfileReadError):
                # Optional readers may catch ValueError. Preserve this exact
                # refusal for their caller's check(), including its explanation.
                self._consent_error = exc
                self.problem = str(exc)
                raise
            cause = failure if failure is not None else exc
            # Keep the original transport result private for classification.
            # Locally rejected identity data has no failed read to retain.
            self.read_failure = failure
            detail = (_evidence_error_text(cause, getattr(self.connection, "password", None))
                      if isinstance(cause, ConnectorError) else
                      str(cause) if isinstance(cause, _TargetIdentityError) else "")
            self.problem = ("The identity check could not run: " + (detail.rstrip(".") + ". " if detail else "") +
                            "Review evidence did not come from one identified server. Nothing was sent. Refresh and review again.")
            # Cancellation must keep its normal control flow, but a caller
            # that catches it still cannot reuse this incomplete scope.
            if not isinstance(exc, Exception):
                raise
            self.check()
        if failure is not None:
            # The caller may legitimately handle 1141 (an absent account),
            # 1193 (an optional variable), or other read errors. Do not leak
            # the private prefix through the ordinary exception interface.
            raise ConnectorError(_evidence_error_text(failure, getattr(self.connection, "password", None)) or
                                 "The review read failed.") from None
        return output


def target_evidence(function):
    """Bind a complete review/recheck, including nested evidence readers."""
    @functools.wraps(function)
    def bound(conn, *args, **kwargs):
        from .connector import ConnectorError
        from .connection_groups import ProfileReadError
        evidence = conn if isinstance(conn, TargetEvidenceConnection) else TargetEvidenceConnection(conn)
        try:
            result = function(evidence, *args, **kwargs)
        except ProfileReadError:
            raise
        except (ConnectorError, ValueError):
            # Preserve the identity refusal if an inner reader replaced its
            # diagnostic with a generic grants/metadata error.
            evidence.check()
            raise
        evidence.check()
        return result
    return bound


def target_galera_identity(conn, engine, identity, variables, tag=""):
    """Use only node evidence captured in the same packet as the read state."""
    out = dict(identity or {})
    # A prior identity cannot carry a waiver into different packet evidence.
    out.pop("wsrep_disconnected_provider", None)
    if isinstance(conn, TargetEvidenceConnection):
        conn.check()
        if conn.variables is None:
            conn.problem = "The identity check could not run: no server evidence was read. Nothing was sent. Refresh and review again."
            conn.check()
    evidence = conn.variables if isinstance(conn, TargetEvidenceConnection) else variables
    evidence = evidence or {}
    if isinstance(conn, TargetEvidenceConnection) and conn.variables:
        keys = ("server_id", "hostname", "port") if engine == "mariadb" else ("server_uuid",)
        if all(out.get(key) for key in keys) and any(str(out[key]) != str(evidence.get(key, "")) for key in keys):
            conn.problem = "The identity check could not run: the reviewed state and server identity disagree. Nothing was sent. Refresh and review again."
            conn.check()
        if engine == "mariadb":
            for source in (out, variables or {}):
                if "server_uid" in source and str(source.get("server_uid") or "") != str(evidence.get("server_uid") or ""):
                    conn.problem = "The identity check could not run: the reviewed state and server identity disagree. Nothing was sent. Refresh and review again."
                    conn.check()
    if engine == "mariadb":
        out.pop("server_uid", None)
        uid = evidence.get("server_uid")
        if isinstance(uid, str):
            uid = uid.strip()
        if isinstance(uid, str) and uid and uid.lower() != "unknown":
            out["server_uid"] = uid
    if not target_has_galera(evidence, engine):
        if (engine == "mariadb" and
                str(evidence.get("wsrep_provider") or "").strip().lower() not in ("", "none")):
            # Only this same-packet proof grants the waiver. Other callers,
            # including the editor, also record wsrep_on OFF without one.
            out["wsrep_on"] = "OFF"
            out["wsrep_disconnected_provider"] = True
            out.pop("wsrep_provider", None)
            out.pop("wsrep_gcomm_uuid", None)
        return out
    out.update(wsrep_on=evidence.get("wsrep_on", "OFF"),
               wsrep_gcomm_uuid=evidence.get("wsrep_gcomm_uuid"))
    if evidence.get("wsrep_provider"):
        out["wsrep_provider"] = evidence["wsrep_provider"]
    return out


def target_session_guard(engine, identity):
    """One SQL line bound only to a previously reviewed server identity.

    A scalar subquery returns NULL on a match and two rows on a mismatch
    (ERROR 1242). Use target_guarded_script to send it in the SAME query
    packet as each write, without --force or reconnect. Missing or unsafe
    identity values fail closed.
    Like READ_ONLY_SESSION_GUARD, the returned list is review/audit metadata.
    """
    from .collectors import _sql_string
    identity = identity if isinstance(identity, dict) else {}
    if "wsrep_disconnected_provider" in identity and identity["wsrep_disconnected_provider"] is not True:
        # Client JSON can contain 1, which compares equal to True in a
        # reviewed identity but would omit the waiver checks below.
        raise ValueError("The reviewed disconnected-provider waiver marker is invalid. Nothing was sent. "
                         "Refresh and review again.")
    if engine in ("mysql", "percona", "percona_server", "pxc"):
        uuid = identity.get("server_uuid")
        if not isinstance(uuid, str) or not _TARGET_UUID.fullmatch(uuid):
            raise ValueError("The reviewed server UUID is missing or invalid. Nothing was sent. Refresh and review again.")
        different = "@@global.server_uuid <> %s" % _sql_string(uuid)
    elif engine == "mariadb":
        values = {}
        for key, maximum in (("server_id", 4294967295), ("port", 65535)):
            value = identity.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, str)) or \
                    len(str(value)) > 10 or not re.fullmatch(r"[0-9]+", str(value)) or not 0 <= int(value) <= maximum:
                raise ValueError("The reviewed server %s is missing or invalid. Nothing was sent. Refresh and review again."
                                 % key)
            values[key] = int(value)
        names = ["hostname"] + (["wsrep_node_name"] if "wsrep_node_name" in identity else [])
        for key in names:
            value = identity.get(key)
            if not isinstance(value, str) or not _TARGET_NAME.fullmatch(value):
                if key == "hostname" and isinstance(value, str) and value:
                    raise _TargetIdentityError(
                        "The server host name contains characters the identity check cannot compare safely. "
                        "Set a plain host name or use a MySQL server with a UUID. Nothing was sent.")
                raise ValueError("The reviewed server %s is missing or invalid. Nothing was sent. Refresh and review again."
                                 % key)
            values[key] = value
        different = " OR ".join("@@global.%s <> %s" % (key, str(values[key]) if key in ("server_id", "port")
                                                      else _sql_string(values[key]))
                                for key in ["server_id", "hostname", "port"] + names[1:])
        if "version" in identity:
            version = identity.get("version")
            if (not isinstance(version, str) or not version or
                    "\x00" in version or "\r" in version or "\n" in version):
                raise ValueError("The reviewed server version is missing or invalid. Nothing was sent. Refresh and review again.")
            try:
                version_bytes = version.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("The reviewed server version is missing or invalid. Nothing was sent. Refresh and review again.") from None
            if len(version_bytes) > 64:
                raise ValueError("The reviewed server version is missing or invalid. Nothing was sent. Refresh and review again.")
            different += " OR NOT (BINARY @@global.version <=> BINARY X'%s')" % version_bytes.hex()
        if "server_uid" in identity:
            uid = identity.get("server_uid")
            if not isinstance(uid, str) or not _TARGET_UID.fullmatch(uid) or uid.lower() == "unknown":
                raise ValueError("The reviewed server UID is missing or invalid. Nothing was sent. Refresh and review again.")
            different += " OR NOT (BINARY @@global.server_uid <=> BINARY %s)" % _sql_string(uid)
    else:
        raise ValueError("This server has no supported reviewed identity guard. Nothing was sent.")
    if "wsrep_gcomm_uuid" in identity or target_has_galera(identity, engine):
        uuid = identity.get("wsrep_gcomm_uuid")
        if (not isinstance(uuid, str) or not _TARGET_UUID.fullmatch(uuid) or
                uuid == "00000000-0000-0000-0000-000000000000"):
            raise ValueError("The identity check could not run: the reviewed Galera node UUID is missing or invalid. Nothing was sent. "
                             "Refresh and review again.")
        # MariaDB 10.11/11.4/11.8 sql/sql_show.cc: GLOBAL_STATUS uses
        # variables_fields_info (VARIABLE_NAME, VARIABLE_VALUE). MySQL/PXC
        # exposes the same columns in performance_schema.global_status
        # (mysql-server/storage/perfschema/table_global_status.cc:65-66).
        table = "information_schema.GLOBAL_STATUS" if engine == "mariadb" else "performance_schema.global_status"
        different += (" OR NOT ((SELECT VARIABLE_VALUE FROM %s WHERE VARIABLE_NAME = 'wsrep_gcomm_uuid') <=> %s)"
                      % (table, _sql_string(uuid)))
    elif engine == "mariadb" and identity.get("wsrep_disconnected_provider") is True:
        # A disconnected-provider waiver must still hold in the write packet.
        # MariaDB sql/sys_vars.cc defines global/session wsrep_on; GLOBAL_STATUS
        # uses VARIABLE_NAME/VARIABLE_VALUE (sql/sql_show.cc). NULL-safe checks
        # refuse absent status rows as well as a newly enabled/connected node.
        different += (" OR NOT (@@global.wsrep_on <=> 0)"
                      " OR NOT ((SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
                      " WHERE VARIABLE_NAME = 'wsrep_connected') <=> 'OFF')"
                      " OR NOT ((SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
                      " WHERE VARIABLE_NAME = 'wsrep_cluster_size') <=> '0')")
    return ["SET @myflames_target = (SELECT 1 FROM (SELECT 1 UNION ALL SELECT 1) AS g WHERE %s);" % different]


class TargetPacketLines(tuple):
    """Packet locations plus private acknowledgements and reviewed indices.

    Tuple compatibility keeps the existing SQL and Shell error consumers
    intact. A tuple of statements explicitly groups trusted, session-dependent
    units into one packet; a plain string must always be exactly one unit.
    """
    def __new__(cls, lines, markers, indices, sizes, sync_before=(), charset_guarded=()):
        out = tuple.__new__(cls, lines)
        out.markers, out.indices, out.sizes = tuple(markers), tuple(indices), tuple(sizes)
        out.sync_before = tuple(sync_before)
        out.charset_guarded = tuple(charset_guarded)
        return out


def target_statement(sql, backslash_escapes=None, delimiter=";", engine=None, server_version=None,
                     wsrep_on=None, sql_mode=None, client_engine=None):
    """Validate one complete unit without changing its review/audit text."""
    _target_statement_span(sql, backslash_escapes, delimiter, engine, server_version, wsrep_on, sql_mode, client_engine)
    return sql


def _target_reading(units):
    """All semantic and framing evidence used to compare client grammars."""
    return [(u["start"], u["end"], u["delimiter"], u["code"], u["idents"], u["unclosed"], u["issues"],
             u.get("token_spans", ()), u.get("client_token_spans", ()), u.get("next_start")) for u in units]


def _mode_reading(units, _cache=None):
    """Compare boundaries, token roles, restored identifiers and effects.

    A double-quoted identifier is not interchangeable with a string, even
    when both classify as a read or DDL. The editor needs the actual names
    for ALTER preflight, timeout guards and typed DROP confirmation.
    """
    cache_key = ("mode", id(units))
    if _cache is not None:
        cached = _cache.get(cache_key)
        if cached is not None:
            return cached[1]
    out = []
    for unit in units:
        verdict = _classify_statement(unit, None)
        code = re.sub(r"`[0-9]+`", lambda match: "`" + _name(match.group(), unit["idents"]).replace("`", "``") + "`",
                      unit["code"])
        out.append((unit["start"], unit["end"], unit["delimiter"],
                    code, unit.get("token_spans", ()),
                    unit["unclosed"], unit["issues"], verdict["kind"], verdict["category"]))
    if _cache is not None:
        # Comparison tuples are read-only. Retain the units with the result
        # so their id remains unique for the lifetime of this call's cache.
        _cache[cache_key] = (units, out)
    return out


def _target_statement_span(sql, backslash_escapes=None, delimiter=";", engine=None, server_version=None,
                           wsrep_on=None, sql_mode=None, client_engine=None, client_status_synced=False):
    """Require one complete unit with identical full readings when mode is unknown."""
    readings = lexer_readings(backslash_escapes, engine, sql_mode, server_version, client_engine, sql,
                              client_status_synced=client_status_synced)
    spans, meanings = [], []
    for reading in readings:
        units = split_statements(sql, delimiter=delimiter, engine=engine, server_version=server_version,
                                 wsrep_on=wsrep_on, **reading)
        dollar_units = split_statements(sql, delimiter=delimiter, dollar_quotes=True, engine=engine,
                                        server_version=server_version, wsrep_on=wsrep_on, **reading)
        if (len(units) != 1 or units[0]["unclosed"] or units[0]["issues"] or units[0]["delimiter"] != delimiter or
                len(dollar_units) != 1 or dollar_units[0]["unclosed"] or dollar_units[0]["issues"]):
            raise ValueError("Each reviewed statement must be one complete SQL statement with closed quotes and comments. "
                             "Nothing was sent. Review again.")
        if _target_reading(units) != _target_reading(dollar_units):
            raise ValueError("The reviewed SQL has ambiguous dollar-quote boundaries or code. Nothing was sent. Review again.")
        unit = units[0]
        # DELIMITER commands consumed by the splitter cannot hide before or
        # after the unit. Only delimiters, whitespace and comments may trail.
        tail_scan = lex_sql(sql, engine=engine, server_version=server_version, wsrep_on=wsrep_on, **reading)
        tail, unused_idents, unused_spans = _masked_fragment(sql, tail_scan, unit["end"], len(sql))
        if sql[:unit["start"]].strip() or not re.fullmatch(r"(?:[ \t\r\n]|%s)*" % re.escape(delimiter), tail):
            raise ValueError("The reviewed SQL contains a client command or uncertain boundaries. "
                             "Nothing was sent. Review again.")
        spans.append((unit["start"], unit["end"]))
        meanings.append(_mode_reading(units))
    if any(meaning != meanings[0] for meaning in meanings[1:]):
        raise ValueError("The reviewed SQL has ambiguous quote boundaries or code. Nothing was sent. Review again.")
    return spans[0]


def target_guarded_script(guard, statements, backslash_escapes=None, delimiter=";", engine=None,
                          server_version=None, wsrep_on=None, sql_mode=None, client_engine=None,
                          client_status_synced=False, defer_status_sync=False, detached_wsrep=False):
    """Return (client input, packet start lines) for reviewed SQL.

    DELIMITER is a client command, even in --binary-mode. Each delimited
    buffer becomes one COM_QUERY containing the identity check followed by
    its statement. The server stops that packet at its first error; batch
    mode stops before sending the next packet. Strings are single complete
    statements; internal tuples keep session setup and use in the same packet.
    A status-sensitive unit needs a known mode and a separate helper packet
    first. The editor defers that packet so it can await and check its reply
    through its ordinary helper path before writing the user unit. A caller
    may declare status synchronized only after an explicit mode-setting reply
    (the generated account password staging packet is such a caller).
    """
    statements = list(statements)
    if len(guard) != 1 or not isinstance(guard[0], str) or not guard[0].endswith(";") or not statements:
        raise ValueError("The guarded SQL script is invalid. Nothing was sent. Review again.")
    target_statement(guard[0])
    groups = [s if isinstance(s, tuple) else (s,) for s in statements]
    if any(not group or any(not isinstance(s, str) or not s.strip() for s in group) for group in groups):
        raise ValueError("The guarded SQL script is invalid. Nothing was sent. Review again.")
    wire_groups, sync_before = [], []
    for group in groups:
        wire_group = []
        sync = not client_status_synced and any(client_status_sensitive(s, delimiter, client_engine) for s in group)
        if sync and not isinstance(sql_mode, str):
            raise ValueError(CLIENT_STATUS_SYNC_REQUIRED + " Nothing was sent.")
        for statement in group:
            start, end = _target_statement_span(statement, backslash_escapes, delimiter, engine, server_version,
                                               wsrep_on, sql_mode, client_engine,
                                               client_status_synced=sync or client_status_synced)
            # Group separators belong to the builder. Copy only the parsed
            # unit, never its terminal delimiter(s) or trailing comments:
            # "SET ...;" joined with ";" is an empty server statement.
            wire_group.append(statement[start:end])
        wire_groups.append(tuple(wire_group))
        sync_before.append(sync)
    delimiter = next((d for d in _TARGET_DELIMITERS
                      if all(d not in s for s in list(guard) + [s for group in groups for s in group])), None)
    if delimiter is None:
        raise ValueError("No safe SQL packet delimiter is available for these statements. Nothing was sent. "
                         "Review statements without all of the reserved delimiters.")
    parts, starts, markers, indices, sizes, charset_flags, line, index = (
        ["DELIMITER " + delimiter + "\n"], [], [], [], [], [], 2, 0)
    nonce = uuid.uuid4().hex
    for k, group in enumerate(wire_groups):
        group_guard = guard[0]
        if sync_before[k] and not defer_status_sync:
            # The next packet can be routed independently. Assert its mode
            # too, not just the mode of the helper's backend session.
            flags = sql_mode_flags(sql_mode, engine, server_version)
            expected = [("NO_BACKSLASH_ESCAPES", not flags["backslash_escapes"])]
            if flags is not None:
                expected.append(("ANSI_QUOTES", flags["ansi_quotes"]))
                if engine == "mariadb":
                    expected.append(("MSSQL", flags["mssql"]))
            if not group_guard.endswith(");"):
                raise ValueError("The quote-status helper needs a bound session guard. Nothing was sent.")
            for name, enabled in expected:
                group_guard = (group_guard[:-2] +
                               " OR NOT ((FIND_IN_SET('%s', @@SESSION.sql_mode) > 0) <=> %d));" %
                               (name, int(enabled)))
        marker_from = _DETACHED_WSREP_FROM if detached_wsrep else ""
        if sync_before[k] and not defer_status_sync:
            # End this COM_QUERY before the client reads any affected bytes.
            # Its OK reply, not merely executing SET inside the user packet,
            # updates the client's add_line status bits.
            starts.append(line)
            markers.append("myflames_guard_ok_%s_%d" % (nonce, len(markers)))
            indices.append(index)
            sizes.append(0)
            charset_flags.append(CHARSET_CLIENT_CLAUSE in group_guard)
            helper = (group_guard + " SELECT '" + markers[-1] + "'" + marker_from + "; " + CLIENT_STATUS_SYNC +
                      "\n" + delimiter + "\n")
            parts.append(helper)
            line += helper.count("\n")
        if any(s and not s.isascii() for s in group):
            group_guard = with_charset_guard([group_guard])[0]
        starts.append(line)
        markers.append("myflames_guard_ok_%s_%d" % (nonce, len(markers)))
        indices.append(index)
        sizes.append(len(group))
        charset_flags.append(CHARSET_CLIENT_CLAUSE in group_guard)
        index += len(group)
        # A newline before separators also closes trailing line comments.
        statement = "\n;\n".join(group) if len(group) > 1 else group[0]
        # A fresh line keeps a trailing -- or # comment from swallowing the
        # delimiter and merging this packet with the next one.
        packet = group_guard + " SELECT '" + markers[-1] + "'" + marker_from + "; " + statement + "\n" + delimiter + "\n"
        parts.append(packet)
        line += packet.count("\n")
    return "".join(parts), TargetPacketLines(starts, markers, indices, sizes, sync_before, charset_flags)


def target_guard_failed(exc, packet_lines=None):
    """Refusal details for a guard error, or None without definite evidence.

    With packet_lines, a server error before that packet's acknowledgement
    proves its protected statements never ran. A 1242 after acknowledgement
    belongs to the statement, even though its line names the whole packet.
    Without
    a packet map, preserve the first-line contract used by MySQL Shell.
    Transport failures never prove a guard refusal.
    """
    match = _target_error_match(str(exc))
    if packet_lines is not None:
        if not match or 2000 <= int(match.group(1)) <= 2999 or int(match.group(2)) not in packet_lines:
            return None
        packet = packet_lines.index(int(match.group(2)))
        markers = getattr(packet_lines, "markers", ())
        if markers and markers[packet] in getattr(exc, "guard_markers", ()):
            return None
        # A legacy tuple has no acknowledgement metadata; retain its old
        # 1242-only contract for existing first-line/Shell integrations.
        if not markers and int(match.group(1)) != 1242:
            return None
        index = getattr(packet_lines, "indices", range(len(packet_lines)))[packet]
        if int(match.group(1)) != 1242:
            reason = redact(target_error_text(match.string[match.end():]).strip()).rstrip(".")
            return {"outcome": "identity_unavailable", "statement_index": index,
                    "message": "The identity check could not run: %s. %s Refresh and review again." %
                    (reason, "Nothing was sent." if not index else "Earlier statements ran; this statement and the remaining statements were not sent.")}
        charset_guarded_flags = getattr(packet_lines, "charset_guarded", ())
        is_charset_guarded = packet < len(charset_guarded_flags) and bool(charset_guarded_flags[packet])
        if is_charset_guarded:
            message = TARGET_IDENTITY_OR_CHARSET_MISMATCH if index == 0 else (
                "The server answering this connection is not the one you reviewed, or its client character set "
                "is not UTF-8. %s ran; this statement and the remaining statements were not sent. "
                "Refresh and review again."
                % ("The first statement" if index == 1 else "The first %d statements" % index))
            return {"outcome": "identity_mismatch", "message": message,
                    "statement_index": index, "charset_guarded": True}
        message = TARGET_IDENTITY_MISMATCH if index == 0 else (
            "The server answering this connection is not the one you reviewed. %s ran; "
            "this statement and the remaining statements were not sent. Refresh and review again."
            % ("The first statement" if index == 1 else "The first %d statements" % index))
        return {"outcome": "identity_mismatch", "message": message, "statement_index": index}
    if not match or int(match.group(2)) != 1 or 2000 <= int(match.group(1)) <= 2999:
        return None
    if int(match.group(1)) == 1242:
        return {"outcome": "identity_mismatch", "message": TARGET_IDENTITY_MISMATCH}
    # Discard any MariaDB SQL echo before the actual ERROR line. Callers
    # additionally redact their connection password before display/audit.
    message = redact(target_error_text(match.string[match.end():]).strip())
    return {"outcome": "identity_unavailable",
            "message": "The identity check could not run: %s. Nothing was sent. Refresh and review again."
                       % message.rstrip(".")}


def shift_guard_error(exc, packet_lines=None):
    """Map packet start lines to 1-based statement indices.

    Without a packet map, keep the one-line prefix contract used by Shell.
    An unrecognized packet line maps to zero so it cannot falsely identify
    a completed statement. Never rewrite a line quoted in the SQL echo.
    """
    from .connector import ConnectorError

    def shift(match):
        line = int(match.group(2))
        mapped = (getattr(packet_lines, "indices", range(len(packet_lines)))[packet_lines.index(line)] + 1
                  if line in packet_lines else 0) \
            if packet_lines is not None else max(1, line - 1)
        return match.group(0)[:match.start(2) - match.start()] + str(mapped) + ":"

    text = _without_echo(str(exc))
    if packet_lines is not None:
        match = _TARGET_ERROR.search(text)
        if match:
            # MariaDB echoes the whole packet before the error. That echo
            # can contain passwords, or misleading statement/line text.
            text = text[match.start():]
    out = ConnectorError(_TARGET_ERROR.sub(shift, target_error_text(text)))
    out.guard_markers = getattr(exc, "guard_markers", ())
    if packet_lines is not None:
        match = _target_error_match(str(exc))
        if match and int(match.group(2)) in packet_lines:
            packet = packet_lines.index(int(match.group(2)))
            # A server diagnostic locates the packet, not a substatement of
            # a dependent sequence. Never invent which of those completed.
            out.guarded_group = getattr(packet_lines, "sizes", (1,) * len(packet_lines))[packet] > 1
        out.guarded_unknown = not match and not target_not_connected(out)
    return out


def target_not_connected(exc):
    """Only an initial connection/login failure proves no packet was sent."""
    return (not getattr(exc, "guard_markers", ()) and not re.search(r"\bat line \d+", str(exc))
            and error_code(str(exc)) in (1044, 1045, 1049, 1129, 1130, 1698, 2002, 2003, 2005, 2026))


def redact_target_error(exc, password=None):
    """Redact diagnostics without discarding private transport evidence."""
    from .connector import ConnectorError
    out = ConnectorError(redact(str(exc), password))
    for key in ("guard_markers", "guarded_unknown", "guarded_group"):
        if hasattr(exc, key):
            setattr(out, key, getattr(exc, key))
    return out


def normalize_type(value):
    """A connection type: 'production' or 'development'. Anything else is an error."""
    if value in (None, ""):
        return DEFAULT_CONNECTION_TYPE
    if not isinstance(value, str) or value.lower() not in CONNECTION_TYPES:
        raise ValueError("Choose connection type 'production' or 'development'.")
    return value.lower()


def connection_safety(profile=None, connection=None, store=None, target_profile=None):
    """The type and read-only flag a write on this connection is judged by.

    A request never lowers the protection. An unsaved connection is
    ``production`` whatever it claims, and may only ask to be read-only
    (``connection["read_only"] is True``). A saved profile's type applies
    only when *connection* (when given) still points at the profile's host,
    port, user and TLS settings (``workspace_store.ENDPOINT_FIELDS``, as for
    the saved password); otherwise it is ``production``. The profile's
    read-only flag applies either way. Returns ``{"profile_id",
    "profile_name", "type", "read_only", "endpoint_matches"}``.

    With *store* (the workspace store), a request that names a connection
    group (``connection["group_name"]``) or a *target_profile* other than the
    active member is judged by the group's effective safety: the strictest
    type of the active member, the target and every current member of the
    group (connection_groups.group_effective_safety; production > staging >
    development > local > unset). Read-only stays the member's own flag. A
    group the store cannot confirm keeps ``production``: the protection never
    drops below it.
    """
    connection = connection if isinstance(connection, dict) else {}
    asked_read_only = connection.get("read_only") is True
    if isinstance(profile, dict):
        ctype = profile.get("type")
        ctype = ctype if ctype in CONNECTION_TYPES else DEFAULT_CONNECTION_TYPE
        matches = _same_endpoint(profile, connection) if connection else True
        if not matches:
            ctype = DEFAULT_CONNECTION_TYPE
        safety = {"profile_id": profile.get("id"), "profile_name": profile.get("name"), "type": ctype,
                  "read_only": bool(profile.get("read_only")) or asked_read_only, "endpoint_matches": matches}
    else:
        safety = {"profile_id": None, "profile_name": None, "type": DEFAULT_CONNECTION_TYPE,
                  "read_only": asked_read_only, "endpoint_matches": False}
    if store is None:
        return safety
    return _group_safety(safety, profile, connection, store, target_profile)


def _group_safety(safety, profile, connection, store, target_profile=None):
    """Raise *safety* to the topology's effective type (never lower it).

    Applies when the request names ``group_name`` or targets a member other
    than the active one. The group's members are read from the store at every
    call, so a member joining or leaving changes the policy (and the
    :func:`connection_identity` built from it) at once.
    """
    from .connection_groups import _TYPE_STRICTNESS, group_effective_safety, strictest_type, validate_group
    group_name = connection.get("group_name")
    target_id = target_profile.get("id") if isinstance(target_profile, dict) else None
    active_id = safety.get("profile_id") or connection.get("profile_id")
    if group_name in (None, "") and (not target_id or target_id == active_id):
        return safety
    group = None
    if group_name not in (None, ""):
        try:
            group = validate_group(group_name) or None
        except ValueError:
            group = None
        if group is None:
            # An unusable group claim cannot lower the protection.
            return dict(safety, type=DEFAULT_CONNECTION_TYPE)
    try:
        profiles = store.list("profile")
    except Exception:
        profiles = None
    if not isinstance(profiles, (list, tuple)):
        return dict(safety, type=DEFAULT_CONNECTION_TYPE)
    if group is not None:
        # Consent belongs to this stored incarnation of the group. Never
        # accept a generation supplied by the request or a stale profile.
        member = next((p for p in profiles if isinstance(p, dict) and p.get("id") == active_id
                       and p.get("group") == group), None)
        safety = dict(safety, group_name=group,
                      group_generation=(member or {}).get("group_generation") or "")
    candidates = [safety["type"]]
    if group is not None:
        candidates.append(group_effective_safety(profiles, group))
    elif isinstance(profile, dict) and isinstance(profile.get("group"), str) and profile.get("group"):
        candidates.append(group_effective_safety(profiles, profile["group"]))
    if isinstance(target_profile, dict):
        target_type = target_profile.get("type")
        candidates.append(target_type if target_type in CONNECTION_TYPES else DEFAULT_CONNECTION_TYPE)
    effective = strictest_type(candidates)
    if effective is not None and _TYPE_STRICTNESS.get(effective, 0) > _TYPE_STRICTNESS.get(safety["type"], 0):
        return dict(safety, type=effective)
    return safety


def _same_endpoint(profile, connection):
    from .live import connection_options
    from .workspace_store import ENDPOINT_FIELDS, endpoint_value
    try:
        options = connection_options({k: v for k, v in connection.items() if k != "password"})
    except (ValueError, TypeError):
        return False
    return all(endpoint_value(options, f) == endpoint_value(profile, f) for f in ENDPOINT_FIELDS)


def ssh_identity(connection):
    """The SSH part of a connection identity: ``["ssh", host, user, port]``
    (user "" and port 0 when not set), or None without an SSH host. The
    same list as ``sshKey()`` in apps/workspace/src/binding.ts."""
    from .workspace_store import endpoint_value
    c = connection if isinstance(connection, dict) else {}
    host = endpoint_value(c, "ssh_host")
    if not host:
        return None
    try:
        port = int(c.get("ssh_port") or 0)
    except (TypeError, ValueError):
        port = 0
    return ["ssh", host, endpoint_value(c, "ssh_user"), port]


def connection_identity(connection, safety=None):
    """The key reports and confirmations are bound to, as JSON text: the same
    list as ``connectionKey()`` in apps/workspace/src/binding.ts (saved
    connection id, host, port, user, TLS mode and CA, then
    :func:`ssh_identity` only for a connection through SSH), followed by the
    type and read-only flag when they are not the defaults (production,
    read-write), so a Production read-write key is unchanged and a
    connection without SSH keeps its key byte for byte. Never the password
    or the default schema. *safety* is :func:`connection_safety`; without it
    the connection's own ``type`` and ``read_only`` are used."""
    from .workspace_store import endpoint_value
    c = connection if isinstance(connection, dict) else {}
    try:
        port = int(c.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    # Host and CA path trimmed like live.connection_options (and connectionKey).
    key = [c.get("profile_id") or "", endpoint_value(c, "host"), port, c.get("user") or "", c.get("ssl_mode") or "",
           endpoint_value(c, "ssl_ca")]
    ssh = ssh_identity(c)
    if ssh:
        key.append(ssh)
    source = safety if isinstance(safety, dict) else c
    ctype = source.get("type") if source.get("type") in CONNECTION_TYPES else DEFAULT_CONNECTION_TYPE
    read_only = source.get("read_only") is True
    if ctype != DEFAULT_CONNECTION_TYPE or read_only:
        key += [ctype, read_only]
    if isinstance(safety, dict) and safety.get("group_name"):
        # A mapping cannot be mistaken for the optional SSH list at index 6
        # by identity_endpoint. Cleanup remains bound only to its endpoint.
        key.append({"group_name": safety["group_name"],
                    "group_generation": safety.get("group_generation") or ""})
    return json.dumps(key, separators=(",", ":"), ensure_ascii=False)


def identity_group(identity):
    """The store-derived consent binding, apart from endpoint and policy.

    Account plans allow a policy change to reach the current policy gate,
    but must never survive changing or recreating their topology.
    """
    try:
        key = json.loads(identity) if isinstance(identity, str) else None
    except ValueError:
        return None
    if isinstance(key, list) and key and isinstance(key[-1], dict):
        return key[-1]
    return None


#: Elements of a :func:`connection_identity` list that name the endpoint.
IDENTITY_ENDPOINT_FIELDS = 6


def identity_endpoint(identity):
    """The endpoint part of a :func:`connection_identity` text (saved
    connection id, host, port, user, TLS mode and CA, and the SSH target of a
    connection through SSH, without the type and
    read-only flag), as JSON text in the same form. Two identities with the
    same endpoint reach the same server through the same saved connection;
    they differ only in the write policy. Server-held jobs (skip loops,
    lifecycle jobs) use it so a policy change never cuts a job off from its
    status and Stop or Cancel. Text that is not a JSON list comes back
    unchanged."""
    try:
        key = json.loads(identity) if isinstance(identity, str) else None
    except ValueError:
        return identity
    if not isinstance(key, list):
        return identity
    # A connection through SSH has its SSH target (a list) right after the
    # endpoint fields; the type that may follow is text.
    size = IDENTITY_ENDPOINT_FIELDS + (1 if len(key) > IDENTITY_ENDPOINT_FIELDS
                                       and isinstance(key[IDENTITY_ENDPOINT_FIELDS], list) else 0)
    return json.dumps(key[:size], separators=(",", ":"), ensure_ascii=False)


def decide(verdict, connection_type=DEFAULT_CONNECTION_TYPE, read_only=False, name=None):
    """``refuse``, ``confirm`` or ``allow`` one classified request, with the text to show.

    =========== ============= ============= ==========
    kind        production    development   read-only
    =========== ============= ============= ==========
    read        allow         allow         allow
    write       confirm       allow         refuse
    risky       confirm       confirm       refuse
    =========== ============= ============= ==========

    *verdict* is a :func:`classify` result (or a kind string). Returns
    ``{"action", "kind", "category", "connection_type", "read_only", "tone",
    "title", "text", "reasons", "statements"}``; ``tone`` is ``danger`` or
    ``primary`` for the confirmation.
    """
    if isinstance(verdict, str):
        verdict = {"kind": verdict, "category": verdict, "reasons": [], "statements": []}
    kind = verdict.get("kind")
    if kind not in KINDS:
        raise ValueError("Unknown classification kind.")
    ctype = normalize_type(connection_type)
    read_only = read_only is True
    statements = [s["text"] if isinstance(s, dict) else str(s) for s in verdict.get("statements") or []]
    label = ("Connection %s" % name) if name else "This connection"
    subject = ("Connection %s" % name) if name else "This"
    count = len(statements)
    what = "these %d statements" % count if count > 1 else "this statement"
    category = verdict.get("category") or kind
    parts = [s for s in verdict.get("statements") or [] if isinstance(s, dict) and s.get("kind") != "read"]
    light = all(s.get("category") in LIGHT_CATEGORIES for s in parts) if parts else category in LIGHT_CATEGORIES
    tone = "primary" if kind != "risky" and light else "danger"
    if kind == "read":
        action, title, text = "allow", "Read", "Reads only, so it runs without a confirmation."
    elif read_only:
        action, title = "refuse", "Read-only connection"
        how = "turn off Read-only in its settings"
        text = "%s is read-only in myflames, so %s %s not sent. To allow writes, %s." % (
            label, what, "were" if count > 1 else "was", how)
    elif ctype == "production":
        action, title = "confirm", "Production connection"
        text = "%s is a Production connection, so myflames asks before every write." % subject
    elif kind == "risky":
        action, title = "confirm", "Risky write"
        text = ("%s is a Development connection. myflames asks only before risky writes, and %s %s."
                % (subject, what, "include one" if count > 1 else "is one"))
    else:
        action, title = "allow", "Development connection"
        text = "%s is a Development connection, so this write runs without a confirmation." % subject
    return {"action": action, "kind": kind, "category": category, "connection_type": ctype,
            "read_only": read_only, "tone": tone, "title": title, "text": text,
            "reasons": list(verdict.get("reasons") or []), "statements": statements,
            "session_guard": list(READ_ONLY_SESSION_GUARD) if read_only else []}


def policy_summary(decision):
    """The part of a decision the audit trail keeps."""
    return {k: decision.get(k) for k in ("action", "kind", "category", "connection_type", "read_only")}


def gate(decision, confirmed=False):
    """None when the write may be sent now; else ``(status, message)``:
    ``("refused", text)`` on a read-only connection, ``("needs_confirmation",
    text)`` when the policy asks and *confirmed* is not True. Write endpoints
    call this before opening any connection."""
    if decision["action"] == "refuse":
        return "refused", decision["text"]
    if decision["action"] == "confirm" and confirmed is not True:
        return "needs_confirmation", decision["text"]
    return None


# ---- privileges (a hint: the server decides) -----------------------------------------

#: Tokens of SHOW GRANTS and SHOW CREATE USER output: quoted identifiers and
#: strings stay whole (backslashes kept), so a keyword inside a quoted
#: credential or name is never read as SQL.
# An unfinished quoted run is one token through EOF. String escapes include
# line breaks and a final lone backslash, so a failed match never retries at
# each escaped quote. Quoted identifiers keep literal backslashes: SHOW
# GRANTS escapes their quote only by doubling it (privileges.quote_identifier).
GRANT_TOKEN = re.compile(r'''`(?:``|[^`])*(?:`|\Z)|"(?:""|[^"])*(?:"|\Z)|'(?:''|\\[\s\S]|[^'\\])*(?:'|\\?\Z)|[.,@()*;]|[^\s.,@()*;`"']+''')
_GRANT_CLOSED_QUOTE = re.compile(r"""`(?:``|[^`])*`|"(?:""|[^"])*"|'(?:''|\\[\s\S]|[^'\\])*'""")
_GRANT_SECRET_CLAUSE = re.compile(r"\b(?:IDENTIFIED|PASSWORD)\b", re.I)

# Words that end an IDENTIFIED clause in SHOW GRANTS (MariaDB) and SHOW CREATE
# USER (both engines). Everything from IDENTIFIED up to the first of them is a
# credential: the plugin, hash, USING string, OR chains and AND factors.
_CREDENTIAL_ENDS = (("WITH", "GRANT"), ("WITH", "ADMIN"), ("WITH", "MAX_QUERIES_PER_HOUR"),
                    ("WITH", "MAX_UPDATES_PER_HOUR"), ("WITH", "MAX_CONNECTIONS_PER_HOUR"),
                    ("WITH", "MAX_USER_CONNECTIONS"), ("WITH", "MAX_STATEMENT_TIME"), ("REQUIRE",),
                    ("PASSWORD", "EXPIRE"), ("PASSWORD", "HISTORY"), ("PASSWORD", "REUSE"),
                    ("PASSWORD", "REQUIRE"), ("ACCOUNT", "LOCK"), ("ACCOUNT", "UNLOCK"), ("DEFAULT", "ROLE"),
                    ("FAILED_LOGIN_ATTEMPTS",), ("PASSWORD_LOCK_TIME",), ("COMMENT",), ("ATTRIBUTE",))


def strip_credentials(text):
    """*text* (a SHOW GRANTS or SHOW CREATE USER line) without its IDENTIFIED
    clauses: MariaDB ``IDENTIFIED BY PASSWORD '<hash>'`` and ``IDENTIFIED VIA
    plugin USING '...' OR ...``, MySQL ``IDENTIFIED WITH 'plugin' AS '<hash>'``
    or ``AS 0x...`` and multifactor ``AND IDENTIFIED ...``. Boundaries are
    tokens outside quoted literals, so a credential that contains ``WITH
    GRANT OPTION`` cannot end the clause early."""
    text = str(text or "")
    matches, cursor = [], 0
    first_quote, unfinished = None, False
    while cursor < len(text):
        if text[cursor].isspace():
            cursor += 1
            continue
        token = GRANT_TOKEN.match(text, cursor)
        if token is None:
            # An unterminated quoted literal consumes the remainder. Never
            # retry its escaped quotes as new literals or clause boundaries.
            unfinished = True
            break
        if text[cursor] in "'\"`":
            if first_quote is None:
                first_quote = cursor
            if _GRANT_CLOSED_QUOTE.fullmatch(token.group()) is None:
                unfinished = True
        matches.append(token)
        cursor = token.end()
    if unfinished and first_quote is not None:
        # A missing account quote can pair with the credential's opening
        # quote, leaving only its final quote unfinished. In that case the
        # apparent earlier quote boundaries cannot protect a secret clause.
        clause = _GRANT_SECRET_CLAUSE.search(text, first_quote + 1)
        if clause is not None:
            text = text[:clause.start()].rstrip()
            matches = [m for m in matches if m.end() <= len(text)]
    upper = [m.group().upper() for m in matches]
    parts, kept, index = [], 0, 0
    # Tokenize once and visit each token once. Re-tokenizing the remaining
    # text for every IDENTIFIED clause makes a long grant quadratic.
    while index < len(matches):
        if upper[index] != "IDENTIFIED":
            index += 1
            continue
        parts.append(text[kept:matches[index].start()].strip())
        index += 1
        while index < len(matches) and not any(
                tuple(upper[index:index + len(words)]) == words for words in _CREDENTIAL_ENDS):
            index += 1
        kept = matches[index].start() if index < len(matches) else len(text)
    if not parts:
        return text
    parts.append(text[kept:].strip())
    return " ".join(part for part in parts if part)


def parse_grants(grants, engine="mysql"):
    """Privileges from SHOW GRANTS lines: ``{"global": set, "schemas": {name:
    set}, "patterns": {pattern: set}, "unparsed": [lines], "model": ...}``.

    A thin view of :func:`myflames.privileges.parse_grants` (the one SHOW
    GRANTS parser). ``global`` holds the global and dynamic privileges.
    ``schemas`` holds database grants on literal names (``my\\_db`` is the
    database ``my_db``); grants on wildcard patterns (``db_x`` and ``shop%``
    with partial_revokes OFF) are kept apart in ``patterns``, under the stored
    pattern, so ``db\\_x`` and ``db_x`` are never merged. Table, column,
    routine (including PACKAGE, PACKAGE BODY and LIBRARY), proxy and role
    lines are in ``model``; a line the parser did not understand is listed
    in ``unparsed``, never dropped silently. Names are upper case with single
    spaces (``CONNECTION_ADMIN``, MariaDB ``CONNECTION ADMIN``).
    """
    from . import privileges
    model = privileges.parse_grants(list(grants or ()), engine or "mysql")
    result = {"global": set(model["global"]) | set(model["dynamic"]), "schemas": {}, "patterns": {},
              "unparsed": list(model["unparsed"]), "model": model}
    for entry in model["schemas"]:
        if entry["wildcard"]:
            result["patterns"].setdefault(entry["pattern"], set()).update(entry["privs"])
        else:
            result["schemas"].setdefault(entry["database"], set()).update(entry["privs"])
    return result


def global_privileges(grants):
    """The set of global (ON *.*) privilege names in SHOW GRANTS lines."""
    return parse_grants(grants)["global"]


#: MariaDB privileges SUPER also covers: on every 10.11 release (privilege.h
#: at mariadb-10.11.16 lines 410, 459, 520), and from 11.0.1 only for grants
#: stored before 11.0 (ALLOWED_BY_SUPER_BEFORE_110000, mariadb-11.0.1
#: privilege.h:409). READ_ONLY ADMIN is apart: from 10.11.1 SUPER covers it
#: only for grants stored before 10.11 (ALLOWED_BY_SUPER_BEFORE_101100,
#: mariadb-10.11.1 sql_acl.cc:1548-1551). SHOW GRANTS does not print the
#: grant's version_id, so from those versions the answer is unknown.
_MARIADB_SUPER_BEFORE_11 = ("CONNECTION ADMIN", "REPLICATION SLAVE ADMIN", "BINLOG ADMIN", "BINLOG REPLAY",
                            "REPLICATION MASTER ADMIN", "SET USER", "FEDERATED ADMIN", "SLAVE MONITOR",
                            "BINLOG MONITOR")
#: First MariaDB version where SUPER no longer covers the split privileges above.
MARIADB_SUPER_SPLIT_END = (11, 0, 1)
#: First MariaDB version where SUPER no longer covers READ_ONLY ADMIN.
MARIADB_SUPER_READ_ONLY_END = (10, 11, 1)
_MARIADB_BINLOG_ADMIN = ("sql_log_bin", "binlog_format", "binlog_row_image", "binlog_annotate_row_events",
                         "binlog_direct_non_transactional_updates")
_MARIADB_BINLOG_REPLAY = ("pseudo_thread_id", "gtid_seq_no", "server_id", "gtid_domain_id")
#: MySQL SET GLOBAL / SET PERSIST of these needs more (M/sql/sys_vars.cc).
_MYSQL_GLOBAL_EXTRA = {
    "default_table_encryption": [["SUPER"], ["SYSTEM_VARIABLES_ADMIN", "TABLE_ENCRYPTION_ADMIN"]],
    "binlog_encryption": [["SUPER"], ["BINLOG_ENCRYPTION_ADMIN"]],
}
_MYSQL_GLOBAL_ALSO = {"mandatory_roles": "ROLE_ADMIN", "keyring_operations": "ENCRYPTION_KEY_ADMIN",
                      "group_replication_consistency": "GROUP_REPLICATION_ADMIN"}
_OBJECT_PRIVILEGES = {"insert": "INSERT", "update": "UPDATE", "delete": "DELETE", "create": "CREATE",
                      "alter": "ALTER", "drop": "DROP", "index": "INDEX"}
PRIVILEGE_OPERATIONS = ("kill", "set_global", "set_persist", "set_persist_only", "reset_persist",
                        "set_session_restricted", "replication", "clone_donor", "clone_recipient",
                        "write_when_read_only") + tuple(sorted(_OBJECT_PRIVILEGES))


def required_privileges(operation, engine, version=(0, 0, 0), variable=None, read_only_variable=False):
    """What *operation* needs: ``{"available", "any_of": [[privileges], ...], "note"}``.

    Any one inner list is enough (all of its privileges together). From the
    db-operations skill, section 3 (verified against server source).
    """
    mariadb = engine == "mariadb"
    variable = (variable or "").lower()
    super_ok = mariadb and tuple(version or (0, 0, 0)) < MARIADB_SUPER_SPLIT_END

    def maria(name):
        alternatives = [[name]]
        if super_ok and name in _MARIADB_SUPER_BEFORE_11:
            alternatives.append(["SUPER"])
        return alternatives
    note = ""
    if operation == "kill":
        if mariadb:
            any_of = maria("CONNECTION ADMIN")
        else:
            any_of = [["CONNECTION_ADMIN"], ["SUPER"]]
            note = "Ending a session of an account that has SYSTEM_USER also needs SYSTEM_USER."
        note = (note + " Sessions of your own user name need no privilege.").strip()
    elif operation in ("set_global", "set_persist"):
        if mariadb:
            if operation == "set_persist":
                return {"available": False, "any_of": [], "note": "MariaDB has no SET PERSIST; edit an option file."}
            any_of = [["SUPER"]]
            note = ("Some variables need their own privilege instead (BINLOG ADMIN, CONNECTION ADMIN, "
                    "READ_ONLY ADMIN, REPLICATION SLAVE ADMIN, REPLICATION MASTER ADMIN).")
        elif variable in _MYSQL_GLOBAL_EXTRA:
            any_of = [list(a) for a in _MYSQL_GLOBAL_EXTRA[variable]]
        else:
            any_of = [["SYSTEM_VARIABLES_ADMIN"], ["SUPER"]]
            if variable in _MYSQL_GLOBAL_ALSO:
                any_of = [a + [_MYSQL_GLOBAL_ALSO[variable]] for a in any_of]
    elif operation == "set_persist_only":
        if mariadb:
            return {"available": False, "any_of": [], "note": "MariaDB has no SET PERSIST_ONLY; edit an option file."}
        any_of = [["SYSTEM_VARIABLES_ADMIN", "PERSIST_RO_VARIABLES_ADMIN"]]
        note = "SUPER is not enough (error 3630)."
    elif operation == "reset_persist":
        if mariadb:
            return {"available": False, "any_of": [], "note": "MariaDB has no RESET PERSIST."}
        any_of = ([["SYSTEM_VARIABLES_ADMIN", "PERSIST_RO_VARIABLES_ADMIN"]] if read_only_variable
                  else [["SYSTEM_VARIABLES_ADMIN"], ["SUPER"]])
    elif operation == "set_session_restricted":
        if mariadb:
            if variable == "skip_replication":
                # No privilege check (Ma/sql/sys_vars.cc Sys_skip_replication); refused inside a transaction.
                return {"available": True, "any_of": [[]], "note": "Needs no privilege; it cannot change inside a "
                                                                   "transaction or a stored function."}
            if variable in _MARIADB_BINLOG_ADMIN:
                any_of = maria("BINLOG ADMIN")
            elif variable in _MARIADB_BINLOG_REPLAY:
                any_of = maria("BINLOG REPLAY")
            else:
                any_of = [["SUPER"]]
        else:
            any_of = [["SESSION_VARIABLES_ADMIN"], ["SYSTEM_VARIABLES_ADMIN"], ["SUPER"]]
    elif operation == "replication":
        any_of = maria("REPLICATION SLAVE ADMIN") if mariadb else [["REPLICATION_SLAVE_ADMIN"], ["SUPER"]]
    elif operation in ("clone_donor", "clone_recipient"):
        if mariadb:
            return {"available": False, "any_of": [], "note": "MariaDB has no CLONE; use mariadb-backup."}
        any_of = [["BACKUP_ADMIN"]] if operation == "clone_donor" else [["CLONE_ADMIN"]]
        if operation == "clone_recipient":
            note = "Cloning into another directory (DATA DIRECTORY) needs BACKUP_ADMIN instead."
    elif operation == "write_when_read_only":
        if mariadb:
            any_of = [["READ_ONLY ADMIN"]]
            if tuple(version or (0, 0, 0)) < MARIADB_SUPER_READ_ONLY_END:
                any_of.append(["SUPER"])
            note = "read_only=NO_LOCK_NO_ADMIN (12.0.1 and later) blocks even READ_ONLY ADMIN."
        else:
            any_of = [["CONNECTION_ADMIN"], ["SUPER"]]
            note = "Nobody can write while super_read_only=ON."
    elif operation in _OBJECT_PRIVILEGES:
        any_of = [[_OBJECT_PRIVILEGES[operation]]]
        note = "Granted per database or table: myflames checks global and database grants only."
    else:
        raise ValueError("Unknown operation for a privilege check: %r" % (operation,))
    return {"available": True, "any_of": any_of, "note": note}


def privilege_hint(operation, engine, version, grants, variable=None, schema=None, read_only_variable=False):
    """Whether SHOW GRANTS lines suggest this account may run *operation*.

    Returns ``{"operation", "checked", "available", "allowed", "via",
    "need", "note"}``. ``allowed`` is True, False, or None when grants
    alone cannot tell (object privileges granted per table, or SUPER on
    MariaDB 11.0 and later, which still counts for grants stored before
    11.0). A hint for showing an action and explaining a refusal; the
    server has the last word.
    """
    need = required_privileges(operation, engine, version, variable, read_only_variable)
    result = {"operation": operation, "checked": True, "available": need["available"], "allowed": None,
              "via": None, "need": " or ".join(" and ".join(a) or "no privilege" for a in need["any_of"]),
              "note": need["note"]}
    if not need["available"]:
        result["allowed"] = False
        return result
    parsed = parse_grants(grants, engine)
    have = set(parsed["global"])
    every = bool(have & {"ALL", "ALL PRIVILEGES"})
    for alternative in need["any_of"]:
        if all(p in have for p in alternative):
            result["allowed"], result["via"] = True, " and ".join(alternative) or "no privilege needed"
            return result
    if every:
        result["allowed"], result["via"] = True, "ALL PRIVILEGES"
        return result
    if schema is not None and operation in _OBJECT_PRIVILEGES:
        # Database grants: an exact name decides, wildcard patterns that
        # disagree or are absent leave it unknown (privileges.has).
        from . import privileges
        privilege = _OBJECT_PRIVILEGES[operation]
        if privileges.has(parsed["model"], privilege, "database", database=schema) is True:
            result["allowed"], result["via"] = True, "%s on %s" % (privilege, schema)
            return result
    if operation in _OBJECT_PRIVILEGES or parsed["unparsed"]:
        # Object grants live per database or table; an unparsed line may grant it.
        result["allowed"] = None
    elif engine == "mariadb" and "SUPER" in have:
        # SUPER still counts for grants stored by an earlier version; SHOW
        # GRANTS cannot tell which version stored them.
        result["allowed"] = None
        since = "10.11.1" if operation == "write_when_read_only" else "11.0.1"
        result["note"] = (result["note"] + " On MariaDB %s and later, SUPER covers this only for grants "
                                           "stored by an earlier version." % since).strip()
    else:
        result["allowed"] = False
    return result


def _grants_read_sql(tag, galera_identity=False, from_clause=""):
    """Frame one fresh login's account, grants and wildcard setting.

    SHOW rather than @@ reads optional variables without failing on MariaDB
    or MySQL 5.7. Both identity snapshots also include the connection id:
    a reconnect must not combine two logins, even to the same server.
    Galera node status is opt-in: MySQL materializes the global status cache
    for this read (storage/perfschema/pfs_variable.cc:1166-1210).
    """
    who = "USER(), CURRENT_USER(), VERSION(), CONNECTION_ID(), @@global.server_id, @@global.hostname, @@global.port"
    variables = "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_uuid', 'partial_revokes')"
    node = "SHOW GLOBAL STATUS WHERE Variable_name = 'wsrep_gcomm_uuid'"
    snapshot = [variables] + ([node] if galera_identity else [])
    return "; ".join(tag + sql for sql in (
        ["SELECT 'myflames_grants_begin', " + who + from_clause] + snapshot +
        ["SELECT 'myflames_grants_rows'" + from_clause, "SHOW GRANTS",
         "SELECT 'myflames_grants_end', " + who + from_clause] + snapshot +
        ["SELECT 'myflames_grants_done'" + from_clause]))


def read_grants(conn, tag="/*myflames:dbops*/ ", galera_identity=False):
    """Account, SHOW GRANTS and partial_revokes from one client invocation.

    Identity/account snapshots bracket the grants in that same login. A
    changed or incomplete read returns checked=False and no account/grants,
    so it can never produce an advisory GRANT for another backend's user.
    MariaDB's password hash/plugin clauses are removed before returning.
    Request galera_identity only when the caller needs the node UUID; other
    reads, including lifecycle preflights, never materialize global status.
    """
    from .connector import ConnectorError, unescape_mysql
    from .perf_common import _reason

    def failed(error):
        return {"checked": False, "user": None, "account": None, "grants": [],
                "partial_revokes": None, "error": redact(error)}

    try:
        text = conn.run(_grants_read_sql(tag, galera_identity), extra_flags=["--comments", "--skip-reconnect"])
    except ConnectorError as exc:
        if not _is_wsrep_not_ready(exc):
            return failed(_reason(exc))
        try:
            text = conn.run(_grants_read_sql(tag, galera_identity, from_clause=_DETACHED_WSREP_FROM),
                            extra_flags=["--comments", "--skip-reconnect"])
        except ConnectorError as retry_exc:
            return failed(_reason(retry_exc))
    rows = [[unescape_mysql(cell) for cell in line.split("\t")] for line in text.split("\n") if line]
    starts = [i for i, row in enumerate(rows) if len(row) == 8 and row[0] == "myflames_grants_begin"]
    middle = [i for i, row in enumerate(rows) if row == ["myflames_grants_rows"]]
    ends = [i for i, row in enumerate(rows) if len(row) == 8 and row[0] == "myflames_grants_end"]
    done = [i for i, row in enumerate(rows) if row == ["myflames_grants_done"]]
    if not all(len(indices) == 1 for indices in (starts, middle, ends, done)):
        return failed("The account and grants could not be read in one verified server session.")
    start, middle, end, done = starts[0], middle[0], ends[0], done[0]
    if not (start == 0 < middle < end < done == len(rows) - 1):
        return failed("The account and grants could not be read in one verified server session.")
    who = rows[start]
    before = {row[0].lower(): row[1] for row in rows[start + 1:middle] if len(row) == 2}
    after = {row[0].lower(): row[1] for row in rows[end + 1:done] if len(row) == 2}
    if who[1:] != rows[end][1:] or before != after:
        return failed("The server identity or account changed while reading grants. Refresh and try again.")
    # VERSION() can be overridden in MariaDB. The registered variables are
    # the engine evidence: MySQL has server_uuid, MariaDB does not.
    if (not all(who[1:]) or ("server_uuid" in before and
                            not _TARGET_UUID.fullmatch(before.get("server_uuid") or "")) or
            (galera_identity and not _TARGET_UUID.fullmatch(before.get("wsrep_gcomm_uuid") or ""))):
        return failed("The account and grants could not be read in one verified server session.")
    grant_rows = rows[middle + 1:end]
    if any(len(row) != 1 or not row[0] for row in grant_rows):
        return failed("The account and grants could not be read in one verified server session.")
    grants = [strip_credentials(row[0]) for row in grant_rows]
    partial = before.get("partial_revokes", "").upper()
    partial = True if partial in ("ON", "1") else False if partial in ("OFF", "0") else None
    login = who[1] or ""
    user = login.rsplit("@", 1)[0] if "@" in login else (login or None)
    return {"checked": True, "user": user, "account": who[2], "grants": grants,
            "partial_revokes": partial, "error": None}


# ---- redaction -------------------------------------------------------------------------

REDACTED = "[redacted]"
# Names describe policy, paths and plugin tuning too, so never infer a secret
# from a name fragment. Parameter comparison re-exports this same inventory.
_SECRET_VARIABLES = frozenset((
    'authentication_ldap_sasl_bind_root_pwd', 'authentication_ldap_simple_bind_root_pwd',
    'wsrep_sst_auth', 'report_password', 'audit_log_encryption_password',
    'keyring_encrypted_file_password', 'keyring_hashicorp_secret_id', 's3_secret_key',
    'handlersocket_plain_secret', 'handlersocket_plain_secret_wr', 'utility_user_password',
    'file_key_management_filekey',
    'telemetry.otel_exporter_otlp_logs_headers',
    'telemetry.otel_exporter_otlp_metrics_headers',
    'telemetry.otel_exporter_otlp_traces_headers',
    'telemetry.otel_exporter_otlp_logs_secret_headers',
    'telemetry.otel_exporter_otlp_metrics_secret_headers',
    'telemetry.otel_exporter_otlp_traces_secret_headers',
    'vsql_rest.jwt_secret')) | VILLAGESQL_SENSITIVE_VARIABLES


def sensitive(name):
    """Whether a system variable's value is always treated as a secret."""
    return name.lower() in _SECRET_VARIABLES


def is_sensitive_observer_error(exc):
    """True when the server refused a read because SENSITIVE_VARIABLES_OBSERVER is missing.

    Upstream MySQL (`sql/item_func.cc:8382-8425`, `sql/set_var.cc:776,787,807,833,1367-1380`)
    raises ER_SPECIFIC_ACCESS_DENIED_ERROR (1227, SQLSTATE 42000) naming
    SENSITIVE_VARIABLES_OBSERVER, whereas unknown names raise 1193.
    """
    upper = str(exc or '').upper()
    return 'SENSITIVE_VARIABLES_OBSERVER' in upper and (
        '1227' in upper or '42000' in upper or 'ACCESS DENIED' in upper or 'PRIVILEGE' in upper)


_STRING = r"""(?:'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?:'|\\?\Z)|"[^"\\]*(?:(?:""|\\[\s\S])[^"\\]*)*(?:"|\\?\Z))"""
_STRING_NO_BACKSLASH = r"""(?:'[^']*(?:''[^']*)*(?:'|\Z)|"[^"]*(?:""[^"]*)*(?:"|\Z))"""
# Stored text includes rejected SQL too. Hide introduced/encoded literals
# even where that credential clause would reject their spelling on a server.
# Escaped openers belong to dynamic SQL and need its enclosing-string end.
_GAP = r"\s+"
_OPT_GAP = r"\s*"
_GAP_ESC = r"(?:\s|(?-i:\\[ntr]))+"
_OPT_GAP_ESC = r"(?:\s|(?-i:\\[ntr]))*"


def _make_secret_value(string_pat, gap, opt_gap, escaped_opener=True):
    opener = string_pat + (r"|\\['\"]" if escaped_opener else "")
    return (
        r"(?:" + opener
        + r"|(?:(?<![\w])_[\w]+" + gap + r")?(?:0x[0-9a-fA-F]+|0b[01]+)\b"
        + r"|(?:(?<![\w])_[\w]+(?:" + gap + r"[XBN])?" + opt_gap
        + r"|[XBN]" + opt_gap + r")(?:" + opener + r"))"
        + r"(?:" + gap + r"COLLATE" + gap + r"(?:`[^`]*`|[\w]+))?")


_SECRET_VALUE = _make_secret_value(_STRING, _GAP, _OPT_GAP, True)
_SECRET_VALUE_ESC = _make_secret_value(_STRING, _GAP_ESC, _OPT_GAP_ESC, True)
_SECRET_VALUE_ESC_NO_BACKSLASH = _make_secret_value(_STRING_NO_BACKSLASH, _GAP_ESC, _OPT_GAP_ESC, False)
_SECRET_VALUE_FIRST_CHARS = frozenset("'\"\\0_xbnXBN")
_SECRET_VALUE_OPENER = re.compile(
    r"(?:(?<![\w])_[\w]+(?:" + _GAP_ESC + r"[XBN])?" + _OPT_GAP_ESC
    + r"|[XBN]" + _OPT_GAP_ESC + r")?(\\?)(['\"])", re.I)
# The credential patterns separate their tokens with plain white space. SQL
# comments between a credential keyword and its value are covered by a second
# run of the same patterns over _comment_blanked_view(text) (see redact's
# credential pass): one linear scan per pattern per text, never a per-keyword
# comment rescan.
_VIEW_BLANK_CHARS = re.compile(r"[^\r\n]")
_VIEW_LINE_END = re.compile(r"[\r\n]")


def _comment_blanked_view(text, backslash_escapes=True, top_level=None):
    """Same-length copy of *text* with plain SQL comments replaced by spaces.

    Line breaks stay, so every position and line number is unchanged. String
    literals and backtick identifiers keep their quote structure (single and
    double quotes honor backslash escapes under *backslash_escapes* and
    doubled quotes in both readings). ``-- `` and ``#`` comments blank up to
    but not including the line break; an unclosed ``/*`` blanks to the end of
    the text. Executable comments (``/*!NNNNN``, ``/*M!NNNNN``) keep their
    body: only the opening marker and the closing ``*/`` become spaces.
    String literals can hold dynamic SQL (PREPARE), which redact scans as
    text everywhere else, so comment markers inside a string literal are
    blanked the same way; backtick identifiers stay opaque. One linear pass;
    credential tokens separated only by comments or executable markers appear
    adjacent in the view.
    """
    n = len(text)
    spans = []
    strings = []
    pos = 0
    exec_body = False

    while pos < n:
        ch = text[pos]
        if ch in "'\"`":
            quote = ch
            start = pos
            pos += 1
            closed = False
            while pos < n:
                c = text[pos]
                if c == quote:
                    if text[pos + 1:pos + 2] == quote:
                        pos += 2
                        continue
                    pos += 1
                    closed = True
                    break
                if c == '\\' and backslash_escapes and quote != '`':
                    pos = min(n, pos + 2)
                    continue
                pos += 1
            if quote != '`':
                strings.append((start, pos, closed))
            continue
        if text.startswith('/*', pos):
            marker_end = None
            if text.startswith('/*!', pos):
                end = pos + 2
                while end < n and text[end] == '!':
                    end += 1
                if end < n and text[end] == '-':
                    end += 1
                while end < n and text[end].isdigit():
                    end += 1
                marker_end = end
            elif text[pos + 2:pos + 4] in ('M!', 'm!'):
                end = pos + 4
                if end < n and text[end] == '-':
                    end += 1
                while end < n and text[end].isdigit():
                    end += 1
                marker_end = end
            if marker_end is not None:
                spans.append((pos, marker_end))
                exec_body = True
                pos = marker_end
                continue
            end = text.find('*/', pos + 2)
            end = n if end < 0 else end + 2
            spans.append((pos, end))
            pos = end
            continue
        if exec_body and text.startswith('*/', pos):
            spans.append((pos, pos + 2))
            exec_body = False
            pos += 2
            continue
        line_comment = ch == '#'
        if not line_comment and text.startswith('--', pos):
            after = text[pos + 2:pos + 3]
            line_comment = (not after or after in _CLIENT_SPACE
                            or ord(after) < 32 or ord(after) == 127)
        if line_comment:
            line_end = _VIEW_LINE_END.search(text, pos)
            end = n if line_end is None else line_end.start()
            spans.append((pos, end))
            pos = end
            continue
        pos += 1
    if top_level is not None:
        top_level.extend(spans)
    # Dynamic SQL: blank comment markers inside string literals too, without
    # tracking quotes there (the comment span owns its characters, as with
    # the raw scans the credential patterns always ran).
    for start, end, closed in strings:
        body = text[start:end]
        if '/*' not in body and '--' not in body and '#' not in body:
            continue
        at, inner_exec = start + 1, False
        limit = end - 1 if closed else end
        while at < limit:
            if text.startswith('/*', at):
                marker_end = None
                if text.startswith('/*!', at):
                    m_end = at + 2
                    while m_end < limit and text[m_end] == '!':
                        m_end += 1
                    if m_end < limit and text[m_end] == '-':
                        m_end += 1
                    while m_end < limit and text[m_end].isdigit():
                        m_end += 1
                    marker_end = m_end
                elif text[at + 2:at + 4] in ('M!', 'm!'):
                    m_end = at + 4
                    if m_end < limit and text[m_end] == '-':
                        m_end += 1
                    while m_end < limit and text[m_end].isdigit():
                        m_end += 1
                    marker_end = m_end
                if marker_end is not None:
                    spans.append((at, marker_end))
                    inner_exec = True
                    at = marker_end
                    continue
                c_end = text.find('*/', at + 2, limit)
                if c_end < 0:
                    break
                c_end += 2
                spans.append((at, c_end))
                at = c_end
                continue
            if inner_exec and text.startswith('*/', at):
                spans.append((at, at + 2))
                inner_exec = False
                at += 2
                continue
            inner_line = text[at] == '#'
            if not inner_line and text.startswith('--', at):
                after = text[at + 2:at + 3]
                inner_line = (not after or after in _CLIENT_SPACE
                              or ord(after) < 32 or ord(after) == 127)
            if inner_line:
                line_end = _VIEW_LINE_END.search(text, at, limit)
                if line_end is None:
                    break
                c_end = line_end.start()
                spans.append((at, c_end))
                at = c_end
                continue
            at += 1
    if not spans:
        return text
    parts, kept = [], 0
    for start, end in sorted(spans):
        if start < kept:
            continue
        parts.append(text[kept:start])
        parts.append(_VIEW_BLANK_CHARS.sub(' ', text[start:end]))
        kept = end
    parts.append(text[kept:])
    return ''.join(parts)

# A bounded inventory also protects quoted SQL and server echoes, where a
# whole-statement lexer cannot know which quote belongs to the surrounding text.
# Recognize each quoted component as well as a quoted dotted inventory name.
# A two-character escaped line break or tab (\n, \t, \r) in JSON or Python
# repr text directly before a keyword acts as a leading word boundary.
_KW_BOUNDARY = r"(?:\b|(?<=(?-i:\\[ntr])))"
_KW_IDENT_BOUNDARY = r"(?:(?<![\w$])|(?<=(?-i:\\[ntr])))"
# Plugin name in IDENTIFIED VIA|WITH <plugin>: backtick-quoted (with doubled
# backticks), doubled-quote dynamic SQL, single/double-quoted (with doubled or
# backslash-escaped quotes), backslash-escaped repr/JSON quotes, or identifier.
_PLUGIN_NAME = (
    r"(?:`[^`]*(?:``[^`]*)*`"
    r"|''[^'\s]+''"
    r"|'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*'"
    r"|\"\"[^\"\s]+\"\""
    r"|\"[^\"\\]*(?:(?:\"\"|\\[\s\S])[^\"\\]*)*\""
    r"|\\'[^'\\\n]{0,256}\\'"
    r"|\\\"[^\"\\\n]{0,256}\\\""
    r"|[\w$]+)"
)
_PLUGIN_NAME_NO_BACKSLASH = (
    r"(?:`[^`]*(?:``[^`]*)*`"
    r"|''[^'\s]+''"
    r"|'[^']*(?:''[^']*)*'"
    r"|\"\"[^\"\s]+\"\""
    r"|\"[^\"]*(?:\"\"[^\"]*)*\""
    r"|[\w$]+)"
)


def _make_secret_variable_name(opt_gap):
    return r"(?:" + "|".join(
        r"(?:`" + re.escape(name) + r"`|\"" + re.escape(name) + r"\"|" +
        (opt_gap + r"\." + opt_gap).join(
            r"(?:" + re.escape(part) + r"|`" + re.escape(part) + r"`|\"" + re.escape(part) + r"\")"
            for part in name.split('.')) + r")"
        for name in sorted(_SECRET_VARIABLES)) + r")"


_SECRET_VARIABLE_NAME = _make_secret_variable_name(_OPT_GAP)
_SECRET_VARIABLE_NAME_ESC = _make_secret_variable_name(_OPT_GAP_ESC)
_SECRET_VARIABLE_LITERAL = re.compile(
    r"(" + _KW_IDENT_BOUNDARY + r"(?:@@\s*)?(?:(?:GLOBAL|SESSION|PERSIST_ONLY|PERSIST|LOCAL)\s*\.\s*)?" +
    _SECRET_VARIABLE_NAME + r"\s*(?::=|=)\s*)(?P<secret>" + _SECRET_VALUE + r")", re.I | re.S)
def _common_prefix(values):
    if not values:
        return ''
    first, last = min(values), max(values)
    for index, ch in enumerate(first):
        if index >= len(last) or last[index] != ch:
            return first[:index]
    return first


def _dotted_secret_tails(names):
    """Map each dotted inventory prefix to its required lowercased tail substring(s).

    A statement may write ``prefix . tail`` or quote each part, so the full
    dotted name is not a reliable substring, while both parts are. When every
    tail under a prefix shares a non-trivial prefix (like telemetry.*), keep
    that one shared tail; otherwise keep each distinct tail.
    """
    by_prefix = {}
    for name in sorted(names):
        if '.' in name:
            prefix, tail = name.split('.', 1)
            by_prefix.setdefault(prefix, []).append(tail)
    out = {}
    for prefix, tails in by_prefix.items():
        if len(tails) == 1:
            out[prefix] = (tails[0],)
        else:
            common = _common_prefix(tails)
            out[prefix] = (common,) if len(common) >= 4 else tuple(sorted(set(tails)))
    return out


_SECRET_VARIABLE_DOTTED_TAILS = _dotted_secret_tails(_SECRET_VARIABLES)
# Anchors guaranteed to appear (lowercased) in any ASCII match of
# _SECRET_VARIABLE_LITERAL. Dotted names search their prefix only when a
# matching tail exists (for example 'otel_exporter_otlp_' for telemetry.* and
# 'jwt_secret' for vsql_rest.jwt_secret).
_SECRET_VARIABLE_LITERAL_ANCHORS = tuple(sorted({
    name.split('.', 1)[0] for name in _SECRET_VARIABLES
    if name != 'handlersocket_plain_secret_wr'
}))
_SECRET_VARIABLE_LITERAL_SUBSTRINGS = tuple(sorted(
    {name for name in _SECRET_VARIABLES
     if '.' not in name and name != 'handlersocket_plain_secret_wr'}
    | {tail for tails in _SECRET_VARIABLE_DOTTED_TAILS.values() for tail in tails}
))
# Keep original enclosing-string boundaries, including whether the final
# quote closed the string or was escaped. The ordinary literal fallback
# cannot distinguish a doubled quote in dynamic SQL from an empty value.
# Bound quotes inside ordinary comments and backtick identifiers to those
# tokens so prose apostrophes never open false strings across later SQL,
# while keeping executable comments transparent.
_SECRET_LITERAL_CONTEXT_STRING = (
    r"'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?P<single_end>'|\\?\Z)"
    r'|"[^"\\]*(?:(?:""|\\[\s\S])[^"\\]*)*(?P<double_end>"|\\?\Z)')
_SECRET_LITERAL_CONTEXT_STRING_NO_BACKSLASH = (
    r"'[^']*(?:''[^']*)*(?P<single_end>'|\Z)"
    r'|"[^"]*(?:""[^"]*)*(?P<double_end>"|\Z)')
_SECRET_LITERAL_CONTEXT_SKIP = (
    r"|(?P<backtick>`[^`]*(?:``[^`]*)*(?:`|\Z))"
    r"|(?P<block>/\*(?!!|[mM]!)[\s\S]*?(?:\*/|\Z))"
    r"|(?P<line>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)")
_SECRET_LITERAL_CONTEXT_PLAIN = re.compile(_SECRET_LITERAL_CONTEXT_STRING)
_SECRET_LITERAL_CONTEXT_PLAIN_NO_BACKSLASH = re.compile(
    _SECRET_LITERAL_CONTEXT_STRING_NO_BACKSLASH)
_SECRET_LITERAL_CONTEXT = re.compile(
    _SECRET_LITERAL_CONTEXT_STRING + _SECRET_LITERAL_CONTEXT_SKIP)
_SECRET_LITERAL_CONTEXT_NO_BACKSLASH = re.compile(
    _SECRET_LITERAL_CONTEXT_STRING_NO_BACKSLASH + _SECRET_LITERAL_CONTEXT_SKIP)
_REPLACE_FOLLOW = re.compile(
    r"(\s+REPLACE\s+)(?P<secret>" + _SECRET_VALUE + r")", re.I | re.S)
_REPLACE_FOLLOW_ESC = re.compile(
    r"(" + _GAP_ESC + r"REPLACE" + _GAP_ESC + r")(?P<secret>" + _SECRET_VALUE_ESC + r")", re.I | re.S)
_REPLACE_FOLLOW_NO_BACKSLASH = re.compile(
    r"(" + _GAP_ESC + r"REPLACE" + _GAP_ESC + r")(?P<secret>" + _SECRET_VALUE_ESC_NO_BACKSLASH + r")", re.I | re.S)
_SECRET_CONCAT_PREFIX = re.compile(
    r"(?:\A|;)\s*SET\s+@[\w$]+\s*(?::=|=)\s*CONCAT\s*\(\s*\Z", re.I)
_SECRET_CONCAT_QUOTE = re.compile(
    r"\s*,\s*QUOTE\s*\(\s*@[\w$]+\s*\)\s*\)(?=\s*(?:;|\Z))", re.I)
_SET_PASSWORD_KEYWORD = re.compile(_KW_BOUNDARY + r"SET\s+PASSWORD\b", re.I)
_SET_PASSWORD_KEYWORD_ESC = re.compile(_KW_BOUNDARY + r"SET" + _GAP_ESC + r"PASSWORD\b", re.I)


class _SetPasswordMatch:
    """Minimal re.Match-compatible result for the character-bounded SET PASSWORD scan."""
    __slots__ = ('_start', '_secret_start', '_end')

    def __init__(self, start, secret_start, end):
        self._start = start
        self._secret_start = secret_start
        self._end = end

    def start(self, group=0):
        if group == 'secret':
            return self._secret_start
        if group == 0:
            return self._start
        raise IndexError(group)

    def end(self):
        return self._end


class _BoundedSetPasswordPattern:
    """Character-bounded SET PASSWORD prefix scan (512 chars max before '=').

    Skips closed quoted account tokens (for example FOR 'a=b'@'%') so '=' inside
    a quoted account name never ends the prefix early, while bounding the total
    account walk to 512 characters rather than 512 tokens and refusing a bare
    backslash before a quote in backslash-escape mode so repeated malformed
    prefixes stay strictly linear.
    """
    __slots__ = ('pattern', 'flags', '_kw', '_account', '_tail')

    def __init__(self, backslash_escapes=True, esc_gaps=False):
        gap = _GAP_ESC if esc_gaps else _GAP
        opt_gap = _OPT_GAP_ESC if esc_gaps else _OPT_GAP
        self._kw = _SET_PASSWORD_KEYWORD_ESC if esc_gaps else _SET_PASSWORD_KEYWORD
        if backslash_escapes:
            account_quoted = (
                r"'(?:''|\\[\s\S]|[^'\\])*'|\"(?:\"\"|\\[\s\S]|[^\"\\])*\"|`(?:``|[^`])*`")
            unquoted = r"\\(?!['\"])|[^=;'\"`\\]"
            secret_value = _SECRET_VALUE_ESC if esc_gaps else _SECRET_VALUE
        else:
            account_quoted = r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`"
            unquoted = r"[^=;'\"`]"
            secret_value = _make_secret_value(_STRING_NO_BACKSLASH, gap, opt_gap, False)
        account_expr = (
            r"(?:(?=(?P<account>" + account_quoted + r"))(?P=account)|" + unquoted + r")*=")
        self.flags = re.I | re.S
        self.pattern = (r"(" + _KW_BOUNDARY + r"SET" + gap + r"PASSWORD\b" + account_expr +
                        opt_gap + r")(?P<secret>" + secret_value + r")")
        self._account = re.compile(account_expr, re.S)
        self._tail = re.compile(opt_gap + r"(?P<secret>" + secret_value + r")", re.I | re.S)

    def search(self, text, pos=0):
        text_len = len(text)
        account_match = self._account.match
        tail_match = self._tail.match
        kw_search = self._kw.search
        while pos < text_len:
            cmd = kw_search(text, pos)
            if cmd is None:
                return None
            start = cmd.end()
            limit = min(text_len, start + 513)
            if text.find('=', start, limit) != -1:
                prefix = account_match(text, start, limit)
                if prefix is not None:
                    tail = tail_match(text, prefix.end())
                    if tail is not None:
                        return _SetPasswordMatch(cmd.start(), tail.start('secret'), tail.end())
            pos = start
        return None


def _build_secret_patterns(gap, opt_gap, plugin_name, secret_value, set_password_bounded,
                           var_literal, esc_gaps=False):
    near_ahead = r"(?=\s|(?-i:\\[ntr])|:?=)" if esc_gaps else r"(?=\s|:?=)"
    return tuple(
        p if isinstance(p, _BoundedSetPasswordPattern)
        else re.compile(p + "(?P<secret>" + secret_value + ")", re.I | re.S)
        for p in (
            # IDENTIFIED BY 'x', IDENTIFIED VIA|WITH plugin BY|AS 'x', MariaDB IDENTIFIED BY PASSWORD 'hash';
            # CLONE INSTANCE FROM ... IDENTIFIED BY 'x'.
            r"(" + _KW_BOUNDARY + r"IDENTIFIED" + gap + r"(?:(?:VIA|WITH)" + gap + plugin_name + gap
            + r")?(?:BY|AS)" + gap + r"(?:PASSWORD" + gap + r")?)",
            # MariaDB IDENTIFIED VIA plugin USING 'x' or USING PASSWORD('x').
            r"(" + _KW_BOUNDARY + r"(?:VIA|WITH)" + gap + plugin_name + gap + r"USING" + gap
            + r"(?:PASSWORD" + opt_gap + r"\(" + opt_gap + r")?)",
            # PASSWORD('x'), OLD_PASSWORD('x'), VALIDATE_PASSWORD_STRENGTH('x').
            r"(" + _KW_BOUNDARY + r"(?:VALIDATE_PASSWORD_STRENGTH|(?:OLD_)?PASSWORD)"
            + opt_gap + r"\(" + opt_gap + r")",
            # Character-bounded account walk before recognizing an assignment.
            set_password_bounded,
            # SOURCE_PASSWORD = 'x', MASTER_PASSWORD = 'x', PASSWORD = 'x', OPTIONS (PASSWORD 'x'). Not a
            # word inside quotes ('caching_sha2_password' is followed by its own closing quote); a
            # keyword directly after a quote counts only in a server syntax-error echo
            # (near 'MASTER_PASSWORD='x'' at line 1), where an assignment or a value follows.
            r"((?:(?:(?<![\w'\"`])|(?<=(?-i:\\[ntr])))\w*PASSWORD|(?<=near ['\"])\w*PASSWORD"
            + near_ahead + r")" + opt_gap + r"(?::?=" + opt_gap + r")?)",
        )
    ) + (
        var_literal,
        # ALTER USER ... RANDOM PASSWORD or SET PASSWORD ... TO RANDOM REPLACE 'current'.
        re.compile(r"((?:" + _KW_BOUNDARY + r"RANDOM(?:" + gap + r"PASSWORD)?|\[redacted\]['\"])"
                   + gap + r"REPLACE" + gap + r")(?P<secret>" + secret_value + r")", re.I | re.S),
    )


_SET_PASSWORD_BOUNDED = _BoundedSetPasswordPattern(True, False)
_SET_PASSWORD_BOUNDED_ESC = _BoundedSetPasswordPattern(True, True)
_SET_PASSWORD_BOUNDED_NO_BACKSLASH = _BoundedSetPasswordPattern(False, True)
_SECRET_VARIABLE_LITERAL_ESC = re.compile(
    r"(" + _KW_IDENT_BOUNDARY + r"(?:@@" + _OPT_GAP_ESC + r")?"
    r"(?:(?:GLOBAL|SESSION|PERSIST_ONLY|PERSIST|LOCAL)" + _OPT_GAP_ESC + r"\." + _OPT_GAP_ESC + r")?"
    + _SECRET_VARIABLE_NAME_ESC + _OPT_GAP_ESC + r"(?::=|=)" + _OPT_GAP_ESC
    + r")(?P<secret>" + _SECRET_VALUE_ESC + r")", re.I | re.S)
_SECRET_VARIABLE_LITERAL_NO_BACKSLASH = re.compile(
    r"(" + _KW_IDENT_BOUNDARY + r"(?:@@" + _OPT_GAP_ESC + r")?"
    r"(?:(?:GLOBAL|SESSION|PERSIST_ONLY|PERSIST|LOCAL)" + _OPT_GAP_ESC + r"\." + _OPT_GAP_ESC + r")?"
    + _SECRET_VARIABLE_NAME_ESC + _OPT_GAP_ESC + r"(?::=|=)" + _OPT_GAP_ESC
    + r")(?P<secret>" + _SECRET_VALUE_ESC_NO_BACKSLASH + r")", re.I | re.S)
_SECRET_PATTERNS = _build_secret_patterns(
    _GAP, _OPT_GAP, _PLUGIN_NAME, _SECRET_VALUE, _SET_PASSWORD_BOUNDED, _SECRET_VARIABLE_LITERAL, False)
_SECRET_PATTERNS_ESC_LIST = _build_secret_patterns(
    _GAP_ESC, _OPT_GAP_ESC, _PLUGIN_NAME, _SECRET_VALUE_ESC, _SET_PASSWORD_BOUNDED_ESC,
    _SECRET_VARIABLE_LITERAL_ESC, True)
_SECRET_PATTERNS_NO_BACKSLASH_LIST = _build_secret_patterns(
    _GAP_ESC, _OPT_GAP_ESC, _PLUGIN_NAME_NO_BACKSLASH, _SECRET_VALUE_ESC_NO_BACKSLASH,
    _SET_PASSWORD_BOUNDED_NO_BACKSLASH, _SECRET_VARIABLE_LITERAL_NO_BACKSLASH, True)
# Retain every old diagnostic match, including malformed quoted accounts.
# Only the new introduced-literal alternative needs the stricter account walk.
_SET_PASSWORD_LEGACY_LITERAL = re.compile(
    r"(" + _KW_BOUNDARY + r"SET\s+PASSWORD\b[^=;]{0,512}=\s*)(?P<secret>" + _STRING + r")", re.I | re.S)
_SET_PASSWORD_LEGACY_LITERAL_ESC = re.compile(
    r"(" + _KW_BOUNDARY + r"SET" + _GAP_ESC + r"PASSWORD\b[^=;]{0,512}=" + _OPT_GAP_ESC
    + r")(?P<secret>" + _STRING + r")", re.I | re.S)
_SET_PASSWORD_LEGACY_LITERAL_NO_BACKSLASH = re.compile(
    r"(" + _KW_BOUNDARY + r"SET" + _GAP_ESC + r"PASSWORD\b[^=;]{0,512}=" + _OPT_GAP_ESC
    + r")(?P<secret>" + _STRING_NO_BACKSLASH + r")", re.I | re.S)
_SECRET_PATTERNS_ESC = dict(zip(
    _SECRET_PATTERNS + (_SET_PASSWORD_LEGACY_LITERAL,),
    _SECRET_PATTERNS_ESC_LIST + (_SET_PASSWORD_LEGACY_LITERAL_ESC,)))
# A backslash before an opener is only an escaped dynamic quote in the
# escaping reading; treating it as an opener in the other mode invents a
# value with no end and can consume subsequent, independent statements.
# Both backslash-escape and NO_BACKSLASH_ESCAPES readings accept escaped
# \n/\t/\r gaps when text contains backslashes.
_SECRET_PATTERNS_NO_BACKSLASH = dict(zip(
    _SECRET_PATTERNS + (_SET_PASSWORD_LEGACY_LITERAL,),
    _SECRET_PATTERNS_NO_BACKSLASH_LIST + (_SET_PASSWORD_LEGACY_LITERAL_NO_BACKSLASH,)))
_SECRET_VARIABLE_LITERAL_PATTERNS = (
    _SECRET_VARIABLE_LITERAL, _SECRET_VARIABLE_LITERAL_ESC, _SECRET_VARIABLE_LITERAL_NO_BACKSLASH)
# Each keyword is required by its corresponding pattern, independent of SQL
# context. REPLACE must not require RANDOM: earlier substitutions supply the
# alternative [redacted] prefix. Unicode inputs always take the full path.
_SECRET_PATTERN_KEYWORDS = ('identified', 'using', 'password', 'password',
                            'password', None, 'replace')

# Secret-argument rules (PW2): credentials whose position, not a keyword,
# makes them secret, so _SECRET_PATTERNS cannot name them. One table beside
# _SECRET_PATTERNS; every stored copy redact() touches hides these strings.
_ARGUMENT_WS = re.compile(r"\s*")
_ARGUMENT_WS_ESC = re.compile(r"(?:\s|(?-i:\\[ntr]))*")
_SECRET_ARGUMENT_INTRODUCER = re.compile(r"(?:_[A-Za-z0-9]{1,64}(?:\s|(?-i:\\[ntr]))*|[Nn](?=['\"\\]))")
# CALL mysql.rds_set_external_master / mysql.rds_set_external_source and their
# _with_auto_position / _with_delay / _for_channel forms, and CALL
# mysql.az_replication_change_master and its _with_gtid form (AWS and Microsoft
# manuals): hide every string, hex and bit argument after the first (user,
# password, log coordinates). CALL mysql.rds_import_binlog_ssl_material
# (ssl_material), AWS Aurora manual: its one argument holds the client key, so
# it is hidden from the first argument on.
_SECRET_CALL_NAME = (
    r"(?:rds_set_external_(?:master|source)(?:_with_auto_position|_with_delay)?(?:_for_channel)?"
    r"|az_replication_change_master(?:_with_gtid)?|rds_import_binlog_ssl_material)"
)
_SECRET_CALL_ALL_ARGUMENTS = "rds_import_binlog_ssl_material"
_SECRET_ARGUMENT_CALL = re.compile(
    _KW_BOUNDARY + r"CALL\s+(?:(?:`mysql`|mysql)\s*\.\s*)?(?:`" + _SECRET_CALL_NAME
    + r"`|" + _SECRET_CALL_NAME + r")\s*\(", re.I)
# A MariaDB CONNECT option list is one quoted literal of comma-separated
# key=value pairs (storage/connect mysql-test jdbc_oracle.result): hide the
# Password value up to the next comma or the closing quote.
_SECRET_ARGUMENT_OPTION_LIST = re.compile(_KW_BOUNDARY + r"OPTION_LIST\s*=\s*(" + _STRING + r")", re.I)
_SECRET_ARGUMENT_OPTION_LIST_NO_BACKSLASH = re.compile(
    _SECRET_ARGUMENT_OPTION_LIST.pattern.replace(_STRING, _STRING_NO_BACKSLASH), re.I)
_SECRET_CONNECT_PASSWORD = re.compile(_KW_BOUNDARY + r"password\s*=\s*", re.I)
# ProxySQL INSERT/REPLACE INTO mysql_users (...) VALUES (...): hide every
# string in the VALUES tuples (user names, passwords, hostnames).
_SECRET_ARGUMENT_MYSQL_USERS = re.compile(
    _KW_BOUNDARY + r"(?:INSERT|REPLACE)\s+INTO\s+(?:(?:`[^`]*`|[\w$]+)\s*\.\s*)?"
    r"(?:`mysql_users`|mysql_users)(?![\w$])", re.I)
_SECRET_ARGUMENT_VALUES = re.compile(r"\bVALUES\b", re.I)
# Anchors guaranteed to appear (lowercased) in any ASCII text these rules match.
_SECRET_ARGUMENT_ANCHORS = ('rds_set_external_master', 'rds_set_external_source',
                            'az_replication_change_master', 'option_list', 'mysql_users')
_SECRET_CALL_ANCHORS = ('rds_set_external_master', 'rds_set_external_source',
                        'az_replication_change_master', _SECRET_CALL_ALL_ARGUMENTS)
# A hex or bit number (0x41, 0b01) is a literal value in an argument; X'41'
# and B'01' are strings behind a one-letter prefix.
_SECRET_ARGUMENT_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+(?![\w$])|0[bB][01]+(?![\w$])")
_SECRET_ARGUMENT_GROUP_CHAR = re.compile(r"""['"()]""")
# Free stage tag base for _redact_spans_pass (stages 0-8 are taken).
_SECRET_ARGUMENT_STAGE = 9


def _may_have_secret_argument(folded):
    return any(anchor in folded for anchor in _SECRET_ARGUMENT_ANCHORS)


def _secret_argument_spans(text, backslash_escapes=True, extended=False):
    """Sorted (start, end, quote) spans for the secret-argument rules.

    Every walk takes a string's end from string_end(), which is memoized per
    quote offset (_clause_scan_end), and a parenthesized group's end from
    group_end(), memoized per open-parenthesis offset, so repeated heads that
    reach the same quotes or parentheses share one scan and the rules stay
    linear (3.7.1, R5-1 and R5-3).

    With *extended* (3.7.1, R5-5), only the CALL spans that the extended walk
    finds and the 3.7.0 walk does not: hex and bit values, arguments after a
    parenthesized group, and the SSL material call. _redact_secret_call_values
    applies them after every other pass."""
    option_list = (_SECRET_ARGUMENT_OPTION_LIST if backslash_escapes
                   else _SECRET_ARGUMENT_OPTION_LIST_NO_BACKSLASH)
    has_backslash = "\\" in text
    ws_match = (_ARGUMENT_WS_ESC if has_backslash else _ARGUMENT_WS).match
    intro_match = _SECRET_ARGUMENT_INTRODUCER.match
    number_match = _SECRET_ARGUMENT_NUMBER.match
    group_char = _SECRET_ARGUMENT_GROUP_CHAR.search
    spans = []
    n = len(text)
    arg_memo = {}
    no_more_qq = {}
    reading = "backslash" if backslash_escapes else "plain"

    def string_end(qpos):
        """End of the quoted string opened at *qpos*, the same as matching
        _STRING (or _STRING_NO_BACKSLASH) there. Every scan starts right
        after a quote, as _clause_scan_end requires."""
        found = _clause_scan_end(text, qpos + 1, text[qpos], reading, arg_memo)
        return found + 1 if found < n else n

    # Offset after the ')' that closes the group a scan from this landing
    # position is in (the text's end when none does). A landing position is
    # where a group scan searches next: after a '(' or ')', after a string,
    # after a jump. The answer depends on the position alone (string ends are
    # memoized per quote offset), so scans from many heads that land on the
    # same position share one walk, whatever string phase they started in.
    group_after = {}
    # The same, written only by scans that collected the strings they passed.
    group_after_strings = {}

    def group_end(open_at, collect):
        """Offset after the ')' that closes the '(' at *open_at* (the text's
        end when none does), skipping strings. With *collect*, every string
        inside is added to spans once. Linear over all calls: each landing
        position is walked at most once per mode."""
        memo = group_after_strings if collect else group_after
        first = open_at + 1
        known = memo.get(first)
        if known is not None:
            return known

        def settle(positions, close):
            for landed in positions:
                group_after[landed] = close
                if collect:
                    group_after_strings[landed] = close

        frames = [[]]
        at = first
        while frames:
            known = memo.get(at)
            if known is not None:
                settle(frames.pop(), known)
                if known >= n:
                    for frame in frames:
                        settle(frame, n)
                    break
                at = known
                continue
            frames[-1].append(at)
            found = group_char(text, at)
            if found is None:
                for frame in frames:
                    settle(frame, n)
                break
            at = found.start()
            char = text[at]
            if char == "(":
                frames.append([])
                at += 1
            elif char == ")":
                settle(frames.pop(), at + 1)
                at += 1
            else:
                end = string_end(at)
                if collect:
                    spans.append((at, end, char))
                at = end
        return memo[first]

    def scan_doubled(start_at, qq):
        limit_at = no_more_qq.get(qq, n)
        if start_at >= limit_at:
            return n
        at = start_at
        passed = []
        while True:
            found = text.find(qq, at)
            if found < 0:
                no_more_qq[qq] = min(limit_at, start_at)
                result = n
                break
            key = ("doubled", qq, found)
            known = arg_memo.get(key)
            if known is not None:
                result = known
                break
            passed.append(key)
            if text.startswith(qq, found + 2):
                at = found + 4
                continue
            result = found + 2
            break
        for key in passed:
            arg_memo[key] = result
        return result

    def opens_string(at):
        return at < n and (text[at] in ("'", '"')
                           or (backslash_escapes and text[at] == "\\"
                               and at + 1 < n and text[at + 1] in ("'", '"')))

    def match_call_string(at, doubled_call, values):
        qpos = at
        intro = intro_match(text, qpos)
        if intro is not None:
            cand = intro.end()
            if opens_string(cand) or (values and cand < n and text[cand] in "0xXbB"):
                qpos = cand
        if qpos >= n:
            return None
        if values:
            if text[qpos] in "xXbB" and opens_string(qpos + 1):
                qpos += 1
            elif text[qpos] == "0":
                number = number_match(text, qpos)
                return (number.end(), "'", 0) if number is not None else None
        if backslash_escapes and text[qpos] == "\\" and qpos + 1 < n and text[qpos + 1] in ("'", '"'):
            esc_q = "\\" + text[qpos + 1]
            end = _clause_scan_end(text, qpos + 2, esc_q, "escaped", arg_memo)
            if end < n:
                end = end + 2 if text.startswith(esc_q, end) else end + 1
            return end, esc_q, 0
        if text[qpos] not in ("'", '"'):
            return None
        q = text[qpos]
        qq = q * 2
        q_bit = 1 if q == "'" else 2
        if text.startswith(qq, qpos):
            if (text.startswith(qq * 2, qpos)
                    and (qpos + 4 >= n or text[qpos + 4].isspace() or text[qpos + 4] in ",);")):
                return qpos + 4, qq, q_bit
            if text[qpos + 2:qpos + 3] != q:
                after_qq = ws_match(text, qpos + 2).end()
                is_doubled = bool(doubled_call & q_bit) or (after_qq < n and text[after_qq] not in ",)")
                if not is_doubled and qpos + 3 < n and text[qpos + 2] in ",)":
                    if text[qpos + 2] == ")" and not text[qpos + 3].isspace() and text[qpos + 3] not in ",);'\"":
                        is_doubled = True
                    elif (text[qpos + 2] == "," and not text[qpos + 3].isspace()
                            and text[qpos + 3] not in ("'", '"')):
                        next_q = text.find(q, qpos + 3)
                        if next_q >= 0 and text.startswith(qq, next_q):
                            is_doubled = True
                if is_doubled:
                    return scan_doubled(qpos + 2, qq), qq, q_bit
        return string_end(qpos), q, 0

    def walk_calls(wide, found):
        """One walk per call. *wide* (3.7.1, R5-5) also walks the SSL material
        call, reads hex and bit values (0x41, 0b01, X'41', B'01') and skips
        balanced parenthesized groups in a bare argument, (3306), CONCAT(...)
        or LOWER(...), where the 3.7.0 walk stops."""
        walked = set()
        for call in calls:
            if not wide and _SECRET_CALL_ALL_ARGUMENTS in call.group().lower():
                continue
            pos = call.end()
            # The SSL material call has one argument, the client key: hide it.
            skipped_first = _SECRET_CALL_ALL_ARGUMENTS in call.group().lower()
            doubled_call = 0
            while pos < n:
                pos = ws_match(text, pos).end()
                if pos >= n or text[pos] == ')':
                    break
                if skipped_first:
                    state = (pos, doubled_call)
                    if state in walked:
                        break
                    walked.add(state)
                matched = match_call_string(pos, doubled_call, wide)
                if matched is not None:
                    end, quote, used_doubled = matched
                    if used_doubled:
                        doubled_call |= used_doubled
                    if skipped_first:
                        found.append((pos, end, quote))
                    else:
                        skipped_first = True
                    pos = end
                else:
                    end = pos
                    while True:
                        while end < n and text[end] not in ',()':
                            end += 1
                        if wide and end < n and text[end] == '(':
                            end = group_end(end, False)
                            continue
                        break
                    if end == pos or (end < n and text[end] == '('):
                        break
                    skipped_first = True
                    pos = end
                pos = ws_match(text, pos).end()
                if pos < n and text[pos] == ',':
                    pos += 1

    calls = list(_SECRET_ARGUMENT_CALL.finditer(text))
    if extended:
        if not calls:
            return []
        walk_calls(False, spans)
        known = set(spans)
        more = []
        walk_calls(True, more)
        return sorted(set(span for span in more if span not in known))
    if calls:
        walk_calls(False, spans)
    for value in option_list.finditer(text):
        literal = value.group(1)
        base = value.start(1)
        limit = base + len(literal) - (1 if len(literal) > 1 and literal[-1] == literal[0] else 0)
        for password in _SECRET_CONNECT_PASSWORD.finditer(literal):
            start = base + password.end()
            comma = literal.find(',', password.end())
            end = min(base + comma if comma >= 0 else limit, limit)
            if start < end:
                spans.append((start, end, ''))
    for users in _SECRET_ARGUMENT_MYSQL_USERS.finditer(text):
        pos = ws_match(text, users.end()).end()
        if pos < n and text[pos] == '(':
            pos = ws_match(text, group_end(pos, False)).end()
        values = _SECRET_ARGUMENT_VALUES.match(text, pos)
        if values is None:
            continue
        pos = ws_match(text, values.end()).end()
        while pos < n and text[pos] == '(':
            pos = ws_match(text, group_end(pos, True)).end()
            if pos < n and text[pos] == ',':
                pos = ws_match(text, pos + 1).end()
    spans.sort()
    return spans
# Quotes and comments consume their whole span, including an unfinished
# tail, before recognizing commands. Start at the beginning of the text so
# SET PASSWORD inside a literal cannot shift the quote boundaries.
_SET_PASSWORD_PART = re.compile(
    _STRING + r"|`(?:``|[^`])*(?:`|\Z)|/\*[\s\S]*?(?:\*/|\Z)"
    r"|--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*|(?P<command>" + _KW_BOUNDARY + r"SET\s+PASSWORD\b)|[=;]", re.I)
_SET_PASSWORD_LITERAL = re.compile(r"(\s*)(" + _STRING + ")", re.S)
_SET_PASSWORD_VALUE = re.compile(
    r"(\s*)(" + _SECRET_VALUE.replace(r"|\\['\"]", '') + ")", re.I | re.S)
_SET_PASSWORD_ACCOUNT_TOKEN = re.compile(
    r"\s+|/\*[\s\S]*?\*/|(?P<line>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)"
    r"|(?P<quoted>'(?:''|\\[\s\S]|[^'\\])*'|\"(?:\"\"|\\[\s\S]|[^\"\\])*\"|`(?:``|[^`])*`)"
    r"|(?P<at>@)|(?P<lp>\()|(?P<rp>\))"
    r"|(?P<word>[\w$.-]+)|(?P<bad>[\s\S])")
_SET_PASSWORD_ACCOUNT_TOKEN_NO_BACKSLASH = re.compile(
    r"\s+|/\*[\s\S]*?\*/|(?P<line>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)"
    r"|(?P<quoted>'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`)"
    r"|(?P<at>@)|(?P<lp>\()|(?P<rp>\))"
    r"|(?P<word>[\w$.-]+)|(?P<bad>[\s\S])")
_SET_PASSWORD_SEPARATOR = re.compile(_KW_BOUNDARY + r"SET\s+PASSWORD\b|[=;]", re.I)
_SET_PASSWORD_FROM_KEYWORD = re.compile(
    _STRING + r"|`(?:``|[^`])*(?:`|\Z)|/\*[\s\S]*?(?:\*/|\Z)"
    r"|--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*|[=;]")
_URL_SCHEME = re.compile(r"(?<![a-zA-Z0-9+.-])[a-zA-Z0-9+.-]+://")
_URL_SCHEME_LETTER = re.compile(r"[a-zA-Z]")
_URL_SQL_BOUNDARY = re.compile(r"[\s/'\"`]")
_URL_VALUE_BOUNDARY = re.compile(r"[\s/]")
_URL_SQL_END = re.compile(r"[\s'\"`]")
_URL_VALUE_END = re.compile(r"\s")
_URL_DATABASE_SCHEMES = frozenset(('mysql', 'mariadb', 'mysqlx', 'postgres', 'postgresql'))
_URL_IPV6_HOST = re.compile(
    r"\[[0-9a-fA-F.]*:[0-9a-fA-F.]*:[0-9a-fA-F:.]*(?:%[0-9a-zA-Z._~%-]+)?\](?::[0-9]*)?")
# Literal and comment tokens protect commas and SET words inside values.
# Keep name components separate so comments and backticks can surround dots
# or the assignment operator without hiding a sensitive system variable.
_SET_VARIABLE_NAME_PART = r"(?:[\w$]+|" + _STRING + r"|`[^`]*(?:``[^`]*)*(?:`|\Z))"
_SET_VARIABLE_COMPONENT = (
    r"(?P<word>[\w$]+)"
    r"|(?P<quoted>" + _STRING + r"|`[^`]*(?:``[^`]*)*(?:`|\Z))"
    # Reversed MariaDB markers need five digits before a version is present;
    # fewer digits are SQL, possibly the secret value. Keep the established
    # permissive normal-marker handling, and leave sixth digits to the lexer.
    r"|/\*(?:(?P<executable>(?:!|M!)(?:!(?:[0-9]{5})?|-?\d{0,5}))|(?P<comment>[\s\S]*?(?:\*/|\Z)))"
    r"|(?P<linecomment>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)"
    r"|@+|:=|[=.,;()]|[^\w\s'\"`@=.,;()/*]+|[^\s]")
_SET_VARIABLE_TOKEN = (
    r"(?P<word>[\w$]+)"
    # A variable's name is never a clause keyword, including @@scope.name.
    r"|(?P<variable>@@?" + _SET_VARIABLE_NAME_PART +
    r"(?:[ \t]*\.[ \t]*" + _SET_VARIABLE_NAME_PART + r")*)"
    r"|(?P<quoted>" + _STRING + r"|`[^`]*(?:``[^`]*)*(?:`|\Z))"
    r"|/\*(?:(?P<executable>(?:!|M!)(?:!(?:[0-9]{5})?|-?\d{0,5}))|(?P<comment>[\s\S]*?(?:\*/|\Z)))"
    r"|(?P<linecomment>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)"
    r"|@+|:=|[=.,;()]|[^\w\s'\"`@=.,;()/*]+|[^\s]")
_SET_VARIABLE_COMPONENT_PART = re.compile(_SET_VARIABLE_COMPONENT, re.I)
_SET_VARIABLE_PART = re.compile(_SET_VARIABLE_TOKEN, re.I)
_SET_VARIABLE_EXECUTABLE_PART = re.compile(r"(?P<end>\*/)|" + _SET_VARIABLE_TOKEN, re.I)
_SET_VARIABLE_COMPONENT_NO_BACKSLASH = re.compile(
    _SET_VARIABLE_COMPONENT.replace(_STRING, _STRING_NO_BACKSLASH), re.I)
_SET_VARIABLE_PART_NO_BACKSLASH = re.compile(
    _SET_VARIABLE_TOKEN.replace(_STRING, _STRING_NO_BACKSLASH), re.I)
_SET_VARIABLE_EXECUTABLE_NO_BACKSLASH = re.compile(
    r"(?P<end>\*/)|" + _SET_VARIABLE_TOKEN.replace(_STRING, _STRING_NO_BACKSLASH), re.I)
# Fast-skip pattern when outside SET / INSERT / executable comments (no custom
# boundaries): consumes strings, backticks and comments intact and stops only
# at tokens that can change parser state (SET, INSERT, executable opener, '(', ')', ';').
_SET_SCAN_OUTSIDE_PATTERN = (
    _STRING + r"|`[^`]*(?:``[^`]*)*(?:`|\Z)"
    r"|/\*(?:(?P<executable>(?:!|M!)(?:!(?:[0-9]{5})?|-?\d{0,5}))|[\s\S]*?(?:\*/|\Z))"
    r"|--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*"
    r"|(?P<word>" + _KW_IDENT_BOUNDARY + r"(?:SET|INSERT)(?![\w$]))"
    r"|(?P<sym>[();])"
    r"|:=|(?P<punct>[^\w\s'\"`@=.,;()/*$][^\w\s'\"`@=.,;()/*]*)")
_SET_SCAN_OUTSIDE = re.compile(_SET_SCAN_OUTSIDE_PATTERN, re.I)
_SET_SCAN_OUTSIDE_NO_BACKSLASH = re.compile(
    _SET_SCAN_OUTSIDE_PATTERN.replace(_STRING, _STRING_NO_BACKSLASH), re.I)
# Matches a single simple non-quoted, non-commented, non-multi-assignment SET
# statement in lowercased ASCII text so plain editor scripts can skip the full
# SET lexer in C-speed str.find passes. Any quote, comment, comma, paren,
# backslash, or second '=' falls back to the full lexer.
_SIMPLE_SET_ASSIGN = re.compile(
    r"set[ \t\r\n]+(?:(?:global|session|persist_only|persist|local)[ \t\r\n]+)?"
    r"(?:@@(?:(?:global|session|persist_only|persist|local)\.)?)?"
    r"([a-z0-9_$]+)[ \t\r\n]*:?=[^=;'\"`/*#\-,()\\]*(?:;|\Z)")
_SET_VARIABLE_VERSION_TAIL = re.compile(r"(?P<word>\d+)")
_SET_VARIABLE_SCOPES = frozenset(('GLOBAL', 'SESSION', 'PERSIST', 'PERSIST_ONLY', 'LOCAL'))
_SET_VALUE_ENDS = frozenset(('WHERE', 'ORDER', 'LIMIT', 'ON', 'RETURNING', 'FOR', 'AS'))
# Recognize a complete row alias before revealing it. Unrecognized or
# unfinished suffixes stay inside the hidden value, including arithmetic
# containing an AS identifier. Ordinary comments here also fail closed.
_SET_ALIAS_IDENTIFIER = r"(?:`(?:``|[^`])+`|[A-Za-z_$][\w$]*)"
_SET_ROW_ALIAS = re.compile(
    r"AS\s+" + _SET_ALIAS_IDENTIFIER +
    r"(?:\s*\(\s*" + _SET_ALIAS_IDENTIFIER +
    r"(?:\s*,\s*" + _SET_ALIAS_IDENTIFIER + r")*\s*\))?\s*" +
    r"(?=ON\s+DUPLICATE\s+KEY\s+UPDATE\b|;|\Z)", re.I)
# Only reveal an alias after a value with an unambiguous outer shape. Infix
# expressions and unfinished operator phrases stay hidden through the alias.
# The token walk separately checks balanced parentheses and quote boundaries.
_SET_ALIAS_VALUE = re.compile(
    r"(?:" + _STRING + r"|@[\w$]+|[0-9]+|(?:[A-Za-z_$][\w$]*\s*)?\([\s\S]*\))")
# ER_WRONG_VALUE_FOR_VAR prints the rejected value verbatim, so apostrophes
# and line breaks inside it are not SQL quote or message boundaries.
_WRONG_VALUE_FOR_VAR = re.compile(
    r"\bVariable '([^'\r\n]{1,64})' can't be set to the value of '", re.I)
# Match the same client code spelling as error_code / connection_error_text,
# including wrappers and the client's optional SQLSTATE / at-line suffix.
_CLIENT_ERROR_CODE = re.compile(r"\bERROR\s+(\d{3,5})\b", re.I)
_ERROR_QUOTED_NAME = re.compile(r"(?<![A-Za-z0-9_])(['\"`])([^'\"`\r\n]{1,64})\1")
# System variable names (including component.name) are ASCII identifiers in both engines.
_ERROR_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?")
# ASCII prose apostrophes (can't, Italian puo') are not value openers, while
# non-ASCII labels (MariaDB Chinese 变量'...'无法设置为'...') can touch the quote.
_ERROR_VALUE_OPEN = re.compile(r"(?<![A-Za-z0-9_])['\"`]")
# Fail closed across a custom DELIMITER boundary when the remaining text
# contains a credential keyword, inventory variable name, URL scheme, or client
# error echo (such as ERROR 1064 near '...'), matching 3.5.1. Escaped
# whitespace in JSON/Python-repr echoes (\nIDENTIFIED) also precedes keywords.
_DELIMITER_TAIL_CREDENTIAL = re.compile(
    r"(?:\b|(?<=\\[nrtfv]))(?:IDENTIFIED|USING|REPLACE)\b|PASSWORD|://|(?:\b|(?<=\\[nrtfv]))ERROR\s+\d{3,5}\b|" +
    "|".join(r"(?:\b|(?<=\\[nrtfv]))" + re.escape(name.split(".")[-1]) + r"\b"
             for name in sorted(_SECRET_VARIABLES)),
    re.I)


#: MySQL SHOW CREATE USER prints a hash with non-printable bytes as a hex
#: literal when print_identified_with_as_hex is ON: ``AS 0x2441...``.
_HEX_SECRET = re.compile(r"(" + _KW_BOUNDARY + r"(?:AS|BY|USING)\s+(?:PASSWORD\s+)?)0x[0-9A-F]+\b", re.I)
_HEX_SECRET_ESC = re.compile(
    r"(" + _KW_BOUNDARY + r"(?:AS|BY|USING)" + _GAP_ESC + r"(?:PASSWORD" + _GAP_ESC + r")?)0x[0-9A-F]+\b", re.I)
def _URL_SECRET(text, quoted=True):
    """Yield password spans in URL authorities, with no credential length limit.

    A slash normally ends an authority. Before any ``@``, the value after a
    user-info colon can instead be a malformed password containing slashes;
    scan it through the last ``@`` before whitespace or a quote. Only database
    schemes treat a numeric prefix as a possible password; other schemes keep
    numeric host ports intact. Bracketed IPv6 hosts and username-only paths
    stay untouched. Only the long slash scan skips schemes it already covered,
    keeping adjacent URLs visible and nested or unfinished URLs linear.
    SQL keeps quotes as boundaries; server values can contain quotes in a
    password and use ``quoted=False``. Pool prefixes and empty users work too.
    """
    boundary = _URL_SQL_BOUNDARY if quoted else _URL_VALUE_BOUNDARY
    value_end = _URL_SQL_END if quoted else _URL_VALUE_END
    scanned = 0
    for scheme in _URL_SCHEME.finditer(text):
        if scheme.start() < scanned:
            continue
        if not _URL_SCHEME_LETTER.search(text, scheme.start(), scheme.end() - 3):
            continue
        mark = boundary.search(text, scheme.end())
        end = mark.start() if mark is not None else len(text)
        last_at = text.rfind("@", scheme.end(), end)
        colon = text.find(":", scheme.end(), last_at if last_at >= 0 else end)
        # Only a bracketed IPv6 host directly after "://" treats its colon as
        # a host colon (after "user-info@", last_at >= 0 already skips it).
        # Brackets in a user name must not disable redaction.
        if colon >= 0 and last_at < 0 and text.startswith("[", scheme.end()):
            host = _URL_IPV6_HOST.match(text, scheme.end(), end)
            if host is not None and (host.end() == end or text[host.end()] in (",", "?", "#")):
                colon = -1
        if (last_at < 0 and colon >= 0 and end < len(text) and text[end] == "/"
                # A ':' prefix is already outside the matched scheme; for '+'
                # dialect/driver or pool combinations, match any component.
                and (any(part in _URL_DATABASE_SCHEMES
                         for part in text[scheme.start():scheme.end() - 3].lower().split('+'))
                     or not text[colon + 1:end].isdigit())):
            mark = value_end.search(text, end)
            end = mark.start() if mark is not None else len(text)
            last_at = text.rfind("@", colon + 1, end)
            # A normal authority scan can end at the next scheme's slash.
            # Skip schemes only after a long scan has covered their values.
            scanned = end
        if colon >= 0 and last_at >= 0:
            yield colon + 1, last_at


def _secret_variable_boundary_plan(text):
    """Return ``(safe_boundaries, prefix_boundaries)`` proved under both readings.

    Only the shared client splitter can establish custom statement endings.
    Ignore ambiguous/unclosed units so uncertain framing still hides more.
    Both backslash readings must agree before revealing anything after it.
    Above 2 Mi characters or 4,096 delimiter tokens (semicolons plus every
    declared custom delimiter), or when no DELIMITER command line declares a
    usable non-semicolon delimiter, skip these two complete lexer/splitter
    passes: redaction also runs synchronously during editor and investigation
    saves. Count potential endings before lexing, even inside quotes/comments,
    to bound comment-heavy inputs whose client command lookahead can revisit
    the remaining text at every ending. When a later unit has an issue or an
    unclosed quote, *safe_boundaries* keeps only endings after the last bad
    unit while *prefix_boundaries* keeps clean endings before the first bad
    unit so glued delimiters (``1$$SET ...``) still separate statements while
    failing closed on any secret value that reaches them. The splitter itself
    stays unbounded for Query editor callers.
    """
    if len(text) > 2 * 1024 * 1024 or 'delimiter' not in text.lower():
        return [], []
    total = text.count(';')
    if total > 4096:
        return [], []
    declared = set()
    commands = 0
    for match in _DELIMITER_LINE.finditer(text):
        commands += 1
        if commands > 4096:
            return [], []
        value, _ = _delimiter_argument(text, match.end())
        if value and '\\' not in value and value != ';' and value not in declared:
            declared.add(value)
            if len(declared) > 64:
                return [], []
            total += text.count(value)
            if total > 4096:
                return [], []
    if not declared:
        return [], []
    safe_readings, prefix_readings = [], []
    any_bad = False
    for escapes in (True, False):
        statements = list(split_statements(text, backslash_escapes=escapes))
        safe = set()
        bad = False
        # Use a custom boundary to reveal trailing text only when both it and
        # every later unit are issue-free and closed under both readings.
        for statement in reversed(statements):
            if statement['issues'] or statement['unclosed']:
                bad = True
                break
            delimiter, end = statement['delimiter'], statement['next_start']
            start = end - len(delimiter)
            if (delimiter != ';' and statement['end'] <= start
                    and text.startswith(delimiter, start)):
                safe.add((start, end))
        prefix = set()
        if bad:
            any_bad = True
            for statement in statements:
                if statement['issues'] or statement['unclosed']:
                    break
                delimiter, end = statement['delimiter'], statement['next_start']
                start = end - len(delimiter)
                if (delimiter != ';' and statement['end'] <= start
                        and text.startswith(delimiter, start)):
                    prefix.add((start, end))
        else:
            prefix = safe
        safe_readings.append(safe)
        prefix_readings.append(prefix)
    safe_common = sorted(safe_readings[0] & safe_readings[1])
    if not any_bad:
        return safe_common, []
    prefix_common = sorted((prefix_readings[0] & prefix_readings[1]) - set(safe_common))
    return safe_common, prefix_common


def _secret_variable_boundaries(text):
    """Return custom endings proved safe under both backslash readings."""
    return _secret_variable_boundary_plan(text)[0]


def _may_have_set_secret_variables(folded):
    """Whether lowercased ASCII *folded* may contain a SET secret assignment.

    Only returns False when no executable comment is present and every
    standalone ``set`` word is a single plain assignment to a non-secret
    variable containing no quotes, comments, commas, parentheses, backslashes,
    or second ``=`` before ``;`` or EOF.
    """
    if 'set' not in folded:
        return False
    if ('/*!' in folded or '/*m!' in folded
            or ('delimiter' in folded and len(folded) <= 2 * 1024 * 1024)):
        return True
    pos = 0
    text_len = len(folded)
    simple_match = _SIMPLE_SET_ASSIGN.match
    secret_vars = _SECRET_VARIABLES
    while True:
        idx = folded.find('set', pos)
        if idx < 0:
            return False
        if idx > 0 and (folded[idx - 1].isalnum() or folded[idx - 1] == '_'):
            pos = idx + 3
            continue
        if idx + 3 < text_len and (folded[idx + 3].isalnum() or folded[idx + 3] in '_$'):
            pos = idx + 3
            continue
        match = simple_match(folded, idx)
        if match is None or match.group(1) in secret_vars:
            return True
        pos = match.end()


def _may_have_secret_variable_literals(folded):
    """Whether lowercased ASCII *folded* contains any inventory literal name."""
    return any(sub in folded for sub in _SECRET_VARIABLE_LITERAL_SUBSTRINGS)


def _secret_variable_spans(text, backslash_escapes=True, allow_custom_boundaries=True,
                           custom_boundaries=None, pass1_redacted=None,
                           fail_closed_boundaries=False, include_stage=False):
    """Find SET values from the shared inventory in one quote-mode reading.

    Top-level clauses end a value; commas and later SET statements start new
    assignments. Parentheses, strings and ordinary comments protect separators.
    Executable-comment markers are transparent to SQL state. Track the last
    value token to leave a trailing closing marker and whitespace intact.
    """
    if custom_boundaries is not None:
        boundaries = custom_boundaries
    else:
        boundaries = _secret_variable_boundaries(text) if allow_custom_boundaries else ()
    num_boundaries = len(boundaries)
    no_boundaries = num_boundaries == 0
    text_len = len(text)
    if backslash_escapes:
        normal_pat = _SET_VARIABLE_PART
        exec_pat = _SET_VARIABLE_EXECUTABLE_PART
        component_pattern = _SET_VARIABLE_COMPONENT_PART
        outside_pat = _SET_SCAN_OUTSIDE
    else:
        normal_pat = _SET_VARIABLE_PART_NO_BACKSLASH
        exec_pat = _SET_VARIABLE_EXECUTABLE_NO_BACKSLASH
        component_pattern = _SET_VARIABLE_COMPONENT_NO_BACKSLASH
        outside_pat = _SET_SCAN_OUTSIDE_NO_BACKSLASH
    secret_vars = _SECRET_VARIABLES
    scopes = _SET_VARIABLE_SCOPES
    value_ends = _SET_VALUE_ENDS
    version_tail_match = _SET_VARIABLE_VERSION_TAIL.match
    row_alias_match = _SET_ROW_ALIAS.match
    alias_value_fullmatch = _SET_ALIAS_VALUE.fullmatch
    delim_tail_search = _DELIMITER_TAIL_CREDENTIAL.search
    insert_reset_words = ('SELECT', 'UPDATE', 'DELETE', 'REPLACE', 'ALTER',
                          'CREATE', 'DROP', 'VALUES', 'VALUE')

    value_start, value_end = None, None
    in_set, depth, name_parts, awaiting_value = False, 0, None, False
    insert, value_can_end = False, False
    stuck_351, value_no_drop = False, False
    version_tail_at = None
    tail_clean_from = text_len
    boundary = 0
    cursor, executable = 0, False

    while cursor < text_len:
        if (no_boundaries and not executable and not in_set and not insert
                and value_start is None and not awaiting_value
                and not (cursor > 0 and text[cursor - 1] == '$')):
            for tok in outside_pat.finditer(text, cursor):
                grp = tok.lastgroup
                if grp is None:
                    continue
                if grp == 'sym':
                    ch = text[tok.start()]
                    if ch == '(':
                        depth += 1
                    elif ch == ')':
                        if depth:
                            depth -= 1
                    else:
                        depth = 0
                elif grp == 'punct':
                    if text[tok.end() - 1] == '$':
                        cursor = tok.end()
                        break
                elif grp == 'word':
                    word = tok.group().upper()
                    if word == 'SET':
                        in_set, depth, name_parts = True, 0, []
                        cursor = tok.end()
                        break
                    if word == 'INSERT' and depth == 0:
                        insert = True
                        cursor = tok.end()
                        break
                else:
                    # executable opener
                    executable = True
                    cursor = tok.end()
                    tail = version_tail_match(text, cursor)
                    if tail is not None:
                        cursor = tail.end()
                    break
            else:
                cursor = text_len
            continue

        limit = boundaries[boundary][0] if boundary < num_boundaries else text_len
        pat = exec_pat if executable else normal_pat
        switched = False
        for raw_token in pat.finditer(text, cursor, limit):
            raw_grp = raw_token.lastgroup
            if raw_grp == 'comment' or raw_grp == 'linecomment':
                continue
            tok_end = raw_token.end()
            if raw_grp == 'executable':
                executable = True
                cursor = tok_end
                version_tail_at = tok_end if text[tok_end - 1].isdigit() else None
                tail = version_tail_match(text, cursor, limit)
                if tail is not None:
                    cursor = tail.end()
                    # Only skip version_tail when collecting name_parts; otherwise
                    # process it as a normal digit word token (for secret values).
                    if not (version_tail_at == tail.start() and name_parts is not None):
                        version_tail_at = None
                        if awaiting_value:
                            value_start = tail.start()
                            awaiting_value = False
                        if value_start is not None:
                            value_end = cursor
                            value_can_end = True
                        if in_set and depth == 0 and name_parts is not None:
                            name_parts.append(tail.group())
                    else:
                        version_tail_at = None
                switched = True
                break
            if raw_grp == 'end':
                executable = False
                cursor = tok_end
                switched = True
                break
            if raw_grp == 'variable' and value_start is None and not awaiting_value:
                sub_iter = component_pattern.finditer(text, raw_token.start(), tok_end)
            else:
                sub_iter = (raw_token,)
            for token in sub_iter:
                grp = token.lastgroup
                if grp == 'comment' or grp == 'linecomment':
                    continue
                t_end = token.end()
                if version_tail_at is not None:
                    is_vtail = (token.start() == version_tail_at and grp == 'word'
                                and token.group().isdigit())
                    version_tail_at = None
                    if is_vtail and name_parts is not None:
                        continue
                if grp == 'word':
                    value = token.group()
                    word = value.upper()
                    restart = (word == 'SET' and in_set and depth == 0 and not awaiting_value
                               and (not name_parts or name_parts[-1].upper() != 'CHARACTER'))
                    if restart:
                        if name_parts is not None:
                            stuck_351 = True
                        in_set = False
                        insert = False
                    if depth == 0 and not in_set:
                        if word == 'INSERT':
                            insert = True
                        elif insert and word in insert_reset_words:
                            insert = False
                    if (value_start is not None and value_end is not None and depth == 0):
                        clause_end = False
                        if not restart and word in value_ends:
                            if not (t_end < text_len and (text[t_end].isalnum() or text[t_end] in ('_', '$'))):
                                if word != 'AS':
                                    clause_end = True
                                elif insert and row_alias_match(text, token.start()):
                                    clause_end = bool(
                                        (value_can_end and alias_value_fullmatch(text, value_start, value_end))
                                        or (pass1_redacted is not None
                                            and (value_start, value_end) in pass1_redacted))
                        if restart or clause_end:
                            body_ch = text[value_start:value_start + 1]
                            quote = body_ch if body_ch in ("'", '"') else ''
                            yield (value_start, value_end, quote, value_no_drop) if include_stage else (value_start, value_end, quote)
                            value_start, value_end = None, None
                            in_set, name_parts = False, None
                            insert = False
                    if awaiting_value:
                        value_start = token.start()
                        awaiting_value = False
                    if value_start is not None:
                        value_end = t_end
                        value_can_end = True
                    if word == 'SET' and not in_set:
                        in_set, depth, name_parts = True, 0, []
                    elif in_set and depth == 0 and name_parts is not None:
                        name_parts.append(value)
                elif grp == 'variable':
                    if awaiting_value:
                        value_start = token.start()
                        awaiting_value = False
                    if value_start is not None:
                        value_end = t_end
                        value_can_end = True
                elif grp == 'quoted':
                    if awaiting_value:
                        value_start = token.start()
                        awaiting_value = False
                    if value_start is not None:
                        value_end = t_end
                        value_can_end = True
                    if name_parts is not None:
                        value = token.group()
                        quote = value[0]
                        name_parts.append(value[1:-1].replace(quote * 2, quote)
                                          if quote in ('`', '"') else value)
                else:
                    value = token.group()
                    if awaiting_value:
                        value_start = token.start() if value not in (',', ';') else None
                        awaiting_value = False
                    if value_start is not None and (value not in (',', ';') or (value == ',' and depth > 0)):
                        value_end = t_end
                        value_can_end = value == ')'
                    if value == '(':
                        depth += 1
                    elif value == ')':
                        if depth:
                            depth -= 1
                    elif value == ';' or (value == ',' and depth == 0):
                        if value_start is not None:
                            body_ch = text[value_start:value_start + 1]
                            quote = body_ch if body_ch in ("'", '"') else ''
                            yield (value_start, value_end, quote, value_no_drop) if include_stage else (value_start, value_end, quote)
                            value_start, value_end = None, None
                        if value == ';':
                            stuck_351 = False
                            in_set, depth = False, 0
                            insert = False
                        name_parts = [] if in_set else None
                    elif in_set and depth == 0 and name_parts is not None:
                        if value in ('=', ':='):
                            if name_parts and name_parts[0].upper() in scopes:
                                name_parts = name_parts[1:]
                            if name_parts[:1] == ['@@']:
                                name_parts = name_parts[1:]
                                if (len(name_parts) >= 2 and name_parts[0].upper() in scopes
                                        and name_parts[1] == '.'):
                                    name_parts = name_parts[2:]
                            if ''.join(name_parts).lower() in secret_vars:
                                awaiting_value = True
                                value_no_drop = fail_closed_boundaries or stuck_351
                            stuck_351 = False
                            name_parts = None
                        else:
                            name_parts.append(value)
                    elif depth == 0 and value in ('=', ':='):
                        stuck_351 = False
            if (no_boundaries and not executable and not in_set and not insert
                    and value_start is None and not awaiting_value):
                cursor = tok_end
                switched = True
                break

        if not switched:
            if boundary < num_boundaries:
                b_start, b_end = boundaries[boundary]
                cursor = b_end
                boundary += 1
                executable = False
                version_tail_at = None
                if value_start is not None or awaiting_value:
                    keep_hiding = fail_closed_boundaries or depth > 0 or (b_end < text_len and (
                        text[b_end] not in _CLIENT_SPACE or
                        (value_start is not None and value_end is not None and
                         text[value_start:value_start + 2] in ("''", '""') and
                         value_end - value_start > 2)))
                    if not keep_hiding and b_end < tail_clean_from:
                        if delim_tail_search(text, b_end) is not None:
                            keep_hiding = True
                        else:
                            tail_clean_from = b_end
                    if keep_hiding:
                        start = b_start if value_start is None else value_start
                        quote = text[start] if value_start is not None and text[start:start + 1] in ("'", '"') else ''
                        yield (start, text_len, quote, value_no_drop) if include_stage else (start, text_len, quote)
                        return
                if awaiting_value:
                    value_start = None
                    awaiting_value = False
                if value_start is not None:
                    body_ch = text[value_start:value_start + 1]
                    quote = body_ch if body_ch in ("'", '"') else ''
                    yield (value_start, value_end, quote, value_no_drop) if include_stage else (value_start, value_end, quote)
                    value_start, value_end = None, None
                if in_set and name_parts is not None:
                    stuck_351 = True
                in_set, depth = False, 0
                insert = False
                name_parts = None
            else:
                break

    if value_start is not None:
        body_ch = text[value_start:value_start + 1]
        quote = body_ch if body_ch in ("'", '"') else ''
        yield (value_start, value_end, quote, value_no_drop) if include_stage else (value_start, value_end, quote)


_QUOTE_CLOSE = {
    "'": re.compile(r"[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?:'|\\?\Z)"),
    '"': re.compile(r'[^"\\]*(?:(?:""|\\[\s\S])[^"\\]*)*(?:"|\\?\Z)'),
}
_QUOTE_CLOSE_NO_BACKSLASH = {
    "'": re.compile(r"[^']*(?:''[^']*)*(?:'|\Z)"),
    '"': re.compile(r'[^"]*(?:""[^"]*)*(?:"|\Z)'),
}
_TRACKER_SKIP = (
    r"|`[^`]*(?:``[^`]*)*(?P<bt_end>`|\Z)"
    r"|/\*(?!!|[mM]!)[\s\S]*?(?P<blk_end>\*/|\Z)"
    r"|(?P<line>--(?=\s|\Z)[^\r\n]*|\#[^\r\n]*)")
_TRACKER_CONTEXT = re.compile(_SECRET_LITERAL_CONTEXT_STRING + _TRACKER_SKIP)
_TRACKER_CONTEXT_NO_BACKSLASH = re.compile(
    _SECRET_LITERAL_CONTEXT_STRING_NO_BACKSLASH + _TRACKER_SKIP)
_TRACKER_CONT = {
    'single_end': (re.compile(r"[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?P<single_end>'|\\?\Z)"),
                   re.compile(r"[^']*(?:''[^']*)*(?P<single_end>'|\Z)")),
    'double_end': (re.compile(r'[^"\\]*(?:(?:""|\\[\s\S])[^"\\]*)*(?P<double_end>"|\\?\Z)'),
                   re.compile(r'[^"]*(?:""[^"]*)*(?P<double_end>"|\Z)')),
    'bt_end': (re.compile(r"[^`]*(?:``[^`]*)*(?P<bt_end>`|\Z)"),
               re.compile(r"[^`]*(?:``[^`]*)*(?P<bt_end>`|\Z)")),
    'blk_end': (re.compile(r"[\s\S]*?(?P<blk_end>\*/|\Z)"),
                re.compile(r"[\s\S]*?(?P<blk_end>\*/|\Z)")),
    'line': (re.compile(r"(?P<line>[^\r\n]*)"),
             re.compile(r"(?P<line>[^\r\n]*)")),
}
_PLAIN_UNQUOTED_WORD = re.compile(r"[A-Za-z0-9_$]+")
_REDACTED_BY_QUOTE = {"'": "'" + REDACTED + "'", '"': '"' + REDACTED + '"', '': REDACTED}
# 3.5.1 sequential redaction stage order:
# 0: _redact_set_password_all, 1: _redact_secret_variables,
# 2..8: _SECRET_PATTERNS[0..6] (_REPLACE_FOLLOW matches run at stage 8).
# _NO_DROP_FLAG marks 3.5.2-only stage-1 spans (prefix_boundaries or after
# assignment-free SET resets) so overlaps on their closing quote fail closed
# while still keeping stage 1 when they overlap a later-stage span.
_REPLACE_STAGE = 8
_NO_DROP_FLAG = 1 << 8
_SECRET_VALUE_INTRODUCER = re.compile(r"(?:_[\w]+(?:\s+[XBN])?\s*|[XBN]\s*)", re.I)
_AFTER_LITERAL_WS = re.compile(r"[ \t\r\n]*")
# Valid SQL continuation immediately after the closing quote of a balanced
# literal (used to distinguish a real literal terminator from a cut literal
# that stole the opening quote of a following secret).
_VALID_AFTER_LITERAL = re.compile(
    r"[ \t\r\n]*(?:;|,|\)|\b(?:"
    r"WHERE|ORDER|LIMIT|ON|AS|FOR|AND|OR|REQUIRE|WITH|REPLACE|RETAIN|"
    r"PASSWORD|ACCOUNT|COMMENT|ATTRIBUTE|FAILED_LOGIN_ATTEMPTS|"
    r"PASSWORD_LOCK_TIME|DISCARD\s+OLD\s+PASSWORD|"
    r"ADD\s+[23]\s+FACTOR|MODIFY\s+[23]\s+FACTOR|"
    r"DEFAULT_AUTH|PLUGIN_DIR|DATA\s+DIRECTORY|INDEX\s+DIRECTORY|"
    r"ENGINE|SECONDARY_ENGINE|MAX_ROWS|MIN_ROWS|AVG_ROW_LENGTH|"
    r"COMPRESSION|ENCRYPTION|AUTO_INCREMENT|PACK_KEYS|"
    r"STATS_AUTO_RECALC|STATS_PERSISTENT|STATS_SAMPLE_PAGES|"
    r"CHECKSUM|TABLE_CHECKSUM|PAGE_CHECKSUM|DELAY_KEY_WRITE|ROW_FORMAT|"
    r"UNION|CHARACTER\s+SET|CHARSET|INSERT_METHOD|TABLESPACE|STORAGE|"
    r"CONNECTION|KEY_BLOCK_SIZE|START\s+TRANSACTION|"
    r"ENGINE_ATTRIBUTE|SECONDARY_ENGINE_ATTRIBUTE|AUTOEXTEND_SIZE|"
    r"FILE_FORMAT|FILES|ALLOW_MISSING_FILES|VERIFY_KEY_CONSTRAINTS|"
    r"STRICT_LOAD|AUTO_REFRESH|AUTO_REFRESH_SOURCE|"
    r"TRANSACTIONAL|SEQUENCE|PARTITION\s+BY|"
    r"DEFAULT|RETURNING|USING|COLLATE|END"
    r")\b|/\*|\*/|--(?=\s|\Z)|#|\Z)",
    re.I)


def _classify_tracker_token(text, text_len, s_start, s_end, grp, end_tok, limit):
    if grp in ('single_end', 'double_end'):
        quote = text[s_start]
        if end_tok == quote:
            if s_end == limit and limit < text_len and text[limit] == quote:
                return '', grp, limit - 1
            return quote, None, s_end
        if s_end == limit and limit < text_len:
            return '', grp, (limit - 1 if end_tok == '\\' else limit)
        return '', None, s_end
    if grp == 'bt_end':
        if end_tok == '`':
            if s_end == limit and limit < text_len and text[limit] == '`':
                return '', grp, limit - 1
            return '', None, s_end
        if s_end == limit and limit < text_len:
            return '', grp, limit
        return '', None, s_end
    if grp == 'blk_end':
        if end_tok == '*/':
            return '', None, s_end
        if s_end == limit and limit < text_len:
            return '', grp, (limit - 1 if limit - s_start > 2 and text[limit - 1] == '*' else limit)
        return '', None, s_end
    if s_end == limit and limit < text_len and text[limit] not in '\r\n':
        return '', grp, limit
    return '', None, s_end


def _advance_tracker(tracker, text, text_len, start, limit):
    """Advance a bounded per-group context tracker through *start* within *limit*."""
    pat, is_bs, s_start, s_end, s_quote, trunc_grp, trunc_pos = tracker
    if trunc_grp is not None and s_end <= start:
        cont_pat = _TRACKER_CONT[trunc_grp][0 if is_bs else 1]
        token = cont_pat.match(text, trunc_pos, limit)
        s_end = token.end()
        s_quote, trunc_grp, trunc_pos = _classify_tracker_token(
            text, text_len, s_start, s_end, trunc_grp, token.group(trunc_grp), limit)
    while s_end <= start:
        token = pat.search(text, s_end, limit)
        if token is None:
            s_start = s_end = limit
            s_quote = ''
            trunc_grp = None
            break
        s_start, s_end = token.start(), token.end()
        grp = token.lastgroup
        if s_end == limit and limit < text_len:
            if (grp == 'blk_end' and s_end - s_start <= 3 and
                    (text.startswith('/*!', s_start) or
                     text.startswith('/*m!', s_start) or
                     text.startswith('/*M!', s_start))):
                s_end = s_start + 2
                s_quote = ''
                trunc_grp = None
                continue
            if (grp == 'line' and text.startswith('--', s_start) and
                    s_end - s_start == 2 and not text[limit].isspace()):
                s_end = s_start + 2
                s_quote = ''
                trunc_grp = None
                continue
        s_quote, trunc_grp, trunc_pos = _classify_tracker_token(
            text, text_len, s_start, s_end, grp, token.group(grp), limit)
    tracker[2] = s_start
    tracker[3] = s_end
    tracker[4] = s_quote
    tracker[5] = trunc_grp
    tracker[6] = trunc_pos
    return s_start, s_end, s_quote


def _balanced_strings(text, backslash_escapes):
    """Return closed top-level string index if all strings in *text* are closed."""
    pat = _TRACKER_CONTEXT if backslash_escapes else _TRACKER_CONTEXT_NO_BACKSLASH
    closed = set()
    outer_starts = []
    outer_spans = []
    for token in pat.finditer(text):
        grp = token.lastgroup
        if grp in ('single_end', 'double_end'):
            start, end = token.start(), token.end()
            quote = text[start]
            if token.group(grp) != quote:
                return None
            closed.add((start, end))
            outer_starts.append(start)
            outer_spans.append((start, end, quote))
    return closed, outer_starts, outer_spans


def _is_balanced_span(balance, start, end, quote):
    """Return 1 for a closed top-level string, 2 if nested inside one (and at its
    closing boundary when end == o_end - 1), else 0."""
    if balance is None:
        return 0
    closed, outer_starts, outer_spans = balance
    if (start, end) in closed:
        return 1
    at = bisect.bisect_right(outer_starts, start) - 1
    if at >= 0:
        o_start, o_end, o_quote = outer_spans[at]
        if o_start < start and end < o_end and o_quote != quote:
            return 2 if end == o_end - 1 else 1
    return 0


def _extend_swallowed_quote(text, pos, quote, has_backslash):
    """Extend *pos* to the closing *quote* under both backslash readings."""
    end = _QUOTE_CLOSE[quote].match(text, pos).end()
    if has_backslash:
        end = max(end, _QUOTE_CLOSE_NO_BACKSLASH[quote].match(text, pos).end())
    return end


_STRUCTURAL_IN_LITERAL = re.compile(r"""['"`\\=;,()\#\r\n]|--|/\*|\*/""")


def _remap_custom_boundaries(text, applied_spans, boundaries):
    """Shift Pass-1 proven custom boundaries into redacted *text*, or drop all
    if a replacement touched a boundary or broke quote/comment closure across one."""
    if not boundaries:
        return ()
    remapped = []
    span_idx = 0
    num_spans = len(applied_spans)
    delta = 0
    for b_start, b_end in boundaries:
        while span_idx < num_spans and applied_spans[span_idx][1] <= b_start:
            s_start, s_end, rep_len = applied_spans[span_idx]
            delta += rep_len - (s_end - s_start)
            span_idx += 1
        if span_idx < num_spans and applied_spans[span_idx][0] < b_end:
            return ()
        remapped.append((b_start + delta, b_end + delta))
    modes = ((_TRACKER_CONTEXT, _TRACKER_CONTEXT_NO_BACKSLASH)
             if '\\' in text else (_TRACKER_CONTEXT,))
    for pat in modes:
        b_idx = 0
        num_b = len(remapped)
        for token in pat.finditer(text):
            t_start, t_end = token.start(), token.end()
            while b_idx < num_b and remapped[b_idx][0] <= t_start:
                b_idx += 1
            if b_idx < num_b and remapped[b_idx][0] < t_end:
                return ()
    return remapped


def _redact_spans_pass(text, spans, boundaries=None, set_password_possible=False,
                       allow_custom_boundaries=False):
    """Replace ordered spans, failing closed on mis-paired overlapping quotes.

    Returns ``(redacted_text, any_overlap, needs_followup, remapped, unquoted_redacted)``,
    where *any_overlap* is True when a replacement merged non-identical
    overlapping spans or failed closed to EOF, *needs_followup* is True when
    any replacement could alter SQL quote, comment, separator, or length
    structure for a follow-up pass, *remapped* shifts proven Pass-1 custom
    boundaries into *redacted_text* when still closed, and *unquoted_redacted*
    records Pass-1 unquoted ``[redacted]`` offsets for INSERT row-alias checks.
    """
    has_backslash = '\\' in text
    text_len = len(text)
    # Each group: [start, end, quote, end_quote, swallowed_quotes_or_None, overlapped, fail_eof]
    groups = []
    last_end = -1
    trackers = None
    g_first_stage = 0
    g_first_end = 0
    g_first_bs = True
    g_stages = None
    g_bs_stages = None
    g_no_drop_end = -1
    any_swallowed = False
    any_fail_eof = False
    had_stage01 = False
    balance_cache = {}
    boundary_starts = None
    for start, end, quote, tag in spans:
        no_drop = bool(tag & _NO_DROP_FLAG)
        base_tag = tag & ~_NO_DROP_FLAG
        stage = base_tag >> 1
        if stage <= 1:
            had_stage01 = True
        bs_mode = bool(base_tag & 1)
        if start < last_end:
            group = groups[-1]
            old_start, old_end, old_quote, end_quote, swallowed, _, fail_eof = group
            if g_stages is None:
                g_stages = {g_first_stage: g_first_end}
                g_bs_stages = {g_first_stage: g_first_end} if g_first_bs else {}
            if start > old_start:
                if not fail_eof and quote in ("'", '"') and text[start] == quote:
                    if trackers is None:
                        modes = ((_TRACKER_CONTEXT, True), (_TRACKER_CONTEXT_NO_BACKSLASH, False)) if has_backslash else ((_TRACKER_CONTEXT, True),)
                        trackers = [[pat, is_bs, old_start, old_start, '', None, old_start]
                                    for pat, is_bs in modes]
                    closing_starts = []
                    all_closing = True
                    any_closing = False
                    for tracker in trackers:
                        s_start, s_end, s_quote = _advance_tracker(
                            tracker, text, text_len, start, old_end)
                        if s_quote == quote and s_start < start and start == s_end - 1:
                            any_closing = True
                            closing_starts.append(s_start)
                        else:
                            all_closing = False
                            closing_starts.append(None)
                    if any_closing:
                        earlier_stage = min(s for s, e in g_stages.items() if e > start)
                        earlier_bs_stage = (
                            min((s for s, e in g_bs_stages.items() if e > start), default=None)
                            if has_backslash else earlier_stage)
                        if stage < earlier_stage or (
                                earlier_bs_stage is not None and stage < earlier_bs_stage) or (
                                start < g_no_drop_end):
                            group[6] = True
                            any_fail_eof = True
                        elif all_closing and earlier_bs_stage is not None and not (
                                earlier_stage == 0 and stage == 0) and not (
                                earlier_stage == 0 and stage == 5) and (
                                closing_starts[0] == old_start
                                or (earlier_bs_stage == 1 and (
                                    start < old_end - 1
                                    or (closing_starts[0] > old_start
                                        and _SECRET_VALUE_INTRODUCER.fullmatch(
                                            text, old_start, closing_starts[0]) is not None)))):
                            if True not in balance_cache:
                                balance_cache[True] = _balanced_strings(text, True)
                            bal_kind = _is_balanced_span(
                                balance_cache[True], closing_starts[0], start + 1, quote)
                            if not bal_kind and has_backslash and balance_cache[True] is None:
                                if False not in balance_cache:
                                    balance_cache[False] = _balanced_strings(text, False)
                                bal_kind = _is_balanced_span(
                                    balance_cache[False], closing_starts[1], start + 1, quote)
                            valid_after = bal_kind and (
                                bal_kind == 2
                                or _VALID_AFTER_LITERAL.match(text, start + 1) is not None)
                            if bal_kind == 1 and not valid_after:
                                if boundary_starts is None:
                                    if boundaries is None and allow_custom_boundaries:
                                        boundaries = _secret_variable_boundary_plan(text)[0]
                                    boundary_starts = frozenset(
                                        b_start for b_start, _ in (boundaries or ()))
                                if boundary_starts:
                                    after_ws = _AFTER_LITERAL_WS.match(text, start + 1).end()
                                    valid_after = after_ws in boundary_starts
                            if valid_after:
                                # A later (or equal) 3.5.1 stage starting on the real
                                # closing quote of a balanced plain or introduced literal
                                # followed by a valid SQL continuation or proven custom
                                # delimiter was already removed before that stage ran in
                                # 3.5.1: drop it so valid SQL stays intact.
                                continue
                if start != old_start or end != old_end:
                    group[5] = True
                if not group[6] and end <= old_end:
                    # An earlier 3.5.1 stage strictly nested inside a later-stage
                    # span ran before the outer span in 3.5.1 and could remove
                    # separators or quotes. Fail closed when the quotes are not
                    # cleanly balanced.
                    earlier_stage = min(s for s, e in g_stages.items() if e > start)
                    earlier_bs_stage = (
                        min((s for s, e in g_bs_stages.items() if e > start), default=None)
                        if has_backslash else earlier_stage)
                    if stage < earlier_stage or (
                            earlier_bs_stage is not None and stage < earlier_bs_stage):
                        if True not in balance_cache:
                            balance_cache[True] = _balanced_strings(text, True)
                        old_is_lit = old_quote in ("'", '"') and text[old_start] == old_quote
                        ok = (quote in ("'", '"')
                              and _is_balanced_span(balance_cache[True], start, end, quote)
                              and (not old_is_lit
                                   or _is_balanced_span(balance_cache[True], old_start, old_end, old_quote)))
                        if not ok and has_backslash:
                            if False not in balance_cache:
                                balance_cache[False] = _balanced_strings(text, False)
                            ok = (quote in ("'", '"')
                                  and _is_balanced_span(balance_cache[False], start, end, quote)
                                  and (not old_is_lit
                                       or _is_balanced_span(balance_cache[False], old_start, old_end, old_quote)))
                        if not ok:
                            group[6] = True
                            any_fail_eof = True
                if end > old_end:
                    # The later span swallowed the earlier span's closing quote.
                    if end_quote in ("'", '"'):
                        if (not fail_eof and quote in ("'", '"') and quote != end_quote
                                and text[start] == quote):
                            earlier_stage = min(s for s, e in g_stages.items() if e > start)
                            earlier_bs_stage = (
                                min((s for s, e in g_bs_stages.items() if e > start), default=None)
                                if has_backslash else earlier_stage)
                            if stage < earlier_stage or (
                                    earlier_bs_stage is not None and stage < earlier_bs_stage):
                                group[6] = True
                                any_fail_eof = True
                        if swallowed is None:
                            swallowed = group[4] = set()
                        swallowed.add(end_quote)
                        any_swallowed = True
                    group[1] = end
                    group[3] = quote
                    last_end = end
            else:
                if start != old_start or end != old_end:
                    group[5] = True
                if end > old_end:
                    group[1] = end
                    group[3] = quote
                    last_end = end
                # An enclosing-string interpretation can omit a quote that the
                # standalone-literal interpretation would otherwise insert.
                group[2] = min(old_quote, quote)
            if end > g_stages.get(stage, -1):
                g_stages[stage] = end
            if bs_mode and end > g_bs_stages.get(stage, -1):
                g_bs_stages[stage] = end
            if no_drop and end > g_no_drop_end:
                g_no_drop_end = end
            continue
        groups.append([start, end, quote, quote, None, False, False])
        last_end = end
        trackers = None
        g_first_stage = stage
        g_first_end = end
        g_first_bs = bs_mode
        g_stages = None
        g_bs_stages = None
        g_no_drop_end = end if no_drop else -1

    if any_swallowed or any_fail_eof:
        merged = []
        read_idx = 0
        num_groups = len(groups)
        while read_idx < num_groups:
            group = groups[read_idx]
            read_idx += 1
            while True:
                if group[6]:
                    group[1] = text_len
                    read_idx = num_groups
                    break
                if group[4]:
                    pending_quotes = list(group[4])
                    group[4].clear()
                    extended = []
                    new_end = group[1]
                    new_quote = group[3]
                    for quote in pending_quotes:
                        if quote in ("'", '"'):
                            cand = _extend_swallowed_quote(
                                text, group[1], quote, has_backslash)
                            extended.append((quote, cand))
                            if cand > new_end:
                                new_end = cand
                                new_quote = quote
                    if new_end > group[1]:
                        group[1] = new_end
                        group[3] = new_quote
                        group[5] = True
                        if new_end < text_len:
                            for quote, cand in extended:
                                if cand < new_end:
                                    group[4].add(quote)
                        while read_idx < num_groups and groups[read_idx][0] < group[1]:
                            nxt = groups[read_idx]
                            read_idx += 1
                            if nxt[6]:
                                group[6] = True
                            if nxt[1] > group[1]:
                                if group[3] in ("'", '"'):
                                    group[4].add(group[3])
                                group[1] = nxt[1]
                                group[3] = nxt[3]
                            if nxt[4]:
                                group[4].update(nxt[4])
                            group[5] = True
                        continue
                break
            merged.append(group)
        groups = merged

    parts, kept, any_overlap, removed_semi, needs_followup = [], 0, False, False, False
    has_semi = ';' in text
    has_boundaries = bool(boundaries)
    redacted_len = len(REDACTED)
    redacted_quoted_len = redacted_len + 2
    structural_search = _STRUCTURAL_IN_LITERAL.search
    plain_word_fullmatch = _PLAIN_UNQUOTED_WORD.fullmatch
    redacted_by_quote = _REDACTED_BY_QUOTE
    parts_append = parts.append
    for start, end, quote, _, _, overlapped, fail_eof in groups:
        if start < kept:
            kept = max(kept, end)
            continue
        if overlapped or fail_eof:
            any_overlap = True
            needs_followup = True
        if has_semi and not removed_semi and ';' in text[start:end]:
            removed_semi = True
            needs_followup = True
        if not needs_followup:
            if quote in ("'", '"'):
                if (end - start < 2 or text[start] != quote or text[end - 1] != quote
                        or (set_password_possible and end - start > redacted_quoted_len)
                        or structural_search(text, start + 1, end - 1) is not None):
                    needs_followup = True
            elif (has_boundaries
                  or (set_password_possible and end - start > redacted_len)
                  or plain_word_fullmatch(text, start, end) is None
                  or (end < text_len and text[end] not in ' \t\r\n;,)')):
                needs_followup = True
        parts_append(text[kept:start])
        parts_append(redacted_by_quote[quote] if quote in redacted_by_quote else quote + REDACTED + quote)
        kept = end
    redacted = ''.join(parts) + text[kept:] if parts else text
    remapped = ()
    unquoted_redacted = None
    if needs_followup and parts:
        applied = [] if (boundaries and allow_custom_boundaries and not any_overlap and not removed_semi) else None
        unquoted = set()
        kept_pos = 0
        delta = 0
        for start, end, quote, _, _, _, _ in groups:
            if start < kept_pos:
                kept_pos = max(kept_pos, end)
                continue
            rep_len = redacted_len + 2 * len(quote)
            if not quote:
                unquoted.add((start + delta, start + delta + rep_len))
            if applied is not None:
                applied.append((start, end, rep_len))
            delta += rep_len - (end - start)
            kept_pos = end
        if unquoted:
            unquoted_redacted = unquoted
        if applied:
            remapped = _remap_custom_boundaries(redacted, applied, boundaries)
    return redacted, any_overlap, needs_followup, remapped, unquoted_redacted, had_stage01


def _redact_spans(text, spans):
    """Replace ordered spans, hiding the union before changing any offsets."""
    return _redact_spans_pass(text, ((s, e, q, 1) for s, e, q in spans))[0]


def _redact_secret_variables(text):
    """Hide SET secrets under both possible NO_BACKSLASH_ESCAPES readings.

    Both scans read the original text: a substitution in one mode must not
    remove an assignment or change the quote boundaries seen by the other.
    Inputs without backslashes need just the original linear scan.
    """
    spans = _secret_variable_spans(text)
    if '\\' in text:
        spans = heapq.merge(spans, _secret_variable_spans(text, False))
    return _redact_spans(text, spans)


def _redact_literal(match):
    literal = match.group(2)
    quote = literal[0]
    return match.group(1) + quote + REDACTED + quote


def _secret_literal_contexts(text, backslash_escapes=True):
    """Yield enclosing single/double-quoted string matches in order.

    Block comments and backtick identifiers bound their own quotes so quotes
    inside them never open false strings across later SQL. Line comments bound
    prose apostrophes (``it's``, ``don't``) and closed strings to the line,
    while allowing an unclosed standalone quote opener at line end to span
    into a following line so multiline dynamic SQL after a stray ``--`` or
    ``#`` still keeps its enclosing-string boundary. Executable comments
    remain transparent.
    """
    plain = (_SECRET_LITERAL_CONTEXT_PLAIN if backslash_escapes
             else _SECRET_LITERAL_CONTEXT_PLAIN_NO_BACKSLASH)
    if '`' not in text and '/*' not in text and '--' not in text and '#' not in text:
        for token in plain.finditer(text):
            yield token
        return
    context = (_SECRET_LITERAL_CONTEXT if backslash_escapes
               else _SECRET_LITERAL_CONTEXT_NO_BACKSLASH)
    text_len = len(text)
    cursor = 0
    while cursor < text_len:
        extended_end = None
        for token in context.finditer(text, cursor):
            group = token.lastgroup
            if group in ('single_end', 'double_end'):
                yield token
                continue
            start, end = token.span()
            if group == 'block':
                body_start = start + 2
                body_end = (end - 2 if end - start >= 4
                            and text.endswith('*/', body_start, end) else end)
            elif group == 'line':
                body_start = start + (2 if text.startswith('--', start) else 1)
                body_end = end
            else:
                body_start = start + 1
                body_end = end - 1 if end - start >= 2 and text[end - 1] == '`' else end
            if (text.find("'", body_start, body_end) == -1
                    and text.find('"', body_start, body_end) == -1):
                continue
            for inner in plain.finditer(text, body_start, body_end):
                if group == 'line' and inner.group(inner.lastgroup) != text[inner.start()]:
                    prev = text[inner.start() - 1] if inner.start() > body_start else ''
                    if not (text[inner.start()] == "'" and (prev.isalnum() or prev == '_')):
                        extended = plain.match(text, inner.start())
                        if extended is not None:
                            yield extended
                            extended_end = extended.end()
                            break
                yield inner
            if extended_end is not None:
                cursor = extended_end
                break
        else:
            return


def _secret_literal_context_spans(text, backslash_escapes=True):
    """Return parallel ``(starts, ends, closed)`` lists for enclosing strings."""
    starts, ends, closed = [], [], []
    s_app, e_app, c_app = starts.append, ends.append, closed.append
    if '`' not in text and '/*' not in text and '--' not in text and '#' not in text:
        plain = (_SECRET_LITERAL_CONTEXT_PLAIN if backslash_escapes
                 else _SECRET_LITERAL_CONTEXT_PLAIN_NO_BACKSLASH)
        items = plain.finditer(text)
    else:
        items = _secret_literal_contexts(text, backslash_escapes)
    for item in items:
        s, e = item.span()
        s_app(s)
        e_app(e)
        c_app(item.group(item.lastgroup) == text[s])
    return starts, ends, closed


_INVENTORY_SCOPE_SUFFIXES = (
    ('persist_only', 12),
    ('persist', 7),
    ('session', 7),
    ('global', 6),
    ('local', 5),
)


def _make_inventory_literal_search(pattern, text, folded):
    """Anchor-guided search for ASCII _SECRET_VARIABLE_LITERAL scans."""
    text_len = len(text)
    dotted_tails = _SECRET_VARIABLE_DOTTED_TAILS
    anchors = []
    for anchor in _SECRET_VARIABLE_LITERAL_ANCHORS:
        tails = dotted_tails.get(anchor)
        if tails is not None and not any(tail in folded for tail in tails):
            continue
        idx = folded.find(anchor)
        if idx >= 0:
            anchors.append([idx, anchor, len(anchor)])
    if not anchors:
        return None
    pat_match = pattern.match
    first_chars = _SECRET_VALUE_FIRST_CHARS
    scope_suffixes = _INVENTORY_SCOPE_SUFFIXES
    folded_find = folded.find
    has_backslash = '\\' in text

    def skip_ws_fwd(p):
        while p < text_len:
            if text[p].isspace():
                p += 1
            elif has_backslash and text[p] == '\\' and p + 1 < text_len and text[p + 1] in 'ntr':
                p += 2
            else:
                break
        return p

    def skip_ws_back(p, low):
        while p > low:
            if text[p - 1].isspace():
                p -= 1
            elif has_backslash and p - 2 >= low and text[p - 2] == '\\' and text[p - 1] in 'ntr':
                p -= 2
            else:
                break
        return p

    def search(_text, pos):
        while anchors:
            best_i = -1
            best_idx = text_len
            i = 0
            while i < len(anchors):
                entry = anchors[i]
                idx = entry[0]
                if idx < pos:
                    idx = folded_find(entry[1], pos)
                    if idx < 0:
                        anchors.pop(i)
                        continue
                    entry[0] = idx
                if idx < best_idx:
                    best_idx = idx
                    best_i = i
                i += 1
            if best_i < 0:
                return None
            entry = anchors[best_i]
            idx, anchor, alen = entry[0], entry[1], entry[2]
            next_idx = folded_find(anchor, idx + 1)
            if next_idx < 0:
                anchors.pop(best_i)
            else:
                entry[0] = next_idx
            # Quick-reject non-dotted anchors whose tail cannot start
            # an assignment to a _SECRET_VALUE literal.
            if anchor not in dotted_tails:
                p = idx + alen
                if anchor == 'handlersocket_plain_secret' and folded.startswith('_wr', p):
                    p += 3
                if p < text_len and text[p] in ('`', '"'):
                    p += 1
                p = skip_ws_fwd(p)
                if p < text_len and text[p] == ':':
                    p += 1
                if p >= text_len or text[p] != '=':
                    continue
                p = skip_ws_fwd(p + 1)
                if p >= text_len or text[p] not in first_chars:
                    continue
            # Collect all valid prefix start offsets >= pos in ascending order.
            q_start = idx - 1 if idx > pos and text[idx - 1] in ('`', '"') else idx
            cands = []
            w1 = skip_ws_back(q_start, pos)
            if w1 >= pos + 2 and text[w1 - 2:w1] == '@@':
                cands.append(w1 - 2)
            elif w1 > pos and text[w1 - 1] == '.':
                w2 = skip_ws_back(w1 - 1, pos)
                for scope, slen in scope_suffixes:
                    s_start = w2 - slen
                    if s_start >= pos and folded[s_start:w2] == scope:
                        w3 = skip_ws_back(s_start, pos)
                        if w3 >= pos + 2 and text[w3 - 2:w3] == '@@':
                            cands.append(w3 - 2)
                        cands.append(s_start)
                        break
            if q_start < idx:
                cands.append(q_start)
            cands.append(idx)
            for cand in cands:
                m = pat_match(text, cand)
                if m is not None:
                    return m
        return None

    return search


#: ASCII operators that can follow a string literal inside an expression.
_LITERAL_OPERATOR_CHARS = frozenset("|+-*/%=<>!&^.")
#: Statement and dynamic-SQL verbs that disable the K2 comment rule.
_COMMENT_RULE_VERBS = re.compile(
    r"(?i)\b(?:ALTER|CREATE|SET|GRANT|CHANGE|OPTIONS|IDENTIFIED|USING|REPLACE|"
    r"PREPARE|EXECUTE|CONCAT|CONCAT_WS|MAKE_SET|GROUP_CONCAT|QUOTE|CHAR)\b")
#: Statement and dynamic-SQL verbs that disable the K3 operator rule.
_OPERATOR_RULE_VERBS = re.compile(
    r"(?i)\b(?:ALTER|CREATE|SET|GRANT|CHANGE|OPTIONS|PREPARE|EXECUTE|"
    r"CONCAT|CONCAT_WS|MAKE_SET|GROUP_CONCAT|QUOTE|CHAR)\b")


#: Statement heads allowed to use the K2 comment and K3 operator rules (3.7.1, G4-1).
_QUERY_HEAD_WORDS = frozenset(("SELECT", "WITH", "VALUES", "TABLE", "DO", "RETURN"))


def _statement_has_query_head(text, start):
    """True when the statement holding offset *start* starts with a query head
    (SELECT, WITH, VALUES, TABLE, DO, RETURN) after the last semicolon in the
    512-character lookback window. Unknown heads (server syntax-error echoes in
    any lc_messages language, prose without echo wording, or text cut by the
    512-character window) fail closed. Finds the head word before running the
    comment/line-prefix checks (G5-1). Linear scan, no regex backtracking."""
    if start <= 0 or start > len(text):
        return False
    low = max(0, start - 512)
    cut = text.rfind(";", low, start) + 1
    if cut == 0 and low > 0:
        return False
    pos = cut
    while pos < start:
        ch = text[pos]
        if ch.isspace():
            pos += 1
        elif ch == "/" and pos + 1 < start and text[pos + 1] == "*":
            end = text.find("*/", pos + 2, start)
            if end < 0:
                return False
            pos = end + 2
        elif ch == "-" and pos + 1 < start and text[pos + 1] == "-":
            nl = text.find("\n", pos + 2, start)
            if nl < 0:
                return False
            pos = nl + 1
        elif ch == "#":
            nl = text.find("\n", pos + 1, start)
            if nl < 0:
                return False
            pos = nl + 1
        else:
            break
    end = pos
    while end < start and (text[end].isalnum() or text[end] == "_"):
        end += 1
    if end == pos:
        return False
    if end < len(text) and (text[end].isalnum() or text[end] == "_"):
        return False
    if text[pos:end].upper() not in _QUERY_HEAD_WORDS:
        return False
    if cut:
        # Fail closed when the semicolon sits inside a block or line comment.
        close_blk = text.find("*/", cut, start)
        if close_blk >= 0:
            open_blk = text.find("/*", cut, start)
            if open_blk < 0 or close_blk < open_blk:
                return False
        line_start = max(low, text.rfind("\n", low, cut - 1) + 1)
        prefix = text[line_start:cut - 1]
        in_q = ""
        i = 0
        plen = len(prefix)
        while i < plen:
            c = prefix[i]
            if in_q:
                if c == "\\" and i + 1 < plen:
                    i += 2
                    continue
                if c == in_q:
                    in_q = ""
            elif c in "'\"`":
                in_q = c
            elif c == "#" or (c == "-" and i + 1 < plen and prefix[i + 1] == "-"):
                return False
            i += 1
    return True


def _is_localized_echo_open(text, quote_at):
    """True when *quote_at* opens a server syntax-error echo or sits outside a
    query-headed statement (SELECT, WITH, VALUES, TABLE, DO, RETURN), so the K2
    comment and K3 operator rules fail closed in every lc_messages locale and
    on non-query prose (3.7.1, G4-1)."""
    if quote_at < 0 or quote_at >= len(text):
        return False
    if not _statement_has_query_head(text, quote_at):
        return True
    if text[max(0, quote_at - 5):quote_at].lower() == "near ":
        return True
    if not _clause_echo_quote_opener(text, quote_at):
        return False
    low = max(0, quote_at - 512)
    cut = text.rfind(";", low, quote_at) + 1
    win = text[max(low, cut):quote_at].lower()
    return ("1064" in win or "error" in win or "fehler" in win or "syntax" in win
            or " bei " in win or win.endswith("bei "))


def _literal_then_operator(text, quote_at, literal_start=None, next_quote_fn=None):
    """True when the quote at *quote_at* reads as the end of a literal that an
    expression continues ('identified by'||x, 'keep'): the statement starts with
    a query head (SELECT, WITH, VALUES, TABLE, DO, RETURN) after the last ';' in
    its 512-char window (unknown heads fail closed across all lc_messages
    locales; 3.7.1, G4-1), an ASCII operator follows the quote, no dynamic-SQL
    verb appears before or between quotes, and the next quote of the same kind
    opens a new literal (white space, a comma, '(' or '=' before it) with a
    top-level comma, semicolon or ')' in between (ignoring ')' that closes a '('
    opened inside *between*, such as CHAR(39); 3.7.1, K3 / R115a-F3)."""
    after = quote_at + 1
    if after >= len(text) or text[after] not in _LITERAL_OPERATOR_CHARS:
        return False
    # The keyword (or its '=' or '(') touches the quote: 'identified by'||x.
    # A space before the quote is the spaced server echo (near 'BY '|x'').
    before = text[quote_at - 1] if quote_at else ""
    if not (before.isalnum() or before in "_=("):
        return False
    start = quote_at if literal_start is None else literal_start
    if not _statement_has_query_head(text, start):
        return False
    lookback = max(0, start - 512)
    if _OPERATOR_RULE_VERBS.search(text, lookback, quote_at):
        return False
    quote = text[quote_at]
    following = next_quote_fn(quote, after) if next_quote_fn is not None else text.find(quote, after)
    if following < 0 or text[following - 1] not in " \t\r\n(,=":
        return False
    # A doubled quote there is a server echo closing the value and itself, in
    # any lc_messages language (bei 'IDENTIFIED BY'-x,y='' in Zeile 1).
    if text.startswith(quote, following + 1):
        return False
    between = text[after:following]
    if _OPERATOR_RULE_VERBS.search(between):
        return False
    # Track parentheses so a call still open (QUOTE(IFNULL(@pw, 'x'))) keeps
    # its value hidden, and a ')' closing an inner '(' opened inside *between*
    # (||CHAR(39)|| 'S3cr3t') never counts as an outer separator.
    depth = 0
    outer_sep = False
    for ch in between:
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
            else:
                outer_sep = True
        elif depth == 0 and ch in ",;":
            outer_sep = True
    return depth == 0 and outer_sep


def _comment_closes_literal(raw, view, start, literal_start):
    """True when, in the original *raw* text, a block comment ends right
    before the quote at *start* (white space allowed), no dynamic-SQL verb
    appears nearby, and in the comment-blanked *view* the last character before
    the blanks is a word character inside the same literal:
    'my password /* temp */' ends at that quote (3.7.1, K2)."""
    at = start - 1
    while at > literal_start and raw[at].isspace():
        at -= 1
    if at - 1 <= literal_start or raw[at - 1:at + 1] != "*/":
        return False
    if _COMMENT_RULE_VERBS.search(raw, max(0, start - 512), start):
        return False
    at = start - 1
    while at > literal_start and view[at].isspace():
        at -= 1
    return at > literal_start and (view[at].isalnum() or view[at] == "_")


def _secret_literal_spans(text, pattern, backslash_escapes=True, stage=None, folded=None, raw=None):
    """Extend ambiguous dynamic values through their original enclosing string.

    Ordered scans preserve the diagnostic fallback's entire hidden span.
    The sole empty-fragment exception is a SET @q = CONCAT('name = ',
    QUOTE(@value)) statement: its closing quote is not a value opener. An
    arbitrary diagnostic must still take the conservative fallback.
    """
    has_backslash = '\\' in text
    follow_pattern = ((_REPLACE_FOLLOW_ESC if has_backslash else _REPLACE_FOLLOW)
                      if backslash_escapes else _REPLACE_FOLLOW_NO_BACKSLASH)
    # 3.7.1 (K2): the comment rule applies only to the bare PASSWORD word.
    comment_rule = raw is not None and (
        pattern is _SECRET_PATTERNS[4]
        or pattern is _SECRET_PATTERNS_ESC.get(_SECRET_PATTERNS[4])
        or pattern is _SECRET_PATTERNS_NO_BACKSLASH.get(_SECRET_PATTERNS[4]))
    inventory_pattern = (pattern is _SECRET_VARIABLE_LITERAL
                         or pattern in _SECRET_VARIABLE_LITERAL_PATTERNS)
    if inventory_pattern and folded is not None:
        pattern_search = _make_inventory_literal_search(pattern, text, folded)
        if pattern_search is None:
            return iter(())
    else:
        pattern_search = pattern.search
    ctx_starts = ctx_ends = ctx_closed = None
    ctx_len = ctx_idx = 0
    prev_mstart = -1
    found = []
    followed = set()
    echo_opens = {}
    echo_source = raw if raw is not None else text
    bisect_right = bisect.bisect_right
    follow_match = follow_pattern.match
    text_len = len(text)
    bs_bit = 1 if backslash_escapes else 0
    base_tag = None if stage is None else ((stage << 1) | bs_bit)
    forced_tag = (_REPLACE_STAGE << 1) | bs_bit
    cursor, forced = 0, None
    while cursor < text_len:
        was_forced = forced is not None
        match, forced = forced or pattern_search(text, cursor), None
        if match is None:
            break
        start, end = match.start("secret"), match.end()
        if ctx_ends is None:
            ctx_starts, ctx_ends, ctx_closed = _secret_literal_context_spans(
                text, backslash_escapes)
            ctx_len = len(ctx_ends)
        m_start = match.start()
        if m_start >= prev_mstart and ctx_idx < ctx_len:
            if ctx_ends[ctx_idx] <= m_start:
                ctx_idx += 1
                if ctx_idx < ctx_len and ctx_ends[ctx_idx] <= m_start:
                    ctx_idx = bisect_right(ctx_ends, m_start, ctx_idx)
            at = ctx_idx
        else:
            at = bisect_right(ctx_ends, m_start)
            ctx_idx = at
        prev_mstart = m_start
        ch = text[start]
        if ch == "'" or ch == '"':
            escaped, quote = False, ch
        else:
            opener = _SECRET_VALUE_OPENER.match(text, start, end)
            escaped = opener is not None and bool(opener.group(1))
            quote = '' if escaped else opener.group(2) if opener is not None else "'"
        if at < ctx_len and ctx_starts[at] < m_start and start < ctx_ends[at]:
            e_start = ctx_starts[at]
            e_end = ctx_ends[at]
            outer_quote = text[e_start]
            closed = ctx_closed[at]
            limit = e_end - int(closed)
            if (start == limit and closed
                    and _SECRET_CONCAT_PREFIX.search(text, ctx_ends[at - 1] if at else 0, e_start)
                    and _SECRET_CONCAT_QUOTE.match(text, e_end)):
                # Resume at the real close, not the fallback match's end:
                # that match may have swallowed a later real assignment.
                if not was_forced:
                    cursor = e_end
                continue
            # PW5: the keyword's last letter ends directly at the closed
            # literal's own closing quote ('%password', 'reset the password')
            # and a separator follows that quote: the quote ends the literal
            # and opens no value, so the text after it stays. Anything else
            # keeps the older rules: a separator or '(' before the quote
            # (near 'PASSWORD 'x'', near 'PASSWORD('x')') and text glued after
            # it still open a value. The lexer-independent clause pass still
            # hides any real credential value later in the text.
            # 3.7.1: the same holds when an expression operator follows the
            # quote and the next quote opens a new literal (K3), and when a
            # block comment inside the literal sits between the keyword and
            # its closing quote, seen in the comment-blanked view (K2).
            if start == limit and closed:
                before = text[start - 1]
                glued = before.isalnum() or before == "_"
                separated = (start + 1 >= text_len or text[start + 1].isspace()
                             or text[start + 1] in _CLAUSE_VALUE_SEPARATORS)
                keep = glued and separated
                if not keep:
                    is_echo = echo_opens.get(e_start)
                    if is_echo is None:
                        is_echo = echo_opens[e_start] = _is_localized_echo_open(echo_source, e_start)
                    keep = not is_echo and (
                        _literal_then_operator(text, start, e_start)
                        or (raw is not None and separated and comment_rule
                            and _comment_closes_literal(raw, text, start, e_start)))
                if keep:
                    if not was_forced:
                        cursor = start + 1
                    continue
            # Different inner/outer quotes have an unambiguous value end.
            # Keep diagnostic punctuation after it, while preserving the
            # inventory fallback's older conservative enclosing-string rule.
            if start < limit and (inventory_pattern or escaped or quote == outer_quote):
                end = max(end, limit)
                if quote == outer_quote:
                    quote = ''
        if escaped and end == match.end():
            # An escaped opener without a known enclosing string has no
            # trustworthy end. Never leave its trailing value visible.
            end = text_len
        if base_tag is None:
            found.append((start, end, quote))
        else:
            found.append((start, end, quote, forced_tag if was_forced else base_tag))
        m_end = match.end()
        if end < text_len and m_end not in followed:
            # Capture a following REPLACE literal in the original text before
            # merged spans from another quote reading can cover its keyword,
            # and walk each follow position only once so keywords re-found
            # inside an already followed literal cannot restart a chain.
            followed.add(m_end)
            forced = follow_match(text, m_end)
        if not was_forced:
            # Resume just inside the matched value so a keyword swallowed by an
            # unterminated or mis-framed literal is still scanned; spans are
            # sorted and unioned before rewriting.
            cursor = start + 1
    found.sort()
    return iter(found)


def _secret_literal_readings(text, pattern, stage=None, folded=None, raw=None):
    """Credential spans under both modes, before either reading changes text.

    This also applies to account/replication patterns, preserving the enclosing
    literal boundary for doubled and backslash-escaped dynamic SQL values.
    *raw* is the original text when *text* is its comment-blanked view.
    """
    has_backslash = '\\' in text
    bs_pattern = _SECRET_PATTERNS_ESC.get(pattern, pattern) if has_backslash else pattern
    spans = _secret_literal_spans(text, bs_pattern, True, stage, folded=folded, raw=raw)
    if has_backslash:
        nobs_pattern = _SECRET_PATTERNS_NO_BACKSLASH.get(pattern)
        if nobs_pattern is not None:
            spans = heapq.merge(spans, _secret_literal_spans(
                text, nobs_pattern, False, stage, folded=folded, raw=raw))
    return spans


def _redact_secret_variable_literals(text, pattern, folded=None):
    return _redact_spans_pass(text, _secret_literal_readings(text, pattern, _REPLACE_STAGE, folded=folded))[0]


_GUARD_FOLD_CHARS = ('\u0130', '\u0131', '\u017f', '\u212a')
_GUARD_FOLD = str.maketrans({'\u0130': 'i', '\u0131': 'i', '\u017f': 's', '\u212a': 'k'})


def _fold_for_guard(text):
    """Lowercase *text* while folding the four non-ASCII letters Python re.I
    equates with ASCII before .lower(), keeping 1:1 character offsets."""
    if text.isascii():
        return text.lower()
    if any(ch in text for ch in _GUARD_FOLD_CHARS):
        return text.translate(_GUARD_FOLD).lower()
    return text.lower()


def _redact_variable_errors(text, folded=None):
    """Hide rejected secrets without consuming another variable's diagnostic.

    Raw values can contain quotes or newlines. Use the last closing quote
    before the next diagnostic, and hide an unfinished value through its end.
    Each search visits a disjoint interval, keeping long diagnostics linear.
    """
    if folded is None or ('variable' in folded and "can't" in folded):
        messages = list(_WRONG_VALUE_FOR_VAR.finditer(text))
        parts, kept = [], 0
        for index, message in enumerate(messages):
            if not sensitive(message.group(1)):
                continue
            limit = messages[index + 1].start() if index + 1 < len(messages) else len(text)
            end = text.rfind("'", message.end(), limit)
            if end < 0:
                end = limit
            else:
                # 3.7.1 (K4): the message ends with the value's closing quote,
                # so text after the last quote on that line is more value.
                line_end = text.find("\n", end, limit)
                line_end = limit if line_end < 0 else line_end
                if any(char.isalnum() for char in text[end + 1:line_end]):
                    parts.extend((text[kept:message.end()], REDACTED + "'"))
                    kept = line_end
                    continue
            parts.extend((text[kept:message.end()], REDACTED))
            kept = end
        if parts:
            text = ''.join(parts) + text[kept:]
            if folded is not None:
                folded = _fold_for_guard(text)
    # The English fallback also handles diagnostics without an error code.
    # Numbered messages cannot depend on lc_messages or the word "Variable".
    # Values are printed verbatim, not SQL-escaped: hide from the first value
    # opener through the last quote, including embedded quotes and newlines.
    # Stop at the next client diagnostic, regardless of its error number.
    if folded is None or ('1231' in folded and 'error' in folded):
        messages = list(_CLIENT_ERROR_CODE.finditer(text))
        parts, kept = [], 0
        for index, message in enumerate(messages):
            if message.group(1) != '1231':
                continue
            limit = messages[index + 1].start() if index + 1 < len(messages) else len(text)
            # In every ER_WRONG_VALUE_FOR_VAR translation in MySQL and MariaDB,
            # the quoted variable name comes first on the error line. Leave
            # ordinary recognizable variable names readable; fail closed on secret
            # or unrecognizable names, or when an earlier quote precedes the name.
            line_end = text.find('\n', message.end(), limit)
            name_limit = limit if line_end < 0 else line_end
            name = _ERROR_QUOTED_NAME.search(text, message.end(), name_limit)
            first_quote = name is not None and not any(
                quote in text[message.end():name.start()] for quote in ("'", '"', '`'))
            var_name = name.group(2) if first_quote else ''
            known_name = first_quote and sensitive(var_name)
            if first_quote and not known_name and _ERROR_VARIABLE_NAME.fullmatch(var_name):
                continue
            start = name.end() if known_name else message.end()
            opener = _ERROR_VALUE_OPEN.search(text, start, limit)
            if opener is None:
                continue
            end = max(text.rfind(quote, opener.end(), limit) for quote in ("'", '"', '`'))
            # An unknown name gives no trusted message structure. An odd quote
            # count can be a raw embedded apostrophe or an unfinished final value;
            # either way a last-quote guess could expose its trailing bytes.
            if (not known_name or end < 0 or
                    any(text.count(quote, opener.start(), limit) % 2 for quote in ("'", '"', '`'))):
                end = limit
            parts.extend((text[kept:opener.end()], REDACTED))
            kept = end
        if parts:
            text = ''.join(parts) + text[kept:]
    return text


def _redact_set_password(text):
    """Visit tokens once, redacting after the first bare assignment operator."""
    parts, kept, pending = [], 0, False
    for token in _SET_PASSWORD_PART.finditer(text):
        if token.lastgroup == 'command':
            pending = True
        elif token.group() == ';':
            pending = False
        elif pending and token.group() == '=':
            pending = False
            literal = _SET_PASSWORD_LITERAL.match(text, token.end())
            if literal is not None:
                parts.extend((text[kept:token.end()], _redact_literal(literal)))
                kept = literal.end()
    return ''.join(parts) + text[kept:] if parts else text


def _secret_value_quote(text, start, end):
    ch = text[start]
    if ch == "'" or ch == '"':
        return ch
    opener = _SECRET_VALUE_OPENER.match(text, start, end)
    return opener.group(2) if opener is not None else "'"


def _is_set_password_account(text, start, end):
    """Whether *text[start:end]* is a valid SET PASSWORD [FOR account] prefix."""
    def check(pat):
        tokens = []
        for tok in pat.finditer(text, start, end):
            grp = tok.lastgroup
            if grp is None:
                continue
            if grp == 'line':
                if tok.end() == end:
                    return False
                continue
            if grp == 'bad' or len(tokens) >= 4:
                return False
            tokens.append((grp, tok.group()))
        if not tokens:
            return True
        if tokens[0][0] != 'word' or tokens[0][1].upper() != 'FOR':
            return False
        rest = tokens[1:]
        if len(rest) == 1:
            return rest[0][0] in ('quoted', 'word')
        if len(rest) == 3:
            if (rest[0][0] == 'word' and rest[0][1].upper() == 'CURRENT_USER'
                    and rest[1][0] == 'lp' and rest[2][0] == 'rp'):
                return True
            return (rest[0][0] in ('quoted', 'word') and rest[1][0] == 'at'
                    and rest[2][0] in ('quoted', 'word'))
        return False

    if check(_SET_PASSWORD_ACCOUNT_TOKEN):
        return True
    return '\\' in text[start:end] and check(_SET_PASSWORD_ACCOUNT_TOKEN_NO_BACKSLASH)


def _set_password_lexical_spans(text):
    """Keep the lexical helper's decisions as spans in the original text."""
    pending, command_end = False, 0
    for token in _SET_PASSWORD_PART.finditer(text):
        if token.lastgroup == 'command':
            pending, command_end = True, token.end()
        elif token.group() == ';':
            pending = False
        elif pending and token.group() == '=':
            pending = False
            literal = _SET_PASSWORD_LITERAL.match(text, token.end())
            if literal is None and _is_set_password_account(text, command_end, token.start()):
                literal = _SET_PASSWORD_VALUE.match(text, token.end())
            if literal is not None:
                yield literal.start(2), literal.end(2)


def _set_password_separator_spans(text):
    """Cover diagnostic and executable-comment assignments without a length cap."""
    pending, kept, command_end = False, 0, 0
    for token in _SET_PASSWORD_SEPARATOR.finditer(text):
        if token.start() < kept:
            continue
        value = token.group()
        if value == ';':
            pending = False
        elif value == '=':
            if pending:
                literal = _SET_PASSWORD_LITERAL.match(text, token.end())
                plain = literal is not None
                if literal is None and _is_set_password_account(text, command_end, token.start()):
                    literal = _SET_PASSWORD_VALUE.match(text, token.end())
                if literal is not None and literal.group(2) not in ("'", '"', "''", '""'):
                    yield literal.start(2), literal.end(2)
                    if plain:
                        kept = literal.end()
            pending = False
        else:
            pending, command_end = True, token.end()


def _set_password_keyword_spans(text):
    """Lex from a keyword even when preceding prose has unmatched quotes."""
    cursor = 0
    while cursor < len(text):
        command = _SET_PASSWORD_KEYWORD.search(text, cursor)
        if command is None:
            return
        cursor = len(text)
        for token in _SET_PASSWORD_FROM_KEYWORD.finditer(text, command.end()):
            if token.group() not in ('=', ';'):
                continue
            cursor = token.end()
            if token.group() == '=':
                literal = _SET_PASSWORD_LITERAL.match(text, token.end())
                plain = literal is not None
                if literal is None and _is_set_password_account(text, command.end(), token.start()):
                    literal = _SET_PASSWORD_VALUE.match(text, token.end())
                if literal is not None and literal.group(2) not in ("'", '"', "''", '""'):
                    yield literal.start(2), literal.end(2)
                    if plain:
                        cursor = literal.end()
            break


def _redact_set_password_all(text):
    """Redact the union of three linear scans over the same original input.

    SQL, malformed diagnostics and executable comments need different quote
    contexts. Sequential substitutions would change the later scans' context.
    Each scan yields ordered spans, so merging three streams stays linear;
    overlapping literals consume their whole union without exposing a tail.
    """
    spans = heapq.merge(_set_password_lexical_spans(text),
                        _set_password_separator_spans(text),
                        _set_password_keyword_spans(text))
    parts, kept = [], 0
    for start, end in spans:
        if start < kept:
            kept = max(kept, end)
            continue
        quote = _secret_value_quote(text, start, end)
        parts.extend((text[kept:start], quote, REDACTED, quote))
        kept = end
    return ''.join(parts) + text[kept:] if parts else text


_UNSET = object()


_VIEW_QUOTE = re.compile(r"['\"]")


def _without_commented_values(spans, sql, comment_starts, quote_positions):
    """Drop view matches whose quoted value holds a top-level comment of that
    view: a string literal cannot contain a comment, so such a match read the
    text under the other quote reading and its end is not the value's end.

    Spans that end at a shared enclosing string's end overlap, so the span is
    never scanned: one bisect tells whether a top-level comment starts inside
    it, and only then the value's first and last quote come from
    *quote_positions()* (every quote position of *sql*, built once per view)."""
    count = len(comment_starts)
    for span in spans:
        start, end = span[0], span[1]
        at = bisect.bisect_right(comment_starts, start)
        if at < count and comment_starts[at] < end:
            quotes = quote_positions()
            first = bisect.bisect_left(quotes, start)
            if first < len(quotes) and quotes[first] < end:
                opener = quotes[first]
                last = bisect.bisect_left(quotes, end) - 1
                closer = quotes[last] if last > first else end
                at = bisect.bisect_right(comment_starts, opener)
                if at < count and comment_starts[at] < closer:
                    continue
        yield span


def _redact_credential_pass(text, allow_custom_boundaries=True, semicolon_only=False,
                            custom_boundaries=None, pass1_redacted=None, folded=_UNSET):
    """Run credential scans on *text* and apply their merged union once."""
    if folded is _UNSET:
        folded = _fold_for_guard(text)
    has_eq = '=' in text
    has_backslash = '\\' in text
    set_inventory = has_eq and (
        folded is None or _may_have_set_secret_variables(folded))
    set_password_possible = has_eq and (
        folded is None or ('password' in folded and 'set' in folded))
    scans = []
    boundaries, prefix_boundaries = None, ()
    if set_inventory:
        if custom_boundaries is not None:
            boundaries = custom_boundaries
        elif allow_custom_boundaries:
            boundaries, prefix_boundaries = _secret_variable_boundary_plan(text)
        else:
            boundaries = ()
        scans.append((start, end, quote, 3 | (_NO_DROP_FLAG if no_drop else 0))
                     for start, end, quote, no_drop in _secret_variable_spans(
                         text, True, allow_custom_boundaries, boundaries, pass1_redacted,
                         include_stage=True))
        if has_backslash:
            scans.append((start, end, quote, 2 | (_NO_DROP_FLAG if no_drop else 0))
                         for start, end, quote, no_drop in _secret_variable_spans(
                             text, False, allow_custom_boundaries, boundaries, pass1_redacted,
                             include_stage=True))
        if prefix_boundaries:
            prefix_bs_tag = 3 | _NO_DROP_FLAG
            prefix_nobs_tag = 2 | _NO_DROP_FLAG
            scans.append((start, end, quote, prefix_bs_tag)
                         for start, end, quote in _secret_variable_spans(
                             text, True, False, prefix_boundaries, pass1_redacted, True))
            if has_backslash:
                scans.append((start, end, quote, prefix_nobs_tag)
                             for start, end, quote in _secret_variable_spans(
                                 text, False, False, prefix_boundaries, pass1_redacted, True))
    elif custom_boundaries is not None:
        boundaries = custom_boundaries

    def pattern_scans(sql, top_level=None, sql_folded=_UNSET):
        """Keyword-driven credential scans over *sql* (the text or its
        comment-blanked view; the view has the same length, so spans share
        coordinates with the text)."""
        first_scan = len(scans)
        if sql_folded is _UNSET:
            sql_folded = _fold_for_guard(sql)
        sql_has_eq = '=' in sql
        if sql_folded is None or _may_have_secret_argument(sql_folded):
            scans.append((start, end, quote, (_SECRET_ARGUMENT_STAGE << 1) | 1)
                         for start, end, quote in _secret_argument_spans(sql, True))
            if '\\' in sql:
                scans.append((start, end, quote, _SECRET_ARGUMENT_STAGE << 1)
                             for start, end, quote in _secret_argument_spans(sql, False))
        if sql_has_eq and (sql_folded is None or ('password' in sql_folded and 'set' in sql_folded)):
            spans = heapq.merge(_set_password_lexical_spans(sql),
                                _set_password_separator_spans(sql),
                                _set_password_keyword_spans(sql))
            scans.append((start, end, _secret_value_quote(sql, start, end),
                          1 if sql[start] in ("'", '"') else 11)
                         for start, end in spans)
            scans.append(_secret_literal_readings(sql, _SET_PASSWORD_LEGACY_LITERAL, 5, folded=sql_folded))
        for index, (pattern, keyword) in enumerate(zip(_SECRET_PATTERNS, _SECRET_PATTERN_KEYWORDS)):
            if semicolon_only and pattern is not _SECRET_PATTERNS[3]:
                continue
            stage = 2 + index
            if pattern is _SECRET_VARIABLE_LITERAL:
                if ((not semicolon_only) and sql_has_eq and (
                        sql_folded is None or _may_have_secret_variable_literals(sql_folded))):
                    scans.append(_secret_literal_readings(sql, pattern, stage, folded=sql_folded,
                                                  raw=None if sql is text else text))
                continue
            if sql_folded is not None and keyword is not None and keyword not in sql_folded:
                continue
            if pattern is _SECRET_PATTERNS[2] and '(' not in sql:
                continue
            if pattern is _SECRET_PATTERNS[3] and (
                    not sql_has_eq or (sql_folded is not None and 'set' not in sql_folded)):
                continue
            if (pattern is _SECRET_PATTERNS[-1] and sql_folded is not None
                    and 'random' not in sql_folded and '[redacted]' not in sql_folded):
                continue
            scans.append(_secret_literal_readings(sql, pattern, stage, folded=sql_folded,
                                                  raw=None if sql is text else text))
        if top_level:
            comment_starts = [span[0] for span in top_level]
            quote_index = []

            def quote_positions():
                if not quote_index:
                    quote_index.append(array.array('q', (found.start() for found in _VIEW_QUOTE.finditer(sql))))
                return quote_index[0]
            for index in range(first_scan, len(scans)):
                scans[index] = _without_commented_values(scans[index], sql, comment_starts, quote_positions)

    pattern_scan_count = len(scans)
    pattern_scans(text, sql_folded=folded)
    if len(scans) > pattern_scan_count and ('/*' in text or '--' in text or '#' in text):
        # Credentials separated from their keyword by SQL comments: the
        # patterns above use white space only, so run them once more on the
        # comment-blanked view (same length, same coordinates) instead of
        # letting every keyword occurrence rescan comment gaps. Blanking
        # never creates a keyword, so when no gate passed on the text no
        # pattern can match in the view either.
        top_level = []
        view = _comment_blanked_view(text, backslash_escapes=True, top_level=top_level)
        if view != text:
            pattern_scans(view, top_level)
        if has_backslash:
            # Comment boundaries can shift with the backslash reading.
            other_top_level = []
            view_no_backslash = _comment_blanked_view(text, backslash_escapes=False, top_level=other_top_level)
            if view_no_backslash != text and (view_no_backslash != view or other_top_level != top_level):
                # Equal text with other top-level comments still needs its own
                # scan: a value is kept when either reading has no comment in it.
                pattern_scans(view_no_backslash, other_top_level)
    # Every scan uses the original quote boundaries, so one replacement
    # cannot hide a later pattern or shorten its other SQL-mode reading.
    if not scans:
        return text, False, False, (), None, False
    merged = scans[0] if len(scans) == 1 else heapq.merge(*scans)
    return _redact_spans_pass(
        text, merged, boundaries=boundaries,
        set_password_possible=set_password_possible,
        allow_custom_boundaries=allow_custom_boundaries)


def _redact_secret_call_values(text):
    """Hide what only the extended CALL walk finds (3.7.1, R5-5): hex and bit
    values, arguments after a parenthesized group such as (3306) or
    CONCAT(...), and the argument of mysql.rds_import_binlog_ssl_material.
    It runs last, on the text every other pass produced, under both backslash
    readings and on the comment-blanked views, and only replaces spans with
    ``[redacted]``, so its result never shows more than the text it gets."""
    folded = text.lower() if text.isascii() else None
    if folded is not None and not any(anchor in folded for anchor in _SECRET_CALL_ANCHORS):
        return text
    views = [text]
    if '/*' in text or '--' in text or '#' in text:
        for backslash_escapes in (True, False):
            view = _comment_blanked_view(text, backslash_escapes=backslash_escapes, top_level=[])
            if view not in views:
                views.append(view)
    spans = set()
    for view in views:
        spans.update(_secret_argument_spans(view, True, extended=True))
        if '\\' in view:
            spans.update(_secret_argument_spans(view, False, extended=True))
    if not spans:
        return text
    parts, kept, size = [], 0, len(text)
    for start, end, quote in sorted(spans):
        if end <= kept:
            continue
        start = max(start, kept)
        unterminated = (end == size and not text.endswith(quote, start + 1, end)
                        and ("'" in text[start:end] or '"' in text[start:end]))
        closing = '' if unterminated else quote
        parts.extend((text[kept:start], quote + REDACTED + closing))
        kept = end
    return ''.join(parts) + text[kept:]


_ESCAPED_CONTROLS = (
    (("\0", "\\0"), ("\n", "\\n"), ("\r", "\\r"), ("\x1a", "\\Z")),
    (("\0", "\\u0000"), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t"), ("\x1a", "\\u001a")),
    (("\0", "\\x00"), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t"), ("\x1a", "\\x1a")),
    (("\0", "\\0"), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t")),
)


def secret_variants(password):
    """Literal spellings of a known password, including SQL and newline forms.

    Callers hiding several credentials must collect every variant before
    generic credential redaction can alter any of those literal spellings.
    """
    if not password:
        return set()
    normalized = password.replace("\r\n", "\n")
    variants = set()
    for form in (password, normalized, normalized.replace("\n", "\r\n")):
        variants.update((form, form.replace("'", "''"),
                         form.replace("\\", "\\\\").replace("'", "\\'"),
                         form.replace('"', '""'),
                         form.replace("\\", "\\\\").replace('"', '\\"'),
                         form.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')))
        if any(char in form for char in "\0\n\r\t\x1a"):
            # Escaped control characters, each convention with every quote
            # choice (none, \', \", both): the client's escape set
            # (mysql-server mysys/escape_string.cc escape_string_for_mysql:
            # NUL, LF, CR, Ctrl-Z as \Z; TAB stays raw), JSON, Python repr and
            # C-style, as host diagnostics print them.
            for table in _ESCAPED_CONTROLS:
                escaped = form.replace("\\", "\\\\")
                for char, spelled in table:
                    escaped = escaped.replace(char, spelled)
                single = escaped.replace("'", "\\'")
                variants.update((escaped, single, escaped.replace('"', '\\"'), single.replace('"', '\\"')))
    return variants


def redact(text, password=None, quoted=True, *, prose=False):
    """*text* with secrets replaced by ``[redacted]``: the literals after
    IDENTIFIED BY / AS / USING, PASSWORD('...'), SET PASSWORD, SOURCE_PASSWORD,
    MASTER_PASSWORD and other ``*PASSWORD = '...'`` options, SET assignments
    to secret variables and their rejected values in server errors, database
    URL credentials, and the connection's own
    *password* anywhere (also with doubled or backslash-escaped SQL quotes).
    Set *quoted* to False for URL passwords in non-SQL server values.
    Set *prose* to True only for prose-only callers (the upgrade-check report
    and Full analysis advice) to keep quoted values after a bare USING outside
    auth chains, EXECUTE/OPEN USING lists, USING PASSWORD(...), and server
    syntax-error echoes; every other credential, quoted or not, stays hidden
    as in the default. Prose mode is for text myflames writes: a quoted value
    after USING inside an executable comment (/*!...*/, /*M!...*/), after a
    chain the first pass already shortened, or in a localized or cut syntax
    echo can stay visible there, so server SQL and raw server errors never go
    through it."""
    if text is None:
        return None
    text = str(text)
    for variant in sorted(secret_variants(password), key=len, reverse=True):
        if variant:
            text = text.replace(variant, REDACTED)
    # These are candidate checks, not SQL parsing. The substitutions insert
    # only [redacted] and quotes, so they cannot create a missing keyword.
    # Preserve Python re.I's non-ASCII equivalences by folding the four
    # codepoints it equates with ASCII (U+0130, U+0131, U+017F, U+212A)
    # before lowercasing, keeping keyword guards active on non-ASCII text.
    folded = _fold_for_guard(text)
    if (folded is None or ('variable' in folded and "can't" in folded)
            or ('1231' in folded and 'error' in folded)):
        updated = _redact_variable_errors(text, folded=folded)
        if updated is not text:
            text = updated
            folded = _fold_for_guard(text)
    text1, overlapped, needs_followup, remapped, unquoted_redacted, had_stage01 = _redact_credential_pass(
        text, folded=folded)
    if text1 is not text:
        text = text1
        folded = _fold_for_guard(text)
    if needs_followup:
        # One bounded follow-up pass (without re-running split_statements to
        # open new custom delimiter boundaries) handles secrets exposed after
        # a first-pass replacement collapsed an overlap, semicolon, '=', comma,
        # or odd quote.
        text2, _, _, _, _, _ = _redact_credential_pass(
            text, allow_custom_boundaries=False, semicolon_only=not overlapped,
            custom_boundaries=remapped, pass1_redacted=unquoted_redacted, folded=folded)
        if text2 is not text:
            text = text2
            folded = _fold_for_guard(text)
    if (needs_followup or had_stage01) and (
            folded is None or ('replace' in folded
                               and ('random' in folded or '[redacted]' in folded))):
        # A preceding credential now supplies the [redacted] REPLACE arm.
        updated = _redact_secret_variable_literals(text, _SECRET_PATTERNS[-1], folded=folded)
        if updated is not text:
            text = updated
            folded = _fold_for_guard(text)
    parts, kept = [], 0
    if folded is None or '://' in folded:
        for start, end in _URL_SECRET(text, quoted=quoted):
            parts.extend((text[kept:start], REDACTED))
            kept = end
    if parts:
        text = "".join(parts) + text[kept:]
    if folded is None or '0x' in folded:
        hex_pat = _HEX_SECRET_ESC if '\\' in text else _HEX_SECRET
        text = hex_pat.sub(lambda m: m.group(1) + "'" + REDACTED + "'", text)
    if (folded is None or 'identified' in folded or 'using' in folded or 'password' in folded
            or 'replace' in folded
            or any(name in folded for name in _SECRET_VARIABLES)):
        text = _redact_clause_fallback(text, prose=prose, folded=folded)
    return _redact_secret_call_values(text)


#: CPU-time budget, in seconds of the calling thread's CPU, for redacting the
#: statement text of one report (Processlist, Top statements, slow log, Locks,
#: InnoDB status). Once spent, or on an unexpected redaction error, the
#: remaining text fails closed to REDACT_OMITTED.
REDACT_CPU_BUDGET_S = 0.5
REDACT_OMITTED = "[redacted] (statement omitted)"
#: The calling thread's CPU clock: other request threads (Refresh all) must not
#: spend this report's budget, as time.process_time() would.
_thread_cpu = getattr(time, "thread_time", time.process_time)


class RedactBudget(object):
    """Bound the CPU time one report spends projecting statement text through
    :func:`redact`. :meth:`prime` redacts the report's texts shortest first,
    so a few long statements cannot spend the budget ordinary rows need;
    :meth:`redact` answers ``(projected_text, changed, omitted)`` from that
    work, or redacts a text it has not seen while the budget lasts."""

    def __init__(self, limit_s=None, redact_fn=None):
        self.limit_s = REDACT_CPU_BUDGET_S if limit_s is None else limit_s
        self._redact_fn = redact_fn
        self.used_s = 0.0
        self.exhausted = self.limit_s <= 0.0
        self._done = {}

    def prime(self, texts):
        """Redact *texts* (None and empty ones skipped) shortest first."""
        pending = [t for t in dict.fromkeys(texts) if isinstance(t, str) and t and t not in self._done]
        pending.sort(key=len)
        for text in pending:
            self.redact(text)

    def redact(self, text):
        """Return ``(projected_text, changed, omitted)``; None stays None."""
        if text is None:
            return None, False, False
        done = self._done.get(text)
        if done is None:
            done = self._run(text)
            self._done[text] = done
        return done

    def _run(self, text):
        if self.exhausted:
            return REDACT_OMITTED, True, True
        fn = self._redact_fn if self._redact_fn is not None else redact
        t0 = _thread_cpu()
        try:
            out = fn(text)
        except Exception:
            return REDACT_OMITTED, True, True
        finally:
            self.used_s += _thread_cpu() - t0
            if self.used_s >= self.limit_s:
                self.exhausted = True
        if not isinstance(out, str):
            return REDACT_OMITTED, True, True
        return out, out != text, False


def redact_omitted_note(count):
    """The report note for *count* rows whose statement text RedactBudget
    omitted."""
    return ("Statement text of %d row%s was omitted: redacting it took longer than the report's %s s CPU "
            "limit. Refresh, or narrow the list, to read it." % (
                count, "" if count == 1 else "s", ("%.2f" % REDACT_CPU_BUDGET_S).rstrip("0").rstrip(".")))


#: The keywords whose next quoted value (after whitespace and comments) is a
#: credential in the fail-closed last pass: IDENTIFIED [VIA|WITH plugin] BY|AS,
#: IDENTIFIED VIA|WITH plugin [USING|AS ...] [OR plugin [USING|AS ...]]*;
#: VIA|WITH plugin USING ... (continuing across OR links once a value is
#: accepted, or in a server syntax-error echo); any quoted value after USING
#: (unless prose=True is passed by a prose-only caller, in which case only
#: IDENTIFIED VIA|WITH chains, EXECUTE/OPEN USING, USING PASSWORD(...) and
#: server echoes hide USING values); EXECUTE [IMMEDIATE expr | stmt] USING and
#: MariaDB 12.3 OPEN cursor [FOR expr] USING literal parameter lists (quoted
#: strings and hex/bit literals; user variables such as @pw stay intact);
#: REPLACE (the current password in ALTER USER and SET PASSWORD; the REPLACE
#: function and REPLACE INTO are never followed by a quote); and any
#: ...PASSWORD name followed by =, :=, (, or SET PASSWORD FOR account =
#: (SOURCE_PASSWORD, MASTER_PASSWORD, routines named *_password, and the main
#: pass's shapes).
_CLAUSE_KEYWORD = re.compile(
    r"\b(?:IDENTIFIED|VIA|WITH|USING|REPLACE|EXECUTE|OPEN|[A-Z0-9_]*PASSWORD)\b", re.I)
_CLAUSE_KEYWORD_ESC = re.compile(
    _KW_BOUNDARY + r"(?:IDENTIFIED|VIA|WITH|USING|REPLACE|EXECUTE|OPEN|[A-Z0-9_]*PASSWORD)\b", re.I)
#: Secret variables (the inventory) in an assignment: NAME = [FUNC(] 'value'.
_CLAUSE_SECRET_VARIABLE = None
_CLAUSE_SECRET_VARIABLE_ESC = None


def _clause_secret_variable(has_backslash=True):
    global _CLAUSE_SECRET_VARIABLE, _CLAUSE_SECRET_VARIABLE_ESC
    if _CLAUSE_SECRET_VARIABLE is None:
        names = "|".join(sorted((re.escape(name) for name in _SECRET_VARIABLES), key=len, reverse=True))
        _CLAUSE_SECRET_VARIABLE = re.compile(r"(?<![A-Za-z0-9_$])(?:" + names + r")(?![A-Za-z0-9_$])", re.I)
        _CLAUSE_SECRET_VARIABLE_ESC = re.compile(
            r"(?:(?<![A-Za-z0-9_$])|(?<=(?-i:\\[ntr])))(?:" + names + r")(?![A-Za-z0-9_$])", re.I)
    return _CLAUSE_SECRET_VARIABLE_ESC if has_backslash else _CLAUSE_SECRET_VARIABLE
_CLAUSE_SPACE = re.compile(r"\s+")
_CLAUSE_SPACE_ESC = re.compile(r"(?:\s|\\[ntr])+")
_CLAUSE_IDENT_AT = re.compile(r"[A-Za-z0-9_$]{1,256}")
# Fast C-level match for common plugin/identifier names without embedded quotes or backslashes.
_CLAUSE_NAME_FAST = re.compile(
    r"[A-Za-z0-9_$]{1,256}|`[^`\n]{0,256}`(?!`)|''[^'\s\n]{1,256}''(?!')|'[^'\\\n]{0,256}'(?!')"
    r"|\"\"[^\"\s\n]{1,256}\"\"(?!\")|\"[^\"\\\n]{0,256}\"(?!\")")
#: A non-quoted token after USING or AS in an auth chain (for example @hash).
_CLAUSE_USING_ATOM = re.compile(r"(?:@@?|[A-Za-z0-9_$])[A-Za-z0-9_$.]{0,255}")
#: Unquoted hex or bit literal (0x... or 0b...) in EXECUTE/OPEN ... USING lists.
_CLAUSE_HEX_BIT = re.compile(r"(?:0x[0-9a-fA-F]+|0b[01]+)(?![A-Za-z0-9_$])", re.I)
#: Character-set introducer before an unquoted hex/bit literal (_binary 0x...).
_CLAUSE_CHARSET = re.compile(r"_[A-Za-z0-9]{1,64}(?![A-Za-z0-9_$])")
#: Unsigned numeric literal in EXECUTE/OPEN ... USING lists.
_CLAUSE_NUMBER = re.compile(r"(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?(?![A-Za-z0-9_$])")
#: The start of an English or TiDB server syntax-error echo: near '...' or near "...".
_CLAUSE_NEAR_OPEN = re.compile(_KW_BOUNDARY + r"near\s+['\"]", re.I)
_CLAUSE_NEAR_OPEN_ESC = re.compile(_KW_BOUNDARY + r"near" + _GAP_ESC + r"['\"]", re.I)
#: A character-set introducer or national-string prefix before a value.
_CLAUSE_INTRODUCER = re.compile(r"(_[A-Za-z0-9]{1,64})|[Nn](?=['\"]|\\['\"])")
#: Hex or bit string prefix (X'...' / B'...') accepted in EXECUTE ... USING lists.
_CLAUSE_HEX_BIT_PREFIX = re.compile(r"[XxBb](?=['\"]|\\['\"])")
#: What may follow a literal's closing quote when that quote ends the literal.
_CLAUSE_VALUE_SEPARATORS = ",);"


def _clause_match_name(text, at, limit=256):
    """End index of a plugin or identifier token at *at* (unquoted,
    backtick-quoted with doubled backticks, single/double-quoted with doubled
    or backslash-escaped quotes, doubled-quote dynamic SQL, or repr/JSON
    backslash-escaped quotes), bounded to *limit* chars; else None."""
    size = len(text)
    if at >= size:
        return None
    fast = _CLAUSE_NAME_FAST.match(text, at)
    if fast is not None:
        return fast.end()
    ch = text[at]
    max_end = min(size, at + limit + 4)
    if ch == "`":
        pos = at + 1
        while pos < max_end:
            c = text[pos]
            if c == "\n":
                return None
            if c == "`":
                if pos + 1 < size and text[pos + 1] == "`":
                    pos += 2
                    continue
                return pos + 1
            pos += 1
        return None
    if ch in "'\"":
        # Doubled-quote dynamic SQL plugin name: ''ed25519'' or ""ed25519"".
        if at + 2 < size and text[at + 1] == ch and text[at + 2] != ch and not text[at + 2].isspace():
            pos = at + 2
            while pos < max_end:
                c = text[pos]
                if c == "\n" or c.isspace():
                    break
                if c == ch and pos + 1 < size and text[pos + 1] == ch:
                    if pos + 3 < size and text[pos + 2] == ch and text[pos + 3] == ch:
                        pos += 4
                        continue
                    return pos + 2
                pos += 1
        # Regular single- or double-quoted plugin name (doubled or backslash-escaped quotes).
        nl = text.find("\n", at + 1, max_end)
        end_limit = max_end if nl < 0 else nl
        pos = at + 1
        if "\\" not in text[pos:end_limit]:
            while pos < end_limit:
                found = text.find(ch, pos, end_limit)
                if found < 0:
                    return None
                if found + 1 < size and text[found + 1] == ch:
                    pos = found + 2
                    continue
                return found + 1
            return None
        while pos < end_limit:
            found = text.find(ch, pos, end_limit)
            if found < 0:
                return None
            run = 0
            while found - 1 - run >= at + 1 and text[found - 1 - run] == "\\":
                run += 1
            if run % 2:
                pos = found + 1
                continue
            if found + 1 < size and text[found + 1] == ch:
                pos = found + 2
                continue
            return found + 1
        return None
    if ch == "\\" and at + 1 < size and text[at + 1] in "'\"":
        # Backslash-escaped quoted plugin name in Python repr / JSON:
        # \'ed25519\', \"ed25519\", \'p\'\'q\', \'p\\\'q\'.
        q = text[at + 1]
        pos = at + 2
        while pos < max_end:
            c = text[pos]
            if c == "\n":
                return None
            if c == "\\":
                bs_end = pos
                while bs_end < max_end and text[bs_end] == "\\":
                    bs_end += 1
                if bs_end >= max_end:
                    return None
                run = bs_end - pos
                if bs_end < size and text[bs_end] == q:
                    if run % 2 == 0:
                        return None
                    if run % 4 == 1:
                        if run == 1 and bs_end + 2 < size and text[bs_end + 1] == "\\" and text[bs_end + 2] == q:
                            pos = bs_end + 3
                            continue
                        return bs_end + 1
                    pos = bs_end + 1
                    continue
                pos = bs_end + (1 if bs_end < size and run % 2 == 1 else 0)
                continue
            if c == q:
                return None
            pos += 1
        return None
    ident = _CLAUSE_IDENT_AT.match(text, at)
    return None if ident is None else ident.end()


def _clause_match_name_ends(text, at, limit=256):
    """Tuple of candidate end indices (0, 1 or 2) for a plugin or identifier
    token at *at*. Single- and double-quoted names holding a backslash return
    both NO_BACKSLASH_ESCAPES and backslash-escaping ends so trailing-backslash
    names (``'p\\' BY 'x'``) and escaped quotes (``'p\\'q' BY 'x'``) match."""
    size = len(text)
    if at >= size:
        return ()
    fast = _CLAUSE_NAME_FAST.match(text, at)
    if fast is not None:
        return (fast.end(),)
    ch = text[at]
    if ch not in "'\"":
        end = _clause_match_name(text, at, limit)
        return () if end is None else (end,)
    max_end = min(size, at + limit + 4)
    if at + 2 < size and text[at + 1] == ch and text[at + 2] != ch and not text[at + 2].isspace():
        pos = at + 2
        while pos < max_end:
            c = text[pos]
            if c == "\n" or c.isspace():
                break
            if c == ch and pos + 1 < size and text[pos + 1] == ch:
                if pos + 3 < size and text[pos + 2] == ch and text[pos + 3] == ch:
                    pos += 4
                    continue
                return (pos + 2,)
            pos += 1
    end_nobs = None
    pos = at + 1
    while pos < max_end:
        c = text[pos]
        if c == "\n":
            break
        if c == ch:
            if pos + 1 < size and text[pos + 1] == ch:
                pos += 2
                continue
            end_nobs = pos + 1
            break
        pos += 1
    end_bs = None
    pos = at + 1
    while pos < max_end:
        c = text[pos]
        if c == "\n":
            break
        if c == "\\":
            pos += 2
            continue
        if c == ch:
            if pos + 1 < size and text[pos + 1] == ch:
                pos += 2
                continue
            end_bs = pos + 1
            break
        pos += 1
    if end_nobs is not None and end_bs is not None:
        return (end_nobs,) if end_nobs == end_bs else (end_nobs, end_bs)
    if end_nobs is not None:
        return (end_nobs,)
    if end_bs is not None:
        return (end_bs,)
    return ()


def _clause_after_value(text, end, quote):
    """Index directly after the closing delimiter of a value ending at *end*."""
    size = len(text)
    if end >= size:
        return size
    if len(quote) == 2 and quote[0] == "\\" and not text.startswith(quote, end):
        return end + 1
    return min(size, end + len(quote))


#: Top-level DELIMITER scanner that skips SQL strings and comments linearly.
_CLAUSE_DELIM_SCAN = re.compile(
    r"'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?:'|\Z)"
    r"|\"[^\"\\]*(?:(?:\"\"|\\[\s\S])[^\"\\]*)*(?:\"|\Z)"
    r"|/\*[\s\S]*?(?:\*/|\Z)|--[^\n]*|#[^\n]*"
    r"|^[ \t]*DELIMITER[ \t]+(?P<delim>\S{1,16})", re.I | re.M)


def _build_delimiter_timeline(text, folded=None):
    """Build (offsets, active_delims) for custom DELIMITER directives outside
    strings and comments, resetting to None on ``DELIMITER ;`` (3.7.1, R115a-F6)."""
    if folded is not None:
        if "delimiter" not in folded:
            return (), ()
    elif "delimiter" not in text.lower():
        return (), ()
    offsets, values = [], []
    for match in _CLAUSE_DELIM_SCAN.finditer(text):
        raw = match.group("delim")
        if raw is None:
            continue
        token = raw.strip("'\"`") or raw
        offsets.append(match.end())
        values.append(None if token == ";" else token)
    return offsets, values


class _ClauseGaps(object):
    """Skips whitespace and comments: block comment closes, newlines and
    quotes are indexed lazily once when needed, and every position a skip
    passes through remembers where the skip ended, so keywords that share a
    gap (a long whitespace run or comment chain) scan it once in total."""

    def __init__(self, text, has_backslash=None, folded=None):
        self.text, self.size = text, len(text)
        self.has_backslash = ("\\" in text) if has_backslash is None else has_backslash
        self.folded = folded
        self.space = _CLAUSE_SPACE_ESC if self.has_backslash else _CLAUSE_SPACE
        self._closes = None
        self._newlines = None
        self.quotes = {}
        self.ends = {}
        self.operators = {}
        self.bare = {}
        self.bare_run = (0, 0)
        self.bs_ends = {}
        self.echo_opens = {}
        self._delimiters = None

    @property
    def closes(self):
        if self._closes is None:
            self._closes = array.array("q", (m.start() for m in re.finditer(r"\*/", self.text)))
        return self._closes

    @property
    def newlines(self):
        if self._newlines is None:
            self._newlines = array.array("q", (m.start() for m in re.finditer(r"\n", self.text)))
        return self._newlines

    def skip(self, at):
        text, ends, passed, space_match = self.text, self.ends, [], self.space.match
        while at < self.size:
            known = ends.get(at)
            if known is not None:
                at = known
                break
            passed.append(at)
            space = space_match(text, at)
            if space:
                at = space.end()
            elif text.startswith("/*", at):
                closes = self.closes
                index = bisect.bisect_left(closes, at + 2)
                at = self.size if index == len(closes) else closes[index] + 2
            elif text.startswith("--", at) or text.startswith("#", at):
                newlines = self.newlines
                index = bisect.bisect_left(newlines, at)
                at = self.size if index == len(newlines) else newlines[index] + 1
            else:
                break
        for position in passed:
            ends[position] = at
        return at

    def word(self, at, words):
        """The end of one of *words* at *at* (whole word), else None."""
        for word in words:
            end = at + len(word)
            if (self.text[at:end].upper() == word and
                    (end >= self.size or not (self.text[end].isalnum() or self.text[end] in "_$"))):
                return end
        return None

    def _quote_positions(self, quote):
        positions = self.quotes.get(quote)
        if positions is None:
            positions = self.quotes[quote] = array.array(
                "q", (m.start() for m in re.finditer(re.escape(quote), self.text)))
        return positions

    def has_quote(self, quote, start, end):
        """True when *quote* occurs in text[start:end]."""
        positions = self._quote_positions(quote)
        index = bisect.bisect_left(positions, start)
        return index < len(positions) and positions[index] < end

    def next_quote(self, quote, start):
        """First index >= *start* where *quote* occurs, or -1."""
        positions = self._quote_positions(quote)
        index = bisect.bisect_left(positions, start)
        return positions[index] if index < len(positions) else -1

    def literal_then_operator(self, at, literal_start=None):
        """_literal_then_operator, cached per quote position (O(N) total)."""
        key = (at, literal_start)
        known = self.operators.get(key)
        if known is None:
            known = self.operators[key] = _literal_then_operator(
                self.text, at, literal_start=literal_start, next_quote_fn=self.next_quote)
        return known

    def is_localized_echo_open(self, at):
        """_is_localized_echo_open, cached per quote offset (O(N) total)."""
        known = self.echo_opens.get(at)
        if known is None:
            known = self.echo_opens[at] = _is_localized_echo_open(self.text, at)
        return known

    def backslash_run_end(self, at):
        """First index >= *at* that is not a backslash, memoized for every
        position walked (3.7.1, G4-2)."""
        ends = self.bs_ends
        known = ends.get(at)
        if known is not None:
            return known
        text, size, pos = self.text, self.size, at
        while pos < size and text[pos] == "\\":
            known = ends.get(pos)
            if known is not None:
                pos = known
                break
            pos += 1
        for passed in range(at, pos):
            if passed in ends:
                break
            ends[passed] = pos
        ends[at] = pos
        return pos

    def active_delimiter(self, at):
        """Active custom DELIMITER token at offset *at*, or None for ';'."""
        if self._delimiters is None:
            self._delimiters = _build_delimiter_timeline(self.text, self.folded)
        offsets, values = self._delimiters
        if not offsets:
            return None
        index = bisect.bisect_right(offsets, at) - 1
        return values[index] if index >= 0 else None

    def separator_after(self, at):
        """True when the character after *at* ends a literal: none, white
        space, a comma, a closing parenthesis or a semicolon. An escaped
        \\n/\\t/\\r in repr or JSON text is not a separator here: reading it
        as one would end a value early (3.7.1: N9), so it reads as more value."""
        after = at + 1
        return after >= self.size or self.text[after].isspace() or self.text[after] in _CLAUSE_VALUE_SEPARATORS


def _phantom_escaped_break_blocked(text, opener_at, quote, escaped=False, echo_open_fn=None):
    """True when a quote of *quote*'s kind (or an echo opener) is already open
    in the 256-char walk before *opener_at*, so an escaped line break right
    before *opener_at* cannot treat it as a fresh literal opener (G4-4)."""
    start = max(0, opener_at - 256)
    in_quote = False
    in_echo = False
    i = start
    if escaped:
        while i < opener_at:
            c = text[i]
            if c == "\n":
                in_echo = False
                i += 1
                continue
            if c == "\\" and i + 1 < opener_at:
                nxt = text[i + 1]
                if nxt == quote:
                    if not in_quote and i >= 5 and text[i - 5:i].lower() == "near ":
                        in_echo = True
                        i += 2
                        continue
                    in_quote = not in_quote
                elif not in_quote and nxt in ("n", "r"):
                    in_echo = False
                i += 2
                continue
            i += 1
        return in_quote or in_echo
    while i < opener_at:
        c = text[i]
        if in_quote:
            if c == "\\" and i + 1 < opener_at:
                i += 2
                continue
            if c == quote:
                if i + 1 < opener_at and text[i + 1] == quote:
                    i += 2
                    continue
                in_quote = False
            i += 1
            continue
        if c == "\n":
            in_echo = False
            i += 1
            continue
        if text.startswith("/*", i):
            end_c = text.find("*/", i + 2, opener_at)
            if end_c < 0:
                return True
            i = end_c + 2
            continue
        if (text.startswith("#", i)
                or (text.startswith("--", i) and (i + 2 >= opener_at or text[i + 2].isspace()))):
            nl = text.find("\n", i + 2, opener_at)
            esc_nl = text.find("\\n", i + 2, opener_at)
            if nl < 0 and esc_nl < 0:
                return in_echo
            end_l = nl if esc_nl < 0 else (esc_nl + 2 if nl < 0 else min(nl, esc_nl + 2))
            i = end_l
            continue
        if c == "`":
            end_bt = i + 1
            while end_bt < opener_at:
                if text[end_bt] == "`":
                    if end_bt + 1 < opener_at and text[end_bt + 1] == "`":
                        end_bt += 2
                        continue
                    break
                end_bt += 1
            if end_bt >= opener_at:
                return True
            i = end_bt + 1
            continue
        if c == quote:
            is_echo = _is_localized_echo_open(text, i) if echo_open_fn is None else echo_open_fn(i)
            if is_echo:
                in_echo = True
                i += 1
                continue
            if i + 1 < opener_at and text[i + 1] == quote:
                if (i + 2 < opener_at and not text[i + 2].isspace()
                        and text[i + 2] not in _CLAUSE_VALUE_SEPARATORS and text[i + 2] != quote):
                    in_quote = True
                i += 2
                continue
            in_quote = True
        i += 1
    return in_quote or in_echo


def _phantom_value(gaps, keyword_start, value_at):
    """True when the quote at *value_at* follows its keyword with nothing
    between, a separator or expression operator follows it, and the keyword
    itself starts right after the same quote: the words are text inside a
    literal ('password=', 'identified by'), and the quote is that literal's
    end, not a value opener. Text glued after the quote (PASSWORD followed by
    'x) is a value."""
    text = gaps.text
    if text[value_at] == "\\" and value_at + 1 < gaps.size and text[value_at + 1] in "'\"":
        quote = text[value_at + 1]
        if not gaps.separator_after(value_at + 1) or gaps.has_quote(quote, keyword_start, value_at):
            return False
        before = keyword_start - 1
        while before >= 0 and keyword_start - before < 256 and (text[before].isalnum() or text[before] in "_ $@.=%-"):
            before -= 1
        if before < 1 or text[before] != quote or text[before - 1] != "\\":
            return False
        return (before - 1 == 0 or text[before - 2] in " \t\r\n(,="
                or (gaps.has_backslash and before - 1 >= 2 and text[before - 3:before - 1] in ("\\n", "\\t", "\\r")
                    and not _phantom_escaped_break_blocked(
                        text, before - 1, quote, escaped=True, echo_open_fn=gaps.is_localized_echo_open)))
    quote = text[value_at]
    if quote not in "'\"":
        return False
    separated = gaps.separator_after(value_at)
    if gaps.has_quote(quote, keyword_start, value_at):
        return False
    before = keyword_start - 1
    while before >= 0 and keyword_start - before < 256 and (text[before].isalnum() or text[before] in "_ $@.=%-"):
        before -= 1
    if before < 0 or text[before] != quote:
        return False
    operator = False
    if not separated:
        if gaps.is_localized_echo_open(before):
            return False
        operator = gaps.literal_then_operator(value_at, literal_start=before)
        if not operator:
            return False
    # An opening quote follows a separator or the start; a quote right after
    # a value's last character closes that value instead ('[redacted]'SET).
    return (before == 0 or text[before - 1] in " \t\r\n(,="
            or (gaps.has_backslash and before >= 2 and text[before - 2:before] in ("\\n", "\\t", "\\r")
                and not _phantom_escaped_break_blocked(
                    text, before, quote, escaped=False, echo_open_fn=gaps.is_localized_echo_open)))


def _comment_closes_literal_clause(gaps, keyword_start, quote_at):
    """True in the clause pass when a bare PASSWORD word sits inside a closed
    prose literal followed by a block comment and the literal's closing quote
    ('my password /* temp */', 'reset password /* c */' AS a; 3.7.1, K2)."""
    text = gaps.text
    if quote_at >= gaps.size or text[quote_at] not in "'\"":
        return False
    quote = text[quote_at]
    if not gaps.separator_after(quote_at) or gaps.has_quote(quote, keyword_start, quote_at):
        return False
    # A block comment must end directly before the closing quote (spaces ok).
    at = quote_at - 1
    while at > keyword_start and text[at].isspace():
        at -= 1
    if at - 1 <= keyword_start or text[at - 1:at + 1] != "*/":
        return False
    # Walk back from keyword_start to the literal's opening quote.
    before = keyword_start - 1
    while before >= 0 and keyword_start - before < 256 and (text[before].isalnum() or text[before] in "_ $@.=%-"):
        before -= 1
    if before < 0 or text[before] != quote:
        return False
    if not (before == 0 or text[before - 1] in " \t\r\n(,="):
        return False
    if gaps.is_localized_echo_open(before):
        return False
    return _COMMENT_RULE_VERBS.search(text, max(0, quote_at - 512), quote_at) is None


def _clause_quote(gaps, at, allow_hex_bit=False, allow_backtick=False):
    """(quote, quote position, value start) when a quoted value opens at
    *at*, else None. An introducer (N or _charset, plus X/B when
    *allow_hex_bit* is True) before the quote is skipped. Two quotes followed
    by more text are a doubled quote inside dynamic SQL, whatever follows
    them (a value may start with #, -- or /*: 3.7.1, N9); walkers that
    continue past a value also try the empty-literal reading through
    _clause_empty_resume. One backslash before a quote (\\' or \\") opens an
    escaped literal in repr/JSON text; two or more backslashes before a quote
    (\\\\' or \\\\\\') open a value at the quote (3.7.1, K1c / R115a-F6).
    Backticks open a value only when *allow_backtick* is True."""
    text = gaps.text
    if at >= gaps.size:
        return None
    ch = text[at]
    if allow_backtick and ch == "`":
        return "`", at, at + 1
    if ch not in "'\"\\":
        if ch in "_Nn" or (allow_hex_bit and ch in "XxBb"):
            introducer = _CLAUSE_INTRODUCER.match(text, at)
            if introducer:
                cand = gaps.skip(introducer.end()) if introducer.group(1) else introducer.end()
                if introducer.group(1) and cand < gaps.size and text[cand] in ("XxBbNn" if allow_hex_bit else "Nn"):
                    if cand + 1 < gaps.size and (
                            text[cand + 1] in "'\"" or text[cand + 1] == "\\"):
                        cand += 1
                if cand < gaps.size and (text[cand] in "'\"" or text[cand] == "\\"):
                    at = cand
                    ch = text[at]
                else:
                    return None
            elif allow_hex_bit:
                hb = _CLAUSE_HEX_BIT_PREFIX.match(text, at)
                if hb is not None:
                    at = hb.end()
                    ch = text[at]
                else:
                    return None
            else:
                return None
        else:
            return None
    if ch == "\\":
        escaped = gaps.backslash_run_end(at)
        if escaped < gaps.size and text[escaped] in "'\"":
            if escaped - at == 1:
                return text[at:at + 2], at, at + 2
            return text[escaped], escaped, escaped + 1
        return None
    quote = ch
    if text.startswith(quote, at + 1) and not gaps.separator_after(at + 1) and not text.startswith(quote, at + 2):
        return quote * 2, at, at + 2
    return quote, at, at + 1


#: An unquoted token where a credential literal belongs (3.7.1, N2): the server
#: rejects most unquoted forms, but a stored copy keeps what was typed.
_CLAUSE_BARE_TOKEN = re.compile(r"[^\s,;()'\"`]+")
#: Replication options whose value is always a string literal.
_CLAUSE_BARE_PASSWORD_OPTIONS = frozenset(("SOURCE_PASSWORD", "MASTER_PASSWORD"))
#: Host part after '@' in SET PASSWORD FOR user@host (quoted or bare).
_CLAUSE_HOST_AT = re.compile(r"[A-Za-z0-9_$.%:\[\]-]{1,256}")
#: Blank strings and comments when checking statement heads for bare PASSWORD.
_CLAUSE_HEAD_BLANK = re.compile(
    r"'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?:'|\Z)"
    r"|\"[^\"\\]*(?:(?:\"\"|\\[\s\S])[^\"\\]*)*(?:\"|\Z)"
    r"|/\*[\s\S]*?(?:\*/|\Z)|--[^\n]*|#[^\n]*")
_CLAUSE_HEAD_SET_STMT = re.compile(r"(?is)^SET\s+STATEMENT\b[\s\S]*?\bFOR\b\s*")
_CLAUSE_HEAD_COMPOUND = re.compile(r"(?is)^(?:BEGIN(?:\s+NOT\s+ATOMIC)?|THEN|ELSE|DO)\b\s*")
_CLAUSE_CALL_SCAN = re.compile(
    r"'[^'\\]*(?:(?:''|\\[\s\S])[^'\\]*)*(?:'|\Z)"
    r"|\"[^\"\\]*(?:(?:\"\"|\\[\s\S])[^\"\\]*)*(?:\"|\Z)"
    r"|`[^`]*(?:``[^`]*)*(?:`|\Z)"
    r"|/\*[\s\S]*?(?:\*/|\Z)|--[^\n]*|#[^\n]*"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<punct>[();])")
_CLAUSE_GLUED_G = re.compile(r"\\[Gg](?=\s|\Z)")
#: An account's host after a quoted user name: '...'@'host', '...'@host.
_GLUED_ACCOUNT_HOST = re.compile(r"@(?:['\"`]|[A-Za-z0-9_.%:\[\]-]{1,255}(?![^\s,;)=]))")


def _clause_bare(gaps, at, skip_calls=False):
    """("", start) when an unquoted token that is not RANDOM/DEFAULT, an
    already-hidden marker, a 2-character mysql client command (\\G/\\g), or
    (when *skip_calls* is True) a function call starts at *at*. None else."""
    cached = gaps.bare.get(at)
    if cached is not None:
        end, is_call = cached
        if end < 0 or (skip_calls and is_call):
            return None
        return "", at
    text = gaps.text
    run_start, run_end = gaps.bare_run
    if run_start <= at < run_end:
        end = run_end
    else:
        token = _CLAUSE_BARE_TOKEN.match(text, at)
        if token is None:
            gaps.bare[at] = (-1, False)
            return None
        end = token.end()
        gaps.bare_run = (at, end)
    if ((end - at in (6, 7) and text[at:end].upper() in ("RANDOM", "DEFAULT"))
            or text.startswith(REDACTED, at)
            or (end - at == 2 and text[at] == "\\" and text[at + 1] in "Ggqcrhp#?.!CdDeEhHnNoOpPRsStTuUwW")):
        gaps.bare[at] = (-1, False)
        return None
    is_call = text.startswith("(", gaps.skip(end))
    gaps.bare[at] = (end, is_call)
    if skip_calls and is_call:
        return None
    return "", at


def _clause_account_end(gaps, at):
    """Offset of '=' or ':=' after an account (name, optional @ host, or
    CURRENT_USER()) starting at *at*, or -1 (3.7.1, R115a-F5)."""
    text = gaps.text
    at = gaps.skip(at)
    if at >= gaps.size:
        return -1
    name_end = _clause_match_name(text, at)
    if name_end is None:
        return -1
    word = text[at:name_end].upper()
    at = gaps.skip(name_end)
    if word == "CURRENT_USER" and text.startswith("(", at):
        close = gaps.skip(at + 1)
        if not text.startswith(")", close):
            return -1
        at = gaps.skip(close + 1)
    elif text.startswith("@", at):
        host_at = gaps.skip(at + 1)
        if host_at >= gaps.size:
            return -1
        if text[host_at] in "'\"`":
            host_end = _clause_match_name(text, host_at)
        else:
            host_m = _CLAUSE_HOST_AT.match(text, host_at)
            host_end = None if host_m is None else host_m.end()
        if host_end is None:
            return -1
        at = gaps.skip(host_end)
    if text.startswith(":=", at) or text.startswith("=", at):
        return at
    return -1


def _clause_bare_password_head(gaps, keyword_start):
    """'SET' for a SET PASSWORD statement, 'START' for START REPLICA/SLAVE/
    GROUP_REPLICATION ... PASSWORD = ..., or None (3.7.1, R115a-F5 / R115b-F3 /
    R115b-F4). Strips comments and strings before searching for statement
    boundaries (';', active DELIMITER, \\G/\\g, BEGIN [NOT ATOMIC], SET
    STATEMENT ... FOR)."""
    text = gaps.text
    window = max(0, keyword_start - 512)
    blanked = _CLAUSE_HEAD_BLANK.sub(" ", text[window:keyword_start])
    cut = -1
    semi = blanked.rfind(";")
    if semi >= 0:
        cut = semi + 1
    delim = gaps.active_delimiter(keyword_start)
    if delim:
        dpos = blanked.rfind(delim)
        if dpos >= 0:
            cut = max(cut, dpos + len(delim))
    for gmatch in _CLAUSE_GLUED_G.finditer(blanked):
        cut = max(cut, gmatch.end())
    if cut < 0:
        if window > 0:
            return None
        cut = 0
    head = blanked[cut:].strip()
    for _ in range(4):
        m = _CLAUSE_HEAD_COMPOUND.match(head) or _CLAUSE_HEAD_SET_STMT.match(head)
        if m is None:
            break
        head = head[m.end():].strip()
    norm = " ".join(head.upper().split())
    if norm == "SET":
        return "SET"
    if norm.startswith(("START REPLICA", "START SLAVE", "START GROUP_REPLICATION")):
        return "START"
    return None


def _clause_in_call(gaps, pos, names):
    """True when *pos* lies inside an unclosed call whose name is in *names*
    (within 512 chars, skipping strings and comments)."""
    text = gaps.text
    window = max(0, pos - 512)
    stack = []
    last_word = ""
    for match in _CLAUSE_CALL_SCAN.finditer(text, window, pos):
        grp = match.lastgroup
        if grp == "word":
            last_word = match.group(0).upper()
        elif grp == "punct":
            ch = match.group(0)
            if ch == "(":
                stack.append(last_word)
                last_word = ""
            elif ch == ")":
                if stack:
                    stack.pop()
                last_word = ""
            elif ch == ";":
                if not stack:
                    stack.clear()
                last_word = ""
        else:
            last_word = ""
    return any(name in names for name in stack)


def _clause_literal_open_for_phantom(text, keyword_start, close_quote_at):
    """Index of the opening quote of the literal closed at *close_quote_at*,
    or *keyword_start* when not found within 256 chars."""
    if close_quote_at >= len(text) or text[close_quote_at] not in "'\"":
        return keyword_start
    quote = text[close_quote_at]
    before = keyword_start - 1
    while before >= 0 and keyword_start - before < 256:
        if text[before] == quote:
            return before
        before -= 1
    return keyword_start


def _clause_concat_operand(gaps, kw_start, at, value_ends, visited_concat, visited_parens, spans):
    """Consume one operand of a dynamic-SQL ``||`` or CONCAT(...) expression,
    hiding every quoted string and hex/bit literal while leaving bare
    identifiers and @vars intact. Memoized in *visited_concat* (O(N) total)."""
    text = gaps.text
    if at >= gaps.size or at in visited_concat:
        return None
    visited_concat.add(at)
    if text[at] in "+-~!":
        at = gaps.skip(at + 1)
        if at >= gaps.size or at in visited_concat:
            return None
        visited_concat.add(at)
    opened = _clause_quote(gaps, at, allow_hex_bit=True)
    if opened is not None:
        quote, _, val_start = opened
        end = value_ends.get((val_start, quote))
        if end is None:
            end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
        if not (end - val_start == len(REDACTED) and text.startswith(REDACTED, val_start)):
            spans.append((val_start, end))
        return _clause_skip_collate(gaps, _clause_after_value(text, end, quote))
    hex_m = _CLAUSE_HEX_BIT.match(text, at)
    if hex_m is None and text[at] == "_":
        cs = _CLAUSE_CHARSET.match(text, at)
        if cs is not None:
            hex_m = _CLAUSE_HEX_BIT.match(text, gaps.skip(cs.end()))
    if hex_m is not None:
        spans.append((hex_m.start(), hex_m.end()))
        return _clause_skip_collate(gaps, hex_m.end())
    if text.startswith(REDACTED, at):
        return at + len(REDACTED)
    if text[at] == "@":
        p = at + (2 if text.startswith("@@", at) else 1)
        atom = _CLAUSE_USING_ATOM.match(text, p)
        if atom is not None:
            return atom.end()
        name_end = _clause_match_name(text, p)
        return name_end
    if text[at] == "(":
        return _clause_execute_parens(gaps, kw_start, at, value_ends, visited_parens, spans)
    if text[at] == "`":
        return _clause_match_name(text, at)
    num = _CLAUSE_NUMBER.match(text, at)
    if num is not None:
        return num.end()
    atom = _CLAUSE_USING_ATOM.match(text, at)
    if atom is None:
        return None
    end = atom.end()
    after_atom = gaps.skip(end)
    if text.startswith("(", after_atom):
        return _clause_execute_parens(gaps, kw_start, after_atom, value_ends, visited_parens, spans)
    return end


def _clause_concat_tail_spans(gaps, kw_start, close_quote_at, value_ends,
                              visited_concat, visited_parens, visited_adj, spans,
                              has_concat=False):
    """Hide credential values joined onto a literal ending in a credential
    keyword via implicit adjacent literals ('... BY' 'x'), spaced or glued
    ``||`` chains ('... BY'||CHAR(39)||'x', '... BY'||' '||'x', '... BY' ||
    'x'), or remaining arguments of an enclosing CONCAT/CONCAT_WS call
    (3.7.1, K3 / N1 / R115a-F3 / R115b-F2 / R115a-F6). Strictly O(N) via
    *visited_concat*, *visited_parens* and *visited_adj*."""
    text = gaps.text
    size = gaps.size
    q_step = 2 if (close_quote_at < size and text[close_quote_at] == "\\") else 1
    pos = close_quote_at + q_step
    # 1. Implicit adjacent string literals: 'ALTER USER u IDENTIFIED BY' 'S3cr3t'.
    pos = _clause_adjacent_literals(gaps, pos, value_ends, visited_adj, spans)
    # 2. Spaced or glued || concatenation chains (and adjacent literals in them).
    nxt = gaps.skip(pos)
    while nxt < size and text.startswith("||", nxt):
        if nxt in visited_concat:
            break
        visited_concat.add(nxt)
        op_at = gaps.skip(nxt + 2)
        op_end = _clause_concat_operand(
            gaps, kw_start, op_at, value_ends, visited_concat, visited_parens, spans)
        if op_end is None or op_end <= op_at:
            break
        op_end = _clause_adjacent_literals(gaps, op_end, value_ends, visited_adj, spans)
        pos = op_end
        nxt = gaps.skip(pos)
    # 3. Remaining arguments of an enclosing CONCAT(...) or CONCAT_WS(...) call.
    if has_concat and nxt < size and text[nxt] == ",":
        lit_open = _clause_literal_open_for_phantom(text, kw_start, close_quote_at)
        if _clause_in_call(gaps, lit_open, ("CONCAT", "CONCAT_WS")):
            arg_at = gaps.skip(nxt + 1)
            while arg_at < size and arg_at not in visited_concat:
                if text[arg_at] in ");":
                    break
                # Walk one argument (including nested || and adjacent literals).
                op_end = _clause_concat_operand(
                    gaps, kw_start, arg_at, value_ends, visited_concat, visited_parens, spans)
                if op_end is None or op_end <= arg_at:
                    break
                op_end = _clause_adjacent_literals(gaps, op_end, value_ends, visited_adj, spans)
                after = gaps.skip(op_end)
                while after < size and text.startswith("||", after):
                    if after in visited_concat:
                        break
                    visited_concat.add(after)
                    next_op = gaps.skip(after + 2)
                    next_end = _clause_concat_operand(
                        gaps, kw_start, next_op, value_ends, visited_concat, visited_parens, spans)
                    if next_end is None or next_end <= next_op:
                        break
                    next_end = _clause_adjacent_literals(gaps, next_end, value_ends, visited_adj, spans)
                    after = gaps.skip(next_end)
                if after < size and text[after] == ",":
                    arg_at = gaps.skip(after + 1)
                else:
                    break


def _clause_empty_resume(quote, quote_at):
    """The second reading of a doubled-quote opener: an empty literal ('')
    glued to what follows (USING''/**/OR ...). Walkers hide the doubled
    reading's value and also continue from here, so both readings are
    covered (hide more when the boundary is ambiguous). None for other quotes."""
    if len(quote) == 2 and quote[0] == quote[1]:
        return quote_at + 2
    return None


def _is_phantom_after_keyword(gaps, keyword_start, quote_at):
    """True when *quote_at* ends a string literal that opened before
    *keyword_start*, rather than opening a credential value."""
    if not _phantom_value(gaps, keyword_start, quote_at):
        return False
    # After white space or a comment the quote is usually a value (a
    # server echo near 'IDENTIFIED BY 'x''); it ends the literal only when
    # a comma, parenthesis, semicolon or the end follows it, as in
    # CONCAT('ALTER USER u IDENTIFIED BY ', QUOTE(@pw)).
    spaced = (gaps.text[quote_at - 1:quote_at] in (" ", "\t", "\n", "\r", "/")
              or (gaps.has_backslash and quote_at >= 2
                  and gaps.text[quote_at - 2:quote_at] in ("\\n", "\\t", "\\r")))
    step = 2 if gaps.text[quote_at] == "\\" else 1
    after = quote_at + step
    return not spaced or after >= gaps.size or gaps.text[after] in _CLAUSE_VALUE_SEPARATORS


def _clause_echo_quote_opener(text, at):
    """True when text[at] is a single quote that opens a server syntax-error
    echo in any MySQL or MariaDB lc_messages locale: preceded by start of text,
    white space, '(' (Korean) or a non-ASCII character (Chinese)."""
    if at < 0 or text[at] != "'":
        return False
    if at == 0:
        return True
    prev = text[at - 1]
    return prev.isspace() or prev == "(" or not prev.isascii()


def _clause_skip_using_value(gaps, val_at, limit):
    """Skip one USING or AS value (optional PASSWORD[(], quoted string or
    unquoted atom) within text[:limit]; returns the index after it or None."""
    if val_at >= limit or val_at >= gaps.size:
        return None
    text = gaps.text
    after_pw = gaps.word(val_at, ("PASSWORD",))
    has_paren = False
    if after_pw is not None and after_pw <= limit:
        val_at = gaps.skip(after_pw)
        if text.startswith("(", val_at):
            has_paren = True
            val_at = gaps.skip(val_at + 1)
    opened = _clause_quote(gaps, val_at)
    if opened is not None and opened[1] < limit:
        quote, _, val_start = opened
        # Slice only the bounded window [val_start:limit] so an unclosed quote
        # cannot scan past *limit*.
        sub = text[val_start:limit]
        rel_end = _clause_value_end(sub, 0, quote)
        at = val_start + _clause_after_value(sub, rel_end, quote)
        if rel_end >= len(sub) or at > limit:
            return None
        if has_paren:
            at = gaps.skip(at)
            if text.startswith(")", at):
                at += 1
        return at
    if has_paren:
        close = text.find(")", val_at, min(limit, val_at + 256))
        return None if close < 0 else close + 1
    if gaps.word(val_at, ("OR",)) is None:
        token = _CLAUSE_USING_ATOM.match(text, val_at)
        return None if (token is None or token.end() > limit) else token.end()
    return val_at


def _clause_echo_walk_to(gaps, pos, target, allow_leading_clause=False):
    """(matched, used_or) when text[pos:target] is a server-echo prefix right
    before USING at *target*: empty, [OR|VIA|WITH] plugin, IMMEDIATE|FOR expr,
    or a chain of plugin [USING|AS value] OR ... links. Bounded to *target* (O(target-pos))."""
    if pos == target:
        return True, False
    if pos > target or pos >= gaps.size:
        return False, False
    text = gaps.text
    used_or = False
    if allow_leading_clause:
        after_kw = gaps.word(pos, ("USING", "AS"))
        if after_kw is not None and after_kw <= target:
            next_pos = _clause_skip_using_value(gaps, gaps.skip(after_kw), target)
            if next_pos is None:
                return False, False
            next_pos = gaps.skip(next_pos)
            after_or = gaps.word(next_pos, ("OR",))
            if after_or is None or after_or > target:
                return False, False
            used_or = True
            pos = gaps.skip(after_or)
        elif text.startswith("(", pos):
            inner = gaps.skip(pos + 1)
            next_pos = _clause_skip_using_value(gaps, inner, target)
            if next_pos is None:
                return False, False
            after_val = gaps.skip(next_pos)
            if not text.startswith(")", after_val):
                return False, False
            after_or = gaps.word(gaps.skip(after_val + 1), ("OR",))
            if after_or is None or after_or > target:
                return False, False
            used_or = True
            pos = gaps.skip(after_or)
        elif text.startswith(")", pos):
            next_pos = gaps.skip(pos + 1)
            after_or = gaps.word(next_pos, ("OR",))
            if after_or is None or after_or > target:
                return False, False
            used_or = True
            pos = gaps.skip(after_or)
        elif text[pos] in "'\"@" or text[pos:pos + 2] in ("\\'", '\\"'):
            next_pos = _clause_skip_using_value(gaps, pos, target)
            if next_pos is not None:
                after_val = gaps.skip(next_pos)
                if text.startswith(")", after_val):
                    after_val = gaps.skip(after_val + 1)
                after_or = gaps.word(after_val, ("OR",))
                if after_or is not None and after_or <= target:
                    used_or = True
                    pos = gaps.skip(after_or)
        if pos >= target or pos >= gaps.size:
            return pos == target, used_or
    after_imm = gaps.word(pos, ("IMMEDIATE", "FOR"))
    if after_imm is not None and after_imm <= target:
        pos = gaps.skip(after_imm)
        if pos < target:
            next_pos = _clause_skip_using_value(gaps, pos, target)
            if next_pos is not None and next_pos > pos:
                pos = gaps.skip(next_pos)
                while pos < target and pos < gaps.size:
                    if text.startswith("||", pos):
                        pos = gaps.skip(pos + 2)
                    elif text.startswith("+", pos):
                        pos = gaps.skip(pos + 1)
                    elif _clause_quote(gaps, pos) is None:
                        break
                    next_pos = _clause_skip_using_value(gaps, pos, target)
                    if next_pos is None or next_pos <= pos:
                        return False, False
                    pos = gaps.skip(next_pos)
                if pos == target:
                    return True, "IMMEDIATE"
        return False, False
    after_lead = gaps.word(pos, ("OR", "VIA", "WITH"))
    if after_lead is not None and after_lead <= target:
        if text[pos:after_lead].upper() == "OR":
            used_or = True
        pos = gaps.skip(after_lead)
    while pos < target and pos < gaps.size:
        name_end = _clause_match_name(text, pos, limit=min(256, target - pos))
        if name_end is None or name_end > target or name_end <= pos:
            return False, False
        pos = gaps.skip(name_end)
        if pos == target:
            return True, used_or
        if pos > target or pos >= gaps.size:
            return False, False
        after_clause = gaps.word(pos, ("USING", "AS"))
        if after_clause is not None and after_clause <= target:
            next_pos = _clause_skip_using_value(gaps, gaps.skip(after_clause), target)
            if next_pos is None or next_pos <= pos:
                return False, False
            pos = gaps.skip(next_pos)
            if pos > target or pos >= gaps.size:
                return False, False
        after_or = gaps.word(pos, ("OR",))
        if after_or is None or after_or > target:
            return False, False
        used_or = True
        pos = gaps.skip(after_or)
    return pos == target, used_or


def _clause_echo_using_ok(gaps, kw_start, val_quote, comma=False):
    """0 when USING at *kw_start* is not in a server syntax-error echo; 1 when
    it is anchored inside an auth-chain or bare echo (English/TiDB near '...',
    or any localized echo such as German bei '...' or Chinese 附近'...'), and
    2 when it follows IMMEDIATE/FOR expr inside an echo (so comma-separated
    EXECUTE IMMEDIATE / OPEN FOR parameter literals are also hidden). With
    *comma* (the caller only acts on 2) the walk runs only when the window
    holds IMMEDIATE or FOR, which 2 requires (3.7.1: N12)."""
    text = gaps.text
    win_start = max(0, kw_start - 300)
    window = text[win_start:kw_start]
    window_lower = window.lower()
    if comma and "immediate" not in window_lower and "for" not in window_lower:
        return 0
    if _clause_echo_quote_opener(text, kw_start - 1):
        return 1
    if "near" in window_lower:
        near_pat = _CLAUSE_NEAR_OPEN_ESC if gaps.has_backslash else _CLAUSE_NEAR_OPEN
        last_near = None
        for match in near_pat.finditer(window):
            last_near = match
        if last_near is not None:
            pos = gaps.skip(win_start + last_near.end())
            ok, used_or = _clause_echo_walk_to(gaps, pos, kw_start, allow_leading_clause=True)
            if ok:
                return 2 if used_or == "IMMEDIATE" else 1
    has_error_hint = "1064" in window or "error" in window_lower
    search_end = kw_start
    checked = 0
    while checked < 4:
        q = text.rfind("'", win_start, search_end)
        if q < 0:
            break
        search_end = q
        if not _clause_echo_quote_opener(text, q):
            continue
        if q + 1 >= kw_start or text[q + 1].isspace():
            continue
        checked += 1
        if text[q + 1] == "'" and gaps.separator_after(q + 1):
            continue
        ok, used_or = _clause_echo_walk_to(gaps, q + 1, kw_start, allow_leading_clause=True)
        if ok and (used_or or val_quote == "'" or has_error_hint):
            return 2 if used_or == "IMMEDIATE" else 1
    return 0


def _clause_echo_keyword_open(gaps, kw_start):
    """True when VIA or WITH at *kw_start* directly opens a server syntax-error
    echo (after near '...' / near "..." or after an opening single quote inside
    an error message)."""
    if kw_start <= 0:
        return False
    text = gaps.text
    win_start = max(0, kw_start - 300)
    window = text[win_start:kw_start]
    window_lower = window.lower()
    if _clause_echo_quote_opener(text, kw_start - 1) and ("1064" in window or "error" in window_lower):
        return True
    if "near" in window_lower:
        near_pat = _CLAUSE_NEAR_OPEN_ESC if gaps.has_backslash else _CLAUSE_NEAR_OPEN
        last_near = None
        for match in near_pat.finditer(window):
            last_near = match
        if last_near is not None and gaps.skip(win_start + last_near.end()) == kw_start:
            return True
    return False


def _clause_via_values(gaps, keyword, value_ends, visited_or, start=None, allow_or=None,
                       words=("USING",), first_words=None, continue_or_words=None, keyword_start=None,
                       adj_ends=None):
    """All (quote, value_start) credentials in an authentication chain:
    IDENTIFIED VIA|WITH plugin [USING|AS|BY ...] [OR plugin [USING|AS ...]]*,
    or standalone VIA|WITH plugin USING ... (continuing across OR once a value
    is accepted). Each OR position is walked at most once across the input so
    chained clauses stay linear."""
    text = gaps.text
    kw_start = keyword.start() if keyword_start is None else keyword_start
    if allow_or is None:
        allow_or = keyword.group(0).upper() == "VIA"
    start_at = gaps.skip(keyword.end() if start is None else start)
    found = []
    work = [(start_at, True, allow_or, words)]
    while work:
        link_at, is_first, can_or, cur_words = work.pop()
        name_ends = _clause_match_name_ends(text, link_at)
        if not name_ends:
            continue
        branch_words = first_words if (is_first and first_words is not None) else cur_words
        for name_end in name_ends:
            at = gaps.skip(name_end)
            after_using = gaps.word(at, branch_words)
            matched_value = False
            branch_can_or = can_or
            branch_next_words = cur_words
            resumes = []
            if after_using is not None:
                matched_kw = text[at:after_using].upper()
                val_at = gaps.skip(after_using)
                after_pw = gaps.word(val_at, ("PASSWORD",))
                has_paren = False
                if after_pw is not None:
                    val_at = gaps.skip(after_pw)
                    if text.startswith("(", val_at):
                        has_paren = True
                        val_at = gaps.skip(val_at + 1)
                allow_literal_extra = (matched_kw in ("BY", "AS") and not has_paren)
                opened = _clause_quote(gaps, val_at, allow_backtick=allow_literal_extra)
                if opened is not None:
                    quote, quote_at, val_start = opened
                    if _is_phantom_after_keyword(gaps, kw_start, quote_at):
                        found.append(("phantom", quote_at))
                        continue
                    found.append((quote, val_start))
                    matched_value = True
                    end = value_ends.get((val_start, quote))
                    if end is None:
                        end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
                    at = _clause_after_value(text, end, quote)
                    adj_passed = []
                    while at < gaps.size:
                        adj_at = gaps.skip(at)
                        if adj_at <= at or adj_at >= gaps.size or text[adj_at] not in "'\"\\":
                            break
                        if adj_ends is not None and adj_at in adj_ends:
                            at = adj_ends[adj_at]
                            break
                        adj = _clause_quote(gaps, adj_at, allow_hex_bit=False)
                        if adj is None or adj[1] != adj_at:
                            break
                        q2, _, val_start2 = adj
                        found.append((q2, val_start2))
                        end2 = value_ends.get((val_start2, q2))
                        if end2 is None:
                            end2 = value_ends[(val_start2, q2)] = _clause_value_end(text, val_start2, q2, value_ends)
                        adj_passed.append(adj_at)
                        at = _clause_after_value(text, end2, q2)
                    if adj_ends is not None and adj_passed:
                        for p in adj_passed:
                            adj_ends[p] = at
                    if has_paren:
                        at = gaps.skip(at)
                        if text.startswith(")", at):
                            at += 1
                    empty_at = _clause_empty_resume(quote, quote_at)
                    if empty_at is not None:
                        resumes.append(gaps.skip(empty_at))
                else:
                    # Non-quoted USING/AS/BY value: unquoted BY/AS secrets are
                    # hidden (3.7.1, N2); USING @hash, PASSWORD(@pw), or an
                    # existing [redacted] marker are stepped past so OR links stay visible.
                    if text.startswith(REDACTED, val_at):
                        at = val_at + len(REDACTED)
                        if at < gaps.size and text[at] in "'\"":
                            q_char = text[at]
                            end = value_ends.get((at + 1, q_char))
                            if end is None:
                                end = value_ends[(at + 1, q_char)] = _clause_value_end(text, at + 1, q_char, value_ends)
                            at = end + 1 if end < gaps.size else gaps.size
                        at = gaps.skip(at)
                        if text.startswith(")", at):
                            at += 1
                    elif allow_literal_extra and gaps.word(val_at, ("OR",)) is None:
                        bare = _clause_bare(gaps, val_at, skip_calls=False)
                        if bare is not None:
                            found.append(bare)
                            matched_value = True
                            at = gaps.bare[bare[1]][0]
                        else:
                            token = _CLAUSE_USING_ATOM.match(text, val_at)
                            if token is None:
                                continue
                            at = token.end()
                    elif has_paren:
                        close = text.find(")", val_at, min(gaps.size, val_at + 256))
                        if close < 0:
                            continue
                        at = close + 1
                    elif gaps.word(val_at, ("OR",)) is None:
                        token = _CLAUSE_USING_ATOM.match(text, val_at)
                        if token is None:
                            continue
                        at = token.end()
                    else:
                        at = val_at
                at = gaps.skip(at)
            if not branch_can_or:
                if matched_value and continue_or_words is not None:
                    branch_can_or = True
                    branch_next_words = continue_or_words
                else:
                    continue
            for resume_at in [at] + resumes:
                after_or = gaps.word(resume_at, ("OR",))
                if after_or is None or after_or in visited_or:
                    continue
                visited_or.add(after_or)
                work.append((gaps.skip(after_or), False, True, branch_next_words))
    return found


def _clause_skip_collate(gaps, at):
    """Skip an optional ``COLLATE name`` clause after a literal."""
    after = gaps.skip(at)
    after_col = gaps.word(after, ("COLLATE",))
    if after_col is None:
        return at
    name_end = _clause_match_name(gaps.text, gaps.skip(after_col))
    return at if name_end is None else name_end


def _clause_skip_parens(gaps, open_at, paren_cache, value_ends):
    """Index directly after the ')' matching '(' at *open_at*, or None.
    Respects comments and quotes and caches every visited interior position
    with its next unmatched ')' so repeated or staggered parens stay O(N)."""
    first = gaps.skip(open_at + 1)
    if first >= gaps.size:
        return None
    if first in paren_cache:
        return paren_cache[first]
    text = gaps.text
    levels = [[]]
    pos = first
    while pos < gaps.size and levels:
        pos = gaps.skip(pos)
        if pos >= gaps.size:
            break
        if pos in paren_cache:
            nxt = paren_cache[pos]
            if nxt is None:
                break
            popped = levels.pop()
            for p in popped:
                paren_cache[p] = nxt
            pos = nxt
            continue
        ch = text[pos]
        if ch == ";":
            levels[-1].append(pos)
            break
        levels[-1].append(pos)
        if ch == "(":
            levels.append([])
            pos += 1
        elif ch == ")":
            popped = levels.pop()
            nxt = pos + 1
            for p in popped:
                paren_cache[p] = nxt
            pos = nxt
        elif ch == "`":
            end = _clause_match_name(text, pos)
            pos = gaps.size if end is None else end
        elif ch in "'\"" or (ch == "\\" and pos + 1 < gaps.size and text[pos + 1] in "'\""):
            opened = _clause_quote(gaps, pos)
            if opened is not None:
                quote, _, val_start = opened
                end = value_ends.get((val_start, quote))
                if end is None:
                    end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
                pos = _clause_after_value(text, end, quote)
            else:
                pos += 1
        else:
            pos += 1
    for level in levels:
        for p in level:
            paren_cache[p] = None
    if levels and first not in paren_cache:
        paren_cache[first] = None
    return paren_cache.get(first)


def _clause_execute_parens(gaps, kw_start, open_at, value_ends, visited_parens, found):
    """Scan a parenthesized expression inside EXECUTE/OPEN ... USING, hiding
    every quoted string and hex/bit literal inside and leaving user variables
    intact. Every interior position is visited at most once across the pass."""
    if open_at in visited_parens:
        return None
    visited_parens.add(open_at)
    text = gaps.text
    depth = 1
    at = gaps.skip(open_at + 1)
    while at < gaps.size and depth > 0:
        if at in visited_parens:
            return None
        ch = text[at]
        if ch == ")":
            visited_parens.add(at)
            depth -= 1
            at += 1
            if depth == 0:
                return at
            at = gaps.skip(at)
            continue
        if ch == "(":
            visited_parens.add(at)
            depth += 1
            at = gaps.skip(at + 1)
            continue
        if ch == ";":
            visited_parens.add(at)
            return None
        opened = _clause_quote(gaps, at, allow_hex_bit=True)
        if opened is not None:
            quote, quote_at, val_start = opened
            if _is_phantom_after_keyword(gaps, kw_start, quote_at):
                return None
            visited_parens.add(at)
            end = value_ends.get((val_start, quote))
            if end is None:
                end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
            found.append((val_start, end))
            at = gaps.skip(_clause_after_value(text, end, quote))
            continue
        visited_parens.add(at)
        if ch == "\\":
            run_end = gaps.backslash_run_end(at)
            step = max(at + 1, run_end - 1) if run_end < gaps.size and text[run_end] in "ntr" else run_end
            at = gaps.skip(step)
            continue
        hex_m = _CLAUSE_HEX_BIT.match(text, at)
        if hex_m is not None:
            found.append((hex_m.start(), hex_m.end()))
            at = gaps.skip(hex_m.end())
            continue
        if ch == "@":
            p = at + (2 if text.startswith("@@", at) else 1)
            atom = _CLAUSE_USING_ATOM.match(text, p)
            if atom is not None:
                at = gaps.skip(atom.end())
            else:
                name_end = _clause_match_name(text, p)
                at = gaps.skip(name_end if name_end is not None else p)
            continue
        if ch == "`":
            name_end = _clause_match_name(text, at)
            at = gaps.skip(name_end if name_end is not None else at + 1)
            continue
        atom = _CLAUSE_USING_ATOM.match(text, at)
        if atom is not None:
            at = gaps.skip(atom.end())
            continue
        at = gaps.skip(at + 1)
    return at if depth == 0 else None


def _clause_execute_param(gaps, kw_start, at, value_ends, visited_params, visited_parens, found, resumes=None):
    """Consume one EXECUTE/OPEN ... USING parameter expression starting at *at*,
    appending (start, end) spans for quoted strings and hex/bit literals while
    keeping user variables (@pw), numbers and identifiers intact. Every
    operand position is visited at most once across the pass. A doubled-quote
    value also appends its empty-literal end to *resumes* (3.7.1: N9)."""
    text = gaps.text
    consumed = False
    while at < gaps.size:
        if at in visited_params:
            return None
        last_was_string = False
        if text[at] in "+-~!":
            visited_params.add(at)
            at = gaps.skip(at + 1)
            if at >= gaps.size or at in visited_params:
                return None
        opened = _clause_quote(gaps, at, allow_hex_bit=True)
        if opened is not None:
            quote, quote_at, val_start = opened
            if _is_phantom_after_keyword(gaps, kw_start, quote_at):
                return None
            visited_params.add(at)
            end = value_ends.get((val_start, quote))
            if end is None:
                end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
            found.append((val_start, end))
            at = _clause_skip_collate(gaps, _clause_after_value(text, end, quote))
            consumed = True
            last_was_string = True
            empty_at = _clause_empty_resume(quote, quote_at)
            if empty_at is not None and resumes is not None:
                resumes.append(empty_at)
        else:
            visited_params.add(at)
            hex_m = _CLAUSE_HEX_BIT.match(text, at)
            if hex_m is None and text[at] == "_":
                cs = _CLAUSE_CHARSET.match(text, at)
                if cs is not None:
                    hex_m = _CLAUSE_HEX_BIT.match(text, gaps.skip(cs.end()))
            if hex_m is not None:
                found.append((hex_m.start(), hex_m.end()))
                at = _clause_skip_collate(gaps, hex_m.end())
                consumed = True
            elif text.startswith(REDACTED, at):
                at += len(REDACTED)
                consumed = True
            elif text[at] == "@":
                p = at + (2 if text.startswith("@@", at) else 1)
                atom = _CLAUSE_USING_ATOM.match(text, p)
                if atom is not None:
                    at = atom.end()
                else:
                    name_end = _clause_match_name(text, p)
                    if name_end is None:
                        break
                    at = name_end
                consumed = True
            elif text[at] == "(":
                at = _clause_execute_parens(gaps, kw_start, at, value_ends, visited_parens, found)
                if at is None:
                    return None
                consumed = True
            elif text[at] == "`":
                name_end = _clause_match_name(text, at)
                if name_end is None:
                    break
                at = name_end
                consumed = True
            else:
                num = _CLAUSE_NUMBER.match(text, at)
                if num is not None:
                    at = num.end()
                    consumed = True
                else:
                    atom = _CLAUSE_USING_ATOM.match(text, at)
                    if atom is None:
                        break
                    at = atom.end()
                    after_atom = gaps.skip(at)
                    if text.startswith("(", after_atom):
                        at = _clause_execute_parens(
                            gaps, kw_start, after_atom, value_ends, visited_parens, found)
                        if at is None:
                            return None
                    consumed = True
        after = gaps.skip(at)
        if after < gaps.size and text[after] in "+-*/|&^":
            op_step = 2 if text[after:after + 2] in ("||", "&&") else 1
            at = gaps.skip(after + op_step)
            continue
        if last_was_string and after > at and after < gaps.size and text[after] in "'\"\\":
            adj = _clause_quote(gaps, after, allow_hex_bit=False)
            if adj is not None and adj[1] == after:
                at = after
                continue
        return at
    return at if consumed else None


def _clause_param_list_spans(gaps, kw_start, at, value_ends, visited_params, visited_parens):
    """(start, end) spans for every literal parameter in a comma-separated
    USING parameter list starting at *at*. Every visited parameter position is
    memoized in pass-wide *visited_params* so overlapping walks stay O(N).
    The empty-literal reading of a doubled quote is walked too, from a work
    list (no recursion): an operator, an adjacent literal or a comma there
    continues the list."""
    text = gaps.text
    found, resumes = [], []
    starts = [gaps.skip(at)]
    while starts or resumes:
        if starts:
            at = starts.pop()
        else:
            after = gaps.skip(resumes.pop())
            if after >= gaps.size:
                continue
            if text[after] in "+-*/|&^":
                at = gaps.skip(after + (2 if text[after:after + 2] in ("||", "&&") else 1))
            elif text[after] in "'\"":
                at = after
            elif text[after] == ",":
                at = gaps.skip(after + 1)
            else:
                continue
        while at < gaps.size:
            if at in visited_params:
                break
            next_at = _clause_execute_param(
                gaps, kw_start, at, value_ends, visited_params, visited_parens, found, resumes)
            if next_at is None or next_at <= at:
                break
            at = gaps.skip(next_at)
            if at < gaps.size and text[at] == ",":
                at = gaps.skip(at + 1)
            else:
                break
    return found


def _clause_skip_dynamic_expr(gaps, kw_start, expr_at, value_ends, paren_cache, expr_ends):
    """Skip the SQL expression in ``EXECUTE IMMEDIATE expr USING ...`` or
    ``OPEN cursor FOR expr USING ...``: quoted strings (including adjacent
    strings and ``||`` / ``+`` concatenation), parenthesized expressions,
    user/system variables, and identifiers or schema-qualified calls such as
    ``sys.format_statement('SELECT ?')``. Path-compressed in *expr_ends* so
    repeated or staggered keywords stay O(N) total."""
    text = gaps.text
    pos = gaps.skip(expr_at)
    if pos >= gaps.size:
        return None
    passed = []
    expect_atom = True
    last_was_string = False
    while pos < gaps.size:
        if expect_atom and pos in expr_ends:
            cached = expr_ends[pos]
            if cached < 0:
                for p in passed:
                    expr_ends[p] = -1
                return None
            pos = cached
            expect_atom = False
            break
        if not expect_atom:
            if gaps.word(pos, ("USING",)) is not None:
                break
            if last_was_string and _clause_quote(gaps, pos) is not None:
                expect_atom = True
                continue
            if text.startswith("||", pos):
                pos = gaps.skip(pos + 2)
                expect_atom = True
                last_was_string = False
                continue
            if text[pos] == "+":
                pos = gaps.skip(pos + 1)
                expect_atom = True
                last_was_string = False
                continue
            break
        if gaps.word(pos, ("USING",)) is not None:
            for p in passed:
                expr_ends[p] = -1
            return None
        opened = _clause_quote(gaps, pos)
        if opened is not None:
            quote, quote_at, val_start = opened
            if _is_phantom_after_keyword(gaps, kw_start, quote_at):
                return None
            end = value_ends.get((val_start, quote))
            if end is None:
                end = value_ends[(val_start, quote)] = _clause_value_end(text, val_start, quote, value_ends)
            nxt = gaps.skip(_clause_skip_collate(gaps, _clause_after_value(text, end, quote)))
            passed.append(pos)
            pos = nxt
            expect_atom = False
            last_was_string = True
            continue
        ch = text[pos]
        if ch == "(":
            nxt = _clause_skip_parens(gaps, pos, paren_cache, value_ends)
            if nxt is None:
                passed.append(pos)
                for p in passed:
                    expr_ends[p] = -1
                return None
            passed.append(pos)
            pos = gaps.skip(nxt)
            expect_atom = False
            last_was_string = False
            continue
        if ch == "@":
            p = pos + (2 if text.startswith("@@", pos) else 1)
            atom = _CLAUSE_USING_ATOM.match(text, p)
            if atom is not None:
                nxt = atom.end()
            else:
                name_end = _clause_match_name(text, p)
                if name_end is None:
                    passed.append(pos)
                    for p0 in passed:
                        expr_ends[p0] = -1
                    return None
                nxt = name_end
            passed.append(pos)
            pos = gaps.skip(nxt)
            expect_atom = False
            last_was_string = False
            continue
        if ch == "`":
            name_end = _clause_match_name(text, pos)
        else:
            ident = _CLAUSE_IDENT_AT.match(text, pos)
            name_end = None if ident is None else ident.end()
        if name_end is None:
            passed.append(pos)
            for p in passed:
                expr_ends[p] = -1
            return None
        after_name = gaps.skip(name_end)
        if after_name < gaps.size and text[after_name] == ".":
            part_at = gaps.skip(after_name + 1)
            if part_at < gaps.size and text[part_at] == "`":
                part_end = _clause_match_name(text, part_at)
            else:
                ident2 = _CLAUSE_IDENT_AT.match(text, part_at)
                part_end = None if ident2 is None else ident2.end()
            if part_end is None:
                passed.append(pos)
                for p in passed:
                    expr_ends[p] = -1
                return None
            after_name = gaps.skip(part_end)
        if after_name < gaps.size and text[after_name] == "(":
            after_call = _clause_skip_parens(gaps, after_name, paren_cache, value_ends)
            if after_call is None:
                passed.append(pos)
                for p in passed:
                    expr_ends[p] = -1
                return None
            after_name = gaps.skip(after_call)
        passed.append(pos)
        pos = after_name
        expect_atom = False
        last_was_string = False
    if expect_atom:
        for p in passed:
            expr_ends[p] = -1
        return None
    for p in passed:
        expr_ends[p] = pos
    return pos


def _clause_execute_spans(gaps, keyword, value_ends, visited_params, visited_parens, paren_cache, expr_ends):
    """(start, end) spans for every literal parameter (quoted strings and
    hex/bit literals) after MariaDB ``EXECUTE stmt USING ...`` or
    ``EXECUTE IMMEDIATE expr USING ...``. Rejects prose such as
    ``EXECUTE the plan using 'x'``."""
    text = gaps.text
    at = gaps.skip(keyword.end())
    if at >= gaps.size:
        return ()
    after_imm = gaps.word(at, ("IMMEDIATE",))
    if after_imm is not None:
        expr_end = _clause_skip_dynamic_expr(
            gaps, keyword.start(), after_imm, value_ends, paren_cache, expr_ends)
        if expr_end is None:
            return ()
        after_using = gaps.word(expr_end, ("USING",))
    else:
        if text[at] == "`":
            name_end = _clause_match_name(text, at)
        else:
            ident = _CLAUSE_IDENT_AT.match(text, at)
            name_end = None if ident is None else ident.end()
        if name_end is None:
            return ()
        after_using = gaps.word(gaps.skip(name_end), ("USING",))
    if after_using is None:
        return ()
    return _clause_param_list_spans(
        gaps, keyword.start(), after_using, value_ends, visited_params, visited_parens)


def _clause_open_spans(gaps, keyword, value_ends, visited_params, visited_parens, paren_cache, expr_ends):
    """(start, end) spans for every literal parameter after MariaDB 12.3
    ``OPEN cursor USING ...`` or ``OPEN cursor FOR expr USING ...``."""
    text = gaps.text
    at = gaps.skip(keyword.end())
    if at >= gaps.size:
        return ()
    if text[at] == "`":
        name_end = _clause_match_name(text, at)
    else:
        ident = _CLAUSE_IDENT_AT.match(text, at)
        name_end = None if ident is None else ident.end()
    if name_end is None:
        return ()
    after_name = gaps.skip(name_end)
    after_using = gaps.word(after_name, ("USING",))
    if after_using is None:
        after_for = gaps.word(after_name, ("FOR",))
        if after_for is None:
            return ()
        expr_end = _clause_skip_dynamic_expr(
            gaps, keyword.start(), after_for, value_ends, paren_cache, expr_ends)
        if expr_end is None:
            return ()
        after_using = gaps.word(expr_end, ("USING",))
        if after_using is None:
            return ()
    return _clause_param_list_spans(
        gaps, keyword.start(), after_using, value_ends, visited_params, visited_parens)


def _clause_value_start(gaps, keyword, prose=False, has_options=False):
    """The quote and the index after it that open *keyword*'s value, or None.
    The quote is "" for an unquoted token (_clause_bare) and "phantom" for a
    literal's closing quote that may continue via concatenation."""
    text = gaps.text
    at = gaps.skip(keyword.end())
    word = keyword.group(0).upper()
    if word.lower() in _SECRET_VARIABLES:
        # Step past closing backtick or double quote around a quoted variable name
        # such as SET GLOBAL `s3_secret_key` = ... (3.7.1, R115a-F5).
        if (keyword.start() > 0 and text[keyword.start() - 1] in ("`", '"')
                and at < gaps.size and text[at] == text[keyword.start() - 1]):
            at = gaps.skip(at + 1)
        if text.startswith(":=", at):
            at = gaps.skip(at + 2)
        elif text.startswith("=", at):
            at = gaps.skip(at + 1)
        else:
            return None
        call = re.match(r"[A-Za-z_][A-Za-z0-9_]{0,63}", text[at:at + 64])
        called = False
        if call and text.startswith("(", gaps.skip(at + call.end())):
            at = gaps.skip(gaps.skip(at + call.end()) + 1)
            called = True
        opened = _clause_quote(gaps, at, allow_backtick=not called)
        if opened is None:
            return None if called else _clause_bare(gaps, at, skip_calls=True)
        if _phantom_value(gaps, keyword.start(), opened[1]):
            return "phantom", opened[1]
        return opened[0], opened[2]
    if word.endswith("PASSWORD"):
        after_for = gaps.word(at, ("FOR",))
        bare_allowed = True
        if after_for is not None:
            # SET PASSWORD FOR account = ...: parse the account first so '='
            # inside quoted names ('a=b''c'@'%'), CURRENT_USER() and ':=' work.
            acct_eq = _clause_account_end(gaps, after_for)
            if acct_eq >= 0:
                at = acct_eq
            else:
                equals = text.find("=", after_for, after_for + 512)
                if equals < 0:
                    return None
                bare_allowed = False
                at = equals
        if text.startswith(":=", at):
            operator_end = at + 2
        elif text.startswith("=", at) or text.startswith("(", at):
            operator_end = at + 1
        else:
            # Bare PASSWORD without '=' or '(' (OPTIONS (PASSWORD ...), or a
            # localized echo such as bei 'PASSWORD /* c */ 'S3cr3t'').
            if word != "PASSWORD":
                return None
            in_options = (has_options and _clause_in_call(gaps, keyword.start(), ("OPTIONS",)))
            opened = _clause_quote(gaps, at, allow_backtick=in_options)
            if opened is not None:
                if (_is_phantom_after_keyword(gaps, keyword.start(), opened[1])
                        or _comment_closes_literal_clause(gaps, keyword.start(), opened[1])):
                    return "phantom", opened[1]
                return opened[0], opened[2]
            if in_options:
                return _clause_bare(gaps, at, skip_calls=False)
            return None
        at = gaps.skip(operator_end)
        bare_head = None
        if bare_allowed and text[operator_end - 1] == "=":
            if word in _CLAUSE_BARE_PASSWORD_OPTIONS:
                bare_head = "OPTION"
            elif word == "PASSWORD":
                bare_head = _clause_bare_password_head(gaps, keyword.start())
        opened = _clause_quote(gaps, at, allow_backtick=(bare_head is not None))
        if opened is None:
            if bare_head is not None:
                return _clause_bare(gaps, at, skip_calls=(bare_head == "SET"))
            return None
        if opened[1] == operator_end and _phantom_value(gaps, keyword.start(), opened[1]):
            return "phantom", opened[1]
        return opened[0], opened[2]
    if word == "USING":
        after_password = gaps.word(at, ("PASSWORD",))
        if after_password is not None:
            at = gaps.skip(after_password)
            if text.startswith("(", at):
                at = gaps.skip(at + 1)
            opened = _clause_quote(gaps, at)
        else:
            opened = _clause_quote(gaps, at)
            if prose and opened is not None and not _clause_echo_using_ok(gaps, keyword.start(), opened[0]):
                return None
        if opened is None:
            return None
        if _is_phantom_after_keyword(gaps, keyword.start(), opened[1]):
            return "phantom", opened[1]
        return opened[0], opened[2]
    if word == "IDENTIFIED":
        after_with = gaps.word(at, ("VIA", "WITH"))
        if after_with is not None:
            name_ends = _clause_match_name_ends(text, gaps.skip(after_with))
            if not name_ends:
                return None
            after_by = None
            for name_end in name_ends:
                cand = gaps.word(gaps.skip(name_end), ("BY", "AS"))
                if cand is not None:
                    after_by = cand
                    break
        else:
            after_by = gaps.word(at, ("BY", "AS"))
        if after_by is None:
            return None
        at = gaps.skip(after_by)
    after_password = gaps.word(at, ("PASSWORD",))
    called_pw = False
    if after_password is not None:
        at = gaps.skip(after_password)
        if text.startswith("(", at):
            called_pw = True
            at = gaps.skip(at + 1)
    allow_bare = (word == "IDENTIFIED" and not called_pw)
    opened = _clause_quote(gaps, at, allow_backtick=allow_bare)
    if opened is None:
        return _clause_bare(gaps, at, skip_calls=False) if allow_bare else None
    if _is_phantom_after_keyword(gaps, keyword.start(), opened[1]):
        return "phantom", opened[1]
    return opened[0], opened[2]


def _clause_value_end(text, start, quote, memo=None):
    """Where a quoted value opened just before *start* ends: the later of its
    ends under the two backslash readings (fail closed), or the text's end. A
    doubled-quote opener ends at the next doubled quote (skipping quadrupled
    quotes inside dynamic SQL); a backslash-escaped opener (\\' or \\") ends at
    its matching escaped quote or an unescaped outer quote; a backtick opener
    ends at the next un-doubled backtick. *memo* (the pass's value_ends)
    remembers, per reading and quote position, where a scan that reaches that
    quote ends, so scans from many starts share one walk and the pass stays
    linear (3.7.1: N10)."""
    if memo is None:
        memo = {}
    if quote == "`":
        return _clause_scan_end(text, start, quote, "plain", memo)
    if len(quote) == 2 and quote[0] == "\\":
        return _clause_scan_end(text, start, quote, "escaped", memo)
    if len(quote) == 2:
        return _clause_scan_end(text, start, quote, "doubled", memo)
    return max(_clause_scan_end(text, start, quote, "plain", memo),
               _clause_scan_end(text, start, quote, "backslash", memo))


def _clause_scan_end(text, start, quote, reading, memo):
    """One reading of _clause_value_end. Every value opener sits right after a
    quote character, so a backslash run before a later quote never reaches
    back past *start*: the end found from a quote position is the same for
    every scan that reaches it, and it is memoized under (reading, quote,
    position) for every position this scan passed."""
    size = len(text)
    target = quote[1] if reading == "escaped" else quote
    passed = []
    at = start
    while True:
        found = text.find(target, at)
        if found < 0:
            result = size
            break
        key = (reading, quote, found)
        known = memo.get(key)
        if known is not None:
            result = known
            break
        passed.append(key)
        if reading == "doubled":
            if text.startswith(quote, found + 2):
                at = found + 4
                continue
            result = found
            break
        run = 0
        if reading != "plain":
            while found - 1 - run >= start and text[found - 1 - run] == "\\":
                run += 1
        if reading == "escaped":
            if run == 0 or run % 2 == 0:
                result = found
                break
            if run % 4 == 3:
                at = found + 1
                continue
            if run == 1 and text.startswith(quote, found + 1):
                at = found + 3
                continue
            result = found - 1
            break
        if run % 2:
            at = found + 1
            continue
        if text.startswith(quote, found + 1):
            at = found + 2
            continue
        result = found
        break
    for key in passed:
        memo[key] = result
    return result


def _clause_adjacent_literals(gaps, after_at, value_ends, visited_adj, spans):
    """Hide adjacent string literals separated by white space or comments
    (text_literal TEXT_STRING_literal in MySQL sql_yacc.yy:15324 and MariaDB
    sql_yacc.yy:15898). Memoized in *visited_adj* so repeated markers stay O(N).
    Returns the index after the last consumed adjacent literal."""
    text = gaps.text
    size = gaps.size
    pos = after_at
    while pos < size:
        nxt = gaps.skip(pos)
        if nxt <= pos or nxt >= size or nxt in visited_adj:
            break
        if text[nxt] not in "'\"\\":
            break
        opened = _clause_quote(gaps, nxt, allow_hex_bit=False)
        if opened is None or opened[1] != nxt:
            break
        visited_adj.add(nxt)
        q2, _, val_start2 = opened
        tail = value_ends.get((val_start2, q2))
        if tail is None:
            tail = value_ends[(val_start2, q2)] = _clause_value_end(text, val_start2, q2, value_ends)
        if not (tail - val_start2 == len(REDACTED) and text.startswith(REDACTED, val_start2)):
            spans.append((val_start2, tail))
        pos = _clause_after_value(text, tail, q2)
    return pos


def _clean_value_follower(gaps, marker_at, after):
    """True when the text glued after a hidden value's closing quote is SQL
    syntax that ends the value cleanly, not more of the value: the currently
    active custom DELIMITER, a closed /* ... */ comment followed by a space or
    separator, a '-- '/'# ' comment, a client \\G/\\g terminator followed by
    whitespace or EOF, a JSON/repr escaped whitespace or closing quote, or an
    account's @host after a username (never after a credential keyword;
    3.7.1, K1 / R115a-F6 / R115b-F4)."""
    text, size = gaps.text, gaps.size
    active_delim = gaps.active_delimiter(after)
    if active_delim and text.startswith(active_delim, after):
        end_d = after + len(active_delim)
        if end_d >= size or text[end_d].isspace():
            return True
    if text.startswith("/*", after):
        close_c = text.find("*/", after + 2, after + 258)
        if close_c >= 0:
            end_c = close_c + 2
            if end_c >= size or text[end_c].isspace() or text[end_c] in _CLAUSE_VALUE_SEPARATORS:
                return True
    if text.startswith(("-- ", "--\t", "# ", "#\t"), after):
        q = text[after - 1]
        if q in "'\"":
            newlines = gaps.newlines
            nl_idx = bisect.bisect_left(newlines, after)
            line_end = size if nl_idx == len(newlines) else newlines[nl_idx]
            doubled = gaps.next_quote(q * 2, after)
            if 0 <= doubled < line_end:
                return False
        return True
    if text[after] == "\\":
        if text.startswith(("\\G", "\\g"), after):
            return after + 2 >= size or text[after + 2].isspace()
        if text.startswith(("\\n", "\\t", "\\r"), after):
            return True
        if text.startswith(('\\"', "\\'"), after):
            return after + 2 >= size or text[after + 2].isspace() or text[after + 2] in ",);:]}"
        return False
    if text[after] == "`":
        # A closing backtick of a backticked identifier ('[redacted]'`;) ends
        # cleanly only when a separator, space or EOF follows it.
        return after + 1 >= size or text[after + 1].isspace() or text[after + 1] in _CLAUSE_VALUE_SEPARATORS
    if text[after] == "@" and _GLUED_ACCOUNT_HOST.match(text, after) is not None:
        # An account host follows a username, never a credential value
        # (IDENTIFIED BY 'a'@S3cr3tPw hides @S3cr3tPw).
        pos = marker_at - 2
        limit = max(0, pos - 64)
        while pos >= limit and text[pos].isspace():
            pos -= 1
        if pos >= 0:
            if text[pos] in "=(":
                return False
            end_w = pos + 1
            while pos >= limit and (text[pos].isalnum() or text[pos] == "_"):
                pos -= 1
            prev_word = text[pos + 1:end_w].upper()
            if prev_word in ("BY", "AS", "USING", "REPLACE", "PASSWORD") or prev_word.endswith("PASSWORD"):
                return False
        return True
    return False


def _clause_redacted_tail_spans(gaps, value_ends, visited_adj, visited_or, spans):
    """Hide runs glued after a '[redacted]' marker's closing quote, adjacent
    string literals after it, and OR plugin continuations (3.7.1, K1 / N9 /
    R115a-F6 / R115b-F4). Linear via memoized *value_ends* and visited sets."""
    text, size = gaps.text, gaps.size
    at = text.find(REDACTED)
    while at >= 0:
        close = at + len(REDACTED)
        after = close + 1
        cont_at = after
        if close < size and text[close] in "'\"":
            q = text[close]
            if after < size:
                ch = text[after]
                if ch in "'\"" and ch != q:
                    # Opposite quote glued to a hidden value ('a'"S3cr3tPw):
                    # hide when text follows it, keeping JSON closures ('x'",) intact.
                    if after + 1 < size and not text[after + 1].isspace() and text[after + 1] not in ",);:]}":
                        opened = _clause_quote(gaps, after)
                        if opened is not None:
                            q2, _, val_start2 = opened
                            tail = value_ends.get((val_start2, q2))
                            if tail is None:
                                tail = value_ends[(val_start2, q2)] = _clause_value_end(text, val_start2, q2, value_ends)
                            if not (tail - val_start2 == len(REDACTED) and text.startswith(REDACTED, val_start2)):
                                spans.append((val_start2, tail))
                            cont_at = _clause_after_value(text, tail, q2)
                elif (not ch.isspace() and ch not in _CLAUSE_VALUE_SEPARATORS
                        and ch not in "'\"" and not text.startswith(REDACTED, after)
                        and not _clean_value_follower(gaps, at, after)):
                    tail = _clause_value_end(text, after, q, value_ends)
                    if tail - after == len(REDACTED) and text.startswith(REDACTED, after):
                        cont_at = tail + 1
                    elif tail < size or ch.isascii():
                        spans.append((after, tail))
                        cont_at = tail + 1
                    else:
                        # A localized ER_WRONG_VALUE_FOR_VAR (ERROR 1231 on the
                        # same line) ends in message text after the value's quote.
                        line_start = text.rfind("\n", max(0, at - 512), at) + 1
                        prefix = _CLAUSE_HEAD_BLANK.sub(" ", text[max(line_start, at - 512):at])
                        err_1231 = any(m.group(1) == "1231" for m in _CLIENT_ERROR_CODE.finditer(prefix))
                        if not err_1231:
                            line_end = text.find("\n", after)
                            end_at = size if line_end < 0 else line_end
                            spans.append((after, end_at))
                            cont_at = end_at
            cont_at = _clause_adjacent_literals(gaps, cont_at, value_ends, visited_adj, spans)
            cont = gaps.skip(cont_at)
            if text.startswith(")", cont):
                cont = gaps.skip(cont + 1)
            after_or = gaps.word(cont, ("OR",))
            if after_or is not None and after_or not in visited_or:
                visited_or.add(after_or)
                for quote, start in _clause_via_values(
                        gaps, None, value_ends, visited_or, start=after_or, allow_or=True,
                        words=("USING", "AS"), keyword_start=at):
                    if quote == "phantom":
                        continue
                    if not quote:
                        bare_end = gaps.bare[start][0]
                        spans.append((start, bare_end))
                        continue
                    end = value_ends.get((start, quote))
                    if end is None:
                        end = value_ends[(start, quote)] = _clause_value_end(text, start, quote, value_ends)
                    if end - start == len(REDACTED) and text.startswith(REDACTED, start):
                        continue
                    spans.append((start, end))
        at = text.find(REDACTED, close)


def _apply_clause_spans(text, spans):
    """*text* with the union of *spans* replaced by one marker each."""
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    parts, kept = [], 0
    for start, end in merged:
        parts.extend((text[kept:start], REDACTED))
        kept = end
    return "".join(parts) + text[kept:]


def _redact_clause_fallback(text, prose=False, folded=_UNSET):
    """Last, lexer-independent pass (3.7.0: B11, B12, B13, B15; 3.7.1: K1-K4,
    N1-N13): after a credential keyword and any whitespace or comments, hide
    the next quoted (or unquoted/backticked, where a credential literal
    belongs) value even when glued to its keyword, inside a commented-out
    clause, after an unmatched quote, in VIA/WITH ... OR chains, in
    EXECUTE/OPEN ... USING parameter lists, or joined by literal concatenation.
    When *prose* is True (upgrade-check report and Full analysis advice), a
    quoted value after a bare USING outside auth chains, EXECUTE/OPEN USING,
    USING PASSWORD(...), and server syntax-error echoes stays intact; nothing
    else differs from the default (see redact() for the USING cases prose mode
    can miss). Every keyword's value is found
    on the same text and the hidden ranges are merged. Linear: gaps, quotes,
    value ends, OR links, dynamic expressions, concatenation walks, parameter
    positions and parenthesized scans are memoized pass-wide."""
    spans, size, value_ends, visited_or, visited_chains = [], len(text), {}, set(), set()
    visited_params, visited_parens, visited_adj, adj_ends = set(), set(), set(), {}
    visited_concat = set()
    paren_cache, expr_ends, has_echo_comma_kw = {}, {}, None
    has_backslash = "\\" in text
    kw_pat = _CLAUSE_KEYWORD_ESC if has_backslash else _CLAUSE_KEYWORD
    keywords = sorted(
        list(kw_pat.finditer(text)) + list(_clause_secret_variable(has_backslash).finditer(text)),
        key=lambda match: match.start())
    has_redacted = REDACTED in text
    if not keywords and not has_redacted:
        return text
    folded_lower = (text.lower() if text.isascii() else None) if folded is _UNSET else folded
    has_concat = folded_lower is None or "concat" in folded_lower
    has_options = folded_lower is None or "options" in folded_lower
    gaps = _ClauseGaps(text, has_backslash=has_backslash, folded=folded_lower)
    for keyword in keywords:
        word = keyword.group(0).upper()
        if word == "EXECUTE":
            for start, end in _clause_execute_spans(
                    gaps, keyword, value_ends, visited_params, visited_parens, paren_cache, expr_ends):
                if end - start == len(REDACTED) and text.startswith(REDACTED, start):
                    continue
                spans.append((start, end))
            continue
        if word == "OPEN":
            for start, end in _clause_open_spans(
                    gaps, keyword, value_ends, visited_params, visited_parens, paren_cache, expr_ends):
                if end - start == len(REDACTED) and text.startswith(REDACTED, start):
                    continue
                spans.append((start, end))
            continue
        if word == "IDENTIFIED":
            chain_at = gaps.word(gaps.skip(keyword.end()), ("VIA", "WITH"))
            if chain_at is not None:
                visited_chains.add(chain_at)
                opened_list = _clause_via_values(
                    gaps, keyword, value_ends, visited_or, start=chain_at, allow_or=True,
                    words=("USING", "AS"), first_words=("USING", "AS", "BY"),
                    adj_ends=adj_ends)
            else:
                opened = _clause_value_start(gaps, keyword, prose=prose, has_options=has_options)
                opened_list = () if opened is None else (opened,)
        elif word in ("VIA", "WITH"):
            if keyword.end() in visited_chains:
                continue
            in_echo = _clause_echo_keyword_open(gaps, keyword.start())
            opened_list = _clause_via_values(
                gaps, keyword, value_ends, visited_or,
                allow_or=(word == "VIA" or in_echo),
                words=("USING", "AS") if in_echo else ("USING",),
                continue_or_words=("USING", "AS"), adj_ends=adj_ends)
        else:
            opened = _clause_value_start(gaps, keyword, prose=prose, has_options=has_options)
            opened_list = () if opened is None else (opened,)
            if word == "USING" and opened_list and opened_list[0][0] not in ("", "phantom"):
                quote, start = opened_list[0]
                end = value_ends.get((start, quote))
                if end is None:
                    end = value_ends[(start, quote)] = _clause_value_end(text, start, quote, value_ends)
                after_val = gaps.skip(_clause_after_value(text, end, quote))
                if gaps.word(gaps.skip(keyword.end()), ("PASSWORD",)) is not None and text.startswith(")", after_val):
                    after_val = gaps.skip(after_val + 1)
                resume_points = [after_val]
                empty_at = _clause_empty_resume(quote, start - 2)
                if empty_at is not None:
                    resume_points.append(gaps.skip(empty_at))
                chained = []
                for after_val in resume_points:
                    after_or = gaps.word(after_val, ("OR",))
                    if after_or is not None and after_or not in visited_or:
                        visited_or.add(after_or)
                        chained += _clause_via_values(
                            gaps, keyword, value_ends, visited_or, start=after_or, allow_or=True,
                            words=("USING", "AS"), adj_ends=adj_ends)
                    elif after_val < size and text[after_val] == ",":
                        param_at = gaps.skip(after_val + 1)
                        if param_at not in visited_params:
                            if has_echo_comma_kw is None:
                                has_echo_comma_kw = bool(re.search(r"immediate|for", text, re.I))
                            if has_echo_comma_kw and _clause_echo_using_ok(
                                    gaps, keyword.start(), quote, comma=True) == 2:
                                for e_start, e_end in _clause_param_list_spans(
                                        gaps, keyword.start(), param_at, value_ends, visited_params, visited_parens):
                                    if e_end - e_start == len(REDACTED) and text.startswith(REDACTED, e_start):
                                        continue
                                    spans.append((e_start, e_end))
                opened_list = list(opened_list) + chained
        for quote, start in opened_list:
            if quote == "phantom":
                _clause_concat_tail_spans(
                    gaps, keyword.start(), start, value_ends,
                    visited_concat, visited_parens, visited_adj, spans, has_concat=has_concat)
                continue
            if not quote:
                if (start, "") not in value_ends:
                    bare_end = gaps.bare[start][0]
                    value_ends[(start, "")] = bare_end
                    spans.append((start, bare_end))
                continue
            # Keywords whose gaps lead to the same quote share one value: find
            # its end once (a long run of quotes is walked once in total).
            end = value_ends.get((start, quote))
            if end is None:
                end = value_ends[(start, quote)] = _clause_value_end(text, start, quote, value_ends)
            if not (end - start == len(REDACTED) and text.startswith(REDACTED, start)):
                spans.append((start, end))
            if quote in ("'", '"') and text.startswith("||", start):
                _clause_concat_tail_spans(
                    gaps, keyword.start(), start - 1, value_ends,
                    visited_concat, visited_parens, visited_adj, spans, has_concat=has_concat)
            if end < size:
                _clause_adjacent_literals(
                    gaps, _clause_after_value(text, end, quote), value_ends, visited_adj, spans)
    if has_redacted:
        _clause_redacted_tail_spans(gaps, value_ends, visited_adj, visited_or, spans)
    if not spans:
        return text
    result = _apply_clause_spans(text, spans)
    # A value this pass hid can end at a quote glued to a trailing run or
    # adjacent literal: check the redacted markers on the result once more.
    tails = []
    if REDACTED + "'" in result or REDACTED + '"' in result:
        gaps2 = _ClauseGaps(result, has_backslash="\\" in result)
        _clause_redacted_tail_spans(gaps2, {}, set(), set(), tails)
    return _apply_clause_spans(result, tails) if tails else result


def redact_value(value, password=None, *, prose=False):
    """Redact every string inside a JSON-like value."""
    if isinstance(value, str):
        return redact(value, password, prose=prose)
    if isinstance(value, dict):
        return {k: redact_value(v, password, prose=prose) for k, v in value.items() if str(k).lower() != "password"}
    if isinstance(value, (list, tuple)):
        return [redact_value(v, password, prose=prose) for v in value]
    return value


#: The mysql and MariaDB clients print an error only as a line that begins
#: ``ERROR n`` (client/mysql.cc put_info in both families), with an optional
#: SQLSTATE in parentheses, an optional ``at line N`` (and its
#: ``in file: 'name'`` tail) and a closing colon, all optional parts in this
#: order. The myflames wrapper ("mysql client exited 1: ") may precede it.
#: Accepted: the full client line at a line start; the SQLSTATE shape
#: anywhere (an app prefix such as "The identity check could not run: " can
#: precede the client's line, and a fake client's stderr can drop the colon,
#: which _safe_error still classifies); the no-SQLSTATE colon shape anywhere
#: (the same app prefix, built from a client's ``ERROR n:`` line); and the
#: app's own ``(ERROR n)`` embed (variables.py safe messages). A bare
#: ``ERROR n`` without any of these shapes, such as an error-shaped password
#: inside echoed statement text, never becomes the recorded code.
_ERROR_LINE = re.compile(
    r"(?:^(?:(?:mysql client|mysqlsh) exited -?[0-9]+:[ \t]*)?"
    r"ERROR[ \t]+([0-9]{3,5})(?:[ \t]+\([0-9A-Za-z]{5}\))?"
    r"(?:[ \t]+at[ \t]+line[ \t]+[0-9]+(?:[ \t]+in[ \t]+file:[ \t]*'[^'\r\n]*')?)?[ \t]*:"
    r"|\bERROR[ \t]+([0-9]{3,5})[ \t]+\([0-9A-Za-z]{5}\)"
    r"(?:[ \t]+at[ \t]+line[ \t]+[0-9]+(?:[ \t]+in[ \t]+file:[ \t]*'[^'\r\n]*')?)?"
    r"|\bERROR[ \t]+([0-9]{3,5})[ \t]*:"
    r"|\bERROR[ \t]+([0-9]{3,5})\))",
    re.M)


def error_code(text):
    """The server error number in a client error message, or None.

    The client's own error line counts: ``ERROR 1064 (42000) at line 1: ...``,
    ``ERROR 2002 (HY000): ...``, the same without a SQLSTATE (``ERROR 1045: ...``)
    and MariaDB's ``at line N in file: 'name'`` variant, at a line start (also
    behind the ``mysql client exited N:`` wrapper); the SQLSTATE shape and the
    no-SQLSTATE colon shape also behind an app's one-line prefix; and the
    app's own ``(ERROR n)`` embed. A bare password or statement text shaped
    like an error (``IDENTIFIED BY 'ERROR 1045'``) is not one.
    """
    m = _ERROR_LINE.search(str(text or ""))
    return int(next(g for g in m.groups() if g is not None)) if m else None


#: The connection errors any read can meet (connection_error_text), in plain
#: words with what to check. Numbers from include/errmsg.h, the same in MySQL
#: and MariaDB: 2002 CR_CONNECTION_ERROR and 2003 CR_CONN_HOST_ERROR (could
#: not connect; the MariaDB client reports a refused TCP connection as 2002
#: too), 2005 CR_UNKNOWN_HOST, 2006 CR_SERVER_GONE_ERROR and 2013
#: CR_SERVER_LOST; 1045 is the server's ER_ACCESS_DENIED_ERROR.
_CANNOT_CONNECT = "Could not connect to the server. Check that it is running and that the host and port are right."
_CANNOT_CONNECT_SOCKET = "Could not connect to the server. Check that it is running and that the socket path is right."
_UNKNOWN_HOST = "Could not find the server's host name. Check the host for a typing error, or use its IP address."
_LOST = ("Lost the connection to the server. Check that it is still running: it may have restarted, "
         "or a network or time limit ended the connection.")
_ACCESS_DENIED = ("The server refused the user name or password. Check both, and that the account may "
                  "connect from your address.")
_ACCESS_DENIED_NO_PASSWORD = "The server refused the login, and no password was sent. Enter the password, or check the user name."


def connection_error_text(text):
    """*text* led by plain words and what to check when it carries one of the
    common connection errors (could not connect, unknown host, lost
    connection, access denied), else None.

    The client's error line follows the lead unchanged from its ``ERROR n``
    on (what comes after it, such as an SSH tunnel note, stays). The client
    wrapper ("mysql client exited 1: ") is dropped. When no session was
    opened (could not connect, unknown host, access denied) the caller's
    context before the error ("Could not read the server status: ") is
    dropped too, since nothing was read or sent; a connection lost on the
    way keeps it ("Could not end connection 41: "), because what was being
    done matters there. 1045 gets the user name and password hint only when
    the message says Access denied, so no other failure reads as a password
    problem.
    """
    raw = re.sub(r"mysql client exited \d+:\s*", "", str(text or ""))
    # The client's own error line (error_code's shapes), never statement or
    # password text that merely reads like one.
    m = _ERROR_LINE.search(raw)
    if not m:
        return None
    code = int(next(g for g in m.groups() if g is not None))
    start = m.start() + max(0, m.group(0).find("ERROR"))
    tail = " ".join(raw[start:].split())
    if code in (2002, 2003):
        lead = _CANNOT_CONNECT_SOCKET if "through socket" in tail else _CANNOT_CONNECT
    elif code == 2005:
        lead = _UNKNOWN_HOST
    elif code in (2006, 2013):
        return _LOST + " " + " ".join(raw.split())
    elif code == 1045 and "Access denied" in tail:
        lead = _ACCESS_DENIED_NO_PASSWORD if "(using password: NO)" in tail else _ACCESS_DENIED
    else:
        return None
    return lead + " " + tail


# ---- the audit trail --------------------------------------------------------------------

AUDIT_SCHEMA_VERSION = "audit-1.0"
#: pending: written before sending, not finished (myflames stopped); unknown:
#: interrupted or timed out after the statement may have reached the server.
#: "stopped": the person stopped a write that was under way (Import CSV); what
#: was kept is in rows_affected and the message.
AUDIT_STATUSES = ("pending", "ok", "error", "declined", "refused", "unknown", "stopped")
SURFACES = ("ui", "cli")
_TEXT_CAP = 20000


def os_user():
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")


def _connection_fields(connection, safety, engine, server_version):
    connection = connection if isinstance(connection, dict) else {}
    safety = safety or connection_safety(None, connection)
    port = connection.get("port")
    from .ssh_tunnel import target_text
    return {"profile_id": safety.get("profile_id"), "profile_name": safety.get("profile_name"),
            "connection_type": safety.get("type"), "read_only": bool(safety.get("read_only")),
            "host": connection.get("host"), "port": port if isinstance(port, int) else None,
            "db_user": connection.get("user"), "ssh": target_text(connection), "engine": engine,
            "server_version": server_version}


def _json(value, password):
    if value is None:
        return None
    text = json.dumps(redact_value(value, password), ensure_ascii=False, allow_nan=False, default=str)
    if len(text) <= _TEXT_CAP:
        return text
    truncated = {"truncated": True, "original_length": len(text), "preview": ""}
    # Measure the whole wrapper: quoting the serialized prefix escapes it again.
    # Redact after slicing too, since serialization can expose inventory names
    # in keys and truncation can change the text's credential boundaries.
    # Include any longer redaction replacements when finding a bounded prefix.
    lower, upper = 0, _TEXT_CAP
    while lower < upper:
        length = (lower + upper + 1) // 2
        truncated["preview"] = redact(text[:length], password)
        if len(json.dumps(truncated, ensure_ascii=False, allow_nan=False)) <= _TEXT_CAP:
            lower = length
        else:
            upper = length - 1
    truncated["preview"] = redact(text[:lower], password)
    return json.dumps(truncated, ensure_ascii=False, allow_nan=False)


def _row(operation, statements, surface, status, connection=None, safety=None, engine=None, server_version=None,
         target=None, verified=None, policy=None, password=None):
    if surface not in SURFACES:
        raise ValueError("surface must be 'ui' or 'cli'.")
    if status not in AUDIT_STATUSES:
        raise ValueError("Unknown audit status.")
    statements = [redact(s, password)[:_TEXT_CAP] for s in (statements or [])]
    row = {"id": uuid.uuid4().hex, "attempted_at": _now(), "finished_at": None, "status": status, "outcome": None,
           "surface": surface, "os_user": os_user(), "operation": str(operation)[:100],
           "statements": json.dumps(statements, ensure_ascii=False),
           "target": _json(target, password), "verified": _json(verified, password),
           "policy": _json(policy, password), "error_code": None, "message": None, "rows_affected": None,
           "after": None, "duration_ms": None}
    row.update(_connection_fields(connection, safety, engine, server_version))
    return row


def record_attempt(store, operation, statements, surface, connection=None, safety=None, engine=None,
                   server_version=None, target=None, verified=None, policy=None, password=None):
    """Write a ``pending`` record right before sending; returns its id.

    Raises when the record cannot be written, so the caller sends nothing.
    *connection* supplies host, port and user (a password in it is never
    stored); *safety* is :func:`connection_safety`; *target* is the identity
    the user confirmed and *verified* what was re-checked.
    """
    row = _row(operation, statements, surface, "pending", connection, safety, engine, server_version, target,
               verified, policy, password)
    store.audit_insert(row)
    return row["id"]


def _finish_fields(status, outcome=None, error=None, message=None, rows_affected=None, after=None,
                   duration_ms=None, password=None):
    if status not in AUDIT_STATUSES or status == "pending":
        raise ValueError("Finish an audit record with ok, error, declined, refused or unknown.")
    code = error if isinstance(error, int) and not isinstance(error, bool) else error_code(error)
    return {"finished_at": _now(), "status": status, "outcome": (str(outcome)[:100] if outcome else None),
            "error_code": code, "message": redact(message, password)[:_TEXT_CAP] if message else None,
            "rows_affected": rows_affected if isinstance(rows_affected, int) else None,
            "after": _json(after, password),
            "duration_ms": round(float(duration_ms), 3) if duration_ms is not None else None}


def complete(store, audit_id, status, outcome=None, error=None, message=None, rows_affected=None, after=None,
             duration_ms=None, password=None):
    """Finish a pending record: ``ok``, ``error``, ``declined``, ``refused``,
    or ``unknown`` (interrupted after the statement may have been sent)."""
    fields = _finish_fields(status, outcome, error, message, rows_affected, after, duration_ms, password)
    return store.audit_complete(audit_id, fields)


def record_outcome(store, operation, statements, surface, status, outcome=None, message=None, error=None,
                   connection=None, safety=None, engine=None, server_version=None, target=None, verified=None,
                   policy=None, password=None):
    """One finished record, written in one transaction, for an attempt that
    sent nothing (declined, refused) or failed before sending (error).
    Returns its id."""
    row = _row(operation, statements, surface, "pending", connection, safety, engine, server_version, target,
               verified, policy, password)
    row.update(_finish_fields(status, outcome=outcome, error=error, message=message, password=password))
    store.audit_insert(row)
    return row["id"]


def may_have_run(exc):
    """True when a failure leaves unknown whether the statement ran: an
    interrupt, a client time limit, or a connection lost during the query
    (client error 2013)."""
    if isinstance(exc, KeyboardInterrupt):
        return True
    text = str(exc)
    return (bool(getattr(exc, "guarded_unknown", False)) or bool(getattr(exc, "guarded_group", False))
            or "timed out" in text or error_code(text) in (2006, 2013) or "Lost connection to" in text)


# Server syntax errors echo the statement near the failure
# (share/messages_to_clients.txt: ... near '%-.80s' at line %d), in the
# server's lc_messages language. The echo can begin at or after the
# credential keyword (BY, AS, REPLACE, '=', mid-value), where no keyword
# pattern can hide the literal and no English wording can be recognized. When
# the failed statement carried a credential, store the error code prefix plus
# a fixed sentence instead of the server text, whatever the language.
CREDENTIAL_MESSAGE_OMITTED = "The server's text is not stored because the statement carried a credential."
_ERROR_MESSAGE_PREFIX = re.compile(
    r"\bERROR\s+[0-9]{3,5}(?:\s*\([0-9A-Za-z]{5}\))?(?:\s+at\s+line\s+[0-9]+)?\s*:")


def _credential_message(message, error=None):
    """The error code prefix plus CREDENTIAL_MESSAGE_OMITTED, never the server
    text. Used when redaction cannot hide the credential in the message."""
    prefix = ''
    if message:
        # At the start only: a password shaped like an error code inside the
        # echo must not be kept as the prefix.
        match = _ERROR_MESSAGE_PREFIX.match(message.lstrip())
        if match is not None:
            prefix = match.group()
    if not prefix:
        code = error if isinstance(error, int) and not isinstance(error, bool) else error_code(error)
        if code:
            prefix = 'ERROR %d:' % code
    if not prefix:
        return CREDENTIAL_MESSAGE_OMITTED
    return prefix + ' ' + CREDENTIAL_MESSAGE_OMITTED


class AuditTrail(object):
    """The audit records of one requested write, for a write path to call
    in order: :meth:`attempt` before sending, then :meth:`complete`; or
    :meth:`outcome` when nothing is sent, or :meth:`complete_unsent` when a
    pending attempt is refused before its client runs. :meth:`fail` records
    an exception at whatever point it happened. Completion failures leave the record
    pending ("outcome unknown") and never hide the write's own result."""

    def __init__(self, store, operation, surface, connection=None, safety=None, password=None, policy=None):
        self.store, self.operation, self.surface = store, operation, surface
        self.connection = {k: v for k, v in (connection or {}).items() if k != "password"}
        self.safety = safety
        self.password = password
        self.policy = policy
        self.id = None
        self.finished = False
        self.started = None
        self.engine = None
        self.server_version = None
        self._attempt_statements = ()

    def server(self, engine, server_version):
        self.engine, self.server_version = engine, server_version

    def attempt(self, statements, target=None, verified=None):
        self.started = time.monotonic()
        # Keep the sent statements so complete() can tell, only when a message
        # arrives, whether any of them carried a credential whose server echo
        # could reach the audit message; successful runs pay no extra
        # redaction pass.
        self._attempt_statements = statements or ()
        self.id = record_attempt(self.store, self.operation, statements, self.surface, self.connection, self.safety,
                                 self.engine, self.server_version, target, verified, self.policy, self.password)
        return self.id

    def complete(self, status, outcome=None, error=None, message=None, rows_affected=None, after=None):
        if self.id is None or self.finished:
            return
        self.finished = True
        duration = (time.monotonic() - self.started) * 1000.0 if self.started is not None else None
        # An error message can carry the server's echo of the failed
        # statement, and an unknown outcome can be built from raw client text
        # (fail() uses str(exc)) that may quote it the same way; every other
        # status's message is written by the app.
        if status in ("error", "unknown") and message and any(redact(s, self.password) != s
                                                              for s in self._attempt_statements):
            message = _credential_message(message, error)
        try:
            complete(self.store, self.id, status, outcome=outcome, error=error, message=message,
                     rows_affected=rows_affected, after=after, duration_ms=duration, password=self.password)
        except Exception:
            pass

    def complete_unsent(self, status, statements, outcome=None, message=None, error=None):
        """Finish a prepared attempt with only the reviewed, unsent statements.

        Call only when this packet's client never ran. Keep its guard for a
        client/login error or a server guard refusal. The store replaces SQL
        and completion fields in one pending-only update, so a completed row
        cannot be changed, including by another AuditTrail instance.
        """
        if not self.pending:
            return self.id
        self.finished = True
        duration = (time.monotonic() - self.started) * 1000.0 if self.started is not None else None
        try:
            fields = _finish_fields(status, outcome=outcome, error=error, message=message,
                                    duration_ms=duration, password=self.password)
            fields['statements'] = _row(self.operation, statements, self.surface,
                                        'pending', password=self.password)['statements']
            self.store.audit_complete(self.id, fields)
        except Exception:
            # As in complete(), a storage failure preserves the pending row
            # and must never replace the write path's own refusal.
            pass
        return self.id

    def outcome(self, statements, status, outcome=None, message=None, error=None, target=None, verified=None):
        if self.finished:
            return self.id
        self.finished = True
        try:
            self.id = record_outcome(self.store, self.operation, statements, self.surface, status, outcome=outcome,
                                     message=message, error=error, connection=self.connection, safety=self.safety,
                                     engine=self.engine, server_version=self.server_version, target=target,
                                     verified=verified, policy=self.policy, password=self.password)
        except Exception:
            pass
        return self.id

    def fail(self, exc, statements=()):
        """Record an exception. With a pending record (the statement may have
        been sent), an interrupt, time limit or lost connection finishes it as
        ``unknown`` and any other failure as ``error``; without one, an error
        record is written (nothing was sent)."""
        if self.finished:
            return
        text = "Interrupted." if isinstance(exc, KeyboardInterrupt) and not str(exc) else str(exc)
        if self.id is not None:
            if may_have_run(exc):
                self.complete("unknown", outcome="interrupted" if isinstance(exc, KeyboardInterrupt) else "timeout",
                              error=text, message=text + " The statement may have reached the server; its outcome "
                                                         "is unknown.")
            else:
                self.complete("error", outcome="error", error=text, message=text)
        else:
            self.outcome(list(statements), "error", outcome="error", message=text, error=text)

    @property
    def pending(self):
        """A record was written before sending and is not finished yet."""
        return self.id is not None and not self.finished


# ---- reading and exporting the audit trail -----------------------------------------------

AUDIT_CSV_COLUMNS = ("id", "attempted_at", "finished_at", "status", "outcome", "surface", "os_user", "operation",
                     "profile_name", "connection_type", "read_only", "host", "port", "user", "engine",
                     "server_version", "statements", "target", "verified", "error_code", "message",
                     "rows_affected", "duration_ms", "ssh")


def audit_object_report(store, server, kind, key, ssh=None):
    """Local history with an exact structured target and SSH endpoint."""
    if (not isinstance(server, str) or not 1 <= len(server) <= 300 or
            not re.fullmatch(r'.+:[0-9]{1,5}', server)):
        raise ValueError('server must be the audit host:port.')
    tunnel = None
    if ssh is not None:
        if (not isinstance(ssh, dict) or set(ssh) != {'host', 'user', 'port'} or
                not isinstance(ssh['host'], str) or not ssh['host'].strip() or len(ssh['host']) > 255 or
                not isinstance(ssh['user'], str) or len(ssh['user']) > 255 or
                isinstance(ssh['port'], bool) or not isinstance(ssh['port'], int) or not 0 <= ssh['port'] <= 65535 or
                any(ch in ssh['host'] + ssh['user'] for ch in ('\x00', '\n', '\r'))):
            raise ValueError('ssh must identify one SSH host, user and port.')
        from .ssh_tunnel import target_text
        tunnel = target_text({'ssh_host': ssh['host'], 'ssh_user': ssh['user'], 'ssh_port': ssh['port'] or None})
    fields = {'parameter': ('name',), 'account': ('name', 'host'), 'index': ('schema', 'table', 'index')}
    if not isinstance(kind, str) or kind not in fields:
        raise ValueError('kind must be index, parameter or account.')
    if kind == 'parameter' and isinstance(key, str):
        key = {'name': key}
    expected_fields = set(fields[kind]) | ({'role'} if kind == 'account' else set())
    if not isinstance(key, dict) or set(key) != expected_fields:
        raise ValueError('key must identify exactly one %s.' % kind)
    if kind == 'account' and not isinstance(key['role'], bool):
        raise ValueError('key.role must be true or false.')
    for field in fields[kind]:
        value = key[field]
        if (not isinstance(value, str) or len(value) > 256 or '\x00' in value or
                (not value and not (kind == 'account' and field in ('name', 'host')))):
            raise ValueError('key.%s must be object-name text.' % field)
    return {'schema_version': AUDIT_SCHEMA_VERSION, 'records': store.audit_object_records(server, kind, key, tunnel)}


def audit_object_matches(operation, target, engine, kind, key):
    """SQLite predicate. Old, malformed or insufficient targets fail closed."""
    try:
        target = json.loads(target) if target else None
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(target, dict):
        return False
    if kind == 'parameter':
        return (operation in ('set_global', 'set_persist', 'set_persist_only', 'set_session', 'reset_persist',
                              'topology.variable') and
                target.get('name') == key['name'])
    if kind == 'account':
        from .privileges import _name
        if engine not in ('mysql', 'mariadb'):
            return False
        try:
            account = _name(key['name'], key['host'], engine, key['role'])
        except ValueError:
            return False
        return operation.startswith('accounts.') and target.get('account') == account
    if kind == 'index':
        index = target.get('alter_table')
        return (operation == 'editor_run' and isinstance(index, dict) and
                all(index.get(field) == key[field] for field in ('schema', 'table', 'index')))
    # Never infer an index from its table or stored statement text.
    return False


def audit_report(store, since_days=None, server=None, limit=None, status=None, before=None, record_id=None):
    """The ``audit-1.0`` envelope: newest records first, with the retention
    setting. Every filter (*since_days*, *server*, *status*) applies before
    *limit*; *before* (a record id) continues a list after that record, and
    ``has_more`` says whether older records match."""
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100000):
        raise ValueError('limit must be an integer from 1 to 100000.')
    fetch = limit + 1 if limit is not None and limit < 100000 else limit
    records = store.audit_records(since_days=since_days, server=server, limit=fetch, status=status, before=before,
                                  record_id=record_id)
    more = fetch != limit and len(records) > limit
    return {"schema_version": AUDIT_SCHEMA_VERSION, "retention_days": store.audit_retention_days(),
            "records": records[:limit] if more else records, "has_more": more}


def _csv_cell(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    text = str(value)
    # Spreadsheets run cells that start with these as formulas.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def audit_csv(records):
    """Records as CSV (one row per record; statements joined by newlines)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(AUDIT_CSV_COLUMNS)
    for r in records:
        c = r.get("connection") or {}
        values = {"profile_name": c.get("profile_name"), "connection_type": c.get("type"),
                  "read_only": c.get("read_only"), "host": c.get("host"), "port": c.get("port"),
                  "user": c.get("user"), "ssh": c.get("ssh"), "engine": c.get("engine"),
                  "server_version": c.get("server_version"),
                  "statements": "\n".join(r.get("statements") or [])}
        writer.writerow([_csv_cell(values[k] if k in values else r.get(k)) for k in AUDIT_CSV_COLUMNS])
    return buffer.getvalue()


def audit_export(store, fmt="json", since_days=None, server=None, status=None, record_id=None):
    """``{"format", "content", "mime", "filename"}`` for every matching record."""
    if fmt not in ("json", "csv"):
        raise ValueError("Choose export format 'json' or 'csv'.")
    report = audit_report(store, since_days=since_days, server=server, status=status, record_id=record_id)
    report.pop("has_more", None)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    if fmt == "csv":
        content, mime = audit_csv(report["records"]), "text/csv"
    else:
        content, mime = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n", "application/json"
    return {"format": fmt, "content": content, "mime": mime, "filename": "myflames-audit-%s.%s" % (stamp, fmt)}
