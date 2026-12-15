"""Who is blocking whom: a lock report for MySQL and MariaDB, plus one guarded KILL.

:func:`lock_report` returns the ``locks-1.1`` envelope behind
the workspace's Locks tab: open InnoDB transactions,
row locks, row lock waits, metadata lock waits, one blocking tree over all of
them with the root blockers marked, DDL statements waiting for a metadata lock
with their blockers and the sessions queued behind them, whether this account
may end other sessions, and the latest detected deadlock.

The report only reads: every statement is a SELECT or SHOW, with no
instrument or consumer updates and no ``innodb_status_output_locks``. (SHOW
ENGINE INNODB STATUS restarts the per-second averages it prints, as it does
for every reader.) The one write is :func:`kill_session`, which runs a single
``KILL`` or ``KILL QUERY`` only when a person asks for it and confirms, and
only after re-reading the session and checking it is still the one they saw.
Nothing here kills automatically or in bulk.

Verified against server source (mysql-server 9.7 trunk "M/", mariadb-server
13.0 trunk "Ma/"; older tags where noted):

* MySQL lists every InnoDB table and record lock, granted and waiting, in
  ``performance_schema.data_locks`` (M/storage/perfschema/table_data_locks.cc:
  54-68) and the waits in ``data_lock_waits``. Both need only SELECT on the
  table. ``ENGINE`` is ``INNODB`` (M/storage/innobase/handler/p_s.cc:134).
* Reading data_locks or data_lock_waits (scan and lookup by lock id) holds
  the global lock-system latch per batch on MySQL
  before 8.0.40, on 8.1.0 to 8.4.2, and on 9.0.x (``Global_exclusive_latch_guard``
  in p_s.cc at tags mysql-8.0.39, 8.3.0, 8.4.2, 9.0.1; 8.0.20 and earlier take
  the single lock_sys mutex). 8.0.40, 8.4.3 and 9.1.0 latch one shard at a
  time (Bug#36302624).
* MySQL 5.7 has no data_locks: it lists row locks in
  ``information_schema.INNODB_LOCKS`` and the waits in ``INNODB_LOCK_WAITS``
  (5.7.44 storage/innobase/handler/i_s.cc), with MariaDB's columns and lock
  mode words (``lock_get_mode_str``, 5.7.44 lock/lock0lock.cc:6587-6626), and
  only the waiting locks and the locks blocking them (trx/trx0i_s.cc:
  1133-1150). MySQL 8.0.1 replaced both tables with data_locks and
  data_lock_waits (tags mysql-8.0.0 and mysql-8.0.1). 5.7 ships the
  ``wait/lock/metadata/sql/mdl`` instrument disabled (5.7.44
  storage/perfschema/pfs_instr_class.cc:251-256); 8.0.2 and later enable it
  (still off at mysql-8.0.1 pfs_instr_class.cc:276). 5.7 ends
  another user's session only with SUPER (5.7.44 sql/sql_parse.cc:6472-6473):
  CONNECTION_ADMIN arrived with 8.0's dynamic privileges (mysql-8.0.1
  sql/sql_parse.cc:6545) and SYSTEM_USER with 8.0.16. Without PROCESS, 5.7's
  INNODB_TRX, INNODB_LOCKS and INNODB_LOCK_WAITS raise an error too (5.7.44
  storage/innobase/handler/i_s.cc:1290).
* ``information_schema.INNODB_TRX``, and on MariaDB and MySQL 5.7
  ``INNODB_LOCKS`` and ``INNODB_LOCK_WAITS``, raise an error without PROCESS
  (``check_global_access(thd, PROCESS_ACL)``: M/storage/innobase/handler/
  i_s.cc:797, Ma/storage/innobase/handler/i_s.cc:177,975,1213,1473).
  ``trx_query`` is cut at 1024 bytes and LOCK_DATA at 8192 bytes
  (Ma/storage/innobase/include/trx0i_s.h:42-46; M/.../trx0i_s.cc).
* MariaDB ``INNODB_LOCKS`` lists only waiting locks and the locks blocking
  them; ``lock_mode`` is one of S, S,GAP, X, X,GAP, IS, IS,GAP, IX, IX,GAP,
  AUTO_INC (Ma/storage/innobase/handler/i_s.cc:573-584), so record-only and
  next-key locks both read X, and insert intention reads X,GAP.
* Statement rollback (KILL QUERY) does not release InnoDB row locks; they are
  freed at commit or rollback of the whole transaction (``lock_release``;
  MariaDB ``lock_release_on_rollback`` only serves CREATE TABLE rollback,
  Ma/storage/innobase/lock/lock0lock.cc:5127-5129).
* Table lock compatibility (IS, IX, S, X, AUTO-INC):
  M/storage/innobase/include/lock0priv.h:593-599 (same in MariaDB).
  Gap locks only block insert intention; insert intention blocks nothing:
  M/storage/innobase/lock/lock0lock.cc:590-615.
* Metadata lock compatibility (granted and default priority matrices) for
  object and scoped locks: M/sql/mdl.cc:2078-2290, Ma/sql/mdl.cc:2155-2270.
  MySQL scoped namespaces: M/sql/mdl.cc:822-836; MariaDB uses the scoped
  strategy for SCHEMA only and its own strategy for BACKUP (Ma/sql/mdl.cc:
  1110-1124). P_S names: M/storage/perfschema/pfs_column_types.cc:42-62,
  table_helper.cc:1345-1390; Ma/storage/perfschema/table_helper.cc:520-660.
* MariaDB ships ``performance_schema`` itself OFF (Ma/sql/sys_vars.cc:90-92),
  the ``wait/lock/metadata/sql/mdl`` instrument disabled
  (Ma/storage/perfschema/pfs_instr_class.cc:233-236) and the
  ``events_statements_current`` consumer off (Ma/sql/mysqld.cc:861-865);
  MySQL enables both (M/sql/sys_vars.cc:650-655). Metadata locks are recorded
  only when ``global_instrumentation`` and the instrument are on
  (Ma/storage/perfschema/pfs.cc:6795-6798).
* Deadlock report text: M/storage/innobase/lock/lock0lock.cc:4250-4320,
  6060-6097 (``*** (n) TRANSACTION``, ``HOLDS THE LOCK(S)``, ``WAITING FOR
  THIS LOCK TO BE GRANTED``, ``WE ROLL BACK TRANSACTION (n)``); MariaDB adds
  ``*** CONFLICTING WITH:`` and prints ``MariaDB thread id``
  (Ma/storage/innobase/lock/lock0lock.cc:7182-7290, Ma/sql/sql_show.cc:11498).
* KILL privileges. MySQL ends another user's session for SUPER or
  CONNECTION_ADMIN, and any session whose login user name equals the
  killer's (``Security_context::user_matches`` compares names only, not
  hosts); a session of a SYSTEM_USER account also needs SYSTEM_USER
  (M/sql/sql_parse.cc ``kill_one_thread``). MariaDB needs CONNECTION ADMIN
  (``PRIV_KILL_OTHER_USER_PROCESS``): SUPER also counts from 10.5.2 to 10.11,
  and from 11.0 only for accounts whose grants were stored by an earlier
  version (``ALLOWED_BY_SUPER_BEFORE_110000``, Ma/sql/privilege.h,
  Ma/sql/sql_acl.cc). Plain SHOW GRANTS includes the roles active in the
  session (M/sql/sql_show.cc ``Sql_cmd_show_grants``; MariaDB
  ``current_user_and_current_role``), and every myflames statement opens a new
  session, so it sees the same default roles as the session that runs KILL.
* KILL CONNECTION rolls back the open transaction in ``THD::cleanup`` and only
  then releases its metadata locks (M/sql/sql_class.cc, Ma/sql/sql_class.cc),
  so the locks stay held while a large rollback runs; a prepared XA
  transaction is detached instead (MySQL keeps its metadata locks in
  MDL_context_backup_manager; MariaDB's trans_xa_detach releases them,
  Ma/sql/xa.cc). On MySQL 8.0.29+ ``xa_detach_on_prepare`` (ON by default)
  detaches it at XA PREPARE, and P_S keeps naming the session as the owner of
  its metadata locks, so ending that session releases nothing; myflames
  recognizes such a session by its last statement, XA PREPARE (from
  events_statements_current). KILL QUERY on an idle
  session does nothing: the flag is reset when the next command starts
  (M/sql/sql_class.cc ``THD::awake``, M/sql/sql_parse.cc ``dispatch_command``,
  Ma ``reset_kill_query``).
* The process list's "Killed" command is not proof that a session is ending:
  MariaDB also shows it after KILL QUERY on an idle session, and MySQL's
  performance_schema.threads never shows it (Ma/sql/sql_show.cc,
  M/sql/sql_show.cc). INNODB_TRX trx_state 'ROLLING BACK' can describe either
  statement or full rollback; a second KILL CONNECTION is harmless on both
  engines and ends a transaction left open after statement rollback.
* trx_rows_modified is InnoDB's undo record count (trx->undo_no): roughly the
  rows inserted, updated or deleted, where a row changed twice counts twice.
* ALTER TABLE opens the table with SHARED_UPGRADABLE and upgrades it to
  EXCLUSIVE (at the start, the end, or both, depending on the algorithm;
  M/sql/sql_table.cc ``mysql_inplace_alter_table``), waiting up to
  ``lock_wait_timeout`` (default 31536000 s on MySQL, 86400 s on MariaDB,
  sys_vars.cc). A pending EXCLUSIVE request has priority, so new SHARED_READ
  and SHARED_WRITE requests queue behind it (the waiting matrices above).
* MariaDB's optional METADATA_LOCK_INFO plugin lists granted metadata locks
  only, with THREAD_ID as the connection id and LOCK_MODE as ``MDL_*``, and no
  privilege check (Ma/plugin/metadata_lock_info/metadata_lock_info.cc).
"""
import datetime
import hashlib
import hmac
import re
import secrets
import time

from . import dbops
from .connector import ConnectorError, unescape_mysql
from .locks_text import (
    DDL_LIKELY_MAX,
    _PRECISION_HEAD,
    _ddl_lines,
    _edge_wait,
    _lock_text,
    _one_line,
    _rows,
    _same_name,
    _secs,
    _tree_lines,
    _who,
    format_text,
    no_connection_text,
)
from .perf_common import _denied, _reason, _server, conn_identity
from .reviewed_writes import same_reviewed_value

SCHEMA_VERSION = "locks-1.1"
KILL_SCHEMA_VERSION = "kill-1.0"
#: The one write: KILL statements carry their own tag (and reach the server with --comments).
KILL_TAG = "/*myflames:kill*/ "
#: A blocker that changed at least this many rows gets a long-rollback warning.
LARGE_ROLLBACK_ROWS = 10000
#: Lock statements carry the capture-tag prefix so ``top`` excludes them.
LOCKS_TAG = "/*myflames:locks*/ "
#: INNODB_TRX timestamps use the OS zone, while NOW() uses the session zone.
# Keep local: sessions.py imports this module, so importing its constant cycles.
SYSTEM_TIME_ZONE = "SET SESSION time_zone = 'SYSTEM'; "
#: The current time in the OS zone, for a session whose time_zone must stay
#: as it is (the editor's own session): 'SYSTEM' is always a known zone name
#: (M/sql/tztime.cc:1150, Ma/sql/tztime.cc:1683), with or without zone tables.
SYSTEM_NOW = "CONVERT_TZ(UTC_TIMESTAMP(), '+00:00', 'SYSTEM')"
MAX_LIMIT = 5000
MAX_MDL_EDGES = 5000
MAX_TREE_DEPTH = 128
MAX_TREE_NODES = 5000
MAX_TREE_EDGES = 5000
TEXT_CAP = 4096
# P_S threads silently caps PROCESSLIST_INFO at this many UTF-8 bytes.
PS_INFO_BYTES = 1024
LOCK_DATA_CAP = 512
SERVER_LOCK_DATA_MAX = 8192
SERVER_TRX_QUERY_MAX = 1024
RAW_DEADLOCK_CAP = 65536
#: The most characters SHOW ENGINE INNODB STATUS prints for one session's
#: statement: MySQL prints at most 3,000 bytes of it in a deadlock and 600
#: elsewhere (storage/innobase/lock/lock0lock.cc:6083, 4460;
#: handler/ha_innodb.cc:2313-2327), MariaDB a 3,072-byte buffer with the
#: thread line (storage/innobase/handler/ha_innodb.cc:2238).
STATUS_STATEMENT_MAX = 4096
#: Record dumps longer than this are cut at a field line before redaction,
#: so one pass over a piece of the status text stays short (InnoDB prints 30
#: bytes of every field of a locked record, storage/innobase/rem/
#: rem0rec.cc:1542-1547, so one record can print about 100,000 characters).
STATUS_PIECE_CHARS = 16384
DEADLOCK_RECORDS_CAP = 5

KILL_NOTE = ("myflames ends a session only when you choose Kill blocker "
             "and confirm. KILL QUERY n stops only the running statement; inside a "
             "transaction (after START TRANSACTION or BEGIN, or with autocommit=0), the transaction stays open and keeps its row and metadata "
             "locks until it commits or rolls back (in autocommit mode the statement is the "
             "whole transaction). KILL n closes the connection and rolls back its open "
             "transaction, which can take a while after many changes; its locks stay until the "
             "rollback ends. A prepared XA transaction survives both; end it with XA COMMIT or "
             "XA ROLLBACK.")
IMPLICIT_NOTE = ("Rows a transaction inserted, and index entries its updates wrote, are "
                 "protected by implicit locks, which InnoDB lists only after another session "
                 "conflicts with them. A transaction can hold more locks than the list shows.")
#: MySQL 5.7 with Performance Schema off: row locks still come from information_schema.
MYSQL57_PS_OFF_MDL_NOTE = (
    "Performance Schema is off, so metadata locks, such as a table held open while ALTER TABLE waits, "
    "are not visible. To see them, add performance_schema=ON and "
    "performance-schema-instrument='wait/lock/metadata/sql/mdl=ON' under [mysqld] in my.cnf and "
    "restart.")
MARIADB_PS_OFF_MDL_NOTE = (
    "Performance Schema is off (the MariaDB default), so metadata locks, such as a table held open "
    "while ALTER TABLE waits, are not visible. To see them, add performance_schema=ON and "
    "performance-schema-instrument='wait/lock/metadata/sql/mdl=ON' under [mysqld] in my.cnf and "
    "restart.")
SNAPSHOT_NOTE = ("Each section comes from a separate query, so a lock can appear or "
                 "disappear between sections.")

# ---- metadata lock compatibility (see module docstring) --------------------

_X, _S, _SH, _SR, _SW, _SWLP, _SU, _SRO, _SNW, _SNRW, _IX = (
    "EXCLUSIVE", "SHARED", "SHARED_HIGH_PRIO", "SHARED_READ", "SHARED_WRITE",
    "SHARED_WRITE_LOW_PRIO", "SHARED_UPGRADABLE", "SHARED_READ_ONLY",
    "SHARED_NO_WRITE", "SHARED_NO_READ_WRITE", "INTENTION_EXCLUSIVE")
#: A request of type K cannot be granted while another session holds one of these.
OBJECT_GRANTED_CONFLICTS = {
    _S: {_X}, _SH: {_X}, _SR: {_X, _SNRW},
    _SW: {_X, _SNRW, _SNW, _SRO}, _SWLP: {_X, _SNRW, _SNW, _SRO},
    _SU: {_X, _SNRW, _SNW, _SU}, _SRO: {_X, _SNRW, _SWLP, _SW},
    _SNW: {_X, _SNRW, _SNW, _SU, _SWLP, _SW},
    _SNRW: {_X, _SNRW, _SNW, _SRO, _SU, _SWLP, _SW, _SR},
    _X: {_X, _SNRW, _SNW, _SRO, _SU, _SWLP, _SW, _SR, _SH, _S},
}
#: ...and it queues behind a waiting request of one of these (default priority
#: matrix; max_write_lock_count defaults to the maximum, so it rarely changes).
OBJECT_WAITING_CONFLICTS = {
    _S: {_X}, _SH: set(), _SR: {_X, _SNRW}, _SW: {_X, _SNRW, _SNW},
    _SWLP: {_X, _SNRW, _SNW, _SRO}, _SU: {_X}, _SRO: {_X, _SNRW, _SW},
    _SNW: {_X}, _SNRW: {_X}, _X: set(),
}
SCOPED_GRANTED_CONFLICTS = {_IX: {_X, _S}, _S: {_X, _IX}, _X: {_X, _S, _IX}}
SCOPED_WAITING_CONFLICTS = {_IX: {_X, _S}, _S: {_X}, _X: set()}
MYSQL_SCOPED = ("GLOBAL", "TABLESPACE", "SCHEMA", "COMMIT", "BACKUP LOCK",
                "RESOURCE_GROUPS", "FOREIGN KEY", "CHECK CONSTRAINT")
MDL_SHORT = {_X: "X", _S: "S", _SH: "SH", _SR: "SR", _SW: "SW", _SWLP: "SWLP",
             _SU: "SU", _SRO: "SRO", _SNW: "SNW", _SNRW: "SNRW", _IX: "IX"}
MDL_EXPLAIN = {
    _SR: "Shared read: a statement is reading the table, or a transaction read it and has not "
         "ended (on MariaDB, also LOCK TABLES ... READ on InnoDB tables).",
    _SW: "Shared write: a statement is changing rows or running SELECT ... FOR UPDATE, or a "
         "transaction did so and has not ended.",
    _SWLP: "Shared write, low priority (LOW_PRIORITY writes).",
    _SU: "Shared upgradable: ALTER TABLE and similar DDL take this first, then upgrade it.",
    _SRO: "Shared read only: LOCK TABLES ... READ (MySQL).",
    _SNW: "Shared no write: lets others read but not write (for example ALTER TABLE's copy phase).",
    _SNRW: "Shared no read write: LOCK TABLES ... WRITE.",
    _X: "Exclusive: DDL such as ALTER, DROP, RENAME or TRUNCATE needs the object to itself.",
    _S: "Shared: reads only the definition.",
    _SH: "Shared high priority: reads the definition (for example information_schema queries).",
    _IX: "Intention exclusive: a statement that may change data or metadata (scoped lock).",
}


def _mdl_rules(engine, object_type, lock_type):
    """(granted conflicts, waiting conflicts) or (None, None) when unknown."""
    if engine == "mysql" and object_type in MYSQL_SCOPED or engine == "mariadb" and object_type == "SCHEMA":
        table = SCOPED_GRANTED_CONFLICTS, SCOPED_WAITING_CONFLICTS
    elif engine == "mariadb" and object_type == "BACKUP":
        return None, None
    else:
        table = OBJECT_GRANTED_CONFLICTS, OBJECT_WAITING_CONFLICTS
    if lock_type not in table[0]:
        return None, None
    return table[0][lock_type], table[1].get(lock_type, set())


# ---- row lock modes in plain language --------------------------------------

def explain_lock_mode(engine, lock_type, mode, lock_data=None):
    """Return (short label, one-sentence plain-language explanation).

    *engine* is ``mysql`` for data_locks mode words, or ``mariadb`` or
    ``mysql-5.7`` for the INNODB_LOCKS words those servers print."""
    mode = (mode or "").upper().replace(" ", "")
    flags = set(mode.split(",")[1:]) if mode else set()
    base = mode.split(",")[0] if mode else ""
    strength = {"S": "shared", "X": "exclusive"}.get(base, "")
    if (lock_type or "").upper() == "TABLE":
        table = {
            "IS": ("intention shared", "The transaction is read-locking some rows of this table "
                   "(SELECT ... FOR SHARE). It conflicts only with a whole-table exclusive lock."),
            "IX": ("intention exclusive", "The transaction is write-locking some rows of this table "
                   "(UPDATE, DELETE, INSERT, SELECT ... FOR UPDATE). Intention locks never block each "
                   "other; this one conflicts only with whole-table S and X locks."),
            "S": ("table shared", "The whole table is read-locked (for example LOCK TABLES ... READ). "
                  "Writers to any row must wait."),
            "X": ("table exclusive", "The whole table is locked exclusively; every other lock on it waits."),
            "AUTO_INC": ("AUTO-INC", "Hands out AUTO_INCREMENT values. It is released when the inserting "
                         "statement ends, not at commit, and conflicts with other AUTO-INC, S and X table locks."),
        }
        return table.get(base, (mode.lower() or "table lock", "A table-level lock."))
    supremum = bool(lock_data) and "supremum pseudo-record" in lock_data
    tail = (" This one sits on the supremum, the marker after the last record of the page, "
            "so it guards the open-ended gap at the end of the range.") if supremum else ""
    if "PREDICATE" in flags or "PRDT_PAGE" in flags:
        return "predicate", "A predicate lock on a spatial (R-tree) index."
    if engine in ("mariadb", "mysql-5.7"):
        product = "MariaDB" if engine == "mariadb" else "MySQL 5.7"
        if "GAP" in flags:
            return ("gap or insert intention", "%s shows gap locks and insert-intention locks "
                    "both as %s,GAP. A gap lock stops other transactions from inserting before this "
                    "record without locking the record; an insert intention is an INSERT waiting to "
                    "add a row in that gap.%s" % (product, base, tail))
        return ("record or next-key", "%s shows record-only and next-key locks both as %s. "
                "It locks this index record (%s) and, for a next-key lock, the gap before it.%s"
                % (product, base, strength, tail))
    if "INSERT_INTENTION" in flags:
        return ("insert intention", "An INSERT waiting to add a row in the gap before this record. "
                "It waits only for gap or next-key locks other transactions hold there; inserts into "
                "the same gap do not block each other.%s" % tail)
    if "GAP" in flags:
        return ("gap", "Locks the gap before this record, not the record, so no other transaction "
                "can insert there. Gap locks never conflict with each other, only with inserts.%s" % tail)
    if "REC_NOT_GAP" in flags:
        return ("record only", "Locks only this index record (%s); the gap before it stays open."
                % (strength or "lock"))
    if base in ("S", "X"):
        return ("next-key", "Locks this index record (%s) and the gap before it, so no other "
                "transaction can change it or insert just before it. REPEATABLE READ uses these "
                "for locking reads and range scans.%s" % (strength, tail))
    return (mode.lower() or "lock", "A record lock.")


# ---- helpers ---------------------------------------------------------------

def _null(value):
    return None if value in (None, "NULL") else value


def _int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _q(conn, sql):
    """Run tagged SQL; return rows of unescaped strings with NULL as None."""
    reader = getattr(conn, "query_lock_rows", None)
    if reader is not None:
        # ALTER review shares the editor's session: preserve its time_zone.
        prefix = SYSTEM_TIME_ZONE + LOCKS_TAG
        if sql.startswith(prefix):
            sql = sql[len(prefix):].replace("NOW()", SYSTEM_NOW)
        return reader(LOCKS_TAG + sql)
    text = conn.run(LOCKS_TAG + sql, extra_flags=["--comments"])
    rows = []
    # Batch mode escapes only \0, \t, \n and \\; a raw \r (a CRLF statement)
    # must not split a row, so split on \n alone, not str.splitlines().
    for line in text.replace("\r\n", "\n").split("\n"):
        if line:
            rows.append([_null(unescape_mysql(c)) for c in line.split("\t")])
    return rows


def _needs_process(exc):
    text = str(exc)
    return "PROCESS" in text or "1227" in text


def _cap(text, limit):
    """(text cut to *limit* characters, whether it was cut)."""
    if text is None:
        return None, False
    if len(text) > limit:
        return text[:limit - 1] + "…", True
    return text, False


def _redact_sql(text, budget=None):
    """Project SQL text through the report's dbops.RedactBudget (a fresh one
    when None), preserving None/empty strings. Past the budget, or on a
    redaction error, the text is dbops.REDACT_OMITTED."""
    if not text:
        return text
    return (budget if budget is not None else dbops.RedactBudget()).redact(text)[0]


def _redact_cap(text, limit, budget=None):
    """Redact *text* through *budget* (as _redact_sql) and cap it to *limit*
    characters, preserving raw truncation."""
    if text is None:
        return None, False
    raw_cut = len(text) > limit
    capped, cut = _cap(_redact_sql(text, budget), limit)
    return capped, raw_cut or cut


_STATEMENT_KEYS = ("statement", "query", "current_statement", "last_statement", "info")


def _mark_omitted(*parts):
    """Set info_omitted on every row (a dict) of *parts* whose statement text
    the redaction budget omitted; return how many rows that is."""
    count, seen, stack = 0, set(), list(parts)
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict) and id(item) not in seen:
            seen.add(id(item))
            if any(item.get(k) == dbops.REDACT_OMITTED for k in _STATEMENT_KEYS):
                item["info_omitted"] = True
                count += 1
            stack.extend(v for v in item.values() if isinstance(v, (dict, list)))
    return count


def innodb_lock_tables(engine, ver):
    """True when row locks come from information_schema.INNODB_LOCKS and
    INNODB_LOCK_WAITS: on MariaDB, and on MySQL before 8.0.1 (MySQL 5.7),
    which has no performance_schema.data_locks. An unknown version (an empty
    or zero tuple) counts as a current MySQL."""
    if engine == "mariadb":
        return True
    ver = tuple(ver or ())[:3]
    return engine == "mysql" and any(ver) and ver < (8, 0, 1)


def lock_product(engine, ver):
    """The product name the INNODB_LOCKS notes use: MariaDB or MySQL 5.7."""
    return "MariaDB" if engine == "mariadb" else "MySQL 5.7"


def blocking_transactions_query(engine, ver, trx_id, thread_expression, limit):
    """Bounded wait identities for one editor transaction, using the same
    engine split as the full wait reader. Count transactions, not lock edges.

    Arguments are app-built integers and a trusted own-thread expression.
    Do not join data_locks: the meter does not need lock payloads or their
    additional InnoDB latch cost. LIMIT bounds returned identities, not the
    server's work materializing information_schema on older engines.
    """
    if innodb_lock_tables(engine, ver):
        return ("SELECT DISTINCT requesting_trx_id AS waiting_id FROM information_schema.INNODB_LOCK_WAITS "
                "WHERE blocking_trx_id = %d LIMIT %d" % (int(trx_id), int(limit)))
    return ("SELECT DISTINCT REQUESTING_ENGINE_TRANSACTION_ID AS waiting_id "
            "FROM performance_schema.data_lock_waits WHERE ENGINE = 'INNODB' "
            "AND REQUESTING_ENGINE_TRANSACTION_ID IS NOT NULL AND BLOCKING_THREAD_ID = "
            + thread_expression + " LIMIT %d" % int(limit))


def data_locks_latch_caution(engine, ver):
    """True when reading data_locks holds InnoDB's global lock-system latch."""
    if engine != "mysql" or innodb_lock_tables(engine, ver):
        return False
    return (ver < (8, 0, 40) or (8, 1, 0) <= ver < (8, 4, 3) or (9, 0, 0) <= ver < (9, 1, 0))


def _ids(values):
    out = []
    for v in values:
        if isinstance(v, int) and not isinstance(v, bool) and v > 0 and v not in out:
            out.append(v)
    return out


_TABLE_NAME = re.compile(r"^`((?:[^`]|``)*)`\.`((?:[^`]|``)*)`(?:\s*/\*\s*Partition\s*`((?:[^`]|``)*)`)?")


def _split_table(name):
    """`db`.`t` (MariaDB INNODB_LOCKS / status output) -> (schema, table, partition)."""
    if not name:
        return None, None, None
    match = _TABLE_NAME.match(name)
    if not match:
        return None, name, None
    unq = [g.replace("``", "`") if g is not None else None for g in match.groups()]
    return unq[0], unq[1], unq[2]


def _lock(engine, lock_id, trx_id, schema, table, partition, index, lock_type, mode, status,
          data, data_len, ps_thread=None):
    data, cut = _cap(data, LOCK_DATA_CAP)
    length = _int(data_len)
    label, why = explain_lock_mode(engine, lock_type, mode, data)
    record = (lock_type or "").upper() == "RECORD"
    return {
        "lock_id": lock_id, "trx_id": trx_id, "connection_id": None, "ps_thread_id": ps_thread,
        "schema": schema, "table": table, "partition": partition, "index": index,
        "lock_type": (lock_type or "").upper() or None, "mode": mode, "status": status,
        "lock_data": data,
        # The server silently cuts LOCK_DATA at 8 KB; myflames shows 512 characters.
        "lock_data_truncated": bool(cut or (length is not None and length >= SERVER_LOCK_DATA_MAX - 4)),
        "lock_data_missing": record and data is None,
        "mode_label": label, "explain": why,
    }


# ---- the report ------------------------------------------------------------

class _Report(object):
    def __init__(self, engine, version, ver, ps_on, limit, scope):
        self.engine, self.version, self.ver, self.ps_on = engine, version, ver, ps_on
        self.server_identity = {}
        self.limit, self.scope = limit, scope
        self.notes = []
        #: Row locks from information_schema.INNODB_LOCKS (MariaDB, MySQL 5.7).
        self.lock_tables = innodb_lock_tables(engine, ver)
        #: The mode words of those rows (explain_lock_mode).
        self.lock_words = ("mysql" if not self.lock_tables else "mariadb" if engine == "mariadb"
                           else "mysql-5.7")
        self.caps = {
            "performance_schema": ps_on, "process_privilege": None,
            "transactions": False, "row_locks": "none", "lock_waits": False,
            "metadata_locks": False, "mdl_instrument": None, "last_statement": False,
            "deadlock": False, "data_locks_global_latch": data_locks_latch_caution(engine, ver),
            "metadata_lock_info": None,
        }
        self.trx_autocommit = {}
        self.trx = []
        self.trx_by_id = {}
        self.waits = []
        self.locks = []
        self.mdl_locks = []
        self.mdl_waits = []
        self.sessions = {}
        self.ps_threads = {}
        #: Sessions in a metadata lock wait state (from the process list).
        self.mdl_waiters = []
        #: Granted table metadata locks from MariaDB's METADATA_LOCK_INFO plugin.
        self.mli_locks = []
        self.kill_privilege = None
        #: connection id -> its prepared XA transaction (MySQL; see _read_xa_states).
        self.xa = {}
        self.truncated = {"transactions": False, "row_locks": False, "waits": False,
                          "metadata_locks": False}

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def no_process(self, exc):
        self.caps["process_privilege"] = False
        if self.lock_tables:
            self.note("Without the PROCESS privilege %s hides information_schema.INNODB_TRX, "
                      "INNODB_LOCKS and INNODB_LOCK_WAITS and SHOW ENGINE INNODB STATUS, so "
                      "transactions, row locks, row lock waits and the latest deadlock are missing. "
                      "Grant it with: GRANT PROCESS ON *.* TO <user>;" % lock_product(self.engine, self.ver))
        else:
            self.note("Without the PROCESS privilege MySQL hides information_schema.INNODB_TRX and "
                      "SHOW ENGINE INNODB STATUS, so transaction ages, isolation levels and the "
                      "latest deadlock are missing. Row locks and waits still come from "
                      "performance_schema; their owner is the lock's thread, which can be another "
                      "session when InnoDB converted an implicit lock. Grant it with: "
                      "GRANT PROCESS ON *.* TO <user>;")


def _check_limit(limit):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ValueError("Choose a limit from 1 to %d." % MAX_LIMIT)
    return limit


def lock_report(conn, limit=500, waits_only=False, deadlock_only=False, identity=False):
    """Return the ``locks-1.1`` report. Read-only; see the module docstring.

    ``waits_only`` skips the full lock list, held metadata locks and the
    deadlock (cheaper on a busy server); ``deadlock_only`` reads only
    SHOW ENGINE INNODB STATUS. Sections the server or the user's privileges
    do not allow stay empty, and ``notes`` says why.
    """
    limit = _check_limit(limit)
    if waits_only and deadlock_only:
        raise ValueError("Choose either waits only or the deadlock only.")
    scope = "deadlock" if deadlock_only else "waits" if waits_only else "all"
    engine, version, ver, ps_on = _server(conn)
    r = _Report(engine, version, ver, ps_on, limit, scope)
    r.identity = conn_identity(conn, engine, version)
    # Bind a later Kill confirmation to the server that supplied this report.
    # Only the workspace asks (identity=True).
    r.server_identity = {}
    if identity:
        try:
            keys, projection = _identity_projection(engine)
            rows = _q(conn, "SELECT " + projection)
            r.server_identity = _identity_row(keys, rows[0]) if rows else {}
        except ConnectorError:
            r.note("Could not read the server identity; refresh before using Kill.")
    if not deadlock_only:
        _read_transactions(conn, r)
        _read_waits(conn, r)
        if not waits_only:
            _read_locks(conn, r)
        _read_mdl(conn, r, waits_only)
        _read_mdl_waiters(conn, r)
        _read_metadata_lock_info(conn, r)
        _read_sessions(conn, r)
        for waiter in r.mdl_waiters:
            r.sessions.setdefault(waiter["connection_id"], waiter)
        _resolve_owners(r)
        _read_last_statements(conn, r)
        _read_xa_states(conn, r)
        # One best-effort transaction-scope read for the running InnoDB sessions.
        trx_connections = {t["connection_id"] for t in r.trx}
        candidates = [session for cid, session in r.sessions.items()
                      if _running(session) and cid in trx_connections]
        r.trx_autocommit = _read_trx_autocommit(
            lambda sql: _q(conn, sql),
            [session.get("ps_thread_id") for session in candidates]) if ps_on else {}
        r.kill_privilege = read_kill_privilege(conn, engine, ver)
    # One redaction budget for the whole read: the rows' statements first,
    # shortest first, then the latest deadlock's statements and raw text.
    budget = _report_budget(r)
    deadlock = None
    if not waits_only:
        deadlock = _read_deadlock(conn, r, budget)
        if deadlock is not None and deadlock.get("raw_omitted"):
            r.note("Part of the latest deadlock's raw text was omitted: redacting it took longer than the "
                   "report's %s s CPU limit. Refresh to read it." % _budget_seconds())
    return _assemble(r, deadlock, waits_only, budget)


def session_wait_edges(reader, server, sessions, transactions, process):
    """Reuse the bounded Locks readers with Processlist's existing snapshot.

    No transaction, server identity, kill-privilege or deadlock reads. The
    adapter keeps these reads under the calling view's tag and timeout.
    """
    class Connection(object):
        def query_lock_rows(self, sql):
            return reader.rows(sql.replace(LOCKS_TAG, ""))

    conn = Connection()
    r = _Report(server.engine, server.version, server.version_tuple, server.ps_on, 1000, "waits")
    r.caps["process_privilege"] = process
    r.trx = [dict(t, trx_id=t["id"]) for t in transactions]
    r.trx_by_id = {t["trx_id"]: t for t in r.trx}
    r.sessions = {s["id"]: dict(s, connection_id=s["id"]) for s in sessions}
    _read_waits(conn, r)
    if r.ps_on and r.caps["data_locks_global_latch"]:
        r.note("Reading lock waits on this MySQL version briefly holds InnoDB's global lock-system latch; "
               "refresh by hand on a busy server.")
    if any((s.get("lock_wait") or {}).get("kind") == "metadata" for s in sessions):
        _read_mdl(conn, r, True)
    _resolve_owners(r)
    # Modern MySQL can expose lock owners through threads without PROCESS.
    # Read that mapping only when the transaction snapshot did not resolve it.
    if r.ps_on and any(w[k]["connection_id"] is None and w[k]["ps_thread_id"] is not None
                       for w in r.waits for k in ("requesting", "blocking")):
        _read_sessions(conn, r)
        _resolve_owners(r)
    edges = [(w["requesting"]["connection_id"], w["blocking"]["connection_id"])
             for w in r.waits]
    edges += [(w["waiting"]["connection_id"], b["lock"]["connection_id"])
              for w in r.mdl_waits if w["certain"] for b in w["blocked_by"]]
    partial = any(r.truncated.values()) or any(w["truncated"] for w in r.mdl_waits)
    if partial:
        r.note("Blocker counts cover a capped lock snapshot; additional wait edges may be missing.")
    if any(not w["certain"] for w in r.mdl_waits):
        r.note("Some metadata lock types have no verified compatibility rule; their blocker edges are omitted.")
    if any(a is None or b is None for a, b in edges):
        r.note("Some lock owners could not be resolved to a connection; blocker counts are partial.")
    return edges, r.notes


def alter_table_preflight(conn, schema, table, engine, version, ps_on, limit=500):
    """A bounded read-only ALTER snapshot using the Locks report readers.

    Transactions are attributed by their granted table metadata locks, never
    by searching SQL text. Unattributed transactions remain explicit; an empty
    or truncated instrument cannot establish that a table has no blockers.
    """
    from .server_info import server_version_tuple
    r = _Report(engine, version, server_version_tuple(version), ps_on, _check_limit(limit), "alter")
    r.preflight_target = (schema, table)
    result = {"schema": schema, "table": table, "engine": engine, "version": version,
              "table_engine": None, "approx_bytes": None, "metadata_locks": [], "transactions": [],
              "unattributed_transactions": [], "sessions": [], "metadata_known": False,
              "transactions_known": False, "truncated": False, "warnings": r.notes}
    if not schema:
        r.note("No current database could be verified; qualify the ALTER target as database.table.")
        return result
    try:
        rows = _q(conn, "SELECT ENGINE, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES "
                  "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s" % (_lit(schema), _lit(table)))
        if rows and len(rows[0]) >= 3:
            result["table_engine"] = rows[0][0]
            sizes = [_int(v) for v in rows[0][1:3]]
            if all(v is not None for v in sizes):
                result["approx_bytes"] = sum(sizes)
        else:
            r.note("Table size and engine are unknown: the table is absent, temporary, or not visible to this account.")
    except ConnectorError as exc:
        r.note("Table size and engine could not be read: " + _reason(exc))
    for reader in (_read_transactions, lambda c, report: _read_mdl(c, report, False)):
        try:
            reader(conn, r)
        except (ConnectorError, ValueError) as exc:
            r.note("Lock preflight is incomplete: " + str(exc))
    # _read_mdl scopes the SQL to this table. Keep the returned spelling:
    # lower_case_table_names can normalize the user's identifier casing.
    target_locks = list(r.mdl_locks)
    owners = {m["connection_id"] for m in target_locks if m["status"] == "GRANTED"}
    redacted = dbops.RedactBudget()
    redacted.prime([t["query"] for t in r.trx])
    result.update(metadata_locks=target_locks,
                  transactions=[dict(t, query=_redact_sql(t["query"], redacted))
                                for t in r.trx if t["connection_id"] in owners],
                  unattributed_transactions=[dict(t, query=_redact_sql(t["query"], redacted))
                                             for t in r.trx if t["connection_id"] not in owners],
                  metadata_known=r.caps["metadata_locks"], transactions_known=r.caps["transactions"],
                  truncated=any(r.truncated.values()))
    try:
        _read_sessions(conn, r)
        redacted.prime([v["info"] for k, v in r.sessions.items() if k in owners])
        result["sessions"] = [dict(v, info=_redact_sql(v["info"], redacted))
                              for k, v in r.sessions.items() if k in owners]
    except (ConnectorError, ValueError) as exc:
        r.note("Current statements could not be read: " + str(exc))
    omitted = _mark_omitted(result["transactions"], result["unattributed_transactions"],
                            result.get("sessions") or [])
    if omitted:
        r.note(dbops.redact_omitted_note(omitted))
    if not result["metadata_known"] or not result["transactions_known"] or result["truncated"]:
        r.note("The lock snapshot is incomplete; an empty list does not prove the table is free of blockers.")
    if result["unattributed_transactions"]:
        r.note("Other open transactions were found; their table ownership is not established by this snapshot.")
    r.note("Table size is an approximate DATA_LENGTH + INDEX_LENGTH snapshot; locks can change after review.")
    return result


def _read_transactions(conn, r):
    sql = (SYSTEM_TIME_ZONE + LOCKS_TAG +
           "SELECT trx_id, trx_state, trx_started, TIMESTAMPDIFF(SECOND, trx_started, NOW()), "
           "trx_requested_lock_id, trx_wait_started, TIMESTAMPDIFF(SECOND, trx_wait_started, NOW()), "
           "trx_mysql_thread_id, LEFT(trx_query, %d), trx_operation_state, trx_tables_in_use, "
           "trx_tables_locked, trx_lock_structs, trx_rows_locked, trx_rows_modified, "
           "trx_isolation_level, trx_is_read_only FROM information_schema.INNODB_TRX "
           "WHERE trx_mysql_thread_id <> CONNECTION_ID() ORDER BY trx_started, trx_id LIMIT %d"
           % (TEXT_CAP, r.limit + 1))
    try:
        rows = _q(conn, sql)
    except ConnectorError as exc:
        if _needs_process(exc):
            r.no_process(exc)
            return
        if _denied(exc):
            r.note("This user cannot read information_schema.INNODB_TRX: " + _reason(exc))
            return
        raise ValueError("Could not read information_schema.INNODB_TRX: " + _reason(exc))
    r.caps["transactions"] = True
    r.caps["process_privilege"] = True
    if len(rows) > r.limit:
        rows = rows[:r.limit]
        r.truncated["transactions"] = True
    for row in rows:
        row = list(row) + [None] * (17 - len(row))
        query = row[8]
        thread = _int(row[7])
        item = {
            "trx_id": row[0], "state": row[1], "started": row[2], "age_s": _int(row[3]),
            "connection_id": thread or None, "requested_lock_id": row[4],
            "wait_started": row[5], "wait_s": _int(row[6]) if row[5] else None,
            "query": query,
            "query_truncated": bool(query and len(query.encode("utf-8")) >= SERVER_TRX_QUERY_MAX - 4),
            "operation_state": row[9], "tables_in_use": _int(row[10]),
            "tables_locked": _int(row[11]), "lock_structs": _int(row[12]),
            "rows_locked": _int(row[13]), "rows_modified": _int(row[14]),
            "isolation_level": row[15], "read_only": row[16] in ("1", "ON"),
        }
        r.trx.append(item)
        r.trx_by_id[item["trx_id"]] = item


def _read_waits(conn, r):
    if not r.lock_tables:
        if not r.ps_on:
            r.note("Performance Schema is off. MySQL lists row locks and lock waits only in "
                   "performance_schema.data_locks and data_lock_waits, and metadata locks in "
                   "metadata_locks. Set performance_schema=ON in my.cnf and restart. "
                   "Transactions and the latest deadlock are still shown.")
            return
        cols = ("%(a)s.OBJECT_SCHEMA, %(a)s.OBJECT_NAME, %(a)s.PARTITION_NAME, %(a)s.INDEX_NAME, "
                "%(a)s.LOCK_TYPE, %(a)s.LOCK_MODE, %(a)s.LOCK_STATUS, LEFT(%(a)s.LOCK_DATA, %(n)d), "
                "LENGTH(%(a)s.LOCK_DATA)")
        # InnoDB lists a waiter as waiting for every conflicting request queued
        # ahead of it too: 400 sessions waiting for one row give 80,200 rows,
        # 400 of them on the granted lock (measured live on MySQL 8.4.11). Edges
        # on granted locks come first so a capped read keeps every real blocker
        # (an unordered LIMIT showed the holder blocking 32 of 400 sessions).
        # The sort cost 0.23 s instead of 0.06 s at 80,200 rows.
        queries = [("SELECT w.REQUESTING_ENGINE_TRANSACTION_ID, w.REQUESTING_THREAD_ID, "
                    "w.REQUESTING_ENGINE_LOCK_ID, w.BLOCKING_ENGINE_TRANSACTION_ID, w.BLOCKING_THREAD_ID, "
                    "w.BLOCKING_ENGINE_LOCK_ID, %s, %s FROM performance_schema.data_lock_waits w "
                    "LEFT JOIN performance_schema.data_locks r ON r.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID "
                    "AND r.ENGINE = w.ENGINE "
                    "LEFT JOIN performance_schema.data_locks b ON b.ENGINE_LOCK_ID = w.BLOCKING_ENGINE_LOCK_ID "
                    "AND b.ENGINE = w.ENGINE ORDER BY b.LOCK_STATUS <> 'GRANTED'"
                    % (cols % {"a": "r", "n": LOCK_DATA_CAP + 1}, cols % {"a": "b", "n": LOCK_DATA_CAP + 1}))]
        waiting_ids = None
        source = "performance_schema.data_lock_waits"
    else:
        if r.caps["process_privilege"] is False:
            return
        cols = ("%(a)s.lock_table, %(a)s.lock_index, %(a)s.lock_type, %(a)s.lock_mode, "
                "LEFT(%(a)s.lock_data, %(n)d), LENGTH(%(a)s.lock_data)")
        base = ("SELECT w.requesting_trx_id, w.requested_lock_id, w.blocking_trx_id, w.blocking_lock_id, "
                "%s, %s FROM information_schema.INNODB_LOCK_WAITS w "
                "LEFT JOIN information_schema.INNODB_LOCKS r ON r.lock_id = w.requested_lock_id "
                "LEFT JOIN information_schema.INNODB_LOCKS b ON b.lock_id = w.blocking_lock_id"
                % (cols % {"a": "r", "n": LOCK_DATA_CAP + 1}, cols % {"a": "b", "n": LOCK_DATA_CAP + 1}))
        # MariaDB and MySQL 5.7 have no lock status column: a blocking lock is
        # waiting when it is some transaction's requested lock. Read those ids first and take
        # the edges on granted locks in a first pass, the queue edges after.
        # (An unordered LIMIT turned 63 waiting sessions into "root blockers"
        # with 400 waiters on one row, live on 11.4.13; ORDER BY over the
        # join cost 2.7 s there, the two filtered passes 0.13 s.)
        waiting_ids = None
        try:
            ids = [row[0] for row in _q(conn, "SELECT trx_requested_lock_id FROM information_schema.INNODB_TRX "
                                              "WHERE trx_requested_lock_id IS NOT NULL LIMIT %d" % (MAX_LIMIT + 1))
                   if row and row[0]]
            if len(ids) <= MAX_LIMIT:
                waiting_ids = ids
        except ConnectorError:
            waiting_ids = None
        if waiting_ids:
            listed = ", ".join(_lit(i) for i in waiting_ids)
            queries = [base + " WHERE w.blocking_lock_id NOT IN (%s)" % listed,
                       base + " WHERE w.blocking_lock_id IN (%s)" % listed]
        else:
            queries = [base]
        source = "information_schema.INNODB_LOCK_WAITS"
    try:
        rows = []
        for sql in queries:
            need = r.limit + 1 - len(rows)
            if need <= 0:
                break
            rows += _q(conn, sql + " LIMIT %d" % need)
    except ConnectorError as exc:
        if _needs_process(exc):
            r.no_process(exc)
            return
        if _denied(exc):
            r.note("This user cannot read %s: %s%s" % (
                source, _reason(exc), ". Grant it with: GRANT SELECT ON performance_schema.* TO <user>;"
                if source.startswith("performance_schema") else ""))
            return
        raise ValueError("Could not read %s: %s" % (source, _reason(exc)))
    r.caps["lock_waits"] = True
    if len(rows) > r.limit:
        rows = rows[:r.limit]
        r.truncated["waits"] = True
    for row in rows:
        if not r.lock_tables:
            row = list(row) + [None] * (24 - len(row))
            req = _lock("mysql", row[2], row[0], row[6], row[7], row[8], row[9], row[10], row[11],
                        row[12] or "WAITING", row[13], row[14], _int(row[1]))
            blk = _lock("mysql", row[5], row[3], row[15], row[16], row[17], row[18], row[19], row[20],
                        row[21] or "GRANTED", row[22], row[23], _int(row[4]))
        else:
            row = list(row) + [None] * (16 - len(row))
            schema, table, part = _split_table(row[4])
            req = _lock(r.lock_words, row[1], row[0], schema, table, part, row[5], row[6], row[7],
                        "WAITING", row[8], row[9])
            schema, table, part = _split_table(row[10])
            # A blocking lock can itself be waiting (queued earlier); INNODB_LOCKS has no status column.
            blk = _lock(r.lock_words, row[3], row[2], schema, table, part, row[11], row[12], row[13],
                        None, row[14], row[15])
        r.waits.append({"requesting": req, "blocking": blk})
    if r.lock_tables:
        waiting = set(waiting_ids) if waiting_ids is not None else {w["requesting"]["lock_id"] for w in r.waits}
        for w in r.waits:
            w["blocking"]["status"] = "WAITING" if w["blocking"]["lock_id"] in waiting else "GRANTED"


def _read_locks(conn, r):
    if not r.lock_tables:
        if not r.ps_on:
            return
        sql = ("SELECT ENGINE_LOCK_ID, ENGINE_TRANSACTION_ID, THREAD_ID, OBJECT_SCHEMA, OBJECT_NAME, "
               "PARTITION_NAME, INDEX_NAME, LOCK_TYPE, LOCK_MODE, LOCK_STATUS, LEFT(LOCK_DATA, %d), "
               "LENGTH(LOCK_DATA) FROM performance_schema.data_locks LIMIT %d"
               % (LOCK_DATA_CAP + 1, r.limit + 1))
    else:
        if r.caps["process_privilege"] is False:
            return
        sql = ("SELECT lock_id, lock_trx_id, NULL, lock_table, lock_index, lock_type, lock_mode, "
               "LEFT(lock_data, %d), LENGTH(lock_data) FROM information_schema.INNODB_LOCKS LIMIT %d"
               % (LOCK_DATA_CAP + 1, r.limit + 1))
    try:
        rows = _q(conn, sql)
    except ConnectorError as exc:
        if _needs_process(exc):
            r.no_process(exc)
            return
        if _denied(exc):
            r.note("This user cannot read the lock list: " + _reason(exc))
            return
        raise ValueError("Could not read the lock list: " + _reason(exc))
    r.caps["row_locks"] = "waits_only" if r.lock_tables else "all"
    if len(rows) > r.limit:
        rows = rows[:r.limit]
        r.truncated["row_locks"] = True
    waiting = {w["requesting"]["lock_id"] for w in r.waits}
    for row in rows:
        if not r.lock_tables:
            row = list(row) + [None] * (12 - len(row))
            r.locks.append(_lock("mysql", row[0], row[1], row[3], row[4], row[5], row[6], row[7],
                                 row[8], row[9], row[10], row[11], _int(row[2])))
        else:
            row = list(row) + [None] * (9 - len(row))
            schema, table, part = _split_table(row[3])
            status = "WAITING" if row[0] in waiting else "GRANTED"
            r.locks.append(_lock(r.lock_words, row[0], row[1], schema, table, part, row[4], row[5],
                                 row[6], status, row[7], row[8]))


def _read_mdl(conn, r, waits_only):
    if not r.ps_on:
        if r.engine == "mariadb":
            r.note(MARIADB_PS_OFF_MDL_NOTE)
        elif r.lock_tables:
            r.note(MYSQL57_PS_OFF_MDL_NOTE)
        return
    try:
        rows = _q(conn, "SELECT 'instrument', ENABLED FROM performance_schema.setup_instruments "
                        "WHERE NAME = 'wait/lock/metadata/sql/mdl' UNION ALL "
                        "SELECT NAME, ENABLED FROM performance_schema.setup_consumers "
                        "WHERE NAME IN ('global_instrumentation', 'thread_instrumentation', "
                        "'events_statements_current')")
    except ConnectorError as exc:
        r.note("Could not read the Performance Schema setup, so metadata locks are not shown: "
               + _reason(exc))
        return
    setup = {row[0]: (row[1] or "").upper() == "YES" for row in rows if len(row) > 1}
    r.caps["mdl_instrument"] = setup.get("instrument", False)
    r.caps["last_statement"] = setup.get("events_statements_current", False) and \
        setup.get("global_instrumentation", True) and setup.get("thread_instrumentation", True)
    if not setup.get("global_instrumentation", True):
        r.note("The global_instrumentation consumer is disabled, so Performance Schema records "
               "no metadata locks or statements. myflames only reads, so it leaves this setting "
               "alone; enable it with: UPDATE performance_schema.setup_consumers SET "
               "ENABLED='YES' WHERE NAME='global_instrumentation';")
        r.caps["mdl_instrument"] = False
        return
    if not r.caps["mdl_instrument"]:
        r.note("The metadata lock instrument (wait/lock/metadata/sql/mdl) is disabled%s, so "
               "metadata locks are not recorded. Enable it at startup with performance-schema-"
               "instrument='wait/lock/metadata/sql/mdl=ON' in my.cnf, or now with: UPDATE "
               "performance_schema.setup_instruments SET ENABLED='YES', TIMED='YES' WHERE "
               "NAME='wait/lock/metadata/sql/mdl'; (locks taken before that stay invisible). "
               "myflames only reads, so it never changes this setting."
               % (" (the MariaDB default)" if r.engine == "mariadb" else
                  " (the MySQL 5.7 default)" if _mysql57(r) else ""))
        return
    cols = ("m.OBJECT_TYPE, m.OBJECT_SCHEMA, m.OBJECT_NAME, m.LOCK_TYPE, m.LOCK_DURATION, "
            "m.LOCK_STATUS, m.SOURCE, m.OWNER_THREAD_ID, t.PROCESSLIST_ID")
    base = ("SELECT %s FROM performance_schema.metadata_locks m LEFT JOIN performance_schema.threads t "
            "ON t.THREAD_ID = m.OWNER_THREAD_ID WHERE (t.PROCESSLIST_ID IS NULL OR "
            "t.PROCESSLIST_ID <> CONNECTION_ID()) AND m.LOCK_STATUS IN ('GRANTED', 'PENDING')" % cols)
    if getattr(r, "preflight_target", None):
        schema, table = r.preflight_target
        base += " AND m.OBJECT_TYPE = 'TABLE' AND m.OBJECT_SCHEMA = %s AND m.OBJECT_NAME = %s" % (_lit(schema), _lit(table))
    try:
        rows = _q(conn, base + " ORDER BY m.LOCK_STATUS = 'PENDING' DESC LIMIT %d" % (r.limit + 1))
        if len(rows) > r.limit:
            r.truncated["metadata_locks"] = True
            rows = rows[:r.limit]
            pending = {(row[0], row[1], row[2]) for row in rows if row[5] == "PENDING"}
            if pending:
                # Make sure every granted lock on a contested object is present.
                where = " OR ".join(
                    "(m.OBJECT_TYPE = %s AND m.OBJECT_SCHEMA <=> %s AND m.OBJECT_NAME <=> %s)"
                    % (_lit(o[0]), _lit(o[1]), _lit(o[2])) for o in sorted(pending, key=str)[:200])
                seen = {tuple(row) for row in rows}
                for row in _q(conn, base + " AND (%s) LIMIT %d" % (where, r.limit * 4)):
                    if tuple(row) not in seen:
                        rows.append(row)
    except ConnectorError as exc:
        if _denied(exc):
            r.note("This user cannot read performance_schema.metadata_locks: %s. Grant it with: "
                   "GRANT SELECT ON performance_schema.* TO <user>;" % _reason(exc))
            return
        raise ValueError("Could not read performance_schema.metadata_locks: " + _reason(exc))
    r.caps["metadata_locks"] = True
    for row in rows:
        row = list(row) + [None] * (9 - len(row))
        lock_type = row[3]
        r.mdl_locks.append({
            "object_type": row[0], "schema": row[1], "name": row[2], "lock_type": lock_type,
            "short": MDL_SHORT.get(lock_type, lock_type), "duration": row[4], "status": row[5],
            "source": row[6], "ps_thread_id": _int(row[7]), "connection_id": _int(row[8]),
            "explain": MDL_EXPLAIN.get(lock_type, "A metadata lock."),
        })
    _compute_mdl_waits(r)
    if waits_only:
        contested = {(w["waiting"]["object_type"], w["waiting"]["schema"], w["waiting"]["name"])
                     for w in r.mdl_waits}
        r.mdl_locks = [m for m in r.mdl_locks if (m["object_type"], m["schema"], m["name"]) in contested]


def _mysql57(r):
    """MySQL before 8.0 (5.7): metadata lock instrument off by default, SUPER for KILL."""
    return r.engine == "mysql" and r.lock_tables


def _lit(value):
    if value is None:
        return "NULL"
    return "CONVERT(X'%s' USING utf8mb4)" % value.encode("utf-8").hex()


def _mdl_blockers(selected, owner, start=0):
    """Each (group, lock) that keeps a pending request of *owner* waiting,
    each group's owners read from *start* (mod their count), so requests
    that share blockers spread a capped budget over different owners."""
    for group, _count in selected:
        if "owner_list" not in group:
            group["owner_list"] = list(group["owners"].items())
        owners = group["owner_list"]
        for step in range(len(owners)):
            other_owner, locks = owners[(start + step) % len(owners)]
            if other_owner == owner:
                continue
            for lock in locks:
                yield group, lock


def _compute_mdl_waits(r):
    """Pair each PENDING lock with the locks that keep it waiting.

    A pending request waits for granted locks of other sessions on the same
    object whose type conflicts with it, and also queues behind waiting
    requests that have priority over it (a waiting ALTER TABLE's EXCLUSIVE
    request makes later SELECTs wait even though nothing granted conflicts).
    sys.schema_table_lock_waits instead pairs every pending lock with every
    granted one, which overstates the blockers.
    """
    # Bucket once by object, compatibility class and owner. Counts exclude the
    # request's owner in O(1), even when one owner holds thousands of locks.
    by_object = {}
    r.mdl_groups = []
    r.mdl_edge_total = 0
    for lock in r.mdl_locks:
        key = (lock["object_type"], lock["schema"], lock["name"])
        classes = by_object.setdefault(key, {})
        group = classes.setdefault((lock["status"], lock["lock_type"]),
                                   {"owners": {}, "total": 0})
        group["owners"].setdefault(lock["ps_thread_id"], []).append(lock)
        group["total"] += 1
    for key, classes in by_object.items():
        for (status, kind), group in classes.items():
            group["id"] = len(r.mdl_groups)
            r.mdl_groups.append({"id": group["id"], "object_type": key[0], "schema": key[1],
                                 "name": key[2], "status": status, "lock_type": kind,
                                 "locks": group["total"], "owners": len(group["owners"])})
    pending = []
    for p in r.mdl_locks:
        if p["status"] != "PENDING":
            continue
        key = (p["object_type"], p["schema"], p["name"])
        classes = by_object[key]
        granted_rule, waiting_rule = _mdl_rules(r.engine, key[0], p["lock_type"])
        certain = granted_rule is not None
        owner = p["ps_thread_id"]

        def groups(status, rule, classes=classes, owner=owner):
            return [(g, g["total"] - len(g["owners"].get(owner, ())))
                    for (st, kind), g in classes.items()
                    if st == status and (rule is None or kind in rule)
                    and g["total"] > len(g["owners"].get(owner, ()))]

        selected = groups("GRANTED", granted_rule)
        reason = "granted"
        if not selected and certain:
            selected = groups("PENDING", waiting_rule)
            reason = "queued"
        pending.append({"waiting": p, "selected": selected, "reason": reason, "certain": certain,
                        "total": sum(count for _, count in selected), "blockers": [], "copied": {},
                        "next": _mdl_blockers(selected, owner, len(pending) * 7919)})
    # Share the edge budget round-robin, waits on granted locks first: every
    # pending request gets an edge to what it waits for before any request gets
    # a second one, and a queued edge never points away from a waiting session
    # whose own wait was left out (that session would look like a root
    # blocker). Live on MySQL 8.4.11, 100 holders, 60 LOCK TABLES WRITE and 150
    # readers made 15,000 edges; spending the budget in list order left 43
    # writers as false roots.
    active = [w for w in pending if w["reason"] == "granted"] + [w for w in pending if w["reason"] != "granted"]
    remaining = MAX_MDL_EDGES
    while remaining and active:
        still = []
        for w in active:
            if not remaining:
                break
            item = next(w["next"], None)
            if item is None:
                continue
            group, other = item
            w["blockers"].append({"lock": other, "reason": w["reason"]})
            w["copied"][group["id"]] = w["copied"].get(group["id"], 0) + 1
            remaining -= 1
            still.append(w)
        active = still
    for w in pending:
        summaries = [{"group_id": group["id"], "reason": w["reason"], "total": count,
                      "omitted": count - w["copied"].get(group["id"], 0)} for group, count in w["selected"]]
        total, blockers = w["total"], w["blockers"]
        r.mdl_edge_total += total
        r.mdl_waits.append({"waiting": w["waiting"], "blocked_by": blockers, "certain": w["certain"],
                            "blocker_groups": summaries, "blockers_total": total,
                            "blockers_omitted": total - len(blockers), "truncated": total > len(blockers)})
    if any(w["truncated"] for w in r.mdl_waits):
        r.note("Metadata blocker edges capped at %d; blocker_groups summarize omitted edges. "
               "Totals cover only the collected metadata locks." % MAX_MDL_EDGES)


def _read_sessions(conn, r):
    conn_ids = [t["connection_id"] for t in r.trx]
    ps_ids = []
    for w in r.waits:
        ps_ids += [w["requesting"]["ps_thread_id"], w["blocking"]["ps_thread_id"]]
    ps_ids += [lock["ps_thread_id"] for lock in r.locks]
    conn_ids += [m["connection_id"] for m in r.mdl_locks]
    conn_ids += [m["connection_id"] for m in r.mli_locks]
    conn_ids, ps_ids = _ids(conn_ids)[:r.limit * 2], _ids(ps_ids)[:r.limit * 2]
    if not conn_ids and not ps_ids:
        return
    # performance_schema.threads shows every session without PROCESS on both
    # engines; information_schema.PROCESSLIST is the fallback when P_S is off.
    if r.ps_on:
        where = []
        if conn_ids:
            where.append("PROCESSLIST_ID IN (%s)" % ", ".join(str(i) for i in conn_ids))
        if ps_ids:
            where.append("THREAD_ID IN (%s)" % ", ".join(str(i) for i in ps_ids))
        sql = ("SELECT THREAD_ID, PROCESSLIST_ID, PROCESSLIST_USER, PROCESSLIST_HOST, PROCESSLIST_DB, "
               "PROCESSLIST_COMMAND, PROCESSLIST_TIME, PROCESSLIST_STATE, LEFT(PROCESSLIST_INFO, %d) "
               "FROM performance_schema.threads WHERE %s" % (TEXT_CAP, " OR ".join(where)))
    else:
        if not conn_ids:
            return
        time_expr = "TIME_MS / 1000" if r.engine == "mariadb" else "TIME"
        sql = ("SELECT NULL, ID, USER, HOST, DB, COMMAND, %s, STATE, LEFT(INFO, %d) FROM "
               "information_schema.PROCESSLIST WHERE ID IN (%s)"
               % (time_expr, TEXT_CAP, ", ".join(str(i) for i in conn_ids)))
    try:
        rows = _q(conn, sql)
    except ConnectorError as exc:
        r.note("Could not read the sessions behind the locks: " + _reason(exc))
        return
    for row in rows:
        session = _session_from_row(row)
        if session["ps_thread_id"]:
            r.ps_threads[session["ps_thread_id"]] = session
        if session["connection_id"]:
            r.sessions[session["connection_id"]] = session
    if not r.ps_on and r.caps["process_privilege"] is False:
        r.note("Without PROCESS the process list shows only your own sessions.")


def _session_from_row(row):
    """THREAD_ID, ID, USER, HOST, DB, COMMAND, TIME, STATE, INFO -> a session dict."""
    row = list(row) + [None] * (9 - len(row))
    seconds = None
    try:
        seconds = round(float(row[6]), 3) if row[6] is not None else None
    except ValueError:
        seconds = None
    return {"connection_id": _int(row[1]) or None, "ps_thread_id": _int(row[0]), "user": row[2],
            "host": row[3], "db": row[4], "command": row[5], "time_s": seconds,
            "state": row[7], "info": row[8], "statement_token": statement_token(row[8]),
            "info_truncated": bool(row[0] is not None and row[8] and
                                   len(row[8].encode("utf-8")) >= PS_INFO_BYTES)}


def _session_sql(engine, ps_on, where, order_limit=""):
    """The sessions query: performance_schema.threads (every session, no PROCESS
    needed) when Performance Schema is on, else information_schema.PROCESSLIST."""
    if ps_on:
        cols = ("THREAD_ID, PROCESSLIST_ID, PROCESSLIST_USER, PROCESSLIST_HOST, PROCESSLIST_DB, "
                "PROCESSLIST_COMMAND, PROCESSLIST_TIME, PROCESSLIST_STATE, LEFT(PROCESSLIST_INFO, %d)"
                % TEXT_CAP)
        return "SELECT %s FROM performance_schema.threads WHERE %s%s" % (
            cols, where.replace("{ID}", "PROCESSLIST_ID").replace("{STATE}", "PROCESSLIST_STATE")
            .replace("{TIME}", "PROCESSLIST_TIME"), order_limit.replace("{TIME}", "PROCESSLIST_TIME"))
    time_expr = "TIME_MS / 1000" if engine == "mariadb" else "TIME"
    return "SELECT NULL, ID, USER, HOST, DB, COMMAND, %s, STATE, LEFT(INFO, %d) FROM " \
           "information_schema.PROCESSLIST WHERE %s%s" % (
               time_expr, TEXT_CAP, where.replace("{ID}", "ID").replace("{STATE}", "STATE")
               .replace("{TIME}", "TIME"), order_limit.replace("{TIME}", "TIME"))


def _resolve_owners(r):
    """Owner connection of each lock: via the transaction (INNODB_TRX), else its thread.

    MariaDB reports trx_id 0 for every transaction that has not written yet,
    so an id shared by several sessions is not used to pick an owner.
    """
    trx_conn, shared = {}, set()
    for t in r.trx:
        if t["trx_id"] in trx_conn and trx_conn[t["trx_id"]] != t["connection_id"]:
            shared.add(t["trx_id"])
        trx_conn[t["trx_id"]] = t["connection_id"]
    for trx_id in shared:
        trx_conn.pop(trx_id, None)
        r.trx_by_id.pop(trx_id, None)
    locks = list(r.locks) + [w[k] for w in r.waits for k in ("requesting", "blocking")]
    for lock in locks:
        cid = trx_conn.get(lock["trx_id"])
        if cid is None and lock["ps_thread_id"] in r.ps_threads:
            cid = r.ps_threads[lock["ps_thread_id"]]["connection_id"]
        lock["connection_id"] = cid
    for m in r.mdl_locks:
        if m["connection_id"] is None and m["ps_thread_id"] in r.ps_threads:
            m["connection_id"] = r.ps_threads[m["ps_thread_id"]]["connection_id"]


def _read_last_statements(conn, r):
    """Last statement of idle sessions with an open transaction (P_S statements_current)."""
    owners = [t["connection_id"] for t in r.trx]
    owners += [w["blocking"]["connection_id"] for w in r.waits]
    owners += [b["lock"]["connection_id"] for w in r.mdl_waits for b in w["blocked_by"]]
    owners += [m["connection_id"] for m in r.mli_locks]
    idle = [cid for cid in _ids(owners)
            if (r.sessions.get(cid) or {}).get("command") == "Sleep"
            and not (r.sessions.get(cid) or {}).get("info")]
    r.last_statements = {}
    if not idle or not r.ps_on:
        if idle and r.engine == "mariadb" and not r.ps_on:
            r.note("An idle transaction's last statement needs Performance Schema with the "
                   "events_statements_current consumer; MariaDB has both off by default.")
        return
    if not r.caps["last_statement"]:
        if r.caps["mdl_instrument"] is not None:
            r.note("An idle transaction's last statement needs the events_statements_current "
                   "and thread_instrumentation consumers%s. Start the server with "
                   "performance-schema-consumer-events-statements-current=ON to see it." % (
                       "; MariaDB disables the first by default" if r.engine == "mariadb" else ""))
        return
    sql = ("SELECT t.PROCESSLIST_ID, LEFT(s.SQL_TEXT, %d), s.EVENT_ID FROM "
           "performance_schema.events_statements_current s JOIN performance_schema.threads t "
           "ON t.THREAD_ID = s.THREAD_ID WHERE t.PROCESSLIST_ID IN (%s) AND "
           "(s.NESTING_EVENT_TYPE IS NULL OR s.NESTING_EVENT_TYPE = 'TRANSACTION') ORDER BY s.EVENT_ID"
           % (TEXT_CAP, ", ".join(str(i) for i in _ids(idle)[:r.limit])))
    try:
        rows = _q(conn, sql)
    except ConnectorError:
        r.caps["last_statement"] = False
        return
    for row in rows:
        cid = _int(row[0])
        if cid and row[1]:
            r.last_statements[cid] = row[1]


# ---- DDL waiting for a metadata lock -------------------------------------------

#: Besides "Waiting for <namespace> metadata lock": MySQL's global read, backup
#: and commit lock waits (M/sql/mdl.cc:117-126). MariaDB has only "Waiting for
#: backup lock" (Ma/sql/mdl.cc:103), which FLUSH TABLES WITH READ LOCK also uses.
MDL_WAIT_STATES = ("Waiting for global read lock", "Waiting for backup lock", "Waiting for commit lock")


def is_mdl_wait_state(state):
    state = state or ""
    return (state.startswith("Waiting for ") and state.endswith("metadata lock")) or state in MDL_WAIT_STATES


_LEADING = re.compile(r"(?:\s+|/\*.*?\*/|--[^\n]*(?:\n|\Z)|#[^\n]*(?:\n|\Z))*", re.S)
_ID = r"(?:`(?:[^`]|``)+`|[\w$]+)"
_NAME = r"(%s)(?:\s*\.\s*(%s))?" % (_ID, _ID)
_DDL = tuple((kind, re.compile(pattern, re.I)) for kind, pattern in (
    ("ALTER TABLE", r"ALTER\s+(?:ONLINE\s+)?(?:IGNORE\s+)?TABLE\s+(?:IF\s+EXISTS\s+)?" + _NAME),
    ("CREATE INDEX", r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:ONLINE\s+|OFFLINE\s+)?(?:UNIQUE\s+|FULLTEXT\s+|"
                     r"SPATIAL\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _ID + r"(?:\s+USING\s+\w+)?\s+ON\s+"
                     + _NAME),
    ("DROP INDEX", r"DROP\s+(?:ONLINE\s+|OFFLINE\s+)?INDEX\s+(?:IF\s+EXISTS\s+)?" + _ID + r"\s+ON\s+" + _NAME),
    ("DROP TABLE", r"DROP\s+(?:TEMPORARY\s+)?TABLES?\s+(?:IF\s+EXISTS\s+)?" + _NAME),
    ("RENAME TABLE", r"RENAME\s+TABLES?\s+" + _NAME),
    ("TRUNCATE TABLE", r"TRUNCATE\s+(?:TABLE\s+)?" + _NAME),
    ("OPTIMIZE TABLE", r"OPTIMIZE\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLES?\s+" + _NAME),
    ("REPAIR TABLE", r"REPAIR\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLES?\s+" + _NAME),
    ("CREATE TRIGGER", r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:DEFINER\s*=\s*\S+\s+)?TRIGGER\s+(?:IF\s+NOT\s+"
                       r"EXISTS\s+)?" + _ID + r"(?:\s*\.\s*" + _ID + r")?\s+(?:BEFORE|AFTER)\s+\w+"
                       r"(?:\s+OR\s+\w+)*\s+ON\s+" + _NAME),
))
_DDL_ANY = re.compile(r"(ALTER|CREATE|DROP|RENAME|TRUNCATE|OPTIMIZE|REPAIR)\s+(?:(?:OR\s+REPLACE|ONLINE|"
                      r"OFFLINE|TEMPORARY|UNIQUE|FULLTEXT|SPATIAL|IGNORE|DEFINER\s*=\s*\S+)\s+)*([A-Za-z]+)", re.I)


def _unquote(name):
    if name and name.startswith("`") and name.endswith("`"):
        return name[1:-1].replace("``", "`")
    return name


def ddl_statement(sql):
    """``(kind, schema or None, table or None)`` when *sql* is DDL, else None.

    The table is the first one the statement names (ALTER TABLE t, CREATE
    INDEX i ON t, DROP/RENAME/TRUNCATE/OPTIMIZE TABLE t); the schema is None
    when the statement does not qualify it.
    """
    if not sql:
        return None
    text = sql[_LEADING.match(sql).end():]
    for kind, pattern in _DDL:
        match = pattern.match(text)
        if match:
            first, second = _unquote(match.group(1)), _unquote(match.group(2))
            return (kind, first, second) if second else (kind, None, first)
    match = _DDL_ANY.match(text)
    if match:
        return "%s %s" % (match.group(1).upper(), match.group(2).upper()), None, None
    return None


def _read_mdl_waiters(conn, r):
    """Sessions whose state is a metadata lock wait: DDL statements and what queues behind them.

    This works without the metadata lock instrument (the MariaDB default), so
    a waiting ALTER TABLE is found on every engine. Without PROCESS and with
    Performance Schema off, the process list shows only this user's sessions.
    """
    states = ", ".join("'%s'" % s for s in MDL_WAIT_STATES)
    where = ("({STATE} LIKE 'Waiting for %%metadata lock' OR {STATE} IN (%s)) AND {ID} <> CONNECTION_ID()"
             % states)
    sql = _session_sql(r.engine, r.ps_on, where, " ORDER BY {TIME} DESC LIMIT %d" % (r.limit + 1))
    try:
        rows = _q(conn, sql)
    except ConnectorError as exc:
        r.note("Could not read the sessions waiting for a metadata lock: " + _reason(exc))
        return
    for row in rows[:r.limit]:
        session = _session_from_row(row)
        if session["connection_id"] and is_mdl_wait_state(session["state"]):
            r.mdl_waiters.append(session)


def _read_metadata_lock_info(conn, r):
    """MariaDB's optional METADATA_LOCK_INFO plugin: granted table metadata locks.

    Read only when Performance Schema does not record metadata locks and a DDL
    statement is waiting. A server without the plugin answers "Unknown table"
    (1109), which is the normal case and needs no note.
    """
    if r.engine != "mariadb" or r.caps["metadata_locks"]:
        return
    if not any(ddl_statement(w["info"]) for w in r.mdl_waiters):
        return
    sql = ("SELECT THREAD_ID, LOCK_MODE, LOCK_TYPE, TABLE_SCHEMA, TABLE_NAME FROM "
           "information_schema.METADATA_LOCK_INFO WHERE LOCK_TYPE = 'Table metadata lock' "
           "AND THREAD_ID <> CONNECTION_ID() LIMIT %d" % (r.limit * 4))
    try:
        rows = _q(conn, sql)
    except ConnectorError as exc:
        r.caps["metadata_lock_info"] = False
        if "1109" not in str(exc) and "Unknown table" not in str(exc):
            r.note("Could not read information_schema.METADATA_LOCK_INFO: " + _reason(exc))
        return
    r.caps["metadata_lock_info"] = True
    for row in rows:
        row = list(row) + [None] * (5 - len(row))
        mode = row[1] or ""
        lock_type = mode[4:] if mode.startswith("MDL_") else mode
        r.mli_locks.append({"connection_id": _int(row[0]), "lock_type": lock_type,
                            "short": MDL_SHORT.get(lock_type, lock_type), "duration": None,
                            "schema": row[3], "name": row[4],
                            "explain": MDL_EXPLAIN.get(lock_type, "A metadata lock.")})


# ---- prepared XA transactions (MySQL) ----------------------------------------------

#: One part of an xid as written in XA statements: a quoted string, a hex
#: literal, or the integer format id. A quoted part never holds a backslash:
#: under NO_BACKSLASH_ESCAPES a backslash is an ordinary character, so a part
#: read with escapes could copy into a command that splits into two statements
#: on a server without them (ST5). Such an xid is still ended by hand from
#: XA RECOVER; the commands are just not offered.
_XID_PART = r"(?:'(?:[^'\\\n]|'')*'|[Xx]'[0-9A-Fa-f]*'|0x[0-9A-Fa-f]+|\d+)"
_XA_PREPARE = re.compile(r"XA\s+PREPARE\s+(%s(?:\s*,\s*%s){0,2})\s*;?\s*$" % (_XID_PART, _XID_PART), re.I)
_XA_PREPARE_ANY = re.compile(r"XA\s+PREPARE\b", re.I)


def xa_prepared_from(statement):
    """``{"xid", "commit", "rollback"}`` when *statement* is XA PREPARE, else None.

    The xid is copied from the statement only when it is a well-formed xid
    (quoted strings without backslashes, hex literals, a numeric format id),
    so the commands shown can be pasted as they are under any
    NO_BACKSLASH_ESCAPES setting; otherwise ``xid`` is None.
    """
    if not statement:
        return None
    text = statement[_LEADING.match(statement).end():]
    if not _XA_PREPARE_ANY.match(text):
        return None
    match = _XA_PREPARE.match(text)
    xid = match.group(1).strip() if match else None
    return {"xid": xid, "commit": "XA COMMIT %s" % xid if xid else None,
            "rollback": "XA ROLLBACK %s" % xid if xid else None}


def _read_xa_states(conn, r):
    """Idle MySQL sessions whose last statement was XA PREPARE.

    Their metadata locks belong to the prepared XA transaction, which survives
    the end of the session (MySQL keeps them in MDL_context_backup_manager), so
    the answer is XA COMMIT or XA ROLLBACK, not a KILL. The last statement
    comes from events_statements_current (on by default on MySQL). MariaDB
    releases a detached XA transaction's metadata locks, so it needs no check.
    """
    if r.engine != "mysql":
        return
    for cid, text in getattr(r, "last_statements", {}).items():
        xa = xa_prepared_from(text)
        if xa:
            r.xa[cid] = xa


XA_NOTE = ("On MySQL 8.0.29 and later, the session that ran XA PREPARE stays listed as the owner of that "
           "XA transaction's metadata locks, and ending the session does not release them. End the "
           "transaction with XA COMMIT or XA ROLLBACK.")


# ---- may this account end other sessions? ------------------------------------------

def parse_kill_privilege(engine, ver, grants, user=None, account=None):
    """Whether this account may KILL other users' sessions, from SHOW GRANTS lines.

    A hint for showing or hiding the Kill action; the server has the last
    word, and its refusal is reported as such. Only global (ON *.*) grants
    count. Everyone may end sessions with their own login user name.
    """
    from .dbops import MARIADB_SUPER_SPLIT_END, global_privileges
    privs = global_privileges(grants)
    every = bool(privs & {"ALL", "ALL PRIVILEGES"})
    known = tuple(ver or ())[:3]
    if engine == "mariadb":
        order = ("CONNECTION ADMIN",) + (("SUPER",) if ver < MARIADB_SUPER_SPLIT_END else ())
        system_user = None
    elif any(known) and known < (8, 0, 0):
        # MySQL 5.7: SUPER only (sql_parse.cc kill_one_thread); no dynamic privileges.
        order = ("SUPER",)
        system_user = None
    else:
        order = ("CONNECTION_ADMIN", "SUPER")
        # SYSTEM_USER exists from MySQL 8.0.16.
        system_user = (None if any(known) and known < (8, 0, 16) else
                       True if "SYSTEM_USER" in privs else (None if every else False))
    via = next((p for p in order if p in privs), None) or ("ALL PRIVILEGES" if every else None)
    return {"checked": True, "user": user, "account": account, "can_kill_others": via is not None,
            "via": via, "system_user": system_user,
            "super_only": engine == "mariadb" and via is None and "SUPER" in privs}


def kill_needs(engine, ver=None):
    """The privilege that ends another user's session, in words."""
    known = tuple(ver or ())[:3]
    if engine == "mariadb":
        return "CONNECTION ADMIN (SUPER also works before MariaDB 11.0)"
    if any(known) and known < (8, 0, 0):
        return "SUPER"
    return "CONNECTION_ADMIN or SUPER"


def read_kill_privilege(conn, engine, ver):
    """Read SHOW GRANTS (with the roles active at login) and the login user name."""
    try:
        who = _q(conn, "SELECT USER(), CURRENT_USER() LIMIT 1")
        grants = [row[0] for row in _q(conn, "SHOW GRANTS") if row and row[0]]
    except ConnectorError as exc:
        return {"checked": False, "user": None, "account": None, "can_kill_others": None, "via": None,
                "system_user": None, "super_only": False, "error": _reason(exc)}
    login = (who[0][0] or "") if who and who[0] else ""
    user = login.rsplit("@", 1)[0] if "@" in login else (login or None)
    account = who[0][1] if who and len(who[0]) > 1 else None
    return parse_kill_privilege(engine, ver, grants, user, account)


def kill_allowed(privilege, user):
    """True when this account may end a session of *user*; None when unknown."""
    if not privilege or not privilege.get("checked"):
        return None
    if privilege.get("can_kill_others"):
        return True
    if user and privilege.get("user") is not None and user == privilege["user"]:
        return True
    return False if user else None


def _privilege_notes(engine, privilege, ver=None):
    p = privilege or {}
    notes = []
    if not p.get("checked"):
        if p.get("error"):
            notes.append("Could not read this account's grants (%s), so Kill blocker is hidden. Run "
                         "KILL n yourself if you may." % p["error"])
        return notes
    if p.get("can_kill_others"):
        if engine == "mysql" and p.get("system_user") is False:
            notes.append("This account can end other users' sessions (%s) but lacks SYSTEM_USER, so "
                         "MySQL refuses to end a session of an account that has SYSTEM_USER (root has it)."
                         % p["via"])
        return notes
    need = kill_needs(engine, ver)
    text = ("This account (%s) can end only sessions of its own user, %s. Ending another user's session "
            "needs %s. myflames read SHOW GRANTS, which includes the roles active at login."
            % (p.get("account") or "?", p.get("user") or "?", need))
    if p.get("super_only"):
        text += " On MariaDB 11.0 and later, SUPER granted on 11.0 or later no longer covers it."
    notes.append(text)
    return notes


# ---- DDL blockers ------------------------------------------------------------------------

def _mentions(sql, table):
    if not sql or not table:
        return False
    return re.search(r"(?<![\w$])`?%s`?(?![\w$])" % re.escape(table), sql, re.I) is not None


def _view(r, cid, last, trx_by_conn, holds_trx_lock=False, redacted=None):
    """One session as the DDL section and the Kill dialog show it."""
    session = r.sessions.get(cid) or {}
    trx = trx_by_conn.get(cid) or {}
    info = session.get("info") or trx.get("query")
    command = session.get("command")
    scope, scope_source = transaction_scope(session, trx, r.trx_autocommit.get(session.get("ps_thread_id")))
    return {
        "trx_scope": scope, "trx_scope_source": scope_source,
        "connection_id": cid, "user": session.get("user"), "host": session.get("host"),
        "db": session.get("db"), "command": command, "state": session.get("state"),
        "time_s": session.get("time_s"), "statement": _redact_sql(info, redacted),
        "statement_token": statement_token(info),
        "last_statement": _redact_sql(last.get(cid), redacted) if not info else None,
        "ps_thread_id": session.get("ps_thread_id"),
        "trx_id": trx.get("trx_id"), "trx_state": trx.get("state"), "trx_started": trx.get("started"),
        "trx_age_s": trx.get("age_s"), "rows_locked": trx.get("rows_locked"),
        "rows_modified": trx.get("rows_modified"),
        "idle_in_transaction": command == "Sleep" and not info and (bool(trx) or holds_trx_lock),
        "running": command not in (None, "Sleep", "Killed") and bool(info),
        "kill_allowed": kill_allowed(r.kill_privilege, session.get("user")),
        "xa_prepared": r.xa.get(cid),
    }


def _upstream_roots(nodes, key):
    """Root blockers above *key* in the blocking tree (empty when it waits for nobody)."""
    roots, stack, seen = [], list((nodes.get(key) or {}).get("_parents", ())), set()
    while stack:
        k = stack.pop()
        if k in seen or k not in nodes:
            continue
        seen.add(k)
        parents = nodes[k]["_parents"]
        if not parents or nodes[k]["root"]:
            roots.append(k)
        stack.extend(parents)
    return roots


def _ddl_waits(r, nodes, last, redacted=None):
    trx_by_conn = {t["connection_id"]: t for t in r.trx if t["connection_id"]}
    pending = {}
    for w in r.mdl_waits:
        pending.setdefault(w["waiting"]["connection_id"], []).append(w)
    candidates = {}
    for s in r.mdl_waiters:
        if ddl_statement(s["info"]):
            candidates[s["connection_id"]] = s
    for cid in pending:
        info = (r.sessions.get(cid) or {}).get("info")
        if cid and cid not in candidates and ddl_statement(info):
            candidates[cid] = r.sessions[cid]
    waiter_ids = {s["connection_id"] for s in r.mdl_waiters}
    waiter_ids |= {cid for cid in pending if cid}
    out = []
    for cid in sorted(candidates, key=lambda c: (-(candidates[c].get("time_s") or 0), c)):
        session = candidates[cid]
        kind, schema, table = ddl_statement(session["info"])
        entry = {
            "connection_id": cid, "user": session.get("user"), "host": session.get("host"),
            "db": session.get("db"), "statement": _redact_sql(session.get("info"), redacted), "kind": kind,
            "state": session.get("state"), "wait_s": session.get("time_s"),
            "object_type": "TABLE" if table else None, "schema": schema or (session.get("db") if table else None),
            "table": table, "statement_schema": schema or (session.get("db") if table else None),
            "statement_table": table, "requested": None, "requested_short": None,
            "precision": "likely", "blockers": [], "blockers_truncated": False, "queued": [],
        }
        exact = [w for w in pending.get(cid, []) if w["blocked_by"]] or pending.get(cid, [])
        if exact:
            _ddl_exact(r, nodes, last, trx_by_conn, entry, exact, redacted=redacted)
        elif r.mli_locks and table:
            _ddl_granted(r, last, trx_by_conn, entry, redacted=redacted)
        if not entry["blockers"] and entry["precision"] != "exact":
            _ddl_likely(r, last, trx_by_conn, entry, waiter_ids, redacted=redacted)
        _ddl_queued(r, entry, pending, len(candidates), redacted=redacted)
        out.append(entry)
    return out


def _ddl_exact(r, nodes, last, trx_by_conn, entry, waits, redacted=None):
    entry["precision"] = "exact"
    w = next((w for w in waits if w["waiting"]["object_type"] == "TABLE"), waits[0])
    entry["blockers_total"] = w.get("blockers_total", len(w["blocked_by"]))
    entry["blockers_truncated"] = w.get("truncated", False)
    p = w["waiting"]
    entry.update({"object_type": p["object_type"], "schema": p["schema"], "table": p["name"],
                  "requested": p["lock_type"], "requested_short": p["short"]})
    seen, threads = {}, {}
    for b in w["blocked_by"]:
        lock = b["lock"]
        bcid = lock["connection_id"]
        if not bcid:
            # No client connection owns it: a background thread or (MySQL) a
            # prepared XA transaction no longer attached to a session.
            held = {"lock_type": lock["lock_type"], "short": lock["short"],
                    "duration": lock["duration"], "status": lock["status"]}
            if lock["ps_thread_id"] in threads:
                threads[lock["ps_thread_id"]]["locks"].append(held)
                continue
            threads[lock["ps_thread_id"]] = {
                "connection_id": None, "ps_thread_id": lock["ps_thread_id"], "user": None, "host": None,
                "db": None, "command": None, "state": None, "time_s": None, "statement": None,
                "statement_token": None,
                "last_statement": None, "trx_id": None, "trx_state": None, "trx_started": None,
                "trx_age_s": None, "rows_locked": None, "rows_modified": None,
                "idle_in_transaction": False, "running": False, "kill_allowed": None, "xa_prepared": None,
                "reason": "holds" if b["reason"] == "granted" else "queued", "certain": w["certain"],
                "locks": [held], "started_before_ddl": None, "via": None, "waits_for": []}
            entry["blockers"].append(threads[lock["ps_thread_id"]])
            continue
        if bcid in seen:
            seen[bcid]["locks"].append({"lock_type": lock["lock_type"], "short": lock["short"],
                                        "duration": lock["duration"], "status": lock["status"]})
            continue
        view = _view(r, bcid, last, trx_by_conn, lock["duration"] == "TRANSACTION", redacted=redacted)
        view.update({"reason": "holds" if b["reason"] == "granted" else "queued", "certain": w["certain"],
                     "locks": [{"lock_type": lock["lock_type"], "short": lock["short"],
                                "duration": lock["duration"], "status": lock["status"]}],
                     "started_before_ddl": None, "via": None,
                     "waits_for": [nodes[k]["connection_id"] for k in sorted(
                         (nodes.get("c%d" % bcid) or {}).get("_parents", ())) if nodes[k]["connection_id"]]})
        seen[bcid] = view
        entry["blockers"].append(view)
    # A blocker that itself waits: its root blockers are part of the answer.
    for view in list(entry["blockers"]):
        if not view["connection_id"]:
            continue
        for key in _upstream_roots(nodes, "c%d" % view["connection_id"]):
            root_cid = nodes[key]["connection_id"]
            if not root_cid or root_cid in seen or root_cid == entry["connection_id"]:
                continue
            up = _view(r, root_cid, last, trx_by_conn, nodes[key]["_in_trx"], redacted=redacted)
            up.update({"reason": "chain", "certain": True, "locks": [], "started_before_ddl": None,
                       "via": view["connection_id"], "waits_for": []})
            seen[root_cid] = up
            entry["blockers"].append(up)
    for view in entry["blockers"]:
        view["culprit"] = view["idle_in_transaction"]


def _ddl_granted(r, last, trx_by_conn, entry, redacted=None):
    """METADATA_LOCK_INFO: the sessions holding any lock on the table the DDL names."""
    seen = {}
    for m in r.mli_locks:
        mcid = m["connection_id"]
        if not mcid or mcid == entry["connection_id"]:
            continue
        if not (_same_name(m["name"], entry["table"]) and _same_name(m["schema"], entry["schema"])):
            continue
        lock = {"lock_type": m["lock_type"], "short": m["short"], "duration": None, "status": "GRANTED"}
        if mcid in seen:
            seen[mcid]["locks"].append(lock)
            continue
        view = _view(r, mcid, last, trx_by_conn, redacted=redacted)
        view.update({"reason": "holds", "certain": False, "locks": [lock], "started_before_ddl": None,
                     "via": None, "waits_for": [], "culprit": view["idle_in_transaction"]})
        seen[mcid] = view
        entry["blockers"].append(view)
    if entry["blockers"]:
        entry["precision"] = "granted_locks"
        entry["requested"], entry["requested_short"] = None, None


def _ddl_likely(r, last, trx_by_conn, entry, waiter_ids, redacted=None):
    """Without metadata lock data: open transactions, idle ones and older ones first."""
    entry["precision"] = "likely"
    wait = entry["wait_s"]
    found = []
    for t in r.trx:
        tcid = t["connection_id"]
        if not tcid or tcid == entry["connection_id"] or tcid in waiter_ids:
            continue
        view = _view(r, tcid, last, trx_by_conn, redacted=redacted)
        before = None if t["age_s"] is None or wait is None else t["age_s"] >= wait - 1
        view.update({"reason": "open_transaction", "certain": False, "locks": [],
                     "started_before_ddl": before, "via": None, "waits_for": [],
                     "culprit": view["idle_in_transaction"] and before is not False})
        found.append(view)
    found.sort(key=lambda v: (not v["culprit"], not v["idle_in_transaction"],
                              v["started_before_ddl"] is not True, -(v["trx_age_s"] or 0)))
    entry["blockers"] = found[:DDL_LIKELY_MAX]
    entry["blockers_truncated"] = len(found) > DDL_LIKELY_MAX


def _ddl_queued(r, entry, pending, ddl_count, redacted=None):
    """Sessions waiting because the DDL waits: exact from metadata_locks, else by state and statement."""
    cid = entry["connection_id"]
    queued = []
    if entry["precision"] == "exact":
        for w in r.mdl_waits:
            wcid = w["waiting"]["connection_id"]
            if not wcid or wcid == cid:
                continue
            if any(b["lock"]["connection_id"] == cid for b in w["blocked_by"]):
                session = r.sessions.get(wcid) or {}
                queued.append({"connection_id": wcid, "user": session.get("user"),
                               "host": session.get("host"), "statement": _redact_sql(session.get("info"), redacted),
                               "wait_s": session.get("time_s"), "lock_type": w["waiting"]["lock_type"],
                               "short": w["waiting"]["short"], "certain": True})
    else:
        for s in r.mdl_waiters:
            scid = s["connection_id"]
            if scid == cid or ddl_statement(s["info"]):
                continue
            if entry["wait_s"] is not None and s["time_s"] is not None and s["time_s"] > entry["wait_s"] + 1:
                continue  # it waited before the DDL started, so it is not queued behind it
            if not (_mentions(s["info"], entry["table"]) or (ddl_count == 1 and not entry["table"])):
                continue
            queued.append({"connection_id": scid, "user": s.get("user"), "host": s.get("host"),
                           "statement": _redact_sql(s.get("info"), redacted), "wait_s": s.get("time_s"),
                           "lock_type": None, "short": None, "certain": False})
    queued.sort(key=lambda q: (-(q["wait_s"] or 0), q["connection_id"]))
    entry["queued"] = queued


DDL_QUEUE_NOTE = ("While a DDL statement such as ALTER TABLE waits for its exclusive metadata lock, new "
                  "reads and writes of that table queue behind it, even when the lock the blocker holds "
                  "(usually SHARED_READ or SHARED_WRITE from an open transaction) would let them through. "
                  "One open transaction and one waiting DDL statement can stop every read and write of the "
                  "table until the transaction ends or the DDL gives up after lock_wait_timeout (by default "
                  "one year on MySQL, one day on MariaDB). Stopping the DDL statement (KILL QUERY on its "
                  "connection) also releases the queue, but an ALTER TABLE stopped at its final step loses "
                  "the work it has done and must run again.")


NON_INNODB = ("Transactions that used only non-InnoDB tables (MyISAM, MEMORY, Aria) hold metadata locks "
              "too but are not in INNODB_TRX, so they are missing from this list.")


def _ddl_likely_note(r):
    how = ("add performance_schema=ON and performance-schema-instrument='wait/lock/metadata/sql/mdl=ON' "
           "under [mysqld] in my.cnf and restart")
    if r.engine == "mariadb":
        return ("MariaDB is not recording metadata locks here (Performance Schema and its "
                "wait/lock/metadata/sql/mdl instrument are off by default), so myflames cannot see "
                "exactly which session holds the table a DDL statement waits for. The likely blockers "
                "are open transactions, idle ones and ones that started before the DDL first: a "
                "transaction keeps the metadata locks of every table it used until it commits or rolls "
                "back. A transaction that started after a long ALTER TABLE began can also block its last "
                "step. %s For exact blockers, %s, or install the METADATA_LOCK_INFO plugin (INSTALL SONAME "
                "'metadata_lock_info'), which lists granted metadata locks. myflames changes neither."
                % (NON_INNODB, how))
    defaults = ("MySQL 5.7 disables the instrument by default" if _mysql57(r)
                else "MySQL enables both by default")
    return ("Performance Schema is not recording metadata locks here (it is off, or the "
            "wait/lock/metadata/sql/mdl instrument is disabled; " + defaults + "), so "
            "myflames cannot see exactly which session holds the table a DDL statement waits for. The "
            "likely blockers are open transactions, idle ones and ones that started before the DDL "
            "first: a transaction keeps the metadata locks of every table it used until it commits or "
            "rolls back. An ALTER TABLE that adds a foreign key or renames the table also locks the "
            "parent tables, so the blocker may be using a related table. %s For exact blockers, %s. "
            "myflames changes neither." % (NON_INNODB, how))


MLI_NOTE = ("information_schema.METADATA_LOCK_INFO lists granted metadata locks but not waits, so the "
            "blockers shown for a DDL statement are the sessions holding a lock on the table it names.")


# ---- deadlock ----------------------------------------------------------------

_SECTION = re.compile(r"\n-{3,}\n([A-Z][A-Z /]+)\n-{3,}\n")
_TRX_HEAD = re.compile(r"^TRANSACTION (\d+|\(0x[0-9a-fA-F]+\)), ACTIVE (?:\(PREPARED\) )?(\d+) sec\s*(.*)$")
_IP = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]*)$")
_THREAD = re.compile(r"^(?:MySQL|MariaDB) thread id (\d+), OS thread handle \d+, query id (\d+)\s*(.*)$")
_LOCK_HEAD = re.compile(
    r"^(RECORD LOCKS space id (\d+) page no (\d+) n bits \d+ index (.+?) of table|TABLE LOCK table) "
    r"(.+?) trx id (\d+) (lock_mode|lock mode) (\S+)(.*)$")
# " 0: len 4; hex 80000001; asc     ;;", "...; (total 100 bytes);", " 1: SQL NULL;",
# " 1: SQL NULL, size 4 ;" (REDUNDANT rows), " 2: SQL DEFAULT;" (instant ADD COLUMN).
_FIELD = re.compile(r"^\s*(\d+):(?: len \d+; hex ([0-9a-f]+); asc (.*?);(?:;| \(total)| SQL (?:NULL|DEFAULT))")
_HEAP = re.compile(r"^Record lock, heap no (\d+)")


def _status_lock(line, engine):
    match = _LOCK_HEAD.match(line.strip())
    if not match:
        return None
    record = match.group(1).startswith("RECORD")
    schema, table, part = _split_table(match.group(5))
    rest = match.group(9) or ""
    flags = []
    if "locks gap before rec" in rest:
        flags.append("GAP")
    if "locks rec but not gap" in rest:
        flags.append("REC_NOT_GAP")
    if "insert intention" in rest:
        flags.append("INSERT_INTENTION")
    base = match.group(8).replace("AUTO-INC", "AUTO_INC")
    if record and "GAP" not in flags and "INSERT_INTENTION" in flags:
        flags.insert(0, "GAP")
    mode = ",".join([base] + flags)
    # The status text always distinguishes gap, record-only and insert intention,
    # also on MariaDB, so explain it with MySQL's richer vocabulary.
    label, why = explain_lock_mode("mysql", "RECORD" if record else "TABLE", mode)
    return {"lock_type": "RECORD" if record else "TABLE", "schema": schema, "table": table,
            "partition": part, "index": match.group(4) if record else None,
            "space_id": _int(match.group(2)), "page_no": _int(match.group(3)),
            "trx_id": match.group(6), "mode": mode, "waiting": " waiting" in rest,
            "mode_label": label, "explain": why, "records": []}


#: A line that ends a session's statement in SHOW ENGINE INNODB STATUS: the
#: server's own lines after it in a transaction, deadlock or foreign key block.
_STATUS_STATEMENT_END = re.compile(
    r"^(?:\*\*\* |---TRANSACTION |-{3,}$|={3,}$|Trx read view|------- TRX HAS BEEN WAITING|TABLE LOCK table|"
    r"RECORD LOCKS |Record lock, heap no|\d+ LOCKS PRINTED FOR THIS TRX|Foreign key constraint fails|"
    r"Error in foreign key|\.\.\. truncated\.\.\.$|TRANSACTION \d+, |mysql tables in use |"
    r"(?:LOCK WAIT |ROLLING BACK |COMMITTING )?\d+ lock struct\(s\))")


def status_statement_blocks(lines):
    """``[(start, end)]``: the line ranges of the session statements in
    SHOW ENGINE INNODB STATUS *lines*, each after a "MySQL thread id" line."""
    blocks, i = [], 0
    while i < len(lines):
        if _THREAD.match(lines[i]):
            start = i = i + 1
            while i < len(lines) and not _THREAD.match(lines[i]) and not _STATUS_STATEMENT_END.match(lines[i]):
                i += 1
            if i > start:
                blocks.append((start, i))
            continue
        i += 1
    return blocks


_STATUS_RULE = re.compile(r"^(?:-{3,}|={3,})$")
_STATUS_TITLE = re.compile(r"^[A-Z][A-Z /]+$")
_STATUS_RECORD = re.compile(r"^Record lock, heap no \d+")


def _status_pieces(lines, spliced):
    """Cut status *lines* into the pieces redaction reads one at a time: a
    piece ends before a thread line (which is a piece of its own), a section
    header (a title between two rules) and a record paragraph ("Record lock,
    heap no"), and a record dump longer than STATUS_PIECE_CHARS ends before a
    field line. *spliced* maps a statement block's first line index to (end
    index, its projected text), which stays whole in the piece that follows
    its thread line."""
    pieces, current, size = [], [], 0
    i, n = 0, len(lines)
    while i < n:
        if i in spliced:
            end, unit = spliced[i]
            current.append(unit)
            size += len(unit) + 1
            i = end
            continue
        line = lines[i]
        if _THREAD.match(line):
            if current:
                pieces.append("\n".join(current))
            pieces.append(line)
            current, size = [], 0
            i += 1
            continue
        header = (_STATUS_RULE.match(line) and i + 2 < n and _STATUS_TITLE.match(lines[i + 1])
                  and _STATUS_RULE.match(lines[i + 2]))
        if current and (header or _STATUS_RECORD.match(line)
                        or (size >= STATUS_PIECE_CHARS and _FIELD.match(line))):
            pieces.append("\n".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
        i += 1
    if current:
        pieces.append("\n".join(current))
    return pieces


def redact_status_text(text, budget=None):
    """SHOW ENGINE INNODB STATUS text (or a section of it) projected through
    redaction: each session's statement block (the lines after a "MySQL
    thread id" line) is redacted on its own and spliced in, then every piece
    of the text (:func:`_status_pieces`: from one thread line, section header
    or record paragraph to the next) gets its own pass through *budget*.

    Alone, one pass over the whole text can read a statement as quoted text
    after an odd quote earlier in the output (the server's "Purge done for
    trx's n:o" header, storage/innobase/lock/lock0lock.cc, or another
    session's statement) and keep a value set with a bare identifier, and a
    statement's own line that looks like a server line (dashes, equals signs,
    "*** ") ends its block early; a piece starts after its thread line, so the
    rest of that statement is read from its start. Pieces keep each pass
    short, so the budget can stop between them: a piece past the budget
    becomes dbops.REDACT_OMITTED (consecutive ones once). Returns ``(text,
    omitted)``, *omitted* when any piece was."""
    if text is None:
        return None, False
    if budget is None:
        budget = dbops.RedactBudget()
    lines = text.split("\n")
    blocks = status_statement_blocks(lines)
    bodies = ["\n".join(lines[a:b]) for a, b in blocks]
    budget.prime([body.strip() for body in bodies])
    spliced = {}
    for (a, b), body in zip(blocks, bodies):
        core = body.strip()
        if not core:
            continue
        projected, _, _ = budget.redact(core)
        lead = body[:len(body) - len(body.lstrip())]
        trail = body[len(body.rstrip()):]
        spliced[a] = (b, lead + projected + trail)
    out, omitted, last_omitted = [], False, False
    for piece in _status_pieces(lines, spliced):
        projected, _, piece_omitted = budget.redact(piece)
        if piece_omitted:
            omitted = True
            if not last_omitted:
                out.append(dbops.REDACT_OMITTED)
            last_omitted = True
            continue
        out.append(projected)
        last_omitted = False
    return "\n".join(out), omitted


def parse_latest_deadlock(status, engine="mysql", budget=None, with_raw=True):
    """Parse the LATEST DETECTED DEADLOCK section of SHOW ENGINE INNODB STATUS.

    Returns None when the server has not recorded a deadlock since it started.
    Statement text goes through *budget* (dbops.RedactBudget); without
    *with_raw*, ``raw`` is None and the section's text is not redacted.
    """
    if not status:
        return None
    # The section header is the title between two dashed lines, so the phrase
    # inside a statement elsewhere in the output does not count.
    head = re.search(r"(?:^|\n)-{3,}\nLATEST DETECTED DEADLOCK\n-{3,}\n", status)
    if not head:
        return None
    body = status[head.end():]
    nxt = _SECTION.search("\n" + body)
    if nxt:
        body = body[:max(nxt.start() - 1, 0)]
    if budget is None:
        budget = dbops.RedactBudget()
    raw, raw_cut, raw_omitted = None, False, False
    if with_raw:
        raw_body = body.rstrip("\n")
        # Only RAW_DEADLOCK_CAP characters are returned: redact them plus one
        # statement (so a statement that starts before the cap is whole), cut
        # at a line end, never the whole section (record dumps can fill it).
        source = raw_body
        if len(source) > RAW_DEADLOCK_CAP + STATUS_STATEMENT_MAX:
            source = source[:RAW_DEADLOCK_CAP + STATUS_STATEMENT_MAX]
            line_end = source.rfind("\n")
            if line_end > RAW_DEADLOCK_CAP:
                source = source[:line_end]
        raw, raw_omitted = redact_status_text(source, budget)
        raw, raw_cut = _cap(raw, RAW_DEADLOCK_CAP)
        raw_cut = raw_cut or len(raw_body) > RAW_DEADLOCK_CAP
    when = re.match(r"\s*(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", body)
    result = {"detected_at": when.group(1) if when else None, "transactions": [],
              "victim": None, "victim_trx_id": None, "raw": raw, "raw_truncated": raw_cut,
              "raw_omitted": raw_omitted}
    current = None
    section = None
    lock = None
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        title = re.match(r"^\*\*\* \((\d+)\) (TRANSACTION|HOLDS THE LOCK\(S\)|WAITING FOR THIS LOCK TO BE GRANTED):", line)
        if title:
            n = int(title.group(1))
            if title.group(2) == "TRANSACTION":
                current = {"n": n, "trx_id": None, "active_s": None, "operation": None,
                           "connection_id": None, "query_id": None, "host": None, "user": None,
                           "state": None, "tables_in_use": None, "tables_locked": None,
                           "lock_structs": None, "row_locks": None, "lock_wait": False,
                           "statement": None, "holds": [], "waiting_for": None,
                           "conflicts_with": [], "victim": False}
                result["transactions"].append(current)
                section = "trx"
                i = _parse_trx_block(lines, i + 1, current, budget)
                continue
            current = next((t for t in result["transactions"] if t["n"] == n), current)
            section = "holds" if title.group(2).startswith("HOLDS") else "waiting"
            i += 1
            continue
        if line.startswith("*** WAITING FOR THIS LOCK TO BE GRANTED:"):
            section = "waiting"
            i += 1
            continue
        if line.startswith("*** CONFLICTING WITH:"):
            section = "conflicts"
            i += 1
            continue
        victim = re.match(r"^\*\*\* WE ROLL BACK TRANSACTION \((\d+)\)", line)
        if victim:
            result["victim"] = int(victim.group(1))
            i += 1
            continue
        parsed = _status_lock(line, engine) if current is not None else None
        if parsed:
            lock = parsed
            if section == "holds":
                current["holds"].append(lock)
            elif section == "waiting":
                current["waiting_for"] = lock
            elif section == "conflicts":
                current["conflicts_with"].append(lock)
            i += 1
            continue
        heap = _HEAP.match(line)
        if heap and lock is not None and len(lock["records"]) < DEADLOCK_RECORDS_CAP:
            record = {"heap_no": int(heap.group(1)), "fields": []}
            lock["records"].append(record)
            j = i + 1
            while j < len(lines) and _FIELD.match(lines[j]):
                field = _FIELD.match(lines[j])
                if len(record["fields"]) < 3:
                    record["fields"].append({"hex": field.group(2), "asc": field.group(3)}
                                            if field.group(2) is not None else {"hex": None, "asc": None})
                j += 1
            first = record["fields"][0] if record["fields"] else {}
            record["supremum"] = first.get("hex") == "73757072656d756d"
            record["as_signed_int"] = None if record["supremum"] else _signed_int(first.get("hex"))
            i = j
            continue
        i += 1
    by_trx = {trx["trx_id"]: trx for trx in result["transactions"]}
    for trx in result["transactions"]:
        trx["victim"] = trx["n"] == result["victim"]
        if trx["victim"]:
            result["victim_trx_id"] = trx["trx_id"]
        # MariaDB prints the locks in the way under "CONFLICTING WITH"; the
        # ones owned by another transaction in the cycle are what it holds.
        for lock in trx["conflicts_with"]:
            owner = by_trx.get(lock["trx_id"])
            if owner is not None and owner is not trx and not lock["waiting"] \
                    and lock not in owner["holds"]:
                owner["holds"].append(lock)
    return result


def _signed_int(hex_text):
    """InnoDB stores a signed integer with its sign bit flipped. If the first
    key column is a signed INT type, this is its value; for other types it is
    meaningless, so callers label it as a guess."""
    if not hex_text or len(hex_text) not in (2, 4, 6, 8, 16):
        return None
    return int(hex_text, 16) - (1 << (len(hex_text) * 4 - 1))


def _parse_trx_block(lines, i, trx, budget=None):
    """Fill *trx* from the TRANSACTION block; return the index after it."""
    statement = []
    after_thread = False
    while i < len(lines):
        line = lines[i]
        if line.startswith("*** "):
            break
        head = _TRX_HEAD.match(line)
        thread = _THREAD.match(line)
        if head:
            trx["trx_id"], trx["active_s"] = head.group(1), int(head.group(2))
            trx["operation"] = head.group(3).strip() or None
        elif line.startswith("mysql tables in use"):
            nums = re.findall(r"\d+", line)
            if len(nums) >= 2:
                trx["tables_in_use"], trx["tables_locked"] = int(nums[0]), int(nums[1])
        elif "lock struct(s)" in line and not after_thread:
            trx["lock_wait"] = line.startswith("LOCK WAIT")
            structs = re.search(r"(\d+) lock struct\(s\)", line)
            rows = re.search(r"(\d+) row lock\(s\)", line)
            trx["lock_structs"] = int(structs.group(1)) if structs else None
            trx["row_locks"] = int(rows.group(1)) if rows else None
        elif thread:
            trx["connection_id"], trx["query_id"] = int(thread.group(1)), int(thread.group(2))
            # host, then the client IP for TCP connections, then user, then state
            # (M/sql/sql_thd_api.cc:516-536, Ma/sql/sql_show.cc:11497-11520).
            parts = thread.group(3).split(" ")
            at = 2 if len(parts) > 2 and _IP.match(parts[1]) else 1
            trx["host"] = parts[0] or None
            trx["user"] = parts[at] if len(parts) > at else None
            trx["state"] = " ".join(parts[at + 1:]) or None
            after_thread = True
        elif after_thread:
            statement.append(line)
        i += 1
    text = "\n".join(statement).strip()
    trx["statement"], _ = _redact_cap(text, TEXT_CAP, budget) if text else (None, False)
    return i


def _read_deadlock(conn, r, budget=None):
    if r.caps["process_privilege"] is False:
        return None
    try:
        rows = _q(conn, "SHOW ENGINE INNODB STATUS")
    except ConnectorError as exc:
        if _needs_process(exc):
            r.no_process(exc)
            return None
        r.note("Could not read SHOW ENGINE INNODB STATUS: " + _reason(exc))
        return None
    r.caps["deadlock"] = True
    r.caps["process_privilege"] = True
    status = rows[0][2] if rows and len(rows[0]) > 2 else ""
    return parse_latest_deadlock(status or "", r.engine, budget)


# ---- blocking tree -------------------------------------------------------------

def _key(connection_id, trx_id):
    if connection_id:
        return "c%d" % connection_id
    return "t%s" % trx_id if trx_id else None


def _short_lock(lock):
    return {k: lock.get(k) for k in ("lock_type", "mode", "mode_label", "schema", "table",
                                     "index", "lock_data", "lock_id", "status")}


def _build_tree(r, rows_waits, mdl_waits, last_statements, redacted=None):
    nodes = {}
    trx_by_conn = {t["connection_id"]: t for t in r.trx if t["connection_id"]}

    def node(cid, trx_id):
        key = _key(cid, trx_id)
        if key is None:
            return None
        if key not in nodes:
            trx = r.trx_by_id.get(trx_id) if trx_id else None
            if trx is None and cid:
                trx = trx_by_conn.get(cid)
            session = r.sessions.get(cid) or {}
            command = session.get("command")
            query = session.get("info") or (trx or {}).get("query")
            scope, scope_source = transaction_scope(session, trx, r.trx_autocommit.get(session.get("ps_thread_id")))
            nodes[key] = {
                "key": key, "connection_id": cid, "trx_id": (trx or {}).get("trx_id") or trx_id,
                "user": session.get("user"), "host": session.get("host"), "db": session.get("db"),
                "command": command, "state": session.get("state"), "time_s": session.get("time_s"),
                "query": _redact_sql(query, redacted),
                "statement_token": statement_token(query),
                "last_statement": _redact_sql(last_statements.get(cid), redacted) if not query else None,
                "idle_in_transaction": False,
                "trx_scope": scope, "trx_scope_source": scope_source,
                "trx_state": (trx or {}).get("state"), "trx_age_s": (trx or {}).get("age_s"),
                "trx_started": (trx or {}).get("started"),
                "rows_locked": (trx or {}).get("rows_locked"),
                "rows_modified": (trx or {}).get("rows_modified"),
                "ps_thread_id": session.get("ps_thread_id"),
                "kill_allowed": kill_allowed(r.kill_privilege, session.get("user")) if cid else None,
                "xa_prepared": r.xa.get(cid) if cid else None,
                "root": False, "cycle": False, "blocked_count": 0, "kill": None,
                "_edges": [], "_parents": set(), "_in_trx": bool(trx or trx_id), "_has_query": bool(query),
            }
        return nodes[key]

    for w in rows_waits:
        req, blk = w["requesting"], w["blocking"]
        waiter = node(req["connection_id"], req["trx_id"])
        blocker = node(blk["connection_id"], blk["trx_id"])
        if waiter is None or blocker is None or waiter is blocker:
            continue
        trx = r.trx_by_id.get(req["trx_id"]) or {}
        blocker["_edges"].append({"to": waiter["key"], "kind": "row", "reason": "granted"
                                  if blk["status"] != "WAITING" else "queued",
                                  "lock": _short_lock(req), "blocking_lock": _short_lock(blk),
                                  "wait_s": trx.get("wait_s"),
                                  "statement_s": (r.sessions.get(req["connection_id"]) or {}).get("time_s")})
        waiter["_parents"].add(blocker["key"])
    for w in mdl_waits:
        p = w["waiting"]
        waiter = node(p["connection_id"], None)
        for b in w["blocked_by"]:
            blocker = node(b["lock"]["connection_id"], None)
            if waiter is None or blocker is None or waiter is blocker:
                continue
            if b["lock"]["duration"] == "TRANSACTION" and b["reason"] == "granted":
                blocker["_in_trx"] = True
            session = r.sessions.get(p["connection_id"]) or {}
            blocker["_edges"].append({
                "to": waiter["key"], "kind": "metadata", "reason": b["reason"],
                "lock": {"lock_type": p["lock_type"], "mode": p["short"], "object_type": p["object_type"],
                         "schema": p["schema"], "table": p["name"]},
                "blocking_lock": {"lock_type": b["lock"]["lock_type"], "mode": b["lock"]["short"],
                                  "status": b["lock"]["status"]},
                "wait_s": None, "statement_s": session.get("time_s"), "certain": w["certain"]})
            waiter["_parents"].add(blocker["key"])

    for n in nodes.values():
        # Sleep with an open transaction: it waits for its client, not the server.
        n["idle_in_transaction"] = n["_in_trx"] and n["command"] == "Sleep" and not n["_has_query"]

    # Roots: blockers that wait for nobody. A cycle (deadlock detection off) has
    # no such node, so its oldest transaction stands in as the root.
    blockers = [n for n in nodes.values() if n["_edges"]]
    roots = [n for n in blockers if not n["_parents"]]
    reach = set()

    def walk(start):
        stack, seen = [start], set()
        while stack:
            k = stack.pop()
            if k in seen:
                continue
            seen.add(k)
            stack.extend(e["to"] for e in nodes[k]["_edges"])
        return seen

    for root in roots:
        reach |= walk(root["key"])
    leftover = [n for n in blockers if n["key"] not in reach]
    while leftover:
        pick = max(leftover, key=lambda n: (n["trx_age_s"] or 0, -(n["connection_id"] or 0)))
        pick["cycle"] = True
        roots.append(pick)
        covered = walk(pick["key"])
        for k in covered:
            nodes[k]["cycle"] = True
        reach |= covered
        leftover = [n for n in leftover if n["key"] not in reach]
    for root in roots:
        root["root"] = True
        root["blocked_count"] = len(walk(root["key"])) - 1
        cid = root["connection_id"]
        if cid:
            running = root["command"] not in (None, "Sleep") and root["_has_query"]
            root["kill"] = {"query": "KILL QUERY %d" % cid if running else None,
                            "connection": "KILL %d" % cid}
    roots.sort(key=lambda n: (-n["blocked_count"], -(n["trx_age_s"] or 0)))

    # Bound representation independently of the graph. A modest depth also
    # keeps JSON encoders and consumers safe without changing recursion limits.
    node_limit = min(MAX_TREE_NODES, max(r.limit, 50))
    edge_limit = MAX_TREE_EDGES
    stats = {"node_limit": node_limit, "edge_limit": edge_limit, "depth_limit": MAX_TREE_DEPTH,
             "nodes": 0, "edges": 0, "omitted_roots": 0, "omitted_branches": 0, "truncated": False}
    tree = []
    path = set()
    # Tasks carry destinations rather than recursively returning child lists.
    stack = [("enter", n, None, tree, 0, None) for n in reversed(roots)]
    while stack:
        action, n, edge, dest, depth, parent = stack.pop()
        if action == "leave":
            path.remove(n["key"])
            continue
        edge_count = len(edge or ())
        if stats["nodes"] >= node_limit or stats["edges"] + edge_count > edge_limit:
            stats["truncated"] = True
            if parent is None:
                stats["omitted_roots"] += 1
            else:
                parent["truncated"] = True
                parent["omitted_branches"] = parent.get("omitted_branches", 0) + 1
                stats["omitted_branches"] += 1
            continue
        out = {k: v for k, v in n.items() if not k.startswith("_")}
        out.update({"waits_for": edge, "blocked": []})
        dest.append(out)
        stats["nodes"] += 1
        stats["edges"] += edge_count
        if n["key"] in path:
            out["repeat"] = True
            continue
        grouped = {}
        for e in n["_edges"]:
            grouped.setdefault(e["to"], []).append({k: v for k, v in e.items() if k != "to"})
        if depth >= MAX_TREE_DEPTH and grouped:
            out.update({"truncated": True, "omitted_branches": len(grouped), "truncation_reason": "depth"})
            stats["truncated"] = True
            stats["omitted_branches"] += len(grouped)
            continue
        children = sorted(grouped.items(), key=lambda item: -max(
            [_edge_wait(e) or 0 for e in item[1]] or [0]))
        path.add(n["key"])
        stack.append(("leave", n, None, None, depth, None))
        for to, edges in reversed(children):
            stack.append(("enter", nodes[to], edges, out["blocked"], depth + 1, out))
    r.tree_stats = stats
    return tree, roots, nodes


def _budget_seconds():
    return ("%.2f" % dbops.REDACT_CPU_BUDGET_S).rstrip("0").rstrip(".")


def _report_budget(r):
    """The report's redaction budget, primed with the rows' statements
    shortest first, so a few long statements (or the deadlock's raw text,
    read after them) cannot spend what ordinary rows need."""
    budget = dbops.RedactBudget()
    budget.prime([s.get("info") for s in r.sessions.values()] + [t["query"] for t in r.trx]
                 + list(getattr(r, "last_statements", {}).values()))
    return budget


def _assemble(r, deadlock, waits_only, redacted=None):
    last = getattr(r, "last_statements", {})
    if redacted is None:
        redacted = _report_budget(r)
    tree, roots, nodes = _build_tree(r, r.waits, r.mdl_waits, last, redacted=redacted)
    ddl_waits = _ddl_waits(r, nodes, last, redacted=redacted) if r.scope != "deadlock" else []
    involved = set()
    for n in nodes.values():
        if n["_edges"] or n["_parents"]:
            involved.add(n["key"])
    for d in ddl_waits:
        involved.add(_key(d["connection_id"], None))
        involved |= {_key(b["connection_id"], None) for b in d["blockers"] if b["connection_id"]}
    transactions = []
    for t in r.trx:
        session = r.sessions.get(t["connection_id"]) or {}
        key = _key(t["connection_id"], t["trx_id"])
        if waits_only and key not in involved:
            continue
        item = dict(t)
        scope, scope_source = transaction_scope(session, t, r.trx_autocommit.get(session.get("ps_thread_id")))
        item.update({"trx_scope": scope, "trx_scope_source": scope_source})
        command = session.get("command")
        raw_stmt = session.get("info") or t["query"]
        item.update({
            "query": _redact_sql(t["query"], redacted),
            "user": session.get("user"), "host": session.get("host"), "db": session.get("db"),
            "command": command, "time_s": session.get("time_s"), "session_state": session.get("state"),
            "current_statement": _redact_sql(raw_stmt, redacted),
            "statement_token": statement_token(raw_stmt),
            "last_statement": _redact_sql(last.get(t["connection_id"]), redacted) if not raw_stmt else None,
            "idle_in_transaction": command == "Sleep" and not raw_stmt,
            "blocking": sorted(e["to"] for e in (nodes.get(key) or {}).get("_edges", [])),
            "blocked_by": sorted((nodes.get(key) or {}).get("_parents", set())),
            "kill": None, "ps_thread_id": session.get("ps_thread_id"),
            "kill_allowed": kill_allowed(r.kill_privilege, session.get("user")) if t["connection_id"] else None,
        })
        if t["connection_id"]:
            running = command not in (None, "Sleep") and bool(raw_stmt)
            item["kill"] = {"query": "KILL QUERY %d" % t["connection_id"] if running else None,
                            "connection": "KILL %d" % t["connection_id"]}
        transactions.append(item)
    # Every lock taking part in a wait is listed, even past the row limit.
    locks = list(r.locks)
    seen = {lock["lock_id"] for lock in locks}
    for w in r.waits:
        for k in ("requesting", "blocking"):
            if w[k]["lock_id"] not in seen:
                seen.add(w[k]["lock_id"])
                locks.append(w[k])
    status_rank = {"WAITING": 0, "GRANTED": 1}
    locks.sort(key=lambda lock: (status_rank.get(lock["status"], 2), lock["schema"] or "",
                                 lock["table"] or "", lock["lock_type"] != "TABLE",
                                 lock["index"] or "", str(lock["trx_id"])))
    waits = []
    for w in r.waits:
        trx = r.trx_by_id.get(w["requesting"]["trx_id"]) or {}
        session = r.sessions.get(w["requesting"]["connection_id"]) or {}
        waits.append({"requesting": w["requesting"], "blocking": w["blocking"],
                      "wait_s": trx.get("wait_s"), "wait_started": trx.get("wait_started"),
                      "statement": _redact_sql(session.get("info"), redacted),
                      "statement_s": session.get("time_s")})
    waits.sort(key=lambda w: -(w["wait_s"] if w["wait_s"] is not None else w["statement_s"] or 0))
    mdl_waits = []
    for w in r.mdl_waits:
        p = w["waiting"]
        session = r.sessions.get(p["connection_id"]) or {}
        mdl_waits.append({
            "waiting": p, "statement": _redact_sql(session.get("info"), redacted), "state": session.get("state"),
            "statement_s": session.get("time_s"), "certain": w["certain"],
            "blocker_groups": w.get("blocker_groups", []),
            "blockers_total": w.get("blockers_total", len(w["blocked_by"])),
            "blockers_omitted": w.get("blockers_omitted", 0), "truncated": w.get("truncated", False),
            "blocked_by": [{"reason": b["reason"], "lock": b["lock"],
                            "statement": _redact_sql(
                                (r.sessions.get(b["lock"]["connection_id"]) or {}).get("info"), redacted)}
                           for b in w["blocked_by"]],
        })
    mdl = sorted(r.mdl_locks, key=lambda m: (m["status"] != "PENDING", m["object_type"] or "",
                                              m["schema"] or "", m["name"] or ""))
    omitted = _mark_omitted(tree, ddl_waits, transactions, waits, mdl_waits,
                            (deadlock or {}).get("transactions") or [])

    notes = list(r.notes)
    if omitted:
        notes.append(dbops.redact_omitted_note(omitted))
    if r.caps["data_locks_global_latch"] and r.ps_on and r.scope != "deadlock":
        notes.insert(0, "Reading performance_schema.data_locks and data_lock_waits on MySQL %s "
                        "holds InnoDB's global lock-system latch while each batch is copied, which "
                        "stalls other sessions' locking on a busy server (fixed in 8.0.40, 8.4.3 and "
                        "9.1.0). Refresh by hand and avoid frequent automatic refresh; --waits-only "
                        "skips the full lock list, so it holds the latch for less time."
                     % r.version)
    if r.lock_tables and r.caps["lock_waits"]:
        product = lock_product(r.engine, r.ver)
        notes.append("%s lists only the row locks involved in a wait "
                     "(information_schema.INNODB_LOCKS). Locks that block nobody are not visible "
                     "through SQL; rows locked and lock structs in the transactions table count them. "
                     "%s also shows record-only and next-key locks both as X, and gap and "
                     "insert-intention locks both as X,GAP." % (product, product))
    if r.caps["row_locks"] != "none" or r.caps["lock_waits"]:
        notes.append(IMPLICIT_NOTE)
    if r.mdl_waits:
        notes.append("Metadata lock blockers follow the server's compatibility rules: a waiting "
                     "request waits for conflicting locks other sessions hold on the same object, or "
                     "queues behind a waiting request with priority over it (for example SELECTs "
                     "queued behind a waiting ALTER TABLE). Their wait time is the waiting "
                     "statement's running time.")
    if any(not w["certain"] for w in r.mdl_waits):
        notes.append("Some metadata locks (MariaDB BACKUP locks) follow rules myflames does not "
                     "model, so every lock other sessions hold on that object is listed as a "
                     "possible blocker.")
    if ddl_waits:
        notes.append(DDL_QUEUE_NOTE)
    if any(d["precision"] == "likely" for d in ddl_waits):
        # The specific note replaces the general "Performance Schema is off" one.
        notes = [n for n in notes if not n.startswith(MARIADB_PS_OFF_MDL_NOTE[:60])]
        notes.append(_ddl_likely_note(r))
        if r.caps["process_privilege"] is False:
            notes.append("Without PROCESS, open transactions are hidden, so myflames cannot list "
                         "likely blockers for a waiting DDL statement.")
    if any(d["precision"] == "granted_locks" for d in ddl_waits):
        notes.append(MLI_NOTE)
    if r.engine == "mysql" and (r.xa and any(n["xa_prepared"] for n in nodes.values()) or any(
            b["xa_prepared"] or not b["connection_id"] for d in ddl_waits for b in d["blockers"])):
        notes.append(XA_NOTE)
    if roots or ddl_waits:
        notes.extend(_privilege_notes(r.engine, r.kill_privilege, r.ver))
    for section, name in (("transactions", "transactions"), ("row_locks", "row locks"),
                          ("waits", "lock waits"), ("metadata_locks", "metadata locks")):
        if r.truncated[section]:
            notes.append("Showing the first %d %s; raise the limit to see more." % (r.limit, name))
    if any(lock["lock_data_truncated"] for lock in locks):
        notes.append("Long LOCK_DATA values are cut: the server keeps 8 KB and myflames shows "
                     "%d characters." % LOCK_DATA_CAP)
    if any(lock["lock_data_missing"] for lock in locks):
        notes.append("LOCK_DATA is empty for a record lock when its page is not in the buffer pool; "
                     "the server does not read the page from disk just to show the value.")
    if roots:
        notes.append(KILL_NOTE)
    if r.scope == "all" and (r.waits or r.mdl_waits):
        notes.append(SNAPSHOT_NOTE)

    longest = [w["wait_s"] if w["wait_s"] is not None else w["statement_s"] for w in waits
               if w["wait_s"] is not None or w["statement_s"] is not None] + \
              [w["statement_s"] for w in mdl_waits if w["statement_s"] is not None]
    blocked_keys = {n["key"] for n in nodes.values() if n["_parents"]}
    summary = {
        "transactions": len(transactions), "row_lock_waits": len(waits),
        "metadata_lock_waits": len(mdl_waits), "blocked_sessions": len(blocked_keys),
        "root_blockers": len(roots),
        "idle_in_transaction_blockers": sum(1 for n in roots if n["idle_in_transaction"]),
        "longest_wait_s": max(longest) if longest else None,
        "oldest_transaction_s": max([t["age_s"] for t in transactions if t["age_s"] is not None] or [0])
        if transactions else None,
        "row_locks": len(locks), "deadlock": bool(deadlock and deadlock.get("transactions")),
        "ddl_waits": len(ddl_waits),
    }
    return {
        "schema_version": SCHEMA_VERSION, "engine": r.engine,
        "flavor": getattr(r, "identity", {}).get("flavor"),
        "server_product": getattr(r, "identity", {}).get("server_product"),
        **({"server_base": r.identity["server_base"]}
           if "server_base" in getattr(r, "identity", {}) else {}),
        "server_version": r.version, "server_identity": r.server_identity,
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "trx_checked": r.caps["transactions"] and not r.truncated["transactions"],
        "scope": r.scope, "limit": r.limit, "capabilities": r.caps, "notes": notes,
        "summary": summary, "ddl_waits": ddl_waits, "kill_privilege": r.kill_privilege,
        "blocking_tree": tree, "blocking_tree_budget": r.tree_stats, "transactions": transactions,
        "row_locks": locks, "row_locks_truncated": r.truncated["row_locks"],
        "waits": waits, "waits_truncated": r.truncated["waits"],
        "metadata_locks": {"locks": mdl, "waits": mdl_waits,
                           "truncated": r.truncated["metadata_locks"],
                           "blocker_groups": getattr(r, "mdl_groups", []),
                           "total_edges": getattr(r, "mdl_edge_total", 0),
                           "totals_scope": "collected_locks",
                           "materialized_edges": sum(len(w["blocked_by"]) for w in r.mdl_waits),
                           "edge_limit": MAX_MDL_EDGES,
                           "waits_truncated": any(w.get("truncated") for w in r.mdl_waits)},
        "deadlock": deadlock,
    }


# ---- the one write: end a blocker after a confirmation ------------------------------

KILL_MODES = ("connection", "query")
_SERVER_THREAD_USERS = ("system user", "event_scheduler")
# sql/sql_parse.cc's COM_SUBSCRIBE_GROUP_REPLICATION_STREAM command name.
GROUP_REPLICATION_COMMAND = "Group Replication Data Stream subscription"
GROUP_REPLICATION_KILL_REASON = (
    "Group Replication uses this connection to talk to the other members; ending it can "
    "remove a member from the group. Use Topology to stop Group Replication instead.")


def is_group_replication_command(command):
    """Recognize the stream command, including process-list truncation."""
    # MySQL 8.4.6: storage/perfschema/table_processlist.cc:65 defines COMMAND
    # as VARCHAR(16); sql/sql_show.cc:5051 gives I_S.PROCESSLIST the same width.
    # Of all Command_names::m_names in sql/sql_parse.cc:224-260, only the stream
    # command starts with "Group Replicatio". Accept exact prefixes of at least
    # 16 characters as well as the full name; shorter or extended names do not match.
    return (isinstance(command, str) and len(command) >= 16 and
            GROUP_REPLICATION_COMMAND.startswith(command))


def _check_kill_args(connection_id, mode, expect):
    if isinstance(connection_id, bool) or not isinstance(connection_id, int) or \
            not 0 < connection_id < 2 ** 63:
        raise ValueError("Choose the connection to end: a positive connection id.")
    if mode not in KILL_MODES:
        raise ValueError("Choose mode 'connection' (KILL) or 'query' (KILL QUERY).")
    message = ("Send the session you confirmed (expect.user and expect.host) so myflames can check "
               "it is still the same session.")
    if not isinstance(expect, dict):
        raise ValueError(message)
    user, host = expect.get("user"), expect.get("host")
    if not isinstance(user, str) or not user or not isinstance(host, str) or not host:
        raise ValueError(message)
    started, thread = expect.get("trx_started"), expect.get("ps_thread_id")
    if started is not None and not isinstance(started, str):
        raise ValueError("expect.trx_started must be text or null.")
    if thread is not None and (isinstance(thread, bool) or not isinstance(thread, int)):
        raise ValueError("expect.ps_thread_id must be an integer or null.")
    return {"user": user, "host": host, "trx_started": started, "ps_thread_id": thread}


def _same_host(a, b):
    """Hosts match, allowing one side to carry the client port (host:port)."""
    if a is None or b is None:
        return a == b
    return a == b or a.startswith(b + ":") or b.startswith(a + ":")


def _running(session):
    return (session or {}).get("command") not in (None, "Sleep", "Killed") and bool((session or {}).get("info"))


def _plain_read(statement):
    """Recognize read text conservatively, without depending on SQL mode.

    Blank ordinary comments and quoted text before checking clauses. Reject
    executable comments, unclosed quotes/comments and ambiguous backslash escapes: a
    hidden locking clause must never become evidence of earlier changes.
    """
    if not isinstance(statement, str):
        return False
    code, pos = [], 0
    while pos < len(statement):
        ch = statement[pos]
        if statement.startswith("/*", pos):
            end = statement.find("*/", pos + 2)
            if (end < 0 or statement.startswith(("/*!", "/*M!", "/*m!"), pos) or
                    "/*" in statement[pos + 2:end]):
                return False
            code.append(" ")
            pos = end + 2
        elif ch in "'\"`":
            quote = ch
            pos += 1
            while pos < len(statement):
                if statement[pos] == "\\":
                    return False  # NO_BACKSLASH_ESCAPES is not known here.
                if statement[pos] == quote:
                    pos += 1
                    if pos < len(statement) and statement[pos] == quote:
                        pos += 1
                        continue
                    break
                pos += 1
            else:
                return False
            code.append(" ? ")  # Keep clauses on either side separate.
        elif ch == "#" or statement.startswith("--", pos) or ch == "\\":
            return False  # Leave line comments and client syntax unknown.
        else:
            code.append(ch)
            pos += 1
    raw_code = "".join(code).strip()
    code = raw_code.upper()
    if not re.match(r"^(?:SELECT\b|WITH\b|\(\s*(?:\(\s*)*SELECT\b)", code):
        return False
    # WITH can introduce a write; semicolons can introduce another statement.
    if ";" in (code[:-1] if code.endswith(";") else code):
        return False
    if re.search(r"\b(?:INTO|UPDATE|INSERT|DELETE|REPLACE)\b|\bFOR\s+SHARE\b|"
                 r"\bLOCK\s+IN\s+SHARE\s+MODE\b", code):
        return False
    # A stored function can write inside the SELECT's own transaction, while
    # processlist shows the outer SELECT between calls (MySQL sql/sp_instr.cc:
    # 971-983,1062; MariaDB sql/sp_instr.cc:1143,1158,1214). Only these common
    # unqualified built-ins can support the earlier-changes signal. Quoted
    # names were blanked to '?', and schema-qualified calls are always unknown.
    builtins = {"SLEEP", "NOW", "CURRENT_TIMESTAMP", "COUNT", "SUM", "MIN", "MAX", "AVG",
                "CONCAT", "COALESCE", "IFNULL", "LENGTH", "LOWER", "UPPER", "SUBSTRING",
                "DATE", "CAST", "CONVERT", "ROUND", "ABS"}
    # These tokens introduce SQL grouping/subqueries, rather than calls.
    grouping = {"SELECT", "AS", "IN", "EXISTS", "NOT", "AND", "OR", "XOR", "WHERE",
                "HAVING", "ON", "WHEN", "THEN", "ELSE", "DISTINCT", "ALL"}
    for call in re.finditer(r"([\w$\x80-\uffff]+|\?)(\s*)\(", raw_code):
        name = call.group(1)
        # Do not let Unicode uppercasing turn a distinct stored-function name
        # such as long-s 'ſleep' into an allowlisted ASCII built-in.
        if (not name.isascii() or re.search(r"\.\s*$", raw_code[:call.start()]) or
                name.upper() not in builtins | grouping):
            return False
        # Without IGNORE_SPACE, a gap can resolve a built-in name to a stored
        # function. Blanked comments count as gaps too; SQL grouping is exempt.
        if name.upper() in builtins and call.group(2):
            return False
    return True


def transaction_scope(session, trx, autocommit=None):
    """Return (scope, evidence) for a running statement's InnoDB transaction.

    A whole-second timing gap below two seconds cannot establish that the
    transaction predates this statement. Timing never proves autocommit.
    """
    if not trx or not _running(session):
        return None, None
    if autocommit in ("NO", "YES"):
        return ("multi" if autocommit == "NO" else "statement"), "performance_schema"
    modified = trx.get("rows_modified")
    statement = session.get("info")
    # A read without potentially writing function calls indicates earlier
    # changes. Reject capped text too:
    # a locking clause might have been cut off by the process-list projection.
    if (modified is not None and modified > 0 and not session.get("info_truncated") and
            isinstance(statement, str) and len(statement) < TEXT_CAP and _plain_read(statement)):
        return "multi", "earlier_changes"
    age, elapsed = trx.get("age_s"), session.get("time_s")
    if age is not None and elapsed is not None and age - elapsed >= 2:
        return "multi", "timing"
    return None, None


def _read_trx_autocommit(query, thread_ids):
    """One bounded read; unavailable instrumentation is not a report warning."""
    ids = _ids(thread_ids)
    if not ids:
        return {}
    try:
        rows = query("SELECT THREAD_ID, AUTOCOMMIT FROM performance_schema.events_transactions_current "
                     "WHERE STATE = 'ACTIVE' AND THREAD_ID IN (%s)" % ",".join(str(t) for t in ids))
    except ConnectorError:
        return {}
    return {_int(row[0]): row[1] for row in rows if len(row) >= 2}


def read_target(conn, engine, ps_on, connection_id, server_identity=False):
    """Read one session and its open InnoDB transaction now.

    Returns ``(session or None, the connection id of the session that read it)``.
    The session comes from the same source as the lock report (threads with
    Performance Schema on, else the process list), so user and host compare
    exactly. ``trx_checked`` is False when INNODB_TRX was not readable (PROCESS).
    """
    rows = None
    identity_keys, identity_projection = _identity_projection(engine)
    for source_ps in ((True, False) if ps_on else (False,)):
        sql = _session_sql(engine, source_ps, "{ID} = %d" % connection_id, " LIMIT 1")
        extra = ", CONNECTION_ID()"
        if server_identity:
            extra += ", " + identity_projection
        sql = sql.replace(" FROM ", extra + " FROM ", 1)
        try:
            rows = _q(conn, sql)
            break
        except ConnectorError as exc:
            if not (source_ps and _denied(exc)):
                raise
    if not rows:
        return None, None
    session = _session_from_row(rows[0][:9])
    if server_identity:
        session["server_identity"] = _identity_row(identity_keys, rows[0][10:])
    own = _int(rows[0][9]) if len(rows[0]) > 9 else None
    session["trx"], session["trx_checked"] = None, False
    try:
        trx = _q(conn, SYSTEM_TIME_ZONE + LOCKS_TAG +
                       "SELECT trx_id, trx_state, trx_started, TIMESTAMPDIFF(SECOND, trx_started, NOW()), "
                       "trx_rows_locked, trx_rows_modified FROM information_schema.INNODB_TRX "
                       "WHERE trx_mysql_thread_id = %d LIMIT 1" % connection_id)
        session["trx_checked"] = True
        if trx:
            t = list(trx[0]) + [None] * (6 - len(trx[0]))
            session["trx"] = {"trx_id": t[0], "state": t[1], "started": t[2], "age_s": _int(t[3]),
                              "rows_locked": _int(t[4]), "rows_modified": _int(t[5])}
    except ConnectorError as exc:
        if not (_needs_process(exc) or _denied(exc)):
            raise
    # MySQL: a prepared XA transaction keeps its metadata locks after the session ends.
    session["xa_prepared"] = None
    if engine == "mysql" and ps_on and session.get("ps_thread_id") and session.get("command") == "Sleep" \
            and not session.get("info"):
        try:
            last = _q(conn, "SELECT LEFT(SQL_TEXT, %d) FROM performance_schema.events_statements_current "
                            "WHERE THREAD_ID = %d AND (NESTING_EVENT_TYPE IS NULL OR NESTING_EVENT_TYPE = "
                            "'TRANSACTION') ORDER BY EVENT_ID DESC LIMIT 1" % (TEXT_CAP, session["ps_thread_id"]))
        except ConnectorError:
            last = []
        if last and last[0]:
            session["xa_prepared"] = xa_prepared_from(last[0][0])
    return session, own


def _kill_problem(target, own, cid, mode, expect, own_ids=frozenset()):
    """(status, message) when myflames must not send the KILL, else None.

    *own* is CONNECTION_ID() of the connection that read the target; *own_ids*
    are the sessions myflames holds open on this endpoint (own_sessions.ids).
    Both are connection ids the server gave; the statement text never decides
    (any client can start its SQL with a /*myflames: comment).
    """
    if target is None:
        return "gone", ("Connection %d is no longer connected, so there is nothing to end. Refresh the "
                        "lock report." % cid)
    if is_group_replication_command(target.get("command")):
        return "refused", GROUP_REPLICATION_KILL_REASON
    if own is not None and own == cid:
        return "refused", "Connection %d is the session myflames is using; it never ends itself." % cid
    if cid in own_ids:
        return "refused", ("Connection %d is a session myflames opened (a Query editor tab or a Run "
                           "analysis). Stop it from the place that started it." % cid)
    user, command = target.get("user"), target.get("command") or ""
    if not user or user in _SERVER_THREAD_USERS or command == "Daemon" or command.startswith("Binlog Dump"):
        return "refused", ("Connection %d is a server thread (%s), not a client session; myflames does "
                           "not end server threads." % (cid, user or command or "no user"))
    if expect is not None:
        changed = []
        if user != expect["user"]:
            changed.append("user %s, not %s" % (user, expect["user"]))
        if not _same_host(target.get("host"), expect["host"]):
            changed.append("host %s, not %s" % (target.get("host"), expect["host"]))
        if expect["ps_thread_id"] is not None and target.get("ps_thread_id") is not None \
                and target["ps_thread_id"] != expect["ps_thread_id"]:
            changed.append("another server thread")
        if changed:
            return "refused", ("Connection %d is now a different session (%s): the one you saw ended, or "
                               "the connection switched user. Nothing was ended. Refresh the lock report."
                               % (cid, "; ".join(changed)))
        if expect["trx_started"] is not None and target.get("trx_checked"):
            trx = target.get("trx")
            if trx is None or trx.get("started") != expect["trx_started"]:
                now = ("it has no open transaction now" if trx is None
                       else "its open transaction now started at %s" % trx.get("started"))
                return "refused", ("The transaction you saw on connection %d (started %s) has ended: %s. "
                                   "It may no longer block anything, so nothing was ended. Refresh the "
                                   "lock report." % (cid, expect["trx_started"], now))
    xa = target.get("xa_prepared")
    if xa:
        how = ("XA COMMIT %s or XA ROLLBACK %s" % (xa["xid"], xa["xid"]) if xa.get("xid")
               else "XA COMMIT or XA ROLLBACK (XA RECOVER lists the xid; it needs XA_RECOVER_ADMIN)")
        return "refused", ("Connection %d ran XA PREPARE: its locks belong to the prepared XA transaction, "
                           "which survives the end of the session, so ending it would release nothing. "
                           "End the transaction with %s. Nothing was sent." % (cid, how))
    # Statement rollback also reports ROLLING BACK and leaves the enclosing
    # transaction open (MySQL trx0roll.cc:1153-1157; MariaDB trx0roll.cc:619).
    # KILL CONNECTION can end it; a second KILL during full rollback is harmless.
    if mode == "query" and ((target.get("trx") or {}).get("state") or "") == "ROLLING BACK":
        return "refused", ("Connection %d is already rolling back a statement or transaction and keeps "
                           "its locks. KILL QUERY would not release them. Choose Kill connection to end "
                           "the connection and roll back any open transaction. Nothing more was sent." % cid)
    if command == "Killed" and mode == "query":
        return "refused", ("Connection %d already received a KILL. If it was KILL CONNECTION, it is rolling "
                           "back its transaction and keeps its locks until that finishes. On MariaDB it may "
                           "instead have received KILL QUERY while idle, and its transaction is still open. "
                           "Choose Kill connection to end it." % cid)
    if mode == "query" and not _running(target):
        return "refused", ("Connection %d is not running a statement, so KILL QUERY would do nothing: its "
                           "open transaction would keep its locks. Choose Kill connection to roll the "
                           "transaction back and release them." % cid)
    return None


def _kill_error(engine, exc, cid, ver=None):
    """Map the server's KILL error to (status, message); unexpected errors raise."""
    text = str(exc)
    if "1094" in text or "Unknown thread id" in text:
        return "gone", "Connection %d ended before the KILL arrived; nothing was ended." % cid
    if "1095" in text or "not owner of thread" in text or "1227" in text or "Access denied" in text:
        if engine == "mariadb":
            need = ("CONNECTION ADMIN (or SUPER before MariaDB 11.0); on a Galera node, applier and "
                    "high-priority threads cannot be ended at all")
        elif kill_needs(engine, ver) == "SUPER":
            need = "SUPER"
        else:
            need = ("CONNECTION_ADMIN or SUPER, and ending a session of an account that has SYSTEM_USER "
                    "also needs SYSTEM_USER")
        return "denied", ("The server refused to end connection %d (%s). Ending another user's session "
                          "needs %s." % (cid, _reason(exc), need))
    raise ValueError("Could not end connection %d: %s" % (cid, _reason(exc)))


# Prefix length hashed by statement_token(): under P_S's 1,024-byte cap so
# P_S threads and SHOW FULL PROCESSLIST hash identical bytes even past multi-byte boundaries.
STATEMENT_TOKEN_BYTES = 1000
_STATEMENT_TOKEN_KEY = secrets.token_bytes(32)


def statement_token(text):
    """Keyed token (HMAC-SHA256, first 16 bytes in hex) of the first 1,000 raw UTF-8 bytes.

    Built from the raw server text before any redaction or cut, so two reads
    of one statement match even when one source cut it at 1,024 bytes and
    the other did not. The key lives only in this process: a token proves
    equality within one backend run and cannot be tested offline.
    """
    if not isinstance(text, str) or not text:
        return None
    # surrogatepass: text decoded from JSON may hold a lone surrogate.
    raw = text.encode("utf-8", "surrogatepass")[:STATEMENT_TOKEN_BYTES]
    return hmac.new(_STATEMENT_TOKEN_KEY, raw, hashlib.sha256).digest()[:16].hex()


def _same_statement(target, after):
    """Compare statement tokens built from raw text, never redacted copies."""
    if not target or not after:
        return False
    before_tok = target["statement_token"] if "statement_token" in target else statement_token(target.get("info"))
    after_tok = after["statement_token"] if "statement_token" in after else statement_token(after.get("statement"))
    return bool(before_tok and after_tok) and hmac.compare_digest(before_tok, after_tok)


def _redact_target(target):
    if target is None:
        return None
    raw_info = target.get("info")
    tok = target["statement_token"] if "statement_token" in target else statement_token(raw_info)
    return dict(target, info=_redact_sql(raw_info), statement_token=tok)


def _redact_after(after):
    if after is None or "statement" not in after:
        return after
    return dict(after, statement=_redact_sql(after.get("statement")))


def _after_view(session, target=None, redact=True):
    """Describe only observed transaction state; a batch may lack a trx read."""
    trx = (session or {}).get("trx") or {}
    checked = bool((session or {}).get("trx_checked"))
    before_trx = (target or {}).get("trx")
    same = None
    if checked and (target or {}).get("trx_checked") and before_trx:
        # A timestamp missing on either existing transaction cannot prove identity.
        if not trx:
            same = False
        elif before_trx.get("started") is not None and trx.get("started") is not None:
            same = before_trx["started"] == trx["started"]
            # trx_started is DATETIME(0): replacement transactions can start
            # within the same second. Compare ids too whenever both are known.
            if before_trx.get("trx_id") is not None and trx.get("trx_id") is not None:
                same = same and before_trx["trx_id"] == trx["trx_id"]
    fields = {"present": session is not None, "trx_checked": checked,
              "trx_started": trx.get("started"), "rows_locked": trx.get("rows_locked"),
              "same_trx": same, "trx_survived": None}
    if session is not None:
        raw_info = session.get("info")
        tok = session["statement_token"] if "statement_token" in session else statement_token(raw_info)
        statement = _redact_sql(raw_info) if redact else raw_info
        fields.update({"command": session.get("command"), "state": session.get("state"),
                       "statement": statement, "statement_token": tok, "trx_state": trx.get("state"),
                       "rows_modified": trx.get("rows_modified")})
    return fields


def _check_trx_survived(conn, target, after):
    """One best-effort read by id after a session disappears; never another KILL."""
    # Skips for non-unique or unavailable ids follow the existing rule. Only
    # a failed attempted lookup makes the connection-gone result uncertain.
    after["trx_survival_checked"] = True
    trx_id = ((target or {}).get("trx") or {}).get("trx_id")
    # INNODB_TRX ids are decimal strings. Do not interpolate any server text
    # unless it is at most 20 digits, even if a proxy supplied an invalid id.
    if isinstance(trx_id, bool) or not isinstance(trx_id, (str, int)) or \
            (isinstance(trx_id, str) and not re.fullmatch(r"[0-9]{1,20}", trx_id)):
        return
    trx_id = int(trx_id)
    # Zero and address-derived read-only ids can match unrelated transactions.
    if not 0 < trx_id < 2 ** 48:
        return
    try:
        rows = _q(conn, "SELECT trx_rows_locked FROM information_schema.INNODB_TRX "
                       "WHERE trx_id = %d AND trx_mysql_thread_id = 0 LIMIT 1" % trx_id)
    except (ConnectorError, ValueError):
        after["trx_survival_checked"] = False
        return
    after["trx_survived"] = bool(rows)
    if rows:
        after["rows_locked"] = _int(rows[0][0]) if rows[0] else None


def _kill_message(mode, cid, target, after):
    # Acceptance of KILL does not prove completion. Only the re-read does.
    if after is None:
        statement = "KILL QUERY" if mode == "query" else "KILL CONNECTION"
        return ("Sent; could not verify completion of %s %d. Refresh the session list to check."
                % (statement, cid))
    trx = (target or {}).get("trx")
    rows = (trx or {}).get("rows_modified")
    if not after.get("present") and after.get("trx_survived") is True:
        # Prepared read-write XA survives its session with thread id 0 and
        # keeps row locks (MariaDB sql/xa.cc:893-903, trx/trx0i_s.cc:419-425).
        return ("Ended connection %d, but its transaction is still open as a prepared XA transaction "
                "(%s locked) and keeps its locks. Resolve it with XA RECOVER and then XA COMMIT or "
                "XA ROLLBACK." % (cid, _rows(after.get("rows_locked"))))
    if not after.get("present") and after.get("trx_survival_checked") is False:
        return ("Ended connection %d. Could not check whether its transaction survived as a prepared XA "
                "transaction; otherwise it was rolled back and its locks were released." % cid)
    if mode == "query":
        if after.get("present") and _running(_after_session(after)) and \
                _same_statement(target, after):
            return ("Sent KILL QUERY %d. The statement is still stopping (it rolls back its own changes "
                    "first). If it ran inside a transaction, that transaction stays open with its locks."
                    % cid)
        if not after.get("present"):
            return ("Stopped the running statement on connection %d, and the connection has since closed; "
                    "its locks are released." % cid)
        if after.get("trx_checked"):
            if after.get("same_trx") is True:
                return ("Stopped the running statement on connection %d. Its transaction is still open "
                        "(started %s, %s locked) and keeps its locks until it commits or rolls back. "
                        "Kill connection %d to roll it back."
                        % (cid, after.get("trx_started"), _rows(after.get("rows_locked")), cid))
            if after.get("trx_state") is None and after.get("trx_started") is None:
                return ("Stopped the running statement on connection %d. It has no open transaction now, "
                        "so the row locks it held are released." % cid)
            if after.get("same_trx") is False or (not trx and (target or {}).get("trx_checked")):
                return ("Stopped the running statement on connection %d. It has since started another "
                        "transaction (%s locked)." % (cid, _rows(after.get("rows_locked"))))
        return ("Stopped the running statement on connection %d. If it ran inside a transaction, that "
                "transaction stays open with its locks until it commits or rolls back." % cid)
    if not after.get("present"):
        if trx:
            return ("Ended connection %d. Its open transaction was rolled back%s and its locks were released."
                    % (cid, " (%s changed)" % _rows(rows) if rows else ""))
        if (target or {}).get("trx_checked"):
            return "Ended connection %d. It had no open transaction, so nothing was rolled back." % cid
        return ("Ended connection %d. Any open transaction was rolled back and its locks were released." % cid)
    if after.get("command") == "Killed" or after.get("trx_state") == "ROLLING BACK":
        # MySQL marks every disconnecting session Killed (sql/sql_class.cc:1331).
        if after.get("trx_checked") and after.get("trx_state") is None and after.get("trx_started") is None:
            return ("Connection %d is closing; it has no open transaction, so nothing is rolled back." % cid)
        left = after.get("rows_modified")
        return ("Connection %d is ending: it is rolling back its transaction%s and keeps its locks until "
                "the rollback finishes." % (cid, " (about %s changes left to undo)" % format(left, ",")
                                           if left is not None else ""))
    return "Sent KILL %d. The connection is still listed; refresh in a moment." % cid


def _after_session(after):
    """An after-view in the shape _running() reads."""
    return {"command": after.get("command"), "info": after.get("statement")}


def _confirmed(expect, connection_id, mode):
    """The identity the person confirmed, as recorded in the audit trail."""
    target = {"connection_id": connection_id, "mode": mode}
    for key in ("user", "host", "trx_started", "ps_thread_id"):
        if (expect or {}).get(key) is not None:
            target[key] = expect[key]
    return target


def refused_result(connection_id, mode, message, status="refused", engine=None, server_version=None):
    """A kill-1.0 result for a KILL myflames did not send (read-only connection, a refusal)."""
    return {"schema_version": KILL_SCHEMA_VERSION, "engine": engine, "server_version": server_version,
            "connection_id": connection_id, "mode": mode, "statement": None, "status": status,
            "message": message, "verified": [], "target": None, "after": None}


def _identity_projection(engine):
    """Read node identity in the same SELECT as the server's other fields.

    A scalar lookup tolerates standalone servers without wsrep variables.
    PXC's Performance Schema variable/status tables remain readable with
    instrumentation disabled (their engine shares are perpetual).
    """
    keys = ("server_id", "hostname", "version", "port") if engine == "mariadb" else ("server_uuid",)
    variables = "information_schema.GLOBAL_VARIABLES" if engine == "mariadb" else "performance_schema.global_variables"
    status = "information_schema.GLOBAL_STATUS" if engine == "mariadb" else "performance_schema.global_status"
    on = "(SELECT VARIABLE_VALUE FROM %s WHERE VARIABLE_NAME = 'wsrep_on')" % variables
    provider = "(SELECT VARIABLE_VALUE FROM %s WHERE VARIABLE_NAME = 'wsrep_provider')" % variables
    # MySQL/PXC keeps requiring node identity for any configured provider.
    # MariaDB reads the raw fields below so dbops can decide whether the
    # same SELECT proves that its provider is disconnected.
    enabled = "CASE WHEN %s IN ('ON', '1') OR LOWER(COALESCE(%s, 'none')) NOT IN ('', 'none') THEN 'ON' ELSE 'OFF' END" % (on, provider)
    node = ("CASE WHEN %s IN ('ON', '1') THEN (SELECT VARIABLE_VALUE FROM %s "
            "WHERE VARIABLE_NAME = 'wsrep_gcomm_uuid') ELSE NULL END" % (enabled, status))
    # MariaDB's server_id is SESSION_VAR (sql/sys_vars.cc:3651-3657).
    # Compare the same global identity used by the guarded write, never a
    # proxy backend session's possibly overridden server_id.
    expressions = [("@@global." if key == "server_id" else "@@") + key for key in keys]
    expressions += ([on, "(SELECT VARIABLE_VALUE FROM %s WHERE VARIABLE_NAME = 'wsrep_gcomm_uuid')" % status]
                    if engine == "mariadb" else ["COALESCE(%s, 'OFF')" % enabled, node])
    keys += ("wsrep_on", "wsrep_gcomm_uuid")
    if engine == "mariadb":
        keys += ("wsrep_node_name", "wsrep_provider", "wsrep_connected", "wsrep_cluster_size", "server_uid")
        expressions.append("(SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES "
                           "WHERE VARIABLE_NAME = 'wsrep_node_name')")
        expressions.append(provider)
        expressions.extend("(SELECT VARIABLE_VALUE FROM %s WHERE VARIABLE_NAME = '%s')" % (status, key)
                           for key in ("wsrep_connected", "wsrep_cluster_size"))
        expressions.append("(SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES "
                           "WHERE VARIABLE_NAME = 'server_uid')")
    return keys, ", ".join(expressions)


def _identity_row(keys, row):
    if len(row) != len(keys):
        return {}
    evidence = dict(zip(keys, row))
    engine = "mariadb" if "server_id" in evidence else "mysql"
    required = ("server_id", "hostname", "version", "port") if engine == "mariadb" else ("server_uuid",)
    identity = {key: evidence.get(key) for key in required}
    has_galera = dbops.target_has_galera(evidence, engine)
    if has_galera and evidence.get("wsrep_node_name"):
        identity["wsrep_node_name"] = evidence["wsrep_node_name"]
    # The helper grants the same waiver as reviewed writes, retaining only
    # ordinary identity and its marker. Connection status stays out of the
    # identity comparisons; the write packet rechecks it with NULL-safe clauses.
    identity = dbops.target_galera_identity(None, engine, identity, evidence)
    if has_galera:
        required += ("wsrep_gcomm_uuid",)
    return identity if all(identity.get(key) for key in required) else {}


def _kill_context(conn):
    """Read the server and its identity once for a single request or batch.

    Retain an identity read's ConnectorError in place of the identity so each
    batch target can refuse and audit it, without another read or a send.
    """
    server = _server(conn)
    keys, projection = _identity_projection(server[0])
    try:
        rows = _q(conn, "SELECT " + projection)
    except ConnectorError as exc:
        return server, exc
    return server, _identity_row(keys, rows[0]) if rows else {}


def _kill_batch_after(conn, context, connection_ids):
    """One bounded process-list read after a batch; None means unavailable.

    Every target was re-read separately immediately before its KILL. This
    snapshot only describes the observed effect; it authorizes no writes.
    """
    engine, _version, _ver, ps_on = context[0]
    ids = ",".join(str(cid) for cid in connection_ids)
    try:
        rows = _q(conn, _session_sql(engine, ps_on, "{ID} IN (%s)" % ids,
                                    " LIMIT %d" % len(connection_ids)))
    except (ConnectorError, ValueError):
        return None
    return {session["connection_id"]: session for session in (_session_from_row(row) for row in rows)}


def kill_session(conn, connection_id, mode="connection", expect=None, settle_s=0.3, audit=None,
                 decision=None, confirmed=False, connection=None, before_send=None,
                 _batch_context=None, _defer_after=False):
    """End one session: ``KILL CONNECTION n`` (default) or ``KILL QUERY n``.

    Only for an explicit, confirmed request. *expect* is the session the
    person confirmed (``user``, ``host``, and when known ``trx_started`` and
    ``ps_thread_id``), plus ``connection_identity`` from dbops and
    ``server_identity`` (MySQL's server_uuid; MariaDB's server_id, hostname
    and version, all text). ``confirmed`` must be literally True. Policy and
    identity gates also apply to direct callers. The session is re-read; myflames refuses when it
    is gone, is now a different session (an id reused, or COM_CHANGE_USER),
    its transaction changed, it is this session or one myflames opened (by id), it
    is a server thread, it holds a prepared XA transaction (MySQL: ending the
    session releases nothing), or KILL QUERY would
    not help (an idle session). A "Killed" command alone does not refuse KILL
    CONNECTION: MariaDB also shows it after KILL QUERY on an idle session, and
    a second KILL is harmless. Connection ids are unique among live sessions,
    and neither server reuses a freed id until its 32-bit counter wraps around
    (after about 4.29 billion connections), so the separate session that sends
    the KILL cannot have the target's id. Returns the ``kill-1.0`` result; the
    server's own refusal is status ``denied``, not an exception.

    *audit* (a :class:`myflames.dbops.AuditTrail`) records every attempt:
    a refusal as ``refused``; otherwise a ``pending`` record is written
    before the KILL is sent (nothing is sent when that fails) and finished
    as ``ok``, ``error`` or ``unknown`` after an interrupted send.
    ``audit_id`` is added to the result. An internal ``before_send`` callback
    may return a refusal message after re-reading saved policy. Batch calls
    reuse server metadata, include identity in each target read, and defer
    after-state and audit completion to the batch owner's shared snapshot.
    """
    from . import dbops
    bound_expect = expect
    expect = _check_kill_args(connection_id, mode, expect)
    statement = ("KILL QUERY %d" if mode == "query" else "KILL CONNECTION %d") % connection_id
    safety = (audit.safety if audit is not None else None) or dbops.connection_safety(connection=connection)
    if connection is None:
        connection = {key: getattr(conn, key, None) for key in
                      ("host", "port", "user", "ssl_mode", "ssl_ca", "ssh_host", "ssh_user", "ssh_port")}
        connection["profile_id"] = safety.get("profile_id")
    policy = dbops.decide(dbops.classify(statement), safety["type"], safety["read_only"],
                          safety.get("profile_name"))
    # A supplied decision may strengthen the policy, never turn KILL into an
    # allowed read or bypass the saved connection's read-only restriction.
    blocked = dbops.gate(policy, confirmed=confirmed) or (dbops.gate(decision, confirmed=confirmed)
                                                        if decision is not None else None)
    seen = _confirmed(expect, connection_id, mode)
    for key in ("connection_identity", "server_identity"):
        seen[key] = bound_expect.get(key)

    def refuse(message, outcome="identity", status="refused", error=None):
        result = refused_result(connection_id, mode, message, status=status)
        if outcome == "identity_unavailable":
            result.update(outcome=outcome, sent=[])
        if audit is not None:
            result["audit_id"] = audit.outcome([KILL_TAG + statement], "refused", outcome=outcome,
                                               message=message, error=error, target=seen)
        return result

    if blocked:
        return refuse(blocked[1], "read_only" if blocked[0] == "refused" else blocked[0], blocked[0])
    if bound_expect.get("connection_identity") != dbops.connection_identity(connection, safety):
        return refuse("The connection or its write policy changed after confirmation; nothing was sent.")
    context, identity = _batch_context if _batch_context is not None else _kill_context(conn)
    engine, version, _ver, ps_on = context
    if audit is not None:
        audit.server(engine, version)
    if isinstance(identity, ConnectorError):
        password = getattr(conn, "password", None) or getattr(audit, "password", None)
        reason = dbops.redact(dbops.target_error_text(identity), password)
        if getattr(identity, "identity_outcome", None) == "identity_unavailable" and reason:
            return refuse(reason, "identity_unavailable", error=reason)
        return refuse("The identity check could not run: %s. Nothing was sent. Refresh and review again."
                      % reason.rstrip("."), "identity_unavailable", error=reason)
    reviewed_identity = bound_expect.get("server_identity")
    # Keep malformed waiver markers an identity_unavailable refusal. Validate
    # only the marker's value before comparing identities so a valid MariaDB
    # waiver review routed to MySQL refuses as a changed server, not a UUID error.
    if (isinstance(reviewed_identity, dict) and
            "wsrep_disconnected_provider" in reviewed_identity and
            reviewed_identity["wsrep_disconnected_provider"] is not True):
        return refuse("The reviewed disconnected-provider waiver marker is invalid. Nothing was sent. "
                      "Refresh and review again.", "identity_unavailable")
    if not identity or not same_reviewed_value(reviewed_identity, identity):
        return refuse("The server identity is missing or changed after confirmation; nothing was sent.")
    try:
        session_guard = dbops.target_session_guard(engine, reviewed_identity)
        script, packet_lines = dbops.target_guarded_script(session_guard, [KILL_TAG + statement])
    except ValueError as exc:
        return refuse(str(exc), "identity_unavailable")
    result = {"schema_version": KILL_SCHEMA_VERSION, "engine": engine, "server_version": version,
              "connection_id": connection_id, "mode": mode, "statement": None, "status": None,
              "message": None, "verified": [], "target": None, "after": None,
              "sent": [], "session_guard": session_guard}
    confirmed_target = seen
    try:
        # Bind the target row, transaction and optional XA reads to one
        # node. A routing change or an unreadable prefix invalidates the
        # entire recheck, even when an optional reader catches that error.
        raw_target, own = dbops.target_evidence(read_target)(conn, engine, ps_on, connection_id, server_identity=True)
    except ConnectorError as exc:
        password = getattr(conn, "password", None) or getattr(audit, "password", None)
        reason = dbops.redact(dbops.target_error_text(exc), password)
        if getattr(exc, "identity_outcome", None) == "identity_unavailable" and reason:
            return refuse(reason, "identity_unavailable", error=reason)
        return refuse("The identity check could not run: %s. Nothing was sent. Refresh and review again."
                      % reason.rstrip("."), "identity_unavailable", error=reason)
    result["target"] = _redact_target(raw_target)
    # Each run opens a new client connection. Keep the server check in the
    # existing target SELECT so routing changes cannot reuse another server's
    # matching process id, even though batch metadata is read only once.
    if raw_target is not None and not raw_target.get("server_identity"):
        return refuse("The identity check could not run: the target row has no complete server identity. "
                      "Nothing was sent. Refresh and review again.", "identity_unavailable")
    if raw_target is not None and not same_reviewed_value(raw_target.get("server_identity"), identity):
        return refuse("The server identity is missing or changed after confirmation; nothing was sent.")
    from .own_sessions import ids as own_session_ids
    problem = _kill_problem(raw_target, own, connection_id, mode, expect, own_session_ids(conn))
    if problem:
        result["status"], result["message"] = problem
        if audit is not None:
            result["audit_id"] = audit.outcome([KILL_TAG + statement], "refused", outcome=problem[0],
                                               message=problem[1], target=confirmed_target)
        return result
    verified = ["connection", "server identity", "user", "host", "not this session"]
    if expect["ps_thread_id"] is not None and raw_target.get("ps_thread_id") is not None:
        verified.append("server thread")
    if expect["trx_started"] is not None and raw_target.get("trx_checked"):
        verified.append("transaction")
    result["verified"] = verified
    result["statement"] = statement
    if before_send is not None:
        refusal = before_send()
        if isinstance(refusal, str) and refusal:
            return refuse(refusal, "policy")
    if audit is not None:
        try:
            result["audit_id"] = audit.attempt(session_guard + [KILL_TAG + statement], target=confirmed_target, verified=verified)
        except Exception as exc:
            raise ValueError("Could not write the audit record (%s), so nothing was sent." % exc)
    from .dbops import WRITE_CLIENT_FLAGS, may_have_run
    from .connection_groups import ProfileReadError
    try:
        # --binary-mode: the client runs no backslash command of its own.
        conn.run_write(script, extra_flags=list(WRITE_CLIENT_FLAGS))
    except ProfileReadError as exc:
        if audit is not None:
            audit.complete_unsent("refused", [KILL_TAG + statement], outcome="changed", message=str(exc))
        raise
    except KeyboardInterrupt as exc:
        if audit is not None:
            audit.fail(exc)
        raise
    except ConnectorError as exc:
        guard_failure = dbops.target_guard_failed(exc, packet_lines)
        if guard_failure:
            password = getattr(conn, "password", None) or getattr(audit, "password", None)
            result.update(status="refused", outcome=guard_failure["outcome"], sent=[],
                          message=dbops.redact(guard_failure["message"], password))
            if audit is not None:
                audit.complete("refused", outcome=result["outcome"], error=dbops.redact(dbops.target_error_text(exc), password),
                               message=result["message"])
            return result
        exc = dbops.redact_target_error(dbops.shift_guard_error(exc, packet_lines),
                                       getattr(conn, "password", None) or getattr(audit, "password", None))
        try:
            result["status"], result["message"] = _kill_error(engine, exc, connection_id, _ver)
        except ValueError as failure:
            unknown = may_have_run(exc)
            message = str(failure) + (". The KILL may have reached the server, so its outcome is unknown; check the "
                                      "session list." if unknown else "")
            if audit is not None:
                audit.complete("unknown" if unknown else "error", outcome="timeout" if unknown else "error",
                               error=str(exc), message=message)
            raise ValueError(message)
        if audit is not None:
            audit.complete("error", outcome=result["status"], error=str(exc), message=result["message"])
        return result
    result["status"] = "killed"
    result["sent"] = [statement]
    if _defer_after:
        # The batch owner completes the pending audit after its shared snapshot.
        result["message"] = _kill_message(mode, connection_id, raw_target, None)
        return result
    raw_after = None
    try:
        if settle_s:
            time.sleep(settle_s)
        try:
            after, _ = read_target(conn, engine, ps_on, connection_id)
            raw_after = _after_view(after, raw_target, redact=False)
            if after is None:
                _check_trx_survived(conn, raw_target, raw_after)
            result["after"] = _redact_after(raw_after)
        except (ConnectorError, ValueError):
            raw_after = None
            result["after"] = None
    except KeyboardInterrupt:
        # The KILL was sent and accepted; only the check afterwards was cut short.
        if audit is not None:
            audit.complete("ok", outcome="killed", message="Sent %s; interrupted before checking the session again."
                           % statement)
        raise
    result["message"] = _kill_message(mode, connection_id, raw_target, raw_after)
    if audit is not None:
        audit.complete("ok", outcome="killed", message=result["message"], after=result["after"])
    return result

