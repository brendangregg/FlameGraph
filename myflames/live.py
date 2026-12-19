"""Cancellable saved-query capture shared by the UI and capture CLI.

Each measured run uses one database session for EXPLAIN, status deltas,
Performance Schema and optional optimizer trace. Metadata is collected later.
"""
import datetime
import json
import math
import os
import re
import statistics
import subprocess
import threading
import time
import uuid

from . import secret_store
from .connector import MySQLConnection, ConnectorError, client_environment, MAX_STDOUT_BYTES, MAX_STDERR_BYTES, _client_text
from .connection_groups import ProfileReadError
from .collectors import (_SQLTokenScanner, collect_schema, collect_stats, collect_stats_freshness,
                         collect_session_variables, extract_table_names, extract_table_references)
from .perf_common import literal
from .parser import parse_explain
from .server_info import parse_version_tuple, unsupported_version_note, product_identity, duckdb_route

# Cleanup has its own small budgets, independent of a capture's SQL timeout.
# A broken client must not hold a pipe, a credential file or shutdown forever.
_TERM_GRACE_SECONDS = 0.25
_REAP_SECONDS = 1.0
_WORKER_JOIN_SECONDS = 1.0
_CANCEL_WAIT_SECONDS = 6.5
_CLOSE_SECONDS = 3.0


def _stop_client(proc):
    """Terminate and reap a client, escalating after a bounded grace period."""
    if proc is None:
        return True
    try:
        if proc.poll() is not None:
            return True
        proc.terminate()
        try:
            proc.wait(timeout=_TERM_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=_REAP_SECONDS)
        return True
    except (OSError, subprocess.TimeoutExpired):
        # An already exited process can race either signal. A process that
        # still cannot be reaped is kept on the job for a shutdown retry.
        return proc.poll() is not None


#: Comments and quoted strings as the server and the mysql client read them by
#: default: a backslash escapes the next character inside '...' and "...".
#: "-- " starts a comment only before the client's ASCII white space (space,
#: tab, newline, vertical tab, form feed, carriage return: my_isspace), never
#: Python's wider \s: the client would not see "--\x1c" or "--\xa0" as a
#: comment and would split at a later ';'. The server lexer also treats "--"
#: before another control character as a comment (sql_lex.cc), so such text
#: is refused as ambiguous (DASH_CONTROL).
TOKEN = _SQLTokenScanner(re.compile(r"/\*.*?\*/|--(?=[ \t\n\r\f\v]|$)[^\r\n]*|\#[^\r\n]*|'(?:''|\\.|[^'\\])*'|\"(?:\"\"|\\.|[^\"\\])*\"|`(?:``|[^`])*`", re.S))
#: The same under sql_mode NO_BACKSLASH_ESCAPES, where a backslash is an
#: ordinary character. "..." without backslash escapes is also how the server
#: reads an ANSI_QUOTES identifier.
TOKEN_NO_BACKSLASH = _SQLTokenScanner(re.compile(r"/\*.*?\*/|--(?=[ \t\n\r\f\v]|$)[^\r\n]*|\#[^\r\n]*|'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`", re.S))
#: "--" before a control character that is not white space: the client reads
#: code, the server a comment. Outside strings and comments it is refused.
DASH_CONTROL = re.compile(r"--[\x00-\x08\x0e-\x1f\x7f]")

# These calls can change server/session state or deliberately wait even inside
# a read-only transaction. Match calls, not columns with the same names.
UNSAFE_SELECT_FUNCTION = re.compile(
    r'(?<![\w$])(?:NEXTVAL|SETVAL|GET_LOCK|RELEASE_LOCK|RELEASE_ALL_LOCKS|SLEEP|BENCHMARK|'
    r'WAIT_FOR_EXECUTED_GTID_SET|WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS|MASTER_POS_WAIT|SOURCE_POS_WAIT|'
    r'(?:GROUP_REPLICATION_|ASYNCHRONOUS_CONNECTION_FAILOVER_|KEYRING_|AUDIT_LOG_|FIREWALL_|FLUSH_)[\w$]*)\s*\(', re.I)
QUALIFIED_SELECT_FUNCTION = re.compile(r'(?<![\w$])[\w$]+\s*\.\s*[\w$]+\s*\(')


def _function_token(match):
    """Mask literals/comments but retain identifiers for the function guard.

    Double quotes can name identifiers under ANSI_QUOTES. Normalize unusual
    quoted names to one identifier so qualified calls cannot hide in quotes;
    keep simple names so quoted SLEEP and other blocked calls are recognized.
    """
    token = match.group()
    if token[0] in ('`', '"'):
        name = token[1:-1]
        return name if re.fullmatch(r'[\w$]+', name) else '__quoted_identifier__'
    return ' '


def finite_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (ValueError, OverflowError):
        return False


def integer(value, label):
    if isinstance(value, bool) or isinstance(value, float) and not value.is_integer():
        raise ValueError(label + ' must be an integer.')
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(label + ' must be an integer.')


#: Characters a copy and paste brings along that are invisible on screen:
#: zero-width spaces and joiners, the word joiner and the byte order mark.
#: White space (str.isspace, so also the no-break space) is trimmed as well.
INVISIBLE = '​‌‍⁠﻿'


def _blank(c):
    return c.isspace() or c in INVISIBLE


def trim(text, start=True):
    """*text* without white space or invisible characters at its end (and at
    its start unless *start* is false)."""
    begin, end = 0, len(text)
    while start and begin < end and _blank(text[begin]):
        begin += 1
    while end > begin and _blank(text[end - 1]):
        end -= 1
    return text[begin:end]


def clean_host(text):
    """A host name or IP address as the client needs it: a pasted value often
    brings a space or an invisible character along, and the client then fails
    with "Unknown MySQL server host '10.0.0.5 '". No host name or address
    contains white space, so it is trimmed from both ends and refused inside."""
    host = trim(text)
    if any(_blank(c) for c in host):
        raise ValueError('The host %r has a space in it. Enter a host name or IP address without spaces.' % host)
    if '/' in host:
        raise ValueError('Enter only the host name or IP address in Host, not a URL or path: %r.' % host)
    # The client takes an IPv6 address without the brackets a URL puts around it.
    if re.match(r'^\[[0-9A-Fa-f:.]+(%[\w.-]+)?\]$', host):
        host = host[1:-1]
    elif re.match(r'^[^:\[\]]+:\d+$', host) or re.match(r'^\[[^\]]*\]:\d+$', host):
        raise ValueError('Enter the port in the Port field, not after the host: %r.' % host)
    return host


def connection_options(value):
    if not isinstance(value, dict):
        raise ValueError('Enter connection settings.')
    out = {}
    for name in ('host', 'user', 'database', 'ssl_mode', 'ssl_ca', 'password'):
        v = value.get(name)
        if v is None or v == '':
            continue
        if not isinstance(v, str) or len(v) > 4096 or (name != 'password' and any(c in v for c in '\n\r\x00')):
            raise ValueError('Invalid connection field: ' + name)
        # Pasted values bring spaces along. Host names and file paths never
        # end or start with them, and a database name cannot end with a space
        # (check_table_name in sql/table.cc of MySQL and MariaDB refuses it; a
        # leading one is legal, so it stays). User names and passwords are
        # sent exactly as typed.
        if name == 'host':
            v = clean_host(v)
        elif name == 'ssl_ca':
            v = trim(v)
        elif name == 'database':
            v = trim(v, start=False)
        if v == '':
            continue
        if name == 'ssl_ca':
            secret_store.check_public_path(os.path.realpath(os.path.expanduser(v)))
        out[name] = v
    out.setdefault('host', '127.0.0.1')
    if out.get('ssl_mode') not in (None, 'DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
        raise ValueError('Choose a supported TLS mode.')
    port = integer(value.get('port', 3306), 'Port')
    if not 1 <= port <= 65535:
        raise ValueError('Port must be between 1 and 65535.')
    out['port'] = port
    # Through SSH (ssh_tunnel.py): the SSH host, user and port, validated
    # strictly; every client then connects to the tunnel's local end.
    from .ssh_tunnel import check_connection, ssh_fields
    out.update(ssh_fields(value))
    check_connection(out)
    out['connect_timeout'] = 8
    out['query_timeout'] = 12
    return out


def bind_query(query, parameters=None, engine=None, server_version=None):
    """Fill ``:name`` placeholders with literals. A value may be a finite
    number, string, boolean or null; a JSON list of those expands to a
    comma-separated list for ``IN (:name)``."""
    if not isinstance(query, str) or not query.strip() or len(query) > 200000:
        raise ValueError('Enter a SELECT statement of at most 200,000 characters.')
    query = fill_parameters(query, parameters).strip().rstrip(';').strip()
    problem = _select_problem(query, engine=engine, server_version=server_version)
    if problem:
        raise ValueError(problem)
    return query


def fill_parameters(query, parameters=None):
    """Replace each ``:name`` outside strings, quoted identifiers and comments
    with the literal of its value (the rules of :func:`bind_query`), and
    leave everything else as it is. Strings become hex literals, so a value
    reads the same under every sql_mode and never ends a string early."""
    params = {} if parameters is None else parameters
    if not isinstance(params, dict):
        raise ValueError('Parameters must be a JSON object.')
    def scalar(key, value):
        if value is None: return 'NULL'
        if isinstance(value, bool): return '1' if value else '0'
        if finite_number(value): return str(value)
        if isinstance(value, str): return "CONVERT(X'%s' USING utf8mb4)" % value.encode('utf-8').hex()
        raise ValueError('Parameter %s must be a finite number, string, boolean or null.' % key)
    def literal(match):
        key = match.group(1)
        if key not in params:
            raise ValueError('Missing parameter: ' + key)
        value = params[key]
        if isinstance(value, list):
            if not value:
                raise ValueError('Parameter %s is an empty list; IN () matches nothing.' % key)
            if len(value) > 1000:
                raise ValueError('Parameter %s has more than 1000 values.' % key)
            return ', '.join(scalar(key, item) for item in value)
        return scalar(key, value)
    parts, at = [], 0
    for token in TOKEN.finditer(query):
        parts.extend([re.sub(r'(?<!:):([A-Za-z_][A-Za-z0-9_]*)', literal, query[at:token.start()]), token.group()])
        at = token.end()
    parts.append(re.sub(r'(?<!:):([A-Za-z_][A-Za-z0-9_]*)', literal, query[at:]))
    return ''.join(parts)


def _select_problem(query, engine=None, server_version=None):
    """Why capture refuses an already trimmed *query*, or None.

    The mysql client splits the capture script into statements itself, and it
    reads a backslash inside a string as an escape unless the session's
    sql_mode has NO_BACKSLASH_ESCAPES (client/mysql.cc add_line checks
    SERVER_STATUS_NO_BACKSLASH_ESCAPES). myflames cannot know that mode before
    the client runs, so the text must mean the same under both readings: its
    strings, identifiers and comments must start and end at the same places
    with and without backslash escapes. Otherwise ``SELECT '\\'; DROP ...``
    is one string to one reading and several statements to the other. When
    the boundaries agree, so does every mix (ANSI_QUOTES reads "..." without
    escapes and '...' with them), and the checks below see what the server
    sees. Backslash sequences that do not move a boundary ('a\\nb', 'C:\\\\x')
    are accepted; a quote escaped with a backslash ('it\\'s') is not, so
    double it instead ('it''s'). Connected callers pass *engine* and
    *server_version* so dbops can narrow the native read functions to the
    server; without them the intersection over all supported versions applies.
    """
    if [m.span() for m in TOKEN.finditer(query)] != [m.span() for m in TOKEN_NO_BACKSLASH.finditer(query)]:
        return ("A backslash before a quote is read differently when sql_mode has NO_BACKSLASH_ESCAPES. "
                "Write a quote inside a string by doubling it ('it''s'), not with a backslash.")
    masked = TOKEN.sub(' ', query)
    if DASH_CONTROL.search(masked):
        return ('Write "-- " comments with a space after the dashes; before a control character the client and '
                'the server read them differently.')
    if re.search(r"['\"`]|/\*", masked):
        # An unclosed string or comment would run on into the statements
        # myflames sends after the query.
        return 'Close every quoted string, quoted identifier and comment.'
    if not re.match(r'^\s*(SELECT|WITH)\b', masked, re.I) or ';' in masked:
        return 'Capture accepts one SELECT or WITH … SELECT statement.'
    if re.search(r'\b(INTO|OUTFILE|DUMPFILE|INSERT|UPDATE|DELETE|REPLACE|CALL|LOAD|LOCK|CREATE|DROP|ALTER|SET)\b', masked, re.I) or re.search(r'\bFOR\s+SHARE\b', masked, re.I) or '\x00' in query or re.search(r'(?im)^\s*(delimiter|source|system|connect|tee|pager)\b', masked) or ':=' in masked or '\\' in masked or re.search(r'/\*(?:!|M!)', query, re.I):
        return 'Use a read-only SELECT without assignments, file output or locking clauses.'
    # Import after the lexical definitions are loaded: dbops reuses this scanner.
    from .dbops import classify
    verdict = classify(query, engine=engine, server_version=server_version)
    if verdict['kind'] != 'read':
        return 'Capture requires a read-only SELECT. ' + ' '.join(verdict['reasons'])
    return None


def _version_at_least(version, minimum):
    """True when the leading major.minor of *version* is at least *minimum*,
    or when it cannot be read."""
    parsed = parse_version_tuple(version, leading=True, components=2, default=None)
    return parsed is None or parsed >= minimum


ANALYZE_JSON_NEEDS_84 = 'EXPLAIN ANALYZE FORMAT=JSON needs MySQL 8.4 or later'


def analyze_unsupported(version, maria=False):
    """Why Run analysis cannot run on this server, in one sentence, or None.

    Run analysis sends EXPLAIN ANALYZE FORMAT=JSON, which MySQL runs from
    8.3.0 (explain_json_format_version=2, mysql-8.3.0 sys_vars.cc and
    parse_tree_nodes.cc). Before that the server refuses after it is sent:
    MySQL 5.7 has no EXPLAIN ANALYZE (mysql-5.7.44 sql/sql_yacc.yy
    opt_extended_describe, 1064 seen live), 8.0.18 to 8.0.20 parse only a
    bare ANALYZE (1064), and 8.0.21 to 8.2 answer 1235 for the JSON format
    (opt_explain.cc). So the statement is never sent there. An unreadable
    version and MariaDB (ANALYZE FORMAT=JSON) return None.
    """
    if maria:
        return None
    parsed = parse_version_tuple(version, leading=True, default=None)
    if parsed is None or parsed >= (8, 3, 0):
        return None
    return ('Run analysis needs EXPLAIN ANALYZE FORMAT=JSON, which MySQL has from 8.3 (8.4 LTS and later), and this '
            'server is MySQL %s; nothing was sent, so use Explain for the estimated plan.'
            % (str(version).split('-')[0] or 'older'))


ALISQL_DUCKDB_PLAN_ERROR = ("AliSQL sends EXPLAIN of DuckDB tables to DuckDB, which accepts no FORMAT option. "
                          "Use Show DuckDB's plan to see what DuckDB ran.")


def client_error_text(text, mode='explain', version='', maria=False):
    """Make mysql client diagnostics readable for a capture.

    The client numbers lines of the script myflames wraps around the user's
    statement ("at line 8"), which means nothing to the user, so the
    position is dropped. Error 1235 (ER_NOT_SUPPORTED_YET) for EXPLAIN
    ANALYZE on MySQL before 8.4 becomes a plain version message. Source:
    MySQL sql/opt_explain.cc:2296-2302 raises ER_NOT_SUPPORTED_YET for an
    EXPLAIN ANALYZE format the server cannot run; the 8.0 server reported
    it for the JSON format (seen live on 8.0), and the hierarchical JSON
    format with ANALYZE is what 8.4 and later accept.
    """
    text = re.sub(r'(ERROR \d+ \([0-9A-Za-z]+\)) at line \d+:', r'\1:', text or '')
    if not maria and re.search(r'\bERROR 7501(?: \([0-9A-Za-z]+\))?(?: at line \d+)?:\s*\[DuckDB\] Parser Error', text):
        return ALISQL_DUCKDB_PLAN_ERROR
    if mode == 'analyze' and not maria and 'ERROR 1235' in text and not _version_at_least(version, (8, 4)):
        return (ANALYZE_JSON_NEEDS_84 + ' (this server is %s); '
                'capture with --mode explain instead.' % (str(version).split('-')[0] or 'older'))
    return text


def capture_problem(query, engine=None, server_version=None):
    """The reason capture would refuse *query*, or None when it is one
    read-only SELECT or WITH … SELECT. The same rule :func:`bind_query`
    enforces, without binding parameters, so ``?`` and ``:name``
    placeholders pass."""
    if not isinstance(query, str) or not query.strip():
        return 'No statement text was recorded.'
    if len(query) > 200000:
        return 'Enter a SELECT statement of at most 200,000 characters.'
    return _select_problem(query.strip().rstrip(';').strip(), engine=engine, server_version=server_version)


#: Performance Schema statement digests: MD5 (32 hex, MySQL 5.7 and MariaDB)
#: or SHA-256 (64 hex, MySQL 8.0+).
DIGEST_HEX = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{64})$')


def normalize_source(value):
    """Validate the optional capture ``source``: where the evidence came from.

    Either a short text label (``import-shell`` writes ``"mysqlsh-diagnostics"``)
    or ``{"kind": "digest", "digest": HEX, "schema": NAME or null}``, recorded
    when a capture starts from a Performance Schema statement digest.
    """
    if value is None:
        return None
    if isinstance(value, str):
        if not 0 < len(value) <= 100 or any(ord(c) < 32 for c in value):
            raise ValueError('Capture source labels are 1 to 100 printable characters.')
        return value
    if not isinstance(value, dict) or value.get('kind') != 'digest':
        raise ValueError('Capture source must be a text label or {"kind": "digest", "digest": ..., "schema": ...}.')
    digest = value.get('digest')
    if not isinstance(digest, str) or not DIGEST_HEX.match(digest):
        raise ValueError('Capture source digest must be a 32 or 64 character hexadecimal statement digest.')
    schema = value.get('schema')
    if schema is not None and (not isinstance(schema, str) or len(schema) > 64 or '\x00' in schema):
        raise ValueError('Capture source schema must be text of at most 64 characters, or null.')
    return {'kind': 'digest', 'digest': digest.lower(), 'schema': schema or None}


def _sections(text, marker):
    result, current = {}, None
    prefix = marker + ':'
    for line in text.splitlines():
        if line.startswith(prefix):
            current = line[len(prefix):]
            result[current] = []
        elif current:
            result[current].append(line)
    return {k: '\n'.join(v).strip() for k, v in result.items()}


def _status(text):
    values = {}
    for line in text.splitlines():
        parts = line.split('\t')
        if len(parts) == 2:
            try: values[parts[0]] = int(parts[1])
            except ValueError: pass
    return values


def measurement_summary(runs):
    values = [r['total_time_ms'] for r in runs if r.get('total_time_ms') is not None]
    return {'count': len(values), 'median_ms': statistics.median(values) if values else None,
            'min_ms': min(values) if values else None, 'max_ms': max(values) if values else None,
            'stdev_ms': statistics.stdev(values) if len(values) > 1 else 0 if values else None}


def normalize_capture(value):
    """Validate imported evidence and fill unavailable fields without inventing data."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError('Capture metadata must be an object.')
    mode = value.get('mode', 'explain')
    if mode not in ('explain', 'analyze'):
        raise ValueError('Unknown capture mode.')
    result = {'schema_version': 'capture-1.0', 'mode': mode}
    for field in ('raw', 'query', 'engine', 'server_version', 'captured_at', 'conditions'):
        content = value.get(field, '')
        if not isinstance(content, str):
            raise ValueError('Capture ' + field + ' must be text.')
        result[field] = content
    if result['raw']:
        from .plan_input import _plan
        _plan({'plan': result['raw']})
    for field in ('schema', 'table_stats', 'variables', 'stats_freshness'):
        content = value.get(field, {})
        if not isinstance(content, dict):
            raise ValueError('Capture ' + field + ' must be an object.')
        result[field] = content
    for entry in result['stats_freshness'].values():
        if (not isinstance(entry, dict)
                or not isinstance(entry.get('last_update'), (str, type(None)))
                or not (entry.get('n_rows') is None or (isinstance(entry.get('n_rows'), int)
                                                       and not isinstance(entry.get('n_rows'), bool)))
                or not isinstance(entry.get('histograms', []), list)
                or any(not isinstance(c, str) for c in entry.get('histograms', []))):
            raise ValueError('Statistics freshness entries need last_update text, an integer n_rows, and a list of histogram column names.')
    warnings = value.get('warnings', [])
    if not isinstance(warnings, list) or any(not isinstance(w, str) for w in warnings):
        raise ValueError('Capture warnings must be a list of text notices.')
    result['warnings'] = warnings
    runs = value.get('runs', [])
    if not isinstance(runs, list) or len(runs) > 10:
        raise ValueError('Capture runs must be a list with at most ten entries.')
    result['runs'] = []
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError('Every captured run must be an object.')
        total = run.get('total_time_ms')
        if total is not None and (not finite_number(total) or total < 0):
            raise ValueError('Measured time must be a finite nonnegative number or null.')
        stats, delta = run.get('statistics'), run.get('session_status_delta', {})
        if stats is not None and not isinstance(stats, dict) or not isinstance(delta, dict):
            raise ValueError('Run counters must be objects.')
        for counters in (stats or {}, delta):
            if any(not finite_number(v) for v in counters.values()):
                raise ValueError('Run counters must contain finite numbers.')
        raw = run.get('plan', '')
        if not isinstance(raw, str):
            raise ValueError('Run plans must be JSON text.')
        if raw:
            from .plan_input import _plan
            _plan({'plan': raw})
        result['runs'].append({'total_time_ms': total if mode == 'analyze' else None,
                              'statistics': stats, 'session_status_delta': delta, 'plan': raw})
    result['measurements'] = measurement_summary(result['runs'])
    trace = value.get('trace')
    if trace is not None:
        if not isinstance(trace, dict) or 'data' not in trace:
            raise ValueError('Optimizer trace must contain its data object.')
        trace = {'data': trace['data'],
                 'missing_bytes': integer(trace.get('missing_bytes', 0), 'Missing trace bytes'),
                 'insufficient_privileges': integer(trace.get('insufficient_privileges', 0), 'Trace privileges')}
        if trace['missing_bytes'] < 0 or trace['insufficient_privileges'] not in (0, 1):
            raise ValueError('Invalid optimizer trace availability metadata.')
    result['trace'] = trace
    source = normalize_source(value.get('source'))
    if source:
        result['source'] = source
    if 'duckdb' in value:
        facet = value['duckdb']
        if (not isinstance(facet, dict) or facet.get('route') not in ('mariadb-plugin', 'alisql')
                or any(not isinstance(facet.get(key), list) or len(facet[key]) > 128
                       or any(not isinstance(name, str) or not name or len(name) > 129 for name in facet[key])
                       for key in ('tables', 'other_tables'))):
            raise ValueError('Capture DuckDB metadata needs a supported route and bounded table-name lists.')
        result['duckdb'] = {key: facet[key] if key == 'route' else list(facet[key])
                           for key in ('route', 'tables', 'other_tables')}
    json.dumps(result, allow_nan=False)
    return result


def _capture_duckdb(conn, query, schema, version, maria):
    """Best-effort engine evidence on the capture's already open adapter.

    Never invokes a DuckDB SQL runner. Ordinary MySQL products make no new
    reads. Missing/ambiguous metadata is not evidence of a non-DuckDB table.
    """
    try:
        comment = getattr(conn, '_version_comment_cache', '')
        route = 'mariadb-plugin' if maria else duckdb_route(product_identity(
            version, comment if isinstance(comment, str) else ''))
        if route is None:
            return None
        facet = conn.duckdb_facet()
        if not facet or facet.get('enabled') is not True:
            return None
        refs, notes = extract_table_references(query, schema)
        if (any('nesting beyond' in note.lower() or 'limited to' in note.lower()
                or 'unfinished' in note.lower() for note in notes)
                or len(refs) > 128 or any(not isinstance(part, str) or not part or len(part) > 64 for pair in refs for part in pair)):
            return None
        refs = set(refs)
        engines = {}
        if refs:
            where = ' OR '.join('(TABLE_SCHEMA=%s AND TABLE_NAME=%s)' % (literal(db), literal(table))
                                for db, table in sorted(refs))
            rows = conn.query_rows('SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE ' +
                                   where + ' LIMIT 129')
            if len(rows) > 128:
                return None
            for ref in refs:
                exact = [row for row in rows if len(row) >= 3 and tuple(row[:2]) == ref]
                matches = exact or [row for row in rows if len(row) >= 3 and
                                    all(isinstance(part, str) for part in row[:2]) and
                                    tuple(part.casefold() for part in row[:2]) ==
                                    tuple(part.casefold() for part in ref)]
                if len(matches) != 1 or not matches[0][2]:
                    return None
                engines[ref] = str(matches[0][2]).upper()
        return {'route': route,
                'tables': [db + '.' + table for db, table in sorted(refs) if engines[(db, table)] == 'DUCKDB'],
                'other_tables': [db + '.' + table for db, table in sorted(refs) if engines[(db, table)] != 'DUCKDB']}
    except Exception:
        # Optional evidence must never turn a successful capture into a failure.
        return None


class LiveJob:
    def __init__(self, payload, login_guard=None):
        from . import dbops
        self.options = connection_options(payload.get('connection'))
        # Installed only by the workspace, never read from request JSON.
        self._login_guard = login_guard
        # Keep the non-secret owner independently of the mutable client options.
        self.identity = dbops.identity_endpoint(dbops.connection_identity(payload.get('connection')))
        self.query = bind_query(payload.get('query'), payload.get('parameters'))
        self.mode = payload.get('mode', 'explain')
        if self.mode not in ('explain', 'analyze'):
            raise ValueError('Mode must be explain or analyze.')
        self.repeat = integer(payload.get('repeat', 1), 'Run count')
        self.timeout = integer(payload.get('timeout', 30), 'Time limit')
        if not 1 <= self.repeat <= 10 or not 1 <= self.timeout <= 300:
            raise ValueError('Choose 1–10 runs and a timeout of 1–300 seconds per run.')
        if self.mode == 'explain': self.repeat = 1
        self.trace = bool(payload.get('trace', False))
        self.conditions = str(payload.get('conditions') or '')[:2000]
        self.source = normalize_source(payload.get('source'))
        self.id = uuid.uuid4().hex
        self.state = 'queued'
        self.error = ''
        self.result = None
        self.progress = 0
        self.cancelled = threading.Event()
        self.process = None
        self.connection_id = None
        self._cancel_lock = threading.Lock()
        self._cancel_thread = None
        self.created = time.monotonic()
        # Processlist, Watch and Kill recognize the capture's session by the
        # CONNECTION_ID() its script reads first (own_sessions), never by its tag.
        from . import own_sessions
        self._own_endpoint = own_sessions.endpoint(self.options)
        own_sessions.track(self)

    def own_connection(self):
        """``(endpoint key, connection id)`` while the capture's client runs, else None."""
        cid = self.connection_id
        return (self._own_endpoint, cid) if cid else None

    def snapshot(self):
        result = {'id': self.id, 'state': self.state, 'error': self.error,
                  'progress': self.progress, 'repeat': self.repeat, 'result': self.result}
        if getattr(self, 'error_details', None):
            result['details'] = self.error_details
        if self.error == ALISQL_DUCKDB_PLAN_ERROR:
            # Recovery must profile the bound statement, not :parameters or
            # SQL the user has edited since starting this capture.
            result['query'] = self.query
        return result

    def _open_connection(self, options=None):
        conn = MySQLConnection(**(self.options if options is None else options))
        if self._login_guard is not None:
            conn._login_guard = self._login_guard
            conn._group_login_started = False
        return conn

    def cancel(self):
        worker = self._request_cancel()
        if worker is not None:
            worker.join(timeout=_CANCEL_WAIT_SECONDS)

    def _request_cancel(self):
        """Request server cancellation without blocking the process deadline."""
        with self._cancel_lock:
            if self._cancel_thread is None and (self.process is not None or self.connection_id):
                # Snapshot ownership and credentials before the capture worker
                # clears them. Shutdown and the timer share one KILL attempt.
                self._cancel_thread = threading.Thread(
                    target=self._cancel_target,
                    args=(self.process, self.connection_id, dict(self.options)), daemon=True)
                self._cancel_thread.start()
            self.cancelled.set()
            return self._cancel_thread

    def _cancel_target(self, proc, connection_id, options):
        # Kill only the connection owned by this job, never another user's query.
        try:
            if connection_id:
                try:
                    with self._open_connection(options) as control:
                        control.run('KILL QUERY %d' % connection_id, timeout=5)
                except (ConnectorError, ProfileReadError):
                    pass
        finally:
            options.pop('password', None)
            _stop_client(proc)

    def _run_script(self, conn, sql, marker):
        with conn._invocation_defaults() as defaults_path, client_environment() as env:
            return self._run_script_isolated(conn, sql, marker, env, defaults_path)

    def _run_script_isolated(self, conn, sql, marker, env, defaults_path):
        # No --force: the client stops at the first failing statement, so a
        # failed SET SESSION TRANSACTION READ ONLY or START TRANSACTION READ
        # ONLY never lets the query run outside the read-only transaction.
        # Statements after the query (trace, statistics) may fail; the session
        # ends with the client and its transaction rolls back.
        argv = conn._build_argv('', ['--raw', '--unbuffered', '--binary-mode', '--comments'],
                                defaults_path=defaults_path)[:-2]
        # Feed SQL on stdin; credentials and query literals stay out of argv.
        if self._login_guard is not None:
            self._login_guard()
        deadline = time.monotonic() + self.timeout
        # Tunnel setup and client discovery can outlive a cancellation.
        # Recheck after all setup, before a client can receive any SQL.
        if self.cancelled.is_set():
            raise ConnectorError('Capture cancelled or its time limit was reached.')
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, bufsize=0)
        self.process = proc
        out, err, failed = bytearray(), bytearray(), []
        changed = threading.Event()
        def drain(pipe, buffer, limit, label, watch):
            # Bounded chunks with a cumulative limit, like the connector's own
            # reader: a huge plan or trace must not exhaust memory.
            tail, section = b'', ''
            try:
                while True:
                    chunk = pipe.read(min(65536, limit - len(buffer) + 1))
                    if not chunk: break
                    if len(buffer) + len(chunk) > limit:
                        failed.append(ConnectorError(
                            'Lost connection to the MySQL client: %s response exceeds the %d-byte limit; '
                            'the client was stopped and the outcome is unknown.' % (label, limit)))
                        break
                    buffer.extend(chunk)
                    if not watch: continue
                    # Only the short marker lines matter; never keep a long partial line.
                    pieces = (tail + chunk).split(b'\n')
                    tail = pieces.pop()[-512:]
                    for piece in pieces:
                        text = piece.decode('utf-8', errors='replace').strip()
                        if text == marker + ':connection': section = 'connection'
                        elif section == 'connection':
                            if text.isdigit(): self.connection_id = int(text)
                            section = ''
            except (OSError, ValueError):
                if not failed:
                    failed.append(ConnectorError('Lost connection to the MySQL client while reading; '
                                                 'the outcome is unknown.'))
            finally:
                pipe.close()
                changed.set()

        def send():
            try:
                # FileIO.write may be short. Only this worker owns stdin, so
                # a client that never reads cannot block the deadline loop.
                data = memoryview(sql.encode('utf-8'))
                while data:
                    written = proc.stdin.write(data[:65536])
                    if not written:
                        raise BrokenPipeError()
                    data = data[written:]
            except BrokenPipeError:
                pass  # The client's return code and stderr explain an early exit.
            except (OSError, ValueError):
                failed.append(ConnectorError('Lost connection to the MySQL client while sending SQL; '
                                             'the outcome is unknown.'))
            finally:
                proc.stdin.close()
                changed.set()

        readers = [threading.Thread(target=drain, args=(proc.stdout, out, MAX_STDOUT_BYTES, 'stdout', True),
                                    daemon=True),
                   threading.Thread(target=drain, args=(proc.stderr, err, MAX_STDERR_BYTES, 'stderr', False),
                                    daemon=True)]
        writer = threading.Thread(target=send, daemon=True)
        pipe_workers = {proc.stdout: readers[0], proc.stderr: readers[1], proc.stdin: writer}
        workers = []
        timer = threading.Timer(self.timeout, self.cancel)
        timer.daemon = True
        timer.start()
        try:
            for worker in readers + [writer]:
                worker.start()
                workers.append(worker)
            while True:
                changed.clear()
                if failed:
                    raise failed[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._request_cancel()
                if self.cancelled.is_set():
                    raise ConnectorError('Capture cancelled or its time limit was reached.')
                if not any(worker.is_alive() for worker in workers):
                    try:
                        proc.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:
                        self._request_cancel()
                        raise ConnectorError('Capture cancelled or its time limit was reached.')
                    break
                changed.wait(min(remaining, 0.05))
            stderr = err.decode('utf-8', errors='replace')
            output = _client_text(out)
            if self.cancelled.is_set():
                raise ConnectorError('Capture cancelled or its time limit was reached.')
            if proc.returncode != 0 and not output:
                cleaned = client_error_text(stderr, self.mode, getattr(self, '_capture_version', ''),
                                            getattr(self, '_capture_maria', False))
                error = ConnectorError(cleaned if cleaned == ALISQL_DUCKDB_PLAN_ERROR else
                                       'MySQL client failed: ' + cleaned[:1500])
                if cleaned == ALISQL_DUCKDB_PLAN_ERROR:
                    from . import dbops
                    error.details = dbops.redact(stderr, self.options.get('password'))[:1500]
                raise error
            return output, stderr
        except KeyboardInterrupt:
            # Ctrl+C: stop the statement on the server while the connection ID
            # and the password are still known. Ending only the local client
            # (the finally below) would leave the query running there.
            self.cancel()
            raise
        finally:
            timer.cancel()
            stopped = _stop_client(proc)
            # Share one join budget across pipe and cancellation workers.
            join_deadline = time.monotonic() + _WORKER_JOIN_SECONDS
            for worker in workers + [timer, self._cancel_thread]:
                if worker is not None:
                    worker.join(timeout=max(0, join_deadline - time.monotonic()))
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                # A surviving worker owns its pipe until its finally block.
                # Closing it here can race its pending read/write or block on
                # a stream lock beyond the shared cleanup deadline.
                if not pipe_workers[pipe].is_alive():
                    pipe.close()
            if stopped:
                self.process = None
            self.connection_id = None
            if not stopped:
                raise ConnectorError('The MySQL client could not be stopped within its cleanup deadline; '
                                     'the outcome is unknown.')

    def run(self):
        self.state = 'running'
        try:
            if self.cancelled.is_set():
                raise ConnectorError('Capture cancelled.')
            with self._open_connection() as conn:
                version = conn.server_version()
                maria = conn.is_mariadb()
                self._capture_version, self._capture_maria = version, maria
                runs, warnings, raw, trace_data = [], [], '', None
                # is_mariadb() cached the comment, which names Percona Server.
                note = unsupported_version_note(
                    version, 'mariadb' if maria else (getattr(conn, '_version_comment_cache', None) or ''))
                if note: warnings.append(note)
                # Refuse before sending anything the server cannot parse.
                refused = analyze_unsupported(version, maria) if self.mode == 'analyze' else None
                if refused:
                    raise ConnectorError(refused)
                for index in range(self.repeat):
                    if self.cancelled.is_set(): raise ConnectorError('Capture cancelled.')
                    marker = '__myflames_' + uuid.uuid4().hex
                    tag = 'myflames:' + uuid.uuid4().hex
                    # Every helper statement carries the capture tag so a reader of the
                    # server's lists can tell them apart. Top statements leaves them out by
                    # digest shape (discover._excluded), never by this comment.
                    own = '/*myflames:capture*/ '
                    section = lambda key: "%sSELECT '%s:%s';\n" % (own, marker, key)
                    stmt = ('ANALYZE FORMAT=JSON ' if maria else 'EXPLAIN ANALYZE FORMAT=JSON ') if self.mode == 'analyze' else 'EXPLAIN FORMAT=JSON '
                    script = section('connection') + own + 'SELECT CONNECTION_ID();\n'
                    # explain_json_format_version exists from MySQL 8.3.0; an
                    # older server would stop the script here.
                    if not maria and _version_at_least(version, (8, 3)):
                        script += own + 'SET SESSION explain_json_format_version=2;\n'
                    script += own + 'SET SESSION TRANSACTION READ ONLY;\n' + own + 'START TRANSACTION READ ONLY;\n'
                    if self.trace: script += own + "SET SESSION optimizer_trace='enabled=on';\n"
                    script += section('before') + own + "SHOW SESSION STATUS WHERE Variable_name LIKE 'Handler_%' OR Variable_name IN ('Created_tmp_tables','Created_tmp_disk_tables','Sort_merge_passes','Sort_rows','Select_scan','Innodb_buffer_pool_reads','Innodb_buffer_pool_read_requests','Innodb_buffer_pool_read_ahead');\n"
                    plan_sql = '/*' + tag + '*/ ' + stmt + self.query
                    charset_guarded = not self.query.isascii()
                    if charset_guarded:
                        from . import dbops
                        guard = own + dbops.charset_session_guard()[0]
                        guard_ack = own + "SELECT '%s:guard_ok';" % marker
                        delimiter = dbops.choose_packet_delimiter((guard, guard_ack, plan_sql))
                        script += (section('plan') + 'DELIMITER ' + delimiter + '\n' +
                                   guard + ' ' + guard_ack + ' ' + plan_sql + '\n' + delimiter + '\nDELIMITER ;\n')
                    else:
                        script += section('plan') + plan_sql + '\n;\n'
                    if self.trace: script += own + "SET SESSION optimizer_trace='enabled=off';\n"
                    script += section('after') + own + "SHOW SESSION STATUS WHERE Variable_name LIKE 'Handler_%' OR Variable_name IN ('Created_tmp_tables','Created_tmp_disk_tables','Sort_merge_passes','Sort_rows','Select_scan','Innodb_buffer_pool_reads','Innodb_buffer_pool_read_requests','Innodb_buffer_pool_read_ahead');\n"
                    if self.trace:
                        script += section('trace') + own + 'SELECT TRACE, MISSING_BYTES_BEYOND_MAX_MEM_SIZE, INSUFFICIENT_PRIVILEGES FROM information_schema.OPTIMIZER_TRACE;\n'
                    script += section('statistics') + own + "SELECT JSON_OBJECT('timer_wait_ps', TIMER_WAIT, 'rows_examined', ROWS_EXAMINED, 'rows_sent', ROWS_SENT, 'tmp_tables', CREATED_TMP_TABLES, 'tmp_disk_tables', CREATED_TMP_DISK_TABLES, 'sort_rows', SORT_ROWS, 'sort_merge_passes', SORT_MERGE_PASSES, 'no_index_used', NO_INDEX_USED) FROM performance_schema.events_statements_history WHERE THREAD_ID=(SELECT THREAD_ID FROM performance_schema.threads WHERE PROCESSLIST_ID=CONNECTION_ID()) AND SQL_TEXT LIKE '/*" + tag + "*/%' ORDER BY EVENT_ID DESC LIMIT 1;\n"
                    script += section('done') + own + 'ROLLBACK;\n'
                    output, diagnostics = self._run_script(conn, script, marker)
                    sections = _sections(output, marker)
                    if charset_guarded:
                        guard_passed = 'guard_ok' in sections
                        raw = sections.get('guard_ok', '') if guard_passed else sections.get('plan', '')
                        if not guard_passed and 'ERROR 1242' in (diagnostics or ''):
                            from . import dbops
                            raise ConnectorError(dbops.CHARSET_GUARD_REFUSAL)
                    else:
                        raw = sections.get('plan', '')
                    try:
                        from .plan_input import _plan
                        _, root, _, _ = _plan({'plan': raw})
                    except (ValueError, TypeError, KeyError) as exc:
                        cleaned = client_error_text(diagnostics, self.mode, version, maria)[:1500]
                        error = ConnectorError(cleaned if cleaned.startswith(ANALYZE_JSON_NEEDS_84) or
                                               cleaned == ALISQL_DUCKDB_PLAN_ERROR else
                                               'The server did not return a supported JSON plan. ' + cleaned)
                        if cleaned == ALISQL_DUCKDB_PLAN_ERROR:
                            from . import dbops
                            error.details = dbops.redact(diagnostics, self.options.get('password'))[:1500]
                        raise error from exc
                    total = root['total_time'] if self.mode == 'analyze' and (root.get('details') or {}).get('actual_last_row_ms') is not None else None
                    before, after = _status(sections.get('before', '')), _status(sections.get('after', ''))
                    stats = None
                    try: stats = json.loads(sections.get('statistics', ''))
                    except ValueError: warnings.append('Statement statistics unavailable: check Performance Schema instruments, history consumer, and privileges.')
                    if self.trace:
                        trace_text = sections.get('trace', '')
                        try:
                            body, missing, denied = trace_text.rsplit('\t', 2)
                            trace_data = {'data': json.loads(body), 'missing_bytes': int(missing), 'insufficient_privileges': int(denied)}
                        except (ValueError, TypeError): warnings.append('Optimizer trace was not available for this capture.')
                    if diagnostics:
                        diagnostics = client_error_text(diagnostics, self.mode, version, maria)
                        if self.options.get('password'): diagnostics = diagnostics.replace(self.options['password'], '[redacted]')
                        warnings.append(diagnostics.strip()[:2000])
                    runs.append({'total_time_ms': total, 'statistics': stats,
                                 'session_status_delta': {k: v - before[k] for k, v in after.items() if k in before},
                                 'plan': raw})
                    self.progress = index + 1
                metadata = {}
                for key, collect in (('schema', lambda: collect_schema(conn, extract_table_names(self.query, self.options.get('database')))),
                                     ('table_stats', lambda: collect_stats(conn, extract_table_names(self.query, self.options.get('database')))),
                                     ('stats_freshness', lambda: collect_stats_freshness(conn, extract_table_names(self.query, self.options.get('database')), mariadb=maria)),
                                     ('variables', lambda: collect_session_variables(conn))):
                    if self.cancelled.is_set(): raise ConnectorError('Capture cancelled.')
                    try: metadata[key] = collect()
                    except ConnectorError: warnings.append(key.replace('_', ' ') + ' could not be collected with this connection.')
                self.result = dict(schema_version='capture-1.0', raw=raw, query=self.query, mode=self.mode, engine='mariadb' if maria else 'mysql',
                    server_version=version, captured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    runs=runs, measurements=measurement_summary(runs), trace=trace_data, conditions=self.conditions,
                    warnings=list(dict.fromkeys(warnings)), **metadata)
                if self.source:
                    self.result['source'] = dict(self.source) if isinstance(self.source, dict) else self.source
                duckdb = _capture_duckdb(conn, self.query, self.options.get('database'), version, maria)
                if duckdb is not None:
                    self.result['duckdb'] = duckdb
                self.state = 'complete'
        except KeyboardInterrupt:
            self.cancelled.set()
            self.state, self.error = 'cancelled', 'Capture cancelled.'
            raise
        except Exception as exc:
            from . import dbops
            if getattr(exc, 'details', None):
                self.error_details = dbops.redact(exc.details, self.options.get('password'))[:1500]
            self.error = str(exc)
            if self.options.get('password'): self.error = self.error.replace(self.options['password'], '[redacted]')
            self.error = self.error[:2500]
            self.state = 'cancelled' if self.cancelled.is_set() else 'failed'
        finally:
            self.options.pop('password', None)


class LiveJobs:
    def __init__(self):
        self.jobs = {}
        self.threads = {}
        self.lock = threading.Lock()
        self.closed = False

    def start(self, payload, login_guard=None):
        job = LiveJob(payload, login_guard=login_guard)
        with self.lock:
            if self.closed:
                raise ValueError('Capture manager is closed.')
            active = [j for j in self.jobs.values() if j.state in ('queued', 'running')]
            if len(active) >= 2: raise ValueError('Two captures are running. Wait or cancel one first.')
            self.jobs = {k: j for k, j in self.jobs.items() if j in active or time.monotonic() - j.created < 3600}
            if len(self.jobs) >= 50:
                oldest = next(k for k, j in self.jobs.items() if j not in active)
                del self.jobs[oldest]
            self.jobs[job.id] = job
            self.threads = {key: worker for key, worker in self.threads.items() if worker.is_alive()}
            worker = threading.Thread(target=job.run, daemon=True)
            self.threads[job.id] = worker
            # Publish and start atomically with close(), so shutdown never
            # joins an unstarted worker or misses a just-created capture.
            worker.start()
        return {'id': job.id, 'state': 'queued'}

    def get(self, key, identity=None):
        """Look up a capture only for the endpoint that started it."""
        with self.lock:
            job = self.jobs.get(key) if isinstance(key, str) else None
        if job is None or identity is None or job.identity != identity:
            raise ValueError('Capture not found. It may have expired.')
        return job

    def close(self):
        deadline = time.monotonic() + _CLOSE_SECONDS
        with self.lock:
            self.closed = True
            jobs = list(self.jobs.values())
            workers = list(self.threads.values())
        for job in jobs:
            if job.state in ('queued', 'running'):
                cancellation = job._request_cancel()
                if cancellation is not None:
                    workers.append(cancellation)
        for worker in workers:
            worker.join(timeout=max(0, deadline - time.monotonic()))
