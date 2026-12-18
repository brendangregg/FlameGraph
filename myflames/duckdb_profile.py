"""Read-only preparation of DuckDB profiles for the editor's reviewed run.

No function in this module executes the generated profiling statement. The
SUPER-only entry points are arbitrary SQL runners, even for a SELECT input.
"""
import re
import unicodedata

from . import dbops, parser, plan_duckdb, privileges
from .collectors import extract_table_references
from .connector import ConnectorError
from .perf_common import literal, named_rows
from .server_info import duckdb_route, product_identity

MAX_QUERY_BYTES = 64 * 1024
MAX_NOTE_BYTES = 1024 * 1024
MAX_TABLES = 128
ERROR_BOUND = 300
SCHEMA_REASON = "Schema names with other characters are not supported here; use 1–64 letters, digits, _, or $."
_ROUTES = ("mariadb-plugin", "alisql")
_QUERY_WORD = re.compile(r'[\w$]+')


def _query_tokens(text, rewritten=False, backslash_escapes=False):
    """Scan the restricted query, keeping quoted text out of CTE grammar.

    User queries have already refused comments, backslashes and delimiters.
    Rewritten server queries can contain comments and escaped string values.
    Parenthesis pairs let the CTE walk skip bodies without interpreting SQL.
    """
    tokens, ends, stack = [], {}, []
    pos = 0
    while pos < len(text):
        char = text[pos]
        if char.isspace():
            pos += 1
            continue
        if rewritten:
            if text.startswith('/*', pos):
                end = text.find('*/', pos + 2)
                if end < 0 or text.startswith(('/*!', '/*M!'), pos):
                    raise ValueError("Unrecognized comment in rewritten query.")
                pos = end + 2
                continue
            if char == '#' or (text.startswith('--', pos) and
                               (pos + 2 == len(text) or text[pos + 2].isspace())):
                end = text.find('\n', pos)
                pos = len(text) if end < 0 else end + 1
                continue
            if char in ';\\':
                raise ValueError("Unexpected delimiter in rewritten query.")
        start = pos
        if char in "'\"`":
            pos += 1
            while pos < len(text):
                if rewritten and backslash_escapes and char != '`' and text[pos] == '\\':
                    pos += 2
                    continue
                if text[pos] == char:
                    pos += 1
                    if pos < len(text) and text[pos] == char:
                        pos += 1
                        continue
                    break
                pos += 1
            else:
                raise ValueError("Query contains an unfinished quoted value or identifier.")
            tokens.append(('string' if char == "'" else 'identifier', text[start:pos]))
            continue
        if char in '{}':
            raise ValueError("ODBC escape braces are not supported for DuckDB profiling.")
        word = _QUERY_WORD.match(text, pos)
        if word:
            pos += len(word.group())
            tokens.append(('word', word.group()))
            continue
        if char == '(':
            stack.append(len(tokens))
        elif char == ')':
            if not stack:
                raise ValueError("Query contains unbalanced parentheses.")
            ends[stack.pop()] = len(tokens)
        tokens.append(('symbol', char))
        pos += 1
    if stack:
        raise ValueError("Query contains unbalanced parentheses.")
    return tokens, ends


def _resolved_table_pairs(rows):
    """Read MariaDB's Note 1003, retaining only complete two-part names.

    The server quotes schema/table pairs with backticks or double quotes,
    depending on sql_mode. Base-table columns have three parts instead.
    Derived/CTE columns can have two parts too;
    the catalog read distinguishes those from real tables. Keep every valid
    string-escape reading so unknown sql_mode cannot hide a table reference.
    """
    notes = [row[2] for row in rows if len(row) == 3 and
             str(row[0]).lower() == 'note' and str(row[1]) == '1003']
    if len(notes) != 1:
        raise ValueError("MariaDB did not return exactly one rewritten query (Note 1003).")
    note = notes[0]
    reason = "Cannot verify MariaDB's rewritten query (malformed Note 1003)."
    if not isinstance(note, str):
        raise ValueError(reason)
    # Bound both tokenizer passes before allocating their token lists. Check
    # characters first so encoding an oversized note cannot multiply its size.
    try:
        oversized = len(note) > MAX_NOTE_BYTES or len(note.encode('utf-8')) > MAX_NOTE_BYTES
    except UnicodeEncodeError:
        raise ValueError(reason) from None
    if oversized:
        raise ValueError("Cannot verify MariaDB's rewritten query; Note 1003 exceeds 1 MiB.")
    if not note.strip():
        raise ValueError(reason)
    pairs, valid = set(), False
    for escaped in (False, True):
        try:
            tokens, ends = _query_tokens(note, rewritten=True, backslash_escapes=escaped)
            if (not _select_after_ctes(tokens, ends) or len(tokens) < 2 or
                    (tokens[-1][0] == 'word' and tokens[-1][1].upper() in
                     ('SELECT', 'FROM', 'JOIN', 'WHERE', 'ON', 'HAVING', 'BY', 'UNION'))):
                raise ValueError(reason)
            reading = set()
            for pos, token in enumerate(tokens):
                if token[0] != 'identifier' or token[1][0] not in '`"':
                    continue
                quote = token[1][0]
                # A partial dotted name cannot establish a table's identity.
                if pos + 1 < len(tokens) and tokens[pos + 1] == ('symbol', '.'):
                    if pos + 2 == len(tokens) or tokens[pos + 2][0] not in ('identifier', 'word'):
                        raise ValueError(reason)
                if (pos + 2 >= len(tokens) or tokens[pos + 1] != ('symbol', '.') or
                        tokens[pos + 2][0] != 'identifier' or not tokens[pos + 2][1].startswith(quote)):
                    continue
                if ((pos and tokens[pos - 1] == ('symbol', '.')) or
                        (pos + 3 < len(tokens) and tokens[pos + 3] == ('symbol', '.'))):
                    continue
                pair = tuple(tokens[index][1][1:-1].replace(quote * 2, quote) for index in (pos, pos + 2))
                if any(not part or len(part) > 64 for part in pair):
                    raise ValueError(reason)
                reading.add(pair)
                if len(pairs | reading) > MAX_TABLES:
                    # Leave the scan immediately; raise outside the handler
                    # below so another escape reading cannot waive the cap.
                    break
        except ValueError:
            continue
        valid = True
        pairs.update(reading)
        if len(pairs) > MAX_TABLES:
            raise ValueError("Cannot verify MariaDB's rewritten query; use at most 128 qualified names.")
    if not valid:
        raise ValueError(reason)
    return pairs


def _select_after_ctes(tokens, ends):
    """Require SELECT after WITH [RECURSIVE] name [(columns)] AS (...) lists."""
    def keyword(pos, word):
        return (pos < len(tokens) and tokens[pos][0] == 'word' and
                re.fullmatch(word, tokens[pos][1], re.IGNORECASE | re.ASCII) is not None)

    pos = 0
    if keyword(pos, 'WITH'):
        pos += 1
        if keyword(pos, 'RECURSIVE'):
            pos += 1
        while pos < len(tokens):
            if tokens[pos][0] not in ('word', 'identifier'):
                break
            pos += 1
            if pos in ends:  # Optional column list.
                pos = ends[pos] + 1
            if not keyword(pos, 'AS'):
                break
            pos += 1
            if keyword(pos, 'NOT'):
                pos += 1
                if not keyword(pos, 'MATERIALIZED'):
                    break
                pos += 1
            elif keyword(pos, 'MATERIALIZED'):
                pos += 1
            if pos not in ends:
                break
            pos = ends[pos] + 1
            if pos < len(tokens) and tokens[pos] == ('symbol', ','):
                pos += 1
                continue
            return keyword(pos, 'SELECT')
        return False
    return keyword(pos, 'SELECT')


def check_query(text):
    """Accept a small, delimiter-free subset; never repair or rewrite SQL."""
    if not isinstance(text, str):
        raise ValueError("Query must be text.")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("Query contains an invalid Unicode character.") from None
    if size > MAX_QUERY_BYTES:
        raise ValueError("Query exceeds 64 KiB.")
    # Check before stripping: a control character at either end is still
    # untrusted input, not harmless whitespace in both SQL dialects.
    for char in text:
        if unicodedata.category(char) == "Cc" and char not in "\t\r\n":
            label = "NUL" if char == "\0" else "U+%04X" % ord(char)
            raise ValueError("Query contains %s." % label)
    text = text.strip(" \t\r\n")
    if text.endswith(";"):
        text = text[:-1].rstrip(" \t\r\n")
    for forbidden in (";", "\\", "#", "--", "/*"):
        if forbidden in text:
            raise ValueError("Query contains '%s'." % forbidden)
    if not re.match(r"^(?ai:SELECT|WITH)(?![\w$])", text):
        raise ValueError("Query must start with SELECT or WITH.")
    tokens, ends = _query_tokens(text)
    if not _select_after_ctes(tokens, ends):
        raise ValueError("Query must have a SELECT main statement after any WITH definitions.")
    return text


def schema_name_ok(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_$]{1,64}", name) is not None


def build_statement(route, schema, query):
    """Exact editor SQL, quoted identically with either backslash SQL mode."""
    if route not in _ROUTES:
        raise ValueError("This server has no supported DuckDB profiling route.")
    if not schema_name_ok(schema):
        raise ValueError(SCHEMA_REASON)
    query = check_query(query)
    prefix = 'USE "%s"; ' % schema if route == "mariadb-plugin" else "SET schema='%s'; " % schema
    body = (prefix + "EXPLAIN (ANALYZE, FORMAT JSON) " + query).replace("'", "''")
    return ("SELECT run_in_duckdb('%s')" if route == "mariadb-plugin" else
            "CALL dbms_duckdb.query('%s')") % body


def _result(route, reason=None, tables=None):
    result = {"available": reason is None, "reason": reason, "route": route}
    if tables is not None:
        result["tables"] = tables
    return result


def _error(exc, conn):
    # Redact the complete message before bounding it, so a truncated secret
    # cannot evade replacement. Prefer the server diagnostic over a prefix.
    text = dbops.redact(str(exc), getattr(conn, "password", None))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    line = next((line for line in lines if re.search(r"\bERROR \d+", line)), lines[0] if lines else "Server read failed.")
    return line[:ERROR_BOUND]


def availability(conn, identity):
    """Read capabilities and effective privileges; unknown always refuses."""
    route = duckdb_route(identity)
    if route is None:
        return _result(route, "Use a MariaDB server with the DuckDB plugin or AliSQL with duckdb_mode enabled.")
    try:
        facet = conn.duckdb_facet()
        if not facet or facet.get("enabled") is not True:
            setting = "the DuckDB plugin" if route == "mariadb-plugin" else "duckdb_mode"
            unknown = facet and facet.get("enabled") is None
            return _result(route, ("DuckDB availability is unknown; check access to %s." if unknown else
                                   "Enable %s to show DuckDB's plan.") % setting)
        if route == "mariadb-plugin":
            # Underscores can match extra names; the exact check below keeps
            # the result unambiguous without depending on backslash SQL mode.
            rows = conn.query_rows("SHOW GLOBAL VARIABLES LIKE 'duckdb_allow_run_in_duckdb'")
            value = next((str(row[1]).upper() for row in rows if len(row) >= 2 and
                          str(row[0]).lower() == "duckdb_allow_run_in_duckdb"), None)
            if value not in ("ON", "1"):
                return _result(route, "Enable duckdb_allow_run_in_duckdb to show DuckDB's plan." if value in ("OFF", "0") else
                               "duckdb_allow_run_in_duckdb is unknown; check permission to read the global variable.")
        allowed = privileges.has(privileges.read_privileges(conn), "SUPER")
        if allowed is not True:
            return _result(route, "Use an account with SUPER to show DuckDB's plan." if allowed is False else
                           "SUPER privilege is unknown; check the connection's effective grants before profiling.")
    except ConnectorError as exc:
        return _result(route, "DuckDB availability is unknown: " + _error(exc, conn))
    return _result(route)


def preflight(conn, route, schema, query):
    """Prove the route with EXPLAIN and metadata only, on the supplied adapter.

    EXPLAIN can evaluate constant expressions. The shared classifier must
    establish that those expressions are readers before any SQL is sent.
    Table aliases that cannot be matched to catalog names fail closed.
    """
    if route not in _ROUTES:
        return _result(route, "This server has no supported DuckDB profiling route.", [])
    if not schema_name_ok(schema):
        return _result(route, SCHEMA_REASON, [])
    try:
        query = check_query(query)
    except ValueError as exc:
        return _result(route, str(exc), [])
    statement = ("EXPLAIN FORMAT=JSON " if route == "mariadb-plugin" else "EXPLAIN ") + query
    statements = [query, statement]
    resolved_statement = "EXPLAIN EXTENDED " + query + "; SHOW WARNINGS"
    if route == "mariadb-plugin":
        statements.append(resolved_statement)
    # Profiling executes the SELECT: plain EXPLAIN alone does not classify
    # INTO OUTFILE/DUMPFILE or INTO @variable as an execution-side effect.
    for sql in statements:
        verdict = dbops.classify(sql)
        if verdict["kind"] != "read":
            return _result(route, "Cannot safely preflight this query: " + "; ".join(verdict["reasons"])[:ERROR_BOUND], [])
    previous_database = conn.database
    tables = []
    try:
        # MySQLConnection supplies this as the client's default database on
        # each read. Restore it even when the server rejects the query.
        conn.database = schema
        if route == "alisql":
            # AliSQL puts the marker in the column name, not the text cell.
            # The adapter's normal batch mode suppresses column names; XML
            # retains them and the existing reader handles client escaping.
            rows = named_rows(conn.run(statement, extra_flags=["--xml"]))
            if not rows or list(rows[0]) != ["EXPLAIN FROM DUCKDB"]:
                return _result(route, "AliSQL did not return EXPLAIN FROM DUCKDB; use a query on DuckDB tables only.", [])
            return _result(route, tables=[])
        rows = conn.query_rows(statement)
        if len(rows) != 1 or len(rows[0]) != 1:
            return _result(route, "MariaDB did not return a single JSON plan.", [])
        root = parser.parse_explain(rows[0][0])
        # A separate client invocation loses the previous statement's notes.
        # Keep EXPLAIN EXTENDED and SHOW WARNINGS in the same read/session.
        resolved = _resolved_table_pairs(conn.query_rows(resolved_statement))
        names, stack = set(), [root]
        while stack:
            node = stack.pop()
            name = (node.get("details") or {}).get("table_name")
            if name:
                names.add(name)
            stack.extend(node.get("children") or [])
        # Include text references too: the optimizer may omit tables, and
        # EXPLAIN may print aliases without their original schema. Never
        # mistake another schema's InnoDB table for a same-named DuckDB table.
        aliases = {}
        refs, notes = extract_table_references(query, schema, aliases=aliases)
        if any("nesting beyond" in note.lower() or "limited to" in note.lower() for note in notes):
            return _result(route, "Cannot verify all table references in this query; simplify it before profiling.", [])
        refs = set(refs)
        # Only aliases extracted alongside actual table references can stand
        # in for those tables. All their targets must pass the engine check.
        # Unknown names (including unresolved derived-table aliases) refuse.
        resolved_aliases = {alias for alias, targets in aliases.items()
                            if len(targets) == 1 and targets <= refs}
        plan_only = set((schema, name) for name in names
                        if name not in resolved_aliases and not any(table == name for _, table in refs))
        required = refs | plan_only
        checked = required | resolved
        if len(checked) > MAX_TABLES or any(len(str(part)) > 64 for pair in checked for part in pair):
            return _result(route, "Cannot verify this plan's table names; use at most 128 directly named tables.", [])
        if checked:
            where = " OR ".join("(TABLE_SCHEMA=%s AND TABLE_NAME=%s)" % (literal(db), literal(table))
                                for db, table in sorted(checked))
            engines = conn.query_rows("SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE " +
                                      where + " LIMIT %d" % (MAX_TABLES + 1))
            if len(engines) > MAX_TABLES or any(len(row) != 3 for row in engines):
                return _result(route, "Cannot verify this plan's table engines; the catalog read was incomplete.", [])
            known = {(row[0], row[1]): str(row[2]).upper() for row in engines if len(row) >= 3}
            # The bounded catalog predicate can match names whose returned
            # casing differs. Every returned row must pass the engine check.
            # Absent note-only pairs can be derived/CTE columns; text and
            # unresolved plan names still must exist (fail closed).
            present = required | known.keys()
            tables = [db + "." + table for db, table in sorted(present)]
            refused = [db + "." + table for db, table in sorted(present) if known.get((db, table)) != "DUCKDB"]
            if refused:
                return _result(route, "DuckDB-only tables are required; non-DuckDB or unverified tables: " +
                               ", ".join(refused)[:ERROR_BOUND], tables)
        return _result(route, tables=tables)
    except (ConnectorError, ValueError) as exc:
        return _result(route, _error(exc, conn), tables)
    finally:
        conn.database = previous_database


def profile_from_result(text):
    """Accept the actual editor cell (already unescaped by its transport)."""
    from .plan_input import MAX_PLAN
    try:
        if isinstance(text, str):
            cell = text.strip()
            if cell.startswith('0x'):
                # --binary-as-hex doubles the wire length. Bound the decoded
                # bytes before validating or allocating the binary payload.
                if len(cell) - 2 > 2 * MAX_PLAN:
                    raise ValueError("DuckDB profile exceeds the plan size limit (%d bytes)." % MAX_PLAN)
                if len(cell) % 2 or re.fullmatch(r'0x[0-9a-fA-F]+', cell) is None:
                    raise ValueError("DuckDB profile binary cell must contain an even number of hex digits after 0x.")
                try:
                    text = bytes.fromhex(cell[2:]).decode('utf-8')
                except UnicodeDecodeError:
                    raise ValueError("DuckDB profile binary cell is not valid UTF-8.") from None
        return plan_duckdb.profile_from_run_in_duckdb(text)
    except ValueError as exc:
        raise ValueError(str(exc)[:ERROR_BOUND]) from None


def prepare(conn, schema, query, read_only=False):
    """The endpoint's ordered read pipeline, with no execution or review token."""
    result = {"available": False, "reason": None, "route": None, "statement": None, "tables": []}
    try:
        identity = product_identity(conn.server_version(), conn.server_version_comment())
        result.update(availability(conn, identity))
        if not result["available"]:
            return result
        query = check_query(query)
        if read_only:
            result.update(available=False, reason="Turn off Read-only for this connection before reviewing a DuckDB profile run.")
            return result
        result.update(preflight(conn, result["route"], schema, query))
        if result["available"]:
            result["statement"] = build_statement(result["route"], schema, query)
    except (ConnectorError, ValueError) as exc:
        result.update(available=False, reason=_error(exc, conn))
    return result
