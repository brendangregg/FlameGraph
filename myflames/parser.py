"""
Unified parser for MySQL and MariaDB EXPLAIN ANALYZE FORMAT=JSON.
Builds a single tree structure used by every renderer (flame graph, bar chart, tree, Visual Explain).

Supports:
  - MySQL 8.0+ EXPLAIN ANALYZE FORMAT=JSON
  - MySQL 9.7+ query_plan envelope
  - MariaDB 10.5+ / 11.x ANALYZE FORMAT=JSON
  - MariaDB SHOW ANALYZE FORMAT=JSON FOR <connection_id>
"""
import hashlib
import math
import re
import json

from . import plan_duckdb
from .complexity import compute_complexity


# ---------------------------------------------------------------------------
# node_id — stable identity for every tree node
# ---------------------------------------------------------------------------
#
# Slice 2 primitive. Derived from
#   (operation, table_name, access_type, key, sibling_position)
# along the path from the root. The tuple is canonicalized to lowercase
# and concatenated with a separator so the sha1 digest is stable across
# reruns of the same fixture and across MySQL ↔ MariaDB variants whose
# normalized trees share operation + table shape.
#
# NOT derived from: preorder index, JSON offset, `short_label` prose, or
# any other field that churns with renderer/formatter changes.

def _node_id_component(node, sibling_idx):
    det = node.get("details") or {}
    op = (det.get("operation") or "").strip().lower()
    tbl = (det.get("table_name") or "").strip().lower()
    at = (det.get("access_type") or "").strip().lower()
    key = (det.get("index_name") or "").strip().lower()
    return "{}|{}|{}|{}|{}".format(op, tbl, at, key, sibling_idx)


def _assign_node_ids(root, _parent_path="", _sibling_idx=0):
    """Post-parse walk that attaches a ``node_id`` to every tree node.

    The id is ``n:`` + 12 hex chars of sha1(path-through-tree). Stable
    across runs; survives MariaDB normalization because we key on the
    normalized shape, not the raw JSON.
    """
    if not isinstance(root, dict):
        return
    my_path = _parent_path + "/" + _node_id_component(root, _sibling_idx)
    digest = hashlib.sha1(my_path.encode("utf-8")).hexdigest()[:12]
    root["node_id"] = "n:" + digest
    for i, child in enumerate(root.get("children") or []):
        _assign_node_ids(child, my_path, i)


# ---------------------------------------------------------------------------
# SQL formatting
# ---------------------------------------------------------------------------

def format_sql(sql):
    """Best-effort SQL beautifier. Returns a list of display lines.

    Handles MySQL's ``/* select#N */`` comment prefix and backtick-quoted
    identifiers. No external dependencies required.
    """
    if not sql:
        return []
    # Strip MySQL's /* select#N */ comment prefix
    sql = re.sub(r'^/\*.*?\*/\s*', '', sql.strip(), flags=re.DOTALL)
    # Remove backtick quoting for readability: `table` -> table
    sql = re.sub(r'`([^`]+)`', r'\1', sql)
    # Normalize whitespace
    sql = re.sub(r'\s+', ' ', sql.strip())

    # Keywords that begin a new line (longer variants first to avoid partial matches)
    BREAK_BEFORE = sorted([
        "SELECT", "FROM",
        "INNER JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL OUTER JOIN", "CROSS JOIN", "JOIN",
        "WHERE", "GROUP BY", "HAVING", "ORDER BY",
        "LIMIT", "OFFSET", "UNION ALL", "UNION", "WITH",
        "INSERT INTO", "UPDATE", "DELETE FROM", "SET", "VALUES",
    ], key=len, reverse=True)

    for kw in BREAK_BEFORE:
        sql = re.sub(
            r'(?<![.\w])(' + re.escape(kw) + r')(?![.\w])',
            r'\n\1', sql, flags=re.IGNORECASE,
        )

    raw_lines = [l.strip() for l in sql.split('\n') if l.strip()]
    result = []
    for line in raw_lines:
        upper = line.upper()
        if any(upper.startswith(kw) for kw in ('AND ', 'OR ', 'ON ')):
            result.append('    ' + line)
        elif any(upper.startswith(kw) for kw in (
            'INNER JOIN', 'LEFT JOIN', 'RIGHT JOIN', 'CROSS JOIN', 'FULL OUTER JOIN', 'JOIN',
        )):
            result.append('  ' + line)
        else:
            result.append(line)
    return result


# ---------------------------------------------------------------------------
# Index suggestion heuristics
# ---------------------------------------------------------------------------

def _qident(name):
    """Backtick-quote an identifier from a plan file (possibly shared) when it
    needs quoting, so a suggested DDL stays one statement. Simple names keep
    the historic unquoted form."""
    name = str(name)
    if re.fullmatch(r"[A-Za-z0-9_$]+", name):
        return name
    return "`" + name.replace("`", "``") + "`"


def _col_refs_for_table(condition, table_name):
    """Extract column names referenced for *table_name* in a condition string.

    Tries the exact table name first (``table.col`` or `` `table`.`col` ``),
    then falls back to a single-letter alias matching the first letter of the
    table name (common in MySQL auto-generated EXPLAIN output, e.g. ``o.status``
    when the table is ``orders``).  Returns a deduped, order-preserving list.
    """
    if not condition or not table_name:
        return []
    def _find(prefix):
        pat = r'`?' + re.escape(prefix) + r'`?\.`?(\w+)`?'
        return re.findall(pat, condition, re.IGNORECASE)

    cols = _find(table_name)
    if not cols and len(table_name) >= 2:
        cols = _find(table_name[0])  # single-char alias heuristic
    # Deduplicate, preserve order, skip obvious non-column names
    seen = set()
    result = []
    for c in cols:
        lc = c.lower()
        if lc not in seen:
            seen.add(lc)
            result.append(c)
    return result


def _suggest_indexes(root):
    """Walk the parsed EXPLAIN tree and return concrete index suggestions.

    Looks for Filter nodes whose conditions sit above full-table-scan nodes.
    Returns a list of dicts: ``{"table", "columns", "ddl", "reason"}``.
    """
    if isinstance(root, dict) and root.get("engine") == "duckdb":
        return []
    suggestions = []
    seen_ddl = set()

    def _walk(node, inherited_condition=None):
        details = node.get("details") or {}
        access_type = (details.get("access_type") or "").lower()
        condition = details.get("condition") or ""
        table_name = details.get("table_name") or ""
        children = node.get("children") or []

        # Effective condition: own condition takes priority; fall back to parent filter
        effective_cond = condition or inherited_condition or ""

        if access_type == "table" and table_name and effective_cond:
            cols = _col_refs_for_table(effective_cond, table_name)
            if cols:
                idx_name = "idx_{}_{}".format(table_name, "_".join(cols[:3]))
                cols_ddl = ", ".join(_qident(c) for c in cols[:3])
                ddl = "CREATE INDEX {} ON {} ({});".format(_qident(idx_name), _qident(table_name), cols_ddl)
                if ddl not in seen_ddl:
                    seen_ddl.add(ddl)
                    suggestions.append({
                        "table": table_name,
                        "columns": cols[:3],
                        "ddl": ddl,
                        "reason": "Full scan on {} with filter on ({})".format(
                            table_name, cols_ddl
                        ),
                    })

        # Pass filter condition down so child table-scan nodes can see it
        child_cond = condition if condition else inherited_condition
        for child in children:
            _walk(child, inherited_condition=child_cond)

    _walk(root)
    suggestions.extend(_suggest_sort_indexes(root, seen_ddl))
    return suggestions


# A sort field like ``users.`name` DESC`` or ``price desc``. We accept a plain
# column reference (optionally qualified by table/alias, optionally
# backtick-quoted) with an optional ASC/DESC direction. Anything else — a
# function call, an arithmetic expression, an alias to a computed select-list
# item — is NOT a plain column and must not go into a composite index, so the
# match deliberately fails for those and we fall back to the generic hint.
_SORT_FIELD_RE = re.compile(
    r"^(?:`?(?P<tbl>\w+)`?\.)?`?(?P<col>\w+)`?(?:\s+(?P<dir>ASC|DESC))?$",
    re.IGNORECASE,
)


def _parse_sort_field(field):
    """Parse one sort_fields entry into ``(table, column, is_desc)``.

    Returns ``None`` when the entry is not a plain (optionally qualified,
    optionally directioned) column reference — e.g. ``count(0)`` or
    ``revenue`` where ``revenue`` is a select-list alias over an expression.
    Such sorts cannot be satisfied by an ordinary column index, so the caller
    must not name one.
    """
    if not field or not isinstance(field, str):
        return None
    m = _SORT_FIELD_RE.match(field.strip())
    if not m:
        return None
    is_desc = (m.group("dir") or "").upper() == "DESC"
    return (m.group("tbl") or "", m.group("col"), is_desc)


def _sole_base_table_under_sort(sort_node):
    """Return the single base-table access node directly feeding *sort_node*.

    Walks down from the Sort through only order-preserving pass-through
    operators (Filter, Limit). Returns the base-table node if — and only if —
    the subtree resolves to exactly ONE real base-table access with no join,
    aggregation, grouping, materialization, or further sort in between.
    Returns ``None`` otherwise, which tells the caller to fall back to the
    generic sort-buffer hint rather than name a bogus composite index.

    Rationale: an ordered index removes a filesort only when the rows the
    index produces are exactly the rows being sorted, in a fixed order. A
    join reorders/multiplies rows, an aggregate/group collapses them, and a
    sort over a computed/materialized result is not a base-table column order
    at all — a naive composite over one table would not eliminate those sorts
    (and is worse than the honest generic hint).
    """
    # Pass-through families that do not change the row set's identity or the
    # order in which the base table's rows arrive at the sort.
    passthrough = ("filter", "limit")
    node = sort_node
    children = node.get("children") or []
    while len(children) == 1:
        child = children[0]
        fam = operator_family(child.get("details") or {})
        cdetails = child.get("details") or {}
        ctable = cdetails.get("table_name") or ""
        # A real base-table access node is our target. It must be a leaf
        # (no children) with a plain, non-angle-bracket table name.
        is_base_access = (
            fam in ("table_scan", "index_scan", "index_lookup", "range")
            # A custom nearest-neighbour index is not an ordinary ordered
            # index that a column-based sort suggestion can replace.
            and not is_knn_scan(cdetails)
            and ctable
            and not ctable.startswith("<")
        )
        if is_base_access and not (child.get("children") or []):
            return child
        if fam in passthrough:
            node = child
            children = node.get("children") or []
            continue
        # Anything else (join, aggregate, temp_table, another sort, a
        # non-leaf table access = reading a materialized result) disqualifies.
        return None
    return None


def _suggest_sort_indexes(root, seen_ddl):
    """Suggest an ordered index that removes a filesort over a single table.

    For each Sort node whose ORDER BY columns are known (threaded into
    ``details['sort_fields']`` by :func:`parse_node`) and whose input is a
    single base table (see :func:`_sole_base_table_under_sort`), emit a
    ``{table, columns, ddl, reason}`` suggestion naming an index on the sort
    columns in their exact order and direction. Reuses the same suggestion
    shape as :func:`_suggest_indexes` so the sidecar / digest / HTML card
    render it unchanged.
    """
    if isinstance(root, dict) and root.get("engine") == "duckdb":
        return []
    out = []

    def _walk(node):
        details = node.get("details") or {}
        if operator_family(details) == "sort":
            _consider(node, details)
        for child in node.get("children") or []:
            _walk(child)

    def _consider(sort_node, details):
        fields = details.get("sort_fields") or []
        if not fields:
            return
        base = _sole_base_table_under_sort(sort_node)
        if not base:
            return
        base_table = (base.get("details") or {}).get("table_name") or ""
        if not base_table:
            return
        # Parse every sort field; all must be plain columns of the base table.
        parsed = []
        for f in fields:
            pf = _parse_sort_field(f)
            if pf is None:
                return  # a non-column expression — do not name an index
            tbl, col, is_desc = pf
            # If the field is table-qualified, it must be the base table (or
            # its alias). A qualifier for a different table means the sort is
            # not purely over this one table's columns.
            if tbl and tbl.lower() != base_table.lower() and tbl.lower() != base_table[0:1].lower():
                return
            parsed.append((col, is_desc))
        if not parsed:
            return
        cols = [c for (c, _d) in parsed]
        # Build "col" / "col DESC" segments preserving order + direction.
        col_segments = []
        for col, is_desc in parsed:
            col_segments.append(_qident(col) + (" DESC" if is_desc else ""))
        cols_ddl = ", ".join(col_segments)
        idx_name = "idx_{}_{}".format(base_table, "_".join(cols))
        ddl = "CREATE INDEX {} ON {} ({});".format(_qident(idx_name), _qident(base_table), cols_ddl)
        if ddl in seen_ddl:
            return
        seen_ddl.add(ddl)
        out.append({
            "table": base_table,
            "columns": cols,
            "ddl": ddl,
            "reason": (
                "ORDER BY on {} triggers a filesort; an index on the ORDER BY "
                "columns ({}) lets the engine read rows already sorted, skipping "
                "the O(n log n) filesort."
            ).format(base_table, cols_ddl),
        })

    _walk(root)
    return out


#: Characters XML 1.0 forbids even when escaped (Char production): C0
#: controls other than tab, LF and CR, lone surrogates, U+FFFE and U+FFFF.
#: Plan text (conditions, names) can carry them; a single one makes the whole
#: SVG malformed, so every renderer replaces them with U+FFFD.
_XML_INVALID_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def xml_escape(s):
    """Escape text or a double-quoted attribute value for XML and SVG.

    Replaces XML-invalid characters with U+FFFD, then escapes ``& < > "``.
    This is the one escape helper; renderer attribute helpers build on it.
    """
    if s is None:
        return ""
    s = _XML_INVALID_RE.sub("\ufffd", str(s))
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    return s


def build_short_label(op, table=None, index=None, condition=None):
    table = table or ""
    index = index or ""
    condition = condition or ""
    op = (op or "").replace("`", "")
    if re.match(r"^Table scan", op, re.I):
        return "Table scan" + (f" [{table}]" if table else "")
    if re.match(r"^Index range scan", op, re.I):
        return "Index range scan" + (f" [{table}.{index}]" if (table and index) else "")
    if re.match(r"^Index scan", op, re.I):
        return "Index scan" + (f" [{table}.{index}]" if (table and index) else "")
    if re.match(r"^Index lookup", op, re.I):
        return "Index lookup" + (f" [{table}.{index}]" if (table and index) else "")
    if re.match(r"^Single-row index lookup", op, re.I):
        return "Single-row lookup" + (f" [{table}.{index}]" if (table and index) else "")
    if re.match(r"^Covering index", op, re.I):
        return "Covering index" + (f" [{table}.{index}]" if (table and index) else "")
    if re.match(r"^Filter", op, re.I):
        cond = (condition or "").replace("`", "")
        if len(cond) > 43:
            cond = cond[:40] + "..."
        return f"Filter: ({cond})"
    if re.match(r"^Sort", op, re.I):
        m = re.search(r"limit input to (\d+)", op, re.I)
        return f"Sort (limit {m.group(1)})" if m else "Sort"
    if re.match(r"^Nested loop", op, re.I):
        if "inner" in op.lower():
            return "Nested loop inner join"
        if "left" in op.lower():
            return "Nested loop left join"
        if "semi" in op.lower():
            return "Nested loop semi join"
        return "Nested loop join"
    if re.match(r"^Aggregate", op, re.I):
        return "Aggregate"
    if re.match(r"^Group", op, re.I):
        return "Group"
    if re.match(r"^Materialize", op, re.I):
        return "Materialize"
    if re.match(r"^Stream results", op, re.I):
        return "Stream results"
    if re.match(r"^Limit", op, re.I):
        m = re.search(r"(\d+) row", op, re.I)
        return f"Limit: {m.group(1)} rows" if m else "Limit"
    # Index merge intersection only; INTERSECT set operations ("Intersect",
    # "Intersect materialize ...") keep their own text.
    if re.match(r"^Intersect rows sorted by row ID", op, re.I):
        return "Intersect (row ID)"
    if re.match(r"^Union", op, re.I):
        return "Union"
    label = op[:50] + "..." if len(op) > 53 else op
    return label


#: Canonical operator families keyed off EXPLAIN semantics (Slice 3 / V1).
#: Mirrors mysql-expert's Round 2 taxonomy: the 12 stable categories that
#: map cleanly to MySQL's ``access_type`` + ``operation`` fields. Anything
#: we can't classify falls back to ``"other"`` — never invent a family.
OPERATOR_FAMILIES = (
    "table_scan",
    "index_scan",
    "index_lookup",
    "range",
    "nested_loop_join",
    "hash_join",
    "aggregate",
    "sort",
    "temp_table",
    "limit",
    "filter",
    "other",
)


def is_knn_scan(details):
    """Identify VillageSQL's released and main-branch custom-index paths.

    Released 0.0.8 uses a top-level distance access type; main v1 uses
    knn_scan. Upstream spatial
    scans instead have access_type=index and index_access_type=index_distance_scan;
    that subtype alone is deliberately not a KNN signal.
    """
    return ((details.get("index_access_type") or "").lower() == "index_knn_scan"
            or (details.get("access_type") or "").lower()
            in ("index_distance_scan", "index_distance", "knn_scan"))


def _knn_label(details):
    identity = ".".join(value for value in (details.get("table_name"),
                                          details.get("index_name")) if value)
    label = "KNN SCAN [%s]" % identity
    if details.get("limit") is not None:
        label += " K=%s" % details["limit"]
    return label


_KNN_POINT_PREVIEW_CHARS = 128
_KNN_NUMBER_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")


def knn_lookup_preview(details):
    """Bound the query point, retaining the column, distance operator and size.

    A point can be an arbitrary SQL expression. Count values only for a flat
    numeric list, optionally quoted; otherwise report its character count.
    The entire shortened point fits the limit, including the size annotation,
    so applying the helper again leaves a normalized parsed node unchanged.
    """
    lookup = details.get("lookup_condition") or ""
    column, separator, point = lookup.partition(" <-> ")
    if not separator:
        column, point = "", lookup
    if len(point) <= _KNN_POINT_PREVIEW_CHARS:
        return lookup
    body = point.strip()
    quote = body[0] if body[:1] in ("'", '"') and body[-1:] == body[:1] else ""
    if quote:
        body = body[1:-1]
    values = body[1:-1].split(",") if body.startswith("[") and body.endswith("]") else []
    if values and all(_KNN_NUMBER_RE.fullmatch(value.strip()) for value in values):
        suffix = "…]%s (%s values)" % (quote, len(values))
    else:
        suffix = "…%s (%s characters)" % (quote, len(point))
    preview = point[:_KNN_POINT_PREVIEW_CHARS - len(suffix)] + suffix
    return column + separator + preview


def _knn_display_node(node, parent_limit=None):
    """Normalize KNN display fields without changing the source plan JSON.

    Parsed details also feed the workspace inspector directly, so bounding
    only chart-data would still expose the full point there. Keep the other
    server operation annotations when its lookup matches the structured field.
    """
    node = dict(node)
    if not node.get("index_name"):
        # 0.0.8 reports only the index in its operation, never the table.
        # Anchor the whole prefix so names containing optimizer words stay data.
        match = re.match(r"\ACustom index distance scan on (.+)\Z",
                         node.get("operation") or "", re.I | re.S)
        if match:
            node["index_name"] = match.group(1)
    if node.get("limit") is None and parent_limit is not None:
        node["limit"] = parent_limit
    lookup = node.get("lookup_condition") or ""
    preview = knn_lookup_preview(node)
    if preview == lookup:
        return node
    _column, separator, point = lookup.partition(" <-> ")
    point = point if separator else lookup
    preview_point = preview.partition(" <-> ")[2] if separator else preview

    def bound(value):
        if isinstance(value, str):
            return value.replace(point, preview_point)
        if isinstance(value, list):
            return [bound(item) for item in value]
        return value

    result = dict(node)
    result["lookup_condition"] = preview
    # The server can repeat the point in pushed-index predicates and engine
    # annotations. Bound those copies too, including inspector expression
    # fields, without rewriting child operators or mutating the input arrays.
    for field in ("condition", "ranges", "hash_condition", "sort_fields"):
        if field in node:
            result[field] = bound(node[field])
    operation = node.get("operation") or ""
    if lookup in operation:
        result["operation"] = bound(operation)
    else:
        # Incomplete or inconsistent pasted operation text cannot restore a
        # discarded literal. The structured fields still describe the access.
        operation = "%sindex KNN scan on %s using %s (%s)" % (
            "Covering " if node.get("covering") else "",
            node.get("table_name") or "", node.get("index_name") or "", preview)
        if node.get("limit") is not None:
            operation += ", limit %s" % node["limit"]
        result["operation"] = operation[0].upper() + operation[1:]
    return result


def knn_description(details):
    """One semantic sentence shared by SVG tooltips and chart-data consumers.

    The extension chooses its search algorithm; no complexity or exactness
    guarantee follows from the KNN access path itself. K is requested:
    offsets, filters and joins may require reading additional candidates.
    """
    if not is_knn_scan(details):
        return ""
    nearest = ("Up to %s nearest rows requested" % details["limit"]
               if details.get("limit") is not None else "Nearest rows")
    lookup = knn_lookup_preview(details)
    return "%s%s through custom index %s" % (
        nearest, " by " + lookup if lookup else "",
        details.get("index_name") or "(not reported)")


def operator_family(details):
    """Classify a node into one of :data:`OPERATOR_FAMILIES`.

    ``details`` is the per-node dict produced by :func:`parse_node`.
    The classifier prefers structured fields (``access_type``,
    ``index_access_type``, ``join_algorithm``) over operation-string
    regex — the structured fields survive format churn, and the
    operation-string fallback catches pre-normalized MariaDB trees.
    """
    if not isinstance(details, dict):
        return "other"
    # Keep the existing family, but do not let names or distance expressions
    # containing words such as "sort" or "hash join" override the subtype.
    if is_knn_scan(details):
        return "index_scan"
    at = (details.get("access_type") or "").lower()
    iat = (details.get("index_access_type") or "").lower()
    ja = (details.get("join_algorithm") or "").lower()
    op = (details.get("operation") or "").lower()

    # Joins first — outermost semantic.
    if ja == "hash" or "hash join" in op:
        return "hash_join"
    if ja in ("nested_loop",) or ("nested loop" in op and "join" in op):
        return "nested_loop_join"

    # Aggregations / stream / group.
    if at in ("aggregate", "stream", "count_rows", "temp_table_aggregate"):
        return "aggregate"
    if op.startswith("aggregate") or "group" in op and "aggregate" in op:
        return "aggregate"

    # Sort / filesort.
    if at == "sort" or "sort" in op or "filesort" in op:
        return "sort"

    # Materialization / temp table / union.
    if at in ("materialize", "append", "union", "temp_table_aggregate"):
        return "temp_table"
    if "materialize" in op or "union_result" in op or "weedout" in op:
        return "temp_table"

    # Limit.
    if at == "limit" or op.startswith("limit"):
        return "limit"

    # Filter.
    if at == "filter" or op.startswith("filter"):
        return "filter"

    # Index access variants.
    if iat == "index_range_scan" or at == "range":
        return "range"
    if iat in ("ref", "eq_ref", "const", "system") or op.startswith(
            ("index lookup", "single-row index lookup",
             "rows fetched before execution")):
        return "index_lookup"
    if at == "index" or "index scan" in op or "covering index" in op:
        return "index_scan"
    if at == "table" or "table scan" in op:
        return "table_scan"

    return "other"


def build_folded_label(node):
    op = (node.get("operation") or "unknown").replace("`", "")
    table = node.get("table_name") or ""
    index = node.get("index_name") or ""
    rows = node.get("actual_rows")
    loops = node.get("actual_loops", 1)
    if is_knn_scan(node):
        label = _knn_label(node)
    elif re.match(r"^Table scan", op, re.I):
        label = f"TABLE SCAN [{table}]"
    elif re.match(r"^Index range scan", op, re.I):
        label = f"INDEX RANGE SCAN [{table}.{index}]"
    elif re.match(r"^Index scan", op, re.I):
        label = f"INDEX SCAN [{table}.{index}]"
    elif re.match(r"^Index lookup", op, re.I):
        label = f"INDEX LOOKUP [{table}.{index}]"
    elif re.match(r"^Single-row index lookup", op, re.I):
        label = f"SINGLE ROW LOOKUP [{table}.{index}]"
    elif re.match(r"^Covering index", op, re.I):
        label = f"COVERING INDEX [{table}.{index}]"
    elif re.match(r"^Filter", op, re.I):
        cond = (node.get("condition") or "").replace("`", "")
        if len(cond) > 52:
            cond = cond[:50] + ".."
        label = f"FILTER ({cond})"
    elif re.match(r"^Sort", op, re.I):
        label = "SORT"
        if "row IDs" in op:
            label += " (row IDs)"
        if "filesort" in op:
            label += " (filesort)"
    elif re.match(r"^Nested loop", op, re.I):
        if "inner" in op.lower():
            label = "NESTED LOOP INNER"
        elif "left" in op.lower():
            label = "NESTED LOOP LEFT"
        elif "semi" in op.lower():
            label = "NESTED LOOP SEMI"
        elif "anti" in op.lower():
            label = "NESTED LOOP ANTI"
        else:
            label = "NESTED LOOP"
    elif re.match(r"^Aggregate", op, re.I):
        label = "AGGREGATE"
    elif re.match(r"^Group", op, re.I):
        label = "GROUP"
    elif re.match(r"^Materialize", op, re.I):
        label = "MATERIALIZE"
    elif re.match(r"^Stream results", op, re.I):
        label = "STREAM"
    elif re.match(r"^Limit", op, re.I):
        label = "LIMIT"
    elif re.match(r"^Intersect rows sorted by row ID", op, re.I):
        label = "Intersect rows sorted by row ID"
    elif re.match(r"^Union", op, re.I):
        label = "UNION"
    else:
        label = op[:60] + ".." if len(op) > 62 else op
    metrics = []
    if loops is not None:
        metrics.append(f"starts={loops}")
    if rows is not None:
        metrics.append(f"rows={int(rows + 0.5)}")
    if metrics:
        label += " " + " ".join(metrics)
    return label.replace(";", "_")


def parse_node(node, parent_limit=None):
    if not isinstance(node, dict):
        return None
    # Pasted JSON is untrusted input. Validate before labels, complexity and
    # stable IDs call string methods, including fields whose empty non-string
    # values would otherwise silently become "" through ``value or ""``.
    for field in ("operation", "table_name", "index_name", "condition", "access_type",
                  "schema_name", "join_algorithm", "join_type", "heading",
                  "using_join_buffer", "index_access_type", "lookup_condition"):
        value = node.get(field)
        if value is not None and not isinstance(value, str):
            raise ValueError("Plan node %s must be a string or null, got %s."
                             % (field, type(value).__name__))
    if is_knn_scan(node):
        node = _knn_display_node(node, parent_limit)
        if node.get("limit") is not None:
            limit = node["limit"]
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise ValueError("Plan KNN limit must be a nonnegative integer or null.")
    operation = node.get("operation")
    op = (operation or "unknown").replace("`", "")
    op = re.sub(r"DATE'(\d{4}-\d{2}-\d{2})'", r"\1", op)
    loops = node.get("actual_loops", 1) or 1
    total_time = (node.get("actual_last_row_ms") or 0) * loops
    inputs = node.get("inputs")
    # Preserve execution order (inputs[0]=outer, inputs[1]=inner for joins). Do not sort;
    # reordering breaks the diagram's left-to-right join order per VISUAL_EXPLAIN_PLAN_CONTEXT.md.
    children_refs = list(inputs) if isinstance(inputs, list) else []
    # SELECT-list subqueries are separate relationships in MySQL's JSON v2
    # output (explain_access_path.cc::GetAccessPathsFromSelectList). Preserve
    # them after the ordered regular inputs, without treating their execution
    # time as nested input time of the enclosing iterator.
    select_inputs = node.get("inputs_from_select_list")
    extra_refs = list(select_inputs) if isinstance(select_inputs, list) else []
    # Subqueries attached to a MariaDB query block or a MySQL format-1 table
    # (normalized below) are kept the same way, after the regular inputs.
    # Their time counts as input time only when the normalizer says the
    # node's total includes it ("subqueries_in_total": a MariaDB select runs
    # its subqueries inside its own elapsed time).
    subquery_inputs = node.get("inputs_from_subqueries")
    subquery_refs = list(subquery_inputs) if isinstance(subquery_inputs, list) else []
    subqueries_in_total = bool(node.get("subqueries_in_total"))
    children = []
    children_time = 0
    # Only a direct input of Limit may inherit K. Filters can consume more
    # than K rows, and joins change cardinality. Separate subqueries below
    # are not bounded by the enclosing iterator's limit either.
    child_limit = node.get("limit") if (
        (node.get("access_type") or "").lower() == "limit"
        or op.lower().startswith("limit")) else None
    # HA_POS_ERROR may be serialized as -1 or as its unsigned maximum.
    # count_all_rows drains the input for SQL_CALC_FOUND_ROWS, not just K.
    if (node.get("count_all_rows")
            or (isinstance(child_limit, int) and not isinstance(child_limit, bool)
                and (child_limit < 0 or child_limit >= 18446744073709551615))):
        child_limit = None
    # Released VillageSQL passes the query count to KNN, whereas Limit's
    # stop count includes its offset. An access's own limit still wins.
    offset = node.get("limit_offset", 0)
    if isinstance(child_limit, int) and not isinstance(child_limit, bool):
        if (isinstance(offset, int) and not isinstance(offset, bool)
                and 0 <= offset <= child_limit):
            child_limit -= offset
        else:
            # An invalid offset cannot establish K or fail a usable plan.
            child_limit = None
    for c in children_refs:
        child = parse_node(c, parent_limit=child_limit)
        if child:
            children.append(child)
            children_time += child["total_time"]
    for c in extra_refs:
        child = parse_node(c)
        if child:
            child["details"]["input_kind"] = "select_list"
            children.append(child)
    for c in subquery_refs:
        child = parse_node(c)
        if child:
            child["details"]["input_kind"] = "subquery"
            children.append(child)
            if subqueries_in_total:
                children_time += child["total_time"]
    self_time = max(0.0, total_time - children_time)
    short = build_short_label(
        op,
        node.get("table_name"),
        node.get("index_name"),
        node.get("condition"),
    )
    folded = build_folded_label(node)
    if is_knn_scan(node):
        short = _knn_label(node)
    details = {
        "operation": node.get("operation") or "",
        "table_name": node.get("table_name") or "",
        "index_name": node.get("index_name") or "",
        "access_type": node.get("access_type") or "",
        "actual_rows": node.get("actual_rows"),
        "rows_measured": node.get("rows_measured", node.get("actual_rows") is not None),
        "actual_loops": node.get("actual_loops", 1),
        # MariaDB tables: measured rows per loop that passed the attached
        # condition (actual_rows is rows read before it); None elsewhere.
        "rows_returned": node.get("rows_returned"),
        "estimated_rows": node.get("estimated_rows"),
        # MariaDB / MySQL format-1 tables: estimated rows per loop after the
        # attached condition (rows x filtered), and MariaDB's estimated loops.
        "estimated_rows_out": node.get("estimated_rows_out"),
        "estimated_loops": node.get("estimated_loops"),
        "actual_last_row_ms": node.get("actual_last_row_ms"),
        "actual_first_row_ms": node.get("actual_first_row_ms"),
        "estimated_total_cost": node.get("estimated_total_cost"),
        "condition": node.get("condition") or "",
        "ranges": node.get("ranges") or [],
        "covering": node.get("covering"),
        "schema_name": node.get("schema_name") or "",
        "join_algorithm": node.get("join_algorithm") or "",
        "join_type": node.get("join_type") or "",
        # MySQL labels a child "heading" in JSON v2 (AddChildrenToObject in
        # sql/join_optimizer/explain_access_path.cc); a hash join's build
        # input is the child with heading "Hash".
        "heading": node.get("heading") or "",
        "pushed_index_condition": bool(node.get("pushed_index_condition")),
        "using_join_buffer": (node.get("using_join_buffer") or "").strip(),
        # Fields used by optimizer_switch detection (see _detect_optimizer_switches).
        "index_access_type": node.get("index_access_type") or "",
        "hash_condition": node.get("hash_condition") or [],
        "using_mrr": bool(node.get("using_mrr")),
        "using_rowid_filter": bool(node.get("using_rowid_filter")),
        "mariadb_block_nl_join": node.get("mariadb_block_nl_join") or {},
        "mariadb_index_merge": node.get("mariadb_index_merge") or {},
        # ORDER BY columns of a Sort/filesort node, threaded through so the
        # index advisor can suggest an ordered index that removes the sort.
        # MySQL 8.x EXPLAIN ANALYZE FORMAT=JSON emits these as a JSON array of
        # strings under "sort_fields" (sql/join_optimizer/explain_access_path.cc);
        # DESC columns are suffixed " DESC". MariaDB's normalization
        # (_normalize_mariadb_filesort / _read_sorted_file) copies the parsed
        # "sort_key" string into the same "sort_fields" list. Empty for
        # non-sort nodes.
        "sort_fields": list(node.get("sort_fields") or []),
        # MariaDB ANALYZE filesort merge passes (_sort_merge_passes): None
        # when the plan does not say; MySQL plans never do.
        "sort_merge_passes": node.get("sort_merge_passes"),
        "sort_merge_passes_approx": bool(node.get("sort_merge_passes_approx")),
    }
    result = {
        "short_label": short,
        "folded_label": folded,
        "full_label": op,
        "details": details,
        "self_time": self_time,
        "total_time": total_time,
        "rows": node.get("actual_rows") or 0,
        "loops": loops,
        "children": children,
    }
    # Preserve zero and null. Long KNN points were bounded in the display copy
    # above; the caller's source plan JSON stays unchanged.
    for field in ("lookup_condition", "limit"):
        if field in node:
            details[field] = node[field]
    for field in ("duckdb_self_ms", "rows_scanned", "row_groups_scanned", "total_row_groups_to_scan"):
        if field in node:
            details[field] = node[field]
    for field in ("duckdb_dialect", "duckdb_cpu_ms", "duckdb_wall_ms", "duckdb_estimates_only"):
        if field in node:
            result[field] = node[field]
    # Attach Big O complexity once so every downstream consumer (flamegraph,
    # bargraph, tree, diagram, JSON sidecar) reads the same field. Returns
    # None for unknowns; we only insert the key when we have a real answer.
    complexity = compute_complexity(result)
    if complexity is not None:
        details["complexity"] = complexity
    return result


#: Keys MariaDB writes for one member of a join: Explain_table_access::
#: print_explain_json opens "read_sorted_file", "block-nl-join",
#: "range-checked-for-each-record" or "full-scan-on-null_key" around the
#: "table", and Explain_basic_join wraps a DuplicateWeedout range in
#: "duplicates_removal" (sql/sql_explain.cc).
_JOIN_MEMBER_KEYS = frozenset({
    "table", "read_sorted_file", "block-nl-join", "range-checked-for-each-record",
    "full-scan-on-null_key", "duplicates_removal",
})


def _join_members_hook(pairs):
    """``json`` object_pairs_hook that keeps every member of a MariaDB join.

    MariaDB 10.7 and earlier wrote the members of a join one after another
    into the enclosing object (Explain_basic_join::print_explain_json_interns,
    sql/sql_explain.cc on the 10.6 branch), so ``"table"`` repeats and
    ``json.loads`` would keep only the last table. 10.8.1 and later
    (MDEV-27036, commit 73df7a30094) write them as a ``"nested_loop"``
    array. An object with more than one member key becomes that array, in
    the order written, at the first member's position; every other object
    is built exactly as ``json.loads`` builds it.
    """
    members = sum(1 for key, _ in pairs if key in _JOIN_MEMBER_KEYS)
    if members < 2 or any(key == "nested_loop" for key, _ in pairs):
        return dict(pairs)
    out = {}
    loop = []
    for key, value in pairs:
        if key in _JOIN_MEMBER_KEYS:
            if "nested_loop" not in out:
                out["nested_loop"] = loop
            loop.append({key: value})
        else:
            out[key] = value
    return out


_PLAN_DEPTH_ERROR = 'This plan is too deeply nested (maximum 80 levels).'


def _loads(text):
    try:
        return json.loads(text, object_pairs_hook=_join_members_hook)
    except RecursionError:
        # HTTP input validation also decodes plans before parse_explain.
        raise ValueError(_PLAN_DEPTH_ERROR) from None


class _DuplicateMember(ValueError):
    pass


def _unique_members_hook(pairs):
    """_join_members_hook that refuses any other repeated key."""
    seen = set()
    for key, _ in pairs:
        if key in seen and key not in _JOIN_MEMBER_KEYS:
            raise _DuplicateMember(key)
        seen.add(key)
    return _join_members_hook(pairs)


def _repair_mariadb_json_strings(text):
    """Escape raw MariaDB string members, or return None if none changed.

    Json_writer::add_str (sql/my_json_writer.cc, MariaDB 11.8) encloses
    raw bytes in quotes without JSON escaping. Its pretty-printed member
    occupies one line, so the first value quote and final quote delimit it,
    including any quotes/backslashes in SQL expressions. Only call this
    after every existing JSON loading path failed: valid JSON escapes must
    retain their normal meaning.
    """
    lines = text.split("\n")
    changed = False
    for index, line in enumerate(lines):
        # Match only the member prefix, never a greedy/backtracking value
        # expression. Slicing and replacement scan each line a fixed number
        # of times, even for multi-megabyte values or a missing closing quote.
        member = re.match(r'^[ \t]*"[A-Za-z_][A-Za-z_0-9]*"[ \t]*:[ \t]*"', line)
        if member is None:
            continue
        tail = line.rstrip(" \t\r")
        if tail.endswith(","):
            tail = tail[:-1].rstrip(" \t\r")
        end = len(tail) - 1
        if end < member.end() or tail[end] != '"':
            continue
        value = line[member.end():end]
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        if escaped != value:
            lines[index] = line[:member.end()] + escaped + line[end:]
            changed = True
    return "\n".join(lines) if changed else None


def load_explain_json(text):
    """Load EXPLAIN JSON, tolerating common MySQL CLI output quirks.

    Handles:
    - ``EXPLAIN:`` prefix
    - ``EXPLAIN`` column header (from ``mysql -e`` without ``-N``)
    - Table-formatted output (``+---+`` borders and ``| ... |`` rows)
    - Escaped newlines/tabs (from ``mysql -e`` without ``-r``)
    - UTF-8 BOM
    - MariaDB 10.6 joins with repeated ``"table"`` keys
      (:func:`_join_members_hook`)
    - Unescaped MariaDB string members, only after all normal loads fail
    """
    # Strip UTF-8 BOM
    text = text.lstrip("\ufeff")
    text = text.strip()

    # A clean JSON document needs no clean-up. Decorations are stripped only
    # when the text does not parse as is, so a query or condition inside the
    # plan that contains "EXPLAIN:" or a "|" is never touched.
    try:
        return _loads(text)
    except json.JSONDecodeError:
        pass

    # Strip a leading "EXPLAIN:" label (mysql \G output), only when it comes
    # before the JSON starts.
    text = re.sub(r"^[^{\[]*?EXPLAIN:\s*", "", text, flags=re.DOTALL)

    # Strip MySQL table borders:  +----...----+
    text = re.sub(r"^\+[-+]+\+\s*", "", text, flags=re.MULTILINE)

    # Strip leading/trailing pipe from table rows:  | ... |
    lines = text.split("\n")
    stripped = []
    for line in lines:
        line = line.strip()
        if line.startswith("|") and line.endswith("|"):
            line = line[1:-1].strip()
        stripped.append(line)
    text = "\n".join(stripped)

    # Strip EXPLAIN/ANALYZE column header (from mysql/mariadb -e without -N)
    text = text.strip()
    text = re.sub(r"^(?:EXPLAIN|ANALYZE)\s*\n", "", text)

    # Try parsing as-is first
    text = text.strip()
    try:
        return _loads(text)
    except json.JSONDecodeError:
        pass

    # Handle escaped newlines/tabs from mysql -e without -r:
    # MySQL outputs literal \n and \t instead of real newlines/tabs.
    # Replace literal backslash-n/t (outside of JSON string values) with
    # real newlines — but only if the text looks like single-line JSON.
    unescaped = None
    if "\n" not in text.strip() and "\\n" in text:
        unescaped = text.replace("\\n", "\n").replace("\\t", "\t")
        try:
            return _loads(unescaped)
        except json.JSONDecodeError:
            pass

    # Nothing worked — raise a helpful error
    # Find where the JSON likely starts
    json_start = re.search(r'[{\[]', text)
    if json_start and json_start.start() > 0:
        try:
            return _loads(text[json_start.start():])
        except json.JSONDecodeError:
            pass

    # Last resort: MariaDB writes raw SQL text inside JSON string values.
    # Reuse client newline/tab cleanup and leading-warning removal, but do
    # not let this fallback change any input an earlier attempt accepted.
    repair_text = unescaped if unescaped is not None else text
    json_start = re.search(r'[{\[]', repair_text)
    if json_start:
        repair_text = repair_text[json_start.start():]
    if repair_text is not text:
        # The cleaned text may already be valid JSON: never escape it again.
        try:
            return _loads(repair_text)
        except json.JSONDecodeError:
            pass
    repaired = _repair_mariadb_json_strings(repair_text)
    if repaired is not None:
        # A repaired plan never repeats a member (other than 10.6 join
        # members): a value written across lines (an identifier holding a
        # newline) must not overwrite a real member.
        try:
            return json.loads(repaired, object_pairs_hook=_unique_members_hook)
        except RecursionError:
            raise ValueError(_PLAN_DEPTH_ERROR) from None
        except (_DuplicateMember, json.JSONDecodeError):
            pass

    message = (
        "Cannot parse as JSON. If using mysql CLI, add -s -N -r flags: "
        "mysql -s -N -r -e 'EXPLAIN ANALYZE FORMAT=JSON ...' or "
        "mariadb -s -N -r -e 'ANALYZE FORMAT=JSON ...'"
    )
    if repaired is not None:
        message += ". The plan text contains quotes or backslashes MariaDB did not escape."
    raise ValueError(message)


def _is_mariadb_format(data):
    """Detect a ``query_block`` plan: MariaDB ANALYZE/EXPLAIN FORMAT=JSON, or
    MySQL explain_json_format_version=1 (see :func:`_has_mysql_v1_keys`)."""
    return isinstance(data, dict) and "query_block" in data


def _mariadb_access_type_to_operation(access_type, table_name, key, using_index=False):
    """Map MariaDB access_type + context to a MySQL-style operation string."""
    at = (access_type or "").upper()
    tbl = table_name or ""
    idx = key or ""
    if at == "ALL":
        return "Table scan on {}".format(tbl) if tbl else "Table scan"
    if at in ("EQ_REF", "REF", "REF_OR_NULL"):
        if idx:
            return "Index lookup on {} using {}".format(tbl, idx)
        return "Index lookup on {}".format(tbl) if tbl else "Index lookup"
    if at == "RANGE":
        if idx:
            return "Index range scan on {} using {}".format(tbl, idx)
        return "Index range scan on {}".format(tbl) if tbl else "Index range scan"
    if at == "INDEX":
        if using_index:
            if idx:
                return "Covering index scan on {} using {}".format(tbl, idx)
            return "Covering index scan on {}".format(tbl) if tbl else "Covering index scan"
        if idx:
            return "Index scan on {} using {}".format(tbl, idx)
        return "Index scan on {}".format(tbl) if tbl else "Index scan"
    if at in ("INDEX_DISTANCE", "KNN_SCAN"):
        # VillageSQL JSON v1 names the table but may omit the key.
        return "Index KNN scan on {}".format(tbl) if tbl else "Index KNN scan"
    if at == "CONST" or at == "SYSTEM":
        if idx:
            return "Single-row index lookup on {} using {}".format(tbl, idx)
        return "Constant table lookup on {}".format(tbl) if tbl else "Constant lookup"
    if at == "UNIQUE_SUBQUERY":
        return "Index lookup on {} using {}".format(tbl, idx) if idx else "Unique subquery"
    if at == "INDEX_SUBQUERY":
        return "Index range scan on {} using {}".format(tbl, idx) if idx else "Index subquery"
    if at == "FULLTEXT":
        return "Fulltext index scan on {} using {}".format(tbl, idx) if idx else "Fulltext scan"
    # Fallback
    if tbl:
        return "Table scan on {}".format(tbl)
    return access_type or "unknown"


# ---------------------------------------------------------------------------
# query_block normalization (MariaDB, MySQL explain_json_format_version=1)
# ---------------------------------------------------------------------------
#
# Both writers emit a tree of named JSON objects instead of MySQL v2's
# operation/inputs tree. The structures walked below are, per writer:
#
# MariaDB (sql/sql_explain.cc)
#   query_block      Explain_select::print_explain_json: an aggregation chain
#                    of nested objects (temporary_table, filesort,
#                    duplicate_removal, window_functions_computation), each
#                    holding the next; the innermost holds "nested_loop" and
#                    the select's child "subqueries". A select with a message
#                    ("Impossible WHERE", "No tables used") prints
#                    {"table": {"message": ...}} instead.
#   union_result /   Explain_union::print_explain_json_regular, for UNION,
#   recursive_union  INTERSECT and EXCEPT; members carry "operation".
#   nested_loop[]    Explain_table_access::print_explain_json: "table",
#                    optionally wrapped by read_sorted_file.filesort,
#                    block-nl-join, range-checked-for-each-record or
#                    full-scan-on-null_key; derived tables under
#                    "materialized"; DuplicateWeedout ranges under
#                    "duplicates_removal".
#   subqueries[]     {"query_block"}, optionally inside subquery_cache and/or
#                    materialization (expression_cache before 10.6).
#
# MySQL format version 1 (sql/opt_explain_json.cc)
#   query_block      join_ctx: "table" (single table), "nested_loop", a sort
#                    context (ordering_operation, grouping_operation,
#                    duplicates_removal, buffer_result), "windowing", or a
#                    bare "message"; subquery lists (list_names[]).
#   *_result         union_result, intersect_result, except_result,
#                    unary_result (setop_result_ctx).
#   table            materialized_from_subquery, attached_subqueries.
#
# Plans in these formats carry measurements only when MariaDB ANALYZE (or
# SHOW ANALYZE) produced them; see _NormContext.
#
# MariaDB ANALYZE times (sql_analyze_stmt.h trackers, sql_explain.cc) and how
# they become inclusive node totals (parse_node: self = total - inputs):
#   query_block r_total_time_ms   inclusive: JOIN::exec of the select over all
#                                 r_loops, with its derived-table fills and the
#                                 subqueries it runs. It becomes the total of
#                                 the select's top node, whatever it is.
#   table r_table_time_ms +       self only: handler calls plus the untimed
#     r_other_time_ms             work after them (one gap timer at a time),
#                                 never a subquery or a materialization, which
#                                 run under their own JOIN::exec. Tables in a
#                                 nested_loop are disjoint, so a synthetic join
#                                 is the sum of its inputs.
#   materialized query_block      a table over it is its own time plus the
#                                 child select's r_total_time_ms (the fill runs
#                                 before the table is read).
#   filesort r_total_time_ms      the sort, the reading of its input, and its
#                                 condition (HAVING, or the WHERE of a table
#                                 sorted before the join, with any subquery in
#                                 it). Over a temporary table (aggregation
#                                 chain) the input is untimed, so the sort adds
#                                 to its input; over a table (read_sorted_file)
#                                 it overlaps that table's own time by an
#                                 unknown amount.
#   subqueries                    inside the enclosing select's time (when run
#                                 during execution), not inside any table's.
#   temporary_table, expression_cache / subquery_cache: no time.
# Composite totals that may count an overlap twice (a sort over a table or
# holding a subquery, a materialization) are clamped to the select's
# r_total_time_ms minus its subqueries'; see _fit_overlaps.

# Subquery list members. MariaDB: "subqueries"
# (Explain_node::print_explain_json_for_children). MySQL format version 1:
# list_names[] in opt_explain_json.cc, plus K_ATTACHED_SUBQUERIES for WHERE
# subqueries of a table or message.
_SUBQUERY_LIST_KEYS = (
    "subqueries",
    "attached_subqueries",
    "select_list_subqueries", "update_value_subqueries",
    "insert_values_subqueries", "insert_update_subqueries",
    "having_subqueries", "optimized_away_subqueries",
    "order_by_subqueries", "group_by_subqueries",
)

# Set operations: (key, operation when nothing more specific is known).
_SETOP_KEYS = (
    ("recursive_union", "Recursive union"),     # MariaDB recursive CTE
    ("union_result", "Union"),                  # both
    ("intersect_result", "Intersect"),          # MySQL format version 1
    ("except_result", "Except"),
    ("unary_result", "Query expression"),
)

# Objects inside one select that wrap the select's join (and, in MariaDB, its
# "subqueries"). Subquery lists found inside them belong to the select.
_SELECT_WRAPPER_KEYS = (
    "filesort", "temporary_table", "duplicate_removal",
    "window_functions_computation",
    "ordering_operation", "grouping_operation", "duplicates_removal",
    "buffer_result", "windowing",
) + tuple(key for key, _label in _SETOP_KEYS)

# Keys that exist only in MySQL format version 1 output: none of them is
# written by MariaDB's sql_explain.cc, which uses "cost", "rows",
# "materialized", "subqueries" and the aggregation-chain names instead.
_MYSQL_V1_ONLY_KEYS = frozenset((
    "cost_info", "rows_examined_per_scan", "rows_produced_per_join",
    "ordering_operation", "grouping_operation", "windowing", "buffer_result",
    "materialized_from_subquery", "sharing_temporary_table_with",
    "attached_subqueries", "select_list_subqueries", "having_subqueries",
    "optimized_away_subqueries", "order_by_subqueries", "group_by_subqueries",
    "update_value_subqueries", "insert_values_subqueries",
    "insert_update_subqueries", "intersect_result", "except_result",
    "unary_result", "using_temporary_table",
))

_MAX_WRAPPER_DEPTH = 16


class _NormContext(object):
    """Plan-wide facts for the query_block normalizer.

    ``timed``: the plan carries elapsed times. MariaDB ANALYZE writes
    ``r_table_time_ms`` per table and ``r_total_time_ms`` per query block or
    filesort only when timing was collected; EXPLAIN, SHOW EXPLAIN, SHOW
    ANALYZE (counters only) and MySQL format version 1 carry none.
    ``rows``: the plan carries row counters (``r_rows`` / ``r_loops``).
    ``v1``: MySQL explain_json_format_version=1.
    ``select_ms``: what the operators of the select being normalized may
    take: its r_total_time_ms minus its subqueries' (0 when not reported);
    the ceiling for :func:`_fit_overlaps`.
    ``subquery_ms``: the subqueries' total time in that select, which a
    filesort may also contain (HAVING, or the WHERE of a table sorted before
    the join, is evaluated inside filesort()).
    """

    def __init__(self, timed=True, rows=True, v1=False):
        self.timed = timed
        self.rows = rows
        self.v1 = v1
        self.select_ms = 0.0
        self.subquery_ms = 0.0


def _contains_key(data, keys, _depth=0):
    """True when any dict in *data* has one of *keys* (ignores
    ``query_optimization``, MariaDB's optimizer-time summary)."""
    if _depth > 400:
        return False
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "query_optimization":
                continue
            if key in keys:
                return True
            if isinstance(value, (dict, list)) and _contains_key(value, keys, _depth + 1):
                return True
        return False
    if isinstance(data, list):
        return any(_contains_key(v, keys, _depth + 1) for v in data if isinstance(v, (dict, list)))
    return False


def _ms_total(node):
    """Total elapsed ms of a normalized node (0 when not measured)."""
    if not node:
        return 0.0
    return float(node.get("actual_last_row_ms") or 0) * (node.get("actual_loops") or 1)


def _number_text(value):
    """A number written as text ("100.00", MySQL format 1 ``filtered``) as a
    float; anything else unchanged."""
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return value


def _first_number(*values):
    """The first value that is a number, as a float; None when there is none.

    Counters MariaDB prints as null (never executed) or leaves out stay
    unknown instead of becoming a measured 0."""
    for value in values:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return None


def _sort_merge_passes(filesort):
    """``(total merge passes, approximate)`` of a MariaDB ANALYZE filesort;
    ``(None, False)`` when unknown.

    Filesort_tracker::print_json_members (sql/sql_analyze_stmt.cc) prints
    ``r_sort_passes`` only when the total is nonzero, as the total divided
    by r_loops and rounded, so the total is about r_sort_passes x r_loops
    (at least 1). filesort.cc counts each pass with Sort_merge_passes. A
    sort that ran (r_loops) without it sorted in memory. EXPLAIN without
    ANALYZE: unknown.
    """
    loops = _first_number(filesort.get("r_loops"))
    passes = _first_number(filesort.get("r_sort_passes"))
    if passes is not None:
        return max(passes * (loops or 1), 1.0), bool(loops and loops > 1)
    return (0.0 if loops else None), False


def _add_ms(node, ms):
    """Add *ms* (total across loops, may be negative) to a normalized node's
    elapsed time, which is stored per loop."""
    if not node or not ms:
        return
    loops = node.get("actual_loops") or 1
    node["actual_last_row_ms"] = float(node.get("actual_last_row_ms") or 0) + float(ms) / loops


def _fit_overlaps(nodes, ceiling_ms, extra_ms=0.0):
    """Clamp sibling totals that may count an overlap twice.

    A sort (filesort time + its input's time) and a materialized table (its
    own time + the fill) are sums whose parts may overlap: the filesort span
    holds the reads of the table it sorts and any subquery in its condition,
    and the fill writes through the table's timed handler. Each keeps that
    removable amount in ``_overlap_ms``. When the siblings add up to more
    than the select's operators may take (``_NormContext.select_ms``), the
    excess is removed from those nodes, in input order, never more than
    their ``_overlap_ms``. This clamps; it does not scale, so measured table
    times are never changed. *extra_ms* is sibling time held outside the
    nodes (join-buffer work of the joins over them).
    """
    if not ceiling_ms:
        return
    excess = sum(_ms_total(n) for n in nodes) + extra_ms - ceiling_ms
    for node in nodes:
        if excess <= 0:
            break
        cut = min(float(node.get("_overlap_ms") or 0), excess)
        if cut > 0:
            _add_ms(node, -cut)
            node["_overlap_ms"] -= cut
            excess -= cut


def _message_node(message):
    """A select that reads no table: MariaDB {"table": {"message"}} and MySQL
    format-1 message_ctx ("No tables used", "Impossible WHERE", "Select tables
    optimized away", ...). It carries the message and no measurements."""
    return {
        "operation": str(message),
        "access_type": "message",
        "actual_last_row_ms": None,
        "actual_loops": 1,
        "actual_rows": None,
        "rows_measured": False,
        "estimated_rows": None,
        "inputs": [],
    }


def _attach_materialized(node, holder, ctx):
    """Turn *node* into a Materialize node over the derived/semijoin query
    block stored on *holder* (MariaDB "materialized", MySQL format-1
    "materialized_from_subquery")."""
    if not isinstance(holder, dict) or node.get("inputs"):
        return node
    mat = holder.get("materialized") or holder.get("materialized_from_subquery")
    if isinstance(mat, dict) and isinstance(mat.get("query_block"), dict):
        _materialize_over(node, mat["query_block"], ctx)
    return node


def _materialize_over(node, qb, ctx):
    """Make table *node* a Materialize node over select *qb*.

    The table's own time excludes the fill, which runs before the table is
    read (JOIN_TAB::preread_init), so the node's total is its own time plus
    the child select's elapsed time. The fill's row writes may also hit the
    table's timed handler, so up to the table's own time can be counted
    twice; that is the node's ``_overlap_ms`` (see :func:`_fit_overlaps`).
    """
    child = _normalize_mariadb_query_block(qb, ctx)
    if not child:
        return node
    own_ms = _ms_total(node)
    node["operation"] = "Materialize"
    node["access_type"] = "materialize"
    node["inputs"] = [child]
    node["_table_ms"] = own_ms
    node["_overlap_ms"] = own_ms
    # The child select's top carries its r_total_time_ms when reported.
    _add_ms(node, _ms_total(child))
    return node


def _normalize_mariadb_table(tbl, ctx=None):
    """Convert a MariaDB / MySQL format-1 ``table`` object into a
    MySQL-compatible node dict."""
    ctx = ctx or _NormContext()
    table_name = tbl.get("table_name") or ""
    if not table_name and isinstance(tbl.get("message"), str):
        node = _message_node(tbl["message"])
        attached = _subquery_blocks(tbl.get("attached_subqueries"), ctx)
        if attached:
            node["inputs_from_subqueries"] = attached
        return _attach_materialized(node, tbl, ctx)
    access_type_raw = (tbl.get("access_type") or "").upper()
    key = tbl.get("key") or ""
    using_index = bool(tbl.get("using_index"))
    condition = tbl.get("attached_condition") or ""
    # Preserve optimizer-switch evidence that MariaDB exposes on the table node
    # so _detect_optimizer_switches() can report it after normalization.
    mariadb_index_merge = tbl.get("index_merge") or {}
    has_rowid_filter = bool(tbl.get("rowid_filter"))
    mrr_type = tbl.get("mrr_type") or ""
    has_pushed_index_cond = bool(tbl.get("index_condition") or tbl.get("index_condition_bka"))

    r_table_time = tbl.get("r_table_time_ms") or 0
    r_other_time = tbl.get("r_other_time_ms") or 0
    total_ms = r_table_time + r_other_time

    # ANALYZE counters (sql/sql_explain.cc Explain_table_access::print_explain_json,
    # sql/sql_analyze_stmt.h Table_access_tracker): r_loops is the number of
    # scans of this table, r_rows the average rows read per scan (before the
    # attached condition), printed as null when the table was never scanned
    # (r_loops 0, e.g. a const table read during optimization). A null is not
    # a measured zero: keep it unknown.
    r_rows = tbl.get("r_rows")
    # r_loops is measured, 0 included (never scanned during execution). The
    # "loops" member is the optimizer's estimate (POSITION::loops, printed
    # from 11.0.1, MDEV-30032), kept apart as estimated_loops.
    measured_loops = _first_number(tbl.get("r_loops"))
    r_loops = measured_loops or 1
    # Rows per scan that pass the attached condition: r_filtered is
    # r_rows_after_where / r_rows (Table_access_tracker, printed by
    # Explain_table_access::print_explain_json); r_rows counts rows before it
    # (evaluate_join_record, sql_select.cc). Null when never scanned.
    r_filtered = _first_number(tbl.get("r_filtered"))
    rows_returned = (float(r_rows) * r_filtered / 100.0
                     if r_rows is not None and r_filtered is not None else None)
    est_filtered = _first_number(_number_text(tbl.get("filtered")))

    # MariaDB r_table_time_ms is TOTAL across all loops.  parse_node()
    # multiplies actual_last_row_ms * actual_loops, so store per-loop time.
    per_loop_ms = total_ms / r_loops if r_loops > 0 else total_ms
    est_rows = tbl.get("rows")
    if est_rows is None:
        est_rows = tbl.get("rows_examined_per_scan")  # MySQL format version 1
    cost = tbl.get("cost")

    operation = _mariadb_access_type_to_operation(access_type_raw, table_name, key, using_index)

    # Map MariaDB access_type to MySQL's internal access_type categories
    mysql_access_type = "table"  # default for ALL
    if access_type_raw in ("EQ_REF", "REF", "REF_OR_NULL", "CONST", "SYSTEM"):
        mysql_access_type = "ref"
    elif access_type_raw == "RANGE":
        mysql_access_type = "range"
    elif access_type_raw == "INDEX":
        mysql_access_type = "index"
    elif access_type_raw in ("INDEX_DISTANCE", "KNN_SCAN"):
        mysql_access_type = access_type_raw.lower()
    elif access_type_raw in ("UNIQUE_SUBQUERY", "INDEX_SUBQUERY"):
        mysql_access_type = "ref"
    elif access_type_raw == "FULLTEXT":
        mysql_access_type = "fulltext"
    elif access_type_raw == "INDEX_MERGE":
        # MariaDB's own access_type for index_merge. Use a MySQL-compatible marker
        # ("rowid_union" / "rowid_intersection" / "rowid_sort_union") so both
        # engines go through the same index_merge detection branch.
        if "sort_intersect" in mariadb_index_merge:
            mysql_access_type = "rowid_sort_intersection"
            operation = "Intersect rows sorted by row ID on {}".format(table_name) if table_name else "Sort intersect index merge"
        elif "intersect" in mariadb_index_merge:
            mysql_access_type = "rowid_intersection"
            operation = "Intersect rows sorted by row ID on {}".format(table_name) if table_name else "Intersect index merge"
        elif "sort_union" in mariadb_index_merge:
            mysql_access_type = "rowid_sort_union"
            operation = "Deduplicate rows sorted by row ID on {}".format(table_name) if table_name else "Sort union index merge"
        else:
            mysql_access_type = "rowid_union"
            operation = "Deduplicate rows sorted by row ID on {}".format(table_name) if table_name else "Union index merge"

    node = {
        "operation": operation,
        "table_name": table_name,
        "index_name": key,
        "access_type": mysql_access_type,
        "actual_rows": float(r_rows) if r_rows is not None else None,
        "rows_measured": r_rows is not None,
        "rows_returned": rows_returned,
        "actual_last_row_ms": per_loop_ms,
        "estimated_rows": float(est_rows) if est_rows is not None else None,
        "estimated_rows_out": (float(est_rows) * est_filtered / 100.0
                               if est_rows is not None and est_filtered is not None else None),
        "estimated_loops": _first_number(tbl.get("loops")),
        "estimated_total_cost": float(cost) if cost is not None else None,
        "condition": condition,
        "covering": using_index,
        "schema_name": "",
        "inputs": [],
        # Optimizer-switch evidence preserved for _detect_optimizer_switches.
        # mariadb_index_merge carries the variant name (union/sort_union/intersect/sort_intersect);
        # using_rowid_filter signals MariaDB's rowid_filter pruning;
        # using_mrr signals Multi-Range Read on the range access.
        "mariadb_index_merge": mariadb_index_merge,
        "using_rowid_filter": has_rowid_filter,
        "using_mrr": bool(mrr_type),
        "pushed_index_condition": has_pushed_index_cond,
    }

    if measured_loops is not None:
        node["actual_loops"] = int(measured_loops)
    # WHERE subqueries attached to a MySQL format-1 table; derived tables and
    # materialized semijoins (MariaDB "materialized", MySQL format-1
    # "materialized_from_subquery").
    attached = _subquery_blocks(tbl.get("attached_subqueries"), ctx)
    if attached:
        node["inputs_from_subqueries"] = attached
    return _attach_materialized(node, tbl, ctx)


def _normalize_join_entry(entry, ctx, _depth=0):
    """Normalize one ``nested_loop`` element (or a wrapper's content)."""
    if not isinstance(entry, dict) or _depth > _MAX_WRAPPER_DEPTH:
        return None
    if isinstance(entry.get("table"), dict):
        return _normalize_mariadb_table(entry["table"], ctx)
    if "read_sorted_file" in entry:
        return _normalize_mariadb_read_sorted_file(entry["read_sorted_file"], ctx)
    if isinstance(entry.get("block-nl-join"), dict):
        # MariaDB wraps the inner side of a join-buffer join here. The inner
        # "table" can be reached via a classic BNL, BNLH (hash), BKA or BKAH
        # depending on optimizer_switch (join_cache_* / outer_join_with_cache).
        bnl_wrapper = entry["block-nl-join"]
        node = _normalize_join_entry(bnl_wrapper, ctx, _depth + 1)
        if not node:
            return None
        join_type = (bnl_wrapper.get("join_type") or "").upper()
        buffer_type = bnl_wrapper.get("buffer_type") or ""
        # Map MariaDB join_type in {BNL, BNLH, BKA, BKAH} to the MySQL
        # semantics that _detect_optimizer_switches already understands.
        if "BNLH" in join_type or "hash" in (buffer_type or "").lower():
            node["join_algorithm"] = "hash"
            node["using_join_buffer"] = "Block Nested Loop (hash)"
        elif join_type.startswith("BKA"):
            node["join_algorithm"] = "batch_key_access"
            node["using_join_buffer"] = "Batched Key Access"
        else:
            node["using_join_buffer"] = "Block Nested Loop"
        node["mariadb_block_nl_join"] = {
            "join_type": join_type,
            "buffer_type": buffer_type,
            "buffer_size": bnl_wrapper.get("buffer_size") or "",
            # One per row put in the join buffer, summed over refills
            # (jbuf_loops_tracker->on_scan_init in sub_select_cache,
            # sql/sql_select.cc; printed since MDEV-30806, 10.6.13).
            "r_loops": _first_number(bnl_wrapper.get("r_loops")),
        }
        # Preserve the BNL wrapper's attached_condition (the real ON
        # predicate) so the advisor's non-sargable detection rule can
        # see it. Without this, the condition is lost in the
        # normalized tree and any CONCAT/CAST/LOWER join key goes
        # undetected on MariaDB.
        wrapper_cond = bnl_wrapper.get("attached_condition") or ""
        if wrapper_cond and not node.get("condition"):
            node["condition"] = wrapper_cond
        # Join-buffer work (JOIN_CACHE::join_matching_records, shared by BNL,
        # BNLH, BKA and BKAH): unpacking buffered outer rows plus the untimed
        # work after each unpack, such as the join condition. It is disjoint
        # from the table's own times, cumulative over loops, and belongs to
        # the join this table is the inner side of
        # (_normalize_mariadb_nested_loop). Caveats: the block's
        # r_other_time_ms also holds untimed downstream work on matches
        # (later tables, sending rows), and for BNLH/BKAH the hash lookup is
        # split between the inner table and the block.
        jbuf_ms = (float(bnl_wrapper.get("r_unpack_time_ms") or 0)
                   + float(bnl_wrapper.get("r_other_time_ms") or 0))
        if jbuf_ms:
            node["_jbuf_ms"] = float(node.get("_jbuf_ms") or 0) + jbuf_ms
        # Explain_table_access closes "table" before the join-buffer members,
        # so a derived table's "materialized" lands on this wrapper.
        return _attach_materialized(node, bnl_wrapper, ctx)
    if isinstance(entry.get("range-checked-for-each-record"), dict):
        # MariaDB emits this when the optimizer decided at plan time that
        # a single access method wasn't stable across outer rows — so it
        # re-picks per outer row between a full scan, an index_merge, or
        # one of several named ranges. Verified in
        # sql/sql_explain.cc:3111 (Explain_range_checked_fer::print_json).
        # The wrapper contains the candidate "keys" and an optional
        # "table" child with the default access; surface it so advisor /
        # UI can flag the "re-decide per outer row" cost.
        rcf = entry["range-checked-for-each-record"]
        node = _normalize_join_entry(rcf, ctx, _depth + 1)
        if not node:
            return None
        node["mariadb_range_checked"] = {
            "keys": list(rcf.get("keys") or []),
            "r_keys": rcf.get("r_keys") or {},
        }
        # Force the access_type signal so advisor rules that key on
        # "this plan re-decides per row" can match it.
        node["range_checked_per_record"] = True
        return _attach_materialized(node, rcf, ctx)
    if isinstance(entry.get("full-scan-on-null_key"), dict):
        wrapper = entry["full-scan-on-null_key"]
        node = _normalize_join_entry(wrapper, ctx, _depth + 1)
        return _attach_materialized(node, wrapper, ctx) if node else None
    if "duplicates_removal" in entry:
        # DuplicateWeedout semijoin range: a list in MariaDB
        # (Explain_basic_join::print_explain_json_interns), an object in
        # MySQL format 1 (duplication_weedout_ctx).
        removal = entry["duplicates_removal"]
        if isinstance(removal, list):
            inner = _normalize_mariadb_nested_loop(removal, ctx)
        else:
            inner = _normalize_block(removal, ctx)
        return _weedout_node(inner) if inner else None
    for key, operation in (("firstmatch", "FirstMatch semijoin"),
                           ("loosescan", "LooseScan semijoin")):
        if isinstance(entry.get(key), list):
            inner = _normalize_mariadb_nested_loop(entry[key], ctx)
            if not inner:
                return None
            return {
                "operation": operation,
                "access_type": "semijoin",
                "actual_last_row_ms": inner.get("actual_last_row_ms") or 0,
                "actual_loops": inner.get("actual_loops", 1),
                # No counter of its own: the semi-join range's output is
                # not reported.
                "actual_rows": None,
                "rows_measured": False,
                "inputs": [inner],
            }
    if isinstance(entry.get("nested_loop"), list):
        return _normalize_mariadb_nested_loop(entry["nested_loop"], ctx)
    # An unknown wrapper: keep whatever table it holds rather than drop it.
    for value in entry.values():
        if isinstance(value, dict):
            node = _normalize_join_entry(value, ctx, _depth + 1)
            if node:
                return node
    return None


def _entry_in_loops(entry, _depth=0):
    """Rows that reached one member of a MariaDB join, or None.

    MariaDB calls sub_select() for a table once per row of the join before
    it (including null-complemented outer-join rows), and each call counts
    one r_scans, printed as the table's r_loops (sql/sql_select.cc
    sub_select; Table_access_tracker). A table under a join buffer is read
    once per buffer refill instead; there each incoming row counts one
    jbuf_loops_tracker loop, printed as the block-nl-join r_loops
    (sub_select_cache; Explain_table_access::print_explain_json, since
    MDEV-30806, 10.6.13). A wrapper's first table is the member's entry.
    """
    if not isinstance(entry, dict) or _depth > _MAX_WRAPPER_DEPTH:
        return None
    if isinstance(entry.get("block-nl-join"), dict):
        return _first_number(entry["block-nl-join"].get("r_loops"))
    if isinstance(entry.get("table"), dict):
        return _first_number(entry["table"].get("r_loops"))
    for key in ("range-checked-for-each-record", "full-scan-on-null_key"):
        if isinstance(entry.get(key), dict):
            return _entry_in_loops(entry[key], _depth + 1)
    for key in ("duplicates_removal", "firstmatch", "loosescan", "nested_loop"):
        value = entry.get(key)
        if isinstance(value, list) and value:
            return _entry_in_loops(value[0], _depth + 1)
        if isinstance(value, dict):
            return _entry_in_loops(value, _depth + 1)
    return None


def _weedout_node(inner):
    return {
        "operation": "Remove duplicates using temporary table (weedout)",
        "access_type": "weedout",
        "actual_last_row_ms": inner.get("actual_last_row_ms") or 0,
        "actual_loops": inner.get("actual_loops", 1),
        # The weedout prints no counter, and removing duplicates means its
        # output is not its input's: unknown.
        "actual_rows": None,
        "rows_measured": False,
        "inputs": [inner],
    }


def _normalize_mariadb_nested_loop(nested_loop, ctx=None):
    """Convert MariaDB nested_loop array into a MySQL-compatible tree.

    MariaDB stores the join as a flat array: [table1, table2, ...].
    MySQL stores it as nested: {operation: "Nested loop", inputs: [outer, inner]}.
    We fold the flat list into a left-deep nested tree — ((t1 NL t2) NL t3) —
    to match MySQL's outer-vs-inner ordering.

    Entries can be ``{"table": {...}}``, ``{"read_sorted_file": {...}}``, or
    other wrapper objects (see :func:`_normalize_join_entry`).
    """
    if not nested_loop or not isinstance(nested_loop, list):
        return None
    ctx = ctx or _NormContext()
    table_nodes = []
    # Rows that reached each member (_entry_in_loops), in member order.
    reached = []
    for entry in nested_loop:
        node = _normalize_join_entry(entry, ctx)
        if node:
            table_nodes.append(node)
            reached.append(_entry_in_loops(entry))

    if not table_nodes:
        return None
    # Join-buffer time goes to the join whose inner side the buffered table
    # is. A buffered first entry joins tables outside this list (a semi-join
    # range); it keeps the time itself, inside that outer join's input.
    jbuf = [float(n.pop("_jbuf_ms", 0) or 0) for n in table_nodes]
    if jbuf[0]:
        _add_ms(table_nodes[0], jbuf[0])
        jbuf[0] = 0.0
    _fit_overlaps(table_nodes, ctx.select_ms, sum(jbuf))
    if len(table_nodes) == 1:
        return table_nodes[0]

    # Fold into a left-deep tree: ((t1 NL t2) NL t3) NL t4...
    result = table_nodes[0]
    for i in range(1, len(table_nodes)):
        inner = table_nodes[i]
        join_node = {
            "operation": "Nested loop inner join",
            "access_type": "join",
            "join_algorithm": "nested_loop",
            # The flat MariaDB array does not identify logical join semantics.
            # Do not use the synthetic operation label as evidence.
            "join_type": "unknown",
            # Table times are disjoint, so a join prefix spans its inputs plus
            # its join-buffer work. The select's top node takes
            # r_total_time_ms instead (_normalize_mariadb_query_block).
            "actual_last_row_ms": _ms_total(result) + _ms_total(inner) + jbuf[i],
            "actual_loops": 1,
            # MariaDB has no counter on the join itself. The rows this join
            # returns are the rows that reached the next member: its r_loops,
            # or block-nl-join r_loops when it uses a join buffer
            # (_entry_in_loops), totals over every run of the select. The
            # last join of the list has no next member and is not measured.
            "actual_rows": reached[i + 1] if i + 1 < len(reached) else None,
            "inputs": [result, inner],
        }
        result = join_node

    return result


def _mariadb_sort_key_to_fields(sort_key):
    """Split MariaDB's ``sort_key`` string into a MySQL-style sort_fields list.

    MariaDB EXPLAIN FORMAT=JSON emits a single ``sort_key`` member: a
    comma-separated string of the ORDER BY items with a lowercase " desc"
    appended for descending columns, order preserved
    (sql/sql_explain.cc, Explain_aggr_filesort::print_json_members). MySQL's
    ``sort_fields`` is instead a JSON array with an uppercase " DESC" suffix.
    Normalize MariaDB's form into the same list shape (uppercased DESC) so the
    index advisor has one representation to read for both engines.
    """
    if not sort_key or not isinstance(sort_key, str):
        return []
    fields = []
    for part in sort_key.split(","):
        part = part.strip()
        if not part:
            continue
        # Normalize a trailing "desc"/"DESC" direction token to uppercase.
        if re.search(r"\bdesc$", part, re.IGNORECASE):
            part = re.sub(r"\s+desc$", " DESC", part, flags=re.IGNORECASE)
        elif re.search(r"\basc$", part, re.IGNORECASE):
            part = re.sub(r"\s+asc$", "", part, flags=re.IGNORECASE)
        fields.append(part)
    return fields


def _normalize_mariadb_read_sorted_file(rsf, ctx=None):
    """Convert MariaDB read_sorted_file into a Sort node.

    Structure: ``read_sorted_file: { r_rows, filesort: { table: {...} } }``
    Used when MariaDB reads a sorted temp file (e.g. ORDER BY ... LIMIT).
    The filesort may also wrap block-nl-join / range-checked wrappers around
    the table (Explain_table_access::print_json opens them inside it).
    """
    if not isinstance(rsf, dict):
        return None
    filesort = rsf.get("filesort")
    if not filesort or not isinstance(filesort, dict):
        return None
    ctx = ctx or _NormContext()

    if isinstance(filesort.get("nested_loop"), list):
        child = _normalize_mariadb_nested_loop(filesort["nested_loop"], ctx)
    else:
        child = _normalize_join_entry(filesort, ctx)

    sort_key = filesort.get("sort_key") or ""
    r_time = float(filesort.get("r_total_time_ms") or 0)
    # Filesort_tracker::print_json_members: r_output_rows per loop, null when
    # the sort never ran; read_sorted_file r_rows: rows read back per scan.
    r_output_rows = _first_number(filesort.get("r_output_rows"), rsf.get("r_rows"))

    # The filesort time covers reading the table and sorting, with the
    # table's WHERE (and any subquery in it); the table's own time covers
    # those reads plus reading the sorted rows back. The overlap is unknown:
    # the true total lies between max(filesort, table) and filesort + table
    # (plus any materialization under the table). Take the sum, and let
    # _fit_overlaps give back up to min(filesort, table + subqueries) when
    # the select's r_total_time_ms says it counts twice.
    child_ms = _ms_total(child)
    table_ms = float(child.get("_table_ms", child_ms)) if child else 0.0
    node = {
        "operation": "Sort: {}".format(sort_key) if sort_key else "Sort",
        "access_type": "sort",
        "actual_last_row_ms": 0.0,
        "actual_loops": filesort.get("r_loops") or 1,
        "actual_rows": r_output_rows,
        "rows_measured": r_output_rows is not None,
        "sort_merge_passes": _sort_merge_passes(filesort)[0],
        "sort_merge_passes_approx": _sort_merge_passes(filesort)[1],
        "sort_fields": _mariadb_sort_key_to_fields(sort_key),
        "inputs": [child] if child else [],
        "_overlap_ms": min(r_time, table_ms + ctx.subquery_ms),
    }
    _add_ms(node, r_time + child_ms)
    return node


def _normalize_mariadb_filesort(filesort, ctx=None):
    """Convert a MariaDB aggregation-chain ``filesort`` into a Sort node.

    Its content is the rest of the chain: usually a ``temporary_table``
    (Using temporary; Using filesort), which the Sort represents, holding a
    ``nested_loop`` or another ``filesort`` (ORDER BY over GROUP BY).
    """
    ctx = ctx or _NormContext()
    child = _normalize_block(filesort, ctx)

    sort_key = filesort.get("sort_key") or ""
    r_time = filesort.get("r_total_time_ms") or 0
    r_output_rows = _first_number(filesort.get("r_output_rows"))

    node = {
        "operation": "Sort: {}".format(sort_key) if sort_key else "Sort",
        "access_type": "sort",
        "actual_last_row_ms": 0.0,
        "actual_loops": filesort.get("r_loops") or 1,
        "actual_rows": r_output_rows,
        "rows_measured": r_output_rows is not None,
        "sort_merge_passes": _sort_merge_passes(filesort)[0],
        "sort_merge_passes_approx": _sort_merge_passes(filesort)[1],
        "sort_fields": _mariadb_sort_key_to_fields(sort_key),
        "inputs": [child] if child else [],
        # HAVING over the grouped rows is the filesort's condition, so a
        # subquery in it runs inside the sort's time.
        "_overlap_ms": min(float(r_time), ctx.subquery_ms),
    }
    # The sort reads an untimed temporary table filled by its input before
    # it starts, so the two add up. At the top of a select the node takes
    # the select's r_total_time_ms instead (_normalize_mariadb_query_block).
    _add_ms(node, float(r_time) + _ms_total(child))
    _fit_overlaps([node], ctx.select_ms)
    return node


def _subquery_entry(entry, ctx, _depth=0):
    """Normalize one subquery list item.

    MariaDB: ``{"query_block"}``, optionally inside ``subquery_cache`` and/or
    ``materialization`` (the cache object opens first) or the pre-10.6
    ``expression_cache``. MySQL format 1 (subquery_ctx::format_body):
    ``{dependent, cacheable, query_block}``; a materialized subquery as
    ``{"table": {..., "materialized_from_subquery": {"query_block"}}}``; or a
    temporary table followed by its ``query_block``.
    """
    if not isinstance(entry, dict) or _depth > _MAX_WRAPPER_DEPTH:
        return None
    tbl, qb = entry.get("table"), entry.get("query_block")
    if isinstance(tbl, dict):
        node = _normalize_mariadb_table(tbl, ctx)
        if isinstance(qb, dict) and not node.get("inputs"):
            _materialize_over(node, qb, ctx)
        return node
    if isinstance(qb, dict):
        return _normalize_mariadb_query_block(qb, ctx)
    for value in entry.values():
        if isinstance(value, dict):
            node = _subquery_entry(value, ctx, _depth + 1)
            if node:
                return node
    return None


def _subquery_blocks(entries, ctx=None):
    """Normalize a subquery list (see :func:`_subquery_entry`)."""
    ctx = ctx or _NormContext()
    out = []
    for entry in entries if isinstance(entries, list) else []:
        node = _subquery_entry(entry, ctx)
        if node:
            out.append(node)
    return out


def _gather_subqueries(obj, ctx, _depth=0):
    """Subqueries of one select: the lists on its query_block and on the
    wrappers between the query_block and its join (MariaDB prints a select's
    "subqueries" next to its innermost "nested_loop"; MySQL format 1 prints
    HAVING/ORDER BY/GROUP BY lists inside the sort context)."""
    if not isinstance(obj, dict) or _depth > _MAX_WRAPPER_DEPTH:
        return []
    out = []
    for key in _SUBQUERY_LIST_KEYS:
        out.extend(_subquery_blocks(obj.get(key), ctx))
    for key in _SELECT_WRAPPER_KEYS:
        inner = obj.get(key)
        if isinstance(inner, dict):
            out.extend(_gather_subqueries(inner, ctx, _depth + 1))
    return out


def _setop_operation(key, default, result, blocks):
    """Name a set operation from what the writer reports.

    MariaDB writes UNION, INTERSECT and EXCEPT as "union_result"; members
    after the first carry "operation" (Explain_select::add_linkage) and the
    temporary table is "<union..>", "<intersect..>", "<except..>" or, when
    mixed, "<unit..>" (Explain_union::make_union_table_name). MySQL format 1
    marks the recursive member of a recursive CTE with "recursive": true.
    """
    if key != "union_result":
        return default
    if any(b.get("recursive") is True for b in blocks):
        return "Recursive union"
    name = str(result.get("table_name") or "")
    if name.startswith("<intersect"):
        return "Intersect"
    if name.startswith("<except"):
        return "Except"
    ops = sorted(set(str(b.get("operation") or "").upper() for b in blocks[1:]) - {""})
    if ops == ["INTERSECT"]:
        return "Intersect"
    if ops == ["EXCEPT"]:
        return "Except"
    if len(ops) > 1 or name.startswith("<unit"):
        return "Set operation ({})".format(", ".join(ops)) if ops else "Set operation"
    return default


def _normalize_setop(result, key, default, ctx, qb_time, qb_loops):
    specs = result.get("query_specifications")
    blocks, children = [], []
    for spec in specs if isinstance(specs, list) else []:
        qb = spec.get("query_block") if isinstance(spec, dict) else None
        if isinstance(qb, dict):
            blocks.append(qb)
            child = _normalize_mariadb_query_block(qb, ctx)
            if child:
                children.append(child)
    table_name = result.get("table_name") or ""
    if not children:
        if isinstance(result.get("message"), str):
            # MariaDB prints only a message for a unit pushed to an engine.
            node = _message_node(result["message"])
            node["table_name"] = table_name
            return node
        return None
    # The union query_block often lacks r_total_time_ms; use the members'.
    union_time = qb_time or sum(_ms_total(c) for c in children)
    loops = qb_loops
    if table_name:
        # Explain_union::print_explain_json_regular: with a result table,
        # r_loops/r_rows are the scans of that table by the fake select and
        # the rows read per scan (fake_select_lex_tracker, attached to its
        # join_tab in sql_select.cc), after INTERSECT/EXCEPT removed rows
        # from it (select_unit::send_data/send_eof in sql_union.cc). So they
        # are the set operation's measured result. Null (never read, or a
        # recursive CTE's working table) stays unknown; summing the members
        # would ignore deduplication, INTERSECT and EXCEPT. Rows skipped by
        # an OFFSET on the whole unit are read here and dropped when sent
        # (select_result_sink::send_data_with_check, sql/sql_class.cc), and
        # the plan does not show the OFFSET.
        rows = _first_number(result.get("r_rows"))
        if result.get("r_loops"):
            loops = result["r_loops"]
    else:
        # UNION ALL without a result table streams member rows to the client
        # (select_union_direct), which applies a LIMIT/OFFSET on the whole
        # unit there (send_data, sql/sql_union.cc). The plan does not show
        # that limit (union_needs_tmp_table, sql/sql_lex.cc, needs no table
        # for it), and a table member's r_rows counts rows before its WHERE,
        # so the members' rows do not give the output: unknown.
        rows = None
    node = {
        "operation": _setop_operation(key, default, result, blocks),
        "access_type": "union",
        # The set operation's result table (<union1,2>, <intersect1,2>, ...).
        "table_name": table_name,
        "actual_last_row_ms": 0.0,
        "actual_loops": loops,
        "actual_rows": rows,
        "inputs": children,
    }
    # qb_time and the members' times are totals across loops.
    _add_ms(node, union_time)
    return node


def _wrapper_node(operation, access_type, child, top, qb_time, **extra):
    """A node for an aggregation-chain wrapper. At the top of a query block it
    takes the block's elapsed time, like the join it wraps would; nested, it
    spans its input."""
    spans = bool(top and qb_time)
    node = {
        "operation": operation,
        "access_type": access_type,
        "actual_last_row_ms": float(qb_time) if spans else _ms_total(child),
        "actual_loops": 1,
        "actual_rows": None,
        "rows_measured": False,
        "inputs": [child] if child else [],
    }
    node.update(extra)
    return node


def _normalize_block(obj, ctx, top=False, qb_time=0, qb_loops=1):
    """Normalize a query_block body, or one wrapper inside it, into a node.

    *top* is True for the query_block itself; MariaDB's elapsed time is
    reported there (r_total_time_ms) and assigned to the node that spans the
    whole select. Subqueries are attached by the caller.
    """
    if not isinstance(obj, dict):
        return None

    for key, default in _SETOP_KEYS:
        if isinstance(obj.get(key), dict):
            return _normalize_setop(obj[key], key, default, ctx, qb_time if top else 0, qb_loops)

    # MariaDB aggregation chain (Explain_select::print_explain_json).
    if isinstance(obj.get("filesort"), dict):
        node = _normalize_mariadb_filesort(obj["filesort"], ctx)
        # The sort node's own time is only the sort; at the top it spans the
        # whole query block.
        if top and node.get("inputs"):
            _propagate_mariadb_time(node, qb_time, qb_loops)
        return node
    wfc = obj.get("window_functions_computation")
    if isinstance(wfc, dict):
        child = _normalize_block(wfc, ctx)
        # Window sorts are overhead inside this node. They sort the untimed
        # temporary table their input filled first, so the two add up.
        sort_time = 0.0
        for s in wfc.get("sorts") or []:
            fs = s.get("filesort") if isinstance(s, dict) else None
            if isinstance(fs, dict):
                sort_time += fs.get("r_total_time_ms") or 0
        node = {
            "operation": "Window functions",
            "access_type": "sort",
            "actual_last_row_ms": 0.0,
            "actual_loops": qb_loops if top else 1,
            # Window functions return one row per input row.
            "actual_rows": _first_number((child or {}).get("actual_rows")),
            "inputs": [child] if child else [],
        }
        if top and qb_time:
            _add_ms(node, qb_time)
        else:
            _add_ms(node, sort_time + _ms_total(child))
        return node
    temp = obj.get("temporary_table")
    if isinstance(temp, dict):
        child = _normalize_block(temp, ctx)
        if not top:
            # Inside a filesort / window computation the enclosing node
            # already stands for "Using temporary".
            return child
        # "Using temporary" without a sort (DISTINCT, GROUP BY ... ORDER BY
        # NULL): MySQL v2 shows the same step as a materialize node.
        return _wrapper_node("Temporary table", "materialize", child, top, qb_time)
    dup = obj.get("duplicate_removal")
    if isinstance(dup, dict):
        child = _normalize_block(dup, ctx)
        return _wrapper_node("Remove duplicates", "remove_duplicates", child, top, qb_time)

    # MySQL format 1 sort contexts (sort_ctx / window_ctx).
    for key in ("ordering_operation", "grouping_operation", "duplicates_removal",
                "buffer_result", "windowing"):
        inner = obj.get(key)
        if not isinstance(inner, dict):
            continue
        child = _normalize_block(inner, ctx)
        if key == "grouping_operation":
            return {
                "operation": "Group",
                "access_type": "group",
                "actual_last_row_ms": float(inner.get("r_total_time_ms") or 0),
                "actual_loops": inner.get("r_loops") or 1,
                "actual_rows": 0.0,
                "inputs": [child] if child else [],
            }
        if not child:
            return None
        if key == "windowing":
            # window_ctx writes using_filesort while a window's object is
            # open, so it lands on windows[] entries.
            windows = inner.get("windows") if isinstance(inner.get("windows"), list) else []
            sorted_input = inner.get("using_filesort") or any(
                isinstance(w, dict) and w.get("using_filesort") for w in windows)
            return _wrapper_node("Window functions", "sort" if sorted_input else "window",
                                 child, False, 0)
        if inner.get("using_filesort"):
            return {"operation": "Sort", "access_type": "sort",
                    "actual_last_row_ms": 0.0, "actual_loops": 1,
                    "actual_rows": child.get("actual_rows") or 0.0,
                    "estimated_rows": child.get("estimated_rows"),
                    "inputs": [child]}
        if key == "duplicates_removal":
            if "using_filesort" not in inner:
                # duplication_weedout_ctx (semijoin DuplicateWeedout); DISTINCT
                # is a sort_ctx and always writes using_filesort.
                return _weedout_node(child)
            if inner.get("using_temporary_table"):
                return _wrapper_node("Temporary table with deduplication",
                                     "materialize", child, False, 0)
        return child

    nested_loop = obj.get("nested_loop")
    if isinstance(nested_loop, list) and nested_loop:
        body = _normalize_mariadb_nested_loop(nested_loop, ctx)
        if body and top:
            _propagate_mariadb_time(body, qb_time, qb_loops)
    elif isinstance(obj.get("table"), dict):
        body = _normalize_mariadb_table(obj["table"], ctx)
    else:
        body = None

    # MySQL format 1 message_ctx: the message sits on the query_block itself,
    # optionally with the derived table it refers to.
    message = obj.get("message")
    if isinstance(message, str) and message:
        node = _message_node(message)
        if body:
            node["inputs"] = [body]
        return node
    return body


def _normalize_mariadb_query_block(qb, ctx=None):
    """Convert one select (a ``query_block``) into a MySQL-compatible node,
    keeping its subqueries as ``inputs_from_subqueries``."""
    if not isinstance(qb, dict):
        return None
    ctx = ctx or _NormContext()
    qb_time = float(qb.get("r_total_time_ms") or 0)
    qb_loops = qb.get("r_loops") or 1
    outer = (ctx.select_ms, ctx.subquery_ms)
    try:
        # Subqueries first: their time bounds what this select's own
        # operators may take (_fit_overlaps). Input order is unaffected;
        # they are attached after the regular inputs below.
        subs = _gather_subqueries(qb, ctx)
        sub_ms = sum(_ms_total(s) for s in subs)
        if qb_time:
            # A block without a time (materialized semi-join) runs inside
            # the enclosing select and keeps its ceiling.
            ctx.select_ms = max(qb_time - sub_ms, 0.0)
            ctx.subquery_ms = sub_ms
        result = _normalize_block(qb, ctx, True, qb_time, qb_loops)
    finally:
        ctx.select_ms, ctx.subquery_ms = outer
    if subs:
        if not result:
            result = _message_node("Select #{}".format(qb.get("select_id", "?")))
        result.setdefault("inputs_from_subqueries", []).extend(subs)
        # A select runs its subqueries inside its own elapsed time, but not
        # inside any table's (each subquery has its own JOIN::exec).
        result["subqueries_in_total"] = True
    if result and qb_time:
        # The select's top node stands for the whole select: whatever it is
        # (join, sort, wrapper, table, Materialize), its total is the
        # block's measured r_total_time_ms, so the select's untimed work
        # (JOIN::exec setup, sending rows after the last timed call) is its
        # self time rather than lost.
        loops = result.get("actual_loops") or 1
        result["actual_last_row_ms"] = qb_time / loops
    elif subs:
        _add_ms(result, sub_ms)
    return result


def _propagate_mariadb_time(node, qb_time, qb_loops):
    """Set the root join node's actual_last_row_ms from the query_block total time.

    MariaDB provides per-table r_table_time_ms but the join node itself has no
    inherent timing; we use the query_block's r_total_time_ms.  parse_node()
    will multiply by actual_loops, so store per-loop time. Without a reported
    time (materialized semi-join) the node keeps the sum of its inputs.
    """
    if not node or not qb_time:
        return
    if node.get("access_type") in ("join", "sort", "group", "union"):
        loops = node.get("actual_loops") or qb_loops or 1
        # qb_time is already total across all qb_loops; store per-loop value
        node["actual_last_row_ms"] = qb_time / loops if loops > 0 else qb_time


def _clear_unmeasured(root, timed, rows):
    """Replace placeholder measurements with None in an estimate-only plan.

    The normalizer computes with numeric zeros; a plan that carries no
    elapsed times (EXPLAIN, SHOW ANALYZE counters, MySQL format 1) must not
    report ``actual_last_row_ms = 0.0``, or it looks measured
    (plan_matching.timing_available) and compares as a false regression.
    """
    stack = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if not timed:
            node["actual_last_row_ms"] = None
        if not rows:
            node["actual_rows"] = None
            node["rows_measured"] = False
        for key in ("inputs", "inputs_from_subqueries", "inputs_from_select_list"):
            children = node.get(key)
            if isinstance(children, list):
                stack.extend(children)


def _normalize_mariadb(data):
    """Convert a ``query_block`` plan (MariaDB ANALYZE/EXPLAIN FORMAT=JSON,
    or MySQL explain_json_format_version=1) into a MySQL-compatible tree.

    MariaDB uses a radically different JSON schema:
      - query_block.nested_loop[].table instead of operation/inputs tree
      - r_table_time_ms/r_other_time_ms instead of actual_last_row_ms
      - r_rows/rows instead of actual_rows/estimated_rows
      - attached_condition instead of condition
      - filesort/temporary_table wrappers for ORDER BY
      - materialized/query_block for subqueries and derived tables
      - union_result/query_specifications for UNION

    This function translates that format into MySQL's tree format so the
    rest of the parser works unchanged. See the section comment above for
    the structures walked.
    """
    v1 = _has_mysql_v1_keys(data)
    fmt = ("MySQL EXPLAIN FORMAT=JSON (explain_json_format_version=1)" if v1
           else "MariaDB ANALYZE/EXPLAIN FORMAT=JSON")
    qb = data.get("query_block")
    if not isinstance(qb, dict):
        raise ValueError("{} plan is missing its query_block object".format(fmt))
    ctx = _NormContext(
        timed=_contains_key(qb, ("r_table_time_ms", "r_total_time_ms")),
        rows=_contains_key(qb, ("r_rows", "r_loops")),
        v1=v1,
    )
    result = _normalize_mariadb_query_block(qb, ctx)
    if not result:
        raise ValueError(
            "Failed to normalize {} plan: its query_block has no table, join, "
            "set operation, or message".format(fmt))
    _clear_unmeasured(result, ctx.timed, ctx.rows)
    return result


def _has_mysql_v1_keys(data, _depth=0):
    """True when a query_block-style plan is MySQL explain_json_format_version=1.

    It looks for keys only opt_explain_json.cc writes (see
    _MYSQL_V1_ONLY_KEYS), or a "message" directly on a query_block (MySQL
    message_ctx; MariaDB nests messages under "table").
    """
    if _depth > 400:
        return False
    if isinstance(data, dict):
        if _MYSQL_V1_ONLY_KEYS.intersection(data):
            return True
        qb = data.get("query_block")
        if isinstance(qb, dict) and isinstance(qb.get("message"), str):
            return True
        return any(_has_mysql_v1_keys(v, _depth + 1)
                   for v in data.values() if isinstance(v, (dict, list)))
    if isinstance(data, list):
        return any(_has_mysql_v1_keys(v, _depth + 1)
                   for v in data if isinstance(v, (dict, list)))
    return False


# Plan fields the parser and the renderers do arithmetic on, with the largest
# magnitude accepted. Measured counters are 64-bit integers on both servers
# (MySQL ha_rows and loop counters; MariaDB add_ll/add_ull in sql_explain.cc);
# measured times are milliseconds, and 1e15 ms is over 31,000 years.
# Estimates and costs are doubles, so any finite value is accepted.
_PLAN_COUNT_MAX = float(2 ** 64)
_PLAN_TIME_MAX_MS = 1e15
_PLAN_ESTIMATE_MAX = float("inf")
_PLAN_NUMBER_FIELDS = {
    # MySQL explain_json_format_version=2
    "actual_rows": _PLAN_COUNT_MAX,
    "actual_loops": _PLAN_COUNT_MAX,
    "actual_last_row_ms": _PLAN_TIME_MAX_MS,
    "actual_first_row_ms": _PLAN_TIME_MAX_MS,
    "estimated_rows": _PLAN_ESTIMATE_MAX,
    "estimated_total_cost": _PLAN_ESTIMATE_MAX,
    # MariaDB ANALYZE / EXPLAIN FORMAT=JSON
    "r_loops": _PLAN_COUNT_MAX,
    "r_rows": _PLAN_COUNT_MAX,
    "r_output_rows": _PLAN_COUNT_MAX,
    "r_total_time_ms": _PLAN_TIME_MAX_MS,
    "r_table_time_ms": _PLAN_TIME_MAX_MS,
    "r_other_time_ms": _PLAN_TIME_MAX_MS,
    "r_unpack_time_ms": _PLAN_TIME_MAX_MS,
    "rows": _PLAN_ESTIMATE_MAX,
    "loops": _PLAN_ESTIMATE_MAX,
    "cost": _PLAN_ESTIMATE_MAX,
    # MySQL explain_json_format_version=1
    "rows_examined_per_scan": _PLAN_ESTIMATE_MAX,
}


def _plan_value_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return "text"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "an object"
    if isinstance(value, int) and value.bit_length() > 100:
        return "an integer of %d bits" % value.bit_length()
    return repr(value)


def _check_plan_numbers(data):
    """Raise ValueError when a numeric plan field (``_PLAN_NUMBER_FIELDS``)
    holds anything but a finite number within its range, or null.

    Runs before any arithmetic: a value such as ``"actual_last_row_ms": "x"``
    with ``"actual_loops": 1000000000000`` would otherwise be repeated as a
    string a trillion times by ``ms * loops``. A malformed plan is rejected
    rather than shown with guessed values. Iterative, so a deeply nested
    document cannot exhaust the stack here.
    """
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                limit = _PLAN_NUMBER_FIELDS.get(key)
                if limit is not None and value is not None:
                    ok = isinstance(value, (int, float)) and not isinstance(value, bool)
                    if ok:
                        try:
                            number = float(value)
                            ok = math.isfinite(number) and abs(number) <= limit
                        except OverflowError:
                            ok = False
                    if not ok:
                        bound = ("a finite number" if limit == _PLAN_ESTIMATE_MAX
                                 else "a finite number up to %g" % limit)
                        raise ValueError(
                            "Plan field \"{}\" must be {} or null, got {}. The plan "
                            "is not EXPLAIN FORMAT=JSON output as the server wrote "
                            "it.".format(key, bound, _plan_value_text(value)))
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(item, list):
            stack.extend(v for v in item if isinstance(v, (dict, list)))


def hide_parsed_plan_literals(root):
    """Copy a canonical tree and rebuild labels from redacted expressions.

    Rebuilding via the existing label helpers preserves identifiers and metric
    annotations. Scanning the formatted labels themselves would confuse an
    unquoted numeric identifier with a value. Preserve IDs and measurements so
    focus, collapse and selection from the original plan still apply.
    """
    import copy
    from .plan_privacy import hide_plan_literals
    result = copy.deepcopy(root)
    for node in flatten_nodes(result):
        details = hide_plan_literals(node.get("details") or {}, engine=root.get("engine"))
        node["details"] = details
        operation = details.get("operation") or "unknown"
        node["short_label"] = build_short_label(operation, details.get("table_name"),
                                                 details.get("index_name"), details.get("condition"))
        if is_knn_scan(details):
            node["short_label"] = _knn_label(details)
        node["full_label"] = operation.replace("`", "")
        node["folded_label"] = build_folded_label(details)
    return result


def hide_plan_json_literals(text):
    """Read a raw plan through the single JSON loader and hide literal fields.

    Preserve duplicate MariaDB join members using the canonical loader's hook.
    Only sharing paths call this; original plans and live sessions stay intact.
    """
    from .plan_privacy import hide_plan_literals, validate_depth
    data = load_explain_json(text)
    validate_depth(data)
    return json.dumps(hide_plan_literals(data, _depth=0), ensure_ascii=False)


def parse_explain(text):
    """Parse EXPLAIN JSON text into root tree node.

    Raises ValueError for text that is not a plan, and for a plan whose
    numeric fields are not finite numbers in range (``_check_plan_numbers``),
    whose fields have invalid types/structure, or whose input exceeds the
    workspace's maximum of 80 nesting levels.
    """
    depth_error = _PLAN_DEPTH_ERROR
    data = load_explain_json(text)
    stack = [(data, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > 80:
            raise ValueError(depth_error)
        if isinstance(item, (dict, list)):
            values = item.values() if isinstance(item, dict) else item
            stack.extend((value, depth + 1) for value in values)
    # DuckDB profiles (2.0 object, 1.5 object, or plain EXPLAIN array) normalize
    # into the shared operation/inputs shape before parse_node runs.
    if plan_duckdb.is_error_profile(data):
        raise ValueError(plan_duckdb.ERROR_PROFILE_TEXT)
    if plan_duckdb.is_duckdb_profile(data):
        _check_plan_numbers(data)
        try:
            data = plan_duckdb.normalize(data)
        except RecursionError:
            raise ValueError(depth_error) from None
        except (TypeError, AttributeError, KeyError) as exc:
            raise ValueError("Not a valid EXPLAIN plan: %s" % exc) from None
        _check_plan_numbers(data)
        engine = "duckdb"
    else:
        # The text parsed as JSON, but a plan is always a JSON object. A scalar or
        # array (e.g. "42", "null", "[]") would make the membership tests below
        # raise an opaque TypeError, so reject it here with a clear ValueError —
        # the single documented failure type every caller (CLI, MCP) relies on.
        if not isinstance(data, dict):
            raise ValueError(
                "Expected a JSON object (an EXPLAIN/ANALYZE FORMAT=JSON plan), "
                "got {}. Make sure you are passing the FORMAT=JSON output of "
                "EXPLAIN ANALYZE, not a scalar or array.".format(type(data).__name__)
            )
        _check_plan_numbers(data)
        # MySQL 9.7+ wraps the plan in a "query_plan" key
        if "query_plan" in data and isinstance(data["query_plan"], dict):
            data = data["query_plan"]
        engine = "mysql"
        if _is_mariadb_format(data):
            # MySQL format version 1 shares the query_block layout but carries
            # MySQL-only keys (cost_info, rows_examined_per_scan, ...); MariaDB
            # writes "cost" (11.0+) and "rows" instead (sql_explain.cc).
            if not _has_mysql_v1_keys(data):
                engine = "mariadb"
            try:
                data = _normalize_mariadb(data)
            except RecursionError:
                raise ValueError(depth_error) from None
            except (TypeError, AttributeError, KeyError) as exc:
                # The input may be JSON without having the engine's plan shape.
                # Keep this conversion at the parser boundary: failures during
                # later analysis or rendering are still internal errors.
                raise ValueError("Not a valid EXPLAIN plan: %s" % exc) from None
        elif "operation" not in data:
            raise ValueError(
                "Not an EXPLAIN FORMAT=JSON plan: expected an \"operation\" tree "
                "(MySQL explain_json_format_version=2), a \"query_block\" object "
                "(MariaDB, or MySQL format version 1), or a \"query_plan\" envelope.")
    try:
        root = parse_node(data)
        if not root:
            raise ValueError("Failed to parse EXPLAIN JSON")
        root["engine"] = engine
        if engine == "duckdb":
            for node in flatten_nodes(root):
                (node.get("details") or {}).pop("complexity", None)
        _assign_node_ids(root)
        _annotate_misestimates(root)
    except RecursionError:
        # A flat MariaDB join list can normalize into a deep binary tree.
        raise ValueError(depth_error) from None
    except (TypeError, AttributeError, KeyError) as exc:
        raise ValueError("Not a valid EXPLAIN plan: %s" % exc) from None
    return root


def build_flame_entries(node, path=None, node_identity=False):
    """Yield (path_list, self_time) for a flame graph. Plan renderers use
    identity tokens so equal display labels never merge distinct operators;
    callers exporting human-readable folded stacks keep the default labels.
    """
    path = list(path or [])
    path.append("operator:" + node["node_id"] if node_identity else node["folded_label"])
    yield (path, node["self_time"])
    for child in node["children"]:
        yield from build_flame_entries(child, path, node_identity=node_identity)


def flatten_nodes(node):
    """Yield all nodes in tree (for bargraph)."""
    yield node
    for child in node["children"]:
        yield from flatten_nodes(child)


def misestimate_marks(root):
    """Flame graph tokens of the misestimated operators, for
    ``flamegraph.folded_to_svg(marks=...)``. Only node identity may mark a
    frame: accurate operators can share a flagged operator's display label.
    """
    return {"operator:" + node["node_id"] for node in flatten_nodes(root)
            if isinstance((node.get("details") or {}).get("misestimate"), dict)}


def build_diagram_steps(node):
    """
    Build a left-to-right list of steps for a Visual Explain–style diagram.
    Returns list of {"type": "access"|"join", "node": node}.
    Single-child nodes (e.g. Filter) are skipped; a multi-child node emits the
    outer chain, then a join step + chain for each remaining input (so a
    3+-way UNION ALL / Append contributes all of its branches, not just two).
    """
    children = node.get("children") or []
    if not children:
        return [{"type": "access", "node": node}]
    if len(children) == 1:
        return build_diagram_steps(children[0])
    # Nested loop / Append (or similar): outer chain, then for each remaining
    # input a join step followed by that input's chain. Handles N>=2 children
    # (e.g. a multi-branch UNION ALL Append) — do not assume exactly two.
    result = build_diagram_steps(children[0])
    for child in children[1:]:
        result.append({"type": "join", "node": node})
        result.extend(build_diagram_steps(child))
    return result


_FLAME_ROWS_RE = re.compile(r"rows[=:]?\s*(\d+)\b", re.I)
_FLAME_STARTS_RE = re.compile(r"starts[=:]?\s*(\d+)\b", re.I)
# One flame graph frame as flamegraph.folded_to_svg writes it: the frame's
# <g> (with data-node-id / data-label naming its operator) and its <title>.
_FLAME_FRAME_RE = re.compile(r"<g ([^>]*)>\n<title>([^<]*)</title>")
_FLAME_ATTR_RE = re.compile(r'\b(data-node-id|data-label)="([^"]*)"')


def enhance_flame_titles(svg, root):
    """Add operator details to every frame tooltip of a plan flame graph.

    Each frame names its operator exactly: ``data-node-id`` when the graph
    was drawn with node identity, otherwise ``data-label`` (the folded
    label; the first operator in plan order with that label). The details
    come from that one operator, as in ``chart_data._flame_details``, so a
    frame never borrows another operator's details through a similar label
    and the work is linear in the number of frames.
    """
    from html import unescape
    by_id = {}
    by_label = {}
    for node in flatten_nodes(root):
        by_id.setdefault(node.get("node_id"), node)
        # Keyed as the label appears in the SVG (XML-invalid characters
        # replaced), so such labels still find their operator.
        by_label.setdefault(_XML_INVALID_RE.sub("\ufffd", node.get("folded_label") or ""), node)

    def repl(match):
        attrs = dict(_FLAME_ATTR_RE.findall(match.group(1)))
        node = None
        if "data-node-id" in attrs:
            node = by_id.get(unescape(attrs["data-node-id"]))
        if node is None and "data-label" in attrs:
            node = by_label.get(unescape(attrs["data-label"]))
        if node is None:
            return match.group(0)
        original = unescape(match.group(2))
        label = _XML_INVALID_RE.sub("\ufffd", node.get("folded_label") or "")
        enhanced = enhance_tooltip_flame(original, {label: node.get("details") or {}})
        return ("<g " + match.group(1) + ">\n<title>"
                + xml_escape(enhanced).replace("\n", "&#10;") + "</title>")

    return _FLAME_FRAME_RE.sub(repl, svg)


def enhance_tooltip_flame(original, op_details):
    """Enhance tooltip using op_details { folded_label -> details }.

    With several entries the best match is chosen by label, index, table,
    rows and loops. Renderers pass a one-entry map for the frame's own
    operator (:func:`enhance_flame_titles`, ``chart_data._flame_details``).
    """
    best = None
    best_score = 0
    text = original or ""
    lowered = text.lower()
    rows_match = _FLAME_ROWS_RE.search(text)
    starts_match = _FLAME_STARTS_RE.search(text)
    for label, d in op_details.items():
        score = 0
        if label.lower() in lowered:
            score += 20
        if d.get("index_name") and (d["index_name"] in text or f"using {d['index_name']}" in lowered):
            score += 10
        if d.get("table_name") and d["table_name"] in text:
            score += 3
        if d.get("actual_rows") is not None:
            if rows_match and int(float(d["actual_rows"]) + 0.5) == int(rows_match.group(1)):
                score += 5
        if starts_match and (d.get("actual_loops") or 1) == int(starts_match.group(1)):
            score += 3
        if score > best_score and score >= 5:
            best_score = score
            best = d
    if not best:
        return original or ""
    # NOTE: we return RAW text; every caller re-escapes the whole blob via
    # ``xml_escape(enhanced)`` before wrapping it in a ``<title>``. Pre-
    # escaping here would produce ``&amp;lt;temporary&amp;gt;`` in the SVG
    # and the browser would display the literal ``&lt;`` / ``&gt;``.
    lines = [original, ""]
    if best.get("table_name"):
        t = (best.get("schema_name") or "") + "." + best["table_name"] if best.get("schema_name") else best["table_name"]
        idx = f" (index: {best['index_name']})" if best.get("index_name") else ""
        lines.append(f"Table: {t}{idx}")
    if best.get("access_type"):
        lines.append(f"Access: {best['access_type']}")
    nearest = knn_description(best)
    if nearest:
        lines.append(nearest)
    if best.get("actual_rows") is not None:
        ri = f"Rows: {float(best['actual_rows']):.0f} actual"
        if best.get("estimated_rows") is not None:
            ri += f" ({float(best['estimated_rows']):.0f} estimated)"
        est = best.get("estimated_rows") or 0
        r = (best["actual_rows"] / est) if est > 0 else 0
        if r > 2:
            ri += " [UNDERESTIMATE]"
        if 0 < r < 0.5:
            ri += " [OVERESTIMATE]"
        lines.append(ri)
    # The parser's row-estimate rule (details["misestimate"], set by
    # parse_explain): the frame's detail line names it; labels stay as they are.
    miss = best.get("misestimate")
    if isinstance(miss, dict) and miss.get("text"):
        lines.append("Row estimate: " + miss["text"])
    if best.get("actual_loops") and best["actual_loops"] > 1:
        lines.append(f"Loops: {best['actual_loops']}")
    if best.get("actual_last_row_ms") is not None:
        lines.append(f"Time: {best['actual_last_row_ms']:.3f} ms (last row)")
    if best.get("estimated_total_cost") is not None:
        lines.append(f"Cost: {best['estimated_total_cost']:.2f}")
    cond = best.get("condition") or ""
    if len(cond) > 83:
        cond = cond[:80] + "..."
    if best.get("condition"):
        lines.append(f"Condition: {cond}")
    if best.get("ranges"):
        lines.append("Ranges: " + ", ".join(best["ranges"]))
    if best.get("covering") is not None:
        lines.append("Covering: " + ("Yes" if best["covering"] else "No"))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# optimizer_switch detection
# ---------------------------------------------------------------------------
#
# Each entry maps an @@optimizer_switch flag to a short explanation of what
# happens when the optimizer actually *uses* it in a query. Explanations are
# single-sentence and avoid buzzwords so they stay useful inside the SVG
# analysis panel.
#
# Verified against live instances:
#   - MySQL 8.4.8  (@@optimizer_switch — all default MySQL 8.4 switches)
#   - MariaDB 11.4 (@@optimizer_switch — all default MariaDB 11.4 switches)
#
# Only flags with a plan-level signature we can actually detect are listed.
OPTIMIZER_SWITCH_EXPLANATIONS = {
    # Both engines
    "hash_join": (
        "Builds an in-memory hash table on the smaller (build) input and "
        "probes it from the other side. Uses join_buffer_size; spills to a "
        "tmp file (and tmpdir) if the build side does not fit."
    ),
    "block_nested_loop": (
        "Buffers a batch of outer rows in a join buffer and scans the inner "
        "table once per batch instead of once per row. Inner still does a "
        "full/index/range scan — a missing index on the join column is the "
        "root cause."
    ),
    "batched_key_access": (
        "Collects keys from the outer table into the join buffer, sorts them, "
        "then uses MRR to fetch inner rows in (mostly) index order — cuts "
        "random I/O on large indexed joins."
    ),
    "mrr": (
        "Multi-Range Read: sorts row IDs before fetching rows so InnoDB reads "
        "pages in roughly primary-key order, turning random I/O into "
        "sequential I/O on range scans."
    ),
    "index_condition_pushdown": (
        "Parts of the WHERE clause are evaluated inside the storage engine "
        "using index columns before fetching the full row — reduces rows "
        "handed to the server layer."
    ),
    "index_merge": (
        "Uses two or more index range scans on the same table and combines "
        "row IDs (union/intersection/sort_union) instead of falling back to a "
        "full scan. A composite index is usually faster."
    ),
    "index_merge_union": (
        "Union variant of index_merge: OR'ed predicates are satisfied by "
        "scanning each index separately, then UNION'ing their row IDs."
    ),
    "index_merge_sort_union": (
        "Sort-union variant: like index_merge_union but row IDs are sorted "
        "before de-duplication (used when scans are not already ordered)."
    ),
    "index_merge_intersection": (
        "Intersection variant: AND'ed predicates are satisfied by scanning "
        "each index and intersecting row IDs — useful when no single "
        "composite index covers both predicates."
    ),
    "skip_scan": (
        "Uses a composite index even though the query does not filter on the "
        "leading column, by probing each distinct leading-column value. "
        "Only pays off when the leading column has very low cardinality."
    ),
    "materialization": (
        "A subquery or derived table is executed once and its result stored "
        "in a temporary table for reuse. It may spill to disk past "
        "tmp_table_size (MySQL's TempTable engine) or the smaller of "
        "tmp_table_size and max_heap_table_size (MEMORY engine, MariaDB)."
    ),
    "semijoin": (
        "IN / EXISTS subqueries are rewritten into a semi-join with the outer "
        "query and then resolved via one of the semijoin strategies "
        "(firstmatch, loosescan, duplicateweedout, or materialization)."
    ),
    "firstmatch": (
        "Semijoin strategy: stops scanning the inner table as soon as the "
        "first matching row is found for each outer row."
    ),
    "loosescan": (
        "Semijoin strategy: scans an index on the inner table exactly once, "
        "skipping ahead per distinct group instead of emitting duplicates."
    ),
    "duplicateweedout": (
        "Semijoin strategy: runs the subquery as a normal inner join and "
        "then removes duplicate outer rows using a temporary table keyed on "
        "their row IDs."
    ),
    "derived_merge": (
        "A derived table or view is merged into the outer query block "
        "instead of being materialized — the derived SELECT disappears from "
        "the plan."
    ),
    "use_index_extensions": (
        "The optimizer treats the primary-key columns appended to every "
        "secondary index as additional key parts — enables covering reads "
        "that would otherwise need a row fetch."
    ),
    # MySQL-only
    "hash_set_operations": (
        "UNION / INTERSECT / EXCEPT is resolved with an in-memory hash set "
        "instead of a sorted temporary table (MySQL 8.4+)."
    ),
    # MariaDB-only
    "rowid_filter": (
        "Before the index lookup, MariaDB builds a sorted row-id filter from "
        "a secondary index and uses it to prune non-matching rows — avoids "
        "dereferencing rows that would fail the final filter."
    ),
    "join_cache_bka": (
        "MariaDB variant of batched_key_access: inner rows are fetched in "
        "batches keyed from the join buffer, using MRR to reorder I/O."
    ),
    "join_cache_hashed": (
        "MariaDB variant of block_nested_loop: the join buffer is built as a "
        "hash table (buffer_type='incremental, hashed') — effectively a hash "
        "join on an indexed inner side."
    ),
    "outer_join_with_cache": (
        "MariaDB allows LEFT / RIGHT joins to use the join cache; without it "
        "MariaDB would fall back to per-row lookups on the inner side."
    ),
}


def _detect_optimizer_switches(root):
    """Walk the parsed EXPLAIN tree and return a list of detected
    @@optimizer_switch flags with evidence and explanation.

    Each entry is:
      {"name": "<flag_name>", "value": "on",
       "explanation": "<human readable impact>",
       "short_labels": [<node labels where flag is observed>]}

    Only flags with a concrete plan-level signature are reported — there is
    no guessing.  Both MySQL (8.0+, 8.4+, 9.x) and MariaDB (10.11+, 11.x)
    plans are supported because the MariaDB normalizer stashes MariaDB-
    specific markers onto ``details`` before parse_node() runs.
    """
    found = {}  # name -> {"short_labels": [...]}

    def _mark(name, label=None):
        entry = found.setdefault(name, {"short_labels": []})
        if label and label not in entry["short_labels"]:
            entry["short_labels"].append(label)

    def _walk(node):
        details = node.get("details") or {}
        # KNN names and point expressions are data, not optimizer signatures.
        op = "" if is_knn_scan(details) else (details.get("operation") or "").lower()
        access = (details.get("access_type") or "").lower()
        idx_access = (details.get("index_access_type") or "").lower()
        join_algo = (details.get("join_algorithm") or "").lower()
        buf = (details.get("using_join_buffer") or "").lower()
        label = node.get("short_label") or ""

        # hash_join — MySQL join_algorithm == "hash", or operation text.
        if join_algo == "hash" or "hash join" in op:
            _mark("hash_join", label)

        # batched_key_access — MySQL join_algorithm == "batch_key_access",
        # or MariaDB block-nl-join with BKA/BKAH buffer_type. The BKA plan
        # also shows "multi_range_read" on the inner side.
        if join_algo in ("batch_key_access", "batched_key_access"):
            _mark("batched_key_access", label)
            _mark("join_cache_bka", label)  # MariaDB equivalent
        elif "batched key access" in op or "batch_key_access" in op:
            _mark("batched_key_access", label)

        # block_nested_loop — "Using join buffer (Block Nested Loop)" (MySQL)
        # or MariaDB block-nl-join without BKA/BNLH (classic BNL).
        if "block" in buf and "nested" in buf and "hash" not in buf:
            _mark("block_nested_loop", label)
        elif "block" in buf and "hash" in buf:
            # MariaDB BNLH — buffer built as a hash table
            _mark("join_cache_hashed", label)
            _mark("hash_join", label)

        mdb_bnl = details.get("mariadb_block_nl_join") or {}
        if mdb_bnl:
            if "OUTER" in (mdb_bnl.get("join_type") or "").upper() or access == "left_join":
                _mark("outer_join_with_cache", label)

        # mrr — MySQL "multi_range_read" index access, or MariaDB using_mrr.
        if idx_access == "multi_range_read" or details.get("using_mrr") or "multi-range" in op:
            _mark("mrr", label)

        # index_condition_pushdown — pushed_index_condition or MariaDB index_condition.
        if details.get("pushed_index_condition"):
            _mark("index_condition_pushdown", label)

        # index_merge and variants — MySQL rowid_* access types, or MariaDB
        # mariadb_index_merge dict preserved by the normalizer.
        mdb_im = details.get("mariadb_index_merge") or {}
        if access == "rowid_union":
            _mark("index_merge", label)
            _mark("index_merge_union", label)
        elif access == "rowid_sort_union":
            _mark("index_merge", label)
            _mark("index_merge_sort_union", label)
        elif access == "rowid_intersection":
            _mark("index_merge", label)
            _mark("index_merge_intersection", label)
        elif access == "rowid_sort_intersection":
            _mark("index_merge", label)
            _mark("index_merge_intersection", label)
        elif "sort-deduplicate by row id" in op:
            # MySQL 8.4 FORMAT=JSON v2 sort-union variant. Verified against a
            # live server (access_type="index_merge", op="Sort-deduplicate by
            # row ID") and against mysql-server explain_access_path.cc:1382.
            # The older rowid_sort_union access type is handled above.
            _mark("index_merge", label)
            _mark("index_merge_sort_union", label)
        elif "deduplicate rows sorted by row id" in op:
            _mark("index_merge", label)
            _mark("index_merge_union", label)
        elif "intersect rows sorted by row id" in op:
            _mark("index_merge", label)
            _mark("index_merge_intersection", label)
        elif access == "index_merge":
            # Generic MySQL 8.4 v2 index_merge node whose variant we couldn't
            # classify from the operation text — still report the parent flag
            # rather than miss it entirely.
            _mark("index_merge", label)
        if mdb_im:
            _mark("index_merge", label)
            if "intersect" in mdb_im:
                _mark("index_merge_intersection", label)
            if "sort_intersect" in mdb_im:
                _mark("index_merge_intersection", label)
            if "sort_union" in mdb_im:
                _mark("index_merge_sort_union", label)
            if "union" in mdb_im and "sort_union" not in mdb_im:
                _mark("index_merge_union", label)

        # skip_scan — index_access_type "index_skip_scan" or operation text.
        if idx_access == "index_skip_scan" or "skip scan" in op:
            _mark("skip_scan", label)

        # materialization — Materialize op / access_type == "materialize".
        if access == "materialize" or op.startswith("materialize"):
            _mark("materialization", label)

        # semijoin strategies. MySQL writes them as operations / access types;
        # MariaDB also exposes distinct wrappers that we normalize earlier.
        if "semi" in op and "join" in op:
            _mark("semijoin", label)
        if "first match" in op or "firstmatch" in op.replace(" ", ""):
            _mark("semijoin", label)
            _mark("firstmatch", label)
        if "loose scan" in op or "loosescan" in op.replace(" ", ""):
            _mark("semijoin", label)
            _mark("loosescan", label)
        if access == "weedout" or "weedout" in op or "remove duplicate" in op:
            _mark("semijoin", label)
            _mark("duplicateweedout", label)

        # hash_set_operations — MySQL 8.4+ Hash Union / Intersect / Except.
        if "hash union" in op or "hash intersect" in op or "hash except" in op:
            _mark("hash_set_operations", label)

        # NOTE: use_index_extensions is intentionally NOT detected. A covering
        # read (details["covering"] is True) is NOT evidence that this switch
        # was used. Verified against MySQL 8.4 by toggling the switch on/off on
        # a covering query: the plan — including the covering read — is byte-for-
        # byte identical either way, and the flag is not surfaced anywhere in
        # EXPLAIN. Keying it on `covering` was a misattribution (it fired for
        # every covering read, e.g. an incidental PK lookup). There is no
        # reliable plan signal for this flag, so we report nothing.

        # MariaDB rowid_filter
        if details.get("using_rowid_filter"):
            _mark("rowid_filter", label)

        for child in node.get("children") or []:
            _walk(child)

    _walk(root)

    # Materialize to an ordered list so tests and rendering are deterministic.
    ordered_names = [
        "hash_join", "block_nested_loop", "batched_key_access",
        "join_cache_bka", "join_cache_hashed", "outer_join_with_cache",
        "mrr", "index_condition_pushdown",
        "index_merge", "index_merge_union", "index_merge_sort_union",
        "index_merge_intersection",
        "skip_scan", "materialization",
        "semijoin", "firstmatch", "loosescan", "duplicateweedout",
        "hash_set_operations",
        "rowid_filter",
    ]
    result = []
    for name in ordered_names:
        if name in found:
            result.append({
                "name": name,
                "value": "on",
                "explanation": OPTIMIZER_SWITCH_EXPLANATIONS.get(name, ""),
                "short_labels": found[name]["short_labels"],
            })
    return result


# ---------------------------------------------------------------------------
# Non-sargable join-predicate detection
# ---------------------------------------------------------------------------
#
# "Sargable" = **S**earch **ARG**ument-**able**. A predicate is sargable
# when an index can be used to evaluate it; wrapping a column in a function
# (CONCAT, CAST, LOWER, DATE, …) breaks sargability because the optimizer
# would need a *functional index* on the exact expression to use one.
#
# myflames flags these because they're one of the single most impactful
# issues a plan can have: a non-sargable join predicate forces a per-row
# expression evaluation (O(outer × inner) CPU time), no index can help, and
# the slowdown is often invisible on the flamegraph because MariaDB/MySQL
# attribute the cost to the server layer instead of to any storage-engine
# operator — producing a "wide base, no pyramid" shape that looks like a
# rendering bug but is actually the server layer doing the work.

#: Functions that break sargability when applied to a column reference.
#: This set is intentionally MySQL-centric but works for MariaDB (same
#: function names) and covers the cases the advisor actually sees in the
#: wild. Extending it is additive — safe to do over time.
_NONSARGABLE_FUNCS = (
    "CONCAT", "CONCAT_WS", "CAST", "CONVERT",
    "LOWER", "UPPER", "LCASE", "UCASE",
    "SUBSTRING", "SUBSTR", "LEFT", "RIGHT", "MID", "TRIM",
    "LTRIM", "RTRIM", "REPLACE", "REVERSE",
    "DATE", "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND",
    "DATE_FORMAT", "DATE_ADD", "DATE_SUB", "FROM_UNIXTIME", "UNIX_TIMESTAMP",
    "MD5", "SHA1", "SHA2", "UNHEX", "HEX", "CRC32",
    "COALESCE", "IFNULL", "NULLIF",
    "ABS", "ROUND", "FLOOR", "CEILING", "CEIL",
)

# Join-predicate regex: a function call that mentions a qualified column
# reference (``table.col`` / ``alias.col``) anywhere inside its top-level
# arg list. We require at least one dot because constant-only calls
# (``CONCAT('a','b')``, ``DATE('2024-01-01')``) are compile-time folded
# and don't actually break sargability.
#
# The column can appear at ANY position in the arg list — ``CONCAT('u', o.id)``
# is just as non-sargable as ``CONCAT(o.id, 'u')`` — so we use a non-greedy
# ``[^)]*?`` to walk past any literals/whitespace up to the first dotted
# identifier inside the parens.
_NONSARGABLE_RE = re.compile(
    r"\b(" + "|".join(_NONSARGABLE_FUNCS) + r")\s*\("
    r"[^)]*?"                                         # any other args
    r"[`]?[A-Za-z_][A-Za-z0-9_]*[`]?\s*\.\s*"         # REQUIRED table/alias.
    r"[`]?[A-Za-z_][A-Za-z0-9_]*[`]?",                # column
    re.IGNORECASE,
)


def _detect_nonsargable_joins(root):
    """Walk the tree and return join predicates that use non-sargable
    function calls on column references.

    Each entry is ``{"function", "predicate", "short_label"}``. The rule
    fires when:

      * A node is part of a join (operation or access_type mentions
        ``join``) OR it has a ``hash_condition`` / BNL condition, AND
      * Its condition / operation / hash_condition text contains a
        ``_NONSARGABLE_FUNCS`` call wrapping a column reference.

    We don't try to correlate across multiple nodes in the same plan —
    one match per node is enough to flag the issue, and the downstream
    advisor rule only ever reports the first hit anyway.

    A hash join on an equality key is skipped. MySQL hashes each input row's
    key expression once (HASH_JOIN writes the equijoin conditions as
    ``hash_condition``, explain_access_path.cc) and MariaDB uses BNLH only
    with a ref or hash key (check_join_cache_usage, sql/sql_select.cc), so a
    function in that key costs O(outer + inner), not
    a comparison of every row pair, and removing it would change what the
    join matches. A MySQL hash join without equijoin conditions ("no
    condition", extra conditions only) does compare every pair, so it is
    still checked.
    """
    results = []
    seen_predicates = set()

    def _walk(node):
        details = node.get("details") or {}
        op = "" if is_knn_scan(details) else details.get("operation") or ""
        access = (details.get("access_type") or "").lower()
        cond = details.get("condition") or ""
        join_algo = (details.get("join_algorithm") or "").lower()
        buf = (details.get("using_join_buffer") or "").lower()
        is_join = (
            "join" in op.lower() or access == "join"
            or bool(join_algo) or ("block" in buf and "nested" in buf)
        )
        hc_raw = details.get("hash_condition") or []
        is_keyed_hash = (
            (join_algo == "hash" or "hash join" in op.lower())
            and (bool(hc_raw) or "BNLH" in ((details.get("mariadb_block_nl_join") or {}).get("join_type") or "").upper())
        )
        if is_join and not is_keyed_hash:
            # Build a single text blob from every field that could carry the
            # join predicate. MySQL hash joins put it on ``hash_condition``,
            # MySQL nested loops inline it in ``operation`` ("… (u.id = o.u_id)"),
            # MariaDB BNL wrappers put it in ``attached_condition`` which our
            # normalizer now copies into ``condition``.
            text_parts = [op, cond]
            hc = details.get("hash_condition") or []
            if isinstance(hc, list):
                text_parts.extend(hc)
            elif isinstance(hc, str):
                text_parts.append(hc)
            text = " ".join(p for p in text_parts if p)
            m = _NONSARGABLE_RE.search(text)
            if m:
                predicate = cond or op
                key = (m.group(1).upper(), predicate)
                if key not in seen_predicates:
                    seen_predicates.add(key)
                    results.append({
                        "function": m.group(1).upper(),
                        "predicate": predicate,
                        "short_label": node.get("short_label") or "",
                    })
        for c in node.get("children") or []:
            _walk(c)

    _walk(root)
    return results


# A full scan touching fewer than this many rows total (rows × loops) is not
# worth an index. Rationale (not a voodoo constant): ~100 narrow rows fit in a
# single 16 KB InnoDB page, so the scan is one or two page reads — cheaper than
# a B-tree descent plus the random I/O of index seeks, which is why the
# optimizer itself declines to use an index on tables this small. Gating on
# rows × loops (not rows) keeps small inner tables of large joins flagged.
_TRIVIAL_SCAN_ROWS = 100

# Row-estimate rule: flag a base-table access (or the filter directly above
# it) whose estimated rows per loop differ from the measured rows per loop by
# at least this factor, when the larger side times loops reaches at least
# _MISESTIMATE_MIN_ROWS rows (smaller misses do not change plan choices).
_MISESTIMATE_RATIO = 10.0
_MISESTIMATE_MIN_ROWS = 1000


# MySQL v2 names the CTE it materializes ("Materialize CTE x", "Materialize
# recursive CTE x", "Materialize union CTE x"; explain_access_path.cc).
_CTE_MATERIALIZE_RE = re.compile(r"^Materialize (?:recursive |union )?CTE `?([^`\s]+)`?", re.I)


def _rows_measured(details):
    """Whether an operator carries a measured row count."""
    return bool(details.get("rows_measured")) and details.get("actual_rows") is not None


def _estimated_output(node):
    """Estimated rows one execution of *node* returns, or None.

    MySQL writes each operator's output estimate as ``estimated_rows``.
    MariaDB (and MySQL format 1) write a table's rows examined per scan,
    before its condition; its output is rows x filtered
    (``estimated_rows_out``; Explain_table_access, sql/sql_select.cc). A
    MariaDB synthetic join returns the product of its members' outputs.
    """
    details = node.get("details") or {}
    out = details.get("estimated_rows_out")
    if isinstance(out, (int, float)):
        return float(out)
    if (details.get("access_type") == "join" and details.get("join_type") == "unknown"
            and details.get("estimated_rows") is None):
        product = 1.0
        for child in _regular_inputs(node):
            value = _estimated_output(child)
            if value is None:
                return None
            product *= value
        return product
    est = details.get("estimated_rows")
    return float(est) if isinstance(est, (int, float)) else None


def _regular_inputs(node):
    return [c for c in node.get("children") or []
            if (c.get("details") or {}).get("input_kind") not in ("select_list", "subquery")]


def _estimated_loops(root):
    """Estimated reads of every operator, keyed by node id, for a plan
    without row counters (EXPLAIN without ANALYZE).

    A nested-loop join initializes its inner input once per outer row
    (MySQL NestedLoopIterator::DoRead, sql/iterators/composite_iterators.cc;
    MariaDB sub_select), so the inner side runs the join's loops times the
    outer input's estimated output (:func:`_estimated_output`). MariaDB
    11.0.1+ prints that count itself as "loops" (POSITION::loops =
    record_count, sql/sql_select.cc; MDEV-30032), used when present. A
    table under a MariaDB join buffer is read once per buffer refill, not
    per outer row (sub_select_cache), and EXPLAIN does not print the refill
    count, so it counts as read once per run of its join. Every other
    operator reads its inputs once per its own execution. An unknown
    estimate counts as one.
    """
    loops = {}
    stack = [(root, 1.0)]
    while stack:
        node, count = stack.pop()
        details = node.get("details") or {}
        buffered = bool(details.get("mariadb_block_nl_join"))
        printed = details.get("estimated_loops")
        if (not buffered and isinstance(printed, (int, float))
                and math.isfinite(printed) and printed > 0):
            count = float(printed)
        loops[node.get("node_id")] = count
        regular = _regular_inputs(node)
        inner_factor = 1.0
        inner_ids = set()
        if (details.get("join_algorithm") or "").lower() == "nested_loop" and len(regular) >= 2:
            outer_rows = _estimated_output(regular[0])
            if outer_rows is not None and math.isfinite(outer_rows) and outer_rows > 0:
                inner_factor = outer_rows
                inner_ids = set(id(c) for c in regular[1:]
                                if not (c.get("details") or {}).get("mariadb_block_nl_join"))
        for child in node.get("children") or []:
            factor = inner_factor if id(child) in inner_ids else 1.0
            stack.append((child, count * factor))
    return loops


def _cte_names(root):
    names = set()
    stack = [root]
    while stack:
        node = stack.pop()
        m = _CTE_MATERIALIZE_RE.match((node.get("details") or {}).get("operation") or "")
        if m:
            names.add(m.group(1).lower())
        stack.extend(node.get("children") or [])
    return frozenset(names)


def _misestimated_nodes(root):
    """``[(node, miss), ...]`` for every operator :func:`_row_misestimate`
    flags, in plan order, with the early-stop context (a Limit above, or
    the inner side of a semijoin/antijoin) and the CTE names of the whole
    plan. :func:`_collect_misestimates` (the analysis) and
    :func:`_annotate_misestimates` (the per-operator record) both read it,
    so the chart markers and the plan warning never disagree."""
    engine = root.get("engine") or "mysql"
    cte_names = _cte_names(root)
    found = []

    def walk(node, early_stop):
        miss = _row_misestimate(node, engine, early_stop, cte_names)
        if miss:
            found.append((node, miss))
        details = node.get("details") or {}
        op = (details.get("operation") or "").lower()
        stops = early_stop or (details.get("access_type") or "").lower() == "limit" \
            or op.startswith("limit")
        semi = "semijoin" in op or "antijoin" in op or "semi join" in op or "anti join" in op
        for index, child in enumerate(node.get("children") or []):
            walk(child, stops or (semi and index > 0))

    walk(root, False)
    return found


def _collect_misestimates(root):
    """Walk the plan with early-stop context; see :func:`_row_misestimate`."""
    return [miss for _node, miss in _misestimated_nodes(root)]


def _factor_text(ratio):
    """Compact factor for a marker: ``451``, ``9,999``, ``12K``, ``3M``."""
    whole = int(math.floor(ratio + 0.5))
    if whole < 10000:
        return "{:,}".format(whole)
    thousands = int(math.floor(whole / 1000.0 + 0.5))
    if thousands < 1000:
        return "{}K".format(thousands)
    return "{:,}M".format(int(math.floor(whole / 1000000.0 + 0.5)))


def _rows_text(value):
    """Rows per loop as text: whole rows with separators, else 3 digits."""
    value = float(value)
    if value >= 100 or value == int(value):
        return "{:,.0f}".format(value)
    return "{:.3g}".format(value)


def _misestimate_reason(kind, engine):
    """One sentence naming what was compared and the rule that flagged it."""
    rule = "by {:.0f}× or more, on at least {:,} rows across loops".format(
        _MISESTIMATE_RATIO, _MISESTIMATE_MIN_ROWS)
    if kind == "filter":
        text = ("Rows passing this filter per loop differ from the estimate {}. "
                "The table access below it is not flagged, so the estimated "
                "selectivity of the condition is off.").format(rule)
    elif engine == "mariadb":
        text = ("Rows examined per lookup, before the WHERE condition, differ "
                "from the estimate {}.").format(rule)
    else:
        text = "Rows returned per loop differ from the optimizer's estimate {}.".format(rule)
    if engine == "mariadb":
        text += " MariaDB plans hide LIMIT, so only underestimates are flagged."
    return text


def misestimate_record(miss, engine="mysql"):
    """The per-operator row-estimate record stored in ``details["misestimate"]``.

    Built from one :func:`_row_misestimate` result, never re-derived:
    ``direction`` ("under": more rows than estimated, "over": fewer),
    ``factor`` (the parser's ratio), ``estimated`` and ``actual`` rows per
    loop, ``loops``, ``table`` (schema-qualified when the plan supplies it),
    ``kind`` ("access" or "filter"), and the text
    every renderer shows as is: ``label`` (the compact chart marker, for
    example "rows ×12 under"), ``text`` (estimate against actual) and
    ``reason`` (what was compared and the rule).
    """
    ratio = float(miss["ratio"])
    direction = "under" if miss["under"] else "over"
    return {
        "direction": direction,
        "factor": ratio,
        "estimated": float(miss["estimated"]),
        "actual": float(miss["actual"]),
        "loops": int(miss["loops"]),
        "table": miss["table"],
        "kind": miss["kind"],
        "label": "rows ×{} {}".format(_factor_text(ratio), direction),
        "text": "{:,.0f}× {} (estimated {}, actual {} rows per loop)".format(
            ratio, direction, _rows_text(miss["estimated"]), _rows_text(miss["actual"])),
        "reason": _misestimate_reason(miss["kind"], engine),
    }


def _annotate_misestimates(root):
    """Store :func:`misestimate_record` in the details of each flagged
    operator of the canonical tree. Projections and literal-hiding copies
    keep it, so a focused branch shows the same markers as the whole plan
    (the early-stop context comes from the whole plan)."""
    engine = root.get("engine") or "mysql"
    for node, miss in _misestimated_nodes(root):
        node["details"]["misestimate"] = misestimate_record(miss, engine)


def _row_misestimate(node, engine="mysql", early_stop=False, cte_names=frozenset()):
    """Return ``{table, kind, estimated, actual, loops, ratio, under}`` when
    *node* is a measured base-table access, or a filter directly above one,
    whose row estimate is off by ``_MISESTIMATE_RATIO`` or more; else None.

    *early_stop* means an ancestor can stop reading early (a Limit, or the
    inner side of a semijoin/antijoin), so fewer actual rows than estimated
    is expected and only underestimates are reported. On MariaDB, full
    scans, index scans, and ranges without a quick select take the LIMIT value
    as their estimate (JOIN_TAB::get_examined_rows), so only index lookups
    (ref, eq_ref), whose estimate comes from index statistics, are compared.
    MariaDB plans never show the LIMIT itself, so a LIMIT can still cut the
    actual rows there; only underestimates are reported on MariaDB.

    Both engines are compared like for like. MySQL writes ``estimated_rows``
    and ``actual_rows`` per loop (explain_access_path.cc). MariaDB's ``rows``
    and ``r_rows`` (normalized to the same keys) both count rows examined per
    scan before the attached WHERE (sql_select.cc, sql_analyze_stmt.h).
    Materialized inputs are skipped: MySQL reports the subquery's rows there.
    Recursive-CTE work tables ("Scan new records on c", access_type
    scan_new_records) and CTE references (*cte_names*) are skipped too:
    ANALYZE TABLE cannot refresh statistics for them.
    """
    details = node.get("details") or {}
    children = [c for c in node.get("children") or []
                if (c.get("details") or {}).get("input_kind") not in ("select_list", "subquery")]
    access_type = (details.get("access_type") or "").lower()
    kind = "access"
    target = details
    if access_type == "filter" and len(children) == 1:
        target = children[0].get("details") or {}
        if children[0].get("children"):
            return None
        # Report the access itself when it is already misestimated; the
        # filter above it only inherits that error.
        if _row_misestimate(children[0], engine, early_stop, cte_names):
            return None
        kind = "filter"
    elif children:
        return None
    table = target.get("table_name") or ""
    if not table or table.startswith("<") or access_type == "materialize":
        return None
    # Derived tables and CTEs read through an automatic index
    # (<auto_key0>, <auto_distinct_key>) have no statistics to refresh.
    if (target.get("index_name") or "").startswith("<auto"):
        return None
    if ((target.get("access_type") or "").lower() == "scan_new_records"
            or (target.get("operation") or "").lower().startswith("scan new records")
            or table.lower() in cte_names):
        return None
    if engine == "mariadb" and (target.get("access_type") or "").lower() not in ("ref", "eq_ref"):
        return None
    if not details.get("rows_measured") or details.get("actual_rows") is None:
        return None
    estimated = details.get("estimated_rows")
    if estimated is None:
        return None
    try:
        estimated = float(estimated)
        actual = float(details.get("actual_rows"))
        loops = int(details.get("actual_loops") or 0)
    except (TypeError, ValueError):
        return None
    if loops < 1:
        return None
    high, low = max(estimated, actual), max(min(estimated, actual), 1.0)
    ratio = high / low
    if ratio < _MISESTIMATE_RATIO or high * loops < _MISESTIMATE_MIN_ROWS:
        return None
    # A KNN access can carry its requested K without a visible Limit
    # ancestor. Fewer candidates do not establish a statistics error,
    # including when a filter sits directly above the access.
    capped_knn = is_knn_scan(target) and target.get("limit") is not None
    if (early_stop or capped_knn or engine == "mariadb") and actual < estimated:
        return None
    # MySQL format 2 reports schema_name beside the base table name. Keep
    # that identity on filters too, using their access child's details.
    # Retain the schema separately: a dotted MariaDB alias is not proof.
    schema = target.get("schema_name") or ""
    table_identity = schema + "." + table if schema else table
    return {"table": table_identity, "schema": schema, "kind": kind, "estimated": estimated,
            "actual": actual, "loops": loops, "ratio": ratio,
            "under": actual > estimated,
            "short_label": (node.get("short_label") or "").strip()}


#: Plan-level temporary-table suggestions (engine from the plan only). The
#: advisor replaces them with its own when it knows the server variables
#: (advisor._rule_tmp_table_size_vs_materialize), so the advice is not
#: given twice.
TEMP_TABLE_SUGGESTION_MARIADB = (
    "Check temporary-table disk usage before raising tmp_table_size "
    "together with max_heap_table_size. Why: MariaDB keeps an internal "
    "temporary table in memory only up to the smaller of the two, then "
    "converts it to an on-disk Aria or MyISAM table. A temporary table "
    "in the plan does not by itself show that it spilled to disk."
)
TEMP_TABLE_SUGGESTION_MYSQL = (
    "Check internal_tmp_mem_storage_engine and temporary-table disk "
    "usage before raising tmp_table_size. Why: the default TempTable "
    "engine limits each in-memory internal temporary table by "
    "tmp_table_size, and max_heap_table_size does not apply to it; only "
    "the MEMORY engine also uses max_heap_table_size, taking the smaller "
    "of the two. A temporary table in the plan does not by itself show "
    "that it spilled to disk."
)


def _full_scan_text(scan):
    """``t1 (5000 rows)``; an estimated plan's scan reads ``t1 (about 5000
    rows, estimated)``, or ``t1 (rows not estimated)`` without an estimate."""
    if not scan.get("estimated"):
        return "{} ({} rows)".format(scan["table"], int(scan["rows"]))
    if scan.get("rows") is None:
        return "{} (rows not estimated)".format(scan["table"])
    return "{} (about {} rows, estimated)".format(scan["table"], int(round(scan["rows"])))


def _hash_build_rows(node):
    """``(rows, kind)`` hashed by a join, or ``(None, None)``.

    MySQL builds the hash table from the join's inner child, written second
    with heading "Hash" (HASH_JOIN in explain_access_path.cc; HashJoinIterator
    takes children[1] as build_input in join_optimizer/access_path.cc):
    kind ``"build"``, its measured rows per loop. MariaDB BNLH hashes the
    outer rows put in the join buffer, each counted once by
    jbuf_loops_tracker (sub_select_cache, sql/sql_select.cc) and printed as
    the block-nl-join r_loops (ANALYZE, 10.6.13+): kind ``"buffered"``, the
    total over every buffer refill.
    """
    details = node.get("details") or {}
    block = details.get("mariadb_block_nl_join") or {}
    if block:
        rows = block.get("r_loops")
        if "BNLH" in (block.get("join_type") or "").upper() and isinstance(rows, (int, float)):
            return float(rows), "buffered"
        return None, None
    children = _regular_inputs(node)
    if len(children) < 2:
        return None, None
    build = children[1].get("details") or {}
    if build.get("heading") != "Hash" or not _rows_measured(build):
        return None, None
    return float(build["actual_rows"]), "build"


#: Plan-level sort advice. A sort that fits in sort_buffer_size makes no
#: merge pass (MySQL filesort.cc: "The whole set is in memory"; passes are
#: counted only in merge_buffers), so a bigger buffer can avoid the merge,
#: never the sort.
SORT_SUGGESTION = (
    "Add an index that returns rows in ORDER BY order to avoid the sort. "
    "Raise sort_buffer_size only if Sort_merge_passes shows the sort merged "
    "runs from disk."
)
SORT_SUGGESTION_IN_MEMORY = "Add an index that returns rows in ORDER BY order to avoid the sort."


def _filesort_text(filesorts, measured=None):
    """The sort warning. Whether a sort used disk is stated only from
    measured merge passes: *measured* (a capture's Sort_merge_passes for the
    statement), else MariaDB ANALYZE ``r_sort_passes`` (_sort_merge_passes).
    MySQL plans never carry them, so they keep "may use disk-based
    filesort"."""
    max_rows = max(f["rows"] for f in filesorts)
    passes = [f.get("merge_passes") for f in filesorts]
    if measured is not None:
        tail = ("sorted in memory (0 sort merge passes measured)" if not measured
                else "merged sorted runs from disk ({:,} sort merge passes measured)".format(int(measured)))
    elif any(p for p in passes):
        about = "about " if any(f.get("merge_passes_approx") for f in filesorts) else ""
        tail = "merged sorted runs from disk ({}{:,} sort merge passes)".format(
            about, int(round(sum(p or 0 for p in passes))))
    elif passes and all(p == 0 for p in passes):
        tail = "sorted in memory (0 sort merge passes measured)"
    else:
        tail = "may use disk-based filesort"
    return (f"{len(filesorts)} sort operation(s)"
            + (f" — {int(max_rows)} rows; {tail}" if max_rows > 0 else f" — {tail}"))


def restate_sorts(analysis, passes):
    """Restate the plan's sort warning and advice from merge passes measured
    outside the plan (a capture's Sort_merge_passes for the statement).

    0 passes: the sorts fit in memory, so the warning says so and the advice
    keeps only the index. More: the warning gives the count and the plan
    advice is dropped, because the caller (advisor) adds its own.
    """
    filesorts = (analysis or {}).get("filesorts") or []
    if not filesorts or passes is None:
        return
    old = _filesort_text(filesorts)
    new = _filesort_text(filesorts, measured=passes)
    analysis["warnings"] = [new if w == old else w for w in analysis.get("warnings") or []]
    for item in analysis.get("node_highlights") or []:
        if item.get("message") == old:
            item["message"] = new
    suggestions = []
    for text in analysis.get("suggestions") or []:
        if text == SORT_SUGGESTION:
            if passes == 0:
                suggestions.append(SORT_SUGGESTION_IN_MEMORY)
            continue
        suggestions.append(text)
    analysis["suggestions"] = suggestions


def _materialized_rows(node):
    """Most rows one materialization can write: the measured rows per loop
    its input returns, or None.

    A Materialize operator's own rows are rows read back from the table
    (MySQL's profiler counts the iterator's output; MariaDB's
    ``<subqueryN>`` table counts lookups into it), not the table's size.
    Its input writes at most its output into the table; deduplication or
    grouping can leave fewer, so this is an upper bound.
    """
    children = _regular_inputs(node)
    # Several inputs (a UNION, a recursive CTE's anchor and recursive parts
    # run once per iteration) each write into the same table: one input's
    # rows are no bound, so the size stays unknown.
    if len(children) != 1:
        return None
    details = children[0].get("details") or {}
    value = details.get("rows_returned")
    if value is None and _rows_measured(details):
        value = details.get("actual_rows")
    return float(value) if isinstance(value, (int, float)) else None


def _temp_table_text(temp_tables):
    """The temporary-table warning. No plan format reports whether an
    internal temporary table moved to disk (MariaDB "temporary_table" has
    no counters, Explain_aggr_tmp_table in sql/sql_explain.h; MySQL's
    MATERIALIZE JSON has no disk field), so it never claims a spill."""
    known = [t["rows"] for t in temp_tables if t.get("rows") is not None]
    top = int(round(max(known))) if known else 0
    size = f" — up to {top} rows written" if top > 0 else ""
    return (f"{len(temp_tables)} temp table(s) (Materialize){size}; "
            "the plan does not show whether they spilled to disk")


def _hash_join_text(hash_joins):
    known = [h for h in hash_joins if h.get("rows") is not None]
    top = max(known, key=lambda h: h["rows"]) if known else None
    if not top or top["rows"] <= 0:
        return f"{len(hash_joins)} hash join(s) — uses join_buffer_size"
    if top.get("build") == "buffered":
        what = "rows put in the join buffer, over all refills"
    else:
        what = "rows in build phase"
    return f"{len(hash_joins)} hash join(s) — uses join_buffer_size (~{int(top['rows'])} {what})"


def analyze_plan(root):
    """Scan parsed EXPLAIN tree and return analysis dict.

    Returns a dict with:
      full_scans   - list of {table, rows, loops} for table-access nodes
      hash_joins   - list of {rows} for hash join nodes
      temp_tables  - list of {rows} for Materialize nodes
      filesorts    - list of {rows} for Sort nodes
      optimizer_features  - list of inferred optimizer feature strings
      optimizer_switches  - structured [{"name","value","explanation",...}]
      warnings     - list of human-readable warning strings
      suggestions  - list of actionable suggestion strings
    """
    full_scans = []
    hash_joins = []
    temp_tables = []
    filesorts = []
    range_scans = []  # secondary-index range scans (gate for the MRR advisor rule)
    has_icp = False
    has_bka = False
    has_semijoin = False
    has_antijoin = False
    has_nested_loop = False
    has_bnl = False  # Block Nested Loop: join buffer in use (Extra: "Using join buffer (Block Nested Loop)", type ALL/index/range)
    bnl_nodes = []   # list of {short_label, rows} for BNL-affected nodes
    misestimates = []  # see _row_misestimate
    has_covering = False
    # A plan with any measured row counter was executed (ANALYZE); its
    # operators without a counter never ran (MySQL writes null actual_rows
    # for an iterator with no Init call, explain_access_path.cc; MariaDB a
    # null r_rows for a table with no scan). A plan with none is estimated
    # only, so its scans are judged by the optimizer's estimates instead.
    all_nodes = list(flatten_nodes(root))
    rows_counted = any(_rows_measured(n.get("details") or {}) for n in all_nodes)
    est_loops = {} if rows_counted else _estimated_loops(root)

    def _scan(node):
        nonlocal has_icp, has_bka, has_semijoin, has_antijoin, has_nested_loop, has_bnl, has_covering
        details = node.get("details") or {}
        op = "" if is_knn_scan(details) else (details.get("operation") or "").lower()
        access_type = (details.get("access_type") or "").lower()
        join_algo = (details.get("join_algorithm") or "").lower()
        using_join_buffer = (details.get("using_join_buffer") or "").lower()
        rows = float(node.get("rows") or 0)
        short_label = (node.get("short_label") or "").strip()

        table_name = details.get("table_name")
        # A real base-table full scan is a LEAF. A "table scan" that has a
        # sub-plan (children) is reading a materialized intermediate — a
        # derived table, a CTE, or the <temporary> result of GROUP BY/DISTINCT —
        # which you cannot add an index to, so flagging it as a missing-index
        # full table scan is misleading. Two complementary signals exclude
        # these: the angle-bracket name (<temporary>, <derived N>, <subquery N>)
        # and, for named derived/CTE aliases (agg, sub, prod_stats, …), the
        # presence of children. Real base scans (leaf node, plain name) count.
        if access_type == "table" and table_name:
            is_materialized = any(
                (c.get("details") or {}).get("input_kind") not in ("select_list", "subquery")
                for c in node.get("children") or []) or table_name.startswith("<")
            estimated_scan = False
            if _rows_measured(details):
                scan_rows = float(details.get("actual_rows"))
                scan_loops = int(details.get("actual_loops") or 1)
            elif rows_counted:
                # Executed plan, but this table was never read.
                scan_rows, scan_loops = 0.0, 1
            else:
                # Estimated plan: judge the scan by the optimizer's estimate.
                # An unknown estimate keeps the structural finding.
                estimated_scan = True
                est = details.get("estimated_rows")
                scan_rows = float(est) if isinstance(est, (int, float)) and est >= 0 else None
                scan_loops = est_loops.get(node.get("node_id"), 1.0)
            # Skip trivial scans. An index can only beat a full scan when the
            # scan reads enough rows that random index seeks cost less than a
            # sequential page scan. A scan that touches very few rows TOTAL
            # (rows × loops) is 1-2 InnoDB pages — faster to scan than to seek,
            # and the optimizer itself declines an index there, so flagging it
            # "full table scan, add an index" is noise. Loops are load-bearing:
            # a 50-row table on the inner side of a 10k-row join (loops=10000)
            # touches 500k rows and IS worth flagging, so we gate on the product,
            # not the row count. Threshold is intentionally low (one page of a
            # narrow row ≈ 100+ rows) to only drop the clearly-trivial case.
            is_trivial = scan_rows is not None and scan_rows * scan_loops < _TRIVIAL_SCAN_ROWS
            if not is_materialized and not is_trivial:
                entry = {
                    "table": table_name,
                    "rows": scan_rows,
                    "loops": scan_loops,
                    "short_label": short_label,
                }
                if estimated_scan:
                    # rows/loops are optimizer estimates, not measurements.
                    entry["estimated"] = True
                full_scans.append(entry)

        if join_algo == "hash" or "hash join" in op:
            build_rows, build_kind = _hash_build_rows(node)
            hash_joins.append({"rows": build_rows, "build": build_kind, "short_label": short_label})

        if access_type == "materialize" or op.startswith("materialize"):
            temp_tables.append({"rows": _materialized_rows(node), "short_label": short_label})

        if access_type == "sort":
            filesorts.append({"rows": rows, "short_label": short_label,
                              "merge_passes": details.get("sort_merge_passes"),
                              "merge_passes_approx": details.get("sort_merge_passes_approx", False)})

        # Secondary-index range scan: the optimizer only considers MRR for
        # range access over a non-primary key.
        # Sources for the range signal:
        #   - MySQL 8.4 FORMAT=JSON: `index_access_type == "index_range_scan"`
        #   - MariaDB: normalized to `access_type == "range"` by
        #     _normalize_mariadb_table when raw access_type is "RANGE".
        # We intentionally DON'T include primary-key range scans — rows
        # already come out in PK order so MRR has nothing to do.
        idx_access_type = (details.get("index_access_type") or "").lower()
        is_range_access = (
            access_type == "range"
            or idx_access_type == "index_range_scan"
        )
        index_name = details.get("index_name") or ""
        if (is_range_access and index_name.upper() != "PRIMARY"
                and not details.get("covering")
                and not details.get("using_primary_key")):
            range_scans.append({
                "table": details.get("table_name") or "",
                "key": index_name,
                "rows": rows,
                "short_label": short_label,
            })

        if details.get("pushed_index_condition"):
            has_icp = True

        if "batch_key_access" in op or "batched_key_access" in op:
            has_bka = True

        if "semi" in op and "join" in op:
            has_semijoin = True

        if "anti" in op and "join" in op:
            has_antijoin = True

        if join_algo == "nested_loop" or ("nested loop" in op and "join" in op):
            has_nested_loop = True

        # BNL: "Using join buffer (Block Nested Loop)" in Extra; type ALL, index, or range (per MySQL docs)
        if using_join_buffer and "block" in using_join_buffer and "nested" in using_join_buffer:
            if access_type in ("table", "index", "range"):
                has_bnl = True
                bnl_nodes.append({"short_label": short_label, "rows": rows})

        if details.get("covering") is True:
            has_covering = True

        for child in node.get("children") or []:
            _scan(child)

    is_duckdb = root.get("engine") == "duckdb"
    if not is_duckdb:
        _scan(root)

    # Detect @@optimizer_switch flags that are actually visible in this plan
    # and surface a one-line explanation per flag.
    optimizer_switches = [] if is_duckdb else _detect_optimizer_switches(root)

    # Detect non-sargable join predicates (CONCAT/CAST/LOWER/… applied to
    # a join column). These are a common cause of "why is my plan so slow"
    # questions because the cost lives in the server layer and shows up as
    # a wide-base-no-pyramid shape on the flamegraph.
    nonsargable_joins = [] if is_duckdb else _detect_nonsargable_joins(root)

    features = []
    # Carry over the structured detections as display strings. Each feature
    # line is "<flag>=on — <explanation>" so callers that match by substring
    # (e.g. 'hash_join' in feature) still pass.
    for sw in optimizer_switches:
        features.append("{}={} — {}".format(sw["name"], sw["value"], sw["explanation"]))
    # Preserve the legacy "nested loop join" / "antijoin=on" lines that had
    # no dedicated optimizer_switch entry — keeps existing display behaviour.
    if not any(s["name"] == "block_nested_loop" for s in optimizer_switches) and has_nested_loop:
        features.append("nested loop join")
    if has_antijoin:
        features.append("antijoin=on")
    # A covering-index read (the index satisfies every column the query needs,
    # so no row lookup) is a real, positive plan feature worth surfacing. It is
    # NOT, however, evidence of the use_index_extensions optimizer_switch (see
    # the note in _detect_optimizer_switches) — so it is a plain feature line,
    # never an optimizer_switch claim.
    if has_covering:
        features.append("covering index")

    warnings = []
    suggestions = []

    # Non-sargable join predicate — this is usually the single most
    # impactful finding because it makes every index useless. We put it
    # FIRST in the warnings/suggestions lists so the advisor's primary-
    # action picker surfaces it above every other finding.
    if nonsargable_joins:
        preds = []
        for nsj in nonsargable_joins[:3]:
            # Trim long predicates so the warning line stays readable.
            p = nsj["predicate"]
            if len(p) > 80:
                p = p[:77] + "..."
            preds.append("{}(...) in {}".format(nsj["function"], p))
        warnings.append(
            "Non-sargable join predicate: "
            + "; ".join(preds)
            + " — a function wrapped around the join column prevents index use."
        )
        suggestions.append(
            "Rewrite the join condition to compare the bare column on both "
            "sides (e.g. 'a.id = b.other_id' instead of 'CONCAT(a.id)=CONCAT(b.other_id)'). "
            "Why: wrapping a column in a function means the optimizer cannot use any index "
            "on that column — every row-pair is evaluated in the server layer, making the "
            "cost O(outer × inner). Dropping the function lets MySQL/MariaDB pick an index "
            "lookup or hash join with real selectivity, typically 100–1000× faster on "
            "mid-sized tables."
        )

    misestimates.extend(_collect_misestimates(root))
    misestimate_msg = None
    if misestimates:
        misestimates.sort(key=lambda m: -m["ratio"])
        parts = []
        for m in misestimates[:3]:
            parts.append("{}{} (estimated {:,.0f}, actual {:,.0f} rows per loop, {:,.0f}\u00d7 {})".format(
                m["table"], " filter" if m["kind"] == "filter" else "",
                m["estimated"], m["actual"], m["ratio"],
                "under" if m["under"] else "over"))
        if len(misestimates) > 3:
            parts.append("{} more".format(len(misestimates) - 3))
        misestimate_msg = "Row estimate off by {:.0f}\u00d7 or more: {}".format(
            _MISESTIMATE_RATIO, "; ".join(parts))
        if root.get("engine") == "mariadb":
            misestimate_msg += (" (MariaDB counts rows examined before the WHERE "
                                "filter and does not show LIMIT, so only "
                                "underestimates are reported)")
        warnings.append(misestimate_msg)
        tables = list(dict.fromkeys(m["table"] for m in misestimates))
        first = tables[0]
        if root.get("engine") == "mariadb":
            # MariaDB writes the table's alias as table_name
            # (sql_select.cc: eta->table_name from real_table->alias), so the
            # name may not be a table ANALYZE TABLE can open.
            suggestions.append(
                "Refresh statistics with ANALYZE TABLE on the base {} behind "
                "{} {} (MariaDB plans show the alias used in the query, not the "
                "table name). If a filter on a non-indexed column stays "
                "misestimated, add a histogram with ANALYZE TABLE <table> "
                "PERSISTENT FOR COLUMNS (<column>) INDEXES (). Why: the "
                "optimizer picks join order and access methods from these "
                "estimates. InnoDB recalculates persistent statistics on its "
                "own only after about 10% of a table's rows change, and under "
                "the default use_stat_tables=PREFERABLY_FOR_QUERIES, ANALYZE "
                "TABLE collects column statistics and histograms only when you "
                "add PERSISTENT FOR.".format(
                    "tables" if len(tables) > 1 else "table",
                    "aliases" if len(tables) > 1 else "alias",
                    ", ".join(tables))
            )
        elif root.get("engine") != "duckdb":
            suggestions.append(
                "Refresh statistics with ANALYZE TABLE {}. If a filter on a "
                "non-indexed column stays misestimated, add a histogram: on MySQL "
                "8.0+, ANALYZE TABLE {} UPDATE HISTOGRAM ON <column> WITH 100 "
                "BUCKETS; on MariaDB, ANALYZE TABLE {} PERSISTENT FOR COLUMNS "
                "(<column>) INDEXES (). Why: the optimizer picks join order and "
                "access methods from these estimates. InnoDB recalculates "
                "persistent statistics on its own only after about 10% of a "
                "table's rows change, and on MariaDB, under the default "
                "use_stat_tables=PREFERABLY_FOR_QUERIES, ANALYZE TABLE collects "
                "column statistics and histograms only when you add PERSISTENT "
                "FOR.".format(", ".join(tables), first, first)
            )

    full_scan_msg = None
    if full_scans:
        full_scan_msg = "Full table scan: " + ", ".join(_full_scan_text(s) for s in full_scans)
        warnings.append(full_scan_msg)
        suggestions.append("Add indexes on filter/join columns to avoid full table scans")

    hash_join_msg = None
    if hash_joins:
        hash_join_msg = _hash_join_text(hash_joins)
        warnings.append(hash_join_msg)
        if root.get("engine") == "mariadb":
            # MariaDB BNLH refills the join buffer in memory and reads the
            # inner table once per refill (r_scans in join_matching_records,
            # sql/sql_join_cache.cc); it does not spill.
            suggestions.append(
                "Increase join_buffer_size if the hash join's inner table is read many "
                "times (its r_loops). Why: MariaDB fills the join buffer with outer rows "
                "and reads the inner table once per refill, so a larger buffer means "
                "fewer refills and fewer reads.")
        else:
            suggestions.append("Increase join_buffer_size if hash joins are slow or spill to disk")

    temp_table_msg = None
    if temp_tables:
        temp_table_msg = _temp_table_text(temp_tables)
        warnings.append(temp_table_msg)
        if root.get("engine") == "mariadb":
            # sql_select.cc: an in-memory (heap) internal temporary table holds
            # MY_MIN(tmp_memory_table_size, max_heap_table_size); tmp_table_size
            # is an alias of tmp_memory_table_size (sys_vars.cc).
            suggestions.append(TEMP_TABLE_SUGGESTION_MARIADB)
        else:
            # sql_tmp_table.cc: min(tmp_table_size, max_heap_table_size) applies
            # only to MEMORY (heap) tables; TempTable takes tmp_table_size as its
            # per-table limit (storage/temptable/src/handler.cc).
            suggestions.append(TEMP_TABLE_SUGGESTION_MYSQL)

    filesort_msg = None
    if filesorts:
        filesort_msg = _filesort_text(filesorts)
        warnings.append(filesort_msg)
        in_memory = all(f.get("merge_passes") == 0 for f in filesorts)
        suggestions.append(SORT_SUGGESTION_IN_MEMORY if in_memory else SORT_SUGGESTION)

    # BNL (Block Nested-Loop): per MySQL docs, signified by Extra="Using join buffer (Block Nested Loop)"
    # and type ALL/index/range. block_nested_loop optimizer_switch controls hash joins in MySQL 8.0.20+.
    if has_bnl:
        warnings.append(
            "Block Nested-Loop (BNL) join buffer detected — uses join_buffer_size "
            "(Extra: 'Using join buffer (Block Nested Loop)', type ALL/index/range)"
        )
        suggestions.append(
            "Add indexes to eliminate BNL full/index scans, or increase join_buffer_size. "
            "In MySQL 8.0.20+, set block_nested_loop=off to force hash join instead"
        )

    # Map each warning to the plan node(s) it refers to (for "where" hints and hover highlight)
    node_highlights = []  # list of {"short_label": str, "message": str}
    if full_scans:
        for s in full_scans:
            lbl = s.get("short_label") or ("Table scan [" + s["table"] + "]")
            node_highlights.append({"short_label": lbl, "message": full_scan_msg})
    if hash_joins:
        for h in hash_joins:
            lbl = h.get("short_label") or "Nested loop inner join"
            node_highlights.append({"short_label": lbl, "message": hash_join_msg})
    if temp_tables:
        for t in temp_tables:
            lbl = t.get("short_label") or "Materialize"
            node_highlights.append({"short_label": lbl, "message": temp_table_msg})
    if filesorts:
        for f in filesorts:
            lbl = f.get("short_label") or "Sort"
            node_highlights.append({"short_label": lbl, "message": filesort_msg})

    if misestimate_msg:
        for m in misestimates:
            node_highlights.append({"short_label": m["short_label"] or m["table"],
                                    "message": misestimate_msg})

    if bnl_nodes:
        bnl_msg = warnings[-1] if has_bnl and warnings else "Block Nested-Loop join buffer"
        # Find the actual BNL warning string
        for w in warnings:
            if "Block Nested-Loop" in w:
                bnl_msg = w
                break
        for b in bnl_nodes:
            lbl = b.get("short_label") or "Table scan"
            node_highlights.append({"short_label": lbl, "message": bnl_msg})

    # Map the non-sargable warning to the plan nodes that triggered it
    # so the HTML "Labeled" hint points at the right join(s).
    if nonsargable_joins:
        nsj_msg = next((w for w in warnings if "Non-sargable" in w), None)
        if nsj_msg:
            for nsj in nonsargable_joins:
                lbl = nsj.get("short_label") or "Join"
                node_highlights.append({"short_label": lbl, "message": nsj_msg})

    index_suggestions = _suggest_indexes(root)

    return {
        "full_scans": full_scans,
        "hash_joins": hash_joins,
        "temp_tables": temp_tables,
        "filesorts": filesorts,
        "range_scans": range_scans,
        "bnl_nodes": bnl_nodes,
        "nonsargable_joins": nonsargable_joins,
        "misestimates": misestimates,
        "optimizer_features": features,
        "optimizer_switches": optimizer_switches,
        "warnings": warnings,
        "suggestions": suggestions,
        "node_highlights": node_highlights,
        "index_suggestions": index_suggestions,
        "query_text_lines": [],   # populated by CLI via load_explain_json + format_sql
    }


def _how_to_read_lines(view_type):
    """Return (title, lines) for the 'How to read' section of the consolidated info panel."""
    if view_type == "bargraph":
        return "How to read", [
            "Bar width = self time (time in this operation only). Red and orange bars hold the largest share of the plan's time.",
            "Where a warning applies: hover the bar — it will show \u201cIn Query Analysis\u201d and the info panel lists the bar label.",
        ]
    if view_type in ("diagram", "workbench"):
        return "How to read", [
            "Data flows downward. Colors identify operators; arrow width represents estimated rows on a log scale.",
            "Join circles show the reported join type: left joins include the whole left circle; inner joins highlight the overlap.",
            "Select a node for details. Drag to pan, scroll gently to zoom, or use Fit and the zoom buttons.",
        ]
    if view_type == "flamegraph":
        return "How to read", [
            "Width = time for that operation (wider = slower). Bottom = query root; top = leaf table access.",
            "Click a frame to zoom in on that operation. Ctrl+F to search. Hover for time, rows and loops.",
            "Warnings below refer to specific operations by label (e.g. TABLE SCAN [users]).",
        ]
    if view_type == "tree":
        return "How to read", [
            "Each row = one plan operation. Indentation shows parent\u2192child (outer\u2192inner). Self = time in this op only; Total = including children.",
            "Click \u25be/\u25b8 to collapse/expand a subtree. Click a row to pin its details. Ctrl+F to search.",
            "Orange rows \u26a0 have a warning in the Query Analysis panel below.",
        ]
    return "How to read", ["Hover or select elements to see details. Warnings below refer to specific bars, cells, or nodes by label."]


def render_info_panel(analysis, x, y, width, view_type="bargraph"):
    """Return (svg_lines, panel_height) for a single consolidated info block.

    Combines: How to read (view-specific), Optimizer features, Warnings (with
    node labels), and Suggestions. Each section has a distinct background band.
    """
    pad_x = 16
    pad_y = 10
    line_h = 17
    section_hdr_h = 22
    title_h = 26
    section_gap = 6

    features = analysis.get("optimizer_features") or []
    warnings = analysis.get("warnings") or []
    suggestions = analysis.get("suggestions") or []
    node_highlights = analysis.get("node_highlights") or []

    query_text_lines = analysis.get("query_text_lines") or []
    index_suggestions = analysis.get("index_suggestions") or []

    sections = []

    # SQL query section — shown first so the artifact is self-contained
    if query_text_lines:
        sections.append(("Query", list(query_text_lines), "query"))

    how_title, how_lines = _how_to_read_lines(view_type)
    sections.append((how_title, how_lines, "how"))
    sections.append(("Optimizer features in this plan", features if features else ["None detected"], "feature"))

    if warnings:
        warning_with_where = []
        for w in warnings:
            warning_with_where.append(w)
            labels = [nh.get("short_label") or "" for nh in node_highlights if nh.get("message") == w]
            unique = list(dict.fromkeys(l for l in labels if l))
            if unique:
                where = "\u2192 Labeled: \u201c" + unique[0] + "\u201d"
                if len(unique) > 1:
                    where = "\u2192 Labeled: \u201c" + "\u201d, \u201c".join(unique[:3]) + ("\u201d\u2026" if len(unique) > 3 else "\u201d")
                warning_with_where.append(where)
        sections.append(("\u26a0  Warnings", warning_with_where, "warning"))

    if suggestions:
        sections.append(("Suggestions", ["\u2022  " + s for s in suggestions], "suggest"))

    if index_suggestions:
        idx_lines = []
        for hint in index_suggestions:
            idx_lines.append("\u2022  " + hint["reason"])
            idx_lines.append("    " + hint["ddl"])
        sections.append(("\U0001f4c8  Index suggestions (heuristic — verify before applying)", idx_lines, "index"))

    # Live-connection advisor output (only present when myflames was run
    # with connection flags). Each section is independent so sessions
    # without collected data don't get empty cards.
    env_warnings = analysis.get("environment_warnings") or []
    env_suggestions = analysis.get("environment_suggestions") or []
    collected_vars = analysis.get("collected_variables") or {}
    collected_schema = analysis.get("collected_schema") or {}
    collected_stats = analysis.get("collected_stats") or {}

    if env_warnings:
        sections.append((
            "\U0001f50d  Environment warnings (from collected server state)",
            ["\u26a0  " + w for w in env_warnings],
            "warning",
        ))
    if env_suggestions:
        sections.append((
            "\u2699  Environment tuning suggestions",
            ["\u2022  " + s for s in env_suggestions],
            "suggest",
        ))
    if collected_vars:
        lines_out = []
        # Only show variables that are non-empty and commonly-tuned — keep
        # the panel readable.  ``optimizer_switch`` is noisy but
        # load-bearing, so we include it.
        SHOW = (
            "version", "innodb_buffer_pool_size", "innodb_log_file_size",
            "innodb_flush_log_at_trx_commit",
            "sort_buffer_size", "join_buffer_size",
            "tmp_table_size", "max_heap_table_size",
            "optimizer_switch",
        )
        for name in SHOW:
            if name in collected_vars and collected_vars[name]:
                lines_out.append(name + " = " + str(collected_vars[name]))
        if lines_out:
            sections.append((
                "Collected session variables",
                lines_out, "feature",
            ))
    if collected_stats:
        lines_out = []
        for t, s in collected_stats.items():
            lines_out.append("{}: rows={}, data={}, idx={}".format(
                t,
                s.get("table_rows", 0),
                s.get("data_length", 0),
                s.get("index_length", 0),
            ))
        sections.append((
            "Collected table stats (information_schema.tables)",
            lines_out, "feature",
        ))
    if collected_schema:
        lines_out = []
        for t, p in collected_schema.items():
            cols = len(p.get("columns") or [])
            idxs = ", ".join((i.get("name") or "PRIMARY") for i in (p.get("indexes") or []))
            lines_out.append("{} — {} cols, indexes: {}".format(t, cols, idxs or "none"))
        sections.append((
            "Collected schema (SHOW CREATE TABLE)",
            lines_out, "feature",
        ))

    # Word-wrap text to fit panel width (approx 6.2px per char for 11px Arial)
    max_chars = max(60, int((width - pad_x * 2 - 30) / 6.2))

    def _wrap(t):
        """Word-wrap a single string into a list of lines fitting max_chars."""
        if len(t) <= max_chars:
            return [t]
        words = t.split(" ")
        result, current = [], ""
        for word in words:
            if not current:
                current = word
            elif len(current) + 1 + len(word) <= max_chars:
                current += " " + word
            else:
                result.append(current)
                current = word
        if current:
            result.append(current)
        return result or [t]

    # Pre-compute wrapped content so height calculation is accurate
    wrapped_sections = []
    for sec_title, content, kind in sections:
        wrapped_content = []
        for line_text in content:
            wrapped_content.extend(_wrap(line_text))
        wrapped_sections.append((sec_title, wrapped_content, kind))

    total_content_lines = sum(len(c) for _, c, _ in wrapped_sections)
    panel_height = (pad_y * 2 + title_h + 8
                    + len(wrapped_sections) * (section_hdr_h + 4)
                    + total_content_lines * line_h
                    + len(wrapped_sections) * section_gap + 8)
    panel_height = max(panel_height, 80)

    lines = []
    # Outer card
    lines.append(
        f'<rect x="{x}" y="{y}" width="{width}" height="{panel_height}" '
        f'fill="#f8f9fc" stroke="#c5cae9" stroke-width="1.5" rx="8"/>'
    )

    cy = y + pad_y
    # Title bar
    lines.append(
        f'<rect x="{x}" y="{cy}" width="{width}" height="{title_h + 4}" fill="#e8eaf6" rx="6"/>'
    )
    lines.append(
        f'<rect x="{x}" y="{cy + 6}" width="{width}" height="{title_h - 2}" fill="#e8eaf6"/>'
    )
    lines.append(
        f'<text x="{x + pad_x}" y="{cy + 19}" font-family="Arial,sans-serif" font-size="13" '
        f'font-weight="bold" fill="#283593">How to read \u00b7 Query Analysis</text>'
    )
    cy += title_h + 12

    # Section style map: (header_bg, header_text_color, content_text_color, content_font)
    _STYLES = {
        "how":     ("#f1f8e9", "#33691e", "#455a64",  "Arial,sans-serif"),
        "feature": ("#e3f2fd", "#0d47a1", "#1565c0",  "Arial,sans-serif"),
        "warning": ("#fff3f3", "#b71c1c", "#c62828",  "Arial,sans-serif"),
        "suggest": ("#e8f5e9", "#1b5e20", "#2e7d32",  "Arial,sans-serif"),
        "query":   ("#f5f5f5", "#37474f", "#263238",  "Courier New,Courier,monospace"),
        "index":   ("#fff8e1", "#e65100", "#bf360c",  "Courier New,Courier,monospace"),
    }

    for sec_title, content, kind in wrapped_sections:
        style = _STYLES.get(kind, ("#f5f5f5", "#333", "#555", "Arial,sans-serif"))
        hdr_bg, hdr_color, content_color, content_font = style
        # Section header band
        lines.append(
            f'<rect x="{x + 4}" y="{cy}" width="{width - 8}" height="{section_hdr_h}" '
            f'fill="{hdr_bg}" rx="4"/>'
        )
        lines.append(
            f'<text x="{x + pad_x}" y="{cy + 15}" font-family="Arial,sans-serif" '
            f'font-size="11" font-weight="bold" fill="{hdr_color}">{xml_escape(sec_title)}</text>'
        )
        cy += section_hdr_h + 4
        for line_text in content:
            lines.append(
                f'<text x="{x + pad_x + 10}" y="{cy + line_h - 4}" font-family="{content_font}" '
                f'font-size="11" fill="{content_color}">{xml_escape(line_text)}</text>'
            )
            cy += line_h
        cy += section_gap

    return lines, panel_height
