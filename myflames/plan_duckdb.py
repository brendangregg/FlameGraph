"""Normalize DuckDB EXPLAIN / ANALYZE JSON profiles into myflames trees.

Supports:
  - DuckDB 2.0 JSON profiles (MariaDB ha_duckdb plugin): root dict with
    ``query``/phase groups and ``operator`` list.
  - DuckDB 1.5 JSON profiles (AliSQL): root dict with ``latency``/``cpu_time``
    and ``children`` list using ``operator_name`` / ``operator_timing``.
  - Plain ``EXPLAIN (FORMAT JSON)``: top-level array of ``{name, children,
    extra_info}`` nodes (estimates only, no timings).

Called only from :func:`myflames.parser.parse_explain` (and
:func:`is_duckdb_profile` from :mod:`myflames.plan_input`). Python 3.7+
syntax, stdlib only.
"""
import io
import itertools
import json
import math
import re

MAX_DEPTH = 80
MAX_EXTRA_STR = 512
MAX_EXTRA_LIST = 16
ERROR_BOUND = 300

# Same numeric bounds as parser._PLAN_COUNT_MAX and parser._PLAN_TIME_MAX_MS.
_COUNT_MAX = float(2 ** 64)
_TIME_MAX_MS = 1e15
_TIME_MAX_S = 1e12

_PLAIN_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
_PLAN_KEY_RE = re.compile(r"(?:^|\r?\n)(?:analyzed_plan|physical_plan)(?:[ \t]+|$)")
_DUCKDB_ERROR_RE = re.compile(r"^(?:\[DuckDB\]\s*)?[A-Za-z][A-Za-z ]*Error:")

_WRAPPER_OPS = frozenset({"RESULT_COLLECTOR", "EXPLAIN_ANALYZE"})
_PHASE_KEYS = frozenset({"query", "system", "optimizer", "planner", "physical_planner", "parser", "io"})
_OPERATOR_MARKERS = frozenset({"timing", "intermediate_rows", "extra_info", "type"})

_MYSQL_MARIADB_KEYS = frozenset({
    "query_block", "query_plan", "operation", "inputs", "nested_loop",
    "table", "access_type", "table_name", "cost_info",
    "rows_examined_per_scan", "r_rows", "r_loops", "r_total_time_ms",
    "select_id",
})

_JOIN_TYPE_MAP = {
    "INNER": ("inner", "Inner"),
    "LEFT": ("left", "Left"),
    "RIGHT": ("right", "Right"),
    "OUTER": ("full", "Full outer"),
    "FULL": ("full", "Full outer"),
    "FULL OUTER": ("full", "Full outer"),
    "SEMI": ("semi", "Semi"),
    "RIGHT_SEMI": ("semi", "Right semi"),
    "ANTI": ("anti", "Anti"),
    "RIGHT_ANTI": ("anti", "Right anti"),
    "CROSS": ("cross", "Cross"),
    "MARK": ("unknown", "Mark"),
    "SINGLE": ("unknown", "Single"),
}

_AGGREGATE_LABELS = {
    "HASH_GROUP_BY": "Hash group by",
    "PERFECT_HASH_GROUP_BY": "Perfect hash group by",
    "UNGROUPED_AGGREGATE": "Ungrouped aggregate",
    "SIMPLE_AGGREGATE": "Simple aggregate",
}


def _bound_str(value, limit=MAX_EXTRA_STR):
    if len(value) <= limit:
        return value
    return value[:limit] + "\u2026"


def _has_mysql_mariadb_keys(data):
    """Iterative check that a candidate list contains no MySQL/MariaDB keys."""
    stack = [(data, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            return True
        if isinstance(item, dict):
            for key, value in item.items():
                if key in _MYSQL_MARIADB_KEYS:
                    return True
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(item, list):
            for value in item:
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
    return False


def is_duckdb_profile(data):
    """Return True if *data* matches one of the DuckDB profile shapes."""
    if isinstance(data, dict):
        if "operation" in data or "query_block" in data or "query_plan" in data:
            return False
        ops = data.get("operator")
        if isinstance(ops, list) and len(ops) > 0:
            if all(isinstance(item, dict) and "name" in item for item in ops):
                if _PHASE_KEYS.intersection(data):
                    return True
                # Only operator nodes establish the dialect, not arbitrary
                # nested metadata. Bound this walk like shape validation.
                stack = [(item, 0) for item in ops]
                while stack:
                    item, depth = stack.pop()
                    if not isinstance(item, dict) or depth > MAX_DEPTH:
                        continue
                    if _OPERATOR_MARKERS.intersection(item):
                        return True
                    children = item.get("children")
                    if isinstance(children, list):
                        stack.extend((child, depth + 1) for child in children)
        if "latency" in data or "cpu_time" in data:
            children = data.get("children")
            if isinstance(children, list) and len(children) > 0:
                if all(isinstance(item, dict) and "operator_name" in item for item in children):
                    return True
        return False
    if isinstance(data, list) and len(data) > 0:
        if all(isinstance(item, dict) and "name" in item and
               isinstance(item.get("extra_info"), dict) for item in data):
            return not _has_mysql_mariadb_keys(data)
    return False


def _validate_raw_shape(data):
    """Iterative depth and finite-float check before recursive normalization."""
    stack = [(data, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise ValueError("This plan is too deeply nested (maximum 80 levels).")
        if isinstance(item, dict):
            for value in item.values():
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError("Plan numbers must be finite.")
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(item, list):
            for value in item:
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError("Plan numbers must be finite.")
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))


def _check_time_ms(value, field_name):
    """Validate DuckDB timing in seconds and return milliseconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("DuckDB field \"%s\" must be a finite number." % field_name)
    try:
        seconds = float(value)
    except OverflowError:
        raise ValueError("DuckDB field \"%s\" is out of range." % field_name) from None
    if not math.isfinite(seconds) or seconds < 0 or seconds > _TIME_MAX_S:
        raise ValueError(
            "DuckDB field \"%s\" must be a finite nonnegative number up to %g ms."
            % (field_name, _TIME_MAX_MS)
        )
    ms = seconds * 1000.0
    if not math.isfinite(ms) or ms > _TIME_MAX_MS:
        raise ValueError(
            "DuckDB field \"%s\" must be a finite nonnegative number up to %g ms."
            % (field_name, _TIME_MAX_MS)
        )
    return ms


def _check_count(value, field_name):
    """Validate DuckDB row or row-group counter within parser bounds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("DuckDB field \"%s\" must be a finite number." % field_name)
    try:
        num = float(value)
    except OverflowError:
        raise ValueError("DuckDB field \"%s\" is out of range." % field_name) from None
    if not math.isfinite(num) or num < 0 or num > _COUNT_MAX:
        raise ValueError(
            "DuckDB field \"%s\" must be a finite nonnegative number up to %g."
            % (field_name, _COUNT_MAX)
        )
    if isinstance(value, int):
        return value
    return num


def _extra_scalar(extra_info, key):
    if key not in extra_info or extra_info[key] is None:
        return ""
    value = extra_info[key]
    if not isinstance(value, str):
        raise ValueError("DuckDB extra_info field \"%s\" must be a string." % key)
    return _bound_str(value.strip())


def _extra_list(extra_info, key):
    if key not in extra_info or extra_info[key] is None:
        return []
    value = extra_info[key]
    if isinstance(value, str):
        text = value.strip()
        return [_bound_str(text)] if text else []
    if isinstance(value, list):
        items = []
        for entry in value:
            if not isinstance(entry, str):
                raise ValueError("DuckDB extra_info field \"%s\" must contain only strings." % key)
            cleaned = entry.strip()
            if cleaned:
                items.append(cleaned)
        return [_bound_str(item) for item in items[:MAX_EXTRA_LIST]]
    raise ValueError("DuckDB extra_info field \"%s\" must be a string or list of strings." % key)


def _extra_text(extra_info, *keys):
    for key in keys:
        if key not in extra_info or extra_info[key] is None:
            continue
        value = extra_info[key]
        if isinstance(value, str):
            text = value.strip()
            if text:
                return _bound_str(text)
        elif isinstance(value, list):
            items = []
            for entry in value:
                if not isinstance(entry, str):
                    raise ValueError("DuckDB extra_info field \"%s\" must contain only strings." % key)
                cleaned = entry.strip()
                if cleaned:
                    items.append(cleaned)
            if items:
                limited = items[:MAX_EXTRA_LIST]
                joined = ", ".join(limited)
                bounded = _bound_str(joined)
                if len(items) > MAX_EXTRA_LIST and not bounded.endswith("\u2026"):
                    bounded = _bound_str(bounded + ", \u2026")
                return bounded
        else:
            raise ValueError("DuckDB extra_info field \"%s\" must be a string or list of strings." % key)
    return ""


def _parse_table_ref(raw_table):
    """Extract (schema_name, table_name), stripping __duckdb/duckdb catalog."""
    if not raw_table:
        return "", ""
    parts = [part.strip() for part in raw_table.split(".")]
    cleaned = []
    for part in parts:
        if len(part) >= 2 and part[0] == '"' and part[-1] == '"':
            part = part[1:-1]
        if part:
            cleaned.append(part)
    if not cleaned:
        return "", ""
    if len(cleaned) >= 3:
        if cleaned[0].lower() in ("__duckdb", "duckdb"):
            schema = cleaned[1]
            table = ".".join(cleaned[2:])
        else:
            schema = cleaned[-2]
            table = cleaned[-1]
    elif len(cleaned) == 2:
        if cleaned[0].lower() in ("__duckdb", "duckdb"):
            schema = ""
            table = cleaned[1]
        else:
            schema = cleaned[0]
            table = cleaned[1]
    else:
        schema = ""
        table = cleaned[0]
    return _bound_str(schema), _bound_str(table)


def _estimated_rows(extra_info):
    if "Estimated Cardinality" not in extra_info or extra_info["Estimated Cardinality"] is None:
        return None
    raw = extra_info["Estimated Cardinality"]
    if not isinstance(raw, str):
        raise ValueError("DuckDB extra_info \"Estimated Cardinality\" must be a string.")
    text = raw.strip()
    if not text or not _PLAIN_NUMBER_RE.fullmatch(text):
        return None
    try:
        value = float(text)
    except OverflowError:
        raise ValueError("DuckDB Estimated Cardinality is out of range.") from None
    if not math.isfinite(value):
        raise ValueError("DuckDB Estimated Cardinality must be finite.")
    return value


def _join_type_info(extra_info):
    raw = _extra_scalar(extra_info, "Join Type")
    if not raw:
        return "unknown", ""
    upper = raw.upper()
    if upper in _JOIN_TYPE_MAP:
        return _JOIN_TYPE_MAP[upper]
    return "unknown", _bound_str(raw.capitalize(), 64)


def _build_operator_node(op_name, op_type, extra_info):
    """Build the MySQL-shaped node dict fields for one DuckDB operator."""
    kind = op_type or op_name
    node = {}

    if kind == "TABLE_SCAN" or op_name in ("SEQ_SCAN", "TABLE_SCAN"):
        raw_table = _extra_scalar(extra_info, "Table")
        schema_name, table_name = _parse_table_ref(raw_table)
        node["access_type"] = "table"
        if table_name:
            node["table_name"] = table_name
        if schema_name:
            node["schema_name"] = schema_name
        filt = _extra_text(extra_info, "Filters")
        if filt:
            node["condition"] = filt
        node["operation"] = (
            "Table scan on %s (DuckDB)" % table_name
            if table_name else "Table scan (DuckDB)"
        )
        return node

    if kind == "HASH_JOIN" or op_name == "HASH_JOIN":
        jt, jt_label = _join_type_info(extra_info)
        conds = _extra_list(extra_info, "Conditions")
        cond_text = _extra_text(extra_info, "Conditions")
        node["access_type"] = "join"
        node["join_algorithm"] = "hash"
        node["join_type"] = jt
        if conds:
            node["hash_condition"] = conds
        base = "%s hash join" % jt_label if jt_label else "Hash join"
        if cond_text:
            node["operation"] = "%s (%s) (DuckDB)" % (base, cond_text)
        else:
            node["operation"] = "%s (DuckDB)" % base
        return node

    if kind in ("NESTED_LOOP_JOIN", "PIECEWISE_MERGE_JOIN", "BLOCKWISE_NL_JOIN", "CROSS_PRODUCT") or op_name in (
        "NESTED_LOOP_JOIN", "PIECEWISE_MERGE_JOIN", "BLOCKWISE_NL_JOIN", "CROSS_PRODUCT"
    ):
        nl_kind = kind if kind in ("NESTED_LOOP_JOIN", "PIECEWISE_MERGE_JOIN", "BLOCKWISE_NL_JOIN", "CROSS_PRODUCT") else op_name
        node["access_type"] = "join"
        node["join_algorithm"] = "nested_loop"
        if nl_kind == "CROSS_PRODUCT":
            node["join_type"] = "cross"
            node["operation"] = "Cross join (DuckDB)"
            return node
        jt, jt_label = _join_type_info(extra_info)
        node["join_type"] = jt
        cond_text = _extra_text(extra_info, "Conditions", "Condition", "Filters")
        if cond_text:
            node["condition"] = cond_text
        if nl_kind == "NESTED_LOOP_JOIN":
            base = "Nested loop %s join" % jt_label.lower() if jt_label else "Nested loop join"
        elif nl_kind == "PIECEWISE_MERGE_JOIN":
            base = "%s piecewise merge join" % jt_label if jt_label else "Piecewise merge join"
        else:
            base = "%s blockwise nested loop join" % jt_label if jt_label else "Blockwise nested loop join"
        if cond_text:
            node["operation"] = "%s (%s) (DuckDB)" % (base, cond_text)
        else:
            node["operation"] = "%s (DuckDB)" % base
        return node

    if kind in _AGGREGATE_LABELS or op_name in _AGGREGATE_LABELS:
        agg_key = kind if kind in _AGGREGATE_LABELS else op_name
        node["access_type"] = "aggregate"
        node["operation"] = "%s (DuckDB)" % _AGGREGATE_LABELS[agg_key]
        return node

    if kind in ("ORDER_BY", "TOP_N") or op_name in ("ORDER_BY", "TOP_N"):
        sort_key = kind if kind in ("ORDER_BY", "TOP_N") else op_name
        node["access_type"] = "sort"
        order_by = _extra_text(extra_info, "Order By", "Orders")
        if sort_key == "TOP_N":
            top_val = _extra_scalar(extra_info, "Top")
            head = "Top %s" % top_val if top_val else "Top N"
            node["operation"] = "%s: %s (DuckDB)" % (head, order_by) if order_by else "%s (DuckDB)" % head
        else:
            node["operation"] = "Order by: %s (DuckDB)" % order_by if order_by else "Order by (DuckDB)"
        return node

    if kind == "FILTER" or op_name == "FILTER":
        node["access_type"] = "filter"
        cond_text = _extra_text(extra_info, "Filters", "Expression", "Conditions")
        if cond_text:
            node["condition"] = cond_text
            node["operation"] = "Filter: %s (DuckDB)" % cond_text
        else:
            node["operation"] = "Filter (DuckDB)"
        return node

    if kind in ("STREAMING_LIMIT", "LIMIT") or op_name in ("STREAMING_LIMIT", "LIMIT"):
        lim_key = kind if kind in ("STREAMING_LIMIT", "LIMIT") else op_name
        node["access_type"] = "limit"
        lim_val = _extra_scalar(extra_info, "Limit")
        base = "Streaming limit" if lim_key == "STREAMING_LIMIT" else "Limit"
        node["operation"] = "%s %s (DuckDB)" % (base, lim_val) if lim_val else "%s (DuckDB)" % base
        return node

    if kind == "PROJECTION" or op_name == "PROJECTION":
        node["operation"] = "Projection (DuckDB)"
        return node

    node["operation"] = "%s (DuckDB)" % _bound_str(op_name)
    return node


def _normalize_operator_list(raw_ops, dialect, estimates_only):
    """Recursively normalize a list of DuckDB operator dicts, dropping wrappers."""
    out = []
    for raw_op in raw_ops:
        if not isinstance(raw_op, dict):
            raise ValueError("DuckDB operator node must be an object.")
        if dialect == "1.5":
            op_name = raw_op.get("operator_name")
            op_type = raw_op.get("operator_type")
            name_field = "operator_name"
            type_field = "operator_type"
        else:
            op_name = raw_op.get("name")
            op_type = raw_op.get("type")
            name_field = "name"
            type_field = "type"

        if not isinstance(op_name, str) or not op_name.strip():
            raise ValueError("DuckDB operator %s must be a non-empty string." % name_field)
        op_name = op_name.strip()
        if op_type is not None:
            if not isinstance(op_type, str):
                raise ValueError("DuckDB operator %s must be a string or null." % type_field)
            op_type = op_type.strip()
        else:
            op_type = ""

        extra_info = raw_op.get("extra_info")
        if extra_info is None:
            extra_info = {}
        elif not isinstance(extra_info, dict):
            raise ValueError("DuckDB operator extra_info must be an object or null.")

        raw_children = raw_op.get("children")
        if raw_children is None:
            raw_children = []
        elif not isinstance(raw_children, list):
            raise ValueError("DuckDB operator children must be a list.")

        if not estimates_only:
            time_field = "operator_timing" if dialect == "1.5" else "timing"
            raw_time = raw_op.get(time_field)
            own_ms = _check_time_ms(raw_time, time_field)
            rows_field = "operator_cardinality" if dialect == "1.5" else "intermediate_rows"
            actual_rows = None
            if rows_field in raw_op and raw_op[rows_field] is not None:
                actual_rows = _check_count(raw_op[rows_field], rows_field)
            if "operator_rows_scanned" in raw_op and raw_op["operator_rows_scanned"] is not None:
                _check_count(raw_op["operator_rows_scanned"], "operator_rows_scanned")
        else:
            own_ms = None
            actual_rows = None

        norm_children = _normalize_operator_list(raw_children, dialect, estimates_only)

        if (op_name in _WRAPPER_OPS or op_type in _WRAPPER_OPS or
                (dialect == "1.5" and (op_name == "QUERY" or op_type == "QUERY"))):
            out.extend(norm_children)
            continue

        node = _build_operator_node(op_name, op_type, extra_info)
        node["inputs"] = norm_children

        est = _estimated_rows(extra_info)
        if est is not None:
            node["estimated_rows"] = est

        if not estimates_only:
            children_ms = sum(c["actual_last_row_ms"] for c in norm_children)
            node["duckdb_self_ms"] = own_ms
            node["actual_last_row_ms"] = own_ms + children_ms
            node["actual_loops"] = 1
            if actual_rows is not None:
                node["actual_rows"] = actual_rows

        if node.get("access_type") == "table":
            for counter_key in ("rows_scanned", "row_groups_scanned", "total_row_groups_to_scan"):
                source_key = "operator_rows_scanned" if dialect == "1.5" and counter_key == "rows_scanned" else counter_key
                if source_key in raw_op and raw_op[source_key] is not None:
                    node[counter_key] = _check_count(raw_op[source_key], source_key)

        out.append(node)
    return out


def _has_operator_timings(raw_ops, dialect):
    """Require complete timing coverage; an explicit measured zero counts."""
    time_field = "operator_timing" if dialect == "1.5" else "timing"
    present = missing = False
    stack = list(raw_ops)
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue  # Normalization reports malformed operator structures.
        if node.get(time_field) is None:
            missing = True
        else:
            present = True
        children = node.get("children")
        if isinstance(children, list):
            stack.extend(children)
    if present and missing:
        raise ValueError("DuckDB profile has timing for some operators but not others")
    return present


def normalize(data):
    """Normalize a DuckDB 2.0, DuckDB 1.5, or plain EXPLAIN profile into one root dict."""
    if not isinstance(data, (dict, list)):
        raise ValueError("Expected a DuckDB query profile object or array.")
    _validate_raw_shape(data)

    if isinstance(data, dict) and "operator" in data:
        if "operation" in data or "query_block" in data or "query_plan" in data:
            raise ValueError("Not a recognized DuckDB query profile.")
        dialect = "2.0"
        estimates_only = False
        raw_ops = data.get("operator")
        if not isinstance(raw_ops, list) or not raw_ops:
            raise ValueError("DuckDB 2.0 profile \"operator\" must be a non-empty list.")
        query = data.get("query")
        if query is not None and not isinstance(query, dict):
            raise ValueError("DuckDB 2.0 profile \"query\" must be an object.")
        query = query or {}
        cpu_ms = _check_time_ms(query["cpu_time"], "cpu_time") if query.get("cpu_time") is not None else None
        wall_ms = _check_time_ms(query["total_time"], "total_time") if query.get("total_time") is not None else None
    elif isinstance(data, dict) and ("latency" in data or "cpu_time" in data):
        if "operation" in data or "query_block" in data or "query_plan" in data:
            raise ValueError("Not a recognized DuckDB query profile.")
        dialect = "1.5"
        estimates_only = False
        raw_ops = data.get("children")
        if not isinstance(raw_ops, list) or not raw_ops:
            raise ValueError("DuckDB 1.5 profile \"children\" must be a non-empty list.")
        cpu_ms = _check_time_ms(data["cpu_time"], "cpu_time") if data.get("cpu_time") is not None else None
        wall_ms = _check_time_ms(data["latency"], "latency") if data.get("latency") is not None else None
    elif isinstance(data, list):
        if not data or _has_mysql_mariadb_keys(data):
            raise ValueError("Not a recognized DuckDB EXPLAIN plan.")
        dialect = None
        estimates_only = True
        raw_ops = data
        cpu_ms = None
        wall_ms = None
    else:
        raise ValueError("Not a recognized DuckDB query profile.")

    operator_estimates_only = estimates_only or not _has_operator_timings(raw_ops, dialect)
    estimates_only = operator_estimates_only and cpu_ms is None
    inputs = _normalize_operator_list(raw_ops, dialect, operator_estimates_only)
    if not inputs:
        raise ValueError("DuckDB profile contains no plan operators.")

    root = {
        "operation": "DuckDB query",
        "inputs": inputs,
    }
    if estimates_only:
        root["duckdb_estimates_only"] = True
    else:
        # A query CPU total can exist without operator measurements. Keep
        # that total at the root without manufacturing measured child zeroes.
        children_ms = sum(c.get("actual_last_row_ms", 0.0) for c in inputs)
        root_total_ms = cpu_ms if cpu_ms is not None else children_ms
        root["actual_last_row_ms"] = root_total_ms
        root["duckdb_self_ms"] = max(0.0, root_total_ms - children_ms)
        root["actual_loops"] = 1
        if len(inputs) == 1 and "actual_rows" in inputs[0]:
            root["actual_rows"] = inputs[0]["actual_rows"]
        root["duckdb_dialect"] = dialect
        if cpu_ms is not None:
            root["duckdb_cpu_ms"] = cpu_ms
        if wall_ms is not None:
            root["duckdb_wall_ms"] = wall_ms
    return root


#: DuckDB 2.0.1's JSON profiler writes this object instead of a profile for a
#: query it answers from table statistics, such as a plain COUNT(*) (lab,
#: MariaDB 11.8.10 plugin 2.0.1; plain EXPLAIN shows one COLUMN_DATA_SCAN).
ERROR_PROFILE_TEXT = ("DuckDB returned no profile for this query: its JSON profiler reported an error. "
                      "DuckDB does this for a query it answers from table statistics, such as a plain COUNT(*).")


def is_error_profile(data):
    """True for DuckDB's ``{"result": "error"}`` stand-in for a profile."""
    return isinstance(data, dict) and set(data) == {"result"} and data.get("result") == "error"


def _first_error_line(text):
    """Extract a bounded first DuckDB error line (up to 300 chars)."""
    lines = itertools.islice(io.StringIO(text, newline=None), 64)
    non_empty = [line.strip() for line in lines if line.strip()]
    # Skip optional client column header from mariadb/mysql -e without -N.
    if non_empty and (non_empty[0] == "RESULT" or non_empty[0].startswith("run_in_duckdb(")):
        non_empty = non_empty[1:]
    for line in non_empty:
        if _DUCKDB_ERROR_RE.match(line):
            return line[:ERROR_BOUND - 1] + "\u2026" if len(line) > ERROR_BOUND else line
    if non_empty:
        line = non_empty[0]
        prefix = "No DuckDB plan found: "
        avail = ERROR_BOUND - len(prefix)
        if len(line) > avail:
            line = line[:avail - 1] + "\u2026"
        return prefix + line
    return "Empty run_in_duckdb output."


def profile_from_run_in_duckdb(text):
    """Validate bare JSON or the profile cell in run_in_duckdb / dbms_duckdb text."""
    # Local import avoids the plan_input -> parser -> plan_duckdb cycle.
    from .plan_input import MAX_PLAN
    if not isinstance(text, str):
        raise ValueError("Empty run_in_duckdb output.")
    if len(text.encode("utf-8")) > MAX_PLAN:
        raise ValueError("DuckDB profile exceeds the plan size limit (%d bytes)." % MAX_PLAN)
    if not text.strip():
        raise ValueError("Empty run_in_duckdb output.")
    def extract(pos, bare=False):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos == len(text) or text[pos] not in "{[":
            return None
        try:
            decoded, end = json.JSONDecoder().raw_decode(text, pos)
        except RecursionError:
            raise ValueError("This plan is too deeply nested (maximum 80 levels).") from None
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in DuckDB profile: %s" % exc) from None
        if is_error_profile(decoded):
            raise ValueError(ERROR_PROFILE_TEXT)
        if bare and text[end:].strip():
            raise ValueError("Unexpected text after the DuckDB profile.")
        if not is_duckdb_profile(decoded):
            raise ValueError("Not a recognized DuckDB query profile.")
        # Both transport shapes use the normalizer's shape, depth, timing and
        # count bounds. The endpoint must not return unvalidated profile JSON.
        normalize(decoded)
        return text[pos:end]

    if text.lstrip().startswith(('{', '[')):
        return extract(0, bare=True)
    for match in _PLAN_KEY_RE.finditer(text):
        result = extract(match.end())
        if result is not None:
            return result
    raise ValueError(_first_error_line(text))
