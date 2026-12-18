"""Copy-only literal hiding for shared plans, never executable SQL rewriting.

With unknown SQL mode the union of both quote interpretations is hidden. This
can hide extra text in ambiguous SQL, but does not expose the other mode's data.
SQL comments are removed too: they can contain arbitrary private text.
"""
import re

_NUMBER = re.compile(r'(?:0[xX][0-9a-fA-F]+|0[bB][01]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)')
_WORD = re.compile(r'[\w$]+', re.UNICODE)
_COMPARISON = re.compile(r'<=>|<>|!=|<=|>=|[=<>]')


def _quoted_end(text, start, backslash_escapes, identifier=False):
    quote, i, size = text[start], start + 1, len(text)
    while i < size:
        if text[i] == quote:
            i += 1
            if i < size and text[i] == quote:
                i += 1
                continue
            break
        if text[i] == "\\" and (backslash_escapes or identifier):
            i += 2
        else:
            i += 1
    return min(i, size)


def _tokens(text, backslash_escapes, ansi_quotes, prose=False):
    """Yield SQL token spans without interpreting identifiers as numbers."""
    i, size = 0, len(text)
    while i < size:
        start = i
        if not prose and text.startswith('/*', i):
            end = text.find('*/', i + 2)
            i = size if end < 0 else end + 2
            yield 'comment', start, i
            continue
        if not prose and (text[i] == '#' or (text.startswith('--', i) and
                              (i + 2 == size or text[i + 2].isspace()))):
            end = text.find('\n', i)
            i = size if end < 0 else end
            yield 'comment', start, i
            continue
        quote = text[i]
        # Apostrophes within prose words are punctuation, not SQL quotes.
        if prose and quote == "'" and i > 0 and text[i - 1].isalnum():
            i += 1
            yield 'symbol', start, i
            continue
        if quote in "'\"`":
            identifier = quote == '`' or (quote == '"' and ansi_quotes)
            i = _quoted_end(text, i, backslash_escapes, identifier)
            yield 'identifier' if identifier else 'literal', start, i
            continue
        # X'AB', B'01', N'...', _utf8mb4'...' are single literal tokens.
        if (quote.isalpha() or quote == '_'):
            word = _WORD.match(text, i)
            i = word.end() if word else i + 1
            prefix = text[start:i]
            if i < size and text[i] == "'" and (prefix.lower() in ('x', 'b', 'n') or prefix.startswith('_')):
                end = _quoted_end(text, i, backslash_escapes)
                yield 'literal', start, end
                i = end
            else:
                yield 'word', start, i
            continue
        number = _NUMBER.match(text, i)
        if number:
            end = number.end()
            # 123column and column123 are identifiers, not numeric constants.
            if end == size or not (text[end].isalnum() or text[end] in '_$'):
                yield 'number', start, end
                i = end
                continue
        if quote.isdigit():
            word = _WORD.match(text, i)
            i = word.end() if word else i + 1
            yield 'word', start, i
        else:
            comparison = _COMPARISON.match(text, i)
            i = comparison.end() if comparison else i + 1
            if not quote.isspace():
                yield 'comparison' if comparison else 'symbol', start, i


def _spans(text, backslash_escapes, ansi_quotes):
    return [(start, end) for kind, start, end in _tokens(text, backslash_escapes, ansi_quotes)
            if kind in ('literal', 'number', 'comment')]


def _replace_spans(text, spans):
    """Merge the two quote-mode interpretations and replace their union."""
    merged = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        elif not merged or (start, end) != merged[-1]:
            merged.append((start, end))
    parts, previous = [], 0
    for start, end in merged:
        parts.extend((text[previous:start], '?'))
        previous = end
    parts.append(text[previous:])
    return ''.join(parts)


def hide_literals(text, backslash_escapes=None, ansi_quotes=False):
    """Replace SQL string/number/hex/bit/date values and comments with ``?``.

    Backticks and their doubled escapes are preserved. Double quotes are
    strings unless ``ansi_quotes`` is true. Signs remain SQL operators. An
    unknown backslash mode (the default for exports) hides the union of both
    interpretations. This is a sharing aid, not an anonymizer of identifiers.
    """
    if not isinstance(text, str):
        raise TypeError('SQL text must be a string.')
    modes = (True, False) if backslash_escapes is None else (backslash_escapes,)
    return _replace_spans(text, (span for mode in modes for span in _spans(text, mode, ansi_quotes)))


_DUCKDB_DIGITS = r'[0-9](?:_?[0-9])*'
_DUCKDB_NUMBER = re.compile(
    r'0[xX][0-9a-fA-F](?:_?[0-9a-fA-F])*|0[bB][01](?:_?[01])*|(?:' + _DUCKDB_DIGITS +
    r'(?:\.(?:' + _DUCKDB_DIGITS + r')?)?|\.' + _DUCKDB_DIGITS +
    r')(?:[eE][+-]?' + _DUCKDB_DIGITS + r')?')
_DOLLAR_QUOTE = re.compile(r'\$(?:[^\W\d]\w*)?\$', re.UNICODE)


def _duckdb_tokens(text, prose=False):
    """DuckDB display tokens, shared by SQL and generated-prose redaction."""
    i, size = 0, len(text)
    while i < size:
        start = i
        if not prose and text.startswith('--', i):
            end = text.find('\n', i)
            i = size if end < 0 else end
            yield 'comment', start, i
            continue
        if not prose and text.startswith('/*', i):
            # DuckDB allows nested block comments. Hide an unfinished one
            # through the end too, as with unfinished string literals.
            depth, i = 1, i + 2
            while i < size and depth:
                if text.startswith('/*', i):
                    depth, i = depth + 1, i + 2
                elif text.startswith('*/', i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            yield 'comment', start, i
            continue
        dollar = _DOLLAR_QUOTE.match(text, i) if text[i] == '$' else None
        if dollar:
            end = text.find(dollar.group(), dollar.end())
            i = size if end < 0 else end + len(dollar.group())
            yield 'literal', start, i
        elif prose and text[i] == "'" and i > 0 and text[i - 1].isalnum():
            i += 1
            yield 'symbol', start, i
        elif text[i] in "'\"`":
            i = _quoted_end(text, i, False)
            yield 'literal' if text[start] == "'" else 'identifier', start, i
        elif text[i] == '#' and i + 1 < size and text[i + 1].isdigit():
            i += 2
            while i < size and text[i].isdigit():
                i += 1
            yield 'identifier', start, i
        elif text[i].isalpha() or text[i] in '_$':
            word = _WORD.match(text, i)
            end = word.end() if word else i + 1
            prefix = text[start:end].lower()
            # E'...', X'...', B'...', N'...' (either case, not preceded by a word char) are single literals.
            if end < size and text[end] == "'" and prefix in ('e', 'x', 'b', 'n') and (
                    start == 0 or not (text[start - 1].isalnum() or text[start - 1] in '_$')):
                i = _quoted_end(text, end, prefix == 'e')
                yield 'literal', start, i
            else:
                i = end
                yield 'word', start, i
        else:
            number = _DUCKDB_NUMBER.match(text, i)
            if number and (number.end() == size or
                           not (text[number.end()].isalnum() or text[number.end()] in '_$')):
                i = number.end()
                yield 'number', start, i
            elif text[i].isdigit():
                # A token such as 123column is a name, not a numeric literal.
                i = _WORD.match(text, i).end()
                yield 'word', start, i
            else:
                comparison = _COMPARISON.match(text, i)
                i = comparison.end() if comparison else i + 1
                if not text[start].isspace():
                    yield 'comparison' if comparison else 'symbol', start, i


def hide_duckdb_literals(text):
    """Hide DuckDB values/comments, preserving identifiers and #N references.

    Dollar strings, E strings, doubled single quotes, underscore-separated
    numbers, exponents and hex literals all use DuckDB's token boundaries.
    This is a sharing aid, never an executable SQL rewrite.
    """
    if not isinstance(text, str):
        raise TypeError('DuckDB expression must be a string.')
    return _replace_spans(text, ((start, end) for kind, start, end in _duckdb_tokens(text)
                                 if kind in ('literal', 'number', 'comment')))


def hide_mixed_literals(text):
    """Replace the union of MySQL/MariaDB and DuckDB literal/comment spans."""
    if not isinstance(text, str):
        raise TypeError('SQL text must be a string.')
    spans = [span for mode in (True, False) for span in _spans(text, mode, False)]
    spans.extend((start, end) for kind, start, end in _duckdb_tokens(text)
                 if kind in ('literal', 'number', 'comment'))
    return _replace_spans(text, spans)


def hide_prose_literals(text, ansi_quotes=False, duckdb=False):
    """Hide quoted values and predicate operands, retaining prose measurements.

    This is a display lexer, not a SQL or natural-language parser. Parentheses
    containing a comparison, LIKE, IN or BETWEEN are copied conditions: all
    their values (including function arguments) are hidden. Other parentheses
    keep measurements. Double quotes are strings unless ANSI_QUOTES is known;
    operand position alone cannot distinguish a string from an identifier.
    """
    spans = []
    for mode in ((False,) if duckdb else (True, False)):
        tokens = list(_duckdb_tokens(text, prose=True) if duckdb else
                      _tokens(text, mode, ansi_quotes, prose=True))
        words = [text[start:end].upper() for _, start, end in tokens]
        size = len(tokens)
        # Difference markers keep nested conditions and long IN lists linear.
        covered = [0] * (size + 1)
        stack, pairs = [], {}
        for i, (kind, _, _) in enumerate(tokens):
            word = words[i]
            if word == '(':
                stack.append([i, False])
            elif word == ')' and stack:
                opening, condition = stack.pop()
                pairs[opening] = i
                if condition:
                    covered[opening] += 1
                    covered[i + 1] -= 1
                    if stack:
                        stack[-1][1] = True
            elif stack and (kind == 'comparison' or
                            (kind == 'word' and word in ('LIKE', 'IN', 'BETWEEN'))):
                stack[-1][1] = True
        for opening, condition in stack:
            if condition:
                covered[opening] += 1
                covered[size] -= 1

        def operand_end(start):
            if start < size and words[start] in ('+', '-'):
                start += 1
            if start < size and words[start] == '(':
                return pairs.get(start, size - 1) + 1
            return min(start + 1, size)

        for i, (kind, _, _) in enumerate(tokens):
            if kind != 'word':
                continue
            if words[i] == 'IN' and i + 1 < size and words[i + 1] == '(':
                closing = pairs.get(i + 1, size - 1)
                covered[i + 1] += 1
                covered[closing + 1] -= 1
            elif words[i] == 'BETWEEN':
                end = operand_end(i + 1)
                covered[i + 1] += 1
                covered[end] -= 1
                if end < size and words[end] == 'AND':
                    upper_end = operand_end(end + 1)
                    covered[end + 1] += 1
                    covered[upper_end] -= 1

        depth = 0
        for i, (kind, start, end) in enumerate(tokens):
            depth += covered[i]
            previous = i - 1
            if previous >= 0 and words[previous] in ('+', '-'):
                previous -= 1
            following = i + 1
            if kind in ('comment', 'literal'):
                spans.append((start, end))
            elif kind == 'number' and (depth or
                    (previous >= 0 and (tokens[previous][0] == 'comparison' or words[previous] == 'LIKE')) or
                    (following < size and tokens[following][0] == 'comparison')):
                spans.append((start, end))
    return _replace_spans(text, spans)


# Raw-plan fields, including MySQL format 1/2 and MariaDB expressions. Numeric
# counters/costs and identifier fields are deliberately never rewritten.
LITERAL_FIELDS = frozenset((
    'operation', 'condition', 'lookup_condition', 'attached_condition', 'index_condition',
    'pushed_index_condition', 'having_condition', 'const_condition',
    'extra_condition', 'functions', 'filesort_key', 'outer_ref_condition',
    'group_items', 'index_condition_bka', 'pseudo_bits_condition',
    'hash_condition', 'ranges', 'range', 'sort_key', 'sort_fields',
    'grouping_operation', 'expression', 'cache', 'query', 'query_text',
    'query_sql', 'sql', 'query_name',
))

_DUCKDB_METADATA_FIELDS = frozenset(('Estimated Cardinality', 'Table', 'Type', 'Join Type'))
_MAX_PLAN_DEPTH = 80
_PLAN_DEPTH_ERROR = 'This plan is too deeply nested (maximum 80 levels).'
_MAX_ANALYSIS_DEPTH = 256
_ANALYSIS_DEPTH_ERROR = 'This analysis is too deeply nested (maximum 256 levels).'


def _depth_error_for(max_depth):
    if max_depth == _MAX_PLAN_DEPTH:
        return _PLAN_DEPTH_ERROR
    if max_depth == _MAX_ANALYSIS_DEPTH:
        return _ANALYSIS_DEPTH_ERROR
    return 'This structure is too deeply nested (maximum %d levels).' % max_depth


def validate_depth(value, max_depth=_MAX_PLAN_DEPTH, error_message=None):
    """Reject structures deeper than the depth limit before traversing."""
    message = error_message or _depth_error_for(max_depth)
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(message)
        if isinstance(item, (dict, list)):
            values = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in values)


def _check_depth(value, depth, max_depth=_MAX_PLAN_DEPTH, error_message=None):
    if depth is None:
        validate_depth(value, max_depth=max_depth, error_message=error_message)
        return 0
    if depth > max_depth:
        raise ValueError(error_message or _depth_error_for(max_depth))
    return depth


def _hide_duckdb_extra(value, *, _depth=None):
    """Copy expression strings and raw numbers, including unknown keys and list elements."""
    depth = _check_depth(value, _depth)
    if isinstance(value, str):
        return hide_duckdb_literals(value)
    if not isinstance(value, bool) and isinstance(value, (int, float)):
        return '?'
    if isinstance(value, list):
        return [_hide_duckdb_extra(item, _depth=depth + 1) for item in value]
    if isinstance(value, dict):
        return {key: _hide_duckdb_extra(item, _depth=depth + 1) for key, item in value.items()}
    return value


def _hide_lookup_preview(value, *, _depth=None, max_depth=_MAX_PLAN_DEPTH):
    """Hide lookup values in generated prose without hiding its measurements.

    Shortened points must be hidden whole before a cut token can look like
    a SQL name. Complete KNN expressions use the SQL lexer, including function
    arguments that a prose lexer cannot distinguish from measurements.
    """
    error_message = _depth_error_for(max_depth)
    depth = _check_depth(value, _depth, max_depth, error_message)
    lookup = value.get('lookup_condition')
    if not isinstance(lookup, str):
        return value
    if '…' in lookup and re.search(r' \(\d+ (?:values|characters)\)$', lookup):
        _column, separator, point = lookup.partition(' <-> ')
        target, replacement = (point if separator else lookup), '?'
    elif ' <-> ' in lookup:
        # Match the whole lookup, not an isolated point such as "5", which
        # could also occur in row counts, timings or the requested K.
        target, replacement = lookup, hide_literals(lookup)
    else:
        return value

    def hide_preview(item, item_depth):
        if item_depth > max_depth:
            raise ValueError(error_message)
        if isinstance(item, str):
            return item.replace(target, replacement)
        if not isinstance(item, list):
            return item
        root_out = [None] * len(item)
        stack = [(root_out, i, part, item_depth + 1)
                 for i, part in reversed(list(enumerate(item)))]
        while stack:
            parent, idx, part, part_depth = stack.pop()
            if part_depth > max_depth:
                raise ValueError(error_message)
            if isinstance(part, str):
                parent[idx] = part.replace(target, replacement)
            elif isinstance(part, list):
                child = [None] * len(part)
                parent[idx] = child
                for j in range(len(part) - 1, -1, -1):
                    stack.append((child, j, part[j], part_depth + 1))
            else:
                parent[idx] = part
        return root_out

    return {key: hide_preview(item, depth + 1)
            if key in _SHARE_SQL_FIELDS or key in _SHARE_PROSE_FIELDS else item
            for key, item in value.items()}


def hide_plan_literals(value, field='', engine=None, *, _depth=None):
    """Copy raw plan data, hiding only literal-bearing expression fields."""
    depth = _check_depth(value, _depth)
    if engine is None and not field:
        from .plan_duckdb import is_duckdb_profile
        if is_duckdb_profile(value):
            engine = 'duckdb'
    if isinstance(value, dict):
        if field == 'extra_info':
            return {key: item if key in _DUCKDB_METADATA_FIELDS
                    else _hide_duckdb_extra(item, _depth=depth + 1)
                    for key, item in value.items()}
        value = _hide_lookup_preview(value, _depth=depth)
        return {key: hide_plan_literals(item, key, engine, _depth=depth + 1)
                for key, item in value.items()}
    if isinstance(value, list):
        return [hide_plan_literals(item, field, engine, _depth=depth + 1) for item in value]
    if isinstance(value, str) and field in LITERAL_FIELDS:
        return hide_duckdb_literals(value) if engine == 'duckdb' else hide_literals(value)
    if isinstance(value, str) and field == 'message':
        return hide_prose_literals(value, duckdb=engine == 'duckdb')
    return value

# Sidecars also carry generated prose and collected DDL. Hide values in those
# text channels while preserving their numeric metrics and metadata structure.
_LABEL_FIELDS = frozenset(('short_label', 'full_label', 'folded_label', 'node_labels',
                           'label', 'before_label', 'after_label'))
_SHARE_SQL_FIELDS = LITERAL_FIELDS | _LABEL_FIELDS | frozenset((
    'raw', 'beautified', 'ddl', 'query_text_lines',
))
_SHARE_PROSE_FIELDS = frozenset((
    'text', 'action', 'why', 'reason', 'note', 'rationale', 'executive_summary',
    'message', 'explanation', 'description', 'hint', 'summary', 'recommendation',
    'access_description', 'details_text', 'flame_details',
))


_SCHEMA_SQL_FIELDS = frozenset((
    'ddl', 'rest', 'default', 'column_default', 'default_expression',
    'expression', 'generated_expression', 'generation_expression',
    'check_clause', 'check_expression', 'partition_expression',
    'subpartition_expression', 'view_definition', 'routine_definition',
    'definition', 'body',
))


def _hide_schema_literals(value, field='', ddl_values=False, *, _depth=None):
    """Copy collected DDL/expressions without scanning names or type text."""
    base_depth = _check_depth(value, _depth, _MAX_ANALYSIS_DEPTH, _ANALYSIS_DEPTH_ERROR)
    box = [None]
    stack = [('visit', box, 0, value, field, ddl_values, base_depth)]
    while stack:
        task = stack.pop()
        if task[0] == 'post':
            _, orig, result = task
            # Functional index parts put SQL in a field otherwise used for names.
            if orig.get('expression') is True and isinstance(orig.get('name'), str):
                result['name'] = hide_literals(orig['name'])
            if isinstance(orig.get('parts'), list) and isinstance(orig.get('columns'), list):
                cols = []
                for i, name in enumerate(orig['columns']):
                    part = orig['parts'][i] if i < len(orig['parts']) else None
                    if isinstance(name, str) and isinstance(part, dict) and part.get('expression') is True:
                        name = hide_literals(name)
                    cols.append(name)
                result['columns'] = cols
            continue
        _, parent, key, item, item_field, item_ddl, depth = task
        if depth > _MAX_ANALYSIS_DEPTH:
            raise ValueError(_ANALYSIS_DEPTH_ERROR)
        if isinstance(item, dict):
            result = {}
            parent[key] = result
            stack.append(('post', item, result))
            items = list(item.items())
            for k in item:
                result[k] = None
            for k, v in reversed(items):
                stack.append(('visit', result, k, v, k, False, depth + 1))
        elif isinstance(item, list):
            result = [None] * len(item)
            parent[key] = result
            for idx in range(len(item) - 1, -1, -1):
                stack.append(('visit', result, idx, item[idx], item_field, item_ddl, depth + 1))
        elif item_field.lower() in ('default', 'column_default') and item is not None:
            # Unquoted structured DEFAULT strings are values, even without SQL quotes.
            parent[key] = '?'
        elif isinstance(item, str) and (item_ddl or item_field.lower() in _SCHEMA_SQL_FIELDS):
            parent[key] = hide_literals(item)
        else:
            parent[key] = item
    return box[0]


def plan_literal_labels(*roots):
    """Map labels and SQL hook notes from the canonical redacted trees."""
    from .parser import flatten_nodes, hide_parsed_plan_literals
    from .teach_hooks import _note_for_hook
    labels = {}
    for root in roots:
        redacted = hide_parsed_plan_literals(root)
        for old, new in zip(flatten_nodes(root), flatten_nodes(redacted)):
            for key in ('short_label', 'full_label', 'folded_label'):
                labels[old[key]] = new[key]
            # Hook notes copy operator SQL, sometimes with a cut KNN preview.
            # Rebuild before lexing that incomplete SQL can expose a later
            # literal. Keep these mappings separate from ordinary prose notes.
            labels[('note', _note_for_hook(old))] = _note_for_hook(new)
    return labels


def hide_analysis_literals(value, labels=None, field='', engine=None, *, _depth=None):
    """Copy a sidecar, preserving collected evidence while hiding SQL values.

    ``labels`` comes from the canonical label builders, so formatted numeric
    identifiers do not accidentally become placeholders. Numeric measurements,
    version strings and identifier fields are retained.
    """
    base_depth = _check_depth(value, _depth, _MAX_ANALYSIS_DEPTH, _ANALYSIS_DEPTH_ERROR)
    labels = labels or {}
    box = [None]
    stack = [(box, 0, value, field, engine, base_depth)]
    while stack:
        parent, key, item, item_field, item_engine, depth = stack.pop()
        if depth > _MAX_ANALYSIS_DEPTH:
            raise ValueError(_ANALYSIS_DEPTH_ERROR)
        if item_engine is None and isinstance(item, dict):
            source = item.get('source')
            item_engine = source.get('engine') if isinstance(source, dict) else None
        if item_field == 'schema' and isinstance(item, dict):
            # Legacy schema maps store DDL strings directly under each table key.
            parent[key] = {
                k: _hide_schema_literals(v, ddl_values=True, _depth=depth + 1)
                for k, v in item.items()
            }
            continue
        if isinstance(item, dict):
            item = _hide_lookup_preview(item, _depth=depth, max_depth=_MAX_ANALYSIS_DEPTH)
            result = {}
            parent[key] = result
            items = list(item.items())
            for k in item:
                result[k] = None
            for k, v in reversed(items):
                stack.append((result, k, v, k, item_engine, depth + 1))
            continue
        if isinstance(item, list):
            result = [None] * len(item)
            parent[key] = result
            for idx in range(len(item) - 1, -1, -1):
                stack.append((result, idx, item[idx], item_field, item_engine, depth + 1))
            continue
        if isinstance(item, str):
            if item_field == 'note' and ('note', item) in labels:
                parent[key] = labels[('note', item)]
            elif item_field in _LABEL_FIELDS and item in labels:
                parent[key] = labels[item]
            elif item_field in _SHARE_SQL_FIELDS:
                parent[key] = hide_duckdb_literals(item) if item_engine == 'duckdb' else hide_literals(item)
            elif item_field in _SHARE_PROSE_FIELDS:
                parent[key] = hide_prose_literals(item, duckdb=item_engine == 'duckdb')
            else:
                parent[key] = item
        else:
            parent[key] = item
    return box[0]
