#!/usr/bin/env python3
"""Generate AliSQL's DuckDB system-variable catalog from AliSQL source."""
import argparse
import ast
import re
import subprocess
from pathlib import Path


_STRING = r'"(?:\\.|[^"\\])*"'
_COMMENT_OR_STRING = re.compile(_STRING + r"|'(?:\\.|[^'\\])*'|/\*.*?\*/|//[^\n]*", re.S)
_DECLARATION = re.compile(
    r"\b(?:static\s+)?Sys_var_(?P<kind>\w+)(?:\s*<[^;{}]*?>)?\s+"
    r"(?P<symbol>\w+)\s*\("
)
_PLUGIN = re.compile(
    r"\bMYSQL_SYSVAR_(?P<kind>BOOL|INT|UINT|LONG|ULONG|LONGLONG|ULONGLONG|DOUBLE|STR|ENUM|SET)\s*\("
)
_PLUGIN_FLAGS = (
    ("PLUGIN_VAR_READONLY", "ro"),
    ("PLUGIN_VAR_NOPERSIST", "np"),
    ("PLUGIN_VAR_PERSIST_AS_READ_ONLY", "pro"),
    ("PLUGIN_VAR_NOCMDOPT", "nc"),
)
_CORE_FLAGS = (
    ("READ_ONLY", "ro"),
    ("NON_PERSIST", "np"),
    ("PERSIST_AS_READONLY", "pro"),
    ("NO_CMD_LINE", "nc"),
)
_TYPES = {
    "bool": "boolean", "enum": "enum", "set": "set", "charptr": "string",
    "double": "double", "ulong": "integer", "ulonglong": "integer",
    "uint": "integer", "long": "integer", "longlong": "integer", "int": "integer",
}


def _without_comments(text):
    """Blank C++ comments while preserving line numbers and string literals."""
    return _COMMENT_OR_STRING.sub(
        lambda match: re.sub(r"[^\n]", " ", match.group())
        if match.group().startswith(("/*", "//")) else match.group(), text)


def _arguments(text, start, closing=")"):
    """Return a balanced call's arguments and the character after its close."""
    parts, begin, stack, pos = [], start, [closing], start
    quoted = re.compile(_STRING + r"|'(?:\\.|[^'\\])*'")
    while pos < len(text):
        char = text[pos]
        if char in "\"'":
            match = quoted.match(text, pos)
            if not match:
                raise ValueError("Unterminated C++ literal")
            pos = match.end()
            continue
        if char in "({[":
            stack.append({"(": ")", "{": "}", "[": "]"}[char])
        elif char == stack[-1]:
            stack.pop()
            if not stack:
                parts.append(text[begin:pos].strip())
                return parts, pos + 1
        elif char == "," and len(stack) == 1:
            parts.append(text[begin:pos].strip())
            begin = pos + 1
        pos += 1
    raise ValueError("Unterminated C++ declaration")


def _string(expression):
    """Decode adjacent literal strings, returning None for non-literals."""
    if not re.fullmatch(r"\s*(?:" + _STRING + r"\s*)+", expression):
        return None
    return "".join(ast.literal_eval(match.group()) for match in re.finditer(_STRING, expression))


def _literal_arrays(text):
    result = {}
    pattern = re.compile(r"\bchar\s*\*\s*(?:const\s+)?(\w+)\s*\[[^]]*\]\s*=\s*\{")
    for match in pattern.finditer(text):
        items, _ = _arguments(text, match.end(), "}")
        values = []
        for item in items:
            if item in ("", "nullptr", "NULL", "NullS", "0"):
                continue
            value = _string(item)
            if value is None:
                values = None
                break
            values.append(value)
        result[match[1]] = tuple(values) if values else None
    return result


def _scope(expression):
    if re.search(r"\b(?:SESSION_ONLY|ONLY_SESSION)\b", expression):
        return "session"
    if re.search(r"\bGLOBAL_VAR\b", expression):
        return "global"
    if re.search(r"\bSESSION_VAR\b", expression):
        return "both"
    return None


def _flags(expression, tokens):
    return " ".join(flag for token, flag in tokens if re.search(r"\b" + token + r"\b", expression))


def parse_sources(sources):
    """Parse a {repository-relative path: C++ source} mapping."""
    sources = {name: _without_comments(value) for name, value in sources.items()}
    core_path = "sql/sys_vars_ext.cc"
    plugin_path = "storage/duckdb/ha_duckdb.cc"
    if core_path not in sources or plugin_path not in sources:
        raise ValueError("AliSQL source must include sql/sys_vars_ext.cc and storage/duckdb/ha_duckdb.cc")
    arrays = {}
    for text in sources.values():
        arrays.update(_literal_arrays(text))

    catalog = {}

    def add(name, scope, kind, flags, description, values, source_path, line):
        if not (name.startswith("duckdb_") or name == "force_innodb_to_duckdb"):
            return
        if not scope or not kind or description is None:
            raise ValueError("Incomplete source facts for %s at %s:%d" % (name, source_path, line))
        if name in catalog:
            raise ValueError("Duplicate system variable: " + name)
        catalog[name] = (scope, kind, flags, values, " ".join(description.split()), source_path, line)

    text = sources[core_path]
    for match in _DECLARATION.finditer(text):
        args, _ = _arguments(text, match.end())
        name = _string(args[0]) if args else None
        if name is None:
            # Nonliteral names are not considered DuckDB variables; generated
            # names in this source are literals and checked below against lab.
            continue
        if not (name.startswith("duckdb_") or name == "force_innodb_to_duckdb"):
            continue
        kind = _TYPES.get(match["kind"].lower())
        expression = " ".join(args[2:])
        scope = _scope(expression)
        if re.search(r"\bCMD_LINE\s*\(", expression) and not re.search(r"\bNO_CMD_LINE\b", expression):
            flag_tokens = tuple(token for token in _CORE_FLAGS if token[1] != "nc")
        else:
            flag_tokens = _CORE_FLAGS
        values = None
        if kind in ("enum", "set"):
            values = arrays.get(args[4].split("::")[-1].lstrip("& ")) if len(args) > 4 else None
            if values is None:
                raise ValueError("Unresolved allowed values for %s at %s:%d" %
                                 (name, core_path, text.count("\n", 0, match.start()) + 1))
        add(name, scope, kind, _flags(expression, flag_tokens),
            _string(args[1]) if len(args) > 1 else None, values,
            core_path, text.count("\n", 0, match.start()) + 1)

    text = sources[plugin_path]
    for match in _PLUGIN.finditer(text):
        args, _ = _arguments(text, match.end())
        if len(args) < 4:
            raise ValueError("Incomplete plugin variable declaration at %s:%d" %
                             (plugin_path, text.count("\n", 0, match.start()) + 1))
        suffix = args[0]
        name = "duckdb_" + suffix
        if not re.fullmatch(r"[A-Za-z0-9_]+", suffix):
            raise ValueError("Nonliteral plugin variable name: " + suffix)
        flags_expression = args[2]
        if "PLUGIN_VAR_NOSYSVAR" in flags_expression:
            continue
        kind = _TYPES.get(match["kind"].lower())
        description = _string(args[3])
        values = None
        if kind in ("enum", "set"):
            values = arrays.get(args[-1].split("::")[-1].lstrip("& "))
            if values is None:
                raise ValueError("Unresolved allowed values for %s at %s:%d" %
                                 (name, plugin_path, text.count("\n", 0, match.start()) + 1))
        add(name, "global", kind, _flags(flags_expression, _PLUGIN_FLAGS), description,
            values, plugin_path, text.count("\n", 0, match.start()) + 1)

    if not catalog:
        raise ValueError("No AliSQL DuckDB variables found")
    return catalog


def _git(source, *args):
    return subprocess.check_output(["git", "-C", str(source)] + list(args)).decode("utf-8").strip()


def generate(source, source_tag=None, source_commit=None):
    """Render deterministic Python source for the AliSQL DuckDB catalog."""
    source = Path(source)
    paths = ("sql/sys_vars_ext.cc", "storage/duckdb/ha_duckdb.cc",
             "sql/duckdb/duckdb_config.cc", "sql/duckdb/duckdb_log.cc")
    sources = {path: (source / path).read_text(encoding="utf-8") for path in paths}
    catalog = parse_sources(sources)
    source_tag = source_tag or _git(source, "describe", "--tags", "--always")
    source_commit = source_commit or _git(source, "rev-parse", "HEAD")
    pinned = []
    for name, expected in (("duckdb_mode", "ro"), ("duckdb_temp_directory", "ro"),
                           ("duckdb_threads", "dynamic")):
        facts = catalog.get(name)
        flag_set = set(facts[2].split()) if facts is not None and facts[2] is not None else set()
        matches = expected in flag_set if expected != "dynamic" else "ro" not in flag_set
        if facts is None or not matches:
            raise ValueError("Pinned %s fact changed in the AliSQL source" % name)
        pinned.append("%s %s at %s:%d" % (name, expected, facts[5], facts[6]))
    lines = [
        "# Generated by scripts/gen_alisql_duckdb_sysvars.py; do not edit.",
        "# Source tag: %s." % source_tag,
        "# Source commit: %s." % source_commit,
        "# Regenerate with: python3 scripts/gen_alisql_duckdb_sysvars.py --alisql-source /path/to/AliSQL",
        "# Flags use mysql_sysvars.SYSVARS vocabulary: ro, np, pro, nc.",
        "# Pinned source facts: " + "; ".join(pinned) + ".",
        "",
        "SOURCE_TAG = %r" % source_tag,
        "SOURCE_COMMIT = %r" % source_commit,
        "",
        "# name: (scope, type, flags); VALUES and DESCRIPTIONS retain source declarations.",
        "SYSVARS = {",
    ]
    lines.extend("    %r: %r," % (name, facts[:3]) for name, facts in sorted(catalog.items()))
    lines.extend(("}", "", "VALUES = {"))
    lines.extend("    %r: %r," % (name, facts[3]) for name, facts in sorted(catalog.items())
                 if facts[3] is not None)
    lines.extend(("}", "", "DESCRIPTIONS = {"))
    lines.extend("    %r: %r," % (name, facts[4]) for name, facts in sorted(catalog.items()))
    lines.extend(("}", ""))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alisql-source", required=True, type=Path,
                        help="Read-only AliSQL git checkout")
    root = Path(__file__).resolve().parents[1]
    parser.add_argument("--output", type=Path, default=root / "myflames/alisql_duckdb_sysvars.py")
    args = parser.parse_args()
    output = generate(args.alisql_source)
    args.output.write_text(output, encoding="utf-8")
    print("Wrote %s" % args.output)


if __name__ == "__main__":
    main()
