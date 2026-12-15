#!/usr/bin/env python3
"""Select Python test modules and browser suites affected by a change set.

Usage:
    python3 scripts/affected.py [options]

Change set:
    By default, computes the union of:
      - git diff --name-only --no-renames <base>...HEAD
      - git diff --name-only --no-renames --cached
      - git diff --name-only --no-renames
      - git ls-files --others --exclude-standard
    where --base REV defaults to `git merge-base HEAD origin/master`
    (falling back to `master`, `origin/main`, `main`).
    Pass --files-from FILE (one path per line, '#' comments ignored) to
    replace git entirely.

Exit status:
    0  selection succeeded
    2  usage error, git failure, or invalid map / manifest / impact / duration file

Stdlib only, Python 3.7+.
"""
import argparse
import ast
from collections import deque, namedtuple
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import module_map  # noqa: E402  (sibling script, not a package)

ROOT = HERE.parent

TEST_DURATIONS_RELPATH = "scripts/test_durations.json"
SUITE_DURATIONS_RELPATH = "scripts/workspace_suite_durations.json"
WORKSPACE_TEST_PREFIX = "apps/workspace/test/"
NON_SELECTABLE_SUITE_KINDS = frozenset(("helper", "fixture", "generator"))
_PY37_AST_STR = ast.Str if sys.version_info < (3, 8) else None
_DOCSTRING_OWNERS = (
    ast.Module,
    ast.ClassDef,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
)


class UsageError(Exception):
    """Raised on CLI usage, git, or input file errors (exit 2)."""


ImpactMap = namedtuple(
    "ImpactMap",
    (
        "python_executed",
        "python_imported",
        "suites_executed",
        "suites_imported",
        "recorded_python",
        "recorded_suites",
    ),
)


def _norm_relpath(relpath, root=None):
    """Normalize a path to repository-relative POSIX form without leading './'."""
    text = str(relpath).strip()
    if not text:
        return ""
    if root is not None:
        raw_path = Path(text)
        if raw_path.is_absolute():
            try:
                text = raw_path.resolve().relative_to(Path(root).resolve()).as_posix()
            except ValueError:
                pass
    text = text.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def _resolve_optional_path(raw, root, default_relpath=None):
    """Resolve an optional CLI path argument strictly against root (no cwd fallback)."""
    if raw is None:
        return (root / default_relpath) if default_relpath is not None else None
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return root / candidate


def _resolve_input_path(raw, root, default_relpath=None, prefer_cwd=False):
    """Resolve an optional CLI input file path against root or cwd."""
    if raw is None:
        return (root / default_relpath) if default_relpath is not None else None
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    first = candidate if prefer_cwd else (root / candidate)
    second = (root / candidate) if prefer_cwd else candidate
    if first.exists():
        return first.resolve()
    if second.exists():
        return second.resolve()
    return first


def _first_matching_glob(relpath, globs):
    """Return the first glob in *globs* matching *relpath*, or None.

    Local helper because module_map.ModuleMap.matches() returns only bool.
    """
    path = _norm_relpath(relpath)
    for pattern in globs:
        if fnmatch.fnmatchcase(path, pattern):
            return pattern
    return None


def _is_python_test_path(relpath):
    """Return True iff *relpath* is a top-level test/test_*.py path."""
    if not relpath.startswith("test/"):
        return False
    name = relpath[5:]
    if "/" in name or not name:
        return False
    return fnmatch.fnmatchcase(name, "test_*.py")


def _discover_test_helpers(root):
    """Return sorted repo-relative paths of all top-level test/_*.py helpers."""
    return module_map.discover_test_helper_files(root)


def _reference_tokens(relpath):
    """Return search tokens for a rules.reference path.

    Includes the file's base name, plus its parent directory's name when the
    parent is not the repository root, 'docs' or 'test'.
    """
    parts = relpath.split("/")
    base = parts[-1]
    tokens = [base] if base else []
    if len(parts) >= 2:
        parent_name = parts[-2]
        if parent_name and parent_name not in ("docs", "test") and parent_name not in tokens:
            tokens.append(parent_name)
    return tokens


def _text_contains_any(text, tokens):
    """Return True when *text* contains any substring in *tokens*."""
    if not text:
        return False
    for token in tokens:
        if token in text:
            return True
    return False


def _ast_str_value(node):
    """Return string value for an AST string literal node (Python 3.7+), else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if _PY37_AST_STR is not None and isinstance(node, _PY37_AST_STR):
        return node.s
    return None


def _extract_py_code_strings(source, filename):
    """Return non-docstring string literals in Python *source*.

    Skips docstrings (the first statement of a module, class, function or async
    function when it is a string expression) and comments (discarded by ast).
    """
    if not source:
        return []
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError):
        return []

    docstring_nodes = set()
    for node in ast.walk(tree):
        if isinstance(node, _DOCSTRING_OWNERS) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and _ast_str_value(first.value) is not None:
                docstring_nodes.add(first.value)

    strings = []
    for node in ast.walk(tree):
        if node in docstring_nodes:
            continue
        val = _ast_str_value(node)
        if val is not None:
            strings.append(val)
    return strings


def _ast_attr_chain(node):
    """Return tuple of identifier names for a Name or nested Attribute, else None."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    return None


def _extract_py_module_file_refs(source, filename, py_files_set):
    """Return set of myflames/**/*.py files imported by *source* whose __file__ is read."""
    if not source or not py_files_set:
        return frozenset()
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError):
        return frozenset()

    pkg_parts = module_map._py_package_parts(filename)
    name_to_target = {}
    chain_to_target = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = tuple(alias.name.split("."))
                target = module_map._resolve_py_module(parts, py_files_set)
                if target and target != filename:
                    if alias.asname:
                        name_to_target[alias.asname] = target
                    else:
                        chain_to_target[parts] = target
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                up = node.level - 1
                if up >= len(pkg_parts):
                    continue
                base = pkg_parts[:len(pkg_parts) - up]
                if node.module:
                    base = base + tuple(node.module.split("."))
            else:
                if not node.module:
                    continue
                base = tuple(node.module.split("."))
                if base[0] != "myflames":
                    continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                target = module_map._resolve_py_module(base + (alias.name,), py_files_set)
                if target and target != filename:
                    name_to_target[alias.asname or alias.name] = target

    if not name_to_target and not chain_to_target:
        return frozenset()

    found = set()
    for node in ast.walk(tree):
        expr = None
        if isinstance(node, ast.Attribute) and node.attr == "__file__":
            expr = node.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and _ast_str_value(node.args[1]) == "__file__"
        ):
            expr = node.args[0]
        if expr is None:
            continue
        chain = _ast_attr_chain(expr)
        if not chain:
            continue
        if chain in chain_to_target:
            found.add(chain_to_target[chain])
        elif len(chain) == 1 and chain[0] in name_to_target:
            found.add(name_to_target[chain[0]])

    return frozenset(found)


def _launcher_token_re(relpath):
    """Compile boundary-matched regex for F's basename and (for .py) dotted module name."""
    base = PurePosixPath(relpath).name
    tokens = [base] if base else []
    if relpath.endswith(".py"):
        if base == "__init__.py":
            if relpath != "myflames/__init__.py" and relpath.endswith("/__init__.py"):
                dotted = relpath[:-len("/__init__.py")].replace("/", ".")
                if dotted and dotted not in tokens:
                    tokens.append(dotted)
        else:
            dotted = relpath[:-3].replace("/", ".")
            if dotted and dotted not in tokens:
                tokens.append(dotted)
    if not tokens:
        return None
    return re.compile(
        r"(?<![A-Za-z0-9_.-])(?:"
        + "|".join(re.escape(tok) for tok in tokens)
        + r")(?![A-Za-z0-9_.-])"
    )


class _Skeletonizer(ast.NodeTransformer):
    """Replace the body of every FunctionDef and AsyncFunctionDef with a single Pass."""

    def _replace_body(self, node):
        node.body = [ast.Pass()]
        return node

    def visit_FunctionDef(self, node):
        return self._replace_body(node)

    def visit_AsyncFunctionDef(self, node):
        return self._replace_body(node)


def _py_skeleton(source, filename="<unknown>"):
    """Return canonical AST dump of *source* with all function bodies replaced by Pass."""
    if source is None:
        return None
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return None
    _Skeletonizer().visit(tree)
    return ast.dump(tree, include_attributes=False)


def classify_py_change(base_source, current_source, filename="<unknown>"):
    """Classify a Python file edit as 'function-body' or 'module-level'.

    Returns 'function-body' only when both base and current sources exist,
    differ, parse, and have identical skeletons; otherwise returns 'module-level'.
    """
    if base_source is None or current_source is None:
        return "module-level"
    if base_source == current_source:
        return "module-level"
    base_skel = _py_skeleton(base_source, filename=filename)
    if base_skel is None:
        return "module-level"
    curr_skel = _py_skeleton(current_source, filename=filename)
    if curr_skel is None:
        return "module-level"
    return "function-body" if base_skel == curr_skel else "module-level"


def _extract_ts_bundle_specs(text):
    """Extract (import_specs, glob_specs) from TS/JS source.

    Reuses module_map's comment-aware + raw-text union scanners so regex
    literals, template literals and line-continued strings never drop imports.
    """
    if not text:
        return (), ()
    cleaned = module_map._strip_ts_comments(text)
    return (
        tuple(module_map._extract_ts_specs(text, cleaned=cleaned)),
        tuple(module_map._extract_ts_glob_specs(text, cleaned=cleaned)),
    )


def _resolve_repo_ts_spec(importer_relpath, spec, root_path, target_relpath):
    """Return True if relative TS/JS specifier *spec* resolves to *target_relpath*."""
    if "?" in spec:
        spec = spec.split("?", 1)[0]
    if not (spec in (".", "..") or spec.startswith("./") or spec.startswith("../")):
        return False
    is_dir = module_map._is_explicit_dir_spec(spec)
    parent = str(PurePosixPath(importer_relpath).parent)
    base = posixpath.normpath(posixpath.join(parent, spec))
    if base == ".." or base.startswith("../"):
        return False
    suffixes = (
        module_map._TS_INDEX_SUFFIXES if is_dir else module_map._TS_RESOLVE_SUFFIXES
    )
    for suffix in suffixes:
        candidate = base + suffix
        if candidate == target_relpath:
            return True
        if (root_path / candidate).is_file():
            return False
    return False


def _resolve_repo_ts_glob(importer_relpath, spec, root_path, target_relpath):
    """Return True if relative import.meta.glob *spec* matches *target_relpath*."""
    if "?" in spec:
        spec = spec.split("?", 1)[0]
    if "*" not in spec:
        return _resolve_repo_ts_spec(importer_relpath, spec, root_path, target_relpath)
    if not (spec.startswith("./") or spec.startswith("../")):
        return False
    parent = str(PurePosixPath(importer_relpath).parent)
    pattern = posixpath.normpath(posixpath.join(parent, spec))
    if pattern == ".." or pattern.startswith("../"):
        return False
    patterns = [pattern]
    if "/**/" in pattern:
        patterns.append(pattern.replace("/**/", "/"))
    for pat in patterns:
        if fnmatch.fnmatchcase(target_relpath, pat):
            return True
    return False


def _load_suite_manifest(root, safety_only=False):
    """Load scripts/workspace-suites.json as dict[entry_name, kind].

    With safety_only, retain only suite entries with a truthy safety field.
    Local helper because module_map.load_suite_names() merges 'suite' and
    'live' and omits helper/fixture/generator entry kinds.
    """
    manifest_path = Path(root) / module_map.SUITES_MANIFEST_RELPATH
    if not manifest_path.exists():
        return {}
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError("cannot read %s: %s" % (module_map.SUITES_MANIFEST_RELPATH, exc))
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError("invalid JSON in %s: %s" % (module_map.SUITES_MANIFEST_RELPATH, exc))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise UsageError(
            "%s: expected a JSON object with an 'entries' object"
            % module_map.SUITES_MANIFEST_RELPATH
        )
    result = {}
    for name, entry in data["entries"].items():
        if isinstance(name, str) and isinstance(entry, dict) and isinstance(entry.get("kind"), str):
            if not safety_only or (entry["kind"] == "suite" and entry.get("safety")):
                result[name] = entry["kind"]
    return result


def _parse_impact_section(raw_section, section_name, version, impact_path, normalize_label):
    """Parse 'python' or 'suites' section of an impact map (version 1 or 2).

    Returns (executed_by_src, imported_by_src, recorded_labels).
    """
    executed_by_src = {}
    imported_by_src = {}
    recorded = set()

    for label, entry in raw_section.items():
        if not isinstance(label, str):
            raise UsageError(
                "impact map %s: invalid %r entry for %r"
                % (impact_path, section_name, label)
            )
        norm_label = _norm_relpath(label) if normalize_label else label

        if version == 1:
            if not isinstance(entry, list):
                raise UsageError(
                    "impact map %s: invalid %r entry for %r"
                    % (impact_path, section_name, label)
                )
            if norm_label:
                recorded.add(norm_label)
            for src in entry:
                if not isinstance(src, str):
                    raise UsageError(
                        "impact map %s: non-string source path under %s[%r]"
                        % (impact_path, section_name, label)
                    )
                norm_src = _norm_relpath(src)
                if norm_src and norm_label:
                    executed_by_src.setdefault(norm_src, set()).add(norm_label)
                    imported_by_src.setdefault(norm_src, set()).add(norm_label)
        else:
            if not isinstance(entry, dict):
                raise UsageError(
                    "impact map %s: invalid %r entry for %r"
                    % (impact_path, section_name, label)
                )
            raw_exec = entry.get("executed")
            raw_imp = entry.get("imported")
            if not isinstance(raw_exec, list) or not isinstance(raw_imp, list):
                raise UsageError(
                    "impact map %s: invalid %r entry for %r"
                    % (impact_path, section_name, label)
                )
            if norm_label:
                recorded.add(norm_label)
            for src in raw_exec:
                if not isinstance(src, str):
                    raise UsageError(
                        "impact map %s: non-string source path under %s[%r].executed"
                        % (impact_path, section_name, label)
                    )
                norm_src = _norm_relpath(src)
                if norm_src and norm_label:
                    executed_by_src.setdefault(norm_src, set()).add(norm_label)
            for src in raw_imp:
                if not isinstance(src, str):
                    raise UsageError(
                        "impact map %s: non-string source path under %s[%r].imported"
                        % (impact_path, section_name, label)
                    )
                norm_src = _norm_relpath(src)
                if norm_src and norm_label:
                    imported_by_src.setdefault(norm_src, set()).add(norm_label)

    return (
        dict((src, sorted(items)) for src, items in executed_by_src.items()),
        dict((src, sorted(items)) for src, items in imported_by_src.items()),
        frozenset(recorded),
    )


def _load_impact_map(impact_path):
    """Load and validate an impact map JSON file (version 1 or 2).

    Returns an ImpactMap(python_executed, python_imported, suites_executed,
    suites_imported, recorded_python, recorded_suites). Version 1 lists count
    as both executed and imported.
    """
    try:
        text = Path(impact_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError("cannot read impact map %s: %s" % (impact_path, exc))
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError("invalid JSON in impact map %s: %s" % (impact_path, exc))

    if not isinstance(data, dict):
        raise UsageError("impact map %s: root JSON value must be an object" % impact_path)
    version = data.get("version")
    if type(version) is not int or version not in (1, 2):
        raise UsageError(
            "impact map %s: version must be 1 or 2, got %r" % (impact_path, version)
        )

    raw_python = data.get("python")
    raw_suites = data.get("suites")
    if not isinstance(raw_python, dict):
        raise UsageError("impact map %s: 'python' must be an object" % impact_path)
    if not isinstance(raw_suites, dict):
        raise UsageError("impact map %s: 'suites' must be an object" % impact_path)

    py_exec, py_imp, recorded_py = _parse_impact_section(
        raw_python, "python", version, impact_path, normalize_label=True
    )
    suites_exec, suites_imp, recorded_suites = _parse_impact_section(
        raw_suites, "suites", version, impact_path, normalize_label=False
    )

    return ImpactMap(
        python_executed=py_exec,
        python_imported=py_imp,
        suites_executed=suites_exec,
        suites_imported=suites_imp,
        recorded_python=recorded_py,
        recorded_suites=recorded_suites,
    )


def _load_durations(path, label, notes):
    """Load a JSON object mapping name -> numeric seconds. Missing file adds a note."""
    if not path.exists():
        notes.append("duration file missing: %s" % label)
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError("cannot read %s: %s" % (label, exc))
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError("invalid JSON in %s: %s" % (label, exc))
    if not isinstance(data, dict):
        raise UsageError("%s: expected a JSON object" % label)
    durations = {}
    for key, val in data.items():
        if isinstance(key, str) and isinstance(val, (int, float)) and not isinstance(val, bool):
            durations[key] = float(val)
    return durations


def _estimate_durations(root, selected_python, selected_suites, notes):
    """Compute estimated runtime seconds for selected Python tests and browser suites."""
    py_durations = _load_durations(
        Path(root) / TEST_DURATIONS_RELPATH, TEST_DURATIONS_RELPATH, notes
    )
    suite_durations = _load_durations(
        Path(root) / SUITE_DURATIONS_RELPATH, SUITE_DURATIONS_RELPATH, notes
    )

    py_total = 0.0
    for test_path in selected_python:
        if test_path in py_durations:
            py_total += py_durations[test_path]
        else:
            p = Path(test_path)
            if p.stem in py_durations:
                py_total += py_durations[p.stem]
            elif p.name in py_durations:
                py_total += py_durations[p.name]

    suites_total = 0.0
    for suite_name in selected_suites:
        if suite_name in suite_durations:
            suites_total += suite_durations[suite_name]

    return {
        "python_seconds": round(py_total, 3),
        "suites_seconds": round(suites_total, 3),
    }


def _read_files_from(path, root):
    """Read changed file paths from a file (one per line, '#' comments ignored)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError("cannot read --files-from %s: %s" % (path, exc))
    seen = set()
    changed = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        norm = _norm_relpath(line, root=root)
        if norm and norm not in seen:
            seen.add(norm)
            changed.append(norm)
    changed.sort()
    return changed


_GIT_END_OF_OPTIONS = None


def _git_supports_end_of_options():
    """Return True when the installed git supports --end-of-options (>= 2.24)."""
    global _GIT_END_OF_OPTIONS
    if _GIT_END_OF_OPTIONS is not None:
        return _GIT_END_OF_OPTIONS
    try:
        proc = subprocess.run(
            ["git", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    except OSError:
        return False
    if proc.returncode != 0:
        return False
    match = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
    supported = bool(match and (int(match.group(1)), int(match.group(2))) >= (2, 24))
    _GIT_END_OF_OPTIONS = supported
    return supported


def _validate_base_rev(base_rev):
    """Reject empty or option-like --base revisions (leading '-' risks option injection)."""
    if base_rev is None:
        return None
    rev = str(base_rev)
    if not rev or rev.startswith("-"):
        raise UsageError(
            "invalid --base revision %r: must not be empty or start with '-'" % rev
        )
    return rev


def _run_git(root, git_args):
    """Run a git command in *root*, returning (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            ["git"] + list(git_args),
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    except OSError as exc:
        raise UsageError("failed to run git: %s" % exc)
    return proc.returncode, proc.stdout, proc.stderr


def _try_git_default_base(root):
    """Best-effort merge-base of HEAD with origin/master/master/origin/main/main.

    Returns None whenever git is missing, *root* is not a git work tree, or no
    default base exists. Never raises.
    """
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    except OSError:
        return None
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        return None
    use_eoo = _git_supports_end_of_options()
    for candidate in ("origin/master", "master", "origin/main", "main"):
        merge_cmd = ["git", "merge-base"]
        if use_eoo:
            merge_cmd.append("--end-of-options")
        merge_cmd.extend(["HEAD", candidate])
        try:
            proc = subprocess.run(
                merge_cmd,
                cwd=str(root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
            )
        except OSError:
            return None
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return None


def _git_show_bytes(root, base_rev, relpath):
    """Return bytes of *relpath* at *base_rev* via `git show`, or None on any failure."""
    if not base_rev or str(base_rev).startswith("-"):
        return None
    cmd = ["git", "show"]
    if _git_supports_end_of_options():
        cmd.append("--end-of-options")
    cmd.append("%s:%s" % (base_rev, relpath))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _parse_nul_paths(output, root):
    """Split NUL-delimited git output into normalized repo-relative paths."""
    paths = []
    for item in output.split("\0"):
        norm = _norm_relpath(item, root=root)
        if norm:
            paths.append(norm)
    return paths


def _git_changed_files(root, explicit_base):
    """Collect changed files from git, returning (base_rev, sorted_changed_paths)."""
    if explicit_base is not None:
        explicit_base = _validate_base_rev(explicit_base)

    rc, out, err = _run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or out.strip() != "true":
        detail = err.strip() or "not a git work tree"
        raise UsageError("git cannot inspect %s: %s" % (root, detail))

    use_eoo = _git_supports_end_of_options()
    if explicit_base is not None:
        base_rev = explicit_base
    else:
        base_rev = None
        for candidate in ("origin/master", "master", "origin/main", "main"):
            merge_args = ["merge-base"]
            if use_eoo:
                merge_args.append("--end-of-options")
            merge_args.extend(["HEAD", candidate])
            rc, out, _ = _run_git(root, merge_args)
            if rc == 0 and out.strip():
                base_rev = out.strip()
                break
        if base_rev is None:
            raise UsageError(
                "cannot determine git merge-base against origin/master or master; "
                "pass --base or --files-from"
            )

    diff_base_query = ["diff", "--name-only", "--no-renames", "-z"]
    if use_eoo:
        diff_base_query.append("--end-of-options")
    diff_base_query.append("%s...HEAD" % base_rev)

    changed = set()
    git_queries = (
        diff_base_query,
        ["diff", "--name-only", "--no-renames", "-z", "--cached"],
        ["diff", "--name-only", "--no-renames", "-z"],
        ["ls-files", "--others", "--exclude-standard", "-z"],
    )
    for query in git_queries:
        rc, out, err = _run_git(root, query)
        if rc != 0:
            detail = err.strip() or ("exit %d" % rc)
            raise UsageError("git %s failed: %s" % (" ".join(query), detail))
        changed.update(_parse_nul_paths(out, root=root))

    return base_rev, sorted(changed)


def _add_unique(items, value):
    """Append *value* to list *items* if not already present."""
    if value not in items:
        items.append(value)


def _add_reason(mapping, key, reason):
    """Record *reason* under *mapping[key]* without duplicates."""
    reasons = mapping.setdefault(key, [])
    if reason not in reasons:
        reasons.append(reason)


def _invert_imports(imports_map):
    """Return dict[target, sorted list of importer files] for *imports_map*."""
    rev = {}
    for importer_file, targets in imports_map.items():
        for target in targets:
            rev.setdefault(target, []).append(importer_file)
    for importers in rev.values():
        importers.sort()
    return rev


def select_affected(
    root,
    mmap,
    changed,
    suite_manifest,
    impact=None,
    notes=None,
    base_rev=None,
):
    """Compute affected Python tests, browser suites and live suites for *changed*.

    *impact* is None (static selection) or an ImpactMap (or legacy 2/3-tuple).
    *base_rev* is the git revision used to classify changed .py files when
    *impact* is loaded (resolved lazily via default merge-base when None).
    Returns a dict with keys: full_python, full_suites, narrowed, python,
    suites, live_suites, live_reasons, notes.
    """
    root_path = Path(root).resolve()
    all_tests = module_map.discover_test_files(root_path)
    all_tests_set = set(all_tests)
    all_suite_entries = sorted(
        name for name, kind in suite_manifest.items() if kind == "suite"
    )
    all_live_entries = sorted(
        name for name, kind in suite_manifest.items() if kind == "live"
    )

    out_notes = list(notes) if notes else []

    python_reasons = {}
    suite_reasons = {}
    live_reasons = {}
    full_python_reasons = []
    full_suites_reasons = []
    rule5_narrowed = False

    owner_cache = {}
    tests_cache = {}
    suites_cache = {}
    dependents_cache = {}
    lazy = {
        "python_imports": None,
        "rev_python_imports": None,
        "workspace_imports": None,
        "rev_workspace_imports": None,
        "test_imports_by_file": None,
        "test_imports_by_mod": None,
        "suite_refs_by_file": None,
        "suite_bundles_by_file": {},
        "py_importer_files": {},
        "test_helpers": None,
        "direct_tests_by_helper": None,
        "rev_helper_imports": None,
        "tests_by_helper": {},
        "rev_test_imports": None,
        "test_importers": {},
        "ws_all_files": None,
        "ws_src_scan_files": None,
        "ws_bundle_specs": {},
        "myflames_py_files": None,
        "myflames_py_files_set": None,
        "py_code_strings": {},
        "py_module_file_refs": {},
        "launchers": {},
        "py_change_kind": {},
        "diff_base_resolved": False,
        "diff_base": None,
        "file_texts": {},
    }

    def get_owner(relpath):
        if relpath not in owner_cache:
            owner_cache[relpath] = mmap.owner(relpath)
        return owner_cache[relpath]

    def get_tests(mod_name):
        if mod_name not in tests_cache:
            tests_cache[mod_name] = mmap.tests_for(mod_name)
        return tests_cache[mod_name]

    def get_suites(mod_name):
        if mod_name not in suites_cache:
            suites_cache[mod_name] = mmap.suites_for(mod_name)
        return suites_cache[mod_name]

    def get_dependents(mod_name):
        if mod_name not in dependents_cache:
            dependents_cache[mod_name] = module_map.dependents(mmap, mod_name)
        return dependents_cache[mod_name]

    def get_python_imports():
        if lazy["python_imports"] is None:
            lazy["python_imports"] = module_map.python_imports(root_path)
        return lazy["python_imports"]

    def get_workspace_imports():
        if lazy["workspace_imports"] is None:
            lazy["workspace_imports"] = module_map.workspace_imports(root_path)
        return lazy["workspace_imports"]

    def get_py_importer_files(mod_name):
        if mod_name not in lazy["py_importer_files"]:
            by_mod = {}
            for importer_file, targets in get_python_imports().items():
                src_mod = get_owner(importer_file)
                if src_mod is None or src_mod == mod_name:
                    continue
                if any(get_owner(target) == mod_name for target in targets):
                    by_mod.setdefault(src_mod, []).append(importer_file)
            for files in by_mod.values():
                files.sort()
            lazy["py_importer_files"][mod_name] = by_mod
        return lazy["py_importer_files"][mod_name]

    def ensure_test_imports():
        if lazy["test_imports_by_file"] is not None:
            return
        by_file = {}
        by_mod = {}
        raw = module_map.test_imports(root_path)
        for test_path in sorted(raw):
            if test_path not in all_tests_set:
                continue
            for src_file in sorted(raw[test_path]):
                by_file.setdefault(src_file, []).append(test_path)
                src_owner = get_owner(src_file)
                if src_owner is not None:
                    by_mod.setdefault(src_owner, []).append((test_path, src_file))
        lazy["test_imports_by_file"] = by_file
        lazy["test_imports_by_mod"] = by_mod

    def get_tests_importing_file(src_file):
        ensure_test_imports()
        return lazy["test_imports_by_file"].get(src_file, ())

    def get_tests_importing_module(mod_name):
        ensure_test_imports()
        return lazy["test_imports_by_mod"].get(mod_name, ())

    def get_suites_referencing(ws_file):
        if lazy["suite_refs_by_file"] is None:
            by_file = {}
            raw = module_map.suite_references(root_path)
            for suite_name in sorted(raw):
                for target in sorted(raw[suite_name]):
                    by_file.setdefault(target, []).append(suite_name)
            lazy["suite_refs_by_file"] = by_file
        return lazy["suite_refs_by_file"].get(ws_file, ())

    def get_suites_bundling(target_relpath):
        cache = lazy["suite_bundles_by_file"]
        if target_relpath not in cache:
            found = []
            for entry_name in all_suite_entries + all_live_entries:
                suite_rel = WORKSPACE_TEST_PREFIX + entry_name
                specs, glob_specs = get_ws_bundle_specs(suite_rel)
                if any(
                    _resolve_repo_ts_spec(suite_rel, spec, root_path, target_relpath)
                    for spec in specs
                ) or any(
                    _resolve_repo_ts_glob(suite_rel, spec, root_path, target_relpath)
                    for spec in glob_specs
                ):
                    found.append(entry_name)
            cache[target_relpath] = tuple(found)
        return cache[target_relpath]

    def read_text_cached(relpath):
        texts = lazy["file_texts"]
        if relpath not in texts:
            try:
                texts[relpath] = (root_path / relpath).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                texts[relpath] = ""
        return texts[relpath]

    def get_test_helpers():
        if lazy["test_helpers"] is None:
            lazy["test_helpers"] = _discover_test_helpers(root_path)
        return lazy["test_helpers"]

    def build_rev_imports(files, by_name):
        rev = {}
        if by_name:
            for src_rel in files:
                source = read_text_cached(src_rel)
                if not source:
                    continue
                try:
                    tree = ast.parse(source, filename=src_rel)
                except (SyntaxError, ValueError):
                    continue
                imported = module_map._extract_test_helper_imports(
                    tree, by_name, src_rel
                )
                for dep in sorted(imported):
                    rev.setdefault(dep, []).append(src_rel)
        return rev

    def ensure_test_helper_graph():
        if lazy["direct_tests_by_helper"] is not None:
            return
        helpers = get_test_helpers()
        helper_by_name = dict((Path(h).stem, h) for h in helpers)
        lazy["direct_tests_by_helper"] = build_rev_imports(all_tests, helper_by_name)
        lazy["rev_helper_imports"] = build_rev_imports(helpers, helper_by_name)

    def get_tests_importing_helper(helper_rel):
        cache = lazy["tests_by_helper"]
        if helper_rel not in cache:
            ensure_test_helper_graph()
            direct_by_helper = lazy["direct_tests_by_helper"]
            rev_helpers = lazy["rev_helper_imports"]
            visited = {helper_rel}
            queue = deque([(helper_rel, (helper_rel,))])
            test_chains = {}
            while queue:
                cur_helper, chain = queue.popleft()
                for t in direct_by_helper.get(cur_helper, ()):
                    if t not in test_chains:
                        test_chains[t] = chain
                for importer_helper in rev_helpers.get(cur_helper, ()):
                    if importer_helper not in visited:
                        visited.add(importer_helper)
                        queue.append((importer_helper, (importer_helper,) + chain))
            cache[helper_rel] = sorted(test_chains.items())
        return cache[helper_rel]

    def ensure_test_test_graph():
        if lazy["rev_test_imports"] is not None:
            return
        helpers = get_test_helpers()
        node_by_name = dict((Path(h).stem, h) for h in helpers)
        for t in all_tests:
            node_by_name[Path(t).stem] = t
        for ch in changed:
            if _is_python_test_path(ch):
                node_by_name.setdefault(Path(ch).stem, ch)
        lazy["rev_test_imports"] = build_rev_imports(
            all_tests + helpers, node_by_name
        )

    def get_test_importers(test_rel):
        cache = lazy["test_importers"]
        if test_rel not in cache:
            ensure_test_test_graph()
            rev_tests = lazy["rev_test_imports"]
            visited = {test_rel}
            queue = deque([(test_rel, (test_rel,))])
            chains = {}
            while queue:
                cur_node, chain = queue.popleft()
                for importer in rev_tests.get(cur_node, ()):
                    if importer not in visited:
                        visited.add(importer)
                        if importer in all_tests_set:
                            chains[importer] = chain
                        queue.append((importer, (importer,) + chain))
            cache[test_rel] = sorted(chains.items())
        return cache[test_rel]

    def get_ws_all_files():
        if lazy["ws_all_files"] is None:
            lazy["ws_all_files"] = module_map.discover_all_workspace_files(root_path)
        return lazy["ws_all_files"]

    def get_ws_src_scan_files():
        if lazy["ws_src_scan_files"] is None:
            lazy["ws_src_scan_files"] = [
                p
                for p in get_ws_all_files()
                if os.path.splitext(p)[1] in module_map.WORKSPACE_IMPORT_SCAN_EXTS
            ]
        return lazy["ws_src_scan_files"]

    def get_ws_bundle_specs(ws_rel):
        specs_cache = lazy["ws_bundle_specs"]
        if ws_rel not in specs_cache:
            specs_cache[ws_rel] = _extract_ts_bundle_specs(read_text_cached(ws_rel))
        return specs_cache[ws_rel]

    def get_myflames_py_files():
        if lazy["myflames_py_files"] is None:
            files = module_map.discover_python_files(root_path)
            lazy["myflames_py_files"] = files
            lazy["myflames_py_files_set"] = frozenset(files)
        return lazy["myflames_py_files"]

    def get_myflames_py_files_set():
        get_myflames_py_files()
        return lazy["myflames_py_files_set"]

    def get_rev_python_imports():
        if lazy["rev_python_imports"] is None:
            lazy["rev_python_imports"] = _invert_imports(get_python_imports())
        return lazy["rev_python_imports"]

    def get_rev_workspace_imports():
        if lazy["rev_workspace_imports"] is None:
            lazy["rev_workspace_imports"] = _invert_imports(get_workspace_imports())
        return lazy["rev_workspace_imports"]

    def get_py_code_strings(mf_rel):
        str_cache = lazy["py_code_strings"]
        if mf_rel not in str_cache:
            str_cache[mf_rel] = _extract_py_code_strings(read_text_cached(mf_rel), mf_rel)
        return str_cache[mf_rel]

    def get_py_module_file_refs(mf_rel):
        ref_cache = lazy["py_module_file_refs"]
        if mf_rel not in ref_cache:
            ref_cache[mf_rel] = _extract_py_module_file_refs(
                read_text_cached(mf_rel), mf_rel, get_myflames_py_files_set()
            )
        return ref_cache[mf_rel]

    def get_launchers_for(relpath):
        cache = lazy["launchers"]
        if relpath not in cache:
            if not relpath.startswith("myflames/"):
                cache[relpath] = ()
            else:
                pat = _launcher_token_re(relpath)
                is_py_target = relpath.endswith(".py")
                found = []
                for mf_rel in get_myflames_py_files():
                    if mf_rel == relpath:
                        continue
                    raw_text = read_text_cached(mf_rel)
                    matched = False
                    if (
                        pat is not None
                        and pat.search(raw_text) is not None
                        and any(
                            pat.search(literal) for literal in get_py_code_strings(mf_rel)
                        )
                    ):
                        matched = True
                    elif (
                        is_py_target
                        and "__file__" in raw_text
                        and relpath in get_py_module_file_refs(mf_rel)
                    ):
                        matched = True
                    if matched:
                        found.append(mf_rel)
                cache[relpath] = tuple(found)
        return cache[relpath]

    def get_diff_base():
        if not lazy["diff_base_resolved"]:
            lazy["diff_base_resolved"] = True
            if base_rev is not None:
                lazy["diff_base"] = base_rev
            else:
                lazy["diff_base"] = _try_git_default_base(root_path)
        return lazy["diff_base"]

    def classify_change(relpath, source_relpath=None):
        if source_relpath is not None or not relpath.endswith(".py"):
            return "module-level"
        cache = lazy["py_change_kind"]
        if relpath not in cache:
            diff_base = get_diff_base()
            if diff_base is None:
                cache[relpath] = "module-level"
            else:
                base_bytes = _git_show_bytes(root_path, diff_base, relpath)
                try:
                    curr_bytes = (root_path / relpath).read_bytes()
                except OSError:
                    curr_bytes = None
                cache[relpath] = classify_py_change(
                    base_bytes, curr_bytes, filename=relpath
                )
        return cache[relpath]

    def add_suite_entry(entry_name, reason):
        kind = suite_manifest.get(entry_name)
        if kind == "suite":
            _add_reason(suite_reasons, entry_name, reason)
        elif kind == "live":
            _add_reason(live_reasons, entry_name, reason)

    has_impact = impact is not None
    if has_impact:
        if isinstance(impact, ImpactMap) or len(impact) == 6:
            python_executed = impact[0]
            python_imported = impact[1]
            suites_executed = impact[2]
            suites_imported = impact[3]
            recorded_python_tests = set(impact[4])
            recorded_suites = set(impact[5])
        else:
            python_executed = impact[0]
            python_imported = impact[0]
            suites_executed = impact[1]
            suites_imported = impact[1]
            if len(impact) >= 3:
                recorded_python_tests = set(impact[2])
            else:
                recorded_python_tests = set()
                for tests in python_executed.values():
                    recorded_python_tests.update(tests)
            recorded_suites = set()
            for suites in suites_executed.values():
                recorded_suites.update(suites)
    else:
        python_executed = None
        python_imported = None
        suites_executed = None
        suites_imported = None
        recorded_python_tests = None
        recorded_suites = None

    def fmt_reason(target_relpath, detail, source_relpath=None):
        if source_relpath is None:
            return "%s (%s)" % (target_relpath, detail)
        return "%s (read by %s; %s)" % (source_relpath, target_relpath, detail)

    def fmt_direct_reason(target_relpath, text, source_relpath=None):
        if source_relpath is None:
            return text
        return "%s (read by %s; %s)" % (source_relpath, target_relpath, text)

    def fmt_closure_mod_reason(
        target_relpath, owner_name, imp_mod, closure_file, first_hop, source_relpath=None
    ):
        if closure_file == first_hop:
            detail = "imports %s via %s (%s)" % (owner_name, imp_mod, first_hop)
        else:
            detail = "imports %s via %s (through %s)" % (owner_name, imp_mod, first_hop)
        return fmt_reason(target_relpath, detail, source_relpath)

    def apply_launchers(relpath, source_relpath=None, selected_for_f=None):
        for launcher in get_launchers_for(relpath):
            launch_reason = fmt_direct_reason(
                relpath, "%s launches or reads %s" % (launcher, relpath), source_relpath
            )
            if has_impact:
                launcher_tests = sorted(
                    set(python_executed.get(launcher, ()))
                    | set(python_imported.get(launcher, ()))
                )
                for t in launcher_tests:
                    if t in all_tests_set:
                        _add_reason(python_reasons, t, launch_reason)
                        if selected_for_f is not None:
                            selected_for_f.add(t)
                launcher_suites = sorted(
                    set(suites_executed.get(launcher, ()))
                    | set(suites_imported.get(launcher, ()))
                )
                for s in launcher_suites:
                    add_suite_entry(s, launch_reason)
            else:
                for t in get_tests_importing_file(launcher):
                    _add_reason(python_reasons, t, launch_reason)
                l_owner = get_owner(launcher)
                if l_owner is not None:
                    for t in get_tests(l_owner):
                        _add_reason(python_reasons, t, launch_reason)

    def apply_no_record_fallback(
        relpath,
        source_relpath=None,
        include_python=True,
        include_suites=True,
        selected_for_f=None,
    ):
        no_rec_reason = fmt_reason(relpath, "no impact record", source_relpath)
        if include_python:
            for t in all_tests:
                if t not in recorded_python_tests:
                    _add_reason(python_reasons, t, no_rec_reason)
                    if selected_for_f is not None:
                        selected_for_f.add(t)
        if include_suites:
            for s in all_suite_entries:
                if s not in recorded_suites:
                    add_suite_entry(s, no_rec_reason)
            for ls in all_live_entries:
                if ls not in recorded_suites:
                    add_suite_entry(ls, no_rec_reason)

    def apply_owner_rule(relpath, owner_name, source_relpath=None):
        nonlocal rule5_narrowed
        mod = mmap.modules[owner_name]
        layer = mod.layer
        is_python = mmap.matches(relpath, mod.python)
        is_workspace = mmap.matches(relpath, mod.workspace)

        if layer == "tooling":
            reason = fmt_reason(relpath, "tooling %s" % owner_name, source_relpath)
            for t in get_tests(owner_name):
                _add_reason(python_reasons, t, reason)
            for s in get_suites(owner_name):
                add_suite_entry(s, reason)
            return

        if layer in ("core", "platform", "shell") and is_python:
            if has_impact:
                selected_for_f = set()
                is_py_file = relpath.endswith(".py")
                change_kind = classify_change(relpath, source_relpath) if is_py_file else None

                if is_py_file:
                    exec_reason = fmt_direct_reason(
                        relpath, "executed %s" % relpath, source_relpath
                    )
                    exec_tests = set()
                    for t in python_executed.get(relpath, ()):
                        if t in all_tests_set:
                            _add_reason(python_reasons, t, exec_reason)
                            selected_for_f.add(t)
                            exec_tests.add(t)
                    if change_kind == "module-level":
                        mod_imp_reason = fmt_direct_reason(
                            relpath,
                            "imported %s (module-level change)" % relpath,
                            source_relpath,
                        )
                        for t in python_imported.get(relpath, ()):
                            if t in all_tests_set and t not in exec_tests:
                                _add_reason(python_reasons, t, mod_imp_reason)
                                selected_for_f.add(t)

                    imp_reason = fmt_direct_reason(
                        relpath, "imports %s" % relpath, source_relpath
                    )
                    for t in get_tests_importing_file(relpath):
                        _add_reason(python_reasons, t, imp_reason)
                        selected_for_f.add(t)

                apply_launchers(relpath, source_relpath, selected_for_f=selected_for_f)

                apply_no_record_fallback(
                    relpath,
                    source_relpath,
                    include_suites=False,
                    selected_for_f=selected_for_f,
                )

                mod_reason = fmt_reason(
                    relpath, "%s/%s" % (layer, owner_name), source_relpath
                )
                for t in get_tests(owner_name):
                    _add_reason(python_reasons, t, mod_reason)
                    selected_for_f.add(t)

                if len(selected_for_f) < len(all_tests_set):
                    rule5_narrowed = True

                if layer == "shell":
                    _add_unique(
                        full_suites_reasons,
                        fmt_reason(relpath, "shell/%s" % owner_name, source_relpath),
                    )
                else:
                    if is_py_file:
                        exec_suite_reason = fmt_direct_reason(
                            relpath, "executed %s" % relpath, source_relpath
                        )
                        exec_suites = set()
                        for s in suites_executed.get(relpath, ()):
                            add_suite_entry(s, exec_suite_reason)
                            exec_suites.add(s)
                        if change_kind == "module-level":
                            mod_imp_suite_reason = fmt_direct_reason(
                                relpath,
                                "imported %s (module-level change)" % relpath,
                                source_relpath,
                            )
                            for s in suites_imported.get(relpath, ()):
                                if s not in exec_suites:
                                    add_suite_entry(s, mod_imp_suite_reason)

                    apply_no_record_fallback(
                        relpath, source_relpath, include_python=False
                    )
                return

            if layer == "shell":
                reason = fmt_reason(relpath, "shell/%s" % owner_name, source_relpath)
                _add_unique(full_python_reasons, reason)
                _add_unique(full_suites_reasons, reason)
            else:
                _add_unique(
                    full_python_reasons,
                    fmt_reason(relpath, "%s/%s" % (layer, owner_name), source_relpath),
                )
                _add_unique(
                    full_suites_reasons,
                    fmt_reason(
                        relpath, "%s/%s, no impact map" % (layer, owner_name), source_relpath
                    ),
                )
            return

        if layer in ("core", "platform", "shell") and is_workspace:
            reason = fmt_reason(relpath, "%s/%s workspace" % (layer, owner_name), source_relpath)
            _add_unique(full_suites_reasons, reason)
            for t in get_tests(owner_name):
                _add_reason(python_reasons, t, reason)
            ref_reason = fmt_direct_reason(relpath, "refers to %s" % relpath, source_relpath)
            for s in get_suites_referencing(relpath):
                add_suite_entry(s, ref_reason)
            return

        if layer == "feature" and is_python:
            mod_reason = fmt_reason(relpath, "module %s" % owner_name, source_relpath)
            for t in get_tests(owner_name):
                _add_reason(python_reasons, t, mod_reason)
            for s in get_suites(owner_name):
                add_suite_entry(s, mod_reason)

            for dep_name in get_dependents(owner_name):
                dep_reason = fmt_reason(
                    relpath, "dependent %s of %s" % (dep_name, owner_name), source_relpath
                )
                for t in get_tests(dep_name):
                    _add_reason(python_reasons, t, dep_reason)
                for s in get_suites(dep_name):
                    add_suite_entry(s, dep_reason)

            if has_impact:
                change_kind = classify_change(relpath, source_relpath)
                exec_reason = fmt_direct_reason(
                    relpath, "impact: executed %s" % relpath, source_relpath
                )
                exec_tests = set()
                for t in python_executed.get(relpath, ()):
                    if t in all_tests_set:
                        _add_reason(python_reasons, t, exec_reason)
                        exec_tests.add(t)
                exec_suites = set()
                for s in suites_executed.get(relpath, ()):
                    add_suite_entry(s, exec_reason)
                    exec_suites.add(s)
                if change_kind == "module-level":
                    mod_imp_reason = fmt_direct_reason(
                        relpath,
                        "impact: imported %s (module-level change)" % relpath,
                        source_relpath,
                    )
                    for t in python_imported.get(relpath, ()):
                        if t in all_tests_set and t not in exec_tests:
                            _add_reason(python_reasons, t, mod_imp_reason)
                    for s in suites_imported.get(relpath, ()):
                        if s not in exec_suites:
                            add_suite_entry(s, mod_imp_reason)

                apply_no_record_fallback(relpath, source_relpath)

            apply_launchers(relpath, source_relpath)

            for t, imp_file in get_tests_importing_module(owner_name):
                if imp_file == relpath:
                    imp_reason = fmt_direct_reason(
                        relpath, "imports %s" % imp_file, source_relpath
                    )
                else:
                    imp_reason = fmt_reason(
                        relpath, "imports %s" % imp_file, source_relpath
                    )
                _add_reason(python_reasons, t, imp_reason)

            if has_impact:
                for imp_mod, imp_files in sorted(get_py_importer_files(owner_name).items()):
                    imp_layer = mmap.modules[imp_mod].layer
                    if imp_layer == "shell":
                        continue
                    if imp_layer in ("core", "platform"):
                        for imp_file in imp_files:
                            imp_file_reason = fmt_reason(
                                relpath,
                                "imports %s, which imports %s" % (imp_file, owner_name),
                                source_relpath,
                            )
                            for t in get_tests_importing_file(imp_file):
                                _add_reason(python_reasons, t, imp_file_reason)
                        continue
                    if imp_layer == "feature":
                        imp_mod_reason = fmt_reason(
                            relpath, "imports %s via %s" % (owner_name, imp_mod), source_relpath
                        )
                        for t in get_tests(imp_mod):
                            _add_reason(python_reasons, t, imp_mod_reason)
                        for s in get_suites(imp_mod):
                            add_suite_entry(s, imp_mod_reason)
            else:
                seeds = set()
                if relpath.endswith(".py"):
                    seeds.add(relpath)
                for mf_rel in get_myflames_py_files():
                    if get_owner(mf_rel) == owner_name:
                        seeds.add(mf_rel)
                rev_imports = get_rev_python_imports()
                visited = dict((s, None) for s in seeds)
                queue = deque(sorted(seeds))
                while queue:
                    cur = queue.popleft()
                    for imp_file in rev_imports.get(cur, ()):
                        if imp_file in visited:
                            continue
                        imp_owner = get_owner(imp_file)
                        if imp_owner is not None and mmap.modules[imp_owner].layer == "shell":
                            continue
                        first_hop = imp_file if cur in seeds else visited[cur]
                        visited[imp_file] = first_hop
                        queue.append(imp_file)

                for closure_file in sorted(visited):
                    if closure_file in seeds:
                        continue
                    first_hop = visited[closure_file]
                    if closure_file == first_hop:
                        t_reason = fmt_reason(
                            relpath,
                            "imports %s, which imports %s" % (closure_file, owner_name),
                            source_relpath,
                        )
                    else:
                        t_reason = fmt_reason(
                            relpath,
                            "imports %s, which transitively imports %s via %s"
                            % (closure_file, owner_name, first_hop),
                            source_relpath,
                        )
                    for t in get_tests_importing_file(closure_file):
                        _add_reason(python_reasons, t, t_reason)

                    imp_mod = get_owner(closure_file)
                    if (
                        imp_mod is not None
                        and imp_mod != owner_name
                        and mmap.modules[imp_mod].layer == "feature"
                    ):
                        m_reason = fmt_closure_mod_reason(
                            relpath,
                            owner_name,
                            imp_mod,
                            closure_file,
                            first_hop,
                            source_relpath,
                        )
                        for t in get_tests(imp_mod):
                            _add_reason(python_reasons, t, m_reason)
                        for s in get_suites(imp_mod):
                            add_suite_entry(s, m_reason)
            return

        if layer == "feature" and is_workspace:
            mod_reason = fmt_reason(relpath, "module %s workspace" % owner_name, source_relpath)
            for s in get_suites(owner_name):
                add_suite_entry(s, mod_reason)
            for dep_name in get_dependents(owner_name):
                dep_reason = fmt_reason(
                    relpath, "dependent %s of %s" % (dep_name, owner_name), source_relpath
                )
                for s in get_suites(dep_name):
                    add_suite_entry(s, dep_reason)

            ref_reason = fmt_direct_reason(relpath, "refers to %s" % relpath, source_relpath)
            for s in get_suites_referencing(relpath):
                add_suite_entry(s, ref_reason)
            for s in get_suites_bundling(relpath):
                add_suite_entry(s, ref_reason)

            seeds = {relpath}
            for ws_rel in get_ws_all_files():
                if get_owner(ws_rel) == owner_name:
                    seeds.add(ws_rel)
            rev_ws_imports = get_rev_workspace_imports()
            visited = dict((s, None) for s in seeds)
            queue = deque(sorted(seeds))
            non_feature_importers = set()
            while queue:
                cur = queue.popleft()
                for imp_file in rev_ws_imports.get(cur, ()):
                    imp_owner = get_owner(imp_file)
                    if imp_owner is None:
                        continue
                    if mmap.modules[imp_owner].layer != "feature":
                        non_feature_importers.add(imp_file)
                        continue
                    if imp_file in visited:
                        continue
                    first_hop = imp_file if cur in seeds else visited[cur]
                    visited[imp_file] = first_hop
                    queue.append(imp_file)

            for closure_file in sorted(visited):
                if closure_file != relpath:
                    for s in sorted(
                        set(get_suites_referencing(closure_file))
                        | set(get_suites_bundling(closure_file))
                    ):
                        add_suite_entry(
                            s,
                            fmt_reason(
                                relpath,
                                "referenced by %s through %s" % (s, closure_file),
                                source_relpath,
                            ),
                        )
                if closure_file in seeds:
                    continue
                first_hop = visited[closure_file]
                imp_mod = get_owner(closure_file)
                if (
                    imp_mod is not None
                    and imp_mod != owner_name
                    and mmap.modules[imp_mod].layer == "feature"
                ):
                    imp_mod_reason = fmt_closure_mod_reason(
                        relpath,
                        owner_name,
                        imp_mod,
                        closure_file,
                        first_hop,
                        source_relpath,
                    )
                    for s in get_suites(imp_mod):
                        add_suite_entry(s, imp_mod_reason)

            for imp_file in sorted(non_feature_importers):
                imp_file_reason = fmt_reason(
                    relpath, "imported by %s" % imp_file, source_relpath
                )
                for s in get_suites_referencing(imp_file):
                    add_suite_entry(s, imp_file_reason)
                for s in get_suites_bundling(imp_file):
                    add_suite_entry(s, imp_file_reason)
            return

        # Defensive fallback for scripts owned by a non-tooling module.
        if layer == "feature":
            mod_reason = fmt_reason(relpath, "module %s" % owner_name, source_relpath)
            for t in get_tests(owner_name):
                _add_reason(python_reasons, t, mod_reason)
            for s in get_suites(owner_name):
                add_suite_entry(s, mod_reason)
            for dep_name in get_dependents(owner_name):
                dep_reason = fmt_reason(
                    relpath, "dependent %s of %s" % (dep_name, owner_name), source_relpath
                )
                for t in get_tests(dep_name):
                    _add_reason(python_reasons, t, dep_reason)
                for s in get_suites(dep_name):
                    add_suite_entry(s, dep_reason)
        else:
            reason = fmt_reason(relpath, "%s/%s" % (layer, owner_name), source_relpath)
            _add_unique(full_python_reasons, reason)
            _add_unique(full_suites_reasons, reason)

    for relpath in changed:
        # Rule 1: matches rules.no_tests -> nothing (reason: docs only)
        if _first_matching_glob(relpath, mmap.no_tests) is not None:
            _add_unique(out_notes, "%s: docs only" % relpath)
            continue

        # Rule 2: matches rules.full_run -> full Python and full suites
        full_glob = _first_matching_glob(relpath, mmap.full_run)
        if full_glob is not None:
            reason = "%s (full_run: %s)" % (relpath, full_glob)
            _add_unique(full_python_reasons, reason)
            _add_unique(full_suites_reasons, reason)
            continue

        # Rule 3: test/test_*.py -> that test (if it still exists) and transitive importers
        if _is_python_test_path(relpath):
            if relpath in all_tests_set:
                _add_reason(python_reasons, relpath, "%s (changed test)" % relpath)
            for importer, chain in get_test_importers(relpath):
                _add_reason(python_reasons, importer, "imports %s" % " -> ".join(chain))
            continue

        # Rule 4: apps/workspace/test/*
        if relpath.startswith(WORKSPACE_TEST_PREFIX):
            entry_name = relpath[len(WORKSPACE_TEST_PREFIX):]
            entry_kind = suite_manifest.get(entry_name)
            if entry_kind == "suite":
                _add_reason(suite_reasons, entry_name, "%s (changed suite)" % relpath)
            elif entry_kind == "live":
                _add_reason(live_reasons, entry_name, "%s (changed live suite)" % relpath)
            elif entry_kind in NON_SELECTABLE_SUITE_KINDS:
                _add_unique(
                    full_suites_reasons,
                    "%s (workspace test %s)" % (relpath, entry_kind),
                )
            else:
                _add_unique(
                    full_suites_reasons,
                    "%s (unlisted under apps/workspace/test)" % relpath,
                )
            continue

        # Rule 5: matches rules.reference -> scan candidate files for tokens
        if _first_matching_glob(relpath, mmap.reference) is not None:
            tokens = _reference_tokens(relpath)
            matched_any = False

            if tokens:
                for t in all_tests:
                    if t == relpath:
                        continue
                    if _text_contains_any(read_text_cached(t), tokens):
                        matched_any = True
                        _add_reason(python_reasons, t, "%s (read by %s)" % (relpath, t))

                for entry_name in all_suite_entries + all_live_entries:
                    suite_rel = WORKSPACE_TEST_PREFIX + entry_name
                    if suite_rel == relpath:
                        continue
                    if _text_contains_any(read_text_cached(suite_rel), tokens):
                        matched_any = True
                        add_suite_entry(entry_name, "%s (read by %s)" % (relpath, suite_rel))

                for helper_rel in get_test_helpers():
                    if helper_rel == relpath:
                        continue
                    if _text_contains_any(read_text_cached(helper_rel), tokens):
                        for t, chain in get_tests_importing_helper(helper_rel):
                            matched_any = True
                            _add_reason(
                                python_reasons,
                                t,
                                "uses %s, which names %s" % (" -> ".join(chain), relpath),
                            )

                for ws_rel in get_ws_src_scan_files():
                    if ws_rel == relpath:
                        continue
                    specs, glob_specs = get_ws_bundle_specs(ws_rel)
                    if any(
                        _resolve_repo_ts_spec(ws_rel, spec, root_path, relpath)
                        for spec in specs
                    ) or any(
                        _resolve_repo_ts_glob(ws_rel, spec, root_path, relpath)
                        for spec in glob_specs
                    ):
                        matched_any = True
                        _add_unique(
                            full_suites_reasons, "%s (read by %s)" % (relpath, ws_rel)
                        )

                ws_index = "apps/workspace/index.html"
                if (
                    ws_index != relpath
                    and (root_path / ws_index).is_file()
                    and _text_contains_any(read_text_cached(ws_index), tokens)
                ):
                    matched_any = True
                    _add_unique(
                        full_suites_reasons, "%s (read by %s)" % (relpath, ws_index)
                    )

                for mf_rel in get_myflames_py_files():
                    if mf_rel == relpath:
                        continue
                    if any(
                        _text_contains_any(literal, tokens)
                        for literal in get_py_code_strings(mf_rel)
                    ):
                        matched_any = True
                        mf_owner = get_owner(mf_rel)
                        if mf_owner is not None:
                            apply_owner_rule(mf_rel, mf_owner, source_relpath=relpath)
                        else:
                            unmapped_reason = "%s (read by %s; unmapped)" % (relpath, mf_rel)
                            _add_unique(full_python_reasons, unmapped_reason)
                            _add_unique(full_suites_reasons, unmapped_reason)

            if not matched_any:
                _add_unique(out_notes, "%s: no test reads it" % relpath)
            continue

        # Rule 6: owned by a module M
        owner_name = get_owner(relpath)
        if owner_name is not None:
            apply_owner_rule(relpath, owner_name)
            continue

        # Rule 7: unmapped -> full Python and full suites
        reason = "%s (unmapped)" % relpath
        _add_unique(full_python_reasons, reason)
        _add_unique(full_suites_reasons, reason)

    # Safety coverage supplements all other rules, including full-run paths,
    # and runs after them so each suite keeps its other reasons first.
    front_end_changes = []
    for relpath in changed:
        norm = _norm_relpath(relpath)
        if (norm.startswith("apps/workspace/src/") or norm == "apps/workspace/index.html") \
                and norm not in front_end_changes:
            front_end_changes.append(norm)
    safety_suites = _load_suite_manifest(root_path, safety_only=True) if front_end_changes else {}
    for relpath in front_end_changes:
        for suite in sorted(safety_suites):
            add_suite_entry(suite, "safety suite (front-end change: %s)" % relpath)

    full_python = bool(full_python_reasons)
    full_suites = bool(full_suites_reasons)
    narrowed = bool(rule5_narrowed and not full_python and len(python_reasons) < len(all_tests_set))

    if full_python:
        for t in all_tests:
            for r in full_python_reasons:
                _add_reason(python_reasons, t, r)

    if full_suites:
        for s in all_suite_entries:
            for r in full_suites_reasons:
                _add_reason(suite_reasons, s, r)
        for ls in all_live_entries:
            for r in full_suites_reasons:
                _add_reason(live_reasons, ls, r)

    python_list = [
        {"test": t, "reasons": python_reasons[t]}
        for t in sorted(python_reasons)
    ]
    suites_list = [
        {"suite": s, "reasons": suite_reasons[s]}
        for s in sorted(suite_reasons)
    ]
    live_list = sorted(live_reasons)

    return {
        "full_python": full_python,
        "full_suites": full_suites,
        "narrowed": narrowed,
        "python": python_list,
        "suites": suites_list,
        "live_suites": live_list,
        "live_reasons": live_reasons,
        "notes": out_notes,
    }


def _write_lines(path, lines):
    """Write lines to *path* (one per line; empty file when empty)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = ("\n".join(lines) + "\n") if lines else ""
    target.write_text(content, encoding="utf-8")


def _append_github_output(path, python_count, suites_count, full_python, full_suites):
    """Append GitHub Actions output key=value lines to *path*."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "python_count=%d" % python_count,
        "suites_count=%d" % suites_count,
        "full_python=%s" % ("true" if full_python else "false"),
        "full_suites=%s" % ("true" if full_suites else "false"),
    ]
    with target.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


_UNSAFE_LINE_CHARS = frozenset(("\x7f", "\u0085", "\u2028", "\u2029"))


def sanitize_stdout(text):
    """Replace control/line-break chars with '?' and neutralize workflow command markers."""
    cleaned = "".join(
        "?" if (ord(ch) < 0x20 or ch in _UNSAFE_LINE_CHARS) else ch
        for ch in str(text)
    )
    while "::" in cleaned:
        cleaned = cleaned.replace("::", ": :")
    while "##[" in cleaned:
        cleaned = cleaned.replace("##[", "# #[")
    return cleaned


def _print_summary(payload, live_reasons):
    """Print readable selection summary to stdout."""
    for note in payload["notes"]:
        print(sanitize_stdout("note: %s" % note))

    for entry in payload["python"]:
        print(
            sanitize_stdout(
                "python: %s <- %s" % (entry["test"], "; ".join(entry["reasons"]))
            )
        )

    for entry in payload["suites"]:
        print(
            sanitize_stdout(
                "suite: %s <- %s" % (entry["suite"], "; ".join(entry["reasons"]))
            )
        )

    for name in payload["live_suites"]:
        reasons = live_reasons.get(name, ())
        print(
            sanitize_stdout(
                "live-suite: %s <- %s" % (name, "; ".join(reasons))
            )
        )

    py_scope = "full" if payload["full_python"] else (
        "narrowed" if payload.get("narrowed") else "partial"
    )
    suites_scope = "full" if payload["full_suites"] else "partial"
    parts = [
        "%d python test(s) (%s)" % (len(payload["python"]), py_scope),
        "%d browser suite(s) (%s)" % (len(payload["suites"]), suites_scope),
    ]
    if payload["live_suites"]:
        parts.append("%d live suite(s)" % len(payload["live_suites"]))
    line = "Total: " + ", ".join(parts)
    if payload["estimate"] is not None:
        est = payload["estimate"]
        line += " [est. python=%.3fs, suites=%.3fs]" % (
            est["python_seconds"],
            est["suites_seconds"],
        )
    print(sanitize_stdout(line))


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="affected.py",
        description="Select Python test modules and browser suites affected by a change set.",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Git base revision (default: merge-base of HEAD and origin/master, else master).",
    )
    parser.add_argument(
        "--files-from",
        default=None,
        help="Read changed paths from FILE (one per line, '#' comments ignored); replaces git.",
    )
    parser.add_argument(
        "--map",
        dest="map_path",
        default=None,
        help="Path to modules.json (relative paths resolve against --root; default: <root>/scripts/modules.json).",
    )
    parser.add_argument(
        "--impact",
        dest="impact_path",
        default=None,
        help="Optional impact map JSON (relative paths resolve against --root); when omitted, print a note and select statically.",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "--python-out",
        default=None,
        help="Write selected Python test paths to FILE (one per line).",
    )
    parser.add_argument(
        "--suites-out",
        default=None,
        help="Write selected browser suite names (kind 'suite' only) to FILE (one per line).",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Write full selection report JSON to FILE.",
    )
    parser.add_argument(
        "--github-output",
        default=None,
        help="Append python_count, suites_count, full_python, full_suites to FILE.",
    )
    parser.add_argument(
        "--estimate",
        action="store_true",
        help="Estimate runtime seconds from scripts/test_durations.json and scripts/workspace_suite_durations.json.",
    )
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root is not None else ROOT
    if not root.is_dir():
        print(
            sanitize_stdout("error: root directory does not exist: %s" % root),
            file=sys.stderr,
        )
        return 2

    map_path = _resolve_optional_path(args.map_path, root, module_map.DEFAULT_MAP_RELPATH)
    try:
        mmap = module_map.load(root, path=map_path)
    except module_map.MapError as exc:
        for problem in exc.problems:
            print(sanitize_stdout("error: %s" % problem), file=sys.stderr)
        return 2

    notes = []
    try:
        suite_manifest = _load_suite_manifest(root)
        _validate_base_rev(args.base)

        if args.files_from is not None:
            files_from_path = _resolve_input_path(args.files_from, root, prefer_cwd=True)
            base_rev = None
            diff_base = args.base
            changed = _read_files_from(files_from_path, root)
        else:
            base_rev, changed = _git_changed_files(root, args.base)
            diff_base = base_rev

        impact = None
        if args.impact_path is None:
            notes.append("no impact map provided; selecting statically")
        else:
            impact_file = _resolve_optional_path(args.impact_path, root)
            impact = _load_impact_map(impact_file)

        result = select_affected(
            root=root,
            mmap=mmap,
            changed=changed,
            suite_manifest=suite_manifest,
            impact=impact,
            notes=notes,
            base_rev=diff_base,
        )

        selected_python = [entry["test"] for entry in result["python"]]
        selected_suites = [entry["suite"] for entry in result["suites"]]

        estimate = None
        if args.estimate:
            estimate = _estimate_durations(
                root, selected_python, selected_suites, result["notes"]
            )

        payload = {
            "version": 1,
            "base": base_rev,
            "changed": changed,
            "full_python": result["full_python"],
            "full_suites": result["full_suites"],
            "narrowed": result["narrowed"],
            "python": result["python"],
            "suites": result["suites"],
            "live_suites": result["live_suites"],
            "notes": result["notes"],
            "estimate": estimate,
        }

        if args.python_out is not None:
            _write_lines(args.python_out, selected_python)
        if args.suites_out is not None:
            _write_lines(args.suites_out, selected_suites)
        if args.json_out is not None:
            out_path = Path(args.json_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        if args.github_output is not None:
            _append_github_output(
                args.github_output,
                len(selected_python),
                len(selected_suites),
                result["full_python"],
                result["full_suites"],
            )
    except UsageError as exc:
        print(sanitize_stdout("error: %s" % exc), file=sys.stderr)
        return 2
    except OSError as exc:
        print(sanitize_stdout("error: %s" % exc), file=sys.stderr)
        return 2

    _print_summary(payload, result["live_reasons"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
