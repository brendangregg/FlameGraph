#!/usr/bin/env python3
"""Compare shadow-mode test selection against full CI test results.

Reads the selection JSON produced by scripts/affected.py together with Python
test results (--python-results) and/or workspace suite receipts
(--suite-receipts). Prints a Markdown summary listing any failed test module or
failed/timed-out workspace suite that the selection did not include.

Exit codes:
  0  Completed without strict-mode misses.
  1  --strict was passed and at least one selection miss occurred.
  2  Input file or directory is missing, unreadable, or malformed.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SUITE_FAILURE_STATUSES = frozenset({"failed", "timed_out"})
LINE_BREAKS = ("\r", "\n", "\u0085", "\u2028", "\u2029")


class InputError(Exception):
    """Raised when an input file or directory cannot be read or parsed."""


def sanitize_name(name: str) -> str:
    """Drop newlines and '::' and neutralize '##[' for GitHub output and annotations."""
    clean = str(name)
    for sep in LINE_BREAKS:
        clean = clean.replace(sep, "")
    while "::" in clean:
        clean = clean.replace("::", "")
    while "##[" in clean:
        clean = clean.replace("##[", "# #[")
    return clean


def _sanitize_markdown_code(name: str) -> str:
    """Render a name safely inside a Markdown inline code span."""
    clean = sanitize_name(name).replace("`", "'")
    return "`%s`" % clean


def _nonneg_number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    val = float(value)
    if not math.isfinite(val) or val < 0.0:
        return None
    return val


def _read_json_object(path: Path, label: str) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError("Cannot read %s (%s): %s" % (label, path, exc))
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise InputError("Invalid JSON in %s (%s): %s" % (label, path, exc))
    if not isinstance(data, dict):
        raise InputError("Expected JSON object in %s (%s)" % (label, path))
    return data


def _extract_selected_names(entries: Any, key: str, label: str) -> Set[str]:
    if entries is None:
        return set()
    if not isinstance(entries, list):
        raise InputError("Expected list for %s in selection JSON" % label)
    names: Set[str] = set()
    for item in entries:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, dict) and isinstance(item.get(key), str):
            names.add(item[key])
        else:
            raise InputError("Invalid entry in selection %s list" % label)
    return names


def load_selection(path: Path) -> Dict[str, Any]:
    data = _read_json_object(path, "selection file")
    full_python = bool(data.get("full_python", False))
    full_suites = bool(data.get("full_suites", False))
    selected_python = _extract_selected_names(data.get("python"), "test", "python")
    selected_suites = _extract_selected_names(data.get("suites"), "suite", "suites")

    raw_estimate = data.get("estimate")
    estimate: Optional[Dict[str, Optional[float]]] = None
    if raw_estimate is not None:
        if not isinstance(raw_estimate, dict):
            raise InputError("Expected object or null for estimate in selection JSON")
        estimate = {
            "python_seconds": _nonneg_number(raw_estimate.get("python_seconds")),
            "suites_seconds": _nonneg_number(raw_estimate.get("suites_seconds")),
        }

    return {
        "full_python": full_python,
        "full_suites": full_suites,
        "python": selected_python,
        "suites": selected_suites,
        "estimate": estimate,
    }


def load_python_results(path: Path) -> Dict[str, Any]:
    data = _read_json_object(path, "python results file")
    modules = data.get("modules")
    if not isinstance(modules, dict):
        raise InputError("Expected 'modules' object in python results (%s)" % path)

    failed: List[str] = []
    recorded_seconds = 0.0
    seconds_by_name: Dict[str, float] = {}
    for mod_name, info in modules.items():
        if not isinstance(mod_name, str) or not isinstance(info, dict):
            raise InputError("Invalid module entry in python results (%s)" % path)
        status = info.get("status")
        if not isinstance(status, str):
            raise InputError("Missing or invalid 'status' for %s in python results (%s)" % (mod_name, path))
        if status != "ok":
            failed.append(mod_name)
        sec = _nonneg_number(info.get("seconds"))
        if sec is not None:
            recorded_seconds += sec
            seconds_by_name[mod_name] = sec

    raw_run_errors = data.get("run_errors")
    if raw_run_errors is None:
        run_errors: List[str] = []
    elif isinstance(raw_run_errors, list) and all(isinstance(item, str) for item in raw_run_errors):
        run_errors = list(raw_run_errors)
    else:
        raise InputError("Expected list of strings for 'run_errors' in python results (%s)" % path)

    failed.sort()
    return {
        "ran": len(modules),
        "failed": failed,
        "recorded_seconds": recorded_seconds,
        "seconds_by_name": seconds_by_name,
        "run_errors": run_errors,
    }


def load_suite_receipts(directory: Path) -> Dict[str, Any]:
    if not directory.exists() or not directory.is_dir():
        raise InputError("Suite receipts directory not found: %s" % directory)

    receipt_files = sorted(
        p for p in directory.rglob("*.json") if p.is_file()
    )
    if not receipt_files:
        raise InputError("No receipt JSON files found under: %s" % directory)

    ran = 0
    failed_set: Set[str] = set()
    recorded_seconds = 0.0
    seconds_by_name: Dict[str, float] = {}
    for receipt_path in receipt_files:
        data = _read_json_object(receipt_path, "suite receipt")
        suites = data.get("suites")
        if not isinstance(suites, list):
            raise InputError("Expected 'suites' list in receipt (%s)" % receipt_path)
        for entry in suites:
            if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
                raise InputError("Invalid suite entry in receipt (%s)" % receipt_path)
            status = entry.get("status")
            if not isinstance(status, str):
                raise InputError("Missing or invalid 'status' for %s in receipt (%s)" % (entry["file"], receipt_path))
            ran += 1
            if status in SUITE_FAILURE_STATUSES:
                failed_set.add(entry["file"])
            sec = _nonneg_number(entry.get("seconds"))
            if sec is not None:
                recorded_seconds += sec
                seconds_by_name[entry["file"]] = seconds_by_name.get(entry["file"], 0.0) + sec

    return {
        "ran": ran,
        "failed": sorted(failed_set),
        "recorded_seconds": recorded_seconds,
        "seconds_by_name": seconds_by_name,
    }


def compute_misses(
    selection: Dict[str, Any],
    py_results: Optional[Dict[str, Any]],
    suite_results: Optional[Dict[str, Any]],
) -> Tuple[List[str], List[str]]:
    py_misses: List[str] = []
    if py_results is not None and not selection["full_python"]:
        selected = selection["python"]
        py_misses = [name for name in py_results["failed"] if name not in selected]
        for err in py_results.get("run_errors", []):
            py_misses.append("run-level failure: %s" % err)

    suite_misses: List[str] = []
    if suite_results is not None and not selection["full_suites"]:
        selected = selection["suites"]
        suite_misses = [name for name in suite_results["failed"] if name not in selected]

    return py_misses, suite_misses


def _format_share(full: bool, selected: Any, results: Dict[str, Any]) -> str:
    """Selected modules' or suites' recorded seconds over all recorded seconds of this run.

    Both sides come from the same run, so a full selection always reads 100%.
    """
    total = results["recorded_seconds"]
    if total <= 0.0:
        return "n/a"
    if full:
        chosen = total
    else:
        chosen = sum(
            sec for name, sec in results.get("seconds_by_name", {}).items() if name in selected
        )
    return "%.1fs / %.1fs (%.1f%%)" % (chosen, total, (chosen / total) * 100.0)


def render_report(
    selection: Dict[str, Any],
    py_results: Optional[Dict[str, Any]],
    suite_results: Optional[Dict[str, Any]],
    py_misses: List[str],
    suite_misses: List[str],
) -> str:
    lines: List[str] = ["### Shadow selection check", ""]
    lines.append("| Kind | Selected | Ran | Failed | Misses | Selected time (this run) |")
    lines.append("| --- | --- | --- | --- | --- | --- |")

    if py_results is not None:
        selected_label = "full" if selection["full_python"] else str(len(selection["python"]))
        py_failed_count = len(py_results["failed"]) + len(py_results.get("run_errors", []))
        row = "| Python | %s | %d | %d | %d |" % (
            selected_label,
            py_results["ran"],
            py_failed_count,
            len(py_misses),
        )
        share = _format_share(selection["full_python"], selection["python"], py_results)
        row = "%s %s |" % (row, share)
        lines.append(row)

    if suite_results is not None:
        selected_label = "full" if selection["full_suites"] else str(len(selection["suites"]))
        row = "| Suites | %s | %d | %d | %d |" % (
            selected_label,
            suite_results["ran"],
            len(suite_results["failed"]),
            len(suite_misses),
        )
        share = _format_share(selection["full_suites"], selection["suites"], suite_results)
        row = "%s %s |" % (row, share)
        lines.append(row)

    all_misses = py_misses + suite_misses
    lines.append("")
    if all_misses:
        lines.append("**Selection misses (%d):**" % len(all_misses))
        for name in all_misses:
            lines.append("- %s" % _sanitize_markdown_code(name))
    else:
        lines.append("No selection misses.")

    if py_results is not None and selection["full_python"] and py_results.get("run_errors"):
        lines.append("")
        for err in py_results["run_errors"]:
            lines.append("run-level failure: %s" % sanitize_name(err))

    return "\n".join(lines)


def build_annotations(misses: List[str]) -> List[str]:
    return [
        "::warning title=Selection miss::%s" % sanitize_name(name)
        for name in misses
    ]


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare shadow test selection against full CI results."
    )
    parser.add_argument(
        "--selection",
        required=True,
        help="Path to selection JSON produced by scripts/affected.py",
    )
    parser.add_argument(
        "--python-results",
        default=None,
        help="Path to Python results JSON from scripts/run_tests_parallel.py --result-json",
    )
    parser.add_argument(
        "--suite-receipts",
        default=None,
        help="Directory containing workspace suite receipt JSON files",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="Print one ::warning title=Selection miss::<name> line per miss",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 if any selection miss occurred",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.python_results is None and args.suite_receipts is None:
        sys.stderr.write(
            "shadow_misses.py: at least one of --python-results or --suite-receipts is required\n"
        )
        return 2

    try:
        selection = load_selection(Path(args.selection))
        py_results = (
            load_python_results(Path(args.python_results))
            if args.python_results is not None
            else None
        )
        suite_results = (
            load_suite_receipts(Path(args.suite_receipts))
            if args.suite_receipts is not None
            else None
        )
    except InputError as exc:
        sys.stderr.write("shadow_misses.py: %s\n" % sanitize_name(str(exc)))
        return 2

    py_misses, suite_misses = compute_misses(selection, py_results, suite_results)
    report = render_report(selection, py_results, suite_results, py_misses, suite_misses)
    sys.stdout.write(report + "\n")

    all_misses = py_misses + suite_misses
    if args.github_annotations and all_misses:
        for line in build_annotations(all_misses):
            sys.stdout.write(line + "\n")

    if args.strict and all_misses:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
