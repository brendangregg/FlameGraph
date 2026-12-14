#!/usr/bin/env python3
"""Merge per-process impact records into one version 2 map.

    python3 scripts/impact_map.py build <dir> -o <out.json> [--commit SHA]
        [--python-results FILE] [--suite-receipts DIR]

Each record file is named <sanitized label>~<pid>.txt and holds optional header
lines starting with "#" followed by version 2 lines ("e <path>" or "i <path>",
or version 1 "<path>" treated as "e") written by
scripts/impact/sitecustomize.py. When the first line is "# label <value>" and
the stripped value is non-empty, that value is the label; otherwise the label
is decoded from the filename (version 1 and earlier version 2 files). Other "#"
lines are ignored silently and never become paths. Labels that start with
test/ are Python test modules; labels that end with .mjs are browser suites.
"""
import argparse
import json
import os
import sys
import time


PASSING_SUITE_STATUSES = frozenset(("passed", "flaky", "quarantined-passed"))
_LABEL_HEADER = "# label "
_INVENTORY_MISMATCH_PREFIX = "inventory mismatch: "


class InputError(Exception):
    """Raised when a results file or receipts directory cannot be read or parsed."""


def label_of(filename):
    stem = filename[:-4] if filename.endswith(".txt") else filename
    return stem.rsplit("~", 1)[0].replace("__", "/")


def _record_label(raw_lines, filename):
    """Return the record's label from a '# label <value>' first line or filename."""
    if raw_lines and raw_lines[0].startswith(_LABEL_HEADER):
        value = raw_lines[0][len(_LABEL_HEADER):].strip()
        if value:
            return value
    return label_of(filename)


def _read_json_object(path, description):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise InputError("cannot read %s (%s): %s" % (description, path, exc))
    if not isinstance(data, dict):
        raise InputError("expected JSON object in %s (%s)" % (description, path))
    return data


def load_passing_python(path):
    data = _read_json_object(path, "python results")
    modules = data.get("modules")
    if not isinstance(modules, dict):
        raise InputError("expected 'modules' object in python results (%s)" % path)
    passing = set()
    for name, info in modules.items():
        if not isinstance(name, str) or not isinstance(info, dict):
            raise InputError("invalid module entry in python results (%s)" % path)
        status = info.get("status")
        if not isinstance(status, str):
            raise InputError("missing or invalid 'status' for %s in python results (%s)" % (name, path))
        if status == "ok":
            passing.add(name)
    run_errors = data.get("run_errors")
    if isinstance(run_errors, list):
        for entry in run_errors:
            if not isinstance(entry, str) or not entry.startswith(_INVENTORY_MISMATCH_PREFIX):
                continue
            rest = entry[len(_INVENTORY_MISMATCH_PREFIX):].lstrip()
            if not rest:
                continue
            label = rest.split(None, 1)[0].rstrip(":")
            if not label:
                continue
            passing.discard(label)
            if not label.startswith("test/") and not label.endswith(".py"):
                passing.discard("test/" + label.replace(".", "/") + ".py")
    return passing


def load_passing_suites(directory):
    if not os.path.isdir(directory):
        raise InputError("suite receipts directory not found: %s" % directory)
    receipt_files = []
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames.sort()
        for filename in sorted(filenames):
            if filename.endswith(".json"):
                receipt_files.append(os.path.join(dirpath, filename))
    if not receipt_files:
        raise InputError("no receipt JSON files found under: %s" % directory)
    passed = set()
    not_passed = set()
    for receipt_path in receipt_files:
        data = _read_json_object(receipt_path, "suite receipt")
        suites = data.get("suites")
        if not isinstance(suites, list):
            raise InputError("expected 'suites' list in receipt (%s)" % receipt_path)
        for entry in suites:
            if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
                raise InputError("invalid suite entry in receipt (%s)" % receipt_path)
            status = entry.get("status")
            if not isinstance(status, str):
                raise InputError(
                    "missing or invalid 'status' for %s in receipt (%s)" % (entry["file"], receipt_path)
                )
            if status in PASSING_SUITE_STATUSES:
                passed.add(entry["file"])
            else:
                not_passed.add(entry["file"])
    return passed - not_passed


def _parse_record_line(line):
    if line.startswith("#"):
        return None
    if line.startswith("e "):
        path = line[2:].strip()
        return ("e", path) if path else None
    if line.startswith("i "):
        path = line[2:].strip()
        return ("i", path) if path else None
    if " " not in line:
        return ("e", line)
    return None


def _filter_entries(entries, passing, source_label, kind_label):
    if passing is None:
        print(
            "impact_map: %s results not checked; keeping all %s labels" % (kind_label, kind_label),
            file=sys.stderr,
        )
        kept = {
            label: {"executed": sorted(paths["e"]), "imported": sorted(paths["i"])}
            for label, paths in sorted(entries.items())
        }
        return kept, []
    kept = {}
    dropped = []
    for label, paths in sorted(entries.items()):
        if label in passing:
            kept[label] = {"executed": sorted(paths["e"]), "imported": sorted(paths["i"])}
        else:
            dropped.append(label)
            print(
                "impact_map: dropping %s (did not pass or missing from %s)" % (label, source_label),
                file=sys.stderr,
            )
    return kept, dropped


def build(directory, commit=None, python_results=None, suite_receipts=None):
    passing_python = load_passing_python(python_results) if python_results is not None else None
    passing_suites = load_passing_suites(suite_receipts) if suite_receipts is not None else None

    python, suites = {}, {}
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames.sort()
        for filename in sorted(filenames):
            if not filename.endswith(".txt") or "~" not in filename:
                continue
            filepath = os.path.join(dirpath, filename)
            try:
                with open(filepath, encoding="utf-8") as handle:
                    raw_lines = [line.rstrip("\r\n") for line in handle]
            except (OSError, UnicodeDecodeError) as exc:
                print("impact_map: ignoring unreadable %s: %s" % (filename, exc), file=sys.stderr)
                continue
            label = _record_label(raw_lines, filename)
            if label.startswith("test/"):
                target = python
            elif label.endswith(".mjs"):
                target = suites
            else:
                print("impact_map: skipping unrecognized label %r (%s)" % (label, filename), file=sys.stderr)
                continue
            entry = target.setdefault(label, {"e": set(), "i": set()})
            for raw_line in raw_lines:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parsed = _parse_record_line(line)
                if parsed is None:
                    print("impact_map: ignoring malformed line in %s: %r" % (filename, line), file=sys.stderr)
                    continue
                kind, path = parsed
                entry[kind].add(path)

    kept_python, dropped_python = _filter_entries(python, passing_python, python_results, "python")
    kept_suites, dropped_suites = _filter_entries(suites, passing_suites, suite_receipts, "suite")
    return {
        "version": 2,
        "commit": commit,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": kept_python,
        "suites": kept_suites,
        "dropped": {
            "python": dropped_python,
            "suites": dropped_suites,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")
    sub = commands.add_parser("build", help="merge record files into a map")
    sub.add_argument("directory")
    sub.add_argument("-o", "--output", required=True)
    sub.add_argument("--commit")
    sub.add_argument("--python-results", metavar="FILE",
                     help="JSON written by run_tests_parallel.py --result-json")
    sub.add_argument("--suite-receipts", metavar="DIR",
                     help="directory containing run_workspace_suites.mjs --receipt JSON files")
    args = parser.parse_args(argv)
    if args.command != "build":
        parser.print_usage(sys.stderr)
        return 2
    if not os.path.isdir(args.directory):
        print("impact_map: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    try:
        data = build(
            args.directory,
            args.commit,
            python_results=args.python_results,
            suite_receipts=args.suite_receipts,
        )
    except InputError as exc:
        print("impact_map: %s" % exc, file=sys.stderr)
        return 2
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print("impact_map: %d python modules, %d suites (%d dropped) -> %s" % (
        len(data["python"]),
        len(data["suites"]),
        len(data["dropped"]["python"]) + len(data["dropped"]["suites"]),
        args.output,
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
