#!/usr/bin/env python3
"""Inspect and validate the myflames module map and import graph.

Usage:
    python3 scripts/module_graph.py [--root PATH] [--map PATH] report [--json]
    python3 scripts/module_graph.py [--root PATH] [--map PATH] check
    python3 scripts/module_graph.py [--root PATH] [--map PATH] prune-baseline
    python3 scripts/module_graph.py [--root PATH] [--map PATH] init-baseline [--force]
    python3 scripts/module_graph.py [--root PATH] [--map PATH] owner PATH...
    python3 scripts/module_graph.py [--root PATH] [--map PATH] suggest-depends [--write]

Global options (--root, --map, --baseline) may appear before or after the
subcommand. Defaults: --root is the repository root (parent of scripts/),
--map is <root>/scripts/modules.json, --baseline is
<root>/scripts/module_baseline.json.

Exit status:
    0  check passed or command succeeded
    1  check failure, validation error or refused overwrite
    2  usage error or unreadable/invalid JSON

Stdlib only, Python 3.7+.
"""
import argparse
from collections import Counter, deque
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import module_map  # noqa: E402  (sibling script, not a package)

ROOT = HERE.parent


def _resolve_optional_path(raw, root, default_relpath):
    """Resolve an optional CLI path argument strictly against root (no cwd fallback)."""
    if raw is None:
        return root / default_relpath
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return root / candidate


def _all_imports(root, parse_errors):
    """Merge Python and workspace TypeScript import graphs."""
    merged = {}
    py_imp = module_map.python_imports(root, errors=parse_errors)
    ws_imp = module_map.workspace_imports(root, errors=parse_errors)
    merged.update(py_imp)
    merged.update(ws_imp)
    return merged


def _build_report_data(root, mmap, all_imp, read_errors=None):
    """Compute the structured report dictionary for `report` and `report --json`."""
    source_files = module_map.discover_source_files(root)
    py_files = [p for p in source_files if p.startswith("myflames/")]
    all_ws_files = [p for p in source_files if p.startswith("apps/workspace/src/")]
    script_files = module_map.discover_script_files(root)

    counts = {}
    for name in mmap.modules:
        counts[name] = {"python": 0, "workspace": 0, "scripts": 0}

    unmapped = []
    for rel in py_files:
        owner = mmap.owner(rel)
        if owner is None:
            unmapped.append(rel)
        else:
            counts[owner]["python"] += 1

    for rel in all_ws_files:
        owner = mmap.owner(rel)
        if owner is None:
            unmapped.append(rel)
        else:
            counts[owner]["workspace"] += 1

    for rel in script_files:
        owner = mmap.owner(rel)
        if owner is not None:
            counts[owner]["scripts"] += 1

    unmapped.sort()

    modules_info = {}
    for name, mod in mmap.modules.items():
        mod_counts = counts[name]
        total = mod_counts["python"] + mod_counts["workspace"] + mod_counts["scripts"]
        modules_info[name] = {
            "layer": mod.layer,
            "depends": list(mod.depends),
            "files": {
                "python": mod_counts["python"],
                "workspace": mod_counts["workspace"],
                "scripts": mod_counts["scripts"],
                "total": total,
            },
        }

    # Module-level edges and file fan-in / fan-out.
    edge_counts = Counter()
    fan_in_counts = Counter()
    fan_out_counts = Counter()
    all_nodes = set(all_imp.keys())

    for importer, targets in all_imp.items():
        if targets:
            fan_out_counts[importer] = len(targets)
        src_mod = mmap.owner(importer)
        for imported in targets:
            all_nodes.add(imported)
            fan_in_counts[imported] += 1
            dst_mod = mmap.owner(imported)
            if src_mod is not None and dst_mod is not None and src_mod != dst_mod:
                edge_counts[(src_mod, dst_mod)] += 1

    edges = [
        {"from": src, "to": dst, "count": cnt}
        for (src, dst), cnt in sorted(edge_counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1]))
    ]

    # File-level import cycles (SCCs of size > 1) crossing module boundaries.
    cycles = []
    for comp in module_map.tarjan_sccs(all_nodes, all_imp):
        if len(comp) <= 1:
            continue
        comp_owners = set(mmap.owner(f) for f in comp)
        if len(comp_owners) <= 1:
            continue
        mod_names = sorted(set(mmap.owner(f) or "unmapped" for f in comp))
        cycles.append({
            "size": len(comp),
            "modules": mod_names,
            "files": [
                {"file": f, "module": mmap.owner(f) or "unmapped"}
                for f in comp
            ],
        })
    cycles.sort(key=lambda item: (-item["size"], item["files"][0]["file"]))

    fan_in = [
        {"file": path, "module": mmap.owner(path) or "unmapped", "count": cnt}
        for path, cnt in sorted(fan_in_counts.items(), key=lambda item: (-item[1], item[0]))[:15]
    ]
    fan_out = [
        {"file": path, "module": mmap.owner(path) or "unmapped", "count": cnt}
        for path, cnt in sorted(fan_out_counts.items(), key=lambda item: (-item[1], item[0]))[:15]
    ]

    viols = module_map.violations(mmap, all_imp)
    by_kind = {"layer": 0, "undeclared": 0}
    pair_counts = Counter()
    for v in viols:
        by_kind[v.kind] = by_kind.get(v.kind, 0) + 1
        src_mod = mmap.owner(v.importer)
        dst_mod = mmap.owner(v.imported)
        pair_counts[(src_mod, dst_mod, v.kind)] += 1

    by_module_pair = [
        {"from": src, "to": dst, "kind": kind, "count": cnt}
        for (src, dst, kind), cnt in sorted(
            pair_counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1], item[0][2])
        )
    ]

    return {
        "modules": modules_info,
        "edges": edges,
        "cycles": cycles,
        "fan_in": fan_in,
        "fan_out": fan_out,
        "violations": {
            "total": len(viols),
            "by_kind": by_kind,
            "by_module_pair": by_module_pair,
        },
        "unmapped": unmapped,
        "errors": list(read_errors) if read_errors else [],
    }


def _format_report_text(report):
    """Render the report dictionary as deterministic plain text."""
    lines = []

    modules_info = report["modules"]
    lines.append("Modules (%d):" % len(modules_info))
    for name, info in modules_info.items():
        files = info["files"]
        lines.append(
            "  %s [%s]: %d files (python=%d, workspace=%d, scripts=%d)"
            % (name, info["layer"], files["total"], files["python"], files["workspace"], files["scripts"])
        )

    edges = report["edges"]
    lines.append("")
    lines.append("Module edges (%d):" % len(edges))
    if not edges:
        lines.append("  none")
    else:
        for edge in edges:
            lines.append("  %s -> %s: %d" % (edge["from"], edge["to"], edge["count"]))

    cycles = report["cycles"]
    lines.append("")
    lines.append("Cross-module cycles (%d):" % len(cycles))
    if not cycles:
        lines.append("  none")
    else:
        for idx, cyc in enumerate(cycles, 1):
            lines.append("  Cycle %d (%d files, modules: %s):"
                         % (idx, cyc["size"], ", ".join(cyc["modules"])))
            for entry in cyc["files"]:
                lines.append("    %s (%s)" % (entry["file"], entry["module"]))

    lines.append("")
    lines.append("Top 15 files by fan-in:")
    if not report["fan_in"]:
        lines.append("  none")
    else:
        for entry in report["fan_in"]:
            lines.append("  %4d  %s (%s)" % (entry["count"], entry["file"], entry["module"]))

    lines.append("")
    lines.append("Top 15 files by fan-out:")
    if not report["fan_out"]:
        lines.append("  none")
    else:
        for entry in report["fan_out"]:
            lines.append("  %4d  %s (%s)" % (entry["count"], entry["file"], entry["module"]))

    vinfo = report["violations"]
    lines.append("")
    lines.append("Violations (%d): layer=%d, undeclared=%d"
                 % (vinfo["total"], vinfo["by_kind"].get("layer", 0), vinfo["by_kind"].get("undeclared", 0)))
    if not vinfo["by_module_pair"]:
        lines.append("  none")
    else:
        for pair in vinfo["by_module_pair"]:
            lines.append("  %s -> %s [%s]: %d"
                         % (pair["from"], pair["to"], pair["kind"], pair["count"]))

    unmapped = report["unmapped"]
    lines.append("")
    lines.append("Unmapped files (%d):" % len(unmapped))
    if not unmapped:
        lines.append("  none")
    else:
        for path in unmapped:
            lines.append("  %s" % path)

    errors = report.get("errors", [])
    lines.append("")
    lines.append("Errors (%d):" % len(errors))
    if not errors:
        lines.append("  none")
    else:
        for err in errors:
            lines.append("  %s" % err)

    return "\n".join(lines)


def cmd_report(args, root, map_path, _baseline_path):
    mmap = module_map.load(root, path=map_path)
    parse_errors = []
    all_imp = _all_imports(root, parse_errors)
    for err in parse_errors:
        print("WARNING: %s" % err, file=sys.stderr)
    report = _build_report_data(root, mmap, all_imp, read_errors=parse_errors)
    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(_format_report_text(report))
    return 0


def cmd_check(args, root, map_path, baseline_path):
    mmap, problems = module_map.load_unchecked(root, path=map_path)
    baseline_entries = module_map.load_baseline(
        root,
        path=baseline_path,
        require_exists=(args.baseline_path is not None),
    )
    if baseline_entries != sorted(set(baseline_entries)):
        problems.append("baseline is not sorted and unique")
    baseline_set = set(baseline_entries)
    current_count = 0

    if mmap is not None:
        # Unmapped source files under myflames/** and apps/workspace/src/**.
        for rel in module_map.discover_source_files(root):
            if mmap.owner(rel) is None:
                problems.append("unmapped source file: %s" % rel)

        # Unmapped test/test_*.py files.
        all_tests = module_map.discover_test_files(root)
        covered_tests = set()
        for name in mmap.modules:
            covered_tests.update(mmap.tests_for(name))
        for test_path in all_tests:
            if test_path not in covered_tests:
                problems.append("unmapped test file: %s" % test_path)

        # Unmapped suite/live entries in scripts/workspace-suites.json.
        known_suites = module_map.load_suite_names(root)
        if known_suites is not None:
            covered_suites = set()
            for name in mmap.modules:
                covered_suites.update(mmap.suites_for(name))
            for suite_name in sorted(known_suites):
                if suite_name not in covered_suites:
                    problems.append("unmapped suite: %s" % suite_name)

        # Python and workspace imports + violations vs baseline.
        parse_errors = []
        all_imp = _all_imports(root, parse_errors)
        problems.extend(parse_errors)

        layers_valid = all(mod.layer in module_map.LAYER_ORDER for mod in mmap.modules.values())
        if layers_valid:
            current_viols = sorted(set(str(v) for v in module_map.violations(mmap, all_imp)))
            current_set = set(current_viols)
            current_count = len(current_viols)

            for entry in sorted(current_set - baseline_set):
                problems.append("new violation not in baseline: %s" % entry)
            for entry in sorted(baseline_set - current_set):
                problems.append(
                    "stale baseline entry no longer occurs (run module_graph.py prune-baseline): %s"
                    % entry
                )

    if problems:
        for problem in problems:
            print("ERROR: %s" % problem, file=sys.stderr)
        return 1

    print("module map: OK (%d modules, %d baseline violations)" % (len(mmap.modules), current_count))
    return 0


def cmd_prune_baseline(args, root, map_path, baseline_path):
    mmap = module_map.load(root, path=map_path)
    baseline_entries = module_map.load_baseline(
        root,
        path=baseline_path,
        require_exists=(args.baseline_path is not None),
    )
    parse_errors = []
    all_imp = _all_imports(root, parse_errors)
    if parse_errors:
        for err in parse_errors:
            print("ERROR: %s" % err, file=sys.stderr)
        return 1

    current_set = set(str(v) for v in module_map.violations(mmap, all_imp))
    unique_before = set(baseline_entries)
    kept = sorted(entry for entry in unique_before if entry in current_set)
    removed = len(unique_before) - len(kept)

    if baseline_path.exists():
        module_map.write_baseline(baseline_path, kept)

    print("Pruned %d stale baseline entries (%d remaining)." % (removed, len(kept)))
    return 0


def cmd_init_baseline(args, root, map_path, baseline_path):
    if baseline_path.exists() and not args.force:
        print("ERROR: baseline already exists: %s (use --force to overwrite)" % baseline_path,
              file=sys.stderr)
        return 1

    mmap = module_map.load(root, path=map_path)
    parse_errors = []
    all_imp = _all_imports(root, parse_errors)
    if parse_errors:
        for err in parse_errors:
            print("ERROR: %s" % err, file=sys.stderr)
        return 1

    current_viols = sorted(set(str(v) for v in module_map.violations(mmap, all_imp)))
    module_map.write_baseline(baseline_path, current_viols)
    print("Wrote %d baseline violations to %s." % (len(current_viols), baseline_path))
    return 0


def _normalize_cli_path(raw_path, root):
    candidate = Path(raw_path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(root).as_posix()
        except ValueError:
            return raw_path.replace("\\", "/")
    return module_map._norm_relpath(raw_path)


def cmd_owner(args, root, map_path, _baseline_path):
    mmap = module_map.load(root, path=map_path)
    for raw_path in args.paths:
        rel = _normalize_cli_path(raw_path, root)
        owner = mmap.owner(rel)
        print("%s\t%s" % (raw_path, owner if owner is not None else "unmapped"))
    return 0


def _is_reachable(adj, start, target):
    """Return True if *target* is reachable from *start* in directed graph *adj*."""
    visited = set()
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == target:
            return True
        if node in visited:
            continue
        visited.add(node)
        for nxt in adj.get(node, ()):
            if nxt not in visited:
                queue.append(nxt)
    return False


def _propose_depends(mmap, all_imp):
    """Compute greedy acyclic feature-to-feature depends and skipped edges."""
    feature_names = [name for name, mod in mmap.modules.items() if mod.layer == "feature"]
    pair_sets = {}

    for importer, targets in all_imp.items():
        src_mod = mmap.owner(importer)
        if src_mod is None or mmap.modules[src_mod].layer != "feature":
            continue
        for imported in targets:
            dst_mod = mmap.owner(imported)
            if dst_mod is None or dst_mod == src_mod:
                continue
            if mmap.modules[dst_mod].layer != "feature":
                continue
            pair_sets.setdefault((src_mod, dst_mod), set()).add((importer, imported))

    weighted_edges = sorted(
        ((edge, len(pairs)) for edge, pairs in pair_sets.items()),
        key=lambda item: (-item[1], item[0][0], item[0][1]),
    )

    adj = dict((name, set()) for name in feature_names)
    proposed = dict((name, []) for name in feature_names)
    skipped = []

    for (src, dst), weight in weighted_edges:
        if _is_reachable(adj, dst, src):
            skipped.append((src, dst, weight))
        else:
            adj[src].add(dst)
            proposed[src].append(dst)

    for name in proposed:
        proposed[name].sort()

    return proposed, skipped


def cmd_suggest_depends(args, root, map_path, _baseline_path):
    mmap = module_map.load(root, path=map_path)
    parse_errors = []
    all_imp = _all_imports(root, parse_errors)
    if parse_errors:
        for err in parse_errors:
            print("ERROR: %s" % err, file=sys.stderr)
        return 1

    proposed, skipped = _propose_depends(mmap, all_imp)

    print("Proposed depends:")
    if not proposed:
        print("  (no feature modules)")
    else:
        for name in sorted(proposed.keys()):
            deps = proposed[name]
            if deps:
                print("  %s: %s" % (name, ", ".join(deps)))
            else:
                print("  %s: (none)" % name)

    print("")
    print("Skipped edges (remain violations):")
    if not skipped:
        print("  none")
    else:
        for src, dst, weight in skipped:
            print("  %s -> %s (weight %d)" % (src, dst, weight))

    if args.write:
        raw = module_map._read_json_file(map_path, str(map_path))
        raw_modules = raw["modules"]
        for name, entry in raw_modules.items():
            if entry.get("layer") == "feature":
                entry["depends"] = proposed.get(name, [])
        ordered_modules = {}
        for name in sorted(
            raw_modules.keys(),
            key=lambda mod_name: (
                module_map.LAYER_ORDER.get(raw_modules[mod_name].get("layer"), 99),
                mod_name,
            ),
        ):
            ordered_modules[name] = raw_modules[name]
        raw["modules"] = ordered_modules
        map_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("")
        print("Updated %s." % map_path)

    return 0


def _build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=argparse.SUPPRESS,
                        help="repository root (default: parent of scripts/)")
    common.add_argument("--map", dest="map_path", default=argparse.SUPPRESS,
                        help="module map path (default: <root>/scripts/modules.json)")
    common.add_argument("--baseline", dest="baseline_path", default=argparse.SUPPRESS,
                        help="baseline path (default: <root>/scripts/module_baseline.json)")

    parser = argparse.ArgumentParser(
        description="Inspect and validate the myflames module map and import graph."
    )
    parser.add_argument("--root", default=None,
                        help="repository root (default: parent of scripts/)")
    parser.add_argument("--map", dest="map_path", default=None,
                        help="module map path (default: <root>/scripts/modules.json)")
    parser.add_argument("--baseline", dest="baseline_path", default=None,
                        help="baseline path (default: <root>/scripts/module_baseline.json)")

    subparsers = parser.add_subparsers(dest="command")

    p_report = subparsers.add_parser("report", parents=[common],
                                     help="summarize modules, edges, cycles, fan-in/out and violations")
    p_report.add_argument("--json", dest="as_json", action="store_true",
                          help="emit report as a single JSON object")
    p_report.set_defaults(func=cmd_report)

    p_check = subparsers.add_parser("check", parents=[common],
                                    help="validate map, coverage and violations against baseline")
    p_check.set_defaults(func=cmd_check)

    p_prune = subparsers.add_parser("prune-baseline", parents=[common],
                                    help="remove baseline violations that no longer occur")
    p_prune.set_defaults(func=cmd_prune_baseline)

    p_init = subparsers.add_parser("init-baseline", parents=[common],
                                   help="write every current violation to the baseline")
    p_init.add_argument("--force", action="store_true",
                        help="overwrite an existing baseline file")
    p_init.set_defaults(func=cmd_init_baseline)

    p_owner = subparsers.add_parser("owner", parents=[common],
                                    help="print owning module for each path")
    p_owner.add_argument("paths", nargs="+", metavar="PATH",
                         help="repository-relative file path(s)")
    p_owner.set_defaults(func=cmd_owner)

    p_suggest = subparsers.add_parser("suggest-depends", parents=[common],
                                      help="propose acyclic feature-to-feature depends lists")
    p_suggest.add_argument("--write", action="store_true",
                           help="write proposed depends lists back into the module map")
    p_suggest.set_defaults(func=cmd_suggest_depends)

    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        print("ERROR: a subcommand is required", file=sys.stderr)
        return 2

    root = Path(args.root).resolve() if args.root is not None else ROOT
    map_path = _resolve_optional_path(args.map_path, root, module_map.DEFAULT_MAP_RELPATH)
    baseline_path = _resolve_optional_path(args.baseline_path, root, module_map.DEFAULT_BASELINE_RELPATH)

    try:
        return args.func(args, root, map_path, baseline_path)
    except module_map.MapReadError as exc:
        for problem in exc.problems:
            print("ERROR: %s" % problem, file=sys.stderr)
        return 2
    except module_map.MapError as exc:
        for problem in exc.problems:
            print("ERROR: %s" % problem, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
