"""Tests for scripts/module_map.py and scripts/module_graph.py.

Every test builds a small synthetic repository inside a temporary directory
and never reads or modifies the real repository or ~/.myflames.

Run:
  python3 -m unittest discover -s test -p "test_module_graph.py" -v
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO / "scripts"


def _load_script(name):
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    spec = importlib.util.spec_from_file_location(name, str(SCRIPTS_DIR / (name + ".py")))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


module_map = _load_script("module_map")
module_graph = _load_script("module_graph")


class SyntheticRepoTestCase(unittest.TestCase):
    """Helper base class creating isolated synthetic repositories."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="myflames-module-graph-")
        self.addCleanup(self._tmpdir.cleanup)
        self.root = Path(self._tmpdir.name)

    def write(self, relpath, content):
        path = self.root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, relpath, data):
        return self.write(relpath, json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    def write_suites(self, entries):
        return self.write_json("scripts/workspace-suites.json", {
            "version": 1,
            "entries": entries,
        })

    def write_map(self, modules, rules=None, relpath="scripts/modules.json", version=1, layers=None):
        data = {
            "version": version,
            "layers": list(module_map.LAYERS) if layers is None else layers,
            "rules": rules if rules is not None else {"full_run": ["pyproject.toml"], "no_tests": ["docs/*"]},
            "modules": modules,
        }
        return self.write_json(relpath, data)

    def run_cli(self, *args):
        """Invoke module_graph.main capturing (returncode, stdout, stderr)."""
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = module_graph.main(["--root", str(self.root)] + list(args))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def build_clean_repo(self):
        """Create a small valid multi-layer repo that passes `check` cleanly."""
        self.write("myflames/__init__.py", "__version__ = '1.0.0'\n")
        self.write("myflames/core_a.py", "VAL = 1\n")
        self.write("myflames/plat_a.py", "from .core_a import VAL\n")
        self.write("myflames/feat_base.py", "from .plat_a import VAL\n")
        self.write("myflames/feat_top.py", "from .feat_base import VAL\n")
        self.write("apps/workspace/src/main.tsx", "import './app.css';\nexport const x = 1;\n")
        self.write("apps/workspace/src/app.css", "body { color: #000; }\n")
        self.write("scripts/unmapped_tool.py", "print('ok')\n")
        self.write("test/test_core.py", "import unittest\n")
        self.write("test/test_feat.py", "import unittest\n")
        self.write_suites({
            "app.mjs": {"kind": "suite"},
            "live-check.mjs": {"kind": "live"},
            "helper.mjs": {"kind": "helper"},
            "seed.py": {"kind": "fixture"},
        })
        self.write_map({
            "core": {
                "layer": "core",
                "description": "core primitives",
                "python": ["myflames/__init__.py", "myflames/core_a.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_core.py"],
                "suites": [],
            },
            "platform": {
                "layer": "platform",
                "description": "platform runtime",
                "python": ["myflames/plat_a.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_core.py"],
                "suites": [],
            },
            "feat_base": {
                "layer": "feature",
                "description": "base feature",
                "depends": [],
                "python": ["myflames/feat_base.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_feat.py"],
                "suites": ["live-check.mjs"],
            },
            "feat_top": {
                "layer": "feature",
                "description": "top feature",
                "depends": ["feat_base"],
                "python": ["myflames/feat_top.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_feat.py"],
                "suites": [],
            },
            "ui": {
                "layer": "shell",
                "description": "workspace shell",
                "python": [],
                "workspace": ["apps/workspace/src/*"],
                "scripts": [],
                "tests": [],
                "suites": ["app.mjs"],
            },
        })


class TestMapValidationAndOwnership(SyntheticRepoTestCase):

    def test_valid_map_loads_and_check_passes(self):
        self.build_clean_repo()
        mmap = module_map.load(self.root)
        self.assertEqual(list(mmap.modules.keys()), ["core", "platform", "feat_base", "feat_top", "ui"])
        self.assertEqual(mmap.full_run, ["pyproject.toml"])
        self.assertEqual(mmap.no_tests, ["docs/*"])
        self.assertEqual(mmap.tests_for("core"), ["test/test_core.py"])
        self.assertEqual(mmap.suites_for("ui"), ["app.mjs"])
        self.assertEqual(module_map.dependents(mmap, "feat_base"), ["feat_top"])
        self.assertEqual(module_map.dependents(mmap, "feat_top"), [])

        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "module map: OK (5 modules, 0 baseline violations)")
        self.assertEqual(err, "")

    def test_transitive_dependents(self):
        self.write("myflames/a.py", "")
        self.write("myflames/b.py", "")
        self.write("myflames/c.py", "")
        self.write("myflames/d.py", "")
        self.write_map({
            "a": {"layer": "feature", "depends": [], "python": ["myflames/a.py"]},
            "b": {"layer": "feature", "depends": ["a"], "python": ["myflames/b.py"]},
            "c": {"layer": "feature", "depends": ["b"], "python": ["myflames/c.py"]},
            "d": {"layer": "feature", "depends": ["b"], "python": ["myflames/d.py"]},
        })
        mmap = module_map.load(self.root)
        self.assertEqual(module_map.dependents(mmap, "a"), ["b", "c", "d"])
        self.assertEqual(module_map.dependents(mmap, "b"), ["c", "d"])
        self.assertEqual(module_map.dependents(mmap, "c"), [])

    def test_owner_exact_globs_and_cli(self):
        self.write("myflames/parser.py", "")
        self.write("myflames/teach/cache_family/lesson.py", "")
        self.write("apps/workspace/src/charts/flamegraph.ts", "")
        self.write("scripts/release_notes.py", "")
        self.write("scripts/other.py", "")
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/parser.py"]},
            "teach": {"layer": "feature", "depends": [], "python": ["myflames/teach/*"]},
            "charts": {"layer": "shell", "workspace": ["apps/workspace/src/charts/*"]},
            "release": {"layer": "tooling", "scripts": ["scripts/release_*.py"]},
        })
        mmap = module_map.load(self.root)
        self.assertEqual(mmap.owner("myflames/parser.py"), "core")
        self.assertEqual(mmap.owner("myflames/teach/cache_family/lesson.py"), "teach")
        self.assertEqual(mmap.owner("apps/workspace/src/charts/flamegraph.ts"), "charts")
        self.assertEqual(mmap.owner("scripts/release_notes.py"), "release")
        self.assertIsNone(mmap.owner("scripts/other.py"))
        self.assertTrue(mmap.matches("myflames/teach/a/b.py", ["myflames/teach/*"]))
        self.assertFalse(mmap.matches("myflames/Teach/a.py", ["myflames/teach/*"]))

        code, out, err = self.run_cli(
            "owner",
            "myflames/parser.py",
            "myflames/teach/cache_family/lesson.py",
            "scripts/other.py",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out.splitlines(),
            [
                "myflames/parser.py\tcore",
                "myflames/teach/cache_family/lesson.py\tteach",
                "scripts/other.py\tunmapped",
            ],
        )

    def test_unknown_layer_rejected(self):
        self.write("myflames/a.py", "")
        self.write_map({
            "bad": {"layer": "widgets", "python": ["myflames/a.py"]},
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        self.assertTrue(any("unknown layer" in p for p in ctx.exception.problems))

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR:", err)
        self.assertIn("unknown layer", err)

    def test_file_owned_twice_rejected(self):
        self.write("myflames/a.py", "")
        self.write("apps/workspace/src/app.ts", "")
        self.write("scripts/tool.py", "")
        self.write_map({
            "mod1": {
                "layer": "core",
                "python": ["myflames/*"],
                "workspace": ["apps/workspace/src/*"],
                "scripts": ["scripts/*"],
            },
            "mod2": {
                "layer": "platform",
                "python": ["myflames/a.py"],
                "workspace": ["apps/workspace/src/app.ts"],
                "scripts": ["scripts/tool.py"],
            },
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        joined = "\n".join(ctx.exception.problems)
        self.assertIn("myflames/a.py", joined)
        self.assertIn("apps/workspace/src/app.ts", joined)
        self.assertIn("scripts/tool.py", joined)
        self.assertTrue(all("owned by multiple modules" in p for p in ctx.exception.problems))

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("owned by multiple modules", err)

    def test_depends_validation_errors(self):
        self.write("myflames/core.py", "")
        self.write("myflames/a.py", "")
        self.write("myflames/b.py", "")
        self.write("myflames/c.py", "")
        self.write_map({
            "core_mod": {
                "layer": "core",
                "depends": ["feat_a"],
                "python": ["myflames/core.py"],
            },
            "feat_a": {
                "layer": "feature",
                "depends": ["feat_a", "missing_mod", "core_mod", "feat_b"],
                "python": ["myflames/a.py"],
            },
            "feat_b": {
                "layer": "feature",
                "depends": ["feat_c"],
                "python": ["myflames/b.py"],
            },
            "feat_c": {
                "layer": "feature",
                "depends": ["feat_a"],
                "python": ["myflames/c.py"],
            },
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        joined = "\n".join(ctx.exception.problems)
        self.assertIn("only allowed on feature modules", joined)
        self.assertIn("depends on itself", joined)
        self.assertIn("depends on unknown module 'missing_mod'", joined)
        self.assertIn("depends on non-feature module 'core_mod'", joined)
        self.assertIn("cyclic feature depends", joined)

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("only allowed on feature modules", err)
        self.assertIn("cyclic feature depends", err)

    def test_unknown_suite_and_helper_suite_rejected(self):
        self.write("myflames/a.py", "")
        self.write_suites({
            "real.mjs": {"kind": "suite"},
            "helper.mjs": {"kind": "helper"},
        })
        self.write_map({
            "a": {
                "layer": "core",
                "python": ["myflames/a.py"],
                "suites": ["real.mjs", "ghost.mjs", "helper.mjs"],
            },
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        joined = "\n".join(ctx.exception.problems)
        self.assertIn("unknown suite name 'ghost.mjs'", joined)
        self.assertIn("unknown suite name 'helper.mjs'", joined)

    def test_tests_glob_matching_nothing_rejected(self):
        self.write("myflames/a.py", "")
        self.write("test/test_real.py", "")
        self.write_map({
            "a": {
                "layer": "core",
                "python": ["myflames/a.py"],
                "tests": ["test/test_real.py", "test/test_missing_*.py"],
            },
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        joined = "\n".join(ctx.exception.problems)
        self.assertIn("test/test_missing_*.py", joined)
        self.assertIn("matches no test/test_*.py file", joined)

    def test_unmapped_source_test_and_suite_detected(self):
        self.build_clean_repo()
        self.write("myflames/orphan.py", "X = 1\n")
        self.write("apps/workspace/src/orphan.json", "{}\n")
        self.write("test/test_orphan.py", "")
        self.write_suites({
            "app.mjs": {"kind": "suite"},
            "live-check.mjs": {"kind": "live"},
            "orphan-suite.mjs": {"kind": "suite"},
            "orphan-live.mjs": {"kind": "live"},
            "helper.mjs": {"kind": "helper"},
        })
        # Map ui explicitly so orphan.json is unmapped.
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/__init__.py", "myflames/core_a.py"],
                     "tests": ["test/test_core.py"]},
            "platform": {"layer": "platform", "python": ["myflames/plat_a.py"]},
            "feat_base": {"layer": "feature", "depends": [], "python": ["myflames/feat_base.py"],
                          "tests": ["test/test_feat.py"], "suites": ["live-check.mjs"]},
            "feat_top": {"layer": "feature", "depends": ["feat_base"], "python": ["myflames/feat_top.py"]},
            "ui": {"layer": "shell", "workspace": ["apps/workspace/src/main.tsx", "apps/workspace/src/app.css"],
                   "suites": ["app.mjs"]},
        })

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("unmapped source file: myflames/orphan.py", err)
        self.assertIn("unmapped source file: apps/workspace/src/orphan.json", err)
        self.assertIn("unmapped test file: test/test_orphan.py", err)
        self.assertIn("unmapped suite: orphan-suite.mjs", err)
        self.assertIn("unmapped suite: orphan-live.mjs", err)
        self.assertNotIn("helper.mjs", err)
        self.assertNotIn("unmapped_tool.py", err)


class TestPythonImports(SyntheticRepoTestCase):

    def test_python_import_forms_and_syntax_error(self):
        self.write("myflames/__init__.py", "VERSION = '1'\n")
        self.write("myflames/top.py", "TOP = 1\n")
        self.write("myflames/helper.py", "HELP = 1\n")
        self.write("myflames/pkg/__init__.py", "PKG_CONST = 1\n")
        self.write("myflames/pkg/sub.py", "SUB = 1\n")
        self.write("myflames/pkg/nest/__init__.py", "NEST = 1\n")
        self.write(
            "myflames/pkg/nest/deep.py",
            "\n".join([
                "import os",
                "import json as _json",
                "import myflames.top",
                "from . import sib",
                "from .. import sub",
                "from .. import PKG_CONST",
                "from ..sub import SUB",
                "from ... import helper",
                "from myflames.pkg import sub as sub_alias, PKG_CONST as c2",
                "",
                "def inside_fn():",
                "    from myflames import __init__ as _i",
                "    import myflames.pkg.nest",
                "    from . import local_only_symbol",
                "    return _i",
            ]) + "\n",
        )
        self.write("myflames/pkg/nest/sib.py", "SIB = 1\n")
        self.write(
            "myflames/caller.py",
            "\n".join([
                "from . import helper",
                "from .pkg import sub",
                "from .pkg import nest",
                "from .pkg import PKG_CONST",
            ]) + "\n",
        )
        self.write("myflames/broken.py", "def bad(:\n    pass\n")

        errors = []
        imports = module_map.python_imports(self.root, errors=errors)

        self.assertEqual(
            imports["myflames/caller.py"],
            {
                "myflames/helper.py",
                "myflames/pkg/sub.py",
                "myflames/pkg/nest/__init__.py",
                "myflames/pkg/__init__.py",
            },
        )

        deep_targets = imports["myflames/pkg/nest/deep.py"]
        self.assertEqual(
            deep_targets,
            {
                "myflames/top.py",
                "myflames/pkg/nest/sib.py",
                "myflames/pkg/sub.py",
                "myflames/pkg/__init__.py",
                "myflames/helper.py",
                "myflames/__init__.py",
                "myflames/pkg/nest/__init__.py",
            },
        )
        # Syntax error is reported, not raised as a crash.
        self.assertEqual(len(errors), 1)
        self.assertIn("myflames/broken.py", errors[0])
        self.assertEqual(imports["myflames/broken.py"], set())

        # Calling without errors list also does not crash.
        imports_no_err = module_map.python_imports(self.root)
        self.assertEqual(imports_no_err["myflames/broken.py"], set())

        # `check` reports syntax error and exits 1 without traceback.
        self.write_map({"all": {"layer": "feature", "depends": [], "python": ["myflames/*"]}})
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR:", err)
        self.assertIn("myflames/broken.py", err)


class TestTypeScriptImports(SyntheticRepoTestCase):

    def test_typescript_import_forms_and_resolution(self):
        self.write("apps/workspace/src/static_mod.ts", "export const a = 1;\n")
        self.write("apps/workspace/src/types.ts", "export type T = string;\n")
        self.write("apps/workspace/src/reexp.ts", "export const r = 2;\n")
        self.write("apps/workspace/src/star.ts", "export const s = 3;\n")
        self.write("apps/workspace/src/styles.css", "body {}\n")
        self.write("apps/workspace/src/lazy.tsx", "export default function Lazy() { return null; }\n")
        self.write("apps/workspace/src/multi.ts", "export const x = 1; export const y = 2;\n")
        self.write("apps/workspace/src/rawdata.css", ".a {}\n")
        self.write("apps/workspace/src/sub/index.ts", "export const idx = 1;\n")
        self.write("apps/workspace/src/sub/child.ts", "import { a } from '../static_mod';\nexport const c = a;\n")
        self.write("apps/workspace/src/subx/index.tsx", "export const idxx = 1;\n")
        self.write("apps/workspace/src/legacy.mjs", "export const m = 1;\n")
        self.write("apps/workspace/src/commented.ts", "export const nope = 1;\n")
        self.write(
            "apps/workspace/src/entry.tsx",
            "\n".join([
                "import React from 'react';",
                "import { state } from '@codemirror/state';",
                "import { a } from './static_mod';",
                "import type { T } from './types';",
                "export { r } from './reexp';",
                "export * from './star';",
                "import './styles.css';",
                "import {",
                "  x,",
                "  y,",
                "} from './multi';",
                "import rawCss from './rawdata.css?raw';",
                "import { idx } from './sub';",
                "import { idxx } from './subx';",
                "import { m } from './legacy';",
                "// import { nope } from './commented';",
                "/* import './commented'; */",
                "const url = 'https://example.com'; import { a as a2 } from './static_mod';",
                "export async function load() {",
                "  const bare = await import('lodash');",
                "  const mod = await import(/* chunk */ './lazy?raw');",
                "  return [bare, mod, url, rawCss, a, a2, x, y, idx, idxx, m];",
                "}",
            ]) + "\n",
        )

        ws_imp = module_map.workspace_imports(self.root)
        # Commented-out relative imports are intentionally accepted by the
        # comment-aware + raw union scan (over-selection is safe).
        self.assertEqual(
            ws_imp["apps/workspace/src/entry.tsx"],
            {
                "apps/workspace/src/static_mod.ts",
                "apps/workspace/src/types.ts",
                "apps/workspace/src/reexp.ts",
                "apps/workspace/src/star.ts",
                "apps/workspace/src/styles.css",
                "apps/workspace/src/multi.ts",
                "apps/workspace/src/rawdata.css",
                "apps/workspace/src/sub/index.ts",
                "apps/workspace/src/subx/index.tsx",
                "apps/workspace/src/legacy.mjs",
                "apps/workspace/src/lazy.tsx",
                "apps/workspace/src/commented.ts",
            },
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/sub/child.ts"],
            {"apps/workspace/src/static_mod.ts"},
        )

    def test_typescript_regex_template_and_line_continued_strings(self):
        for name in ("a", "b", "c", "d", "e"):
            self.write("apps/workspace/src/%s.ts" % name, "export const v = 1;\n")
        # Regex literal containing // before dynamic import on the same line.
        self.write(
            "apps/workspace/src/regex_slash.ts",
            "export const load = (v: string) => /^https?:\\/\\//.test(v) ? import('./a') : null;\n",
        )
        # Regex literal containing /* before import and later block comment.
        self.write(
            "apps/workspace/src/regex_block.ts",
            "const strip = (p: string) => p.replace(/^\\/*/, '');\n"
            "import { v } from './b';\n"
            "/* end */\n"
            "export const out = [strip, v];\n",
        )
        # Template literal containing /* before imports and later JSDoc comment.
        self.write(
            "apps/workspace/src/tpl_block.ts",
            "const glob = `docs/*`;\n"
            "import { v as va } from \"./a\";\n"
            "import { v as vb } from \"./b\";\n"
            "/** helper */\n"
            "export const out = [glob, va, vb];\n",
        )
        # Template literal containing // before interpolated dynamic import.
        self.write(
            "apps/workspace/src/tpl_slash.ts",
            "export async function msg() {\n"
            "  return `see https://example.com ${(await import('./c')).v}`;\n"
            "}\n",
        )
        # Line-continued string containing /* before side-effect import.
        self.write(
            "apps/workspace/src/line_cont.ts",
            "const s = 'hello \\\n"
            "/*';\n"
            "import './d';\n"
            "/* end */\n"
            "export const x = s;\n",
        )

        ws_imp = module_map.workspace_imports(self.root)
        self.assertEqual(ws_imp["apps/workspace/src/regex_slash.ts"], {"apps/workspace/src/a.ts"})
        self.assertEqual(ws_imp["apps/workspace/src/regex_block.ts"], {"apps/workspace/src/b.ts"})
        self.assertEqual(
            ws_imp["apps/workspace/src/tpl_block.ts"],
            {"apps/workspace/src/a.ts", "apps/workspace/src/b.ts"},
        )
        self.assertEqual(ws_imp["apps/workspace/src/tpl_slash.ts"], {"apps/workspace/src/c.ts"})
        self.assertEqual(ws_imp["apps/workspace/src/line_cont.ts"], {"apps/workspace/src/d.ts"})

    def test_typescript_backtick_dynamic_import_and_meta_glob(self):
        self.write("apps/workspace/src/x.ts", "export const x = 1;\n")
        self.write("apps/workspace/src/foo$bar.ts", "export const f = 1;\n")
        self.write("apps/workspace/src/single.tsx", "export const S = 1;\n")
        self.write("apps/workspace/src/arr_a.ts", "export const a = 1;\n")
        self.write("apps/workspace/src/arr_b.tsx", "export const b = 1;\n")
        self.write("apps/workspace/src/charts/bar.ts", "export const bar = 1;\n")
        self.write("apps/workspace/src/charts/core/zoom.ts", "export const z = 1;\n")
        self.write("apps/workspace/src/charts/notes.css", "body {}\n")
        self.write(
            "apps/workspace/src/dyn.ts",
            "\n".join([
                "export async function loadStatic() {",
                "  return [await import(`./x`), await import(`./foo$bar`)];",
                "}",
                "export async function loadInterp(name: string) {",
                "  return await import(`./${name}`);",
                "}",
            ]) + "\n",
        )
        self.write(
            "apps/workspace/src/globs.tsx",
            "\n".join([
                "const tpl = `a/*`;",
                "const g1 = import.meta.glob('./single.tsx', { query: '?open-retry' });",
                "const g2 = import.meta.glob(['./arr_a.ts', './arr_b.tsx'], { eager: true });",
                "const g3 = import.meta.glob('./charts/*.ts');",
                "/** end */",
                "export const all = [tpl, g1, g2, g3];",
            ]) + "\n",
        )
        self.write(
            "apps/workspace/src/globs_nested.ts",
            "export const g = import.meta.glob(['./charts/**/*.ts']);\n",
        )

        ws_imp = module_map.workspace_imports(self.root)
        self.assertEqual(
            ws_imp["apps/workspace/src/dyn.ts"],
            {"apps/workspace/src/x.ts", "apps/workspace/src/foo$bar.ts"},
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/globs.tsx"],
            {
                "apps/workspace/src/single.tsx",
                "apps/workspace/src/arr_a.ts",
                "apps/workspace/src/arr_b.tsx",
                "apps/workspace/src/charts/bar.ts",
                "apps/workspace/src/charts/core/zoom.ts",
            },
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/globs_nested.ts"],
            {
                "apps/workspace/src/charts/bar.ts",
                "apps/workspace/src/charts/core/zoom.ts",
            },
        )

    def test_typescript_directory_specifiers(self):
        # Both sibling file sub.ts and directory sub/index.ts exist.
        self.write("apps/workspace/src/sub.ts", "export const SIB = 1;\n")
        self.write("apps/workspace/src/sub/index.ts", "export const IDX = 1;\n")
        self.write("apps/workspace/src/sub/child.ts", "import { IDX } from '.';\nexport const C = IDX;\n")
        self.write("apps/workspace/src/sub/deep/leaf.ts", "import { IDX } from '..';\nexport const L = IDX;\n")
        self.write("apps/workspace/src/onlydir/index.tsx", "export const ONLY = 1;\n")
        self.write(
            "apps/workspace/src/dir_slash.ts",
            "import { IDX } from './sub/';\nexport const D = IDX;\n",
        )
        self.write(
            "apps/workspace/src/dir_bare.ts",
            "import { SIB } from './sub';\nimport { ONLY } from './onlydir';\nexport const B = [SIB, ONLY];\n",
        )

        ws_imp = module_map.workspace_imports(self.root)
        self.assertEqual(
            ws_imp["apps/workspace/src/sub/child.ts"],
            {"apps/workspace/src/sub/index.ts"},
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/sub/deep/leaf.ts"],
            {"apps/workspace/src/sub/index.ts"},
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/dir_slash.ts"],
            {"apps/workspace/src/sub/index.ts"},
        )
        self.assertEqual(
            ws_imp["apps/workspace/src/dir_bare.ts"],
            {"apps/workspace/src/sub.ts", "apps/workspace/src/onlydir/index.tsx"},
        )


class TestViolationsAndBaseline(SyntheticRepoTestCase):

    def test_layer_and_undeclared_violation_rules(self):
        self.write("myflames/core_a.py", "from .core_b import B\nfrom .plat import P\n")
        self.write("myflames/core_b.py", "B = 1\n")
        self.write("myflames/plat.py", "from .core_b import B\nfrom .feat_a import FA\nP = 1\n")
        self.write(
            "myflames/feat_a.py",
            "\n".join([
                "from .core_b import B",
                "from .plat import P",
                "from .feat_a_helper import H",
                "from .feat_b import FB",
                "from .feat_c import FC",
                "from .shell_mod import S",
                "FA = 1",
            ]) + "\n",
        )
        self.write("myflames/feat_a_helper.py", "from .feat_a import FA\nH = 1\n")
        self.write("myflames/feat_b.py", "FB = 1\n")
        self.write("myflames/feat_c.py", "FC = 1\n")
        self.write(
            "myflames/shell_mod.py",
            "from .core_b import B\nfrom .plat import P\nfrom .feat_a import FA\nS = 1\n",
        )
        self.write("myflames/tool_mod.py", "from .shell_mod import S\n")

        self.write_map({
            "core_a": {"layer": "core", "python": ["myflames/core_a.py"]},
            "core_b": {"layer": "core", "python": ["myflames/core_b.py"]},
            "plat": {"layer": "platform", "python": ["myflames/plat.py"]},
            "feat_a": {
                "layer": "feature",
                "depends": ["feat_b"],
                "python": ["myflames/feat_a.py", "myflames/feat_a_helper.py"],
            },
            "feat_b": {"layer": "feature", "depends": [], "python": ["myflames/feat_b.py"]},
            "feat_c": {"layer": "feature", "depends": [], "python": ["myflames/feat_c.py"]},
            "shell": {"layer": "shell", "python": ["myflames/shell_mod.py"]},
            "tooling": {"layer": "tooling", "python": ["myflames/tool_mod.py"]},
        })

        mmap = module_map.load(self.root)
        imp = module_map.python_imports(self.root)
        viols = module_map.violations(mmap, imp)
        lines = [str(v) for v in viols]
        self.assertEqual(
            lines,
            [
                "myflames/core_a.py -> myflames/plat.py [layer]",
                "myflames/feat_a.py -> myflames/feat_c.py [undeclared]",
                "myflames/feat_a.py -> myflames/shell_mod.py [layer]",
                "myflames/plat.py -> myflames/feat_a.py [layer]",
            ],
        )

    def test_baseline_init_check_stale_and_prune(self):
        self.write("myflames/core_a.py", "from .plat_a import P\n")
        self.write("myflames/plat_a.py", "P = 1\n")
        self.write("myflames/feat_a.py", "FA = 1\n")
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/core_a.py"]},
            "plat": {"layer": "platform", "python": ["myflames/plat_a.py"]},
            "feat": {"layer": "feature", "depends": [], "python": ["myflames/feat_a.py"]},
        })

        # Without baseline, violation fails check.
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("new violation not in baseline", err)
        self.assertIn("myflames/core_a.py -> myflames/plat_a.py [layer]", err)

        # init-baseline writes current violations.
        code, out, err = self.run_cli("init-baseline")
        self.assertEqual(code, 0, err)
        self.assertIn("Wrote 1 baseline violations", out)

        # init-baseline refuses existing file without --force.
        code, _, err = self.run_cli("init-baseline")
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

        # check now passes with 1 baseline violation.
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "module map: OK (3 modules, 1 baseline violations)")

        # Fix the old violation AND introduce a brand new one.
        self.write("myflames/core_a.py", "C = 1\n")
        self.write("myflames/plat_a.py", "from .feat_a import FA\nP = 1\n")

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("new violation not in baseline: myflames/plat_a.py -> myflames/feat_a.py [layer]", err)
        self.assertIn("prune-baseline", err)
        self.assertIn("myflames/core_a.py -> myflames/plat_a.py [layer]", err)

        # prune-baseline removes stale entry ONLY and never adds the new violation.
        code, out, err = self.run_cli("prune-baseline")
        self.assertEqual(code, 0, err)
        self.assertIn("Pruned 1 stale baseline entries (0 remaining).", out)
        baseline_data = json.loads((self.root / "scripts/module_baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline_data, {"version": 1, "violations": []})

        # init-baseline --force overwrites with the new violation.
        code, out, err = self.run_cli("init-baseline", "--force")
        self.assertEqual(code, 0, err)
        baseline_data = json.loads((self.root / "scripts/module_baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(
            baseline_data,
            {"version": 1, "violations": ["myflames/plat_a.py -> myflames/feat_a.py [layer]"]},
        )
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "module map: OK (3 modules, 1 baseline violations)")


class TestSuggestDependsAndReport(SyntheticRepoTestCase):

    def test_suggest_depends_weighted_cycle_and_write(self):
        # feat_a -> feat_b has weight 3; feat_b -> feat_a has weight 1.
        # feat_b -> feat_c has weight 2; feat_c -> feat_a has weight 1 (would close A->B->C->A).
        self.write("myflames/a1.py", "from .b1 import B1\nfrom .b2 import B2\n")
        self.write("myflames/a2.py", "from .b1 import B1\nA2 = 1\n")
        self.write("myflames/b1.py", "from .a2 import A2\nfrom .c1 import C1\nB1 = 1\n")
        self.write("myflames/b2.py", "from .c1 import C1\nB2 = 1\n")
        self.write("myflames/c1.py", "from .a2 import A2\nC1 = 1\n")
        self.write("myflames/core_u.py", "U = 1\n")

        # Put modules intentionally out of layer/name order to verify --write reorders them.
        self.write_map({
            "feat_c": {"layer": "feature", "description": "C", "depends": [], "python": ["myflames/c1.py"]},
            "core_u": {"layer": "core", "description": "Core", "python": ["myflames/core_u.py"]},
            "feat_b": {"layer": "feature", "description": "B", "depends": [], "python": ["myflames/b1.py", "myflames/b2.py"]},
            "feat_a": {"layer": "feature", "description": "A", "depends": [], "python": ["myflames/a1.py", "myflames/a2.py"]},
        })

        code, out, err = self.run_cli("suggest-depends")
        self.assertEqual(code, 0, err)
        self.assertIn("feat_a: feat_b", out)
        self.assertIn("feat_b: feat_c", out)
        self.assertIn("feat_c: (none)", out)
        self.assertIn("feat_b -> feat_a (weight 1)", out)
        self.assertIn("feat_c -> feat_a (weight 1)", out)

        code, out, err = self.run_cli("suggest-depends", "--write")
        self.assertEqual(code, 0, err)
        text = (self.root / "scripts/modules.json").read_text(encoding="utf-8")
        self.assertTrue(text.endswith("\n"))
        raw = json.loads(text)
        # Module keys ordered by layers then name.
        self.assertEqual(list(raw["modules"].keys()), ["core_u", "feat_a", "feat_b", "feat_c"])
        self.assertEqual(raw["modules"]["feat_a"]["depends"], ["feat_b"])
        self.assertEqual(raw["modules"]["feat_b"]["depends"], ["feat_c"])
        self.assertEqual(raw["modules"]["feat_c"]["depends"], [])
        self.assertEqual(raw["modules"]["core_u"]["description"], "Core")
        self.assertNotIn("depends", raw["modules"]["core_u"])
        # Rewritten map still loads cleanly.
        mmap = module_map.load(self.root)
        self.assertEqual(mmap.modules["feat_a"].depends, ["feat_b"])

    def test_suggest_depends_tie_breaks_by_name(self):
        self.write("myflames/a.py", "from .b import B\nA = 1\n")
        self.write("myflames/b.py", "from .a import A\nB = 1\n")
        self.write_map({
            "alpha": {"layer": "feature", "depends": [], "python": ["myflames/a.py"]},
            "beta": {"layer": "feature", "depends": [], "python": ["myflames/b.py"]},
        })
        code, out, err = self.run_cli("suggest-depends")
        self.assertEqual(code, 0, err)
        self.assertIn("alpha: beta", out)
        self.assertIn("beta: (none)", out)
        self.assertIn("beta -> alpha (weight 1)", out)

    def test_report_fan_in_and_fan_out_top_15_limit(self):
        imports_lines = []
        for idx in range(20):
            name = "m%02d" % idx
            self.write("myflames/%s.py" % name, "X = %d\n" % idx)
            imports_lines.append("from .%s import X as X%d" % (name, idx))
        self.write("myflames/hub.py", "\n".join(imports_lines) + "\n")
        self.write_map({"all": {"layer": "feature", "depends": [], "python": ["myflames/*"]}})
        code, out, err = self.run_cli("report", "--json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(len(data["fan_in"]), 15)
        self.assertEqual(len(data["fan_out"]), 1)
        self.assertEqual(data["fan_out"][0]["file"], "myflames/hub.py")
        self.assertEqual(data["fan_out"][0]["count"], 20)

    def test_report_json_keys_cycles_fan_and_violations(self):
        # Cross-module cycle between feat_a/a.py and feat_b/b.py;
        # intra-module cycle between feat_a/a1.py and feat_a/a2.py (must NOT be in cross-module cycles).
        self.write("myflames/a.py", "from .b import B\nA = 1\n")
        self.write("myflames/b.py", "from .a import A\nB = 1\n")
        self.write("myflames/a1.py", "from .a2 import A2\nA1 = 1\n")
        self.write("myflames/a2.py", "from .a1 import A1\nA2 = 1\n")
        self.write("myflames/unmapped.py", "U = 1\n")
        self.write_map({
            "feat_a": {"layer": "feature", "depends": [], "python": ["myflames/a.py", "myflames/a1.py", "myflames/a2.py"]},
            "feat_b": {"layer": "feature", "depends": [], "python": ["myflames/b.py"]},
        })

        code, out, err = self.run_cli("report", "--json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(
            set(data.keys()),
            {"modules", "edges", "cycles", "fan_in", "fan_out", "violations", "unmapped", "errors"},
        )
        self.assertEqual(data["unmapped"], ["myflames/unmapped.py"])
        self.assertEqual(len(data["cycles"]), 1)
        self.assertEqual(data["cycles"][0]["modules"], ["feat_a", "feat_b"])
        self.assertEqual(
            [item["file"] for item in data["cycles"][0]["files"]],
            ["myflames/a.py", "myflames/b.py"],
        )
        self.assertEqual(data["violations"]["total"], 2)
        self.assertEqual(data["violations"]["by_kind"], {"layer": 0, "undeclared": 2})
        self.assertEqual(len(data["violations"]["by_module_pair"]), 2)
        self.assertEqual(len(data["edges"]), 2)
        self.assertTrue(len(data["fan_in"]) > 0)
        self.assertTrue(len(data["fan_out"]) > 0)

        # Plain text report also works.
        code, text_out, err = self.run_cli("report")
        self.assertEqual(code, 0, err)
        self.assertIn("Cross-module cycles (1):", text_out)
        self.assertIn("Unmapped files (1):", text_out)


class TestExitCodesAndMapFlag(SyntheticRepoTestCase):

    def test_exit_codes_0_1_2_and_custom_map_path(self):
        self.build_clean_repo()
        alt_map = self.root / "custom_map.json"
        alt_map.write_text((self.root / "scripts/modules.json").read_text(encoding="utf-8"), encoding="utf-8")

        # Exit 0 via subprocess with --map after subcommand.
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py"), "check",
             "--root", str(self.root), "--map", str(alt_map)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("module map: OK", proc.stdout)

        # Exit 1 on check failure.
        self.write("myflames/extra.py", "X = 1\n")
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
             "--root", str(self.root), "--map", str(alt_map), "check"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ERROR: unmapped source file: myflames/extra.py", proc.stderr)

        # Exit 2 on invalid JSON in map.
        bad_map = self.write("bad.json", "{not valid json\n")
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
             "--root", str(self.root), "--map", str(bad_map), "check"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid JSON", proc.stderr)

        # Exit 2 on unreadable/missing map.
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
             "--root", str(self.root), "--map", str(self.root / "missing.json"), "check"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read", proc.stderr)

        # Exit 2 on usage error (missing subcommand).
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)

        # Exit 2 on invalid JSON in baseline.
        self.write("scripts/module_baseline.json", "[not object\n")
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

        # Exit 2 on invalid JSON in scripts/workspace-suites.json.
        (self.root / "scripts/module_baseline.json").unlink()
        self.write("scripts/workspace-suites.json", "{bad\n")
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

        # Exit 2 on unknown CLI flag.
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "module_graph.py"), "check", "--no-such-flag"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)


class TestReviewFixesAndSelectionAPIs(SyntheticRepoTestCase):

    def test_undecodable_files_reported_in_check_report_and_prune(self):
        self.write("myflames/core_a.py", "from .plat_a import P\n")
        self.write("myflames/plat_a.py", "P = 1\n")
        self.write("apps/workspace/src/kit.ts", "import { f } from './feat';\nexport const k = f;\n")
        self.write("apps/workspace/src/feat.ts", "export const f = 1;\n")
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/core_a.py"]},
            "plat": {"layer": "platform", "python": ["myflames/plat_a.py"],
                     "workspace": ["apps/workspace/src/kit.ts"]},
            "feat": {"layer": "feature", "depends": [],
                     "workspace": ["apps/workspace/src/feat.ts"]},
        })
        code, _, err = self.run_cli("init-baseline")
        self.assertEqual(code, 0, err)

        # Corrupt kit.ts with invalid UTF-8 bytes.
        (self.root / "apps/workspace/src/kit.ts").write_bytes(b"\xff\xfe\nimport { f } from './feat';\n")
        ws_errors = []
        module_map.workspace_imports(self.root, errors=ws_errors)
        self.assertEqual(len(ws_errors), 1)
        self.assertTrue(ws_errors[0].startswith("cannot read apps/workspace/src/kit.ts:"), ws_errors[0])

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: cannot read apps/workspace/src/kit.ts:", err)

        code, out, err = self.run_cli("report")
        self.assertEqual(code, 0)
        self.assertIn("cannot read apps/workspace/src/kit.ts:", err)
        self.assertIn("cannot read apps/workspace/src/kit.ts:", out)

        code, out, _ = self.run_cli("report", "--json")
        self.assertEqual(code, 0)
        report_data = json.loads(out)
        self.assertTrue(any("cannot read apps/workspace/src/kit.ts:" in e for e in report_data["errors"]))

        # prune-baseline must refuse to run and keep the existing baseline intact.
        before = (self.root / "scripts/module_baseline.json").read_text(encoding="utf-8")
        code, _, err = self.run_cli("prune-baseline")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: cannot read apps/workspace/src/kit.ts:", err)
        after = (self.root / "scripts/module_baseline.json").read_text(encoding="utf-8")
        self.assertEqual(before, after)

        # Undecodable Python file also reports ERROR: cannot read <path>: <reason>.
        (self.root / "apps/workspace/src/kit.ts").write_text("export const k = 1;\n", encoding="utf-8")
        (self.root / "myflames/plat_a.py").write_bytes(b"\xff\xfe\nP = 1\n")
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: cannot read myflames/plat_a.py:", err)

    def test_completeness_all_extensions_and_skipped_files(self):
        self.build_clean_repo()
        # Add unmapped .js, .woff2 under src/, unmapped non-py under myflames/,
        # plus files that must be skipped (__pycache__, *.pyc, .DS_Store).
        self.write("apps/workspace/src/orphan.js", "export const j = 1;\n")
        self.write("apps/workspace/src/fonts/font.woff2", "binary")
        self.write("apps/workspace/src/.DS_Store", "junk")
        self.write("myflames/orphan_asset.js", "console.log(1);\n")
        self.write("myflames/__pycache__/core_a.cpython-314.pyc", "pyc")
        self.write("myflames/stale.pyc", "pyc")

        # Explicitly map only main.tsx and app.css so orphan.js and font.woff2 are unmapped.
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/__init__.py", "myflames/core_a.py"],
                     "tests": ["test/test_core.py"]},
            "platform": {"layer": "platform", "python": ["myflames/plat_a.py"]},
            "feat_base": {"layer": "feature", "depends": [], "python": ["myflames/feat_base.py"],
                          "tests": ["test/test_feat.py"], "suites": ["live-check.mjs"]},
            "feat_top": {"layer": "feature", "depends": ["feat_base"], "python": ["myflames/feat_top.py"]},
            "ui": {"layer": "shell", "workspace": ["apps/workspace/src/main.tsx", "apps/workspace/src/app.css"],
                   "suites": ["app.mjs"]},
        })

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("unmapped source file: apps/workspace/src/orphan.js", err)
        self.assertIn("unmapped source file: apps/workspace/src/fonts/font.woff2", err)
        self.assertIn("unmapped source file: myflames/orphan_asset.js", err)
        self.assertNotIn(".DS_Store", err)
        self.assertNotIn("__pycache__", err)
        self.assertNotIn("stale.pyc", err)

        # Mapping the non-py file in python and the .js/font in workspace makes check pass.
        self.write_map({
            "core": {"layer": "core",
                     "python": ["myflames/__init__.py", "myflames/core_a.py", "myflames/orphan_asset.js"],
                     "tests": ["test/test_core.py"]},
            "platform": {"layer": "platform", "python": ["myflames/plat_a.py"]},
            "feat_base": {"layer": "feature", "depends": [], "python": ["myflames/feat_base.py"],
                          "tests": ["test/test_feat.py"], "suites": ["live-check.mjs"]},
            "feat_top": {"layer": "feature", "depends": ["feat_base"], "python": ["myflames/feat_top.py"]},
            "ui": {"layer": "shell", "workspace": ["apps/workspace/src/*"],
                   "suites": ["app.mjs"]},
        })
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("module map: OK", out)

    def test_baseline_unsorted_duplicated_and_prune_real_removals(self):
        self.write("myflames/core_a.py", "from .plat_a import P\nfrom .plat_b import B\n")
        self.write("myflames/plat_a.py", "P = 1\n")
        self.write("myflames/plat_b.py", "B = 1\n")
        self.write_map({
            "core": {"layer": "core", "python": ["myflames/core_a.py"]},
            "plat": {"layer": "platform", "python": ["myflames/plat_a.py", "myflames/plat_b.py"]},
        })
        v1 = "myflames/core_a.py -> myflames/plat_a.py [layer]"
        v2 = "myflames/core_a.py -> myflames/plat_b.py [layer]"

        # Unsorted baseline must fail check.
        self.write_json("scripts/module_baseline.json", {"version": 1, "violations": [v2, v1]})
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: baseline is not sorted and unique", err)

        # Duplicated baseline must fail check.
        self.write_json("scripts/module_baseline.json", {"version": 1, "violations": [v1, v1, v2]})
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: baseline is not sorted and unique", err)

        # prune-baseline with duplicates + unsorted + 1 genuine stale entry counts only 1 removal.
        stale = "myflames/core_a.py -> myflames/gone.py [layer]"
        self.write_json(
            "scripts/module_baseline.json",
            {"version": 1, "violations": [v2, stale, v1, v1, stale]},
        )
        code, out, err = self.run_cli("prune-baseline")
        self.assertEqual(code, 0, err)
        self.assertIn("Pruned 1 stale baseline entries (2 remaining).", out)
        rewritten = json.loads((self.root / "scripts/module_baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(rewritten["violations"], [v1, v2])

        # Check now passes cleanly.
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("module map: OK", out)

    def test_empty_depends_key_on_non_feature_module_rejected(self):
        self.write("myflames/plat.py", "X = 1\n")
        self.write_map({
            "plat": {
                "layer": "platform",
                "depends": [],
                "python": ["myflames/plat.py"],
            },
        })
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        joined = "\n".join(ctx.exception.problems)
        self.assertIn("only allowed on feature modules", joined)

        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("only allowed on feature modules", err)

    def test_relative_map_and_baseline_resolve_against_root_only(self):
        self.build_clean_repo()
        # Create a separate cwd containing scripts/modules.json and scripts/module_baseline.json
        # so any cwd fallback would silently pick them up.
        other_cwd = Path(self._tmpdir.name) / "other_cwd"
        (other_cwd / "scripts").mkdir(parents=True, exist_ok=True)
        (other_cwd / "scripts/modules.json").write_text(
            (self.root / "scripts/modules.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (other_cwd / "scripts/module_baseline.json").write_text(
            json.dumps({"version": 1, "violations": ["myflames/fake.py -> myflames/x.py [layer]"]}) + "\n",
            encoding="utf-8",
        )

        # Remove map under self.root and pass relative --map scripts/modules.json from other_cwd.
        saved_map = (self.root / "scripts/modules.json").read_text(encoding="utf-8")
        (self.root / "scripts/modules.json").unlink()
        proc = subprocess.run(
            [
                sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
                "--root", str(self.root),
                "--map", "scripts/modules.json",
                "check",
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read", proc.stderr)

        # Restore map under self.root; baseline does NOT exist under self.root, only under other_cwd.
        (self.root / "scripts/modules.json").write_text(saved_map, encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
                "--root", str(self.root),
                "--baseline", "scripts/module_baseline.json",
                "check",
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read", proc.stderr)
        self.assertNotIn("myflames/fake.py", proc.stderr)

        # When both exist under self.root at relative paths, check succeeds from other_cwd.
        self.write("alt/map.json", saved_map)
        self.write_json("alt/base.json", {"version": 1, "violations": []})
        proc = subprocess.run(
            [
                sys.executable, str(SCRIPTS_DIR / "module_graph.py"),
                "--root", str(self.root),
                "--map", "alt/map.json",
                "--baseline", "alt/base.json",
                "check",
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("module map: OK", proc.stdout)

    def test_rules_reference_optional_and_validated(self):
        self.build_clean_repo()
        # Default when omitted is empty list.
        mmap = module_map.load(self.root)
        self.assertEqual(mmap.reference, [])

        # Present reference list is exposed on ModuleMap.reference.
        raw = json.loads((self.root / "scripts/modules.json").read_text(encoding="utf-8"))
        raw["rules"]["reference"] = ["docs/handbook/*", "README.md"]
        self.write_json("scripts/modules.json", raw)
        mmap = module_map.load(self.root)
        self.assertEqual(mmap.reference, ["docs/handbook/*", "README.md"])
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 0, err)

        # Non-list rules.reference is rejected.
        raw["rules"]["reference"] = "README.md"
        self.write_json("scripts/modules.json", raw)
        with self.assertRaises(module_map.MapError) as ctx:
            module_map.load(self.root)
        self.assertTrue(any("rules.reference" in p for p in ctx.exception.problems))

    def test_test_imports_api(self):
        self.write("myflames/__init__.py", "VERSION = '1'\n")
        self.write("myflames/alpha.py", "A = 1\n")
        self.write("myflames/beta.py", "B = 2\n")
        self.write("myflames/pkg/__init__.py", "PKG = 1\n")
        self.write("myflames/pkg/sub.py", "SUB = 1\n")
        self.write("test/_helper.py", "H = 1\n")
        self.write(
            "test/test_one.py",
            "\n".join([
                "import unittest",
                "import _helper",
                "from . import _helper as rel_h",
                "import myflames.alpha as a_mod",
                "from myflames import beta, VERSION",
                "",
                "def fn():",
                "    from myflames.pkg import sub, PKG",
                "    return (a_mod, beta, VERSION, sub, PKG, rel_h)",
            ]) + "\n",
        )
        self.write("test/test_plain.py", "import unittest\n")

        imp = module_map.test_imports(self.root)
        self.assertEqual(set(imp.keys()), {"test/test_one.py", "test/test_plain.py"})
        self.assertEqual(
            imp["test/test_one.py"],
            {
                "myflames/__init__.py",
                "myflames/alpha.py",
                "myflames/beta.py",
                "myflames/pkg/__init__.py",
                "myflames/pkg/sub.py",
            },
        )
        self.assertEqual(imp["test/test_plain.py"], set())

    def test_suite_references_api(self):
        self.write("apps/workspace/src/Locks.tsx", "export const Locks = () => null;\n")
        self.write("apps/workspace/src/x.ts", "export const x = 1;\n")
        self.write("apps/workspace/src/OpsShared.tsx", "export const ops = 1;\n")
        self.write("apps/workspace/src/style.css", "body {}\n")
        self.write("apps/workspace/src/sub/index.ts", "export const idx = 1;\n")
        self.write("apps/workspace/test/helper.mjs", "export const h = 1;\n")
        self.write(
            "apps/workspace/test/locks.mjs",
            "\n".join([
                "import { h } from './helper.mjs';",
                "const view = 'src/Locks.tsx';",
                "const css = new URL('../src/style.css', import.meta.url);",
                "const ghost = 'src/DoesNotExist.tsx';",
                "const sub = 'src/sub';",
                "console.log(h, view, css, ghost, sub);",
            ]) + "\n",
        )
        self.write(
            "apps/workspace/test/unit-x.mjs",
            "\n".join([
                "import { x } from '../src/x.ts';",
                "const stdin = 'export { ops } from \"./src/OpsShared\";';",
                "console.log(x, stdin);",
            ]) + "\n",
        )
        self.write("apps/workspace/test/empty.mjs", "console.log('none');\n")

        refs = module_map.suite_references(self.root)
        self.assertEqual(
            set(refs.keys()),
            {"helper.mjs", "locks.mjs", "unit-x.mjs", "empty.mjs"},
        )
        self.assertEqual(
            refs["locks.mjs"],
            {
                "apps/workspace/src/Locks.tsx",
                "apps/workspace/src/style.css",
                "apps/workspace/src/sub/index.ts",
            },
        )
        self.assertEqual(
            refs["unit-x.mjs"],
            {
                "apps/workspace/src/x.ts",
                "apps/workspace/src/OpsShared.tsx",
            },
        )
        self.assertEqual(refs["empty.mjs"], set())
        self.assertEqual(refs["helper.mjs"], set())

    def test_importer_modules_one_hop_and_back_edge(self):
        self.write("myflames/plat.py", "from .a1 import A1\n")
        self.write("myflames/a1.py", "from .a2 import A2\nfrom .b import B\nA1 = 1\n")
        self.write("myflames/a2.py", "A2 = 2\n")
        # Back-edge from feat_b -> feat_a (not declared in depends, since feat_a depends on feat_b).
        self.write("myflames/b.py", "from .a1 import A1\nB = 1\n")
        # feat_c imports feat_b only (two hops from feat_a).
        self.write("myflames/c.py", "from .b import B\nC = 1\n")
        self.write("apps/workspace/src/kit.ts", "export const k = 1;\n")
        self.write("apps/workspace/src/view.tsx", "import { k } from './kit';\nexport const V = k;\n")
        self.write_map({
            "plat": {"layer": "platform", "python": ["myflames/plat.py"],
                     "workspace": ["apps/workspace/src/kit.ts"]},
            "feat_a": {"layer": "feature", "depends": ["feat_b"],
                       "python": ["myflames/a1.py", "myflames/a2.py"],
                       "workspace": ["apps/workspace/src/view.tsx"]},
            "feat_b": {"layer": "feature", "depends": [], "python": ["myflames/b.py"]},
            "feat_c": {"layer": "feature", "depends": ["feat_b"], "python": ["myflames/c.py"]},
        })

        mmap = module_map.load(self.root)
        py_imp = module_map.python_imports(self.root)
        ws_imp = module_map.workspace_imports(self.root)

        # Direct importers of feat_a include back-edge feat_b and platform plat,
        # NOT feat_a itself and NOT two-hop feat_c.
        self.assertEqual(module_map.importer_modules(mmap, py_imp, "feat_a"), {"feat_b", "plat"})
        self.assertEqual(module_map.importer_modules(mmap, py_imp, "feat_b"), {"feat_a", "feat_c"})
        self.assertEqual(module_map.importer_modules(mmap, py_imp, "feat_c"), set())
        self.assertEqual(module_map.importer_modules(mmap, ws_imp, "plat"), {"feat_a"})
        self.assertEqual(module_map.importer_modules(mmap, ws_imp, "feat_a"), set())
        with self.assertRaises(KeyError):
            module_map.importer_modules(mmap, py_imp, "no_such_module")

    def test_source_discovery_git_ignores_build_output_and_keeps_untracked(self):
        self.build_clean_repo()
        self.write(
            ".gitignore",
            "/myflames/ui_assets/index.html\n"
            "/myflames/ui_assets/assets/\n"
            "myflames/ignored_gen.js\n",
        )
        proc = subprocess.run(
            ["git", "init"],
            cwd=str(self.root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = subprocess.run(
            ["git", "add", ".gitignore", "myflames", "apps/workspace/src"],
            cwd=str(self.root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Ignored build output and a new untracked source file in each tree.
        self.write("myflames/ui_assets/index.html", "<!doctype html>\n")
        self.write("myflames/ui_assets/assets/main-abc123.js", "console.log(1);\n")
        self.write("myflames/ignored_gen.js", "console.log(2);\n")
        self.write("myflames/new_untracked.py", "NEW = 1\n")
        self.write("apps/workspace/src/new_untracked.ts", "export const n = 1;\n")

        discovered = module_map.discover_source_files(self.root)
        self.assertIn("myflames/new_untracked.py", discovered)
        self.assertIn("apps/workspace/src/new_untracked.ts", discovered)
        self.assertNotIn("myflames/ui_assets/index.html", discovered)
        self.assertNotIn("myflames/ui_assets/assets/main-abc123.js", discovered)
        self.assertNotIn("myflames/ignored_gen.js", discovered)

        # module_graph check flags only the untracked unmapped file, never ignored build files.
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("unmapped source file: myflames/new_untracked.py", err)
        self.assertNotIn("ui_assets", err)
        self.assertNotIn("ignored_gen.js", err)

        # Mapping the untracked file makes check pass with build output still on disk.
        raw = json.loads((self.root / "scripts/modules.json").read_text(encoding="utf-8"))
        raw["modules"]["core"]["python"].append("myflames/new_untracked.py")
        self.write_json("scripts/modules.json", raw)
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("module map: OK", out)

    def test_source_discovery_no_git_fallback_skips_build_output(self):
        self.build_clean_repo()
        self.write("myflames/ui_assets/index.html", "<!doctype html>\n")
        self.write("myflames/ui_assets/assets/app-123.js", "console.log(1);\n")
        self.write("myflames/ui_assets/assets/nested/chunk.css", "body{}\n")
        self.write("myflames/__pycache__/core_a.cpython-314.pyc", "pyc")
        self.write("myflames/stale.pyc", "pyc")

        discovered = module_map.discover_source_files(self.root)
        self.assertNotIn("myflames/ui_assets/index.html", discovered)
        self.assertNotIn("myflames/ui_assets/assets/app-123.js", discovered)
        self.assertNotIn("myflames/ui_assets/assets/nested/chunk.css", discovered)
        self.assertNotIn("myflames/__pycache__/core_a.cpython-314.pyc", discovered)
        self.assertNotIn("myflames/stale.pyc", discovered)

        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("module map: OK", out)

        # A non-build file under myflames/ui_assets/ is still discovered and flagged if unmapped.
        self.write("myflames/ui_assets/custom.txt", "hello\n")
        code, _, err = self.run_cli("check")
        self.assertEqual(code, 1)
        self.assertIn("unmapped source file: myflames/ui_assets/custom.txt", err)

    def test_test_imports_transitive_helpers_cycles_and_mock_patch(self):
        self.write("myflames/__init__.py", "VERSION = '1'\n")
        self.write("myflames/x.py", "X = 1\n")
        self.write("myflames/y.py", "Y = 1\n")
        self.write("myflames/ca.py", "CA = 1\n")
        self.write("myflames/cb.py", "CB = 1\n")
        self.write("myflames/pkg/__init__.py", "PKG_CONST = 1\n")
        self.write("myflames/pkg/mod.py", "attr = 1\nTABLE = {}\n")
        self.write("myflames/a.py", "fn = 1\n")
        self.write("myflames/b.py", "D = {}\n")
        self.write("myflames/c.py", "fn = 1\n")
        self.write("myflames/d.py", "fn = 1\n")
        self.write("myflames/e.py", "fn = 1\n")
        self.write("myflames/f.py", "fn = 1\n")

        # Transitive helper chain with function-level import and patch inside helper.
        self.write(
            "test/_helper_b.py",
            "from unittest import mock\n"
            "def load():\n"
            "    import myflames.x\n"
            "    with mock.patch('myflames.y.Y', 2):\n"
            "        return myflames.x.X\n",
        )
        self.write(
            "test/_helper_a.py",
            "def call():\n"
            "    from _helper_b import load\n"
            "    return load()\n",
        )
        self.write(
            "test/test_chain.py",
            "import unittest\n"
            "from _helper_a import call\n",
        )

        # Helper cycle (A -> B -> A and self-import) must terminate and collect both sides.
        self.write(
            "test/_cyc_a.py",
            "from _cyc_b import b_fn\n"
            "def a_fn():\n"
            "    from _cyc_a import a_fn as self_ref\n"
            "    from myflames import ca\n"
            "    return (b_fn, self_ref, ca)\n",
        )
        self.write(
            "test/_cyc_b.py",
            "from test._cyc_a import a_fn\n"
            "def b_fn():\n"
            "    from myflames import cb\n"
            "    return (a_fn, cb)\n",
        )
        self.write(
            "test/test_cycle.py",
            "import unittest\n"
            "import _cyc_a\n",
        )

        # Patch targets: mock.patch, patch, patch.dict, aliases, decorators, kwargs, and non-matches.
        self.write(
            "test/test_patches.py",
            "\n".join([
                "import unittest",
                "import unittest as ut",
                "import unittest.mock as um",
                "from unittest import mock",
                "from unittest.mock import patch",
                "from unittest.mock import patch as p_alias",
                "",
                "@mock.patch('myflames.e.fn')",
                "def fn(obj):",
                "    mock.patch('myflames.pkg.mod.attr')",
                "    patch('myflames.pkg.PKG_CONST')",
                "    patch.dict('myflames.pkg.mod.TABLE', {'k': 1})",
                "    p_alias(target='myflames.a.fn')",
                "    p_alias.dict(in_dict='myflames.b.D', values={})",
                "    um.patch('myflames.c.fn')",
                "    ut.mock.patch('myflames.d.fn')",
                "    mock.patch.object(obj, 'myflames.f.fn')",
                "    mock.patch('myflames_x.y')",
                "    mock.patch('notmyflames.x')",
                "    patch('other.myflames.x')",
            ]) + "\n",
        )

        # Non-matching similar strings alone produce an empty set.
        self.write(
            "test/test_similar_only.py",
            "from unittest import mock\n"
            "mock.patch('myflames_x.y')\n"
            "mock.patch('notmyflames.x')\n"
            "mock.patch('myflames.')\n",
        )

        imp = module_map.test_imports(self.root)
        self.assertEqual(
            imp["test/test_chain.py"],
            {"myflames/x.py", "myflames/y.py"},
        )
        self.assertEqual(
            imp["test/test_cycle.py"],
            {"myflames/ca.py", "myflames/cb.py"},
        )
        self.assertEqual(
            imp["test/test_patches.py"],
            {
                "myflames/pkg/mod.py",
                "myflames/pkg/__init__.py",
                "myflames/a.py",
                "myflames/b.py",
                "myflames/c.py",
                "myflames/d.py",
                "myflames/e.py",
            },
        )
        self.assertEqual(imp["test/test_similar_only.py"], set())

    def test_test_imports_sibling_test_modules_chain_cycle_patch_and_strings(self):
        self.write("myflames/__init__.py", "VERSION = '1'\n")
        self.write("myflames/x.py", "X = 1\n")
        self.write("myflames/y.py", "Y = 1\n")
        self.write("myflames/z.py", "def f():\n    return 1\n")
        self.write("myflames/ca.py", "CA = 1\n")
        self.write("myflames/cb.py", "CB = 1\n")

        # Direct sibling import (import test_x, from test_x import ..., from test.test_x import ...).
        self.write(
            "test/test_direct_b.py",
            "import unittest\nimport myflames.x\nHELPER = myflames.x.X\n",
        )
        self.write(
            "test/test_direct_a.py",
            "import unittest\nimport test_direct_b\n",
        )
        self.write(
            "test/test_direct_from_a.py",
            "import unittest\nfrom test_direct_b import HELPER\n",
        )
        self.write(
            "test/test_direct_pkg_a.py",
            "import unittest\nfrom test.test_direct_b import HELPER\n",
        )

        # Chain: A -> B -> C -> myflames.y (including function-level import).
        self.write(
            "test/test_chain_c.py",
            "import unittest\nfrom myflames import y\nVAL = y.Y\n",
        )
        self.write(
            "test/test_chain_b.py",
            "import unittest\ndef get_val():\n    from test import test_chain_c\n    return test_chain_c.VAL\n",
        )
        self.write(
            "test/test_chain_a.py",
            "import unittest\nfrom test_chain_b import get_val\n",
        )

        # Cycle: A <-> B (plus self-import) terminates and both get each other's imports.
        self.write(
            "test/test_cyc_a.py",
            "import unittest\n"
            "import test_cyc_a\n"
            "from test_cyc_b import B_VAL\n"
            "import myflames.ca\n"
            "A_VAL = (myflames.ca.CA, B_VAL)\n",
        )
        self.write(
            "test/test_cyc_b.py",
            "import unittest\n"
            "from test.test_cyc_a import A_VAL\n"
            "from myflames import cb\n"
            "B_VAL = (cb.CB, A_VAL)\n",
        )

        # mock.patch('myflames.z.f') inside sibling test B counts for A.
        self.write(
            "test/test_patch_b.py",
            "import unittest\n"
            "from unittest import mock\n"
            "def run_patched():\n"
            "    with mock.patch('myflames.z.f', return_value=2):\n"
            "        return 2\n",
        )
        self.write(
            "test/test_patch_a.py",
            "import unittest\nfrom test_patch_b import run_patched\n",
        )

        # Plain string mentions of test_direct_b (outside importlib calls) do not count.
        self.write(
            "test/test_string_only.py",
            "import importlib\n"
            "import unittest\n"
            "from unittest import mock\n"
            "# import test_direct_b\n"
            "NAME = 'test_direct_b'\n"
            "PATH = 'test/test_direct_b.py'\n"
            "mock.patch('test_direct_b.HELPER')\n"
            "importlib.import_module('unrelated_mod')\n",
        )

        imp = module_map.test_imports(self.root)
        self.assertEqual(imp["test/test_direct_a.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_direct_from_a.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_direct_pkg_a.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_chain_a.py"], {"myflames/y.py"})
        self.assertEqual(imp["test/test_chain_b.py"], {"myflames/y.py"})
        self.assertEqual(imp["test/test_chain_c.py"], {"myflames/y.py"})
        self.assertEqual(imp["test/test_cyc_a.py"], {"myflames/ca.py", "myflames/cb.py"})
        self.assertEqual(imp["test/test_cyc_b.py"], {"myflames/ca.py", "myflames/cb.py"})
        self.assertEqual(imp["test/test_patch_a.py"], {"myflames/z.py"})
        self.assertEqual(imp["test/test_string_only.py"], set())

    def test_test_imports_sibling_importlib_and_mixed_helper_chain(self):
        self.write("myflames/__init__.py", "VERSION = '1'\n")
        self.write("myflames/x.py", "X = 1\n")
        self.write(
            "test/test_target.py",
            "import unittest\nfrom myflames import x\n",
        )
        self.write(
            "test/test_imp_mod.py",
            "import importlib\nimport unittest\nMOD = importlib.import_module('test_target')\n",
        )
        self.write(
            "test/test_imp_pkg.py",
            "from importlib import import_module as im\nimport unittest\nMOD = im('test.test_target')\n",
        )
        self.write(
            "test/test_imp_spec.py",
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import unittest\n"
            "SPEC = importlib.util.spec_from_file_location('t', str(Path(__file__).parent / 'test_target.py'))\n",
        )
        self.write(
            "test/_bridge.py",
            "from test_target import x\n",
        )
        self.write(
            "test/test_via_helper.py",
            "import unittest\nimport _bridge\n",
        )
        self.write("test/test_broken.py", "def bad(:\n")
        self.write(
            "test/test_imports_broken.py",
            "import unittest\nimport test_broken\n",
        )

        errors = []
        imp = module_map.test_imports(self.root, errors=errors)
        self.assertEqual(imp["test/test_imp_mod.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_imp_pkg.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_imp_spec.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_via_helper.py"], {"myflames/x.py"})
        self.assertEqual(imp["test/test_broken.py"], set())
        self.assertEqual(imp["test/test_imports_broken.py"], set())
        self.assertEqual(len(errors), 1)
        self.assertIn("test/test_broken.py", errors[0])

    def test_suite_references_path_join_and_resolve(self):
        self.write("apps/workspace/src/x-config.json", "{}\n")
        self.write("apps/workspace/src/charts/bar.ts", "export const bar = 1;\n")
        self.write("apps/workspace/src/sub/index.ts", "export const idx = 1;\n")
        self.write("apps/workspace/src/rel.ts", "export const r = 1;\n")

        self.write(
            "apps/workspace/test/mermaid.mjs",
            "\n".join([
                "import path from 'node:path';",
                "const cfg = path.join(root, 'src', 'x-config.json');",
                "const nested = path.join(getDir(a, b), 'extra', 'src', 'charts', 'bar.ts');",
                "const rel = path.resolve(here, '..', 'src', 'rel');",
                "console.log(cfg, nested, rel);",
            ]) + "\n",
        )
        self.write(
            "apps/workspace/test/named-path.mjs",
            "\n".join([
                "import { join, resolve as pathResolve } from 'node:path';",
                "import p from 'path';",
                "const a = join(root, 'apps', 'workspace', 'src', 'x-config.json');",
                "const b = pathResolve(root, 'src', 'sub');",
                "const c = p.join(root, 'src', 'charts', 'bar.ts');",
                "console.log(a, b, c);",
            ]) + "\n",
        )
        self.write(
            "apps/workspace/test/non-path-join.mjs",
            "\n".join([
                "// Bare resolve/join not imported from node:path or path must not match.",
                "const p = new Promise(resolve => resolve('src', 'x-config.json'));",
                "const s = ['src', 'x-config.json'].join('/');",
                "console.log(p, s);",
            ]) + "\n",
        )

        refs = module_map.suite_references(self.root)
        self.assertEqual(
            refs["mermaid.mjs"],
            {
                "apps/workspace/src/x-config.json",
                "apps/workspace/src/charts/bar.ts",
                "apps/workspace/src/rel.ts",
            },
        )
        self.assertEqual(
            refs["named-path.mjs"],
            {
                "apps/workspace/src/x-config.json",
                "apps/workspace/src/sub/index.ts",
                "apps/workspace/src/charts/bar.ts",
            },
        )
        self.assertEqual(refs["non-path-join.mjs"], set())


if __name__ == "__main__":
    unittest.main()
