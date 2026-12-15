"""Bindings of the MySQL Shell session guard after module cut A4.

The guard, the ClusterSet version check and their helpers live in
myflames/shell_guard.py; cluster and cluster_shell import the names back.
A patch on cluster.X or cluster_shell.X replaces only that module's binding,
while target_session_guard, reviewed_writes.plan_verdict and
reviewed_writes.session_guard read shell_guard's. Such a patch would leave
the guard untouched and the test passing for the wrong reason, so these
tests keep the bindings identical and fail on a patch that reaches only the
old module.
"""
import ast
import unittest
from pathlib import Path

from myflames import cluster, cluster_shell, shell_guard

OLD_MODULES = ('myflames.cluster', 'myflames.cluster_shell')
NEW_MODULE = 'myflames.shell_guard'
TEST_DIR = Path(__file__).resolve().parent


def shell_guard_names():
    """The top-level names shell_guard defines."""
    tree = ast.parse(Path(shell_guard.__file__).read_text(encoding='utf-8'))
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def _string(node):
    value = getattr(node, 'value', getattr(node, 's', None))
    return value if isinstance(value, str) else None


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return '.'.join(reversed(parts))


def _aliases(tree):
    """Local names bound to myflames modules by the file's imports."""
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == 'myflames':
            for alias in node.names:
                out[alias.asname or alias.name] = 'myflames.' + alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith('myflames.') and alias.asname:
                    out[alias.asname] = alias.name
    return out


def _module(node, aliases):
    """The myflames module an expression names, or None."""
    text = _string(node) or _dotted(node)
    if not text:
        return None
    head, _, rest = text.partition('.')
    if head in aliases:
        return aliases[head] + ('.' + rest if rest else '')
    return text if text.startswith('myflames.') else None


_MOCK_KEYWORDS = ('target', 'attribute', 'new', 'spec', 'create', 'spec_set',
                  'autospec', 'new_callable', 'unsafe', 'kwargs')
_FIXTURES = ('setUp', 'setUpClass', 'asyncSetUp')


def _argument(node, index, keyword):
    """A call's argument by position or by keyword."""
    if len(node.args) > index:
        return node.args[index]
    for kw in node.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _replaced(node, aliases):
    """The (module, name) pairs one call or assignment replaces on a
    myflames module."""
    found = set()
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Attribute):
                module = _module(target.value, aliases)
                if module:
                    found.add((module, target.attr))
        return found
    if not isinstance(node, ast.Call):
        return found
    func = _dotted(node.func) or ''
    if func == 'patch' or func.endswith('.patch'):
        target = _string(_argument(node, 0, 'target'))
        if target and '.' in target:
            found.add(tuple(target.rsplit('.', 1)))
    elif func.endswith('patch.object') or func == 'setattr':
        target, name = _argument(node, 0, 'target'), _string(_argument(node, 1, 'attribute'))
        module = _module(target, aliases) if target is not None else None
        if module and name:
            found.add((module, name))
    elif func.endswith('patch.multiple'):
        target = _argument(node, 0, 'target')
        module = _module(target, aliases) if target is not None else None
        if module:
            found.update((module, kw.arg) for kw in node.keywords
                         if kw.arg and kw.arg not in _MOCK_KEYWORDS)
    return found


def patch_scopes(source):
    """Map each scope of *source* to the (module, name) pairs replaced in it
    and the scopes whose replacements also apply there. A test function is
    its own scope (its decorators and nested code included); setUp-style
    fixtures and class decorators belong to the class; the rest of the file
    belongs to the module."""
    tree = ast.parse(source)
    aliases = _aliases(tree)
    scopes = {'module': set()}
    parents = {'module': ()}

    def visit(node, scope, class_scope):
        if isinstance(node, ast.ClassDef) and not scope.startswith('function'):
            key = 'class %s:%d' % (node.name, node.lineno)
            scopes[key], parents[key] = set(), (scope,) + parents[scope]
            for child in node.decorator_list + node.body:
                visit(child, key, key)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not scope.startswith('function'):
            if node.name in _FIXTURES and class_scope:
                key = class_scope
            else:
                key = 'function %s:%d' % (node.name, node.lineno)
                scopes[key], parents[key] = set(), (scope,) + parents[scope]
            for child in node.decorator_list + node.body:
                visit(child, key, class_scope)
            return
        scopes[scope].update(_replaced(node, aliases))
        for child in ast.iter_child_nodes(node):
            visit(child, scope, class_scope)

    for statement in tree.body:
        visit(statement, 'module', None)
    return scopes, parents


def patched_targets(source):
    """Every (module, name) pair *source* replaces, in any scope."""
    scopes, _ = patch_scopes(source)
    return set().union(*scopes.values())


def old_module_only(source, names):
    """'scope: module.name' for each shell_guard name replaced on an old
    module in a scope where neither that scope nor an enclosing one also
    replaces it on shell_guard."""
    scopes, parents = patch_scopes(source)
    problems = []
    for scope in sorted(scopes):
        covering = set().union(scopes[scope], *(scopes[p] for p in parents[scope]))
        for module, name in sorted(scopes[scope]):
            if module in OLD_MODULES and name in names and (NEW_MODULE, name) not in covering:
                problems.append('%s: %s.%s' % (scope, module, name))
    return problems


PACKAGE_DIR = Path(shell_guard.__file__).resolve().parent
_OLD_SHORT = {'cluster': 'myflames.cluster', 'cluster_shell': 'myflames.cluster_shell'}


def indirect_reads(source, names):
    """'line: module.name' for each shell_guard name *source* (a module of the
    package) reads through cluster or cluster_shell: an import of the name
    from either, or an attribute of either imported as a module. A patch on
    shell_guard, the one the tests above require, never reaches such a read."""
    tree = ast.parse(source)
    modules = {}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ''
            if node.level == 1:
                old = _OLD_SHORT.get(module)
                package = not module
            else:
                old = module if module in OLD_MODULES else None
                package = module == 'myflames'
            if old:
                found.extend('%d: %s.%s' % (node.lineno, old, alias.name)
                             for alias in node.names if alias.name in names)
            elif package:
                for alias in node.names:
                    if alias.name in _OLD_SHORT:
                        modules[alias.asname or alias.name] = _OLD_SHORT[alias.name]
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in OLD_MODULES and alias.asname:
                    modules[alias.asname] = alias.name
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute) or node.attr not in names:
            continue
        if isinstance(node.value, ast.Name) and node.value.id in modules:
            found.append('%d: %s.%s' % (node.lineno, modules[node.value.id], node.attr))
        elif _dotted(node.value) in OLD_MODULES:
            # The module by its full name (import myflames.cluster, or
            # import myflames), with no alias.
            found.append('%d: %s.%s' % (node.lineno, _dotted(node.value), node.attr))
    return sorted(found, key=lambda item: (int(item.split(':')[0]), item))


class ShellGuardBindingsTest(unittest.TestCase):

    def test_every_name_cluster_and_cluster_shell_share_with_shell_guard_is_its_object(self):
        names = shell_guard_names()
        shared = 0
        for module in (cluster, cluster_shell):
            for name in sorted(names):
                if hasattr(module, name):
                    shared += 1
                    with self.subTest(module=module.__name__, name=name):
                        self.assertIs(getattr(module, name), getattr(shell_guard, name))
        # cluster takes back its 8 moved names plus the router guideline
        # attributes and the digest pattern; cluster_shell keeps 7.
        self.assertGreaterEqual(shared, 17)

    def test_a_patch_on_shell_guard_reaches_the_verdict_and_the_guard(self):
        from unittest import mock
        from myflames import reviewed_writes
        statement = shell_guard._shell_check_clusterset(shell_guard.SHELL_MIN_VERSION)
        plan = {"action": "check_clusterset", "statements": [statement]}
        self.assertEqual(reviewed_writes.plan_verdict("cluster", plan)["kind"], "read")
        with mock.patch.object(shell_guard, "SHELL_MIN_VERSION", (8, 0, 0)):
            with self.assertRaises(ValueError):
                reviewed_writes.plan_verdict("cluster", plan)
        spy = mock.Mock(wraps=shell_guard.target_session_guard)
        with mock.patch.object(shell_guard, "target_session_guard", spy):
            try:
                reviewed_writes.session_guard({"via": "mysqlsh", "expect": {
                    "server_identity": {"server_uuid": "3e11fa47-71ca-11e1-9e33-c80aa9429562"}}})
            except (TypeError, ValueError, KeyError):
                pass
        self.assertEqual(spy.call_count, 1)

    def test_no_test_patches_a_shell_guard_name_only_on_its_old_module(self):
        names = shell_guard_names()
        problems = []
        for path in sorted(TEST_DIR.glob('*.py')):
            for problem in old_module_only(path.read_text(encoding='utf-8'), names):
                problems.append('%s %s is replaced without shell_guard, which the guard reads'
                                % (path.name, problem))
        self.assertEqual(problems, [])

    def test_the_scan_sees_every_way_a_test_replaces_a_name(self):
        source = '\n'.join((
            'from unittest import mock',
            'from myflames import cluster as C, cluster_shell',
            'import myflames.shell_guard as SG',
            "mock.patch('myflames.cluster._split_address')",
            'mock.patch.object(C, "SHELL_MIN_VERSION", (8, 0, 0))',
            "mock.patch.object(cluster_shell, 'py_literal', wraps=cluster_shell.py_literal)",
            "mock.patch.multiple('myflames.cluster_shell', target_session_guard=None)",
            "setattr(C, '_py', None)",
            'C._ADDRESS = None',
            'self.store = None',
            "mock.patch.object(SG, 'py_literal')",
            "mock.patch(target='myflames.cluster._clusterset_call', new=None)",
            "mock.patch.object(target=C, attribute='_clusterset_shell_version', new=None)",
            "mock.patch.object(cluster_shell, attribute='_instance_target')",
            "mock.patch.multiple(target='myflames.cluster', SHELL_CLUSTERSET_MIN_VERSION=(9,), autospec=True)",
        ))
        self.assertEqual(patched_targets(source), {
            ('myflames.cluster', '_split_address'), ('myflames.cluster', 'SHELL_MIN_VERSION'),
            ('myflames.cluster_shell', 'py_literal'), ('myflames.cluster_shell', 'target_session_guard'),
            ('myflames.cluster', '_py'), ('myflames.cluster', '_ADDRESS'),
            ('myflames.shell_guard', 'py_literal'),
            ('myflames.cluster', '_clusterset_call'), ('myflames.cluster', '_clusterset_shell_version'),
            ('myflames.cluster_shell', '_instance_target'), ('myflames.cluster', 'SHELL_CLUSTERSET_MIN_VERSION'),
        })

    def test_each_test_needs_its_own_shell_guard_patch(self):
        names = shell_guard_names()
        head = 'import unittest\nfrom unittest import mock\n'
        old = "mock.patch('myflames.cluster.SHELL_MIN_VERSION', (8, 0, 0))"
        new = "mock.patch('myflames.shell_guard.SHELL_MIN_VERSION', (8, 0, 0))"
        cases = (
            # One test patches only the old module, another only shell_guard.
            ("class T(unittest.TestCase):\n"
             "    def test_a(self):\n        %s\n"
             "    def test_b(self):\n        %s\n" % (old, new),
             ['function test_a:4: myflames.cluster.SHELL_MIN_VERSION']),
            # Both in the same test, including as stacked decorators.
            ("class T(unittest.TestCase):\n"
             "    def test_a(self):\n        %s\n        %s\n" % (old, new), []),
            ("class T(unittest.TestCase):\n"
             "    @%s\n    @%s\n    def test_a(self, *mocks):\n        pass\n" % (old, new), []),
            # setUp and class decorators cover every test of the class.
            ("class T(unittest.TestCase):\n"
             "    def setUp(self):\n        %s\n"
             "    def test_a(self):\n        %s\n" % (new, old), []),
            ("@%s\nclass T(unittest.TestCase):\n"
             "    def test_a(self):\n        %s\n" % (new, old), []),
            # A test's patch never covers its class or a sibling.
            ("@%s\nclass T(unittest.TestCase):\n"
             "    def test_a(self):\n        %s\n" % (old, new),
             ['class T:4: myflames.cluster.SHELL_MIN_VERSION']),
            # Module level covers the module.
            ("%s\n%s\n" % (old, new), []),
            ("%s\n" % old, ['module: myflames.cluster.SHELL_MIN_VERSION']),
        )
        for source, expected in cases:
            with self.subTest(source=source):
                self.assertEqual(old_module_only(head + source, names), expected)

    def test_no_module_reads_a_shell_guard_name_through_cluster_or_cluster_shell(self):
        names = shell_guard_names()
        problems = []
        for path in sorted(PACKAGE_DIR.rglob('*.py')):
            for problem in indirect_reads(path.read_text(encoding='utf-8'), names):
                problems.append('%s %s' % (path.relative_to(PACKAGE_DIR), problem))
        self.assertEqual(problems, [])

    def test_the_package_scan_sees_each_way_a_module_reads_a_name(self):
        names = shell_guard_names()
        source = '\n'.join((
            'from .cluster import CLUSTER_TAG, _split_address',
            'from .cluster_shell import ShellWriter, target_session_guard',
            'from myflames.cluster import SHELL_MIN_VERSION',
            'from . import cluster as c, cluster_shell',
            'import myflames.cluster_shell as CS',
            'c._ADDRESS.fullmatch(x)',
            'c.SHELL_CLUSTERSET_MIN_VERSION',
            'cluster_shell.py_literal(1)',
            'CS._instance_target',
            'c.join_address(a, b)',
            'from .shell_guard import _split_address, SHELL_CLUSTERSET_MIN_VERSION',
            'from . import shell_guard as sg',
            'sg._ADDRESS',
            'import myflames.cluster',
            'myflames.cluster._ADDRESS',
            'myflames.cluster_shell.target_session_guard(x)',
            'myflames.shell_guard._ADDRESS',
        ))
        self.assertEqual(indirect_reads(source, names), [
            '1: myflames.cluster._split_address',
            '2: myflames.cluster_shell.target_session_guard',
            '3: myflames.cluster.SHELL_MIN_VERSION',
            '6: myflames.cluster._ADDRESS',
            '7: myflames.cluster.SHELL_CLUSTERSET_MIN_VERSION',
            '8: myflames.cluster_shell.py_literal',
            '9: myflames.cluster_shell._instance_target',
            '15: myflames.cluster._ADDRESS',
            '16: myflames.cluster_shell.target_session_guard',
        ])

if __name__ == '__main__':
    unittest.main()
