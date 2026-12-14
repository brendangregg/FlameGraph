"""Record which myflames/ source files a Python process imports or executes.

Put this folder on PYTHONPATH and set MYFLAMES_IMPACT_OUT (a directory) and
MYFLAMES_IMPACT_LABEL (for example test/test_x.py). Each process writes a
"# label <label>" first line (with characters below 0x20, 0x7F, U+0085, U+2028
and U+2029 replaced by "?") when opening a new record file, then appends
version 2 lines ("e <path>" for function code objects with CO_NEWLOCALS;
"i <path>" for module and class bodies without CO_NEWLOCALS), at most once per
kind per process, to <dir>/<sanitized label>~<pid>.txt. Needs Python 3.12+
(sys.monitoring); anywhere else, or without the variables, it does nothing. It
never raises.
"""
import os
import stat
import sys

# inspect.CO_NEWLOCALS; hardcoded to avoid importing inspect at startup.
_CO_NEWLOCALS = 0x0002
_ALLOWED_LABEL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)
_UNSAFE_HEADER_CHARS = frozenset("\x7f\x85\u2028\u2029")
_OPEN_FLAGS = (
    os.O_WRONLY
    | os.O_APPEND
    | os.O_CREAT
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


def _header_label(label):
    """Return label safe for a single-line '# label <label>' header."""
    return "".join(
        "?" if (ord(ch) < 0x20 or ch in _UNSAFE_HEADER_CHARS) else ch
        for ch in label
    )


def _install():
    out = os.environ.get("MYFLAMES_IMPACT_OUT")
    label = os.environ.get("MYFLAMES_IMPACT_LABEL")
    if not out or not label or sys.version_info < (3, 12):
        return
    monitoring = sys.monitoring
    here = os.path.abspath(__file__)
    root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    roots = {root, os.path.realpath(root)}
    prefixes = tuple(sorted(os.path.join(r, "myflames") + os.sep for r in roots))
    safe_label = _header_label(label)
    name = "".join(
        ch if ch in _ALLOWED_LABEL_CHARS else "_"
        for ch in label.replace("/", "__")
    )
    state = {"pid": None, "handle": None, "e": set(), "i": set()}
    disable = monitoring.DISABLE

    def stop():
        monitoring.set_events(tool, 0)

    def record(kind, path):
        pid = os.getpid()
        if state["pid"] != pid:
            os.makedirs(out, exist_ok=True)
            record_path = os.path.join(out, "%s~%d.txt" % (name, pid))
            fd = os.open(record_path, _OPEN_FLAGS, 0o600)
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_nlink != 1
                    or (hasattr(os, "geteuid") and st.st_uid != os.geteuid())
                ):
                    raise OSError("refusing unsafe impact record path")
                handle = os.fdopen(
                    fd, "a", buffering=1, encoding="utf-8", errors="replace"
                )
            except Exception:
                os.close(fd)
                raise
            try:
                if st.st_size == 0:
                    handle.write("# label %s\n" % safe_label)
            except Exception:
                handle.close()
                raise
            state["handle"] = handle
            state["pid"] = pid
            state["e"] = set()
            state["i"] = set()
        seen = state[kind]
        for prefix in prefixes:
            if path.startswith(prefix):
                rel = "myflames/" + path[len(prefix):].replace(os.sep, "/")
                if rel not in seen:
                    seen.add(rel)
                    state["handle"].write("%s %s\n" % (kind, rel))
                return

    def on_start(code, offset):
        try:
            path = code.co_filename
            if "myflames" in path:
                if not path.startswith(prefixes) and (".." in path or not os.path.isabs(path)):
                    path = os.path.normpath(os.path.abspath(path))
                if path.startswith(prefixes):
                    record("e" if (code.co_flags & _CO_NEWLOCALS) else "i", path)
        except Exception:
            try:
                stop()
            except Exception:
                pass
        return disable

    tool = None
    for candidate in (monitoring.COVERAGE_ID, 2, 3, 4, 5):
        try:
            if monitoring.get_tool(candidate) is None:
                monitoring.use_tool_id(candidate, "myflames-impact")
                tool = candidate
                break
        except Exception:
            continue
    if tool is None:
        return
    monitoring.register_callback(tool, monitoring.events.PY_START, on_start)
    monitoring.set_events(tool, monitoring.events.PY_START)


try:
    _install()
except Exception:
    pass
