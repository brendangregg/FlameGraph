# MySQL & MariaDB EXPLAIN Flame Graphs - Python
__version__ = "3.7.2"


def render_lesson(name: str) -> str:
    """Render a `teach` lesson by name. Lazy import avoids pulling teach/
    into every backend start that doesn't use it."""
    from .teach import render_lesson as _impl
    return _impl(name)
