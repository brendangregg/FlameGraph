"""
Single-file HTML report for a myflames EXPLAIN plan.

This module is the main public entry point for ``myflames --output foo.html``.
It consumes the same sidecar payload that :mod:`myflames.output_sidecar`
produces, so the human-readable HTML and the machine-readable JSON never drift.

Design
------
The HTML is designed for three audiences at once (see
``.claude/skills/progressive-ux/SKILL.md``):

* **Newcomers** land on a plain-English summary and a single primary action
  above the fold. Jargon terms (``filesort``, ``BNL``, ``hash join``, …)
  get glossary-chip tooltips via ``<abbr title="…">`` — zero-JS, keyboard
  accessible, screen-reader friendly.
* **Senior DBAs** see all metrics and suggestions in dense sections below,
  with every SET/CREATE/ALTER statement in a selectable ``<pre>`` so they
  can paste into Slack or a ticket without OCR'ing the SVG.
* **AI agents and external tools** read the same data from a JSON-LD block
  embedded in ``<head>`` (identical schema to the standalone sidecar file).

The visualization SVG is embedded WITHOUT its internal info panel — the
HTML owns the panels, selectable and glossary-aware. A standalone SVG
(e.g. ``myflames --output foo.svg``) still carries its embedded panel so
it works on its own.
"""
import json
import os as _os
import re as _re

from .parser import (
    parse_explain,
    flatten_nodes,
    analyze_plan,
    format_sql,
    xml_escape,
)
from .glossary import (
    find_terms_in_text,
    lookup as glossary_lookup,
    generate_executive_summary,
)
from .output_sidecar import build_sidecar, _compute_plan_summary
from .teach import render_lesson
from .teach_hooks import build_teach_hooks, build_teach_index_maps
from .complexity_animation import render_complexity_animation_svg
from .server_info import detect_flavor


# ---------------------------------------------------------------------------
# SVG rendering (without info panel — the HTML owns the panels)
# ---------------------------------------------------------------------------

def _render_svg(root, view_type, width, title, unit, **kwargs):
    """Produce an SVG for a given view type with NO embedded info panel.

    We pass ``analysis=None`` to every renderer so the resulting SVG is a
    pure visualization — the HTML layer renders warnings / suggestions /
    environment as semantic HTML instead.
    """
    from .flamegraph import folded_to_svg, plan_folded
    from .output_bargraph import render_bargraph
    from .output_diagram import render_diagram
    from .output_tree import render_tree
    from .parser import (
        build_flame_entries, flatten_nodes as _flat,
        enhance_flame_titles, misestimate_marks,
    )

    teach_index_by_folded = kwargs.get("teach_index_by_folded") or {}

    if view_type == "bargraph":
        return render_bargraph(
            root, width=width, title=title,
            unit_display=unit, total_time=root["total_time"],
            analysis=None,
            teach_index_by_folded=teach_index_by_folded,
        )
    if view_type == "diagram":
        return render_diagram(
            root, width=width, title=title, unit_display=unit, analysis=None,
            teach_index_by_folded=teach_index_by_folded,
        )
    if view_type == "workbench":
        from .output_workbench import render_workbench
        return render_workbench(root, width=width, title=title,
                                teach_index_by_folded=teach_index_by_folded)
    if view_type == "tree":
        return render_tree(
            root, width=width, title=title, unit_display=unit, analysis=None,
            teach_index_by_folded=teach_index_by_folded,
        )

    # flamegraph (default)
    # Every plan frame has identity, including standalone fallback SVGs.
    # Labels remain display text and never decide which operator is marked.
    frame_labels = {"operator:" + n["node_id"]: n["folded_label"] for n in _flat(root)}
    frame_ids = {"operator:" + n["node_id"]: n["node_id"] for n in _flat(root)}
    entries = list(build_flame_entries(root, node_identity=True))
    # Whole microseconds per measured operator (flamegraph.flame_scale,
    # mirrored by charts/flamegraph.ts).
    folded_text, flame_unit = plan_folded(entries, root["total_time"],
                                          keep_root=not kwargs.get("node_identity"))
    if not folded_text.strip():
        return ""
    _complexity_by_folded = {}
    _family_by_folded = {}
    for _n in _flat(root):
        _det = _n.get("details") or {}
        _c = _det.get("complexity")
        if isinstance(_c, dict) and _c.get("big_o"):
            _complexity_by_folded.setdefault(_n.get("folded_label") or "", _c)
        # V1: per-frame operator family for categorical coloring.
        _folded = _n.get("folded_label") or ""
        if _folded:
            from .parser import operator_family
            _family_by_folded.setdefault(_folded, operator_family(_det))
    svg = folded_to_svg(
        folded_text, title=title, width=width,
        height=kwargs.get("frame_height", 32),
        countname=flame_unit,
        inverted=kwargs.get("inverted", False),
        colors=kwargs.get("colors", "hot"),
        teach_index_by_folded=teach_index_by_folded,
        complexity_by_folded=_complexity_by_folded or None,
        family_by_folded=_family_by_folded or None,
        frame_labels=frame_labels or None,
        frame_ids=frame_ids or None,
        marks=misestimate_marks(root),
    )
    # Enhance tooltips with each frame's own operator details (frames carry
    # data-node-id here, so the lookup is exact).
    return enhance_flame_titles(svg, root)


# ---------------------------------------------------------------------------
# Glossary-aware text rendering
# ---------------------------------------------------------------------------

#: Glossary-key → teach-lesson key. Only entries that have a matching
#: lesson under myflames/teach/*_family/ are listed. Missing keys mean
#: "no Learn→ bridge for this chip" — clicking the chip still jumps to
#: the glossary definition via the #gloss-{key} anchor (U3) but no
#: "Learn →" sibling button is added (U4).
_GLOSSARY_TO_LESSON = {
    "hash_join": "hash",
    "block_nested_loop": "bnl",
    "batched_key_access": "bka_join",
    "nested_loop": "nested_loop",
    "index_condition_pushdown": "icp",
    "rowid_filter": "rowid_filter",
    "skip_scan": "skip_scan",
    "index_merge": "index_merge",
    "semijoin": "semijoin_weedout",
    "full_scan": "full_scan",
    "btree": "btree",
    "unique_lookup": "unique_lookup",
    "non_unique_lookup": "non_unique_lookup",
    "filesort": "filesort",
    "derived_table": "derived_table",
    "temp_table": "tmp",
}


def _chipify(text):
    """Return *text* HTML-escaped, with jargon terms wrapped in a glossary
    chip. Slice 4 / U3 + U4.

    Chips are now anchor links (``<a href="#gloss-{key}">``) pointing at
    the glossary-aside entry for that term. When the user clicks a chip
    the browser scrolls + fires ``:target``, which the CSS highlights
    and which a tiny inline script uses to auto-expand the collapsed
    glossary ``<details>``.

    When a glossary key also has a matching teach lesson, a sibling
    "Learn →" link with ``data-teach-key`` is emitted after the chip
    (U4). The attribute lets the existing teach bridge route the click;
    as a graceful fallback the ``href`` points at ``./teach/{lesson}.html``
    for users who unpack myflames outputs next to a rendered lesson
    tree.

    Tooltip text (``<abbr title>``) is preserved via an inner ``<abbr>``
    nested inside the anchor so zero-JS hover tooltips still work.
    """
    if not text:
        return ""
    hits = find_terms_in_text(text)
    if not hits:
        return xml_escape(text)
    out = []
    cursor = 0
    for h in hits:
        if h["start"] > cursor:
            out.append(xml_escape(text[cursor:h["start"]]))
        key = h["key"]
        entry = glossary_lookup(key)
        tooltip = (entry or {}).get("short", "")
        out.append(
            '<a class="glossary-chip" href="#gloss-{key}"'
            ' data-gloss-key="{key}">'
            '<abbr title="{tip}">{surface}</abbr></a>'.format(
                key=xml_escape(key),
                tip=xml_escape(tooltip),
                surface=xml_escape(h["term"]),
            )
        )
        lesson = _GLOSSARY_TO_LESSON.get(key)
        if lesson:
            out.append(
                '<a class="learn-more" href="./teach/{lesson}.html"'
                ' data-teach-key="{lesson}"'
                ' aria-label="Open teach lesson for {surface}">'
                'Learn&nbsp;→</a>'.format(
                    lesson=xml_escape(lesson),
                    surface=xml_escape(h["term"]),
                )
            )
        cursor = h["end"]
    if cursor < len(text):
        out.append(xml_escape(text[cursor:]))
    return "".join(out)


def _is_sql_action(text):
    """True if *text* looks like an executable SET / DDL / CALL statement.

    Used to decide whether a suggestion action should render as a selectable
    ``<pre><code>`` (copy-paste target) vs regular prose.
    """
    if not text:
        return False
    head = text.strip().upper().split()[0] if text.strip() else ""
    return head in {
        "SET", "CREATE", "ALTER", "DROP", "CALL", "GRANT", "REVOKE",
        "ANALYZE", "OPTIMIZE", "RENAME", "TRUNCATE",
    }


def _sanitize_for_jsonld(payload):
    """Escape characters that would break a ``<script>`` block.

    JSON itself is already valid inside ``<script>`` tags except when the
    literal string ``</`` appears (which would terminate the script early).
    We also escape ``>``, ``&`` and the U+2028/U+2029 line separators so the
    serialized payload never carries markup or script-breaking characters,
    and ``<!--`` / ``-->`` defensively.
    """
    s = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False)
    s = (s.replace("&", "\\u0026")
          .replace("<", "\\u003c")
          .replace(">", "\\u003e")
          .replace("\u2028", "\\u2028")
          .replace("\u2029", "\\u2029"))
    return s


def _format_time(ms):
    if ms is None:
        return "-"
    if ms >= 1000:
        return "{:.2f} s".format(ms / 1000)
    if ms >= 1:
        return "{:.2f} ms".format(ms)
    if ms > 0:
        return "{:.0f} µs".format(ms * 1000)
    return "-"


def _format_rows(n):
    n = int(n or 0)
    if n >= 1_000_000:
        return "{:.2f}M".format(n / 1_000_000)
    if n >= 1_000:
        return "{:.2f}K".format(n / 1_000)
    return "{:,}".format(n)


# ---------------------------------------------------------------------------
# Section builders
# ---------------------------------------------------------------------------

def _render_exec_summary(sidecar):
    """Top strip: executive summary + quick stats grid.

    The text is the canonical sentence from glossary.generate_executive_summary
    and must match what the sidecar carries — no re-derivation, no drift.
    """
    ps = sidecar["plan_summary"]
    parts = ['<section class="exec-summary" aria-labelledby="exec-heading">']
    parts.append('  <h2 id="exec-heading" class="visually-hidden">Summary</h2>')
    parts.append('  <p class="exec-text">{}</p>'.format(_chipify(sidecar["executive_summary"])))
    parts.append('  <dl class="quick-stats">')
    # A null measurement (the plan does not carry it) reads "Not measured".
    def _measured(value, fmt):
        return "Not measured" if value is None else fmt(value)
    parts.append(
        '    <div><dt>Total time</dt><dd>{}</dd></div>'.format(
            xml_escape(_measured(ps["total_time_ms"], _format_time))
        )
    )
    parts.append(
        '    <div><dt>Rows returned</dt><dd>{}</dd></div>'.format(
            xml_escape(_measured(ps["rows_sent"], _format_rows))
        )
    )
    parts.append(
        '    <div><dt>Rows examined</dt><dd>{}</dd></div>'.format(
            xml_escape(_measured(ps["rows_examined_estimate"], _format_rows))
        )
    )
    parts.append(
        '    <div><dt>Operators</dt><dd>{}</dd></div>'.format(ps["operator_count"])
    )
    parts.append('  </dl>')
    parts.append('</section>')
    return "\n".join(parts)


#: Category-level fallback *why* strings. Used by :func:`_render_primary_action`
#: when the advisor emits a suggestion without a ``why`` field. This is Slice 4
#: U1: the "Fix first" card must always carry a rationale or the newcomer just
#: sees a bare imperative with no path to understand it.
_WHY_BY_CATEGORY = {
    "index": (
        "An index turns a full-table scan into a direct lookup: MySQL "
        "jumps straight to the matching rows instead of reading every row "
        "and discarding the ones that don't match. For joins, the benefit "
        "compounds: a nested loop over N outer rows that had to scan the "
        "inner table becomes N fast lookups."
    ),
    "tuning_variable": (
        "The knob being recommended controls how much memory a specific "
        "step of the plan gets to use. Too little memory forces the step "
        "to spill to disk, which is typically 10–100× slower than the "
        "in-memory version. Raising the variable lets the work stay in "
        "RAM."
    ),
    "optimizer_switch": (
        "optimizer_switch flags steer which execution strategies the "
        "planner is allowed to pick. Flipping one changes the *plan*, "
        "not the data, so you can try the change in a session and roll "
        "back instantly if it doesn't help."
    ),
    "engine": (
        "InnoDB is the storage engine every other piece of modern MySQL "
        "tuning assumes: row-level locking, the buffer pool, MVCC, "
        "transactions, and crash recovery are all InnoDB-only. Non-InnoDB "
        "engines make most of the advice in this report inapplicable."
    ),
    "durability": (
        "Durability settings control what you lose on a crash. The "
        "default (=1) fsyncs on every commit so no committed "
        "transaction is ever lost. Relaxed values trade durability for "
        "write throughput; only accept the trade if the data is "
        "genuinely reproducible."
    ),
    "rewrite": (
        "Rewriting the query changes the shape the optimizer sees. A "
        "non-sargable predicate (a function applied to a column in WHERE "
        "or ON) can't use an index; moving the function to the constant "
        "side lets the index apply."
    ),
}


def _why_fallback(suggestion):
    """Return a non-empty `why` for the primary-action card.

    Preference order: the advisor's explicit `why` → a category-keyed
    fallback → a generic last-resort line. This guarantees the
    "Why does this help?" details block is never empty (Slice 4 / U1).
    """
    why = (suggestion.get("why") or "").strip()
    if why:
        return why
    cat = (suggestion.get("category") or "").strip().lower()
    if cat in _WHY_BY_CATEGORY:
        return _WHY_BY_CATEGORY[cat]
    return (
        "This recommendation follows the pattern the advisor matched "
        "in your plan. Expand the full suggestion below to see the "
        "detailed reasoning behind it."
    )


def _render_all_clear_card():
    """The reassuring counterpart to the "Fix first" card: shown when a plan
    has no findings at all. A first-time reader needs "nothing to fix" stated
    as a real, positive result — a blank space reads as a broken page, not as
    good news. (Progressive-disclosure principle: if nothing is urgent, say so.)
    """
    return "\n".join([
        '<section class="primary-action sev-info all-clear" aria-labelledby="primary-heading" role="region">',
        '  <header class="primary-action-header">',
        '    <span class="badge badge-info">All clear</span>',
        '    <h2 id="primary-heading">No blocking issues found</h2>',
        '  </header>',
        '  <p class="action-text">myflames found nothing to fix in this plan. It looks healthy.</p>',
        '</section>',
    ])


def _render_primary_action(sidecar):
    """The single "Fix first" card above the fold.

    Uses ``sidecar.primary_action.ref`` to dereference the picked suggestion.
    When there's no suggestion to promote, show the "All clear" card if the plan
    is genuinely clean (no warnings either), otherwise render nothing — never a
    false "all clear" while unaddressed warnings remain.
    """
    ref = (sidecar.get("primary_action") or {}).get("ref") or ""
    m = _re.match(r"suggestions\[(\d+)\]", ref)
    if not m:
        from .findings import build_findings
        if not build_findings(sidecar):
            return _render_all_clear_card()
        return ""
    idx = int(m.group(1))
    suggestions = sidecar.get("suggestions") or []
    if idx >= len(suggestions):
        return ""
    s = suggestions[idx]
    sev = s.get("severity", "medium")
    action = s.get("action", "")
    # Slice 4 / U1: every primary action must carry a why — backstop
    # category-level suggestions where the advisor left it empty.
    why = _why_fallback(s)

    parts = [
        '<section class="primary-action sev-{}" aria-labelledby="primary-heading" role="region">'.format(
            xml_escape(sev)
        ),
        '  <header class="primary-action-header">',
        '    <span class="badge badge-{}">Fix first</span>'.format(xml_escape(sev)),
        '    <h2 id="primary-heading">Primary recommendation</h2>',
        '  </header>',
    ]
    if _is_sql_action(action):
        parts.append('  <pre class="sql-action"><code>{}</code></pre>'.format(xml_escape(action)))
    else:
        parts.append('  <p class="action-text">{}</p>'.format(_chipify(action)))

    # Slice 4 / U2: concrete CREATE INDEX DDL. When the primary
    # suggestion's category is "index", surface the matching
    # `index_suggestions[].ddl` — a DBA can paste it into a ticket, and
    # a newcomer sees an actionable statement instead of "add an index
    # on the filter columns". Collapsed <details> keeps vertical
    # rhythm of the card; a "Copy" button is cheap to add (delegated
    # to the main report JS which already handles exports).
    category = (s.get("category") or "").strip().lower()
    idx_hints = sidecar.get("index_suggestions") or []
    if category == "index" and idx_hints:
        # Render all candidate DDLs; the advisor emits at most a handful.
        ddl_block = "\n".join(
            h.get("ddl", "") for h in idx_hints if h.get("ddl")
        ).strip()
        if ddl_block:
            parts.append('  <details class="ddl-candidate" open>')
            parts.append('    <summary>Candidate DDL (copy &amp; run)</summary>')
            parts.append(
                '    <pre class="sql-action"><code>{}</code></pre>'.format(
                    xml_escape(ddl_block)
                )
            )
            parts.append('  </details>')

    if why:
        parts.append('  <details class="why-details" open>')
        parts.append('    <summary>Why does this help?</summary>')
        parts.append('    <p>{}</p>'.format(_chipify(why)))
        parts.append('  </details>')
    parts.append('</section>')
    return "\n".join(parts)


def _render_query_card(sidecar):
    query = sidecar.get("query") or {}
    beautified = query.get("beautified") or query.get("raw") or ""
    if not beautified:
        return ""
    return (
        '<section class="query-card" aria-labelledby="query-heading">\n'
        '  <h2 id="query-heading">SQL</h2>\n'
        '  <pre class="sql-text"><code>{}</code></pre>\n'
        '</section>'
    ).format(xml_escape(beautified))


#: Report views drawn by the myflames-charts.js bundle. ``diagram`` is the
#: Visual Explain alias.
REPORT_CHART_VIEWS = ("flamegraph", "bargraph", "tree", "workbench", "diagram")


def _render_chart_embed(root, view_type, width, title, teach_index_by_folded,
                        analysis, kwargs):
    """Mount + chart data + inlined bundle for the report's chart panel.

    The teach bridge in ``output_html_report.js`` keeps working because each
    operator element carries ``data-teach-index``; ``exportSVG`` still reads
    the first ``#chart-panel svg``, which is the chart's own self-styled SVG.
    The mount's ``<noscript>`` note points at the static ``-o plan.svg``.
    """
    from .chart_assets import chart_embed
    from .chart_data import build_chart_data
    data = build_chart_data(root, title=title,
                            teach_index_by_folded=teach_index_by_folded,
                            analysis=analysis)
    options = None
    if view_type == "flamegraph":
        options = {"frame_height": int(kwargs.get("frame_height") or 32),
                   "inverted": bool(kwargs.get("inverted"))}
    view = "workbench" if view_type == "diagram" else view_type
    return chart_embed(data, view, width=width, options=options)


def _render_viz_card(svg_embed, view_type):
    return (
        '<section class="viz-card" aria-labelledby="viz-heading">\n'
        '  <h2 id="viz-heading">Execution plan ({})</h2>\n'
        '  <div class="teach-cta-row">\n'
        '    <p id="teach-cta-hint" class="teach-cta-hint">Click a plan operator to inspect details.</p>\n'
        '    <button id="open-teach-btn" class="teach-cta-btn" type="button" hidden>Learn This Operator</button>\n'
        '  </div>\n'
        '  <div class="chart-panel" id="chart-panel">\n{}\n  </div>\n'
        '</section>'
    ).format(xml_escape(view_type), svg_embed)


def _render_teach_templates(sidecar):
    hooks = sidecar.get("teach_hooks") or []
    lessons = []
    seen = set()
    for hook in hooks:
        lesson = (hook.get("lesson") or "").strip()
        if not lesson or lesson in seen:
            continue
        seen.add(lesson)
        lessons.append(lesson)
    if not lessons:
        return ""
    parts = ['<section class="teach-assets" aria-hidden="true">']
    for lesson in lessons:
        try:
            html = render_lesson(lesson)
        except Exception:
            continue
        parts.append(
            '<template id="teach-tpl-{}" data-lesson="{}">{}</template>'.format(
                xml_escape(lesson), xml_escape(lesson), html
            )
        )
    parts.append("</section>")
    parts.append(
        '<dialog id="teach-dialog" class="teach-dialog" aria-modal="true" aria-labelledby="teach-dialog-title">'
        '<div class="teach-dialog-shell">'
        '<header class="teach-dialog-header">'
        '<div class="teach-dialog-titles">'
        '<h2 id="teach-dialog-title">Teach: Operator deep dive</h2>'
        '<p id="teach-dialog-subtitle"></p>'
        '</div>'
        '<button id="teach-dialog-close" type="button" aria-label="Close teach panel">Close</button>'
        '</header>'
        '<div class="teach-dialog-body">'
        '<iframe id="teach-dialog-frame" title="Teach lesson" sandbox="allow-scripts"></iframe>'
        '</div>'
        '</div>'
        '</dialog>'
    )
    return "\n".join(parts)


def _build_complexity_lookup(sidecar):
    """Build a folded_label → complexity dict from the sidecar's
    ``operator_complexities`` array. Used by the teach-bridge JS to
    populate the complexity panel when a specific operator is opened."""
    out = {}
    for entry in sidecar.get("operator_complexities") or []:
        folded = (entry.get("folded_label") or "").strip()
        c = entry.get("complexity") or {}
        if folded and isinstance(c, dict) and c.get("big_o"):
            out.setdefault(folded, {
                "big_o": c.get("big_o", ""),
                "short": c.get("short", ""),
                "severity": c.get("severity", "medium"),
                "rationale": c.get("rationale", ""),
                "confidence": c.get("confidence", "exact"),
                "kind": _classify_for_js(c.get("big_o", "")),
            })
    return out


def _kind_to_placeholder_big_o(kind):
    """Placeholder formula used when pre-rendering a chart variant for a
    specific curve-kind — picks the one string that triggers the
    classifier inside ``render_complexity_animation_svg`` so the right
    curve is highlighted (and the corner badge is drawn with a sensible
    default text, though the real text is rewritten client-side)."""
    return {
        "const": "O(1)",
        "log":   "O(log n)",
        "linear":"O(n)",
        "nlogn": "O(n log n)",
        "quad":  "O(n²)",
        "exp":   "O(2ⁿ)",
    }.get(kind, "")


def _classify_for_js(big_o):
    """Return the curve-kind key (``'const'|'log'|'linear'|'nlogn'|'quad'|'exp'``)
    that matches ``big_o``, so the JS can toggle the right highlight class."""
    s = (big_o or "").lower()
    if "2" in s and ("^" in s or "ⁿ" in s or "2^" in s):
        return "exp"
    # order matters — check the more specific patterns first
    if "n²" in s or "n^2" in s or "n * n" in s or "n · m" in s or "n×m" in s:
        return "quad"
    if "n log n" in s or "n·log" in s or "n * log" in s or "nlog" in s or "n · log m" in s or "n log m" in s:
        return "nlogn"
    if "log n" in s or "log m" in s or "log k" in s:
        return "log"
    if "o(1)" in s:
        return "const"
    if "o(n" in s or "+ m" in s or "n+m" in s:
        return "linear"
    return ""


def _render_warnings(sidecar):
    warnings = sidecar.get("warnings") or []
    if not warnings:
        return ""
    parts = [
        '<section class="warnings-section" aria-labelledby="warn-heading">',
        '  <h2 id="warn-heading">Warnings <span class="count">({})</span></h2>'.format(len(warnings)),
        '  <ol class="warning-list">',
    ]
    for w in warnings:
        sev = w.get("severity", "warn")
        labels = w.get("node_labels") or []
        labels_html = ""
        if labels:
            chips = " ".join(
                '<code class="node-label">{}</code>'.format(xml_escape(l))
                for l in labels[:4]
            )
            labels_html = '<p class="where">Labeled: {}</p>'.format(chips)
        parts.append(
            '    <li class="warning sev-{}">\n'
            '      <span class="badge badge-{}">{}</span>\n'
            '      <p class="text">{}</p>\n'
            '      {}\n'
            '    </li>'.format(
                xml_escape(sev), xml_escape(sev),
                xml_escape(sev.upper()),
                _chipify(w.get("text", "")),
                labels_html,
            )
        )
    parts.append('  </ol>')
    parts.append('</section>')
    return "\n".join(parts)


def _render_suggestions(sidecar):
    suggestions = sidecar.get("suggestions") or []
    if not suggestions:
        return ""
    parts = [
        '<section class="suggestions-section" aria-labelledby="sug-heading">',
        '  <h2 id="sug-heading">Suggestions <span class="count">({})</span></h2>'.format(len(suggestions)),
        '  <ol class="suggestion-list">',
    ]
    for s in suggestions:
        sev = s.get("severity", "low")
        action = s.get("action", "")
        why = s.get("why", "")
        if _is_sql_action(action):
            action_block = (
                '<pre class="sql-action"><code>{}</code></pre>'.format(xml_escape(action))
            )
        else:
            action_block = (
                '<p class="action-text">{}</p>'.format(_chipify(action))
            )
        why_block = ""
        if why:
            why_block = (
                '<details class="why-details">\n'
                '        <summary>Why?</summary>\n'
                '        <p>{}</p>\n'
                '      </details>'.format(_chipify(why))
            )
        parts.append(
            '    <li class="suggestion sev-{}">\n'
            '      <span class="badge badge-{}">{}</span>\n'
            '      {}\n'
            '      {}\n'
            '    </li>'.format(
                xml_escape(sev), xml_escape(sev),
                xml_escape(sev.upper()),
                action_block, why_block,
            )
        )
    parts.append('  </ol>')
    parts.append('</section>')
    return "\n".join(parts)


#: Session variables that hold byte values. We humanize these
#: ("134217728" → "128 MB") with the raw count preserved in the
#: ``title`` tooltip so power users can still see the exact bytes.
_BYTE_VARIABLES = frozenset({
    "innodb_buffer_pool_size",
    "innodb_log_file_size",
    "innodb_log_buffer_size",
    "sort_buffer_size",
    "join_buffer_size",
    "read_buffer_size",
    "read_rnd_buffer_size",
    "tmp_table_size",
    "max_heap_table_size",
    "key_buffer_size",
    "query_cache_size",
    "max_allowed_packet",
    "binlog_cache_size",
    "thread_stack",
})


def _humanize_bytes(n):
    """Format *n* bytes as a short human string (``128 MB``, ``1.5 GB``).

    Mirrors :func:`myflames.advisor._human_bytes` but kept local so
    the report module has zero advisor coupling. Returns the input
    unchanged when it isn't an integer-looking value.
    """
    try:
        v = float(n)
    except (TypeError, ValueError):
        return str(n)
    if v < 1:
        return str(n)
    units = ("B", "KB", "MB", "GB", "TB")
    i = 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024
        i += 1
    if i == 0:
        return "{:.0f} {}".format(v, units[i])
    return "{:.1f} {}".format(v, units[i])


def _render_environment(sidecar):
    """Collapsed ``<details>`` containing every collected artifact.

    Only rendered when the advisor actually ran — file-mode reports have
    no collected data and this section is skipped entirely (so newcomers
    don't see an empty expandable).

    Polish pass (user request 2026-04-24):
      * Byte-sized variables auto-humanized (134217728 → "128 MB"),
        with raw bytes in the tooltip.
      * optimizer_switch, which is a ~30-flag wall of text, becomes
        an expandable chip list — the report doesn't shove the whole
        string at the reader by default.
      * The Tables card MERGES the previous "Table stats" + "Schema"
        cards into one expandable per-table accordion. Click a table
        name and it animates open to reveal columns + indexes inline.
      * Sizes use thousands separators + human-byte suffix.
    """
    collected = sidecar.get("collected") or {}
    if not collected:
        return ""
    parts = [
        '<details class="env-section">',
        '  <summary><h2>Collected environment</h2></summary>',
        '  <div class="env-grid">',
    ]
    variables = collected.get("variables") or {}
    if variables:
        SHOW = (
            "version", "innodb_buffer_pool_size", "sort_buffer_size",
            "join_buffer_size", "tmp_table_size", "max_heap_table_size",
            "innodb_flush_log_at_trx_commit", "optimizer_switch",
        )
        parts.append('    <div class="env-card">')
        parts.append('      <h3>Session variables</h3>')
        parts.append('      <table class="kv-table">')
        for name in SHOW:
            if name not in variables or not variables[name]:
                continue
            raw = str(variables[name])
            if name == "optimizer_switch":
                # 30+ flags — present as a click-to-expand chip list
                # so the panel doesn't get dominated by one giant
                # comma-separated string.
                flags = [f.strip() for f in raw.split(",") if f.strip()]
                chip_html = "".join(
                    '<span class="opt-chip {state}">{name}</span>'.format(
                        state="opt-on" if "=on" in f else "opt-off",
                        name=xml_escape(f),
                    ) for f in flags
                )
                parts.append(
                    '        <tr><th>{name}</th><td>'
                    '<details class="opt-switch-details">'
                    '<summary>{n} flags <span class="muted">(click to expand)</span></summary>'
                    '<div class="opt-chips">{chips}</div>'
                    '</details></td></tr>'.format(
                        name=xml_escape(name),
                        n=len(flags),
                        chips=chip_html,
                    )
                )
            elif name in _BYTE_VARIABLES:
                pretty = _humanize_bytes(raw)
                parts.append(
                    '        <tr><th>{name}</th>'
                    '<td><code class="byte-val" title="{raw} bytes">{pretty}</code></td></tr>'
                    .format(name=xml_escape(name),
                            raw=xml_escape(raw),
                            pretty=xml_escape(pretty))
                )
            else:
                parts.append(
                    '        <tr><th>{}</th><td><code>{}</code></td></tr>'.format(
                        xml_escape(name), xml_escape(raw),
                    )
                )
        parts.append('      </table>')
        parts.append('    </div>')

    stats = collected.get("stats") or {}
    schema = collected.get("schema") or {}
    # Merge stats + schema into one accordion per table. Falls back
    # gracefully when only one of the two is populated.
    table_names = sorted(set(stats.keys()) | set(schema.keys()))
    if table_names:
        parts.append('    <div class="env-card env-card-wide">')
        parts.append(
            '      <h3>Tables <span class="muted">'
            '(click a name to expand)</span></h3>'
        )
        parts.append('      <div class="tables-accordion">')
        for name in table_names:
            row = stats.get(name) or {}
            schm = schema.get(name) or {}
            n_rows = int(row.get("table_rows") or 0)
            data_b = int(row.get("data_length") or 0)
            idx_b = int(row.get("index_length") or 0)
            cols = schm.get("columns") or []
            idxs = schm.get("indexes") or []
            # Header row — always visible. Click toggles details.
            parts.append('        <details class="table-details">')
            parts.append(
                '          <summary class="table-row">'
                '<span class="table-toggle" aria-hidden="true">▸</span>'
                '<span class="table-name">{name}</span>'
                '<span class="table-meta">'
                '<span class="meta-pair"><span class="meta-label">rows</span>'
                '<span class="meta-value">{rows}</span></span>'
                '<span class="meta-pair"><span class="meta-label">data</span>'
                '<span class="meta-value" title="{data_raw} bytes">{data_h}</span></span>'
                '<span class="meta-pair"><span class="meta-label">indexes</span>'
                '<span class="meta-value" title="{idx_raw} bytes">{idx_h}</span></span>'
                '</span></summary>'.format(
                    name=xml_escape(str(name)),
                    rows="{:,}".format(n_rows),
                    data_h=xml_escape(_humanize_bytes(data_b)),
                    data_raw="{:,}".format(data_b),
                    idx_h=xml_escape(_humanize_bytes(idx_b)),
                    idx_raw="{:,}".format(idx_b),
                )
            )
            parts.append('          <div class="table-body">')
            if cols:
                parts.append('            <div class="cols-block">')
                parts.append('              <h4>Columns ({})</h4>'.format(len(cols)))
                parts.append('              <ul class="col-list">')
                for c in cols:
                    cname = c.get("name") or ""
                    ctype = c.get("type") or ""
                    nullable = c.get("nullable")
                    null_tag = (
                        ' <span class="col-null">NULL</span>'
                        if nullable in (True, "YES", 1) else ""
                    )
                    parts.append(
                        '                <li><code class="col-name">{n}</code>'
                        ' <code class="col-type">{t}</code>{nl}</li>'.format(
                            n=xml_escape(cname), t=xml_escape(ctype),
                            nl=null_tag,
                        )
                    )
                parts.append('              </ul>')
                parts.append('            </div>')
            if idxs:
                parts.append('            <div class="idx-block">')
                parts.append('              <h4>Indexes ({})</h4>'.format(len(idxs)))
                parts.append('              <ul class="idx-list">')
                for ix in idxs:
                    ixn = ix.get("name") or "(unnamed)"
                    ixcols = ix.get("columns") or []
                    is_pk = ixn.upper() == "PRIMARY"
                    is_uniq = ix.get("unique") in (True, 1, "YES")
                    badge = (
                        '<span class="idx-badge idx-pk">PK</span>' if is_pk else
                        '<span class="idx-badge idx-uniq">UNIQUE</span>' if is_uniq else
                        '<span class="idx-badge idx-norm">INDEX</span>'
                    )
                    parts.append(
                        '                <li>{badge} <code class="idx-name">{n}</code>'
                        ' <span class="idx-cols">({cols})</span></li>'.format(
                            badge=badge,
                            n=xml_escape(ixn),
                            cols=xml_escape(", ".join(str(c) for c in ixcols)),
                        )
                    )
                parts.append('              </ul>')
                parts.append('            </div>')
            if not cols and not idxs:
                parts.append(
                    '            <p class="muted">'
                    'No SHOW CREATE TABLE data was collected for this table.'
                    '</p>'
                )
            parts.append('          </div>')
            parts.append('        </details>')
        parts.append('      </div>')
        parts.append('    </div>')

    parts.append('  </div>')
    parts.append('</details>')
    return "\n".join(parts)


def _render_glossary_aside(sidecar):
    """Collect every glossary entry referenced by the visible text and
    emit them as a final ``<aside>`` block for keyboard/screen-reader users
    who can't hover the inline ``<abbr>`` tooltips.
    """
    referenced = set()
    # Scan every text field we'll render on the page.
    fields = [sidecar.get("executive_summary") or ""]
    for w in sidecar.get("warnings") or []:
        fields.append(w.get("text", ""))
    for s in sidecar.get("suggestions") or []:
        fields.append(s.get("action", ""))
        fields.append(s.get("why", ""))
    for sw in sidecar.get("optimizer_switches") or []:
        fields.append(sw.get("explanation", ""))
    for text in fields:
        for hit in find_terms_in_text(text):
            referenced.add(hit["key"])
    if not referenced:
        return ""
    parts = [
        '<aside class="glossary-aside" aria-labelledby="glossary-heading">',
        '  <details>',
        '    <summary><h2 id="glossary-heading">Glossary ({} terms)</h2></summary>'.format(
            len(referenced)
        ),
        '    <dl class="glossary-list">',
    ]
    for key in sorted(referenced):
        entry = glossary_lookup(key)
        if not entry:
            continue
        canonical = key.replace("_", " ")
        # Slice 4 / U3: id="gloss-{key}" turns each entry into a jump
        # target. The chip's href="#gloss-{key}" lands the reader here
        # and :target CSS highlights the item + auto-opens the wrapper
        # <details>.
        parts.append(
            '      <div class="glossary-item" id="gloss-{}"'
            ' tabindex="-1">'.format(xml_escape(key))
        )
        parts.append('        <dt><code>{}</code></dt>'.format(xml_escape(canonical)))
        parts.append('        <dd class="newcomer">{}</dd>'.format(xml_escape(entry.get("newcomer", ""))))
        parts.append('        <dd class="technical">{}</dd>'.format(xml_escape(entry.get("technical", ""))))
        parts.append('      </div>')
    parts.append('    </dl>')
    parts.append('  </details>')
    parts.append('</aside>')
    return "\n".join(parts)


def _render_myteach_section(sidecar):
    """Centralized myteach link section — below the glossary aside.

    Surfaces a link to the algorithm catalog hub (``./teach/index.html``
    by convention) and lists the specific lessons that apply to the
    jargon actually present in *this* report, so a curious reader
    doesn't have to scan the full catalog. User request: "I want to
    have centralized space for myteach where we will add everything
    related to this" — this section is the anchor.
    """
    # Figure out which lessons are relevant to this plan. Reuse the
    # same find_terms_in_text pass used by the glossary aside.
    referenced_keys = set()
    fields = [sidecar.get("executive_summary") or ""]
    for w in sidecar.get("warnings") or []:
        fields.append(w.get("text", ""))
    for s in sidecar.get("suggestions") or []:
        fields.append(s.get("action", ""))
        fields.append(s.get("why", ""))
    for sw in sidecar.get("optimizer_switches") or []:
        fields.append(sw.get("explanation", ""))
    for text in fields:
        for hit in find_terms_in_text(text):
            referenced_keys.add(hit["key"])

    # Map glossary keys → teach lesson slugs (same table the U4 chip
    # bridge uses). Keep it local here to avoid cross-module coupling
    # for the newcomer spine.
    relevant_lessons = []
    for key in sorted(referenced_keys):
        lesson_slug = _GLOSSARY_TO_LESSON.get(key)
        if lesson_slug:
            relevant_lessons.append((key, lesson_slug))

    items_html = ""
    if relevant_lessons:
        rows = []
        for gloss_key, lesson_slug in relevant_lessons:
            label = gloss_key.replace("_", " ")
            rows.append(
                '      <li><a href="./teach/{slug}.html"'
                ' data-teach-key="{slug}">'
                '<code>{label}</code></a></li>'.format(
                    slug=xml_escape(lesson_slug),
                    label=xml_escape(label),
                )
            )
        items_html = (
            '  <div class="myteach-relevant">\n'
            '    <h3>Lessons relevant to this plan</h3>\n'
            '    <ul>\n'
            + "\n".join(rows) +
            '\n    </ul>\n'
            '  </div>\n'
        )

    return (
        '<section class="myteach-hub" aria-labelledby="myteach-heading">\n'
        '  <h2 id="myteach-heading">myteach: interactive algorithm catalog</h2>\n'
        '  <p class="myteach-intro">\n'
        '    Every operator shown above has a hands-on lesson with a '
        'cost-model slider and an animated walk-through. The catalog is '
        'the central index. Bookmark it once, revisit per query:\n'
        '  </p>\n'
        '  <p class="myteach-cta">\n'
        '    <a class="myteach-cta-link" href="./teach/index.html">\n'
        '      Open the full catalog  →\n'
        '    </a>\n'
        '  </p>\n'
        + items_html +
        '</section>'
    )


def _render_raw_sidecar(sidecar):
    """Collapsed ``<details>`` with the full sidecar JSON — the same content
    the JSON-LD script tag carries. Useful for DBAs who want to verify
    exactly what myflames saw, and trivially copied with Ctrl-A / Ctrl-C.
    """
    pretty = json.dumps(sidecar, indent=2, ensure_ascii=False, sort_keys=False)
    return (
        '<details class="raw-sidecar">\n'
        '  <summary><h2>Raw sidecar (JSON)</h2></summary>\n'
        '  <pre class="raw-json"><code>{}</code></pre>\n'
        '</details>'
    ).format(xml_escape(pretty))


def _render_token_savings(sidecar, raw_plan_text):
    """Render the 'agent-ready' panel: how many tokens the digest saves vs the
    raw plan when handed to an AI. Compares the *actual raw EXPLAIN JSON*
    (what you'd paste) against the digest, and is defensive — never breaks
    report rendering.
    """
    try:
        from . import digest as dg
        digest = dg.build_digest(sidecar)
        engine = (sidecar.get("source") or {}).get("engine")
        raw_prompt = dg.build_raw_prompt(raw_plan_text or "", engine=engine)
        digest_prompt = dg.build_digest_prompt(digest, engine=engine)
        c = dg.compare(raw_prompt, digest_prompt)
    except Exception:
        return ""
    if c["raw_tokens"] <= 0 or c["tokens_saved"] <= 0:
        return ""
    sonnet = c["cost_by_model"].get("claude-sonnet-4-6") or {}
    parts = [
        '<section class="token-savings" aria-labelledby="tok-heading">',
        '  <h2 id="tok-heading">Agent-ready &middot; token savings</h2>',
        '  <p class="tok-lede">Feeding this plan to an AI as the myflames digest instead '
        'of raw <code>EXPLAIN</code> JSON cuts the prompt by '
        '<strong>{ratio}&times;</strong> ({pct}% fewer tokens).</p>'.format(
            ratio=c["ratio"], pct=c["reduction_pct"]),
        '  <dl class="quick-stats">',
        '    <div><dt>Raw plan</dt><dd>{} tokens</dd></div>'.format("{:,}".format(c["raw_tokens"])),
        '    <div><dt>myflames digest</dt><dd>{} tokens</dd></div>'.format("{:,}".format(c["digest_tokens"])),
        '    <div><dt>Saved</dt><dd>{} tokens</dd></div>'.format("{:,}".format(c["tokens_saved"])),
    ]
    if sonnet.get("saved_usd_per_1k_queries"):
        parts.append(
            '    <div><dt>Per 1,000 queries</dt><dd>~${:.2f} saved</dd></div>'.format(
                sonnet["saved_usd_per_1k_queries"]))
    parts.append('  </dl>')
    parts.append(
        '  <p class="tok-note">Estimate ({}). Prices as of {} ({} input).</p>'.format(
            xml_escape(c["method"]), c["pricing_as_of"], sonnet.get("label", "Sonnet 4.6")))
    parts.append('</section>')
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Top-level template
# ---------------------------------------------------------------------------

_DIR = _os.path.dirname(_os.path.abspath(__file__))

#: Content-Security-Policy for the exported report. The file is fully
#: self-contained (inline scripts, inline styles, inline SVG), so every
#: fetch, connection, form and base URL is denied and the report works
#: offline. This is the policy the workspace applies to its preview pages
#: (apps/workspace/src/api.ts safePreview) with connect-src spelled out.
#: The srcdoc lesson frame inherits this policy; srcdoc documents are not
#: fetched, so frame-src needs no exception.
REPORT_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; font-src data:; connect-src 'none'; form-action 'none'; "
    "base-uri 'none'"
)

with open(_os.path.join(_DIR, "output_html_report.css"), encoding="utf-8") as _f:
    _CSS = _f.read()

with open(_os.path.join(_DIR, "output_html_report.js"), encoding="utf-8") as _f:
    _JS = _f.read()


def render_plan_stats(root):
    """The report uses exactly the aggregates shipped to the workspace."""
    from .chart_data import build_chart_data
    stats = build_chart_data(root)["stats"]
    sections = ['<details class="raw-sidecar plan-statistics"><summary>Stats</summary>',
                '<p>' + xml_escape(stats["note"]) + '</p>']
    for key, title in (("tables", "Time per table"), ("operators", "Time per operator type")):
        sections.append('<h3>' + title + '</h3><div class="plan-stats-scroll"><table><thead><tr>'
                        '<th scope="col">Name</th><th scope="col">Count</th>'
                        '<th scope="col">Self time</th><th scope="col">Plan share</th>'
                        '<th scope="col">Rows produced</th><th scope="col">Estimated rows / loop</th>'
                        '<th scope="col">Loops</th>'
                        + ('<th scope="col">Operators</th>' if key == "tables" else '')
                        + '</tr></thead><tbody>')
        for row in stats[key]:
            cells = [xml_escape(row["label"]), str(row["count"]),
                     _format_time(row["self_ms"]) if row["self_ms"] is not None else "Not measured",
                     '{:.1f}%'.format(row["share"] * 100) if row["share"] is not None else "Unknown",
                     _format_rows(row["actual_rows"]) if row["actual_rows"] is not None else "Unknown",
                     _format_rows(row["estimated_rows"]) if row["estimated_rows"] is not None else "Unknown",
                     _format_rows(row["loops"]) if row["loops"] is not None else "Unknown"]
            if key == "tables":
                cells.append(xml_escape(', '.join(row["operators"])))
            sections.append('<tr>' + ''.join('<td>' + cell + '</td>' for cell in cells) + '</tr>')
        sections.append('</tbody></table></div>')
    sections.append('</details>')
    return ''.join(sections)


def render_html_report(json_text, view_type="flamegraph", width=1200,
                       title="MySQL Query Plan", query_text="",
                       live_artifacts=None, alternate_json_href=None,
                       **kwargs):
    """Produce a self-contained HTML report string for a parsed EXPLAIN plan.

    The return value is a single UTF-8 HTML document containing:

      * ``<head>``: ``<title>``, ``<meta name="description">`` with the
        executive summary, and a JSON-LD ``<script>`` carrying the full
        v1 sidecar so AI agents can read the report without HTML parsing.
      * ``<header>``: app title + toolbar (Export SVG / Export Analysis
        JSON / Print).
      * ``<main>``: executive summary strip, primary action card, query
        card, embedded visualization, warnings, suggestions, collected
        environment (collapsed), glossary (collapsed), and raw sidecar
        (collapsed).

    Parameters
    ----------
    live_artifacts : dict, optional
        When myflames ran in live-connection mode, the caller passes the
        ``{"schema", "stats", "variables"}`` dict produced by the live
        capture. We run the advisor on it
        so the HTML includes the Collected Environment section and the
        advisor-generated environment warnings / suggestions. When the
        caller doesn't supply it, the report is file-mode only.

    Existing integration tests assert on a handful of stable strings:
    ``<!DOCTYPE html>``, ``<svg``, the ``title`` param, ``Export SVG``,
    ``Export Analysis JSON``, ``Print``, ``Warnings``, ``Suggestions``.
    All of those are preserved here.
    """
    hidden = kwargs.pop("hide_literals", False)
    if hidden:
        from .parser import hide_plan_json_literals
        from .plan_privacy import hide_literals, hide_duckdb_literals
        json_text = hide_plan_json_literals(json_text)
        root = parse_explain(json_text)
        is_duckdb = root.get("engine") == "duckdb"
        if is_duckdb and title == "MySQL Query Plan":
            title = "DuckDB Query Plan"
        else:
            title = hide_duckdb_literals(title) if is_duckdb else hide_literals(title)
        query_text = hide_duckdb_literals(query_text) if is_duckdb else hide_literals(query_text)
    else:
        root = parse_explain(json_text)
        if root.get("engine") == "duckdb" and title == "MySQL Query Plan":
            title = "DuckDB Query Plan"
    max_time = root["total_time"]
    use_microseconds = max_time > 0 and max_time < 1
    unit = "\u00b5s" if use_microseconds else "ms"

    analysis = analyze_plan(root)
    if query_text:
        analysis["query_text_lines"] = format_sql(query_text)

    # Feed live-mode collected data into the advisor so the HTML's
    # Environment section + environment-sourced warnings/suggestions
    # match what the standalone sidecar would show.
    if live_artifacts:
        from .advisor import advise
        advise(
            analysis,
            schema=live_artifacts.get("schema"),
            stats=live_artifacts.get("stats"),
            variables=live_artifacts.get("variables"),
            freshness=live_artifacts.get("freshness"),
            capture=live_artifacts.get("capture"),
        )
    teach_hooks = build_teach_hooks(
        root,
        query_sql=query_text,
        variables=(live_artifacts or {}).get("variables") or analysis.get("collected_variables"),
        stats=(live_artifacts or {}).get("stats") or analysis.get("collected_stats") or {},
    )
    teach_maps = build_teach_index_maps(teach_hooks)

    svg_width = kwargs.get("width") or width
    if view_type == "flamegraph" and "width" not in kwargs:
        svg_width = 1800

    if view_type in REPORT_CHART_VIEWS:
        # Drawn in the browser by the inlined myflames-charts.js bundle from
        # chart-data-1.0. Python still decides every MySQL/MariaDB semantic
        # (kind, join type, family, teach index, analysis highlights); the
        # standalone ``-o plan.svg`` path keeps the Python renderers.
        svg_embed = _render_chart_embed(root, view_type, svg_width or 1200, title,
                                        teach_maps["by_folded_label"], analysis, kwargs)
    else:
        svg = _render_svg(
            root,
            view_type,
            svg_width,
            title,
            unit,
            teach_index_by_folded=teach_maps["by_folded_label"],
            **kwargs
        ) or ""

        # Strip XML declaration / DOCTYPE from the SVG so it can be embedded
        # directly in HTML. Do NOT strip the <svg> element itself.
        svg_embed = _re.sub(r'^<\?xml[^?]*\?>\s*', '', svg)
        svg_embed = _re.sub(r'<!DOCTYPE[^>]*>\s*', '', svg_embed)

    beautified = "\n".join(format_sql(query_text)) if query_text else ""

    # Figure out engine metadata so the sidecar's source block is accurate.
    source_type = "live" if live_artifacts else "file"
    engine = "duckdb" if root.get("engine") == "duckdb" else None
    engine_version = None
    if live_artifacts and engine != "duckdb":
        version_str = (live_artifacts.get("variables") or {}).get("version") or ""
        if detect_flavor(version_str) == "mariadb":
            engine = "mariadb"
        elif version_str:
            engine = "mysql"
        if version_str:
            engine_version = version_str

    # Build the sidecar from the same analysis the HTML will render.
    # This is the single source of truth for every warning, suggestion,
    # metric, and environment entry in the page.
    sidecar = build_sidecar(
        root, analysis,
        source_type=source_type,
        engine=engine,
        engine_version=engine_version,
        query_raw=query_text or None,
        query_beautified=beautified or None,
        teach_hooks=teach_hooks,
    )
    if hidden:
        from .plan_privacy import hide_analysis_literals, plan_literal_labels
        # Collected evidence and advisor/teach prose are now complete. Redact
        # the copy consumed by every HTML and embedded JSON channel.
        sidecar = hide_analysis_literals(sidecar, plan_literal_labels(root))

    sections = [
        _render_exec_summary(sidecar),
        _render_primary_action(sidecar),
        _render_query_card(sidecar),
        _render_viz_card(svg_embed, view_type),
        render_plan_stats(root),
        _render_warnings(sidecar),
        _render_suggestions(sidecar),
        _render_token_savings(sidecar, json_text),
        _render_environment(sidecar),
        _render_glossary_aside(sidecar),
        _render_myteach_section(sidecar),
        _render_raw_sidecar(sidecar),
        _render_teach_templates(sidecar),
    ]
    sections_html = "\n\n".join(s for s in sections if s)

    # Slice 6 / S2: Real JSON-LD. Wrap the sidecar in a
    # schema.org-compatible envelope so crawlers and LLM retrieval
    # pipelines recognize the payload. ``@context`` / ``@type`` /
    # ``@id`` are the three fields that turn a ``<script
    # type="application/ld+json">`` from opaque JSON into actual
    # linked data.
    jsonld_payload = {
        "@context": "https://myflames.dev/ns/v1",
        "@type": "QueryPlanAnalysis",
        "@id": sidecar.get("$schema", ""),
    }
    jsonld_payload.update(sidecar)
    jsonld = _sanitize_for_jsonld(jsonld_payload)
    description = sidecar.get("executive_summary", "")
    teach_hooks_json = _sanitize_for_jsonld(sidecar.get("teach_hooks") or [])
    complexity_json = _sanitize_for_jsonld(_build_complexity_lookup(sidecar))
    # Pre-render one chart variant per curve-kind (plus a generic fallback).
    # The teach-bridge picks the right variant at runtime based on the
    # selected operator's classification and injects the section directly
    # into the lesson iframe's content as part of the normal flow.
    _variants = {
        "": render_complexity_animation_svg(complexity_dict=None, width=640, height=300),
    }
    for _k in ("const", "log", "linear", "nlogn", "quad", "exp"):
        _variants[_k] = render_complexity_animation_svg(
            complexity_dict={"big_o": _kind_to_placeholder_big_o(_k)},
            width=640, height=300,
        )
    complexity_charts_json = _sanitize_for_jsonld(_variants)

    # Slice 6 / S3: cross-link the machine-readable sibling when the
    # caller knows it. ``alternate_json_href`` is a relative path like
    # ``"./foo.json"`` that resolves next to the HTML file.
    if alternate_json_href:
        alternate_link = (
            '  <link rel="alternate" type="application/json" href="{}">\n'
            .format(xml_escape(alternate_json_href))
        )
    else:
        alternate_link = ""

    # Slice 4 / D5: muted metadata strip under the main header row.
    # Engine / version / total time / generated_at pulled from the
    # sidecar so machine and human read from the same bag (no parallel
    # templated strings per structured-output's Round 2 critique).
    _src = sidecar.get("source") or {}
    _ps = sidecar.get("plan_summary") or {}
    meta_items = ["Literal values hidden"] if hidden else []
    if _src.get("engine"):
        eng_label = "DuckDB" if _src["engine"] == "duckdb" else _src["engine"].capitalize()
        if _src.get("engine_version"):
            meta_items.append("{} {}".format(eng_label, _src["engine_version"]))
        else:
            meta_items.append(eng_label)
    if _ps.get("operator_count"):
        meta_items.append("{} operators".format(_ps["operator_count"]))
    if _ps.get("total_time_ms"):
        if _src.get("engine") == "duckdb":
            wall = root.get("duckdb_wall_ms")
            timing = "{:.2f} ms CPU time (summed over threads)".format(_ps["total_time_ms"])
            if wall is not None:
                timing += ", wall {:.2f} ms".format(wall)
            meta_items.append(timing)
        else:
            meta_items.append("{:.2f} ms total".format(_ps["total_time_ms"]))
    if sidecar.get("generated_at"):
        meta_items.append("generated " + sidecar["generated_at"])
    if meta_items:
        header_meta = (
            '    <div class="site-header-meta" role="doc-subtitle">{}</div>\n'
            .format(
                ' <span class="meta-sep">·</span> '.join(
                    '<span class="meta-item">{}</span>'.format(xml_escape(m))
                    for m in meta_items
                )
            )
        )
    else:
        header_meta = ""

    html = (
        '<!DOCTYPE html>\n'
        '<html lang="en">\n'
        '<head>\n'
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        '  <title>{report_title_esc}</title>\n'
        '  <meta name="description" content="{desc_esc}">\n'
        '{alternate_link}'
        '  <script type="application/ld+json">\n{jsonld}\n  </script>\n'
        '  <style>{css}</style>\n'
        '</head>\n'
        '<body>\n'
        '  <a class="skip-link" href="#main-content">Skip to content</a>\n'
        '  <header class="site-header" role="banner">\n'
        '    <div class="site-header-main">\n'
        '      <h1>{title_esc}</h1>\n'
        '      <nav class="toolbar" aria-label="Report actions">\n'
        '        <button type="button" onclick="exportSVG()">Export SVG</button>\n'
        '        <button type="button" onclick="exportJSON()">Export Analysis JSON</button>\n'
        '        <button type="button" onclick="window.print()">Print / PDF</button>\n'
        '      </nav>\n'
        '    </div>\n'
        '{header_meta}'
        '  </header>\n'
        '  <main id="main-content" class="report" role="main">\n'
        '{sections}\n'
        '  </main>\n'
        '  <footer class="site-footer" role="contentinfo">\n'
        '    <p>Made with <a href="https://github.com/viniciusgrippa/myflames">myflames</a>'
        ' &middot; MySQL &amp; MariaDB query plan visualizer.'
        ' Inspired by Brendan Gregg&rsquo;s FlameGraph and Tanel Poder&rsquo;s SQL Plan FlameGraphs.</p>\n'
        '  </footer>\n'
        '  <script>window.__MYFLAMES_TEACH_HOOKS = {teach_hooks_json};</script>\n'
        '  <script>window.__MYFLAMES_COMPLEXITY = {complexity_json};</script>\n'
        '  <script>window.__MYFLAMES_COMPLEXITY_CHARTS = {complexity_charts_json};</script>\n'
        '  <script>{js}</script>\n'
        '</body>\n'
        '</html>\n'
    ).format(
        title_esc=xml_escape(title),
        report_title_esc=xml_escape((title + ': ' if title else '') + 'myflames report'),
        desc_esc=xml_escape(description),
        csp=REPORT_CSP,
        alternate_link=alternate_link,
        header_meta=header_meta,
        jsonld=jsonld,
        css=_CSS,
        sections=sections_html,
        teach_hooks_json=teach_hooks_json,
        complexity_json=complexity_json,
        complexity_charts_json=complexity_charts_json,
        js=_JS,
    )
    return html
