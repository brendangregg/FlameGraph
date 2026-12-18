"""
Structured diff sidecar for ``output_compare.render_compare`` (Slice 6 / S4).

A separate module because ``output_compare.py`` currently only emits
HTML — we don't want to couple HTML rendering to the JSON emission
(structured-output Round 2: "one serializer, two consumers"). Callers
that want both call each function; CI systems that only want the JSON
can import this module and skip the HTML.

Schema ``compare-1.1`` (tracked separately from the main sidecar
``1.4`` because a diff's shape is substantially different from a
single-plan sidecar). The document references the shared ``node_id``
primitive from Slice 2 so it cross-references plan_tree entries.

::

    {
      "schema_version": "compare-1.1",
      "$schema":        "https://myflames.dev/schemas/compare-v1.json",
      "generated_at":   "...Z",
      "myflames_version": "...",
      "before": {"total_time_ms": 123.4, "operator_count": 12},
      "after":  {"total_time_ms":  45.2, "operator_count": 12},
      "summary": {
        "time_delta_ms": -78.2,
        "time_delta_pct": -63.4,
        "regressions": 0,
        "improvements": 3,
        "unchanged":   9
      },
      "deltas": [
        {
          "short_label":   "Table scan [users]",
          "before_node_id":"n:...",
          "after_node_id": "n:...",
          "self_time_ms":  {"before": 10.0, "after": 1.2, "change_pct": -88.0},
          "rows":          {"before": 100,  "after": 100, "change_pct":  0.0},
          "classification":"improved"
        },
        ...
      ]
    }

Additive matching fields expose the method, confidence and structural status;
``classification="uncertain"`` excludes tentative matches from regressions and
improvements. ``matching.status="unchanged"`` refers to equal semantic subtrees,
while ``classification="unchanged"`` refers to timing. Measurements are never
used to establish operator identity. Before/after node IDs identify the original
canonical nodes for synchronized chart selection.

``before/after.timing_available`` and ``summary.timing_available`` must be
checked before consuming total timings. Each side carries ``timing_basis``
(``"cpu_summed_over_threads"`` for DuckDB, ``"wall"`` otherwise) only when
``timing_available`` is ``True``; estimate-only sides omit ``timing_basis``.
``summary.timing_comparable`` is ``False`` only when both sides have measured
timings with different timing bases. For backwards-compatible numeric types,
unavailable total_time_ms and time_delta_ms are zero placeholders; unavailable
percentage changes are null. Delta ``measured`` requires both self times on
comparable timing bases; ``self_time_ms.before_measured/after_measured``
disambiguate each side. Missing self times and actual rows are null.
``classification="unmeasured"`` and ``classification="not_comparable"`` are
excluded from timing verdict counts. True measured zero is never marked
unavailable.

External tools can gate CI on ``summary.regressions == 0`` or on any
specific delta's ``change_pct`` without parsing prose.
"""
import datetime

from . import __version__
from .parser import parse_explain, flatten_nodes
from .plan_matching import match_plan_nodes, timing_available, self_time_available


COMPARE_SCHEMA_VERSION = "compare-1.1"
COMPARE_SCHEMA_URL = "https://myflames.dev/schemas/compare-v1.json"

#: Relative change threshold (fraction) that flags a delta as a
#: regression / improvement vs "unchanged". 5% by default — smaller
#: swings are noise on EXPLAIN ANALYZE runs.
_CHANGE_THRESHOLD = 0.05


def _utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _pct(before, after):
    """Percentage change from *before* → *after*.

    Returns ``None`` when *before* is zero (percent-of-zero is not a
    meaningful number); callers render this as "new" or "—".
    """
    if before is None or after is None:
        return None
    if abs(before) < 1e-9:
        return None
    return round(((after - before) / before) * 100.0, 2)


def _classify_delta(change_pct):
    if change_pct is None:
        return "new_or_removed"
    if change_pct <= -_CHANGE_THRESHOLD * 100:
        return "improved"
    if change_pct >= _CHANGE_THRESHOLD * 100:
        return "regressed"
    return "unchanged"


def build_compare_sidecar(json_before, json_after, hide_literals=False):
    """Produce the ``compare-1.1`` sidecar dict.

    Parameters
    ----------
    json_before, json_after : str
        Raw EXPLAIN ANALYZE FORMAT=JSON text for the two plans.
    hide_literals : bool
        Hide SQL values in the completed presentation copy. Matching and
        measurements always use the original plans.

    Returns
    -------
    dict
        Validated sidecar payload ready for ``json.dumps``.
    """
    root_b = parse_explain(json_before)
    root_a = parse_explain(json_after)

    duckdb_b = root_b.get("engine") == "duckdb"
    duckdb_a = root_a.get("engine") == "duckdb"
    measured_b, measured_a = timing_available(root_b), timing_available(root_a)
    measured_both = measured_b and measured_a
    comparable = (not measured_both) or (duckdb_b == duckdb_a)
    basis_b = ("cpu_summed_over_threads" if duckdb_b else "wall") if measured_b else None
    basis_a = ("cpu_summed_over_threads" if duckdb_a else "wall") if measured_a else None

    total_b = float(root_b.get("total_time") or 0) if measured_b else 0
    total_a = float(root_a.get("total_time") or 0) if measured_a else 0
    measured_total = comparable and measured_b and measured_a

    matched = match_plan_nodes(flatten_nodes(root_b), flatten_nodes(root_a))

    deltas = []
    regressions = 0
    improvements = 0
    unchanged = 0
    for match in matched:
        lbl, nb, na = match["label"], match["before"], match["after"]
        metadata = match["matching"]
        self_measured_b, self_measured_a = self_time_available(nb), self_time_available(na)
        self_b = float(nb.get("self_time") or 0) if self_measured_b else None
        self_a = float(na.get("self_time") or 0) if self_measured_a else None
        rows_b = ((nb or {}).get("details") or {}).get("actual_rows")
        rows_a = ((na or {}).get("details") or {}).get("actual_rows")
        change_pct = _pct(self_b, self_a) if comparable else None
        measured = comparable and self_measured_b and self_measured_a
        if metadata["confidence"] == "uncertain":
            classification = "uncertain"
        elif nb is None or na is None:
            classification = "new_or_removed"
        elif not (self_measured_b and self_measured_a):
            classification = "unmeasured"
        elif not comparable:
            classification = "not_comparable"
        elif change_pct is None:
            # Percentage-of-zero is undefined, but measured zero is real data.
            classification = ("unchanged" if self_b == self_a else
                              "regressed" if self_a > self_b else "improved")
        else:
            classification = _classify_delta(change_pct)
        if classification == "regressed":
            regressions += 1
        elif classification == "improved":
            improvements += 1
        elif classification == "unchanged":
            unchanged += 1
        deltas.append({
            "short_label":     lbl,
            "before_label":    (nb or {}).get("short_label", ""),
            "after_label":     (na or {}).get("short_label", ""),
            "matching":        metadata,
            "before_node_id":  (nb or {}).get("node_id") or "",
            "after_node_id":   (na or {}).get("node_id") or "",
            "measured":       measured,
            "self_time_ms": {
                "before_measured": self_measured_b,
                "after_measured": self_measured_a,
                "before":     self_b,
                "after":      self_a,
                "change_pct": change_pct,
            },
            "rows": {
                "before":     rows_b,
                "after":      rows_a,
                "change_pct": _pct(rows_b, rows_a),
            },
            "classification": classification,
        })

    before_side = {
        "total_time_ms":   round(total_b, 3),
        "timing_available": measured_b,
        "operator_count":  len(list(flatten_nodes(root_b))),
        "root_node_id":    root_b.get("node_id", ""),
    }
    if basis_b is not None:
        before_side["timing_basis"] = basis_b
    after_side = {
        "total_time_ms":   round(total_a, 3),
        "timing_available": measured_a,
        "operator_count":  len(list(flatten_nodes(root_a))),
        "root_node_id":    root_a.get("node_id", ""),
    }
    if basis_a is not None:
        after_side["timing_basis"] = basis_a

    payload = {
        "$schema":         COMPARE_SCHEMA_URL,
        "schema_version":  COMPARE_SCHEMA_VERSION,
        "generated_at":    _utc_now_iso(),
        "myflames_version": __version__,
        "before":          before_side,
        "after":           after_side,
        "summary": {
            "timing_available":  measured_total,
            "timing_comparable": comparable,
            "time_delta_ms":     round(total_a - total_b, 3) if measured_total else 0,
            "time_delta_pct":    _pct(total_b, total_a) if measured_total else None,
            "regressions":       regressions,
            "improvements":      improvements,
            "unchanged":         unchanged,
            "unmeasured":        sum(item["classification"] == "unmeasured" for item in deltas),
            "not_comparable":    sum(item["classification"] == "not_comparable" for item in deltas),
            "added":             sum(item["matching"]["status"] == "added" for item in matched),
            "removed":           sum(item["matching"]["status"] == "removed" for item in matched),
            "changed":           sum(item["matching"]["status"] == "changed" for item in matched),
            "uncertain":         sum(item["matching"]["status"] == "uncertain" for item in matched),
        },
        "deltas": deltas,
    }
    if hide_literals:
        from .plan_privacy import hide_analysis_literals, plan_literal_labels
        # Identity and timing verdicts depend on original predicates. Only the
        # completed presentation copy may hide their literal values.
        labels = plan_literal_labels(root_b, root_a)
        payload = hide_analysis_literals(payload, labels)
    return payload

