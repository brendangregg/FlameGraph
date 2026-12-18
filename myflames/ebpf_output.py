"""Parser for newline-delimited bpftrace ``-f json`` output.

Emitter formats checked against bpftrace v0.14.0, v0.17.0, v0.20.2 and
v0.26.0 source_output emitters:
https://github.com/bpftrace/bpftrace/blob/v0.14.0/src_output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.17.0/src_output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.20.2/src_output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.26.0/src_output_json.cpp
Multi-key map keys are retained as the emitter's comma-joined key text.
"""
import json
import re


class EbpfOutputError(ValueError):
    def __init__(self, message, retryable=False):
        ValueError.__init__(self, message)
        self.retryable = bool(retryable)


_TYPES = {"attached_probes", "map", "hist", "stats", "printf",
          "lost_events", "error", "time"}
# JSON events without a "data" member that newer bpftrace versions print
# (R1 fact sheet: helper_error from 0.17, msg from 0.20; runtime_error,
# warnf and errorf from 0.26). Kept as one text "error" or "warning" event.
_MESSAGE_TYPES = {"helper_error": "error", "runtime_error": "error", "errorf": "error", "warnf": "warning"}
# The SSH transport merges stderr into stdout, and bpftrace prints parse,
# semantic and attach errors there as plain text in every supported version
# (src/log.h). Such lines are kept as "stderr" events, capped in length and
# count, never parsed as JSON.
_TEXT_LINE_CAP = 500
_TEXT_LINES_MAX = 50
_THREAD_DEFAULTS = ("start_thread", "clone", "clone3")


def _int(value):
    if isinstance(value, bool):
        raise ValueError()
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.match(r"^-?[0-9]+$", value):
        return int(value)
    raise ValueError()


def _hist_bucket_list(value):
    if value in ("", "[]", None):
        return []
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, list):
        raise ValueError()
    result = []
    for bucket in value:
        if not isinstance(bucket, dict) or "count" not in bucket:
            raise ValueError()
        low, high = bucket.get("min"), bucket.get("max")
        result.append({"min": None if low is None else _int(low),
                       "max": None if high is None else _int(high),
                       "count": _int(bucket["count"])})
    return result


def read_events(text, version, cap=8 << 20):
    """Parse events, enforcing an encoded-byte cap and complete JSON lines."""
    del version  # versions share normalized event shapes; emitter quirks handled below
    if not isinstance(text, str):
        raise EbpfOutputError("bpftrace output must be text.")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeError:
        raise EbpfOutputError("bpftrace output is not valid UTF-8 text.")
    if size > cap:
        raise EbpfOutputError("bpftrace output exceeds the size limit.")
    events = []
    text_lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.lstrip().startswith("{"):
            text_lines += 1
            if text_lines <= _TEXT_LINES_MAX:
                events.append({"type": "stderr", "name": None, "data": line.strip()[:_TEXT_LINE_CAP]})
            continue
        try:
            item = json.loads(line)
            if isinstance(item, dict) and item.get("type") in _MESSAGE_TYPES:
                message = item.get("msg")
                if not isinstance(message, str):
                    message = "bpftrace reported %s." % str(item.get("helper") or item["type"])[:80]
                events.append({"type": _MESSAGE_TYPES[item["type"]], "name": None,
                               "data": message[:_TEXT_LINE_CAP]})
                continue
            if not isinstance(item, dict) or item.get("type") not in _TYPES or "data" not in item:
                raise ValueError()
            typ = item["type"]
            name, data = item.get("name"), item["data"]
            if typ in ("map", "hist", "stats"):
                if not isinstance(data, dict):
                    raise ValueError()
                if len(data) != 1:
                    raise ValueError()
                name, raw = next(iter(data.items()))
                if not isinstance(name, str):
                    raise ValueError()
                if typ == "map":
                    if isinstance(raw, dict):
                        data = {str(k): _int(v) for k, v in raw.items()}
                    else:
                        data = {"": _int(raw)}
                elif typ == "hist":
                    if isinstance(raw, dict):
                        data = {str(k): _hist_bucket_list(v) for k, v in raw.items()}
                    else:
                        data = _hist_bucket_list(raw)
                else:
                    data = raw
            elif typ in ("attached_probes", "lost_events"):
                if isinstance(data, dict):
                    if len(data) != 1:
                        raise ValueError()
                    name, data = next(iter(data.items()))
                data = _int(data)
            elif typ in ("printf", "error", "time"):
                if not isinstance(data, (str, int, float, dict, list)):
                    raise ValueError()
                if typ == "error" and isinstance(data, str) and "failed to look up stack id" in data:
                    raise EbpfOutputError("bpftrace could not look up a stack identifier.", True)
            else:
                retryable = False
            events.append({"type": typ, "name": name, "data": data})
        except EbpfOutputError:
            raise
        except (ValueError, TypeError, json.JSONDecodeError, OverflowError):
            retry = "failed to look up stack id" in line
            raise EbpfOutputError("bpftrace output contains a malformed or truncated event.", retry)
    return events


_UNWIND_FAILURE = "<unwind failure>"
_PERF_LINE = re.compile(r"^(?:[0-9a-fA-F]+\s+)?(?P<sym>.+?)$")


def stack_frames(stack_text):
    """Frames root first from a ``ustack(perf, N)`` or ``kstack(perf, N)`` key.

    bpftrace prints a leading newline, then leaf-to-root lines
    ``\t<hex address> <name>+<decimal offset> (<module>)``; an unresolved
    frame is ``0x<address> ([unknown])``; 0.26 marks an inlined frame
    ``(inlined)`` and may end with ``<unwind failure>`` (bpftrace
    src/bpftrace.cpp get_stack and resolve_usym at v0.14.0 to v0.20.2,
    src/usyms.cpp at v0.26.0). Addresses and offsets are dropped so the
    same function folds into one frame; unresolved frames become
    ``[unknown]`` and an unwind failure ``[unwind failure]``.
    """
    if not isinstance(stack_text, str):
        raise EbpfOutputError("Stack data must be text.")
    frames = []
    for line in stack_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line == _UNWIND_FAILURE:
            frames.append("[unwind failure]")
            break
        sym = _PERF_LINE.match(line).group("sym").strip()
        module = re.search(r"\s+\(([^()]*)\)$", sym)
        if module:
            sym = sym[:module.start()].rstrip()
        if module and module.group(1) == "[unknown]" or re.fullmatch(r"0x[0-9a-fA-F]+", sym):
            frames.append("[unknown]")
            continue
        sym = re.sub(r"\+(?:0x[0-9a-fA-F]+|[0-9]+)$", "", sym)
        frames.append(sym or "[unknown]")
    return list(reversed(frames))


def histogram(buckets, unit):
    normalized = []
    for b in buckets:
        lo, hi, count = b.get("min"), b.get("max"), _int(b.get("count"))
        normalized.append({"low": lo, "high": hi, "count": count})
    total = sum(b["count"] for b in normalized)
    def percentile(q):
        if not total:
            return None
        target = max(1, int((total * q) + 0.999999))
        seen = 0
        for b in normalized:
            seen += b["count"]
            if seen >= target:
                return b["low"] if b["low"] is not None else b["high"]
        return normalized[-1]["high"]
    return {"unit": unit, "count": total, "buckets": normalized,
            "p50": percentile(.50), "p95": percentile(.95), "p99": percentile(.99),
            "estimated": True}


def early_stop_ratio(stacks, thread_entries):
    """Share of stacks (weighted by count) that never reach a thread entry.

    *thread_entries* are the server's own thread entry functions (from the
    catalog). libc's thread start (``start_thread``, ``clone``, ``clone3``)
    and unresolved frames are looked past: the lab measured the outermost
    frame as an unresolved libc address on bpftrace 0.14 to 0.20, so it
    proves nothing either way. Without entries, or without stacks, the
    ratio is unknown (None).
    """
    entries = tuple(e for e in (thread_entries or ()) if isinstance(e, str) and e)
    if not entries or not stacks:
        return None
    total = stopped = 0
    for stack in stacks:
        count = stack.get("count", 1)
        count = count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 1
        frames = [frame for frame in stack.get("frames", [])
                  if frame not in _THREAD_DEFAULTS and frame not in ("[unknown]", "[unwind failure]")]
        total += count
        if not any(frame in entries for frame in frames):
            stopped += count
    return stopped / float(total)
