"""Parser for newline-delimited bpftrace ``-f json`` output.

Emitter formats checked against bpftrace v0.14.0, v0.17.0, v0.20.2 and
v0.26.0 source_output emitters:
https://github.com/bpftrace/bpftrace/blob/v0.14.0/src/output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.17.0/src/output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/output.cpp
https://github.com/bpftrace/bpftrace/blob/v0.26.0/src/output/json.cpp
Multi-key map keys are retained as the emitter's comma-joined key text.
"""
import json
import math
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
# (src/log.h). Warnings and their source context are notes; other text stays
# stderr. Only exact known diagnostics can be removed from interrupted JSON.
_TEXT_LINE_CAP = 500
_TEXT_LINES_MAX = 50
_THREAD_DEFAULTS = ("start_thread", "clone", "__clone", "clone3", "__clone3")
_STACK_LINE_CAP = 4096
# Only these complete, observed stderr diagnostics may interrupt a JSON line.
# get_stack(): v0.14 src/bpftrace.cpp:1729, v0.17:1760, v0.20.2:1990.
_DIAGNOSTIC_LINE = re.compile(
    r"(?P<stack>"
    r"(?:ERROR: )?failed to look up stack id -17(?: \(pid -?[0-9]+\): -?[0-9]+)?"
    r"|ERROR: failed to look up stack id -?[0-9]+ \(pid -?[0-9]+\): -[0-9]+"
    r")$"
    r"|(?P<files>Opening /proc/[0-9]+/root failed: Too many open files)$")
_ERROR_LINE = re.compile(r"(?:^[ \t]*|: |[ \t])ERROR: ")
_COMPILER_WARNING = re.compile(
    r"^stdin:[0-9]+:[0-9]+(?:-[0-9]+(?::[0-9]+)?)?: WARNING: ")


def _reject_json_constant(_value):
    raise ValueError()


class _JsonPairs(object):
    """Preserve duplicate JSON object keys until event-type merging runs."""

    __slots__ = ("pairs",)

    def __init__(self, pairs):
        self.pairs = pairs


def _decode_json_pairs(pairs):
    seen = set()
    for key, _val in pairs:
        if key in seen:
            return _JsonPairs(pairs)
        seen.add(key)
    return dict(pairs)


def _add_hist_buckets(counts, buckets):
    """Add normalized buckets into counts keyed by (min, max); linear in the input."""
    for bucket in buckets:
        key = (bucket["min"], bucket["max"])
        counts[key] = counts.get(key, 0) + bucket["count"]
    return counts


def _sorted_hist_buckets(counts):
    """Buckets merged from repeated keys, ordered by bounds (open bounds first or last)."""
    items = sorted(
        counts.items(),
        key=lambda kv: (
            0 if kv[0][0] is None else 1,
            0 if kv[0][0] is None else kv[0][0],
            1 if kv[0][1] is None else 0,
            0 if kv[0][1] is None else kv[0][1],
        ),
    )
    return [{"min": mn, "max": mx, "count": cnt} for (mn, mx), cnt in items]


def _event_lines(text):
    """Rejoin JSON only across allowlisted, newline-terminated diagnostics.

    No braces, quotes or arbitrary stderr are repaired. A truncated map still
    fails. Joining fragments once avoids repeatedly copying/decoding big maps.
    Literal diagnostic text inside a complete JSON string cannot match the
    line suffix because its closing quote follows it.
    """
    pending = []
    lost_stack = False
    for line in text.split("\n"):
        line = line.rstrip("\r")
        match = _DIAGNOSTIC_LINE.search(line)
        if match:
            prefix = line[:match.start()]
            if pending or not prefix.strip() or prefix.lstrip().startswith("{"):
                name = "stack" if match.group("stack") else "files"
                lost_stack = lost_stack or name == "stack"
                # Keep standalone diagnostics in the surrounding plain block
                # so a known multiline secret can still match across them.
                if not pending and not prefix.strip():
                    yield line, name
                    continue
                yield None, name
                if prefix:
                    pending.append(prefix)
                continue
        if pending:
            # Even an empty continuation is the original stdout newline.
            # It terminates the event, including when stderr interrupted
            # immediately after the last closing brace.
            line = "".join(pending) + line
            pending = []
        yield line, None
    if pending:
        raise EbpfOutputError("bpftrace output contains a malformed or truncated event.", lost_stack)


def _event_blocks(text):
    """Keep consecutive plain lines together until after their redaction.

    JSON stays on the decode-first path. A secret spanning a plain line and
    a JSON line cannot be matched across that boundary and is out of scope.
    """
    plain = []
    for line, diagnostic in _event_lines(text):
        if line is not None and not line.lstrip().startswith("{"):
            plain.append((line, diagnostic))
            continue
        if plain:
            yield plain, None
            plain = []
        yield line, diagnostic
    if plain:
        yield plain, None


def _plain_text_lines(block, redact):
    """Classify original lines, then redact the complete plain-text block."""
    kinds = []
    warning_context = 0
    for line, diagnostic in block:
        if diagnostic or not line.strip():
            kinds.append((None, False))
            warning_context = 0
        elif _ERROR_LINE.search(line):
            kinds.append(("stderr", True))
            warning_context = 0
        elif line.startswith("WARNING: ") or _COMPILER_WARNING.match(line):
            kinds.append(("warning", False))
            warning_context = 2 if _COMPILER_WARNING.match(line) else 0
        elif warning_context > 0 and line[:1] in (" ", "\t"):
            kinds.append(("warning", False))
            warning_context -= 1
        else:
            kinds.append(("stderr", False))
            warning_context = 0
    lines = redact("\n".join(line for line, _ in block)).split("\n")
    if len(lines) != len(kinds):
        # Preserve independently matched prefix/suffix lines, especially a
        # late error after many notes. Per-line redaction is used ONLY for
        # comparison here; emitted text always comes from the redacted block.
        prefix = 0
        limit = min(len(lines), len(kinds))
        while prefix < limit and redact(block[prefix][0]) == lines[prefix]:
            prefix += 1
        suffix = 0
        while (suffix < limit - prefix
               and redact(block[-suffix - 1][0]) == lines[-suffix - 1]):
            suffix += 1
        if prefix + suffix == len(lines):
            # A literal "[redacted]" line can coincidentally match the whole
            # replacement. Keep a safe line for the unmatched classifications.
            if prefix:
                prefix -= 1
            elif suffix:
                suffix -= 1
        # A multiline replacement can erase line boundaries, including an
        # ERROR inside a secret. Exact line attribution is then unavailable:
        # retain the changed span's strongest ORIGINAL classification. Never
        # downgrade a fatal diagnostic or classify its redaction.
        middle = kinds[prefix:len(kinds) - suffix]
        is_error = any(error for _, error in middle)
        kind = "stderr" if any(kind == "stderr" for kind, _ in middle) else "warning"
        kinds = (kinds[:prefix]
                 + [(kind, is_error)] * (len(lines) - prefix - suffix)
                 + (kinds[-suffix:] if suffix else []))
    for line, (kind, is_error) in zip(lines, kinds):
        if kind is not None and line.strip():
            yield line, kind, is_error


def _normalize_hide(hide):
    if not hide:
        return ()
    if isinstance(hide, str):
        return (hide,)
    seen = []
    for item in hide:
        if isinstance(item, str) and item and item not in seen:
            seen.append(item)
    return tuple(sorted(seen, key=len, reverse=True))


def _redact_decoded(value, redact, depth=0, counter=None):
    """Redact every decoded string while keeping typed numbers and None intact."""
    if depth > 64:
        raise ValueError()
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, _JsonPairs):
        raise ValueError()
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            rk = redact(str(k))
            if rk in out and counter is not None:
                counter[0] += 1
            out[rk] = _redact_decoded(v, redact, depth + 1, counter)
        return out
    if isinstance(value, list):
        return [_redact_decoded(item, redact, depth + 1, counter) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError()
    return value


def _map_value(value, redact=None):
    # clear() is asynchronous. Helper maps of comm/path/stack strings can be
    # populated again before detach and appear in the final automatic dump.
    if isinstance(value, str) and not re.fullmatch(r"-?[0-9]+", value):
        return redact(value) if redact is not None else value
    return _int(value)


def _merge_stats(old, new):
    """Combine two stats records of one key: counts and totals add, min and max hold."""
    if not (isinstance(old, dict) and isinstance(new, dict)):
        return new
    merged = dict(new)
    for field in ("count", "total"):
        if isinstance(old.get(field), int) and isinstance(new.get(field), int):
            merged[field] = old[field] + new[field]
    if isinstance(old.get("min"), (int, float)) and isinstance(new.get("min"), (int, float)):
        merged["min"] = min(old["min"], new["min"])
    if isinstance(old.get("max"), (int, float)) and isinstance(new.get("max"), (int, float)):
        merged["max"] = max(old["max"], new["max"])
    if "average" in merged and isinstance(merged.get("count"), int) and merged["count"] > 0 \
            and isinstance(merged.get("total"), int):
        merged["average"] = merged["total"] // merged["count"]
    return merged


def _stats(value, depth=0, redact=None, counter=None):
    """Stats may be a scalar record or a keyed map of records."""
    if isinstance(value, (dict, _JsonPairs)) and depth < 2:
        if isinstance(value, _JsonPairs) and (depth > 0 or not all(isinstance(v, dict) for _, v in value.pairs)):
            raise ValueError()
        pairs = value.pairs if isinstance(value, _JsonPairs) else value.items()
        seen_raw = set() if isinstance(value, _JsonPairs) else None
        out = {}
        for key, item in pairs:
            raw_dup = seen_raw is not None and key in seen_raw
            if raw_dup and counter is not None:
                counter[0] += 1
            if seen_raw is not None:
                seen_raw.add(key)
            rkey = redact(str(key)) if redact is not None else key
            record = _stats(item, depth + 1, redact, counter)
            if rkey in out:
                # Keys that differ only by a redacted secret: combine, never overwrite.
                record = _merge_stats(out[rkey], record)
                if counter is not None and not raw_dup:
                    counter[0] += 1
            out[rkey] = record
        return out
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError()
        return value
    return _int(value)


def _int(value):
    if isinstance(value, bool):
        raise ValueError()
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value):
        return int(value)
    raise ValueError()


def _hist_bucket_list(value, counter=None):
    del counter
    if value in ("", "[]", None):
        return []
    if isinstance(value, str):
        value = json.loads(value, object_pairs_hook=_decode_json_pairs, parse_constant=_reject_json_constant)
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


def read_events(text, version, cap=32 << 20, hide=()):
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
    from . import remote_actions
    secrets = _normalize_hide(hide)

    def redact(value):
        return remote_actions._redact_text(value, *secrets)

    events = []
    text_lines = 0
    diagnostics = {"stack": 0, "files": 0}
    dup_counter = [0]
    kept_plain_error = False
    kept_plain_stderr = False
    for line, diagnostic in _event_blocks(text):
        if diagnostic:
            diagnostics[diagnostic] += 1
            continue
        if isinstance(line, list):
            for _, name in line:
                if name:
                    diagnostics[name] += 1
            for redacted_line, event_type, is_error in _plain_text_lines(line, redact):
                # An ERROR (or first non-warning stderr) survives the note cap.
                text_lines += 1
                if (text_lines <= _TEXT_LINES_MAX or (is_error and not kept_plain_error)
                        or (event_type == "stderr" and not is_error and not kept_plain_stderr)):
                    event = {"type": event_type, "name": None,
                             "data": redacted_line.strip()[:_TEXT_LINE_CAP]}
                    if is_error:
                        event["severity"] = "error"
                    events.append(event)
                    kept_plain_error = kept_plain_error or is_error
                    kept_plain_stderr = kept_plain_stderr or (event_type == "stderr" and not is_error)
            continue
        try:
            item = json.loads(line, object_pairs_hook=_decode_json_pairs, parse_constant=_reject_json_constant)
            if not isinstance(item, dict):
                raise ValueError()
            if item.get("type") in _MESSAGE_TYPES:
                if (item["type"] == "helper_error" and item.get("helper") == "get_stackid"
                        and item.get("retcode") == -17):
                    diagnostics["stack"] += 1
                    continue
                # bpftrace prints a helper name and an integer return code. Any
                # other shape is dropped, never turned into text: str() of a
                # list or dict escapes characters (ESC becomes \x1b) and would
                # hide a secret from redaction.
                raw_helper = item.get("helper")
                helper = redact(raw_helper) if isinstance(raw_helper, str) and raw_helper.strip() else None
                retcode = item.get("retcode")
                if isinstance(retcode, bool) or not isinstance(retcode, int):
                    retcode = None
                message = item.get("msg")
                if isinstance(message, str) and message.strip():
                    message = redact(message)
                else:
                    label = helper.strip() if helper and helper.strip() else item["type"]
                    message = "bpftrace reported %s." % label[:80]
                event = {"type": _MESSAGE_TYPES[item["type"]], "name": None,
                         "data": message[:_TEXT_LINE_CAP]}
                if item["type"] == "helper_error":
                    event.update(helper=helper, retcode=retcode)
                events.append(event)
                continue
            if item.get("type") not in _TYPES or "data" not in item:
                raise ValueError()
            typ = item["type"]
            name, data = item.get("name"), item["data"]
            if isinstance(name, _JsonPairs):
                raise ValueError()
            if typ in ("map", "hist", "stats"):
                if not isinstance(data, dict) or len(data) != 1:
                    raise ValueError()
                name, raw = next(iter(data.items()))
                if not isinstance(name, str):
                    raise ValueError()
                name = redact(name)
                if typ == "map":
                    if isinstance(raw, (dict, _JsonPairs)):
                        pairs = raw.pairs if isinstance(raw, _JsonPairs) else raw.items()
                        decoded = {}
                        for raw_k, raw_v in pairs:
                            key = redact(str(raw_k))
                            val = _map_value(raw_v, redact)
                            if key in decoded:
                                if (isinstance(decoded[key], int) and not isinstance(decoded[key], bool)
                                        and isinstance(val, int) and not isinstance(val, bool)):
                                    decoded[key] = decoded[key] + val
                                else:
                                    decoded[key] = val
                                    dup_counter[0] += 1
                            else:
                                decoded[key] = val
                        data = decoded
                    else:
                        data = {"": _map_value(raw, redact)}
                elif typ == "hist":
                    if isinstance(raw, (dict, _JsonPairs)):
                        pairs = raw.pairs if isinstance(raw, _JsonPairs) else raw.items()
                        decoded = {}
                        # A repeated (or redaction-colliding) key accumulates
                        # bucket counts and is sorted once after the loop, so
                        # hostile repeats cost linear time, not quadratic.
                        repeated = {}
                        for raw_k, raw_v in pairs:
                            key = redact(str(raw_k))
                            buckets = _hist_bucket_list(raw_v, dup_counter)
                            if key in repeated:
                                _add_hist_buckets(repeated[key], buckets)
                            elif key in decoded:
                                repeated[key] = _add_hist_buckets(_add_hist_buckets({}, decoded[key]), buckets)
                            else:
                                decoded[key] = buckets
                        for key, counts in repeated.items():
                            decoded[key] = _sorted_hist_buckets(counts)
                        data = decoded
                    else:
                        data = _hist_bucket_list(raw, dup_counter)
                else:
                    data = _stats(raw, redact=redact, counter=dup_counter)
            elif typ in ("attached_probes", "lost_events"):
                if isinstance(data, _JsonPairs):
                    raise ValueError()
                if isinstance(data, dict):
                    if len(data) != 1:
                        raise ValueError()
                    name, data = next(iter(data.items()))
                name = _redact_decoded(name, redact, counter=dup_counter)
                data = _int(data)
            elif typ in ("printf", "error", "time"):
                if not isinstance(data, (str, int, float, dict, list)):
                    raise ValueError()
                if typ == "error" and isinstance(data, str):
                    diagnostic = _DIAGNOSTIC_LINE.fullmatch(data)
                    if diagnostic:
                        diagnostics["stack" if diagnostic.group("stack") else "files"] += 1
                        continue
                name = _redact_decoded(name, redact, counter=dup_counter)
                data = _redact_decoded(data, redact, counter=dup_counter)
            events.append({"type": typ, "name": name, "data": data})
        except EbpfOutputError:
            raise
        except (ValueError, TypeError, OverflowError, RecursionError):
            retry = bool(diagnostics["stack"])
            raise EbpfOutputError("bpftrace output contains a malformed or truncated event.", retry)
    for name, count in diagnostics.items():
        if count:
            message = ("Stack lookup failed (-17): %d diagnostics; stack samples were lost (the lost sample count is unknown)."
                       if name == "stack" else
                       "Opening /proc/<pid>/root failed: Too many open files (%d diagnostics); some symbols could not be resolved.")
            events.append({"type": "warning", "name": name, "data": message % count, "count": count})
    if dup_counter[0]:
        noun = "collision" if dup_counter[0] == 1 else "collisions"
        events.append({
            "type": "warning",
            "name": "duplicate_key",
            "data": "Duplicate JSON keys (%d %s): kept the last value for non-summable entries." % (dup_counter[0], noun),
            "count": dup_counter[0],
        })
    return events


def _frame_module(sym):
    """Split a trailing module in linear time, without parsing C++ arguments."""
    if sym.endswith(")"):
        start = sym.rfind("(")
        module = sym[start + 1:-1]
        if start > 0 and (module.startswith(("/", "[")) or module == "inlined"):
            if "(" not in module and ")" not in module:
                return sym[:start].rstrip(), module
    return sym, None


def stack_frames(stack_text):
    """Frames root first, preserving demangled names and available modules.

    perf: ``\t<hex> <symbol>+<offset> (<module>)``; bpftrace mode:
    ``<symbol>+<offset>``. Sources: src/bpftrace.cpp get_stack at v0.14.0
    lines 1748-1755, v0.17.0 1779-1786, v0.20.2 2014-2022 and v0.26.0
    1095-1109. v0.26.0 src/usyms.cpp:21-60 adds inline/source annotations
    but only perf includes the module. JSON tuple keys lose spaces in
    v0.26.0 src/output/json.cpp:111, so new recordings use bpftrace mode.
    Old spaceless perf frames are retained explicitly as ambiguous, never
    split by guessing an address width or consuming hex-letter symbols.
    """
    if not isinstance(stack_text, str):
        raise EbpfOutputError("Stack data must be text.")
    frames = []
    for line in stack_text.splitlines():
        if len(line) > _STACK_LINE_CAP:
            frames.append("[frame too long]")
            continue
        perf_line = line.startswith("\t")
        line = line.strip()
        if not line:
            continue
        if line in ("<unwind failure>", "<unwindfailure>"):
            frames.append("[unwind failure]")
            break
        parts = line.split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", parts[0]):
            sym = parts[1]
        elif perf_line:
            frames.append("[ambiguous perf frame] " + line)
            continue
        else:
            sym = line
        if sym.startswith("[inlined]"):
            sym = sym[len("[inlined]"):].lstrip()
        # Source locations are optional with the newer symbolizer.
        sym = sym.split("@/", 1)[0]
        sym, module = _frame_module(sym)
        if sym == "0" or re.fullmatch(r"0x[0-9a-fA-F]+", sym):
            frames.append("[unknown]")
            continue
        sym = re.sub(r"\+(?:0x[0-9a-fA-F]+|[0-9]+)$", "", sym)
        if module and module != "inlined":
            sym += " (" + module + ")"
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
        if any(frame.startswith("[ambiguous perf frame]") or frame == "[frame too long]"
               for frame in stack.get("frames", [])):
            return None
        frames = [_frame_module(frame)[0] for frame in stack.get("frames", [])
                  if frame not in _THREAD_DEFAULTS and frame not in ("[unknown]", "[unwind failure]")]
        total += count
        # Demangled parameters/templates qualify a name; a longer identifier
        # or a namespace prefix does not. Retain the readable name for display.
        if not any(frame == entry or (frame.startswith(entry) and
                   frame[len(entry):].startswith(("(", "<", " [clone", "[clone")))
                   for frame in frames for entry in entries):
            stopped += count
    return stopped / float(total)
