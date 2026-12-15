"""Terminal-safe text layout shared by engines and command-line adapters."""
import re

# C0 except tab/newline, DEL, C1, and directional format controls that can
# reorder displayed server output or confirmation text.
_TERMINAL_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def terminal_text(text):
    """Return *text* safe to print on a terminal.

    Text from a server (another session's SQL, SHOW ENGINE INNODB STATUS,
    error messages) can carry ESC, BEL, a carriage return or the 8-bit CSI
    and OSC characters, which a terminal runs as commands: move the cursor,
    rewrite a confirmation prompt, or set the clipboard (OSC 52). Each such
    character becomes a visible ``\\uXXXX`` escape; newline and tab stay.
    Directional format characters use the same escapes so server text cannot
    reorder its own display or conceal the direction of a command or path.
    JSON from ``json.dumps`` keeps its meaning: it already escapes C0
    characters, and ``\\u007f`` and ``\\u0080``-``\\u009f`` are JSON escapes
    for the same characters, so a JSON parser reads the original values.
    """
    if not text:
        return text
    return _TERMINAL_CONTROLS.sub(lambda m: "\\u%04x" % ord(m.group()), text)


def _table(headers, rows):
    """Left-align every column except those whose header starts with '>'."""
    right = [h.startswith('>') for h in headers]
    headers = [h.lstrip('>') for h in headers]
    # Escaped before measuring, so a control character cannot break the columns.
    rows = [[terminal_text(cell) for cell in row] for row in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]

    def line(cells):
        out = []
        for i, cell in enumerate(cells):
            last = i == len(cells) - 1
            if right[i]:
                out.append(cell.rjust(widths[i]))
            else:
                out.append(cell if last else cell.ljust(widths[i]))
        return '  '.join(out).rstrip()
    return '\n'.join([line(headers)] + [line(r) for r in rows]) + '\n'

