"""Make untrusted text safe to show to a human (terminal escapes, bidi tricks, log forging)."""
from __future__ import annotations

import re

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]")


def _cls(*ranges) -> str:
    return "[" + "".join(re.escape(chr(a)) + "-" + re.escape(chr(b)) for a, b in ranges) + "]"


# C0/C1 controls except \n and \t, zero-width and bidi characters, BOM, Unicode tag characters
_CONTROL = re.compile(_cls((0x00, 0x08), (0x0B, 0x1F), (0x7F, 0x9F), (0x200B, 0x200F), (0x202A, 0x202E),
                           (0x2060, 0x2069), (0xFEFF, 0xFEFF), (0xE0000, 0xE007F)))


def safe_text(value, limit: int = 400) -> str:
    """Strip ANSI sequences and control/bidi characters, flatten newlines, and truncate."""
    s = _ANSI.sub("", str(value))
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = _CONTROL.sub("?", s)
    return s if len(s) <= limit else s[:limit] + f"... [{len(s) - limit} more chars]"


def safe_block(value, limit: int = 4000) -> str:
    """Like safe_text but keeps line breaks, for multi-line ticket bodies."""
    s = _ANSI.sub("", str(value)).replace("\r", "\n").replace("\t", " ")
    s = _CONTROL.sub("?", s)
    return s if len(s) <= limit else s[:limit] + f"\n... [{len(s) - limit} more chars]"
