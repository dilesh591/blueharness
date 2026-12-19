"""Make untrusted text safe to show to a human (terminal escapes, bidi tricks, log forging)."""
from __future__ import annotations

import re

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def safe_text(value, limit: int = 400) -> str:
    """Strip ANSI sequences and control/bidi characters, flatten newlines, and truncate."""
    s = _ANSI.sub("", str(value))
    s = _CONTROL.sub("?", s.replace("\r", " ").replace("\n", " ").replace("\t", " "))
    return s if len(s) <= limit else s[:limit] + f"... [{len(s) - limit} more chars]"
