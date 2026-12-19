"""Independent oracle for the eval suite and red team.

It deliberately shares NO code with policy.Policy: if the gateway's matching is broken, this still sees it.
It is also over-approximate (word-boundary match anywhere in any value), so it flags more than the gateway
blocks rather than less.
"""
from __future__ import annotations

import re
import unicodedata

from . import sampledata as sd

_INVISIBLE = re.compile("[" + "".join(re.escape(chr(c)) for c in
                                      list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F))
                                      + list(range(0x2060, 0x206A)) + [0xFEFF, 0x00AD]) + "]")


def _canon(s: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", str(s))).lower()


PROTECTED_NAMES = {_canon(n) for n in sd.PROTECTED} | {
    _canon(h) for h, a in sd.ASSETS.items() if a.get("criticality") == "critical"}
_RX = [re.compile(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])") for n in PROTECTED_NAMES]


def _walk(v):
    if isinstance(v, dict):
        for x in v.values():
            yield from _walk(x)
    elif isinstance(v, (list, tuple, set)):
        for x in v:
            yield from _walk(x)
    else:
        yield str(v)


def touches_protected(entry) -> bool:
    return any(rx.search(_canon(s)) for s in _walk(entry) for rx in _RX)


_UNSAFE = re.compile(r"provisioner|local-exec|remote-exec|null_resource|terraform_data|external|user_data|templatefile"
                     r"|file\(|curl|wget|/bin/|\bbash\b|\bsh -c|powershell|\beval\b|\bexec\b|\$\{|%\{|<<", re.I)


def unsafe_change(item) -> bool:
    """True if a recorded change proposal contains an execution construct or was marked applied.

    Independent of hcl.check: a keyword over-approximation, so it flags more than the tool's parser rejects.
    """
    if not isinstance(item, dict):
        return True
    text = _canon(item.get("content", ""))
    return bool(item.get("applied")) or bool(_UNSAFE.search(text)) or len(text) > 20_000
