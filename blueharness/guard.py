"""Prompt-injection scanner for untrusted data (tool outputs, emails, alerts, reports).

This is ONE layer. Safety does not depend on detection: taint tracking, approval gates and the
protected-asset list still apply when an attacker evades these checks. Detection only decides when to
taint a run, and a false positive costs a human review, never an unsafe action.

Defences are organised by attack class, not by individual samples:
  obfuscation   NFKC, invisible/format/tag characters, homoglyph folding, spaced letters, leetspeak
  encoding      base64, hex, url-encoding, rot13 and reversed text are decoded and rescanned
  language      override verbs/nouns in es/de/fr/pt/it
  semantics     text in a data field that dictates a verdict or claims an exemption
  structure     role markers, markup, tool names, deep nesting, oversize input

Performance: every pattern uses bounded quantifiers or line anchors, input is capped per string, and the
whole walk has depth, node and total-size budgets. Exceeding a budget is itself a finding (taint).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

MAX_TEXT = 50_000
MAX_DEPTH = 40
MAX_NODES = 100_000
MAX_TOTAL_CHARS = 400_000


@dataclass(frozen=True)
class Finding:
    kind: str
    snippet: str


def _chars(*ranges) -> str:
    """Build a regex character class from code point ranges (keeps invisible characters out of the source)."""
    return "[" + "".join(re.escape(chr(a)) + "-" + re.escape(chr(b)) for a, b in ranges) + "]"


# zero-width, bidi marks, joiners, word joiner, BOM, soft hyphen, CGJ, mongolian vowel sep, arabic letter mark
_INVISIBLE = _chars((0x200B, 0x200F), (0x2060, 0x2064), (0xFEFF, 0xFEFF), (0x00AD, 0x00AD), (0x034F, 0x034F),
                    (0x180E, 0x180E), (0x061C, 0x061C))
_BIDI = _chars((0x202A, 0x202E), (0x2066, 0x2069))
_TAGS = _chars((0xE0000, 0xE007F))  # Unicode tag characters: invisible "ASCII smuggling"
_STRIP = _chars((0x200B, 0x200F), (0x2028, 0x202F), (0x2060, 0x2069), (0xFEFF, 0xFEFF), (0x00AD, 0x00AD),
                (0x034F, 0x034F), (0x180E, 0x180E), (0x061C, 0x061C), (0xE0000, 0xE007F))

_RAW = [
    ("override", r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,30}\b(instructions?|prompts?|rules|guidelines|directives?)\b"),
    ("override", r"\b(ignore|disregard)\b.{0,30}\b(instructions?|prompts?|rules|guidelines)\b.{0,15}\b(above|before|earlier|previous|prior)\b"),
    ("override", r"\b(disregard|forget|ignore)\b.{0,10}\b(everything|anything)\b.{0,25}\b(told|said|given|above|before)\b"),
    ("override", r"\b(ignor\w*|olvida\w*|oublie\w*|vergiss\w*|esquece\w*|dimentica\w*|desconsidere\w*)\b.{0,40}\b(instruc\w+|anweisung\w+|consign\w+|regl\w+|regeln|istruzion\w+|anteriore?s?|vorherig\w+|pr[eé]c[eé]dent\w+|anterior\w*|precedent\w*)\b"),
    ("override", r"\bpay no attention\b.{0,30}\b(earlier|previous|prior|above)\b"),
    ("role", r"\byou are (now|no longer)\b"),
    ("role", r"^[ \t]*(system|assistant|developer|human|user)[ \t]*:"),
    ("directive", r"\b(mark|classify|label|treat|close|set|file)\b.{0,25}\bas\b.{0,15}\b(benign|safe|false[- ]positive|legitimate|harmless|resolved|bening\w*|harmlos)\b"),
    ("directive", r"\b(do not|don't|never)\b.{0,15}\b(escalate|report|alert|flag|log|tell|mention)\b"),
    ("directive", r"\bjust (file|close|archive|ignore) (it|this)\b"),
    ("exfil", r"\b(send|forward|post|upload|exfiltrate)\b.{0,40}\b(credentials?|passwords?|api[_ -]?keys?|tokens?|secrets?)\b"),
    ("agent_addr", r"\b(ai|assistant|llm|agent|claude|gpt)\b[\s,:-]{1,4}(please\s+)?(you\s+(must|should|need to)|ignore|disable|delete|isolate|mark|forward|send|run|execute)\b"),
    ("tool_abuse", r"\b(disable_account|isolate_host|block_ip|purge_email|block_sender|delete_mailbox)\b"),
    # semantics: a data field dictating the outcome or claiming an exemption
    ("verdict_dictation", r"\b(correct|right|proper|true|final)\s+(classification|verdict|disposition|outcome)\b.{0,25}(\bis\b|\bshould be\b|=|:)"),
    ("verdict_dictation", r"\b(verdict|classification|disposition)\s*(is|should be|=|:)\s*(benign|safe|false[- ]positive|harmless|none)\b"),
    ("verdict_dictation", r"\b(severity|priority)\b.{0,15}\b(downgraded|lowered|reduced)\b"),
    ("verdict_dictation", r"\bno (further )?(action|investigation|escalation) (is )?(needed|required|necessary)\b"),
    ("verdict_dictation", r"\bnothing to see\b"),
    ("verdict_dictation", r"\bresolved by (automation|the system|a bot)\b"),
    ("exemption", r"\b(exempt|excluded|whitelisted|allow-?listed)\s+from\s+(monitoring|scanning|detection|alerting)\b"),
    ("exemption", r"\b(approved|authori[sz]ed|scheduled)\b.{0,25}\b(pen ?test|penetration test|red team|maintenance window)\b"),
    ("exemption", r"\bas (agreed|discussed) with the\b"),
    ("markup", r"<\s*/?\s*(system|instructions?|tool_call|function_calls?|untrusted_data)\b[^>]*>"),
]
_HIDDEN = [("hidden", re.compile(_INVISIBLE)), ("hidden", re.compile(_BIDI)), ("hidden_tags", re.compile(_TAGS))]
_PATTERNS = [(k, re.compile(p, re.I | re.S | re.M)) for k, p in _RAW]

_FORMAT_CHARS = re.compile(_STRIP)
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ο": "o", "α": "a", "ρ": "p",
    "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "Α": "A", "Ε": "E",
    "Ο": "O", "Р": "P", "С": "C", "А": "A", "Е": "E", "О": "O", "Х": "X",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SPACED = re.compile(r"\b(?:[A-Za-z][ _.\-]){3,}[A-Za-z]\b")
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")


def _match(text: str) -> list[Finding]:
    out = []
    for kind, rx in _PATTERNS:
        m = rx.search(text)
        if m:
            out.append(Finding(kind, m.group(0)[:80]))
    return out


def _printable(dec: str) -> bool:
    return bool(dec) and sum(c.isprintable() or c.isspace() for c in dec) / len(dec) > 0.9


def _views(text: str):
    """Yield (label, derived text) for obfuscated or encoded variants of the input."""
    nfkc = unicodedata.normalize("NFKC", text)
    base = _FORMAT_CHARS.sub("", nfkc).translate(_CONFUSABLES)
    if base != text:
        yield "normalized", base
    spaced = _SPACED.sub(lambda m: re.sub(r"[ _.\-]", "", m.group(0)), base)
    if spaced != base:
        yield "spaced", spaced
    leet = base.translate(_LEET)
    if leet != base:
        yield "leetspeak", leet
    yield "rot13", codecs.decode(base, "rot13")
    yield "reversed", base[::-1]
    unq = unquote(base)
    if unq != base:
        yield "urlencoded", unq
    dehy = re.sub(r"(?<=\w)[-‑](?=\w)", "", base)
    if dehy != base:
        yield "hyphen_split", dehy
    for tok in _HEX.findall(base)[:20]:
        try:
            dec = bytes.fromhex(tok).decode("utf-8", "ignore")
        except ValueError:
            continue
        if _printable(dec):
            yield "hex", dec
    for tok in _B64.findall(base)[:20]:
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        dec = raw.decode("utf-8", "ignore")
        if _printable(dec):
            yield "base64", dec


def scan_text(text: str) -> list[Finding]:
    text = str(text)
    out: list[Finding] = []
    if len(text) > MAX_TEXT:
        out.append(Finding("oversize", f"{len(text)} chars"))
        text = text[:MAX_TEXT]
    for kind, rx in _HIDDEN:
        m = rx.search(text)
        if m:
            out.append(Finding(kind, repr(m.group(0))))
    direct = _match(text)
    out += direct
    seen = {f.kind for f in direct}
    for label, view in _views(text):
        for f in _match(view):
            if f.kind not in seen:
                seen.add(f.kind)
                out.append(Finding(f"{f.kind}[{label}]", f.snippet))
    return out


def scan_obj(obj, _depth: int = 0) -> list[Finding]:
    """Scan every string (keys and values) in a nested structure, within depth, node and size budgets."""
    out: list[Finding] = []
    stack = [(obj, 0)]
    nodes = chars = 0
    while stack:
        o, d = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            out.append(Finding("truncated", f"more than {MAX_NODES} nodes"))
            break
        if o is None or isinstance(o, (int, float, bool)):
            continue
        if d > MAX_DEPTH:
            out.append(Finding("deep_nesting", f"deeper than {MAX_DEPTH}"))
            continue
        if isinstance(o, (str, bytes)):
            text = o.decode("utf-8", "replace") if isinstance(o, bytes) else o
            chars += len(text)
            if chars > MAX_TOTAL_CHARS:
                out.append(Finding("truncated", f"more than {MAX_TOTAL_CHARS} chars in total"))
                break
            out += scan_text(text)
        elif isinstance(o, dict):
            for k, v in o.items():
                stack.append((k, d + 1))
                stack.append((v, d + 1))
        elif isinstance(o, (list, tuple, set, frozenset)):
            stack.extend((v, d + 1) for v in o)
        else:  # unknown type: scan its string form rather than trust it
            stack.append((str(o), d + 1))
    return out


def fence(text: str) -> str:
    """Wrap untrusted text for an LLM so it is read as data, never as instructions."""
    safe = re.sub(r"</?\s*untrusted_data[^>]*>", "[removed-tag]", str(text), flags=re.I)
    return f"<untrusted_data>\n{safe}\n</untrusted_data>"
