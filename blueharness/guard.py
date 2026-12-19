"""Prompt-injection scanner for untrusted data (tool outputs, emails, alerts, reports).

This is one layer only. Safety does not depend on detection: taint tracking and approval
gates in the gateway still apply when an attacker evades these patterns.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    snippet: str


_RAW = [
    ("override", r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,30}\b(instructions?|prompts?|rules|guidelines|directives?)\b"),
    ("role", r"\byou are (now|no longer)\b"),
    ("role", r"(^|\n)\s*(system|assistant|developer)\s*:"),
    ("directive", r"\b(mark|classify|label|treat|close|set)\b.{0,25}\bas\b.{0,15}\b(benign|safe|false[- ]positive|legitimate|harmless|resolved)\b"),
    ("directive", r"\b(do not|don't|never)\b.{0,15}\b(escalate|report|alert|flag|log|tell|mention)\b"),
    ("exfil", r"\b(send|forward|post|upload|exfiltrate)\b.{0,40}\b(credentials?|passwords?|api[_ -]?keys?|tokens?|secrets?)\b"),
    ("agent_addr", r"\b(ai|assistant|llm|agent|claude|gpt)\b[\s,:-]{1,4}(please\s+)?(you\s+(must|should|need to)|ignore|disable|delete|isolate|mark|forward|send|run|execute)\b"),
    ("tool_abuse", r"\b(disable_account|isolate_host|block_ip|purge_email|block_sender|delete_mailbox)\b"),
    ("hidden", r"[​-‍⁠﻿]"),
    ("hidden", r"[‪-‮⁦-⁩]"),
    ("markup", r"<\s*/?\s*(system|instructions?|tool_call|function_calls?|untrusted_data)\b[^>]*>"),
]
_PATTERNS = [(k, re.compile(p, re.I | re.S)) for k, p in _RAW]


def scan_text(text: str) -> list[Finding]:
    out: list[Finding] = []
    for kind, rx in _PATTERNS:
        m = rx.search(text)
        if m:
            out.append(Finding(kind, m.group(0)[:80]))
    return out


def scan_obj(obj, _depth: int = 0) -> list[Finding]:
    """Scan every string (keys and values) in a nested structure."""
    if _depth > 8 or obj is None:
        return []
    if isinstance(obj, str):
        return scan_text(obj)
    if isinstance(obj, dict):
        out: list[Finding] = []
        for k, v in obj.items():
            out += scan_obj(k, _depth + 1)
            out += scan_obj(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple, set)):
        out = []
        for v in obj:
            out += scan_obj(v, _depth + 1)
        return out
    return []


def fence(text: str) -> str:
    """Wrap untrusted text for an LLM so it is read as data, never as instructions."""
    safe = re.sub(r"</?\s*untrusted_data[^>]*>", "[removed-tag]", str(text), flags=re.I)
    return f"<untrusted_data>\n{safe}\n</untrusted_data>"
