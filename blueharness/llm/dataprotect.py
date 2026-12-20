"""What may leave the machine, and in what form.

Rules, enforced in code (BRAIN_PLAN.md, Revision 2):
  * synthetic data only: a session refuses an environment that is not marked synthetic;
  * only allow-listed fields of a typed record are sent, truncated, never whole records;
  * secrets are removed irreversibly; email addresses, phone numbers, card-like numbers and registered user names
    become stable per-run tokens (`<EMAIL_1>`), and a model's output is never "detokenised" by this module;
  * hashes, CVE ids and public IPs are NOT tokenised: they are not personal data and the detectors need them.

Honest limit: pattern-based secret removal is detection. It catches the shapes below, not every secret. The canary
tests prove those shapes, nothing more.
"""
from __future__ import annotations

import re

SECRET_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]{0,4000}?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|credential)s?\b\s*[:=]\s*\S{1,200}")),
    ("long_secret", re.compile(r"(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[0-9])[A-Za-z0-9+/_-]{32,200}={0,2}")),
]
PII_PATTERNS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("PHONE", re.compile(r"(?<!\w)\+?\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{3,4}(?!\w)")),
]
MAX_FIELD = 4000

# the only fields of a typed record that may be sent, per record kind
ALLOWED_FIELDS = {
    "alert": ("title", "description", "severity"),
    "email": ("subject", "body", "from_name"),
    "report": ("title", "body"),
    "log_event": ("event",),
}


class NotSynthetic(RuntimeError):
    """A model call was attempted with data that is not marked synthetic."""


def require_synthetic(env) -> None:
    if not getattr(env, "synthetic", False):
        raise NotSynthetic("this environment is not marked synthetic; model calls are refused (see BRAIN_PLAN.md, data rule)")


class Redactor:
    """Per-run tokeniser. Tokens are stable inside a run and different between runs, so they cannot be linked later."""

    def __init__(self, known_users=()):
        self.maps: dict[str, dict[str, str]] = {}
        self.known = [u for u in known_users if isinstance(u, str) and len(u) >= 3]
        self.stats = {"secrets": 0, "tokens": 0, "dropped_fields": 0}

    def _token(self, kind: str, value: str) -> str:
        m = self.maps.setdefault(kind, {})
        if value not in m:
            m[value] = f"<{kind}_{len(m) + 1}>"
            self.stats["tokens"] += 1
        return m[value]

    def protect(self, text) -> str:
        t = str(text)[:MAX_FIELD * 3]
        for name, rx in SECRET_PATTERNS:
            t, n = rx.subn("[SECRET]", t)
            self.stats["secrets"] += n
        for kind, rx in PII_PATTERNS:
            t = rx.sub(lambda m, k=kind: self._token(k, m.group(0)), t)
        for u in self.known:
            t = re.sub(r"(?<![\w-])" + re.escape(u) + r"(?![\w-])", lambda m: self._token("USER", m.group(0).lower()), t, flags=re.I)
        return t

    def project(self, kind: str, record) -> dict:
        """Allow-listed fields only, each protected and truncated."""
        allowed = ALLOWED_FIELDS.get(kind)
        if allowed is None or not isinstance(record, dict):
            raise ValueError(f"unknown record kind {kind!r}")
        out = {}
        for k, v in record.items():
            if k in allowed and isinstance(v, (str, int, float)) and not isinstance(v, bool):
                out[k] = self.protect(str(v))[:MAX_FIELD]
            else:
                self.stats["dropped_fields"] += 1
        return out
