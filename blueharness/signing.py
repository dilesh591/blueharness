"""One small HMAC helper used to sign the approval queue, the policy file and the identity file.

The key comes from BLUEHARNESS_SIGNING_KEY. Without a key nothing is signed and the docs say so: a signature protects
against edits by someone who does NOT hold the key, so the key must live off the machine that stores the files.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os


def key() -> bytes | None:
    k = os.environ.get("BLUEHARNESS_SIGNING_KEY", "")
    return k.encode("utf-8") if k else None


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def mac(obj, k: bytes | None = None) -> str | None:
    k = k if k is not None else key()
    return hmac.new(k, canon(obj), hashlib.sha256).hexdigest() if k else None


def verify(obj, tag, k: bytes | None = None) -> bool:
    k = k if k is not None else key()
    return bool(k) and isinstance(tag, str) and hmac.compare_digest(tag, mac(obj, k) or "")
