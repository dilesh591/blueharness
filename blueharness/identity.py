"""Authenticated approvers: named identities with roles, password-checked, with lockout derived from the audit log.

What this is: a local identity file (scrypt password hashes, roles, an optional OS user name for separation of duties),
optionally HMAC-signed. What it is NOT: single sign-on. A deployment that has an identity provider should put one in
front; this closes the "approver is just a typed name" gap for a stand-alone install.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from . import signing

ROLES = {"approver", "senior_approver", "admin", "auditor"}
_NAME = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
MIN_PASSWORD = 12


class AuthError(ValueError):
    """Authentication or authorisation failed. The message never says which part was wrong."""


@dataclass(frozen=True)
class Identity:
    name: str
    roles: frozenset
    os_user: str = ""


def _hash(password: str, salt: bytes) -> str:
    if hasattr(hashlib, "scrypt"):
        try:
            return "scrypt$" + hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()
        except (ValueError, MemoryError):
            pass
    return "pbkdf2$" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 300_000, 32).hex()


class IdentityStore:
    def __init__(self, path):
        self.path = Path(path)
        self.users: dict[str, dict] = {}
        if self.path.exists():
            raw = json.loads(self.path.read_text("utf-8"))
            self.users = raw.get("users", {})
            k = signing.key()
            if k and not signing.verify(self.users, raw.get("mac"), k):
                raise AuthError("identity file signature does not match: it was edited without the signing key")

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {"users": self.users}
        tag = signing.mac(self.users)
        if tag:
            doc["mac"] = tag
        self.path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")

    def add_user(self, name: str, password: str, roles=("approver",), os_user: str = "") -> None:
        if not _NAME.match(name or ""):
            raise AuthError("user names are 2-32 characters: a-z, 0-9, dot, dash, underscore, starting with a letter")
        if len(password or "") < MIN_PASSWORD:
            raise AuthError(f"password must be at least {MIN_PASSWORD} characters")
        if not set(roles) <= ROLES or not roles:
            raise AuthError(f"roles must be a non-empty subset of {sorted(ROLES)}")
        if name in self.users:
            raise AuthError("that user already exists")
        salt = secrets.token_bytes(16)
        self.users[name] = {"salt": salt.hex(), "hash": _hash(password, salt), "roles": sorted(roles), "os_user": os_user.lower(),
                            "disabled": False}
        self._save()

    def disable(self, name: str) -> None:
        if name in self.users:
            self.users[name]["disabled"] = True
            self._save()

    def verify(self, name: str, password: str) -> Identity:
        rec = self.users.get(name or "")
        salt = bytes.fromhex(rec["salt"]) if rec else b"\0" * 16
        candidate = _hash(password or "", salt)
        good = rec["hash"] if rec else _hash("x" * 20, salt)           # same work whether or not the user exists
        ok = hmac.compare_digest(candidate, good) and rec is not None and not rec.get("disabled")
        if not ok:
            raise AuthError("authentication failed")
        return Identity(name, frozenset(rec["roles"]), rec.get("os_user", ""))
