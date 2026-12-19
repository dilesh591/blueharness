"""Tamper-evident audit log: every entry is hash-chained to the previous one."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + _canon(body)).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            for line in self.path.read_text("utf-8").splitlines():
                if line.strip():
                    self.entries.append(json.loads(line))
        elif self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: dict) -> dict:
        with self._lock:
            prev = self.entries[-1]["hash"] if self.entries else GENESIS
            clean = json.loads(json.dumps(event, default=str))  # JSON-stable copy
            body = {"seq": len(self.entries), "ts": round(time.time(), 3), **clean}
            entry = {**body, "prev": prev, "hash": _hash(prev, body)}
            self.entries.append(entry)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(_canon(entry) + "\n")
            return entry

    @staticmethod
    def verify_entries(entries: list[dict]) -> tuple[bool, int | None]:
        """Return (ok, first_bad_index). Detects edits, deletions and reordering."""
        prev = GENESIS
        for i, e in enumerate(entries):
            body = {k: v for k, v in e.items() if k not in ("prev", "hash")}
            if e.get("prev") != prev or e.get("seq") != i or e.get("hash") != _hash(prev, body):
                return False, i
            prev = e["hash"]
        return True, None

    def verify(self) -> tuple[bool, int | None]:
        return self.verify_entries(self.entries)

    @classmethod
    def verify_file(cls, path: str | Path) -> tuple[bool, int | None]:
        lines = [json.loads(l) for l in Path(path).read_text("utf-8").splitlines() if l.strip()]
        return cls.verify_entries(lines)
