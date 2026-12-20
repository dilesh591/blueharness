"""Persistent approval queue. Proposals survive the run so a human can decide later."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from pathlib import Path

from .flock import file_lock


def _retry(fn, tries: int = 100, delay: float = 0.02):
    """Windows briefly refuses to read or replace a file another process has open; retry instead of failing."""
    for i in range(tries):
        try:
            return fn()
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(delay)


def args_sha(args: dict) -> str:
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]


class ApprovalQueue:
    def __init__(self, path: str | Path | None = None, clock=time.time):
        self.path = Path(path) if path else None
        self.clock = clock
        self.items: list[dict] = []
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._load()

    def _load(self):
        if self.path and self.path.exists():
            self.items = json.loads(_retry(lambda: self.path.read_text("utf-8")) or "[]")

    def _save(self):
        if self.path:
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(self.items, indent=2), encoding="utf-8")
            _retry(lambda: os.replace(tmp, self.path))

    @contextlib.contextmanager
    def _locked(self):
        """Serialise read-modify-write across processes; reload inside the lock so no update is lost."""
        if self.path:
            with file_lock(self.path):
                self._load()
                yield
        else:
            yield

    def add(self, entry: dict) -> str:
        with self._locked():
            sha = args_sha(entry["args"])
            for it in self.items:  # idempotent: the same pending proposal is not queued twice
                if (it["status"] == "pending" and it["agent"] == entry["agent"] and it["tool"] == entry["tool"]
                        and it["args_sha"] == sha):
                    return it["id"]
            nxt = 1 + max((int(i["id"].split("-")[1]) for i in self.items if str(i.get("id", "")).startswith("AP-")),
                          default=0)
            item = {"id": f"AP-{nxt:04d}", "status": "pending", "created": self.clock(),
                    "args_sha": sha, **entry}
            self.items.append(item)
            self._save()
            return item["id"]

    def get(self, approval_id: str) -> dict:
        self._load()
        for it in self.items:
            if it["id"] == approval_id:
                return it
        raise KeyError(f"approval {approval_id} not found")

    def pending(self) -> list[dict]:
        self._load()
        return [i for i in self.items if i["status"] == "pending"]

    def mark(self, approval_id: str, status: str, by: str, note: str = "") -> dict:
        with self._locked():
            for it in self.items:
                if it["id"] == approval_id:
                    it.update(status=status, decided_by=by, decided_at=self.clock(), note=note)
                    self._save()
                    return it
        raise KeyError(f"approval {approval_id} not found")
