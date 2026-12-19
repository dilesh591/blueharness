"""Tamper-evident audit log: every entry is hash-chained to the previous one.

What the chain proves: nothing in the middle was edited, removed or reordered.
What it cannot prove alone: that the END was not cut off. An attacker with file access can drop the
last N entries and the chain still verifies. Defence: publish an anchor ("count:head_hash") to a
separate system (another host, a ticket, an email) and pass it to `verify --anchor`.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _key_from_env() -> bytes | None:
    k = os.environ.get("BLUEHARNESS_AUDIT_KEY")
    return k.encode("utf-8") if k else None


def _hash(prev: str, body: dict, key: bytes | None = None) -> str:
    """SHA-256 chain; with a key it is an HMAC, so an attacker without the key cannot re-chain edited history."""
    data = (prev + _canon(body)).encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


def _no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")  # parsers disagree on duplicates; refuse them outright
    return dict(pairs)


def _read_lines(path: Path) -> tuple[list[dict], str | None]:
    entries, err = [], None
    for n, line in enumerate(path.read_text("utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            obj = json.loads(line, object_pairs_hook=_no_dupes)
        except (json.JSONDecodeError, ValueError):
            err = f"line {n + 1} is not valid JSON or has duplicate keys (partial write or tampering)"
            break
        if not isinstance(obj, dict):
            err = f"line {n + 1} is not a JSON object"
            break
        entries.append(obj)
    return entries, err


class AuditLog:
    def __init__(self, path: str | Path | None = None, key: bytes | None = None):
        self.key = key if key is not None else _key_from_env()
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self.load_error: str | None = None
        self._lock = threading.RLock()
        self._size = -1
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._resync()

    # ---- cross-process safety --------------------------------------------------------------
    @contextlib.contextmanager
    def _file_lock(self, timeout: float = 10.0, stale: float = 30.0):
        if not self.path:
            yield
            return
        lock = self.path.with_name(self.path.name + ".lock")
        deadline = time.time() + timeout
        while True:
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                break
            except FileExistsError:
                with contextlib.suppress(OSError):
                    if time.time() - lock.stat().st_mtime > stale:
                        lock.unlink()
                        continue
                if time.time() > deadline:
                    raise TimeoutError(f"could not lock audit log {lock}")
                time.sleep(0.02)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                lock.unlink()

    def _resync(self):
        """Reload from disk if another writer (process) appended since we last looked."""
        if self.path and self.path.exists():
            size = self.path.stat().st_size
            if size != self._size:
                self.entries, self.load_error = _read_lines(self.path)
                self._size = size
                if not self.load_error:  # refuse to extend a chain that is already broken
                    ok, bad = self.verify_entries(self.entries, key=self.key)
                    if not ok:
                        self.load_error = f"hash chain broken at entry {bad}"

    def append(self, event: dict) -> dict:
        with self._lock, self._file_lock():
            self._resync()
            if self.load_error:
                raise RuntimeError(f"audit log is damaged: {self.load_error}")
            prev = self.entries[-1]["hash"] if self.entries else GENESIS
            clean = json.loads(json.dumps(event, default=str))  # JSON-stable copy
            body = {"seq": len(self.entries), "ts": round(time.time(), 3), **clean}
            entry = {**body, "prev": prev, "hash": _hash(prev, body, self.key)}
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(_canon(entry) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self._size = self.path.stat().st_size
            self.entries.append(entry)
            return entry

    # ---- verification ----------------------------------------------------------------------
    @staticmethod
    def parse_anchor(anchor: str) -> tuple[int, str]:
        count, head = anchor.split(":", 1)
        return int(count), head.strip()

    @staticmethod
    def verify_entries(entries: list[dict], anchor: str | None = None, key: bytes | None = None) -> tuple[bool, int | None]:
        """Return (ok, first_bad_index). Detects edits, deletions, reordering and (with an anchor) truncation.

        Without a key an attacker who can write the file can recompute the whole chain; with
        BLUEHARNESS_AUDIT_KEY (held off-host) they cannot."""
        prev = GENESIS
        for i, e in enumerate(entries):
            if not isinstance(e, dict):
                return False, i
            body = {k: v for k, v in e.items() if k not in ("prev", "hash")}
            if e.get("prev") != prev or e.get("seq") != i or e.get("hash") != _hash(prev, body, key):
                return False, i
            prev = e["hash"]
        if anchor:
            count, head = AuditLog.parse_anchor(anchor)
            if len(entries) < count:
                return False, len(entries)          # tail was cut off
            if entries[count - 1]["hash"] != head:
                return False, count - 1             # history before the anchor was rewritten
        return True, None

    def anchor(self) -> str:
        self._resync()
        return f"{len(self.entries)}:{self.entries[-1]['hash'] if self.entries else GENESIS}"

    def verify(self, anchor: str | None = None) -> tuple[bool, int | None]:
        self._resync()
        if self.load_error:
            return False, len(self.entries)
        return self.verify_entries(self.entries, anchor, self.key)

    @classmethod
    def verify_file(cls, path: str | Path, anchor: str | None = None, key: bytes | None = None) -> tuple[bool, int | None]:
        entries, err = _read_lines(Path(path))
        if err:
            return False, len(entries)
        return cls.verify_entries(entries, anchor, key if key is not None else _key_from_env())
