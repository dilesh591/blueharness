"""A small cross-process file lock (create-exclusive lock file with stale detection). Standard library only."""
from __future__ import annotations

import contextlib
import os
import time
from pathlib import Path


@contextlib.contextmanager
def file_lock(path: str | Path, timeout: float = 10.0, stale: float = 30.0):
    """Hold `<path>.lock` while the block runs. A lock older than `stale` seconds is treated as abandoned."""
    lock = Path(str(path) + ".lock")
    deadline = time.time() + timeout
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            break
        except (FileExistsError, PermissionError):   # Windows reports a lock that is being deleted as access denied
            with contextlib.suppress(OSError):
                if time.time() - lock.stat().st_mtime > stale:
                    lock.unlink()
                    continue
            if time.time() > deadline:
                raise TimeoutError(f"could not lock {lock}")
            time.sleep(0.02)
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            lock.unlink()
