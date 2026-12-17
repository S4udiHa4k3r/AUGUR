"""On-disk result cache.

Model calls are slow and, for paid APIs, cost money. Analysis is a pure
function of (backend, model, code), so we cache by a hash of those. Re-running
AUGUR over a binary you have already looked at is then instant and free.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Optional


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
    d = Path(base) / "augur"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _key(backend: str, model: str, code: str) -> str:
    h = hashlib.sha256()
    h.update(backend.encode())
    h.update(b"\0")
    h.update((model or "").encode())
    h.update(b"\0")
    h.update(code.encode())
    return h.hexdigest()


class Cache:
    """Tiny JSON file cache keyed by (backend, model, code)."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def get(self, backend: str, model: str, code: str) -> Optional[dict]:
        if not self.enabled:
            return None
        path = _cache_dir() / f"{_key(backend, model, code)}.json"
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def put(self, backend: str, model: str, code: str, value: dict) -> None:
        if not self.enabled:
            return
        path = _cache_dir() / f"{_key(backend, model, code)}.json"
        try:
            path.write_text(json.dumps(value), encoding="utf-8")
        except OSError:
            pass  # a cache write failure must never break analysis
