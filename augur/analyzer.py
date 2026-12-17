"""The orchestration layer: prompt -> backend -> parse -> annotation.

`Analyzer` is the one object callers hold. It wires a backend to the cache and
the parser so that `analyze(code)` is all a plugin or the CLI ever needs.
"""

from __future__ import annotations

from .backends.base import LLMBackend
from .cache import Cache
from .models import FunctionAnnotation
from .parser import parse_annotation
from .prompts import SYSTEM_PROMPT, build_user_prompt


class Analyzer:
    """Analyze decompiled functions with a given backend, with caching."""

    def __init__(self, backend: LLMBackend, cache: Cache = None, model: str = ""):
        self.backend = backend
        self.cache = cache if cache is not None else Cache(enabled=True)
        # `model` is only used as part of the cache key; the backend already
        # knows which model it targets.
        self.model = model or getattr(backend, "model", "")

    def analyze(self, code: str, arch: str = "x86-64", context: str = "") -> FunctionAnnotation:
        """Return a structured annotation for one decompiled function."""
        if not code.strip():
            raise ValueError("empty function body")

        cached = self.cache.get(self.backend.name, self.model, code)
        if cached is not None and "raw" in cached:
            return parse_annotation(cached["raw"])

        user = build_user_prompt(code, arch=arch, context=context)
        raw = self.backend.complete(SYSTEM_PROMPT, user)

        # Cache the raw completion so a parser improvement re-applies on next run.
        self.cache.put(self.backend.name, self.model, code, {"raw": raw})
        return parse_annotation(raw)
