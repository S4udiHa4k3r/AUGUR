"""Backend registry.

`get_backend(name, ...)` is the single place the CLI resolves a backend name to
an instance, so adding a provider means adding one entry here.
"""

from __future__ import annotations

from .base import BackendError, LLMBackend
from .mock import MockBackend
from .ollama import OllamaBackend
from .openai_compatible import OpenAICompatibleBackend

__all__ = [
    "LLMBackend", "BackendError",
    "MockBackend", "OllamaBackend", "OpenAICompatibleBackend",
    "get_backend", "BACKENDS",
]

#: name -> factory. Factories take (model, **kwargs).
BACKENDS = {
    "mock": lambda model=None, **kw: MockBackend(),
    "ollama": lambda model="qwen2.5-coder:7b", **kw: OllamaBackend(model=model, **kw),
    "openai": lambda model="gpt-4o-mini", **kw: OpenAICompatibleBackend(model=model, **kw),
}


def get_backend(name: str, model: str = None, **kwargs) -> LLMBackend:
    """Resolve a backend by name, raising a clear error for unknown names."""
    key = name.lower()
    if key not in BACKENDS:
        raise BackendError(
            f"unknown backend '{name}'. Available: {', '.join(BACKENDS)}"
        )
    factory = BACKENDS[key]
    return factory(model=model, **kwargs) if model else factory(**kwargs)
