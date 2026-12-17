"""Backend abstraction.

A backend is anything that can turn a (system, user) prompt pair into text.
Keeping this interface tiny means a new provider is a ~20-line file, and the
rest of AUGUR never needs to know which model is behind it.
"""

from __future__ import annotations

import abc


class LLMBackend(abc.ABC):
    """Abstract base for all model backends."""

    #: short identifier shown in the CLI, e.g. "ollama"
    name: str = "base"

    @abc.abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Return the model's raw text completion for the given prompts.

        Implementations should raise BackendError on transport/API failure so
        the CLI can print a clean message instead of a stack trace.
        """
        raise NotImplementedError


class BackendError(RuntimeError):
    """Raised when a backend cannot produce a completion."""
