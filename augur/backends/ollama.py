"""Local-first backend via Ollama (https://ollama.com).

This is the recommended backend for sensitive work: the binary you are
analyzing never leaves your machine. Pull a code-capable model once
(`ollama pull qwen2.5-coder`) and AUGUR talks to the local daemon.
"""

from __future__ import annotations

from .base import BackendError, LLMBackend

_DEFAULT_HOST = "http://localhost:11434"


class OllamaBackend(LLMBackend):
    """Talk to a local Ollama daemon's /api/chat endpoint."""

    name = "ollama"

    def __init__(self, model: str = "qwen2.5-coder:7b", host: str = _DEFAULT_HOST,
                 timeout: int = 120):
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout

    def complete(self, system: str, user: str) -> str:
        # Imported lazily so the package installs without `requests` present
        # until a network backend is actually used.
        try:
            import requests
        except ImportError as exc:  # pragma: no cover
            raise BackendError("the 'requests' package is required for OllamaBackend") from exc

        try:
            resp = requests.post(
                f"{self.host}/api/chat",
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "stream": False,
                    # Low temperature: we want faithful analysis, not creativity.
                    "options": {"temperature": 0.1},
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
        except Exception as exc:
            raise BackendError(
                f"Ollama request failed ({exc}). Is the daemon running and the "
                f"model '{self.model}' pulled?"
            ) from exc

        data = resp.json()
        return data.get("message", {}).get("content", "")
