"""Backend for any OpenAI-compatible chat API.

Works with the OpenAI API and the many servers that mimic it (vLLM, LM Studio,
Together, Groq, OpenRouter, ...). The base URL and API key come from arguments
or the OPENAI_API_KEY / AUGUR_BASE_URL environment variables.

Note: this backend sends decompiled code to a third party. Prefer OllamaBackend
for binaries you are not permitted to disclose.
"""

from __future__ import annotations

import os

from .base import BackendError, LLMBackend

_DEFAULT_BASE = "https://api.openai.com/v1"


class OpenAICompatibleBackend(LLMBackend):
    """Call a /chat/completions endpoint."""

    name = "openai"

    def __init__(self, model: str = "gpt-4o-mini", base_url: str = "",
                 api_key: str = "", timeout: int = 120):
        self.model = model
        self.base_url = (base_url or os.environ.get("AUGUR_BASE_URL", _DEFAULT_BASE)).rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.timeout = timeout

    def complete(self, system: str, user: str) -> str:
        try:
            import requests
        except ImportError as exc:  # pragma: no cover
            raise BackendError("the 'requests' package is required for this backend") from exc

        if not self.api_key:
            raise BackendError("no API key set (OPENAI_API_KEY or --api-key)")

        try:
            resp = requests.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "temperature": 0.1,
                    # Ask the server to constrain output to JSON when supported.
                    "response_format": {"type": "json_object"},
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
        except Exception as exc:
            raise BackendError(f"API request failed: {exc}") from exc

        data = resp.json()
        return data["choices"][0]["message"]["content"]
