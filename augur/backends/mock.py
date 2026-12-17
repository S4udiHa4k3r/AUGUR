"""Deterministic offline backend.

The mock backend needs no model, no network, and no GPU. It runs light regex
heuristics over the decompiled code and emits a valid schema-conforming JSON
response. Its purpose is threefold:

  * CI and unit tests run without downloading a multi-GB model.
  * New users get a working `augur analyze` on first run, before configuring
    a real backend.
  * It documents, by example, exactly what a real backend should return.

It is NOT a substitute for a real model - its "understanding" is shallow by
design - but it makes the whole pipeline runnable out of the box.
"""

from __future__ import annotations

import json
import re

from .base import LLMBackend

# (regex, finding) pairs for the shallow security pass.
_PATTERNS = [
    (re.compile(r"\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bgets\b"),
     ("high", "Unbounded string operation", "CWE-120",
      "Classic unbounded copy; destination size is not checked.")),
    (re.compile(r"\bmemcpy\b|\bmemmove\b"),
     ("medium", "Unchecked memory copy", "CWE-120",
      "memcpy/memmove with a length that may be attacker-influenced.")),
    (re.compile(r"\bmalloc\b|\balloca\b"),
     ("low", "Dynamic allocation", "CWE-789",
      "Allocation size should be validated against an upper bound.")),
    (re.compile(r"while\s*\(|for\s*\("),
     ("medium", "Loop without visible bound check", "CWE-125",
      "Iteration count derives from input; confirm it is bounded by the buffer.")),
    (re.compile(r"\bfree\b"),
     ("medium", "Manual free", "CWE-416",
      "Confirm the pointer is not used after this free.")),
]

# Cheap identifier guesses for the ubiquitous decompiler names.
_RENAMES = {
    "a1": ("arg1", "first argument"),
    "a2": ("arg2", "second argument"),
    "a3": ("arg3", "third argument"),
    "v1": ("tmp1", "local temporary"),
    "v2": ("tmp2", "local temporary"),
    "v3": ("counter", "used as a loop/length counter"),
    "v4": ("byte", "single byte read from a buffer"),
    "v5": ("cursor", "walks through a buffer"),
}


class MockBackend(LLMBackend):
    """Offline heuristic backend used for demos, tests, and first-run UX."""

    name = "mock"

    def complete(self, system: str, user: str) -> str:
        code = _extract_code(user)

        findings = []
        seen = set()
        for rx, (sev, title, cwe, detail) in _PATTERNS:
            if rx.search(code) and title not in seen:
                seen.add(title)
                m = rx.search(code)
                findings.append({
                    "severity": sev, "title": title, "detail": detail,
                    "cwe": cwe, "evidence": m.group(0) if m else "",
                })

        variables = [
            {"original": k, "suggested": s, "reason": r}
            for k, (s, r) in _RENAMES.items()
            if re.search(rf"\b{k}\b", code)
        ]

        looks_like_parser = bool(re.search(r"while|for|\+\+|\bpkt\b|_BYTE", code))
        name = "parse_buffer" if looks_like_parser else "process_data"

        payload = {
            "suggested_name": name,
            "summary": (
                "Heuristic (mock) summary: iterates over an input buffer and "
                "dispatches each element. Replace the mock backend with a real "
                "model for a precise description."
            ),
            "return_type": "__int64",
            "parameters": ["void *arg1", "int arg2"],
            "variables": variables,
            "security_findings": findings,
            "tags": ["mock", "parser"] if looks_like_parser else ["mock"],
            "confidence": 0.35,
        }
        return json.dumps(payload)


def _extract_code(user_prompt: str) -> str:
    """Pull the fenced code block out of the user prompt, else return it whole."""
    m = re.search(r"```c?\n(.*?)```", user_prompt, re.DOTALL)
    return m.group(1) if m else user_prompt
