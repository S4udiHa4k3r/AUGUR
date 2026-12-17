"""AUGUR - AI reverse-engineering copilot.

AUGUR takes the raw, stripped output of a decompiler (Ghidra, IDA, Binary
Ninja) and uses a language model to make it readable: it proposes a meaningful
function name, renames the `v1/v2/a1` soup into intent-revealing identifiers,
infers parameter and struct types, writes a plain-English summary, and flags
the function's likely security weaknesses.

The model backend is pluggable and local-first: run everything offline against
Ollama, point AUGUR at any OpenAI-compatible endpoint, or use the built-in
deterministic mock backend for demos, tests, and CI.

Public API:
    >>> from augur import Analyzer
    >>> from augur.backends import MockBackend
    >>> result = Analyzer(MockBackend()).analyze(decompiled_c)
    >>> print(result.suggested_name, result.summary)
"""

from __future__ import annotations

from .analyzer import Analyzer
from .models import FunctionAnnotation, SecurityFinding, VarRename

__all__ = ["Analyzer", "FunctionAnnotation", "SecurityFinding", "VarRename"]

__version__ = "0.1.0"
__author__ = "S4udiHa4k3r"
