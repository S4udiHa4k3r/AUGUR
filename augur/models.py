"""Typed results produced by AUGUR.

These dataclasses are the contract between the model backend and everything
that consumes an analysis (the CLI, the report renderer, editor plugins). The
LLM is asked to emit JSON that maps onto `FunctionAnnotation`; `parser.py`
turns that JSON into these objects and fills in safe defaults when a field is
missing, so a slightly malformed model response never crashes the pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    """Severity of a security finding, ordered low -> critical."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM,
                 Severity.HIGH, Severity.CRITICAL]
        return order.index(self)


@dataclass(slots=True)
class VarRename:
    """A proposed identifier rename, with the reasoning the model gave."""

    original: str          # e.g. "v3"
    suggested: str         # e.g. "remaining_len"
    reason: str = ""       # why this name (shown to the analyst, never blindly trusted)


@dataclass(slots=True)
class SecurityFinding:
    """A potential weakness the model spotted in the function."""

    severity: Severity
    title: str
    detail: str
    cwe: Optional[str] = None       # e.g. "CWE-125"
    evidence: str = ""              # the snippet/line that triggered it

    def __lt__(self, other: "SecurityFinding") -> bool:
        return self.severity.rank < other.severity.rank


@dataclass(slots=True)
class FunctionAnnotation:
    """The full, structured understanding of one decompiled function."""

    suggested_name: str = "unknown_function"
    summary: str = ""
    return_type: str = ""
    parameters: List[str] = field(default_factory=list)       # typed params, e.g. "Packet *pkt"
    variables: List[VarRename] = field(default_factory=list)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)             # e.g. ["parser", "network"]
    confidence: float = 0.0                                   # 0..1, model's self-reported confidence

    @property
    def max_severity(self) -> Optional[Severity]:
        """Highest severity among findings, or None if the function looks clean."""
        if not self.security_findings:
            return None
        # Compare by rank, not by the enum's string value (str-Enum would sort
        # "high" < "info" alphabetically and pick the wrong one).
        return max((f.severity for f in self.security_findings), key=lambda s: s.rank)

    def rename_map(self) -> dict:
        """original -> suggested, convenient for applying renames in a plugin."""
        return {v.original: v.suggested for v in self.variables}
