"""Turn a model's raw text response into a FunctionAnnotation.

LLMs are not perfectly obedient: they wrap JSON in markdown fences, add a
sentence of preamble, or trail a comment. This parser is deliberately lenient -
it extracts the first balanced JSON object from the text and coerces each field
into the typed model, substituting safe defaults for anything missing or
malformed. The goal is that a slightly messy response still yields a usable
result instead of an exception.
"""

from __future__ import annotations

import json
from typing import Any, Dict

from .models import FunctionAnnotation, Severity, SecurityFinding, VarRename


class ParseError(ValueError):
    """Raised only when no JSON object can be recovered at all."""


def _extract_json_block(text: str) -> str:
    """Return the first top-level {...} block, ignoring fences and preamble."""
    start = text.find("{")
    if start == -1:
        raise ParseError("no JSON object found in model output")
    # Walk forward tracking brace depth, respecting strings/escapes, so we stop
    # at the matching close brace rather than a brace inside a string value.
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
    raise ParseError("unbalanced JSON object in model output")


def _coerce_severity(value: Any) -> Severity:
    try:
        return Severity(str(value).strip().lower())
    except ValueError:
        return Severity.INFO


def _coerce_findings(raw: Any) -> list:
    out = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if not isinstance(item, dict):
            continue
        cwe = item.get("cwe")
        out.append(
            SecurityFinding(
                severity=_coerce_severity(item.get("severity", "info")),
                title=str(item.get("title", "")).strip(),
                detail=str(item.get("detail", "")).strip(),
                cwe=(str(cwe).strip() if cwe else None),
                evidence=str(item.get("evidence", "")).strip(),
            )
        )
    return out


def _coerce_variables(raw: Any) -> list:
    out = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if not isinstance(item, dict) or "original" not in item:
            continue
        out.append(
            VarRename(
                original=str(item.get("original", "")).strip(),
                suggested=str(item.get("suggested", "")).strip(),
                reason=str(item.get("reason", "")).strip(),
            )
        )
    return out


def _coerce_str_list(raw: Any) -> list:
    if not isinstance(raw, list):
        return []
    return [str(x).strip() for x in raw if str(x).strip()]


def parse_annotation(text: str) -> FunctionAnnotation:
    """Parse one model response into a FunctionAnnotation (best effort)."""
    block = _extract_json_block(text)
    try:
        data: Dict[str, Any] = json.loads(block)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON: {exc}") from exc

    try:
        confidence = float(data.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0

    return FunctionAnnotation(
        suggested_name=str(data.get("suggested_name", "unknown_function")).strip()
        or "unknown_function",
        summary=str(data.get("summary", "")).strip(),
        return_type=str(data.get("return_type", "")).strip(),
        parameters=_coerce_str_list(data.get("parameters")),
        variables=_coerce_variables(data.get("variables")),
        security_findings=_coerce_findings(data.get("security_findings")),
        tags=_coerce_str_list(data.get("tags")),
        confidence=max(0.0, min(1.0, confidence)),
    )
