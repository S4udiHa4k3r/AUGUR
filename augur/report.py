"""Render a FunctionAnnotation for humans and machines.

Markdown for terminals and writeups; JSON for editor plugins and pipelines.
"""

from __future__ import annotations

import json
from typing import List

from .models import FunctionAnnotation, Severity

# Terminal-friendly severity markers (no emoji - plain ASCII tags).
_SEV_TAG = {
    Severity.INFO: "[info]",
    Severity.LOW: "[low]",
    Severity.MEDIUM: "[med]",
    Severity.HIGH: "[HIGH]",
    Severity.CRITICAL: "[CRIT]",
}


def to_markdown(ann: FunctionAnnotation) -> str:
    lines: List[str] = []
    lines.append(f"## {ann.suggested_name}")
    if ann.tags:
        lines.append(f"_tags: {', '.join(ann.tags)} - confidence: {ann.confidence:.2f}_")
    lines.append("")
    if ann.summary:
        lines.append(ann.summary)
        lines.append("")

    sig = ann.return_type or "?"
    params = ", ".join(ann.parameters) if ann.parameters else "void"
    lines.append("### Signature")
    lines.append(f"```c\n{sig} {ann.suggested_name}({params});\n```")
    lines.append("")

    if ann.variables:
        lines.append("### Suggested renames")
        lines.append("| original | suggested | why |")
        lines.append("|----------|-----------|-----|")
        for v in ann.variables:
            lines.append(f"| `{v.original}` | `{v.suggested}` | {v.reason} |")
        lines.append("")

    if ann.security_findings:
        lines.append("### Security findings")
        for f in sorted(ann.security_findings, reverse=True):
            cwe = f" ({f.cwe})" if f.cwe else ""
            lines.append(f"- {_SEV_TAG[f.severity]} **{f.title}**{cwe} - {f.detail}")
            if f.evidence:
                lines.append(f"  - evidence: `{f.evidence}`")
        lines.append("")
    else:
        lines.append("### Security findings")
        lines.append("_No obvious weaknesses flagged._")
        lines.append("")

    lines.append("> AUGUR output is a research aid, not ground truth. Verify every "
                 "rename and finding against the disassembly.")
    return "\n".join(lines)


def to_json(ann: FunctionAnnotation) -> str:
    payload = {
        "suggested_name": ann.suggested_name,
        "summary": ann.summary,
        "return_type": ann.return_type,
        "parameters": ann.parameters,
        "confidence": ann.confidence,
        "tags": ann.tags,
        "variables": [
            {"original": v.original, "suggested": v.suggested, "reason": v.reason}
            for v in ann.variables
        ],
        "security_findings": [
            {"severity": f.severity.value, "title": f.title, "detail": f.detail,
             "cwe": f.cwe, "evidence": f.evidence}
            for f in sorted(ann.security_findings, reverse=True)
        ],
    }
    return json.dumps(payload, indent=2)
