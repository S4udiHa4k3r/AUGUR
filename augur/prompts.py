"""Prompt construction for the reverse-engineering task.

We ask the model for *strict JSON* in a fixed schema so the output is machine
parseable. The system prompt pins the model to the role of an RE assistant and,
importantly, tells it to be honest about uncertainty - a confidently wrong
variable name is worse than an admitted guess, because the analyst acts on it.
"""

from __future__ import annotations

# The schema we want back. Kept in one place so prompts.py and parser.py agree.
JSON_SCHEMA = """{
  "suggested_name": "snake_case function name",
  "summary": "2-4 sentence plain-English description of what the function does",
  "return_type": "inferred return type or ''",
  "parameters": ["typed params, e.g. 'Packet *pkt'", "..."],
  "variables": [{"original": "v3", "suggested": "remaining_len", "reason": "..."}],
  "security_findings": [
    {"severity": "info|low|medium|high|critical",
     "title": "short title",
     "detail": "why it is a concern",
     "cwe": "CWE-XXX or null",
     "evidence": "the relevant snippet"}
  ],
  "tags": ["parser", "network", "..."],
  "confidence": 0.0
}"""

SYSTEM_PROMPT = (
    "You are AUGUR, an expert reverse-engineering assistant. You read decompiler "
    "output (Ghidra/IDA/Binary Ninja pseudo-C) and explain it for a human analyst "
    "doing defensive security research.\n\n"
    "Rules:\n"
    "1. Reply with ONE JSON object only - no prose, no markdown fences.\n"
    "2. Follow the given schema exactly.\n"
    "3. Base every claim on evidence visible in the code. Do NOT invent behaviour.\n"
    "4. If you are unsure, say so and lower `confidence`. An honest 'unclear' beats "
    "a confident guess the analyst would act on.\n"
    "5. For security_findings, only report issues actually supported by the code "
    "(unchecked length, unbounded copy, integer overflow, use-after-free, etc.). "
    "Map to a CWE id when you are reasonably sure."
)


def build_user_prompt(code: str, arch: str = "x86-64", context: str = "") -> str:
    """Assemble the user message for one function."""
    extra = f"\nAdditional context: {context}\n" if context else ""
    return (
        f"Architecture: {arch}.{extra}\n"
        "Analyze the following decompiled function and return JSON matching this "
        "schema:\n\n"
        f"{JSON_SCHEMA}\n\n"
        "Decompiled function:\n"
        "```c\n"
        f"{code.strip()}\n"
        "```"
    )
