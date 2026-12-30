<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg"/>
  <img src="assets/banner.svg" alt="AUGUR" width="760"/>
</picture>

### Read what the compiler left behind.

AUGUR takes raw decompiler output and uses a language model to make it human:
meaningful function names, renamed variables, inferred types, a plain-English
summary, and a ranked list of likely security weaknesses.

[![CI](https://github.com/S4udiHa4k3r/AUGUR/actions/workflows/ci.yml/badge.svg)](https://github.com/S4udiHa4k3r/AUGUR/actions)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Local first](https://img.shields.io/badge/local--first-offline%20capable-2dd4bf.svg)](#backends)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

</div>

---

## The problem

Decompilers give you correct code that is almost unreadable: `sub_140001A20`,
`v3`, `a1`, `*(_DWORD *)(a1 + 8)`. Recovering intent from that - names, types,
what the function is *for*, and where it is *weak* - is slow, manual, and the
single biggest time sink in reverse engineering.

## What AUGUR does

AUGUR reads a decompiled function and hands it to a model with a strict,
security-focused prompt, then parses the result into a clean, typed annotation.

<div align="center">
<img src="assets/demo.svg" alt="Before and after AUGUR" width="900"/>
</div>

For every function you get:

- a suggested **snake_case name** that reflects behaviour,
- **variable renames** (`v3 -> remaining_len`) with the reasoning,
- **inferred parameter and return types**,
- a short **summary** of what the function does,
- a ranked list of **security findings** mapped to CWE ids,
- a **confidence** score, because an honest "unclear" beats a confident guess.

## How it works

```
  decompiled C --> prompt builder --> LLM backend --> JSON parser --> annotation
                   (strict schema,    (mock / ollama   (lenient,       (names, types,
                    security focus)    / openai-api)     self-healing)   findings, CWE)
```

The model backend is **pluggable and local-first**. Analysis is cached by a
hash of the code, so re-running over a binary you have already seen is instant.

## Install

```bash
git clone https://github.com/S4udiHa4k3r/AUGUR
cd AUGUR
pip install -e .            # core, dependency-free, runs the offline mock backend
pip install -e ".[llm]"     # add this for the Ollama / OpenAI backends
```

## Quickstart

AUGUR runs out of the box with a built-in **offline** backend - no model, no
network, no API key - so you can try it immediately:

```bash
printf '__int64 sub_140001A20(__int64 a1,int a2){char v4[16];strcpy(v4,(char*)a1);return 0;}' \
  | augur analyze -
```

```
## parse_buffer
_tags: mock, parser - confidence: 0.35_

Heuristic summary: iterates over an input buffer and dispatches each element.

### Signature
__int64 parse_buffer(void *arg1, int arg2);

### Suggested renames
| original | suggested | why                           |
|----------|-----------|-------------------------------|
| a1       | arg1      | first argument                |
| v4       | byte      | single byte read from a buffer|

### Security findings
- [HIGH] Unbounded string operation (CWE-120) - destination size is not checked.
  - evidence: strcpy
```

Then switch to a real model for precise results:

```bash
# Private and local (recommended): analysis never leaves your machine
ollama pull qwen2.5-coder:7b
augur analyze func.c --backend ollama --model qwen2.5-coder:7b

# Any OpenAI-compatible API
export OPENAI_API_KEY=...
augur analyze func.c --backend openai --model gpt-4o-mini

# Machine-readable output for your own tooling
augur analyze func.c --backend ollama --json
```

## Backends

| Backend  | Runs where | Needs            | Use it for |
|----------|------------|------------------|------------|
| `mock`   | Local      | nothing          | demos, tests, first run, CI |
| `ollama` | Local      | Ollama + a model | real analysis, **private** by default |
| `openai` | Remote API | API key          | OpenAI-compatible servers (vLLM, LM Studio, OpenRouter, ...) |

> For binaries you are not permitted to disclose, use `mock` or `ollama` - the
> code never leaves your machine.

## Ghidra integration

Annotate a whole program from Ghidra's Script Manager, or headless:

```bash
analyzeHeadless <proj_dir> <proj> -process <binary> \
    -postScript ghidra_augur.py -scriptPath augur/integrations
```

It decompiles each function, asks AUGUR for an annotation, and writes the
suggested name plus a plate comment with the summary and findings back into the
database. Binary Ninja and IDA plugins are on the roadmap.

## Output schema

Every analysis is a single JSON object (see `augur/prompts.py`):

```jsonc
{
  "suggested_name": "parse_tlv_stream",
  "summary": "...",
  "return_type": "__int64",
  "parameters": ["Packet *pkt", "int fd"],
  "variables": [{"original": "v3", "suggested": "remaining_len", "reason": "..."}],
  "security_findings": [
    {"severity": "high", "title": "Unbounded read", "cwe": "CWE-125", "detail": "...", "evidence": "..."}
  ],
  "tags": ["parser", "network"],
  "confidence": 0.78
}
```

## Architecture

```
augur/
  analyzer.py         orchestration: prompt -> backend -> parse -> annotation
  prompts.py          system prompt + strict JSON schema
  parser.py           lenient, self-healing JSON extraction
  models.py           typed results (FunctionAnnotation, SecurityFinding, ...)
  cache.py            on-disk result cache keyed by code hash
  report.py           Markdown / JSON renderers
  cli.py              the `augur` command
  backends/           mock (offline) | ollama (local) | openai-compatible
  integrations/       ghidra_augur.py  (Binary Ninja, IDA planned)
```

## Roadmap

- [x] **v0.1** - core engine, pluggable backends, offline mock, CLI, Ghidra script
- [ ] **v0.2** - apply renames directly into the Ghidra decompiler database
- [ ] **v0.2** - Binary Ninja plugin
- [ ] **v0.3** - whole-program mode with call-graph context between functions
- [ ] **v0.3** - IDA Pro plugin
- [ ] **v0.4** - fine-tuned local model + evaluation harness on labeled CVEs

## Contributing

PRs welcome - new backends and disassembler integrations especially.

```bash
pip install -e ".[dev]"
pytest -q
```

## Responsible use

AUGUR is a defensive research aid for binaries you are authorized to analyze
(malware triage, patch and vulnerability research, detection engineering, CTFs,
learning). See [SECURITY.md](SECURITY.md). Its output is a lead, not ground
truth - verify every rename and finding against the disassembly.

## License

MIT (c) [S4udiHa4k3r](https://github.com/S4udiHa4k3r)

---

<div align="center">

**If AUGUR saved you an hour of renaming variables, drop a star.**

`reverse-engineering` `decompiler` `ghidra` `binary-ninja` `vulnerability-research`
`llm` `ai` `security` `static-analysis` `malware-analysis` `ctf` `ollama`

</div>
