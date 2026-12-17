# Security Policy

## Scope and intended use

AUGUR is a **defensive reverse-engineering aid**. It is meant for analysts who
are authorized to inspect the binaries they feed it: malware triage, patch and
vulnerability research, detection engineering, CTFs, and learning.

Do not use AUGUR on software you are not permitted to analyze, and do not use
its output to develop or operate attacks.

## Privacy of analyzed code

- The **mock** and **ollama** backends run fully on your machine; nothing is
  sent anywhere.
- The **openai** backend sends decompiled code to a third-party API. Do not use
  it for binaries you are not allowed to disclose.

## Reporting a vulnerability

Found a bug or a security issue in AUGUR itself? Please open an issue in this
repository with the details, or mark it clearly if it should be handled
privately. We aim to respond within a few days.
