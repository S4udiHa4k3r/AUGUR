"""Editor / disassembler integrations for AUGUR.

Each integration is a thin adapter: it pulls decompiled pseudo-C out of the
host tool, hands it to `augur.Analyzer`, and writes the result back (renames,
comments). The analysis core stays host-agnostic.

Current:
  * ghidra_augur.py - Ghidra headless / Script Manager entry point.

Planned (see README roadmap): Binary Ninja plugin, IDA Pro plugin.
"""
