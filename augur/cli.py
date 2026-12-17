"""AUGUR command-line interface.

    augur analyze FUNC.c                 # analyze a file (mock backend by default)
    cat func.c | augur analyze -         # read from stdin
    augur analyze func.c --backend ollama --model qwen2.5-coder:7b
    augur analyze func.c --json          # machine-readable output
    augur backends                       # list available backends
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .analyzer import Analyzer
from .backends import BACKENDS, BackendError, get_backend
from .cache import Cache
from .report import to_json, to_markdown

_BANNER = r"""
    _   _   _  ___ _   _ ___
   /_\ | | | |/ __| | | | _ \
  / _ \| |_| | (_ | |_| |   /
 /_/ \_\\___/ \___|\___/|_|_\   v{ver}
   AI reverse-engineering copilot
""".format(ver=__version__)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="augur",
        description="Annotate decompiled functions with an LLM: names, types, "
                    "summaries, and security findings.",
    )
    p.add_argument("--version", action="version", version=f"AUGUR {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyze a decompiled function")
    a.add_argument("path", help="path to a .c/.txt file, or '-' for stdin")
    a.add_argument("--backend", default="mock", choices=list(BACKENDS),
                   help="model backend (default: mock, fully offline)")
    a.add_argument("--model", default="", help="model name for the chosen backend")
    a.add_argument("--arch", default="x86-64", help="target architecture hint")
    a.add_argument("--context", default="", help="extra context to give the model")
    a.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    a.add_argument("--no-cache", action="store_true", help="bypass the result cache")

    sub.add_parser("backends", help="list available model backends")
    return p


def _read_source(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "backends":
        print("Available backends:")
        for name in BACKENDS:
            note = {"mock": "offline heuristics, no model needed",
                    "ollama": "local model via Ollama (recommended, private)",
                    "openai": "any OpenAI-compatible API (sends code to a 3rd party)"}.get(name, "")
            print(f"  {name:8s} - {note}")
        return 0

    if args.command == "analyze":
        print(_BANNER, file=sys.stderr)
        code = _read_source(args.path)
        try:
            backend = get_backend(args.backend, model=args.model or None)
            analyzer = Analyzer(backend, cache=Cache(enabled=not args.no_cache))
            ann = analyzer.analyze(code, arch=args.arch, context=args.context)
        except BackendError as exc:
            print(f"backend error: {exc}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        print(to_json(ann) if args.json else to_markdown(ann))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
