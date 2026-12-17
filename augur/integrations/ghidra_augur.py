# AUGUR for Ghidra
#
# Run from Ghidra's Script Manager, or headless:
#
#   analyzeHeadless <proj_dir> <proj> -process <binary> \
#       -postScript ghidra_augur.py -scriptPath augur/integrations
#
# It decompiles each function, asks AUGUR for an annotation, and applies the
# suggested function name plus a plate comment carrying the summary and any
# security findings. Variable renames are written into the comment too (applying
# them to the decompiler's variable database is on the roadmap).
#
# This file is written for Ghidra's Jython (Python 2 syntax-compatible) runtime,
# so it stays dependency-light and calls AUGUR over its local HTTP shim or via a
# subprocess to `augur analyze -`. Here we use the subprocess path, which needs
# only the `augur` CLI on PATH in the same environment.
#
# @category AUGUR
# @menupath Tools.AUGUR.Annotate current program

import subprocess
import json

try:
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor
except ImportError:
    DecompInterface = None  # allows import outside Ghidra (e.g. for linting)


def _augur_analyze(c_code, backend="ollama"):
    """Call the augur CLI and return the parsed JSON annotation."""
    proc = subprocess.Popen(
        ["augur", "analyze", "-", "--backend", backend, "--json"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    out, err = proc.communicate(c_code.encode("utf-8"))
    if proc.returncode != 0:
        raise RuntimeError("augur failed: %s" % err.decode("utf-8", "replace"))
    return json.loads(out.decode("utf-8", "replace"))


def _comment_for(ann):
    lines = ["AUGUR: " + ann.get("summary", "")]
    for f in ann.get("security_findings", []):
        cwe = (" (%s)" % f["cwe"]) if f.get("cwe") else ""
        lines.append("[%s] %s%s - %s" % (
            f.get("severity", "info"), f.get("title", ""), cwe, f.get("detail", "")))
    for v in ann.get("variables", []):
        lines.append("rename: %s -> %s" % (v.get("original"), v.get("suggested")))
    return "\n".join(lines)


def run():
    if DecompInterface is None:
        print("This script must run inside Ghidra.")
        return

    decomp = DecompInterface()
    decomp.openProgram(currentProgram)  # noqa: F821 (Ghidra global)
    monitor = ConsoleTaskMonitor()
    fm = currentProgram.getFunctionManager()  # noqa: F821

    for func in fm.getFunctions(True):
        res = decomp.decompileFunction(func, 60, monitor)
        if not res.decompileCompleted():
            continue
        c_code = res.getDecompiledFunction().getC()
        try:
            ann = _augur_analyze(c_code)
        except Exception as exc:  # keep going on a single-function failure
            print("skip %s: %s" % (func.getName(), exc))
            continue

        name = ann.get("suggested_name")
        if name and name != "unknown_function":
            func.setName(name, ghidra.program.model.symbol.SourceType.USER_DEFINED)  # noqa: F821
        func.setComment(_comment_for(ann))
        print("annotated %s -> %s" % (func.getEntryPoint(), name))


if __name__ == "__main__" or DecompInterface is not None:
    run()
