#!/usr/bin/env python3
"""
Clean-room provenance verifier for OpenRosetta (ADR-002).
Ensures core/ and tests/ cite Tier A authoritative specifications and contain
no copied attribution, identifiers, or prohibited third-party translator references.
"""

import os
import re
import sys

PROHIBITED_PATTERNS = [
    r"\bfex[-_]?emu\b",
    r"\bfexcore\b",
    r"\bbox64\b",
    r"\bbox86\b",
    r"\bqemu\b",
    r"\bdarlinghq\b",
    r"\bhangover\b",
    r"\brosetta\s*2\s+internals\b",
    r"oahd",
]

PROHIBITED_RE = re.compile("|".join(PROHIBITED_PATTERNS), re.IGNORECASE)
SPEC_REQUIRED_SUBSTRS = (
    "x86_decoder", "tier0_interpreter", "arm64_emitter", "ssa_ir", "tier1_compiler",
    "macho_loader", "darwin_syscalls", "abi_bridge", "cpp_unwind_bridge", "runtime",
    "gen_sdk_thunks",
)


def main() -> int:
    roots = sys.argv[1:]
    if not roots:
        print("Usage: check_cleanroom.py <dir>...", file=sys.stderr)
        return 2

    violations = []
    checked = 0

    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _, filenames in os.walk(root):
            for fname in sorted(filenames):
                if fname == "check_cleanroom.py":
                    continue
                if not fname.endswith((".hpp", ".h", ".cpp", ".mm", ".c", ".S", ".py", ".inc")):
                    continue
                path = os.path.join(dirpath, fname)
                checked += 1
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read()

                for i, line in enumerate(content.splitlines(), 1):
                    m = PROHIBITED_RE.search(line)
                    if m:
                        violations.append(f"{path}:{i}: prohibited clean-room pattern '{m.group(0)}'")

                if any(s in fname for s in SPEC_REQUIRED_SUBSTRS):
                    if "// Spec:" not in content:
                        violations.append(f"{path}: missing Tier A '// Spec:' provenance citation")

    print(f"Clean-room provenance check scanned {checked} source files.")
    if violations:
        for v in violations:
            print("VIOLATION:", v, file=sys.stderr)
        return 1
    print("PASS: zero clean-room violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
