#!/usr/bin/env python3
"""
EXP-008 (P2.2): Read-only audit of ../winecx arm64/arm64ec boot path,
branch deltas, x18 TEB coupling, and xtajit64 unix-call bootstrap sequence.
"""

import json
import os
import subprocess
import sys

WINECX = "/Users/ivan/Documents/Projects/gmac-workspace/winecx"
OUT_PATH = os.path.join(os.path.dirname(__file__), "data/exp008_wine_audit.json")


def run_git(args: list[str]) -> str:
    res = subprocess.run(["git", "-C", WINECX] + args, capture_output=True, text=True)
    return res.stdout.strip()


def grep_lines(ref: str, pattern: str, paths: list[str]) -> list[str]:
    out = run_git(["grep", "-n", pattern, ref, "--"] + paths)
    return [line for line in out.splitlines() if line.strip()]


def main():
    if not os.path.isdir(WINECX):
        print(f"Missing winecx repo at {WINECX}", file=sys.stderr)
        sys.exit(1)

    versions = {
        "HEAD_d3dmetal_errno": run_git(["show", "HEAD:VERSION"]),
        "origin_arm64_1117": run_git(["show", "origin/arm64-1117:VERSION"]),
        "origin_arm64": run_git(["show", "origin/arm64:VERSION"]),
        "origin_wine1117": run_git(["show", "origin/wine1117:VERSION"]),
    }

    commits_arm64_over_wine1117 = run_git(["log", "--oneline", "origin/wine1117..origin/arm64-1117"]).splitlines()
    commits_gmac_over_arm64 = run_git(["log", "--oneline", "origin/arm64-1117..origin/d3dmetal-errno"]).splitlines()
    diffstat_arm64_over_wine1117 = run_git(["diff", "--stat", "origin/wine1117..origin/arm64-1117"]).splitlines()

    x18_hits = {
        "ntdll_pe_arm64": grep_lines("origin/arm64-1117", "x18", ["dlls/ntdll/signal_arm64.c"]),
        "ntdll_pe_arm64ec": grep_lines("origin/arm64-1117", "x18", ["dlls/ntdll/signal_arm64ec.c"]),
        "ntdll_unix_signal_arm64": grep_lines("origin/arm64-1117", r"x18\|X\[18\]", ["dlls/ntdll/unix/signal_arm64.c", "dlls/ntdll/unix/thread.c"]),
        "winnt_h_teb": grep_lines("origin/arm64-1117", "__readx18", ["include/winnt.h"]),
    }

    bootstrap_trace = {
        "free_pagezero_commit": "82b2ee54",
        "mprotect_rw_rx_flip_commit": "eb6cb20f",
        "virtual_c_user_shared_data_hits": grep_lines("origin/arm64-1117", "user_shared_data", ["dlls/ntdll/unix/virtual.c"]),
        "loader_arm64ec_hits": grep_lines("origin/arm64-1117", r"load_arm64ec_module\|arm64ec_process_init", ["dlls/ntdll/loader.c", "dlls/ntdll/signal_arm64ec.c"]),
        "xtajit64_spec": run_git(["show", "origin/arm64-1117:dlls/xtajit64/xtajit64.spec"]).splitlines(),
        "xtajit64_makefile": run_git(["show", "origin/arm64-1117:dlls/xtajit64/Makefile.in"]).splitlines(),
    }

    report = {
        "versions": versions,
        "commits_arm64_over_wine1117": commits_arm64_over_wine1117,
        "commits_gmac_over_arm64_count": len(commits_gmac_over_arm64),
        "commits_gmac_over_arm64": commits_gmac_over_arm64,
        "diffstat_arm64_over_wine1117": diffstat_arm64_over_wine1117,
        "x18_hits": x18_hits,
        "bootstrap_trace": bootstrap_trace,
    }

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("Versions:", versions)
    print(f"arm64-1117 delta over wine1117: {len(commits_arm64_over_wine1117)} commits")
    print(f"Gmac d3dmetal-errno delta over arm64-1117: {len(commits_gmac_over_arm64)} commits")
    print(f"x18 occurrences in ntdll: PE_arm64={len(x18_hits['ntdll_pe_arm64'])}, PE_arm64ec={len(x18_hits['ntdll_pe_arm64ec'])}, unix={len(x18_hits['ntdll_unix_signal_arm64'])}, winnt={len(x18_hits['winnt_h_teb'])}")
    print(f"Wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
