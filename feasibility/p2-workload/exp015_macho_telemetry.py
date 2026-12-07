#!/usr/bin/env python3
"""
EXP-015 (P2.6): Target x86_64 macOS Application Corpus Telemetry
Scans representative x86_64 Mach-O binaries across CLI, ObjC/AppKit,
Electron/CEF/Chromium, Swift-linked apps, and x86_64 Wine/DXMT modules.
Reuses instruction classification from exp007_pe_telemetry.
"""

import argparse
import collections
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from exp007_pe_telemetry import LLVM_OBJDUMP, classify_instruction

HOME = os.path.expanduser("~")
GMAC_REPO = "/Users/ivan/Documents/Projects/gmac-workspace/gmac"

DEFAULT_CORPUS = [
    ("cli_xcrun_git", "CLI", "/usr/bin/git"),
    ("cli_wineserver", "CLI", os.path.join(GMAC_REPO, "runtime/runtime-up/Libraries/Wine/bin/wineserver")),
    ("objc_amphetamine", "ObjC/AppKit", "/Applications/Amphetamine.app/Contents/MacOS/Amphetamine"),
    ("objc_ms_word", "ObjC/AppKit", "/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word"),
    ("cef_chrome_launcher", "Electron/CEF", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    ("cef_chrome_framework", "Electron/CEF", "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Google Chrome Framework"),
    ("cef_minecraft", "Electron/CEF", "/Applications/Minecraft.app/Contents/MacOS/launcher"),
    ("cef_steam_osx", "Electron/CEF", "/Applications/Steam.app/Contents/MacOS/steam_osx"),
    ("swift_coteditor", "Swift", "/Applications/CotEditor.app/Contents/MacOS/CotEditor"),
    ("swift_protonvpn", "Swift", "/Applications/ProtonVPN.app/Contents/MacOS/ProtonVPN"),
    ("wine_x64_ntdll_so", "x86_64 Wine/DXMT", os.path.join(HOME, "Library/Application Support/com.rolling7ho.Gmac/Libraries/Wine/lib/wine/x86_64-unix/ntdll.so")),
    ("dxmt_x64_winemetal_so", "x86_64 Wine/DXMT", os.path.join(GMAC_REPO, "runtime/runtime-up/payload/v0.80/x86_64-unix/winemetal.so")),
]

COMMPAGE_RE = re.compile(r"\b0x7fffffe[0-9a-f]{5}\b", re.IGNORECASE)
MAX_INSNS_PER_BINARY = 250_000


def parse_linked_libs(path: str) -> dict:
    out = subprocess.check_output(
        ["otool", "-arch", "x86_64", "-L", path], text=True, stderr=subprocess.DEVNULL
    )
    sys_frameworks = []
    usr_libs = []
    other_deps = []
    for line in out.splitlines()[1:]:
        s = line.strip()
        if not s:
            continue
        dep = s.split(" (", 1)[0]
        if dep.startswith("/System/Library/Frameworks/"):
            name = dep.split("/System/Library/Frameworks/", 1)[1].split(".framework/", 1)[0]
            sys_frameworks.append(name)
        elif dep.startswith("/usr/lib/"):
            usr_libs.append(os.path.basename(dep))
        else:
            other_deps.append(dep)

    joined = "\n".join(sys_frameworks + usr_libs + other_deps)
    return {
        "system_frameworks": sorted(set(sys_frameworks)),
        "usr_libs": sorted(set(usr_libs)),
        "other_deps": sorted(set(other_deps)),
        "links_swift": ("libswift" in joined or "@rpath/libswift" in joined or "/usr/lib/swift/" in out),
        "links_objc": ("libobjc" in joined or "Foundation" in sys_frameworks or "AppKit" in sys_frameworks or "Cocoa" in sys_frameworks),
        "links_libcxx": ("libc++" in joined),
        "links_appkit": ("AppKit" in sys_frameworks or "Cocoa" in sys_frameworks),
        "links_metal": ("Metal" in sys_frameworks or "MetalKit" in sys_frameworks),
    }


def parse_load_commands(path: str) -> dict:
    out = subprocess.check_output(
        ["otool", "-arch", "x86_64", "-l", path], text=True, stderr=subprocess.DEVNULL
    )
    has_chained = "LC_DYLD_CHAINED_FIXUPS" in out
    has_dyld_info = "LC_DYLD_INFO_ONLY" in out or "LC_DYLD_INFO\n" in out
    has_fn_starts = "LC_FUNCTION_STARTS" in out
    has_tlv = "S_THREAD_LOCAL_VARIABLES" in out
    has_swift_sec = "__swift5_" in out

    # Parse __TEXT,__text section size and __DATA,__thread_vars size
    text_size = 0
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if "sectname __text" in line:
            for j in range(i + 1, min(i + 10, len(lines))):
                m = re.search(r"\bsize\s+(0x[0-9a-fA-F]+)", lines[j])
                if m:
                    text_size = int(m.group(1), 16)
                    break
            break

    return {
        "text_size_bytes": text_size,
        "lc_dyld_chained_fixups": has_chained,
        "lc_dyld_info": has_dyld_info,
        "lc_function_starts": has_fn_starts,
        "has_tlv_section": has_tlv,
        "has_swift_sections": has_swift_sec,
    }


def disassemble_macho(path: str) -> dict:
    cmd = [
        LLVM_OBJDUMP, "--macho", "--arch=x86_64", "-d",
        "--no-show-raw-insn", "--no-leading-addr", path,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    cats = collections.Counter()
    total_insns = 0
    lock_insns = 0
    raw_syscalls = 0
    gs_refs = 0
    commpage_refs = 0
    capped = False

    assert proc.stdout is not None
    in_text = False
    for raw_line in proc.stdout:
        if raw_line.startswith("(") and "section" in raw_line:
            in_text = ("__TEXT,__text" in raw_line)
            continue
        if not in_text or not raw_line.startswith("\t"):
            continue
        code = raw_line.split("##", 1)[0].strip()
        if not code:
            continue

        cat, is_lock, _ = classify_instruction(code, True)
        cats[cat] += 1
        total_insns += 1
        if is_lock:
            lock_insns += 1
        if code.split(None, 1)[0].lower() == "syscall":
            raw_syscalls += 1
        if "%gs:" in code.lower():
            gs_refs += 1
        if COMMPAGE_RE.search(code):
            commpage_refs += 1

        if total_insns >= MAX_INSNS_PER_BINARY:
            capped = True
            proc.terminate()
            break

    if not capped:
        proc.wait()
    else:
        proc.wait()

    return {
        "disassembled_insns": total_insns,
        "capped_at_250k": capped,
        "instruction_categories": dict(cats),
        "lock_atomic_insns": lock_insns,
        "raw_syscall_insns": raw_syscalls,
        "gs_segment_refs": gs_refs,
        "commpage_refs": commpage_refs,
    }


def main():
    parser = argparse.ArgumentParser(description="EXP-015 x86_64 Mach-O Telemetry")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "data/exp015_telemetry.json"))
    args = parser.parse_args()

    results = []
    agg_cats = collections.Counter()
    agg_frameworks = collections.Counter()
    agg_insns = 0

    for label, category, path in DEFAULT_CORPUS:
        if not os.path.exists(path):
            print(f"[WARN] Missing target {label}: {path}", file=sys.stderr)
            continue
        libs = parse_linked_libs(path)
        lcmds = parse_load_commands(path)
        dis = disassemble_macho(path)

        entry = {
            "label": label,
            "category": category,
            "path": path,
            "file_size": os.path.getsize(path),
            **libs,
            **lcmds,
            **dis,
        }
        results.append(entry)
        agg_insns += dis["disassembled_insns"]
        agg_cats.update(dis["instruction_categories"])
        agg_frameworks.update(libs["system_frameworks"])

        cap_str = "*" if dis["capped_at_250k"] else " "
        print(
            f"{label:22s} [{category:15s}] text={lcmds['text_size_bytes']:9d} "
            f"insns={dis['disassembled_insns']:6d}{cap_str} "
            f"chained={int(lcmds['lc_dyld_chained_fixups'])} info={int(lcmds['lc_dyld_info'])} "
            f"tlv={int(lcmds['has_tlv_section'])} swift={int(libs['links_swift'] or lcmds['has_swift_sections'])} "
            f"syscall={dis['raw_syscall_insns']:2d} gs={dis['gs_segment_refs']:3d} comm={dis['commpage_refs']:2d}"
        )

    summary = {
        "corpus_count": len(results),
        "max_insns_cap_per_binary": MAX_INSNS_PER_BINARY,
        "total_disassembled_insns": agg_insns,
        "aggregate_categories": dict(agg_cats),
        "top_system_frameworks": agg_frameworks.most_common(30),
        "binaries": results,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nWrote {args.out} ({len(results)} binaries, {agg_insns} instructions)")


if __name__ == "__main__":
    main()
