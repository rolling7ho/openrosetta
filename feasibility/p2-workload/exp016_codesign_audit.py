#!/usr/bin/env python3
"""
EXP-016 (P2.7): Inspect code-signing flags, Hardened Runtime / Library Validation
entitlements, and LC_ENCRYPTION_INFO_64 (cryptid) across installed universal/Intel .app bundles.
"""

import json
import os
import re
import subprocess

BUNDLES = [
    ("Amphetamine", "/Applications/Amphetamine.app"),
    ("CotEditor", "/Applications/CotEditor.app"),
    ("Google Chrome", "/Applications/Google Chrome.app"),
    ("Microsoft Word", "/Applications/Microsoft Word.app"),
    ("Minecraft", "/Applications/Minecraft.app"),
    ("ProtonVPN", "/Applications/ProtonVPN.app"),
    ("Steam", "/Applications/Steam.app"),
    ("grandMA3 onPC", "/Applications/grandMA3 onPC 2.5.1.1.app"),
    ("OP Auto Clicker", "/Applications/OP Auto Clicker.app"),
    ("CuaDriver", "/Applications/CuaDriver.app"),
]

OUT_PATH = os.path.join(os.path.dirname(__file__), "data/exp016_codesign.json")


def get_main_exec(app_path: str) -> str:
    plist_out = subprocess.check_output(
        ["defaults", "read", os.path.join(app_path, "Contents/Info.plist"), "CFBundleExecutable"],
        text=True,
    ).strip()
    return os.path.join(app_path, "Contents/MacOS", plist_out)


def check_cryptid(bin_path: str) -> int:
    out = subprocess.check_output(
        ["otool", "-arch", "x86_64", "-l", bin_path], text=True, stderr=subprocess.DEVNULL
    )
    m = re.search(r"cmd LC_ENCRYPTION_INFO_64.*?cryptid\s+(\d+)", out, re.S)
    return int(m.group(1)) if m else 0


def check_codesign(app_path: str) -> dict:
    proc = subprocess.run(
        ["codesign", "-dv", "--entitlements", "-", "--xml", app_path],
        capture_output=True, text=True
    )
    info = proc.stderr
    ent = proc.stdout

    flags_m = re.search(r"CodeDirectory[^\n]*flags=0x([0-9a-fA-F]+)\(([^)]*)\)", info)
    flags_hex = flags_m.group(1) if flags_m else "unknown"
    flags_str = flags_m.group(2) if flags_m else ""
    team_m = re.search(r"TeamIdentifier=(.+)", info)
    team = team_m.group(1).strip() if team_m else "none"
    sig_fmt_m = re.search(r"Signature=(.+)", info)
    sig = sig_fmt_m.group(1).strip() if sig_fmt_m else "unknown"

    val = int(flags_hex, 16) if flags_hex != "unknown" else 0
    is_restrict = bool(val & 0x0800) or ("restrict" in flags_str)
    is_hardened = bool(val & 0x10000) or ("runtime" in flags_str)
    is_libval = bool(val & 0x2000) or ("library-validation" in flags_str)
    disable_libval_ent = "com.apple.security.cs.disable-library-validation" in ent
    allow_jit_ent = "com.apple.security.cs.allow-jit" in ent

    return {
        "team_id": team,
        "signature": sig,
        "flags_hex": f"0x{flags_hex}" if flags_hex != "unknown" else "unknown",
        "flags_str": flags_str,
        "hardened_runtime": is_hardened,
        "library_validation_flag": is_libval,
        "cs_restrict": is_restrict,
        "ent_allow_jit": allow_jit_ent,
        "ent_disable_libval": disable_libval_ent,
    }


def main():
    results = []
    for name, app_path in BUNDLES:
        if not os.path.isdir(app_path):
            continue
        exe = get_main_exec(app_path)
        cryptid = check_cryptid(exe)
        cs = check_codesign(app_path)
        if cryptid != 0:
            classification = "Out-of-scope (FairPlay encrypted)"
        elif cs["cs_restrict"]:
            classification = "Restricted (requires clean copy/re-sign)"
        else:
            classification = "User-space mappable (mmap PROT_READ intact)"
        entry = {
            "name": name,
            "bundle_path": app_path,
            "executable": exe,
            "x86_64_cryptid": cryptid,
            **cs,
            "classification": classification,
        }
        results.append(entry)
        print(
            f"{name:18s} cryptid={cryptid} team={cs['team_id']:12s} "
            f"flags={cs['flags_hex']}({cs['flags_str']}) "
            f"jit={int(cs['ent_allow_jit'])} noLV={int(cs['ent_disable_libval'])} -> {classification}"
        )

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nWrote {OUT_PATH} ({len(results)} bundles)")


if __name__ == "__main__":
    main()
