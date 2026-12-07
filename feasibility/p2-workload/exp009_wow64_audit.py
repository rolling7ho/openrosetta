#!/usr/bin/env python3
"""
EXP-009 (P2.3): Automated quantitative audit of the five WoW64 & Graphics
32-bit pointer crossing categories in ../winecx and ../dxmt.
"""

import json
import os
import re
import subprocess
import sys

WINECX = "/Users/ivan/Documents/Projects/gmac-workspace/winecx"
DXMT = "/Users/ivan/Documents/Projects/gmac-workspace/dxmt"
OUT_PATH = os.path.join(os.path.dirname(__file__), "data/exp009_wow64_audit.json")


def git_grep_count(pattern: str, path: str) -> int:
    res = subprocess.run(
        ["git", "-C", WINECX, "grep", "-n", "-E", pattern, "origin/arm64-1117", "--", path],
        capture_output=True, text=True
    )
    return len([line for line in res.stdout.splitlines() if line.strip()])


def count_winemetal_thunks() -> dict:
    path = os.path.join(DXMT, "src/winemetal/unix/winemetal_unix.c")
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    m_wow = re.search(r"const void \*__wine_unix_call_wow64_funcs\[\]\s*=\s*\{(.*?)\};", text, re.S)
    wow_entries = []
    if m_wow:
        for line in m_wow.group(1).splitlines():
            s = line.strip()
            if s.startswith("&") or s == "NULL,":
                wow_entries.append(s.rstrip(","))

    wmt_hdr = os.path.join(DXMT, "src/winemetal/winemetal.h")
    with open(wmt_hdr, "r", encoding="utf-8") as f:
        hdr_text = f.read()
    memptr_fields = len(re.findall(r"\bstruct WMT(Const)?MemoryPointer\b", hdr_text))
    obj_handle_refs = len(re.findall(r"\bobj_handle_t\b", hdr_text))

    return {
        "wow64_unix_call_slots": len(wow_entries),
        "wow64_non_null_slots": sum(1 for e in wow_entries if e != "NULL"),
        "wmt_memory_pointer_uses_in_header": memptr_fields,
        "obj_handle_t_uses_in_header": obj_handle_refs,
    }


def main():
    categories = {
        "cat1_wow64_core": {
            "files": subprocess.run(
                ["git", "-C", WINECX, "ls-tree", "--name-only", "origin/arm64-1117", "--", "dlls/wow64/"],
                capture_output=True, text=True
            ).stdout.splitlines(),
            "ulong_to_ptr": git_grep_count(r"ULongToPtr|UlongToPtr", "dlls/wow64/"),
            "ptr_to_ulong": git_grep_count(r"PtrToUlong|PtrToUint", "dlls/wow64/"),
            "highest_user_address_checks": git_grep_count(r"highest_user_address|default_zero_bits", "dlls/wow64/"),
        },
        "cat2_wow64win_callbacks": {
            "files": subprocess.run(
                ["git", "-C", WINECX, "ls-tree", "--name-only", "origin/arm64-1117", "--", "dlls/wow64win/"],
                capture_output=True, text=True
            ).stdout.splitlines(),
            "ulong_to_ptr": git_grep_count(r"ULongToPtr|UlongToPtr", "dlls/wow64win/"),
            "ptr_to_ulong": git_grep_count(r"PtrToUlong|PtrToUint", "dlls/wow64win/"),
            "callback_thunks": git_grep_count(r"dispatch_callback|user_callbacks", "dlls/wow64win/"),
        },
        "cat3_ntdll_peb32_teb32": {
            "ulong_to_ptr": git_grep_count(r"ULongToPtr|UlongToPtr", "dlls/ntdll/"),
            "ptr_to_ulong": git_grep_count(r"PtrToUlong|PtrToUint", "dlls/ntdll/"),
            "peb32_teb32_wowoffset_refs": git_grep_count(r"PEB32|TEB32|WowTebOffset|RTL_USER_PROCESS_PARAMETERS32", "dlls/ntdll/"),
        },
        "cat4_dxmt_winemetal": count_winemetal_thunks(),
        "cat5_winevulkan": {
            "thunk32_functions": git_grep_count(r"^static NTSTATUS thunk32_", "dlls/winevulkan/"),
            "ulong_to_ptr": git_grep_count(r"ULongToPtr|UlongToPtr", "dlls/winevulkan/"),
            "ptr_to_ulong": git_grep_count(r"PtrToUlong|PtrToUint", "dlls/winevulkan/"),
            "vk_map_memory_thunks": git_grep_count(r"thunk32_vkMapMemory", "dlls/winevulkan/"),
            "vk_allocation_callbacks_refs": git_grep_count(r"VkAllocationCallbacks", "dlls/winevulkan/"),
        },
    }

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(categories, f, indent=2)

    print(json.dumps(categories, indent=2))
    print(f"Wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
