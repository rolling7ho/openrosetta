#!/usr/bin/env python3
"""
EXP-007 (P2.1): Target PE Binary Telemetry Scanner
Inspects PE32 and PE32+ Windows binaries for architecture, ImageBase,
DllCharacteristics, .pdata exception coverage, section Shannon entropy,
imported DLLs, KUSER_SHARED_DATA (0x7ffe0000..0x7ffe0fff) accesses,
and x86/x86_64 instruction category histograms on low-entropy code sections.
"""

import argparse
import collections
import json
import math
import os
import re
import struct
import subprocess
import sys

LLVM_OBJDUMP = "/opt/homebrew/opt/llvm/bin/llvm-objdump"

HOME = os.path.expanduser("~")
GMAC_APP_SUPP = os.path.join(HOME, "Library", "Application Support", "com.rolling7ho.Gmac")
GMAC_REPO = "/Users/ivan/Documents/Projects/gmac-workspace/gmac"

DEFAULT_CORPUS = [
    # 32-bit PE32
    ("dxvk_x32_d3d11", os.path.join(GMAC_APP_SUPP, "Libraries/DXVK/x32/d3d11.dll")),
    ("dxmt_x32_winemetal", os.path.join(GMAC_REPO, "runtime/runtime-up/payload/v0.80/i386-windows/winemetal.dll")),
    ("wine_i386_ntdll", os.path.join(GMAC_APP_SUPP, "Libraries/Wine/lib/wine/i386-windows/ntdll.dll")),
    ("wine_i386_d3dcompiler47", os.path.join(GMAC_APP_SUPP, "Libraries/Wine/lib/wine/i386-windows/d3dcompiler_47.dll")),
    ("wine_i386_cmd", os.path.join(GMAC_APP_SUPP, "Libraries/Wine/lib/wine/i386-windows/cmd.exe")),
    ("wine_i386_winegstreamer", os.path.join(GMAC_APP_SUPP, "Libraries/Wine/lib/wine/i386-windows/winegstreamer.dll")),
    # 64-bit PE32+
    ("d3dmetal_x64_d3d12core", os.path.join(GMAC_APP_SUPP, "D3DMetal/lib/wine/x86_64-windows/d3d12core.dll")),
    ("d3dmetal_x64_d3d11", os.path.join(GMAC_APP_SUPP, "D3DMetal/lib/wine/x86_64-windows/d3d11.dll")),
    ("dxvk_x64_d3d11", os.path.join(GMAC_APP_SUPP, "Libraries/DXVK/x64/d3d11.dll")),
    ("dxmt_x64_winemetal", os.path.join(GMAC_REPO, "runtime/runtime-up/payload/v0.80/x86_64-windows/winemetal.dll")),
    ("gmac_d3d12_x64", os.path.join(GMAC_REPO, "build/gmac-d3d12/x64/d3d12.dll")),
    ("wine_x64_ntdll", os.path.join(GMAC_APP_SUPP, "Libraries/Wine/lib/wine/x86_64-windows/ntdll.dll")),
    ("gmac_x64_winmsg", os.path.join(GMAC_REPO, "runtime/runtime-up/winmsg.exe")),
    ("gmac_discord_bridge", os.path.join(GMAC_REPO, "GmacKit/Sources/GmacKit/Discord/Resources/GmacDiscordBridge.exe")),
    ("gmac_mfprobe", os.path.join(GMAC_REPO, "runtime/runtime-47/mfprobe.exe")),
]

ANTICHEAT_PATTERNS = (
    "easyanticheat", "battleye", "vanguard", "vgk", "dinput", "vmprotect",
    "denuvo", "themida", "npggnt", "mhyprot", "ace-base", "tenprotect"
)

X87_MNEMONICS = {
    "fld", "fst", "fstp", "fild", "fist", "fistp", "fisttp", "fbld", "fbstp",
    "fxch", "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne",
    "fcmovnbe", "fcmovnu", "fadd", "faddp", "fiadd", "fsub", "fsubp", "fisub",
    "fsubr", "fsubrp", "fisubr", "fmul", "fmulp", "fimul", "fdiv", "fdivp",
    "fidiv", "fdivr", "fdivrp", "fidivr", "fprem", "fprem1", "fabs", "fchs",
    "frndint", "fscale", "fsqrt", "fxtract", "fcom", "fcomp", "fcompp", "fucom",
    "fucomp", "fucompp", "ficom", "ficomp", "fcomi", "fcomip", "fucomi", "fucomip",
    "ftst", "fxam", "fsin", "fcos", "fsincos", "fptan", "fpatan", "f2xm1",
    "fyl2x", "fyl2xp1", "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2",
    "fldz", "finit", "fninit", "fldcw", "fstcw", "fnstcw", "fstsw", "fnstsw",
    "fclex", "fnclex", "fstenv", "fnstenv", "fldenv", "fsave", "fnsave", "frstor",
    "fincstp", "fdecstp", "ffree", "fnop", "fwait"
}

SSE3_42_MNEMONICS = {
    "addsubpd", "addsubps", "haddpd", "haddps", "hsubpd", "hsubps", "lddqu",
    "movddup", "movshdup", "movsldup", "fisttp",
    "pabsb", "pabsw", "pabsd", "palignr", "phaddw", "phaddd", "phaddsw",
    "phsubw", "phsubd", "phsubsw", "pmaddubsw", "pmulhrsw", "pshufb",
    "psignb", "psignw", "psignd",
    "blendpd", "blendps", "blendvpd", "blendvps", "dppd", "dpps", "extractps",
    "insertps", "movntdqa", "mpsadbw", "packusdw", "pblendvb", "pblendw",
    "pcmpeqq", "pextrb", "pextrd", "pextrq", "phminposuw", "pinsrb", "pinsrd",
    "pinsrq", "pmaxsb", "pmaxsd", "pmaxud", "pmaxuw", "pminsb", "pminsd",
    "pminud", "pminuw", "pmovsx", "pmovzx", "pmovsxbw", "pmovsxbd", "pmovsxbq",
    "pmovsxwd", "pmovsxwq", "pmovsxdq", "pmovzxbw", "pmovzxbd", "pmovzxbq",
    "pmovzxwd", "pmovzxwq", "pmovzxdq", "pmuldq", "pmulld", "ptest", "roundpd",
    "roundps", "roundsd", "roundss",
    "crc32", "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm", "pcmpgtq", "popcnt"
}

BMI_MNEMONICS = {
    "andn", "bextr", "blsi", "blsmsk", "blsr", "tzcnt", "lzcnt",
    "bzhi", "mulx", "pdep", "pext", "rorx", "sarx", "shlx", "shrx"
}

AES_SHA_MNEMONICS = {
    "aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc", "aeskeygenassist",
    "vaesenc", "vaesenclast", "vaesdec", "vaesdeclast", "vaesimc", "vaeskeygenassist",
    "pclmulqdq", "vpclmulqdq", "sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2",
    "sha256rnds2", "sha256msg1", "sha256msg2"
}

SYS_PROBE_MNEMONICS = {"cpuid", "rdtsc", "rdtscp", "xgetbv", "rdrand", "rdseed"}
SYSCALL_INT_MNEMONICS = {"syscall", "sysenter", "sysexit", "sysret", "int", "int3", "int1", "into"}

KUSER_RE = re.compile(r"0x7ffe0[0-9a-f]{3}\b", re.IGNORECASE)
INSTR_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+(.*)$")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def rva_to_offset(rva: int, sections: list) -> int:
    for sec in sections:
        va = sec["virtual_address"]
        vsz = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + vsz:
            rel = rva - va
            if rel < sec["raw_size"]:
                return sec["raw_offset"] + rel
            return -1
    return -1


def parse_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, off + 512)
    if end == -1:
        end = min(len(buf), off + 512)
    return buf[off:end].decode("ascii", errors="replace")


def parse_pe(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature: {path}")

    coff_off = pe_off + 4
    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe32_plus = (magic == 0x20B)

    if is_pe32_plus:
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
        dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
        dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96

    data_dirs = []
    for i in range(min(num_rva, 16)):
        rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        data_dirs.append((rva, sz))

    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        entry = sec_off + i * 40
        raw_name, vsize, vaddr, rsize, roff, _, _, _, _, s_chars = struct.unpack_from(
            "<8sIIIIIIHHI", data, entry
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec_bytes = data[roff:roff + rsize] if roff > 0 and rsize > 0 else b""
        ent = round(shannon_entropy(sec_bytes), 4) if sec_bytes else 0.0
        is_exec = bool(s_chars & 0x20000000) or bool(s_chars & 0x00000020)
        sections.append({
            "name": name,
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": roff,
            "raw_size": rsize,
            "characteristics": hex(s_chars),
            "executable": is_exec,
            "entropy": ent,
            "high_entropy_packed": bool(is_exec and ent >= 6.8),
        })

    # Imported DLLs (directory 1)
    imports = []
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = rva_to_offset(data_dirs[1][0], sections)
        while imp_off >= 0 and imp_off + 20 <= len(data):
            ilt, ts, fwd, name_rva, iat = struct.unpack_from("<IIIII", data, imp_off)
            if ilt == 0 and name_rva == 0 and iat == 0:
                break
            noff = rva_to_offset(name_rva, sections)
            dll_name = parse_cstr(data, noff)
            if dll_name:
                imports.append(dll_name)
            imp_off += 20

    # .pdata Exception directory (directory 3) coverage over executable sections
    pdata_entries = 0
    pdata_covered_bytes = 0
    total_exec_vsize = sum(s["virtual_size"] for s in sections if s["executable"])
    if is_pe32_plus and len(data_dirs) > 3 and data_dirs[3][0] != 0 and data_dirs[3][1] > 0:
        exc_rva, exc_sz = data_dirs[3]
        exc_off = rva_to_offset(exc_rva, sections)
        if exc_off >= 0:
            count = min(exc_sz // 12, (len(data) - exc_off) // 12)
            pdata_entries = count
            intervals = []
            for j in range(count):
                begin_rva, end_rva, _ = struct.unpack_from("<III", data, exc_off + j * 12)
                if end_rva > begin_rva:
                    intervals.append((begin_rva, end_rva))
            # Merge overlapping/adjacent ranges
            if intervals:
                intervals.sort()
                merged = [intervals[0]]
                for b, e in intervals[1:]:
                    if b <= merged[-1][1]:
                        merged[-1] = (merged[-1][0], max(merged[-1][1], e))
                    else:
                        merged.append((b, e))
                # Intersect with executable sections
                for b, e in merged:
                    for s in sections:
                        if not s["executable"]:
                            continue
                        sb, se = s["virtual_address"], s["virtual_address"] + s["virtual_size"]
                        ib, ie = max(b, sb), min(e, se)
                        if ie > ib:
                            pdata_covered_bytes += (ie - ib)

    # Scan raw KUSER_SHARED_DATA 32-bit pattern (0x7ffe0000..0x7ffe0fff LE) in executable sections
    raw_kuser_hits = 0
    for s in sections:
        if not s["executable"] or s["raw_size"] < 4:
            continue
        chunk = data[s["raw_offset"]:s["raw_offset"] + s["raw_size"]]
        idx = 0
        while True:
            pos = chunk.find(b"\xfe\x7f", idx)
            if pos == -1:
                break
            if pos >= 2 and chunk[pos - 1] <= 0x0F:
                raw_kuser_hits += 1
            idx = pos + 2

    arch_name = {0x14C: "i386", 0x8664: "x86_64", 0xAA64: "arm64", 0xA641: "arm64ec"}.get(machine, hex(machine))
    flags = []
    if dll_chars & 0x0020:
        flags.append("HIGH_ENTROPY_VA")
    if dll_chars & 0x0040:
        flags.append("DYNAMIC_BASE")
    if dll_chars & 0x0100:
        flags.append("NX_COMPAT")
    if dll_chars & 0x4000:
        flags.append("GUARD_CF")

    anticheat_hits = [d for d in imports if any(p in d.lower() for p in ANTICHEAT_PATTERNS)]
    dx_vk_hits = [d for d in imports if any(k in d.lower() for k in ("d3d", "dxgi", "vulkan", "winemetal"))]

    return {
        "file_size": len(data),
        "machine": arch_name,
        "pe_format": "PE32+" if is_pe32_plus else "PE32",
        "image_base": hex(image_base),
        "size_of_image": size_of_image,
        "dll_characteristics": flags,
        "sections": sections,
        "pdata_entries": pdata_entries,
        "pdata_coverage_pct": round((100.0 * pdata_covered_bytes / total_exec_vsize), 2) if total_exec_vsize else 0.0,
        "import_count": len(imports),
        "imports": imports,
        "dx_vk_imports": dx_vk_hits,
        "anticheat_imports": anticheat_hits,
        "raw_kuser_pattern_hits": raw_kuser_hits,
    }


def classify_instruction(line: str, is_64bit: bool) -> tuple[str, bool, bool]:
    """Return (category, is_lock_atomic, has_kuser_operand)."""
    text = line.strip()
    is_kuser = bool(KUSER_RE.search(text))

    is_lock = False
    if text.startswith("lock "):
        is_lock = True
        text = text[5:].strip()
    elif text.startswith(("rep ", "repe ", "repz ", "repne ", "repnz ")):
        parts = text.split(None, 1)
        text = parts[1] if len(parts) > 1 else parts[0]

    parts = text.split(None, 1)
    mnem = parts[0].lower() if parts else ""
    ops = parts[1].lower() if len(parts) > 1 else ""

    if "cmpxchg" in mnem or (mnem == "xchg" and ("(" in ops or "[" in ops)):
        is_lock = True

    if mnem in SYSCALL_INT_MNEMONICS:
        return ("syscall_int", is_lock, is_kuser)
    if mnem in SYS_PROBE_MNEMONICS:
        return ("sys_probe", is_lock, is_kuser)
    if "zmm" in ops or "%k" in ops or "{k" in ops or mnem.startswith(("kmov", "kadd", "kand", "kor", "kxor", "kxnor", "kortest", "vpternlog", "vcompress", "vexpand")):
        return ("avx512", is_lock, is_kuser)
    if mnem in AES_SHA_MNEMONICS:
        return ("aes_sha", is_lock, is_kuser)
    if mnem.startswith(("vfmadd", "vfmsub", "vfnmadd", "vfnmsub")):
        return ("fma", is_lock, is_kuser)
    if mnem.startswith("v") and mnem != "verr" and mnem != "verw" and mnem != "vmcall" and mnem != "vmlaunch" and mnem != "vmresume":
        return ("avx_avx2", is_lock, is_kuser)
    if mnem in BMI_MNEMONICS:
        return ("bmi1_bmi2", is_lock, is_kuser)
    if mnem in X87_MNEMONICS:
        return ("x87_fpu", is_lock, is_kuser)
    if mnem == "emms" or mnem == "femms" or ("%mm" in ops and "%xmm" not in ops):
        return ("mmx", is_lock, is_kuser)
    if mnem in SSE3_42_MNEMONICS:
        return ("sse3_42", is_lock, is_kuser)
    if ("%xmm" in ops) or mnem in {"ldmxcsr", "stmxcsr", "vldmxcsr", "vstmxcsr", "lfence", "mfence", "sfence", "pause", "fxsave", "fxrstor"}:
        return ("sse_sse2", is_lock, is_kuser)
    return ("legacy_int_ctrl", is_lock, is_kuser)


def disassemble_section(path: str, image_base: int, sec: dict, is_64bit: bool) -> dict:
    start_va = image_base + sec["virtual_address"]
    stop_va = start_va + sec["virtual_size"]
    cmd = [
        LLVM_OBJDUMP, "-d", "--no-show-raw-insn", "--no-leading-addr",
        f"--start-address={hex(start_va)}",
        f"--stop-address={hex(stop_va)}",
        path,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    cats = collections.Counter()
    lock_count = 0
    kuser_operands = 0
    total_insns = 0

    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.strip()
        if not line or line.endswith(":") or line.startswith(("Disassembly", "file format", "/", "...")):
            continue
        # --no-leading-addr emits tabs/spaces directly before mnemonic
        cat, is_lock, is_kuser = classify_instruction(line, is_64bit)
        cats[cat] += 1
        total_insns += 1
        if is_lock:
            lock_count += 1
        if is_kuser:
            kuser_operands += 1

    stderr_out = proc.stderr.read() if proc.stderr else ""
    rc = proc.wait()
    return {
        "section": sec["name"],
        "rc": rc,
        "stderr": stderr_out.strip()[:300],
        "total_insns": total_insns,
        "categories": dict(cats),
        "lock_atomic": lock_count,
        "kuser_disasm_operands": kuser_operands,
    }


def analyze_binary(label: str, path: str) -> dict:
    info = parse_pe(path)
    is_64bit = (info["machine"] == "x86_64")
    image_base = int(info["image_base"], 16)
    disasm_totals = collections.Counter()
    total_insns = 0
    lock_total = 0
    kuser_disasm_total = 0
    skipped_high_entropy = []

    if info["machine"] in ("i386", "x86_64"):
        for sec in info["sections"]:
            if not sec["executable"] or sec["virtual_size"] == 0:
                continue
            if sec["high_entropy_packed"]:
                skipped_high_entropy.append(sec["name"])
                continue
            res = disassemble_section(path, image_base, sec, is_64bit)
            total_insns += res["total_insns"]
            lock_total += res["lock_atomic"]
            kuser_disasm_total += res["kuser_disasm_operands"]
            disasm_totals.update(res["categories"])

    info["label"] = label
    info["path"] = path
    info["skipped_high_entropy_sections"] = skipped_high_entropy
    info["disassembled_insns"] = total_insns
    info["instruction_categories"] = dict(disasm_totals)
    info["lock_atomic_insns"] = lock_total
    info["kuser_disasm_operands"] = kuser_disasm_total
    return info


def main():
    parser = argparse.ArgumentParser(description="EXP-007 Target PE Binary Telemetry")
    parser.add_argument("paths", nargs="*", help="Optional PE paths to scan instead of default corpus")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "data/exp007_telemetry.json"))
    args = parser.parse_args()

    targets = [(os.path.basename(p), p) for p in args.paths] if args.paths else DEFAULT_CORPUS
    results = []
    agg_cats = collections.Counter()
    agg_insns = 0

    for label, path in targets:
        if not os.path.exists(path):
            print(f"[WARN] Missing target {label}: {path}", file=sys.stderr)
            continue
        res = analyze_binary(label, path)
        results.append(res)
        agg_insns += res["disassembled_insns"]
        agg_cats.update(res["instruction_categories"])
        print(
            f"{label:24s} {res['machine']:6s} size={res['file_size']:9d} "
            f"pdata={res['pdata_coverage_pct']:6.2f}% insns={res['disassembled_insns']:8d} "
            f"kuser_raw={res['raw_kuser_pattern_hits']:3d} kuser_op={res['kuser_disasm_operands']:3d}"
        )

    summary = {
        "corpus_count": len(results),
        "total_disassembled_insns": agg_insns,
        "aggregate_categories": dict(agg_cats),
        "binaries": results,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nWrote {args.out} ({len(results)} binaries, {agg_insns} instructions)")


if __name__ == "__main__":
    main()
