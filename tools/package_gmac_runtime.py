# // Spec: ADR-004 (Reproducible OpenRosetta Personality B Gmac Runtime Packager)
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess


CORE_WINE_DLLS = [
    "ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "sechost",
    "advapi32", "rpcrt4", "combase", "win32u", "gdi32", "user32",
    "apisetschema", "cryptbase", "winemac.drv", "xtajit64", "xtajit",
    "wow64", "wow64win", "dbghelp", "imm32", "bcrypt", "shlwapi",
    "shcore", "shell32", "ole32", "uxtheme", "coml2", "version",
    "vulkan-1", "winevulkan",
]

WIN_UNIX_LIBS = [
    ("ntdll", "ntdll.so"),
    ("win32u", "win32u.so"),
    ("winemac.drv", "winemac.so"),
    ("xtajit64", "xtajit64.so"),
    ("xtajit", "xtajit.so"),
    ("winevulkan", "winevulkan.so"),
    ("bcrypt", "bcrypt.so"),
    ("crypt32", "crypt32.so"),
    ("secur32", "secur32.so"),
    ("ws2_32", "ws2_32.so"),
]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_x18(pe_path: pathlib.Path) -> tuple[int, int]:
    out = subprocess.check_output(
        ["xcrun", "llvm-objdump", "-d", str(pe_path)],
        text=True,
        stderr=subprocess.STDOUT,
    )
    total_hits = len(re.findall(r"\b[xw]18\b", out))
    teb_deref_hits = len(re.findall(r"\[[^\]]*\bx18\b", out))
    return total_hits, teb_deref_hits


def main() -> int:
    ap = argparse.ArgumentParser(description="Package reproducible OpenRosetta Gmac Personality B runtime")
    ap.add_argument("--openrosetta-build", required=True)
    ap.add_argument("--wine-build", required=True)
    ap.add_argument("--dxmt-install", required=True)
    ap.add_argument("--kosmickrisp-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    or_build = pathlib.Path(args.openrosetta_build).resolve()
    wine_build = pathlib.Path(args.wine_build).resolve()
    dxmt_install = pathlib.Path(args.dxmt_install).resolve()
    kk_dir = pathlib.Path(args.kosmickrisp_dir).resolve()
    out_dir = pathlib.Path(args.out_dir).resolve()

    if out_dir.exists():
        shutil.rmtree(out_dir)

    bin_dir = out_dir / "bin"
    pe_dir = out_dir / "lib" / "wine" / "aarch64-windows"
    unix_dir = out_dir / "lib" / "wine" / "aarch64-unix"
    vk_dir = out_dir / "vulkan"
    for d in (bin_dir, pe_dir, unix_dir, vk_dir):
        d.mkdir(parents=True, exist_ok=True)

    staged: list[pathlib.Path] = []

    def copy_in(src: pathlib.Path, dst: pathlib.Path) -> None:
        if src.exists():
            shutil.copy2(src, dst)
            staged.append(dst)

    copy_in(wine_build / "loader" / "wine", bin_dir / "wine")
    copy_in(wine_build / "server" / "wineserver", bin_dir / "wineserver")
    copy_in(or_build / "libopenrosetta_wine.dylib", unix_dir / "libopenrosetta_wine.dylib")
    copy_in(or_build / "openrosetta", bin_dir / "openrosetta")

    for name in CORE_WINE_DLLS:
        dll_name = name if name.endswith(".drv") else f"{name}.dll"
        copy_in(wine_build / "dlls" / name / "aarch64-windows" / dll_name, pe_dir / dll_name)
    copy_in(wine_build / "programs" / "explorer" / "aarch64-windows" / "explorer.exe", pe_dir / "explorer.exe")

    for folder, so_name in WIN_UNIX_LIBS:
        copy_in(wine_build / "dlls" / folder / so_name, unix_dir / so_name)

    for dll in (dxmt_install / "aarch64-windows").glob("*.dll"):
        copy_in(dll, pe_dir / dll.name)
    for so in (dxmt_install / "aarch64-unix").glob("*.so"):
        dst = unix_dir / so.name
        copy_in(so, dst)
        subprocess.run(["codesign", "-f", "-s", "-", str(dst)], capture_output=True)

    for name in ("libvulkan.1.dylib", "libvulkan_kosmickrisp.dylib", "kosmickrisp_icd.json"):
        copy_in(kk_dir / name, vk_dir / name)

    # Audit x18/w18 on critical translation & graphics PEs
    audit: dict[str, dict[str, int]] = {}
    strict_zero_total = ("xtajit64.dll", "xtajit.dll", "gmacmetal.dll")
    audit_targets = ("xtajit64.dll", "xtajit.dll", "gmacmetal.dll", "d3d12.dll", "wow64.dll", "wow64win.dll")
    for fname in audit_targets:
        pe_path = pe_dir / fname
        if pe_path.exists():
            tot, teb = audit_x18(pe_path)
            audit[fname] = {"total_x18_hits": tot, "teb_deref_hits": teb}
            if teb != 0 or (fname in strict_zero_total and tot != 0):
                raise RuntimeError(f"x18 audit failed on {fname}: total={tot}, teb_deref={teb}")

    entries = []
    for p in sorted(staged):
        rel = p.relative_to(out_dir).as_posix()
        entries.append({
            "path": rel,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        })

    manifest = {
        "spec": "OpenRosetta Phase 2D Gmac Personality B Runtime Package",
        "artifact_count": len(entries),
        "x18_audit": audit,
        "artifacts": entries,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"package_gmac_runtime: PASS ({len(entries)} artifacts, manifest={manifest_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
