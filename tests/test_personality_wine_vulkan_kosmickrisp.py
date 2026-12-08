# Spec: Khronos Vulkan 1.4 & ADR-004 (Native ARM64 Wine + KosmicKrisp End-to-End Test)
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys


def stage_prefix(prefix: pathlib.Path, wine_build: pathlib.Path) -> None:
    if prefix.exists():
        shutil.rmtree(prefix)
    sys32 = prefix / "drive_c" / "windows" / "system32"
    sys32.mkdir(parents=True, exist_ok=True)

    wine_dlls = [
        "ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "sechost",
        "advapi32", "rpcrt4", "combase", "win32u", "gdi32", "user32",
        "apisetschema", "cryptbase", "winemac.drv", "xtajit64", "dbghelp",
        "imm32", "bcrypt", "shlwapi", "shcore", "shell32", "ole32",
        "uxtheme", "coml2", "version", "vulkan-1", "winevulkan",
    ]
    for name in wine_dlls:
        dll_name = name if name.endswith(".drv") else f"{name}.dll"
        src = wine_build / "dlls" / name / "aarch64-windows" / dll_name
        if src.exists():
            shutil.copy2(src, sys32 / dll_name)
    explorer_src = wine_build / "programs" / "explorer" / "aarch64-windows" / "explorer.exe"
    if explorer_src.exists():
        shutil.copy2(explorer_src, sys32 / "explorer.exe")


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenRosetta Win64 PE Vulkan 1.4 KosmicKrisp verification")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--wine-build", required=True)
    ap.add_argument("--kosmickrisp-dir", required=True)
    args = ap.parse_args()

    exe_path = pathlib.Path(args.exe).resolve()
    wine_build = pathlib.Path(args.wine_build).resolve()
    kk_dir = pathlib.Path(args.kosmickrisp_dir).resolve()

    wine_loader = wine_build / "loader" / "wine"
    wineserver = wine_build / "server" / "wineserver"
    libvulkan = kk_dir / "libvulkan.1.dylib"
    icd_json = kk_dir / "kosmickrisp_icd.json"
    prefix = pathlib.Path(f"/tmp/openrosetta-wp-vk-{os.getpid()}")

    env = os.environ.copy()
    env["WINEPREFIX"] = str(prefix)
    env["WINEDLLOVERRIDES"] = "wineboot.exe="
    env["WINEDEBUG"] = "-all"
    env["WINEDLLPATH"] = f"{wine_build / 'dlls'}:{wine_build / 'programs'}"
    env["CX_LIBVULKAN"] = str(libvulkan)
    env["CX_ACTIVE_GRAPHICS_BACKEND"] = "wined3d"
    env["VK_DRIVER_FILES"] = str(icd_json)
    for var in (
        "VK_ICD_FILENAMES",
        "VK_ADD_DRIVER_FILES",
        "VK_LOADER_DRIVERS_SELECT",
        "VK_LOADER_DRIVERS_DISABLE",
    ):
        env.pop(var, None)

    try:
        stage_prefix(prefix, wine_build)
        proc = subprocess.run(
            [str(wine_loader), str(exe_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        subprocess.run([str(wineserver), "-k"], env=env, capture_output=True)
        shutil.rmtree(prefix, ignore_errors=True)

    out = proc.stdout.strip()
    if (
        proc.returncode != 0
        or "VK_PASS|" not in out
        or "api=1.4." not in out
        or "elements=4096" not in out
        or "wsi=VK_KHR_win32_surface" not in out
    ):
        sys.stderr.write(
            f"FAIL: rc={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\n"
        )
        return 1

    print(f"test_personality_wine_vulkan_kosmickrisp: PASS ({out})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
