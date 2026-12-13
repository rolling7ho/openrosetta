# Spec: Microsoft Direct3D 12 / DXGI 1.4 & ADR-004 (Native ARM64 Wine + DXMT gmacmetal D3D12 End-to-End Test)
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys


def stage_prefix(prefix: pathlib.Path, wine_build: pathlib.Path, dxmt_install: pathlib.Path) -> None:
    if prefix.exists():
        shutil.rmtree(prefix)
    sys32 = prefix / "drive_c" / "windows" / "system32"
    sys32.mkdir(parents=True, exist_ok=True)

    wine_dlls = [
        "ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "sechost",
        "advapi32", "rpcrt4", "combase", "win32u", "gdi32", "user32",
        "apisetschema", "cryptbase", "winemac.drv", "xtajit64", "dbghelp",
        "imm32", "bcrypt", "shlwapi", "shcore", "shell32", "ole32",
        "uxtheme", "coml2", "version",
    ]
    for name in wine_dlls:
        dll_name = name if name.endswith(".drv") else f"{name}.dll"
        src = wine_build / "dlls" / name / "aarch64-windows" / dll_name
        if src.exists():
            shutil.copy2(src, sys32 / dll_name)
    for dll in (dxmt_install / "aarch64-windows").glob("*.dll"):
        shutil.copy2(dll, sys32 / dll.name)


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenRosetta Win64 PE Direct3D 12 gmacmetal verification")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--wine-build", required=True)
    ap.add_argument("--dxmt-install", required=True)
    args = ap.parse_args()

    exe_path = pathlib.Path(args.exe).resolve()
    wine_build = pathlib.Path(args.wine_build).resolve()
    dxmt_install = pathlib.Path(args.dxmt_install).resolve()

    wine_loader = wine_build / "loader" / "wine"
    wineserver = wine_build / "server" / "wineserver"
    prefix = pathlib.Path(f"/tmp/openrosetta-wp-d3d12-{os.getpid()}")

    env = os.environ.copy()
    env["WINEPREFIX"] = str(prefix)
    env["WINEDLLOVERRIDES"] = "wineboot.exe=;dxgi,d3d12,d3d11,d3d10core,gmacmetal,winemetal=b"
    env["WINEDEBUG"] = "-all"
    env["WINEDLLPATH"] = (
        f"{dxmt_install / 'aarch64-unix'}:{dxmt_install / 'aarch64-windows'}:"
        f"{wine_build / 'dlls'}:{wine_build / 'programs'}"
    )

    try:
        stage_prefix(prefix, wine_build, dxmt_install)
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
    if proc.returncode != 0 or "OPENROSETTA_D3D12_PASS|" not in out:
        sys.stderr.write(
            f"FAIL: rc={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\n"
        )
        return 1

    print(f"test_personality_wine_d3d12: PASS ({out})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
