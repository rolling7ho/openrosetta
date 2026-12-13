# Spec: ADR-004 & EXP-007 (Disposable /tmp Personality B Commercial PE Progression Harness)
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import time


CORE_WINE_DLLS = [
    "ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "sechost",
    "advapi32", "rpcrt4", "combase", "win32u", "gdi32", "user32",
    "apisetschema", "cryptbase", "winemac.drv", "xtajit64", "xtajit",
    "wow64", "wow64win", "dbghelp", "imm32", "bcrypt", "shlwapi",
    "shcore", "shell32", "ole32", "uxtheme", "coml2", "version",
    "vulkan-1", "winevulkan",
]


def stage_prefix(
    prefix: pathlib.Path,
    wine_build: pathlib.Path,
    dxmt_install: pathlib.Path,
) -> None:
    if prefix.exists():
        shutil.rmtree(prefix)
    sys32 = prefix / "drive_c" / "windows" / "system32"
    sys32.mkdir(parents=True, exist_ok=True)
    for name in CORE_WINE_DLLS:
        dll_name = name if name.endswith(".drv") else f"{name}.dll"
        src = wine_build / "dlls" / name / "aarch64-windows" / dll_name
        if src.exists():
            shutil.copy2(src, sys32 / dll_name)
    for dll in (dxmt_install / "aarch64-windows").glob("*.dll"):
        shutil.copy2(dll, sys32 / dll.name)
    explorer_src = wine_build / "programs" / "explorer" / "aarch64-windows" / "explorer.exe"
    if explorer_src.exists():
        shutil.copy2(explorer_src, sys32 / "explorer.exe")


def run_stage(
    name: str,
    cmd: list[str],
    env: dict[str, str],
    expected_token: str | None,
    timeout_sec: int = 15,
) -> dict[str, object]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        ok = (proc.returncode == 0) and (expected_token is None or expected_token in out)
        return {
            "stage": name,
            "ok": ok,
            "returncode": proc.returncode,
            "elapsed_ms": round(elapsed_ms, 2),
            "stdout": out[:500],
            "stderr_tail": "\n".join(err.splitlines()[-10:])[:500],
        }
    except Exception as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return {
            "stage": name,
            "ok": False,
            "returncode": -1,
            "elapsed_ms": round(elapsed_ms, 2),
            "stdout": "",
            "stderr_tail": str(exc),
        }


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenRosetta disposable /tmp PE progression harness")
    ap.add_argument("--build-dir", required=True)
    ap.add_argument("--wine-build", required=True)
    ap.add_argument("--dxmt-install", required=True)
    ap.add_argument("--kosmickrisp-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    build_dir = pathlib.Path(args.build_dir).resolve()
    wine_build = pathlib.Path(args.wine_build).resolve()
    dxmt_install = pathlib.Path(args.dxmt_install).resolve()
    kk_dir = pathlib.Path(args.kosmickrisp_dir).resolve()
    out_path = pathlib.Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    wine_loader = wine_build / "loader" / "wine"
    wineserver = wine_build / "server" / "wineserver"
    prefix = pathlib.Path(f"/tmp/openrosetta-pe-progression-{os.getpid()}")

    base_env = os.environ.copy()
    base_env["WINEPREFIX"] = str(prefix)
    base_env["WINEDEBUG"] = "-all"
    base_env["WINEDLLPATH"] = (
        f"{dxmt_install / 'aarch64-unix'}:{dxmt_install / 'aarch64-windows'}:"
        f"{wine_build / 'dlls'}:{wine_build / 'programs'}"
    )
    for var in (
        "VK_ICD_FILENAMES",
        "VK_ADD_DRIVER_FILES",
        "VK_LOADER_DRIVERS_SELECT",
        "VK_LOADER_DRIVERS_DISABLE",
    ):
        base_env.pop(var, None)

    gfx_env = base_env.copy()
    gfx_env["WINEDLLOVERRIDES"] = "wineboot.exe=;dxgi,d3d12,d3d11,d3d10core,gmacmetal,winemetal=b"

    vk_env = base_env.copy()
    vk_env["WINEDLLOVERRIDES"] = "wineboot.exe="
    vk_env["CX_LIBVULKAN"] = str(kk_dir / "libvulkan.1.dylib")
    vk_env["CX_ACTIVE_GRAPHICS_BACKEND"] = "wined3d"
    vk_env["VK_DRIVER_FILES"] = str(kk_dir / "kosmickrisp_icd.json")

    stages: list[dict[str, object]] = []
    try:
        stage_prefix(prefix, wine_build, dxmt_install)
        stages.append(run_stage(
            "stage1_win64_console",
            [str(wine_loader), str(build_dir / "guest_win64_console.exe")],
            gfx_env,
            "OPENROSETTA_WIN64_OK|",
        ))
        stages.append(run_stage(
            "stage2_win64_d3d11_gmacmetal",
            [str(wine_loader), str(build_dir / "guest_win64_d3d11.exe")],
            gfx_env,
            "OPENROSETTA_D3D11_OK|",
        ))
        stages.append(run_stage(
            "stage3_win64_d3d12_gmacmetal",
            [str(wine_loader), str(build_dir / "guest_win64_d3d12.exe")],
            gfx_env,
            "OPENROSETTA_D3D12_PASS",
        ))
        stages.append(run_stage(
            "stage4_win64_vulkan_kosmickrisp",
            [str(wine_loader), str(build_dir / "guest_win64_vulkan_probe.exe")],
            vk_env,
            "VK_PASS|",
        ))

        local_cmd = (
            pathlib.Path.home()
            / "Library"
            / "Application Support"
            / "com.rolling7ho.Gmac"
            / "Libraries"
            / "Wine"
            / "lib"
            / "wine"
            / "x86_64-windows"
            / "cmd.exe"
        )
        if local_cmd.exists():
            tmp_cmd = prefix / "tmp_cmd_x64.exe"
            shutil.copy2(local_cmd, tmp_cmd)
            stages.append(run_stage(
                "stage5_local_unpacked_x64_cmd_exe",
                [str(wine_loader), str(tmp_cmd), "/c", "echo", "OPENROSETTA_CMD_OK"],
                gfx_env,
                "OPENROSETTA_CMD_OK",
            ))
        else:
            stages.append({
                "stage": "stage5_local_unpacked_x64_cmd_exe",
                "ok": False,
                "skipped": True,
                "reason": "local Gmac cmd.exe not present",
            })
    finally:
        subprocess.run([str(wineserver), "-k"], env=base_env, capture_output=True)
        shutil.rmtree(prefix, ignore_errors=True)

    required_ok = all(bool(s.get("ok")) for s in stages[:4])
    report = {
        "spec": "EXP-007 Phase 2D Disposable /tmp Commercial PE Progression",
        "required_stages_passed": required_ok,
        "external_steam_bottles_present": False,
        "stages": stages,
    }
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for s in stages:
        print(f"  [{s.get('stage')}] ok={s.get('ok')} rc={s.get('returncode')} ms={s.get('elapsed_ms')}")
    return 0 if required_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
