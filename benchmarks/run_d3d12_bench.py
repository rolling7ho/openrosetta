# Spec: ADR-005 (Personality B 300-Frame Direct3D 12 Metal Benchmark Harness & Baseline Archival)
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import shutil
import statistics
import subprocess
import sys


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def compute_stats(samples: list[float]) -> dict[str, float]:
    s = sorted(samples)
    p25 = percentile(s, 25.0)
    p50 = percentile(s, 50.0)
    p75 = percentile(s, 75.0)
    return {
        "n": float(len(s)),
        "min_ms": s[0],
        "p50_ms": p50,
        "p95_ms": percentile(s, 95.0),
        "p99_ms": percentile(s, 99.0),
        "max_ms": s[-1],
        "iqr_ms": p75 - p25,
        "mean_ms": statistics.mean(s),
        "stddev_ms": statistics.stdev(s) if len(s) >= 2 else 0.0,
        "p50_fps": (1000.0 / p50) if p50 > 0.0 else 0.0,
    }


def capture_cmd(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT).strip()
    except Exception as exc:
        return f"error: {exc}"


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


def run_bench_exe(
    wine_loader: pathlib.Path,
    wine_build: pathlib.Path,
    dxmt_install: pathlib.Path,
    prefix: pathlib.Path,
    exe_path: pathlib.Path,
) -> tuple[list[float], str]:
    env = os.environ.copy()
    env["WINEPREFIX"] = str(prefix)
    env["WINEDLLOVERRIDES"] = "wineboot.exe=;dxgi,d3d12,d3d11,d3d10core,gmacmetal,winemetal=b"
    env["WINEDEBUG"] = "-all"
    env["WINEDLLPATH"] = (
        f"{dxmt_install / 'aarch64-unix'}:{dxmt_install / 'aarch64-windows'}:"
        f"{wine_build / 'dlls'}:{wine_build / 'programs'}"
    )

    proc = subprocess.run([str(wine_loader), str(exe_path)], env=env,
                          capture_output=True, text=True, check=True)
    frames: list[float] = []
    checksum = ""
    for line in proc.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 3 and parts[0] == "FRAME":
            frames.append(float(parts[2]))
        elif len(parts) >= 2 and parts[0] == "CHECKSUM":
            checksum = "|".join(parts[1:])
    if len(frames) != 300 or not checksum:
        raise RuntimeError(
            f"Unexpected output from {exe_path}: frames={len(frames)} checksum={checksum}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return frames, checksum


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenRosetta Personality B 300-frame D3D12 Metal benchmark")
    ap.add_argument("--build-dir", required=True)
    ap.add_argument("--wine-build", required=True)
    ap.add_argument("--dxmt-install", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    build_dir = pathlib.Path(args.build_dir).resolve()
    wine_build = pathlib.Path(args.wine_build).resolve()
    dxmt_install = pathlib.Path(args.dxmt_install).resolve()
    out_path = pathlib.Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    wine_loader = wine_build / "loader" / "wine"
    wineserver = wine_build / "server" / "wineserver"
    prefix = pathlib.Path(f"/tmp/openrosetta-wp-d3d12-bench-{os.getpid()}")

    x64_exe = build_dir / "guest_win64_d3d12_bench.exe"
    arm64_exe = build_dir / "guest_arm64_d3d12_bench.exe"

    try:
        stage_prefix(prefix, wine_build, dxmt_install)
        native_frames, native_ck = run_bench_exe(wine_loader, wine_build, dxmt_install, prefix, arm64_exe)
        x64_frames, x64_ck = run_bench_exe(wine_loader, wine_build, dxmt_install, prefix, x64_exe)
    finally:
        env = os.environ.copy()
        env["WINEPREFIX"] = str(prefix)
        subprocess.run([str(wineserver), "-k"], env=env, capture_output=True)
        shutil.rmtree(prefix, ignore_errors=True)

    if native_ck != x64_ck:
        raise RuntimeError(f"Checksum mismatch: native={native_ck} vs openrosetta={x64_ck}")

    native_stats = compute_stats(native_frames)
    x64_stats = compute_stats(x64_frames)
    fps_pct = (x64_stats["p50_fps"] / native_stats["p50_fps"] * 100.0) if native_stats["p50_fps"] > 0 else 0.0
    p99_ratio = (x64_stats["p99_ms"] / native_stats["p99_ms"]) if native_stats["p99_ms"] > 0 else 0.0

    report = {
        "spec": "ADR-005 Personality B Steady-State 300-Frame D3D12 Metal Benchmark",
        "warmup_frames": 30,
        "timed_frames": 300,
        "checksum": x64_ck,
        "environment": {
            "sw_vers": capture_cmd(["sw_vers"]),
            "uname": capture_cmd(["uname", "-a"]),
            "battery": capture_cmd(["pmset", "-g", "batt"]),
            "thermal": capture_cmd(["pmset", "-g", "therm"]),
        },
        "native_arm64_pe": native_stats,
        "openrosetta_x86_64_pe": x64_stats,
        "openrosetta_vs_native_fps_pct": fps_pct,
        "p99_ratio": p99_ratio,
    }
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"ADR-005 D3D12 300-frame: openrosetta_p50={x64_stats['p50_ms']:.3f} ms ({x64_stats['p50_fps']:.1f} FPS), "
        f"native_arm64_p50={native_stats['p50_ms']:.3f} ms ({native_stats['p50_fps']:.1f} FPS), "
        f"fps_parity={fps_pct:.1f}%, p99_ratio={p99_ratio:.3f}x, checksum={x64_ck}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
