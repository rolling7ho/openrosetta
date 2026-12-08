# Spec: ADR-005 (CPU Throughput Paired Benchmark Harness vs Live Rosetta 2 + Baseline Archival)
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile


KERNELS = [
    ("k1_array_scan", 1.35),
    ("k2_pointer_chase", 1.35),
    ("k4_simd_vec4", 1.15),
    ("k5_mixed_stack_heap", 1.40),
]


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
    p75 = percentile(s, 75.0)
    return {
        "n": float(len(s)),
        "min_ms": s[0],
        "p50_ms": percentile(s, 50.0),
        "p95_ms": percentile(s, 95.0),
        "p99_ms": percentile(s, 99.0),
        "max_ms": s[-1],
        "iqr_ms": p75 - p25,
        "mean_ms": statistics.mean(s),
        "stddev_ms": statistics.stdev(s) if len(s) >= 2 else 0.0,
    }


def run_bench_cmd(cmd: list[str], kernel: str) -> tuple[list[float], str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    samples: list[float] = []
    checksum = ""
    for line in proc.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[0] == "SAMPLE" and parts[1] == kernel:
            samples.append(float(parts[3]))
        elif len(parts) == 3 and parts[0] == "CHECKSUM" and parts[1] == kernel:
            checksum = parts[2]
    if not samples or not checksum:
        raise RuntimeError(f"Missing samples/checksum for {kernel}: cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return samples, checksum


def capture_cmd(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT).strip()
    except Exception as exc:
        return f"error: {exc}"


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenRosetta vs Rosetta 2 paired CPU benchmark")
    ap.add_argument("--build-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--warmups", type=int, default=3)
    ap.add_argument("--samples", type=int, default=30)
    args = ap.parse_args()

    build_dir = pathlib.Path(args.build_dir).resolve()
    openrosetta = str(build_dir / "openrosetta")
    guest_bin = str(build_dir / "bench_kernels_x86_64")
    objc_test = str(build_dir / "test_personality_macos_objc")
    guest_objc = str(build_dir / "guest_objc_x86_64")

    with tempfile.NamedTemporaryFile(suffix=".oroa", delete=False) as tf:
        aot_tso_path = tf.name
    with tempfile.NamedTemporaryFile(suffix=".oroa", delete=False) as tf2:
        aot_nots_path = tf2.name
    os.unlink(aot_tso_path)
    os.unlink(aot_nots_path)

    # Pre-build .oroa caches once so measured Tier-2 AOT runs exercise warm AOT load -> MAP_JIT
    subprocess.run(
        [openrosetta, "--tier2", "--aot-cache", aot_tso_path, guest_bin, "k1_array_scan", "1", "1"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [openrosetta, "--tier2", "--no-tso", "--aot-cache", aot_nots_path, guest_bin, "k1_array_scan", "1", "1"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    results: dict[str, object] = {}
    all_checksums_ok = True

    print(
        f"{'Kernel':<22} {'Target':<8} {'Rosetta2 p50':<13} {'Tier-1 p50':<12} "
        f"{'T2-TSO p50':<12} {'T2-NoTSO p50':<13} {'T2-TSO/R2':<10} {'T2-NoTSO/R2':<11}"
    )
    print("-" * 106)

    for kernel, target_ratio in KERNELS:
        w = str(args.warmups)
        n = str(args.samples)

        r2_s, r2_chk = run_bench_cmd(["/usr/bin/arch", "-x86_64", guest_bin, kernel, w, n], kernel)
        t1_s, t1_chk = run_bench_cmd([openrosetta, "--tier1-only", guest_bin, kernel, w, n], kernel)
        t2_s, t2_chk = run_bench_cmd([openrosetta, "--tier2", "--aot-cache", aot_tso_path, guest_bin, kernel, w, n], kernel)
        t2n_s, t2n_chk = run_bench_cmd([openrosetta, "--tier2", "--no-tso", "--aot-cache", aot_nots_path, guest_bin, kernel, w, n], kernel)

        if not (r2_chk == t1_chk == t2_chk == t2n_chk):
            all_checksums_ok = False
            raise RuntimeError(
                f"Checksum mismatch for {kernel}: R2={r2_chk} T1={t1_chk} T2={t2_chk} T2NoTSO={t2n_chk}"
            )

        r2_st = compute_stats(r2_s)
        t1_st = compute_stats(t1_s)
        t2_st = compute_stats(t2_s)
        t2n_st = compute_stats(t2n_s)

        r2_p50 = max(r2_st["p50_ms"], 1e-6)
        t1_ratio = t1_st["p50_ms"] / r2_p50
        t2_ratio = t2_st["p50_ms"] / r2_p50
        t2n_ratio = t2n_st["p50_ms"] / r2_p50

        print(
            f"{kernel:<22} <= {target_ratio:<4.2f}x "
            f"{r2_st['p50_ms']:>8.3f} ms   "
            f"{t1_st['p50_ms']:>8.3f} ms  "
            f"{t2_st['p50_ms']:>8.3f} ms  "
            f"{t2n_st['p50_ms']:>9.3f} ms  "
            f"{t2_ratio:>6.2f}x     "
            f"{t2n_ratio:>6.2f}x"
        )

        results[kernel] = {
            "adr005_target_ratio": target_ratio,
            "checksum": r2_chk,
            "checksum_verified": True,
            "rosetta2": r2_st,
            "tier1": t1_st,
            "tier2_aot": t2_st,
            "tier2_aot_no_tso": t2n_st,
            "tier1_vs_rosetta2": t1_ratio,
            "tier2_aot_vs_rosetta2": t2_ratio,
            "tier2_aot_no_tso_vs_rosetta2": t2n_ratio,
            "within_target_tso": t2_ratio <= target_ratio,
            "within_target_no_tso": t2n_ratio <= target_ratio,
        }

    for p in (aot_tso_path, aot_nots_path):
        if os.path.exists(p):
            os.unlink(p)

    cached_objc_p50_ns = None
    objc_proc = subprocess.run([objc_test, openrosetta, guest_objc], capture_output=True, text=True, check=True)
    m = re.search(r"cached_objc_p50=([0-9.]+)", objc_proc.stdout)
    if m:
        cached_objc_p50_ns = float(m.group(1))

    manifest = {
        "schema": "openrosetta.cpu_baseline.v1",
        "warmups": args.warmups,
        "samples": args.samples,
        "qos": "QOS_CLASS_USER_INTERACTIVE",
        "checksums_all_equal": all_checksums_ok,
        "host": {
            "sw_vers": capture_cmd(["sw_vers"]),
            "uname": capture_cmd(["uname", "-a"]),
            "hw_model": capture_cmd(["sysctl", "-n", "hw.model"]),
            "cpu_brand": capture_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]),
            "pmset_batt": capture_cmd(["pmset", "-g", "batt"]),
            "pmset_therm": capture_cmd(["pmset", "-g", "therm"]),
        },
        "cached_objc_p50_ns": cached_objc_p50_ns,
        "cached_objc_target_ns": 25.0,
        "kernels": results,
    }

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"\nCached ObjC dispatch p50: {cached_objc_p50_ns} ns (target <= 25.0 ns)")
    print(f"Baseline JSON saved to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
