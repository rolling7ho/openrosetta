# Spec: ADR-005 (CPU Throughput Paired Benchmark Harness vs Live Rosetta 2 & Native ARM64 + Baseline Archival)
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import math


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
        raise RuntimeError(
            f"Missing samples/checksum for {kernel}: cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return samples, checksum


def parse_multi_mode_bench(cmd: list[str], kernel: str) -> dict[str, tuple[list[float], str]]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    by_mode_samples: dict[str, list[float]] = {}
    by_mode_checksum: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 5 and parts[0] == "SAMPLE" and parts[1] == kernel:
            by_mode_samples.setdefault(parts[2], []).append(float(parts[4]))
        elif len(parts) == 4 and parts[0] == "CHECKSUM" and parts[1] == kernel:
            by_mode_checksum[parts[2]] = parts[3]
    out: dict[str, tuple[list[float], str]] = {}
    for mode, samples in by_mode_samples.items():
        chk = by_mode_checksum.get(mode, "")
        if not samples or not chk:
            raise RuntimeError(f"Missing samples/checksum for {kernel} mode={mode}\nstdout={proc.stdout}")
        out[mode] = (samples, chk)
    return out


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
    k3_x86 = str(build_dir / "bench_k3_x86_64")
    k3_arm64 = str(build_dir / "bench_k3_arm64")
    k3_spsc = str(build_dir / "bench_k3_spsc")
    avx2_bench = str(build_dir / "bench_avx2_fma")
    objc_test = str(build_dir / "test_personality_macos_objc")
    guest_objc = str(build_dir / "guest_objc_x86_64")

    with tempfile.NamedTemporaryFile(suffix=".oroa", delete=False) as tf:
        aot_strict_path = tf.name
    with tempfile.NamedTemporaryFile(suffix=".oroa", delete=False) as tf2:
        aot_auto_path = tf2.name
    with tempfile.NamedTemporaryFile(suffix=".oroa", delete=False) as tf3:
        aot_nots_path = tf3.name
    for p in (aot_strict_path, aot_auto_path, aot_nots_path):
        os.unlink(p)

    # Pre-build separate .oroa caches for strict, auto, and no-tso modes
    for mode_flags, aot_path in (
        (["--tso-mode=strict"], aot_strict_path),
        (["--tso-mode=auto"], aot_auto_path),
        (["--no-tso"], aot_nots_path),
    ):
        subprocess.run(
            [openrosetta, "--tier2", *mode_flags, "--aot-cache", aot_path, guest_bin, "k1_array_scan", "1", "1"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    results: dict[str, object] = {}
    all_checksums_ok = True
    w = str(args.warmups)
    n = str(args.samples)

    print(
        f"{'Kernel':<22} {'Target':<8} {'Rosetta2 p50':<13} {'Tier-1 p50':<12} "
        f"{'Strict p50':<12} {'Auto p50':<12} {'Strict/R2':<10} {'Auto/R2':<9}"
    )
    print("-" * 105)

    for kernel, target_ratio in KERNELS:
        r2_s, r2_chk = run_bench_cmd(["/usr/bin/arch", "-x86_64", guest_bin, kernel, w, n], kernel)
        t1_s, t1_chk = run_bench_cmd([openrosetta, "--tier1-only", guest_bin, kernel, w, n], kernel)
        t2s_s, t2s_chk = run_bench_cmd([openrosetta, "--tier2", "--tso-mode=strict", "--aot-cache", aot_strict_path, guest_bin, kernel, w, n], kernel)
        t2a_s, t2a_chk = run_bench_cmd([openrosetta, "--tier2", "--tso-mode=auto", "--aot-cache", aot_auto_path, guest_bin, kernel, w, n], kernel)
        t2n_s, t2n_chk = run_bench_cmd([openrosetta, "--tier2", "--no-tso", "--aot-cache", aot_nots_path, guest_bin, kernel, w, n], kernel)

        if not (r2_chk == t1_chk == t2s_chk == t2a_chk == t2n_chk):
            all_checksums_ok = False
            raise RuntimeError(
                f"Checksum mismatch for {kernel}: R2={r2_chk} T1={t1_chk} T2S={t2s_chk} T2A={t2a_chk} T2N={t2n_chk}"
            )

        r2_st = compute_stats(r2_s)
        t1_st = compute_stats(t1_s)
        t2s_st = compute_stats(t2s_s)
        t2a_st = compute_stats(t2a_s)
        t2n_st = compute_stats(t2n_s)

        r2_p50 = max(r2_st["p50_ms"], 1e-6)
        t1_ratio = t1_st["p50_ms"] / r2_p50
        t2s_ratio = t2s_st["p50_ms"] / r2_p50
        t2a_ratio = t2a_st["p50_ms"] / r2_p50
        t2n_ratio = t2n_st["p50_ms"] / r2_p50

        print(
            f"{kernel:<22} <= {target_ratio:<4.2f}x "
            f"{r2_st['p50_ms']:>8.3f} ms   "
            f"{t1_st['p50_ms']:>8.3f} ms  "
            f"{t2s_st['p50_ms']:>8.3f} ms  "
            f"{t2a_st['p50_ms']:>8.3f} ms  "
            f"{t2s_ratio:>6.2f}x     "
            f"{t2a_ratio:>6.2f}x"
        )

        results[kernel] = {
            "adr005_target_ratio": target_ratio,
            "checksum": r2_chk,
            "checksum_verified": True,
            "rosetta2": r2_st,
            "tier1": t1_st,
            "tier2_strict_tso": t2s_st,
            "tier2_adaptive_tso": t2a_st,
            "tier2_no_tso": t2n_st,
            "tier1_vs_rosetta2": t1_ratio,
            "tier2_strict_tso_vs_rosetta2": t2s_ratio,
            "tier2_adaptive_tso_vs_rosetta2": t2a_ratio,
            "tier2_no_tso_vs_rosetta2": t2n_ratio,
            "within_target_strict_tso": t2s_ratio <= target_ratio,
            "within_target_adaptive_tso": t2a_ratio <= target_ratio,
            "within_target_no_tso": t2n_ratio <= target_ratio,
        }

    for p in (aot_strict_path, aot_auto_path, aot_nots_path):
        if os.path.exists(p):
            os.unlink(p)

    # k3 SPSC multi-threaded contention benchmark (Rosetta 2 vs Native ARM64 C11 atomic vs OpenRosetta Tier-2 Strict TSO)
    k3_r2_s, k3_r2_chk = run_bench_cmd(["/usr/bin/arch", "-x86_64", k3_x86, w, n], "k3_spsc_ring")
    k3_arm_s, k3_arm_chk = run_bench_cmd([k3_arm64, w, n], "k3_spsc_ring")
    k3_t2_s, k3_t2_chk = run_bench_cmd([k3_spsc, w, n], "k3_spsc_ring")
    if not (k3_r2_chk == k3_arm_chk == k3_t2_chk):
        all_checksums_ok = False
        raise RuntimeError(f"Checksum mismatch for k3_spsc_ring: R2={k3_r2_chk} ARM={k3_arm_chk} T2={k3_t2_chk}")

    k3_r2_st = compute_stats(k3_r2_s)
    k3_arm_st = compute_stats(k3_arm_s)
    k3_t2_st = compute_stats(k3_t2_s)
    k3_vs_r2 = k3_r2_st["p50_ms"] / max(k3_t2_st["p50_ms"], 1e-6)
    k3_vs_arm = k3_arm_st["p50_ms"] / max(k3_t2_st["p50_ms"], 1e-6)
    print(
        f"\nk3_spsc_ring           R2={k3_r2_st['p50_ms']:.3f} ms | "
        f"NativeARM64-C11={k3_arm_st['p50_ms']:.3f} ms | "
        f"Tier2-Strict={k3_t2_st['p50_ms']:.3f} ms | "
        f"vs R2={k3_vs_r2:.2f}x | vs NativeARM64={k3_vs_arm:.2f}x (target >= 0.65x)"
    )
    results["k3_spsc_ring"] = {
        "adr005_section9_target_vs_native_arm64": 0.65,
        "checksum": k3_r2_chk,
        "checksum_verified": True,
        "rosetta2": k3_r2_st,
        "native_arm64_c11_atomic": k3_arm_st,
        "tier2_strict_tso": k3_t2_st,
        "throughput_vs_rosetta2": k3_vs_r2,
        "throughput_vs_native_arm64": k3_vs_arm,
        "within_target_native_arm64": k3_vs_arm >= 0.65,
    }

    # AVX2 + FMA3 SAXPY benchmark (Native ARM64 NEON vs Tier-2 Strict TSO v20..v31 vs Tier-1)
    avx_modes = parse_multi_mode_bench([avx2_bench, w, n], "avx2_fma_saxpy")
    avx_chks = {chk for _, chk in avx_modes.values()}
    if len(avx_chks) != 1 or len(avx_modes) < 3:
        all_checksums_ok = False
        raise RuntimeError(f"Unexpected avx2_fma_saxpy result: {avx_modes}")
    avx_neon_st = compute_stats(avx_modes["native_arm64_neon"][0])
    avx_t2_st = compute_stats(avx_modes["tier2_strict_tso"][0])
    avx_t1_st = compute_stats(avx_modes["tier1_strict_tso"][0])
    avx_t2_vs_neon = avx_t2_st["p50_ms"] / max(avx_neon_st["p50_ms"], 1e-6)
    avx_t2_speedup = avx_t1_st["p50_ms"] / max(avx_t2_st["p50_ms"], 1e-6)
    avx_chk = next(iter(avx_chks))
    print(
        f"avx2_fma_saxpy         NativeNEON={avx_neon_st['p50_ms']:.3f} ms | "
        f"Tier2-v20..31={avx_t2_st['p50_ms']:.3f} ms | "
        f"Tier1={avx_t1_st['p50_ms']:.3f} ms | "
        f"T2/NEON={avx_t2_vs_neon:.2f}x | T1/T2 speedup={avx_t2_speedup:.2f}x"
    )
    results["avx2_fma_saxpy"] = {
        "checksum": avx_chk,
        "checksum_verified": True,
        "native_arm64_neon": avx_neon_st,
        "tier2_strict_tso": avx_t2_st,
        "tier1_strict_tso": avx_t1_st,
        "tier2_vs_native_neon": avx_t2_vs_neon,
        "tier2_speedup_over_tier1": avx_t2_speedup,
    }

    cached_objc_p50_ns = None
    objc_proc = subprocess.run([objc_test, openrosetta, guest_objc], capture_output=True, text=True, check=True)
    m = re.search(r"cached_objc_p50=([0-9.]+)", objc_proc.stdout)
    if m:
        cached_objc_p50_ns = float(m.group(1))

    manifest = {
        "schema": "openrosetta.cpu_baseline.v2",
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
