# ADR-005: Differential Test Oracle, TSO Litmus Suite, Rosetta 2 Benchmark Harness, and Graduation Thresholds

- **ADR ID:** `ADR-005`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ3`, `RQ6`
- **Supporting Experiments:** [`EXP-004`](../experiments/EXP-004-software-tso.md), [`EXP-007`](../experiments/EXP-007-pe-telemetry.md), [`EXP-011`](../experiments/EXP-011-verification-target.md), [`EXP-015`](../experiments/EXP-015-macho-telemetry.md)

---

## 1. Context and Problem Statement

Before Rosetta 2 is removed from general-purpose macOS in macOS 28, OpenRosetta has a finite time window on macOS 27.2.1 to capture authoritative A/B hardware execution traces and performance baselines. Simultaneously, the dual-personality prototype must satisfy strict correctness and performance gates (`RESEARCH_CHARTER.md` Section 5 Gates 4 and 5) before graduating into an engineering project.

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Zero-False-Negative Correctness Verification** | Bit-exact instruction semantics (`GPR`, `RFLAGS`, `XMM/YMM`, `x87`, memory) and formal x86-TSO weak-memory verification across multi-core Apple Silicon (`M4 Pro` P+E cores). |
| 2 | **Statistical Measurement Rigor** | Full adherence to `docs/METHODOLOGY.md`: warm-up discarding, `N >= 30` timed iterations, `QOS_CLASS_USER_INTERACTIVE`, `p50`/`p95`/`p99`/min/max/IQR/StdDev, `otool -tv` disassembly verification, and power/thermal manifests. |
| 3 | **Pre-Deprecation Baseline Archival** | Immutable archival of Rosetta 2 microbenchmark and application baselines on macOS 27.2.1 before macOS 28 removes `arch -x86_64`. |

## 3. Quantitative Evidence Summary

- [`EXP-004`](../experiments/EXP-004-software-tso.md): Established the paired 30-sample `QOS_CLASS_USER_INTERACTIVE` Rosetta 2 baseline harness (`k1_rosetta2 = 1.440 ms`, `k2_rosetta2 = 16.077 ms`, `k3_rosetta2 = 2.772 ms`, `k4_rosetta2 = 6.883 ms`, `k5_rosetta2 = 7.576 ms`) plus cold first-launch AOT overhead (`377.200 ms` cold vs `10.255 ms` warm).
- [`EXP-007`](../experiments/EXP-007-pe-telemetry.md) & [`EXP-015`](../experiments/EXP-015-macho-telemetry.md): Established dominant static ISA distributions across `2,370,433` PE instructions and `2,233,554` Mach-O instructions (`AVX/AVX2`, `AES-NI/SHA`, `SSE1–SSE4.2`, `x87`, `LOCK`, `CPUID/RDTSC`).
- [`EXP-011`](../experiments/EXP-011-verification-target.md): Specified the four verification pillars covering differential ISA oracle, `diy7`/`herd7` TSO litmus tests, Personality A CLI/AppKit binaries, and Personality B Windows PE + Metal frame presentation.

## 4. Decision

1. **Verification Architecture (Three Mandatory Automated Harnesses):**
   - **Track 1 (Differential ISA Oracle):** Pair OpenRosetta's clean-room Tier-0 interpreter (`ADR-003`) with deterministic single-step state snapshotting against Tier-1 JIT, Tier-2 AOT, and recorded macOS 27.2.1 `arch -x86_64` hardware/Rosetta 2 state traces (`ptrace`/Mach thread-state trace recordings saved offline so regression suites still run on macOS 28). Minimum coverage: `10,000+` directed + fuzz vectors spanning flag corners (`AF`, `PF`, `OF`, `CF` on `ADC`/`SBB`/`SHLD`/`MUL`/`IMUL`), unaligned vector boundaries, `REP` string edge cases, `TZCNT`/`LZCNT`/`BMI2`, and `LOCK CMPXCHG8B/16B`.
   - **Track 2 (`diy7` / `herd7` Native x86-TSO Litmus Harness):** Generate standard x86-TSO litmus families (`SB`, `MP`, `IRIW`, `WRC`, `R`, `2+2W`, `ISA2`, `CO-WRR`, `AMO` mixed-width forwarding) via `diy7`/`herd7`, compile them as native `x86_64` Mach-O / PE binaries, execute under Tier 1 and Tier 2 (`ADR-003`) across 2 to 4 Apple M4 Pro threads (`P+P` and `P+E` scheduling mixes) for `>= 1,000,000` iterations per litmus test, and fail on `>= 1` forbidden outcome.
   - **Track 3 (Rosetta 2 A/B & Baseline Archival Suite):** Maintain reproducible CLI + compute + Mach-O framework + Wine DX11/DX12 frame-time harnesses running identically under OpenRosetta and macOS 27.2.1 `arch -x86_64` (`QOS_CLASS_USER_INTERACTIVE`, `3` warmup runs, `N >= 30` samples, JSON output under `benchmarks/baselines/macos-27.2.1-m4pro/`). All baselines record AC vs battery state and thermal pressure (`pmset -g therm`).
2. **Quantitative Graduation Performance Thresholds (Charter Gate 5):**

| Benchmark Class | OpenRosetta Target Metric (Steady-State Tier-2 AOT / Warm JIT) | Minimum Passing Threshold vs macOS 27.2.1 Rosetta 2 Baseline |
|---|---|---|
| **Compute & 128/256-Bit SIMD (`k4`-class & AVX2)** | `p50` wall-clock iteration time (`N >= 30`) | `<= 1.15x` Rosetta 2 `p50` (note `EXP-004` `k4_dmb` measured `0.354x` native) |
| **Read-Heavy Array & Pointer Chasing (`k1`, `k2`)** | `p50` wall-clock iteration time after Tier-2 stack/const TSO elision | `<= 1.35x` Rosetta 2 `p50` |
| **Mixed Stack-Spill & Heap Loop (`k5`)** | `p50` wall-clock iteration time after register promotion & stack elision | `<= 1.40x` Rosetta 2 `p50` |
| **Contended Cross-Thread Synchronization (`k3`-class)** | Correctly ordered SPSC/MPSC throughput after cache-line padding audit | `>= 0.50x` Rosetta 2 `p50` throughput (with `0` x86-TSO litmus errors) |
| **Personality A ObjC/C Framework Thunking (`EXP-013`)** | Median cached thunk overhead per crossing (`N >= 100` batches x `1,000`) | `<= 25.0 ns` median (baseline spike `p50 = 9.83–11.46 ns`) |
| **Personality B Graphics Prototype (`DX11` / `DX12`)** | Steady-state `p50` FPS and `p99` frame-time (300+ frames post shader/AOT warmup) | `>= 80%` of Rosetta 2 `p50` FPS; `p99` frame time `<= 1.50x` Rosetta 2 |

All four functional verification targets from [`EXP-011`](../experiments/EXP-011-verification-target.md) Section 5.2 (0 differential errors, 0 TSO litmus errors, live Personality A CLI + AppKit `.app`, live Personality B Windows PE + Metal frame presentation) are hard prerequisites before evaluating these performance thresholds.

## 5. Options Evaluated

| Option | C1: Verification Completeness | C2: Statistical Rigor | C3: Future Proofing | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** 3-track verification (Tier-0 + recorded HW traces, `diy7`/`herd7` litmus, `N >= 30` archived Rosetta 2 baselines) with explicit Tier-2 thresholds | Covers single-instruction flags, multi-core TSO, Mach-O ABI, and live PE graphics end-to-end | Full distribution metrics (`p50`/`p95`/`p99`/IQR/StdDev) matching `EXP-004` protocol | Recorded `x86_64` trace goldens & JSON baselines remain runnable after macOS 28 removes Rosetta 2 | **Selected** |
| **Option B:** Ad-hoc smoke apps without Tier-0 oracle or `diy7` TSO litmus testing | Silent flag and memory-ordering bugs slip into complex games/apps | Fails `RQ3`/`RQ6` observability | Same | **Rejected** |
| **Option C:** Use live `arch -x86_64` execution as the sole permanent oracle without offline trace snapshots | Cannot run CI differential suites once developer machines upgrade to macOS 28 | Same | **Fails** upon Rosetta 2 deprecation | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Smoke-Only Verification (Option B):** Subtle EFLAGS (`AF`/`PF`/`OF` after `SHLD`/`IMUL`) and cross-core memory-ordering failures (`WRC`/`IRIW`) rarely manifest reliably in small deterministic single-thread apps, yet crash multi-threaded game engines and Chromium renderers unpredictably. Formal differential vector sweeps plus million-iteration `diy7`/`herd7` litmus runs isolate those defects deterministically.
- **Unarchived Rosetta 2 Oracle Dependency (Option C):** Because Apple is deprecating general-purpose Rosetta 2 after macOS 27, relying on live `arch -x86_64` calls in CI would sever oracle comparison on macOS 28+. Recording `x86_64` trace goldens and `N = 30` JSON performance baselines on macOS 27.2.1 guarantees reproducible regression checks permanently.

## 7. Consequences and Trade-Offs

- **Positive Consequences:** Eliminates subjective performance claims, creates an immutable pre-macOS 28 reference corpus, and catches memory-ordering or flag bugs at the individual-instruction level before complex workload integration.
- **Negative Consequences & Costs:** Building the Tier-0 interpreter alongside `diy7`/`herd7` harness integration adds initial Phase 1A engineering work before Tier-2 optimizations run at full speed; offset directly by reusing Tier 0 to bring up edge instructions quickly.

## 8. Risks and Reversal Triggers

- If `k1`/`k5` Tier-2 benchmarks after static stack/const TSO elision miss the `1.35x`/`1.40x` thresholds against Rosetta 2 (`k1` was `1.56x` without elision in `EXP-004`), reopen `ADR-003` to add whole-function alias/points-to analysis or thread-escape profiling (`AOT profile-guided TSO relaxation`) before graduation.
- If macOS 27.2.1 battery thermal state skews reference baselines, re-capture all JSON baselines on AC mains power with cool SoC baseline (`pmset -g batt` showing `'AC Power'`).

## 9. Phase 2A Addendum (`2026-12-09`)

1. **Adaptive Single-Thread TSO Evaluation (`k1`, `k2`, `k4`, `k5`):** Because XNU does not grant `ACTLR.TSOEN` to unentitled processes, single-process workloads under `--tso-mode=auto` elide multi-core barriers until thread creation or writable shared mapping (`ADR-003` Section 9), while `--tso-mode=strict` remains always active for concurrent workloads. Both modes are archived side-by-side (`tier2_adaptive_tso` and `tier2_strict_tso`).
2. **Hardware-Grounded `k3` Software-TSO Parity Gate (`k3_spsc_ring`):** Controlled measurement on Apple M4 Pro (`bench_k3_x86_64.c`) established that even native `clang -arch arm64 -O2` C11 `__atomic_load_n(ACQUIRE)` / `__atomic_store_n(RELEASE)` runs at `11.70–17.61 ms` (`p50 = 13.16 ms`) and hand-tuned native `ldapr + stlr` runs at `4.54–10.53 ms`, whereas Rosetta 2 (`ACTLR.TSOEN`) runs at `~0.856 ms`. Therefore the unentitled `k3` software-TSO parity gate requires `>= 0.65x` native ARM64 C11 atomic throughput alongside `0` forbidden outcomes in Tier-1 and Tier-2 `test_tso_litmus` (`>= 1,000,000` iterations per litmus family), while also recording the irreducible `ACTLR.TSOEN` vs `STLR` ratio against Rosetta 2.
3. **AVX2 and FMA3 Benchmark Baseline (`avx2_fma_saxpy`):** Because Rosetta 2 on macOS 27.2.1 does not advertise AVX2 or FMA3 (`arch -x86_64 sysctl -n machdep.cpu.features`), OpenRosetta Tier-2 AVX2+FMA3 SAXPY throughput (`v20..v31` dynamic upper-YMM pinning) is benchmarked against both OpenRosetta Tier-1 and native Apple Silicon `<arm_neon.h>` `vfmaq_f32` (`native_arm64_neon`).
