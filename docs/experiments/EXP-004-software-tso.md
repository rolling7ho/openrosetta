# EXP-004: CPU Extensions Probe and Software x86-TSO Cost vs Rosetta 2

- **Experiment ID:** `EXP-004`
- **Stage and Spike:** Stage P1 (`P1.4`)
- **Date:** `2026-12-07`
- **Status:** `Inconclusive`
- **Linked Research Question:** `RQ3` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp004_tso_bench.c`](../../feasibility/p1-host/exp004_tso_bench.c), [`feasibility/p1-host/exp004_kernels_arm64.S`](../../feasibility/p1-host/exp004_kernels_arm64.S), [`feasibility/p1-host/exp004_x86_control.c`](../../feasibility/p1-host/exp004_x86_control.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Which relevant ARMv8 extensions are present on this Apple Silicon CPU, and what is the measured performance ratio between software x86-TSO variants and `x86_64` code running under Rosetta 2 on macOS 27.2.1?
- **Hypothesis (`H3`):** `LDAPR`/`STLR` (`FEAT_LRCPC`) and `LDAPUR`/`STLUR` (`FEAT_LRCPC2`) combined with static stack-frame escape elision eliminate most ordering stalls incurred by full `LDAR`/`STLR` sequential consistency and keep throughput on representative CPU kernels close to Rosetta 2.
- **Objective Pass Criteria:**
  1. Hardware extension probes verify `FEAT_FlagM`, `FEAT_FlagM2`, `FEAT_LRCPC`, `FEAT_LRCPC2`, and `FEAT_LSE` via both `sysctl` and `SIGILL`-guarded execution.
  2. Paired 30-sample distributions (`p50`, `p95`, `p99`, min, max, IQR, StdDev) are captured for all five kernels across native `arm64`, software TSO variants, and Rosetta 2 controls, with `otool -tv` disassembly verifying intended instructions.
- **Objective Fail / Pivot Criteria:** If software TSO shows a large gap over `LDAR`/`STLR` recovery or falls behind Rosetta 2 on memory-heavy kernels, Stage P4 requires pulling static stack, read-only, and thread-local TSO elision into the core `ADR-003` IR design from the outset.

## 2. Environment Manifest

```text
sw_vers:
  ProductName:    macOS
  ProductVersion: 27.2.1
  BuildVersion:   26B131
uname -a:
  Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64
cpu / cores / mem / pagesize / cachelinesize:
  Apple M4 Pro / 12 total (8 performance, 4 efficiency) / 25769803776 bytes (24 GiB) / 16384 bytes / 128 bytes
hw.optional.arm:
  FEAT_FlagM: 1, FEAT_FlagM2: 1, FEAT_LSE: 1, FEAT_LSE2: 1, FEAT_LRCPC: 1, FEAT_LRCPC2: 1, FEAT_AES: 1, FEAT_PMULL: 1, FEAT_FRINTTS: 1, FEAT_JSCVT: 1
clang --version:
  Apple clang version 21.0.0 (clang-2100.4.1.1)
  Target: arm64-apple-darwin27.2.0
codesign -dv --entitlements -:
  exp004_arm64: flags=0x2(adhoc), TeamIdentifier=not set
  exp004_x86_64: flags=0x2(adhoc), Mach-O thin (x86_64), TeamIdentifier=not set
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:**
  - **Part A (Live Instruction Probes):** Executes `SIGILL`-guarded assembly probes in [`exp004_kernels_arm64.S`](../../feasibility/p1-host/exp004_kernels_arm64.S) (assembled separately with `-march=armv8.9-a+rcpc3` so C code does not emit unsupported `FEAT_MOPS` instructions) for `cfinv`, `rmif`, `setf8`, `axflag`/`xaflag`, `ldapr`, `ldapur`/`stlur`, `ldiapp`/`stilp`, and `ldaddal`/`casal`.
  - **Part B (Five Kernels, 3 Warmup + 30 Samples, `QOS_CLASS_USER_INTERACTIVE`):**
    1. `k1` (Sequential scan): 4x unrolled scalar load and 2-level tree sum over 524,288 `uint64_t` elements (4 MiB) across 16 passes (`64 MiB` per sample).
    2. `k2` (Pointer chasing): Sattolo random Hamiltonian cycle over 262,144 `uint64_t` nodes (`2 MiB`), `2,000,000` dependent hops per sample.
    3. `k3` (SPSC ring buffer): 2-thread producer/consumer queue (`2,000,000` messages, `4096` slots, `64`-byte padded indices on a `128`-byte cache-line SoC).
    4. `k4` (Dense 128-bit SIMD): `2,000,000` 4x4 `float` matrix multiplies comparing plain NEON (`ldp q`/`stp q`), `dmb ishld`/`dmb ish` bracketing `ldp q`/`stp q`, and `split64` (`ldapur x` + `ins` / `umov` + `stlur x`).
    5. `k5` (Mixed stack+heap loop): `5,000,000` iterations reading and writing 4 local stack slots and 2 shared heap slots, comparing plain, `LDAR`/`STLR`, `LDAPR`/`STLR`, `LDAPUR`/`STLUR`, and stack-elided (`LDR`/`STR` stack + `LDAPUR`/`STLUR` heap).
- **Control Baselines:** Native `arm64` plain `LDR`/`STR` and identical algorithms compiled `-arch x86_64 -O2` executed under Rosetta 2 (`arch -x86_64 ./bin/exp004_x86_64`). Rosetta 2 cold first-launch spawn time was measured separately from steady-state execution.
- **Anti-Optimization and Verification:** `otool -tv` verified exact scalar `movq` (with `"=&r"` early-clobber), pointer-chase unrolling, SPSC `movq` under Rosetta 2, and packed 128-bit SSE (`movups`/`shufps`/`mulps`/`addps`) in `exp004_x86_64`. Compiler barriers (`asm volatile("" : ... : "memory")`) prevented dead-code elimination.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp004
./bin/exp004_arm64
arch -x86_64 ./bin/exp004_x86_64 --cold
arch -x86_64 ./bin/exp004_x86_64
```

## 5. Raw Measurements

### Part A: Live Instruction Probes

| Probe | Expected Value | Observed Status | Observed Value |
|---|---|---|---|
| `FEAT_FlagM_cfinv` | `0x1` | `PASS` | `0x1` |
| `FEAT_FlagM_rmif` | `0x1` | `PASS` | `0x1` |
| `FEAT_FlagM2_setf8` | `0x1` | `PASS` | `0x1` |
| `FEAT_FlagM2_axflag` | `0x1` | `PASS` | `0x1` |
| `FEAT_LRCPC_ldapr` | `0x42` | `PASS` | `0x42` |
| `FEAT_LRCPC2_ldapur_stlur` | `0x43` | `PASS` | `0x43` |
| `FEAT_LRCPC3_ldiapp_stilp` | `0x44` | `SIGILL` | `0x0` |
| `FEAT_LSE_ldaddal_casal` | `0x63` | `PASS` | `0x63` |

### Part B: Rosetta 2 Cold vs Warm Launch Overhead (`--cold`)

- Cold first spawn after compilation (`arch -x86_64 ./bin/exp004_x86_64 --cold`): `377.200 ms` (`rc = 0`).
- Second warm spawn: `10.255 ms` (`rc = 0`).

### Part B: Kernel Timing Distributions (`ms`, `N = 30` per variant)

| Variant | p50 | p95 | p99 | Min | Max | IQR | StdDev | Ratio vs Native `p50` | Ratio vs Rosetta 2 `p50` |
|---|---|---|---|---|---|---|---|---|---|
| `k1_plain` | `0.863` | `0.961` | `0.987` | `0.796` | `0.994` | `0.046` | `0.052` | `1.000` | `0.599` |
| `k1_sc` | `2.253` | `2.411` | `2.477` | `2.085` | `2.499` | `0.082` | `0.100` | `2.611` | `1.565` |
| `k1_ldapr` | `2.243` | `2.429` | `2.460` | `2.069` | `2.465` | `0.139` | `0.101` | `2.599` | `1.558` |
| `k1_lrcpc2` | `2.300` | `2.476` | `2.496` | `2.139` | `2.502` | `0.155` | `0.102` | `2.665` | `1.597` |
| `k1_rosetta2` | `1.440` | `1.682` | `1.705` | `1.396` | `1.709` | `0.083` | `0.100` | `1.669` | `1.000` |
| `k2_plain` | `12.069` | `12.368` | `13.809` | `11.562` | `14.351` | `0.207` | `0.449` | `1.000` | `0.751` |
| `k2_sc` | `13.099` | `13.420` | `13.627` | `12.815` | `13.699` | `0.271` | `0.201` | `1.085` | `0.815` |
| `k2_ldapr` | `13.158` | `13.300` | `13.328` | `12.913` | `13.330` | `0.157` | `0.107` | `1.090` | `0.818` |
| `k2_rosetta2` | `16.077` | `18.875` | `21.425` | `15.777` | `21.823` | `0.438` | `1.312` | `1.332` | `1.000` |
| `k3_plain_acqrel` | `32.706` | `45.756` | `58.189` | `25.758` | `62.906` | `10.050` | `8.227` | `1.000` | `11.799` |
| `k3_sc` | `44.332` | `49.299` | `53.155` | `38.436` | `54.445` | `3.143` | `3.339` | `1.355` | `15.993` |
| `k3_tso_all` | `46.127` | `66.644` | `69.052` | `37.730` | `69.145` | `5.944` | `7.869` | `1.410` | `16.640` |
| `k3_rosetta2` | `2.772` | `5.593` | `5.780` | `1.984` | `5.790` | `1.882` | `1.226` | `0.085` | `1.000` |
| `k4_plain` | `2.012` | `2.074` | `2.092` | `1.832` | `2.097` | `0.046` | `0.061` | `1.000` | `0.292` |
| `k4_dmb` | `2.435` | `2.561` | `2.641` | `2.301` | `2.672` | `0.087` | `0.075` | `1.210` | `0.354` |
| `k4_split64` | `15.284` | `15.630` | `15.731` | `14.829` | `15.744` | `0.258` | `0.223` | `7.596` | `2.221` |
| `k4_rosetta2` | `6.883` | `7.041` | `7.067` | `6.465` | `7.071` | `0.128` | `0.126` | `3.421` | `1.000` |
| `k5_plain` | `9.615` | `10.036` | `10.178` | `9.148` | `10.200` | `0.313` | `0.249` | `1.000` | `1.269` |
| `k5_sc` | `10.246` | `10.562` | `10.603` | `9.975` | `10.609` | `0.252` | `0.178` | `1.066` | `1.352` |
| `k5_ldapr` | `10.361` | `10.730` | `10.918` | `10.069` | `10.972` | `0.312` | `0.221` | `1.078` | `1.368` |
| `k5_lrcpc2` | `10.587` | `12.329` | `15.593` | `10.037` | `16.478` | `0.312` | `1.209` | `1.101` | `1.397` |
| `k5_elided` | `10.361` | `10.690` | `10.803` | `9.882` | `10.849` | `0.263` | `0.220` | `1.078` | `1.368` |
| `k5_rosetta2` | `7.576` | `8.082` | `8.120` | `7.162` | `8.123` | `0.259` | `0.241` | `0.788` | `1.000` |

## 6. Analysis

1. **Hardware Features Confirmed:** Apple M4 Pro supports `FEAT_FlagM`, `FEAT_FlagM2`, `FEAT_LRCPC`, `FEAT_LRCPC2`, `FEAT_LSE`, and `FEAT_LSE2`. `FEAT_LRCPC3` (`ldiapp`/`stilp`) is not supported and traps with `SIGILL`.
2. **Microarchitectural Finding (`LDAPR` vs `LDAR`):** On Apple M4 Pro, `LDAPR` (`k1_ldapr = 2.243 ms`, `k2_ldapr = 13.158 ms`) performs identically to `LDAR` (`k1_sc = 2.253 ms`, `k2_sc = 13.099 ms`), disproving the assumption that switching from `LDAR` to `LDAPR` alone yields a major speedup on this core. Meanwhile, `k1_plain` (`0.863 ms`) is `2.60x` faster than `k1_ldapr` (`2.243 ms`) and `1.67x` faster than `k1_rosetta2` (`1.440 ms`), demonstrating that ordered load issue bandwidth per cycle is much narrower than plain `LDR` issue bandwidth on M4 Pro.
3. **128-bit SIMD TSO Strategy (`k4`):** `k4_dmb` (`ldp q`/`stp q` bracketed by `dmb ishld`/`dmb ish`) runs at `2.435 ms` (`1.21x` native `arm64`, and `2.83x` faster than `k4_rosetta2` at `6.883 ms`), whereas `k4_split64` (`ldapur x` + `ins` + `stlur x`) runs at `15.284 ms` (`6.28x` slower than `k4_dmb`). `ADR-003` must therefore lower 128-bit SIMD loads and stores using native `Q` loads/stores with barriers (when not elided), never by splitting into 64-bit `LDAPUR`/`STLUR` pairs.
4. **Cross-Core Shared Synchronization Bottleneck (`k3`):** With `64`-byte index padding on a `128`-byte cache-line SoC, `k3_rosetta2` (`2.772 ms`) ran `11.8x` faster than `k3_plain_acqrel` (`32.706 ms`) and `16.6x` faster than `k3_tso_all` (`46.127 ms`). Under hardware TSO (`ACTLR.TSOEN`), Rosetta 2 executes x86 `mov` as plain `LDR`/`STR` without `STLR` pipeline drains; in software TSO, executing `STLR` on a contended cache line incurs severe cross-core overhead. (In `k3_rosetta2`, the compiler also unrolled 2 iterations per outer loop check, halving `head`/`tail` poll frequency compared to the 1-item-per-iteration `arm64` assembly.)
5. **Stack-Spill + Heap Loop (`k5`):** `k5_elided` (`10.361 ms`) matched `k5_ldapr` (`10.361 ms`) on a same-core loop because `2` unelided `STLUR` heap stores per iteration dominated loop latency over plain stack `LDR`/`STR` (`k5_plain = 9.615 ms`), whereas `k5_rosetta2` ran at `7.576 ms` (`1.37x` faster than `k5_elided`, likely aided by M4 hardware TSO and/or macro-op fusion of `addq (%rdi), %rcx`).

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`87%` to `83%`). In `k3`, `spsc_ring_t` padded `head` and `tail` by `64` bytes while Apple M4 Pro uses `128`-byte cache lines (`hw.cachelinesize = 128`), introducing false sharing in both `arm64` and `x86_64` variants; additionally, `clang -O2` unrolled `k3_prod_rosetta` 2x while `exp004_kernels_arm64.S` ran 1x.
- **External Validity:** Microbenchmarks measure tight loops fitting inside L1/L2 cache (`2 MiB` to `4 MiB`), whereas real games have larger instruction footprints, OS calls, and GPU overlaps.
- **Construct Validity:** `k5_mixed` updated shared heap pointers on every iteration; real game inner loops keep far more state in registers and thread-private stack slots, making register promotion and static read-only/stack elision even more decisive.

## 8. Verdict and Research Impact

- **Verdict:** `Inconclusive` (Probe suite `Supported`; software TSO performance shows a mixed outcome: beats Rosetta 2 on pointer chasing `k2` and `k4_dmb` SIMD, lags Rosetta 2 by `1.37x` to `1.56x` on `k5`/`k1`, and lags `11.8x` to `16.6x` on `k3` contended `STLR` cache lines).
- **Impact on ADRs and Gate Matrix:** Triggers the `EXP-004` Stage P4 rule: `LDAPR`/`STLR` cannot be treated as zero-cost on Apple M4 Pro. `ADR-003` must incorporate static stack-frame, read-only `.rdata`, and local escape TSO elision in the core IR from the start, use `Q`-register loads/stores + `DMB` (not split 64-bit `LDAPUR`/`STLUR`) for SIMD, and aggressively promote local memory into registers.
- **Next Actions:** Evaluate AOT inter-procedural escape analysis and lock-free synchronization optimizations in `ADR-003`, and capture real multi-game Rosetta 2 frame-time baselines in `ADR-005`.
