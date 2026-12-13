# Phase 2 Engineering and Charter Graduation Plan

- **Document Role:** Locked execution roadmap transitioning OpenRosetta from validated dual-personality Prototype Phase 1 (`5bdb422`) through Charter Section 5 Graduation Gates 4 and 5 and real-world commercial workloads before macOS 28 removes Rosetta 2.
- **Date:** `2026-12-09`
- **Governed By:** [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md), [`docs/METHODOLOGY.md`](METHODOLOGY.md), [`docs/adr/INDEX.md`](adr/INDEX.md)

---

## 1. Empirical Baseline and Pre-Lock Audit Resolutions

Pre-lock auditing of the Phase 1 codebase (`5bdb422`), captured baselines (`phase1b2_cpu_baseline.json`, `phase1c3_d3d11_baseline.json`), and macOS 27.2.1 host capabilities identified seven technical constraints that govern Phase 2:

1. **Root Cause of `k1` and `k5` TSO Lag:** `core/src/ssa_ir.cpp` already elides `RSP`/`RBP` stack slots and `.rdata` constants; `k1_array_scan` and `k5_mixed_stack_heap` access `malloc` heap buffers, and inline `3x TBNZ + B done` unaligned guards added branch overhead (`k1` `1.28 ms` vs `0.442 ms` Rosetta 2; `k5` `3.03 ms` vs `1.448 ms` Rosetta 2; without TSO: `k1 = 0.377 ms`, `k5 = 1.497 ms`). Phase 2A addresses this via strict multi-threaded TSO codegen optimization (out-of-line `AND X16 + CBNZ -> cold stub`, while empirically rejecting `LDUR Q + DMB ISHLD` `PairLoad16` coalescing after measuring `k1` regression `1.61 ms` vs `1.58 ms` with `LDAPUR`) paired with sound adaptive single-thread TSO elision (`--tso-mode=auto`).
2. **Upper-YMM Register Allocation Collision:** `core/src/tier2_compiler.cpp` uses `v16..v19` as `kVecScratch0..3`. Dynamic upper-YMM pinning therefore targets `v20..v31` (up to 12 active 256-bit `YMM` upper halves per region) while keeping `v16..v19` dedicated scratch.
3. **Rosetta 2 Feature Ceiling on macOS 27.2.1:** Live `arch -x86_64 sysctl -n machdep.cpu.features` exposes `x87`, `MMX`, `SSE` through `SSE4.2`, `PCLMULQDQ`, `AES-NI`, and `CMPXCHG16B`, without `AVX`/`AVX2`/`FMA3`/`BMI1`/`BMI2`/`SHA-NI` or 32-bit `i386`. Differential checks for `AVX2`/`FMA3`/`BMI1`/`BMI2`/`SHA-NI`/`i386` therefore validate against Tier-0 reference semantics plus published KAT vectors, while Rosetta 2 A/B throughput comparisons stay strictly on overlapping x86_64 ISA features (`k1` through `k5`), and AVX2/FMA3 throughput compares against OpenRosetta Tier 1 and native `arm64` NEON.
4. **Decoupled `k3_spsc_ring` Measurement:** Guest `pthread_create` is not yet implemented in `personality-macos`. Phase 2A measures `k3_spsc_ring` cleanly using a multi-threaded C++ harness running two `std::thread` workers over Tier-2 strict-TSO compiled `x86_64` producer/consumer machine code against an identical `arch -x86_64` SPSC binary; guest `pthread_create` moves to Phase 2C.
5. **Tier-2 Hardware Litmus Gap:** `tests/test_tso_litmus.cpp` verified `Tier1Compiler` only. Phase 2A extends all x86-TSO litmus tests (`>= 1,000,000` iterations each) to `Tier2Compiler`, including a contiguous 16-byte load-pair test (`MP_PAIR16`).
6. **DX12 Staging Order:** Current `worktrees/dxmt-openrosetta-install` ships DX11 (`-Denable_d3d12=false`). Phase 2D stages DX12 primarily via `arm64ec` `gmacmetal` (`-Denable_d3d12=true -Dwinemetal_name=gmacmetal`) with explicit fallback to `vkd3d-proton` over already-verified `KosmicKrisp` Vulkan 1.4.
7. **Non-Goal Exclusion:** Kernel anti-cheat drivers and protected executables (such as `GTA5_Enhanced.exe`) remain permanently outside scope per Research Charter Section 4; SMC validation targets user-mode unpackers and JIT workloads.

---

## 2. Locked Five-Sub-Phase Roadmap

### Phase 2A: Charter Gate 5 CPU TSO Closure and Immutable Pre-macOS 28 Baselines
- **Scope (`core/`, `personality-macos/`, `tools/`, `tests/`, `benchmarks/`):**
  - Out-of-line cold unaligned stubs (`AND X16 + CBNZ -> cold stub`) and dynamic upper-YMM pinning across `v20..v31` in Tier 2.
  - Adaptive single-thread TSO elision (`TsoMode::Strict | Auto | Off` exposed via `--tso-mode=strict|auto` and `--no-tso`) promoting atomically (`seq_cst`) with full Tier-1/Tier-2 cache flush before spawning any secondary thread or writable `MAP_SHARED`/GPU mapping.
  - Full `Tier2Compiler` coverage in `tests/test_tso_litmus.cpp` (`MP`, `LB`, `2+2W`, `SB+MFENCE`, `IRIW`, `LOCK XADD`).
  - Dedicated `bench_k3_spsc` (`k3_spsc_ring` vs Rosetta 2) and `bench_avx2_fma` (`native_arm64_neon` vs Tier-2 vs Tier-1) benchmarks plus archival of `benchmarks/baselines/macos-27.2.1-m4pro/phase2a_cpu_baseline.json`.
- **Exit Gate:** All `ADR-005` CPU targets pass (`k1 <= 1.35x`, `k2 <= 1.35x`, `k3 >= 0.65x native ARM64 C11 atomic` per `ADR-005` Section 9, `k4 <= 1.15x`, `k5 <= 1.40x`, `cached_objc_p50_ns <= 25.0`), zero Tier-1/Tier-2 litmus violations, and all five Phase 2A release gates (`clean build + CTest`, `Hardened Runtime JIT`, `ASan/UBSan Debug`, `check_cleanroom.py`, `x18 == 0` + sibling hygiene).

### Phase 2B: Commercial ISA Completeness and `i386` 32-Bit Pipeline
- **Scope (`core/`, `tests/`):**
  - Implement `AES-NI`, `PCLMULQDQ`, `SHA-NI` (ARMv8 Crypto hardware lowering), `x87` FPU stack instructions, `MMX`, `LOCK CMPXCHG8B`/`CMPXCHG16B` (`CASPAL`), `LOCK XADD`/`BTS`/`BTR`/`BTC`, and full `REP`/`REPE`/`REPNE` string forms.
  - Implement 32-bit protected-mode decoding (`decode_x86_32`) and `[x26, w_ea, uxtw]` `G32_BASE` lowering across Tier 0, Tier 1, and Tier 2.
  - Split differential oracle cleanly: live `arch -x86_64` + frozen golden snapshots for Rosetta-2-supported instructions, and Tier-0 + NIST/Intel SDM KAT vectors for `AVX2`/`FMA3`/`BMI`/`SHA-NI`/`i386`.
- **Exit Gate:** Zero differential mismatches across all expanded `x86_64` and `i386` test suites with updated offline golden snapshots committed.

### Phase 2C: Multi-Threaded Runtime Hardening, Live SMC, and Windows SEH
- **Scope (`core/`, `personality-macos/`, `personality-wine/`):**
  - Quiescent-state epoch reclamation and thread-safe code-cache lookup in `jit_arena.cpp` and both runtimes.
  - Live `16 KiB` `PROT_READ` `SIGBUS` (`esr = 0x92000047`) SMC invalidation + hash-checked block downgrade at `>= 16` writes/sec wired via `smc_guard.cpp`.
  - Guest `pthread_create` / `bsdthread_create` with per-thread `%gs` TLV isolation and strict-TSO auto-promotion in Personality A.
  - Full `ResetToConsistentState` / `ProcessExceptions` SEH and stack guard-page (`STATUS_GUARD_PAGE_VIOLATION`) unwinding in Personality B (`xtajit64_pe.c` and `wine_bridge.cpp`).
- **Exit Gate:** Concurrent JIT emit/execute, live SMC self-modifying code, multi-threaded Mach-O `pthread`, and Win64 SEH tests pass under Hardened Runtime (`allow-jit`) and ASan/UBSan.

### Phase 2D: Personality B Commercial Gaming Stack (`DX12`, WoW64 PE32, and Commercial Progression)
- **Scope (`personality-wine/`, `worktrees/winecx-openrosetta`, `worktrees/dxmt-openrosetta`, `tests/`, `tools/`, `benchmarks/`):**
  - Enable `arm64ec` `gmacmetal` DX12 (`-Denable_d3d12=true -Dwinemetal_name=gmacmetal`) with fallback validation on `vkd3d-proton` over `KosmicKrisp` Vulkan 1.4, gated by `test_personality_wine_d3d12` and a 300-frame DX12 baseline (`>= 80%` FPS, `<= 1.50x` p99).
  - Connect `decode_x86_32` in `xtajit_wow64_pe.c` and complete `G32_BASE` WoW64 pointer translation in `worktrees/winecx-openrosetta` (`wow64`, `wow64win`, `winevulkan`) and `worktrees/dxmt-openrosetta` (`winemetal_unix.c`), gated by live 32-bit PE32 console and D3D11 Metal tests.
  - Execute disposable Steam/unpacked commercial PE progression in `/tmp`, update `EXP-007-pe-telemetry.md`, and emit reproducible Gmac runtime packaging helpers under `tools/`.
- **Exit Gate:** Live Win64 DX12 and live 32-bit WoW64 PE32 tests pass on Apple M4 Pro with zero `x18`/`w18` instructions and zero modifications to upstream `../winecx`, `../dxmt`, or `../gmac`.

### Phase 2E: Personality A Real-World Intel macOS Applications and Graduation Audit
- **Scope (`personality-macos/`, `tools/`, `tests/`, `docs/`):**
  - Dynamic guest `dlopen`/`dlsym`, expanded offline `libclang` SDK thunk tables (`CoreGraphics`, `Metal`, `QuartzCore`, `IOKit`, `Security`, `CoreAudio`, `libdispatch`), and `openrosetta wrap <App.app>`.
  - Verify unmodified real-world Intel CLI tool trees and an interactive Metal/AppKit GUI `.app` under SIP-intact Hardened Runtime.
  - Publish `docs/STAGE_P5_GRADUATION_REVIEW.md` auditing all five Charter Section 5 Graduation Criteria against immutable pre-macOS 28 baselines.
- **Exit Gate:** `100%` CTest, Hardened Runtime JIT, ASan/UBSan Debug, clean-room provenance (`0` violations), and all five Charter Section 5 Graduation Criteria formally satisfied.
