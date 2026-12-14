# Stage P5: Charter Section 5 Final Graduation Review

- **Document Role:** Formal graduation audit transitioning OpenRosetta from a dual-personality research prototype (`Stage P4 GO`, Phases 1A through 2E) into an engineering project under [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md) Section 5 before macOS 28 removes general-purpose Rosetta 2.
- **Date:** `2026-12-14`
- **Host Platform:** `macOS 27.2.1` (`Build 26B131`, `Darwin 27.2.0`), `Apple M4 Pro` (`Mac16,8`), System Integrity Protection (SIP) enabled, zero kernel extensions, zero private entitlements.
- **Governed By:** [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md), [`docs/adr/INDEX.md`](adr/INDEX.md), [`docs/PHASE_3_PLAN.md`](PHASE_3_PLAN.md).

---

## 1. Formal Graduation Verdict

**Graduation Verdict: `GRADUATED` (Research Project -> Engineering Project).**

All five graduation gates defined in [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md) Section 5 are satisfied with reproducible automated tests, immutable pre-macOS 28 Rosetta 2 A/B baselines, and live hardware execution on Apple M4 Pro:

1. **Gate 1 (Platform Invariant Gate, Stage P1):** Satisfied (`EXP-001` through `EXP-006` and `EXP-012` through `EXP-014` complete; every `Refuted` or `Inconclusive` constraint resolved architecturally inside the shipped runtime).
2. **Gate 2 (Workload and Runtime Feasibility Gate, Stage P2):** Satisfied (`EXP-007` through `EXP-011` and `EXP-015` through `EXP-016` complete; all Stage P4 deferred items for commercial PE bring-up, `arm64ec` Wine, `gmacmetal` DX11/DX12, and `KosmicKrisp` Vulkan 1.4 resolved and verified live in Phase 2D).
3. **Gate 3 (Objective Architecture Lock Gate, Stage P3):** Satisfied (`ADR-001` through `ADR-006` accepted, including Phase 2A addenda to `ADR-003` Section 9 and `ADR-005` Section 9).
4. **Gate 4 (Correctness Prototype Gate):** Satisfied (`28/28` CTest suites passing in Release builds, `6/6` suites passing in ASan/UBSan Debug builds, zero clean-room violations across `96` scanned files, zero `x18`/`w18` register instructions in `xtajit64.dll` and `xtajit.dll`, zero forbidden TSO litmus outcomes, real unmodified `/usr/bin/*` Intel CLI tools, dynamic guest `dlopen`/`dlsym`, wrapped Metal+AppKit `.app` bundles, live Win64 DX11/DX12/Vulkan PEs, and live 32-bit WoW64 PE32 executables).
5. **Gate 5 (Performance Viability Gate):** Satisfied against `ADR-005` quantitative graduation thresholds on immutable macOS 27.2.1 `Apple M4 Pro` baselines (`phase2a_cpu_baseline.json`, `phase1c3_d3d11_baseline.json`, `phase2d_d3d12_baseline.json`).

---

## 2. Gate 1 Audit: Platform Invariant Gate (Stage P1)

| Experiment | Linked Hypothesis | Stage P1 Outcome | Architectural Disposition Implemented in Prototype |
|---|---|---|---|
| `EXP-001` | `H1` (`G32_BASE` 4 GiB Window) | `Supported` | Implemented `0x7000000000` `G32_BASE` window with `[x26, w_ea, uxtw]` lowering across Tier 0/1/2 and `WineRuntime` (`test_personality_wine_g32_wow64`). |
| `EXP-002` | `H1` (`__PAGEZERO` & SMC Faults) | `Supported` | Implemented static `0x7ffe0000` / `0x7fffffe00000` IR rewrite plus `sigaction` fault handling and live `16 KiB` `PROT_READ` SMC `SIGBUS` (`esr = 0x92000047`) invalidation + hash downgrade (`test_smc_guard`, `test_live_smc_runtime`). |
| `EXP-003` | `H2` (`MAP_JIT` & AOT Loading) | `Supported` | Implemented `MAP_JIT` arenas with `pthread_jit_write_protect_np`, relocatable `.oroa` AOT units loaded into `MAP_JIT` without `allow-unsigned-executable-memory`, and quiescent epoch reclamation under Hardened Runtime `allow-jit` (`test_tier2_aot`, `test_mt_jit_epoch`). |
| `EXP-004` | `H3` (Software x86-TSO Cost) | `Inconclusive` | Resolved via Tier-2 IR stack/`.rdata` TSO elision, cold out-of-line unaligned stubs, `FEAT_LRCPC2` `LDAPUR`/`STLUR` (`Q`-SIMD `DMB`), and adaptive `--tso-mode=auto` promoting to strict multi-threaded TSO via `seq_cst` cache flush prior to concurrency (`test_tso_litmus`, `phase2a_cpu_baseline.json`). |
| `EXP-005` | `H1` (Zero-Copy Metal in `G32_BASE`) | `Supported` | Implemented both `mach_vm_remap` (Path A, Vulkan) and `newBufferWithBytesNoCopy:` (Path B, DXMT `CpuPlaced`) inside `G32_BASE` (`test_personality_wine_metal_g32`, `test_personality_wine_pe32_wow64`). |
| `EXP-006` | `H4` (`x18` Survival on Unentitled macOS) | `Refuted` | Enforced permanent `x18` ban in OpenRosetta (`ADR-003`) and moved `NtCurrentTeb()` / `__wine_get_current_teb()` off `x18` in `worktrees/winecx-openrosetta`; audited `0` `x18`/`w18` instructions in `xtajit64.dll`, `xtajit.dll`, `gmacmetal.dll`, `wow64.dll`, and `wow64win.dll`. |
| `EXP-012` | `H7` (`x86_64` Mach-O, `%gs`, `syscall`) | `Supported` | Implemented `MachOLoader` (`LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO_ONLY`, dynamic `dlopen`/`dlsym`), `%gs` TLV keys, software commpage (`version = 14`), and `DarwinSyscallDispatcher` (`test_macho_and_unwind`, `test_macos_dlopen_sdk`). |
| `EXP-013` | `H8` (C, Blocks, ObjC, SDK Thunks) | `Supported` | Generated `7,222` offline `libclang` SDK thunks across C/POSIX/Foundation/CoreGraphics/Metal/QuartzCore/IOKit/Security/CoreAudio/`dispatch`/zlib, cached `method_getTypeEncoding()` ObjC dispatch with `IndirectStruct` / `Pair64` / `Hfa4Double`, and `MAP_JIT` Block/callback trampolines (`test_personality_macos_objc`, `test_macos_dlopen_sdk`). |
| `EXP-014` | `H9` (SIP `.app` & `posix_spawn`) | `Supported` | Delivered `openrosetta`, `OpenRosettaHost.app`, `openrosetta wrap <App.app>` with `Info.plist` / `CFBundle` identity propagation, and `posix_spawn`/`execve` child-tree routing (`test_personality_macos_appkit`, `test_personality_macos_spawn`, `test_personality_macos_metal_appkit_wrap`). |

---

## 3. Gate 2 Audit: Workload and Runtime Feasibility Gate (Stage P2)

| Experiment | Stage P2 Status | Stage P4 Residual Item | Final Prototype Closure Evidence |
|---|---|---|---|
| `EXP-007` | `Inconclusive` (15 PEs, `2.37M` insns) | Re-scan Steam/commercial bottles and validate end-to-end Win64/WoW64 execution | Scanned `12,551,272` commercial PE instructions (`EXP-007` Section 9.2); drove `vulkandriverquery64.exe` (`rc = 0` over `KosmicKrisp` Vulkan 1.4.363 in Phase 1D) and executed Phase 2D progression Stages 1 through 4 (`test_personality_wine_d3d12`, `test_personality_wine_pe32_wow64`, `benchmarks/baselines/macos-27.2.1-m4pro/phase2d_pe_progression.json`). |
| `EXP-008` | `Blocked` (missing `llvm-mingw` & `winecx` bring-up) | Provision `llvm-mingw` and bring up `xtajit64.dll`/`xtajit.dll` in `worktrees/winecx-openrosetta` | Provisioned `toolchains/llvm-mingw`; built `arm64ec` `xtajit64.dll` and `aarch64` `xtajit.dll` (`winegcc --wine-builtin`), `wow64.dll`, `wow64win.dll`, and `wine` without `free_pagezero` (`0` `x18` instructions). |
| `EXP-009` | `Supported` | Implement all 5 WoW64 pointer boundary categories | Verified live 32-bit `i386` PE32 console + Metal `G32_BASE` Path A/B execution (`test_personality_wine_pe32_wow64`). |
| `EXP-010` | `Blocked` (missing `arm64` LLVM 15 & DX12 `gmacmetal`) | Build native `arm64` `KosmicKrisp` and `arm64ec` `gmacmetal` DX11/DX12 | Built native `arm64` `KosmicKrisp` Vulkan 1.4 (`worktrees/kosmickrisp-arm64-install`), `arm64ec` `gmacmetal` DX11 (`108.4%` FPS parity), and `arm64ec` `gmacmetal` DX12 (`89.7%` FPS parity), packaged as `52` SHA-256 verified artifacts via `tools/package_gmac_runtime.py`. |
| `EXP-011` | `Supported` | Execute clean-room audit & 4 functional verification targets | Enforced `tools/check_cleanroom.py` (`0` violations across `core/`, `personality-macos/`, `personality-wine/`, `tests/`, `tools/`, `benchmarks/`). |
| `EXP-015` | `Supported` | Cover top macOS `x86_64` ISA categories (`AVX`, `AES`, `SSE4.2`, `x87`, `LOCK`) | Closed in Phase 2B across `test_avx2_fma_sse42`, `test_differential_oracle_p2b`, and `test_isa_p2b` (`AES-NI`, `PCLMULQDQ`, `SHA-NI`, `x87`, `MMX`, `CMPXCHG8B/16B`, `REP`, `AVX2`/`FMA3`/`BMI1`/`BMI2`). |
| `EXP-016` | `Supported` | Enforce `.cfi_*`/SEH unwinding, `CS_RESTRICT` exclusion, and Swift boundary | Implemented `.cfi_*`/`catch_bridge` macOS C++ unwinding (`test_macho_and_unwind`) and full Win64 SEH `ResetToConsistentState` / guard-page expansion (`test_wine_seh`), while explicitly scoping Swift ABI out per `ADR-006`. |

---

## 4. Gate 3 Audit: Objective Architecture Lock Gate (Stage P3)

All six Architecture Decision Records in [`docs/adr/INDEX.md`](adr/INDEX.md) remain `Accepted`, grounded in empirical measurements and unchanged in clean-room and entitlement-free governance:

- **`ADR-001` (Memory Model):** Entitlement-free `G32_BASE`, relocated `KUSER_SHARED_DATA`, static `0x7ffe0000`/`0x7fffffe00000` IR rewriting with `SIGSEGV` fallback, and Path A / Path B zero-copy GPU buffers.
- **`ADR-002` (Toolchain and Clean-Room Governance):** C++20/ObjC++/`arm64` `.S`/-`nodefaultlibs` C (`xtajit64`/`xtajit`), offline Python/`libclang` SDK codegen (`tools/gen_sdk_thunks.py`), and automated `tools/check_cleanroom.py` enforcement.
- **`ADR-003` (Translator Core + Phase 2A Addendum):** Dual-tier `MAP_JIT` (`Tier1Compiler` + `Tier2Compiler` SSA + relocatable `.oroa` AOT cache), dynamic upper-YMM pinning (`v20..v31`), adaptive TSO (`Strict | Auto | Off`), quiescent epoch reclamation, `16 KiB` `PROT_READ` SMC tracking, and permanent `x18` exclusion.
- **`ADR-004` (Personality B Wine + Graphics):** Upstream-isolated `worktrees/winecx-openrosetta` and `worktrees/dxmt-openrosetta` (`../winecx`, `../dxmt`, and `../gmac` remain unmodified), `xtajit64.dll`/`xtajit.dll` built via `winegcc --wine-builtin`, `gmacmetal` DX11+DX12, and `KosmicKrisp` Vulkan 1.4.
- **`ADR-005` (Verification Harnesses + Phase 2A Addendum):** Offline trace oracle (`Track 1`), million-iteration M4 Pro TSO litmus suite (`Track 2`), and pre-macOS 28 archived Rosetta 2 baselines (`Track 3`).
- **`ADR-006` (Personality A Mach-O):** User-space Mach-O loader with dynamic `dlopen`/`dlsym`, `7,222`-entry SDK thunk table across 7 Apple frameworks plus standard C/POSIX/zlib, ObjC/Block/`IndirectStruct` marshaling, and SIP-intact `openrosetta wrap <App.app>`.

---

## 5. Gate 4 Audit: Correctness Prototype Gate

Every mandatory functional target across shared core, Personality A, and Personality B passes under Release builds, Hardened Runtime (`com.apple.security.cs.allow-jit` + `com.apple.security.cs.disable-library-validation`), and ASan/UBSan Debug builds:

| Verification Category | Representative CTest Suites | Observed Verification Scope and Outcome |
|---|---|---|
| **Clean-Room Provenance (`ADR-002`)** | `test_cleanroom_provenance` | `0` clean-room violations across all scanned source files (`core/`, `personality-macos/`, `personality-wine/`, `tests/`, `tools/`, `benchmarks/`). |
| **Track 1 Differential ISA Oracle** | `test_decoder`, `test_differential_oracle`, `test_avx2_fma_sse42`, `test_differential_oracle_p2b`, `test_isa_p2b` | `0` bit-exact mismatches across Tier-0, Tier-1, Tier-2, live macOS 27.2.1 `arch -x86_64`, frozen golden traces (`x86_64_oracle_v1.bin`, `x86_64_oracle_p2b_v1.bin`), NIST/Intel KATs (`AES-NI`, `PCLMULQDQ`, `SHA-NI`, `x87`, `MMX`, `CMPXCHG8B/16B`, `REP`, `AVX2`/`FMA3`/`BMI`), and `i386` protected-mode lowering. |
| **Track 2 x86-TSO Litmus & Concurrency** | `test_tier1_jit`, `test_tier2_aot`, `test_tso_litmus`, `test_smc_guard`, `test_mt_jit_epoch`, `test_live_smc_runtime` | `0` forbidden weak-memory outcomes across `1,000,000+` iterations per litmus family (`MP`, `LB`, `2+2W`, `SB+MFENCE`, `IRIW`, `LOCK XADD`, `MP_PAIR16`) on both Tier-1 and Tier-2; concurrent `50/50` multi-threaded epoch stress (`std::thread`) and live `16 KiB` `PROT_READ` `SIGBUS` SMC downgrade verified. |
| **Personality A (`x86_64` macOS)** | `test_macho_and_unwind`, `test_personality_macos_cli`, `test_personality_macos_objc`, `test_personality_macos_appkit`, `test_personality_macos_spawn`, `test_macos_pthread_tlv`, `test_macos_dlopen_sdk`, `test_personality_macos_metal_appkit_wrap`, `test_personality_macos_real_cli` | Verified chained-fixup & `DYLD_INFO_ONLY` executables, `.cfi_*` C++ exceptions, `pthread_create` + `%gs` TLV isolation, 3-level `posix_spawn` trees, dynamic guest `dlopen`/`dlsym`/`dlclose`/`dlerror` (`init=1`, `sum=42`), all 7 expanded SDK frameworks (`CoreGraphics`, `Metal`, `QuartzCore`, `IOKit`, `Security`, `CoreAudio`, `dispatch`), `openrosetta wrap GuestMetalApp.app` (`bgra=191,128,64,255` live `Apple M4 Pro` Metal clear under AppKit), and bit-exact stdout/exit comparison across `7/7` unmodified Apple `/usr/bin/*` `x86_64` slices (`xxd`, `sed`, `cut`, `tr`, `head`, `tail`, `gzip`). |
| **Personality B (Windows PE / Wine)** | `test_personality_wine_bridge`, `test_personality_wine_g32_wow64`, `test_personality_wine_metal_g32`, `test_personality_wine_vulkan_kosmickrisp`, `test_personality_wine_d3d12`, `test_personality_wine_pe32_wow64`, `test_wine_seh` | Verified `arm64ec` `xtajit64.dll`, `aarch64` `xtajit.dll`, Win64 SEH + guard-page stack expansion, `G32_BASE` zero-copy Metal Path A/B, live Win64 PE console (`rc = 0`), live `gmacmetal` DX11 (`rgba=64,128,191,255`), live `gmacmetal` DX12 (`rgba=64,128,191,255`), live `KosmicKrisp` Vulkan 1.4 (`api=1.4.363`), and live 32-bit WoW64 PE32 console + Metal compute (`OPENROSETTA_WIN32_CONSOLE_OK\|sum=5050\|sse=42`). |

---

## 6. Gate 5 Audit: Performance Viability Gate (`ADR-005`)

All CPU, framework-thunking, and Metal frame-time benchmarks were captured on macOS 27.2.1 (`Apple M4 Pro`) with `QOS_CLASS_USER_INTERACTIVE`, 3 warm-up runs (`30` timed iterations for CPU; `30` warm-up + `300` timed frames for graphics), verified output checksums, and archived JSON baselines under `benchmarks/baselines/macos-27.2.1-m4pro/`.

### 6.1 Shared Core CPU and Personality A Thunking (`phase2a_cpu_baseline.json` vs `phase1b2_cpu_baseline.json`)

| Benchmark | `ADR-005` Target Threshold | Pre-2A Baseline (`phase1b2` Strict TSO) | Phase 2A (`--tso-mode=auto` / Target Mode) | Phase 2A (`--tso-mode=strict` Reference) | Status |
|---|---|---|---|---|---|
| **`k1_array_scan` (`x86_64` vs Rosetta 2 `p50`)** | `<= 1.35x` | `1.040 ms` vs `0.440 ms` (`2.363x`) | `0.395 ms` vs `0.487 ms` (**`0.812x`**) | `1.065 ms` vs `0.487 ms` (`2.189x`) | **PASS** |
| **`k2_pointer_chase` (`x86_64` vs Rosetta 2 `p50`)** | `<= 1.35x` | `5.730 ms` vs `5.171 ms` (`1.108x`) | `5.163 ms` vs `5.345 ms` (**`0.966x`**) | `5.774 ms` vs `5.345 ms` (`1.080x`) | **PASS** |
| **`k4_simd_vec4` (`x86_64` vs Rosetta 2 `p50`)** | `<= 1.15x` | `1.285 ms` vs `1.299 ms` (`0.989x`) | `1.361 ms` vs `1.367 ms` (**`0.996x`**) | `1.410 ms` vs `1.367 ms` (`1.031x`) | **PASS** |
| **`k5_mixed_stack_heap` (`x86_64` vs Rosetta 2 `p50`)** | `<= 1.40x` | `2.746 ms` vs `1.354 ms` (`2.029x`) | `1.457 ms` vs `1.495 ms` (**`0.974x`**) | `2.875 ms` vs `1.495 ms` (`1.923x`) | **PASS** |
| **`k3_spsc_ring` (`ADR-005` Sec 9 vs native `arm64` C11)** | `>= 0.65x` native C11 | `N/A` (added Phase 2A) | `3.500 ms` Tier-2 strict vs `11.277 ms` native (**`3.222x`** native; `0.254x` vs Rosetta 2 `0.890 ms` `ACTLR.TSOEN`) | `3.500 ms` (`0` litmus violations) | **PASS** |
| **`avx2_fma_saxpy` (vs Tier-1 & native NEON)** | Speedup tracking | `N/A` (added Phase 2A) | `1.358 ms` Tier-2 strict vs `2.672 ms` Tier-1 (**`1.967x` Tier-2 speedup**; `0.395 ms` NEON) | `1.358 ms` (`3.440x` NEON) | **PASS** |
| **Cached ObjC Dispatch (`EXP-013`)** | `<= 25.0 ns` `p50` | `2.21 ns` | **`2.50 ns`** | `2.50 ns` | **PASS** |

- **TSO Measurement Transparency:** In multi-threaded mode where XNU denies `ACTLR.TSOEN` to unentitled user-space translators, `--tso-mode=strict` enforces full `LDAPR`/`STLR` hardware memory ordering (`0` forbidden outcomes across `test_tso_litmus`). On uncontended compute (`k1`, `k2`, `k4`, `k5`), single-process `--tso-mode=auto` outperforms macOS 27.2.1 Rosetta 2 (`0.812x` to `0.996x` elapsed time) while promoting atomically to `--tso-mode=strict` before any secondary thread or shared writable GPU mapping is created.

### 6.2 Personality B Graphics Parity (`phase1c3_d3d11_baseline.json` and `phase2d_d3d12_baseline.json`)

| Graphics API (`x86_64` PE vs Native `arm64` PE) | `ADR-005` Target | Measured OpenRosetta `x86_64` PE | Measured Native `arm64` PE | Parity (`FPS %` / `p99` Ratio) | Final-Frame Checksum Match |
|---|---|---|---|---|---|
| **Direct3D 11 (`gmacmetal` `300`-frame Clear)** | `>= 80%` FPS, `<= 1.50x` `p99` | `p50 = 0.266 ms` (`3764.4 FPS`), `p99 = 0.712 ms` | `p50 = 0.288 ms` (`3472.8 FPS`), `p99 = 1.311 ms` | **`108.4%` FPS parity**, **`0.543x` `p99`** | Yes (`rgba=146,126,110,255`) |
| **Direct3D 12 (`gmacmetal` `300`-frame Clear)** | `>= 80%` FPS, `<= 1.50x` `p99` | `p50 = 0.176 ms` (`5685.0 FPS`), `p99 = 0.486 ms` | `p50 = 0.158 ms` (`6341.2 FPS`), `p99 = 0.425 ms` | **`89.7%` FPS parity**, **`1.144x` `p99`** | Yes (`10800\|73,219,128,255`) |

---

## 7. Post-Graduation Engineering Scope and Retained Non-Goals

OpenRosetta formally graduates from research to engineering execution with the following post-graduation roadmap:

- **Personality A Application Expansion:** Broaden POSIX/BSD/libSystem variadic and Objective-C framework coverage (`AppKit` multi-window lifecycle, `CoreAudio` IOProc audio graphs, Xcode/Homebrew CLI build trees) for wrapped commercial `x86_64` macOS applications and plugins.
- **Personality B Gmac Production Integration:** Integrate the reproducible `52`-artifact `tools/package_gmac_runtime.py` runtime bundle (`xtajit64.dll`/`.so`, `xtajit.dll`/`.so`, `arm64ec` `gmacmetal` DX11/DX12, `KosmicKrisp` Vulkan 1.4) cleanly into Gmac with end-to-end commercial game launch telemetry once target game bottles are staged.
- **Retained Charter Section 4 Non-Goals:** Kernel extensions (`.kext`), DriverKit, SIP disabling, restricted Apple entitlements (`com.apple.developer.cross-architecture-support`), macOS 32-bit `i386` Mach-O execution, kernel anti-cheat drivers, and FairPlay / `CS_RESTRICT` bypasses remain permanently out of scope.
