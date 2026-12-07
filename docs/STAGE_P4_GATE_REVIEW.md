# Stage P4: Research Gate and Graduation Readiness Review

- **Document Role:** Formal gate audit transitioning from Stage P1 through Stage P3 Feasibility and Preliminary Design into **Prototype Implementation (`Charter Gate 4 & Gate 5`)**.
- **Date:** `2026-12-07`
- **Governed By:** [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md), [`docs/FEASIBILITY_PLAN.md`](FEASIBILITY_PLAN.md), [`docs/METHODOLOGY.md`](METHODOLOGY.md)

---

## 1. Gate Decision

**Gate Verdict: `GO` (Unconditional for Shared Core & Personality A; Conditional on Host Toolchain Provisioning & Game Bottle Telemetry for Personality B Live Bring-Up).**

All sixteen Stage P1 and Stage P2 empirical experiments (`EXP-001` through `EXP-016`) and all six Stage P3 Architecture Decision Records (`ADR-001` through `ADR-006`) are complete. Zero unresolvable OS, XNU, or hardware barriers invalidated the dual-personality research charter; every negative or mixed empirical result (`EXP-004` `Inconclusive`, `EXP-006` `Refuted`, `EXP-007` `Inconclusive`, `EXP-008` `Blocked`, `EXP-010` `Blocked`, `EXP-003` Hardened Runtime restrictions, `EXP-016` Swift/signing limits) triggered an explicit architectural pivot already locked inside `ADR-001` through `ADR-006`.

---

## 2. Empirical Experiment Scorecard (`16 / 16` Completed)

| Outcome Classification | Count | Experiments | Gate Impact |
|---|---:|---|---|
| **`Supported`** | 11 | `EXP-001`, `EXP-002`, `EXP-003`, `EXP-005`, `EXP-009`, `EXP-011`, `EXP-012`, `EXP-013`, `EXP-014`, `EXP-015`, `EXP-016` | Confirms `G32_BASE`, `sigaction` fault resume, concurrent `MAP_JIT`, zero-copy Metal/Vulkan `G32_BASE` aliasing, all 5 WoW64 pointer categories, clean-room Tier A coverage, `x86_64` Mach-O/TLV/`syscall`, sub-12 ns cached ObjC/Block ABI thunks, `.cfi_*`/catch-bridge C++ unwinding, and SIP `.app`/`posix_spawn` trees. |
| **`Inconclusive`** | 2 | `EXP-004`, `EXP-007` | `EXP-004`: Software TSO parity varies by kernel (`k2`/`k4_dmb` beat Rosetta 2, `k1`/`k3`/`k5` lag without static elision), forcing static TSO elision into `ADR-003` IR. `EXP-007`: 15 Wine/DXVK/DXMT PE32/PE32+ files scanned (`2.37M` insns), Steam/game bottle re-scan deferred until bottles mount. |
| **`Blocked`** | 2 | `EXP-008`, `EXP-010` | Host lacks `llvm-mingw` (`arm64ec`) and `arm64` LLVM 15.0.7 (`build-llvm15.sh`), blocking live `arm64ec` Wine and `gmacmetal` DX12 compile until provisioned; all boot blockers and source fixes locked in `ADR-004`. |
| **`Refuted`** | 1 | `EXP-006` | Disproved `x18` preservation on unentitled macOS 27.2.1 (`266,299` `hr-jit` loop zeroings over 10s, `36,550` with signals disabled). Forced permanent `x18` ban (`ADR-003`) and relocating Wine `NtCurrentTeb()` off `x18` (`ADR-004`). |

---

## 3. Audit Against `FEASIBILITY_PLAN.md` Gate Trigger Table

| Plan Gate Trigger | Observed Empirical State | Locked Action Taken in Stage P3 ADRs |
|---|---|---|
| **`EXP-001` (`G32_BASE`)** | **Cleared (`Supported`):** `200/200` launches, `d_phys = 0`, `[X_BASE, W_EA, UXTW]` + file-backed `PROT_READ` verified. | Locked `x26` + `UXTW` `4 GiB + 64 KiB` window at `0x7000000000` (`ADR-001`). |
| **`EXP-002` (`__PAGEZERO` / SMC faults)** | **Cleared with Callsite Patching:** `sigaction` resumed deterministically at `~1.88 us` (`0x7ffe0000`) and `~2.99 us` (`SMC`). | Locked static `0x7ffe0000` IR rewrite + `SIGSEGV` hot-callsite patching (`ADR-001`) and `16 KiB` `PROT_READ` SMC tracking (`ADR-003`). |
| **`EXP-003` (`MAP_JIT` & AOT loading)** | **Trigger Fired (Non-`MAP_JIT` Rejected):** `hr-jit` killed `mprotect(RW -> RX)` and `mach_vm_remap` with `SIGKILL (137)`, and blocked `.dylib` `dlopen`. | Locked both Tier-1 JIT and Tier-2 `.oroa` AOT code loading onto `MAP_JIT` arenas (`ADR-003`). |
| **`EXP-004` (Software TSO overhead)** | **Trigger Fired (`Inconclusive`):** `k1_ldapr` `1.56x`, `k5_elided` `1.37x`, `k3_tso_all` `16.64x` slower than Rosetta 2; `k4_dmb` (`0.354x`) crushed `k4_split64` (`6.28x`). | Locked mandatory IR-level stack/`.rdata`/non-escaping TSO elision, `Q`-SIMD `DMB`, `FEAT_LRCPC2`, `FEAT_LSE`, and prohibited `FEAT_LRCPC3` (`ADR-003`, `ADR-005`). |
| **`EXP-005` (Zero-copy GPU in `G32_BASE`)** | **Cleared (`Supported`):** Both Path A (`mach_vm_remap`) and Path B (`newBufferWithBytesNoCopy:`) passed (`0/262144` mismatches). | Locked Path A for `winevulkan` `vkMapMemory` (`EXP-009` fix) and Path B for `DXMT` `CpuPlaced` (`ADR-001`, `ADR-004`). |
| **`EXP-006` (`x18` TEB survival)** | **Trigger Fired (`Refuted`):** XNU zeroed `x18` asynchronously during preemption and signal delivery. | Banned `x18` across translator (`ADR-003`) and locked moving `NtCurrentTeb()` off `x18` in `../winecx` (`ADR-004`). |
| **`EXP-008` (`xtajit64` bootstrap)** | **Bootstrap Cleared / Compile Blocked:** `load_builtin_unixlib` precedes `ProcessInit()`; identified `winecrt0/unix_lib.c:67` defect; local `arm64ec` compiler missing. | Locked thin `xtajit64.dll` `-nodefaultlibs` direct `MemoryWineLoadUnixLib` call and queued `llvm-mingw` provisioning (`ADR-004`). |
| **`EXP-010` (`arm64ec` `gmacmetal`)** | **Trigger Fired (`Blocked`):** Host lacks `llvm-mingw` and `arm64` LLVM 15.0.7; `dxmt/src/winemetal/wineunixlib.h` lacks `__wine_unix_call_arm64ec`. | Locked prototype dual-lane fallback (`arm64ec` `DXMT` DX11 + native `arm64` `KosmicKrisp` `vkd3d-proton`) alongside fixing `gmacmetal` (`ADR-004`). |
| **`EXP-012` (Commpage & Darwin syscalls)** | **Commpage Trigger Fired:** `0x7fffffe00000` unmappable (`kr=1`), traps cleanly (`SIGSEGV` `esr=0x92000005`); `struct stat` identical (`144` bytes). | Locked software commpage buffer (`version = 14`), IR rewriting + `SIGSEGV` fallback (`ADR-001`), and explicit struct marshaling (`ADR-006`). |
| **`EXP-013` / `EXP-016` (Framework ABIs & Swift)** | **Swift Scope Trigger Fired:** C/variadics/HFA/Blocks/ObjC (`9.83–11.46 ns`) and `.cfi_*`/catch-bridge C++ unwinding (`exit = 0`) succeeded; Swift embeds `swiftcc` `%r13`/`%r12` and raw-ISA witness tables. | Scoped Personality A (`ADR-006`) explicitly to C, C++, Objective-C, Blocks, and Metal; deferred `swiftcc` bridging; excluded FairPlay/`CS_RESTRICT` IPC. |
| **`EXP-014` (`.app` & `posix_spawn` under SIP)** | **Cleared with Wrapper Design:** `Exp014Host.app` preserved `NSBundle` + `NSWindow`; 3-level `posix_spawn` returned `42`. | Locked CLI runner, thin native `.app` wrapper + bundle hooks, and `posix_spawn`/`execve` Mach-O header routing (`ADR-006`). |

---

## 4. Charter Section 5 Graduation Criteria Status

| Graduation Criterion | Current Status | Verification Timing |
|---|---|---|
| **1. Platform Invariant Gate (Stage P1)** | **Complete (`9/9` spikes executed)** | Done (`EXP-001` through `EXP-006`, `EXP-012` through `EXP-014`) |
| **2. Workload and Runtime Feasibility Gate (Stage P2)** | **Complete (`7/7` audits executed; `EXP-007` game bottle re-scan + `EXP-008`/`EXP-010` toolchain installs tracked as Phase 1C prerequisites)** | Done (`EXP-007` through `EXP-011`, `EXP-015`, `EXP-016`) |
| **3. Objective Architecture Lock Gate (Stage P3)** | **Complete (`6/6` ADRs Accepted)** | Done (`ADR-001` through `ADR-006`) |
| **4. Correctness Prototype Gate** | **Not Started (Prototype Entry Target)** | Verified across Prototype Phases 1A, 1B, and 1C (`EXP-011`) |
| **5. Performance Viability Gate** | **Not Started (Prototype Entry Target)** | Verified against `ADR-005` thresholds before macOS 28 removes Rosetta 2 |

---

## 5. Ordered Prototype Implementation Roadmap (Post-Gate Execution)

1. **Prototype Phase 1A: Shared Core, Tier-0 Differential Oracle, and `diy7` TSO Verification:**
   - Initialize CMake + Ninja C++20 build layout (`core/`, `tests/`) per `ADR-002`.
   - Implement clean-room `x86`/`x86_64` decoder, arena Typed SSA IR, Tier-0 reference interpreter, Tier-1 `MAP_JIT` compiler (with static stack/const TSO elision, `Q`-SIMD `DMB`, `FEAT_FlagM`/`M2`, `16 KiB` `PROT_READ` SMC), and offline `x86_64` trace snapshots on macOS 27.2.1.
   - Pass Track 1 (`0` differential errors over `10,000+` vectors) and Track 2 (`diy7`/`herd7` `0` forbidden TSO outcomes across `1,000,000+` iterations).
2. **Prototype Phase 1B: Personality A (`x86_64` macOS Mach-O) and Tier-2 AOT:**
   - Implement user-space Mach-O loader (`LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_INFO_ONLY`, `%gs` TLV), Darwin BSD/Mach `syscall` marshal, `libclang` SDK C thunk generator, cached `method_getTypeEncoding()` ObjC bridge, `MAP_JIT` Block/callback trampolines, `.cfi_*`/`catch_bridge` C++ unwinding, and thin `.app` / `posix_spawn` launcher (`ADR-006`).
   - Add Tier-2 optimizing `.oroa` AOT-into-`MAP_JIT` passes and verify Charter Gate 4 Personality A targets (CLI + Objective-C/AppKit `.app`) plus `ADR-005` CPU/thunk baselines against live Rosetta 2 on macOS 27.2.1.
3. **Prototype Phase 1C: Toolchain Provisioning, Game Re-Scan, and Personality B (Native `arm64` Wine + Metal):**
   - Provision `llvm-mingw` (`arm64ec`/`aarch64`) and build native `arm64` LLVM 15.0.7 (`build-llvm15.sh`) + native `arm64` `KosmicKrisp` (`build.sh`); mount representative Steam/game bottles to close `EXP-007` commercial telemetry.
   - Apply the four `ADR-004` patches to `../winecx` (rebased onto Wine 11.23+, TEB off `x18`, unentitled `virtual_alloc_first_teb`, `winecrt0` fix, `G32_BASE` WoW64/`winevulkan`) and `../dxmt` (`wineunixlib.h` + `winemetal_unix.c` `G32_BASE`), build `xtajit64.dll` / `xtajit.dll` + `libopenrosetta_wine.so`, and pass Charter Gate 4 Personality B (`x86_64` PE console + DX11/DX12 frame presentation) and `ADR-005` frame-time targets.
