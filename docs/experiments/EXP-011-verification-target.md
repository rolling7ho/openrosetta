# EXP-011: Clean-Room Specification Audit and Dual-Personality Verification Target

- **Experiment ID:** `EXP-011`
- **Stage and Spike:** Stage P2 (`P2.5`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ6` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `docs/REFERENCES.md` (no standalone binary artifact)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** What exact Tier A specification documents cover every required ISA, ABI, Mach-O, and Wine/OS contract cleanly, and what are the minimal end-to-end prototype verification workloads required across both Personality A and Personality B before scaling to full application compatibility?
- **Hypothesis (`H6`):** Every instruction extension, Mach-O load command, C/ObjC/Block/C++ unwind ABI convention, PE32/PE32+ format detail, Wine ARM64EC/WoW64 contract, and Metal/Vulkan graphics interface observed across Stage P1 (`EXP-001` through `EXP-006`, `EXP-012` through `EXP-014`) and Stage P2 (`EXP-007` through `EXP-010`, `EXP-015`, `EXP-016`) is completely specified by public Tier A hardware/OS/API specifications and OpenRosetta-owned sibling repositories without consulting any prohibited third-party translator internals.
- **Objective Pass Criteria:**
  1. Map every mechanism observed across `EXP-001` through `EXP-016` to explicit Tier A authoritative specifications in [`docs/REFERENCES.md`](../REFERENCES.md) with zero clean-room provenance gaps.
  2. Define deterministic, falsifiable verification targets across all four required pillars: Differential ISA Oracle, `diy7`/`herd7` x86-TSO litmus suite, Personality A (`x86_64` macOS CLI and AppKit `.app`), and Personality B (`x86_64` Windows console `.exe` and DX11/DX12 rendering).
- **Objective Fail / Pivot Criteria:** Mark `Refuted` if any essential OS, ISA, or framework contract observed in Stage P1 or Stage P2 lacks public Tier A documentation and would require reverse-engineering Rosetta 2, `xtajit64.dll`, or private `dyld` internals.

## 2. Environment Manifest

Captured on the target host per [`docs/METHODOLOGY.md`](../METHODOLOGY.md):

```text
sw_vers:
ProductName:		macOS
ProductVersion:		27.2.1
BuildVersion:		26B131

uname -a:
Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64

cpu / cores / mem / pagesize:
Apple M4 Pro (12 cores: 8 P, 4 E), 24 GiB RAM, 16384-byte pages, 128-byte cache lines

clang --version: Apple clang version 21.0.0 (clang-2100.4.1.1)
swiftc --version: Apple Swift version 6.4.2
llvm-objdump --version: Homebrew LLVM version 23.1.3
pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Audit Scope:** Cross-checks every observed dependency from all 15 completed Stage P1 and Stage P2 experiments (`EXP-001` through `EXP-010`, `EXP-012` through `EXP-016`) against [`docs/REFERENCES.md`](../REFERENCES.md).
- **Clean-Room Enforcement:** Strictly separates public vendor manuals and OpenRosetta sibling interface contracts (`../winecx`, `../dxmt`) from Tier B literature and explicitly prohibited sources (`Rosetta 2`, `Microsoft xtajit64.dll`, `FEX-Emu`, `Box64`, `QEMU`, `Darling`, `Hangover`). Missing public Tier A entries discovered during `EXP-010`, `EXP-015`, and `EXP-016` (Itanium C++ ABI / DWARF `.eh_frame`, `LC_DYLD_INFO_ONLY` / `LC_ENCRYPTION_INFO_64`, and Khronos Vulkan 1.4 Specification) were added directly to [`docs/REFERENCES.md`](../REFERENCES.md).

## 4. Exact Build and Execution Commands

Specification audit only; verification harness commands are defined in Section 5.2 and will be locked in `ADR-005`.

## 5. Raw Measurements

### 5.1 Clean-Room Tier A Coverage Matrix (`EXP-001` through `EXP-016`)

| Observed Mechanism / Requirement | Source Experiment(s) | Authoritative Tier A Specification in `REFERENCES.md` | Clean-Room Gap |
|---|---|---|---|
| `x86` / `x86_64` integer, x87, MMX, SSE1..4.2, AVX/AVX2, AES-NI, `LOCK`, `CPUID`, `RDTSC`, `%gs`/`%fs` | `EXP-007`, `EXP-015`, `EXP-012` | Intel SDM Vols. 1 to 4; AMD64 APM Vols. 1 to 5 | None |
| `arm64` `FEAT_FlagM`/`M2`, `FEAT_LRCPC`/`2` (`LDAPR`/`STLR`), `FEAT_LSE`, NEON `Q` + `DMB ISH`, `IC IVAU` | `EXP-004`, `EXP-003` | Arm Architecture Reference Manual (ARM DDI 0487) | None |
| 4 GiB `G32_BASE` reservation, `MAP_FIXED`, `MAP_JIT`, `mach_vm_remap`, `sigaction` `esr`, `commpage` constants | `EXP-001`, `EXP-002`, `EXP-003`, `EXP-005`, `EXP-012` | Darwin / XNU `<mach/mach_vm.h>`, `<mach/arm/exception.h>`, `<machine/cpu_capabilities.h>`, `<signal.h>`, `<sys/mman.h>` | None (kernel `commpage` contents synthesized via `sysctl` / Mach timebase APIs cleanly in user space) |
| Mach-O segments, `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO_ONLY`, `LC_FUNCTION_STARTS`, `LC_ENCRYPTION_INFO_64`, `%gs` TLV | `EXP-012`, `EXP-015`, `EXP-016` | macOS SDK `<mach-o/loader.h>`, `<mach-o/fixup-chains.h>`, Apple Mach-O ABI | None |
| System V AMD64 vs Darwin `arm64` C/variadics/HFA `CGRect`, Blocks, ObjC `method_getTypeEncoding`, C++ DWARF/Itanium unwind | `EXP-013`, `EXP-016` | System V AMD64 ABI; *Writing ARM64 Code for Apple Platforms*; Clang Block Spec; Apple `<objc/runtime.h>`; Itanium C++ ABI; DWARF v4/v5 | None |
| PE32/PE32+ `.pdata` unwind, `KUSER_SHARED_DATA`, ARM64EC `CHPE_V2`, Wine `xtajit64.spec`, `wow64`/`wow64win`, `winemetal`, Vulkan 1.4 | `EXP-007`, `EXP-008`, `EXP-009`, `EXP-010` | Microsoft PE/COFF, x64 ABI, ARM64EC ABI; `../winecx` & `../dxmt` contracts; Khronos Vulkan 1.4 Spec; Metal Guide | None (`Swift` ABI witness-table bridging documented out of initial P3/prototype scope in `EXP-016`) |

### 5.2 Dual-Personality Prototype Verification Target Specification

Before scaling OpenRosetta past its initial prototype (`Stage P3/P4` graduation), all four verification targets below must pass reproducibly with zero restricted entitlements and SIP intact:

| Target Track | Verification Artifact | Required Functional & Quantitative Pass Criteria |
|---|---|---|
| **1. Differential ISA Oracle** | Deterministic clean-room `x86` / `x86_64` Tier-0 reference interpreter + recorded `x86_64` Rosetta 2 execution traces | Single-step comparison across integer ALU, `CF`/`PF`/`AF`/`ZF`/`SF`/`OF` flag edge cases, `x87`, `SSE/SSE2`, `SSE4.2`, `AVX/AVX2`, `CMPXCHG`/`LOCK` atomics, `STRING` (`REP MOVS`/`SCAS`), and `BSF`/`TZCNT`/`LZCNT` corners; `0` architectural register, `RFLAGS`, vector lane, or memory state divergences across all executed test vectors (`10,000+` instruction sequences). |
| **2. Memory Model Suite** | `diy7` / `herd7` generated x86-TSO litmus tests compiled and executed directly on Apple M4 Pro | `0` forbidden x86-TSO outcomes (`SB`, `MP`, `IRIW`, `WRC`, `R`, `2+2W`, `ISA2`, store-buffer forwarding) across `1,000,000+` iterations per test across 2 to 4 threads, matching the formal Sewell et al. (2010) model. |
| **3. Personality A (`x86_64` Mach-O)** | (a) One real `x86_64` macOS CLI utility (`clang -arch x86_64` test suite or real Mach-O CLI binary calling BSD/Mach syscalls + `%gs` TLV + multi-process `posix_spawn`); (b) One real Objective-C/AppKit GUI `.app` (`x86_64` Mach-O executable using `NSApplication`, `NSWindow`, Blocks, and Metal/CoreGraphics) | Launched under ad-hoc signing (`codesign -f -s -`), zero restricted entitlements, SIP enabled: identical `stdout`/`exit_code` to native `x86_64` Rosetta 2 for CLI, live non-empty `NSBundle.mainBundle.bundleIdentifier` and rendered window surface for GUI `.app`, `0` host unhandled faults, and `p50` CPU compute latency benchmarked directly against Rosetta 2 (`EXP-004` protocol). |
| **4. Personality B (Windows PE / Wine)** | (a) One real `x86_64` Windows console `.exe` (`winmsg.exe` or multi-threaded console probe exercising `TEB`, SEH, CRT, `QueryPerformanceCounter`); (b) One real `x86_64` DirectX 11 or DirectX 12 test `.exe` (plus one 32-bit DX11 `i386` probe validating `G32_BASE`) | Launched under ad-hoc-signed native `arm64`/`arm64ec` Wine (`../winecx`) with zero `com.apple.developer.cross-architecture-support` entitlement: clean PE bootstrap through `xtajit64.dll` -> `ntdll` -> `kernel32`, non-zero swapped Metal frames presented via `gmacmetal` (`../dxmt`) or `KosmicKrisp` (`vkd3d-proton`) into a native macOS window, and stable exit code `0`. |

## 6. Analysis

The audit establishes two foundational guarantees for Stage P3 (`ADR-001` through `ADR-006`):

1. **Zero Clean-Room Dependency Gaps:** Every architectural mechanism needed by OpenRosetta is governed either by open public vendor/standards documents (`Intel SDM`, `ARM DDI 0487`, `System V AMD64 ABI`, `Darwin/XNU` headers, `Itanium C++ ABI`, `DWARF`, `Vulkan 1.4`, `Metal`, `Microsoft PE/ARM64EC`) or by interfaces already owned inside the Gmac/Wine/DXMT workspace (`../winecx`, `../dxmt`). Nothing requires reverse-engineering Rosetta 2's `.aot` format, Apple private `dyld` internals, or Microsoft `xtajit64.dll`.
2. **Scoped Prototype Gates Prevent Over-Building:** Defining the exact four-target prototype verification bar (Oracle + `diy7` litmus + Personality A CLI/AppKit + Personality B Windows Console & DX11/DX12 frame output) prevents premature optimization while enforcing bit-exact x86-TSO and ABI correctness from the first translated instruction onward.

## 7. Threats to Validity

- **Internal Validity:** All coverage claims trace strictly to mechanisms verified in `EXP-001` through `EXP-016` and inspected public headers/manuals listed in [`docs/REFERENCES.md`](../REFERENCES.md).
- **External Validity:** Undocumented private Apple framework selectors encountered in closed-source third-party macOS apps or undocumented Windows NT kernel quirks inside DRM/anti-cheat drivers may arise later; the prototype verification target isolates documented open OS/framework contracts first before scaling application compatibility.
- **Construct Validity:** Because `llvm-mingw` and `arm64` LLVM 15 toolchains are not yet provisioned (`EXP-008`, `EXP-010`), Personality B target execution assumes those build prerequisites are resolved in Stage P4 before live Wine integration begins.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:**
  - Clears `RQ6`/`H6` clean-room readiness for Stage P3 `ADR-002` (Language, Build Toolchain, and Clean-Room Governance) and `ADR-005` (Differential Test Oracle, `diy7`/`herd7` Suite, and Graduation Thresholds).
  - Completes Stage P2 (`EXP-007` through `EXP-011`, `EXP-015`, `EXP-016`), unlocking Stage P3 authoring (`ADR-001` through `ADR-006`).
- **Next Actions:** Proceed to Stage P3 to author `ADR-001` through `ADR-006` using all empirical measurements from `EXP-001` through `EXP-016`.
