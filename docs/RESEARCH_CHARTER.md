# Research Charter

## 1. Problem Statement

Apple is phasing out general-purpose Rosetta 2 translation after macOS 27. Once macOS 28 removes general-purpose Rosetta 2 and Intel system runtime support (`dyld_shared_cache_x86_64` outside Apple's restricted legacy game exception), two classes of software on Apple Silicon macOS face immediate breakage:

1. **General-purpose `x86_64` macOS Mach-O applications:** Unmaintained or closed-source Intel macOS CLI tools, developer utilities, audio/creative plugins, and GUI `.app` bundles will fail to launch or link system frameworks without Rosetta 2.
2. **Windows gaming compatibility stacks (`../gmac`, `../winecx`, `../dxmt`):** Existing macOS Wine stacks rely on running an `x86_64` Wine host under Rosetta 2 alongside proprietary `x86_64` Apple D3DMetal. Experimental native `arm64` Wine builds on macOS currently depend on Apple's restricted `com.apple.developer.cross-architecture-support` entitlement to deallocate XNU's mandatory 4 GiB `__PAGEZERO` segment on `arm64` Mach-O executables.

Existing open-source translation efforts do not solve both problems under standard macOS user constraints (System Integrity Protection intact, ad-hoc or non-restricted signing, and zero kernel extensions).

## 2. Research Objective

The objective of OpenRosetta is to determine empirically whether a clean-room, entitlement-free, SIP-intact user-space binary translator can support a **dual-personality architecture** over one shared `x86` and `x86_64` to `arm64` CPU translation core:

- **Personality A (General-Purpose macOS `x86_64` Mach-O Replacement):** A native `arm64` user-space Mach-O loader, Darwin syscall dispatcher, and cross-architecture ABI thunking layer bridging `x86_64` Mach-O executables and `.dylib` libraries directly to native `arm64` macOS system frameworks (`libSystem`, `CoreFoundation`, `Foundation`, `AppKit`, `Metal`, and `CoreAudio`). As a secondary diagnostic capability, Personality A can also test-host legacy `x86_64` macOS binaries such as existing `x86_64` Wine and D3DMetal builds.
- **Personality B (Windows PE / Native `arm64` Wine Gaming Personality):** Direct integration via `xtajit64.dll` and `xtajit.dll` inside native `arm64`/`arm64ec` `rolling7ho/winecx` paired with native `arm64`/`arm64ec` Metal graphics layers (`rolling7ho/dxmt` `gmacmetal`, `KosmicKrisp`, and `MoltenVK`) for Gmac.

OpenRosetta is strictly a research project during Feasibility, Preliminary Design, and Prototype Validation. It graduates into an engineering project only if experimental results satisfy the graduation criteria in Section 5.

## 3. Research Questions and Falsifiable Hypotheses

### Shared Translation Core and Windows PE Personality (`RQ1` through `RQ6`)

#### RQ1 (Entitlement-Free Address Space Virtualization)
Can an unentitled native `arm64` macOS process reliably host both 64-bit Windows guests (`KUSER_SHARED_DATA` relocation plus optional low-4 GiB virtual address aliasing) and 32-bit WoW64 Windows guests (`G32_BASE` 4 GiB-aligned virtual window with `[X_BASE, W_EA, UXTW]` addressing), including file-backed PE mappings and zero-copy Metal GPU buffers?

- **Hypothesis H1:** An unentitled `arm64` process can reserve a 4 GiB-aligned `4 GiB + 64 KiB` virtual window via `mach_vm_map` with near-zero physical memory cost, map file-backed PE sections via `MAP_FIXED`, intercept `__PAGEZERO` `0x7ffe0000` faults deterministically via POSIX `sigaction`, and expose Metal shared buffers inside `G32_BASE` with zero memory copies.

#### RQ2 (Entitlement-Free JIT and AOT Executable Memory)
Applies to the shared CPU translation core across both Personality A and Personality B. Can macOS 27.2.1 `MAP_JIT` per-thread `W^X` protection support concurrent multi-threaded JIT emission and execution without global stop-the-world synchronization, and does at least one entitlement-free mechanism load pre-compiled AOT code without `com.apple.security.cs.allow-unsigned-executable-memory`?

- **Hypothesis H2:** Per-thread `pthread_jit_write_protect_np` allows one thread to emit code into a `MAP_JIT` arena while other threads concurrently execute previously emitted stubs in the same arena, and either `MAP_JIT` arenas, anonymous `RW -> RX` transitions, or ad-hoc-signed Mach-O `.dylib` loading supports persistent AOT code on unentitled macOS 27.2.1.

#### RQ3 (Software x86-TSO Performance vs Rosetta 2)
Applies to the shared CPU translation core across both Personality A and Personality B. What is the measured throughput and latency cost of enforcing x86 Total Store Order (x86-TSO) in software on Apple Silicon using `FEAT_LRCPC` (`LDAPR`/`STLR`), `FEAT_LRCPC2` (`LDAPUR`/`STLUR`), and `FEAT_LRCPC3` (`LDIAPP`/`STILP`) relative to hardware TSO under Rosetta 2 on macOS 27.2.1?

- **Hypothesis H3:** `LDAPR`/`STLR` and `LDAPUR`/`STLUR` combined with static stack-frame and read-only escape elision eliminate the majority of memory-ordering stalls incurred by full `LDAR`/`STLR` sequential consistency and keep throughput on representative CPU kernels within a defined margin of Rosetta 2.

#### RQ4 (Wine Runtime, `x18` TEB, and WoW64 Compatibility)
Does XNU on macOS 27.2.1 preserve the `x18` register across preemption, POSIX signal delivery, and concurrent Metal execution; can unentitled `rolling7ho/winecx` bootstrap `xtajit64.dll` and its Unix `.so` inside `ProcessInit()` before `kernel32.dll`; and are all 32-bit pointer boundary categories across `winecx` and `dxmt` translatable under `G32_BASE`?

- **Hypothesis H4:** XNU preserves `x18` across preemption and `sigreturn` when native calls do not execute directly on the PE thread; `xtajit64.dll` can bind its native Unix library via `__wine_init_unix_call` using `ntdll.dll` imports alone; and every 32-bit pointer crossing across `wow64`, `wow64win`, `ntdll`, `dxmt`, and `winevulkan` maps cleanly through `G32_BASE` offset translation.

#### RQ5 (Target Windows Game ISA and Native Graphics Viability)
What exact instruction extensions, `.pdata` unwind coverage, `ImageBase` constraints, packing/self-modifying code patterns, and DirectX/Vulkan APIs occur in Steam and real target Windows games, and can `rolling7ho/dxmt` (`gmacmetal` DX11/DX12) and `KosmicKrisp` build and operate natively on `arm64`/`arm64ec`?

- **Hypothesis H5:** Target Windows games rely primarily on baseline integer, x87, SSE1 through SSE4.2, and AVX/AVX2 instructions that do not require AVX-512, and `gmacmetal` (`teardown`) plus `KosmicKrisp` can compile and render natively on `arm64`/`arm64ec` once identified toolchain gaps are resolved.

#### RQ6 (End-to-End Clean-Room Correctness and Prototype Viability)
Applies across both personalities. Can a clean-room translator satisfy single-step ISA differential verification, `diy7`/`herd7` TSO litmus tests on Apple Silicon, and execute both real `x86_64` macOS Mach-O binaries (Personality A) and real `x86_64` Windows PE binaries on unentitled native `arm64` Wine (Personality B)?

- **Hypothesis H6:** A clean-room translator built around the architecture selected from `RQ1` through `RQ9` passes 100% of targeted differential ISA vectors and TSO litmus tests and executes representative `x86_64` Mach-O and Windows PE executables with Metal rendering on unentitled macOS 27.2.1.

### General-Purpose `x86_64` macOS Mach-O Personality (`RQ7` through `RQ9`)

#### RQ7 (User-Space `x86_64` Mach-O Loading, `%gs` TLS, Commpage, and Darwin Syscalls)
Can an unentitled, SIP-intact native `arm64` user-space loader map arbitrary `x86_64` Mach-O executables and `.dylib`s (handling `LC_SEGMENT_64`, `LC_DYLD_CHAINED_FIXUPS`, `%gs`-based thread-local variables, `0x00007fffffe00000` commpage reads, and raw `x86_64` BSD/Mach `syscall` instructions) without relying on `dyld_shared_cache_x86_64`?

- **Hypothesis H7:** An unentitled native `arm64` user-space loader can parse and map `x86_64` Mach-O images, initialize `%gs` TLS and a software commpage projection at or intercepted from `0x00007fffffe00000`, intercept raw `syscall` instructions inside translated guest code, and marshal BSD/Mach system calls to the host XNU kernel with compatible struct layouts.

#### RQ8 (Cross-Architecture macOS Framework Thunking: C, Blocks, Objective-C, and Swift ABI)
Can an automated ABI bridge transparently marshal calls and reverse callbacks between `x86_64` System V guest code and native `arm64` macOS frameworks (`libSystem`, `CoreFoundation`, `Foundation`, `AppKit`, `Metal`, and `CoreAudio`), handling variadic stack passing, homogeneous floating-point aggregate (HFA) struct returns such as `CGRect`, Clang Blocks (`Block_literal_1`), metadata-driven `objc_msgSend`/`_stret`/`_fpret`, guest Objective-C class registration in native `libobjc`, and C++ exception unwinding, and what exact boundaries govern `x86_64` Swift binaries?

- **Hypothesis H8:** C ABI calls, variadic functions, 32-byte HFA structs (`CGRect`), Blocks, and Objective-C message dispatch (via runtime `method_getTypeEncoding` metadata lookup and `objc_allocateClassPair` guest class bridging) can be thunked deterministically across `x86_64` and `arm64`, whereas `x86_64` Swift binaries exhibit distinct calling convention (`swiftcc`) and runtime metadata constraints that must be bounded empirically in Stage P2.

#### RQ9 (SIP-Intact OS-Level Launch and Child-Process Propagation)
Without kernel `execve` hooks or disabling System Integrity Protection, can a user-space launch architecture (`openrosetta` CLI runner, `.app` bundle host preserving `CFBundle` identity and AppKit lifecycle, and `posix_spawn`/`execve` interception for `x86_64` child processes) execute Intel macOS CLI tools, multi-process toolchains, and GUI `.app` bundles cleanly?

- **Hypothesis H9:** A user-space host binary combined with `posix_spawn`/`execve` thunking inside the translator intercepts child `x86_64` Mach-O spawns transparently inside a process tree, while a thin `.app` host stub preserves `CFBundle` metadata, `Info.plist`, icon, and AppKit window registration for GUI applications without SIP modification.

## 4. Scope and Non-Goals

### In Scope
- Shared clean-room `x86` and `x86_64` to `arm64` ISA decoding, SSA IR, Tier-0 reference interpreter, JIT (`MAP_JIT`), AOT compilation and disk caching, software x86-TSO, SMC tracking, and precise exception unwinding.
- **Personality A (`x86_64` macOS Mach-O):** User-space `x86_64` Mach-O loader, `%gs` TLS, commpage support, Darwin BSD/Mach `syscall` layer, automated cross-architecture thunking for C, POSIX, Blocks, Objective-C, C++, CoreFoundation, Foundation, AppKit, Metal, and CoreAudio, plus SIP-intact CLI and `.app` launching with child-process propagation.
- **Personality B (Windows PE / Native Wine):** `x86` (32-bit) and `x86_64` (64-bit) Windows PE execution inside native `arm64`/`arm64ec` `../winecx` (`xtajit64.dll` and `xtajit.dll`), entitlement-free `KUSER_SHARED_DATA` and `G32_BASE` address space virtualization, and native `arm64`/`arm64ec` graphics execution (`gmacmetal`, `KosmicKrisp`, `MoltenVK`).

### Explicit Non-Goals
- Developing kernel extensions (`.kext`), DriverKit extensions, disabling System Integrity Protection (SIP), or patching XNU kernel `execve` handlers.
- Relying on Apple's restricted `com.apple.developer.cross-architecture-support` entitlement or any private Apple entitlement.
- Executing 32-bit `i386` macOS Mach-O applications (removed by Apple in macOS 10.15; 32-bit scope is Windows PE WoW64 only).
- Supporting kernel-mode Windows anti-cheat drivers (`EAC`, `BattlEye`, `Vanguard` kernel drivers).
- Circumventing Apple FairPlay DRM or hardened `CS_RESTRICT` system binaries that refuse unsigned user-space loading by OS policy.

## 5. Graduation Criteria (Research to Engineering Project)

OpenRosetta transitions from a research project to an engineering project only when all five gates below are satisfied with documented evidence:

1. **Platform Invariant Gate (Stage P1):** `EXP-001` through `EXP-006` (host VM, faults, `MAP_JIT`, software TSO, zero-copy Metal, `x18`) and `EXP-012` through `EXP-014` (`x86_64` Mach-O loading, cross-ABI framework thunking, and SIP-intact `.app` / `posix_spawn` launch) complete with `Supported` status or verified pivot paths documented in `docs/experiments/`.
2. **Workload and Runtime Feasibility Gate (Stage P2):** `EXP-007` through `EXP-011` and `EXP-015` through `EXP-016` establish the exact Windows PE and macOS `x86_64` Mach-O workload profiles, `xtajit64.dll` bootstrap viability, WoW64 boundary translatability, `arm64` graphics build path, and exact Swift/C++/code-signature boundaries.
3. **Objective Architecture Lock Gate (Stage P3):** `ADR-001` through `ADR-006` are accepted using [`docs/templates/ADR_TEMPLATE.md`](templates/ADR_TEMPLATE.md), with every technology and algorithm choice grounded strictly in measured evidence.
4. **Correctness Prototype Gate:** The prototype clean-room translator passes 100% of single-step ISA differential vectors against the Tier-0 reference interpreter, passes all selected `diy7`/`herd7` x86-TSO litmus tests on Apple Silicon, executes a real `x86_64` macOS CLI binary and an Objective-C/AppKit GUI binary under Personality A, and executes a real `x86_64` Windows PE executable with Metal presentation on ad-hoc-signed native `arm64` Wine under Personality B.
5. **Performance Viability Gate:** Measured execution on representative CPU, Mach-O framework, and graphics prototype benchmarks meets the target performance thresholds defined in `ADR-005` relative to the live Rosetta 2 baseline captured on macOS 27.2.1 before Rosetta 2 removal.

## 6. Termination and Pivot Conditions

The research project terminates with a documented final report or pivots scope if any of the following conditions occur:

- XNU denies entitlement-free `MAP_JIT` or executable AOT loading under standard macOS signing policies.
- Software x86-TSO overhead on Apple Silicon remains prohibitive even after static stack and non-escaping memory elision, making target execution speeds unachievable.
- Unentitled native `arm64` Wine cannot resolve `KUSER_SHARED_DATA` or 32-bit guest addressing without restricted entitlements and no viable software/VM pivot remains.
- Cross-architecture `x86_64` Mach-O framework thunking encounters unbridgeable private framework state, Swift `swiftcc`/metadata incompatibility, or `CS_RESTRICT` barriers for target GUI applications; in that event, Personality A narrows explicitly to C, C++, Objective-C, and Metal `x86_64` Mach-O workloads or pauses while Personality B proceeds.
