# ADR-006: Personality A (`x86_64` macOS Mach-O Loader, Syscalls, Framework ABI Thunking, and SIP-Intact Launch)

- **ADR ID:** `ADR-006`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ7`, `RQ8`, `RQ9`
- **Supporting Experiments:** [`EXP-012`](../experiments/EXP-012-macho-loader-syscall.md), [`EXP-013`](../experiments/EXP-013-abi-thunking.md), [`EXP-014`](../experiments/EXP-014-app-launch-spawn.md), [`EXP-015`](../experiments/EXP-015-macho-telemetry.md), [`EXP-016`](../experiments/EXP-016-macho-abi-boundaries.md)

---

## 1. Context and Problem Statement

Once macOS 28 removes general-purpose Rosetta 2 and `dyld_shared_cache_x86_64`, `x86_64` macOS CLI binaries, developer tools, and desktop `.app` bundles cannot rely on `/usr/bin/dyld` or kernel `execve` translation while System Integrity Protection (SIP) remains enabled. Personality A must load `x86_64` Mach-O executables and `.dylib`s purely in native `arm64` user space, marshal Darwin BSD/Mach syscalls and System V -> Darwin `arm64` framework ABIs, handle mixed-frame C++ exceptions, propagate execution across child `posix_spawn`/`execve` processes, and define exact boundaries where Swift ABI or macOS code-signing rules restrict user-space execution.

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Real-World Intel Mach-O Coverage & ABI Fidelity** | Support both legacy `LC_DYLD_INFO_ONLY` and modern `LC_DYLD_CHAINED_FIXUPS`, `%gs` TLV, commpage, BSD/Mach syscalls, and C/C++/Blocks/Objective-C framework semantics (`0` ABI corruption). |
| 2 | **SIP-Intact Security & Identity Preservation** | Require zero kernel extensions, zero SIP relaxation, and zero restricted entitlements while preserving `NSBundle` identity and child-process propagation. |
| 3 | **Call-Crossing Throughput & Automation** | Cached ABI thunk overhead `<= 25 ns` median (`EXP-013`) and automated SDK/runtime metadata generation eliminating manual per-API wrappers across `CoreFoundation`, `Foundation`, `AppKit`, `CoreGraphics`, `Metal`, and `CoreAudio`. |

## 3. Quantitative Evidence Summary

- [`EXP-012`](../experiments/EXP-012-macho-loader-syscall.md): User-space Mach-O loader resolved `100%` of `LC_DYLD_CHAINED_FIXUPS` entries (`0` unresolved), isolated `%gs` TLV via `pthread_key_t`, observed identical `144`-byte `struct stat` layouts (`st_size = 96`, `st_mtimespec = 48`), confirmed `0x7fffffe00000` commpage raises `SIGSEGV` (`esr = 0x92000005`), and matched Rosetta 2 `comm_ver = 14`.
- [`EXP-013`](../experiments/EXP-013-abi-thunking.md): All 5 framework ABI patterns passed (`snprintf` stack variadics, 32-byte `CGRect` HFA in `D0..D3`, `Block_literal_1` + `_Block_copy` via `MAP_JIT` reverse trampolines, metadata-driven `objc_msgSend`/`_stret`, and `objc_allocateClassPair` guest subclassing) with cached `objc_msgSend_stret` thunk latency `p50 = 9.834 ns` (`hr-jit`) to `11.458 ns` (`adhoc`).
- [`EXP-014`](../experiments/EXP-014-app-launch-spawn.md): Native `.app` host wrapper (`Exp014Host.app`) preserved `NSBundle.mainBundle.bundleIdentifier` and created an AppKit `NSWindow`, whereas standalone CLI left `mainBundle.bundleIdentifier == (null)`; 3-level `posix_spawn` chain (`arm64 -> x86_64 -> x86_64 -> arm64`) exited `42` with `5.5–6.7 ms` extra spawn delta via `arch` intermediate hop.
- [`EXP-015`](../experiments/EXP-015-macho-telemetry.md): Across 12 `x86_64` Mach-O binaries, `9/12` use `LC_DYLD_CHAINED_FIXUPS`, `3/12` (`Amphetamine`, `Minecraft`, `steam_osx`) use legacy `LC_DYLD_INFO_ONLY`, `2/12` (`Chrome`, `Chrome Framework`) omit `LC_FUNCTION_STARTS`, `ntdll.so` uses raw `syscall` + `%gs:0x30` + commpage, and dominant frameworks are `CoreFoundation` (`9/12`), `AppKit` (`8/12`), `Foundation` (`8/12`), `CoreGraphics` (`7/12`), `IOKit` (`7/12`), and `QuartzCore` (`6/12`).
- [`EXP-016`](../experiments/EXP-016-macho-abi-boundaries.md): Proved `swiftcc` divergences (`swiftself` `%r13`/`x20`, `swifterror` `%r12`/`x21`, target-ISA VWT/PWT pointers inside existential boxes, indirect resilient types); proved unframed thunks abort (`SIGABRT`) under C++ `_Unwind_RaiseException` whereas `.cfi_*`-framed and catch-bridge (`case_catch_bridge`) thunks unwind cleanly (`exit = 0`, `g_dtor_count = 1`); confirmed `10/10` local `.app` executables are `cryptid = 0` (`Google Chrome` carries `CS_RESTRICT` flags `0x12a00`).

## 4. Decision

1. **User-Space `x86_64` Mach-O Loader & Syscall Dispatcher:**
   - **Image Loading (`openrosetta::macho`):** Parse `FAT_MAGIC` / `MH_MAGIC_64` cleanly in user space, map `__TEXT` host `PROT_READ` and `__DATA*` `PROT_READ | PROT_WRITE`, apply slide/relocations for **both** `LC_DYLD_CHAINED_FIXUPS` (`9/12` apps) and legacy `LC_DYLD_INFO_ONLY` rebase/bind opcodes (`3/12` apps), resolve two-level symbols across guest `.dylib`s (`LC_DYLD_EXPORTS_TRIE`) and host native `arm64` framework thunk tables, and initialize `%gs` TLV via `S_THREAD_LOCAL_VARIABLES` descriptors backed by `pthread_key_t` + `CPUState::gs_base`. Use `LC_FUNCTION_STARTS` as AOT CFG hints when present, falling back to entry-point dynamic block discovery when absent (`Chrome`).
   - **Raw Darwin `syscall` Dispatch:** Lower translated `0f 05` instructions (`SYS_class`: `0x2000000` BSD, `0x1000000` Mach, `0x3000000` Machine-Dependent) into a host XNU dispatcher translating errno/carry flag semantics, `struct kevent`/`stat64`/`sigaction`/Mach `mach_msg` alignment differences (`struct stat` already 144-byte identical per `EXP-012`), and intercepting guest signal registration (`sigaction`), `mmap`, `munmap`, and thread creation (`bsdthread_create`) to maintain OpenRosetta SMC/JIT state cleanly.
2. **Automated Cross-Architecture Framework ABI Bridge (`EXP-013`):**
   - **Tier 1 C & POSIX Symbols (Offline `libclang` Codegen):** Parse Apple macOS SDK headers offline at build time to emit compact descriptor tables covering `libSystem`, `CoreFoundation`, `Foundation`, `CoreGraphics`, `Metal`, `IOKit`, `QuartzCore`, `Security`, and `CoreAudio`, handling SysV `%al` -> Darwin `arm64` strictly-stack variadics and 32-byte HFA (`CGRect`/`CATransform3D`) `D0..D3` register lowering.
   - **Objective-C Runtime Bridge:** Hash selectors/classes on first call using `<objc/runtime.h>` `method_getTypeEncoding()` + `sel_registerName()` to select `objc_msgSend`, HFA register returns, or scalar `sret` marshaling (`<= 11.5 ns` median cached per `EXP-013`), plus `objc_allocateClassPair` IMP trampolines for guest subclasses (`p5_guest_subclass`).
   - **Reverse Callback & Block `MAP_JIT` Trampolines:** Dynamically allocate `MAP_JIT` stub pairs bridging native `arm64` callbacks (`dispatch_sync`, `CFRunLoop`, `NSWindow` delegates, `Block_literal_1` `Invoke` / `_Block_copy` / `_Block_dispose` helpers) back into translated `x86_64` guest functions via `CPUState`.
3. **Dual-Mode Mixed-Frame C++ Exception Bridge (`EXP-016`):**
   - Annotate all static assembly ABI trampolines with complete `.cfi_*` directives producing valid `__TEXT,__unwind_info` (`case_framed_with_cfi`), AND wrap C++ host-to-guest / guest-to-host ABI call crossings with `catch_bridge_invoke` (`case_catch_bridge`) so thrown host C++ `std::exception` objects marshal safely across JIT stack frames without aborting `_Unwind_RaiseException` (`case_opaque_no_cfi` `SIGABRT`). Guest-internal C++ exceptions unwind purely inside guest `.eh_frame`/`compact_unwind` using OpenRosetta's emulated Itanium ABI runtime.
4. **Scoped Swift ABI & Code-Signature Policy (`EXP-016` Gate Decision):**
   - **Initial Functional Scope:** Personality A targets **C, C++, Objective-C, Blocks, and Metal `x86_64` Mach-O executables** (including CLI developer tools, OpenGL/Vulkan/Metal apps, Objective-C Cocoa apps, and legacy `x86_64` Wine/DXMT diagnostics).
   - **Deferred Follow-On Research:** Direct bridging of `x86_64` Swift binaries (`CotEditor`, `ProtonVPN`, and Swift UI modules inside `Microsoft Word`) into native `arm64` `libswift*.dylib` frameworks is **explicitly deferred** past the initial Personality A prototype because `EXP-016` proved existential/resilient Swift calls embed target-ISA Value Witness Table and Protocol Witness Table function pointers plus custom `swiftcc` `%r13`/`%r12` registers that runtime Objective-C encodings cannot describe.
   - **Security Out-of-Scope Boundaries:** Encrypted Mac App Store FairPlay binaries (`cryptid != 0`) and hardened `CS_RESTRICT` Team-ID-gated IPC (`Google Chrome` Keychain/TCC/XPC peer identity checks) are documented permanently out of scope under SIP-intact user space.
5. **SIP-Intact `.app` Hosting and `posix_spawn`/`execve` Propagation (`EXP-014`):**
   - Provide a single-hop native `arm64` CLI host (`openrosetta <binary> [args...]`) for terminal tools and scripts, avoiding extra `arch` subprocess hops (`~1.6–1.9 ms` native vs `7.1–8.6 ms` two-hop overhead).
   - For GUI `.app` bundles, package/generate a thin native `arm64` `OpenRosettaHost.app` wrapper carrying target `CFBundleIdentifier`/`Info.plist`/icon resources (`EXP-014`: `appkit_ok = 1`, `win_ok = 1`) AND intercept `CFBundleGetMainBundle` / `NSBundle.mainBundle` inside the framework bridge so unbundled invocations still resolve target bundle resources.
   - Hook guest `posix_spawn` and `execve` via OpenRosetta `libSystem` thunks (`EXP-014`): inspect target file headers (`FAT_MAGIC` / `MH_MAGIC_64`); re-route `x86_64`-only children through `openrosetta` inheriting `envp` and FDs, and pass universal/`arm64` binaries natively to XNU (`3-level chain exit = 42`).

## 5. Options Evaluated

| Option | C1: ABI & Loader Completeness | C2: SIP & Security | C3: Automation & Speed | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** User-space Mach-O loader (`CHAINED` + `DYLD_INFO`) + `libclang` C codegen + cached `method_getTypeEncoding()` ObjC + `catch_bridge` C++ + thin `.app` host + `posix_spawn` thunk; Swift deferred | Covers C, C++, ObjC, Blocks, Metal cleanly without false Swift claims | `100%` SIP-intact, `0` kexts, `0` restricted entitlements | `9.83–11.46 ns` cached ObjC dispatch; automated SDK generation | **Selected** |
| **Option B:** Attempt full `x86_64` Swift runtime (`swiftcc` + VWT/PWT) in initial prototype | Unbounded matrix of 25+ `libswift*.dylib` witness-table proxies and opaque resilient ABI layouts (`EXP-015`, `EXP-016`) stalls C/C++/ObjC progress | Same | High per-type custom thunks | **Rejected for Initial Scope (Deferred)** |
| **Option C:** Depend on `x86_64` `dyld_shared_cache` extraction or `DYLD_INSERT_LIBRARIES` alone | Breaks completely once macOS 28 removes `dyld_shared_cache_x86_64` and `x86_64` system frameworks | Blocked on `arm64`-only macOS 28 hosts | Zero cross-ISA thunking | **Rejected** |
| **Option D:** Register dynamic DWARF `.eh_frame` (`__unw_add_dynamic_fde`) for every single JIT block | Complex per-block unwind table generation + tear-down contention | Same | Adds JIT emit overhead vs `catch_bridge` at ABI edges | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Immediate Full Swift ABI Bridging (Option B):** `EXP-015` showed modern Swift apps link 25+ `libswift*.dylib` libraries, and `EXP-016` proved Swift passes inline VWT/PWT function-pointer tables inside `[x0, #0x20]` alongside `%r13`/`%r12` `swiftcc` registers. Attempting to synthesize proxy witness tables for every standard/Foundation/SwiftUI generic type before validating C/C++/Objective-C/Metal desktop apps violates the incremental validation discipline (`EXP-016` Stage P4 gate).
- **Keeping `dyld_shared_cache_x86_64` or `DYLD_INSERT_LIBRARIES` (Option C):** Completely non-viable once Apple removes general-purpose Rosetta 2 and Intel shared caches in macOS 28; linking native `/System/Library/Frameworks/*` via `ADR-006` thunks is the sole clean-room survival path.
- **Per-JIT-Block Dynamic FDE Registration (Option D):** Registering/deregistering DWARF FDEs in `libunwind` global locks on every JIT compile/invalidate cycle hurts multi-threaded scaling, whereas `case_framed_with_cfi` on static ABI trampolines plus `case_catch_bridge` (`EXP-016`) handles mixed-frame C++ exceptions cleanly without JIT lock contention.

## 7. Consequences and Trade-Offs

- **Positive Consequences:** Cleanly runs real Intel CLI tools (`posix_spawn` trees), Objective-C/Cocoa/Metal `.app` bundles, C++ libraries, and legacy `x86_64` Wine binaries under SIP with sub-12 ns cached ObjC calls and zero kernel dependencies.
- **Negative Consequences & Costs:** Swift-linked Intel macOS apps (even mixed Objective-C/Swift apps like `Microsoft Word` calling `libswift*` entry points) will fail clean dependency checks cleanly at load time until a dedicated Swift bridging extension is designed. External Finder double-clicks on unmodified `.app` bundles require running via OpenRosetta CLI or generating a companion wrapper `.app`.

## 8. Risks and Reversal Triggers

- If real target `x86_64` Objective-C apps invoke private C/CoreFoundation/AppKit symbols absent from public SDK headers (`libclang`), add explicit signature overrides parsed from `nm` / `llvm-objdump` stubs cleanly into the `libclang` table without manual boilerplate.
- If a high-priority Intel Objective-C/AppKit app triggers frequent Swift shims only in trivial helper initializers (such as Swift overlay availability checks), evaluate a scoped Swift compatibility shim table as a follow-on experiment after Phase 1B passes Charter Gate 4.
