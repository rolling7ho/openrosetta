# ADR-002: Implementation Language, Build Toolchain, and Clean-Room Governance

- **ADR ID:** `ADR-002`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ6`
- **Supporting Experiments:** [`EXP-003`](../experiments/EXP-003-map-jit-aot.md), [`EXP-010`](../experiments/EXP-010-graphics-toolchain.md), [`EXP-011`](../experiments/EXP-011-verification-target.md), [`EXP-013`](../experiments/EXP-013-abi-thunking.md), [`EXP-016`](../experiments/EXP-016-macho-abi-boundaries.md)

---

## 1. Context and Problem Statement

OpenRosetta spans five tightly coupled low-level components across three repositories:
1. A deterministic `x86`/`x86_64` decoder, SSA IR, Tier-0 interpreter, and `arm64` `MAP_JIT`/AOT machine-code emitter (`openrosetta/core/`).
2. Mach-O loading, Darwin syscall dispatch, C/Blocks/Objective-C/C++ ABI marshaling (`objc_msgSend`, `_Unwind_RaiseException`), and `.app` hosting (`openrosetta/personality-macos/`).
3. Direct PE32+ DLL compilation for `xtajit64.dll` (`IMPORTS = ntdll`, `-nodefaultlibs`) and `xtajit.dll` (`-marm64x`) interfacing cleanly with `../winecx` (C) and `../dxmt` (C++20) (`openrosetta/personality-wine/`).
4. Automated C SDK header extraction (`EXP-013`) and clean-room specification provenance verification (`EXP-011`).

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Dual-Personality Toolchain Compatibility** | Single core IR/decoder codebase must compile cleanly both as native `arm64-apple-darwin` (Mach-O host and `libopenrosetta_wine.so`) AND interface cleanly with `-marm64x` `arm64ec` PE (`xtajit64.dll` `-nodefaultlibs`), Objective-C++/AppKit, Metal, and `libclang`. |
| 2 | **Low-Level Runtime & Signal Control** | Direct deterministic memory layout (`alignas`, placement new into `MAP_JIT` / custom arena pools), async-signal-safe fault/signal handlers (`uc_mcontext->__ss`), inline `arm64` assembly trampolines (`.cfi_*` / `__unwind_info`), and predictable exception handling (`Itanium C++ ABI`) without conflicting language runtimes or GC/allocator hooks. |
| 3 | **Clean-Room Verifiability** | Explicit modular isolation and reproducible build toolchain permitting automated provenance audits against prohibited repositories. |

## 3. Quantitative Evidence Summary

- [`EXP-003`](../experiments/EXP-003-map-jit-aot.md) & [`EXP-013`](../experiments/EXP-013-abi-thunking.md): Require direct host `arm64` assembly trampolines (`exp013_trampolines_arm64.S`), Objective-C runtime metadata APIs (`<objc/runtime.h>`, `<objc/message.h>`), `pthread_jit_write_protect_np`, and `Block_literal_1` memory layout matching Clang's ABI verbatim.
- [`EXP-008`](../experiments/EXP-008-wine-arm64-bringup.md): `../winecx` is written in C11 (`dlls/xtajit64/Makefile.in` uses `-nodefaultlibs`, `IMPORTS = ntdll`), and upstream Wine/CrossOver build tooling uses LLVM/Clang (`llvm-mingw` `-marm64x`).
- [`EXP-010`](../experiments/EXP-010-graphics-toolchain.md): `../dxmt` is written in C++20 (`meson.build:2`: `'cpp_std=c++20'`, `-fblocks`) plus Objective-C++ (`winemetal_unix.c`). Local host runs Apple Clang 21.0.0 (`arm64-apple-darwin27.2.0`), CMake 4.4.4, Ninja 1.13.2, and Homebrew LLVM 23.1.3 (`arm64`).
- [`EXP-011`](../experiments/EXP-011-verification-target.md): Confirms zero Tier A normative specification gaps; all clean-room constraints require repository-level isolation and audit enforcement.
- [`EXP-016`](../experiments/EXP-016-macho-abi-boundaries.md): Mixed-frame C++ exception unwinding requires exact `.cfi_*` DWARF / Apple compact-unwind (`__unwind_info`) interoperability and native C++ `std::exception` catch-and-rethrow boundary wrappers (`case_catch_bridge`).

## 4. Decision

OpenRosetta adopts a **Unified C++20 + Assembly + Objective-C++ Core Architecture** built with **CMake + Ninja + Apple Clang / LLVM**:

1. **Implementation Languages:**
   - **C++20 (`-std=c++20 -fno-rtti` optional in `core/` where helpful, full C++20 exceptions in `personality-macos/` catch-bridge):** Shared `x86`/`x86_64` decoder, arena-allocated flat-array SSA IR, optimizer passes, Tier-0 reference interpreter, Tier-1/Tier-2 `arm64` emitter, `MAP_JIT` allocator, ELF/Mach-O/PE loaders, and C-linkage Unix library runtime (`libopenrosetta_wine.so`).
   - **Darwin `arm64` Assembly (`.S`):** Signal trampolines, `CPUState` host-to-JIT context switchers, `__wine_unix_call` fast dispatch stubs, `.cfi_*`-annotated `objc_msgSend`/Block reverse trampolines, and `exp016`-verified unwind frames.
   - **Objective-C++ (`.mm`):** Thin Personality A GUI `.app` wrapper (`NSApplication`/`NSWindow`/`CFBundle`), `<objc/runtime.h>` dynamic IMP bridge, Metal test harness, and CoreFoundation bridges.
   - **C (`xtajit64.dll` / `xtajit.dll` thin PE stub):** Pure `-nodefaultlibs` C11 PE stubs (`IMPORTS = ntdll`) compiled via `llvm-mingw` (`-marm64x` / `i686`) forwarding directly into `libopenrosetta_wine.so` via Wine Unix calls (`EXP-008`, `ADR-004`).
   - **Python 3 + `libclang` (Offline Tooling Only):** Telemetry scripts (`EXP-007`, `EXP-015`, `EXP-016`), automated C/Framework ABI table generator (`ADR-006`) parsing Apple macOS SDK headers, and CI provenance checks. Zero Python runtime in the target translator process.
2. **Build Toolchain:**
   - Native macOS components (`openrosetta` CLI, `OpenRosettaHost.app`, `libopenrosetta_wine.so`, unit tests, Tier-0 differential tests): **CMake (`>= 3.28`) + Ninja + Apple Clang 21 (`arm64-apple-darwin27.2.0`)**.
   - Target `x86_64` / `i386` / `arm64ec` differential test artifacts: Host Apple Clang (`-arch x86_64`) for Mach-O test binaries, plus `llvm-mingw` (`-marm64x`) + Homebrew `mingw-w64` (`x86_64-w64-mingw32-gcc`, `i686-w64-mingw32-gcc`) for Windows PE test targets and `xtajit64.dll`/`xtajit.dll`.
3. **Clean-Room Provenance and Directory Architecture:**
   - Strict separation between `core/` (pure ISA/IR/JIT/interpreter, zero OS headers), `personality-macos/` (Mach-O, XNU syscalls, ABI thunks, `.app` launcher), `personality-wine/` (`xtajit64`/`xtajit` PE stub + Wine Unix bridge), and `tests/` (Tier-0 oracle, `diy7`/`herd7` TSO suite, A/B harnesses).
   - Every decoder table, instruction semantic rule, and ABI struct offset must cite a Tier A document ID from `docs/REFERENCES.md` in a header comment (`// Spec: Intel SDM Vol. 2A §3.2`, `// Spec: ARM DDI 0487 C6.2`).
   - Automated pre-commit/CI clean-room scanner rejects any source file containing attribution, identifiers, or copied tables from prohibited projects (`Rosetta 2`, `xtajit64.dll`, `FEX-Emu`, `Box64`, `QEMU`, `Darling`, `Hangover`).

## 5. Options Evaluated

| Option | C1: Dual-Personality Compatibility | C2: Low-Level Runtime & Signal Control | C3: Clean-Room Verifiability | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** C++20 + `arm64` `.S` + ObjC++ + Python/`libclang` offline codegen (CMake + Ninja + Clang) | Native zero-FFI interop with `dxmt` (C++20), `winecx` (C), Objective-C runtime, Clang Blocks, and `-marm64x` LLVM toolchain | Full layout control, arena SSA with zero heap churn, async-signal-safe fault handling, direct `.eh_frame`/`std::exception` catch bridges | Single unified build graph; clean module & Tier-A citation checks | **Selected** |
| **Option B:** Rust (`core/`) + C/ObjC shims | Requires cross-language C FFI boundaries into `libobjc`, `CoreFoundation`, `dxmt`, and Wine Unix structs (`extern "C"` boilerplate); Cargo/cross-target `arm64ec-pc-windows-gnu` tier-3 toolchain gaps for `xtajit64.dll` | Ownership/aliasing rules complicate lock-free concurrent self-modifying `MAP_JIT` block patching (`EXP-003`) without pervasive `unsafe` blocks, negating borrow-checker safety guarantees inside the hot emitter | Identical provenance rules possible, but build splits Cargo + CMake + Mingw | **Rejected** |
| **Option C:** Pure C11 (`core/` + runtime) | Native Wine/XNU interop, weak ergonomics for SSA IR templates, bitfield encoders, and C++ `catch_bridge` unwinding (`EXP-016`) | Manual vtables/macros for IR passes and missing typed zero-cost containers/RAII in `core/` (high bug rate in compiler passes) | Identical | **Rejected** |
| **Option D:** Swift (`core/` + runtime) | Strong Apple SDK integration, poor cross-target PE/`libopenrosetta_wine.so` `no-stdlib` fit (`swift_retain`/ARC overhead in hot translator paths) | Implicit ARC atomic retain/release overhead inside signal handlers and compiler passes violates signal safety and allocation budgets | Couples OpenRosetta core to Swift compiler runtime that `EXP-016` kept separate | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Rust (Option B):** While Rust provides memory safety in conventional applications, an `x86_64` binary translator's hot path revolves around untyped byte patching inside `MAP_JIT` arenas (`pthread_jit_write_protect_np` toggles), raw `uc_mcontext` register mutation inside async POSIX signal handlers (`EXP-002`), Clang Block struct emission (`EXP-013`), and C++ `std::exception` `catch_bridge_invoke` (`EXP-016`). Almost the entire emitter and signal runtime would execute inside `unsafe` blocks while requiring redundant `bindgen`/`extern "C"` wrappers around Objective-C, `libclang`, `winecx`, and `dxmt`, plus splitting the build between Cargo and CMake/Mingw (where `arm64ec` Rust targets lack production parity compared to Clang `-marm64x`). C++20 interfaces natively with all four runtimes in one compiler family (`Clang/LLVM`).
- **Pure C11 (Option C):** Modern SSA compilers with bit-exact IR builders, register-allocation liveness bitsets, and C++ `std::exception` catch bridges (`EXP-016`) benefit objectively from C++20 `constexpr` decode tables, `std::span`/`std::bit_cast`, concepts, and zero-overhead RAII without sacrificing C-ABI linkage at `libopenrosetta_wine.so`.
- **Swift (Option D):** Swift's implicit ARC retain/release traffic, Objective-C bridging thunks, heap-allocated metadata lookups (`EXP-016`), and async-signal unsafety make it unsuitable for `MAP_JIT` execution loops and signal fault handlers; additionally, Swift cannot target freestanding `arm64-unknown-linux`/`wine` Unix `.so` environments cleanly without runtime bloat.

## 7. Consequences and Trade-Offs

- **Positive Consequences:** One compiler toolchain (`Apple Clang` + `LLVM`) compiles both native macOS binaries and `arm64ec` Wine components cleanly, shares exact header definitions (`CPUState`, `KUSER_SHARED_DATA`, syscall tables) across components, and enables native C++20 compiler passes with direct `Itanium C++ ABI` exception bridging (`EXP-016`).
- **Negative Consequences & Costs:** C++20 lacks Rust's compile-time spatial/temporal safety outside the JIT emitter, requiring mandatory `-fsanitize=address,undefined` coverage across the `core/` IR, decoder, Mach-O parser, and Tier-0 interpreter during CI testing (disabling sanitizers only for `MAP_JIT` execution and benchmark builds).

## 8. Risks and Reversal Triggers

- If `core/` compiler components experience recurring memory-safety defects not caught by `-fsanitize=address,undefined` fuzzing (`libFuzzer` on Mach-O/PE loaders and x86 instruction decoder) during Phase 1A, introduce Rust selectively strictly for pure untrusted file parsers (Mach-O/PE container readers) behind a C ABI while preserving C++20 for JIT emission and signal dispatch.
- If `libclang` SDK parsing fails to resolve macros or bitfield structs in newer macOS SDK headers, fall back selectively to curated override definitions checked by `_Static_assert(sizeof(...))` dual-arch compile probes (`EXP-012` style).
