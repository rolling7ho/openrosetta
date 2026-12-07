# ADR-004: Personality B (Windows PE / Native `arm64` Wine `../winecx`, `xtajit64`, `gmacmetal`, and `KosmicKrisp`)

- **ADR ID:** `ADR-004`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ1`, `RQ4`, `RQ5`
- **Supporting Experiments:** [`EXP-001`](../experiments/EXP-001-g32-base.md), [`EXP-003`](../experiments/EXP-003-map-jit-aot.md), [`EXP-005`](../experiments/EXP-005-metal-g32.md), [`EXP-006`](../experiments/EXP-006-x18-survival.md), [`EXP-008`](../experiments/EXP-008-wine-arm64-bringup.md), [`EXP-009`](../experiments/EXP-009-wow64-boundaries.md), [`EXP-010`](../experiments/EXP-010-graphics-toolchain.md)

---

## 1. Context and Problem Statement

Running 32-bit and 64-bit Windows DirectX/Vulkan games inside `../gmac` without Rosetta 2 and without Apple's restricted `com.apple.developer.cross-architecture-support` entitlement requires running a native `arm64`/`arm64ec` Wine host (`../winecx`) coupled to OpenRosetta's translator via `xtajit64.dll` (64-bit) and `xtajit.dll` (32-bit WoW64) plus native `arm64`/`arm64ec` Metal graphics drivers (`../dxmt` and `KosmicKrisp`). Stage P1 and Stage P2 uncovered four critical technical defects in the current `../winecx` (`origin/arm64-1117`, Wine 11.17) and `../dxmt` (`teardown`) stacks that must be engineered away:

1. **Entitlement Dependence & Boot Aborts (`EXP-008`):** `free_pagezero()` fails without `cross-architecture-support`, causing `virtual_alloc_first_teb()` to abort immediately at `0x7ffe0000` (`exit(1)`), followed by `limit_2g - 1` `teb_block` failure and non-`MAP_JIT` `mprotect(RW -> RX)` termination under Hardened Runtime (`EXP-003`).
2. **Fatal `x18` TEB Invalidation (`EXP-006`, `EXP-008`):** `../winecx` pins `NtCurrentTeb()` to `x18` (`include/winnt.h:2600`, `26` Unix sites in `signal_arm64.c`/`thread.c`, `11` PE sites), which XNU zeroes asynchronously during thread preemption (`36,550` events in 2s) and before signal delivery on unentitled macOS 27.2.1.
3. **32-Bit WoW64 Vulkan Pointer Truncation & `G32_BASE` Boundaries (`EXP-009`, `EXP-005`):** `winevulkan` `thunk32_vkMapMemory`/`thunk32_vkMapMemory2` truncate `[MTLBuffer contents]` via `PtrToUlong`, while `dxmt` `winemetal_unix.c` expects 64-bit pointers unless offset by `G32_BASE`.
4. **Graphics Toolchain Gaps (`EXP-010`):** Local host lacks `llvm-mingw` (`arm64ec`) and `arm64` LLVM 15.0.7 (`llvm-darwin` is `x86_64`-only), and `../dxmt/src/winemetal/wineunixlib.h` omits the `__arm64ec__` `__wine_unix_call_arm64ec` wrapper.

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Unentitled Execution & Crash Freedom** | Zero dependence on `cross-architecture-support`, zero `x18`-induced `SIGSEGV`, and deterministic bootstrap before `kernel32.dll`. |
| 2 | **Native `arm64` Graphics Parity** | Support both DX11/DX12 (`DXMT` / `gmacmetal` `arm64ec`) and Vulkan 1.4 (`KosmicKrisp` + `vkd3d-proton`/`DXVK`), including zero-copy `G32_BASE` buffers (`EXP-005`). |
| 3 | **Maintainable Wine Fork Delta** | Minimal clean patchset rebased over upstream Wine 11.23+ macOS `arm64` support plus preserved Gmac gaming patches. |

## 3. Quantitative Evidence Summary

- [`EXP-006`](../experiments/EXP-006-x18-survival.md): `275,923` (`adhoc`) and `266,299` (`hr-jit`) `x18` zeroings over 10s (`565`/`568` on signal entry).
- [`EXP-008`](../experiments/EXP-008-wine-arm64-bringup.md): `origin/arm64-1117` contains only 8 commits (`210+`/`8-` lines) over `origin/wine1117`; `origin/d3dmetal-errno` holds 22 Gmac patches (`cea5139d`, MetalFX, DPI, CapsLock, Steam Dock); `load_builtin_unixlib()` is ready inside `xtajit64!ProcessInit()` prior to `kernel32.dll`, while `libs/winecrt0/unix_lib.c:67` ignores its `name` argument when calling `get_dispatcher("__wine_unix_call_dispatcher_arm64ec")`.
- [`EXP-009`](../experiments/EXP-009-wow64-boundaries.md): Audited all 5 WoW64 crossing categories (`wow64`: `55` `ULongToPtr`/`62` `PtrToUlong`, `wow64win`: `23` callback thunks, `ntdll`: `51` `PEB32`/`TEB32` refs, `dxmt`: `151` WoW64 Unix slots + `BufferAllocationFlag::CpuPlaced`, `winevulkan`: `432` `thunk32_*` functions, `268` `VkAllocationCallbacks` `NULL` refs, and `thunk32_vkMapMemory` `PtrToUlong` bug).
- [`EXP-010`](../experiments/EXP-010-graphics-toolchain.md): `dxmt/toolchains/llvm-darwin` (`libLLVMCore.a`, `llvm-tblgen`) and `libMoltenVK.dylib` are `x86_64`-only; Metal cryptex `metal 32023.922` (`air64`) works directly via `xcrun -sdk macosx metal`; `kosmickrisp/build.sh` builds Mesa Vulkan 1.4 (`fillModeNonSolid` + `host_page_size()` patched) once `CMAKE_OSX_ARCHITECTURES` switches from `x86_64` to `arm64`.

## 4. Decision

1. **`../winecx` Rebase and Unentitled Patch Architecture:**
   - Rebase `../winecx` onto upstream Wine `11.23+` macOS `arm64`, preserving the 22 Gmac gaming commits (`origin/d3dmetal-errno`) and the compatible subset of the 8 `origin/arm64-1117` commits (`winemac.drv` D3DMetal/Metal present hooks and `ntoskrnl` plain-heap fallback).
   - Apply four mandatory OpenRosetta patches inside `../winecx`:
     1. **Remove `__PAGEZERO` Entitlement Coupling (`ADR-001`):** Delete fatal abort behavior from `free_pagezero()` (`82b2ee54`), allocate `user_shared_data` in high 64-bit host space (and inside `G32_BASE + 0x7ffe0000` for 32-bit processes), and remove `limit_2g - 1` from `virtual_alloc_first_teb()` (`virtual.c:4139`).
     2. **Move `TEB` Addressing Off `x18` (`EXP-006` Mandatory Gate):** Patch `include/winnt.h:2599-2604` (`NtCurrentTeb()`), `dlls/ntdll/signal_arm64.c`, `dlls/ntdll/signal_arm64ec.c` (`arm64x_check_call`), and `dlls/ntdll/unix/signal_arm64.c` so Darwin `arm64`/`arm64ec` Wine resolves `NtCurrentTeb()` from a fast XNU-safe per-thread storage slot (`_pthread_getspecific_direct` / Darwin `TPIDRRO_EL0` TLS key reserved at process init or reserved platform-safe GPR inside controlled Wine assembly transitions) instead of hardware `x18` (while caching `TEB*` inside `CPUState` `x28` for zero-lookup access inside translated `x86`/`x86_64` code).
     3. **Fix `winecrt0` and `MAP_JIT` Protection:** Patch `libs/winecrt0/unix_lib.c:67` to resolve `name` (`"__wine_unix_call_dispatcher_arm64ec"`) rather than hardcoded `"__wine_unix_call_dispatcher"`, and remove `eb6cb20f`'s non-`MAP_JIT` `mprotect(RW -> RX)` fault handler for OpenRosetta's `MAP_JIT` code arenas (`ADR-003`).
     4. **WoW64 `G32_BASE` Bridge (`EXP-009`):** Update `dlls/wow64/`, `dlls/wow64win/`, `dlls/ntdll/` (`PEB32`/`TEB32`), and `dlls/winevulkan/vulkan_thunks.c` (`thunk32_vkMapMemory` / `thunk32_vkMapMemory2`) to add/subtract `G32_BASE` on 32-bit pointers and invoke `mach_vm_remap` (`EXP-005` Path A) on returned Vulkan mappings.
2. **Thin PE -> Native Unix-Library Contract (`xtajit64.dll` and `xtajit.dll`):**
   - `openrosetta/personality-wine/` builds two minimal PE wrappers (`xtajit64.dll` for `arm64ec` importing only `ntdll`, `-nodefaultlibs`; and `xtajit.dll` for `i386`/WoW64 `BTCpu*`) plus the native `arm64` Mach-O shared library `libopenrosetta_wine.so`.
   - Inside `ProcessInit()`, `xtajit64.dll` invokes `NtQueryVirtualMemory(NtCurrentProcess(), &__ImageBase, MemoryWineLoadUnixLib, ...)` directly (`EXP-008`), loading `libopenrosetta_wine.so` prior to `kernel32.dll`, binding `BeginSimulation`, `DispatchJump`, `RetToEntryThunk`, `ExitToX64`, `ResetToConsistentState`, `NotifyMemory*`, and forwarding translated execution into OpenRosetta's `ADR-003` engine (`x28 = CPUState*`, never `x18`).
3. **Dual-Lane Native `arm64` Graphics Stack (`EXP-010` Gate Resolution):**
   - **Immediate Prototype Graphics Lane:** Build `arm64ec` DX11 (`../dxmt` with `-Denable_d3d12=false`) paired with native `arm64` `KosmicKrisp` Vulkan 1.4 (`../gmac/runtime/runtime-up/runtime/kosmickrisp/build.sh` retargeted from `x86_64` to `arm64`) driving native `vkd3d-proton` (DX12) and `DXVK`, plus native `arm64` `MoltenVK` compatibility fallback.
   - **Primary Integrated DX11+DX12 Lane:** Provision `llvm-mingw` (`arm64ec`) + compile `arm64-apple-darwin` LLVM 15.0.7 (`build-llvm15.sh`), add `__arm64ec__` `__wine_unix_call_arm64ec` dispatch support to `../dxmt/src/winemetal/wineunixlib.h`, add `G32_BASE` WoW64 pointer translation in `../dxmt/src/winemetal/unix/winemetal_unix.c` (`CpuPlaced` + batch pointers, `EXP-005` Path B), and validate full `arm64ec` `gmacmetal` (`-Denable_d3d12=true -Dwinemetal_name=gmacmetal`).

## 5. Options Evaluated

| Option | C1: Unentitled Crash Freedom | C2: Native `arm64` Graphics | C3: Wine Fork Maintainability | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** Native `arm64`/`arm64ec` `../winecx` (rebased `11.23+`, TEB off `x18`, `G32_BASE`, `MAP_JIT`) + thin `xtajit64.dll` -> `.so` + `DXMT` + `KosmicKrisp` (`arm64`) | `0` `x18` crashes (`EXP-006` resolved), `0` `__PAGEZERO` aborts, `0` Hardened Runtime `SIGKILL`s | Full native Metal DX11 (`DXMT`), DX12 (`gmacmetal` + `vkd3d-proton` over Vulkan 1.4), and `G32_BASE` zero-copy | Reuses upstream Wine `arm64ec`/`wow64` infrastructure with clean localized macOS patches | **Selected** |
| **Option B:** Keep `TEB` in `x18` and re-restore `x18` on traps/wrappers | **Broken** (`36,550` asynchronous kernel `x18` zeroings in 2s with zero signals in `EXP-006`) | Same | Fewer Wine diffs, physically fails unentitled XNU | **Rejected** |
| **Option C:** Run whole `x86_64` Wine host under Personality A without native `arm64` `../winecx` | Avoids `arm64ec` toolchain temporarily | Runs `winemac.drv`, `ntdll.so`, `D3DMetal`/`winemetal.so`, and audio/video through translation + framework thunks on every Metal draw call | Secondary diagnostic mode only (`CHARTER.md` §2), higher CPU draw-call overhead than native `arm64ec` | **Rejected (Retained Strictly as Secondary Diagnostic)** |
| **Option D:** Rely solely on `MoltenVK` instead of `KosmicKrisp` for Vulkan/DX12 | Same | `MoltenVK` lacks Vulkan 1.3/1.4 features needed by DXVK 2.x/3.x and `vkd3d-proton` (`kosmickrisp.md`) | Same | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Retaining `x18` TEB Pinning (Option B):** `EXP-006` demonstrated `266,299` `hr-jit` loop zeroings over 10 seconds inside pure assembly with no C calls and `36,550` zeroings over 2 seconds with signals disabled. Hardware `x18` is asynchronously destroyed by XNU preemption on unentitled macOS 27.2.1; restoring `x18` at syscall boundaries cannot protect user-space PE instructions between preemptions.
- **Full `x86_64` Wine Under Personality A as Primary Gaming Lane (Option C):** Translating host `winemac.drv`, `winemetal.so`, `CoreAudio`, `libvulkan`, and shader compilers adds unnecessary translation and ABI thunking tax on every frame compared to native `arm64` Unix `.so` execution + `arm64ec` Wine DLLs, where only guest x86 game code translates. It remains valid strictly as a diagnostic cross-check (`EXP-015`).
- **`MoltenVK`-Only Vulkan (Option D):** Documented directly in `../gmac/runtime/runtime-up/docs/kosmickrisp.md:7-10`; MoltenVK freezes DXVK at 1.10.x and blocks modern Vulkan/DX12 feature sets that KosmicKrisp Vulkan 1.4 exposes cleanly over Metal.

## 7. Consequences and Trade-Offs

- **Positive Consequences:** Native `arm64` execution of Wine drivers, `winemac.drv`, `winemetal.so`/`gmacmetal`, and `KosmicKrisp` keeps `100%` of Metal command encoding, audio, and OS I/O native while OpenRosetta translates only Windows game code; resolves `EXP-006`, `EXP-008`, and `EXP-009` blockers cleanly.
- **Negative Consequences & Costs:** Moving `NtCurrentTeb()` off `x18` requires recompiling `../winecx` PE DLLs (`-D__WINE_TEB_TLS` / custom `include/winnt.h`) using `llvm-mingw`, adding a prerequisite build toolchain setup (`EXP-008`, `EXP-010`) before live Personality B execution.

## 8. Risks and Reversal Triggers

- If TLS-slot `NtCurrentTeb()` lookup latency inside `arm64` Wine DLLs measurably bottlenecks hot Win32 paths, test XNU `TPIDRRO_EL0` offset availability or dedicate callee-saved register `x23` across Wine `arm64` builds (`-ffixed-x23`) and re-benchmark (`EXP-006` style).
- If `gmacmetal` (`enable_d3d12=true`) encounters `arm64ec` C++20 compiler bugs under `llvm-mingw`, proceed with immediate prototype validation using `KosmicKrisp` (`arm64`) + `vkd3d-proton` (`EXP-010` Gate Rule) while isolating the DX12 `gmacmetal` compiler issue.
