# ADR-001: Entitlement-Free Memory Model (`G32_BASE`, `KUSER_SHARED_DATA`, GPU Aliasing, and Darwin Commpage)

- **ADR ID:** `ADR-001`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ1`, `RQ7`
- **Supporting Experiments:** [`EXP-001`](../experiments/EXP-001-g32-base.md), [`EXP-002`](../experiments/EXP-002-fault-interception.md), [`EXP-005`](../experiments/EXP-005-metal-g32.md), [`EXP-008`](../experiments/EXP-008-wine-arm64-bringup.md), [`EXP-009`](../experiments/EXP-009-wow64-boundaries.md), [`EXP-012`](../experiments/EXP-012-macho-loader-syscall.md)

---

## 1. Context and Problem Statement

Unentitled native `arm64` processes on macOS 27.2.1 lack `com.apple.developer.cross-architecture-support`, so XNU permanently enforces two low-memory constraints (`EXP-001`, `EXP-008`, `EXP-012`):

1. A mandatory `4 GiB` hard `__PAGEZERO` (`0x0000_0000` to `0xFFFF_FFFF`) cannot be deallocated by user space (`free_pagezero` fails in `EXP-008`), blocking Windows `KUSER_SHARED_DATA` (`0x7ffe0000`), `../winecx` `teb_block` below `2 GiB`, and 32-bit Windows WoW64 virtual addresses.
2. On Darwin `x86_64`, guest code reads clock and CPU metadata from the system commpage at `0x00007fffffe00000`, which lies above the user virtual address ceiling on native `arm64` XNU (`mach_vm_allocate` returns `KERN_INVALID_ADDRESS = 1`, `mmap` returns `ENOMEM = 12` in `EXP-012`).
3. Furthermore, 32-bit DirectX (`DXMT` / `gmacmetal`) and Vulkan (`KosmicKrisp` / `MoltenVK` via `winevulkan`) drivers allocate shared `MTLBuffer` storage above `4 GiB` (`EXP-005`, `EXP-009`), where `PtrToUlong` in `thunk32_vkMapMemory` truncates `> 4 GiB` host pointers unless aliased into a 32-bit-addressable window.

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Unentitled Address Integrity** | Zero dependence on `com.apple.developer.cross-architecture-support`, zero low-memory collisions across `100+` launches (`d_phys = 0` on reservation), and zero pointer truncation across 32-bit WoW64 and GPU mappings. |
| 2 | **Memory-Access Throughput** | Avoid software page-table walks on 32-bit memory accesses (`1` native `arm64` `[X_BASE, W_EA, UXTW]` instruction per guest access) and avoid staging `memcpy` on CPU/GPU `Map()`. |
| 3 | **Fault & Page-Size Semantics** | Preserve deterministic `__PAGEZERO` (`0x7ffe0000`) and commpage (`0x7fffffe00000`) compatibility on `16,384`-byte host pages without degrading hot polling loops via `~1.88 us` kernel signal traps. |

## 3. Quantitative Evidence Summary

- [`EXP-001`](../experiments/EXP-001-g32-base.md): `mach_vm_map` reliably reserved `4 GiB + 64 KiB` (`4,295,032,832` bytes) aligned to `4 GiB` at `0x7000000000` across `200/200` launches (`100` ad-hoc and `100` Hardened Runtime `allow-jit`) with `d_phys = 0` on reservation. File-backed `MAP_FIXED` succeeded with `PROT_READ` (`err = 0`), whereas `PROT_READ | PROT_EXEC` on unsigned temp files failed (`err = 1`). `[X_BASE, W_EA, UXTW]` loads/stores and `(ptr >> 32) == (G32_BASE >> 32)` succeeded, while null (`0x7000000000`) and top (`0x7100000000`) 64 KiB guards delivered `SIGBUS`.
- [`EXP-002`](../experiments/EXP-002-fault-interception.md): `__PAGEZERO` reads at `0x7ffe0000` delivered deterministic `SIGSEGV` (`si_code = 2`, `esr = 0x92000006`) at `p50 = 1892.771 ns` (ad-hoc) and `1881.709 ns` (Hardened Runtime `allow-jit`).
- [`EXP-005`](../experiments/EXP-005-metal-g32.md): Both Path A (`mach_vm_remap(..., copy = FALSE)` aliasing `[MTLBuffer contents]` into `G32_BASE + 0x10000000`) and Path B (`newBufferWithBytesNoCopy:` wrapping `mmap` at `G32_BASE + 0x20000000`) achieved GPU `inc_u32` compute coherence with `0 / 262,144` mismatches under both `adhoc` and `hr-jit`.
- [`EXP-007`](../experiments/EXP-007-pe-telemetry.md): `Wine/x64/ntdll.dll` contained `265` literal `0x7ffe0308` (`KUSER_SHARED_DATA.SystemCall`) plus `0x7ffe1000` thunk references.
- [`EXP-008`](../experiments/EXP-008-wine-arm64-bringup.md) & [`EXP-009`](../experiments/EXP-009-wow64-boundaries.md): `winecx/dlls/ntdll/unix/virtual.c` aborts immediately at `virtual_alloc_first_teb()` (`user_shared_data` at `0x7ffe0000`, line 4131) and passes `limit_2g - 1` for `teb_block` (line 4139). `thunk32_vkMapMemory` and `thunk32_vkMapMemory2` truncate `ppData_host` via `PtrToUlong` (`vulkan_thunks.c:69431, 69466`), while DXMT uses `BufferAllocationFlag::CpuPlaced` for `i386` buffers (`d3d11_buffer.cpp:102`).
- [`EXP-012`](../experiments/EXP-012-macho-loader-syscall.md): `0x00007fffffe0001e` commpage loads raise `SIGSEGV` (`esr = 0x92000005`), returning emulated version `14` matching Rosetta 2.

## 4. Decision

OpenRosetta (`core/`, `personality-macos/`, `personality-wine/`) and unentitled `../winecx` / `../dxmt` adopt a **Zero-Entitlement Segregated Memory Architecture**:

1. **32-Bit Windows WoW64 Window (`G32_BASE`):**
   - On initialization of any WoW64-capable process (in `ntdll` `virtual_init` / OpenRosetta runtime), call `mach_vm_map(..., size = 0x100010000ULL, mask = 0xFFFFFFFFULL, VM_FLAGS_ANYWHERE, ..., cur = VM_PROT_NONE, max = VM_PROT_ALL)` to reserve `4 GiB + 64 KiB` aligned to `4 GiB` (`0x7000000000` on macOS 27.2.1), leaving `[G32_BASE, G32_BASE + 0x10000)` and `[G32_BASE + 0x100000000, G32_BASE + 0x100010000)` permanently `VM_PROT_NONE` as null and upper overflow guards.
   - Pin dedicated host register `x26 = G32_BASE` during all 32-bit guest execution (`ADR-003`). Every 32-bit guest effective address `W_EA` lowers directly to a single `arm64` scaled/unsigned-extend access `[x26, W_EA, UXTW]`.
   - File-backed Windows PE mappings (`NtMapViewOfSection`) map sections via `mmap(..., MAP_FIXED)` with host permissions capped at `PROT_READ` or `PROT_READ | PROT_WRITE`; virtual guest `PAGE_EXECUTE_*` permissions are tracked in software (`vprot`), while translated `arm64` code executes strictly inside `MAP_JIT` arenas (`ADR-003`).
   - Host `16 KiB` pages subdivide into four software `4 KiB` virtual page descriptors (`vprot` array) to preserve Windows 4 KiB page semantics where guest `VirtualProtect` protection sub-pages differ (falling back to software access checks on mixed sub-protection `16 KiB` pages).
2. **`KUSER_SHARED_DATA` (`0x7ffe0000`) Two-Tier Virtualization:**
   - **Wine Runtime Allocation (`../winecx`):** Relocate Wine's Unix `struct _KUSER_SHARED_DATA *user_shared_data` backing allocation out of `__PAGEZERO` into high 64-bit host space (and inside `G32_BASE + 0x7ffe0000` for 32-bit WoW64 guests), and remove `limit_2g - 1` from `virtual_alloc_first_teb()` `teb_block` allocation (`virtual.c:4139`) while placing `TEB32`/`PEB32` inside `G32_BASE`.
   - **Static IR Rewriting (Tier 1/2 JIT & AOT):** When decoding constant/literal displacements matching `[0x7ffe0000, 0x7ffe1000)`, rewrite the effective address in IR directly to `host_kuser_shared_data + offset` (`0` fault overhead).
   - **Fault Fallback + Dynamic Callsite Patching:** Register a POSIX `sigaction(SIGSEGV, SA_SIGINFO | SA_ONSTACK)` handler checking `si_addr` against `[0x7ffe0000, 0x7ffe1000)`. On fault, emulate the load from `uc_mcontext->__es.__esr` (`EXP-002`) into the destination GPR, advance `pc += 4`, increment a per-callsite fault counter, and patch hot indirect polling callsites (`faults >= 8`) in the `MAP_JIT` block to test `(ea & ~0xFFF) == 0x7ffe0000` inline without trapping kernel signals.
3. **Dual-Path Zero-Copy Metal and Vulkan Mapping Inside `G32_BASE`:**
   - **Path A (`winevulkan` `thunk32_vkMapMemory` / `thunk32_vkMapMemory2`):** Intercept returned 64-bit `ppData_host` pointers in `../winecx/dlls/winevulkan/`. Align the enclosing host region to `16 KiB` boundaries (`page_base = trunc_16k(ppData_host)`), allocate an unused `16 KiB`-aligned range inside `[G32_BASE, G32_BASE + 4 GiB)`, call `mach_vm_remap(..., copy = FALSE)` (`EXP-005` Path A), cache the mapping keyed by `VkDeviceMemory`, and return `(uint32_t)((alias_base + (ppData_host - page_base)) - G32_BASE)` (fixing `EXP-009`'s `PtrToUlong` truncation hazard). Unmap aliases cleanly on `vkUnmapMemory` / `vkFreeMemory`.
   - **Path B (`dxmt` / `gmacmetal` `BufferAllocationFlag::CpuPlaced`):** For `i386` mappable buffers (`d3d11_buffer.cpp:102`, `d3d11_texture_dynamic.cpp:134`), `wsi::aligned_malloc` allocates inside `G32_BASE`, and `../dxmt/src/winemetal/unix/winemetal_unix.c` adds `G32_BASE` to incoming `< 4 GiB` `WMTMemoryPointer` (`info->memory.ptr`, `data.ptr`, batch pointer arrays), passing the aliased host pointer directly to `[device newBufferWithBytesNoCopy:...]` (`EXP-005` Path B). Non-`CpuPlaced` allocations above `4 GiB` invoke `mach_vm_remap(..., copy = FALSE)` when mappable or fall back to `_MTLBuffer_updateContents` (`high_part != 0`).
4. **64-Bit Guest Memory and Personality A Darwin Commpage (`0x00007fffffe00000`):**
   - For native 64-bit Windows PE (`IMAGE_FILE_LARGE_ADDRESS_AWARE` default on Wine 64-bit) and `x86_64` macOS Mach-O binaries, guest pointers outside `__PAGEZERO` execute directly in host `64-bit` VA space without `G32_BASE` offset math. Any optional `x86_64` low-4 GiB allocation hint (`MAP_32BIT` or `NtAllocateVirtualMemory` `ZeroBits != 0`) uses an internal `G32_BASE` reservation or low-4 GiB software alias (`EXP-001` infrastructure) only if explicitly requested by legacy callers.
   - Maintain a page-aligned software commpage buffer (`version = 14`, `sysctl`-seeded CPU capabilities, Mach timebase numer/denom) for Personality A (`EXP-012`). Constant IR loads in `[0x00007fffffe00000, 0x00007fffffe02000)` rewrite directly to `host_commpage_base + offset`, with POSIX `SIGSEGV` (`esr = 0x92000005`) emulation catching indirect pointer reads (`1.88 us` fallback).

## 5. Options Evaluated

| Option | C1: Unentitled Integrity | C2: Throughput | C3: Fault & Page Semantics | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** `G32_BASE` (`x26` + `UXTW`), two-tier `0x7ffe0000` rewrite+fault, `mach_vm_remap` + `newBufferWithBytesNoCopy:` GPU zero-copy, software commpage | `200/200` launches, `0` initial RSS, `0` pointer truncation | `1` insn per 32-bit memop (`[x26, W_EA, UXTW]`), `0` GPU copies | Direct rewrite = `0 ns`; indirect fallback `~1.88 us` + JIT patch | **Selected** |
| **Option B:** Segmented software page table on every 32-bit memory access | Entitlement-free, arbitrary VA mapping | Adds 3 to 5 table-walk insns + shift/mask on every guest load/store | Avoids `4 GiB` reservation | **Rejected** |
| **Option C:** Host staging `memcpy` buffers for 32-bit `vkMapMemory` and `DXMT` `Map()` | Fits inside `G32_BASE` | Allocates duplicate RAM + full `memcpy` on every `Unmap`/draw boundary | Diverges from Vulkan/D3D12 coherent persistent map semantics | **Rejected** |
| **Option D:** Mach `task_set_exception_ports` (`EXC_BAD_ACCESS`) primary fault handler instead of POSIX `sigaction` | Same XNU exception source | Higher Mach IPC thread-handoff latency | Conflicts with `../winecx` `signal_arm64.c` POSIX `sigaction` | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Segmented Software Page Tables (Option B):** Unnecessary when `EXP-001` proves `mach_vm_map` deterministically reserves `4 GiB + 64 KiB` aligned at `4 GiB` (`200/200` runs, `0` physical pages committed upfront). Adding software TLB lookups to every 32-bit memory instruction would degrade 32-bit game throughput significantly relative to single-instruction `[x26, W_EA, UXTW]` addressing.
- **Staging `memcpy` Buffers for 32-Bit GPU Maps (Option C):** Rejected because `EXP-005` verified zero-copy `0 / 262,144` mismatch coherence via both `mach_vm_remap` (Path A) and `newBufferWithBytesNoCopy:` (Path B). Staging buffers break persistent `VK_MEMORY_PROPERTY_HOST_COHERENT_BIT` / DX12 coherent writes during concurrent GPU execution and waste memory bandwidth.
- **Mach `EXC_BAD_ACCESS` Primary Handler (Option D):** `EXP-002` and `EXP-012` confirmed POSIX `sigaction` preserves `si_addr` (`0x7ffe0000`, `0x7fffffe0001e`), exact `arm64` `esr` syndrome (`0x92000006` / `0x92000005` / `0x92000047`), writable `uc_mcontext->__ss.__x[0..28]`, and clean `pc += 4` resume, integrating natively with `../winecx/dlls/ntdll/unix/signal_arm64.c` without dedicated Mach exception server threads.
- **Trap-Only `0x7ffe0000` Handling Without IR Rewrite/Callsite Patching:** At `p50 = 1882–1893 ns/fault` (`EXP-002`), `1,000,000` tight spin-wait reads of `InterruptTime` (`0x7ffe0008`) would consume `~1.88 s`, making IR rewriting plus dynamic callsite patching mandatory for spin-wait timer loops.

## 7. Consequences and Trade-Offs

- **Positive Consequences:** Reserving `4 GiB + 64 KiB` gives hardware-speed `[x26, W_EA, UXTW]` guest addressing, catches null/4 GiB wrap-around accesses via `VM_PROT_NONE` guards, eliminates `winevulkan` `PtrToUlong` pointer truncation (`EXP-009`), and enables zero-copy `Map()`/`vkMapMemory` across DXMT and KosmicKrisp.
- **Negative Consequences & Costs:** Register `x26` is reserved exclusively as `G32_BASE` while executing 32-bit guest blocks (releasing `x26` back to general register allocation in 64-bit mode). Virtual memory reservation consumes `4 GiB` of virtual address space per 32-bit guest process (verified `0` bytes physical footprint overhead in `EXP-001`). Sub-page `4 KiB` vs `16 KiB` protection differences within one host page require software read/write/exec checks in JIT blocks on affected mixed-protection `16 KiB` pages.

## 8. Risks and Reversal Triggers

- If a future macOS XNU security update disables `mach_vm_remap(..., copy = FALSE)` across Metal `IOAccelerator` VM objects, revert Path A Vulkan `vkMapMemory` cleanly to Path B (`VK_EXT_external_memory_host` wrapping `G32_BASE` allocations) or coherent staging buffers without changing `G32_BASE` CPU addressing.
- If a target application allocates above `0x8000_0000` (`LARGEADDRESSAWARE` 32-bit `3 GiB`/`4 GiB`), verify `top_guard` at `G32_BASE + 0x1_0000_0000` catches boundary crossings identically (`EXP-001` already tested `0xFFFF_C000` and `0x1_0000_0000`). If any future macOS version rejects `4 GiB`-aligned reservations (`mach_vm_map` `mask = 0xFFFFFFFFULL`), pivot WoW64 addressing to Option B (`software TLB`).
