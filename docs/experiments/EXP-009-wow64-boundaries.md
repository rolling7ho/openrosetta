# EXP-009: WoW64 and Graphics 32-Bit Pointer Boundary Category Audit

- **Experiment ID:** `EXP-009`
- **Stage and Spike:** Stage P2 (`P2.3`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ1`, `RQ4` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/p2-workload/exp009_wow64_audit.py`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Which boundary categories between 32-bit guest code and 64-bit Wine/graphics Unix libraries pass 32-bit pointers or raw host pointers, and do any untranslatable shared-memory callbacks break `G32_BASE` windowing?
- **Hypothesis (`H1`, `H4`):** All five WoW64 and graphics crossing categories (`wow64`, `wow64win`, `ntdll` `PEB32`/`TEB32`, `dxmt` `winemetal`, and `winevulkan`) pass pointers exclusively across explicit thunk or Unix-call boundaries without untranslatable raw host callbacks, and every 64-bit host memory exposure (such as `[MTLBuffer contents]` and `vkMapMemory`) can be bridged deterministically into `G32_BASE` (`EXP-001` and `EXP-005`).
- **Objective Pass Criteria:**
  1. Enumerate and quantify all five crossing categories across `../winecx` (`origin/arm64-1117`) and `../dxmt` (`teardown`).
  2. Identify every boundary where 64-bit pointers enter 32-bit guest memory (`vkMapMemory`, `MTLDevice_newBuffer`) or 32-bit pointers cross into 64-bit Unix code (`WMTMemoryPointer`, `NtAllocateVirtualMemory`).
  3. Confirm zero categories expose raw 64-bit host function callbacks directly to 32-bit guest execution without an interceptable thunk boundary.
- **Objective Fail / Pivot Criteria:** Mark `Refuted` if any required Win32, DXMT, or Vulkan 32-bit subsystem embeds raw 64-bit host pointers or host callback pointers directly in shared guest memory without an interceptable thunk.

## 2. Environment Manifest

```text
sw_vers:
ProductName:		macOS
ProductVersion:		27.2.1
BuildVersion:		26B131

uname -a:
Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64

cpu / cores / mem / pagesize:
Apple M4 Pro
hw.ncpu: 12 (8 performance, 4 efficiency)
hw.memsize: 25769803776 (24 GiB)
hw.pagesize: 16384
hw.cachelinesize: 128

clang --version: Apple clang version 21.0.0 (clang-2100.4.1.1)
pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp009_wow64_audit.py`](../../feasibility/p2-workload/exp009_wow64_audit.py) automates source-level inspection and regex quantification across `../winecx` (`origin/arm64-1117`: `dlls/wow64/`, `dlls/wow64win/`, `dlls/ntdll/`, `dlls/winevulkan/`) and `../dxmt` (`teardown`: `src/winemetal/winemetal.h`, `src/winemetal/unix/winemetal_unix.c`, `src/d3d11/d3d11_buffer.cpp`).
- **Control Baseline:** Direct file and line inspection of `vkMapMemory`, `VkAllocationCallbacks`, `WMTBufferInfo`, `user_callbacks`, and `virtual.c` address bounds (`highest_user_address`) against the `G32_BASE` window (`0x7000000000`) and `mach_vm_remap` / `newBufferWithBytesNoCopy:` primitives verified in `EXP-001` and `EXP-005`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta
python3 feasibility/p2-workload/exp009_wow64_audit.py
```

## 5. Raw Measurements

### 5.1 Quantitative Audit Across the Five Boundary Categories

| Category | Module Scope | Thunk / Callback / Slot Surface | `ULongToPtr` / `UlongToPtr` Sites | `PtrToUlong` / `PtrToUint` Sites | Key Boundary Primitive |
|---|---|---|---:|---:|---|
| 1. `wow64` Core Syscalls | `../winecx/dlls/wow64/` (12 files) | `ALL_SYSCALLS32` + `BTCpu*` | 55 | 62 | `highest_user_address` (`26` checks in `wow64/`) |
| 2. `wow64win` GUI / GDI | `../winecx/dlls/wow64win/` (6 files) | `23` callback thunks (`user_callbacks`) | 108 | 38 | `NtCurrentTeb()->Peb->KernelCallbackTable` (`syscall.c:75`) |
| 3. `ntdll` Process Structures | `../winecx/dlls/ntdll/` | `51` `PEB32`/`TEB32`/`WowTebOffset` refs | 56 | 59 | `virtual_alloc_first_teb` / `teb_offset` (`virtual.c:4067`) |
| 4. DXMT `winemetal` | `../dxmt/src/winemetal/` | `151` WoW64 Unix slots (`150` non-NULL) | `86` `WMTMemoryPointer` uses | `308` `obj_handle_t` uses | `BufferAllocationFlag::CpuPlaced` (`d3d11_buffer.cpp:102`) |
| 5. `winevulkan` | `../winecx/dlls/winevulkan/` | `432` `thunk32_*` functions (`6` `vkMapMemory` refs) | 2,145 | 36 | `thunk32_vkMapMemory` (`vulkan_thunks.c:69430-69431`), `268` `VkAllocationCallbacks` refs (`NULL` in WoW64) |

Full structured counts are stored in [`feasibility/p2-workload/data/exp009_wow64_audit.json`](../../feasibility/p2-workload/data/exp009_wow64_audit.json).

### 5.2 Category-by-Category Technical Findings

1. **`wow64` Core (`../winecx/dlls/wow64/`):**
   - `dlls/wow64/wow64_private.h:83-85` funnels all 32-bit syscall arguments through explicit `get_ulong`, `get_handle`, and `get_ptr` (`ULongToPtr`) helpers.
   - `dlls/wow64/virtual.c:118-119,157-158` clamps all virtual allocations and queries against `highest_user_address` (`26` sites across `dlls/wow64/`). When 32-bit code executes inside a non-zero `G32_BASE` (`0x7000000000`) window, `get_ptr` and `virtual.c` return values require uniform `G32_BASE` translation (`ea32 <-> G32_BASE + ea32`) at the `wow64` syscall and `NtMapViewOfSection` boundary.
2. **`wow64win` User/GDI (`../winecx/dlls/wow64win/`):**
   - `dlls/wow64win/syscall.c:75` installs `user_callbacks` (`dlls/wow64win/user.c:1518`) in `NtCurrentTeb()->Peb->KernelCallbackTable`, marshaling `MSG32`, `MENUINFO32`, `WNDPROC` messages, and `WPARAM`/`LPARAM` payloads across `23` `dispatch_callback` / `user_callbacks` thunks with zero direct host function pointers exposed to 32-bit code.
3. **`ntdll` `PEB32`/`TEB32` (`../winecx/dlls/ntdll/`):**
   - `dlls/ntdll/unix/virtual.c:4066-4103` places `TEB32` at `(char *)ptr + teb_offset` inside the `TEB` reservation (`teb64->WowTebOffset = teb_offset`, `teb32->WowTebOffset = -teb_offset`) and encodes `PtrToUlong(teb64)` in `teb32->GdiBatchCount`.
   - With `PEB32` and `TEB32` allocated inside `[G32_BASE, G32_BASE + 4 GiB)` (`G32_BASE + va32`), guest `FS:[0x18]` (`TEB32`) and `PEB32->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS32`) remain strictly 32-bit guest offsets while 64-bit Unix code adds `G32_BASE`.
4. **DXMT `winemetal` (`../dxmt/src/winemetal/`):**
   - `dxmt/src/winemetal/winemetal.h:125-204` defines `struct WMTMemoryPointer` (`void *ptr;` plus `uint32_t high_part;` on `__i386__`) and `obj_handle_t` (`uint64_t` opaque Metal object handles). `winemetal_unix.c:3728-3880` registers `151` WoW64 Unix-call slots (`150` non-NULL, including `CreateBuffer`, `_MTLBuffer_updateContents`, `_MTLBuffer_updateContentsStrided`, `_MTLDevice_newHeap`, and `_CreateMetalViewFromHWND`).
   - On 32-bit DXMT (`dxmt/src/d3d11/d3d11_buffer.cpp:101-103` and `dxmt/src/d3d11/d3d11_texture_dynamic.cpp:133-135`), `#ifdef __i386__` enables `BufferAllocationFlag::CpuPlaced`, which allocates guest-accessible page-aligned memory via `wsi::aligned_malloc` (`dxmt_buffer.cpp:45`) and passes `info->memory.ptr` into `MTLDevice_newBuffer` -> `[device newBufferWithBytesNoCopy:...]` (`winemetal_unix.c:166`), while non-`CpuPlaced` allocations trigger `get_accessible_or_null()` returning `nullptr` if `high_part != 0` (`winemetal.h:150-154`) and fall back to Unix-call copies (`_MTLBuffer_updateContents`). Under `G32_BASE`, adding `G32_BASE` to guest `info->memory.ptr` (`CpuPlaced` + `_MTLBuffer_updateContents` + batch array pointers) makes `newBufferWithBytesNoCopy:` inside `G32_BASE` zero-copy, directly matching `EXP-005` Path B.
5. **`winevulkan` (`../winecx/dlls/winevulkan/`):**
   - **Direct 64-Bit Truncation Hazard Observed (`dlls/winevulkan/vulkan_thunks.c:69413-69466`):** Both `thunk32_vkMapMemory` (line 69431) and `thunk32_vkMapMemory2` (line 69466) assign `*(PTR32 *)UlongToPtr(params->ppData) = PtrToUlong(ppData_host);` directly after invoking the host Vulkan driver (`KosmicKrisp` or `MoltenVK`). When the host Metal-backed Vulkan ICD returns a 64-bit `[MTLBuffer contents]` pointer above 4 GiB, `PtrToUlong` silently truncates the upper bits on unentitled macOS where `G32_BASE != 0`.
   - `VkAllocationCallbacks`: `dlls/winevulkan/make_vulkan:1731-1732,1874-1953` sets `VkAllocationCallbacks` to `NULL` across WoW64 conversions (`268` occurrences audited), preventing 32-bit guest allocator function pointers from entering the 64-bit host Vulkan driver.

## 6. Analysis

The audit confirms `H1` and `H4` cleanly across all five categories:

1. **Zero Untranslatable Callback Leaks:** Neither `wow64`, `wow64win`, `ntdll`, `dxmt`, nor `winevulkan` injects raw 64-bit host function callbacks directly into 32-bit guest execution. `VkAllocationCallbacks` in WoW64 is explicitly cleared (`NULL`), and `wow64win` uses `user_callbacks` / `dispatch_callback`.
2. **Resolved `G32_BASE` Bridge Requirements:** Two concrete 32-bit graphics boundaries require explicit `G32_BASE` integration in `ADR-001` and `ADR-004`:
   - `winevulkan` `thunk32_vkMapMemory` and `thunk32_vkMapMemory2` cannot return raw `[MTLBuffer contents]` pointers via `PtrToUlong`; they must invoke the `EXP-005` Path A `mach_vm_remap(..., copy=FALSE)` allocator to alias the host Vulkan mapping into `[G32_BASE, G32_BASE + 4 GiB)` and return `(uint32_t)(alias - G32_BASE)`.
   - `dxmt` `winemetal_unix.c` WoW64 handlers (`_MTLDevice_newBuffer` `CpuPlaced`, `_MTLBuffer_updateContents`, `_MTLTexture_replaceRegion`, batch pointer inputs) must offset incoming 32-bit guest offsets (`< 4 GiB`) by `G32_BASE`, enabling zero-copy `newBufferWithBytesNoCopy:` (`EXP-005` Path B) on `i386` targets.

## 7. Threats to Validity

- **Internal Validity:** Regex counts across `../winecx` (`origin/arm64-1117`) and `../dxmt` (`teardown`) reflect exact committed source files and automatically generated `vulkan_thunks.c`.
- **External Validity:** Third-party middleware (such as Steam overlay or anti-cheat hooks inside guest memory) could wrap Win32/DXGI vtables in guest space, which stays inside `[G32_BASE, G32_BASE + 4 GiB)` and remains compatible with `wow64` boundaries.
- **Construct Validity:** Runtime validation of the `G32_BASE` offset transform inside live `wow64` + `winevulkan` depends on Stage P4 `../winecx` bring-up once `llvm-mingw` is installed (`EXP-008`).

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:**
  - Confirms no category requires abandoning `G32_BASE` (`ADR-001`).
  - Specifies exact `G32_BASE` translation hooks required in `ADR-001` and `ADR-004` (`ntdll` `TEB32`/`PEB32`, `wow64` `get_ptr`, `winemetal_unix.c` WoW64 slot pointer translation, and `winevulkan` `thunk32_vkMapMemory` `mach_vm_remap` aliasing per `EXP-005` Path A).
- **Next Actions:** Incorporate the `thunk32_vkMapMemory` `mach_vm_remap` bridge and `winemetal` `CpuPlaced` `G32_BASE` pointer offset rules directly into `ADR-001` and `ADR-004`.
