# EXP-005: Zero-Copy GPU Buffer Mapping Inside `G32_BASE`

- **Experiment ID:** `EXP-005`
- **Stage and Spike:** Stage P1 (`P1.5`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ1` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp005_metal_g32.m`](../../feasibility/p1-host/exp005_metal_g32.m)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** When a 32-bit Windows game maps a GPU resource (`ID3D11DeviceContext::Map`, `ID3D12Resource::Map`, or `vkMapMemory`), can `[MTLBuffer contents]` be exposed inside `[G32_BASE, G32_BASE + 4 GiB)` with true CPU/GPU coherence and zero memory copies?
- **Hypothesis (`H1`):** An unentitled process can either alias `[MTLBuffer contents]` into `[G32_BASE, G32_BASE + 4 GiB)` via `mach_vm_remap(..., copy = FALSE)` (`Path A`) or wrap a `G32_BASE` `mmap` region with `newBufferWithBytesNoCopy:` (`Path B`) and achieve `0` mismatches across a Metal compute shader round-trip.
- **Objective Pass Criteria:**
  1. `mach_vm_map` successfully reserves `G32_BASE` alongside `Metal.framework`.
  2. At least one of `Path A` or `Path B` achieves `0` mismatches across all `262,144` `uint32_t` elements (`1 MiB`) written by the CPU through the `G32_BASE` pointer, incremented in place on the GPU by `inc_u32`, and verified by the CPU through the `G32_BASE` pointer under both `adhoc` and `hr-jit` signing profiles.
- **Objective Fail / Pivot Criteria:** Failure of `Path A` requires `gmacmetal` (`../dxmt`) to standardize 32-bit mappable buffers on `Path B` (`newBufferWithBytesNoCopy:`) and Vulkan `vkMapMemory` to use copy-on-unmap staging buffers; failure of both forces staging copies across all 32-bit mapped GPU buffers.

## 2. Environment Manifest

```text
sw_vers:
  ProductName:    macOS
  ProductVersion: 27.2.1
  BuildVersion:   26B131
uname -a:
  Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64
cpu / cores / mem / pagesize:
  Apple M4 Pro / 12 total (8 performance, 4 efficiency) / 25769803776 bytes (24 GiB) / 16384 bytes
Metal Device:
  Apple M4 Pro (hasUnifiedMemory = 1)
clang --version:
  Apple clang version 21.0.0 (clang-2100.4.1.1)
  Target: arm64-apple-darwin27.2.0
codesign -dv --entitlements -:
  exp005_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp005_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`feasibility/p1-host/exp005_metal_g32.m`](../../feasibility/p1-host/exp005_metal_g32.m) initializes `MTLCreateSystemDefaultDevice()`, compiles an in-memory compute shader `inc_u32` (`buf[gid] = buf[gid] + 1u`), and reserves `G32_BASE` (`4 GiB + 64 KiB`, 4 GiB-aligned).
  - **Path A:** Allocates a `1 MiB` `MTLBuffer` (`MTLResourceStorageModeShared`) and calls `mach_vm_remap(..., VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, ..., copy = FALSE)` to map `[bufA contents]` into `G32_BASE + 0x10000000`.
  - **Path B:** `mmap`s `1 MiB` (`PROT_READ | PROT_WRITE`, `MAP_FIXED | MAP_PRIVATE | MAP_ANON`) at `G32_BASE + 0x20000000` and wraps it via `newBufferWithBytesNoCopy:length:options:MTLResourceStorageModeShared deallocator:nil`.
  - For each path, the CPU initializes all `262,144` `uint32_t` elements to `0x10000000u + i` via the `G32_BASE` address, dispatches `inc_u32` on the GPU, waits via `waitUntilCompleted`, and verifies every element equals `0x10000001u + i` via the `G32_BASE` address.
- **Control Baselines:** Tested identically under `exp005_adhoc` and `exp005_hr_jit`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp005
./bin/exp005_adhoc adhoc
./bin/exp005_hr_jit hr-jit
```

## 5. Raw Measurements

| Profile | `G32_BASE` | Path A `orig` | Path A `alias` | Path A `kr` (`cur/max`) | Path A Mismatches | Path B `ptr` / `contents` | Path B `buf_ok` | Path B Mismatches |
|---|---|---|---|---|---|---|---|---|
| `adhoc` | `0x7000000000` | `0x10b1ec000` | `0x7010000000` | `0` (`3/3`) | `0 / 262144` | `0x7020000000` | `1` | `0 / 262144` |
| `hr-jit` | `0x7000000000` | `0x10f5cc000` | `0x7010000000` | `0` (`3/3`) | `0 / 262144` | `0x7020000000` | `1` | `0 / 262144` |

## 6. Analysis

1. **Both Zero-Copy Paths Work:** Both `Path A` (`mach_vm_remap(..., copy = FALSE)` aliasing an arbitrary Metal shared buffer into `G32_BASE`) and `Path B` (`newBufferWithBytesNoCopy:` wrapping a `G32_BASE` allocation) succeeded with `kr = 0` (`PROT_READ | PROT_WRITE` cur and max) and `0` mismatches across all `262,144` `uint32_t` elements on both `adhoc` and `hr-jit`.
2. **Direct Unblocking of Vulkan and DirectX (`ADR-001`):** Because `Path A` (`mach_vm_remap` with `copy = FALSE`) aliases an already-allocated `[MTLBuffer contents]` cleanly into `[G32_BASE, G32_BASE + 4 GiB)`, both `gmacmetal` (`../dxmt`) AND Metal-backed Vulkan drivers (`KosmicKrisp` and `MoltenVK` `vkMapMemory`) can expose 64-bit Metal buffers directly to 32-bit WoW64 guests without staging `memcpy` buffers.
3. **Reserving `G32_BASE` After Metal Init:** Even after `MTLCreateSystemDefaultDevice()` initialized Metal shader compiler and command queue state, `mach_vm_map` still reserved `G32_BASE` cleanly at `0x7000000000`.

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`87%` to `83%`); correctness of CPU/GPU unified memory coherence is unaffected by battery state.
- **External Validity:** Tested `MTLResourceStorageModeShared` `MTLBuffer` objects (`1 MiB`) on Apple M4 Pro; `MTLTexture` linear staging or private-mode GPU copies still require staging buffers by Metal API design, and `KosmicKrisp`/`MoltenVK` `vkMapMemory` sub-allocators returning non-16-KB-aligned offsets inside a larger `MTLBuffer` must remap the enclosing 16 KB-aligned Metal block rather than a sub-range.
- **Construct Validity:** The compute test waited synchronously (`waitUntilCompleted`) before CPU verification, matching standard DirectX/Vulkan fence synchronization semantics.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Resolves `EXP-005` in Stage P4 with zero pivot required. `ADR-001` and `ADR-004` can standardize 32-bit WoW64 `gmacmetal` and `winevulkan` mapped buffers on zero-copy `mach_vm_remap` (or `newBufferWithBytesNoCopy:` where `gmacmetal` controls buffer creation).
- **Next Actions:** Audit `__wine_unix_call_wow64_funcs[]` and `winevulkan` `vkMapMemory` block alignment in `EXP-009`.
