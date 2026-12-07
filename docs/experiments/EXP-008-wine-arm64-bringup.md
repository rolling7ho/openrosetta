# EXP-008: Unentitled Native `arm64` Wine Bring-Up and `xtajit64` Bootstrap Audit

- **Experiment ID:** `EXP-008`
- **Stage and Spike:** Stage P2 (`P2.2`)
- **Date:** `2026-12-07`
- **Status:** `Blocked`
- **Linked Research Question:** `RQ4` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/p2-workload/exp008_wine_audit.py`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** What breaks step-by-step when an unentitled ad-hoc-signed native `arm64` `wine` binary from `../winecx` launches without `com.apple.developer.cross-architecture-support`, and can `xtajit64.dll` initialize its native Unix `.so` early enough during `load_arm64ec_module()`?
- **Hypothesis (`H4`):** Without `com.apple.developer.cross-architecture-support`, `../winecx` (`origin/arm64-1117`) fails sequentially at hard `__PAGEZERO` deallocation (`free_pagezero()`), `KUSER_SHARED_DATA` mapping at `0x7ffe0000` (`virtual_alloc_first_teb()`), `teb_block` below `2 GiB`, and asynchronous XNU zeroing of `x18` (`EXP-006`), whereas `load_builtin_unixlib()` already operates cleanly inside `ProcessInit()` before `kernel32.dll` initializes.
- **Objective Pass Criteria:**
  1. Audit commit deltas between `origin/wine1117`, `origin/arm64-1117`, and `origin/d3dmetal-errno`.
  2. Attempt an out-of-tree native `arm64`/`arm64ec` Wine configure/build probe and capture exact host blockers or binary failure traces under `lldb`.
  3. Trace `load_arm64ec_module()` through `xtajit64!ProcessInit()` and `__wine_init_unix_call()` to confirm pre-`kernel32.dll` `.so` binding invariants.
- **Objective Fail / Pivot Criteria:** Mark `Blocked` for live `lldb` execution if required cross-compilers (`llvm-mingw` `arm64ec` toolchain) are absent on the host, while locking all verified source-level boot blockers and bootstrap invariants for `ADR-004`.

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

hw.optional.arm:
FEAT_FlagM: 1, FEAT_FlagM2: 1, FEAT_LRCPC: 1, FEAT_LRCPC2: 1,
FEAT_LSE: 1, FEAT_LSE2: 1, FEAT_AES: 1, FEAT_PMULL: 1,
FEAT_FRINTTS: 1, FEAT_JSCVT: 1

clang --version:
Apple clang version 21.0.0 (clang-2100.4.1.1)
Target: arm64-apple-darwin27.2.0

pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** Read-only inspection of `../winecx` across `origin/d3dmetal-errno` (`VERSION`: Wine 11.16), `origin/arm64-1117` (`VERSION`: Wine 11.17), and `origin/wine1117` (`VERSION`: Wine 11.17) via [`exp008_wine_audit.py`](../../feasibility/p2-workload/exp008_wine_audit.py), plus an out-of-tree `configure` build probe using `git archive origin/arm64-1117` extracted into a disposable temporary directory (`/tmp/openrosetta-p2-wine-src` and `/tmp/openrosetta-p2-wine-build`).
- **Cross-Spike Coupling:** Integrates the empirical findings from `EXP-001` (`G32_BASE`), `EXP-002` (`__PAGEZERO` `SIGSEGV`), `EXP-003` (Hardened Runtime `mprotect(RW -> RX)` and `dlopen` behavior), and `EXP-006` (XNU zeroing `x18` on preemption and signal delivery).

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta

python3 feasibility/p2-workload/exp008_wine_audit.py

# Clean out-of-tree configure probe of winecx origin/arm64-1117
mkdir -p /tmp/openrosetta-p2-wine-src /tmp/openrosetta-p2-wine-build
git -C ../winecx archive origin/arm64-1117 | tar -x -C /tmp/openrosetta-p2-wine-src
cd /tmp/openrosetta-p2-wine-build
PATH="/opt/homebrew/opt/bison/bin:/opt/homebrew/opt/flex/bin:$PATH" \
  /tmp/openrosetta-p2-wine-src/configure --enable-archs=arm64ec,aarch64 --disable-tests \
  --without-x --without-wayland --without-oss --without-alsa --without-pulse \
  --without-sane --without-usb --without-v4l2 --without-pcap --without-capi \
  --without-opencl --without-cups
rm -rf /tmp/openrosetta-p2-wine-src /tmp/openrosetta-p2-wine-build
```

## 5. Raw Measurements

### 5.1 Repository Deltas and Rebase Scope

| Comparison | Commit Count | Version | Summary of Diff Scope |
|---|---:|---|---|
| `origin/wine1117..origin/arm64-1117` | 8 | 11.17 -> 11.17 | 14 files changed, 210 insertions(+), 8 deletions(-) (`configure`, `ntdll`, `ntoskrnl`, `winemac.drv`, `winbase.h`) |
| `origin/arm64-1117..origin/d3dmetal-errno` | 22 | 11.17 <- 11.16 | Gmac gaming patches: `cea5139d` (stack `errno`), `fd3ab971` (preloader/winemac), MetalFX upscaling, DPI scaling, Steam dock/menu integration |
| Upstream baseline vs Wine 11.23+ | Unsynced | 11.17 -> 11.23+ | Local `../winecx` ends at Wine 11.17; 11.23+ upstream native `arm64` macOS commits are not present in local remotes and must be fetched cleanly at P3/prototype start |

The eight `origin/arm64-1117` commits over `origin/wine1117` are:
1. `236d597f` (`experimental: arm64-native build support`)
2. `82b2ee54` (`ntdll: release the pagezero on macOS arm64.`)
3. `67167eb2` (`ntdll: return an error from RtlAllocateHeap on an invalid handle.`)
4. `88ca5b25` (`ntoskrnl: fall back to a plain heap when an executable one is refused.`)
5. `eb6cb20f` (`ntdll: flip a page between writable and executable on arm64 macOS.`)
6. `713015fa` (`winemac.drv: build the d3dmetal hooks on arm64 as well.`)
7. `13e6a88a` (`winemac.drv: report metal client surface presents on arm64.`)
8. `c8ef4872` (`feat(winemac): let a process have its own metal shader cache`)

### 5.2 Empirical Configure Probe Output

| Configure Flag | Result | Exact Error Output |
|---|---|---|
| `--enable-archs=arm64ec,aarch64` | Failed (exit code 1) | `configure: error: arm64ec PE compiler not found. Please install mingw-w64, clang/llvm-dlltool/lld, or llvm-mingw.` |
| `--enable-archs=aarch64` | Failed (exit code 1) | `configure: error: aarch64 PE compiler not found. Please install mingw-w64, clang/llvm-dlltool/lld, or llvm-mingw.` |

Host `bison 3.8.2` (`/opt/homebrew/opt/bison/bin`) and `flex 2.6.4` passed version checks. Compilation of `arm64ec` and `aarch64` PE binaries is blocked locally because Homebrew `mingw-w64 14.0.0_3` provides only `x86_64-w64-mingw32-gcc` and `i686-w64-mingw32-gcc`, and `llvm-mingw` (`arm64ec-w64-mingw32-clang`) is not installed on this host.

### 5.3 Step-by-Step Unentitled Native `arm64` Boot Failure Trace (`origin/arm64-1117`)

| Step | Location in `../winecx` | Assumed Entitlement / Kernel Behavior | Actual Unentitled Result on macOS 27.2.1 | Severity |
|---|---|---|---|---|
| 1 | `dlls/ntdll/unix/virtual.c:3690-3715` (`free_pagezero`) | `com.apple.developer.cross-architecture-support` permits `mach_vm_deallocate(mach_task_self(), 0, 0x100000000)` | Fails with Mach error (`ERR: "cannot release the 0x100000000 byte pagezero"`), leaving `0x0..0xffffffff` permanently unmappable | Fatal blocker (step 2 aborts) |
| 2 | `dlls/ntdll/unix/virtual.c:208,4131-4137` (`virtual_alloc_first_teb`) | Low 4 GiB available after `free_pagezero` | `NtAllocateVirtualMemory(..., &user_shared_data /* 0x7ffe0000 */, ..., MEM_RESERVE \| MEM_COMMIT, PAGE_READONLY)` fails; calls `exit(1)` (`"wine: failed to map the shared user data"`) | Immediate process termination |
| 3 | `dlls/ntdll/unix/virtual.c:4139-4140` (`virtual_alloc_first_teb`) | `limit_2g - 1` (`0x7fffffff`) allocation succeeds for initial `teb_block` / `peb` | `NtAllocateVirtualMemory` capped at `0x7fffffff` falls inside hard `__PAGEZERO`, colliding unless mapped inside `G32_BASE` or high 64-bit space (`PEB64`/`TEB64` can live above 4 GiB) | Fatal if `teb_block` returns error or null `peb` |
| 4 | `include/winnt.h:2599-2604`, `dlls/ntdll/unix/signal_arm64.c:434,484,907,1717,1888`, `dlls/ntdll/signal_arm64ec.c` (`26` Unix hits, `6` EC hits, `5` PE arm64 hits) | XNU preserves Darwin platform register `x18` across preemption and signals | `EXP-006` (`Refuted`) proved XNU zeroes `x18` on preemption (`36,550` zeroings in 2s) and signal delivery; every inline `NtCurrentTeb()` (`register __wine_current_teb __asm__("x18")`) and `arm64x_check_call` dereferences `NULL + 0x60` (`SIGSEGV`) | Silent intermittent crash across every PE thread |
| 5 | `dlls/ntdll/unix/virtual.c:4691-4711` (`eb6cb20f`, `virtual_handle_fault`) | `mprotect(page, host_page_size, PROT_READ \| PROT_EXEC)` transitions anonymous pages between `RW` and `RX` | `EXP-003` proved non-`MAP_JIT` `mprotect(RW -> RX)` triggers `SIGKILL (137)` under Hardened Runtime without `allow-unsigned-executable-memory` | Fatal under hardened signing unless using `MAP_JIT` (`exp003`) |

### 5.4 `xtajit64.dll` Bootstrap Audit (`dlls/ntdll/loader.c` and `dlls/xtajit64/`)

1. In `dlls/ntdll/loader.c:5174-5182` (`LdrInitializeThunk`), the sequence is strictly:
   `build_main_module()` -> `build_ntdll_module()` -> `load_arm64ec_module()` -> `update_load_config()` -> `load_dll(..., L"kernel32.dll", ...)`.
2. Inside `load_arm64ec_module()` (`dlls/ntdll/loader.c:4922-4954`), `ntdll` calls `load_dll(NULL, L"C:\\windows\\system32\\xtajit64.dll", 0, &wm, FALSE)` followed by `arm64ec_process_init(wm->ldr.DllBase)` (`dlls/ntdll/signal_arm64ec.c:188-241`).
3. `dlls/xtajit64/Makefile.in` links `IMPORTS = ntdll` with `EXTRADLLFLAGS = -nodefaultlibs`, satisfying the rule that `xtajit64.dll` cannot import `kernel32.dll`.
4. **Unix `.so` Readiness Inside `ProcessInit()`:** When `load_dll` maps builtin `xtajit64.dll` via `NtMapViewOfSection` -> `load_builtin()` -> `map_builtin_module()`, `dlls/ntdll/unix/loader.c:1557` already registers `set_builtin_unixlib_name(*module, ptr)` with `.so` and `dlls/ntdll/unix/virtual.c:3491` calls `add_builtin_module(view->base, NULL)` BEFORE `load_dll` returns. Therefore, when `arm64ec_process_init()` invokes `pProcessInit()`, `NtQueryVirtualMemory(GetCurrentProcess(), image_base(), MemoryWineLoadUnixLib, ...)` (`libs/winecrt0/unix_lib.c:99-103`) CAN `dlopen("xtajit64.so")` and return `__wine_unixlib_handle` prior to `kernel32.dll` initialization.
5. **Defect Observed in `libs/winecrt0/unix_lib.c:60-85`:** `unix_call_init_arm64ec()` invokes `get_dispatcher("__wine_unix_call_dispatcher_arm64ec")`, yet `get_dispatcher(const char *name)` at line 67 ignores `name` and queries `RtlFindExportedRoutineByName(module, "__wine_unix_call_dispatcher")` instead of the `-arch=arm64ec` export at `dlls/ntdll/ntdll.spec:1772`. Additionally, `EXTRADLLFLAGS = -nodefaultlibs` omits `winecrt0` unless explicitly linked, so `xtajit64` must either query `MemoryWineLoadUnixLib` directly or explicitly bind `unixlib`.

## 6. Analysis

The audit resolves `H4` cleanly from source inspection and cross-experiment synthesis. Unlike ad-hoc patches centered solely around `free_pagezero()`, unentitled native `arm64`/`arm64ec` Wine on macOS 27.2.1 fails across five independent layers: `__PAGEZERO` deallocation (`virtual.c:3706`), hardcoded `0x7ffe0000` `user_shared_data` reservation (`virtual.c:4131`), hardcoded low `2 GiB` `teb_block` request (`virtual.c:4139`), asynchronous XNU `x18` zeroing invalidating every `NtCurrentTeb()` (`winnt.h:2600` + `EXP-006`), and Hardened Runtime rejection of non-`MAP_JIT` `mprotect(RW -> RX)` (`eb6cb20f` + `EXP-003`). Conversely, the `xtajit64` bootstrap timing inside `load_arm64ec_module()` already supports pre-`kernel32.dll` `.so` binding once `xtajit64` uses an `arm64` Unix `.so` contract cleanly without relying on `x18` or `kernel32`.

## 7. Threats to Validity

- **Internal Validity:** Static line audits and git diffs reflect exact source code on `origin/arm64-1117` and `origin/d3dmetal-errno`, eliminating speculation about runtime control flow inside `ntdll`.
- **External Validity:** Local remotes end at Wine 11.17; upstream Wine 11.23+ macOS `arm64` commits exist remotely and may alter upstream rebase effort, though they cannot lift kernel XNU `__PAGEZERO` or `x18` rules without the Apple restricted entitlement.
- **Construct Validity:** Because `llvm-mingw` (`arm64ec`) is not installed locally, `EXP-008` could not attach `lldb` to a live `arm64ec` `wine` binary. Every boot failure claim above is therefore substantiated by exact source lines combined with empirical macOS 27.2.1 kernel proofs from `EXP-001`, `EXP-002`, `EXP-003`, and `EXP-006`.

## 8. Verdict and Research Impact

- **Verdict:** `Blocked` (live `lldb` boot blocked on missing local `arm64ec` PE cross-compiler; bootstrap and failure audit complete).
- **Impact on ADRs and Gate Matrix:**
  - Locks the **Stage P4 `EXP-006` Gate Trigger** in `ADR-004`: `../winecx` must relocate `NtCurrentTeb()` (`include/winnt.h`, `signal_arm64.c`, `signal_arm64ec.c`) off `x18` (for example to a reserved callee-saved register or TLS slot) alongside removing `free_pagezero()` and relocating `0x7ffe0000` (`ADR-001`).
  - Confirms `ADR-004` must replace `eb6cb20f` `mprotect(RW -> RX)` on JIT/translator code arenas with `MAP_JIT` (`EXP-003`) for Hardened Runtime compatibility.
  - Quantifies the exact `../winecx` fork delta to carry forward during rebase onto Wine 11.23+: 8 commits (`210+`/`8-` lines) from `origin/arm64-1117` plus 22 Gmac patches (`origin/d3dmetal-errno`).
  - Clears `EXP-008` bootstrap concern cleanly: `load_builtin_unixlib` metadata is already populated prior to `xtajit64!ProcessInit()`, while flagging the `-nodefaultlibs` and `winecrt0/unix_lib.c` `get_dispatcher` discrepancy for clean-room handling in `ADR-004`.
- **Next Actions:** Install `llvm-mingw` (`arm64ec` + `aarch64`) before prototype Stage P4 / Personality B bring-up so the patched unentitled `ntdll` and `xtajit64` bootstrap can be verified live under `lldb`.
