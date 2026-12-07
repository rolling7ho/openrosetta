# EXP-001: G32_BASE 4 GiB Virtual Window and File-Backed Mapping

- **Experiment ID:** `EXP-001`
- **Stage and Spike:** Stage P1 (`P1.1`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ1` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp001_g32_base.c`](../../feasibility/p1-host/exp001_g32_base.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Can an unentitled `arm64` Mach-O process on macOS 27.2.1 reliably reserve a 4 GiB-aligned region of `4 GiB + 64 KiB` (`0x1_0000_0000 + 0x10000` bytes) above the 4 GiB `__PAGEZERO`, map both anonymous and file-backed regions inside it via `MAP_FIXED`, and access it with `arm64` unsigned-extend addressing (`[X_BASE, W_EA, UXTW]`) without colliding with `dyld`, `libmalloc`, or Metal allocations?
- **Hypothesis (`H1`):** An unentitled `arm64` process can reserve a 4 GiB-aligned `4 GiB + 64 KiB` virtual window via `mach_vm_map` across repeated launches with zero or near-zero physical footprint increase, map anonymous, shared, and file-backed read-only sections via `MAP_FIXED`, enforce null-guard and upper-guard faults, and execute `[X_BASE, W_EA, UXTW]` memory operations cleanly.
- **Objective Pass Criteria:**
  1. `100/100` reservation success across consecutive launches under both ad-hoc (`codesign -f -s -`) and Hardened Runtime (`com.apple.security.cs.allow-jit`) profiles.
  2. `(G32_BASE & 0xFFFFFFFFULL) == 0` and `G32_BASE >= 0x100000000ULL`.
  3. Zero or near-zero `phys_footprint` delta immediately after `mach_vm_map(..., VM_PROT_NONE, VM_PROT_ALL)`.
  4. Anonymous `RW`, `MAP_SHARED`, and file-backed `PROT_READ` mappings succeed via `MAP_FIXED`, `[X_BASE, W_EA, UXTW]` loads/stores succeed at low and high offsets (`+0x00010000` through `+0xFFFFFFFC`), and null-guard (`+0x0`) plus upper-guard (`+0x100000000ULL`) reads raise hardware faults.
- **Objective Fail / Pivot Criteria:** Failure of `100/100` aligned reservations, multi-megabyte `phys_footprint` overhead on reservation, or `MAP_FIXED` file-backed `PROT_READ` failure triggers pivoting 32-bit guest addressing to segmented software page-table translation.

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
clang --version:
  Apple clang version 21.0.0 (clang-2100.4.1.1)
  Target: arm64-apple-darwin27.2.0
codesign -dv --entitlements -:
  exp001_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp001_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`feasibility/p1-host/exp001_g32_base.c`](../../feasibility/p1-host/exp001_g32_base.c) calls `mach_vm_map` with `size = 0x100010000ULL`, `mask = 0xFFFFFFFFULL`, `flags = VM_FLAGS_ANYWHERE`, `cur_protection = VM_PROT_NONE`, `max_protection = VM_PROT_ALL`. It queries `task_info(..., TASK_VM_INFO, ...)` before reservation, after reservation, and after mapping four sub-regions: anonymous `PROT_READ | PROT_WRITE` at `+0x00010000`, file-backed `PROT_READ` at `+0x00400000`, file-backed `PROT_READ | PROT_EXEC` at `+0x00410000` (probed independently), `MAP_SHARED | MAP_ANON` at `+0x7ffe0000`, and anonymous `PROT_READ | PROT_WRITE` at `+0xFFFFC000`. It tests inline `arm64` `ldr %w0, [%1, %w2, uxtw]` and `str %w0, [%1, %w2, uxtw]` and verifies null-guard and upper-guard faults via `sigsetjmp`.
- **Control Baselines:** Both ad-hoc (`exp001_adhoc`) and Hardened Runtime (`exp001_hr_jit`) profiles are tested over 100 launches each, plus live `vmmap` inspection on a held process (`--hold`).
- **Anti-Optimization and Verification:** Inline assembly constraints include `"memory"` clobbers and read-back equality checks; `vmmap` independently verifies VM region types and protection flags in the live kernel map.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp001
./bin/exp001_adhoc
./bin/exp001_hr_jit
for i in $(seq 1 100); do ./bin/exp001_adhoc --quiet; done
for i in $(seq 1 100); do ./bin/exp001_hr_jit --quiet; done
./bin/exp001_adhoc --hold >/dev/null 2>&1 &
PID=$!; sleep 0.4; vmmap $PID; wait $PID
```

## 5. Raw Measurements

### Signing Profile Matrix and Launch Reliability

| Variant | Signing Profile | Launches Passed | Base Address | `d_vsize` (bytes) | `d_phys` on Reserve (bytes) | `file_r` | `file_rx` | `shared` | `uxtw` | `ptr_tag` | `null_guard` | `top_guard` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `exp001_adhoc` | `adhoc` | `100/100` | `0x7000000000` | `4295032832` | `0` | `1 (err=0)` | `0 (err=1)` | `1` | `1` | `1` | `1 (SIGBUS, 0x7000000000)` | `1 (SIGBUS, 0x7100000000)` |
| `exp001_hr_jit` | `adhoc,runtime` + `allow-jit` | `100/100` | `0x7000000000` | `4295032832` | `0` | `1 (err=0)` | `0 (err=1)` | `1` | `1` | `1` | `1 (SIGBUS, 0x7000000000)` | `1 (SIGBUS, 0x7100000000)` |

### Live `vmmap` Excerpt (`exp001_adhoc --hold`)

```text
Guard                       fc0000000-7000000000   [385.0G     0K     0K     0K] ---/--- SM=NUL
Untagged                   7000000000-7000010000   [   64K     0K     0K     0K] ---/rwx SM=PRV
Untagged                   7000010000-7000014000   [   16K    16K    16K     0K] rw-/rwx SM=PRV
mapped file                7000400000-7000404000   [   16K    16K     0K     0K] r--/rwx SM=COW
Untagged                   707ffe0000-707ffe4000   [   16K    16K    16K     0K] rw-/rwx SM=PRV
Untagged                   70ffffc000-7100000000   [   16K    16K    16K     0K] rw-/rwx SM=PRV
Untagged                   7100000000-7100010000   [   64K     0K     0K     0K] ---/rwx SM=PRV
```

## 6. Analysis

1. `mach_vm_map` deterministically placed the `4 GiB + 64 KiB` window at `0x7000000000` (448 GiB, cleanly above `dyld`, heap, and stack, and 4 GiB-aligned) across all 200 total launches (`100/100` ad-hoc and `100/100` Hardened Runtime).
2. Reserving the `4,295,032,832`-byte window increased `phys_footprint` by `0` bytes; dirty physical pages appeared only when mapped pages (`+0x00010000`, `+0x00400000`, `+0x7ffe0000`, `+0xFFFFC000`) were touched (`114,760` bytes delta after mapping and touching four 16 KB pages plus temporary buffers).
3. File-backed `MAP_FIXED` succeeded with `PROT_READ` (`err = 0`, `vmmap` shows `r--/rwx SM=COW`). File-backed `MAP_FIXED` with `PROT_READ | PROT_EXEC` failed with `EPERM` (`err = 1`) on an unsigned temporary file on macOS 27.2.1. For OpenRosetta, guest Windows PE sections are never executed directly as host `arm64` instructions; Wine maps PE sections with host `PROT_READ` or `PROT_READ | PROT_WRITE` while maintaining virtual guest `PAGE_EXECUTE_*` permissions in software (`vprot`) and placing translated `arm64` code in `MAP_JIT` arenas.
4. `arm64` `[X_BASE, W_EA, UXTW]` loads and stores functioned across the full 32-bit range including `0xFFFFFFFC`, `(ptr >> 32) == (G32_BASE >> 32)` held for every mapped address, and both the lower 64 KiB null guard and upper 64 KiB guard triggered `SIGBUS` (`sig = 10`) at the exact expected boundary addresses.

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`87%` to `83%`); because `EXP-001` tests virtual memory semantics rather than CPU throughput, power state does not affect correctness or `TASK_VM_INFO` footprint counts.
- **External Validity:** Tested on a single macOS 27.2.1 (`26B131`) Apple M4 Pro host. Large processes with heavy pre-existing VM fragmentation before `virtual_init()` could receive a different 4 GiB-aligned base or fail if `G32_BASE` is reserved late rather than at process startup.
- **Construct Validity:** The spike reserved `G32_BASE` at the start of `main()` before `Metal.framework` or Wine `ntdll` heap allocations; in production Wine integration, `G32_BASE` reservation must occur inside `virtual_init()` prior to large host allocations (which `EXP-005` also validates alongside Metal).

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Clears the `EXP-001` Stage P4 gate and validates the `G32_BASE` single-register `[X_BASE, W_EA, UXTW]` 32-bit WoW64 virtual memory model for `ADR-001`. Establishes that guest PE file mappings in `G32_BASE` must remain non-executable (`PROT_READ` / `PROT_READ | PROT_WRITE`) on the host while executable translated code lives in `MAP_JIT`.
- **Next Actions:** Proceed to `EXP-005` (`G32_BASE` Metal coherence) and `EXP-008`/`EXP-009` (Wine `virtual_init()` and WoW64 pointer boundary integration).
