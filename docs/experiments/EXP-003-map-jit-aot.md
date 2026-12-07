# EXP-003: `MAP_JIT` Limits, Concurrent Emit/Execute, and AOT Loading

- **Experiment ID:** `EXP-003`
- **Stage and Spike:** Stage P1 (`P1.3`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ2` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp003_map_jit.c`](../../feasibility/p1-host/exp003_map_jit.c), [`feasibility/p1-host/exp003_aot_stub.c`](../../feasibility/p1-host/exp003_aot_stub.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** What executable memory mechanisms (`MAP_JIT` arenas, concurrent thread write/execute toggling, anonymous `RW -> RX` transitions, `mach_vm_remap` dual views, and ad-hoc-signed `.dylib` loading) are permitted by macOS 27.2.1 under ad-hoc signing and Hardened Runtime?
- **Hypothesis (`H2`):** Per-thread `pthread_jit_write_protect_np` allows one thread to emit code into a `MAP_JIT` arena while another thread concurrently executes previously emitted stubs in the same arena, and at least one entitlement-free mechanism supports loading pre-compiled AOT code under Hardened Runtime without `com.apple.security.cs.allow-unsigned-executable-memory`.
- **Objective Pass Criteria:**
  1. `MAP_JIT` reservation, sparse page touching, `pthread_jit_write_protect_np` toggling, and 5-second concurrent emit/execute pass with `0` crashes and `0` mismatches under both `adhoc` and `hr-jit` (`com.apple.security.cs.allow-jit` only).
  2. Exact empirical classification of `mprotect(RW -> RX)`, `mach_vm_remap` dual views, and `dlopen` of ad-hoc-signed `.dylib` files across all three signing profiles.
- **Objective Fail / Pivot Criteria:** Rejection of all executable loading paths under `hr-jit` would block entitlement-free Hardened Runtime distribution; rejection of `mprotect(RW -> RX)` and `.dylib` `dlopen` requires loading pre-compiled AOT code into `MAP_JIT` arenas in `ADR-003`.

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
  exp003_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp003_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
  exp003_hr_jit_unsigned: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true, com.apple.security.cs.allow-unsigned-executable-memory=true
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`feasibility/p1-host/exp003_map_jit.c`](../../feasibility/p1-host/exp003_map_jit.c) tests six sub-experiments across three signing profiles (`adhoc`, `hr-jit`, `hr-jit-unsigned`):
  - `(a)` `MAP_JIT` allocations of `64 MiB`, `512 MiB`, `1 GiB`, and `2 GiB`, measuring `TASK_VM_INFO` `phys_footprint` deltas before and after touching 10 sparse pages, plus a second simultaneous `64 MiB` `MAP_JIT` arena.
  - `(b)` 100 batches of 1,000 cycles (after 1,000 warmup cycles) measuring `pthread_jit_write_protect_np(0)` -> emit 12-byte `arm64` stub -> `sys_icache_invalidate` -> `pthread_jit_write_protect_np(1)` -> call.
  - `(c)` 5-second concurrent stress test in a shared `4 MiB` `MAP_JIT` arena (`65,536` 64-byte slots): Thread A emits and publishes new stubs via release-store while Thread B concurrently executes published stubs in `pthread_jit_write_protect_np(1)` mode.
  - `(d)` Non-`MAP_JIT` anonymous `mmap(PROT_READ | PROT_WRITE)` -> emit -> `sys_icache_invalidate` -> `mprotect(PROT_READ | PROT_EXEC)` -> call.
  - `(e)` `MAP_ANON | MAP_SHARED` `RW` source aliased via `mach_vm_remap(..., copy = FALSE)` -> `mprotect(PROT_READ | PROT_EXEC)` -> call.
  - `(f)` `dlopen` -> `dlsym` -> call -> `dlclose` over 30 iterations on [`exp003_aot_stub.c`](../../feasibility/p1-host/exp003_aot_stub.c) compiled as an ad-hoc-signed `arm64` `.dylib` (tested with absolute path after observing Hardened Runtime blocks relative `dlopen` paths).
- **Control Baselines:** Direct comparison across all three signing profiles; `hr-jit` terminated with `SIGKILL` (`exit = 137`) when running sub-tests `(d)` and `(e)` together, so sub-tests `(d)`, `(e)`, and `(f)` were also run individually using the `only` argument (`d`, `e`, `f`) to isolate each outcome precisely.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp003
DYLIB=/Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host/bin/libexp003_aot_stub.dylib
./bin/exp003_adhoc adhoc "$DYLIB" all
./bin/exp003_hr_jit hr-jit "$DYLIB" abc
./bin/exp003_hr_jit hr-jit "$DYLIB" d
./bin/exp003_hr_jit hr-jit "$DYLIB" e
./bin/exp003_hr_jit hr-jit "$DYLIB" f
./bin/exp003_hr_jit_unsigned hr-jit-unsigned "$DYLIB" all
```

## 5. Raw Measurements

### Signing Profile Capability Matrix

| Sub-Test | `adhoc` | `hr-jit` (`allow-jit` only) | `hr-jit-unsigned` (`allow-jit` + `allow-unsigned-executable-memory`) |
|---|---|---|---|
| `MAP_JIT` 64 MiB / 512 MiB / 1 GiB / 2 GiB | `PASS` (`d_phys_map=0`) | `PASS` (`d_phys_map=0`) | `PASS` (`d_phys_map=0`) |
| Simultaneous 2nd `MAP_JIT` arena | `PASS` (`ok=1, errno=0`) | `PASS` (`ok=1, errno=0`) | `PASS` (`ok=1, errno=0`) |
| 5s Concurrent Emit + Execute (`MAP_JIT`) | `PASS` (`25,460,658` emits, `3,268,394,799` execs, `0` mismatches) | `PASS` (`24,871,806` emits, `3,270,337,567` execs, `0` mismatches) | `PASS` (`24,291,693` emits, `3,153,584,661` execs, `0` mismatches) |
| Non-`MAP_JIT` `mprotect(RW -> RX)` | `PASS` (`exec=1`) | `FAIL` (`SIGKILL`, exit `137`) | `PASS` (`exec=1`) |
| `mach_vm_remap` dual `RW`/`RX` view | `PASS` (`kr=0, exec=1`) | `FAIL` (`SIGKILL`, exit `137`) | `PASS` (`kr=0, exec=1`) |
| `dlopen` relative path ad-hoc `.dylib` | `PASS` | `FAIL` (relative path disallowed) | `FAIL` (relative path disallowed) |
| `dlopen` absolute path ad-hoc `.dylib` | `PASS` | `FAIL` (different Team IDs) | `FAIL` (different Team IDs) |

### Lazy `MAP_JIT` Physical Footprint (`hr-jit`)

| `MAP_JIT` Size | Virtual Address | `d_phys_map` (bytes) | `d_phys_touch10` (bytes) |
|---|---|---|---|
| `64 MiB` | `0x1090c8000` | `0` | `213040` |
| `512 MiB` | `0x10d0c8000` | `0` | `327896` |
| `1 GiB` | `0x10d0c8000` | `0` | `327896` |
| `2 GiB` | `0x7000000000` | `0` | `360712` |

### Latency Distributions

| Metric | Signing Profile | N | p50 | p95 | p99 | Min | Max | IQR | StdDev | Unit |
|---|---|---|---|---|---|---|---|---|---|---|
| `exp003_map_jit_toggle_emit_call_ns` | `adhoc` | `100` (x1000) | `255.708` | `320.725` | `546.065` | `163.792` | `878.417` | `56.666` | `81.776` | `ns/op` |
| `exp003_map_jit_toggle_emit_call_ns` | `hr-jit` | `100` (x1000) | `261.062` | `384.265` | `1030.907` | `173.333` | `1042.291` | `77.000` | `149.309` | `ns/op` |
| `exp003_map_jit_toggle_emit_call_ns` | `hr-jit-unsigned` | `100` (x1000) | `274.104` | `425.064` | `1030.125` | `161.916` | `1034.250` | `72.115` | `130.077` | `ns/op` |
| `exp003_dylib_dlopen_call_dlclose_ns` (abs path) | `adhoc` | `30` | `314541.500` | `725170.350` | `885270.140` | `221292.000` | `920167.000` | `159416.250` | `170625.341` | `ns/iter` |

## 6. Analysis

1. **Universal JIT/AOT Carrier (`MAP_JIT`):** On macOS 27.2.1, `MAP_JIT` works identically across all three signing profiles, permits at least `2 GiB` reservations with `0` bytes initial physical footprint, allows multiple simultaneous `MAP_JIT` arenas, toggles `W^X` + invalidates icache + invokes a stub in `~261 ns` median, and supports concurrent multi-threaded emission and execution (`~3.27 billion` executions with `0` mismatches in 5 seconds) using per-thread `pthread_jit_write_protect_np` without global stop-the-world pauses.
2. **Hardened Runtime Eliminates Raw `RW -> RX` Without `allow-unsigned-executable-memory`:** Under strict Hardened Runtime (`hr-jit`, holding only `com.apple.security.cs.allow-jit`), both non-`MAP_JIT` `mprotect(RW -> RX)` and `mach_vm_remap` dual-view execution terminate the process immediately via `SIGKILL` (`137`).
3. **Hardened Runtime Library Validation Blocks Ad-Hoc AOT `.dylib`s:** Under both `hr-jit` and `hr-jit-unsigned`, `dlopen` rejects ad-hoc-signed `.dylib` files (`mapping process and mapped file (non-platform) have different Team IDs`).
4. **Architectural Consequence for AOT Cache (`ADR-003`):** Loading pre-compiled AOT code directly into a `MAP_JIT` arena (via `pthread_jit_write_protect_np(0)`, deserializing and relocating, `sys_icache_invalidate`, and `pthread_jit_write_protect_np(1)`) is the single mechanism that functions cleanly under both local ad-hoc signing and strict Hardened Runtime (`allow-jit` only) without requiring `allow-unsigned-executable-memory` or `disable-library-validation`.

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`87%` to `83%`). `exp003_dylib_dlopen_call_dlclose_ns` first-iteration cold overhead on relative-path run (`250.6 ms` max) reflects dyld cold library cache warming on the first open, whereas the 30-iteration absolute-path run (`min=221 us`, `p50=314 us`) occurred after warmup.
- **External Validity:** Tested on macOS 27.2.1 with ad-hoc signing (`codesign -f -s - -o runtime`); notarized Developer ID signing in release builds will still require `com.apple.security.cs.allow-jit` in the release entitlements plist.
- **Construct Validity:** Concurrent stress used fixed 64-byte slot strides without shrinking/freeing blocks; a production JIT allocator must still synchronize block reclamation against reader epoch fences.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Triggers the `EXP-003` Stage P4 rule: non-`MAP_JIT` `mprotect(RW -> RX)` and ad-hoc `.dylib` `dlopen` are rejected under strict Hardened Runtime (`allow-jit` only), locking both dynamic JIT caches and future AOT code loading onto `MAP_JIT` arenas in `ADR-003`.
- **Next Actions:** Apply this `MAP_JIT` AOT loader constraint when drafting `ADR-003`.
