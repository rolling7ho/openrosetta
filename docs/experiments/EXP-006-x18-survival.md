# EXP-006: `x18` Register Survival Across Preemption, Signals, and Metal

- **Experiment ID:** `EXP-006`
- **Stage and Spike:** Stage P1 (`P1.6`)
- **Date:** `2026-12-07`
- **Status:** `Refuted`
- **Linked Research Question:** `RQ4` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp006_x18_survival.m`](../../feasibility/p1-host/exp006_x18_survival.m), [`feasibility/p1-host/exp006_worker_arm64.S`](../../feasibility/p1-host/exp006_worker_arm64.S)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Does XNU on macOS 27.2.1 preserve the `x18` register across thread preemption, POSIX signal delivery and `sigreturn`, and concurrent Metal/Objective-C execution in sibling threads on an unentitled `arm64` process?
- **Hypothesis (`H4`, `x18` component):** XNU preserves `x18` across OS thread preemption, POSIX `SIGUSR1` delivery, `sigreturn`, and concurrent sibling-thread Metal execution, allowing Wine's `../winecx/dlls/ntdll/unix/signal_arm64.c` convention of pinning the Windows TEB in `x18` during PE execution.
- **Objective Pass Criteria:** `0` `x18` mismatches across all worker assembly loop iterations and `0` `x18` mismatches inside `uc_mcontext->__ss.__x[18]` across `40,000` `SIGUSR1` signal deliveries over 10 seconds under both `adhoc` and `hr-jit` profiles.
- **Objective Fail / Pivot Criteria:** Any non-zero mismatch count refutes `x18` TEB pinning on unentitled macOS 27.2.1 and triggers the Stage P4 gate requiring `ADR-004` and `../winecx` to relocate Windows TEB addressing off `x18` before `arm64ec` bring-up.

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
  exp006_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp006_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp006_worker_arm64.S`](../../feasibility/p1-host/exp006_worker_arm64.S) runs an isolated pure-assembly loop (`exp006_worker_loop`) on 4 worker threads. Each worker loads a distinct 64-bit sentinel into `x18`, sets `armed_flag = 1`, and checks `cmp x18, x0` on every iteration without calling any C function or system call. On mismatch, it records the corrupted `x18` value, increments `loop_mismatches`, and restores `x18`.
  - A controller thread sends `SIGUSR1` at 1 ms intervals (`10,000` signals per worker over 10 seconds). The `SA_SIGINFO | SA_ONSTACK` signal handler inspects `uc_mcontext->__ss.__x[18]` on handler entry before user handler logic executes.
  - A 5th thread continuously allocates Objective-C `NSAutoreleasePool` objects and dispatches Metal compute buffers for the full duration.
  - A synchronous same-thread probe (`exp006_sync_objc_probe`) pins `x18` and invokes an Objective-C Foundation routine on the same thread to verify direct ABI clobbering.
- **Control Baselines:**
  1. A 2-second `--no-signals` control run (`send_signals = 0`) isolating OS preemption and interrupt return from `SIGUSR1` delivery.
  2. Paired 10-second `send_signals = 1` runs under both `exp006_adhoc` and `exp006_hr_jit`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp006
./bin/exp006_adhoc adhoc --no-signals
./bin/exp006_adhoc adhoc
./bin/exp006_hr_jit hr-jit
```

## 5. Raw Measurements

| Run | Profile | `send_signals` | Metal Dispatches | Total Loop Iters | Loop Mismatches | Last Bad `x18` (Loop) | Total Signals | Signal Mismatches | Last Bad `x18` (Signal) | Same-Thread ObjC Preserved |
|---|---|---|---|---|---|---|---|---|---|---|
| Control (2s) | `adhoc` | `0` | `18071` | `18965170717` | `36550` | `0x0000000000000000` | `0` | `0` | `0x0000000000000000` | `0` (`after=0x0`) |
| Full (10s) | `adhoc` | `1` | `87321` | `92826658035` | `275923` | `0x0000000000000000` | `40000` | `565` | `0x0000000000000000` | `0` (`after=0x0`) |
| Full (10s) | `hr-jit` | `1` | `95375` | `92625570363` | `266299` | `0x0000000000000000` | `40000` | `568` | `0x0000000000000000` | `0` (`after=0x0`) |

### Per-Worker Breakdown (`exp006_hr_jit`, 10s)

| Worker | Sentinel | Iterations | Loop Mismatches | Signals | Signal Mismatches |
|---|---|---|---|---|---|
| `0` | `0x1111222233334444` | `23094128617` | `66952` | `10000` | `134` |
| `1` | `0x5555666677778888` | `23133526616` | `66901` | `10000` | `127` |
| `2` | `0x9999aaaabbbbcccc` | `23138503907` | `67198` | `10000` | `147` |
| `3` | `0xddddeeeeffff0001` | `23259411223` | `65248` | `10000` | `160` |

## 6. Analysis

1. **XNU Actively Zeroes `x18` on Unentitled `arm64` Processes:** Inside `exp006_worker_loop`, zero C code or system calls execute, yet `x18` was overwritten with `0x0000000000000000` `275,923` times (`adhoc`) and `266,299` times (`hr-jit`) over 10 seconds (`~6,650` to `~6,900` times per second per core).
2. **Preemption Alone Triggers Zeroing (`--no-signals`):** With `SIGUSR1` disabled over 2 seconds, `36,550` zeroing events still occurred (`~4,568` per second per core), proving that XNU context switches or timer interrupts zero `x18` on return to unentitled user space.
3. **Signal Handlers Observe Pre-Zeroed `x18`:** `565` (`adhoc`) and `568` (`hr-jit`) out of `40,000` `SIGUSR1` entries observed `uc_mcontext->__ss.__x[18] == 0` upon entering the signal handler, showing `x18` had already been zeroed before signal delivery or during exception/preemption entry (and matching Apple's Darwin `arm64` ABI specification stating `x18` is reserved by the platform and must not be relied upon in user code without special OS support).
4. **Critical Impact on `../winecx`:** `../winecx/dlls/ntdll/unix/signal_arm64.c` pins the Windows TEB in `x18` and skips saving/restoring `x18` in `CONTEXT_INTEGER`. On an unentitled macOS 27.2.1 `arm64` binary lacking `com.apple.developer.cross-architecture-support`, any thread preemption zeroes `x18`, causing immediate `NULL` dereferences on the next TEB access (`NtCurrentTeb()`).

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`87%` to `83%`). `exp006_worker_loop` recorded `last_bad_loop_x18` as `0x0`; while intermediate mismatch values before the final one are overwritten, `last_bad` across all 4 workers in all 3 runs (`12` independent thread runs) was consistently `0x0000000000000000`.
- **External Validity:** Tested on unentitled ad-hoc and Hardened Runtime (`allow-jit`) binaries on macOS 27.2.1; binaries signed with Apple's restricted `com.apple.developer.cross-architecture-support` entitlement were intentionally not tested per the entitlement-free invariant.
- **Construct Validity:** Directly exercises a pure user-space `arm64` register-pinning loop under normal XNU multitasking and POSIX signals, matching translated PE execution inside `../winecx`.

## 8. Verdict and Research Impact

- **Verdict:** `Refuted` (Hypothesis that XNU preserves `x18` for unentitled `arm64` user-space code is disproven on macOS 27.2.1).
- **Impact on ADRs and Gate Matrix:** **Triggers the `EXP-006` Stage P4 gate.** Unentitled native `arm64` Wine (`../winecx`) and OpenRosetta (`ADR-003`, `ADR-004`) cannot use `x18` to hold the Windows `TEB` pointer. Instead, `../winecx` and OpenRosetta must store the `TEB` pointer in a non-reserved callee-saved `arm64` register (for example `x28` or a dedicated state register, or `pthread_getspecific` / `TPIDRRO_EL0`-indexed TLS slot) and update `signal_arm64.c` and ARM64EC toolchain/runtime glue accordingly.
- **Next Actions:** Record this finding in `EXP-008` (`../winecx` entitlement gap audit) and design non-`x18` TEB storage in `ADR-004`.
