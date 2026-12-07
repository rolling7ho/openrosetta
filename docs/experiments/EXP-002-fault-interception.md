# EXP-002: `__PAGEZERO` and `PROT_READ` Fault Interception

- **Experiment ID:** `EXP-002`
- **Stage and Spike:** Stage P1 (`P1.2`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ1` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp002_faults.c`](../../feasibility/p1-host/exp002_faults.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** How does macOS 27.2.1 deliver hardware faults from reads into hard `__PAGEZERO` (`0x7ffe0000`) and writes into `PROT_READ` 16 KB host pages (for self-modifying code tracking), and what is the measured round-trip fault latency distribution via POSIX `sigaction`?
- **Hypothesis (`H1`):** POSIX `sigaction` (`SA_SIGINFO | SA_ONSTACK`) delivers exact `si_addr`, `uc_mcontext->__es.__esr`, and `uc_mcontext->__ss` registers for both `__PAGEZERO` reads (`0x7ffe0000`) and `PROT_READ` write faults, allowing deterministic `pc += 4` emulation and permission flipping under both ad-hoc and Hardened Runtime profiles.
- **Objective Pass Criteria:**
  1. `0` handler errors across all warmup and measured fault cycles (`100,000` `__PAGEZERO` faults and `10,000` `PROT_READ` SMC write/re-protect cycles).
  2. Exact faulting address (`si_addr`), `esr`, and faulting instruction encoding captured in `uc_mcontext`.
  3. Clean register injection (`0xCAFEBABE`) and resumption via `pc += 4` under both `adhoc` and `hr-jit` profiles.
- **Objective Fail / Pivot Criteria:** Inability of POSIX `sigaction` to trap or resume `__PAGEZERO` faults requires pivoting to Mach `EXC_BAD_ACCESS` ports (`task_set_exception_ports`). Latency measurements govern whether indirect `0x7ffe0000` reads require dynamic JIT callsite patching.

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
  exp002_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp002_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (87% at session start, 83% at session end)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`feasibility/p1-host/exp002_faults.c`](../../feasibility/p1-host/exp002_faults.c) configures a 64 KiB `sigaltstack` and registers `SIGSEGV` and `SIGBUS` handlers with `SA_SIGINFO | SA_ONSTACK` using only async-signal-safe operations.
  - **Sub-test A (`__PAGEZERO`):** Executes `probe_pagezero_ldr(0x7ffe0000)` (`ldr w0, [x8]`). The handler inspects `si_addr`, `esr`, and the instruction word at `pc`, writes `0xCAFEBABE` into `uc_mcontext->__ss.__x[rt]`, and advances `__pc += 4`. After 1,000 warmup faults, it times 100 batches of 1,000 faults (`100,000` measured faults).
  - **Sub-test B (`PROT_READ` SMC cycle):** Maps one 16,384-byte page, sets `PROT_READ`, and executes `probe_smc_str`. The handler verifies `si_addr` and `esr` `WnR` bit, flips the page to `PROT_READ | PROT_WRITE` via `mprotect`, and returns; the caller re-protects `PROT_READ`. After 500 warmup cycles, it times 100 batches of 100 cycles (`10,000` measured cycles).
- **Control Baselines:** Paired execution under `exp002_adhoc` and `exp002_hr_jit`.
- **Anti-Optimization and Verification:** `otool -tv bin/exp002_adhoc` verified exact emission of `ldr w0, [x8]` (`0xb9400100`) and `str w1, [x0]` (`0xb9000001`). Inline `"memory"` barriers prevent loop elimination.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp002
otool -tv bin/exp002_adhoc | grep -A 6 -E "_probe_pagezero_ldr:|_probe_smc_str:"
./bin/exp002_adhoc
./bin/exp002_hr_jit
```

## 5. Raw Measurements

### Sub-Test Metadata

| Sub-Test | Profile | Signal | `si_code` | `si_addr` | `esr` | `wnr` | `insn` | Handler Errors |
|---|---|---|---|---|---|---|---|---|
| `A_pagezero` | `adhoc` | `11 (SIGSEGV)` | `2` | `0x7ffe0000` | `0x92000006` | `0` | `0xb9400100` | `0` |
| `A_pagezero` | `hr_jit` | `11 (SIGSEGV)` | `2` | `0x7ffe0000` | `0x92000006` | `0` | `0xb9400100` | `0` |
| `B_smc_write` | `adhoc` | `10 (SIGBUS)` | `1` | `0x100648000` | `0x92000047` | `1` | `0xb9000001` | `0` |
| `B_smc_write` | `hr_jit` | `10 (SIGBUS)` | `1` | `0x104220000` | `0x92000047` | `1` | `0xb9000001` | `0` |

### Latency Distributions

| Metric | Signing Profile | N (batches) | p50 | p95 | p99 | Min | Max | IQR | StdDev | Unit |
|---|---|---|---|---|---|---|---|---|---|---|
| `exp002_pagezero_fault_ns` | `adhoc` | `100` (x1000) | `1892.771` | `3196.071` | `3937.107` | `1730.916` | `4290.167` | `327.136` | `501.301` | `ns/fault` |
| `exp002_pagezero_fault_ns` | `hr_jit` | `100` (x1000) | `1881.709` | `3125.457` | `3825.527` | `1731.792` | `4479.959` | `366.302` | `495.815` | `ns/fault` |
| `exp002_smc_fault_reprot_ns` | `adhoc` | `100` (x100) | `2988.960` | `5224.108` | `6485.900` | `2660.420` | `8060.000` | `358.023` | `860.261` | `ns/cycle` |
| `exp002_smc_fault_reprot_ns` | `hr_jit` | `100` (x100) | `2990.420` | `4921.503` | `5986.443` | `2671.670` | `7532.090` | `351.560` | `770.611` | `ns/cycle` |

## 6. Analysis

1. **Signal classification:** Reads into hard `__PAGEZERO` (`0x7ffe0000`) deliver `SIGSEGV` (`11`, `si_code = 2`, `esr = 0x92000006`), whereas writes into `PROT_READ` anonymous pages deliver `SIGBUS` (`10`, `si_code = 1`, `esr = 0x92000047` with `WnR = 1` at bit 6). Any OpenRosetta signal handler for SMC and `KUSER_SHARED_DATA` recovery must inspect both `SIGSEGV` and `SIGBUS` and check `esr` bit 6 (`WnR`) cleanly.
2. **No Hardened Runtime penalty:** Median fault latency is statistically indistinguishable between `adhoc` (`1892.771 ns` / `2988.960 ns`) and `hr_jit` (`1881.709 ns` / `2990.420 ns`).
3. **Callsite patching requirement:** A `~1.89 us` round-trip per fault is viable for rare cold accesses to `0x7ffe0000`, but executing `500,000` faults per second in a tight `GetTickCount` or `QueryPerformanceCounter` polling loop would consume an entire CPU core. Therefore `ADR-001` and `ADR-003` must combine static rewriting of constant `0x7ffe0000` references with dynamic callsite patching (or fast inline address checks) for any indirect load that traps on `0x7ffe0000`.
4. **SMC fault-cycle budget:** A full 16 KB `SIGBUS` + `mprotect(RW)` + `mprotect(R)` cycle costs `~2.99 us` median (`~334,000` cycles/sec maximum on one core). Pages experiencing frequent write traps from mixed code and writable data inside one 16 KB host page must fall back to software write-checking or short-lived uncached execution rather than remaining permanently write-protected.

## 7. Threats to Validity

- **Internal Validity:** Executed on battery power (`87%` to `83%`), which can lower boost clocks slightly relative to AC power and widen `p99` tails (`3937 ns` to `8060 ns`) due to background OS scheduling interrupts. Batch averaging across 1,000 (`Sub-test A`) and 100 (`Sub-test B`) consecutive faults smooths single-event `clock_gettime_nsec_np` quantization while exposing inter-batch tail jitter.
- **External Validity:** Measured on Apple M4 Pro on macOS 27.2.1; XNU trap overhead varies across macOS kernel versions and Apple Silicon generations.
- **Construct Validity:** Sub-test A decoded a fixed-width single `LDR` instruction; real translator recovery must decode all `arm64` load/store encodings emitted by the JIT or consult a compact PC-to-state side table.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Resolves `EXP-002` in Stage P4. POSIX `sigaction` (`SIGSEGV` and `SIGBUS`) replaces Mach `EXC_BAD_ACCESS` for `__PAGEZERO` and SMC fault interception, aligning cleanly with `../winecx/dlls/ntdll/unix/signal_arm64.c`. Establishes a `~1.89 us` fault floor requiring dynamic JIT patching for hot indirect `0x7ffe0000` loads in `ADR-001` and `ADR-003`.
- **Next Actions:** Proceed to Wine `signal_arm64.c` fault integration design in `EXP-008` and `ADR-001`.
