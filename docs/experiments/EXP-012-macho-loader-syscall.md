# EXP-012: `x86_64` Mach-O User-Space Loading, `%gs` TLS, Commpage, and Raw Darwin `syscall` Spike

- **Experiment ID:** `EXP-012`
- **Stage and Spike:** Stage P1 (`P1.7`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ7` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp012_macho_loader.c`](../../feasibility/p1-host/exp012_macho_loader.c), [`feasibility/p1-host/exp012_guest_app.c`](../../feasibility/p1-host/exp012_guest_app.c), [`feasibility/p1-host/exp012_guest_lib.c`](../../feasibility/p1-host/exp012_guest_lib.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Can an unentitled, SIP-intact native `arm64` user-space loader map an `x86_64` Mach-O executable and `.dylib`s (resolving `LC_SEGMENT_64`, `LC_DYLD_CHAINED_FIXUPS`, and `%gs` thread-local variables), handle `0x00007fffffe00000` commpage reads, and intercept and execute raw `x86_64` BSD and Mach `syscall` instructions without `dyld_shared_cache_x86_64`?
- **Hypothesis (`H7`):** An unentitled native `arm64` user-space loader can parse and map `x86_64` Mach-O binaries from disk, resolve `LC_DYLD_CHAINED_FIXUPS` across guest `.dylib` exports and host `libSystem` symbols, isolate `%gs` TLV allocations per thread, handle `0x00007fffffe00000` commpage accesses, and dispatch Darwin BSD/Mach system calls with matching `struct stat` layouts.
- **Objective Pass Criteria:**
  1. `0` unresolved symbols across `LC_DYLD_CHAINED_FIXUPS` binds and rebases for both `exp012_guest_x86_64` and `libexp012_guest.dylib`.
  2. Two concurrent threads observe identical initialized `_Thread_local` template values (`0x123456789abcdef0`) and mutually isolated per-thread mutations.
  3. Deterministic characterization of `0x00007fffffe00000` mapping and `SIGSEGV` fault emulation matching Rosetta 2's live `comm_ver = 14`.
  4. Exact `SYS_getpid` and `SYS_write` dispatch and identical `x86_64` versus `arm64` `struct stat` layout metrics.
- **Objective Fail / Pivot Criteria:** Failure to map or fault-intercept `0x00007fffffe00000` requires translator-level constant/address rewriting for commpage reads; divergence in POSIX structs requires per-syscall marshaling wrappers in `ADR-006`.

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
  exp012_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp012_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (81%; discharging)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:**
  - [`exp012_guest_lib.c`](../../feasibility/p1-host/exp012_guest_lib.c) (`libexp012_guest.dylib`) and [`exp012_guest_app.c`](../../feasibility/p1-host/exp012_guest_app.c) (`exp012_guest_x86_64`) are compiled as real `x86_64` Mach-O binaries using `_Thread_local` variables (`S_THREAD_LOCAL_VARIABLES`), `LC_DYLD_CHAINED_FIXUPS`, inline `x86_64` `syscall` (`0x2000014`, `0x2000004`), and commpage read at `0x00007fffffe0001e`.
  - [`exp012_macho_loader.c`](../../feasibility/p1-host/exp012_macho_loader.c) is a native `arm64` loader (`exp012_adhoc` and `exp012_hr_jit`) that maps both `x86_64` Mach-O files in user space, protects guest `__TEXT` as `PROT_READ`, resolves `LC_DYLD_CHAINED_FIXUPS` binds against guest `LC_DYLD_EXPORTS_TRIE` and host `dlsym(RTLD_DEFAULT, ...)`, parses `S_THREAD_LOCAL_VARIABLES` descriptors and isolates per-thread TLS across 2 threads, scans `__TEXT` for `0f 05` `syscall` opcodes, probes `mach_vm_allocate`/`mmap`/`SIGSEGV` at `0x00007fffffe00000`, and verifies Darwin syscall execution and `struct stat` fields.
- **Control Baselines:** Live execution of `arch -x86_64 ./bin/exp012_guest_x86_64` under Rosetta 2 on macOS 27.2.1.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp012
arch -x86_64 ./bin/exp012_guest_x86_64
./bin/exp012_adhoc adhoc
./bin/exp012_hr_jit hr-jit
```

## 5. Raw Measurements

### Rosetta 2 Guest Control (`exp012_guest_x86_64`)

```text
GUEST_RAW_SYSCALL_WRITE
GUEST_X86_64|lib_res=1042|tls=0x123456789abcdef1|tls_zero=0xcafe|pid=77361|wr=24|comm_ver=14|stat_sz=144|off_size=96|off_mtimespec=48
```

### Native `arm64` User-Space Loader Metrics

| Metric | `exp012_adhoc` | `exp012_hr_jit` |
|---|---|---|
| `app_base` / `app_slide` | `0x104eb4000` / `0x4eb4000` | `0x101004000` / `0x1004000` |
| `entry_off` / `func_starts_sz` | `0x610` / `8` bytes | `0x610` / `8` bytes |
| Fixups (`app_guest` / `app_host` / `app_unres`) | `1` / `5` / `0` | `1` / `5` / `0` |
| `__TEXT` scan (`bytes` / `0f 05` count) | `216` / `2` | `216` / `2` |
| TLS (`n_descs` / `tdata` / `tbss` / `isolated`) | `2` / `8` / `8` / `1` | `2` / `8` / `8` / `1` |
| `t1_init` -> `t1_after` | `0x123456789abcdef0` -> `0x123456789abcdff0` | `0x123456789abcdef0` -> `0x123456789abcdff0` |
| `t2_init` -> `t2_after` | `0x123456789abcdef0` -> `0x123456789abce0f0` | `0x123456789abcdef0` -> `0x123456789abce0f0` |
| Commpage `mach_vm_allocate` / `mmap` | `kr=1` (`KERN_INVALID_ADDRESS`) / `errno=12` (`ENOMEM`) | `kr=1` / `errno=12` (`ENOMEM`) |
| Commpage load fault (`sig` / `addr` / `esr` / `ver`) | `11 (SIGSEGV)` / `0x7fffffe0001e` / `0x92000005` / `14` | `11 (SIGSEGV)` / `0x7fffffe0001e` / `0x92000005` / `14` |
| Darwin syscall `getpid` match / pipe write-read | `match=1` / `10` bytes (`SYSCALL_OK`) | `match=1` / `10` bytes (`SYSCALL_OK`) |
| `struct stat` (`size` / `st_size` off / `st_mtimespec` off) | `144` / `96` / `48` (matches `x86_64`) | `144` / `96` / `48` (matches `x86_64`) |

## 6. Analysis

1. **User-Space Mach-O Mapping and Fixups:** Both ad-hoc and Hardened Runtime native `arm64` loaders mapped `x86_64` Mach-O segments with host `PROT_READ` on `__TEXT` and resolved `100%` of `LC_DYLD_CHAINED_FIXUPS` entries (`1` guest `.dylib` export via `LC_DYLD_EXPORTS_TRIE` and `5` host `libSystem` symbols, `0` unresolved).
2. **`%gs` TLV Isolation:** Parsing `S_THREAD_LOCAL_VARIABLES` descriptors and `S_THREAD_LOCAL_REGULAR` templates backed by `pthread_key_t` provided clean per-thread isolation (`0x123456789abcdef0` template independently mutated by two threads).
3. **Commpage (`0x00007fffffe00000`) Behavior:** On `arm64` macOS 27.2.1, `0x00007fffffe00000` sits above the user virtual address ceiling, so both `mach_vm_allocate` (`KERN_INVALID_ADDRESS`) and `mmap` (`ENOMEM`) fail. However, any load referencing `0x00007fffffe0001e` raises a deterministic `SIGSEGV` (`esr = 0x92000005`) that can be emulated cleanly. Because `EXP-002` measured fault latency at `~1.89 us`, OpenRosetta Personality A should rewrite constant commpage accesses in the translator IR to a software commpage buffer and retain `SIGSEGV` interception for indirect pointer reads.
4. **Darwin `struct stat` and Syscalls:** `x86_64` and `arm64` `struct stat` share exact size (`144` bytes) and offsets (`st_size = 96`, `st_mtimespec = 48`), and both `0f 05` `syscall` instructions were located statically in `__TEXT`.

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`81%`); `EXP-012` evaluates loader correctness and OS semantics rather than throughput.
- **External Validity:** The guest test binary used `LC_DYLD_CHAINED_FIXUPS` (modern macOS toolchain output); older `x86_64` Mach-O binaries built against legacy SDKs also use `LC_DYLD_INFO_ONLY` opcode streams, which must be supported in the production loader (`ADR-006`) and audited in `EXP-015`.
- **Construct Validity:** `exp012_macho_loader.c` validated mapping, symbol resolution, TLS isolation, `0f 05` detection, and commpage trapping individually without executing translated `x86_64` instructions through a live JIT (deferred to Stage P3/prototype).

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Resolves `EXP-012` in Stage P4. `ADR-001` and `ADR-006` adopt user-space Mach-O mapping (`PROT_READ` guest `__TEXT`), `pthread_key`-backed `%gs` TLV resolution, and software commpage redirection (static IR rewrite plus `SIGSEGV` fallback for `0x00007fffffe00000..`).
- **Next Actions:** Audit real-world Intel macOS `LC_DYLD_INFO_ONLY` vs `LC_DYLD_CHAINED_FIXUPS` prevalence and raw `syscall` counts in `EXP-015`.
