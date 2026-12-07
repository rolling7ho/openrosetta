# Feasibility and Preliminary Phase Plan

## 1. Purpose and Research Governance

Planning for a clean-room, entitlement-free Rosetta 2 replacement is its own formal research phase. Writing a binary translator and native `arm64` Wine host without first proving XNU kernel behavior, Apple Silicon memory ordering overhead, GPU zero-copy compatibility, and Wine initialization constraints risks invalidating months of implementation work.

This plan is governed by [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md) and [`docs/METHODOLOGY.md`](METHODOLOGY.md):

- Every architectural, algorithmic, language, data-structure, and tooling choice must be selected strictly because it is objectively best for the technical workload and constraints, never because an alternative is easier to implement or appears cleaner.
- Execution follows the empirical cadence: make it work, clean it up later. First prove existential platform invariants via focused spikes, then lock the objectively best architecture in Stage P3 ADRs, then validate the chosen architecture via a minimal end-to-end prototype before investing in full multi-tier hardening and refactoring.
- Every Stage P1 and Stage P2 investigation must produce a formal report in `docs/experiments/` using [`docs/templates/EXPERIMENT_TEMPLATE.md`](templates/EXPERIMENT_TEMPLATE.md) and update [`docs/experiments/INDEX.md`](experiments/INDEX.md). Negative results (`Refuted`, `Inconclusive`, or `Blocked`) are preserved permanently.

This phase consists of four sequential stages:

1. **Stage P1:** Host Platform and XNU Empirical Spikes (`EXP-001` through `EXP-006`, plus `EXP-012` through `EXP-014`).
2. **Stage P2:** Workload, Wine, Mach-O, and Graphics Audit (`EXP-007` through `EXP-011`, plus `EXP-015` and `EXP-016`).
3. **Stage P3:** Objective Preliminary Architecture Specification (`ADR-001` through `ADR-006`).
4. **Stage P4:** Research Gate and Graduation Readiness Review.

---

## 2. Stage P1: Host Platform and XNU Empirical Spikes

Each P1 spike must be implemented as a standalone, reproducible program under `feasibility/p1-host/` and compiled with Apple Clang on macOS 27.2.1 (`arm64`). Every benchmark and statistical summary must follow [`docs/METHODOLOGY.md`](METHODOLOGY.md), including full environment manifests, warm-up phases, `p50`/`p95`/`p99`/min/max/IQR/StdDev distributions, and threats to validity.

### P1.1 (`EXP-001`): `G32_BASE` 4 GiB Virtual Window and File-Backed Mapping

- **Linked Research Question and Hypothesis:** `RQ1`, `H1`.
- **Question to Answer:** Can an unentitled `arm64` Mach-O process reliably reserve a 4 GiB-aligned region of `4 GiB + 64 KiB` (`0x1_0000_0000 + 0x10000` bytes) above the 4 GiB `__PAGEZERO`, map both anonymous and file-backed regions inside it via `MAP_FIXED`, and access it with `arm64` unsigned-extend addressing (`[X_BASE, W_EA, UXTW]`) without colliding with `dyld`, `libmalloc`, or Metal allocations?
- **Technical Justification:**
  - XNU enforces a 4 GiB hard `__PAGEZERO` on native `arm64` processes lacking `com.apple.developer.cross-architecture-support`, blocking 32-bit guest pointers (`0x0000_0000` to `0xFFFF_FFFF`).
  - Reserving a 4 GiB-aligned base (`mask = 0xFFFFFFFFULL`) places `G32_BASE` at a multiple of `4 GiB`. Alignment allows `O(1)` membership tests via `(ptr >> 32) == (G32_BASE >> 32)` and zero-cost host-to-32-bit pointer truncation.
  - Adding an extra `64 KiB` top guard catches 32-bit guest accesses at `0xFFFF_FFF0..0xFFFF_FFFF` that span past the 4 GiB boundary without wrapping into unrelated host allocations.
  - Real 32-bit Wine PE loading (`NtMapViewOfSection`) requires file-backed `mmap(..., MAP_FIXED)` inside the reservation, not just anonymous `MAP_ANON` pages.
- **Concrete Test:**
  1. Call `mach_vm_map(..., size = 0x100010000ULL, mask = 0xFFFFFFFFULL, flags = VM_FLAGS_ANYWHERE, ..., cur_protection = VM_PROT_NONE, max_protection = VM_PROT_ALL)` at process startup across 100 launches under both ad-hoc signing (`codesign -f -s -`) and hardened runtime (`com.apple.security.cs.allow-jit`).
  2. Query `task_info(..., TASK_VM_INFO, ...)` before and after reservation to measure `virtual_size` and `phys_footprint`.
  3. Capture `vmmap` output to verify placement relative to `dyld`, stack, heap, and `MALLOC_LARGE` regions.
  4. Map anonymous `PROT_READ | PROT_WRITE` pages via `mmap(..., MAP_FIXED | MAP_ANON)`, map a real file-backed section (`PROT_READ` and `PROT_READ | PROT_EXEC`) via `mmap(..., MAP_FIXED)` at `G32_BASE + 0x00400000`, and map a `MAP_SHARED` page at `G32_BASE + 0x7ffe0000`, while keeping `[G32_BASE, G32_BASE + 0x10000)` and `[G32_BASE + 0x100000000ULL, G32_BASE + 0x100010000ULL)` unmapped.
  5. Execute `arm64` assembly probes performing `LDR` and `STR` using `[X_BASE, W_EA, UXTW]` at offsets `0x00010000`, `0x00400000`, `0x7ffe0000`, and `0xFFFF_F000`, and confirm `SIGSEGV` or `SIGBUS` faults on the null guard (`0x0`) and upper guard (`0x1_0000_0000`).
- **Measured Outputs:** Reservation success rate across 100 launches, delta `phys_footprint` in bytes, `vmmap` region summary, file-backed `MAP_FIXED` status, and guard fault verification.
- **Go / Pivot Signal:** Proceed if reservation succeeds across 100 launches with negligible `phys_footprint` increase and file-backed `MAP_FIXED` mappings succeed; pivot to segmented software translation if XNU rejects 4 GiB-aligned `VM_PROT_NONE` reservations or file-backed `MAP_FIXED` overrides.

### P1.2 (`EXP-002`): `__PAGEZERO` and `PROT_READ` Fault Interception

- **Linked Research Question and Hypothesis:** `RQ1`, `H1`.
- **Question to Answer:** How does macOS 27.2.1 deliver hardware faults from reads into hard `__PAGEZERO` (for example `0x7ffe0000`) and writes into `PROT_READ` 16 KB host pages (for self-modifying code tracking), and what is the measured round-trip fault latency distribution via POSIX `sigaction` versus Mach `EXC_BAD_ACCESS`?
- **Technical Justification:**
  - Wine's native signal infrastructure in `../winecx/dlls/ntdll/unix/signal_arm64.c` uses POSIX `sigaction` (`uc_mcontext->__ss` and `uc_mcontext->__es.__esr`). Keeping fault interception in POSIX `sigaction` avoids conflicting with Wine's signal dispatch or maintaining separate per-thread Mach exception ports.
  - Measuring 100,000 `__PAGEZERO` fault round-trips establishes whether unpatched indirect reads from `0x7ffe0000` (such as `GetTickCount64` or `QueryPerformanceCounter` loops) are viable under trap-and-emulate or require dynamic callsite patching in the translator.
  - Measuring 10,000 `PROT_READ` write faults establishes the cost of page-level self-modifying code (SMC) detection on 16 KB host pages.
- **Concrete Test:**
  1. Register a `sigaction(SIGSEGV, ...)` and `sigaction(SIGBUS, ...)` handler with `SA_SIGINFO | SA_ONSTACK`.
  2. Execute a controlled `arm64` `LDR W0, [X1]` targeting `0x7ffe0000` (`__PAGEZERO`); record the delivered signal number, `si_addr`, `uc_mcontext->__es.__esr`, decode the faulting instruction, write a synthetic value to `uc_mcontext->__ss.__x[0]`, advance `uc_mcontext->__ss.__pc += 4`, return from the handler, and verify execution resumes cleanly.
  3. Repeat the `__PAGEZERO` read 100,000 times (after warm-up) and record the per-fault latency distribution (`p50`, `p95`, `p99`, min, max, IQR, StdDev).
  4. Map a 16 KB page `PROT_READ`, trigger `STR` into it, unprotect to `PROT_READ | PROT_WRITE` inside the handler, resume, and measure 10,000 fault-unprotect-reprotect cycles.
  5. Test Mach `task_set_exception_ports` (`EXC_BAD_ACCESS`) only as a fallback comparison if POSIX `sigaction` omits `si_addr`, `esr`, or fails to resume `__PAGEZERO` faults.
- **Measured Outputs:** Exact signal type (`SIGSEGV` vs `SIGBUS`), `si_addr` and `esr` fidelity, nanoseconds per `__PAGEZERO` fault round-trip distribution, and nanoseconds per `PROT_READ` SMC fault cycle.
- **Go / Pivot Signal:** Proceed with POSIX `sigaction` if `si_addr`, `esr`, and `pc += 4` resume work deterministically; require JIT callsite patching for indirect `0x7ffe0000` accesses if fault latency breaks loop performance budgets.

### P1.3 (`EXP-003`): `MAP_JIT` Limits, Concurrent Emit/Execute, and AOT Executable Loading

- **Linked Research Question and Hypothesis:** `RQ2`, `H2`.
- **Question to Answer:** What executable memory mechanisms (`MAP_JIT` arenas, concurrent thread write/execute toggling, anonymous `RW -> RX` transitions, `mach_vm_remap` dual views, and ad-hoc-signed `.dylib` loading) are permitted by macOS 27.2.1 under ad-hoc signing and hardened runtime?
- **Technical Justification:**
  - The translator requires dynamic writable-then-executable memory for JIT code caches and a low-overhead executable loading mechanism for pre-compiled AOT code.
  - `../winecx` commit `eb6cb20f` relies on flipping pages between `RW` and `RX` on demand. Testing concurrent Thread A emission and Thread B execution inside one `MAP_JIT` arena proves whether per-thread `pthread_jit_write_protect_np` allows lock-free JIT compilation without global stop-the-world pauses.
  - Testing `mprotect(RW -> RX)`, `mach_vm_remap` dual views, and `dlopen()` of a generated ad-hoc-signed `.dylib` establishes which AOT loading mechanisms work without `com.apple.security.cs.allow-unsigned-executable-memory`.
- **Concrete Test:**
  1. Run the test matrix under three signing profiles: (a) `codesign -f -s -` (ad-hoc), (b) hardened runtime with `com.apple.security.cs.allow-jit` only, and (c) hardened runtime with `com.apple.security.cs.allow-jit` plus `com.apple.security.cs.allow-unsigned-executable-memory`.
  2. Probe `mmap(..., PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0)` across single and multiple arenas up to 2 GiB total virtual size; inspect `phys_footprint` before and after touching sparse pages.
  3. Measure latency distributions of `pthread_jit_write_protect_np(0)`, writing a 64-byte `arm64` stub, calling `sys_icache_invalidate`, and `pthread_jit_write_protect_np(1)`.
  4. Run Thread A continuously emitting new stubs into unused offsets of a `MAP_JIT` arena while Thread B concurrently executes previously emitted stubs in the same arena for 5 seconds; assert zero `SIGBUS` or `SIGSEGV` crashes.
  5. Test non-`MAP_JIT` anonymous `mmap(PROT_READ | PROT_WRITE)` followed by writing machine code, `sys_icache_invalidate`, and `mprotect(..., PROT_READ | PROT_EXEC)` (including `MAP_SHARED` and `mach_vm_remap` dual-mapping variants).
  6. Generate a minimal valid `arm64` Mach-O `.dylib` on disk, sign it with `codesign -f -s -`, load it via `dlopen()`, and invoke a symbol.
- **Measured Outputs:** Pass/fail matrix across all three signing profiles, maximum `MAP_JIT` reservation size, `pthread_jit_write_protect_np` toggle latency distribution, concurrent emit/execute pass/fail, `mprotect(RW -> RX)` pass/fail, and `dlopen` latency.
- **Go / Pivot Signal:** Proceed with `MAP_JIT` for dynamic JIT if concurrent emit/execute passes; if `mprotect(RW -> RX)` fails under hardened runtime without `allow-unsigned-executable-memory`, lock AOT cache loading onto either `MAP_JIT` or signed Mach-O `.dylib` bundles in `ADR-003`.

### P1.4 (`EXP-004`): CPU Extensions Probe and Software x86-TSO Cost vs Rosetta 2

- **Linked Research Question and Hypothesis:** `RQ3`, `H3`.
- **Question to Answer:** Which relevant ARMv8 extensions are present on this Apple Silicon CPU, and what is the measured performance ratio between software x86-TSO variants and `x86_64` code running under Rosetta 2 on macOS 27.2.1?
- **Technical Justification:**
  - Unentitled user-space processes on macOS cannot enable Apple Silicon's hardware TSO mode (`ACTLR.TSOEN`), so memory ordering must be enforced in software.
  - Standard `LDAR`/`STLR` implements full sequential consistency, which stalls `Store -> Load` pairs even though x86-TSO permits store-buffer forwarding. `FEAT_LRCPC` (`LDAPR`) and `FEAT_LRCPC2` (`LDAPUR`/`STLUR`) implement exact Release Consistency Processor Consistent (RCpc) semantics matching x86-TSO, and `FEAT_LRCPC3` (`LDIAPP`/`STILP`) enables paired atomic ordering.
  - Measuring both `LDAR`/`STLR` and `LDAPR`/`STLR` (`LDAPUR`/`STLUR`) plus stack-access elision directly against identical `clang -arch x86_64 -O2` benchmarks under Rosetta 2 provides objective data for selecting the IR memory-ordering strategy in `ADR-003`.
- **Concrete Test:**
  1. Query `sysctl hw.optional.arm.*` for `FEAT_FlagM`, `FEAT_FlagM2`, `FEAT_LRCPC`, `FEAT_LRCPC2`, `FEAT_LRCPC3`, `FEAT_LSE`, and `FEAT_LSE2`.
  2. Execute a live instruction probe (guarded by `SIGILL` handler) for `cfinv`, `rmif`, `setf8`, `axflag`, `xaflag`, `ldapr`, `ldapur`, `stlur`, `ldiapp`, `stilp`, `casal`, and `ldaddal` to verify hardware and assembler behavior.
  3. Implement five deterministic micro-kernels in C and hand-tuned `arm64` assembly with compiler anti-optimization barriers and `otool -tv` inspection:
     - Sequential array scan and reduction (read-heavy).
     - Pointer-chasing linked traversal (latency-bound load-use).
     - Multi-threaded SPSC/MPSC lock-free ring buffer (producer/consumer ordering stress).
     - Dense 128-bit SIMD matrix multiplication (compute-bound).
     - Mixed stack-spill and heap-update tight loop (simulating register pressure and stack traffic).
  4. Measure at least 30 timed iterations (after warm-up) across six variants per kernel:
     - Native `arm64` plain `LDR`/`STR` (`clang -O2`).
     - `arm64` `LDAR`/`STLR` on every memory operation.
     - `arm64` `LDAPR`/`STLR` (`FEAT_LRCPC`) on every memory operation.
     - `arm64` `LDAPUR`/`STLUR` (`FEAT_LRCPC2`) on offset memory operations.
     - `arm64` stack-elided (`LDR`/`STR` on local stack slots, `LDAPR`/`STLR` on shared/heap pointers).
     - Identical C source compiled with `clang -arch x86_64 -O2` executed under Rosetta 2 on this macOS 27.2.1 host (reporting cold first-launch and warm cached runs separately).
- **Measured Outputs:** Verified hardware extension bitmap, full distribution metrics (`p50`, `p95`, `p99`, min, max, IQR, StdDev), and normalized ratios against both native `arm64` and Rosetta 2.
- **Go / Pivot Signal:** Objective threshold for `ADR-003`: determine whether `LDAPR`/`STLR` with static stack/local escape analysis achieves competitive throughput against Rosetta 2 or whether whole-trace inter-procedural alias analysis is required from the outset.

### P1.5 (`EXP-005`): Zero-Copy GPU Buffer Mapping Inside `G32_BASE`

- **Linked Research Question and Hypothesis:** `RQ1`, `H1`.
- **Question to Answer:** When a 32-bit Windows game maps a GPU resource (`ID3D11DeviceContext::Map`, `ID3D12Resource::Map`, or `vkMapMemory`), can `[MTLBuffer contents]` be exposed inside `[G32_BASE, G32_BASE + 4 GiB)` with true CPU/GPU coherence and zero memory copies?
- **Technical Justification:**
  - `gmacmetal` (`../dxmt`) and Metal-backed Vulkan drivers (`KosmicKrisp` and `MoltenVK`) return 64-bit host virtual pointers from `[MTLBuffer contents]` allocated by Metal above the 4 GiB boundary.
  - A 32-bit game executing inside `G32_BASE` can only dereference 32-bit addresses (`G32_BASE + addr32`). If `mach_vm_remap(..., copy = FALSE)` aliases an existing `[MTLBuffer contents]` allocation into `[G32_BASE, G32_BASE + 4 GiB)`, both `gmacmetal` and `vkMapMemory` achieve zero-copy shared GPU buffers for 32-bit games. If `mach_vm_remap` fails on Metal-backed VM objects, the alternative is `newBufferWithBytesNoCopy:` wrapping a 16 KB-aligned buffer allocated inside `G32_BASE` (or staging copies on `Unmap`).
- **Concrete Test:**
  1. Write an Objective-C test linking `Metal.framework` and `Foundation.framework` using `MTLCreateSystemDefaultDevice()`.
  2. Reserve a `G32_BASE` window using the P1.1 routine.
  3. **Path A (`mach_vm_remap` alias):** Allocate a 1 MiB `MTLBuffer` with `MTLResourceStorageModeShared`, obtain `void *src = [buf contents]`, and call `mach_vm_remap(mach_task_self(), &dst, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), (mach_vm_address_t)src, FALSE, &cur_prot, &max_prot, VM_INHERIT_NONE)` where `dst` is inside `[G32_BASE, G32_BASE + 4 GiB)`.
  4. **Path B (`newBufferWithBytesNoCopy:`):** `mmap` a 16 KB-aligned 1 MiB region inside `[G32_BASE, G32_BASE + 4 GiB)` and wrap it via `[device newBufferWithBytesNoCopy:ptr length:size options:MTLResourceStorageModeShared deallocator:nil]`.
  5. For each working path, write a known `uint32_t` pattern through the `G32_BASE` alias pointer, dispatch a Metal compute kernel that reads and increments every `uint32_t` element in place, call `waitUntilCompleted`, and verify the updated values through the `G32_BASE` alias pointer without any `memcpy`.
- **Measured Outputs:** `kern_return_t` result for `mach_vm_remap` on Metal shared buffers, `newBufferWithBytesNoCopy:` creation status, and compute-shader CPU/GPU coherence pass/fail.
- **Go / Pivot Signal:** If Path A succeeds, both `gmacmetal` and Vulkan `vkMapMemory` can alias arbitrary Metal buffers into `G32_BASE` with zero copies; if Path A fails and Path B succeeds, standardize 32-bit `gmacmetal` mappable resources on `newBufferWithBytesNoCopy:` and evaluate staging buffers for Vulkan `vkMapMemory` in `ADR-001`.

### P1.6 (`EXP-006`): `x18` Register Survival Across Preemption, Signals, and Metal

- **Linked Research Question and Hypothesis:** `RQ4`, `H4`.
- **Question to Answer:** Does XNU on macOS 27.2.1 preserve the `x18` register across thread preemption, POSIX signal delivery and `sigreturn`, and concurrent Metal/Objective-C execution in other threads?
- **Technical Justification:**
  - `../winecx/dlls/ntdll/unix/signal_arm64.c` stores the Windows Thread Environment Block (TEB) pointer in `x18` while running PE code and skips `x18` when saving/restoring `CONTEXT_INTEGER`.
  - Apple's official Darwin `arm64` ABI marks `x18` as platform-reserved. Although Wine restores `x18` on transitions back from Unix calls to PE code, kernel preemption or signal delivery during PE execution would break Windows TLS/SEH immediately if XNU modifies `x18` asynchronously.
- **Concrete Test:**
  1. Spawn 4 `arm64` assembly worker threads that load distinct 64-bit sentinel values into `x18` (`0x1111...`, `0x2222...`, etc.) and execute a tight loop checking `x18 == expected` for 10 seconds across OS timer preemptions.
  2. Deliver periodic `SIGUSR1` signals to those 4 worker threads; inside the `SA_SIGINFO` signal handler (written in C and calling Objective-C/CoreFoundation routines to exercise platform code), verify `uc_mcontext->__ss.__x[18]` matches the worker's sentinel, and return via normal `sigreturn`.
  3. Simultaneously run a 5th thread submitting Metal compute command buffers and draining `NSAutoreleasePool` loops to verify cross-thread and Metal driver activity never perturbs `x18` on worker threads.
- **Measured Outputs:** Total loop iterations, total `SIGUSR1` deliveries, and count of `x18` mismatches (`0` required).
- **Go / Pivot Signal:** Proceed with standard `x18` TEB pinning if mismatches equal `0`; if any mismatch occurs under signal delivery or preemption, move Wine TEB addressing off `x18` in `ADR-004` and `../winecx`.

### P1.7 (`EXP-012`): `x86_64` Mach-O User-Space Loading, `%gs` TLS, Commpage, and Raw Darwin `syscall` Spike

- **Linked Research Question and Hypothesis:** `RQ7`, `H7`.
- **Question to Answer:** Can an unentitled, SIP-intact native `arm64` user-space loader map an `x86_64` Mach-O executable and `.dylib`s (resolving `LC_SEGMENT_64`, `LC_DYLD_CHAINED_FIXUPS`, and `%gs` thread-local variables), handle `0x00007fffffe00000` commpage reads, and intercept and execute raw `x86_64` BSD and Mach `syscall` instructions without `dyld_shared_cache_x86_64`?
- **Technical Justification:**
  - General-purpose `x86_64` macOS binaries cannot rely on `/usr/bin/dyld` once `dyld_shared_cache_x86_64` and Rosetta 2 are removed, so OpenRosetta Personality A must load `x86_64` Mach-O images in user space inside a native `arm64` host process.
  - `x86_64` Darwin user-space code accesses thread-local storage via `%gs` base offsets, reads system clock and CPU metadata from the Darwin commpage near `0x00007fffffe00000`, and invokes BSD (`0x2000000 + n`) and Mach (`0x1000000 + n`) syscalls directly via `syscall` (for example in `libSystem` wrappers, Go binaries, or statically linked tools).
- **Concrete Test:**
  1. Compile a test `x86_64` Mach-O executable and companion `.dylib` containing chained fixups (`LC_DYLD_CHAINED_FIXUPS`), `_Thread_local` variables (`%gs` TLS), explicit reads from the Darwin commpage (`0x00007fffffe00000`), and raw inline-assembly `syscall` invocations (`SYS_write`, `SYS_getpid`, `mach_absolute_time` or `mach_task_self`).
  2. Write a native `arm64` prototype Mach-O loader under `feasibility/p1-host/` (ad-hoc signed, SIP intact) that parses `LC_SEGMENT_64` and `LC_DYLD_CHAINED_FIXUPS`, maps the guest segments, initializes guest `%gs` base (`pthread_key` or CPU state pointer), provides a software commpage projection or fault handler for `0x00007fffffe00000`, and translates/dispatches the raw `syscall` instruction to XNU with struct conversion.
  3. Verify identical output against running the same `x86_64` binary under Rosetta 2 on macOS 27.2.1.
- **Measured Outputs:** Segment mapping status, chained-fixup resolution count, `%gs` TLS read/write correctness across two threads, commpage read fidelity, and BSD/Mach syscall dispatch pass/fail.
- **Go / Pivot Signal:** Proceed with user-space Mach-O loading in `ADR-006` if segments, fixups, `%gs`, commpage, and raw syscalls execute cleanly; if XNU blocks mapping or trapping at `0x00007fffffe00000`, standardize commpage emulation strictly on translator-level address rewriting.

### P1.8 (`EXP-013`): Cross-Architecture ABI Thunking Spike (C, Variadics, `CGRect` HFA, Blocks, and Metadata-Driven `objc_msgSend`)

- **Linked Research Question and Hypothesis:** `RQ8`, `H8`.
- **Question to Answer:** Can a deterministic ABI bridge transparently marshal forward calls and reverse callbacks between `x86_64` System V guest code and native `arm64` macOS system frameworks (`libSystem`, `CoreFoundation`, `Foundation`, `AppKit`), covering variadic functions, 32-byte homogeneous floating-point aggregates (`CGRect`), Clang Blocks (`Block_literal_1`), metadata-driven Objective-C dispatch (`objc_msgSend`, `_stret`, `_fpret`), and guest Objective-C subclass registration?
- **Technical Justification:**
  - `x86_64` macOS frameworks will not exist once Rosetta 2 is removed, so `x86_64` Mach-O apps must link against native `arm64` system frameworks in `/System/Library/Frameworks/`.
  - Darwin `arm64` ABI differs sharply from `x86_64` System V ABI: variadic arguments pass strictly on the stack on Darwin `arm64` (instead of registers + `%al`), 32-byte HFA structs (`CGRect`) pass and return directly in `D0..D3` on `arm64` rather than stack/`sret` (`objc_msgSend_stret`) on `x86_64`, Clang Blocks carry guest `Invoke` pointers requiring reverse `arm64`-to-`x86_64` trampolines, and Objective-C message sends require runtime type inspection (`method_getTypeEncoding`) rather than hand-coding every Apple selector.
- **Concrete Test:**
  1. Build a standalone ABI marshaling spike in `feasibility/p1-host/` exercising all five crossing patterns against native `arm64` macOS frameworks:
     - Standard C call and variadic `printf`/`snprintf` with mixed integers and doubles.
     - Function taking and returning a 32-byte `CGRect` HFA (`NSRectFromString` / `CGRectIntersection`).
     - `dispatch_sync` invoked with a guest `x86_64` `Block_literal_1` (including `BLOCK_HAS_COPY_DISPOSE` capture) marshaled via a reverse `arm64`-to-`x86_64` trampoline.
     - Dynamic `objc_msgSend` and `objc_msgSend_stret` resolved from `method_getTypeEncoding()` calling `[NSString stringWithFormat:]` and `[NSView frame]` (`CGRect` return).
     - Registering a guest-defined Objective-C subclass via `objc_allocateClassPair` and `class_addMethod` whose `arm64` IMP trampoline calls back into `x86_64` guest code when invoked by native `Foundation`/`AppKit`.
- **Measured Outputs:** Exact marshaling pass/fail across all five ABI patterns, per-call thunk overhead in nanoseconds (`p50`, `p95`, `p99`), and `method_getTypeEncoding` coverage gaps (if any).
- **Go / Pivot Signal:** Proceed with automated metadata-driven thunk generation in `ADR-006` if all five patterns marshal deterministically; if `method_getTypeEncoding` omits required ABI metadata for specific framework selectors, identify the supplementary header/metadata table generator required.

### P1.9 (`EXP-014`): SIP-Intact `.app` Bundle Hosting and `posix_spawn`/`execve` Child-Process Interception Spike

- **Linked Research Question and Hypothesis:** `RQ9`, `H9`.
- **Question to Answer:** With SIP enabled and zero kernel hooks, can a user-space host binary launch an `x86_64` `.app` bundle with full macOS `CFBundle`/AppKit identity and transparently intercept `posix_spawn` and `execve` calls when an `x86_64` process spawns another `x86_64` child binary?
- **Technical Justification:**
  - Without kernel `execve` hooks, double-clicking an `x86_64` `.app` or running a build tool that spawns child `x86_64` sub-processes (`clang`, `python`, helper XPC/CLI binaries) must remain inside OpenRosetta.
  - Testing `posix_spawn`/`execve` interception and `NSBundle`/`NSApplication` identity on macOS 27.2.1 proves whether user-space OS-level launch is practical for multi-process workloads and GUI apps.
- **Concrete Test:**
  1. Build a minimal native `arm64` host wrapper `.app` bundle containing a test `x86_64` Mach-O GUI payload (`Info.plist`, bundle identifier, icon, AppKit `NSWindow` creation) and verify `NSBundle.mainBundle.bundleIdentifier`, menu bar, and Dock icon registration on macOS 27.2.1.
  2. Implement a `posix_spawn`/`execve` thunk intercept in `feasibility/p1-host/` that inspects target file headers (`MH_MAGIC_64` / `FAT_MAGIC`) and re-routes `x86_64`-only targets through the OpenRosetta host launcher while passing native `arm64` targets directly to XNU.
  3. Test a three-level process chain (`arm64` launcher -> `x86_64` parent -> `x86_64` child -> `arm64` grandchild) verifying exit codes, environment inheritance, and file descriptors (`stdin`/`stdout`/`stderr` and pipes).
- **Measured Outputs:** GUI `.app` `CFBundle` identity and window creation pass/fail, three-level process spawn pass/fail, and spawn latency delta.
- **Go / Pivot Signal:** Proceed with user-space host launcher plus `posix_spawn`/`execve` thunking in `ADR-006` if bundle identity and multi-process propagation succeed; document exact limitations for external Finder launches or XPC services started outside the launcher.

---

## 3. Stage P2: Workload, Wine, and Graphics Audit

Stage P2 audits real target Windows games, `../winecx`, and `../dxmt` to provide objective requirements for Stage P3 ADRs. All artifacts live under `feasibility/p2-workload/` and report via `docs/experiments/`.

### P2.1 (`EXP-007`): Target PE Binary Telemetry

- **Linked Research Question and Hypothesis:** `RQ5`, `H5`.
- **Question to Answer:** What PE architectures, instruction extensions, `.pdata` unwind coverage, `ImageBase` constraints, direct `0x7ffe0000` accesses, and packing/DRM behaviors actually appear in Steam and representative Windows games?
- **Technical Justification:**
  - Objective decoder, IR, and AOT cache sizing requires measured telemetry from real executables rather than guessing instruction weights or code sizes.
  - Separating unpacked `.text` sections from high-entropy packed/obfuscated sections avoids corrupted disassembly histograms and measures how many target titles require dynamic runtime unpacking and SMC handling.
- **Concrete Test:**
  1. Write a PE inspection script in `feasibility/p2-workload/` to scan Steam (`steam.exe`, `steamclient.dll`, `steamclient64.dll`, `libcef.dll`) and 3 to 5 installed target games covering 32-bit DX9/DX11, 64-bit DX11, 64-bit DX12, Unity, and Unreal.
  2. Parse PE headers (`Machine`, `ImageBase`, `DllCharacteristics` ASLR/NX flags, `.pdata` RVA coverage over `.text`, section Shannon entropy, and imported DLLs for DirectX/Vulkan/anti-cheat).
  3. On low-entropy (`< 6.8` bits/byte), unpacked executable sections only, disassemble and tabulate instruction-category frequencies (legacy integer, x87, SSE1 through SSE4.2, AVX, AVX2, FMA, BMI1/2, AES-NI, AVX-512, `LOCK`, `CPUID`/`RDTSC`/`XGETBV`) and scan for literal `0x7ffe0000` immediate/displacement operands.
- **Output:** Machine-readable JSON telemetry and summary tables in `docs/experiments/EXP-007-pe-telemetry.md`.

### P2.2 (`EXP-008`): Unentitled Native `arm64` Wine Bring-Up and `xtajit64` Bootstrap Audit

- **Linked Research Question and Hypothesis:** `RQ4`, `H4`.
- **Question to Answer:** What breaks step-by-step when an unentitled ad-hoc-signed native `arm64` `wine` binary from `../winecx` launches without `com.apple.developer.cross-architecture-support`, and can `xtajit64.dll` initialize its native Unix `.so` early enough during `load_arm64ec_module()`?
- **Technical Justification:**
  - Inspection of `../winecx/dlls/ntdll/loader.c:4922-4954` and `5176-5182` shows that `ntdll` calls `load_arm64ec_module()` to load `xtajit64.dll` and invoke `arm64ec_process_init()` (`ProcessInit`) before loading `kernel32.dll`.
  - Therefore `xtajit64.dll` may import only `ntdll.dll`, and we must verify whether `__wine_init_unix_call` operates inside `ProcessInit()` before `kernel32.dll` initializes.
  - Upstream Wine 11.23 introduced baseline native `arm64` macOS support; diffing it against `../winecx` (`origin/arm64-1117` and `d3dmetal-errno`) quantifies the exact rebase scope.
- **Concrete Test:**
  1. Audit upstream Wine 11.23+ macOS `arm64` commits against `../winecx` `origin/arm64-1117`.
  2. Build an unentitled ad-hoc-signed `arm64` `wine` (`arm64ec` + `aarch64`) minimal test build from `../winecx` into an untracked temporary build directory outside `openrosetta`.
  3. Run it under `lldb` and `WINEDEBUG=+virtual,+module,+seh` to record every exact failure from `execve` through `virtual_init()`, `virtual_init_user_shared_data()`, and `load_arm64ec_module()`.
  4. Verify with a minimal stub `xtajit64.dll` importing only `ntdll.dll` whether `__wine_init_unix_call` succeeds during `ProcessInit()`.
- **Output:** Step-by-step boot failure trace, `xtajit64` bootstrap result, and `winecx` rebase delta in `docs/experiments/EXP-008-wine-arm64-bringup.md`.

### P2.3 (`EXP-009`): WoW64 and Graphics 32-Bit Pointer Boundary Category Audit

- **Linked Research Question and Hypothesis:** `RQ1`, `RQ4`, `H1`, `H4`.
- **Question to Answer:** Which boundary categories between 32-bit guest code and 64-bit Wine/graphics Unix libraries pass 32-bit pointers or raw host pointers, and do any untranslatable shared-memory callbacks break `G32_BASE` windowing?
- **Technical Justification:**
  - Consistent with the execution cadence (make it work, clean it up later), we audit the five boundary categories for feasibility showstoppers first rather than manually annotating all 165 `ULongToPtr`/`PtrToUlong` call sites before bring-up.
- **Concrete Test:**
  1. Audit the five crossing categories across `../winecx` and `../dxmt`:
     - `winecx/dlls/wow64/`: syscall argument and struct pointer marshaling.
     - `winecx/dlls/wow64win/`: GDI/User `WNDPROC` callbacks and `LPARAM`/`WPARAM` pointer thunks.
     - `winecx/dlls/ntdll/`: `PEB32`, `TEB32`, `RTL_USER_PROCESS_PARAMETERS32`, and loader heaps below 4 GiB.
     - `dxmt/src/winemetal/unix/winemetal_unix.c`: `__wine_unix_call_wow64_funcs[]` (`CreateBuffer`, `Map`, `Unmap`, metal swapchain hooks).
     - `winevulkan`: `vkMapMemory` and `VkAllocationCallbacks` across WoW64.
  2. Identify any category where raw 64-bit host structures or function pointers enter 32-bit guest memory without a thunk boundary.
- **Output:** Boundary category audit table and identified showstoppers or design constraints in `docs/experiments/EXP-009-wow64-boundaries.md`.

### P2.4 (`EXP-010`): Native `arm64` Graphics Toolchain Viability

- **Linked Research Question and Hypothesis:** `RQ5`, `H5`.
- **Question to Answer:** Can `rolling7ho/dxmt` (`teardown` branch, DX11 and DX12 `gmacmetal`) compile today for `arm64ec` + `aarch64` with the local `llvm-mingw`, LLVM 15 `airconv`, and Metal cryptex toolchains, and what is required to build `KosmicKrisp` and `MoltenVK` for `arm64` macOS?
- **Technical Justification:**
  - `../gmac/runtime/runtime-up/arm64/build-dxmt-arm64.sh` targets older DXMT (`arm64-1117`). `rolling7ho/dxmt` (`teardown` branch) carries the `gmacmetal` DX12 implementation (`-Denable_d3d12=true -Dwinemetal_name=gmacmetal`), which has not been verified under `build-arm64ec.txt` (`-marm64x`).
- **Concrete Test:**
  1. Inventory installed `llvm-mingw`, LLVM 15 `airconv`, Metal toolchain cryptex, `meson`, `ninja`, and `nix` paths on this host.
  2. Run a dry-run `meson setup` (into an untracked temp directory) in `../dxmt` using `build-arm64ec.txt` with `-Denable_d3d12=true -Dwinemetal_name=gmacmetal` and record exact configuration or compile blockers.
  3. Inspect `../gmac/runtime/runtime-up/docs/kosmickrisp.md` and compare `KosmicKrisp` Vulkan 1.4 extensions against `vkd3d-proton` minimum requirements (`VK_KHR_dynamic_rendering`, descriptor indexing, timeline semaphores, buffer device address).
- **Output:** Verified graphics toolchain matrix and blocker list in `docs/experiments/EXP-010-graphics-toolchain.md`.

### P2.5 (`EXP-011`): Clean-Room Specification Audit and Dual-Personality Verification Target

- **Linked Research Question and Hypothesis:** `RQ6`, `H6`.
- **Question to Answer:** What exact Tier A specification documents cover every required ISA, ABI, Mach-O, and Wine/OS contract cleanly, and what are the minimal end-to-end prototype verification workloads required across both Personality A and Personality B before scaling to full application compatibility?
- **Technical Justification:**
  - Architecture decisions (IR representation, compiler tiering, register allocation algorithm, memory-ordering optimization passes, thunk generation, and implementation language) must be determined objectively in Stage P3 ADRs from `EXP-001` through `EXP-016` measurements, never locked prematurely to favor simpler code.
  - Independently of those architectural choices, research discipline requires defining deterministic prototype verification targets and a differential test oracle upfront so prototype success or failure can be measured objectively.
- **Concrete Deliverables:**
  1. Verify Tier A normative coverage in [`docs/REFERENCES.md`](REFERENCES.md) for all instructions and ABI mechanisms observed in `EXP-007`, `EXP-008`, `EXP-015`, and `EXP-016`, confirming zero gaps requiring non-clean-room sources.
  2. Specify the **Dual-Personality Prototype Correctness and Functional Verification Targets**:
     - Differential ISA test suite comparing executed guest instructions step-for-step against a deterministic Tier-0 reference interpreter and recorded `x86_64` hardware traces.
     - `diy7`/`herd7` x86-TSO litmus test suite executed directly on Apple Silicon.
     - **Personality A (`x86_64` macOS Mach-O):** End-to-end execution of one real `x86_64` macOS CLI binary and one Objective-C/AppKit GUI `.app` binary calling native `arm64` frameworks under SIP-intact, ad-hoc-signed user space.
     - **Personality B (Windows PE / Native Wine):** End-to-end execution of one real `x86_64` Windows console `.exe` and one `x86_64` DirectX 11 or DirectX 12 test executable rendering frames to a native macOS window on ad-hoc-signed native `arm64` Wine with zero restricted entitlements.
- **Output:** Clean-room coverage audit and dual-personality verification specification in `docs/experiments/EXP-011-verification-target.md`.

### P2.6 (`EXP-015`): Target `x86_64` macOS Application Corpus Telemetry

- **Linked Research Question and Hypothesis:** `RQ7`, `RQ8`, `H7`, `H8`.
- **Question to Answer:** What Mach-O load commands, system frameworks, Objective-C/C++/Swift runtime dependencies, raw `syscall` patterns, commpage accesses, and `x86_64` instruction profiles appear across real Intel macOS applications?
- **Technical Justification:**
  - Designing Personality A's Mach-O loader and framework thunking scope without auditing real Intel macOS binaries risks building thunks for unused frameworks while missing dominant real-world dependencies such as Swift, Electron, or private framework symbols.
  - Auditing existing `x86_64` Wine and D3DMetal Mach-O binaries alongside general Intel macOS apps also measures whether Personality A can test-host legacy `x86_64` Wine builds as a diagnostic cross-check.
- **Concrete Test:**
  1. Write a Mach-O telemetry scanner in `feasibility/p2-workload/` (`otool`/`nm`/`dyld_info`/Python `macholib` or custom parser) and scan 5 to 10 representative `x86_64` macOS binaries across five categories: CLI utilities, Objective-C/AppKit desktop apps, Electron/CEF apps, Swift-linked apps, and `x86_64` Wine/D3DMetal binaries.
  2. Tabulate linked system frameworks (`/System/Library/Frameworks/*`, `/usr/lib/*`), `libswiftCore`/`libobjc`/`libc++` linkage, `LC_DYLD_CHAINED_FIXUPS` vs legacy rebase/bind opcodes, `LC_FUNCTION_STARTS` coverage, `%gs` TLV usage, raw `syscall` counts, commpage references, and `x86_64` instruction extension histograms.
- **Output:** Machine-readable telemetry and summary tables in `docs/experiments/EXP-015-macho-telemetry.md`.

### P2.7 (`EXP-016`): Swift ABI, Mixed-Frame C++ Exception Unwinding, and Code-Signature Boundary Audit

- **Linked Research Question and Hypothesis:** `RQ8`, `RQ9`, `H8`, `H9`.
- **Question to Answer:** What exact technical barriers exist for `x86_64` Swift binaries (`swiftcc`, witness tables, metadata), mixed `x86_64`/`arm64` C++ exception unwinding (`_Unwind_RaiseException` across thunk frames), and macOS library-validation/code-signature policies (`CS_RESTRICT`, hardened runtime, quarantined apps)?
- **Technical Justification:**
  - Unlike C and Objective-C, Swift uses custom register assignments (`swiftcc`, `swiftself`, `swifterror`) and direct memory layout contracts inside value witness tables and metadata records that do not describe themselves via `objc/runtime.h` type encodings.
  - C++ exceptions thrown in native `arm64` frameworks and caught in `x86_64` guest code (or vice versa) require coordinated `.eh_frame`/`compact_unwind` unwinding across translated frames.
  - Signed Intel `.app` bundles may carry Library Validation or `CS_RESTRICT` flags affecting how an external user-space launcher maps them.
- **Concrete Test:**
  1. Audit Swift 5/6 ABI divergences between `x86_64` and `arm64` macOS (`swiftcc` registers, resilient struct layouts, metadata accessors) using test binaries compiled with `swiftc -target x86_64-apple-macos15` and `swiftc -target arm64-apple-macos15`.
  2. Test C++ `try/catch` unwinding across a simulated `x86_64` <-> `arm64` call boundary and identify the exact personality/unwind shim required.
  3. Inspect code-signing flags (`codesign -d -v`) across target Intel `.app` bundles to classify which binaries allow user-space loader mapping intact versus requiring re-signing or remaining out of scope (`CS_RESTRICT`/FairPlay).
- **Output:** Technical boundary specification for Swift, C++ unwinding, and code signing in `docs/experiments/EXP-016-macho-abi-boundaries.md`.

---

## 4. Stage P3: Preliminary Architecture Specification (`docs/adr/`)

After Stage P1 (`EXP-001` through `EXP-006`, `EXP-012` through `EXP-014`) and Stage P2 (`EXP-007` through `EXP-011`, `EXP-015` through `EXP-016`) complete, author six Architecture Decision Records using [`docs/templates/ADR_TEMPLATE.md`](templates/ADR_TEMPLATE.md). Every ADR must evaluate competing technical alternatives against ranked objective criteria and cite exact experimental measurements:

| ADR | Scope | Evidence Dependency |
|---|---|---|
| **ADR-001** | Entitlement-free memory model (`KUSER_SHARED_DATA` relocation, `G32_BASE` window, GPU buffer mapping, `x86_64` low-VA alias, and Darwin commpage layout). | `EXP-001`, `EXP-002`, `EXP-005`, `EXP-008`, `EXP-009`, `EXP-012` |
| **ADR-002** | Implementation language (for example C++20 vs Rust), build toolchain, and clean-room enforcement mechanics. | `EXP-010`, `EXP-011` |
| **ADR-003** | Shared translator core architecture: IR design, register allocation, software TSO optimization strategy, `MAP_JIT`/AOT execution model, SMC handling, and AOT cache schema. | `EXP-003`, `EXP-004`, `EXP-006`, `EXP-007`, `EXP-011`, `EXP-015` |
| **ADR-004** | Personality B (Wine/Windows): `../winecx` rebase plan onto Wine 11.23+, `xtajit64`/`xtajit` Unix-call contract, `arm64ec` `gmacmetal`, and `arm64` Vulkan (`KosmicKrisp` and `MoltenVK`). | `EXP-008`, `EXP-009`, `EXP-010` |
| **ADR-005** | Differential test oracle, `diy7`/`herd7` TSO litmus suite, Rosetta 2 A/B benchmark harness on macOS 27.2.1, and quantitative graduation performance thresholds. | `EXP-004`, `EXP-007`, `EXP-011`, `EXP-015` |
| **ADR-006** | Personality A (`x86_64` macOS Mach-O): user-space Mach-O loader, Darwin syscall marshaling, automated framework ABI thunk generator, C++ unwind bridge, Swift ABI scope boundary, and SIP-intact launcher. | `EXP-012`, `EXP-013`, `EXP-014`, `EXP-015`, `EXP-016` |

---

## 5. Stage P4: Research Gate and Graduation Readiness Review

Evaluate Stage P1, P2, and P3 evidence against both the failure pivot triggers below and the graduation criteria in [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md) before launching prototype implementation:

| Finding | Gate Trigger and Objective Action |
|---|---|
| **`EXP-001` fails** (`G32_BASE` 4 GiB-aligned reservation or file-backed `MAP_FIXED` fails on unentitled macOS 27.2.1) | Pivot 32-bit guest addressing from `[X_BASE, W_EA, UXTW]` to segmented software page-table translation, or decouple 32-bit WoW64 into a separate research track. |
| **`EXP-002` fails** (`sigaction` cannot resume `__PAGEZERO` faults or latency breaks indirect `0x7ffe0000` loops) | Evaluate Mach `EXC_BAD_ACCESS` handler fallback or require dynamic JIT callsite patching for `__PAGEZERO` faulting instructions from the first prototype onward. |
| **`EXP-003` fails** (`mprotect(RW -> RX)` rejected under hardened runtime without `allow-unsigned-executable-memory`) | Lock AOT code loading onto `MAP_JIT` arenas or ad-hoc-signed Mach-O `.dylib` emission in `ADR-003`. |
| **`EXP-004` shows severe TSO overhead** (`LDAPR`/`STLR` overhead makes tight CPU kernels unacceptably slower than Rosetta 2) | Require static stack-frame and non-escaping memory TSO elision in the core IR specification (`ADR-003`) from the initial translator prototype rather than deferring to a later tier. |
| **`EXP-005` Path A fails** (`mach_vm_remap` rejected on `MTLBuffer` shared memory) | Standardize 32-bit `gmacmetal` mapped buffers on `newBufferWithBytesNoCopy:` backed by `G32_BASE` memory, and design staging buffers for Vulkan `vkMapMemory` in `ADR-001`. |
| **`EXP-006` fails** (`x18` clobbered asynchronously across signals or preemption) | Move Wine TEB pinning off `x18` in `../winecx` (`ADR-004`) before `arm64ec` bring-up. |
| **`EXP-008` blocks `xtajit64` Unix bootstrap** (`__wine_init_unix_call` cannot run inside `ProcessInit()` before `kernel32.dll`) | Design a minimal pre-`kernel32.dll` PE stub with deferred Unix-library binding on first `BeginSimulation` or `ThreadInit` in `ADR-004`. |
| **`EXP-010` blocks `arm64ec` `gmacmetal`** (`teardown` DX12 fails `arm64ec` compilation) | Target `arm64ec` DX11 (`DXMT`) plus `arm64` `KosmicKrisp` (`vkd3d-proton`) for initial prototype graphics verification while resolving DX12 `gmacmetal` `arm64ec` blockers in `../dxmt`. |
| **`EXP-012` fails** (commpage mapping blocked or raw Darwin `syscall` structs diverge unpredictably) | Rewrite commpage reads directly inside the translator IR to software-emulated structs (`ADR-001`) and bound raw `syscall` support to audited BSD/Mach numbers (`ADR-006`). |
| **`EXP-013` or `EXP-016` exposes unbridgeable Swift ABI or private framework barriers** | Narrow Personality A explicitly in `ADR-006` to C, C++, Objective-C, and Metal `x86_64` Mach-O binaries while documenting Swift ABI barriers as a formal research result. |
| **`EXP-014` shows `.app` or `posix_spawn` blocks multi-process GUI apps under SIP** | Limit Personality A launch scope to explicit CLI invocation and bundled launcher `.app` wrappers without claiming transparent system-wide `execve` interception. |
