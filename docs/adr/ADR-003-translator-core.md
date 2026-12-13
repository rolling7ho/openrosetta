# ADR-003: Shared Translator Core Architecture (IR, Register Allocation, Software TSO, `MAP_JIT`, AOT, and SMC)

- **ADR ID:** `ADR-003`
- **Date:** `2026-12-07`
- **Status:** `Accepted`
- **Linked Research Questions:** `RQ2`, `RQ3`, `RQ5`, `RQ6`
- **Supporting Experiments:** [`EXP-002`](../experiments/EXP-002-fault-interception.md), [`EXP-003`](../experiments/EXP-003-map-jit-aot.md), [`EXP-004`](../experiments/EXP-004-software-tso.md), [`EXP-006`](../experiments/EXP-006-x18-survival.md), [`EXP-007`](../experiments/EXP-007-pe-telemetry.md), [`EXP-011`](../experiments/EXP-011-verification-target.md), [`EXP-015`](../experiments/EXP-015-macho-telemetry.md)

---

## 1. Context and Problem Statement

Both Personality A (`x86_64` Mach-O) and Personality B (`x86` and `x86_64` Windows PE) execute over one shared translation engine. Empirical findings from Stage P1 and Stage P2 place hard constraints on the core compiler and runtime:

1. Unentitled processes cannot enable Apple Silicon hardware TSO (`ACTLR.TSOEN`), and `EXP-004` proved `LDAPR` has zero speedup over `LDAR` on M4 Pro (`2.243 ms` vs `2.253 ms`), while naive software TSO lags Rosetta 2 by `1.56x` on linear scans (`k1`), `1.37x` on mixed stack+heap (`k5`), and `16.64x` on contended cross-core `STLR` cache lines (`k3`), whereas 128-bit `Q`-register `LDP/STP + DMB` beats splitting into `LDAPUR`/`STLUR` by `6.28x` (`k4`).
2. `EXP-006` (`Refuted`) proved XNU zeroes `x18` asynchronously up to `6,900` times/sec per core during preemption and signal delivery; `x18` is banned in all JIT/AOT and runtime code.
3. `EXP-003` proved strict Hardened Runtime (`allow-jit` only) kills non-`MAP_JIT` `mprotect(RW -> RX)` and `mach_vm_remap` code views with `SIGKILL (137)`, and rejects ad-hoc `.dylib` `dlopen` via Team ID Library Validation. Therefore `MAP_JIT` must carry both JIT and AOT executable code.
4. `EXP-007` and `EXP-015` showed `> 95%` `.pdata` coverage on unpacked PE32+ binaries alongside `AVX/AVX2`, `AES-NI`, and Chromium/PE32 images lacking `.pdata` / `LC_FUNCTION_STARTS`.

## 2. Objective Evaluation Criteria

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | **Architectural Correctness & x86-TSO Determinism** | Exact `Intel SDM` / `AMD64 APM` semantic fidelity (`0` differential oracle mismatches) and `0` forbidden x86-TSO litmus behaviors across all tiers, using verified `ARM DDI 0487` instructions (`FEAT_LRCPC3` excluded since it raises `SIGILL` on M4 Pro). |
| 2 | **Memory-Ordering & Compute Throughput** | Minimize `LDAPR`/`STLR` stall density via static IR escape/stack/const TSO elision and native `Q`-register SIMD lowering so CPU throughput meets `ADR-005` thresholds against Rosetta 2. |
| 3 | **JIT Latency, AOT Persistence, and Hardened Runtime Compliance** | Sub-millisecond cold JIT block emission via lock-free concurrent `MAP_JIT` (`EXP-003`), persistent disk AOT relocation directly into `MAP_JIT`, and deterministic `16 KiB` `PROT_READ` SMC invalidation (`EXP-002`). |

## 3. Quantitative Evidence Summary

- [`EXP-002`](../experiments/EXP-002-fault-interception.md): `16 KiB` `PROT_READ` SMC write faults deliver `SIGBUS` (`si_code = 1`, `esr = 0x92000047`, `WnR = 1`) at `p50 = 2988.96 ns` (ad-hoc) to `2990.42 ns` (`hr-jit`).
- [`EXP-003`](../experiments/EXP-003-map-jit-aot.md): `MAP_JIT` works across `64 MiB` to `2 GiB` (`d_phys_map = 0`), multiple simultaneous arenas, toggles+emits+invalidates+calls in `p50 = 261.062 ns` (`hr-jit`), and ran 5s concurrent emit/execute with `~3.27 billion` executions and `0` mismatches.
- [`EXP-004`](../experiments/EXP-004-software-tso.md): Verified `FEAT_FlagM`, `FEAT_FlagM2`, `FEAT_LRCPC`, `FEAT_LRCPC2`, `FEAT_LSE`, `FEAT_LSE2`; `FEAT_LRCPC3` (`ldiapp`/`stilp`) raised `SIGILL`. Key kernel `p50` comparisons vs Rosetta 2 (`k_rosetta2`): `k1` (`2.243 ms` vs `1.440 ms`, `1.56x`), `k2` (`13.158 ms` vs `16.077 ms`, `0.82x`), `k3` (`46.127 ms` vs `2.772 ms`, `16.64x`), `k4_dmb` (`2.435 ms` vs `6.883 ms`, `0.35x`, vs `k4_split64 = 15.284 ms`), `k5_elided` (`10.361 ms` vs `7.576 ms`, `1.37x`).
- [`EXP-006`](../experiments/EXP-006-x18-survival.md): `275,923` (`adhoc`) and `266,299` (`hr-jit`) `x18` zeroing events over 10s, plus `36,550` events in 2s with signals disabled.
- [`EXP-007`](../experiments/EXP-007-pe-telemetry.md) & [`EXP-015`](../experiments/EXP-015-macho-telemetry.md): Unpacked PE32+ `.pdata` covers `95.69%–97.42%` of `.text`; Intel Mach-O corpus exhibits `AVX/AVX2` (`1,328` ops) and `AES-NI/SHA` (`1,609` ops) alongside SSE1–SSE4.2 (`4.20%`) and `LOCK` atomics.

## 4. Decision

1. **ISA Translation Scope:**
   - **Included (v1):** `i386` 32-bit protected mode (for PE32 WoW64) and `x86_64` user-mode ISA: base integer/control, `x87` FPU (80-bit internal precision or documented 64-bit fast-math option toggle), MMX, SSE1 through SSE4.2, AVX, AVX2, FMA, BMI1, BMI2, AES-NI, PCLMULQDQ, `LOCK` atomics, `STRING` (`REP`), `CPUID`, `RDTSC`/`RDTSCP`, `XSAVE`/`XGETBV`, `FS`/`GS` base reads/writes, and `SYSCALL`/`INT`.
   - **Excluded initially:** AVX-512 (`zmm`/`k` mask registers), kernel privileged instructions (`WRMSR`, `HLT`, `IN/OUT`).
2. **Core IR Representation:**
   - **Typed Flat-Array SSA IR (Arena-Allocated):** Fixed-size `IRNode` structs stored in contiguous per-translation-unit arenas (no AST pointer chasing, `O(1)` value indexing). Each memory operation carries an explicit `MemOrder` tag (`Relaxed`, `LocalStack`, `ConstReadOnly`, `AcquireRCpc`, `Release`, `SeqCst`) and explicit `MemWidth` (`8/16/32/64/128/256`).
   - **Explicit EFLAGS Value Nodes:** `ADD`/`SUB`/`CMP`/`TEST`/`SHL` emit explicit flag-result bitmasks lowered via backward dead-flag elimination (`~80%+` of arithmetic flag computations eliminated before codegen). Live `EFLAGS` lower natively onto Apple Silicon NZCV + `FEAT_FlagM`/`FEAT_FlagM2` (`cfinv`, `rmif`, `setf8`, `setf16`, `axflag`, `xaflag`); parity `PF` computes via fast bit-pop/lookup only when consumed by `JP`/`JNP` or `LAHF`/`PUSHF`.
3. **Three-Tier Execution Pipeline:**
   - **Tier 0 (Reference Interpreter):** Clean-room instruction-by-instruction C++20 interpreter over `CPUState` (`100%` of supported ISA including rare `x87` transcendentals, `CPUID`, `XGETBV`, unaligned lock splits). Serves both as fallback and single-step differential test oracle (`ADR-005`).
   - **Tier 1 (Baseline Trace/Block JIT):** Low-latency linear-scan register allocator compiling single basic blocks / hot superblocks directly into `MAP_JIT` (`261 ns` toggle budget), performing local dead-flag elimination, `0x7ffe0000`/`0x7fffffe00000` literal rewriting, and direct branch chaining via `BL`/`B` backpatching.
   - **Tier 2 (Optimizing Region/Function AOT & Re-JIT):** Triggered for hot loops (`hit_count >= threshold`) or offline/background AOT compilation seeded by PE32+ `.pdata` (`95.7%–97.4%` coverage) and Mach-O `LC_FUNCTION_STARTS` (with dynamic CFG fallback for PE32 and Chromium). Runs full SSA passes: constant propagation, memory-to-register scalar promotion across local stack frames, inter-block dead-flag elimination, redundant TSO barrier coalescing, and graph-coloring/linear-scan allocation.
4. **Fixed Host `arm64` Register Assignment (`x18` Permanently Banned):**
   - `x18`: **Prohibited** (`EXP-006`).
   - `x28`: `CPUState*` pointer (holds guest flags overflow, `x87` stack, `FS`/`GS` bases, dispatch counters, `TEB*` cache).
   - `x27`: Guest `RSP` / `ESP` alias or spill base when all 16 `x86_64` GPRs cannot stay live simultaneously across ABI thunks (mapped `RAX..R15` -> `x0..x15`, `x19..x25` with zero architectural GPR spills during steady-state JIT/AOT code).
   - `x26`: Reserved `G32_BASE` (`0x7000000000`) throughout 32-bit WoW64 code; available as 16th `x86_64` guest GPR (`R15`) in 64-bit guest code (using `[x28, #CPUState::rsp]` or callee-saved slots when `RBP`/`RSP` both pin).
   - `v0..v15`: Low 128-bit lanes of `XMM0..XMM15` / `YMM0..YMM15`; `v16..v31`: upper 128-bit lanes of `YMM0..YMM15` (plus NEON scratch). Notice 16 256-bit AVX2 `YMM` registers fit 1-to-1 across `32` `arm64` `128-bit` SIMD registers (`v0..v31`) with zero architectural register spills.
5. **Mandatory Software x86-TSO Optimization Strategy (`EXP-004` Resolution):**
   - **Rule 1 (Static Elision Passes, Enabled in Tier 1 Local + Tier 2 Full):** Lower reads/writes proven thread-private (`[RSP/RBP + disp]` within non-address-taken stack frame, `.rdata`/`__TEXT,__const` read-only segments, Thread-Local `%gs`/`%fs` private slots) with plain **unbarriered `LDR`/`STR` (`Relaxed`)**. Promote non-escaping loop accumulators strictly into host registers across loop iterations.
   - **Rule 2 (Intra-Block Barrier Coalescing):** Coalesce consecutive acquiring loads to immutable/same-cache-line structures or redundant release fences inside straight-line sequences without reordering observable cross-thread stores.
   - **Rule 3 (Escaping Scalar Atomics & Ordering):** Lower unelided shared scalar loads/stores using `FEAT_LRCPC2` (`LDAPUR`/`STLUR`, or `LDAPR`/`STLR` for zero-offset) and `LOCK` RMWs via `FEAT_LSE` (`LDADDAL`, `CASAL`, `SWPAL`). Never emit `FEAT_LRCPC3` (`LDIAPP`/`STILP`), which traps `SIGILL` on M4 Pro (`EXP-004`).
   - **Rule 4 (Non-Elided 128/256-Bit SIMD Ordering):** Emit native `Q`-register loads/stores (`LDR Q` / `LDP Q` + `DMB ISHLD` or `DMB ISH` + `STR Q` / `STP Q`). Splitting 128-bit accesses into 64-bit `LDAPUR`/`STLUR` pairs is **strictly prohibited** (`6.28x` measured regression in `EXP-004`).
6. **`MAP_JIT` Universal Executable Carrier & Relocatable AOT Format (`.oroa`):**
   - Reserve primary (`256 MiB` default, growable via additional `MAP_JIT` arenas up to `2 GiB+` verified in `EXP-003`) arenas using `mmap(..., MAP_ANON | MAP_PRIVATE | MAP_JIT)`.
   - Writers toggle per-thread `pthread_jit_write_protect_np(0)`, emit `arm64` bytes + `sys_icache_invalidate()`, publish block pointers via C++20 `std::atomic_thread_fence(std::memory_order_release)` / `stlr`, and restore `pthread_jit_write_protect_np(1)`. Concurrent executor threads never pause globally (`EXP-003`: `3.27B` concurrent executions, `0` faults).
   - Tier-2 AOT translation writes a position-independent `.oroa` cache file to disk keyed by `(binary_sha256, build_id, isa_flags)`. At load time, the runtime allocates `MAP_JIT` memory, toggles `pthread_jit_write_protect_np(0)`, deserializes native `arm64` code, patches runtime helper/branch/G32_BASE/commpage relocations, calls `sys_icache_invalidate()`, and flips back to `RX`.
7. **16 KiB `PROT_READ` Self-Modifying Code (SMC) Coherency:**
   - Track translated code-bearing guest pages in a bitset (`4 GiB / 16 KiB` or sparse hash map for 64-bit). Mark any host `16 KiB` page holding active Tier-1/Tier-2 translations `PROT_READ` (while honoring `vprot` write intent).
   - Writes trigger `SIGBUS` (`si_code = 1`, `esr = 0x92000047`, `WnR = 1`, `p50 ~2.99 us` in `EXP-002`): the handler atomically bumps the page's SMC epoch counter, invalidates overlapping translation-block lookup entries via deferred RCU/epoch reclamation (never freeing live `MAP_JIT` memory while another thread could execute in it), restores `PROT_READ | PROT_WRITE`, and resumes. Pages exceeding an SMC write threshold (`>= 16` writes/sec) downgrade to hash-verified blocks (checking 64-bit FNV/CRC at block entry without keeping the page `PROT_READ`).

## 5. Options Evaluated

| Option | C1: Correctness & TSO | C2: Throughput | C3: Hardened Runtime & Latency | Outcome |
|---|---|---|---|---|
| **Option A (Selected):** Flat SSA IR + 3-tier (Tier 0 + Tier 1 `MAP_JIT` + Tier 2 AOT-into-`MAP_JIT`) + static TSO elision + `Q`-SIMD `DMB` + `16 KiB` `PROT_READ` SMC | `0` oracle diffs via Tier 0; `FEAT_LRCPC3` avoided | Static elision + reg promotion attacks `1.56x`/`1.37x` gap in `EXP-004`; `Q + DMB` beats splitting `6.28x` | `100%` compliant under `allow-jit`-only Hardened Runtime (`EXP-003`) | **Selected** |
| **Option B:** Naive 1-to-1 JIT emitting `LDAPR`/`STLR` on every memory op without static elision IR passes | Passes `diy7` TSO trivially | `k1` (`1.56x` slower than Rosetta), `k3` (`16.64x` slower), `k5` (`1.37x` slower) guaranteed across whole binary (`EXP-004`) | Simpler pass pipeline, fails `ADR-005` CPU targets | **Rejected** |
| **Option C:** Emit AOT caches as ad-hoc-signed Mach-O `.dylib` bundles loaded via `dlopen` | Valid `arm64` ABI | Extra `314 us` `dlopen` latency per object | **Blocked** under Hardened Runtime Library Validation (`EXP-003`: Team ID mismatch) | **Rejected** |
| **Option D:** Rely on `x18` for cached `TEB`/flags and `mprotect(RW -> RX)` dual-view JIT (`eb6cb20f`) | **Broken** (`x18` zeroed asynchronously by XNU in `EXP-006`) | N/A | **Killed** (`SIGKILL 137`) under Hardened Runtime (`EXP-003`) | **Rejected** |

## 6. Rejected Alternatives and Objective Technical Rationale

- **Uniform Unelided `LDAPR`/`STLR` Emission (Option B):** `EXP-004` directly refuted the premise that `FEAT_LRCPC` (`LDAPR`) makes software TSO free on Apple M4 Pro: `k1_ldapr` (`2.243 ms`) matched `k1_sc` (`2.253 ms`) and lagged plain `k1_plain` (`0.863 ms`) by `2.60x` and Rosetta 2 (`1.440 ms`) by `1.56x`. Without IR-level stack/const/non-escaping elision and register promotion from the outset, generated code cannot compete with Rosetta 2.
- **Ad-Hoc `.dylib` AOT Caching (`EXP-003` Option C) and Non-`MAP_JIT` `mprotect` (Option D):** Both mechanisms failed outright under Hardened Runtime (`com.apple.security.cs.allow-jit` only) in `EXP-003`. Loading relocatable `.oroa` blobs into `MAP_JIT` is the sole general AOT mechanism verified on macOS 27.2.1 without restricted or weakened entitlements.
- **`x18` Pinning (Option D):** Directly refuted by `EXP-006` (`266,299` `hr-jit` zeroing events over 10s).

## 7. Consequences and Trade-Offs

- **Positive Consequences:** Unifies both personalities cleanly over one SSA compiler infrastructure, runs natively under strict Hardened Runtime (`allow-jit` only), keeps Tier-0 as a built-in differential oracle (`EXP-011`), and eliminates `~25%–50%` of dynamic memory-ordering barriers via static stack/const elision before emission.
- **Negative Consequences & Costs:** Reserving `v16..v31` for upper AVX2 `YMM` halves restricts pure 128-bit SSE scalar floating-point temp registers to `v0..v15` (still matching `x86_64`'s 16 XMM registers 1-to-1). Implementing Tier-2 AOT SSA passes increases compiler complexity upfront relative to a naive template JIT, which `EXP-004` demonstrated is strictly unavoidable for competitive performance.

## 8. Risks and Reversal Triggers

- If `diy7`/`herd7` litmus testing reveals a subtle reordering edge case inside intra-block barrier coalescing or `Q`-register `DMB` placement, disable the offending coalescing pass immediately behind a feature flag while retaining `Relaxed` stack/`.rdata` elision until formal proof passes (`0` failures across `1,000,000+` runs).
- If concurrent `MAP_JIT` block reclamation creates UAF races under heavy JIT game workloads (for example V8 Chromium or C# Mono), enforce strict thread quiescent-state epoch reclamation before overwriting freed `MAP_JIT` slots.

## 9. Phase 2A Addendum (`2026-12-09`)

1. **Dynamic Upper-YMM Register Assignment (`v20..v31`):** `Tier2Compiler` reserves `v16..v19` as NEON scratch (`kVecScratch0..3`) and dynamically pins up to `12` distinct 256-bit `YMM` upper 128-bit lanes per region onto `v20..v31`, saving them back to `CPUState::ymm[r][16..31]` on every exit path and fallback boundary.
2. **Out-of-Line Cold Unaligned Guard Stubs (`AND X16 + CBNZ`):** Tight-loop aligned `LDAPUR`/`STLUR` paths test alignment with a single `AND X16, reg, #mask` + `CBNZ X16, cold_stub` branching to out-of-line cold stubs after the region epilogue (`k5` improved from `3.03 ms` to `2.71 ms`, beating `3x TBNZ` `3.42 ms`). Speculative contiguous 64-bit acquire load-pair coalescing (`LDUR Q + DMB ISHLD`) was tested empirically and rejected after regressing linear heap reads (`k1` `1.61 ms` vs `1.58 ms` with pipelined `LDAPUR`).
3. **Adaptive Single-Thread TSO Elision (`--tso-mode=auto`):** While a guest process has spawned zero secondary threads and created zero writable shared memory/GPU mappings, `--tso-mode=auto` may execute with relaxed ordering (`MemOrder::Relaxed`). Any thread creation (`bsdthread_create`, `pthread_create`, `dispatch_*`, `NSThread`) or writable `MAP_SHARED` mapping triggers an atomic `seq_cst` promotion barrier and full JIT/Tier-2 code cache invalidation to strict TSO (`--tso-mode=strict`) before the concurrent operation proceeds.
