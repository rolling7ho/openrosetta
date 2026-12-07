# Research Methodology

This document defines the scientific and benchmarking standards required for all experiments in `openrosetta`. Every Stage P1 and Stage P2 experiment report in `docs/experiments/` must follow this methodology and use [`docs/templates/EXPERIMENT_TEMPLATE.md`](templates/EXPERIMENT_TEMPLATE.md).

## 1. Scientific Method and Hypothesis Discipline

Every experiment must define the following items before execution begins:

1. **Linked Research Question:** Exact identifier (`RQ1` through `RQ6`) from [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md).
2. **Falsifiable Hypothesis:** A specific statement that can be disproven by observation.
3. **Objective Pass/Fail Criteria:** Explicit numeric or behavioral thresholds evaluated without post-hoc adjustment.
4. **Control Baselines:** The reference condition against which experimental variants are measured.

Modifying pass/fail thresholds after observing results is prohibited. If an observation invalidates an initial assumption, record the outcome as `Refuted` and open a follow-up experiment if a revised hypothesis is warranted.

## 2. Environment Manifest Protocol

Every experiment report must capture the exact execution environment at test time using the commands below and embed the verbatim output in the Environment Manifest section:

```sh
sw_vers
uname -a
sysctl -n machdep.cpu.brand_string hw.ncpu hw.perflevel0.physicalcpu hw.perflevel1.physicalcpu hw.memsize hw.pagesize
sysctl hw.optional.arm
clang --version
codesign -dv --entitlements - <binary>
pmset -g batt
pmset -g therm
```

Record the power state (AC power versus battery), thermal state (`CPU_Speed_Limit`, `Scheduler_Limit`, `Thermal_Level`), and any concurrent background workloads. Microbenchmarks and throughput comparisons must be executed on AC power with nominal thermal status and idle background state.

## 3. Benchmarking and Statistical Reporting

Single-run timings and cherry-picked minimums are invalid for architectural decisions. Every timing or throughput experiment must obey these rules:

- **Warm-up:** Execute explicit untimed warm-up iterations before measurement to stabilize instruction caches, branch predictors, and allocator state. For Rosetta 2 control baselines, distinguish first-launch cold AOT translation time from steady-state cached execution time and report both separately.
- **Sample Count:** Collect at least 30 independent timed iterations per configuration for microbenchmarks, or 100,000+ events for high-frequency fault/syscall latency measurements (reported in batches or per-event distributions).
- **Distribution Summary:** Report all of the following metrics for every variant:
  - Median (`p50`)
  - 95th percentile (`p95`) and 99th percentile (`p99`)
  - Minimum and maximum
  - Interquartile range (IQR) and standard deviation
- **Normalization:** Express performance comparisons as explicit ratios against both control baselines (native `arm64` plain `LDR`/`STR` and live `x86_64` Rosetta 2 on the same host). State units unambiguously (nanoseconds per operation, iterations per second, GiB/s, or frames per second).
- **Anti-Optimization Guards:** Prevent compiler dead-code elimination using volatile sinks or inline assembly compiler barriers (`asm volatile("" : : "r"(val) : "memory")`), and inspect generated assembly (`otool -tv`) to verify the intended instructions were actually emitted.

## 4. Control Experiments and Differential Oracles

Three reference controls govern OpenRosetta research:

1. **Native `arm64` Control:** Equivalent algorithm compiled with Apple Clang (`-arch arm64 -O2`) without x86-TSO barriers or emulation indirection. Establishes the theoretical hardware ceiling on this SoC.
2. **Live Rosetta 2 Control (macOS 27.2.1):** Equivalent C/assembly workload compiled with Apple Clang (`-arch x86_64 -O2`) and executed under Apple's Rosetta 2 on the same physical machine while general-purpose Rosetta 2 remains available. Because Apple is phasing out Rosetta 2 after macOS 27, capturing paired Rosetta 2 reference measurements in Stage P1 and Stage P2 is time-critical.
3. **Tier-0 Reference Interpreter and Hardware Oracle:** For translator correctness experiments, compare every guest instruction step against a deterministic software interpreter and recorded `x86_64` hardware execution traces.

## 5. Threats to Validity

Every experiment report must explicitly document threats across three categories:

- **Internal Validity:** Factors that can distort measurements within the experiment, including thermal throttling across long runs, P-core versus E-core thread migration, Rosetta 2 AOT cache warming versus cold JIT overhead, compiler vectorization asymmetries between `-arch arm64` and `-arch x86_64`, and signal-delivery jitter.
- **External Validity:** Limits on generalizing findings beyond the specific testbed, including single Apple Silicon SoC generation hardware differences (`FEAT_LRCPC2` vs `FEAT_LRCPC3`), microbenchmark working sets fitting in L1/L2 cache while real games exceed LLC capacity, and synthetic fault loops compared to real game instruction streams.
- **Construct Validity:** Degree to which a spike accurately models the real Wine/translator mechanism (for example, whether an artificial `MTLBuffer` compute dispatch captures the VM object flags and sharing semantics used by `gmacmetal` and `KosmicKrisp`).

## 6. Negative-Result Retention and Artifact Reproducibility

- **Negative Results:** Experiments yielding `Refuted`, `Inconclusive`, or `Blocked` results must never be deleted or overwritten. Preserve the full report in `docs/experiments/` and update [`docs/experiments/INDEX.md`](experiments/INDEX.md) so future work does not repeat disproven paths.
- **Reproducibility:** Every experiment report must record the exact compiler flags, signing commands, entitlements plist (if used), input parameters, and invocation commands required to regenerate the raw measurements from the checked-in spike source under `feasibility/`.
