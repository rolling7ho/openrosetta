# EXP-NNN: Title

- **Experiment ID:** `EXP-NNN`
- **Stage and Spike:** Stage P1 / P2 (`P1.X` or `P2.X`)
- **Date:** `YYYY-MM-DD`
- **Status:** `Planned` | `In Progress` | `Supported` | `Refuted` | `Inconclusive` | `Blocked`
- **Linked Research Question:** `RQ#` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/...`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** State the exact technical question being tested.
- **Hypothesis (`H#`):** State the falsifiable hypothesis prior to running the experiment.
- **Objective Pass Criteria:** State exact quantitative or behavioral conditions required to mark this experiment `Supported`.
- **Objective Fail / Pivot Criteria:** State exact conditions that mark this experiment `Refuted` or trigger a Stage P4 pivot.

## 2. Environment Manifest

Capture and paste verbatim output from the target host per [`docs/METHODOLOGY.md`](../METHODOLOGY.md):

```text
sw_vers:
uname -a:
cpu / cores / mem / pagesize:
hw.optional.arm:
clang --version:
codesign -dv --entitlements -:
pmset -g batt:
pmset -g therm:
```

## 3. Experimental Design and Controls

- **Target Implementation:** Describe the spike mechanism, code signing profile, and exact flags under test.
- **Control Baselines:** Describe the native `arm64`, Rosetta 2 `x86_64`, or reference oracle baseline tested alongside the target implementation.
- **Anti-Optimization and Verification:** Confirm how compiler dead-code elimination was prevented and what `otool -tv` disassembly confirmed.

## 4. Exact Build and Execution Commands

Provide complete copy-paste commands to compile, sign, and execute every variant from clean state:

```sh
# Build, sign, and run commands
```

## 5. Raw Measurements

Record raw sample distributions per [`docs/METHODOLOGY.md`](../METHODOLOGY.md) (warm-up count, sample count `N`, median `p50`, `p95`, `p99`, min, max, IQR, standard deviation, and ratios against control baselines).

| Variant | Signing Profile | N | p50 | p95 | p99 | Min | Max | StdDev | Ratio vs Native | Ratio vs Rosetta 2 |
|---|---|---|---|---|---|---|---|---|---|---|
| Baseline | | | | | | | | | | |

## 6. Analysis

Interpret the raw numbers strictly in relation to the hypothesis and pass/fail thresholds. Separate observed facts from inferred explanations.

## 7. Threats to Validity

- **Internal Validity:** Thermal state, core scheduling, cache warm-up, compiler asymmetries, or measurement overhead.
- **External Validity:** Single SoC generation, synthetic working set sizes, or microbenchmark coverage limits.
- **Construct Validity:** Gaps between the spike harness and full Wine/DXMT/translator execution.

## 8. Verdict and Research Impact

- **Verdict:** `Supported` | `Refuted` | `Inconclusive` | `Blocked`
- **Impact on ADRs and Gate Matrix:** State which Stage P3 ADR and Stage P4 gate triggers are resolved or altered by this result.
- **Next Actions:** List follow-up experiments or architectural pivots if required.
