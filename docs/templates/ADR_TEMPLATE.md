# ADR-NNN: Title

- **ADR ID:** `ADR-NNN`
- **Date:** `YYYY-MM-DD`
- **Status:** `Proposed` | `Accepted` | `Superseded` | `Rejected`
- **Linked Research Questions:** `RQ#`
- **Supporting Experiments:** `EXP-NNN` (with links to `docs/experiments/EXP-NNN-*.md`)

---

## 1. Context and Problem Statement

Describe the exact technical constraint, subsystem boundary, and workload requirements established by Stage P1 and Stage P2 findings.

## 2. Objective Evaluation Criteria

Define the ranked technical metrics governing this decision (for example: runtime throughput, memory-ordering latency, compatibility coverage, determinism, memory footprint, and OS/ABI compliance). Author familiarity, implementation convenience, reduced line count, and cosmetic aesthetics are excluded.

| Rank | Criterion | Definition and Measurement Basis |
|---|---|---|
| 1 | | |
| 2 | | |
| 3 | | |

## 3. Quantitative Evidence Summary

Summarize the measured outcomes from linked experiments (`EXP-NNN`) that constrain the solution space.

## 4. Decision

State the chosen option unambiguously, including exact interfaces, invariants, and repository ownership (`openrosetta`, `../winecx`, `../dxmt`, or `../gmac`).

## 5. Options Evaluated

Compare every viable technical alternative against the objective evaluation criteria defined in Section 2.

| Option | Criterion 1 | Criterion 2 | Criterion 3 | Outcome |
|---|---|---|---|---|
| Option A (Selected) | | | | Selected |
| Option B | | | | Rejected |
| Option C | | | | Rejected |

## 6. Rejected Alternatives and Objective Technical Rationale

For each rejected option, state the specific objective technical deficiency demonstrated by specifications or experimental measurements.

## 7. Consequences and Trade-Offs

Document every positive and negative architectural consequence, runtime cost, and cross-repository dependency introduced by this decision.

## 8. Risks and Reversal Triggers

Specify measurable thresholds or prototype failures that invalidate this ADR and require reopening the decision.
