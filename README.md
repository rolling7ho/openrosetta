# OpenRosetta

OpenRosetta is a systems research project investigating a clean-room, open-source, entitlement-free, SIP-intact user-space replacement for Rosetta 2 on Apple Silicon macOS. It investigates a dual-personality architecture over one shared `x86` and `x86_64` to `arm64` translation core:

- **Personality A (General-Purpose macOS `x86_64` Mach-O Replacement):** User-space `x86_64` Mach-O loader, Darwin syscall handling, and cross-architecture ABI thunking into native `arm64` macOS system frameworks for `x86_64` CLI binaries, dynamic libraries, and `.app` bundles.
- **Personality B (Windows PE / Native `arm64` Wine Gaming Integration):** `x86` and `x86_64` Windows PE execution inside native `arm64`/`arm64ec` Wine (`../winecx`) paired with native `arm64`/`arm64ec` graphics layers (`../dxmt` `gmacmetal`, `KosmicKrisp`, and `MoltenVK`) for Gmac.

If empirical results satisfy the graduation criteria in [`docs/RESEARCH_CHARTER.md`](docs/RESEARCH_CHARTER.md), the research project will transition into an engineering project.

## Research Principles and Execution Cadence

- **Objective Decision Standard:** Every architectural, algorithmic, language, data-structure, and tooling decision is made because it is objectively best for the technical workload and constraints, never because an alternative is easier to implement or appears cleaner.
- **Empirical Execution Cadence:** OpenRosetta follows the cadence: make it work, clean it up later. The objectively best architecture is selected from measured evidence, validated via focused empirical spikes and minimal working vertical slices, and refactored once end-to-end behavior is established.
- **Preservation of Negative Results:** Disproven hypotheses and blocked approaches are recorded and retained permanently in `docs/experiments/` as research outputs.

## Current Status

**Feasibility and Preliminary Phase Complete (`Stage P1` through `Stage P4`).** All sixteen empirical studies (`EXP-001` through `EXP-016`), all six Architecture Decision Records (`ADR-001` through `ADR-006`), and the Stage P4 Research Gate Review ([`docs/STAGE_P4_GATE_REVIEW.md`](docs/STAGE_P4_GATE_REVIEW.md)) are complete with a **GO** decision to enter Prototype Phase 1A.

## Repository Layout

| Path | Role |
|---|---|
| [`AGENTS.md`](AGENTS.md) | Research governance, objective decision standard, clean-room boundary, and writing register. |
| [`docs/RESEARCH_CHARTER.md`](docs/RESEARCH_CHARTER.md) | Problem statement, research questions (`RQ1` through `RQ9`), hypotheses, scope, and graduation criteria. |
| [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) | Experimental protocol, environment manifest, statistical reporting, controls, and threats to validity. |
| [`docs/FEASIBILITY_PLAN.md`](docs/FEASIBILITY_PLAN.md) | Stage P1 through Stage P4 execution plan linking spikes to `EXP-001` through `EXP-016`. |
| [`docs/REFERENCES.md`](docs/REFERENCES.md) | Tier A normative specifications and Tier B binary translation literature under clean-room rules. |
| [`docs/STAGE_P4_GATE_REVIEW.md`](docs/STAGE_P4_GATE_REVIEW.md) | Formal Stage P4 gate trigger audit, Charter readiness status, and Prototype Phases 1A through 1C roadmap. |
| [`docs/experiments/INDEX.md`](docs/experiments/INDEX.md) | Formal ledger of all sixteen Stage P1 and Stage P2 experiment reports. |
| [`docs/adr/INDEX.md`](docs/adr/INDEX.md) | Formal ledger of Stage P3 Architecture Decision Records (`ADR-001` through `ADR-006`). |
| [`docs/templates/EXPERIMENT_TEMPLATE.md`](docs/templates/EXPERIMENT_TEMPLATE.md) | Mandatory report structure for all Stage P1 and Stage P2 experiments. |
| [`docs/templates/ADR_TEMPLATE.md`](docs/templates/ADR_TEMPLATE.md) | Mandatory objective evaluation structure for Stage P3 Architecture Decision Records. |
| [`feasibility/p1-host/`](feasibility/p1-host/) | Stage P1 host platform and XNU spike harnesses (`EXP-001` through `EXP-006`, `EXP-012` through `EXP-014`). |
| [`feasibility/p2-workload/`](feasibility/p2-workload/) | Stage P2 workload, Wine, Mach-O, and graphics audit harnesses (`EXP-007` through `EXP-011`, `EXP-015`, `EXP-016`). |

## Sibling Repositories

OpenRosetta lives inside `gmac-workspace` alongside its sibling repositories:

- `../gmac`: Native macOS application, bottle manager, and runtime packaging.
- `../winecx`: Patched Wine and CrossOver source tree providing the native `arm64` host and `arm64ec`/`wow64` interfaces.
- `../dxmt`: Metal-based Direct3D 11/10 implementation and `gmacmetal` Direct3D 12 bridge.
