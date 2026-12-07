# AGENTS.md

Operating manual for contributors and AI coding agents working in `openrosetta`. Where an explicit user instruction conflicts with this file, the user instruction takes precedence.

## Project Status

OpenRosetta is a systems research project investigating a clean-room, entitlement-free, SIP-intact user-space Rosetta 2 replacement across two execution personalities built on one shared `x86` and `x86_64` to `arm64` translation core:

- **Personality A:** General-purpose `x86_64` macOS Mach-O CLI binaries, dynamic libraries, and GUI `.app` bundles executing via a user-space Mach-O loader and cross-architecture native `arm64` framework thunking.
- **Personality B:** `x86` and `x86_64` Windows PE games and launchers executing inside native `arm64`/`arm64ec` Wine (`../winecx`) with native `arm64`/`arm64ec` graphics layers.

OpenRosetta may graduate into an engineering project only if empirical results satisfy every graduation criterion defined in [`docs/RESEARCH_CHARTER.md`](docs/RESEARCH_CHARTER.md).

## Objective Decision Standard

- Every architectural, algorithmic, language, data-structure, and tooling decision must be selected strictly because it is objectively best for the target workload and constraints (runtime performance, correctness, ISA, ABI, and OS compatibility, determinism, memory footprint, and maintainability).
- Implementation convenience, reduced line count, author familiarity, and cosmetic appearance are prohibited as selection rationales.
- Every architectural choice must be supported by empirical data from `docs/experiments/` and documented against explicit evaluation criteria using [`docs/templates/ADR_TEMPLATE.md`](docs/templates/ADR_TEMPLATE.md).

## Execution Cadence

OpenRosetta follows the execution cadence: make it work, clean it up later.

- This cadence governs prototype execution order, not architectural compromises. Select the objectively best architecture first, then validate that architecture through small empirical spikes and minimal working vertical slices before investing in production hardening or refactoring.
- Do not build speculative multi-tier optimizations or ahead-of-time (AOT) caches before Stage P1 and Stage P2 measurements exist and Stage P3 ADRs lock the target design.

## Documentation and Evidence Standards

- Every Stage P1 and Stage P2 experiment must be documented using [`docs/templates/EXPERIMENT_TEMPLATE.md`](docs/templates/EXPERIMENT_TEMPLATE.md) and indexed in [`docs/experiments/INDEX.md`](docs/experiments/INDEX.md).
- Every benchmark, control comparison, and statistical measurement must comply with [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).
- Negative results, failed hypotheses, and blocked assumptions are first-class research outputs. Retain every `Refuted`, `Inconclusive`, or `Blocked` report permanently in `docs/experiments/`.
- Every Architecture Decision Record in `docs/adr/` must use [`docs/templates/ADR_TEMPLATE.md`](docs/templates/ADR_TEMPLATE.md) and trace its decision directly to recorded experimental evidence.

## Clean-Room Boundary

- All `x86` and `x86_64` decoders, intermediate representations (IR), interpreters, JIT emitters, AOT cache formats, Mach-O loaders, and cross-architecture ABI thunk generators must be authored strictly from the Tier A normative specifications listed in [`docs/REFERENCES.md`](docs/REFERENCES.md): Intel SDM, AMD APM, ARM Architecture Reference Manual, System V AMD64 ABI, Darwin ARM64 ABI, Apple Mach-O and `dyld` SDK headers, Darwin syscall headers, Clang Blocks ABI, Objective-C runtime ABI, Swift ABI documentation, Microsoft PE/COFF and ARM64EC specifications, and Wine's public `xtajit64`/`wow64` interface headers.
- Tier B literature in [`docs/REFERENCES.md`](docs/REFERENCES.md) may inform architectural concepts only.
- Do not copy source code, instruction decode tables, framework thunk tables, or translation templates from Darling, FEX-Emu, Box64, QEMU, or proprietary Rosetta 2 binaries.

## Entitlement-Free and SIP-Intact Invariant

- Every runtime component must execute in user space with System Integrity Protection (SIP) intact, under ad-hoc code signing (`codesign -f -s -`) and standard non-restricted hardened-runtime entitlements (`com.apple.security.cs.allow-jit` only when hardened runtime is enabled).
- Do not rely on kernel extensions (`.kext`), DriverKit extensions, SIP disabling, kernel `execve` hooks, Apple's restricted `com.apple.developer.cross-architecture-support` entitlement, or any private Apple entitlement.

## Workspace Boundaries

- Changes to Wine (`ntdll`, `loader`, `wow64`, `winemac.drv`) belong in `../winecx`.
- Changes to DXMT and `gmacmetal` belong in `../dxmt`.
- Changes to the Gmac desktop application, runtime downloader, and UI belong in `../gmac`.
- `openrosetta` owns the research charter, methodology, experiment reports, ADRs, feasibility spikes, the shared clean-room CPU translator, the `x86_64` Mach-O loader/thunking/launcher personality, and the Wine `xtajit`/`xtajit64` PE shims.

## Phase Discipline

- Complete Stage P1 empirical host spikes, Stage P2 workload and toolchain audits, and Stage P3 ADRs before choosing the translator implementation language or creating `src/` build scaffolding.
- Do not commit compiled binaries, `.dSYM` bundles, or scratch logs.

## Writing and Communication Register

One register applies to all documentation, charters, experiment reports, ADRs, commit messages, pull request text, code comments, and AI responses to the maintainer:

- Use complete sentences and state facts or actions directly.
- Do not use contractions, em-dash asides, exclamation marks, or decorative emoji.
- Do not use marketing superlatives, and quantify only values that were measured.
- Use one term per concept and prefer concrete paths, commands, and symbols.
