# AGENTS.md

Operating manual for contributors and AI coding agents working in `openrosetta`. Where an explicit user instruction conflicts with this file, the user instruction takes precedence.

## Project Status

OpenRosetta has graduated from Stage P1 through P5 systems research (`GRADUATED`, documented in [`docs/STAGE_P5_GRADUATION_REVIEW.md`](docs/STAGE_P5_GRADUATION_REVIEW.md)) into an engineering project governed by [`docs/PHASE_3_PLAN.md`](docs/PHASE_3_PLAN.md). It builds a clean-room, entitlement-free, SIP-intact user-space Rosetta 2 replacement across two personalities over one shared `x86` and `x86_64` to `arm64` translation core:

- **Personality A (`personality-macos/`):** General-purpose `x86_64` macOS Mach-O CLI binaries, dynamic libraries, and GUI `.app` bundles executing via a user-space Mach-O loader, Darwin syscall dispatch, cross-architecture `arm64` framework thunking, and `openrosetta wrap`.
- **Personality B (`personality-wine/`):** `x86` and `x86_64` Windows PE games and launchers executing inside unentitled native `arm64`/`arm64ec` Wine (`../winecx` worktrees) with native `arm64`/`arm64ec` graphics layers (`gmacmetal` DX11/DX12 and `KosmicKrisp` Vulkan 1.4).

## Objective Decision Standard

- Every architectural, algorithmic, language, data-structure, and tooling decision must be selected strictly because it is objectively best for the target workload and constraints (runtime performance, correctness, ISA, ABI, and OS compatibility, determinism, memory footprint, and maintainability).
- Implementation convenience, reduced line count, author familiarity, and cosmetic appearance are prohibited as selection rationales.
- Architectural changes that revise `ADR-001` through `ADR-006` must update or append an ADR under `docs/adr/` using [`docs/templates/ADR_TEMPLATE.md`](docs/templates/ADR_TEMPLATE.md) grounded in measured evidence.

## Evidence and Documentation Standards

- Every benchmark comparison must discard warm-up runs, collect `N >= 30` timed samples with `QOS_CLASS_USER_INTERACTIVE` where applicable, report distribution percentiles (`p50`, `p95`, `p99`, min, max, IQR, stddev), verify bit-exact checksums, and record power/thermal state.
- Historical Stage P1 and Stage P2 experiment reports under [`docs/experiments/`](docs/experiments/INDEX.md) (including `Refuted`, `Inconclusive`, and `Blocked` reports) are retained permanently as the empirical provenance ledger for `ADR-001` through `ADR-006`.

## Clean-Room Boundary

- All `x86` and `x86_64` decoders, intermediate representations (IR), interpreters, JIT emitters, AOT cache formats, Mach-O loaders, and cross-architecture ABI thunk generators must be authored strictly from the Tier A normative specifications listed in [`docs/REFERENCES.md`](docs/REFERENCES.md): Intel SDM, AMD APM, ARM Architecture Reference Manual, System V AMD64 ABI, Darwin ARM64 ABI, Apple Mach-O and `dyld` SDK headers, Darwin syscall headers, Clang Blocks ABI, Objective-C runtime ABI, Microsoft PE/COFF and ARM64EC specifications, and Wine's public `xtajit64`/`wow64` interface headers.
- All files covered by `tools/check_cleanroom.py` must carry `// Spec:` provenance citations and pass `python3 tools/check_cleanroom.py core personality-macos personality-wine tests tools benchmarks` with zero violations.
- Do not copy source code, instruction decode tables, framework thunk tables, or translation templates from Darling, FEX-Emu, Box64, QEMU, or proprietary Rosetta 2 binaries.

## Entitlement-Free and SIP-Intact Invariant

- Every runtime component must execute in user space with System Integrity Protection (SIP) intact, under ad-hoc code signing (`codesign -f -s -`) and standard non-restricted hardened-runtime entitlements (`tools/hardened_runtime_jit.entitlements`, containing `com.apple.security.cs.allow-jit` and `com.apple.security.cs.disable-library-validation`).
- Do not rely on kernel extensions (`.kext`), DriverKit extensions, SIP disabling, kernel `execve` hooks, Apple's restricted `com.apple.developer.cross-architecture-support` entitlement, or any private Apple entitlement.
- Never emit `x18` or `w18` instructions in generated translator code or Windows PE/ARM64EC DLLs (`xtajit64.dll`, `xtajit.dll`).

## Workspace Boundaries

- OpenRosetta owns the core translator (`core/`), Personality A (`personality-macos/`), Personality B bridge (`personality-wine/`), tests, benchmarks, tools, and architectural documentation.
- Do not modify upstream sibling repositories (`../winecx`, `../dxmt`, or `../gmac`) directly; keep Wine and DXMT changes isolated in `worktrees/` until the explicit Gmac integration step at the end of Phase 3C ([`docs/PHASE_3_PLAN.md`](docs/PHASE_3_PLAN.md)).
- Never modify real Gmac bottles under `~/Library/Application Support/com.rolling7ho.Gmac/`; run commercial Wine testing in disposable `/tmp` prefixes only.
- Do not commit compiled binaries, `.dSYM` bundles, `build*/` directories, or scratch logs.

## Writing and Communication Register

One register applies to all documentation, ADRs, commit messages, pull request text, code comments, and AI responses to the maintainer:

- Use complete sentences and state facts or actions directly.
- Do not use contractions, em-dash asides, exclamation marks, or decorative emoji.
- Do not use marketing superlatives, and quantify only values that were measured.
- Use one term per concept and prefer concrete paths, commands, and symbols.
