# Experiment Index

Formal ledger of all OpenRosetta feasibility and prototype experiments. Completed experiment reports (including `Refuted`, `Inconclusive`, and `Blocked` outcomes) are retained permanently under `docs/experiments/` using [`docs/templates/EXPERIMENT_TEMPLATE.md`](../templates/EXPERIMENT_TEMPLATE.md).

## Stage P1 and Stage P2 Ledger

| ID | Stage | Title | Linked RQ | Linked Hypothesis | Status | Report |
|---|---|---|---|---|---|---|
| `EXP-001` | P1.1 | `G32_BASE` 4 GiB Virtual Window and File-Backed Mapping | `RQ1` | `H1` | `Supported` | [`EXP-001-g32-base.md`](EXP-001-g32-base.md) |
| `EXP-002` | P1.2 | `__PAGEZERO` and `PROT_READ` Fault Interception | `RQ1` | `H1` | `Supported` | [`EXP-002-fault-interception.md`](EXP-002-fault-interception.md) |
| `EXP-003` | P1.3 | `MAP_JIT` Limits, Concurrent Emit/Execute, and AOT Loading | `RQ2` | `H2` | `Supported` | [`EXP-003-map-jit-aot.md`](EXP-003-map-jit-aot.md) |
| `EXP-004` | P1.4 | CPU Extensions Probe and Software x86-TSO Cost vs Rosetta 2 | `RQ3` | `H3` | `Inconclusive` | [`EXP-004-software-tso.md`](EXP-004-software-tso.md) |
| `EXP-005` | P1.5 | Zero-Copy GPU Buffer Mapping Inside `G32_BASE` | `RQ1` | `H1` | `Supported` | [`EXP-005-metal-g32.md`](EXP-005-metal-g32.md) |
| `EXP-006` | P1.6 | `x18` Register Survival Across Preemption, Signals, and Metal | `RQ4` | `H4` | `Refuted` | [`EXP-006-x18-survival.md`](EXP-006-x18-survival.md) |
| `EXP-007` | P2.1 | Target PE Binary Telemetry | `RQ5` | `H5` | `Inconclusive` | [`EXP-007-pe-telemetry.md`](EXP-007-pe-telemetry.md) |
| `EXP-008` | P2.2 | Unentitled Native `arm64` Wine Bring-Up and `xtajit64` Bootstrap Audit | `RQ4` | `H4` | `Blocked` | [`EXP-008-wine-arm64-bringup.md`](EXP-008-wine-arm64-bringup.md) |
| `EXP-009` | P2.3 | WoW64 and Graphics 32-Bit Pointer Boundary Category Audit | `RQ1`, `RQ4` | `H1`, `H4` | `Supported` | [`EXP-009-wow64-boundaries.md`](EXP-009-wow64-boundaries.md) |
| `EXP-010` | P2.4 | Native `arm64` Graphics Toolchain Viability | `RQ5` | `H5` | `Blocked` | [`EXP-010-graphics-toolchain.md`](EXP-010-graphics-toolchain.md) |
| `EXP-011` | P2.5 | Clean-Room Specification Audit and Dual-Personality Verification Target | `RQ6` | `H6` | `Supported` | [`EXP-011-verification-target.md`](EXP-011-verification-target.md) |
| `EXP-012` | P1.7 | `x86_64` Mach-O User-Space Loading, `%gs` TLS, Commpage, and Raw Darwin `syscall` Spike | `RQ7` | `H7` | `Supported` | [`EXP-012-macho-loader-syscall.md`](EXP-012-macho-loader-syscall.md) |
| `EXP-013` | P1.8 | Cross-Architecture ABI Thunking Spike (C, Variadics, `CGRect` HFA, Blocks, and Metadata-Driven `objc_msgSend`) | `RQ8` | `H8` | `Supported` | [`EXP-013-abi-thunking.md`](EXP-013-abi-thunking.md) |
| `EXP-014` | P1.9 | SIP-Intact `.app` Bundle Hosting and `posix_spawn`/`execve` Child-Process Interception Spike | `RQ9` | `H9` | `Supported` | [`EXP-014-app-launch-spawn.md`](EXP-014-app-launch-spawn.md) |
| `EXP-015` | P2.6 | Target `x86_64` macOS Application Corpus Telemetry | `RQ7`, `RQ8` | `H7`, `H8` | `Supported` | [`EXP-015-macho-telemetry.md`](EXP-015-macho-telemetry.md) |
| `EXP-016` | P2.7 | Swift ABI, Mixed-Frame C++ Exception Unwinding, and Code-Signature Boundary Audit | `RQ8`, `RQ9` | `H8`, `H9` | `Supported` | [`EXP-016-macho-abi-boundaries.md`](EXP-016-macho-abi-boundaries.md) |
