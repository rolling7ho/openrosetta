# OpenRosetta

OpenRosetta is a clean-room, entitlement-free, SIP-intact user-space `x86` and `x86_64` to `arm64` binary translation engine for Apple Silicon macOS across two runtime personalities over one shared translation core:

- **Personality A (General-Purpose macOS `x86_64` Mach-O Host):** User-space `x86_64` Mach-O loader, dynamic `dlopen`/`dlsym`, Darwin syscall dispatch, offline `libclang` cross-architecture ABI thunking (`7,222` SDK thunks across C, POSIX, Foundation, AppKit, CoreGraphics, Metal, QuartzCore, IOKit, Security, CoreAudio, and `libdispatch`), Block/Objective-C/C++ exception bridging, and `openrosetta wrap <App.app>`.
- **Personality B (Windows PE / Native `arm64` Wine Gaming Runtime):** `x86` (WoW64 PE32) and `x86_64` (PE32+) execution via `xtajit64.dll` and `xtajit.dll` inside unentitled native `arm64`/`arm64ec` Wine (`../winecx` worktree), entitlement-free `KUSER_SHARED_DATA` and `G32_BASE` virtualization, and native Metal graphics (`arm64ec` `gmacmetal` Direct3D 11/12 plus `KosmicKrisp` Vulkan 1.4).

## Project Status

OpenRosetta formally satisfied all five graduation criteria defined in [`docs/RESEARCH_CHARTER.md`](docs/RESEARCH_CHARTER.md) Section 5 (see [`docs/STAGE_P5_GRADUATION_REVIEW.md`](docs/STAGE_P5_GRADUATION_REVIEW.md)) and is now in Engineering Phase 3 under [`docs/PHASE_3_PLAN.md`](docs/PHASE_3_PLAN.md). Sibling `../gmac` remains untouched until integration at the end of Phase 3C.

## Build and Verification

```sh
# 1. Clean Release build and full CTest suite (28/28 suites)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# 2. ASan + UBSan Debug verification
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DOPENROSETTA_ASAN=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure

# 3. Clean-room Tier A provenance audit
python3 tools/check_cleanroom.py core personality-macos personality-wine tests tools benchmarks
```

## CLI Usage (`openrosetta`)

```sh
# Run an unmodified x86_64 Mach-O binary directly
./build/openrosetta /usr/bin/sed 's/foo/bar/'

# Wrap an Intel .app bundle into a SIP-intact native arm64 .app bundle
./build/openrosetta wrap /path/to/MyIntelApp.app --out /tmp/MyIntelApp-OpenRosetta.app

# Package the 52-artifact Personality B Wine/Metal runtime bundle
python3 tools/package_gmac_runtime.py --help
```

## Repository Layout

| Path | Role |
|---|---|
| [`core/`](core/) | Clean-room `x86`/`x86_64` decoder, arena SSA IR, Tier-0 interpreter, Tier-1 `MAP_JIT` compiler, Tier-2 `.oroa` AOT compiler, and `16 KiB` SMC guard. |
| [`personality-macos/`](personality-macos/) | `x86_64` Mach-O loader, Darwin syscall marshal, `libclang`-generated SDK thunk bridge, C++ unwind bridge, `.app` wrapper, and macOS runtime. |
| [`personality-wine/`](personality-wine/) | `xtajit64.dll`, `xtajit.dll`, and native `arm64` Wine bridge (`openrosetta_wine`) for Windows PE32+ and WoW64 PE32 guests. |
| [`tools/`](tools/) | CLI host runner/wrapper ([`tools/openrosetta_cli.cpp`](tools/openrosetta_cli.cpp)), offline `libclang` thunk generator, clean-room checker, and runtime packagers. |
| [`tests/`](tests/) | Differential ISA/golden oracle suites, M4 Pro TSO litmus tests, Hardened Runtime SMC/MT tests, Personality A CLI/Metal/.app suites, and Personality B DX11/DX12/Vulkan/WoW64 tests. |
| [`benchmarks/`](benchmarks/) | Paired `N >= 30` CPU, DX11, and DX12 benchmark harnesses and immutable pre-macOS 28 baselines under `benchmarks/baselines/macos-27.2.1-m4pro/`. |
| [`docs/`](docs/) | Charter ([`RESEARCH_CHARTER.md`](docs/RESEARCH_CHARTER.md)), ADRs ([`docs/adr/INDEX.md`](docs/adr/INDEX.md)), experiment archive ([`docs/experiments/INDEX.md`](docs/experiments/INDEX.md)), [`STAGE_P5_GRADUATION_REVIEW.md`](docs/STAGE_P5_GRADUATION_REVIEW.md), and [`PHASE_3_PLAN.md`](docs/PHASE_3_PLAN.md). |
| [`AGENTS.md`](AGENTS.md) | Engineering governance, clean-room boundary, workspace rules, and writing register. |
