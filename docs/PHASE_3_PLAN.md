# Phase 3 Engineering Plan: Production Compatibility, Performance, and Offline macOS 28 Readiness

- **Document Role:** Post-graduation engineering execution roadmap following [`docs/STAGE_P5_GRADUATION_REVIEW.md`](STAGE_P5_GRADUATION_REVIEW.md) (`GRADUATED` at `8106f9f`), transitioning OpenRosetta from validated dual-personality prototype to production-grade compatibility and multi-threaded performance before macOS 28 removes general-purpose Rosetta 2.
- **Date:** `2026-12-14`
- **Governed By:** [`docs/RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md), [`docs/adr/INDEX.md`](adr/INDEX.md), [`docs/STAGE_P5_GRADUATION_REVIEW.md`](STAGE_P5_GRADUATION_REVIEW.md).

---

## 1. Entry Baseline and Scope Boundary

At `Stage P5` graduation (`8106f9f`), OpenRosetta enters Engineering Phase 3 with the following verified technical baseline on `macOS 27.2.1` (`Apple M4 Pro`, SIP intact):

- **Shared Translation Core (`core/`):** `28/28` Release CTest suites green, `8/8` Hardened Runtime JIT suites green (`com.apple.security.cs.allow-jit`), `6/6` ASan/UBSan Debug suites green, zero clean-room violations across `96` scanned files, zero forbidden TSO litmus outcomes, single-process `--tso-mode=auto` faster than Rosetta 2 across `k1` (`0.812x`), `k2` (`0.966x`), `k4` (`0.996x`), and `k5` (`0.974x`), and `k3_spsc_ring` delivering `3.222x` native `arm64` C11 atomic throughput (`phase2a_cpu_baseline.json`).
- **Personality A (`personality-macos/`):** Dynamic guest `dlopen`/`dlsym`/`dlclose`/`dlerror`, `7,222` offline `libclang` SDK thunks, `openrosetta wrap <App.app>`, live AppKit + `CAMetalLayer` + Metal rendering (`bgra=191,128,64,255`), and bit-exact stdout/exit parity across `7/7` unmodified Apple `/usr/bin/*` `x86_64` slices (`xxd`, `sed`, `cut`, `tr`, `head`, `tail`, `gzip`).
- **Personality B (`personality-wine/`):** Native `arm64ec` `xtajit64.dll` and `aarch64` `xtajit.dll` (`0` `x18`/`w18` instructions), live Win64 DX11 (`108.4%` native FPS), live Win64 DX12 (`89.7%` native FPS, `phase2d_d3d12_baseline.json`), live `KosmicKrisp` Vulkan 1.4 (`api=1.4.363`), live 32-bit WoW64 PE32 Metal execution, and reproducible `52`-artifact packaging via [`tools/package_gmac_runtime.py`](../tools/package_gmac_runtime.py).

**Gmac Integration Deferral Constraint:** Upstream `../gmac` remains completely untouched throughout Phase 3A, Phase 3B, and Phase 3C Parts 1 and 2. Integration of the packaged Personality B runtime into `../gmac` occurs strictly at the **end of Phase 3C** after standalone commercial PE progression and offline macOS 28 CI readiness pass independently.

---

## 2. Phase 3A: Shared Core Performance, Direct JIT Block Chaining, and Persistent `.oroa` Caching

- **Target Paths:** `core/`, `personality-macos/`, `personality-wine/`, `benchmarks/`, `tests/`.
- **Technical Scope:**
  1. **Direct JIT-to-JIT Block Chaining:** Patch static direct branch and fall-through exits inside `MAP_JIT` arenas (`tier1_compiler.cpp`, `tier2_compiler.cpp`, `arm64_emitter.cpp`) so hot loops execute natively between translated blocks without returning to the C++ dispatch loop in [`personality-macos/src/runtime.cpp`](../personality-macos/src/runtime.cpp) and [`personality-wine/src/wine_bridge.cpp`](../personality-wine/src/wine_bridge.cpp), using epoch-safe link tables unlinked atomically upon `16 KiB` SMC invalidation or cache flush.
  2. **Strict Multi-Threaded TSO Optimization:** Reduce strict-TSO overhead (`k1 = 2.189x` and `k5 = 1.923x` vs Rosetta 2 under `--tso-mode=strict` in [`phase2a_cpu_baseline.json`](../benchmarks/baselines/macos-27.2.1-m4pro/phase2a_cpu_baseline.json)) via whole-region non-escaping stack/frame alias analysis, loop-invariant base hoisting, and cross-block GPR/XMM/YMM register allocation while maintaining zero forbidden outcomes across [`tests/test_tso_litmus.cpp`](../tests/test_tso_litmus.cpp).
  3. **Default Persistent `.oroa` Disk Caching:** Enable automatic content-addressed persistent `.oroa` disk caches under `~/Library/Caches/OpenRosetta/aot/` keyed by Mach-O/PE SHA-256 and TSO mode with bounded LRU size eviction for both wrapped Personality A bundles and Personality B PE modules.
- **Exit Gate:** Strict-TSO CPU targets improved to `k1 <= 1.45x` and `k5 <= 1.45x` relative to Rosetta 2 in archived `benchmarks/baselines/macos-27.2.1-m4pro/phase3a_cpu_baseline.json`, cold-to-warm launch latency verified, zero regressions in `test_tso_litmus`, `test_smc_guard`, `test_live_smc_runtime`, or `test_mt_jit_epoch`, and all five Phase 3 release gates passing.

---

## 3. Phase 3B: Personality A Real-World `x86_64` macOS Applications and Developer Toolchains

- **Target Paths:** `personality-macos/`, `tools/`, `tests/`.
- **Technical Scope:**
  1. **Guest `setjmp`/`longjmp` and Signal Delivery Across JIT Frames:** Implement guest `_setjmp`, `_longjmp`, `setjmp`, `longjmp`, `sigsetjmp`, and `siglongjmp` in `personality-macos/` preserving System V callee-saved GPRs, `RSP`, `RIP`, `MXCSR`, and signal masks in guest `jmp_buf`, alongside POSIX `signal`/`sigaction` reverse trampolines delivering synchronous and asynchronous signals onto guest handlers cleanly.
  2. **Expanded Real-World CLI Binary Parity:** Close remaining BSD, C runtime, and Apple libc ABI edges uncovered in Phase 2E (`awk`, `sort`, `bc`, and representative `x86_64` compiler/compression/SQLite CLIs) so at least `10` unmodified `/usr/bin/*` and `x86_64` developer CLI binaries match native `arm64` stdout and exit codes bit-for-bit.
  3. **Interactive AppKit Lifecycle and Real-Time `CoreAudio`:** Support multi-window `NSApplicationMain` event loops, `CAMetalLayer` backing-scale/resize updates, and allocation-free `CoreAudio` `AudioDeviceCreateIOProcID` audio render callbacks.
  4. **Deep `.app` Bundle Wrapping:** Extend [`personality-macos/src/app_wrapper.mm`](../personality-macos/src/app_wrapper.mm) and [`tools/openrosetta_cli.cpp`](../tools/openrosetta_cli.cpp) (`openrosetta wrap <App.app>`) to wrap nested helper executables (`Contents/Helpers`, `Contents/XPCServices`), embedded `x86_64` frameworks and plugins, and Finder/LaunchServices launches using [`tools/hardened_runtime_jit.entitlements`](../tools/hardened_runtime_jit.entitlements) when `--hardened-runtime` is requested.
- **Exit Gate:** `test_personality_macos_real_cli` expanded to `>= 10` unmodified `/usr/bin/*` binaries passing bit-for-bit, plus new CTest coverage for guest `setjmp`/signals, `CoreAudio` IOProc callbacks, and multi-helper wrapped `.app` bundles passing all five release gates (still zero changes to `../gmac`).

---

## 4. Phase 3C: Standalone Commercial PE Bring-Up, Offline macOS 28 CI, and End-of-Phase Gmac Integration

### Part 1: Standalone Commercial Windows PE Bring-Up (Zero `../gmac` Edits)
- Execute real unpacked 64-bit (`PE32+`) and 32-bit (`PE32`) Windows games across DX11 (`gmacmetal`), DX12 (`gmacmetal`), and Vulkan (`KosmicKrisp` 1.4) inside disposable `/tmp` Wine prefixes driven by [`tools/run_pe_progression.py`](../tools/run_pe_progression.py).
- Resolve real-world instruction, Win32/WoW64 pointer, SEH unwinding, and multi-threaded synchronization defects strictly inside `openrosetta/` and isolated worktrees (`worktrees/winecx-openrosetta`, `worktrees/dxmt-openrosetta`).

### Part 2: Offline macOS 28 CI Readiness
- Add `-DOPENROSETTA_OFFLINE_ORACLE=ON` in [`CMakeLists.txt`](../CMakeLists.txt) and verify that `100%` of differential ISA (`x86_64_oracle_v1.bin`, `x86_64_oracle_p2b_v1.bin`), TSO litmus, Personality A, and Personality B tests pass cleanly with zero reliance on live `arch -x86_64` execution before macOS 28 deprecates Rosetta 2.

### Part 3: Final Gmac Integration and Release Packaging (End of Phase 3C)
- Once Phase 3A, Phase 3B, and Phase 3C Parts 1 and 2 are fully verified, wire the SHA-256 verified runtime bundle emitted by [`tools/package_gmac_runtime.py`](../tools/package_gmac_runtime.py) (`xtajit64.dll`/`.so`, `xtajit.dll`/`.so`, `wow64.dll`, `wow64win.dll`, `arm64ec` `gmacmetal` DX11/DX12, `KosmicKrisp` Vulkan 1.4, and unentitled `winecx`) into `../gmac` as an opt-in translation backend without altering existing user bottles.
- Publish versioned, reproducible release tarballs and checksums for both the standalone `openrosetta` macOS CLI/bundle wrapper and the Personality B Wine runtime package.

- **Exit Gate:** Commercial PE progression green in disposable `/tmp` runs, `OPENROSETTA_OFFLINE_ORACLE=ON` CTest suite `100%` green, `../gmac` opt-in OpenRosetta launch verified end-to-end with `0` `x18`/`w18` instructions in all PE/ARM64EC binaries, and all five release gates green.

---

## 5. Retained Non-Goals and Mandatory Engineering Release Gates

### Explicit Retained Non-Goals (`docs/RESEARCH_CHARTER.md` Section 4)
- Kernel extensions (`.kext`), DriverKit extensions, SIP disabling, or kernel `execve` hooks.
- Restricted Apple entitlements (`com.apple.developer.cross-architecture-support`) or private Apple entitlements.
- macOS 32-bit `i386` Mach-O execution (32-bit scope remains Windows WoW64 PE32 only).
- Kernel-mode Windows anti-cheat drivers (`EAC`, `BattlEye`, `Vanguard` kernel modules) and Apple FairPlay / `CS_RESTRICT` system DRM circumvention.

### Mandatory Release Checklist (Every Phase 3 Sub-Phase)
1. Clean `Release` build under `-Wall -Wextra -Werror` and `100%` `ctest --test-dir build --output-on-failure` pass.
2. Hardened Runtime verification (`codesign --options runtime --entitlements tools/hardened_runtime_jit.entitlements`) across JIT, SMC, AppKit/Metal wrapper, and PE bridge tests, followed by clean ad-hoc restore and full CTest pass.
3. Clean `Debug` ASan/UBSan build (`-DOPENROSETTA_ASAN=ON`) and `100%` CTest pass.
4. Clean-room verification via `python3 tools/check_cleanroom.py core personality-macos personality-wine tests tools benchmarks` reporting `0` violations.
5. `llvm-objdump` verification of `0` `x18`/`w18` instructions in `xtajit64.dll` and `xtajit.dll`, zero unintended sibling repository modifications, clean commit, and push to `origin/main`.
