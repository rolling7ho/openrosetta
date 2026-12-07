# EXP-010: Native `arm64` Graphics Toolchain Viability

- **Experiment ID:** `EXP-010`
- **Stage and Spike:** Stage P2 (`P2.4`)
- **Date:** `2026-12-07`
- **Status:** `Blocked`
- **Linked Research Question:** `RQ5` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/p2-workload/exp010_toolchain_probe.sh`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Can `rolling7ho/dxmt` (`teardown` branch, DX11 and DX12 `gmacmetal`) compile today for `arm64ec` plus `aarch64` with the local `llvm-mingw`, LLVM 15 `airconv`, and Metal cryptex toolchains, and what is required to build `KosmicKrisp` and `MoltenVK` for `arm64` macOS?
- **Hypothesis (`H5`):** `dxmt` (`teardown`) source code already abstracts architecture guards for `arm64ec` (`-marm64x`) DX11, DX12 (`gmacmetal`), and native `arm64` `winemetal.so` (`gmacmetal.so`), while local compilation is currently gated on installing the `arm64ec` `llvm-mingw` cross-compiler and building native `arm64` LLVM 15.0.7 static libraries for `airconv`; similarly, `KosmicKrisp` requires retargeting `build.sh` from `x86_64` to `arm64`.
- **Objective Pass Criteria:**
  1. Inventory all local graphics and cross-compilation toolchains (`llvm-mingw`, LLVM 15 `airconv`, Metal cryptex, `meson`, `ninja`, `MoltenVK`).
  2. Execute an out-of-tree `meson setup` probe for `../dxmt` (`build-arm64ec.txt`, `-Denable_d3d12=true`, `-Dwinemetal_name=gmacmetal`) and classify exact configuration, toolchain, or source blockers.
  3. Audit `../gmac/runtime/runtime-up/runtime/kosmickrisp/` build recipes and `MoltenVK` host artifacts for native `arm64` `vkd3d-proton` compatibility.
- **Objective Fail / Pivot Criteria:** Mark `Blocked` if local `arm64ec` `gmacmetal` setup/build cannot complete due to absent `arm64ec` `llvm-mingw` or `arm64` LLVM 15 static libraries on this host, while locking exact build prerequisites and Stage P4 graphics fallback lanes in `ADR-004`.

## 2. Environment Manifest

```text
sw_vers:
ProductName:		macOS
ProductVersion:		27.2.1
BuildVersion:		26B131

uname -a:
Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64

cpu / cores / mem / pagesize:
Apple M4 Pro
hw.ncpu: 12 (8 performance, 4 efficiency)
hw.memsize: 25769803776 (24 GiB)
hw.pagesize: 16384
hw.cachelinesize: 128

clang --version: Apple clang version 21.0.0 (clang-2100.4.1.1)
metal --version: Apple metal version 32023.922 (metalfe-32023.922.4), Target: air64-apple-darwin27.2.0
meson --version: 1.12.1
ninja --version: 1.13.2
cmake --version: 4.4.4

pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp010_toolchain_probe.sh`](../../feasibility/p2-workload/exp010_toolchain_probe.sh) inventories every required compiler, Metal cryptex binary, LLVM static archive architecture (`lipo -info`), and `libMoltenVK.dylib` slice, then executes an out-of-tree `meson setup` probe in `/tmp/openrosetta-p2-dxmt-build` against `../dxmt` (`teardown` branch, `b0b099c`) before cleaning `/tmp`.
- **Source Audits:** Direct inspection of `../dxmt/meson.build`, `../dxmt/meson.options`, `../dxmt/build-arm64ec.txt`, `../dxmt/src/d3d12/meson.build`, `../dxmt/src/winemetal/meson.build`, `../dxmt/src/winemetal/wineunixlib.h`, `../dxmt/src/util/util_bit.hpp`, `../gmac/runtime/runtime-up/arm64/build-dxmt-arm64.sh`, `../gmac/runtime/runtime-up/arm64/build-llvm15.sh`, `../gmac/runtime/runtime-up/runtime/kosmickrisp/build.sh`, and `../gmac/runtime/runtime-up/docs/kosmickrisp.md`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta
./feasibility/p2-workload/exp010_toolchain_probe.sh
```

## 5. Raw Measurements

### 5.1 Local Graphics Toolchain Inventory

| Component | Expected Path / Tool | Status | Observed Version / Architecture | Impact |
|---|---|---|---|---|
| Meson & Ninja | `/opt/homebrew/bin/meson`, `ninja` | Present | Meson `1.12.1`, Ninja `1.13.2` | Ready |
| CMake | `/opt/homebrew/bin/cmake` | Present | CMake `4.4.4` | Ready for LLVM 15 & KosmicKrisp |
| Metal Cryptex (`metal` / `metallib`) | `/var/run/.../Metal.xctoolchain` + `/usr/bin/xcrun -sdk macosx metal` | Present | Apple metal `32023.922` (`air64-apple-darwin27.2.0`), `AIR-LLD 32023.922` | `xcrun -sdk macosx metal` resolves directly on host |
| `llvm-mingw` (`arm64ec`) | `arm64ec-w64-mingw32-gcc` / `clang` | Missing | Not installed anywhere on host | **Primary blocker** for `build-arm64ec.txt` (`-marm64x`) |
| LLVM 15 (`airconv`) | `../dxmt/toolchains/llvm-darwin` | Present (`x86_64`-only) | `libLLVMCore.a`: `x86_64`; `llvm-tblgen`: `x86_64` | **Incompatible** with `dxmt/meson.build:200` `-arch arm64` native build (`build-llvm15.sh` required) |
| Homebrew LLVM 23 | `/opt/homebrew/opt/llvm/bin/clang-23` | Present (`arm64`) | Clang `23.1.3` (`arm64` native) | Cannot build `airconv` (requires LLVM 15 typed pointers) |
| Nix | `nix` | Missing | Not installed | Reference scripts (`build-dxmt-arm64.sh`) use `nix shell`, avoidable via Homebrew |
| MoltenVK binary | `../gmac/runtime/runtime-up/payload/libMoltenVK.dylib` | Present (`x86_64`-only) | Non-fat Mach-O `x86_64` | Must be rebuilt universal/`arm64` for native `arm64` Wine |

### 5.2 Out-of-Tree Meson Dry-Run Output (`../dxmt` `teardown`)

Running `meson setup --cross-file build-arm64ec.txt -Dnative_llvm_path=../dxmt/toolchains/llvm-darwin -Denable_d3d12=true -Dwinemetal_name=gmacmetal /tmp/openrosetta-p2-dxmt-build` exited with code `1`:

```text
meson.build:1:0: ERROR: Unknown compiler(s): [['arm64ec-w64-mingw32-gcc']]
Running `arm64ec-w64-mingw32-gcc --version` gave "[Errno 2] No such file or directory: 'arm64ec-w64-mingw32-gcc'"
```

### 5.3 Code and Build-System Readiness Audit (`dxmt` `teardown` and `KosmicKrisp`)

1. **`dxmt` Build System Support for `gmacmetal` (`teardown` branch):**
   - `dxmt/meson.options:11-12` exposes `enable_d3d12` and `winemetal_name` (`gmacmetal`), naming both the PE wrapper (`gmacmetal.dll`) and `winemetal` Unix library target dynamically (`dxmt/src/winemetal/meson.build:42-59`).
   - `dxmt/meson.build:174-203` supports `cpu_family == 'aarch64'` cleanly (`aarch64-windows`, `aarch64-unix`, `-arch arm64` for native `airconv` / `winemetal.so`).
   - `dxmt/src/util/util_hotpatch.h:13-14` defines `DXMT_HOTPATCHABLE __attribute__((hybrid_patchable))` under `__arm64ec__`.
   - `dxmt/src/util/util_bit.hpp:13-20` excludes `__arm64ec__` from `_mm_cmpeq_epi8` SSE intrinsics (`!defined(__arm64ec__)`) and routes `__M_ARM64EC` cleanly to portable NEON/scalar paths.
   - **Concrete Code Defect / Gap Found for `arm64ec`:** `dxmt/src/winemetal/wineunixlib.h:308-313` omits the `__arm64ec__` `__wine_unix_call_arm64ec` dispatch path present in `../winecx/include/wine/unixlib.h:289-293` (audited in `EXP-008`), routing `WINE_UNIX_CALL` through `__wine_unix_call_dispatcher` instead of `__wine_unix_call_arm64ec` when built standalone with bundled `wineunixlib.h`. Additionally, `d3d12` compilation for `arm64ec` requires a `wine_build_path` containing `arm64ec` `libwinecrt0`, `libntdll`, and `libdbghelp` (`dxmt/src/winemetal/meson.build:16-30`).
2. **KosmicKrisp and `vkd3d-proton` Viability (`../gmac/runtime/runtime-up/`):**
   - `../gmac/runtime/runtime-up/runtime/kosmickrisp/pins.env` pins Mesa (`063dfaeec5d244478139504adf79a962c0e7c2e7`), `mesa-kosmickrisp` (`bac93e02`), `Vulkan-Loader` (`32fcb949`), and `Vulkan-Headers` (`b5c8996`).
   - `kosmickrisp/build.sh:38-88` hardcodes `-DCMAKE_OSX_ARCHITECTURES=x86_64`, `-DCMAKE_SYSTEM_PROCESSOR=x86_64`, and `[ "$(lipo -archs "$library")" = x86_64 ]` strictly because Gmac currently launches an `x86_64` Rosetta Wine host (`docs/kosmickrisp.md:21-22`). Retargeting those four lines to `arm64` (and supplying `arm64` `moltenvk`/KosmicKrisp deps cleanly with `llvm`/`spirv-tools`/`spirv-llvm-translator` via Homebrew) produces a native `arm64` Vulkan 1.4 ICD (`libvulkan_kosmickrisp.dylib`) + `libvulkan.1.dylib`.
   - Per `docs/kosmickrisp.md:4-11` and patch `0002-util-use-the-host-page-size-for-available-memory-on-.patch`, KosmicKrisp is Mesa's Vulkan 1.4 driver over Metal (whereas MoltenVK omits Vulkan 1.3/1.4 features such as full descriptor indexing and dynamic rendering completeness needed by DXVK 2.x/3.x and `vkd3d-proton`), and patch `0002` already uses `host_page_size()` for accurate 16 KB Apple Silicon memory budgets (`VK_EXT_memory_budget`).

## 6. Analysis

Local compilation of `arm64ec` `gmacmetal` (`../dxmt` `teardown`) is blocked strictly by two missing local toolchain artifacts (`arm64ec-w64-mingw32-gcc`/`clang` from `llvm-mingw`, and an `arm64-apple-darwin` build of LLVM 15.0.7 static libraries because `dxmt/toolchains/llvm-darwin` is `x86_64`-only) plus a `wine_build_path` pre-built for `arm64ec` (`EXP-008`). At the source and build-system level, `../dxmt` (`teardown`) already supports `aarch64` unixlib + `arm64ec` build options (`-Denable_d3d12=true`, `-Dwinemetal_name=gmacmetal`, `!defined(__arm64ec__)` guards in `util_bit.hpp`, `DXMT_HOTPATCHABLE`), requiring only updating `wineunixlib.h` for `__wine_unix_call_arm64ec` and verifying live `arm64ec` `src/d3d12/*.cpp` compilation once `llvm-mingw` is installed. Meanwhile, `KosmicKrisp` provides an actively maintained Vulkan 1.4 over Metal driver whose existing CMake recipe requires only retargeting `x86_64` to `arm64`.

## 7. Threats to Validity

- **Internal Validity:** All version checks, `lipo -info` outputs, `xcrun metal` probes, and `meson setup` logs come from live execution on macOS 27.2.1.
- **External Validity:** Because `llvm-mingw` and an `arm64` build of LLVM 15.0.7 are absent locally, `d3d12/*.cpp` and `d3d11/*.cpp` could not yet be compiled past `meson setup` under `-marm64x`; subtle compiler errors in `d3d12` C++20 sources under `arm64ec` cannot be ruled out until `EXP-008` + `EXP-010` toolchains are installed.
- **Construct Validity:** Exact runtime `vkGetPhysicalDeviceFeatures2` enumeration of `VK_KHR_dynamic_rendering`, `VK_EXT_descriptor_indexing`, `VK_KHR_timeline_semaphore`, `VK_KHR_buffer_device_address`, `VK_EXT_robustness2`, and `VK_EXT_mutable_descriptor_type` on an `arm64`-built `libvulkan_kosmickrisp.dylib` requires executing the offline-blocked Mesa checkout/build in `kosmickrisp/build.sh` with `CMAKE_OSX_ARCHITECTURES=arm64`.

## 8. Verdict and Research Impact

- **Verdict:** `Blocked` (blocked locally on missing `llvm-mingw` `arm64ec` cross-compiler and `x86_64`-only `llvm-darwin` 15.0.7 archives).
- **Impact on ADRs and Gate Matrix:**
  - Triggers the **`EXP-010` Stage P4 Gate Provision**: `ADR-004` targets `arm64ec` DX11 (`DXMT`) plus `arm64` `KosmicKrisp` (`vkd3d-proton`) as an immediate dual-engine bring-up lane while provisioning `llvm-mingw` + `arm64` LLVM 15.0.7 (`build-llvm15.sh`) to verify full `arm64ec` `gmacmetal` (`enable_d3d12=true`).
  - Identifies two concrete build-time requirements for `ADR-004`: add `__arm64ec__` `__wine_unix_call_arm64ec` support to `../dxmt/src/winemetal/wineunixlib.h`, and retarget `kosmickrisp/build.sh` plus `MoltenVK` from `x86_64` to `arm64`.
- **Next Actions:** Provision `llvm-mingw` (`arm64ec`), compile `arm64` LLVM 15.0.7 via `build-llvm15.sh`, compile `arm64` `KosmicKrisp` via modified `build.sh`, and test full `gmacmetal` `ninja` compilation alongside a live `vulkaninfo` feature audit prior to Personality B prototype rendering.
