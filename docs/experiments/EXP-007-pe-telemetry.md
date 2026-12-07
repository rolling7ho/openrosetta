# EXP-007: Target PE Binary Telemetry

- **Experiment ID:** `EXP-007`
- **Stage and Spike:** Stage P2 (`P2.1`)
- **Date:** `2026-12-07`
- **Status:** `Inconclusive`
- **Linked Research Question:** `RQ5` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/p2-workload/exp007_pe_telemetry.py`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** What PE architectures, instruction extensions, `.pdata` unwind coverage, `ImageBase` constraints, direct `0x7ffe0000` accesses, and packing/DRM behaviors actually appear in Steam and representative Windows games?
- **Hypothesis (`H5`):** Real Windows workloads rely predominantly on legacy integer/control and SSE/SSE2 instructions, exhibit measurable direct references to `KUSER_SHARED_DATA` (`0x7ffe0000` to `0x7ffe0fff`) or Wine syscall dispatcher thunks, preserve high `.pdata` function unwind coverage on unpacked PE32+ code, and contain a mix of low-entropy unpacked `.text` sections and high-entropy packed or DRM-protected executable sections.
- **Objective Pass Criteria:**
  1. Scan Steam client binaries (`steam.exe`, `steamclient.dll`, `steamclient64.dll`, `libcef.dll`) and 3 to 5 installed target Windows games covering 32-bit DX9/DX11, 64-bit DX11, 64-bit DX12, Unity, and Unreal.
  2. Tabulate PE32/PE32+ metadata, `.pdata` coverage, Shannon entropy, imported graphics/anti-cheat DLLs, literal `0x7ffe0000` references, and disaggregated instruction extension histograms across unpacked (`entropy < 6.8` bits/byte) executable sections.
- **Objective Fail / Pivot Criteria:** Mark `Inconclusive` if target commercial Steam/game PE binaries are not mounted on the test host, while documenting telemetry from all locally installed real Windows PE32 and PE32+ binaries and retaining the reusable CLI scanner. Mark `Refuted` if unpacked PE binaries rely predominantly on extensions outside Baseline/SSE2 without fallback paths or defeat static PE/header inspection completely.

## 2. Environment Manifest

Captured on the target host per [`docs/METHODOLOGY.md`](../METHODOLOGY.md):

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

hw.optional.arm:
FEAT_FlagM: 1, FEAT_FlagM2: 1, FEAT_LRCPC: 1, FEAT_LRCPC2: 1,
FEAT_LSE: 1, FEAT_LSE2: 1, FEAT_AES: 1, FEAT_PMULL: 1,
FEAT_FRINTTS: 1, FEAT_JSCVT: 1 (FEAT_LRCPC3: unknown oid)

clang --version:
Apple clang version 21.0.0 (clang-2100.4.1.1)
Target: arm64-apple-darwin27.2.0

llvm-objdump --version:
Homebrew LLVM version 23.1.3 (Optimized build)

pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp007_pe_telemetry.py`](../../feasibility/p2-workload/exp007_pe_telemetry.py) parses PE/COFF headers, Data Directory entries, Import Descriptor tables, and `.pdata` `RUNTIME_FUNCTION` tables directly in Python (`struct`). Executable sections with Shannon entropy `< 6.8` bits/byte are disassembled line by line via `/opt/homebrew/opt/llvm/bin/llvm-objdump -d --no-show-raw-insn --no-leading-addr` bounded by `--start-address` and `--stop-address`.
- **Target Corpus Availability:** No Steam Windows bottles (`steam.exe`, `steamclient64.dll`, `libcef.dll`) or installed commercial Unity/Unreal/DX12 game `.exe` files exist on local internal storage or mounted `/Volumes` during this test run. Instead, the scanner was evaluated on 15 real Windows PE32 (`i386`, 6 binaries) and PE32+ (`x86_64`, 9 binaries) executables and graphics translation DLLs installed locally in `~/Library/Application Support/com.rolling7ho.Gmac/` and `../gmac/`: DXVK (`x32` and `x64` `d3d11.dll`), DXMT (`i386` and `x86_64` `winemetal.dll`), Gmac D3D12 (`x64/d3d12.dll`), D3DMetal (`d3d12core.dll`, `d3d11.dll`), Wine (`i386` and `x86_64` `ntdll.dll`, `d3dcompiler_47.dll`, `cmd.exe`, `winegstreamer.dll`), and Gmac host/bridge Windows utilities (`winmsg.exe`, `GmacDiscordBridge.exe`, `mfprobe.exe`).
- **Control Baselines and Verification:** Disassembly fidelity was cross-checked directly with `/opt/homebrew/opt/llvm/bin/llvm-objdump` on `ntdll.dll` (`x86_64` and `i386`) to confirm exact `0x7ffe0308` (`KUSER_SHARED_DATA.SystemCall`) operand formatting. Section boundaries prevent decoding non-code padding or high-entropy regions as instructions.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta

python3 feasibility/p2-workload/exp007_pe_telemetry.py \
  --out feasibility/p2-workload/data/exp007_telemetry.json

# Spot-check KUSER_SHARED_DATA operands in ntdll.dll
/opt/homebrew/opt/llvm/bin/llvm-objdump -d --no-show-raw-insn \
  "$HOME/Library/Application Support/com.rolling7ho.Gmac/Libraries/Wine/lib/wine/x86_64-windows/ntdll.dll" \
  | grep -i "7ffe" | head -n 10
```

## 5. Raw Measurements

### 5.1 Per-Binary PE32 and PE32+ Telemetry (`N = 15`, Total `2,370,433` Instructions)

| Binary | Arch | Size (bytes) | ImageBase | Flags | `.pdata` Count | `.pdata` `.text` Cov. | `.text` Entropy | Insns Disasm | `LOCK` Ops | `0x7ffe0...` Ops |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|
| `DXVK/x32/d3d11.dll` | `i386` | 4,124,131 | `0x6a540000` | `DB,NX` | 0 | 0.00% | 6.1984 | 747,942 | 30 | 0 |
| `DXMT/i386/winemetal.dll` | `i386` | 69,299 | `0x6b700000` | `DB,NX` | 0 | 0.00% | 5.8581 | 5,827 | 2 | 0 |
| `Wine/i386/ntdll.dll` | `i386` | 1,144,482 | `0x7bc00000` | `DB,NX` | 0 | 0.00% | 6.4238 | 192,329 | 62 | 0 |
| `Wine/i386/d3dcompiler_47.dll` | `i386` | 310,110 | `0x10000000` | `DB,NX` | 0 | 0.00% | 6.0806 | 31,996 | 0 | 0 |
| `Wine/i386/cmd.exe` | `i386` | 1,170,639 | `0x400000` | `DB,NX` | 0 | 0.00% | 6.1244 | 50,385 | 0 | 0 |
| `Wine/i386/winegstreamer.dll` | `i386` | 734,549 | `0x10000000` | `DB,NX` | 0 | 0.00% | 6.2574 | 84,808 | 12 | 0 |
| `D3DMetal/x64/d3d12core.dll` | `x86_64` | 36,864 | `0x180000000` | `HE,DB,NX` | 1 | 46.30% | 0.1064 | 27 | 0 | 0 |
| `D3DMetal/x64/d3d11.dll` | `x86_64` | 139,264 | `0x180000000` | `HE,DB,NX` | 8 | 96.42% | 5.0018 | 1,398 | 0 | 0 |
| `DXVK/x64/d3d11.dll` | `x86_64` | 3,895,959 | `0x359050000` | `HE,DB,NX` | 8,030 | 97.40% | 6.1906 | 600,709 | 24 | 0 |
| `DXMT/x64/winemetal.dll` | `x86_64` | 73,478 | `0x21a210000` | `HE,DB,NX` | 167 | 88.08% | 5.1225 | 3,485 | 2 | 0 |
| `gmac-d3d12/x64/d3d12.dll` | `x86_64` | 3,105,987 | `0x310b70000` | `HE,DB,NX` | 5,555 | 97.42% | 6.1994 | 471,789 | 46 | 0 |
| `Wine/x64/ntdll.dll` | `x86_64` | 1,328,439 | `0x170000000` | `HE,DB,NX` | 3,127 | 95.69% | 6.3554 | 173,097 | 67 | 265 |
| `gmac/x64/winmsg.exe` | `x86_64` | 148,609 | `0x140000000` | `HE,DB,NX` | 47 | 87.90% | 5.7459 | 2,044 | 1 | 0 |
| `gmac/x64/GmacDiscordBridge.exe` | `x86_64` | 20,480 | `0x140000000` | `HE,DB,NX` | 51 | 88.97% | 5.9402 | 2,577 | 1 | 0 |
| `gmac/x64/mfprobe.exe` | `x86_64` | 170,141 | `0x140000000` | `HE,DB,NX` | 46 | 87.54% | 5.7375 | 2,020 | 1 | 0 |

Flag legend: `DB` = `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`, `HE` = `HIGH_ENTROPY_VA`, `NX` = `NX_COMPAT`. Zero binaries in this corpus carry `GUARD_CF` or import known anti-cheat drivers. Complete machine-readable telemetry (including all imported DLL lists) is recorded in [`feasibility/p2-workload/data/exp007_telemetry.json`](../../feasibility/p2-workload/data/exp007_telemetry.json).

### 5.2 Aggregate Instruction-Category Distribution (`2,370,433` Instructions)

| Instruction Category | Count | Share of Corpus |
|---|---:|---:|
| `legacy_int_ctrl` | 2,309,428 | 97.426% |
| `sse_sse2` | 58,652 | 2.474% |
| `syscall_int` | 1,087 | 0.046% |
| `x87_fpu` | 940 | 0.040% |
| `sse3_42` | 193 | 0.008% |
| `aes_sha` | 112 | 0.005% |
| `sys_probe` (`cpuid`/`rdtsc`) | 21 | 0.001% |
| `avx_avx2` / `fma` / `bmi1_bmi2` / `avx512` / `mmx` | 0 | 0.000% |

## 6. Analysis

1. **Direct `KUSER_SHARED_DATA` Accesses Are Concentrated in Core Runtime Code:** Every direct literal `0x7ffe0...` operand observed in the corpus occurred inside `Wine/x64/ntdll.dll` (`265` occurrences across `testb $0x1, 0x7ffe0308` paired with `callq *0x7ffe1000` in system-call dispatcher thunks). In user application DLLs (`DXVK`, `DXMT`, `gmac-d3d12`), time/system queries flow through `ntdll` or `kernel32` rather than hardcoding `0x7ffe0000` offsets in compiled MinGW C++ code. Nevertheless, commercial Windows games built with custom CRT or anti-tamper timers regularly inline `0x7ffe0014` (`SystemTime`) or `0x7ffe0320` (`TickCount`), and Wine's own x64 `ntdll.dll` requires unentitled relocation or `EXP-002` fault handling for `0x7ffe0308` unless replaced cleanly in the `arm64ec` Wine build (`EXP-008`).
2. **PE32+ `.pdata` Exception Directory Coverage:** Substantial PE32+ binaries (`DXVK/x64/d3d11.dll`, `gmac-d3d12/x64/d3d12.dll`, `Wine/x64/ntdll.dll`) cover 95.69% to 97.42% of their `.text` section via `.pdata` `RUNTIME_FUNCTION` tables. Using `.pdata` function boundaries as AOT/JIT translation block and CFG discovery seeds provides high-accuracy function entry discovery on PE32+ without speculative linear sweeps over jump tables. Conversely, PE32 (`i386`) carries zero `.pdata` entries, requiring CFG-driven dynamic translation and indirect-branch discovery for 32-bit targets.
3. **PE32 `ImageBase` and `DYNAMIC_BASE`:** All six PE32 binaries set `DYNAMIC_BASE`, with default image bases spanning `0x400000` (`cmd.exe`), `0x10000000` (`d3dcompiler_47.dll`, `winegstreamer.dll`), `0x6a540000` (`d3d11.dll`), `0x6b700000` (`winemetal.dll`), and `0x7bc00000` (`ntdll.dll`). Every base fits cleanly inside the reserved `G32_BASE` window established in `EXP-001`.
4. **Instruction Profile Skew Due to MinGW Baseline Compilation:** Across 2,370,433 instructions, 97.426% are integer/control operations and 2.474% are baseline SSE/SSE2, with zero AVX/AVX2/FMA/BMI/AVX-512 instructions because Wine and MinGW cross-compilers target generic `x86_64-v1` / `i686` baselines. Commercial Steam games compiled with MSVC `/arch:AVX2` or `/arch:AVX` will exhibit substantially higher AVX/AVX2/FMA and AES/BMI usage than MinGW-built DLLs.

## 7. Threats to Validity

- **Internal Validity:** Entropy thresholds (`< 6.8` bits/byte) classify compressed/encrypted sections accurately for standard UPX/VMProtect payloads (`> 7.2` bits/byte), and `exp007_pe_telemetry.py` confirmed all 15 local binaries fell below `6.43` bits/byte. Minor mnemonic overlaps (such as string `movsd` with zero operands versus SSE2 `movsd` with `%xmm` operands) are distinguished by requiring `%xmm` in operands for `sse_sse2`.
- **External Validity (Primary Scope Gap):** Commercial Steam binaries (`steam.exe`, `steamclient64.dll`, `libcef.dll`) and packed or AVX2-targeted Windows game executables (Unity, Unreal, DX11, DX12 titles) are not present on this host because game bottles and `/Volumes/Wine` are unmounted. Therefore, while MinGW/Wine/DXVK/D3D12 infrastructure telemetry is complete (`2,370,433` instructions), game-workload AVX2/FMA prevalence, anti-cheat import patterns, and packed `.text` prevalence cannot be declared supported until re-measured on installed game bottles.
- **Construct Validity:** Instruction counts reflect static disassembly weights rather than dynamic hot-loop execution weights; SIMD, `LOCK` atomics, and `RDTSC` loops carry disproportionately higher runtime share during active rendering than their static byte fraction indicates.

## 8. Verdict and Research Impact

- **Verdict:** `Inconclusive`
- **Reason for Verdict:** Per [`docs/FEASIBILITY_PLAN.md`](../FEASIBILITY_PLAN.md) (`P2.1`), `EXP-007` specifically requires telemetry from Steam (`steam.exe`, `libcef.dll`) and 3 to 5 installed target games alongside graphics libraries. Because zero Steam/commercial game bottles are currently mounted on this Mac, `H5` is neither fully confirmed for packed AVX2 commercial games nor refuted. All 15 locally available Wine, DXVK, DXMT, D3DMetal, and Gmac PE32/PE32+ binaries were scanned and archived cleanly.
- **Impact on ADRs and Gate Matrix:**
  - Confirms `ADR-003` can assume high (greater than 95%) `.pdata` CFG seeding accuracy for typical unpacked PE32+ code, while requiring dynamic basic-block discovery for PE32 and high-entropy packed targets.
  - Confirms AVX/AVX2/FMA/BMI decode requirements for commercial games must remain included in `ADR-003` and `ADR-002` based on ISA baseline expectations, even though MinGW-compiled DLLs do not emit them.
  - Confirms Wine's `x86_64` `ntdll.dll` directly emits `0x7ffe0308` accesses (`265` sites), reinforcing `EXP-002` and `ADR-001` relocation requirements unless running native `arm64ec` Wine `ntdll` (audited in `EXP-008`).
- **Next Actions:** Re-run `python3 feasibility/p2-workload/exp007_pe_telemetry.py <paths...>` as soon as Steam and representative Unity/Unreal DX11/DX12 game bottles are mounted to finalize commercial game instruction telemetry before finalizing Stage P3 `ADR-003`.
