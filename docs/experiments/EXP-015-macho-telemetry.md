# EXP-015: Target `x86_64` macOS Application Corpus Telemetry

- **Experiment ID:** `EXP-015`
- **Stage and Spike:** Stage P2 (`P2.6`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ7`, `RQ8` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** `feasibility/p2-workload/exp015_macho_telemetry.py`

---

## 1. Question and Falsifiable Hypothesis

- **Question:** What Mach-O load commands, system frameworks, Objective-C/C++/Swift runtime dependencies, raw `syscall` patterns, commpage accesses, and `x86_64` instruction profiles appear across real Intel macOS applications?
- **Hypothesis (`H7`, `H8`):** Real Intel macOS desktop applications span both `LC_DYLD_CHAINED_FIXUPS` and legacy `LC_DYLD_INFO_ONLY` bind encodings, link predominantly through `libSystem`, `CoreFoundation`, `Foundation`, `AppKit`, `CoreGraphics`, `IOKit`, and `QuartzCore`, exhibit heavy `libswiftCore` linkage even inside traditionally Objective-C/C++ flagship apps (`Microsoft Word`), and include selective `%gs:` segment usage, raw `syscall` stubs, and AVX/AVX2/AES sequences inside Electron/CEF and Wine binaries.
- **Objective Pass Criteria:**
  1. Scan 5 to 10+ real `x86_64` Mach-O slices across all five target categories (`CLI`, `ObjC/AppKit`, `Electron/CEF`, `Swift`, and `x86_64 Wine/DXMT`).
  2. Tabulate system frameworks, runtime libraries (`libswift`, `libobjc`, `libc++`), Mach-O fixup formats, `%gs:` usage, raw `syscall` counts, `0x7fffffe...` commpage references, and `x86_64` ISA extension frequencies.
- **Objective Fail / Pivot Criteria:** Mark `Refuted` if mainstream `x86_64` macOS applications omit parseable Mach-O symbol/fixup metadata or rely predominantly on kernel-private trap mechanisms undocumented in public Mach-O headers.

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
llvm-objdump --version: Homebrew LLVM version 23.1.3 (Optimized build)
pmset -g batt: Now drawing from 'Battery Power'; 80%; discharging
pmset -g therm: No thermal warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp015_macho_telemetry.py`](../../feasibility/p2-workload/exp015_macho_telemetry.py) evaluates 12 real `x86_64` Mach-O slices across five categories:
  1. **CLI:** `/usr/bin/git` (`xcrun` shim), `gmac/.../Wine/bin/wineserver` (`x86_64` daemon).
  2. **ObjC / AppKit:** `Amphetamine`, `Microsoft Word`.
  3. **Electron / CEF / Chromium:** `Google Chrome` launcher + `Google Chrome Framework`, `Minecraft` `launcher`, `Steam` `steam_osx`.
  4. **Swift-Linked:** `CotEditor`, `ProtonVPN`.
  5. **`x86_64` Wine / DXMT:** `Wine/.../x86_64-unix/ntdll.so`, `gmac/.../x86_64-unix/winemetal.so`.
- **Metadata Extraction:** `otool -arch x86_64 -L` enumerates system frameworks and `/usr/lib` dylibs; `otool -arch x86_64 -l` detects `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO_ONLY`, `LC_FUNCTION_STARTS`, `S_THREAD_LOCAL_VARIABLES`, and `__swift5_*` sections.
- **Disassembly Sampling Bound:** `/opt/homebrew/opt/llvm/bin/llvm-objdump --macho --arch=x86_64 -d --no-show-raw-insn --no-leading-addr` streams `__TEXT,__text` line by line reusing the shared classifier in `exp007_pe_telemetry.py`. For multi-megabyte binaries (`__text` up to 240 MB in `Google Chrome Framework`), sampling stops deterministically after `250,000` instructions (`capped_at_250k = True`) so full corpus collection finishes reproducibly while recording exact instruction counts. Comments (`## ...`) are stripped before `%gs:` and commpage (`0x7fffffe[0-9a-f]{5}`) regex matching.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta

python3 feasibility/p2-workload/exp015_macho_telemetry.py \
  --out feasibility/p2-workload/data/exp015_telemetry.json
```

## 5. Raw Measurements

### 5.1 Per-Binary Mach-O Corpus Telemetry (`N = 12`, Total `2,233,554` Disassembled Instructions)

| Binary | Category | `__text` Bytes | Insns Sampled | Fixups | `FN_STARTS` | Swift | `ObjC` | `C++` | FWs | `syscall` | `%gs:` | Commpage |
|---|---|---:|---:|---|---|---|---|---|---:|---:|---:|---:|
| `git` (`/usr/bin`) | CLI | 440 | 117 | `CHAINED` | Yes | No | No | No | 0 | 0 | 0 | 0 |
| `wineserver` | CLI | 487,555 | 123,020 | `CHAINED` | Yes | No | No | No | 0 | 0 | 0 | 0 |
| `Amphetamine` | ObjC/AppKit | 2,013,552 | 250,000* | `DYLD_INFO` | Yes | No | Yes | No | 15 | 0 | 0 | 0 |
| `Microsoft Word` | ObjC/AppKit | 70,392,261 | 250,000* | `CHAINED` | Yes | Yes | Yes | Yes | 37 | 0 | 0 | 0 |
| `Google Chrome` | CEF/Chromium | 32 | 11 | `CHAINED` | No | No | No | No | 0 | 0 | 0 | 0 |
| `Chrome Framework` | CEF/Chromium | 240,371,008 | 250,000* | `CHAINED` | No | No | Yes | No | 56 | 0 | 27 | 0 |
| `Minecraft` | CEF/Chromium | 1,535,125 | 250,000* | `DYLD_INFO` | Yes | No | Yes | Yes | 8 | 0 | 0 | 0 |
| `steam_osx` | CEF/Chromium | 3,474,672 | 250,000* | `DYLD_INFO` | Yes | No | Yes | Yes | 11 | 0 | 1 | 0 |
| `CotEditor` | Swift | 7,929,631 | 250,000* | `CHAINED` | Yes | Yes | Yes | Yes | 24 | 0 | 0 | 0 |
| `ProtonVPN` | Swift | 25,326,601 | 250,000* | `CHAINED` | Yes | Yes | Yes | Yes | 38 | 0 | 0 | 0 |
| `ntdll.so` (Wine) | Wine/DXMT | 453,459 | 110,406 | `CHAINED` | Yes | No | No | No | 3 | 2 | 12 | 1 |
| `winemetal.so` (DXMT) | Wine/DXMT | 26,345,872 | 250,000* | `CHAINED` | Yes | No | Yes | Yes | 9 | 0 | 0 | 0 |

Asterisk (`*`) indicates deterministic `250,000`-instruction sample cap on large `__text` sections. `TLV` (`S_THREAD_LOCAL_VARIABLES`) was `0` across these 12 binaries, whereas `%gs:` direct segment accesses occurred in `Chrome Framework` (`27`), `wine_x64_ntdll_so` (`12`, TEB `%gs:0x30`/`0x58`/`0x60`/`0x68`), and `steam_osx` (`1`).

### 5.2 Aggregate `x86_64` Instruction Categories (`2,233,554` Instructions)

| Instruction Category | Count | Corpus Share |
|---|---:|---:|
| `legacy_int_ctrl` | 2,134,873 | 95.582% |
| `sse_sse2` | 92,148 | 4.126% |
| `syscall_int` | 1,798 | 0.080% |
| `aes_sha` | 1,609 | 0.072% |
| `sse3_42` | 1,583 | 0.071% |
| `avx_avx2` | 1,328 | 0.059% |
| `x87_fpu` | 197 | 0.009% |
| `sys_probe` (`cpuid`/`rdtsc`) | 16 | 0.001% |
| `mmx` | 2 | 0.000% |

### 5.3 Dominant System Frameworks Linked Across Corpus (`N = 12`)

| Rank | Framework | Binaries Linking It | Rank | Framework | Binaries Linking It |
|---|---|---:|---|---|---:|
| 1 | `CoreFoundation` | 9 / 12 | 7 | `SystemConfiguration` | 6 / 12 |
| 2 | `AppKit` | 8 / 12 | 8 | `Cocoa` | 5 / 12 |
| 3 | `Foundation` | 8 / 12 | 9 | `CoreServices` | 5 / 12 |
| 4 | `CoreGraphics` | 7 / 12 | 10 | `AudioToolbox` / `AVFoundation` / `Network` / `Security` | 4 / 12 each |
| 5 | `IOKit` | 7 / 12 | 11 | `CoreAudio` / `ApplicationServices` / `Accelerate` | 3 / 12 each |
| 6 | `QuartzCore` | 6 / 12 | Runtime | `libobjc.A.dylib` / `libc++.1.dylib` / `libswiftCore` | 8 / 6 / 3 |

Full framework lists per binary are stored in [`feasibility/p2-workload/data/exp015_telemetry.json`](../../feasibility/p2-workload/data/exp015_telemetry.json).

## 6. Analysis

1. **Both Fixup Formats Coexist in Active Shipping Intel Apps:** Nine binaries use `LC_DYLD_CHAINED_FIXUPS`, whereas three shipping Intel apps (`Amphetamine`, `Minecraft` `launcher`, `steam_osx`) still use legacy `LC_DYLD_INFO_ONLY` rebase/bind bytecodes. `ADR-006`'s user-space Mach-O loader (`EXP-012`) must implement both formats. Similarly, Chromium (`Google Chrome Framework`) omits `LC_FUNCTION_STARTS`, meaning AOT/JIT function discovery cannot depend unconditionally on `LC_FUNCTION_STARTS`.
2. **Swift Linkage Penetrates Large Legacy Apps:** In addition to pure Swift apps (`CotEditor`, `ProtonVPN`), `Microsoft Word` links 25+ `libswift*.dylib` libraries alongside `libobjc.A.dylib` and `libc++.1.dylib`. Swift ABI support (`EXP-016`) therefore governs whether modern macOS Office and SwiftUI/Cocoa apps run under Personality A.
3. **Diagnostic Hosting of `x86_64` Wine Works Cleanly as a Controlled Target:** Both `wineserver` (`123,020` insns, `libSystem` only, 0 framework dependencies) and `ntdll.so` (`3` frameworks, `2` raw `syscall`s, `%gs` TEB slots, `1` commpage ref) have compact dependency footprints, validating Personality A's use as a diagnostic host for legacy `x86_64` Wine binaries alongside native `arm64` Wine (`Personality B`).
4. **Instruction Extension Priorities:** Unlike the MinGW PE corpus in `EXP-007`, real macOS Intel binaries execute `AVX/AVX2` (`1,328` ops), `AES-NI/SHA` (`1,609` ops), and `SSE3..4.2` (`1,583` ops) within the initial 250K instruction prefix (`Chrome Framework`, `Word`, `winemetal.so`), confirming AVX/AVX2 + AES decode/lowering must be planned into `ADR-003`.

## 7. Threats to Validity

- **Internal Validity:** Regex comment stripping (`split("##", 1)`) prevents false `%gs:` or commpage hits inside symbol stubs and string literal annotations; narrowing commpage detection to `\b0x7fffffe[0-9a-f]{5}\b` eliminated false matches against `0x7fffffff` (`INT_MAX`).
- **External Validity:** Universal `.app` binaries contain `arm64` and `x86_64` slices side by side, and sampling large apps (`Chrome Framework`, `Word`, `ProtonVPN`) at `250,000` instructions captures initialization and C++/ObjC runtime paths rather than full 240 MB shader/V8 codegen tails. Dynamic workloads running JIT V8 JavaScript in Electron/Chrome also depend on runtime W^X JIT emission (`EXP-003`).
- **Construct Validity:** Framework count reflects binary `LC_LOAD_DYLIB` direct imports rather than runtime transitive dylib graphs (`dyld` image closure) or `dlopen()` plugins.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:**
  - Requires `ADR-006` Mach-O loader to support both `LC_DYLD_CHAINED_FIXUPS` and `LC_DYLD_INFO_ONLY` rebase/bind opcodes, plus dynamic CFG fallback when `LC_FUNCTION_STARTS` is absent (`Chrome Framework`).
  - Prioritizes Tier-1 automated ABI thunking (`EXP-013`) around `libSystem`, `CoreFoundation`, `Foundation`, `AppKit`, `CoreGraphics`, `IOKit`, `QuartzCore`, `Security`, `CoreAudio`, and `Metal`.
  - Confirms `AVX/AVX2` and `AES-NI` appear in first-250K telemetry of Intel macOS binaries, anchoring Tier-A ISA requirements in `EXP-011` and `ADR-003`.
- **Next Actions:** Audit the exact Swift ABI (`r13`/`x20`), mixed C++ exception unwinding, and code-signing barriers flagged by this corpus in `EXP-016`.
