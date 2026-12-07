# EXP-013: Cross-Architecture ABI Thunking Spike

- **Experiment ID:** `EXP-013`
- **Stage and Spike:** Stage P1 (`P1.8`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ8` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp013_abi_thunk.m`](../../feasibility/p1-host/exp013_abi_thunk.m), [`feasibility/p1-host/exp013_trampolines_arm64.S`](../../feasibility/p1-host/exp013_trampolines_arm64.S)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** Can a deterministic ABI bridge transparently marshal forward calls and reverse callbacks between `x86_64` System V guest code and native `arm64` macOS system frameworks (`libSystem`, `CoreGraphics`, `Foundation`), covering variadic functions, 32-byte homogeneous floating-point aggregates (`CGRect`), Clang Blocks (`Block_literal_1`), metadata-driven Objective-C dispatch (`objc_msgSend` and `objc_msgSend_stret`), and guest Objective-C subclass registration?
- **Hypothesis (`H8`):** C ABI calls, variadic stack marshaling, 32-byte HFA structs (`CGRect`), Blocks (`dispatch_sync` and `_Block_copy`/`dispatch_async`), runtime `method_getTypeEncoding`-driven Objective-C message sends, and `objc_allocateClassPair` guest subclass registration with `MAP_JIT` reverse trampolines execute deterministically under both ad-hoc and Hardened Runtime profiles.
- **Objective Pass Criteria:** All five ABI patterns pass (`ok = 1`) under both `adhoc` and `hr-jit`, with `p50`/`p95`/`p99` timing recorded across `100` batches of `1,000` cached metadata-driven `objc_msgSend_stret` invocations.
- **Objective Fail / Pivot Criteria:** Any failure in `method_getTypeEncoding` metadata resolution, Block copy/dispose lifetimes, or `CGRect` HFA passing requires supplementary SDK header/metadata tables or ABI special-casing in `ADR-006`.

## 2. Environment Manifest

```text
sw_vers:
  ProductName:    macOS
  ProductVersion: 27.2.1
  BuildVersion:   26B131
uname -a:
  Darwin MacBook-Pro.local 27.2.0 Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:56 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_T6041 arm64
cpu / cores / mem / pagesize:
  Apple M4 Pro / 12 total (8 performance, 4 efficiency) / 25769803776 bytes (24 GiB) / 16384 bytes
clang --version:
  Apple clang version 21.0.0 (clang-2100.4.1.1)
  Target: arm64-apple-darwin27.2.0
codesign -dv --entitlements -:
  exp013_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp013_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (81%; discharging)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:** [`exp013_abi_thunk.m`](../../feasibility/p1-host/exp013_abi_thunk.m) and [`exp013_trampolines_arm64.S`](../../feasibility/p1-host/exp013_trampolines_arm64.S) construct guest `x64_state_t` structures and `MAP_JIT` reverse trampolines to test five real macOS framework crossings:
  1. `p1_varargs`: Marshals `x64_state_t` (`RDI`, `RSI`, `RDX`, `RCX`, `XMM0`, `R8`, `R9`) into Darwin `arm64` `snprintf` (`X0..X2` fixed + 16-byte-aligned stack words `[SP, #0..#24]`).
  2. `p2_hfa_cgrect`: Marshals two 32-byte `CGRect`s from guest SysV stack memory into `D0..D7`, calls `CoreGraphics` `CGRectIntersection`, and writes returned `D0..D3` to `*sret_ptr`.
  3. `p3_blocks`: Builds a synthetic `Block_literal_1` + `Block_descriptor_2` (`GUEST_BLOCK_HAS_COPY_DISPOSE`) with `MAP_JIT` reverse trampolines for `invoke`, `copy_helper`, and `dispose_helper`; executes via both `dispatch_sync` and `_Block_copy` -> `dispatch_async` -> `_Block_release`.
  4. `p4_objc_meta`: Parses `method_getTypeEncoding()` at runtime for `+[NSString stringWithUTF8String:]`, `-[NSString stringByAppendingString:]`, and `-[OpenRosettaRectHolder rectValue]`, dynamically translating `x86_64` `objc_msgSend` and `objc_msgSend_stret` (`RDI=sret, RSI=self, RDX=_cmd`) into native `arm64` `objc_msgSend`. Times `100` batches of `1,000` cached `objc_msgSend_stret` calls after `1,000` warmup calls.
  5. `p5_guest_subclass`: Registers `OpenRosettaGuestObject` via `objc_allocateClassPair` and `class_addMethod` backed by a `MAP_JIT` reverse trampoline (`-(CGRect)computeRectWithScale:(double)s`), invoked from native Objective-C.
- **Control Baselines:** Paired execution under `exp013_adhoc` and `exp013_hr_jit`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp013
./bin/exp013_adhoc adhoc
./bin/exp013_hr_jit hr-jit
```

## 5. Raw Measurements

### ABI Crossing Verification

| Pattern | `exp013_adhoc` | `exp013_hr_jit` | Observed Output |
|---|---|---|---|
| `p1_varargs` (`snprintf`) | `ok=1` | `ok=1` | `i=42 f=3.25 s=openrosetta x=9876543210` |
| `p2_hfa_cgrect` (`CGRectIntersection`) | `ok=1` | `ok=1` | `{{5.0,6.0},{5.0,4.0}}` |
| `p3_blocks` (`dispatch_sync` + `_Block_copy` + `dispatch_async`) | `ok=1` | `ok=1` | `counter=146`, `copy=1`, `dispose=1` |
| `p4_objc_meta` (`objc_msgSend` + `objc_msgSend_stret`) | `ok=1` | `ok=1` | `str=OpenRosetta`, `stret_ok=1` |
| `p5_guest_subclass` (`objc_allocateClassPair`) | `ok=1` | `ok=1` | `{{5.0,7.5},{10.0,12.5}}` |

### Metadata-Cached `objc_msgSend_stret` Thunk Latency (`N = 100` batches x `1,000` calls)

| Profile | p50 | p95 | p99 | Min | Max | IQR | StdDev | Unit |
|---|---|---|---|---|---|---|---|---|
| `exp013_adhoc` | `11.458` | `11.583` | `11.764` | `11.375` | `13.167` | `0.083` | `0.180` | `ns/call` |
| `exp013_hr_jit` | `9.834` | `11.458` | `11.560` | `9.708` | `17.542` | `1.583` | `1.058` | `ns/call` |

## 6. Analysis

1. **Automated Objective-C and Block Marshaling Is Practical and Low Overhead:** Cached metadata-driven `objc_msgSend_stret` marshaling completes in `9.834 ns` to `11.458 ns` median per call, including `arm64` HFA register dispatch and copying back to guest `sret`. `MAP_JIT` reverse trampolines integrate seamlessly with `libdispatch`, `_Block_copy`, and `libobjc` class registration under strict Hardened Runtime (`allow-jit` only).
2. **Runtime Type Encoding Sufficiency:** `method_getTypeEncoding` returned exact structural encodings (`@24@0:8r*16`, `{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8`), enabling automatic detection of `x86_64` `objc_msgSend_stret` calls and HFA aggregate returns without hand-maintaining per-selector stubs for standard Objective-C methods.
3. **Plain C Function Thunking:** Unlike Objective-C methods, plain C functions (such as `snprintf` and `CGRectIntersection`) carry no runtime type encoding in Mach-O export tables and therefore require generated ABI metadata from macOS SDK headers (`ADR-006`).

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`81%`); `hr-jit` measured `9.834 ns` vs `11.458 ns` for `adhoc` due to P-core scheduling or frequency state variance across runs (`iqr=1.583 ns` on `hr-jit`).
- **External Validity:** Tested five core patterns (`NSString`, `CoreGraphics` 4-double HFA, GCD Blocks, and `NSObject` subclassing); exotic edge cases such as nested mixed-int/float structs (`NSSize`/`NSRange` vs `{double, int}`), `va_list` forwarding (`NSLogv`), `objc_msgSendSuper2`, and Swift `swiftcc` remain outside this spike and are audited in `EXP-016`.
- **Construct Validity:** Reverse trampolines entered C bridge routines directly rather than executing full translated `x86_64` machine code; entering a full JIT context adds one register-state save/restore sequence.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Clears `EXP-013` in Stage P4. `ADR-006` can adopt runtime `method_getTypeEncoding`-driven Objective-C marshaling, `MAP_JIT` reverse trampolines for Blocks and guest `IMP`s, and SDK-header-generated plain C thunks for `x86_64` macOS framework bridging.
- **Next Actions:** Audit Swift ABI, C++ mixed-frame exception unwinding, and real-world framework coverage in `EXP-015` and `EXP-016`.
