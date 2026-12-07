# EXP-014: SIP-Intact `.app` Bundle Hosting and `posix_spawn`/`execve` Child-Process Interception Spike

- **Experiment ID:** `EXP-014`
- **Stage and Spike:** Stage P1 (`P1.9`)
- **Date:** `2026-12-07`
- **Status:** `Supported`
- **Linked Research Question:** `RQ9` (see [`docs/RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md))
- **Spike Source Path:** [`feasibility/p1-host/exp014_launcher.m`](../../feasibility/p1-host/exp014_launcher.m), [`feasibility/p1-host/exp014_x86_child.c`](../../feasibility/p1-host/exp014_x86_child.c), [`feasibility/p1-host/exp014_arm64_grandchild.c`](../../feasibility/p1-host/exp014_arm64_grandchild.c)

---

## 1. Question and Falsifiable Hypothesis

- **Question:** With System Integrity Protection (SIP) intact and zero kernel hooks, can a user-space host binary launch an `x86_64` `.app` bundle with full macOS `CFBundle`/AppKit identity and transparently intercept `posix_spawn` calls when an `x86_64` process spawns another `x86_64` child binary while passing native `arm64` children through directly?
- **Hypothesis (`H9`):** A native `arm64` `.app` bundle host preserves `NSBundle.mainBundle.bundleIdentifier` and AppKit `NSApplication`/`NSWindow` creation under SIP-intact user space, and Mach-O header inspection coupled with `posix_spawn` wrapping propagates environment variables, standard I/O, and exit codes across a three-level `arm64 -> x86_64 -> x86_64 -> arm64` process chain.
- **Objective Pass Criteria:**
  1. `Exp014Host.app` reports `CFBundleIdentifier = com.openrosetta.exp014.host`, locates its bundled `x86_64` resource, initializes `[NSApplication sharedApplication]`, and constructs an `NSWindow`.
  2. Standalone CLI invocation against foreign `Exp014Target.app` quantifies `NSBundle.mainBundle` versus `[NSBundle bundleWithPath:]`.
  3. Three-level process chain (`arm64` launcher -> `x86_64` parent -> `x86_64` child -> `arm64` grandchild) prints all three stdout markers, inherits `OPENROSETTA_CHAIN_TEST=ok`, and returns exit code `42` under both `adhoc` and `hr-jit` profiles.
- **Objective Fail / Pivot Criteria:** Failure of bundle identity or process propagation limits Personality A launch scope to explicit CLI runners without multi-process GUI hosting.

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
  exp014_adhoc: flags=0x2(adhoc), TeamIdentifier=not set
  exp014_hr_jit: flags=0x10002(adhoc,runtime), com.apple.security.cs.allow-jit=true
pmset -g batt:
  Now drawing from 'Battery Power' (81%; discharging)
pmset -g therm:
  No thermal warning level has been recorded; No performance warning level has been recorded
```

## 3. Experimental Design and Controls

- **Target Implementation:**
  - **Sub-test A (`.app` Bundle Hosting):** `Makefile` constructs `bin/Exp014Host.app` (native `arm64` host inside `Contents/MacOS/exp014_host` and `x86_64` guest payload in `Contents/Resources/guest_payload_x86_64`) and `bin/Exp014Target.app` (`x86_64` executable). Running `--mode bundle-host` inside `Exp014Host.app` checks `NSBundle.mainBundle.bundleIdentifier`, resource detection, AppKit `[NSApplication sharedApplication]`, and `NSWindow` allocation (using `[win setReleasedWhenClosed:NO]` under ARC). Running `--mode foreign-bundle` from the CLI compares `mainBundle` against `bundleWithPath:`.
  - **Sub-test B (`posix_spawn` Interception and 3-Level Chain):** `exp014_launcher.m` inspects Mach-O headers (`MH_MAGIC_64` and `FAT_MAGIC`/`FAT_CIGAM`) to distinguish `x86_64`-only (`1`) from native `arm64` (`2`) executables. It sets `OPENROSETTA_CHAIN_TEST=ok` and `OPENROSETTA_LAUNCHER`, spawns `exp014_x86_child parent`, which intercepts its own child spawn (`exp014_x86_child child`) through the launcher wrapper and spawns `exp014_arm64_grandchild` natively without wrapping.
- **Control Baselines:** `30` iterations (after `3` warmup) comparing direct native `posix_spawn` of `exp014_arm64_grandchild` against wrapped `x86_64` spawn (`exp014_x86_child noop`), under both `adhoc` and `hr-jit`.

## 4. Exact Build and Execution Commands

```sh
cd /Users/ivan/Documents/Projects/gmac-workspace/openrosetta/feasibility/p1-host
make exp014
./bin/Exp014Host.app/Contents/MacOS/exp014_host --mode bundle-host
./bin/exp014_adhoc --mode foreign-bundle ./bin/Exp014Target.app
./bin/exp014_adhoc adhoc
./bin/exp014_hr_jit hr-jit
```

## 5. Raw Measurements

### Sub-Test A: `.app` Bundle Identity and AppKit Verification

| Mode | `NSBundle.mainBundle.bundleIdentifier` | `target_bid` / Resource | `appkit_ok` | `win_ok` |
|---|---|---|---|---|
| `bundle-host` (`Exp014Host.app`) | `com.openrosetta.exp014.host` | `payload_found=1` (`arch=1`) | `1` | `1` |
| `foreign-bundle` (CLI -> `Exp014Target.app`) | `(null)` | `com.openrosetta.exp014.target` | N/A | N/A |

### Sub-Test B: Three-Level Chain and Spawn Latency (`N = 30` spawns)

| Profile | `probe_x86` / `probe_arm64` | Chain Exit Code | `has_parent` / `has_child` / `has_gc` |
|---|---|---|---|
| `exp014_adhoc` | `1` / `2` | `42` | `1` / `1` / `1` |
| `exp014_hr_jit` | `1` / `2` | `42` | `1` / `1` / `1` |

| Metric | Signing Profile | N | p50 | p95 | p99 | Min | Max | IQR | StdDev | Unit |
|---|---|---|---|---|---|---|---|---|---|---|
| `exp014_spawn_direct_arm64_ms` | `adhoc` | `30` | `1.873` | `3.210` | `3.792` | `1.520` | `3.935` | `0.629` | `0.573` | `ms/spawn` |
| `exp014_spawn_intercept_x86_ms` | `adhoc` | `30` | `8.610` | `12.694` | `15.034` | `7.221` | `15.951` | `1.878` | `1.866` | `ms/spawn` |
| `exp014_spawn_direct_arm64_ms` | `hr-jit` | `30` | `1.598` | `1.845` | `1.877` | `1.427` | `1.879` | `0.113` | `0.118` | `ms/spawn` |
| `exp014_spawn_intercept_x86_ms` | `hr-jit` | `30` | `7.129` | `8.423` | `9.604` | `6.109` | `10.048` | `0.795` | `0.848` | `ms/spawn` |

## 6. Analysis

1. **Wrapper `.app` Bundle Preserves `CFBundle` and AppKit Identity:** Launching via `Exp014Host.app` preserved `NSBundle.mainBundle.bundleIdentifier` (`com.openrosetta.exp014.host`) and succeeded in creating an AppKit `NSApplication` and `NSWindow` (`appkit_ok = 1`, `win_ok = 1`) with SIP enabled. Conversely, running a standalone CLI host against a foreign `.app` left `NSBundle.mainBundle.bundleIdentifier == (null)`. Consequently, Personality A GUI `.app` support in `ADR-006` must either generate a thin native `arm64` `.app` host wrapper around the target bundle or hook `NSBundle.mainBundle` and `CFBundleGetMainBundle` inside the framework thunk layer.
2. **Transparent `posix_spawn` Process-Tree Propagation:** Mach-O inspection plus `posix_spawn` wrapping propagated environment state, stdout pipes, and exit code `42` across all three levels (`arm64 -> x86_64 -> x86_64 -> arm64`) without kernel hooks or SIP modification.
3. **Interception Spawn Overhead:** Intercepting `x86_64` spawns via an external launcher wrapper added `~5.5 ms` (`hr-jit`) to `~6.7 ms` (`adhoc`) median per spawn over direct native `posix_spawn` (`1.60 ms` to `1.87 ms`), largely due to spawning the intermediate wrapper process (`/usr/bin/arch` in this spike; in production, a single-hop `openrosetta-exec` binary avoids the extra `arch` hop).

## 7. Threats to Validity

- **Internal Validity:** Runs occurred on battery power (`81%`). In `run_wrapped_x86_guest`, wrapped execution spawned `/usr/bin/arch -x86_64` as a stand-in for the future OpenRosetta runtime wrapper, adding one extra `exec` hop to `exp014_spawn_intercept_x86_ms`.
- **External Validity:** External spawns initiated outside the process tree (for example Finder LaunchServices opening a bare unmodified `x86_64` `.app` directly, or `launchd`/XPC helpers outside the parent `posix_spawn` tree) cannot be intercepted without wrapping the `.app` bundle or kernel hooks.
- **Construct Validity:** `exp014_x86_child.c` explicitly invoked `spawn_intercepted` to simulate OpenRosetta's `_posix_spawn` thunk; in the full Personality A runtime, `_posix_spawn`, `_posix_spawnp`, and `_execve` imports resolve automatically to OpenRosetta's thunk library.

## 8. Verdict and Research Impact

- **Verdict:** `Supported`
- **Impact on ADRs and Gate Matrix:** Clears `EXP-014` in Stage P4. `ADR-006` adopts explicit CLI invocation, `posix_spawn`/`execve` thunk propagation for multi-process trees, and thin native `.app` bundle wrappers (or `NSBundle.mainBundle` thunking) for GUI applications under SIP-intact user space.
- **Next Actions:** Audit real Intel `.app` code-signing and `CS_RESTRICT` policies in `EXP-016`.
