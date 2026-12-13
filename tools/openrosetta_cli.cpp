// Spec: ADR-006 (EXP-014 Native Single-Hop CLI Host for Personality A Mach-O Execution)
// Spec: ADR-003 (Dual-Tier Execution + Relocatable .oroa AOT Cache Flags)

#include "openrosetta/macos/runtime.hpp"

#include <cstdio>
#include <string>
#include <vector>

int main(int argc, char** argv, char** envp) {
    openrosetta::macos::RuntimeConfig cfg{};
    bool show_stats = false;
    int target_idx = -1;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (target_idx < 0) {
            if (arg == "--tier0") {
                cfg.tier0_only = true;
            } else if (arg == "--tier1-only") {
                cfg.enable_tier2 = false;
            } else if (arg == "--tier2") {
                cfg.enable_tier2 = true;
                cfg.tier2_promote_threshold = 1u;
            } else if (arg == "--aot-cache" && i + 1 < argc) {
                cfg.aot_cache_path = argv[++i];
            } else if (arg == "--no-tso" || arg == "--tso-mode=off") {
                cfg.enable_tso = false;
                cfg.tso_mode = openrosetta::macos::TsoMode::Off;
            } else if (arg == "--tso-mode=auto") {
                cfg.enable_tso = true;
                cfg.tso_mode = openrosetta::macos::TsoMode::Auto;
            } else if (arg == "--tso-mode=strict") {
                cfg.enable_tso = true;
                cfg.tso_mode = openrosetta::macos::TsoMode::Strict;
            } else if (arg == "--stats") {
                show_stats = true;
            } else {
                target_idx = i;
                break;
            }
        }
    }

    if (target_idx < 0) {
        std::fprintf(
            stderr,
            "Usage: %s [--tier0] [--tier1-only] [--tier2] [--aot-cache <path.oroa>] [--tso-mode=strict|auto|off] [--no-tso] [--stats] <x86_64_macho> [args...]\n",
            argv[0]);
        return 64;
    }

    const std::string guest_path = argv[target_idx];
    openrosetta::macos::MacOSRuntime rt(cfg);
    openrosetta::macos::LoadError err = openrosetta::macos::LoadError::None;
    std::string msg;
    if (!rt.load_executable(guest_path, err, msg)) {
        std::fprintf(stderr, "openrosetta: failed to load '%s': %s\n", guest_path.c_str(), msg.c_str());
        return 126;
    }

    int guest_argc = argc - target_idx;
    char** guest_argv = argv + target_idx;
    int rc = rt.run_main(guest_argc, guest_argv, envp);

    if (show_stats) {
        const auto& st = rt.stats();
        std::fprintf(
            stderr,
            "openrosetta stats: t1_blocks=%llu t2_blocks=%llu aot_loaded=%llu aot_build_us=%llu aot_load_us=%llu "
            "t1_entries=%llu t2_entries=%llu tier0_steps=%llu syscalls=%llu thunks=%llu elided_stack=%llu "
            "elided_const=%llu dead_flags=%llu strict_tso=%d tso_promos=%llu\n",
            (unsigned long long)st.blocks_compiled,
            (unsigned long long)st.tier2_blocks_compiled,
            (unsigned long long)st.aot_units_loaded,
            (unsigned long long)st.aot_build_us,
            (unsigned long long)st.aot_load_us,
            (unsigned long long)st.tier1_entries,
            (unsigned long long)st.tier2_entries,
            (unsigned long long)st.tier0_steps,
            (unsigned long long)st.syscalls,
            (unsigned long long)st.thunks,
            (unsigned long long)st.mem_ops_elided_stack,
            (unsigned long long)st.mem_ops_elided_const,
            (unsigned long long)st.dead_flags_eliminated,
            rt.effective_strict_tso() ? 1 : 0,
            (unsigned long long)st.strict_tso_promotions);
    }

    return rc;
}
