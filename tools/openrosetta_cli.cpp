// Spec: ADR-006 (EXP-014 Native Single-Hop CLI Host for Personality A Mach-O Execution)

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
            } else if (arg == "--no-tso") {
                cfg.enable_tso = false;
            } else if (arg == "--stats") {
                show_stats = true;
            } else {
                target_idx = i;
                break;
            }
        }
    }

    if (target_idx < 0) {
        std::fprintf(stderr, "Usage: %s [--tier0] [--no-tso] [--stats] <x86_64_macho> [args...]\n", argv[0]);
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
            "openrosetta stats: blocks=%llu tier1_entries=%llu tier0_steps=%llu syscalls=%llu thunks=%llu elided_stack=%llu elided_const=%llu dead_flags=%llu\n",
            (unsigned long long)st.blocks_compiled,
            (unsigned long long)st.tier1_entries,
            (unsigned long long)st.tier0_steps,
            (unsigned long long)st.syscalls,
            (unsigned long long)st.thunks,
            (unsigned long long)st.mem_ops_elided_stack,
            (unsigned long long)st.mem_ops_elided_const,
            (unsigned long long)st.dead_flags_eliminated);
    }

    return rc;
}
