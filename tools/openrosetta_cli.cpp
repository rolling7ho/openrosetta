// Spec: ADR-006 (EXP-014 Native Single-Hop CLI Host for Personality A Mach-O Execution)
// Spec: ADR-003 (Dual-Tier Execution + Relocatable .oroa AOT Cache Flags)

#include "openrosetta/macos/app_wrapper.hpp"
#include "openrosetta/macos/runtime.hpp"

#include <cstdio>
#include <mach-o/dyld.h>
#include <string>
#include <vector>

namespace {

int handle_wrap_subcommand(int argc, char** argv) {
    std::string input_app;
    std::string output_app;
    std::string entitlements_path;
    bool hardened_runtime = false;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--out" && i + 1 < argc) {
            output_app = argv[++i];
        } else if (arg == "--entitlements" && i + 1 < argc) {
            entitlements_path = argv[++i];
        } else if (arg == "--hardened-runtime") {
            hardened_runtime = true;
        } else if (!arg.empty() && arg[0] != '-' && input_app.empty()) {
            input_app = arg;
        } else {
            std::fprintf(
                stderr,
                "Usage: %s wrap <Input.app> [--out <Output.app>] [--entitlements <plist>] [--hardened-runtime]\n",
                argv[0]);
            return 64;
        }
    }

    if (input_app.empty()) {
        std::fprintf(
            stderr,
            "Usage: %s wrap <Input.app> [--out <Output.app>] [--entitlements <plist>] [--hardened-runtime]\n",
            argv[0]);
        return 64;
    }

    while (input_app.size() > 1 && input_app.back() == '/') {
        input_app.pop_back();
    }
    if (output_app.empty()) {
        if (input_app.size() > 4 && input_app.compare(input_app.size() - 4, 4, ".app") == 0) {
            output_app = input_app.substr(0, input_app.size() - 4) + "-OpenRosetta.app";
        } else {
            output_app = input_app + "-OpenRosetta.app";
        }
    }

    char self_exe[4096]{};
    uint32_t sz = sizeof(self_exe);
    std::string host_exe = argv[0];
    if (_NSGetExecutablePath(self_exe, &sz) == 0) {
        char real_buf[4096]{};
        if (realpath(self_exe, real_buf) != nullptr) {
            host_exe = real_buf;
        } else {
            host_exe = self_exe;
        }
    }

    return openrosetta::macos::wrap_macos_app_bundle(
        input_app, output_app, host_exe, entitlements_path, hardened_runtime);
}

}  // namespace

int main(int argc, char** argv, char** envp) {
    if (argc >= 2 && std::string(argv[1]) == "wrap") {
        return handle_wrap_subcommand(argc, argv);
    }

    openrosetta::macos::RuntimeConfig cfg{};
    bool show_stats = false;
    int target_idx = -1;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg.rfind("-psn_", 0) == 0) {
            continue;
        }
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

    std::string guest_path;
    std::string detected_bundle;
    std::vector<char*> wrapped_guest_argv_storage;
    int guest_argc = 0;
    char** guest_argv = nullptr;

    if (target_idx < 0) {
        if (openrosetta::macos::detect_wrapped_guest_from_main_bundle(guest_path, detected_bundle)) {
            openrosetta::macos::set_guest_bundle_path(detected_bundle);
            wrapped_guest_argv_storage.push_back(const_cast<char*>(guest_path.c_str()));
            wrapped_guest_argv_storage.push_back(nullptr);
            guest_argc = 1;
            guest_argv = wrapped_guest_argv_storage.data();
        } else {
            std::fprintf(
                stderr,
                "Usage: %s [--tier0] [--tier1-only] [--tier2] [--aot-cache <path.oroa>] [--tso-mode=strict|auto|off] [--no-tso] [--stats] <x86_64_macho> [args...]\n"
                "       %s wrap <Input.app> [--out <Output.app>] [--entitlements <plist>] [--hardened-runtime]\n",
                argv[0], argv[0]);
            return 64;
        }
    } else {
        guest_path = argv[target_idx];
        guest_argc = argc - target_idx;
        guest_argv = argv + target_idx;
    }

    openrosetta::macos::MacOSRuntime rt(cfg);
    openrosetta::macos::LoadError err = openrosetta::macos::LoadError::None;
    std::string msg;
    if (!rt.load_executable(guest_path, err, msg)) {
        std::fprintf(stderr, "openrosetta: failed to load '%s': %s\n", guest_path.c_str(), msg.c_str());
        return 126;
    }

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
