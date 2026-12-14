#pragma once

// Spec: ADR-003 (Dual-Tier + Relocatable .oroa AOT Execution Engine) & ADR-006 (Personality A macOS Host)

#include "openrosetta/core/aot_cache.hpp"
#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/smc_guard.hpp"
#include "openrosetta/core/ssa_ir.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/macos/abi_bridge.hpp"
#include "openrosetta/macos/darwin_syscalls.hpp"
#include "openrosetta/macos/macho_loader.hpp"

#include <atomic>
#include <cstdint>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace openrosetta::macos {

enum class TsoMode : uint8_t {
    Strict = 0,
    Auto = 1,
    Off = 2,
};

struct RuntimeConfig {
    bool tier0_only = false;
    bool enable_tso = true;
    TsoMode tso_mode = TsoMode::Strict;
    bool enable_tier2 = true;
    bool enable_smc_guard = true;
    uint32_t tier2_promote_threshold = 4u;
    std::string aot_cache_path;
    bool aot_build_if_missing = true;
    size_t jit_arena_bytes = 16u * 1024u * 1024u;
};

struct RuntimeStats {
    uint64_t tier1_entries = 0;
    uint64_t tier2_entries = 0;
    uint64_t tier0_steps = 0;
    uint64_t syscalls = 0;
    uint64_t thunks = 0;
    uint64_t blocks_compiled = 0;
    uint64_t tier2_blocks_compiled = 0;
    uint64_t aot_units_loaded = 0;
    uint64_t aot_build_us = 0;
    uint64_t aot_load_us = 0;
    uint64_t mem_ops_elided_stack = 0;
    uint64_t mem_ops_elided_const = 0;
    uint64_t dead_flags_eliminated = 0;
    uint64_t strict_tso_promotions = 0;
    uint64_t smc_invalidations = 0;
    uint64_t guest_threads_spawned = 0;
};

class MacOSRuntime {
public:
    explicit MacOSRuntime(RuntimeConfig cfg = {});
    ~MacOSRuntime();

    MacOSRuntime(const MacOSRuntime&) = delete;
    MacOSRuntime& operator=(const MacOSRuntime&) = delete;

    bool load_executable(const std::string& path, LoadError& out_err, std::string& out_msg);

    // Executes loaded guest initializers and main(argc, argv, envp) cleanly.
    int run_main(int argc, char** argv, char** envp);

    // Executes a guest thread starting at guest_rip(arg) on an isolated stack & %gs TLS block.
    uint64_t run_guest_thread(uint64_t guest_rip, uint64_t arg, uint64_t custom_stack = 0, uint64_t custom_gs = 0);

    // Re-entrant guest call invoked from native arm64 reverse trampolines.
    void call_guest(uint64_t guest_rip, core::CPUState& state);

    // Promotes adaptive Auto TSO to Strict multi-threaded TSO and retires/flushes JIT caches safely.
    void promote_to_strict_tso();
    bool effective_strict_tso() const;

    RuntimeStats stats() const;
    const LoadedProgram& program() const { return program_; }

private:
    struct CachedSmcMeta {
        size_t guest_bytes = 0;
        uint64_t epoch = 0;
        uint64_t code_hash = 0;
        bool hash_mode = false;
    };

    struct AtomicRuntimeStats {
        std::atomic<uint64_t> tier1_entries{0};
        std::atomic<uint64_t> tier2_entries{0};
        std::atomic<uint64_t> tier0_steps{0};
        std::atomic<uint64_t> syscalls{0};
        std::atomic<uint64_t> thunks{0};
        std::atomic<uint64_t> blocks_compiled{0};
        std::atomic<uint64_t> tier2_blocks_compiled{0};
        std::atomic<uint64_t> aot_units_loaded{0};
        std::atomic<uint64_t> aot_build_us{0};
        std::atomic<uint64_t> aot_load_us{0};
        std::atomic<uint64_t> mem_ops_elided_stack{0};
        std::atomic<uint64_t> mem_ops_elided_const{0};
        std::atomic<uint64_t> dead_flags_eliminated{0};
        std::atomic<uint64_t> strict_tso_promotions{0};
        std::atomic<uint64_t> smc_invalidations{0};
        std::atomic<uint64_t> guest_threads_spawned{0};
    };

    core::ElisionConfig make_elision_config(uint64_t rip) const;
    bool is_static_image_text(uint64_t rip) const;
    bool execute_loop(core::CPUState& state, uint64_t stop_rip);

    RuntimeConfig cfg_;
    std::atomic<bool> strict_tso_promoted_{false};
    LoadedProgram program_;
    core::JitArena jit_arena_;
    core::JitArena reverse_arena_;
    core::Tier1Compiler tier1_;
    core::Tier2Compiler tier2_;
    DarwinSyscallDispatcher syscalls_;
    AbiBridge abi_;
    AtomicRuntimeStats stats_{};

    mutable std::shared_mutex program_mu_;
    mutable std::shared_mutex cache_mu_;
    std::atomic<uint64_t> cache_generation_{0};
    std::unordered_map<uint64_t, core::CompiledUnit> jit_cache_;
    std::unordered_map<uint64_t, core::CompiledUnit> tier2_cache_;
    std::unordered_map<uint64_t, uint32_t> tier1_hits_;
    std::unordered_set<uint64_t> tier0_fallback_rips_;
    std::unordered_map<uint64_t, CachedSmcMeta> smc_meta_;
    std::vector<uint8_t> guest_stack_;
    core::CPUState main_state_{};
};

}  // namespace openrosetta::macos
