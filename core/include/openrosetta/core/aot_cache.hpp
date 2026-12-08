#pragma once

// Spec: ADR-003 (Relocatable .oroa Ahead-of-Time Translation Cache into MAP_JIT)
// Spec: ARM DDI 0487 C6.2 (MOVZ/MOVK 4-word Address Relocation Patching)

#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/ssa_ir.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace openrosetta::core {

struct AotHash128 {
    uint64_t lo = 0;
    uint64_t hi = 0;

    bool operator==(const AotHash128& o) const = default;
};

struct AotBuildStats {
    uint32_t functions_compiled = 0;
    uint32_t relocs_recorded = 0;
    uint64_t code_bytes = 0;
    uint64_t fused_jcc_count = 0;
};

struct AotLoadStats {
    uint32_t units_loaded = 0;
    uint32_t relocs_patched = 0;
    uint64_t code_bytes = 0;
};

class AotCache {
public:
    static AotHash128 compute_binary_hash(std::span<const uint8_t> bytes);

    // Compiles relocatable Tier-2 artifacts for each offset and writes <cache_path> atomically.
    static bool build_and_save(
        const std::string& cache_path,
        AotHash128 binary_hash,
        uint64_t image_base,
        uint64_t image_end,
        const std::vector<uint64_t>& function_offsets,
        const MemoryView& mem,
        const ElisionConfig& elision_cfg,
        AotBuildStats* out_stats = nullptr
    );

    // Validates header/hash/TSO flags, patches relocations for runtime_image_base, and publishes into MAP_JIT.
    static bool load_into_arena(
        const std::string& cache_path,
        AotHash128 expected_hash,
        bool expected_enable_tso,
        uint64_t runtime_image_base,
        JitArena& arena,
        std::unordered_map<uint64_t, CompiledUnit>& out_units,
        AotLoadStats* out_stats = nullptr
    );
};

}  // namespace openrosetta::core
