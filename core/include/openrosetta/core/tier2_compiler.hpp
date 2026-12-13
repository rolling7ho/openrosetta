#pragma once

// Spec: ADR-003 (Tier-2 Register-Allocated Optimizing Compiler & Relocatable AOT Codegen)
// Spec: ARM DDI 0487 (A64 Register Allocation, Pinned GPRs, NEON 128-bit Lowering)

#include "openrosetta/core/arm64_emitter.hpp"
#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/ssa_ir.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace openrosetta::core {

struct AotRelocation {
    uint32_t word_index = 0;         // Index of 4-word MOVZ/MOVK sequence in code words
    int64_t target_guest_offset = 0; // Target address relative to guest image base
};

struct Tier2CodeArtifact {
    uint64_t guest_offset = 0;
    uint64_t guest_end_offset = 0;
    std::vector<uint64_t> extra_entry_offsets;
    std::vector<uint32_t> words;
    std::vector<AotRelocation> relocs;
    std::vector<PcMapEntry> pc_map;
    SSAStats stats{};
    uint32_t fused_jcc_count = 0;
};

class Tier2Compiler {
public:
    explicit Tier2Compiler(JitArena& arena) : arena_(arena) {}

    // Maps each x86_64 GPR (0..15) to its pinned ARM64 host register (x18 banned).
    static constexpr A64Reg pinned_host_reg(uint8_t x86_reg_idx) {
        constexpr A64Reg kMap[16] = {
            A64Reg::X0,  A64Reg::X1,  A64Reg::X2,  A64Reg::X3,
            A64Reg::X4,  A64Reg::X5,  A64Reg::X6,  A64Reg::X7,
            A64Reg::X19, A64Reg::X20, A64Reg::X21, A64Reg::X22,
            A64Reg::X23, A64Reg::X24, A64Reg::X25, A64Reg::X26,
        };
        return kMap[x86_reg_idx & 15u];
    }

    // Compiles directly into JitArena for immediate execution.
    bool compile_region(
        uint64_t entry_rip,
        const MemoryView& mem,
        const ElisionConfig& elision_cfg,
        CompiledUnit& out_unit,
        size_t max_insts = 512,
        DecodeMode mode = DecodeMode::X86_64
    );

    // Compiles into a position-independent relocatable artifact suitable for .oroa AOT caching.
    bool compile_region_relocatable(
        uint64_t entry_rip,
        uint64_t image_base,
        uint64_t image_end,
        const MemoryView& mem,
        const ElisionConfig& elision_cfg,
        Tier2CodeArtifact& out_artifact,
        size_t max_insts = 512,
        DecodeMode mode = DecodeMode::X86_64
    );

    static void execute(CPUState& state, const CompiledUnit& unit) {
        openrosetta_jit_enter(&state, unit.entry_code);
    }

private:
    JitArena& arena_;
};

}  // namespace openrosetta::core
