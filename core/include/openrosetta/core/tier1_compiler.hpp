#pragma once

// Spec: ADR-003 (Tier-1 Baseline Compiler over Typed SSA IR + MAP_JIT)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/ssa_ir.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"

#include <cstdint>
#include <vector>

namespace openrosetta::core {

extern "C" void openrosetta_jit_enter(CPUState* state, void* code);

struct PcMapEntry {
    uint32_t host_offset = 0;
    uint64_t guest_rip = 0;
};

struct CompiledUnit {
    void* entry_code = nullptr;
    uint64_t start_rip = 0;
    uint64_t end_rip = 0;
    size_t code_bytes = 0;
    SSAStats stats{};
    std::vector<PcMapEntry> pc_map;
};

class Tier1Compiler {
public:
    explicit Tier1Compiler(JitArena& arena) : arena_(arena) {}

    // Decodes, runs dead-flag and static TSO elision passes, and emits ARM64
    // machine code into JitArena for a contiguous or branching guest code region.
    bool compile_region(
        uint64_t entry_rip,
        const MemoryView& mem,
        const ElisionConfig& elision_cfg,
        CompiledUnit& out_unit,
        size_t max_insts = 256,
        DecodeMode mode = DecodeMode::X86_64
    );

    // Executes a compiled unit starting from CPUState::rip until it exits the region.
    static void execute(CPUState& state, const CompiledUnit& unit) {
        openrosetta_jit_enter(&state, unit.entry_code);
    }

private:
    JitArena& arena_;
};

}  // namespace openrosetta::core
