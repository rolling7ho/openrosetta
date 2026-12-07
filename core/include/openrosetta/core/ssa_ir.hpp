#pragma once

// Spec: ADR-003 (Flat-array arena Typed SSA IR with MemOrder & Dead-Flag / TSO Elision)
// Spec: ADR-001 (Static 0x7ffe0000 and 0x7fffffe00000 constant-offset rewriting)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <cstdint>
#include <vector>

namespace openrosetta::core {

enum class MemOrder : uint8_t {
    Relaxed = 0,        // Elided (safe unbarriered LDR/STR)
    LocalStack = 1,     // Proven thread-private stack frame -> lowers to LDR/STR
    ConstReadOnly = 2,  // Proven read-only data -> lowers to LDR
    AcquireRCpc = 3,    // Escaping load -> FEAT_LRCPC2 LDAPUR / LDAPR
    Release = 4,        // Escaping store -> FEAT_LRCPC2 STLUR / STLR
    SeqCst = 5,         // LOCK atomic / full barrier -> FEAT_LSE / DMB ISH
};

struct ElisionConfig {
    bool enable_tso = true;            // When false (litmus relaxed control), emits plain LDR/STR
    bool elide_local_stack = true;     // Downgrade non-escaping RSP/RBP ops to LocalStack
    bool elide_const_ro = true;        // Downgrade constant-range reads to ConstReadOnly
    bool rewrite_special_pages = true; // Rewrite 0x7ffe0000 / 0x7fffffe00000 constants
    uint64_t ro_low = 0;               // Optional read-only guest section [ro_low, ro_high)
    uint64_t ro_high = 0;
};

struct SSAStats {
    uint32_t total_insts = 0;
    uint32_t flags_produced = 0;
    uint32_t dead_flags_eliminated = 0;
    uint32_t mem_ops_total = 0;
    uint32_t mem_ops_elided_stack = 0;
    uint32_t mem_ops_elided_const = 0;
    uint32_t special_pages_rewritten = 0;
};

struct IRNode {
    DecodedInst inst{};
    MemOrder load_order = MemOrder::Relaxed;
    MemOrder store_order = MemOrder::Relaxed;
    bool produces_flags = false;
    bool consumes_flags = false;
    bool flags_live = false;
    bool rewrites_kuser = false;
    bool rewrites_commpage = false;
    uint64_t rewritten_offset = 0;
};

struct IRBlock {
    uint64_t entry_rip = 0;
    uint64_t fallthrough_rip = 0;
    std::vector<IRNode> nodes;
    SSAStats stats{};
};

// Lifts a contiguous decoded instruction block into flat IRNodes.
IRBlock lift_block_to_ir(uint64_t entry_rip, const std::vector<DecodedInst>& decoded);

// Backward liveness pass marking intermediate overwritten flags dead.
void eliminate_dead_flags(IRBlock& block);

// Static TSO elision and KUSER_SHARED_DATA / commpage constant rewrite pass.
void run_static_tso_elision(IRBlock& block, const ElisionConfig& cfg);

}  // namespace openrosetta::core
