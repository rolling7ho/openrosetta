// Spec: ADR-003 (Flat-array Typed SSA IR, Dead-Flag Elimination, Static TSO Elision)
// Spec: ADR-001 (Static KUSER_SHARED_DATA and Darwin Commpage Rewrite)
// Spec: Intel 64 SDM Vol. 2 (Per-instruction RFLAGS Read/Write Definitions)

#include "openrosetta/core/ssa_ir.hpp"

namespace openrosetta::core {
namespace {

bool inst_produces_flags(InstOp op) {
    switch (op) {
    case InstOp::Add:
    case InstOp::Or:
    case InstOp::Adc:
    case InstOp::Sbb:
    case InstOp::And:
    case InstOp::Sub:
    case InstOp::Xor:
    case InstOp::Cmp:
    case InstOp::Test:
    case InstOp::Neg:
    case InstOp::Inc:
    case InstOp::Dec:
    case InstOp::Mul:
    case InstOp::Imul:
    case InstOp::Shl:
    case InstOp::Shr:
    case InstOp::Sar:
    case InstOp::Rol:
    case InstOp::Ror:
    case InstOp::Bsf:
    case InstOp::Bsr:
    case InstOp::Tzcnt:
    case InstOp::Lzcnt:
    case InstOp::Popcnt:
    case InstOp::Bt:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc:
    case InstOp::Cmpxchg:
    case InstOp::Cmpxchg8b:
    case InstOp::Cmpxchg16b:
    case InstOp::Xadd:
    case InstOp::Cmps:
    case InstOp::Scas:
    case InstOp::Fcomi:
    case InstOp::Fcomip:
    case InstOp::Fucomi:
    case InstOp::Fucomip:
    case InstOp::Comiss:
    case InstOp::Comisd:
    case InstOp::Ucomiss:
    case InstOp::Ucomisd:
    case InstOp::Vucomiss:
    case InstOp::Vucomisd:
    case InstOp::Ptest:
    case InstOp::Vptest:
    case InstOp::Andn:
    case InstOp::Blsi:
    case InstOp::Blsmsk:
    case InstOp::Blsr:
    case InstOp::Div:
    case InstOp::Idiv:
        return true;
    default:
        return false;
    }
}

bool inst_consumes_flags(InstOp op) {
    switch (op) {
    case InstOp::Adc:
    case InstOp::Sbb:
    case InstOp::Cmovcc:
    case InstOp::Fcmovcc:
    case InstOp::Setcc:
    case InstOp::Jcc:
    case InstOp::Cmps:
    case InstOp::Scas:
        return true;
    default:
        return false;
    }
}

bool inst_clobbers_all_arith_flags(InstOp op) {
    switch (op) {
    case InstOp::Add:
    case InstOp::Or:
    case InstOp::Adc:
    case InstOp::Sbb:
    case InstOp::And:
    case InstOp::Sub:
    case InstOp::Xor:
    case InstOp::Cmp:
    case InstOp::Test:
    case InstOp::Neg:
    case InstOp::Popcnt:
    case InstOp::Cmpxchg:
    case InstOp::Xadd:
    case InstOp::Cmps:
    case InstOp::Scas:
    case InstOp::Fcomi:
    case InstOp::Fcomip:
    case InstOp::Fucomi:
    case InstOp::Fucomip:
    case InstOp::Comiss:
    case InstOp::Comisd:
    case InstOp::Ucomiss:
    case InstOp::Ucomisd:
    case InstOp::Vucomiss:
    case InstOp::Vucomisd:
    case InstOp::Ptest:
    case InstOp::Vptest:
    case InstOp::Andn:
    case InstOp::Blsi:
    case InstOp::Blsmsk:
    case InstOp::Blsr:
    case InstOp::Div:
    case InstOp::Idiv:
        return true;
    default:
        return false;
    }
}

bool is_local_stack_operand(const MemOperand& m) {
    if (m.seg != SegOverride::None || m.rip_relative) return false;
    return m.base == X86Reg::RSP || m.base == X86Reg::RBP;
}

bool has_memory_read(const DecodedInst& inst) {
    switch (inst.op) {
    case InstOp::Mov:
    case InstOp::Movzx:
    case InstOp::Movsx:
    case InstOp::Movsxd:
    case InstOp::Bsf:
    case InstOp::Bsr:
    case InstOp::Tzcnt:
    case InstOp::Lzcnt:
    case InstOp::Popcnt:
    case InstOp::Cmovcc:
        return inst.op_count >= 2 && inst.ops[1].kind == OperandKind::Mem;
    case InstOp::Add:
    case InstOp::Or:
    case InstOp::Adc:
    case InstOp::Sbb:
    case InstOp::And:
    case InstOp::Sub:
    case InstOp::Xor:
    case InstOp::Cmp:
    case InstOp::Test:
    case InstOp::Xchg:
    case InstOp::Xadd:
    case InstOp::Cmpxchg:
    case InstOp::Cmpxchg8b:
    case InstOp::Cmpxchg16b:
    case InstOp::Bt:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc:
        return (inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem) ||
               (inst.op_count >= 2 && inst.ops[1].kind == OperandKind::Mem);
    case InstOp::Fld:
    case InstOp::Fild:
    case InstOp::Fadd:
    case InstOp::Fsub:
    case InstOp::Fsubr:
    case InstOp::Fmul:
    case InstOp::Fdiv:
    case InstOp::Fdivr:
    case InstOp::Fiadd:
    case InstOp::Fisub:
    case InstOp::Fisubr:
    case InstOp::Fimul:
    case InstOp::Fidiv:
    case InstOp::Fidivr:
    case InstOp::Fcom:
    case InstOp::Fcomp:
    case InstOp::Fldcw:
        return inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem;
    case InstOp::Not:
    case InstOp::Neg:
    case InstOp::Inc:
    case InstOp::Dec:
    case InstOp::Shl:
    case InstOp::Shr:
    case InstOp::Sar:
    case InstOp::Rol:
    case InstOp::Ror:
    case InstOp::Mul:
        return inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem;
    case InstOp::Imul:
        return (inst.op_count == 1 && inst.ops[0].kind == OperandKind::Mem) ||
               (inst.op_count >= 2 && inst.ops[1].kind == OperandKind::Mem);
    case InstOp::Div:
    case InstOp::Idiv:
        return inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem;
    case InstOp::Jmp:
    case InstOp::Call:
        return inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem;
    case InstOp::Pop:
    case InstOp::Popad:
    case InstOp::Ret:
    case InstOp::Leave:
    case InstOp::Movs:
    case InstOp::Cmps:
    case InstOp::Scas:
    case InstOp::Lods:
        return true;
    default:
        for (uint8_t i = 1; i < inst.op_count; ++i) {
            if (inst.ops[i].kind == OperandKind::Mem) return true;
        }
        return false;
    }
}

bool has_memory_write(const DecodedInst& inst) {
    switch (inst.op) {
    case InstOp::Mov:
    case InstOp::Add:
    case InstOp::Or:
    case InstOp::Adc:
    case InstOp::Sbb:
    case InstOp::And:
    case InstOp::Sub:
    case InstOp::Xor:
    case InstOp::Not:
    case InstOp::Neg:
    case InstOp::Inc:
    case InstOp::Dec:
    case InstOp::Shl:
    case InstOp::Shr:
    case InstOp::Sar:
    case InstOp::Rol:
    case InstOp::Ror:
    case InstOp::Setcc:
    case InstOp::Xchg:
    case InstOp::Xadd:
    case InstOp::Cmpxchg:
    case InstOp::Cmpxchg8b:
    case InstOp::Cmpxchg16b:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc:
        return inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem;
    case InstOp::Push:
    case InstOp::Pushad:
    case InstOp::Call:
    case InstOp::Movs:
    case InstOp::Stos:
        return true;
    default:
        return (inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Mem);
    }
}

const Operand* find_mem_operand(const DecodedInst& inst) {
    for (uint8_t i = 0; i < inst.op_count; ++i) {
        if (inst.ops[i].kind == OperandKind::Mem) return &inst.ops[i];
    }
    return nullptr;
}

}  // namespace

IRBlock lift_block_to_ir(uint64_t entry_rip, const std::vector<DecodedInst>& decoded) {
    IRBlock block{};
    block.entry_rip = entry_rip;
    block.nodes.reserve(decoded.size());
    for (const auto& inst : decoded) {
        IRNode node{};
        node.inst = inst;
        node.produces_flags = inst_produces_flags(inst.op);
        node.consumes_flags = inst_consumes_flags(inst.op);
        node.flags_live = node.produces_flags;
        block.nodes.push_back(node);
        block.fallthrough_rip = inst.address + inst.length;
    }
    block.stats.total_insts = static_cast<uint32_t>(block.nodes.size());
    return block;
}

void eliminate_dead_flags(IRBlock& block) {
    // Architectural RFLAGS are assumed live on block exit so differential
    // testing and cross-block branches preserve exact state by default, while
    // every intermediate arithmetic instruction overwritten before a reader is elided.
    bool live = true;
    uint32_t produced = 0;
    uint32_t eliminated = 0;

    for (auto it = block.nodes.rbegin(); it != block.nodes.rend(); ++it) {
        if (it->produces_flags) {
            ++produced;
            if (!live && !it->consumes_flags) {
                it->flags_live = false;
                ++eliminated;
            } else {
                it->flags_live = true;
            }
            if (inst_clobbers_all_arith_flags(it->inst.op)) {
                live = false;
            }
        }
        if (it->consumes_flags || it->inst.op == InstOp::Call ||
            it->inst.op == InstOp::Syscall || it->inst.op == InstOp::Jmp ||
            it->inst.op == InstOp::Ret) {
            live = true;
        }
    }

    block.stats.flags_produced = produced;
    block.stats.dead_flags_eliminated = eliminated;
}

void run_static_tso_elision(IRBlock& block, const ElisionConfig& cfg) {
    block.stats.mem_ops_total = 0;
    block.stats.mem_ops_elided_stack = 0;
    block.stats.mem_ops_elided_const = 0;
    block.stats.special_pages_rewritten = 0;

    for (auto& node : block.nodes) {
        const bool rd = has_memory_read(node.inst);
        const bool wr = has_memory_write(node.inst);
        if (!rd && !wr) continue;

        ++block.stats.mem_ops_total;

        if (!cfg.enable_tso) {
            node.load_order = MemOrder::Relaxed;
            node.store_order = MemOrder::Relaxed;
            continue;
        }

        const bool is_lock = node.inst.has_lock || node.inst.op == InstOp::Xchg ||
                             node.inst.op == InstOp::Cmpxchg8b || node.inst.op == InstOp::Cmpxchg16b;
        node.load_order = is_lock ? MemOrder::SeqCst : (rd ? MemOrder::AcquireRCpc : MemOrder::Relaxed);
        node.store_order = is_lock ? MemOrder::SeqCst : (wr ? MemOrder::Release : MemOrder::Relaxed);

        if (is_lock) continue;

        const Operand* mop = find_mem_operand(node.inst);
        if (mop != nullptr) {
            // 1. Check absolute KUSER_SHARED_DATA or commpage access
            const bool is_abs_disp = (mop->mem.base == X86Reg::NONE && mop->mem.index == X86Reg::NONE &&
                                      !mop->mem.rip_relative && mop->mem.seg == SegOverride::None);
            const uint64_t udisp = static_cast<uint64_t>(mop->mem.disp);

            if (cfg.rewrite_special_pages && is_abs_disp && rd && !wr) {
                if (udisp >= 0x7ffe0000ULL && udisp < 0x7ffe1000ULL) {
                    node.rewrites_kuser = true;
                    node.rewritten_offset = udisp - 0x7ffe0000ULL;
                    node.load_order = MemOrder::ConstReadOnly;
                    ++block.stats.special_pages_rewritten;
                    ++block.stats.mem_ops_elided_const;
                    continue;
                }
                if (udisp >= 0x7fffffe00000ULL && udisp < 0x7fffffe02000ULL) {
                    node.rewrites_commpage = true;
                    node.rewritten_offset = udisp - 0x7fffffe00000ULL;
                    node.load_order = MemOrder::ConstReadOnly;
                    ++block.stats.special_pages_rewritten;
                    ++block.stats.mem_ops_elided_const;
                    continue;
                }
            }

            // 2. Elide constant read-only segment accesses (.rdata / __const)
            if (cfg.elide_const_ro && rd && !wr && cfg.ro_high > cfg.ro_low) {
                uint64_t target = 0;
                bool known = false;
                if (mop->mem.rip_relative) {
                    target = node.inst.address + node.inst.length + udisp;
                    known = true;
                } else if (is_abs_disp) {
                    target = udisp;
                    known = true;
                }
                if (known && target >= cfg.ro_low && target < cfg.ro_high) {
                    node.load_order = MemOrder::ConstReadOnly;
                    ++block.stats.mem_ops_elided_const;
                    continue;
                }
            }

            // 3. Elide thread-private stack-frame accesses (ADR-003 Rule 1)
            if (cfg.elide_local_stack && is_local_stack_operand(mop->mem)) {
                if (rd) node.load_order = MemOrder::LocalStack;
                if (wr) node.store_order = MemOrder::LocalStack;
                ++block.stats.mem_ops_elided_stack;
            }
        } else if (cfg.elide_local_stack &&
                   (node.inst.op == InstOp::Push || node.inst.op == InstOp::Pop ||
                    node.inst.op == InstOp::Pushad || node.inst.op == InstOp::Popad ||
                    node.inst.op == InstOp::Call || node.inst.op == InstOp::Ret ||
                    node.inst.op == InstOp::Leave)) {
            if (rd) node.load_order = MemOrder::LocalStack;
            if (wr) node.store_order = MemOrder::LocalStack;
            ++block.stats.mem_ops_elided_stack;
        }
    }
}

}  // namespace openrosetta::core
