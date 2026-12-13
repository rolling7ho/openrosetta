// Spec: ADR-003 (Tier-1 Baseline Compiler, MAP_JIT, Static TSO Elision, x18 Banned)
// Spec: ARM DDI 0487 C6.2 (A64 Encoding & FEAT_LRCPC2 / FEAT_LSE / NEON)
// Spec: Intel 64 SDM Vol. 1 & Vol. 2 (Exact EFLAGS & Instruction Semantics)

#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/arm64_emitter.hpp"

#include <cstring>
#include <unordered_map>

namespace openrosetta::core {
namespace {

constexpr A64Reg kCpu = A64Reg::X28;
constexpr A64Reg kScratch0 = A64Reg::X8;
constexpr A64Reg kScratch1 = A64Reg::X9;
constexpr A64Reg kScratch2 = A64Reg::X10;
constexpr A64Reg kScratch3 = A64Reg::X11;
constexpr A64Reg kScratch4 = A64Reg::X12;
constexpr A64Reg kScratch5 = A64Reg::X13;
constexpr A64Reg kScratch6 = A64Reg::X14;
constexpr A64Reg kScratch7 = A64Reg::X15;

uint64_t width_mask_u64(uint8_t w) {
    if (w == 1) return 0xFFULL;
    if (w == 2) return 0xFFFFULL;
    if (w == 4) return 0xFFFFFFFFULL;
    return ~0ULL;
}

int64_t sign_extend_imm(int64_t val, uint8_t width) {
    if (width == 1) return static_cast<int8_t>(val);
    if (width == 2) return static_cast<int16_t>(val);
    if (width == 4) return static_cast<int32_t>(val);
    return val;
}

void emit_add_signed_imm(Arm64Emitter& e, bool is64, A64Reg rd, A64Reg rn, int64_t imm, A64Reg tmp) {
    if (imm == 0) {
        if (rd != rn) e.mov_reg(is64, rd, rn);
        return;
    }
    if (imm > 0 && imm < 4096) {
        e.add_imm(is64, rd, rn, static_cast<uint16_t>(imm));
        return;
    }
    if (imm < 0 && -imm < 4096) {
        e.sub_imm(is64, rd, rn, static_cast<uint16_t>(-imm));
        return;
    }
    e.mov_imm64(tmp, static_cast<uint64_t>(imm));
    e.add_reg(is64, rd, rn, tmp);
}

void emit_load_gpr(Arm64Emitter& e, A64Reg dst, uint8_t reg_idx, uint8_t width, bool high_byte) {
    const uint32_t off = static_cast<uint32_t>(kOffsetGpr + (reg_idx & 15u) * 8u);
    e.ldr_uoff(8, dst, kCpu, off);
    if (high_byte) {
        e.ubfm_byte(dst, dst, 8, 8);
    } else if (width == 1) {
        e.ubfm_byte(dst, dst, 0, 8);
    } else if (width == 2) {
        e.ubfm_byte(dst, dst, 0, 16);
    } else if (width == 4) {
        // MOV Wd, Wm clears upper 32 bits cleanly
        e.mov_reg(false, dst, dst);
    }
}

void emit_store_gpr(Arm64Emitter& e, A64Reg src, uint8_t reg_idx, uint8_t width, bool high_byte, A64Reg tmp) {
    const uint32_t off = static_cast<uint32_t>(kOffsetGpr + (reg_idx & 15u) * 8u);
    if (width == 8) {
        e.str_uoff(8, src, kCpu, off);
        return;
    }
    if (width == 4) {
        e.mov_reg(false, tmp, src);
        e.str_uoff(8, tmp, kCpu, off);
        return;
    }
    e.ldr_uoff(8, tmp, kCpu, off);
    if (high_byte) {
        e.bfi(true, tmp, src, 8, 8);
    } else if (width == 1) {
        e.bfi(true, tmp, src, 0, 8);
    } else {
        e.bfi(true, tmp, src, 0, 16);
    }
    e.str_uoff(8, tmp, kCpu, off);
}

void emit_sign_extend_reg(Arm64Emitter& e, bool dst64, A64Reg rd, A64Reg rn, uint8_t src_w) {
    if (src_w == 1) e.sxtb(dst64, rd, rn);
    else if (src_w == 2) e.sxth(dst64, rd, rn);
    else if (src_w == 4 && dst64) e.sxtw(rd, rn);
    else if (rd != rn) e.mov_reg(dst64, rd, rn);
}

void emit_compute_ea(Arm64Emitter& e, const DecodedInst& inst, const MemOperand& m,
                     A64Reg out_ea, A64Reg tmp1, A64Reg tmp2) {
    if (m.rip_relative) {
        e.mov_imm64(out_ea, inst.address + inst.length + static_cast<uint64_t>(m.disp));
    } else {
        if (m.base != X86Reg::NONE) {
            e.ldr_uoff(8, out_ea, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(m.base) * 8u));
        } else {
            e.movz(true, out_ea, 0);
        }
        if (m.index != X86Reg::NONE) {
            e.ldr_uoff(8, tmp1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(m.index) * 8u));
            if (m.scale == 1) {
                e.add_reg(true, out_ea, out_ea, tmp1);
            } else {
                uint8_t sh = (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
                e.movz(true, tmp2, sh);
                e.lslv(true, tmp1, tmp1, tmp2);
                e.add_reg(true, out_ea, out_ea, tmp1);
            }
        }
        emit_add_signed_imm(e, true, out_ea, out_ea, m.disp, tmp1);
    }
    if (m.addr_size == 4 || inst.is_32bit) {
        e.mov_reg(false, out_ea, out_ea);
    }
    if (m.seg == SegOverride::FS) {
        e.ldr_uoff(8, tmp1, kCpu, static_cast<uint32_t>(kOffsetFsBase));
        e.add_reg(true, out_ea, out_ea, tmp1);
    } else if (m.seg == SegOverride::GS) {
        e.ldr_uoff(8, tmp1, kCpu, static_cast<uint32_t>(kOffsetGsBase));
        e.add_reg(true, out_ea, out_ea, tmp1);
    }
}

bool is_elided_order(MemOrder ord) {
    return ord == MemOrder::Relaxed || ord == MemOrder::LocalStack || ord == MemOrder::ConstReadOnly;
}

void emit_host_ea_after_compute(Arm64Emitter& e, const DecodedInst& inst, const MemOperand& m, A64Reg ea) {
    if (inst.is_32bit && m.seg == SegOverride::None) {
        e.add_reg_uxtw(ea, A64Reg::X26, ea);
    }
}

void emit_mem_load(Arm64Emitter& e, uint8_t size_bytes, MemOrder order, A64Reg dst, A64Reg ea) {
    if (order == MemOrder::AcquireRCpc || order == MemOrder::SeqCst) {
        if (size_bytes <= 1) {
            e.ldapur(size_bytes, dst, ea, 0);
            return;
        }
        // Guard against FEAT_LRCPC2 LDAPUR SIGBUS on unaligned 16B-crossing loads
        const uint8_t align_bits = (size_bytes == 2) ? 1u : (size_bytes == 4 ? 2u : 3u);
        Label fallback, done;
        e.and_imm_lowbits(true, A64Reg::X16, ea, align_bits);
        e.cbnz(true, A64Reg::X16, fallback);
        e.ldapur(size_bytes, dst, ea, 0);
        e.b(done);
        e.bind(fallback);
        e.ldr_uoff(size_bytes, dst, ea, 0);
        e.dmb(order == MemOrder::SeqCst ? A64DmbOpt::ISH : A64DmbOpt::ISHLD);
        e.bind(done);
    } else {
        e.ldr_uoff(size_bytes, dst, ea, 0);
    }
}

void emit_mem_store(Arm64Emitter& e, uint8_t size_bytes, MemOrder order, A64Reg src, A64Reg ea) {
    if (order == MemOrder::Release || order == MemOrder::SeqCst) {
        if (size_bytes <= 1) {
            e.stlur(size_bytes, src, ea, 0);
            return;
        }
        const uint8_t align_bits = (size_bytes == 2) ? 1u : (size_bytes == 4 ? 2u : 3u);
        Label fallback, done;
        e.and_imm_lowbits(true, A64Reg::X16, ea, align_bits);
        e.cbnz(true, A64Reg::X16, fallback);
        e.stlur(size_bytes, src, ea, 0);
        e.b(done);
        e.bind(fallback);
        e.dmb(A64DmbOpt::ISH);
        e.str_uoff(size_bytes, src, ea, 0);
        if (order == MemOrder::SeqCst) {
            e.dmb(A64DmbOpt::ISH);
        }
        e.bind(done);
    } else {
        e.str_uoff(size_bytes, src, ea, 0);
    }
}

// Rewrites special 0x7ffe0000 / 0x7fffffe00000 addresses to host struct pointers when configured
void emit_effective_read_ea(Arm64Emitter& e, const IRNode& node, const MemOperand& m,
                            A64Reg out_ea, A64Reg tmp1, A64Reg tmp2) {
    if (!node.inst.is_32bit && (node.rewrites_kuser || node.rewrites_commpage)) {
        const uint32_t ptr_off = node.rewrites_kuser
                                     ? static_cast<uint32_t>(kOffsetHostKuser)
                                     : static_cast<uint32_t>(kOffsetHostCommpage);
        e.ldr_uoff(8, tmp1, kCpu, ptr_off);
        Label use_guest, done;
        e.cbz(true, tmp1, use_guest);
        emit_add_signed_imm(e, true, out_ea, tmp1, static_cast<int64_t>(node.rewritten_offset), tmp2);
        e.b(done);
        e.bind(use_guest);
        emit_compute_ea(e, node.inst, m, out_ea, tmp1, tmp2);
        e.bind(done);
        return;
    }
    emit_compute_ea(e, node.inst, m, out_ea, tmp1, tmp2);
}

// Updates PF, ZF, SF in rflags (x_rf) from x_res at width w; preserves other bits outside mask
void emit_szp_into_rflags(Arm64Emitter& e, uint8_t w, A64Reg x_res, A64Reg x_rf, A64Reg t0, A64Reg t1) {
    // Mask res at width w into t0
    if (w == 8) {
        e.mov_reg(true, t0, x_res);
    } else {
        e.mov_imm64(t1, width_mask_u64(w));
        e.and_reg(true, t0, x_res, t1);
    }
    // ZF: bit 6
    e.cmp_imm(true, t0, 0);
    e.cset(true, t1, A64Cond::EQ);
    e.bfi(true, x_rf, t1, 6, 1);

    // SF: bit 7
    const uint8_t sbit_idx = static_cast<uint8_t>(w * 8u - 1u);
    e.movz(true, t1, sbit_idx);
    e.lsrv(true, t1, t0, t1);
    e.bfi(true, x_rf, t1, 7, 1);

    // PF: bit 2 = even parity of low 8 bits using NEON CNT
    e.ubfm_byte(t0, t0, 0, 8);
    e.fmov_x_to_d(0, t0);
    e.cnt_v_8b(0, 0);
    e.fmov_d_to_x(t1, 0);
    e.movz(true, t0, 1);
    e.eor_reg(true, t1, t1, t0);
    e.bfi(true, x_rf, t1, 2, 1);
}

// Clears ARITH_MASK in x_rf, computes CF/AF/OF/PF/ZF/SF cleanly for ADD/ADC/SUB/SBB/CMP/NEG
void emit_arith_flags(
    Arm64Emitter& e, uint8_t w, bool is_sub, bool preserve_cf,
    A64Reg x_res, A64Reg x_lhs, A64Reg x_rhs,
    A64Reg x_cf_in, A64Reg x_of_in, A64Reg x_tmp0, A64Reg x_tmp1, A64Reg x_rf) {
    e.ldr_uoff(8, x_rf, kCpu, static_cast<uint32_t>(kOffsetRflags));
    if (preserve_cf) {
        e.mov_imm64(x_tmp0, ~(rflags::PF | rflags::AF | rflags::ZF | rflags::SF | rflags::OF));
    } else {
        e.mov_imm64(x_tmp0, ~rflags::ARITH_MASK);
    }
    e.and_reg(true, x_rf, x_rf, x_tmp0);

    if (!preserve_cf) {
        e.bfi(true, x_rf, x_cf_in, 0, 1);
    }
    e.bfi(true, x_rf, x_of_in, 11, 1);

    // AF = bit 4 of (lhs ^ rhs ^ res)
    e.eor_reg(true, x_tmp0, x_lhs, x_rhs);
    e.eor_reg(true, x_tmp0, x_tmp0, x_res);
    e.movz(true, x_tmp1, 4);
    e.lsrv(true, x_tmp0, x_tmp0, x_tmp1);
    e.bfi(true, x_rf, x_tmp0, 4, 1);

    emit_szp_into_rflags(e, w, x_res, x_rf, x_tmp0, x_tmp1);
    e.str_uoff(8, x_rf, kCpu, static_cast<uint32_t>(kOffsetRflags));
}

// Emits Z = 1 (NE) when CondCode holds from CPUState::rflags
void emit_eval_cc_to_reg(Arm64Emitter& e, CondCode cc, A64Reg out_bool, A64Reg x_rf, A64Reg t0, A64Reg t1) {
    e.ldr_uoff(8, x_rf, kCpu, static_cast<uint32_t>(kOffsetRflags));
    auto bit_to = [&](A64Reg dst, uint8_t bit) {
        if (bit == 0) {
            e.movz(true, t0, 1);
            e.and_reg(true, dst, x_rf, t0);
        } else {
            e.movz(true, t0, bit);
            e.lsrv(true, dst, x_rf, t0);
            e.movz(true, t0, 1);
            e.and_reg(true, dst, dst, t0);
        }
    };
    auto invert_bit = [&](A64Reg r) {
        e.movz(true, t0, 1);
        e.eor_reg(true, r, r, t0);
    };

    switch (cc) {
    case CondCode::O:  bit_to(out_bool, 11); break;
    case CondCode::NO: bit_to(out_bool, 11); invert_bit(out_bool); break;
    case CondCode::B:  bit_to(out_bool, 0); break;
    case CondCode::AE: bit_to(out_bool, 0); invert_bit(out_bool); break;
    case CondCode::E:  bit_to(out_bool, 6); break;
    case CondCode::NE: bit_to(out_bool, 6); invert_bit(out_bool); break;
    case CondCode::BE:
        bit_to(out_bool, 0);
        bit_to(t1, 6);
        e.orr_reg(true, out_bool, out_bool, t1);
        break;
    case CondCode::A:
        bit_to(out_bool, 0);
        bit_to(t1, 6);
        e.orr_reg(true, out_bool, out_bool, t1);
        invert_bit(out_bool);
        break;
    case CondCode::S:  bit_to(out_bool, 7); break;
    case CondCode::NS: bit_to(out_bool, 7); invert_bit(out_bool); break;
    case CondCode::P:  bit_to(out_bool, 2); break;
    case CondCode::NP: bit_to(out_bool, 2); invert_bit(out_bool); break;
    case CondCode::L:
        bit_to(out_bool, 7);
        bit_to(t1, 11);
        e.eor_reg(true, out_bool, out_bool, t1);
        break;
    case CondCode::GE:
        bit_to(out_bool, 7);
        bit_to(t1, 11);
        e.eor_reg(true, out_bool, out_bool, t1);
        invert_bit(out_bool);
        break;
    case CondCode::LE:
        bit_to(out_bool, 7);
        bit_to(t1, 11);
        e.eor_reg(true, out_bool, out_bool, t1);
        bit_to(t1, 6);
        e.orr_reg(true, out_bool, out_bool, t1);
        break;
    case CondCode::G:
        bit_to(out_bool, 7);
        bit_to(t1, 11);
        e.eor_reg(true, out_bool, out_bool, t1);
        bit_to(t1, 6);
        e.orr_reg(true, out_bool, out_bool, t1);
        invert_bit(out_bool);
        break;
    }
}

void emit_exit_with_rip(Arm64Emitter& e, uint64_t rip, ExitReason reason, A64Reg tmp) {
    e.mov_imm64(tmp, rip);
    e.str_uoff(8, tmp, kCpu, static_cast<uint32_t>(kOffsetRip));
    e.mov_imm64(tmp, static_cast<uint32_t>(reason));
    e.str_uoff(4, tmp, kCpu, static_cast<uint32_t>(kOffsetExitReason));
    e.ret();
}

}  // namespace

bool Tier1Compiler::compile_region(
    uint64_t entry_rip,
    const MemoryView& mem,
    const ElisionConfig& elision_cfg,
    CompiledUnit& out_unit,
    size_t max_insts,
    DecodeMode mode) {
    std::vector<DecodedInst> decoded;
    decoded.reserve(32);

    const bool is_32bit = (mode == DecodeMode::X86_32);
    uint64_t cursor = is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip;
    while (decoded.size() < max_insts) {
        uint8_t buf[15]{};
        size_t len = 0;
        if (!mem.fetch_code(cursor, buf, sizeof(buf), len)) break;
        auto inst = decode_x86(std::span<const uint8_t>(buf, len), cursor, mode);
        if (!inst) break;
        decoded.push_back(*inst);
        cursor = is_32bit ? ((cursor + inst->length) & 0xFFFFFFFFULL) : (cursor + inst->length);
        if (inst->op == InstOp::Int3 || inst->op == InstOp::Ud2 || inst->op == InstOp::Syscall) {
            break;
        }
        // Stop linear scanning once an unconditional terminator closes a single-function block if no branch points forward
        if (inst->op == InstOp::Ret) {
            bool forward_ref = false;
            for (const auto& d : decoded) {
                if ((d.op == InstOp::Jmp || d.op == InstOp::Jcc || d.op == InstOp::Call) &&
                    d.ops[0].kind == OperandKind::Imm) {
                    const uint64_t tgt = is_32bit
                                             ? ((d.address + d.length + static_cast<uint64_t>(d.ops[0].imm)) & 0xFFFFFFFFULL)
                                             : (d.address + d.length + static_cast<uint64_t>(d.ops[0].imm));
                    if (tgt >= cursor) {
                        forward_ref = true;
                        break;
                    }
                }
            }
            if (!forward_ref) break;
        }
    }

    if (decoded.empty()) return false;

    IRBlock block = lift_block_to_ir(entry_rip, decoded);
    eliminate_dead_flags(block);
    run_static_tso_elision(block, elision_cfg);

    std::unordered_map<uint64_t, size_t> addr_to_idx;
    addr_to_idx.reserve(block.nodes.size());
    for (size_t i = 0; i < block.nodes.size(); ++i) {
        addr_to_idx[block.nodes[i].inst.address] = i;
    }

    std::vector<Label> inst_labels(block.nodes.size());
    std::vector<uint64_t> call_return_rips;
    for (const auto& n : block.nodes) {
        if (n.inst.op == InstOp::Call) {
            const uint64_t ret_rip = is_32bit
                                         ? ((n.inst.address + n.inst.length) & 0xFFFFFFFFULL)
                                         : (n.inst.address + n.inst.length);
            if (addr_to_idx.contains(ret_rip)) call_return_rips.push_back(ret_rip);
        }
    }

    Arm64Emitter e;
    if (is_32bit) {
        e.ldr_uoff(8, A64Reg::X26, kCpu, static_cast<uint32_t>(kOffsetG32Base));
    }

    // Region entry dispatcher: match CPUState::rip if non-entry restart is needed (entry_rip fast-paths straight to node 0)
    Label skip_dispatch;
    e.ldr_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
    e.mov_imm64(kScratch1, is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip);
    e.cmp_reg(true, kScratch0, kScratch1);
    e.b_cond(A64Cond::EQ, inst_labels[0]);
    for (size_t i = 1; i < block.nodes.size(); ++i) {
        e.mov_imm64(kScratch1, block.nodes[i].inst.address);
        e.cmp_reg(true, kScratch0, kScratch1);
        e.b_cond(A64Cond::EQ, inst_labels[i]);
    }
    // RIP outside compiled region -> return immediately
    e.ret();

    std::vector<PcMapEntry> pc_map;
    pc_map.reserve(block.nodes.size());

    for (size_t idx = 0; idx < block.nodes.size(); ++idx) {
        const IRNode& node = block.nodes[idx];
        const DecodedInst& inst = node.inst;
        const uint8_t w = inst.op_size;
        const uint64_t next_rip = inst.is_32bit
                                      ? ((inst.address + inst.length) & 0xFFFFFFFFULL)
                                      : (inst.address + inst.length);
        e.bind(inst_labels[idx]);
        pc_map.push_back(PcMapEntry{static_cast<uint32_t>(e.size_bytes()), inst.address});

        auto load_op = [&](const Operand& op, A64Reg dst, A64Reg ea_save, bool& has_ea) {
            has_ea = false;
            if (op.kind == OperandKind::Imm) {
                const uint64_t imm = static_cast<uint64_t>(op.imm) & width_mask_u64(op.width_bytes);
                e.mov_imm64(dst, imm);
            } else if (op.kind == OperandKind::Reg) {
                emit_load_gpr(e, dst, op.reg, op.width_bytes, op.high_byte);
            } else if (op.kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, op.mem, ea_save, kScratch4, kScratch5);
                if (inst.is_32bit && op.mem.seg == SegOverride::None && is_elided_order(node.load_order)) {
                    e.ldr_uxtw(op.width_bytes, dst, A64Reg::X26, ea_save);
                    emit_host_ea_after_compute(e, inst, op.mem, ea_save);
                } else {
                    emit_host_ea_after_compute(e, inst, op.mem, ea_save);
                    emit_mem_load(e, op.width_bytes, node.load_order, dst, ea_save);
                }
                has_ea = true;
            }
        };

        auto store_op = [&](const Operand& op, A64Reg src, A64Reg cached_ea, bool has_ea) {
            if (op.kind == OperandKind::Reg) {
                emit_store_gpr(e, src, op.reg, op.width_bytes, op.high_byte, kScratch4);
            } else if (op.kind == OperandKind::Mem) {
                if (!has_ea) {
                    emit_compute_ea(e, inst, op.mem, cached_ea, kScratch4, kScratch5);
                    if (inst.is_32bit && op.mem.seg == SegOverride::None && is_elided_order(node.store_order)) {
                        e.str_uxtw(op.width_bytes, src, A64Reg::X26, cached_ea);
                        return;
                    }
                    emit_host_ea_after_compute(e, inst, op.mem, cached_ea);
                }
                emit_mem_store(e, op.width_bytes, node.store_order, src, cached_ea);
            }
        };

        switch (inst.op) {
        case InstOp::Nop:
        case InstOp::Pause:
            break;

        case InstOp::Mfence:
            e.dmb(A64DmbOpt::ISH);
            break;
        case InstOp::Lfence:
            e.dmb(A64DmbOpt::ISHLD);
            break;
        case InstOp::Sfence:
            e.dmb(A64DmbOpt::ISHST);
            break;

        case InstOp::Int3:
            emit_exit_with_rip(e, next_rip, ExitReason::Int3, kScratch0);
            break;
        case InstOp::Syscall:
            emit_exit_with_rip(e, next_rip, ExitReason::Syscall, kScratch0);
            break;
        case InstOp::Ud2:
            emit_exit_with_rip(e, inst.address, ExitReason::Ud2, kScratch0);
            break;

        case InstOp::Mov: {
            if (inst.ops[1].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch0, static_cast<uint64_t>(inst.ops[1].imm) & width_mask_u64(w));
            } else {
                bool dummy = false;
                load_op(inst.ops[1], kScratch0, kScratch2, dummy);
            }
            store_op(inst.ops[0], kScratch0, kScratch2, false);
            break;
        }

        case InstOp::Movzx: {
            bool dummy = false;
            load_op(inst.ops[1], kScratch0, kScratch2, dummy);
            emit_store_gpr(e, kScratch0, inst.ops[0].reg, w, false, kScratch4);
            break;
        }

        case InstOp::Movsx:
        case InstOp::Movsxd: {
            bool dummy = false;
            load_op(inst.ops[1], kScratch0, kScratch2, dummy);
            emit_sign_extend_reg(e, (w == 8), kScratch0, kScratch0, inst.ops[1].width_bytes);
            emit_store_gpr(e, kScratch0, inst.ops[0].reg, w, false, kScratch4);
            break;
        }

        case InstOp::Lea: {
            emit_compute_ea(e, inst, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
            emit_store_gpr(e, kScratch0, inst.ops[0].reg, w, false, kScratch4);
            break;
        }

        case InstOp::CbwCwdeCdqe: {
            emit_load_gpr(e, kScratch0, 0, w / 2, false);
            emit_sign_extend_reg(e, (w == 8), kScratch0, kScratch0, w / 2);
            emit_store_gpr(e, kScratch0, 0, w, false, kScratch4);
            break;
        }

        case InstOp::CwdCdqCqo: {
            emit_load_gpr(e, kScratch0, 0, w, false);
            emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
            e.movz(true, kScratch1, 63);
            e.asrv(true, kScratch0, kScratch0, kScratch1);
            emit_store_gpr(e, kScratch0, static_cast<uint8_t>(X86Reg::RDX), w, false, kScratch4);
            break;
        }

        case InstOp::Push: {
            bool dummy = false;
            if (inst.ops[0].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch0, static_cast<uint64_t>(sign_extend_imm(inst.ops[0].imm, inst.ops[0].width_bytes)));
            } else {
                load_op(inst.ops[0], kScratch0, kScratch2, dummy);
            }
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            e.sub_imm(!inst.is_32bit, kScratch1, kScratch1, w);
            e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            if (inst.is_32bit) {
                if (is_elided_order(node.store_order)) e.str_uxtw(w, kScratch0, A64Reg::X26, kScratch1);
                else {
                    e.add_reg_uxtw(kScratch1, A64Reg::X26, kScratch1);
                    emit_mem_store(e, w, node.store_order, kScratch0, kScratch1);
                }
            } else {
                emit_mem_store(e, w, node.store_order, kScratch0, kScratch1);
            }
            break;
        }

        case InstOp::Pop: {
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            if (inst.is_32bit) {
                e.add_imm(false, kScratch2, kScratch1, w);
                e.str_uoff(8, kScratch2, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
                if (is_elided_order(node.load_order)) e.ldr_uxtw(w, kScratch0, A64Reg::X26, kScratch1);
                else {
                    e.add_reg_uxtw(kScratch1, A64Reg::X26, kScratch1);
                    emit_mem_load(e, w, node.load_order, kScratch0, kScratch1);
                }
            } else {
                emit_mem_load(e, w, node.load_order, kScratch0, kScratch1);
                e.add_imm(true, kScratch1, kScratch1, w);
                e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            }
            store_op(inst.ops[0], kScratch0, kScratch2, false);
            break;
        }

        case InstOp::Pushad: {
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            e.mov_reg(false, kScratch2, kScratch1);  // orig ESP
            static constexpr uint8_t kPushOrder[8] = {0, 1, 2, 3, 4, 5, 6, 7};
            for (uint8_t i = 0; i < 8u; ++i) {
                const uint8_t r = kPushOrder[i];
                if (r == 4u) e.mov_reg(false, kScratch0, kScratch2);
                else emit_load_gpr(e, kScratch0, r, w, false);
                e.sub_imm(false, kScratch1, kScratch1, w);
                e.str_uxtw(w, kScratch0, A64Reg::X26, kScratch1);
            }
            if (!is_elided_order(node.store_order)) e.dmb(A64DmbOpt::ISH);
            e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            break;
        }

        case InstOp::Popad: {
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            static constexpr uint8_t kPopOrder[8] = {7, 6, 5, 255, 3, 2, 1, 0};
            for (uint8_t i = 0; i < 8u; ++i) {
                const uint8_t r = kPopOrder[i];
                if (r != 255u) {
                    e.ldr_uxtw(w, kScratch0, A64Reg::X26, kScratch1);
                    emit_store_gpr(e, kScratch0, r, w, false, kScratch4);
                }
                e.add_imm(false, kScratch1, kScratch1, w);
            }
            if (!is_elided_order(node.load_order)) e.dmb(A64DmbOpt::ISHLD);
            e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            break;
        }

        case InstOp::Cmovcc: {
            emit_eval_cc_to_reg(e, inst.cc, kScratch0, kScratch5, kScratch4, kScratch6);
            Label skip;
            e.cbz(true, kScratch0, skip);
            bool dummy = false;
            load_op(inst.ops[1], kScratch1, kScratch2, dummy);
            emit_store_gpr(e, kScratch1, inst.ops[0].reg, w, false, kScratch4);
            Label done;
            e.b(done);
            e.bind(skip);
            if (w == 4) {
                emit_load_gpr(e, kScratch1, inst.ops[0].reg, 4, false);
                emit_store_gpr(e, kScratch1, inst.ops[0].reg, 4, false, kScratch4);
            }
            e.bind(done);
            break;
        }

        case InstOp::Setcc: {
            emit_eval_cc_to_reg(e, inst.cc, kScratch0, kScratch5, kScratch4, kScratch6);
            store_op(inst.ops[0], kScratch0, kScratch2, false);
            break;
        }

        case InstOp::Add:
        case InstOp::Adc:
        case InstOp::Sub:
        case InstOp::Sbb:
        case InstOp::Cmp: {
            const bool is_sub = (inst.op == InstOp::Sub || inst.op == InstOp::Sbb || inst.op == InstOp::Cmp);
            const bool uses_carry = (inst.op == InstOp::Adc || inst.op == InstOp::Sbb);

            // Fast atomic LOCK ADD/SUB on memory via FEAT_LSE
            if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem &&
                (inst.op == InstOp::Add || inst.op == InstOp::Sub)) {
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch2, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                    e.mov_imm64(kScratch1, sext);
                } else {
                    bool d = false;
                    load_op(inst.ops[1], kScratch1, kScratch4, d);
                }
                if (is_sub) e.sub_reg(true, kScratch1, A64Reg::XZR_SP, kScratch1);
                e.ldaddal(w, kScratch1, kScratch0, kScratch2);
                // kScratch0 holds pre-op mem value (`lhs`); reconstruct `res` for flags if live
                if (node.flags_live) {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1);
                    if (w < 8) {
                        e.mov_imm64(kScratch4, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch4);
                    }
                    if (is_sub) e.sub_reg(true, kScratch1, A64Reg::XZR_SP, kScratch1);
                    // Derive CF & OF carefully using standard 64-bit math
                    if (w == 8) {
                        if (!is_sub) e.add_reg(true, kScratch4, kScratch0, kScratch1, true);
                        else e.sub_reg(true, kScratch4, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, is_sub ? A64Cond::CC : A64Cond::CS);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        if (!is_sub) {
                            e.add_reg(true, kScratch4, kScratch0, kScratch1);
                            e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                            e.lsrv(true, kScratch6, kScratch4, kScratch5);
                            e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                            e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                            e.and_reg(true, kScratch7, kScratch4, kScratch5);
                        } else {
                            e.cmp_reg(true, kScratch0, kScratch1);
                            e.cset(true, kScratch6, A64Cond::CC);
                            e.eor_reg(true, kScratch4, kScratch0, kScratch1);
                            e.eor_reg(true, kScratch5, kScratch0, kScratch3);
                            e.and_reg(true, kScratch7, kScratch4, kScratch5);
                        }
                        e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                        e.lsrv(true, kScratch7, kScratch7, kScratch5);
                    }
                    emit_arith_flags(e, w, is_sub, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
                break;
            }

            bool has_ea = false;
            load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (inst.ops[1].kind == OperandKind::Imm) {
                const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                e.mov_imm64(kScratch1, sext);
            } else {
                bool d = false;
                load_op(inst.ops[1], kScratch1, kScratch3, d);
            }

            if (uses_carry) {
                e.ldr_uoff(8, kScratch4, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.movz(true, kScratch5, 1);
                e.and_reg(true, kScratch4, kScratch4, kScratch5);  // kScratch4 = cin (0 or 1)
            } else {
                e.movz(true, kScratch4, 0);
            }

            if (w == 8) {
                if (uses_carry) {
                    if (!is_sub) {
                        e.cmp_imm(false, kScratch4, 1);  // ARM C = (cin == 1)
                        e.adc_reg(true, kScratch3, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CS);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.movz(true, kScratch5, 1);
                        e.eor_reg(true, kScratch4, kScratch4, kScratch5);
                        e.cmp_imm(false, kScratch4, 1);  // ARM C = (cin == 0)
                        e.sbc_reg(true, kScratch3, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.cset(true, kScratch7, A64Cond::VS);
                    }
                } else {
                    if (!is_sub) {
                        e.add_reg(true, kScratch3, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CS);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.sub_reg(true, kScratch3, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.cset(true, kScratch7, A64Cond::VS);
                    }
                }
            } else {
                if (!is_sub) {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1);
                    if (uses_carry) e.add_reg(true, kScratch3, kScratch3, kScratch4);
                    e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                    e.lsrv(true, kScratch6, kScratch3, kScratch5);  // CF bit
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch3, kScratch3, kScratch5);
                    e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                    e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                    e.and_reg(true, kScratch7, kScratch4, kScratch5);
                } else {
                    e.add_reg(true, kScratch5, kScratch1, kScratch4);  // rhs + cin
                    e.sub_reg(true, kScratch3, kScratch0, kScratch5);
                    e.cmp_reg(true, kScratch0, kScratch5);
                    e.cset(true, kScratch6, A64Cond::CC);  // CF = (lhs < rhs + cin)
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch3, kScratch3, kScratch5);
                    e.eor_reg(true, kScratch4, kScratch0, kScratch1);
                    e.eor_reg(true, kScratch5, kScratch0, kScratch3);
                    e.and_reg(true, kScratch7, kScratch4, kScratch5);
                }
                e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                e.lsrv(true, kScratch7, kScratch7, kScratch5);
            }

            if (inst.op != InstOp::Cmp) {
                store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
            }
            if (node.flags_live) {
                emit_arith_flags(e, w, is_sub, false, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::And:
        case InstOp::Or:
        case InstOp::Xor:
        case InstOp::Test: {
            bool has_ea = false;
            load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (inst.ops[1].kind == OperandKind::Imm) {
                const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                e.mov_imm64(kScratch1, sext);
            } else {
                bool d = false;
                load_op(inst.ops[1], kScratch1, kScratch3, d);
            }
            if (inst.op == InstOp::And || inst.op == InstOp::Test) {
                e.and_reg(true, kScratch3, kScratch0, kScratch1);
            } else if (inst.op == InstOp::Or) {
                e.orr_reg(true, kScratch3, kScratch0, kScratch1);
            } else {
                e.eor_reg(true, kScratch3, kScratch0, kScratch1);
            }
            if (inst.op != InstOp::Test) {
                store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
            }
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.mov_imm64(kScratch4, ~rflags::ARITH_MASK);
                e.and_reg(true, kScratch5, kScratch5, kScratch4);
                emit_szp_into_rflags(e, w, kScratch3, kScratch5, kScratch4, kScratch6);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Inc:
        case InstOp::Dec: {
            const bool is_sub = (inst.op == InstOp::Dec);
            bool has_ea = false;
            load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            e.movz(true, kScratch1, 1);
            if (w == 8) {
                if (!is_sub) e.add_reg(true, kScratch3, kScratch0, kScratch1, true);
                else e.sub_reg(true, kScratch3, kScratch0, kScratch1, true);
                e.cset(true, kScratch7, A64Cond::VS);
            } else {
                if (!is_sub) e.add_reg(true, kScratch3, kScratch0, kScratch1);
                else e.sub_reg(true, kScratch3, kScratch0, kScratch1);
                e.mov_imm64(kScratch5, width_mask_u64(w));
                e.and_reg(true, kScratch3, kScratch3, kScratch5);
                if (!is_sub) {
                    e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                    e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                } else {
                    e.eor_reg(true, kScratch4, kScratch0, kScratch1);
                    e.eor_reg(true, kScratch5, kScratch0, kScratch3);
                }
                e.and_reg(true, kScratch7, kScratch4, kScratch5);
                e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                e.lsrv(true, kScratch7, kScratch7, kScratch5);
            }
            store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
            if (node.flags_live) {
                e.movz(true, kScratch6, 0);
                emit_arith_flags(e, w, is_sub, true, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::Not: {
            bool has_ea = false;
            load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            e.mvn_reg(true, kScratch0, kScratch0);
            if (w < 8) {
                e.mov_imm64(kScratch4, width_mask_u64(w));
                e.and_reg(true, kScratch0, kScratch0, kScratch4);
            }
            store_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            break;
        }

        case InstOp::Neg: {
            bool has_ea = false;
            load_op(inst.ops[0], kScratch1, kScratch2, has_ea);
            e.movz(true, kScratch0, 0);
            if (w == 8) {
                e.sub_reg(true, kScratch3, kScratch0, kScratch1, true);
                e.cset(true, kScratch6, A64Cond::CC);
                e.cset(true, kScratch7, A64Cond::VS);
            } else {
                e.sub_reg(true, kScratch3, kScratch0, kScratch1);
                e.mov_imm64(kScratch5, width_mask_u64(w));
                e.and_reg(true, kScratch3, kScratch3, kScratch5);
                e.cmp_imm(true, kScratch1, 0);
                e.cset(true, kScratch6, A64Cond::NE);
                e.and_reg(true, kScratch7, kScratch1, kScratch3);
                e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                e.lsrv(true, kScratch7, kScratch7, kScratch5);
            }
            store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
            if (node.flags_live) {
                emit_arith_flags(e, w, true, false, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::Mul: {
            bool dummy = false;
            load_op(inst.ops[0], kScratch1, kScratch2, dummy);
            emit_load_gpr(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, false);
            if (w == 8) {
                e.mul(true, kScratch3, kScratch0, kScratch1);
                e.umulh(kScratch4, kScratch0, kScratch1);
                emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 8, false, kScratch5);
                emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 8, false, kScratch5);
                if (node.flags_live) {
                    e.cmp_imm(true, kScratch4, 0);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            } else {
                e.mul(true, kScratch3, kScratch0, kScratch1);
                e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                e.lsrv(true, kScratch4, kScratch3, kScratch5);
                if (w == 1) {
                    emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 2, false, kScratch5);
                } else {
                    emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), w, false, kScratch5);
                    emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), w, false, kScratch5);
                }
                if (node.flags_live) {
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch4, kScratch4, kScratch5);
                    e.cmp_imm(true, kScratch4, 0);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            }
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.bfi(true, kScratch5, kScratch6, 0, 1);
                e.bfi(true, kScratch5, kScratch6, 11, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Imul: {
            if (inst.op_count == 1) {
                bool dummy = false;
                load_op(inst.ops[0], kScratch1, kScratch2, dummy);
                emit_load_gpr(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, false);
                emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
                emit_sign_extend_reg(e, true, kScratch1, kScratch1, w);
                if (w == 8) {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.smulh(kScratch4, kScratch0, kScratch1);
                    emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 8, false, kScratch5);
                    emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 8, false, kScratch5);
                    e.movz(true, kScratch5, 63);
                    e.asrv(true, kScratch5, kScratch3, kScratch5);
                    e.cmp_reg(true, kScratch4, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                } else {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                    e.asrv(true, kScratch4, kScratch3, kScratch5);
                    if (w == 1) {
                        emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 2, false, kScratch5);
                    } else {
                        emit_store_gpr(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), w, false, kScratch5);
                        emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), w, false, kScratch5);
                    }
                    emit_sign_extend_reg(e, true, kScratch5, kScratch3, w);
                    e.cmp_reg(true, kScratch3, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            } else {
                bool dummy = false;
                const Operand& src1 = (inst.op_count == 2) ? inst.ops[0] : inst.ops[1];
                const Operand& src2 = (inst.op_count == 2) ? inst.ops[1] : inst.ops[2];
                load_op(src1, kScratch0, kScratch2, dummy);
                if (src2.kind == OperandKind::Imm) {
                    e.mov_imm64(kScratch1, static_cast<uint64_t>(sign_extend_imm(src2.imm, src2.width_bytes)));
                } else {
                    load_op(src2, kScratch1, kScratch3, dummy);
                }
                emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
                emit_sign_extend_reg(e, true, kScratch1, kScratch1, w);
                if (w == 8) {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.smulh(kScratch4, kScratch0, kScratch1);
                    emit_store_gpr(e, kScratch3, inst.ops[0].reg, 8, false, kScratch5);
                    e.movz(true, kScratch5, 63);
                    e.asrv(true, kScratch5, kScratch3, kScratch5);
                    e.cmp_reg(true, kScratch4, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                } else {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    emit_store_gpr(e, kScratch3, inst.ops[0].reg, w, false, kScratch5);
                    emit_sign_extend_reg(e, true, kScratch5, kScratch3, w);
                    e.cmp_reg(true, kScratch3, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            }
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.bfi(true, kScratch5, kScratch6, 0, 1);
                e.bfi(true, kScratch5, kScratch6, 11, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Shl:
        case InstOp::Shr:
        case InstOp::Sar:
        case InstOp::Rol:
        case InstOp::Ror: {
            bool has_ea = false;
            load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (inst.ops[1].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch1, static_cast<uint64_t>(inst.ops[1].imm) & (w == 8 ? 63u : 31u));
            } else {
                emit_load_gpr(e, kScratch1, static_cast<uint8_t>(X86Reg::RCX), 1, false);
                e.movz(true, kScratch4, w == 8 ? 63u : 31u);
                e.and_reg(true, kScratch1, kScratch1, kScratch4);
            }

            Label skip_cnt0, done_shift;
            e.cbnz(true, kScratch1, skip_cnt0);
            store_op(inst.ops[0], kScratch0, kScratch2, has_ea);
            e.b(done_shift);
            e.bind(skip_cnt0);

            const unsigned bits = w * 8u;
            if (inst.op == InstOp::Shl || inst.op == InstOp::Shr || inst.op == InstOp::Sar) {
                // kScratch3 = res, kScratch6 = new_cf, kScratch7 = new_of
                if (inst.op == InstOp::Shl) {
                    if (w == 8) {
                        e.lslv(true, kScratch3, kScratch0, kScratch1);
                        e.movz(true, kScratch4, 64);
                        e.sub_reg(true, kScratch4, kScratch4, kScratch1);
                        e.lsrv(true, kScratch6, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                    } else {
                        Label gt_bits, cf_done;
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits));
                        e.cmp_reg(true, kScratch1, kScratch4);
                        e.b_cond(A64Cond::GT, gt_bits);
                        e.lslv(true, kScratch3, kScratch0, kScratch1);
                        e.sub_reg(true, kScratch4, kScratch4, kScratch1);
                        e.lsrv(true, kScratch6, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                        e.mov_imm64(kScratch4, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch4);
                        e.b(cf_done);
                        e.bind(gt_bits);
                        e.movz(true, kScratch3, 0);
                        e.movz(true, kScratch6, 0);
                        e.bind(cf_done);
                    }
                    // OF for cnt==1: MSB(res) ^ CF
                    e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                    e.lsrv(true, kScratch7, kScratch3, kScratch4);
                    e.eor_reg(true, kScratch7, kScratch7, kScratch6);
                    e.movz(true, kScratch4, 1);
                    e.and_reg(true, kScratch7, kScratch7, kScratch4);
                } else if (inst.op == InstOp::Shr) {
                    if (w == 8) {
                        e.lsrv(true, kScratch3, kScratch0, kScratch1);
                        e.sub_imm(true, kScratch4, kScratch1, 1);
                        e.lsrv(true, kScratch6, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                    } else {
                        Label gt_bits, cf_done;
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits));
                        e.cmp_reg(true, kScratch1, kScratch4);
                        e.b_cond(A64Cond::GT, gt_bits);
                        e.lsrv(true, kScratch3, kScratch0, kScratch1);
                        e.sub_imm(true, kScratch4, kScratch1, 1);
                        e.lsrv(true, kScratch6, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                        e.b(cf_done);
                        e.bind(gt_bits);
                        e.movz(true, kScratch3, 0);
                        e.movz(true, kScratch6, 0);
                        e.bind(cf_done);
                    }
                    // OF for cnt==1: MSB(lhs)
                    e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                    e.lsrv(true, kScratch7, kScratch0, kScratch4);
                    e.movz(true, kScratch4, 1);
                    e.and_reg(true, kScratch7, kScratch7, kScratch4);
                } else {
                    emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
                    if (w == 8) {
                        e.asrv(true, kScratch3, kScratch0, kScratch1);
                        e.sub_imm(true, kScratch4, kScratch1, 1);
                        e.asrv(true, kScratch6, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                    } else {
                        Label clamp_sar, sar_done;
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits));
                        e.cmp_reg(true, kScratch1, kScratch4);
                        e.b_cond(A64Cond::GE, clamp_sar);
                        e.asrv(true, kScratch3, kScratch0, kScratch1);
                        e.sub_imm(true, kScratch4, kScratch1, 1);
                        e.asrv(true, kScratch6, kScratch0, kScratch4);
                        e.b(sar_done);
                        e.bind(clamp_sar);
                        e.movz(true, kScratch4, 63);
                        e.asrv(true, kScratch3, kScratch0, kScratch4);
                        e.mov_reg(true, kScratch6, kScratch3);
                        e.bind(sar_done);
                        e.mov_imm64(kScratch4, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch6, kScratch4);
                    }
                    e.movz(true, kScratch7, 0);
                }
                store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
                if (node.flags_live) {
                    e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                    e.bfi(true, kScratch5, kScratch6, 0, 1);
                    Label skip_of;
                    e.cmp_imm(true, kScratch1, 1);
                    e.b_cond(A64Cond::NE, skip_of);
                    e.bfi(true, kScratch5, kScratch7, 11, 1);
                    e.bind(skip_of);
                    emit_szp_into_rflags(e, w, kScratch3, kScratch5, kScratch4, kScratch6);
                    e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                }
            } else {
                // ROL / ROR (w == 4 or 8 natively; 1 or 2 via mod(bits))
                if (w == 4 || w == 8) {
                    const bool is64 = (w == 8);
                    if (inst.op == InstOp::Rol) {
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits));
                        e.sub_reg(true, kScratch4, kScratch4, kScratch1);
                        e.rorv(is64, kScratch3, kScratch0, kScratch4);
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch3, kScratch4);
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                        e.lsrv(true, kScratch7, kScratch3, kScratch4);
                        e.eor_reg(true, kScratch7, kScratch7, kScratch6);
                    } else {
                        e.rorv(is64, kScratch3, kScratch0, kScratch1);
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                        e.lsrv(true, kScratch6, kScratch3, kScratch4);
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 2u));
                        e.lsrv(true, kScratch7, kScratch3, kScratch4);
                        e.eor_reg(true, kScratch7, kScratch7, kScratch6);
                    }
                } else {
                    // 8 or 16-bit rotate: r = cnt & (bits - 1)
                    e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                    e.and_reg(true, kScratch4, kScratch1, kScratch4);
                    Label zero_r, rot_done;
                    e.cbnz(true, kScratch4, zero_r);
                    e.mov_reg(true, kScratch3, kScratch0);
                    e.b(rot_done);
                    e.bind(zero_r);
                    e.movz(true, kScratch5, static_cast<uint16_t>(bits));
                    e.sub_reg(true, kScratch5, kScratch5, kScratch4);
                    if (inst.op == InstOp::Rol) {
                        e.lslv(true, kScratch3, kScratch0, kScratch4);
                        e.lsrv(true, kScratch6, kScratch0, kScratch5);
                    } else {
                        e.lsrv(true, kScratch3, kScratch0, kScratch4);
                        e.lslv(true, kScratch6, kScratch0, kScratch5);
                    }
                    e.orr_reg(true, kScratch3, kScratch3, kScratch6);
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch3, kScratch3, kScratch5);
                    e.bind(rot_done);
                    if (inst.op == InstOp::Rol) {
                        e.movz(true, kScratch4, 1);
                        e.and_reg(true, kScratch6, kScratch3, kScratch4);
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                        e.lsrv(true, kScratch7, kScratch3, kScratch4);
                        e.eor_reg(true, kScratch7, kScratch7, kScratch6);
                    } else {
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                        e.lsrv(true, kScratch6, kScratch3, kScratch4);
                        e.movz(true, kScratch4, static_cast<uint16_t>(bits - 2u));
                        e.lsrv(true, kScratch7, kScratch3, kScratch4);
                        e.eor_reg(true, kScratch7, kScratch7, kScratch6);
                    }
                }
                store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
                if (node.flags_live) {
                    e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                    e.bfi(true, kScratch5, kScratch6, 0, 1);
                    Label skip_of;
                    e.cmp_imm(true, kScratch1, 1);
                    e.b_cond(A64Cond::NE, skip_of);
                    e.bfi(true, kScratch5, kScratch7, 11, 1);
                    e.bind(skip_of);
                    e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                }
            }
            e.bind(done_shift);
            break;
        }

        case InstOp::Bswap: {
            emit_load_gpr(e, kScratch0, inst.ops[0].reg, w, false);
            if (w == 4) e.rev32(kScratch0, kScratch0);
            else e.rev64(kScratch0, kScratch0);
            emit_store_gpr(e, kScratch0, inst.ops[0].reg, w, false, kScratch4);
            break;
        }

        case InstOp::Bsf:
        case InstOp::Bsr:
        case InstOp::Tzcnt:
        case InstOp::Lzcnt: {
            bool dummy = false;
            load_op(inst.ops[1], kScratch0, kScratch2, dummy);
            const bool is_zero_flag_only = (inst.op == InstOp::Bsf || inst.op == InstOp::Bsr);
            const bool is_tz = (inst.op == InstOp::Bsf || inst.op == InstOp::Tzcnt);
            Label non_zero, done_bit;
            e.cbnz(true, kScratch0, non_zero);
            if (is_zero_flag_only) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.movz(true, kScratch4, 1);
                e.bfi(true, kScratch5, kScratch4, 6, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            } else {
                e.movz(true, kScratch3, static_cast<uint16_t>(w * 8u));
                emit_store_gpr(e, kScratch3, inst.ops[0].reg, w, false, kScratch4);
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.movz(true, kScratch4, 1);
                e.bfi(true, kScratch5, kScratch4, 0, 1);  // CF = 1
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 6, 1);  // ZF = 0 (result = bits != 0)
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            e.b(done_bit);
            e.bind(non_zero);
            if (is_tz) {
                e.rbit(true, kScratch1, kScratch0);
                e.clz(true, kScratch3, kScratch1);
            } else if (inst.op == InstOp::Bsr) {
                e.clz(true, kScratch3, kScratch0);
                e.movz(true, kScratch4, 63);
                e.sub_reg(true, kScratch3, kScratch4, kScratch3);
            } else {
                e.clz(true, kScratch3, kScratch0);
                if (w < 8) {
                    e.movz(true, kScratch4, static_cast<uint16_t>(64u - w * 8u));
                    e.sub_reg(true, kScratch3, kScratch3, kScratch4);
                }
            }
            emit_store_gpr(e, kScratch3, inst.ops[0].reg, w, false, kScratch4);
            e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            if (is_zero_flag_only) {
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 6, 1);  // ZF = 0
            } else {
                e.cmp_imm(true, kScratch3, 0);
                e.cset(true, kScratch4, A64Cond::EQ);
                e.bfi(true, kScratch5, kScratch4, 6, 1);  // ZF = (res == 0)
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 0, 1);  // CF = 0
            }
            e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            e.bind(done_bit);
            break;
        }

        case InstOp::Popcnt: {
            bool dummy = false;
            load_op(inst.ops[1], kScratch0, kScratch2, dummy);
            e.fmov_x_to_d(0, kScratch0);
            e.cnt_v_8b(0, 0);
            e.addv_b_8b(0, 0);
            e.fmov_d_to_x(kScratch3, 0);
            e.ubfm_byte(kScratch3, kScratch3, 0, 8);
            emit_store_gpr(e, kScratch3, inst.ops[0].reg, w, false, kScratch4);
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.mov_imm64(kScratch4, ~rflags::ARITH_MASK);
                e.and_reg(true, kScratch5, kScratch5, kScratch4);
                e.cmp_imm(true, kScratch0, 0);
                e.cset(true, kScratch4, A64Cond::EQ);
                e.bfi(true, kScratch5, kScratch4, 6, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Bt:
        case InstOp::Bts:
        case InstOp::Btr:
        case InstOp::Btc: {
            const uint8_t bits = static_cast<uint8_t>(w * 8u);
            if (inst.ops[0].kind == OperandKind::Reg) {
                bool d = false;
                load_op(inst.ops[0], kScratch0, kScratch2, d);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint8_t bidx = static_cast<uint8_t>(inst.ops[1].imm) & (bits - 1u);
                    e.mov_imm64(kScratch1, 1ULL << bidx);
                } else {
                    load_op(inst.ops[1], kScratch1, kScratch3, d);
                    e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                    e.and_reg(true, kScratch1, kScratch1, kScratch4);
                    e.movz(true, kScratch4, 1);
                    e.lslv(true, kScratch1, kScratch4, kScratch1);
                }
                e.and_reg(true, kScratch4, kScratch0, kScratch1);
                e.cmp_imm(true, kScratch4, 0);
                e.cset(true, kScratch6, A64Cond::NE);
                if (inst.op != InstOp::Bt) {
                    if (inst.op == InstOp::Bts) e.orr_reg(true, kScratch0, kScratch0, kScratch1);
                    else if (inst.op == InstOp::Btr) {
                        e.mvn_reg(true, kScratch4, kScratch1);
                        e.and_reg(true, kScratch0, kScratch0, kScratch4);
                    } else {
                        e.eor_reg(true, kScratch0, kScratch0, kScratch1);
                    }
                    store_op(inst.ops[0], kScratch0, kScratch2, false);
                }
                if (node.flags_live) {
                    e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                    e.bfi(true, kScratch5, kScratch6, 0, 1);
                    e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                }
            } else {
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch2, kScratch4, kScratch5);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint8_t bidx = static_cast<uint8_t>(inst.ops[1].imm) & (bits - 1u);
                    const uint32_t byte_off = bidx >> 3u;
                    if (byte_off != 0u) e.add_imm(true, kScratch2, kScratch2, static_cast<uint16_t>(byte_off));
                    e.movz(true, kScratch1, static_cast<uint16_t>(1u << (bidx & 7u)));
                } else {
                    bool d = false;
                    load_op(inst.ops[1], kScratch3, kScratch4, d);
                    emit_sign_extend_reg(e, true, kScratch3, kScratch3, w);
                    e.movz(true, kScratch4, 3);
                    e.asrv(true, kScratch4, kScratch3, kScratch4);  // signed byte offset = sbit >> 3
                    e.add_reg(true, kScratch2, kScratch2, kScratch4);
                    e.movz(true, kScratch4, 7);
                    e.and_reg(true, kScratch3, kScratch3, kScratch4);
                    e.movz(true, kScratch4, 1);
                    e.lslv(true, kScratch1, kScratch4, kScratch3);
                }
                if (inst.is_32bit && inst.ops[0].mem.seg == SegOverride::None) {
                    e.mov_reg(false, kScratch2, kScratch2);
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, kScratch2);
                }
                if (inst.op == InstOp::Bt) {
                    emit_mem_load(e, 1, node.load_order, kScratch0, kScratch2);
                } else if (inst.op == InstOp::Bts) {
                    e.ldsetal(1, kScratch1, kScratch0, kScratch2);
                } else if (inst.op == InstOp::Btr) {
                    e.ldclral(1, kScratch1, kScratch0, kScratch2);
                } else {
                    e.ldeoral(1, kScratch1, kScratch0, kScratch2);
                }
                if (node.flags_live) {
                    e.and_reg(true, kScratch4, kScratch0, kScratch1);
                    e.cmp_imm(true, kScratch4, 0);
                    e.cset(true, kScratch6, A64Cond::NE);
                    e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                    e.bfi(true, kScratch5, kScratch6, 0, 1);
                    e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                }
            }
            break;
        }

        case InstOp::Xchg: {
            bool dummy = false;
            if (inst.ops[0].kind == OperandKind::Mem) {
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch2, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                load_op(inst.ops[1], kScratch1, kScratch4, dummy);
                e.swpal(w, kScratch1, kScratch0, kScratch2);
                store_op(inst.ops[1], kScratch0, kScratch4, false);
            } else {
                load_op(inst.ops[0], kScratch0, kScratch2, dummy);
                load_op(inst.ops[1], kScratch1, kScratch3, dummy);
                store_op(inst.ops[0], kScratch1, kScratch2, false);
                store_op(inst.ops[1], kScratch0, kScratch3, false);
            }
            break;
        }

        case InstOp::Xadd: {
            bool has_ea = false;
            load_op(inst.ops[1], kScratch1, kScratch3, has_ea);
            if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem) {
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch2, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                e.ldaddal(w, kScratch1, kScratch0, kScratch2);
                store_op(inst.ops[1], kScratch0, kScratch4, false);
                if (node.flags_live) {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1);
                    if (w < 8) {
                        e.mov_imm64(kScratch4, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch4);
                    }
                    if (w == 8) {
                        e.add_reg(true, kScratch4, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CS);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.add_reg(true, kScratch4, kScratch0, kScratch1);
                        e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                        e.lsrv(true, kScratch6, kScratch4, kScratch5);
                        e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                        e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                        e.and_reg(true, kScratch7, kScratch4, kScratch5);
                        e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                        e.lsrv(true, kScratch7, kScratch7, kScratch5);
                    }
                    emit_arith_flags(e, w, false, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            } else {
                load_op(inst.ops[0], kScratch0, kScratch2, has_ea);
                if (w == 8) {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1, true);
                    e.cset(true, kScratch6, A64Cond::CS);
                    e.cset(true, kScratch7, A64Cond::VS);
                } else {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1);
                    e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                    e.lsrv(true, kScratch6, kScratch3, kScratch5);
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch3, kScratch3, kScratch5);
                    e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                    e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                    e.and_reg(true, kScratch7, kScratch4, kScratch5);
                    e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                    e.lsrv(true, kScratch7, kScratch7, kScratch5);
                }
                store_op(inst.ops[0], kScratch3, kScratch2, has_ea);
                store_op(inst.ops[1], kScratch0, kScratch4, false);
                if (node.flags_live) {
                    emit_arith_flags(e, w, false, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            }
            break;
        }

        case InstOp::Cmpxchg: {
            emit_load_gpr(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte);
            bool dummy = false;
            load_op(inst.ops[1], kScratch1, kScratch3, dummy);
            if (inst.ops[0].kind == OperandKind::Mem) {
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch2, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                e.mov_reg(true, kScratch4, kScratch0);  // Save expected copy
                e.casal(w, kScratch4, kScratch1, kScratch2);  // kScratch4 <- old mem value
                // Mask kScratch4 to width w
                if (w < 8) {
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch4, kScratch4, kScratch5);
                }
                // Compute CMP(acc, old_mem) for flags and mismatch writeback
                Label cas_ok;
                e.cmp_reg(true, kScratch0, kScratch4);
                e.b_cond(A64Cond::EQ, cas_ok);
                emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte, kScratch5);
                e.bind(cas_ok);
                if (node.flags_live) {
                    if (w == 8) {
                        e.sub_reg(true, kScratch3, kScratch4, kScratch0, true);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.sub_reg(true, kScratch3, kScratch4, kScratch0);
                        e.cmp_reg(true, kScratch4, kScratch0);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.mov_imm64(kScratch5, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch5);
                        e.eor_reg(true, kScratch5, kScratch4, kScratch0);
                        e.eor_reg(true, kScratch7, kScratch4, kScratch3);
                        e.and_reg(true, kScratch7, kScratch5, kScratch7);
                        e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                        e.lsrv(true, kScratch7, kScratch7, kScratch5);
                    }
                    e.mov_reg(true, kScratch1, kScratch4);
                    emit_arith_flags(e, w, true, false, kScratch3, kScratch1, kScratch0,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            } else {
                bool d2 = false;
                load_op(inst.ops[0], kScratch4, kScratch2, d2);
                Label match_reg, done_reg;
                e.cmp_reg(true, kScratch0, kScratch4);
                e.b_cond(A64Cond::EQ, match_reg);
                emit_store_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte, kScratch5);
                e.b(done_reg);
                e.bind(match_reg);
                store_op(inst.ops[0], kScratch1, kScratch2, false);
                e.bind(done_reg);
                if (node.flags_live) {
                    if (w == 8) {
                        e.sub_reg(true, kScratch3, kScratch4, kScratch0, true);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.sub_reg(true, kScratch3, kScratch4, kScratch0);
                        e.cmp_reg(true, kScratch4, kScratch0);
                        e.cset(true, kScratch6, A64Cond::CC);
                        e.mov_imm64(kScratch5, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch5);
                        e.eor_reg(true, kScratch5, kScratch4, kScratch0);
                        e.eor_reg(true, kScratch7, kScratch4, kScratch3);
                        e.and_reg(true, kScratch7, kScratch5, kScratch7);
                        e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u - 1u));
                        e.lsrv(true, kScratch7, kScratch7, kScratch5);
                    }
                    e.mov_reg(true, kScratch1, kScratch4);
                    emit_arith_flags(e, w, true, false, kScratch3, kScratch1, kScratch0,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            }
            break;
        }

        case InstOp::Cmpxchg8b: {
            emit_compute_ea(e, inst, inst.ops[0].mem, kScratch0, kScratch4, kScratch5);
            emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch0);
            emit_load_gpr(e, kScratch1, static_cast<uint8_t>(X86Reg::RAX), 4, false);
            emit_load_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 4, false);
            e.bfi(true, kScratch1, kScratch4, 32, 32);  // expected
            emit_load_gpr(e, kScratch2, static_cast<uint8_t>(X86Reg::RBX), 4, false);
            emit_load_gpr(e, kScratch4, static_cast<uint8_t>(X86Reg::RCX), 4, false);
            e.bfi(true, kScratch2, kScratch4, 32, 32);  // desired
            e.mov_reg(true, kScratch3, kScratch1);      // saved expected
            e.casal(8, kScratch1, kScratch2, kScratch0);
            Label eq8b, done8b;
            e.cmp_reg(true, kScratch1, kScratch3);
            e.b_cond(A64Cond::EQ, eq8b);
            emit_store_gpr(e, kScratch1, static_cast<uint8_t>(X86Reg::RAX), 4, false, kScratch4);
            e.movz(true, kScratch4, 32);
            e.lsrv(true, kScratch1, kScratch1, kScratch4);
            emit_store_gpr(e, kScratch1, static_cast<uint8_t>(X86Reg::RDX), 4, false, kScratch4);
            e.movz(true, kScratch6, 0);
            e.b(done8b);
            e.bind(eq8b);
            e.movz(true, kScratch6, 1);
            e.bind(done8b);
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.bfi(true, kScratch5, kScratch6, 6, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Cmpxchg16b: {
            // Even pair X10:X11 (expected RAX:RDX), X12:X13 (desired RBX:RCX), X8 (EA)
            emit_compute_ea(e, inst, inst.ops[0].mem, kScratch0, kScratch4, kScratch5);
            emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch0);
            emit_load_gpr(e, A64Reg::X10, static_cast<uint8_t>(X86Reg::RAX), 8, false);
            emit_load_gpr(e, A64Reg::X11, static_cast<uint8_t>(X86Reg::RDX), 8, false);
            emit_load_gpr(e, A64Reg::X12, static_cast<uint8_t>(X86Reg::RBX), 8, false);
            emit_load_gpr(e, A64Reg::X13, static_cast<uint8_t>(X86Reg::RCX), 8, false);
            e.mov_reg(true, kScratch6, A64Reg::X10);
            e.mov_reg(true, kScratch7, A64Reg::X11);
            e.caspal(A64Reg::X10, A64Reg::X12, kScratch0);
            e.eor_reg(true, kScratch1, A64Reg::X10, kScratch6);
            e.eor_reg(true, kScratch6, A64Reg::X11, kScratch7);
            e.orr_reg(true, kScratch1, kScratch1, kScratch6);
            Label eq16b, done16b;
            e.cbz(true, kScratch1, eq16b);
            emit_store_gpr(e, A64Reg::X10, static_cast<uint8_t>(X86Reg::RAX), 8, false, kScratch4);
            emit_store_gpr(e, A64Reg::X11, static_cast<uint8_t>(X86Reg::RDX), 8, false, kScratch4);
            e.movz(true, kScratch6, 0);
            e.b(done16b);
            e.bind(eq16b);
            e.movz(true, kScratch6, 1);
            e.bind(done16b);
            if (node.flags_live) {
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.bfi(true, kScratch5, kScratch6, 6, 1);
                e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            }
            break;
        }

        case InstOp::Jmp: {
            if (inst.ops[0].kind == OperandKind::Imm) {
                const uint64_t tgt = inst.is_32bit
                                         ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                         : (next_rip + static_cast<uint64_t>(inst.ops[0].imm));
                auto it = addr_to_idx.find(tgt);
                if (it != addr_to_idx.end()) {
                    e.b(inst_labels[it->second]);
                } else {
                    emit_exit_with_rip(e, tgt, ExitReason::None, kScratch0);
                }
            } else {
                bool d = false;
                load_op(inst.ops[0], kScratch0, kScratch2, d);
                if (inst.is_32bit) e.mov_reg(false, kScratch0, kScratch0);
                e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
                e.movz(false, kScratch2, static_cast<uint16_t>(ExitReason::None));
                e.str_uoff(4, kScratch2, kCpu, static_cast<uint32_t>(kOffsetExitReason));
                e.ret();
            }
            break;
        }

        case InstOp::Jcc: {
            const uint64_t tgt = inst.is_32bit
                                     ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                     : (next_rip + static_cast<uint64_t>(inst.ops[0].imm));
            emit_eval_cc_to_reg(e, inst.cc, kScratch0, kScratch5, kScratch4, kScratch6);
            auto it = addr_to_idx.find(tgt);
            if (it != addr_to_idx.end()) {
                e.cbnz(true, kScratch0, inst_labels[it->second]);
            } else {
                Label not_taken;
                e.cbz(true, kScratch0, not_taken);
                emit_exit_with_rip(e, tgt, ExitReason::None, kScratch1);
                e.bind(not_taken);
            }
            break;
        }

        case InstOp::Call: {
            const uint8_t ptr_w = inst.is_32bit ? 4 : 8;
            if (inst.ops[0].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch1, next_rip);
                e.ldr_uoff(8, kScratch2, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
                e.sub_imm(!inst.is_32bit, kScratch2, kScratch2, ptr_w);
                e.str_uoff(8, kScratch2, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
                if (inst.is_32bit) {
                    if (is_elided_order(node.store_order)) e.str_uxtw(4, kScratch1, A64Reg::X26, kScratch2);
                    else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, kScratch2);
                        emit_mem_store(e, 4, node.store_order, kScratch1, kScratch2);
                    }
                } else {
                    emit_mem_store(e, 8, node.store_order, kScratch1, kScratch2);
                }
                const uint64_t tgt = inst.is_32bit
                                         ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                         : (next_rip + static_cast<uint64_t>(inst.ops[0].imm));
                auto it = addr_to_idx.find(tgt);
                if (it != addr_to_idx.end()) {
                    e.b(inst_labels[it->second]);
                } else {
                    emit_exit_with_rip(e, tgt, ExitReason::None, kScratch0);
                }
            } else {
                // Evaluate target BEFORE decrementing RSP/ESP
                bool d = false;
                load_op(inst.ops[0], kScratch0, kScratch2, d);
                if (inst.is_32bit) e.mov_reg(false, kScratch0, kScratch0);
                e.mov_imm64(kScratch1, next_rip);
                e.ldr_uoff(8, kScratch2, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
                e.sub_imm(!inst.is_32bit, kScratch2, kScratch2, ptr_w);
                e.str_uoff(8, kScratch2, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
                if (inst.is_32bit) {
                    if (is_elided_order(node.store_order)) e.str_uxtw(4, kScratch1, A64Reg::X26, kScratch2);
                    else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, kScratch2);
                        emit_mem_store(e, 4, node.store_order, kScratch1, kScratch2);
                    }
                } else {
                    emit_mem_store(e, 8, node.store_order, kScratch1, kScratch2);
                }
                e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
                e.movz(false, kScratch2, static_cast<uint16_t>(ExitReason::None));
                e.str_uoff(4, kScratch2, kCpu, static_cast<uint32_t>(kOffsetExitReason));
                e.ret();
            }
            break;
        }

        case InstOp::Ret: {
            const uint8_t ptr_w = inst.is_32bit ? 4 : 8;
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            const uint64_t extra = (inst.op_count == 1) ? static_cast<uint64_t>(inst.ops[0].imm) : 0ULL;
            if (inst.is_32bit) {
                if (is_elided_order(node.load_order)) {
                    e.ldr_uxtw(4, kScratch0, A64Reg::X26, kScratch1);
                } else {
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, kScratch1);
                    emit_mem_load(e, 4, node.load_order, kScratch0, kScratch2);
                }
                emit_add_signed_imm(e, false, kScratch1, kScratch1, static_cast<int64_t>(ptr_w + extra), kScratch4);
            } else {
                emit_mem_load(e, 8, node.load_order, kScratch0, kScratch1);
                emit_add_signed_imm(e, true, kScratch1, kScratch1, static_cast<int64_t>(ptr_w + extra), kScratch4);
            }
            e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            for (uint64_t ret_rip : call_return_rips) {
                auto it = addr_to_idx.find(ret_rip);
                if (it != addr_to_idx.end()) {
                    e.mov_imm64(kScratch2, ret_rip);
                    e.cmp_reg(true, kScratch0, kScratch2);
                    e.b_cond(A64Cond::EQ, inst_labels[it->second]);
                }
            }
            e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
            e.movz(false, kScratch2, static_cast<uint16_t>(ExitReason::Returned));
            e.str_uoff(4, kScratch2, kCpu, static_cast<uint32_t>(kOffsetExitReason));
            e.ret();
            break;
        }

        case InstOp::Leave: {
            const uint8_t ptr_w = inst.is_32bit ? 4 : 8;
            e.ldr_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RBP) * 8u));
            if (inst.is_32bit) {
                if (is_elided_order(node.load_order)) {
                    e.ldr_uxtw(ptr_w, kScratch0, A64Reg::X26, kScratch1);
                } else {
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, kScratch1);
                    emit_mem_load(e, ptr_w, node.load_order, kScratch0, kScratch2);
                }
                e.add_imm(false, kScratch1, kScratch1, ptr_w);
            } else {
                emit_mem_load(e, 8, node.load_order, kScratch0, kScratch1);
                e.add_imm(true, kScratch1, kScratch1, 8);
            }
            e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RBP) * 8u));
            e.str_uoff(8, kScratch1, kCpu, static_cast<uint32_t>(kOffsetGpr + static_cast<uint8_t>(X86Reg::RSP) * 8u));
            break;
        }

        case InstOp::Cld: {
            e.ldr_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRflags));
            e.movz(true, kScratch1, 0);
            e.bfi(true, kScratch0, kScratch1, 10, 1);
            e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRflags));
            break;
        }

        case InstOp::Std: {
            e.ldr_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRflags));
            e.movz(true, kScratch1, 1);
            e.bfi(true, kScratch0, kScratch1, 10, 1);
            e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRflags));
            break;
        }

        // --- Native 128/256-bit AVX / AVX2 / FMA3 (ADR-003 Rule 4: Q-reg + DMB) ---
        case InstOp::Vzeroupper: {
            e.eor_16b(16, 16, 16);
            for (uint32_t r = 0; r < 16u; ++r) {
                e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + r * 32u + 16u));
            }
            break;
        }

        case InstOp::Vmovaps:
        case InstOp::Vmovups:
        case InstOp::Vmovapd:
        case InstOp::Vmovupd:
        case InstOp::Vmovdqa:
        case InstOp::Vmovdqu: {
            const bool is256 = (w == 32);
            const bool need_load_dmb = (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst);
            const bool need_store_dmb = (node.store_order == MemOrder::Release || node.store_order == MemOrder::SeqCst);
            if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Xmm) {
                const uint32_t vd = inst.ops[0].reg & 15u;
                const uint32_t vm = inst.ops[1].reg & 15u;
                if (vd != vm) {
                    e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u));
                    e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
                }
                if (is256) {
                    if (vd != vm) {
                        e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u + 16u));
                        e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                    }
                } else {
                    e.eor_16b(16, 16, 16);
                    e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                }
            } else if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Mem) {
                const uint32_t vd = inst.ops[0].reg & 15u;
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(16, kScratch0, 0);
                if (is256) e.ldr_q_uoff(17, kScratch0, 16);
                if (need_load_dmb) e.dmb(A64DmbOpt::ISHLD);
                e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
                if (is256) {
                    e.str_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                } else {
                    e.eor_16b(17, 17, 17);
                    e.str_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                }
            } else if (inst.ops[0].kind == OperandKind::Mem && inst.ops[1].kind == OperandKind::Xmm) {
                const uint32_t vm = inst.ops[1].reg & 15u;
                e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u));
                if (is256) e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u + 16u));
                emit_compute_ea(e, inst, inst.ops[0].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch0);
                if (need_store_dmb) e.dmb(A64DmbOpt::ISH);
                e.str_q_uoff(16, kScratch0, 0);
                if (is256) e.str_q_uoff(17, kScratch0, 16);
            } else {
                emit_exit_with_rip(e, inst.address, ExitReason::Unimplemented, kScratch0);
            }
            break;
        }

        case InstOp::Vaddps:
        case InstOp::Vsubps:
        case InstOp::Vmulps:
        case InstOp::Vaddpd:
        case InstOp::Vsubpd:
        case InstOp::Vmulpd:
        case InstOp::Vpxor:
        case InstOp::Vpand:
        case InstOp::Vpor:
        case InstOp::Vpaddd:
        case InstOp::Vpsubd:
        case InstOp::Vpmulld: {
            const bool is256 = (w == 32);
            const bool need_load_dmb = (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst);
            const uint32_t vd = inst.ops[0].reg & 15u;
            const uint32_t v1 = inst.ops[1].reg & 15u;
            const uint8_t lanes = is256 ? 2u : 1u;
            const bool op2_mem = (inst.ops[2].kind == OperandKind::Mem);
            if (op2_mem) {
                emit_effective_read_ea(e, node, inst.ops[2].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[2].mem, kScratch0);
                e.ldr_q_uoff(18, kScratch0, 0);
                if (is256) e.ldr_q_uoff(19, kScratch0, 16);
                if (need_load_dmb) e.dmb(A64DmbOpt::ISHLD);
            }
            for (uint8_t lane = 0; lane < lanes; ++lane) {
                const uint32_t off = lane * 16u;
                e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + v1 * 32u + off));
                const uint8_t vm = op2_mem ? (lane == 0 ? 18 : 19) : 17;
                if (!op2_mem) {
                    const uint32_t v2 = inst.ops[2].reg & 15u;
                    e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + v2 * 32u + off));
                }
                switch (inst.op) {
                case InstOp::Vaddps: e.fadd_4s(16, 16, vm); break;
                case InstOp::Vsubps: e.fsub_4s(16, 16, vm); break;
                case InstOp::Vmulps: e.fmul_4s(16, 16, vm); break;
                case InstOp::Vaddpd: e.fadd_2d(16, 16, vm); break;
                case InstOp::Vsubpd: e.fsub_2d(16, 16, vm); break;
                case InstOp::Vmulpd: e.fmul_2d(16, 16, vm); break;
                case InstOp::Vpxor:  e.eor_16b(16, 16, vm); break;
                case InstOp::Vpand:  e.and_16b(16, 16, vm); break;
                case InstOp::Vpor:   e.orr_16b(16, 16, vm); break;
                case InstOp::Vpaddd: e.add_4s(16, 16, vm); break;
                case InstOp::Vpsubd: e.sub_4s(16, 16, vm); break;
                case InstOp::Vpmulld: e.mul_4s(16, 16, vm); break;
                default: break;
                }
                e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + off));
            }
            if (!is256) {
                e.eor_16b(16, 16, 16);
                e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
            }
            break;
        }

        case InstOp::Vfmadd132ps:
        case InstOp::Vfmadd213ps:
        case InstOp::Vfmadd231ps:
        case InstOp::Vfmadd132pd:
        case InstOp::Vfmadd213pd:
        case InstOp::Vfmadd231pd: {
            const bool is256 = (w == 32);
            const bool is_pd = (inst.op == InstOp::Vfmadd132pd || inst.op == InstOp::Vfmadd213pd ||
                                inst.op == InstOp::Vfmadd231pd);
            const bool is_132 = (inst.op == InstOp::Vfmadd132ps || inst.op == InstOp::Vfmadd132pd);
            const bool is_213 = (inst.op == InstOp::Vfmadd213ps || inst.op == InstOp::Vfmadd213pd);
            const bool need_load_dmb = (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst);
            const uint32_t vd = inst.ops[0].reg & 15u;
            const uint32_t v1 = inst.ops[1].reg & 15u;
            const uint8_t lanes = is256 ? 2u : 1u;
            const bool op2_mem = (inst.ops[2].kind == OperandKind::Mem);
            if (op2_mem) {
                emit_effective_read_ea(e, node, inst.ops[2].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[2].mem, kScratch0);
                e.ldr_q_uoff(20, kScratch0, 0);
                if (is256) e.ldr_q_uoff(21, kScratch0, 16);
                if (need_load_dmb) e.dmb(A64DmbOpt::ISHLD);
            }
            for (uint8_t lane = 0; lane < lanes; ++lane) {
                const uint32_t off = lane * 16u;
                const uint32_t v0_off = static_cast<uint32_t>(kOffsetYmm + vd * 32u + off);
                const uint32_t v1_off = static_cast<uint32_t>(kOffsetYmm + v1 * 32u + off);
                const uint8_t op2_v = op2_mem ? (lane == 0 ? 20 : 21) : 17;
                if (!op2_mem) {
                    const uint32_t v2 = inst.ops[2].reg & 15u;
                    e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + v2 * 32u + off));
                }
                if (is_132) {
                    e.ldr_q_uoff(16, kCpu, v0_off);
                    e.ldr_q_uoff(19, kCpu, v1_off);
                    if (is_pd) e.fmla_2d(19, 16, op2_v);
                    else e.fmla_4s(19, 16, op2_v);
                    e.str_q_uoff(19, kCpu, v0_off);
                } else if (is_213) {
                    e.ldr_q_uoff(16, kCpu, v1_off);
                    e.ldr_q_uoff(19, kCpu, v0_off);
                    e.orr_16b(18, op2_v, op2_v);
                    if (is_pd) e.fmla_2d(18, 16, 19);
                    else e.fmla_4s(18, 16, 19);
                    e.str_q_uoff(18, kCpu, v0_off);
                } else {
                    e.ldr_q_uoff(16, kCpu, v1_off);
                    e.ldr_q_uoff(19, kCpu, v0_off);
                    if (is_pd) e.fmla_2d(19, 16, op2_v);
                    else e.fmla_4s(19, 16, op2_v);
                    e.str_q_uoff(19, kCpu, v0_off);
                }
            }
            if (!is256) {
                e.eor_16b(16, 16, 16);
                e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
            }
            break;
        }

        // --- ARMv8 Hardware Crypto Lowering (AES-NI, PCLMULQDQ, SHA-256) ---
        case InstOp::Aesenc:
        case InstOp::Aesenclast:
        case InstOp::Aesdec:
        case InstOp::Aesdeclast:
        case InstOp::Aesimc: {
            const uint32_t vd = inst.ops[0].reg & 15u;
            const bool is_enc = (inst.op == InstOp::Aesenc || inst.op == InstOp::Aesenclast);
            const bool is_last = (inst.op == InstOp::Aesenclast || inst.op == InstOp::Aesdeclast);
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(17, kScratch0, 0);
                if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
                    e.dmb(A64DmbOpt::ISHLD);
                }
            } else {
                e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + (inst.ops[1].reg & 15u) * 32u));
            }
            if (inst.op == InstOp::Aesimc) {
                e.aesimc(16, 17);
            } else {
                e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
                e.movi_16b_zero(18);
                if (is_enc) {
                    e.aese(16, 18);
                    if (!is_last) e.aesmc(16, 16);
                } else {
                    e.aesd(16, 18);
                    if (!is_last) e.aesimc(16, 16);
                }
                e.eor_16b(16, 16, 17);
            }
            e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            break;
        }

        case InstOp::Pclmulqdq: {
            const uint32_t vd = inst.ops[0].reg & 15u;
            const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
            e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(17, kScratch0, 0);
                if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
                    e.dmb(A64DmbOpt::ISHLD);
                }
            } else {
                e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + (inst.ops[1].reg & 15u) * 32u));
            }
            const bool a_hi = (imm8 & 0x01u) != 0;
            const bool b_hi = (imm8 & 0x10u) != 0;
            if (a_hi && b_hi) {
                e.pmull2(16, 16, 17);
            } else if (!a_hi && !b_hi) {
                e.pmull(16, 16, 17);
            } else if (a_hi) {
                e.ext_16b(18, 16, 16, 8);
                e.pmull(16, 18, 17);
            } else {
                e.ext_16b(18, 17, 17, 8);
                e.pmull(16, 16, 18);
            }
            e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            break;
        }

        case InstOp::Sha256msg1: {
            const uint32_t vd = inst.ops[0].reg & 15u;
            e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(17, kScratch0, 0);
                if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
                    e.dmb(A64DmbOpt::ISHLD);
                }
            } else {
                e.ldr_q_uoff(17, kCpu, static_cast<uint32_t>(kOffsetYmm + (inst.ops[1].reg & 15u) * 32u));
            }
            e.sha256su0(16, 17);
            e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            break;
        }

        case InstOp::Sha256msg2: {
            const uint32_t vd = inst.ops[0].reg & 15u;
            e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(18, kScratch0, 0);
                if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
                    e.dmb(A64DmbOpt::ISHLD);
                }
            } else {
                e.ldr_q_uoff(18, kCpu, static_cast<uint32_t>(kOffsetYmm + (inst.ops[1].reg & 15u) * 32u));
            }
            e.movi_16b_zero(17);
            e.ins_s0(18, 17);
            e.sha256su1(16, 17, 18);
            e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            break;
        }

        case InstOp::Sha256rnds2: {
            const uint32_t vd = inst.ops[0].reg & 15u;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_effective_read_ea(e, node, inst.ops[1].mem, kScratch0, kScratch4, kScratch5);
                emit_host_ea_after_compute(e, inst, inst.ops[1].mem, kScratch0);
                e.ldr_q_uoff(16, kScratch0, 0);
                if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
                    e.dmb(A64DmbOpt::ISHLD);
                }
            } else {
                e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + (inst.ops[1].reg & 15u) * 32u));
            }
            e.rev64_4s(17, 16);
            e.ldr_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            e.rev64_4s(16, 16);
            e.zip2_2d(18, 17, 16);
            e.zip1_2d(17, 17, 16);
            e.orr_16b(16, 18, 18);
            e.ldr_q_uoff(19, kCpu, static_cast<uint32_t>(kOffsetYmm));  // implicit XMM0
            e.sha256h(18, 17, 19);
            e.sha256h2(17, 16, 19);
            e.zip2_2d(16, 17, 18);
            e.rev64_4s(16, 16);
            e.str_q_uoff(16, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u));
            break;
        }

        default:
            emit_exit_with_rip(e, inst.address, ExitReason::Unimplemented, kScratch0);
            break;
        }
    }

    // Fallthrough beyond compiled region updates RIP and returns cleanly
    emit_exit_with_rip(e, cursor, ExitReason::Returned, kScratch0);
    e.finalize_fixups();

    void* code = arena_.publish_code(e.words().data(), e.words().size());
    if (code == nullptr) return false;

    out_unit.entry_code = code;
    out_unit.start_rip = is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip;
    out_unit.end_rip = cursor;
    out_unit.code_bytes = e.size_bytes();
    out_unit.stats = block.stats;
    out_unit.pc_map = std::move(pc_map);
    return true;
}

}  // namespace openrosetta::core
