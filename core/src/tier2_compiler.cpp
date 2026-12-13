// Spec: ADR-003 (Tier-2 Register-Allocated Compiler, Fusion, MAP_JIT, x18 Banned)
// Spec: ARM DDI 0487 C6.2 / C7.2 (A64 + NEON 128-bit Encodings, FEAT_LRCPC2 / FEAT_LSE)
// Spec: Intel 64 SDM Vol. 1 & Vol. 2 (Exact EFLAGS & Instruction Semantics)

#include "openrosetta/core/tier2_compiler.hpp"

#include <bit>
#include <cstring>
#include <optional>
#include <queue>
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

constexpr uint8_t kVecScratch0 = 16;
constexpr uint8_t kVecScratch1 = 17;
constexpr uint8_t kVecScratch2 = 18;
constexpr uint8_t kVecScratch3 = 19;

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

A64Reg gpr_reg(uint8_t x86_idx) {
    return Tier2Compiler::pinned_host_reg(x86_idx);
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

void emit_read_gpr_val(Arm64Emitter& e, A64Reg dst, uint8_t reg_idx, uint8_t width, bool high_byte) {
    const A64Reg pinned = gpr_reg(reg_idx);
    if (high_byte) {
        e.ubfm_byte(dst, pinned, 8, 8);
    } else if (width == 1) {
        e.ubfm_byte(dst, pinned, 0, 8);
    } else if (width == 2) {
        e.ubfm_byte(dst, pinned, 0, 16);
    } else if (width == 4) {
        e.mov_reg(false, dst, pinned);
    } else if (dst != pinned) {
        e.mov_reg(true, dst, pinned);
    }
}

void emit_write_gpr_val(Arm64Emitter& e, A64Reg src, uint8_t reg_idx, uint8_t width, bool high_byte) {
    const A64Reg pinned = gpr_reg(reg_idx);
    if (width == 8) {
        if (pinned != src) e.mov_reg(true, pinned, src);
        return;
    }
    if (width == 4) {
        e.mov_reg(false, pinned, src);
        return;
    }
    if (high_byte) {
        e.bfi(true, pinned, src, 8, 8);
    } else if (width == 1) {
        e.bfi(true, pinned, src, 0, 8);
    } else {
        e.bfi(true, pinned, src, 0, 16);
    }
}

void emit_sign_extend_reg(Arm64Emitter& e, bool dst64, A64Reg rd, A64Reg rn, uint8_t src_w) {
    if (src_w == 1) e.sxtb(dst64, rd, rn);
    else if (src_w == 2) e.sxth(dst64, rd, rn);
    else if (src_w == 4 && dst64) e.sxtw(rd, rn);
    else if (rd != rn) e.mov_reg(dst64, rd, rn);
}

struct RelocContext {
    uint64_t image_base = 0;
    uint64_t image_end = 0;
    std::vector<AotRelocation>* relocs = nullptr;

    void emit_mov_guest_addr(Arm64Emitter& e, A64Reg rd, uint64_t addr) const {
        if (relocs != nullptr && image_end > image_base && addr >= image_base && addr < image_end) {
            relocs->push_back(AotRelocation{
                static_cast<uint32_t>(e.words().size()),
                static_cast<int64_t>(addr - image_base),
            });
            e.mov_imm64_fixed4(rd, addr);
        } else {
            e.mov_imm64(rd, addr);
        }
    }
};

void emit_compute_ea(Arm64Emitter& e, const RelocContext& rc, const DecodedInst& inst,
                     const MemOperand& m, A64Reg out_ea, A64Reg tmp1) {
    if (m.rip_relative) {
        const uint64_t target = inst.address + inst.length + static_cast<uint64_t>(m.disp);
        rc.emit_mov_guest_addr(e, out_ea, target);
    } else {
        if (m.base != X86Reg::NONE && m.index != X86Reg::NONE) {
            const uint8_t sh = (m.scale == 1) ? 0u : (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
            e.add_reg_lsl(true, out_ea,
                          gpr_reg(static_cast<uint8_t>(m.base)),
                          gpr_reg(static_cast<uint8_t>(m.index)), sh);
            emit_add_signed_imm(e, true, out_ea, out_ea, m.disp, tmp1);
        } else {
            if (m.base != X86Reg::NONE) {
                const A64Reg base_r = gpr_reg(static_cast<uint8_t>(m.base));
                if (out_ea != base_r) e.mov_reg(true, out_ea, base_r);
            } else {
                if (m.index != X86Reg::NONE && out_ea == gpr_reg(static_cast<uint8_t>(m.index))) {
                    e.mov_reg(true, tmp1, out_ea);
                    e.movz(true, out_ea, 0);
                    const uint8_t sh = (m.scale == 1) ? 0u : (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
                    e.add_reg_lsl(true, out_ea, out_ea, tmp1, sh);
                    emit_add_signed_imm(e, true, out_ea, out_ea, m.disp, tmp1);
                    if (m.addr_size == 4) e.mov_reg(false, out_ea, out_ea);
                    if (m.seg == SegOverride::FS) {
                        e.ldr_uoff(8, tmp1, kCpu, static_cast<uint32_t>(kOffsetFsBase));
                        e.add_reg(true, out_ea, out_ea, tmp1);
                    } else if (m.seg == SegOverride::GS) {
                        e.ldr_uoff(8, tmp1, kCpu, static_cast<uint32_t>(kOffsetGsBase));
                        e.add_reg(true, out_ea, out_ea, tmp1);
                    }
                    return;
                }
                e.movz(true, out_ea, 0);
            }
            if (m.index != X86Reg::NONE) {
                const A64Reg idx_r = gpr_reg(static_cast<uint8_t>(m.index));
                const uint8_t sh = (m.scale == 1) ? 0u : (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
                if (out_ea != idx_r) {
                    e.add_reg_lsl(true, out_ea, out_ea, idx_r, sh);
                } else {
                    e.mov_reg(true, tmp1, idx_r);
                    e.add_reg_lsl(true, out_ea, out_ea, tmp1, sh);
                }
            }
            emit_add_signed_imm(e, true, out_ea, out_ea, m.disp, tmp1);
        }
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

void emit_host_ea_after_compute(Arm64Emitter& e, const DecodedInst& inst, const MemOperand& m, A64Reg ea) {
    if (inst.is_32bit && m.seg == SegOverride::None) {
        e.add_reg_uxtw(ea, A64Reg::X26, ea);
    }
}

struct EaCache {
    bool valid = false;
    X86Reg base = X86Reg::NONE;
    X86Reg index = X86Reg::NONE;
    uint8_t scale = 1;
};

constexpr A64Reg kEaCacheReg = A64Reg::X27;

bool is_elided_order(MemOrder ord) {
    return ord == MemOrder::Relaxed || ord == MemOrder::LocalStack || ord == MemOrder::ConstReadOnly;
}

bool disp_fits_direct(MemOrder ord, int64_t disp, uint8_t size_bytes) {
    if (is_elided_order(ord)) {
        if (disp >= 0 && (disp % size_bytes == 0) &&
            (static_cast<uint64_t>(disp) / size_bytes) < 4096ULL) {
            return true;
        }
        return disp >= -256 && disp <= 255;
    }
    if (ord == MemOrder::AcquireRCpc || ord == MemOrder::Release) {
        return disp >= -256 && disp <= 255;
    }
    return false;
}

bool can_direct_disp(const IRNode& node, const MemOperand& m, uint8_t size_bytes, bool is_write) {
    if (m.rip_relative || m.seg != SegOverride::None || m.addr_size != 8) return false;
    if (m.base == X86Reg::NONE || m.index != X86Reg::NONE) return false;
    if (node.rewrites_kuser || node.rewrites_commpage) return false;
    const MemOrder ord = is_write ? node.store_order : node.load_order;
    return disp_fits_direct(ord, m.disp, size_bytes);
}

bool can_direct_indexed_cached(const IRNode& node, const MemOperand& m, uint8_t size_bytes, bool is_write) {
    if (m.rip_relative || m.seg != SegOverride::None || m.addr_size != 8) return false;
    if (m.base == X86Reg::NONE || m.index == X86Reg::NONE) return false;
    if (node.rewrites_kuser || node.rewrites_commpage) return false;
    const MemOrder ord = is_write ? node.store_order : node.load_order;
    return disp_fits_direct(ord, m.disp, size_bytes);
}

bool can_direct_indexed(const IRNode& node, const MemOperand& m, uint8_t size_bytes, bool is_write) {
    if (m.rip_relative || m.seg != SegOverride::None || m.addr_size != 8) return false;
    if (m.base == X86Reg::NONE || m.index == X86Reg::NONE || m.disp != 0) return false;
    if (node.rewrites_kuser || node.rewrites_commpage) return false;
    const MemOrder ord = is_write ? node.store_order : node.load_order;
    if (!is_elided_order(ord)) return false;
    return m.scale == 1 || m.scale == size_bytes;
}

struct ColdUnalignedStub {
    enum class Kind : uint8_t { Load, Store, PairLoad16 } kind = Kind::Load;
    uint8_t size_bytes = 8;
    A64Reg reg0 = A64Reg::X0;
    A64Reg reg1 = A64Reg::X1;
    A64Reg base_r = A64Reg::X0;
    int64_t disp0 = 0;
    int64_t disp1 = 0;
    A64DmbOpt dmb_opt = A64DmbOpt::ISHLD;
    bool seq_cst_after = false;
    Label cold_lbl;
    Label resume_lbl;
    uint64_t guest_rip = 0;
};

void emit_base_disp_load(Arm64Emitter& e, MemOrder ord, uint8_t size_bytes, A64Reg dst, A64Reg base_r,
                         int64_t disp, std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    if (is_elided_order(ord)) {
        if (disp >= 0 && (disp % size_bytes == 0) &&
            (static_cast<uint64_t>(disp) / size_bytes) < 4096ULL) {
            e.ldr_uoff(size_bytes, dst, base_r, static_cast<uint32_t>(disp));
        } else {
            e.ldur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
        }
        return;
    }
    if (size_bytes <= 1) {
        e.ldapur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
        return;
    }
    const A64DmbOpt dmb_opt = (ord == MemOrder::SeqCst) ? A64DmbOpt::ISH : A64DmbOpt::ISHLD;
    if (disp % size_bytes == 0) {
        const uint8_t align_bits = (size_bytes == 2) ? 1u : (size_bytes == 4 ? 2u : 3u);
        e.and_imm_lowbits(true, A64Reg::X16, base_r, align_bits);
        if (cold_stubs != nullptr) {
            ColdUnalignedStub stub{};
            stub.kind = ColdUnalignedStub::Kind::Load;
            stub.size_bytes = size_bytes;
            stub.reg0 = dst;
            stub.base_r = base_r;
            stub.disp0 = disp;
            stub.dmb_opt = dmb_opt;
            cold_stubs->push_back(std::move(stub));
            auto& s = cold_stubs->back();
            e.cbnz(true, A64Reg::X16, s.cold_lbl);
            e.ldapur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
            e.bind(s.resume_lbl);
        } else {
            Label fallback, done;
            e.cbnz(true, A64Reg::X16, fallback);
            e.ldapur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
            e.b(done);
            e.bind(fallback);
            e.ldur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
            e.dmb(dmb_opt);
            e.bind(done);
        }
    } else {
        e.ldur(size_bytes, dst, base_r, static_cast<int16_t>(disp));
        e.dmb(dmb_opt);
    }
}

void emit_base_disp_store(Arm64Emitter& e, MemOrder ord, uint8_t size_bytes, A64Reg src, A64Reg base_r,
                          int64_t disp, std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    if (is_elided_order(ord)) {
        if (disp >= 0 && (disp % size_bytes == 0) &&
            (static_cast<uint64_t>(disp) / size_bytes) < 4096ULL) {
            e.str_uoff(size_bytes, src, base_r, static_cast<uint32_t>(disp));
        } else {
            e.stur(size_bytes, src, base_r, static_cast<int16_t>(disp));
        }
        return;
    }
    if (size_bytes <= 1) {
        e.stlur(size_bytes, src, base_r, static_cast<int16_t>(disp));
        return;
    }
    if (disp % size_bytes == 0) {
        const uint8_t align_bits = (size_bytes == 2) ? 1u : (size_bytes == 4 ? 2u : 3u);
        e.and_imm_lowbits(true, A64Reg::X16, base_r, align_bits);
        if (cold_stubs != nullptr) {
            ColdUnalignedStub stub{};
            stub.kind = ColdUnalignedStub::Kind::Store;
            stub.size_bytes = size_bytes;
            stub.reg0 = src;
            stub.base_r = base_r;
            stub.disp0 = disp;
            stub.seq_cst_after = (ord == MemOrder::SeqCst);
            cold_stubs->push_back(std::move(stub));
            auto& s = cold_stubs->back();
            e.cbnz(true, A64Reg::X16, s.cold_lbl);
            e.stlur(size_bytes, src, base_r, static_cast<int16_t>(disp));
            e.bind(s.resume_lbl);
        } else {
            Label fallback, done;
            e.cbnz(true, A64Reg::X16, fallback);
            e.stlur(size_bytes, src, base_r, static_cast<int16_t>(disp));
            e.b(done);
            e.bind(fallback);
            e.dmb(A64DmbOpt::ISH);
            e.stur(size_bytes, src, base_r, static_cast<int16_t>(disp));
            if (ord == MemOrder::SeqCst) e.dmb(A64DmbOpt::ISH);
            e.bind(done);
        }
    } else {
        e.dmb(A64DmbOpt::ISH);
        e.stur(size_bytes, src, base_r, static_cast<int16_t>(disp));
        if (ord == MemOrder::SeqCst) e.dmb(A64DmbOpt::ISH);
    }
}

void emit_mem_load(Arm64Emitter& e, uint8_t size_bytes, MemOrder order, A64Reg dst, A64Reg ea,
                   std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    emit_base_disp_load(e, order, size_bytes, dst, ea, 0, cold_stubs);
}

void emit_mem_store(Arm64Emitter& e, uint8_t size_bytes, MemOrder order, A64Reg src, A64Reg ea,
                    std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    emit_base_disp_store(e, order, size_bytes, src, ea, 0, cold_stubs);
}

void emit_effective_read_ea(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                            const MemOperand& m, A64Reg out_ea, A64Reg tmp1, A64Reg tmp2) {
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
        emit_compute_ea(e, rc, node.inst, m, out_ea, tmp1);
        e.bind(done);
        return;
    }
    emit_compute_ea(e, rc, node.inst, m, out_ea, tmp1);
}

void emit_fast_mem_load(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                        const MemOperand& m, uint8_t size_bytes, A64Reg dst,
                        A64Reg ea_save, bool& has_ea, EaCache& ea_cache,
                        std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    if (can_direct_disp(node, m, size_bytes, false)) {
        has_ea = false;
        emit_base_disp_load(e, node.load_order, size_bytes, dst, gpr_reg(static_cast<uint8_t>(m.base)), m.disp, cold_stubs);
        return;
    }
    if (can_direct_indexed(node, m, size_bytes, false)) {
        has_ea = false;
        const A64Reg base_r = gpr_reg(static_cast<uint8_t>(m.base));
        const A64Reg idx_r = gpr_reg(static_cast<uint8_t>(m.index));
        e.ldr_reg_lsl(size_bytes, dst, base_r, idx_r, m.scale != 1);
        return;
    }
    if (can_direct_indexed_cached(node, m, size_bytes, false)) {
        has_ea = false;
        if (!(ea_cache.valid && ea_cache.base == m.base && ea_cache.index == m.index && ea_cache.scale == m.scale)) {
            const uint8_t sh = (m.scale == 1) ? 0u : (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
            e.add_reg_lsl(true, kEaCacheReg, gpr_reg(static_cast<uint8_t>(m.base)),
                          gpr_reg(static_cast<uint8_t>(m.index)), sh);
            ea_cache = EaCache{true, m.base, m.index, m.scale};
        }
        emit_base_disp_load(e, node.load_order, size_bytes, dst, kEaCacheReg, m.disp, cold_stubs);
        return;
    }
    emit_effective_read_ea(e, rc, node, m, ea_save, kScratch4, kScratch5);
    if (node.inst.is_32bit && m.seg == SegOverride::None && is_elided_order(node.load_order)) {
        e.ldr_uxtw(size_bytes, dst, A64Reg::X26, ea_save);
        e.add_reg_uxtw(ea_save, A64Reg::X26, ea_save);
    } else {
        emit_host_ea_after_compute(e, node.inst, m, ea_save);
        emit_mem_load(e, size_bytes, node.load_order, dst, ea_save, cold_stubs);
    }
    has_ea = true;
}

void emit_fast_mem_store(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                         const MemOperand& m, uint8_t size_bytes, A64Reg src,
                         A64Reg cached_ea, bool has_ea, EaCache& ea_cache,
                         std::vector<ColdUnalignedStub>* cold_stubs = nullptr) {
    if (!has_ea && can_direct_disp(node, m, size_bytes, true)) {
        emit_base_disp_store(e, node.store_order, size_bytes, src, gpr_reg(static_cast<uint8_t>(m.base)), m.disp, cold_stubs);
        return;
    }
    if (!has_ea && can_direct_indexed(node, m, size_bytes, true)) {
        const A64Reg base_r = gpr_reg(static_cast<uint8_t>(m.base));
        const A64Reg idx_r = gpr_reg(static_cast<uint8_t>(m.index));
        e.str_reg_lsl(size_bytes, src, base_r, idx_r, m.scale != 1);
        return;
    }
    if (!has_ea && can_direct_indexed_cached(node, m, size_bytes, true)) {
        if (!(ea_cache.valid && ea_cache.base == m.base && ea_cache.index == m.index && ea_cache.scale == m.scale)) {
            const uint8_t sh = (m.scale == 1) ? 0u : (m.scale == 2) ? 1u : (m.scale == 4) ? 2u : 3u;
            e.add_reg_lsl(true, kEaCacheReg, gpr_reg(static_cast<uint8_t>(m.base)),
                          gpr_reg(static_cast<uint8_t>(m.index)), sh);
            ea_cache = EaCache{true, m.base, m.index, m.scale};
        }
        emit_base_disp_store(e, node.store_order, size_bytes, src, kEaCacheReg, m.disp, cold_stubs);
        return;
    }
    if (!has_ea) {
        emit_compute_ea(e, rc, node.inst, m, cached_ea, kScratch4);
        if (node.inst.is_32bit && m.seg == SegOverride::None && is_elided_order(node.store_order)) {
            e.str_uxtw(size_bytes, src, A64Reg::X26, cached_ea);
            return;
        }
        emit_host_ea_after_compute(e, node.inst, m, cached_ea);
    }
    emit_mem_store(e, size_bytes, node.store_order, src, cached_ea, cold_stubs);
}

void emit_load_xmm_mem(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                       const MemOperand& m, uint8_t bits, uint8_t vt) {
    const MemOrder ord = node.load_order;
    const bool need_dmb = (ord == MemOrder::AcquireRCpc || ord == MemOrder::SeqCst);

    if (bits == 128 && m.disp >= 0 && (m.disp % 16 == 0) && can_direct_disp(node, m, 16, false) && is_elided_order(ord)) {
        e.ldr_q_uoff(vt, gpr_reg(static_cast<uint8_t>(m.base)), static_cast<uint32_t>(m.disp));
        return;
    }
    if (bits == 128 && m.rip_relative == false && m.seg == SegOverride::None && m.addr_size == 8 &&
        m.base != X86Reg::NONE && m.index == X86Reg::NONE && !node.rewrites_kuser && !node.rewrites_commpage &&
        m.disp >= -256 && m.disp <= 255) {
        e.ldur_q(vt, gpr_reg(static_cast<uint8_t>(m.base)), static_cast<int16_t>(m.disp));
        if (need_dmb) e.dmb(A64DmbOpt::ISHLD);
        return;
    }
    if (bits == 128 && m.rip_relative == false && m.seg == SegOverride::None && m.addr_size == 8 &&
        m.base != X86Reg::NONE && m.index != X86Reg::NONE && m.disp == 0 &&
        (m.scale == 1 || m.scale == 16) && !node.rewrites_kuser && !node.rewrites_commpage) {
        e.ldr_q_reg(vt, gpr_reg(static_cast<uint8_t>(m.base)), gpr_reg(static_cast<uint8_t>(m.index)),
                    m.scale == 16);
        if (need_dmb) e.dmb(A64DmbOpt::ISHLD);
        return;
    }

    emit_effective_read_ea(e, rc, node, m, kScratch0, kScratch4, kScratch5);
    emit_host_ea_after_compute(e, node.inst, m, kScratch0);
    if (bits == 128) e.ldr_q_uoff(vt, kScratch0, 0);
    else if (bits == 64) e.ldr_d_uoff(vt, kScratch0, 0);
    else e.ldr_s_uoff(vt, kScratch0, 0);
    if (need_dmb) e.dmb(A64DmbOpt::ISHLD);
}

void emit_store_xmm_mem(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                        const MemOperand& m, uint8_t bits, uint8_t vt) {
    const MemOrder ord = node.store_order;
    const bool need_dmb = (ord == MemOrder::Release || ord == MemOrder::SeqCst);

    if (bits == 128 && m.disp >= 0 && (m.disp % 16 == 0) && can_direct_disp(node, m, 16, true) && is_elided_order(ord)) {
        e.str_q_uoff(vt, gpr_reg(static_cast<uint8_t>(m.base)), static_cast<uint32_t>(m.disp));
        return;
    }
    if (bits == 128 && m.rip_relative == false && m.seg == SegOverride::None && m.addr_size == 8 &&
        m.base != X86Reg::NONE && m.index == X86Reg::NONE && !node.rewrites_kuser && !node.rewrites_commpage &&
        m.disp >= -256 && m.disp <= 255) {
        if (need_dmb) e.dmb(A64DmbOpt::ISH);
        e.stur_q(vt, gpr_reg(static_cast<uint8_t>(m.base)), static_cast<int16_t>(m.disp));
        return;
    }
    if (bits == 128 && m.rip_relative == false && m.seg == SegOverride::None && m.addr_size == 8 &&
        m.base != X86Reg::NONE && m.index != X86Reg::NONE && m.disp == 0 &&
        (m.scale == 1 || m.scale == 16) && !node.rewrites_kuser && !node.rewrites_commpage) {
        if (need_dmb) e.dmb(A64DmbOpt::ISH);
        e.str_q_reg(vt, gpr_reg(static_cast<uint8_t>(m.base)), gpr_reg(static_cast<uint8_t>(m.index)),
                    m.scale == 16);
        return;
    }

    emit_compute_ea(e, rc, node.inst, m, kScratch0, kScratch4);
    emit_host_ea_after_compute(e, node.inst, m, kScratch0);
    if (need_dmb) e.dmb(A64DmbOpt::ISH);
    if (bits == 128) e.str_q_uoff(vt, kScratch0, 0);
    else if (bits == 64) e.str_d_uoff(vt, kScratch0, 0);
    else e.str_s_uoff(vt, kScratch0, 0);
}

void emit_load_ymm_mem(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                       const MemOperand& m, bool is256, uint8_t vt_lo, uint8_t vt_hi) {
    if (!is256) {
        emit_load_xmm_mem(e, rc, node, m, 128, vt_lo);
        return;
    }
    emit_effective_read_ea(e, rc, node, m, kScratch0, kScratch4, kScratch5);
    emit_host_ea_after_compute(e, node.inst, m, kScratch0);
    e.ldr_q_uoff(vt_lo, kScratch0, 0);
    e.ldr_q_uoff(vt_hi, kScratch0, 16);
    if (node.load_order == MemOrder::AcquireRCpc || node.load_order == MemOrder::SeqCst) {
        e.dmb(A64DmbOpt::ISHLD);
    }
}

void emit_store_ymm_mem(Arm64Emitter& e, const RelocContext& rc, const IRNode& node,
                        const MemOperand& m, bool is256, uint8_t vt_lo, uint8_t vt_hi) {
    if (!is256) {
        emit_store_xmm_mem(e, rc, node, m, 128, vt_lo);
        return;
    }
    emit_compute_ea(e, rc, node.inst, m, kScratch0, kScratch4);
    emit_host_ea_after_compute(e, node.inst, m, kScratch0);
    if (node.store_order == MemOrder::Release || node.store_order == MemOrder::SeqCst) {
        e.dmb(A64DmbOpt::ISH);
    }
    e.str_q_uoff(vt_lo, kScratch0, 0);
    e.str_q_uoff(vt_hi, kScratch0, 16);
}

void emit_zero_ymm_hi(Arm64Emitter& e, uint8_t reg_idx, const int8_t* ymm_hi_reg) {
    const int8_t hi = ymm_hi_reg[reg_idx & 15u];
    if (hi >= 0) {
        const uint8_t hv = static_cast<uint8_t>(hi);
        e.eor_16b(hv, hv, hv);
        return;
    }
    e.eor_16b(kVecScratch3, kVecScratch3, kVecScratch3);
    e.str_q_uoff(kVecScratch3, kCpu, static_cast<uint32_t>(kOffsetYmm + (reg_idx & 15u) * 32u + 16u));
}

void emit_neon_vex_alu(Arm64Emitter& e, InstOp op, uint8_t vd, uint8_t vn, uint8_t vm) {
    switch (op) {
    case InstOp::Vaddps:  e.fadd_4s(vd, vn, vm); break;
    case InstOp::Vsubps:  e.fsub_4s(vd, vn, vm); break;
    case InstOp::Vmulps:  e.fmul_4s(vd, vn, vm); break;
    case InstOp::Vaddpd:  e.fadd_2d(vd, vn, vm); break;
    case InstOp::Vsubpd:  e.fsub_2d(vd, vn, vm); break;
    case InstOp::Vmulpd:  e.fmul_2d(vd, vn, vm); break;
    case InstOp::Vpxor:   e.eor_16b(vd, vn, vm); break;
    case InstOp::Vpand:   e.and_16b(vd, vn, vm); break;
    case InstOp::Vpor:    e.orr_16b(vd, vn, vm); break;
    case InstOp::Vpaddd:  e.add_4s(vd, vn, vm); break;
    case InstOp::Vpsubd:  e.sub_4s(vd, vn, vm); break;
    case InstOp::Vpmulld: e.mul_4s(vd, vn, vm); break;
    default: break;
    }
}

// Updates PF, ZF, SF in rflags (x_rf) from x_res at width w using NEON v16 scratch (never v0)
void emit_szp_into_rflags(Arm64Emitter& e, uint8_t w, A64Reg x_res, A64Reg x_rf, A64Reg t0, A64Reg t1) {
    if (w == 8) {
        e.mov_reg(true, t0, x_res);
    } else {
        e.mov_imm64(t1, width_mask_u64(w));
        e.and_reg(true, t0, x_res, t1);
    }
    e.cmp_imm(true, t0, 0);
    e.cset(true, t1, A64Cond::EQ);
    e.bfi(true, x_rf, t1, 6, 1);

    const uint8_t sbit_idx = static_cast<uint8_t>(w * 8u - 1u);
    e.movz(true, t1, sbit_idx);
    e.lsrv(true, t1, t0, t1);
    e.bfi(true, x_rf, t1, 7, 1);

    e.ubfm_byte(t0, t0, 0, 8);
    e.fmov_x_to_d(kVecScratch0, t0);
    e.cnt_v_8b(kVecScratch0, kVecScratch0);
    e.fmov_d_to_x(t1, kVecScratch0);
    e.movz(true, t0, 1);
    e.eor_reg(true, t1, t1, t0);
    e.bfi(true, x_rf, t1, 2, 1);
}

void emit_arith_flags(
    Arm64Emitter& e, uint8_t w, bool preserve_cf,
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

    e.eor_reg(true, x_tmp0, x_lhs, x_rhs);
    e.eor_reg(true, x_tmp0, x_tmp0, x_res);
    e.movz(true, x_tmp1, 4);
    e.lsrv(true, x_tmp0, x_tmp0, x_tmp1);
    e.bfi(true, x_rf, x_tmp0, 4, 1);

    emit_szp_into_rflags(e, w, x_res, x_rf, x_tmp0, x_tmp1);
    e.str_uoff(8, x_rf, kCpu, static_cast<uint32_t>(kOffsetRflags));
}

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

void emit_exit_jump(Arm64Emitter& e, const RelocContext& rc, uint64_t rip,
                    ExitReason reason, Label& epilogue) {
    rc.emit_mov_guest_addr(e, kScratch0, rip);
    e.movz(false, kScratch1, static_cast<uint16_t>(reason));
    e.b(epilogue);
}

bool inst_clobbers_all_arith(InstOp op) {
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
        return true;
    default:
        return false;
    }
}

// Forward BFS inside internal CFG: returns true if any consumer or external escape can read ARITH flags.
bool cfg_flags_live_after(const IRBlock& block, size_t start_idx,
                          const std::unordered_map<uint64_t, size_t>& addr_to_idx,
                          bool treat_ret_dead) {
    std::vector<uint8_t> visited(block.nodes.size(), 0);
    std::queue<size_t> q;
    q.push(start_idx);

    while (!q.empty()) {
        size_t idx = q.front();
        q.pop();
        if (idx >= block.nodes.size()) return true;
        if (visited[idx]) continue;
        visited[idx] = 1;

        const IRNode& n = block.nodes[idx];
        if (n.consumes_flags) return true;
        if (n.inst.op == InstOp::Syscall || n.inst.op == InstOp::Int3 ||
            n.inst.op == InstOp::Ud2 || n.inst.op == InstOp::Call) {
            return true;
        }
        if (n.inst.op == InstOp::Ret) {
            if (!treat_ret_dead) return true;
            continue;
        }
        if (n.inst.op == InstOp::Jmp) {
            if (n.inst.ops[0].kind == OperandKind::Imm) {
                const uint64_t tgt = n.inst.address + n.inst.length + static_cast<uint64_t>(n.inst.ops[0].imm);
                auto it = addr_to_idx.find(tgt);
                if (it != addr_to_idx.end()) {
                    q.push(it->second);
                    continue;
                }
            }
            return true;
        }
        if (inst_clobbers_all_arith(n.inst.op)) {
            continue;
        }
        q.push(idx + 1);
    }
    return false;
}

std::optional<A64Cond> map_fused_cond(InstOp producer_op, CondCode cc) {
    if (cc == CondCode::P || cc == CondCode::NP) return std::nullopt;
    auto basic_cc = [](CondCode c) -> std::optional<A64Cond> {
        switch (c) {
        case CondCode::E:  return A64Cond::EQ;
        case CondCode::NE: return A64Cond::NE;
        case CondCode::S:  return A64Cond::MI;
        case CondCode::NS: return A64Cond::PL;
        case CondCode::O:  return A64Cond::VS;
        case CondCode::NO: return A64Cond::VC;
        case CondCode::L:  return A64Cond::LT;
        case CondCode::GE: return A64Cond::GE;
        case CondCode::LE: return A64Cond::LE;
        case CondCode::G:  return A64Cond::GT;
        default:           return std::nullopt;
        }
    };

    if (producer_op == InstOp::Cmp || producer_op == InstOp::Sub) {
        if (cc == CondCode::B) return A64Cond::CC;
        if (cc == CondCode::AE) return A64Cond::CS;
        if (cc == CondCode::A) return A64Cond::HI;
        if (cc == CondCode::BE) return A64Cond::LS;
        return basic_cc(cc);
    }
    if (producer_op == InstOp::Add) {
        if (cc == CondCode::B) return A64Cond::CS;
        if (cc == CondCode::AE) return A64Cond::CC;
        if (cc == CondCode::A || cc == CondCode::BE) return std::nullopt;
        return basic_cc(cc);
    }
    if (producer_op == InstOp::Inc || producer_op == InstOp::Dec) {
        return basic_cc(cc);
    }
    if (producer_op == InstOp::Test || producer_op == InstOp::And ||
        producer_op == InstOp::Or || producer_op == InstOp::Xor) {
        switch (cc) {
        case CondCode::E:  return A64Cond::EQ;
        case CondCode::NE: return A64Cond::NE;
        case CondCode::S:  return A64Cond::MI;
        case CondCode::NS: return A64Cond::PL;
        case CondCode::L:  return A64Cond::MI;
        case CondCode::GE: return A64Cond::PL;
        case CondCode::LE: return A64Cond::LE;
        case CondCode::G:  return A64Cond::GT;
        default:           return std::nullopt;
        }
    }
    return std::nullopt;
}

uint16_t collect_xmm_mask(const IRBlock& block) {
    uint16_t mask = 0;
    for (const auto& n : block.nodes) {
        for (uint8_t i = 0; i < n.inst.op_count; ++i) {
            if (n.inst.ops[i].kind == OperandKind::Xmm) {
                mask |= static_cast<uint16_t>(1u << (n.inst.ops[i].reg & 15u));
            }
        }
    }
    return mask;
}

uint16_t collect_ymm256_mask(const IRBlock& block) {
    uint16_t mask = 0;
    for (const auto& n : block.nodes) {
        if (n.inst.op_size != 32u) continue;
        for (uint8_t i = 0; i < n.inst.op_count; ++i) {
            if (n.inst.ops[i].kind == OperandKind::Xmm) {
                mask |= static_cast<uint16_t>(1u << (n.inst.ops[i].reg & 15u));
            }
        }
    }
    return mask;
}

}  // namespace

bool Tier2Compiler::compile_region_relocatable(
    uint64_t entry_rip,
    uint64_t image_base,
    uint64_t image_end,
    const MemoryView& mem,
    const ElisionConfig& elision_cfg,
    Tier2CodeArtifact& out_artifact,
    size_t max_insts,
    DecodeMode mode) {
    std::vector<DecodedInst> decoded;
    decoded.reserve(64);

    const bool is_32bit = (mode == DecodeMode::X86_32);
    uint64_t cursor = is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip;
    uint64_t max_forward_tgt = cursor;
    while (decoded.size() < max_insts) {
        uint8_t buf[15]{};
        size_t len = 0;
        if (!mem.fetch_code(cursor, buf, sizeof(buf), len)) break;
        auto inst = decode_x86(std::span<const uint8_t>(buf, len), cursor, mode);
        if (!inst) break;
        decoded.push_back(*inst);
        cursor = is_32bit ? ((cursor + inst->length) & 0xFFFFFFFFULL) : (cursor + inst->length);

        if ((inst->op == InstOp::Jmp || inst->op == InstOp::Jcc || inst->op == InstOp::Call) &&
            inst->ops[0].kind == OperandKind::Imm) {
            const uint64_t tgt = is_32bit
                                     ? ((inst->address + inst->length + static_cast<uint64_t>(inst->ops[0].imm)) & 0xFFFFFFFFULL)
                                     : (inst->address + inst->length + static_cast<uint64_t>(inst->ops[0].imm));
            if (tgt >= cursor && tgt < (is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip) + 16384ULL &&
                tgt > max_forward_tgt) {
                max_forward_tgt = tgt;
            }
        }
        if (inst->op == InstOp::Int3 || inst->op == InstOp::Ud2 || inst->op == InstOp::Syscall) {
            break;
        }
        if (inst->op == InstOp::Ret || (inst->op == InstOp::Jmp && max_forward_tgt < cursor)) {
            if (max_forward_tgt < cursor) break;
        }
    }

    if (decoded.empty()) return false;

    IRBlock block = lift_block_to_ir(is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip, decoded);
    eliminate_dead_flags(block);
    run_static_tso_elision(block, elision_cfg);

    std::unordered_map<uint64_t, size_t> addr_to_idx;
    addr_to_idx.reserve(block.nodes.size());
    for (size_t i = 0; i < block.nodes.size(); ++i) {
        addr_to_idx[block.nodes[i].inst.address] = i;
    }

    // Loop-aware dead-flag pass across internal Jmp edges (conservative on Ret)
    for (size_t i = 0; i < block.nodes.size(); ++i) {
        IRNode& n = block.nodes[i];
        if (n.produces_flags && n.flags_live && !n.consumes_flags) {
            if (!cfg_flags_live_after(block, i + 1, addr_to_idx, false)) {
                n.flags_live = false;
                ++block.stats.dead_flags_eliminated;
            }
        }
    }

    // Collect all internal branch/call target addresses so we never elide a targeted Jcc label
    std::vector<bool> is_branch_target(block.nodes.size(), false);
    for (const auto& n : block.nodes) {
        if ((n.inst.op == InstOp::Jmp || n.inst.op == InstOp::Jcc || n.inst.op == InstOp::Call) &&
            n.inst.ops[0].kind == OperandKind::Imm) {
            const uint64_t tgt = is_32bit
                                     ? ((n.inst.address + n.inst.length + static_cast<uint64_t>(n.inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                     : (n.inst.address + n.inst.length + static_cast<uint64_t>(n.inst.ops[0].imm));
            auto it = addr_to_idx.find(tgt);
            if (it != addr_to_idx.end()) is_branch_target[it->second] = true;
        }
    }

    // Identify producer + internal Jcc pairs eligible for direct ARM64 PSTATE fusion
    std::vector<std::optional<A64Cond>> fused_cond(block.nodes.size(), std::nullopt);
    uint32_t fused_count = 0;
    for (size_t i = 0; i + 1 < block.nodes.size(); ++i) {
        if (is_branch_target[i + 1]) continue;
        const DecodedInst& prod = block.nodes[i].inst;
        const DecodedInst& next = block.nodes[i + 1].inst;
        if (next.op != InstOp::Jcc || next.ops[0].kind != OperandKind::Imm) continue;
        if (prod.has_lock || (prod.op_size != 4 && prod.op_size != 8)) continue;

        const uint64_t jcc_next = next.address + next.length;
        const uint64_t tgt = is_32bit
                                 ? ((jcc_next + static_cast<uint64_t>(next.ops[0].imm)) & 0xFFFFFFFFULL)
                                 : (jcc_next + static_cast<uint64_t>(next.ops[0].imm));
        auto it = addr_to_idx.find(tgt);
        if (it == addr_to_idx.end()) continue;

        auto mapped = map_fused_cond(prod.op, next.cc);
        if (!mapped.has_value()) continue;

        // Ensure flags are NOT live along either outgoing branch of Jcc (Ret treated dead per SysV ABI)
        const bool live_fall = cfg_flags_live_after(block, i + 2, addr_to_idx, true);
        const bool live_taken = cfg_flags_live_after(block, it->second, addr_to_idx, true);
        if (!live_fall && !live_taken) {
            fused_cond[i] = mapped;
            ++fused_count;
            if (block.nodes[i].flags_live) {
                ++block.stats.dead_flags_eliminated;
            }
        }
    }

    std::vector<uint64_t> call_return_rips;
    for (const auto& n : block.nodes) {
        if (n.inst.op == InstOp::Call) {
            const uint64_t ret_rip = is_32bit
                                         ? ((n.inst.address + n.inst.length) & 0xFFFFFFFFULL)
                                         : (n.inst.address + n.inst.length);
            if (addr_to_idx.contains(ret_rip)) call_return_rips.push_back(ret_rip);
        }
    }

    const uint16_t xmm_mask = collect_xmm_mask(block);
    const uint16_t ymm256_mask = collect_ymm256_mask(block);
    int8_t ymm_hi_reg[16]{};
    for (int8_t& hr : ymm_hi_reg) hr = -1;
    uint8_t next_hi_vreg = 20u;
    for (uint8_t r = 0; r < 16u && next_hi_vreg <= 31u; ++r) {
        if ((ymm256_mask >> r) & 1u) {
            ymm_hi_reg[r] = static_cast<int8_t>(next_hi_vreg++);
        }
    }

    const uint64_t eff_entry_rip = is_32bit ? (entry_rip & 0xFFFFFFFFULL) : entry_rip;
    out_artifact = Tier2CodeArtifact{};
    out_artifact.guest_offset = (image_end > image_base && eff_entry_rip >= image_base) ? (eff_entry_rip - image_base) : eff_entry_rip;
    out_artifact.guest_end_offset = (image_end > image_base && cursor >= image_base) ? (cursor - image_base) : cursor;

    RelocContext rc{image_base, image_end, &out_artifact.relocs};
    Arm64Emitter e;
    std::vector<Label> inst_labels(block.nodes.size());
    std::vector<ColdUnalignedStub> cold_stubs;
    Label epilogue;

    // Region Prologue: load guest GPRs into pinned ARM64 registers (x18 permanently banned).
    // In 32-bit mode only GPR0..7 exist, leaving X26 dedicated to G32_BASE.
    const uint8_t max_gpr = is_32bit ? 8u : 16u;
    for (uint8_t r = 0; r < max_gpr; r += 2) {
        e.ldp_x(gpr_reg(r), gpr_reg(r + 1), kCpu, static_cast<int32_t>(kOffsetGpr + r * 8u));
    }
    if (is_32bit) {
        e.ldr_uoff(8, A64Reg::X26, kCpu, static_cast<uint32_t>(kOffsetG32Base));
    }
    if (xmm_mask != 0) {
        for (uint8_t x = 0; x < 16; ++x) {
            if ((xmm_mask >> x) & 1u) {
                e.ldr_q_uoff(x, kCpu, static_cast<uint32_t>(kOffsetYmm + x * 32u));
            }
        }
    }
    for (uint8_t x = 0; x < 16; ++x) {
        if (ymm_hi_reg[x] >= 0) {
            e.ldr_q_uoff(static_cast<uint8_t>(ymm_hi_reg[x]), kCpu,
                         static_cast<uint32_t>(kOffsetYmm + x * 32u + 16u));
        }
    }

    // Re-entry dispatcher for non-leaf functions so external CALL return sites resume inside Tier-2
    if (!call_return_rips.empty()) {
        e.ldr_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
        rc.emit_mov_guest_addr(e, kScratch1, eff_entry_rip);
        e.cmp_reg(true, kScratch0, kScratch1);
        e.b_cond(A64Cond::EQ, inst_labels[0]);
        for (uint64_t ret_rip : call_return_rips) {
            out_artifact.extra_entry_offsets.push_back(
                (image_end > image_base && ret_rip >= image_base) ? (ret_rip - image_base) : ret_rip);
            rc.emit_mov_guest_addr(e, kScratch1, ret_rip);
            e.cmp_reg(true, kScratch0, kScratch1);
            e.b_cond(A64Cond::EQ, inst_labels[addr_to_idx.at(ret_rip)]);
        }
        e.movz(false, kScratch1, static_cast<uint16_t>(ExitReason::None));
        e.b(epilogue);
    }

    EaCache ea_cache{};

    auto update_ea_cache_after_inst = [&](const DecodedInst& inst) {
        if (!ea_cache.valid) return;
        switch (inst.op) {
        case InstOp::Nop:
        case InstOp::Pause:
        case InstOp::Cmp:
        case InstOp::Test:
        case InstOp::Cld:
        case InstOp::Std:
        case InstOp::Movaps:
        case InstOp::Movups:
        case InstOp::Movapd:
        case InstOp::Movupd:
        case InstOp::Movdqa:
        case InstOp::Movdqu:
        case InstOp::Movss:
        case InstOp::MovsdScalar:
        case InstOp::Addps:
        case InstOp::Subps:
        case InstOp::Mulps:
        case InstOp::Divps:
        case InstOp::Addpd:
        case InstOp::Subpd:
        case InstOp::Mulpd:
        case InstOp::Divpd:
        case InstOp::Xorps:
        case InstOp::Xorpd:
        case InstOp::Andps:
        case InstOp::Andpd:
        case InstOp::Orps:
        case InstOp::Orpd:
        case InstOp::Pxor:
        case InstOp::Addss:
        case InstOp::Subss:
        case InstOp::Mulss:
        case InstOp::Divss:
        case InstOp::Addsd:
        case InstOp::Subsd:
        case InstOp::Mulsd:
        case InstOp::Divsd:
        case InstOp::Movddup:
        case InstOp::Vzeroupper:
        case InstOp::Vmovaps:
        case InstOp::Vmovups:
        case InstOp::Vmovapd:
        case InstOp::Vmovupd:
        case InstOp::Vmovdqa:
        case InstOp::Vmovdqu:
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
        case InstOp::Vpmulld:
        case InstOp::Vfmadd132ps:
        case InstOp::Vfmadd213ps:
        case InstOp::Vfmadd231ps:
        case InstOp::Vfmadd132pd:
        case InstOp::Vfmadd213pd:
        case InstOp::Vfmadd231pd:
            return;
        case InstOp::Mov:
        case InstOp::Movzx:
        case InstOp::Movsx:
        case InstOp::Movsxd:
        case InstOp::Lea:
        case InstOp::Add:
        case InstOp::Adc:
        case InstOp::Sub:
        case InstOp::Sbb:
        case InstOp::And:
        case InstOp::Or:
        case InstOp::Xor:
        case InstOp::Inc:
        case InstOp::Dec:
        case InstOp::Not:
        case InstOp::Neg:
        case InstOp::Shl:
        case InstOp::Shr:
        case InstOp::Sar:
        case InstOp::Rol:
        case InstOp::Ror:
        case InstOp::Cmovcc:
        case InstOp::Setcc:
        case InstOp::Bswap:
        case InstOp::Bsf:
        case InstOp::Bsr:
        case InstOp::Tzcnt:
        case InstOp::Lzcnt:
        case InstOp::Popcnt:
        case InstOp::MovdFromXmm:
        case InstOp::MovqFromXmm:
            if (inst.op_count >= 1 && inst.ops[0].kind == OperandKind::Reg) {
                const X86Reg wr = static_cast<X86Reg>(inst.ops[0].reg);
                if (wr == ea_cache.base || wr == ea_cache.index) {
                    ea_cache.valid = false;
                }
            }
            return;
        case InstOp::Imul:
            if (inst.op_count >= 2 && inst.ops[0].kind == OperandKind::Reg) {
                const X86Reg wr = static_cast<X86Reg>(inst.ops[0].reg);
                if (wr == ea_cache.base || wr == ea_cache.index) {
                    ea_cache.valid = false;
                }
                return;
            }
            ea_cache.valid = false;
            return;
        default:
            ea_cache.valid = false;
            return;
        }
    };

    for (size_t idx = 0; idx < block.nodes.size(); ++idx) {
        const IRNode& node = block.nodes[idx];
        const DecodedInst& inst = node.inst;
        const uint8_t w = inst.op_size;
        const uint64_t next_rip = inst.is_32bit
                                      ? ((inst.address + inst.length) & 0xFFFFFFFFULL)
                                      : (inst.address + inst.length);
        if (is_branch_target[idx]) {
            ea_cache.valid = false;
        }
        e.bind(inst_labels[idx]);
        out_artifact.pc_map.push_back(PcMapEntry{static_cast<uint32_t>(e.size_bytes()), inst.address});
        const size_t cold_start = cold_stubs.size();

        auto load_op_to = [&](const Operand& op, A64Reg dst, A64Reg ea_save, bool& has_ea) -> A64Reg {
            has_ea = false;
            if (op.kind == OperandKind::Imm) {
                const uint64_t imm = static_cast<uint64_t>(op.imm) & width_mask_u64(op.width_bytes);
                e.mov_imm64(dst, imm);
                return dst;
            }
            if (op.kind == OperandKind::Reg) {
                if (op.width_bytes == 8 && !op.high_byte) {
                    return gpr_reg(op.reg);
                }
                emit_read_gpr_val(e, dst, op.reg, op.width_bytes, op.high_byte);
                return dst;
            }
            emit_fast_mem_load(e, rc, node, op.mem, op.width_bytes, dst, ea_save, has_ea, ea_cache, &cold_stubs);
            return dst;
        };

        auto store_op_from = [&](const Operand& op, A64Reg src, A64Reg cached_ea, bool has_ea) {
            if (op.kind == OperandKind::Reg) {
                emit_write_gpr_val(e, src, op.reg, op.width_bytes, op.high_byte);
            } else if (op.kind == OperandKind::Mem) {
                emit_fast_mem_store(e, rc, node, op.mem, op.width_bytes, src, cached_ea, has_ea, ea_cache, &cold_stubs);
            }
        };

        // Check fused producer + Jcc fast path
        if (fused_cond[idx].has_value()) {
            const A64Cond cond = *fused_cond[idx];
            const DecodedInst& jcc = block.nodes[idx + 1].inst;
            const uint64_t tgt = is_32bit
                                     ? ((jcc.address + jcc.length + static_cast<uint64_t>(jcc.ops[0].imm)) & 0xFFFFFFFFULL)
                                     : (jcc.address + jcc.length + static_cast<uint64_t>(jcc.ops[0].imm));
            const size_t tgt_idx = addr_to_idx.at(tgt);
            const bool is64 = (w == 8);

            if (inst.op == InstOp::Inc || inst.op == InstOp::Dec) {
                const bool is_sub = (inst.op == InstOp::Dec);
                if (inst.ops[0].kind == OperandKind::Reg) {
                    const A64Reg r = gpr_reg(inst.ops[0].reg);
                    if (is_sub) e.subs_imm(is64, r, r, 1);
                    else e.adds_imm(is64, r, r, 1);
                } else {
                    bool has_ea = false;
                    A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
                    if (is_sub) e.subs_imm(is64, kScratch3, lhs, 1);
                    else e.adds_imm(is64, kScratch3, lhs, 1);
                    store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
                }
            } else if (inst.op == InstOp::Test) {
                bool has_ea = false;
                A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
                A64Reg rhs = kScratch1;
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                    e.mov_imm64(kScratch1, sext);
                } else {
                    rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, has_ea);
                }
                e.and_reg(is64, A64Reg::XZR_SP, lhs, rhs, true);
            } else if (inst.op == InstOp::And || inst.op == InstOp::Or || inst.op == InstOp::Xor) {
                bool has_ea = false;
                A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
                A64Reg rhs = kScratch1;
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                    e.mov_imm64(kScratch1, sext);
                } else {
                    rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, has_ea);
                }
                const A64Reg dst = (inst.ops[0].kind == OperandKind::Reg) ? gpr_reg(inst.ops[0].reg) : kScratch3;
                if (inst.op == InstOp::And) {
                    e.and_reg(is64, dst, lhs, rhs, true);
                } else if (inst.op == InstOp::Or) {
                    e.orr_reg(is64, dst, lhs, rhs);
                    e.and_reg(is64, A64Reg::XZR_SP, dst, dst, true);
                } else {
                    e.eor_reg(is64, dst, lhs, rhs);
                    e.and_reg(is64, A64Reg::XZR_SP, dst, dst, true);
                }
                if (inst.ops[0].kind == OperandKind::Mem) {
                    store_op_from(inst.ops[0], dst, kScratch2, has_ea);
                }
            } else {
                // Cmp, Sub, Add
                const bool is_sub = (inst.op == InstOp::Cmp || inst.op == InstOp::Sub);
                bool has_ea = false;
                A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const int64_t simm = sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes);
                    const uint64_t sext = static_cast<uint64_t>(simm) & width_mask_u64(w);
                    if (inst.op == InstOp::Add && (cond == A64Cond::EQ || cond == A64Cond::NE) &&
                        simm < 0 && -simm < 4096) {
                        const A64Reg dst = (inst.ops[0].kind == OperandKind::Reg) ? gpr_reg(inst.ops[0].reg) : kScratch3;
                        e.subs_imm(is64, dst, lhs, static_cast<uint16_t>(-simm));
                        if (inst.ops[0].kind == OperandKind::Mem) store_op_from(inst.ops[0], dst, kScratch2, has_ea);
                    } else if (sext < 4096ULL) {
                        if (inst.op == InstOp::Cmp) {
                            e.cmp_imm(is64, lhs, static_cast<uint16_t>(sext));
                        } else {
                            const A64Reg dst = (inst.ops[0].kind == OperandKind::Reg) ? gpr_reg(inst.ops[0].reg) : kScratch3;
                            if (is_sub) e.subs_imm(is64, dst, lhs, static_cast<uint16_t>(sext));
                            else e.adds_imm(is64, dst, lhs, static_cast<uint16_t>(sext));
                            if (inst.ops[0].kind == OperandKind::Mem) store_op_from(inst.ops[0], dst, kScratch2, has_ea);
                        }
                    } else {
                        e.mov_imm64(kScratch1, sext);
                        if (inst.op == InstOp::Cmp) {
                            e.cmp_reg(is64, lhs, kScratch1);
                        } else {
                            const A64Reg dst = (inst.ops[0].kind == OperandKind::Reg) ? gpr_reg(inst.ops[0].reg) : kScratch3;
                            if (is_sub) e.sub_reg(is64, dst, lhs, kScratch1, true);
                            else e.add_reg(is64, dst, lhs, kScratch1, true);
                            if (inst.ops[0].kind == OperandKind::Mem) store_op_from(inst.ops[0], dst, kScratch2, has_ea);
                        }
                    }
                } else {
                    bool dummy = false;
                    A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, dummy);
                    if (inst.op == InstOp::Cmp) {
                        e.cmp_reg(is64, lhs, rhs);
                    } else {
                        const A64Reg dst = (inst.ops[0].kind == OperandKind::Reg) ? gpr_reg(inst.ops[0].reg) : kScratch3;
                        if (is_sub) e.sub_reg(is64, dst, lhs, rhs, true);
                        else e.add_reg(is64, dst, lhs, rhs, true);
                        if (inst.ops[0].kind == OperandKind::Mem) store_op_from(inst.ops[0], dst, kScratch2, has_ea);
                    }
                }
            }

            e.b_cond(cond, inst_labels[tgt_idx]);
            ea_cache.valid = false;
            ++idx;
            continue;
        }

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
            emit_exit_jump(e, rc, next_rip, ExitReason::Int3, epilogue);
            break;
        case InstOp::Syscall:
            emit_exit_jump(e, rc, next_rip, ExitReason::Syscall, epilogue);
            break;
        case InstOp::Ud2:
            emit_exit_jump(e, rc, inst.address, ExitReason::Ud2, epilogue);
            break;

        case InstOp::Mov: {
            if (inst.ops[0].kind == OperandKind::Reg && !inst.ops[0].high_byte && (w == 4 || w == 8)) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t imm = static_cast<uint64_t>(inst.ops[1].imm) & width_mask_u64(w);
                    e.mov_imm64(rd, imm);
                } else if (inst.ops[1].kind == OperandKind::Reg && !inst.ops[1].high_byte) {
                    e.mov_reg(w == 8, rd, gpr_reg(inst.ops[1].reg));
                } else if (inst.ops[1].kind == OperandKind::Mem) {
                    bool dummy = false;
                    emit_fast_mem_load(e, rc, node, inst.ops[1].mem, w, rd, kScratch2, dummy, ea_cache, &cold_stubs);
                } else {
                    bool dummy = false;
                    A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
                    emit_write_gpr_val(e, src, inst.ops[0].reg, w, false);
                }
            } else {
                bool dummy = false;
                if (inst.ops[1].kind == OperandKind::Imm) {
                    e.mov_imm64(kScratch0, static_cast<uint64_t>(inst.ops[1].imm) & width_mask_u64(w));
                    store_op_from(inst.ops[0], kScratch0, kScratch2, false);
                } else {
                    A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
                    store_op_from(inst.ops[0], src, kScratch2, false);
                }
            }
            break;
        }

        case InstOp::Movzx: {
            bool dummy = false;
            if (!inst.ops[0].high_byte && (w == 4 || w == 8)) {
                A64Reg dst = gpr_reg(inst.ops[0].reg);
                A64Reg src = load_op_to(inst.ops[1], dst, kScratch2, dummy);
                if (src != dst) e.mov_reg(w == 8, dst, src);
                else if (w == 4) e.mov_reg(false, dst, dst);
            } else {
                A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
                emit_write_gpr_val(e, src, inst.ops[0].reg, w, false);
            }
            break;
        }

        case InstOp::Movsx:
        case InstOp::Movsxd: {
            bool dummy = false;
            A64Reg dst = (w == 4 || w == 8) ? gpr_reg(inst.ops[0].reg) : kScratch0;
            A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
            emit_sign_extend_reg(e, (w == 8), dst, src, inst.ops[1].width_bytes);
            if (w < 4) emit_write_gpr_val(e, dst, inst.ops[0].reg, w, false);
            break;
        }

        case InstOp::Lea: {
            if (w == 8 || w == 4) {
                emit_compute_ea(e, rc, inst, inst.ops[1].mem, gpr_reg(inst.ops[0].reg), kScratch4);
                if (w == 4) e.mov_reg(false, gpr_reg(inst.ops[0].reg), gpr_reg(inst.ops[0].reg));
            } else {
                emit_compute_ea(e, rc, inst, inst.ops[1].mem, kScratch0, kScratch4);
                emit_write_gpr_val(e, kScratch0, inst.ops[0].reg, w, false);
            }
            break;
        }

        case InstOp::CbwCwdeCdqe: {
            emit_read_gpr_val(e, kScratch0, 0, w / 2, false);
            emit_sign_extend_reg(e, (w == 8), kScratch0, kScratch0, w / 2);
            emit_write_gpr_val(e, kScratch0, 0, w, false);
            break;
        }

        case InstOp::CwdCdqCqo: {
            emit_read_gpr_val(e, kScratch0, 0, w, false);
            emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
            e.movz(true, kScratch1, 63);
            e.asrv(true, kScratch0, kScratch0, kScratch1);
            emit_write_gpr_val(e, kScratch0, static_cast<uint8_t>(X86Reg::RDX), w, false);
            break;
        }

        case InstOp::Push: {
            A64Reg src = kScratch0;
            if (inst.ops[0].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch0, static_cast<uint64_t>(sign_extend_imm(inst.ops[0].imm, inst.ops[0].width_bytes)));
            } else {
                bool dummy = false;
                src = load_op_to(inst.ops[0], kScratch0, kScratch2, dummy);
            }
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            if (src == rsp_r) {
                // Push %rsp/%esp pushes the pre-decrement RSP value
                e.mov_reg(!inst.is_32bit, kScratch0, rsp_r);
                src = kScratch0;
            }
            if (inst.is_32bit) {
                e.sub_imm(false, rsp_r, rsp_r, w);
                if (is_elided_order(node.store_order)) {
                    e.str_uxtw(w, src, A64Reg::X26, rsp_r);
                } else {
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                    emit_mem_store(e, w, node.store_order, src, kScratch2, &cold_stubs);
                }
            } else {
                e.sub_imm(true, rsp_r, rsp_r, w);
                emit_mem_store(e, w, node.store_order, src, rsp_r, &cold_stubs);
            }
            break;
        }

        case InstOp::Pop: {
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            if (inst.is_32bit) {
                if (inst.ops[0].kind == OperandKind::Reg && w == 4 &&
                    inst.ops[0].reg != static_cast<uint8_t>(X86Reg::RSP)) {
                    const A64Reg dst = gpr_reg(inst.ops[0].reg);
                    if (is_elided_order(node.load_order)) {
                        e.ldr_uxtw(4, dst, A64Reg::X26, rsp_r);
                    } else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                        emit_mem_load(e, 4, node.load_order, dst, kScratch2, &cold_stubs);
                    }
                    e.add_imm(false, rsp_r, rsp_r, 4);
                } else {
                    if (is_elided_order(node.load_order)) {
                        e.ldr_uxtw(w, kScratch0, A64Reg::X26, rsp_r);
                    } else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                        emit_mem_load(e, w, node.load_order, kScratch0, kScratch2, &cold_stubs);
                    }
                    e.add_imm(false, rsp_r, rsp_r, w);
                    store_op_from(inst.ops[0], kScratch0, kScratch2, false);
                }
            } else if (inst.ops[0].kind == OperandKind::Reg && w == 8 &&
                       inst.ops[0].reg != static_cast<uint8_t>(X86Reg::RSP)) {
                emit_mem_load(e, 8, node.load_order, gpr_reg(inst.ops[0].reg), rsp_r, &cold_stubs);
                e.add_imm(true, rsp_r, rsp_r, 8);
            } else {
                emit_mem_load(e, w, node.load_order, kScratch0, rsp_r, &cold_stubs);
                e.add_imm(true, rsp_r, rsp_r, w);
                store_op_from(inst.ops[0], kScratch0, kScratch2, false);
            }
            break;
        }

        case InstOp::Pushad: {
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            e.mov_reg(false, kScratch2, rsp_r);  // orig ESP
            static constexpr uint8_t kPushOrder[8] = {0, 1, 2, 3, 4, 5, 6, 7};
            for (uint8_t i = 0; i < 8u; ++i) {
                const uint8_t r = kPushOrder[i];
                const A64Reg src = (r == 4u) ? kScratch2 : gpr_reg(r);
                e.sub_imm(false, rsp_r, rsp_r, w);
                e.str_uxtw(w, src, A64Reg::X26, rsp_r);
            }
            if (!is_elided_order(node.store_order)) e.dmb(A64DmbOpt::ISH);
            break;
        }

        case InstOp::Popad: {
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            static constexpr uint8_t kPopOrder[8] = {7, 6, 5, 255, 3, 2, 1, 0};
            for (uint8_t i = 0; i < 8u; ++i) {
                const uint8_t r = kPopOrder[i];
                if (r != 255u) {
                    e.ldr_uxtw(w, kScratch0, A64Reg::X26, rsp_r);
                    emit_write_gpr_val(e, kScratch0, r, w, false);
                }
                e.add_imm(false, rsp_r, rsp_r, w);
            }
            if (!is_elided_order(node.load_order)) e.dmb(A64DmbOpt::ISHLD);
            break;
        }

        case InstOp::Cmovcc: {
            emit_eval_cc_to_reg(e, inst.cc, kScratch0, kScratch5, kScratch4, kScratch6);
            Label skip, done;
            e.cbz(true, kScratch0, skip);
            bool dummy = false;
            A64Reg src = load_op_to(inst.ops[1], kScratch1, kScratch2, dummy);
            emit_write_gpr_val(e, src, inst.ops[0].reg, w, false);
            e.b(done);
            e.bind(skip);
            if (w == 4) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                e.mov_reg(false, rd, rd);
            }
            e.bind(done);
            break;
        }

        case InstOp::Setcc: {
            emit_eval_cc_to_reg(e, inst.cc, kScratch0, kScratch5, kScratch4, kScratch6);
            store_op_from(inst.ops[0], kScratch0, kScratch2, false);
            break;
        }

        case InstOp::Add:
        case InstOp::Adc:
        case InstOp::Sub:
        case InstOp::Sbb:
        case InstOp::Cmp: {
            const bool is_sub = (inst.op == InstOp::Sub || inst.op == InstOp::Sbb || inst.op == InstOp::Cmp);
            const bool uses_carry = (inst.op == InstOp::Adc || inst.op == InstOp::Sbb);

            if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem &&
                (inst.op == InstOp::Add || inst.op == InstOp::Sub)) {
                emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch2, kScratch4);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                    e.mov_imm64(kScratch1, sext);
                } else {
                    bool d = false;
                    A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch4, d);
                    if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
                }
                if (is_sub) e.sub_reg(true, kScratch1, A64Reg::XZR_SP, kScratch1);
                e.ldaddal(w, kScratch1, kScratch0, kScratch2);
                if (node.flags_live) {
                    e.add_reg(true, kScratch3, kScratch0, kScratch1);
                    if (w < 8) {
                        e.mov_imm64(kScratch4, width_mask_u64(w));
                        e.and_reg(true, kScratch3, kScratch3, kScratch4);
                    }
                    if (is_sub) e.sub_reg(true, kScratch1, A64Reg::XZR_SP, kScratch1);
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
                    emit_arith_flags(e, w, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
                break;
            }

            // Dead-flags reg-to-reg / reg-imm fast path (no RFLAGS work!)
            if (!node.flags_live && !uses_carry && inst.op != InstOp::Cmp &&
                inst.ops[0].kind == OperandKind::Reg && !inst.ops[0].high_byte && (w == 4 || w == 8)) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                const bool is64 = (w == 8);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                    const int64_t s = static_cast<int64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes));
                    const int64_t delta = is_sub ? -s : s;
                    if (delta > 0 && delta < 4096) {
                        e.add_imm(is64, rd, rd, static_cast<uint16_t>(delta));
                        break;
                    }
                    if (delta < 0 && -delta < 4096 && w == 8) {
                        e.sub_imm(true, rd, rd, static_cast<uint16_t>(-delta));
                        break;
                    }
                    e.mov_imm64(kScratch1, sext);
                    if (is_sub) e.sub_reg(is64, rd, rd, kScratch1);
                    else e.add_reg(is64, rd, rd, kScratch1);
                    break;
                }
                bool dummy = false;
                A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch2, dummy);
                if (is_sub) e.sub_reg(is64, rd, rd, rhs);
                else e.add_reg(is64, rd, rd, rhs);
                break;
            }

            bool has_ea = false;
            A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
            if (inst.ops[1].kind == OperandKind::Imm) {
                const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                e.mov_imm64(kScratch1, sext);
            } else {
                bool d = false;
                A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, d);
                if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
            }

            if (uses_carry) {
                e.ldr_uoff(8, kScratch4, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.movz(true, kScratch5, 1);
                e.and_reg(true, kScratch4, kScratch4, kScratch5);
            } else {
                e.movz(true, kScratch4, 0);
            }

            if (w == 8) {
                if (uses_carry) {
                    if (!is_sub) {
                        e.cmp_imm(false, kScratch4, 1);
                        e.adc_reg(true, kScratch3, kScratch0, kScratch1, true);
                        e.cset(true, kScratch6, A64Cond::CS);
                        e.cset(true, kScratch7, A64Cond::VS);
                    } else {
                        e.movz(true, kScratch5, 1);
                        e.eor_reg(true, kScratch4, kScratch4, kScratch5);
                        e.cmp_imm(false, kScratch4, 1);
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
                    e.lsrv(true, kScratch6, kScratch3, kScratch5);
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch3, kScratch3, kScratch5);
                    e.eor_reg(true, kScratch4, kScratch0, kScratch3);
                    e.eor_reg(true, kScratch5, kScratch1, kScratch3);
                    e.and_reg(true, kScratch7, kScratch4, kScratch5);
                } else {
                    e.add_reg(true, kScratch5, kScratch1, kScratch4);
                    e.sub_reg(true, kScratch3, kScratch0, kScratch5);
                    e.cmp_reg(true, kScratch0, kScratch5);
                    e.cset(true, kScratch6, A64Cond::CC);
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
                store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
            }
            if (node.flags_live) {
                emit_arith_flags(e, w, false, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::And:
        case InstOp::Or:
        case InstOp::Xor:
        case InstOp::Test: {
            if (!node.flags_live && inst.op != InstOp::Test &&
                inst.ops[0].kind == OperandKind::Reg && !inst.ops[0].high_byte && (w == 4 || w == 8)) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                const bool is64 = (w == 8);
                if (inst.op == InstOp::Xor && inst.ops[1].kind == OperandKind::Reg &&
                    inst.ops[0].reg == inst.ops[1].reg) {
                    e.movz(is64, rd, 0);
                    break;
                }
                A64Reg rhs = kScratch1;
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint64_t mask = width_mask_u64(w);
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & mask;
                    if (inst.op == InstOp::And && sext != 0ULL && (sext & (sext + 1ULL)) == 0ULL && sext < mask) {
                        const uint8_t low_bits = static_cast<uint8_t>(std::countr_one(sext));
                        e.and_imm_lowbits(is64, rd, rd, low_bits);
                        break;
                    }
                    e.mov_imm64(kScratch1, sext);
                } else {
                    bool dummy = false;
                    rhs = load_op_to(inst.ops[1], kScratch1, kScratch2, dummy);
                }
                if (inst.op == InstOp::And) e.and_reg(is64, rd, rd, rhs);
                else if (inst.op == InstOp::Or) e.orr_reg(is64, rd, rd, rhs);
                else e.eor_reg(is64, rd, rd, rhs);
                break;
            }

            bool has_ea = false;
            A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
            if (inst.ops[1].kind == OperandKind::Imm) {
                const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(inst.ops[1].imm, inst.ops[1].width_bytes)) & width_mask_u64(w);
                e.mov_imm64(kScratch1, sext);
            } else {
                bool d = false;
                A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, d);
                if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
            }
            if (inst.op == InstOp::And || inst.op == InstOp::Test) {
                e.and_reg(true, kScratch3, kScratch0, kScratch1);
            } else if (inst.op == InstOp::Or) {
                e.orr_reg(true, kScratch3, kScratch0, kScratch1);
            } else {
                e.eor_reg(true, kScratch3, kScratch0, kScratch1);
            }
            if (inst.op != InstOp::Test) {
                store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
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
            if (!node.flags_live && inst.ops[0].kind == OperandKind::Reg && !inst.ops[0].high_byte && (w == 4 || w == 8)) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                if (is_sub) e.sub_imm(w == 8, rd, rd, 1);
                else e.add_imm(w == 8, rd, rd, 1);
                break;
            }
            bool has_ea = false;
            A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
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
            store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
            if (node.flags_live) {
                e.movz(true, kScratch6, 0);
                emit_arith_flags(e, w, true, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::Not: {
            bool has_ea = false;
            A64Reg src = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
            e.mvn_reg(true, kScratch0, src);
            if (w < 8) {
                e.mov_imm64(kScratch4, width_mask_u64(w));
                e.and_reg(true, kScratch0, kScratch0, kScratch4);
            }
            store_op_from(inst.ops[0], kScratch0, kScratch2, has_ea);
            break;
        }

        case InstOp::Neg: {
            bool has_ea = false;
            A64Reg rhs = load_op_to(inst.ops[0], kScratch1, kScratch2, has_ea);
            if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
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
            store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
            if (node.flags_live) {
                emit_arith_flags(e, w, false, kScratch3, kScratch0, kScratch1,
                                 kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
            }
            break;
        }

        case InstOp::Mul: {
            bool dummy = false;
            A64Reg rhs = load_op_to(inst.ops[0], kScratch1, kScratch2, dummy);
            if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
            emit_read_gpr_val(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, false);
            if (w == 8) {
                e.mul(true, kScratch3, kScratch0, kScratch1);
                e.umulh(kScratch4, kScratch0, kScratch1);
                emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 8, false);
                emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 8, false);
                if (node.flags_live) {
                    e.cmp_imm(true, kScratch4, 0);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            } else {
                e.mul(true, kScratch3, kScratch0, kScratch1);
                e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                e.lsrv(true, kScratch4, kScratch3, kScratch5);
                if (w == 1) {
                    emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 2, false);
                } else {
                    emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), w, false);
                    emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), w, false);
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
                A64Reg rhs = load_op_to(inst.ops[0], kScratch1, kScratch2, dummy);
                if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
                emit_read_gpr_val(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, false);
                emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
                emit_sign_extend_reg(e, true, kScratch1, kScratch1, w);
                if (w == 8) {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.smulh(kScratch4, kScratch0, kScratch1);
                    emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 8, false);
                    emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 8, false);
                    e.movz(true, kScratch5, 63);
                    e.asrv(true, kScratch5, kScratch3, kScratch5);
                    e.cmp_reg(true, kScratch4, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                } else {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.movz(true, kScratch5, static_cast<uint16_t>(w * 8u));
                    e.asrv(true, kScratch4, kScratch3, kScratch5);
                    if (w == 1) {
                        emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), 2, false);
                    } else {
                        emit_write_gpr_val(e, kScratch3, static_cast<uint8_t>(X86Reg::RAX), w, false);
                        emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), w, false);
                    }
                    emit_sign_extend_reg(e, true, kScratch5, kScratch3, w);
                    e.cmp_reg(true, kScratch3, kScratch5);
                    e.cset(true, kScratch6, A64Cond::NE);
                }
            } else if (!node.flags_live && (w == 4 || w == 8)) {
                bool dummy = false;
                const Operand& src1 = (inst.op_count == 2) ? inst.ops[0] : inst.ops[1];
                const Operand& src2 = (inst.op_count == 2) ? inst.ops[1] : inst.ops[2];
                A64Reg s1 = load_op_to(src1, kScratch0, kScratch2, dummy);
                A64Reg s2 = kScratch1;
                if (src2.kind == OperandKind::Imm) {
                    const uint64_t sext = static_cast<uint64_t>(sign_extend_imm(src2.imm, src2.width_bytes)) & width_mask_u64(w);
                    e.mov_imm64(kScratch1, sext);
                } else {
                    s2 = load_op_to(src2, kScratch1, kScratch3, dummy);
                }
                e.mul(w == 8, gpr_reg(inst.ops[0].reg), s1, s2);
            } else {
                bool dummy = false;
                const Operand& src1 = (inst.op_count == 2) ? inst.ops[0] : inst.ops[1];
                const Operand& src2 = (inst.op_count == 2) ? inst.ops[1] : inst.ops[2];
                A64Reg s1 = load_op_to(src1, kScratch0, kScratch2, dummy);
                if (s1 != kScratch0) e.mov_reg(true, kScratch0, s1);
                if (src2.kind == OperandKind::Imm) {
                    e.mov_imm64(kScratch1, static_cast<uint64_t>(sign_extend_imm(src2.imm, src2.width_bytes)));
                } else {
                    A64Reg s2 = load_op_to(src2, kScratch1, kScratch3, dummy);
                    if (s2 != kScratch1) e.mov_reg(true, kScratch1, s2);
                }
                emit_sign_extend_reg(e, true, kScratch0, kScratch0, w);
                emit_sign_extend_reg(e, true, kScratch1, kScratch1, w);
                if (w == 8) {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    e.smulh(kScratch4, kScratch0, kScratch1);
                    emit_write_gpr_val(e, kScratch3, inst.ops[0].reg, 8, false);
                    if (node.flags_live) {
                        e.movz(true, kScratch5, 63);
                        e.asrv(true, kScratch5, kScratch3, kScratch5);
                        e.cmp_reg(true, kScratch4, kScratch5);
                        e.cset(true, kScratch6, A64Cond::NE);
                    }
                } else {
                    e.mul(true, kScratch3, kScratch0, kScratch1);
                    emit_write_gpr_val(e, kScratch3, inst.ops[0].reg, w, false);
                    if (node.flags_live) {
                        emit_sign_extend_reg(e, true, kScratch5, kScratch3, w);
                        e.cmp_reg(true, kScratch3, kScratch5);
                        e.cset(true, kScratch6, A64Cond::NE);
                    }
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
            A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
            if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
            if (inst.ops[1].kind == OperandKind::Imm) {
                e.mov_imm64(kScratch1, static_cast<uint64_t>(inst.ops[1].imm) & (w == 8 ? 63u : 31u));
            } else {
                emit_read_gpr_val(e, kScratch1, static_cast<uint8_t>(X86Reg::RCX), 1, false);
                e.movz(true, kScratch4, w == 8 ? 63u : 31u);
                e.and_reg(true, kScratch1, kScratch1, kScratch4);
            }

            Label skip_cnt0, done_shift;
            e.cbnz(true, kScratch1, skip_cnt0);
            store_op_from(inst.ops[0], kScratch0, kScratch2, has_ea);
            e.b(done_shift);
            e.bind(skip_cnt0);

            const unsigned bits = w * 8u;
            if (inst.op == InstOp::Shl || inst.op == InstOp::Shr || inst.op == InstOp::Sar) {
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
                store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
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
                store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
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
            const A64Reg rd = gpr_reg(inst.ops[0].reg);
            if (w == 4) {
                e.rev32(rd, rd);
                e.mov_reg(false, rd, rd);
            } else {
                e.rev64(rd, rd);
            }
            break;
        }

        case InstOp::Bsf:
        case InstOp::Bsr:
        case InstOp::Tzcnt:
        case InstOp::Lzcnt: {
            bool dummy = false;
            A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
            if (src != kScratch0) e.mov_reg(true, kScratch0, src);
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
                emit_write_gpr_val(e, kScratch3, inst.ops[0].reg, w, false);
                e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                e.movz(true, kScratch4, 1);
                e.bfi(true, kScratch5, kScratch4, 0, 1);
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 6, 1);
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
            emit_write_gpr_val(e, kScratch3, inst.ops[0].reg, w, false);
            e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            if (is_zero_flag_only) {
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 6, 1);
            } else {
                e.cmp_imm(true, kScratch3, 0);
                e.cset(true, kScratch4, A64Cond::EQ);
                e.bfi(true, kScratch5, kScratch4, 6, 1);
                e.movz(true, kScratch4, 0);
                e.bfi(true, kScratch5, kScratch4, 0, 1);
            }
            e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
            e.bind(done_bit);
            break;
        }

        case InstOp::Popcnt: {
            bool dummy = false;
            A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
            if (src != kScratch0) e.mov_reg(true, kScratch0, src);
            e.fmov_x_to_d(kVecScratch0, kScratch0);
            e.cnt_v_8b(kVecScratch0, kVecScratch0);
            e.addv_b_8b(kVecScratch0, kVecScratch0);
            e.fmov_d_to_x(kScratch3, kVecScratch0);
            e.ubfm_byte(kScratch3, kScratch3, 0, 8);
            emit_write_gpr_val(e, kScratch3, inst.ops[0].reg, w, false);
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
                A64Reg reg_val = load_op_to(inst.ops[0], kScratch0, kScratch2, d);
                if (reg_val != kScratch0) e.mov_reg(true, kScratch0, reg_val);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint8_t bidx = static_cast<uint8_t>(inst.ops[1].imm) & (bits - 1u);
                    e.mov_imm64(kScratch1, 1ULL << bidx);
                } else {
                    A64Reg bit_r = load_op_to(inst.ops[1], kScratch1, kScratch3, d);
                    e.movz(true, kScratch4, static_cast<uint16_t>(bits - 1u));
                    e.and_reg(true, kScratch1, bit_r, kScratch4);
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
                    store_op_from(inst.ops[0], kScratch0, kScratch2, false);
                }
                if (node.flags_live) {
                    e.ldr_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                    e.bfi(true, kScratch5, kScratch6, 0, 1);
                    e.str_uoff(8, kScratch5, kCpu, static_cast<uint32_t>(kOffsetRflags));
                }
            } else {
                emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch2, kScratch4);
                if (inst.ops[1].kind == OperandKind::Imm) {
                    const uint8_t bidx = static_cast<uint8_t>(inst.ops[1].imm) & (bits - 1u);
                    const uint32_t byte_off = bidx >> 3u;
                    if (byte_off != 0u) e.add_imm(true, kScratch2, kScratch2, static_cast<uint16_t>(byte_off));
                    e.movz(true, kScratch1, static_cast<uint16_t>(1u << (bidx & 7u)));
                } else {
                    bool d = false;
                    A64Reg bit_r = load_op_to(inst.ops[1], kScratch3, kScratch4, d);
                    emit_sign_extend_reg(e, true, kScratch3, bit_r, w);
                    e.movz(true, kScratch4, 3);
                    e.asrv(true, kScratch4, kScratch3, kScratch4);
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
                    emit_mem_load(e, 1, node.load_order, kScratch0, kScratch2, &cold_stubs);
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
                emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch2, kScratch4);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch4, dummy);
                if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
                e.swpal(w, kScratch1, kScratch0, kScratch2);
                store_op_from(inst.ops[1], kScratch0, kScratch4, false);
            } else {
                A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, dummy);
                A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, dummy);
                if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
                if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
                store_op_from(inst.ops[0], kScratch1, kScratch2, false);
                store_op_from(inst.ops[1], kScratch0, kScratch3, false);
            }
            break;
        }

        case InstOp::Xadd: {
            bool has_ea = false;
            A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, has_ea);
            if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
            if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem) {
                emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch2, kScratch4);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                e.ldaddal(w, kScratch1, kScratch0, kScratch2);
                store_op_from(inst.ops[1], kScratch0, kScratch4, false);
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
                    emit_arith_flags(e, w, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            } else {
                A64Reg lhs = load_op_to(inst.ops[0], kScratch0, kScratch2, has_ea);
                if (lhs != kScratch0) e.mov_reg(true, kScratch0, lhs);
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
                store_op_from(inst.ops[0], kScratch3, kScratch2, has_ea);
                store_op_from(inst.ops[1], kScratch0, kScratch4, false);
                if (node.flags_live) {
                    emit_arith_flags(e, w, false, kScratch3, kScratch0, kScratch1,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            }
            break;
        }

        case InstOp::Cmpxchg: {
            emit_read_gpr_val(e, kScratch0, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte);
            bool dummy = false;
            A64Reg rhs = load_op_to(inst.ops[1], kScratch1, kScratch3, dummy);
            if (rhs != kScratch1) e.mov_reg(true, kScratch1, rhs);
            if (inst.ops[0].kind == OperandKind::Mem) {
                emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch2, kScratch4);
                emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch2);
                e.mov_reg(true, kScratch4, kScratch0);
                e.casal(w, kScratch4, kScratch1, kScratch2);
                if (w < 8) {
                    e.mov_imm64(kScratch5, width_mask_u64(w));
                    e.and_reg(true, kScratch4, kScratch4, kScratch5);
                }
                Label cas_ok;
                e.cmp_reg(true, kScratch0, kScratch4);
                e.b_cond(A64Cond::EQ, cas_ok);
                emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte);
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
                    emit_arith_flags(e, w, false, kScratch3, kScratch1, kScratch0,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            } else {
                bool d2 = false;
                A64Reg cur = load_op_to(inst.ops[0], kScratch4, kScratch2, d2);
                if (cur != kScratch4) e.mov_reg(true, kScratch4, cur);
                Label match_reg, done_reg;
                e.cmp_reg(true, kScratch0, kScratch4);
                e.b_cond(A64Cond::EQ, match_reg);
                emit_write_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte);
                e.b(done_reg);
                e.bind(match_reg);
                store_op_from(inst.ops[0], kScratch1, kScratch2, false);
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
                    emit_arith_flags(e, w, false, kScratch3, kScratch1, kScratch0,
                                     kScratch6, kScratch7, kScratch4, kScratch5, kScratch2);
                }
            }
            break;
        }

        case InstOp::Cmpxchg8b: {
            emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch0, kScratch4);
            emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch0);
            emit_read_gpr_val(e, kScratch1, static_cast<uint8_t>(X86Reg::RAX), 4, false);
            emit_read_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RDX), 4, false);
            e.bfi(true, kScratch1, kScratch4, 32, 32);
            emit_read_gpr_val(e, kScratch2, static_cast<uint8_t>(X86Reg::RBX), 4, false);
            emit_read_gpr_val(e, kScratch4, static_cast<uint8_t>(X86Reg::RCX), 4, false);
            e.bfi(true, kScratch2, kScratch4, 32, 32);
            e.mov_reg(true, kScratch3, kScratch1);
            e.casal(8, kScratch1, kScratch2, kScratch0);
            Label eq8b, done8b;
            e.cmp_reg(true, kScratch1, kScratch3);
            e.b_cond(A64Cond::EQ, eq8b);
            emit_write_gpr_val(e, kScratch1, static_cast<uint8_t>(X86Reg::RAX), 4, false);
            e.movz(true, kScratch4, 32);
            e.lsrv(true, kScratch1, kScratch1, kScratch4);
            emit_write_gpr_val(e, kScratch1, static_cast<uint8_t>(X86Reg::RDX), 4, false);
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
            emit_compute_ea(e, rc, inst, inst.ops[0].mem, kScratch0, kScratch4);
            emit_host_ea_after_compute(e, inst, inst.ops[0].mem, kScratch0);
            e.mov_reg(true, A64Reg::X10, gpr_reg(static_cast<uint8_t>(X86Reg::RAX)));
            e.mov_reg(true, A64Reg::X11, gpr_reg(static_cast<uint8_t>(X86Reg::RDX)));
            e.mov_reg(true, A64Reg::X12, gpr_reg(static_cast<uint8_t>(X86Reg::RBX)));
            e.mov_reg(true, A64Reg::X13, gpr_reg(static_cast<uint8_t>(X86Reg::RCX)));
            e.mov_reg(true, kScratch6, gpr_reg(static_cast<uint8_t>(X86Reg::RAX)));
            e.mov_reg(true, kScratch7, gpr_reg(static_cast<uint8_t>(X86Reg::RDX)));
            e.caspal(A64Reg::X10, A64Reg::X12, kScratch0);
            e.eor_reg(true, kScratch1, A64Reg::X10, kScratch6);
            e.eor_reg(true, kScratch6, A64Reg::X11, kScratch7);
            e.orr_reg(true, kScratch1, kScratch1, kScratch6);
            Label eq16b, done16b;
            e.cbz(true, kScratch1, eq16b);
            e.mov_reg(true, gpr_reg(static_cast<uint8_t>(X86Reg::RAX)), A64Reg::X10);
            e.mov_reg(true, gpr_reg(static_cast<uint8_t>(X86Reg::RDX)), A64Reg::X11);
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

        // --- Native 128-bit & Scalar SSE / SSE2 ---
        case InstOp::Movaps:
        case InstOp::Movups:
        case InstOp::Movapd:
        case InstOp::Movupd:
        case InstOp::Movdqa:
        case InstOp::Movdqu: {
            if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Xmm) {
                const uint8_t vd = inst.ops[0].reg & 15u;
                const uint8_t vm = inst.ops[1].reg & 15u;
                if (vd != vm) e.orr_16b(vd, vm, vm);
            } else if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, inst.ops[0].reg & 15u);
            } else if (inst.ops[0].kind == OperandKind::Mem && inst.ops[1].kind == OperandKind::Xmm) {
                emit_store_xmm_mem(e, rc, node, inst.ops[0].mem, 128, inst.ops[1].reg & 15u);
            } else {
                emit_exit_jump(e, rc, inst.address, ExitReason::Unimplemented, epilogue);
            }
            break;
        }

        case InstOp::Addps:
        case InstOp::Subps:
        case InstOp::Mulps:
        case InstOp::Divps:
        case InstOp::Addpd:
        case InstOp::Subpd:
        case InstOp::Mulpd:
        case InstOp::Divpd:
        case InstOp::Xorps:
        case InstOp::Xorpd:
        case InstOp::Andps:
        case InstOp::Andpd:
        case InstOp::Orps:
        case InstOp::Orpd:
        case InstOp::Pxor: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Xmm) {
                vm = inst.ops[1].reg & 15u;
            } else {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            }
            switch (inst.op) {
            case InstOp::Addps: e.fadd_4s(vd, vd, vm); break;
            case InstOp::Subps: e.fsub_4s(vd, vd, vm); break;
            case InstOp::Mulps: e.fmul_4s(vd, vd, vm); break;
            case InstOp::Divps: e.fdiv_4s(vd, vd, vm); break;
            case InstOp::Addpd: e.fadd_2d(vd, vd, vm); break;
            case InstOp::Subpd: e.fsub_2d(vd, vd, vm); break;
            case InstOp::Mulpd: e.fmul_2d(vd, vd, vm); break;
            case InstOp::Divpd: e.fdiv_2d(vd, vd, vm); break;
            case InstOp::Xorps:
            case InstOp::Xorpd:
            case InstOp::Pxor:  e.eor_16b(vd, vd, vm); break;
            case InstOp::Andps:
            case InstOp::Andpd: e.and_16b(vd, vd, vm); break;
            case InstOp::Orps:
            case InstOp::Orpd:  e.orr_16b(vd, vd, vm); break;
            default: break;
            }
            break;
        }

        case InstOp::Movss:
        case InstOp::MovsdScalar: {
            const uint8_t bits = (inst.op == InstOp::MovsdScalar) ? 64u : 32u;
            if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Xmm) {
                const uint8_t vd = inst.ops[0].reg & 15u;
                const uint8_t vm = inst.ops[1].reg & 15u;
                if (bits == 64) e.ins_d0(vd, vm);
                else e.ins_s0(vd, vm);
            } else if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, bits, inst.ops[0].reg & 15u);
            } else if (inst.ops[0].kind == OperandKind::Mem && inst.ops[1].kind == OperandKind::Xmm) {
                emit_store_xmm_mem(e, rc, node, inst.ops[0].mem, bits, inst.ops[1].reg & 15u);
            } else {
                emit_exit_jump(e, rc, inst.address, ExitReason::Unimplemented, epilogue);
            }
            break;
        }

        case InstOp::Addss:
        case InstOp::Subss:
        case InstOp::Mulss:
        case InstOp::Divss: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Xmm) {
                vm = inst.ops[1].reg & 15u;
            } else {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 32, kVecScratch0);
            }
            if (inst.op == InstOp::Addss) e.fadd_s(kVecScratch0, vd, vm);
            else if (inst.op == InstOp::Subss) e.fsub_s(kVecScratch0, vd, vm);
            else if (inst.op == InstOp::Mulss) e.fmul_s(kVecScratch0, vd, vm);
            else e.fdiv_s(kVecScratch0, vd, vm);
            e.ins_s0(vd, kVecScratch0);
            break;
        }

        case InstOp::Addsd:
        case InstOp::Subsd:
        case InstOp::Mulsd:
        case InstOp::Divsd: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Xmm) {
                vm = inst.ops[1].reg & 15u;
            } else {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 64, kVecScratch0);
            }
            if (inst.op == InstOp::Addsd) e.fadd_d(kVecScratch0, vd, vm);
            else if (inst.op == InstOp::Subsd) e.fsub_d(kVecScratch0, vd, vm);
            else if (inst.op == InstOp::Mulsd) e.fmul_d(kVecScratch0, vd, vm);
            else e.fdiv_d(kVecScratch0, vd, vm);
            e.ins_d0(vd, kVecScratch0);
            break;
        }

        case InstOp::MovdToXmm:
        case InstOp::MovqToXmm: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            const bool is64 = (inst.op == InstOp::MovqToXmm);
            bool dummy = false;
            if (inst.ops[1].kind == OperandKind::Reg) {
                const A64Reg src = load_op_to(inst.ops[1], kScratch0, kScratch2, dummy);
                if (is64) e.fmov_x_to_d(vd, src);
                else e.fmov_w_to_s(vd, src);
            } else {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, is64 ? 64u : 32u, vd);
            }
            break;
        }

        case InstOp::MovdFromXmm:
        case InstOp::MovqFromXmm: {
            const uint8_t vs = inst.ops[1].reg & 15u;
            const bool is64 = (inst.op == InstOp::MovqFromXmm);
            if (inst.ops[0].kind == OperandKind::Reg) {
                const A64Reg rd = gpr_reg(inst.ops[0].reg);
                if (is64) e.fmov_d_to_x(rd, vs);
                else e.fmov_s_to_w(rd, vs);
            } else {
                emit_store_xmm_mem(e, rc, node, inst.ops[0].mem, is64 ? 64u : 32u, vs);
            }
            break;
        }

        case InstOp::Movddup: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Xmm) {
                vm = inst.ops[1].reg & 15u;
            } else {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 64, kVecScratch0);
            }
            e.dup_2d_0(vd, vm);
            break;
        }

        // --- Control Flow ---
        case InstOp::Jmp: {
            if (inst.ops[0].kind == OperandKind::Imm) {
                const uint64_t tgt = inst.is_32bit
                                         ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                         : (next_rip + static_cast<uint64_t>(inst.ops[0].imm));
                auto it = addr_to_idx.find(tgt);
                if (it != addr_to_idx.end()) {
                    e.b(inst_labels[it->second]);
                } else {
                    emit_exit_jump(e, rc, tgt, ExitReason::None, epilogue);
                }
            } else {
                bool d = false;
                A64Reg tgt_r = load_op_to(inst.ops[0], kScratch0, kScratch2, d);
                if (tgt_r != kScratch0) e.mov_reg(!inst.is_32bit, kScratch0, tgt_r);
                else if (inst.is_32bit) e.mov_reg(false, kScratch0, kScratch0);
                e.movz(false, kScratch1, static_cast<uint16_t>(ExitReason::None));
                e.b(epilogue);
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
                emit_exit_jump(e, rc, tgt, ExitReason::None, epilogue);
                e.bind(not_taken);
            }
            break;
        }

        case InstOp::Call: {
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            const uint8_t ptr_w = inst.is_32bit ? 4 : 8;
            if (inst.ops[0].kind == OperandKind::Imm) {
                rc.emit_mov_guest_addr(e, kScratch1, next_rip);
                e.sub_imm(!inst.is_32bit, rsp_r, rsp_r, ptr_w);
                if (inst.is_32bit) {
                    if (is_elided_order(node.store_order)) e.str_uxtw(4, kScratch1, A64Reg::X26, rsp_r);
                    else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                        emit_mem_store(e, 4, node.store_order, kScratch1, kScratch2, &cold_stubs);
                    }
                } else {
                    emit_mem_store(e, 8, node.store_order, kScratch1, rsp_r, &cold_stubs);
                }
                const uint64_t tgt = inst.is_32bit
                                         ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & 0xFFFFFFFFULL)
                                         : (next_rip + static_cast<uint64_t>(inst.ops[0].imm));
                auto it = addr_to_idx.find(tgt);
                if (it != addr_to_idx.end()) {
                    e.b(inst_labels[it->second]);
                } else {
                    emit_exit_jump(e, rc, tgt, ExitReason::None, epilogue);
                }
            } else {
                // Evaluate target BEFORE decrementing RSP/ESP
                bool d = false;
                A64Reg tgt_r = load_op_to(inst.ops[0], kScratch0, kScratch2, d);
                if (tgt_r != kScratch0) e.mov_reg(!inst.is_32bit, kScratch0, tgt_r);
                else if (inst.is_32bit) e.mov_reg(false, kScratch0, kScratch0);
                rc.emit_mov_guest_addr(e, kScratch1, next_rip);
                e.sub_imm(!inst.is_32bit, rsp_r, rsp_r, ptr_w);
                if (inst.is_32bit) {
                    if (is_elided_order(node.store_order)) e.str_uxtw(4, kScratch1, A64Reg::X26, rsp_r);
                    else {
                        e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                        emit_mem_store(e, 4, node.store_order, kScratch1, kScratch2, &cold_stubs);
                    }
                } else {
                    emit_mem_store(e, 8, node.store_order, kScratch1, rsp_r, &cold_stubs);
                }
                e.movz(false, kScratch1, static_cast<uint16_t>(ExitReason::None));
                e.b(epilogue);
            }
            break;
        }

        case InstOp::Ret: {
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            const uint8_t ptr_w = inst.is_32bit ? 4 : 8;
            const uint64_t extra = (inst.op_count == 1) ? static_cast<uint64_t>(inst.ops[0].imm) : 0ULL;
            if (inst.is_32bit) {
                if (is_elided_order(node.load_order)) {
                    e.ldr_uxtw(4, kScratch0, A64Reg::X26, rsp_r);
                } else {
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                    emit_mem_load(e, 4, node.load_order, kScratch0, kScratch2, &cold_stubs);
                }
                emit_add_signed_imm(e, false, rsp_r, rsp_r, static_cast<int64_t>(ptr_w + extra), kScratch4);
            } else {
                emit_mem_load(e, 8, node.load_order, kScratch0, rsp_r, &cold_stubs);
                emit_add_signed_imm(e, true, rsp_r, rsp_r, static_cast<int64_t>(ptr_w + extra), kScratch4);
            }
            for (uint64_t ret_rip : call_return_rips) {
                auto it = addr_to_idx.find(ret_rip);
                if (it != addr_to_idx.end()) {
                    rc.emit_mov_guest_addr(e, kScratch2, ret_rip);
                    e.cmp_reg(true, kScratch0, kScratch2);
                    e.b_cond(A64Cond::EQ, inst_labels[it->second]);
                }
            }
            e.movz(false, kScratch1, static_cast<uint16_t>(ExitReason::Returned));
            e.b(epilogue);
            break;
        }

        case InstOp::Leave: {
            const A64Reg rbp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RBP));
            const A64Reg rsp_r = gpr_reg(static_cast<uint8_t>(X86Reg::RSP));
            if (inst.is_32bit) {
                e.mov_reg(false, rsp_r, rbp_r);
                if (is_elided_order(node.load_order)) {
                    e.ldr_uxtw(w, kScratch0, A64Reg::X26, rsp_r);
                } else {
                    e.add_reg_uxtw(kScratch2, A64Reg::X26, rsp_r);
                    emit_mem_load(e, w, node.load_order, kScratch0, kScratch2, &cold_stubs);
                }
                emit_write_gpr_val(e, kScratch0, static_cast<uint8_t>(X86Reg::RBP), w, false);
                e.add_imm(false, rsp_r, rsp_r, w);
            } else {
                e.mov_reg(true, rsp_r, rbp_r);
                emit_mem_load(e, 8, node.load_order, rbp_r, rsp_r, &cold_stubs);
                e.add_imm(true, rsp_r, rsp_r, 8);
            }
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

        // --- Native 128/256-bit AVX / AVX2 / FMA3 (pinned low 128b + dynamic v20..v31 high 128b) ---
        case InstOp::Vzeroupper: {
            e.eor_16b(kVecScratch0, kVecScratch0, kVecScratch0);
            for (uint32_t r = 0; r < 16u; ++r) {
                if (ymm_hi_reg[r] >= 0) {
                    const uint8_t hv = static_cast<uint8_t>(ymm_hi_reg[r]);
                    e.eor_16b(hv, hv, hv);
                } else {
                    e.str_q_uoff(kVecScratch0, kCpu, static_cast<uint32_t>(kOffsetYmm + r * 32u + 16u));
                }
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
            if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Xmm) {
                const uint8_t vd = inst.ops[0].reg & 15u;
                const uint8_t vm = inst.ops[1].reg & 15u;
                if (vd != vm) e.orr_16b(vd, vm, vm);
                if (is256) {
                    if (vd != vm) {
                        uint8_t src_hi = kVecScratch0;
                        if (ymm_hi_reg[vm] >= 0) src_hi = static_cast<uint8_t>(ymm_hi_reg[vm]);
                        else e.ldr_q_uoff(kVecScratch0, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u + 16u));
                        if (ymm_hi_reg[vd] >= 0) e.orr_16b(static_cast<uint8_t>(ymm_hi_reg[vd]), src_hi, src_hi);
                        else e.str_q_uoff(src_hi, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                    }
                } else {
                    emit_zero_ymm_hi(e, vd, ymm_hi_reg);
                }
            } else if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Mem) {
                const uint8_t vd = inst.ops[0].reg & 15u;
                const uint8_t dst_hi = (is256 && ymm_hi_reg[vd] >= 0) ? static_cast<uint8_t>(ymm_hi_reg[vd]) : kVecScratch0;
                emit_load_ymm_mem(e, rc, node, inst.ops[1].mem, is256, vd, dst_hi);
                if (is256) {
                    if (ymm_hi_reg[vd] < 0) {
                        e.str_q_uoff(kVecScratch0, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                    }
                } else {
                    emit_zero_ymm_hi(e, vd, ymm_hi_reg);
                }
            } else if (inst.ops[0].kind == OperandKind::Mem && inst.ops[1].kind == OperandKind::Xmm) {
                const uint8_t vm = inst.ops[1].reg & 15u;
                uint8_t src_hi = kVecScratch0;
                if (is256) {
                    if (ymm_hi_reg[vm] >= 0) src_hi = static_cast<uint8_t>(ymm_hi_reg[vm]);
                    else e.ldr_q_uoff(kVecScratch0, kCpu, static_cast<uint32_t>(kOffsetYmm + vm * 32u + 16u));
                }
                emit_store_ymm_mem(e, rc, node, inst.ops[0].mem, is256, vm, src_hi);
            } else {
                emit_exit_jump(e, rc, inst.address, ExitReason::Unimplemented, epilogue);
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
            const uint8_t vd = inst.ops[0].reg & 15u;
            const uint8_t v1 = inst.ops[1].reg & 15u;
            uint8_t v2_lo = kVecScratch0;
            uint8_t v2_hi = kVecScratch1;
            if (inst.ops[2].kind == OperandKind::Xmm) {
                v2_lo = inst.ops[2].reg & 15u;
                if (is256) {
                    if (ymm_hi_reg[v2_lo] >= 0) v2_hi = static_cast<uint8_t>(ymm_hi_reg[v2_lo]);
                    else e.ldr_q_uoff(kVecScratch1, kCpu, static_cast<uint32_t>(kOffsetYmm + v2_lo * 32u + 16u));
                }
            } else {
                emit_load_ymm_mem(e, rc, node, inst.ops[2].mem, is256, kVecScratch0, kVecScratch1);
            }
            if (is256) {
                uint8_t v1_hi = kVecScratch2;
                if (ymm_hi_reg[v1] >= 0) v1_hi = static_cast<uint8_t>(ymm_hi_reg[v1]);
                else e.ldr_q_uoff(kVecScratch2, kCpu, static_cast<uint32_t>(kOffsetYmm + v1 * 32u + 16u));
                if (ymm_hi_reg[vd] >= 0) {
                    emit_neon_vex_alu(e, inst.op, static_cast<uint8_t>(ymm_hi_reg[vd]), v1_hi, v2_hi);
                } else {
                    emit_neon_vex_alu(e, inst.op, kVecScratch2, v1_hi, v2_hi);
                    e.str_q_uoff(kVecScratch2, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                }
            } else {
                emit_zero_ymm_hi(e, vd, ymm_hi_reg);
            }
            emit_neon_vex_alu(e, inst.op, vd, v1, v2_lo);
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
            const uint8_t vd = inst.ops[0].reg & 15u;
            const uint8_t v1 = inst.ops[1].reg & 15u;
            uint8_t v2_lo = kVecScratch0;
            uint8_t v2_hi = kVecScratch1;
            if (inst.ops[2].kind == OperandKind::Xmm) {
                v2_lo = inst.ops[2].reg & 15u;
                if (is256) {
                    if (ymm_hi_reg[v2_lo] >= 0) v2_hi = static_cast<uint8_t>(ymm_hi_reg[v2_lo]);
                    else e.ldr_q_uoff(kVecScratch1, kCpu, static_cast<uint32_t>(kOffsetYmm + v2_lo * 32u + 16u));
                }
            } else {
                emit_load_ymm_mem(e, rc, node, inst.ops[2].mem, is256, kVecScratch0, kVecScratch1);
            }

            if (is256) {
                uint8_t vd_hi = kVecScratch3;
                if (ymm_hi_reg[vd] >= 0) vd_hi = static_cast<uint8_t>(ymm_hi_reg[vd]);
                else e.ldr_q_uoff(kVecScratch3, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));

                uint8_t v1_hi = vd_hi;
                if (v1 != vd) {
                    if (ymm_hi_reg[v1] >= 0) v1_hi = static_cast<uint8_t>(ymm_hi_reg[v1]);
                    else {
                        e.ldr_q_uoff(kVecScratch2, kCpu, static_cast<uint32_t>(kOffsetYmm + v1 * 32u + 16u));
                        v1_hi = kVecScratch2;
                    }
                }

                // In-place FMLA when accumulating into a pinned non-aliased YMM upper lane
                if (ymm_hi_reg[vd] >= 0 && !is_132 && !is_213 && vd_hi != v1_hi && vd_hi != v2_hi) {
                    if (is_pd) e.fmla_2d(vd_hi, v1_hi, v2_hi);
                    else e.fmla_4s(vd_hi, v1_hi, v2_hi);
                } else {
                    const uint8_t acc_src = is_132 ? v1_hi : (is_213 ? v2_hi : vd_hi);
                    const uint8_t mul_a = is_132 ? vd_hi : v1_hi;
                    const uint8_t mul_b = is_213 ? vd_hi : v2_hi;
                    const uint8_t tmp_acc = (mul_a == kVecScratch3 || mul_b == kVecScratch3) ? kVecScratch2 : kVecScratch3;
                    if (tmp_acc != acc_src) e.orr_16b(tmp_acc, acc_src, acc_src);
                    if (is_pd) e.fmla_2d(tmp_acc, mul_a, mul_b);
                    else e.fmla_4s(tmp_acc, mul_a, mul_b);
                    if (ymm_hi_reg[vd] >= 0) {
                        if (static_cast<uint8_t>(ymm_hi_reg[vd]) != tmp_acc) {
                            e.orr_16b(static_cast<uint8_t>(ymm_hi_reg[vd]), tmp_acc, tmp_acc);
                        }
                    } else {
                        e.str_q_uoff(tmp_acc, kCpu, static_cast<uint32_t>(kOffsetYmm + vd * 32u + 16u));
                    }
                }
            } else {
                emit_zero_ymm_hi(e, vd, ymm_hi_reg);
            }

            // Low 128-bit lane in live v0..v15 (in-place on non-aliased 231, scratch otherwise)
            if (!is_132 && !is_213 && vd != v1 && vd != v2_lo) {
                if (is_pd) e.fmla_2d(vd, v1, v2_lo);
                else e.fmla_4s(vd, v1, v2_lo);
            } else {
                if (is_132) {
                    e.orr_16b(kVecScratch2, v1, v1);
                    if (is_pd) e.fmla_2d(kVecScratch2, vd, v2_lo);
                    else e.fmla_4s(kVecScratch2, vd, v2_lo);
                } else if (is_213) {
                    e.orr_16b(kVecScratch2, v2_lo, v2_lo);
                    if (is_pd) e.fmla_2d(kVecScratch2, v1, vd);
                    else e.fmla_4s(kVecScratch2, v1, vd);
                } else {
                    e.orr_16b(kVecScratch2, vd, vd);
                    if (is_pd) e.fmla_2d(kVecScratch2, v1, v2_lo);
                    else e.fmla_4s(kVecScratch2, v1, v2_lo);
                }
                e.orr_16b(vd, kVecScratch2, kVecScratch2);
            }
            break;
        }

        // --- ARMv8 Hardware Crypto Lowering (AES-NI, PCLMULQDQ, SHA-256) ---
        case InstOp::Aesenc:
        case InstOp::Aesenclast:
        case InstOp::Aesdec:
        case InstOp::Aesdeclast:
        case InstOp::Aesimc: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            const bool is_enc = (inst.op == InstOp::Aesenc || inst.op == InstOp::Aesenclast);
            const bool is_last = (inst.op == InstOp::Aesenclast || inst.op == InstOp::Aesdeclast);
            uint8_t vk = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            } else {
                vk = inst.ops[1].reg & 15u;
            }
            if (inst.op == InstOp::Aesimc) {
                e.aesimc(vd, vk);
            } else {
                if (vd == vk && inst.ops[1].kind == OperandKind::Xmm) {
                    e.orr_16b(kVecScratch0, vk, vk);
                    vk = kVecScratch0;
                }
                e.movi_16b_zero(kVecScratch1);
                if (is_enc) {
                    e.aese(vd, kVecScratch1);
                    if (!is_last) e.aesmc(vd, vd);
                } else {
                    e.aesd(vd, kVecScratch1);
                    if (!is_last) e.aesimc(vd, vd);
                }
                e.eor_16b(vd, vd, vk);
            }
            break;
        }

        case InstOp::Pclmulqdq: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
            uint8_t vb = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            } else {
                vb = inst.ops[1].reg & 15u;
            }
            const bool a_hi = (imm8 & 0x01u) != 0;
            const bool b_hi = (imm8 & 0x10u) != 0;
            if (a_hi && b_hi) {
                e.pmull2(vd, vd, vb);
            } else if (!a_hi && !b_hi) {
                e.pmull(vd, vd, vb);
            } else if (a_hi) {
                e.ext_16b(kVecScratch1, vd, vd, 8);
                e.pmull(vd, kVecScratch1, vb);
            } else {
                e.ext_16b(kVecScratch1, vb, vb, 8);
                e.pmull(vd, vd, kVecScratch1);
            }
            break;
        }

        case InstOp::Sha256msg1: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            } else {
                vm = inst.ops[1].reg & 15u;
            }
            e.sha256su0(vd, vm);
            break;
        }

        case InstOp::Sha256msg2: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vm = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            } else {
                vm = inst.ops[1].reg & 15u;
            }
            e.movi_16b_zero(kVecScratch1);
            e.orr_16b(kVecScratch2, vm, vm);
            e.ins_s0(kVecScratch2, kVecScratch1);
            e.sha256su1(vd, kVecScratch1, kVecScratch2);
            break;
        }

        case InstOp::Sha256rnds2: {
            const uint8_t vd = inst.ops[0].reg & 15u;
            uint8_t vs2 = kVecScratch0;
            if (inst.ops[1].kind == OperandKind::Mem) {
                emit_load_xmm_mem(e, rc, node, inst.ops[1].mem, 128, kVecScratch0);
            } else {
                vs2 = inst.ops[1].reg & 15u;
            }
            e.rev64_4s(kVecScratch1, vs2);
            e.rev64_4s(kVecScratch0, vd);
            e.zip2_2d(kVecScratch2, kVecScratch1, kVecScratch0);
            e.zip1_2d(kVecScratch1, kVecScratch1, kVecScratch0);
            e.orr_16b(kVecScratch0, kVecScratch2, kVecScratch2);
            e.sha256h(kVecScratch2, kVecScratch1, 0);   // implicit XMM0 in v0
            e.sha256h2(kVecScratch1, kVecScratch0, 0);  // implicit XMM0 in v0
            e.zip2_2d(kVecScratch0, kVecScratch1, kVecScratch2);
            e.rev64_4s(vd, kVecScratch0);
            break;
        }

        default:
            emit_exit_jump(e, rc, inst.address, ExitReason::Unimplemented, epilogue);
            break;
        }
        for (size_t ck = cold_start; ck < cold_stubs.size(); ++ck) {
            cold_stubs[ck].guest_rip = inst.address;
        }
        update_ea_cache_after_inst(inst);
    }

    // Fallthrough beyond region
    emit_exit_jump(e, rc, cursor, ExitReason::Returned, epilogue);

    // Shared Region Epilogue: flush pinned GPRs (and used XMMs/YMMs) back to CPUState*, write RIP & ExitReason, return
    e.bind(epilogue);
    for (uint8_t r = 0; r < max_gpr; r += 2) {
        e.stp_x(gpr_reg(r), gpr_reg(r + 1), kCpu, static_cast<int32_t>(kOffsetGpr + r * 8u));
    }
    if (xmm_mask != 0) {
        for (uint8_t x = 0; x < 16; ++x) {
            if ((xmm_mask >> x) & 1u) {
                e.str_q_uoff(x, kCpu, static_cast<uint32_t>(kOffsetYmm + x * 32u));
            }
        }
    }
    for (uint8_t x = 0; x < 16; ++x) {
        if (ymm_hi_reg[x] >= 0) {
            e.str_q_uoff(static_cast<uint8_t>(ymm_hi_reg[x]), kCpu,
                         static_cast<uint32_t>(kOffsetYmm + x * 32u + 16u));
        }
    }
    e.str_uoff(8, kScratch0, kCpu, static_cast<uint32_t>(kOffsetRip));
    e.str_uoff(4, kScratch1, kCpu, static_cast<uint32_t>(kOffsetExitReason));
    e.ret();

    // Out-of-line cold stubs for unaligned 16B-crossing FEAT_LRCPC2 / PairLoad16 accesses
    for (auto& s : cold_stubs) {
        e.bind(s.cold_lbl);
        if (s.guest_rip != 0) {
            out_artifact.pc_map.push_back(PcMapEntry{static_cast<uint32_t>(e.size_bytes()), s.guest_rip});
        }
        if (s.kind == ColdUnalignedStub::Kind::Load) {
            e.ldur(s.size_bytes, s.reg0, s.base_r, static_cast<int16_t>(s.disp0));
            e.dmb(s.dmb_opt);
        } else if (s.kind == ColdUnalignedStub::Kind::Store) {
            e.dmb(A64DmbOpt::ISH);
            e.stur(s.size_bytes, s.reg0, s.base_r, static_cast<int16_t>(s.disp0));
            if (s.seq_cst_after) e.dmb(A64DmbOpt::ISH);
        } else {
            e.ldur(8, s.reg0, s.base_r, static_cast<int16_t>(s.disp0));
            e.dmb(A64DmbOpt::ISHLD);
            e.ldur(8, s.reg1, s.base_r, static_cast<int16_t>(s.disp1));
            e.dmb(A64DmbOpt::ISHLD);
        }
        e.b(s.resume_lbl);
    }

    e.finalize_fixups();

    out_artifact.words = e.words();
    out_artifact.stats = block.stats;
    out_artifact.fused_jcc_count = fused_count;
    return true;
}

bool Tier2Compiler::compile_region(
    uint64_t entry_rip,
    const MemoryView& mem,
    const ElisionConfig& elision_cfg,
    CompiledUnit& out_unit,
    size_t max_insts,
    DecodeMode mode) {
    Tier2CodeArtifact artifact{};
    if (!compile_region_relocatable(entry_rip, 0, 0, mem, elision_cfg, artifact, max_insts, mode)) {
        return false;
    }
    void* code = arena_.publish_code(artifact.words.data(), artifact.words.size());
    if (code == nullptr) return false;

    out_unit.entry_code = code;
    out_unit.start_rip = (mode == DecodeMode::X86_32) ? (entry_rip & 0xFFFFFFFFULL) : entry_rip;
    out_unit.end_rip = artifact.guest_end_offset;
    out_unit.code_bytes = artifact.words.size() * sizeof(uint32_t);
    out_unit.stats = artifact.stats;
    out_unit.pc_map = std::move(artifact.pc_map);
    return true;
}

}  // namespace openrosetta::core
