// Spec: Intel 64 and IA-32 Architectures SDM Vol. 2A §2.1 (Instruction Format)
// Spec: Intel 64 and IA-32 Architectures SDM Vol. 2A/2B (Instruction Set Reference)
// Spec: AMD64 Architecture Programmer's Manual Vol. 3 (64-Bit Mode Encoding)

#include "openrosetta/core/x86_decoder.hpp"

#include <cstring>

namespace openrosetta::core {
namespace {

class ByteReader {
public:
    explicit ByteReader(std::span<const uint8_t> data) : data_(data) {}

    bool can_read(size_t n = 1) const { return pos_ + n <= data_.size(); }
    size_t pos() const { return pos_; }
    uint8_t peek(size_t offset = 0) const { return data_[pos_ + offset]; }

    bool read_u8(uint8_t& out) {
        if (!can_read(1)) return false;
        out = data_[pos_++];
        return true;
    }

    bool read_i8(int8_t& out) {
        uint8_t b = 0;
        if (!read_u8(b)) return false;
        out = static_cast<int8_t>(b);
        return true;
    }

    bool read_u16(uint16_t& out) {
        if (!can_read(2)) return false;
        std::memcpy(&out, data_.data() + pos_, 2);
        pos_ += 2;
        return true;
    }

    bool read_u32(uint32_t& out) {
        if (!can_read(4)) return false;
        std::memcpy(&out, data_.data() + pos_, 4);
        pos_ += 4;
        return true;
    }

    bool read_i32(int32_t& out) {
        uint32_t v = 0;
        if (!read_u32(v)) return false;
        out = static_cast<int32_t>(v);
        return true;
    }

    bool read_u64(uint64_t& out) {
        if (!can_read(8)) return false;
        std::memcpy(&out, data_.data() + pos_, 8);
        pos_ += 8;
        return true;
    }

    bool read_imm_sext(uint8_t width, int64_t& out) {
        if (width == 1) {
            int8_t v = 0;
            if (!read_i8(v)) return false;
            out = v;
            return true;
        }
        if (width == 2) {
            uint16_t v = 0;
            if (!read_u16(v)) return false;
            out = static_cast<int16_t>(v);
            return true;
        }
        if (width == 4) {
            int32_t v = 0;
            if (!read_i32(v)) return false;
            out = v;
            return true;
        }
        if (width == 8) {
            uint64_t v = 0;
            if (!read_u64(v)) return false;
            out = static_cast<int64_t>(v);
            return true;
        }
        return false;
    }

private:
    std::span<const uint8_t> data_;
    size_t pos_ = 0;
};

struct PrefixState {
    bool has_lock = false;
    bool has_f2 = false;
    bool has_f3 = false;
    bool has_66 = false;
    bool has_67 = false;
    SegOverride seg = SegOverride::None;
    bool has_rex = false;
    uint8_t rex_w = 0;
    uint8_t rex_r = 0;
    uint8_t rex_x = 0;
    uint8_t rex_b = 0;
};

Operand make_gpr(uint8_t raw_idx, uint8_t width_bytes, bool rex_ext, bool has_rex) {
    Operand op{};
    op.kind = OperandKind::Reg;
    op.width_bytes = width_bytes;
    uint8_t idx = static_cast<uint8_t>(raw_idx | (rex_ext ? 8u : 0u));
    if (width_bytes == 1 && !has_rex && raw_idx >= 4 && raw_idx <= 7) {
        op.high_byte = true;
        idx = static_cast<uint8_t>(raw_idx - 4);
    }
    op.reg = idx;
    return op;
}

Operand make_xmm(uint8_t raw_idx, uint8_t width_bytes, bool rex_ext) {
    Operand op{};
    op.kind = OperandKind::Xmm;
    op.width_bytes = width_bytes;
    op.reg = static_cast<uint8_t>(raw_idx | (rex_ext ? 8u : 0u));
    return op;
}

Operand make_imm(int64_t val, uint8_t width_bytes) {
    Operand op{};
    op.kind = OperandKind::Imm;
    op.width_bytes = width_bytes;
    op.imm = val;
    return op;
}

bool decode_modrm_rm(
    ByteReader& br, const PrefixState& pfx, uint8_t modrm, uint8_t width_bytes,
    bool is_xmm, Operand& out_rm) {
    const uint8_t mod = (modrm >> 6) & 3u;
    const uint8_t rm = modrm & 7u;

    if (mod == 3u) {
        out_rm = is_xmm ? make_xmm(rm, width_bytes, pfx.rex_b)
                        : make_gpr(rm, width_bytes, pfx.rex_b, pfx.has_rex);
        return true;
    }

    out_rm = Operand{};
    out_rm.kind = OperandKind::Mem;
    out_rm.width_bytes = width_bytes;
    out_rm.mem.addr_size = pfx.has_67 ? 4 : 8;
    out_rm.mem.seg = pfx.seg;

    uint8_t base_reg = static_cast<uint8_t>(rm | (pfx.rex_b ? 8u : 0u));
    if (rm == 4u) {
        // SIB byte (Intel SDM Vol. 2A Table 2-3)
        uint8_t sib = 0;
        if (!br.read_u8(sib)) return false;
        const uint8_t scale_bits = (sib >> 6) & 3u;
        const uint8_t index_bits = (sib >> 3) & 7u;
        const uint8_t base_bits = sib & 7u;

        const uint8_t full_index = static_cast<uint8_t>(index_bits | (pfx.rex_x ? 8u : 0u));
        if (full_index != 4u) {
            out_rm.mem.index = static_cast<X86Reg>(full_index);
            out_rm.mem.scale = static_cast<uint8_t>(1u << scale_bits);
        }

        if (mod == 0u && base_bits == 5u) {
            out_rm.mem.base = X86Reg::NONE;
            int32_t disp32 = 0;
            if (!br.read_i32(disp32)) return false;
            out_rm.mem.disp = disp32;
            return true;
        }
        out_rm.mem.base = static_cast<X86Reg>(base_bits | (pfx.rex_b ? 8u : 0u));
    } else if (mod == 0u && rm == 5u) {
        // RIP-relative addressing in 64-bit mode
        out_rm.mem.rip_relative = true;
        out_rm.mem.base = X86Reg::NONE;
        int32_t disp32 = 0;
        if (!br.read_i32(disp32)) return false;
        out_rm.mem.disp = disp32;
        return true;
    } else {
        out_rm.mem.base = static_cast<X86Reg>(base_reg);
    }

    if (mod == 1u) {
        int8_t disp8 = 0;
        if (!br.read_i8(disp8)) return false;
        out_rm.mem.disp = disp8;
    } else if (mod == 2u) {
        int32_t disp32 = 0;
        if (!br.read_i32(disp32)) return false;
        out_rm.mem.disp = disp32;
    }
    return true;
}

uint8_t gp_op_size(const PrefixState& pfx, bool default_64 = false) {
    if (pfx.rex_w) return 8;
    if (pfx.has_66) return 2;
    return default_64 ? 8 : 4;
}

InstOp alu_op_from_reg(uint8_t idx) {
    static constexpr InstOp kAluTable[8] = {
        InstOp::Add, InstOp::Or, InstOp::Adc, InstOp::Sbb,
        InstOp::And, InstOp::Sub, InstOp::Xor, InstOp::Cmp,
    };
    return kAluTable[idx & 7u];
}

InstOp shift_op_from_reg(uint8_t idx) {
    switch (idx & 7u) {
    case 0: return InstOp::Rol;
    case 1: return InstOp::Ror;
    case 4: return InstOp::Shl;
    case 5: return InstOp::Shr;
    case 7: return InstOp::Sar;
    default: return InstOp::Invalid;
    }
}

bool decode_two_byte_0f(ByteReader& br, const PrefixState& pfx, DecodedInst& inst) {
    uint8_t op2 = 0;
    if (!br.read_u8(op2)) return false;

    const uint8_t reg_w = gp_op_size(pfx);

    // Multi-byte NOP: 0F 1F /0
    if (op2 == 0x1Fu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        Operand rm{};
        if (!decode_modrm_rm(br, pfx, modrm, reg_w, false, rm)) return false;
        inst.op = InstOp::Nop;
        return true;
    }

    // SYSCALL: 0F 05
    if (op2 == 0x05u) {
        inst.op = InstOp::Syscall;
        return true;
    }

    // UD2: 0F 0B
    if (op2 == 0x0Bu) {
        inst.op = InstOp::Ud2;
        return true;
    }

    // Jcc rel32: 0F 80..8F
    if (op2 >= 0x80u && op2 <= 0x8Fu) {
        int32_t rel = 0;
        if (!br.read_i32(rel)) return false;
        inst.op = InstOp::Jcc;
        inst.cc = static_cast<CondCode>(op2 & 0xFu);
        inst.op_size = 8;
        inst.op_count = 1;
        inst.ops[0] = make_imm(rel, 8);
        return true;
    }

    // CMOVcc r, r/m: 0F 40..4F
    if (op2 >= 0x40u && op2 <= 0x4Fu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::Cmovcc;
        inst.cc = static_cast<CondCode>(op2 & 0xFu);
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1]);
    }

    // SETcc r/m8: 0F 90..9F
    if (op2 >= 0x90u && op2 <= 0x9Fu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::Setcc;
        inst.cc = static_cast<CondCode>(op2 & 0xFu);
        inst.op_size = 1;
        inst.op_count = 1;
        return decode_modrm_rm(br, pfx, modrm, 1, false, inst.ops[0]);
    }

    // Fences: 0F AE /5 LFENCE, /6 MFENCE, /7 SFENCE (mod == 3)
    if (op2 == 0xAEu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (((modrm >> 6) & 3u) != 3u) return false;
        uint8_t reg_op = (modrm >> 3) & 7u;
        if (reg_op == 5u) inst.op = InstOp::Lfence;
        else if (reg_op == 6u) inst.op = InstOp::Mfence;
        else if (reg_op == 7u) inst.op = InstOp::Sfence;
        else return false;
        return true;
    }

    // IMUL r, r/m: 0F AF
    if (op2 == 0xAFu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::Imul;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1]);
    }

    // CMPXCHG r/m, r: 0F B0 (byte) / 0F B1 (word/dword/qword)
    if (op2 == 0xB0u || op2 == 0xB1u) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = (op2 == 0xB0u) ? 1 : reg_w;
        inst.op = InstOp::Cmpxchg;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return false;
        inst.ops[1] = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
        return true;
    }

    // XADD r/m, r: 0F C0 (byte) / 0F C1 (word/dword/qword)
    if (op2 == 0xC0u || op2 == 0xC1u) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = (op2 == 0xC0u) ? 1 : reg_w;
        inst.op = InstOp::Xadd;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return false;
        inst.ops[1] = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
        return true;
    }

    // MOVZX / MOVSX: 0F B6, 0F B7, 0F BE, 0F BF
    if (op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t src_w = (op2 == 0xB6u || op2 == 0xBEu) ? 1 : 2;
        inst.op = (op2 == 0xB6u || op2 == 0xB7u) ? InstOp::Movzx : InstOp::Movsx;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, src_w, false, inst.ops[1]);
    }

    // POPCNT (F3 0F B8), TZCNT (F3 0F BC) / BSF (0F BC), LZCNT (F3 0F BD) / BSR (0F BD)
    if (op2 == 0xB8u && pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::Popcnt;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1]);
    }
    if (op2 == 0xBCu || op2 == 0xBDu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op2 == 0xBCu) inst.op = pfx.has_f3 ? InstOp::Tzcnt : InstOp::Bsf;
        else inst.op = pfx.has_f3 ? InstOp::Lzcnt : InstOp::Bsr;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1]);
    }

    // BT / BTS / BTR / BTC r/m, r: 0F A3 / AB / B3 / BB
    if (op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op2 == 0xA3u) inst.op = InstOp::Bt;
        else if (op2 == 0xABu) inst.op = InstOp::Bts;
        else if (op2 == 0xB3u) inst.op = InstOp::Btr;
        else inst.op = InstOp::Btc;
        inst.op_size = reg_w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[0])) return false;
        inst.ops[1] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        return true;
    }

    // BT/BTS/BTR/BTC r/m, imm8: 0F BA /4..7
    if (op2 == 0xBAu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t sub = (modrm >> 3) & 7u;
        if (sub == 4u) inst.op = InstOp::Bt;
        else if (sub == 5u) inst.op = InstOp::Bts;
        else if (sub == 6u) inst.op = InstOp::Btr;
        else if (sub == 7u) inst.op = InstOp::Btc;
        else return false;
        inst.op_size = reg_w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[0])) return false;
        uint8_t imm8 = 0;
        if (!br.read_u8(imm8)) return false;
        inst.ops[1] = make_imm(imm8, 1);
        return true;
    }

    // BSWAP r32/r64: 0F C8..CF
    if (op2 >= 0xC8u && op2 <= 0xCFu) {
        uint8_t w = pfx.rex_w ? 8 : 4;
        inst.op = InstOp::Bswap;
        inst.op_size = w;
        inst.op_count = 1;
        inst.ops[0] = make_gpr(op2 & 7u, w, pfx.rex_b, pfx.has_rex);
        return true;
    }

    // CPUID: 0F A2, RDTSC: 0F 31
    if (op2 == 0xA2u || op2 == 0x31u) {
        inst.op = (op2 == 0xA2u) ? InstOp::Cpuid : InstOp::Rdtsc;
        inst.op_count = 0;
        return true;
    }

    // ENDBR64: F3 0F 1E FA (decode cleanly as NOP)
    if (op2 == 0x1Eu && pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm) || modrm != 0xFAu) return false;
        inst.op = InstOp::Nop;
        return true;
    }

    // COMISS/COMISD (0F 2F) and UCOMISS/UCOMISD (0F 2E)
    if (op2 == 0x2Eu || op2 == 0x2Fu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = pfx.has_66 ? 8 : 4;
        if (op2 == 0x2Eu) inst.op = pfx.has_66 ? InstOp::Ucomisd : InstOp::Ucomiss;
        else inst.op = pfx.has_66 ? InstOp::Comisd : InstOp::Comiss;
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, w, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, w, true, inst.ops[1]);
    }

    // CVTSI2SS/CVTSI2SD (F3/F2 0F 2A) and CVTTSS2SI/CVTTSD2SI (F3/F2 0F 2C)
    if ((op2 == 0x2Au || op2 == 0x2Cu) && (pfx.has_f3 || pfx.has_f2)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t gpr_w = pfx.rex_w ? 8 : 4;
        uint8_t fp_w = pfx.has_f3 ? 4 : 8;
        if (op2 == 0x2Au) {
            inst.op = pfx.has_f3 ? InstOp::Cvtsi2ss : InstOp::Cvtsi2sd;
            inst.op_size = gpr_w;
            inst.op_count = 2;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, fp_w, pfx.rex_r);
            return decode_modrm_rm(br, pfx, modrm, gpr_w, false, inst.ops[1]);
        }
        inst.op = pfx.has_f3 ? InstOp::Cvttss2si : InstOp::Cvttsd2si;
        inst.op_size = gpr_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, gpr_w, pfx.rex_r, pfx.has_rex);
        return decode_modrm_rm(br, pfx, modrm, fp_w, true, inst.ops[1]);
    }

    // CVTSS2SD (F3 0F 5A) / CVTSD2SS (F2 0F 5A)
    if (op2 == 0x5Au && (pfx.has_f3 || pfx.has_f2)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t src_w = pfx.has_f3 ? 4 : 8;
        uint8_t dst_w = pfx.has_f3 ? 8 : 4;
        inst.op = pfx.has_f3 ? InstOp::Cvtss2sd : InstOp::Cvtsd2ss;
        inst.op_size = src_w;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, dst_w, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, src_w, true, inst.ops[1]);
    }

    // MOVDDUP xmm, xmm/m64: F2 0F 12 /r
    if (op2 == 0x12u && pfx.has_f2) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::Movddup;
        inst.op_size = 8;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, 8, true, inst.ops[1]);
    }

    // Baseline SSE/SSE2 data & arithmetic instructions
    if (op2 == 0x10u || op2 == 0x11u || op2 == 0x28u || op2 == 0x29u ||
        op2 == 0x6Fu || op2 == 0x7Fu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = 16;
        if (op2 == 0x10u || op2 == 0x11u) {
            if (pfx.has_f3) {
                inst.op = InstOp::Movss;
                w = 4;
            } else if (pfx.has_f2) {
                inst.op = InstOp::MovsdScalar;
                w = 8;
            } else if (pfx.has_66) {
                inst.op = InstOp::Movupd;
                w = 16;
            } else {
                inst.op = InstOp::Movups;
                w = 16;
            }
        } else if (op2 == 0x28u || op2 == 0x29u) {
            inst.op = pfx.has_66 ? InstOp::Movapd : InstOp::Movaps;
            w = 16;
        } else {
            if (pfx.has_f3) inst.op = InstOp::Movdqu;
            else if (pfx.has_66) inst.op = InstOp::Movdqa;
            else return false;
            w = 16;
        }
        inst.op_size = w;
        inst.op_count = 2;
        bool is_store = (op2 == 0x11u || op2 == 0x29u || op2 == 0x7Fu);
        Operand reg_op = make_xmm((modrm >> 3) & 7u, w, pfx.rex_r);
        Operand rm_op{};
        if (!decode_modrm_rm(br, pfx, modrm, w, true, rm_op)) return false;
        inst.ops[0] = is_store ? rm_op : reg_op;
        inst.ops[1] = is_store ? reg_op : rm_op;
        return true;
    }

    if (op2 == 0x54u || op2 == 0x56u || op2 == 0x57u || op2 == 0x58u ||
        op2 == 0x59u || op2 == 0x5Cu || op2 == 0x5Eu || op2 == 0xEFu) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = 16;
        if (op2 == 0x54u) {
            inst.op = pfx.has_66 ? InstOp::Andpd : InstOp::Andps;
        } else if (op2 == 0x56u) {
            inst.op = pfx.has_66 ? InstOp::Orpd : InstOp::Orps;
        } else if (op2 == 0x57u) {
            inst.op = pfx.has_66 ? InstOp::Xorpd : InstOp::Xorps;
        } else if (op2 == 0xEFu) {
            if (!pfx.has_66) return false;
            inst.op = InstOp::Pxor;
        } else if (op2 == 0x58u) {
            if (pfx.has_f3) { inst.op = InstOp::Addss; w = 4; }
            else if (pfx.has_f2) { inst.op = InstOp::Addsd; w = 8; }
            else if (pfx.has_66) { inst.op = InstOp::Addpd; }
            else { inst.op = InstOp::Addps; }
        } else if (op2 == 0x59u) {
            if (pfx.has_f3) { inst.op = InstOp::Mulss; w = 4; }
            else if (pfx.has_f2) { inst.op = InstOp::Mulsd; w = 8; }
            else if (pfx.has_66) { inst.op = InstOp::Mulpd; }
            else { inst.op = InstOp::Mulps; }
        } else if (op2 == 0x5Cu) {
            if (pfx.has_f3) { inst.op = InstOp::Subss; w = 4; }
            else if (pfx.has_f2) { inst.op = InstOp::Subsd; w = 8; }
            else if (pfx.has_66) { inst.op = InstOp::Subpd; }
            else { inst.op = InstOp::Subps; }
        } else {
            if (pfx.has_f3) { inst.op = InstOp::Divss; w = 4; }
            else if (pfx.has_f2) { inst.op = InstOp::Divsd; w = 8; }
            else if (pfx.has_66) { inst.op = InstOp::Divpd; }
            else { inst.op = InstOp::Divps; }
        }
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, w, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, w, true, inst.ops[1]);
    }

    // MOVQ xmm/m64, xmm: 66 0F D6
    if (op2 == 0xD6u && pfx.has_66) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        inst.op = InstOp::MovqFromXmm;
        inst.op_size = 8;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, 8, true, inst.ops[0])) return false;
        inst.ops[1] = make_xmm((modrm >> 3) & 7u, 8, pfx.rex_r);
        return true;
    }

    // MOVD / MOVQ xmm <-> gpr/mem: 66 0F 6E, 66 0F 7E, F3 0F 7E
    if ((op2 == 0x6Eu || op2 == 0x7Eu) && (pfx.has_66 || (op2 == 0x7Eu && pfx.has_f3))) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        uint8_t w = (pfx.rex_w || pfx.has_f3) ? 8 : 4;
        if (op2 == 0x6Eu) {
            inst.op = (w == 8) ? InstOp::MovqToXmm : InstOp::MovdToXmm;
            inst.op_size = w;
            inst.op_count = 2;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, w, pfx.rex_r);
            return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[1]);
        }
        if (pfx.has_f3) {
            inst.op = InstOp::MovqToXmm;
            inst.op_size = 8;
            inst.op_count = 2;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 8, pfx.rex_r);
            return decode_modrm_rm(br, pfx, modrm, 8, true, inst.ops[1]);
        }
        inst.op = (w == 8) ? InstOp::MovqFromXmm : InstOp::MovdFromXmm;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return false;
        inst.ops[1] = make_xmm((modrm >> 3) & 7u, w, pfx.rex_r);
        return true;
    }

    // SSE2 packed integer / unpack:
    // 66 0F {14, 15, 60, 61, 62, 67, 68, 6B, 6C, 74, 76, D4, DB, DE, DF, EB, FB, FC, FE}
    if ((op2 == 0x14u || op2 == 0x15u || op2 == 0x60u || op2 == 0x61u ||
         op2 == 0x62u || op2 == 0x67u || op2 == 0x68u || op2 == 0x6Bu ||
         op2 == 0x6Cu || op2 == 0x74u || op2 == 0x76u || op2 == 0xD4u ||
         op2 == 0xDBu || op2 == 0xDEu || op2 == 0xDFu || op2 == 0xEBu ||
         op2 == 0xFBu || op2 == 0xFCu || op2 == 0xFEu) &&
        pfx.has_66) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op2 == 0x14u) inst.op = InstOp::Unpcklpd;
        else if (op2 == 0x15u) inst.op = InstOp::Unpckhpd;
        else if (op2 == 0x60u) inst.op = InstOp::Punpcklbw;
        else if (op2 == 0x61u) inst.op = InstOp::Punpcklwd;
        else if (op2 == 0x62u) inst.op = InstOp::Punpckldq;
        else if (op2 == 0x67u) inst.op = InstOp::Packuswb;
        else if (op2 == 0x68u) inst.op = InstOp::Punpckhbw;
        else if (op2 == 0x6Bu) inst.op = InstOp::Packssdw;
        else if (op2 == 0x6Cu) inst.op = InstOp::Punpcklqdq;
        else if (op2 == 0x74u) inst.op = InstOp::Pcmpeqb;
        else if (op2 == 0x76u) inst.op = InstOp::Pcmpeqd;
        else if (op2 == 0xD4u) inst.op = InstOp::Paddq;
        else if (op2 == 0xDBu) inst.op = InstOp::Pand;
        else if (op2 == 0xDEu) inst.op = InstOp::Pmaxub;
        else if (op2 == 0xDFu) inst.op = InstOp::Pandn;
        else if (op2 == 0xEBu) inst.op = InstOp::Por;
        else if (op2 == 0xFCu) inst.op = InstOp::Paddb;
        else if (op2 == 0xFEu) inst.op = InstOp::Paddd;
        else inst.op = InstOp::Psubq;
        inst.op_size = 16;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1]);
    }

    // UNPCKLPS xmm1, xmm2/m128 (0F 14 /r) and MOVLHPS xmm1, xmm2 (0F 16 /r, mod==3)
    if ((op2 == 0x14u || op2 == 0x16u) && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op2 == 0x16u && ((modrm >> 6) & 3u) != 3u) return false;
        inst.op = (op2 == 0x14u) ? InstOp::Unpcklps : InstOp::Movlhps;
        inst.op_size = 16;
        inst.op_count = 2;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
        return decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1]);
    }

    // PSHUFD (66 0F 70 /r ib), PSHUFLW (F2 0F 70 /r ib), PSHUFHW (F3 0F 70 /r ib), SHUFPS (0F C6 /r ib)
    if ((op2 == 0x70u && (pfx.has_66 || pfx.has_f2 || pfx.has_f3)) ||
        (op2 == 0xC6u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op2 == 0xC6u) inst.op = InstOp::Shufps;
        else if (pfx.has_66) inst.op = InstOp::Pshufd;
        else if (pfx.has_f3) inst.op = InstOp::Pshufhw;
        else inst.op = InstOp::Pshuflw;
        inst.op_size = 16;
        inst.op_count = 3;
        inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
        if (!decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1])) return false;
        uint8_t imm8 = 0;
        if (!br.read_u8(imm8)) return false;
        inst.ops[2] = make_imm(imm8, 1);
        return true;
    }

    // MOVMSKPS r32, xmm (0F 50 /r) and PMOVMSKB r32, xmm (66 0F D7 /r)
    if ((op2 == 0x50u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) ||
        (op2 == 0xD7u && pfx.has_66)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (((modrm >> 6) & 3u) != 3u) return false;
        inst.op = (op2 == 0x50u) ? InstOp::Movmskps : InstOp::Pmovmskb;
        inst.op_size = 4;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, 4, pfx.rex_r, pfx.has_rex);
        inst.ops[1] = make_xmm(modrm & 7u, 16, pfx.rex_b);
        return true;
    }

    // PSLLQ / PSRLQ xmm, imm8: 66 0F 73 /6 ib, /2 ib
    if (op2 == 0x73u && pfx.has_66) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm) || (modrm & 0xC0u) != 0xC0u) return false;
        const uint8_t reg_ext = (modrm >> 3) & 7u;
        if (reg_ext != 2u && reg_ext != 6u) return false;
        uint8_t imm8 = 0;
        if (!br.read_u8(imm8)) return false;
        inst.op = (reg_ext == 6u) ? InstOp::Psllq : InstOp::Psrlq;
        inst.op_size = 16;
        inst.op_count = 2;
        inst.ops[0] = make_xmm(modrm & 7u, 16, pfx.rex_b);
        inst.ops[1] = make_imm(imm8, 1);
        return true;
    }

    // 3-byte opcode escape 0F 3A (PBLENDW 0x0E, PEXTRQ 0x16)
    if (op2 == 0x3Au && pfx.has_66) {
        uint8_t op3 = 0;
        if (!br.read_u8(op3)) return false;
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (op3 == 0x0Eu) {
            inst.op = InstOp::Pblendw;
            inst.op_size = 16;
            inst.op_count = 3;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            if (!decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op3 == 0x16u && pfx.rex_w) {
            inst.op = InstOp::Pextrq;
            inst.op_size = 8;
            inst.op_count = 3;
            if (!decode_modrm_rm(br, pfx, modrm, 8, false, inst.ops[0])) return false;
            inst.ops[1] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        return false;
    }

    return false;
}

}  // namespace

std::optional<DecodedInst> decode_x86_64(std::span<const uint8_t> bytes, uint64_t runtime_addr) {
    ByteReader br(bytes);
    PrefixState pfx{};

    // Step 1: Parse legacy prefixes (maximum x86 instruction length is 15 bytes)
    uint8_t opc = 0;
    while (true) {
        if (br.pos() >= 15 || !br.read_u8(opc)) return std::nullopt;
        if (opc == 0xF0u) { pfx.has_lock = true; continue; }
        if (opc == 0xF2u) { pfx.has_f2 = true; continue; }
        if (opc == 0xF3u) { pfx.has_f3 = true; continue; }
        if (opc == 0x66u) { pfx.has_66 = true; continue; }
        if (opc == 0x67u) { pfx.has_67 = true; continue; }
        if (opc == 0x64u) { pfx.seg = SegOverride::FS; continue; }
        if (opc == 0x65u) { pfx.seg = SegOverride::GS; continue; }
        if (opc == 0x26u || opc == 0x2Eu || opc == 0x36u || opc == 0x3Eu) continue;
        break;
    }

    // Step 2: Optional REX prefix (0x40..0x4F)
    if (opc >= 0x40u && opc <= 0x4Fu) {
        pfx.has_rex = true;
        pfx.rex_w = (opc >> 3) & 1u;
        pfx.rex_r = (opc >> 2) & 1u;
        pfx.rex_x = (opc >> 1) & 1u;
        pfx.rex_b = opc & 1u;
        if (br.pos() >= 15 || !br.read_u8(opc)) return std::nullopt;
    }

    DecodedInst inst{};
    inst.address = runtime_addr;
    inst.has_lock = pfx.has_lock;
    inst.has_rex = pfx.has_rex;
    inst.has_66 = pfx.has_66;
    inst.has_f2 = pfx.has_f2;
    inst.has_f3 = pfx.has_f3;

    bool ok = false;
    const uint8_t reg_w = gp_op_size(pfx);

    if (opc == 0x0Fu) {
        ok = decode_two_byte_0f(br, pfx, inst);
    } else if ((opc & 0xC0u) == 0x00u && (opc & 0x07u) <= 5u) {
        // Primary ALU groups 00..3D
        const uint8_t alu_idx = (opc >> 3) & 7u;
        const uint8_t low = opc & 7u;
        inst.op = alu_op_from_reg(alu_idx);
        if (low <= 3u) {
            uint8_t modrm = 0;
            if (!br.read_u8(modrm)) return std::nullopt;
            const uint8_t w = (low & 1u) ? reg_w : 1;
            const bool dir_reg_dst = (low >= 2u);
            inst.op_size = w;
            inst.op_count = 2;
            Operand gpr = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
            Operand rm{};
            if (!decode_modrm_rm(br, pfx, modrm, w, false, rm)) return std::nullopt;
            inst.ops[0] = dir_reg_dst ? gpr : rm;
            inst.ops[1] = dir_reg_dst ? rm : gpr;
            ok = true;
        } else {
            const uint8_t w = (low == 5u) ? reg_w : 1;
            const uint8_t imm_w = (w == 8) ? 4 : w;
            int64_t imm = 0;
            if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
            inst.op_size = w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr(0, w, false, pfx.has_rex);
            inst.ops[1] = make_imm(imm, imm_w);
            ok = true;
        }
    } else if (opc >= 0x50u && opc <= 0x5Fu) {
        // PUSH / POP r64/r16
        uint8_t w = pfx.has_66 ? 2 : 8;
        inst.op = (opc < 0x58u) ? InstOp::Push : InstOp::Pop;
        inst.op_size = w;
        inst.op_count = 1;
        inst.ops[0] = make_gpr(opc & 7u, w, pfx.rex_b, pfx.has_rex);
        ok = true;
    } else if (opc == 0x63u) {
        // MOVSXD r, r/m32
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        inst.op = InstOp::Movsxd;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        ok = decode_modrm_rm(br, pfx, modrm, 4, false, inst.ops[1]);
    } else if (opc == 0x68u || opc == 0x6Au) {
        // PUSH imm32/imm8
        int64_t imm = 0;
        uint8_t imm_w = (opc == 0x6Au) ? 1 : (pfx.has_66 ? 2 : 4);
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.op = InstOp::Push;
        inst.op_size = pfx.has_66 ? 2 : 8;
        inst.op_count = 1;
        inst.ops[0] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc == 0x69u || opc == 0x6Bu) {
        // IMUL r, r/m, imm32/imm8
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t imm_w = (opc == 0x6Bu) ? 1 : (reg_w == 8 ? 4 : reg_w);
        inst.op = InstOp::Imul;
        inst.op_size = reg_w;
        inst.op_count = 3;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        if (!decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1])) return std::nullopt;
        int64_t imm = 0;
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.ops[2] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc >= 0x70u && opc <= 0x7Fu) {
        // Jcc rel8
        int8_t rel = 0;
        if (!br.read_i8(rel)) return std::nullopt;
        inst.op = InstOp::Jcc;
        inst.cc = static_cast<CondCode>(opc & 0xFu);
        inst.op_size = 8;
        inst.op_count = 1;
        inst.ops[0] = make_imm(rel, 1);
        ok = true;
    } else if (opc == 0x80u || opc == 0x81u || opc == 0x83u) {
        // Grp1 ALU r/m, imm
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t w = (opc == 0x80u) ? 1 : reg_w;
        uint8_t imm_w = (opc == 0x81u) ? (w == 8 ? 4 : w) : 1;
        inst.op = alu_op_from_reg((modrm >> 3) & 7u);
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
        int64_t imm = 0;
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.ops[1] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc == 0x84u || opc == 0x85u) {
        // TEST r/m, r
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t w = (opc == 0x84u) ? 1 : reg_w;
        inst.op = InstOp::Test;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
        inst.ops[1] = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
        ok = true;
    } else if (opc == 0x86u || opc == 0x87u) {
        // XCHG r, r/m
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t w = (opc == 0x86u) ? 1 : reg_w;
        inst.op = InstOp::Xchg;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
        inst.ops[1] = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
        ok = true;
    } else if (opc >= 0x88u && opc <= 0x8Bu) {
        // MOV r/m <-> r
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t w = (opc & 1u) ? reg_w : 1;
        bool dir_reg_dst = (opc >= 0x8Au);
        inst.op = InstOp::Mov;
        inst.op_size = w;
        inst.op_count = 2;
        Operand gpr = make_gpr((modrm >> 3) & 7u, w, pfx.rex_r, pfx.has_rex);
        Operand rm{};
        if (!decode_modrm_rm(br, pfx, modrm, w, false, rm)) return std::nullopt;
        inst.ops[0] = dir_reg_dst ? gpr : rm;
        inst.ops[1] = dir_reg_dst ? rm : gpr;
        ok = true;
    } else if (opc == 0x8Du) {
        // LEA r, m
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        if (((modrm >> 6) & 3u) == 3u) return std::nullopt;
        inst.op = InstOp::Lea;
        inst.op_size = reg_w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, reg_w, pfx.rex_r, pfx.has_rex);
        ok = decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[1]);
    } else if (opc == 0x8Fu) {
        // POP r/m64 (/0)
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        if (((modrm >> 3) & 7u) != 0u) return std::nullopt;
        uint8_t w = pfx.has_66 ? 2 : 8;
        inst.op = InstOp::Pop;
        inst.op_size = w;
        inst.op_count = 1;
        ok = decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0]);
    } else if (opc >= 0x90u && opc <= 0x97u) {
        // NOP / PAUSE / XCHG rAX, r
        uint8_t idx = opc & 7u;
        if (idx == 0u && !pfx.rex_b) {
            inst.op = pfx.has_f3 ? InstOp::Pause : InstOp::Nop;
            ok = true;
        } else {
            inst.op = InstOp::Xchg;
            inst.op_size = reg_w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr(0, reg_w, false, pfx.has_rex);
            inst.ops[1] = make_gpr(idx, reg_w, pfx.rex_b, pfx.has_rex);
            ok = true;
        }
    } else if (opc == 0x98u || opc == 0x99u) {
        inst.op = (opc == 0x98u) ? InstOp::CbwCwdeCdqe : InstOp::CwdCdqCqo;
        inst.op_size = reg_w;
        ok = true;
    } else if (opc == 0xA4u || opc == 0xA5u) {
        // MOVSB / MOVSW / MOVSD / MOVSQ
        inst.op = InstOp::Movs;
        inst.op_size = (opc == 0xA4u) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xAAu || opc == 0xABu) {
        // STOSB / STOSW / STOSD / STOSQ
        inst.op = InstOp::Stos;
        inst.op_size = (opc == 0xAAu) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xA8u || opc == 0xA9u) {
        // TEST rAX, imm
        uint8_t w = (opc == 0xA8u) ? 1 : reg_w;
        uint8_t imm_w = (w == 8) ? 4 : w;
        int64_t imm = 0;
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.op = InstOp::Test;
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr(0, w, false, pfx.has_rex);
        inst.ops[1] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc >= 0xB0u && opc <= 0xBFu) {
        // MOV r, imm
        bool is_word_plus = (opc >= 0xB8u);
        uint8_t w = is_word_plus ? reg_w : 1;
        uint8_t imm_w = is_word_plus ? reg_w : 1;
        int64_t imm = 0;
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.op = InstOp::Mov;
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = make_gpr(opc & 7u, w, pfx.rex_b, pfx.has_rex);
        inst.ops[1] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc == 0xC0u || opc == 0xC1u || opc == 0xD0u || opc == 0xD1u ||
               opc == 0xD2u || opc == 0xD3u) {
        // Grp2 Shift/Rotate r/m, imm8 / 1 / CL
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        inst.op = shift_op_from_reg((modrm >> 3) & 7u);
        if (inst.op == InstOp::Invalid) return std::nullopt;
        uint8_t w = (opc & 1u) ? reg_w : 1;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
        if (opc == 0xC0u || opc == 0xC1u) {
            uint8_t cnt = 0;
            if (!br.read_u8(cnt)) return std::nullopt;
            inst.ops[1] = make_imm(cnt, 1);
        } else if (opc == 0xD0u || opc == 0xD1u) {
            inst.ops[1] = make_imm(1, 1);
        } else {
            inst.ops[1] = make_gpr(static_cast<uint8_t>(X86Reg::RCX), 1, false, false);
        }
        ok = true;
    } else if (opc == 0xC3u || opc == 0xC2u) {
        // RET / RET imm16
        inst.op = InstOp::Ret;
        inst.op_size = 8;
        if (opc == 0xC2u) {
            uint16_t imm16 = 0;
            if (!br.read_u16(imm16)) return std::nullopt;
            inst.op_count = 1;
            inst.ops[0] = make_imm(imm16, 2);
        }
        ok = true;
    } else if (opc == 0xC6u || opc == 0xC7u) {
        // MOV r/m, imm (/0)
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        if (((modrm >> 3) & 7u) != 0u) return std::nullopt;
        uint8_t w = (opc == 0xC6u) ? 1 : reg_w;
        uint8_t imm_w = (w == 8) ? 4 : w;
        inst.op = InstOp::Mov;
        inst.op_size = w;
        inst.op_count = 2;
        if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
        int64_t imm = 0;
        if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
        inst.ops[1] = make_imm(imm, imm_w);
        ok = true;
    } else if (opc == 0xC9u) {
        // LEAVE
        inst.op = InstOp::Leave;
        inst.op_size = 8;
        ok = true;
    } else if (opc == 0xCCu) {
        inst.op = InstOp::Int3;
        ok = true;
    } else if (opc == 0xE8u || opc == 0xE9u || opc == 0xEBu) {
        // CALL rel32, JMP rel32, JMP rel8
        inst.op = (opc == 0xE8u) ? InstOp::Call : InstOp::Jmp;
        inst.op_size = 8;
        inst.op_count = 1;
        if (opc == 0xEBu) {
            int8_t rel8 = 0;
            if (!br.read_i8(rel8)) return std::nullopt;
            inst.ops[0] = make_imm(rel8, 1);
        } else {
            int32_t rel32 = 0;
            if (!br.read_i32(rel32)) return std::nullopt;
            inst.ops[0] = make_imm(rel32, 4);
        }
        ok = true;
    } else if (opc == 0xF6u || opc == 0xF7u) {
        // Grp3: TEST /0 /1, NOT /2, NEG /3, MUL /4, IMUL /5
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t sub = (modrm >> 3) & 7u;
        uint8_t w = (opc == 0xF6u) ? 1 : reg_w;
        inst.op_size = w;
        if (sub == 0u || sub == 1u) {
            inst.op = InstOp::Test;
            inst.op_count = 2;
            if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return std::nullopt;
            uint8_t imm_w = (w == 8) ? 4 : w;
            int64_t imm = 0;
            if (!br.read_imm_sext(imm_w, imm)) return std::nullopt;
            inst.ops[1] = make_imm(imm, imm_w);
            ok = true;
        } else if (sub >= 2u && sub <= 7u) {
            if (sub == 2u) inst.op = InstOp::Not;
            else if (sub == 3u) inst.op = InstOp::Neg;
            else if (sub == 4u) inst.op = InstOp::Mul;
            else if (sub == 5u) inst.op = InstOp::Imul;
            else if (sub == 6u) inst.op = InstOp::Div;
            else inst.op = InstOp::Idiv;
            inst.op_count = 1;
            ok = decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0]);
        }
    } else if (opc == 0xFCu || opc == 0xFDu) {
        inst.op = (opc == 0xFCu) ? InstOp::Cld : InstOp::Std;
        ok = true;
    } else if (opc == 0xFEu || opc == 0xFFu) {
        // Grp4/5: INC /0, DEC /1, CALL /2, JMP /4, PUSH /6
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        uint8_t sub = (modrm >> 3) & 7u;
        if (opc == 0xFEu) {
            if (sub > 1u) return std::nullopt;
            inst.op = (sub == 0u) ? InstOp::Inc : InstOp::Dec;
            inst.op_size = 1;
            inst.op_count = 1;
            ok = decode_modrm_rm(br, pfx, modrm, 1, false, inst.ops[0]);
        } else {
            if (sub == 0u || sub == 1u) {
                inst.op = (sub == 0u) ? InstOp::Inc : InstOp::Dec;
                inst.op_size = reg_w;
                inst.op_count = 1;
                ok = decode_modrm_rm(br, pfx, modrm, reg_w, false, inst.ops[0]);
            } else if (sub == 2u || sub == 4u || sub == 6u) {
                if (sub == 2u) inst.op = InstOp::Call;
                else if (sub == 4u) inst.op = InstOp::Jmp;
                else inst.op = InstOp::Push;
                inst.op_size = 8;
                inst.op_count = 1;
                ok = decode_modrm_rm(br, pfx, modrm, 8, false, inst.ops[0]);
            }
        }
    }

    if (!ok || br.pos() > 15u) return std::nullopt;
    inst.length = static_cast<uint8_t>(br.pos());
    return inst;
}

uint64_t defined_rflags_mask(const DecodedInst& inst) {
    // Spec: Intel SDM Vol. 2A/2B RFLAGS affected tables per instruction
    switch (inst.op) {
    case InstOp::Add:
    case InstOp::Adc:
    case InstOp::Sub:
    case InstOp::Sbb:
    case InstOp::Cmp:
    case InstOp::Neg:
    case InstOp::Xadd:
    case InstOp::Cmpxchg:
        return rflags::ARITH_MASK;
    case InstOp::Inc:
    case InstOp::Dec:
        // INC and DEC leave CF untouched; all remaining arithmetic flags are defined
        return rflags::ARITH_MASK;
    case InstOp::And:
    case InstOp::Or:
    case InstOp::Xor:
    case InstOp::Test:
        // AF is architecturally undefined after logical bitwise operations
        return rflags::CF | rflags::PF | rflags::ZF | rflags::SF | rflags::OF;
    case InstOp::Mul:
    case InstOp::Imul:
        // PF, AF, ZF, SF are architecturally undefined after MUL/IMUL
        return rflags::CF | rflags::OF;
    case InstOp::Shl:
    case InstOp::Shr:
    case InstOp::Sar:
        // AF is undefined; OF is only defined when immediate count == 1
        if (inst.ops[1].kind == OperandKind::Imm && (inst.ops[1].imm & 63) == 1) {
            return rflags::CF | rflags::PF | rflags::ZF | rflags::SF | rflags::OF;
        }
        return rflags::CF | rflags::PF | rflags::ZF | rflags::SF;
    case InstOp::Rol:
    case InstOp::Ror:
        if (inst.ops[1].kind == OperandKind::Imm && (inst.ops[1].imm & 63) == 1) {
            return rflags::CF | rflags::OF | rflags::PF | rflags::AF | rflags::ZF | rflags::SF;
        }
        return rflags::CF | rflags::PF | rflags::AF | rflags::ZF | rflags::SF;
    case InstOp::Bsf:
    case InstOp::Bsr:
        return rflags::ZF;
    case InstOp::Tzcnt:
    case InstOp::Lzcnt:
        return rflags::CF | rflags::ZF;
    case InstOp::Popcnt:
        return rflags::ARITH_MASK;
    case InstOp::Bt:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc:
        // CF is set to old bit; ZF is unchanged
        return rflags::CF | rflags::ZF;
    default:
        return rflags::ARITH_MASK;
    }
}

std::string_view op_name(InstOp op) {
    switch (op) {
    case InstOp::Invalid: return "invalid";
    case InstOp::Mov: return "mov";
    case InstOp::Movzx: return "movzx";
    case InstOp::Movsx: return "movsx";
    case InstOp::Movsxd: return "movsxd";
    case InstOp::Lea: return "lea";
    case InstOp::Xchg: return "xchg";
    case InstOp::Push: return "push";
    case InstOp::Pop: return "pop";
    case InstOp::Cmovcc: return "cmovcc";
    case InstOp::Setcc: return "setcc";
    case InstOp::CbwCwdeCdqe: return "cdqe";
    case InstOp::CwdCdqCqo: return "cqo";
    case InstOp::Add: return "add";
    case InstOp::Or: return "or";
    case InstOp::Adc: return "adc";
    case InstOp::Sbb: return "sbb";
    case InstOp::And: return "and";
    case InstOp::Sub: return "sub";
    case InstOp::Xor: return "xor";
    case InstOp::Cmp: return "cmp";
    case InstOp::Test: return "test";
    case InstOp::Not: return "not";
    case InstOp::Neg: return "neg";
    case InstOp::Inc: return "inc";
    case InstOp::Dec: return "dec";
    case InstOp::Mul: return "mul";
    case InstOp::Imul: return "imul";
    case InstOp::Div: return "div";
    case InstOp::Idiv: return "idiv";
    case InstOp::Shl: return "shl";
    case InstOp::Shr: return "shr";
    case InstOp::Sar: return "sar";
    case InstOp::Rol: return "rol";
    case InstOp::Ror: return "ror";
    case InstOp::Bswap: return "bswap";
    case InstOp::Bsf: return "bsf";
    case InstOp::Bsr: return "bsr";
    case InstOp::Tzcnt: return "tzcnt";
    case InstOp::Lzcnt: return "lzcnt";
    case InstOp::Popcnt: return "popcnt";
    case InstOp::Bt: return "bt";
    case InstOp::Bts: return "bts";
    case InstOp::Btr: return "btr";
    case InstOp::Btc: return "btc";
    case InstOp::Cmpxchg: return "cmpxchg";
    case InstOp::Xadd: return "xadd";
    case InstOp::Jmp: return "jmp";
    case InstOp::Jcc: return "jcc";
    case InstOp::Call: return "call";
    case InstOp::Ret: return "ret";
    case InstOp::Leave: return "leave";
    case InstOp::Cld: return "cld";
    case InstOp::Std: return "std";
    case InstOp::Movs: return "movs";
    case InstOp::Stos: return "stos";
    case InstOp::Nop: return "nop";
    case InstOp::Syscall: return "syscall";
    case InstOp::Int3: return "int3";
    case InstOp::Ud2: return "ud2";
    case InstOp::Mfence: return "mfence";
    case InstOp::Lfence: return "lfence";
    case InstOp::Sfence: return "sfence";
    case InstOp::Pause: return "pause";
    case InstOp::Movaps: return "movaps";
    case InstOp::Movups: return "movups";
    case InstOp::Movapd: return "movapd";
    case InstOp::Movupd: return "movupd";
    case InstOp::Movdqa: return "movdqa";
    case InstOp::Movdqu: return "movdqu";
    case InstOp::Movss: return "movss";
    case InstOp::MovsdScalar: return "movsd";
    case InstOp::Addps: return "addps";
    case InstOp::Addpd: return "addpd";
    case InstOp::Addss: return "addss";
    case InstOp::Addsd: return "addsd";
    case InstOp::Subps: return "subps";
    case InstOp::Subpd: return "subpd";
    case InstOp::Subss: return "subss";
    case InstOp::Subsd: return "subsd";
    case InstOp::Mulps: return "mulps";
    case InstOp::Mulpd: return "mulpd";
    case InstOp::Mulss: return "mulss";
    case InstOp::Mulsd: return "mulsd";
    case InstOp::Divps: return "divps";
    case InstOp::Divpd: return "divpd";
    case InstOp::Divss: return "divss";
    case InstOp::Divsd: return "divsd";
    case InstOp::Xorps: return "xorps";
    case InstOp::Xorpd: return "xorpd";
    case InstOp::Andps: return "andps";
    case InstOp::Andpd: return "andpd";
    case InstOp::Orps: return "orps";
    case InstOp::Orpd: return "orpd";
    case InstOp::Pxor: return "pxor";
    case InstOp::Comiss: return "comiss";
    case InstOp::Comisd: return "comisd";
    case InstOp::Ucomiss: return "ucomiss";
    case InstOp::Ucomisd: return "ucomisd";
    case InstOp::Cvtsi2ss: return "cvtsi2ss";
    case InstOp::Cvtsi2sd: return "cvtsi2sd";
    case InstOp::Cvttss2si: return "cvttss2si";
    case InstOp::Cvttsd2si: return "cvttsd2si";
    case InstOp::Cvtss2sd: return "cvtss2sd";
    case InstOp::Cvtsd2ss: return "cvtsd2ss";
    case InstOp::MovdToXmm: return "movd";
    case InstOp::MovdFromXmm: return "movd";
    case InstOp::MovqToXmm: return "movq";
    case InstOp::MovqFromXmm: return "movq";
    case InstOp::Movddup: return "movddup";
    case InstOp::Paddq: return "paddq";
    case InstOp::Psubq: return "psubq";
    case InstOp::Pcmpeqd: return "pcmpeqd";
    case InstOp::Punpckldq: return "punpckldq";
    case InstOp::Unpcklpd: return "unpcklpd";
    case InstOp::Unpckhpd: return "unpckhpd";
    case InstOp::Psllq: return "psllq";
    case InstOp::Psrlq: return "psrlq";
    case InstOp::Pextrq: return "pextrq";
    case InstOp::Pblendw: return "pblendw";
    case InstOp::Paddd: return "paddd";
    case InstOp::Pshufd: return "pshufd";
    case InstOp::Pand: return "pand";
    case InstOp::Pandn: return "pandn";
    case InstOp::Por: return "por";
    case InstOp::Paddb: return "paddb";
    case InstOp::Pmaxub: return "pmaxub";
    case InstOp::Pcmpeqb: return "pcmpeqb";
    case InstOp::Punpcklbw: return "punpcklbw";
    case InstOp::Punpcklwd: return "punpcklwd";
    case InstOp::Pshuflw: return "pshuflw";
    case InstOp::Shufps: return "shufps";
    case InstOp::Movmskps: return "movmskps";
    case InstOp::Unpcklps: return "unpcklps";
    case InstOp::Movlhps: return "movlhps";
    case InstOp::Packuswb: return "packuswb";
    case InstOp::Punpckhbw: return "punpckhbw";
    case InstOp::Pshufhw: return "pshufhw";
    case InstOp::Punpcklqdq: return "punpcklqdq";
    case InstOp::Packssdw: return "packssdw";
    case InstOp::Pmovmskb: return "pmovmskb";
    case InstOp::Cpuid: return "cpuid";
    case InstOp::Rdtsc: return "rdtsc";
    }
    return "unknown";
}

}  // namespace openrosetta::core
