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
    bool is_32bit = false;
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

Operand make_mm(uint8_t raw_idx, uint8_t width_bytes = 8) {
    Operand op{};
    op.kind = OperandKind::Mm;
    op.width_bytes = width_bytes;
    op.reg = static_cast<uint8_t>(raw_idx & 7u);
    return op;
}

Operand make_st(uint8_t idx) {
    Operand op{};
    op.kind = OperandKind::St;
    op.width_bytes = 8;
    op.reg = static_cast<uint8_t>(idx & 7u);
    return op;
}

Operand make_imm(int64_t val, uint8_t width_bytes) {
    Operand op{};
    op.kind = OperandKind::Imm;
    op.width_bytes = width_bytes;
    op.imm = val;
    return op;
}

enum class RmRegKind : uint8_t {
    Gpr = 0,
    Xmm = 1,
    Mm = 2,
};

bool decode_modrm_rm_kind(
    ByteReader& br, const PrefixState& pfx, uint8_t modrm, uint8_t width_bytes,
    RmRegKind reg_kind, Operand& out_rm) {
    const uint8_t mod = (modrm >> 6) & 3u;
    const uint8_t rm = modrm & 7u;

    if (mod == 3u) {
        if (reg_kind == RmRegKind::Xmm) out_rm = make_xmm(rm, width_bytes, pfx.rex_b);
        else if (reg_kind == RmRegKind::Mm) out_rm = make_mm(rm, width_bytes);
        else out_rm = make_gpr(rm, width_bytes, pfx.rex_b, pfx.has_rex);
        return true;
    }

    out_rm = Operand{};
    out_rm.kind = OperandKind::Mem;
    out_rm.width_bytes = width_bytes;
    out_rm.mem.addr_size = pfx.is_32bit ? (pfx.has_67 ? 2 : 4) : (pfx.has_67 ? 4 : 8);
    if (out_rm.mem.addr_size == 2) return false;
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
        // In 64-bit mode mod==0 rm==5 is RIP-relative; in 32-bit mode it is absolute [disp32].
        if (pfx.is_32bit) {
            out_rm.mem.rip_relative = false;
            out_rm.mem.base = X86Reg::NONE;
            uint32_t disp32 = 0;
            if (!br.read_u32(disp32)) return false;
            out_rm.mem.disp = static_cast<int64_t>(disp32);
        } else {
            out_rm.mem.rip_relative = true;
            out_rm.mem.base = X86Reg::NONE;
            int32_t disp32 = 0;
            if (!br.read_i32(disp32)) return false;
            out_rm.mem.disp = disp32;
        }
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

bool decode_modrm_rm(
    ByteReader& br, const PrefixState& pfx, uint8_t modrm, uint8_t width_bytes,
    bool is_xmm, Operand& out_rm) {
    return decode_modrm_rm_kind(
        br, pfx, modrm, width_bytes, is_xmm ? RmRegKind::Xmm : RmRegKind::Gpr, out_rm);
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
        inst.op_size = pfx.is_32bit ? 4 : 8;
        inst.op_count = 1;
        inst.ops[0] = make_imm(rel, 4);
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

    // CMPXCHG8B m64 / CMPXCHG16B m128: 0F C7 /1
    if (op2 == 0xC7u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const uint8_t mod = (modrm >> 6) & 3u;
        const uint8_t sub = (modrm >> 3) & 7u;
        if (mod == 3u || sub != 1u) return false;
        const bool is16 = (!pfx.is_32bit && pfx.rex_w != 0);
        const uint8_t w = is16 ? 16 : 8;
        inst.op = is16 ? InstOp::Cmpxchg16b : InstOp::Cmpxchg8b;
        inst.op_size = w;
        inst.op_count = 1;
        return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0]);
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

    // CPUID: 0F A2, RDTSC: 0F 31, XGETBV: 0F 01 D0
    if (op2 == 0xA2u || op2 == 0x31u) {
        inst.op = (op2 == 0xA2u) ? InstOp::Cpuid : InstOp::Rdtsc;
        inst.op_count = 0;
        return true;
    }
    if (op2 == 0x01u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm) || modrm != 0xD0u) return false;
        inst.op = InstOp::Xgetbv;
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
        ((op2 == 0x6Fu || op2 == 0x7Fu) && (pfx.has_f3 || pfx.has_66))) {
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
        op2 == 0x59u || op2 == 0x5Cu || op2 == 0x5Eu ||
        (op2 == 0xEFu && pfx.has_66 && !pfx.has_f2 && !pfx.has_f3)) {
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
    // and MMX MOVD / MOVQ mm <-> gpr/mem: 0F 6E, 0F 7E (no 66/F2/F3)
    if ((op2 == 0x6Eu || op2 == 0x7Eu) &&
        (pfx.has_66 || (op2 == 0x7Eu && pfx.has_f3) || (!pfx.has_f2 && !pfx.has_f3))) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (!pfx.has_66 && !pfx.has_f3) {
            uint8_t w = pfx.rex_w ? 8 : 4;
            if (op2 == 0x6Eu) {
                inst.op = (w == 8) ? InstOp::MovqToMm : InstOp::MovdToMm;
                inst.op_size = w;
                inst.op_count = 2;
                inst.ops[0] = make_mm((modrm >> 3) & 7u, 8);
                return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[1]);
            }
            inst.op = (w == 8) ? InstOp::MovqFromMm : InstOp::MovdFromMm;
            inst.op_size = w;
            inst.op_count = 2;
            if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[0])) return false;
            inst.ops[1] = make_mm((modrm >> 3) & 7u, 8);
            return true;
        }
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

    // EMMS: 0F 77 (no 66/F2/F3)
    if (op2 == 0x77u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
        inst.op = InstOp::Emms;
        inst.op_count = 0;
        return true;
    }

    // MMX MOVQ mm, mm/m64 (0F 6F) / MOVQ mm/m64, mm (0F 7F) (no 66/F2/F3)
    if ((op2 == 0x6Fu || op2 == 0x7Fu) && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const bool is_store = (op2 == 0x7Fu);
        inst.op = is_store ? InstOp::MovqFromMm : InstOp::MovqToMm;
        inst.op_size = 8;
        inst.op_count = 2;
        Operand mm_reg = make_mm((modrm >> 3) & 7u, 8);
        Operand mm_rm{};
        if (!decode_modrm_rm_kind(br, pfx, modrm, 8, RmRegKind::Mm, mm_rm)) return false;
        inst.ops[0] = is_store ? mm_rm : mm_reg;
        inst.ops[1] = is_store ? mm_reg : mm_rm;
        return true;
    }

    // SSE2 (66 0F) & MMX (0F) packed integer / unpack ops (Intel SDM Vol. 2A/2B)
    if (!pfx.has_f2 && !pfx.has_f3 &&
        ((pfx.has_66 && (op2 == 0x14u || op2 == 0x15u || op2 == 0x60u || op2 == 0x61u ||
                         op2 == 0x62u || op2 == 0x63u || op2 == 0x64u || op2 == 0x65u ||
                         op2 == 0x66u || op2 == 0x67u || op2 == 0x68u || op2 == 0x69u ||
                         op2 == 0x6Au || op2 == 0x6Bu || op2 == 0x6Cu || op2 == 0x6Du ||
                         op2 == 0x74u || op2 == 0x75u || op2 == 0x76u || op2 == 0xD4u ||
                         op2 == 0xD5u || op2 == 0xDBu || op2 == 0xDEu || op2 == 0xDFu ||
                         op2 == 0xE5u || op2 == 0xEBu || op2 == 0xF4u || op2 == 0xF5u || op2 == 0xF8u ||
                         op2 == 0xF9u || op2 == 0xFAu || op2 == 0xFBu || op2 == 0xFCu ||
                         op2 == 0xFDu || op2 == 0xFEu)) ||
         (!pfx.has_66 && (op2 == 0x60u || op2 == 0x61u || op2 == 0x62u || op2 == 0x63u ||
                          op2 == 0x64u || op2 == 0x65u || op2 == 0x66u || op2 == 0x67u ||
                          op2 == 0x68u || op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Bu ||
                          op2 == 0x74u || op2 == 0x75u || op2 == 0x76u || op2 == 0xD1u ||
                          op2 == 0xD2u || op2 == 0xD3u || op2 == 0xD4u || op2 == 0xD5u ||
                          op2 == 0xDBu || op2 == 0xDFu || op2 == 0xE1u || op2 == 0xE2u ||
                          op2 == 0xE5u || op2 == 0xEBu || op2 == 0xEFu || op2 == 0xF1u ||
                          op2 == 0xF2u || op2 == 0xF3u || op2 == 0xF4u || op2 == 0xF5u || op2 == 0xF8u ||
                          op2 == 0xF9u || op2 == 0xFAu || op2 == 0xFBu || op2 == 0xFCu ||
                          op2 == 0xFDu || op2 == 0xFEu)))) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const bool is_xmm_op = pfx.has_66;
        const uint8_t w = is_xmm_op ? 16 : 8;
        switch (op2) {
        case 0x14u: inst.op = InstOp::Unpcklpd; break;
        case 0x15u: inst.op = InstOp::Unpckhpd; break;
        case 0x60u: inst.op = InstOp::Punpcklbw; break;
        case 0x61u: inst.op = InstOp::Punpcklwd; break;
        case 0x62u: inst.op = InstOp::Punpckldq; break;
        case 0x63u: inst.op = InstOp::Packsswb; break;
        case 0x64u: inst.op = InstOp::Pcmpgtb; break;
        case 0x65u: inst.op = InstOp::Pcmpgtw; break;
        case 0x66u: inst.op = InstOp::Pcmpgtd; break;
        case 0x67u: inst.op = InstOp::Packuswb; break;
        case 0x68u: inst.op = InstOp::Punpckhbw; break;
        case 0x69u: inst.op = InstOp::Punpckhwd; break;
        case 0x6Au: inst.op = InstOp::Punpckhdq; break;
        case 0x6Bu: inst.op = InstOp::Packssdw; break;
        case 0x6Cu: inst.op = InstOp::Punpcklqdq; break;
        case 0x6Du: inst.op = InstOp::Punpckhqdq; break;
        case 0x74u: inst.op = InstOp::Pcmpeqb; break;
        case 0x75u: inst.op = InstOp::Pcmpeqw; break;
        case 0x76u: inst.op = InstOp::Pcmpeqd; break;
        case 0xD1u: inst.op = InstOp::Psrlw; break;
        case 0xD2u: inst.op = InstOp::Psrld; break;
        case 0xD3u: inst.op = InstOp::Psrlq; break;
        case 0xD4u: inst.op = InstOp::Paddq; break;
        case 0xD5u: inst.op = InstOp::Pmullw; break;
        case 0xDBu: inst.op = InstOp::Pand; break;
        case 0xDEu: inst.op = InstOp::Pmaxub; break;
        case 0xDFu: inst.op = InstOp::Pandn; break;
        case 0xE1u: inst.op = InstOp::Psraw; break;
        case 0xE2u: inst.op = InstOp::Psrad; break;
        case 0xE5u: inst.op = InstOp::Pmulhw; break;
        case 0xEBu: inst.op = InstOp::Por; break;
        case 0xEFu: inst.op = InstOp::Pxor; break;
        case 0xF1u: inst.op = InstOp::Psllw; break;
        case 0xF2u: inst.op = InstOp::Pslld; break;
        case 0xF3u: inst.op = InstOp::Psllq; break;
        case 0xF4u: inst.op = InstOp::Pmuludq; break;
        case 0xF5u: inst.op = InstOp::Pmaddwd; break;
        case 0xF8u: inst.op = InstOp::Psubb; break;
        case 0xF9u: inst.op = InstOp::Psubw; break;
        case 0xFAu: inst.op = InstOp::Psubd; break;
        case 0xFBu: inst.op = InstOp::Psubq; break;
        case 0xFCu: inst.op = InstOp::Paddb; break;
        case 0xFDu: inst.op = InstOp::Paddw; break;
        case 0xFEu: inst.op = InstOp::Paddd; break;
        default: return false;
        }
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = is_xmm_op ? make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r)
                                : make_mm((modrm >> 3) & 7u, 8);
        return decode_modrm_rm_kind(
            br, pfx, modrm, w, is_xmm_op ? RmRegKind::Xmm : RmRegKind::Mm, inst.ops[1]);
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

    // PSHUFD (66 0F 70 /r ib), PSHUFLW (F2 0F 70 /r ib), PSHUFHW (F3 0F 70 /r ib),
    // PSHUFW (0F 70 /r ib), SHUFPS (0F C6 /r ib)
    if (op2 == 0x70u || (op2 == 0xC6u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const bool is_mmx_pshufw = (op2 == 0x70u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3);
        if (op2 == 0xC6u) inst.op = InstOp::Shufps;
        else if (is_mmx_pshufw) inst.op = InstOp::Pshufw;
        else if (pfx.has_66) inst.op = InstOp::Pshufd;
        else if (pfx.has_f3) inst.op = InstOp::Pshufhw;
        else inst.op = InstOp::Pshuflw;
        const uint8_t w = is_mmx_pshufw ? 8 : 16;
        inst.op_size = w;
        inst.op_count = 3;
        inst.ops[0] = is_mmx_pshufw ? make_mm((modrm >> 3) & 7u, 8)
                                    : make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
        if (!decode_modrm_rm_kind(
                br, pfx, modrm, w, is_mmx_pshufw ? RmRegKind::Mm : RmRegKind::Xmm, inst.ops[1])) {
            return false;
        }
        uint8_t imm8 = 0;
        if (!br.read_u8(imm8)) return false;
        inst.ops[2] = make_imm(imm8, 1);
        return true;
    }

    // MOVMSKPS r32, xmm (0F 50 /r), PMOVMSKB r32, xmm (66 0F D7 /r), PMOVMSKB r32, mm (0F D7 /r)
    if ((op2 == 0x50u && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) ||
        (op2 == 0xD7u && !pfx.has_f2 && !pfx.has_f3)) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (((modrm >> 6) & 3u) != 3u) return false;
        inst.op = (op2 == 0x50u) ? InstOp::Movmskps : InstOp::Pmovmskb;
        inst.op_size = 4;
        inst.op_count = 2;
        inst.ops[0] = make_gpr((modrm >> 3) & 7u, 4, pfx.rex_r, pfx.has_rex);
        const bool is_mm = (op2 == 0xD7u && !pfx.has_66);
        inst.ops[1] = is_mm ? make_mm(modrm & 7u, 8) : make_xmm(modrm & 7u, 16, pfx.rex_b);
        return true;
    }

    // PSLL*/PSRL*/PSRA* xmm/mm, imm8: (66|none) 0F 71..73 /2,/4,/6 ib
    if ((op2 == 0x71u || op2 == 0x72u || op2 == 0x73u) && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm) || (modrm & 0xC0u) != 0xC0u) return false;
        const uint8_t reg_ext = (modrm >> 3) & 7u;
        if (op2 == 0x71u) {
            if (reg_ext == 2u) inst.op = InstOp::Psrlw;
            else if (reg_ext == 4u) inst.op = InstOp::Psraw;
            else if (reg_ext == 6u) inst.op = InstOp::Psllw;
            else return false;
        } else if (op2 == 0x72u) {
            if (reg_ext == 2u) inst.op = InstOp::Psrld;
            else if (reg_ext == 4u) inst.op = InstOp::Psrad;
            else if (reg_ext == 6u) inst.op = InstOp::Pslld;
            else return false;
        } else {
            if (reg_ext == 2u) inst.op = InstOp::Psrlq;
            else if (reg_ext == 6u) inst.op = InstOp::Psllq;
            else return false;
        }
        uint8_t imm8 = 0;
        if (!br.read_u8(imm8)) return false;
        const uint8_t w = pfx.has_66 ? 16 : 8;
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = pfx.has_66 ? make_xmm(modrm & 7u, 16, pfx.rex_b) : make_mm(modrm & 7u, 8);
        inst.ops[1] = make_imm(imm8, 1);
        return true;
    }

    // 3-byte opcode escape 0F 38 (SSSE3 / SSE4.1 / SSE4.2 / AES-NI / SHA-NI)
    if (op2 == 0x38u) {
        uint8_t op3 = 0;
        if (!br.read_u8(op3)) return false;
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (pfx.has_f2 && (op3 == 0xF0u || op3 == 0xF1u)) {
            const uint8_t dst_w = pfx.rex_w ? 8 : 4;
            const uint8_t src_w = (op3 == 0xF0u) ? 1 : (pfx.rex_w ? 8 : (pfx.has_66 ? 2 : 4));
            inst.op = InstOp::Crc32;
            inst.op_size = src_w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, dst_w, pfx.rex_r, pfx.has_rex);
            return decode_modrm_rm(br, pfx, modrm, src_w, false, inst.ops[1]);
        }
        if (pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
            uint8_t src_w = 16;
            switch (op3) {
            case 0x00u: inst.op = InstOp::Pshufb; break;
            case 0x17u: inst.op = InstOp::Ptest; break;
            case 0x21u: inst.op = InstOp::Pmovsxbd; src_w = 4; break;
            case 0x23u: inst.op = InstOp::Pmovsxwd; src_w = 8; break;
            case 0x29u: inst.op = InstOp::Pcmpeqq; break;
            case 0x31u: inst.op = InstOp::Pmovzxbd; src_w = 4; break;
            case 0x33u: inst.op = InstOp::Pmovzxwd; src_w = 8; break;
            case 0x39u: inst.op = InstOp::Pminsd; break;
            case 0x3Bu: inst.op = InstOp::Pminud; break;
            case 0x3Du: inst.op = InstOp::Pmaxsd; break;
            case 0x3Fu: inst.op = InstOp::Pmaxud; break;
            case 0x40u: inst.op = InstOp::Pmulld; break;
            case 0xDBu: inst.op = InstOp::Aesimc; break;
            case 0xDCu: inst.op = InstOp::Aesenc; break;
            case 0xDDu: inst.op = InstOp::Aesenclast; break;
            case 0xDEu: inst.op = InstOp::Aesdec; break;
            case 0xDFu: inst.op = InstOp::Aesdeclast; break;
            default: return false;
            }
            inst.op_size = 16;
            inst.op_count = 2;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            return decode_modrm_rm(br, pfx, modrm, src_w, true, inst.ops[1]);
        }
        if (!pfx.has_66 && !pfx.has_f2 && !pfx.has_f3) {
            switch (op3) {
            case 0xC8u: inst.op = InstOp::Sha1nexte; break;
            case 0xC9u: inst.op = InstOp::Sha1msg1; break;
            case 0xCAu: inst.op = InstOp::Sha1msg2; break;
            case 0xCBu: inst.op = InstOp::Sha256rnds2; break;
            case 0xCCu: inst.op = InstOp::Sha256msg1; break;
            case 0xCDu: inst.op = InstOp::Sha256msg2; break;
            default: return false;
            }
            inst.op_size = 16;
            inst.op_count = (op3 == 0xCBu) ? 3 : 2;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            if (!decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1])) return false;
            if (op3 == 0xCBu) {
                inst.ops[2] = make_xmm(0, 16, false);  // Implicit XMM0
            }
            return true;
        }
        return false;
    }

    // 3-byte opcode escape 0F 3A (ROUND*, PBLENDW, PALIGNR, PEXTR*, PINSR*, INSERTPS,
    // PCLMULQDQ, AESKEYGENASSIST, SHA1RNDS4)
    if (op2 == 0x3Au && !pfx.has_f2 && !pfx.has_f3) {
        uint8_t op3 = 0;
        if (!br.read_u8(op3)) return false;
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        if (!pfx.has_66) {
            if (op3 == 0xCCu) {
                inst.op = InstOp::Sha1rnds4;
                inst.op_size = 16;
                inst.op_count = 3;
                inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
                if (!decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1])) return false;
                uint8_t imm8 = 0;
                if (!br.read_u8(imm8)) return false;
                inst.ops[2] = make_imm(imm8, 1);
                return true;
            }
            return false;
        }
        if (op3 == 0x44u || op3 == 0xDFu) {
            inst.op = (op3 == 0x44u) ? InstOp::Pclmulqdq : InstOp::Aeskeygenassist;
            inst.op_size = 16;
            inst.op_count = 3;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            if (!decode_modrm_rm(br, pfx, modrm, 16, true, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op3 == 0x08u || op3 == 0x09u || op3 == 0x0Au || op3 == 0x0Bu ||
            op3 == 0x0Eu || op3 == 0x0Fu || op3 == 0x21u) {
            uint8_t src_w = 16;
            if (op3 == 0x08u) inst.op = InstOp::Roundps;
            else if (op3 == 0x09u) inst.op = InstOp::Roundpd;
            else if (op3 == 0x0Au) { inst.op = InstOp::Roundss; src_w = 4; }
            else if (op3 == 0x0Bu) { inst.op = InstOp::Roundsd; src_w = 8; }
            else if (op3 == 0x0Eu) inst.op = InstOp::Pblendw;
            else if (op3 == 0x0Fu) inst.op = InstOp::Palignr;
            else { inst.op = InstOp::Insertps; src_w = 4; }
            inst.op_size = (src_w == 4 || src_w == 8) ? src_w : 16;
            inst.op_count = 3;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            if (!decode_modrm_rm(br, pfx, modrm, src_w, true, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op3 == 0x14u || op3 == 0x15u || op3 == 0x16u) {
            const uint8_t dst_w = (op3 == 0x14u) ? 1 : (op3 == 0x15u ? 2 : (pfx.rex_w ? 8 : 4));
            if (op3 == 0x14u) inst.op = InstOp::Pextrb;
            else if (op3 == 0x15u) inst.op = InstOp::Pextrw;
            else inst.op = pfx.rex_w ? InstOp::Pextrq : InstOp::Pextrd;
            inst.op_size = dst_w;
            inst.op_count = 3;
            if (!decode_modrm_rm(br, pfx, modrm, dst_w, false, inst.ops[0])) return false;
            if (inst.ops[0].kind == OperandKind::Reg && dst_w < 4) {
                inst.ops[0].width_bytes = 4;
                inst.ops[0].high_byte = false;
            }
            inst.ops[1] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op3 == 0x20u || op3 == 0x22u) {
            const uint8_t src_w = (op3 == 0x20u) ? 1 : (pfx.rex_w ? 8 : 4);
            inst.op = (op3 == 0x20u) ? InstOp::Pinsrb : (pfx.rex_w ? InstOp::Pinsrq : InstOp::Pinsrd);
            inst.op_size = src_w;
            inst.op_count = 3;
            inst.ops[0] = make_xmm((modrm >> 3) & 7u, 16, pfx.rex_r);
            if (!decode_modrm_rm(br, pfx, modrm, src_w, false, inst.ops[1])) return false;
            if (inst.ops[1].kind == OperandKind::Reg && src_w < 4) {
                inst.ops[1].width_bytes = 4;
                inst.ops[1].high_byte = false;
            }
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        return false;
    }

    return false;
}

bool decode_vex(ByteReader& br, uint8_t vex_opc, PrefixState base_pfx, DecodedInst& inst) {
    uint8_t mmmmm = 1;
    uint8_t R = 0, X = 0, B = 0, W = 0, vvvv = 0, L = 0, pp = 0;
    if (vex_opc == 0xC5u) {
        uint8_t b1 = 0;
        if (!br.read_u8(b1)) return false;
        R = (~b1 >> 7) & 1u;
        vvvv = (~b1 >> 3) & 0xFu;
        L = (b1 >> 2) & 1u;
        pp = b1 & 3u;
    } else {
        uint8_t b1 = 0, b2 = 0;
        if (!br.read_u8(b1) || !br.read_u8(b2)) return false;
        R = (~b1 >> 7) & 1u;
        X = (~b1 >> 6) & 1u;
        B = (~b1 >> 5) & 1u;
        mmmmm = b1 & 0x1Fu;
        W = (b2 >> 7) & 1u;
        vvvv = (~b2 >> 3) & 0xFu;
        L = (b2 >> 2) & 1u;
        pp = b2 & 3u;
    }
    uint8_t op = 0;
    if (!br.read_u8(op)) return false;

    inst.has_vex = true;
    inst.vex_l = L;
    const uint8_t vec_w = L ? 32u : 16u;

    PrefixState pfx = base_pfx;
    pfx.has_rex = true;
    pfx.rex_w = W;
    pfx.rex_r = R;
    pfx.rex_x = X;
    pfx.rex_b = B;
    pfx.has_66 = (pp == 1u);
    pfx.has_f3 = (pp == 2u);
    pfx.has_f2 = (pp == 3u);

    auto vec_reg = [&](uint8_t idx, uint8_t width) -> Operand {
        return make_xmm(idx & 7u, width, (idx >> 3) & 1u);
    };

    if (mmmmm == 1u) {
        if (op == 0x77u && pp == 0u) {
            inst.op = L ? InstOp::Vzeroall : InstOp::Vzeroupper;
            inst.op_size = vec_w;
            inst.op_count = 0;
            return true;
        }
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const uint8_t reg_idx = static_cast<uint8_t>(((modrm >> 3) & 7u) | (R << 3));

        // Moves
        if (op == 0x10u || op == 0x11u || op == 0x28u || op == 0x29u ||
            op == 0x6Fu || op == 0x7Fu) {
            const bool is_store = (op == 0x11u || op == 0x29u || op == 0x7Fu);
            if ((op == 0x10u || op == 0x11u) && (pp == 2u || pp == 3u)) {
                const uint8_t sw = (pp == 2u) ? 4u : 8u;
                inst.op = (pp == 2u) ? InstOp::Vmovss : InstOp::Vmovsd;
                inst.op_size = sw;
                Operand rm{};
                if (!decode_modrm_rm(br, pfx, modrm, sw, true, rm)) return false;
                if (rm.kind == OperandKind::Xmm) {
                    inst.op_count = 3;
                    inst.ops[0] = vec_reg(is_store ? rm.reg : reg_idx, 16u);
                    inst.ops[1] = vec_reg(vvvv, 16u);
                    inst.ops[2] = is_store ? vec_reg(reg_idx, 16u) : rm;
                } else {
                    inst.op_count = 2;
                    inst.ops[0] = is_store ? rm : vec_reg(reg_idx, 16u);
                    inst.ops[1] = is_store ? vec_reg(reg_idx, sw) : rm;
                }
                return true;
            }
            if (op == 0x10u || op == 0x11u) inst.op = (pp == 1u) ? InstOp::Vmovupd : InstOp::Vmovups;
            else if (op == 0x28u || op == 0x29u) inst.op = (pp == 1u) ? InstOp::Vmovapd : InstOp::Vmovaps;
            else inst.op = (pp == 2u) ? InstOp::Vmovdqu : InstOp::Vmovdqa;
            inst.op_size = vec_w;
            inst.op_count = 2;
            Operand reg_op = vec_reg(reg_idx, vec_w);
            Operand rm_op{};
            if (!decode_modrm_rm(br, pfx, modrm, vec_w, true, rm_op)) return false;
            inst.ops[0] = is_store ? rm_op : reg_op;
            inst.ops[1] = is_store ? reg_op : rm_op;
            return true;
        }
        if ((op == 0x6Eu || op == 0x7Eu) && (pp == 1u || (op == 0x7Eu && pp == 2u))) {
            const bool is_store = (op == 0x7Eu && pp == 1u);
            const uint8_t w = (W || pp == 2u) ? 8u : 4u;
            inst.op = (w == 8u) ? InstOp::Vmovq : InstOp::Vmovd;
            inst.op_size = w;
            inst.op_count = 2;
            Operand rm_op{};
            const bool rm_xmm = (pp == 2u);
            if (!decode_modrm_rm(br, pfx, modrm, w, rm_xmm, rm_op)) return false;
            inst.ops[0] = is_store ? rm_op : vec_reg(reg_idx, 16u);
            inst.ops[1] = is_store ? vec_reg(reg_idx, w) : rm_op;
            return true;
        }
        if (op == 0xD6u && pp == 1u) {
            inst.op = InstOp::Vmovq;
            inst.op_size = 8u;
            inst.op_count = 2;
            if (!decode_modrm_rm(br, pfx, modrm, 8u, true, inst.ops[0])) return false;
            inst.ops[1] = vec_reg(reg_idx, 8u);
            return true;
        }
        // Binary 3-op FP & logical & integer packed
        struct Map0F { uint8_t opc; uint8_t pp; InstOp op; bool vec_only; };
        static constexpr Map0F kBinMap[] = {
            {0x54u, 0u, InstOp::Vandps, true}, {0x54u, 1u, InstOp::Vandpd, true},
            {0x55u, 0u, InstOp::Vandnps, true}, {0x55u, 1u, InstOp::Vandnpd, true},
            {0x56u, 0u, InstOp::Vorps, true}, {0x56u, 1u, InstOp::Vorpd, true},
            {0x57u, 0u, InstOp::Vxorps, true}, {0x57u, 1u, InstOp::Vxorpd, true},
            {0x58u, 0u, InstOp::Vaddps, true}, {0x58u, 1u, InstOp::Vaddpd, true},
            {0x58u, 2u, InstOp::Vaddss, false}, {0x58u, 3u, InstOp::Vaddsd, false},
            {0x59u, 0u, InstOp::Vmulps, true}, {0x59u, 1u, InstOp::Vmulpd, true},
            {0x59u, 2u, InstOp::Vmulss, false}, {0x59u, 3u, InstOp::Vmulsd, false},
            {0x5Cu, 0u, InstOp::Vsubps, true}, {0x5Cu, 1u, InstOp::Vsubpd, true},
            {0x5Cu, 2u, InstOp::Vsubss, false}, {0x5Cu, 3u, InstOp::Vsubsd, false},
            {0x5Du, 0u, InstOp::Vminps, true}, {0x5Du, 1u, InstOp::Vminpd, true},
            {0x5Eu, 0u, InstOp::Vdivps, true}, {0x5Eu, 1u, InstOp::Vdivpd, true},
            {0x5Eu, 2u, InstOp::Vdivss, false}, {0x5Eu, 3u, InstOp::Vdivsd, false},
            {0x5Fu, 0u, InstOp::Vmaxps, true}, {0x5Fu, 1u, InstOp::Vmaxpd, true},
            {0x60u, 1u, InstOp::Vpunpcklbw, true}, {0x61u, 1u, InstOp::Vpunpcklwd, true},
            {0x62u, 1u, InstOp::Vpunpckldq, true}, {0x6Cu, 1u, InstOp::Vpunpcklqdq, true},
            {0x68u, 1u, InstOp::Vpunpckhbw, true}, {0x69u, 1u, InstOp::Vpunpckhwd, true},
            {0x6Au, 1u, InstOp::Vpunpckhdq, true}, {0x6Du, 1u, InstOp::Vpunpckhqdq, true},
            {0x66u, 1u, InstOp::Vpcmpgtd, true},
            {0x74u, 1u, InstOp::Vpcmpeqb, true}, {0x75u, 1u, InstOp::Vpcmpeqw, true},
            {0x76u, 1u, InstOp::Vpcmpeqd, true},
            {0xD4u, 1u, InstOp::Vpaddq, true}, {0xDBu, 1u, InstOp::Vpand, true},
            {0xDFu, 1u, InstOp::Vpandn, true}, {0xEBu, 1u, InstOp::Vpor, true},
            {0xEFu, 1u, InstOp::Vpxor, true},
            {0xF8u, 1u, InstOp::Vpsubb, true}, {0xF9u, 1u, InstOp::Vpsubw, true},
            {0xFAu, 1u, InstOp::Vpsubd, true}, {0xFBu, 1u, InstOp::Vpsubq, true},
            {0xFCu, 1u, InstOp::Vpaddb, true}, {0xFDu, 1u, InstOp::Vpaddw, true},
            {0xFEu, 1u, InstOp::Vpaddd, true},
        };
        for (const auto& m : kBinMap) {
            if (m.opc == op && m.pp == pp) {
                const uint8_t w = m.vec_only ? vec_w : ((pp == 2u) ? 4u : 8u);
                inst.op = m.op;
                inst.op_size = w;
                inst.op_count = 3;
                inst.ops[0] = vec_reg(reg_idx, vec_w);
                inst.ops[1] = vec_reg(vvvv, vec_w);
                return decode_modrm_rm(br, pfx, modrm, w, true, inst.ops[2]);
            }
        }
        if (op == 0x51u) {
            if (pp <= 1u) {
                inst.op = (pp == 0u) ? InstOp::Vsqrtps : InstOp::Vsqrtpd;
                inst.op_size = vec_w;
                inst.op_count = 2;
                inst.ops[0] = vec_reg(reg_idx, vec_w);
                return decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[1]);
            }
            const uint8_t w = (pp == 2u) ? 4u : 8u;
            inst.op = (pp == 2u) ? InstOp::Vsqrtss : InstOp::Vsqrtsd;
            inst.op_size = w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, 16u);
            inst.ops[1] = vec_reg(vvvv, 16u);
            return decode_modrm_rm(br, pfx, modrm, w, true, inst.ops[2]);
        }
        if (op == 0x70u && pp == 1u) {
            inst.op = InstOp::Vpshufd;
            inst.op_size = vec_w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            if (!decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op == 0xC6u && pp == 0u) {
            inst.op = InstOp::Vshufps;
            inst.op_size = vec_w;
            inst.op_count = 4;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            inst.ops[1] = vec_reg(vvvv, vec_w);
            if (!decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[2])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[3] = make_imm(imm8, 1);
            return true;
        }
        if (op == 0xD7u && pp == 1u) {
            inst.op = InstOp::Vpmovmskb;
            inst.op_size = vec_w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, 4, R, true);
            return decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[1]);
        }
        if ((op == 0x72u || op == 0x73u) && pp == 1u && (modrm & 0xC0u) == 0xC0u) {
            const uint8_t reg_ext = (modrm >> 3) & 7u;
            if (op == 0x72u) {
                if (reg_ext == 2u) inst.op = InstOp::Vpsrld;
                else if (reg_ext == 4u) inst.op = InstOp::Vpsrad;
                else if (reg_ext == 6u) inst.op = InstOp::Vpslld;
                else return false;
            } else {
                if (reg_ext == 2u) inst.op = InstOp::Vpsrlq;
                else if (reg_ext == 6u) inst.op = InstOp::Vpsllq;
                else return false;
            }
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.op_size = vec_w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(vvvv, vec_w);
            inst.ops[1] = vec_reg(static_cast<uint8_t>((modrm & 7u) | (B << 3)), vec_w);
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op == 0x2Au && (pp == 2u || pp == 3u)) {
            const uint8_t gpr_w = W ? 8u : 4u;
            inst.op = (pp == 2u) ? InstOp::Vcvtsi2ss : InstOp::Vcvtsi2sd;
            inst.op_size = gpr_w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, 16u);
            inst.ops[1] = vec_reg(vvvv, 16u);
            return decode_modrm_rm(br, pfx, modrm, gpr_w, false, inst.ops[2]);
        }
        if (op == 0x2Cu && (pp == 2u || pp == 3u)) {
            const uint8_t gpr_w = W ? 8u : 4u;
            const uint8_t fp_w = (pp == 2u) ? 4u : 8u;
            inst.op = (pp == 2u) ? InstOp::Vcvttss2si : InstOp::Vcvttsd2si;
            inst.op_size = gpr_w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, gpr_w, R, true);
            return decode_modrm_rm(br, pfx, modrm, fp_w, true, inst.ops[1]);
        }
        if (op == 0x5Au && (pp == 2u || pp == 3u)) {
            const uint8_t src_w = (pp == 2u) ? 4u : 8u;
            inst.op = (pp == 2u) ? InstOp::Vcvtss2sd : InstOp::Vcvtsd2ss;
            inst.op_size = src_w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, 16u);
            inst.ops[1] = vec_reg(vvvv, 16u);
            return decode_modrm_rm(br, pfx, modrm, src_w, true, inst.ops[2]);
        }
        if ((op == 0x2Eu || op == 0x2Fu) && pp <= 1u) {
            const uint8_t fp_w = (pp == 0u) ? 4u : 8u;
            inst.op = (pp == 0u) ? InstOp::Vucomiss : InstOp::Vucomisd;
            inst.op_size = fp_w;
            inst.op_count = 2;
            inst.ops[0] = vec_reg(reg_idx, fp_w);
            return decode_modrm_rm(br, pfx, modrm, fp_w, true, inst.ops[1]);
        }
        if (op == 0xE6u && pp == 2u) {
            const uint8_t src_w = L ? 16u : 8u;
            inst.op = InstOp::Vcvtdq2pd;
            inst.op_size = vec_w;
            inst.op_count = 2;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            return decode_modrm_rm(br, pfx, modrm, src_w, true, inst.ops[1]);
        }
        if (op == 0xE7u && pp == 1u) {
            inst.op = InstOp::Vmovdqa;
            inst.op_size = vec_w;
            inst.op_count = 2;
            if (!decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[0])) return false;
            inst.ops[1] = vec_reg(reg_idx, vec_w);
            return true;
        }
        return false;
    }

    if (mmmmm == 2u) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const uint8_t reg_idx = static_cast<uint8_t>(((modrm >> 3) & 7u) | (R << 3));

        // BMI1 / BMI2
        if (op == 0xF2u && pp == 0u) {
            const uint8_t w = W ? 8u : 4u;
            inst.op = InstOp::Andn;
            inst.op_size = w;
            inst.op_count = 3;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, w, R, true);
            inst.ops[1] = make_gpr(vvvv & 7u, w, (vvvv >> 3) & 1u, true);
            return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[2]);
        }
        if (op == 0xF3u && pp == 0u) {
            const uint8_t sub = (modrm >> 3) & 7u;
            if (sub == 1u) inst.op = InstOp::Blsr;
            else if (sub == 2u) inst.op = InstOp::Blsmsk;
            else if (sub == 3u) inst.op = InstOp::Blsi;
            else return false;
            const uint8_t w = W ? 8u : 4u;
            inst.op_size = w;
            inst.op_count = 2;
            inst.ops[0] = make_gpr(vvvv & 7u, w, (vvvv >> 3) & 1u, true);
            return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[1]);
        }
        if (op == 0xF6u && pp == 3u) {
            const uint8_t w = W ? 8u : 4u;
            inst.op = InstOp::Mulx;
            inst.op_size = w;
            inst.op_count = 3;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, w, R, true);
            inst.ops[1] = make_gpr(vvvv & 7u, w, (vvvv >> 3) & 1u, true);
            return decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[2]);
        }
        if (op == 0xF7u && pp >= 1u) {
            const uint8_t w = W ? 8u : 4u;
            inst.op = (pp == 1u) ? InstOp::Shlx : (pp == 2u ? InstOp::Sarx : InstOp::Shrx);
            inst.op_size = w;
            inst.op_count = 3;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, w, R, true);
            if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[1])) return false;
            inst.ops[2] = make_gpr(vvvv & 7u, w, (vvvv >> 3) & 1u, true);
            return true;
        }
        if (pp != 1u) return false;

        // AVX2 0F38 & FMA3
        if (op == 0x00u || op == 0x29u || op == 0x36u || op == 0x40u) {
            if (op == 0x00u) inst.op = InstOp::Vpshufb;
            else if (op == 0x29u) inst.op = InstOp::Vpcmpeqq;
            else if (op == 0x36u) { if (!L || W) return false; inst.op = InstOp::Vpermd; }
            else inst.op = InstOp::Vpmulld;
            inst.op_size = vec_w;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            inst.ops[1] = vec_reg(vvvv, vec_w);
            return decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[2]);
        }
        if (op == 0x17u) {
            inst.op = InstOp::Vptest;
            inst.op_size = vec_w;
            inst.op_count = 2;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            return decode_modrm_rm(br, pfx, modrm, vec_w, true, inst.ops[1]);
        }
        if (op == 0x18u || op == 0x19u || op == 0x58u || op == 0x59u || op == 0x78u) {
            uint8_t sw = 4u;
            if (op == 0x18u) { inst.op = InstOp::Vbroadcastss; sw = 4u; }
            else if (op == 0x19u) { if (!L) return false; inst.op = InstOp::Vbroadcastsd; sw = 8u; }
            else if (op == 0x58u) { inst.op = InstOp::Vpbroadcastd; sw = 4u; }
            else if (op == 0x59u) { inst.op = InstOp::Vpbroadcastq; sw = 8u; }
            else { inst.op = InstOp::Vpbroadcastb; sw = 1u; }
            inst.op_size = vec_w;
            inst.op_count = 2;
            inst.ops[0] = vec_reg(reg_idx, vec_w);
            return decode_modrm_rm(br, pfx, modrm, sw, true, inst.ops[1]);
        }

        // FMA3: 0x98/A8/B8 (packed), 0x99/A9/B9 (scalar), 0x9A/AA/BA (fmsub), 0x9C/AC/BC (fnmadd), 0x9E/AE/BE (fnmsub)
        struct FmaMap { uint8_t opc; InstOp ps; InstOp pd; bool scalar; };
        static constexpr FmaMap kFmaMap[] = {
            {0x98u, InstOp::Vfmadd132ps, InstOp::Vfmadd132pd, false},
            {0xA8u, InstOp::Vfmadd213ps, InstOp::Vfmadd213pd, false},
            {0xB8u, InstOp::Vfmadd231ps, InstOp::Vfmadd231pd, false},
            {0x99u, InstOp::Vfmadd132ss, InstOp::Vfmadd132sd, true},
            {0xA9u, InstOp::Vfmadd213ss, InstOp::Vfmadd213sd, true},
            {0xB9u, InstOp::Vfmadd231ss, InstOp::Vfmadd231sd, true},
            {0x9Au, InstOp::Vfmsub132ps, InstOp::Vfmsub132pd, false},
            {0xAAu, InstOp::Vfmsub213ps, InstOp::Vfmsub213pd, false},
            {0xABu, InstOp::Vfmsub213ss, InstOp::Vfmsub213sd, true},
            {0xBAu, InstOp::Vfmsub231ps, InstOp::Vfmsub231pd, false},
            {0x9Cu, InstOp::Vfnmadd132ps, InstOp::Vfnmadd132pd, false},
            {0xACu, InstOp::Vfnmadd213ps, InstOp::Vfnmadd213pd, false},
            {0xBCu, InstOp::Vfnmadd231ps, InstOp::Vfnmadd231pd, false},
            {0x9Eu, InstOp::Vfnmsub132ps, InstOp::Vfnmsub132pd, false},
            {0xAEu, InstOp::Vfnmsub213ps, InstOp::Vfnmsub213pd, false},
            {0xBEu, InstOp::Vfnmsub231ps, InstOp::Vfnmsub231pd, false},
        };
        for (const auto& f : kFmaMap) {
            if (f.opc == op) {
                const uint8_t w = f.scalar ? (W ? 8u : 4u) : vec_w;
                inst.op = W ? f.pd : f.ps;
                inst.op_size = w;
                inst.op_count = 3;
                inst.ops[0] = vec_reg(reg_idx, f.scalar ? 16u : vec_w);
                inst.ops[1] = vec_reg(vvvv, f.scalar ? 16u : vec_w);
                return decode_modrm_rm(br, pfx, modrm, w, true, inst.ops[2]);
            }
        }
        return false;
    }

    if (mmmmm == 3u) {
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return false;
        const uint8_t reg_idx = static_cast<uint8_t>(((modrm >> 3) & 7u) | (R << 3));
        if (op == 0xF0u && pp == 3u) {
            const uint8_t w = W ? 8u : 4u;
            inst.op = InstOp::Rorx;
            inst.op_size = w;
            inst.op_count = 3;
            inst.ops[0] = make_gpr((modrm >> 3) & 7u, w, R, true);
            if (!decode_modrm_rm(br, pfx, modrm, w, false, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if (op == 0x00u && pp == 1u && W && L) {
            inst.op = InstOp::Vpermq;
            inst.op_size = 32u;
            inst.op_count = 3;
            inst.ops[0] = vec_reg(reg_idx, 32u);
            if (!decode_modrm_rm(br, pfx, modrm, 32u, true, inst.ops[1])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[2] = make_imm(imm8, 1);
            return true;
        }
        if ((op == 0x06u || op == 0x46u) && pp == 1u && L) {
            inst.op = (op == 0x06u) ? InstOp::Vperm2f128 : InstOp::Vperm2i128;
            inst.op_size = 32u;
            inst.op_count = 4;
            inst.ops[0] = vec_reg(reg_idx, 32u);
            inst.ops[1] = vec_reg(vvvv, 32u);
            if (!decode_modrm_rm(br, pfx, modrm, 32u, true, inst.ops[2])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[3] = make_imm(imm8, 1);
            return true;
        }
        if ((op == 0x18u || op == 0x38u) && pp == 1u && L) {
            inst.op = InstOp::Vinsertf128;
            inst.op_size = 32u;
            inst.op_count = 4;
            inst.ops[0] = vec_reg(reg_idx, 32u);
            inst.ops[1] = vec_reg(vvvv, 32u);
            if (!decode_modrm_rm(br, pfx, modrm, 16u, true, inst.ops[2])) return false;
            uint8_t imm8 = 0;
            if (!br.read_u8(imm8)) return false;
            inst.ops[3] = make_imm(imm8, 1);
            return true;
        }
        return false;
    }

    return false;
}

bool decode_x87(ByteReader& br, uint8_t esc_opc, const PrefixState& pfx, DecodedInst& inst) {
    uint8_t modrm = 0;
    if (!br.read_u8(modrm)) return false;
    const uint8_t mod = (modrm >> 6) & 3u;
    const uint8_t reg = (modrm >> 3) & 7u;
    const uint8_t rm = modrm & 7u;

    if (mod != 3u) {
        // Memory operand x87 instructions (Intel SDM Vol. 2A/2B x87 tables)
        uint8_t mem_w = 4;
        switch (esc_opc) {
        case 0xD8u: {
            static constexpr InstOp kOps[8] = {
                InstOp::Fadd, InstOp::Fmul, InstOp::Fcom, InstOp::Fcomp,
                InstOp::Fsub, InstOp::Fsubr, InstOp::Fdiv, InstOp::Fdivr};
            inst.op = kOps[reg];
            mem_w = 4;
            break;
        }
        case 0xD9u:
            if (reg == 0u) { inst.op = InstOp::Fld; mem_w = 4; }
            else if (reg == 2u) { inst.op = InstOp::Fst; mem_w = 4; }
            else if (reg == 3u) { inst.op = InstOp::Fstp; mem_w = 4; }
            else if (reg == 5u) { inst.op = InstOp::Fldcw; mem_w = 2; }
            else if (reg == 7u) { inst.op = InstOp::Fnstcw; mem_w = 2; }
            else return false;
            break;
        case 0xDAu: {
            static constexpr InstOp kOps[8] = {
                InstOp::Fiadd, InstOp::Fimul, InstOp::Fcom, InstOp::Fcomp,
                InstOp::Fisub, InstOp::Fisubr, InstOp::Fidiv, InstOp::Fidivr};
            if (reg == 2u || reg == 3u) return false;
            inst.op = kOps[reg];
            mem_w = 4;
            break;
        }
        case 0xDBu:
            if (reg == 0u) { inst.op = InstOp::Fild; mem_w = 4; }
            else if (reg == 2u) { inst.op = InstOp::Fist; mem_w = 4; }
            else if (reg == 3u) { inst.op = InstOp::Fistp; mem_w = 4; }
            else if (reg == 5u) { inst.op = InstOp::Fld; mem_w = 10; }
            else if (reg == 7u) { inst.op = InstOp::Fstp; mem_w = 10; }
            else return false;
            break;
        case 0xDCu: {
            static constexpr InstOp kOps[8] = {
                InstOp::Fadd, InstOp::Fmul, InstOp::Fcom, InstOp::Fcomp,
                InstOp::Fsub, InstOp::Fsubr, InstOp::Fdiv, InstOp::Fdivr};
            inst.op = kOps[reg];
            mem_w = 8;
            break;
        }
        case 0xDDu:
            if (reg == 0u) { inst.op = InstOp::Fld; mem_w = 8; }
            else if (reg == 2u) { inst.op = InstOp::Fst; mem_w = 8; }
            else if (reg == 3u) { inst.op = InstOp::Fstp; mem_w = 8; }
            else if (reg == 7u) { inst.op = InstOp::Fnstsw; mem_w = 2; }
            else return false;
            break;
        case 0xDEu: {
            static constexpr InstOp kOps[8] = {
                InstOp::Fiadd, InstOp::Fimul, InstOp::Fcom, InstOp::Fcomp,
                InstOp::Fisub, InstOp::Fisubr, InstOp::Fidiv, InstOp::Fidivr};
            if (reg == 2u || reg == 3u) return false;
            inst.op = kOps[reg];
            mem_w = 2;
            break;
        }
        case 0xDFu:
            if (reg == 0u) { inst.op = InstOp::Fild; mem_w = 2; }
            else if (reg == 2u) { inst.op = InstOp::Fist; mem_w = 2; }
            else if (reg == 3u) { inst.op = InstOp::Fistp; mem_w = 2; }
            else if (reg == 5u) { inst.op = InstOp::Fild; mem_w = 8; }
            else if (reg == 7u) { inst.op = InstOp::Fistp; mem_w = 8; }
            else return false;
            break;
        default:
            return false;
        }
        inst.op_size = mem_w;
        inst.op_count = 1;
        return decode_modrm_rm(br, pfx, modrm, mem_w, false, inst.ops[0]);
    }

    // Register-operand x87 encodings (mod == 3)
    inst.op_size = 8;
    switch (esc_opc) {
    case 0xD8u: {
        static constexpr InstOp kOps[8] = {
            InstOp::Fadd, InstOp::Fmul, InstOp::Fcom, InstOp::Fcomp,
            InstOp::Fsub, InstOp::Fsubr, InstOp::Fdiv, InstOp::Fdivr};
        inst.op = kOps[reg];
        if (reg == 2u || reg == 3u) {
            inst.op_count = 1;
            inst.ops[0] = make_st(rm);
        } else {
            inst.op_count = 2;
            inst.ops[0] = make_st(0);
            inst.ops[1] = make_st(rm);
        }
        return true;
    }
    case 0xD9u:
        if (reg == 0u) { inst.op = InstOp::Fld; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (reg == 1u) { inst.op = InstOp::Fxch; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (modrm == 0xD0u) { inst.op = InstOp::Fnop; inst.op_count = 0; return true; }
        switch (modrm) {
        case 0xE0u: inst.op = InstOp::Fchs; break;
        case 0xE1u: inst.op = InstOp::Fabs; break;
        case 0xE4u: inst.op = InstOp::Ftst; break;
        case 0xE5u: inst.op = InstOp::Fxam; break;
        case 0xE8u: inst.op = InstOp::Fld1; break;
        case 0xE9u: inst.op = InstOp::Fldl2t; break;
        case 0xEAu: inst.op = InstOp::Fldl2e; break;
        case 0xEBu: inst.op = InstOp::Fldpi; break;
        case 0xECu: inst.op = InstOp::Fldlg2; break;
        case 0xEDu: inst.op = InstOp::Fldln2; break;
        case 0xEEu: inst.op = InstOp::Fldz; break;
        case 0xF0u: inst.op = InstOp::F2xm1; break;
        case 0xF1u: inst.op = InstOp::Fyl2x; break;
        case 0xF2u: inst.op = InstOp::Fptan; break;
        case 0xF3u: inst.op = InstOp::Fpatan; break;
        case 0xFAu: inst.op = InstOp::Fsqrt; break;
        case 0xFBu: inst.op = InstOp::Fsincos; break;
        case 0xFCu: inst.op = InstOp::Frndint; break;
        case 0xFDu: inst.op = InstOp::Fscale; break;
        case 0xFEu: inst.op = InstOp::Fsin; break;
        case 0xFFu: inst.op = InstOp::Fcos; break;
        default: return false;
        }
        inst.op_count = 0;
        return true;
    case 0xDAu:
        if (modrm == 0xE9u) { inst.op = InstOp::Fucompp; inst.op_count = 0; return true; }
        if (reg <= 3u) {
            static constexpr CondCode kCc[4] = {CondCode::B, CondCode::E, CondCode::BE, CondCode::P};
            inst.op = InstOp::Fcmovcc;
            inst.cc = kCc[reg];
            inst.op_count = 2;
            inst.ops[0] = make_st(0);
            inst.ops[1] = make_st(rm);
            return true;
        }
        return false;
    case 0xDBu:
        if (modrm == 0xE3u) { inst.op = InstOp::Fninit; inst.op_count = 0; return true; }
        if (reg <= 3u) {
            static constexpr CondCode kCc[4] = {CondCode::AE, CondCode::NE, CondCode::A, CondCode::NP};
            inst.op = InstOp::Fcmovcc;
            inst.cc = kCc[reg];
            inst.op_count = 2;
            inst.ops[0] = make_st(0);
            inst.ops[1] = make_st(rm);
            return true;
        }
        if (reg == 5u || reg == 6u) {
            inst.op = (reg == 5u) ? InstOp::Fucomi : InstOp::Fcomi;
            inst.op_count = 2;
            inst.ops[0] = make_st(0);
            inst.ops[1] = make_st(rm);
            return true;
        }
        return false;
    case 0xDCu: {
        // Intel SDM Vol. 2A: DC E0..EF = FSUBR ST(i), ST(0); DC E8..EF = FSUB ST(i), ST(0);
        // DC F0..F7 = FDIVR ST(i), ST(0); DC F8..FF = FDIV ST(i), ST(0).
        static constexpr InstOp kOps[8] = {
            InstOp::Fadd, InstOp::Fmul, InstOp::Invalid, InstOp::Invalid,
            InstOp::Fsubr, InstOp::Fsub, InstOp::Fdivr, InstOp::Fdiv};
        if (kOps[reg] == InstOp::Invalid) return false;
        inst.op = kOps[reg];
        inst.op_count = 2;
        inst.ops[0] = make_st(rm);
        inst.ops[1] = make_st(0);
        return true;
    }
    case 0xDDu:
        if (reg == 0u) { inst.op = InstOp::Ffree; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (reg == 2u) { inst.op = InstOp::Fst; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (reg == 3u) { inst.op = InstOp::Fstp; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (reg == 4u) { inst.op = InstOp::Fucom; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        if (reg == 5u) { inst.op = InstOp::Fucomp; inst.op_count = 1; inst.ops[0] = make_st(rm); return true; }
        return false;
    case 0xDEu: {
        if (modrm == 0xD9u) { inst.op = InstOp::Fcompp; inst.op_count = 0; return true; }
        static constexpr InstOp kOps[8] = {
            InstOp::Faddp, InstOp::Fmulp, InstOp::Invalid, InstOp::Invalid,
            InstOp::Fsubrp, InstOp::Fsubp, InstOp::Fdivrp, InstOp::Fdivp};
        if (kOps[reg] == InstOp::Invalid) return false;
        inst.op = kOps[reg];
        inst.op_count = 2;
        inst.ops[0] = make_st(rm);
        inst.ops[1] = make_st(0);
        return true;
    }
    case 0xDFu:
        if (modrm == 0xE0u) {
            inst.op = InstOp::Fnstsw;
            inst.op_size = 2;
            inst.op_count = 1;
            inst.ops[0] = make_gpr(static_cast<uint8_t>(X86Reg::RAX), 2, false, false);
            return true;
        }
        if (reg == 5u || reg == 6u) {
            inst.op = (reg == 5u) ? InstOp::Fucomip : InstOp::Fcomip;
            inst.op_count = 2;
            inst.ops[0] = make_st(0);
            inst.ops[1] = make_st(rm);
            return true;
        }
        return false;
    default:
        return false;
    }
}

}  // namespace

std::optional<DecodedInst> decode_x86(
    std::span<const uint8_t> bytes, uint64_t runtime_addr, DecodeMode mode) {
    ByteReader br(bytes);
    PrefixState pfx{};
    pfx.is_32bit = (mode == DecodeMode::X86_32);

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

    // Step 2: Optional REX prefix (0x40..0x4F) in 64-bit mode only; in 32-bit mode 0x40..0x4F are INC/DEC.
    if (!pfx.is_32bit && opc >= 0x40u && opc <= 0x4Fu) {
        pfx.has_rex = true;
        pfx.rex_w = (opc >> 3) & 1u;
        pfx.rex_r = (opc >> 2) & 1u;
        pfx.rex_x = (opc >> 1) & 1u;
        pfx.rex_b = opc & 1u;
        if (br.pos() >= 15 || !br.read_u8(opc)) return std::nullopt;
    }

    DecodedInst inst{};
    inst.address = runtime_addr;
    inst.is_32bit = pfx.is_32bit;
    inst.has_lock = pfx.has_lock;
    inst.has_rex = pfx.has_rex;
    inst.has_66 = pfx.has_66;
    inst.has_f2 = pfx.has_f2;
    inst.has_f3 = pfx.has_f3;

    bool ok = false;
    const uint8_t reg_w = gp_op_size(pfx);
    const uint8_t stack_w = pfx.is_32bit ? (pfx.has_66 ? 2u : 4u) : (pfx.has_66 ? 2u : 8u);
    const uint8_t branch_w = pfx.is_32bit ? 4u : 8u;

    const bool vex_32_ok = !pfx.is_32bit || (br.can_read(1) && (br.peek(0) & 0xC0u) == 0xC0u);
    if (!pfx.has_rex && !pfx.has_66 && !pfx.has_f2 && !pfx.has_f3 && !pfx.has_lock &&
        (opc == 0xC4u || opc == 0xC5u) && vex_32_ok) {
        ok = decode_vex(br, opc, pfx, inst);
    } else if (opc == 0x0Fu) {
        ok = decode_two_byte_0f(br, pfx, inst);
    } else if (pfx.is_32bit && opc >= 0x40u && opc <= 0x4Fu) {
        // 32-bit protected mode INC r32/r16 (0x40..0x47) and DEC r32/r16 (0x48..0x4F)
        inst.op = (opc < 0x48u) ? InstOp::Inc : InstOp::Dec;
        inst.op_size = reg_w;
        inst.op_count = 1;
        inst.ops[0] = make_gpr(opc & 7u, reg_w, false, false);
        ok = true;
    } else if (pfx.is_32bit && (opc == 0x60u || opc == 0x61u)) {
        inst.op = (opc == 0x60u) ? InstOp::Pushad : InstOp::Popad;
        inst.op_size = reg_w;
        inst.op_count = 0;
        ok = true;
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
        // PUSH / POP r
        inst.op = (opc < 0x58u) ? InstOp::Push : InstOp::Pop;
        inst.op_size = stack_w;
        inst.op_count = 1;
        inst.ops[0] = make_gpr(opc & 7u, stack_w, pfx.rex_b, pfx.has_rex);
        ok = true;
    } else if (opc == 0x63u && !pfx.is_32bit) {
        // MOVSXD r, r/m32 (64-bit mode)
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
        inst.op_size = stack_w;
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
        inst.op_size = branch_w;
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
        // POP r/m (/0)
        uint8_t modrm = 0;
        if (!br.read_u8(modrm)) return std::nullopt;
        if (((modrm >> 3) & 7u) != 0u) return std::nullopt;
        inst.op = InstOp::Pop;
        inst.op_size = stack_w;
        inst.op_count = 1;
        ok = decode_modrm_rm(br, pfx, modrm, stack_w, false, inst.ops[0]);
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
    } else if (opc == 0x9Bu) {
        inst.op = InstOp::Fwait;
        inst.op_count = 0;
        ok = true;
    } else if (opc >= 0xA0u && opc <= 0xA3u) {
        // MOV AL/rAX <-> moffs
        const uint8_t w = (opc & 1u) ? reg_w : 1;
        const uint8_t addr_w = (pfx.is_32bit || pfx.has_67) ? 4 : 8;
        uint64_t moffs = 0;
        if (addr_w == 4) {
            uint32_t v32 = 0;
            if (!br.read_u32(v32)) return std::nullopt;
            moffs = v32;
        } else {
            if (!br.read_u64(moffs)) return std::nullopt;
        }
        Operand mem_op{};
        mem_op.kind = OperandKind::Mem;
        mem_op.width_bytes = w;
        mem_op.mem.base = X86Reg::NONE;
        mem_op.mem.addr_size = addr_w;
        mem_op.mem.seg = pfx.seg;
        mem_op.mem.disp = static_cast<int64_t>(moffs);
        Operand acc = make_gpr(0, w, false, pfx.has_rex);
        const bool store = (opc >= 0xA2u);
        inst.op = InstOp::Mov;
        inst.op_size = w;
        inst.op_count = 2;
        inst.ops[0] = store ? mem_op : acc;
        inst.ops[1] = store ? acc : mem_op;
        ok = true;
    } else if (opc == 0xA4u || opc == 0xA5u) {
        // MOVSB / MOVSW / MOVSD / MOVSQ
        inst.op = InstOp::Movs;
        inst.op_size = (opc == 0xA4u) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xA6u || opc == 0xA7u) {
        // CMPSB / CMPSW / CMPSD / CMPSQ
        inst.op = InstOp::Cmps;
        inst.op_size = (opc == 0xA6u) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xAAu || opc == 0xABu) {
        // STOSB / STOSW / STOSD / STOSQ
        inst.op = InstOp::Stos;
        inst.op_size = (opc == 0xAAu) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xACu || opc == 0xADu) {
        // LODSB / LODSW / LODSD / LODSQ
        inst.op = InstOp::Lods;
        inst.op_size = (opc == 0xACu) ? 1 : reg_w;
        inst.op_count = 0;
        ok = true;
    } else if (opc == 0xAEu || opc == 0xAFu) {
        // SCASB / SCASW / SCASD / SCASQ
        inst.op = InstOp::Scas;
        inst.op_size = (opc == 0xAEu) ? 1 : reg_w;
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
        inst.op_size = stack_w;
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
        inst.op_size = stack_w;
        ok = true;
    } else if (opc == 0xCCu) {
        inst.op = InstOp::Int3;
        ok = true;
    } else if (opc >= 0xD8u && opc <= 0xDFu) {
        // x87 FPU escape opcodes
        ok = decode_x87(br, opc, pfx, inst);
    } else if (opc == 0xE8u || opc == 0xE9u || opc == 0xEBu) {
        // CALL rel32, JMP rel32, JMP rel8
        inst.op = (opc == 0xE8u) ? InstOp::Call : InstOp::Jmp;
        inst.op_size = branch_w;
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
                const uint8_t target_w = pfx.is_32bit ? (pfx.has_66 ? 2u : 4u) : 8u;
                inst.op_size = target_w;
                inst.op_count = 1;
                ok = decode_modrm_rm(br, pfx, modrm, target_w, false, inst.ops[0]);
            }
        }
    }

    if (!ok || br.pos() > 15u) return std::nullopt;
    inst.length = static_cast<uint8_t>(br.pos());
    return inst;
}

std::optional<DecodedInst> decode_x86_64(std::span<const uint8_t> bytes, uint64_t runtime_addr) {
    return decode_x86(bytes, runtime_addr, DecodeMode::X86_64);
}

std::optional<DecodedInst> decode_x86_32(std::span<const uint8_t> bytes, uint64_t runtime_addr) {
    return decode_x86(bytes, runtime_addr, DecodeMode::X86_32);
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
    case InstOp::Cmps:
    case InstOp::Scas:
        return rflags::ARITH_MASK;
    case InstOp::Cmpxchg8b:
    case InstOp::Cmpxchg16b:
        return rflags::ZF;
    case InstOp::Fcomi:
    case InstOp::Fcomip:
    case InstOp::Fucomi:
    case InstOp::Fucomip:
        return rflags::ZF | rflags::PF | rflags::CF | rflags::OF | rflags::SF | rflags::AF;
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
    case InstOp::Ptest:
    case InstOp::Vptest:
        return rflags::ZF | rflags::CF | rflags::SF | rflags::OF | rflags::PF | rflags::AF;
    case InstOp::Pshufb:
    case InstOp::Pmulld:
    case InstOp::Pmuludq:
    case InstOp::Pcmpeqq:
    case InstOp::Pminsd:
    case InstOp::Pmaxsd:
    case InstOp::Pminud:
    case InstOp::Pmaxud:
    case InstOp::Pmovsxbd:
    case InstOp::Pmovsxwd:
    case InstOp::Pmovzxbd:
    case InstOp::Pmovzxwd:
    case InstOp::Crc32:
    case InstOp::Palignr:
    case InstOp::Roundps:
    case InstOp::Roundpd:
    case InstOp::Roundss:
    case InstOp::Roundsd:
    case InstOp::Pextrb:
    case InstOp::Pextrw:
    case InstOp::Pextrd:
    case InstOp::Pinsrb:
    case InstOp::Pinsrd:
    case InstOp::Pinsrq:
    case InstOp::Insertps:
    case InstOp::Shlx:
    case InstOp::Sarx:
    case InstOp::Shrx:
    case InstOp::Rorx:
    case InstOp::Mulx:
    case InstOp::Aesenc:
    case InstOp::Aesenclast:
    case InstOp::Aesdec:
    case InstOp::Aesdeclast:
    case InstOp::Aesimc:
    case InstOp::Aeskeygenassist:
    case InstOp::Pclmulqdq:
    case InstOp::Sha1rnds4:
    case InstOp::Sha1nexte:
    case InstOp::Sha1msg1:
    case InstOp::Sha1msg2:
    case InstOp::Sha256rnds2:
    case InstOp::Sha256msg1:
    case InstOp::Sha256msg2:
    case InstOp::Emms:
    case InstOp::MovdToMm:
    case InstOp::MovdFromMm:
    case InstOp::MovqToMm:
    case InstOp::MovqFromMm:
    case InstOp::Paddw:
    case InstOp::Psubb:
    case InstOp::Psubw:
    case InstOp::Psubd:
    case InstOp::Pcmpeqw:
    case InstOp::Pcmpgtb:
    case InstOp::Pcmpgtw:
    case InstOp::Pcmpgtd:
    case InstOp::Pmulhw:
    case InstOp::Pmullw:
    case InstOp::Pmaddwd:
    case InstOp::Pshufw:
    case InstOp::Punpckhwd:
    case InstOp::Punpckhdq:
    case InstOp::Movs:
    case InstOp::Stos:
    case InstOp::Lods:
    case InstOp::Pushad:
    case InstOp::Popad:
    case InstOp::Fcmovcc:
    case InstOp::Fwait:
        return 0ULL;
    case InstOp::Andn:
    case InstOp::Blsi:
    case InstOp::Blsmsk:
    case InstOp::Blsr:
        // BMI1 defines CF, ZF, SF, OF (OF=0, CF set per op); PF/AF undefined
        return rflags::CF | rflags::ZF | rflags::SF | rflags::OF;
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
    case InstOp::Punpckhqdq: return "punpckhqdq";
    case InstOp::Packssdw: return "packssdw";
    case InstOp::Packsswb: return "packsswb";
    case InstOp::Psllw: return "psllw";
    case InstOp::Psrlw: return "psrlw";
    case InstOp::Psraw: return "psraw";
    case InstOp::Pslld: return "pslld";
    case InstOp::Psrld: return "psrld";
    case InstOp::Psrad: return "psrad";
    case InstOp::Pmovmskb: return "pmovmskb";
    case InstOp::Cpuid: return "cpuid";
    case InstOp::Rdtsc: return "rdtsc";
    case InstOp::Xgetbv: return "xgetbv";
    case InstOp::Pshufb: return "pshufb";
    case InstOp::Pmulld: return "pmulld";
    case InstOp::Pmuludq: return "pmuludq";
    case InstOp::Ptest: return "ptest";
    case InstOp::Pcmpeqq: return "pcmpeqq";
    case InstOp::Pminsd: return "pminsd";
    case InstOp::Pmaxsd: return "pmaxsd";
    case InstOp::Pminud: return "pminud";
    case InstOp::Pmaxud: return "pmaxud";
    case InstOp::Pmovsxbd: return "pmovsxbd";
    case InstOp::Pmovsxwd: return "pmovsxwd";
    case InstOp::Pmovzxbd: return "pmovzxbd";
    case InstOp::Pmovzxwd: return "pmovzxwd";
    case InstOp::Crc32: return "crc32";
    case InstOp::Palignr: return "palignr";
    case InstOp::Roundps: return "roundps";
    case InstOp::Roundpd: return "roundpd";
    case InstOp::Roundss: return "roundss";
    case InstOp::Roundsd: return "roundsd";
    case InstOp::Pextrb: return "pextrb";
    case InstOp::Pextrw: return "pextrw";
    case InstOp::Pextrd: return "pextrd";
    case InstOp::Pinsrb: return "pinsrb";
    case InstOp::Pinsrd: return "pinsrd";
    case InstOp::Pinsrq: return "pinsrq";
    case InstOp::Insertps: return "insertps";
    case InstOp::Vzeroupper: return "vzeroupper";
    case InstOp::Vzeroall: return "vzeroall";
    case InstOp::Vmovaps: return "vmovaps";
    case InstOp::Vmovups: return "vmovups";
    case InstOp::Vmovapd: return "vmovapd";
    case InstOp::Vmovupd: return "vmovupd";
    case InstOp::Vmovdqa: return "vmovdqa";
    case InstOp::Vmovdqu: return "vmovdqu";
    case InstOp::Vmovss: return "vmovss";
    case InstOp::Vmovsd: return "vmovsd";
    case InstOp::Vmovd: return "vmovd";
    case InstOp::Vmovq: return "vmovq";
    case InstOp::Vbroadcastss: return "vbroadcastss";
    case InstOp::Vbroadcastsd: return "vbroadcastsd";
    case InstOp::Vpbroadcastb: return "vpbroadcastb";
    case InstOp::Vpbroadcastd: return "vpbroadcastd";
    case InstOp::Vpbroadcastq: return "vpbroadcastq";
    case InstOp::Vaddps: return "vaddps";
    case InstOp::Vaddpd: return "vaddpd";
    case InstOp::Vaddss: return "vaddss";
    case InstOp::Vaddsd: return "vaddsd";
    case InstOp::Vsubps: return "vsubps";
    case InstOp::Vsubpd: return "vsubpd";
    case InstOp::Vsubss: return "vsubss";
    case InstOp::Vsubsd: return "vsubsd";
    case InstOp::Vmulps: return "vmulps";
    case InstOp::Vmulpd: return "vmulpd";
    case InstOp::Vmulss: return "vmulss";
    case InstOp::Vmulsd: return "vmulsd";
    case InstOp::Vdivps: return "vdivps";
    case InstOp::Vdivpd: return "vdivpd";
    case InstOp::Vdivss: return "vdivss";
    case InstOp::Vdivsd: return "vdivsd";
    case InstOp::Vsqrtps: return "vsqrtps";
    case InstOp::Vsqrtpd: return "vsqrtpd";
    case InstOp::Vsqrtss: return "vsqrtss";
    case InstOp::Vsqrtsd: return "vsqrtsd";
    case InstOp::Vminps: return "vminps";
    case InstOp::Vminpd: return "vminpd";
    case InstOp::Vmaxps: return "vmaxps";
    case InstOp::Vmaxpd: return "vmaxpd";
    case InstOp::Vxorps: return "vxorps";
    case InstOp::Vxorpd: return "vxorpd";
    case InstOp::Vandps: return "vandps";
    case InstOp::Vandpd: return "vandpd";
    case InstOp::Vandnps: return "vandnps";
    case InstOp::Vandnpd: return "vandnpd";
    case InstOp::Vorps: return "vorps";
    case InstOp::Vorpd: return "vorpd";
    case InstOp::Vshufps: return "vshufps";
    case InstOp::Vperm2f128: return "vperm2f128";
    case InstOp::Vperm2i128: return "vperm2i128";
    case InstOp::Vinsertf128: return "vinsertf128";
    case InstOp::Vpermd: return "vpermd";
    case InstOp::Vpermq: return "vpermq";
    case InstOp::Vpxor: return "vpxor";
    case InstOp::Vpand: return "vpand";
    case InstOp::Vpandn: return "vpandn";
    case InstOp::Vpor: return "vpor";
    case InstOp::Vpaddb: return "vpaddb";
    case InstOp::Vpaddw: return "vpaddw";
    case InstOp::Vpaddd: return "vpaddd";
    case InstOp::Vpaddq: return "vpaddq";
    case InstOp::Vpsubb: return "vpsubb";
    case InstOp::Vpsubw: return "vpsubw";
    case InstOp::Vpsubd: return "vpsubd";
    case InstOp::Vpsubq: return "vpsubq";
    case InstOp::Vpmulld: return "vpmulld";
    case InstOp::Vpcmpeqb: return "vpcmpeqb";
    case InstOp::Vpcmpeqw: return "vpcmpeqw";
    case InstOp::Vpcmpeqd: return "vpcmpeqd";
    case InstOp::Vpcmpeqq: return "vpcmpeqq";
    case InstOp::Vpcmpgtd: return "vpcmpgtd";
    case InstOp::Vpmovmskb: return "vpmovmskb";
    case InstOp::Vpshufb: return "vpshufb";
    case InstOp::Vpshufd: return "vpshufd";
    case InstOp::Vpunpcklbw: return "vpunpcklbw";
    case InstOp::Vpunpcklwd: return "vpunpcklwd";
    case InstOp::Vpunpckldq: return "vpunpckldq";
    case InstOp::Vpunpcklqdq: return "vpunpcklqdq";
    case InstOp::Vpunpckhbw: return "vpunpckhbw";
    case InstOp::Vpunpckhwd: return "vpunpckhwd";
    case InstOp::Vpunpckhdq: return "vpunpckhdq";
    case InstOp::Vpunpckhqdq: return "vpunpckhqdq";
    case InstOp::Vpslld: return "vpslld";
    case InstOp::Vpsllq: return "vpsllq";
    case InstOp::Vpsrld: return "vpsrld";
    case InstOp::Vpsrlq: return "vpsrlq";
    case InstOp::Vpsrad: return "vpsrad";
    case InstOp::Vptest: return "vptest";
    case InstOp::Vcvtsi2ss: return "vcvtsi2ss";
    case InstOp::Vcvtsi2sd: return "vcvtsi2sd";
    case InstOp::Vcvttss2si: return "vcvttss2si";
    case InstOp::Vcvttsd2si: return "vcvttsd2si";
    case InstOp::Vcvtss2sd: return "vcvtss2sd";
    case InstOp::Vcvtsd2ss: return "vcvtsd2ss";
    case InstOp::Vcvtdq2pd: return "vcvtdq2pd";
    case InstOp::Vucomiss: return "vucomiss";
    case InstOp::Vucomisd: return "vucomisd";
    case InstOp::Vfmadd132ps: return "vfmadd132ps";
    case InstOp::Vfmadd213ps: return "vfmadd213ps";
    case InstOp::Vfmadd231ps: return "vfmadd231ps";
    case InstOp::Vfmadd132pd: return "vfmadd132pd";
    case InstOp::Vfmadd213pd: return "vfmadd213pd";
    case InstOp::Vfmadd231pd: return "vfmadd231pd";
    case InstOp::Vfmadd132ss: return "vfmadd132ss";
    case InstOp::Vfmadd213ss: return "vfmadd213ss";
    case InstOp::Vfmadd231ss: return "vfmadd231ss";
    case InstOp::Vfmadd132sd: return "vfmadd132sd";
    case InstOp::Vfmadd213sd: return "vfmadd213sd";
    case InstOp::Vfmadd231sd: return "vfmadd231sd";
    case InstOp::Vfmsub132ps: return "vfmsub132ps";
    case InstOp::Vfmsub213ps: return "vfmsub213ps";
    case InstOp::Vfmsub231ps: return "vfmsub231ps";
    case InstOp::Vfmsub132pd: return "vfmsub132pd";
    case InstOp::Vfmsub213pd: return "vfmsub213pd";
    case InstOp::Vfmsub231pd: return "vfmsub231pd";
    case InstOp::Vfmsub213ss: return "vfmsub213ss";
    case InstOp::Vfmsub213sd: return "vfmsub213sd";
    case InstOp::Vfnmadd132ps: return "vfnmadd132ps";
    case InstOp::Vfnmadd213ps: return "vfnmadd213ps";
    case InstOp::Vfnmadd231ps: return "vfnmadd231ps";
    case InstOp::Vfnmadd132pd: return "vfnmadd132pd";
    case InstOp::Vfnmadd213pd: return "vfnmadd213pd";
    case InstOp::Vfnmadd231pd: return "vfnmadd231pd";
    case InstOp::Vfnmsub132ps: return "vfnmsub132ps";
    case InstOp::Vfnmsub213ps: return "vfnmsub213ps";
    case InstOp::Vfnmsub231ps: return "vfnmsub231ps";
    case InstOp::Vfnmsub132pd: return "vfnmsub132pd";
    case InstOp::Vfnmsub213pd: return "vfnmsub213pd";
    case InstOp::Vfnmsub231pd: return "vfnmsub231pd";
    case InstOp::Andn: return "andn";
    case InstOp::Blsi: return "blsi";
    case InstOp::Blsmsk: return "blsmsk";
    case InstOp::Blsr: return "blsr";
    case InstOp::Shlx: return "shlx";
    case InstOp::Sarx: return "sarx";
    case InstOp::Shrx: return "shrx";
    case InstOp::Rorx: return "rorx";
    case InstOp::Mulx: return "mulx";
    case InstOp::Cmpxchg8b: return "cmpxchg8b";
    case InstOp::Cmpxchg16b: return "cmpxchg16b";
    case InstOp::Pushad: return "pushad";
    case InstOp::Popad: return "popad";
    case InstOp::Cmps: return "cmps";
    case InstOp::Scas: return "scas";
    case InstOp::Lods: return "lods";
    case InstOp::Paddw: return "paddw";
    case InstOp::Psubb: return "psubb";
    case InstOp::Psubw: return "psubw";
    case InstOp::Psubd: return "psubd";
    case InstOp::Pcmpeqw: return "pcmpeqw";
    case InstOp::Pcmpgtb: return "pcmpgtb";
    case InstOp::Pcmpgtw: return "pcmpgtw";
    case InstOp::Pcmpgtd: return "pcmpgtd";
    case InstOp::Pmulhw: return "pmulhw";
    case InstOp::Pmullw: return "pmullw";
    case InstOp::Pmaddwd: return "pmaddwd";
    case InstOp::Pshufw: return "pshufw";
    case InstOp::Punpckhwd: return "punpckhwd";
    case InstOp::Punpckhdq: return "punpckhdq";
    case InstOp::Emms: return "emms";
    case InstOp::MovdToMm: return "movd";
    case InstOp::MovdFromMm: return "movd";
    case InstOp::MovqToMm: return "movq";
    case InstOp::MovqFromMm: return "movq";
    case InstOp::Aesenc: return "aesenc";
    case InstOp::Aesenclast: return "aesenclast";
    case InstOp::Aesdec: return "aesdec";
    case InstOp::Aesdeclast: return "aesdeclast";
    case InstOp::Aesimc: return "aesimc";
    case InstOp::Aeskeygenassist: return "aeskeygenassist";
    case InstOp::Pclmulqdq: return "pclmulqdq";
    case InstOp::Sha1rnds4: return "sha1rnds4";
    case InstOp::Sha1nexte: return "sha1nexte";
    case InstOp::Sha1msg1: return "sha1msg1";
    case InstOp::Sha1msg2: return "sha1msg2";
    case InstOp::Sha256rnds2: return "sha256rnds2";
    case InstOp::Sha256msg1: return "sha256msg1";
    case InstOp::Sha256msg2: return "sha256msg2";
    case InstOp::Fld: return "fld";
    case InstOp::Fst: return "fst";
    case InstOp::Fstp: return "fstp";
    case InstOp::Fild: return "fild";
    case InstOp::Fist: return "fist";
    case InstOp::Fistp: return "fistp";
    case InstOp::Fadd: return "fadd";
    case InstOp::Faddp: return "faddp";
    case InstOp::Fsub: return "fsub";
    case InstOp::Fsubp: return "fsubp";
    case InstOp::Fsubr: return "fsubr";
    case InstOp::Fsubrp: return "fsubrp";
    case InstOp::Fmul: return "fmul";
    case InstOp::Fmulp: return "fmulp";
    case InstOp::Fdiv: return "fdiv";
    case InstOp::Fdivp: return "fdivp";
    case InstOp::Fdivr: return "fdivr";
    case InstOp::Fdivrp: return "fdivrp";
    case InstOp::Fiadd: return "fiadd";
    case InstOp::Fisub: return "fisub";
    case InstOp::Fisubr: return "fisubr";
    case InstOp::Fimul: return "fimul";
    case InstOp::Fidiv: return "fidiv";
    case InstOp::Fidivr: return "fidivr";
    case InstOp::Fcom: return "fcom";
    case InstOp::Fcomp: return "fcomp";
    case InstOp::Fcompp: return "fcompp";
    case InstOp::Fucom: return "fucom";
    case InstOp::Fucomp: return "fucomp";
    case InstOp::Fucompp: return "fucompp";
    case InstOp::Fcomi: return "fcomi";
    case InstOp::Fcomip: return "fcomip";
    case InstOp::Fucomi: return "fucomi";
    case InstOp::Fucomip: return "fucomip";
    case InstOp::Fchs: return "fchs";
    case InstOp::Fabs: return "fabs";
    case InstOp::Fsqrt: return "fsqrt";
    case InstOp::Ftst: return "ftst";
    case InstOp::Fxam: return "fxam";
    case InstOp::Fld1: return "fld1";
    case InstOp::Fldl2t: return "fldl2t";
    case InstOp::Fldl2e: return "fldl2e";
    case InstOp::Fldpi: return "fldpi";
    case InstOp::Fldlg2: return "fldlg2";
    case InstOp::Fldln2: return "fldln2";
    case InstOp::Fldz: return "fldz";
    case InstOp::Fxch: return "fxch";
    case InstOp::Fnop: return "fnop";
    case InstOp::Fnstsw: return "fnstsw";
    case InstOp::Fnstcw: return "fnstcw";
    case InstOp::Fldcw: return "fldcw";
    case InstOp::Fninit: return "fninit";
    case InstOp::Ffree: return "ffree";
    case InstOp::Fcmovcc: return "fcmovcc";
    case InstOp::Fsin: return "fsin";
    case InstOp::Fcos: return "fcos";
    case InstOp::Fsincos: return "fsincos";
    case InstOp::Fptan: return "fptan";
    case InstOp::Fpatan: return "fpatan";
    case InstOp::F2xm1: return "f2xm1";
    case InstOp::Fyl2x: return "fyl2x";
    case InstOp::Fscale: return "fscale";
    case InstOp::Frndint: return "frndint";
    case InstOp::Fwait: return "fwait";
    }
    return "unknown";
}

}  // namespace openrosetta::core
