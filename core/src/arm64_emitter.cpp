// Spec: ARM Architecture Reference Manual (ARM DDI 0487) C6.2 (A64 Encoding)
// Spec: ARM Architecture Reference Manual C4.1 (A64 Instruction Set Encoding)
// Spec: ADR-003 (x18 permanently banned; FEAT_LRCPC2/FEAT_LSE/FEAT_FlagM/M2)

#include "openrosetta/core/arm64_emitter.hpp"

#include <cstdlib>

namespace openrosetta::core {
namespace {

uint32_t enc_size_bits(uint8_t size_bytes) {
    if (size_bytes == 1) return 0b00u;
    if (size_bytes == 2) return 0b01u;
    if (size_bytes == 4) return 0b10u;
    return 0b11u;
}

uint32_t rnum(A64Reg r) {
    Arm64Emitter::check_no_x18(r);
    return static_cast<uint32_t>(r) & 31u;
}

}  // namespace

void Arm64Emitter::check_no_x18(A64Reg r) {
    if (r == A64Reg::X18_BANNED) {
        std::abort();
    }
}

uint32_t Arm64Emitter::encode_branch(const BranchPatch& p, size_t target_index) {
    const int64_t diff = static_cast<int64_t>(target_index) - static_cast<int64_t>(p.index);
    if (p.is_tbnz) {
        const uint32_t b5 = (static_cast<uint32_t>(p.tbnz_bit) >> 5) & 1u;
        const uint32_t b40 = static_cast<uint32_t>(p.tbnz_bit) & 31u;
        const uint32_t imm14 = static_cast<uint32_t>(diff) & 0x3FFFu;
        return (b5 << 31) | 0x37000000u | (b40 << 19) | (imm14 << 5) | rnum(p.cbz_rt);
    }
    if (p.is_cbz) {
        const uint32_t sf = p.cbz_is64 ? (1u << 31) : 0u;
        const uint32_t op = p.cbz_nz ? (1u << 24) : 0u;
        const uint32_t imm19 = static_cast<uint32_t>(diff) & 0x7FFFFu;
        return sf | (0x34u << 24) | op | (imm19 << 5) | rnum(p.cbz_rt);
    }
    if (p.is_cond) {
        const uint32_t imm19 = static_cast<uint32_t>(diff) & 0x7FFFFu;
        return 0x54000000u | (imm19 << 5) | static_cast<uint32_t>(p.cond);
    }
    const uint32_t imm26 = static_cast<uint32_t>(diff) & 0x03FFFFFFu;
    return 0x14000000u | imm26;
}

void Arm64Emitter::bind(Label& lbl) {
    lbl.bound_index = code_.size();
    for (size_t pi : lbl.fixup_indices) {
        code_[patches_[pi].index] = encode_branch(patches_[pi], lbl.bound_index);
        patches_[pi].resolved = true;
    }
    lbl.fixup_indices.clear();
}

void Arm64Emitter::finalize_fixups() {
    for (const auto& p : patches_) {
        if (!p.resolved) std::abort();
    }
    patches_.clear();
}

void Arm64Emitter::movz(bool is64, A64Reg rd, uint16_t imm16, uint8_t lsl16) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t hw = static_cast<uint32_t>(lsl16 & 3u);
    emit(sf | 0x52800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | rnum(rd));
}

void Arm64Emitter::movk(bool is64, A64Reg rd, uint16_t imm16, uint8_t lsl16) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t hw = static_cast<uint32_t>(lsl16 & 3u);
    emit(sf | 0x72800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | rnum(rd));
}

void Arm64Emitter::mov_imm64(A64Reg rd, uint64_t val) {
    movz(true, rd, static_cast<uint16_t>(val & 0xFFFFu), 0);
    if ((val >> 16) & 0xFFFFu) movk(true, rd, static_cast<uint16_t>((val >> 16) & 0xFFFFu), 1);
    if ((val >> 32) & 0xFFFFu) movk(true, rd, static_cast<uint16_t>((val >> 32) & 0xFFFFu), 2);
    if ((val >> 48) & 0xFFFFu) movk(true, rd, static_cast<uint16_t>((val >> 48) & 0xFFFFu), 3);
}

void Arm64Emitter::mov_imm64_fixed4(A64Reg rd, uint64_t val) {
    movz(true, rd, static_cast<uint16_t>(val & 0xFFFFu), 0);
    movk(true, rd, static_cast<uint16_t>((val >> 16) & 0xFFFFu), 1);
    movk(true, rd, static_cast<uint16_t>((val >> 32) & 0xFFFFu), 2);
    movk(true, rd, static_cast<uint16_t>((val >> 48) & 0xFFFFu), 3);
}

void Arm64Emitter::mov_reg(bool is64, A64Reg rd, A64Reg rm) {
    // ORR Rd, XZR, Rm
    orr_reg(is64, rd, A64Reg::XZR_SP, rm);
}

void Arm64Emitter::add_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12, bool allow_sp) {
    (void)allow_sp;
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x11000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sub_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12, bool allow_sp) {
    (void)allow_sp;
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x51000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::adds_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x31000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::subs_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x71000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::add_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t s = set_flags ? (1u << 29) : 0u;
    emit(sf | s | 0x0B000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::add_reg_lsl(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, uint8_t shift) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x0B000000u | (rnum(rm) << 16) | ((static_cast<uint32_t>(shift) & 63u) << 10) |
         (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sub_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t s = set_flags ? (1u << 29) : 0u;
    emit(sf | s | 0x4B000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::adc_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t s = set_flags ? (1u << 29) : 0u;
    emit(sf | s | 0x1A000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sbc_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t s = set_flags ? (1u << 29) : 0u;
    emit(sf | s | 0x5A000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::cmp_reg(bool is64, A64Reg rn, A64Reg rm) {
    sub_reg(is64, A64Reg::XZR_SP, rn, rm, true);
}

void Arm64Emitter::cmp_imm(bool is64, A64Reg rn, uint16_t imm12) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x71000000u | (static_cast<uint32_t>(imm12 & 0xFFFu) << 10) | (rnum(rn) << 5) | 31u);
}

void Arm64Emitter::and_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t opc = set_flags ? (0b11u << 29) : 0u;
    emit(sf | opc | 0x0A000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::and_imm_lowbits(bool is64, A64Reg rd, A64Reg rn, uint8_t low_bits) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t n = is64 ? (1u << 22) : 0u;
    const uint32_t imms = static_cast<uint32_t>(low_bits - 1u) & 0x3Fu;
    emit(sf | n | 0x12000000u | (imms << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::orr_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x2A000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::eor_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x4A000000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::mvn_reg(bool is64, A64Reg rd, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x2A200000u | (rnum(rm) << 16) | (31u << 5) | rnum(rd));
}

void Arm64Emitter::tst_imm_bit0(bool is64, A64Reg rn) {
    // ANDS XZR/WZR, Rn, #1 (immr=0, imms=0, N=is64)
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t n = is64 ? (1u << 22) : 0u;
    emit(sf | 0x72000000u | n | (rnum(rn) << 5) | 31u);
}

void Arm64Emitter::lslv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1AC02000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::lsrv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1AC02400u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::asrv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1AC02800u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::rorv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1AC02C00u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::mul(bool is64, A64Reg rd, A64Reg rn, A64Reg rm) {
    // MADD Rd, Rn, Rm, XZR
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1B007C00u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::umulh(A64Reg rd, A64Reg rn, A64Reg rm) {
    emit(0x9BC07C00u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::smulh(A64Reg rd, A64Reg rn, A64Reg rm) {
    emit(0x9B407C00u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::rev32(A64Reg rd, A64Reg rn) {
    emit(0x5AC00800u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::rev64(A64Reg rd, A64Reg rn) {
    emit(0xDAC00C00u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::rbit(bool is64, A64Reg rd, A64Reg rn) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x5AC00000u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::clz(bool is64, A64Reg rd, A64Reg rn) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x5AC01000u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sxtb(bool is64, A64Reg rd, A64Reg rn) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t n = is64 ? (1u << 22) : 0u;
    emit(sf | n | 0x13001C00u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sxth(bool is64, A64Reg rd, A64Reg rn) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t n = is64 ? (1u << 22) : 0u;
    emit(sf | n | 0x13003C00u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::sxtw(A64Reg rd, A64Reg rn) {
    emit(0x93407C00u | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::ubfm_byte(A64Reg rd, A64Reg rn, uint8_t lsb, uint8_t width) {
    const uint32_t immr = static_cast<uint32_t>(lsb & 31u);
    const uint32_t imms = static_cast<uint32_t>((lsb + width - 1u) & 31u);
    emit(0x53000000u | (immr << 16) | (imms << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::bfi(bool is64, A64Reg rd, A64Reg rn, uint8_t lsb, uint8_t width) {
    const uint32_t bits = is64 ? 64u : 32u;
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    const uint32_t n = is64 ? (1u << 22) : 0u;
    const uint32_t immr = (bits - (lsb % bits)) % bits;
    const uint32_t imms = static_cast<uint32_t>(width - 1u);
    emit(sf | n | 0x33000000u | (immr << 16) | (imms << 10) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::csel(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, A64Cond cond) {
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1A800000u | (rnum(rm) << 16) | (static_cast<uint32_t>(cond) << 12) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::cset(bool is64, A64Reg rd, A64Cond cond) {
    // CSINC Rd, XZR, XZR, invert(cond)
    const uint32_t inv = static_cast<uint32_t>(cond) ^ 1u;
    const uint32_t sf = is64 ? (1u << 31) : 0u;
    emit(sf | 0x1A800400u | (31u << 16) | (inv << 12) | (31u << 5) | rnum(rd));
}

void Arm64Emitter::cfinv() {
    emit(0xD500401Fu);
}

void Arm64Emitter::rmif(A64Reg rn, uint8_t rshift, uint8_t mask4) {
    emit(0xBA000400u | (static_cast<uint32_t>(rshift & 63u) << 15) | (rnum(rn) << 5) | (mask4 & 0xFu));
}

void Arm64Emitter::setf8(A64Reg rn) {
    emit(0x3A00080Du | (rnum(rn) << 5));
}

void Arm64Emitter::setf16(A64Reg rn) {
    emit(0x3A00480Du | (rnum(rn) << 5));
}

void Arm64Emitter::ldr_uoff(uint8_t size_bytes, A64Reg rt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm12 = (byte_offset / size_bytes) & 0xFFFu;
    emit((sz << 30) | 0x39400000u | (imm12 << 10) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::str_uoff(uint8_t size_bytes, A64Reg rt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm12 = (byte_offset / size_bytes) & 0xFFFu;
    emit((sz << 30) | 0x39000000u | (imm12 << 10) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit((sz << 30) | 0x38400000u | (imm9 << 12) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::stur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit((sz << 30) | 0x38000000u | (imm9 << 12) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldp_x(A64Reg rt1, A64Reg rt2, A64Reg rn, int32_t byte_offset) {
    const uint32_t imm7 = static_cast<uint32_t>(byte_offset / 8) & 0x7Fu;
    emit(0xA9400000u | (imm7 << 15) | (rnum(rt2) << 10) | (rnum(rn) << 5) | rnum(rt1));
}

void Arm64Emitter::stp_x(A64Reg rt1, A64Reg rt2, A64Reg rn, int32_t byte_offset) {
    const uint32_t imm7 = static_cast<uint32_t>(byte_offset / 8) & 0x7Fu;
    emit(0xA9000000u | (imm7 << 15) | (rnum(rt2) << 10) | (rnum(rn) << 5) | rnum(rt1));
}

void Arm64Emitter::ldr_uxtw(uint8_t size_bytes, A64Reg rt, A64Reg r_base, A64Reg w_ea) {
    const uint32_t sz = enc_size_bits(size_bytes);
    // option = 0b010 (UXTW), S = 0
    emit((sz << 30) | 0x38604800u | (rnum(w_ea) << 16) | (rnum(r_base) << 5) | rnum(rt));
}

void Arm64Emitter::str_uxtw(uint8_t size_bytes, A64Reg rt, A64Reg r_base, A64Reg w_ea) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38204800u | (rnum(w_ea) << 16) | (rnum(r_base) << 5) | rnum(rt));
}

void Arm64Emitter::ldr_reg_x(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm) {
    const uint32_t sz = enc_size_bits(size_bytes);
    // option = 0b011 (LSL), S = 0
    emit((sz << 30) | 0x38606800u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::str_reg_x(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38206800u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldr_reg_lsl(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm, bool scale) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t s = scale ? (1u << 12) : 0u;
    emit((sz << 30) | 0x38606800u | (rnum(rm) << 16) | s | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::str_reg_lsl(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm, bool scale) {
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t s = scale ? (1u << 12) : 0u;
    emit((sz << 30) | 0x38206800u | (rnum(rm) << 16) | s | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::add_reg_uxtw(A64Reg rd, A64Reg rn, A64Reg rm) {
    emit(0x8B204000u | (rnum(rm) << 16) | (rnum(rn) << 5) | rnum(rd));
}

void Arm64Emitter::ldapur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9) {
    // FEAT_LRCPC2 LDAPUR: size | 0b011001010 | simm9 | 00 | Rn | Rt (ARM DDI 0487 C6.2.159)
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit((sz << 30) | 0x19400000u | (imm9 << 12) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::stlur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9) {
    // FEAT_LRCPC2 STLUR: size | 0b011001000 | simm9 | 00 | Rn | Rt (ARM DDI 0487 C6.2.307)
    const uint32_t sz = enc_size_bits(size_bytes);
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit((sz << 30) | 0x19000000u | (imm9 << 12) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldapr(uint8_t size_bytes, A64Reg rt, A64Reg rn) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38BFC000u | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::stlr(uint8_t size_bytes, A64Reg rt, A64Reg rn) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x089FFC00u | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::dmb(A64DmbOpt opt) {
    emit(0xD50330BFu | (static_cast<uint32_t>(opt) << 8));
}

void Arm64Emitter::ldaddal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    // FEAT_LSE LDADDAL: size | 111000 | A=1 | R=1 | 1 | Rs | 000000 | Rn | Rt
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38E00000u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::swpal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    // FEAT_LSE SWPAL: size | 111000 | A=1 | R=1 | 1 | Rs | 100000 | Rn | Rt
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38E08000u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::casal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    // FEAT_LSE CASAL: size | 001000 | 1 | L=1 | 1 | Rs | o0=1 | 11111 | Rn | Rt
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x08E0FC00u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::caspal(A64Reg rs, A64Reg rt, A64Reg rn) {
    // FEAT_LSE CASPAL 64-bit pair (sz=1): 0x4860FC00 | (Rs << 16) | (Rn << 5) | Rt
    // Caller must ensure rs and rt are even registers (pair Rs,Rs+1 and Rt,Rt+1).
    emit(0x4860FC00u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldsetal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38E03000u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldclral(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38E01000u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::ldeoral(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn) {
    const uint32_t sz = enc_size_bits(size_bytes);
    emit((sz << 30) | 0x38E02000u | (rnum(rs) << 16) | (rnum(rn) << 5) | rnum(rt));
}

void Arm64Emitter::fmov_d_to_x(A64Reg rd, uint8_t vn) {
    emit(0x9E660000u | (static_cast<uint32_t>(vn & 31u) << 5) | rnum(rd));
}

void Arm64Emitter::fmov_x_to_d(uint8_t vd, A64Reg rn) {
    emit(0x9E670000u | (rnum(rn) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::umov_x_d1(A64Reg rd, uint8_t vn) {
    emit(0x4E183C00u | (static_cast<uint32_t>(vn & 31u) << 5) | rnum(rd));
}

void Arm64Emitter::cnt_v_8b(uint8_t vd, uint8_t vn) {
    emit(0x0E205800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::addv_b_8b(uint8_t vd, uint8_t vn) {
    emit(0x0E31B800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::ldr_q_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 16u) & 0xFFFu;
    emit(0x3DC00000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::str_q_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 16u) & 0xFFFu;
    emit(0x3D800000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::ldur_q(uint8_t vt, A64Reg rn, int16_t simm9) {
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit(0x3CC00000u | (imm9 << 12) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::stur_q(uint8_t vt, A64Reg rn, int16_t simm9) {
    const uint32_t imm9 = static_cast<uint32_t>(simm9) & 0x1FFu;
    emit(0x3C800000u | (imm9 << 12) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::ldr_q_reg(uint8_t vt, A64Reg rn, A64Reg rm, bool scale) {
    const uint32_t s = scale ? (1u << 12) : 0u;
    emit(0x3CE06800u | (rnum(rm) << 16) | s | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::str_q_reg(uint8_t vt, A64Reg rn, A64Reg rm, bool scale) {
    const uint32_t s = scale ? (1u << 12) : 0u;
    emit(0x3CA06800u | (rnum(rm) << 16) | s | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::ldr_s_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 4u) & 0xFFFu;
    emit(0xBD400000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::str_s_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 4u) & 0xFFFu;
    emit(0xBD000000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::ldr_d_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 8u) & 0xFFFu;
    emit(0xFD400000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

void Arm64Emitter::str_d_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset) {
    const uint32_t imm12 = (byte_offset / 8u) & 0xFFFu;
    emit(0xFD000000u | (imm12 << 10) | (rnum(rn) << 5) | static_cast<uint32_t>(vt & 31u));
}

namespace {
inline uint32_t neon_3op(uint32_t base, uint8_t vd, uint8_t vn, uint8_t vm) {
    return base | (static_cast<uint32_t>(vm & 31u) << 16) |
           (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u);
}
}  // namespace

void Arm64Emitter::fadd_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4E20D400u, vd, vn, vm)); }
void Arm64Emitter::fsub_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EA0D400u, vd, vn, vm)); }
void Arm64Emitter::fmul_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6E20DC00u, vd, vn, vm)); }
void Arm64Emitter::fdiv_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6E20FC00u, vd, vn, vm)); }

void Arm64Emitter::fadd_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4E60D400u, vd, vn, vm)); }
void Arm64Emitter::fsub_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EE0D400u, vd, vn, vm)); }
void Arm64Emitter::fmul_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6E60DC00u, vd, vn, vm)); }
void Arm64Emitter::fdiv_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6E60FC00u, vd, vn, vm)); }

void Arm64Emitter::fadd_s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E202800u, vd, vn, vm)); }
void Arm64Emitter::fsub_s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E203800u, vd, vn, vm)); }
void Arm64Emitter::fmul_s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E200800u, vd, vn, vm)); }
void Arm64Emitter::fdiv_s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E201800u, vd, vn, vm)); }

void Arm64Emitter::fadd_d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E602800u, vd, vn, vm)); }
void Arm64Emitter::fsub_d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E603800u, vd, vn, vm)); }
void Arm64Emitter::fmul_d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E600800u, vd, vn, vm)); }
void Arm64Emitter::fdiv_d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x1E601800u, vd, vn, vm)); }

void Arm64Emitter::orr_16b(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EA01C00u, vd, vn, vm)); }
void Arm64Emitter::eor_16b(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6E201C00u, vd, vn, vm)); }
void Arm64Emitter::and_16b(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4E201C00u, vd, vn, vm)); }
void Arm64Emitter::fmla_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4E20CC00u, vd, vn, vm)); }
void Arm64Emitter::fmla_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4E60CC00u, vd, vn, vm)); }
void Arm64Emitter::fmls_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EA0CC00u, vd, vn, vm)); }
void Arm64Emitter::fmls_2d(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EE0CC00u, vd, vn, vm)); }
void Arm64Emitter::add_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EA08400u, vd, vn, vm)); }
void Arm64Emitter::sub_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x6EA08400u, vd, vn, vm)); }
void Arm64Emitter::mul_4s(uint8_t vd, uint8_t vn, uint8_t vm) { emit(neon_3op(0x4EA09C00u, vd, vn, vm)); }
void Arm64Emitter::fneg_4s(uint8_t vd, uint8_t vn) { emit(0x6EA0F800u | ((static_cast<uint32_t>(vn) & 31u) << 5) | (vd & 31u)); }
void Arm64Emitter::fneg_2d(uint8_t vd, uint8_t vn) { emit(0x6EE0F800u | ((static_cast<uint32_t>(vn) & 31u) << 5) | (vd & 31u)); }

void Arm64Emitter::dup_4s_elem(uint8_t vd, uint8_t vn, uint8_t elem_idx) {
    emit(0x4E040400u | ((static_cast<uint32_t>(elem_idx) & 3u) << 19) |
         (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::dup_2d_0(uint8_t vd, uint8_t vn) {
    emit(0x4E080400u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::fmov_s_to_w(A64Reg rd, uint8_t vn) {
    emit(0x1E260000u | (static_cast<uint32_t>(vn & 31u) << 5) | rnum(rd));
}

void Arm64Emitter::fmov_w_to_s(uint8_t vd, A64Reg rn) {
    emit(0x1E270000u | (rnum(rn) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::ins_s0(uint8_t vd, uint8_t vn) {
    emit(0x6E040400u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::ins_d0(uint8_t vd, uint8_t vn) {
    emit(0x6E080400u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::aese(uint8_t vd, uint8_t vn) {
    emit(0x4E284800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::aesd(uint8_t vd, uint8_t vn) {
    emit(0x4E285800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::aesmc(uint8_t vd, uint8_t vn) {
    emit(0x4E286800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::aesimc(uint8_t vd, uint8_t vn) {
    emit(0x4E287800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::pmull(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x0EE0E000u, vd, vn, vm));
}

void Arm64Emitter::pmull2(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x4EE0E000u, vd, vn, vm));
}

void Arm64Emitter::ext_16b(uint8_t vd, uint8_t vn, uint8_t vm, uint8_t imm4) {
    emit(0x6E000000u | (static_cast<uint32_t>(vm & 31u) << 16) |
         (static_cast<uint32_t>(imm4 & 15u) << 11) |
         (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::sha256h(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x5E004000u, vd, vn, vm));
}

void Arm64Emitter::sha256h2(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x5E005000u, vd, vn, vm));
}

void Arm64Emitter::sha256su0(uint8_t vd, uint8_t vn) {
    emit(0x5E282800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::sha256su1(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x5E006000u, vd, vn, vm));
}

void Arm64Emitter::rev32_16b(uint8_t vd, uint8_t vn) {
    emit(0x6E200800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::rev64_16b(uint8_t vd, uint8_t vn) {
    emit(0x4E200800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::rev64_4s(uint8_t vd, uint8_t vn) {
    emit(0x4EA00800u | (static_cast<uint32_t>(vn & 31u) << 5) | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::zip1_2d(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x4EC03800u, vd, vn, vm));
}

void Arm64Emitter::zip2_2d(uint8_t vd, uint8_t vn, uint8_t vm) {
    emit(neon_3op(0x4EC07800u, vd, vn, vm));
}

void Arm64Emitter::movi_16b_zero(uint8_t vd) {
    emit(0x4F00E400u | static_cast<uint32_t>(vd & 31u));
}

void Arm64Emitter::b(Label& lbl) {
    BranchPatch p{code_.size(), false, A64Cond::AL, false, false, false, A64Reg::X0, false, 0, false};
    if (lbl.bound_index != SIZE_MAX) {
        emit(encode_branch(p, lbl.bound_index));
    } else {
        lbl.fixup_indices.push_back(patches_.size());
        patches_.push_back(p);
        emit(0x14000000u);
    }
}

void Arm64Emitter::b_cond(A64Cond cond, Label& lbl) {
    BranchPatch p{code_.size(), true, cond, false, false, false, A64Reg::X0, false, 0, false};
    if (lbl.bound_index != SIZE_MAX) {
        emit(encode_branch(p, lbl.bound_index));
    } else {
        lbl.fixup_indices.push_back(patches_.size());
        patches_.push_back(p);
        emit(0x54000000u);
    }
}

void Arm64Emitter::cbz(bool is64, A64Reg rt, Label& lbl) {
    check_no_x18(rt);
    BranchPatch p{code_.size(), false, A64Cond::AL, true, false, is64, rt, false, 0, false};
    if (lbl.bound_index != SIZE_MAX) {
        emit(encode_branch(p, lbl.bound_index));
    } else {
        lbl.fixup_indices.push_back(patches_.size());
        patches_.push_back(p);
        emit(0x34000000u);
    }
}

void Arm64Emitter::cbnz(bool is64, A64Reg rt, Label& lbl) {
    check_no_x18(rt);
    BranchPatch p{code_.size(), false, A64Cond::AL, true, true, is64, rt, false, 0, false};
    if (lbl.bound_index != SIZE_MAX) {
        emit(encode_branch(p, lbl.bound_index));
    } else {
        lbl.fixup_indices.push_back(patches_.size());
        patches_.push_back(p);
        emit(0x35000000u);
    }
}

void Arm64Emitter::tbnz(A64Reg rt, uint8_t bit, Label& lbl) {
    check_no_x18(rt);
    BranchPatch p{code_.size(), false, A64Cond::AL, false, false, false, rt, true, bit, false};
    if (lbl.bound_index != SIZE_MAX) {
        emit(encode_branch(p, lbl.bound_index));
    } else {
        lbl.fixup_indices.push_back(patches_.size());
        patches_.push_back(p);
        emit(0x37000000u);
    }
}

void Arm64Emitter::tbnz_rel(A64Reg rt, uint8_t bit, int32_t imm14_words) {
    check_no_x18(rt);
    const uint32_t b5 = (static_cast<uint32_t>(bit) >> 5) & 1u;
    const uint32_t b40 = static_cast<uint32_t>(bit) & 31u;
    const uint32_t imm14 = static_cast<uint32_t>(imm14_words) & 0x3FFFu;
    emit((b5 << 31) | 0x37000000u | (b40 << 19) | (imm14 << 5) | rnum(rt));
}

void Arm64Emitter::blr(A64Reg rn) {
    emit(0xD63F0000u | (rnum(rn) << 5));
}

void Arm64Emitter::br(A64Reg rn) {
    emit(0xD61F0000u | (rnum(rn) << 5));
}

void Arm64Emitter::ret() {
    emit(0xD65F03C0u);
}

}  // namespace openrosetta::core
