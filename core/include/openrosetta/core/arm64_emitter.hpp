#pragma once

// Spec: ARM Architecture Reference Manual (ARM DDI 0487) C6.2 (A64 Instruction Set)
// Spec: ADR-003 (x18 permanently banned; FEAT_LRCPC2/FEAT_LSE/FEAT_FlagM/M2; no FEAT_LRCPC3)

#include <cstddef>
#include <cstdint>
#include <vector>

namespace openrosetta::core {

enum class A64Reg : uint8_t {
    X0 = 0, X1 = 1, X2 = 2, X3 = 3, X4 = 4, X5 = 5, X6 = 6, X7 = 7,
    X8 = 8, X9 = 9, X10 = 10, X11 = 11, X12 = 12, X13 = 13, X14 = 14, X15 = 15,
    X16 = 16, X17 = 17, X18_BANNED = 18, X19 = 19, X20 = 20, X21 = 21, X22 = 22, X23 = 23,
    X24 = 24, X25 = 25, X26 = 26, X27 = 27, X28 = 28, X29 = 29, X30 = 30,
    XZR_SP = 31
};

enum class A64Cond : uint8_t {
    EQ = 0x0, NE = 0x1, CS = 0x2, CC = 0x3, MI = 0x4, PL = 0x5, VS = 0x6, VC = 0x7,
    HI = 0x8, LS = 0x9, GE = 0xA, LT = 0xB, GT = 0xC, LE = 0xD, AL = 0xE
};

enum class A64DmbOpt : uint8_t {
    ISHLD = 0b1001,
    ISHST = 0b1010,
    ISH = 0b1011,
};

struct Label {
    size_t bound_index = SIZE_MAX;
    std::vector<size_t> fixup_indices;
};

class Arm64Emitter {
public:
    Arm64Emitter() = default;

    const std::vector<uint32_t>& words() const { return code_; }
    size_t size_bytes() const { return code_.size() * sizeof(uint32_t); }

    void bind(Label& lbl);
    void finalize_fixups();

    // Runtime invariant enforcement: X18 is permanently forbidden (EXP-006).
    static void check_no_x18(A64Reg r);

    // Data processing (immediate & register)
    void movz(bool is64, A64Reg rd, uint16_t imm16, uint8_t lsl16 = 0);
    void movk(bool is64, A64Reg rd, uint16_t imm16, uint8_t lsl16 = 0);
    void mov_imm64(A64Reg rd, uint64_t val);
    void mov_imm64_fixed4(A64Reg rd, uint64_t val);
    void mov_reg(bool is64, A64Reg rd, A64Reg rm);

    void add_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12, bool allow_sp = false);
    void sub_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12, bool allow_sp = false);
    void adds_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12);
    void subs_imm(bool is64, A64Reg rd, A64Reg rn, uint16_t imm12);
    void add_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags = false);
    void add_reg_lsl(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, uint8_t shift);
    void sub_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags = false);
    void adc_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags = false);
    void sbc_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags = false);
    void cmp_reg(bool is64, A64Reg rn, A64Reg rm);
    void cmp_imm(bool is64, A64Reg rn, uint16_t imm12);

    void and_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, bool set_flags = false);
    void and_imm_lowbits(bool is64, A64Reg rd, A64Reg rn, uint8_t low_bits);
    void orr_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void eor_reg(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void mvn_reg(bool is64, A64Reg rd, A64Reg rm);
    void tst_imm_bit0(bool is64, A64Reg rn);

    void lslv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void lsrv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void asrv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void rorv(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);

    void mul(bool is64, A64Reg rd, A64Reg rn, A64Reg rm);
    void umulh(A64Reg rd, A64Reg rn, A64Reg rm);
    void smulh(A64Reg rd, A64Reg rn, A64Reg rm);

    void rev32(A64Reg rd, A64Reg rn);
    void rev64(A64Reg rd, A64Reg rn);
    void rbit(bool is64, A64Reg rd, A64Reg rn);
    void clz(bool is64, A64Reg rd, A64Reg rn);
    void sxtb(bool is64, A64Reg rd, A64Reg rn);
    void sxth(bool is64, A64Reg rd, A64Reg rn);
    void sxtw(A64Reg rd, A64Reg rn);
    void ubfm_byte(A64Reg rd, A64Reg rn, uint8_t lsb, uint8_t width);
    void bfi(bool is64, A64Reg rd, A64Reg rn, uint8_t lsb, uint8_t width);

    void csel(bool is64, A64Reg rd, A64Reg rn, A64Reg rm, A64Cond cond);
    void cset(bool is64, A64Reg rd, A64Cond cond);

    // FEAT_FlagM / FEAT_FlagM2
    void cfinv();
    void rmif(A64Reg rn, uint8_t rshift, uint8_t mask4);
    void setf8(A64Reg rn);
    void setf16(A64Reg rn);

    // Memory loads & stores (unsigned scaled offset, plus FEAT_LRCPC2 unscaled signed imm9)
    void ldr_uoff(uint8_t size_bytes, A64Reg rt, A64Reg rn, uint32_t byte_offset);
    void str_uoff(uint8_t size_bytes, A64Reg rt, A64Reg rn, uint32_t byte_offset);
    void ldur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9);
    void stur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9);
    void ldp_x(A64Reg rt1, A64Reg rt2, A64Reg rn, int32_t byte_offset);
    void stp_x(A64Reg rt1, A64Reg rt2, A64Reg rn, int32_t byte_offset);
    void ldr_uxtw(uint8_t size_bytes, A64Reg rt, A64Reg r_base, A64Reg w_ea);
    void str_uxtw(uint8_t size_bytes, A64Reg rt, A64Reg r_base, A64Reg w_ea);
    void ldr_reg_x(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm);
    void str_reg_x(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm);
    void ldr_reg_lsl(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm, bool scale);
    void str_reg_lsl(uint8_t size_bytes, A64Reg rt, A64Reg rn, A64Reg rm, bool scale);
    void add_reg_uxtw(A64Reg rd, A64Reg rn, A64Reg rm);

    // FEAT_LRCPC / FEAT_LRCPC2 software x86-TSO ordering (ADR-003 Rule 3)
    void ldapur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9);
    void stlur(uint8_t size_bytes, A64Reg rt, A64Reg rn, int16_t simm9);
    void ldapr(uint8_t size_bytes, A64Reg rt, A64Reg rn);
    void stlr(uint8_t size_bytes, A64Reg rt, A64Reg rn);

    // Barriers & FEAT_LSE atomics
    void dmb(A64DmbOpt opt);
    void ldaddal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);
    void swpal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);
    void casal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);
    void caspal(A64Reg rs, A64Reg rt, A64Reg rn);
    void ldsetal(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);
    void ldclral(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);
    void ldeoral(uint8_t size_bytes, A64Reg rs, A64Reg rt, A64Reg rn);

    // NEON 128-bit load/store & FP/SIMD operations (ARM DDI 0487 C7.2)
    void fmov_d_to_x(A64Reg rd, uint8_t vn);
    void fmov_x_to_d(uint8_t vd, A64Reg rn);
    void umov_x_d1(A64Reg rd, uint8_t vn);
    void cnt_v_8b(uint8_t vd, uint8_t vn);
    void addv_b_8b(uint8_t vd, uint8_t vn);
    void ldr_q_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void str_q_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void ldur_q(uint8_t vt, A64Reg rn, int16_t simm9);
    void stur_q(uint8_t vt, A64Reg rn, int16_t simm9);
    void ldr_q_reg(uint8_t vt, A64Reg rn, A64Reg rm, bool scale = false);
    void str_q_reg(uint8_t vt, A64Reg rn, A64Reg rm, bool scale = false);
    void ldr_s_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void str_s_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void ldr_d_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void str_d_uoff(uint8_t vt, A64Reg rn, uint32_t byte_offset);
    void fadd_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fsub_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmul_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fdiv_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fadd_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fsub_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmul_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fdiv_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fadd_s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fsub_s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmul_s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fdiv_s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fadd_d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fsub_d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmul_d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fdiv_d(uint8_t vd, uint8_t vn, uint8_t vm);
    void orr_16b(uint8_t vd, uint8_t vn, uint8_t vm);
    void eor_16b(uint8_t vd, uint8_t vn, uint8_t vm);
    void and_16b(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmla_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmla_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmls_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fmls_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void add_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void sub_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void mul_4s(uint8_t vd, uint8_t vn, uint8_t vm);
    void fneg_4s(uint8_t vd, uint8_t vn);
    void fneg_2d(uint8_t vd, uint8_t vn);
    void dup_4s_elem(uint8_t vd, uint8_t vn, uint8_t elem_idx);
    void dup_2d_0(uint8_t vd, uint8_t vn);
    void fmov_s_to_w(A64Reg rd, uint8_t vn);
    void fmov_w_to_s(uint8_t vd, A64Reg rn);
    void ins_s0(uint8_t vd, uint8_t vn);
    void ins_d0(uint8_t vd, uint8_t vn);

    // ARMv8 Crypto (FEAT_AES, FEAT_PMULL, FEAT_SHA256) & SIMD shuffle helpers
    void aese(uint8_t vd, uint8_t vn);
    void aesd(uint8_t vd, uint8_t vn);
    void aesmc(uint8_t vd, uint8_t vn);
    void aesimc(uint8_t vd, uint8_t vn);
    void pmull(uint8_t vd, uint8_t vn, uint8_t vm);
    void pmull2(uint8_t vd, uint8_t vn, uint8_t vm);
    void ext_16b(uint8_t vd, uint8_t vn, uint8_t vm, uint8_t imm4);
    void sha256h(uint8_t vd, uint8_t vn, uint8_t vm);
    void sha256h2(uint8_t vd, uint8_t vn, uint8_t vm);
    void sha256su0(uint8_t vd, uint8_t vn);
    void sha256su1(uint8_t vd, uint8_t vn, uint8_t vm);
    void rev32_16b(uint8_t vd, uint8_t vn);
    void rev64_16b(uint8_t vd, uint8_t vn);
    void rev64_4s(uint8_t vd, uint8_t vn);
    void zip1_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void zip2_2d(uint8_t vd, uint8_t vn, uint8_t vm);
    void movi_16b_zero(uint8_t vd);

    // Control flow
    void b(Label& lbl);
    void b_cond(A64Cond cond, Label& lbl);
    void cbz(bool is64, A64Reg rt, Label& lbl);
    void cbnz(bool is64, A64Reg rt, Label& lbl);
    void tbnz(A64Reg rt, uint8_t bit, Label& lbl);
    void tbnz_rel(A64Reg rt, uint8_t bit, int32_t imm14_words);
    void blr(A64Reg rn);
    void br(A64Reg rn);
    void ret();

private:
    void emit(uint32_t insn) { code_.push_back(insn); }

    std::vector<uint32_t> code_;
    struct BranchPatch {
        size_t index;
        bool is_cond;
        A64Cond cond;
        bool is_cbz;
        bool cbz_nz;
        bool cbz_is64;
        A64Reg cbz_rt;
        bool is_tbnz = false;
        uint8_t tbnz_bit = 0;
        bool resolved = false;
    };
    static uint32_t encode_branch(const BranchPatch& p, size_t target_index);
    std::vector<BranchPatch> patches_;
};

}  // namespace openrosetta::core
