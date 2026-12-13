// Spec: Intel 64 and IA-32 Architectures SDM Vol. 2A/2B (Instruction Execution Semantics)
// Spec: Intel 64 and IA-32 Architectures SDM Vol. 1 §3.4.3 (EFLAGS Computation)
// Spec: ADR-003 & ADR-005 (Clean-room Tier-0 reference interpreter)

#include "openrosetta/core/tier0_interpreter.hpp"

#include <atomic>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>

namespace openrosetta::core {
namespace {

uint64_t width_mask(uint8_t w) {
    if (w == 1) return 0xFFULL;
    if (w == 2) return 0xFFFFULL;
    if (w == 4) return 0xFFFFFFFFULL;
    return ~0ULL;
}

uint64_t sign_mask(uint8_t w) {
    return 1ULL << (w * 8u - 1u);
}

int64_t sign_extend(uint64_t v, uint8_t w) {
    if (w == 1) return static_cast<int8_t>(v);
    if (w == 2) return static_cast<int16_t>(v);
    if (w == 4) return static_cast<int32_t>(v);
    return static_cast<int64_t>(v);
}

bool even_parity_byte(uint8_t v) {
    return (std::popcount(v) & 1) == 0;
}

bool eval_cc(CondCode cc, uint64_t rf) {
    const bool cf = (rf & rflags::CF) != 0;
    const bool pf = (rf & rflags::PF) != 0;
    const bool zf = (rf & rflags::ZF) != 0;
    const bool sf = (rf & rflags::SF) != 0;
    const bool of = (rf & rflags::OF) != 0;
    switch (cc) {
    case CondCode::O:  return of;
    case CondCode::NO: return !of;
    case CondCode::B:  return cf;
    case CondCode::AE: return !cf;
    case CondCode::E:  return zf;
    case CondCode::NE: return !zf;
    case CondCode::BE: return cf || zf;
    case CondCode::A:  return !cf && !zf;
    case CondCode::S:  return sf;
    case CondCode::NS: return !sf;
    case CondCode::P:  return pf;
    case CondCode::NP: return !pf;
    case CondCode::L:  return sf != of;
    case CondCode::GE: return sf == of;
    case CondCode::LE: return zf || (sf != of);
    case CondCode::G:  return !zf && (sf == of);
    }
    return false;
}

uint64_t read_gpr(const CPUState& st, uint8_t idx, uint8_t width, bool high_byte) {
    const uint64_t raw = st.gpr[idx & 15u];
    if (high_byte) return (raw >> 8) & 0xFFULL;
    return raw & width_mask(width);
}

void write_gpr(CPUState& st, uint8_t idx, uint8_t width, bool high_byte, uint64_t val) {
    uint64_t& dst = st.gpr[idx & 15u];
    if (high_byte) {
        dst = (dst & ~0xFF00ULL) | ((val & 0xFFULL) << 8);
    } else if (width == 1) {
        dst = (dst & ~0xFFULL) | (val & 0xFFULL);
    } else if (width == 2) {
        dst = (dst & ~0xFFFFULL) | (val & 0xFFFFULL);
    } else if (width == 4) {
        // Intel SDM Vol. 1 §3.4.1.1: 32-bit operations zero-extend to 64 bits
        dst = val & 0xFFFFFFFFULL;
    } else {
        dst = val;
    }
}

uint64_t compute_ea(const CPUState& st, const DecodedInst& inst, const MemOperand& m) {
    uint64_t ea = 0;
    if (m.rip_relative) {
        ea = inst.address + inst.length + static_cast<uint64_t>(m.disp);
    } else {
        if (m.base != X86Reg::NONE) ea += st.gpr[static_cast<uint8_t>(m.base)];
        if (m.index != X86Reg::NONE) ea += st.gpr[static_cast<uint8_t>(m.index)] * m.scale;
        ea += static_cast<uint64_t>(m.disp);
    }
    if (m.addr_size == 4 || inst.is_32bit) ea &= 0xFFFFFFFFULL;
    if (m.seg == SegOverride::FS) ea += st.fs_base;
    else if (m.seg == SegOverride::GS) ea += st.gs_base;
    return ea;
}

uint64_t resolve_mem_ea(const CPUState& st, const DecodedInst& inst, uint64_t ea, SegOverride seg, uint8_t addr_size) {
    if (inst.is_32bit) {
        if (seg == SegOverride::None) {
            return st.g32_base + (ea & 0xFFFFFFFFULL);
        }
        return ea;
    }
    if (seg == SegOverride::None && addr_size == 8) {
        if (st.host_kuser_shared_data != 0 && ea >= 0x7ffe0000ULL && ea < 0x7ffe1000ULL) {
            return st.host_kuser_shared_data + (ea - 0x7ffe0000ULL);
        }
        if (st.host_commpage != 0 && ea >= 0x7fffffe00000ULL && ea < 0x7fffffe02000ULL) {
            return st.host_commpage + (ea - 0x7fffffe00000ULL);
        }
    }
    return ea;
}

bool read_operand(const CPUState& st, const MemoryView& mem, const DecodedInst& inst,
                  const Operand& op, uint64_t& out) {
    if (op.kind == OperandKind::Imm) {
        out = static_cast<uint64_t>(op.imm) & width_mask(op.width_bytes);
        return true;
    }
    if (op.kind == OperandKind::Reg) {
        out = read_gpr(st, op.reg, op.width_bytes, op.high_byte);
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        uint64_t v = 0;
        if (!mem.read(ea, &v, op.width_bytes)) return false;
        out = v & width_mask(op.width_bytes);
        return true;
    }
    return false;
}

bool write_operand(CPUState& st, MemoryView& mem, const DecodedInst& inst,
                   const Operand& op, uint64_t val) {
    if (op.kind == OperandKind::Reg) {
        write_gpr(st, op.reg, op.width_bytes, op.high_byte, val);
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        const uint64_t masked = val & width_mask(op.width_bytes);
        return mem.write(ea, &masked, op.width_bytes);
    }
    return false;
}

void set_szp(uint64_t& rf, uint64_t res, uint8_t w) {
    const uint64_t masked = res & width_mask(w);
    rf &= ~(rflags::ZF | rflags::SF | rflags::PF);
    if (masked == 0) rf |= rflags::ZF;
    if ((masked & sign_mask(w)) != 0) rf |= rflags::SF;
    if (even_parity_byte(static_cast<uint8_t>(masked & 0xFFu))) rf |= rflags::PF;
}

uint64_t exec_add_sub(uint64_t& rf, uint64_t a, uint64_t b, uint64_t carry_in, uint8_t w, bool is_sub) {
    const uint64_t mask = width_mask(w);
    const uint64_t sbit = sign_mask(w);
    const unsigned bits = w * 8u;
    const uint64_t am = a & mask;
    const uint64_t bm = b & mask;

    unsigned __int128 wide = 0;
    uint64_t res = 0;
    if (!is_sub) {
        wide = static_cast<unsigned __int128>(am) + static_cast<unsigned __int128>(bm) + carry_in;
        res = static_cast<uint64_t>(wide) & mask;
    } else {
        wide = static_cast<unsigned __int128>(am) - static_cast<unsigned __int128>(bm) - carry_in;
        res = static_cast<uint64_t>(wide) & mask;
    }

    rf &= ~rflags::ARITH_MASK;
    if (!is_sub) {
        if (((wide >> bits) & 1u) != 0) rf |= rflags::CF;
        if ((((am ^ res) & (bm ^ res)) & sbit) != 0) rf |= rflags::OF;
    } else {
        if ((static_cast<unsigned __int128>(bm) + carry_in) > static_cast<unsigned __int128>(am)) {
            rf |= rflags::CF;
        }
        if ((((am ^ bm) & (am ^ res)) & sbit) != 0) rf |= rflags::OF;
    }
    if (((am ^ bm ^ res) & 0x10ULL) != 0) rf |= rflags::AF;
    set_szp(rf, res, w);
    return res;
}

bool cas_mem(MemoryView& mem, uint64_t ea, uint8_t w, uint64_t& expected, uint64_t desired) {
    if (w == 1) {
        uint8_t exp8 = static_cast<uint8_t>(expected);
        bool ok = mem.compare_exchange_u8(ea, exp8, static_cast<uint8_t>(desired));
        expected = exp8;
        return ok;
    }
    if (w == 2) {
        uint16_t exp16 = static_cast<uint16_t>(expected);
        bool ok = mem.compare_exchange_u16(ea, exp16, static_cast<uint16_t>(desired));
        expected = exp16;
        return ok;
    }
    if (w == 4) {
        uint32_t exp32 = static_cast<uint32_t>(expected);
        bool ok = mem.compare_exchange_u32(ea, exp32, static_cast<uint32_t>(desired));
        expected = exp32;
        return ok;
    }
    uint64_t exp64 = expected;
    bool ok = mem.compare_exchange_u64(ea, exp64, desired);
    expected = exp64;
    return ok;
}

bool read_xmm(const CPUState& st, const MemoryView& mem, const DecodedInst& inst,
              const Operand& op, uint8_t dst[16]) {
    if (op.kind == OperandKind::Xmm) {
        std::memcpy(dst, st.ymm[op.reg & 15u], 16);
        return true;
    }
    if (op.kind == OperandKind::Mm) {
        std::memset(dst, 0, 16);
        std::memcpy(dst, &st.fpu_regs[op.reg & 7u], 8);
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        std::memset(dst, 0, 16);
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        return mem.read(ea, dst, op.width_bytes);
    }
    return false;
}

bool write_xmm(CPUState& st, MemoryView& mem, const DecodedInst& inst,
               const Operand& op, const uint8_t src[16], uint8_t write_bytes) {
    if (op.kind == OperandKind::Xmm) {
        std::memcpy(st.ymm[op.reg & 15u], src, write_bytes);
        return true;
    }
    if (op.kind == OperandKind::Mm) {
        std::memcpy(&st.fpu_regs[op.reg & 7u], src, 8);
        st.fpu_tw = 0x0000u;
        st.fpu_top = 0u;
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        return mem.write(ea, src, write_bytes);
    }
    return false;
}

bool read_ymm(const CPUState& st, const MemoryView& mem, const DecodedInst& inst,
              const Operand& op, uint8_t dst[32]) {
    std::memset(dst, 0, 32);
    if (op.kind == OperandKind::Xmm) {
        std::memcpy(dst, st.ymm[op.reg & 15u], op.width_bytes == 32 ? 32 : 16);
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        return mem.read(ea, dst, op.width_bytes);
    }
    return false;
}

bool write_ymm(CPUState& st, MemoryView& mem, const DecodedInst& inst,
               const Operand& op, const uint8_t src[32], uint8_t write_bytes) {
    if (op.kind == OperandKind::Xmm) {
        if (write_bytes <= 16) {
            std::memcpy(st.ymm[op.reg & 15u], src, write_bytes);
            if (write_bytes < 16) {
                std::memset(st.ymm[op.reg & 15u] + write_bytes, 0, 16u - write_bytes);
            }
            if (inst.has_vex) {
                std::memset(st.ymm[op.reg & 15u] + 16, 0, 16);
            }
        } else {
            std::memcpy(st.ymm[op.reg & 15u], src, 32);
        }
        return true;
    }
    if (op.kind == OperandKind::Mem) {
        const uint64_t ea = resolve_mem_ea(
            st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
        return mem.write(ea, src, write_bytes);
    }
    return false;
}

float round_f32_imm(float x, uint8_t imm8, uint32_t mxcsr) {
    if (!std::isfinite(x)) return x;
    const uint8_t mode = (imm8 & 4u) ? ((mxcsr >> 13) & 3u) : (imm8 & 3u);
    float r = x;
    if (mode == 1u) r = std::floorf(x);
    else if (mode == 2u) r = std::ceilf(x);
    else if (mode == 3u) r = std::truncf(x);
    else r = std::nearbyintf(x);
    return std::copysignf(r, x);
}

double round_f64_imm(double x, uint8_t imm8, uint32_t mxcsr) {
    if (!std::isfinite(x)) return x;
    const uint8_t mode = (imm8 & 4u) ? ((mxcsr >> 13) & 3u) : (imm8 & 3u);
    double r = x;
    if (mode == 1u) r = std::floor(x);
    else if (mode == 2u) r = std::ceil(x);
    else if (mode == 3u) r = std::trunc(x);
    else r = std::nearbyint(x);
    return std::copysign(r, x);
}

// --- FIPS 197 AES / GF(2) / FIPS 180-4 SHA-NI Reference Helpers ---

inline uint8_t gf28_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        const bool hi = (a & 0x80u) != 0;
        a <<= 1;
        if (hi) a ^= 0x1Bu;
        b >>= 1;
    }
    return p;
}

inline uint8_t aes_sbox(uint8_t x) {
    static constexpr uint8_t kSbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    };
    return kSbox[x];
}

inline uint8_t aes_inv_sbox(uint8_t x) {
    static constexpr uint8_t kInvSbox[256] = {
        0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
        0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
        0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
        0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
        0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
        0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
        0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
        0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
        0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
        0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
        0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
        0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
        0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
        0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
        0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
        0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
    };
    return kInvSbox[x];
}

void aes_shift_rows(const uint8_t in[16], uint8_t out[16]) {
    static constexpr uint8_t kPerm[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
    for (int i = 0; i < 16; ++i) out[i] = in[kPerm[i]];
}

void aes_inv_shift_rows(const uint8_t in[16], uint8_t out[16]) {
    static constexpr uint8_t kPerm[16] = {0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3};
    for (int i = 0; i < 16; ++i) out[i] = in[kPerm[i]];
}

void aes_mix_columns(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; ++c) {
        const uint8_t s0 = in[c * 4 + 0], s1 = in[c * 4 + 1], s2 = in[c * 4 + 2], s3 = in[c * 4 + 3];
        out[c * 4 + 0] = gf28_mul(2, s0) ^ gf28_mul(3, s1) ^ s2 ^ s3;
        out[c * 4 + 1] = s0 ^ gf28_mul(2, s1) ^ gf28_mul(3, s2) ^ s3;
        out[c * 4 + 2] = s0 ^ s1 ^ gf28_mul(2, s2) ^ gf28_mul(3, s3);
        out[c * 4 + 3] = gf28_mul(3, s0) ^ s1 ^ s2 ^ gf28_mul(2, s3);
    }
}

void aes_inv_mix_columns(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; ++c) {
        const uint8_t s0 = in[c * 4 + 0], s1 = in[c * 4 + 1], s2 = in[c * 4 + 2], s3 = in[c * 4 + 3];
        out[c * 4 + 0] = gf28_mul(0x0E, s0) ^ gf28_mul(0x0B, s1) ^ gf28_mul(0x0D, s2) ^ gf28_mul(0x09, s3);
        out[c * 4 + 1] = gf28_mul(0x09, s0) ^ gf28_mul(0x0E, s1) ^ gf28_mul(0x0B, s2) ^ gf28_mul(0x0D, s3);
        out[c * 4 + 2] = gf28_mul(0x0D, s0) ^ gf28_mul(0x09, s1) ^ gf28_mul(0x0E, s2) ^ gf28_mul(0x0B, s3);
        out[c * 4 + 3] = gf28_mul(0x0B, s0) ^ gf28_mul(0x0D, s1) ^ gf28_mul(0x09, s2) ^ gf28_mul(0x0E, s3);
    }
}

inline uint32_t rotl32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v << n) | (v >> (32u - n))) : v;
}

inline uint32_t rotr32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v >> n) | (v << (32u - n))) : v;
}

// --- x87 80-bit extended double <-> IEEE-754 double conversion & stack helpers ---

double f80_bytes_to_double(const uint8_t b[10]) {
    uint64_t sig = 0;
    uint16_t sign_exp = 0;
    std::memcpy(&sig, b, 8);
    std::memcpy(&sign_exp, b + 8, 2);
    const uint64_t sign = static_cast<uint64_t>(sign_exp >> 15) << 63;
    const int32_t exp80 = static_cast<int32_t>(sign_exp & 0x7FFFu);
    uint64_t out = 0;
    if (exp80 == 0) {
        out = sign;  // Zero or subnormal
    } else if (exp80 == 0x7FFFu) {
        const uint64_t frac52 = (sig & ((1ULL << 62) - 1u)) >> 11;
        out = sign | 0x7FF0000000000000ULL | frac52 | ((sig & (1ULL << 62) ? 0ULL : ((sig & ((1ULL << 62) - 1u)) ? 1ULL : 0ULL)));
        if ((sig & ((1ULL << 63) - 1u)) != 0 && (out & 0x000FFFFFFFFFFFFFULL) == 0) {
            out |= 0x0008000000000000ULL;
        }
    } else {
        const int32_t exp64 = exp80 - 16383 + 1023;
        if (exp64 >= 2047) {
            out = sign | 0x7FF0000000000000ULL;
        } else if (exp64 <= 0) {
            out = sign;
        } else {
            const uint64_t mant52 = (sig >> 11) & 0x000FFFFFFFFFFFFFULL;
            out = sign | (static_cast<uint64_t>(exp64) << 52) | mant52;
        }
    }
    double d = 0.0;
    std::memcpy(&d, &out, 8);
    return d;
}

void double_to_f80_bytes(double d, uint8_t b[10]) {
    uint64_t raw = 0;
    std::memcpy(&raw, &d, 8);
    const uint16_t sign = static_cast<uint16_t>((raw >> 63) << 15);
    const int32_t exp64 = static_cast<int32_t>((raw >> 52) & 0x7FFu);
    const uint64_t mant52 = raw & 0x000FFFFFFFFFFFFFULL;
    uint64_t sig = 0;
    uint16_t sign_exp = sign;
    if (exp64 == 0) {
        sig = 0;
    } else if (exp64 == 0x7FF) {
        sign_exp |= 0x7FFFu;
        sig = (1ULL << 63) | (mant52 << 11);
    } else {
        sign_exp |= static_cast<uint16_t>(exp64 - 1023 + 16383);
        sig = (1ULL << 63) | (mant52 << 11);
    }
    std::memcpy(b, &sig, 8);
    std::memcpy(b + 8, &sign_exp, 2);
}

inline double x87_read_st(const CPUState& st, uint8_t idx) {
    const uint8_t phys = static_cast<uint8_t>((st.fpu_top + idx) & 7u);
    double d = 0.0;
    std::memcpy(&d, &st.fpu_regs[phys], 8);
    return d;
}

inline void x87_write_st(CPUState& st, uint8_t idx, double d) {
    const uint8_t phys = static_cast<uint8_t>((st.fpu_top + idx) & 7u);
    std::memcpy(&st.fpu_regs[phys], &d, 8);
    st.fpu_tw &= static_cast<uint16_t>(~(3u << (phys * 2u)));
}

inline void x87_sync_sw_top(CPUState& st) {
    st.fpu_sw = static_cast<uint16_t>((st.fpu_sw & ~0x3800u) | ((st.fpu_top & 7u) << 11));
}

inline void x87_push(CPUState& st, double d) {
    st.fpu_top = static_cast<uint8_t>((st.fpu_top - 1u) & 7u);
    x87_sync_sw_top(st);
    x87_write_st(st, 0, d);
}

inline double x87_pop(CPUState& st) {
    const double v = x87_read_st(st, 0);
    const uint8_t phys = st.fpu_top & 7u;
    st.fpu_tw |= static_cast<uint16_t>(3u << (phys * 2u));
    st.fpu_top = static_cast<uint8_t>((st.fpu_top + 1u) & 7u);
    x87_sync_sw_top(st);
    return v;
}

inline void x87_set_cc(CPUState& st, double a, double b) {
    st.fpu_sw &= static_cast<uint16_t>(~0x4700u);  // Clear C0(8), C1(9), C2(10), C3(14)
    if (std::isnan(a) || std::isnan(b)) {
        st.fpu_sw |= 0x4500u;  // C3=1, C2=1, C0=1
    } else if (a < b) {
        st.fpu_sw |= 0x0100u;  // C0=1
    } else if (a == b) {
        st.fpu_sw |= 0x4000u;  // C3=1
    }
}

}  // namespace

// --- FlatMemoryView ---

bool FlatMemoryView::in_bounds(uint64_t vaddr, size_t size) const {
    if (vaddr < base_) return false;
    uint64_t off = vaddr - base_;
    return off <= mem_.size() && size <= (mem_.size() - off);
}

bool FlatMemoryView::read(uint64_t vaddr, void* dst, size_t size) const {
    if (!in_bounds(vaddr, size)) return false;
    std::memcpy(dst, mem_.data() + (vaddr - base_), size);
    return true;
}

bool FlatMemoryView::write(uint64_t vaddr, const void* src, size_t size) {
    if (!in_bounds(vaddr, size)) return false;
    std::memcpy(mem_.data() + (vaddr - base_), src, size);
    return true;
}

bool FlatMemoryView::compare_exchange_u8(uint64_t vaddr, uint8_t& expected, uint8_t desired) {
    if (!in_bounds(vaddr, 1)) return false;
    auto* ptr = reinterpret_cast<uint8_t*>(mem_.data() + (vaddr - base_));
    std::atomic_ref<uint8_t> atom(*ptr);
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool FlatMemoryView::compare_exchange_u16(uint64_t vaddr, uint16_t& expected, uint16_t desired) {
    if (!in_bounds(vaddr, 2)) return false;
    auto* ptr = reinterpret_cast<uint16_t*>(mem_.data() + (vaddr - base_));
    std::atomic_ref<uint16_t> atom(*ptr);
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool FlatMemoryView::compare_exchange_u32(uint64_t vaddr, uint32_t& expected, uint32_t desired) {
    if (!in_bounds(vaddr, 4)) return false;
    auto* ptr = reinterpret_cast<uint32_t*>(mem_.data() + (vaddr - base_));
    std::atomic_ref<uint32_t> atom(*ptr);
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool FlatMemoryView::compare_exchange_u64(uint64_t vaddr, uint64_t& expected, uint64_t desired) {
    if (!in_bounds(vaddr, 8)) return false;
    auto* ptr = reinterpret_cast<uint64_t*>(mem_.data() + (vaddr - base_));
    std::atomic_ref<uint64_t> atom(*ptr);
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool FlatMemoryView::compare_exchange_u128(uint64_t vaddr, __uint128_t& expected, __uint128_t desired) {
    if (!in_bounds(vaddr, 16)) return false;
    auto* ptr = reinterpret_cast<__uint128_t*>(mem_.data() + (vaddr - base_));
    if ((reinterpret_cast<uintptr_t>(ptr) & 0xFu) != 0) return false;
    return __atomic_compare_exchange_n(
        ptr, &expected, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

// --- DirectHostMemoryView ---

bool DirectHostMemoryView::read(uint64_t vaddr, void* dst, size_t size) const {
    std::memcpy(dst, translate(vaddr), size);
    return true;
}

bool DirectHostMemoryView::write(uint64_t vaddr, const void* src, size_t size) {
    std::memcpy(translate(vaddr), src, size);
    return true;
}

bool DirectHostMemoryView::compare_exchange_u8(uint64_t vaddr, uint8_t& expected, uint8_t desired) {
    std::atomic_ref<uint8_t> atom(*reinterpret_cast<uint8_t*>(translate(vaddr)));
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool DirectHostMemoryView::compare_exchange_u16(uint64_t vaddr, uint16_t& expected, uint16_t desired) {
    std::atomic_ref<uint16_t> atom(*reinterpret_cast<uint16_t*>(translate(vaddr)));
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool DirectHostMemoryView::compare_exchange_u32(uint64_t vaddr, uint32_t& expected, uint32_t desired) {
    std::atomic_ref<uint32_t> atom(*reinterpret_cast<uint32_t*>(translate(vaddr)));
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool DirectHostMemoryView::compare_exchange_u64(uint64_t vaddr, uint64_t& expected, uint64_t desired) {
    std::atomic_ref<uint64_t> atom(*reinterpret_cast<uint64_t*>(translate(vaddr)));
    return atom.compare_exchange_strong(expected, desired, std::memory_order_seq_cst);
}

bool DirectHostMemoryView::compare_exchange_u128(uint64_t vaddr, __uint128_t& expected, __uint128_t desired) {
    auto* ptr = reinterpret_cast<__uint128_t*>(translate(vaddr));
    if ((reinterpret_cast<uintptr_t>(ptr) & 0xFu) != 0) return false;
    return __atomic_compare_exchange_n(
        ptr, &expected, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

// --- Tier0Interpreter ---

ExitReason Tier0Interpreter::execute_one(const DecodedInst& inst, CPUState& st, MemoryView& mem) {
    const uint64_t next_rip = inst.is_32bit
                                  ? ((inst.address + inst.length) & 0xFFFFFFFFULL)
                                  : (inst.address + inst.length);
    const uint8_t w = inst.op_size;
    const uint64_t mask = width_mask(w);
    auto mem_ea = [&](const Operand& op) -> uint64_t {
        return resolve_mem_ea(st, inst, compute_ea(st, inst, op.mem), op.mem.seg, op.mem.addr_size);
    };
    auto host_guest_ptr = [&](uint64_t guest_vaddr) -> uint64_t {
        return inst.is_32bit ? (st.g32_base + (guest_vaddr & 0xFFFFFFFFULL)) : guest_vaddr;
    };
    const uint8_t ptr_w = inst.is_32bit ? 4 : 8;

    switch (inst.op) {
    case InstOp::Nop:
    case InstOp::Pause:
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Mfence:
    case InstOp::Lfence:
    case InstOp::Sfence:
        std::atomic_thread_fence(std::memory_order_seq_cst);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Syscall:
        st.rip = next_rip;
        return ExitReason::Syscall;
    case InstOp::Int3:
        st.rip = next_rip;
        return ExitReason::Int3;
    case InstOp::Ud2:
        return ExitReason::Ud2;

    case InstOp::Cpuid: {
        const uint32_t leaf = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
        const uint32_t subleaf = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RCX)]);
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (leaf == 0u) {
            eax = 7u;
            ebx = 0x756E6547u;  // "Genu"
            edx = 0x49656E69u;  // "ineI"
            ecx = 0x6C65746Eu;  // "ntel"
        } else if (leaf == 1u) {
            eax = 0x000306C3u;  // Haswell family/model/stepping
            ebx = 0x00010800u;  // CLFLUSH size 64B, 1 logical processor
            ecx = 0x1A981203u;  // PCLMULQDQ | SSE3 | SSSE3 | FMA | SSE4.1 | SSE4.2 | POPCNT | AES | OSXSAVE | AVX
            edx = 0x078BFBFFu;  // FPU | TSC | CMOV | CX8 | SSE | SSE2 | MMX | FXSR
        } else if (leaf == 7u && subleaf == 0u) {
            ebx = 0x20000128u;  // BMI1 | AVX2 | BMI2 | SHA
        }
        st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = eax;
        st.gpr[static_cast<uint8_t>(X86Reg::RBX)] = ebx;
        st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = ecx;
        st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = edx;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Xgetbv: {
        const uint32_t idx = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RCX)]);
        if (idx != 0u) {
            return ExitReason::Ud2;
        }
        st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 0x7ULL;  // x87 | SSE | AVX
        st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = 0ULL;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Rdtsc: {
        uint64_t ticks = 0;
#if defined(__aarch64__)
        __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(ticks));
#endif
        st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = ticks & 0xFFFFFFFFu;
        st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = (ticks >> 32) & 0xFFFFFFFFu;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Mov: {
        uint64_t val = 0;
        if (inst.ops[1].kind == OperandKind::Imm) {
            val = static_cast<uint64_t>(inst.ops[1].imm) & mask;
        } else {
            if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        }
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movzx: {
        uint64_t val = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        val &= width_mask(inst.ops[1].width_bytes);
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movsx:
    case InstOp::Movsxd: {
        uint64_t val = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        const uint64_t sx = static_cast<uint64_t>(sign_extend(val, inst.ops[1].width_bytes));
        if (!write_operand(st, mem, inst, inst.ops[0], sx)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Lea: {
        uint64_t ea = compute_ea(st, inst, inst.ops[1].mem);
        if (!write_operand(st, mem, inst, inst.ops[0], ea)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::CbwCwdeCdqe: {
        uint64_t a = read_gpr(st, 0, w / 2, false);
        uint64_t sx = static_cast<uint64_t>(sign_extend(a, w / 2));
        write_gpr(st, 0, w, false, sx);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::CwdCdqCqo: {
        uint64_t a = read_gpr(st, 0, w, false);
        bool neg = (a & sign_mask(w)) != 0;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false, neg ? mask : 0ULL);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Push: {
        uint64_t val = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        if (inst.ops[0].kind == OperandKind::Imm) {
            val = static_cast<uint64_t>(sign_extend(val, inst.ops[0].width_bytes));
        }
        const uint64_t sp_mask = width_mask(ptr_w);
        const uint64_t new_rsp = (st.gpr[static_cast<uint8_t>(X86Reg::RSP)] - w) & sp_mask;
        if (!mem.write(host_guest_ptr(new_rsp), &val, w)) return ExitReason::MemoryFault;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), ptr_w, false, new_rsp);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pop: {
        const uint64_t sp_mask = width_mask(ptr_w);
        const uint64_t rsp = st.gpr[static_cast<uint8_t>(X86Reg::RSP)] & sp_mask;
        uint64_t val = 0;
        if (!mem.read(host_guest_ptr(rsp), &val, w)) return ExitReason::MemoryFault;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), ptr_w, false, (rsp + w) & sp_mask);
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pushad: {
        const uint32_t orig_esp = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RSP)]);
        uint32_t esp = orig_esp;
        const uint32_t vals[8] = {
            static_cast<uint32_t>(st.gpr[0]),
            static_cast<uint32_t>(st.gpr[1]),
            static_cast<uint32_t>(st.gpr[2]),
            static_cast<uint32_t>(st.gpr[3]),
            orig_esp,
            static_cast<uint32_t>(st.gpr[5]),
            static_cast<uint32_t>(st.gpr[6]),
            static_cast<uint32_t>(st.gpr[7]),
        };
        for (int i = 0; i < 8; ++i) {
            esp -= w;
            if (!mem.write(host_guest_ptr(esp), &vals[i], w)) return ExitReason::MemoryFault;
        }
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), 4, false, esp);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Popad: {
        uint32_t esp = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RSP)]);
        uint32_t vals[8]{};
        for (int i = 0; i < 8; ++i) {
            if (!mem.read(host_guest_ptr(esp), &vals[i], w)) return ExitReason::MemoryFault;
            esp += w;
        }
        // Order popped: EDI(7), ESI(6), EBP(5), skip ESP(4), EBX(3), EDX(2), ECX(1), EAX(0)
        write_gpr(st, 7, w, false, vals[0]);
        write_gpr(st, 6, w, false, vals[1]);
        write_gpr(st, 5, w, false, vals[2]);
        write_gpr(st, 3, w, false, vals[4]);
        write_gpr(st, 2, w, false, vals[5]);
        write_gpr(st, 1, w, false, vals[6]);
        write_gpr(st, 0, w, false, vals[7]);
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), 4, false, esp);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cmovcc: {
        if (eval_cc(inst.cc, st.rflags)) {
            uint64_t val = 0;
            if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
            if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        } else if (w == 4) {
            // Intel SDM Vol. 2A CMOVcc: 32-bit zero-extension occurs unconditionally in 64-bit mode
            uint64_t cur = read_gpr(st, inst.ops[0].reg, 4, false);
            write_gpr(st, inst.ops[0].reg, 4, false, cur);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Setcc: {
        uint64_t val = eval_cc(inst.cc, st.rflags) ? 1ULL : 0ULL;
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Add:
    case InstOp::Adc:
    case InstOp::Sub:
    case InstOp::Sbb:
    case InstOp::Cmp: {
        uint64_t lhs = 0, rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[1], rhs)) return ExitReason::MemoryFault;
        if (inst.ops[1].kind == OperandKind::Imm) {
            rhs = static_cast<uint64_t>(sign_extend(rhs, inst.ops[1].width_bytes)) & mask;
        }
        const bool is_sub = (inst.op == InstOp::Sub || inst.op == InstOp::Sbb || inst.op == InstOp::Cmp);
        const uint64_t cin = (inst.op == InstOp::Adc || inst.op == InstOp::Sbb)
                                 ? ((st.rflags & rflags::CF) ? 1ULL : 0ULL)
                                 : 0ULL;

        if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem &&
            (inst.op == InstOp::Add || inst.op == InstOp::Sub)) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            uint64_t cur = lhs, res = 0;
            do {
                res = exec_add_sub(st.rflags, cur, rhs, 0, w, is_sub);
            } while (!cas_mem(mem, ea, w, cur, res));
        } else {
            uint64_t res = exec_add_sub(st.rflags, lhs, rhs, cin, w, is_sub);
            if (inst.op != InstOp::Cmp) {
                if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
            }
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::And:
    case InstOp::Or:
    case InstOp::Xor:
    case InstOp::Test: {
        uint64_t lhs = 0, rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[1], rhs)) return ExitReason::MemoryFault;
        if (inst.ops[1].kind == OperandKind::Imm) {
            rhs = static_cast<uint64_t>(sign_extend(rhs, inst.ops[1].width_bytes)) & mask;
        }
        auto compute_logic = [&](uint64_t a, uint64_t b) {
            if (inst.op == InstOp::And || inst.op == InstOp::Test) return (a & b) & mask;
            if (inst.op == InstOp::Or) return (a | b) & mask;
            return (a ^ b) & mask;
        };
        uint64_t res = 0;
        if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem && inst.op != InstOp::Test) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            uint64_t cur = lhs;
            do {
                res = compute_logic(cur, rhs);
            } while (!cas_mem(mem, ea, w, cur, res));
        } else {
            res = compute_logic(lhs, rhs);
            if (inst.op != InstOp::Test) {
                if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
            }
        }
        st.rflags &= ~rflags::ARITH_MASK;
        set_szp(st.rflags, res, w);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Inc:
    case InstOp::Dec: {
        uint64_t lhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        const bool is_sub = (inst.op == InstOp::Dec);
        const uint64_t saved_cf = st.rflags & rflags::CF;
        uint64_t res = 0;
        if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            uint64_t cur = lhs;
            do {
                res = exec_add_sub(st.rflags, cur, 1, 0, w, is_sub);
            } while (!cas_mem(mem, ea, w, cur, res));
        } else {
            res = exec_add_sub(st.rflags, lhs, 1, 0, w, is_sub);
            if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        }
        st.rflags = (st.rflags & ~rflags::CF) | saved_cf;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Not: {
        uint64_t lhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        if (!write_operand(st, mem, inst, inst.ops[0], (~lhs) & mask)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Neg: {
        uint64_t lhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        uint64_t res = exec_add_sub(st.rflags, 0, lhs, 0, w, true);
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Mul: {
        uint64_t rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], rhs)) return ExitReason::MemoryFault;
        uint64_t lhs = read_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false);
        unsigned __int128 prod = static_cast<unsigned __int128>(lhs) * static_cast<unsigned __int128>(rhs);
        st.rflags &= ~(rflags::CF | rflags::OF);
        if (w == 1) {
            write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), 2, false, static_cast<uint64_t>(prod) & 0xFFFFULL);
            if ((prod >> 8) != 0) st.rflags |= (rflags::CF | rflags::OF);
        } else {
            uint64_t lo = static_cast<uint64_t>(prod) & mask;
            uint64_t hi = static_cast<uint64_t>(prod >> (w * 8u)) & mask;
            write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false, lo);
            write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false, hi);
            if (hi != 0) st.rflags |= (rflags::CF | rflags::OF);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Imul: {
        st.rflags &= ~(rflags::CF | rflags::OF);
        if (inst.op_count == 1) {
            uint64_t rhs = 0;
            if (!read_operand(st, mem, inst, inst.ops[0], rhs)) return ExitReason::MemoryFault;
            int64_t a = sign_extend(read_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false), w);
            int64_t b = sign_extend(rhs, w);
            __int128 prod = static_cast<__int128>(a) * static_cast<__int128>(b);
            if (w == 1) {
                uint64_t res16 = static_cast<uint64_t>(static_cast<uint16_t>(prod));
                write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), 2, false, res16);
                if (prod != static_cast<__int128>(static_cast<int8_t>(res16))) {
                    st.rflags |= (rflags::CF | rflags::OF);
                }
            } else {
                uint64_t lo = static_cast<uint64_t>(prod) & mask;
                uint64_t hi = static_cast<uint64_t>(static_cast<unsigned __int128>(prod) >> (w * 8u)) & mask;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false, lo);
                write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false, hi);
                if (prod != static_cast<__int128>(sign_extend(lo, w))) {
                    st.rflags |= (rflags::CF | rflags::OF);
                }
            }
        } else {
            uint64_t v1 = 0, v2 = 0;
            const Operand& src1 = (inst.op_count == 2) ? inst.ops[0] : inst.ops[1];
            const Operand& src2 = (inst.op_count == 2) ? inst.ops[1] : inst.ops[2];
            if (!read_operand(st, mem, inst, src1, v1)) return ExitReason::MemoryFault;
            if (!read_operand(st, mem, inst, src2, v2)) return ExitReason::MemoryFault;
            int64_t s1 = sign_extend(v1, w);
            int64_t s2 = (src2.kind == OperandKind::Imm)
                             ? sign_extend(v2, src2.width_bytes)
                             : sign_extend(v2, w);
            __int128 prod = static_cast<__int128>(s1) * static_cast<__int128>(s2);
            uint64_t lo = static_cast<uint64_t>(prod) & mask;
            write_gpr(st, inst.ops[0].reg, w, false, lo);
            if (prod != static_cast<__int128>(sign_extend(lo, w))) {
                st.rflags |= (rflags::CF | rflags::OF);
            }
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Div: {
        uint64_t rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], rhs)) return ExitReason::MemoryFault;
        if (rhs == 0) return ExitReason::Ud2;
        if (w == 1) {
            const uint16_t num = static_cast<uint16_t>(read_gpr(st, 0, 2, false));
            const uint8_t den = static_cast<uint8_t>(rhs);
            const uint16_t q = num / den;
            const uint16_t r = num % den;
            if (q > 0xFFu) return ExitReason::Ud2;
            write_gpr(st, 0, 1, false, q);
            write_gpr(st, 0, 1, true, r);
        } else {
            const unsigned bits = w * 8u;
            const unsigned __int128 lo = read_gpr(st, 0, w, false);
            const unsigned __int128 hi = read_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false);
            const unsigned __int128 num = (hi << bits) | lo;
            const unsigned __int128 q = num / rhs;
            const unsigned __int128 r = num % rhs;
            if (q > mask) return ExitReason::Ud2;
            write_gpr(st, 0, w, false, static_cast<uint64_t>(q));
            write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false, static_cast<uint64_t>(r));
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Idiv: {
        uint64_t rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], rhs)) return ExitReason::MemoryFault;
        if (w == 1) {
            const int16_t num = static_cast<int16_t>(read_gpr(st, 0, 2, false));
            const int8_t den = static_cast<int8_t>(rhs);
            if (den == 0 || (num == -32768 && den == -1)) return ExitReason::Ud2;
            const int16_t q = num / den;
            const int16_t r = num % den;
            if (q < -128 || q > 127) return ExitReason::Ud2;
            write_gpr(st, 0, 1, false, static_cast<uint8_t>(q));
            write_gpr(st, 0, 1, true, static_cast<uint8_t>(r));
        } else {
            const unsigned bits = w * 8u;
            const unsigned __int128 lo = read_gpr(st, 0, w, false);
            const unsigned __int128 hi = read_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false);
            const unsigned __int128 raw = (hi << bits) | lo;
            const int shift = 128 - static_cast<int>(bits * 2u);
            const __int128 num = static_cast<__int128>(raw << shift) >> shift;
            const int64_t den = sign_extend(rhs, w);
            if (den == 0) return ExitReason::Ud2;
            if (den == -1 && num == (-(static_cast<__int128>(1) << (bits * 2u - 1u)))) return ExitReason::Ud2;
            const __int128 q = num / den;
            const __int128 r = num % den;
            const int64_t min_q = sign_extend(sign_mask(w), w);
            const int64_t max_q = static_cast<int64_t>(sign_mask(w) - 1u);
            if (q < min_q || q > max_q) return ExitReason::Ud2;
            write_gpr(st, 0, w, false, static_cast<uint64_t>(q) & mask);
            write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), w, false, static_cast<uint64_t>(r) & mask);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Shl:
    case InstOp::Shr:
    case InstOp::Sar:
    case InstOp::Rol:
    case InstOp::Ror: {
        uint64_t val = 0, raw_cnt = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[1], raw_cnt)) return ExitReason::MemoryFault;
        const unsigned bits = w * 8u;
        const uint64_t sbit = sign_mask(w);
        const uint8_t cnt = static_cast<uint8_t>(raw_cnt & (w == 8 ? 63u : 31u));
        if (cnt == 0u) {
            // Intel SDM: count == 0 writes back register cleanly (zero-extending 32-bit GPR) and preserves flags
            if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
            st.rip = next_rip;
            return ExitReason::None;
        }
        uint64_t res = 0;
        if (inst.op == InstOp::Shl || inst.op == InstOp::Shr || inst.op == InstOp::Sar) {
            bool new_cf = false;
            bool new_of = (st.rflags & rflags::OF) != 0;
            if (inst.op == InstOp::Shl) {
                res = (cnt < bits) ? ((val << cnt) & mask) : 0ULL;
                new_cf = (cnt <= bits) ? (((val >> (bits - cnt)) & 1ULL) != 0) : false;
                if (cnt == 1u) new_of = (((res & sbit) != 0) != new_cf);
            } else if (inst.op == InstOp::Shr) {
                res = (cnt < bits) ? ((val >> cnt) & mask) : 0ULL;
                new_cf = (cnt <= bits) ? (((val >> (cnt - 1u)) & 1ULL) != 0) : false;
                if (cnt == 1u) new_of = (val & sbit) != 0;
            } else {
                const int64_t sval = sign_extend(val, w);
                if (cnt < bits) {
                    res = static_cast<uint64_t>(sval >> cnt) & mask;
                    new_cf = ((sval >> (cnt - 1u)) & 1LL) != 0;
                } else {
                    res = (sval < 0) ? mask : 0ULL;
                    new_cf = (sval < 0);
                }
                if (cnt == 1u) new_of = false;
            }
            st.rflags &= ~(rflags::CF | rflags::OF);
            if (new_cf) st.rflags |= rflags::CF;
            if (new_of) st.rflags |= rflags::OF;
            set_szp(st.rflags, res, w);
        } else {
            const unsigned r = cnt % bits;
            bool new_cf = false;
            bool new_of = (st.rflags & rflags::OF) != 0;
            if (inst.op == InstOp::Rol) {
                res = (r == 0) ? val : (((val << r) | (val >> (bits - r))) & mask);
                new_cf = (res & 1ULL) != 0;
                if (cnt == 1u) new_of = (((res & sbit) != 0) != new_cf);
            } else {
                res = (r == 0) ? val : (((val >> r) | (val << (bits - r))) & mask);
                new_cf = (res & sbit) != 0;
                if (cnt == 1u) {
                    const uint64_t b1 = (res >> (bits - 1u)) & 1ULL;
                    const uint64_t b2 = (res >> (bits - 2u)) & 1ULL;
                    new_of = (b1 ^ b2) != 0;
                }
            }
            st.rflags &= ~(rflags::CF | rflags::OF);
            if (new_cf) st.rflags |= rflags::CF;
            if (new_of) st.rflags |= rflags::OF;
        }
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Bswap: {
        uint64_t v = read_gpr(st, inst.ops[0].reg, w, false);
        uint64_t out = (w == 4) ? __builtin_bswap32(static_cast<uint32_t>(v))
                                : __builtin_bswap64(static_cast<uint64_t>(v));
        write_gpr(st, inst.ops[0].reg, w, false, out);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Bsf:
    case InstOp::Bsr:
    case InstOp::Tzcnt:
    case InstOp::Lzcnt: {
        uint64_t v = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], v)) return ExitReason::MemoryFault;
        const unsigned bits = w * 8u;
        st.rflags &= ~(rflags::ZF | rflags::CF);
        if (v == 0) {
            if (inst.op == InstOp::Tzcnt || inst.op == InstOp::Lzcnt) {
                st.rflags |= rflags::CF;
                write_gpr(st, inst.ops[0].reg, w, false, bits);
            } else {
                st.rflags |= rflags::ZF;
            }
        } else {
            uint64_t res = 0;
            if (inst.op == InstOp::Bsf || inst.op == InstOp::Tzcnt) {
                res = static_cast<uint64_t>(std::countr_zero(v));
            } else if (inst.op == InstOp::Bsr) {
                res = 63ULL - static_cast<uint64_t>(std::countl_zero(v));
            } else {
                res = static_cast<uint64_t>(std::countl_zero(v) - (64u - bits));
            }
            if ((inst.op == InstOp::Tzcnt || inst.op == InstOp::Lzcnt) && res == 0) {
                st.rflags |= rflags::ZF;
            }
            write_gpr(st, inst.ops[0].reg, w, false, res);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Popcnt: {
        uint64_t v = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], v)) return ExitReason::MemoryFault;
        st.rflags &= ~rflags::ARITH_MASK;
        if (v == 0) st.rflags |= rflags::ZF;
        write_gpr(st, inst.ops[0].reg, w, false, static_cast<uint64_t>(std::popcount(v)));
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Bt:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc: {
        uint64_t raw_bit = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], raw_bit)) return ExitReason::MemoryFault;
        const unsigned bits = w * 8u;
        uint64_t val = 0;
        unsigned bit_idx = 0;
        if (inst.ops[0].kind == OperandKind::Reg || inst.ops[1].kind == OperandKind::Imm) {
            if (!read_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
            bit_idx = static_cast<unsigned>(raw_bit & (bits - 1u));
        } else {
            // Intel SDM: register bit offset on memory operand spans neighboring words
            const int64_t sbit = sign_extend(raw_bit, w);
            const int64_t byte_off = (sbit >= 0) ? ((sbit / 8) & ~(static_cast<int64_t>(w) - 1))
                                                 : (((sbit - static_cast<int64_t>(bits) + 1) / static_cast<int64_t>(bits)) * static_cast<int64_t>(w));
            MemOperand adj = inst.ops[0].mem;
            adj.disp += byte_off;
            Operand adj_op = inst.ops[0];
            adj_op.mem = adj;
            if (!read_operand(st, mem, inst, adj_op, val)) return ExitReason::MemoryFault;
            bit_idx = static_cast<unsigned>(sbit - byte_off * 8);
            const uint64_t bit_mask = 1ULL << bit_idx;
            st.rflags = (st.rflags & ~rflags::CF) | ((val & bit_mask) ? rflags::CF : 0ULL);
            if (inst.op != InstOp::Bt) {
                uint64_t updated = (inst.op == InstOp::Bts) ? (val | bit_mask)
                                 : (inst.op == InstOp::Btr) ? (val & ~bit_mask)
                                                            : (val ^ bit_mask);
                if (!write_operand(st, mem, inst, adj_op, updated)) return ExitReason::MemoryFault;
            }
            st.rip = next_rip;
            return ExitReason::None;
        }
        const uint64_t bit_mask = 1ULL << bit_idx;
        st.rflags = (st.rflags & ~rflags::CF) | ((val & bit_mask) ? rflags::CF : 0ULL);
        if (inst.op != InstOp::Bt) {
            uint64_t updated = (inst.op == InstOp::Bts) ? (val | bit_mask)
                             : (inst.op == InstOp::Btr) ? (val & ~bit_mask)
                                                        : (val ^ bit_mask);
            if (!write_operand(st, mem, inst, inst.ops[0], updated)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Xchg: {
        uint64_t v0 = 0, v1 = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], v1)) return ExitReason::MemoryFault;
        if (inst.ops[0].kind == OperandKind::Mem) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            if (!mem.read(ea, &v0, w)) return ExitReason::MemoryFault;
            v0 &= mask;
            while (!cas_mem(mem, ea, w, v0, v1)) {}
            if (!write_operand(st, mem, inst, inst.ops[1], v0)) return ExitReason::MemoryFault;
        } else {
            if (!read_operand(st, mem, inst, inst.ops[0], v0)) return ExitReason::MemoryFault;
            if (!write_operand(st, mem, inst, inst.ops[0], v1)) return ExitReason::MemoryFault;
            if (!write_operand(st, mem, inst, inst.ops[1], v0)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Xadd: {
        uint64_t lhs = 0, rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], lhs)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[1], rhs)) return ExitReason::MemoryFault;
        if (inst.has_lock && inst.ops[0].kind == OperandKind::Mem) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            uint64_t cur = lhs, sum = 0;
            do {
                sum = exec_add_sub(st.rflags, cur, rhs, 0, w, false);
            } while (!cas_mem(mem, ea, w, cur, sum));
            if (!write_operand(st, mem, inst, inst.ops[1], cur)) return ExitReason::MemoryFault;
        } else {
            uint64_t sum = exec_add_sub(st.rflags, lhs, rhs, 0, w, false);
            if (!write_operand(st, mem, inst, inst.ops[0], sum)) return ExitReason::MemoryFault;
            if (!write_operand(st, mem, inst, inst.ops[1], lhs)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cmpxchg: {
        uint64_t acc = read_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte);
        uint64_t src = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        if (inst.ops[0].kind == OperandKind::Mem) {
            const uint64_t ea = mem_ea(inst.ops[0]);
            uint64_t cur = acc;
            if (cas_mem(mem, ea, w, cur, src)) {
                (void)exec_add_sub(st.rflags, cur, acc, 0, w, true);
            } else {
                (void)exec_add_sub(st.rflags, cur, acc, 0, w, true);
                write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte, cur);
            }
        } else {
            uint64_t cur = 0;
            if (!read_operand(st, mem, inst, inst.ops[0], cur)) return ExitReason::MemoryFault;
            (void)exec_add_sub(st.rflags, cur, acc, 0, w, true);
            if (acc == cur) {
                if (!write_operand(st, mem, inst, inst.ops[0], src)) return ExitReason::MemoryFault;
            } else {
                write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, inst.ops[1].high_byte, cur);
            }
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cmpxchg8b: {
        const uint64_t ea = mem_ea(inst.ops[0]);
        uint64_t expected = (static_cast<uint64_t>(static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RDX)])) << 32) |
                            static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
        const uint64_t desired = (static_cast<uint64_t>(static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RCX)])) << 32) |
                                 static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RBX)]);
        uint64_t observed = expected;
        bool ok = false;
        if ((ea & 7ULL) == 0ULL) {
            ok = mem.compare_exchange_u64(ea, observed, desired);
        } else {
            if (!mem.read(ea, &observed, 8)) return ExitReason::MemoryFault;
            ok = (observed == expected);
            if (ok && !mem.write(ea, &desired, 8)) return ExitReason::MemoryFault;
        }
        if (ok) {
            st.rflags |= rflags::ZF;
        } else {
            st.rflags &= ~rflags::ZF;
            write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), 4, false, observed & 0xFFFFFFFFULL);
            write_gpr(st, static_cast<uint8_t>(X86Reg::RDX), 4, false, (observed >> 32) & 0xFFFFFFFFULL);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cmpxchg16b: {
        const uint64_t ea = mem_ea(inst.ops[0]);
        if ((ea & 0xFULL) != 0ULL) return ExitReason::MemoryFault;
        const __uint128_t expected =
            (static_cast<__uint128_t>(st.gpr[static_cast<uint8_t>(X86Reg::RDX)]) << 64) |
            static_cast<__uint128_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
        const __uint128_t desired =
            (static_cast<__uint128_t>(st.gpr[static_cast<uint8_t>(X86Reg::RCX)]) << 64) |
            static_cast<__uint128_t>(st.gpr[static_cast<uint8_t>(X86Reg::RBX)]);
        __uint128_t observed = expected;
        if (mem.compare_exchange_u128(ea, observed, desired)) {
            st.rflags |= rflags::ZF;
        } else {
            st.rflags &= ~rflags::ZF;
            st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = static_cast<uint64_t>(observed);
            st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = static_cast<uint64_t>(observed >> 64);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Jmp: {
        const uint64_t rip_mask = inst.is_32bit ? 0xFFFFFFFFULL : ~0ULL;
        if (inst.ops[0].kind == OperandKind::Imm) {
            st.rip = (next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & rip_mask;
        } else {
            uint64_t target = 0;
            if (!read_operand(st, mem, inst, inst.ops[0], target)) return ExitReason::MemoryFault;
            st.rip = target & rip_mask;
        }
        return ExitReason::None;
    }

    case InstOp::Jcc: {
        const uint64_t rip_mask = inst.is_32bit ? 0xFFFFFFFFULL : ~0ULL;
        st.rip = eval_cc(inst.cc, st.rflags)
                     ? ((next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & rip_mask)
                     : next_rip;
        return ExitReason::None;
    }

    case InstOp::Call: {
        const uint64_t rip_mask = inst.is_32bit ? 0xFFFFFFFFULL : ~0ULL;
        uint64_t target = 0;
        if (inst.ops[0].kind == OperandKind::Imm) {
            target = (next_rip + static_cast<uint64_t>(inst.ops[0].imm)) & rip_mask;
        } else {
            if (!read_operand(st, mem, inst, inst.ops[0], target)) return ExitReason::MemoryFault;
            target &= rip_mask;
        }
        const uint64_t new_rsp = (st.gpr[static_cast<uint8_t>(X86Reg::RSP)] - ptr_w) & rip_mask;
        if (!mem.write(host_guest_ptr(new_rsp), &next_rip, ptr_w)) return ExitReason::MemoryFault;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), ptr_w, false, new_rsp);
        st.rip = target;
        return ExitReason::None;
    }

    case InstOp::Ret: {
        const uint64_t rip_mask = inst.is_32bit ? 0xFFFFFFFFULL : ~0ULL;
        const uint64_t rsp = st.gpr[static_cast<uint8_t>(X86Reg::RSP)] & rip_mask;
        uint64_t target = 0;
        if (!mem.read(host_guest_ptr(rsp), &target, ptr_w)) return ExitReason::MemoryFault;
        const uint64_t pop_extra = (inst.op_count == 1) ? static_cast<uint64_t>(inst.ops[0].imm) : 0ULL;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), ptr_w, false, (rsp + ptr_w + pop_extra) & rip_mask);
        st.rip = target & rip_mask;
        return ExitReason::None;
    }

    case InstOp::Leave: {
        const uint64_t rip_mask = inst.is_32bit ? 0xFFFFFFFFULL : ~0ULL;
        const uint64_t rbp = st.gpr[static_cast<uint8_t>(X86Reg::RBP)] & rip_mask;
        uint64_t saved_rbp = 0;
        if (!mem.read(host_guest_ptr(rbp), &saved_rbp, w)) return ExitReason::MemoryFault;
        write_gpr(st, static_cast<uint8_t>(X86Reg::RBP), w, false, saved_rbp);
        write_gpr(st, static_cast<uint8_t>(X86Reg::RSP), ptr_w, false, (rbp + w) & rip_mask);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cld:
        st.rflags &= ~rflags::DF;
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Std:
        st.rflags |= rflags::DF;
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Movs:
    case InstOp::Stos:
    case InstOp::Lods: {
        const int64_t step_b = (st.rflags & rflags::DF) ? -static_cast<int64_t>(w) : static_cast<int64_t>(w);
        uint64_t count = inst.has_f3 ? read_gpr(st, static_cast<uint8_t>(X86Reg::RCX), ptr_w, false) : 1ULL;
        while (count > 0) {
            const uint64_t src = read_gpr(st, static_cast<uint8_t>(X86Reg::RSI), ptr_w, false);
            const uint64_t dst = read_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false);
            if (inst.op == InstOp::Movs) {
                uint64_t val = 0;
                if (!mem.read(host_guest_ptr(src), &val, w)) return ExitReason::MemoryFault;
                if (!mem.write(host_guest_ptr(dst), &val, w)) return ExitReason::MemoryFault;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RSI), ptr_w, false, src + static_cast<uint64_t>(step_b));
                write_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false, dst + static_cast<uint64_t>(step_b));
            } else if (inst.op == InstOp::Stos) {
                const uint64_t val = read_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false);
                if (!mem.write(host_guest_ptr(dst), &val, w)) return ExitReason::MemoryFault;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false, dst + static_cast<uint64_t>(step_b));
            } else {
                uint64_t val = 0;
                if (!mem.read(host_guest_ptr(src), &val, w)) return ExitReason::MemoryFault;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false, val);
                write_gpr(st, static_cast<uint8_t>(X86Reg::RSI), ptr_w, false, src + static_cast<uint64_t>(step_b));
            }
            --count;
            if (inst.has_f3) write_gpr(st, static_cast<uint8_t>(X86Reg::RCX), ptr_w, false, count);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cmps:
    case InstOp::Scas: {
        const int64_t step_b = (st.rflags & rflags::DF) ? -static_cast<int64_t>(w) : static_cast<int64_t>(w);
        const bool has_rep = inst.has_f3 || inst.has_f2;
        uint64_t count = has_rep ? read_gpr(st, static_cast<uint8_t>(X86Reg::RCX), ptr_w, false) : 1ULL;
        while (count > 0) {
            const uint64_t src = read_gpr(st, static_cast<uint8_t>(X86Reg::RSI), ptr_w, false);
            const uint64_t dst = read_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false);
            uint64_t lhs = 0, rhs = 0;
            if (inst.op == InstOp::Cmps) {
                if (!mem.read(host_guest_ptr(src), &lhs, w)) return ExitReason::MemoryFault;
                if (!mem.read(host_guest_ptr(dst), &rhs, w)) return ExitReason::MemoryFault;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RSI), ptr_w, false, src + static_cast<uint64_t>(step_b));
                write_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false, dst + static_cast<uint64_t>(step_b));
            } else {
                lhs = read_gpr(st, static_cast<uint8_t>(X86Reg::RAX), w, false);
                if (!mem.read(host_guest_ptr(dst), &rhs, w)) return ExitReason::MemoryFault;
                write_gpr(st, static_cast<uint8_t>(X86Reg::RDI), ptr_w, false, dst + static_cast<uint64_t>(step_b));
            }
            (void)exec_add_sub(st.rflags, lhs, rhs, 0, w, true);
            --count;
            if (has_rep) {
                write_gpr(st, static_cast<uint8_t>(X86Reg::RCX), ptr_w, false, count);
                const bool zf = (st.rflags & rflags::ZF) != 0;
                if ((inst.has_f3 && !zf) || (inst.has_f2 && zf)) break;
            }
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movaps:
    case InstOp::Movups:
    case InstOp::Movapd:
    case InstOp::Movupd:
    case InstOp::Movdqa:
    case InstOp::Movdqu: {
        uint8_t buf[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], buf)) return ExitReason::MemoryFault;
        if (!write_xmm(st, mem, inst, inst.ops[0], buf, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movss:
    case InstOp::MovsdScalar: {
        const uint8_t bytes = (inst.op == InstOp::Movss) ? 4u : 8u;
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        if (inst.ops[0].kind == OperandKind::Xmm && inst.ops[1].kind == OperandKind::Mem) {
            std::memset(st.ymm[inst.ops[0].reg & 15u], 0, 16);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], src, bytes)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Xorps:
    case InstOp::Xorpd:
    case InstOp::Pxor: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        for (int i = 0; i < wb; ++i) a[i] ^= b[i];
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Andps:
    case InstOp::Andpd:
    case InstOp::Pand: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        for (int i = 0; i < wb; ++i) a[i] &= b[i];
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pandn: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        for (int i = 0; i < wb; ++i) a[i] = static_cast<uint8_t>((~a[i]) & b[i]);
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Orps:
    case InstOp::Orpd:
    case InstOp::Por: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        for (int i = 0; i < wb; ++i) a[i] |= b[i];
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Addps:
    case InstOp::Subps:
    case InstOp::Mulps:
    case InstOp::Divps:
    case InstOp::Addss:
    case InstOp::Subss:
    case InstOp::Mulss:
    case InstOp::Divss: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const int lanes = (inst.op == InstOp::Addps || inst.op == InstOp::Subps ||
                           inst.op == InstOp::Mulps || inst.op == InstOp::Divps) ? 4 : 1;
        for (int i = 0; i < lanes; ++i) {
            float fa = 0.0f, fb = 0.0f;
            std::memcpy(&fa, a + i * 4, 4);
            std::memcpy(&fb, b + i * 4, 4);
            float fr = 0.0f;
            if (inst.op == InstOp::Addps || inst.op == InstOp::Addss) fr = fa + fb;
            else if (inst.op == InstOp::Subps || inst.op == InstOp::Subss) fr = fa - fb;
            else if (inst.op == InstOp::Mulps || inst.op == InstOp::Mulss) fr = fa * fb;
            else fr = fa / fb;
            std::memcpy(a + i * 4, &fr, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Addpd:
    case InstOp::Subpd:
    case InstOp::Mulpd:
    case InstOp::Divpd:
    case InstOp::Addsd:
    case InstOp::Subsd:
    case InstOp::Mulsd:
    case InstOp::Divsd: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const int lanes = (inst.op == InstOp::Addpd || inst.op == InstOp::Subpd ||
                           inst.op == InstOp::Mulpd || inst.op == InstOp::Divpd) ? 2 : 1;
        for (int i = 0; i < lanes; ++i) {
            double da = 0.0, db = 0.0;
            std::memcpy(&da, a + i * 8, 8);
            std::memcpy(&db, b + i * 8, 8);
            double dr = 0.0;
            if (inst.op == InstOp::Addpd || inst.op == InstOp::Addsd) dr = da + db;
            else if (inst.op == InstOp::Subpd || inst.op == InstOp::Subsd) dr = da - db;
            else if (inst.op == InstOp::Mulpd || inst.op == InstOp::Mulsd) dr = da * db;
            else dr = da / db;
            std::memcpy(a + i * 8, &dr, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Paddq:
    case InstOp::Psubq: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 8;
        for (int i = 0; i < lanes; ++i) {
            uint64_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 8, 8);
            std::memcpy(&vb, b + i * 8, 8);
            const uint64_t vr = (inst.op == InstOp::Paddq) ? (va + vb) : (va - vb);
            std::memcpy(a + i * 8, &vr, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Paddd:
    case InstOp::Psubd: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 4;
        for (int i = 0; i < lanes; ++i) {
            uint32_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 4, 4);
            std::memcpy(&vb, b + i * 4, 4);
            const uint32_t vr = (inst.op == InstOp::Paddd) ? (va + vb) : (va - vb);
            std::memcpy(a + i * 4, &vr, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Paddw:
    case InstOp::Psubw:
    case InstOp::Pcmpeqw:
    case InstOp::Pcmpgtw:
    case InstOp::Pmullw:
    case InstOp::Pmulhw: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 2;
        for (int i = 0; i < lanes; ++i) {
            uint16_t va = 0, vb = 0, vr = 0;
            std::memcpy(&va, a + i * 2, 2);
            std::memcpy(&vb, b + i * 2, 2);
            if (inst.op == InstOp::Paddw) vr = static_cast<uint16_t>(va + vb);
            else if (inst.op == InstOp::Psubw) vr = static_cast<uint16_t>(va - vb);
            else if (inst.op == InstOp::Pcmpeqw) vr = (va == vb) ? 0xFFFFu : 0u;
            else if (inst.op == InstOp::Pcmpgtw) vr = (static_cast<int16_t>(va) > static_cast<int16_t>(vb)) ? 0xFFFFu : 0u;
            else if (inst.op == InstOp::Pmullw) vr = static_cast<uint16_t>(static_cast<int16_t>(va) * static_cast<int16_t>(vb));
            else vr = static_cast<uint16_t>((static_cast<int32_t>(static_cast<int16_t>(va)) * static_cast<int16_t>(vb)) >> 16);
            std::memcpy(a + i * 2, &vr, 2);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pmaddwd: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int dwords = wb / 4;
        for (int i = 0; i < dwords; ++i) {
            int16_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
            std::memcpy(&a0, a + i * 4 + 0, 2);
            std::memcpy(&a1, a + i * 4 + 2, 2);
            std::memcpy(&b0, b + i * 4 + 0, 2);
            std::memcpy(&b1, b + i * 4 + 2, 2);
            const int32_t r = static_cast<int32_t>(a0) * b0 + static_cast<int32_t>(a1) * b1;
            std::memcpy(a + i * 4, &r, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pshufd:
    case InstOp::Pshufw: {
        uint8_t src[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t imm = static_cast<uint8_t>(inst.ops[2].imm);
        const bool is_mm = (inst.op == InstOp::Pshufw);
        const size_t elem = is_mm ? 2u : 4u;
        for (size_t i = 0; i < 4u; ++i) {
            const uint32_t lane = (imm >> (i * 2u)) & 3u;
            std::memcpy(dst + i * elem, src + lane * elem, elem);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, is_mm ? 8u : 16u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pcmpeqd:
    case InstOp::Pcmpgtd: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 4;
        for (int i = 0; i < lanes; ++i) {
            uint32_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 4, 4);
            std::memcpy(&vb, b + i * 4, 4);
            const uint32_t vr = (inst.op == InstOp::Pcmpeqd)
                                    ? ((va == vb) ? 0xFFFFFFFFu : 0u)
                                    : ((static_cast<int32_t>(va) > static_cast<int32_t>(vb)) ? 0xFFFFFFFFu : 0u);
            std::memcpy(a + i * 4, &vr, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Paddb:
    case InstOp::Psubb:
    case InstOp::Pmaxub:
    case InstOp::Pcmpeqb:
    case InstOp::Pcmpgtb: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        for (int i = 0; i < wb; ++i) {
            if (inst.op == InstOp::Paddb) a[i] = static_cast<uint8_t>(a[i] + b[i]);
            else if (inst.op == InstOp::Psubb) a[i] = static_cast<uint8_t>(a[i] - b[i]);
            else if (inst.op == InstOp::Pmaxub) a[i] = (a[i] > b[i]) ? a[i] : b[i];
            else if (inst.op == InstOp::Pcmpeqb) a[i] = (a[i] == b[i]) ? 0xFFu : 0x00u;
            else a[i] = (static_cast<int8_t>(a[i]) > static_cast<int8_t>(b[i])) ? 0xFFu : 0x00u;
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Punpcklbw:
    case InstOp::Punpckhbw:
    case InstOp::Punpcklwd:
    case InstOp::Punpckhwd:
    case InstOp::Punpckldq:
    case InstOp::Punpckhdq:
    case InstOp::Unpcklps: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const size_t elem = (inst.op == InstOp::Punpcklbw || inst.op == InstOp::Punpckhbw) ? 1u :
                            ((inst.op == InstOp::Punpcklwd || inst.op == InstOp::Punpckhwd) ? 2u : 4u);
        const bool is_hi = (inst.op == InstOp::Punpckhbw || inst.op == InstOp::Punpckhwd || inst.op == InstOp::Punpckhdq);
        const size_t base = is_hi ? (wb / 2u) : 0u;
        const size_t count = (wb / 2u) / elem;
        for (size_t i = 0; i < count; ++i) {
            std::memcpy(r + (i * 2u) * elem, a + base + i * elem, elem);
            std::memcpy(r + (i * 2u + 1u) * elem, b + base + i * elem, elem);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], r, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movlhps: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        std::memcpy(a + 8, b, 8);
        if (!write_xmm(st, mem, inst, inst.ops[0], a, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Packuswb:
    case InstOp::Packsswb:
    case InstOp::Packssdw: {
        uint8_t a[16]{}, b[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const size_t half = wb / 2u;
        if (inst.op == InstOp::Packuswb || inst.op == InstOp::Packsswb) {
            const bool signed_sat = (inst.op == InstOp::Packsswb);
            for (size_t i = 0; i < half; ++i) {
                int16_t va = 0;
                int16_t vb = 0;
                std::memcpy(&va, a + i * 2u, 2);
                std::memcpy(&vb, b + i * 2u, 2);
                if (signed_sat) {
                    dst[i] = static_cast<uint8_t>(static_cast<int8_t>(va < -128 ? -128 : (va > 127 ? 127 : va)));
                    dst[half + i] = static_cast<uint8_t>(static_cast<int8_t>(vb < -128 ? -128 : (vb > 127 ? 127 : vb)));
                } else {
                    dst[i] = static_cast<uint8_t>(va < 0 ? 0 : (va > 255 ? 255 : va));
                    dst[half + i] = static_cast<uint8_t>(vb < 0 ? 0 : (vb > 255 ? 255 : vb));
                }
            }
        } else {
            const size_t q = half / 2u;
            for (size_t i = 0; i < q; ++i) {
                int32_t va = 0;
                int32_t vb = 0;
                std::memcpy(&va, a + i * 4u, 4);
                std::memcpy(&vb, b + i * 4u, 4);
                const int16_t sa = static_cast<int16_t>(va < -32768 ? -32768 : (va > 32767 ? 32767 : va));
                const int16_t sb = static_cast<int16_t>(vb < -32768 ? -32768 : (vb > 32767 ? 32767 : vb));
                std::memcpy(dst + i * 2u, &sa, 2);
                std::memcpy(dst + half + i * 2u, &sb, 2);
            }
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pshuflw:
    case InstOp::Pshufhw: {
        uint8_t src[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t imm = static_cast<uint8_t>(inst.ops[2].imm);
        const bool hi = (inst.op == InstOp::Pshufhw);
        const size_t shuf_off = hi ? 8u : 0u;
        const size_t copy_off = hi ? 0u : 8u;
        std::memcpy(dst + copy_off, src + copy_off, 8);
        for (size_t i = 0; i < 4u; ++i) {
            const uint32_t lane = (imm >> (i * 2u)) & 3u;
            std::memcpy(dst + shuf_off + i * 2u, src + shuf_off + lane * 2u, 2);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Shufps: {
        uint8_t a[16]{}, b[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t imm = static_cast<uint8_t>(inst.ops[2].imm);
        std::memcpy(dst + 0, a + ((imm >> 0) & 3u) * 4u, 4);
        std::memcpy(dst + 4, a + ((imm >> 2) & 3u) * 4u, 4);
        std::memcpy(dst + 8, b + ((imm >> 4) & 3u) * 4u, 4);
        std::memcpy(dst + 12, b + ((imm >> 6) & 3u) * 4u, 4);
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movmskps:
    case InstOp::Pmovmskb: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        uint32_t mask = 0;
        if (inst.op == InstOp::Movmskps) {
            for (int i = 0; i < 4; ++i) {
                uint32_t v = 0;
                std::memcpy(&v, src + i * 4, 4);
                if ((v >> 31) != 0u) mask |= (1u << i);
            }
        } else {
            const int bytes = (inst.ops[1].kind == OperandKind::Mm) ? 8 : 16;
            for (int i = 0; i < bytes; ++i) {
                if ((src[i] & 0x80u) != 0u) mask |= (1u << i);
            }
        }
        if (!write_operand(st, mem, inst, inst.ops[0], static_cast<uint64_t>(mask))) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Unpcklpd:
    case InstOp::Punpcklqdq:
    case InstOp::Punpckhqdq:
    case InstOp::Unpckhpd: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const size_t off = (inst.op == InstOp::Unpckhpd || inst.op == InstOp::Punpckhqdq) ? 8u : 0u;
        std::memcpy(r + 0, a + off, 8);
        std::memcpy(r + 8, b + off, 8);
        if (!write_xmm(st, mem, inst, inst.ops[0], r, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Psllw:
    case InstOp::Psrlw:
    case InstOp::Psraw: {
        uint8_t a[16]{}, cnt_buf[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        uint64_t sh = 0;
        if (inst.ops[1].kind == OperandKind::Imm) {
            sh = static_cast<uint64_t>(inst.ops[1].imm) & 0xFFu;
        } else {
            if (!read_xmm(st, mem, inst, inst.ops[1], cnt_buf)) return ExitReason::MemoryFault;
            std::memcpy(&sh, cnt_buf, 8);
        }
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 2;
        for (int i = 0; i < lanes; ++i) {
            uint16_t v = 0;
            std::memcpy(&v, a + i * 2, 2);
            uint16_t r = 0;
            if (inst.op == InstOp::Psllw) {
                r = (sh >= 16u) ? 0u : static_cast<uint16_t>(v << sh);
            } else if (inst.op == InstOp::Psrlw) {
                r = (sh >= 16u) ? 0u : static_cast<uint16_t>(v >> sh);
            } else {
                const int16_t sv = static_cast<int16_t>(v);
                r = static_cast<uint16_t>((sh >= 16u) ? ((sv < 0) ? -1 : 0) : (sv >> sh));
            }
            std::memcpy(a + i * 2, &r, 2);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pslld:
    case InstOp::Psrld:
    case InstOp::Psrad: {
        uint8_t a[16]{}, cnt_buf[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        uint64_t sh = 0;
        if (inst.ops[1].kind == OperandKind::Imm) {
            sh = static_cast<uint64_t>(inst.ops[1].imm) & 0xFFu;
        } else {
            if (!read_xmm(st, mem, inst, inst.ops[1], cnt_buf)) return ExitReason::MemoryFault;
            std::memcpy(&sh, cnt_buf, 8);
        }
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 4;
        for (int i = 0; i < lanes; ++i) {
            uint32_t v = 0;
            std::memcpy(&v, a + i * 4, 4);
            uint32_t r = 0;
            if (inst.op == InstOp::Pslld) {
                r = (sh >= 32u) ? 0u : static_cast<uint32_t>(v << sh);
            } else if (inst.op == InstOp::Psrld) {
                r = (sh >= 32u) ? 0u : static_cast<uint32_t>(v >> sh);
            } else {
                const int32_t sv = static_cast<int32_t>(v);
                r = static_cast<uint32_t>((sh >= 32u) ? ((sv < 0) ? -1 : 0) : (sv >> sh));
            }
            std::memcpy(a + i * 4, &r, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Psllq:
    case InstOp::Psrlq: {
        uint8_t a[16]{}, cnt_buf[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        uint64_t sh = 0;
        if (inst.ops[1].kind == OperandKind::Imm) {
            sh = static_cast<uint64_t>(inst.ops[1].imm) & 0xFFu;
        } else {
            if (!read_xmm(st, mem, inst, inst.ops[1], cnt_buf)) return ExitReason::MemoryFault;
            std::memcpy(&sh, cnt_buf, 8);
        }
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 8;
        for (int i = 0; i < lanes; ++i) {
            uint64_t v = 0;
            std::memcpy(&v, a + i * 8, 8);
            const uint64_t r = (sh >= 64u) ? 0ULL : ((inst.op == InstOp::Psllq) ? (v << sh) : (v >> sh));
            std::memcpy(a + i * 8, &r, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Emms:
        st.fpu_tw = 0xFFFFu;
        st.fpu_top = 0u;
        x87_sync_sw_top(st);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::MovdToMm:
    case InstOp::MovqToMm: {
        uint64_t val = 0;
        if (inst.ops[1].kind == OperandKind::Mm) {
            val = st.fpu_regs[inst.ops[1].reg & 7u];
        } else {
            if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
            if (inst.op == InstOp::MovdToMm) val &= 0xFFFFFFFFULL;
        }
        st.fpu_regs[inst.ops[0].reg & 7u] = val;
        st.fpu_tw = 0x0000u;
        st.fpu_top = 0u;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::MovdFromMm:
    case InstOp::MovqFromMm: {
        uint64_t val = st.fpu_regs[inst.ops[1].reg & 7u];
        if (inst.op == InstOp::MovdFromMm) val &= 0xFFFFFFFFULL;
        if (inst.ops[0].kind == OperandKind::Mm) {
            st.fpu_regs[inst.ops[0].reg & 7u] = val;
            st.fpu_tw = 0x0000u;
            st.fpu_top = 0u;
        } else {
            if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pblendw: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t mask = static_cast<uint8_t>(inst.ops[2].imm);
        for (int i = 0; i < 8; ++i) {
            if ((mask >> i) & 1u) {
                std::memcpy(a + i * 2, b + i * 2, 2);
            }
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], a, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pextrq: {
        const uint8_t src[16]{};
        uint8_t sbuf[16]{};
        (void)src;
        if (!read_xmm(st, mem, inst, inst.ops[1], sbuf)) return ExitReason::MemoryFault;
        const size_t idx = static_cast<size_t>(inst.ops[2].imm & 1u);
        uint64_t val = 0;
        std::memcpy(&val, sbuf + idx * 8u, 8);
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Comiss:
    case InstOp::Ucomiss: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a, 4);
        std::memcpy(&fb, b, 4);
        st.rflags &= ~rflags::ARITH_MASK;
        if (std::isnan(fa) || std::isnan(fb)) {
            st.rflags |= (rflags::ZF | rflags::PF | rflags::CF);
        } else if (fa < fb) {
            st.rflags |= rflags::CF;
        } else if (fa == fb) {
            st.rflags |= rflags::ZF;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Comisd:
    case InstOp::Ucomisd: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        double da = 0.0, db = 0.0;
        std::memcpy(&da, a, 8);
        std::memcpy(&db, b, 8);
        st.rflags &= ~rflags::ARITH_MASK;
        if (std::isnan(da) || std::isnan(db)) {
            st.rflags |= (rflags::ZF | rflags::PF | rflags::CF);
        } else if (da < db) {
            st.rflags |= rflags::CF;
        } else if (da == db) {
            st.rflags |= rflags::ZF;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cvtsi2ss:
    case InstOp::Cvtsi2sd: {
        uint64_t v = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], v)) return ExitReason::MemoryFault;
        const int64_t sv = sign_extend(v, inst.op_size);
        if (inst.op == InstOp::Cvtsi2ss) {
            float f = static_cast<float>(sv);
            uint8_t bytes[4]{};
            std::memcpy(bytes, &f, 4);
            write_xmm(st, mem, inst, inst.ops[0], bytes, 4);
        } else {
            double d = static_cast<double>(sv);
            uint8_t bytes[8]{};
            std::memcpy(bytes, &d, 8);
            write_xmm(st, mem, inst, inst.ops[0], bytes, 8);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cvttss2si:
    case InstOp::Cvttsd2si: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        int64_t out = 0;
        if (inst.op == InstOp::Cvttss2si) {
            float f = 0.0f;
            std::memcpy(&f, src, 4);
            out = static_cast<int64_t>(f);
        } else {
            double d = 0.0;
            std::memcpy(&d, src, 8);
            out = static_cast<int64_t>(d);
        }
        write_gpr(st, inst.ops[0].reg, inst.op_size, false, static_cast<uint64_t>(out));
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cvtss2sd: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        float f = 0.0f;
        std::memcpy(&f, src, 4);
        double d = static_cast<double>(f);
        uint8_t out[8]{};
        std::memcpy(out, &d, 8);
        write_xmm(st, mem, inst, inst.ops[0], out, 8);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Cvtsd2ss: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        double d = 0.0;
        std::memcpy(&d, src, 8);
        float f = static_cast<float>(d);
        uint8_t out[4]{};
        std::memcpy(out, &f, 4);
        write_xmm(st, mem, inst, inst.ops[0], out, 4);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Movddup: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        uint8_t out[16]{};
        std::memcpy(out, src, 8);
        std::memcpy(out + 8, src, 8);
        write_xmm(st, mem, inst, inst.ops[0], out, 16);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::MovdToXmm:
    case InstOp::MovqToXmm: {
        uint8_t buf[16]{};
        if (inst.ops[1].kind == OperandKind::Xmm) {
            std::memcpy(buf, st.ymm[inst.ops[1].reg & 15u], 8);
        } else {
            uint64_t val = 0;
            if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
            std::memcpy(buf, &val, inst.op == InstOp::MovqToXmm ? 8 : 4);
        }
        std::memset(st.ymm[inst.ops[0].reg & 15u], 0, 16);
        std::memcpy(st.ymm[inst.ops[0].reg & 15u], buf, 16);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::MovdFromXmm:
    case InstOp::MovqFromXmm: {
        uint64_t val = 0;
        std::memcpy(&val, st.ymm[inst.ops[1].reg & 15u], inst.op == InstOp::MovqFromXmm ? 8 : 4);
        if (inst.ops[0].kind == OperandKind::Xmm) {
            std::memset(st.ymm[inst.ops[0].reg & 15u], 0, 16);
            std::memcpy(st.ymm[inst.ops[0].reg & 15u], &val, 8);
        } else {
            if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- SSSE3 / SSE4.1 / SSE4.2 ---
    case InstOp::Pshufb: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < 16; ++i) {
            r[i] = (b[i] & 0x80u) ? 0u : a[b[i] & 0x0Fu];
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], r, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pmuludq: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t wb = (inst.ops[0].kind == OperandKind::Mm) ? 8u : 16u;
        const int lanes = wb / 8;
        for (int i = 0; i < lanes; ++i) {
            uint32_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 8, 4);
            std::memcpy(&vb, b + i * 8, 4);
            const uint64_t prod = static_cast<uint64_t>(va) * static_cast<uint64_t>(vb);
            std::memcpy(r + i * 8, &prod, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], r, wb)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pmulld:
    case InstOp::Pminsd:
    case InstOp::Pmaxsd:
    case InstOp::Pminud:
    case InstOp::Pmaxud: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < 4; ++i) {
            uint32_t ua = 0, ub = 0, ur = 0;
            std::memcpy(&ua, a + i * 4, 4);
            std::memcpy(&ub, b + i * 4, 4);
            const int32_t sa = static_cast<int32_t>(ua);
            const int32_t sb = static_cast<int32_t>(ub);
            if (inst.op == InstOp::Pmulld) ur = static_cast<uint32_t>(sa * sb);
            else if (inst.op == InstOp::Pminsd) ur = static_cast<uint32_t>(sa < sb ? sa : sb);
            else if (inst.op == InstOp::Pmaxsd) ur = static_cast<uint32_t>(sa > sb ? sa : sb);
            else if (inst.op == InstOp::Pminud) ur = (ua < ub) ? ua : ub;
            else ur = (ua > ub) ? ua : ub;
            std::memcpy(r + i * 4, &ur, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], r, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pcmpeqq: {
        uint8_t a[16]{}, b[16]{}, r[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < 2; ++i) {
            uint64_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 8, 8);
            std::memcpy(&vb, b + i * 8, 8);
            const uint64_t vr = (va == vb) ? ~0ULL : 0ULL;
            std::memcpy(r + i * 8, &vr, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], r, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pmovsxbd:
    case InstOp::Pmovzxbd:
    case InstOp::Pmovsxwd:
    case InstOp::Pmovzxwd: {
        uint8_t src[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const bool is_word = (inst.op == InstOp::Pmovsxwd || inst.op == InstOp::Pmovzxwd);
        const bool is_signed = (inst.op == InstOp::Pmovsxbd || inst.op == InstOp::Pmovsxwd);
        for (int i = 0; i < 4; ++i) {
            uint32_t out = 0;
            if (is_word) {
                uint16_t v16 = 0;
                std::memcpy(&v16, src + i * 2, 2);
                out = is_signed ? static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(v16))) : v16;
            } else {
                uint8_t v8 = src[i];
                out = is_signed ? static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(v8))) : v8;
            }
            std::memcpy(dst + i * 4, &out, 4);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Ptest:
    case InstOp::Vptest: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t bytes_n = (inst.op_size == 32) ? 32u : 16u;
        uint8_t and_nz = 0, andn_nz = 0;
        for (uint8_t i = 0; i < bytes_n; ++i) {
            and_nz |= static_cast<uint8_t>(a[i] & b[i]);
            andn_nz |= static_cast<uint8_t>(~a[i] & b[i]);
        }
        st.rflags &= ~rflags::ARITH_MASK;
        if (and_nz == 0) st.rflags |= rflags::ZF;
        if (andn_nz == 0) st.rflags |= rflags::CF;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Crc32: {
        uint64_t dst_v = 0, src_v = 0;
        if (!read_operand(st, mem, inst, inst.ops[0], dst_v)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[1], src_v)) return ExitReason::MemoryFault;
        uint32_t crc = static_cast<uint32_t>(dst_v);
        for (uint8_t i = 0; i < inst.op_size; ++i) {
            crc ^= static_cast<uint32_t>((src_v >> (i * 8u)) & 0xFFu);
            for (int bit = 0; bit < 8; ++bit) {
                crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
            }
        }
        if (!write_operand(st, mem, inst, inst.ops[0], static_cast<uint64_t>(crc))) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Palignr: {
        uint8_t a[16]{}, b[16]{}, cat[32]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        std::memcpy(cat, b, 16);
        std::memcpy(cat + 16, a, 16);
        const uint8_t shift = static_cast<uint8_t>(inst.ops[2].imm);
        for (int i = 0; i < 16; ++i) {
            const int idx = i + static_cast<int>(shift);
            dst[i] = (idx < 32) ? cat[idx] : 0u;
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Roundps:
    case InstOp::Roundpd:
    case InstOp::Roundss:
    case InstOp::Roundsd: {
        uint8_t dst[16]{}, src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], dst)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
        if (inst.op == InstOp::Roundps || inst.op == InstOp::Roundss) {
            const int lanes = (inst.op == InstOp::Roundps) ? 4 : 1;
            for (int i = 0; i < lanes; ++i) {
                float f = 0.0f;
                std::memcpy(&f, src + i * 4, 4);
                f = round_f32_imm(f, imm8, st.mxcsr);
                std::memcpy(dst + i * 4, &f, 4);
            }
        } else {
            const int lanes = (inst.op == InstOp::Roundpd) ? 2 : 1;
            for (int i = 0; i < lanes; ++i) {
                double d = 0.0;
                std::memcpy(&d, src + i * 8, 8);
                d = round_f64_imm(d, imm8, st.mxcsr);
                std::memcpy(dst + i * 8, &d, 8);
            }
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pextrb:
    case InstOp::Pextrw:
    case InstOp::Pextrd: {
        uint8_t src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t count = static_cast<uint8_t>(inst.ops[2].imm);
        uint64_t val = 0;
        if (inst.op == InstOp::Pextrb) {
            val = src[count & 15u];
        } else if (inst.op == InstOp::Pextrw) {
            uint16_t v16 = 0;
            std::memcpy(&v16, src + (count & 7u) * 2u, 2);
            val = v16;
        } else {
            uint32_t v32 = 0;
            std::memcpy(&v32, src + (count & 3u) * 4u, 4);
            val = v32;
        }
        if (!write_operand(st, mem, inst, inst.ops[0], val)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pinsrb:
    case InstOp::Pinsrd:
    case InstOp::Pinsrq: {
        uint8_t dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], dst)) return ExitReason::MemoryFault;
        uint64_t val = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        const uint8_t count = static_cast<uint8_t>(inst.ops[2].imm);
        if (inst.op == InstOp::Pinsrb) {
            dst[count & 15u] = static_cast<uint8_t>(val);
        } else if (inst.op == InstOp::Pinsrd) {
            const uint32_t v32 = static_cast<uint32_t>(val);
            std::memcpy(dst + (count & 3u) * 4u, &v32, 4);
        } else {
            std::memcpy(dst + (count & 1u) * 8u, &val, 8);
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Insertps: {
        uint8_t dst[16]{}, src[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], dst)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
        const uint8_t count_s = (inst.ops[1].kind == OperandKind::Mem) ? 0u : ((imm8 >> 6) & 3u);
        const uint8_t count_d = (imm8 >> 4) & 3u;
        uint32_t elem = 0;
        std::memcpy(&elem, src + count_s * 4u, 4);
        std::memcpy(dst + count_d * 4u, &elem, 4);
        for (uint8_t i = 0; i < 4u; ++i) {
            if ((imm8 & (1u << i)) != 0u) {
                std::memset(dst + i * 4u, 0, 4);
            }
        }
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- AVX / AVX2 ---
    case InstOp::Vzeroupper:
        for (int i = 0; i < 16; ++i) {
            std::memset(st.ymm[i] + 16, 0, 16);
        }
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Vzeroall:
        std::memset(st.ymm, 0, sizeof(st.ymm));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Vmovaps:
    case InstOp::Vmovups:
    case InstOp::Vmovapd:
    case InstOp::Vmovupd:
    case InstOp::Vmovdqa:
    case InstOp::Vmovdqu: {
        uint8_t buf[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], buf)) return ExitReason::MemoryFault;
        if (!write_ymm(st, mem, inst, inst.ops[0], buf, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vmovss:
    case InstOp::Vmovsd: {
        const uint8_t sw = (inst.op == InstOp::Vmovss) ? 4u : 8u;
        if (inst.op_count == 2) {
            uint8_t buf[32]{};
            if (!read_ymm(st, mem, inst, inst.ops[1], buf)) return ExitReason::MemoryFault;
            if (inst.ops[0].kind == OperandKind::Xmm) {
                if (!write_ymm(st, mem, inst, inst.ops[0], buf, sw)) return ExitReason::MemoryFault;
            } else {
                const uint64_t ea = compute_ea(st, inst, inst.ops[0].mem);
                if (!mem.write(ea, buf, sw)) return ExitReason::MemoryFault;
            }
        } else {
            uint8_t v1[32]{}, v2[32]{};
            if (!read_ymm(st, mem, inst, inst.ops[1], v1)) return ExitReason::MemoryFault;
            if (!read_ymm(st, mem, inst, inst.ops[2], v2)) return ExitReason::MemoryFault;
            std::memcpy(v1, v2, sw);
            if (!write_ymm(st, mem, inst, inst.ops[0], v1, 16u)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vmovd:
    case InstOp::Vmovq: {
        const uint8_t sw = (inst.op == InstOp::Vmovq) ? 8u : 4u;
        if (inst.ops[0].kind == OperandKind::Xmm) {
            uint8_t buf[32]{};
            if (inst.ops[1].kind == OperandKind::Xmm || inst.ops[1].kind == OperandKind::Mem) {
                if (!read_ymm(st, mem, inst, inst.ops[1], buf)) return ExitReason::MemoryFault;
            } else {
                uint64_t v = 0;
                if (!read_operand(st, mem, inst, inst.ops[1], v)) return ExitReason::MemoryFault;
                std::memcpy(buf, &v, sw);
            }
            if (!write_ymm(st, mem, inst, inst.ops[0], buf, sw)) return ExitReason::MemoryFault;
        } else {
            uint64_t v = 0;
            std::memcpy(&v, st.ymm[inst.ops[1].reg & 15u], sw);
            if (!write_operand(st, mem, inst, inst.ops[0], v)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vbroadcastss:
    case InstOp::Vbroadcastsd:
    case InstOp::Vpbroadcastb:
    case InstOp::Vpbroadcastd:
    case InstOp::Vpbroadcastq: {
        uint8_t src[32]{}, dst[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const size_t elem = (inst.op == InstOp::Vpbroadcastb) ? 1u :
                            ((inst.op == InstOp::Vbroadcastsd || inst.op == InstOp::Vpbroadcastq) ? 8u : 4u);
        for (size_t off = 0; off < inst.op_size; off += elem) {
            std::memcpy(dst + off, src, elem);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], dst, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vaddps:
    case InstOp::Vsubps:
    case InstOp::Vmulps:
    case InstOp::Vdivps:
    case InstOp::Vminps:
    case InstOp::Vmaxps:
    case InstOp::Vaddss:
    case InstOp::Vsubss:
    case InstOp::Vmulss:
    case InstOp::Vdivss: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const bool scalar = (inst.op == InstOp::Vaddss || inst.op == InstOp::Vsubss ||
                             inst.op == InstOp::Vmulss || inst.op == InstOp::Vdivss);
        const int lanes = scalar ? 1 : (inst.op_size == 32 ? 8 : 4);
        for (int i = 0; i < lanes; ++i) {
            float fa = 0.0f, fb = 0.0f, fr = 0.0f;
            std::memcpy(&fa, a + i * 4, 4);
            std::memcpy(&fb, b + i * 4, 4);
            if (inst.op == InstOp::Vaddps || inst.op == InstOp::Vaddss) fr = fa + fb;
            else if (inst.op == InstOp::Vsubps || inst.op == InstOp::Vsubss) fr = fa - fb;
            else if (inst.op == InstOp::Vmulps || inst.op == InstOp::Vmulss) fr = fa * fb;
            else if (inst.op == InstOp::Vdivps || inst.op == InstOp::Vdivss) fr = fa / fb;
            else if (inst.op == InstOp::Vminps) fr = (fa < fb) ? fa : fb;
            else fr = (fa > fb) ? fa : fb;
            std::memcpy(a + i * 4, &fr, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], a, scalar ? 16u : inst.op_size)) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vaddpd:
    case InstOp::Vsubpd:
    case InstOp::Vmulpd:
    case InstOp::Vdivpd:
    case InstOp::Vminpd:
    case InstOp::Vmaxpd:
    case InstOp::Vaddsd:
    case InstOp::Vsubsd:
    case InstOp::Vmulsd:
    case InstOp::Vdivsd: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const bool scalar = (inst.op == InstOp::Vaddsd || inst.op == InstOp::Vsubsd ||
                             inst.op == InstOp::Vmulsd || inst.op == InstOp::Vdivsd);
        const int lanes = scalar ? 1 : (inst.op_size == 32 ? 4 : 2);
        for (int i = 0; i < lanes; ++i) {
            double da = 0.0, db = 0.0, dr = 0.0;
            std::memcpy(&da, a + i * 8, 8);
            std::memcpy(&db, b + i * 8, 8);
            if (inst.op == InstOp::Vaddpd || inst.op == InstOp::Vaddsd) dr = da + db;
            else if (inst.op == InstOp::Vsubpd || inst.op == InstOp::Vsubsd) dr = da - db;
            else if (inst.op == InstOp::Vmulpd || inst.op == InstOp::Vmulsd) dr = da * db;
            else if (inst.op == InstOp::Vdivpd || inst.op == InstOp::Vdivsd) dr = da / db;
            else if (inst.op == InstOp::Vminpd) dr = (da < db) ? da : db;
            else dr = (da > db) ? da : db;
            std::memcpy(a + i * 8, &dr, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], a, scalar ? 16u : inst.op_size)) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vsqrtps:
    case InstOp::Vsqrtpd:
    case InstOp::Vsqrtss:
    case InstOp::Vsqrtsd: {
        uint8_t a[32]{}, b[32]{};
        if (inst.op == InstOp::Vsqrtps || inst.op == InstOp::Vsqrtpd) {
            if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
            if (inst.op == InstOp::Vsqrtps) {
                for (int i = 0; i < (inst.op_size == 32 ? 8 : 4); ++i) {
                    float f = 0.0f;
                    std::memcpy(&f, a + i * 4, 4);
                    f = std::sqrtf(f);
                    std::memcpy(a + i * 4, &f, 4);
                }
            } else {
                for (int i = 0; i < (inst.op_size == 32 ? 4 : 2); ++i) {
                    double d = 0.0;
                    std::memcpy(&d, a + i * 8, 8);
                    d = std::sqrt(d);
                    std::memcpy(a + i * 8, &d, 8);
                }
            }
            if (!write_ymm(st, mem, inst, inst.ops[0], a, inst.op_size)) return ExitReason::MemoryFault;
        } else {
            if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
            if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
            if (inst.op == InstOp::Vsqrtss) {
                float f = 0.0f;
                std::memcpy(&f, b, 4);
                f = std::sqrtf(f);
                std::memcpy(a, &f, 4);
            } else {
                double d = 0.0;
                std::memcpy(&d, b, 8);
                d = std::sqrt(d);
                std::memcpy(a, &d, 8);
            }
            if (!write_ymm(st, mem, inst, inst.ops[0], a, 16u)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vxorps:
    case InstOp::Vxorpd:
    case InstOp::Vpxor:
    case InstOp::Vandps:
    case InstOp::Vandpd:
    case InstOp::Vpand:
    case InstOp::Vandnps:
    case InstOp::Vandnpd:
    case InstOp::Vpandn:
    case InstOp::Vorps:
    case InstOp::Vorpd:
    case InstOp::Vpor: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const bool is_xor = (inst.op == InstOp::Vxorps || inst.op == InstOp::Vxorpd || inst.op == InstOp::Vpxor);
        const bool is_and = (inst.op == InstOp::Vandps || inst.op == InstOp::Vandpd || inst.op == InstOp::Vpand);
        const bool is_andn = (inst.op == InstOp::Vandnps || inst.op == InstOp::Vandnpd || inst.op == InstOp::Vpandn);
        for (uint8_t i = 0; i < inst.op_size; ++i) {
            if (is_xor) r[i] = a[i] ^ b[i];
            else if (is_and) r[i] = a[i] & b[i];
            else if (is_andn) r[i] = static_cast<uint8_t>(~a[i] & b[i]);
            else r[i] = a[i] | b[i];
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vshufps: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[3].imm);
        const int lanes_blocks = (inst.op_size == 32) ? 2 : 1;
        for (int blk = 0; blk < lanes_blocks; ++blk) {
            const uint8_t* sa = a + blk * 16;
            const uint8_t* sb = b + blk * 16;
            uint8_t* dr = r + blk * 16;
            std::memcpy(dr + 0, sa + ((imm8 >> 0) & 3u) * 4u, 4);
            std::memcpy(dr + 4, sa + ((imm8 >> 2) & 3u) * 4u, 4);
            std::memcpy(dr + 8, sb + ((imm8 >> 4) & 3u) * 4u, 4);
            std::memcpy(dr + 12, sb + ((imm8 >> 6) & 3u) * 4u, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vperm2f128:
    case InstOp::Vperm2i128: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[3].imm);
        for (int half = 0; half < 2; ++half) {
            const uint8_t sel = (imm8 >> (half * 4)) & 0xFu;
            if ((sel & 8u) != 0u) {
                std::memset(r + half * 16, 0, 16);
            } else {
                const uint8_t* src = ((sel & 2u) != 0u) ? b : a;
                std::memcpy(r + half * 16, src + (sel & 1u) * 16, 16);
            }
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, 32u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vinsertf128: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const size_t half_off = (static_cast<uint8_t>(inst.ops[3].imm) & 1u) ? 16u : 0u;
        std::memcpy(a + half_off, b, 16u);
        if (!write_ymm(st, mem, inst, inst.ops[0], a, 32u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vcvtdq2pd: {
        uint8_t src[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const int lanes = (inst.op_size == 32u) ? 4 : 2;
        for (int i = 0; i < lanes; ++i) {
            int32_t sv = 0;
            std::memcpy(&sv, src + i * 4, 4);
            const double d = static_cast<double>(sv);
            std::memcpy(r + i * 8, &d, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpermd: {
        uint8_t idx_v[32]{}, src[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], idx_v)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], src)) return ExitReason::MemoryFault;
        for (int i = 0; i < 8; ++i) {
            uint32_t lane = 0;
            std::memcpy(&lane, idx_v + i * 4, 4);
            std::memcpy(r + i * 4, src + (lane & 7u) * 4u, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, 32u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpermq: {
        uint8_t src[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
        for (int i = 0; i < 4; ++i) {
            const uint8_t lane = (imm8 >> (i * 2)) & 3u;
            std::memcpy(r + i * 8, src + lane * 8u, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, 32u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpaddb:
    case InstOp::Vpsubb: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        for (uint8_t i = 0; i < inst.op_size; ++i) {
            r[i] = (inst.op == InstOp::Vpaddb) ? static_cast<uint8_t>(a[i] + b[i])
                                               : static_cast<uint8_t>(a[i] - b[i]);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpaddw:
    case InstOp::Vpsubw: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < (inst.op_size == 32 ? 16 : 8); ++i) {
            uint16_t va = 0, vb = 0;
            std::memcpy(&va, a + i * 2, 2);
            std::memcpy(&vb, b + i * 2, 2);
            const uint16_t vr = (inst.op == InstOp::Vpaddw) ? static_cast<uint16_t>(va + vb)
                                                            : static_cast<uint16_t>(va - vb);
            std::memcpy(r + i * 2, &vr, 2);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpaddd:
    case InstOp::Vpsubd:
    case InstOp::Vpmulld:
    case InstOp::Vpcmpeqd:
    case InstOp::Vpcmpgtd: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < (inst.op_size == 32 ? 8 : 4); ++i) {
            uint32_t va = 0, vb = 0, vr = 0;
            std::memcpy(&va, a + i * 4, 4);
            std::memcpy(&vb, b + i * 4, 4);
            if (inst.op == InstOp::Vpaddd) vr = va + vb;
            else if (inst.op == InstOp::Vpsubd) vr = va - vb;
            else if (inst.op == InstOp::Vpmulld) vr = static_cast<uint32_t>(static_cast<int32_t>(va) * static_cast<int32_t>(vb));
            else if (inst.op == InstOp::Vpcmpeqd) vr = (va == vb) ? 0xFFFFFFFFu : 0u;
            else vr = (static_cast<int32_t>(va) > static_cast<int32_t>(vb)) ? 0xFFFFFFFFu : 0u;
            std::memcpy(r + i * 4, &vr, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpaddq:
    case InstOp::Vpsubq:
    case InstOp::Vpcmpeqq: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        for (int i = 0; i < (inst.op_size == 32 ? 4 : 2); ++i) {
            uint64_t va = 0, vb = 0, vr = 0;
            std::memcpy(&va, a + i * 8, 8);
            std::memcpy(&vb, b + i * 8, 8);
            if (inst.op == InstOp::Vpaddq) vr = va + vb;
            else if (inst.op == InstOp::Vpsubq) vr = va - vb;
            else vr = (va == vb) ? ~0ULL : 0ULL;
            std::memcpy(r + i * 8, &vr, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpcmpeqb:
    case InstOp::Vpcmpeqw: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        if (inst.op == InstOp::Vpcmpeqb) {
            for (uint8_t i = 0; i < inst.op_size; ++i) r[i] = (a[i] == b[i]) ? 0xFFu : 0u;
        } else {
            for (int i = 0; i < (inst.op_size == 32 ? 16 : 8); ++i) {
                uint16_t va = 0, vb = 0;
                std::memcpy(&va, a + i * 2, 2);
                std::memcpy(&vb, b + i * 2, 2);
                const uint16_t vr = (va == vb) ? 0xFFFFu : 0u;
                std::memcpy(r + i * 2, &vr, 2);
            }
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpmovmskb: {
        uint8_t src[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        uint32_t mask = 0;
        for (uint8_t i = 0; i < inst.op_size; ++i) {
            if ((src[i] & 0x80u) != 0u) mask |= (1u << i);
        }
        if (!write_operand(st, mem, inst, inst.ops[0], static_cast<uint64_t>(mask))) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpshufb: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        for (int blk = 0; blk < (inst.op_size == 32 ? 2 : 1); ++blk) {
            for (int i = 0; i < 16; ++i) {
                const uint8_t ctrl = b[blk * 16 + i];
                r[blk * 16 + i] = (ctrl & 0x80u) ? 0u : a[blk * 16 + (ctrl & 0x0Fu)];
            }
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpshufd: {
        uint8_t a[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        const uint8_t imm8 = static_cast<uint8_t>(inst.ops[2].imm);
        for (int blk = 0; blk < (inst.op_size == 32 ? 2 : 1); ++blk) {
            for (int i = 0; i < 4; ++i) {
                const uint8_t sel = (imm8 >> (i * 2)) & 3u;
                std::memcpy(r + blk * 16 + i * 4, a + blk * 16 + sel * 4u, 4);
            }
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpunpcklbw:
    case InstOp::Vpunpcklwd:
    case InstOp::Vpunpckldq:
    case InstOp::Vpunpcklqdq:
    case InstOp::Vpunpckhbw:
    case InstOp::Vpunpckhwd:
    case InstOp::Vpunpckhdq:
    case InstOp::Vpunpckhqdq: {
        uint8_t a[32]{}, b[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        const bool hi = (inst.op == InstOp::Vpunpckhbw || inst.op == InstOp::Vpunpckhwd ||
                         inst.op == InstOp::Vpunpckhdq || inst.op == InstOp::Vpunpckhqdq);
        const size_t elem = (inst.op == InstOp::Vpunpcklbw || inst.op == InstOp::Vpunpckhbw) ? 1u :
                            (inst.op == InstOp::Vpunpcklwd || inst.op == InstOp::Vpunpckhwd) ? 2u :
                            (inst.op == InstOp::Vpunpckldq || inst.op == InstOp::Vpunpckhdq) ? 4u : 8u;
        const size_t half = hi ? 8u : 0u;
        const size_t count = 8u / elem;
        for (int blk = 0; blk < (inst.op_size == 32 ? 2 : 1); ++blk) {
            for (size_t i = 0; i < count; ++i) {
                std::memcpy(r + blk * 16 + (i * 2u) * elem, a + blk * 16 + half + i * elem, elem);
                std::memcpy(r + blk * 16 + (i * 2u + 1u) * elem, b + blk * 16 + half + i * elem, elem);
            }
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpslld:
    case InstOp::Vpsrld:
    case InstOp::Vpsrad: {
        uint8_t a[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        const uint8_t sh = static_cast<uint8_t>(inst.ops[2].imm);
        for (int i = 0; i < (inst.op_size == 32 ? 8 : 4); ++i) {
            uint32_t v = 0, out = 0;
            std::memcpy(&v, a + i * 4, 4);
            if (inst.op == InstOp::Vpslld) out = (sh >= 32u) ? 0u : (v << sh);
            else if (inst.op == InstOp::Vpsrld) out = (sh >= 32u) ? 0u : (v >> sh);
            else {
                const int32_t sv = static_cast<int32_t>(v);
                out = static_cast<uint32_t>((sh >= 32u) ? (sv < 0 ? -1 : 0) : (sv >> sh));
            }
            std::memcpy(r + i * 4, &out, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vpsllq:
    case InstOp::Vpsrlq: {
        uint8_t a[32]{}, r[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        const uint8_t sh = static_cast<uint8_t>(inst.ops[2].imm);
        for (int i = 0; i < (inst.op_size == 32 ? 4 : 2); ++i) {
            uint64_t v = 0, out = 0;
            std::memcpy(&v, a + i * 8, 8);
            if (sh < 64u) out = (inst.op == InstOp::Vpsllq) ? (v << sh) : (v >> sh);
            std::memcpy(r + i * 8, &out, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], r, inst.op_size)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vcvtsi2ss:
    case InstOp::Vcvtsi2sd: {
        uint8_t a[32]{};
        uint64_t g = 0;
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[2], g)) return ExitReason::MemoryFault;
        const int64_t sv = (inst.op_size == 8) ? static_cast<int64_t>(g) : static_cast<int32_t>(g);
        if (inst.op == InstOp::Vcvtsi2ss) {
            const float f = static_cast<float>(sv);
            std::memcpy(a, &f, 4);
        } else {
            const double d = static_cast<double>(sv);
            std::memcpy(a, &d, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], a, 16u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vcvttss2si:
    case InstOp::Vcvttsd2si: {
        uint8_t src[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        int64_t sv = 0;
        if (inst.op == InstOp::Vcvttss2si) {
            float f = 0.0f;
            std::memcpy(&f, src, 4);
            sv = (inst.op_size == 8) ? static_cast<int64_t>(f) : static_cast<int32_t>(f);
        } else {
            double d = 0.0;
            std::memcpy(&d, src, 8);
            sv = (inst.op_size == 8) ? static_cast<int64_t>(d) : static_cast<int32_t>(d);
        }
        if (!write_operand(st, mem, inst, inst.ops[0], static_cast<uint64_t>(sv))) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vcvtss2sd:
    case InstOp::Vcvtsd2ss: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[1], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], b)) return ExitReason::MemoryFault;
        if (inst.op == InstOp::Vcvtss2sd) {
            float f = 0.0f;
            std::memcpy(&f, b, 4);
            const double d = static_cast<double>(f);
            std::memcpy(a, &d, 8);
        } else {
            double d = 0.0;
            std::memcpy(&d, b, 8);
            const float f = static_cast<float>(d);
            std::memcpy(a, &f, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], a, 16u)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vucomiss:
    case InstOp::Vucomisd: {
        uint8_t a[32]{}, b[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        st.rflags &= ~rflags::ARITH_MASK;
        if (inst.op == InstOp::Vucomiss) {
            float fa = 0.0f, fb = 0.0f;
            std::memcpy(&fa, a, 4);
            std::memcpy(&fb, b, 4);
            if (std::isnan(fa) || std::isnan(fb)) st.rflags |= (rflags::ZF | rflags::PF | rflags::CF);
            else if (fa < fb) st.rflags |= rflags::CF;
            else if (fa == fb) st.rflags |= rflags::ZF;
        } else {
            double da = 0.0, db = 0.0;
            std::memcpy(&da, a, 8);
            std::memcpy(&db, b, 8);
            if (std::isnan(da) || std::isnan(db)) st.rflags |= (rflags::ZF | rflags::PF | rflags::CF);
            else if (da < db) st.rflags |= rflags::CF;
            else if (da == db) st.rflags |= rflags::ZF;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- FMA3 (IEEE 754 single-rounding via std::fmaf / std::fma) ---
    case InstOp::Vfmadd132ps:
    case InstOp::Vfmadd213ps:
    case InstOp::Vfmadd231ps:
    case InstOp::Vfmadd132ss:
    case InstOp::Vfmadd213ss:
    case InstOp::Vfmadd231ss:
    case InstOp::Vfmsub132ps:
    case InstOp::Vfmsub213ps:
    case InstOp::Vfmsub231ps:
    case InstOp::Vfmsub213ss:
    case InstOp::Vfnmadd132ps:
    case InstOp::Vfnmadd213ps:
    case InstOp::Vfnmadd231ps:
    case InstOp::Vfnmsub132ps:
    case InstOp::Vfnmsub213ps:
    case InstOp::Vfnmsub231ps: {
        uint8_t op1[32]{}, op2[32]{}, op3[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[0], op1)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[1], op2)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], op3)) return ExitReason::MemoryFault;
        const bool is_scalar = (inst.op == InstOp::Vfmadd132ss || inst.op == InstOp::Vfmadd213ss ||
                                inst.op == InstOp::Vfmadd231ss || inst.op == InstOp::Vfmsub213ss);
        const bool is_132 = (inst.op == InstOp::Vfmadd132ps || inst.op == InstOp::Vfmadd132ss ||
                             inst.op == InstOp::Vfmsub132ps || inst.op == InstOp::Vfnmadd132ps ||
                             inst.op == InstOp::Vfnmsub132ps);
        const bool is_213 = (inst.op == InstOp::Vfmadd213ps || inst.op == InstOp::Vfmadd213ss ||
                             inst.op == InstOp::Vfmsub213ps || inst.op == InstOp::Vfmsub213ss ||
                             inst.op == InstOp::Vfnmadd213ps || inst.op == InstOp::Vfnmsub213ps);
        const bool neg_ab = (inst.op == InstOp::Vfnmadd132ps || inst.op == InstOp::Vfnmadd213ps ||
                             inst.op == InstOp::Vfnmadd231ps || inst.op == InstOp::Vfnmsub132ps ||
                             inst.op == InstOp::Vfnmsub213ps || inst.op == InstOp::Vfnmsub231ps);
        const bool neg_c = (inst.op == InstOp::Vfmsub132ps || inst.op == InstOp::Vfmsub213ps ||
                            inst.op == InstOp::Vfmsub213ss || inst.op == InstOp::Vfmsub231ps ||
                            inst.op == InstOp::Vfnmsub132ps || inst.op == InstOp::Vfnmsub213ps ||
                            inst.op == InstOp::Vfnmsub231ps);
        const int lanes = is_scalar ? 1 : (inst.op_size == 32 ? 8 : 4);
        for (int i = 0; i < lanes; ++i) {
            float v1 = 0.0f, v2 = 0.0f, v3 = 0.0f;
            std::memcpy(&v1, op1 + i * 4, 4);
            std::memcpy(&v2, op2 + i * 4, 4);
            std::memcpy(&v3, op3 + i * 4, 4);
            const float a = is_132 ? v1 : v2;
            const float b = is_132 ? v3 : (is_213 ? v1 : v3);
            const float c = is_132 ? v2 : (is_213 ? v3 : v1);
            const float fr = std::fmaf(neg_ab ? -a : a, b, neg_c ? -c : c);
            std::memcpy(op1 + i * 4, &fr, 4);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], op1, is_scalar ? 16u : inst.op_size)) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Vfmadd132pd:
    case InstOp::Vfmadd213pd:
    case InstOp::Vfmadd231pd:
    case InstOp::Vfmadd132sd:
    case InstOp::Vfmadd213sd:
    case InstOp::Vfmadd231sd:
    case InstOp::Vfmsub132pd:
    case InstOp::Vfmsub213pd:
    case InstOp::Vfmsub231pd:
    case InstOp::Vfmsub213sd:
    case InstOp::Vfnmadd132pd:
    case InstOp::Vfnmadd213pd:
    case InstOp::Vfnmadd231pd:
    case InstOp::Vfnmsub132pd:
    case InstOp::Vfnmsub213pd:
    case InstOp::Vfnmsub231pd: {
        uint8_t op1[32]{}, op2[32]{}, op3[32]{};
        if (!read_ymm(st, mem, inst, inst.ops[0], op1)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[1], op2)) return ExitReason::MemoryFault;
        if (!read_ymm(st, mem, inst, inst.ops[2], op3)) return ExitReason::MemoryFault;
        const bool is_scalar = (inst.op == InstOp::Vfmadd132sd || inst.op == InstOp::Vfmadd213sd ||
                                inst.op == InstOp::Vfmadd231sd || inst.op == InstOp::Vfmsub213sd);
        const bool is_132 = (inst.op == InstOp::Vfmadd132pd || inst.op == InstOp::Vfmadd132sd ||
                             inst.op == InstOp::Vfmsub132pd || inst.op == InstOp::Vfnmadd132pd ||
                             inst.op == InstOp::Vfnmsub132pd);
        const bool is_213 = (inst.op == InstOp::Vfmadd213pd || inst.op == InstOp::Vfmadd213sd ||
                             inst.op == InstOp::Vfmsub213pd || inst.op == InstOp::Vfmsub213sd ||
                             inst.op == InstOp::Vfnmadd213pd || inst.op == InstOp::Vfnmsub213pd);
        const bool neg_ab = (inst.op == InstOp::Vfnmadd132pd || inst.op == InstOp::Vfnmadd213pd ||
                             inst.op == InstOp::Vfnmadd231pd || inst.op == InstOp::Vfnmsub132pd ||
                             inst.op == InstOp::Vfnmsub213pd || inst.op == InstOp::Vfnmsub231pd);
        const bool neg_c = (inst.op == InstOp::Vfmsub132pd || inst.op == InstOp::Vfmsub213pd ||
                            inst.op == InstOp::Vfmsub213sd || inst.op == InstOp::Vfmsub231pd ||
                            inst.op == InstOp::Vfnmsub132pd || inst.op == InstOp::Vfnmsub213pd ||
                            inst.op == InstOp::Vfnmsub231pd);
        const int lanes = is_scalar ? 1 : (inst.op_size == 32 ? 4 : 2);
        for (int i = 0; i < lanes; ++i) {
            double v1 = 0.0, v2 = 0.0, v3 = 0.0;
            std::memcpy(&v1, op1 + i * 8, 8);
            std::memcpy(&v2, op2 + i * 8, 8);
            std::memcpy(&v3, op3 + i * 8, 8);
            const double a = is_132 ? v1 : v2;
            const double b = is_132 ? v3 : (is_213 ? v1 : v3);
            const double c = is_132 ? v2 : (is_213 ? v3 : v1);
            const double dr = std::fma(neg_ab ? -a : a, b, neg_c ? -c : c);
            std::memcpy(op1 + i * 8, &dr, 8);
        }
        if (!write_ymm(st, mem, inst, inst.ops[0], op1, is_scalar ? 16u : inst.op_size)) {
            return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- BMI1 / BMI2 ---
    case InstOp::Andn: {
        uint64_t s1 = 0, s2 = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], s1)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[2], s2)) return ExitReason::MemoryFault;
        const uint64_t res = (~s1 & s2) & mask;
        st.rflags &= ~rflags::ARITH_MASK;
        if ((res & sign_mask(w)) != 0) st.rflags |= rflags::SF;
        if (res == 0) st.rflags |= rflags::ZF;
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Blsi:
    case InstOp::Blsmsk:
    case InstOp::Blsr: {
        uint64_t src = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        src &= mask;
        uint64_t res = 0;
        bool cf = false;
        if (inst.op == InstOp::Blsi) {
            res = ((0ULL - src) & src) & mask;
            cf = (src != 0ULL);
        } else if (inst.op == InstOp::Blsmsk) {
            res = ((src - 1ULL) ^ src) & mask;
            cf = (src == 0ULL);
        } else {
            res = ((src - 1ULL) & src) & mask;
            cf = (src == 0ULL);
        }
        st.rflags &= ~rflags::ARITH_MASK;
        if ((res & sign_mask(w)) != 0) st.rflags |= rflags::SF;
        if (res == 0) st.rflags |= rflags::ZF;
        if (cf) st.rflags |= rflags::CF;
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Shlx:
    case InstOp::Sarx:
    case InstOp::Shrx: {
        uint64_t val = 0, cnt = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        if (!read_operand(st, mem, inst, inst.ops[2], cnt)) return ExitReason::MemoryFault;
        const uint32_t bits = w * 8u;
        const uint32_t sh = static_cast<uint32_t>(cnt) & (bits - 1u);
        uint64_t res = 0;
        val &= mask;
        if (inst.op == InstOp::Shlx) res = (val << sh) & mask;
        else if (inst.op == InstOp::Shrx) res = val >> sh;
        else {
            const int64_t sv = sign_extend(val, w);
            res = static_cast<uint64_t>(sv >> sh) & mask;
        }
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Rorx: {
        uint64_t val = 0;
        if (!read_operand(st, mem, inst, inst.ops[1], val)) return ExitReason::MemoryFault;
        const uint32_t bits = w * 8u;
        const uint32_t rot = static_cast<uint32_t>(inst.ops[2].imm) & (bits - 1u);
        val &= mask;
        const uint64_t res = (rot == 0u) ? val : (((val >> rot) | (val << (bits - rot))) & mask);
        if (!write_operand(st, mem, inst, inst.ops[0], res)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Mulx: {
        uint64_t rhs = 0;
        if (!read_operand(st, mem, inst, inst.ops[2], rhs)) return ExitReason::MemoryFault;
        const uint64_t lhs = st.gpr[static_cast<uint8_t>(X86Reg::RDX)] & mask;
        rhs &= mask;
        uint64_t lo = 0, hi = 0;
        if (w == 4) {
            const uint64_t prod = lhs * rhs;
            lo = prod & 0xFFFFFFFFULL;
            hi = (prod >> 32) & 0xFFFFFFFFULL;
        } else {
            const unsigned __int128 prod = static_cast<unsigned __int128>(lhs) * rhs;
            lo = static_cast<uint64_t>(prod);
            hi = static_cast<uint64_t>(prod >> 64);
        }
        if (!write_operand(st, mem, inst, inst.ops[1], lo)) return ExitReason::MemoryFault;
        if (!write_operand(st, mem, inst, inst.ops[0], hi)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- AES-NI / PCLMULQDQ / SHA-NI ---
    case InstOp::Aesenc:
    case InstOp::Aesenclast: {
        uint8_t state_b[16]{}, rkey[16]{}, s1[16]{}, s2[16]{}, s3[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], state_b)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], rkey)) return ExitReason::MemoryFault;
        aes_shift_rows(state_b, s1);
        for (int i = 0; i < 16; ++i) s2[i] = aes_sbox(s1[i]);
        if (inst.op == InstOp::Aesenc) {
            aes_mix_columns(s2, s3);
        } else {
            std::memcpy(s3, s2, 16);
        }
        for (int i = 0; i < 16; ++i) s3[i] ^= rkey[i];
        if (!write_xmm(st, mem, inst, inst.ops[0], s3, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Aesdec:
    case InstOp::Aesdeclast: {
        uint8_t state_b[16]{}, rkey[16]{}, s1[16]{}, s2[16]{}, s3[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], state_b)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], rkey)) return ExitReason::MemoryFault;
        aes_inv_shift_rows(state_b, s1);
        for (int i = 0; i < 16; ++i) s2[i] = aes_inv_sbox(s1[i]);
        if (inst.op == InstOp::Aesdec) {
            aes_inv_mix_columns(s2, s3);
        } else {
            std::memcpy(s3, s2, 16);
        }
        for (int i = 0; i < 16; ++i) s3[i] ^= rkey[i];
        if (!write_xmm(st, mem, inst, inst.ops[0], s3, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Aesimc: {
        uint8_t src[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        aes_inv_mix_columns(src, dst);
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Aeskeygenassist: {
        uint8_t src[16]{}, dst[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[1], src)) return ExitReason::MemoryFault;
        const uint8_t rcon = static_cast<uint8_t>(inst.ops[2].imm);
        uint32_t x1 = 0, x3 = 0;
        std::memcpy(&x1, src + 4, 4);
        std::memcpy(&x3, src + 12, 4);
        auto sub_word = [](uint32_t v) -> uint32_t {
            return static_cast<uint32_t>(aes_sbox(v & 0xFFu)) |
                   (static_cast<uint32_t>(aes_sbox((v >> 8) & 0xFFu)) << 8) |
                   (static_cast<uint32_t>(aes_sbox((v >> 16) & 0xFFu)) << 16) |
                   (static_cast<uint32_t>(aes_sbox((v >> 24) & 0xFFu)) << 24);
        };
        const uint32_t d0 = sub_word(x1);
        const uint32_t d1 = rotr32(d0, 8) ^ static_cast<uint32_t>(rcon);
        const uint32_t d2 = sub_word(x3);
        const uint32_t d3 = rotr32(d2, 8) ^ static_cast<uint32_t>(rcon);
        std::memcpy(dst + 0, &d0, 4);
        std::memcpy(dst + 4, &d1, 4);
        std::memcpy(dst + 8, &d2, 4);
        std::memcpy(dst + 12, &d3, 4);
        if (!write_xmm(st, mem, inst, inst.ops[0], dst, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Pclmulqdq: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        const uint8_t imm = static_cast<uint8_t>(inst.ops[2].imm);
        uint64_t va = 0, vb = 0;
        std::memcpy(&va, a + ((imm & 0x01u) ? 8 : 0), 8);
        std::memcpy(&vb, b + ((imm & 0x10u) ? 8 : 0), 8);
        unsigned __int128 prod = 0;
        for (int i = 0; i < 64; ++i) {
            if ((vb >> i) & 1ULL) {
                prod ^= (static_cast<unsigned __int128>(va) << i);
            }
        }
        std::memcpy(out, &prod, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha1nexte: {
        uint8_t a[16]{}, b[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t a3 = 0, b3 = 0;
        std::memcpy(&a3, a + 12, 4);
        std::memcpy(&b3, b + 12, 4);
        const uint32_t sum = rotl32(a3, 30) + b3;
        std::memcpy(b + 12, &sum, 4);
        if (!write_xmm(st, mem, inst, inst.ops[0], b, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha1msg1: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t w_a[4]{}, w_b[4]{}, w_out[4]{};
        std::memcpy(w_a, a, 16);
        std::memcpy(w_b, b, 16);
        w_out[3] = w_a[3] ^ w_a[1];
        w_out[2] = w_a[2] ^ w_a[0];
        w_out[1] = w_a[1] ^ w_b[3];
        w_out[0] = w_a[0] ^ w_b[2];
        std::memcpy(out, w_out, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha1msg2: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t w_a[4]{}, w_b[4]{}, w_out[4]{};
        std::memcpy(w_a, a, 16);
        std::memcpy(w_b, b, 16);
        w_out[3] = rotl32(w_a[3] ^ w_b[2], 1);
        w_out[2] = rotl32(w_a[2] ^ w_b[1], 1);
        w_out[1] = rotl32(w_a[1] ^ w_b[0], 1);
        w_out[0] = rotl32(w_a[0] ^ w_out[3], 1);
        std::memcpy(out, w_out, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha1rnds4: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t st_w[4]{}, wk[4]{};
        std::memcpy(st_w, a, 16);
        std::memcpy(wk, b, 16);
        const uint8_t fn = static_cast<uint8_t>(inst.ops[2].imm & 3u);
        static constexpr uint32_t kConsts[4] = {0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xCA62C1D6u};
        uint32_t A = st_w[3], B = st_w[2], C = st_w[1], D = st_w[0], E = 0u;
        for (int r = 0; r < 4; ++r) {
            uint32_t f = 0;
            if (fn == 0u) f = (B & C) ^ ((~B) & D);
            else if (fn == 1u || fn == 3u) f = B ^ C ^ D;
            else f = (B & C) ^ (B & D) ^ (C & D);
            const uint32_t next_a = f + rotl32(A, 5) + wk[3 - r] + E + kConsts[fn];
            E = D;
            D = C;
            C = rotl32(B, 30);
            B = A;
            A = next_a;
        }
        const uint32_t res[4] = {D, C, B, A};
        std::memcpy(out, res, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha256rnds2: {
        uint8_t s1[16]{}, s2[16]{}, wk_b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], s1)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], s2)) return ExitReason::MemoryFault;
        std::memcpy(wk_b, st.ymm[0], 16);
        uint32_t w1[4]{}, w2[4]{}, wk[4]{};
        std::memcpy(w1, s1, 16);
        std::memcpy(w2, s2, 16);
        std::memcpy(wk, wk_b, 16);
        uint32_t A = w2[3], B = w2[2], C = w1[3], D = w1[2];
        uint32_t E = w2[1], F = w2[0], G = w1[1], H = w1[0];
        for (int r = 0; r < 2; ++r) {
            const uint32_t ch = (E & F) ^ ((~E) & G);
            const uint32_t maj = (A & B) ^ (A & C) ^ (B & C);
            const uint32_t s_e = rotr32(E, 6) ^ rotr32(E, 11) ^ rotr32(E, 25);
            const uint32_t s_a = rotr32(A, 2) ^ rotr32(A, 13) ^ rotr32(A, 22);
            const uint32_t t1 = H + s_e + ch + wk[r];
            const uint32_t t2 = s_a + maj;
            H = G; G = F; F = E; E = D + t1;
            D = C; C = B; B = A; A = t1 + t2;
        }
        const uint32_t res[4] = {F, E, B, A};
        std::memcpy(out, res, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha256msg1: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t wa[4]{}, wb[4]{}, res[4]{};
        std::memcpy(wa, a, 16);
        std::memcpy(wb, b, 16);
        auto sig0 = [](uint32_t x) -> uint32_t {
            return rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
        };
        res[0] = wa[0] + sig0(wa[1]);
        res[1] = wa[1] + sig0(wa[2]);
        res[2] = wa[2] + sig0(wa[3]);
        res[3] = wa[3] + sig0(wb[0]);
        std::memcpy(out, res, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Sha256msg2: {
        uint8_t a[16]{}, b[16]{}, out[16]{};
        if (!read_xmm(st, mem, inst, inst.ops[0], a)) return ExitReason::MemoryFault;
        if (!read_xmm(st, mem, inst, inst.ops[1], b)) return ExitReason::MemoryFault;
        uint32_t wa[4]{}, wb[4]{}, res[4]{};
        std::memcpy(wa, a, 16);
        std::memcpy(wb, b, 16);
        auto sig1 = [](uint32_t x) -> uint32_t {
            return rotr32(x, 17) ^ rotr32(x, 19) ^ (x >> 10);
        };
        res[0] = wa[0] + sig1(wb[2]);
        res[1] = wa[1] + sig1(wb[3]);
        res[2] = wa[2] + sig1(res[0]);
        res[3] = wa[3] + sig1(res[1]);
        std::memcpy(out, res, 16);
        if (!write_xmm(st, mem, inst, inst.ops[0], out, 16)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    // --- x87 FPU Stack ---
    case InstOp::Fwait:
    case InstOp::Fnop:
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fninit:
        st.fpu_cw = 0x037Fu;
        st.fpu_sw = 0u;
        st.fpu_tw = 0xFFFFu;
        st.fpu_top = 0u;
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fnstsw: {
        x87_sync_sw_top(st);
        if (inst.ops[0].kind == OperandKind::Reg) {
            write_gpr(st, inst.ops[0].reg, 2, false, st.fpu_sw);
        } else {
            if (!mem.write(mem_ea(inst.ops[0]), &st.fpu_sw, 2)) return ExitReason::MemoryFault;
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fnstcw: {
        if (!mem.write(mem_ea(inst.ops[0]), &st.fpu_cw, 2)) return ExitReason::MemoryFault;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fldcw: {
        uint16_t cw = 0;
        if (!mem.read(mem_ea(inst.ops[0]), &cw, 2)) return ExitReason::MemoryFault;
        st.fpu_cw = cw;
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Ffree: {
        const uint8_t phys = static_cast<uint8_t>((st.fpu_top + inst.ops[0].reg) & 7u);
        st.fpu_tw |= static_cast<uint16_t>(3u << (phys * 2u));
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fxch: {
        const double a = x87_read_st(st, 0);
        const double b = x87_read_st(st, inst.ops[0].reg);
        x87_write_st(st, 0, b);
        x87_write_st(st, inst.ops[0].reg, a);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fld1:
    case InstOp::Fldl2t:
    case InstOp::Fldl2e:
    case InstOp::Fldpi:
    case InstOp::Fldlg2:
    case InstOp::Fldln2:
    case InstOp::Fldz: {
        double c = 0.0;
        if (inst.op == InstOp::Fld1) c = 1.0;
        else if (inst.op == InstOp::Fldl2t) c = 3.32192809488736234787;
        else if (inst.op == InstOp::Fldl2e) c = 1.44269504088896340736;
        else if (inst.op == InstOp::Fldpi) c = 3.14159265358979323846;
        else if (inst.op == InstOp::Fldlg2) c = 0.30102999566398119521;
        else if (inst.op == InstOp::Fldln2) c = 0.69314718055994530942;
        x87_push(st, c);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fld: {
        double v = 0.0;
        if (inst.ops[0].kind == OperandKind::St) {
            v = x87_read_st(st, inst.ops[0].reg);
        } else if (inst.ops[0].width_bytes == 4) {
            float f = 0.0f;
            if (!mem.read(mem_ea(inst.ops[0]), &f, 4)) return ExitReason::MemoryFault;
            v = static_cast<double>(f);
        } else if (inst.ops[0].width_bytes == 8) {
            if (!mem.read(mem_ea(inst.ops[0]), &v, 8)) return ExitReason::MemoryFault;
        } else {
            uint8_t b80[10]{};
            if (!mem.read(mem_ea(inst.ops[0]), b80, 10)) return ExitReason::MemoryFault;
            v = f80_bytes_to_double(b80);
        }
        x87_push(st, v);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fild: {
        double v = 0.0;
        const uint64_t ea = mem_ea(inst.ops[0]);
        if (inst.ops[0].width_bytes == 2) {
            int16_t iv = 0;
            if (!mem.read(ea, &iv, 2)) return ExitReason::MemoryFault;
            v = static_cast<double>(iv);
        } else if (inst.ops[0].width_bytes == 4) {
            int32_t iv = 0;
            if (!mem.read(ea, &iv, 4)) return ExitReason::MemoryFault;
            v = static_cast<double>(iv);
        } else {
            int64_t iv = 0;
            if (!mem.read(ea, &iv, 8)) return ExitReason::MemoryFault;
            v = static_cast<double>(iv);
        }
        x87_push(st, v);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fst:
    case InstOp::Fstp: {
        const double v = x87_read_st(st, 0);
        if (inst.ops[0].kind == OperandKind::St) {
            x87_write_st(st, inst.ops[0].reg, v);
        } else if (inst.ops[0].width_bytes == 4) {
            const float f = static_cast<float>(v);
            if (!mem.write(mem_ea(inst.ops[0]), &f, 4)) return ExitReason::MemoryFault;
        } else if (inst.ops[0].width_bytes == 8) {
            if (!mem.write(mem_ea(inst.ops[0]), &v, 8)) return ExitReason::MemoryFault;
        } else {
            uint8_t b80[10]{};
            double_to_f80_bytes(v, b80);
            if (!mem.write(mem_ea(inst.ops[0]), b80, 10)) return ExitReason::MemoryFault;
        }
        if (inst.op == InstOp::Fstp) (void)x87_pop(st);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fist:
    case InstOp::Fistp: {
        const double v = x87_read_st(st, 0);
        const double r = std::nearbyint(v);
        const uint64_t ea = mem_ea(inst.ops[0]);
        if (inst.ops[0].width_bytes == 2) {
            const int16_t iv = static_cast<int16_t>(r);
            if (!mem.write(ea, &iv, 2)) return ExitReason::MemoryFault;
        } else if (inst.ops[0].width_bytes == 4) {
            const int32_t iv = static_cast<int32_t>(r);
            if (!mem.write(ea, &iv, 4)) return ExitReason::MemoryFault;
        } else {
            const int64_t iv = static_cast<int64_t>(r);
            if (!mem.write(ea, &iv, 8)) return ExitReason::MemoryFault;
        }
        if (inst.op == InstOp::Fistp) (void)x87_pop(st);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fadd:
    case InstOp::Faddp:
    case InstOp::Fsub:
    case InstOp::Fsubp:
    case InstOp::Fsubr:
    case InstOp::Fsubrp:
    case InstOp::Fmul:
    case InstOp::Fmulp:
    case InstOp::Fdiv:
    case InstOp::Fdivp:
    case InstOp::Fdivr:
    case InstOp::Fdivrp:
    case InstOp::Fiadd:
    case InstOp::Fisub:
    case InstOp::Fisubr:
    case InstOp::Fimul:
    case InstOp::Fidiv:
    case InstOp::Fidivr: {
        double a = 0.0, b = 0.0;
        uint8_t dst_st = 0;
        const bool is_pop = (inst.op == InstOp::Faddp || inst.op == InstOp::Fsubp ||
                             inst.op == InstOp::Fsubrp || inst.op == InstOp::Fmulp ||
                             inst.op == InstOp::Fdivp || inst.op == InstOp::Fdivrp);
        if (inst.ops[0].kind == OperandKind::Mem) {
            a = x87_read_st(st, 0);
            const uint64_t ea = mem_ea(inst.ops[0]);
            const bool is_int = (inst.op == InstOp::Fiadd || inst.op == InstOp::Fisub ||
                                 inst.op == InstOp::Fisubr || inst.op == InstOp::Fimul ||
                                 inst.op == InstOp::Fidiv || inst.op == InstOp::Fidivr);
            if (is_int) {
                if (inst.ops[0].width_bytes == 2) {
                    int16_t iv = 0;
                    if (!mem.read(ea, &iv, 2)) return ExitReason::MemoryFault;
                    b = static_cast<double>(iv);
                } else {
                    int32_t iv = 0;
                    if (!mem.read(ea, &iv, 4)) return ExitReason::MemoryFault;
                    b = static_cast<double>(iv);
                }
            } else if (inst.ops[0].width_bytes == 4) {
                float f = 0.0f;
                if (!mem.read(ea, &f, 4)) return ExitReason::MemoryFault;
                b = static_cast<double>(f);
            } else {
                if (!mem.read(ea, &b, 8)) return ExitReason::MemoryFault;
            }
        } else {
            dst_st = inst.ops[0].reg;
            a = x87_read_st(st, dst_st);
            b = x87_read_st(st, inst.ops[1].reg);
        }
        double res = 0.0;
        switch (inst.op) {
        case InstOp::Fadd: case InstOp::Faddp: case InstOp::Fiadd: res = a + b; break;
        case InstOp::Fsub: case InstOp::Fsubp: case InstOp::Fisub: res = a - b; break;
        case InstOp::Fsubr: case InstOp::Fsubrp: case InstOp::Fisubr: res = b - a; break;
        case InstOp::Fmul: case InstOp::Fmulp: case InstOp::Fimul: res = a * b; break;
        case InstOp::Fdiv: case InstOp::Fdivp: case InstOp::Fidiv: res = a / b; break;
        case InstOp::Fdivr: case InstOp::Fdivrp: case InstOp::Fidivr: res = b / a; break;
        default: break;
        }
        x87_write_st(st, dst_st, res);
        if (is_pop) (void)x87_pop(st);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fcom:
    case InstOp::Fcomp:
    case InstOp::Fcompp:
    case InstOp::Fucom:
    case InstOp::Fucomp:
    case InstOp::Fucompp: {
        const double a = x87_read_st(st, 0);
        double b = 0.0;
        if (inst.op == InstOp::Fcompp || inst.op == InstOp::Fucompp) {
            b = x87_read_st(st, 1);
        } else if (inst.ops[0].kind == OperandKind::St) {
            b = x87_read_st(st, inst.ops[0].reg);
        } else if (inst.ops[0].width_bytes == 4) {
            float f = 0.0f;
            if (!mem.read(mem_ea(inst.ops[0]), &f, 4)) return ExitReason::MemoryFault;
            b = static_cast<double>(f);
        } else {
            if (!mem.read(mem_ea(inst.ops[0]), &b, 8)) return ExitReason::MemoryFault;
        }
        x87_set_cc(st, a, b);
        if (inst.op == InstOp::Fcomp || inst.op == InstOp::Fucomp) {
            (void)x87_pop(st);
        } else if (inst.op == InstOp::Fcompp || inst.op == InstOp::Fucompp) {
            (void)x87_pop(st);
            (void)x87_pop(st);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fcomi:
    case InstOp::Fcomip:
    case InstOp::Fucomi:
    case InstOp::Fucomip: {
        const double a = x87_read_st(st, 0);
        const double b = x87_read_st(st, inst.ops[1].reg);
        st.rflags &= ~rflags::ARITH_MASK;
        if (std::isnan(a) || std::isnan(b)) {
            st.rflags |= (rflags::ZF | rflags::PF | rflags::CF);
        } else if (a < b) {
            st.rflags |= rflags::CF;
        } else if (a == b) {
            st.rflags |= rflags::ZF;
        }
        if (inst.op == InstOp::Fcomip || inst.op == InstOp::Fucomip) {
            (void)x87_pop(st);
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fcmovcc: {
        if (eval_cc(inst.cc, st.rflags)) {
            x87_write_st(st, 0, x87_read_st(st, inst.ops[1].reg));
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fchs:
        x87_write_st(st, 0, -x87_read_st(st, 0));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fabs:
        x87_write_st(st, 0, std::fabs(x87_read_st(st, 0)));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fsqrt:
        x87_write_st(st, 0, std::sqrt(x87_read_st(st, 0)));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Ftst:
        x87_set_cc(st, x87_read_st(st, 0), 0.0);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fxam: {
        const double v = x87_read_st(st, 0);
        const uint8_t phys = st.fpu_top & 7u;
        const bool empty = ((st.fpu_tw >> (phys * 2u)) & 3u) == 3u;
        st.fpu_sw &= static_cast<uint16_t>(~0x4700u);
        if (std::signbit(v)) st.fpu_sw |= 0x0200u;  // C1 = sign
        if (empty) {
            st.fpu_sw |= 0x4100u;  // C3=1, C0=1
        } else if (std::isnan(v)) {
            st.fpu_sw |= 0x0100u;  // C0=1
        } else if (std::isinf(v)) {
            st.fpu_sw |= 0x0500u;  // C2=1, C0=1
        } else if (v == 0.0) {
            st.fpu_sw |= 0x4000u;  // C3=1
        } else {
            st.fpu_sw |= 0x0400u;  // Normal: C2=1
        }
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fsin:
        x87_write_st(st, 0, std::sin(x87_read_st(st, 0)));
        st.fpu_sw &= static_cast<uint16_t>(~0x0400u);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fcos:
        x87_write_st(st, 0, std::cos(x87_read_st(st, 0)));
        st.fpu_sw &= static_cast<uint16_t>(~0x0400u);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fsincos: {
        const double x = x87_read_st(st, 0);
        x87_write_st(st, 0, std::sin(x));
        x87_push(st, std::cos(x));
        st.fpu_sw &= static_cast<uint16_t>(~0x0400u);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fptan: {
        const double x = x87_read_st(st, 0);
        x87_write_st(st, 0, std::tan(x));
        x87_push(st, 1.0);
        st.fpu_sw &= static_cast<uint16_t>(~0x0400u);
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fpatan: {
        const double x = x87_pop(st);
        const double y = x87_read_st(st, 0);
        x87_write_st(st, 0, std::atan2(y, x));
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::F2xm1:
        x87_write_st(st, 0, std::exp2(x87_read_st(st, 0)) - 1.0);
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Fyl2x: {
        const double x = x87_pop(st);
        const double y = x87_read_st(st, 0);
        x87_write_st(st, 0, y * std::log2(x));
        st.rip = next_rip;
        return ExitReason::None;
    }

    case InstOp::Fscale:
        x87_write_st(st, 0, std::ldexp(x87_read_st(st, 0), static_cast<int>(std::trunc(x87_read_st(st, 1)))));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Frndint:
        x87_write_st(st, 0, std::nearbyint(x87_read_st(st, 0)));
        st.rip = next_rip;
        return ExitReason::None;

    case InstOp::Invalid:
        return ExitReason::DecodeError;
    }
    return ExitReason::Unimplemented;
}

ExitReason Tier0Interpreter::step(CPUState& state, MemoryView& mem, DecodeMode mode) {
    uint8_t buf[15]{};
    size_t len = 0;
    const uint64_t fetch_addr = (mode == DecodeMode::X86_32)
                                    ? (state.g32_base + (state.rip & 0xFFFFFFFFULL))
                                    : state.rip;
    if (!mem.fetch_code(fetch_addr, buf, sizeof(buf), len)) {
        state.exit_reason = ExitReason::MemoryFault;
        return ExitReason::MemoryFault;
    }
    const uint64_t runtime_pc = (mode == DecodeMode::X86_32) ? (state.rip & 0xFFFFFFFFULL) : state.rip;
    auto inst = decode_x86(std::span<const uint8_t>(buf, len), runtime_pc, mode);
    if (!inst) {
        state.exit_reason = ExitReason::DecodeError;
        return ExitReason::DecodeError;
    }
    ExitReason r = execute_one(*inst, state, mem);
    state.exit_reason = r;
    return r;
}

ExitReason Tier0Interpreter::run_until(
    CPUState& state, MemoryView& mem, uint64_t stop_rip, uint64_t max_steps, DecodeMode mode) {
    for (uint64_t i = 0; i < max_steps; ++i) {
        const uint64_t cur_rip = (mode == DecodeMode::X86_32) ? (state.rip & 0xFFFFFFFFULL) : state.rip;
        if (cur_rip == stop_rip) {
            state.exit_reason = ExitReason::Returned;
            return ExitReason::Returned;
        }
        ExitReason r = step(state, mem, mode);
        if (r != ExitReason::None) return r;
    }
    state.exit_reason = ExitReason::StepLimit;
    return ExitReason::StepLimit;
}

}  // namespace openrosetta::core
