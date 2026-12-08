#pragma once

// Spec: Intel 64 and IA-32 Architectures SDM Vol. 2A §2.1 (Instruction Format & Prefixes)
// Spec: Intel 64 and IA-32 Architectures SDM Vol. 2A/2B (Instruction Set Reference A-Z)
// Spec: AMD64 Architecture Programmer's Manual Vol. 3 (General-Purpose & System Instructions)

#include "openrosetta/core/cpu_state.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace openrosetta::core {

enum class InstOp : uint16_t {
    Invalid = 0,
    // Data movement
    Mov,
    Movzx,
    Movsx,
    Movsxd,
    Lea,
    Xchg,
    Push,
    Pop,
    Cmovcc,
    Setcc,
    CbwCwdeCdqe,
    CwdCdqCqo,
    // Arithmetic & logic
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Test,
    Not,
    Neg,
    Inc,
    Dec,
    Mul,
    Imul,
    Div,
    Idiv,
    // Shifts & rotates
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    // Bit manipulation
    Bswap,
    Bsf,
    Bsr,
    Tzcnt,
    Lzcnt,
    Popcnt,
    Bt,
    Bts,
    Btr,
    Btc,
    // Atomic RMW
    Cmpxchg,
    Xadd,
    // Control flow, stack, string, & system
    Jmp,
    Jcc,
    Call,
    Ret,
    Leave,
    Cld,
    Std,
    Movs,
    Stos,
    Nop,
    Syscall,
    Int3,
    Ud2,
    Mfence,
    Lfence,
    Sfence,
    Pause,
    // Baseline SSE / SSE2
    Movaps,
    Movups,
    Movapd,
    Movupd,
    Movdqa,
    Movdqu,
    Movss,
    MovsdScalar,
    Addps,
    Addpd,
    Addss,
    Addsd,
    Subps,
    Subpd,
    Subss,
    Subsd,
    Mulps,
    Mulpd,
    Mulss,
    Mulsd,
    Divps,
    Divpd,
    Divss,
    Divsd,
    Xorps,
    Xorpd,
    Andps,
    Andpd,
    Orps,
    Orpd,
    Pxor,
    Comiss,
    Comisd,
    Ucomiss,
    Ucomisd,
    Cvtsi2ss,
    Cvtsi2sd,
    Cvttss2si,
    Cvttsd2si,
    Cvtss2sd,
    Cvtsd2ss,
    MovdToXmm,
    MovdFromXmm,
    MovqToXmm,
    MovqFromXmm,
    Movddup,
    Paddq,
    Psubq,
    Pcmpeqd,
    Punpckldq,
    Unpcklpd,
    Unpckhpd,
    Psllq,
    Psrlq,
    Pextrq,
    Pblendw,
    Paddd,
    Pshufd,
    Pand,
    Pandn,
    Por,
    Paddb,
    Pmaxub,
    Pcmpeqb,
    Punpcklbw,
    Punpcklwd,
    Pshuflw,
    Shufps,
    Movmskps,
    Unpcklps,
    Movlhps,
    Packuswb,
    Punpckhbw,
    Pshufhw,
    Punpcklqdq,
    Punpckhqdq,
    Packssdw,
    Packsswb,
    Psllw,
    Psrlw,
    Psraw,
    Pslld,
    Psrld,
    Psrad,
    Pmovmskb,
    Cpuid,
    Rdtsc,
    Xgetbv,
    // SSSE3 / SSE4.1 / SSE4.2
    Pshufb,
    Pmulld,
    Ptest,
    Pcmpeqq,
    Pminsd,
    Pmaxsd,
    Pminud,
    Pmaxud,
    Pmovsxbd,
    Pmovsxwd,
    Pmovzxbd,
    Pmovzxwd,
    Crc32,
    Palignr,
    Roundps,
    Roundpd,
    Roundss,
    Roundsd,
    Pextrb,
    Pextrw,
    Pextrd,
    Pinsrb,
    Pinsrd,
    Pinsrq,
    Insertps,
    // VEX AVX / AVX2
    Vzeroupper,
    Vzeroall,
    Vmovaps,
    Vmovups,
    Vmovapd,
    Vmovupd,
    Vmovdqa,
    Vmovdqu,
    Vmovss,
    Vmovsd,
    Vmovd,
    Vmovq,
    Vbroadcastss,
    Vbroadcastsd,
    Vpbroadcastb,
    Vpbroadcastd,
    Vpbroadcastq,
    Vaddps,
    Vaddpd,
    Vaddss,
    Vaddsd,
    Vsubps,
    Vsubpd,
    Vsubss,
    Vsubsd,
    Vmulps,
    Vmulpd,
    Vmulss,
    Vmulsd,
    Vdivps,
    Vdivpd,
    Vdivss,
    Vdivsd,
    Vsqrtps,
    Vsqrtpd,
    Vsqrtss,
    Vsqrtsd,
    Vminps,
    Vminpd,
    Vmaxps,
    Vmaxpd,
    Vxorps,
    Vxorpd,
    Vandps,
    Vandpd,
    Vandnps,
    Vandnpd,
    Vorps,
    Vorpd,
    Vshufps,
    Vperm2f128,
    Vperm2i128,
    Vinsertf128,
    Vpermd,
    Vpermq,
    Vpxor,
    Vpand,
    Vpandn,
    Vpor,
    Vpaddb,
    Vpaddw,
    Vpaddd,
    Vpaddq,
    Vpsubb,
    Vpsubw,
    Vpsubd,
    Vpsubq,
    Vpmulld,
    Vpcmpeqb,
    Vpcmpeqw,
    Vpcmpeqd,
    Vpcmpeqq,
    Vpcmpgtd,
    Vpmovmskb,
    Vpshufb,
    Vpshufd,
    Vpunpcklbw,
    Vpunpcklwd,
    Vpunpckldq,
    Vpunpcklqdq,
    Vpunpckhbw,
    Vpunpckhwd,
    Vpunpckhdq,
    Vpunpckhqdq,
    Vpslld,
    Vpsllq,
    Vpsrld,
    Vpsrlq,
    Vpsrad,
    Vptest,
    Vcvtsi2ss,
    Vcvtsi2sd,
    Vcvttss2si,
    Vcvttsd2si,
    Vcvtss2sd,
    Vcvtsd2ss,
    Vcvtdq2pd,
    Vucomiss,
    Vucomisd,
    // FMA3
    Vfmadd132ps,
    Vfmadd213ps,
    Vfmadd231ps,
    Vfmadd132pd,
    Vfmadd213pd,
    Vfmadd231pd,
    Vfmadd132ss,
    Vfmadd213ss,
    Vfmadd231ss,
    Vfmadd132sd,
    Vfmadd213sd,
    Vfmadd231sd,
    Vfmsub132ps,
    Vfmsub213ps,
    Vfmsub231ps,
    Vfmsub132pd,
    Vfmsub213pd,
    Vfmsub231pd,
    Vfmsub213ss,
    Vfmsub213sd,
    Vfnmadd132ps,
    Vfnmadd213ps,
    Vfnmadd231ps,
    Vfnmadd132pd,
    Vfnmadd213pd,
    Vfnmadd231pd,
    Vfnmsub132ps,
    Vfnmsub213ps,
    Vfnmsub231ps,
    Vfnmsub132pd,
    Vfnmsub213pd,
    Vfnmsub231pd,
    // BMI1 / BMI2
    Andn,
    Blsi,
    Blsmsk,
    Blsr,
    Shlx,
    Sarx,
    Shrx,
    Rorx,
    Mulx,
};

enum class CondCode : uint8_t {
    O = 0x0,
    NO = 0x1,
    B = 0x2,
    AE = 0x3,
    E = 0x4,
    NE = 0x5,
    BE = 0x6,
    A = 0x7,
    S = 0x8,
    NS = 0x9,
    P = 0xA,
    NP = 0xB,
    L = 0xC,
    GE = 0xD,
    LE = 0xE,
    G = 0xF,
};

enum class OperandKind : uint8_t {
    None = 0,
    Reg,
    Xmm,
    Mem,
    Imm,
};

enum class SegOverride : uint8_t {
    None = 0,
    FS,
    GS,
};

struct MemOperand {
    X86Reg base = X86Reg::NONE;
    X86Reg index = X86Reg::NONE;
    uint8_t scale = 1;
    int64_t disp = 0;
    bool rip_relative = false;
    uint8_t addr_size = 8;
    SegOverride seg = SegOverride::None;
};

struct Operand {
    OperandKind kind = OperandKind::None;
    uint8_t width_bytes = 0;  // 1, 2, 4, 8, 16, or 32
    uint8_t reg = 0;          // X86Reg or XMM index (0..15)
    bool high_byte = false;   // AH/CH/DH/BH when width_bytes == 1 and REX absent
    MemOperand mem{};
    int64_t imm = 0;
};

struct DecodedInst {
    InstOp op = InstOp::Invalid;
    uint64_t address = 0;
    uint8_t length = 0;
    uint8_t op_size = 4;      // Effective operand size in bytes (1, 2, 4, 8, 16, 32)
    bool has_lock = false;
    bool has_rex = false;
    bool has_vex = false;
    uint8_t vex_l = 0;        // 0 = 128-bit XMM, 1 = 256-bit YMM
    bool has_66 = false;
    bool has_f2 = false;
    bool has_f3 = false;
    CondCode cc = CondCode::O;
    uint8_t op_count = 0;
    Operand ops[4]{};
};

// Decodes a single x86_64 instruction in 64-bit mode from bytes starting at runtime_addr.
std::optional<DecodedInst> decode_x86_64(std::span<const uint8_t> bytes, uint64_t runtime_addr);

// Returns bitmask of RFLAGS bits architecturally defined after executing inst.
// Architecturally undefined flag bits (e.g., AF after MUL/IMUL/shifts) are excluded.
uint64_t defined_rflags_mask(const DecodedInst& inst);

// Human-readable instruction mnemonic for diagnostics.
std::string_view op_name(InstOp op);

}  // namespace openrosetta::core
