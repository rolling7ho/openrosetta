#pragma once

// Spec: Intel 64 and IA-32 Architectures SDM Vol. 1 §3.4 (GPRs, EFLAGS/RFLAGS, RIP)
// Spec: Intel 64 and IA-32 Architectures SDM Vol. 1 §10.2 / §14.1 (XMM/YMM, MXCSR)
// Spec: ADR-001 (G32_BASE, KUSER_SHARED_DATA, commpage backing pointers)
// Spec: ADR-003 (x18 permanently banned; x28 pinned to CPUState*)

#include <cstddef>
#include <cstdint>

namespace openrosetta::core {

enum class X86Reg : uint8_t {
    RAX = 0,
    RCX = 1,
    RDX = 2,
    RBX = 3,
    RSP = 4,
    RBP = 5,
    RSI = 6,
    RDI = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
    NONE = 255
};

namespace rflags {
inline constexpr uint64_t CF = 1ULL << 0;
inline constexpr uint64_t RESERVED1 = 1ULL << 1;
inline constexpr uint64_t PF = 1ULL << 2;
inline constexpr uint64_t AF = 1ULL << 4;
inline constexpr uint64_t ZF = 1ULL << 6;
inline constexpr uint64_t SF = 1ULL << 7;
inline constexpr uint64_t TF = 1ULL << 8;
inline constexpr uint64_t IF = 1ULL << 9;
inline constexpr uint64_t DF = 1ULL << 10;
inline constexpr uint64_t OF = 1ULL << 11;
inline constexpr uint64_t ARITH_MASK = CF | PF | AF | ZF | SF | OF;
}  // namespace rflags

enum class ExitReason : uint32_t {
    None = 0,
    Returned = 1,
    Syscall = 2,
    Int3 = 3,
    Ud2 = 4,
    DecodeError = 5,
    MemoryFault = 6,
    StepLimit = 7,
    Unimplemented = 8
};

struct alignas(64) CPUState {
    uint64_t gpr[16]{};
    uint64_t rip = 0;
    uint64_t rflags = rflags::RESERVED1 | rflags::IF;
    alignas(16) uint8_t ymm[16][32]{};
    uint64_t fs_base = 0;
    uint64_t gs_base = 0;
    uint64_t g32_base = 0;
    uint64_t host_kuser_shared_data = 0;
    uint64_t host_commpage = 0;
    uint32_t mxcsr = 0x1F80u;
    ExitReason exit_reason = ExitReason::None;
    uint64_t exit_aux = 0;
    // Phase 2B: x87 FPU / MMX state (appended after exit_aux to preserve all existing offsets).
    // x87 ST(i) maps to fpu_regs[(fpu_top + i) & 7] holding IEEE-754 double bits; MM0..7 alias fpu_regs[0..7].
    alignas(16) uint64_t fpu_regs[8]{};
    uint16_t fpu_cw = 0x037Fu;
    uint16_t fpu_sw = 0;
    uint16_t fpu_tw = 0xFFFFu;
    uint8_t fpu_top = 0;
};

// Fixed struct offsets shared with core/src/jit_trampoline_arm64.S and tier1_compiler.cpp
inline constexpr size_t kOffsetGpr = 0;
inline constexpr size_t kOffsetRip = 128;
inline constexpr size_t kOffsetRflags = 136;
inline constexpr size_t kOffsetYmm = 144;
inline constexpr size_t kOffsetFsBase = 656;
inline constexpr size_t kOffsetGsBase = 664;
inline constexpr size_t kOffsetG32Base = 672;
inline constexpr size_t kOffsetHostKuser = 680;
inline constexpr size_t kOffsetHostCommpage = 688;
inline constexpr size_t kOffsetMxcsr = 696;
inline constexpr size_t kOffsetExitReason = 700;
inline constexpr size_t kOffsetExitAux = 704;
inline constexpr size_t kOffsetFpuRegs = 720;
inline constexpr size_t kOffsetFpuCw = 784;
inline constexpr size_t kOffsetFpuSw = 786;
inline constexpr size_t kOffsetFpuTw = 788;
inline constexpr size_t kOffsetFpuTop = 790;

static_assert(offsetof(CPUState, gpr) == kOffsetGpr);
static_assert(offsetof(CPUState, rip) == kOffsetRip);
static_assert(offsetof(CPUState, rflags) == kOffsetRflags);
static_assert(offsetof(CPUState, ymm) == kOffsetYmm);
static_assert(offsetof(CPUState, fs_base) == kOffsetFsBase);
static_assert(offsetof(CPUState, gs_base) == kOffsetGsBase);
static_assert(offsetof(CPUState, g32_base) == kOffsetG32Base);
static_assert(offsetof(CPUState, host_kuser_shared_data) == kOffsetHostKuser);
static_assert(offsetof(CPUState, host_commpage) == kOffsetHostCommpage);
static_assert(offsetof(CPUState, mxcsr) == kOffsetMxcsr);
static_assert(offsetof(CPUState, exit_reason) == kOffsetExitReason);
static_assert(offsetof(CPUState, exit_aux) == kOffsetExitAux);
static_assert(offsetof(CPUState, fpu_regs) == kOffsetFpuRegs);
static_assert(offsetof(CPUState, fpu_cw) == kOffsetFpuCw);
static_assert(offsetof(CPUState, fpu_sw) == kOffsetFpuSw);
static_assert(offsetof(CPUState, fpu_tw) == kOffsetFpuTw);
static_assert(offsetof(CPUState, fpu_top) == kOffsetFpuTop);

}  // namespace openrosetta::core
