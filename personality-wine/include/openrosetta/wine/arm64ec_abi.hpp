#pragma once

// Spec: Microsoft ARM64EC ABI & PE/COFF CHPE v2 Context Specification
// Spec: ADR-001 (G32_BASE & KUSER_SHARED_DATA relocation)
// Spec: ADR-003 & ADR-004 (x18 permanently excluded; TPIDRRO_EL0 TSD safe)

#include "openrosetta/core/cpu_state.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace openrosetta::wine {

inline constexpr uint64_t kWin32KuserSharedDataVA = 0x7FFE0000ULL;
inline constexpr uint64_t kG32BaseDefault = 0x7000000000ULL;
inline constexpr uint64_t kG32WindowBytes = 0x100010000ULL;  // 4 GiB + 64 KiB guard

// Context flags compatible with Windows AMD64 / ARM64EC NT context conventions
inline constexpr uint32_t kContextAmd64Bit = 0x00100000u;
inline constexpr uint32_t kContextControl = kContextAmd64Bit | 0x00000001u;
inline constexpr uint32_t kContextInteger = kContextAmd64Bit | 0x00000002u;
inline constexpr uint32_t kContextSegments = kContextAmd64Bit | 0x00000004u;
inline constexpr uint32_t kContextFloatingPoint = kContextAmd64Bit | 0x00000008u;
inline constexpr uint32_t kContextFull =
    kContextControl | kContextInteger | kContextFloatingPoint;

struct alignas(16) Neon128 {
    uint64_t low = 0;
    int64_t high = 0;
};

// Clean-room layout of CHPE v2 hybrid AMD64/ARM64EC context (`0x4d0` bytes)
// Per Microsoft ARM64EC ABI register mapping:
//   RAX=X8, RCX=X0, RDX=X1, RBX=X27, RSP=Sp, RBP=Fp, RSI=X25, RDI=X26,
//   R8=X2, R9=X3, R10=X4, R11=X5, R12=X19, R13=X20, R14=X21, R15=X22, RIP=Pc,
//   XMM0..15 = V[0..15]
struct alignas(16) ARM64EC_NT_CONTEXT {
    uint64_t P1Home = 0;
    uint64_t P2Home = 0;
    uint64_t P3Home = 0;
    uint64_t P4Home = 0;
    uint64_t P5Home = 0;
    uint64_t P6Home = 0;
    uint32_t ContextFlags = kContextFull;
    uint32_t MxCsrCopy = 0x1F80u;
    uint16_t SegCs = 0x33u;
    uint16_t SegDs = 0x2Bu;
    uint16_t SegEs = 0x2Bu;
    uint16_t SegFs = 0x53u;
    uint16_t SegGs = 0x2Bu;
    uint16_t SegSs = 0x2Bu;
    uint32_t EFlags = 0x202u;
    uint64_t Dr0 = 0;
    uint64_t Dr1 = 0;
    uint64_t Dr2 = 0;
    uint64_t Dr3 = 0;
    uint64_t Dr6 = 0;
    uint64_t Dr7 = 0;
    uint64_t X8 = 0;    // RAX (0x078)
    uint64_t X0 = 0;    // RCX (0x080)
    uint64_t X1 = 0;    // RDX (0x088)
    uint64_t X27 = 0;   // RBX (0x090)
    uint64_t Sp = 0;    // RSP (0x098)
    uint64_t Fp = 0;    // RBP (0x0a0)
    uint64_t X25 = 0;   // RSI (0x0a8)
    uint64_t X26 = 0;   // RDI (0x0b0)
    uint64_t X2 = 0;    // R8  (0x0b8)
    uint64_t X3 = 0;    // R9  (0x0c0)
    uint64_t X4 = 0;    // R10 (0x0c8)
    uint64_t X5 = 0;    // R11 (0x0d0)
    uint64_t X19 = 0;   // R12 (0x0d8)
    uint64_t X20 = 0;   // R13 (0x0e0)
    uint64_t X21 = 0;   // R14 (0x0e8)
    uint64_t X22 = 0;   // R15 (0x0f0)
    uint64_t Pc = 0;    // RIP (0x0f8)
    uint16_t ControlWord = 0x027Fu;
    uint16_t StatusWord = 0;
    uint8_t TagWord = 0;
    uint8_t Reserved1 = 0;
    uint16_t ErrorOpcode = 0;
    uint32_t ErrorOffset = 0;
    uint16_t ErrorSelector = 0;
    uint16_t Reserved2 = 0;
    uint32_t DataOffset = 0;
    uint16_t DataSelector = 0;
    uint16_t Reserved3 = 0;
    uint32_t MxCsr = 0x1F80u;
    uint32_t MxCsrMask = 0xFFFFu;
    struct {
        uint64_t low_word = 0;
        uint16_t top2_bytes = 0;
        uint16_t res1 = 0;
        uint32_t res2 = 0;
    } FloatSlots[8]{};  // 0x120..0x19f
    Neon128 V[16]{};    // 0x1a0..0x29f (XMM0..15)
    uint8_t XSaveReserved4[96]{};  // 0x2a0..0x2ff
    Neon128 VectorRegister[26]{};  // 0x300..0x49f
    uint64_t VectorControl = 0;
    uint64_t DebugControl = 0;
    uint64_t LastBranchToRip = 0;
    uint64_t LastBranchFromRip = 0;
    uint64_t LastExceptionToRip = 0;
    uint64_t LastExceptionFromRip = 0;
};

static_assert(offsetof(ARM64EC_NT_CONTEXT, X8) == 0x078);
static_assert(offsetof(ARM64EC_NT_CONTEXT, Pc) == 0x0F8);
static_assert(offsetof(ARM64EC_NT_CONTEXT, V) == 0x1A0);
static_assert(sizeof(ARM64EC_NT_CONTEXT) == 0x4D0);

struct CHPE_V2_CPU_AREA_INFO {
    uint8_t InSimulation = 0;
    uint8_t InSyscallCallback = 0;
    uint8_t Reserved[6]{};
    uint64_t EmulatorStackBase = 0;
    uint64_t EmulatorStackLimit = 0;
    ARM64EC_NT_CONTEXT* ContextAmd64 = nullptr;
    uint32_t* SuspendDoorbell = nullptr;
    uint64_t LoadingModuleModflag = 0;
    void* EmulatorData[4]{};
    uint64_t EmulatorDataInline = 0;
};

static_assert(offsetof(CHPE_V2_CPU_AREA_INFO, ContextAmd64) == 0x018);

// Clean-room subset of KUSER_SHARED_DATA fields accessed by x86/x86_64 Windows user-mode DLLs
struct alignas(16) KUserSharedDataPage {
    uint32_t TickCountLowDeprecated = 0;
    uint32_t TickCountMultiplier = 0x0FA00000u;  // 15.625 ms scale
    struct {
        uint32_t LowPart;
        int32_t High1Time;
        int32_t High2Time;
    } InterruptTime{0, 0, 0};
    struct {
        uint32_t LowPart;
        int32_t High1Time;
        int32_t High2Time;
    } SystemTime{0, 0, 0};
    uint8_t Padding0[0x308 - 32]{};
    uint32_t SystemCall = 0;  // 0x308: bit 0 selects syscall vs int 2e
    uint8_t Padding1[0x320 - 0x30C]{};
    struct {
        uint32_t LowPart;
        int32_t High1Time;
        int32_t High2Time;
    } TickCount{0, 0, 0};     // 0x320
    uint8_t Padding2[4096 - 0x32C]{};
};

static_assert(offsetof(KUserSharedDataPage, SystemCall) == 0x308);
static_assert(offsetof(KUserSharedDataPage, TickCount) == 0x320);
static_assert(sizeof(KUserSharedDataPage) == 4096);

inline void arm64ec_context_to_cpu_state(const ARM64EC_NT_CONTEXT& ctx, core::CPUState& st) {
    using core::X86Reg;
    st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = ctx.X8;
    st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = ctx.X0;
    st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = ctx.X1;
    st.gpr[static_cast<uint8_t>(X86Reg::RBX)] = ctx.X27;
    st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = ctx.Sp;
    st.gpr[static_cast<uint8_t>(X86Reg::RBP)] = ctx.Fp;
    st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = ctx.X25;
    st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = ctx.X26;
    st.gpr[static_cast<uint8_t>(X86Reg::R8)] = ctx.X2;
    st.gpr[static_cast<uint8_t>(X86Reg::R9)] = ctx.X3;
    st.gpr[static_cast<uint8_t>(X86Reg::R10)] = ctx.X4;
    st.gpr[static_cast<uint8_t>(X86Reg::R11)] = ctx.X5;
    st.gpr[static_cast<uint8_t>(X86Reg::R12)] = ctx.X19;
    st.gpr[static_cast<uint8_t>(X86Reg::R13)] = ctx.X20;
    st.gpr[static_cast<uint8_t>(X86Reg::R14)] = ctx.X21;
    st.gpr[static_cast<uint8_t>(X86Reg::R15)] = ctx.X22;
    st.rip = ctx.Pc;
    st.rflags = (static_cast<uint64_t>(ctx.EFlags) & ~core::rflags::RESERVED1) | core::rflags::RESERVED1;
    st.mxcsr = ctx.MxCsr;
    for (size_t i = 0; i < 16; ++i) {
        std::memcpy(st.ymm[i], &ctx.V[i], 16);
    }
}

inline void cpu_state_to_arm64ec_context(const core::CPUState& st, ARM64EC_NT_CONTEXT& ctx) {
    using core::X86Reg;
    ctx.X8 = st.gpr[static_cast<uint8_t>(X86Reg::RAX)];
    ctx.X0 = st.gpr[static_cast<uint8_t>(X86Reg::RCX)];
    ctx.X1 = st.gpr[static_cast<uint8_t>(X86Reg::RDX)];
    ctx.X27 = st.gpr[static_cast<uint8_t>(X86Reg::RBX)];
    ctx.Sp = st.gpr[static_cast<uint8_t>(X86Reg::RSP)];
    ctx.Fp = st.gpr[static_cast<uint8_t>(X86Reg::RBP)];
    ctx.X25 = st.gpr[static_cast<uint8_t>(X86Reg::RSI)];
    ctx.X26 = st.gpr[static_cast<uint8_t>(X86Reg::RDI)];
    ctx.X2 = st.gpr[static_cast<uint8_t>(X86Reg::R8)];
    ctx.X3 = st.gpr[static_cast<uint8_t>(X86Reg::R9)];
    ctx.X4 = st.gpr[static_cast<uint8_t>(X86Reg::R10)];
    ctx.X5 = st.gpr[static_cast<uint8_t>(X86Reg::R11)];
    ctx.X19 = st.gpr[static_cast<uint8_t>(X86Reg::R12)];
    ctx.X20 = st.gpr[static_cast<uint8_t>(X86Reg::R13)];
    ctx.X21 = st.gpr[static_cast<uint8_t>(X86Reg::R14)];
    ctx.X22 = st.gpr[static_cast<uint8_t>(X86Reg::R15)];
    ctx.Pc = st.rip;
    ctx.EFlags = static_cast<uint32_t>(st.rflags);
    ctx.MxCsr = st.mxcsr;
    ctx.MxCsrCopy = st.mxcsr;
    for (size_t i = 0; i < 16; ++i) {
        std::memcpy(&ctx.V[i], st.ymm[i], 16);
    }
}

// Win32 / NTSTATUS exception codes
inline constexpr uint32_t kStatusGuardPageViolation = 0x80000001u;
inline constexpr uint32_t kStatusBreakpoint = 0x80000003u;
inline constexpr uint32_t kStatusSingleStep = 0x80000004u;
inline constexpr uint32_t kStatusAccessViolation = 0xC0000005u;
inline constexpr uint32_t kStatusIllegalInstruction = 0xC000001Du;
inline constexpr uint32_t kStatusIntegerDivideByZero = 0xC0000094u;
inline constexpr uint32_t kStatusStackOverflow = 0xC00000FDu;

// Clean-room Win64 EXCEPTION_RECORD layout (0x98 bytes)
struct alignas(8) WIN64_EXCEPTION_RECORD {
    uint32_t ExceptionCode = 0;
    uint32_t ExceptionFlags = 0;
    uint64_t ExceptionRecord = 0;
    uint64_t ExceptionAddress = 0;
    uint32_t NumberParameters = 0;
    uint32_t Reserved = 0;
    uint64_t ExceptionInformation[15]{};
};

static_assert(offsetof(WIN64_EXCEPTION_RECORD, ExceptionAddress) == 0x10);
static_assert(offsetof(WIN64_EXCEPTION_RECORD, ExceptionInformation) == 0x20);
static_assert(sizeof(WIN64_EXCEPTION_RECORD) == 0x98);

// Clean-room ARM64 NT CONTEXT subset matching Windows ARM64 SEH exception context
struct alignas(16) ARM64_NT_CONTEXT {
    uint32_t ContextFlags = 0;
    uint32_t Cpsr = 0;
    uint64_t X[31]{};  // X0..X28, Fp(29), Lr(30)
    uint64_t Sp = 0;
    uint64_t Pc = 0;
    Neon128 V[32]{};
    uint32_t Fpcr = 0;
    uint32_t Fpsr = 0;
    uint32_t Bcr[8]{};
    uint64_t Bvr[8]{};
    uint32_t Wcr[2]{};
    uint64_t Wvr[2]{};
};

// Standard Windows 32-bit x86 (I386) CONTEXT layout (`0x2cc` bytes) for WoW64 xtajit.dll
inline constexpr uint32_t kContextI386Bit = 0x00010000u;
inline constexpr uint32_t kContextI386Full = kContextI386Bit | 0x00000007u | 0x00000020u;

struct alignas(4) I386_WOW64_CONTEXT {
    uint32_t ContextFlags = kContextI386Full;
    uint32_t Dr0 = 0;
    uint32_t Dr1 = 0;
    uint32_t Dr2 = 0;
    uint32_t Dr3 = 0;
    uint32_t Dr6 = 0;
    uint32_t Dr7 = 0;
    struct {
        uint32_t ControlWord = 0x027Fu;
        uint32_t StatusWord = 0;
        uint32_t TagWord = 0xFFFFu;
        uint32_t ErrorOffset = 0;
        uint32_t ErrorSelector = 0;
        uint32_t DataOffset = 0;
        uint32_t DataSelector = 0;
        uint8_t RegisterArea[80]{};
        uint32_t Cr0NpxState = 0;
    } FloatSave{};
    uint32_t SegGs = 0x2Bu;
    uint32_t SegFs = 0x53u;
    uint32_t SegEs = 0x2Bu;
    uint32_t SegDs = 0x2Bu;
    uint32_t Edi = 0;
    uint32_t Esi = 0;
    uint32_t Ebx = 0;
    uint32_t Edx = 0;
    uint32_t Ecx = 0;
    uint32_t Eax = 0;
    uint32_t Ebp = 0;
    uint32_t Eip = 0;
    uint32_t SegCs = 0x23u;
    uint32_t EFlags = 0x202u;
    uint32_t Esp = 0;
    uint32_t SegSs = 0x2Bu;
    uint8_t ExtendedRegisters[512]{};
};

static_assert(offsetof(I386_WOW64_CONTEXT, Edi) == 0x9Cu);
static_assert(offsetof(I386_WOW64_CONTEXT, Eax) == 0xB0u);
static_assert(offsetof(I386_WOW64_CONTEXT, Ebp) == 0xB4u);
static_assert(offsetof(I386_WOW64_CONTEXT, Eip) == 0xB8u);
static_assert(offsetof(I386_WOW64_CONTEXT, EFlags) == 0xC0u);
static_assert(offsetof(I386_WOW64_CONTEXT, Esp) == 0xC4u);
static_assert(offsetof(I386_WOW64_CONTEXT, ExtendedRegisters) == 0xCCu);
static_assert(sizeof(I386_WOW64_CONTEXT) == 0x2CCu);

inline void i386_context_to_cpu_state(const I386_WOW64_CONTEXT& ctx, uint64_t g32_base, core::CPUState& st) {
    using core::X86Reg;
    st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = ctx.Eax;
    st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = ctx.Ecx;
    st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = ctx.Edx;
    st.gpr[static_cast<uint8_t>(X86Reg::RBX)] = ctx.Ebx;
    st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = ctx.Esp;
    st.gpr[static_cast<uint8_t>(X86Reg::RBP)] = ctx.Ebp;
    st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = ctx.Esi;
    st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = ctx.Edi;
    st.rip = ctx.Eip;
    st.rflags = (static_cast<uint64_t>(ctx.EFlags) & ~core::rflags::RESERVED1) | core::rflags::RESERVED1;
    st.g32_base = g32_base;
    for (size_t i = 0; i < 8u; ++i) {
        std::memcpy(st.ymm[i], ctx.ExtendedRegisters + 160u + i * 16u, 16u);
    }
}

inline void cpu_state_to_i386_context(const core::CPUState& st, I386_WOW64_CONTEXT& ctx) {
    using core::X86Reg;
    ctx.Eax = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
    ctx.Ecx = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RCX)]);
    ctx.Edx = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RDX)]);
    ctx.Ebx = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RBX)]);
    ctx.Esp = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RSP)]);
    ctx.Ebp = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RBP)]);
    ctx.Esi = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RSI)]);
    ctx.Edi = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RDI)]);
    ctx.Eip = static_cast<uint32_t>(st.rip);
    ctx.EFlags = static_cast<uint32_t>(st.rflags);
    for (size_t i = 0; i < 8u; ++i) {
        std::memcpy(ctx.ExtendedRegisters + 160u + i * 16u, st.ymm[i], 16u);
    }
}

}  // namespace openrosetta::wine
