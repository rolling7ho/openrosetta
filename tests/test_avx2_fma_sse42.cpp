// Spec: Intel 64 SDM Vol. 2 (AVX, AVX2, FMA3, BMI1, BMI2, XGETBV, CPUID)
// Spec: ADR-003 (Native NEON Lowering & Upper-128b VEX Zeroing Invariant)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <vector>

using namespace openrosetta::core;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

struct ExecResult {
    CPUState state{};
    std::vector<uint8_t> mem;
    uint32_t fallbacks = 0;
};

size_t count_insts_in_range(uint64_t rip, uint64_t end_rip) {
    size_t n = 0;
    for (uint64_t p = rip; p < end_rip;) {
        auto di = decode_x86_64(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(p), static_cast<size_t>(end_rip - p)), p);
        if (!di || di->length == 0) break;
        ++n;
        p += di->length;
    }
    return n > 0 ? n : 1u;
}

ExecResult run_on_tier1(JitArena& arena, const CPUState& init_state,
                        uint64_t entry_rip, uint64_t end_rip) {
    Tier1Compiler comp(arena);
    DirectHostMemoryView mem_view;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;
    ecfg.elide_local_stack = true;
    CompiledUnit unit{};
    CHECK(comp.compile_region(entry_rip, mem_view, ecfg, unit, count_insts_in_range(entry_rip, end_rip)));

    ExecResult out{};
    out.state = init_state;
    out.state.rip = entry_rip;
    while (out.state.rip != end_rip) {
        out.state.exit_reason = ExitReason::None;
        Tier1Compiler::execute(out.state, unit);
        if (out.state.exit_reason == ExitReason::Unimplemented) {
            ++out.fallbacks;
            CHECK(Tier0Interpreter::step(out.state, mem_view) == ExitReason::None);
        } else {
            CHECK(out.state.exit_reason == ExitReason::Returned || out.state.exit_reason == ExitReason::None);
            if (out.state.exit_reason == ExitReason::Returned) break;
        }
    }
    return out;
}

ExecResult run_on_tier2(JitArena& arena, const CPUState& init_state,
                        uint64_t entry_rip, uint64_t end_rip, bool allow_ret_stop = false) {
    Tier2Compiler comp(arena);
    DirectHostMemoryView mem_view;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;
    ecfg.elide_local_stack = true;

    ExecResult out{};
    out.state = init_state;
    out.state.rip = entry_rip;
    CompiledUnit cached_unit{};
    uint32_t steps = 0;
    while (out.state.rip != end_rip) {
        CHECK(steps++ < 2048u);
        if (cached_unit.entry_code == nullptr || out.state.rip != cached_unit.start_rip) {
            if (arena.used() > arena.capacity() - 16384u) arena.reset();
            const size_t limit = allow_ret_stop ? 256u : count_insts_in_range(out.state.rip, end_rip);
            Tier2CodeArtifact art{};
            CHECK(comp.compile_region_relocatable(out.state.rip, 0, 0, mem_view, ecfg, art, limit));
            void* code = arena.publish_code(art.words.data(), art.words.size());
            CHECK(code != nullptr);
            cached_unit = CompiledUnit{code, out.state.rip, art.guest_end_offset,
                                       art.words.size() * 4u, art.stats, art.pc_map};
        }
        out.state.exit_reason = ExitReason::None;
        Tier2Compiler::execute(out.state, cached_unit);
        if (out.state.exit_reason == ExitReason::Unimplemented) {
            ++out.fallbacks;
            CHECK(Tier0Interpreter::step(out.state, mem_view) == ExitReason::None);
        } else if (out.state.exit_reason == ExitReason::Returned) {
            if (allow_ret_stop || out.state.rip == end_rip) break;
        } else {
            CHECK(out.state.exit_reason == ExitReason::None);
        }
    }
    return out;
}

CPUState dirty_ymm_state(uint64_t rdi_ptr, uint64_t rsi_ptr, uint64_t rdx_ptr) {
    CPUState s{};
    s.gpr[static_cast<uint8_t>(X86Reg::RDI)] = rdi_ptr;
    s.gpr[static_cast<uint8_t>(X86Reg::RSI)] = rsi_ptr;
    s.gpr[static_cast<uint8_t>(X86Reg::RDX)] = rdx_ptr;
    s.gpr[static_cast<uint8_t>(X86Reg::RCX)] = 5u;
    s.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 0x123456789ABCDEF0ULL;
    s.gpr[static_cast<uint8_t>(X86Reg::RBX)] = 0x00FF00FF11223344ULL;
    for (int r = 0; r < 16; ++r) {
        float vals[8];
        for (int k = 0; k < 8; ++k) {
            vals[k] = static_cast<float>(r * 8 + k + 1) * 0.5f;
        }
        std::memcpy(s.ymm[r], vals, 32);
    }
    return s;
}

void verify_vex_seq(JitArena& arena, const char* label, std::initializer_list<uint8_t> code_bytes,
                    const float* mem_a, const float* mem_b, bool expect_zero_fallback,
                    bool check_ymm0_hi_zero = false) {
    alignas(32) float buf_a[16]{};
    alignas(32) float buf_b[16]{};
    alignas(32) float buf_out_t0[16]{};
    alignas(32) float buf_out_t1[16]{};
    alignas(32) float buf_out_t2[16]{};
    std::memcpy(buf_a, mem_a, sizeof(float) * 8);
    std::memcpy(buf_b, mem_b, sizeof(float) * 8);

    std::vector<uint8_t> code(code_bytes);
    const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
    const uint64_t end_rip = entry + code.size();

    auto d = decode_x86_64(code, entry);
    CHECK(d.has_value());

    CPUState s0_init = dirty_ymm_state(reinterpret_cast<uint64_t>(buf_a),
                                       reinterpret_cast<uint64_t>(buf_b),
                                       reinterpret_cast<uint64_t>(buf_out_t0));
    CPUState s0 = s0_init;
    s0.rip = entry;
    DirectHostMemoryView mv;
    CHECK(Tier0Interpreter::run_until(s0, mv, end_rip, 64) == ExitReason::Returned);

    CPUState s1_init = dirty_ymm_state(reinterpret_cast<uint64_t>(buf_a),
                                       reinterpret_cast<uint64_t>(buf_b),
                                       reinterpret_cast<uint64_t>(buf_out_t1));
    ExecResult r1 = run_on_tier1(arena, s1_init, entry, end_rip);

    CPUState s2_init = dirty_ymm_state(reinterpret_cast<uint64_t>(buf_a),
                                       reinterpret_cast<uint64_t>(buf_b),
                                       reinterpret_cast<uint64_t>(buf_out_t2));
    ExecResult r2 = run_on_tier2(arena, s2_init, entry, end_rip);

    if (expect_zero_fallback) {
        if (r1.fallbacks != 0 || r2.fallbacks != 0) {
            std::fprintf(stderr, "%s had unexpected fallback t1=%u t2=%u\n", label, r1.fallbacks, r2.fallbacks);
            CHECK(false);
        }
    }
    if (std::memcmp(s0.ymm, r1.state.ymm, sizeof(s0.ymm)) != 0 ||
        std::memcmp(s0.ymm, r2.state.ymm, sizeof(s0.ymm)) != 0) {
        std::fprintf(stderr, "%s YMM mismatch between Tier0/Tier1/Tier2\n", label);
        CHECK(false);
    }
    if (std::memcmp(buf_out_t0, buf_out_t1, sizeof(buf_out_t0)) != 0 ||
        std::memcmp(buf_out_t0, buf_out_t2, sizeof(buf_out_t0)) != 0) {
        std::fprintf(stderr, "%s MEM mismatch between Tier0/Tier1/Tier2\n", label);
        CHECK(false);
    }
    CHECK(s0.gpr[0] == r1.state.gpr[0] && s0.gpr[0] == r2.state.gpr[0]);
    if (check_ymm0_hi_zero) {
        uint8_t zeros[16]{};
        CHECK(std::memcmp(s0.ymm[0] + 16, zeros, 16) == 0);
        CHECK(std::memcmp(r1.state.ymm[0] + 16, zeros, 16) == 0);
        CHECK(std::memcmp(r2.state.ymm[0] + 16, zeros, 16) == 0);
    }
}

void test_cpuid_xgetbv_and_bmi() {
    JitArena arena(2u * 1024u * 1024u);
    DirectHostMemoryView mv;

    // CPUID leaf 1 & leaf 7 + XGETBV(0)
    // xor eax, eax; cpuid -> eax >= 7
    {
        std::vector<uint8_t> code = {0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2};  // mov eax,1; cpuid
        CPUState s{};
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 10) == ExitReason::Returned);
        CHECK((s.gpr[1] & (1u << 28)) != 0);  // AVX (ECX)
        CHECK((s.gpr[1] & (1u << 27)) != 0);  // OSXSAVE (ECX)
        CHECK((s.gpr[1] & (1u << 12)) != 0);  // FMA (ECX)
        CHECK((s.gpr[1] & (1u << 20)) != 0);  // SSE4.2 (ECX)
    }
    {
        std::vector<uint8_t> code = {0xB8, 0x07, 0x00, 0x00, 0x00, 0x31, 0xC9, 0x0F, 0xA2};  // mov eax,7; xor ecx,ecx; cpuid
        CPUState s{};
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 10) == ExitReason::Returned);
        CHECK((s.gpr[3] & (1u << 5)) != 0);  // AVX2
        CHECK((s.gpr[3] & (1u << 3)) != 0);  // BMI1
        CHECK((s.gpr[3] & (1u << 8)) != 0);  // BMI2
    }
    {
        std::vector<uint8_t> code = {0x31, 0xC9, 0x0F, 0x01, 0xD0};  // xor ecx,ecx; xgetbv
        CPUState s{};
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 10) == ExitReason::Returned);
        CHECK(s.gpr[0] == 7ULL && s.gpr[2] == 0ULL);
    }

    // BMI1 & BMI2 semantic checks: ANDN, BLSI, BLSMSK, BLSR, SHLX, SARX, SHRX, RORX, MULX
    // 1) andn r9, rbx, rcx : C4 E2 E0 F2 C9  (W=1, vvvv=~3(RBX)->1100, L=0, pp=0, modrm 11 001 001 -> R9, RCX)
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xE0, 0xF2, 0xC9};  // andn rcx, rbx, rcx -> wait modrm reg=RCX(1), rm=RCX(1)
        CPUState s{};
        s.gpr[3] = 0x0F0F0F0F0000FFFFULL;
        s.gpr[1] = 0xFFFFFFFF12345678ULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[1] == ((~0x0F0F0F0F0000FFFFULL) & 0xFFFFFFFF12345678ULL));
    }
    // 2) blsr rcx, rbx: C4 E2 F0 F3 CB (W=1, vvvv=1(~1=14), /1 rm=RBX(3))
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF0, 0xF3, 0xCB};
        CPUState s{};
        s.gpr[3] = 0x108ULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[1] == 0x100ULL && (s.rflags & rflags::CF) == 0ULL);
    }
    // 3) blsi rcx, rbx: C4 E2 F0 F3 DB (/3)
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF0, 0xF3, 0xDB};
        CPUState s{};
        s.gpr[3] = 0x108ULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[1] == 0x8ULL && (s.rflags & rflags::CF) != 0ULL);
    }
    // 4) blsmsk rcx, rbx: C4 E2 F0 F3 D3 (/2)
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF0, 0xF3, 0xD3};
        CPUState s{};
        s.gpr[3] = 0x108ULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[1] == 0xFULL && (s.rflags & rflags::CF) == 0ULL);
    }
    // 5) shlx rax, rbx, rcx (C4 E2 F1 F7 C3), sarx rax, rbx, rcx (F2), shrx rax, rbx, rcx (F3)
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF1, 0xF7, 0xC3};
        CPUState s{};
        s.gpr[3] = 0x123456789ULL;
        s.gpr[1] = 8u;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[0] == (0x123456789ULL << 8));
    }
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF2, 0xF7, 0xC3};
        CPUState s{};
        s.gpr[3] = static_cast<uint64_t>(-1024LL);
        s.gpr[1] = 3u;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(static_cast<int64_t>(s.gpr[0]) == -128LL);
    }
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF3, 0xF7, 0xC3};
        CPUState s{};
        s.gpr[3] = 0x8000000000000000ULL;
        s.gpr[1] = 4u;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[0] == 0x0800000000000000ULL);
    }
    // 6) rorx rax, rbx, 12: C4 E3 FB F0 C3 0C
    {
        std::vector<uint8_t> code = {0xC4, 0xE3, 0xFB, 0xF0, 0xC3, 0x0C};
        CPUState s{};
        s.gpr[3] = 0x0000000000000ABCULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[0] == 0xABC0000000000000ULL);
    }
    // 7) mulx rax, rcx, rbx: C4 E2 F3 F6 C3 (rdx * rbx -> rax:rcx)
    {
        std::vector<uint8_t> code = {0xC4, 0xE2, 0xF3, 0xF6, 0xC3};
        CPUState s{};
        s.gpr[2] = 0x1000000000000002ULL;
        s.gpr[3] = 0x20ULL;
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        s.rip = entry;
        CHECK(Tier0Interpreter::run_until(s, mv, entry + code.size(), 4) == ExitReason::Returned);
        CHECK(s.gpr[0] == 0x2ULL && s.gpr[1] == 0x40ULL);
    }
    (void)arena;
}

void test_fma3_single_rounding_and_avx2() {
    JitArena arena(4u * 1024u * 1024u);

    // Non-trivial IEEE 754 FMA single-rounding test:
    // a = 1 + 2^-23, b = 1 - 2^-23, c = -1 => (a*b) rounds to 1, giving 0 if unfused, -2^-46 (~-1.42e-14) if fused.
    // Encode: 1.0f + 2^-23 as uint32 0x3F800001u, b = 1 - 2^-23 (0x3F7FFFFEu -> note 1 - 2^-24 is 0x3F7FFFFFu!)
    // Exact check: a = 1.0f + ldexpf(1.0f, -22), b = 1.0f - ldexpf(1.0f, -22), c = -1.0f:
    // a*b = 1 - 2^-44; rounded to float it is 1.0f, so unfused (a*b)+c == 0.0f whereas std::fmaf(a,b,c) == -2^-44!
    alignas(32) float fa[8]{};
    alignas(32) float fb[8]{};
    for (int i = 0; i < 8; ++i) {
        fa[i] = 1.0f + std::ldexpf(1.0f, -22);
        fb[i] = 1.0f - std::ldexpf(1.0f, -22);
    }
    const float expected_fma = std::fmaf(fa[0], fb[0], -1.0f);
    CHECK(expected_fma != 0.0f);

    // vmovups ymm0, [rdi]; vmovups ymm1, [rsi]; vmovups ymm2, ymm3; ...
    // Let's load c = -1.0f into ymm0 via [rdx]? Simpler: pass c in buf_a + 0 (load ymm0=[rdi]), a in ymm1 (mem?):
    // In verify_vex_seq, ymm0 = mem[0..31]? No, dirty_ymm_state sets ymm1..15 non-zero!
    // Use ymm1, ymm2 directly or load buf_a into ymm0, buf_b into ymm1, and test VFMADD132PS / 213 / 231!
    // Sequence:
    //   vmovups (%rdi), %ymm0     : C5 FC 10 07
    //   vmovups (%rsi), %ymm1     : C5 FC 10 0E
    //   vsubps  %ymm2, %ymm2, %ymm2: C5 ED 5C D2
    //   wait: load -1.0f into ymm2 via vpxor+vpaddd or pass in buf_a/buf_b! Even simpler:
    //   vpcmpeqd %ymm2, %ymm2, %ymm2 (all 1s); vpslld $31.. No: just verify against Tier0/std::fmaf with c = -1.0f stored in a stack/global or check directly:
    alignas(32) float fc[8];
    for (int i = 0; i < 8; ++i) fc[i] = -1.0f;

    // Build custom single-rounding check using global/stack fc via [rax] -> RAX holds fc ptr
    {
        alignas(32) float fma_out_t0[8]{};
        alignas(32) float fma_out_t1[8]{};
        alignas(32) float fma_out_t2[8]{};
        // Code:
        //   C5 FC 10 07        vmovups (%rdi), %ymm0    (a)
        //   C5 FC 10 0E        vmovups (%rsi), %ymm1    (b)
        //   C5 FC 10 10        vmovups (%rax), %ymm2    (c = -1.0f)
        //   C4 E2 7D B8 D1     vfmadd231ps %ymm1, %ymm0, %ymm2  (ymm2 = ymm0 * ymm1 + ymm2)
        //   C5 FC 11 12        vmovups %ymm2, (%rdx)
        std::vector<uint8_t> code = {
            0xC5, 0xFC, 0x10, 0x07,
            0xC5, 0xFC, 0x10, 0x0E,
            0xC5, 0xFC, 0x10, 0x10,
            0xC4, 0xE2, 0x7D, 0xB8, 0xD1,
            0xC5, 0xFC, 0x11, 0x12,
        };
        const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
        const uint64_t end_rip = entry + code.size();

        auto make_state = [&](float* out_ptr) {
            CPUState s = dirty_ymm_state(reinterpret_cast<uint64_t>(fa),
                                         reinterpret_cast<uint64_t>(fb),
                                         reinterpret_cast<uint64_t>(out_ptr));
            s.gpr[0] = reinterpret_cast<uint64_t>(fc);
            return s;
        };
        CPUState s0 = make_state(fma_out_t0);
        s0.rip = entry;
        DirectHostMemoryView mv;
        CHECK(Tier0Interpreter::run_until(s0, mv, end_rip, 32) == ExitReason::Returned);
        ExecResult r1 = run_on_tier1(arena, make_state(fma_out_t1), entry, end_rip);
        ExecResult r2 = run_on_tier2(arena, make_state(fma_out_t2), entry, end_rip);
        CHECK(r1.fallbacks == 0 && r2.fallbacks == 0);
        for (int i = 0; i < 8; ++i) {
            CHECK(std::memcmp(&fma_out_t0[i], &expected_fma, 4) == 0);
            CHECK(std::memcmp(&fma_out_t1[i], &expected_fma, 4) == 0);
            CHECK(std::memcmp(&fma_out_t2[i], &expected_fma, 4) == 0);
        }
    }

    // Systematic Tier0 vs Tier1 vs Tier2 checks (including dirty upper-128b zeroing on 128b VEX!)
    // 1. 128-bit vaddps xmm0, xmm1, [rsi] + vmovups %xmm0, (%rdx) (must zero ymm0[16..31]!)
    verify_vex_seq(arena, "128b vaddps+vzerohi",
                   {0xC5, 0xF0, 0x58, 0x06, 0xC5, 0xF8, 0x11, 0x02},
                   fa, fb, true, true);
    // 2. 256-bit vmovups (%rdi), %ymm0; vaddps (%rsi), %ymm0, %ymm0; vmovups %ymm0, (%rdx)
    verify_vex_seq(arena, "256b vaddps",
                   {0xC5, 0xFC, 0x10, 0x07, 0xC5, 0xFC, 0x58, 0x06, 0xC5, 0xFC, 0x11, 0x02},
                   fa, fb, true);
    // 3. 256-bit vsubps + vmulps
    verify_vex_seq(arena, "256b vsubps+vmulps",
                   {0xC5, 0xFC, 0x10, 0x07, 0xC5, 0xFC, 0x5C, 0x0E, 0xC5, 0xFC, 0x59, 0xC1, 0xC5, 0xFC, 0x11, 0x02},
                   fa, fb, true);
    // 4. 256-bit vaddpd + vmulpd (vaddpd %ymm1, %ymm0, %ymm0; vmulpd (%rsi), %ymm0, %ymm0)
    verify_vex_seq(arena, "256b vaddpd+vmulpd",
                   {0xC5, 0xFD, 0x58, 0xC1, 0xC5, 0xFD, 0x59, 0x06, 0xC5, 0xFD, 0x11, 0x02},
                   fa, fb, true);
    // 5. 256-bit vfmadd132ps / vfmadd213ps / vfmadd231ps (with aliasing tests too!)
    verify_vex_seq(arena, "256b vfmadd132ps",
                   {0xC4, 0xE2, 0x75, 0x98, 0x06, 0xC5, 0xFC, 0x11, 0x02},
                   fa, fb, true);
    verify_vex_seq(arena, "256b vfmadd213ps",
                   {0xC4, 0xE2, 0x75, 0xA8, 0x06, 0xC5, 0xFC, 0x11, 0x02},
                   fa, fb, true);
    verify_vex_seq(arena, "256b vfmadd231ps_alias",
                   {0xC4, 0xE2, 0x7D, 0xB8, 0xC0, 0xC5, 0xFC, 0x11, 0x02},
                   fa, fb, true);
    // 6. 256-bit vpxor / vpand / vpor / vpaddd / vpsubd / vpmulld
    verify_vex_seq(arena, "256b integer avx2",
                   {0xC5, 0xFD, 0xEF, 0xC1,         // vpxor ymm0, ymm0, ymm1
                    0xC5, 0xFD, 0xFE, 0xC2,         // vpaddd ymm0, ymm0, ymm2
                    0xC5, 0xFD, 0xFA, 0xC3,         // vpsubd ymm0, ymm0, ymm3
                    0xC4, 0xE2, 0x7D, 0x40, 0xC1,   // vpmulld ymm0, ymm0, ymm1
                    0xC5, 0xFD, 0xDB, 0xC4,         // vpand ymm0, ymm0, ymm4
                    0xC5, 0xFD, 0xEB, 0xC5,         // vpor ymm0, ymm0, ymm5
                    0xC5, 0xFC, 0x11, 0x02},        // vmovups ymm0, [rdx]
                   fa, fb, true);
    // 7. VEX fallback-supported AVX2 ops: vbroadcastss, vpbroadcastd, vperm2f128, vpermd, vptest, vpmovmskb
    verify_vex_seq(arena, "avx2 vbroadcastss+vperm2f128+vpermd+vpmovmskb",
                   {0xC4, 0xE2, 0x7D, 0x18, 0x07,        // vbroadcastss ymm0, [rdi]
                    0xC4, 0xE3, 0x7D, 0x06, 0xC1, 0x20,  // vperm2f128 ymm0, ymm0, ymm1, 0x20
                    0xC4, 0xE2, 0x75, 0x36, 0xC2,        // vpermd ymm0, ymm1, ymm2
                    0xC5, 0xFD, 0xD7, 0xC0,              // vpmovmskb eax, ymm0
                    0xC5, 0xFC, 0x11, 0x02},             // vmovups [rdx], ymm0
                   fa, fb, false);
    // 8. vzeroupper preserves low 128b, clears upper 128b of ymm0..15
    verify_vex_seq(arena, "vzeroupper", {0xC5, 0xF8, 0x77}, fa, fb, true, true);
}

void test_hot_avx2_fma3_saxpy_kernel() {
    // Kernel: void saxpy(float* out [rdi], const float* x [rsi], const float* y [rdx], uint64_t count [rcx], float* alpha_ptr [rax])
    // Broadcasts alpha -> ymm0; loops i = 0; while (i < count) { out[i..i+7] = alpha*x[i..i+7] + y[i..i+7]; i += 8; } vzeroupper; ret;
    constexpr uint32_t kN = 1024u;
    alignas(32) float x[kN], y[kN], out_t2[kN]{};
    const float alpha = 2.25f;
    for (uint32_t i = 0; i < kN; ++i) {
        x[i] = static_cast<float>((i % 97) - 48) * 0.25f;
        y[i] = static_cast<float>((i % 53) - 20) * 0.125f;
    }

    // Pre-step vbroadcastss ymm0, [rax] via Tier0 (so alpha splat runs cleanly), then run hot SAXPY loop 100% on Tier2!
    const std::vector<uint8_t> bcast_code = {0xC4, 0xE2, 0x7D, 0x18, 0x00};  // vbroadcastss ymm0, [rax]
    const std::vector<uint8_t> code = {
        0x31, 0xDB,                                // xor ebx, ebx (i = 0)
        // loop: (+0x02)
        0xC5, 0xFC, 0x10, 0x0C, 0x9E,              // vmovups ymm1, [rsi + rbx*4]
        0xC5, 0xFC, 0x10, 0x14, 0x9A,              // vmovups ymm2, [rdx + rbx*4]
        0xC4, 0xE2, 0x7D, 0xA8, 0xCA,              // vfmadd213ps ymm1, ymm0, ymm2  (ymm1 = ymm0*ymm1 + ymm2)
        0xC5, 0xFC, 0x11, 0x0C, 0x9F,              // vmovups [rdi + rbx*4], ymm1
        0x48, 0x83, 0xC3, 0x08,                    // add rbx, 8
        0x48, 0x39, 0xCB,                          // cmp rbx, rcx
        0x72, 0xE3,                                // jb loop (-29 bytes: 0x02 - 0x1F = -0x1D = 0xE3)
        0xC5, 0xF8, 0x77,                          // vzeroupper
        0xC3                                       // ret
    };

    JitArena arena(2u * 1024u * 1024u);
    const uint64_t entry = reinterpret_cast<uint64_t>(code.data());
    uint64_t stack[16]{};
    const uint64_t kStopRip = 0xDEADBEEF0000ULL;
    stack[15] = kStopRip;

    CPUState s{};
    s.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(&stack[15]);
    s.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(out_t2);
    s.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(x);
    s.gpr[static_cast<uint8_t>(X86Reg::RDX)] = reinterpret_cast<uint64_t>(y);
    s.gpr[static_cast<uint8_t>(X86Reg::RCX)] = kN;
    s.gpr[static_cast<uint8_t>(X86Reg::RAX)] = reinterpret_cast<uint64_t>(&alpha);
    DirectHostMemoryView mv;
    s.rip = reinterpret_cast<uint64_t>(bcast_code.data());
    CHECK(Tier0Interpreter::step(s, mv) == ExitReason::None);

    ExecResult res = run_on_tier2(arena, s, entry, kStopRip, true);
    CHECK(res.fallbacks == 0);
    for (uint32_t i = 0; i < kN; ++i) {
        const float expected = std::fmaf(alpha, x[i], y[i]);
        CHECK(std::memcmp(&out_t2[i], &expected, sizeof(float)) == 0);
    }
}

}  // namespace

int main() {
    test_cpuid_xgetbv_and_bmi();
    test_fma3_single_rounding_and_avx2();
    test_hot_avx2_fma3_saxpy_kernel();
    std::printf("test_avx2_fma_sse42: PASS (CPUID/XGETBV/BMI1/BMI2/AVX2/FMA3/SAXPY-1024f verified)\n");
    return 0;
}
