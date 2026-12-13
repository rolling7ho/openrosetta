// Spec: ADR-005 (AVX2+FMA3 256-Bit SAXPY Throughput Benchmark vs Native ARM64 NEON & Tier 1)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"

#include <arm_neon.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread/qos.h>
#include <time.h>
#include <vector>

using namespace openrosetta::core;

namespace {

constexpr size_t kElems = 4096u;
constexpr uint64_t kStopRip = 0xDEAD0000DEAD0000ULL;

uint64_t now_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

// _saxpy_avx2_n(const float* x [rdi], float* y [rsi], size_t n [rdx], uint64_t iters [r8], ymm0 = broadcast(a))
static constexpr uint8_t kSaxpyAvx2Code[] = {
    0x4D, 0x85, 0xC0, 0x74, 0x6D, 0x48, 0x31, 0xC9, 0x48, 0x39, 0xD1, 0x73, 0x5F, 0xC5, 0xFC, 0x10,
    0x0C, 0x8F, 0xC5, 0xFC, 0x10, 0x54, 0x8F, 0x20, 0xC5, 0xFC, 0x10, 0x5C, 0x8F, 0x40, 0xC5, 0xFC,
    0x10, 0x64, 0x8F, 0x60, 0xC5, 0xFC, 0x10, 0x2C, 0x8E, 0xC5, 0xFC, 0x10, 0x74, 0x8E, 0x20, 0xC5,
    0xFC, 0x10, 0x7C, 0x8E, 0x40, 0xC5, 0x7C, 0x10, 0x44, 0x8E, 0x60, 0xC4, 0xE2, 0x7D, 0xB8, 0xE9,
    0xC4, 0xE2, 0x7D, 0xB8, 0xF2, 0xC4, 0xE2, 0x7D, 0xB8, 0xFB, 0xC4, 0x62, 0x7D, 0xB8, 0xC4, 0xC5,
    0xFC, 0x11, 0x2C, 0x8E, 0xC5, 0xFC, 0x11, 0x74, 0x8E, 0x20, 0xC5, 0xFC, 0x11, 0x7C, 0x8E, 0x40,
    0xC5, 0x7C, 0x11, 0x44, 0x8E, 0x60, 0x48, 0x83, 0xC1, 0x20, 0xEB, 0x9C, 0x49, 0x83, 0xE8, 0x01,
    0xEB, 0x8E, 0xC5, 0xF8, 0x77, 0xC3,
};

__attribute__((noinline)) void run_native_neon_saxpy(const float* x, float* y, size_t n, uint64_t iters, float a) {
    const float32x4_t va = vdupq_n_f32(a);
    for (uint64_t k = 0; k < iters; ++k) {
        for (size_t i = 0; i < n; i += 16u) {
            float32x4_t y0 = vld1q_f32(y + i + 0);
            float32x4_t y1 = vld1q_f32(y + i + 4);
            float32x4_t y2 = vld1q_f32(y + i + 8);
            float32x4_t y3 = vld1q_f32(y + i + 12);
            const float32x4_t x0 = vld1q_f32(x + i + 0);
            const float32x4_t x1 = vld1q_f32(x + i + 4);
            const float32x4_t x2 = vld1q_f32(x + i + 8);
            const float32x4_t x3 = vld1q_f32(x + i + 12);
            y0 = vfmaq_f32(y0, va, x0);
            y1 = vfmaq_f32(y1, va, x1);
            y2 = vfmaq_f32(y2, va, x2);
            y3 = vfmaq_f32(y3, va, x3);
            vst1q_f32(y + i + 0, y0);
            vst1q_f32(y + i + 4, y1);
            vst1q_f32(y + i + 8, y2);
            vst1q_f32(y + i + 12, y3);
        }
    }
}

uint64_t hash_floats(const float* y, size_t n) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; ++i) {
        uint32_t bits = 0;
        std::memcpy(&bits, &y[i], 4);
        h ^= bits;
        h *= 0x100000001B3ULL;
    }
    return h;
}

void init_buffers(std::vector<float>& x, std::vector<float>& y) {
    for (size_t i = 0; i < kElems; ++i) {
        x[i] = 0.5f + 0.001f * static_cast<float>(i & 255u);
        y[i] = 1.0f + 0.002f * static_cast<float>((i * 7u) & 255u);
    }
}

}  // namespace

int main(int argc, char** argv) {
    const int warmups = (argc >= 2) ? std::atoi(argv[1]) : 3;
    const int samples = (argc >= 3) ? std::atoi(argv[2]) : 30;
    const uint64_t iters = (argc >= 4) ? std::strtoull(argv[3], nullptr, 10) : 2000ULL;
    const float alpha = 0.00025f;

    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    JitArena arena(1024u * 1024u);
    if (!arena.valid()) return 1;
    Tier1Compiler t1(arena);
    Tier2Compiler t2(arena);
    DirectHostMemoryView mem;
    ElisionConfig strict_cfg{};
    strict_cfg.enable_tso = true;

    CompiledUnit u_t1{}, u_t2{};
    if (!t1.compile_region(reinterpret_cast<uint64_t>(kSaxpyAvx2Code), mem, strict_cfg, u_t1, 64) ||
        !t2.compile_region(reinterpret_cast<uint64_t>(kSaxpyAvx2Code), mem, strict_cfg, u_t2, 64)) {
        std::fprintf(stderr, "bench_avx2_fma: JIT compile failed\n");
        return 1;
    }

    std::vector<float> x(kElems), y(kElems);
    alignas(16) uint8_t stk[256]{};

    auto run_jit = [&](const CompiledUnit& unit, auto exec_fn, const char* mode) -> uint64_t {
        uint64_t total_chk = 0;
        for (int s = -warmups; s < samples; ++s) {
            init_buffers(x, y);
            std::memcpy(stk + 128, &kStopRip, 8);
            CPUState st{};
            st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(x.data());
            st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(y.data());
            st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = static_cast<uint64_t>(kElems);
            st.gpr[static_cast<uint8_t>(X86Reg::R8)] = iters;
            st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stk + 128);
            for (int lane = 0; lane < 8; ++lane) {
                std::memcpy(&st.ymm[0][lane * 4], &alpha, 4);
            }
            st.rip = unit.start_rip;
            const uint64_t t0 = now_ns();
            exec_fn(st, unit);
            const uint64_t t1 = now_ns();
            if (s >= 0) {
                total_chk = (total_chk * 1315423911ULL) ^ hash_floats(y.data(), kElems);
                std::printf("SAMPLE|avx2_fma_saxpy|%s|%d|%.6f\n", mode, s, static_cast<double>(t1 - t0) / 1e6);
            }
        }
        std::printf("CHECKSUM|avx2_fma_saxpy|%s|0x%016llx\n", mode, (unsigned long long)total_chk);
        return total_chk;
    };

    uint64_t neon_chk = 0;
    for (int s = -warmups; s < samples; ++s) {
        init_buffers(x, y);
        const uint64_t t0 = now_ns();
        run_native_neon_saxpy(x.data(), y.data(), kElems, iters, alpha);
        const uint64_t t1 = now_ns();
        if (s >= 0) {
            neon_chk = (neon_chk * 1315423911ULL) ^ hash_floats(y.data(), kElems);
            std::printf("SAMPLE|avx2_fma_saxpy|native_arm64_neon|%d|%.6f\n", s, static_cast<double>(t1 - t0) / 1e6);
        }
    }
    std::printf("CHECKSUM|avx2_fma_saxpy|native_arm64_neon|0x%016llx\n", (unsigned long long)neon_chk);

    const uint64_t t2_chk = run_jit(u_t2, Tier2Compiler::execute, "tier2_strict_tso");
    const uint64_t t1_chk = run_jit(u_t1, Tier1Compiler::execute, "tier1_strict_tso");
    if (neon_chk != t2_chk || neon_chk != t1_chk) {
        std::fprintf(stderr, "bench_avx2_fma: checksum mismatch neon=0x%llx t2=0x%llx t1=0x%llx\n",
                     (unsigned long long)neon_chk, (unsigned long long)t2_chk, (unsigned long long)t1_chk);
        return 1;
    }
    return 0;
}
