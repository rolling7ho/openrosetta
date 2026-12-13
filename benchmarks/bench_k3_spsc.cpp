// Spec: ADR-005 (Tier-2 Strict Multi-Threaded TSO k3 SPSC Ring-Buffer Benchmark)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier2_compiler.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread/qos.h>
#include <thread>
#include <time.h>

using namespace openrosetta::core;

namespace {

constexpr uint64_t kRingCap = 256ULL;
constexpr uint64_t kStopRip = 0xDEAD0000DEAD0000ULL;

struct alignas(128) SpscRing {
    alignas(128) volatile uint64_t head = 0;
    alignas(128) volatile uint64_t tail = 0;
    alignas(128) uint64_t slots[kRingCap]{};
};

uint64_t now_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

// Machine code verified via `clang -arch x86_64` for:
//   _prod(uint64_t* head [rdi], uint64_t* tail [rsi], uint64_t* slots [rdx], uint64_t count [rcx])
static constexpr uint8_t kProdCode[] = {
    0x4D, 0x31, 0xC0, 0x49, 0xBB, 0x15, 0x7C, 0x4A, 0x7F, 0xB9, 0x79, 0x37, 0x9E, 0x49, 0x39, 0xC8,
    0x73, 0x3F, 0x48, 0x8B, 0x07, 0x4C, 0x8B, 0x0E, 0x49, 0x89, 0xC2, 0x4D, 0x29, 0xCA, 0x49, 0x81,
    0xFA, 0x00, 0x01, 0x00, 0x00, 0x72, 0x04, 0xF3, 0x90, 0xEB, 0xE7, 0x49, 0x89, 0xC2, 0x49, 0x81,
    0xE2, 0xFF, 0x00, 0x00, 0x00, 0x4D, 0x89, 0xC1, 0x4D, 0x0F, 0xAF, 0xCB, 0x49, 0x83, 0xC1, 0x03,
    0x4E, 0x89, 0x0C, 0xD2, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x07, 0x49, 0x83, 0xC0, 0x01, 0xEB,
    0xBC, 0xC3,
};

//   uint64_t _cons(uint64_t* head [rdi], uint64_t* tail [rsi], uint64_t* slots [rdx], uint64_t count [rcx])
static constexpr uint8_t kConsCode[] = {
    0x4D, 0x31, 0xC0, 0x48, 0x31, 0xC0, 0x49, 0x39, 0xC8, 0x73, 0x31, 0x4C, 0x8B, 0x0E, 0x4C, 0x8B,
    0x17, 0x4D, 0x39, 0xD1, 0x72, 0x04, 0xF3, 0x90, 0xEB, 0xF1, 0x4D, 0x89, 0xCA, 0x49, 0x81, 0xE2,
    0xFF, 0x00, 0x00, 0x00, 0x4E, 0x8B, 0x1C, 0xD2, 0x49, 0x83, 0xC1, 0x01, 0x4C, 0x89, 0x0E, 0x48,
    0xC1, 0xC0, 0x05, 0x4C, 0x31, 0xD8, 0x49, 0x83, 0xC0, 0x01, 0xEB, 0xCA, 0xC3,
};

}  // namespace

int main(int argc, char** argv) {
    const int warmups = (argc >= 2) ? std::atoi(argv[1]) : 3;
    const int samples = (argc >= 3) ? std::atoi(argv[2]) : 30;
    const uint64_t count = (argc >= 4) ? std::strtoull(argv[3], nullptr, 10) : 200000ULL;

    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    JitArena arena(1024u * 1024u);
    if (!arena.valid()) return 1;
    Tier2Compiler comp(arena);
    DirectHostMemoryView mem;
    ElisionConfig strict_cfg{};
    strict_cfg.enable_tso = true;

    CompiledUnit u_prod{}, u_cons{};
    if (!comp.compile_region(reinterpret_cast<uint64_t>(kProdCode), mem, strict_cfg, u_prod, 64) ||
        !comp.compile_region(reinterpret_cast<uint64_t>(kConsCode), mem, strict_cfg, u_cons, 64)) {
        std::fprintf(stderr, "bench_k3_spsc: Tier2 compile failed\n");
        return 1;
    }

    auto* ring = new SpscRing{};
    uint64_t overall_chk = 0;

    for (int s = -warmups; s < samples; ++s) {
        ring->head = 0;
        ring->tail = 0;
        uint64_t cons_chk = 0;

        const uint64_t t0 = now_ns();
        std::thread tp([&] {
            pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
            alignas(16) uint8_t stk[256]{};
            std::memcpy(stk + 128, &kStopRip, 8);
            CPUState st{};
            st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&ring->head);
            st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(&ring->tail);
            st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = reinterpret_cast<uint64_t>(ring->slots);
            st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = count;
            st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stk + 128);
            st.rip = u_prod.start_rip;
            Tier2Compiler::execute(st, u_prod);
            if (st.exit_reason != ExitReason::Returned || st.rip != kStopRip) {
                std::fprintf(stderr, "prod failed: reason=%d off=%lld\n",
                             static_cast<int>(st.exit_reason),
                             static_cast<long long>(st.rip - u_prod.start_rip));
                std::abort();
            }
        });
        std::thread tc([&] {
            pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
            alignas(16) uint8_t stk[256]{};
            std::memcpy(stk + 128, &kStopRip, 8);
            CPUState st{};
            st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&ring->head);
            st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(&ring->tail);
            st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = reinterpret_cast<uint64_t>(ring->slots);
            st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = count;
            st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stk + 128);
            st.rip = u_cons.start_rip;
            Tier2Compiler::execute(st, u_cons);
            if (st.exit_reason != ExitReason::Returned || st.rip != kStopRip) {
                std::fprintf(stderr, "cons failed: reason=%d off=%lld head=%llu tail=%llu\n",
                             static_cast<int>(st.exit_reason),
                             static_cast<long long>(st.rip - u_cons.start_rip),
                             (unsigned long long)ring->head,
                             (unsigned long long)ring->tail);
                std::abort();
            }
            cons_chk = st.gpr[static_cast<uint8_t>(X86Reg::RAX)];
        });
        tp.join();
        tc.join();
        const uint64_t t1 = now_ns();

        if (s >= 0) {
            overall_chk = (overall_chk * 1315423911ULL) ^ cons_chk;
            std::printf("SAMPLE|k3_spsc_ring|%d|%.6f\n", s, static_cast<double>(t1 - t0) / 1e6);
        }
    }

    std::printf("CHECKSUM|k3_spsc_ring|0x%016llx\n", (unsigned long long)overall_chk);
    delete ring;
    return 0;
}
