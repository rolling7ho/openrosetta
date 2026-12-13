// Spec: ADR-005 Track 2 & ADR-003 (Native Apple Silicon x86-TSO Litmus Verification)
// Reference literature: Sewell et al. (2010), Alglave et al. (2014) diy7/herd7 x86-TSO model.
// Tests MP, LB, 2+2W, IRIW, SB+MFENCE, and LOCK XADD translated x86_64 code in MAP_JIT.

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace openrosetta::core;

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

namespace {

// Pad each shared guest variable onto distinct 128-byte Apple Silicon cache lines
struct alignas(128) SharedSlots {
    alignas(128) volatile uint64_t x = 0;
    alignas(128) volatile uint64_t y = 0;
};

struct SyncEpoch {
    std::atomic<uint64_t> go{0};
    std::atomic<uint64_t> done{0};
};

// Synchronizes worker threads per iteration cleanly
void spin_barrier_start(SyncEpoch& ep, uint64_t iter) {
    while (ep.go.load(std::memory_order_acquire) != iter) {}
}

void spin_barrier_finish(SyncEpoch& ep) {
    ep.done.fetch_add(1, std::memory_order_release);
}

// 1. MP (Message Passing):
//   T0: mov [rdi], 1; mov [rsi], 1      (RDI=&x, RSI=&y)
//   T1: mov rax, [rsi]; mov rbx, [rdi]  (RAX=r0, RBX=r1)
// Forbidden in x86-TSO: r0 == 1 && r1 == 0
template <typename CompilerT>
uint64_t run_mp(CompilerT& comp, const ElisionConfig& cfg, uint64_t iters) {
    static constexpr uint8_t kT0[] = {
        0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,  // mov qword ptr [rdi], 1
        0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,  // mov qword ptr [rsi], 1
        0xC3,
    };
    static constexpr uint8_t kT1[] = {
        0x48, 0x8B, 0x06,  // mov rax, [rsi]
        0x48, 0x8B, 0x1F,  // mov rbx, [rdi]
        0xC3,
    };
    DirectHostMemoryView mem;
    CompiledUnit u0{}, u1{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

    SharedSlots slots{};
    SyncEpoch ep{};
    alignas(16) uint8_t stack0[128]{}, stack1[128]{};
    uint64_t r0 = 0, r1 = 0;

    std::thread t0([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack0 + 64);
            s.rip = u0.start_rip;
            CompilerT::execute(s, u0);
            spin_barrier_finish(ep);
        }
    });

    std::thread t1([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack1 + 64);
            s.rip = u1.start_rip;
            CompilerT::execute(s, u1);
            r0 = s.gpr[static_cast<uint8_t>(X86Reg::RAX)];
            r1 = s.gpr[static_cast<uint8_t>(X86Reg::RBX)];
            spin_barrier_finish(ep);
        }
    });

    uint64_t forbidden = 0;
    for (uint64_t i = 1; i <= iters; ++i) {
        slots.x = 0;
        slots.y = 0;
        ep.done.store(0, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        ep.go.store(i, std::memory_order_release);
        while (ep.done.load(std::memory_order_acquire) != 2) {}
        if (r0 == 1 && r1 == 0) ++forbidden;
    }
    t0.join();
    t1.join();
    return forbidden;
}

// 2. LB (Load Buffering):
//   T0: mov rax, [rdi]; mov [rsi], 1
//   T1: mov rbx, [rsi]; mov [rdi], 1
// Forbidden in x86-TSO: r0 == 1 && r1 == 1
template <typename CompilerT>
uint64_t run_lb(CompilerT& comp, const ElisionConfig& cfg, uint64_t iters) {
    static constexpr uint8_t kT0[] = {
        0x48, 0x8B, 0x07,                          // mov rax, [rdi]
        0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,  // mov qword ptr [rsi], 1
        0xC3,
    };
    static constexpr uint8_t kT1[] = {
        0x48, 0x8B, 0x1E,                          // mov rbx, [rsi]
        0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,  // mov qword ptr [rdi], 1
        0xC3,
    };
    DirectHostMemoryView mem;
    CompiledUnit u0{}, u1{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

    SharedSlots slots{};
    SyncEpoch ep{};
    alignas(16) uint8_t stack0[128]{}, stack1[128]{};
    uint64_t r0 = 0, r1 = 0;

    std::thread t0([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack0 + 64);
            s.rip = u0.start_rip;
            CompilerT::execute(s, u0);
            r0 = s.gpr[0];
            spin_barrier_finish(ep);
        }
    });
    std::thread t1([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack1 + 64);
            s.rip = u1.start_rip;
            CompilerT::execute(s, u1);
            r1 = s.gpr[3];
            spin_barrier_finish(ep);
        }
    });

    uint64_t forbidden = 0;
    for (uint64_t i = 1; i <= iters; ++i) {
        slots.x = 0;
        slots.y = 0;
        ep.done.store(0, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        ep.go.store(i, std::memory_order_release);
        while (ep.done.load(std::memory_order_acquire) != 2) {}
        if (r0 == 1 && r1 == 1) ++forbidden;
    }
    t0.join();
    t1.join();
    return forbidden;
}

// 3. 2+2W (Write-Write Store Order):
//   T0: mov [rdi], 1; mov [rsi], 2
//   T1: mov [rsi], 1; mov [rdi], 2
// Forbidden in x86-TSO: final x == 1 && y == 1
template <typename CompilerT>
uint64_t run_2p2w(CompilerT& comp, const ElisionConfig& cfg, uint64_t iters) {
    static constexpr uint8_t kT0[] = {
        0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0x06, 0x02, 0x00, 0x00, 0x00,
        0xC3,
    };
    static constexpr uint8_t kT1[] = {
        0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0x07, 0x02, 0x00, 0x00, 0x00,
        0xC3,
    };
    DirectHostMemoryView mem;
    CompiledUnit u0{}, u1{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

    SharedSlots slots{};
    SyncEpoch ep{};
    alignas(16) uint8_t stack0[128]{}, stack1[128]{};

    std::thread t0([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack0 + 64);
            s.rip = u0.start_rip;
            CompilerT::execute(s, u0);
            spin_barrier_finish(ep);
        }
    });
    std::thread t1([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack1 + 64);
            s.rip = u1.start_rip;
            CompilerT::execute(s, u1);
            spin_barrier_finish(ep);
        }
    });

    uint64_t forbidden = 0;
    for (uint64_t i = 1; i <= iters; ++i) {
        slots.x = 0;
        slots.y = 0;
        ep.done.store(0, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        ep.go.store(i, std::memory_order_release);
        while (ep.done.load(std::memory_order_acquire) != 2) {}
        if (slots.x == 1 && slots.y == 1) ++forbidden;
    }
    t0.join();
    t1.join();
    return forbidden;
}

// 4. SB + MFENCE (Store Buffering fenced with MFENCE / DMB ISH):
//   T0: mov [rdi], 1; mfence; mov rax, [rsi]
//   T1: mov [rsi], 1; mfence; mov rbx, [rdi]
// Forbidden in x86-TSO: r0 == 0 && r1 == 0
template <typename CompilerT>
uint64_t run_sb_mfence(CompilerT& comp, const ElisionConfig& cfg, uint64_t iters) {
    static constexpr uint8_t kT0[] = {
        0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,  // mov [rdi], 1
        0x0F, 0xAE, 0xF0,                          // mfence
        0x48, 0x8B, 0x06,                          // mov rax, [rsi]
        0xC3,
    };
    static constexpr uint8_t kT1[] = {
        0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,  // mov [rsi], 1
        0x0F, 0xAE, 0xF0,                          // mfence
        0x48, 0x8B, 0x1F,                          // mov rbx, [rdi]
        0xC3,
    };
    DirectHostMemoryView mem;
    CompiledUnit u0{}, u1{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

    SharedSlots slots{};
    SyncEpoch ep{};
    alignas(16) uint8_t stack0[128]{}, stack1[128]{};
    uint64_t r0 = 0, r1 = 0;

    std::thread t0([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack0 + 64);
            s.rip = u0.start_rip;
            CompilerT::execute(s, u0);
            r0 = s.gpr[0];
            spin_barrier_finish(ep);
        }
    });
    std::thread t1([&] {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(stack1 + 64);
            s.rip = u1.start_rip;
            CompilerT::execute(s, u1);
            r1 = s.gpr[3];
            spin_barrier_finish(ep);
        }
    });

    uint64_t forbidden = 0;
    for (uint64_t i = 1; i <= iters; ++i) {
        slots.x = 0;
        slots.y = 0;
        ep.done.store(0, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        ep.go.store(i, std::memory_order_release);
        while (ep.done.load(std::memory_order_acquire) != 2) {}
        if (r0 == 0 && r1 == 0) ++forbidden;
    }
    t0.join();
    t1.join();
    return forbidden;
}

// 5. IRIW (4-thread Multi-Copy Atomicity):
//   T0: mov [rdi], 1
//   T1: mov [rsi], 1
//   T2: mov rax, [rdi]; mov rbx, [rsi]
//   T3: mov rcx, [rsi]; mov rdx, [rdi]
// Forbidden in x86-TSO: (r0==1 && r1==0 && r2==1 && r3==0)
template <typename CompilerT>
uint64_t run_iriw(CompilerT& comp, const ElisionConfig& cfg, uint64_t iters) {
    static constexpr uint8_t kW0[] = {0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00, 0xC3};
    static constexpr uint8_t kW1[] = {0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00, 0xC3};
    static constexpr uint8_t kR2[] = {0x48, 0x8B, 0x07, 0x48, 0x8B, 0x1E, 0xC3};
    static constexpr uint8_t kR3[] = {0x48, 0x8B, 0x0E, 0x48, 0x8B, 0x17, 0xC3};

    DirectHostMemoryView mem;
    CompiledUnit uw0{}, uw1{}, ur2{}, ur3{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kW0), mem, cfg, uw0));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kW1), mem, cfg, uw1));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kR2), mem, cfg, ur2));
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kR3), mem, cfg, ur3));

    SharedSlots slots{};
    SyncEpoch ep{};
    alignas(16) uint8_t st_buf[4][128]{};
    uint64_t r0 = 0, r1 = 0, r2 = 0, r3 = 0;

    auto worker = [&](int id, const CompiledUnit& u, uint64_t* oA, int rA, uint64_t* oB, int rB) {
        CPUState s{};
        for (uint64_t i = 1; i <= iters; ++i) {
            spin_barrier_start(ep, i);
            s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
            s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
            s.gpr[4] = reinterpret_cast<uint64_t>(st_buf[id] + 64);
            s.rip = u.start_rip;
            CompilerT::execute(s, u);
            if (oA) *oA = s.gpr[rA];
            if (oB) *oB = s.gpr[rB];
            spin_barrier_finish(ep);
        }
    };

    std::thread tw0(worker, 0, uw0, nullptr, 0, nullptr, 0);
    std::thread tw1(worker, 1, uw1, nullptr, 0, nullptr, 0);
    std::thread tr2(worker, 2, ur2, &r0, 0, &r1, 3);
    std::thread tr3(worker, 3, ur3, &r2, 1, &r3, 2);

    uint64_t forbidden = 0;
    for (uint64_t i = 1; i <= iters; ++i) {
        slots.x = 0;
        slots.y = 0;
        ep.done.store(0, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        ep.go.store(i, std::memory_order_release);
        while (ep.done.load(std::memory_order_acquire) != 4) {}
        if (r0 == 1 && r1 == 0 && r2 == 1 && r3 == 0) ++forbidden;
    }
    tw0.join();
    tw1.join();
    tr2.join();
    tr3.join();
    return forbidden;
}

// 6. LOCK XADD atomic stress (2 threads * 500,000 increments = 1,000,000)
template <typename CompilerT>
uint64_t run_lock_xadd(CompilerT& comp, const ElisionConfig& cfg, uint64_t per_thread) {
    // mov rax, 1; lock xadd [rdi], rax; dec rcx; jnz loop; ret
    static constexpr uint8_t kInc[] = {
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,  // mov rax, 1
        0xF0, 0x48, 0x0F, 0xC1, 0x07,              // lock xadd [rdi], rax
        0x48, 0xFF, 0xC9,                          // dec rcx
        0x75, 0xEF,                                // jnz 0 (next=17, disp=-17=0xEF -> mov rax, 1)
        0xC3,
    };
    DirectHostMemoryView mem;
    CompiledUnit u{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kInc), mem, cfg, u));

    SharedSlots slots{};
    alignas(16) uint8_t s0_stk[128]{}, s1_stk[128]{};
    std::atomic<int> ready{0};

    auto fn = [&](uint8_t* stk) {
        CPUState s{};
        s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
        s.gpr[1] = per_thread;
        s.gpr[4] = reinterpret_cast<uint64_t>(stk + 64);
        s.rip = u.start_rip;
        ready.fetch_add(1, std::memory_order_release);
        while (ready.load(std::memory_order_acquire) < 2) {}
        Tier1Compiler::execute(s, u);
    };
    std::thread t0(fn, s0_stk);
    std::thread t1(fn, s1_stk);
    t0.join();
    t1.join();
    return slots.x;
}

}  // namespace

int main(int argc, char** argv) {
    bool run_relaxed_ctrl = false;
    uint64_t iters = 1'000'000;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--relaxed-control") run_relaxed_ctrl = true;
        else if (arg == "--iters" && i + 1 < argc) iters = std::stoull(argv[++i]);
    }

    JitArena arena(2 * 1024 * 1024);
    CHECK(arena.valid());
    Tier1Compiler t1(arena);
    Tier2Compiler t2(arena);

    ElisionConfig tso_cfg{};
    tso_cfg.enable_tso = true;

    const uint64_t f1_mp = run_mp(t1, tso_cfg, iters);
    const uint64_t f1_lb = run_lb(t1, tso_cfg, iters);
    const uint64_t f1_2p2w = run_2p2w(t1, tso_cfg, iters);
    const uint64_t f1_sbf = run_sb_mfence(t1, tso_cfg, iters);
    const uint64_t f1_iriw = run_iriw(t1, tso_cfg, iters);
    const uint64_t lock1_sum = run_lock_xadd(t1, tso_cfg, 500'000);

    const uint64_t f2_mp = run_mp(t2, tso_cfg, iters);
    const uint64_t f2_lb = run_lb(t2, tso_cfg, iters);
    const uint64_t f2_2p2w = run_2p2w(t2, tso_cfg, iters);
    const uint64_t f2_sbf = run_sb_mfence(t2, tso_cfg, iters);
    const uint64_t f2_iriw = run_iriw(t2, tso_cfg, iters);
    const uint64_t lock2_sum = run_lock_xadd(t2, tso_cfg, 500'000);

    std::printf(
        "test_tso_litmus Tier1 (N=%llu/test): MP=%llu LB=%llu 2+2W=%llu SB+MFENCE=%llu IRIW=%llu LOCK_XADD=%llu/1000000\n",
        (unsigned long long)iters,
        (unsigned long long)f1_mp,
        (unsigned long long)f1_lb,
        (unsigned long long)f1_2p2w,
        (unsigned long long)f1_sbf,
        (unsigned long long)f1_iriw,
        (unsigned long long)lock1_sum
    );
    std::printf(
        "test_tso_litmus Tier2 (N=%llu/test): MP=%llu LB=%llu 2+2W=%llu SB+MFENCE=%llu IRIW=%llu LOCK_XADD=%llu/1000000\n",
        (unsigned long long)iters,
        (unsigned long long)f2_mp,
        (unsigned long long)f2_lb,
        (unsigned long long)f2_2p2w,
        (unsigned long long)f2_sbf,
        (unsigned long long)f2_iriw,
        (unsigned long long)lock2_sum
    );

    CHECK(f1_mp == 0 && f1_lb == 0 && f1_2p2w == 0 && f1_sbf == 0 && f1_iriw == 0);
    CHECK(lock1_sum == 1'000'000);
    CHECK(f2_mp == 0 && f2_lb == 0 && f2_2p2w == 0 && f2_sbf == 0 && f2_iriw == 0);
    CHECK(lock2_sum == 1'000'000);

    if (run_relaxed_ctrl) {
        ElisionConfig relaxed_cfg{};
        relaxed_cfg.enable_tso = false;
        const uint64_t ctrl_mp = run_mp(t1, relaxed_cfg, iters);
        std::printf("relaxed_control MP forbidden outcomes observed on Apple Silicon without TSO: %llu/%llu\n",
                    (unsigned long long)ctrl_mp, (unsigned long long)iters);
    }

    return 0;
}
