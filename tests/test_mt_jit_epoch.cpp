// Spec: ADR-003 §4.5 (Quiescent-State Epoch Reclamation & Multi-Threaded JIT Hardening)
// Spec: ADR-003 §4.7 & ADR-004 (SmcGuard Rate Accounting + Win64 SEH Unit Checks)

#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/smc_guard.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/wine/arm64ec_abi.hpp"
#ifdef OPENROSETTA_ASAN_ENABLED
#include "openrosetta/macos/darwin_syscalls.hpp"
#else
#include "openrosetta/wine/wine_bridge.hpp"
#endif

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <thread>
#include <vector>

using namespace openrosetta::core;
#ifdef OPENROSETTA_ASAN_ENABLED
using namespace openrosetta::macos;
#endif
using namespace openrosetta::wine;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

void test_epoch_tracker_concurrent_asan_safe() {
    EpochTracker tracker;
    CHECK(tracker.is_quiescent());
    CHECK(tracker.min_active_epoch() == UINT64_MAX);

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> reads{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&]() {
            while (!stop.load(std::memory_order_acquire)) {
                auto g0 = tracker.enter();
                // Verify nested epoch re-entrancy keeps active epoch non-quiescent.
                {
                    auto g1 = tracker.enter();
                    CHECK(!tracker.is_quiescent());
                    (void)g1;
                }
                CHECK(!tracker.is_quiescent());
                reads.fetch_add(1u, std::memory_order_relaxed);
                (void)g0;
            }
        });
    }

    uint64_t retired_epochs = 0;
    for (int iter = 0; iter < 500; ++iter) {
        const uint64_t ret = tracker.advance_epoch();
        CHECK(ret >= 1u);
        ++retired_epochs;
        (void)tracker.min_active_epoch();
    }

    stop.store(true, std::memory_order_release);
    for (auto& th : readers) th.join();

    CHECK(tracker.is_quiescent());
    CHECK(tracker.min_active_epoch() == UINT64_MAX);
    CHECK(reads.load(std::memory_order_relaxed) > 0u);
    CHECK(retired_epochs == 500u);
    std::printf("  [PASS] EpochTracker lock-free concurrent reader/advance stress\n");
}

void test_smc_and_seh_unit_asan_safe() {
    const uint8_t d1[6] = {0xB8, 1, 0, 0, 0, 0xC3};
    const uint8_t d2[6] = {0xB8, 2, 0, 0, 0, 0xC3};
    CHECK(SmcGuard::fnv1a_64(d1, sizeof(d1)) != SmcGuard::fnv1a_64(d2, sizeof(d2)));

#ifdef OPENROSETTA_ASAN_ENABLED
    CPUState st{};
    st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 0x1122334455667788ULL;
    st.gpr[static_cast<uint8_t>(X86Reg::R12)] = 0xAABBCCDDEEFF0011ULL;
    ARM64EC_NT_CONTEXT ctx{};
    cpu_state_to_arm64ec_context(st, ctx);
    CHECK(ctx.X8 == st.gpr[0] && ctx.X19 == st.gpr[12]);
    CPUState rt_st{};
    arm64ec_context_to_cpu_state(ctx, rt_st);
    CHECK(rt_st.gpr[0] == st.gpr[0] && rt_st.gpr[12] == st.gpr[12]);

    DarwinSyscallDispatcher disp;
    std::atomic<bool> promoted{false};
    disp.set_on_concurrency_callback([&]() { promoted.store(true, std::memory_order_release); });
    disp.set_bsdthread_create_callback([](uint64_t f, uint64_t, uint64_t, uint64_t) -> int64_t {
        return f == 0x1000ULL ? 42LL : -1LL;
    });
    CPUState sys{};
    sys.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 0x02000168ULL;
    sys.gpr[static_cast<uint8_t>(X86Reg::RDI)] = 0x1000ULL;
    CHECK(disp.dispatch(sys));
    CHECK(promoted.load(std::memory_order_acquire));
    CHECK(sys.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 42ULL);
    std::printf("  [PASS] SmcGuard FNV-1a + ARM64EC/SEH structs + bsdthread_create dispatch (ASan)\n");
#else
    WineConfig cfg{};
    cfg.tier0_only = true;
    WineRuntime rt(cfg);

    bool callback_hit = false;
    rt.set_seh_handler([&](WIN64_EXCEPTION_RECORD& rec, ARM64EC_NT_CONTEXT& ctx) -> bool {
        if (rec.ExceptionCode == kStatusIllegalInstruction) {
            callback_hit = true;
            ctx.X8 = 0x55AAULL;
            ctx.Pc = 0xDEAD0000DEAD0000ULL;
            return true;
        }
        return false;
    });

    ARM64EC_NT_CONTEXT amd64_ctx{};
    amd64_ctx.Pc = 0x10000ULL;
    WIN64_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = kStatusIllegalInstruction;
    rec.ExceptionAddress = amd64_ctx.Pc;
    CHECK(rt.process_exceptions(nullptr, &rec, &amd64_ctx, nullptr, 0ULL));
    CHECK(callback_hit);
    CHECK(amd64_ctx.X8 == 0x55AAULL);
    CHECK(rt.stats().seh_exceptions_handled == 1u);
    std::printf("  [PASS] SmcGuard FNV-1a + WineRuntime SEH unit dispatch\n");
#endif
}

#ifndef OPENROSETTA_ASAN_ENABLED
void test_jit_arena_mt_epoch_reclamation() {
    // Tight 64 KiB arena intentionally forces frequent rotations & epoch-gated reclamation
    JitArena arena(64u * 1024u);
    CHECK(arena.valid());

    // Distinct tiny x86_64 function per thread: mov eax, edi; add eax, (tid+1); ret
    constexpr int kThreads = 4;
    uint8_t* fns[kThreads]{};
    for (int t = 0; t < kThreads; ++t) {
        void* p = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(p != MAP_FAILED);
        fns[t] = static_cast<uint8_t*>(p);
        const uint8_t bytes[] = {
            0x89u, 0xF8u,                                           // mov eax, edi
            0x83u, 0xC0u, static_cast<uint8_t>(t + 1),              // add eax, (t+1)
            0xC3u,                                                  // ret
        };
        std::memcpy(fns[t], bytes, sizeof(bytes));
    }

    DirectHostMemoryView mem;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;

    std::atomic<int> ready{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            Tier2Compiler comp(arena);
            alignas(16) uint8_t stack[1024]{};
            const uint64_t sentinel = 0xCAFE000000000000ULL;
            ready.fetch_add(1, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < kThreads) {}

            for (int iter = 0; iter < 300; ++iter) {
                auto guard = arena.enter_epoch();
                CompiledUnit unit{};
                if (arena.used() + 8192u > arena.capacity()) {
                    arena.retire_and_reset();
                }
                while (!comp.compile_region(reinterpret_cast<uint64_t>(fns[t]), mem, ecfg, unit, 8)) {
                    arena.retire_and_reset();
                }
                CHECK(arena.contains_code(reinterpret_cast<uint64_t>(unit.entry_code)));
                std::memcpy(stack + 512, &sentinel, 8);
                CPUState st{};
                st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack + 512);
                st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = static_cast<uint64_t>(iter);
                st.rip = unit.start_rip;
                Tier2Compiler::execute(st, unit);
                (void)guard;
                CHECK(st.rip == sentinel);
                CHECK(static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]) ==
                      static_cast<uint32_t>(iter + t + 1));
                (void)arena.reclaim_quiescent();
            }
        });
    }

    for (auto& w : workers) w.join();
    (void)arena.reclaim_quiescent();
    CHECK(arena.epoch_tracker().is_quiescent());
    CHECK(arena.retired_count() == 0u);
    CHECK(arena.reclaimed_count() > 0u);

    for (int t = 0; t < kThreads; ++t) munmap(fns[t], 4096u);
    std::printf("  [PASS] Multi-threaded JitArena compile/execute/retire/reclaim (reclaimed=%zu)\n",
                arena.reclaimed_count());
}

void test_wine_runtime_mt_concurrent_flushes() {
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 2u;
    cfg.jit_arena_bytes = 512u * 1024u;
    WineRuntime rt(cfg);

    // Guest function: mov rax, rdi; imul rax, rax, 3; add rax, 7; ret
    void* code_pg = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(code_pg != MAP_FAILED);
    const uint8_t fn_bytes[] = {
        0x48u, 0x89u, 0xF8u,              // mov rax, rdi
        0x48u, 0x6Bu, 0xC0u, 0x03u,       // imul rax, rax, 3
        0x48u, 0x83u, 0xC0u, 0x07u,       // add rax, 7
        0xC3u,                            // ret
    };
    std::memcpy(code_pg, fn_bytes, sizeof(fn_bytes));
    const uint64_t fn_va = reinterpret_cast<uint64_t>(code_pg);

    std::atomic<bool> stop{false};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
        workers.emplace_back([&, t]() {
            alignas(16) uint8_t stack[2048]{};
            for (int iter = 0; iter < 150; ++iter) {
                ARM64EC_NT_CONTEXT ctx{};
                ctx.Sp = reinterpret_cast<uint64_t>(stack + 1024);
                const uint64_t arg = static_cast<uint64_t>(t * 1000 + iter);
                // Windows ARM64EC RDI maps to X26 in ARM64EC_NT_CONTEXT
                ctx.X26 = arg;
                CHECK(rt.call_x64(nullptr, fn_va, &ctx));
                CHECK(ctx.X8 == arg * 3ULL + 7ULL);
            }
        });
    }

    std::thread flusher([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            rt.flush_all_caches();
            std::this_thread::yield();
        }
    });

    for (auto& w : workers) w.join();
    stop.store(true, std::memory_order_release);
    flusher.join();
    CHECK(rt.jit_arena().reclaim_quiescent() || rt.jit_arena().retired_count() == 0u);
    CHECK(rt.jit_arena().epoch_tracker().is_quiescent());

    munmap(code_pg, 4096u);
    std::printf("  [PASS] WineRuntime 4-thread concurrent execution + live cache flushes\n");
}
#endif

}  // namespace

int main() {
    test_epoch_tracker_concurrent_asan_safe();
    test_smc_and_seh_unit_asan_safe();
#ifndef OPENROSETTA_ASAN_ENABLED
    test_jit_arena_mt_epoch_reclamation();
    test_wine_runtime_mt_concurrent_flushes();
#endif
    std::printf("test_mt_jit_epoch: PASS\n");
    return 0;
}
