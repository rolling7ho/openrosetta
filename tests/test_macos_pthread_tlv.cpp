// Spec: ADR-006 (Personality A Multi-Threaded pthread_create, bsdthread_create, TLV, and TSO Auto-Promotion)

#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/macos/darwin_syscalls.hpp"
#include "openrosetta/macos/runtime.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

using namespace openrosetta::core;
using namespace openrosetta::macos;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <guest_pthread_x86_64>\n", argv[0]);
        return 2;
    }

    RuntimeConfig cfg{};
    cfg.tso_mode = TsoMode::Auto;
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 2u;

    MacOSRuntime rt(cfg);
    CHECK(rt.effective_strict_tso() == false);

    LoadError err = LoadError::None;
    std::string msg;
    CHECK(rt.load_executable(argv[1], err, msg));

    char* guest_argv[] = {argv[1], nullptr};
    char* guest_envp[] = {nullptr};
    const int exit_code = rt.run_main(1, guest_argv, guest_envp);
    CHECK(exit_code == 0);

    const RuntimeStats st = rt.stats();
    CHECK(rt.effective_strict_tso() == true);
    CHECK(st.strict_tso_promotions == 1u);
    CHECK(st.guest_threads_spawned >= 4u);
    CHECK(st.tier2_entries >= 1u);

    // Also test SYS_bsdthread_create (0x02000168) directly on DarwinSyscallDispatcher
    std::atomic<bool> promoted{false};
    std::atomic<int> bsd_spawned{0};
    DarwinSyscallDispatcher disp;
    disp.set_on_concurrency_callback([&]() { promoted.store(true, std::memory_order_release); });
    disp.set_bsdthread_create_callback([&](uint64_t func, uint64_t arg, uint64_t stack, uint64_t pt) -> int64_t {
        if (func == 0x11110000ULL && arg == 0x22220000ULL && stack == 0x33330000ULL && pt == 0x44440000ULL) {
            bsd_spawned.fetch_add(1, std::memory_order_relaxed);
            return 999LL;
        }
        return -1LL;
    });
    CPUState sys_st{};
    sys_st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 0x02000168ULL;  // BSD 360 = bsdthread_create
    sys_st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = 0x11110000ULL;
    sys_st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = 0x22220000ULL;
    sys_st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = 0x33330000ULL;
    sys_st.gpr[static_cast<uint8_t>(X86Reg::R10)] = 0x44440000ULL;
    CHECK(disp.dispatch(sys_st));
    CHECK(promoted.load(std::memory_order_acquire));
    CHECK(bsd_spawned.load(std::memory_order_relaxed) == 1);
    CHECK((sys_st.rflags & rflags::CF) == 0ULL);
    CHECK(sys_st.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 999ULL);

    std::printf(
        "test_macos_pthread_tlv: PASS (promotions=%llu spawned=%llu tier1=%llu tier2=%llu)\n",
        static_cast<unsigned long long>(st.strict_tso_promotions),
        static_cast<unsigned long long>(st.guest_threads_spawned),
        static_cast<unsigned long long>(st.tier1_entries),
        static_cast<unsigned long long>(st.tier2_entries));
    return 0;
}
