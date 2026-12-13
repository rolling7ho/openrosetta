// Spec: ADR-003 §4.7 & EXP-002 (Live 16 KiB PROT_READ SIGBUS SMC Runtime Coherency + Hash Downgrade)

#include "openrosetta/core/smc_guard.hpp"
#include "openrosetta/macos/runtime.hpp"
#include "openrosetta/wine/wine_bridge.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

using namespace openrosetta::core;
using namespace openrosetta::macos;
using namespace openrosetta::wine;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

void test_wine_runtime_live_smc() {
    SmcGuard::reset_for_testing();
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.enable_smc_guard = true;
    cfg.tier2_promote_threshold = 2u;

    WineRuntime rt(cfg);

    void* guest_page = mmap(nullptr, SmcGuard::kPage16K, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(guest_page != MAP_FAILED);

    auto* code = static_cast<uint8_t*>(guest_page);
    auto patch_ret_imm = [&](uint32_t v) {
        code[0] = 0xB8u;  // mov eax, imm32
        std::memcpy(code + 1, &v, 4);
        code[5] = 0xC3u;  // ret
    };

    const uint64_t guest_va = reinterpret_cast<uint64_t>(code);
    // Run 22 iterations overwriting the imm32 in place:
    //   - Page starts tracked as PROT_READ after initial compile
    //   - Writes trigger hardware SIGBUS (esr WnR=1) invalidation
    //   - Write #16 within 1s triggers hash-mode downgrade; iterations #17..#22 continue
    //     observing updated values cleanly via FNV-1a verification without SIGBUS traps.
    for (uint32_t iter = 1u; iter <= 22u; ++iter) {
        patch_ret_imm(1000u + iter);
        ARM64EC_NT_CONTEXT ctx{};
        uint8_t stack[4096]{};
        ctx.Sp = reinterpret_cast<uint64_t>(stack + 2048);
        CHECK(rt.call_x64(nullptr, guest_va, &ctx));
        CHECK(static_cast<uint32_t>(ctx.X8) == 1000u + iter);
    }

    const WineStats wst = rt.stats();
    const SmcStats sst = SmcGuard::stats();
    CHECK(wst.smc_invalidations >= 20u);
    CHECK(sst.sigbus_faults == SmcGuard::kHashDowngradeThreshold);
    CHECK(sst.pages_downgraded_to_hash >= 1u);

    SmcGuard::untrack_page(guest_va);
    munmap(guest_page, SmcGuard::kPage16K);
    std::printf("  [PASS] WineRuntime live 16 KiB SMC invalidations=%llu sigbus=%llu downgraded=%llu\n",
                static_cast<unsigned long long>(wst.smc_invalidations),
                static_cast<unsigned long long>(sst.sigbus_faults),
                static_cast<unsigned long long>(sst.pages_downgraded_to_hash));
}

void test_macos_runtime_live_smc() {
    SmcGuard::reset_for_testing();
    RuntimeConfig cfg{};
    cfg.tso_mode = TsoMode::Strict;
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.enable_smc_guard = true;
    cfg.tier2_promote_threshold = 2u;

    MacOSRuntime rt(cfg);

    void* guest_page = mmap(nullptr, SmcGuard::kPage16K, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(guest_page != MAP_FAILED);

    auto* code = static_cast<uint8_t*>(guest_page);
    auto patch_fn = [&](uint32_t imm) {
        // mov eax, imm32; ret
        code[0] = 0xB8u;
        std::memcpy(code + 1, &imm, 4);
        code[5] = 0xC3u;
    };

    const uint64_t fn_va = reinterpret_cast<uint64_t>(code);
    for (uint32_t iter = 1u; iter <= 20u; ++iter) {
        patch_fn(700u + iter);
        CPUState st{};
        st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = iter;
        rt.call_guest(fn_va, st);
        CHECK(static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]) == 700u + iter);
    }

    const RuntimeStats mst = rt.stats();
    const SmcStats sst = SmcGuard::stats();
    CHECK(mst.smc_invalidations >= 18u);
    CHECK(sst.sigbus_faults >= 16u);
    CHECK(sst.pages_downgraded_to_hash >= 1u);

    SmcGuard::untrack_page(fn_va);
    munmap(guest_page, SmcGuard::kPage16K);
    std::printf("  [PASS] MacOSRuntime live 16 KiB SMC invalidations=%llu sigbus=%llu downgraded=%llu\n",
                static_cast<unsigned long long>(mst.smc_invalidations),
                static_cast<unsigned long long>(sst.sigbus_faults),
                static_cast<unsigned long long>(sst.pages_downgraded_to_hash));
}

}  // namespace

int main() {
    test_wine_runtime_live_smc();
    test_macos_runtime_live_smc();
    std::printf("test_live_smc_runtime: PASS\n");
    return 0;
}
