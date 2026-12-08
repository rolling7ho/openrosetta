// Spec: ADR-001 (G32_BASE 4 GiB + 64 KiB Aperture, mach_vm_remap Zero-Copy Alias)
// Spec: ADR-004 & EXP-005 / EXP-009 (32-bit WoW64 G32 Pointer Translation)

#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/wine/arm64ec_abi.hpp"
#include "openrosetta/wine/wine_bridge.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

using namespace openrosetta::core;
using namespace openrosetta::wine;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

int main() {
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 2u;
    cfg.reserve_g32_window = true;

    WineRuntime rt(cfg);
    CHECK(rt.g32_base() != 0);
    CHECK(rt.widen_g32_ptr(0) == 0ULL);
    CHECK(rt.narrow_g32_ptr(0ULL) == 0u);
    CHECK(rt.narrow_g32_ptr(rt.widen_g32_ptr(0x12345678u)) == 0x12345678u);

    // 1. Verify G32 KUSER_SHARED_DATA mirror at G32_BASE + 0x7FFE0000
    const uint64_t g32_kuser = rt.widen_g32_ptr(static_cast<uint32_t>(kWin32KuserSharedDataVA));
    const auto* kuser = reinterpret_cast<const KUserSharedDataPage*>(g32_kuser);
    CHECK(kuser->TickCountMultiplier == 0x0FA00000u);

    // 2. Test mach_vm_remap zero-copy aliasing (EXP-005 Path A) from >4 GiB host GPU/staging page
    void* host_buf = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(host_buf != MAP_FAILED);
    auto* host_u64 = static_cast<uint64_t*>(host_buf);
    host_u64[0] = 0x1122334455667788ULL;
    host_u64[1] = 0xAABBCCDDEEFF0011ULL;

    const uint32_t aliased32 = rt.remap_into_g32(host_buf, 16384u, 0x20000000u);
    CHECK(aliased32 == 0x20000000u);
    auto* alias_u64 = reinterpret_cast<volatile uint64_t*>(rt.widen_g32_ptr(aliased32));
    CHECK(alias_u64[0] == 0x1122334455667788ULL);

    // Mutate high host pointer -> 32-bit G32 alias sees update immediately without copy
    host_u64[0] = 0xCAFEBABE00000042ULL;
    CHECK(alias_u64[0] == 0xCAFEBABE00000042ULL);

    // 3. Execute translated guest code operating inside G32_BASE (reading aliased32 & stack32)
    void* guest_code_page = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(guest_code_page != MAP_FAILED);
    // Code: mov eax, dword ptr [ecx]; add eax, 8; ret  (x86 bytes: 8B 01 83 C0 08 C3)
    uint8_t* code_src = static_cast<uint8_t*>(guest_code_page);
    const uint8_t insns[6] = { 0x8B, 0x01, 0x83, 0xC0, 0x08, 0xC3 };
    std::memcpy(code_src, insns, sizeof(insns));
    const uint32_t code32 = rt.remap_into_g32(guest_code_page, 16384u, 0x30000000u);
    CHECK(code32 == 0x30000000u);

    // Also map a 16 KiB guest stack inside G32_BASE
    void* stack_host = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(stack_host != MAP_FAILED);
    const uint32_t stack32 = rt.remap_into_g32(stack_host, 16384u, 0x40000000u);
    CHECK(stack32 == 0x40000000u);

    const uint64_t stop32 = 0x50000000ULL;

    // Exercise Tier-1 -> Tier-2 execution directly against G32_BASE widened addresses (mach_vm_remap alias)
    const uint64_t code64 = rt.widen_g32_ptr(code32);
    const uint64_t stack64 = rt.widen_g32_ptr(stack32);
    const uint64_t alias64 = rt.widen_g32_ptr(aliased32);
    for (int iter = 0; iter < 4; ++iter) {
        CPUState st{};
        const uint64_t rsp64 = stack64 + 16384u - 64u;
        std::memcpy(reinterpret_cast<void*>(rsp64), &stop32, 8);
        st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = rsp64;
        st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = alias64;
        st.rip = code64;
        CHECK(rt.execute_loop(st, stop32, false));
        CHECK((st.gpr[static_cast<uint8_t>(X86Reg::RAX)] & 0xFFFFFFFFULL) == 0x0000004Au);
    }
    // Verify Tier-0 DirectHostMemoryView(g32_base) reads and writes pure 32-bit offsets cleanly
    {
        DirectHostMemoryView g32_mem(rt.g32_base());
        CPUState st{};
        const uint32_t rsp32 = stack32 + 16384u - 64u;
        g32_mem.write(rsp32, &stop32, 8);
        st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = rsp32;
        st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = aliased32;
        st.rip = code32;
        CHECK(Tier0Interpreter::run_until(st, g32_mem, stop32, 64) == ExitReason::Returned);
        CHECK((st.gpr[static_cast<uint8_t>(X86Reg::RAX)] & 0xFFFFFFFFULL) == 0x0000004Au);
    }
    CHECK(rt.stats().tier2_entries >= 1);

    munmap(stack_host, 16384u);
    munmap(guest_code_page, 16384u);
    munmap(host_buf, 16384u);

    std::printf(
        "test_personality_wine_g32_wow64: PASS (g32_base=0x%llx alias32=0x%x tier2_entries=%llu)\n",
        static_cast<unsigned long long>(rt.g32_base()),
        aliased32,
        static_cast<unsigned long long>(rt.stats().tier2_entries));
    return 0;
}
