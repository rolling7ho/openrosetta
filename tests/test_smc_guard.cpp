// Spec: ADR-003 §4.7 & EXP-002 (16 KiB PROT_READ SIGBUS SMC Invalidation + Hash-Mode Downgrade Test)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/smc_guard.hpp"
#include "openrosetta/core/tier2_compiler.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

using namespace openrosetta::core;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

struct CachedSmcBlock {
    CompiledUnit unit{};
    size_t guest_bytes = 0;
    uint64_t epoch = 0;
    uint64_t code_hash = 0;
    bool hash_mode = false;
};

}  // namespace

int main() {
    CHECK(SmcGuard::install());
    SmcGuard::reset_for_testing();

    void* code_page = mmap(nullptr, SmcGuard::kPage16K, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(code_page != MAP_FAILED);

    void* writer_page = mmap(nullptr, SmcGuard::kPage16K, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(writer_page != MAP_FAILED);

    auto* guest_fn = static_cast<uint8_t*>(code_page);
    // Guest routine: mov eax, <imm32>; ret (6 bytes)
    auto write_imm_fn = [&](uint32_t imm) {
        guest_fn[0] = 0xB8;
        std::memcpy(guest_fn + 1, &imm, 4);
        guest_fn[5] = 0xC3;
    };
    write_imm_fn(42u);

    // Second guest routine on writer_page: mov dword ptr [rdi], esi; ret (3 bytes)
    auto* writer_fn = static_cast<uint8_t*>(writer_page);
    writer_fn[0] = 0x89;
    writer_fn[1] = 0x37;
    writer_fn[2] = 0xC3;

    JitArena arena(1024u * 1024u);
    Tier2Compiler comp(arena);
    DirectHostMemoryView mem;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;

    const uint64_t fn_va = reinterpret_cast<uint64_t>(guest_fn);
    const uint64_t writer_va = reinterpret_cast<uint64_t>(writer_fn);
    CompiledUnit writer_unit{};
    CHECK(comp.compile_region(writer_va, mem, ecfg, writer_unit, 8));

    auto compile_smc_block = [&](CachedSmcBlock& out) {
        out = CachedSmcBlock{};
        out.guest_bytes = 6;
        out.code_hash = SmcGuard::fnv1a_64(guest_fn, out.guest_bytes);
        CHECK(comp.compile_region(fn_va, mem, ecfg, out.unit, 8));
        out.epoch = SmcGuard::track_and_protect(fn_va, out.hash_mode);
    };

    alignas(16) uint8_t stack[1024]{};
    const uint64_t sentinel = 0xCAFE0000CAFE0000ULL;

    auto run_guest = [&](const CompiledUnit& u) -> uint32_t {
        std::memcpy(stack + 512, &sentinel, 8);
        CPUState st{};
        st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack + 512);
        st.rip = u.start_rip;
        Tier2Compiler::execute(st, u);
        CHECK(st.rip == sentinel);
        return static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
    };

    auto run_writer = [&](uint32_t new_imm) {
        std::memcpy(stack + 512, &sentinel, 8);
        CPUState st{};
        st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack + 512);
        st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = fn_va + 1u;  // Patches imm32 inside mov eax, imm32
        st.gpr[static_cast<uint8_t>(X86Reg::RSI)] = new_imm;
        st.rip = writer_unit.start_rip;
        Tier2Compiler::execute(st, writer_unit);
        CHECK(st.rip == sentinel);
    };

    // 1. Initial execution -> 42
    CachedSmcBlock blk{};
    compile_smc_block(blk);
    CHECK(!blk.hash_mode);
    CHECK(SmcGuard::is_valid(fn_va, blk.guest_bytes, blk.epoch, blk.code_hash, blk.hash_mode));
    CHECK(run_guest(blk.unit) == 42u);

    // 2. Guest writes 99 into protected page -> triggers hardware SIGBUS WnR=1 -> invalidates block
    run_writer(99u);
    SmcStats st1 = SmcGuard::stats();
    CHECK(st1.sigbus_faults == 1u);
    CHECK(!SmcGuard::is_valid(fn_va, blk.guest_bytes, blk.epoch, blk.code_hash, blk.hash_mode));

    compile_smc_block(blk);
    CHECK(!blk.hash_mode);
    CHECK(run_guest(blk.unit) == 99u);

    // 3. Churn 20 self-modifications (100..119):
    //    Write #16 triggers hash-mode downgrade; writes #17..#20 cause ZERO further SIGBUS faults
    //    yet hash verification catches every code change cleanly.
    for (uint32_t val = 100u; val < 120u; ++val) {
        if (arena.used() + 65536u > arena.capacity()) arena.reset();
        run_writer(val);
        CHECK(!SmcGuard::is_valid(fn_va, blk.guest_bytes, blk.epoch, blk.code_hash, blk.hash_mode));
        compile_smc_block(blk);
        CHECK(run_guest(blk.unit) == val);
    }

    SmcStats final_st = SmcGuard::stats();
    CHECK(final_st.sigbus_faults == SmcGuard::kHashDowngradeThreshold);
    CHECK(final_st.pages_downgraded_to_hash == 1u);
    CHECK(blk.hash_mode);

    std::printf(
        "test_smc_guard: sigbus_faults=%llu hash_downgrades=%llu final_rax=119 PASS\n",
        (unsigned long long)final_st.sigbus_faults,
        (unsigned long long)final_st.pages_downgraded_to_hash);

    SmcGuard::untrack_page(fn_va);
    SmcGuard::uninstall();
    munmap(code_page, SmcGuard::kPage16K);
    munmap(writer_page, SmcGuard::kPage16K);
    return 0;
}
