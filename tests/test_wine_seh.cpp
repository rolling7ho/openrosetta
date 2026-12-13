// Spec: ADR-003 §4.5 & ADR-004 (ResetToConsistentState, ProcessExceptions, Win64 SEH, Guard Page Unwinding)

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

namespace {

void test_access_violation_recovery(bool tier2) {
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = tier2;
    cfg.tier2_promote_threshold = 1u;
    WineRuntime rt(cfg);
    CHECK(rt.install_seh_signal_handler());

    void* page = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(page != MAP_FAILED);
    auto* code = static_cast<uint8_t*>(page);

    // Function 1 (at +0x00): sets R12, loads XMM3 from [rdi], then dereferences NULL pointer [rax]:
    //   0x00: mov rax, [rdi]             (48 8B 07)     ; dummy warmup or movups xmm3, [rdi]
    //   0x00: movups xmm3, [rdi]         (0F 10 1F)     (3 bytes)
    //   0x03: mov r12, 0x1122334455667788 (49 BC <8>)   (10 bytes)
    //   0x0D: xor eax, eax               (31 C0)        (2 bytes)
    //   0x0F: mov eax, [rax]             (8B 00)        (2 bytes) <- FAULTS at page+0x0F!
    //   0x11: ret                        (C3)
    // SEH __except target (at +0x40):
    //   0x40: mov rax, 0xCAFE0001        (48 B8 <0xCAFE0001>)
    //   0x4A: ret                        (C3)
    const uint64_t r12_val = 0x1122334455667788ULL;
    const uint64_t ret_val = 0xCAFE0001ULL;
    size_t pos = 0;
    code[pos++] = 0x0Fu; code[pos++] = 0x10u; code[pos++] = 0x1Fu;  // movups xmm3, [rdi]
    code[pos++] = 0x49u; code[pos++] = 0xBCu;                       // mov r12, imm64
    std::memcpy(code + pos, &r12_val, 8); pos += 8;
    code[pos++] = 0x31u; code[pos++] = 0xC0u;                       // xor eax, eax
    const uint64_t fault_rip = reinterpret_cast<uint64_t>(code + pos);
    code[pos++] = 0x8Bu; code[pos++] = 0x00u;                       // mov eax, [rax]
    code[pos++] = 0xC3u;

    const uint64_t handler_rip = reinterpret_cast<uint64_t>(code + 0x40u);
    size_t hpos = 0x40u;
    code[hpos++] = 0x48u; code[hpos++] = 0xB8u;                     // mov rax, imm64
    std::memcpy(code + hpos, &ret_val, 8); hpos += 8;
    code[hpos++] = 0xC3u;

    alignas(16) uint8_t xmm_seed[16] = {
        0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00,0xFE,0xED};
    alignas(16) uint8_t data_area[64]{};
    std::memcpy(data_area, xmm_seed, 16);

    bool caught = false;
    uint64_t seen_r12 = 0;
    uint8_t seen_xmm3[16]{};
    uint64_t seen_addr = 0;
    rt.set_seh_handler([&](WIN64_EXCEPTION_RECORD& rec, ARM64EC_NT_CONTEXT& ctx) -> bool {
        if (rec.ExceptionCode == kStatusAccessViolation) {
            caught = true;
            seen_addr = rec.ExceptionAddress;
            seen_r12 = ctx.X19;  // ARM64EC R12 -> X19
            std::memcpy(seen_xmm3, &ctx.V[3], 16);
            ctx.Pc = handler_rip;
            return true;
        }
        return false;
    });

    alignas(16) uint8_t stack[4096]{};
    // Warm twice if Tier 2 (promote_threshold=1 promotes on 2nd entry). Actually start directly at fault:
    for (int pass = 0; pass < (tier2 ? 2 : 1); ++pass) {
        caught = false;
        seen_r12 = 0;
        std::memset(seen_xmm3, 0, 16);
        seen_addr = 0;

        ARM64EC_NT_CONTEXT ctx{};
        ctx.Sp = reinterpret_cast<uint64_t>(stack + 2048);
        ctx.X26 = reinterpret_cast<uint64_t>(data_area);  // RDI = data_area
        CHECK(rt.call_x64(nullptr, reinterpret_cast<uint64_t>(code), &ctx));
        CHECK(caught);
        CHECK(seen_addr == fault_rip);
        CHECK(seen_r12 == r12_val);
        CHECK(std::memcmp(seen_xmm3, xmm_seed, 16) == 0);
        CHECK(ctx.X8 == ret_val);
    }

    if (tier2) {
        CHECK(rt.stats().tier2_entries >= 1u);
    }
    rt.remove_seh_signal_handler();
    munmap(page, 16384u);
    std::printf("  [PASS] Live STATUS_ACCESS_VIOLATION SEH recovery (Tier %d, exact RIP + R12 + XMM3)\n",
                tier2 ? 2 : 1);
}

void test_stack_guard_page_expansion(bool tier2) {
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = tier2;
    cfg.tier2_promote_threshold = 1u;
    WineRuntime rt(cfg);
    CHECK(rt.install_seh_signal_handler());

    // 4-page (64 KiB) Windows-style stack:
    //   page 0: DeallocationStack bottom (PROT_NONE)
    //   page 1: reserve (PROT_NONE)
    //   page 2: current guard page (PROT_NONE)
    //   page 3: committed top page (PROT_READ | PROT_WRITE)
    constexpr size_t kPg = 16384u;
    void* stack_mem = mmap(nullptr, 4u * kPg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(stack_mem != MAP_FAILED);
    auto* sb = static_cast<uint8_t*>(stack_mem);
    CHECK(mprotect(sb + 0 * kPg, 3u * kPg, PROT_NONE) == 0);

    const uint64_t dealloc = reinterpret_cast<uint64_t>(sb);
    const uint64_t initial_limit = reinterpret_cast<uint64_t>(sb + 3u * kPg);
    const uint64_t stack_base = reinterpret_cast<uint64_t>(sb + 4u * kPg);
    rt.set_stack_bounds(stack_base, initial_limit, dealloc);

    // Guest code writes into page 2 (the guard page at R8), then reads it back into EAX:
    //   mov dword ptr [r8], 0x12345678  (41 C7 00 78 56 34 12)
    //   mov eax, dword ptr [r8]         (41 8B 00)
    //   ret                             (C3)
    void* code_pg = mmap(nullptr, kPg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(code_pg != MAP_FAILED);
    const uint8_t guest_bytes[] = {
        0x41u, 0xC7u, 0x00u, 0x78u, 0x56u, 0x34u, 0x12u,
        0x41u, 0x8Bu, 0x00u,
        0xC3u,
    };
    std::memcpy(code_pg, guest_bytes, sizeof(guest_bytes));

    ARM64EC_NT_CONTEXT ctx{};
    ctx.Sp = stack_base - 128u;
    ctx.X2 = reinterpret_cast<uint64_t>(sb + 2u * kPg + 64u);  // R8 points inside guard page 2!
    CHECK(rt.call_x64(nullptr, reinterpret_cast<uint64_t>(code_pg), &ctx));
    CHECK(static_cast<uint32_t>(ctx.X8) == 0x12345678u);
    CHECK(rt.stats().guard_page_expansions == 1u);

    rt.remove_seh_signal_handler();
    munmap(code_pg, kPg);
    munmap(stack_mem, 4u * kPg);
    std::printf("  [PASS] Live STATUS_GUARD_PAGE_VIOLATION transparent page commit + retry (Tier %d)\n",
                tier2 ? 2 : 1);
}

void test_ud2_and_div0_exceptions() {
    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 1u;
    WineRuntime rt(cfg);

    void* code_pg = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(code_pg != MAP_FAILED);
    auto* code = static_cast<uint8_t*>(code_pg);

    // 1. UD2 (0F 0B) at +0x00 -> caught at +0x40 (mov eax, 0x1111; ret)
    code[0] = 0x0Fu; code[1] = 0x0Bu;
    // 2. XOR EDX, EDX; MOV EAX, 100; XOR ECX, ECX; IDIV ECX (F7 F9) at +0x20 -> caught at +0x60
    const uint8_t div_code[] = {
        0x31u, 0xD2u,                          // xor edx, edx
        0xB8u, 0x64u, 0x00u, 0x00u, 0x00u,     // mov eax, 100
        0x31u, 0xC9u,                          // xor ecx, ecx
        0xF7u, 0xF9u,                          // idiv ecx  (at +0x29)
        0xC3u,
    };
    std::memcpy(code + 0x20u, div_code, sizeof(div_code));

    const uint8_t h_ud2[] = {0xB8u, 0x11u, 0x11u, 0x00u, 0x00u, 0xC3u};
    const uint8_t h_div[] = {0xB8u, 0x22u, 0x22u, 0x00u, 0x00u, 0xC3u};
    std::memcpy(code + 0x40u, h_ud2, sizeof(h_ud2));
    std::memcpy(code + 0x60u, h_div, sizeof(h_div));

    const uint64_t ud2_rip = reinterpret_cast<uint64_t>(code);
    const uint64_t div_rip = reinterpret_cast<uint64_t>(code + 0x29u);
    uint32_t last_code = 0;
    uint64_t last_addr = 0;
    rt.set_seh_handler([&](WIN64_EXCEPTION_RECORD& rec, ARM64EC_NT_CONTEXT& ctx) -> bool {
        last_code = rec.ExceptionCode;
        last_addr = rec.ExceptionAddress;
        if (rec.ExceptionCode == kStatusIllegalInstruction) {
            ctx.Pc = reinterpret_cast<uint64_t>(code + 0x40u);
            return true;
        }
        if (rec.ExceptionCode == kStatusIntegerDivideByZero) {
            ctx.Pc = reinterpret_cast<uint64_t>(code + 0x60u);
            return true;
        }
        return false;
    });

    alignas(16) uint8_t stack[4096]{};
    {
        ARM64EC_NT_CONTEXT ctx{};
        ctx.Sp = reinterpret_cast<uint64_t>(stack + 2048);
        CHECK(rt.call_x64(nullptr, ud2_rip, &ctx));
        CHECK(last_code == kStatusIllegalInstruction);
        CHECK(last_addr == ud2_rip);
        CHECK(static_cast<uint32_t>(ctx.X8) == 0x1111u);
    }
    {
        ARM64EC_NT_CONTEXT ctx{};
        ctx.Sp = reinterpret_cast<uint64_t>(stack + 2048);
        CHECK(rt.call_x64(nullptr, reinterpret_cast<uint64_t>(code + 0x20u), &ctx));
        CHECK(last_code == kStatusIntegerDivideByZero);
        CHECK(last_addr == div_rip);
        CHECK(static_cast<uint32_t>(ctx.X8) == 0x2222u);
    }

    munmap(code_pg, 16384u);
    std::printf("  [PASS] Synchronous UD2 (STATUS_ILLEGAL_INSTRUCTION) & IDIV 0 (STATUS_INTEGER_DIVIDE_BY_ZERO)\n");
}

}  // namespace

int main() {
    test_access_violation_recovery(false);
    test_access_violation_recovery(true);
    test_stack_guard_page_expansion(false);
    test_stack_guard_page_expansion(true);
    test_ud2_and_div0_exceptions();
    std::printf("test_wine_seh: PASS (all Win64 SEH + guard-page suites passed)\n");
    return 0;
}
