// Spec: ADR-003 (Tier-1 MAP_JIT Compilation, Dead-Flag Elimination, Static Stack TSO Elision, KUSER Rewrite)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace openrosetta::core;

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

int main() {
    JitArena arena(1024 * 1024);
    CHECK(arena.valid());
    Tier1Compiler compiler(arena);
    DirectHostMemoryView host_mem;

    // Test 1: Multi-block x86_64 loop computing sum(1..N) + stack store/load + CALL/RET
    // Guest stack frame + loop reading/writing [RSP+8] (elided via LocalStack TSO)
    //
    // Function layout (entry at +0):
    //   mov qword ptr [rsp+8], 0     ; 48 C7 44 24 08 00 00 00 00  (9 bytes) -> sum = 0
    //   mov rcx, 100                 ; 48 C7 C1 64 00 00 00        (7 bytes) -> n = 100
    // loop (+16):
    //   add qword ptr [rsp+8], rcx   ; 48 01 4C 24 08              (5 bytes)
    //   sub rcx, 1                   ; 48 83 E9 01                 (4 bytes)
    //   jnz loop                     ; 75 F5                       (2 bytes) -> target +16 (next=+27, -11=0xF5)
    //   mov rax, qword ptr [rsp+8]   ; 48 8B 44 24 08              (5 bytes)
    //   ret                          ; C3                          (1 byte)
    static constexpr uint8_t kLoopCode[] = {
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0xC1, 0x64, 0x00, 0x00, 0x00,
        0x48, 0x01, 0x4C, 0x24, 0x08,
        0x48, 0x83, 0xE9, 0x01,
        0x75, 0xF5,
        0x48, 0x8B, 0x44, 0x24, 0x08,
        0xC3,
    };

    alignas(16) uint8_t stack_buf[256]{};
    const uint64_t code_va = reinterpret_cast<uint64_t>(kLoopCode);
    const uint64_t sp_va = reinterpret_cast<uint64_t>(stack_buf + 128);
    // Push sentinel return address = 0 onto guest stack
    std::memset(stack_buf, 0, sizeof(stack_buf));

    CompiledUnit unit1{};
    ElisionConfig cfg1{};
    CHECK(compiler.compile_region(code_va, host_mem, cfg1, unit1));
    CHECK(unit1.stats.mem_ops_elided_stack >= 3);  // [rsp+8] write, read-modify-write, read, ret
    CHECK(unit1.stats.dead_flags_eliminated >= 1);  // add flags overwritten by dec before jnz

    CPUState s1{};
    s1.gpr[static_cast<uint8_t>(X86Reg::RSP)] = sp_va;
    s1.rip = code_va;
    Tier1Compiler::execute(s1, unit1);

    // Cross-check identical loop under Tier-0 interpreter
    CPUState s0{};
    s0.gpr[static_cast<uint8_t>(X86Reg::RSP)] = sp_va;
    s0.rip = code_va;
    ExitReason r0 = Tier0Interpreter::run_until(s0, host_mem, 0, 10000);
    CHECK(r0 == ExitReason::Returned);

    CHECK(s1.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 5050);
    CHECK(s0.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 5050);
    CHECK(s1.rip == 0 && s0.rip == 0);

    // Test 2: Static KUSER_SHARED_DATA (0x7ffe0320) read rewrite (0 fault traps)
    //   mov eax, dword ptr [0x7ffe0320] ; 8B 04 25 20 03 FE 7F (7 bytes)
    //   ret                             ; C3                   (1 byte)
    static constexpr uint8_t kKuserCode[] = {
        0x8B, 0x04, 0x25, 0x20, 0x03, 0xFE, 0x7F,
        0xC3,
    };
    alignas(16) uint8_t fake_kuser[4096]{};
    const uint32_t expected_tick = 0xCAFEBABEu;
    std::memcpy(fake_kuser + 0x320, &expected_tick, sizeof(expected_tick));

    CompiledUnit unit2{};
    CHECK(compiler.compile_region(reinterpret_cast<uint64_t>(kKuserCode), host_mem, cfg1, unit2));
    CHECK(unit2.stats.special_pages_rewritten == 1);

    CPUState sk{};
    sk.gpr[static_cast<uint8_t>(X86Reg::RSP)] = sp_va;
    sk.host_kuser_shared_data = reinterpret_cast<uint64_t>(fake_kuser);
    sk.rip = reinterpret_cast<uint64_t>(kKuserCode);
    Tier1Compiler::execute(sk, unit2);
    CHECK(sk.gpr[static_cast<uint8_t>(X86Reg::RAX)] == expected_tick);

    // Test 3: Intra-region CALL + RET Fibonacci/helper test
    // +0: mov rcx, 21         ; 48 C7 C1 15 00 00 00 (7)
    // +7: call +3 (helper +15); E8 03 00 00 00       (5)
    // +12: add rax, 100       ; 48 83 C0 64          (4) -> total 16 bytes -> helper at +16!
    // Wait: fix call rel32: caller next = +12, helper at +17 -> +5! Put ret at +16!
    // +16: ret                ; C3                   (1)
    // +17 (helper):
    //   lea rax, [rcx + rcx*2]; 48 8D 04 49          (4) -> RAX = 3*RCX = 63
    //   ret                   ; C3                   (1)
    static constexpr uint8_t kCallCode[] = {
        0x48, 0xC7, 0xC1, 0x15, 0x00, 0x00, 0x00,
        0xE8, 0x05, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC0, 0x64,
        0xC3,
        0x48, 0x8D, 0x04, 0x49,
        0xC3,
    };
    CompiledUnit unit3{};
    CHECK(compiler.compile_region(reinterpret_cast<uint64_t>(kCallCode), host_mem, cfg1, unit3));
    CPUState sc{};
    sc.gpr[static_cast<uint8_t>(X86Reg::RSP)] = sp_va;
    sc.rip = reinterpret_cast<uint64_t>(kCallCode);
    Tier1Compiler::execute(sc, unit3);
    CHECK(sc.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 163);

    std::printf("test_tier1_jit: PASS (sum=%llu elided_stack=%u dead_flags=%u kuser=0x%llx call=%llu code_bytes=%zu)\n",
                (unsigned long long)s1.gpr[0],
                unit1.stats.mem_ops_elided_stack,
                unit1.stats.dead_flags_eliminated,
                (unsigned long long)sk.gpr[0],
                (unsigned long long)sc.gpr[0],
                unit1.code_bytes);
    return 0;
}
