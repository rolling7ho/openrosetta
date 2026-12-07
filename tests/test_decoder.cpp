// Spec: Intel 64 SDM Vol. 2A (Instruction Decode Verification) & ADR-003 (x18 Ban)

#include "openrosetta/core/arm64_emitter.hpp"
#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/ssa_ir.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace openrosetta::core;

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

int main() {
    // 1. Verify arithmetic decode: 48 01 D8 -> add rax, rbx
    {
        const uint8_t code[] = {0x48, 0x01, 0xD8};
        auto d = decode_x86_64(code, 0x1000);
        CHECK(d.has_value());
        CHECK(d->op == InstOp::Add);
        CHECK(d->length == 3);
        CHECK(d->op_size == 8);
        CHECK(d->ops[0].kind == OperandKind::Reg && d->ops[0].reg == static_cast<uint8_t>(X86Reg::RAX));
        CHECK(d->ops[1].kind == OperandKind::Reg && d->ops[1].reg == static_cast<uint8_t>(X86Reg::RBX));
    }

    // 2. Verify high-byte register without REX: 00 E0 -> add al, ah
    {
        const uint8_t code[] = {0x00, 0xE0};
        auto d = decode_x86_64(code, 0x1000);
        CHECK(d.has_value());
        CHECK(d->op == InstOp::Add);
        CHECK(d->op_size == 1);
        CHECK(!d->ops[0].high_byte && d->ops[0].reg == 0);
        CHECK(d->ops[1].high_byte && d->ops[1].reg == 0);  // AH
    }

    // 3. Verify REX SIL/SPL distinction: 40 00 F0 -> add al, sil (not dh)
    {
        const uint8_t code[] = {0x40, 0x00, 0xF0};
        auto d = decode_x86_64(code, 0x1000);
        CHECK(d.has_value());
        CHECK(!d->ops[1].high_byte && d->ops[1].reg == static_cast<uint8_t>(X86Reg::RSI));
    }

    // 4. Verify RIP-relative + KUSER_SHARED_DATA absolute memory decode
    {
        // mov eax, dword ptr [0x7ffe0320] -> 8B 04 25 20 03 FE 7F
        const uint8_t code[] = {0x8B, 0x04, 0x25, 0x20, 0x03, 0xFE, 0x7F};
        auto d = decode_x86_64(code, 0x400000);
        CHECK(d.has_value());
        CHECK(d->op == InstOp::Mov);
        CHECK(d->length == 7);
        CHECK(d->ops[1].kind == OperandKind::Mem);
        CHECK(d->ops[1].mem.base == X86Reg::NONE);
        CHECK(d->ops[1].mem.disp == 0x7ffe0320LL);

        std::vector<DecodedInst> seq{*d};
        auto ir = lift_block_to_ir(0x400000, seq);
        run_static_tso_elision(ir, ElisionConfig{});
        CHECK(ir.nodes[0].rewrites_kuser);
        CHECK(ir.nodes[0].rewritten_offset == 0x320);
        CHECK(ir.nodes[0].load_order == MemOrder::ConstReadOnly);
    }

    // 5. Verify LOCK XADD & SIB addressing + REX.B/X
    {
        // f0 49 0f c1 5c 8f 10 -> lock xadd qword ptr [r15 + rcx*4 + 0x10], rbx
        const uint8_t code[] = {0xF0, 0x49, 0x0F, 0xC1, 0x5C, 0x8F, 0x10};
        auto d = decode_x86_64(code, 0x500000);
        CHECK(d.has_value());
        CHECK(d->op == InstOp::Xadd);
        CHECK(d->has_lock);
        CHECK(d->op_size == 8);
        CHECK(d->ops[0].mem.base == X86Reg::R15);
        CHECK(d->ops[0].mem.index == X86Reg::RCX);
        CHECK(d->ops[0].mem.scale == 4);
        CHECK(d->ops[0].mem.disp == 0x10);
        CHECK(d->ops[1].reg == static_cast<uint8_t>(X86Reg::RBX));
    }

    // 6. Verify dead-flag elimination pass drops overwritten intermediate arithmetic flags
    {
        // add rax, rbx; sub rax, rcx; ret
        const uint8_t code[] = {
            0x48, 0x01, 0xD8,
            0x48, 0x29, 0xC8,
            0xC3
        };
        auto d0 = decode_x86_64(std::span<const uint8_t>(code, 3), 0x1000);
        auto d1 = decode_x86_64(std::span<const uint8_t>(code + 3, 3), 0x1003);
        auto d2 = decode_x86_64(std::span<const uint8_t>(code + 6, 1), 0x1006);
        CHECK(d0 && d1 && d2);
        auto ir = lift_block_to_ir(0x1000, {*d0, *d1, *d2});
        eliminate_dead_flags(ir);
        CHECK(!ir.nodes[0].flags_live);
        CHECK(ir.nodes[1].flags_live);
        CHECK(ir.stats.dead_flags_eliminated == 1);
    }

    // 7. Verify hard X18 runtime ban aborts inside child process
    {
        pid_t pid = fork();
        if (pid == 0) {
            Arm64Emitter em;
            em.mov_reg(true, A64Reg::X18_BANNED, A64Reg::X0);
            _exit(0);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    }

    std::printf("test_decoder: PASS (7 suites verified including X18 SIGABRT guard)\n");
    return 0;
}
