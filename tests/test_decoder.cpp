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

    // 7. Verify Phase 1B decoded instructions: div/idiv, leave, rep movsb/stosq, SSE2 float/double ops
    {
        // idiv ecx -> F7 F9
        const uint8_t c_idiv[] = {0xF7, 0xF9};
        auto d_idiv = decode_x86_64(c_idiv, 0x1000);
        CHECK(d_idiv && d_idiv->op == InstOp::Idiv && d_idiv->op_size == 4);

        // div rbx -> 48 F7 F3
        const uint8_t c_div[] = {0x48, 0xF7, 0xF3};
        auto d_div = decode_x86_64(c_div, 0x1000);
        CHECK(d_div && d_div->op == InstOp::Div && d_div->op_size == 8);

        // leave -> C9
        const uint8_t c_leave[] = {0xC9};
        auto d_leave = decode_x86_64(c_leave, 0x1000);
        CHECK(d_leave && d_leave->op == InstOp::Leave);

        // rep movsb -> F3 A4; rep stosq -> F3 48 AB
        const uint8_t c_movsb[] = {0xF3, 0xA4};
        auto d_movsb = decode_x86_64(c_movsb, 0x1000);
        CHECK(d_movsb && d_movsb->op == InstOp::Movs && d_movsb->has_f3 && d_movsb->op_size == 1);

        const uint8_t c_stosq[] = {0xF3, 0x48, 0xAB};
        auto d_stosq = decode_x86_64(c_stosq, 0x1000);
        CHECK(d_stosq && d_stosq->op == InstOp::Stos && d_stosq->has_f3 && d_stosq->op_size == 8);

        // ucomisd xmm0, xmm1 -> 66 0F 2E C1
        const uint8_t c_ucomisd[] = {0x66, 0x0F, 0x2E, 0xC1};
        auto d_ucomisd = decode_x86_64(c_ucomisd, 0x1000);
        CHECK(d_ucomisd && d_ucomisd->op == InstOp::Ucomisd && d_ucomisd->op_size == 8);

        // divsd xmm0, xmm1 -> F2 0F 5E C1
        const uint8_t c_divsd[] = {0xF2, 0x0F, 0x5E, 0xC1};
        auto d_divsd = decode_x86_64(c_divsd, 0x1000);
        CHECK(d_divsd && d_divsd->op == InstOp::Divsd && d_divsd->op_size == 8);

        // cvtsi2sd xmm0, rax -> F2 48 0F 2A C0
        const uint8_t c_cvtsi[] = {0xF2, 0x48, 0x0F, 0x2A, 0xC0};
        auto d_cvtsi = decode_x86_64(c_cvtsi, 0x1000);
        CHECK(d_cvtsi && d_cvtsi->op == InstOp::Cvtsi2sd && d_cvtsi->op_size == 8);

        // cvttsd2si eax, xmm0 -> F2 0F 2C C0
        const uint8_t c_cvtt[] = {0xF2, 0x0F, 0x2C, 0xC0};
        auto d_cvtt = decode_x86_64(c_cvtt, 0x1000);
        CHECK(d_cvtt && d_cvtt->op == InstOp::Cvttsd2si && d_cvtt->op_size == 4);

        // movapd xmm0, xmm1 -> 66 0F 28 C1
        const uint8_t c_movapd[] = {0x66, 0x0F, 0x28, 0xC1};
        auto d_movapd = decode_x86_64(c_movapd, 0x1000);
        CHECK(d_movapd && d_movapd->op == InstOp::Movapd);

        // movq [rsp], xmm0 -> 66 0F D6 04 24
        const uint8_t c_movq[] = {0x66, 0x0F, 0xD6, 0x04, 0x24};
        auto d_movq = decode_x86_64(c_movq, 0x1000);
        CHECK(d_movq && d_movq->op == InstOp::MovqFromXmm && d_movq->ops[0].kind == OperandKind::Mem);

        // xor al, 1 -> 34 01; movddup xmm0, xmm0 -> F2 0F 12 C0
        const uint8_t c_xor_al[] = {0x34, 0x01};
        auto d_xor_al = decode_x86_64(c_xor_al, 0x1000);
        CHECK(d_xor_al && d_xor_al->op == InstOp::Xor && d_xor_al->op_size == 1 && d_xor_al->ops[1].imm == 1);

        const uint8_t c_movddup[] = {0xF2, 0x0F, 0x12, 0xC0};
        auto d_movddup = decode_x86_64(c_movddup, 0x1000);
        CHECK(d_movddup && d_movddup->op == InstOp::Movddup && d_movddup->op_size == 8);
    }

    // 8. Verify hard X18 runtime ban aborts inside child process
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

    std::printf("test_decoder: PASS (8 suites verified including Phase 1B ops and X18 SIGABRT guard)\n");
    return 0;
}
