// Spec: Intel 64 SDM Vol. 1 & Vol. 2 (Hardware Execution Oracle Runner under arch -x86_64 for Phase 2B)
// Executes single x86_64 instructions (AES-NI, PCLMULQDQ, x87, MMX, CMPXCHG8B/16B, REP strings) cleanly.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#pragma pack(push, 1)
typedef struct {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint64_t fpu_regs[8];
    uint16_t fpu_sw;
    uint16_t fpu_cw;
    uint8_t mem[256];
    uint8_t code[16];
    uint8_t code_len;
    uint8_t exec_mode;  // 0 = GPR/XMM, 1 = x87 stack (4 init entries), 2 = MMX
    uint16_t mem_ptr_regs_mask;
    uint8_t reserved[4];
} OracleP2BVecIn;

typedef struct {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint64_t fpu_regs[8];
    uint16_t fpu_sw;
    uint8_t mem[256];
} OracleP2BVecOut;
#pragma pack(pop)

typedef struct {
    uint64_t gpr[16];          // offset 0..120
    uint64_t rflags;           // offset 128
    uint8_t xmm[16][16];       // offset 136..391
    uint64_t fpu_regs[8];      // offset 392..455
    uint16_t fpu_sw;           // offset 456
    uint8_t exec_mode;         // offset 458
    uint8_t pad[5];
} HostP2BState;

__attribute__((used)) static HostP2BState g_p2b_exec;
__attribute__((used)) static uint64_t g_p2b_saved_rsp = 0;
__attribute__((used)) static uint64_t g_p2b_saved_rax = 0;
__attribute__((used)) static void (*g_p2b_entry)(void) = NULL;

__asm__(
    ".text\n"
    ".globl _oracle_p2b_run_trampoline\n"
    "_oracle_p2b_run_trampoline:\n"
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  movq %rsp, _g_p2b_saved_rsp(%rip)\n"
    "  leaq _g_p2b_exec(%rip), %rax\n"
    "  movups 136(%rax), %xmm0\n"
    "  movups 152(%rax), %xmm1\n"
    "  movups 168(%rax), %xmm2\n"
    "  movups 184(%rax), %xmm3\n"
    "  movups 200(%rax), %xmm4\n"
    "  movups 216(%rax), %xmm5\n"
    "  movups 232(%rax), %xmm6\n"
    "  movups 248(%rax), %xmm7\n"
    "  movups 264(%rax), %xmm8\n"
    "  movups 280(%rax), %xmm9\n"
    "  movups 296(%rax), %xmm10\n"
    "  movups 312(%rax), %xmm11\n"
    "  movups 328(%rax), %xmm12\n"
    "  movups 344(%rax), %xmm13\n"
    "  movups 360(%rax), %xmm14\n"
    "  movups 376(%rax), %xmm15\n"
    "  movzbl 458(%rax), %ebx\n"
    "  cmpl $1, %ebx\n"
    "  je 1f\n"
    "  cmpl $2, %ebx\n"
    "  je 2f\n"
    "  jmp 3f\n"
    "1:\n"  /* x87 mode: push fpu_regs[3..0] onto clean FPU stack */
    "  fninit\n"
    "  fldl 416(%rax)\n"
    "  fldl 408(%rax)\n"
    "  fldl 400(%rax)\n"
    "  fldl 392(%rax)\n"
    "  jmp 3f\n"
    "2:\n"  /* MMX mode */
    "  fninit\n"
    "  movq 392(%rax), %mm0\n"
    "  movq 400(%rax), %mm1\n"
    "  movq 408(%rax), %mm2\n"
    "  movq 416(%rax), %mm3\n"
    "  movq 424(%rax), %mm4\n"
    "  movq 432(%rax), %mm5\n"
    "  movq 440(%rax), %mm6\n"
    "  movq 448(%rax), %mm7\n"
    "3:\n"
    "  movq 128(%rax), %rbx\n"
    "  andq $0xCD5, %rbx\n"  /* arith flags + DF */
    "  orq  $0x202, %rbx\n"
    "  pushq %rbx\n"
    "  popfq\n"
    "  movq 8(%rax),   %rcx\n"
    "  movq 16(%rax),  %rdx\n"
    "  movq 24(%rax),  %rbx\n"
    "  movq 32(%rax),  %rsp\n"
    "  movq 40(%rax),  %rbp\n"
    "  movq 48(%rax),  %rsi\n"
    "  movq 56(%rax),  %rdi\n"
    "  movq 64(%rax),  %r8\n"
    "  movq 72(%rax),  %r9\n"
    "  movq 80(%rax),  %r10\n"
    "  movq 88(%rax),  %r11\n"
    "  movq 96(%rax),  %r12\n"
    "  movq 104(%rax), %r13\n"
    "  movq 112(%rax), %r14\n"
    "  movq 120(%rax), %r15\n"
    "  movq 0(%rax),   %rax\n"
    "  jmp *_g_p2b_entry(%rip)\n"
    ".globl _oracle_p2b_return_pad\n"
    "_oracle_p2b_return_pad:\n"
    "  movq %rax, _g_p2b_saved_rax(%rip)\n"
    "  leaq _g_p2b_exec(%rip), %rax\n"
    "  movq %rcx,  8(%rax)\n"
    "  movq %rdx,  16(%rax)\n"
    "  movq %rbx,  24(%rax)\n"
    "  movq %rsp,  32(%rax)\n"
    "  movq %rbp,  40(%rax)\n"
    "  movq %rsi,  48(%rax)\n"
    "  movq %rdi,  56(%rax)\n"
    "  movq %r8,   64(%rax)\n"
    "  movq %r9,   72(%rax)\n"
    "  movq %r10,  80(%rax)\n"
    "  movq %r11,  88(%rax)\n"
    "  movq %r12,  96(%rax)\n"
    "  movq %r13,  104(%rax)\n"
    "  movq %r14,  112(%rax)\n"
    "  movq %r15,  120(%rax)\n"
    "  movq _g_p2b_saved_rax(%rip), %rcx\n"
    "  movq %rcx,  0(%rax)\n"
    "  movq _g_p2b_saved_rsp(%rip), %rsp\n"
    "  pushfq\n"
    "  popq %rcx\n"
    "  cld\n"
    "  movq %rcx,  128(%rax)\n"
    "  movups %xmm0,  136(%rax)\n"
    "  movups %xmm1,  152(%rax)\n"
    "  movups %xmm2,  168(%rax)\n"
    "  movups %xmm3,  184(%rax)\n"
    "  movups %xmm4,  200(%rax)\n"
    "  movups %xmm5,  216(%rax)\n"
    "  movups %xmm6,  232(%rax)\n"
    "  movups %xmm7,  248(%rax)\n"
    "  movups %xmm8,  264(%rax)\n"
    "  movups %xmm9,  280(%rax)\n"
    "  movups %xmm10, 296(%rax)\n"
    "  movups %xmm11, 312(%rax)\n"
    "  movups %xmm12, 328(%rax)\n"
    "  movups %xmm13, 344(%rax)\n"
    "  movups %xmm14, 360(%rax)\n"
    "  movups %xmm15, 376(%rax)\n"
    "  movzbl 458(%rax), %ebx\n"
    "  cmpl $1, %ebx\n"
    "  je 4f\n"
    "  cmpl $2, %ebx\n"
    "  je 5f\n"
    "  jmp 6f\n"
    "4:\n"
    "  fnstsw 456(%rax)\n"
    "  fstpl 392(%rax)\n"
    "  fstpl 400(%rax)\n"
    "  fstpl 408(%rax)\n"
    "  fstpl 416(%rax)\n"
    "  fninit\n"
    "  jmp 6f\n"
    "5:\n"
    "  movq %mm0, 392(%rax)\n"
    "  movq %mm1, 400(%rax)\n"
    "  movq %mm2, 408(%rax)\n"
    "  movq %mm3, 416(%rax)\n"
    "  movq %mm4, 424(%rax)\n"
    "  movq %mm5, 432(%rax)\n"
    "  movq %mm6, 440(%rax)\n"
    "  movq %mm7, 448(%rax)\n"
    "  emms\n"
    "6:\n"
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  retq\n"
);

extern void oracle_p2b_run_trampoline(void);
extern char oracle_p2b_return_pad[];

int main(void) {
    uint8_t* code_page = (uint8_t*)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    // Align mem_page on 4096 so offset +0, +32, +64, ... are strictly 16B aligned for CMPXCHG16B!
    uint8_t* mem_page = (uint8_t*)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (code_page == MAP_FAILED || mem_page == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    g_p2b_entry = (void (*)(void))code_page;
    const uint64_t mem_base = (uint64_t)(uintptr_t)mem_page;

    OracleP2BVecIn in;
    OracleP2BVecOut out;
    while (fread(&in, sizeof(in), 1, stdin) == 1) {
        if (in.code_len == 0 || in.code_len > 15) {
            fprintf(stderr, "invalid code_len=%u\n", in.code_len);
            return 2;
        }
        memcpy(mem_page, in.mem, 256);

        for (int i = 0; i < 16; ++i) {
            g_p2b_exec.gpr[i] = in.gpr[i];
            if ((in.mem_ptr_regs_mask >> i) & 1u) {
                g_p2b_exec.gpr[i] += mem_base;
            }
        }
        g_p2b_exec.rflags = in.rflags;
        memcpy(g_p2b_exec.xmm, in.xmm, 256);
        memcpy(g_p2b_exec.fpu_regs, in.fpu_regs, 64);
        g_p2b_exec.fpu_sw = 0;
        g_p2b_exec.exec_mode = in.exec_mode;

        if (mprotect(code_page, 4096, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            return 3;
        }
        memcpy(code_page, in.code, in.code_len);
        code_page[in.code_len + 0] = 0xFF;
        code_page[in.code_len + 1] = 0x25;
        code_page[in.code_len + 2] = 0x00;
        code_page[in.code_len + 3] = 0x00;
        code_page[in.code_len + 4] = 0x00;
        code_page[in.code_len + 5] = 0x00;
        uint64_t ret_addr = (uint64_t)(uintptr_t)oracle_p2b_return_pad;
        memcpy(code_page + in.code_len + 6, &ret_addr, 8);

        if (mprotect(code_page, 4096, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            return 4;
        }

        oracle_p2b_run_trampoline();

        for (int i = 0; i < 16; ++i) {
            out.gpr[i] = g_p2b_exec.gpr[i];
            if ((in.mem_ptr_regs_mask >> i) & 1u) {
                out.gpr[i] -= mem_base;
            }
        }
        out.rflags = g_p2b_exec.rflags;
        memcpy(out.xmm, g_p2b_exec.xmm, 256);
        memcpy(out.fpu_regs, g_p2b_exec.fpu_regs, 64);
        out.fpu_sw = g_p2b_exec.fpu_sw;
        memcpy(out.mem, mem_page, 256);

        if (fwrite(&out, sizeof(out), 1, stdout) != 1) {
            perror("fwrite");
            return 5;
        }
    }
    fflush(stdout);
    return 0;
}
