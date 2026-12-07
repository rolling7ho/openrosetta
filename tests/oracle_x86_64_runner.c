// Spec: Intel 64 SDM Vol. 1 & Vol. 2 (Hardware Execution Oracle Runner under arch -x86_64)
// Executes serialized single-instruction x86_64 vectors cleanly and outputs post-state.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#pragma pack(push, 1)
typedef struct {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t mem[256];
    uint8_t code[16];
    uint8_t code_len;
    uint16_t mem_ptr_regs_mask;
    uint8_t reserved[5];
} OracleVecIn;

typedef struct {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t mem[256];
} OracleVecOut;
#pragma pack(pop)

typedef struct {
    uint64_t gpr[16];
    uint64_t rflags;
} HostExecState;

__attribute__((used)) static HostExecState g_exec;
__attribute__((used)) static uint64_t g_saved_rsp = 0;
__attribute__((used)) static uint64_t g_saved_rax = 0;
__attribute__((used)) static void (*g_code_entry)(void) = NULL;

__asm__(
    ".text\n"
    ".globl _oracle_run_trampoline\n"
    "_oracle_run_trampoline:\n"
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  movq %rsp, _g_saved_rsp(%rip)\n"
    "  leaq _g_exec(%rip), %rax\n"
    "  movq 128(%rax), %rbx\n"   /* rflags */
    "  andq $0x8D5, %rbx\n"      /* keep arith + DF bits cleanly */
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
    "  jmp *_g_code_entry(%rip)\n"
    ".globl _oracle_return_pad\n"
    "_oracle_return_pad:\n"
    "  movq %rax, _g_saved_rax(%rip)\n"
    "  leaq _g_exec(%rip), %rax\n"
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
    "  movq _g_saved_rax(%rip), %rcx\n"
    "  movq %rcx,  0(%rax)\n"
    "  movq _g_saved_rsp(%rip), %rsp\n"
    "  pushfq\n"
    "  popq %rcx\n"
    "  movq %rcx,  128(%rax)\n"
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  retq\n"
);

extern void oracle_run_trampoline(void);
extern char oracle_return_pad[];

int main(void) {
    uint8_t* code_page = (uint8_t*)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0
    );
    uint8_t* mem_page = (uint8_t*)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0
    );
    if (code_page == MAP_FAILED || mem_page == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    g_code_entry = (void (*)(void))code_page;
    const uint64_t mem_base = (uint64_t)(uintptr_t)mem_page;

    OracleVecIn in;
    OracleVecOut out;
    while (fread(&in, sizeof(in), 1, stdin) == 1) {
        if (in.code_len == 0 || in.code_len > 15) {
            fprintf(stderr, "invalid code_len=%u\n", in.code_len);
            return 2;
        }
        memcpy(mem_page, in.mem, 256);

        for (int i = 0; i < 16; ++i) {
            g_exec.gpr[i] = in.gpr[i];
            if ((in.mem_ptr_regs_mask >> i) & 1u) {
                g_exec.gpr[i] += mem_base;
            }
        }
        g_exec.rflags = in.rflags;

        if (mprotect(code_page, 4096, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            return 3;
        }
        memcpy(code_page, in.code, in.code_len);
        // Emit: movabsq $oracle_return_pad, %r11; jmpq *%r11? Wait: if test writes R11, use RIP-relative indirect jmp *disp(%rip)!
        // Use FF 25 00 00 00 00 <64-bit target addr> (jmpq *0(%rip)), modifying ZERO GPRs or RFLAGS!
        code_page[in.code_len + 0] = 0xFF;
        code_page[in.code_len + 1] = 0x25;
        code_page[in.code_len + 2] = 0x00;
        code_page[in.code_len + 3] = 0x00;
        code_page[in.code_len + 4] = 0x00;
        code_page[in.code_len + 5] = 0x00;
        uint64_t ret_addr = (uint64_t)(uintptr_t)oracle_return_pad;
        memcpy(code_page + in.code_len + 6, &ret_addr, 8);

        if (mprotect(code_page, 4096, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            return 4;
        }

        oracle_run_trampoline();

        for (int i = 0; i < 16; ++i) {
            out.gpr[i] = g_exec.gpr[i];
            if ((in.mem_ptr_regs_mask >> i) & 1u) {
                out.gpr[i] -= mem_base;
            }
        }
        out.rflags = g_exec.rflags;
        memcpy(out.mem, mem_page, 256);

        if (fwrite(&out, sizeof(out), 1, stdout) != 1) {
            perror("fwrite");
            return 5;
        }
    }
    fflush(stdout);
    return 0;
}
