#include "common_stats.h"

#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_16K 16384UL
#define TARGET_PAGEZERO_ADDR 0x7ffe0000ULL

static volatile uintptr_t g_smc_page = 0;
static volatile sig_atomic_t g_mode = 0; /* 1 = pagezero read, 2 = smc write */

static volatile sig_atomic_t g_first_sig = 0;
static volatile sig_atomic_t g_first_code = 0;
static volatile uintptr_t g_first_si_addr = 0;
static volatile uint64_t g_first_esr = 0;
static volatile uint64_t g_first_far = 0;
static volatile uint32_t g_first_insn = 0;
static volatile sig_atomic_t g_captured_first = 0;
static volatile sig_atomic_t g_handler_errors = 0;

static void exp002_sig_handler(int sig, siginfo_t *si, void *uap) {
    ucontext_t *uc = (ucontext_t *)uap;
    uintptr_t si_addr = (uintptr_t)(si ? si->si_addr : NULL);
    uint64_t esr = uc->uc_mcontext->__es.__esr;
    uint64_t far = uc->uc_mcontext->__es.__far;
    uint64_t pc = uc->uc_mcontext->__ss.__pc;
    uint32_t insn = *(const uint32_t *)(uintptr_t)pc;

    if (!g_captured_first) {
        g_first_sig = sig;
        g_first_code = si ? si->si_code : 0;
        g_first_si_addr = si_addr;
        g_first_esr = esr;
        g_first_far = far;
        g_first_insn = insn;
        g_captured_first = 1;
    }

    if (g_mode == 1) {
        if (si_addr != (uintptr_t)TARGET_PAGEZERO_ADDR) {
            g_handler_errors++;
            _exit(91);
        }
        uint32_t rt = insn & 0x1fu;
        if (rt < 31) {
            uc->uc_mcontext->__ss.__x[rt] = 0xCAFEBABEULL;
        }
        uc->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }

    if (g_mode == 2) {
        uintptr_t page = g_smc_page;
        if (si_addr < page || si_addr >= page + PAGE_16K) {
            g_handler_errors++;
            _exit(92);
        }
        if (mprotect((void *)page, PAGE_16K, PROT_READ | PROT_WRITE) != 0) {
            g_handler_errors++;
            _exit(93);
        }
        return;
    }

    _exit(94);
}

__attribute__((noinline)) static uint32_t probe_pagezero_ldr(uintptr_t addr) {
    uint32_t out = 0;
    __asm__ volatile("ldr %w0, [%1]"
                     : "=r"(out)
                     : "r"(addr)
                     : "memory");
    return out;
}

__attribute__((noinline)) static void probe_smc_str(uintptr_t addr, uint32_t val) {
    __asm__ volatile("str %w0, [%1]"
                     :
                     : "r"(val), "r"(addr)
                     : "memory");
}

int main(void) {
    stack_t alt;
    alt.ss_size = 65536;
    alt.ss_sp = malloc(alt.ss_size);
    alt.ss_flags = 0;
    if (!alt.ss_sp || sigaltstack(&alt, NULL) != 0) {
        perror("sigaltstack");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exp002_sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0 || sigaction(SIGBUS, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    /* Sub-test A: __PAGEZERO 0x7ffe0000 read interception */
    g_mode = 1;
    g_captured_first = 0;

    uint32_t v0 = probe_pagezero_ldr((uintptr_t)TARGET_PAGEZERO_ADDR);
    if (v0 != 0xCAFEBABEu) {
        fprintf(stderr, "FAIL pagezero value=0x%x\n", v0);
        return 1;
    }

    printf("EXP002|subtest=A_pagezero|sig=%d|si_code=%d|si_addr=0x%llx|esr=0x%llx|far=0x%llx|insn=0x%08x|val=0x%08x\n",
           (int)g_first_sig, (int)g_first_code,
           (unsigned long long)g_first_si_addr,
           (unsigned long long)g_first_esr,
           (unsigned long long)g_first_far,
           g_first_insn, v0);

    for (int i = 0; i < 1000; i++) {
        uint32_t r = probe_pagezero_ldr((uintptr_t)TARGET_PAGEZERO_ADDR);
        if (r != 0xCAFEBABEu) return 2;
    }

    enum { PZ_BATCHES = 100, PZ_PER_BATCH = 1000 };
    double pz_samples[PZ_BATCHES];
    for (int b = 0; b < PZ_BATCHES; b++) {
        uint64_t t0 = now_ns();
        for (int i = 0; i < PZ_PER_BATCH; i++) {
            uint32_t r = probe_pagezero_ldr((uintptr_t)TARGET_PAGEZERO_ADDR);
            __asm__ volatile("" : : "r"(r) : "memory");
        }
        uint64_t t1 = now_ns();
        pz_samples[b] = (double)(t1 - t0) / (double)PZ_PER_BATCH;
    }
    print_stats_row("exp002_pagezero_fault_ns", "ns/fault", compute_stats(pz_samples, PZ_BATCHES));

    /* Sub-test B: PROT_READ 16 KB page SMC write trap */
    void *smc_mem = mmap(NULL, PAGE_16K, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (smc_mem == MAP_FAILED) {
        perror("mmap smc");
        return 1;
    }
    g_smc_page = (uintptr_t)smc_mem;
    if (mprotect(smc_mem, PAGE_16K, PROT_READ) != 0) {
        perror("mprotect PROT_READ");
        return 1;
    }

    g_mode = 2;
    g_captured_first = 0;

    probe_smc_str((uintptr_t)smc_mem, 0x11223344u);
    if (*(volatile uint32_t *)smc_mem != 0x11223344u) {
        fprintf(stderr, "FAIL smc write verification\n");
        return 1;
    }
    if (mprotect(smc_mem, PAGE_16K, PROT_READ) != 0) {
        perror("re-protect PROT_READ");
        return 1;
    }

    /* Check WnR bit (bit 6 of ESR ISS for data abort) */
    uint64_t wnr = (g_first_esr >> 6) & 1ULL;
    printf("EXP002|subtest=B_smc_write|sig=%d|si_code=%d|si_addr=0x%llx|esr=0x%llx|wnr=%llu|far=0x%llx|insn=0x%08x\n",
           (int)g_first_sig, (int)g_first_code,
           (unsigned long long)g_first_si_addr,
           (unsigned long long)g_first_esr,
           (unsigned long long)wnr,
           (unsigned long long)g_first_far,
           g_first_insn);

    for (uint32_t i = 0; i < 500; i++) {
        probe_smc_str((uintptr_t)smc_mem, i);
        mprotect(smc_mem, PAGE_16K, PROT_READ);
    }

    enum { SMC_BATCHES = 100, SMC_PER_BATCH = 100 };
    double smc_samples[SMC_BATCHES];
    for (int b = 0; b < SMC_BATCHES; b++) {
        uint64_t t0 = now_ns();
        for (uint32_t i = 0; i < SMC_PER_BATCH; i++) {
            probe_smc_str((uintptr_t)smc_mem, (uint32_t)(b * SMC_PER_BATCH + i));
            mprotect(smc_mem, PAGE_16K, PROT_READ);
        }
        uint64_t t1 = now_ns();
        smc_samples[b] = (double)(t1 - t0) / (double)SMC_PER_BATCH;
    }
    print_stats_row("exp002_smc_fault_reprot_ns", "ns/cycle", compute_stats(smc_samples, SMC_BATCHES));

    printf("EXP002|handler_errors=%d\n", (int)g_handler_errors);
    munmap(smc_mem, PAGE_16K);
    free(alt.ss_sp);
    return g_handler_errors == 0 ? 0 : 2;
}
