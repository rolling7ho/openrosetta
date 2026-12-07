#include "common_stats.h"

#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define G32_WINDOW_SIZE  0x100000000ULL
#define G32_GUARD_SIZE   0x10000ULL
#define G32_TOTAL_SIZE   (G32_WINDOW_SIZE + G32_GUARD_SIZE)
#define G32_ALIGN_MASK   0xFFFFFFFFULL
#define PAGE_16K         16384ULL

static sigjmp_buf g_jmp_env;
static volatile sig_atomic_t g_fault_sig = 0;
static volatile uintptr_t g_fault_addr = 0;

static void fault_handler(int sig, siginfo_t *si, void *uap) {
    (void)uap;
    g_fault_sig = sig;
    g_fault_addr = (uintptr_t)(si ? si->si_addr : NULL);
    siglongjmp(g_jmp_env, 1);
}

static inline uint32_t uxtw_load_u32(uintptr_t base, uint32_t ea32) {
    uint32_t val;
    __asm__ volatile("ldr %w0, [%1, %w2, uxtw]"
                     : "=r"(val)
                     : "r"(base), "r"(ea32)
                     : "memory");
    return val;
}

static inline void uxtw_store_u32(uintptr_t base, uint32_t ea32, uint32_t val) {
    __asm__ volatile("str %w0, [%1, %w2, uxtw]"
                     :
                     : "r"(val), "r"(base), "r"(ea32)
                     : "memory");
}

static int test_fault_read_u64(volatile uint32_t *ptr, int *out_sig, uintptr_t *out_addr) {
    struct sigaction sa_new, sa_old_segv, sa_old_bus;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_sigaction = fault_handler;
    sa_new.sa_flags = SA_SIGINFO;
    sigemptyset(&sa_new.sa_mask);
    sigaction(SIGSEGV, &sa_new, &sa_old_segv);
    sigaction(SIGBUS, &sa_new, &sa_old_bus);

    g_fault_sig = 0;
    g_fault_addr = 0;
    int faulted = 0;
    if (sigsetjmp(g_jmp_env, 1) == 0) {
        volatile uint32_t v = *ptr;
        (void)v;
    } else {
        faulted = 1;
    }

    sigaction(SIGSEGV, &sa_old_segv, NULL);
    sigaction(SIGBUS, &sa_old_bus, NULL);
    if (out_sig) *out_sig = (int)g_fault_sig;
    if (out_addr) *out_addr = g_fault_addr;
    return faulted;
}

int main(int argc, char **argv) {
    int hold_for_vmmap = (argc > 1 && strcmp(argv[1], "--hold") == 0);
    int quiet = (argc > 1 && strcmp(argv[1], "--quiet") == 0);

    vm_footprint_t before = {0}, after_res = {0}, after_maps = {0};
    query_vm_footprint(&before);

    mach_vm_address_t base = 0;
    kern_return_t kr = mach_vm_map(
        mach_task_self(),
        &base,
        (mach_vm_size_t)G32_TOTAL_SIZE,
        (mach_vm_offset_t)G32_ALIGN_MASK,
        VM_FLAGS_ANYWHERE,
        MEMORY_OBJECT_NULL,
        0,
        FALSE,
        VM_PROT_NONE,
        VM_PROT_ALL,
        VM_INHERIT_NONE);

    query_vm_footprint(&after_res);

    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "FAIL mach_vm_map kr=%d\n", kr);
        return 1;
    }

    int aligned_ok = ((base & G32_ALIGN_MASK) == 0);
    int above_4g_ok = (base >= 0x100000000ULL);
    if (!aligned_ok || !above_4g_ok) {
        fprintf(stderr, "FAIL alignment/range base=0x%llx aligned=%d above4g=%d\n",
                (unsigned long long)base, aligned_ok, above_4g_ok);
        return 1;
    }

    /* (a) Anonymous RW at +0x00010000 */
    void *p_anon_low = mmap((void *)(base + 0x00010000ULL), PAGE_16K,
                            PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    int anon_low_ok = (p_anon_low == (void *)(base + 0x00010000ULL));

    /* (b) Real file-backed PROT_READ and PROT_READ | PROT_EXEC */
    char tmp_path[] = "/tmp/openrosetta_exp001_XXXXXX";
    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        perror("mkstemp");
        return 1;
    }
    unlink(tmp_path);

    uint8_t file_buf[PAGE_16K * 2];
    memset(file_buf, 0, sizeof(file_buf));
    /* First 16K page: magic data pattern */
    uint32_t *data_words = (uint32_t *)file_buf;
    data_words[0] = 0x12345678u;
    data_words[1] = 0xAABBCCDDu;
    /* Second 16K page: simple arm64 function: mov w0, #42; ret -> 0x52800540, 0xd65f03c0 */
    uint32_t *code_words = (uint32_t *)(file_buf + PAGE_16K);
    code_words[0] = 0x52800540u;
    code_words[1] = 0xd65f03c0u;

    if (write(fd, file_buf, sizeof(file_buf)) != (ssize_t)sizeof(file_buf)) {
        perror("write");
        close(fd);
        return 1;
    }

    void *p_file_r = mmap((void *)(base + 0x00400000ULL), PAGE_16K,
                          PROT_READ, MAP_FIXED | MAP_PRIVATE, fd, 0);
    int file_r_ok = (p_file_r == (void *)(base + 0x00400000ULL));
    int file_r_errno = file_r_ok ? 0 : errno;

    void *p_file_rx = mmap((void *)(base + 0x00410000ULL), PAGE_16K,
                           PROT_READ | PROT_EXEC, MAP_FIXED | MAP_PRIVATE, fd, (off_t)PAGE_16K);
    int file_rx_ok = (p_file_rx == (void *)(base + 0x00410000ULL));
    int file_rx_errno = file_rx_ok ? 0 : errno;

    int file_rx_exec_ok = 0;
    int file_rx_exec_sig = 0;
    if (file_rx_ok) {
        struct sigaction sa_new, sa_old_segv, sa_old_bus;
        memset(&sa_new, 0, sizeof(sa_new));
        sa_new.sa_sigaction = fault_handler;
        sa_new.sa_flags = SA_SIGINFO;
        sigemptyset(&sa_new.sa_mask);
        sigaction(SIGSEGV, &sa_new, &sa_old_segv);
        sigaction(SIGBUS, &sa_new, &sa_old_bus);
        g_fault_sig = 0;
        if (sigsetjmp(g_jmp_env, 1) == 0) {
            typedef int (*fn_t)(void);
            fn_t fn = (fn_t)p_file_rx;
            int rc = fn();
            if (rc == 42) file_rx_exec_ok = 1;
        } else {
            file_rx_exec_sig = (int)g_fault_sig;
        }
        sigaction(SIGSEGV, &sa_old_segv, NULL);
        sigaction(SIGBUS, &sa_old_bus, NULL);
    }

    /* (c) MAP_SHARED at +0x7ffe0000 (16K-aligned 0x7ffe0000 is 16K-aligned? 0x7ffe0000 % 16384 == 0) */
    void *p_shared = mmap((void *)(base + 0x7ffe0000ULL), PAGE_16K,
                          PROT_READ | PROT_WRITE, MAP_FIXED | MAP_SHARED | MAP_ANON, -1, 0);
    int shared_ok = (p_shared == (void *)(base + 0x7ffe0000ULL));

    /* (d) Anonymous RW at +0xFFFFC000 (last 16 KB page below 4 GiB) */
    void *p_anon_high = mmap((void *)(base + 0xFFFFC000ULL), PAGE_16K,
                             PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    int anon_high_ok = (p_anon_high == (void *)(base + 0xFFFFC000ULL));

    /* Test UXTW loads/stores across mapped regions */
    int uxtw_ok = 1;
    if (anon_low_ok) {
        uxtw_store_u32((uintptr_t)base, 0x00010000u, 0xCAFE0001u);
        if (uxtw_load_u32((uintptr_t)base, 0x00010000u) != 0xCAFE0001u) uxtw_ok = 0;
    } else {
        uxtw_ok = 0;
    }
    if (file_r_ok) {
        if (uxtw_load_u32((uintptr_t)base, 0x00400000u) != 0x12345678u) uxtw_ok = 0;
        if (uxtw_load_u32((uintptr_t)base, 0x00400004u) != 0xAABBCCDDu) uxtw_ok = 0;
    } else {
        uxtw_ok = 0;
    }
    if (shared_ok) {
        uxtw_store_u32((uintptr_t)base, 0x7ffe0000u, 0x7FFE1234u);
        if (uxtw_load_u32((uintptr_t)base, 0x7ffe0000u) != 0x7FFE1234u) uxtw_ok = 0;
    } else {
        uxtw_ok = 0;
    }
    if (anon_high_ok) {
        uxtw_store_u32((uintptr_t)base, 0xFFFFC000u, 0xFFFF9999u);
        if (uxtw_load_u32((uintptr_t)base, 0xFFFFC000u) != 0xFFFF9999u) uxtw_ok = 0;
        uxtw_store_u32((uintptr_t)base, 0xFFFFFFFCu, 0xDEAD40B0u);
        if (uxtw_load_u32((uintptr_t)base, 0xFFFFFFFCu) != 0xDEAD40B0u) uxtw_ok = 0;
    } else {
        uxtw_ok = 0;
    }

    int ptr_tag_ok = ((((uintptr_t)p_anon_low >> 32) == (base >> 32)) &&
                      (((uintptr_t)p_file_r >> 32) == (base >> 32)) &&
                      (((uintptr_t)p_shared >> 32) == (base >> 32)) &&
                      (((uintptr_t)p_anon_high >> 32) == (base >> 32)));

    /* Guard fault checks */
    int null_sig = 0, top_sig = 0;
    uintptr_t null_faddr = 0, top_faddr = 0;
    int null_fault_ok = test_fault_read_u64((volatile uint32_t *)(uintptr_t)base, &null_sig, &null_faddr);
    int top_fault_ok = test_fault_read_u64((volatile uint32_t *)(uintptr_t)(base + G32_WINDOW_SIZE), &top_sig, &top_faddr);

    query_vm_footprint(&after_maps);

    if (!quiet) {
        printf("EXP001|pid=%d|base=0x%llx|aligned=%d|above4g=%d\n",
               getpid(), (unsigned long long)base, aligned_ok, above_4g_ok);
        printf("EXP001|vm_before|vsize=%llu|phys=%llu|res=%llu\n",
               (unsigned long long)before.virtual_size,
               (unsigned long long)before.phys_footprint,
               (unsigned long long)before.resident_size);
        printf("EXP001|vm_after_res|vsize=%llu|phys=%llu|res=%llu|d_vsize=%lld|d_phys=%lld\n",
               (unsigned long long)after_res.virtual_size,
               (unsigned long long)after_res.phys_footprint,
               (unsigned long long)after_res.resident_size,
               (long long)(after_res.virtual_size - before.virtual_size),
               (long long)(after_res.phys_footprint - before.phys_footprint));
        printf("EXP001|vm_after_maps|vsize=%llu|phys=%llu|res=%llu\n",
               (unsigned long long)after_maps.virtual_size,
               (unsigned long long)after_maps.phys_footprint,
               (unsigned long long)after_maps.resident_size);
        printf("EXP001|maps|anon_low=%d|file_r=%d(err=%d)|file_rx=%d(err=%d)|file_rx_exec=%d(sig=%d)|shared=%d|anon_high=%d\n",
               anon_low_ok, file_r_ok, file_r_errno, file_rx_ok, file_rx_errno,
               file_rx_exec_ok, file_rx_exec_sig, shared_ok, anon_high_ok);
        printf("EXP001|checks|uxtw=%d|ptr_tag=%d|null_guard=%d(sig=%d,addr=0x%llx)|top_guard=%d(sig=%d,addr=0x%llx)\n",
               uxtw_ok, ptr_tag_ok,
               null_fault_ok, null_sig, (unsigned long long)null_faddr,
               top_fault_ok, top_sig, (unsigned long long)top_faddr);
        fflush(stdout);
    }

    if (hold_for_vmmap) {
        sleep(5);
    }

    close(fd);
    mach_vm_deallocate(mach_task_self(), base, (mach_vm_size_t)G32_TOTAL_SIZE);

    int all_pass = aligned_ok && above_4g_ok && anon_low_ok && file_r_ok &&
                   shared_ok && anon_high_ok && uxtw_ok && ptr_tag_ok &&
                   null_fault_ok && top_fault_ok;
    return all_pass ? 0 : 2;
}
