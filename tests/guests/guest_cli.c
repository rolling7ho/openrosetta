// Spec: ADR-006 (EXP-012/EXP-013/EXP-015 Personality A x86_64 CLI + Legacy Fixups + Syscall/TLV Guest)
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern uint64_t guest_lib_add(uint64_t a, uint64_t b);
extern int64_t guest_lib_div_sum(int64_t num, int64_t den);

_Thread_local uint64_t g_tls_val = 0x123456789ABCDEF0ULL;
_Thread_local uint64_t g_tls_zero = 0ULL;

static long raw_x86_syscall0(long num) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(num)
                     : "rcx", "r11", "memory");
    return ret;
}

static long raw_x86_syscall3(long num, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(num), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static int cmp_u64_desc(const void* pa, const void* pb) {
    uint64_t a = *(const uint64_t*)pa;
    uint64_t b = *(const uint64_t*)pb;
    if (a < b) return 1;
    if (a > b) return -1;
    return 0;
}

int main(void) {
    uint64_t lib_res = guest_lib_add(10ULL, 32ULL);
    int64_t div_res = guest_lib_div_sum(-107, 10);  // -10 + (-7) = -17
    g_tls_val += 1ULL;
    g_tls_zero = 0xCAFEULL;

    long pid = raw_x86_syscall0(0x2000014L);  // SYS_getpid
    const char raw_msg[] = "GUEST_RAW_SYSCALL_WRITE\n";
    long wr = raw_x86_syscall3(0x2000004L, 1L, (long)raw_msg, (long)(sizeof(raw_msg) - 1));

    volatile const uint16_t* comm_ver = (volatile const uint16_t*)0x00007fffffe0001eULL;
    uint16_t ver = *comm_ver;

    uint64_t* arr = (uint64_t*)malloc(5 * sizeof(uint64_t));
    arr[0] = 3;
    arr[1] = 100;
    arr[2] = 7;
    arr[3] = 42;
    arr[4] = 1;
    qsort(arr, 5, sizeof(uint64_t), cmp_u64_desc);

    char fmt_buf[128] = {0};
    snprintf(fmt_buf, sizeof(fmt_buf), "i=%d f=%.2f s=%s x=%llu", 42, 3.25, "openrosetta", 9876543210ULL);

    printf("GUEST_CLI|lib=%llu|div=%lld|tls=0x%llx|tls0=0x%llx|pid_ok=%d|wr=%ld|comm=%u|qsort=%llu,%llu,%llu|fmt=%s|stat_sz=%zu\n",
           (unsigned long long)lib_res,
           (long long)div_res,
           (unsigned long long)g_tls_val,
           (unsigned long long)g_tls_zero,
           (pid > 0) ? 1 : 0,
           wr,
           (unsigned)ver,
           (unsigned long long)arr[0],
           (unsigned long long)arr[2],
           (unsigned long long)arr[4],
           fmt_buf,
           sizeof(struct stat));

    uint64_t arr0 = arr[0];
    free(arr);
    return (lib_res == 42ULL && div_res == -17LL && ver == 14u && arr0 == 100ULL) ? 0 : 2;
}
