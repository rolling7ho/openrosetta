#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

extern uint64_t guest_lib_add(uint64_t a, uint64_t b);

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

int main(void) {
    uint64_t lib_res = guest_lib_add(10ULL, 32ULL);
    g_tls_val += 1ULL;
    g_tls_zero = 0xCAFEULL;

    long pid = raw_x86_syscall0(0x2000014L); /* SYS_getpid */
    const char msg[] = "GUEST_RAW_SYSCALL_WRITE\n";
    long wr = raw_x86_syscall3(0x2000004L, 1L, (long)msg, (long)(sizeof(msg) - 1));

    volatile const uint16_t *comm_ver = (volatile const uint16_t *)0x00007fffffe0001eULL;
    uint16_t ver = *comm_ver;

    printf("GUEST_X86_64|lib_res=%llu|tls=0x%llx|tls_zero=0x%llx|pid=%ld|wr=%ld|comm_ver=%u|stat_sz=%zu|off_size=%zu|off_mtimespec=%zu\n",
           (unsigned long long)lib_res,
           (unsigned long long)g_tls_val,
           (unsigned long long)g_tls_zero,
           pid, wr, (unsigned)ver,
           sizeof(struct stat),
           offsetof(struct stat, st_size),
           offsetof(struct stat, st_mtimespec));
    return 0;
}
