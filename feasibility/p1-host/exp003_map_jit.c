#include "common_stats.h"

#include <dlfcn.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define STUB_STRIDE 64ULL
#define CONC_ARENA_SLOTS 65536ULL
#define CONC_ARENA_SIZE (CONC_ARENA_SLOTS * STUB_STRIDE) /* 4 MiB */

static sigjmp_buf g_jmp_env;
static volatile sig_atomic_t g_fault_sig = 0;

static void fault_handler(int sig, siginfo_t *si, void *uap) {
    (void)si;
    (void)uap;
    g_fault_sig = sig;
    siglongjmp(g_jmp_env, 1);
}

/* Emit: movz w0, #(imm16), lsl #0; movk w0, #(hi16), lsl #16; ret */
static inline void emit_ret_u32_stub(uint32_t *dst, uint32_t val) {
    uint32_t lo = val & 0xFFFFu;
    uint32_t hi = (val >> 16) & 0xFFFFu;
    dst[0] = 0x52800000u | (lo << 5); /* movz w0, #lo */
    dst[1] = 0x72A00000u | (hi << 5); /* movk w0, #hi, lsl #16 */
    dst[2] = 0xD65F03C0u;             /* ret */
}

typedef uint32_t (*stub_fn_t)(void);

typedef struct {
    uint8_t *arena;
    atomic_uint_fast64_t published_seq;
    atomic_uint_fast64_t reader_seq;
    atomic_int stop;
    uint64_t emit_count;
    uint64_t exec_count;
    uint64_t mismatch_count;
} conc_ctx_t;

static void *writer_thread_fn(void *arg) {
    conc_ctx_t *ctx = (conc_ctx_t *)arg;
    uint64_t seq = 1;
    while (!atomic_load_explicit(&ctx->stop, memory_order_relaxed)) {
        uint64_t rseq = atomic_load_explicit(&ctx->reader_seq, memory_order_acquire);
        if (seq - rseq >= (CONC_ARENA_SLOTS - 64)) {
            sched_yield();
            continue;
        }
        uint64_t slot = seq % CONC_ARENA_SLOTS;
        uint32_t *code = (uint32_t *)(ctx->arena + slot * STUB_STRIDE);
        uint32_t expected = (uint32_t)(seq * 2654435761u);

        pthread_jit_write_protect_np(0);
        emit_ret_u32_stub(code, expected);
        sys_icache_invalidate(code, 16);
        pthread_jit_write_protect_np(1);

        atomic_store_explicit(&ctx->published_seq, seq, memory_order_release);
        ctx->emit_count++;
        seq++;
    }
    return NULL;
}

static void *reader_thread_fn(void *arg) {
    conc_ctx_t *ctx = (conc_ctx_t *)arg;
    pthread_jit_write_protect_np(1);
    while (!atomic_load_explicit(&ctx->stop, memory_order_relaxed)) {
        uint64_t seq = atomic_load_explicit(&ctx->published_seq, memory_order_acquire);
        if (seq == 0) {
            sched_yield();
            continue;
        }
        uint64_t slot = seq % CONC_ARENA_SLOTS;
        stub_fn_t fn = (stub_fn_t)(ctx->arena + slot * STUB_STRIDE);
        uint32_t got = fn();
        uint32_t expected = (uint32_t)(seq * 2654435761u);
        if (got != expected) {
            ctx->mismatch_count++;
        }
        ctx->exec_count++;
        atomic_store_explicit(&ctx->reader_seq, seq, memory_order_release);
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *profile = (argc > 1) ? argv[1] : "unknown";
    const char *dylib_path = (argc > 2) ? argv[2] : "./bin/libexp003_aot_stub.dylib";
    const char *only = (argc > 3) ? argv[3] : "all";
    int run_all = (strcmp(only, "all") == 0);

    printf("EXP003|profile=%s|only=%s\n", profile, only);
    fflush(stdout);

    if (run_all || strcmp(only, "abc") == 0) {
    /* (a) MAP_JIT reservation sizes and 2nd simultaneous MAP_JIT probe */
    const size_t sizes[] = {
        64ULL * 1024 * 1024,
        512ULL * 1024 * 1024,
        1024ULL * 1024 * 1024,
        2048ULL * 1024 * 1024
    };
    const char *labels[] = {"64MiB", "512MiB", "1GiB", "2GiB"};

    void *first_arena = NULL;
    size_t first_size = 0;

    for (size_t i = 0; i < 4; i++) {
        vm_footprint_t f0 = {0}, f1 = {0}, f2 = {0};
        query_vm_footprint(&f0);
        void *p = mmap(NULL, sizes[i], PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
        if (p == MAP_FAILED) {
            printf("EXP003|map_jit_size=%s|ok=0|errno=%d\n", labels[i], errno);
            continue;
        }
        query_vm_footprint(&f1);
        /* Touch 10 sparse pages via write_protect(0) */
        pthread_jit_write_protect_np(0);
        size_t stride = sizes[i] / 10;
        for (size_t k = 0; k < 10; k++) {
            uint32_t *slot = (uint32_t *)((uint8_t *)p + k * stride);
            emit_ret_u32_stub(slot, (uint32_t)(0x1000u + k));
            sys_icache_invalidate(slot, 16);
        }
        pthread_jit_write_protect_np(1);
        query_vm_footprint(&f2);
        stub_fn_t fn0 = (stub_fn_t)p;
        uint32_t r0 = fn0();
        printf("EXP003|map_jit_size=%s|ok=1|addr=0x%llx|d_phys_map=%lld|d_phys_touch10=%lld|call0=%u\n",
               labels[i], (unsigned long long)(uintptr_t)p,
               (long long)(f1.phys_footprint - f0.phys_footprint),
               (long long)(f2.phys_footprint - f1.phys_footprint),
               r0);
        if (i == 0) {
            first_arena = p;
            first_size = sizes[i];
        } else {
            munmap(p, sizes[i]);
        }
    }

    /* Probe 2nd simultaneous MAP_JIT arena while first_arena stays mapped */
    int second_ok = 0, second_err = 0;
    if (first_arena) {
        void *p2 = mmap(NULL, 64ULL * 1024 * 1024, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
        if (p2 == MAP_FAILED) {
            second_err = errno;
        } else {
            second_ok = 1;
            munmap(p2, 64ULL * 1024 * 1024);
        }
        munmap(first_arena, first_size);
    }
    printf("EXP003|second_map_jit|ok=%d|errno=%d\n", second_ok, second_err);

    /* (b) Latency of write_protect(0) -> emit -> icache -> write_protect(1) -> call */
    void *jit_bench = mmap(NULL, 16384 * 64, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
    if (jit_bench != MAP_FAILED) {
        for (uint32_t i = 0; i < 1000; i++) {
            uint32_t *code = (uint32_t *)((uint8_t *)jit_bench + (i % 1024) * STUB_STRIDE);
            pthread_jit_write_protect_np(0);
            emit_ret_u32_stub(code, i);
            sys_icache_invalidate(code, 16);
            pthread_jit_write_protect_np(1);
            uint32_t r = ((stub_fn_t)code)();
            if (r != i) return 3;
        }
        enum { JIT_BATCHES = 100, JIT_PER_BATCH = 1000 };
        double jit_samples[JIT_BATCHES];
        for (int b = 0; b < JIT_BATCHES; b++) {
            uint64_t t0 = now_ns();
            for (int i = 0; i < JIT_PER_BATCH; i++) {
                uint32_t val = (uint32_t)(b * JIT_PER_BATCH + i);
                uint32_t *code = (uint32_t *)((uint8_t *)jit_bench + (i % 1024) * STUB_STRIDE);
                pthread_jit_write_protect_np(0);
                emit_ret_u32_stub(code, val);
                sys_icache_invalidate(code, 16);
                pthread_jit_write_protect_np(1);
                uint32_t r = ((stub_fn_t)code)();
                __asm__ volatile("" : : "r"(r) : "memory");
            }
            uint64_t t1 = now_ns();
            jit_samples[b] = (double)(t1 - t0) / (double)JIT_PER_BATCH;
        }
        print_stats_row("exp003_map_jit_toggle_emit_call_ns", "ns/op", compute_stats(jit_samples, JIT_BATCHES));
        munmap(jit_bench, 16384 * 64);
    }

    /* (c) Concurrent Thread A emit + Thread B execute in same MAP_JIT arena for 5 seconds */
    void *conc_arena = mmap(NULL, CONC_ARENA_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
    if (conc_arena != MAP_FAILED) {
        conc_ctx_t ctx = {
            .arena = (uint8_t *)conc_arena,
            .published_seq = 0,
            .reader_seq = 0,
            .stop = 0,
            .emit_count = 0,
            .exec_count = 0,
            .mismatch_count = 0
        };
        pthread_t tw, tr;
        pthread_create(&tw, NULL, writer_thread_fn, &ctx);
        pthread_create(&tr, NULL, reader_thread_fn, &ctx);
        sleep(5);
        atomic_store_explicit(&ctx.stop, 1, memory_order_release);
        pthread_join(tw, NULL);
        pthread_join(tr, NULL);
        printf("EXP003|concurrent_map_jit|emitted=%llu|executed=%llu|mismatches=%llu\n",
               (unsigned long long)ctx.emit_count,
               (unsigned long long)ctx.exec_count,
               (unsigned long long)ctx.mismatch_count);
        munmap(conc_arena, CONC_ARENA_SIZE);
    } else {
        printf("EXP003|concurrent_map_jit|mmap_failed_errno=%d\n", errno);
    }
    fflush(stdout);
    }

    /* (d) Non-MAP_JIT anonymous RW -> mprotect(RX) -> execute */
    struct sigaction sa_new, sa_old_segv, sa_old_bus;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_sigaction = fault_handler;
    sa_new.sa_flags = SA_SIGINFO;
    sigemptyset(&sa_new.sa_mask);
    sigaction(SIGSEGV, &sa_new, &sa_old_segv);
    sigaction(SIGBUS, &sa_new, &sa_old_bus);

    if (run_all || strcmp(only, "d") == 0) {
    void *rw_mem = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    int rw_alloc_ok = (rw_mem != MAP_FAILED);
    int mprot_rx_ok = 0, mprot_rx_errno = 0, rw_rx_exec_ok = 0, rw_rx_sig = 0;
    if (rw_alloc_ok) {
        emit_ret_u32_stub((uint32_t *)rw_mem, 0x13572468u);
        sys_icache_invalidate(rw_mem, 16);
        if (mprotect(rw_mem, 16384, PROT_READ | PROT_EXEC) == 0) {
            mprot_rx_ok = 1;
            g_fault_sig = 0;
            if (sigsetjmp(g_jmp_env, 1) == 0) {
                uint32_t rv = ((stub_fn_t)rw_mem)();
                if (rv == 0x13572468u) rw_rx_exec_ok = 1;
            } else {
                rw_rx_sig = (int)g_fault_sig;
            }
        } else {
            mprot_rx_errno = errno;
        }
        munmap(rw_mem, 16384);
    }
    printf("EXP003|anon_rw_to_rx|alloc=%d|mprotect_rx=%d(err=%d)|exec=%d(sig=%d)\n",
           rw_alloc_ok, mprot_rx_ok, mprot_rx_errno, rw_rx_exec_ok, rw_rx_sig);
    fflush(stdout);
    }

    if (run_all || strcmp(only, "e") == 0) {
    /* (e) mach_vm_remap dual RW / RX view test */
    void *src_rw = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
    int remap_ok = 0, remap_kr = 0, remap_exec_ok = 0, remap_exec_sig = 0;
    vm_prot_t out_cur = 0, out_max = 0;
    if (src_rw != MAP_FAILED) {
        emit_ret_u32_stub((uint32_t *)src_rw, 0x24681357u);
        sys_icache_invalidate(src_rw, 16);
        mach_vm_address_t alias_rx = 0;
        kern_return_t kr = mach_vm_remap(
            mach_task_self(), &alias_rx, 16384, 0, VM_FLAGS_ANYWHERE,
            mach_task_self(), (mach_vm_address_t)(uintptr_t)src_rw, FALSE,
            &out_cur, &out_max, VM_INHERIT_NONE);
        remap_kr = (int)kr;
        if (kr == KERN_SUCCESS) {
            remap_ok = 1;
            int mp = mprotect((void *)(uintptr_t)alias_rx, 16384, PROT_READ | PROT_EXEC);
            if (mp == 0) {
                g_fault_sig = 0;
                if (sigsetjmp(g_jmp_env, 1) == 0) {
                    uint32_t rv = ((stub_fn_t)(uintptr_t)alias_rx)();
                    if (rv == 0x24681357u) remap_exec_ok = 1;
                } else {
                    remap_exec_sig = (int)g_fault_sig;
                }
            } else {
                remap_exec_sig = -errno;
            }
            mach_vm_deallocate(mach_task_self(), alias_rx, 16384);
        }
        munmap(src_rw, 16384);
    }
    printf("EXP003|dual_vm_remap|kr=%d|ok=%d|cur_prot=%d|max_prot=%d|exec=%d(sig_or_negerr=%d)\n",
           remap_kr, remap_ok, (int)out_cur, (int)out_max, remap_exec_ok, remap_exec_sig);
    fflush(stdout);
    }

    sigaction(SIGSEGV, &sa_old_segv, NULL);
    sigaction(SIGBUS, &sa_old_bus, NULL);

    if (run_all || strcmp(only, "f") == 0) {
    /* (f) dlopen ad-hoc signed .dylib AOT test */
    double dl_samples[30];
    int dl_ok = 1;
    char dl_err[512] = {0};
    for (int i = 0; i < 30; i++) {
        uint64_t t0 = now_ns();
        dlerror();
        void *h = dlopen(dylib_path, RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            const char *e = dlerror();
            dl_ok = 0;
            snprintf(dl_err, sizeof(dl_err), "%s", e ? e : "dlopen returned NULL with empty dlerror");
            break;
        }
        typedef uint32_t (*aot_fn_t)(uint32_t);
        aot_fn_t fn = (aot_fn_t)dlsym(h, "openrosetta_aot_probe");
        if (!fn || fn(0x11112222u) != (0x11112222u ^ 0xA5A55A5Au)) {
            dl_ok = 0;
            snprintf(dl_err, sizeof(dl_err), "dlsym or return mismatch");
            dlclose(h);
            break;
        }
        dlclose(h);
        uint64_t t1 = now_ns();
        dl_samples[i] = (double)(t1 - t0);
    }
    if (dl_ok) {
        printf("EXP003|dylib_dlopen|ok=1|path=%s\n", dylib_path);
        print_stats_row("exp003_dylib_dlopen_call_dlclose_ns", "ns/iter", compute_stats(dl_samples, 30));
    } else {
        printf("EXP003|dylib_dlopen|ok=0|err=%s\n", dl_err);
    }
    }

    fflush(stdout);
    return 0;
}
