#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern void exp006_worker_loop(uint64_t sentinel,
                               volatile uint32_t *stop_flag,
                               volatile uint32_t *armed_flag,
                               uint64_t *out_iters,
                               uint64_t *out_mismatches,
                               uint64_t *out_last_bad_x18);

extern uint64_t exp006_sync_objc_probe(uint64_t sentinel, void (*fn)(void *), void *ctx);

#define NUM_WORKERS 4

typedef struct {
    int id;
    uint64_t sentinel;
    pthread_t tid;
    volatile uint32_t stop_flag;
    volatile uint32_t armed_flag;
    uint64_t iters;
    uint64_t loop_mismatches;
    uint64_t last_bad_loop_x18;
    atomic_uint_fast64_t sig_count;
    atomic_uint_fast64_t sig_mismatches;
    atomic_uint_fast64_t last_bad_sig_x18;
} worker_state_t;

static worker_state_t g_workers[NUM_WORKERS];
static _Thread_local int t_worker_idx = -1;

static void sigusr1_handler(int sig, siginfo_t *si, void *uap) {
    (void)sig;
    (void)si;
    int idx = t_worker_idx;
    if (idx < 0 || idx >= NUM_WORKERS) return;
    worker_state_t *w = &g_workers[idx];
    if (!__atomic_load_n(&w->armed_flag, __ATOMIC_ACQUIRE)) return;

    ucontext_t *uc = (ucontext_t *)uap;
    uint64_t x18_val = uc->uc_mcontext->__ss.__x[18];
    atomic_fetch_add_explicit(&w->sig_count, 1, memory_order_relaxed);
    if (x18_val != w->sentinel) {
        atomic_fetch_add_explicit(&w->sig_mismatches, 1, memory_order_relaxed);
        atomic_store_explicit(&w->last_bad_sig_x18, x18_val, memory_order_relaxed);
    }
}

static void *worker_thread_entry(void *arg) {
    worker_state_t *w = (worker_state_t *)arg;
    stack_t alt;
    alt.ss_size = 65536;
    alt.ss_sp = malloc(alt.ss_size);
    alt.ss_flags = 0;
    if (!alt.ss_sp || sigaltstack(&alt, NULL) != 0) abort();

    t_worker_idx = w->id;
    exp006_worker_loop(w->sentinel, &w->stop_flag, &w->armed_flag,
                       &w->iters, &w->loop_mismatches, &w->last_bad_loop_x18);
    t_worker_idx = -1;
    free(alt.ss_sp);
    return NULL;
}

typedef struct {
    id<MTLDevice> device;
    id<MTLCommandQueue> queue;
    id<MTLComputePipelineState> pso;
    id<MTLBuffer> buf;
    volatile uint32_t stop_flag;
    uint64_t dispatches;
} metal_noise_ctx_t;

static void *metal_noise_thread(void *arg) {
    metal_noise_ctx_t *mc = (metal_noise_ctx_t *)arg;
    while (!__atomic_load_n(&mc->stop_flag, __ATOMIC_ACQUIRE)) {
        @autoreleasepool {
            NSMutableString *s = [NSMutableString stringWithFormat:@"dispatch_%llu",
                                  (unsigned long long)mc->dispatches];
            (void)[s length];
            id<MTLCommandBuffer> cmd = [mc->queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
            [enc setComputePipelineState:mc->pso];
            [enc setBuffer:mc->buf offset:0 atIndex:0];
            [enc dispatchThreads:MTLSizeMake(1024, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
            [enc endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            mc->dispatches++;
        }
    }
    return NULL;
}

static void sync_objc_callee(void *ctx) {
    (void)ctx;
    @autoreleasepool {
        NSMutableArray *arr = [NSMutableArray array];
        for (int i = 0; i < 10; i++) {
            [arr addObject:@(i)];
        }
        NSString *joined = [arr componentsJoinedByString:@","];
        __asm__ volatile("" : : "r"(joined) : "memory");
    }
}

int main(int argc, char **argv) {
    const char *profile = (argc > 1) ? argv[1] : "unknown";
    int send_signals = !(argc > 2 && strcmp(argv[2], "--no-signals") == 0);
    int rounds = send_signals ? 10000 : 2000; /* 10s with signals, 2s without signals */

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    /* Setup Metal 5th-thread workload */
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError *err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:
        @"#include <metal_stdlib>\nusing namespace metal;\n"
         "kernel void noop_inc(device uint *b [[buffer(0)]], uint gid [[thread_position_in_grid]]) { b[gid] += 1u; }\n"
        options:nil error:&err];
    id<MTLFunction> fn = [lib newFunctionWithName:@"noop_inc"];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:fn error:&err];
    id<MTLCommandQueue> queue = [dev newCommandQueue];
    id<MTLBuffer> buf = [dev newBufferWithLength:4096 options:MTLResourceStorageModeShared];

    metal_noise_ctx_t mc = {
        .device = dev, .queue = queue, .pso = pso, .buf = buf,
        .stop_flag = 0, .dispatches = 0
    };
    pthread_t mthr;
    pthread_create(&mthr, NULL, metal_noise_thread, &mc);

    const uint64_t sentinels[NUM_WORKERS] = {
        0x1111222233334444ULL,
        0x5555666677778888ULL,
        0x9999AAAABBBBCCCCULL,
        0xDDDDEEEEFFFF0001ULL
    };
    memset(g_workers, 0, sizeof(g_workers));
    for (int i = 0; i < NUM_WORKERS; i++) {
        g_workers[i].id = i;
        g_workers[i].sentinel = sentinels[i];
        pthread_create(&g_workers[i].tid, NULL, worker_thread_entry, &g_workers[i]);
    }

    for (int i = 0; i < NUM_WORKERS; i++) {
        while (!__atomic_load_n(&g_workers[i].armed_flag, __ATOMIC_ACQUIRE)) {
            usleep(100);
        }
    }

    /* Deliver ~10,000 SIGUSR1 signals per worker (~10 seconds total) or sleep 2s without signals */
    for (int round = 0; round < rounds; round++) {
        if (send_signals) {
            for (int i = 0; i < NUM_WORKERS; i++) {
                pthread_kill(g_workers[i].tid, SIGUSR1);
            }
        }
        usleep(1000);
    }

    for (int i = 0; i < NUM_WORKERS; i++) {
        __atomic_store_n(&g_workers[i].stop_flag, 1, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < NUM_WORKERS; i++) {
        pthread_join(g_workers[i].tid, NULL);
    }

    __atomic_store_n(&mc.stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(mthr, NULL);

    uint64_t total_iters = 0, total_loop_mis = 0, total_sigs = 0, total_sig_mis = 0;
    printf("EXP006|profile=%s|send_signals=%d|metal_dispatches=%llu\n",
           profile, send_signals, (unsigned long long)mc.dispatches);
    for (int i = 0; i < NUM_WORKERS; i++) {
        uint64_t sc = atomic_load(&g_workers[i].sig_count);
        uint64_t sm = atomic_load(&g_workers[i].sig_mismatches);
        uint64_t bad_sig = atomic_load(&g_workers[i].last_bad_sig_x18);
        total_iters += g_workers[i].iters;
        total_loop_mis += g_workers[i].loop_mismatches;
        total_sigs += sc;
        total_sig_mis += sm;
        printf("EXP006|worker=%d|sentinel=0x%016llx|iters=%llu|loop_mismatches=%llu(last_bad=0x%016llx)|sigs=%llu|sig_mismatches=%llu(last_bad=0x%016llx)\n",
               i, (unsigned long long)g_workers[i].sentinel,
               (unsigned long long)g_workers[i].iters,
               (unsigned long long)g_workers[i].loop_mismatches,
               (unsigned long long)g_workers[i].last_bad_loop_x18,
               (unsigned long long)sc,
               (unsigned long long)sm,
               (unsigned long long)bad_sig);
    }

    /* Synchronous same-thread Objective-C probe */
    uint64_t sync_sentinel = 0xCAFEBABE12345678ULL;
    uint64_t after_objc = exp006_sync_objc_probe(sync_sentinel, sync_objc_callee, NULL);
    printf("EXP006|sync_same_thread_objc|sent=0x%016llx|after=0x%016llx|preserved=%d\n",
           (unsigned long long)sync_sentinel, (unsigned long long)after_objc,
           after_objc == sync_sentinel ? 1 : 0);

    printf("EXP006|totals|iters=%llu|loop_mismatches=%llu|sigs=%llu|sig_mismatches=%llu\n",
           (unsigned long long)total_iters,
           (unsigned long long)total_loop_mis,
           (unsigned long long)total_sigs,
           (unsigned long long)total_sig_mis);

    return (total_loop_mis == 0 && total_sig_mis == 0) ? 0 : 2;
}
