#include "common_stats.h"

#include <pthread.h>
#include <pthread/qos.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* External assembly probes */
extern int probe_flagm_cfinv(void);
extern int probe_flagm_rmif(void);
extern int probe_flagm2_setf8(void);
extern int probe_flagm2_axflag(void);
extern uint64_t probe_lrcpc_ldapr(void);
extern uint64_t probe_lrcpc2_ldapur_stlur(void);
extern uint64_t probe_lrcpc3_ldiapp_stilp(void);
extern uint64_t probe_lse_atomics(void);

/* External assembly kernels */
extern uint64_t k1_scan_plain(const uint64_t *buf, size_t count_div4, uint64_t passes);
extern uint64_t k1_scan_sc(const uint64_t *buf, size_t count_div4, uint64_t passes);
extern uint64_t k1_scan_ldapr(const uint64_t *buf, size_t count_div4, uint64_t passes);
extern uint64_t k1_scan_lrcpc2(const uint64_t *buf, size_t count_div4, uint64_t passes);

extern uint64_t k2_chase_plain(const uint64_t *next, uint64_t start_idx, uint64_t hops);
extern uint64_t k2_chase_sc(const uint64_t *next, uint64_t start_idx, uint64_t hops);
extern uint64_t k2_chase_ldapr(const uint64_t *next, uint64_t start_idx, uint64_t hops);

typedef struct {
    uint64_t head;
    uint64_t pad1[7];
    uint64_t tail;
    uint64_t pad2[7];
    uint64_t mask;
    uint64_t cap;
    uint64_t slots[4096];
} spsc_ring_t;

extern void k3_spsc_prod_plain(spsc_ring_t *r, uint64_t iters);
extern uint64_t k3_spsc_cons_plain(spsc_ring_t *r, uint64_t iters);
extern void k3_spsc_prod_sc(spsc_ring_t *r, uint64_t iters);
extern uint64_t k3_spsc_cons_sc(spsc_ring_t *r, uint64_t iters);
extern void k3_spsc_prod_tso(spsc_ring_t *r, uint64_t iters);
extern uint64_t k3_spsc_cons_tso(spsc_ring_t *r, uint64_t iters);

extern void k4_simd_plain(const float *A, const float *B, float *C, uint64_t iters);
extern void k4_simd_dmb(const float *A, const float *B, float *C, uint64_t iters);
extern void k4_simd_split64(const float *A, const float *B, float *C, uint64_t iters);

extern uint64_t k5_mixed_plain(uint64_t *heap, uint64_t iters);
extern uint64_t k5_mixed_sc(uint64_t *heap, uint64_t iters);
extern uint64_t k5_mixed_ldapr(uint64_t *heap, uint64_t iters);
extern uint64_t k5_mixed_lrcpc2(uint64_t *heap, uint64_t iters);
extern uint64_t k5_mixed_elided(uint64_t *heap, uint64_t iters);

static sigjmp_buf g_ill_jmp;
static void sigill_handler(int sig) {
    (void)sig;
    siglongjmp(g_ill_jmp, 1);
}

static int run_guarded_probe(const char *name, uint64_t (*fn)(void), uint64_t expected) {
    struct sigaction sa_new, sa_old;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_handler = sigill_handler;
    sigemptyset(&sa_new.sa_mask);
    sigaction(SIGILL, &sa_new, &sa_old);
    int ok = 0;
    uint64_t val = 0;
    if (sigsetjmp(g_ill_jmp, 1) == 0) {
        val = fn();
        ok = (val == expected) ? 1 : 0;
    } else {
        ok = -1; /* SIGILL */
    }
    sigaction(SIGILL, &sa_old, NULL);
    printf("PROBE|%s|status=%s|val=0x%llx\n",
           name, ok == 1 ? "PASS" : (ok == -1 ? "SIGILL" : "MISMATCH"),
           (unsigned long long)val);
    return ok;
}

static uint64_t wrap_cfinv(void) { return (uint64_t)probe_flagm_cfinv(); }
static uint64_t wrap_rmif(void) { return (uint64_t)probe_flagm_rmif(); }
static uint64_t wrap_setf8(void) { return (uint64_t)probe_flagm2_setf8(); }
static uint64_t wrap_axflag(void) { return (uint64_t)probe_flagm2_axflag(); }

typedef struct {
    spsc_ring_t *ring;
    uint64_t iters;
    int variant; /* 0=plain, 1=sc, 2=tso */
    uint64_t sum;
} k3_thread_arg_t;

static void *k3_cons_thread(void *arg) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    k3_thread_arg_t *a = (k3_thread_arg_t *)arg;
    if (a->variant == 0) a->sum = k3_spsc_cons_plain(a->ring, a->iters);
    else if (a->variant == 1) a->sum = k3_spsc_cons_sc(a->ring, a->iters);
    else a->sum = k3_spsc_cons_tso(a->ring, a->iters);
    return NULL;
}

static double run_k3_once(spsc_ring_t *ring, uint64_t iters, int variant) {
    memset(ring, 0, sizeof(*ring));
    ring->mask = 4095;
    ring->cap = 4096;
    k3_thread_arg_t arg = { .ring = ring, .iters = iters, .variant = variant, .sum = 0 };
    pthread_t cons;
    uint64_t t0 = now_ns();
    pthread_create(&cons, NULL, k3_cons_thread, &arg);
    if (variant == 0) k3_spsc_prod_plain(ring, iters);
    else if (variant == 1) k3_spsc_prod_sc(ring, iters);
    else k3_spsc_prod_tso(ring, iters);
    pthread_join(cons, NULL);
    uint64_t t1 = now_ns();
    uint64_t expected = (iters * (iters - 1)) / 2;
    if (arg.sum != expected) {
        fprintf(stderr, "FAIL k3 variant=%d sum=%llu expected=%llu\n",
                variant, (unsigned long long)arg.sum, (unsigned long long)expected);
        abort();
    }
    return (double)(t1 - t0) / 1e6; /* ms */
}

int main(void) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    /* Part A: Live instruction probes */
    run_guarded_probe("FEAT_FlagM_cfinv", wrap_cfinv, 1);
    run_guarded_probe("FEAT_FlagM_rmif", wrap_rmif, 1);
    run_guarded_probe("FEAT_FlagM2_setf8", wrap_setf8, 1);
    run_guarded_probe("FEAT_FlagM2_axflag", wrap_axflag, 1);
    run_guarded_probe("FEAT_LRCPC_ldapr", probe_lrcpc_ldapr, 0x42);
    run_guarded_probe("FEAT_LRCPC2_ldapur_stlur", probe_lrcpc2_ldapur_stlur, 0x43);
    run_guarded_probe("FEAT_LRCPC3_ldiapp_stilp", probe_lrcpc3_ldiapp_stilp, 0x44);
    run_guarded_probe("FEAT_LSE_ldaddal_casal", probe_lse_atomics, 99);

    enum { WARMUP = 3, SAMPLES = 30 };
    double samples[SAMPLES];

    /* ~50 ms CPU frequency warm-up spin */
    uint64_t spin_t0 = now_ns();
    volatile uint64_t spin_acc = 0;
    while (now_ns() - spin_t0 < 50000000ULL) {
        spin_acc++;
    }

    /* Kernel 1: 4 MiB array scan, 16 passes per sample (64 MiB/sample) */
    const size_t k1_len = 524288;
    uint64_t *k1_buf = (uint64_t *)aligned_alloc(64, k1_len * sizeof(uint64_t));
    for (size_t i = 0; i < k1_len; i++) k1_buf[i] = (uint64_t)(i + 1);
    const uint64_t k1_passes = 16;

    typedef uint64_t (*k1_fn_t)(const uint64_t *, size_t, uint64_t);
    struct { const char *name; k1_fn_t fn; } k1_vars[] = {
        {"k1_plain", k1_scan_plain},
        {"k1_sc", k1_scan_sc},
        {"k1_ldapr", k1_scan_ldapr},
        {"k1_lrcpc2", k1_scan_lrcpc2}
    };
    for (size_t v = 0; v < 4; v++) {
        for (int w = 0; w < WARMUP; w++) {
            uint64_t s = k1_vars[v].fn(k1_buf, k1_len / 4, k1_passes);
            __asm__ volatile("" : : "r"(s) : "memory");
        }
        for (int i = 0; i < SAMPLES; i++) {
            uint64_t t0 = now_ns();
            uint64_t s = k1_vars[v].fn(k1_buf, k1_len / 4, k1_passes);
            uint64_t t1 = now_ns();
            __asm__ volatile("" : : "r"(s) : "memory");
            samples[i] = (double)(t1 - t0) / 1e6;
        }
        print_stats_row(k1_vars[v].name, "ms", compute_stats(samples, SAMPLES));
    }
    free(k1_buf);

    /* Kernel 2: Pointer chasing over 262,144 nodes (2 MiB), 2,000,000 hops */
    const size_t k2_len = 262144;
    uint64_t *k2_buf = (uint64_t *)aligned_alloc(64, k2_len * sizeof(uint64_t));
    for (size_t i = 0; i < k2_len; i++) k2_buf[i] = i;
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    for (size_t i = k2_len - 1; i > 0; i--) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        uint64_t r = rng * 0x2545F4914F6CDD1DULL;
        size_t j = (size_t)(r % i);
        uint64_t tmp = k2_buf[i]; k2_buf[i] = k2_buf[j]; k2_buf[j] = tmp;
    }
    const uint64_t k2_hops = 2000000ULL;
    typedef uint64_t (*k2_fn_t)(const uint64_t *, uint64_t, uint64_t);
    struct { const char *name; k2_fn_t fn; } k2_vars[] = {
        {"k2_plain", k2_chase_plain},
        {"k2_sc", k2_chase_sc},
        {"k2_ldapr", k2_chase_ldapr}
    };
    for (size_t v = 0; v < 3; v++) {
        for (int w = 0; w < WARMUP; w++) {
            uint64_t s = k2_vars[v].fn(k2_buf, 0, k2_hops);
            __asm__ volatile("" : : "r"(s) : "memory");
        }
        for (int i = 0; i < SAMPLES; i++) {
            uint64_t t0 = now_ns();
            uint64_t s = k2_vars[v].fn(k2_buf, 0, k2_hops);
            uint64_t t1 = now_ns();
            __asm__ volatile("" : : "r"(s) : "memory");
            samples[i] = (double)(t1 - t0) / 1e6;
        }
        print_stats_row(k2_vars[v].name, "ms", compute_stats(samples, SAMPLES));
    }
    free(k2_buf);

    /* Kernel 3: SPSC ring buffer (2,000,000 messages) */
    size_t ring_alloc_sz = (sizeof(spsc_ring_t) + 63ULL) & ~63ULL;
    spsc_ring_t *ring = (spsc_ring_t *)aligned_alloc(64, ring_alloc_sz);
    const uint64_t k3_iters = 2000000ULL;
    const char *k3_names[] = {"k3_plain_acqrel", "k3_sc", "k3_tso_all"};
    for (int v = 0; v < 3; v++) {
        for (int w = 0; w < WARMUP; w++) (void)run_k3_once(ring, k3_iters, v);
        for (int i = 0; i < SAMPLES; i++) samples[i] = run_k3_once(ring, k3_iters, v);
        print_stats_row(k3_names[v], "ms", compute_stats(samples, SAMPLES));
    }
    free(ring);

    /* Kernel 4: Dense 128-bit SIMD 4x4 float matmul (2,000,000 iters) */
    float *A = (float *)aligned_alloc(64, 64);
    float *B = (float *)aligned_alloc(64, 64);
    float *C = (float *)aligned_alloc(64, 64);
    for (int i = 0; i < 16; i++) { A[i] = 1.0f + 0.1f * i; B[i] = 0.5f + 0.05f * i; C[i] = 0.0f; }
    const uint64_t k4_iters = 2000000ULL;
    typedef void (*k4_fn_t)(const float *, const float *, float *, uint64_t);
    struct { const char *name; k4_fn_t fn; } k4_vars[] = {
        {"k4_plain", k4_simd_plain},
        {"k4_dmb", k4_simd_dmb},
        {"k4_split64", k4_simd_split64}
    };
    for (size_t v = 0; v < 3; v++) {
        for (int w = 0; w < WARMUP; w++) k4_vars[v].fn(A, B, C, k4_iters);
        for (int i = 0; i < SAMPLES; i++) {
            uint64_t t0 = now_ns();
            k4_vars[v].fn(A, B, C, k4_iters);
            uint64_t t1 = now_ns();
            __asm__ volatile("" : : "m"(*C) : "memory");
            samples[i] = (double)(t1 - t0) / 1e6;
        }
        print_stats_row(k4_vars[v].name, "ms", compute_stats(samples, SAMPLES));
    }
    free(A); free(B); free(C);

    /* Kernel 5: Mixed stack-spill + heap-update (5,000,000 iters) */
    uint64_t *k5_heap = (uint64_t *)aligned_alloc(64, 64);
    k5_heap[0] = 7; k5_heap[1] = 13;
    const uint64_t k5_iters = 5000000ULL;
    typedef uint64_t (*k5_fn_t)(uint64_t *, uint64_t);
    struct { const char *name; k5_fn_t fn; } k5_vars[] = {
        {"k5_plain", k5_mixed_plain},
        {"k5_sc", k5_mixed_sc},
        {"k5_ldapr", k5_mixed_ldapr},
        {"k5_lrcpc2", k5_mixed_lrcpc2},
        {"k5_elided", k5_mixed_elided}
    };
    for (size_t v = 0; v < 5; v++) {
        for (int w = 0; w < WARMUP; w++) {
            uint64_t s = k5_vars[v].fn(k5_heap, k5_iters);
            __asm__ volatile("" : : "r"(s) : "memory");
        }
        for (int i = 0; i < SAMPLES; i++) {
            uint64_t t0 = now_ns();
            uint64_t s = k5_vars[v].fn(k5_heap, k5_iters);
            uint64_t t1 = now_ns();
            __asm__ volatile("" : : "r"(s) : "memory");
            samples[i] = (double)(t1 - t0) / 1e6;
        }
        print_stats_row(k5_vars[v].name, "ms", compute_stats(samples, SAMPLES));
    }
    free(k5_heap);

    return 0;
}
