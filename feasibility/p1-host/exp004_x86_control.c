#include "common_stats.h"

#include <pthread.h>
#include <pthread/qos.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <xmmintrin.h>

__attribute__((noinline)) static uint64_t k1_scan_rosetta(const uint64_t *buf, size_t count_div4, uint64_t passes) {
    uint64_t sum = 0;
    for (uint64_t p = 0; p < passes; p++) {
        const uint64_t *ptr = buf;
        for (size_t i = 0; i < count_div4; i++) {
            uint64_t a, b, c, d;
            __asm__ volatile(
                "movq 0(%4), %0\n\t"
                "movq 8(%4), %1\n\t"
                "movq 16(%4), %2\n\t"
                "movq 24(%4), %3\n\t"
                : "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d)
                : "r"(ptr)
                : "memory");
            sum += a + b + c + d;
            ptr += 4;
        }
    }
    return sum;
}

__attribute__((noinline)) static uint64_t k2_chase_rosetta(const uint64_t *next, uint64_t start_idx, uint64_t hops) {
    uint64_t idx = start_idx;
    for (uint64_t i = 0; i < hops; i++) {
        idx = next[idx];
    }
    return idx;
}

typedef struct {
    uint64_t head;
    uint64_t pad1[7];
    uint64_t tail;
    uint64_t pad2[7];
    uint64_t mask;
    uint64_t cap;
    uint64_t slots[4096];
} spsc_ring_t;

typedef struct {
    spsc_ring_t *ring;
    uint64_t iters;
    uint64_t sum;
} k3_arg_t;

static void *k3_cons_rosetta(void *arg) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    k3_arg_t *a = (k3_arg_t *)arg;
    spsc_ring_t *r = a->ring;
    uint64_t mask = r->mask;
    uint64_t tail = 0;
    uint64_t sum = 0;
    while (tail < a->iters) {
        while (__atomic_load_n(&r->head, __ATOMIC_ACQUIRE) <= tail) {}
        sum += r->slots[tail & mask];
        tail++;
        __atomic_store_n(&r->tail, tail, __ATOMIC_RELEASE);
    }
    a->sum = sum;
    return NULL;
}

static void k3_prod_rosetta(spsc_ring_t *r, uint64_t iters) {
    uint64_t mask = r->mask;
    uint64_t cap = r->cap;
    uint64_t head = 0;
    while (head < iters) {
        while (head - __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE) >= cap) {}
        r->slots[head & mask] = head;
        head++;
        __atomic_store_n(&r->head, head, __ATOMIC_RELEASE);
    }
}

static double run_k3_once(spsc_ring_t *ring, uint64_t iters) {
    memset(ring, 0, sizeof(*ring));
    ring->mask = 4095;
    ring->cap = 4096;
    k3_arg_t arg = { .ring = ring, .iters = iters, .sum = 0 };
    pthread_t cons;
    uint64_t t0 = now_ns();
    pthread_create(&cons, NULL, k3_cons_rosetta, &arg);
    k3_prod_rosetta(ring, iters);
    pthread_join(cons, NULL);
    uint64_t t1 = now_ns();
    uint64_t expected = (iters * (iters - 1)) / 2;
    if (arg.sum != expected) abort();
    return (double)(t1 - t0) / 1e6;
}

__attribute__((noinline)) static void k4_simd_rosetta(const float * __restrict A,
                                                      const float * __restrict B,
                                                      float * __restrict C,
                                                      uint64_t iters) {
    for (uint64_t k = 0; k < iters; k++) {
        __asm__ volatile("" : "+r"(A), "+r"(B) : : "memory");
        __m128 b0 = _mm_loadu_ps(B + 0);
        __m128 b1 = _mm_loadu_ps(B + 4);
        __m128 b2 = _mm_loadu_ps(B + 8);
        __m128 b3 = _mm_loadu_ps(B + 12);
        for (int i = 0; i < 4; i++) {
            __m128 row = _mm_loadu_ps(A + i * 4);
            __m128 r0 = _mm_mul_ps(b0, _mm_shuffle_ps(row, row, 0x00));
            __m128 r1 = _mm_mul_ps(b1, _mm_shuffle_ps(row, row, 0x55));
            __m128 r2 = _mm_mul_ps(b2, _mm_shuffle_ps(row, row, 0xAA));
            __m128 r3 = _mm_mul_ps(b3, _mm_shuffle_ps(row, row, 0xFF));
            __m128 res = _mm_add_ps(_mm_add_ps(r0, r1), _mm_add_ps(r2, r3));
            _mm_storeu_ps(C + i * 4, res);
        }
        __asm__ volatile("" : : "m"(*C) : "memory");
    }
}

__attribute__((noinline)) static uint64_t k5_mixed_rosetta(uint64_t *heap, uint64_t iters) {
    volatile uint64_t stk[4] = {1, 2, 3, 4};
    volatile uint64_t *hp = heap;
    for (uint64_t i = 0; i < iters; i++) {
        uint64_t s0 = stk[0];
        uint64_t s1 = stk[1];
        uint64_t s2 = stk[2];
        uint64_t s3 = stk[3];
        uint64_t h0 = hp[0];
        uint64_t h1 = hp[1];
        s0 += h0;
        s1 ^= h1;
        s2 += s0;
        s3 += s1;
        stk[0] = s0;
        stk[1] = s1;
        stk[2] = s2;
        stk[3] = s3;
        hp[0] = s2;
        hp[1] = s3;
    }
    return stk[3];
}

int main(int argc, char **argv) {
    int cold_only = (argc > 1 && strcmp(argv[1], "--cold") == 0);
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    if (cold_only) {
        uint64_t t0 = now_ns();
        volatile uint64_t x = 1;
        uint64_t t1 = now_ns();
        printf("ROSETTA_COLD_INPROC_NS=%llu|val=%llu\n", (unsigned long long)(t1 - t0), (unsigned long long)x);
        return 0;
    }

    enum { WARMUP = 3, SAMPLES = 30 };
    double samples[SAMPLES];

    const size_t k1_len = 524288;
    uint64_t *k1_buf = (uint64_t *)aligned_alloc(64, k1_len * sizeof(uint64_t));
    for (size_t i = 0; i < k1_len; i++) k1_buf[i] = (uint64_t)(i + 1);
    for (int w = 0; w < WARMUP; w++) {
        uint64_t s = k1_scan_rosetta(k1_buf, k1_len / 4, 16);
        __asm__ volatile("" : : "r"(s) : "memory");
    }
    for (int i = 0; i < SAMPLES; i++) {
        uint64_t t0 = now_ns();
        uint64_t s = k1_scan_rosetta(k1_buf, k1_len / 4, 16);
        uint64_t t1 = now_ns();
        __asm__ volatile("" : : "r"(s) : "memory");
        samples[i] = (double)(t1 - t0) / 1e6;
    }
    print_stats_row("k1_rosetta2", "ms", compute_stats(samples, SAMPLES));
    free(k1_buf);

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
    for (int w = 0; w < WARMUP; w++) {
        uint64_t s = k2_chase_rosetta(k2_buf, 0, 2000000ULL);
        __asm__ volatile("" : : "r"(s) : "memory");
    }
    for (int i = 0; i < SAMPLES; i++) {
        uint64_t t0 = now_ns();
        uint64_t s = k2_chase_rosetta(k2_buf, 0, 2000000ULL);
        uint64_t t1 = now_ns();
        __asm__ volatile("" : : "r"(s) : "memory");
        samples[i] = (double)(t1 - t0) / 1e6;
    }
    print_stats_row("k2_rosetta2", "ms", compute_stats(samples, SAMPLES));
    free(k2_buf);

    size_t ring_alloc_sz = (sizeof(spsc_ring_t) + 63ULL) & ~63ULL;
    spsc_ring_t *ring = (spsc_ring_t *)aligned_alloc(64, ring_alloc_sz);
    for (int w = 0; w < WARMUP; w++) (void)run_k3_once(ring, 2000000ULL);
    for (int i = 0; i < SAMPLES; i++) samples[i] = run_k3_once(ring, 2000000ULL);
    print_stats_row("k3_rosetta2", "ms", compute_stats(samples, SAMPLES));
    free(ring);

    float *A = (float *)aligned_alloc(64, 64);
    float *B = (float *)aligned_alloc(64, 64);
    float *C = (float *)aligned_alloc(64, 64);
    for (int i = 0; i < 16; i++) { A[i] = 1.0f + 0.1f * i; B[i] = 0.5f + 0.05f * i; C[i] = 0.0f; }
    for (int w = 0; w < WARMUP; w++) k4_simd_rosetta(A, B, C, 2000000ULL);
    for (int i = 0; i < SAMPLES; i++) {
        uint64_t t0 = now_ns();
        k4_simd_rosetta(A, B, C, 2000000ULL);
        uint64_t t1 = now_ns();
        samples[i] = (double)(t1 - t0) / 1e6;
    }
    print_stats_row("k4_rosetta2", "ms", compute_stats(samples, SAMPLES));
    free(A); free(B); free(C);

    uint64_t *k5_heap = (uint64_t *)aligned_alloc(64, 64);
    k5_heap[0] = 7; k5_heap[1] = 13;
    for (int w = 0; w < WARMUP; w++) {
        uint64_t s = k5_mixed_rosetta(k5_heap, 5000000ULL);
        __asm__ volatile("" : : "r"(s) : "memory");
    }
    for (int i = 0; i < SAMPLES; i++) {
        uint64_t t0 = now_ns();
        uint64_t s = k5_mixed_rosetta(k5_heap, 5000000ULL);
        uint64_t t1 = now_ns();
        __asm__ volatile("" : : "r"(s) : "memory");
        samples[i] = (double)(t1 - t0) / 1e6;
    }
    print_stats_row("k5_rosetta2", "ms", compute_stats(samples, SAMPLES));
    free(k5_heap);

    return 0;
}
