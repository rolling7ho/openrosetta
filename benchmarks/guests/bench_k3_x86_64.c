// Spec: ADR-005 (Hardware-Equivalent k3 SPSC Ring-Buffer Throughput Guest Benchmark)

#include <pthread.h>
#include <pthread/qos.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define RING_CAP 256ULL
#define RING_MASK 255ULL

struct SpscRing {
    _Alignas(128) volatile uint64_t head;
    _Alignas(128) volatile uint64_t tail;
    _Alignas(128) uint64_t slots[RING_CAP];
};

struct ThreadArgs {
    struct SpscRing* ring;
    uint64_t count;
    uint64_t checksum;
};

static inline uint64_t rol64(uint64_t v, unsigned s) {
    return (v << s) | (v >> (64u - s));
}

static inline void cpu_spin_hint(void) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("pause" ::: "memory");
#endif
}

static void* producer_thread(void* arg) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    struct ThreadArgs* a = (struct ThreadArgs*)arg;
    struct SpscRing* r = a->ring;
    const uint64_t n = a->count;
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t h = 0;
        for (;;) {
            h = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
            uint64_t t = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
            if ((h - t) < RING_CAP) break;
            cpu_spin_hint();
        }
        r->slots[h & RING_MASK] = i * 0x9E3779B97F4A7C15ULL + 3ULL;
        __atomic_store_n(&r->head, h + 1ULL, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void* consumer_thread(void* arg) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    struct ThreadArgs* a = (struct ThreadArgs*)arg;
    struct SpscRing* r = a->ring;
    const uint64_t n = a->count;
    uint64_t chk = 0;
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t t = 0;
        for (;;) {
            t = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);
            uint64_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
            if (t < h) break;
            cpu_spin_hint();
        }
        uint64_t v = r->slots[t & RING_MASK];
        __atomic_store_n(&r->tail, t + 1ULL, __ATOMIC_RELEASE);
        chk = rol64(chk, 5u) ^ v;
    }
    a->checksum = chk;
    return NULL;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char** argv) {
    const int warmups = (argc >= 2) ? atoi(argv[1]) : 3;
    const int samples = (argc >= 3) ? atoi(argv[2]) : 30;
    const uint64_t count = (argc >= 4) ? strtoull(argv[3], NULL, 10) : 200000ULL;

    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    struct SpscRing* ring = (struct SpscRing*)aligned_alloc(128, sizeof(struct SpscRing));
    uint64_t overall_chk = 0;

    for (int s = -warmups; s < samples; ++s) {
        ring->head = 0;
        ring->tail = 0;
        struct ThreadArgs pa = {ring, count, 0};
        struct ThreadArgs ca = {ring, count, 0};
        pthread_t pt, ct;
        const uint64_t t0 = now_ns();
        pthread_create(&pt, NULL, producer_thread, &pa);
        pthread_create(&ct, NULL, consumer_thread, &ca);
        pthread_join(pt, NULL);
        pthread_join(ct, NULL);
        const uint64_t t1 = now_ns();
        if (s >= 0) {
            overall_chk = (overall_chk * 1315423911ULL) ^ ca.checksum;
            printf("SAMPLE|k3_spsc_ring|%d|%.6f\n", s, (double)(t1 - t0) / 1e6);
        }
    }

    printf("CHECKSUM|k3_spsc_ring|0x%016llx\n", (unsigned long long)overall_chk);
    free(ring);
    return 0;
}
