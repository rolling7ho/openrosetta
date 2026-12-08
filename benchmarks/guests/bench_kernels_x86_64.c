// Spec: ADR-005 (Hardware-Equivalent Paired CPU Throughput Benchmark Guest Kernels)

#include <pthread.h>
#include <pthread/qos.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <xmmintrin.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

__attribute__((noinline))
static uint64_t kernel_k1_scan(const uint64_t* buf, size_t count, uint64_t passes) {
    uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    for (uint64_t p = 0; p < passes; ++p) {
        for (size_t i = 0; i < count; i += 4) {
            s0 += buf[i + 0];
            s1 += buf[i + 1];
            s2 += buf[i + 2];
            s3 += buf[i + 3];
        }
    }
    return s0 ^ (s1 << 1) ^ (s2 << 2) ^ (s3 << 3);
}

__attribute__((noinline))
static uint64_t kernel_k2_chase(const uint64_t* next, uint64_t start_idx, uint64_t hops) {
    uint64_t idx = start_idx;
    uint64_t acc = 0;
    for (uint64_t i = 0; i < hops; ++i) {
        idx = next[idx];
        acc += idx;
    }
    return acc ^ idx;
}

__attribute__((noinline))
static uint64_t kernel_k4_simd_vec4(const float* a, const float* b, float* out, uint64_t iters) {
    __m128 va0 = _mm_load_ps(a + 0);
    __m128 va1 = _mm_load_ps(a + 4);
    __m128 vb0 = _mm_load_ps(b + 0);
    __m128 vb1 = _mm_load_ps(b + 4);
    __m128 acc0 = _mm_setzero_ps();
    __m128 acc1 = _mm_setzero_ps();
    for (uint64_t i = 0; i < iters; ++i) {
        acc0 = _mm_add_ps(_mm_mul_ps(va0, vb0), acc0);
        acc1 = _mm_add_ps(_mm_mul_ps(va1, vb1), acc1);
        va0 = _mm_add_ps(va0, vb1);
        va1 = _mm_sub_ps(va1, vb0);
    }
    __m128 res = _mm_add_ps(acc0, acc1);
    _mm_store_ps(out, res);
    uint64_t lo = 0, hi = 0;
    memcpy(&lo, out, 8);
    memcpy(&hi, out + 2, 8);
    return lo ^ hi;
}

__attribute__((noinline))
static uint64_t kernel_k5_mixed_stack_heap(uint64_t* heap, uint64_t iters) {
    volatile uint64_t stk[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint64_t acc = 0;
    for (uint64_t i = 0; i < iters; ++i) {
        size_t s = (size_t)(i & 7ULL);
        uint64_t v = stk[s];
        uint64_t h = heap[i & 3ULL];
        uint64_t next = (v ^ (h * 0x9E3779B97F4A7C15ULL)) + i;
        stk[(s + 1) & 7ULL] = next;
        heap[(i + 1) & 3ULL] = next ^ acc;
        acc += next;
    }
    return acc ^ stk[0] ^ heap[0];
}

int main(int argc, char** argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <k1_array_scan|k2_pointer_chase|k4_simd_vec4|k5_mixed_stack_heap> <warmups> <samples>\n", argv[0]);
        return 64;
    }

    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    const char* kernel = argv[1];
    const int warmups = atoi(argv[2]);
    const int samples = atoi(argv[3]);
    uint64_t checksum = 0;

    if (strcmp(kernel, "k1_array_scan") == 0) {
        const size_t n = 131072u;  // 1 MiB
        uint64_t* buf = (uint64_t*)malloc(n * sizeof(uint64_t));
        for (size_t i = 0; i < n; ++i) buf[i] = (uint64_t)(i * 17u + 3u);
        const uint64_t passes = 32ULL;

        for (int w = 0; w < warmups; ++w) {
            checksum ^= kernel_k1_scan(buf, n, passes);
        }
        checksum = 0;
        for (int i = 0; i < samples; ++i) {
            uint64_t t0 = now_ns();
            uint64_t r = kernel_k1_scan(buf, n, passes);
            uint64_t t1 = now_ns();
            checksum = (checksum * 1315423911ULL) ^ r;
            printf("SAMPLE|%s|%d|%.6f\n", kernel, i, (double)(t1 - t0) / 1e6);
        }
        free(buf);
    } else if (strcmp(kernel, "k2_pointer_chase") == 0) {
        const size_t n = 65536u;
        uint64_t* next = (uint64_t*)malloc(n * sizeof(uint64_t));
        for (size_t i = 0; i < n; ++i) next[i] = (i + 1u) % n;
        uint64_t rng = 0x9E3779B97F4A7C15ULL;
        for (size_t i = n - 1u; i > 0u; --i) {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            uint64_t r = rng * 0x2545F4914F6CDD1DULL;
            size_t j = (size_t)(r % i);
            uint64_t tmp = next[i];
            next[i] = next[j];
            next[j] = tmp;
        }
        const uint64_t hops = 1000000ULL;

        for (int w = 0; w < warmups; ++w) {
            checksum ^= kernel_k2_chase(next, 0ULL, hops);
        }
        checksum = 0;
        for (int i = 0; i < samples; ++i) {
            uint64_t t0 = now_ns();
            uint64_t r = kernel_k2_chase(next, 0ULL, hops);
            uint64_t t1 = now_ns();
            checksum = (checksum * 1315423911ULL) ^ r;
            printf("SAMPLE|%s|%d|%.6f\n", kernel, i, (double)(t1 - t0) / 1e6);
        }
        free(next);
    } else if (strcmp(kernel, "k4_simd_vec4") == 0) {
        float* a = (float*)aligned_alloc(64, 64);
        float* b = (float*)aligned_alloc(64, 64);
        float* c = (float*)aligned_alloc(64, 64);
        for (int i = 0; i < 16; ++i) {
            a[i] = 1.0f + 0.01f * (float)i;
            b[i] = 0.0001f * (float)(i + 1);
            c[i] = 0.0f;
        }
        const uint64_t iters = 2000000ULL;

        for (int w = 0; w < warmups; ++w) {
            checksum ^= kernel_k4_simd_vec4(a, b, c, iters);
        }
        checksum = 0;
        for (int i = 0; i < samples; ++i) {
            uint64_t t0 = now_ns();
            uint64_t r = kernel_k4_simd_vec4(a, b, c, iters);
            uint64_t t1 = now_ns();
            checksum = (checksum * 1315423911ULL) ^ r;
            printf("SAMPLE|%s|%d|%.6f\n", kernel, i, (double)(t1 - t0) / 1e6);
        }
        free(a);
        free(b);
        free(c);
    } else if (strcmp(kernel, "k5_mixed_stack_heap") == 0) {
        uint64_t* heap = (uint64_t*)malloc(32);
        heap[0] = 7;
        heap[1] = 13;
        heap[2] = 29;
        heap[3] = 53;
        const uint64_t iters = 1000000ULL;

        for (int w = 0; w < warmups; ++w) {
            checksum ^= kernel_k5_mixed_stack_heap(heap, iters);
        }
        checksum = 0;
        heap[0] = 7;
        heap[1] = 13;
        heap[2] = 29;
        heap[3] = 53;
        for (int i = 0; i < samples; ++i) {
            uint64_t t0 = now_ns();
            uint64_t r = kernel_k5_mixed_stack_heap(heap, iters);
            uint64_t t1 = now_ns();
            checksum = (checksum * 1315423911ULL) ^ r;
            printf("SAMPLE|%s|%d|%.6f\n", kernel, i, (double)(t1 - t0) / 1e6);
        }
        free(heap);
    } else {
        fprintf(stderr, "Unknown kernel: %s\n", kernel);
        return 64;
    }

    printf("CHECKSUM|%s|0x%016llx\n", kernel, (unsigned long long)checksum);
    return 0;
}
