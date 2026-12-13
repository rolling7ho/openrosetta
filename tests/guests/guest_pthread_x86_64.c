// Spec: ADR-006 (Guest x86_64 POSIX pthreads, Mach-O TLV isolation, and %gs TLS verification)

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

_Thread_local uint64_t g_tlv_counter = 0x1000ULL;
_Thread_local uint64_t g_tlv_id = 0ULL;

static volatile uint64_t g_shared_sum = 0ULL;
static uint64_t g_gs0[5] = {0, 0, 0, 0, 0};
static pthread_mutex_t g_bar_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_bar_cv = PTHREAD_COND_INITIALIZER;
static int g_bar_count = 0;

static uint64_t read_gs0(void) {
    uint64_t val = 0;
    __asm__ volatile("movq %%gs:0, %0" : "=r"(val));
    return val;
}

static void* worker_fn(void* arg) {
    const uint64_t id = (uint64_t)(uintptr_t)arg;
    g_tlv_id = id;
    g_tlv_counter += id * 100ULL;
    for (uint64_t i = 0; i < 10ULL; ++i) {
        g_tlv_counter += i;
        __sync_fetch_and_add(&g_shared_sum, id);
    }
    g_gs0[id] = read_gs0();

    // Synchronize so all 4 workers hold distinct live %gs TLS allocations simultaneously
    pthread_mutex_lock(&g_bar_mu);
    ++g_bar_count;
    pthread_cond_broadcast(&g_bar_cv);
    while (g_bar_count < 4) {
        pthread_cond_wait(&g_bar_cv, &g_bar_mu);
    }
    pthread_mutex_unlock(&g_bar_mu);

    return (void*)(uintptr_t)(g_tlv_counter ^ (g_tlv_id << 32));
}

int main(void) {
    g_gs0[0] = read_gs0();
    g_tlv_counter = 0xABCDULL;

    pthread_t th[4];
    for (uint64_t i = 0; i < 4; ++i) {
        int rc = pthread_create(&th[i], NULL, worker_fn, (void*)(uintptr_t)(i + 1ULL));
        if (rc != 0) return 10 + (int)i;
    }

    for (uint64_t i = 0; i < 4; ++i) {
        void* ret = NULL;
        int jrc = pthread_join(th[i], &ret);
        if (jrc != 0) return 20 + (int)i;
        const uint64_t id = i + 1ULL;
        const uint64_t expected_cnt = 0x1000ULL + id * 100ULL + 45ULL;
        const uint64_t expected_ret = expected_cnt ^ (id << 32);
        if ((uint64_t)(uintptr_t)ret != expected_ret) return 30 + (int)i;
    }

    if (g_tlv_counter != 0xABCDULL) return 40;
    if (g_shared_sum != 100ULL) return 41;  // (1+2+3+4)*10 = 100

    for (int a = 0; a <= 4; ++a) {
        if (g_gs0[a] == 0ULL) return 50 + a;
        for (int b = a + 1; b <= 4; ++b) {
            if (g_gs0[a] == g_gs0[b]) return 60 + a * 10 + b;
        }
    }
    return 0;
}
