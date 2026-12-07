#ifndef OPENROSETTA_COMMON_STATS_H
#define OPENROSETTA_COMMON_STATS_H

#include <mach/mach.h>
#include <mach/task_info.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef struct {
    size_t n;
    double p50;
    double p95;
    double p99;
    double min;
    double max;
    double iqr;
    double stddev;
    double mean;
} stats_summary_t;

static inline uint64_t now_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static double percentile_sorted(const double *sorted, size_t n, double p) {
    if (n == 0) return 0.0;
    if (n == 1) return sorted[0];
    double idx = (p / 100.0) * (double)(n - 1);
    size_t lo = (size_t)idx;
    size_t hi = lo + 1 < n ? lo + 1 : lo;
    double frac = idx - (double)lo;
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

static inline stats_summary_t compute_stats(const double *samples, size_t n) {
    stats_summary_t out = {0};
    if (n == 0) return out;
    double *sorted = (double *)malloc(n * sizeof(double));
    if (!sorted) abort();
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) {
        sorted[i] = samples[i];
        sum += samples[i];
    }
    qsort(sorted, n, sizeof(double), cmp_double);
    double mean = sum / (double)n;
    double var = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = sorted[i] - mean;
        var += d * d;
    }
    double p25 = percentile_sorted(sorted, n, 25.0);
    double p75 = percentile_sorted(sorted, n, 75.0);
    out.n = n;
    out.p50 = percentile_sorted(sorted, n, 50.0);
    out.p95 = percentile_sorted(sorted, n, 95.0);
    out.p99 = percentile_sorted(sorted, n, 99.0);
    out.min = sorted[0];
    out.max = sorted[n - 1];
    out.iqr = p75 - p25;
    out.mean = mean;
    out.stddev = n > 1 ? sqrt(var / (double)(n - 1)) : 0.0;
    free(sorted);
    return out;
}

static inline void print_stats_row(const char *label, const char *unit, stats_summary_t s) {
    printf("STAT|%s|%s|N=%zu|p50=%.3f|p95=%.3f|p99=%.3f|min=%.3f|max=%.3f|iqr=%.3f|stddev=%.3f|mean=%.3f\n",
           label, unit, s.n, s.p50, s.p95, s.p99, s.min, s.max, s.iqr, s.stddev, s.mean);
}

typedef struct {
    uint64_t virtual_size;
    uint64_t phys_footprint;
    uint64_t resident_size;
} vm_footprint_t;

static inline int query_vm_footprint(vm_footprint_t *out) {
    task_vm_info_data_t vm_info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm_info, &count);
    if (kr != KERN_SUCCESS) return (int)kr;
    out->virtual_size = (uint64_t)vm_info.virtual_size;
    out->phys_footprint = (uint64_t)vm_info.phys_footprint;
    out->resident_size = (uint64_t)vm_info.resident_size;
    return 0;
}

#endif
