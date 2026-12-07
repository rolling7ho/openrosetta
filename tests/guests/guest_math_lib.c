// Spec: ADR-006 (Personality A Cross-Dylib Guest Library)
#include <stdint.h>

uint64_t guest_lib_add(uint64_t a, uint64_t b) {
    return a + b;
}

int64_t guest_lib_div_sum(int64_t num, int64_t den) {
    return (num / den) + (num % den);
}
