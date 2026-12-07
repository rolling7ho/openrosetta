#include <stdint.h>

uint64_t g_guest_lib_bias = 1000ULL;

uint64_t guest_lib_add(uint64_t a, uint64_t b) {
    return a + b + g_guest_lib_bias;
}
