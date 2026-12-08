// Spec: Microsoft x64 Calling Convention & ADR-004 (Personality B Win64 PE Test Functions)

#include <stdint.h>

typedef uint64_t (*ec_fn6_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

int __stdcall DllMainCRTStartup(void* inst, unsigned int reason, void* reserved) {
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}

__declspec(dllexport) uint64_t win64_add6(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return (a * 3ULL) + (b * 5ULL) + (c * 7ULL) + (d * 11ULL) + (e * 13ULL) + (f * 17ULL);
}

__declspec(dllexport) uint64_t win64_call_ec_cb6(
    ec_fn6_t cb, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return cb(a, b, c, d, e, f) + 100ULL;
}

__declspec(dllexport) uint64_t win64_read_kuser(void) {
    volatile const uint32_t* mult = (volatile const uint32_t*)(uintptr_t)0x7FFE0004ULL;
    volatile const uint32_t* tick = (volatile const uint32_t*)(uintptr_t)0x7FFE0320ULL;
    return ((uint64_t)(*mult) << 32) | (uint64_t)(*tick);
}

__declspec(dllexport) uint32_t win64_sse2_mix(uint32_t seed) {
    typedef uint32_t u32x4 __attribute__((vector_size(16)));
    u32x4 v = { seed + 1u, seed + 2u, seed + 3u, seed + 4u };
    u32x4 w = { 10u, 20u, 30u, 40u };
    u32x4 s = v + w;
    return s[0] + s[1] + s[2] + s[3];
}
