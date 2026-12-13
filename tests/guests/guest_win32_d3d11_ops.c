// Spec: Microsoft PE32 / i386 cdecl ABI & ADR-001 G32_BASE Zero-Copy Buffer Ops

#include <stdint.h>

int __attribute__((stdcall)) DllMainCRTStartup(void* inst, unsigned int reason, void* reserved) {
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}

__declspec(dllexport) uint32_t win32_fill_buffer(uint32_t* ptr, uint32_t count) {
    for (uint32_t i = 0u; i < count; ++i) {
        ptr[i] = i * 2u + 1u;
    }
    return count;
}

__declspec(dllexport) uint32_t win32_verify_buffer(const uint32_t* ptr, uint32_t count) {
    uint32_t mismatches = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint32_t expected = (i * 2u + 1u) * 3u + 7u;
        if (ptr[i] != expected) {
            ++mismatches;
        }
    }
    return mismatches;
}
