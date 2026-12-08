// Spec: Microsoft Win64 PE Console Guest & ADR-004 (Unentitled Native arm64 Wine Verification)

#include <windows.h>
#include <stdint.h>

static void append_str(char* buf, size_t* pos, const char* s) {
    while (*s != '\0') {
        buf[(*pos)++] = *s++;
    }
}

static void append_u64(char* buf, size_t* pos, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        buf[(*pos)++] = '0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    for (int i = n - 1; i >= 0; --i) {
        buf[(*pos)++] = tmp[i];
    }
}

__attribute__((noinline)) static uint64_t compute_mix(uint64_t x, uint64_t n) {
    uint64_t acc = x;
    for (uint64_t i = 0; i < n; ++i) {
        acc = (acc * 1664525ULL + 1013904223ULL) ^ (i * 17ULL);
    }
    return acc;
}

__attribute__((noinline)) static uint32_t compute_simd(uint32_t seed) {
    typedef uint32_t u32x4 __attribute__((vector_size(16)));
    u32x4 a = { seed + 1u, seed + 3u, seed + 5u, seed + 7u };
    u32x4 b = { 11u, 13u, 17u, 19u };
    u32x4 c = a + b;
    return c[0] + c[1] + c[2] + c[3];
}

void win64_entry(void) {
    uint64_t tick = GetTickCount64();
    uint64_t mix = compute_mix(0x12345ULL, 64ULL);
    uint32_t vec = compute_simd(100u);

    char out[128];
    size_t pos = 0;
    append_str(out, &pos, "OPENROSETTA_WIN64_OK|tick=");
    append_u64(out, &pos, tick);
    append_str(out, &pos, "|mix=");
    append_u64(out, &pos, mix);
    append_str(out, &pos, "|vec=");
    append_u64(out, &pos, (uint64_t)vec);
    append_str(out, &pos, "\n");

    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteFile(h_out, out, (DWORD)pos, &written, NULL);
    ExitProcess(0u);
}
