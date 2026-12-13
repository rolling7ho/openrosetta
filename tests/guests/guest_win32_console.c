// Spec: Microsoft PE32 / Win32 Console & i386 Calling Convention (ADR-004 Phase 2D)

#include <windows.h>
#include <stdint.h>

static void append_str(char* buf, size_t* pos, const char* s) {
    while (*s != '\0') {
        buf[(*pos)++] = *s++;
    }
}

static void append_u32(char* buf, size_t* pos, uint32_t v) {
    char tmp[16];
    int n = 0;
    if (v == 0u) {
        buf[(*pos)++] = '0';
        return;
    }
    while (v > 0u) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (int i = n - 1; i >= 0; --i) {
        buf[(*pos)++] = tmp[i];
    }
}

static uint32_t __attribute__((noinline)) compute_sse_sum32(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t res = 0u;
    __asm__ volatile(
        "movd %1, %%xmm0\n\t"
        "movd %2, %%xmm1\n\t"
        "paddd %%xmm1, %%xmm0\n\t"
        "movd %3, %%xmm2\n\t"
        "paddd %%xmm2, %%xmm0\n\t"
        "movd %%xmm0, %0\n\t"
        : "=r"(res)
        : "r"(a), "r"(b), "r"(c)
        : "xmm0", "xmm1", "xmm2"
    );
    return res;
}

void WINAPI win32_entry(void) {
    uint32_t sum = 0u;
    for (uint32_t i = 1u; i <= 100u; ++i) {
        sum += i;
    }
    const uint32_t sse = compute_sse_sum32(10u, 15u, 17u);

    char out[96];
    size_t pos = 0;
    append_str(out, &pos, "OPENROSETTA_WIN32_CONSOLE_OK|sum=");
    append_u32(out, &pos, sum);
    append_str(out, &pos, "|sse=");
    append_u32(out, &pos, sse);
    append_str(out, &pos, "\n");

    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0u;
    WriteFile(h_out, out, (DWORD)pos, &written, NULL);
    ExitProcess(0u);
}
