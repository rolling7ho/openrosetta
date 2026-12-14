// Spec: ADR-006 & System V AMD64 ABI (Dynamically Loaded x86_64 Guest Plugin .dylib)

#include <stdint.h>

static int32_t g_init_ran = 0;

__attribute__((constructor))
static void plugin_ctor(void) {
    g_init_ran = 1;
}

int32_t plugin_init_ran(void) {
    return g_init_ran;
}

int32_t plugin_compute(int32_t a, int32_t b) {
    return a + b;
}
