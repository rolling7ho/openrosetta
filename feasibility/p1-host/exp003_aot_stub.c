#include <stdint.h>

uint32_t openrosetta_aot_probe(uint32_t x) {
    return x ^ 0xA5A55A5Au;
}
