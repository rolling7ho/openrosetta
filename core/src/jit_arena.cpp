// Spec: EXP-003 (MAP_JIT limits, pthread_jit_write_protect_np, sys_icache_invalidate)
// Spec: ADR-003 (Universal MAP_JIT executable carrier under Hardened Runtime allow-jit)

#include "openrosetta/core/jit_arena.hpp"

#include <cstring>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/mman.h>

namespace openrosetta::core {

JitWriteGuard::JitWriteGuard() {
    pthread_jit_write_protect_np(0);
}

JitWriteGuard::~JitWriteGuard() {
    pthread_jit_write_protect_np(1);
}

JitArena::JitArena(size_t capacity_bytes) : capacity_(capacity_bytes) {
    void* ptr = mmap(
        nullptr,
        capacity_,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_ANON | MAP_PRIVATE | MAP_JIT,
        -1,
        0
    );
    if (ptr != MAP_FAILED) {
        base_ = static_cast<uint8_t*>(ptr);
    }
}

JitArena::~JitArena() {
    if (base_ != nullptr) {
        munmap(base_, capacity_);
        base_ = nullptr;
    }
}

void* JitArena::publish_code(const uint32_t* words, size_t word_count) {
    if (base_ == nullptr || words == nullptr || word_count == 0) return nullptr;
    const size_t bytes = word_count * sizeof(uint32_t);
    const size_t aligned_off = (offset_ + 15u) & ~size_t{15u};
    if (aligned_off + bytes > capacity_) return nullptr;

    uint8_t* dst = base_ + aligned_off;
    {
        JitWriteGuard wg;
        std::memcpy(dst, words, bytes);
        sys_icache_invalidate(dst, bytes);
    }
    offset_ = aligned_off + bytes;
    return dst;
}

}  // namespace openrosetta::core
