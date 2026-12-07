#pragma once

// Spec: ADR-003 & EXP-003 (MAP_JIT per-thread pthread_jit_write_protect_np executable arena)

#include <cstddef>
#include <cstdint>

namespace openrosetta::core {

class JitWriteGuard {
public:
    JitWriteGuard();
    ~JitWriteGuard();
    JitWriteGuard(const JitWriteGuard&) = delete;
    JitWriteGuard& operator=(const JitWriteGuard&) = delete;
};

class JitArena {
public:
    explicit JitArena(size_t capacity_bytes = 4 * 1024 * 1024);
    ~JitArena();

    JitArena(const JitArena&) = delete;
    JitArena& operator=(const JitArena&) = delete;

    bool valid() const { return base_ != nullptr; }
    size_t capacity() const { return capacity_; }
    size_t used() const { return offset_; }
    void reset() { offset_ = 0; }

    // Copies emitted 32-bit ARM64 instruction words into MAP_JIT with RW->RX toggle and icache flush.
    void* publish_code(const uint32_t* words, size_t word_count);

private:
    uint8_t* base_ = nullptr;
    size_t capacity_ = 0;
    size_t offset_ = 0;
};

}  // namespace openrosetta::core
