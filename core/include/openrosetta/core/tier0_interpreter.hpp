#pragma once

// Spec: Intel 64 and IA-32 Architectures SDM Vol. 1 & Vol. 2 (Architectural Semantics)
// Spec: ADR-003 & ADR-005 (Clean-room Tier-0 reference interpreter and differential oracle)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <cstdint>
#include <span>

namespace openrosetta::core {

class MemoryView {
public:
    virtual ~MemoryView() = default;
    virtual bool read(uint64_t vaddr, void* dst, size_t size) const = 0;
    virtual bool write(uint64_t vaddr, const void* src, size_t size) = 0;
    virtual bool compare_exchange_u8(uint64_t vaddr, uint8_t& expected, uint8_t desired) = 0;
    virtual bool compare_exchange_u16(uint64_t vaddr, uint16_t& expected, uint16_t desired) = 0;
    virtual bool compare_exchange_u32(uint64_t vaddr, uint32_t& expected, uint32_t desired) = 0;
    virtual bool compare_exchange_u64(uint64_t vaddr, uint64_t& expected, uint64_t desired) = 0;
    virtual bool compare_exchange_u128(uint64_t vaddr, __uint128_t& expected, __uint128_t desired) {
        (void)vaddr;
        (void)expected;
        (void)desired;
        return false;
    }
    virtual bool fetch_code(uint64_t vaddr, uint8_t* dst, size_t max_bytes, size_t& out_len) const {
        size_t n = 0;
        for (size_t i = 0; i < max_bytes; ++i) {
            if (!read(vaddr + i, dst + i, 1)) break;
            ++n;
        }
        out_len = n;
        return n > 0;
    }
};

// Bounded contiguous sandbox memory for deterministic differential verification
class FlatMemoryView final : public MemoryView {
public:
    FlatMemoryView(uint64_t base_vaddr, std::span<uint8_t> backing)
        : base_(base_vaddr), mem_(backing) {}

    bool read(uint64_t vaddr, void* dst, size_t size) const override;
    bool write(uint64_t vaddr, const void* src, size_t size) override;
    bool compare_exchange_u8(uint64_t vaddr, uint8_t& expected, uint8_t desired) override;
    bool compare_exchange_u16(uint64_t vaddr, uint16_t& expected, uint16_t desired) override;
    bool compare_exchange_u32(uint64_t vaddr, uint32_t& expected, uint32_t desired) override;
    bool compare_exchange_u64(uint64_t vaddr, uint64_t& expected, uint64_t desired) override;
    bool compare_exchange_u128(uint64_t vaddr, __uint128_t& expected, __uint128_t desired) override;

private:
    bool in_bounds(uint64_t vaddr, size_t size) const;
    uint64_t base_ = 0;
    std::span<uint8_t> mem_;
};

// Direct host memory view (for translated host integration tests)
class DirectHostMemoryView final : public MemoryView {
public:
    explicit DirectHostMemoryView(uint64_t g32_base = 0) : g32_base_(g32_base) {}

    bool read(uint64_t vaddr, void* dst, size_t size) const override;
    bool write(uint64_t vaddr, const void* src, size_t size) override;
    bool compare_exchange_u8(uint64_t vaddr, uint8_t& expected, uint8_t desired) override;
    bool compare_exchange_u16(uint64_t vaddr, uint16_t& expected, uint16_t desired) override;
    bool compare_exchange_u32(uint64_t vaddr, uint32_t& expected, uint32_t desired) override;
    bool compare_exchange_u64(uint64_t vaddr, uint64_t& expected, uint64_t desired) override;
    bool compare_exchange_u128(uint64_t vaddr, __uint128_t& expected, __uint128_t desired) override;

private:
    uint8_t* translate(uint64_t vaddr) const {
        if (g32_base_ != 0 && vaddr <= 0xFFFFFFFFULL) {
            return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g32_base_ + vaddr));
        }
        return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(vaddr));
    }
    uint64_t g32_base_ = 0;
};

class Tier0Interpreter {
public:
    static ExitReason execute_one(const DecodedInst& inst, CPUState& state, MemoryView& mem);
    static ExitReason step(
        CPUState& state, MemoryView& mem, DecodeMode mode = DecodeMode::X86_64);
    static ExitReason run_until(
        CPUState& state, MemoryView& mem, uint64_t stop_rip, uint64_t max_steps,
        DecodeMode mode = DecodeMode::X86_64);
};

}  // namespace openrosetta::core
