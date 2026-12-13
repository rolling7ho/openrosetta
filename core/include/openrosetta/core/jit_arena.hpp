#pragma once

// Spec: ADR-003 & EXP-003 (MAP_JIT per-thread pthread_jit_write_protect_np executable arena)
// Spec: ADR-003 §4.5 (Quiescent-State Epoch Reclamation for Multi-Threaded Code Cache)

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace openrosetta::core {

class JitWriteGuard {
public:
    JitWriteGuard();
    ~JitWriteGuard();
    JitWriteGuard(const JitWriteGuard&) = delete;
    JitWriteGuard& operator=(const JitWriteGuard&) = delete;
};

class EpochTracker;

class JitEpochGuard {
public:
    explicit JitEpochGuard(EpochTracker& tracker);
    ~JitEpochGuard();

    JitEpochGuard(const JitEpochGuard&) = delete;
    JitEpochGuard& operator=(const JitEpochGuard&) = delete;
    JitEpochGuard(JitEpochGuard&& other) noexcept;
    JitEpochGuard& operator=(JitEpochGuard&& other) = delete;

private:
    EpochTracker* tracker_ = nullptr;
    size_t slot_ = 0;
    bool active_ = false;
};

// Lock-free quiescent-state epoch tracker (safe with and without MAP_JIT / ASan).
class EpochTracker {
public:
    static constexpr size_t kMaxThreads = 128u;

    struct Slot {
        std::atomic<bool> claimed{false};
        std::atomic<uint64_t> active_epoch{0};
    };

    struct SharedState {
        std::atomic<uint64_t> global_epoch{1};
        std::atomic<uint64_t> overflow_active{0};
        std::array<Slot, kMaxThreads> slots{};
    };

    EpochTracker();
    ~EpochTracker();

    EpochTracker(const EpochTracker&) = delete;
    EpochTracker& operator=(const EpochTracker&) = delete;

    JitEpochGuard enter() { return JitEpochGuard(*this); }

    uint64_t current_epoch() const;
    // Increments the global epoch and returns the retired epoch number.
    uint64_t advance_epoch();
    // Returns minimum non-zero active reader epoch, or UINT64_MAX when quiescent.
    uint64_t min_active_epoch() const;
    bool is_quiescent() const;

private:
    friend class JitEpochGuard;
    std::shared_ptr<SharedState> state_;
};

class JitArena {
public:
    explicit JitArena(size_t capacity_bytes = 4 * 1024 * 1024);
    ~JitArena();

    JitArena(const JitArena&) = delete;
    JitArena& operator=(const JitArena&) = delete;

    bool valid() const { return base_.load(std::memory_order_acquire) != nullptr; }
    size_t capacity() const { return capacity_; }
    size_t used() const { return offset_.load(std::memory_order_acquire); }

    // Enters a quiescent-state protected read epoch for executing JIT code.
    JitEpochGuard enter_epoch() { return epochs_.enter(); }
    EpochTracker& epoch_tracker() { return epochs_; }

    // Thread-safe MAP_JIT code publishing (16-byte aligned, RW->RX guarded, icache flushed).
    void* publish_code(const uint32_t* words, size_t word_count);

    // Resets in place if quiescent; otherwise rotates to a fresh MAP_JIT backing allocation
    // and defers unmapping the old buffer until active epochs finish executing it.
    void reset();
    bool retire_and_reset();
    size_t reclaim_quiescent();

    // Async-signal-safe check whether host_pc falls within active or retired arena blocks.
    bool contains_code(uint64_t host_pc) const;

    size_t retired_count() const;
    size_t reclaimed_count() const { return reclaimed_count_.load(std::memory_order_acquire); }

private:
    struct RetiredBlock {
        uint8_t* base = nullptr;
        size_t capacity = 0;
        uint64_t retire_epoch = 0;
    };

    struct RangeSlot {
        std::atomic<uint64_t> lo{0};
        std::atomic<uint64_t> hi{0};
    };
    static constexpr size_t kMaxSignalRanges = 256u;

    void register_signal_range(uint64_t lo, uint64_t hi);
    void unregister_signal_range(uint64_t lo, uint64_t hi);
    void unmap_retired_locked();
    bool rotate_locked();

    mutable std::mutex mu_;
    std::atomic<uint8_t*> base_{nullptr};
    size_t capacity_ = 0;
    std::atomic<size_t> offset_{0};
    EpochTracker epochs_;
    std::vector<RetiredBlock> retired_;
    std::atomic<size_t> retired_count_{0};
    std::atomic<size_t> reclaimed_count_{0};
    std::array<RangeSlot, kMaxSignalRanges> signal_ranges_{};
};

}  // namespace openrosetta::core
