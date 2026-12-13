// Spec: EXP-003 (MAP_JIT limits, pthread_jit_write_protect_np, sys_icache_invalidate)
// Spec: ADR-003 (Universal MAP_JIT executable carrier + Quiescent-State Epoch Reclamation)

#include "openrosetta/core/jit_arena.hpp"

#include <cstring>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/mman.h>

namespace openrosetta::core {
namespace {

struct ThreadSlotRecord {
    std::weak_ptr<EpochTracker::SharedState> state;
    size_t slot = EpochTracker::kMaxThreads;
    uint32_t depth = 0;
    bool overflow = false;
};

struct ThreadEpochTls {
    std::vector<ThreadSlotRecord> entries;

    ~ThreadEpochTls() {
        for (const auto& rec : entries) {
            auto sp = rec.state.lock();
            if (!sp) continue;
            if (rec.slot < EpochTracker::kMaxThreads) {
                sp->slots[rec.slot].active_epoch.store(0, std::memory_order_release);
                sp->slots[rec.slot].claimed.store(false, std::memory_order_release);
            } else if (rec.overflow && rec.depth > 0) {
                sp->overflow_active.fetch_sub(1, std::memory_order_release);
            }
        }
    }
};

ThreadEpochTls& thread_epoch_tls() {
    thread_local ThreadEpochTls tls;
    return tls;
}

ThreadSlotRecord* find_or_claim_tls(const std::shared_ptr<EpochTracker::SharedState>& sp) {
    ThreadEpochTls& tls = thread_epoch_tls();
    // Prune dead weak pointers opportunistically and look for existing registration.
    for (size_t i = 0; i < tls.entries.size();) {
        auto locked = tls.entries[i].state.lock();
        if (!locked) {
            tls.entries[i] = std::move(tls.entries.back());
            tls.entries.pop_back();
            continue;
        }
        if (locked.get() == sp.get()) {
            return &tls.entries[i];
        }
        ++i;
    }

    size_t claimed_slot = EpochTracker::kMaxThreads;
    for (size_t i = 0; i < EpochTracker::kMaxThreads; ++i) {
        bool expected = false;
        if (sp->slots[i].claimed.compare_exchange_strong(
                expected, true, std::memory_order_acq_rel)) {
            claimed_slot = i;
            break;
        }
    }

    ThreadSlotRecord rec{};
    rec.state = sp;
    rec.slot = claimed_slot;
    rec.overflow = (claimed_slot == EpochTracker::kMaxThreads);
    tls.entries.push_back(std::move(rec));
    return &tls.entries.back();
}

ThreadSlotRecord* find_tls(const EpochTracker::SharedState* raw_sp) {
    ThreadEpochTls& tls = thread_epoch_tls();
    for (auto& rec : tls.entries) {
        auto locked = rec.state.lock();
        if (locked && locked.get() == raw_sp) {
            return &rec;
        }
    }
    return nullptr;
}

uint8_t* alloc_map_jit(size_t capacity_bytes) {
    void* ptr = mmap(
        nullptr,
        capacity_bytes,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_ANON | MAP_PRIVATE | MAP_JIT,
        -1,
        0
    );
    return (ptr == MAP_FAILED) ? nullptr : static_cast<uint8_t*>(ptr);
}

}  // namespace

JitWriteGuard::JitWriteGuard() {
    pthread_jit_write_protect_np(0);
}

JitWriteGuard::~JitWriteGuard() {
    pthread_jit_write_protect_np(1);
}

JitEpochGuard::JitEpochGuard(EpochTracker& tracker)
    : tracker_(&tracker), active_(true) {
    ThreadSlotRecord* rec = find_or_claim_tls(tracker_->state_);
    slot_ = rec->slot;
    if (++rec->depth == 1u) {
        if (!rec->overflow) {
            const uint64_t e = tracker_->state_->global_epoch.load(std::memory_order_seq_cst);
            tracker_->state_->slots[slot_].active_epoch.store(e, std::memory_order_seq_cst);
        } else {
            tracker_->state_->overflow_active.fetch_add(1, std::memory_order_seq_cst);
        }
    }
}

JitEpochGuard::JitEpochGuard(JitEpochGuard&& other) noexcept
    : tracker_(other.tracker_), slot_(other.slot_), active_(other.active_) {
    other.tracker_ = nullptr;
    other.active_ = false;
}

JitEpochGuard::~JitEpochGuard() {
    if (!active_ || tracker_ == nullptr) return;
    ThreadSlotRecord* rec = find_tls(tracker_->state_.get());
    if (rec != nullptr && rec->depth > 0u) {
        if (--rec->depth == 0u) {
            if (!rec->overflow && rec->slot < EpochTracker::kMaxThreads) {
                tracker_->state_->slots[rec->slot].active_epoch.store(0, std::memory_order_seq_cst);
            } else if (rec->overflow) {
                tracker_->state_->overflow_active.fetch_sub(1, std::memory_order_seq_cst);
            }
        }
    }
}

EpochTracker::EpochTracker() : state_(std::make_shared<SharedState>()) {}

EpochTracker::~EpochTracker() = default;

uint64_t EpochTracker::current_epoch() const {
    return state_->global_epoch.load(std::memory_order_acquire);
}

uint64_t EpochTracker::advance_epoch() {
    return state_->global_epoch.fetch_add(1u, std::memory_order_seq_cst);
}

uint64_t EpochTracker::min_active_epoch() const {
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (state_->overflow_active.load(std::memory_order_seq_cst) > 0u) {
        return 1u;  // Conservative when exceeding kMaxThreads concurrent readers
    }
    uint64_t min_e = UINT64_MAX;
    for (size_t i = 0; i < kMaxThreads; ++i) {
        const uint64_t e = state_->slots[i].active_epoch.load(std::memory_order_seq_cst);
        if (e != 0u && e < min_e) {
            min_e = e;
        }
    }
    return min_e;
}

bool EpochTracker::is_quiescent() const {
    return min_active_epoch() == UINT64_MAX;
}

JitArena::JitArena(size_t capacity_bytes) : capacity_(capacity_bytes) {
    uint8_t* ptr = alloc_map_jit(capacity_);
    if (ptr != nullptr) {
        base_.store(ptr, std::memory_order_release);
        const uint64_t lo = reinterpret_cast<uint64_t>(ptr);
        register_signal_range(lo, lo + capacity_);
    }
}

JitArena::~JitArena() {
    std::lock_guard<std::mutex> lk(mu_);
    uint8_t* cur = base_.exchange(nullptr, std::memory_order_acq_rel);
    if (cur != nullptr) {
        const uint64_t lo = reinterpret_cast<uint64_t>(cur);
        unregister_signal_range(lo, lo + capacity_);
        munmap(cur, capacity_);
    }
    for (const auto& r : retired_) {
        if (r.base != nullptr) {
            const uint64_t lo = reinterpret_cast<uint64_t>(r.base);
            unregister_signal_range(lo, lo + r.capacity);
            munmap(r.base, r.capacity);
        }
    }
    retired_.clear();
}

void JitArena::register_signal_range(uint64_t lo, uint64_t hi) {
    for (auto& slot : signal_ranges_) {
        uint64_t expected = 0;
        if (slot.lo.compare_exchange_strong(expected, lo, std::memory_order_acq_rel)) {
            slot.hi.store(hi, std::memory_order_release);
            return;
        }
    }
}

void JitArena::unregister_signal_range(uint64_t lo, uint64_t hi) {
    (void)hi;
    for (auto& slot : signal_ranges_) {
        if (slot.lo.load(std::memory_order_acquire) == lo) {
            slot.hi.store(0, std::memory_order_release);
            slot.lo.store(0, std::memory_order_release);
            return;
        }
    }
}

bool JitArena::contains_code(uint64_t host_pc) const {
    for (const auto& slot : signal_ranges_) {
        const uint64_t lo = slot.lo.load(std::memory_order_acquire);
        const uint64_t hi = slot.hi.load(std::memory_order_acquire);
        if (lo != 0 && host_pc >= lo && host_pc < hi) {
            return true;
        }
    }
    return false;
}

void JitArena::unmap_retired_locked() {
    const uint64_t min_e = epochs_.min_active_epoch();
    for (size_t i = 0; i < retired_.size();) {
        if (retired_[i].retire_epoch < min_e) {
            uint8_t* ptr = retired_[i].base;
            const size_t cap = retired_[i].capacity;
            if (ptr != nullptr) {
                const uint64_t lo = reinterpret_cast<uint64_t>(ptr);
                unregister_signal_range(lo, lo + cap);
                munmap(ptr, cap);
            }
            reclaimed_count_.fetch_add(1u, std::memory_order_relaxed);
            retired_[i] = retired_.back();
            retired_.pop_back();
        } else {
            ++i;
        }
    }
    retired_count_.store(retired_.size(), std::memory_order_release);
}

void* JitArena::publish_code(const uint32_t* words, size_t word_count) {
    if (words == nullptr || word_count == 0) return nullptr;
    std::lock_guard<std::mutex> lk(mu_);
    uint8_t* base = base_.load(std::memory_order_acquire);
    if (base == nullptr) return nullptr;

    const size_t bytes = word_count * sizeof(uint32_t);
    const size_t cur_off = offset_.load(std::memory_order_relaxed);
    const size_t aligned_off = (cur_off + 15u) & ~size_t{15u};
    if (aligned_off + bytes > capacity_) return nullptr;

    uint8_t* dst = base + aligned_off;
    {
        JitWriteGuard wg;
        std::memcpy(dst, words, bytes);
        sys_icache_invalidate(dst, bytes);
    }
    offset_.store(aligned_off + bytes, std::memory_order_release);
    return dst;
}

bool JitArena::rotate_locked() {
    uint8_t* old_base = base_.load(std::memory_order_acquire);
    uint8_t* fresh = alloc_map_jit(capacity_);
    if (fresh == nullptr) return false;
    const uint64_t flo = reinterpret_cast<uint64_t>(fresh);
    register_signal_range(flo, flo + capacity_);
    if (old_base != nullptr) {
        const uint64_t retired_ep = epochs_.advance_epoch();
        retired_.push_back(RetiredBlock{old_base, capacity_, retired_ep});
        retired_count_.store(retired_.size(), std::memory_order_release);
    }
    base_.store(fresh, std::memory_order_release);
    offset_.store(0u, std::memory_order_release);
    unmap_retired_locked();
    return true;
}

void JitArena::reset() {
    std::lock_guard<std::mutex> lk(mu_);
    unmap_retired_locked();
    if (epochs_.is_quiescent()) {
        offset_.store(0u, std::memory_order_release);
        return;
    }
    (void)rotate_locked();
}

bool JitArena::retire_and_reset() {
    std::lock_guard<std::mutex> lk(mu_);
    return rotate_locked();
}

size_t JitArena::reclaim_quiescent() {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t before = reclaimed_count_.load(std::memory_order_relaxed);
    unmap_retired_locked();
    const size_t after = reclaimed_count_.load(std::memory_order_relaxed);
    return after - before;
}

size_t JitArena::retired_count() const {
    return retired_count_.load(std::memory_order_acquire);
}

}  // namespace openrosetta::core
