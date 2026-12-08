// Spec: ADR-003 §4.7 & EXP-002 (Apple Silicon 16 KiB PROT_READ SIGBUS SMC Guard)
// Spec: ARM Architecture Reference Manual (ESR_ELx WnR bit 6 for Data Abort write faults)

#include "openrosetta/core/smc_guard.hpp"

#include <cstring>
#include <signal.h>
#include <sys/mman.h>

namespace openrosetta::core {
namespace {

enum PageState : uint8_t {
    kEmpty = 0,
    kProtected = 1,
    kDirtyWritable = 2,
    kHashMode = 3,
};

struct TrackedPage {
    std::atomic<uint64_t> page_base{0};
    std::atomic<uint64_t> epoch{1};
    std::atomic<uint32_t> write_count{0};
    std::atomic<uint8_t> state{kEmpty};
};

TrackedPage g_pages[SmcGuard::kMaxTrackedPages];
std::atomic<uint64_t> g_sigbus_faults{0};
std::atomic<uint64_t> g_pages_downgraded{0};
std::atomic<bool> g_installed{false};
struct sigaction g_prev_sigbus{};

uint64_t page_align_down(uint64_t addr) {
    return addr & ~(static_cast<uint64_t>(SmcGuard::kPage16K) - 1ULL);
}

int find_slot(uint64_t page_base) {
    for (size_t i = 0; i < SmcGuard::kMaxTrackedPages; ++i) {
        if (g_pages[i].state.load(std::memory_order_acquire) != kEmpty &&
            g_pages[i].page_base.load(std::memory_order_acquire) == page_base) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

int find_or_alloc_slot(uint64_t page_base) {
    int existing = find_slot(page_base);
    if (existing >= 0) return existing;

    for (size_t i = 0; i < SmcGuard::kMaxTrackedPages; ++i) {
        uint8_t expected = kEmpty;
        if (g_pages[i].state.compare_exchange_strong(expected, kDirtyWritable, std::memory_order_acq_rel)) {
            g_pages[i].page_base.store(page_base, std::memory_order_release);
            g_pages[i].epoch.store(1, std::memory_order_release);
            g_pages[i].write_count.store(0, std::memory_order_release);
            return static_cast<int>(i);
        }
        if (g_pages[i].page_base.load(std::memory_order_acquire) == page_base) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void smc_sigbus_handler(int sig, siginfo_t* si, void* uap) {
    if (sig == SIGBUS && si != nullptr && uap != nullptr) {
        const uint64_t addr = reinterpret_cast<uint64_t>(si->si_addr);
        auto* uc = static_cast<ucontext_t*>(uap);
        const uint64_t esr = uc->uc_mcontext->__es.__esr;
        const bool is_write = ((esr >> 6) & 1ULL) != 0ULL;
        const uint64_t page_base = page_align_down(addr);
        const int slot = find_slot(page_base);

        if (is_write && slot >= 0) {
            TrackedPage& p = g_pages[slot];
            g_sigbus_faults.fetch_add(1, std::memory_order_relaxed);
            p.epoch.fetch_add(1, std::memory_order_acq_rel);
            const uint32_t wc = p.write_count.fetch_add(1, std::memory_order_acq_rel) + 1u;
            if (wc >= SmcGuard::kHashDowngradeThreshold) {
                uint8_t prev = p.state.exchange(kHashMode, std::memory_order_acq_rel);
                if (prev != kHashMode) {
                    g_pages_downgraded.fetch_add(1, std::memory_order_relaxed);
                }
            } else {
                p.state.store(kDirtyWritable, std::memory_order_release);
            }
            (void)mprotect(reinterpret_cast<void*>(page_base), SmcGuard::kPage16K, PROT_READ | PROT_WRITE);
            return;
        }
    }

    if ((g_prev_sigbus.sa_flags & SA_SIGINFO) != 0 && g_prev_sigbus.sa_sigaction != nullptr) {
        g_prev_sigbus.sa_sigaction(sig, si, uap);
    } else if (g_prev_sigbus.sa_handler != SIG_DFL && g_prev_sigbus.sa_handler != SIG_IGN &&
               g_prev_sigbus.sa_handler != nullptr) {
        g_prev_sigbus.sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

}  // namespace

bool SmcGuard::install() {
    bool expected = false;
    if (!g_installed.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return true;
    }
    struct sigaction sa{};
    sa.sa_sigaction = smc_sigbus_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(SIGBUS, &sa, &g_prev_sigbus) != 0) {
        g_installed.store(false, std::memory_order_release);
        return false;
    }
    return true;
}

void SmcGuard::uninstall() {
    bool expected = true;
    if (!g_installed.compare_exchange_strong(expected, false, std::memory_order_acq_rel)) {
        return;
    }
    sigaction(SIGBUS, &g_prev_sigbus, nullptr);
    std::memset(&g_prev_sigbus, 0, sizeof(g_prev_sigbus));
}

uint64_t SmcGuard::fnv1a_64(const uint8_t* data, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

uint64_t SmcGuard::track_and_protect(uint64_t guest_rip, bool& out_hash_mode) {
    const uint64_t base = page_align_down(guest_rip);
    const int slot = find_or_alloc_slot(base);
    if (slot < 0) {
        out_hash_mode = true;
        return 0;
    }
    TrackedPage& p = g_pages[slot];
    if (p.state.load(std::memory_order_acquire) == kHashMode) {
        out_hash_mode = true;
        return p.epoch.load(std::memory_order_acquire);
    }
    out_hash_mode = false;
    p.state.store(kProtected, std::memory_order_release);
    (void)mprotect(reinterpret_cast<void*>(base), kPage16K, PROT_READ);
    return p.epoch.load(std::memory_order_acquire);
}

bool SmcGuard::is_valid(
    uint64_t guest_rip,
    size_t code_len,
    uint64_t recorded_epoch,
    uint64_t recorded_hash,
    bool recorded_hash_mode) {
    if (code_len == 0) return false;
    if (recorded_hash_mode) {
        return fnv1a_64(reinterpret_cast<const uint8_t*>(guest_rip), code_len) == recorded_hash;
    }
    const uint64_t start_page = page_align_down(guest_rip);
    const uint64_t end_page = page_align_down(guest_rip + code_len - 1u);
    const int s0 = find_slot(start_page);
    if (s0 < 0) return false;
    if (g_pages[s0].state.load(std::memory_order_acquire) != kProtected ||
        g_pages[s0].epoch.load(std::memory_order_acquire) != recorded_epoch) {
        return false;
    }
    if (end_page != start_page) {
        const int s1 = find_slot(end_page);
        if (s1 < 0 || g_pages[s1].state.load(std::memory_order_acquire) != kProtected) {
            return false;
        }
    }
    return true;
}

void SmcGuard::untrack_page(uint64_t page_base) {
    const uint64_t aligned = page_align_down(page_base);
    const int slot = find_slot(aligned);
    if (slot >= 0) {
        g_pages[slot].state.store(kEmpty, std::memory_order_release);
        g_pages[slot].page_base.store(0, std::memory_order_release);
        g_pages[slot].epoch.store(1, std::memory_order_release);
        g_pages[slot].write_count.store(0, std::memory_order_release);
    }
}

SmcStats SmcGuard::stats() {
    SmcStats s{};
    s.sigbus_faults = g_sigbus_faults.load(std::memory_order_acquire);
    s.pages_downgraded_to_hash = g_pages_downgraded.load(std::memory_order_acquire);
    return s;
}

void SmcGuard::reset_for_testing() {
    for (size_t i = 0; i < kMaxTrackedPages; ++i) {
        g_pages[i].state.store(kEmpty, std::memory_order_release);
        g_pages[i].page_base.store(0, std::memory_order_release);
        g_pages[i].epoch.store(1, std::memory_order_release);
        g_pages[i].write_count.store(0, std::memory_order_release);
    }
    g_sigbus_faults.store(0, std::memory_order_release);
    g_pages_downgraded.store(0, std::memory_order_release);
}

}  // namespace openrosetta::core
