#pragma once

// Spec: ADR-003 §4.7 & EXP-002 (16 KiB PROT_READ Self-Modifying Code Coherency Guard + Hash Downgrade)

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace openrosetta::core {

struct SmcStats {
    uint64_t sigbus_faults = 0;
    uint64_t pages_downgraded_to_hash = 0;
};

class SmcGuard {
public:
    static constexpr size_t kPage16K = 16384u;
    static constexpr size_t kMaxTrackedPages = 1024u;
    static constexpr uint32_t kHashDowngradeThreshold = 16u;

    SmcGuard() = default;
    ~SmcGuard() = default;

    // Installs / uninstalls the process-wide SIGBUS WnR handler safely.
    static bool install();
    static void uninstall();

    // FNV-1a 64-bit hash used after high-churn pages downgrade to hash verification.
    static uint64_t fnv1a_64(const uint8_t* data, size_t len);

    // Tracks the 16 KiB page containing guest_rip, protects it PROT_READ unless in hash mode,
    // and returns the current page epoch.
    static uint64_t track_and_protect(uint64_t guest_rip, bool& out_hash_mode);

    // Tracks all 16 KiB pages spanned by [guest_rip, guest_rip + code_len).
    static uint64_t track_and_protect_range(
        uint64_t guest_rip, size_t code_len, bool& out_hash_mode);

    // Returns true if the translated code range [guest_rip, guest_rip + code_len) is still coherent.
    static bool is_valid(
        uint64_t guest_rip,
        size_t code_len,
        uint64_t recorded_epoch,
        uint64_t recorded_hash,
        bool recorded_hash_mode
    );

    static void untrack_page(uint64_t page_base);
    // Handles a hardware write Data Abort if addr belongs to a tracked 16 KiB SMC page.
    static bool handle_fault_if_tracked(uint64_t addr, uint64_t esr);
    static SmcStats stats();
    static void reset_for_testing();
};

}  // namespace openrosetta::core
