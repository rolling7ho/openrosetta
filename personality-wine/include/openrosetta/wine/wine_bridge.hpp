#pragma once

// Spec: ADR-001 (G32_BASE, mach_vm_remap zero-copy, KUSER_SHARED_DATA fallback)
// Spec: ADR-003 & ADR-004 (Wine Personality B Dual-Tier Runtime, Epoch Reclamation, SEH, xtajit64 Contract)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/smc_guard.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/wine/arm64ec_abi.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern "C" struct OpenRosettaWow64RunArgs;

namespace openrosetta::wine {

struct WineConfig {
    bool tier0_only = false;
    bool enable_tso = true;
    bool enable_tier2 = true;
    bool enable_smc_guard = false;
    uint32_t tier2_promote_threshold = 4u;
    size_t jit_arena_bytes = 16u * 1024u * 1024u;
    bool reserve_g32_window = false;
};

struct WineStats {
    uint64_t simulations = 0;
    uint64_t tier1_entries = 0;
    uint64_t tier2_entries = 0;
    uint64_t tier0_steps = 0;
    uint64_t ec_calls = 0;
    uint64_t fast_forward_hits = 0;
    uint64_t syscalls = 0;
    uint64_t smc_invalidations = 0;
    uint64_t kuser_sigsegv_fallbacks = 0;
    uint64_t seh_exceptions_handled = 0;
    uint64_t guard_page_expansions = 0;
};

// Return value semantics matching Wine NTSTATUS / POSIX execution
using SyscallCallback = std::function<bool(core::CPUState& state)>;
using EcTargetResolver = std::function<void*(uint64_t rip)>;
using SehHandlerCallback = std::function<bool(WIN64_EXCEPTION_RECORD& rec, ARM64EC_NT_CONTEXT& ctx)>;
using Wow64ThunkCallback = std::function<bool(uint32_t target_eip, core::CPUState& state)>;

class WineRuntime {
public:
    explicit WineRuntime(WineConfig cfg = {});
    ~WineRuntime();

    WineRuntime(const WineRuntime&) = delete;
    WineRuntime& operator=(const WineRuntime&) = delete;

    // Reserving/releasing the 4 GiB + 64 KiB 32-bit WoW64 G32_BASE aperture cleanly (ADR-001)
    bool reserve_g32_window();
    void release_g32_window();
    uint64_t g32_base() const { return g32_base_; }

    // Aliases a host page-aligned buffer into G32_BASE via mach_vm_remap (EXP-005 Path A)
    uint32_t remap_into_g32(void* host_ptr, size_t size_bytes, uint32_t target_va32 = 0);

    // Widens a 32-bit guest pointer inside G32_BASE into a host virtual address cleanly
    uint64_t widen_g32_ptr(uint32_t va32) const {
        return va32 == 0 ? 0ULL : (g32_base_ + static_cast<uint64_t>(va32));
    }
    uint32_t narrow_g32_ptr(uint64_t host_ptr) const {
        if (host_ptr == 0 || g32_base_ == 0 || host_ptr < g32_base_ ||
            host_ptr >= g32_base_ + kG32WindowBytes) {
            return 0u;
        }
        return static_cast<uint32_t>(host_ptr - g32_base_);
    }

    void set_ec_bitmap(const uint64_t* ec_bitmap) { ec_bitmap_ = ec_bitmap; }
    void set_external_kuser_page(uint64_t host_addr);
    void set_syscall_callback(SyscallCallback cb) { syscall_cb_ = std::move(cb); }
    void set_ec_target_resolver(EcTargetResolver resolver) { ec_resolver_ = std::move(resolver); }
    void set_seh_handler(SehHandlerCallback cb) { seh_cb_ = std::move(cb); }
    void set_stack_bounds(uint64_t stack_base, uint64_t stack_limit, uint64_t deallocation_stack);

    bool is_ec_code(uint64_t rip) const;

    // Populates host KUSER_SHARED_DATA fields (and G32 mirror when reserved)
    void refresh_kuser_shared_data();
    uint64_t kuser_shared_data_addr() const {
        return kuser_external_ != 0 ? kuser_external_ : reinterpret_cast<uint64_t>(kuser_page_);
    }

    // Install / remove unentitled SIGSEGV fallback for hardcoded 0x7ffe0000 accesses
    bool install_kuser_sigsegv_fallback();
    void remove_kuser_sigsegv_fallback();

    // Install / remove process-wide POSIX signal trap for Win64 SEH & stack guard pages
    bool install_seh_signal_handler();
    void remove_seh_signal_handler();

    // Runs translated x86_64 execution starting from state.rip until stop_rip or clean exit
    bool execute_loop(core::CPUState& state, uint64_t stop_rip, bool is_wow64_32 = false,
                      void* bounce_args = nullptr);

    // Runs/resumes cooperative PE-bounce x64 execution for live Wine xtajit64.dll
    bool start_exit_bounce(CHPE_V2_CPU_AREA_INFO* area, bool is_begin_sim,
                           void* exit_args);
    bool resume_exit_bounce(void* exit_args);

    // Executes an ARM64EC guest context managed via CHPE_V2_CPU_AREA_INFO
    bool run_simulation(CHPE_V2_CPU_AREA_INFO* area, uint64_t stop_rip);

    // Invokes a guest x86_64 function using ARM64EC NT context register mapping
    bool call_x64(CHPE_V2_CPU_AREA_INFO* area, uint64_t target_rip, ARM64EC_NT_CONTEXT* ctx);

    // Executes 32-bit i386 WoW64 code inside G32_BASE until stop_eip, bop_eip, or syscall exit.
    bool run_wow64_x86_32(
        I386_WOW64_CONTEXT& ctx,
        uint32_t stop_eip,
        uint32_t bop_eip = 0u,
        ::OpenRosettaWow64RunArgs* run_args = nullptr,
        Wow64ThunkCallback thunk_cb = nullptr
    );

    // Maps an executing JIT host PC back to the corresponding x86_64 guest RIP & tier.
    bool lookup_host_pc(uint64_t host_pc, uint64_t& out_guest_rip, bool& out_is_tier2) const;

    // Reconstructs full x86_64 architectural state from ARM64 fault context + CPUState*
    // and handles Windows stack guard-page (STATUS_GUARD_PAGE_VIOLATION) expansion.
    void reset_to_consistent_state(
        WIN64_EXCEPTION_RECORD* rec,
        ARM64EC_NT_CONTEXT* amd64_ctx,
        const ARM64_NT_CONTEXT* arm_ctx,
        uint64_t teb = 0
    );

    // Full Win64 exception dispatch wrapper: synchronizes context, handles guard pages,
    // and invokes registered SEH handler if applicable. Returns true to continue execution.
    bool process_exceptions(
        CHPE_V2_CPU_AREA_INFO* area,
        WIN64_EXCEPTION_RECORD* rec,
        ARM64EC_NT_CONTEXT* amd64_ctx,
        const ARM64_NT_CONTEXT* arm_ctx,
        uint64_t teb = 0
    );

    // SMC / executable cache invalidation hooks matching xtajit64 / BTCpu exports
    void invalidate_range(uint64_t addr, size_t size);
    void flush_all_caches();

    static bool is_processor_feature_present(uint32_t feature);

    core::JitArena& jit_arena() { return jit_arena_; }
    const core::JitArena& jit_arena() const { return jit_arena_; }
    WineStats stats() const;
    const WineConfig& config() const { return cfg_; }

private:
    struct CachedSmcMeta {
        size_t guest_bytes = 0;
        uint64_t epoch = 0;
        uint64_t code_hash = 0;
        bool hash_mode = false;
    };

    struct HostPcBlock {
        uint64_t host_start = 0;
        uint64_t host_end = 0;
        uint64_t guest_start = 0;
        bool is_tier2 = false;
        std::vector<core::PcMapEntry> pc_map;
    };

    struct AtomicWineStats {
        std::atomic<uint64_t> simulations{0};
        std::atomic<uint64_t> tier1_entries{0};
        std::atomic<uint64_t> tier2_entries{0};
        std::atomic<uint64_t> tier0_steps{0};
        std::atomic<uint64_t> ec_calls{0};
        std::atomic<uint64_t> fast_forward_hits{0};
        std::atomic<uint64_t> syscalls{0};
        std::atomic<uint64_t> smc_invalidations{0};
        std::atomic<uint64_t> kuser_sigsegv_fallbacks{0};
        std::atomic<uint64_t> seh_exceptions_handled{0};
        std::atomic<uint64_t> guard_page_expansions{0};
    };

    core::ElisionConfig make_elision_config(uint64_t rip, bool is_wow64_32) const;
    void* detect_fast_forward_target(uint64_t rip) const;
    bool invoke_native_ec(uint64_t target_pc, core::CPUState& state);
    void record_host_pc_block_locked(const core::CompiledUnit& unit, bool is_tier2);
    bool execute_unit_with_seh(core::CPUState& state, const core::CompiledUnit& unit, bool is_tier2);
    bool dispatch_software_exception(core::CPUState& state, uint32_t status_code);

    WineConfig cfg_;
    core::JitArena jit_arena_;
    core::Tier1Compiler tier1_;
    core::Tier2Compiler tier2_;
    KUserSharedDataPage* kuser_page_ = nullptr;
    uint64_t kuser_external_ = 0;
    uint64_t g32_base_ = 0;
    uint32_t g32_next_bump_ = 0x10000000u;
    const uint64_t* ec_bitmap_ = nullptr;
    SyscallCallback syscall_cb_;
    EcTargetResolver ec_resolver_;
    SehHandlerCallback seh_cb_;
    Wow64ThunkCallback wow64_thunk_cb_;
    uint32_t wow64_bop_eip_ = 0u;
    std::atomic<uint64_t> guard_stack_base_{0};
    std::atomic<uint64_t> guard_stack_limit_{0};
    std::atomic<uint64_t> guard_stack_dealloc_{0};
    AtomicWineStats stats_{};

    mutable std::shared_mutex cache_mu_;
    std::atomic<uint64_t> cache_generation_{0};
    std::unordered_map<uint64_t, core::CompiledUnit> jit_cache_;
    std::unordered_map<uint64_t, core::CompiledUnit> tier2_cache_;
    std::unordered_map<uint64_t, CachedSmcMeta> smc_meta_;
    std::unordered_map<uint64_t, uint32_t> tier1_hits_;
    std::unordered_set<uint64_t> tier0_fallback_rips_;
    std::vector<HostPcBlock> host_pc_index_;
};

}  // namespace openrosetta::wine

// C ABI bridge and Wine unixlib dispatch exports for xtajit64.dll / xtajit.dll
extern "C" {

// Unix call opcodes between xtajit64.dll (PE) and libopenrosetta_wine.so (native arm64)
enum OpenRosettaWineUnixOp {
    OPENROSETTA_WINE_UNIX_INIT = 0,
    OPENROSETTA_WINE_UNIX_THREAD_INIT = 1,
    OPENROSETTA_WINE_UNIX_BEGIN_SIMULATION = 2,
    OPENROSETTA_WINE_UNIX_EXIT_TO_X64 = 3,
    OPENROSETTA_WINE_UNIX_NOTIFY_DIRTY = 4,
    OPENROSETTA_WINE_UNIX_FLUSH_ALL = 5,
    OPENROSETTA_WINE_UNIX_FEATURE_PRESENT = 6,
    OPENROSETTA_WINE_UNIX_RESUME_X64 = 7,
    OPENROSETTA_WINE_UNIX_RESET_TO_CONSISTENT_STATE = 8,
    OPENROSETTA_WINE_UNIX_PROCESS_EXCEPTIONS = 9,
};

enum OpenRosettaWineExitStatus {
    OPENROSETTA_WINE_EXIT_DONE = 0,
    OPENROSETTA_WINE_EXIT_CALL_EC = 1,
    OPENROSETTA_WINE_EXIT_ERROR = 2,
};

struct OpenRosettaWineInitArgs {
    uint64_t* ec_bitmap;
    void* syscall_bridge;
    uint64_t kuser_host_addr;
};

struct OpenRosettaWineDirtyArgs {
    uint64_t addr;
    uint64_t size;
};

struct OpenRosettaWineExitArgs {
    openrosetta::wine::CHPE_V2_CPU_AREA_INFO* area;
    uint64_t target_rip;
    uint64_t* int_regs;    // [x0, x1, x2, x3, x4(r10), x5(r11), sp, fp, ...]
    uint64_t out_rax;
    uint64_t* ec_bitmap;
    uint32_t status;       // OpenRosettaWineExitStatus
    uint32_t reserved;
    uint64_t ec_target_pc;
    uint64_t ec_guest_rsp;
    uint8_t ec_xmm4[64];
    uint64_t ec_gp6[6];
    uint64_t ec_stack_args[8];
    uint64_t ec_ret_rax;
    void* session;
    uint8_t ec_ret_xmm0[16];
    uint64_t teb;
};

struct OpenRosettaWineSehArgs {
    openrosetta::wine::CHPE_V2_CPU_AREA_INFO* area;
    openrosetta::wine::WIN64_EXCEPTION_RECORD* rec;
    openrosetta::wine::ARM64EC_NT_CONTEXT* amd64_ctx;
    const openrosetta::wine::ARM64_NT_CONTEXT* arm_ctx;
    uint64_t teb;
    uint32_t out_continue;
    uint32_t reserved;
};

enum OpenRosettaWow64ExitStatus {
    OPENROSETTA_WOW64_EXIT_DONE = 0,
    OPENROSETTA_WOW64_EXIT_SYSCALL = 1,
    OPENROSETTA_WOW64_EXIT_ERROR = 2,
};

struct OpenRosettaWow64RunArgs {
    openrosetta::wine::I386_WOW64_CONTEXT* ctx;
    uint32_t stop_eip;
    uint32_t bop_eip;
    uint32_t exit_status;
    uint32_t syscall_num;
    uint32_t syscall_args_ptr;
    uint32_t reserved;
    uint64_t g32_base;
};

int32_t openrosetta_wine_process_init(const OpenRosettaWineInitArgs* args);
int32_t openrosetta_wine_thread_init(void);
int32_t openrosetta_wine_begin_simulation(openrosetta::wine::CHPE_V2_CPU_AREA_INFO* area,
                                          uint64_t stop_rip);
int32_t openrosetta_wine_exit_to_x64(OpenRosettaWineExitArgs* args);
void openrosetta_wine_notify_memory_dirty(uint64_t addr, uint64_t size);
void openrosetta_wine_reset_to_consistent_state(OpenRosettaWineSehArgs* args);
int32_t openrosetta_wine_process_exceptions(OpenRosettaWineSehArgs* args);
uint8_t openrosetta_wine_is_processor_feature_present(uint32_t feature);
int32_t openrosetta_wine_wow64_init(OpenRosettaWow64RunArgs* args);
int32_t openrosetta_wine_wow64_simulate(OpenRosettaWow64RunArgs* args);
uint64_t openrosetta_wine_wow64_get_g32_base(void);
openrosetta::wine::WineRuntime* openrosetta_wine_global_runtime(void);

}  // extern "C"
