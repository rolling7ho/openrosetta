// Spec: ADR-001 (G32_BASE, mach_vm_remap zero-copy, KUSER_SHARED_DATA fallback)
// Spec: ADR-003 (Dual-Tier Execution Engine, Epoch Reclamation, 16 KiB SMC Guard)
// Spec: ADR-004 (Personality B Native arm64 Wine & xtajit64/xtajit SEH Contract)

#include "openrosetta/wine/wine_bridge.hpp"

#include "openrosetta/core/tier0_interpreter.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/mach_time.h>
#include <mutex>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>

extern "C" uint64_t openrosetta_wine_ec_call(
    void* target_fn,
    const uint64_t* gp4,
    const void* xmm4,
    const uint64_t* stack_args,
    uint64_t num_stack_args,
    void* out_xmm0
);

namespace openrosetta::wine {
namespace {

constexpr uint64_t kStopSentinelRip = 0xDEAD0000DEAD0000ULL;
constexpr size_t kHostPageBytes = 16384u;

std::atomic<uint64_t> g_kuser_host_page{0};
std::atomic<uint64_t> g_kuser_sigsegv_count{0};
struct sigaction g_prev_kuser_segv{};
bool g_kuser_guard_installed = false;

std::atomic<WineRuntime*> g_seh_runtime{nullptr};
struct sigaction g_prev_seh_segv{};
struct sigaction g_prev_seh_bus{};
struct sigaction g_prev_seh_ill{};
struct sigaction g_prev_seh_fpe{};
bool g_seh_installed = false;

struct ThreadSehFrame {
    sigjmp_buf jmp{};
    WineRuntime* rt = nullptr;
    ARM64EC_NT_CONTEXT amd64_ctx{};
    bool active = false;
    bool handled = false;
};

thread_local ThreadSehFrame t_seh_frame{};

bool try_handle_kuser_fault(siginfo_t* si, void* uap) {
    const uint64_t addr = reinterpret_cast<uint64_t>(si ? si->si_addr : nullptr);
    const uint64_t host_kuser = g_kuser_host_page.load(std::memory_order_acquire);
    if (host_kuser != 0 && uap != nullptr &&
        addr >= kWin32KuserSharedDataVA &&
        addr < kWin32KuserSharedDataVA + sizeof(KUserSharedDataPage)) {
        auto* uc = static_cast<ucontext_t*>(uap);
        const uint32_t insn = *reinterpret_cast<const uint32_t*>(uc->uc_mcontext->__ss.__pc);
        const uint32_t rn = (insn >> 5) & 31u;
        if (rn < 31u) {
            const uint64_t base = uc->uc_mcontext->__ss.__x[rn];
            if (base >= kWin32KuserSharedDataVA &&
                base < kWin32KuserSharedDataVA + sizeof(KUserSharedDataPage)) {
                uc->uc_mcontext->__ss.__x[rn] =
                    host_kuser + (base - kWin32KuserSharedDataVA);
                g_kuser_sigsegv_count.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            if ((base & 0xFFFFFFFFULL) >= kWin32KuserSharedDataVA &&
                (base & 0xFFFFFFFFULL) < kWin32KuserSharedDataVA + sizeof(KUserSharedDataPage) &&
                base == addr) {
                uc->uc_mcontext->__ss.__x[rn] =
                    host_kuser + ((base & 0xFFFFFFFFULL) - kWin32KuserSharedDataVA);
                g_kuser_sigsegv_count.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
    }
    return false;
}

void chain_prev_signal(const struct sigaction& prev, int sig, siginfo_t* si, void* uap) {
    if ((prev.sa_flags & SA_SIGINFO) != 0 && prev.sa_sigaction != nullptr) {
        prev.sa_sigaction(sig, si, uap);
    } else if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN &&
               prev.sa_handler != nullptr) {
        prev.sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

void kuser_sigsegv_handler(int sig, siginfo_t* si, void* uap) {
    if (try_handle_kuser_fault(si, uap)) {
        return;
    }
    chain_prev_signal(g_prev_kuser_segv, sig, si, uap);
}

void fill_arm64_nt_context(const ucontext_t* uc, ARM64_NT_CONTEXT& out) {
    out = ARM64_NT_CONTEXT{};
    const auto& ss = uc->uc_mcontext->__ss;
    const auto& ns = uc->uc_mcontext->__ns;
    for (int i = 0; i < 29; ++i) {
        out.X[i] = ss.__x[i];
    }
    out.X[29] = ss.__fp;
    out.X[30] = ss.__lr;
    out.Sp = ss.__sp;
    out.Pc = ss.__pc;
    out.Cpsr = ss.__cpsr;
    out.Fpcr = ns.__fpcr;
    out.Fpsr = ns.__fpsr;
    for (int i = 0; i < 32; ++i) {
        std::memcpy(&out.V[i], &ns.__v[i], 16);
    }
}

void wine_seh_signal_handler(int sig, siginfo_t* si, void* uap) {
    if (sig == SIGSEGV && try_handle_kuser_fault(si, uap)) {
        return;
    }
    if (sig == SIGBUS && si != nullptr && uap != nullptr) {
        const uint64_t addr = reinterpret_cast<uint64_t>(si->si_addr);
        auto* uc = static_cast<ucontext_t*>(uap);
        const uint64_t esr = uc->uc_mcontext->__es.__esr;
        if (core::SmcGuard::handle_fault_if_tracked(addr, esr)) {
            return;
        }
    }

    if (t_seh_frame.active && t_seh_frame.rt != nullptr && uap != nullptr) {
        auto* uc = static_cast<ucontext_t*>(uap);
        const uint64_t pc = uc->uc_mcontext->__ss.__pc;
        if (t_seh_frame.rt->jit_arena().contains_code(pc)) {
            const uint64_t addr = reinterpret_cast<uint64_t>(si ? si->si_addr : nullptr);
            const uint64_t esr = uc->uc_mcontext->__es.__esr;
            WIN64_EXCEPTION_RECORD rec{};
            if (sig == SIGSEGV || sig == SIGBUS) {
                rec.ExceptionCode = kStatusAccessViolation;
                rec.NumberParameters = 2;
                rec.ExceptionInformation[0] = (((esr >> 6) & 1ULL) != 0ULL) ? 1ULL : 0ULL;
                rec.ExceptionInformation[1] = addr;
            } else if (sig == SIGILL) {
                rec.ExceptionCode = kStatusIllegalInstruction;
                rec.NumberParameters = 0;
            } else if (sig == SIGFPE) {
                rec.ExceptionCode = kStatusIntegerDivideByZero;
                rec.NumberParameters = 0;
            }

            ARM64_NT_CONTEXT arm_ctx{};
            fill_arm64_nt_context(uc, arm_ctx);

            t_seh_frame.amd64_ctx = ARM64EC_NT_CONTEXT{};
            const bool cont = t_seh_frame.rt->process_exceptions(
                nullptr, &rec, &t_seh_frame.amd64_ctx, &arm_ctx, 0ULL);
            if (cont) {
                if (rec.ExceptionCode == kStatusGuardPageViolation) {
                    // Guard page committed and next lower guard armed; retry faulting store/load.
                    return;
                }
                t_seh_frame.handled = true;
                siglongjmp(t_seh_frame.jmp, 1);
            }
        }
    }

    if (sig == SIGSEGV) chain_prev_signal(g_prev_seh_segv, sig, si, uap);
    else if (sig == SIGBUS) chain_prev_signal(g_prev_seh_bus, sig, si, uap);
    else if (sig == SIGILL) chain_prev_signal(g_prev_seh_ill, sig, si, uap);
    else if (sig == SIGFPE) chain_prev_signal(g_prev_seh_fpe, sig, si, uap);
}

bool is_div_opcode_at(uint64_t rip) {
    if (rip < 0x10000ULL) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(rip);
    size_t idx = 0;
    while (idx < 4u && (p[idx] == 0x66u || p[idx] == 0x67u ||
                        (p[idx] >= 0x40u && p[idx] <= 0x4Fu))) {
        ++idx;
    }
    if (p[idx] == 0xF6u || p[idx] == 0xF7u) {
        const uint8_t reg = (p[idx + 1] >> 3) & 7u;
        return (reg == 6u || reg == 7u);  // DIV / IDIV
    }
    return false;
}

WineRuntime* g_global_runtime = nullptr;

// Windows PF_* processor feature IDs supported by OpenRosetta's x86_64/ARM64EC engine
constexpr uint32_t kPfCompareExchangeDouble = 2;
constexpr uint32_t kPfMmx = 3;
constexpr uint32_t kPfXmmi = 6;
constexpr uint32_t kPfRdtsc = 8;
constexpr uint32_t kPfXmmi64 = 10;
constexpr uint32_t kPfNxEnabled = 12;
constexpr uint32_t kPfSse3 = 13;
constexpr uint32_t kPfCompareExchange128 = 14;
constexpr uint32_t kPfFastFail = 23;
constexpr uint32_t kPfRdtscp = 32;
constexpr uint32_t kPfSse3Supplemental = 36;
constexpr uint32_t kPfSse41 = 37;
constexpr uint32_t kPfSse42 = 38;

}  // namespace

WineRuntime::WineRuntime(WineConfig cfg)
    : cfg_(cfg),
      jit_arena_(cfg_.jit_arena_bytes),
      tier1_(jit_arena_),
      tier2_(jit_arena_) {
    void* kpage = mmap(nullptr, kHostPageBytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (kpage != MAP_FAILED) {
        kuser_page_ = static_cast<KUserSharedDataPage*>(kpage);
        std::memset(kuser_page_, 0, sizeof(KUserSharedDataPage));
        kuser_page_->TickCountMultiplier = 0x0FA00000u;
        refresh_kuser_shared_data();
        g_kuser_host_page.store(reinterpret_cast<uint64_t>(kuser_page_), std::memory_order_release);
    }
    if (cfg_.enable_smc_guard) {
        core::SmcGuard::install();
    }
    if (cfg_.reserve_g32_window) {
        reserve_g32_window();
    }
}

WineRuntime::~WineRuntime() {
    remove_seh_signal_handler();
    remove_kuser_sigsegv_fallback();
    release_g32_window();
    if (kuser_page_ != nullptr) {
        if (g_kuser_host_page.load(std::memory_order_acquire) ==
            reinterpret_cast<uint64_t>(kuser_page_)) {
            g_kuser_host_page.store(0, std::memory_order_release);
        }
        munmap(kuser_page_, kHostPageBytes);
        kuser_page_ = nullptr;
    }
}

WineStats WineRuntime::stats() const {
    WineStats s{};
    s.simulations = stats_.simulations.load(std::memory_order_acquire);
    s.tier1_entries = stats_.tier1_entries.load(std::memory_order_acquire);
    s.tier2_entries = stats_.tier2_entries.load(std::memory_order_acquire);
    s.tier0_steps = stats_.tier0_steps.load(std::memory_order_acquire);
    s.ec_calls = stats_.ec_calls.load(std::memory_order_acquire);
    s.fast_forward_hits = stats_.fast_forward_hits.load(std::memory_order_acquire);
    s.syscalls = stats_.syscalls.load(std::memory_order_acquire);
    s.smc_invalidations = stats_.smc_invalidations.load(std::memory_order_acquire);
    s.kuser_sigsegv_fallbacks = stats_.kuser_sigsegv_fallbacks.load(std::memory_order_acquire);
    s.seh_exceptions_handled = stats_.seh_exceptions_handled.load(std::memory_order_acquire);
    s.guard_page_expansions = stats_.guard_page_expansions.load(std::memory_order_acquire);
    return s;
}

void WineRuntime::set_stack_bounds(
    uint64_t stack_base, uint64_t stack_limit, uint64_t deallocation_stack) {
    guard_stack_base_.store(stack_base, std::memory_order_release);
    guard_stack_limit_.store(stack_limit, std::memory_order_release);
    guard_stack_dealloc_.store(deallocation_stack, std::memory_order_release);
}

bool WineRuntime::reserve_g32_window() {
    if (g32_base_ != 0) {
        return true;
    }
    mach_vm_address_t addr = static_cast<mach_vm_address_t>(kG32BaseDefault);
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &addr, kG32WindowBytes, VM_FLAGS_FIXED);
    if (kr != KERN_SUCCESS) {
        addr = 0;
        kr = mach_vm_allocate(mach_task_self(), &addr, kG32WindowBytes, VM_FLAGS_ANYWHERE);
        if (kr != KERN_SUCCESS) {
            return false;
        }
    }
    g32_base_ = static_cast<uint64_t>(addr);
    mprotect(reinterpret_cast<void*>(g32_base_), kHostPageBytes, PROT_NONE);
    refresh_kuser_shared_data();
    return true;
}

void WineRuntime::release_g32_window() {
    if (g32_base_ != 0) {
        mach_vm_deallocate(mach_task_self(), static_cast<mach_vm_address_t>(g32_base_),
                           kG32WindowBytes);
        g32_base_ = 0;
    }
}

uint32_t WineRuntime::remap_into_g32(void* host_ptr, size_t size_bytes, uint32_t target_va32) {
    if (g32_base_ == 0 || host_ptr == nullptr || size_bytes == 0) {
        return 0u;
    }
    const size_t aligned_size = (size_bytes + kHostPageBytes - 1u) & ~(kHostPageBytes - 1u);
    uint32_t va32 = target_va32;
    if (va32 == 0u) {
        va32 = g32_next_bump_;
        g32_next_bump_ += static_cast<uint32_t>(aligned_size);
    }
    if (static_cast<uint64_t>(va32) + aligned_size > kG32WindowBytes) {
        return 0u;
    }

    mach_vm_address_t dst = static_cast<mach_vm_address_t>(g32_base_ + va32);
    vm_prot_t cur_prot = VM_PROT_READ | VM_PROT_WRITE;
    vm_prot_t max_prot = VM_PROT_READ | VM_PROT_WRITE;
    const kern_return_t kr = mach_vm_remap(
        mach_task_self(),
        &dst,
        static_cast<mach_vm_size_t>(aligned_size),
        0,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
        mach_task_self(),
        reinterpret_cast<mach_vm_address_t>(host_ptr),
        FALSE,
        &cur_prot,
        &max_prot,
        VM_INHERIT_NONE);
    if (kr != KERN_SUCCESS) {
        return 0u;
    }
    return va32;
}

void WineRuntime::set_external_kuser_page(uint64_t host_addr) {
    if (host_addr != 0) {
        kuser_external_ = host_addr;
        g_kuser_host_page.store(host_addr, std::memory_order_release);
    }
}

void WineRuntime::refresh_kuser_shared_data() {
    if (kuser_page_ == nullptr) {
        return;
    }
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t ticks_100ns = static_cast<uint64_t>(ts.tv_sec) * 10000000ULL +
                                 static_cast<uint64_t>(ts.tv_nsec) / 100ULL;
    const uint32_t low = static_cast<uint32_t>(ticks_100ns & 0xFFFFFFFFULL);
    const int32_t high = static_cast<int32_t>(ticks_100ns >> 32);

    kuser_page_->TickCountLowDeprecated = static_cast<uint32_t>(ticks_100ns / 10000ULL);
    kuser_page_->InterruptTime.High2Time = high;
    kuser_page_->InterruptTime.LowPart = low;
    kuser_page_->InterruptTime.High1Time = high;

    const uint64_t tick_ms = ticks_100ns / 10000ULL;
    kuser_page_->TickCount.High2Time = static_cast<int32_t>(tick_ms >> 32);
    kuser_page_->TickCount.LowPart = static_cast<uint32_t>(tick_ms & 0xFFFFFFFFULL);
    kuser_page_->TickCount.High1Time = static_cast<int32_t>(tick_ms >> 32);

    if (g32_base_ != 0) {
        void* mirror = reinterpret_cast<void*>(g32_base_ + kWin32KuserSharedDataVA);
        mprotect(mirror, kHostPageBytes, PROT_READ | PROT_WRITE);
        std::memcpy(mirror, kuser_page_, sizeof(KUserSharedDataPage));
        mprotect(mirror, kHostPageBytes, PROT_READ);
    }
}

bool WineRuntime::install_kuser_sigsegv_fallback() {
    if (g_kuser_guard_installed) {
        return true;
    }
    struct sigaction sa{};
    sa.sa_sigaction = &kuser_sigsegv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, &g_prev_kuser_segv) != 0) {
        return false;
    }
    g_kuser_guard_installed = true;
    return true;
}

void WineRuntime::remove_kuser_sigsegv_fallback() {
    if (!g_kuser_guard_installed) {
        return;
    }
    sigaction(SIGSEGV, &g_prev_kuser_segv, nullptr);
    g_kuser_guard_installed = false;
}

bool WineRuntime::install_seh_signal_handler() {
    g_seh_runtime.store(this, std::memory_order_release);
    if (g_seh_installed) {
        return true;
    }
    struct sigaction sa{};
    sa.sa_sigaction = &wine_seh_signal_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, &g_prev_seh_segv) != 0) return false;
    if (sigaction(SIGBUS, &sa, &g_prev_seh_bus) != 0) {
        sigaction(SIGSEGV, &g_prev_seh_segv, nullptr);
        return false;
    }
    if (sigaction(SIGILL, &sa, &g_prev_seh_ill) != 0) {
        sigaction(SIGSEGV, &g_prev_seh_segv, nullptr);
        sigaction(SIGBUS, &g_prev_seh_bus, nullptr);
        return false;
    }
    if (sigaction(SIGFPE, &sa, &g_prev_seh_fpe) != 0) {
        sigaction(SIGSEGV, &g_prev_seh_segv, nullptr);
        sigaction(SIGBUS, &g_prev_seh_bus, nullptr);
        sigaction(SIGILL, &g_prev_seh_ill, nullptr);
        return false;
    }
    g_seh_installed = true;
    return true;
}

void WineRuntime::remove_seh_signal_handler() {
    WineRuntime* expected = this;
    g_seh_runtime.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel);
    if (!g_seh_installed) {
        return;
    }
    sigaction(SIGSEGV, &g_prev_seh_segv, nullptr);
    sigaction(SIGBUS, &g_prev_seh_bus, nullptr);
    sigaction(SIGILL, &g_prev_seh_ill, nullptr);
    sigaction(SIGFPE, &g_prev_seh_fpe, nullptr);
    g_seh_installed = false;
}

bool WineRuntime::is_ec_code(uint64_t rip) const {
    if (ec_resolver_) {
        if (ec_resolver_(rip) != nullptr) {
            return true;
        }
    }
    if (ec_bitmap_ == nullptr) {
        return false;
    }
    const uint64_t page = rip >> 12;
    const uint64_t word = ec_bitmap_[page >> 6];
    return ((word >> (page & 63ULL)) & 1ULL) != 0ULL;
}

void* WineRuntime::detect_fast_forward_target(uint64_t rip) const {
    if (rip < 0x10000ULL) {
        return nullptr;
    }
    const auto* code = reinterpret_cast<const uint8_t*>(rip);
    static constexpr uint8_t kPrefix[10] = {
        0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9
    };
    if (std::memcmp(code, kPrefix, sizeof(kPrefix)) != 0) {
        return nullptr;
    }
    int32_t rel = 0;
    std::memcpy(&rel, code + 10, sizeof(rel));
    const uint64_t target = rip + 14ULL + static_cast<int64_t>(rel);
    return reinterpret_cast<void*>(target);
}

bool WineRuntime::invoke_native_ec(uint64_t target_pc, core::CPUState& state) {
    stats_.ec_calls.fetch_add(1u, std::memory_order_relaxed);
    using core::X86Reg;
    const uint64_t rsp = state.gpr[static_cast<uint8_t>(X86Reg::RSP)];
    if (rsp < 0x10000ULL) {
        return false;
    }

    const uint64_t ret_rip = *reinterpret_cast<const uint64_t*>(rsp);
    const uint64_t gp6[6] = {
        state.gpr[static_cast<uint8_t>(X86Reg::RCX)],
        state.gpr[static_cast<uint8_t>(X86Reg::RDX)],
        state.gpr[static_cast<uint8_t>(X86Reg::R8)],
        state.gpr[static_cast<uint8_t>(X86Reg::R9)],
        state.gpr[static_cast<uint8_t>(X86Reg::R10)],
        state.gpr[static_cast<uint8_t>(X86Reg::R11)],
    };
    alignas(16) uint8_t xmm4[64]{};
    for (size_t i = 0; i < 4; ++i) {
        std::memcpy(xmm4 + i * 16, state.ymm[i], 16);
    }
    const auto* stack_args = reinterpret_cast<const uint64_t*>(rsp + 0x28ULL);
    alignas(16) uint8_t xmm0_out[16]{};

    const uint64_t ret_val = openrosetta_wine_ec_call(
        reinterpret_cast<void*>(target_pc),
        gp6,
        xmm4,
        stack_args,
        8u,
        xmm0_out);

    state.gpr[static_cast<uint8_t>(X86Reg::RAX)] = ret_val;
    std::memcpy(state.ymm[0], xmm0_out, 16);
    state.rip = ret_rip;
    state.gpr[static_cast<uint8_t>(X86Reg::RSP)] = rsp + 8ULL;
    return true;
}

core::ElisionConfig WineRuntime::make_elision_config(uint64_t /*rip*/, bool is_wow64_32) const {
    core::ElisionConfig ecfg{};
    ecfg.enable_tso = cfg_.enable_tso;
    ecfg.elide_local_stack = true;
    ecfg.elide_const_ro = true;
    ecfg.rewrite_special_pages = !is_wow64_32;
    return ecfg;
}

void WineRuntime::record_host_pc_block_locked(const core::CompiledUnit& unit, bool is_tier2) {
    if (unit.entry_code == nullptr || unit.code_bytes == 0) return;
    HostPcBlock blk{};
    blk.host_start = reinterpret_cast<uint64_t>(unit.entry_code);
    blk.host_end = blk.host_start + unit.code_bytes;
    blk.guest_start = unit.start_rip;
    blk.is_tier2 = is_tier2;
    blk.pc_map = unit.pc_map;
    host_pc_index_.push_back(std::move(blk));
}

bool WineRuntime::lookup_host_pc(
    uint64_t host_pc, uint64_t& out_guest_rip, bool& out_is_tier2) const {
    std::shared_lock<std::shared_mutex> lk(cache_mu_);
    for (auto it = host_pc_index_.rbegin(); it != host_pc_index_.rend(); ++it) {
        if (host_pc >= it->host_start && host_pc < it->host_end) {
            out_is_tier2 = it->is_tier2;
            const uint64_t rel_off = host_pc - it->host_start;
            uint64_t best_rip = it->guest_start;
            uint32_t best_off = 0;
            bool matched = false;
            for (const auto& entry : it->pc_map) {
                if (static_cast<uint64_t>(entry.host_offset) <= rel_off &&
                    (!matched || entry.host_offset >= best_off)) {
                    best_off = entry.host_offset;
                    best_rip = entry.guest_rip;
                    matched = true;
                }
            }
            out_guest_rip = best_rip;
            return true;
        }
    }
    return false;
}

void WineRuntime::reset_to_consistent_state(
    WIN64_EXCEPTION_RECORD* rec,
    ARM64EC_NT_CONTEXT* amd64_ctx,
    const ARM64_NT_CONTEXT* arm_ctx,
    uint64_t teb) {
    core::CPUState recovered{};
    bool recovered_ok = false;
    uint64_t recovered_rip = (amd64_ctx != nullptr) ? amd64_ctx->Pc : 0ULL;
    bool is_tier2 = false;

    if (arm_ctx != nullptr) {
        const uint64_t cpu_ptr = arm_ctx->X[28];
        if (cpu_ptr >= 0x10000ULL) {
            std::memcpy(&recovered, reinterpret_cast<const void*>(cpu_ptr), sizeof(recovered));
            recovered_ok = true;
        }
        uint64_t mapped_rip = 0;
        if (lookup_host_pc(arm_ctx->Pc, mapped_rip, is_tier2)) {
            recovered_rip = mapped_rip;
        }
        if (recovered_ok && is_tier2) {
            for (uint8_t r = 0; r < 16u; ++r) {
                const uint8_t host_r = static_cast<uint8_t>(core::Tier2Compiler::pinned_host_reg(r));
                if (host_r < 31u) {
                    recovered.gpr[r] = arm_ctx->X[host_r];
                }
            }
            for (size_t x = 0; x < 16u; ++x) {
                std::memcpy(recovered.ymm[x], &arm_ctx->V[x], 16);
            }
        }
        if (recovered_ok && amd64_ctx != nullptr) {
            recovered.rip = recovered_rip;
            cpu_state_to_arm64ec_context(recovered, *amd64_ctx);
        }
    }

    if (rec != nullptr) {
        if (recovered_rip != 0ULL) {
            rec->ExceptionAddress = recovered_rip;
        }
        if (rec->ExceptionCode == kStatusAccessViolation && rec->NumberParameters >= 2u) {
            const uint64_t fault_addr = rec->ExceptionInformation[1];
            uint64_t stack_base = 0;
            uint64_t stack_limit = 0;
            uint64_t dealloc_stack = 0;
            if (teb >= 0x10000ULL) {
                const auto* tb = reinterpret_cast<const uint8_t*>(teb);
                std::memcpy(&stack_base, tb + 0x08u, 8);
                std::memcpy(&stack_limit, tb + 0x10u, 8);
                std::memcpy(&dealloc_stack, tb + 0x1478u, 8);
            } else {
                stack_base = guard_stack_base_.load(std::memory_order_acquire);
                stack_limit = guard_stack_limit_.load(std::memory_order_acquire);
                dealloc_stack = guard_stack_dealloc_.load(std::memory_order_acquire);
            }
            (void)stack_limit;

            if (dealloc_stack != 0 && stack_base > dealloc_stack &&
                fault_addr >= dealloc_stack && fault_addr < stack_base) {
                const uint64_t page = fault_addr & ~(static_cast<uint64_t>(kHostPageBytes) - 1ULL);
                if (page >= dealloc_stack + kHostPageBytes) {
                    if (mprotect(reinterpret_cast<void*>(page), kHostPageBytes, PROT_READ | PROT_WRITE) == 0) {
                        rec->ExceptionCode = kStatusGuardPageViolation;
                        if (teb >= 0x10000ULL) {
                            std::memcpy(reinterpret_cast<uint8_t*>(teb) + 0x10u, &page, 8);
                        }
                        guard_stack_limit_.store(page, std::memory_order_release);
                        const uint64_t next_guard = page - kHostPageBytes;
                        if (next_guard >= dealloc_stack) {
                            (void)mprotect(reinterpret_cast<void*>(next_guard), kHostPageBytes, PROT_NONE);
                        }
                        stats_.guard_page_expansions.fetch_add(1u, std::memory_order_relaxed);
                    }
                } else {
                    rec->ExceptionCode = kStatusStackOverflow;
                }
            }
        }
    }
}

bool WineRuntime::process_exceptions(
    CHPE_V2_CPU_AREA_INFO* area,
    WIN64_EXCEPTION_RECORD* rec,
    ARM64EC_NT_CONTEXT* amd64_ctx,
    const ARM64_NT_CONTEXT* arm_ctx,
    uint64_t teb) {
    ARM64EC_NT_CONTEXT local_ctx{};
    ARM64EC_NT_CONTEXT* target_ctx = amd64_ctx;
    if (target_ctx == nullptr && area != nullptr && area->ContextAmd64 != nullptr) {
        target_ctx = area->ContextAmd64;
    }
    if (target_ctx == nullptr) {
        target_ctx = &local_ctx;
    }

    reset_to_consistent_state(rec, target_ctx, arm_ctx, teb);
    if (area != nullptr && area->ContextAmd64 != nullptr && target_ctx != area->ContextAmd64) {
        *area->ContextAmd64 = *target_ctx;
    }
    stats_.seh_exceptions_handled.fetch_add(1u, std::memory_order_relaxed);

    if (rec != nullptr && rec->ExceptionCode == kStatusGuardPageViolation) {
        return true;
    }
    if (seh_cb_ && rec != nullptr) {
        const bool cont = seh_cb_(*rec, *target_ctx);
        if (cont && area != nullptr && area->ContextAmd64 != nullptr) {
            *area->ContextAmd64 = *target_ctx;
        }
        return cont;
    }
    return false;
}

bool WineRuntime::dispatch_software_exception(core::CPUState& state, uint32_t status_code) {
    if (!seh_cb_) return false;
    WIN64_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = status_code;
    rec.ExceptionAddress = state.rip;
    ARM64EC_NT_CONTEXT ctx{};
    cpu_state_to_arm64ec_context(state, ctx);
    if (!process_exceptions(nullptr, &rec, &ctx, nullptr, 0ULL)) {
        return false;
    }
    arm64ec_context_to_cpu_state(ctx, state);
    state.exit_reason = core::ExitReason::None;
    return true;
}

bool WineRuntime::execute_unit_with_seh(
    core::CPUState& state, const core::CompiledUnit& unit, bool is_tier2) {
    if (!g_seh_installed && !seh_cb_) {
        if (is_tier2) core::Tier2Compiler::execute(state, unit);
        else core::Tier1Compiler::execute(state, unit);
        return false;
    }

    ThreadSehFrame saved = t_seh_frame;
    t_seh_frame.rt = this;
    t_seh_frame.active = true;
    t_seh_frame.handled = false;

    if (sigsetjmp(t_seh_frame.jmp, 1) != 0) {
        arm64ec_context_to_cpu_state(t_seh_frame.amd64_ctx, state);
        state.exit_reason = core::ExitReason::None;
        t_seh_frame = saved;
        return true;
    }

    if (is_tier2) {
        core::Tier2Compiler::execute(state, unit);
    } else {
        core::Tier1Compiler::execute(state, unit);
    }
    t_seh_frame = saved;
    return false;
}

// Helper holding paused x64 simulation state across cooperative PE EC bounces
struct WineBounceSession {
    core::CPUState state{};
    uint64_t stop_rip = 0;
    bool is_begin_sim = false;
};

static_assert(sizeof(OpenRosettaWineExitArgs) == 0x118,
              "OpenRosettaWineExitArgs ABI size mismatch with xtajit64_pe.c");
static_assert(offsetof(OpenRosettaWineExitArgs, ec_xmm4) == 0x40,
              "OpenRosettaWineExitArgs ec_xmm4 offset mismatch");
static_assert(offsetof(OpenRosettaWineExitArgs, ec_ret_xmm0) == 0x100,
              "OpenRosettaWineExitArgs ec_ret_xmm0 offset mismatch");
static_assert(sizeof(OpenRosettaWineSehArgs) == 0x30,
              "OpenRosettaWineSehArgs ABI size mismatch with xtajit64_pe.c");
static_assert(sizeof(OpenRosettaWow64RunArgs) == 0x28,
              "OpenRosettaWow64RunArgs ABI size mismatch with xtajit_wow64_pe.c");

static void populate_ec_bounce_args(uint64_t target_pc, const core::CPUState& state,
                                    OpenRosettaWineExitArgs* args) {
    using core::X86Reg;
    const uint64_t rsp = state.gpr[static_cast<uint8_t>(X86Reg::RSP)];
    args->status = OPENROSETTA_WINE_EXIT_CALL_EC;
    args->ec_target_pc = target_pc;
    args->ec_guest_rsp = rsp;
    args->ec_gp6[0] = state.gpr[static_cast<uint8_t>(X86Reg::RCX)];
    args->ec_gp6[1] = state.gpr[static_cast<uint8_t>(X86Reg::RDX)];
    args->ec_gp6[2] = state.gpr[static_cast<uint8_t>(X86Reg::R8)];
    args->ec_gp6[3] = state.gpr[static_cast<uint8_t>(X86Reg::R9)];
    args->ec_gp6[4] = state.gpr[static_cast<uint8_t>(X86Reg::R10)];
    args->ec_gp6[5] = state.gpr[static_cast<uint8_t>(X86Reg::R11)];
    for (size_t i = 0; i < 4; ++i) {
        std::memcpy(args->ec_xmm4 + i * 16, state.ymm[i], 16);
    }
    if (rsp >= 0x10000ULL) {
        std::memcpy(args->ec_stack_args,
                    reinterpret_cast<const void*>(rsp + 0x28ULL),
                    sizeof(args->ec_stack_args));
    } else {
        std::memset(args->ec_stack_args, 0, sizeof(args->ec_stack_args));
    }
    args->ec_ret_rax = 0;
    std::memset(args->ec_ret_xmm0, 0, sizeof(args->ec_ret_xmm0));
}

bool WineRuntime::execute_loop(core::CPUState& state, uint64_t stop_rip, bool is_wow64_32,
                               void* bounce_args) {
    state.host_kuser_shared_data = kuser_shared_data_addr();
    state.g32_base = is_wow64_32 ? g32_base_ : 0ULL;
    core::DirectHostMemoryView mem(state.g32_base);
    auto* exit_bounce = static_cast<OpenRosettaWineExitArgs*>(bounce_args);
    const core::DecodeMode mode = is_wow64_32 ? core::DecodeMode::X86_32 : core::DecodeMode::X86_64;

    auto try_ec_dispatch = [&](uint64_t target_pc) -> int {
        if (exit_bounce != nullptr) {
            if (state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] < 0x10000ULL) {
                exit_bounce->status = OPENROSETTA_WINE_EXIT_ERROR;
                return -1;
            }
            stats_.ec_calls.fetch_add(1u, std::memory_order_relaxed);
            populate_ec_bounce_args(target_pc, state, exit_bounce);
            return 0;
        }
        return invoke_native_ec(target_pc, state) ? 1 : -1;
    };

    auto handle_jit_exit = [&]() -> int {
        if (state.exit_reason == core::ExitReason::Syscall) {
            stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
            if (!syscall_cb_) {
                return 0;
            }
            return syscall_cb_(state) ? 1 : 0;
        }
        if (state.exit_reason == core::ExitReason::Ud2 || state.exit_reason == core::ExitReason::Int3) {
            const uint64_t code_va =
                is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(state.rip)) : state.rip;
            const uint32_t code = (state.exit_reason == core::ExitReason::Int3)
                                      ? kStatusBreakpoint
                                      : (is_div_opcode_at(code_va)
                                             ? kStatusIntegerDivideByZero
                                             : kStatusIllegalInstruction);
            if (dispatch_software_exception(state, code)) {
                return 1;
            }
            return -1;
        }
        if (state.exit_reason == core::ExitReason::Unimplemented) {
            const uint64_t fb_key =
                is_wow64_32 ? (0x8000000000000000ULL | (state.rip & 0xFFFFFFFFULL)) : state.rip;
            {
                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                tier0_fallback_rips_.insert(fb_key);
            }
            stats_.tier0_steps.fetch_add(1u, std::memory_order_relaxed);
            const core::ExitReason er = core::Tier0Interpreter::step(state, mem, mode);
            if (er == core::ExitReason::Syscall) {
                stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
                if (!syscall_cb_) return 0;
                return syscall_cb_(state) ? 1 : 0;
            }
            if (er == core::ExitReason::Ud2 || er == core::ExitReason::Int3) {
                const uint64_t code_va =
                    is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(state.rip)) : state.rip;
                const uint32_t code = (er == core::ExitReason::Int3)
                                          ? kStatusBreakpoint
                                          : (is_div_opcode_at(code_va)
                                                 ? kStatusIntegerDivideByZero
                                                 : kStatusIllegalInstruction);
                if (dispatch_software_exception(state, code)) {
                    return 1;
                }
                return -1;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                return 1;
            }
            if (exit_bounce != nullptr) {
                const uint64_t code_va =
                    is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(state.rip)) : state.rip;
                const auto* b = reinterpret_cast<const uint8_t*>(code_va);
                std::fprintf(stderr,
                    "openrosetta_wine: exit_reason=%d rip=0x%llx bytes=%02x %02x %02x %02x %02x %02x\n",
                    static_cast<int>(er), static_cast<unsigned long long>(state.rip),
                    b[0], b[1], b[2], b[3], b[4], b[5]);
            }
            return -1;
        }
        if (state.exit_reason == core::ExitReason::None ||
            state.exit_reason == core::ExitReason::Returned) {
            return 1;
        }
        return -1;
    };

    while (state.rip != stop_rip) {
        if (!is_wow64_32) {
            if (ec_resolver_) {
                if (void* native_fn = ec_resolver_(state.rip)) {
                    const int rc = try_ec_dispatch(reinterpret_cast<uint64_t>(native_fn));
                    if (rc == 0) return true;
                    if (rc < 0) return false;
                    continue;
                }
            }
            if (is_ec_code(state.rip)) {
                const int rc = try_ec_dispatch(state.rip);
                if (rc == 0) return true;
                if (rc < 0) return false;
                continue;
            }
            if (void* ff_target = detect_fast_forward_target(state.rip)) {
                stats_.fast_forward_hits.fetch_add(1u, std::memory_order_relaxed);
                uint64_t target_va = reinterpret_cast<uint64_t>(ff_target);
                if (ec_resolver_) {
                    if (void* resolved = ec_resolver_(target_va)) {
                        target_va = reinterpret_cast<uint64_t>(resolved);
                    }
                }
                const int rc = try_ec_dispatch(target_va);
                if (rc == 0) return true;
                if (rc < 0) return false;
                continue;
            }
        } else {
            const uint32_t eip32 = static_cast<uint32_t>(state.rip);
            if (wow64_bop_eip_ != 0u && eip32 == wow64_bop_eip_) {
                state.exit_reason = core::ExitReason::Syscall;
                return true;
            }
            if (wow64_thunk_cb_ && wow64_thunk_cb_(eip32, state)) {
                continue;
            }
        }

        const uint64_t entry_rip = state.rip;
        const uint64_t cache_key =
            is_wow64_32 ? (0x8000000000000000ULL | (entry_rip & 0xFFFFFFFFULL)) : entry_rip;
        bool use_t0 = cfg_.tier0_only;
        bool smc_invalid = false;
        core::CompiledUnit cached_unit{};
        bool found_t2 = false;
        bool found_t1 = false;
        bool promote_t2 = false;
        bool executed = false;
        bool seh_redirected = false;

        {
            auto epoch_guard = jit_arena_.enter_epoch();
            {
                std::shared_lock<std::shared_mutex> lk(cache_mu_);
                if (!use_t0 && tier0_fallback_rips_.contains(cache_key)) {
                    use_t0 = true;
                }
                if (!use_t0) {
                    if (cfg_.enable_smc_guard) {
                        auto mit = smc_meta_.find(cache_key);
                        if (mit != smc_meta_.end()) {
                            const uint64_t guest_host_va =
                                is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(entry_rip)) : entry_rip;
                            if (!core::SmcGuard::is_valid(
                                    guest_host_va, mit->second.guest_bytes,
                                    mit->second.epoch, mit->second.code_hash,
                                    mit->second.hash_mode)) {
                                smc_invalid = true;
                            }
                        }
                    }
                    if (!smc_invalid) {
                        if (cfg_.enable_tier2) {
                            auto t2_it = tier2_cache_.find(cache_key);
                            if (t2_it != tier2_cache_.end()) {
                                cached_unit = t2_it->second;
                                found_t2 = true;
                            }
                        }
                        if (!found_t2) {
                            auto t1_it = jit_cache_.find(cache_key);
                            if (t1_it != jit_cache_.end()) {
                                cached_unit = t1_it->second;
                                found_t1 = true;
                            }
                        }
                    }
                }
            }

            if (found_t2) {
                stats_.tier2_entries.fetch_add(1u, std::memory_order_relaxed);
                state.exit_reason = core::ExitReason::None;
                seh_redirected = execute_unit_with_seh(state, cached_unit, true);
                executed = true;
            }
            (void)epoch_guard;
        }

        if (executed) {
            jit_arena_.reclaim_quiescent();
            if (seh_redirected) continue;
            const int rc = handle_jit_exit();
            if (rc == 0) return true;
            if (rc < 0) return false;
            continue;
        }

        if (smc_invalid) {
            std::unique_lock<std::shared_mutex> lk(cache_mu_);
            stats_.smc_invalidations.fetch_add(1u, std::memory_order_relaxed);
            jit_cache_.erase(cache_key);
            tier2_cache_.erase(cache_key);
            tier1_hits_.erase(cache_key);
            smc_meta_.erase(cache_key);
            found_t1 = false;
            found_t2 = false;
        }

        if (use_t0) {
            refresh_kuser_shared_data();
            stats_.tier0_steps.fetch_add(1u, std::memory_order_relaxed);
            const core::ExitReason er = core::Tier0Interpreter::step(state, mem, mode);
            if (er == core::ExitReason::Syscall) {
                stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
                if (!syscall_cb_ || !syscall_cb_(state)) {
                    return true;
                }
                continue;
            }
            if (er == core::ExitReason::Ud2 || er == core::ExitReason::Int3) {
                const uint64_t code_va =
                    is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(state.rip)) : state.rip;
                const uint32_t code = (er == core::ExitReason::Int3)
                                          ? kStatusBreakpoint
                                          : (is_div_opcode_at(code_va)
                                                 ? kStatusIntegerDivideByZero
                                                 : kStatusIllegalInstruction);
                if (dispatch_software_exception(state, code)) {
                    continue;
                }
                return false;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                continue;
            }
            return false;
        }

        {
            auto epoch_guard = jit_arena_.enter_epoch();
            uint64_t compile_gen = 0;
            if (!found_t1) {
                const core::ElisionConfig ecfg = make_elision_config(entry_rip, is_wow64_32);
                if (jit_arena_.used() + 65536u > jit_arena_.capacity()) {
                    flush_all_caches();
                }
                {
                    std::shared_lock<std::shared_mutex> clk(cache_mu_);
                    compile_gen = cache_generation_.load(std::memory_order_acquire);
                }
                core::CompiledUnit unit{};
                if (!tier1_.compile_region(entry_rip, mem, ecfg, unit, 128, mode)) {
                    std::unique_lock<std::shared_mutex> lk(cache_mu_);
                    tier0_fallback_rips_.insert(cache_key);
                    continue;
                }
                CachedSmcMeta meta{};
                bool has_meta = false;
                if (cfg_.enable_smc_guard && unit.end_rip > unit.start_rip) {
                    const uint64_t guest_host_va =
                        is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(unit.start_rip))
                                    : unit.start_rip;
                    meta.guest_bytes = static_cast<size_t>(unit.end_rip - unit.start_rip);
                    meta.code_hash = core::SmcGuard::fnv1a_64(
                        reinterpret_cast<const uint8_t*>(guest_host_va), meta.guest_bytes);
                    meta.epoch = core::SmcGuard::track_and_protect_range(
                        guest_host_va, meta.guest_bytes, meta.hash_mode);
                    has_meta = true;
                }
                {
                    std::unique_lock<std::shared_mutex> lk(cache_mu_);
                    if (cache_generation_.load(std::memory_order_acquire) == compile_gen) {
                        if (has_meta) {
                            smc_meta_[cache_key] = meta;
                        }
                        record_host_pc_block_locked(unit, false);
                        jit_cache_.emplace(cache_key, unit);
                    }
                }
                cached_unit = std::move(unit);
            } else {
                std::shared_lock<std::shared_mutex> lk(cache_mu_);
                compile_gen = cache_generation_.load(std::memory_order_acquire);
                auto t1_it = jit_cache_.find(cache_key);
                if (t1_it == jit_cache_.end()) {
                    continue;
                }
                cached_unit = t1_it->second;
            }

            uint64_t t2_gen = 0;
            if (cfg_.enable_tier2) {
                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                if (!tier2_cache_.contains(cache_key)) {
                    uint32_t& hits = tier1_hits_[cache_key];
                    if (++hits >= cfg_.tier2_promote_threshold) {
                        promote_t2 = true;
                        t2_gen = cache_generation_.load(std::memory_order_acquire);
                    }
                }
            }

            if (promote_t2) {
                const core::ElisionConfig ecfg = make_elision_config(entry_rip, is_wow64_32);
                if (jit_arena_.used() + 131072u <= jit_arena_.capacity()) {
                    core::Tier2CodeArtifact art{};
                    if (tier2_.compile_region_relocatable(entry_rip, 0, 0, mem, ecfg, art, 512, mode)) {
                        void* code = jit_arena_.publish_code(art.words.data(), art.words.size());
                        if (code != nullptr) {
                            core::CompiledUnit t2_unit{};
                            t2_unit.entry_code = code;
                            t2_unit.start_rip = entry_rip;
                            t2_unit.end_rip = art.guest_end_offset;
                            t2_unit.code_bytes = art.words.size() * sizeof(uint32_t);
                            t2_unit.stats = art.stats;
                            t2_unit.pc_map = std::move(art.pc_map);

                            CachedSmcMeta meta2{};
                            bool has_meta2 = false;
                            if (cfg_.enable_smc_guard && t2_unit.end_rip > t2_unit.start_rip) {
                                const uint64_t guest_host_va =
                                    is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(t2_unit.start_rip))
                                                : t2_unit.start_rip;
                                meta2.guest_bytes = static_cast<size_t>(t2_unit.end_rip - t2_unit.start_rip);
                                meta2.code_hash = core::SmcGuard::fnv1a_64(
                                    reinterpret_cast<const uint8_t*>(guest_host_va), meta2.guest_bytes);
                                meta2.epoch = core::SmcGuard::track_and_protect_range(
                                    guest_host_va, meta2.guest_bytes, meta2.hash_mode);
                                has_meta2 = true;
                            }

                            core::CompiledUnit exec_t2 = t2_unit;
                            {
                                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                                if (cache_generation_.load(std::memory_order_acquire) == t2_gen) {
                                    if (has_meta2) {
                                        smc_meta_[cache_key] = meta2;
                                    }
                                    record_host_pc_block_locked(t2_unit, true);
                                    tier2_cache_[cache_key] = std::move(t2_unit);
                                }
                            }
                            stats_.tier2_entries.fetch_add(1u, std::memory_order_relaxed);
                            state.exit_reason = core::ExitReason::None;
                            seh_redirected = execute_unit_with_seh(state, exec_t2, true);
                            executed = true;
                        }
                    }
                }
            }

            if (!executed) {
                stats_.tier1_entries.fetch_add(1u, std::memory_order_relaxed);
                state.exit_reason = core::ExitReason::None;
                seh_redirected = execute_unit_with_seh(state, cached_unit, false);
                executed = true;
            }
            (void)epoch_guard;
        }

        jit_arena_.reclaim_quiescent();
        if (seh_redirected) continue;
        const int rc = handle_jit_exit();
        if (rc == 0) return true;
        if (rc < 0) return false;
    }

    stats_.kuser_sigsegv_fallbacks.store(
        g_kuser_sigsegv_count.load(std::memory_order_relaxed), std::memory_order_release);
    return true;
}

bool WineRuntime::run_simulation(CHPE_V2_CPU_AREA_INFO* area, uint64_t stop_rip) {
    if (area == nullptr || area->ContextAmd64 == nullptr) {
        return false;
    }
    stats_.simulations.fetch_add(1u, std::memory_order_relaxed);
    core::CPUState state{};
    arm64ec_context_to_cpu_state(*area->ContextAmd64, state);
    area->InSimulation = 1;
    const bool ok = execute_loop(state, stop_rip, false);
    cpu_state_to_arm64ec_context(state, *area->ContextAmd64);
    area->InSimulation = 0;
    return ok;
}

bool WineRuntime::call_x64(CHPE_V2_CPU_AREA_INFO* area, uint64_t target_rip,
                           ARM64EC_NT_CONTEXT* ctx) {
    if (ctx == nullptr) {
        return false;
    }
    core::CPUState state{};
    arm64ec_context_to_cpu_state(*ctx, state);
    state.rip = target_rip;
    if (state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] >= 8ULL) {
        state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] -= 8ULL;
        const uint64_t ret_sentinel = kStopSentinelRip;
        std::memcpy(
            reinterpret_cast<void*>(state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)]),
            &ret_sentinel,
            sizeof(ret_sentinel));
    }
    if (area != nullptr) {
        area->InSimulation = 1;
    }
    const bool ok = execute_loop(state, kStopSentinelRip, false);
    if (area != nullptr) {
        area->InSimulation = 0;
    }
    cpu_state_to_arm64ec_context(state, *ctx);
    return ok;
}

bool WineRuntime::run_wow64_x86_32(
    I386_WOW64_CONTEXT& ctx,
    uint32_t stop_eip,
    uint32_t bop_eip,
    ::OpenRosettaWow64RunArgs* run_args,
    Wow64ThunkCallback thunk_cb) {
    if (g32_base_ == 0 && !reserve_g32_window()) {
        if (run_args != nullptr) {
            run_args->exit_status = OPENROSETTA_WOW64_EXIT_ERROR;
        }
        return false;
    }
    if (getenv("OPENROSETTA_G32_BASE") == nullptr) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(g32_base_));
        setenv("OPENROSETTA_G32_BASE", buf, 1);
    }

    stats_.simulations.fetch_add(1u, std::memory_order_relaxed);
    core::CPUState state{};
    i386_context_to_cpu_state(ctx, g32_base_, state);

    Wow64ThunkCallback prev_thunk = std::move(wow64_thunk_cb_);
    const uint32_t prev_bop = wow64_bop_eip_;
    wow64_thunk_cb_ = std::move(thunk_cb);
    wow64_bop_eip_ = bop_eip;

    const bool ok = execute_loop(state, static_cast<uint64_t>(stop_eip), true, nullptr);
    if (!ok) {
        const uint64_t host_va = widen_g32_ptr(static_cast<uint32_t>(state.rip));
        const auto* b = (state.rip >= 0x10000ULL && host_va >= g32_base_)
                            ? reinterpret_cast<const uint8_t*>(host_va)
                            : nullptr;
        std::fprintf(stderr,
            "openrosetta_wine: wow64 abort exit_reason=%d eip=0x%llx bytes=%02x %02x %02x %02x %02x %02x\n",
            static_cast<int>(state.exit_reason),
            static_cast<unsigned long long>(state.rip),
            b ? b[0] : 0, b ? b[1] : 0, b ? b[2] : 0,
            b ? b[3] : 0, b ? b[4] : 0, b ? b[5] : 0);
    }

    wow64_thunk_cb_ = std::move(prev_thunk);
    wow64_bop_eip_ = prev_bop;

    cpu_state_to_i386_context(state, ctx);
    if (run_args != nullptr) {
        run_args->g32_base = g32_base_;
        if (!ok) {
            run_args->exit_status = OPENROSETTA_WOW64_EXIT_ERROR;
        } else if (state.exit_reason == core::ExitReason::Syscall ||
                   (bop_eip != 0u && static_cast<uint32_t>(state.rip) == bop_eip)) {
            run_args->exit_status = OPENROSETTA_WOW64_EXIT_SYSCALL;
            run_args->syscall_num = static_cast<uint32_t>(
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)]);
            run_args->syscall_args_ptr = static_cast<uint32_t>(
                state.gpr[static_cast<uint8_t>(core::X86Reg::RDX)]);
        } else {
            run_args->exit_status = OPENROSETTA_WOW64_EXIT_DONE;
        }
    }
    return ok;
}

static bool finish_bounce_session(WineBounceSession* sess, OpenRosettaWineExitArgs* args, bool ok) {
    if (!ok) {
        const auto* b = (sess->state.rip >= 0x10000ULL)
                            ? reinterpret_cast<const uint8_t*>(sess->state.rip)
                            : nullptr;
        std::fprintf(stderr,
            "openrosetta_wine: aborted exit_reason=%d rip=0x%llx bytes=%02x %02x %02x %02x %02x %02x\n",
            static_cast<int>(sess->state.exit_reason),
            static_cast<unsigned long long>(sess->state.rip),
            b ? b[0] : 0, b ? b[1] : 0, b ? b[2] : 0,
            b ? b[3] : 0, b ? b[4] : 0, b ? b[5] : 0);
    }
    if (args->area != nullptr) {
        if (args->area->ContextAmd64 != nullptr) {
            cpu_state_to_arm64ec_context(sess->state, *args->area->ContextAmd64);
        }
        args->area->InSimulation = 0;
    }
    args->out_rax = sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
    args->status = ok ? OPENROSETTA_WINE_EXIT_DONE : OPENROSETTA_WINE_EXIT_ERROR;
    args->session = nullptr;
    delete sess;
    return ok;
}

bool WineRuntime::start_exit_bounce(CHPE_V2_CPU_AREA_INFO* area, bool is_begin_sim,
                                    void* exit_args) {
    auto* args = static_cast<OpenRosettaWineExitArgs*>(exit_args);
    if (args == nullptr) {
        return false;
    }
    if (args->ec_bitmap != nullptr) {
        set_ec_bitmap(args->ec_bitmap);
    }
    if (kuser_external_ == 0) {
        refresh_kuser_shared_data();
    }

    auto* sess = new WineBounceSession();
    sess->is_begin_sim = is_begin_sim;
    args->status = OPENROSETTA_WINE_EXIT_DONE;
    args->session = sess;

    if (is_begin_sim) {
        if (area == nullptr || area->ContextAmd64 == nullptr) {
            args->status = OPENROSETTA_WINE_EXIT_ERROR;
            args->session = nullptr;
            delete sess;
            return false;
        }
        stats_.simulations.fetch_add(1u, std::memory_order_relaxed);
        arm64ec_context_to_cpu_state(*area->ContextAmd64, sess->state);
        sess->state.gs_base = args->teb;
        sess->stop_rip = 0ULL;
        area->InSimulation = 1;
    } else {
        ARM64EC_NT_CONTEXT local_ctx{};
        if (area != nullptr && area->ContextAmd64 != nullptr) {
            local_ctx = *area->ContextAmd64;
        }
        if (args->int_regs != nullptr) {
            local_ctx.X0 = args->int_regs[0];
            local_ctx.X1 = args->int_regs[1];
            local_ctx.X2 = args->int_regs[2];
            local_ctx.X3 = args->int_regs[3];
            local_ctx.X4 = args->int_regs[4];
            local_ctx.X5 = args->int_regs[5];
            local_ctx.Sp = args->int_regs[6];
            local_ctx.Fp = args->int_regs[7];
        }
        arm64ec_context_to_cpu_state(local_ctx, sess->state);
        sess->state.gs_base = args->teb;
        sess->state.rip = args->target_rip;
        sess->stop_rip = kStopSentinelRip;
        const uint64_t cur_rsp = sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)];
        if (cur_rsp >= 0x10000ULL) {
            sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = cur_rsp - 8ULL;
            const uint64_t ret_sentinel = kStopSentinelRip;
            std::memcpy(reinterpret_cast<void*>(cur_rsp - 8ULL), &ret_sentinel,
                        sizeof(ret_sentinel));
        }
        if (area != nullptr) {
            area->InSimulation = 1;
        }
    }

    const bool ok = execute_loop(sess->state, sess->stop_rip, false, args);
    if (args->status == OPENROSETTA_WINE_EXIT_CALL_EC) {
        return true;
    }
    return finish_bounce_session(sess, args, ok);
}

bool WineRuntime::resume_exit_bounce(void* exit_args) {
    auto* args = static_cast<OpenRosettaWineExitArgs*>(exit_args);
    if (args == nullptr) {
        return false;
    }
    if (args->ec_bitmap != nullptr) {
        set_ec_bitmap(args->ec_bitmap);
    }
    auto* sess = static_cast<WineBounceSession*>(args->session);
    if (sess == nullptr) {
        args->status = OPENROSETTA_WINE_EXIT_ERROR;
        return false;
    }

    const uint64_t rsp = sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)];
    if (rsp < 0x10000ULL) {
        return finish_bounce_session(sess, args, false);
    }
    sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = args->ec_ret_rax;
    std::memcpy(sess->state.ymm[0], args->ec_ret_xmm0, 16);
    sess->state.rip = *reinterpret_cast<const uint64_t*>(rsp);
    sess->state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = rsp + 8ULL;
    args->status = OPENROSETTA_WINE_EXIT_DONE;

    const bool ok = execute_loop(sess->state, sess->stop_rip, false, args);
    if (args->status == OPENROSETTA_WINE_EXIT_CALL_EC) {
        return true;
    }
    return finish_bounce_session(sess, args, ok);
}

void WineRuntime::invalidate_range(uint64_t addr, size_t size) {
    if (size == 0) {
        return;
    }
    const uint64_t end = addr + size;
    std::unique_lock<std::shared_mutex> lk(cache_mu_);
    for (auto it = jit_cache_.begin(); it != jit_cache_.end();) {
        if (it->second.end_rip > addr && it->second.start_rip < end) {
            it = jit_cache_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = tier2_cache_.begin(); it != tier2_cache_.end();) {
        if (it->second.end_rip > addr && it->second.start_rip < end) {
            it = tier2_cache_.erase(it);
        } else {
            ++it;
        }
    }
}

void WineRuntime::flush_all_caches() {
    std::unique_lock<std::shared_mutex> lk(cache_mu_);
    jit_cache_.clear();
    tier2_cache_.clear();
    tier1_hits_.clear();
    smc_meta_.clear();
    host_pc_index_.clear();
    (void)jit_arena_.retire_and_reset();
    cache_generation_.fetch_add(1u, std::memory_order_acq_rel);
}

bool WineRuntime::is_processor_feature_present(uint32_t feature) {
    switch (feature) {
        case kPfCompareExchangeDouble:
        case kPfMmx:
        case kPfXmmi:
        case kPfRdtsc:
        case kPfXmmi64:
        case kPfNxEnabled:
        case kPfSse3:
        case kPfCompareExchange128:
        case kPfFastFail:
        case kPfRdtscp:
        case kPfSse3Supplemental:
        case kPfSse41:
        case kPfSse42:
            return true;
        default:
            return false;
    }
}

}  // namespace openrosetta::wine

extern "C" {

using openrosetta::wine::WineConfig;
using openrosetta::wine::WineRuntime;
using openrosetta::wine::ARM64EC_NT_CONTEXT;
using openrosetta::wine::CHPE_V2_CPU_AREA_INFO;

WineRuntime* openrosetta_wine_global_runtime(void) {
    static std::mutex g_rt_mu;
    std::lock_guard<std::mutex> lk(g_rt_mu);
    if (openrosetta::wine::g_global_runtime == nullptr) {
        WineConfig cfg{};
        openrosetta::wine::g_global_runtime = new WineRuntime(cfg);
    }
    return openrosetta::wine::g_global_runtime;
}

int32_t openrosetta_wine_process_init(const OpenRosettaWineInitArgs* args) {
    WineRuntime* rt = openrosetta_wine_global_runtime();
    if (args != nullptr && args->ec_bitmap != nullptr) {
        rt->set_ec_bitmap(args->ec_bitmap);
    }
    if (args != nullptr && args->kuser_host_addr != 0) {
        rt->set_external_kuser_page(args->kuser_host_addr);
    } else {
        rt->refresh_kuser_shared_data();
    }
    return 0;
}

int32_t openrosetta_wine_thread_init(void) {
    WineRuntime* rt = openrosetta_wine_global_runtime();
    rt->refresh_kuser_shared_data();
    return 0;
}

int32_t openrosetta_wine_begin_simulation(CHPE_V2_CPU_AREA_INFO* area, uint64_t stop_rip) {
    WineRuntime* rt = openrosetta_wine_global_runtime();
    return rt->run_simulation(area, stop_rip) ? 0 : -1;
}

int32_t openrosetta_wine_exit_to_x64(OpenRosettaWineExitArgs* args) {
    if (args == nullptr) {
        return -1;
    }
    WineRuntime* rt = openrosetta_wine_global_runtime();
    ARM64EC_NT_CONTEXT local_ctx{};
    if (args->area != nullptr && args->area->ContextAmd64 != nullptr) {
        local_ctx = *args->area->ContextAmd64;
    }
    if (args->int_regs != nullptr) {
        local_ctx.X0 = args->int_regs[0];
        local_ctx.X1 = args->int_regs[1];
        local_ctx.X2 = args->int_regs[2];
        local_ctx.X3 = args->int_regs[3];
        local_ctx.X4 = args->int_regs[4];
        local_ctx.X5 = args->int_regs[5];
        local_ctx.Sp = args->int_regs[6];
        local_ctx.Fp = args->int_regs[7];
    }
    if (!rt->call_x64(args->area, args->target_rip, &local_ctx)) {
        return -1;
    }
    args->out_rax = local_ctx.X8;
    if (args->area != nullptr && args->area->ContextAmd64 != nullptr) {
        *args->area->ContextAmd64 = local_ctx;
    }
    return 0;
}

void openrosetta_wine_notify_memory_dirty(uint64_t addr, uint64_t size) {
    openrosetta_wine_global_runtime()->invalidate_range(addr, static_cast<size_t>(size));
}

void openrosetta_wine_reset_to_consistent_state(OpenRosettaWineSehArgs* args) {
    if (args == nullptr) return;
    openrosetta_wine_global_runtime()->reset_to_consistent_state(
        args->rec, args->amd64_ctx, args->arm_ctx, args->teb);
}

int32_t openrosetta_wine_process_exceptions(OpenRosettaWineSehArgs* args) {
    if (args == nullptr) return 0;
    const bool cont = openrosetta_wine_global_runtime()->process_exceptions(
        args->area, args->rec, args->amd64_ctx, args->arm_ctx, args->teb);
    args->out_continue = cont ? 1u : 0u;
    return args->out_continue ? 1 : 0;
}

uint8_t openrosetta_wine_is_processor_feature_present(uint32_t feature) {
    return WineRuntime::is_processor_feature_present(feature) ? 1u : 0u;
}

int32_t openrosetta_wine_wow64_init(OpenRosettaWow64RunArgs* args) {
    WineRuntime* rt = openrosetta_wine_global_runtime();
    if (!rt->reserve_g32_window()) {
        return -1;
    }
    const uint64_t g32 = rt->g32_base();
    if (getenv("OPENROSETTA_G32_BASE") == nullptr) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(g32));
        setenv("OPENROSETTA_G32_BASE", buf, 1);
    }
    if (args != nullptr) {
        args->g32_base = g32;
        if (args->bop_eip == 0u) {
            args->bop_eip = 0x7FFE1000u;
        }
    }
    return 0;
}

int32_t openrosetta_wine_wow64_simulate(OpenRosettaWow64RunArgs* args) {
    if (args == nullptr || args->ctx == nullptr) {
        return -1;
    }
    WineRuntime* rt = openrosetta_wine_global_runtime();
    return rt->run_wow64_x86_32(*args->ctx, args->stop_eip, args->bop_eip, args) ? 0 : -1;
}

uint64_t openrosetta_wine_wow64_get_g32_base(void) {
    WineRuntime* rt = openrosetta_wine_global_runtime();
    if (rt->g32_base() == 0) {
        (void)rt->reserve_g32_window();
    }
    return rt->g32_base();
}

namespace {

int32_t unix_op_init(void* args) {
    return openrosetta_wine_process_init(static_cast<const OpenRosettaWineInitArgs*>(args));
}

int32_t unix_op_thread_init(void* /*args*/) {
    return openrosetta_wine_thread_init();
}

int32_t unix_op_begin_simulation(void* args) {
    auto* exit_args = static_cast<OpenRosettaWineExitArgs*>(args);
    if (exit_args == nullptr) {
        return -1;
    }
    WineRuntime* rt = openrosetta_wine_global_runtime();
    return rt->start_exit_bounce(exit_args->area, true, exit_args) ? 0 : -1;
}

int32_t unix_op_exit_to_x64(void* args) {
    auto* exit_args = static_cast<OpenRosettaWineExitArgs*>(args);
    if (exit_args == nullptr) {
        return -1;
    }
    WineRuntime* rt = openrosetta_wine_global_runtime();
    return rt->start_exit_bounce(exit_args->area, false, exit_args) ? 0 : -1;
}

int32_t unix_op_resume_x64(void* args) {
    auto* exit_args = static_cast<OpenRosettaWineExitArgs*>(args);
    if (exit_args == nullptr) {
        return -1;
    }
    WineRuntime* rt = openrosetta_wine_global_runtime();
    return rt->resume_exit_bounce(exit_args) ? 0 : -1;
}

int32_t unix_op_notify_dirty(void* args) {
    auto* d = static_cast<OpenRosettaWineDirtyArgs*>(args);
    if (d != nullptr) {
        openrosetta_wine_notify_memory_dirty(d->addr, d->size);
    }
    return 0;
}

int32_t unix_op_flush_all(void* /*args*/) {
    openrosetta_wine_global_runtime()->flush_all_caches();
    return 0;
}

int32_t unix_op_feature_present(void* args) {
    uint32_t feat = args ? *static_cast<const uint32_t*>(args) : 0u;
    return static_cast<int32_t>(openrosetta_wine_is_processor_feature_present(feat));
}

int32_t unix_op_reset_to_consistent_state(void* args) {
    openrosetta_wine_reset_to_consistent_state(static_cast<OpenRosettaWineSehArgs*>(args));
    return 0;
}

int32_t unix_op_process_exceptions(void* args) {
    return openrosetta_wine_process_exceptions(static_cast<OpenRosettaWineSehArgs*>(args));
}

int32_t unix_op_wow64_init(void* args) {
    return openrosetta_wine_wow64_init(static_cast<OpenRosettaWow64RunArgs*>(args));
}

int32_t unix_op_wow64_simulate(void* args) {
    return openrosetta_wine_wow64_simulate(static_cast<OpenRosettaWow64RunArgs*>(args));
}

}  // namespace

using WineUnixLibEntry = int32_t (*)(void*);

__attribute__((visibility("default")))
extern const WineUnixLibEntry __wine_unix_call_funcs[] = {
    &unix_op_init,
    &unix_op_thread_init,
    &unix_op_begin_simulation,
    &unix_op_exit_to_x64,
    &unix_op_notify_dirty,
    &unix_op_flush_all,
    &unix_op_feature_present,
    &unix_op_resume_x64,
    &unix_op_reset_to_consistent_state,
    &unix_op_process_exceptions,
};

__attribute__((visibility("default")))
extern const WineUnixLibEntry __wine_unix_call_wow64_funcs[] = {
    &unix_op_wow64_init,
    &unix_op_thread_init,
    &unix_op_wow64_simulate,
    &unix_op_exit_to_x64,
    &unix_op_notify_dirty,
    &unix_op_flush_all,
    &unix_op_feature_present,
    &unix_op_resume_x64,
    &unix_op_reset_to_consistent_state,
    &unix_op_process_exceptions,
};

}  // extern "C"
