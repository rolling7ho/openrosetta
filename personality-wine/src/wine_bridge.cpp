// Spec: ADR-001 (G32_BASE, mach_vm_remap zero-copy, KUSER_SHARED_DATA fallback)
// Spec: ADR-003 (Dual-Tier Execution Engine, Static TSO Elision, 16 KiB SMC Guard)
// Spec: ADR-004 (Personality B Native arm64 Wine & xtajit64/xtajit Unix Contract)

#include "openrosetta/wine/wine_bridge.hpp"

#include "openrosetta/core/tier0_interpreter.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/mach_time.h>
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

void kuser_sigsegv_handler(int sig, siginfo_t* si, void* uap) {
    const uint64_t addr = reinterpret_cast<uint64_t>(si ? si->si_addr : nullptr);
    const uint64_t host_kuser = g_kuser_host_page.load(std::memory_order_acquire);
    if (host_kuser != 0 && addr >= kWin32KuserSharedDataVA &&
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
                return;
            }
            if ((base & 0xFFFFFFFFULL) >= kWin32KuserSharedDataVA &&
                (base & 0xFFFFFFFFULL) < kWin32KuserSharedDataVA + sizeof(KUserSharedDataPage) &&
                base == addr) {
                uc->uc_mcontext->__ss.__x[rn] =
                    host_kuser + ((base & 0xFFFFFFFFULL) - kWin32KuserSharedDataVA);
                g_kuser_sigsegv_count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
    }
    if ((g_prev_kuser_segv.sa_flags & SA_SIGINFO) != 0 &&
        g_prev_kuser_segv.sa_sigaction != nullptr) {
        g_prev_kuser_segv.sa_sigaction(sig, si, uap);
    } else if (g_prev_kuser_segv.sa_handler != SIG_DFL &&
               g_prev_kuser_segv.sa_handler != SIG_IGN) {
        g_prev_kuser_segv.sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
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
    // Keep low guard page protected against null-pointer dereferences inside 32-bit WoW64 guests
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
        auto* mirror = reinterpret_cast<KUserSharedDataPage*>(g32_base_ + kWin32KuserSharedDataVA);
        std::memcpy(mirror, kuser_page_, sizeof(KUserSharedDataPage));
        mprotect(reinterpret_cast<void*>(g32_base_ + kWin32KuserSharedDataVA), kHostPageBytes,
                 PROT_READ);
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

bool WineRuntime::is_ec_code(uint64_t rip) const {
    if (ec_resolver_) {
        if (ec_resolver_(rip) != nullptr) {
            return true;
        }
    }
    if (ec_bitmap_ == nullptr) {
        return false;
    }
    // Windows PE EcCodeBitMap uses 4 KiB page granularity (ptr >> 12)
    const uint64_t page = rip >> 12;
    const uint64_t word = ec_bitmap_[page >> 6];
    return ((word >> (page & 63ULL)) & 1ULL) != 0ULL;
}

void* WineRuntime::detect_fast_forward_target(uint64_t rip) const {
    if (rip < 0x10000ULL) {
        return nullptr;
    }
    // Detect ARM64EC fast-forward sequence:
    //   48 8b c4         mov %rsp, %rax
    //   48 89 58 20      mov %rbx, 0x20(%rax)
    //   55               push %rbp
    //   5d               pop %rbp
    //   e9 rel32         jmp <arm64ec_fn>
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
    ++stats_.ec_calls;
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
    // Win64 stack arguments 5+ reside at [RSP + 0x28] immediately after CALL pushes return RIP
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

    auto try_ec_dispatch = [&](uint64_t target_pc) -> int {
        if (exit_bounce != nullptr) {
            if (state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] < 0x10000ULL) {
                exit_bounce->status = OPENROSETTA_WINE_EXIT_ERROR;
                return -1;
            }
            ++stats_.ec_calls;
            populate_ec_bounce_args(target_pc, state, exit_bounce);
            return 0;  // Pause loop and return to PE stack for ARM64EC invocation
        }
        return invoke_native_ec(target_pc, state) ? 1 : -1;
    };

    auto handle_jit_exit = [&]() -> int {
        if (state.exit_reason == core::ExitReason::Syscall) {
            ++stats_.syscalls;
            if (!syscall_cb_) {
                return 0;  // Clean exit when no syscall callback is registered
            }
            return syscall_cb_(state) ? 1 : 0;
        }
        if (state.exit_reason == core::ExitReason::Unimplemented) {
            tier0_fallback_rips_.insert(state.rip);
            ++stats_.tier0_steps;
            const core::ExitReason er = core::Tier0Interpreter::step(state, mem);
            if (er == core::ExitReason::Syscall) {
                ++stats_.syscalls;
                if (!syscall_cb_) return 0;
                return syscall_cb_(state) ? 1 : 0;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                return 1;
            }
            if (exit_bounce != nullptr) {
                const auto* b = reinterpret_cast<const uint8_t*>(state.rip);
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
                ++stats_.fast_forward_hits;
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
        }

        if (cfg_.tier0_only || tier0_fallback_rips_.contains(state.rip)) {
            refresh_kuser_shared_data();
            ++stats_.tier0_steps;
            const core::ExitReason er = core::Tier0Interpreter::step(state, mem);
            if (er == core::ExitReason::Syscall) {
                ++stats_.syscalls;
                if (!syscall_cb_ || !syscall_cb_(state)) {
                    return true;
                }
                continue;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                continue;
            }
            return false;
        }

        const uint64_t entry_rip = state.rip;
        if (cfg_.enable_smc_guard) {
            auto mit = smc_meta_.find(entry_rip);
            if (mit != smc_meta_.end()) {
                const uint64_t guest_host_va = is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(entry_rip))
                                                           : entry_rip;
                if (!core::SmcGuard::is_valid(guest_host_va, mit->second.guest_bytes,
                                              mit->second.epoch, mit->second.code_hash,
                                              mit->second.hash_mode)) {
                    ++stats_.smc_invalidations;
                    jit_cache_.erase(entry_rip);
                    tier2_cache_.erase(entry_rip);
                    tier1_hits_.erase(entry_rip);
                    smc_meta_.erase(mit);
                }
            }
        }

        if (cfg_.enable_tier2) {
            auto t2_it = tier2_cache_.find(entry_rip);
            if (t2_it != tier2_cache_.end()) {
                ++stats_.tier2_entries;
                state.exit_reason = core::ExitReason::None;
                core::Tier2Compiler::execute(state, t2_it->second);
                const int rc = handle_jit_exit();
                if (rc == 0) return true;
                if (rc < 0) return false;
                continue;
            }
        }

        auto it = jit_cache_.find(entry_rip);
        if (it == jit_cache_.end()) {
            const core::ElisionConfig ecfg = make_elision_config(entry_rip, is_wow64_32);
            if (jit_arena_.used() + 65536u > jit_arena_.capacity()) {
                flush_all_caches();
            }
            core::CompiledUnit unit{};
            if (!tier1_.compile_region(entry_rip, mem, ecfg, unit, 128)) {
                tier0_fallback_rips_.insert(entry_rip);
                continue;
            }
            if (cfg_.enable_smc_guard && unit.end_rip > unit.start_rip) {
                const uint64_t guest_host_va =
                    is_wow64_32 ? widen_g32_ptr(static_cast<uint32_t>(unit.start_rip))
                                : unit.start_rip;
                CachedSmcMeta meta{};
                meta.guest_bytes = static_cast<size_t>(unit.end_rip - unit.start_rip);
                meta.code_hash = core::SmcGuard::fnv1a_64(
                    reinterpret_cast<const uint8_t*>(guest_host_va), meta.guest_bytes);
                meta.epoch = core::SmcGuard::track_and_protect(guest_host_va, meta.hash_mode);
                smc_meta_[entry_rip] = meta;
            }
            it = jit_cache_.emplace(entry_rip, unit).first;
        }

        if (cfg_.enable_tier2 && !tier2_cache_.contains(entry_rip)) {
            uint32_t& hits = tier1_hits_[entry_rip];
            if (++hits >= cfg_.tier2_promote_threshold) {
                const core::ElisionConfig ecfg = make_elision_config(entry_rip, is_wow64_32);
                if (jit_arena_.used() + 131072u <= jit_arena_.capacity()) {
                    core::Tier2CodeArtifact art{};
                    if (tier2_.compile_region_relocatable(entry_rip, 0, 0, mem, ecfg, art, 512)) {
                        void* code = jit_arena_.publish_code(art.words.data(), art.words.size());
                        if (code != nullptr) {
                            core::CompiledUnit t2_unit{};
                            t2_unit.entry_code = code;
                            t2_unit.start_rip = entry_rip;
                            t2_unit.end_rip = art.guest_end_offset;
                            t2_unit.code_bytes = art.words.size() * sizeof(uint32_t);
                            t2_unit.stats = art.stats;
                            tier2_cache_[entry_rip] = t2_unit;
                            for (size_t k = 0; k < art.extra_entry_offsets.size(); ++k) {
                                uint64_t alias_rip = art.extra_entry_offsets[k];
                                auto mit = smc_meta_.find(entry_rip);
                                (void)mit;
                                if (alias_rip > entry_rip) {
                                    (void)alias_rip;
                                }
                            }
                            ++stats_.tier2_entries;
                            state.exit_reason = core::ExitReason::None;
                            core::Tier2Compiler::execute(state, t2_unit);
                            const int rc = handle_jit_exit();
                            if (rc == 0) return true;
                            if (rc < 0) return false;
                            continue;
                        }
                    }
                }
            }
        }

        ++stats_.tier1_entries;
        state.exit_reason = core::ExitReason::None;
        core::Tier1Compiler::execute(state, it->second);
        const int rc = handle_jit_exit();
        if (rc == 0) return true;
        if (rc < 0) return false;
    }

    stats_.kuser_sigsegv_fallbacks = g_kuser_sigsegv_count.load(std::memory_order_relaxed);
    return true;
}

bool WineRuntime::run_simulation(CHPE_V2_CPU_AREA_INFO* area, uint64_t stop_rip) {
    if (area == nullptr || area->ContextAmd64 == nullptr) {
        return false;
    }
    ++stats_.simulations;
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
        ++stats_.simulations;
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
    jit_arena_.reset();
    jit_cache_.clear();
    tier2_cache_.clear();
    tier1_hits_.clear();
    smc_meta_.clear();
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

uint8_t openrosetta_wine_is_processor_feature_present(uint32_t feature) {
    return WineRuntime::is_processor_feature_present(feature) ? 1u : 0u;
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
};

__attribute__((visibility("default")))
extern const WineUnixLibEntry __wine_unix_call_wow64_funcs[] = {
    &unix_op_init,
    &unix_op_thread_init,
    &unix_op_begin_simulation,
    &unix_op_exit_to_x64,
    &unix_op_notify_dirty,
    &unix_op_flush_all,
    &unix_op_feature_present,
    &unix_op_resume_x64,
};

}  // extern "C"
