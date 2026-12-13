// Spec: ADR-003 (Dual-Tier + Relocatable .oroa AOT Execution) & ADR-006 (Personality A macOS Runtime)

#include "openrosetta/macos/runtime.hpp"

#include "openrosetta/core/tier0_interpreter.hpp"

#include <algorithm>
#include <cstring>
#include <time.h>

namespace openrosetta::macos {
namespace {

constexpr size_t kGuestStackBytes = 2u * 1024u * 1024u;
constexpr uint64_t kSentinelStopRip = 0xDEAD0000DEAD0000ULL;

uint64_t align_down_16(uint64_t v) {
    return v & ~uint64_t{15ULL};
}

uint64_t now_us() {
    struct timespec ts{};
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
}

enum class JitExitStatus {
    Continue,
    CleanExit,
    Failed,
};

}  // namespace

MacOSRuntime::MacOSRuntime(RuntimeConfig cfg)
    : cfg_(std::move(cfg)),
      jit_arena_(cfg_.jit_arena_bytes),
      reverse_arena_(512u * 1024u),
      tier1_(jit_arena_),
      tier2_(jit_arena_),
      abi_(reverse_arena_, [this](uint64_t guest_rip, core::CPUState& st) {
          this->call_guest(guest_rip, st);
      }),
      guest_stack_(kGuestStackBytes, 0) {
    syscalls_.set_on_concurrency_callback([this]() { this->promote_to_strict_tso(); });
    abi_.set_on_concurrency_callback([this]() { this->promote_to_strict_tso(); });
}

MacOSRuntime::~MacOSRuntime() {
    remove_commpage_sigsegv_guard();
}

bool MacOSRuntime::effective_strict_tso() const {
    if (!cfg_.enable_tso || cfg_.tso_mode == TsoMode::Off) return false;
    if (cfg_.tso_mode == TsoMode::Strict) return true;
    return strict_tso_promoted_.load(std::memory_order_acquire);
}

void MacOSRuntime::promote_to_strict_tso() {
    if (cfg_.tso_mode == TsoMode::Auto && cfg_.enable_tso &&
        !strict_tso_promoted_.exchange(true, std::memory_order_seq_cst)) {
        jit_cache_.clear();
        tier2_cache_.clear();
        tier1_hits_.clear();
        ++stats_.strict_tso_promotions;
    }
}

core::ElisionConfig MacOSRuntime::make_elision_config(uint64_t rip) const {
    core::ElisionConfig ecfg{};
    ecfg.enable_tso = effective_strict_tso();
    ecfg.elide_local_stack = true;
    ecfg.elide_const_ro = true;
    ecfg.rewrite_special_pages = true;

    for (const auto& img : program_.images) {
        if (rip >= img.text_low && rip < img.text_high) {
            ecfg.ro_low = img.ro_low;
            ecfg.ro_high = img.ro_high;
            break;
        }
    }
    return ecfg;
}

bool MacOSRuntime::load_executable(const std::string& path, LoadError& out_err, std::string& out_msg) {
    jit_cache_.clear();
    tier2_cache_.clear();
    tier1_hits_.clear();
    tier0_fallback_rips_.clear();
    if (!MachOLoader::load(
            path,
            [this](std::string_view name, bool is_weak) { return abi_.resolve_symbol(name, is_weak); },
            program_,
            out_err,
            out_msg)) {
        return false;
    }
    abi_.set_program_context(&program_, path);
    if (!cfg_.tier0_only) {
        install_commpage_sigsegv_guard(syscalls_.host_commpage_addr());
    }

    if (!cfg_.tier0_only && cfg_.enable_tier2 && !cfg_.aot_cache_path.empty() && !program_.images.empty()) {
        const auto& img0 = program_.images[0];
        const uint64_t img_base = reinterpret_cast<uint64_t>(img0.mapped_base);
        const uint64_t img_end = img_base + img0.mapped_size;
        const core::AotHash128 bin_hash = core::AotCache::compute_binary_hash(img0.file_bytes);

        const bool use_strict_tso = effective_strict_tso();
        const uint64_t t0 = now_us();
        core::AotLoadStats load_stats{};
        bool loaded = core::AotCache::load_into_arena(
            cfg_.aot_cache_path,
            bin_hash,
            use_strict_tso,
            img_base,
            jit_arena_,
            tier2_cache_,
            &load_stats);
        const uint64_t t1 = now_us();

        if (!loaded && cfg_.aot_build_if_missing) {
            std::vector<uint64_t> offsets;
            offsets.reserve(img0.function_starts.size() + img0.init_funcs.size() + 2u);
            if (img0.entry_rip >= img_base && img0.entry_rip < img_end) {
                offsets.push_back(img0.entry_rip - img_base);
            }
            for (uint64_t fn_va : img0.init_funcs) {
                if (fn_va >= img_base && fn_va < img_end) {
                    offsets.push_back(fn_va - img_base);
                }
            }
            for (uint64_t fn_va : img0.function_starts) {
                if (fn_va >= img_base && fn_va < img_end) {
                    offsets.push_back(fn_va - img_base);
                }
            }
            core::DirectHostMemoryView host_mem;
            core::ElisionConfig ecfg = make_elision_config(img0.text_low);
            const uint64_t tb0 = now_us();
            core::AotBuildStats bstats{};
            if (core::AotCache::build_and_save(
                    cfg_.aot_cache_path,
                    bin_hash,
                    img_base,
                    img_end,
                    offsets,
                    host_mem,
                    ecfg,
                    &bstats)) {
                const uint64_t tb1 = now_us();
                stats_.aot_build_us = tb1 - tb0;
                const uint64_t tl0 = now_us();
                loaded = core::AotCache::load_into_arena(
                    cfg_.aot_cache_path,
                    bin_hash,
                    use_strict_tso,
                    img_base,
                    jit_arena_,
                    tier2_cache_,
                    &load_stats);
                const uint64_t tl1 = now_us();
                stats_.aot_load_us = tl1 - tl0;
            }
        } else if (loaded) {
            stats_.aot_load_us = t1 - t0;
        }
        if (loaded) {
            stats_.aot_units_loaded = load_stats.units_loaded;
        }
    }
    return true;
}

bool MacOSRuntime::execute_loop(core::CPUState& state, uint64_t stop_rip) {
    core::DirectHostMemoryView host_mem;

    auto handle_jit_exit = [&]() -> JitExitStatus {
        if (state.exit_reason == core::ExitReason::Syscall) {
            ++stats_.syscalls;
            return syscalls_.dispatch(state) ? JitExitStatus::Continue : JitExitStatus::CleanExit;
        }
        if (state.exit_reason == core::ExitReason::Unimplemented) {
            tier0_fallback_rips_.insert(state.rip);
            ++stats_.tier0_steps;
            const core::ExitReason er = core::Tier0Interpreter::step(state, host_mem);
            if (er == core::ExitReason::Syscall) {
                ++stats_.syscalls;
                return syscalls_.dispatch(state) ? JitExitStatus::Continue : JitExitStatus::CleanExit;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                return JitExitStatus::Continue;
            }
            return JitExitStatus::Failed;
        }
        if (state.exit_reason == core::ExitReason::None ||
            state.exit_reason == core::ExitReason::Returned) {
            return JitExitStatus::Continue;
        }
        return JitExitStatus::Failed;
    };

    while (state.rip != stop_rip) {
        if (AbiBridge::is_thunk_va(state.rip)) {
            ++stats_.thunks;
            if (!abi_.dispatch_thunk(state.rip, state)) {
                return false;
            }
            continue;
        }

        if (cfg_.tier0_only || tier0_fallback_rips_.contains(state.rip)) {
            ++stats_.tier0_steps;
            const core::ExitReason er = core::Tier0Interpreter::step(state, host_mem);
            if (er == core::ExitReason::Syscall) {
                ++stats_.syscalls;
                if (!syscalls_.dispatch(state)) return true;
                continue;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                if (state.rip == stop_rip) return true;
                continue;
            }
            return false;
        }

        // 1. Check Tier-2 AOT / promoted cache first
        if (cfg_.enable_tier2) {
            auto t2_it = tier2_cache_.find(state.rip);
            if (t2_it != tier2_cache_.end()) {
                ++stats_.tier2_entries;
                state.exit_reason = core::ExitReason::None;
                core::Tier2Compiler::execute(state, t2_it->second);
                const JitExitStatus st = handle_jit_exit();
                if (st == JitExitStatus::CleanExit) return true;
                if (st == JitExitStatus::Failed) return false;
                continue;
            }
        }

        // 2. Tier-1 compilation + hot promotion to Tier-2
        const uint64_t entry_rip = state.rip;
        auto it = jit_cache_.find(entry_rip);
        if (it == jit_cache_.end()) {
            core::ElisionConfig ecfg = make_elision_config(entry_rip);
            if (jit_arena_.used() + 65536u > jit_arena_.capacity()) {
                jit_arena_.reset();
                jit_cache_.clear();
                tier2_cache_.clear();
                tier1_hits_.clear();
            }

            core::CompiledUnit unit{};
            if (!tier1_.compile_region(entry_rip, host_mem, ecfg, unit, 128)) {
                tier0_fallback_rips_.insert(entry_rip);
                continue;
            }
            ++stats_.blocks_compiled;
            stats_.mem_ops_elided_stack += unit.stats.mem_ops_elided_stack;
            stats_.mem_ops_elided_const += unit.stats.mem_ops_elided_const;
            stats_.dead_flags_eliminated += unit.stats.dead_flags_eliminated;
            it = jit_cache_.emplace(entry_rip, unit).first;
        }

        if (cfg_.enable_tier2 && !tier2_cache_.contains(entry_rip)) {
            uint32_t& hits = tier1_hits_[entry_rip];
            if (++hits >= cfg_.tier2_promote_threshold) {
                core::ElisionConfig ecfg = make_elision_config(entry_rip);
                if (jit_arena_.used() + 131072u <= jit_arena_.capacity()) {
                    core::Tier2CodeArtifact art{};
                    if (tier2_.compile_region_relocatable(entry_rip, 0, 0, host_mem, ecfg, art, 512)) {
                        void* code = jit_arena_.publish_code(art.words.data(), art.words.size());
                        if (code != nullptr) {
                            core::CompiledUnit t2_unit{};
                            t2_unit.entry_code = code;
                            t2_unit.start_rip = entry_rip;
                            t2_unit.end_rip = art.guest_end_offset;
                            t2_unit.code_bytes = art.words.size() * sizeof(uint32_t);
                            t2_unit.stats = art.stats;
                            ++stats_.tier2_blocks_compiled;
                            stats_.mem_ops_elided_stack += t2_unit.stats.mem_ops_elided_stack;
                            stats_.mem_ops_elided_const += t2_unit.stats.mem_ops_elided_const;
                            stats_.dead_flags_eliminated += t2_unit.stats.dead_flags_eliminated;
                            auto emplaced = tier2_cache_.emplace(entry_rip, t2_unit).first;
                            for (uint64_t alias_rip : art.extra_entry_offsets) {
                                core::CompiledUnit alias_unit = t2_unit;
                                alias_unit.start_rip = alias_rip;
                                tier2_cache_.emplace(alias_rip, alias_unit);
                            }
                            ++stats_.tier2_entries;
                            state.exit_reason = core::ExitReason::None;
                            core::Tier2Compiler::execute(state, emplaced->second);
                            const JitExitStatus st = handle_jit_exit();
                            if (st == JitExitStatus::CleanExit) return true;
                            if (st == JitExitStatus::Failed) return false;
                            continue;
                        }
                    }
                }
            }
        }

        ++stats_.tier1_entries;
        state.exit_reason = core::ExitReason::None;
        core::Tier1Compiler::execute(state, it->second);

        const JitExitStatus st = handle_jit_exit();
        if (st == JitExitStatus::CleanExit) return true;
        if (st == JitExitStatus::Failed) return false;
    }
    return true;
}

void MacOSRuntime::call_guest(uint64_t guest_rip, core::CPUState& state) {
    alignas(16) uint8_t cb_stack[65536]{};
    const uint64_t old_rsp = state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)];
    const uint64_t old_rip = state.rip;
    const uint64_t old_host_cp = state.host_commpage;

    const uint64_t cb_sp = align_down_16(reinterpret_cast<uint64_t>(cb_stack + sizeof(cb_stack) - 256u));
    std::memcpy(reinterpret_cast<void*>(cb_sp), &kSentinelStopRip, 8);
    state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = cb_sp;
    state.rip = guest_rip;
    if (state.host_commpage == 0) state.host_commpage = syscalls_.host_commpage_addr();

    execute_loop(state, kSentinelStopRip);

    state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = old_rsp;
    state.rip = old_rip;
    state.host_commpage = old_host_cp;
}

int MacOSRuntime::run_main(int argc, char** argv, char** envp) {
    if (program_.entry_rip == 0) return 126;

    std::memset(&main_state_, 0, sizeof(main_state_));
    main_state_.rflags = core::rflags::RESERVED1 | core::rflags::IF;
    main_state_.mxcsr = 0x1F80u;
    main_state_.host_commpage = syscalls_.host_commpage_addr();

    uint64_t top = align_down_16(reinterpret_cast<uint64_t>(guest_stack_.data() + guest_stack_.size() - 4096u));

    for (size_t idx = program_.images.size(); idx-- > 0;) {
        for (uint64_t init_fn : program_.images[idx].init_funcs) {
            if (init_fn == 0) continue;
            top -= 16u;
            std::memcpy(reinterpret_cast<void*>(top), &kSentinelStopRip, 8);
            main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = top;
            main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = static_cast<uint64_t>(argc);
            main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = reinterpret_cast<uint64_t>(argv);
            main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDX)] = reinterpret_cast<uint64_t>(envp);
            main_state_.rip = init_fn;
            if (!execute_loop(main_state_, kSentinelStopRip)) return 125;
            top += 16u;
        }
    }

    top = align_down_16(top - 16u);
    std::memcpy(reinterpret_cast<void*>(top), &kSentinelStopRip, 8);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = top;
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = static_cast<uint64_t>(argc);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = reinterpret_cast<uint64_t>(argv);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDX)] = reinterpret_cast<uint64_t>(envp);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RCX)] = 0ULL;
    main_state_.rip = program_.entry_rip;

    if (!execute_loop(main_state_, kSentinelStopRip)) {
        return 125;
    }
    if (main_state_.exit_reason == core::ExitReason::Returned && main_state_.rip != kSentinelStopRip) {
        return static_cast<int>(main_state_.exit_aux & 0xFFu);
    }
    return static_cast<int>(main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] & 0xFFu);
}

}  // namespace openrosetta::macos
