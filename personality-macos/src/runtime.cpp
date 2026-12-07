// Spec: ADR-003 (Dual-Tier Execution Engine) & ADR-006 (Personality A macOS Runtime)

#include "openrosetta/macos/runtime.hpp"

#include "openrosetta/core/tier0_interpreter.hpp"

#include <algorithm>
#include <cstring>

namespace openrosetta::macos {
namespace {

constexpr size_t kGuestStackBytes = 2u * 1024u * 1024u;
constexpr uint64_t kSentinelStopRip = 0xDEAD0000DEAD0000ULL;

uint64_t align_down_16(uint64_t v) {
    return v & ~uint64_t{15ULL};
}

}  // namespace

MacOSRuntime::MacOSRuntime(RuntimeConfig cfg)
    : cfg_(cfg),
      jit_arena_(cfg.jit_arena_bytes),
      reverse_arena_(512u * 1024u),
      tier1_(jit_arena_),
      abi_(reverse_arena_, [this](uint64_t guest_rip, core::CPUState& st) {
          this->call_guest(guest_rip, st);
      }),
      guest_stack_(kGuestStackBytes, 0) {}

MacOSRuntime::~MacOSRuntime() {
    remove_commpage_sigsegv_guard();
}

bool MacOSRuntime::load_executable(const std::string& path, LoadError& out_err, std::string& out_msg) {
    jit_cache_.clear();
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
    return true;
}

bool MacOSRuntime::execute_loop(core::CPUState& state, uint64_t stop_rip) {
    core::DirectHostMemoryView host_mem;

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

        auto it = jit_cache_.find(state.rip);
        if (it == jit_cache_.end()) {
            core::ElisionConfig ecfg{};
            ecfg.enable_tso = cfg_.enable_tso;
            ecfg.elide_local_stack = true;
            ecfg.elide_const_ro = true;
            ecfg.rewrite_special_pages = true;

            for (const auto& img : program_.images) {
                if (state.rip >= img.text_low && state.rip < img.text_high) {
                    ecfg.ro_low = img.ro_low;
                    ecfg.ro_high = img.ro_high;
                    break;
                }
            }

            if (jit_arena_.used() + 65536u > jit_arena_.capacity()) {
                jit_arena_.reset();
                jit_cache_.clear();
            }

            core::CompiledUnit unit{};
            if (!tier1_.compile_region(state.rip, host_mem, ecfg, unit, 128)) {
                tier0_fallback_rips_.insert(state.rip);
                continue;
            }
            ++stats_.blocks_compiled;
            stats_.mem_ops_elided_stack += unit.stats.mem_ops_elided_stack;
            stats_.mem_ops_elided_const += unit.stats.mem_ops_elided_const;
            stats_.dead_flags_eliminated += unit.stats.dead_flags_eliminated;
            it = jit_cache_.emplace(state.rip, unit).first;
        }

        ++stats_.tier1_entries;
        state.exit_reason = core::ExitReason::None;
        core::Tier1Compiler::execute(state, it->second);

        if (state.exit_reason == core::ExitReason::Syscall) {
            ++stats_.syscalls;
            if (!syscalls_.dispatch(state)) return true;
            continue;
        }
        if (state.exit_reason == core::ExitReason::Unimplemented) {
            tier0_fallback_rips_.insert(state.rip);
            ++stats_.tier0_steps;
            const core::ExitReason er = core::Tier0Interpreter::step(state, host_mem);
            if (er == core::ExitReason::Syscall) {
                ++stats_.syscalls;
                if (!syscalls_.dispatch(state)) return true;
                continue;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                continue;
            }
            return false;
        }
        if (state.exit_reason != core::ExitReason::None &&
            state.exit_reason != core::ExitReason::Returned) {
            return false;
        }
    }
    return true;
}

void MacOSRuntime::call_guest(uint64_t guest_rip, core::CPUState& state) {
    // Allocate a clean guest stack slice on top of the host stack so nested callbacks stay re-entrant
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

    // Run loaded image initializers in dependency-first order (dylibs then main executable)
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

    // Call LC_MAIN entry(argc, argv, envp, apple)
    top = align_down_16(top - 16u);
    std::memcpy(reinterpret_cast<void*>(top), &kSentinelStopRip, 8);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = top;
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = static_cast<uint64_t>(argc);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = reinterpret_cast<uint64_t>(argv);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RDX)] = reinterpret_cast<uint64_t>(envp);
    main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RCX)] = 0ULL;  // apple ptr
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
