// Spec: ADR-003 (Dual-Tier + Relocatable .oroa AOT Execution, Epoch Reclamation, 16 KiB SMC)
// Spec: ADR-006 (Personality A macOS Runtime + Multi-Threaded pthread/TLV Isolation)

#include "openrosetta/macos/runtime.hpp"

#include "openrosetta/core/tier0_interpreter.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <sys/mman.h>
#include <time.h>

namespace openrosetta::macos {
namespace {

constexpr size_t kGuestStackBytes = 2u * 1024u * 1024u;
constexpr size_t kWorkerStackBytes = 1024u * 1024u;
constexpr size_t kHostPageBytes = 16384u;
constexpr size_t kThreadGsBytes = 4096u;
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

uint8_t* alloc_thread_gs_page() {
    void* p = mmap(nullptr, kThreadGsBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return nullptr;
    auto* bytes = static_cast<uint8_t*>(p);
    std::memset(bytes, 0, kThreadGsBytes);
    const uint64_t self_addr = reinterpret_cast<uint64_t>(bytes);
    std::memcpy(bytes, &self_addr, sizeof(self_addr));
    return bytes;
}

void free_thread_gs_page(uint8_t* gs) {
    if (gs != nullptr) {
        munmap(gs, kThreadGsBytes);
    }
}

enum class JitExitStatus {
    Continue,
    CleanExit,
    Failed,
};

struct BsdthreadLaunchCtx {
    MacOSRuntime* rt = nullptr;
    uint64_t func = 0;
    uint64_t arg = 0;
    uint64_t stack = 0;
    uint64_t gs = 0;
};

void* bsdthread_trampoline(void* raw) {
    auto* ctx = static_cast<BsdthreadLaunchCtx*>(raw);
    MacOSRuntime* rt = ctx->rt;
    const uint64_t func = ctx->func;
    const uint64_t arg = ctx->arg;
    const uint64_t stack = ctx->stack;
    const uint64_t gs = ctx->gs;
    delete ctx;
    if (rt == nullptr) return nullptr;
    return reinterpret_cast<void*>(rt->run_guest_thread(func, arg, stack, gs));
}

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
    if (!cfg_.tier0_only && cfg_.enable_smc_guard) {
        core::SmcGuard::install();
    }
    syscalls_.set_on_concurrency_callback([this]() { this->promote_to_strict_tso(); });
    abi_.set_on_concurrency_callback([this]() { this->promote_to_strict_tso(); });
    abi_.set_thread_spawner(
        [this](uint64_t start_rip, uint64_t arg, uint64_t custom_stack, uint64_t custom_gs) {
            return this->run_guest_thread(start_rip, arg, custom_stack, custom_gs);
        });
    abi_.set_dylib_loader(
        [this](const std::string& path, size_t& out_image_idx, std::string& out_err) -> bool {
            size_t first_new = 0;
            LoadError err = LoadError::None;
            std::vector<uint64_t> pending_inits;
            {
                std::unique_lock<std::shared_mutex> lk(program_mu_);
                if (!MachOLoader::load_dylib(
                        path,
                        [this](std::string_view name, bool is_weak) {
                            return abi_.resolve_symbol(name, is_weak);
                        },
                        program_,
                        first_new,
                        out_image_idx,
                        err,
                        out_err)) {
                    return false;
                }
                for (size_t k = program_.images.size(); k-- > first_new;) {
                    abi_.register_loaded_image(program_.images[k]);
                    for (uint64_t fn : program_.images[k].init_funcs) {
                        if (fn != 0) pending_inits.push_back(fn);
                    }
                }
            }
            if (!pending_inits.empty()) {
                uint8_t* gs_page = alloc_thread_gs_page();
                core::CPUState init_st{};
                init_st.rflags = core::rflags::RESERVED1 | core::rflags::IF;
                init_st.mxcsr = 0x1F80u;
                init_st.host_commpage = syscalls_.host_commpage_addr();
                init_st.gs_base = reinterpret_cast<uint64_t>(gs_page);
                for (uint64_t fn : pending_inits) {
                    call_guest(fn, init_st);
                }
                free_thread_gs_page(gs_page);
            }
            return true;
        });
    abi_.set_guest_export_lookup(
        [this](std::string_view sym, size_t image_idx, bool search_all) -> uint64_t {
            std::shared_lock<std::shared_mutex> lk(program_mu_);
            if (search_all) {
                for (const auto& img : program_.images) {
                    uint64_t va = MachOLoader::lookup_export(img, sym);
                    if (va != 0) return va;
                }
                return 0ULL;
            }
            if (image_idx >= program_.images.size()) return 0ULL;
            return MachOLoader::lookup_export(program_.images[image_idx], sym);
        });
    syscalls_.set_bsdthread_create_callback(
        [this](uint64_t func, uint64_t arg, uint64_t stack, uint64_t pthread_ptr) -> int64_t {
            auto* ctx = new BsdthreadLaunchCtx{this, func, arg, stack, pthread_ptr};
            pthread_t th{};
            if (pthread_create(&th, nullptr, &bsdthread_trampoline, ctx) != 0) {
                delete ctx;
                return -1;
            }
            pthread_detach(th);
            return static_cast<int64_t>(reinterpret_cast<uintptr_t>(th));
        });
}

MacOSRuntime::~MacOSRuntime() {
    remove_commpage_sigsegv_guard();
}

RuntimeStats MacOSRuntime::stats() const {
    RuntimeStats s{};
    s.tier1_entries = stats_.tier1_entries.load(std::memory_order_acquire);
    s.tier2_entries = stats_.tier2_entries.load(std::memory_order_acquire);
    s.tier0_steps = stats_.tier0_steps.load(std::memory_order_acquire);
    s.syscalls = stats_.syscalls.load(std::memory_order_acquire);
    s.thunks = stats_.thunks.load(std::memory_order_acquire);
    s.blocks_compiled = stats_.blocks_compiled.load(std::memory_order_acquire);
    s.tier2_blocks_compiled = stats_.tier2_blocks_compiled.load(std::memory_order_acquire);
    s.aot_units_loaded = stats_.aot_units_loaded.load(std::memory_order_acquire);
    s.aot_build_us = stats_.aot_build_us.load(std::memory_order_acquire);
    s.aot_load_us = stats_.aot_load_us.load(std::memory_order_acquire);
    s.mem_ops_elided_stack = stats_.mem_ops_elided_stack.load(std::memory_order_acquire);
    s.mem_ops_elided_const = stats_.mem_ops_elided_const.load(std::memory_order_acquire);
    s.dead_flags_eliminated = stats_.dead_flags_eliminated.load(std::memory_order_acquire);
    s.strict_tso_promotions = stats_.strict_tso_promotions.load(std::memory_order_acquire);
    s.smc_invalidations = stats_.smc_invalidations.load(std::memory_order_acquire);
    s.guest_threads_spawned = stats_.guest_threads_spawned.load(std::memory_order_acquire);
    return s;
}

bool MacOSRuntime::effective_strict_tso() const {
    if (!cfg_.enable_tso || cfg_.tso_mode == TsoMode::Off) return false;
    if (cfg_.tso_mode == TsoMode::Strict) return true;
    return strict_tso_promoted_.load(std::memory_order_acquire);
}

void MacOSRuntime::promote_to_strict_tso() {
    if (cfg_.tso_mode == TsoMode::Auto && cfg_.enable_tso &&
        !strict_tso_promoted_.exchange(true, std::memory_order_seq_cst)) {
        std::unique_lock<std::shared_mutex> lk(cache_mu_);
        jit_cache_.clear();
        tier2_cache_.clear();
        tier1_hits_.clear();
        smc_meta_.clear();
        (void)jit_arena_.retire_and_reset();
        cache_generation_.fetch_add(1u, std::memory_order_acq_rel);
        stats_.strict_tso_promotions.fetch_add(1u, std::memory_order_relaxed);
    }
}

bool MacOSRuntime::is_static_image_text(uint64_t rip) const {
    std::shared_lock<std::shared_mutex> lk(program_mu_);
    for (const auto& img : program_.images) {
        if (rip >= img.text_low && rip < img.text_high) {
            return true;
        }
    }
    return false;
}

core::ElisionConfig MacOSRuntime::make_elision_config(uint64_t rip) const {
    core::ElisionConfig ecfg{};
    ecfg.enable_tso = effective_strict_tso();
    ecfg.elide_local_stack = true;
    ecfg.elide_const_ro = true;
    ecfg.rewrite_special_pages = true;

    std::shared_lock<std::shared_mutex> lk(program_mu_);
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
    {
        std::unique_lock<std::shared_mutex> lk(cache_mu_);
        jit_cache_.clear();
        tier2_cache_.clear();
        tier1_hits_.clear();
        tier0_fallback_rips_.clear();
        smc_meta_.clear();
    }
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
        std::unordered_map<uint64_t, core::CompiledUnit> aot_units;
        bool loaded = core::AotCache::load_into_arena(
            cfg_.aot_cache_path,
            bin_hash,
            use_strict_tso,
            img_base,
            jit_arena_,
            aot_units,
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
                stats_.aot_build_us.store(tb1 - tb0, std::memory_order_release);
                const uint64_t tl0 = now_us();
                loaded = core::AotCache::load_into_arena(
                    cfg_.aot_cache_path,
                    bin_hash,
                    use_strict_tso,
                    img_base,
                    jit_arena_,
                    aot_units,
                    &load_stats);
                const uint64_t tl1 = now_us();
                stats_.aot_load_us.store(tl1 - tl0, std::memory_order_release);
            }
        } else if (loaded) {
            stats_.aot_load_us.store(t1 - t0, std::memory_order_release);
        }
        if (loaded) {
            {
                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                for (auto& kv : aot_units) {
                    tier2_cache_.emplace(kv.first, std::move(kv.second));
                }
            }
            stats_.aot_units_loaded.store(load_stats.units_loaded, std::memory_order_release);
        }
    }
    return true;
}

bool MacOSRuntime::execute_loop(core::CPUState& state, uint64_t stop_rip) {
    core::DirectHostMemoryView host_mem;

    auto handle_jit_exit = [&]() -> JitExitStatus {
        if (state.exit_reason == core::ExitReason::Syscall) {
            stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
            return syscalls_.dispatch(state) ? JitExitStatus::Continue : JitExitStatus::CleanExit;
        }
        if (state.exit_reason == core::ExitReason::Unimplemented) {
            {
                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                tier0_fallback_rips_.insert(state.rip);
            }
            stats_.tier0_steps.fetch_add(1u, std::memory_order_relaxed);
            const core::ExitReason er = core::Tier0Interpreter::step(state, host_mem);
            if (er == core::ExitReason::Syscall) {
                stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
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
            stats_.thunks.fetch_add(1u, std::memory_order_relaxed);
            if (!abi_.dispatch_thunk(state.rip, state)) {
                return state.exit_reason == core::ExitReason::Returned;
            }
            continue;
        }

        const uint64_t entry_rip = state.rip;
        bool is_t0_fallback = cfg_.tier0_only;
        bool smc_invalid = false;
        core::CompiledUnit cached_unit{};
        bool found_t2 = false;
        bool found_t1 = false;
        bool promote_t2 = false;
        bool executed = false;

        {
            auto epoch_guard = jit_arena_.enter_epoch();
            {
                std::shared_lock<std::shared_mutex> lk(cache_mu_);
                if (!is_t0_fallback && tier0_fallback_rips_.contains(entry_rip)) {
                    is_t0_fallback = true;
                }
                if (!is_t0_fallback) {
                    if (cfg_.enable_smc_guard) {
                        auto mit = smc_meta_.find(entry_rip);
                        if (mit != smc_meta_.end() &&
                            !core::SmcGuard::is_valid(
                                entry_rip, mit->second.guest_bytes,
                                mit->second.epoch, mit->second.code_hash,
                                mit->second.hash_mode)) {
                            smc_invalid = true;
                        }
                    }
                    if (!smc_invalid) {
                        if (cfg_.enable_tier2) {
                            auto t2_it = tier2_cache_.find(entry_rip);
                            if (t2_it != tier2_cache_.end()) {
                                cached_unit = t2_it->second;
                                found_t2 = true;
                            }
                        }
                        if (!found_t2) {
                            auto t1_it = jit_cache_.find(entry_rip);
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
                core::Tier2Compiler::execute(state, cached_unit);
                executed = true;
            }
            (void)epoch_guard;
        }

        if (executed) {
            jit_arena_.reclaim_quiescent();
            const JitExitStatus st = handle_jit_exit();
            if (st == JitExitStatus::CleanExit) return true;
            if (st == JitExitStatus::Failed) return false;
            continue;
        }

        if (smc_invalid) {
            std::unique_lock<std::shared_mutex> lk(cache_mu_);
            jit_cache_.erase(entry_rip);
            tier2_cache_.erase(entry_rip);
            tier1_hits_.erase(entry_rip);
            smc_meta_.erase(entry_rip);
            stats_.smc_invalidations.fetch_add(1u, std::memory_order_relaxed);
            found_t1 = false;
            found_t2 = false;
        }

        if (is_t0_fallback) {
            stats_.tier0_steps.fetch_add(1u, std::memory_order_relaxed);
            const core::ExitReason er = core::Tier0Interpreter::step(state, host_mem);
            if (er == core::ExitReason::Syscall) {
                stats_.syscalls.fetch_add(1u, std::memory_order_relaxed);
                if (!syscalls_.dispatch(state)) return true;
                continue;
            }
            if (er == core::ExitReason::None || er == core::ExitReason::Returned) {
                if (state.rip == stop_rip) return true;
                continue;
            }
            return false;
        }

        {
            auto epoch_guard = jit_arena_.enter_epoch();
            uint64_t compile_gen = 0;
            if (!found_t1) {
                core::ElisionConfig ecfg = make_elision_config(entry_rip);
                if (jit_arena_.used() + 65536u > jit_arena_.capacity()) {
                    std::unique_lock<std::shared_mutex> lk(cache_mu_);
                    jit_cache_.clear();
                    tier2_cache_.clear();
                    tier1_hits_.clear();
                    smc_meta_.clear();
                    (void)jit_arena_.retire_and_reset();
                    cache_generation_.fetch_add(1u, std::memory_order_acq_rel);
                }
                {
                    std::shared_lock<std::shared_mutex> clk(cache_mu_);
                    compile_gen = cache_generation_.load(std::memory_order_acquire);
                }

                core::CompiledUnit unit{};
                if (!tier1_.compile_region(entry_rip, host_mem, ecfg, unit, 128)) {
                    std::unique_lock<std::shared_mutex> lk(cache_mu_);
                    tier0_fallback_rips_.insert(entry_rip);
                    continue;
                }
                stats_.blocks_compiled.fetch_add(1u, std::memory_order_relaxed);
                stats_.mem_ops_elided_stack.fetch_add(unit.stats.mem_ops_elided_stack, std::memory_order_relaxed);
                stats_.mem_ops_elided_const.fetch_add(unit.stats.mem_ops_elided_const, std::memory_order_relaxed);
                stats_.dead_flags_eliminated.fetch_add(unit.stats.dead_flags_eliminated, std::memory_order_relaxed);

                CachedSmcMeta smeta{};
                bool has_smc = false;
                if (cfg_.enable_smc_guard && !is_static_image_text(entry_rip) && unit.end_rip > unit.start_rip) {
                    has_smc = true;
                    smeta.guest_bytes = static_cast<size_t>(unit.end_rip - unit.start_rip);
                    smeta.code_hash = core::SmcGuard::fnv1a_64(
                        reinterpret_cast<const uint8_t*>(unit.start_rip), smeta.guest_bytes);
                    smeta.epoch = core::SmcGuard::track_and_protect_range(
                        unit.start_rip, smeta.guest_bytes, smeta.hash_mode);
                }

                {
                    std::unique_lock<std::shared_mutex> lk(cache_mu_);
                    if (cache_generation_.load(std::memory_order_acquire) == compile_gen) {
                        if (has_smc) {
                            smc_meta_[entry_rip] = smeta;
                        }
                        jit_cache_.emplace(entry_rip, unit);
                    }
                }
                cached_unit = std::move(unit);
            } else {
                std::shared_lock<std::shared_mutex> lk(cache_mu_);
                auto t1_it = jit_cache_.find(entry_rip);
                if (t1_it == jit_cache_.end()) {
                    continue;
                }
                cached_unit = t1_it->second;
            }

            uint64_t t2_gen = 0;
            if (cfg_.enable_tier2) {
                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                if (!tier2_cache_.contains(entry_rip)) {
                    uint32_t& hits = tier1_hits_[entry_rip];
                    if (++hits >= cfg_.tier2_promote_threshold) {
                        promote_t2 = true;
                        t2_gen = cache_generation_.load(std::memory_order_acquire);
                    }
                }
            }

            if (promote_t2) {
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
                            t2_unit.pc_map = std::move(art.pc_map);
                            stats_.tier2_blocks_compiled.fetch_add(1u, std::memory_order_relaxed);
                            stats_.mem_ops_elided_stack.fetch_add(t2_unit.stats.mem_ops_elided_stack, std::memory_order_relaxed);
                            stats_.mem_ops_elided_const.fetch_add(t2_unit.stats.mem_ops_elided_const, std::memory_order_relaxed);
                            stats_.dead_flags_eliminated.fetch_add(t2_unit.stats.dead_flags_eliminated, std::memory_order_relaxed);

                            CachedSmcMeta smeta2{};
                            bool has_smc2 = false;
                            if (cfg_.enable_smc_guard && !is_static_image_text(entry_rip) &&
                                t2_unit.end_rip > t2_unit.start_rip) {
                                has_smc2 = true;
                                smeta2.guest_bytes = static_cast<size_t>(t2_unit.end_rip - t2_unit.start_rip);
                                smeta2.code_hash = core::SmcGuard::fnv1a_64(
                                    reinterpret_cast<const uint8_t*>(t2_unit.start_rip), smeta2.guest_bytes);
                                smeta2.epoch = core::SmcGuard::track_and_protect_range(
                                    t2_unit.start_rip, smeta2.guest_bytes, smeta2.hash_mode);
                            }

                            core::CompiledUnit exec_t2 = t2_unit;
                            {
                                std::unique_lock<std::shared_mutex> lk(cache_mu_);
                                if (cache_generation_.load(std::memory_order_acquire) == t2_gen) {
                                    if (has_smc2) {
                                        smc_meta_[entry_rip] = smeta2;
                                    }
                                    tier2_cache_.emplace(entry_rip, t2_unit);
                                    for (uint64_t alias_rip : art.extra_entry_offsets) {
                                        core::CompiledUnit alias_unit = t2_unit;
                                        alias_unit.start_rip = alias_rip;
                                        tier2_cache_.emplace(alias_rip, std::move(alias_unit));
                                    }
                                }
                            }
                            stats_.tier2_entries.fetch_add(1u, std::memory_order_relaxed);
                            state.exit_reason = core::ExitReason::None;
                            core::Tier2Compiler::execute(state, exec_t2);
                            executed = true;
                        }
                    }
                }
            }

            if (!executed) {
                stats_.tier1_entries.fetch_add(1u, std::memory_order_relaxed);
                state.exit_reason = core::ExitReason::None;
                core::Tier1Compiler::execute(state, cached_unit);
                executed = true;
            }
            (void)epoch_guard;
        }

        jit_arena_.reclaim_quiescent();
        const JitExitStatus st = handle_jit_exit();
        if (st == JitExitStatus::CleanExit) return true;
        if (st == JitExitStatus::Failed) return false;
    }
    return true;
}

uint64_t MacOSRuntime::run_guest_thread(
    uint64_t guest_rip, uint64_t arg, uint64_t custom_stack, uint64_t custom_gs) {
    stats_.guest_threads_spawned.fetch_add(1u, std::memory_order_relaxed);

    uint8_t* stack_map = nullptr;
    const size_t total_stack_bytes = kHostPageBytes + kWorkerStackBytes;
    uint64_t stack_top = custom_stack;
    if (stack_top == 0ULL) {
        void* m = mmap(nullptr, total_stack_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (m == MAP_FAILED) return 0ULL;
        stack_map = static_cast<uint8_t*>(m);
        mprotect(stack_map, kHostPageBytes, PROT_NONE);
        stack_top = align_down_16(reinterpret_cast<uint64_t>(stack_map + total_stack_bytes - 256u));
    } else {
        stack_top = align_down_16(stack_top - 16u);
    }

    std::memcpy(reinterpret_cast<void*>(stack_top), &kSentinelStopRip, 8);

    uint8_t* gs_page = nullptr;
    uint64_t gs_base = custom_gs;
    if (gs_base == 0ULL) {
        gs_page = alloc_thread_gs_page();
        gs_base = reinterpret_cast<uint64_t>(gs_page);
    }

    core::CPUState st{};
    st.rflags = core::rflags::RESERVED1 | core::rflags::IF;
    st.mxcsr = 0x1F80u;
    st.host_commpage = syscalls_.host_commpage_addr();
    st.gs_base = gs_base;
    st.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = stack_top;
    st.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = arg;
    st.rip = guest_rip;

    const bool ok = execute_loop(st, kSentinelStopRip);
    const uint64_t ret = (ok && st.rip == kSentinelStopRip)
                             ? st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)]
                             : st.exit_aux;

    free_thread_gs_page(gs_page);
    if (stack_map != nullptr) {
        munmap(stack_map, total_stack_bytes);
    }
    return ret;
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

    uint8_t* main_gs = alloc_thread_gs_page();
    main_state_.gs_base = reinterpret_cast<uint64_t>(main_gs);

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
            if (!execute_loop(main_state_, kSentinelStopRip)) {
                free_thread_gs_page(main_gs);
                return 125;
            }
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

    const bool ok = execute_loop(main_state_, kSentinelStopRip);
    free_thread_gs_page(main_gs);
    if (!ok) {
        return 125;
    }
    if (main_state_.exit_reason == core::ExitReason::Returned && main_state_.rip != kSentinelStopRip) {
        return static_cast<int>(main_state_.exit_aux & 0xFFu);
    }
    return static_cast<int>(main_state_.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] & 0xFFu);
}

}  // namespace openrosetta::macos
