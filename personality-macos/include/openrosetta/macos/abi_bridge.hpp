#pragma once

// Spec: System V AMD64 ABI, Apple ARM64 PCS, Objective-C Runtime ABI, Clang Block ABI
// Spec: ADR-006 (EXP-013 & EXP-014 Framework ABI Thunking and posix_spawn Propagation)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace openrosetta::macos {

struct LoadedImage;
struct LoadedProgram;

// Callback invoked when native arm64 code invokes a MAP_JIT reverse trampoline
// targeting an x86_64 guest function (qsort comparator, Clang Block invoke, ObjC IMP).
using GuestCallbackInvoker = std::function<void(uint64_t guest_rip, core::CPUState& state)>;
using GuestThreadSpawner = std::function<uint64_t(uint64_t guest_rip, uint64_t arg, uint64_t stack_top, uint64_t gs_base)>;
using GuestDylibLoader = std::function<bool(const std::string& path, size_t& out_image_idx, std::string& out_err)>;
using GuestExportLookup = std::function<uint64_t(std::string_view symbol_name, size_t image_idx, bool search_all_images)>;

enum class SdkArgClass : uint8_t {
    None = 0,
    Void,
    Int64,
    Ptr,
    Float32,
    Float64,
    Hfa2Double,
    Hfa4Double,
    Pair64,
    IndirectStruct,
};

struct SdkThunkDesc {
    const char* symbol;
    SdkArgClass ret_class;
    uint8_t arg_count;
    bool is_variadic;
    SdkArgClass args[12];
};

class AbiBridge {
public:
    static constexpr uint64_t kThunkBase = 0x7FF000000000ULL;
    static constexpr uint64_t kThunkStride = 16ULL;
    static constexpr uint64_t kThunkLimit = 0x7FF010000000ULL;

    AbiBridge(core::JitArena& reverse_jit_arena, GuestCallbackInvoker invoker);
    ~AbiBridge();

    AbiBridge(const AbiBridge&) = delete;
    AbiBridge& operator=(const AbiBridge&) = delete;

    void set_program_context(const LoadedProgram* prog, const std::string& guest_exe_path);
    void register_loaded_image(const LoadedImage& img);
    void set_on_concurrency_callback(std::function<void()> cb);
    void set_thread_spawner(GuestThreadSpawner spawner);
    void set_dylib_loader(GuestDylibLoader loader);
    void set_guest_export_lookup(GuestExportLookup lookup);

    // Resolves external Mach-O symbol names to synthetic thunk VAs (for functions)
    // or native host pointers (for data symbols like ___stdoutp or _OBJC_CLASS_$_*).
    uint64_t resolve_symbol(std::string_view name, bool is_weak);

    static bool is_thunk_va(uint64_t rip) {
        return rip >= kThunkBase && rip < kThunkLimit && ((rip - kThunkBase) % kThunkStride) == 0;
    }

    // Dispatches guest execution that branched into a synthetic thunk VA,
    // advancing guest RSP (popping return address) and setting guest RIP = ret_addr.
    bool dispatch_thunk(uint64_t thunk_va, core::CPUState& state);

    // Direct cached ObjC dispatch microbenchmark helper (for ADR-006 latency verification).
    static double benchmark_cached_objc_stret_ns(size_t batches, size_t iters_per_batch);

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

// Sets or queries the guest bundle path for CFBundle/NSBundle wrapper hooks (EXP-014).
void set_guest_bundle_path(const std::string& path);
const std::string& get_guest_bundle_path();

}  // namespace openrosetta::macos
