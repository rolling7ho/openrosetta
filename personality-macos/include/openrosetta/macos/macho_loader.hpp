#pragma once

// Spec: Apple Mach-O File Format Reference & <mach-o/loader.h>, <mach-o/fixup-chains.h>
// Spec: ADR-006 (User-Space x86_64 Mach-O Loader, Chained Fixups + DYLD_INFO_ONLY, %gs TLV)

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace openrosetta::macos {

enum class LoadError {
    None = 0,
    FileNotFound,
    InvalidHeader,
    MissingX86_64Slice,
    EncryptedFairPlay,
    UnsupportedSwiftAbi,
    MappingFailed,
    FixupFailed,
    UnresolvedSymbol,
};

struct TLVDescriptor {
    uint64_t thunk;
    uint64_t key;
    uint64_t offset;
};

struct LoadedImage {
    std::string path;
    std::vector<uint8_t> file_bytes;
    uint64_t slice_offset = 0;
    uint64_t slice_size = 0;

    uint64_t vm_base = 0;
    uint64_t vm_end = 0;
    uint8_t* mapped_base = nullptr;
    size_t mapped_size = 0;
    uint64_t slide = 0;

    uint64_t entry_rip = 0;
    uint64_t text_low = 0;
    uint64_t text_high = 0;
    uint64_t ro_low = 0;
    uint64_t ro_high = 0;

    uint64_t tlv_sec_va = 0;
    size_t tlv_sec_size = 0;
    uint64_t tdata_va = 0;
    size_t tdata_size = 0;
    size_t tbss_size = 0;
    uint32_t tlv_slot_id = 0;

    uint32_t exports_off = 0;
    uint32_t exports_size = 0;
    std::vector<uint64_t> init_funcs;
    std::vector<uint64_t> function_starts;
    std::vector<std::pair<uint64_t, size_t>> objc_selrefs_sections;
    std::vector<std::pair<uint64_t, size_t>> objc_classlist_sections;
    std::vector<std::string> dylib_deps;
    std::vector<std::string> rpaths;
};

struct LoadedProgram {
    std::vector<LoadedImage> images;  // Index 0 = main executable; indices 1..N = guest dylibs
    uint64_t entry_rip = 0;

    LoadedProgram() = default;
    ~LoadedProgram();
    LoadedProgram(const LoadedProgram&) = delete;
    LoadedProgram& operator=(const LoadedProgram&) = delete;
    LoadedProgram(LoadedProgram&&) noexcept;
    LoadedProgram& operator=(LoadedProgram&&) noexcept;
};

class MachOLoader {
public:
    // Resolves external host/system symbols (returns 0 if unresolved).
    using SymbolResolver = std::function<uint64_t(std::string_view name, bool is_weak)>;

    static bool load(
        const std::string& executable_path,
        const SymbolResolver& host_resolver,
        LoadedProgram& out_program,
        LoadError& out_error,
        std::string& out_message
    );

    // Dynamically maps an x86_64 guest .dylib (and its non-system dependencies) into an active
    // LoadedProgram, applying fixups/bindings across [out_first_new_index, images.size()).
    static bool load_dylib(
        const std::string& dylib_path,
        const SymbolResolver& host_resolver,
        LoadedProgram& inout_program,
        size_t& out_first_new_index,
        size_t& out_target_index,
        LoadError& out_error,
        std::string& out_message
    );

    // Queries the Mach-O LC_DYLD_EXPORTS_TRIE / export trie of an already-loaded image.
    static uint64_t lookup_export(const LoadedImage& image, std::string_view symbol_name);

    // Resolves a Thread-Local Variable descriptor referenced in %rdi during __tlv_bootstrap.
    static uint64_t resolve_tlv_address(const LoadedProgram& prog, uint64_t descriptor_va);

    // Inspects a Mach-O or universal binary on disk for x86_64-only vs native arm64 dispatch.
    enum class BinaryArch {
        Unknown = 0,
        X86_64Only,
        Arm64Native,
        FatWithArm64,
    };
    static BinaryArch inspect_binary_arch(const std::string& path);
};

}  // namespace openrosetta::macos
