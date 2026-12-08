// Spec: ADR-003 (Relocatable .oroa AOT Translation Cache Serialization & MAP_JIT Relocation)
// Spec: ARM DDI 0487 C6.2 (MOVZ/MOVK 4-word Sequence Patching)

#include "openrosetta/core/aot_cache.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unordered_set>

namespace openrosetta::core {
namespace {

constexpr uint32_t kAotVersion = 1u;
constexpr uint32_t kFlagEnableTso = 1u << 0;

#pragma pack(push, 1)
struct AotHeader {
    char magic[4];
    uint32_t version;
    uint32_t flags;
    uint32_t reserved;
    uint64_t hash_lo;
    uint64_t hash_hi;
    uint32_t entry_count;
    uint32_t reloc_count;
    uint32_t code_word_count;
    uint32_t pad[5];
};

struct AotDiskEntry {
    uint64_t guest_offset;
    uint64_t guest_end_offset;
    uint32_t word_offset;
    uint32_t word_count;
    uint32_t reloc_offset;
    uint32_t reloc_count;
};

struct AotDiskReloc {
    uint32_t word_index;
    uint32_t reserved;
    int64_t target_guest_offset;
};
#pragma pack(pop)

static_assert(sizeof(AotHeader) == 64);
static_assert(sizeof(AotDiskEntry) == 32);
static_assert(sizeof(AotDiskReloc) == 16);

void patch_mov_imm64_fixed4(uint32_t* words, uint64_t new_val) {
    for (uint32_t lane = 0; lane < 4u; ++lane) {
        const uint32_t imm16 = static_cast<uint32_t>((new_val >> (lane * 16u)) & 0xFFFFu);
        words[lane] = (words[lane] & ~(0xFFFFu << 5)) | (imm16 << 5);
    }
}

}  // namespace

AotHash128 AotCache::compute_binary_hash(std::span<const uint8_t> bytes) {
    uint64_t h1 = 0xCBF29CE484222325ULL;
    uint64_t h2 = 0x100000001B3ULL ^ static_cast<uint64_t>(bytes.size());
    for (size_t i = 0; i < bytes.size(); ++i) {
        const uint64_t b = bytes[i];
        h1 ^= b;
        h1 *= 0x100000001B3ULL;
        h2 ^= (b + ((i & 0xFFu) << 8)) ^ (h1 >> 29);
        h2 *= 0x9E3779B97F4A7C15ULL;
    }
    return AotHash128{h1, h2};
}

bool AotCache::build_and_save(
    const std::string& cache_path,
    AotHash128 binary_hash,
    uint64_t image_base,
    uint64_t image_end,
    const std::vector<uint64_t>& function_offsets,
    const MemoryView& mem,
    const ElisionConfig& elision_cfg,
    AotBuildStats* out_stats) {
    JitArena dummy_arena(4096);
    Tier2Compiler compiler(dummy_arena);

    std::vector<AotDiskEntry> entries;
    std::vector<AotDiskReloc> relocs;
    std::vector<uint32_t> code_words;
    std::unordered_set<uint64_t> seen_offsets;
    AotBuildStats stats{};

    for (uint64_t off : function_offsets) {
        if (!seen_offsets.insert(off).second) continue;
        const uint64_t fn_rip = image_base + off;
        Tier2CodeArtifact art{};
        if (!compiler.compile_region_relocatable(fn_rip, image_base, image_end, mem, elision_cfg, art, 512)) {
            continue;
        }
        AotDiskEntry ent{};
        const uint32_t primary_entry_idx = static_cast<uint32_t>(entries.size());
        ent.guest_offset = off;
        ent.guest_end_offset = art.guest_end_offset;
        ent.word_offset = static_cast<uint32_t>(code_words.size());
        ent.word_count = static_cast<uint32_t>(art.words.size());
        ent.reloc_offset = static_cast<uint32_t>(relocs.size());
        ent.reloc_count = static_cast<uint32_t>(art.relocs.size());
        entries.push_back(ent);

        for (uint64_t alias_off : art.extra_entry_offsets) {
            AotDiskEntry alias{};
            alias.guest_offset = alias_off;
            alias.guest_end_offset = art.guest_end_offset;
            alias.word_offset = primary_entry_idx;
            alias.word_count = 0u;
            entries.push_back(alias);
        }

        code_words.insert(code_words.end(), art.words.begin(), art.words.end());
        for (const auto& r : art.relocs) {
            AotDiskReloc dr{};
            dr.word_index = r.word_index;
            dr.reserved = 0;
            dr.target_guest_offset = r.target_guest_offset;
            relocs.push_back(dr);
        }

        ++stats.functions_compiled;
        stats.relocs_recorded += static_cast<uint32_t>(art.relocs.size());
        stats.code_bytes += art.words.size() * sizeof(uint32_t);
        stats.fused_jcc_count += art.fused_jcc_count;
    }

    if (entries.empty()) return false;

    AotHeader hdr{};
    hdr.magic[0] = 'O';
    hdr.magic[1] = 'R';
    hdr.magic[2] = 'O';
    hdr.magic[3] = 'A';
    hdr.version = kAotVersion;
    hdr.flags = elision_cfg.enable_tso ? kFlagEnableTso : 0u;
    hdr.reserved = 0u;
    hdr.hash_lo = binary_hash.lo;
    hdr.hash_hi = binary_hash.hi;
    hdr.entry_count = static_cast<uint32_t>(entries.size());
    hdr.reloc_count = static_cast<uint32_t>(relocs.size());
    hdr.code_word_count = static_cast<uint32_t>(code_words.size());

    const std::string tmp_path = cache_path + ".tmp";
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (f == nullptr) return false;

    bool ok = true;
    ok = ok && (std::fwrite(&hdr, sizeof(hdr), 1, f) == 1);
    ok = ok && (std::fwrite(entries.data(), sizeof(AotDiskEntry), entries.size(), f) == entries.size());
    if (!relocs.empty()) {
        ok = ok && (std::fwrite(relocs.data(), sizeof(AotDiskReloc), relocs.size(), f) == relocs.size());
    }
    if (!code_words.empty()) {
        ok = ok && (std::fwrite(code_words.data(), sizeof(uint32_t), code_words.size(), f) == code_words.size());
    }
    if (std::fclose(f) != 0) ok = false;
    if (!ok) {
        std::remove(tmp_path.c_str());
        return false;
    }
    if (std::rename(tmp_path.c_str(), cache_path.c_str()) != 0) {
        std::remove(tmp_path.c_str());
        return false;
    }

    if (out_stats != nullptr) *out_stats = stats;
    return true;
}

bool AotCache::load_into_arena(
    const std::string& cache_path,
    AotHash128 expected_hash,
    bool expected_enable_tso,
    uint64_t runtime_image_base,
    JitArena& arena,
    std::unordered_map<uint64_t, CompiledUnit>& out_units,
    AotLoadStats* out_stats) {
    FILE* f = std::fopen(cache_path.c_str(), "rb");
    if (f == nullptr) return false;

    AotHeader hdr{};
    if (std::fread(&hdr, sizeof(hdr), 1, f) != 1) {
        std::fclose(f);
        return false;
    }
    if (std::memcmp(hdr.magic, "OROA", 4) != 0 || hdr.version != kAotVersion) {
        std::fclose(f);
        return false;
    }
    if (hdr.hash_lo != expected_hash.lo || hdr.hash_hi != expected_hash.hi) {
        std::fclose(f);
        return false;
    }
    const bool cached_tso = (hdr.flags & kFlagEnableTso) != 0;
    if (cached_tso != expected_enable_tso || hdr.entry_count == 0) {
        std::fclose(f);
        return false;
    }

    std::vector<AotDiskEntry> entries(hdr.entry_count);
    std::vector<AotDiskReloc> relocs(hdr.reloc_count);
    std::vector<uint32_t> code_words(hdr.code_word_count);

    bool read_ok = (std::fread(entries.data(), sizeof(AotDiskEntry), entries.size(), f) == entries.size());
    if (read_ok && !relocs.empty()) {
        read_ok = (std::fread(relocs.data(), sizeof(AotDiskReloc), relocs.size(), f) == relocs.size());
    }
    if (read_ok && !code_words.empty()) {
        read_ok = (std::fread(code_words.data(), sizeof(uint32_t), code_words.size(), f) == code_words.size());
    }
    std::fclose(f);
    if (!read_ok) return false;

    AotLoadStats stats{};
    std::vector<uint32_t> patched;
    std::vector<CompiledUnit> loaded_by_idx(entries.size());

    for (size_t ei = 0; ei < entries.size(); ++ei) {
        const auto& ent = entries[ei];
        if (ent.word_count == 0u) {
            if (ent.word_offset >= ei || loaded_by_idx[ent.word_offset].entry_code == nullptr) return false;
            CompiledUnit alias_unit = loaded_by_idx[ent.word_offset];
            alias_unit.start_rip = runtime_image_base + ent.guest_offset;
            out_units[alias_unit.start_rip] = alias_unit;
            continue;
        }
        if (static_cast<uint64_t>(ent.word_offset) + ent.word_count > code_words.size()) return false;
        if (static_cast<uint64_t>(ent.reloc_offset) + ent.reloc_count > relocs.size()) return false;

        patched.assign(code_words.begin() + ent.word_offset,
                       code_words.begin() + ent.word_offset + ent.word_count);

        for (uint32_t ri = 0; ri < ent.reloc_count; ++ri) {
            const AotDiskReloc& dr = relocs[ent.reloc_offset + ri];
            if (static_cast<uint64_t>(dr.word_index) + 4u > patched.size()) return false;
            const uint64_t target_va = static_cast<uint64_t>(
                static_cast<int64_t>(runtime_image_base) + dr.target_guest_offset);
            patch_mov_imm64_fixed4(&patched[dr.word_index], target_va);
            ++stats.relocs_patched;
        }

        void* exec_ptr = arena.publish_code(patched.data(), patched.size());
        if (exec_ptr == nullptr) return false;

        CompiledUnit unit{};
        unit.entry_code = exec_ptr;
        unit.start_rip = runtime_image_base + ent.guest_offset;
        unit.end_rip = runtime_image_base + ent.guest_end_offset;
        unit.code_bytes = patched.size() * sizeof(uint32_t);
        loaded_by_idx[ei] = unit;
        out_units[unit.start_rip] = unit;

        ++stats.units_loaded;
        stats.code_bytes += unit.code_bytes;
    }

    if (out_stats != nullptr) *out_stats = stats;
    return true;
}

}  // namespace openrosetta::core
