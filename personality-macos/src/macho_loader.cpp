// Spec: Apple Mach-O File Format Reference & <mach-o/loader.h>, <mach-o/fixup-chains.h>, <mach-o/fat.h>
// Spec: ADR-006 (User-Space x86_64 Mach-O Loader, Chained Fixups + DYLD_INFO_ONLY, %gs TLV, Swift/FairPlay Gate)

#include "openrosetta/macos/macho_loader.hpp"

#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace openrosetta::macos {
namespace {

constexpr uint64_t kPage16K = 16384ULL;

uint64_t read_uleb128(const uint8_t*& p, const uint8_t* end) {
    uint64_t result = 0;
    int shift = 0;
    while (p < end) {
        uint8_t b = *p++;
        result |= static_cast<uint64_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    return result;
}

int64_t read_sleb128(const uint8_t*& p, const uint8_t* end) {
    int64_t result = 0;
    int shift = 0;
    uint8_t b = 0;
    while (p < end) {
        b = *p++;
        result |= static_cast<int64_t>(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) break;
    }
    if ((shift < 64) && (b & 0x40u) != 0) {
        result |= -(int64_t{1} << shift);
    }
    return result;
}

uint64_t lookup_export_trie(const uint8_t* trie, size_t trie_sz, std::string_view name) {
    if (!trie || trie_sz == 0) return 0;
    const uint8_t* p = trie;
    const uint8_t* end = trie + trie_sz;
    size_t pos = 0;

    while (p < end) {
        const uint64_t term_sz = read_uleb128(p, end);
        if (pos == name.size()) {
            if (term_sz == 0) return 0;
            const uint64_t flags = read_uleb128(p, end);
            if ((flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0) return 0;
            return read_uleb128(p, end);
        }
        p += term_sz;
        if (p >= end) return 0;
        const uint8_t child_count = *p++;
        bool matched = false;
        for (uint8_t i = 0; i < child_count; ++i) {
            const char* edge = reinterpret_cast<const char*>(p);
            const size_t elen = std::strlen(edge);
            p += elen + 1;
            const uint64_t child_off = read_uleb128(p, end);
            if (name.substr(pos).starts_with(std::string_view(edge, elen))) {
                pos += elen;
                p = trie + child_off;
                matched = true;
                break;
            }
        }
        if (!matched) return 0;
    }
    return 0;
}

std::string dirname_of(const std::string& p) {
    auto slash = p.rfind('/');
    return (slash == std::string::npos) ? "." : p.substr(0, slash);
}

std::string canonical_path_of(const std::string& p) {
    char resolved[4096]{};
    if (realpath(p.c_str(), resolved) != nullptr) {
        return std::string(resolved);
    }
    return p;
}

bool is_system_dylib(std::string_view dep) {
    return dep.starts_with("/usr/lib/") || dep.starts_with("/System/Library/");
}

std::string resolve_dep_path(
    const LoadedImage& parent, const std::string& exe_dir, const std::string& dep) {
    if (dep.starts_with("@loader_path/")) {
        return dirname_of(parent.path) + "/" + dep.substr(13);
    }
    if (dep.starts_with("@executable_path/")) {
        return exe_dir + "/" + dep.substr(17);
    }
    if (dep.starts_with("@rpath/")) {
        const std::string rel = dep.substr(7);
        for (const auto& rp : parent.rpaths) {
            std::string cand = rp;
            if (cand.starts_with("@loader_path")) cand = dirname_of(parent.path) + cand.substr(12);
            else if (cand.starts_with("@executable_path")) cand = exe_dir + cand.substr(16);
            cand += "/" + rel;
            if (access(cand.c_str(), R_OK) == 0) return cand;
        }
        return exe_dir + "/" + rel;
    }
    return dep;
}

struct ParsedImageMeta {
    uint32_t chained_off = 0;
    uint32_t chained_size = 0;
    uint32_t dyld_rebase_off = 0;
    uint32_t dyld_rebase_size = 0;
    uint32_t dyld_bind_off = 0;
    uint32_t dyld_bind_size = 0;
    uint32_t dyld_weak_off = 0;
    uint32_t dyld_weak_size = 0;
    uint32_t dyld_lazy_off = 0;
    uint32_t dyld_lazy_size = 0;
    uint32_t dyld_export_off = 0;
    uint32_t dyld_export_size = 0;
    uint32_t func_starts_off = 0;
    uint32_t func_starts_size = 0;
    uint32_t symoff = 0;
    uint32_t nsyms = 0;
    uint32_t stroff = 0;
    uint32_t strsize = 0;
    uint64_t entry_off = 0;
    uint64_t writable_min_va = UINT64_MAX;
    std::vector<uint64_t> seg_vmaddrs;
    std::vector<uint64_t> init_offset_sections;
    std::vector<std::pair<uint64_t, uint64_t>> mod_init_ranges;
};

bool find_x86_64_slice(const uint8_t* buf, size_t size, uint64_t& off, uint64_t& slice_sz, LoadError& err) {
    if (size < sizeof(mach_header_64)) {
        err = LoadError::InvalidHeader;
        return false;
    }
    uint32_t magic = 0;
    std::memcpy(&magic, buf, 4);
    if (magic == MH_MAGIC_64) {
        const auto* mh = reinterpret_cast<const mach_header_64*>(buf);
        if (mh->cputype != CPU_TYPE_X86_64) {
            err = LoadError::MissingX86_64Slice;
            return false;
        }
        off = 0;
        slice_sz = size;
        return true;
    }
    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        const bool swap = (magic == FAT_CIGAM);
        const auto* fh = reinterpret_cast<const fat_header*>(buf);
        const uint32_t nfat = swap ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
        const auto* fa = reinterpret_cast<const fat_arch*>(fh + 1);
        for (uint32_t i = 0; i < nfat; ++i) {
            if (reinterpret_cast<const uint8_t*>(fa + i + 1) > buf + size) break;
            const cpu_type_t ct = swap ? static_cast<cpu_type_t>(OSSwapInt32(static_cast<uint32_t>(fa[i].cputype))) : fa[i].cputype;
            const uint32_t foff = swap ? OSSwapInt32(fa[i].offset) : fa[i].offset;
            const uint32_t fsz = swap ? OSSwapInt32(fa[i].size) : fa[i].size;
            if (ct == CPU_TYPE_X86_64 && static_cast<uint64_t>(foff) + fsz <= size) {
                off = foff;
                slice_sz = fsz;
                return true;
            }
        }
        err = LoadError::MissingX86_64Slice;
        return false;
    }
    if (magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        const bool swap = (magic == FAT_CIGAM_64);
        const auto* fh = reinterpret_cast<const fat_header*>(buf);
        const uint32_t nfat = swap ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
        const auto* fa = reinterpret_cast<const fat_arch_64*>(fh + 1);
        for (uint32_t i = 0; i < nfat; ++i) {
            if (reinterpret_cast<const uint8_t*>(fa + i + 1) > buf + size) break;
            const cpu_type_t ct = swap ? static_cast<cpu_type_t>(OSSwapInt32(static_cast<uint32_t>(fa[i].cputype))) : fa[i].cputype;
            const uint64_t foff = swap ? OSSwapInt64(fa[i].offset) : fa[i].offset;
            const uint64_t fsz = swap ? OSSwapInt64(fa[i].size) : fa[i].size;
            if (ct == CPU_TYPE_X86_64 && foff + fsz <= size) {
                off = foff;
                slice_sz = fsz;
                return true;
            }
        }
        err = LoadError::MissingX86_64Slice;
        return false;
    }
    err = LoadError::InvalidHeader;
    return false;
}

struct TlvKeyRegistry {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct SlotInfo {
        pthread_key_t key{};
        const uint8_t* tdata_ptr = nullptr;
        size_t tdata_size = 0;
        size_t tbss_size = 0;
        bool active = false;
    };
    std::vector<SlotInfo> slots{1};  // slot 0 unused
};

TlvKeyRegistry& tlv_registry() {
    static TlvKeyRegistry reg;
    return reg;
}

void tlv_free_block(void* p) {
    std::free(p);
}

uint32_t register_tlv_slot(const uint8_t* tdata_ptr, size_t tdata_size, size_t tbss_size) {
    auto& reg = tlv_registry();
    pthread_mutex_lock(&reg.mu);
    TlvKeyRegistry::SlotInfo si{};
    pthread_key_create(&si.key, tlv_free_block);
    si.tdata_ptr = tdata_ptr;
    si.tdata_size = tdata_size;
    si.tbss_size = tbss_size;
    si.active = true;
    const uint32_t id = static_cast<uint32_t>(reg.slots.size());
    reg.slots.push_back(si);
    pthread_mutex_unlock(&reg.mu);
    return id;
}

}  // namespace

LoadedProgram::~LoadedProgram() {
    for (auto& img : images) {
        if (img.mapped_base != nullptr && img.mapped_size > 0) {
            munmap(img.mapped_base, img.mapped_size);
            img.mapped_base = nullptr;
        }
    }
}

LoadedProgram::LoadedProgram(LoadedProgram&&) noexcept = default;
LoadedProgram& LoadedProgram::operator=(LoadedProgram&&) noexcept = default;

MachOLoader::BinaryArch MachOLoader::inspect_binary_arch(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return BinaryArch::Unknown;
    uint8_t buf[1024]{};
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 16) return BinaryArch::Unknown;

    uint32_t magic = 0;
    std::memcpy(&magic, buf, 4);
    if (magic == MH_MAGIC_64) {
        const auto* h = reinterpret_cast<const mach_header_64*>(buf);
        if (h->cputype == CPU_TYPE_ARM64) return BinaryArch::Arm64Native;
        if (h->cputype == CPU_TYPE_X86_64) return BinaryArch::X86_64Only;
    } else if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        const bool swap = (magic == FAT_CIGAM);
        const auto* fh = reinterpret_cast<const fat_header*>(buf);
        const uint32_t nfat = swap ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
        const auto* fa = reinterpret_cast<const fat_arch*>(fh + 1);
        bool has_arm64 = false;
        bool has_x86 = false;
        for (uint32_t i = 0; i < nfat && reinterpret_cast<const uint8_t*>(fa + i + 1) <= buf + n; ++i) {
            const cpu_type_t ct = swap ? static_cast<cpu_type_t>(OSSwapInt32(static_cast<uint32_t>(fa[i].cputype))) : fa[i].cputype;
            if (ct == CPU_TYPE_ARM64) has_arm64 = true;
            if (ct == CPU_TYPE_X86_64) has_x86 = true;
        }
        if (has_arm64) return BinaryArch::FatWithArm64;
        if (has_x86) return BinaryArch::X86_64Only;
    }
    return BinaryArch::Unknown;
}

uint64_t MachOLoader::resolve_tlv_address(const LoadedProgram& prog, uint64_t descriptor_va) {
    (void)prog;
    const auto* desc = reinterpret_cast<const TLVDescriptor*>(descriptor_va);
    auto& reg = tlv_registry();
    pthread_mutex_lock(&reg.mu);
    const uint64_t slot_id = desc->key;
    if (slot_id == 0 || slot_id >= reg.slots.size()) {
        pthread_mutex_unlock(&reg.mu);
        return 0;
    }
    const TlvKeyRegistry::SlotInfo slot = reg.slots[slot_id];
    pthread_mutex_unlock(&reg.mu);
    auto* blk = static_cast<uint8_t*>(pthread_getspecific(slot.key));
    if (blk == nullptr) {
        const size_t total = slot.tdata_size + slot.tbss_size + 64u;
        blk = static_cast<uint8_t*>(std::calloc(1, total));
        if (blk == nullptr) return 0;
        if (slot.tdata_size > 0 && slot.tdata_ptr != nullptr) {
            std::memcpy(blk, slot.tdata_ptr, slot.tdata_size);
        }
        pthread_setspecific(slot.key, blk);
    }
    return reinterpret_cast<uint64_t>(blk) + desc->offset;
}

namespace {

bool load_images_from_root(
    const std::string& root_path,
    const std::string& exe_dir,
    const MachOLoader::SymbolResolver& host_resolver,
    LoadedProgram& prog,
    size_t& out_first_new_index,
    size_t& out_target_index,
    LoadError& out_error,
    std::string& out_message) {
    out_error = LoadError::None;
    out_message.clear();

    std::unordered_map<std::string, size_t> loaded_paths;
    for (size_t k = 0; k < prog.images.size(); ++k) {
        loaded_paths[canonical_path_of(prog.images[k].path)] = k;
    }

    const std::string canon_root = canonical_path_of(root_path);
    if (auto it = loaded_paths.find(canon_root); it != loaded_paths.end()) {
        out_first_new_index = prog.images.size();
        out_target_index = it->second;
        return true;
    }

    const size_t first_new = prog.images.size();
    out_first_new_index = first_new;
    std::vector<ParsedImageMeta> new_metas;

    auto rollback = [&]() {
        for (size_t k = first_new; k < prog.images.size(); ++k) {
            if (prog.images[k].mapped_base != nullptr && prog.images[k].mapped_size > 0) {
                munmap(prog.images[k].mapped_base, prog.images[k].mapped_size);
                prog.images[k].mapped_base = nullptr;
            }
        }
        prog.images.resize(first_new);
    };

    auto map_single_image = [&](const std::string& path, size_t& out_idx) -> bool {
        const std::string canon = canonical_path_of(path);
        if (auto it = loaded_paths.find(canon); it != loaded_paths.end()) {
            out_idx = it->second;
            return true;
        }
        int fd = open(path.c_str(), O_RDONLY);
        if (fd < 0) {
            out_error = LoadError::FileNotFound;
            out_message = "Cannot open Mach-O file: " + path;
            return false;
        }
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size <= 0) {
            close(fd);
            out_error = LoadError::InvalidHeader;
            out_message = "Invalid file status: " + path;
            return false;
        }
        LoadedImage img{};
        img.path = path;
        img.file_bytes.resize(static_cast<size_t>(st.st_size));
        if (read(fd, img.file_bytes.data(), img.file_bytes.size()) != static_cast<ssize_t>(img.file_bytes.size())) {
            close(fd);
            out_error = LoadError::FileNotFound;
            out_message = "Failed reading Mach-O file: " + path;
            return false;
        }
        close(fd);

        if (!find_x86_64_slice(img.file_bytes.data(), img.file_bytes.size(), img.slice_offset, img.slice_size, out_error)) {
            out_message = "Missing valid x86_64 Mach-O slice in " + path;
            return false;
        }

        const uint8_t* slice = img.file_bytes.data() + img.slice_offset;
        const auto* hdr = reinterpret_cast<const mach_header_64*>(slice);
        if (hdr->magic != MH_MAGIC_64 || hdr->cputype != CPU_TYPE_X86_64) {
            out_error = LoadError::MissingX86_64Slice;
            out_message = "Mach-O slice is not x86_64: " + path;
            return false;
        }

        ParsedImageMeta meta{};
        uint64_t min_vm = UINT64_MAX;
        uint64_t max_vm = 0;
        const uint8_t* lc_ptr = slice + sizeof(*hdr);
        for (uint32_t i = 0; i < hdr->ncmds; ++i) {
            if (lc_ptr + sizeof(load_command) > slice + img.slice_size) {
                out_error = LoadError::InvalidHeader;
                out_message = "Truncated load commands in " + path;
                return false;
            }
            const auto* lc = reinterpret_cast<const load_command*>(lc_ptr);
            if (lc->cmd == LC_ENCRYPTION_INFO_64) {
                const auto* enc = reinterpret_cast<const encryption_info_command_64*>(lc);
                if (enc->cryptid != 0) {
                    out_error = LoadError::EncryptedFairPlay;
                    out_message = "FairPlay-encrypted Mach-O binary unsupported (cryptid != 0): " + path;
                    return false;
                }
            } else if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
                       lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LAZY_LOAD_DYLIB) {
                const auto* dc = reinterpret_cast<const dylib_command*>(lc);
                const char* dname = reinterpret_cast<const char*>(lc_ptr + dc->dylib.name.offset);
                std::string_view sv(dname);
                if (sv.find("libswift") != std::string_view::npos) {
                    out_error = LoadError::UnsupportedSwiftAbi;
                    out_message = "Swift runtime ABI dependency deferred per ADR-006 (" + std::string(sv) + ")";
                    return false;
                }
                img.dylib_deps.emplace_back(sv);
            } else if (lc->cmd == LC_RPATH) {
                const auto* rc = reinterpret_cast<const rpath_command*>(lc);
                const char* rpath = reinterpret_cast<const char*>(lc_ptr + rc->path.offset);
                img.rpaths.emplace_back(rpath);
            } else if (lc->cmd == LC_SEGMENT_64) {
                const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
                meta.seg_vmaddrs.push_back(seg->vmaddr);
                if (std::strcmp(seg->segname, SEG_PAGEZERO) != 0 && seg->vmsize > 0) {
                    if (seg->vmaddr < min_vm) min_vm = seg->vmaddr;
                    if (seg->vmaddr + seg->vmsize > max_vm) max_vm = seg->vmaddr + seg->vmsize;
                }
            }
            lc_ptr += lc->cmdsize;
        }

        if (min_vm >= max_vm) {
            out_error = LoadError::InvalidHeader;
            out_message = "No mappable segments in " + path;
            return false;
        }

        img.vm_base = min_vm;
        img.vm_end = max_vm;
        img.mapped_size = static_cast<size_t>(((max_vm - min_vm) + kPage16K - 1) & ~(kPage16K - 1));
        void* mapped = mmap(nullptr, img.mapped_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (mapped == MAP_FAILED) {
            out_error = LoadError::MappingFailed;
            out_message = "mmap failed for Mach-O image: " + path;
            return false;
        }
        img.mapped_base = static_cast<uint8_t*>(mapped);
        img.slide = reinterpret_cast<uint64_t>(img.mapped_base) - min_vm;

        lc_ptr = slice + sizeof(*hdr);
        for (uint32_t i = 0; i < hdr->ncmds; ++i) {
            const auto* lc = reinterpret_cast<const load_command*>(lc_ptr);
            if (lc->cmd == LC_SEGMENT_64) {
                const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
                if (std::strcmp(seg->segname, SEG_PAGEZERO) != 0 && seg->vmsize > 0) {
                    uint8_t* dst = reinterpret_cast<uint8_t*>(seg->vmaddr + img.slide);
                    if (seg->filesize > 0 && seg->fileoff + seg->filesize <= img.slice_size) {
                        std::memcpy(dst, slice + seg->fileoff, static_cast<size_t>(seg->filesize));
                    }
                    if (std::strcmp(seg->segname, SEG_TEXT) == 0) {
                        img.text_low = seg->vmaddr + img.slide;
                        img.text_high = seg->vmaddr + seg->vmsize + img.slide;
                        img.ro_low = img.text_low;
                        img.ro_high = img.text_high;
                    } else if ((seg->initprot & VM_PROT_WRITE) != 0 || std::strncmp(seg->segname, "__DATA", 6) == 0) {
                        const uint64_t seg_va = seg->vmaddr + img.slide;
                        if (seg_va < meta.writable_min_va) meta.writable_min_va = seg_va;
                    }
                    const auto* sec = reinterpret_cast<const section_64*>(seg + 1);
                    for (uint32_t s = 0; s < seg->nsects; ++s) {
                        const uint8_t stype = static_cast<uint8_t>(sec[s].flags & SECTION_TYPE);
                        const uint64_t sec_va = sec[s].addr + img.slide;
                        if (stype == S_THREAD_LOCAL_VARIABLES) {
                            img.tlv_sec_va = sec_va;
                            img.tlv_sec_size = static_cast<size_t>(sec[s].size);
                        } else if (stype == S_THREAD_LOCAL_REGULAR) {
                            img.tdata_va = sec_va;
                            img.tdata_size = static_cast<size_t>(sec[s].size);
                        } else if (stype == S_THREAD_LOCAL_ZEROFILL) {
                            img.tbss_size = static_cast<size_t>(sec[s].size);
                        } else if (stype == S_MOD_INIT_FUNC_POINTERS) {
                            meta.mod_init_ranges.emplace_back(sec_va, sec_va + sec[s].size);
                        } else if (stype == S_INIT_FUNC_OFFSETS) {
                            meta.init_offset_sections.push_back(sec_va);
                            const auto* offs = reinterpret_cast<const uint32_t*>(sec_va);
                            const size_t cnt = static_cast<size_t>(sec[s].size / sizeof(uint32_t));
                            for (size_t k = 0; k < cnt; ++k) {
                                img.init_funcs.push_back(reinterpret_cast<uint64_t>(img.mapped_base) + offs[k]);
                            }
                        } else if (std::strncmp(sec[s].sectname, "__objc_selrefs", 16) == 0) {
                            img.objc_selrefs_sections.emplace_back(sec_va, static_cast<size_t>(sec[s].size));
                        } else if (std::strncmp(sec[s].sectname, "__objc_classlist", 16) == 0) {
                            img.objc_classlist_sections.emplace_back(sec_va, static_cast<size_t>(sec[s].size));
                        }
                    }
                }
            } else if (lc->cmd == LC_MAIN) {
                const auto* ep = reinterpret_cast<const entry_point_command*>(lc);
                meta.entry_off = ep->entryoff;
            } else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
                const auto* ld = reinterpret_cast<const linkedit_data_command*>(lc);
                meta.chained_off = ld->dataoff;
                meta.chained_size = ld->datasize;
            } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
                const auto* ld = reinterpret_cast<const linkedit_data_command*>(lc);
                img.exports_off = ld->dataoff;
                img.exports_size = ld->datasize;
            } else if (lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) {
                const auto* di = reinterpret_cast<const dyld_info_command*>(lc);
                meta.dyld_rebase_off = di->rebase_off;
                meta.dyld_rebase_size = di->rebase_size;
                meta.dyld_bind_off = di->bind_off;
                meta.dyld_bind_size = di->bind_size;
                meta.dyld_weak_off = di->weak_bind_off;
                meta.dyld_weak_size = di->weak_bind_size;
                meta.dyld_lazy_off = di->lazy_bind_off;
                meta.dyld_lazy_size = di->lazy_bind_size;
                meta.dyld_export_off = di->export_off;
                meta.dyld_export_size = di->export_size;
            } else if (lc->cmd == LC_FUNCTION_STARTS) {
                const auto* ld = reinterpret_cast<const linkedit_data_command*>(lc);
                meta.func_starts_off = ld->dataoff;
                meta.func_starts_size = ld->datasize;
            } else if (lc->cmd == LC_SYMTAB) {
                const auto* sc = reinterpret_cast<const symtab_command*>(lc);
                meta.symoff = sc->symoff;
                meta.nsyms = sc->nsyms;
                meta.stroff = sc->stroff;
                meta.strsize = sc->strsize;
            }
            lc_ptr += lc->cmdsize;
        }

        if (img.exports_off == 0 && meta.dyld_export_off != 0) {
            img.exports_off = meta.dyld_export_off;
            img.exports_size = meta.dyld_export_size;
        }
        if (meta.entry_off != 0) {
            img.entry_rip = reinterpret_cast<uint64_t>(img.mapped_base) + meta.entry_off;
        }
        if (meta.func_starts_off != 0 && meta.func_starts_off + meta.func_starts_size <= img.slice_size) {
            const uint8_t* p = slice + meta.func_starts_off;
            const uint8_t* end = p + meta.func_starts_size;
            uint64_t cur = reinterpret_cast<uint64_t>(img.mapped_base);
            while (p < end) {
                uint64_t delta = read_uleb128(p, end);
                if (delta == 0) break;
                cur += delta;
                img.function_starts.push_back(cur);
            }
        }
        if (img.tlv_sec_size > 0) {
            img.tlv_slot_id = register_tlv_slot(
                reinterpret_cast<const uint8_t*>(img.tdata_va),
                img.tdata_size,
                img.tbss_size);
        }

        out_idx = prog.images.size();
        loaded_paths[canon] = out_idx;
        prog.images.push_back(std::move(img));
        new_metas.push_back(std::move(meta));
        return true;
    };

    size_t root_idx = 0;
    if (!map_single_image(root_path, root_idx)) {
        rollback();
        return false;
    }
    out_target_index = root_idx;

    for (size_t i = first_new; i < prog.images.size(); ++i) {
        std::vector<std::string> deps = prog.images[i].dylib_deps;
        for (const auto& dep : deps) {
            if (is_system_dylib(dep)) {
                (void)dlopen(dep.c_str(), RTLD_LAZY | RTLD_GLOBAL);
                continue;
            }
            std::string resolved = resolve_dep_path(prog.images[i], exe_dir, dep);
            if (access(resolved.c_str(), R_OK) != 0) continue;
            size_t dep_idx = 0;
            if (!map_single_image(resolved, dep_idx)) {
                rollback();
                return false;
            }
        }
    }

    auto resolve_symbol_global = [&](std::string_view name, bool is_weak) -> uint64_t {
        for (const auto& g : prog.images) {
            uint64_t exported = MachOLoader::lookup_export(g, name);
            if (exported != 0) {
                return exported;
            }
        }
        return host_resolver(name, is_weak);
    };

    for (size_t i = first_new; i < prog.images.size(); ++i) {
        auto& img = prog.images[i];
        const auto& meta = new_metas[i - first_new];
        const uint8_t* slice = img.file_bytes.data() + img.slice_offset;

        if (meta.chained_off > 0 && meta.chained_size > 0) {
            const uint8_t* base = slice + meta.chained_off;
            const auto* hdr = reinterpret_cast<const dyld_chained_fixups_header*>(base);
            const auto* starts = reinterpret_cast<const dyld_chained_starts_in_image*>(base + hdr->starts_offset);
            const char* sym_pool = reinterpret_cast<const char*>(base + hdr->symbols_offset);

            for (uint32_t s = 0; s < starts->seg_count; ++s) {
                const uint32_t seg_off = starts->seg_info_offset[s];
                if (seg_off == 0) continue;
                const auto* seg = reinterpret_cast<const dyld_chained_starts_in_segment*>(
                    reinterpret_cast<const uint8_t*>(starts) + seg_off);
                uint8_t* seg_ptr = reinterpret_cast<uint8_t*>(img.vm_base + seg->segment_offset + img.slide);

                for (uint16_t p = 0; p < seg->page_count; ++p) {
                    const uint16_t start_off = seg->page_start[p];
                    if (start_off == DYLD_CHAINED_PTR_START_NONE) continue;
                    uint8_t* chain = seg_ptr + static_cast<size_t>(p) * seg->page_size + start_off;
                    while (true) {
                        uint64_t raw = 0;
                        std::memcpy(&raw, chain, 8);
                        uint64_t next = 0;
                        if (seg->pointer_format == DYLD_CHAINED_PTR_64 ||
                            seg->pointer_format == DYLD_CHAINED_PTR_64_OFFSET) {
                            const auto* b = reinterpret_cast<const dyld_chained_ptr_64_bind*>(&raw);
                            next = b->next;
                            if (b->bind) {
                                const uint32_t ord = b->ordinal;
                                std::string_view sname;
                                bool is_weak = false;
                                int64_t addend = b->addend;
                                if (hdr->imports_format == DYLD_CHAINED_IMPORT && ord < hdr->imports_count) {
                                    const auto* imp = reinterpret_cast<const dyld_chained_import*>(base + hdr->imports_offset) + ord;
                                    sname = sym_pool + imp->name_offset;
                                    is_weak = imp->weak_import != 0;
                                } else if (hdr->imports_format == DYLD_CHAINED_IMPORT_ADDEND && ord < hdr->imports_count) {
                                    const auto* imp = reinterpret_cast<const dyld_chained_import_addend*>(base + hdr->imports_offset) + ord;
                                    sname = sym_pool + imp->name_offset;
                                    is_weak = imp->weak_import != 0;
                                    addend += imp->addend;
                                } else if (hdr->imports_format == DYLD_CHAINED_IMPORT_ADDEND64 && ord < hdr->imports_count) {
                                    const auto* imp = reinterpret_cast<const dyld_chained_import_addend64*>(base + hdr->imports_offset) + ord;
                                    sname = sym_pool + imp->name_offset;
                                    is_weak = imp->weak_import != 0;
                                    addend += static_cast<int64_t>(imp->addend);
                                }
                                uint64_t target = sname.empty() ? 0 : resolve_symbol_global(sname, is_weak);
                                if (target == 0 && !is_weak) {
                                    out_error = LoadError::UnresolvedSymbol;
                                    out_message = "Unresolved Mach-O symbol: " + std::string(sname);
                                    rollback();
                                    return false;
                                }
                                uint64_t val = (target != 0) ? (target + static_cast<uint64_t>(addend)) : 0ULL;
                                std::memcpy(chain, &val, 8);
                            } else {
                                const auto* r = reinterpret_cast<const dyld_chained_ptr_64_rebase*>(&raw);
                                uint64_t target_addr = r->target;
                                if (seg->pointer_format == DYLD_CHAINED_PTR_64_OFFSET) {
                                    target_addr += img.vm_base;
                                }
                                uint64_t val = target_addr + img.slide;
                                std::memcpy(chain, &val, 8);
                            }
                        } else {
                            break;
                        }
                        if (next == 0) break;
                        chain += next * 4u;
                    }
                }
            }
        }

        // Legacy LC_DYLD_INFO / LC_DYLD_INFO_ONLY rebase opcodes
        if (meta.dyld_rebase_off > 0 && meta.dyld_rebase_size > 0) {
            const uint8_t* p = slice + meta.dyld_rebase_off;
            const uint8_t* end = p + meta.dyld_rebase_size;
            uint32_t seg_idx = 0;
            uint64_t seg_off = 0;
            uint8_t type = 0;
            auto rebase_at = [&](uint64_t va_slot) {
                uint64_t v = 0;
                std::memcpy(&v, reinterpret_cast<void*>(va_slot), 8);
                v += img.slide;
                std::memcpy(reinterpret_cast<void*>(va_slot), &v, 8);
            };
            bool done = false;
            while (p < end && !done) {
                const uint8_t imm = *p & REBASE_IMMEDIATE_MASK;
                const uint8_t opc = *p & REBASE_OPCODE_MASK;
                ++p;
                switch (opc) {
                case REBASE_OPCODE_DONE:
                    done = true;
                    break;
                case REBASE_OPCODE_SET_TYPE_IMM:
                    type = imm;
                    (void)type;
                    break;
                case REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    seg_idx = imm;
                    seg_off = read_uleb128(p, end);
                    break;
                case REBASE_OPCODE_ADD_ADDR_ULEB:
                    seg_off += read_uleb128(p, end);
                    break;
                case REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
                    seg_off += static_cast<uint64_t>(imm) * 8u;
                    break;
                case REBASE_OPCODE_DO_REBASE_IMM_TIMES:
                    for (uint8_t t = 0; t < imm; ++t) {
                        if (seg_idx < meta.seg_vmaddrs.size()) {
                            rebase_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide);
                        }
                        seg_off += 8u;
                    }
                    break;
                case REBASE_OPCODE_DO_REBASE_ULEB_TIMES: {
                    const uint64_t count = read_uleb128(p, end);
                    for (uint64_t t = 0; t < count; ++t) {
                        if (seg_idx < meta.seg_vmaddrs.size()) {
                            rebase_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide);
                        }
                        seg_off += 8u;
                    }
                    break;
                }
                case REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
                    if (seg_idx < meta.seg_vmaddrs.size()) {
                        rebase_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide);
                    }
                    seg_off += 8u + read_uleb128(p, end);
                    break;
                case REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB: {
                    const uint64_t count = read_uleb128(p, end);
                    const uint64_t skip = read_uleb128(p, end);
                    for (uint64_t t = 0; t < count; ++t) {
                        if (seg_idx < meta.seg_vmaddrs.size()) {
                            rebase_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide);
                        }
                        seg_off += 8u + skip;
                    }
                    break;
                }
                default:
                    done = true;
                    break;
                }
            }
        }

        // Legacy LC_DYLD_INFO / LC_DYLD_INFO_ONLY bind & lazy_bind opcodes
        auto run_bind_stream = [&](uint32_t off, uint32_t sz, bool is_lazy) -> bool {
            if (off == 0 || sz == 0) return true;
            const uint8_t* p = slice + off;
            const uint8_t* end = p + sz;
            uint32_t seg_idx = 0;
            uint64_t seg_off = 0;
            int64_t addend = 0;
            std::string_view sym_name;
            bool is_weak = false;
            auto do_bind_at = [&](uint64_t va_slot) -> bool {
                uint64_t target = sym_name.empty() ? 0 : resolve_symbol_global(sym_name, is_weak);
                if (target == 0 && !is_weak) {
                    out_error = LoadError::UnresolvedSymbol;
                    out_message = "Unresolved legacy Mach-O symbol: " + std::string(sym_name);
                    rollback();
                    return false;
                }
                const uint64_t val = (target != 0) ? (target + static_cast<uint64_t>(addend)) : 0ULL;
                std::memcpy(reinterpret_cast<void*>(va_slot), &val, 8);
                return true;
            };
            while (p < end) {
                const uint8_t imm = *p & BIND_IMMEDIATE_MASK;
                const uint8_t opc = *p & BIND_OPCODE_MASK;
                ++p;
                switch (opc) {
                case BIND_OPCODE_DONE:
                    if (!is_lazy) return true;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                case BIND_OPCODE_SET_TYPE_IMM:
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                    (void)read_uleb128(p, end);
                    break;
                case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM: {
                    is_weak = (imm & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0;
                    const char* s = reinterpret_cast<const char*>(p);
                    sym_name = s;
                    p += sym_name.size() + 1;
                    break;
                }
                case BIND_OPCODE_SET_ADDEND_SLEB:
                    addend = read_sleb128(p, end);
                    break;
                case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    seg_idx = imm;
                    seg_off = read_uleb128(p, end);
                    break;
                case BIND_OPCODE_ADD_ADDR_ULEB:
                    seg_off += read_uleb128(p, end);
                    break;
                case BIND_OPCODE_DO_BIND:
                    if (seg_idx < meta.seg_vmaddrs.size()) {
                        if (!do_bind_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide)) return false;
                    }
                    seg_off += 8u;
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                    if (seg_idx < meta.seg_vmaddrs.size()) {
                        if (!do_bind_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide)) return false;
                    }
                    seg_off += 8u + read_uleb128(p, end);
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                    if (seg_idx < meta.seg_vmaddrs.size()) {
                        if (!do_bind_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide)) return false;
                    }
                    seg_off += 8u + static_cast<uint64_t>(imm) * 8u;
                    break;
                case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB: {
                    const uint64_t count = read_uleb128(p, end);
                    const uint64_t skip = read_uleb128(p, end);
                    for (uint64_t t = 0; t < count; ++t) {
                        if (seg_idx < meta.seg_vmaddrs.size()) {
                            if (!do_bind_at(meta.seg_vmaddrs[seg_idx] + seg_off + img.slide)) return false;
                        }
                        seg_off += 8u + skip;
                    }
                    break;
                }
                default:
                    return true;
                }
            }
            return true;
        };

        if (!run_bind_stream(meta.dyld_bind_off, meta.dyld_bind_size, false)) {
            rollback();
            return false;
        }
        if (!run_bind_stream(meta.dyld_weak_off, meta.dyld_weak_size, false)) {
            rollback();
            return false;
        }
        if (!run_bind_stream(meta.dyld_lazy_off, meta.dyld_lazy_size, true)) {
            rollback();
            return false;
        }

        // Collect S_MOD_INIT_FUNC_POINTERS after chained fixups/rebasing have slid pointers
        for (const auto& [lo, hi] : meta.mod_init_ranges) {
            for (uint64_t va = lo; va + 8 <= hi; va += 8) {
                uint64_t fn = 0;
                std::memcpy(&fn, reinterpret_cast<const void*>(va), 8);
                if (fn != 0) img.init_funcs.push_back(fn);
            }
        }

        // Tag TLV descriptors with owning image's pthread_key slot ID
        if (img.tlv_sec_size > 0 && img.tlv_slot_id != 0) {
            auto* descs = reinterpret_cast<TLVDescriptor*>(img.tlv_sec_va);
            const size_t n_tlv = img.tlv_sec_size / sizeof(TLVDescriptor);
            for (size_t t = 0; t < n_tlv; ++t) {
                descs[t].key = img.tlv_slot_id;
            }
        }

        // Enforce host PROT_READ across __TEXT pages that do not share a 16 KiB boundary page with __DATA*
        if (img.text_high > img.text_low) {
            uint64_t prot_end = img.text_high;
            if (meta.writable_min_va < UINT64_MAX) {
                const uint64_t writable_page = meta.writable_min_va & ~(kPage16K - 1);
                if (writable_page < prot_end) prot_end = writable_page;
            }
            if (prot_end > img.text_low) {
                const size_t prot_len = static_cast<size_t>((prot_end - img.text_low) & ~(kPage16K - 1));
                if (prot_len > 0) {
                    mprotect(reinterpret_cast<void*>(img.text_low), prot_len, PROT_READ);
                }
            }
        }
    }

    return true;
}

}  // namespace

uint64_t MachOLoader::lookup_export(const LoadedImage& image, std::string_view symbol_name) {
    if (image.exports_off == 0 || image.exports_size == 0 || image.mapped_base == nullptr) {
        return 0ULL;
    }
    const uint8_t* trie = image.file_bytes.data() + image.slice_offset + image.exports_off;
    uint64_t off = lookup_export_trie(trie, image.exports_size, symbol_name);
    if (off == 0 && !symbol_name.empty() && symbol_name.front() != '_') {
        std::string underscored("_");
        underscored.append(symbol_name);
        off = lookup_export_trie(trie, image.exports_size, underscored);
    }
    if (off != 0) {
        return reinterpret_cast<uint64_t>(image.mapped_base) + off;
    }
    return 0ULL;
}

bool MachOLoader::load(
    const std::string& executable_path,
    const SymbolResolver& host_resolver,
    LoadedProgram& out_program,
    LoadError& out_error,
    std::string& out_message) {
    out_program = LoadedProgram{};
    size_t first_new = 0;
    size_t main_idx = 0;
    if (!load_images_from_root(
            executable_path,
            dirname_of(executable_path),
            host_resolver,
            out_program,
            first_new,
            main_idx,
            out_error,
            out_message)) {
        return false;
    }
    out_program.entry_rip = out_program.images[main_idx].entry_rip;
    return true;
}

bool MachOLoader::load_dylib(
    const std::string& dylib_path,
    const SymbolResolver& host_resolver,
    LoadedProgram& inout_program,
    size_t& out_first_new_index,
    size_t& out_target_index,
    LoadError& out_error,
    std::string& out_message) {
    const std::string exe_dir = !inout_program.images.empty()
                                    ? dirname_of(inout_program.images[0].path)
                                    : dirname_of(dylib_path);
    return load_images_from_root(
        dylib_path,
        exe_dir,
        host_resolver,
        inout_program,
        out_first_new_index,
        out_target_index,
        out_error,
        out_message);
}

}  // namespace openrosetta::macos
