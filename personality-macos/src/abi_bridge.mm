// Spec: System V AMD64 ABI, Apple ARM64 PCS, Objective-C Runtime ABI, Clang Block ABI
// Spec: ADR-006 (EXP-013 Cached ObjC/Blocks Dispatch, EXP-014 posix_spawn & NSBundle Propagation)

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#include "openrosetta/macos/abi_bridge.hpp"
#include "openrosetta/macos/darwin_syscalls.hpp"
#include "openrosetta/macos/macho_loader.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <err.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <mutex>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <spawn.h>
#include <string>
#include <sys/ioctl.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern char** environ;

namespace openrosetta::macos {

extern "C" uint64_t openrosetta_call_arm64_c(
    void* fn,
    const uint64_t* xregs,
    const double* dregs,
    const uint64_t* stack_words,
    size_t n_stack_words,
    uint64_t* out_extra
);

extern "C" void openrosetta_reverse_entry_asm(void);

namespace {

#include "../generated/sdk_thunk_table.inc"

std::string g_guest_bundle_path;

enum class SpecialKind : uint8_t {
    SdkTable = 0,
    GenericDlSym,
    TlvBootstrap,
    DyldStubBinder,
    StackChkFail,
    Exit,
    Printf,
    Fprintf,
    Sprintf,
    Snprintf,
    Qsort,
    DispatchSync,
    DispatchAsync,
    BlockCopy,
    BlockRelease,
    ObjcMsgSend,
    ObjcMsgSendStret,
    ObjcMsgSendFpret,
    ObjcAllocateClassPair,
    ObjcRegisterClassPair,
    ClassAddMethod,
    ObjcGetClass,
    SelRegisterName,
    ObjcAlloc,
    ObjcAllocInit,
    ObjcOptNew,
    ObjcRetain,
    ObjcRelease,
    ObjcAutoreleasePoolPush,
    ObjcAutoreleasePoolPop,
    PosixSpawn,
    PosixSpawnp,
    Execve,
    CFBundleGetMainBundle,
    PthreadCreate,
    PthreadExit,
    DlOpen,
    DlSym,
    DlClose,
    DlError,
    ChkstkDarwin,
    SprintfChk,
    SnprintfChk,
    PrintfChk,
    FprintfChk,
    Asprintf,
    Err,
    Errx,
    Errc,
    Warn,
    Warnx,
    Warnc,
    Sscanf,
    OpenVariadic,
    FcntlVariadic,
    IoctlVariadic,
    Mergesort,
    Heapsort,
};

struct GuestPthreadArgs {
    GuestThreadSpawner* spawner = nullptr;
    uint64_t start_rip = 0;
    uint64_t arg = 0;
};

void* guest_pthread_trampoline(void* raw) {
    auto* a = static_cast<GuestPthreadArgs*>(raw);
    GuestThreadSpawner* spawner = a->spawner;
    const uint64_t start_rip = a->start_rip;
    const uint64_t arg = a->arg;
    delete a;
    if (spawner == nullptr || !(*spawner)) {
        return nullptr;
    }
    const uint64_t ret = (*spawner)(start_rip, arg, 0ULL, 0ULL);
    return reinterpret_cast<void*>(ret);
}

struct ObjCParsedSig {
    SdkArgClass ret_class = SdkArgClass::Int64;
    uint8_t nargs = 0;  // excluding self, _cmd
    SdkArgClass args[10]{};
    uint8_t arg_struct_words[10]{};
};

enum class ReverseKind : uint8_t {
    QsortCmp = 0,
    BlockInvoke,
    BlockCopy,
    BlockDispose,
    ObjcImp,
};

struct ReverseStubCtx {
    ReverseKind kind = ReverseKind::QsortCmp;
    uint64_t guest_rip = 0;
    ObjCParsedSig objc_sig{};
    std::function<void(uint64_t, core::CPUState&)>* invoker = nullptr;
};

bool is_known_data_symbol(std::string_view name) {
    if (name.starts_with("_OBJC_CLASS_$_") ||
        name.starts_with("_OBJC_METACLASS_$_") ||
        name.starts_with("_OBJC_IVAR_$_")) {
        return true;
    }
    static constexpr std::string_view kDataNames[] = {
        "__DefaultRuneLocale",
        "___mb_cur_max",
        "_optind",
        "_optarg",
        "_opterr",
        "_optopt",
        "_optreset",
        "_suboptarg",
        "_mach_task_self_",
        "_tzname",
        "_timezone",
        "_daylight",
        "___stdinp",
        "___stdoutp",
        "___stderrp",
        "___stack_chk_guard",
        "___CFConstantStringClassReference",
        "__NSConcreteStackBlock",
        "__NSConcreteGlobalBlock",
        "__NSConcreteMallocBlock",
        "__objc_empty_cache",
        "_kCFAllocatorDefault",
        "_kCFAllocatorNull",
        "_kCFBooleanTrue",
        "_kCFBooleanFalse",
        "_kCFTypeArrayCallBacks",
        "_kCFTypeDictionaryKeyCallBacks",
        "_kCFTypeDictionaryValueCallBacks",
        "_kIOMainPortDefault",
        "_kIOMasterPortDefault",
        "_kSecClass",
        "_kSecReturnData",
        "_kSecRandomDefault",
        "_CGRectZero",
        "_CGRectNull",
        "_CGPointZero",
        "_CGSizeZero",
        "_NSApp",
        "_NSZeroRect",
        "_NSZeroPoint",
        "_NSZeroSize",
        "_NSDefaultRunLoopMode",
        "_NSRunLoopCommonModes",
        "_dispatch_main_q",
        "_environ",
    };
    for (std::string_view s : kDataNames) {
        if (name == s) return true;
    }
    return false;
}

bool is_host_data_pointer(void* ptr) {
    if (ptr == nullptr) return false;
    mach_vm_address_t addr = reinterpret_cast<mach_vm_address_t>(ptr);
    mach_vm_size_t size = 0;
    natural_t depth = 16;
    vm_region_submap_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t kr = mach_vm_region_recurse(
        mach_task_self(), &addr, &size, &depth,
        reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
    if (kr != KERN_SUCCESS || addr > reinterpret_cast<mach_vm_address_t>(ptr)) {
        return false;
    }
    return (info.protection & VM_PROT_EXECUTE) == 0;
}

std::string_view strip_abi_suffix(std::string_view name) {
    if (name.starts_with("_OBJC_")) return name;
    const size_t pos = name.find('$');
    return (pos != std::string_view::npos) ? name.substr(0, pos) : name;
}

std::pair<size_t, size_t> objc_encoded_type_size_align(const char*& p) {
    while (*p == 'r' || *p == 'n' || *p == 'N' || *p == 'o' || *p == 'O' || *p == 'R' || *p == 'V') ++p;
    if (!*p) return {8, 8};
    const char c = *p++;
    switch (c) {
    case 'c': case 'C': case 'B': return {1, 1};
    case 's': case 'S': return {2, 2};
    case 'i': case 'I': case 'f': return {4, 4};
    case 'l': case 'L': case 'q': case 'Q': case 'd':
    case ':': case '#': case '*': case '?': case 'v':
        return {8, 8};
    case '@':
        if (*p == '?') ++p;
        if (*p == '"') {
            ++p;
            while (*p && *p != '"') ++p;
            if (*p == '"') ++p;
        }
        return {8, 8};
    case '^':
        if (*p == '{' || *p == '(' || *p == '[') {
            --p;
            const char open = *++p;
            const char close = (open == '{') ? '}' : ((open == '(') ? ')' : ']');
            int depth = 1;
            ++p;
            while (*p && depth > 0) {
                if (*p == open) ++depth;
                else if (*p == close) --depth;
                ++p;
            }
        } else if (*p && (*p < '0' || *p > '9')) {
            ++p;
        }
        return {8, 8};
    case '{': {
        while (*p && *p != '=' && *p != '}') ++p;
        if (*p != '=') {
            if (*p == '}') ++p;
            return {8, 8};
        }
        ++p;
        size_t off = 0;
        size_t max_align = 1;
        while (*p && *p != '}') {
            auto [fsz, falign] = objc_encoded_type_size_align(p);
            if (falign > 1) off = (off + falign - 1) & ~(falign - 1);
            off += fsz;
            if (falign > max_align) max_align = falign;
        }
        if (*p == '}') ++p;
        if (max_align > 1) off = (off + max_align - 1) & ~(max_align - 1);
        return {off > 0 ? off : 8, max_align};
    }
    case '(': {
        while (*p && *p != '=' && *p != ')') ++p;
        if (*p != '=') {
            if (*p == ')') ++p;
            return {8, 8};
        }
        ++p;
        size_t max_sz = 0;
        size_t max_align = 1;
        while (*p && *p != ')') {
            auto [fsz, falign] = objc_encoded_type_size_align(p);
            if (fsz > max_sz) max_sz = fsz;
            if (falign > max_align) max_align = falign;
        }
        if (*p == ')') ++p;
        return {max_sz > 0 ? max_sz : 8, max_align};
    }
    case '[': {
        size_t count = 0;
        while (*p >= '0' && *p <= '9') {
            count = count * 10 + static_cast<size_t>(*p - '0');
            ++p;
        }
        auto [esz, ealign] = objc_encoded_type_size_align(p);
        while (*p && *p != ']') ++p;
        if (*p == ']') ++p;
        return {count * esz, ealign};
    }
    default:
        return {8, 8};
    }
}

const SdkThunkDesc* lookup_sdk_desc(std::string_view sym) {
    const size_t n = sizeof(kGeneratedSdkThunks) / sizeof(kGeneratedSdkThunks[0]);
    const auto* begin = kGeneratedSdkThunks;
    const auto* end = begin + n;
    auto it = std::lower_bound(begin, end, sym, [](const SdkThunkDesc& d, std::string_view s) {
        return std::string_view(d.symbol) < s;
    });
    if (it != end && std::string_view(it->symbol) == sym) return it;
    return nullptr;
}

bool parse_objc_type_encoding(const char* enc, ObjCParsedSig& out) {
    if (!enc) return false;
    out = ObjCParsedSig{};
    const char* p = enc;

    auto skip_balanced = [&](char open, char close) {
        int depth = 0;
        while (*p) {
            if (*p == open) ++depth;
            else if (*p == close) {
                --depth;
                if (depth == 0) {
                    ++p;
                    break;
                }
            }
            ++p;
        }
    };

    // Skip qualifiers
    while (*p == 'r' || *p == 'n' || *p == 'N' || *p == 'o' || *p == 'O' || *p == 'R' || *p == 'V') ++p;

    if (std::strncmp(p, "{CGRect=", 8) == 0 || std::strncmp(p, "{_NSRect=", 9) == 0 ||
        std::strncmp(p, "{?=dddd}", 8) == 0) {
        out.ret_class = SdkArgClass::Hfa4Double;
        skip_balanced('{', '}');
    } else if (std::strncmp(p, "{CGPoint=", 9) == 0 || std::strncmp(p, "{CGSize=", 8) == 0 ||
               std::strncmp(p, "{CGVector=", 10) == 0 ||
               std::strncmp(p, "{_NSPoint=", 10) == 0 || std::strncmp(p, "{_NSSize=", 9) == 0) {
        out.ret_class = SdkArgClass::Hfa2Double;
        skip_balanced('{', '}');
    } else if (*p == 'd') {
        out.ret_class = SdkArgClass::Float64;
        ++p;
    } else if (*p == 'f') {
        out.ret_class = SdkArgClass::Float32;
        ++p;
    } else if (*p == 'v') {
        out.ret_class = SdkArgClass::Void;
        ++p;
    } else {
        out.ret_class = SdkArgClass::Int64;
        if (*p == '{') skip_balanced('{', '}');
        else if (*p == '(') skip_balanced('(', ')');
        else {
            while (*p && (*p < '0' || *p > '9')) ++p;
        }
    }
    while (*p >= '0' && *p <= '9') ++p;

    int slot = 0;
    while (*p) {
        while (*p == 'r' || *p == 'n' || *p == 'N' || *p == 'o' || *p == 'O' || *p == 'R' || *p == 'V') ++p;
        if (!*p) break;
        SdkArgClass cls = SdkArgClass::Int64;
        uint8_t struct_words = 0;
        if (*p == '{') {
            if (std::strncmp(p, "{CGRect=", 8) == 0 || std::strncmp(p, "{_NSRect=", 9) == 0 ||
                std::strncmp(p, "{?=dddd}", 8) == 0) {
                cls = SdkArgClass::Hfa4Double;
            } else if (std::strncmp(p, "{CGPoint=", 9) == 0 || std::strncmp(p, "{CGSize=", 8) == 0 ||
                       std::strncmp(p, "{CGVector=", 10) == 0 ||
                       std::strncmp(p, "{_NSPoint=", 10) == 0 || std::strncmp(p, "{_NSSize=", 9) == 0) {
                cls = SdkArgClass::Hfa2Double;
            } else {
                const char* sp = p;
                auto [ssz, malign] = objc_encoded_type_size_align(sp);
                (void)malign;
                if (ssz > 16u) {
                    cls = SdkArgClass::IndirectStruct;
                    struct_words = static_cast<uint8_t>((ssz + 7u) / 8u);
                } else if (ssz > 8u) {
                    cls = SdkArgClass::Pair64;
                }
            }
            skip_balanced('{', '}');
        } else if (*p == 'd') {
            cls = SdkArgClass::Float64;
            ++p;
        } else if (*p == 'f') {
            cls = SdkArgClass::Float32;
            ++p;
        } else if (*p == '^') {
            cls = SdkArgClass::Ptr;
            ++p;
            if (*p == '{') skip_balanced('{', '}');
            else if (*p && (*p < '0' || *p > '9')) ++p;
        } else {
            cls = SdkArgClass::Int64;
            if (*p == '@') {
                ++p;
                if (*p == '?') ++p;  // Block '@?'
            } else {
                ++p;
            }
        }
        while (*p >= '0' && *p <= '9') ++p;
        if (slot >= 2 && out.nargs < 10) {
            out.args[out.nargs] = cls;
            out.arg_struct_words[out.nargs] = struct_words;
            ++out.nargs;
        }
        ++slot;
    }
    return true;
}

struct GuestObjCClass {
    uint64_t isa;
    uint64_t superclass;
    uint64_t cache;
    uint64_t vtable;
    uint64_t data;
};

struct GuestObjCClassRO {
    uint32_t flags;
    uint32_t instanceStart;
    uint32_t instanceSize;
    uint32_t reserved;
    uint64_t ivarLayout;
    uint64_t name;
    uint64_t baseMethods;
};

struct GuestObjCMethodList {
    uint32_t entsizeAndFlags;
    uint32_t count;
};

struct GuestObjCMethod {
    uint64_t name;
    uint64_t types;
    uint64_t imp;
};

struct GuestBlockDescriptor2 {
    uint64_t reserved;
    uint64_t size;
    uint64_t copy_helper;
    uint64_t dispose_helper;
};

struct GuestBlockLiteral {
    uint64_t isa;
    int32_t flags;
    int32_t reserved;
    uint64_t invoke;
    uint64_t descriptor;
};

constexpr int32_t kBlockHasCopyDispose = (1 << 25);

void emit_mov64_jit(uint32_t* p, uint32_t reg, uint64_t imm) {
    p[0] = 0xD2800000u | (static_cast<uint32_t>((imm >> 0) & 0xFFFFu) << 5) | reg;
    p[1] = 0xF2A00000u | (static_cast<uint32_t>((imm >> 16) & 0xFFFFu) << 5) | reg;
    p[2] = 0xF2C00000u | (static_cast<uint32_t>((imm >> 32) & 0xFFFFu) << 5) | reg;
    p[3] = 0xF2E00000u | (static_cast<uint32_t>((imm >> 48) & 0xFFFFu) << 5) | reg;
}

}  // namespace

extern "C" void openrosetta_reverse_dispatch(
    void* raw_ctx, const uint64_t* xregs, const double* dregs, uint64_t* out_ret) {
    const auto* ctx = static_cast<const ReverseStubCtx*>(raw_ctx);
    std::memset(out_ret, 0, sizeof(uint64_t) * 5u);
    if (ctx == nullptr || ctx->invoker == nullptr) return;

    core::CPUState gst{};
    gst.rflags = core::rflags::RESERVED1 | core::rflags::IF;
    gst.mxcsr = 0x1F80u;

    if (ctx->kind == ReverseKind::QsortCmp) {
        gst.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = xregs[0];
        gst.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = xregs[1];
        (*ctx->invoker)(ctx->guest_rip, gst);
        out_ret[0] = gst.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
        return;
    }

    if (ctx->kind == ReverseKind::BlockInvoke || ctx->kind == ReverseKind::BlockDispose) {
        gst.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = xregs[0];
        (*ctx->invoker)(ctx->guest_rip, gst);
        out_ret[0] = gst.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
        return;
    }

    if (ctx->kind == ReverseKind::BlockCopy) {
        gst.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = xregs[0];
        gst.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = xregs[1];
        (*ctx->invoker)(ctx->guest_rip, gst);
        out_ret[0] = gst.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
        return;
    }

    // ReverseKind::ObjcImp
    double sret_hfa[4]{};
    static constexpr core::X86Reg kGpOrder[6] = {
        core::X86Reg::RDI, core::X86Reg::RSI, core::X86Reg::RDX,
        core::X86Reg::RCX, core::X86Reg::R8, core::X86Reg::R9,
    };
    int gp_dst = 0;
    if (ctx->objc_sig.ret_class == SdkArgClass::Hfa4Double) {
        gst.gpr[static_cast<uint8_t>(kGpOrder[gp_dst++])] = reinterpret_cast<uint64_t>(sret_hfa);
    }
    gst.gpr[static_cast<uint8_t>(kGpOrder[gp_dst++])] = xregs[0];  // self
    gst.gpr[static_cast<uint8_t>(kGpOrder[gp_dst++])] = xregs[1];  // _cmd

    int arm_gp = 2;
    int arm_fp = 0;
    int xmm_dst = 0;
    for (uint8_t i = 0; i < ctx->objc_sig.nargs; ++i) {
        const SdkArgClass cls = ctx->objc_sig.args[i];
        if (cls == SdkArgClass::Float64 || cls == SdkArgClass::Float32) {
            if (arm_fp < 8 && xmm_dst < 8) {
                std::memcpy(gst.ymm[xmm_dst++], &dregs[arm_fp++], 8);
            }
        } else {
            if (arm_gp < 8 && gp_dst < 6) {
                gst.gpr[static_cast<uint8_t>(kGpOrder[gp_dst++])] = xregs[arm_gp++];
            }
        }
    }

    (*ctx->invoker)(ctx->guest_rip, gst);

    if (ctx->objc_sig.ret_class == SdkArgClass::Hfa4Double) {
        std::memcpy(out_ret + 1, sret_hfa, sizeof(sret_hfa));
        out_ret[0] = reinterpret_cast<uint64_t>(sret_hfa);
    } else if (ctx->objc_sig.ret_class == SdkArgClass::Float64 ||
               ctx->objc_sig.ret_class == SdkArgClass::Float32) {
        std::memcpy(out_ret + 1, gst.ymm[0], 8);
    } else {
        out_ret[0] = gst.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
    }
}

struct AbiBridge::Impl {
    struct ThunkEntry {
        std::string name;
        SpecialKind kind = SpecialKind::SdkTable;
        void* host_fn = nullptr;
        const SdkThunkDesc* sdk = nullptr;
    };

    struct GuestDlHandle {
        uint64_t handle = 0;
        std::string path;
        size_t image_index = 0;
        uint32_t refcount = 0;
    };

    core::JitArena& reverse_arena;
    GuestCallbackInvoker invoker;
    std::function<void()> on_concurrency;
    GuestThreadSpawner thread_spawner;
    GuestDylibLoader dylib_loader;
    GuestExportLookup guest_export_lookup;
    const LoadedProgram* program = nullptr;
    std::string guest_exe_path;

    std::vector<ThunkEntry> thunks;
    std::unordered_map<std::string, uint64_t> sym_to_va;
    std::unordered_map<uint64_t, ObjCParsedSig> objc_sig_cache;  // keyed by (uint64_t)Method
    std::unordered_map<uint64_t, void*> guest_objc_classes;      // guest Class VA -> host Class ptr
    std::unordered_map<uint64_t, void*> reverse_cache;
    std::unordered_set<uint64_t> reverse_tramps;
    std::vector<std::unique_ptr<ReverseStubCtx>> reverse_ctxs;
    std::vector<GuestDlHandle> guest_dl_handles;
    std::unordered_map<void*, uint32_t> host_dl_handles;
    std::string last_dlerror;
    std::string dlerror_buf;
    std::mutex mu;

    static constexpr uint64_t kGuestDlHandleSelf = 0x7FF100000000ULL;
    static constexpr uint64_t kGuestDlHandleBase = 0x7FF100000000ULL;
    static constexpr uint64_t kGuestDlHandleLimit = 0x7FF200000000ULL;

    Impl(core::JitArena& arena, GuestCallbackInvoker inv)
        : reverse_arena(arena), invoker(std::move(inv)) {}

    void set_dlerror(std::string msg) {
        std::lock_guard<std::mutex> lk(mu);
        last_dlerror = std::move(msg);
    }

    uint64_t resolve_symbol_locked(std::string_view name, bool is_weak);
    uint64_t register_resolved_fn_locked(const std::string& key, SpecialKind kind, void* host_fn, const SdkThunkDesc* sdk);

    uint64_t remap_objc_receiver(uint64_t raw) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = guest_objc_classes.find(raw);
        if (it != guest_objc_classes.end()) return reinterpret_cast<uint64_t>(it->second);
        return raw;
    }

    void dispatch_objc(core::CPUState& st, bool is_stret, void* send_fn);

    void* get_or_create_reverse_stub(ReverseKind kind, uint64_t guest_rip, const ObjCParsedSig* sig = nullptr) {
        std::lock_guard<std::mutex> lk(mu);
        const uint64_t key = (guest_rip ^ (static_cast<uint64_t>(kind) << 56));
        if (auto it = reverse_cache.find(key); it != reverse_cache.end()) {
            return it->second;
        }
        auto ctx = std::make_unique<ReverseStubCtx>();
        ctx->kind = kind;
        ctx->guest_rip = guest_rip;
        if (sig) ctx->objc_sig = *sig;
        ctx->invoker = &invoker;

        uint32_t stub_words[9]{};
        emit_mov64_jit(&stub_words[0], 17u, reinterpret_cast<uint64_t>(ctx.get()));
        emit_mov64_jit(&stub_words[4], 16u, reinterpret_cast<uint64_t>(&openrosetta_reverse_entry_asm));
        stub_words[8] = 0xD61F0200u;  // br x16

        void* code = reverse_arena.publish_code(stub_words, 9);
        if (code == nullptr) return nullptr;
        reverse_ctxs.push_back(std::move(ctx));
        reverse_cache[key] = code;
        reverse_tramps.insert(reinterpret_cast<uint64_t>(code));
        return code;
    }

    void wrap_guest_block(GuestBlockLiteral* blk) {
        if (!blk || blk->invoke == 0) return;
        {
            std::lock_guard<std::mutex> lk(mu);
            if (reverse_tramps.contains(blk->invoke)) return;
        }

        void* tramp = get_or_create_reverse_stub(ReverseKind::BlockInvoke, blk->invoke);
        if (tramp != nullptr) {
            blk->invoke = reinterpret_cast<uint64_t>(tramp);
        }
        if ((blk->flags & kBlockHasCopyDispose) != 0 && blk->descriptor != 0) {
            auto* desc = reinterpret_cast<GuestBlockDescriptor2*>(blk->descriptor);
            bool has_copy = false, has_disp = false;
            {
                std::lock_guard<std::mutex> lk(mu);
                has_copy = reverse_tramps.contains(desc->copy_helper);
                has_disp = reverse_tramps.contains(desc->dispose_helper);
            }
            if (desc->copy_helper != 0 && !has_copy) {
                void* ctr = get_or_create_reverse_stub(ReverseKind::BlockCopy, desc->copy_helper);
                if (ctr != nullptr) desc->copy_helper = reinterpret_cast<uint64_t>(ctr);
            }
            if (desc->dispose_helper != 0 && !has_disp) {
                void* dtr = get_or_create_reverse_stub(ReverseKind::BlockDispose, desc->dispose_helper);
                if (dtr != nullptr) desc->dispose_helper = reinterpret_cast<uint64_t>(dtr);
            }
        }
    }
};

AbiBridge::AbiBridge(core::JitArena& reverse_jit_arena, GuestCallbackInvoker invoker)
    : impl_(new Impl(reverse_jit_arena, std::move(invoker))) {}

AbiBridge::~AbiBridge() {
    delete impl_;
    impl_ = nullptr;
}

void AbiBridge::set_on_concurrency_callback(std::function<void()> cb) {
    impl_->on_concurrency = std::move(cb);
}

void AbiBridge::set_thread_spawner(GuestThreadSpawner spawner) {
    impl_->thread_spawner = std::move(spawner);
}

void AbiBridge::set_dylib_loader(GuestDylibLoader loader) {
    impl_->dylib_loader = std::move(loader);
}

void AbiBridge::set_guest_export_lookup(GuestExportLookup lookup) {
    impl_->guest_export_lookup = std::move(lookup);
}

void AbiBridge::register_loaded_image(const LoadedImage& img) {
    // 1. Unique all __DATA,__objc_selrefs slots via native sel_registerName()
    for (const auto& [va, sz] : img.objc_selrefs_sections) {
        auto* slots = reinterpret_cast<uint64_t*>(va);
        const size_t cnt = sz / sizeof(uint64_t);
        for (size_t i = 0; i < cnt; ++i) {
            if (slots[i] != 0) {
                const char* sname = reinterpret_cast<const char*>(slots[i]);
                slots[i] = reinterpret_cast<uint64_t>(sel_registerName(sname));
            }
        }
    }

    // 2. Register guest Objective-C classes from __objc_classlist
    for (const auto& [va, sz] : img.objc_classlist_sections) {
        const auto* cls_ptrs = reinterpret_cast<const uint64_t*>(va);
        const size_t cnt = sz / sizeof(uint64_t);
        for (size_t i = 0; i < cnt; ++i) {
            const uint64_t guest_cls_va = cls_ptrs[i];
            if (guest_cls_va == 0) continue;
            const auto* gc = reinterpret_cast<const GuestObjCClass*>(guest_cls_va);
            const uint64_t ro_va = gc->data & ~7ULL;
            if (ro_va == 0) continue;
            const auto* ro = reinterpret_cast<const GuestObjCClassRO*>(ro_va);
            if (ro->name == 0) continue;
            const char* cname = reinterpret_cast<const char*>(ro->name);
            Class host_cls = objc_lookUpClass(cname);
            if (host_cls == Nil) {
                Class super_cls = (gc->superclass != 0)
                                      ? (__bridge Class)reinterpret_cast<void*>(gc->superclass)
                                      : [NSObject class];
                host_cls = objc_allocateClassPair(super_cls, cname, 0);
                if (host_cls != Nil) {
                    if (ro->baseMethods >= img.vm_base + img.slide + 0x100ULL) {
                        const auto* ml = reinterpret_cast<const GuestObjCMethodList*>(ro->baseMethods);
                        const uint32_t esize = ml->entsizeAndFlags & 0xFFFFu & ~3u;
                        if (esize == sizeof(GuestObjCMethod)) {
                            const auto* methods = reinterpret_cast<const GuestObjCMethod*>(ml + 1);
                            for (uint32_t m = 0; m < ml->count; ++m) {
                                if (methods[m].name == 0 || methods[m].types == 0 || methods[m].imp == 0) continue;
                                const char* mname = reinterpret_cast<const char*>(methods[m].name);
                                const char* mtypes = reinterpret_cast<const char*>(methods[m].types);
                                ObjCParsedSig sig{};
                                parse_objc_type_encoding(mtypes, sig);
                                void* tramp = impl_->get_or_create_reverse_stub(
                                    ReverseKind::ObjcImp, methods[m].imp, &sig);
                                if (tramp != nullptr) {
                                    class_addMethod(host_cls, sel_registerName(mname),
                                                    reinterpret_cast<IMP>(tramp), mtypes);
                                }
                            }
                        }
                    }
                    objc_registerClassPair(host_cls);
                }
            }
            if (host_cls != Nil) {
                std::lock_guard<std::mutex> lk(impl_->mu);
                impl_->guest_objc_classes[guest_cls_va] = (__bridge void*)host_cls;
            }
        }
    }
}

void AbiBridge::set_program_context(const LoadedProgram* prog, const std::string& guest_exe_path) {
    impl_->program = prog;
    impl_->guest_exe_path = guest_exe_path;
    if (prog == nullptr) return;

    for (const auto& img : prog->images) {
        register_loaded_image(img);
    }
}

uint64_t AbiBridge::Impl::register_resolved_fn_locked(
    const std::string& key, SpecialKind kind, void* host_fn, const SdkThunkDesc* sdk) {
    if (auto it = sym_to_va.find(key); it != sym_to_va.end()) {
        return it->second;
    }
    ThunkEntry te{};
    te.name = key;
    te.kind = kind;
    te.host_fn = host_fn;
    te.sdk = sdk;
    const uint64_t va = AbiBridge::kThunkBase + static_cast<uint64_t>(thunks.size()) * AbiBridge::kThunkStride;
    thunks.push_back(std::move(te));
    sym_to_va[key] = va;
    return va;
}

uint64_t AbiBridge::resolve_symbol(std::string_view name, bool is_weak) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->resolve_symbol_locked(name, is_weak);
}

uint64_t AbiBridge::Impl::resolve_symbol_locked(std::string_view name, bool is_weak) {
    (void)is_weak;
    // 1. Direct data symbol binding (never wrap in a function thunk)
    if (is_known_data_symbol(name)) {
        if (name.starts_with("_OBJC_CLASS_$_")) {
            std::string cls(name.substr(14));
            Class c = objc_lookUpClass(cls.c_str());
            return reinterpret_cast<uint64_t>((__bridge void*)c);
        }
        if (name.starts_with("_OBJC_METACLASS_$_")) {
            std::string cls(name.substr(18));
            Class mc = objc_getMetaClass(cls.c_str());
            return reinterpret_cast<uint64_t>((__bridge void*)mc);
        }
        std::string lookup = (!name.empty() && name[0] == '_') ? std::string(name.substr(1)) : std::string(name);
        void* sym = dlsym(RTLD_DEFAULT, lookup.c_str());
        if (sym == nullptr) {
            std::string stripped = std::string(strip_abi_suffix(lookup));
            if (stripped != lookup) {
                sym = dlsym(RTLD_DEFAULT, stripped.c_str());
            }
        }
        return reinterpret_cast<uint64_t>(sym);
    }

    std::string key(name);
    if (auto it = sym_to_va.find(key); it != sym_to_va.end()) {
        return it->second;
    }

    const std::string_view base_name = strip_abi_suffix(name);
    ThunkEntry te{};
    te.name = key;

    if (name == "__tlv_bootstrap" || name == "___tlv_bootstrap") {
        te.kind = SpecialKind::TlvBootstrap;
    } else if (name == "dyld_stub_binder") {
        te.kind = SpecialKind::DyldStubBinder;
    } else if (name == "___stack_chk_fail") {
        te.kind = SpecialKind::StackChkFail;
    } else if (name == "____chkstk_darwin" || name == "___chkstk_darwin") {
        te.kind = SpecialKind::ChkstkDarwin;
    } else if (base_name == "_exit" || base_name == "__exit") {
        te.kind = SpecialKind::Exit;
    } else if (base_name == "_pthread_create") {
        te.kind = SpecialKind::PthreadCreate;
    } else if (base_name == "_pthread_exit") {
        te.kind = SpecialKind::PthreadExit;
    } else if (base_name == "_dlopen") {
        te.kind = SpecialKind::DlOpen;
    } else if (base_name == "_dlsym") {
        te.kind = SpecialKind::DlSym;
    } else if (base_name == "_dlclose") {
        te.kind = SpecialKind::DlClose;
    } else if (base_name == "_dlerror") {
        te.kind = SpecialKind::DlError;
    } else if (base_name == "_printf") {
        te.kind = SpecialKind::Printf;
        te.host_fn = reinterpret_cast<void*>(&std::printf);
    } else if (base_name == "_fprintf") {
        te.kind = SpecialKind::Fprintf;
        te.host_fn = reinterpret_cast<void*>(&std::fprintf);
    } else if (base_name == "_sprintf") {
        te.kind = SpecialKind::Sprintf;
        te.host_fn = dlsym(RTLD_DEFAULT, "sprintf");
    } else if (base_name == "_snprintf") {
        te.kind = SpecialKind::Snprintf;
        te.host_fn = reinterpret_cast<void*>(&std::snprintf);
    } else if (base_name == "___sprintf_chk") {
        te.kind = SpecialKind::SprintfChk;
        te.host_fn = dlsym(RTLD_DEFAULT, "__sprintf_chk");
    } else if (base_name == "___snprintf_chk") {
        te.kind = SpecialKind::SnprintfChk;
        te.host_fn = dlsym(RTLD_DEFAULT, "__snprintf_chk");
    } else if (base_name == "___printf_chk") {
        te.kind = SpecialKind::PrintfChk;
        te.host_fn = dlsym(RTLD_DEFAULT, "__printf_chk");
    } else if (base_name == "___fprintf_chk") {
        te.kind = SpecialKind::FprintfChk;
        te.host_fn = dlsym(RTLD_DEFAULT, "__fprintf_chk");
    } else if (base_name == "_asprintf") {
        te.kind = SpecialKind::Asprintf;
        te.host_fn = dlsym(RTLD_DEFAULT, "asprintf");
    } else if (base_name == "_err") {
        te.kind = SpecialKind::Err;
        te.host_fn = reinterpret_cast<void*>(&err);
    } else if (base_name == "_errx") {
        te.kind = SpecialKind::Errx;
        te.host_fn = reinterpret_cast<void*>(&errx);
    } else if (base_name == "_errc") {
        te.kind = SpecialKind::Errc;
        te.host_fn = reinterpret_cast<void*>(&errc);
    } else if (base_name == "_warn") {
        te.kind = SpecialKind::Warn;
        te.host_fn = reinterpret_cast<void*>(&warn);
    } else if (base_name == "_warnx") {
        te.kind = SpecialKind::Warnx;
        te.host_fn = reinterpret_cast<void*>(&warnx);
    } else if (base_name == "_warnc") {
        te.kind = SpecialKind::Warnc;
        te.host_fn = reinterpret_cast<void*>(&warnc);
    } else if (base_name == "_sscanf") {
        te.kind = SpecialKind::Sscanf;
        te.host_fn = reinterpret_cast<void*>(&std::sscanf);
    } else if (base_name == "_open") {
        te.kind = SpecialKind::OpenVariadic;
        std::string lookup = (!name.empty() && name[0] == '_') ? std::string(name.substr(1)) : key;
        te.host_fn = dlsym(RTLD_DEFAULT, lookup.c_str());
        if (!te.host_fn) te.host_fn = dlsym(RTLD_DEFAULT, "open");
    } else if (base_name == "_fcntl") {
        te.kind = SpecialKind::FcntlVariadic;
        std::string lookup = (!name.empty() && name[0] == '_') ? std::string(name.substr(1)) : key;
        te.host_fn = dlsym(RTLD_DEFAULT, lookup.c_str());
        if (!te.host_fn) te.host_fn = dlsym(RTLD_DEFAULT, "fcntl");
    } else if (base_name == "_ioctl") {
        te.kind = SpecialKind::IoctlVariadic;
        te.host_fn = dlsym(RTLD_DEFAULT, "ioctl");
    } else if (base_name == "_qsort") {
        te.kind = SpecialKind::Qsort;
        te.host_fn = reinterpret_cast<void*>(&std::qsort);
    } else if (base_name == "_mergesort") {
        te.kind = SpecialKind::Mergesort;
        te.host_fn = dlsym(RTLD_DEFAULT, "mergesort");
    } else if (base_name == "_heapsort") {
        te.kind = SpecialKind::Heapsort;
        te.host_fn = dlsym(RTLD_DEFAULT, "heapsort");
    } else if (base_name == "_dispatch_sync") {
        te.kind = SpecialKind::DispatchSync;
        te.host_fn = reinterpret_cast<void*>(&dispatch_sync);
    } else if (base_name == "_dispatch_async") {
        te.kind = SpecialKind::DispatchAsync;
        te.host_fn = reinterpret_cast<void*>(&dispatch_async);
    } else if (base_name == "__Block_copy") {
        te.kind = SpecialKind::BlockCopy;
        te.host_fn = dlsym(RTLD_DEFAULT, "_Block_copy");
    } else if (base_name == "__Block_release") {
        te.kind = SpecialKind::BlockRelease;
        te.host_fn = dlsym(RTLD_DEFAULT, "_Block_release");
    } else if (base_name == "_objc_msgSend") {
        te.kind = SpecialKind::ObjcMsgSend;
        te.host_fn = reinterpret_cast<void*>(&objc_msgSend);
    } else if (base_name == "_objc_msgSend_stret") {
        te.kind = SpecialKind::ObjcMsgSendStret;
        te.host_fn = reinterpret_cast<void*>(&objc_msgSend);
    } else if (base_name == "_objc_msgSend_fpret") {
        te.kind = SpecialKind::ObjcMsgSendFpret;
        te.host_fn = reinterpret_cast<void*>(&objc_msgSend);
    } else if (base_name == "_objc_allocateClassPair") {
        te.kind = SpecialKind::ObjcAllocateClassPair;
        te.host_fn = reinterpret_cast<void*>(&objc_allocateClassPair);
    } else if (base_name == "_objc_registerClassPair") {
        te.kind = SpecialKind::ObjcRegisterClassPair;
        te.host_fn = reinterpret_cast<void*>(&objc_registerClassPair);
    } else if (base_name == "_class_addMethod") {
        te.kind = SpecialKind::ClassAddMethod;
        te.host_fn = reinterpret_cast<void*>(&class_addMethod);
    } else if (base_name == "_objc_getClass") {
        te.kind = SpecialKind::ObjcGetClass;
    } else if (base_name == "_sel_registerName") {
        te.kind = SpecialKind::SelRegisterName;
    } else if (base_name == "_objc_alloc") {
        te.kind = SpecialKind::ObjcAlloc;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_alloc");
    } else if (base_name == "_objc_alloc_init") {
        te.kind = SpecialKind::ObjcAllocInit;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_alloc_init");
    } else if (base_name == "_objc_opt_new") {
        te.kind = SpecialKind::ObjcOptNew;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_opt_new");
    } else if (base_name == "_objc_retain") {
        te.kind = SpecialKind::ObjcRetain;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_retain");
    } else if (base_name == "_objc_release") {
        te.kind = SpecialKind::ObjcRelease;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_release");
    } else if (base_name == "_objc_autoreleasePoolPush") {
        te.kind = SpecialKind::ObjcAutoreleasePoolPush;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_autoreleasePoolPush");
    } else if (base_name == "_objc_autoreleasePoolPop") {
        te.kind = SpecialKind::ObjcAutoreleasePoolPop;
        te.host_fn = dlsym(RTLD_DEFAULT, "objc_autoreleasePoolPop");
    } else if (base_name == "_posix_spawn") {
        te.kind = SpecialKind::PosixSpawn;
    } else if (base_name == "_posix_spawnp") {
        te.kind = SpecialKind::PosixSpawnp;
    } else if (base_name == "_execve") {
        te.kind = SpecialKind::Execve;
    } else if (base_name == "_CFBundleGetMainBundle") {
        te.kind = SpecialKind::CFBundleGetMainBundle;
    } else {
        std::string lookup = (!name.empty() && name[0] == '_') ? std::string(name.substr(1)) : key;
        void* sym = dlsym(RTLD_DEFAULT, lookup.c_str());
        if (sym == nullptr) {
            std::string stripped = std::string(strip_abi_suffix(lookup));
            if (stripped != lookup) {
                sym = dlsym(RTLD_DEFAULT, stripped.c_str());
            }
        }
        if (sym == nullptr) {
            return 0ULL;
        }
        if (is_host_data_pointer(sym)) {
            return reinterpret_cast<uint64_t>(sym);
        }
        te.host_fn = sym;
        te.sdk = lookup_sdk_desc(name);
        if (te.sdk == nullptr && base_name != name) {
            te.sdk = lookup_sdk_desc(base_name);
        }
        te.kind = (te.sdk != nullptr) ? SpecialKind::SdkTable : SpecialKind::GenericDlSym;
    }

    const uint64_t va = kThunkBase + static_cast<uint64_t>(thunks.size()) * kThunkStride;
    thunks.push_back(std::move(te));
    sym_to_va[key] = va;
    return va;
}

namespace {

void collect_printf_varargs(
    const char* fmt,
    const core::CPUState& st,
    int gp_idx,
    int xmm_idx,
    const uint64_t* guest_stack,
    int& stack_idx,
    std::vector<uint64_t>& out_var_words) {
    static constexpr core::X86Reg kGpRegs[6] = {
        core::X86Reg::RDI, core::X86Reg::RSI, core::X86Reg::RDX,
        core::X86Reg::RCX, core::X86Reg::R8, core::X86Reg::R9,
    };
    auto next_gp = [&]() -> uint64_t {
        if (gp_idx < 6) return st.gpr[static_cast<uint8_t>(kGpRegs[gp_idx++])];
        return guest_stack[stack_idx++];
    };
    auto next_fp = [&]() -> uint64_t {
        if (xmm_idx < 8) {
            uint64_t bits = 0;
            std::memcpy(&bits, st.ymm[xmm_idx++], 8);
            return bits;
        }
        return guest_stack[stack_idx++];
    };

    if (!fmt) return;
    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') continue;
        ++p;
        if (*p == '%') continue;
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') ++p;
        if (*p == '*') {
            out_var_words.push_back(next_gp());
            ++p;
        } else {
            while (std::isdigit(static_cast<unsigned char>(*p))) ++p;
        }
        if (*p == '.') {
            ++p;
            if (*p == '*') {
                out_var_words.push_back(next_gp());
                ++p;
            } else {
                while (std::isdigit(static_cast<unsigned char>(*p))) ++p;
            }
        }
        while (*p == 'h' || *p == 'l' || *p == 'j' || *p == 'z' || *p == 't' || *p == 'L') ++p;
        if (!*p) break;
        const char conv = *p;
        if (conv == 'e' || conv == 'E' || conv == 'f' || conv == 'F' ||
            conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            out_var_words.push_back(next_fp());
        } else {
            out_var_words.push_back(next_gp());
        }
    }
}

void collect_scanf_varargs(
    const char* fmt,
    const core::CPUState& st,
    int gp_idx,
    const uint64_t* guest_stack,
    int& stack_idx,
    std::vector<uint64_t>& out_var_words) {
    static constexpr core::X86Reg kGpRegs[6] = {
        core::X86Reg::RDI, core::X86Reg::RSI, core::X86Reg::RDX,
        core::X86Reg::RCX, core::X86Reg::R8, core::X86Reg::R9,
    };
    auto next_gp = [&]() -> uint64_t {
        if (gp_idx < 6) return st.gpr[static_cast<uint8_t>(kGpRegs[gp_idx++])];
        return guest_stack[stack_idx++];
    };
    if (!fmt) return;
    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') continue;
        ++p;
        if (*p == '%') continue;
        bool suppressed = false;
        if (*p == '*') {
            suppressed = true;
            ++p;
        }
        while (std::isdigit(static_cast<unsigned char>(*p))) ++p;
        while (*p == 'h' || *p == 'l' || *p == 'j' || *p == 'z' || *p == 't' || *p == 'L') ++p;
        if (!*p) break;
        if (*p == '[') {
            ++p;
            if (*p == '^') ++p;
            if (*p == ']') ++p;
            while (*p && *p != ']') ++p;
            if (!*p) break;
        }
        if (!suppressed) {
            out_var_words.push_back(next_gp());
        }
    }
}

void marshall_and_call_c(core::CPUState& st, void* host_fn, const SdkThunkDesc& desc) {
    static constexpr core::X86Reg kGpRegs[6] = {
        core::X86Reg::RDI, core::X86Reg::RSI, core::X86Reg::RDX,
        core::X86Reg::RCX, core::X86Reg::R8, core::X86Reg::R9,
    };
    const uint64_t* guest_stack = reinterpret_cast<const uint64_t*>(
        st.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] + 8u);

    uint64_t xregs[8]{};
    double dregs[8]{};
    std::vector<uint64_t> stack_words;

    int gp_in = 0;
    int xmm_in = 0;
    int gst_stk = 0;
    uint64_t sret_ptr = 0;
    if (desc.ret_class == SdkArgClass::Hfa4Double) {
        sret_ptr = st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])];
    }

    int ax = 0;
    int ad = 0;
    auto push_arm_int = [&](uint64_t v) {
        if (ax < 8) xregs[ax++] = v;
        else stack_words.push_back(v);
    };
    auto push_arm_fp = [&](double v) {
        if (ad < 8) dregs[ad++] = v;
        else {
            uint64_t bits = 0;
            std::memcpy(&bits, &v, 8);
            stack_words.push_back(bits);
        }
    };

    for (uint8_t i = 0; i < desc.arg_count; ++i) {
        const SdkArgClass cls = desc.args[i];
        if (cls == SdkArgClass::Float64 || cls == SdkArgClass::Float32) {
            double dv = 0.0;
            if (xmm_in < 8) {
                std::memcpy(&dv, st.ymm[xmm_in++], 8);
            } else {
                std::memcpy(&dv, &guest_stack[gst_stk++], 8);
            }
            push_arm_fp(dv);
        } else if (cls == SdkArgClass::Hfa4Double) {
            // System V AMD64 passes 32-byte CGRect purely on guest stack; ARM64 passes in D0..D3 / D4..D7
            double hfa[4]{};
            for (int k = 0; k < 4; ++k) {
                std::memcpy(&hfa[k], &guest_stack[gst_stk++], 8);
                push_arm_fp(hfa[k]);
            }
        } else if (cls == SdkArgClass::Hfa2Double) {
            double hfa[2]{};
            if (xmm_in + 1 < 8) {
                std::memcpy(&hfa[0], st.ymm[xmm_in++], 8);
                std::memcpy(&hfa[1], st.ymm[xmm_in++], 8);
            } else {
                std::memcpy(&hfa[0], &guest_stack[gst_stk++], 8);
                std::memcpy(&hfa[1], &guest_stack[gst_stk++], 8);
            }
            push_arm_fp(hfa[0]);
            push_arm_fp(hfa[1]);
        } else if (cls == SdkArgClass::Pair64) {
            uint64_t v0 = (gp_in < 6) ? st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])] : guest_stack[gst_stk++];
            uint64_t v1 = (gp_in < 6) ? st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])] : guest_stack[gst_stk++];
            push_arm_int(v0);
            push_arm_int(v1);
        } else {
            uint64_t v = (gp_in < 6) ? st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])] : guest_stack[gst_stk++];
            push_arm_int(v);
        }
    }

    uint64_t extra[5]{};
    const uint64_t ret = openrosetta_call_arm64_c(
        host_fn, xregs, dregs, stack_words.data(), stack_words.size(), extra);

    if (desc.ret_class == SdkArgClass::Hfa4Double && sret_ptr != 0) {
        std::memcpy(reinterpret_cast<void*>(sret_ptr), &extra[1], 32);
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = sret_ptr;
    } else if (desc.ret_class == SdkArgClass::Hfa2Double) {
        std::memcpy(st.ymm[0], &extra[1], 8);
        std::memcpy(st.ymm[1], &extra[2], 8);
    } else if (desc.ret_class == SdkArgClass::Float64 || desc.ret_class == SdkArgClass::Float32) {
        std::memcpy(st.ymm[0], &extra[1], 8);
    } else if (desc.ret_class == SdkArgClass::Pair64) {
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
        st.gpr[static_cast<uint8_t>(core::X86Reg::RDX)] = extra[0];
    } else {
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
    }
}

bool selector_name_is_async(SEL sel) {
    const char* name = (sel != nullptr) ? sel_getName(sel) : nullptr;
    if (name == nullptr) return false;
    return std::strncmp(name, "detachNewThread", 15) == 0 ||
           std::strncmp(name, "performSelectorInBackground", 27) == 0;
}

}  // namespace

void AbiBridge::Impl::dispatch_objc(core::CPUState& st, bool is_stret, void* send_fn) {
    AbiBridge::Impl* impl = this;
    static constexpr core::X86Reg kGpRegs[6] = {
        core::X86Reg::RDI, core::X86Reg::RSI, core::X86Reg::RDX,
        core::X86Reg::RCX, core::X86Reg::R8, core::X86Reg::R9,
    };
    const uint64_t* guest_stack = reinterpret_cast<const uint64_t*>(
        st.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] + 8u);

    int gp_in = 0;
    uint64_t sret_ptr = 0;
    if (is_stret) {
        sret_ptr = st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])];
    }
    uint64_t recv_raw = st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])];
    recv_raw = impl->remap_objc_receiver(recv_raw);
    id receiver = (__bridge id)reinterpret_cast<void*>(recv_raw);
    SEL sel = reinterpret_cast<SEL>(st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])]);

    if (receiver == nil) {
        if (is_stret && sret_ptr != 0) {
            std::memset(reinterpret_cast<void*>(sret_ptr), 0, 32);
            st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = sret_ptr;
        } else {
            st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            std::memset(st.ymm[0], 0, 16);
        }
        return;
    }

    if ((recv_raw & 0x8000000000000001ULL) == 0 && recv_raw >= 0x100000ULL) {
        static void* const kStackBlk = dlsym(RTLD_DEFAULT, "_NSConcreteStackBlock");
        static void* const kGlobalBlk = dlsym(RTLD_DEFAULT, "_NSConcreteGlobalBlock");
        void* isa_ptr = nullptr;
        std::memcpy(&isa_ptr, reinterpret_cast<const void*>(recv_raw), sizeof(isa_ptr));
        if ((kStackBlk != nullptr && isa_ptr == kStackBlk) ||
            (kGlobalBlk != nullptr && isa_ptr == kGlobalBlk)) {
            impl->wrap_guest_block(reinterpret_cast<GuestBlockLiteral*>(recv_raw));
        }
    }

    if (selector_name_is_async(sel) && impl->on_concurrency) {
        impl->on_concurrency();
    }
    Class cls = object_getClass(receiver);
    Method m = class_getInstanceMethod(cls, sel);
    ObjCParsedSig sig{};
    if (m != nullptr) {
        const uint64_t cache_key = reinterpret_cast<uint64_t>(m);
        std::lock_guard<std::mutex> lk(impl->mu);
        auto it = impl->objc_sig_cache.find(cache_key);
        if (it != impl->objc_sig_cache.end()) {
            sig = it->second;
        } else {
            parse_objc_type_encoding(method_getTypeEncoding(m), sig);
            impl->objc_sig_cache[cache_key] = sig;
        }
    } else if (is_stret) {
        sig.ret_class = SdkArgClass::Hfa4Double;
    }

    uint64_t xregs[8]{};
    double dregs[8]{};
    std::vector<uint64_t> stack_words;
    std::array<std::vector<uint64_t>, 10> indirect_bufs;
    xregs[0] = reinterpret_cast<uint64_t>((__bridge void*)receiver);
    xregs[1] = reinterpret_cast<uint64_t>(sel);

    int ax = 2;
    int ad = 0;
    int xmm_in = 0;
    int gst_stk = 0;
    for (uint8_t i = 0; i < sig.nargs; ++i) {
        const SdkArgClass cls_arg = sig.args[i];
        if (cls_arg == SdkArgClass::Float64 || cls_arg == SdkArgClass::Float32) {
            double dv = 0.0;
            if (xmm_in < 8) std::memcpy(&dv, st.ymm[xmm_in++], 8);
            else std::memcpy(&dv, &guest_stack[gst_stk++], 8);
            if (ad < 8) dregs[ad++] = dv;
            else {
                uint64_t bits = 0;
                std::memcpy(&bits, &dv, 8);
                stack_words.push_back(bits);
            }
        } else if (cls_arg == SdkArgClass::Hfa2Double) {
            for (int k = 0; k < 2; ++k) {
                double dv = 0.0;
                if (xmm_in < 8) std::memcpy(&dv, st.ymm[xmm_in++], 8);
                else std::memcpy(&dv, &guest_stack[gst_stk++], 8);
                if (ad < 8) dregs[ad++] = dv;
                else {
                    uint64_t bits = 0;
                    std::memcpy(&bits, &dv, 8);
                    stack_words.push_back(bits);
                }
            }
        } else if (cls_arg == SdkArgClass::Hfa4Double) {
            for (int k = 0; k < 4; ++k) {
                double dv = 0.0;
                std::memcpy(&dv, &guest_stack[gst_stk++], 8);
                if (ad < 8) dregs[ad++] = dv;
                else stack_words.push_back(guest_stack[gst_stk - 1]);
            }
        } else if (cls_arg == SdkArgClass::Pair64) {
            for (int k = 0; k < 2; ++k) {
                uint64_t v = (gp_in < 6) ? st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])] : guest_stack[gst_stk++];
                if (ax < 8) xregs[ax++] = v;
                else stack_words.push_back(v);
            }
        } else if (cls_arg == SdkArgClass::IndirectStruct) {
            const size_t nwords = std::max<size_t>(1u, sig.arg_struct_words[i]);
            indirect_bufs[i].resize(nwords);
            for (size_t k = 0; k < nwords; ++k) {
                indirect_bufs[i][k] = guest_stack[gst_stk++];
            }
            const uint64_t ptr = reinterpret_cast<uint64_t>(indirect_bufs[i].data());
            if (ax < 8) xregs[ax++] = ptr;
            else stack_words.push_back(ptr);
        } else {
            uint64_t v = (gp_in < 6) ? st.gpr[static_cast<uint8_t>(kGpRegs[gp_in++])] : guest_stack[gst_stk++];
            if (ax < 8) xregs[ax++] = v;
            else stack_words.push_back(v);
        }
    }

    uint64_t extra[5]{};
    const uint64_t ret = openrosetta_call_arm64_c(
        send_fn, xregs, dregs, stack_words.data(), stack_words.size(), extra);

    if (sig.ret_class == SdkArgClass::Hfa4Double && sret_ptr != 0) {
        std::memcpy(reinterpret_cast<void*>(sret_ptr), &extra[1], 32);
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = sret_ptr;
    } else if (sig.ret_class == SdkArgClass::Hfa2Double) {
        std::memcpy(st.ymm[0], &extra[1], 8);
        std::memcpy(st.ymm[1], &extra[2], 8);
    } else if (sig.ret_class == SdkArgClass::Float64 || sig.ret_class == SdkArgClass::Float32) {
        std::memcpy(st.ymm[0], &extra[1], 8);
    } else {
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
    }
}

namespace {

int dispatch_posix_spawn(core::CPUState& st, bool use_path) {
    pid_t* pid_ptr = reinterpret_cast<pid_t*>(st.gpr[static_cast<uint8_t>(core::X86Reg::RDI)]);
    const char* path = reinterpret_cast<const char*>(st.gpr[static_cast<uint8_t>(core::X86Reg::RSI)]);
    const posix_spawn_file_actions_t* fa = reinterpret_cast<const posix_spawn_file_actions_t*>(
        st.gpr[static_cast<uint8_t>(core::X86Reg::RDX)]);
    const posix_spawnattr_t* attr = reinterpret_cast<const posix_spawnattr_t*>(
        st.gpr[static_cast<uint8_t>(core::X86Reg::RCX)]);
    char* const* argv = reinterpret_cast<char* const*>(st.gpr[static_cast<uint8_t>(core::X86Reg::R8)]);
    char* const* envp = reinterpret_cast<char* const*>(st.gpr[static_cast<uint8_t>(core::X86Reg::R9)]);
    if (!envp) envp = environ;

    std::string resolved_path = path ? path : "";
    const auto arch = MachOLoader::inspect_binary_arch(resolved_path);
    if (arch == MachOLoader::BinaryArch::X86_64Only) {
        char self_exe[4096]{};
        uint32_t sz = sizeof(self_exe);
        if (_NSGetExecutablePath(self_exe, &sz) == 0) {
            std::vector<char*> wrapped_argv;
            wrapped_argv.push_back(self_exe);
            wrapped_argv.push_back(const_cast<char*>(resolved_path.c_str()));
            if (argv != nullptr) {
                for (int i = 1; argv[i] != nullptr; ++i) {
                    wrapped_argv.push_back(argv[i]);
                }
            }
            wrapped_argv.push_back(nullptr);
            return posix_spawn(pid_ptr, self_exe, fa, attr, wrapped_argv.data(), envp);
        }
    }

    if (use_path) return posix_spawnp(pid_ptr, path, fa, attr, argv, envp);
    return posix_spawn(pid_ptr, path, fa, attr, argv, envp);
}

}  // namespace

bool AbiBridge::dispatch_thunk(uint64_t thunk_va, core::CPUState& state) {
    const uint64_t idx = (thunk_va - kThunkBase) / kThunkStride;
    Impl::ThunkEntry entry;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        if (idx >= impl_->thunks.size()) return false;
        entry = impl_->thunks[idx];
    }

    // Pop return address from guest RSP (x86_64 CALL pushed it)
    const uint64_t rsp = state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)];
    uint64_t ret_rip = 0;
    std::memcpy(&ret_rip, reinterpret_cast<const void*>(rsp), 8);

    const uint64_t rdi = state.gpr[static_cast<uint8_t>(core::X86Reg::RDI)];
    const uint64_t rsi = state.gpr[static_cast<uint8_t>(core::X86Reg::RSI)];
    const uint64_t rdx = state.gpr[static_cast<uint8_t>(core::X86Reg::RDX)];
    const uint64_t rcx = state.gpr[static_cast<uint8_t>(core::X86Reg::RCX)];

    switch (entry.kind) {
    case SpecialKind::TlvBootstrap: {
        uint64_t tlv_addr = (impl_->program != nullptr)
                                ? MachOLoader::resolve_tlv_address(*impl_->program, rdi)
                                : 0ULL;
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = tlv_addr;
        break;
    }
    case SpecialKind::DyldStubBinder:
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
        break;
    case SpecialKind::StackChkFail:
        std::abort();
    case SpecialKind::ChkstkDarwin:
        break;
    case SpecialKind::Exit:
        state.exit_reason = core::ExitReason::Returned;
        state.exit_aux = rdi;
        return false;
    case SpecialKind::DlOpen: {
        const char* path = reinterpret_cast<const char*>(rdi);
        const int mode = static_cast<int>(rsi);
        if (path == nullptr || path[0] == '\0') {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = Impl::kGuestDlHandleSelf;
            break;
        }
        std::string spath(path);
        const bool is_sys = spath.starts_with("/usr/lib/") || spath.starts_with("/System/Library/");
        const auto arch = is_sys ? MachOLoader::BinaryArch::Arm64Native : MachOLoader::inspect_binary_arch(spath);
        if (!is_sys && (arch == MachOLoader::BinaryArch::X86_64Only || arch == MachOLoader::BinaryArch::FatWithArm64) &&
            impl_->dylib_loader) {
            size_t img_idx = 0;
            std::string err_msg;
            if (impl_->dylib_loader(spath, img_idx, err_msg)) {
                std::lock_guard<std::mutex> lk(impl_->mu);
                uint64_t found_handle = 0;
                for (auto& gh : impl_->guest_dl_handles) {
                    if (gh.image_index == img_idx && gh.refcount > 0) {
                        ++gh.refcount;
                        found_handle = gh.handle;
                        break;
                    }
                }
                if (found_handle == 0) {
                    const uint64_t hval = Impl::kGuestDlHandleBase + 1u + impl_->guest_dl_handles.size();
                    impl_->guest_dl_handles.push_back(Impl::GuestDlHandle{hval, spath, img_idx, 1u});
                    found_handle = hval;
                }
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = found_handle;
                break;
            }
            impl_->set_dlerror(std::move(err_msg));
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            break;
        }
        (void)dlerror();
        void* h = dlopen(path, mode);
        if (h == nullptr) {
            const char* e = dlerror();
            impl_->set_dlerror(e ? e : ("dlopen failed: " + spath));
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            break;
        }
        {
            std::lock_guard<std::mutex> lk(impl_->mu);
            ++impl_->host_dl_handles[h];
        }
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(h);
        break;
    }
    case SpecialKind::DlSym: {
        const char* sname = reinterpret_cast<const char*>(rsi);
        if (sname == nullptr || sname[0] == '\0') {
            impl_->set_dlerror("dlsym called with null or empty symbol");
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            break;
        }
        std::string sym_str(sname);
        auto is_pseudo_handle = [](uint64_t hv) -> bool {
            return hv == Impl::kGuestDlHandleSelf ||
                   hv == reinterpret_cast<uint64_t>(RTLD_DEFAULT) ||
                   hv == reinterpret_cast<uint64_t>(RTLD_NEXT) ||
                   hv == reinterpret_cast<uint64_t>(RTLD_SELF) ||
                   hv == reinterpret_cast<uint64_t>(RTLD_MAIN_ONLY);
        };
        if (is_pseudo_handle(rdi)) {
            uint64_t gva = 0;
            if (impl_->guest_export_lookup) {
                gva = impl_->guest_export_lookup(sym_str, 0u, true);
            } else if (impl_->program != nullptr) {
                for (const auto& img : impl_->program->images) {
                    gva = MachOLoader::lookup_export(img, sym_str);
                    if (gva != 0) break;
                }
            }
            if (gva != 0) {
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = gva;
                break;
            }
            std::string usym = (sym_str[0] == '_') ? sym_str : ("_" + sym_str);
            uint64_t host_va = resolve_symbol(usym, false);
            if (host_va == 0 && usym != sym_str) {
                host_va = resolve_symbol(sym_str, false);
            }
            if (host_va == 0) {
                impl_->set_dlerror("dlsym symbol not found: " + sym_str);
            }
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = host_va;
            break;
        }
        if (rdi > Impl::kGuestDlHandleBase && rdi < Impl::kGuestDlHandleLimit) {
            size_t target_idx = SIZE_MAX;
            {
                std::lock_guard<std::mutex> lk(impl_->mu);
                const size_t slot = static_cast<size_t>(rdi - Impl::kGuestDlHandleBase - 1u);
                if (slot < impl_->guest_dl_handles.size() && impl_->guest_dl_handles[slot].refcount > 0) {
                    target_idx = impl_->guest_dl_handles[slot].image_index;
                }
            }
            if (target_idx == SIZE_MAX) {
                impl_->set_dlerror("dlsym called on invalid or closed handle");
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
                break;
            }
            uint64_t gva = 0;
            if (impl_->guest_export_lookup) {
                gva = impl_->guest_export_lookup(sym_str, target_idx, false);
            } else if (impl_->program != nullptr && target_idx < impl_->program->images.size()) {
                gva = MachOLoader::lookup_export(impl_->program->images[target_idx], sym_str);
            }
            if (gva == 0) {
                impl_->set_dlerror("dlsym symbol not found in guest dylib: " + sym_str);
            }
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = gva;
            break;
        }
        (void)dlerror();
        void* sym = dlsym(reinterpret_cast<void*>(rdi), sym_str.c_str());
        if (sym == nullptr) {
            std::string stripped(strip_abi_suffix(sym_str));
            if (stripped != sym_str) {
                sym = dlsym(reinterpret_cast<void*>(rdi), stripped.c_str());
            }
        }
        if (sym == nullptr) {
            const char* e = dlerror();
            impl_->set_dlerror(e ? e : ("dlsym symbol not found: " + sym_str));
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            break;
        }
        if (is_host_data_pointer(sym)) {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(sym);
            break;
        }
        std::string usym = (sym_str[0] == '_') ? sym_str : ("_" + sym_str);
        uint64_t va = 0;
        {
            std::lock_guard<std::mutex> lk(impl_->mu);
            va = impl_->resolve_symbol_locked(usym, false);
            if (va == 0) {
                const SdkThunkDesc* sdk = lookup_sdk_desc(usym);
                if (sdk == nullptr) {
                    std::string stripped = std::string(strip_abi_suffix(usym));
                    if (stripped != usym) sdk = lookup_sdk_desc(stripped);
                }
                va = impl_->register_resolved_fn_locked(
                    usym, sdk != nullptr ? SpecialKind::SdkTable : SpecialKind::GenericDlSym, sym, sdk);
            }
        }
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = va;
        break;
    }
    case SpecialKind::DlClose: {
        if (rdi == Impl::kGuestDlHandleSelf) {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            break;
        }
        if (rdi > Impl::kGuestDlHandleBase && rdi < Impl::kGuestDlHandleLimit) {
            std::lock_guard<std::mutex> lk(impl_->mu);
            const size_t slot = static_cast<size_t>(rdi - Impl::kGuestDlHandleBase - 1u);
            if (slot < impl_->guest_dl_handles.size() && impl_->guest_dl_handles[slot].refcount > 0) {
                --impl_->guest_dl_handles[slot].refcount;
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            } else {
                impl_->last_dlerror = "dlclose: invalid handle";
                state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(-1);
            }
            break;
        }
        void* h = reinterpret_cast<void*>(rdi);
        {
            std::lock_guard<std::mutex> lk(impl_->mu);
            auto it = impl_->host_dl_handles.find(h);
            if (it != impl_->host_dl_handles.end()) {
                if (it->second > 1u) --it->second;
                else impl_->host_dl_handles.erase(it);
            }
        }
        const int rc = dlclose(h);
        if (rc != 0) {
            const char* e = dlerror();
            impl_->set_dlerror(e ? e : "dlclose failed");
        }
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(rc);
        break;
    }
    case SpecialKind::DlError: {
        std::lock_guard<std::mutex> lk(impl_->mu);
        if (impl_->last_dlerror.empty()) {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
        } else {
            impl_->dlerror_buf = std::move(impl_->last_dlerror);
            impl_->last_dlerror.clear();
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] =
                reinterpret_cast<uint64_t>(impl_->dlerror_buf.c_str());
        }
        break;
    }
    case SpecialKind::PthreadCreate: {
        if (impl_->on_concurrency) impl_->on_concurrency();
        if (!impl_->thread_spawner) {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(ENOSYS);
            break;
        }
        auto* launched = new GuestPthreadArgs{&impl_->thread_spawner, rdx, rcx};
        const int rc = pthread_create(
            reinterpret_cast<pthread_t*>(rdi),
            reinterpret_cast<const pthread_attr_t*>(rsi),
            &guest_pthread_trampoline,
            launched);
        if (rc != 0) {
            delete launched;
        }
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(rc);
        break;
    }
    case SpecialKind::PthreadExit:
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = rdi;
        state.exit_reason = core::ExitReason::Returned;
        state.exit_aux = rdi;
        return false;
    case SpecialKind::Printf:
    case SpecialKind::Fprintf:
    case SpecialKind::Sprintf:
    case SpecialKind::Snprintf:
    case SpecialKind::SprintfChk:
    case SpecialKind::SnprintfChk:
    case SpecialKind::PrintfChk:
    case SpecialKind::FprintfChk:
    case SpecialKind::Asprintf:
    case SpecialKind::Err:
    case SpecialKind::Errx:
    case SpecialKind::Errc:
    case SpecialKind::Warn:
    case SpecialKind::Warnx:
    case SpecialKind::Warnc: {
        const uint64_t* gst_stk = reinterpret_cast<const uint64_t*>(rsp + 8u);
        int gst_stk_idx = 0;
        std::vector<uint64_t> var_words;
        uint64_t xregs[8]{};
        double dregs[8]{};
        const uint64_t r8 = state.gpr[static_cast<uint8_t>(core::X86Reg::R8)];
        if (entry.kind == SpecialKind::Printf || entry.kind == SpecialKind::Warn || entry.kind == SpecialKind::Warnx) {
            xregs[0] = rdi;
            collect_printf_varargs(reinterpret_cast<const char*>(rdi), state, 1, 0, gst_stk, gst_stk_idx, var_words);
        } else if (entry.kind == SpecialKind::Fprintf || entry.kind == SpecialKind::Sprintf ||
                   entry.kind == SpecialKind::PrintfChk || entry.kind == SpecialKind::Asprintf ||
                   entry.kind == SpecialKind::Err || entry.kind == SpecialKind::Errx ||
                   entry.kind == SpecialKind::Warnc) {
            xregs[0] = rdi;
            xregs[1] = rsi;
            collect_printf_varargs(reinterpret_cast<const char*>(rsi), state, 2, 0, gst_stk, gst_stk_idx, var_words);
        } else if (entry.kind == SpecialKind::Snprintf || entry.kind == SpecialKind::FprintfChk ||
                   entry.kind == SpecialKind::Errc) {
            xregs[0] = rdi;
            xregs[1] = rsi;
            xregs[2] = rdx;
            collect_printf_varargs(reinterpret_cast<const char*>(rdx), state, 3, 0, gst_stk, gst_stk_idx, var_words);
        } else if (entry.kind == SpecialKind::SprintfChk) {
            xregs[0] = rdi;
            xregs[1] = rsi;
            xregs[2] = rdx;
            xregs[3] = rcx;
            collect_printf_varargs(reinterpret_cast<const char*>(rcx), state, 4, 0, gst_stk, gst_stk_idx, var_words);
        } else {  // SnprintfChk
            xregs[0] = rdi;
            xregs[1] = rsi;
            xregs[2] = rdx;
            xregs[3] = rcx;
            xregs[4] = r8;
            collect_printf_varargs(reinterpret_cast<const char*>(r8), state, 5, 0, gst_stk, gst_stk_idx, var_words);
        }
        uint64_t extra[5]{};
        uint64_t ret = openrosetta_call_arm64_c(
            entry.host_fn, xregs, dregs, var_words.data(), var_words.size(), extra);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
        break;
    }
    case SpecialKind::Sscanf: {
        const uint64_t* gst_stk = reinterpret_cast<const uint64_t*>(rsp + 8u);
        int gst_stk_idx = 0;
        std::vector<uint64_t> var_words;
        uint64_t xregs[8]{};
        double dregs[8]{};
        xregs[0] = rdi;
        xregs[1] = rsi;
        collect_scanf_varargs(reinterpret_cast<const char*>(rsi), state, 2, gst_stk, gst_stk_idx, var_words);
        uint64_t extra[5]{};
        uint64_t ret = openrosetta_call_arm64_c(
            entry.host_fn, xregs, dregs, var_words.data(), var_words.size(), extra);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
        break;
    }
    case SpecialKind::OpenVariadic:
    case SpecialKind::FcntlVariadic:
    case SpecialKind::IoctlVariadic: {
        uint64_t xregs[8]{};
        double dregs[8]{};
        xregs[0] = rdi;
        xregs[1] = rsi;
        std::vector<uint64_t> var_words{rdx};
        uint64_t extra[5]{};
        uint64_t ret = openrosetta_call_arm64_c(
            entry.host_fn, xregs, dregs, var_words.data(), var_words.size(), extra);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ret;
        break;
    }
    case SpecialKind::Qsort: {
        void* cmp_tramp = impl_->get_or_create_reverse_stub(ReverseKind::QsortCmp, rcx);
        std::qsort(reinterpret_cast<void*>(rdi), static_cast<size_t>(rsi),
                   static_cast<size_t>(rdx), reinterpret_cast<int (*)(const void*, const void*)>(cmp_tramp));
        break;
    }
    case SpecialKind::Mergesort:
    case SpecialKind::Heapsort: {
        void* cmp_tramp = impl_->get_or_create_reverse_stub(ReverseKind::QsortCmp, rcx);
        auto fn = reinterpret_cast<int (*)(void*, size_t, size_t, int (*)(const void*, const void*))>(entry.host_fn);
        const int rc = fn ? fn(reinterpret_cast<void*>(rdi), static_cast<size_t>(rsi),
                               static_cast<size_t>(rdx), reinterpret_cast<int (*)(const void*, const void*)>(cmp_tramp))
                          : -1;
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(rc);
        break;
    }
    case SpecialKind::DispatchSync: {
        auto* blk = reinterpret_cast<GuestBlockLiteral*>(rsi);
        impl_->wrap_guest_block(blk);
        dispatch_sync((__bridge dispatch_queue_t)reinterpret_cast<void*>(rdi),
                      (__bridge dispatch_block_t)reinterpret_cast<void*>(blk));
        break;
    }
    case SpecialKind::DispatchAsync: {
        if (impl_->on_concurrency) impl_->on_concurrency();
        auto* blk = reinterpret_cast<GuestBlockLiteral*>(rsi);
        impl_->wrap_guest_block(blk);
        dispatch_async((__bridge dispatch_queue_t)reinterpret_cast<void*>(rdi),
                       (__bridge dispatch_block_t)reinterpret_cast<void*>(blk));
        break;
    }
    case SpecialKind::BlockCopy: {
        auto* blk = reinterpret_cast<GuestBlockLiteral*>(rdi);
        impl_->wrap_guest_block(blk);
        auto fn = reinterpret_cast<void* (*)(const void*)>(entry.host_fn);
        void* copied = fn(reinterpret_cast<const void*>(blk));
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(copied);
        break;
    }
    case SpecialKind::BlockRelease: {
        auto fn = reinterpret_cast<void (*)(const void*)>(entry.host_fn);
        fn(reinterpret_cast<const void*>(rdi));
        break;
    }
    case SpecialKind::ObjcMsgSend:
        impl_->dispatch_objc(state, false, entry.host_fn);
        break;
    case SpecialKind::ObjcMsgSendStret:
        impl_->dispatch_objc(state, true, entry.host_fn);
        break;
    case SpecialKind::ObjcMsgSendFpret:
        impl_->dispatch_objc(state, false, entry.host_fn);
        break;
    case SpecialKind::ObjcAllocateClassPair: {
        Class cls = objc_allocateClassPair(
            (__bridge Class)reinterpret_cast<void*>(rdi),
            reinterpret_cast<const char*>(rsi),
            static_cast<size_t>(rdx));
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>((__bridge void*)cls);
        break;
    }
    case SpecialKind::ObjcRegisterClassPair:
        objc_registerClassPair((__bridge Class)reinterpret_cast<void*>(rdi));
        break;
    case SpecialKind::ClassAddMethod: {
        Class cls = (__bridge Class)reinterpret_cast<void*>(rdi);
        SEL sel = reinterpret_cast<SEL>(rsi);
        const char* types = reinterpret_cast<const char*>(rcx);
        ObjCParsedSig sig{};
        parse_objc_type_encoding(types, sig);
        void* imp = impl_->get_or_create_reverse_stub(ReverseKind::ObjcImp, rdx, &sig);
        BOOL ok = class_addMethod(cls, sel, reinterpret_cast<IMP>(imp), types);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = ok ? 1ULL : 0ULL;
        break;
    }
    case SpecialKind::ObjcGetClass: {
        Class cls = objc_getClass(reinterpret_cast<const char*>(rdi));
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>((__bridge void*)cls);
        break;
    }
    case SpecialKind::SelRegisterName: {
        SEL sel = sel_registerName(reinterpret_cast<const char*>(rdi));
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(sel);
        break;
    }
    case SpecialKind::ObjcAlloc:
    case SpecialKind::ObjcAllocInit:
    case SpecialKind::ObjcOptNew: {
        auto fn = reinterpret_cast<uint64_t (*)(uint64_t)>(entry.host_fn);
        const uint64_t mapped_cls = impl_->remap_objc_receiver(rdi);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = fn ? fn(mapped_cls) : 0ULL;
        break;
    }
    case SpecialKind::ObjcRetain: {
        auto fn = reinterpret_cast<uint64_t (*)(uint64_t)>(entry.host_fn);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = fn ? fn(rdi) : 0ULL;
        break;
    }
    case SpecialKind::ObjcRelease:
    case SpecialKind::ObjcAutoreleasePoolPop: {
        auto fn = reinterpret_cast<void (*)(uint64_t)>(entry.host_fn);
        if (fn) fn(rdi);
        break;
    }
    case SpecialKind::ObjcAutoreleasePoolPush: {
        auto fn = reinterpret_cast<uint64_t (*)(void)>(entry.host_fn);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = fn ? fn() : 0ULL;
        break;
    }
    case SpecialKind::PosixSpawn:
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(dispatch_posix_spawn(state, false));
        break;
    case SpecialKind::PosixSpawnp:
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(dispatch_posix_spawn(state, true));
        break;
    case SpecialKind::Execve: {
        const char* path = reinterpret_cast<const char*>(rdi);
        char* const* argv = reinterpret_cast<char* const*>(rsi);
        char* const* envp = reinterpret_cast<char* const*>(rdx);
        if (!envp) envp = environ;
        if (path && MachOLoader::inspect_binary_arch(path) == MachOLoader::BinaryArch::X86_64Only) {
            char self_exe[4096]{};
            uint32_t sz = sizeof(self_exe);
            if (_NSGetExecutablePath(self_exe, &sz) == 0) {
                std::vector<char*> wrapped_argv;
                wrapped_argv.push_back(self_exe);
                wrapped_argv.push_back(const_cast<char*>(path));
                if (argv != nullptr) {
                    for (int i = 1; argv[i] != nullptr; ++i) wrapped_argv.push_back(argv[i]);
                }
                wrapped_argv.push_back(nullptr);
                execve(self_exe, wrapped_argv.data(), envp);
            }
        }
        int r = execve(path, argv, envp);
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(r);
        break;
    }
    case SpecialKind::CFBundleGetMainBundle: {
        if (!g_guest_bundle_path.empty()) {
            NSString* bp = [NSString stringWithUTF8String:g_guest_bundle_path.c_str()];
            CFURLRef url = CFURLCreateWithFileSystemPath(kCFAllocatorDefault, (__bridge CFStringRef)bp, kCFURLPOSIXPathStyle, true);
            CFBundleRef b = CFBundleCreate(kCFAllocatorDefault, url);
            if (url) CFRelease(url);
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(b);
        } else {
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = reinterpret_cast<uint64_t>(CFBundleGetMainBundle());
        }
        break;
    }
    case SpecialKind::SdkTable:
        if (impl_->on_concurrency &&
            (entry.name == "_pthread_create" || entry.name == "_dispatch_group_async" ||
             entry.name == "_dispatch_after")) {
            impl_->on_concurrency();
        }
        marshall_and_call_c(state, entry.host_fn, *entry.sdk);
        break;
    case SpecialKind::GenericDlSym: {
        if (impl_->on_concurrency &&
            (entry.name == "_pthread_create" || entry.name == "_dispatch_group_async" ||
             entry.name == "_dispatch_after")) {
            impl_->on_concurrency();
        }
        static constexpr SdkThunkDesc kDefaultGeneric{
            "", SdkArgClass::Int64, 6u, false,
            {SdkArgClass::Int64, SdkArgClass::Int64, SdkArgClass::Int64,
             SdkArgClass::Int64, SdkArgClass::Int64, SdkArgClass::Int64}
        };
        marshall_and_call_c(state, entry.host_fn, kDefaultGeneric);
        break;
    }
    }

    state.gpr[static_cast<uint8_t>(core::X86Reg::RSP)] = rsp + 8u;
    state.rip = ret_rip;
    state.exit_reason = core::ExitReason::None;
    return true;
}

double AbiBridge::benchmark_cached_objc_stret_ns(size_t batches, size_t iters_per_batch) {
    NSString* s = @"OpenRosetta";
    SEL sel = sel_registerName("length");
    Class cls = object_getClass(s);
    Method m = class_getInstanceMethod(cls, sel);
    ObjCParsedSig sig{};
    parse_objc_type_encoding(method_getTypeEncoding(m), sig);

    core::CPUState st{};
    st.gpr[static_cast<uint8_t>(core::X86Reg::RDI)] = reinterpret_cast<uint64_t>((__bridge void*)s);
    st.gpr[static_cast<uint8_t>(core::X86Reg::RSI)] = reinterpret_cast<uint64_t>(sel);

    uint64_t xregs[8]{};
    double dregs[8]{};
    uint64_t extra[5]{};

    mach_timebase_info_data_t tb{};
    mach_timebase_info(&tb);
    auto now_ns = [&]() -> uint64_t {
        return (mach_absolute_time() * tb.numer) / tb.denom;
    };

    for (size_t i = 0; i < 1000; ++i) {
        xregs[0] = st.gpr[static_cast<uint8_t>(core::X86Reg::RDI)];
        xregs[1] = st.gpr[static_cast<uint8_t>(core::X86Reg::RSI)];
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = openrosetta_call_arm64_c(
            reinterpret_cast<void*>(&objc_msgSend), xregs, dregs, nullptr, 0, extra);
    }

    std::vector<double> samples;
    samples.reserve(batches);
    for (size_t b = 0; b < batches; ++b) {
        const uint64_t t0 = now_ns();
        for (size_t i = 0; i < iters_per_batch; ++i) {
            xregs[0] = st.gpr[static_cast<uint8_t>(core::X86Reg::RDI)];
            xregs[1] = st.gpr[static_cast<uint8_t>(core::X86Reg::RSI)];
            st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = openrosetta_call_arm64_c(
                reinterpret_cast<void*>(&objc_msgSend), xregs, dregs, nullptr, 0, extra);
        }
        const uint64_t t1 = now_ns();
        samples.push_back(static_cast<double>(t1 - t0) / static_cast<double>(iters_per_batch));
    }
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

void set_guest_bundle_path(const std::string& path) {
    g_guest_bundle_path = path;
}

const std::string& get_guest_bundle_path() {
    return g_guest_bundle_path;
}

}  // namespace openrosetta::macos
