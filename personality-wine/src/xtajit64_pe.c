// Spec: ADR-004 (Thin PE xtajit64.dll -> Native arm64 libopenrosetta_wine.so Unix Contract)
// Spec: EXP-008 (load_builtin_unixlib via MemoryWineLoadUnixLib in ProcessInit, zero x18)

#include <stdint.h>
#include <stddef.h>

#define NTAPI __stdcall
#define WINAPI __stdcall

typedef int32_t NTSTATUS;
typedef void* HANDLE;
typedef uint8_t BOOLEAN;
typedef uint16_t WCHAR;
typedef uint32_t ULONG;
typedef size_t SIZE_T;

typedef struct _UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING;

typedef struct _ANSI_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    char* Buffer;
} ANSI_STRING;

#define MemoryWineLoadUnixLib 1000
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)

__declspec(dllimport) NTSTATUS NTAPI NtQueryVirtualMemory(
    HANDLE process,
    const void* addr,
    int info_class,
    void* buffer,
    SIZE_T size,
    SIZE_T* ret_len
);

__declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE process, NTSTATUS exit_code);
__declspec(dllimport) NTSTATUS NTAPI LdrGetDllHandle(const WCHAR* path, ULONG flags, const UNICODE_STRING* name, void** handle);
__declspec(dllimport) void* NTAPI RtlFindExportedRoutineByName(void* module, const char* name);

extern uint8_t __ImageBase;

typedef uint64_t unixlib_handle_t;
typedef NTSTATUS (WINAPI *unix_dispatcher_t)(unixlib_handle_t handle, unsigned int code, void* args);

int WINAPI DllMainCRTStartup(void* inst, unsigned int reason, void* reserved) {
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}

struct OpenRosettaWineInitArgs {
    uint64_t* ec_bitmap;
    void* syscall_bridge;
    uint64_t kuser_host_addr;
};

struct OpenRosettaWineDirtyArgs {
    uint64_t addr;
    uint64_t size;
};

struct OpenRosettaWineExitArgs {
    void* area;
    uint64_t target_rip;
    uint64_t* int_regs;
    uint64_t out_rax;
    uint64_t* ec_bitmap;
    uint32_t status;
    uint32_t reserved;
    uint64_t ec_target_pc;
    uint64_t ec_guest_rsp;
    uint8_t ec_xmm4[64];
    uint64_t ec_gp6[6];
    uint64_t ec_stack_args[8];
    uint64_t ec_ret_rax;
    void* session;
    uint8_t ec_ret_xmm0[16];
    uint64_t teb;
};

struct OpenRosettaWineSehArgs {
    void* area;
    void* rec;
    void* amd64_ctx;
    const void* arm_ctx;
    uint64_t teb;
    uint32_t out_continue;
    uint32_t reserved;
};

_Static_assert(sizeof(struct OpenRosettaWineExitArgs) == 0x118,
               "OpenRosettaWineExitArgs ABI size mismatch");
_Static_assert(sizeof(struct OpenRosettaWineSehArgs) == 0x30,
               "OpenRosettaWineSehArgs ABI size mismatch");

enum {
    OP_INIT = 0,
    OP_THREAD_INIT = 1,
    OP_BEGIN_SIMULATION = 2,
    OP_EXIT_TO_X64 = 3,
    OP_NOTIFY_DIRTY = 4,
    OP_FLUSH_ALL = 5,
    OP_FEATURE_PRESENT = 6,
    OP_RESUME_X64 = 7,
    OP_RESET_TO_CONSISTENT_STATE = 8,
    OP_PROCESS_EXCEPTIONS = 9,
};

enum {
    EXIT_STATUS_DONE = 0,
    EXIT_STATUS_CALL_EC = 1,
    EXIT_STATUS_ERROR = 2,
};

static __attribute__((used)) unixlib_handle_t g_unixlib_handle = 0;
static __attribute__((used)) unix_dispatcher_t g_dispatcher = 0;
typedef void* (WINAPI *get_teb_t)(void);
typedef void* (WINAPI *get_kuser_t)(void);
static __attribute__((used)) get_teb_t g_get_teb = 0;
static __attribute__((used)) get_kuser_t g_get_kuser = 0;

static void* resolve_ffwd_target(void* fn) {
    if (!fn) return 0;
    const uint8_t* p = (const uint8_t*)fn;
    static const uint8_t kPrefix[10] = {
        0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9
    };
    for (int i = 0; i < 10; ++i) {
        if (p[i] != kPrefix[i]) return fn;
    }
    int32_t rel = 0;
    __builtin_memcpy(&rel, p + 10, sizeof(rel));
    return (void*)(p + 14 + (int64_t)rel);
}

static __attribute__((naked)) NTSTATUS call_unix_dispatcher(
    unixlib_handle_t handle, unsigned int code, void* args) {
    __asm__(
        ".seh_proc \"#call_unix_dispatcher\"\n\t"
        ".seh_endprologue\n\t"
        "adrp x16, g_dispatcher\n\t"
        "ldr x16, [x16, #:lo12:g_dispatcher]\n\t"
        "cbz x16, 1f\n\t"
        "br x16\n\t"
        "1:\n\t"
        "mov w0, #-1\n\t"
        "ret\n\t"
        ".seh_endproc"
    );
}

static __attribute__((naked)) void* call_get_teb(void) {
    __asm__(
        ".seh_proc \"#call_get_teb\"\n\t"
        ".seh_endprologue\n\t"
        "adrp x16, g_get_teb\n\t"
        "ldr x16, [x16, #:lo12:g_get_teb]\n\t"
        "cbz x16, 1f\n\t"
        "br x16\n\t"
        "1:\n\t"
        "mov x0, #0\n\t"
        "ret\n\t"
        ".seh_endproc"
    );
}

static __attribute__((naked)) void* call_get_kuser(void) {
    __asm__(
        ".seh_proc \"#call_get_kuser\"\n\t"
        ".seh_endprologue\n\t"
        "adrp x16, g_get_kuser\n\t"
        "ldr x16, [x16, #:lo12:g_get_kuser]\n\t"
        "cbz x16, 1f\n\t"
        "br x16\n\t"
        "1:\n\t"
        "mov x0, #0\n\t"
        "ret\n\t"
        ".seh_endproc"
    );
}

static uint64_t __attribute__((naked)) xtajit_invoke_ec_on_pe_stack(
    uint64_t target_pc,
    const uint64_t* gp6,
    const uint8_t* xmm4,
    const uint64_t* stack_args,
    uint8_t* out_xmm0,
    uint64_t guest_rsp) {
    __asm__(
        ".seh_proc \"#xtajit_invoke_ec_on_pe_stack\"\n\t"
        "stp x29, x30, [sp, #-96]!\n\t"
        ".seh_save_fplr_x 96\n\t"
        "mov x29, sp\n\t"
        ".seh_set_fp\n\t"
        "stp x19, x20, [sp, #16]\n\t"
        ".seh_save_regp x19, 16\n\t"
        "stp x21, x22, [sp, #32]\n\t"
        ".seh_save_regp x21, 32\n\t"
        "stp d8, d9, [sp, #48]\n\t"
        ".seh_save_fregp d8, 48\n\t"
        ".seh_endprologue\n\t"
        "str x4, [sp, #64]\n\t"
        "mov x19, x0\n\t"
        "mov x20, x1\n\t"
        "mov x21, x2\n\t"
        "mov x22, x3\n\t"
        "cbz x5, 0f\n\t"
        "mov x9, sp\n\t"
        "cmp x5, x9\n\t"
        "b.hs 0f\n\t"
        "sub x10, x9, x5\n\t"
        "mov x11, #0x400000\n\t"
        "cmp x10, x11\n\t"
        "b.hi 0f\n\t"
        "and x11, x5, #-16\n\t"
        "mov sp, x11\n\t"
        "0:\n\t"
        "sub sp, sp, #32\n\t"
        "ldp x9, x10, [x22, #32]\n\t"
        "stp x9, x10, [sp, #0]\n\t"
        "ldp x11, x16, [x22, #48]\n\t"
        "stp x11, x16, [sp, #16]\n\t"
        "ldp q0, q1, [x21, #0]\n\t"
        "ldp q2, q3, [x21, #32]\n\t"
        "ldp x4, x5, [x22, #0]\n\t"
        "ldp x6, x7, [x22, #16]\n\t"
        "ldp x0, x1, [x20, #0]\n\t"
        "ldp x2, x3, [x20, #16]\n\t"
        "blr x19\n\t"
        "mov sp, x29\n\t"
        "ldr x4, [x29, #64]\n\t"
        "cbz x4, 1f\n\t"
        "str q0, [x4]\n\t"
        "1:\n\t"
        "ldp d8, d9, [sp, #48]\n\t"
        "ldp x21, x22, [sp, #32]\n\t"
        "ldp x19, x20, [sp, #16]\n\t"
        "ldp x29, x30, [sp], #96\n\t"
        "ret\n\t"
        ".seh_endproc"
    );
}

static void init_ntdll_dispatcher(void) {
    if (g_dispatcher) return;
    static WCHAR kNtdll[] = { 'n', 't', 'd', 'l', 'l', '.', 'd', 'l', 'l', 0 };
    UNICODE_STRING ustr = { sizeof(kNtdll) - sizeof(WCHAR), sizeof(kNtdll), kNtdll };
    void* ntdll_mod = 0;
    if (LdrGetDllHandle(0, 0, &ustr, &ntdll_mod) == 0 && ntdll_mod) {
        void** disp_ptr = (void**)RtlFindExportedRoutineByName(
            ntdll_mod, "__wine_unix_call_dispatcher_arm64ec");
        if (!disp_ptr) {
            disp_ptr = (void**)RtlFindExportedRoutineByName(
                ntdll_mod, "__wine_unix_call_dispatcher");
        }
        if (disp_ptr) {
            g_dispatcher = (unix_dispatcher_t)(*disp_ptr);
        }
        g_get_teb = (get_teb_t)resolve_ffwd_target(
            RtlFindExportedRoutineByName(ntdll_mod, "__wine_get_current_teb"));
        g_get_kuser = (get_kuser_t)resolve_ffwd_target(
            RtlFindExportedRoutineByName(ntdll_mod, "__wine_get_user_shared_data"));
    }
}

static void* current_cpu_area(void) {
    if (!g_get_teb) return 0;
    uint8_t* teb = (uint8_t*)call_get_teb();
    if (!teb) return 0;
    return *(void**)(teb + 0x1788);
}

static uint64_t* current_ec_bitmap(void) {
    if (!g_get_teb) return 0;
    uint8_t* teb = (uint8_t*)call_get_teb();
    if (!teb) return 0;
    uint8_t* peb = *(uint8_t**)(teb + 0x060);
    if (!peb) return 0;
    return *(uint64_t**)(peb + 0x368);
}

__declspec(dllexport) NTSTATUS WINAPI ProcessInit(void) {
    NTSTATUS st = NtQueryVirtualMemory(
        NtCurrentProcess(),
        &__ImageBase,
        MemoryWineLoadUnixLib,
        &g_unixlib_handle,
        sizeof(g_unixlib_handle),
        0);
    init_ntdll_dispatcher();
    if (st == 0 && g_dispatcher && g_unixlib_handle) {
        struct OpenRosettaWineInitArgs args = {
            current_ec_bitmap(),
            0,
            g_get_kuser ? (uint64_t)(uintptr_t)call_get_kuser() : 0ULL
        };
        call_unix_dispatcher(g_unixlib_handle, OP_INIT, &args);
    }
    return st;
}

__declspec(dllexport) void WINAPI ProcessTerm(HANDLE handle, BOOLEAN after, NTSTATUS status) {
    (void)handle;
    (void)after;
    (void)status;
}

__declspec(dllexport) NTSTATUS WINAPI ThreadInit(void) {
    if (g_dispatcher && g_unixlib_handle) {
        return call_unix_dispatcher(g_unixlib_handle, OP_THREAD_INIT, 0);
    }
    return 0;
}

__declspec(dllexport) void WINAPI ThreadTerm(HANDLE handle, int32_t exit_code) {
    (void)handle;
    (void)exit_code;
}

__declspec(dllexport) void WINAPI UpdateProcessorInformation(void* info) {
    (void)info;
}

__declspec(dllexport) BOOLEAN WINAPI BTCpu64IsProcessorFeaturePresent(uint32_t feature) {
    static const uint64_t kFeatures =
        (1ULL << 2) | (1ULL << 3) | (1ULL << 6) | (1ULL << 8) |
        (1ULL << 10) | (1ULL << 12) | (1ULL << 13) | (1ULL << 14) |
        (1ULL << 23) | (1ULL << 32) | (1ULL << 36) | (1ULL << 37) | (1ULL << 38);
    return (feature < 64u && ((kFeatures >> feature) & 1ULL)) ? 1u : 0u;
}

__declspec(dllexport) void WINAPI BTCpu64FlushInstructionCache(const void* addr, SIZE_T size) {
    if (g_dispatcher && g_unixlib_handle) {
        struct OpenRosettaWineDirtyArgs args = { (uint64_t)(uintptr_t)addr, (uint64_t)size };
        call_unix_dispatcher(g_unixlib_handle, OP_NOTIFY_DIRTY, &args);
    }
}

__declspec(dllexport) void WINAPI FlushInstructionCacheHeavy(const void* addr, SIZE_T size) {
    BTCpu64FlushInstructionCache(addr, size);
}

__declspec(dllexport) void WINAPI BTCpu64NotifyMemoryDirty(void* addr, SIZE_T size) {
    BTCpu64FlushInstructionCache(addr, size);
}

__declspec(dllexport) void WINAPI BTCpu64NotifyReadFile(HANDLE h, void* buf, SIZE_T size, BOOLEAN after, NTSTATUS st) {
    (void)h;
    if (after && st == 0) {
        BTCpu64FlushInstructionCache(buf, size);
    }
}

__declspec(dllexport) NTSTATUS WINAPI NotifyMapViewOfSection(void* unmapped, void* addr, void* zero_bits, SIZE_T size, ULONG alloc_type, ULONG prot) {
    (void)unmapped;
    (void)zero_bits;
    (void)alloc_type;
    (void)prot;
    BTCpu64FlushInstructionCache(addr, size);
    return 0;
}

__declspec(dllexport) void WINAPI NotifyUnmapViewOfSection(void* addr, BOOLEAN after, NTSTATUS st) {
    (void)after;
    (void)st;
    if (g_dispatcher && g_unixlib_handle) {
        struct OpenRosettaWineDirtyArgs args = { (uint64_t)(uintptr_t)addr, 0x10000ULL };
        call_unix_dispatcher(g_unixlib_handle, OP_NOTIFY_DIRTY, &args);
    }
}

__declspec(dllexport) void WINAPI NotifyMemoryAlloc(void* addr, SIZE_T size, ULONG type, ULONG prot, BOOLEAN after, NTSTATUS st) {
    (void)type;
    (void)prot;
    if (after && st == 0) {
        BTCpu64FlushInstructionCache(addr, size);
    }
}

__declspec(dllexport) void WINAPI NotifyMemoryFree(void* addr, SIZE_T size, ULONG type, BOOLEAN after, NTSTATUS st) {
    (void)type;
    if (after && st == 0) {
        BTCpu64FlushInstructionCache(addr, size);
    }
}

__declspec(dllexport) void WINAPI NotifyMemoryProtect(void* addr, SIZE_T size, ULONG prot, BOOLEAN after, NTSTATUS st) {
    (void)prot;
    if (after && st == 0) {
        BTCpu64FlushInstructionCache(addr, size);
    }
}

__declspec(dllexport) void WINAPI ResetToConsistentState(void* rec, void* context, void* arm_ctx) {
    if (!g_dispatcher || !g_unixlib_handle) {
        return;
    }
    struct OpenRosettaWineSehArgs args;
    __builtin_memset(&args, 0, sizeof(args));
    args.area = current_cpu_area();
    args.rec = rec;
    args.amd64_ctx = context;
    args.arm_ctx = arm_ctx;
    args.teb = g_get_teb ? (uint64_t)(uintptr_t)call_get_teb() : 0ULL;
    call_unix_dispatcher(g_unixlib_handle, OP_RESET_TO_CONSISTENT_STATE, &args);
}

__declspec(dllexport) int32_t WINAPI ProcessExceptions(void* rec, void* context, void* arm_ctx) {
    if (!g_dispatcher || !g_unixlib_handle) {
        return 0;
    }
    struct OpenRosettaWineSehArgs args;
    __builtin_memset(&args, 0, sizeof(args));
    args.area = current_cpu_area();
    args.rec = rec;
    args.amd64_ctx = context;
    args.arm_ctx = arm_ctx;
    args.teb = g_get_teb ? (uint64_t)(uintptr_t)call_get_teb() : 0ULL;
    call_unix_dispatcher(g_unixlib_handle, OP_PROCESS_EXCEPTIONS, &args);
    return args.out_continue ? 1 : 0;
}

static NTSTATUS run_bounce_loop(unsigned int initial_op, struct OpenRosettaWineExitArgs* args) {
    if (!g_dispatcher || !g_unixlib_handle) {
        args->status = EXIT_STATUS_ERROR;
        return -1;
    }
    NTSTATUS st = call_unix_dispatcher(g_unixlib_handle, initial_op, args);
    while (st == 0 && args->status == EXIT_STATUS_CALL_EC) {
        args->ec_ret_rax = xtajit_invoke_ec_on_pe_stack(
            args->ec_target_pc,
            args->ec_gp6,
            args->ec_xmm4,
            args->ec_stack_args,
            args->ec_ret_xmm0,
            args->ec_guest_rsp);
        args->ec_bitmap = current_ec_bitmap();
        st = call_unix_dispatcher(g_unixlib_handle, OP_RESUME_X64, args);
    }
    return st;
}

__declspec(dllexport) uint64_t openrosetta_xtajit64_exit_to_x64_c(
    uint64_t target_rip, uint64_t* regs) {
    struct OpenRosettaWineExitArgs args;
    __builtin_memset(&args, 0, sizeof(args));
    uint64_t local_regs[8];
    __builtin_memcpy(local_regs, regs, sizeof(local_regs));
    const uint8_t* caller_sp = (const uint8_t*)(uintptr_t)local_regs[6];
    const uint64_t host_sp = (uint64_t)(uintptr_t)&args;
    const uint64_t safe_rsp = ((host_sp - 0x8000ULL) & ~15ULL) - 0x80ULL;
    for (uint64_t p = (host_sp & ~0x3fffULL); p >= ((safe_rsp - 0x4000ULL) & ~0x3fffULL); p -= 0x4000ULL) {
        (void)*(volatile uint8_t*)(uintptr_t)p;
    }
    __builtin_memset((void*)(uintptr_t)safe_rsp, 0, 0x20);
    if (caller_sp) {
        __builtin_memcpy((void*)(uintptr_t)(safe_rsp + 0x20ULL), caller_sp + 0x20, 64);
    } else {
        __builtin_memset((void*)(uintptr_t)(safe_rsp + 0x20ULL), 0, 64);
    }
    local_regs[6] = safe_rsp;

    args.area = current_cpu_area();
    args.target_rip = target_rip;
    args.int_regs = local_regs;
    args.ec_bitmap = current_ec_bitmap();
    args.teb = g_get_teb ? (uint64_t)(uintptr_t)call_get_teb() : 0ULL;
    run_bounce_loop(OP_EXIT_TO_X64, &args);
    return args.out_rax;
}

__declspec(dllexport) __attribute__((naked)) void ExitToX64(void) {
    __asm__(
        ".seh_proc \"#ExitToX64\"\n\t"
        "stp x29, x30, [sp, #-80]!\n\t"
        ".seh_save_fplr_x 80\n\t"
        ".seh_endprologue\n\t"
        "stp x0, x1, [sp, #16]\n\t"
        "stp x2, x3, [sp, #32]\n\t"
        "stp x4, x5, [sp, #48]\n\t"
        "add x8, sp, #80\n\t"
        "stp x8, x29, [sp, #64]\n\t"
        "mov x0, x9\n\t"
        "add x1, sp, #16\n\t"
        "bl \"#openrosetta_xtajit64_exit_to_x64_c\"\n\t"
        "mov x8, x0\n\t"
        "ldp x29, x30, [sp], #80\n\t"
        "ret\n\t"
        ".seh_endproc"
    );
}

__declspec(dllexport) void WINAPI DispatchJump(void) {
    ExitToX64();
}

__declspec(dllexport) void WINAPI RetToEntryThunk(void) {
    NtTerminateProcess(NtCurrentProcess(), 1);
}

__declspec(dllexport) void WINAPI BeginSimulation(void) {
    struct OpenRosettaWineExitArgs args;
    __builtin_memset(&args, 0, sizeof(args));
    args.area = current_cpu_area();
    args.ec_bitmap = current_ec_bitmap();
    args.teb = g_get_teb ? (uint64_t)(uintptr_t)call_get_teb() : 0ULL;
    if (args.area) {
        uint8_t* ctx = *(uint8_t**)((uint8_t*)args.area + 0x18);
        if (ctx) {
            uint64_t orig_rsp = *(uint64_t*)(ctx + 0x98);
            uint64_t host_sp = (uint64_t)(uintptr_t)&args;
            uint64_t safe_rsp = ((host_sp - 0x8000ULL) & ~15ULL) | (orig_rsp & 15ULL);
            if (orig_rsp != 0 && orig_rsp > safe_rsp && (orig_rsp - safe_rsp) < 0x40000ULL) {
                for (uint64_t p = (host_sp & ~0x3fffULL); p >= (safe_rsp & ~0x3fffULL); p -= 0x4000ULL) {
                    (void)*(volatile uint8_t*)(uintptr_t)p;
                }
                __builtin_memcpy((void*)(uintptr_t)safe_rsp, (const void*)(uintptr_t)orig_rsp, 0x80);
                *(uint64_t*)(ctx + 0x98) = safe_rsp;
            }
        }
    }
    run_bounce_loop(OP_BEGIN_SIMULATION, &args);
    NtTerminateProcess(NtCurrentProcess(), 0);
}
