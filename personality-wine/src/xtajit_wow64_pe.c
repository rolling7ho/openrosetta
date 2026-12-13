// Spec: ADR-001 & ADR-004 (32-bit WoW64 xtajit.dll PE Bridge, zero x18)

#include <stdint.h>
#include <stddef.h>

void* memset(void* dst, int c, size_t n) {
    volatile uint8_t* p = (volatile uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) {
        p[i] = (uint8_t)c;
    }
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = (volatile uint8_t*)dst;
    const volatile uint8_t* s = (const volatile uint8_t*)src;
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

#define NTAPI __stdcall
#define WINAPI __stdcall

typedef int32_t NTSTATUS;
typedef void* HANDLE;
typedef uint8_t BOOLEAN;
typedef uint16_t WCHAR;
typedef uint32_t ULONG;
typedef uint32_t UINT;
typedef size_t SIZE_T;

typedef struct _UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING;

typedef struct _I386_WOW64_CONTEXT {
    uint32_t ContextFlags;
    uint32_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    uint8_t FloatSave[112];
    uint32_t SegGs, SegFs, SegEs, SegDs;
    uint32_t Edi, Esi, Ebx, Edx, Ecx, Eax;
    uint32_t Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    uint8_t ExtendedRegisters[512];
} I386_WOW64_CONTEXT;

_Static_assert(sizeof(I386_WOW64_CONTEXT) == 0x2CCu, "I386_WOW64_CONTEXT size mismatch");

struct OpenRosettaWineDirtyArgs {
    uint64_t addr;
    uint64_t size;
};

struct OpenRosettaWow64RunArgs {
    I386_WOW64_CONTEXT* ctx;
    uint32_t stop_eip;
    uint32_t bop_eip;
    uint32_t exit_status;
    uint32_t syscall_num;
    uint32_t syscall_args_ptr;
    uint32_t reserved;
    uint64_t g32_base;
};

#define MemoryWineLoadUnixLibWow64 1001
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)

#define OPENROSETTA_WOW64_EXIT_DONE 0u
#define OPENROSETTA_WOW64_EXIT_SYSCALL 1u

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
typedef NTSTATUS (WINAPI *unix_wow64_disp_t)(unixlib_handle_t handle, unsigned int code, void* args);
typedef NTSTATUS (WINAPI *wow64_syscall_ex_t)(UINT num, UINT* args);

static unixlib_handle_t g_wow64_handle = 0;
static __attribute__((used)) unix_wow64_disp_t g_wow64_disp = 0;
static wow64_syscall_ex_t g_wow64_syscall_ex = 0;
static uint64_t g_g32_base = 0;
static uint32_t g_bop_eip = 0;

// Lock-free per-thread context slots keyed by stack page (never reads x18)
struct ThreadCtxSlot {
    uintptr_t thread_key;
    I386_WOW64_CONTEXT ctx;
};
static struct ThreadCtxSlot g_thread_slots[64];

static uintptr_t current_thread_key(void) {
    volatile uint8_t local_marker = 0;
    return ((uintptr_t)&local_marker) & ~(uintptr_t)0x3FFFFFULL;
}

static I386_WOW64_CONTEXT* current_thread_ctx(void) {
    const uintptr_t key = current_thread_key();
    for (size_t i = 0; i < 64u; ++i) {
        if (g_thread_slots[i].thread_key == key) {
            return &g_thread_slots[i].ctx;
        }
    }
    for (size_t i = 0; i < 64u; ++i) {
        if (g_thread_slots[i].thread_key == 0) {
            if (__sync_bool_compare_and_swap(&g_thread_slots[i].thread_key, 0, key)) {
                __builtin_memset(&g_thread_slots[i].ctx, 0, sizeof(I386_WOW64_CONTEXT));
                g_thread_slots[i].ctx.ContextFlags = 0x00010027u;
                g_thread_slots[i].ctx.SegCs = 0x23u;
                g_thread_slots[i].ctx.SegDs = 0x2Bu;
                g_thread_slots[i].ctx.SegEs = 0x2Bu;
                g_thread_slots[i].ctx.SegFs = 0x53u;
                g_thread_slots[i].ctx.SegGs = 0x2Bu;
                g_thread_slots[i].ctx.SegSs = 0x2Bu;
                g_thread_slots[i].ctx.EFlags = 0x202u;
                return &g_thread_slots[i].ctx;
            }
        }
    }
    return &g_thread_slots[0].ctx;
}

static __attribute__((naked)) NTSTATUS call_wow64_unix_dispatcher(
    unixlib_handle_t handle, unsigned int code, void* args) {
    __asm__(
        "adrp x16, g_wow64_disp\n\t"
        "ldr x16, [x16, #:lo12:g_wow64_disp]\n\t"
        "cbz x16, 1f\n\t"
        "br x16\n\t"
        "1:\n\t"
        "mov w0, #-1\n\t"
        "ret\n\t"
    );
}

int WINAPI DllMainCRTStartup(void* inst, unsigned int reason, void* reserved) {
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}

static void init_wow64_syscall_ex(void) {
    if (g_wow64_syscall_ex) return;
    static WCHAR kWow64[] = { 'w', 'o', 'w', '6', '4', '.', 'd', 'l', 'l', 0 };
    UNICODE_STRING ustr = { sizeof(kWow64) - sizeof(WCHAR), sizeof(kWow64), kWow64 };
    void* mod = 0;
    if (LdrGetDllHandle(0, 0, &ustr, &mod) == 0 && mod) {
        g_wow64_syscall_ex = (wow64_syscall_ex_t)RtlFindExportedRoutineByName(mod, "Wow64SystemServiceEx");
    }
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuProcessInit(void) {
    NTSTATUS st = NtQueryVirtualMemory(
        NtCurrentProcess(),
        &__ImageBase,
        MemoryWineLoadUnixLibWow64,
        &g_wow64_handle,
        sizeof(g_wow64_handle),
        0);
    if (st == 0 && !g_wow64_disp) {
        static WCHAR kNtdll[] = { 'n', 't', 'd', 'l', 'l', '.', 'd', 'l', 'l', 0 };
        UNICODE_STRING ustr = { sizeof(kNtdll) - sizeof(WCHAR), sizeof(kNtdll), kNtdll };
        void* ntdll_mod = 0;
        if (LdrGetDllHandle(0, 0, &ustr, &ntdll_mod) == 0 && ntdll_mod) {
            void** disp = (void**)RtlFindExportedRoutineByName(ntdll_mod, "__wine_unix_call_dispatcher");
            if (disp) g_wow64_disp = (unix_wow64_disp_t)(*disp);
        }
    }
    if (st == 0 && g_wow64_disp && g_wow64_handle) {
        struct OpenRosettaWow64RunArgs init_args;
        __builtin_memset(&init_args, 0, sizeof(init_args));
        call_wow64_unix_dispatcher(g_wow64_handle, 0, &init_args);
        g_g32_base = init_args.g32_base;
        g_bop_eip = init_args.bop_eip ? init_args.bop_eip : 0x7FFE1000u;
    }
    init_wow64_syscall_ex();
    return st;
}

__declspec(dllexport) void WINAPI BTCpuProcessTerm(HANDLE handle, BOOLEAN after, NTSTATUS st) {
    (void)handle;
    (void)after;
    (void)st;
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuThreadInit(void) {
    (void)current_thread_ctx();
    if (g_wow64_disp && g_wow64_handle) {
        return call_wow64_unix_dispatcher(g_wow64_handle, 1, 0);
    }
    return 0;
}

__declspec(dllexport) void WINAPI BTCpuThreadTerm(HANDLE handle, int32_t exit_code) {
    (void)handle;
    (void)exit_code;
}

__declspec(dllexport) void* WINAPI BTCpuGetBopCode(void) {
    uint64_t bop32 = g_bop_eip ? (uint64_t)g_bop_eip : 0x7FFE1000ULL;
    return (void*)(uintptr_t)(g_g32_base ? (g_g32_base + bop32) : bop32);
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuGetContext(HANDLE thread, HANDLE process, void* unknown, I386_WOW64_CONTEXT* ctx) {
    (void)thread;
    (void)process;
    (void)unknown;
    if (!ctx) return -1;
    *ctx = *current_thread_ctx();
    return 0;
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuSetContext(HANDLE thread, HANDLE process, void* unknown, const I386_WOW64_CONTEXT* ctx) {
    (void)thread;
    (void)process;
    (void)unknown;
    if (!ctx) return -1;
    *current_thread_ctx() = *ctx;
    return 0;
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuResetToConsistentState(void* pexp) {
    (void)pexp;
    return 0;
}

__declspec(dllexport) void WINAPI BTCpuSimulate(void) {
    init_wow64_syscall_ex();
    I386_WOW64_CONTEXT* ctx = current_thread_ctx();
    if (g_wow64_disp && g_wow64_handle) {
        for (;;) {
            struct OpenRosettaWow64RunArgs args;
            __builtin_memset(&args, 0, sizeof(args));
            args.ctx = ctx;
            args.stop_eip = 0xdeadbabeu;
            args.bop_eip = g_bop_eip ? g_bop_eip : 0x7FFE1000u;
            args.g32_base = g_g32_base;
            NTSTATUS st = call_wow64_unix_dispatcher(g_wow64_handle, 2, &args);
            if (st != 0) break;
            if (args.exit_status == OPENROSETTA_WOW64_EXIT_SYSCALL && g_wow64_syscall_ex) {
                uint32_t ret_eip = 0;
                uint64_t esp_host = g_g32_base ? (g_g32_base + ctx->Esp) : (uint64_t)ctx->Esp;
                if (ctx->Esp >= 0x10000u) {
                    __builtin_memcpy(&ret_eip, (const void*)(uintptr_t)esp_host, sizeof(ret_eip));
                }
                uint64_t args_host = g_g32_base ? (g_g32_base + args.syscall_args_ptr) : (uint64_t)args.syscall_args_ptr;
                NTSTATUS sys_ret = g_wow64_syscall_ex(args.syscall_num, (UINT*)(uintptr_t)args_host);
                ctx->Eax = (uint32_t)sys_ret;
                if (ret_eip != 0 && ctx->Eip == args.bop_eip) {
                    ctx->Eip = ret_eip;
                    ctx->Esp += 4u;
                }
                continue;
            }
            break;
        }
    }
    NtTerminateProcess(NtCurrentProcess(), 0);
}

__declspec(dllexport) void WINAPI BTCpuFlushInstructionCache2(const void* addr, SIZE_T size) {
    if (g_wow64_disp && g_wow64_handle) {
        struct OpenRosettaWineDirtyArgs d = { (uint64_t)(uintptr_t)addr, (uint64_t)size };
        call_wow64_unix_dispatcher(g_wow64_handle, 4, &d);
    }
}

__declspec(dllexport) void WINAPI BTCpuFlushInstructionCacheHeavy(const void* addr, SIZE_T size) {
    BTCpuFlushInstructionCache2(addr, size);
}

__declspec(dllexport) void WINAPI BTCpuNotifyMemoryDirty(void* addr, SIZE_T size) {
    BTCpuFlushInstructionCache2(addr, size);
}

__declspec(dllexport) BOOLEAN WINAPI BTCpuIsProcessorFeaturePresent(uint32_t feature) {
    static const uint64_t kFeatures =
        (1ULL << 2) | (1ULL << 3) | (1ULL << 6) | (1ULL << 8) |
        (1ULL << 10) | (1ULL << 12) | (1ULL << 13) | (1ULL << 14);
    return (feature < 64u && ((kFeatures >> feature) & 1ULL)) ? 1u : 0u;
}
