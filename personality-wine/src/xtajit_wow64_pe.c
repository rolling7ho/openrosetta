// Spec: ADR-001 & ADR-004 (Thin 32-bit WoW64 xtajit.dll PE Bridge, zero x18)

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

#define MemoryWineLoadUnixLibWow64 1001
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
typedef NTSTATUS (WINAPI *unix_wow64_disp_t)(unixlib_handle_t handle, unsigned int code, void* args);

static unixlib_handle_t g_wow64_handle = 0;
static __attribute__((used)) unix_wow64_disp_t g_wow64_disp = 0;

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

struct OpenRosettaWineDirtyArgs {
    uint64_t addr;
    uint64_t size;
};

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
        call_wow64_unix_dispatcher(g_wow64_handle, 0, 0);
    }
    return st;
}

__declspec(dllexport) void WINAPI BTCpuProcessTerm(HANDLE handle, BOOLEAN after, NTSTATUS st) {
    (void)handle;
    (void)after;
    (void)st;
}

__declspec(dllexport) NTSTATUS WINAPI BTCpuThreadInit(void) {
    if (g_wow64_disp && g_wow64_handle) {
        return call_wow64_unix_dispatcher(g_wow64_handle, 1, 0);
    }
    return 0;
}

__declspec(dllexport) void WINAPI BTCpuThreadTerm(HANDLE handle, int32_t exit_code) {
    (void)handle;
    (void)exit_code;
}

__declspec(dllexport) void WINAPI BTCpuSimulate(void) {
    if (g_wow64_disp && g_wow64_handle) {
        call_wow64_unix_dispatcher(g_wow64_handle, 2, 0);
    }
    NtTerminateProcess(NtCurrentProcess(), 0);
}

__declspec(dllexport) void WINAPI BTCpuFlushInstructionCache2(const void* addr, SIZE_T size) {
    if (g_wow64_disp && g_wow64_handle) {
        struct OpenRosettaWineDirtyArgs d = { (uint64_t)(uintptr_t)addr, (uint64_t)size };
        call_wow64_unix_dispatcher(g_wow64_handle, 4, &d);
    }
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
