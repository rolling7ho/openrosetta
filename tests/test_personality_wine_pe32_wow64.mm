// Spec: Microsoft PE32 / i386 WoW64 ABI, ADR-001 (G32_BASE), ADR-004, & EXP-005 (Metal over G32_BASE)

#include "openrosetta/wine/arm64ec_abi.hpp"
#include "openrosetta/wine/wine_bridge.hpp"

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/mman.h>
#include <vector>

using namespace openrosetta::core;
using namespace openrosetta::wine;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

constexpr uint32_t kNumElements = 4096u;
constexpr size_t kBufferBytes = kNumElements * sizeof(uint32_t);
constexpr uint32_t kStopEip32 = 0x51000000u;

struct Pe32Mapped {
    uint64_t g32_base = 0;
    uint32_t va32 = 0;
    uint32_t entry_va32 = 0;
    size_t backing_bytes = 0;
    void* backing = nullptr;

    ~Pe32Mapped() {
        if (backing != nullptr) {
            munmap(backing, backing_bytes);
        }
    }

    uint64_t host_va(uint32_t addr32) const {
        return g32_base + static_cast<uint64_t>(addr32);
    }

    template <typename T>
    T read_mem(uint32_t addr32) const {
        T val{};
        std::memcpy(&val, reinterpret_cast<const void*>(host_va(addr32)), sizeof(T));
        return val;
    }

    template <typename T>
    void write_mem(uint32_t addr32, const T& val) const {
        std::memcpy(reinterpret_cast<void*>(host_va(addr32)), &val, sizeof(T));
    }

    bool load_into_g32(WineRuntime& rt, const char* path, uint32_t fixed_va32 = 0) {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        if (!ifs.is_open()) return false;
        const size_t sz = static_cast<size_t>(ifs.tellg());
        ifs.seekg(0, std::ios::beg);
        std::vector<uint8_t> raw(sz);
        if (!ifs.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(sz))) {
            return false;
        }
        if (raw.size() < 0x100 || raw[0] != 'M' || raw[1] != 'Z') return false;

        uint32_t e_lfanew = 0;
        std::memcpy(&e_lfanew, raw.data() + 0x3C, 4);
        if (e_lfanew + 0xF8u > raw.size()) return false;
        if (std::memcmp(raw.data() + e_lfanew, "PE\0\0", 4) != 0) return false;

        uint16_t machine = 0, num_sec = 0, opt_hdr_sz = 0;
        std::memcpy(&machine, raw.data() + e_lfanew + 4, 2);
        std::memcpy(&num_sec, raw.data() + e_lfanew + 6, 2);
        std::memcpy(&opt_hdr_sz, raw.data() + e_lfanew + 20, 2);
        if (machine != 0x014Cu) return false;  // IMAGE_FILE_MACHINE_I386

        const size_t opt_off = e_lfanew + 24;
        uint16_t opt_magic = 0;
        std::memcpy(&opt_magic, raw.data() + opt_off, 2);
        if (opt_magic != 0x010Bu) return false;  // PE32

        uint32_t entry_rva = 0, pref_base = 0, size_of_image = 0, size_of_headers = 0;
        std::memcpy(&entry_rva, raw.data() + opt_off + 16, 4);
        std::memcpy(&pref_base, raw.data() + opt_off + 28, 4);
        std::memcpy(&size_of_image, raw.data() + opt_off + 56, 4);
        std::memcpy(&size_of_headers, raw.data() + opt_off + 60, 4);

        backing_bytes = (size_of_image + 16383u) & ~size_t{16383u};
        backing = mmap(nullptr, backing_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (backing == MAP_FAILED) {
            backing = nullptr;
            return false;
        }
        std::memset(backing, 0, backing_bytes);
        std::memcpy(backing, raw.data(), std::min<size_t>(size_of_headers, raw.size()));

        const size_t sec_off = opt_off + opt_hdr_sz;
        for (uint16_t i = 0; i < num_sec; ++i) {
            const uint8_t* sh = raw.data() + sec_off + i * 40u;
            uint32_t vaddr = 0, raw_sz = 0, raw_ptr = 0;
            std::memcpy(&vaddr, sh + 12, 4);
            std::memcpy(&raw_sz, sh + 16, 4);
            std::memcpy(&raw_ptr, sh + 20, 4);
            if (raw_sz > 0 && raw_ptr + raw_sz <= raw.size() && vaddr + raw_sz <= backing_bytes) {
                std::memcpy(static_cast<uint8_t*>(backing) + vaddr, raw.data() + raw_ptr, raw_sz);
            }
        }

        const uint32_t req_va = (fixed_va32 != 0u) ? fixed_va32 : pref_base;
        va32 = rt.remap_into_g32(backing, backing_bytes, req_va);
        if (va32 == 0u) return false;
        g32_base = rt.g32_base();
        entry_va32 = va32 + entry_rva;

        // Apply PE32 IMAGE_REL_BASED_HIGHLOW (type 3) relocations if moved from ImageBase
        const int32_t delta = static_cast<int32_t>(va32 - pref_base);
        const size_t dd_off = opt_off + 96u;
        if (delta != 0 && dd_off + 6u * 8u <= opt_off + opt_hdr_sz) {
            uint32_t reloc_rva = 0, reloc_sz = 0;
            std::memcpy(&reloc_rva, raw.data() + dd_off + 5u * 8u, 4);
            std::memcpy(&reloc_sz, raw.data() + dd_off + 5u * 8u + 4u, 4);
            uint32_t off = 0;
            while (reloc_rva != 0u && off + 8u <= reloc_sz) {
                const uint32_t page_rva = read_mem<uint32_t>(va32 + reloc_rva + off);
                const uint32_t block_sz = read_mem<uint32_t>(va32 + reloc_rva + off + 4u);
                if (block_sz < 8u) break;
                const uint32_t count = (block_sz - 8u) / 2u;
                for (uint32_t k = 0; k < count; ++k) {
                    const uint16_t entry = read_mem<uint16_t>(va32 + reloc_rva + off + 8u + k * 2u);
                    if ((entry >> 12) == 3u) {
                        const uint32_t patch_va = va32 + page_rva + (entry & 0x0FFFu);
                        const uint32_t cur = read_mem<uint32_t>(patch_va);
                        write_mem<uint32_t>(patch_va, cur + static_cast<uint32_t>(delta));
                    }
                }
                off += block_sz;
            }
        }
        return true;
    }

    void bind_iat(uint32_t (*resolver)(const char* name)) {
        const uint32_t e_lfanew = read_mem<uint32_t>(va32 + 0x3Cu);
        const uint32_t dd_off = va32 + e_lfanew + 24u + 96u;
        const uint32_t imp_rva = read_mem<uint32_t>(dd_off + 8u);
        if (imp_rva == 0u) return;

        for (uint32_t idx = 0;; ++idx) {
            const uint32_t desc = va32 + imp_rva + idx * 20u;
            const uint32_t orig_thunk = read_mem<uint32_t>(desc + 0u);
            const uint32_t name_rva = read_mem<uint32_t>(desc + 12u);
            const uint32_t first_thunk = read_mem<uint32_t>(desc + 16u);
            if (name_rva == 0u || first_thunk == 0u) break;

            const uint32_t ilt = (orig_thunk != 0u) ? orig_thunk : first_thunk;
            for (uint32_t slot = 0;; ++slot) {
                const uint32_t thunk = read_mem<uint32_t>(va32 + ilt + slot * 4u);
                if (thunk == 0u) break;
                if ((thunk & 0x80000000u) != 0u) continue;
                const char* fn_name = reinterpret_cast<const char*>(host_va(va32 + thunk + 2u));
                const uint32_t stub = resolver(fn_name);
                CHECK(stub != 0u);
                write_mem<uint32_t>(va32 + first_thunk + slot * 4u, stub);
            }
        }
    }

    uint32_t find_export(const char* name) const {
        const uint32_t e_lfanew = read_mem<uint32_t>(va32 + 0x3Cu);
        const uint32_t dd_off = va32 + e_lfanew + 24u + 96u;
        const uint32_t exp_rva = read_mem<uint32_t>(dd_off);
        if (exp_rva == 0u) return 0u;
        const uint32_t num_names = read_mem<uint32_t>(va32 + exp_rva + 24u);
        const uint32_t addr_funcs = read_mem<uint32_t>(va32 + exp_rva + 28u);
        const uint32_t addr_names = read_mem<uint32_t>(va32 + exp_rva + 32u);
        const uint32_t addr_ords = read_mem<uint32_t>(va32 + exp_rva + 36u);
        for (uint32_t i = 0; i < num_names; ++i) {
            const uint32_t nrva = read_mem<uint32_t>(va32 + addr_names + i * 4u);
            const char* ename = reinterpret_cast<const char*>(host_va(va32 + nrva));
            if (std::strcmp(ename, name) == 0) {
                const uint16_t ord = read_mem<uint16_t>(va32 + addr_ords + i * 2u);
                const uint32_t frva = read_mem<uint32_t>(va32 + addr_funcs + ord * 4u);
                return va32 + frva;
            }
        }
        return 0u;
    }
};

std::string run_cmd_capture(const std::string& cmd, int& exit_code) {
    FILE* fp = popen(cmd.c_str(), "r");
    CHECK(fp != nullptr);
    std::string out;
    char buf[512];
    while (std::fgets(buf, sizeof(buf), fp) != nullptr) {
        out += buf;
    }
    const int st = pclose(fp);
    exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return out;
}

uint32_t resolve_console_iat(const char* name) {
    if (std::strcmp(name, "GetStdHandle") == 0) return 0x7F000100u;
    if (std::strcmp(name, "WriteFile") == 0) return 0x7F000110u;
    if (std::strcmp(name, "ExitProcess") == 0) return 0x7F000120u;
    return 0u;
}

void dispatch_metal_compute(id<MTLCommandQueue> queue, id<MTLComputePipelineState> pso,
                            id<MTLBuffer> buf) {
    id<MTLCommandBuffer> cmd = [queue commandBuffer];
    CHECK(cmd != nil);
    id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
    CHECK(enc != nil);
    [enc setComputePipelineState:pso];
    [enc setBuffer:buf offset:0 atIndex:0];
    MTLSize grid = MTLSizeMake(kNumElements, 1, 1);
    NSUInteger tg_w = [pso maxTotalThreadsPerThreadgroup];
    if (tg_w > kNumElements) tg_w = kNumElements;
    [enc dispatchThreads:grid threadsPerThreadgroup:MTLSizeMake(tg_w, 1, 1)];
    [enc endEncoding];
    [cmd commit];
    [cmd waitUntilCompleted];
    CHECK([cmd status] == MTLCommandBufferStatusCompleted);
}

uint32_t call_win32_cdecl2(WineRuntime& rt, uint32_t fn_va32, uint32_t stack_top32,
                           uint32_t arg0, uint32_t arg1) {
    const uint64_t g32 = rt.g32_base();
    const uint32_t esp32 = stack_top32 - 32u;
    uint32_t frame[3] = { kStopEip32, arg0, arg1 };
    std::memcpy(reinterpret_cast<void*>(g32 + esp32), frame, sizeof(frame));

    I386_WOW64_CONTEXT ctx{};
    ctx.Eip = fn_va32;
    ctx.Esp = esp32;
    ctx.Ebp = stack_top32;
    CHECK(rt.run_wow64_x86_32(ctx, kStopEip32));
    return ctx.Eax;
}

}  // namespace

int main(int argc, char** argv) {
    CHECK(argc >= 6);
    const char* win32_console_exe = argv[1];
    const char* win32_ops_dll = argv[2];
    const char* xtajit_dll = argv[3];
    const char* wow64_dll = argv[4];
    const char* wow64win_dll = argv[5];

    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 2u;
    cfg.reserve_g32_window = true;
    WineRuntime rt(cfg);
    CHECK(rt.g32_base() != 0);

    // 1. Live 32-bit PE32 console executable inside G32_BASE (Tier 1 -> Tier 2 decode_x86_32)
    {
        Pe32Mapped console_pe;
        CHECK(console_pe.load_into_g32(rt, win32_console_exe));
        console_pe.bind_iat(&resolve_console_iat);

        void* stack_host = mmap(nullptr, 32768u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(stack_host != MAP_FAILED);
        const uint32_t stack32 = rt.remap_into_g32(stack_host, 32768u, 0x41000000u);
        CHECK(stack32 == 0x41000000u);

        std::string captured_stdout;
        bool exited = false;
        uint32_t exit_code = 0xFFFFFFFFu;

        auto console_thunks = [&](uint32_t eip32, CPUState& st) -> bool {
            const uint32_t esp32 = static_cast<uint32_t>(st.gpr[static_cast<uint8_t>(X86Reg::RSP)]);
            auto read32 = [&](uint32_t a) -> uint32_t {
                uint32_t v = 0;
                std::memcpy(&v, reinterpret_cast<const void*>(rt.widen_g32_ptr(a)), 4);
                return v;
            };
            const uint32_t ret_eip = read32(esp32);
            if (eip32 == 0x7F000100u) {  // GetStdHandle(nStdHandle) - stdcall(4)
                const uint32_t std_handle = read32(esp32 + 4u);
                st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = (std_handle == 0xFFFFFFF5u) ? 0x101u : 0xFFFFFFFFu;
                st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = esp32 + 8u;
                st.rip = ret_eip;
                return true;
            }
            if (eip32 == 0x7F000110u) {  // WriteFile(hFile, buf, nBytes, lpWritten, lpOverlapped) - stdcall(20)
                const uint32_t handle = read32(esp32 + 4u);
                const uint32_t buf_va32 = read32(esp32 + 8u);
                const uint32_t n_bytes = read32(esp32 + 12u);
                const uint32_t written_va32 = read32(esp32 + 16u);
                CHECK(handle == 0x101u);
                const char* bytes = reinterpret_cast<const char*>(rt.widen_g32_ptr(buf_va32));
                captured_stdout.append(bytes, n_bytes);
                if (written_va32 != 0u) {
                    std::memcpy(reinterpret_cast<void*>(rt.widen_g32_ptr(written_va32)), &n_bytes, 4);
                }
                st.gpr[static_cast<uint8_t>(X86Reg::RAX)] = 1u;
                st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = esp32 + 24u;
                st.rip = ret_eip;
                return true;
            }
            if (eip32 == 0x7F000120u) {  // ExitProcess(uExitCode)
                exited = true;
                exit_code = read32(esp32 + 4u);
                st.rip = kStopEip32;
                return true;
            }
            return false;
        };

        I386_WOW64_CONTEXT ctx{};
        ctx.Eip = console_pe.entry_va32;
        ctx.Esp = stack32 + 32768u - 64u;
        ctx.Ebp = ctx.Esp;
        CHECK(rt.run_wow64_x86_32(ctx, kStopEip32, 0u, nullptr, console_thunks));
        CHECK(exited && exit_code == 0u);
        CHECK(captured_stdout == "OPENROSETTA_WIN32_CONSOLE_OK|sum=5050|sse=42\n");
        munmap(stack_host, 32768u);
        std::printf("  [PASS] Win32 PE32 console guest under decode_x86_32 + G32_BASE: %s",
                    captured_stdout.c_str());
    }

    // 2. Live 32-bit PE32 DLL + Metal compute over G32_BASE (EXP-005 Path A & Path B)
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        CHECK(device != nil);
        NSError* err = nil;
        NSString* src =
            @"#include <metal_stdlib>\n"
             "using namespace metal;\n"
             "kernel void scale_add32(device uint* buf [[buffer(0)]],\n"
             "                        uint id [[thread_position_in_grid]]) {\n"
             "    buf[id] = buf[id] * 3u + 7u;\n"
             "}\n";
        id<MTLLibrary> lib = [device newLibraryWithSource:src options:nil error:&err];
        CHECK(lib != nil && err == nil);
        id<MTLFunction> fn = [lib newFunctionWithName:@"scale_add32"];
        CHECK(fn != nil);
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        CHECK(pso != nil && err == nil);
        id<MTLCommandQueue> queue = [device newCommandQueue];
        CHECK(queue != nil);

        Pe32Mapped dll_pe;
        CHECK(dll_pe.load_into_g32(rt, win32_ops_dll, 0x10000000u));
        const uint32_t fn_fill = dll_pe.find_export("win32_fill_buffer");
        const uint32_t fn_verify = dll_pe.find_export("win32_verify_buffer");
        CHECK(fn_fill != 0u && fn_verify != 0u);

        void* stack_host = mmap(nullptr, 32768u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(stack_host != MAP_FAILED);
        const uint32_t stack_top32 = rt.remap_into_g32(stack_host, 32768u, 0x42000000u) + 32768u - 64u;

        // Path A: >4 GiB MTLBuffer remapped zero-copy into G32_BASE
        id<MTLBuffer> buf_a = [device newBufferWithLength:kBufferBytes options:MTLResourceStorageModeShared];
        CHECK(buf_a != nil);
        void* contents_a = [buf_a contents];
        CHECK(reinterpret_cast<uintptr_t>(contents_a) >= 0x100000000ULL);
        const uint32_t va32_a = rt.remap_into_g32(contents_a, kBufferBytes, 0x22000000u);
        CHECK(va32_a == 0x22000000u);

        // Run fill & verify twice so Tier 2 promotion exercises [x26, w_ea, uxtw]
        for (int iter = 0; iter < 3; ++iter) {
            CHECK(call_win32_cdecl2(rt, fn_fill, stack_top32, va32_a, kNumElements) == kNumElements);
            dispatch_metal_compute(queue, pso, buf_a);
            CHECK(call_win32_cdecl2(rt, fn_verify, stack_top32, va32_a, kNumElements) == 0u);
        }

        // Path B: G32_BASE host page wrapped via newBufferWithBytesNoCopy
        void* host_b = mmap(nullptr, kBufferBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(host_b != MAP_FAILED);
        const uint32_t va32_b = rt.remap_into_g32(host_b, kBufferBytes, 0x23000000u);
        CHECK(va32_b == 0x23000000u);
        id<MTLBuffer> buf_b = [device newBufferWithBytesNoCopy:reinterpret_cast<void*>(rt.widen_g32_ptr(va32_b))
                                                      length:kBufferBytes
                                                     options:MTLResourceStorageModeShared
                                                 deallocator:nil];
        CHECK(buf_b != nil);
        CHECK(call_win32_cdecl2(rt, fn_fill, stack_top32, va32_b, kNumElements) == kNumElements);
        dispatch_metal_compute(queue, pso, buf_b);
        CHECK(call_win32_cdecl2(rt, fn_verify, stack_top32, va32_b, kNumElements) == 0u);
        CHECK(rt.stats().tier2_entries >= 1u);

        munmap(host_b, kBufferBytes);
        munmap(stack_host, 32768u);
        std::printf("  [PASS] Win32 PE32 Metal G32_BASE Path A & B (elements=%u, tier2=%llu)\n",
                    kNumElements, static_cast<unsigned long long>(rt.stats().tier2_entries));
    }

    // 3. Verify xtajit.dll exports + zero x18/w18 and wow64.dll/wow64win.dll exports
    {
        int rc = 0;
        const std::string exp = run_cmd_capture(
            std::string("xcrun llvm-objdump -p '") + xtajit_dll + "'", rc);
        CHECK(rc == 0);
        CHECK(exp.find("BTCpuProcessInit") != std::string::npos);
        CHECK(exp.find("BTCpuSimulate") != std::string::npos);
        CHECK(exp.find("BTCpuGetContext") != std::string::npos);
        CHECK(exp.find("BTCpuSetContext") != std::string::npos);
        CHECK(exp.find("BTCpuGetBopCode") != std::string::npos);

        const std::string x18_hits = run_cmd_capture(
            std::string("xcrun llvm-objdump -d '") + xtajit_dll + "' | grep -cE '\\b[xw]18\\b' || true", rc);
        CHECK(std::strtoul(x18_hits.c_str(), nullptr, 10) == 0u);

        const std::string w_exp = run_cmd_capture(
            std::string("xcrun llvm-objdump -p '") + wow64_dll + "'", rc);
        CHECK(rc == 0 && w_exp.find("Wow64SystemServiceEx") != std::string::npos);
        const std::string ww_exp = run_cmd_capture(
            std::string("xcrun llvm-objdump -p '") + wow64win_dll + "'", rc);
        CHECK(rc == 0 && ww_exp.find("sdwhwin32") != std::string::npos);
    }

    std::printf("test_personality_wine_pe32_wow64: PASS\n");
    return 0;
}
