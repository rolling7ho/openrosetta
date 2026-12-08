// Spec: ADR-001, ADR-003, ADR-004 & Microsoft ARM64EC ABI
// Clean-room verification of Personality B xtajit64/Wine bridge, Win64 PE execution,
// ARM64EC fast-forward native callbacks, KUSER_SHARED_DATA relocation, and PE hygiene.

#include "openrosetta/wine/arm64ec_abi.hpp"
#include "openrosetta/wine/wine_bridge.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mach/mach.h>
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

uint64_t native_arm64_cb6(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return (a * 3ULL) + (b * 5ULL) + (c * 7ULL) + (d * 11ULL) + (e * 13ULL) + (f * 17ULL);
}

struct MappedPeImage {
    uint8_t* base = nullptr;
    size_t image_size = 0;

    ~MappedPeImage() {
        if (base != nullptr) {
            munmap(base, image_size);
        }
    }

    bool load(const char* path) {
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
        if (e_lfanew + 0x108 > raw.size()) return false;
        if (std::memcmp(raw.data() + e_lfanew, "PE\0\0", 4) != 0) return false;

        uint16_t num_sec = 0;
        std::memcpy(&num_sec, raw.data() + e_lfanew + 6, 2);
        uint16_t opt_hdr_sz = 0;
        std::memcpy(&opt_hdr_sz, raw.data() + e_lfanew + 20, 2);
        const size_t opt_off = e_lfanew + 24;
        uint64_t pref_base = 0;
        uint32_t size_of_image = 0;
        uint32_t size_of_headers = 0;
        std::memcpy(&pref_base, raw.data() + opt_off + 24, 8);
        std::memcpy(&size_of_image, raw.data() + opt_off + 56, 4);
        std::memcpy(&size_of_headers, raw.data() + opt_off + 60, 4);

        image_size = (size_of_image + 16383u) & ~size_t{16383u};
        void* mapped = mmap(nullptr, image_size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
        if (mapped == MAP_FAILED) return false;
        base = static_cast<uint8_t*>(mapped);
        std::memset(base, 0, image_size);
        std::memcpy(base, raw.data(), std::min<size_t>(size_of_headers, raw.size()));

        const size_t sec_off = opt_off + opt_hdr_sz;
        for (uint16_t i = 0; i < num_sec; ++i) {
            const uint8_t* sh = raw.data() + sec_off + i * 40u;
            uint32_t vaddr = 0, raw_sz = 0, raw_ptr = 0;
            std::memcpy(&vaddr, sh + 12, 4);
            std::memcpy(&raw_sz, sh + 16, 4);
            std::memcpy(&raw_ptr, sh + 20, 4);
            if (raw_sz > 0 && raw_ptr + raw_sz <= raw.size() && vaddr + raw_sz <= image_size) {
                std::memcpy(base + vaddr, raw.data() + raw_ptr, raw_sz);
            }
        }

        // Apply base relocations (DIR64) cleanly since we mapped outside preferred base
        uint32_t reloc_rva = 0, reloc_sz = 0;
        const size_t dd_off = opt_off + 112;
        if (dd_off + 6 * 8 <= opt_off + opt_hdr_sz) {
            std::memcpy(&reloc_rva, raw.data() + dd_off + 5 * 8, 4);
            std::memcpy(&reloc_sz, raw.data() + dd_off + 5 * 8 + 4, 4);
        }
        const int64_t delta = reinterpret_cast<int64_t>(base) - static_cast<int64_t>(pref_base);
        if (reloc_rva != 0 && reloc_sz != 0 && delta != 0) {
            uint32_t off = 0;
            while (off + 8 <= reloc_sz) {
                uint32_t page_rva = 0, block_sz = 0;
                std::memcpy(&page_rva, base + reloc_rva + off, 4);
                std::memcpy(&block_sz, base + reloc_rva + off + 4, 4);
                if (block_sz < 8) break;
                const uint32_t count = (block_sz - 8u) / 2u;
                for (uint32_t k = 0; k < count; ++k) {
                    uint16_t entry = 0;
                    std::memcpy(&entry, base + reloc_rva + off + 8 + k * 2, 2);
                    const uint16_t type = entry >> 12;
                    const uint16_t p_off = entry & 0x0FFFu;
                    if (type == 10u) {
                        uint64_t val = 0;
                        std::memcpy(&val, base + page_rva + p_off, 8);
                        val = static_cast<uint64_t>(static_cast<int64_t>(val) + delta);
                        std::memcpy(base + page_rva + p_off, &val, 8);
                    }
                }
                off += block_sz;
            }
        }
        return true;
    }

    uint64_t find_export(const char* name) const {
        if (!base) return 0;
        uint32_t e_lfanew = 0;
        std::memcpy(&e_lfanew, base + 0x3C, 4);
        const size_t opt_off = e_lfanew + 24;
        uint32_t exp_rva = 0, exp_sz = 0;
        std::memcpy(&exp_rva, base + opt_off + 112, 4);
        std::memcpy(&exp_sz, base + opt_off + 116, 4);
        if (exp_rva == 0) return 0;
        uint32_t num_names = 0, addr_funcs = 0, addr_names = 0, addr_ords = 0;
        std::memcpy(&num_names, base + exp_rva + 24, 4);
        std::memcpy(&addr_funcs, base + exp_rva + 28, 4);
        std::memcpy(&addr_names, base + exp_rva + 32, 4);
        std::memcpy(&addr_ords, base + exp_rva + 36, 4);
        for (uint32_t i = 0; i < num_names; ++i) {
            uint32_t nrva = 0;
            std::memcpy(&nrva, base + addr_names + i * 4, 4);
            const char* ename = reinterpret_cast<const char*>(base + nrva);
            if (std::strcmp(ename, name) == 0) {
                uint16_t ord = 0;
                uint32_t frva = 0;
                std::memcpy(&ord, base + addr_ords + i * 2, 2);
                std::memcpy(&frva, base + addr_funcs + ord * 4, 4);
                return reinterpret_cast<uint64_t>(base + frva);
            }
        }
        return 0;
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

}  // namespace

int main(int argc, char** argv) {
    CHECK(argc >= 5);
    const char* guest_ops_dll = argv[1];
    const char* xtajit64_dll = argv[2];
    const char* xtajit_dll = argv[3];
    const char* llvm_bin_dir = argv[4];

    // 1. Test ARM64EC_NT_CONTEXT <-> CPUState roundtrip parity
    {
        ARM64EC_NT_CONTEXT ec{};
        ec.X8 = 0x1111ULL;  // RAX
        ec.X0 = 0x2222ULL;  // RCX
        ec.X1 = 0x3333ULL;  // RDX
        ec.X27 = 0x4444ULL; // RBX
        ec.Sp = 0x5555ULL;  // RSP
        ec.Fp = 0x6666ULL;  // RBP
        ec.X25 = 0x7777ULL; // RSI
        ec.X26 = 0x8888ULL; // RDI
        ec.X2 = 0x9999ULL;  // R8
        ec.X22 = 0xAAAAULL; // R15
        ec.Pc = 0xCAFEBABEULL;
        ec.EFlags = 0x246u;
        ec.V[0].low = 0xDEADBEEF01020304ULL;
        ec.V[0].high = 0x05060708090A0B0CLL;

        CPUState st{};
        arm64ec_context_to_cpu_state(ec, st);
        CHECK(st.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 0x1111ULL);
        CHECK(st.gpr[static_cast<uint8_t>(X86Reg::RBX)] == 0x4444ULL);
        CHECK(st.gpr[static_cast<uint8_t>(X86Reg::R15)] == 0xAAAAULL);
        CHECK(st.rip == 0xCAFEBABEULL);

        ARM64EC_NT_CONTEXT rt{};
        cpu_state_to_arm64ec_context(st, rt);
        CHECK(rt.X8 == ec.X8 && rt.X27 == ec.X27 && rt.X22 == ec.X22);
        CHECK(rt.Pc == ec.Pc && rt.V[0].low == ec.V[0].low && rt.V[0].high == ec.V[0].high);
    }

    // 2. Load real Win64 PE DLL compiled with x86_64-w64-mingw32-clang
    MappedPeImage pe;
    CHECK(pe.load(guest_ops_dll));
    const uint64_t fn_add6 = pe.find_export("win64_add6");
    const uint64_t fn_cb6 = pe.find_export("win64_call_ec_cb6");
    const uint64_t fn_kuser = pe.find_export("win64_read_kuser");
    const uint64_t fn_sse2 = pe.find_export("win64_sse2_mix");
    CHECK(fn_add6 != 0 && fn_cb6 != 0 && fn_kuser != 0 && fn_sse2 != 0);

    WineConfig cfg{};
    cfg.enable_tso = true;
    cfg.enable_tier2 = true;
    cfg.tier2_promote_threshold = 2u;
    WineRuntime runtime(cfg);
    CHECK(runtime.install_kuser_sigsegv_fallback());

    alignas(16) uint8_t guest_stack[65536]{};
    const uint64_t stack_top = reinterpret_cast<uint64_t>(guest_stack + sizeof(guest_stack) - 512u);

    auto run_win64 = [&](uint64_t target, uint64_t c, uint64_t d, uint64_t r8, uint64_t r9,
                         uint64_t s5, uint64_t s6, uint64_t s7 = 0) -> uint64_t {
        ARM64EC_NT_CONTEXT ctx{};
        ctx.Sp = stack_top;
        ctx.X0 = c;
        ctx.X1 = d;
        ctx.X2 = r8;
        ctx.X3 = r9;
        uint64_t* sp_args = reinterpret_cast<uint64_t*>(stack_top);
        sp_args[4] = s5;
        sp_args[5] = s6;
        sp_args[6] = s7;
        CHPE_V2_CPU_AREA_INFO area{};
        area.ContextAmd64 = &ctx;
        const bool ok = runtime.call_x64(&area, target, &ctx);
        if (!ok) {
            std::fprintf(stderr, "call_x64 failed: target=0x%llx rip=0x%llx rsp=0x%llx\n",
                         static_cast<unsigned long long>(target),
                         static_cast<unsigned long long>(ctx.Pc),
                         static_cast<unsigned long long>(ctx.Sp));
        }
        CHECK(ok);
        return ctx.X8;
    };

    // Exercise Tier-1 then Tier-2 promotion on win64_add6(1, 2, 3, 4, 5, 6) == 245
    for (int i = 0; i < 6; ++i) {
        const uint64_t ans = run_win64(fn_add6, 1, 2, 3, 4, 5, 6);
        if (ans != 245ULL) {
            std::fprintf(stderr, "win64_add6 mismatch iter=%d ans=%llu (0x%llx) t1=%llu t2=%llu\n",
                         i, static_cast<unsigned long long>(ans), static_cast<unsigned long long>(ans),
                         static_cast<unsigned long long>(runtime.stats().tier1_entries),
                         static_cast<unsigned long long>(runtime.stats().tier2_entries));
        }
        CHECK(ans == 245ULL);
    }
    CHECK(runtime.stats().tier1_entries > 0);
    CHECK(runtime.stats().tier2_entries > 0);

    // 3. Test ARM64EC fast-forward sequence callback (48 8b c4 48 89 58 20 55 5d e9 rel32 -> native arm64)
    alignas(16) uint8_t ff_stub[32]{
        0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9, 0x00, 0x00, 0x00, 0x00
    };
    const uint64_t ff_va = reinterpret_cast<uint64_t>(ff_stub);
    const uint64_t ec_page_addr = ff_va + 14ULL;
    // Register ec_page_addr with runtime's ec_resolver so the fast-forward target invokes native_arm64_cb6 cleanly
    runtime.set_ec_target_resolver([&](uint64_t rip) -> void* {
        if (rip == ec_page_addr) return reinterpret_cast<void*>(&native_arm64_cb6);
        return nullptr;
    });
    const uint64_t cb_ans = run_win64(fn_cb6, ff_va, 1, 2, 3, 4, 5, 6);
    CHECK(cb_ans == 345ULL);  // 245 + 100
    CHECK(runtime.stats().fast_forward_hits >= 1);
    CHECK(runtime.stats().ec_calls >= 1);
    runtime.set_ec_target_resolver(nullptr);

    // 4. Test KUSER_SHARED_DATA (0x7ffe0000) without entitlement (Tier-2 rewrite + Tier-0 SIGSEGV fallback)
    const uint64_t k_tier2 = run_win64(fn_kuser, 0, 0, 0, 0, 0, 0);
    CHECK((k_tier2 >> 32) == 0x0FA00000ULL);
    const uint64_t sse_ans = run_win64(fn_sse2, 100, 0, 0, 0, 0, 0);
    CHECK(sse_ans == 510ULL);

    // Also test SIGSEGV fallback directly when reading hardcoded 0x7FFE0004 via volatile host read
    volatile const uint32_t* raw_kuser = reinterpret_cast<volatile const uint32_t*>(0x7FFE0004ULL);
    CHECK(*raw_kuser == 0x0FA00000u);

    // 5. Test NotifyMemoryDirty / invalidate_range
    alignas(16) uint8_t dyn_fn[16] = { 0xB8, 111, 0, 0, 0, 0xC3 };  // mov eax, 111; ret
    const uint64_t dyn_va = reinterpret_cast<uint64_t>(dyn_fn);
    CHECK(run_win64(dyn_va, 0, 0, 0, 0, 0, 0) == 111ULL);
    CHECK(run_win64(dyn_va, 0, 0, 0, 0, 0, 0) == 111ULL);
    const uint32_t v2 = 222u;
    std::memcpy(dyn_fn + 1, &v2, 4);
    runtime.invalidate_range(dyn_va, sizeof(dyn_fn));
    CHECK(run_win64(dyn_va, 0, 0, 0, 0, 0, 0) == 222ULL);

    // 6. Inspect built PE DLLs (xtajit64.dll & xtajit.dll): imports == ntdll.dll only, exports present, 0 x18
    int rc = 0;
    const std::string readobj = std::string(llvm_bin_dir) + "/llvm-readobj";
    const std::string objdump = std::string(llvm_bin_dir) + "/llvm-objdump";

    const std::string info64 = run_cmd_capture(
        readobj + " --coff-imports --coff-exports \"" + xtajit64_dll + "\"", rc);
    CHECK(rc == 0);
    CHECK(info64.find("Name: ntdll.dll") != std::string::npos);
    CHECK(info64.find("KERNEL32.dll") == std::string::npos);
    CHECK(info64.find("kernel32.dll") == std::string::npos);
    CHECK(info64.find("Name: ProcessInit") != std::string::npos);
    CHECK(info64.find("Name: BeginSimulation") != std::string::npos);
    CHECK(info64.find("Name: ExitToX64") != std::string::npos);

    const std::string info32 = run_cmd_capture(
        readobj + " --coff-imports --coff-exports \"" + xtajit_dll + "\"", rc);
    CHECK(rc == 0);
    CHECK(info32.find("Name: ntdll.dll") != std::string::npos);
    CHECK(info32.find("Name: BTCpuProcessInit") != std::string::npos);
    CHECK(info32.find("Name: BTCpuSimulate") != std::string::npos);

    const std::string x18_64 = run_cmd_capture(
        objdump + " -d \"" + xtajit64_dll + "\" | grep -w x18 || true", rc);
    CHECK(x18_64.empty());
    const std::string x18_32 = run_cmd_capture(
        objdump + " -d \"" + xtajit_dll + "\" | grep -w x18 || true", rc);
    CHECK(x18_32.empty());

    std::printf(
        "test_personality_wine_bridge: PASS (add6=%llu cb6=%llu sse2=%llu ff_hits=%llu ec_calls=%llu kuser=0x%llx)\n",
        static_cast<unsigned long long>(run_win64(fn_add6, 1, 2, 3, 4, 5, 6)),
        static_cast<unsigned long long>(cb_ans),
        static_cast<unsigned long long>(sse_ans),
        static_cast<unsigned long long>(runtime.stats().fast_forward_hits),
        static_cast<unsigned long long>(runtime.stats().ec_calls),
        static_cast<unsigned long long>(k_tier2));
    return 0;
}
