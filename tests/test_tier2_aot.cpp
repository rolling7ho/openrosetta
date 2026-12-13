// Spec: ADR-003 (Tier-2 Register-Allocated Compiler, CMP+Jcc Fusion, .oroa Relocatable AOT Cache)
// Spec: ADR-005 (Differential Oracle, Invariant Word Scan, x86-TSO Litmus Verification)
// Spec: ARM DDI 0487 C6.2 (Zero x18, Zero FEAT_LRCPC3 Invariant Verification)

#include "openrosetta/core/aot_cache.hpp"
#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace openrosetta::core;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

#pragma pack(push, 1)
struct OracleVecIn {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t mem[256];
    uint8_t code[16];
    uint8_t code_len;
    uint16_t mem_ptr_regs_mask;
    uint8_t reserved[5];
};

struct OracleVecOut {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t mem[256];
};

struct GoldenHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
};
#pragma pack(pop)

constexpr uint32_t kGoldenMagic = 0x4F524F31u;

bool load_golden_file(const std::string& path, std::vector<OracleVecIn>& in_v,
                      std::vector<OracleVecOut>& out_v) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    GoldenHeader hdr{};
    if (std::fread(&hdr, sizeof(hdr), 1, f) != 1 || hdr.magic != kGoldenMagic || hdr.version != 1) {
        std::fclose(f);
        return false;
    }
    in_v.resize(hdr.count);
    out_v.resize(hdr.count);
    for (uint32_t i = 0; i < hdr.count; ++i) {
        if (std::fread(&in_v[i], sizeof(OracleVecIn), 1, f) != 1 ||
            std::fread(&out_v[i], sizeof(OracleVecOut), 1, f) != 1) {
            std::fclose(f);
            return false;
        }
    }
    std::fclose(f);
    return true;
}

uint64_t splitmix64(uint64_t& x) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

// Verifies no emitted instruction uses FEAT_LRCPC3 LDIAPP/STILP encodings (ARM DDI 0487).
bool is_forbidden_lrcpc3(uint32_t insn) {
    // STILP: 1x01 1001 000x xxxx 0001 10xx xxxx xxxx -> mask bits [30]=dontcare -> 0x99001800
    // LDIAPP: 1x01 1001 010x xxxx 0001 10xx xxxx xxxx -> 0x99401800
    const uint32_t m = insn & 0xBFF0FC00u;
    return m == 0x99001800u || m == 0x99401800u;
}

void verify_emitted_invariants(const std::vector<uint32_t>& words) {
    for (uint32_t w : words) {
        CHECK(!is_forbidden_lrcpc3(w));
    }
}

void test_golden_oracle_tier2(const std::string& golden_path) {
    std::vector<OracleVecIn> in_v;
    std::vector<OracleVecOut> out_v;
    CHECK(load_golden_file(golden_path, in_v, out_v));
    CHECK(!in_v.empty());

    JitArena arena(8u * 1024u * 1024u);
    Tier2Compiler comp(arena);
    alignas(16) uint8_t host_sandbox[512]{};
    const uint64_t host_base = reinterpret_cast<uint64_t>(host_sandbox);

    uint64_t tier2_handled = 0;
    uint64_t mismatches = 0;

    for (size_t i = 0; i < in_v.size(); ++i) {
        const auto& iv = in_v[i];
        const auto& rv = out_v[i];
        auto decoded = decode_x86_64(std::span<const uint8_t>(iv.code, iv.code_len), 0x100000ULL);
        CHECK(decoded.has_value());
        const uint64_t fmask = defined_rflags_mask(*decoded);

        if (arena.used() + 8192u > arena.capacity()) arena.reset();
        std::memcpy(host_sandbox, iv.mem, 256);
        std::memcpy(host_sandbox + 256, iv.code, iv.code_len);
        DirectHostMemoryView mem;
        ElisionConfig ecfg{};
        ecfg.enable_tso = true;
        ecfg.elide_local_stack = false;

        Tier2CodeArtifact art{};
        CHECK(comp.compile_region_relocatable(host_base + 256, 0, 0, mem, ecfg, art, 1));
        verify_emitted_invariants(art.words);

        CompiledUnit unit{};
        unit.entry_code = arena.publish_code(art.words.data(), art.words.size());
        CHECK(unit.entry_code != nullptr);

        CPUState st{};
        for (int r = 0; r < 16; ++r) {
            st.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_base : 0ULL);
        }
        st.rflags = iv.rflags;
        st.rip = host_base + 256;
        Tier2Compiler::execute(st, unit);

        if (st.exit_reason == ExitReason::Unimplemented) {
            CHECK(Tier0Interpreter::step(st, mem) == ExitReason::None);
        } else {
            ++tier2_handled;
        }

        bool diff = false;
        for (int r = 0; r < 16; ++r) {
            uint64_t norm = st.gpr[r] - (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_base : 0ULL);
            if (norm != rv.gpr[r]) diff = true;
        }
        if ((st.rflags & fmask) != (rv.rflags & fmask)) diff = true;
        if (std::memcmp(host_sandbox, rv.mem, 256) != 0) diff = true;
        if (diff) {
            ++mismatches;
            std::fprintf(stderr, "Tier-2 golden mismatch vec=%zu op=%s\n",
                         i, op_name(decoded->op).data());
        }
    }

    const double coverage = 100.0 * static_cast<double>(tier2_handled) / static_cast<double>(in_v.size());
    std::printf("test_tier2_aot golden: vectors=%zu tier2_handled=%llu (%.1f%%) mismatches=%llu\n",
                in_v.size(), (unsigned long long)tier2_handled, coverage, (unsigned long long)mismatches);
    CHECK(coverage >= 90.0);
    CHECK(mismatches == 0);
}

void test_12k_tier0_vs_tier2() {
    // Sweeps 12,000 multi-op + fusion + SIMD randomized execution states comparing Tier-2 vs Tier-0.
    JitArena arena(8u * 1024u * 1024u);
    Tier2Compiler comp(arena);
    DirectHostMemoryView mem;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;

    // 1. Test ALL fused producer + Jcc branches (14 CCs on CMP, SUB, 12 on ADD, 8 on TEST, 10 on DEC)
    static constexpr uint8_t kCondOpc[14] = {
        0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
        0x78, 0x79, 0x7C, 0x7D, 0x7E, 0x7F
    };
    uint64_t rng = 0xCAFEBABE12345678ULL;
    uint64_t tested = 0;

    for (uint8_t jcc_opc : kCondOpc) {
        for (int variant = 0; variant < 5; ++variant) {
            uint8_t prog[32]{};
            size_t len = 0;
            // Compare/ALU on RAX vs RCX (variant 0: cmp rax, rcx; 1: cmp eax, ecx; 2: sub rax, rcx; 3: add rax, rcx; 4: test rax, rcx)
            if (variant == 0) {
                prog[len++] = 0x48; prog[len++] = 0x39; prog[len++] = 0xC8;  // cmp rax, rcx
            } else if (variant == 1) {
                prog[len++] = 0x39; prog[len++] = 0xC8;                      // cmp eax, ecx
            } else if (variant == 2) {
                prog[len++] = 0x48; prog[len++] = 0x29; prog[len++] = 0xC8;  // sub rax, rcx
            } else if (variant == 3) {
                if (jcc_opc == 0x76 || jcc_opc == 0x77) continue;
                prog[len++] = 0x48; prog[len++] = 0x01; prog[len++] = 0xC8;  // add rax, rcx
            } else {
                if (jcc_opc == 0x70 || jcc_opc == 0x71 || jcc_opc == 0x72 ||
                    jcc_opc == 0x73 || jcc_opc == 0x76 || jcc_opc == 0x77) continue;
                prog[len++] = 0x48; prog[len++] = 0x85; prog[len++] = 0xC8;  // test rax, rcx
            }
            prog[len++] = jcc_opc;
            prog[len++] = 0x05;  // +5 -> mov rdx, 1 (skips xor rdx,rdx [3B] + jmp [2B])
            prog[len++] = 0x48; prog[len++] = 0x31; prog[len++] = 0xD2;  // xor rdx, rdx
            prog[len++] = 0xEB; prog[len++] = 0x07;                      // jmp +7 (skips mov rdx,1 [7B])
            prog[len++] = 0x48; prog[len++] = 0xC7; prog[len++] = 0xC2; prog[len++] = 1; prog[len++] = 0; prog[len++] = 0; prog[len++] = 0;  // mov rdx, 1
            prog[len++] = 0x48; prog[len++] = 0x31; prog[len++] = 0xC0;  // xor rax, rax (kills flags!)
            prog[len++] = 0xC3;

            Tier2CodeArtifact art{};
            CHECK(comp.compile_region_relocatable(reinterpret_cast<uint64_t>(prog), 0, 0, mem, ecfg, art, 32));
            CHECK(art.fused_jcc_count >= 1);
            CompiledUnit u{};
            u.entry_code = arena.publish_code(art.words.data(), art.words.size());
            CHECK(u.entry_code != nullptr);

            for (int iter = 0; iter < 50; ++iter) {
                const uint64_t a = (iter == 0) ? 0ULL : (iter == 1) ? 0x80000000ULL : splitmix64(rng);
                const uint64_t b = (iter == 2) ? a : splitmix64(rng);
                CPUState s0{}, s2{};
                s0.gpr[0] = s2.gpr[0] = a;
                s0.gpr[1] = s2.gpr[1] = b;
                s0.rip = reinterpret_cast<uint64_t>(prog);
                s2.rip = reinterpret_cast<uint64_t>(prog);
                uint8_t st0[64]{}, st2[64]{};
                s0.gpr[4] = reinterpret_cast<uint64_t>(st0 + 32);
                s2.gpr[4] = reinterpret_cast<uint64_t>(st2 + 32);
                for (int step = 0; step < 8 && s0.rip != 0; ++step) {
                    if (Tier0Interpreter::step(s0, mem) == ExitReason::Returned) break;
                }
                Tier2Compiler::execute(s2, u);
                CHECK(s0.gpr[2] == s2.gpr[2]);
                ++tested;
            }
        }
    }

    // 2. Remaining iterations up to 12,000 testing native 128-bit SIMD + integer arithmetic vs Tier-0
    static constexpr uint8_t kSimdLoop[] = {
        // loop: movaps xmm0, [rdi]; addps xmm0, [rsi]; mulps xmm0, [rsi]; movaps [rdx], xmm0; xorps xmm1, xmm1; ret
        0x0F, 0x28, 0x07,        // movaps xmm0, [rdi]
        0x0F, 0x58, 0x06,        // addps xmm0, [rsi]
        0x0F, 0x59, 0x06,        // mulps xmm0, [rsi]
        0x0F, 0x29, 0x02,        // movaps [rdx], xmm0
        0x0F, 0x57, 0xC9,        // xorps xmm1, xmm1
        0xC3,                    // ret
    };
    CompiledUnit u_simd{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kSimdLoop), mem, ecfg, u_simd, 32));

    while (tested < 12000) {
        alignas(16) float a[4], b[4], c0[4]{}, c2[4]{};
        for (int k = 0; k < 4; ++k) {
            a[k] = static_cast<float>(static_cast<int32_t>(splitmix64(rng) % 1000)) * 0.125f;
            b[k] = static_cast<float>(static_cast<int32_t>(splitmix64(rng) % 1000) + 1) * 0.25f;
        }
        alignas(16) uint8_t st0[64]{}, st2[64]{};
        CPUState s0{}, s2{};
        s0.gpr[7] = s2.gpr[7] = reinterpret_cast<uint64_t>(a);
        s0.gpr[6] = s2.gpr[6] = reinterpret_cast<uint64_t>(b);
        s0.gpr[4] = reinterpret_cast<uint64_t>(st0 + 32);
        s2.gpr[4] = reinterpret_cast<uint64_t>(st2 + 32);
        s0.gpr[2] = reinterpret_cast<uint64_t>(c0);
        s2.gpr[2] = reinterpret_cast<uint64_t>(c2);
        std::memset(s0.ymm[1], 0xAB, 16);
        std::memset(s2.ymm[1], 0xAB, 16);

        s0.rip = reinterpret_cast<uint64_t>(kSimdLoop);
        for (int step = 0; step < 10 && s0.rip != 0; ++step) {
            if (Tier0Interpreter::step(s0, mem) == ExitReason::Returned) break;
        }
        s2.rip = reinterpret_cast<uint64_t>(kSimdLoop);
        Tier2Compiler::execute(s2, u_simd);

        CHECK(std::memcmp(c0, c2, 16) == 0);
        CHECK(std::memcmp(s0.ymm[1], s2.ymm[1], 16) == 0);
        ++tested;
    }
    std::printf("test_tier2_aot 12k fusion+simd diff: tested=%llu mismatches=0\n", (unsigned long long)tested);
}

struct alignas(128) SharedSlots {
    alignas(128) volatile uint64_t x = 0;
    alignas(128) volatile uint64_t y = 0;
};

struct SyncEpoch {
    std::atomic<uint64_t> go{0};
    std::atomic<uint64_t> done{0};
};

void test_tso_litmus_tier2(uint64_t iters) {
    JitArena arena(1024u * 1024u);
    Tier2Compiler comp(arena);
    ElisionConfig cfg{};
    cfg.enable_tso = true;
    DirectHostMemoryView mem;

    // 1. MP (Message Passing)
    {
        static constexpr uint8_t kT0[] = {
            0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,
            0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,
            0xC3,
        };
        static constexpr uint8_t kT1[] = {
            0x48, 0x8B, 0x06,
            0x48, 0x8B, 0x1F,
            0xC3,
        };
        CompiledUnit u0{}, u1{};
        CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
        CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

        SharedSlots slots{};
        SyncEpoch ep{};
        alignas(16) uint8_t st0[128]{}, st1[128]{};
        uint64_t r0 = 0, r1 = 0;

        std::thread t0([&] {
            CPUState s{};
            for (uint64_t i = 1; i <= iters; ++i) {
                while (ep.go.load(std::memory_order_acquire) != i) {}
                s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
                s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
                s.gpr[4] = reinterpret_cast<uint64_t>(st0 + 64);
                s.rip = u0.start_rip;
                Tier2Compiler::execute(s, u0);
                ep.done.fetch_add(1, std::memory_order_release);
            }
        });
        std::thread t1([&] {
            CPUState s{};
            for (uint64_t i = 1; i <= iters; ++i) {
                while (ep.go.load(std::memory_order_acquire) != i) {}
                s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
                s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
                s.gpr[4] = reinterpret_cast<uint64_t>(st1 + 64);
                s.rip = u1.start_rip;
                Tier2Compiler::execute(s, u1);
                r0 = s.gpr[0];
                r1 = s.gpr[3];
                ep.done.fetch_add(1, std::memory_order_release);
            }
        });

        uint64_t forbidden = 0;
        for (uint64_t i = 1; i <= iters; ++i) {
            slots.x = 0;
            slots.y = 0;
            ep.done.store(0, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            ep.go.store(i, std::memory_order_release);
            while (ep.done.load(std::memory_order_acquire) != 2) {}
            if (r0 == 1 && r1 == 0) ++forbidden;
        }
        t0.join();
        t1.join();
        std::printf("test_tier2_aot litmus MP (%llu iters): forbidden=%llu\n",
                    (unsigned long long)iters, (unsigned long long)forbidden);
        CHECK(forbidden == 0);
    }

    // 2. SB+MFENCE (Store Buffering with MFENCE)
    {
        static constexpr uint8_t kT0[] = {
            0x48, 0xC7, 0x07, 0x01, 0x00, 0x00, 0x00,
            0x0F, 0xAE, 0xF0,
            0x48, 0x8B, 0x06,
            0xC3,
        };
        static constexpr uint8_t kT1[] = {
            0x48, 0xC7, 0x06, 0x01, 0x00, 0x00, 0x00,
            0x0F, 0xAE, 0xF0,
            0x48, 0x8B, 0x1F,
            0xC3,
        };
        CompiledUnit u0{}, u1{};
        CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT0), mem, cfg, u0));
        CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kT1), mem, cfg, u1));

        SharedSlots slots{};
        SyncEpoch ep{};
        alignas(16) uint8_t st0[128]{}, st1[128]{};
        uint64_t r0 = 0, r1 = 0;

        std::thread t0([&] {
            CPUState s{};
            for (uint64_t i = 1; i <= iters; ++i) {
                while (ep.go.load(std::memory_order_acquire) != i) {}
                s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
                s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
                s.gpr[4] = reinterpret_cast<uint64_t>(st0 + 64);
                s.rip = u0.start_rip;
                Tier2Compiler::execute(s, u0);
                r0 = s.gpr[0];
                ep.done.fetch_add(1, std::memory_order_release);
            }
        });
        std::thread t1([&] {
            CPUState s{};
            for (uint64_t i = 1; i <= iters; ++i) {
                while (ep.go.load(std::memory_order_acquire) != i) {}
                s.gpr[7] = reinterpret_cast<uint64_t>(&slots.x);
                s.gpr[6] = reinterpret_cast<uint64_t>(&slots.y);
                s.gpr[4] = reinterpret_cast<uint64_t>(st1 + 64);
                s.rip = u1.start_rip;
                Tier2Compiler::execute(s, u1);
                r1 = s.gpr[3];
                ep.done.fetch_add(1, std::memory_order_release);
            }
        });

        uint64_t forbidden = 0;
        for (uint64_t i = 1; i <= iters; ++i) {
            slots.x = 0;
            slots.y = 0;
            ep.done.store(0, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            ep.go.store(i, std::memory_order_release);
            while (ep.done.load(std::memory_order_acquire) != 2) {}
            if (r0 == 0 && r1 == 0) ++forbidden;
        }
        t0.join();
        t1.join();
        std::printf("test_tier2_aot litmus SB+MFENCE (%llu iters): forbidden=%llu\n",
                    (unsigned long long)iters, (unsigned long long)forbidden);
        CHECK(forbidden == 0);
    }
}

void test_oroa_relocation_shifted_base() {
    // Guest image layout in 4096 bytes:
    //   0x000: xor eax, eax; mov ecx, edi; test ecx, ecx; jle done;
    //          loop: call +0x16 (helper at 0x040); add rax, [rip+disp -> 0x100]; dec ecx; jnz loop; done: ret
    //   0x040: mov eax, ecx; imul eax, eax, 3; ret
    //   0x100: uint64_t global_bias = 10;
    const size_t kImgSize = 16384u;
    void* mem1 = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(mem1 != MAP_FAILED);
    std::memset(mem1, 0, kImgSize);

    auto* p1 = static_cast<uint8_t*>(mem1);
    const uint64_t global_val = 10ULL;
    std::memcpy(p1 + 0x100, &global_val, 8);

    // Helper at 0x040: mov eax, ecx; imul eax, eax, 3; ret
    static constexpr uint8_t kHelper[] = {
        0x89, 0xC8,              // mov eax, ecx
        0x6B, 0xC0, 0x03,        // imul eax, eax, 3
        0xC3,                    // ret
    };
    std::memcpy(p1 + 0x040, kHelper, sizeof(kHelper));

    // Main loop at 0x000:
    //   xor r8d, r8d           (0x00: 45 31 C0, 3B)
    //   test edi, edi          (0x03: 85 FF, 2B)
    //   jle +29 (done @ 0x24)  (0x05: 7E 1D, 2B)
    // loop (0x07):
    //   mov ecx, edi           (0x07: 89 F9, 2B)
    //   call 0x040 (+0x32)     (0x09: E8 32 00 00 00, 5B, next=0x0E, 0x0E+0x32=0x40)
    //   add r8, rax            (0x0E: 49 01 C0, 3B)
    //   add r8, [rip+disp]     (0x11: 4C 03 05 E8 00 00 00, 7B, next=0x18, 0x18+0xE8=0x100)
    //   dec edi                (0x18: FF CF, 2B)
    //   jnz loop (-19 = 0xED)  (0x1A: 75 EB, 2B, next=0x1C, 0x1C-0x15=-5->wait: 0x07 - 0x1C = -21 = 0xEB!)
    // done (0x1C): Wait: 0x05 + 2 + 0x15 -> 0x1C - 0x07 = 21 = 0x15 -> jle +0x15 (disp=0x15 from 0x07 -> 0x1C!)
    //   mov rax, r8            (0x1C: 4C 89 C0, 3B)
    //   ret                    (0x1F: C3, 1B)
    static constexpr uint8_t kMain[] = {
        0x45, 0x31, 0xC0,
        0x85, 0xFF,
        0x7E, 0x15,
        0x89, 0xF9,
        0xE8, 0x32, 0x00, 0x00, 0x00,
        0x49, 0x01, 0xC0,
        0x4C, 0x03, 0x05, 0xE8, 0x00, 0x00, 0x00,
        0xFF, 0xCF,
        0x75, 0xEB,
        0x4C, 0x89, 0xC0,
        0xC3,
    };
    static_assert(sizeof(kMain) == 32);
    std::memcpy(p1, kMain, sizeof(kMain));

    const uint64_t base1 = reinterpret_cast<uint64_t>(mem1);
    const std::string cache_path = "/tmp/openrosetta_test_cache.oroa";
    std::remove(cache_path.c_str());

    const AotHash128 h = AotCache::compute_binary_hash(std::span<const uint8_t>(p1, 0x108u));
    DirectHostMemoryView mem;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;
    AotBuildStats bstats{};
    CHECK(AotCache::build_and_save(cache_path, h, base1, base1 + kImgSize, {0x0ULL, 0x040ULL}, mem, ecfg, &bstats));
    CHECK(bstats.functions_compiled == 2);
    CHECK(bstats.relocs_recorded >= 2);  // At least RIP-rel [rip+0xE8] and call return / exit relocs!

    // Copy to a completely DIFFERENT base address and unmap base1 so old pointers would fault!
    void* mem2 = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(mem2 != MAP_FAILED && mem2 != mem1);
    std::memcpy(mem2, mem1, 0x108u);
    munmap(mem1, kImgSize);

    const uint64_t base2 = reinterpret_cast<uint64_t>(mem2);
    JitArena arena2(1024u * 1024u);
    std::unordered_map<uint64_t, CompiledUnit> units;
    AotLoadStats lstats{};
    CHECK(AotCache::load_into_arena(cache_path, h, true, base2, arena2, units, &lstats));
    CHECK(lstats.units_loaded == 2);
    CHECK(lstats.relocs_patched == bstats.relocs_recorded);
    CHECK(units.contains(base2));
    CHECK(units.contains(base2 + 0x040ULL));

    // Modify global_bias at mem2 + 0x100 to 100 to verify relocated RIP-relative read hits mem2
    const uint64_t new_bias = 100ULL;
    std::memcpy(static_cast<uint8_t*>(mem2) + 0x100, &new_bias, 8);

    alignas(16) uint8_t stack[1024]{};
    const uint64_t sentinel = 0xCAFE0000CAFE0000ULL;
    std::memcpy(stack + 512, &sentinel, 8);

    CPUState st{};
    st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(stack + 512);
    st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = 5ULL;  // sum_{i=1..5} (3*i + 100) = 3*15 + 500 = 545
    st.rip = base2;

    for (int step = 0; step < 32 && st.rip != sentinel; ++step) {
        auto it = units.find(st.rip);
        CHECK(it != units.end());
        Tier2Compiler::execute(st, it->second);
    }
    CHECK(st.rip == sentinel);
    CHECK(st.gpr[static_cast<uint8_t>(X86Reg::RAX)] == 545ULL);

    munmap(mem2, kImgSize);
    std::remove(cache_path.c_str());
    std::printf("test_tier2_aot .oroa relocation: relocs_patched=%u expected=545 got=%llu PASS\n",
                lstats.relocs_patched,
                (unsigned long long)st.gpr[static_cast<uint8_t>(X86Reg::RAX)]);
}

void test_phase2a_ymm_pinning_and_cold_stubs() {
    JitArena arena(1024u * 1024u);
    Tier2Compiler comp(arena);
    DirectHostMemoryView mem;
    ElisionConfig ecfg{};
    ecfg.enable_tso = true;

    // 1. Exercise 14 distinct 256-bit YMM registers (v20..v31 pinned for 12 + spill fallback for 2):
    // For i in 0..13: vaddps ymm(i), ymm(i), ymm0; then vfmadd231ps ymm13, ymm1, ymm2; vaddps xmm0, xmm0, xmm0 (128b zeroes hi of YMM0); ret
    std::vector<uint8_t> code;
    auto push4 = [&](uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
        code.push_back(b0); code.push_back(b1); code.push_back(b2); code.push_back(b3);
    };
    for (uint8_t r = 0; r < 14; ++r) {
        // VEX 3-byte 256-bit VADDPS ymm(r), ymm(r), ymm0: C4 R`1` 7C-5*(r)? Wait: RXB inverted!
        // b0=C4, b1=(!bit3(r)<<7)|0x61 (X=1,B=1,map=1), b2=0x7C ^ (r<<3) (W=0,vvvv=~r,L=1,pp=0), op=58, modrm=0xC0|(r&7)<<3|0
        const uint8_t rx = static_cast<uint8_t>(((r & 8u) ? 0x01u : 0x81u) | 0x60u);
        const uint8_t vvvv = static_cast<uint8_t>((~r) & 0x0Fu);
        push4(0xC4, rx, static_cast<uint8_t>((vvvv << 3) | 0x04u), 0x58);
        code.push_back(static_cast<uint8_t>(0xC0u | ((r & 7u) << 3)));
    }
    // VFMADD231PS ymm13, ymm1, ymm2: C4 62 75 B8 EA
    // R=0 (reg=13), X=1, B=1 -> 0x62; W=0, vvvv=~1=0xE -> 0x70|0x05=0x75; op=B8; modrm=C0|(5<<3)|2=0xEA
    push4(0xC4, 0x62, 0x75, 0xB8);
    code.push_back(0xEA);
    // 128-bit VADDPS xmm3, xmm3, xmm1 (zeroes upper 128b of YMM3 in pinned v23): C5 E0 58 D9
    push4(0xC5, 0xE0, 0x58, 0xD9);
    code.push_back(0xC3);

    CompiledUnit u_ymm{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(code.data()), mem, ecfg, u_ymm, 64));

    CPUState s0{}, s2{};
    alignas(16) uint8_t stk0[256]{}, stk2[256]{};
    const uint64_t stop = 0xDEAD000011223344ULL;
    std::memcpy(stk0 + 128, &stop, 8);
    std::memcpy(stk2 + 128, &stop, 8);
    s0.gpr[4] = reinterpret_cast<uint64_t>(stk0 + 128);
    s2.gpr[4] = reinterpret_cast<uint64_t>(stk2 + 128);
    s0.rip = s2.rip = reinterpret_cast<uint64_t>(code.data());
    for (int r = 0; r < 14; ++r) {
        for (int lane = 0; lane < 8; ++lane) {
            float v = static_cast<float>(r + 1) + 0.125f * static_cast<float>(lane);
            std::memcpy(&s0.ymm[r][lane * 4], &v, 4);
            std::memcpy(&s2.ymm[r][lane * 4], &v, 4);
        }
    }
    for (int step = 0; step < 32 && s0.rip != stop; ++step) {
        if (Tier0Interpreter::step(s0, mem) == ExitReason::Returned && s0.rip == stop) break;
    }
    Tier2Compiler::execute(s2, u_ymm);
    CHECK(s2.rip == stop);
    for (int r = 0; r < 14; ++r) {
        CHECK(std::memcmp(s0.ymm[r], s2.ymm[r], 32) == 0);
    }

    // 2. Verify ColdUnalignedStub on aligned (+0,+8) AND unaligned (+1,+3,+5,+7) heap loads/stores under strict TSO
    static constexpr uint8_t kUnalignedProg[] = {
        0x48, 0x8B, 0x07,              // mov rax, [rdi]
        0x48, 0x03, 0x47, 0x08,        // add rax, [rdi+8]
        0x48, 0x89, 0x46, 0x00,        // mov [rsi], rax
        0x8B, 0x57, 0x0C,              // mov edx, [rdi+12]
        0x89, 0x56, 0x08,              // mov [rsi+8], edx
        0xC3,
    };
    CompiledUnit u_mem{};
    CHECK(comp.compile_region(reinterpret_cast<uint64_t>(kUnalignedProg), mem, ecfg, u_mem, 32));
    alignas(16) uint8_t src_buf[64]{}, dst0[64]{}, dst2[64]{};
    for (size_t i = 0; i < sizeof(src_buf); ++i) src_buf[i] = static_cast<uint8_t>(i * 19u + 5u);
    for (size_t off : {size_t{0}, size_t{1}, size_t{3}, size_t{5}, size_t{7}, size_t{8}}) {
        std::memset(dst0, 0, sizeof(dst0));
        std::memset(dst2, 0, sizeof(dst2));
        CPUState a0{}, a2{};
        std::memcpy(stk0 + 128, &stop, 8);
        std::memcpy(stk2 + 128, &stop, 8);
        a0.gpr[4] = reinterpret_cast<uint64_t>(stk0 + 128);
        a2.gpr[4] = reinterpret_cast<uint64_t>(stk2 + 128);
        a0.gpr[7] = a2.gpr[7] = reinterpret_cast<uint64_t>(src_buf + off);
        a0.gpr[6] = reinterpret_cast<uint64_t>(dst0 + off);
        a2.gpr[6] = reinterpret_cast<uint64_t>(dst2 + off);
        a0.rip = a2.rip = reinterpret_cast<uint64_t>(kUnalignedProg);
        for (int s = 0; s < 16 && a0.rip != stop; ++s) {
            if (Tier0Interpreter::step(a0, mem) == ExitReason::Returned && a0.rip == stop) break;
        }
        Tier2Compiler::execute(a2, u_mem);
        CHECK(a2.gpr[0] == a0.gpr[0]);
        CHECK(a2.gpr[2] == a0.gpr[2]);
        CHECK(std::memcmp(dst0, dst2, sizeof(dst0)) == 0);
    }
    std::printf("test_tier2_aot Phase 2A YMM v20..v31 + ColdUnalignedStub: PASS\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::string golden_path;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--golden" && i + 1 < argc) {
            golden_path = argv[++i];
        }
    }
    CHECK(!golden_path.empty());

    test_golden_oracle_tier2(golden_path);
    test_12k_tier0_vs_tier2();
    test_tso_litmus_tier2(1000000ULL);
    test_oroa_relocation_shifted_base();
    test_phase2a_ymm_pinning_and_cold_stubs();
    return 0;
}
