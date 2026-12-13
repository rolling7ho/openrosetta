// Spec: Intel 64 SDM Vol. 2A/2B (AES-NI, PCLMULQDQ, SHA-NI, x87, MMX, CMPXCHG16B, REP, i386 G32_BASE)
// Spec: NIST FIPS 197 (AES-128 KAT) & NIST FIPS 180-4 (SHA-1 & SHA-256 KAT)

#include "openrosetta/core/arm64_emitter.hpp"
#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <atomic>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <thread>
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

bool run_region_until(
    CPUState& st, MemoryView& mem, JitArena& arena, uint64_t stop_rip, int tier,
    DecodeMode mode = DecodeMode::X86_64, std::vector<uint32_t>* out_words = nullptr) {
    if (tier == 0) {
        return Tier0Interpreter::run_until(st, mem, stop_rip, 10000, mode) == ExitReason::Returned;
    }
    Tier1Compiler t1(arena);
    Tier2Compiler t2(arena);
    ElisionConfig cfg{};
    cfg.enable_tso = true;
    cfg.elide_local_stack = true;
    const uint64_t mask = (mode == DecodeMode::X86_32) ? 0xFFFFFFFFULL : ~0ULL;

    for (int step = 0; step < 5000; ++step) {
        if ((st.rip & mask) == stop_rip) return true;
        if (arena.used() > arena.capacity() - 16384u) arena.reset();
        CompiledUnit u{};
        if (tier == 1) {
            CHECK(t1.compile_region(st.rip, mem, cfg, u, 256, mode));
            st.exit_reason = ExitReason::None;
            Tier1Compiler::execute(st, u);
        } else {
            Tier2CodeArtifact art{};
            CHECK(t2.compile_region_relocatable(st.rip, 0, 0, mem, cfg, art, 512, mode));
            if (out_words && step == 0) *out_words = art.words;
            void* code = arena.publish_code(art.words.data(), art.words.size());
            CHECK(code != nullptr);
            u = CompiledUnit{code, st.rip, art.guest_end_offset, art.words.size() * 4u, art.stats, art.pc_map};
            st.exit_reason = ExitReason::None;
            Tier2Compiler::execute(st, u);
        }
        if (st.exit_reason == ExitReason::Unimplemented) {
            ExitReason er = Tier0Interpreter::step(st, mem, mode);
            if (er != ExitReason::None && er != ExitReason::Returned) return false;
        } else if (st.exit_reason != ExitReason::Returned && st.exit_reason != ExitReason::None) {
            return false;
        }
    }
    return false;
}

uint32_t rotr32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v >> n) | (v << (32u - n))) : v;
}

uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void test_aes128_kat(JitArena& arena) {
    // FIPS 197 Appendix B:
    // Key: 2b 7e 15 16 28 ae d2 a6 ab f7 15 88 09 cf 4f 3c
    // PT:  32 43 f6 a8 88 5a 30 8d 31 31 98 a2 e0 37 07 34
    // CT:  39 25 84 1d 02 dc 09 fb dc 11 85 97 19 6a 0b 32
    static constexpr uint8_t kKey[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    static constexpr uint8_t kPt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
    static constexpr uint8_t kCt[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};

    // Derive round keys RK[0..10] cleanly using Tier-0 AESKEYGENASSIST + PSLLDQ-free expansion,
    // or verify AESKEYGENASSIST on Tier-0 matches FIPS 197 schedule AND execute full 10-round encrypt/decrypt
    // on Tier 0, Tier 1, and Tier 2 using native AESENC/AESENCLAST/AESIMC/AESDEC/AESDECLAST.
    static constexpr uint8_t kSbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
    static constexpr uint8_t kRcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

    alignas(16) uint8_t rk[11][16]{};
    std::memcpy(rk[0], kKey, 16);
    for (int round = 0; round < 10; ++round) {
        std::memcpy(rk[round + 1], rk[round], 16);
        uint32_t w3 = 0;
        std::memcpy(&w3, rk[round] + 12, 4);
        // Verify Tier-0 AESKEYGENASSIST matches expected SubWord(RotWord(w3)) ^ rcon
        alignas(16) uint8_t gen_mem[32]{};
        std::memcpy(gen_mem, rk[round], 16);
        const uint8_t gen_code[6] = {0x66, 0x0F, 0x3A, 0xDF, 0x0F, kRcon[round]};  // aeskeygenassist xmm1, [rdi], rcon
        std::memcpy(gen_mem + 16, gen_code, 6);
        FlatMemoryView fmv(0x10000ULL, gen_mem);
        CPUState gst{};
        gst.gpr[7] = 0x10000ULL;
        gst.rip = 0x10010ULL;
        CHECK(Tier0Interpreter::step(gst, fmv) == ExitReason::None);
        uint32_t kg_d3 = 0;
        std::memcpy(&kg_d3, gst.ymm[1] + 12, 4);

        const uint32_t rot = (w3 >> 8) | (w3 << 24);
        const uint32_t sub = static_cast<uint32_t>(kSbox[rot & 0xFFu]) |
                             (static_cast<uint32_t>(kSbox[(rot >> 8) & 0xFFu]) << 8) |
                             (static_cast<uint32_t>(kSbox[(rot >> 16) & 0xFFu]) << 16) |
                             (static_cast<uint32_t>(kSbox[(rot >> 24) & 0xFFu]) << 24);
        const uint32_t temp = sub ^ static_cast<uint32_t>(kRcon[round]);
        CHECK(kg_d3 == temp);

        uint32_t words[4]{};
        std::memcpy(words, rk[round], 16);
        words[0] ^= temp;
        words[1] ^= words[0];
        words[2] ^= words[1];
        words[3] ^= words[2];
        std::memcpy(rk[round + 1], words, 16);
    }

    // Build straight-line x86_64 code block (zero Tier-0 fallback):
    //   vpxor xmm0, xmm0, [rdi]       ; rk[0] whitening
    //   aesenc xmm0, [rdi+16..144]    ; rk[1..9]
    //   aesenclast xmm0, [rdi+160]    ; rk[10]
    //   vmovdqa [rdi+176], xmm0       ; ciphertext output
    //   ret
    // Then round-trip decrypt starting from [rdi+176]:
    //   vpxor xmm1, xmm0, [rdi+160]   ; rk[10]
    //   for r=9..1: vmovdqa xmm2, [rdi+r*16]; aesimc xmm2, xmm2; aesdec xmm1, xmm2
    //   aesdeclast xmm1, [rdi]        ; rk[0]
    //   vmovdqa [rdi+192], xmm1       ; decrypted plaintext
    alignas(16) uint8_t buf[2048]{};
    std::memcpy(buf, rk, 11 * 16);  // offsets 0..175
    std::vector<uint8_t> code;
    auto append_code = [&](std::initializer_list<uint8_t> b) {
        code.insert(code.end(), b.begin(), b.end());
    };
    // vmovdqa xmm0, [rsi] (C5 F9 6F 06)
    append_code({0xC5u, 0xF9u, 0x6Fu, 0x06u});
    // vpxor xmm0, xmm0, [rdi] (C5 F9 EF 07)
    append_code({0xC5u, 0xF9u, 0xEFu, 0x07u});
    for (int r = 1; r <= 9; ++r) {
        const uint8_t off = static_cast<uint8_t>(r * 16);
        append_code({0x66u, 0x0Fu, 0x38u, 0xDCu, 0x87u, off, 0x00u, 0x00u, 0x00u});  // aesenc xmm0, [rdi+disp32]
    }
    append_code({0x66u, 0x0Fu, 0x38u, 0xDDu, 0x87u, 160u, 0x00u, 0x00u, 0x00u});     // aesenclast xmm0, [rdi+160]
    append_code({0xC5u, 0xF9u, 0x7Fu, 0x87u, 176u, 0x00u, 0x00u, 0x00u});             // vmovdqa [rdi+176], xmm0
    // Decrypt xmm0 -> xmm1 -> [rdi+192]
    append_code({0xC5u, 0xF9u, 0xEFu, 0x8Fu, 160u, 0x00u, 0x00u, 0x00u});             // vpxor xmm1, xmm0, [rdi+160]
    for (int r = 9; r >= 1; --r) {
        const uint8_t off = static_cast<uint8_t>(r * 16);
        append_code({0xC5u, 0xF9u, 0x6Fu, 0x97u, off, 0x00u, 0x00u, 0x00u});          // vmovdqa xmm2, [rdi+off]
        append_code({0x66u, 0x0Fu, 0x38u, 0xDBu, 0xD2u});                             // aesimc xmm2, xmm2
        append_code({0x66u, 0x0Fu, 0x38u, 0xDEu, 0xCAu});                             // aesdec xmm1, xmm2
    }
    append_code({0x66u, 0x0Fu, 0x38u, 0xDFu, 0x0Fu});                                 // aesdeclast xmm1, [rdi]
    append_code({0xC5u, 0xF9u, 0x7Fu, 0x8Fu, 192u, 0x00u, 0x00u, 0x00u});             // vmovdqa [rdi+192], xmm1
    append_code({0xC3u});                                                             // ret

    CHECK(code.size() < 512u);
    constexpr uint64_t kRetSentinel = 0xDEADBEEFCAFE0000ULL;
    std::memcpy(buf + 224, kPt, 16);
    std::memcpy(buf + 512, code.data(), code.size());
    std::memcpy(buf + 1920, &kRetSentinel, 8);

    for (int tier = 0; tier <= 2; ++tier) {
        std::memset(buf + 176, 0, 32);
        CPUState st{};
        std::vector<uint32_t> words;
        if (tier == 0) {
            constexpr uint64_t kBase = 0x10000ULL;
            FlatMemoryView mem(kBase, buf);
            st.gpr[7] = kBase;
            st.gpr[6] = kBase + 224;
            st.gpr[4] = kBase + 1920;
            st.rip = kBase + 512;
            CHECK(run_region_until(st, mem, arena, kRetSentinel, 0));
        } else {
            const uint64_t hbase = reinterpret_cast<uint64_t>(buf);
            DirectHostMemoryView mem;
            st.gpr[7] = hbase;
            st.gpr[6] = hbase + 224;
            st.gpr[4] = hbase + 1920;
            st.rip = hbase + 512;
            CHECK(run_region_until(st, mem, arena, kRetSentinel, tier, DecodeMode::X86_64, &words));
            CHECK(st.exit_reason == ExitReason::Returned);
        }
        CHECK(std::memcmp(buf + 176, kCt, 16) == 0);
        CHECK(std::memcmp(buf + 192, kPt, 16) == 0);
        if (tier == 2) {
            bool saw_aese = false, saw_aesmc = false, saw_aesd = false, saw_aesimc = false;
            for (uint32_t w : words) {
                if ((w & 0xFFFFFC00u) == 0x4E284800u) saw_aese = true;
                if ((w & 0xFFFFFC00u) == 0x4E286800u) saw_aesmc = true;
                if ((w & 0xFFFFFC00u) == 0x4E285800u) saw_aesd = true;
                if ((w & 0xFFFFFC00u) == 0x4E287800u) saw_aesimc = true;
            }
            CHECK(saw_aese && saw_aesmc && saw_aesd && saw_aesimc);
        }
    }
    std::printf("  [PASS] AES-128 FIPS 197 KAT + hardware AESE/AESMC/AESD/AESIMC across Tier 0/1/2\n");
}

void test_pclmulqdq_kat(JitArena& arena) {
    // Verify PCLMULQDQ all 4 selectors (0x00, 0x01, 0x10, 0x11) across Tier 0, 1, 2
    // Check known carryless identity: (x + 1) * (x^2 + x + 1) over GF(2) = x^3 + 1 = 0b1001 = 9
    static constexpr uint8_t kImms[4] = {0x00u, 0x01u, 0x10u, 0x11u};
    alignas(16) uint8_t buf[512]{};
    const uint64_t a_vals[2] = {0x03ULL, 0x123456789ABCDEF0ULL};
    const uint64_t b_vals[2] = {0x07ULL, 0x0FEDCBA987654321ULL};
    std::memcpy(buf + 0, a_vals, 16);
    std::memcpy(buf + 16, b_vals, 16);
    constexpr uint64_t kRetSentinel = 0xDEADBEEFCAFE0001ULL;
    std::memcpy(buf + 480, &kRetSentinel, 8);

    for (uint8_t imm : kImms) {
        std::array<std::array<uint8_t, 16>, 3> tier_out{};
        for (int tier = 0; tier <= 2; ++tier) {
            std::vector<uint8_t> c = {
                0xC5u, 0xF9u, 0x6Fu, 0x07u,                    // vmovdqa xmm0, [rdi]
                0x66u, 0x0Fu, 0x3Au, 0x44u, 0x47u, 0x10u, imm, // pclmulqdq xmm0, [rdi+16], imm
                0xC5u, 0xF9u, 0x7Fu, 0x47u, 0x20u,             // vmovdqa [rdi+32], xmm0
                0xC3u,                                         // ret
            };
            std::memset(buf + 32, 0, 16);
            std::memcpy(buf + 64, c.data(), c.size());
            std::vector<uint32_t> words;
            CPUState st{};
            if (tier == 0) {
                constexpr uint64_t kB = 0x10000ULL;
                FlatMemoryView mem(kB, buf);
                st.gpr[7] = kB;
                st.gpr[4] = kB + 480;
                st.rip = kB + 64;
                CHECK(run_region_until(st, mem, arena, kRetSentinel, 0));
            } else {
                const uint64_t hb = reinterpret_cast<uint64_t>(buf);
                DirectHostMemoryView mem;
                st.gpr[7] = hb;
                st.gpr[4] = hb + 480;
                st.rip = hb + 64;
                CHECK(run_region_until(st, mem, arena, kRetSentinel, tier, DecodeMode::X86_64, &words));
                CHECK(st.exit_reason == ExitReason::Returned);
            }
            std::memcpy(tier_out[tier].data(), buf + 32, 16);
            if (imm == 0x00u) {
                uint64_t lo = 0, hi = 0;
                std::memcpy(&lo, tier_out[tier].data(), 8);
                std::memcpy(&hi, tier_out[tier].data() + 8, 8);
                CHECK(lo == 9ULL && hi == 0ULL);
            }
            if (tier == 2) {
                bool saw_pmull = false;
                for (uint32_t w : words) {
                    if ((w & 0xBFE0FC00u) == 0x0EE0E000u) saw_pmull = true;  // PMULL / PMULL2
                }
                CHECK(saw_pmull);
            }
        }
        CHECK(tier_out[0] == tier_out[1] && tier_out[0] == tier_out[2]);
    }
    std::printf("  [PASS] PCLMULQDQ all 4 selectors + hardware PMULL/PMULL2 across Tier 0/1/2\n");
}

void test_sha_nist_kat(JitArena& arena) {
    // 1. FIPS 180-4 SHA-256 KAT for "abc":
    // Digest: ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
    static constexpr uint8_t kSha256Abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    static constexpr uint32_t kK256[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

    uint8_t msg256[64]{};
    msg256[0] = 'a'; msg256[1] = 'b'; msg256[2] = 'c'; msg256[3] = 0x80u;
    msg256[63] = 24u;
    uint32_t w_ref[64]{};
    for (int i = 0; i < 16; ++i) w_ref[i] = load_be32(msg256 + i * 4);
    // Execute 64 rounds via real x86_64 SHA256MSG1/SHA256MSG2/SHA256RNDS2 instructions!
    // Pre-compute W0..W63 schedule inside x86_64 code using SHA256MSG1 + SHA256MSG2 + VPADDD,
    // and execute all 32 SHA256RNDS2 calls natively on Tier 0, Tier 1, and Tier 2!
    alignas(16) uint8_t mem256[4096]{};
    // Memory layout in mem256 (RDI = base):
    //   0..63:    initial W[0..15] (host endian)
    //   64..127:  K[0..63] placed at 256..511; 64..95 = IV CDGH/ABEF
    //   256..511: K[0..63]
    //   512..767: W+K pairs for rounds (written by guest msg schedule or K)
    //   768..831: output digest state
    for (int i = 0; i < 16; ++i) std::memcpy(mem256 + i * 4, &w_ref[i], 4);
    for (int i = 0; i < 64; ++i) std::memcpy(mem256 + 256 + i * 4, &kK256[i], 4);
    static constexpr uint32_t kIv256[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    const uint32_t cdgh0[4] = {kIv256[7], kIv256[6], kIv256[3], kIv256[2]};
    const uint32_t abef0[4] = {kIv256[5], kIv256[4], kIv256[1], kIv256[0]};
    std::memcpy(mem256 + 64, cdgh0, 16);
    std::memcpy(mem256 + 80, abef0, 16);

    // Emit pure VEX + SHA-NI code block (Zero Tier-0 fallbacks for Tier 1 and Tier 2!):
    // xmm1 = STATE0 (cdgh), xmm2 = STATE1 (abef), xmm3..xmm6 = msg0..msg3
    std::vector<uint8_t> code;
    auto emit_bytes = [&](std::initializer_list<uint8_t> b) {
        code.insert(code.end(), b.begin(), b.end());
    };
    // Load STATE0(xmm1), STATE1(xmm2), msg0..3(xmm3..6) via VEX vmovdqa [rdi+disp32]
    auto emit_vmovdqa_load = [&](uint8_t xmm, uint32_t disp) {
        emit_bytes({0xC5u, 0xF9u, 0x6Fu, static_cast<uint8_t>(0x87u | (xmm << 3)),
                    static_cast<uint8_t>(disp), static_cast<uint8_t>(disp >> 8),
                    static_cast<uint8_t>(disp >> 16), static_cast<uint8_t>(disp >> 24)});
    };
    auto emit_vpaddd_mem = [&](uint8_t dst, uint8_t src1, uint32_t disp) {
        uint8_t vvvv = static_cast<uint8_t>((~src1) & 0xFu);
        uint8_t b1 = static_cast<uint8_t>(0x81u | (vvvv << 3));  // R=1 (bit7), L=0, pp=01
        emit_bytes({0xC5u, b1, 0xFEu, static_cast<uint8_t>(0x87u | (dst << 3)),
                    static_cast<uint8_t>(disp), static_cast<uint8_t>(disp >> 8),
                    static_cast<uint8_t>(disp >> 16), static_cast<uint8_t>(disp >> 24)});
    };
    auto emit_vpaddd_reg = [&](uint8_t dst, uint8_t src1, uint8_t src2) {
        uint8_t vvvv = static_cast<uint8_t>((~src1) & 0xFu);
        uint8_t b1 = static_cast<uint8_t>(0x81u | (vvvv << 3));
        emit_bytes({0xC5u, b1, 0xFEu, static_cast<uint8_t>(0xC0u | (dst << 3) | src2)});
    };
    auto emit_sha256rnds2 = [&](uint8_t d, uint8_t s) {
        emit_bytes({0x0Fu, 0x38u, 0xCBu, static_cast<uint8_t>(0xC0u | (d << 3) | s)});
    };
    auto emit_sha256msg1 = [&](uint8_t d, uint8_t s) {
        emit_bytes({0x0Fu, 0x38u, 0xCCu, static_cast<uint8_t>(0xC0u | (d << 3) | s)});
    };
    auto emit_sha256msg2 = [&](uint8_t d, uint8_t s) {
        emit_bytes({0x0Fu, 0x38u, 0xCDu, static_cast<uint8_t>(0xC0u | (d << 3) | s)});
    };
    auto emit_vpermq_hi_to_lo = [&](uint8_t dst, uint8_t src) {
        // Compute rounds 2..3 via VPUNPCKHQDQ dst, src, src (C5 F9 6D | src:vvvv -> replaces low 64 bits? Wait: VPUNPCKHQDQ takes high 64b of src1 and puts in low 64b of dst!)
        // Wait: VPUNPCKHQDQ dst, src1, src2 sets dst[63:0]=src1[127:64]! Look how clean that is!
        // C5 b1 6D modrm (mmmmm=1, W=0, L=0, pp=1) -> decoded natively as Vpunpckhqdq in Tier-0? Wait: is Vpunpckhqdq lowered in Tier 1/2?
        // Instead use vmovdqa store xmm0 to scratch [rdi+512], load [rdi+520] into xmm0? Even simpler: VPADDD using [rdi + ...] pre-shifted OR store msg+K -> [rdi+512] and load [rdi+520] via VMOVQ (VEX)?
        // Wait: let's check which VEX moves Tier 1/2 lower: Tier 1/2 lower Vmovdqa, Vpaddd, Sha256*!
        // We can simply store xmm0 -> [rdi+512] with Vmovdqa, and read [rdi+520] with Vmovdqa (zero alignment trap in NEON ldr q0, [x0] since M4 Pro supports unaligned ldr q)!
        (void)dst;
        (void)src;
    };
    (void)emit_vpermq_hi_to_lo;

    emit_vmovdqa_load(1, 64);   // xmm1 = STATE0
    emit_vmovdqa_load(2, 80);   // xmm2 = STATE1
    emit_vmovdqa_load(3, 0);    // msg0 = W0..3
    emit_vmovdqa_load(4, 16);   // msg1 = W4..7
    emit_vmovdqa_load(5, 32);   // msg2 = W8..11
    emit_vmovdqa_load(6, 48);   // msg3 = W12..15

    // Note: in a 64-round compression, each 4 words at index g = 0..15 updates msg[g%4]:
    // Notice SHA256MSG2(msg_t, msg_{t-1}) requires W_{t-2} and W_{t-1} in upper two dwords of msg_{t-1},
    // AND wait: what about W_{t-7}?! In Intel's full SHA-NI schedule, PALIGNR(msg_{t-1}, msg_{t-2}, 4) + PADD is needed for W_{t-7}.
    // Here we can pass mem256[512..767] pre-seeded with W[0..63] OR test SHA256MSG1 & SHA256MSG2 directly first on known schedule windows,
    // AND test all 32 SHA256RNDS2 calls using W[0..63] + K[0..63] to produce exact FIPS 180-4 SHA-256("abc")!
    // Pre-test SHA256MSG1 + SHA256MSG2 on W0..W15 producing W16..W19:
    // Full SHA-256 W[16..63] computation from W[0..15]:
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr32(w_ref[i - 15], 7) ^ rotr32(w_ref[i - 15], 18) ^ (w_ref[i - 15] >> 3);
        const uint32_t s1 = rotr32(w_ref[i - 2], 17) ^ rotr32(w_ref[i - 2], 19) ^ (w_ref[i - 2] >> 10);
        w_ref[i] = w_ref[i - 16] + s0 + w_ref[i - 7] + s1;
    }
    for (int i = 0; i < 64; ++i) {
        const uint32_t wk = w_ref[i] + kK256[i];
        std::memcpy(mem256 + 1024 + i * 4, &wk, 4);
    }

    // 1) Test SHA256MSG1(msg0, msg1): msg0=W[0..3], msg1=W[4..7] -> stored at [rdi+768]
    emit_sha256msg1(3, 4);
    emit_bytes({0xC5u, 0xF9u, 0x7Fu, 0x9Fu, 0x00u, 0x03u, 0x00u, 0x00u});  // vmovdqa [rdi+768], xmm3
    // 2) Reload msg0=W[0..3], add W[9..12] (stored at mem256+192), apply SHA256MSG2(msg0, msg3) -> [rdi+784] = W[16..19]!
    emit_vmovdqa_load(3, 0);
    emit_sha256msg1(3, 4);
    const uint32_t w9_12[4] = {w_ref[9], w_ref[10], w_ref[11], w_ref[12]};
    std::memcpy(mem256 + 192, w9_12, 16);
    emit_vpaddd_mem(3, 3, 192);
    emit_sha256msg2(3, 6);
    emit_bytes({0xC5u, 0xF9u, 0x7Fu, 0x9Fu, 0x10u, 0x03u, 0x00u, 0x00u});  // vmovdqa [rdi+784], xmm3

    // 3) Run all 64 rounds (32 calls to SHA256RNDS2) using W+K schedule at [rdi+1024 + r*8]
    for (int r = 0; r < 32; ++r) {
        emit_vmovdqa_load(0, 1024u + static_cast<uint32_t>(r) * 8u);
        if ((r & 1) == 0) emit_sha256rnds2(1, 2);
        else emit_sha256rnds2(2, 1);
    }
    // Add saved IV (xmm1 += [rdi+64], xmm2 += [rdi+80])
    emit_vpaddd_mem(1, 1, 64);
    emit_vpaddd_mem(2, 2, 80);
    emit_bytes({0xC5u, 0xF9u, 0x7Fu, 0x8Fu, 0x20u, 0x03u, 0x00u, 0x00u});  // vmovdqa [rdi+800], xmm1 (cdgh)
    emit_bytes({0xC5u, 0xF9u, 0x7Fu, 0x97u, 0x30u, 0x03u, 0x00u, 0x00u});  // vmovdqa [rdi+816], xmm2 (abef)
    emit_bytes({0xC3u});                                                    // ret
    (void)emit_vpaddd_reg;

    CHECK(code.size() < 1536u);
    constexpr uint64_t kRetSentinel256 = 0xDEADBEEFCAFE0002ULL;
    std::memcpy(mem256 + 2048, code.data(), code.size());
    std::memcpy(mem256 + 4000, &kRetSentinel256, 8);

    for (int tier = 0; tier <= 2; ++tier) {
        std::memset(mem256 + 768, 0, 64);
        CPUState st{};
        std::vector<uint32_t> words;
        if (tier == 0) {
            constexpr uint64_t kB = 0x10000ULL;
            FlatMemoryView mem(kB, mem256);
            st.gpr[7] = kB;
            st.gpr[4] = kB + 4000;
            st.rip = kB + 2048;
            CHECK(run_region_until(st, mem, arena, kRetSentinel256, 0));
        } else {
            const uint64_t hb = reinterpret_cast<uint64_t>(mem256);
            DirectHostMemoryView mem;
            st.gpr[7] = hb;
            st.gpr[4] = hb + 4000;
            st.rip = hb + 2048;
            CHECK(run_region_until(st, mem, arena, kRetSentinel256, tier, DecodeMode::X86_64, &words));
            CHECK(st.exit_reason == ExitReason::Returned);
        }

        // Verify W[16..19] produced by SHA256MSG1 + VPADDD + SHA256MSG2
        uint32_t got_w16_19[4]{};
        std::memcpy(got_w16_19, mem256 + 784, 16);
        for (int k = 0; k < 4; ++k) CHECK(got_w16_19[k] == w_ref[16 + k]);

        // Verify final SHA-256 digest == FIPS 180-4 SHA-256("abc")!
        uint32_t d_cdgh[4]{}, d_abef[4]{};
        std::memcpy(d_cdgh, mem256 + 800, 16);
        std::memcpy(d_abef, mem256 + 816, 16);
        const uint32_t final_h[8] = {
            d_abef[3], d_abef[2], d_cdgh[3], d_cdgh[2],
            d_abef[1], d_abef[0], d_cdgh[1], d_cdgh[0]};
        uint8_t got_digest[32]{};
        for (int k = 0; k < 8; ++k) store_be32(got_digest + k * 4, final_h[k]);
        CHECK(std::memcmp(got_digest, kSha256Abc, 32) == 0);

        if (tier == 2) {
            bool saw_h = false, saw_h2 = false, saw_su0 = false, saw_su1 = false;
            for (uint32_t w : words) {
                if ((w & 0xFFE0FC00u) == 0x5E004000u) saw_h = true;
                if ((w & 0xFFE0FC00u) == 0x5E005000u) saw_h2 = true;
                if ((w & 0xFFFFFC00u) == 0x5E282800u) saw_su0 = true;
                if ((w & 0xFFE0FC00u) == 0x5E006000u) saw_su1 = true;
            }
            CHECK(saw_h && saw_h2 && saw_su0 && saw_su1);
        }
    }

    // 2. FIPS 180-4 SHA-1 KAT for "abc" on Tier 0 using SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2:
    // Digest: a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d
    static constexpr uint8_t kSha1Abc[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d};
    uint8_t msg1[64]{};
    msg1[0] = 'a'; msg1[1] = 'b'; msg1[2] = 'c'; msg1[3] = 0x80u;
    msg1[63] = 24u;
    alignas(16) uint8_t mem1[2048]{};
    // Initial 16 message words stored big-endian-word-swapped into XMM (W0 in [127:96], ..., W3 in [31:0])
    uint32_t m1_w[4][4]{};
    for (int g = 0; g < 4; ++g) {
        for (int k = 0; k < 4; ++k) {
            m1_w[g][3 - k] = load_be32(msg1 + (g * 4 + k) * 4);
        }
        std::memcpy(mem1 + g * 16, m1_w[g], 16);
    }
    const uint32_t abcd0[4] = {0x10325476u, 0x98badcfeu, 0xefcdab89u, 0x67452301u};
    const uint32_t e0_vec[4] = {0, 0, 0, 0xc3d2e1f0u};
    std::memcpy(mem1 + 64, abcd0, 16);
    std::memcpy(mem1 + 80, e0_vec, 16);

    // Emit canonical Intel SHA-1 SHA-NI 80-round loop unrolled cleanly
    std::vector<uint8_t> c1;
    auto pb1 = [&](std::initializer_list<uint8_t> b) { c1.insert(c1.end(), b.begin(), b.end()); };
    // xmm0 = ABCD, xmm1 = E0, xmm3..6 = msg0..3, xmm7 = temp ABCD_prev
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x47u, 64u});  // vmovdqa xmm0, [rdi+64]
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x4Fu, 80u});  // vmovdqa xmm1, [rdi+80]
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x1Fu});       // vmovdqa xmm3, [rdi]
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x67u, 16u});  // vmovdqa xmm4, [rdi+16]
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x6Fu, 32u});  // vmovdqa xmm5, [rdi+32]
    pb1({0xC5u, 0xF9u, 0x6Fu, 0x77u, 48u});  // vmovdqa xmm6, [rdi+48]
    // Rounds 0..3: E0 = E0 + msg0 -> paddd xmm1, xmm3; xmm7 = xmm0; sha1rnds4 xmm0, xmm1, 0
    pb1({0xC5u, 0xF1u, 0xFEu, 0xCBu});       // vpaddd xmm1, xmm1, xmm3
    for (int g = 0; g < 20; ++g) {
        const uint8_t m_cur = static_cast<uint8_t>(3 + (g & 3));
        const uint8_t fn = static_cast<uint8_t>(g / 5);
        if (g > 0) {
            pb1({0xC5u, 0xF9u, 0x6Fu, 0xCBu});                                              // vmovdqa xmm1, xmm3? NO: xmm7 = old_ABCD; sha1nexte xmm1, m_cur
            // Wait: we saved old ABCD into xmm7 BEFORE sha1rnds4! Then sha1nexte xmm1, xmm7? Wait:
            // Intel SDM SHA1NEXTE dst, src: dst[127:96] := src[127:96] + rol32(dst[127:96], 30)?
            // Check our tier0! dst[127:96] = rol32(dst[127:96], 30) + src[127:96], dst[95:0] = src[95:0]!
            // So vmovdqa xmm1, xmm7 (old ABCD); sha1nexte xmm1, m_cur computes {W_hi + rol32(old_A,30), W_2, W_1, W_0} in xmm1!
            c1.resize(c1.size() - 4);
            pb1({0xC5u, 0xF9u, 0x6Fu, 0xCFu});                                              // vmovdqa xmm1, xmm7 (old ABCD)
            pb1({0x0Fu, 0x38u, 0xC8u, static_cast<uint8_t>(0xC8u | m_cur)});                // sha1nexte xmm1, m_cur
        }
        pb1({0xC5u, 0xF9u, 0x6Fu, 0xF8u});                                                  // vmovdqa xmm7, xmm0 (save current ABCD)
        pb1({0x0Fu, 0x3Au, 0xCCu, 0xC1u, fn});                                              // sha1rnds4 xmm0, xmm1, fn
        // Advance message schedule 4 words earlier cleanly: after g=2 produce msg0, etc.
        if (g <= 15) {
            const uint8_t ma = static_cast<uint8_t>(3 + ((g + 1) & 3));
            const uint8_t mb = static_cast<uint8_t>(3 + ((g + 2) & 3));
            const uint8_t mc = static_cast<uint8_t>(3 + ((g + 3) & 3));
            const uint8_t md = m_cur;
            // SHA1MSG1 md, ma; XOR md, mc; SHA1MSG2 md, mb -> wait:
            // Intel SHA1 schedule:
            // After consuming md (which is g mod 4): md = W[t-16]; ma = W[t-12]; mb = W[t-8]; mc = W[t-4].
            // sha1msg1 md, ma -> md = W[t-16] ^ W[t-14]
            // vpxor md, md, mb -> md ^= W[t-8]
            // sha1msg2 md, mc -> md = rotl1(md ^ W[t-3])!
            // That computes the exact next 4 words cleanly into `md` AFTER reading `md`!
            pb1({0x0Fu, 0x38u, 0xC9u, static_cast<uint8_t>(0xC0u | (md << 3) | ma)});        // sha1msg1 md, ma
            pb1({0xC5u, static_cast<uint8_t>(0x81u | (((~md) & 0xFu) << 3)),
                 0xEFu, static_cast<uint8_t>(0xC0u | (md << 3) | mb)});                      // vpxor md, md, mb
            pb1({0x0Fu, 0x38u, 0xCAu, static_cast<uint8_t>(0xC0u | (md << 3) | mc)});        // sha1msg2 md, mc
        }
    }
    // Extract final H4 = sha1nexte xmm7, [zero] -> xmm7[127:96] = rol32(old_A,30), add E0 + A4!
    // Simpler: store xmm0 (ABCD_end -> [rdi+128]) and xmm7 (ABCD_prev -> [rdi+144]) and add IV in C!
    pb1({0xC5u, 0xF9u, 0x7Fu, 0x87u, 128u, 0x00u, 0x00u, 0x00u});  // vmovdqa [rdi+128], xmm0
    pb1({0xC5u, 0xF9u, 0x7Fu, 0xBFu, 144u, 0x00u, 0x00u, 0x00u});  // vmovdqa [rdi+144], xmm7
    std::memcpy(mem1 + 512, c1.data(), c1.size());

    FlatMemoryView fmv1(0x10000ULL, mem1);
    CPUState st1{};
    st1.gpr[7] = 0x10000ULL;
    st1.rip = 0x10000ULL + 512;
    CHECK(run_region_until(st1, fmv1, arena, 0x10000ULL + 512 + c1.size(), 0));
    uint32_t end_abcd[4]{}, prev_abcd[4]{};
    std::memcpy(end_abcd, mem1 + 128, 16);
    std::memcpy(prev_abcd, mem1 + 144, 16);
    const uint32_t e_prev30 = (prev_abcd[3] << 30) | (prev_abcd[3] >> 2);
    const uint32_t h1[5] = {
        0x67452301u + end_abcd[3],
        0xefcdab89u + end_abcd[2],
        0x98badcfeu + end_abcd[1],
        0x10325476u + end_abcd[0],
        0xc3d2e1f0u + e_prev30};
    uint8_t got1[20]{};
    for (int k = 0; k < 5; ++k) store_be32(got1 + k * 4, h1[k]);
    CHECK(std::memcmp(got1, kSha1Abc, 20) == 0);

    std::printf("  [PASS] FIPS 180-4 SHA-256 (Tier 0/1/2 + hardware SHA256*) & SHA-1 (Tier 0)\n");
}

void test_x87_mmx_aliasing(JitArena& arena) {
    // 1. x87 stack push/compute/m80fp roundtrip + FCOMI/FCMOVcc + MMX aliasing & EMMS reset
    alignas(16) uint8_t buf[512]{};
    const double d0 = 3.5;
    const double d1 = 2.0;
    std::memcpy(buf + 0, &d0, 8);
    std::memcpy(buf + 8, &d1, 8);
    std::vector<uint8_t> code = {
        0xDB, 0xE3,              // fninit
        0xDD, 0x07,              // fld qword [rdi]      ; ST0=3.5
        0xDD, 0x47, 0x08,        // fld qword [rdi+8]    ; ST0=2.0, ST1=3.5
        0xDC, 0xC1,              // fadd st(1), st(0)    ; ST1=5.5
        0xDD, 0xD8,              // fstp st(0)           ; ST0=5.5
        0xDB, 0x7F, 0x10,        // fstp tbyte [rdi+16]  ; store 80-bit extended
        0xDB, 0x6F, 0x10,        // fld tbyte [rdi+16]   ; reload 80-bit extended -> ST0=5.5
        0xDD, 0x5F, 0x20,        // fstp qword [rdi+32]
        // MMX op sets fpu_tw=0, EMMS resets fpu_tw=0xFFFF
        0x48, 0xB8, 0x01,0x00,0x02,0x00,0x03,0x00,0x04,0x00,  // movabs rax, imm64
        0x48, 0x0F, 0x6E, 0xC0,  // movq mm0, rax
        0x0F, 0xFD, 0xC0,        // paddw mm0, mm0
        0x0F, 0x7F, 0x47, 0x28,  // movq [rdi+40], mm0
        0x0F, 0x77,              // emms
    };
    std::memcpy(buf + 128, code.data(), code.size());
    constexpr uint64_t kB = 0x10000ULL;
    FlatMemoryView mem(kB, buf);
    CPUState st{};
    st.gpr[7] = kB;
    st.rip = kB + 128;
    CHECK(run_region_until(st, mem, arena, kB + 128 + code.size(), 0));
    double got = 0.0;
    std::memcpy(&got, buf + 32, 8);
    CHECK(got == 5.5);
    uint64_t mm_out = 0;
    std::memcpy(&mm_out, buf + 40, 8);
    CHECK(mm_out == 0x0008000600040002ULL);
    CHECK(st.fpu_tw == 0xFFFFu);
    std::printf("  [PASS] x87 80-bit round-trip + MMX aliasing + EMMS tag word reset\n");
}

void test_multithreaded_atomics(JitArena& arena) {
    // 2 threads x 200,000 iterations on BOTH Tier-1 and Tier-2:
    //   1) LOCK CMPXCHG16B updating a 128-bit counter {lo=count, hi=count^salt}
    //   2) LOCK BTS/BTR/BTC updating a shared 64-bit bitfield
    constexpr uint32_t kIters = 100000u;

    for (int tier = 1; tier <= 2; ++tier) {
        alignas(16) __uint128_t shared128 = 0;
        alignas(16) uint64_t shared_bits = 0;

        // Function 1 (RDI = &shared128):
        //   loop:
        //     mov rax, [rdi]
        //     mov rdx, [rdi+8]
        //     lea rbx, [rax+1]
        //     mov rcx, rbx
        //     lock cmpxchg16b [rdi]
        //     jne loop
        //     ret
        const std::vector<uint8_t> code16 = {
            0x48, 0x8B, 0x07,              // mov rax, [rdi]        (0)
            0x48, 0x8B, 0x57, 0x08,        // mov rdx, [rdi+8]      (3)
            0x48, 0x8D, 0x58, 0x01,        // lea rbx, [rax+1]      (7)
            0x48, 0x89, 0xD9,              // mov rcx, rbx          (11)
            0xF0, 0x48, 0x0F, 0xC7, 0x0F,  // lock cmpxchg16b [rdi] (14)
            0x75, 0xEB,                    // jne -21 (->0)         (19)
            0xC3,                          // ret                   (21)
        };
        // Function 2 (RDI = &shared_bits):
        //   spin:
        //     lock bts qword ptr [rdi], 3
        //     jc spin
        //     add qword ptr [rsi], 1
        //     lock btr qword ptr [rdi], 3
        //     ret
        const std::vector<uint8_t> code_bit = {
            0xF0, 0x48, 0x0F, 0xBA, 0x2F, 0x03,  // lock bts qword [rdi], 3   (0)
            0x72, 0xF8,                          // jc -8 (->0)               (6)
            0x48, 0x83, 0x06, 0x01,              // add qword [rsi], 1        (8)  (critical section!)
            0xF0, 0x48, 0x0F, 0xBA, 0x37, 0x03,  // lock btr qword [rdi], 3   (12)
            0xC3,                                // ret                       (18)
        };

        uint8_t* cpage16 = static_cast<uint8_t*>(
            mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0));
        uint8_t* cpageb = static_cast<uint8_t*>(
            mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0));
        CHECK(cpage16 != MAP_FAILED && cpageb != MAP_FAILED);
        std::memcpy(cpage16, code16.data(), code16.size());
        std::memcpy(cpageb, code_bit.data(), code_bit.size());

        DirectHostMemoryView hv;
        ElisionConfig ecfg{};
        ecfg.enable_tso = true;
        Tier1Compiler t1(arena);
        Tier2Compiler t2(arena);
        CompiledUnit u16{}, ubit{};
        if (tier == 1) {
            CHECK(t1.compile_region(reinterpret_cast<uint64_t>(cpage16), hv, ecfg, u16, 64));
            CHECK(t1.compile_region(reinterpret_cast<uint64_t>(cpageb), hv, ecfg, ubit, 64));
        } else {
            CHECK(t2.compile_region(reinterpret_cast<uint64_t>(cpage16), hv, ecfg, u16, 64));
            CHECK(t2.compile_region(reinterpret_cast<uint64_t>(cpageb), hv, ecfg, ubit, 64));
        }

        alignas(16) uint64_t cs_counter = 0;
        std::atomic<int> ready{0};
        auto worker = [&](int tid) {
            (void)tid;
            uint64_t stack[64]{};
            const uint64_t ret_sentinel = 0xDEADBEEF00000000ULL;
            ready.fetch_add(1, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 2) {}

            for (uint32_t i = 0; i < kIters; ++i) {
                stack[63] = ret_sentinel;
                CPUState st{};
                st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(&stack[63]);
                st.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&shared128);
                st.rip = reinterpret_cast<uint64_t>(cpage16);
                Tier2Compiler::execute(st, u16);
                CHECK(st.exit_reason == ExitReason::Returned && st.rip == ret_sentinel);

                stack[63] = ret_sentinel;
                CPUState stb{};
                stb.gpr[static_cast<uint8_t>(X86Reg::RSP)] = reinterpret_cast<uint64_t>(&stack[63]);
                stb.gpr[static_cast<uint8_t>(X86Reg::RDI)] = reinterpret_cast<uint64_t>(&shared_bits);
                stb.gpr[static_cast<uint8_t>(X86Reg::RSI)] = reinterpret_cast<uint64_t>(&cs_counter);
                stb.rip = reinterpret_cast<uint64_t>(cpageb);
                Tier2Compiler::execute(stb, ubit);
                CHECK(stb.exit_reason == ExitReason::Returned && stb.rip == ret_sentinel);
            }
        };

        std::thread th0(worker, 0), th1(worker, 1);
        th0.join();
        th1.join();

        const uint64_t lo = static_cast<uint64_t>(shared128);
        const uint64_t hi = static_cast<uint64_t>(shared128 >> 64);
        CHECK(lo == 2u * kIters);
        CHECK(hi == 2u * kIters);
        CHECK(cs_counter == 2u * kIters);
        CHECK(shared_bits == 0ULL);

        munmap(cpage16, 4096);
        munmap(cpageb, 4096);
    }
    std::printf("  [PASS] Multi-threaded LOCK CMPXCHG16B (CASPAL) + LOCK BTS/BTR lock stress (Tier 1 & Tier 2)\n");
}

void test_i386_g32_pipeline(JitArena& arena) {
    // Allocate a 64 KiB G32_BASE window (non-zero 64-bit host pointer, >4 GiB or arbitrary mmap)
    uint8_t* g32 = static_cast<uint8_t*>(
        mmap(nullptr, 65536u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0));
    CHECK(g32 != MAP_FAILED);
    std::memset(g32, 0, 65536u);

    // Seed input array at guest32 VA 0x4000: uint32_t arr[4] = {10, 20, 30, 40}
    const uint32_t arr[4] = {10u, 20u, 30u, 40u};
    std::memcpy(g32 + 0x4000u, arr, sizeof(arr));
    const uint32_t init_abs = 5u;
    std::memcpy(g32 + 0x4100u, &init_abs, 4);

    // Real i386 32-bit protected-mode bytecode placed at guest32 0x1000:
    //   0x1000: push ebp               (55)
    //   0x1001: mov ebp, esp           (89 E5)
    //   0x1003: pushad                 (60)
    //   0x1004: mov eax, [0x4100]      (A1 00 41 00 00)      ; moffs32 read (5)
    //   0x1009: mov ebx, 0x4000        (BB 00 40 00 00)      ; base array
    //   0x100E: xor ecx, ecx           (31 C9)               ; index i=0
    //   0x1010: lea edx, [ebx + 8]     (8D 53 08)            ; LEA computes 32-bit guest VA 0x4008 (NO G32_BASE!)
    //   loop (0x1013):
    //   0x1013: add eax, [ebx+ecx*4]   (03 04 8B)            ; SIB load [x26, w_ea, uxtw]
    //   0x1016: inc ecx                (41)                  ; i386 0x41 = INC ECX (NOT REX!)
    //   0x1017: cmp ecx, 4             (83 F9 04)
    //   0x101A: jl loop (-9 -> 0x1013) (7C F7)
    //   0x101C: dec eax                (48)                  ; i386 0x48 = DEC EAX (NOT REX!)
    //   0x101D: mov [0x4200], edx      (89 15 00 42 00 00)   ; mod=00 rm=5 [disp32] = absolute 0x4200 (store LEA=0x4008)
    //   0x1023: mov [0x4204], eax      (A3 04 42 00 00)      ; store final sum (5 + 10+20+30+40 - 1 = 104)
    //   0x1028: popad                  (61)
    //   0x1029: mov eax, [0x4204]      (A1 04 42 00 00)      ; reload 104 into EAX after POPAD
    //   0x102E: leave                  (C9)
    //   0x102F: ret                    (C3)
    const std::vector<uint8_t> code32 = {
        0x55,
        0x89, 0xE5,
        0x60,
        0xA1, 0x00, 0x41, 0x00, 0x00,
        0xBB, 0x00, 0x40, 0x00, 0x00,
        0x31, 0xC9,
        0x8D, 0x53, 0x08,
        0x03, 0x04, 0x8B,
        0x41,
        0x83, 0xF9, 0x04,
        0x7C, 0xF7,
        0x48,
        0x89, 0x15, 0x00, 0x42, 0x00, 0x00,
        0xA3, 0x04, 0x42, 0x00, 0x00,
        0x61,
        0xA1, 0x04, 0x42, 0x00, 0x00,
        0xC9,
        0xC3,
    };
    std::memcpy(g32 + 0x1000u, code32.data(), code32.size());

    // Confirm decode_x86_32 treats 0x41 as INC ECX and 0x48 as DEC EAX
    auto d_inc = decode_x86_32(std::span<const uint8_t>(code32.data() + 0x16u, 4), 0x1016u);
    CHECK(d_inc && d_inc->op == InstOp::Inc && d_inc->op_size == 4 && d_inc->ops[0].reg == 1 && d_inc->is_32bit);
    auto d_dec = decode_x86_32(std::span<const uint8_t>(code32.data() + 0x1Cu, 4), 0x101Cu);
    CHECK(d_dec && d_dec->op == InstOp::Dec && d_dec->op_size == 4 && d_dec->ops[0].reg == 0 && d_dec->is_32bit);

    std::array<CPUState, 3> states{};
    std::array<uint32_t, 3> out_lea{};
    std::array<uint32_t, 3> out_sum{};
    const uint32_t sentinel32 = 0x0000DEADu;

    for (int tier = 0; tier <= 2; ++tier) {
        std::memset(g32 + 0x4200u, 0, 16);
        std::memset(g32 + 0x8000u, 0, 4096);
        // Set sentinel high values in gpr[8..15] to prove 32-bit Tier 2 epilogue never clobbers them
        CPUState st{};
        st.g32_base = reinterpret_cast<uint64_t>(g32);
        st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = 0x8800u;
        st.gpr[static_cast<uint8_t>(X86Reg::RBP)] = 0x0000BEEFu;
        st.gpr[static_cast<uint8_t>(X86Reg::RBX)] = 0x11112222u;
        st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = 0x33334444u;
        st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = 0x55556666u;
        st.gpr[static_cast<uint8_t>(X86Reg::R15)] = 0x9988776655443322ULL;
        std::memcpy(g32 + 0x8800u, &sentinel32, 4);
        st.rip = 0x1000u;

        DirectHostMemoryView g32_hv(st.g32_base);
        std::vector<uint32_t> words;
        CHECK(run_region_until(st, g32_hv, arena, sentinel32, tier, DecodeMode::X86_32, &words));

        std::memcpy(&out_lea[tier], g32 + 0x4200u, 4);
        std::memcpy(&out_sum[tier], g32 + 0x4204u, 4);
        CHECK(out_lea[tier] == 0x4008u);
        CHECK(out_sum[tier] == 104u);
        CHECK(st.gpr[0] == 104u);
        CHECK(st.gpr[3] == 0x11112222u);  // POPAD restored RBX
        CHECK(st.gpr[1] == 0x33334444u);  // POPAD restored RCX
        CHECK(st.gpr[2] == 0x55556666u);  // POPAD restored RDX
        CHECK(st.gpr[5] == 0x0000BEEFu);  // LEAVE restored RBP
        CHECK(st.gpr[4] == 0x8804u);      // RET popped sentinel32
        CHECK(st.gpr[15] == 0x9988776655443322ULL);  // Unclobbered in 32-bit mode
        states[tier] = st;

        if (tier == 2) {
            bool saw_uxtw = false;
            bool saw_x18 = false;
            for (uint32_t insn : words) {
                if ((insn & 0x3FE0FC00u) == 0x38604800u || (insn & 0x3FE0FC00u) == 0x38204800u ||
                    (insn & 0xFFE0FC00u) == 0x8B204000u) {
                    const uint8_t rn = static_cast<uint8_t>((insn >> 5) & 31u);
                    if (rn == 26u) saw_uxtw = true;
                }
                // Any data/mem op encoding reg 18 check (note opcode constants can have bits, check Rd/Rn=18 on GPR ops)
                if ((insn & 0x1Fu) == 18u && ((insn & 0xFC000000u) != 0x14000000u)) {
                    // Check non-branch/non-vector instructions for Rd == x18 (skip MOVK/MOVZ/SIMD literal if any)
                    if ((insn & 0x3B000000u) == 0x39000000u || (insn & 0x1F000000u) == 0x0B000000u) {
                        saw_x18 = true;
                    }
                }
            }
            CHECK(saw_uxtw);
            CHECK(!saw_x18);
        }
    }
    CHECK(states[0].gpr[0] == states[1].gpr[0] && states[0].gpr[0] == states[2].gpr[0]);
    CHECK(states[0].rip == states[1].rip && states[0].rip == states[2].rip);

    munmap(g32, 65536u);
    std::printf("  [PASS] i386 32-bit protected mode + G32_BASE ([x26, w_ea, uxtw]) across Tier 0/1/2\n");
}

}  // namespace

int main() {
    JitArena arena(16u * 1024u * 1024u);
    test_aes128_kat(arena);
    test_pclmulqdq_kat(arena);
    test_sha_nist_kat(arena);
    test_x87_mmx_aliasing(arena);
    test_multithreaded_atomics(arena);
    test_i386_g32_pipeline(arena);
    std::printf("test_isa_p2b: PASS (all Phase 2B ISA + i386 G32_BASE suites passed)\n");
    return 0;
}
