// Spec: ADR-005 Track 1 (Phase 2B Differential ISA Oracle: AES-NI, PCLMULQDQ, x87, MMX, CMPXCHG16B, REP)
// Spec: Intel 64 SDM Vol. 2A/2B (Exhaustive Commercial ISA Differential Verification vs x86_64 + Golden)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace openrosetta::core;

namespace {

#pragma pack(push, 1)
struct OracleP2BVecIn {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint64_t fpu_regs[8];
    uint16_t fpu_sw;
    uint16_t fpu_cw;
    uint8_t mem[256];
    uint8_t code[16];
    uint8_t code_len;
    uint8_t exec_mode;  // 0 = GPR/XMM, 1 = x87 stack (4 init entries), 2 = MMX
    uint16_t mem_ptr_regs_mask;
    uint8_t reserved[4];
};

struct OracleP2BVecOut {
    uint64_t gpr[16];
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint64_t fpu_regs[8];
    uint16_t fpu_sw;
    uint8_t mem[256];
};
#pragma pack(pop)

struct GoldenP2BHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
};

constexpr uint32_t kGoldenP2BMagic = 0x4F524F32u;  // "ORO2"

uint64_t splitmix64(uint64_t& x) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

bool is_x87_pop_op(InstOp op) {
    switch (op) {
    case InstOp::Fstp:
    case InstOp::Fistp:
    case InstOp::Faddp:
    case InstOp::Fsubp:
    case InstOp::Fsubrp:
    case InstOp::Fmulp:
    case InstOp::Fdivp:
    case InstOp::Fdivrp:
    case InstOp::Fcomp:
    case InstOp::Fucomp:
    case InstOp::Fcomip:
    case InstOp::Fucomip:
        return true;
    default:
        return false;
    }
}

bool is_x87_double_pop_op(InstOp op) {
    return op == InstOp::Fcompp || op == InstOp::Fucompp;
}

bool is_x87_push_op(InstOp op) {
    switch (op) {
    case InstOp::Fld:
    case InstOp::Fild:
    case InstOp::Fld1:
    case InstOp::Fldl2t:
    case InstOp::Fldl2e:
    case InstOp::Fldpi:
    case InstOp::Fldlg2:
    case InstOp::Fldln2:
    case InstOp::Fldz:
        return true;
    default:
        return false;
    }
}

std::vector<OracleP2BVecIn> build_p2b_corpus() {
    std::vector<OracleP2BVecIn> vecs;
    vecs.reserve(2400);
    uint64_t rng = 0x20261213CAFEBABEULL;

    auto init_vec = [&](uint8_t exec_mode) {
        OracleP2BVecIn v{};
        for (int r = 0; r < 16; ++r) v.gpr[r] = splitmix64(rng);
        v.gpr[7] = 32;   // RDI -> mem + 32 (16B aligned)
        v.gpr[6] = 80;   // RSI -> mem + 80 (16B aligned)
        v.gpr[5] = 144;  // RBP -> mem + 144
        v.gpr[4] = 192;  // RSP -> mem + 192
        v.mem_ptr_regs_mask = (1u << 7) | (1u << 6) | (1u << 5) | (1u << 4);
        v.rflags = rflags::RESERVED1 | rflags::IF | (splitmix64(rng) & rflags::ARITH_MASK);
        v.fpu_cw = 0x037Fu;
        v.exec_mode = exec_mode;
        for (int x = 0; x < 16; ++x) {
            uint64_t lo = splitmix64(rng), hi = splitmix64(rng);
            std::memcpy(v.xmm[x], &lo, 8);
            std::memcpy(v.xmm[x] + 8, &hi, 8);
        }
        for (int f = 0; f < 8; ++f) {
            if (exec_mode == 1) {
                static constexpr double kExactFloats[8] = {1.5, -2.25, 4.75, 0.5, -8.125, 3.0, -0.5, 16.0};
                double d = kExactFloats[(splitmix64(rng)) % 8];
                std::memcpy(&v.fpu_regs[f], &d, 8);
            } else {
                v.fpu_regs[f] = splitmix64(rng);
            }
        }
        for (size_t i = 0; i < sizeof(v.mem); i += 8) {
            uint64_t mv = splitmix64(rng);
            std::memcpy(v.mem + i, &mv, 8);
        }
        return v;
    };

    auto push = [&](OracleP2BVecIn v, std::initializer_list<uint8_t> bytes) {
        v.code_len = static_cast<uint8_t>(bytes.size());
        size_t i = 0;
        for (uint8_t b : bytes) v.code[i++] = b;
        vecs.push_back(v);
    };

    // 1. AES-NI (AESENC, AESENCLAST, AESDEC, AESDECLAST, AESIMC, AESKEYGENASSIST): 240 vecs
    static constexpr uint8_t kAesOp3[5] = {0xDBu, 0xDCu, 0xDDu, 0xDEu, 0xDFu};
    for (int i = 0; i < 240; ++i) {
        OracleP2BVecIn v = init_vec(0);
        if (i % 6 == 5) {
            uint8_t rcon = static_cast<uint8_t>(i);
            if (i & 1) push(v, {0x66u, 0x0Fu, 0x3Au, 0xDFu, 0xCAu, rcon});           // aeskeygenassist xmm1, xmm2, rcon
            else push(v, {0x66u, 0x0Fu, 0x3Au, 0xDFu, 0x07u, rcon});                 // aeskeygenassist xmm0, [rdi], rcon
        } else {
            uint8_t op3 = kAesOp3[i % 5];
            uint8_t dst = static_cast<uint8_t>(i & 7u);
            uint8_t src = static_cast<uint8_t>((i + 3) & 7u);
            if (i & 8) {
                push(v, {0x66u, 0x0Fu, 0x38u, op3, static_cast<uint8_t>((dst << 3) | 7u)});  // op xmm_dst, [rdi]
            } else {
                push(v, {0x66u, 0x0Fu, 0x38u, op3, static_cast<uint8_t>(0xC0u | (dst << 3) | src)});
            }
        }
    }

    // 2. PCLMULQDQ across all 4 imm8 selectors: 160 vecs
    static constexpr uint8_t kPclImm[4] = {0x00u, 0x01u, 0x10u, 0x11u};
    for (int i = 0; i < 160; ++i) {
        OracleP2BVecIn v = init_vec(0);
        uint8_t imm = kPclImm[i & 3u];
        uint8_t dst = static_cast<uint8_t>((i >> 2) & 7u);
        uint8_t src = static_cast<uint8_t>(((i >> 2) + 2) & 7u);
        if (i & 32) push(v, {0x66u, 0x0Fu, 0x3Au, 0x44u, static_cast<uint8_t>((dst << 3) | 7u), imm});
        else push(v, {0x66u, 0x0Fu, 0x3Au, 0x44u, static_cast<uint8_t>(0xC0u | (dst << 3) | src), imm});
    }

    // 3. LOCK CMPXCHG8B & LOCK CMPXCHG16B: 300 vecs (rdi = mem+32 is 16B aligned)
    for (int i = 0; i < 300; ++i) {
        OracleP2BVecIn v = init_vec(0);
        const bool is16b = (i % 2) == 0;
        const bool match = (i % 3) != 0;
        if (is16b) {
            if (match) {
                std::memcpy(&v.gpr[0], v.mem + 32, 8);  // RAX
                std::memcpy(&v.gpr[2], v.mem + 40, 8);  // RDX
            }
            push(v, {0xF0u, 0x48u, 0x0Fu, 0xC7u, 0x0Fu});  // lock cmpxchg16b [rdi]
        } else {
            if (match) {
                uint32_t lo = 0, hi = 0;
                std::memcpy(&lo, v.mem + 32, 4);
                std::memcpy(&hi, v.mem + 36, 4);
                v.gpr[0] = (v.gpr[0] & 0xFFFFFFFF00000000ULL) | lo;
                v.gpr[2] = (v.gpr[2] & 0xFFFFFFFF00000000ULL) | hi;
            }
            push(v, {0xF0u, 0x0Fu, 0xC7u, 0x0Fu});  // lock cmpxchg8b [rdi]
        }
    }

    // 4. LOCK BTS / BTR / BTC / BT + LOCK XADD: 520 vecs
    static constexpr uint8_t kBtOpc[4] = {0xA3u, 0xABu, 0xB3u, 0xBBu};
    for (int i = 0; i < 320; ++i) {
        OracleP2BVecIn v = init_vec(0);
        uint8_t k = static_cast<uint8_t>(i & 3u);
        if (i % 4 == 0 && k != 0) {
            // LOCK BTS/BTR/BTC [rdi+16], imm8
            uint8_t imm = static_cast<uint8_t>(splitmix64(rng) & 63u);
            push(v, {0xF0u, 0x48u, 0x0Fu, 0xBAu, static_cast<uint8_t>(0x47u | ((4u + k) << 3)), 0x10u, imm});
        } else if (i % 4 == 1 && k != 0) {
            // LOCK BTS/BTR/BTC qword [rdi+16], rax (positive & negative bit offsets in [-64..+63])
            int64_t bit_off = static_cast<int64_t>(splitmix64(rng) & 127u) - 64;
            v.gpr[0] = static_cast<uint64_t>(bit_off);
            push(v, {0xF0u, 0x48u, 0x0Fu, kBtOpc[k], 0x47u, 0x10u});
        } else if (i % 4 == 2) {
            // reg-imm8 BT/BTS/BTR/BTC rbx, imm8
            uint8_t imm = static_cast<uint8_t>(splitmix64(rng) & 63u);
            push(v, {0x48u, 0x0Fu, 0xBAu, static_cast<uint8_t>(0xC3u | ((4u + k) << 3)), imm});
        } else {
            // reg-reg BT/BTS/BTR/BTC rbx, rcx
            push(v, {0x48u, 0x0Fu, kBtOpc[k], 0xCBu});
        }
    }
    for (int i = 0; i < 200; ++i) {
        OracleP2BVecIn v = init_vec(0);
        uint8_t w = static_cast<uint8_t>(1u << (i % 4));
        if (w == 1) push(v, {0xF0u, 0x0Fu, 0xC0u, 0x07u});                // lock xadd [rdi], al
        else if (w == 2) push(v, {0xF0u, 0x66u, 0x0Fu, 0xC1u, 0x07u});    // lock xadd [rdi], ax
        else if (w == 4) push(v, {0xF0u, 0x0Fu, 0xC1u, 0x07u});           // lock xadd [rdi], eax
        else push(v, {0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x07u});                // lock xadd [rdi], rax
    }

    // 5. REP / REPE / REPNE String Ops (MOVS, STOS, CMPS, SCAS, LODS): 300 vecs
    for (int i = 0; i < 300; ++i) {
        OracleP2BVecIn v = init_vec(0);
        v.gpr[6] = 16;   // RSI (in 16..79)
        v.gpr[7] = 128;  // RDI (in 128..191)
        const bool df = (i & 1) != 0;
        if (df) {
            v.rflags |= rflags::DF;
            v.gpr[6] = 64;
            v.gpr[7] = 176;
        } else {
            v.rflags &= ~rflags::DF;
        }
        v.gpr[1] = (i % 7 == 0) ? 0u : static_cast<uint64_t>(1u + (i % 5u));  // RCX
        const uint8_t kind = static_cast<uint8_t>(i % 5u);
        const bool wide = (i & 2) != 0;
        const bool rex64 = wide && ((i & 4) != 0);
        if (kind == 0) {
            if (rex64) push(v, {0xF3u, 0x48u, 0xA5u});
            else push(v, {0xF3u, static_cast<uint8_t>(wide ? 0xA5u : 0xA4u)});  // rep movs
        } else if (kind == 1) {
            if (rex64) push(v, {0xF3u, 0x48u, 0xABu});
            else push(v, {0xF3u, static_cast<uint8_t>(wide ? 0xABu : 0xAAu)});  // rep stos
        } else if (kind == 2) {
            if (i % 10 == 2) std::memcpy(v.mem + 128, v.mem + 16, 40);
            const uint8_t rep = (i & 8) ? 0xF2u : 0xF3u;
            if (rex64) push(v, {rep, 0x48u, 0xA7u});
            else push(v, {rep, static_cast<uint8_t>(wide ? 0xA7u : 0xA6u)});    // repe/repne cmps
        } else if (kind == 3) {
            if (i % 10 == 3) v.mem[df ? 176 - 8 : 128 + 8] = static_cast<uint8_t>(v.gpr[0]);
            const uint8_t rep = (i & 8) ? 0xF2u : 0xF3u;
            if (rex64) push(v, {rep, 0x48u, 0xAFu});
            else push(v, {rep, static_cast<uint8_t>(wide ? 0xAFu : 0xAEu)});    // repe/repne scas
        } else {
            if (rex64) push(v, {0xF3u, 0x48u, 0xADu});
            else push(v, {0xF3u, static_cast<uint8_t>(wide ? 0xADu : 0xACu)});  // rep lods
        }
    }

    // 6. MMX instructions: 320 vecs
    static constexpr uint8_t kMmxBinOpc[] = {
        0x60u, 0x61u, 0x62u, 0x63u, 0x64u, 0x65u, 0x66u, 0x67u,
        0x68u, 0x69u, 0x6Au, 0x6Bu, 0x74u, 0x75u, 0x76u,
        0xD4u, 0xD5u, 0xDBu, 0xDFu, 0xE5u, 0xEBu, 0xEFu, 0xF5u,
        0xF8u, 0xF9u, 0xFAu, 0xFBu, 0xFCu, 0xFDu, 0xFEu
    };
    for (int i = 0; i < 320; ++i) {
        OracleP2BVecIn v = init_vec(2);
        const int sel = i % 36;
        if (sel < 30) {
            uint8_t op2 = kMmxBinOpc[sel];
            uint8_t dst = static_cast<uint8_t>(i & 7u);
            uint8_t src = static_cast<uint8_t>((i + 3) & 7u);
            if (i & 1) push(v, {0x0Fu, op2, static_cast<uint8_t>((dst << 3) | 7u)});  // mm, [rdi]
            else push(v, {0x0Fu, op2, static_cast<uint8_t>(0xC0u | (dst << 3) | src)});
        } else if (sel == 30) {
            push(v, {0x0Fu, 0x70u, 0xC1u, static_cast<uint8_t>(i)});                  // pshufw mm0, mm1, imm8
        } else if (sel == 31) {
            push(v, {0x0Fu, 0x71u, 0xF0u, static_cast<uint8_t>(i & 15)});             // psllw mm0, imm8
        } else if (sel == 32) {
            push(v, {0x0Fu, 0x72u, 0xE1u, static_cast<uint8_t>(i & 31)});             // psrad mm1, imm8
        } else if (sel == 33) {
            push(v, {0x0Fu, 0x73u, 0xD2u, static_cast<uint8_t>(i & 63)});             // psrlq mm2, imm8
        } else if (sel == 34) {
            push(v, {0x0Fu, 0xD7u, 0xC2u});                                           // pmovmskb eax, mm2
        } else {
            if (i & 1) push(v, {0x48u, 0x0Fu, 0x6Eu, 0xC0u});                         // movq mm0, rax
            else push(v, {0x0Fu, 0x7Fu, 0x07u});                                      // movq [rdi], mm0
        }
    }

    // 7. x87 FPU stack instructions: 320 vecs
    for (int i = 0; i < 320; ++i) {
        OracleP2BVecIn v = init_vec(1);
        float f32 = 3.25f;
        double f64 = -6.5;
        int16_t i16 = -42;
        int32_t i32 = 1234;
        int64_t i64 = -987654;
        std::memcpy(v.mem + 32, &f64, 8);
        std::memcpy(v.mem + 40, &f32, 4);
        std::memcpy(v.mem + 48, &i64, 8);
        std::memcpy(v.mem + 56, &i32, 4);
        std::memcpy(v.mem + 60, &i16, 2);

        switch (i % 24) {
        case 0:  push(v, {0xD8u, 0xC1u}); break;             // fadd st(0), st(1)
        case 1:  push(v, {0xD8u, 0xE2u}); break;             // fsub st(0), st(2)
        case 2:  push(v, {0xD8u, 0xEAu}); break;             // fsubr st(0), st(2)
        case 3:  push(v, {0xDCu, 0xEAu}); break;             // fsub st(2), st(0)
        case 4:  push(v, {0xDCu, 0xE2u}); break;             // fsubr st(2), st(0)
        case 5:  push(v, {0xDCu, 0xFAu}); break;             // fdiv st(2), st(0)
        case 6:  push(v, {0xDCu, 0xF2u}); break;             // fdivr st(2), st(0)
        case 7:  push(v, {0xDEu, 0xC1u}); break;             // faddp st(1), st(0)
        case 8:  push(v, {0xDEu, 0xE9u}); break;             // fsubp st(1), st(0)
        case 9:  push(v, {0xDEu, 0xE1u}); break;             // fsubrp st(1), st(0)
        case 10: push(v, {0xDEu, 0xF9u}); break;             // fdivp st(1), st(0)
        case 11: push(v, {0xD9u, 0xC1u}); break;             // fld st(1)
        case 12: push(v, {0xDDu, 0x07u}); break;             // fld qword [rdi]
        case 13: push(v, {0xDDu, 0x1Fu}); break;             // fstp qword [rdi]
        case 14: push(v, {0xDBu, 0x47u, 0x18u}); break;      // fild dword [rdi+24]
        case 15: push(v, {0xDFu, 0x6Fu, 0x10u}); break;      // fild qword [rdi+16]
        case 16: push(v, {0xDBu, 0x5Fu, 0x18u}); break;      // fistp dword [rdi+24]
        case 17: push(v, {0xDFu, 0xE0u}); break;             // fnstsw ax
        case 18: push(v, {0xDBu, 0xF1u}); break;             // fcomi st(0), st(1)
        case 19: push(v, {0xDFu, 0xE9u}); break;             // fucomip st(0), st(1)
        case 20: push(v, {0xD9u, 0xE0u}); break;             // fchs
        case 21: push(v, {0xD9u, 0xE1u}); break;             // fabs
        case 22: push(v, {0xD9u, 0xFAu}); break;             // fsqrt
        default: push(v, {0xD9u, 0xE8u}); break;             // fld1
        }
        // Make fsqrt input non-negative
        if ((i % 24) == 22) {
            double d = 9.0;
            std::memcpy(&vecs.back().fpu_regs[0], &d, 8);
        }
    }

    return vecs;
}

bool run_live_x86_64(
    const std::string& runner_path,
    const std::vector<OracleP2BVecIn>& in_vecs,
    std::vector<OracleP2BVecOut>& out_vecs) {
    int in_pipe[2]{-1, -1}, out_pipe[2]{-1, -1};
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        const char* argv[] = {"/usr/bin/arch", "-x86_64", runner_path.c_str(), nullptr};
        execv("/usr/bin/arch", const_cast<char* const*>(argv));
        _exit(127);
    }
    close(in_pipe[0]);
    close(out_pipe[1]);
    fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);

    out_vecs.resize(in_vecs.size());
    const uint8_t* wptr = reinterpret_cast<const uint8_t*>(in_vecs.data());
    size_t wrem = in_vecs.size() * sizeof(OracleP2BVecIn);
    uint8_t* rptr = reinterpret_cast<uint8_t*>(out_vecs.data());
    size_t rrem = out_vecs.size() * sizeof(OracleP2BVecOut);
    bool pipe_eof = false;

    while ((wrem > 0 || rrem > 0) && !pipe_eof) {
        struct pollfd fds[2]{};
        nfds_t nfds = 0;
        if (wrem > 0 && in_pipe[1] >= 0) {
            fds[nfds].fd = in_pipe[1];
            fds[nfds].events = POLLOUT;
            ++nfds;
        }
        if (rrem > 0 && out_pipe[0] >= 0) {
            fds[nfds].fd = out_pipe[0];
            fds[nfds].events = POLLIN;
            ++nfds;
        }
        if (nfds == 0) break;
        int pr = poll(fds, nfds, 10000);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            if (in_pipe[1] >= 0) close(in_pipe[1]);
            if (out_pipe[0] >= 0) close(out_pipe[0]);
            int st = 0;
            waitpid(pid, &st, 0);
            return false;
        }
        for (nfds_t i = 0; i < nfds; ++i) {
            if (fds[i].fd == in_pipe[1] && (fds[i].revents & (POLLOUT | POLLERR | POLLHUP))) {
                if (fds[i].revents & (POLLERR | POLLHUP)) {
                    close(in_pipe[1]);
                    in_pipe[1] = -1;
                    wrem = 0;
                } else {
                    const size_t chunk = std::min<size_t>(wrem, 4096);
                    ssize_t n = write(in_pipe[1], wptr, chunk);
                    if (n > 0) {
                        wptr += n;
                        wrem -= static_cast<size_t>(n);
                        if (wrem == 0) {
                            close(in_pipe[1]);
                            in_pipe[1] = -1;
                        }
                    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        close(in_pipe[1]);
                        in_pipe[1] = -1;
                        wrem = 0;
                    }
                }
            }
            if (fds[i].fd == out_pipe[0] && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                while (rrem > 0) {
                    ssize_t n = read(out_pipe[0], rptr, rrem);
                    if (n > 0) {
                        rptr += n;
                        rrem -= static_cast<size_t>(n);
                    } else if (n == 0) {
                        pipe_eof = true;
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        pipe_eof = true;
                        break;
                    }
                }
            }
        }
    }
    if (in_pipe[1] >= 0) close(in_pipe[1]);
    if (out_pipe[0] >= 0) close(out_pipe[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return rrem == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool save_golden(const std::string& path, const std::vector<OracleP2BVecOut>& out_vecs) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    GoldenP2BHeader hdr{kGoldenP2BMagic, 1u, static_cast<uint32_t>(out_vecs.size()), 0u};
    bool ok = (std::fwrite(&hdr, sizeof(hdr), 1, f) == 1) &&
              (std::fwrite(out_vecs.data(), sizeof(OracleP2BVecOut), out_vecs.size(), f) == out_vecs.size());
    std::fclose(f);
    return ok;
}

bool load_golden(const std::string& path, std::vector<OracleP2BVecOut>& out_vecs) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    GoldenP2BHeader hdr{};
    if (std::fread(&hdr, sizeof(hdr), 1, f) != 1 || hdr.magic != kGoldenP2BMagic || hdr.version != 1u) {
        std::fclose(f);
        return false;
    }
    out_vecs.resize(hdr.count);
    bool ok = std::fread(out_vecs.data(), sizeof(OracleP2BVecOut), hdr.count, f) == hdr.count;
    std::fclose(f);
    return ok;
}

bool x87_double_eq(uint64_t a_bits, uint64_t b_bits) {
    if (a_bits == b_bits) return true;
    double da = 0.0, db = 0.0;
    std::memcpy(&da, &a_bits, 8);
    std::memcpy(&db, &b_bits, 8);
    if (std::isnan(da) && std::isnan(db)) return true;
    return std::fabs(da - db) <= 1e-12 * (1.0 + std::fabs(da));
}

bool compare_state(
    const OracleP2BVecIn& iv, const OracleP2BVecOut& ref,
    const CPUState& st, const uint8_t* actual_mem, uint64_t mem_base,
    const DecodedInst& decoded, uint64_t fmask) {
    for (int r = 0; r < 16; ++r) {
        uint64_t norm = st.gpr[r] - (((iv.mem_ptr_regs_mask >> r) & 1u) ? mem_base : 0ULL);
        if (norm != ref.gpr[r]) return false;
    }
    if ((st.rflags & fmask) != (ref.rflags & fmask)) return false;
    if (std::memcmp(actual_mem, ref.mem, 256) != 0) return false;

    if (iv.exec_mode == 0) {
        for (int x = 0; x < 16; ++x) {
            if (std::memcmp(st.ymm[x], ref.xmm[x], 16) != 0) return false;
        }
    } else if (iv.exec_mode == 2) {
        for (int m = 0; m < 8; ++m) {
            if (st.fpu_regs[m] != ref.fpu_regs[m]) return false;
        }
    } else if (iv.exec_mode == 1) {
        int remaining = 4;
        if (is_x87_double_pop_op(decoded.op)) remaining = 2;
        else if (is_x87_pop_op(decoded.op)) remaining = 3;
        else if (is_x87_push_op(decoded.op)) remaining = 5;
        const int check_n = (remaining < 4) ? remaining : 4;
        for (int i = 0; i < check_n; ++i) {
            const uint8_t phys = static_cast<uint8_t>((st.fpu_top + i) & 7u);
            if (!x87_double_eq(st.fpu_regs[phys], ref.fpu_regs[i])) return false;
        }
        if (decoded.op == InstOp::Fcom || decoded.op == InstOp::Fcomp ||
            decoded.op == InstOp::Fcompp || decoded.op == InstOp::Fucom ||
            decoded.op == InstOp::Fucomp || decoded.op == InstOp::Fucompp ||
            decoded.op == InstOp::Ftst || decoded.op == InstOp::Fxam) {
            if ((st.fpu_sw & 0x4500u) != (ref.fpu_sw & 0x4500u)) return false;
        }
    }
    return true;
}

bool jit_supports_p2b(const DecodedInst& d) {
    switch (d.op) {
    case InstOp::Aesenc:
    case InstOp::Aesenclast:
    case InstOp::Aesdec:
    case InstOp::Aesdeclast:
    case InstOp::Aesimc:
    case InstOp::Pclmulqdq:
    case InstOp::Cmpxchg8b:
    case InstOp::Cmpxchg16b:
    case InstOp::Bt:
    case InstOp::Bts:
    case InstOp::Btr:
    case InstOp::Btc:
    case InstOp::Xadd:
        return true;
    default:
        return false;
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string runner_path;
    std::string golden_path;
    bool generate_golden = false;
    bool tier0_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--runner" && i + 1 < argc) runner_path = argv[++i];
        else if (arg == "--golden" && i + 1 < argc) golden_path = argv[++i];
        else if (arg == "--generate-golden") generate_golden = true;
        else if (arg == "--tier0-only") tier0_only = true;
    }

    const auto in_vecs = build_p2b_corpus();
    std::vector<OracleP2BVecOut> live_out;
    std::vector<OracleP2BVecOut> golden_out;

    if (!runner_path.empty()) {
        if (!run_live_x86_64(runner_path, in_vecs, live_out)) {
            std::fprintf(stderr, "Failed to run live arch -x86_64 Phase 2B oracle runner: %s\n", runner_path.c_str());
            return 2;
        }
    }

    if (generate_golden) {
        if (runner_path.empty() || golden_path.empty()) {
            std::fprintf(stderr, "--generate-golden requires both --runner and --golden\n");
            return 3;
        }
        if (!save_golden(golden_path, live_out)) {
            std::fprintf(stderr, "Failed to save golden P2B snapshot to %s\n", golden_path.c_str());
            return 4;
        }
        std::printf("Generated P2B golden snapshot %s with %zu vectors.\n", golden_path.c_str(), live_out.size());
    }

    if (!golden_path.empty() && !generate_golden) {
        if (!load_golden(golden_path, golden_out) || golden_out.size() != in_vecs.size()) {
            std::fprintf(stderr, "Failed to load P2B golden snapshot: %s\n", golden_path.c_str());
            return 5;
        }
    }

    if (!live_out.empty() && !golden_out.empty()) {
        for (size_t i = 0; i < in_vecs.size(); ++i) {
            if (std::memcmp(&live_out[i], &golden_out[i], sizeof(OracleP2BVecOut)) != 0) {
                std::fprintf(stderr, "Live vs Golden P2B mismatch at index %zu\n", i);
                return 6;
            }
        }
    }

    const auto& ref_vecs = !live_out.empty() ? live_out : golden_out;
    if (ref_vecs.empty()) {
        std::fprintf(stderr, "No P2B oracle reference available.\n");
        return 7;
    }

    JitArena arena(16u * 1024u * 1024u);
    Tier1Compiler tier1(arena);
    Tier2Compiler tier2(arena);
    alignas(16) uint8_t host_sandbox[512]{};
    const uint64_t host_mem_base = reinterpret_cast<uint64_t>(host_sandbox);

    uint64_t t0_bad = 0, t1_tested = 0, t1_bad = 0, t2_tested = 0, t2_bad = 0;
    std::unordered_map<std::string, uint64_t> bad_ops;

    for (size_t idx = 0; idx < in_vecs.size(); ++idx) {
        const auto& iv = in_vecs[idx];
        const auto& rv = ref_vecs[idx];
        auto decoded = decode_x86_64(std::span<const uint8_t>(iv.code, iv.code_len), 0x10000ULL + 256);
        if (!decoded) {
            std::fprintf(stderr, "Decode failed on P2B vector %zu\n", idx);
            return 8;
        }
        const uint64_t fmask = defined_rflags_mask(*decoded);

        // Tier-0
        {
            alignas(16) std::array<uint8_t, 512> mem_buf{};
            constexpr uint64_t kMemBase = 0x10000ULL;
            std::memcpy(mem_buf.data(), iv.mem, 256);
            std::memcpy(mem_buf.data() + 256, iv.code, iv.code_len);
            FlatMemoryView mem(kMemBase, mem_buf);

            CPUState st{};
            for (int r = 0; r < 16; ++r) {
                st.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? kMemBase : 0ULL);
            }
            st.rflags = iv.rflags;
            for (int x = 0; x < 16; ++x) std::memcpy(st.ymm[x], iv.xmm[x], 16);
            std::memcpy(st.fpu_regs, iv.fpu_regs, 64);
            st.fpu_cw = iv.fpu_cw;
            if (iv.exec_mode == 1) {
                // Seed 4 stack items cleanly: ST(0)=fpu_regs[0]..ST(3)=fpu_regs[3] with TOP=4
                st.fpu_top = 4;
                st.fpu_sw = static_cast<uint16_t>(4u << 11);
                for (int i = 0; i < 4; ++i) {
                    st.fpu_regs[(4 + i) & 7] = iv.fpu_regs[i];
                }
                st.fpu_tw = 0x00FFu;
            }
            st.rip = kMemBase + 256;

            ExitReason er = Tier0Interpreter::step(st, mem);
            if (er != ExitReason::None) {
                std::fprintf(stderr, "Tier-0 step error on vec %zu op=%s: %d\n",
                             idx, op_name(decoded->op).data(), (int)er);
                return 9;
            }
            if (!compare_state(iv, rv, st, mem_buf.data(), kMemBase, *decoded, fmask)) {
                ++t0_bad;
                const auto name = std::string("T0:") + std::string(op_name(decoded->op));
                if (++bad_ops[name] <= 2) {
                    std::fprintf(stderr, "Tier-0 P2B mismatch vec=%zu op=%s mode=%u\n",
                                 idx, op_name(decoded->op).data(), iv.exec_mode);
                }
            }
        }

        if (!tier0_only && jit_supports_p2b(*decoded)) {
            ElisionConfig ecfg{};
            ecfg.enable_tso = true;
            ecfg.elide_local_stack = false;

            auto run_jit = [&](bool use_t2, uint64_t& tested, uint64_t& bad_cnt, const char* tag) {
                ++tested;
                if (arena.used() > arena.capacity() - 8192) arena.reset();
                std::memcpy(host_sandbox, iv.mem, 256);
                std::memcpy(host_sandbox + 256, iv.code, iv.code_len);
                DirectHostMemoryView hv;
                CompiledUnit unit{};
                bool ok = use_t2
                              ? tier2.compile_region(host_mem_base + 256, hv, ecfg, unit, 1)
                              : tier1.compile_region(host_mem_base + 256, hv, ecfg, unit, 1);
                if (!ok) {
                    std::fprintf(stderr, "%s compile failed on vec %zu op=%s\n", tag, idx, op_name(decoded->op).data());
                    std::abort();
                }
                CPUState st{};
                for (int r = 0; r < 16; ++r) {
                    st.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_mem_base : 0ULL);
                }
                st.rflags = iv.rflags;
                for (int x = 0; x < 16; ++x) std::memcpy(st.ymm[x], iv.xmm[x], 16);
                st.rip = host_mem_base + 256;
                Tier2Compiler::execute(st, unit);
                if (!compare_state(iv, rv, st, host_sandbox, host_mem_base, *decoded, fmask)) {
                    ++bad_cnt;
                    const auto name = std::string(tag) + ":" + std::string(op_name(decoded->op));
                    if (++bad_ops[name] <= 2) {
                        std::fprintf(stderr, "%s P2B mismatch vec=%zu op=%s\n", tag, idx, op_name(decoded->op).data());
                    }
                }
            };

            run_jit(false, t1_tested, t1_bad, "T1");
            run_jit(true, t2_tested, t2_bad, "T2");
        }
    }

    std::printf("test_differential_oracle_p2b: mode=%s vectors=%zu t0_bad=%llu t1=%llu/%llu t2=%llu/%llu\n",
                !live_out.empty() ? "live+golden" : "golden",
                in_vecs.size(),
                (unsigned long long)t0_bad,
                (unsigned long long)(t1_tested - t1_bad), (unsigned long long)t1_tested,
                (unsigned long long)(t2_tested - t2_bad), (unsigned long long)t2_tested);
    for (const auto& [k, v] : bad_ops) {
        std::fprintf(stderr, "  bad[%s] = %llu\n", k.c_str(), (unsigned long long)v);
    }
    return (t0_bad == 0 && t1_bad == 0 && t2_bad == 0) ? 0 : 1;
}
